/* ADR-002 Phase 3 — Commercial HarmonyOS 6 (ALN-AL00) 17-Slot Display Buffer VDI
 * Bridge over QTI Gralloc 4 / libhybris (/chip_prod/lib64/libdisplay_buffer_vdi_impl.z.so).
 *
 * Bridges the exact 17-slot Commercial ALN-AL00 IDisplayBufferVdi C++ vtable
 * (slots 0..16, verified against liballocator_service_1.0.z.so & libmapper_service_1.0.z.so)
 * onto our live-verified OnePlus 12 (SM8650) Oniro QTI Gralloc 4 HybrisBufferVdiImpl
 * (14 slots: 0..13), implementing:
 *   - RegisterBuffer + bounded thread-safe DMA-BUF metadata store (SetMetadata /
 *     GetMetadata / ListMetadataKeys / EraseMetadataKey) when the underlying Oniro
 *     HybrisBufferVdiImpl returns DISPLAY_NOT_SUPPORT (-5), eliminating
 *     composer_host NativeBufferInit (-5) and render_service SetMetadata (-5) errors;
 *   - Slots 14 (GetImageLayout), 15 (IsSupportAllocPassthrough), and 16 (ReAllocMem).
 *
 * Zero commercial bytes. Original open-source glue.
 */
#define _GNU_SOURCE
#include "../../vm_lab/hal_v5b/ohos_cxx_abi.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define HOA_DMA_BUF_IOCTL_SYNC    0x40086200u
#define HOA_DMA_BUF_SYNC_READ     (1ULL << 0)
#define HOA_DMA_BUF_SYNC_WRITE    (2ULL << 0)
#define HOA_DMA_BUF_SYNC_RW       (HOA_DMA_BUF_SYNC_READ | HOA_DMA_BUF_SYNC_WRITE)
#define HOA_DMA_BUF_SYNC_START    (0ULL << 2)
#define HOA_DMA_BUF_SYNC_END      (1ULL << 2)

#define EXPORT __attribute__((visibility("default")))
#define NOT_SUPPORT (-2)
#define HYBRIS_DIR "/chip_prod/lib64/hybris"
#define ONIRO_BUFFER_VDI_PATH HYBRIS_DIR "/liboniro_buffer_vdi.z.so"
#define HYBRIS_GRALLOC_PATH HYBRIS_DIR "/libgralloc.z.so"
#define META_MAX_SLOTS 512

#define HOA_SHM_META_DIR   "/dev/hoa_shm"
#define HOA_SHM_META_PATH  "/dev/hoa_shm/hoa_buf_meta_v1"
#define HOA_SHM_META_MAGIC 0x484F414Eu
#define SHM_META_SLOTS     2048
#define SHM_META_MAX_BYTES 1024u

#define HOA_PIXEL_FMT_YCBCR_P010    35
#define HOA_PIXEL_FMT_YCRCB_P010    36
#define HOA_PIXEL_FMT_RGBA16_FLOAT  39

#define HOA_HAL_FMT_RGBA_FP16       0x16
#define HOA_HAL_FMT_BLOB            0x21
#define HOA_HAL_FMT_RGBA_1010102    0x2b
#define HOA_HAL_FMT_YCBCR_P010      0x36

typedef struct {
    int version;
    int numFds;
    int numInts;
    int data[];
} hoa_native_handle_t;

typedef int (*hilog_print_fn)(int type, int level, unsigned int domain,
                              const char *tag, const char *fmt, ...);

static void buf_log_warn4(const char *fmt, int a, int b, int c, int d)
{
    static hilog_print_fn fn = NULL;
    static int probed = 0;
    if (!probed) {
        probed = 1;
        fn = (hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");
    }
    if (fn)
        fn(3 /*LOG_CORE*/, 5 /*LOG_WARN*/, 0xD002515u, "HOA_HMOS6_BUF", fmt, a, b, c, d);
}

static void buf_log_warn(const char *fmt, int a, int b)
{
    static hilog_print_fn fn = NULL;
    static int probed = 0;
    if (!probed) {
        probed = 1;
        fn = (hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");
    }
    if (fn)
        fn(3 /*LOG_CORE*/, 5 /*LOG_WARN*/, 0xD002515u, "HOA_HMOS6_BUF", fmt, a, b);
}

static void buf_log(const char *fmt, int a, int b)
{
    static hilog_print_fn fn = NULL;
    static int probed = 0;
    if (!probed) {
        probed = 1;
        fn = (hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");
    }
    if (fn)
        fn(3 /*LOG_CORE*/, 4 /*LOG_INFO*/, 0xD002515u, "HOA_HMOS6_BUF", fmt, a, b);
}

static void ensure_hybris_env(void)
{
    setenv("HYBRIS_LINKER_DIR", HYBRIS_DIR "/linker", 0);
    setenv("HYBRIS_EGLPLATFORM_DIR", HYBRIS_DIR, 0);
    setenv("HYBRIS_EGLPLATFORM", "ohos", 0);
    setenv("HYBRIS_GRALLOC_VERSION", "4", 0);
    setenv("HYBRIS_LD_LIBRARY_PATH",
           "/android/vendor/lib64:/android/vendor/lib64/egl:/android/vendor/lib64/hw:"
           "/android/system/lib64:/android/odm/lib64:"
           "/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64:"
           "/apex/com.android.runtime/lib64/bionic",
           0);
}

__attribute__((constructor))
static void hmos6_buf_ctor(void)
{
    ensure_hybris_env();
}

/* Raw Oniro 14-slot C++ vtable pointer layout (slots 0..13) */
typedef struct {
    const void *const *vptr;
} CxxVdiBase;

typedef struct {
    uint8_t used;
    uint64_t seq;
    uint64_t dev;
    uint64_t ino;
    uint32_t key;
    uint8_t *data;
    size_t len;
} MetaSlot;

typedef struct {
    const void *const *vptr;
    CxxVdiBase *inner;
    _Atomic int meta_lock;
    uint64_t meta_seq;
    MetaSlot meta[META_MAX_SLOTS];
} BufferVdiProxy;

static inline void meta_acquire(BufferVdiProxy *p)
{
    while (atomic_exchange_explicit(&p->meta_lock, 1, memory_order_acquire) != 0) {
#if defined(__aarch64__)
        __asm__ volatile("yield" ::: "memory");
#endif
    }
}

static inline void meta_release(BufferVdiProxy *p)
{
    atomic_store_explicit(&p->meta_lock, 0, memory_order_release);
}

/* Kernel asm-generic/stat.h layout on AArch64: st_size is int64_t at offset 0x30. */
typedef struct {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t __pad1;
    int64_t  st_size;
    uint64_t pad[10];
} HoaArm64Stat;

_Static_assert(offsetof(HoaArm64Stat, st_size) == 0x30, "arm64 stat.st_size == 0x30");

static long hoa_sys_fstat(int fd, HoaArm64Stat *st)
{
    if (fd < 0 || !st)
        return -1;
    memset(st, 0, sizeof(*st));
#if defined(__aarch64__) && defined(__linux__)
    register long x8 __asm__("x8") = 80; /* __NR_fstat on arm64 */
    register long x0 __asm__("x0") = (long)fd;
    register long x1 __asm__("x1") = (long)st;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    return x0;
#else
    return -1;
#endif
}

/* Process-invariant cross-IPC buffer key for SurfaceBuffer metadata.
 * Primary: QTI Gralloc 4 private_handle_t ('gmsm') immutable globally-unique 64-bit
 * buffer id (ints[i+9..i+10]) + immutable header hash — requires zero syscalls and
 * is immune to cross-domain SELinux dmabuf getattr differences or differing fd numbers.
 * Fallback: kernel asm-generic __NR_fstat (st_dev, st_ino) on handle->fd. */
static int dmabuf_fd_key(const BufferHandle *handle, uint64_t *dev, uint64_t *ino)
{
    if (!handle || handle->fd < 0)
        return -1;
    if (handle->reserveFds <= 16u && handle->reserveInts >= 11u && handle->reserveInts <= 256u) {
        const int32_t *ints = &handle->reserve[handle->reserveFds];
        uint32_t scan_ints = (handle->reserveInts > 4u) ? (handle->reserveInts - 4u) : handle->reserveInts;
        for (uint32_t i = 0; i + 11u <= scan_ints; i++) {
            uint32_t m = (uint32_t)ints[i];
            if ((m == 0x6d736d67u || m == 0x676d736du) &&
                ints[i + 4] == handle->width && ints[i + 5] == handle->height) {
                uint64_t qti_id = ((uint64_t)(uint32_t)ints[i + 10] << 32) | (uint32_t)ints[i + 9];
                if (qti_id != 0ULL) {
                    /* qti_id is globally unique per QTI Gralloc 4 allocation; use a
                     * constant "QTI4" dev tag so mutable private_handle_t::flags never
                     * cause cross-process key mismatches. */
                    *dev = 0x5154493400000000ULL;
                    *ino = qti_id;
                    return 0;
                }
            }
        }
    }
    HoaArm64Stat st;
    if (hoa_sys_fstat(handle->fd, &st) == 0 && (st.st_dev != 0 || st.st_ino != 0)) {
        *dev = st.st_dev;
        *ino = st.st_ino;
        return 0;
    }
    *dev = ((uint64_t)(uint32_t)handle->width << 32) | (uint32_t)handle->height;
    *ino = ((uint64_t)(uint32_t)handle->fd << 32) | (uint32_t)handle->size;
    return 0;
}

typedef struct {
    uint32_t used;
    uint32_t key;
    uint32_t len;
    uint32_t pad;
    uint64_t seq;
    uint64_t dev;
    uint64_t ino;
    uint8_t  data[SHM_META_MAX_BYTES];
} ShmMetaSlot;

typedef struct {
    _Atomic uint32_t magic;
    _Atomic int32_t  lock;
    _Atomic uint64_t seq;
    ShmMetaSlot slots[SHM_META_SLOTS];
} HoaShmMetaTable;

static _Atomic(HoaShmMetaTable *) g_shm_meta = NULL;
static pthread_mutex_t g_shm_meta_init_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_shm_meta_tries = 0;

extern int *__errno_location(void);

static HoaShmMetaTable *get_shm_meta(void)
{
    HoaShmMetaTable *cur = atomic_load_explicit(&g_shm_meta, memory_order_acquire);
    if (cur)
        return cur;
    pthread_mutex_lock(&g_shm_meta_init_lock);
    cur = atomic_load_explicit(&g_shm_meta, memory_order_relaxed);
    if (!cur && g_shm_meta_tries < 4) {
        g_shm_meta_tries++;
        int fd = open(HOA_SHM_META_PATH, O_RDWR | O_CLOEXEC);
        int e1 = (fd < 0) ? *__errno_location() : 0;
        if (fd < 0) {
            (void)mkdir(HOA_SHM_META_DIR, 01777);
            fd = open(HOA_SHM_META_PATH, O_CREAT | O_RDWR | O_CLOEXEC, 0666);
            if (fd >= 0)
                (void)fchmod(fd, 0666);
        }
        if (fd < 0) {
            int e2 = *__errno_location();
            buf_log_warn4("shm_meta open failed try=%{public}d e1=%{public}d e2=%{public}d uid=%{public}d",
                          g_shm_meta_tries, e1, e2, (int)getuid());
        } else {
            HoaArm64Stat st;
            long frc = hoa_sys_fstat(fd, &st);
            if (frc == 0 &&
                ((uint64_t)st.st_size >= sizeof(HoaShmMetaTable) ||
                 ftruncate(fd, (off_t)sizeof(HoaShmMetaTable)) == 0)) {
                void *m = mmap(NULL, sizeof(HoaShmMetaTable),
                               PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                if (m != MAP_FAILED) {
                    HoaShmMetaTable *tbl = (HoaShmMetaTable *)m;
                    uint32_t expected = 0u;
                    if (atomic_compare_exchange_strong(&tbl->magic, &expected, HOA_SHM_META_MAGIC)) {
                        atomic_store_explicit(&tbl->seq, 0ULL, memory_order_relaxed);
                        atomic_store_explicit(&tbl->lock, 0, memory_order_release);
                    }
                    atomic_store_explicit(&g_shm_meta, tbl, memory_order_release);
                    cur = tbl;
                    buf_log_warn4("shm_meta mapped ino=%{public}d dev=%{public}d seq=%{public}d slots=%{public}d",
                                  (int)(st.st_ino & 0x7fffffffULL), (int)(st.st_dev & 0x7fffffffULL),
                                  (int)(atomic_load_explicit(&tbl->seq, memory_order_relaxed) & 0x7fffffffULL),
                                  SHM_META_SLOTS);
                } else {
                    buf_log_warn("shm_meta mmap failed errno=%{public}d sz=%{public}d",
                                 *__errno_location(), (int)sizeof(HoaShmMetaTable));
                }
            } else {
                buf_log_warn("shm_meta stat/trunc failed frc=%{public}d errno=%{public}d",
                             (int)frc, *__errno_location());
            }
            close(fd);
        }
    }
    pthread_mutex_unlock(&g_shm_meta_init_lock);
    return cur;
}

static inline void shm_meta_acquire(HoaShmMetaTable *tbl)
{
    for (uint32_t spin = 0; spin < 65536u; spin++) {
        int32_t zero = 0;
        if (atomic_compare_exchange_weak_explicit(
                &tbl->lock, &zero, 1, memory_order_acquire, memory_order_relaxed))
            return;
        if ((spin & 255u) == 255u)
            sched_yield();
#if defined(__aarch64__)
        else
            __asm__ volatile("yield" ::: "memory");
#endif
    }
    /* Stale-lock recovery if a peer process crashed while holding the lock. */
    atomic_store_explicit(&tbl->lock, 1, memory_order_seq_cst);
}

static inline void shm_meta_release(HoaShmMetaTable *tbl)
{
    atomic_store_explicit(&tbl->lock, 0, memory_order_release);
}

static void meta_clear_handle(BufferVdiProxy *p, const BufferHandle *handle)
{
    uint64_t dev = 0, ino = 0;
    if (!p || dmabuf_fd_key(handle, &dev, &ino) != 0)
        return;
    /* Only clear process-local cache here; never wipe the cross-process shm table
     * on FreeMem because peer processes (e.g. IPC proxy/temp SurfaceBuffer destructors)
     * may release a local handle copy while another process still holds the DMA-BUF.
     * The 2048-slot shm table naturally recycles old entries via LRU. */
    meta_acquire(p);
    for (int i = 0; i < META_MAX_SLOTS; i++) {
        if (p->meta[i].used && p->meta[i].dev == dev && p->meta[i].ino == ino) {
            free(p->meta[i].data);
            p->meta[i].data = NULL;
            p->meta[i].len = 0;
            p->meta[i].used = 0;
        }
    }
    meta_release(p);
}

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static pthread_once_t g_gralloc_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_inner_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_alloc_call_lock = PTHREAD_MUTEX_INITIALIZER;
static void *g_backend_lib = NULL;
static void *g_gralloc_lib = NULL;
static void *(*g_create_inner)(void) = NULL;
static void (*g_destroy_inner)(void *) = NULL;
static void (*g_gralloc_init)(int) = NULL;
static int (*g_gralloc_alloc)(int, int, int, int, const hoa_native_handle_t **, uint32_t *) = NULL;
static int (*g_gralloc_release)(const hoa_native_handle_t *, int) = NULL;
static _Atomic uint32_t g_hdr_alloc_logs = 0;

static void hoa_buf_warm_musl_tls(void)
{
    void *volatile p = calloc(1, 32);
    if (p)
        free(p);
}

/* Lazy-load liboniro_buffer_vdi.z.so & libgralloc.z.so strictly on demand in
 * allocator paths (AllocMem / IsSupportedAlloc / owner FreeMem inside
 * allocator_host). Never load any hybris/libq DSO during CreateDisplayBufferVdi()
 * or MapperService operations (Mmap/Unmap/Cache/Metadata/Layout): client
 * processes such as Browser CompositorGpuTh, render_service, and
 * video_processing_service already own a live vendor-ns libhybris-common/libq
 * context and re-entering libq.z.so from passthrough_indirect causes
 * SIGSEGV(SEGV_ACCERR). */
static void init_gralloc_once(void)
{
    ensure_hybris_env();
    hoa_buf_warm_musl_tls();
    g_gralloc_lib = dlopen(HYBRIS_GRALLOC_PATH, RTLD_NOW | RTLD_LOCAL);
    if (g_gralloc_lib) {
        *(void **)&g_gralloc_init = dlsym(g_gralloc_lib, "hybris_gralloc_initialize");
        *(void **)&g_gralloc_alloc = dlsym(g_gralloc_lib, "hybris_gralloc_allocate");
        *(void **)&g_gralloc_release = dlsym(g_gralloc_lib, "hybris_gralloc_release");
        if (g_gralloc_init)
            g_gralloc_init(0);
    }
    buf_log("QTI Gralloc 4 native HDR/BLOB allocator ready=%{public}d",
            g_gralloc_alloc != NULL, 0);
}

static inline void ensure_gralloc_loaded(void)
{
    pthread_once(&g_gralloc_once, init_gralloc_once);
}

static void init_backend_once(void)
{
    ensure_hybris_env();
    hoa_buf_warm_musl_tls();
    g_backend_lib = dlopen(ONIRO_BUFFER_VDI_PATH, RTLD_NOW | RTLD_LOCAL);
    if (!g_backend_lib) {
        buf_log("dlopen oniro_buffer_vdi failed ok=%{public}d err=%{public}d", 0, -1);
        return;
    }
    *(void **)&g_create_inner = dlsym(g_backend_lib, "CreateDisplayBufferVdi");
    *(void **)&g_destroy_inner = dlsym(g_backend_lib, "DestroyDisplayBufferVdi");

    buf_log("QTI Gralloc 4 buffer VDI backend loaded create=%{public}d destroy=%{public}d",
            g_create_inner != NULL, g_destroy_inner != NULL);
}

static CxxVdiBase *ensure_inner_loaded(BufferVdiProxy *p)
{
    if (!p)
        return NULL;
    if (p->inner)
        return p->inner;
    if (getenv("HOA_OPENCL_ACTIVE") != NULL)
        return NULL;
    pthread_mutex_lock(&g_inner_lock);
    if (!p->inner) {
        pthread_once(&g_once, init_backend_once);
        if (g_create_inner)
            p->inner = (CxxVdiBase *)g_create_inner();
    }
    CxxVdiBase *inner = p->inner;
    pthread_mutex_unlock(&g_inner_lock);
    return inner;
}

static bool handle_owned_by_this_pid(const BufferHandle *h)
{
    const uint32_t kPtrSlots = 4u;
    if (!h || h->reserveInts < kPtrSlots || h->reserveFds > 32u || h->reserveInts > 256u)
        return false;
    uint32_t total = h->reserveFds + h->reserveInts;
    return h->reserve[total - 2u] == (int32_t)getpid() && h->reserve[total - 1u] == 1;
}

static inline uint32_t align_up(uint32_t v, uint32_t a)
{
    return (v + a - 1u) & ~(a - 1u);
}

static uint64_t dmabuf_fd_size(int fd)
{
    HoaArm64Stat st;
    if (hoa_sys_fstat(fd, &st) == 0 && st.st_size > 0)
        return (uint64_t)st.st_size;
    return 0;
}

static uint64_t dmabuf_max_fd_size(const BufferHandle *h)
{
    if (!h)
        return 0;
    uint64_t best = dmabuf_fd_size(h->fd);
    uint32_t nfds = h->reserveFds;
    if (nfds > 8u) nfds = 8u;
    for (uint32_t i = 0; i < nfds; i++) {
        uint64_t sz = dmabuf_fd_size(h->reserve[i]);
        if (sz > best) best = sz;
    }
    return best;
}

/* Parse Qualcomm SM8650 QTI Gralloc 4 aligned Y-plane scanlines from BufferHandle->reserve[]
 * (`qtigralloc::private_handle_t`: magic=='gmsm', flags, width, height, unaligned_w, unaligned_h).
 * Fixes liboniro_buffer_vdi.z.so's unaligned size calculation (`stride*height*3/2`) so 1080p NV21
 * buffers expose and map the full 1088-scanline DMA-BUF (eliminating green chroma shift). */
static uint32_t detect_qti_aligned_height(const BufferHandle *h)
{
    if (!h || h->height <= 0)
        return 0;
    uint32_t min_ah = align_up((uint32_t)h->height, 2u);
    if (h->reserveInts >= 6u && h->reserveInts <= 256u && h->reserveFds <= 16u) {
        const int32_t *ints = &h->reserve[h->reserveFds];
        for (uint32_t i = 0; i + 6u <= h->reserveInts; i++) {
            uint32_t m = (uint32_t)ints[i];
            if (m == 0x6d736d67u || m == 0x676d736du) {
                int32_t aw = ints[i + 2];
                int32_t ah = ints[i + 3];
                int32_t uw = ints[i + 4];
                int32_t uh = ints[i + 5];
                if (uw == h->width && uh == h->height &&
                    ah >= h->height && ah <= h->height + 256 && aw >= h->width) {
                    return (uint32_t)ah;
                }
            }
        }
    }
    return min_ah;
}

/* ---- Slots 0..13: delegate directly to Oniro HybrisBufferVdiImpl ---- */

static void proxy_d1(void *this_ptr)
{
    BufferVdiProxy *p = (BufferVdiProxy *)this_ptr;
    if (!p)
        return;
    meta_acquire(p);
    for (int i = 0; i < META_MAX_SLOTS; i++) {
        if (p->meta[i].used) {
            free(p->meta[i].data);
            p->meta[i].data = NULL;
            p->meta[i].len = 0;
            p->meta[i].used = 0;
        }
    }
    meta_release(p);
    if (p->inner && g_destroy_inner) {
        g_destroy_inner(p->inner);
        p->inner = NULL;
    }
}

static void proxy_d0(void *this_ptr)
{
    proxy_d1(this_ptr);
    free(this_ptr);
}

/* Map OHOS HBM_USE_* bits to Android/QTI Gralloc 4 usage flags for HDR formats
 * (matches liboniro_buffer_vdi.z.so AllocMem bit mapping). */
static int ohos_usage_to_android_gralloc(uint64_t usage, bool is_yuv)
{
    uint32_t u = 0;
    if (usage & (1ULL << 0))  u |= 0x00000003u; /* CPU_READ  -> SW_READ_OFTEN */
    if (usage & (1ULL << 1))  u |= 0x00000030u; /* CPU_WRITE -> SW_WRITE_OFTEN */
    if ((usage & (1ULL << 8)) && !is_yuv) u |= 0x00000200u; /* HW_RENDER */
    if (usage & (1ULL << 9))  u |= 0x00000100u; /* HW_TEXTURE */
    if (usage & (1ULL << 10)) u |= 0x00000800u; /* HW_COMPOSER */
    if (usage & (1ULL << 11)) u |= 0x00001000u; /* HW_FB */
    if (usage & (1ULL << 12)) u |= 0x00010000u; /* VIDEO_ENCODER */
    if (usage & (1ULL << 14)) u |= 0x00010000u; /* CAMERA_READ */
    if (usage & (1ULL << 15)) u |= 0x00020000u; /* CAMERA_WRITE */
    if (!is_yuv) {
        /* Display/GPU HDR buffers need texture + render + composer scanout access */
        if (u & (0x00000200u | 0x00000800u | 0x00001000u))
            u |= 0x00000100u | 0x00000200u | 0x00000800u;
    } else {
        if ((u & (0x00000100u | 0x00000800u)) != 0u)
            u |= 0x00000100u;
    }
    if (u == 0u)
        u = is_yuv ? 0x00000103u : 0x00000b03u;
    return (int)u;
}

/* Native QTI Gralloc 4 allocation for 10-bit / FP16 HDR pixel formats:
 *   - PIXEL_FMT_RGBA_1010102 (34) -> HAL_PIXEL_FORMAT_RGBA_1010102 (0x2b), bpp=4
 *   - PIXEL_FMT_RGBA16_FLOAT (39) -> HAL_PIXEL_FORMAT_RGBA_FP16    (0x16), bpp=8
 *   - PIXEL_FMT_YCBCR_P010   (35) / YCRCB_P010 (36) -> HAL_PIXEL_FORMAT_YCBCR_P010 (0x36), bpp=2
 * liboniro_buffer_vdi.z.so lacks 0x2b and computes bpp=1 byte-stride for format > 20.
 * Packs exact trailing kPtrSlots=4 bookkeeping ints so liboniro_buffer_vdi.z.so
 * FreeMem/Mmap/Unmap and Vulkan/Composer handle lifecycle seamlessly. */
static int32_t alloc_hdr_buffer_native(const AllocInfo *info, BufferHandle **handle)
{
    if (!info || !handle)
        return DISPLAY_NOT_SUPPORT;
    ensure_gralloc_loaded();
    if (!g_gralloc_alloc)
        return DISPLAY_NOT_SUPPORT;

    int hal_fmt = 0;
    uint32_t bpp = 4u;
    bool is_p010 = false;
    switch (info->format) {
    case PIXEL_FMT_RGBA_1010102:
        hal_fmt = HOA_HAL_FMT_RGBA_1010102;
        bpp = 4u;
        break;
    case HOA_PIXEL_FMT_RGBA16_FLOAT:
        hal_fmt = HOA_HAL_FMT_RGBA_FP16;
        bpp = 8u;
        break;
    case HOA_PIXEL_FMT_YCBCR_P010:
    case HOA_PIXEL_FMT_YCRCB_P010:
        hal_fmt = HOA_HAL_FMT_YCBCR_P010;
        bpp = 2u;
        is_p010 = true;
        break;
    default:
        return DISPLAY_NOT_SUPPORT;
    }

    if (info->width == 0u || info->height == 0u ||
        info->width > 65536u || info->height > 65536u)
        return DISPLAY_PARAM_ERR;

    int gralloc_usage = ohos_usage_to_android_gralloc(info->usage, is_p010);
    const hoa_native_handle_t *nh = NULL;
    uint32_t px_stride = 0u;
    int rc = g_gralloc_alloc((int)info->width, (int)info->height,
                             hal_fmt, gralloc_usage, &nh, &px_stride);
    if (rc != 0 || !nh) {
        uint32_t n = atomic_fetch_add(&g_hdr_alloc_logs, 1u);
        if (n < 16u)
            buf_log_warn("HDR gralloc_allocate failed fmt=%{public}d rc=%{public}d",
                         (int)info->format, rc);
        return DISPLAY_FAILURE;
    }

    int num_fds = nh->numFds;
    int num_ints = nh->numInts;
    if (num_fds < 0 || num_fds > 32 || num_ints < 0 || num_ints > 256) {
        if (g_gralloc_release)
            g_gralloc_release(nh, 1);
        return DISPLAY_FAILURE;
    }

    const uint32_t kPtrSlots = 4u;
    uint32_t rfds = (num_fds > 0) ? (uint32_t)(num_fds - 1) : 0u;
    uint32_t rints = (uint32_t)num_ints + kPtrSlots;
    uint32_t total = rfds + rints;
    size_t alloc_bytes = sizeof(BufferHandle) + (size_t)total * sizeof(int32_t);
    BufferHandle *bh = (BufferHandle *)calloc(1u, alloc_bytes);
    if (!bh) {
        if (g_gralloc_release)
            g_gralloc_release(nh, 1);
        return DISPLAY_NOMEM;
    }

    bh->fd = (num_fds > 0) ? nh->data[0] : -1;
    bh->width = (int32_t)info->width;
    bh->height = (int32_t)info->height;
    bh->format = (int32_t)info->format;
    bh->usage = info->usage;
    bh->reserveFds = rfds;
    bh->reserveInts = rints;

    for (uint32_t i = 0; i < rfds; i++)
        bh->reserve[i] = nh->data[1u + i];
    for (int i = 0; i < num_ints; i++)
        bh->reserve[rfds + (uint32_t)i] = nh->data[num_fds + i];

    /* Exact liboniro_buffer_vdi.z.so trailing kPtrSlots=4 layout:
     *   [total-4]: low 32 bits of native_handle_t*
     *   [total-3]: high 32 bits of native_handle_t*
     *   [total-2]: allocator getpid()
     *   [total-1]: was_allocated flag (1) */
    uintptr_t ptr = (uintptr_t)nh;
    bh->reserve[total - 4u] = (int32_t)(uint32_t)(ptr & 0xffffffffu);
    bh->reserve[total - 3u] = (int32_t)(uint32_t)(ptr >> 32);
    bh->reserve[total - 2u] = (int32_t)getpid();
    bh->reserve[total - 1u] = 1;

    uint32_t eff_px_stride = (px_stride >= info->width) ? px_stride : info->width;
    uint64_t byte_stride = (uint64_t)eff_px_stride * (uint64_t)bpp;
    uint64_t calc_sz = is_p010
        ? (byte_stride * (uint64_t)detect_qti_aligned_height(bh) * 3ULL / 2ULL)
        : (byte_stride * (uint64_t)info->height);
    uint64_t fd_sz = dmabuf_max_fd_size(bh);
    uint64_t final_sz = (fd_sz > calc_sz && fd_sz <= 0x7fffffffULL) ? fd_sz : calc_sz;
    if (byte_stride > 0x7fffffffULL || final_sz > 0x7fffffffULL) {
        free(bh);
        if (g_gralloc_release)
            g_gralloc_release(nh, 1);
        return DISPLAY_PARAM_ERR;
    }
    bh->stride = (int32_t)byte_stride;
    bh->size = (int32_t)final_sz;

    *handle = bh;
    uint32_t n = atomic_fetch_add(&g_hdr_alloc_logs, 1u);
    if (n < 16u)
        buf_log_warn("HDR alloc ok fmt=%{public}d stride=%{public}d",
                     (int)info->format, bh->stride);
    return DISPLAY_SUCCESS;
}

/* Native QTI Gralloc 4 HAL_PIXEL_FORMAT_BLOB (0x21) allocation for 1D large
 * model/shader buffers (e.g. VpeUtils::LoadModel requesting width=345563, height=1,
 * format=YCBCR_420_SP) which liboniro_buffer_vdi.z.so rejects due to width > 65536. */
static int32_t alloc_blob_buffer_native(const AllocInfo *info, BufferHandle **handle)
{
    if (!info || !handle)
        return DISPLAY_NOT_SUPPORT;
    if (info->height != 1u || info->width <= 65536u || info->width > 64u * 1024u * 1024u)
        return DISPLAY_NOT_SUPPORT;
    ensure_gralloc_loaded();
    if (!g_gralloc_alloc)
        return DISPLAY_NOT_SUPPORT;

    const hoa_native_handle_t *nh = NULL;
    uint32_t px_stride = 0u;
    int rc = g_gralloc_alloc((int)info->width, 1, HOA_HAL_FMT_BLOB,
                             0x00000033 /* SW_READ_OFTEN | SW_WRITE_OFTEN */,
                             &nh, &px_stride);
    if (rc != 0 || !nh) {
        buf_log_warn("BLOB gralloc_allocate failed w=%{public}d rc=%{public}d",
                     (int)info->width, rc);
        return DISPLAY_FAILURE;
    }

    int num_fds = nh->numFds;
    int num_ints = nh->numInts;
    if (num_fds < 0 || num_fds > 32 || num_ints < 0 || num_ints > 256) {
        if (g_gralloc_release)
            g_gralloc_release(nh, 1);
        return DISPLAY_FAILURE;
    }

    const uint32_t kPtrSlots = 4u;
    uint32_t rfds = (num_fds > 0) ? (uint32_t)(num_fds - 1) : 0u;
    uint32_t rints = (uint32_t)num_ints + kPtrSlots;
    uint32_t total = rfds + rints;
    BufferHandle *bh = (BufferHandle *)calloc(1u, sizeof(BufferHandle) + (size_t)total * sizeof(int32_t));
    if (!bh) {
        if (g_gralloc_release)
            g_gralloc_release(nh, 1);
        return DISPLAY_NOMEM;
    }

    bh->fd = (num_fds > 0) ? nh->data[0] : -1;
    bh->width = (int32_t)info->width;
    bh->height = 1;
    bh->format = (int32_t)info->format;
    bh->usage = info->usage;
    bh->reserveFds = rfds;
    bh->reserveInts = rints;
    for (uint32_t i = 0; i < rfds; i++)
        bh->reserve[i] = nh->data[1u + i];
    for (int i = 0; i < num_ints; i++)
        bh->reserve[rfds + (uint32_t)i] = nh->data[num_fds + i];

    uintptr_t ptr = (uintptr_t)nh;
    bh->reserve[total - 4u] = (int32_t)(uint32_t)(ptr & 0xffffffffu);
    bh->reserve[total - 3u] = (int32_t)(uint32_t)(ptr >> 32);
    bh->reserve[total - 2u] = (int32_t)getpid();
    bh->reserve[total - 1u] = 1;

    uint64_t fd_sz = dmabuf_max_fd_size(bh);
    uint64_t final_sz = (fd_sz >= (uint64_t)info->width && fd_sz <= 0x7fffffffULL)
        ? fd_sz : (uint64_t)info->width;
    bh->stride = (int32_t)info->width;
    bh->size = (int32_t)final_sz;

    *handle = bh;
    buf_log("BLOB alloc ok w=%{public}d sz=%{public}d", bh->width, bh->size);
    return DISPLAY_SUCCESS;
}

static int32_t proxy_alloc_mem(const void *this_ptr, const AllocInfo *info,
                               BufferHandle **handle)
{
    BufferVdiProxy *p = (BufferVdiProxy *)this_ptr;
    if (!p)
        return DISPLAY_FAILURE;
    /* Warm ARM64 musl TLS slot on every allocator_host OS_IPC_* worker thread
     * before entering Android Bionic libhybris/gralloc4, and serialize concurrent
     * Bionic gralloc allocations to prevent multi-thread Binder/TLS stalls. */
    hoa_buf_warm_musl_tls();
    pthread_mutex_lock(&g_alloc_call_lock);
    if (info && info->height == 1u && info->width > 65536u) {
        int32_t brc = alloc_blob_buffer_native(info, handle);
        if (brc == DISPLAY_SUCCESS) {
            pthread_mutex_unlock(&g_alloc_call_lock);
            return DISPLAY_SUCCESS;
        }
    }
    if (info && (info->format == PIXEL_FMT_RGBA_1010102 ||
                 info->format == HOA_PIXEL_FMT_RGBA16_FLOAT ||
                 info->format == HOA_PIXEL_FMT_YCBCR_P010 ||
                 info->format == HOA_PIXEL_FMT_YCRCB_P010)) {
        int32_t hrc = alloc_hdr_buffer_native(info, handle);
        if (hrc == DISPLAY_SUCCESS) {
            pthread_mutex_unlock(&g_alloc_call_lock);
            return DISPLAY_SUCCESS;
        }
    }
    CxxVdiBase *inner = ensure_inner_loaded(p);
    if (!inner) {
        pthread_mutex_unlock(&g_alloc_call_lock);
        return DISPLAY_FAILURE;
    }
    typedef int32_t (*fn_t)(const void *, const AllocInfo *, BufferHandle **);
    int32_t rc = ((fn_t)inner->vptr[2])(inner, info, handle);
    if (rc == DISPLAY_SUCCESS && handle && *handle) {
        BufferHandle *h = *handle;
        if ((h->format == PIXEL_FMT_YCBCR_420_SP || h->format == PIXEL_FMT_YCRCB_420_SP) &&
            h->stride > 0 && h->height > 0) {
            uint32_t ah = detect_qti_aligned_height(h);
            if (ah > (uint32_t)h->height) {
                uint64_t aligned_sz = (uint64_t)(uint32_t)h->stride * (uint64_t)ah * 3ULL / 2ULL;
                uint64_t fd_sz = dmabuf_max_fd_size(h);
                if (aligned_sz > (uint64_t)(uint32_t)h->size &&
                    aligned_sz <= 0x7fffffffULL &&
                    fd_sz >= aligned_sz) {
                    h->size = (int32_t)aligned_sz;
                }
            }
        }
    }
    pthread_mutex_unlock(&g_alloc_call_lock);
    return rc;
}

static size_t dmabuf_effective_map_size(const BufferHandle *handle)
{
    if (!handle || handle->fd < 0)
        return 0;
    size_t sz = (handle->size > 0) ? (size_t)handle->size : 0;
    uint64_t fsz = dmabuf_fd_size(handle->fd);
    if (fsz == 0) {
        off_t end = lseek(handle->fd, 0, SEEK_END);
        if (end > 0) {
            fsz = (uint64_t)end;
            (void)lseek(handle->fd, 0, SEEK_SET);
        }
    }
    if (sz == 0 || (fsz > 0 && sz > fsz))
        sz = (size_t)fsz;
    return sz;
}

static void dmabuf_sync_fd(int fd, uint64_t flags)
{
    if (fd < 0)
        return;
    struct { uint64_t flags; } s = { flags };
    (void)ioctl(fd, HOA_DMA_BUF_IOCTL_SYNC, &s);
}

static void proxy_free_mem(const void *this_ptr, const BufferHandle *handle)
{
    BufferVdiProxy *p = (BufferVdiProxy *)this_ptr;
    if (!p || !handle)
        return;
    meta_clear_handle(p, handle);
    CxxVdiBase *inner = p->inner;
    if (!inner && handle_owned_by_this_pid(handle)) {
        hoa_buf_warm_musl_tls();
        inner = ensure_inner_loaded(p);
    }
    if (!inner) {
        /* MapperService::FreeMem transfers ownership via NativeBuffer::Move()
         * and expects VDI FreeMem to unmap, close every DMA-BUF/metadata fd,
         * and free(handle) (matching liboniro_buffer_vdi.z.so::FreeMem). */
        BufferHandle *mh = (BufferHandle *)handle;
        if (mh->virAddr) {
            size_t sz = dmabuf_effective_map_size(mh);
            if (sz > 0)
                munmap(mh->virAddr, sz);
            mh->virAddr = NULL;
        }
        if (mh->fd >= 0) {
            close(mh->fd);
            mh->fd = -1;
        }
        uint32_t rfds = (mh->reserveFds <= 32u) ? mh->reserveFds : 0u;
        for (uint32_t i = 0; i < rfds; i++) {
            if (mh->reserve[i] >= 0) {
                close(mh->reserve[i]);
                mh->reserve[i] = -1;
            }
        }
        free(mh);
        return;
    }
    hoa_buf_warm_musl_tls();
    pthread_mutex_lock(&g_alloc_call_lock);
    typedef void (*fn_t)(const void *, const BufferHandle *);
    ((fn_t)inner->vptr[3])(inner, handle);
    pthread_mutex_unlock(&g_alloc_call_lock);
}

static void *proxy_mmap(const void *this_ptr, const BufferHandle *handle)
{
    const BufferVdiProxy *p = (const BufferVdiProxy *)this_ptr;
    if (!p || !handle)
        return NULL;
    if (!p->inner) {
        if (handle->virAddr)
            return handle->virAddr;
        size_t sz = dmabuf_effective_map_size(handle);
        if (handle->fd < 0 || sz == 0)
            return NULL;
        void *addr = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, handle->fd, 0);
        if (addr == MAP_FAILED)
            addr = mmap(NULL, sz, PROT_READ, MAP_SHARED, handle->fd, 0);
        if (addr == MAP_FAILED)
            return NULL;
        dmabuf_sync_fd(handle->fd, HOA_DMA_BUF_SYNC_START | HOA_DMA_BUF_SYNC_RW);
        ((BufferHandle *)handle)->virAddr = addr;
        return addr;
    }
    typedef void *(*fn_t)(const void *, const BufferHandle *);
    return ((fn_t)p->inner->vptr[4])(p->inner, handle);
}

static int32_t proxy_unmap(const void *this_ptr, const BufferHandle *handle)
{
    const BufferVdiProxy *p = (const BufferVdiProxy *)this_ptr;
    if (!p || !handle)
        return DISPLAY_FAILURE;
    if (!p->inner) {
        if (handle->virAddr) {
            dmabuf_sync_fd(handle->fd, HOA_DMA_BUF_SYNC_END | HOA_DMA_BUF_SYNC_RW);
            size_t sz = dmabuf_effective_map_size(handle);
            if (sz > 0)
                munmap(handle->virAddr, sz);
            ((BufferHandle *)handle)->virAddr = NULL;
        }
        return DISPLAY_SUCCESS;
    }
    typedef int32_t (*fn_t)(const void *, const BufferHandle *);
    return ((fn_t)p->inner->vptr[5])(p->inner, handle);
}

static int32_t proxy_flush_cache(const void *this_ptr, const BufferHandle *handle)
{
    const BufferVdiProxy *p = (const BufferVdiProxy *)this_ptr;
    if (!p || !handle)
        return DISPLAY_FAILURE;
    if (!p->inner) {
        dmabuf_sync_fd(handle->fd, HOA_DMA_BUF_SYNC_END | HOA_DMA_BUF_SYNC_RW);
        return DISPLAY_SUCCESS;
    }
    typedef int32_t (*fn_t)(const void *, const BufferHandle *);
    return ((fn_t)p->inner->vptr[6])(p->inner, handle);
}

static int32_t proxy_invalidate_cache(const void *this_ptr, const BufferHandle *handle)
{
    const BufferVdiProxy *p = (const BufferVdiProxy *)this_ptr;
    if (!p || !handle)
        return DISPLAY_FAILURE;
    if (!p->inner) {
        dmabuf_sync_fd(handle->fd, HOA_DMA_BUF_SYNC_START | HOA_DMA_BUF_SYNC_RW);
        return DISPLAY_SUCCESS;
    }
    typedef int32_t (*fn_t)(const void *, const BufferHandle *);
    return ((fn_t)p->inner->vptr[7])(p->inner, handle);
}

static int32_t proxy_is_supported_alloc(const void *this_ptr, const ohos_vec_t *infos,
                                        ohos_bitvec_t *supporteds)
{
    BufferVdiProxy *p = (BufferVdiProxy *)this_ptr;
    hoa_buf_warm_musl_tls();
    pthread_mutex_lock(&g_alloc_call_lock);
    CxxVdiBase *inner = ensure_inner_loaded(p);
    if (!inner) {
        pthread_mutex_unlock(&g_alloc_call_lock);
        return DISPLAY_FAILURE;
    }
    typedef int32_t (*fn_t)(const void *, const ohos_vec_t *, ohos_bitvec_t *);
    int32_t rc = ((fn_t)inner->vptr[8])(inner, infos, supporteds);
    pthread_mutex_unlock(&g_alloc_call_lock);
    return rc;
}

static int32_t proxy_register_buffer(void *this_ptr, const BufferHandle *handle)
{
    BufferVdiProxy *p = (BufferVdiProxy *)this_ptr;
    if (!handle || handle->fd < 0)
        return DISPLAY_NULL_PTR;
    if (p && p->inner) {
        typedef int32_t (*fn_t)(void *, const BufferHandle *);
        int32_t rc = ((fn_t)p->inner->vptr[9])(p->inner, handle);
        if (rc != DISPLAY_NOT_SUPPORT)
            return rc;
    }
    return DISPLAY_SUCCESS;
}

static int32_t proxy_set_metadata(void *this_ptr, const BufferHandle *handle,
                                  uint32_t key, const ohos_vec_t *value)
{
    BufferVdiProxy *p = (BufferVdiProxy *)this_ptr;
    if (!p || !value)
        return DISPLAY_NULL_PTR;
    if (p->inner) {
        typedef int32_t (*fn_t)(void *, const BufferHandle *, uint32_t, const ohos_vec_t *);
        int32_t rc = ((fn_t)p->inner->vptr[10])(p->inner, handle, key, value);
        if (rc != DISPLAY_NOT_SUPPORT)
            return rc;
    }
    uint64_t dev = 0, ino = 0;
    if (dmabuf_fd_key(handle, &dev, &ino) != 0)
        return DISPLAY_PARAM_ERR;
    size_t len = (value->begin && value->end && value->end >= value->begin)
        ? (size_t)((const uint8_t *)value->end - (const uint8_t *)value->begin) : 0;
    if (len > 65536u)
        return DISPLAY_PARAM_ERR;

    /* Cross-process shared metadata table (/dev/shm/hoa_buf_meta_v1) so
     * SurfaceBuffer metadata (COLORSPACE_INFO, HDR_METADATA_TYPE, HDR static/
     * dynamic/gainmap metadata) set by FileManager/Photos/Camera is visible in
     * video_processing_service, render_service, composer_host & medialibrarydata. */
    HoaShmMetaTable *tbl = (len <= SHM_META_MAX_BYTES) ? get_shm_meta() : NULL;
    if (tbl) {
        shm_meta_acquire(tbl);
        int sslot = -1, sfree = -1, soldest = 0;
        uint64_t soldest_seq = UINT64_MAX;
        for (int i = 0; i < SHM_META_SLOTS; i++) {
            if (tbl->slots[i].used) {
                if (tbl->slots[i].dev == dev && tbl->slots[i].ino == ino &&
                    tbl->slots[i].key == key) {
                    sslot = i;
                    break;
                }
                if (tbl->slots[i].seq < soldest_seq) {
                    soldest_seq = tbl->slots[i].seq;
                    soldest = i;
                }
            } else if (sfree < 0) {
                sfree = i;
            }
        }
        if (sslot < 0)
            sslot = (sfree >= 0) ? sfree : soldest;
        if (len > 0)
            memcpy(tbl->slots[sslot].data, value->begin, len);
        tbl->slots[sslot].dev = dev;
        tbl->slots[sslot].ino = ino;
        tbl->slots[sslot].key = key;
        tbl->slots[sslot].len = (uint32_t)len;
        tbl->slots[sslot].seq = atomic_fetch_add_explicit(&tbl->seq, 1ULL, memory_order_relaxed) + 1ULL;
        tbl->slots[sslot].used = 1u;
        shm_meta_release(tbl);
    }

    meta_acquire(p);
    int slot = -1, free_slot = -1, oldest_slot = 0;
    uint64_t oldest_seq = UINT64_MAX;
    for (int i = 0; i < META_MAX_SLOTS; i++) {
        if (p->meta[i].used) {
            if (p->meta[i].dev == dev && p->meta[i].ino == ino && p->meta[i].key == key) {
                slot = i;
                break;
            }
            if (p->meta[i].seq < oldest_seq) {
                oldest_seq = p->meta[i].seq;
                oldest_slot = i;
            }
        } else if (free_slot < 0) {
            free_slot = i;
        }
    }
    if (slot < 0)
        slot = (free_slot >= 0) ? free_slot : oldest_slot;
    uint8_t *copy = NULL;
    if (len > 0) {
        copy = (uint8_t *)malloc(len);
        if (!copy) {
            meta_release(p);
            return DISPLAY_NOMEM;
        }
        memcpy(copy, value->begin, len);
    }
    free(p->meta[slot].data);
    p->meta[slot].data = copy;
    p->meta[slot].len = len;
    p->meta[slot].used = 1;
    p->meta[slot].seq = ++p->meta_seq;
    p->meta[slot].dev = dev;
    p->meta[slot].ino = ino;
    p->meta[slot].key = key;
    meta_release(p);
    return DISPLAY_SUCCESS;
}

static int32_t proxy_get_metadata(void *this_ptr, const BufferHandle *handle,
                                  uint32_t key, ohos_vec_t *value)
{
    BufferVdiProxy *p = (BufferVdiProxy *)this_ptr;
    if (!p || !value)
        return DISPLAY_NULL_PTR;
    if (p->inner) {
        typedef int32_t (*fn_t)(void *, const BufferHandle *, uint32_t, ohos_vec_t *);
        int32_t rc = ((fn_t)p->inner->vptr[11])(p->inner, handle, key, value);
        if (rc != DISPLAY_NOT_SUPPORT)
            return rc;
    }
    uint64_t dev = 0, ino = 0;
    if (dmabuf_fd_key(handle, &dev, &ino) != 0)
        return DISPLAY_PARAM_ERR;

    HoaShmMetaTable *tbl = get_shm_meta();
    if (tbl) {
        uint8_t tmp[SHM_META_MAX_BYTES];
        uint32_t found_len = 0u;
        bool found = false;
        shm_meta_acquire(tbl);
        for (int i = 0; i < SHM_META_SLOTS; i++) {
            if (tbl->slots[i].used && tbl->slots[i].dev == dev &&
                tbl->slots[i].ino == ino && tbl->slots[i].key == key) {
                found_len = tbl->slots[i].len;
                if (found_len > SHM_META_MAX_BYTES)
                    found_len = SHM_META_MAX_BYTES;
                if (found_len > 0u)
                    memcpy(tmp, tbl->slots[i].data, found_len);
                tbl->slots[i].seq = atomic_fetch_add_explicit(&tbl->seq, 1ULL, memory_order_relaxed) + 1ULL;
                found = true;
                break;
            }
        }
        shm_meta_release(tbl);
        if (found)
            return ohos_vec_assign_pod(value, tmp, found_len, 1);
    }

    meta_acquire(p);
    for (int i = 0; i < META_MAX_SLOTS; i++) {
        if (p->meta[i].used && p->meta[i].dev == dev &&
            p->meta[i].ino == ino && p->meta[i].key == key) {
            int rc = ohos_vec_assign_pod(value, p->meta[i].data, p->meta[i].len, 1);
            p->meta[i].seq = ++p->meta_seq;
            meta_release(p);
            return rc;
        }
    }
    meta_release(p);

    /* Cross-process SDR YUV420 fallback for ATTRKEY_COLORSPACE_INFO (key == 1):
     * liboniro_buffer_vdi.z.so does not persist Gralloc 4 metadata across processes,
     * so medialibrarydata's VpeUtils::GetColorSpaceInfo(srcSb, &info) fails when
     * converting a camera NV21/NV12 DMA-BUF into RGBA_8888 thumbnails (leaving
     * thm size == 0 and brief white screens on instant open). Publish standard
     * 16-byte SDR BT.601 Full-Range CM_ColorSpaceInfo {primaries=BT601_P(2),
     * transfunc=SRGB(2), matrix=BT601_P(2), range=RANGE_FULL(1)} only when unset
     * on semi-planar YUV420 buffers (never alters RGBA UI surfaces). */
    if (key == 1u && handle &&
        (handle->format == PIXEL_FMT_YCRCB_420_SP ||
         handle->format == PIXEL_FMT_YCBCR_420_SP ||
         handle->format == 35 || /* PIXEL_FMT_YCBCR_P010 */
         handle->format == 36    /* PIXEL_FMT_YCRCB_P010 */)) {
        static const uint32_t kDefaultYuvColorSpace[4] = { 2u, 2u, 2u, 1u };
        return ohos_vec_assign_pod(value, kDefaultYuvColorSpace,
                                   sizeof(kDefaultYuvColorSpace), 1);
    }
    return DISPLAY_NOT_SUPPORT;
}

static int32_t proxy_list_metadata_keys(void *this_ptr, const BufferHandle *handle,
                                        ohos_vec_t *keys)
{
    BufferVdiProxy *p = (BufferVdiProxy *)this_ptr;
    if (!p || !keys)
        return DISPLAY_NULL_PTR;
    if (p->inner) {
        typedef int32_t (*fn_t)(void *, const BufferHandle *, ohos_vec_t *);
        int32_t rc = ((fn_t)p->inner->vptr[12])(p->inner, handle, keys);
        if (rc != DISPLAY_NOT_SUPPORT)
            return rc;
    }
    uint64_t dev = 0, ino = 0;
    if (dmabuf_fd_key(handle, &dev, &ino) != 0)
        return DISPLAY_PARAM_ERR;

    uint32_t tmp[META_MAX_SLOTS];
    size_t cnt = 0;
    HoaShmMetaTable *tbl = get_shm_meta();
    if (tbl) {
        shm_meta_acquire(tbl);
        for (int i = 0; i < SHM_META_SLOTS && cnt < META_MAX_SLOTS; i++) {
            if (tbl->slots[i].used && tbl->slots[i].dev == dev && tbl->slots[i].ino == ino)
                tmp[cnt++] = tbl->slots[i].key;
        }
        shm_meta_release(tbl);
    }
    meta_acquire(p);
    for (int i = 0; i < META_MAX_SLOTS && cnt < META_MAX_SLOTS; i++) {
        if (p->meta[i].used && p->meta[i].dev == dev && p->meta[i].ino == ino) {
            bool dup = false;
            for (size_t j = 0; j < cnt; j++) {
                if (tmp[j] == p->meta[i].key) {
                    dup = true;
                    break;
                }
            }
            if (!dup)
                tmp[cnt++] = p->meta[i].key;
        }
    }
    meta_release(p);
    return ohos_vec_assign_pod(keys, tmp, cnt, sizeof(uint32_t));
}

static int32_t proxy_erase_metadata_key(void *this_ptr, const BufferHandle *handle,
                                        uint32_t key)
{
    BufferVdiProxy *p = (BufferVdiProxy *)this_ptr;
    if (!p)
        return DISPLAY_NULL_PTR;
    if (p->inner) {
        typedef int32_t (*fn_t)(void *, const BufferHandle *, uint32_t);
        int32_t rc = ((fn_t)p->inner->vptr[13])(p->inner, handle, key);
        if (rc != DISPLAY_NOT_SUPPORT)
            return rc;
    }
    uint64_t dev = 0, ino = 0;
    if (dmabuf_fd_key(handle, &dev, &ino) != 0)
        return DISPLAY_PARAM_ERR;

    HoaShmMetaTable *tbl = get_shm_meta();
    if (tbl) {
        shm_meta_acquire(tbl);
        for (int i = 0; i < SHM_META_SLOTS; i++) {
            if (tbl->slots[i].used && tbl->slots[i].dev == dev &&
                tbl->slots[i].ino == ino && tbl->slots[i].key == key) {
                tbl->slots[i].used = 0u;
                tbl->slots[i].len = 0u;
                break;
            }
        }
        shm_meta_release(tbl);
    }

    meta_acquire(p);
    for (int i = 0; i < META_MAX_SLOTS; i++) {
        if (p->meta[i].used && p->meta[i].dev == dev &&
            p->meta[i].ino == ino && p->meta[i].key == key) {
            free(p->meta[i].data);
            p->meta[i].data = NULL;
            p->meta[i].len = 0;
            p->meta[i].used = 0;
            break;
        }
    }
    meta_release(p);
    return DISPLAY_SUCCESS;
}

/* ---- Slots 14..16: Commercial ALN-AL00 v1.2/v1.3 extensions ---- */

/* HMOS 7 / OpenHarmony V1_2::ImagePlane is 16 bytes (verified vs
 * libdisplay_buffer_stub_1.2.z.so ImageLayoutBlockMarshalling, libsurface.z.so
 * SurfaceBufferImpl::GetPlanesInfo, and libimage_utils.z.so GetYuvInfoFromDmaBuffer):
 *   +0x00 uint32_t offset
 *   +0x04 uint32_t columnStride (pixel stride: 1 for Y, 2 for semi-planar UV)
 *   +0x08 uint32_t rowStride    (byte stride per row)
 *   +0x0c uint32_t size         (0 / reserved)
 * For NV21 (PIXEL_FMT_YCRCB_420_SP=25), GetYuvInfoFromDmaBuffer indexes planes[2]
 * (V plane) while NV12 (PIXEL_FMT_YCBCR_420_SP=24) indexes planes[1] (U plane),
 * so semi-planar YUV420 MUST publish all 3 (Y, U, V) 16-byte planes. */
typedef struct {
    uint32_t offset;
    uint32_t columnStride;
    uint32_t rowStride;
    uint32_t size;
} HoaImagePlaneV12;

_Static_assert(sizeof(HoaImagePlaneV12) == 16, "HMOS 7 V1_2::ImagePlane must be 16 bytes");

static int32_t proxy_get_image_layout(const void *this_ptr, const BufferHandle *handle,
                                      ImageLayout *layout)
{
    (void)this_ptr;
    if (!handle || !layout)
        return DISPLAY_NULL_PTR;
    layout->pixelFormat = (uint32_t)handle->format;
    uint32_t stride = (handle->stride > 0) ? (uint32_t)handle->stride : (uint32_t)handle->width;
    if (handle->format == PIXEL_FMT_YCRCB_420_SP) {
        uint32_t ah = detect_qti_aligned_height(handle);
        uint32_t uv_off = stride * ah;
        HoaImagePlaneV12 planes[3] = {
            { 0u,          1u, stride, 0u }, /* Y */
            { uv_off + 1u, 2u, stride, 0u }, /* U (Cb) */
            { uv_off,      2u, stride, 0u }, /* V (Cr) */
        };
        return ohos_vec_assign_pod(&layout->planes, planes, 3, sizeof(HoaImagePlaneV12));
    }
    if (handle->format == PIXEL_FMT_YCBCR_420_SP) {
        uint32_t ah = detect_qti_aligned_height(handle);
        uint32_t uv_off = stride * ah;
        HoaImagePlaneV12 planes[3] = {
            { 0u,          1u, stride, 0u }, /* Y */
            { uv_off,      2u, stride, 0u }, /* U (Cb) */
            { uv_off + 1u, 2u, stride, 0u }, /* V (Cr) */
        };
        return ohos_vec_assign_pod(&layout->planes, planes, 3, sizeof(HoaImagePlaneV12));
    }
    if (handle->format == 35 || handle->format == 36) { /* P010: YCBCR_P010 / YCRCB_P010 */
        uint32_t ah = detect_qti_aligned_height(handle);
        uint32_t uv_off = stride * ah;
        uint32_t u_off = (handle->format == 35) ? uv_off : (uv_off + 2u);
        uint32_t v_off = (handle->format == 35) ? (uv_off + 2u) : uv_off;
        HoaImagePlaneV12 planes[3] = {
            { 0u,    2u, stride, 0u }, /* Y (16-bit container) */
            { u_off, 4u, stride, 0u }, /* U (Cb) */
            { v_off, 4u, stride, 0u }, /* V (Cr) */
        };
        return ohos_vec_assign_pod(&layout->planes, planes, 3, sizeof(HoaImagePlaneV12));
    }
    uint32_t col_stride = (handle->format == HOA_PIXEL_FMT_RGBA16_FLOAT) ? 8u : 4u;
    HoaImagePlaneV12 plane = { 0u, col_stride, stride, 0u };
    return ohos_vec_assign_pod(&layout->planes, &plane, 1, sizeof(HoaImagePlaneV12));
}

static int32_t proxy_is_support_alloc_passthrough(const void *this_ptr,
                                                  const AllocInfo *info)
{
    (void)this_ptr;
    (void)info;
    return NOT_SUPPORT;
}

static int32_t proxy_realloc_mem(const void *this_ptr, const AllocInfo *info,
                                 const BufferHandle *in_handle,
                                 BufferHandle **out_handle)
{
    (void)this_ptr;
    (void)info;
    (void)in_handle;
    if (out_handle)
        *out_handle = NULL;
    return NOT_SUPPORT;
}

static const void *const g_hmos6_buffer_vtable[17] = {
    (const void *)proxy_d1,
    (const void *)proxy_d0,
    (const void *)proxy_alloc_mem,
    (const void *)proxy_free_mem,
    (const void *)proxy_mmap,
    (const void *)proxy_unmap,
    (const void *)proxy_flush_cache,
    (const void *)proxy_invalidate_cache,
    (const void *)proxy_is_supported_alloc,
    (const void *)proxy_register_buffer,
    (const void *)proxy_set_metadata,
    (const void *)proxy_get_metadata,
    (const void *)proxy_list_metadata_keys,
    (const void *)proxy_erase_metadata_key,
    (const void *)proxy_get_image_layout,
    (const void *)proxy_is_support_alloc_passthrough,
    (const void *)proxy_realloc_mem,
};

EXPORT void *CreateDisplayBufferVdi(void)
{
    BufferVdiProxy *p = (BufferVdiProxy *)calloc(1, sizeof(BufferVdiProxy));
    if (!p)
        return NULL;
    p->vptr = g_hmos6_buffer_vtable;
    p->inner = NULL;
    (void)get_shm_meta();
    return p;
}

EXPORT void DestroyDisplayBufferVdi(void *vdi)
{
    if (!vdi)
        return;
    proxy_d0(vdi);
}
