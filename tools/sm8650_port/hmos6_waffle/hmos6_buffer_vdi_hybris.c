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
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define EXPORT __attribute__((visibility("default")))
#define NOT_SUPPORT (-2)
#define HYBRIS_DIR "/chip_prod/lib64/hybris"
#define ONIRO_BUFFER_VDI_PATH HYBRIS_DIR "/liboniro_buffer_vdi.z.so"
#define META_MAX_SLOTS 512

typedef int (*hilog_print_fn)(int type, int level, unsigned int domain,
                              const char *tag, const char *fmt, ...);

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

/* Kernel asm-generic/stat.h ABI for AArch64 (zero libc struct stat mismatch). */
static int dmabuf_fd_key(const BufferHandle *handle, uint64_t *dev, uint64_t *ino)
{
    if (!handle || handle->fd < 0)
        return -1;
#if defined(__aarch64__) && defined(__linux__)
    struct {
        uint64_t st_dev;
        uint64_t st_ino;
        uint64_t pad[14];
    } st;
    memset(&st, 0, sizeof(st));
    register long x8 __asm__("x8") = 80; /* __NR_fstat on arm64 */
    register long x0 __asm__("x0") = (long)handle->fd;
    register long x1 __asm__("x1") = (long)&st;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    if (x0 == 0 && (st.st_dev != 0 || st.st_ino != 0)) {
        *dev = st.st_dev;
        *ino = st.st_ino;
        return 0;
    }
#endif
    *dev = ((uint64_t)(uint32_t)handle->width << 32) | (uint32_t)handle->height;
    *ino = ((uint64_t)(uint32_t)handle->fd << 32) | (uint32_t)handle->size;
    return 0;
}

static void meta_clear_handle(BufferVdiProxy *p, const BufferHandle *handle)
{
    uint64_t dev = 0, ino = 0;
    if (!p || dmabuf_fd_key(handle, &dev, &ino) != 0)
        return;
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
static void *g_backend_lib = NULL;
static void *(*g_create_inner)(void) = NULL;
static void (*g_destroy_inner)(void *) = NULL;

static void init_backend_once(void)
{
    ensure_hybris_env();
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

static inline uint32_t align_up(uint32_t v, uint32_t a)
{
    return (v + a - 1u) & ~(a - 1u);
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

static int32_t proxy_alloc_mem(const void *this_ptr, const AllocInfo *info,
                               BufferHandle **handle)
{
    const BufferVdiProxy *p = (const BufferVdiProxy *)this_ptr;
    if (!p || !p->inner)
        return DISPLAY_FAILURE;
    typedef int32_t (*fn_t)(const void *, const AllocInfo *, BufferHandle **);
    return ((fn_t)p->inner->vptr[2])(p->inner, info, handle);
}

static void proxy_free_mem(const void *this_ptr, const BufferHandle *handle)
{
    BufferVdiProxy *p = (BufferVdiProxy *)this_ptr;
    if (!p || !p->inner)
        return;
    meta_clear_handle(p, handle);
    typedef void (*fn_t)(const void *, const BufferHandle *);
    ((fn_t)p->inner->vptr[3])(p->inner, handle);
}

static void *proxy_mmap(const void *this_ptr, const BufferHandle *handle)
{
    const BufferVdiProxy *p = (const BufferVdiProxy *)this_ptr;
    if (!p || !p->inner)
        return NULL;
    typedef void *(*fn_t)(const void *, const BufferHandle *);
    return ((fn_t)p->inner->vptr[4])(p->inner, handle);
}

static int32_t proxy_unmap(const void *this_ptr, const BufferHandle *handle)
{
    const BufferVdiProxy *p = (const BufferVdiProxy *)this_ptr;
    if (!p || !p->inner)
        return DISPLAY_FAILURE;
    typedef int32_t (*fn_t)(const void *, const BufferHandle *);
    return ((fn_t)p->inner->vptr[5])(p->inner, handle);
}

static int32_t proxy_flush_cache(const void *this_ptr, const BufferHandle *handle)
{
    const BufferVdiProxy *p = (const BufferVdiProxy *)this_ptr;
    if (!p || !p->inner)
        return DISPLAY_FAILURE;
    typedef int32_t (*fn_t)(const void *, const BufferHandle *);
    return ((fn_t)p->inner->vptr[6])(p->inner, handle);
}

static int32_t proxy_invalidate_cache(const void *this_ptr, const BufferHandle *handle)
{
    const BufferVdiProxy *p = (const BufferVdiProxy *)this_ptr;
    if (!p || !p->inner)
        return DISPLAY_FAILURE;
    typedef int32_t (*fn_t)(const void *, const BufferHandle *);
    return ((fn_t)p->inner->vptr[7])(p->inner, handle);
}

static int32_t proxy_is_supported_alloc(const void *this_ptr, const ohos_vec_t *infos,
                                        ohos_bitvec_t *supporteds)
{
    const BufferVdiProxy *p = (const BufferVdiProxy *)this_ptr;
    if (!p || !p->inner)
        return DISPLAY_FAILURE;
    typedef int32_t (*fn_t)(const void *, const ohos_vec_t *, ohos_bitvec_t *);
    return ((fn_t)p->inner->vptr[8])(p->inner, infos, supporteds);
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
    meta_acquire(p);
    for (int i = 0; i < META_MAX_SLOTS; i++) {
        if (p->meta[i].used && p->meta[i].dev == dev && p->meta[i].ino == ino)
            tmp[cnt++] = p->meta[i].key;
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

static int32_t proxy_get_image_layout(const void *this_ptr, const BufferHandle *handle,
                                      ImageLayout *layout)
{
    (void)this_ptr;
    if (!handle || !layout)
        return DISPLAY_NULL_PTR;
    layout->pixelFormat = (uint32_t)handle->format;
    if (handle->format == PIXEL_FMT_YCBCR_420_SP ||
        handle->format == PIXEL_FMT_YCRCB_420_SP) {
        uint32_t ah = align_up((uint32_t)handle->height, 2u);
        ImagePlane planes[2] = {
            { 0u, (uint32_t)handle->stride, ah },
            { (uint32_t)handle->stride * ah, (uint32_t)handle->stride, ah / 2u }
        };
        return ohos_vec_assign_pod(&layout->planes, planes, 2, sizeof(ImagePlane));
    }
    ImagePlane plane = { 0u, (uint32_t)handle->stride, (uint32_t)handle->height };
    return ohos_vec_assign_pod(&layout->planes, &plane, 1, sizeof(ImagePlane));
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
    pthread_once(&g_once, init_backend_once);
    if (!g_create_inner)
        return NULL;
    CxxVdiBase *inner = (CxxVdiBase *)g_create_inner();
    if (!inner)
        return NULL;
    BufferVdiProxy *p = (BufferVdiProxy *)calloc(1, sizeof(BufferVdiProxy));
    if (!p) {
        if (g_destroy_inner)
            g_destroy_inner(inner);
        return NULL;
    }
    p->vptr = g_hmos6_buffer_vtable;
    p->inner = inner;
    return p;
}

EXPORT void DestroyDisplayBufferVdi(void *vdi)
{
    if (!vdi)
        return;
    proxy_d0(vdi);
}
