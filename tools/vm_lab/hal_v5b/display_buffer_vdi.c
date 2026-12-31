/* ADR-001-V5b open-source portable Display Buffer VDI (libdisplay_buffer_vdi_impl.z.so).
 *
 * Implements the exact 17-slot OpenHarmony 6.0 IDisplayBufferVdi C++ vtable
 * (verified against L53 liballocator_service_1.0.z.so & libmapper_service_1.0.z.so):
 *   - Primary allocation:  /dev/dma_heap/system (O_RDONLY + DMA_HEAP_IOCTL_ALLOC 0x4800)
 *   - Secondary fallback:  /dev/dri/card0 (CREATE_DUMB 0x64b2 + PRIME_HANDLE_TO_FD 0x642d)
 *   Both paths operate 100% within unmodified commercial SELinux enforcing=1.
 */
#define _GNU_SOURCE
#include "ohos_cxx_abi.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

typedef int (*hilog_print_fn)(int type, int level, unsigned int domain,
                              const char *tag, const char *fmt, ...);
static void vdi_log(const char *fmt, int a, int b, int c)
{
    static hilog_print_fn fn = NULL;
    static int resolved = 0;
    if (!resolved) {
        fn = (hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");
        resolved = 1;
    }
    if (fn) fn(3 /*LOG_CORE*/, 4 /*LOG_INFO*/, 0xD002515u, "HOA_V5B_BUF", fmt, a, b, c);
}

#define NOT_SUPPORT (-2)
#define MAX_BUFFER_BYTES (128u * 1024u * 1024u)

/* Linux UAPI ioctls (zero host header dependency). */
struct hoa_dma_heap_allocation_data {
    uint64_t len;
    uint32_t fd;
    uint32_t fd_flags;
    uint64_t heap_flags;
};
#define HOA_DMA_HEAP_IOCTL_ALLOC 0xC0184800UL

struct hoa_dma_buf_sync {
    uint64_t flags;
};
#define HOA_DMA_BUF_IOCTL_SYNC   0x40086200UL
#define HOA_DMA_BUF_SYNC_READ    (1ULL << 0)
#define HOA_DMA_BUF_SYNC_WRITE   (2ULL << 0)
#define HOA_DMA_BUF_SYNC_RW      (HOA_DMA_BUF_SYNC_READ | HOA_DMA_BUF_SYNC_WRITE)
#define HOA_DMA_BUF_SYNC_START   (0ULL << 2)
#define HOA_DMA_BUF_SYNC_END     (1ULL << 2)

struct hoa_drm_mode_create_dumb {
    uint32_t height;
    uint32_t width;
    uint32_t bpp;
    uint32_t flags;
    uint32_t handle;
    uint32_t pitch;
    uint64_t size;
};
struct hoa_drm_prime_handle {
    uint32_t handle;
    uint32_t flags;
    int32_t fd;
};
struct hoa_drm_mode_destroy_dumb {
    uint32_t handle;
};
#define HOA_DRM_IOCTL_MODE_CREATE_DUMB  0xC02064B2UL
#define HOA_DRM_IOCTL_PRIME_HANDLE_TO_FD 0xC00C642DUL
#define HOA_DRM_IOCTL_MODE_DESTROY_DUMB 0xC00464B4UL

/* Bounded per-process in-memory metadata store keyed by (dev, ino, key). */
#define META_MAX_SLOTS 256
typedef struct {
    int used;
    uint64_t dev;
    uint64_t ino;
    uint32_t key;
    uint8_t *data;
    size_t len;
} MetaEntry;

typedef struct {
    const void *const *vptr;
    pthread_mutex_t lock;
    int heap_fd;
    int drm_fd;
    MetaEntry meta[META_MAX_SLOTS];
} BufferVdiObj;

static uint32_t align_up(uint32_t v, uint32_t a)
{
    return (v + a - 1u) & ~(a - 1u);
}

static void calc_geometry(uint32_t width, uint32_t height, uint32_t format,
                          uint32_t expected_size, uint32_t *out_stride,
                          uint32_t *out_size)
{
    uint32_t w = width ? width : 1u;
    uint32_t h = height ? height : 1u;
    uint32_t bpp = 4u;
    int is_yuv420 = 0;

    switch (format) {
    case PIXEL_FMT_RGB_565:
    case PIXEL_FMT_BGR_565:
        bpp = 2u;
        break;
    case PIXEL_FMT_RGB_888:
        bpp = 3u;
        break;
    case PIXEL_FMT_YCBCR_420_SP:
    case PIXEL_FMT_YCRCB_420_SP:
    case PIXEL_FMT_YCBCR_420_P:
    case PIXEL_FMT_YCRCB_420_P:
        bpp = 1u;
        is_yuv420 = 1;
        break;
    default:
        bpp = 4u;
        break;
    }

    uint32_t stride = align_up(w * bpp, 64u);
    uint64_t bytes;
    if (is_yuv420) {
        uint32_t ah = align_up(h, 2u);
        bytes = (uint64_t)stride * (uint64_t)ah * 3ULL / 2ULL;
    } else {
        bytes = (uint64_t)stride * (uint64_t)h;
    }
    if (expected_size > bytes) bytes = expected_size;
    bytes = (bytes + 4095ULL) & ~4095ULL;
    if (bytes < 4096ULL) bytes = 4096ULL;
    if (bytes > MAX_BUFFER_BYTES) bytes = MAX_BUFFER_BYTES;

    *out_stride = stride;
    *out_size = (uint32_t)bytes;
}

static int alloc_via_dma_heap(BufferVdiObj *self, uint32_t size)
{
    pthread_mutex_lock(&self->lock);
    if (self->heap_fd < 0) {
        /* Unmodified SELinux allows allocator_host: dev_dma_heap_file (ioctl read open). */
        self->heap_fd = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
    }
    int hfd = self->heap_fd;
    pthread_mutex_unlock(&self->lock);
    if (hfd < 0) return -1;

    struct hoa_dma_heap_allocation_data req;
    memset(&req, 0, sizeof(req));
    req.len = (uint64_t)size;
    req.fd_flags = O_RDWR | O_CLOEXEC;
    req.heap_flags = 0;
    if (ioctl(hfd, HOA_DMA_HEAP_IOCTL_ALLOC, &req) != 0) return -1;
    return (int)req.fd;
}

static int alloc_via_drm_prime(BufferVdiObj *self, uint32_t size)
{
    pthread_mutex_lock(&self->lock);
    if (self->drm_fd < 0) {
        self->drm_fd = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    }
    int dfd = self->drm_fd;
    pthread_mutex_unlock(&self->lock);
    if (dfd < 0) return -1;

    uint32_t pages = (size + 4095u) / 4096u;
    struct hoa_drm_mode_create_dumb cd;
    memset(&cd, 0, sizeof(cd));
    cd.width = 1024u;
    cd.height = pages ? pages : 1u;
    cd.bpp = 32u;
    if (ioctl(dfd, HOA_DRM_IOCTL_MODE_CREATE_DUMB, &cd) != 0) return -1;

    struct hoa_drm_prime_handle ph;
    memset(&ph, 0, sizeof(ph));
    ph.handle = cd.handle;
    ph.flags = O_CLOEXEC | O_RDWR;
    ph.fd = -1;
    int rc = ioctl(dfd, HOA_DRM_IOCTL_PRIME_HANDLE_TO_FD, &ph);

    struct hoa_drm_mode_destroy_dumb dd;
    dd.handle = cd.handle;
    (void)ioctl(dfd, HOA_DRM_IOCTL_MODE_DESTROY_DUMB, &dd);

    if (rc != 0 || ph.fd < 0) return -1;
    return ph.fd;
}

/* ---- VTable Slots 0..16 (exact match with L53 IDisplayBufferVdi) ---- */

static void vdi_d1(void *this_ptr)
{
    BufferVdiObj *self = (BufferVdiObj *)this_ptr;
    if (!self) return;
    pthread_mutex_lock(&self->lock);
    for (int i = 0; i < META_MAX_SLOTS; i++) {
        if (self->meta[i].used) {
            free(self->meta[i].data);
            self->meta[i].data = NULL;
            self->meta[i].used = 0;
        }
    }
    if (self->heap_fd >= 0) { close(self->heap_fd); self->heap_fd = -1; }
    if (self->drm_fd >= 0) { close(self->drm_fd); self->drm_fd = -1; }
    pthread_mutex_unlock(&self->lock);
    pthread_mutex_destroy(&self->lock);
}

static void vdi_d0(void *this_ptr)
{
    vdi_d1(this_ptr);
    free(this_ptr);
}

static int32_t vdi_alloc_mem(const void *this_ptr, const AllocInfo *info,
                             BufferHandle **out_handle)
{
    BufferVdiObj *self = (BufferVdiObj *)this_ptr;
    if (!self || !info || !out_handle) return DISPLAY_NULL_PTR;
    *out_handle = NULL;
    if (info->width > 16384u || info->height > 16384u) return DISPLAY_PARAM_ERR;

    uint32_t stride = 0, size = 0;
    calc_geometry(info->width, info->height, info->format, info->expectedSize,
                  &stride, &size);

    int backend = 1;
    int fd = alloc_via_dma_heap(self, size);
    if (fd < 0) {
        backend = 2;
        fd = alloc_via_drm_prime(self, size);
    }
    static uint32_t alloc_ok_cnt = 0;
    static uint32_t alloc_fail_cnt = 0;
    if (fd < 0) {
        if (++alloc_fail_cnt <= 5) {
            vdi_log("AllocMem FAILED w=%{public}d h=%{public}d size=%{public}d",
                    (int)info->width, (int)info->height, (int)size);
        }
        return DISPLAY_NOMEM;
    }
    uint32_t cnt = ++alloc_ok_cnt;
    if (cnt <= 3 || (cnt % 32u) == 0) {
        vdi_log("AllocMem OK count=%{public}d backend=%{public}d size=%{public}d",
                (int)cnt, backend, (int)size);
    }

    BufferHandle *h = (BufferHandle *)calloc(1, sizeof(BufferHandle));
    if (!h) {
        close(fd);
        return DISPLAY_NOMEM;
    }
    h->fd = fd;
    h->width = (int32_t)(info->width ? info->width : 1u);
    h->stride = (int32_t)stride;
    h->height = (int32_t)(info->height ? info->height : 1u);
    h->size = (int32_t)size;
    h->format = (int32_t)info->format;
    h->usage = info->usage;
    h->virAddr = NULL;
    h->phyAddr = 0;
    h->reserveFds = 0;
    h->reserveInts = 0;
    *out_handle = h;
    return DISPLAY_SUCCESS;
}

static void vdi_free_mem(const void *this_ptr, const BufferHandle *handle)
{
    (void)this_ptr;
    if (!handle) return;
    BufferHandle *h = (BufferHandle *)handle;
    if (h->virAddr != NULL && h->size > 0) {
        munmap(h->virAddr, (size_t)h->size);
        h->virAddr = NULL;
    }
    if (h->fd >= 0) {
        close(h->fd);
        h->fd = -1;
    }
    free(h);
}

static void *vdi_mmap(const void *this_ptr, const BufferHandle *handle)
{
    (void)this_ptr;
    if (!handle || handle->fd < 0 || handle->size <= 0) return NULL;
    BufferHandle *h = (BufferHandle *)handle;
    if (h->virAddr != NULL) return h->virAddr;
    void *ptr = mmap(NULL, (size_t)h->size, PROT_READ | PROT_WRITE,
                     MAP_SHARED, h->fd, 0);
    if (ptr == MAP_FAILED) {
        ptr = mmap(NULL, (size_t)h->size, PROT_READ, MAP_SHARED, h->fd, 0);
    }
    if (ptr == MAP_FAILED) return NULL;
    h->virAddr = ptr;
    return ptr;
}

static int32_t vdi_unmap(const void *this_ptr, const BufferHandle *handle)
{
    (void)this_ptr;
    if (!handle) return DISPLAY_NULL_PTR;
    BufferHandle *h = (BufferHandle *)handle;
    if (h->virAddr != NULL && h->size > 0) {
        munmap(h->virAddr, (size_t)h->size);
        h->virAddr = NULL;
    }
    return DISPLAY_SUCCESS;
}

static int32_t vdi_flush_cache(const void *this_ptr, const BufferHandle *handle)
{
    (void)this_ptr;
    if (!handle || handle->fd < 0) return DISPLAY_NULL_PTR;
    struct hoa_dma_buf_sync s = { HOA_DMA_BUF_SYNC_END | HOA_DMA_BUF_SYNC_RW };
    (void)ioctl(handle->fd, HOA_DMA_BUF_IOCTL_SYNC, &s);
    return DISPLAY_SUCCESS;
}

static int32_t vdi_invalidate_cache(const void *this_ptr, const BufferHandle *handle)
{
    (void)this_ptr;
    if (!handle || handle->fd < 0) return DISPLAY_NULL_PTR;
    struct hoa_dma_buf_sync s = { HOA_DMA_BUF_SYNC_START | HOA_DMA_BUF_SYNC_RW };
    (void)ioctl(handle->fd, HOA_DMA_BUF_IOCTL_SYNC, &s);
    return DISPLAY_SUCCESS;
}

static int32_t vdi_is_supported_alloc(const void *this_ptr,
                                      const ohos_vec_t *infos,
                                      ohos_bitvec_t *supporteds)
{
    (void)this_ptr;
    if (!infos || !supporteds) return DISPLAY_NULL_PTR;
    size_t n = 0;
    if (infos->begin && infos->end && infos->end >= infos->begin) {
        n = ((const uint8_t *)infos->end - (const uint8_t *)infos->begin) /
            sizeof(VerifyAllocInfo);
    }
    if (supporteds->begin) {
        _ZdlPv(supporteds->begin);
        supporteds->begin = NULL;
        supporteds->size_bits = 0;
        supporteds->cap_words = 0;
    }
    if (n > 0) {
        size_t words = (n + 63u) / 64u;
        uint64_t *buf = (uint64_t *)_Znwm(words * sizeof(uint64_t));
        if (!buf) return DISPLAY_NOMEM;
        for (size_t i = 0; i < words; i++) buf[i] = ~0ULL;
        supporteds->begin = buf;
        supporteds->size_bits = n;
        supporteds->cap_words = words;
    }
    return DISPLAY_SUCCESS;
}

static int32_t vdi_register_buffer(void *this_ptr, const BufferHandle *handle)
{
    (void)this_ptr;
    return (handle && handle->fd >= 0) ? DISPLAY_SUCCESS : DISPLAY_NULL_PTR;
}

static int fd_key(const BufferHandle *handle, uint64_t *dev, uint64_t *ino)
{
    if (!handle || handle->fd < 0) return -1;
    struct stat st;
    if (fstat(handle->fd, &st) != 0) return -1;
    *dev = (uint64_t)st.st_dev;
    *ino = (uint64_t)st.st_ino;
    return 0;
}

static int32_t vdi_set_metadata(void *this_ptr, const BufferHandle *handle,
                                uint32_t key, const ohos_vec_t *value)
{
    BufferVdiObj *self = (BufferVdiObj *)this_ptr;
    uint64_t dev = 0, ino = 0;
    if (!self || !value || fd_key(handle, &dev, &ino) != 0) return DISPLAY_PARAM_ERR;
    size_t len = (value->begin && value->end && value->end >= value->begin)
        ? (size_t)((const uint8_t *)value->end - (const uint8_t *)value->begin) : 0;

    pthread_mutex_lock(&self->lock);
    int slot = -1, free_slot = -1;
    for (int i = 0; i < META_MAX_SLOTS; i++) {
        if (self->meta[i].used && self->meta[i].dev == dev &&
            self->meta[i].ino == ino && self->meta[i].key == key) {
            slot = i;
            break;
        }
        if (!self->meta[i].used && free_slot < 0) free_slot = i;
    }
    if (slot < 0) slot = free_slot >= 0 ? free_slot : 0;
    free(self->meta[slot].data);
    self->meta[slot].data = NULL;
    self->meta[slot].len = 0;
    if (len > 0) {
        self->meta[slot].data = (uint8_t *)malloc(len);
        if (!self->meta[slot].data) {
            self->meta[slot].used = 0;
            pthread_mutex_unlock(&self->lock);
            return DISPLAY_NOMEM;
        }
        memcpy(self->meta[slot].data, value->begin, len);
        self->meta[slot].len = len;
    }
    self->meta[slot].used = 1;
    self->meta[slot].dev = dev;
    self->meta[slot].ino = ino;
    self->meta[slot].key = key;
    pthread_mutex_unlock(&self->lock);
    return DISPLAY_SUCCESS;
}

static int32_t vdi_get_metadata(void *this_ptr, const BufferHandle *handle,
                                uint32_t key, ohos_vec_t *value)
{
    BufferVdiObj *self = (BufferVdiObj *)this_ptr;
    uint64_t dev = 0, ino = 0;
    if (!self || !value || fd_key(handle, &dev, &ino) != 0) return DISPLAY_PARAM_ERR;

    pthread_mutex_lock(&self->lock);
    for (int i = 0; i < META_MAX_SLOTS; i++) {
        if (self->meta[i].used && self->meta[i].dev == dev &&
            self->meta[i].ino == ino && self->meta[i].key == key) {
            int rc = ohos_vec_assign_pod(value, self->meta[i].data,
                                         self->meta[i].len, 1);
            pthread_mutex_unlock(&self->lock);
            return rc;
        }
    }
    pthread_mutex_unlock(&self->lock);
    return DISPLAY_NOT_SUPPORT;
}

static int32_t vdi_list_metadata_keys(void *this_ptr, const BufferHandle *handle,
                                      ohos_vec_t *keys)
{
    BufferVdiObj *self = (BufferVdiObj *)this_ptr;
    uint64_t dev = 0, ino = 0;
    if (!self || !keys || fd_key(handle, &dev, &ino) != 0) return DISPLAY_PARAM_ERR;

    uint32_t tmp[META_MAX_SLOTS];
    size_t cnt = 0;
    pthread_mutex_lock(&self->lock);
    for (int i = 0; i < META_MAX_SLOTS; i++) {
        if (self->meta[i].used && self->meta[i].dev == dev &&
            self->meta[i].ino == ino) {
            tmp[cnt++] = self->meta[i].key;
        }
    }
    pthread_mutex_unlock(&self->lock);
    return ohos_vec_assign_pod(keys, tmp, cnt, sizeof(uint32_t));
}

static int32_t vdi_erase_metadata_key(void *this_ptr, const BufferHandle *handle,
                                      uint32_t key)
{
    BufferVdiObj *self = (BufferVdiObj *)this_ptr;
    uint64_t dev = 0, ino = 0;
    if (!self || fd_key(handle, &dev, &ino) != 0) return DISPLAY_PARAM_ERR;

    pthread_mutex_lock(&self->lock);
    for (int i = 0; i < META_MAX_SLOTS; i++) {
        if (self->meta[i].used && self->meta[i].dev == dev &&
            self->meta[i].ino == ino && self->meta[i].key == key) {
            free(self->meta[i].data);
            self->meta[i].data = NULL;
            self->meta[i].used = 0;
            pthread_mutex_unlock(&self->lock);
            return DISPLAY_SUCCESS;
        }
    }
    pthread_mutex_unlock(&self->lock);
    return DISPLAY_SUCCESS;
}

static int32_t vdi_get_image_layout(const void *this_ptr, const BufferHandle *handle,
                                    ImageLayout *layout)
{
    (void)this_ptr;
    if (!handle || !layout) return DISPLAY_NULL_PTR;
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

static int32_t vdi_is_support_alloc_passthrough(const void *this_ptr,
                                                const AllocInfo *info)
{
    (void)this_ptr;
    (void)info;
    return NOT_SUPPORT;
}

static int32_t vdi_realloc_mem(const void *this_ptr, const AllocInfo *info,
                               const BufferHandle *in_handle,
                               BufferHandle **out_handle)
{
    (void)this_ptr;
    (void)info;
    (void)in_handle;
    if (out_handle) *out_handle = NULL;
    return NOT_SUPPORT;
}

/* Exact 17-slot vtable layout matching L53 _ZTVN7gralloc20DisplayBufferVdiImplE. */
static const void *const g_buffer_vdi_vtable[17] = {
    (const void *)vdi_d1,                           /* slot 0:  ~D1() */
    (const void *)vdi_d0,                           /* slot 1:  ~D0() */
    (const void *)vdi_alloc_mem,                    /* slot 2:  AllocMem */
    (const void *)vdi_free_mem,                     /* slot 3:  FreeMem */
    (const void *)vdi_mmap,                         /* slot 4:  Mmap */
    (const void *)vdi_unmap,                        /* slot 5:  Unmap */
    (const void *)vdi_flush_cache,                  /* slot 6:  FlushCache */
    (const void *)vdi_invalidate_cache,             /* slot 7:  InvalidateCache */
    (const void *)vdi_is_supported_alloc,           /* slot 8:  IsSupportedAlloc */
    (const void *)vdi_register_buffer,              /* slot 9:  RegisterBuffer */
    (const void *)vdi_set_metadata,                 /* slot 10: SetMetadata */
    (const void *)vdi_get_metadata,                 /* slot 11: GetMetadata */
    (const void *)vdi_list_metadata_keys,           /* slot 12: ListMetadataKeys */
    (const void *)vdi_erase_metadata_key,           /* slot 13: EraseMetadataKey */
    (const void *)vdi_get_image_layout,             /* slot 14: GetImageLayout */
    (const void *)vdi_is_support_alloc_passthrough, /* slot 15: IsSupportAllocPassthrough */
    (const void *)vdi_realloc_mem,                  /* slot 16: ReAllocMem */
};

__attribute__((visibility("default")))
void *CreateDisplayBufferVdi(void)
{
    BufferVdiObj *obj = (BufferVdiObj *)calloc(1, sizeof(BufferVdiObj));
    if (!obj) return NULL;
    obj->vptr = g_buffer_vdi_vtable;
    obj->heap_fd = -1;
    obj->drm_fd = -1;
    pthread_mutex_init(&obj->lock, NULL);
    return obj;
}

__attribute__((visibility("default")))
void DestroyDisplayBufferVdi(void *vdi)
{
    if (!vdi) return;
    vdi_d0(vdi);
}
