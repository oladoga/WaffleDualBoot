/* ADR-002 Step P3-9/P3-12 (v35/v38) — Commercial HarmonyOS 6 OpenMAX IL 1.1.2
 * hardware video decoder/encoder over Qualcomm SM8650 V4L2 M2M.
 * (/hoa_hal/libOMX_Core.z.so -> RO bind onto /vendor/lib64/libOMX_Core.z.so).
 *
 * Commercial libcodec_driver.z.so + libcodec_component_manager_service_4.0.z.so
 * (running inside UHDF codec_host) dlopen libOMX_Core.z.so and invoke the 6 standard
 * OpenMAX IL 1.1.2 core entrypoints:
 *   OMX_Init, OMX_Deinit, OMX_ComponentNameEnum, OMX_GetHandle,
 *   OMX_FreeHandle, OMX_GetRolesOfComponent
 *
 * This native ARM64 OHOS musl library talks directly to Linux V4L2 M2M:
 *   - /dev/video32 decodes AVC, HEVC, VP9 and AV1 into linear NV12.
 *   - /dev/video33 encodes NV12 into AVC or HEVC with CBR/VBR, GOP, profile/level,
 *     dynamic bitrate/framerate and forced-keyframe controls.
 *   - Uses V4L2_MEMORY_DMABUF pools backed by /dev/dma_heap/qcom,system
 *     (fallback /dev/dma_heap/system), satisfying SM8650 msm_vidc's mandatory DMABUF
 *     allocator and strict stride/scanline requirements.
 *   - Converts OHOS SurfaceBuffer DMA-BUF (BufferHandle / DynamicBuffer) or Ashmem
 *     frames at the raw-video port, with DMA_BUF_IOCTL_SYNC around CPU access.
 *
 * Zero commercial bytes. Original open-source implementation.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/videodev2.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <OMX_Component.h>
#include <OMX_Core.h>
#include <OMX_IndexExt.h>
#include <OMX_IVCommon.h>
#include <OMX_Video.h>
#include <OMX_VideoExt.h>
#include <codec_omx_ext.h>

#define EXPORT __attribute__((visibility("default")))

#ifndef V4L2_PIX_FMT_HEVC
#define V4L2_PIX_FMT_HEVC v4l2_fourcc('H', 'E', 'V', 'C')
#endif
#ifndef V4L2_PIX_FMT_VP9
#define V4L2_PIX_FMT_VP9  v4l2_fourcc('V', 'P', '9', '0')
#endif
#ifndef V4L2_PIX_FMT_AV1
#define V4L2_PIX_FMT_AV1  v4l2_fourcc('A', 'V', '1', '0')
#endif
#ifndef V4L2_EVENT_SOURCE_CHANGE
#define V4L2_EVENT_SOURCE_CHANGE 5
#endif
#ifndef V4L2_EVENT_SRC_CH_RESOLUTION
#define V4L2_EVENT_SRC_CH_RESOLUTION (1 << 0)
#endif
#ifndef V4L2_DEC_CMD_STOP
#define V4L2_DEC_CMD_STOP 1
#endif
#ifndef V4L2_ENC_CMD_STOP
#define V4L2_ENC_CMD_STOP 1
#endif

#define VIDC_DEC_DEV "/dev/video32"
#define VIDC_ENC_DEV "/dev/video33"
#define PORT_IN      0u
#define PORT_OUT     1u

#define MAX_OMX_BUFS  32
#define MAX_V4L2_BUFS 32
#define DEFAULT_IN_BUF_COUNT   6
#define DEFAULT_OUT_BUF_COUNT  8
#define DEFAULT_IN_BUF_SIZE    (2u * 1024u * 1024u)
#define DEFAULT_ENC_OUT_BUF_SIZE (2u * 1024u * 1024u)

/* OHOS GraphicPixelFormat / Display pixel format enum */
#define OHOS_PIXEL_FMT_YCBCR_420_SP 24u /* NV12 */
#define OHOS_PIXEL_FMT_YCRCB_420_SP 25u /* NV21 */
#define OHOS_PIXEL_FMT_YCBCR_420_P  20u /* I420 */
#define OHOS_PIXEL_FMT_RGBA_8888    12u

/* Exact OHOS DisplayComposerType.idl HBM_USE_* bits (never set MEM_MMZ/MEM_SHARE/ASSIGN_SIZE/PROTECTED) */
#define HOA_HBM_USE_CPU_READ      (1ULL << 0)
#define HOA_HBM_USE_CPU_WRITE     (1ULL << 1)
#define HOA_HBM_USE_MEM_DMA       (1ULL << 3)
#define HOA_HBM_USE_HW_RENDER     (1ULL << 8)
#define HOA_HBM_USE_HW_TEXTURE    (1ULL << 9)
#define HOA_HBM_USE_HW_COMPOSER   (1ULL << 10)
#define HOA_HBM_USE_VIDEO_ENCODER (1ULL << 14)
#define HOA_HBM_USE_VIDEO_DECODER (1ULL << 15)

/* OHOS BufferHandle & CodecDynaBuffer exact ABI */
typedef struct HoaBufferHandle {
    int32_t  fd;
    int32_t  width;
    int32_t  stride;
    int32_t  height;
    int32_t  size;
    int32_t  format;
    uint64_t usage;
    void    *virAddr;
    uint64_t phyAddr;
    uint32_t reserveFds;
    uint32_t reserveInts;
    int32_t  reserve[0];
} HoaBufferHandle;

typedef struct HoaDynamicBuffer {
    int32_t          type;
    HoaBufferHandle *bufferHandle;
} HoaDynamicBuffer;

/* ---- HiLog helper ---- */

typedef int (*hilog_print_fn)(int type, int level, unsigned int domain,
                              const char *tag, const char *fmt, ...);

static void vdec_log(int level, const char *fmt, ...)
{
    static hilog_print_fn s_hilog = NULL;
    static int s_probed = 0;
    if (!s_probed) {
        s_probed = 1;
        s_hilog = (hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");
    }
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (s_hilog)
        s_hilog(3 /*LOG_CORE*/, level, 0xD002510u, "HOA_VIDC_OMX", "%{public}s", buf);
    else if (level >= 5)
        fprintf(stderr, "[HOA_VIDC_OMX] %s\n", buf);
}

#define VLOGI(...) vdec_log(4, __VA_ARGS__)
#define VLOGW(...) vdec_log(5, __VA_ARGS__)
#define VLOGE(...) vdec_log(6, __VA_ARGS__)

static inline uint32_t align_up(uint32_t v, uint32_t a)
{
    return (v + a - 1u) & ~(a - 1u);
}

/* ---- Supported SM8650 Hardware Codec Registry ---- */

typedef struct CompDesc {
    const char *name;
    const char *role;
    uint32_t    v4l2_fourcc;
    uint32_t    omx_coding;
    bool        encoder;
} CompDesc;

static const CompDesc g_comps[] = {
    { "OMX.qcom.video.decoder.avc",  "video_decoder.avc",  V4L2_PIX_FMT_H264, OMX_VIDEO_CodingAVC, false },
    { "OMX.qcom.video.decoder.hevc", "video_decoder.hevc", V4L2_PIX_FMT_HEVC, CODEC_OMX_VIDEO_CodingHEVC, false },
    { "OMX.qcom.video.decoder.vp9",  "video_decoder.vp9",  V4L2_PIX_FMT_VP9,  CODEC_OMX_VIDEO_CodingVP9, false },
    { "OMX.qcom.video.decoder.av1",  "video_decoder.av1",  V4L2_PIX_FMT_AV1,  OMX_VIDEO_CodingAutoDetect, false },
    { "OMX.qcom.video.encoder.avc",  "video_encoder.avc",  V4L2_PIX_FMT_H264, OMX_VIDEO_CodingAVC, true },
    { "OMX.qcom.video.encoder.hevc", "video_encoder.hevc", V4L2_PIX_FMT_HEVC, CODEC_OMX_VIDEO_CodingHEVC, true },
};

#define NUM_COMPS ((uint32_t)(sizeof(g_comps) / sizeof(g_comps[0])))

/* ---- Per-Component V4L2 + OpenMAX IL State ---- */

typedef struct V4l2BufSlot {
    int      dmabuf_fd;
    void    *va;
    size_t   len;
    bool     queued;
    uint32_t index;
    OMX_BUFFERHEADERTYPE *bound_omx_in; /* for OUTPUT_MPLANE input tracking */
} V4l2BufSlot;

typedef struct OmxBufQueue {
    OMX_BUFFERHEADERTYPE *items[MAX_OMX_BUFS];
    uint32_t head;
    uint32_t tail;
    uint32_t count;
} OmxBufQueue;

static bool q_push(OmxBufQueue *q, OMX_BUFFERHEADERTYPE *h)
{
    if (q->count >= MAX_OMX_BUFS)
        return false;
    q->items[q->tail] = h;
    q->tail = (q->tail + 1u) % MAX_OMX_BUFS;
    q->count++;
    return true;
}

static OMX_BUFFERHEADERTYPE *q_pop(OmxBufQueue *q)
{
    if (q->count == 0)
        return NULL;
    OMX_BUFFERHEADERTYPE *h = q->items[q->head];
    q->head = (q->head + 1u) % MAX_OMX_BUFS;
    q->count--;
    return h;
}

typedef struct VidcComp {
    OMX_COMPONENTTYPE    omx;
    const CompDesc      *desc;
    OMX_CALLBACKTYPE     cb;
    OMX_PTR              app_data;

    pthread_mutex_t      lock;
    pthread_cond_t       cond;
    pthread_t            worker;
    bool                 worker_started;
    bool                 stop_worker;
    int                  wake_pipe[2];

    OMX_STATETYPE        state;
    OMX_STATETYPE        pending_state;
    bool                 port_enabled[2];
    bool                 pending_port_disable[2];
    bool                 pending_port_enable[2];
    uint32_t             out_buf_type; /* CODEC_BUFFER_TYPE_* selected by HDecoder */
    uint32_t             in_buf_type;
    uint32_t             ohos_color_fmt;

    /* Port geometry */
    uint32_t             width;
    uint32_t             height;
    uint32_t             stride;
    uint32_t             slice_height;
    uint32_t             crop_left;
    uint32_t             crop_top;
    uint32_t             crop_w;
    uint32_t             crop_h;
    uint32_t             in_buf_cnt_min;
    uint32_t             in_buf_cnt_actual;
    uint32_t             in_buf_size;
    uint32_t             out_buf_cnt_min;
    uint32_t             out_buf_cnt_actual;
    uint32_t             out_buf_size;
    uint32_t             fps_q16;
    uint32_t             bitrate;
    OMX_VIDEO_CONTROLRATETYPE control_rate;
    uint32_t             gop_size;
    OMX_VIDEO_AVCPROFILETYPE avc_profile;
    OMX_VIDEO_AVCLEVELTYPE   avc_level;
    uint32_t             hevc_profile;
    uint32_t             hevc_level;

    /* OMX buffer headers allocated/used */
    OMX_BUFFERHEADERTYPE *in_hdrs[MAX_OMX_BUFS];
    bool                  in_hdr_owned[MAX_OMX_BUFS];
    uint32_t              in_hdr_cnt;
    OMX_BUFFERHEADERTYPE *out_hdrs[MAX_OMX_BUFS];
    bool                  out_hdr_owned[MAX_OMX_BUFS];
    uint32_t              out_hdr_cnt;

    OmxBufQueue          pending_in;
    OmxBufQueue          pending_out;

    /* V4L2 M2M /dev/video32 + DMA-BUF heap state */
    int                  v4l2_fd;
    int                  heap_fd;
    bool                 v4l2_configured;
    bool                 in_streaming;
    bool                 out_streaming;
    bool                 src_change_pending;
    bool                 eos_sent;
    bool                 eos_signaled;
    bool                 enc_csd_sent;

    uint32_t             v4l2_cap_stride;
    uint32_t             v4l2_cap_scanlines;
    uint32_t             v4l2_cap_sizeimage;
    uint32_t             v4l2_in_stride;
    uint32_t             v4l2_in_scanlines;
    uint32_t             v4l2_in_sizeimage;

    V4l2BufSlot          v4l2_in[MAX_V4L2_BUFS];
    uint32_t             v4l2_in_cnt;
    V4l2BufSlot          v4l2_out[MAX_V4L2_BUFS];
    uint32_t             v4l2_out_cnt;

    uint64_t             frames_in;
    uint64_t             frames_out;
} VidcComp;

static void wake_worker(VidcComp *c)
{
    if (c->wake_pipe[1] >= 0) {
        char b = 1;
        ssize_t r = write(c->wake_pipe[1], &b, 1);
        (void)r;
    }
}

static int xioctl(int fd, unsigned long req, void *arg)
{
    int rc;
    do {
        rc = ioctl(fd, req, arg);
    } while (rc == -1 && errno == EINTR);
    return rc;
}

/* ---- V4L2 M2M /dev/video32 + /dev/dma_heap DMABUF helpers ---- */

static int dma_heap_alloc_fd(VidcComp *c, size_t size)
{
    if (c->heap_fd < 0) {
        c->heap_fd = open("/dev/dma_heap/qcom,system", O_RDONLY | O_CLOEXEC);
        if (c->heap_fd < 0)
            c->heap_fd = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
        if (c->heap_fd < 0) {
            VLOGE("open(/dev/dma_heap/*system) failed errno=%d", errno);
            return -1;
        }
    }
    struct dma_heap_allocation_data alloc;
    memset(&alloc, 0, sizeof(alloc));
    alloc.len      = (uint64_t)align_up((uint32_t)size, 4096u);
    alloc.fd_flags = O_RDWR | O_CLOEXEC;
    if (xioctl(c->heap_fd, DMA_HEAP_IOCTL_ALLOC, &alloc) < 0) {
        VLOGE("DMA_HEAP_IOCTL_ALLOC(len=%llu) failed errno=%d",
              (unsigned long long)alloc.len, errno);
        return -1;
    }
    return (int)alloc.fd;
}

static void v4l2_unmap_pool(V4l2BufSlot *slots, uint32_t *cnt)
{
    for (uint32_t i = 0; i < *cnt; i++) {
        if (slots[i].va && slots[i].va != MAP_FAILED && slots[i].len > 0)
            munmap(slots[i].va, slots[i].len);
        if (slots[i].dmabuf_fd >= 0)
            close(slots[i].dmabuf_fd);
        slots[i].dmabuf_fd = -1;
        slots[i].va = NULL;
        slots[i].len = 0;
        slots[i].queued = false;
        slots[i].bound_omx_in = NULL;
    }
    *cnt = 0;
}

static bool v4l2_setup_port_pool(VidcComp *c, uint32_t v4l2_type, uint32_t req_cnt,
                                 uint32_t buf_size, V4l2BufSlot *slots, uint32_t *out_cnt)
{
    struct v4l2_requestbuffers req;
    memset(&req, 0, sizeof(req));
    req.count  = req_cnt;
    req.type   = v4l2_type;
    req.memory = V4L2_MEMORY_DMABUF;
    if (xioctl(c->v4l2_fd, VIDIOC_REQBUFS, &req) < 0) {
        VLOGE("VIDIOC_REQBUFS(type=%u, cnt=%u, DMABUF) failed errno=%d", v4l2_type, req_cnt, errno);
        return false;
    }
    if (req.count == 0) {
        VLOGE("VIDIOC_REQBUFS(type=%u) returned 0 buffers", v4l2_type);
        return false;
    }
    if (req.count > MAX_V4L2_BUFS)
        req.count = MAX_V4L2_BUFS;

    size_t alloc_len = align_up(buf_size ? buf_size : 65536u, 4096u);
    for (uint32_t i = 0; i < req.count; i++) {
        int dfd = dma_heap_alloc_fd(c, alloc_len);
        if (dfd < 0) {
            v4l2_unmap_pool(slots, out_cnt);
            return false;
        }
        void *va = mmap(NULL, alloc_len, PROT_READ | PROT_WRITE, MAP_SHARED, dfd, 0);
        if (va == MAP_FAILED) {
            VLOGE("mmap(dmabuf fd=%d len=%zu) failed errno=%d", dfd, alloc_len, errno);
            close(dfd);
            v4l2_unmap_pool(slots, out_cnt);
            return false;
        }
        slots[i].dmabuf_fd    = dfd;
        slots[i].va           = va;
        slots[i].len          = alloc_len;
        slots[i].queued       = false;
        slots[i].index        = i;
        slots[i].bound_omx_in = NULL;
        *out_cnt = i + 1u;
    }
    return true;
}

static bool v4l2_queue_capture_slot(VidcComp *c, uint32_t idx)
{
    if (idx >= c->v4l2_out_cnt || c->v4l2_out[idx].queued)
        return true;
    struct v4l2_buffer vb;
    struct v4l2_plane planes[1];
    memset(&vb, 0, sizeof(vb));
    memset(planes, 0, sizeof(planes));
    vb.type             = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    vb.memory           = V4L2_MEMORY_DMABUF;
    vb.index            = idx;
    vb.length           = 1;
    vb.m.planes         = planes;
    planes[0].m.fd      = c->v4l2_out[idx].dmabuf_fd;
    planes[0].length    = (uint32_t)c->v4l2_out[idx].len;
    planes[0].bytesused = 0;
    if (xioctl(c->v4l2_fd, VIDIOC_QBUF, &vb) < 0) {
        VLOGE("VIDIOC_QBUF(CAPTURE DMABUF idx=%u fd=%d len=%zu) failed errno=%d",
              idx, c->v4l2_out[idx].dmabuf_fd, c->v4l2_out[idx].len, errno);
        return false;
    }
    c->v4l2_out[idx].queued = true;
    return true;
}

static void v4l2_refresh_capture_geometry(VidcComp *c)
{
    struct v4l2_format fmt;
    memset(&fmt, 0, sizeof(fmt));
    fmt.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    if (xioctl(c->v4l2_fd, VIDIOC_G_FMT, &fmt) == 0) {
        uint32_t bpl = fmt.fmt.pix_mp.plane_fmt[0].bytesperline;
        uint32_t scl = fmt.fmt.pix_mp.height;
        uint32_t sz  = fmt.fmt.pix_mp.plane_fmt[0].sizeimage;
        c->v4l2_cap_stride    = bpl ? bpl : align_up(c->width, 128);
        c->v4l2_cap_scanlines = scl ? scl : align_up(c->height, 32);
        c->v4l2_cap_sizeimage = sz ? sz : (c->v4l2_cap_stride * c->v4l2_cap_scanlines * 3u / 2u);
    }

    struct v4l2_selection sel;
    memset(&sel, 0, sizeof(sel));
    sel.type   = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    sel.target = V4L2_SEL_TGT_COMPOSE;
    if (xioctl(c->v4l2_fd, VIDIOC_G_SELECTION, &sel) == 0 && sel.r.width > 0 && sel.r.height > 0) {
        c->crop_left = (uint32_t)sel.r.left;
        c->crop_top  = (uint32_t)sel.r.top;
        c->crop_w    = sel.r.width;
        c->crop_h    = sel.r.height;
        c->width     = sel.r.width;
        c->height    = sel.r.height;
    }
    c->stride       = align_up(c->width, 64);
    c->slice_height = c->height;
    c->out_buf_size = c->stride * c->slice_height * 3u / 2u;

    struct v4l2_control ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    ctrl.id = V4L2_CID_MIN_BUFFERS_FOR_CAPTURE;
    if (xioctl(c->v4l2_fd, VIDIOC_G_CTRL, &ctrl) == 0 && ctrl.value > 0) {
        uint32_t mc = (uint32_t)ctrl.value;
        if (mc < 4) mc = 4;
        if (mc > 20) mc = 20;
        c->out_buf_cnt_min = mc;
        if (c->out_buf_cnt_actual < mc + 2u)
            c->out_buf_cnt_actual = mc + 2u;
    }
}

static bool v4l2_start_capture_pool(VidcComp *c)
{
    if (c->out_streaming) {
        uint32_t t = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        xioctl(c->v4l2_fd, VIDIOC_STREAMOFF, &t);
        c->out_streaming = false;
    }
    if (c->v4l2_out_cnt > 0) {
        v4l2_unmap_pool(c->v4l2_out, &c->v4l2_out_cnt);
        struct v4l2_requestbuffers z;
        memset(&z, 0, sizeof(z));
        z.count = 0;
        z.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        z.memory = V4L2_MEMORY_DMABUF;
        xioctl(c->v4l2_fd, VIDIOC_REQBUFS, &z);
    }

    struct v4l2_format out_fmt;
    memset(&out_fmt, 0, sizeof(out_fmt));
    out_fmt.type                   = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    out_fmt.fmt.pix_mp.width       = c->width;
    out_fmt.fmt.pix_mp.height      = c->height;
    out_fmt.fmt.pix_mp.pixelformat = V4L2_PIX_FMT_NV12;
    out_fmt.fmt.pix_mp.num_planes  = 1;
    out_fmt.fmt.pix_mp.field       = V4L2_FIELD_NONE;
    if (xioctl(c->v4l2_fd, VIDIOC_S_FMT, &out_fmt) < 0) {
        VLOGE("VIDIOC_S_FMT(CAPTURE NV12) failed errno=%d", errno);
        return false;
    }
    v4l2_refresh_capture_geometry(c);

    uint32_t want = c->out_buf_cnt_actual;
    if (want < 8) want = 8;
    if (want > 24) want = 24;
    if (!v4l2_setup_port_pool(c, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, want,
                              c->v4l2_cap_sizeimage, c->v4l2_out, &c->v4l2_out_cnt))
        return false;

    for (uint32_t i = 0; i < c->v4l2_out_cnt; i++) {
        if (!v4l2_queue_capture_slot(c, i))
            return false;
    }

    uint32_t t = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    if (xioctl(c->v4l2_fd, VIDIOC_STREAMON, &t) < 0) {
        VLOGE("VIDIOC_STREAMON(CAPTURE) failed errno=%d", errno);
        return false;
    }
    c->out_streaming = true;
    VLOGI("msm_vidc CAPTURE streaming: %ux%u (vidc_stride=%u scanlines=%u bufs=%u)",
          c->crop_w, c->crop_h, c->v4l2_cap_stride, c->v4l2_cap_scanlines, c->v4l2_out_cnt);
    return true;
}

static bool v4l2_open_and_configure_decoder(VidcComp *c)
{
    if (c->v4l2_configured && c->v4l2_fd >= 0)
        return true;

    if (c->v4l2_fd < 0) {
        c->v4l2_fd = open(VIDC_DEC_DEV, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (c->v4l2_fd < 0) {
            VLOGE("open(%s) failed errno=%d", VIDC_DEC_DEV, errno);
            return false;
        }
    }

    /* Subscribe to resolution-change and EOS events */
    struct v4l2_event_subscription sub;
    memset(&sub, 0, sizeof(sub));
    sub.type = V4L2_EVENT_SOURCE_CHANGE;
    xioctl(c->v4l2_fd, VIDIOC_SUBSCRIBE_EVENT, &sub);
    memset(&sub, 0, sizeof(sub));
    sub.type = V4L2_EVENT_EOS;
    xioctl(c->v4l2_fd, VIDIOC_SUBSCRIBE_EVENT, &sub);

    /* Configure OUTPUT_MPLANE (compressed bitstream input) */
    struct v4l2_format in_fmt;
    memset(&in_fmt, 0, sizeof(in_fmt));
    in_fmt.type                           = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
    in_fmt.fmt.pix_mp.width               = c->width;
    in_fmt.fmt.pix_mp.height              = c->height;
    in_fmt.fmt.pix_mp.pixelformat         = c->desc->v4l2_fourcc;
    in_fmt.fmt.pix_mp.num_planes          = 1;
    in_fmt.fmt.pix_mp.plane_fmt[0].sizeimage = c->in_buf_size;
    if (xioctl(c->v4l2_fd, VIDIOC_S_FMT, &in_fmt) < 0) {
        VLOGE("VIDIOC_S_FMT(OUTPUT 0x%x %ux%u) failed errno=%d",
              c->desc->v4l2_fourcc, c->width, c->height, errno);
        return false;
    }

    /* Configure initial CAPTURE_MPLANE (linear NV12 output) */
    struct v4l2_format out_fmt;
    memset(&out_fmt, 0, sizeof(out_fmt));
    out_fmt.type                   = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    out_fmt.fmt.pix_mp.width       = c->width;
    out_fmt.fmt.pix_mp.height      = c->height;
    out_fmt.fmt.pix_mp.pixelformat = V4L2_PIX_FMT_NV12;
    out_fmt.fmt.pix_mp.num_planes  = 1;
    if (xioctl(c->v4l2_fd, VIDIOC_S_FMT, &out_fmt) < 0) {
        VLOGE("VIDIOC_S_FMT(CAPTURE NV12 initial) failed errno=%d", errno);
        return false;
    }

    uint32_t in_sz = in_fmt.fmt.pix_mp.plane_fmt[0].sizeimage;
    if (in_sz < c->in_buf_size) in_sz = c->in_buf_size;
    if (!v4l2_setup_port_pool(c, V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, c->in_buf_cnt_actual,
                              in_sz, c->v4l2_in, &c->v4l2_in_cnt))
        return false;

    uint32_t t_in = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
    if (xioctl(c->v4l2_fd, VIDIOC_STREAMON, &t_in) < 0) {
        VLOGE("VIDIOC_STREAMON(OUTPUT) failed errno=%d", errno);
        return false;
    }
    c->in_streaming = true;

    /* Start initial capture pool; SOURCE_CHANGE will cleanly reallocate if bitstream differs */
    if (!v4l2_start_capture_pool(c))
        return false;

    c->v4l2_configured = true;
    VLOGI("msm_vidc ready: %s (%ux%u) in_bufs=%u out_bufs=%u",
          c->desc->name, c->width, c->height, c->v4l2_in_cnt, c->v4l2_out_cnt);
    return true;
}

static bool v4l2_set_ctrl(VidcComp *c, uint32_t id, int32_t value,
                          const char *name, bool required)
{
    struct v4l2_control ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    ctrl.id = id;
    ctrl.value = value;
    if (xioctl(c->v4l2_fd, VIDIOC_S_CTRL, &ctrl) == 0)
        return true;
    if (required)
        VLOGE("VIDIOC_S_CTRL(%s=%d) failed errno=%d", name, value, errno);
    else
        VLOGW("optional VIDIOC_S_CTRL(%s=%d) failed errno=%d", name, value, errno);
    return !required;
}

static bool v4l2_set_encoder_framerate(VidcComp *c)
{
    uint32_t fps = (c->fps_q16 + 32768u) >> 16;
    if (fps == 0) fps = 30;
    if (fps > 240) fps = 240;

    struct v4l2_streamparm parm;
    memset(&parm, 0, sizeof(parm));
    parm.type = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
    parm.parm.output.timeperframe.numerator = 1;
    parm.parm.output.timeperframe.denominator = fps;
    if (xioctl(c->v4l2_fd, VIDIOC_S_PARM, &parm) < 0) {
        VLOGE("VIDIOC_S_PARM(encoder fps=%u) failed errno=%d", fps, errno);
        return false;
    }
    return true;
}

static bool v4l2_configure_encoder_controls(VidcComp *c)
{
    int32_t rate_mode = (c->control_rate == OMX_Video_ControlRateConstant)
                            ? V4L2_MPEG_VIDEO_BITRATE_MODE_CBR
                            : V4L2_MPEG_VIDEO_BITRATE_MODE_VBR;
    if (!v4l2_set_ctrl(c, V4L2_CID_MPEG_VIDEO_BITRATE_MODE, rate_mode, "bitrate_mode", true) ||
        !v4l2_set_ctrl(c, V4L2_CID_MPEG_VIDEO_BITRATE, (int32_t)c->bitrate, "bitrate", true) ||
        !v4l2_set_ctrl(c, V4L2_CID_MPEG_VIDEO_GOP_SIZE, (int32_t)c->gop_size, "gop_size", true) ||
        !v4l2_set_ctrl(c, V4L2_CID_MPEG_VIDEO_HEADER_MODE,
                       V4L2_MPEG_VIDEO_HEADER_MODE_JOINED_WITH_1ST_FRAME, "header_mode", true))
        return false;

    if (c->desc->v4l2_fourcc == V4L2_PIX_FMT_H264) {
        int32_t profile;
        switch (c->avc_profile) {
        case OMX_VIDEO_AVCProfileBaseline:
            profile = V4L2_MPEG_VIDEO_H264_PROFILE_BASELINE;
            break;
        case OMX_VIDEO_AVCProfileMain:
            profile = V4L2_MPEG_VIDEO_H264_PROFILE_MAIN;
            break;
        default:
            profile = V4L2_MPEG_VIDEO_H264_PROFILE_HIGH;
            break;
        }
        if (!v4l2_set_ctrl(c, V4L2_CID_MPEG_VIDEO_H264_PROFILE, profile, "h264_profile", true) ||
            !v4l2_set_ctrl(c, V4L2_CID_MPEG_VIDEO_H264_LEVEL,
                           V4L2_MPEG_VIDEO_H264_LEVEL_5_1, "h264_level", true))
            return false;
    } else {
        if (!v4l2_set_ctrl(c, V4L2_CID_MPEG_VIDEO_HEVC_PROFILE,
                           V4L2_MPEG_VIDEO_HEVC_PROFILE_MAIN, "hevc_profile", true) ||
            !v4l2_set_ctrl(c, V4L2_CID_MPEG_VIDEO_HEVC_LEVEL,
                           V4L2_MPEG_VIDEO_HEVC_LEVEL_5_1, "hevc_level", true))
            return false;
        v4l2_set_ctrl(c, V4L2_CID_MPEG_VIDEO_HEVC_TIER,
                      V4L2_MPEG_VIDEO_HEVC_TIER_HIGH, "hevc_tier", false);
    }
    return v4l2_set_encoder_framerate(c);
}

static bool v4l2_open_and_configure_encoder(VidcComp *c)
{
    if (c->v4l2_configured && c->v4l2_fd >= 0)
        return true;

    if (c->v4l2_fd < 0) {
        c->v4l2_fd = open(VIDC_ENC_DEV, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (c->v4l2_fd < 0) {
            VLOGE("open(%s) failed errno=%d", VIDC_ENC_DEV, errno);
            return false;
        }
    }

    struct v4l2_format in_fmt;
    memset(&in_fmt, 0, sizeof(in_fmt));
    in_fmt.type = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
    in_fmt.fmt.pix_mp.width = c->width;
    in_fmt.fmt.pix_mp.height = c->height;
    in_fmt.fmt.pix_mp.pixelformat = V4L2_PIX_FMT_NV12;
    in_fmt.fmt.pix_mp.num_planes = 1;
    in_fmt.fmt.pix_mp.field = V4L2_FIELD_NONE;
    in_fmt.fmt.pix_mp.plane_fmt[0].sizeimage = c->in_buf_size;
    if (xioctl(c->v4l2_fd, VIDIOC_S_FMT, &in_fmt) < 0) {
        VLOGE("VIDIOC_S_FMT(ENC OUTPUT NV12 %ux%u) failed errno=%d", c->width, c->height, errno);
        return false;
    }

    struct v4l2_format out_fmt;
    memset(&out_fmt, 0, sizeof(out_fmt));
    out_fmt.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    out_fmt.fmt.pix_mp.width = c->width;
    out_fmt.fmt.pix_mp.height = c->height;
    out_fmt.fmt.pix_mp.pixelformat = c->desc->v4l2_fourcc;
    out_fmt.fmt.pix_mp.num_planes = 1;
    out_fmt.fmt.pix_mp.field = V4L2_FIELD_NONE;
    out_fmt.fmt.pix_mp.plane_fmt[0].sizeimage = c->out_buf_size;
    if (xioctl(c->v4l2_fd, VIDIOC_S_FMT, &out_fmt) < 0) {
        VLOGE("VIDIOC_S_FMT(ENC CAPTURE 0x%x %ux%u) failed errno=%d",
              c->desc->v4l2_fourcc, c->width, c->height, errno);
        return false;
    }

    struct v4l2_format g_in;
    memset(&g_in, 0, sizeof(g_in));
    g_in.type = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
    if (xioctl(c->v4l2_fd, VIDIOC_G_FMT, &g_in) == 0) {
        if (g_in.fmt.pix_mp.plane_fmt[0].bytesperline > 0)
            in_fmt.fmt.pix_mp.plane_fmt[0].bytesperline = g_in.fmt.pix_mp.plane_fmt[0].bytesperline;
        if (g_in.fmt.pix_mp.plane_fmt[0].sizeimage > 0)
            in_fmt.fmt.pix_mp.plane_fmt[0].sizeimage = g_in.fmt.pix_mp.plane_fmt[0].sizeimage;
        if (g_in.fmt.pix_mp.height > 0)
            in_fmt.fmt.pix_mp.height = g_in.fmt.pix_mp.height;
    }

    c->v4l2_in_stride = in_fmt.fmt.pix_mp.plane_fmt[0].bytesperline;
    if (c->v4l2_in_stride == 0)
        c->v4l2_in_stride = align_up(c->width, 128);
    c->v4l2_in_sizeimage = in_fmt.fmt.pix_mp.plane_fmt[0].sizeimage;
    /* Qualcomm SM8650 msm_vidc (Iris3) encoder VIDIOC_S_FMT/G_FMT(OUTPUT NV12) reports
     * visible height (e.g. 1080) in pix_mp.height while hardware DMA reads the UV plane at
     * VENUS_Y_SCANLINES = ALIGN(height, 32) (e.g. 1088, sizeimage=3133440). */
    uint32_t aligned_scl = align_up(c->height, 32u);
    size_t aligned_need = (size_t)c->v4l2_in_stride * aligned_scl +
                          (size_t)c->v4l2_in_stride * (c->height / 2u);
    if (in_fmt.fmt.pix_mp.height >= aligned_scl) {
        c->v4l2_in_scanlines = in_fmt.fmt.pix_mp.height;
    } else if (c->v4l2_in_sizeimage == 0 || c->v4l2_in_sizeimage >= aligned_need) {
        c->v4l2_in_scanlines = aligned_scl;
    } else {
        c->v4l2_in_scanlines = in_fmt.fmt.pix_mp.height ? in_fmt.fmt.pix_mp.height : c->height;
    }
    if (c->v4l2_in_sizeimage < aligned_need && c->v4l2_in_scanlines == aligned_scl)
        c->v4l2_in_sizeimage = (uint32_t)((size_t)c->v4l2_in_stride * c->v4l2_in_scanlines * 3u / 2u);
    else if (c->v4l2_in_sizeimage == 0)
        c->v4l2_in_sizeimage = c->v4l2_in_stride * c->v4l2_in_scanlines * 3u / 2u;
    c->v4l2_cap_sizeimage = out_fmt.fmt.pix_mp.plane_fmt[0].sizeimage;
    if (c->v4l2_cap_sizeimage < c->out_buf_size)
        c->v4l2_cap_sizeimage = c->out_buf_size;

    if (!v4l2_configure_encoder_controls(c))
        return false;
    if (!v4l2_setup_port_pool(c, V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, c->in_buf_cnt_actual,
                              c->v4l2_in_sizeimage, c->v4l2_in, &c->v4l2_in_cnt))
        return false;
    if (!v4l2_setup_port_pool(c, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, c->out_buf_cnt_actual,
                              c->v4l2_cap_sizeimage, c->v4l2_out, &c->v4l2_out_cnt))
        return false;
    for (uint32_t i = 0; i < c->v4l2_out_cnt; i++) {
        if (!v4l2_queue_capture_slot(c, i))
            return false;
    }

    uint32_t t_out = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    if (xioctl(c->v4l2_fd, VIDIOC_STREAMON, &t_out) < 0) {
        VLOGE("VIDIOC_STREAMON(ENC CAPTURE) failed errno=%d", errno);
        return false;
    }
    c->out_streaming = true;
    uint32_t t_in = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
    if (xioctl(c->v4l2_fd, VIDIOC_STREAMON, &t_in) < 0) {
        VLOGE("VIDIOC_STREAMON(ENC OUTPUT) failed errno=%d", errno);
        return false;
    }
    c->in_streaming = true;
    c->v4l2_configured = true;
    c->enc_csd_sent = false;
    VLOGI("msm_vidc encoder ready: %s (%ux%u stride=%u scanlines=%u sizeimage=%u bitrate=%u gop=%u)",
          c->desc->name, c->width, c->height, c->v4l2_in_stride,
          c->v4l2_in_scanlines, c->v4l2_in_sizeimage, c->bitrate, c->gop_size);
    return true;
}

static bool v4l2_open_and_configure(VidcComp *c)
{
    return c->desc->encoder ? v4l2_open_and_configure_encoder(c)
                            : v4l2_open_and_configure_decoder(c);
}

static void v4l2_close_all(VidcComp *c)
{
    if (c->v4l2_fd >= 0) {
        if (c->in_streaming) {
            uint32_t t = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
            xioctl(c->v4l2_fd, VIDIOC_STREAMOFF, &t);
            c->in_streaming = false;
        }
        if (c->out_streaming) {
            uint32_t t = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
            xioctl(c->v4l2_fd, VIDIOC_STREAMOFF, &t);
            c->out_streaming = false;
        }
        v4l2_unmap_pool(c->v4l2_in, &c->v4l2_in_cnt);
        v4l2_unmap_pool(c->v4l2_out, &c->v4l2_out_cnt);
        close(c->v4l2_fd);
        c->v4l2_fd = -1;
    }
    if (c->heap_fd >= 0) {
        close(c->heap_fd);
        c->heap_fd = -1;
    }
    c->v4l2_configured = false;
    c->enc_csd_sent = false;
}

/* Detect Qualcomm SM8650 QTI Gralloc 4 aligned Y-plane scanlines from BufferHandle->reserve[]
 * (`qtigralloc::private_handle_t`: magic=='gmsm', flags, width, height, unaligned_w, unaligned_h). */
static uint32_t detect_qti_aligned_scanlines(const HoaBufferHandle *bh, uint32_t w, uint32_t h,
                                             uint32_t stride, size_t bsize)
{
    uint32_t min_ah = (h + 1u) & ~1u;
    if (!bh || stride == 0 || h == 0) return min_ah;

    if (bh->reserveInts >= 6u && bh->reserveInts <= 256u && bh->reserveFds <= 16u) {
        const int32_t *ints = &bh->reserve[bh->reserveFds];
        for (uint32_t i = 0; i + 6u <= bh->reserveInts; i++) {
            uint32_t m = (uint32_t)ints[i];
            if (m == 0x6d736d67u || m == 0x676d736du) {
                int32_t aw = ints[i + 2];
                int32_t ah = ints[i + 3];
                int32_t uw = ints[i + 4];
                int32_t uh = ints[i + 5];
                if (uw == (int32_t)w && uh == (int32_t)h && ah >= (int32_t)h &&
                    ah <= (int32_t)h + 256 && aw >= (int32_t)w) {
                    size_t need = (size_t)stride * (size_t)ah + (size_t)stride * (size_t)(h / 2u);
                    if (bsize == 0 || need <= bsize)
                        return (uint32_t)ah;
                }
            }
        }
    }
    if ((h % 32u) != 0 && bsize > 0) {
        uint32_t ah32 = align_up(h, 32u);
        if (bsize >= (size_t)stride * ah32 * 3u / 2u)
            return ah32;
    }
    return min_ah;
}

/* Copy NV12 (Y + interleaved UV) from msm_vidc MMAP buffer into OHOS output buffer
 * (SurfaceBuffer DMA-BUF via BufferHandle / DynamicBuffer, OR Ashmem linear VA). */
static uint32_t copy_nv12_to_omx_output(VidcComp *c, const uint8_t *src, uint32_t src_bytes,
                                        OMX_BUFFERHEADERTYPE *out_hdr)
{
    if (!src || src_bytes == 0 || !out_hdr || !out_hdr->pBuffer)
        return 0;

    uint32_t w = c->crop_w ? c->crop_w : c->width;
    uint32_t h = c->crop_h ? c->crop_h : c->height;
    uint32_t src_stride = c->v4l2_cap_stride ? c->v4l2_cap_stride : align_up(w, 128);
    uint32_t src_scl    = c->v4l2_cap_scanlines ? c->v4l2_cap_scanlines : align_up(h, 32);
    const uint8_t *src_y  = src + (size_t)c->crop_top * src_stride + c->crop_left;
    const uint8_t *src_uv = src + (size_t)src_stride * src_scl +
                            (size_t)(c->crop_top / 2u) * src_stride + (c->crop_left & ~1u);

    /* Resolve BufferHandle if port is in HANDLE or DYNAMIC_HANDLE mode */
    HoaBufferHandle *bh = NULL;
    if (c->out_buf_type == CODEC_BUFFER_TYPE_DYNAMIC_HANDLE) {
        HoaDynamicBuffer *db = (HoaDynamicBuffer *)out_hdr->pBuffer;
        bh = db->bufferHandle;
    } else if (c->out_buf_type == CODEC_BUFFER_TYPE_HANDLE) {
        bh = (HoaBufferHandle *)out_hdr->pBuffer;
    }

    if (bh && bh->fd >= 0 && bh->size > 0) {
        uint32_t dst_stride = (bh->stride > 0) ? (uint32_t)bh->stride : align_up(w, 64);
        uint32_t dst_w      = (bh->width > 0) ? (uint32_t)bh->width : w;
        uint32_t dst_h      = (bh->height > 0) ? (uint32_t)bh->height : h;
        uint32_t dst_scl    = detect_qti_aligned_scanlines(bh, dst_w, dst_h, dst_stride, (size_t)bh->size);
        uint32_t copy_w     = (w <= dst_stride) ? w : dst_stride;
        uint32_t copy_h     = (h <= dst_h) ? h : dst_h;
        size_t need = (size_t)dst_stride * dst_scl + (size_t)dst_stride * ((copy_h + 1u) / 2u);
        if (need > (size_t)bh->size) {
            dst_scl = dst_h;
            need = (size_t)dst_stride * dst_scl + (size_t)dst_stride * ((copy_h + 1u) / 2u);
            if (need > (size_t)bh->size) need = (size_t)bh->size;
        }
        if (c->frames_out == 0) {
            VLOGI("first BufferHandle out: type=%u fd=%d %dx%d stride=%d scl=%u size=%d fmt=%d (src %ux%u stride=%u scl=%u)",
                  c->out_buf_type, bh->fd, bh->width, bh->height, bh->stride, dst_scl, bh->size, bh->format,
                  w, h, src_stride, src_scl);
        }

        uint8_t *dst = (uint8_t *)mmap(NULL, (size_t)bh->size, PROT_READ | PROT_WRITE,
                                       MAP_SHARED, bh->fd, 0);
        if (dst == MAP_FAILED) {
            VLOGE("mmap(BufferHandle fd=%d size=%d) failed errno=%d", bh->fd, bh->size, errno);
            return 0;
        }
        struct dma_buf_sync sync_s = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE };
        struct dma_buf_sync sync_e = { .flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE };
        ioctl(bh->fd, DMA_BUF_IOCTL_SYNC, &sync_s);

        uint8_t *dst_y  = dst;
        uint8_t *dst_uv = dst + (size_t)dst_stride * dst_scl;
        for (uint32_t row = 0; row < copy_h; row++)
            memcpy(dst_y + (size_t)row * dst_stride, src_y + (size_t)row * src_stride, copy_w);
        for (uint32_t row = copy_h; row < dst_scl; row++)
            memset(dst_y + (size_t)row * dst_stride, 0, copy_w);
        uint32_t uv_h = copy_h / 2u;
        for (uint32_t row = 0; row < uv_h; row++) {
            size_t off = (size_t)dst_stride * dst_scl + (size_t)row * dst_stride;
            if (off + copy_w <= (size_t)bh->size)
                memcpy(dst_uv + (size_t)row * dst_stride, src_uv + (size_t)row * src_stride, copy_w);
        }
        for (uint32_t row = uv_h; row < dst_scl / 2u; row++) {
            size_t off = (size_t)dst_stride * dst_scl + (size_t)row * dst_stride;
            if (off + copy_w <= (size_t)bh->size)
                memset(dst_uv + (size_t)row * dst_stride, 0x80, copy_w);
        }

        ioctl(bh->fd, DMA_BUF_IOCTL_SYNC, &sync_e);
        munmap(dst, (size_t)bh->size);
        return (uint32_t)need;
    }

    /* Linear Ashmem / VA buffer mode: copy packed stride=c->stride, sliceHeight=c->slice_height */
    uint32_t dst_stride = c->stride ? c->stride : w;
    uint32_t dst_h      = c->slice_height ? c->slice_height : h;
    uint32_t copy_w     = (w <= dst_stride) ? w : dst_stride;
    uint32_t max_len    = out_hdr->nAllocLen;
    uint8_t *dst        = (uint8_t *)out_hdr->pBuffer;
    size_t y_end        = (size_t)dst_stride * dst_h;
    if (y_end + (size_t)dst_stride * (h / 2u) > max_len) {
        /* Fall back to tightly packed w x h NV12 if caller allocated exact w*h*3/2 */
        dst_stride = w;
        dst_h      = h;
        copy_w     = w;
        y_end      = (size_t)dst_stride * dst_h;
    }
    for (uint32_t row = 0; row < h && (size_t)(row + 1u) * dst_stride <= max_len; row++)
        memcpy(dst + (size_t)row * dst_stride, src_y + (size_t)row * src_stride, copy_w);
    uint32_t uv_h = h / 2u;
    for (uint32_t row = 0; row < uv_h && y_end + (size_t)(row + 1u) * dst_stride <= max_len; row++)
        memcpy(dst + y_end + (size_t)row * dst_stride, src_uv + (size_t)row * src_stride, copy_w);

    size_t filled = y_end + (size_t)dst_stride * uv_h;
    return (filled <= max_len) ? (uint32_t)filled : max_len;
}

static HoaBufferHandle *omx_input_buffer_handle(const VidcComp *c, OMX_BUFFERHEADERTYPE *hdr)
{
    if (c->in_buf_type == CODEC_BUFFER_TYPE_DYNAMIC_HANDLE) {
        HoaDynamicBuffer *db = (HoaDynamicBuffer *)hdr->pBuffer;
        return db ? db->bufferHandle : NULL;
    }
    if (c->in_buf_type == CODEC_BUFFER_TYPE_HANDLE)
        return (HoaBufferHandle *)hdr->pBuffer;
    return NULL;
}

static uint32_t copy_nv12_from_omx_input(VidcComp *c, OMX_BUFFERHEADERTYPE *in_hdr,
                                         V4l2BufSlot *slot)
{
    if (!in_hdr || !slot || !slot->va)
        return 0;

    HoaBufferHandle *bh = omx_input_buffer_handle(c, in_hdr);
    uint32_t in_fmt = (bh && bh->format > 0) ? (uint32_t)bh->format : c->ohos_color_fmt;
    if (in_fmt != OHOS_PIXEL_FMT_YCBCR_420_SP &&
        in_fmt != OHOS_PIXEL_FMT_YCRCB_420_SP &&
        in_fmt != OHOS_PIXEL_FMT_YCBCR_420_P &&
        in_fmt != OHOS_PIXEL_FMT_RGBA_8888) {
        VLOGE("unsupported encoder input format=%u", in_fmt);
        return 0;
    }

    uint32_t w = c->width;
    uint32_t h = c->height;
    uint32_t dst_stride = c->v4l2_in_stride ? c->v4l2_in_stride : align_up(w, 128);
    uint32_t dst_scl = c->v4l2_in_scanlines ? c->v4l2_in_scanlines : align_up(h, 32);
    size_t dst_uv = (size_t)dst_stride * dst_scl;
    size_t dst_visible_need = dst_uv + (size_t)dst_stride * (h / 2u);
    size_t dst_size = c->v4l2_in_sizeimage ? c->v4l2_in_sizeimage : dst_visible_need;
    if (dst_size < dst_visible_need || dst_size > slot->len || dst_size > UINT32_MAX)
        return 0;

    const uint8_t *src = NULL;
    size_t src_size = 0;
    uint32_t src_stride;
    uint32_t src_scl;
    bool mapped = false;
    if (bh) {
        if (bh->fd < 0 || bh->size <= 0)
            return 0;
        src_size = (size_t)bh->size;
        src_stride = bh->stride > 0 ? (uint32_t)bh->stride : ((in_fmt == OHOS_PIXEL_FMT_RGBA_8888) ? (w * 4u) : w);
        uint32_t bh_w = bh->width > 0 ? (uint32_t)bh->width : w;
        uint32_t bh_h = bh->height > 0 ? (uint32_t)bh->height : h;
        src_scl = (in_fmt == OHOS_PIXEL_FMT_RGBA_8888)
                      ? bh_h
                      : detect_qti_aligned_scanlines(bh, bh_w, bh_h, src_stride, src_size);
        if (c->frames_in == 0) {
            VLOGI("first BufferHandle enc-in: type=%u fd=%d %dx%d stride=%u scl=%u size=%zu fmt=%u -> vidc %ux%u stride=%u scl=%u",
                  c->in_buf_type, bh->fd, bh->width, bh->height, src_stride, src_scl, src_size, in_fmt,
                  w, h, dst_stride, dst_scl);
        }
        src = (const uint8_t *)mmap(NULL, src_size, PROT_READ, MAP_SHARED, bh->fd, 0);
        if (src == MAP_FAILED) {
            VLOGE("mmap(encoder BufferHandle fd=%d size=%d) failed errno=%d", bh->fd, bh->size, errno);
            return 0;
        }
        mapped = true;
        struct dma_buf_sync sync_s = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ };
        ioctl(bh->fd, DMA_BUF_IOCTL_SYNC, &sync_s);
    } else {
        if (!in_hdr->pBuffer || in_hdr->nFilledLen == 0)
            return 0;
        src = in_hdr->pBuffer + in_hdr->nOffset;
        src_size = in_hdr->nFilledLen;
        src_stride = c->stride ? c->stride : ((in_fmt == OHOS_PIXEL_FMT_RGBA_8888) ? (w * 4u) : w);
        src_scl = c->slice_height ? c->slice_height : h;
    }

    uint8_t *dst = (uint8_t *)slot->va;
    if (in_fmt == OHOS_PIXEL_FMT_RGBA_8888) {
        if (src_stride < w * 4u || (size_t)src_stride * h > src_size) {
            VLOGE("invalid encoder RGBA input: stride=%u h=%u actual=%zu", src_stride, h, src_size);
            if (mapped) {
                struct dma_buf_sync sync_e = { .flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ };
                ioctl(bh->fd, DMA_BUF_IOCTL_SYNC, &sync_e);
                munmap((void *)src, src_size);
            }
            return 0;
        }
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *sr = src + (size_t)y * src_stride;
            uint8_t *dy = dst + (size_t)y * dst_stride;
            for (uint32_t x = 0; x < w; x++) {
                int R = sr[4u * x + 0], G = sr[4u * x + 1], B = sr[4u * x + 2];
                int Y = ((66 * R + 129 * G + 25 * B + 128) >> 8) + 16;
                dy[x] = (uint8_t)(Y < 0 ? 0 : (Y > 255 ? 255 : Y));
            }
        }
        for (uint32_t y = 0; y < h / 2u; y++) {
            const uint8_t *sr = src + (size_t)(y * 2u) * src_stride;
            uint8_t *duv = dst + dst_uv + (size_t)y * dst_stride;
            for (uint32_t x = 0; x < w / 2u; x++) {
                int R = sr[8u * x + 0], G = sr[8u * x + 1], B = sr[8u * x + 2];
                int U = ((-38 * R - 74 * G + 112 * B + 128) >> 8) + 128;
                int V = ((112 * R - 94 * G - 18 * B + 128) >> 8) + 128;
                duv[2u * x + 0] = (uint8_t)(U < 0 ? 0 : (U > 255 ? 255 : U));
                duv[2u * x + 1] = (uint8_t)(V < 0 ? 0 : (V > 255 ? 255 : V));
            }
        }
    } else {
        size_t src_uv = (size_t)src_stride * src_scl;
        size_t src_need = src_uv + (size_t)src_stride * (h / 2u);
        if (src_need > src_size && bh && src_scl > h) {
            src_scl = h;
            src_uv = (size_t)src_stride * src_scl;
            src_need = src_uv + (size_t)src_stride * (h / 2u);
        }
        if ((src_stride < w || src_scl < h || src_need > src_size) && !bh) {
            src_stride = w;
            src_scl = h;
            src_uv = (size_t)w * h;
            src_need = src_uv + (size_t)w * (h / 2u);
        }
        if (src_stride < w || src_scl < h || src_need > src_size) {
            VLOGE("invalid encoder YUV input: fmt=%u stride=%u scanlines=%u need=%zu actual=%zu",
                  in_fmt, src_stride, src_scl, src_need, src_size);
            if (mapped) {
                struct dma_buf_sync sync_e = { .flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ };
                ioctl(bh->fd, DMA_BUF_IOCTL_SYNC, &sync_e);
                munmap((void *)src, src_size);
            }
            return 0;
        }

        for (uint32_t row = 0; row < h; row++)
            memcpy(dst + (size_t)row * dst_stride, src + (size_t)row * src_stride, w);
        for (uint32_t row = h; row < dst_scl; row++)
            memset(dst + (size_t)row * dst_stride, 0, dst_stride);

        if (in_fmt == OHOS_PIXEL_FMT_YCBCR_420_SP) {
            for (uint32_t row = 0; row < h / 2u; row++) {
                memcpy(dst + dst_uv + (size_t)row * dst_stride,
                       src + src_uv + (size_t)row * src_stride, w);
            }
        } else if (in_fmt == OHOS_PIXEL_FMT_YCRCB_420_SP) {
            /* NV21 (V,U) -> msm_vidc NV12 (U,V) via L1 stack buffer + 64-bit SWAR swap */
            uint8_t row_tmp[4096];
            for (uint32_t row = 0; row < h / 2u; row++) {
                const uint8_t *srow = src + src_uv + (size_t)row * src_stride;
                uint8_t *drow = dst + dst_uv + (size_t)row * dst_stride;
                if (w <= sizeof(row_tmp)) {
                    memcpy(row_tmp, srow, w);
                    size_t x = 0;
                    for (; x + 8u <= w; x += 8u) {
                        uint64_t val;
                        memcpy(&val, row_tmp + x, 8);
                        uint64_t sw = ((val & 0x00FF00FF00FF00FFULL) << 8) |
                                      ((val >> 8) & 0x00FF00FF00FF00FFULL);
                        memcpy(drow + x, &sw, 8);
                    }
                    for (; x + 1u < w; x += 2u) {
                        drow[x]     = row_tmp[x + 1u];
                        drow[x + 1] = row_tmp[x];
                    }
                } else {
                    for (uint32_t x = 0; x + 1u < w; x += 2u) {
                        drow[x]     = srow[x + 1u];
                        drow[x + 1] = srow[x];
                    }
                }
            }
        } else {
            /* I420 planar (Y, U, V) -> NV12 (Y, interleaved U,V) */
            const uint8_t *src_u = src + src_uv;
            const uint8_t *src_v = src_u + (size_t)(src_stride / 2u) * (src_scl / 2u);
            uint32_t cw = w / 2u;
            for (uint32_t row = 0; row < h / 2u; row++) {
                const uint8_t *su = src_u + (size_t)row * (src_stride / 2u);
                const uint8_t *sv = src_v + (size_t)row * (src_stride / 2u);
                uint8_t *drow = dst + dst_uv + (size_t)row * dst_stride;
                for (uint32_t x = 0; x < cw; x++) {
                    drow[2u * x]     = su[x];
                    drow[2u * x + 1] = sv[x];
                }
            }
        }
        /* Neutral-fill UV padding rows (h/2 .. dst_scl/2) so encoder CTU edges never sample green 0x00 */
        for (uint32_t row = h / 2u; row < dst_scl / 2u; row++) {
            size_t off = dst_uv + (size_t)row * dst_stride;
            if (off + dst_stride <= slot->len)
                memset(dst + off, 0x80, dst_stride);
        }
    }

    if (mapped) {
        struct dma_buf_sync sync_e = { .flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ };
        ioctl(bh->fd, DMA_BUF_IOCTL_SYNC, &sync_e);
        munmap((void *)src, src_size);
    }
    return (uint32_t)dst_size;
}

/* ---- Background Codec Worker Thread ---- */

/* Scan leading Annex-B codec-specific config NAL units (HEVC VPS=32/SPS=33/PPS=34/SEI=39,
 * AVC SPS=7/PPS=8/SEI=6) so Qualcomm msm_vidc's inline-header first keyframe can be split
 * into an OMX_BUFFERFLAG_CODECCONFIG buffer followed by the OMX_BUFFERFLAG_SYNCFRAME IDR
 * frame, as required by HarmonyOS 7 HevcParser/AvcParser MP4 muxer (hvcC/avcC box). */
static uint32_t find_annexb_csd_len(const uint8_t *buf, uint32_t len, bool is_hevc)
{
    uint32_t pos = 0;
    bool saw_csd = false;

    while (pos + 4u <= len) {
        uint32_t sc_len = 0;
        if (buf[pos] == 0x00 && buf[pos + 1] == 0x00 && buf[pos + 2] == 0x01) {
            sc_len = 3u;
        } else if (pos + 5u <= len && buf[pos] == 0x00 && buf[pos + 1] == 0x00 &&
                   buf[pos + 2] == 0x00 && buf[pos + 3] == 0x01) {
            sc_len = 4u;
        } else {
            break;
        }

        uint32_t nal_pos = pos + sc_len;
        if (nal_pos >= len)
            break;

        bool is_csd_nal = false;
        if (is_hevc) {
            uint8_t nal_type = (buf[nal_pos] >> 1) & 0x3Fu;
            is_csd_nal = (nal_type == 32u || nal_type == 33u ||
                          nal_type == 34u || nal_type == 39u);
        } else {
            uint8_t nal_type = buf[nal_pos] & 0x1Fu;
            is_csd_nal = (nal_type == 7u || nal_type == 8u || nal_type == 6u);
        }

        if (!is_csd_nal)
            return saw_csd ? pos : 0u;

        saw_csd = true;

        uint32_t next = nal_pos + 1u;
        while (next + 3u <= len) {
            if (buf[next] == 0x00 && buf[next + 1] == 0x00) {
                if (buf[next + 2] == 0x01)
                    break;
                if (next + 4u <= len && buf[next + 2] == 0x00 && buf[next + 3] == 0x01)
                    break;
            }
            next++;
        }
        if (next + 3u > len)
            return len;
        pos = next;
    }
    return saw_csd ? pos : 0u;
}

static void *vidc_worker_main(void *arg)
{
    VidcComp *c = (VidcComp *)arg;

    for (;;) {
        pthread_mutex_lock(&c->lock);
        while (!c->stop_worker &&
               (c->state != OMX_StateExecuting || !c->v4l2_configured ||
                (c->pending_in.count == 0 && !c->in_streaming))) {
            pthread_cond_wait(&c->cond, &c->lock);
        }
        if (c->stop_worker) {
            pthread_mutex_unlock(&c->lock);
            break;
        }

        /* 1. Feed any pending OMX input buffers into free V4L2 OUTPUT_MPLANE slots */
        while (c->in_streaming && c->pending_in.count > 0) {
            int free_slot = -1;
            for (uint32_t i = 0; i < c->v4l2_in_cnt; i++) {
                if (!c->v4l2_in[i].queued) {
                    free_slot = (int)i;
                    break;
                }
            }
            if (free_slot < 0)
                break;

            OMX_BUFFERHEADERTYPE *ih = q_pop(&c->pending_in);
            if (!ih)
                break;

            bool is_eos = (ih->nFlags & OMX_BUFFERFLAG_EOS) != 0;
            uint32_t bytes = ih->nFilledLen;
            if (bytes > 0 && ih->pBuffer) {
                struct dma_buf_sync ds_s = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE };
                struct dma_buf_sync ds_e = { .flags = DMA_BUF_SYNC_END   | DMA_BUF_SYNC_WRITE };
                ioctl(c->v4l2_in[free_slot].dmabuf_fd, DMA_BUF_IOCTL_SYNC, &ds_s);
                if (c->desc->encoder) {
                    bytes = copy_nv12_from_omx_input(c, ih, &c->v4l2_in[free_slot]);
                } else {
                    if (bytes > c->v4l2_in[free_slot].len)
                        bytes = (uint32_t)c->v4l2_in[free_slot].len;
                    memcpy(c->v4l2_in[free_slot].va, ih->pBuffer + ih->nOffset, bytes);
                }
                ioctl(c->v4l2_in[free_slot].dmabuf_fd, DMA_BUF_IOCTL_SYNC, &ds_e);
                if (bytes == 0) {
                    VLOGE("rejecting invalid encoder input frame");
                    ih->nFilledLen = 0;
                    OMX_CALLBACKTYPE cb = c->cb;
                    OMX_PTR ad = c->app_data;
                    pthread_mutex_unlock(&c->lock);
                    if (cb.EmptyBufferDone) cb.EmptyBufferDone(&c->omx, ad, ih);
                    if (cb.EventHandler)
                        cb.EventHandler(&c->omx, ad, OMX_EventError,
                                        (OMX_U32)OMX_ErrorBadParameter, 0, NULL);
                    pthread_mutex_lock(&c->lock);
                    continue;
                }

                struct v4l2_buffer vb;
                struct v4l2_plane planes[1];
                memset(&vb, 0, sizeof(vb));
                memset(planes, 0, sizeof(planes));
                vb.type                 = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
                vb.memory               = V4L2_MEMORY_DMABUF;
                vb.index                = (uint32_t)free_slot;
                vb.length               = 1;
                vb.m.planes             = planes;
                vb.timestamp.tv_sec     = (time_t)(ih->nTimeStamp / 1000000LL);
                vb.timestamp.tv_usec    = (suseconds_t)(ih->nTimeStamp % 1000000LL);
                planes[0].m.fd          = c->v4l2_in[free_slot].dmabuf_fd;
                planes[0].length        = (uint32_t)c->v4l2_in[free_slot].len;
                planes[0].bytesused     = bytes;

                if (xioctl(c->v4l2_fd, VIDIOC_QBUF, &vb) == 0) {
                    c->v4l2_in[free_slot].queued = true;
                    c->v4l2_in[free_slot].bound_omx_in = ih;
                    c->frames_in++;
                } else {
                    VLOGE("VIDIOC_QBUF(OUTPUT idx=%d bytes=%u) failed errno=%d",
                          free_slot, bytes, errno);
                    ih->nFilledLen = 0;
                    OMX_CALLBACKTYPE cb = c->cb;
                    OMX_PTR ad = c->app_data;
                    pthread_mutex_unlock(&c->lock);
                    if (cb.EmptyBufferDone) cb.EmptyBufferDone(&c->omx, ad, ih);
                    pthread_mutex_lock(&c->lock);
                }
            } else {
                /* Empty EOS-only input buffer: return immediately and issue STOP */
                ih->nFilledLen = 0;
                OMX_CALLBACKTYPE cb = c->cb;
                OMX_PTR ad = c->app_data;
                pthread_mutex_unlock(&c->lock);
                if (cb.EmptyBufferDone) cb.EmptyBufferDone(&c->omx, ad, ih);
                pthread_mutex_lock(&c->lock);
            }

            if (is_eos && !c->eos_sent) {
                if (c->desc->encoder) {
                    struct v4l2_encoder_cmd ecmd;
                    memset(&ecmd, 0, sizeof(ecmd));
                    ecmd.cmd = V4L2_ENC_CMD_STOP;
                    xioctl(c->v4l2_fd, VIDIOC_ENCODER_CMD, &ecmd);
                } else {
                    struct v4l2_decoder_cmd dcmd;
                    memset(&dcmd, 0, sizeof(dcmd));
                    dcmd.cmd = V4L2_DEC_CMD_STOP;
                    xioctl(c->v4l2_fd, VIDIOC_DECODER_CMD, &dcmd);
                }
                c->eos_sent = true;
            }
        }

        int vfd = c->v4l2_fd;
        int wfd = c->wake_pipe[0];
        uint32_t min_out = (c->desc->encoder && !c->enc_csd_sent) ? 2u : 1u;
        bool has_out_omx = (c->pending_out.count >= min_out && c->port_enabled[PORT_OUT]);
        pthread_mutex_unlock(&c->lock);

        if (vfd < 0)
            continue;

        struct pollfd pfds[2];
        pfds[0].fd      = vfd;
        pfds[0].events  = POLLPRI | POLLOUT | (has_out_omx ? POLLIN : 0);
        pfds[0].revents = 0;
        pfds[1].fd      = wfd;
        pfds[1].events  = POLLIN;
        pfds[1].revents = 0;

        int pr = poll(pfds, 2, 20);
        if (pr < 0 && errno == EINTR)
            continue;

        if (pfds[1].revents & POLLIN) {
            char drain[32];
            ssize_t r = read(wfd, drain, sizeof(drain));
            (void)r;
        }

        pthread_mutex_lock(&c->lock);
        if (c->stop_worker || c->state != OMX_StateExecuting || c->v4l2_fd < 0) {
            pthread_mutex_unlock(&c->lock);
            continue;
        }

        /* 2. Handle V4L2 events (SOURCE_CHANGE / EOS) */
        if (pfds[0].revents & POLLPRI) {
            struct v4l2_event ev;
            while (xioctl(c->v4l2_fd, VIDIOC_DQEVENT, &ev) == 0) {
                if (ev.type == V4L2_EVENT_SOURCE_CHANGE &&
                    (ev.u.src_change.changes & V4L2_EVENT_SRC_CH_RESOLUTION)) {
                    uint32_t old_w = c->width, old_h = c->height;
                    v4l2_start_capture_pool(c);
                    VLOGI("V4L2_EVENT_SOURCE_CHANGE: %ux%u -> %ux%u",
                          old_w, old_h, c->width, c->height);
                    if (c->width != old_w || c->height != old_h) {
                        OMX_CALLBACKTYPE cb = c->cb;
                        OMX_PTR ad = c->app_data;
                        pthread_mutex_unlock(&c->lock);
                        if (cb.EventHandler)
                            cb.EventHandler(&c->omx, ad, OMX_EventPortSettingsChanged,
                                            PORT_OUT, 0, NULL);
                        pthread_mutex_lock(&c->lock);
                    }
                } else if (ev.type == V4L2_EVENT_EOS && !c->eos_signaled) {
                    if (c->pending_out.count > 0) {
                        OMX_BUFFERHEADERTYPE *oh = q_pop(&c->pending_out);
                        oh->nFilledLen = 0;
                        oh->nOffset = 0;
                        oh->nFlags = OMX_BUFFERFLAG_EOS;
                        c->eos_signaled = true;
                        OMX_CALLBACKTYPE cb = c->cb;
                        OMX_PTR ad = c->app_data;
                        pthread_mutex_unlock(&c->lock);
                        if (cb.FillBufferDone) cb.FillBufferDone(&c->omx, ad, oh);
                        if (cb.EventHandler)
                            cb.EventHandler(&c->omx, ad, OMX_EventBufferFlag,
                                            PORT_OUT, OMX_BUFFERFLAG_EOS, NULL);
                        pthread_mutex_lock(&c->lock);
                    }
                }
            }
        }

        /* 3. Reclaim completed V4L2 input buffers -> OMX EmptyBufferDone */
        if (c->in_streaming) {
            for (;;) {
                struct v4l2_buffer vb;
                struct v4l2_plane planes[1];
                memset(&vb, 0, sizeof(vb));
                memset(planes, 0, sizeof(planes));
                vb.type     = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
                vb.memory   = V4L2_MEMORY_DMABUF;
                vb.length   = 1;
                vb.m.planes = planes;
                if (xioctl(c->v4l2_fd, VIDIOC_DQBUF, &vb) < 0)
                    break;
                if (vb.index < c->v4l2_in_cnt) {
                    c->v4l2_in[vb.index].queued = false;
                    OMX_BUFFERHEADERTYPE *ih = c->v4l2_in[vb.index].bound_omx_in;
                    c->v4l2_in[vb.index].bound_omx_in = NULL;
                    if (ih) {
                        ih->nFilledLen = 0;
                        OMX_CALLBACKTYPE cb = c->cb;
                        OMX_PTR ad = c->app_data;
                        pthread_mutex_unlock(&c->lock);
                        if (cb.EmptyBufferDone) cb.EmptyBufferDone(&c->omx, ad, ih);
                        pthread_mutex_lock(&c->lock);
                    }
                }
            }
        }

        /* 4. Dequeue decoded NV12 / encoded Annex-B frames from V4L2 CAPTURE_MPLANE -> FillBufferDone */
        while (c->out_streaming && c->port_enabled[PORT_OUT] &&
               c->pending_out.count >= ((c->desc->encoder && !c->enc_csd_sent) ? 2u : 1u)) {
            struct v4l2_buffer vb;
            struct v4l2_plane planes[1];
            memset(&vb, 0, sizeof(vb));
            memset(planes, 0, sizeof(planes));
            vb.type     = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
            vb.memory   = V4L2_MEMORY_DMABUF;
            vb.length   = 1;
            vb.m.planes = planes;
            if (xioctl(c->v4l2_fd, VIDIOC_DQBUF, &vb) < 0)
                break;

            uint32_t idx = vb.index;
            if (idx < c->v4l2_out_cnt)
                c->v4l2_out[idx].queued = false;

            uint32_t bytesused = planes[0].bytesused;
            bool is_last = (vb.flags & V4L2_BUF_FLAG_LAST) != 0;

            if (bytesused == 0 && !is_last) {
                if (idx < c->v4l2_out_cnt)
                    v4l2_queue_capture_slot(c, idx);
                continue;
            }

            OMX_BUFFERHEADERTYPE *oh_csd = NULL;
            OMX_BUFFERHEADERTYPE *oh = NULL;
            uint32_t filled = 0;
            bool csd_only = false;
            if (bytesused > 0 && idx < c->v4l2_out_cnt) {
                struct dma_buf_sync ds_s = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ };
                struct dma_buf_sync ds_e = { .flags = DMA_BUF_SYNC_END   | DMA_BUF_SYNC_READ };
                ioctl(c->v4l2_out[idx].dmabuf_fd, DMA_BUF_IOCTL_SYNC, &ds_s);
                const uint8_t *cap_ptr = (const uint8_t *)c->v4l2_out[idx].va + planes[0].data_offset;
                if (c->desc->encoder) {
                    uint32_t csd_len = 0;
                    if (!c->enc_csd_sent) {
                        bool is_hevc = (c->desc->v4l2_fourcc == V4L2_PIX_FMT_HEVC);
                        csd_len = find_annexb_csd_len(cap_ptr, bytesused, is_hevc);
                    }
                    if (csd_len > 0 && csd_len < bytesused && c->pending_out.count >= 2u) {
                        oh_csd = q_pop(&c->pending_out);
                        oh_csd->nOffset = 0;
                        uint32_t csd_copy = csd_len <= oh_csd->nAllocLen ? csd_len : oh_csd->nAllocLen;
                        if (csd_copy > 0 && oh_csd->pBuffer)
                            memcpy(oh_csd->pBuffer, cap_ptr, csd_copy);
                        oh_csd->nFilledLen = csd_copy;
                        oh_csd->nTimeStamp = 0;
                        oh_csd->nFlags = OMX_BUFFERFLAG_CODECCONFIG | OMX_BUFFERFLAG_ENDOFFRAME;

                        oh = q_pop(&c->pending_out);
                        oh->nOffset = 0;
                        uint32_t rem = bytesused - csd_len;
                        filled = rem <= oh->nAllocLen ? rem : oh->nAllocLen;
                        if (filled < rem)
                            VLOGE("encoded IDR truncated: bytes=%u output_room=%u", rem, oh->nAllocLen);
                        if (filled > 0 && oh->pBuffer)
                            memcpy(oh->pBuffer, cap_ptr + csd_len, filled);
                        c->enc_csd_sent = true;
                        VLOGI("encoder split CSD: %s csd=%uB idr=%uB", c->desc->name, csd_copy, filled);
                    } else {
                        oh = q_pop(&c->pending_out);
                        oh->nOffset = 0;
                        filled = bytesused <= oh->nAllocLen ? bytesused : oh->nAllocLen;
                        if (filled < bytesused)
                            VLOGE("encoded frame truncated: bytes=%u output_room=%u", bytesused, oh->nAllocLen);
                        if (filled > 0 && oh->pBuffer)
                            memcpy(oh->pBuffer, cap_ptr, filled);
                        if (csd_len == bytesused && csd_len > 0) {
                            csd_only = true;
                            c->enc_csd_sent = true;
                            VLOGI("encoder standalone CSD: %s csd=%uB", c->desc->name, filled);
                        }
                    }
                } else {
                    oh = q_pop(&c->pending_out);
                    filled = copy_nv12_to_omx_output(c, cap_ptr, bytesused, oh);
                }
                ioctl(c->v4l2_out[idx].dmabuf_fd, DMA_BUF_IOCTL_SYNC, &ds_e);
                c->frames_out++;
            } else {
                oh = q_pop(&c->pending_out);
            }
            if (idx < c->v4l2_out_cnt && !is_last)
                v4l2_queue_capture_slot(c, idx);

            oh->nOffset    = 0;
            oh->nFilledLen = filled;
            oh->nTimeStamp = csd_only ? 0 : ((OMX_TICKS)vb.timestamp.tv_sec * 1000000LL +
                                             (OMX_TICKS)vb.timestamp.tv_usec);
            OMX_U32 out_flags = is_last ? OMX_BUFFERFLAG_EOS : 0;
            if (csd_only) {
                out_flags |= OMX_BUFFERFLAG_CODECCONFIG | OMX_BUFFERFLAG_ENDOFFRAME;
            } else if (c->desc->encoder) {
                out_flags |= OMX_BUFFERFLAG_ENDOFFRAME;
                if ((vb.flags & V4L2_BUF_FLAG_KEYFRAME) || oh_csd != NULL)
                    out_flags |= OMX_BUFFERFLAG_SYNCFRAME;
            }
            oh->nFlags     = out_flags;
            if (is_last)
                c->eos_signaled = true;

            OMX_CALLBACKTYPE cb = c->cb;
            OMX_PTR ad = c->app_data;
            pthread_mutex_unlock(&c->lock);
            if (oh_csd && cb.FillBufferDone) cb.FillBufferDone(&c->omx, ad, oh_csd);
            if (cb.FillBufferDone) cb.FillBufferDone(&c->omx, ad, oh);
            if (is_last && cb.EventHandler)
                cb.EventHandler(&c->omx, ad, OMX_EventBufferFlag,
                                PORT_OUT, OMX_BUFFERFLAG_EOS, NULL);
            pthread_mutex_lock(&c->lock);
        }

        pthread_mutex_unlock(&c->lock);
    }
    return NULL;
}

/* ---- OMX_COMPONENTTYPE Method Implementations ---- */

static OMX_ERRORTYPE comp_GetComponentVersion(
    OMX_HANDLETYPE hComp, OMX_STRING pName, OMX_VERSIONTYPE *pCompVer,
    OMX_VERSIONTYPE *pSpecVer, OMX_UUIDTYPE *pUUID)
{
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    if (pName) strncpy(pName, c->desc->name, OMX_MAX_STRINGNAME_SIZE - 1);
    if (pCompVer) pCompVer->nVersion = 0x00000101u;
    if (pSpecVer) pSpecVer->nVersion = 0x00000101u;
    if (pUUID) memset(pUUID, 0, sizeof(OMX_UUIDTYPE));
    return OMX_ErrorNone;
}

static void flush_port_locked(VidcComp *c, uint32_t port)
{
    if (port == PORT_IN) {
        if (c->in_streaming && c->v4l2_fd >= 0) {
            uint32_t t = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
            xioctl(c->v4l2_fd, VIDIOC_STREAMOFF, &t);
            c->in_streaming = false;
            for (uint32_t i = 0; i < c->v4l2_in_cnt; i++) {
                c->v4l2_in[i].queued = false;
                if (c->v4l2_in[i].bound_omx_in) {
                    OMX_BUFFERHEADERTYPE *ih = c->v4l2_in[i].bound_omx_in;
                    c->v4l2_in[i].bound_omx_in = NULL;
                    ih->nFilledLen = 0;
                    OMX_CALLBACKTYPE cb = c->cb;
                    OMX_PTR ad = c->app_data;
                    pthread_mutex_unlock(&c->lock);
                    if (cb.EmptyBufferDone) cb.EmptyBufferDone(&c->omx, ad, ih);
                    pthread_mutex_lock(&c->lock);
                }
            }
        }
        uint32_t n_in = c->pending_in.count;
        while (n_in-- > 0 && c->pending_in.count > 0) {
            OMX_BUFFERHEADERTYPE *ih = q_pop(&c->pending_in);
            ih->nFilledLen = 0;
            OMX_CALLBACKTYPE cb = c->cb;
            OMX_PTR ad = c->app_data;
            pthread_mutex_unlock(&c->lock);
            if (cb.EmptyBufferDone) cb.EmptyBufferDone(&c->omx, ad, ih);
            pthread_mutex_lock(&c->lock);
        }
        c->eos_sent = false;
        if (c->v4l2_configured && c->v4l2_fd >= 0 && c->state == OMX_StateExecuting) {
            uint32_t t = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
            if (xioctl(c->v4l2_fd, VIDIOC_STREAMON, &t) == 0)
                c->in_streaming = true;
        }
    } else if (port == PORT_OUT) {
        if (c->out_streaming && c->v4l2_fd >= 0) {
            uint32_t t = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
            xioctl(c->v4l2_fd, VIDIOC_STREAMOFF, &t);
            c->out_streaming = false;
            for (uint32_t i = 0; i < c->v4l2_out_cnt; i++)
                c->v4l2_out[i].queued = false;
        }
        uint32_t n_out = c->pending_out.count;
        while (n_out-- > 0 && c->pending_out.count > 0) {
            OMX_BUFFERHEADERTYPE *oh = q_pop(&c->pending_out);
            oh->nFilledLen = 0;
            OMX_CALLBACKTYPE cb = c->cb;
            OMX_PTR ad = c->app_data;
            pthread_mutex_unlock(&c->lock);
            if (cb.FillBufferDone) cb.FillBufferDone(&c->omx, ad, oh);
            pthread_mutex_lock(&c->lock);
        }
        c->eos_signaled = false;
        c->enc_csd_sent = false;
        if (c->v4l2_configured && c->v4l2_fd >= 0 && c->state == OMX_StateExecuting) {
            for (uint32_t i = 0; i < c->v4l2_out_cnt; i++)
                v4l2_queue_capture_slot(c, i);
            uint32_t t = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
            if (xioctl(c->v4l2_fd, VIDIOC_STREAMON, &t) == 0)
                c->out_streaming = true;
        }
    }
}

static bool ports_populated_locked(const VidcComp *c)
{
    bool in_ok  = !c->port_enabled[PORT_IN]  || (c->in_hdr_cnt  >= c->in_buf_cnt_actual);
    bool out_ok = !c->port_enabled[PORT_OUT] || (c->out_hdr_cnt >= c->out_buf_cnt_actual);
    return in_ok && out_ok;
}

static bool ports_unpopulated_locked(const VidcComp *c)
{
    return c->in_hdr_cnt == 0 && c->out_hdr_cnt == 0;
}

/* Complete any deferred OMX IL 1.1.2 state/port command once buffers are populated/freed */
static void check_pending_cmds_and_unlock(VidcComp *c)
{
    OMX_CALLBACKTYPE cb = c->cb;
    OMX_PTR ad = c->app_data;
    int emit_state = -1;
    int emit_dis = -1;
    int emit_ena = -1;

    if (c->pending_state == OMX_StateIdle && c->state == OMX_StateLoaded &&
        ports_populated_locked(c)) {
        c->state = OMX_StateIdle;
        c->pending_state = OMX_StateInvalid;
        emit_state = OMX_StateIdle;
    } else if (c->pending_state == OMX_StateLoaded && c->state == OMX_StateIdle &&
               ports_unpopulated_locked(c)) {
        v4l2_close_all(c);
        c->state = OMX_StateLoaded;
        c->pending_state = OMX_StateInvalid;
        emit_state = OMX_StateLoaded;
    }

    for (uint32_t p = 0; p < 2; p++) {
        uint32_t cnt = (p == PORT_IN) ? c->in_hdr_cnt : c->out_hdr_cnt;
        uint32_t req = (p == PORT_IN) ? c->in_buf_cnt_actual : c->out_buf_cnt_actual;
        if (c->pending_port_disable[p] && cnt == 0) {
            c->pending_port_disable[p] = false;
            emit_dis = (int)p;
        }
        if (c->pending_port_enable[p] && cnt >= req) {
            c->pending_port_enable[p] = false;
            emit_ena = (int)p;
            pthread_cond_broadcast(&c->cond);
            wake_worker(c);
        }
    }
    pthread_mutex_unlock(&c->lock);

    if (emit_state >= 0 && cb.EventHandler)
        cb.EventHandler(&c->omx, ad, OMX_EventCmdComplete,
                        OMX_CommandStateSet, (OMX_U32)emit_state, NULL);
    if (emit_dis >= 0 && cb.EventHandler)
        cb.EventHandler(&c->omx, ad, OMX_EventCmdComplete,
                        OMX_CommandPortDisable, (OMX_U32)emit_dis, NULL);
    if (emit_ena >= 0 && cb.EventHandler)
        cb.EventHandler(&c->omx, ad, OMX_EventCmdComplete,
                        OMX_CommandPortEnable, (OMX_U32)emit_ena, NULL);
}

static OMX_ERRORTYPE comp_SendCommand(
    OMX_HANDLETYPE hComp, OMX_COMMANDTYPE cmd, OMX_U32 param, OMX_PTR cmdData)
{
    (void)cmdData;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);

    if (cmd == OMX_CommandStateSet) {
        OMX_STATETYPE target = (OMX_STATETYPE)param;
        if (target == OMX_StateIdle && c->state == OMX_StateLoaded) {
            /* Standard OMX IL 1.1.2: Loaded -> Idle completes after all enabled ports populate */
            c->pending_state = OMX_StateIdle;
            check_pending_cmds_and_unlock(c);
            return OMX_ErrorNone;
        }
        if (target == OMX_StateLoaded && c->state == OMX_StateIdle) {
            /* Standard OMX IL 1.1.2: Idle -> Loaded completes after all buffers are freed */
            c->pending_state = OMX_StateLoaded;
            check_pending_cmds_and_unlock(c);
            return OMX_ErrorNone;
        }
        if (target == OMX_StateExecuting && !c->v4l2_configured) {
            if (!v4l2_open_and_configure(c)) {
                pthread_mutex_unlock(&c->lock);
                if (c->cb.EventHandler)
                    c->cb.EventHandler(&c->omx, c->app_data, OMX_EventError,
                                       (OMX_U32)OMX_ErrorHardware, 0, NULL);
                return OMX_ErrorHardware;
            }
        }
        if (target == OMX_StateIdle && c->state == OMX_StateExecuting) {
            c->state = OMX_StateIdle;
            flush_port_locked(c, PORT_IN);
            flush_port_locked(c, PORT_OUT);
        }
        if (target == OMX_StateLoaded) {
            c->state = OMX_StateLoaded;
            v4l2_close_all(c);
        }
        c->state = target;
        c->pending_state = OMX_StateInvalid;
        pthread_cond_broadcast(&c->cond);
        wake_worker(c);
        OMX_CALLBACKTYPE cb = c->cb;
        OMX_PTR ad = c->app_data;
        pthread_mutex_unlock(&c->lock);
        if (cb.EventHandler)
            cb.EventHandler(&c->omx, ad, OMX_EventCmdComplete, OMX_CommandStateSet, param, NULL);
        return OMX_ErrorNone;
    }

    if (cmd == OMX_CommandFlush) {
        if (param == PORT_IN || param == OMX_ALL)
            flush_port_locked(c, PORT_IN);
        if (param == PORT_OUT || param == OMX_ALL)
            flush_port_locked(c, PORT_OUT);
        OMX_CALLBACKTYPE cb = c->cb;
        OMX_PTR ad = c->app_data;
        pthread_mutex_unlock(&c->lock);
        if (cb.EventHandler) {
            if (param == OMX_ALL) {
                cb.EventHandler(&c->omx, ad, OMX_EventCmdComplete, OMX_CommandFlush, PORT_IN, NULL);
                cb.EventHandler(&c->omx, ad, OMX_EventCmdComplete, OMX_CommandFlush, PORT_OUT, NULL);
            } else {
                cb.EventHandler(&c->omx, ad, OMX_EventCmdComplete, OMX_CommandFlush, param, NULL);
            }
        }
        return OMX_ErrorNone;
    }

    if (cmd == OMX_CommandPortDisable) {
        if (param == PORT_IN || param == OMX_ALL) {
            c->port_enabled[PORT_IN] = false;
            flush_port_locked(c, PORT_IN);
            c->pending_port_disable[PORT_IN] = true;
        }
        if (param == PORT_OUT || param == OMX_ALL) {
            c->port_enabled[PORT_OUT] = false;
            flush_port_locked(c, PORT_OUT);
            c->pending_port_disable[PORT_OUT] = true;
        }
        check_pending_cmds_and_unlock(c);
        return OMX_ErrorNone;
    }

    if (cmd == OMX_CommandPortEnable) {
        if (param == PORT_IN || param == OMX_ALL) {
            c->port_enabled[PORT_IN] = true;
            c->pending_port_enable[PORT_IN] = true;
        }
        if (param == PORT_OUT || param == OMX_ALL) {
            c->port_enabled[PORT_OUT] = true;
            c->pending_port_enable[PORT_OUT] = true;
        }
        check_pending_cmds_and_unlock(c);
        return OMX_ErrorNone;
    }

    pthread_mutex_unlock(&c->lock);
    return OMX_ErrorUnsupportedSetting;
}

static OMX_ERRORTYPE comp_GetParameter(OMX_HANDLETYPE hComp, OMX_INDEXTYPE idx, OMX_PTR param)
{
    if (!param) return OMX_ErrorBadParameter;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);
    OMX_ERRORTYPE err = OMX_ErrorNone;

    switch ((uint32_t)idx) {
    case OMX_IndexParamVideoInit: {
        OMX_PORT_PARAM_TYPE *p = (OMX_PORT_PARAM_TYPE *)param;
        p->nPorts = 2;
        p->nStartPortNumber = 0;
        break;
    }
    case OMX_IndexParamStandardComponentRole: {
        OMX_PARAM_COMPONENTROLETYPE *r = (OMX_PARAM_COMPONENTROLETYPE *)param;
        strncpy((char *)r->cRole, c->desc->role, OMX_MAX_STRINGNAME_SIZE - 1);
        break;
    }
    case OMX_IndexParamPortDefinition: {
        OMX_PARAM_PORTDEFINITIONTYPE *def = (OMX_PARAM_PORTDEFINITIONTYPE *)param;
        def->eDomain = OMX_PortDomainVideo;
        if (def->nPortIndex == PORT_IN) {
            def->eDir                = OMX_DirInput;
            def->nBufferCountActual  = c->in_buf_cnt_actual;
            def->nBufferCountMin     = c->in_buf_cnt_min;
            def->nBufferSize         = c->in_buf_size;
            def->bEnabled            = c->port_enabled[PORT_IN] ? OMX_TRUE : OMX_FALSE;
            def->bPopulated          = (c->in_hdr_cnt >= c->in_buf_cnt_actual) ? OMX_TRUE : OMX_FALSE;
            def->format.video.nFrameWidth        = c->width;
            def->format.video.nFrameHeight       = c->height;
            def->format.video.nStride            = (OMX_S32)(c->desc->encoder ? c->stride : c->width);
            def->format.video.nSliceHeight       = c->desc->encoder ? c->slice_height : c->height;
            def->format.video.xFramerate         = c->fps_q16;
            def->format.video.eCompressionFormat = c->desc->encoder
                                                       ? OMX_VIDEO_CodingUnused
                                                       : (OMX_VIDEO_CODINGTYPE)c->desc->omx_coding;
            def->format.video.eColorFormat       = c->desc->encoder
                                                       ? OMX_COLOR_FormatYUV420SemiPlanar
                                                       : OMX_COLOR_FormatUnused;
        } else if (def->nPortIndex == PORT_OUT) {
            def->eDir                = OMX_DirOutput;
            def->nBufferCountActual  = c->out_buf_cnt_actual;
            def->nBufferCountMin     = c->out_buf_cnt_min;
            def->nBufferSize         = c->out_buf_size;
            def->bEnabled            = c->port_enabled[PORT_OUT] ? OMX_TRUE : OMX_FALSE;
            def->bPopulated          = (c->out_hdr_cnt >= c->out_buf_cnt_actual) ? OMX_TRUE : OMX_FALSE;
            def->format.video.nFrameWidth        = c->width;
            def->format.video.nFrameHeight       = c->height;
            def->format.video.nStride            = (OMX_S32)c->stride;
            def->format.video.nSliceHeight       = c->slice_height;
            def->format.video.xFramerate         = c->fps_q16;
            def->format.video.eCompressionFormat = c->desc->encoder
                                                       ? (OMX_VIDEO_CODINGTYPE)c->desc->omx_coding
                                                       : OMX_VIDEO_CodingUnused;
            def->format.video.eColorFormat       = c->desc->encoder
                                                       ? OMX_COLOR_FormatUnused
                                                       : OMX_COLOR_FormatYUV420SemiPlanar;
        } else {
            err = OMX_ErrorBadPortIndex;
        }
        break;
    }
    case OMX_IndexParamVideoPortFormat: {
        OMX_VIDEO_PARAM_PORTFORMATTYPE *pf = (OMX_VIDEO_PARAM_PORTFORMATTYPE *)param;
        if (pf->nIndex > 0) {
            err = OMX_ErrorNoMore;
        } else if (pf->nPortIndex == PORT_IN) {
            pf->eCompressionFormat = c->desc->encoder
                                         ? OMX_VIDEO_CodingUnused
                                         : (OMX_VIDEO_CODINGTYPE)c->desc->omx_coding;
            pf->eColorFormat       = c->desc->encoder
                                         ? OMX_COLOR_FormatYUV420SemiPlanar
                                         : OMX_COLOR_FormatUnused;
            pf->xFramerate         = c->fps_q16;
        } else {
            pf->eCompressionFormat = c->desc->encoder
                                         ? (OMX_VIDEO_CODINGTYPE)c->desc->omx_coding
                                         : OMX_VIDEO_CodingUnused;
            pf->eColorFormat       = c->desc->encoder
                                         ? OMX_COLOR_FormatUnused
                                         : OMX_COLOR_FormatYUV420SemiPlanar;
            pf->xFramerate         = c->fps_q16;
        }
        break;
    }
    case OMX_IndexCodecVideoPortFormat: {
        struct CodecVideoPortFormatParam *pf = (struct CodecVideoPortFormatParam *)param;
        bool compressed_port = c->desc->encoder ? (pf->portIndex == PORT_OUT)
                                                : (pf->portIndex == PORT_IN);
        if (c->desc->encoder && !compressed_port) {
            static const uint32_t enc_fmts[] = {
                OHOS_PIXEL_FMT_YCBCR_420_SP, OHOS_PIXEL_FMT_YCRCB_420_SP,
                OHOS_PIXEL_FMT_YCBCR_420_P,  OHOS_PIXEL_FMT_RGBA_8888,
            };
            if (pf->codecColorIndex >= 4u) {
                err = OMX_ErrorNoMore;
            } else {
                pf->codecColorFormat    = enc_fmts[pf->codecColorIndex];
                pf->codecCompressFormat = 0;
                pf->framerate           = c->fps_q16;
            }
        } else if (pf->codecColorIndex > 0) {
            err = OMX_ErrorNoMore;
        } else {
            pf->codecColorFormat    = c->ohos_color_fmt;
            pf->codecCompressFormat = compressed_port ? c->desc->omx_coding : 0;
            pf->framerate           = c->fps_q16;
        }
        break;
    }
    case OMX_IndexParamSupportBufferType: {
        struct SupportBufferType *sb = (struct SupportBufferType *)param;
        if (sb->portIndex == PORT_IN)
            sb->bufferTypes = c->desc->encoder
                                  ? CODEC_BUFFER_TYPE_DYNAMIC_HANDLE | CODEC_BUFFER_TYPE_HANDLE |
                                    CODEC_BUFFER_TYPE_AVSHARE_MEM_FD
                                  : CODEC_BUFFER_TYPE_AVSHARE_MEM_FD;
        else
            sb->bufferTypes = c->desc->encoder
                                  ? CODEC_BUFFER_TYPE_AVSHARE_MEM_FD
                                  : CODEC_BUFFER_TYPE_DYNAMIC_HANDLE | CODEC_BUFFER_TYPE_HANDLE |
                                    CODEC_BUFFER_TYPE_AVSHARE_MEM_FD;
        break;
    }
    case OMX_IndexParamSupportBufferTypeV2: {
        struct SupportBufferTypeV2 *sb2 = (struct SupportBufferTypeV2 *)param;
        sb2->supportedAllocBufTypes = 0;
        if (sb2->portIndex == PORT_IN)
            sb2->supportedUseBufTypes = c->desc->encoder
                                            ? CODEC_BUFFER_TYPE_DYNAMIC_HANDLE | CODEC_BUFFER_TYPE_HANDLE |
                                              CODEC_BUFFER_TYPE_AVSHARE_MEM_FD
                                            : CODEC_BUFFER_TYPE_AVSHARE_MEM_FD;
        else
            sb2->supportedUseBufTypes = c->desc->encoder
                                            ? CODEC_BUFFER_TYPE_AVSHARE_MEM_FD
                                            : CODEC_BUFFER_TYPE_DYNAMIC_HANDLE | CODEC_BUFFER_TYPE_HANDLE |
                                              CODEC_BUFFER_TYPE_AVSHARE_MEM_FD;
        break;
    }
    case OMX_IndexParamGetBufferHandleUsage: {
        struct GetBufferHandleUsageParams *u = (struct GetBufferHandleUsageParams *)param;
        if (c->desc->encoder) {
            u->usage = HOA_HBM_USE_CPU_READ | HOA_HBM_USE_CPU_WRITE |
                       HOA_HBM_USE_MEM_DMA | HOA_HBM_USE_HW_RENDER |
                       HOA_HBM_USE_VIDEO_ENCODER;
        } else {
            u->usage = HOA_HBM_USE_CPU_READ | HOA_HBM_USE_CPU_WRITE |
                       HOA_HBM_USE_MEM_DMA | HOA_HBM_USE_HW_TEXTURE |
                       HOA_HBM_USE_HW_COMPOSER | HOA_HBM_USE_VIDEO_DECODER;
        }
        break;
    }
    case OMX_IndexParamVideoProfileLevelQuerySupported: {
        OMX_VIDEO_PARAM_PROFILELEVELTYPE *pl = (OMX_VIDEO_PARAM_PROFILELEVELTYPE *)param;
        if (c->desc->v4l2_fourcc == V4L2_PIX_FMT_H264) {
            static const OMX_VIDEO_AVCPROFILETYPE enc_profiles[] = {
                OMX_VIDEO_AVCProfileBaseline, OMX_VIDEO_AVCProfileMain, OMX_VIDEO_AVCProfileHigh,
            };
            uint32_t max_profiles = c->desc->encoder ? 3u : 1u;
            if (pl->nProfileIndex >= max_profiles) {
                err = OMX_ErrorNoMore;
            } else {
                pl->eProfile = c->desc->encoder ? enc_profiles[pl->nProfileIndex]
                                                : OMX_VIDEO_AVCProfileHigh;
                pl->eLevel = OMX_VIDEO_AVCLevel51;
            }
        } else if (c->desc->v4l2_fourcc == V4L2_PIX_FMT_HEVC) {
            static const uint32_t hevc_profiles[] = {
                CODEC_HEVC_PROFILE_MAIN, CODEC_HEVC_PROFILE_MAIN10,
            };
            if (pl->nProfileIndex >= 2u) {
                err = OMX_ErrorNoMore;
            } else {
                pl->eProfile = hevc_profiles[pl->nProfileIndex];
                pl->eLevel = CODEC_HEVC_HIGH_TIER_LEVEL51;
            }
        } else {
            err = OMX_ErrorNoMore;
        }
        break;
    }
    case OMX_IndexParamVideoBitrate: {
        OMX_VIDEO_PARAM_BITRATETYPE *br = (OMX_VIDEO_PARAM_BITRATETYPE *)param;
        if (!c->desc->encoder || br->nPortIndex != PORT_OUT) {
            err = OMX_ErrorBadPortIndex;
        } else {
            br->eControlRate = c->control_rate;
            br->nTargetBitrate = c->bitrate;
        }
        break;
    }
    case OMX_IndexParamVideoAvc: {
        OMX_VIDEO_PARAM_AVCTYPE *avc = (OMX_VIDEO_PARAM_AVCTYPE *)param;
        if (c->desc->v4l2_fourcc != V4L2_PIX_FMT_H264) {
            err = OMX_ErrorUnsupportedIndex;
        } else {
            avc->nPFrames = c->gop_size > 0 ? c->gop_size - 1u : 0;
            avc->nBFrames = 0;
            avc->eProfile = c->avc_profile;
            avc->eLevel = c->avc_level;
        }
        break;
    }
    case OMX_IndexParamVideoHevc: {
        struct CodecVideoParamHevc *hevc = (struct CodecVideoParamHevc *)param;
        if (c->desc->v4l2_fourcc != V4L2_PIX_FMT_HEVC) {
            err = OMX_ErrorUnsupportedIndex;
        } else {
            hevc->keyFrameInterval = c->gop_size;
            hevc->profile = (enum CodecHevcProfile)c->hevc_profile;
            hevc->level = (enum CodecHevcLevel)c->hevc_level;
        }
        break;
    }
    case OMX_IndexColorAspects:
        break;
    default:
        err = OMX_ErrorUnsupportedIndex;
        break;
    }

    pthread_mutex_unlock(&c->lock);
    return err;
}

static OMX_ERRORTYPE comp_SetParameter(OMX_HANDLETYPE hComp, OMX_INDEXTYPE idx, OMX_PTR param)
{
    if (!param) return OMX_ErrorBadParameter;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);
    OMX_ERRORTYPE err = OMX_ErrorNone;

    switch ((uint32_t)idx) {
    case OMX_IndexParamStandardComponentRole:
    case OMX_IndexParamProcessName:
    case OMX_IndexParamLowLatency:
    case OMX_IndexParamOperatingRate:
    case OMX_IndexColorAspects:
    case OMX_IndexCodecExtEnableNativeBuffer:
    case OMX_IndexParamConsumerUsage:
    case OMX_IndexParamBufferRecycle:
    case OMX_IndexParamMasteringDisplayColourVolume:
    case OMX_IndexParamContentLightLevel:
    case OMX_IndexParamCodecScenario:
        break;
    case OMX_IndexParamVideoBitrate: {
        const OMX_VIDEO_PARAM_BITRATETYPE *br = (const OMX_VIDEO_PARAM_BITRATETYPE *)param;
        if (!c->desc->encoder || br->nPortIndex != PORT_OUT) {
            err = OMX_ErrorBadPortIndex;
        } else if (br->nTargetBitrate == 0 || br->nTargetBitrate > 100000000u) {
            err = OMX_ErrorBadParameter;
        } else {
            c->bitrate = br->nTargetBitrate;
            c->control_rate = br->eControlRate;
        }
        break;
    }
    case OMX_IndexParamVideoAvc: {
        const OMX_VIDEO_PARAM_AVCTYPE *avc = (const OMX_VIDEO_PARAM_AVCTYPE *)param;
        if (c->desc->v4l2_fourcc != V4L2_PIX_FMT_H264) {
            err = OMX_ErrorUnsupportedIndex;
        } else {
            c->gop_size = avc->nPFrames + 1u;
            if (c->gop_size == 0 || c->gop_size > 600u) c->gop_size = 60u;
            c->avc_profile = avc->eProfile;
            c->avc_level = avc->eLevel;
        }
        break;
    }
    case OMX_IndexParamVideoHevc: {
        const struct CodecVideoParamHevc *hevc = (const struct CodecVideoParamHevc *)param;
        if (c->desc->v4l2_fourcc != V4L2_PIX_FMT_HEVC) {
            err = OMX_ErrorUnsupportedIndex;
        } else {
            c->gop_size = hevc->keyFrameInterval;
            if (c->gop_size == 0 || c->gop_size > 600u) c->gop_size = 60u;
            c->hevc_profile = (uint32_t)hevc->profile;
            c->hevc_level = (uint32_t)hevc->level;
        }
        break;
    }
    case OMX_IndexParamPortDefinition: {
        const OMX_PARAM_PORTDEFINITIONTYPE *def = (const OMX_PARAM_PORTDEFINITIONTYPE *)param;
        if (def->format.video.nFrameWidth > 0 && def->format.video.nFrameHeight > 0) {
            c->width        = def->format.video.nFrameWidth;
            c->height       = def->format.video.nFrameHeight;
            c->crop_w       = c->width;
            c->crop_h       = c->height;
            if (c->desc->encoder && def->nPortIndex == PORT_IN) {
                c->stride = def->format.video.nStride >= (OMX_S32)c->width
                                ? (uint32_t)def->format.video.nStride
                                : align_up(c->width, 64);
                c->slice_height = def->format.video.nSliceHeight >= (OMX_U32)c->height
                                      ? (uint32_t)def->format.video.nSliceHeight
                                      : c->height;
                c->in_buf_size = c->stride * c->slice_height * 3u / 2u;
            } else if (!c->desc->encoder) {
                c->stride       = align_up(c->width, 64);
                c->slice_height = c->height;
                c->out_buf_size = c->stride * c->slice_height * 3u / 2u;
            }
        }
        if (def->format.video.xFramerate > 0)
            c->fps_q16 = def->format.video.xFramerate;
        if (def->nPortIndex == PORT_IN) {
            if (def->nBufferCountActual >= c->in_buf_cnt_min && def->nBufferCountActual <= MAX_OMX_BUFS)
                c->in_buf_cnt_actual = def->nBufferCountActual;
            if (def->nBufferSize >= 65536u && def->nBufferSize <= 16u * 1024u * 1024u)
                c->in_buf_size = def->nBufferSize;
        } else if (def->nPortIndex == PORT_OUT) {
            if (def->nBufferCountActual >= c->out_buf_cnt_min && def->nBufferCountActual <= MAX_OMX_BUFS)
                c->out_buf_cnt_actual = def->nBufferCountActual;
            if (c->desc->encoder && def->nBufferSize >= 4096u &&
                def->nBufferSize <= 16u * 1024u * 1024u)
                c->out_buf_size = def->nBufferSize;
        }
        break;
    }
    case OMX_IndexParamVideoPortFormat: {
        const OMX_VIDEO_PARAM_PORTFORMATTYPE *pf = (const OMX_VIDEO_PARAM_PORTFORMATTYPE *)param;
        if (pf->xFramerate > 0) c->fps_q16 = pf->xFramerate;
        break;
    }
    case OMX_IndexCodecVideoPortFormat: {
        const struct CodecVideoPortFormatParam *pf = (const struct CodecVideoPortFormatParam *)param;
        bool raw_port = c->desc->encoder ? (pf->portIndex == PORT_IN) : (pf->portIndex == PORT_OUT);
        if (raw_port && pf->codecColorFormat != 0)
            c->ohos_color_fmt = pf->codecColorFormat;
        if (pf->framerate > 0) c->fps_q16 = pf->framerate;
        break;
    }
    case OMX_IndexParamUseBufferType: {
        const struct UseBufferType *ub = (const struct UseBufferType *)param;
        if (ub->portIndex == PORT_IN) c->in_buf_type = ub->bufferType;
        else if (ub->portIndex == PORT_OUT) c->out_buf_type = ub->bufferType;
        break;
    }
    case OMX_IndexParamAllocBufferType:
        err = OMX_ErrorUnsupportedSetting;
        break;
    default:
        err = OMX_ErrorUnsupportedIndex;
        break;
    }

    pthread_mutex_unlock(&c->lock);
    return err;
}

static OMX_ERRORTYPE comp_GetConfig(OMX_HANDLETYPE hComp, OMX_INDEXTYPE idx, OMX_PTR cfg)
{
    if (!cfg) return OMX_ErrorBadParameter;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);
    OMX_ERRORTYPE err = OMX_ErrorNone;

    if (idx == OMX_IndexConfigCommonOutputCrop) {
        OMX_CONFIG_RECTTYPE *r = (OMX_CONFIG_RECTTYPE *)cfg;
        r->nLeft   = (OMX_S32)c->crop_left;
        r->nTop    = (OMX_S32)c->crop_top;
        r->nWidth  = c->crop_w ? c->crop_w : c->width;
        r->nHeight = c->crop_h ? c->crop_h : c->height;
    } else if (idx == OMX_IndexConfigVideoBitrate) {
        OMX_VIDEO_CONFIG_BITRATETYPE *br = (OMX_VIDEO_CONFIG_BITRATETYPE *)cfg;
        if (!c->desc->encoder || br->nPortIndex != PORT_OUT)
            err = OMX_ErrorBadPortIndex;
        else
            br->nEncodeBitrate = c->bitrate;
    } else if (idx == OMX_IndexConfigVideoFramerate) {
        OMX_CONFIG_FRAMERATETYPE *fr = (OMX_CONFIG_FRAMERATETYPE *)cfg;
        if (!c->desc->encoder || fr->nPortIndex != PORT_IN)
            err = OMX_ErrorBadPortIndex;
        else
            fr->xEncodeFramerate = c->fps_q16;
    } else if ((uint32_t)idx == OMX_IndexColorAspects) {
        err = OMX_ErrorNone;
    } else {
        err = OMX_ErrorUnsupportedIndex;
    }

    pthread_mutex_unlock(&c->lock);
    return err;
}

static OMX_ERRORTYPE comp_SetConfig(OMX_HANDLETYPE hComp, OMX_INDEXTYPE idx, OMX_PTR cfg)
{
    if (!cfg) return OMX_ErrorBadParameter;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);
    OMX_ERRORTYPE err = OMX_ErrorNone;

    if (idx == OMX_IndexConfigVideoBitrate) {
        const OMX_VIDEO_CONFIG_BITRATETYPE *br = (const OMX_VIDEO_CONFIG_BITRATETYPE *)cfg;
        if (!c->desc->encoder || br->nPortIndex != PORT_OUT) {
            err = OMX_ErrorBadPortIndex;
        } else if (br->nEncodeBitrate == 0 || br->nEncodeBitrate > 100000000u) {
            err = OMX_ErrorBadParameter;
        } else if (!c->v4l2_configured ||
                   v4l2_set_ctrl(c, V4L2_CID_MPEG_VIDEO_BITRATE,
                                 (int32_t)br->nEncodeBitrate, "dynamic_bitrate", true)) {
            c->bitrate = br->nEncodeBitrate;
        } else {
            err = OMX_ErrorHardware;
        }
    } else if (idx == OMX_IndexConfigVideoFramerate) {
        const OMX_CONFIG_FRAMERATETYPE *fr = (const OMX_CONFIG_FRAMERATETYPE *)cfg;
        if (!c->desc->encoder || fr->nPortIndex != PORT_IN) {
            err = OMX_ErrorBadPortIndex;
        } else if (fr->xEncodeFramerate == 0 || fr->xEncodeFramerate > (240u << 16)) {
            err = OMX_ErrorBadParameter;
        } else {
            OMX_U32 old_fps = c->fps_q16;
            c->fps_q16 = fr->xEncodeFramerate;
            if (c->v4l2_configured && !v4l2_set_encoder_framerate(c)) {
                c->fps_q16 = old_fps;
                err = OMX_ErrorHardware;
            }
        }
    } else if (idx == OMX_IndexConfigVideoIntraVOPRefresh) {
        const OMX_CONFIG_INTRAREFRESHVOPTYPE *ir = (const OMX_CONFIG_INTRAREFRESHVOPTYPE *)cfg;
        if (!c->desc->encoder || ir->nPortIndex != PORT_OUT) {
            err = OMX_ErrorBadPortIndex;
        } else if (ir->IntraRefreshVOP && c->v4l2_configured &&
                   !v4l2_set_ctrl(c, V4L2_CID_MPEG_VIDEO_FORCE_KEY_FRAME, 0, "force_key_frame", true)) {
            err = OMX_ErrorHardware;
        }
    }

    pthread_mutex_unlock(&c->lock);
    return err;
}

static OMX_ERRORTYPE comp_GetExtensionIndex(OMX_HANDLETYPE hComp, OMX_STRING name, OMX_INDEXTYPE *pIdx)
{
    (void)hComp;
    if (!name || !pIdx) return OMX_ErrorBadParameter;
    if (strstr(name, "enableNativeBuffer")) {
        *pIdx = (OMX_INDEXTYPE)OMX_IndexCodecExtEnableNativeBuffer;
        return OMX_ErrorNone;
    }
    if (strstr(name, "getGraphicBufferUsage")) {
        *pIdx = (OMX_INDEXTYPE)OMX_IndexParamGetBufferHandleUsage;
        return OMX_ErrorNone;
    }
    return OMX_ErrorUnsupportedIndex;
}

static OMX_ERRORTYPE comp_GetState(OMX_HANDLETYPE hComp, OMX_STATETYPE *pState)
{
    if (!pState) return OMX_ErrorBadParameter;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);
    *pState = c->state;
    pthread_mutex_unlock(&c->lock);
    return OMX_ErrorNone;
}

static OMX_ERRORTYPE comp_TunnelRequest(
    OMX_HANDLETYPE hComp, OMX_U32 port, OMX_HANDLETYPE peer, OMX_U32 peerPort, OMX_TUNNELSETUPTYPE *setup)
{
    (void)hComp; (void)port; (void)peer; (void)peerPort; (void)setup;
    return OMX_ErrorNotImplemented;
}

static OMX_ERRORTYPE comp_UseBuffer(
    OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE **ppBufHdr, OMX_U32 port,
    OMX_PTR pAppPrivate, OMX_U32 nSizeBytes, OMX_U8 *pBuffer)
{
    if (!ppBufHdr) return OMX_ErrorBadParameter;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    OMX_BUFFERHEADERTYPE *h = (OMX_BUFFERHEADERTYPE *)calloc(1, sizeof(*h));
    if (!h) return OMX_ErrorInsufficientResources;

    h->nSize            = sizeof(*h);
    h->nVersion.nVersion = 0x00000101u;
    h->pBuffer          = pBuffer;
    h->nAllocLen        = nSizeBytes;
    h->pAppPrivate      = pAppPrivate;
    h->nInputPortIndex  = (port == PORT_IN) ? PORT_IN : OMX_ALL;
    h->nOutputPortIndex = (port == PORT_OUT) ? PORT_OUT : OMX_ALL;

    pthread_mutex_lock(&c->lock);
    if (port == PORT_IN && c->in_hdr_cnt < MAX_OMX_BUFS) {
        c->in_hdrs[c->in_hdr_cnt] = h;
        c->in_hdr_owned[c->in_hdr_cnt] = false;
        c->in_hdr_cnt++;
    } else if (port == PORT_OUT && c->out_hdr_cnt < MAX_OMX_BUFS) {
        c->out_hdrs[c->out_hdr_cnt] = h;
        c->out_hdr_owned[c->out_hdr_cnt] = false;
        c->out_hdr_cnt++;
    } else {
        pthread_mutex_unlock(&c->lock);
        free(h);
        return OMX_ErrorInsufficientResources;
    }
    *ppBufHdr = h;
    check_pending_cmds_and_unlock(c);
    return OMX_ErrorNone;
}

static OMX_ERRORTYPE comp_AllocateBuffer(
    OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE **ppBufHdr, OMX_U32 port,
    OMX_PTR pAppPrivate, OMX_U32 nSizeBytes)
{
    if (!ppBufHdr || nSizeBytes == 0) return OMX_ErrorBadParameter;
    OMX_U8 *mem = (OMX_U8 *)calloc(1, nSizeBytes);
    if (!mem) return OMX_ErrorInsufficientResources;
    OMX_ERRORTYPE err = comp_UseBuffer(hComp, ppBufHdr, port, pAppPrivate, nSizeBytes, mem);
    if (err != OMX_ErrorNone) {
        free(mem);
        return err;
    }
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);
    if (port == PORT_IN && c->in_hdr_cnt > 0) c->in_hdr_owned[c->in_hdr_cnt - 1] = true;
    else if (port == PORT_OUT && c->out_hdr_cnt > 0) c->out_hdr_owned[c->out_hdr_cnt - 1] = true;
    pthread_mutex_unlock(&c->lock);
    return OMX_ErrorNone;
}

static OMX_ERRORTYPE comp_FreeBuffer(OMX_HANDLETYPE hComp, OMX_U32 port, OMX_BUFFERHEADERTYPE *pBuf)
{
    if (!pBuf) return OMX_ErrorNone;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);
    OMX_BUFFERHEADERTYPE **arr = (port == PORT_IN) ? c->in_hdrs : c->out_hdrs;
    bool *owned = (port == PORT_IN) ? c->in_hdr_owned : c->out_hdr_owned;
    uint32_t *cnt = (port == PORT_IN) ? &c->in_hdr_cnt : &c->out_hdr_cnt;
    for (uint32_t i = 0; i < *cnt; i++) {
        if (arr[i] == pBuf) {
            if (owned[i] && pBuf->pBuffer)
                free(pBuf->pBuffer);
            arr[i] = arr[*cnt - 1];
            owned[i] = owned[*cnt - 1];
            (*cnt)--;
            break;
        }
    }
    free(pBuf);
    check_pending_cmds_and_unlock(c);
    return OMX_ErrorNone;
}

static OMX_ERRORTYPE comp_EmptyThisBuffer(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE *pBuf)
{
    if (!pBuf) return OMX_ErrorBadParameter;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);
    if ((c->state != OMX_StateExecuting && c->state != OMX_StatePause) || !c->port_enabled[PORT_IN]) {
        pthread_mutex_unlock(&c->lock);
        return OMX_ErrorIncorrectStateOperation;
    }
    bool ok = q_push(&c->pending_in, pBuf);
    pthread_cond_broadcast(&c->cond);
    wake_worker(c);
    pthread_mutex_unlock(&c->lock);
    return ok ? OMX_ErrorNone : OMX_ErrorInsufficientResources;
}

static OMX_ERRORTYPE comp_FillThisBuffer(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE *pBuf)
{
    if (!pBuf) return OMX_ErrorBadParameter;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);
    if ((c->state != OMX_StateExecuting && c->state != OMX_StatePause) || !c->port_enabled[PORT_OUT]) {
        pthread_mutex_unlock(&c->lock);
        return OMX_ErrorIncorrectStateOperation;
    }
    bool ok = q_push(&c->pending_out, pBuf);
    pthread_cond_broadcast(&c->cond);
    wake_worker(c);
    pthread_mutex_unlock(&c->lock);
    return ok ? OMX_ErrorNone : OMX_ErrorInsufficientResources;
}

static OMX_ERRORTYPE comp_SetCallbacks(
    OMX_HANDLETYPE hComp, OMX_CALLBACKTYPE *pCb, OMX_PTR pAppData)
{
    if (!pCb) return OMX_ErrorBadParameter;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);
    c->cb = *pCb;
    c->app_data = pAppData;
    pthread_mutex_unlock(&c->lock);
    return OMX_ErrorNone;
}

static OMX_ERRORTYPE comp_DeInit(OMX_HANDLETYPE hComp)
{
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    pthread_mutex_lock(&c->lock);
    c->stop_worker = true;
    pthread_cond_broadcast(&c->cond);
    wake_worker(c);
    pthread_mutex_unlock(&c->lock);
    if (c->worker_started) {
        pthread_join(c->worker, NULL);
        c->worker_started = false;
    }
    v4l2_close_all(c);
    if (c->wake_pipe[0] >= 0) close(c->wake_pipe[0]);
    if (c->wake_pipe[1] >= 0) close(c->wake_pipe[1]);
    VLOGI("Destroyed %s (frames_in=%llu frames_out=%llu)",
          c->desc->name, (unsigned long long)c->frames_in, (unsigned long long)c->frames_out);
    pthread_cond_destroy(&c->cond);
    pthread_mutex_destroy(&c->lock);
    return OMX_ErrorNone;
}

static OMX_ERRORTYPE comp_UseEGLImage(
    OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE **ppBufHdr, OMX_U32 port,
    OMX_PTR pAppPrivate, void *eglImage)
{
    (void)hComp; (void)ppBufHdr; (void)port; (void)pAppPrivate; (void)eglImage;
    return OMX_ErrorNotImplemented;
}

static OMX_ERRORTYPE comp_RoleEnum(OMX_HANDLETYPE hComp, OMX_U8 *cRole, OMX_U32 nIndex)
{
    if (nIndex > 0) return OMX_ErrorNoMore;
    VidcComp *c = (VidcComp *)((OMX_COMPONENTTYPE *)hComp)->pComponentPrivate;
    strncpy((char *)cRole, c->desc->role, OMX_MAX_STRINGNAME_SIZE - 1);
    return OMX_ErrorNone;
}

/* ---- Standard OpenMAX IL 1.1.2 Core Exports (6 symbols) ---- */

EXPORT OMX_ERRORTYPE OMX_Init(void)
{
    VLOGI("OMX_Init: SM8650 msm_vidc_v4l2 hardware decoder/encoder core ready (%u comps)",
          NUM_COMPS);
    return OMX_ErrorNone;
}

EXPORT OMX_ERRORTYPE OMX_Deinit(void)
{
    return OMX_ErrorNone;
}

EXPORT OMX_ERRORTYPE OMX_ComponentNameEnum(OMX_STRING cComponentName, OMX_U32 nNameLength, OMX_U32 nIndex)
{
    if (!cComponentName || nNameLength == 0)
        return OMX_ErrorBadParameter;
    if (nIndex >= NUM_COMPS)
        return OMX_ErrorNoMore;
    snprintf(cComponentName, nNameLength, "%s", g_comps[nIndex].name);
    return OMX_ErrorNone;
}

EXPORT OMX_ERRORTYPE OMX_GetRolesOfComponent(OMX_STRING compName, OMX_U32 *pNumRoles, OMX_U8 **roles)
{
    if (!compName || !pNumRoles)
        return OMX_ErrorBadParameter;
    for (uint32_t i = 0; i < NUM_COMPS; i++) {
        if (strcmp(compName, g_comps[i].name) == 0) {
            if (!roles) {
                *pNumRoles = 1;
                return OMX_ErrorNone;
            }
            if (*pNumRoles >= 1 && roles[0]) {
                strncpy((char *)roles[0], g_comps[i].role, OMX_MAX_STRINGNAME_SIZE - 1);
                *pNumRoles = 1;
            }
            return OMX_ErrorNone;
        }
    }
    return OMX_ErrorComponentNotFound;
}

EXPORT OMX_ERRORTYPE OMX_GetHandle(
    OMX_HANDLETYPE *pHandle, OMX_STRING cComponentName,
    OMX_PTR pAppData, OMX_CALLBACKTYPE *pCallBacks)
{
    if (!pHandle || !cComponentName || !pCallBacks)
        return OMX_ErrorBadParameter;

    const CompDesc *desc = NULL;
    for (uint32_t i = 0; i < NUM_COMPS; i++) {
        if (strcmp(cComponentName, g_comps[i].name) == 0) {
            desc = &g_comps[i];
            break;
        }
    }
    if (!desc)
        return OMX_ErrorComponentNotFound;

    VidcComp *c = (VidcComp *)calloc(1, sizeof(*c));
    if (!c)
        return OMX_ErrorInsufficientResources;

    c->desc               = desc;
    c->cb                 = *pCallBacks;
    c->app_data           = pAppData;
    c->state              = OMX_StateLoaded;
    c->pending_state      = OMX_StateInvalid;
    c->port_enabled[0]    = true;
    c->port_enabled[1]    = true;
    c->in_buf_type        = CODEC_BUFFER_TYPE_AVSHARE_MEM_FD;
    c->out_buf_type       = desc->encoder ? CODEC_BUFFER_TYPE_AVSHARE_MEM_FD
                                          : CODEC_BUFFER_TYPE_DYNAMIC_HANDLE;
    c->ohos_color_fmt     = OHOS_PIXEL_FMT_YCBCR_420_SP;
    c->width              = 1920;
    c->height             = 1080;
    c->crop_w             = 1920;
    c->crop_h             = 1080;
    c->stride             = 1920;
    c->slice_height       = 1080;
    c->in_buf_cnt_min     = 4;
    c->in_buf_cnt_actual  = DEFAULT_IN_BUF_COUNT;
    c->in_buf_size        = desc->encoder ? 1920u * 1080u * 3u / 2u : DEFAULT_IN_BUF_SIZE;
    c->out_buf_cnt_min    = 4;
    c->out_buf_cnt_actual = DEFAULT_OUT_BUF_COUNT;
    c->out_buf_size       = desc->encoder ? DEFAULT_ENC_OUT_BUF_SIZE : 1920u * 1080u * 3u / 2u;
    c->fps_q16            = 60u << 16;
    c->bitrate            = 10000000u;
    c->control_rate       = OMX_Video_ControlRateConstant;
    c->gop_size           = 60u;
    c->avc_profile        = OMX_VIDEO_AVCProfileHigh;
    c->avc_level          = OMX_VIDEO_AVCLevel51;
    c->hevc_profile       = CODEC_HEVC_PROFILE_MAIN;
    c->hevc_level         = CODEC_HEVC_HIGH_TIER_LEVEL51;
    c->v4l2_fd            = -1;
    c->heap_fd            = -1;
    c->wake_pipe[0]       = -1;
    c->wake_pipe[1]       = -1;
    for (uint32_t i = 0; i < MAX_V4L2_BUFS; i++) {
        c->v4l2_in[i].dmabuf_fd = -1;
        c->v4l2_out[i].dmabuf_fd = -1;
    }

    pthread_mutex_init(&c->lock, NULL);
    pthread_cond_init(&c->cond, NULL);
    if (pipe2(c->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        c->wake_pipe[0] = c->wake_pipe[1] = -1;
    }

    c->omx.nSize                   = sizeof(OMX_COMPONENTTYPE);
    c->omx.nVersion.nVersion       = 0x00000101u;
    c->omx.pComponentPrivate       = c;
    c->omx.pApplicationPrivate     = pAppData;
    c->omx.GetComponentVersion     = comp_GetComponentVersion;
    c->omx.SendCommand             = comp_SendCommand;
    c->omx.GetParameter            = comp_GetParameter;
    c->omx.SetParameter            = comp_SetParameter;
    c->omx.GetConfig               = comp_GetConfig;
    c->omx.SetConfig               = comp_SetConfig;
    c->omx.GetExtensionIndex       = comp_GetExtensionIndex;
    c->omx.GetState                = comp_GetState;
    c->omx.ComponentTunnelRequest  = comp_TunnelRequest;
    c->omx.UseBuffer               = comp_UseBuffer;
    c->omx.AllocateBuffer          = comp_AllocateBuffer;
    c->omx.FreeBuffer              = comp_FreeBuffer;
    c->omx.EmptyThisBuffer         = comp_EmptyThisBuffer;
    c->omx.FillThisBuffer          = comp_FillThisBuffer;
    c->omx.SetCallbacks            = comp_SetCallbacks;
    c->omx.ComponentDeInit         = comp_DeInit;
    c->omx.UseEGLImage             = comp_UseEGLImage;
    c->omx.ComponentRoleEnum       = comp_RoleEnum;

    if (pthread_create(&c->worker, NULL, vidc_worker_main, c) == 0)
        c->worker_started = true;

    *pHandle = &c->omx;
    VLOGI("Created %s handle=%p", desc->name, (void *)*pHandle);
    return OMX_ErrorNone;
}

EXPORT OMX_ERRORTYPE OMX_FreeHandle(OMX_HANDLETYPE hComponent)
{
    if (!hComponent)
        return OMX_ErrorBadParameter;
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)hComponent;
    VidcComp *c = (VidcComp *)comp->pComponentPrivate;
    if (comp->ComponentDeInit)
        comp->ComponentDeInit(hComponent);
    free(c);
    return OMX_ErrorNone;
}
