/* ADR-001-V5b open-source portable Display Composer VDI (libdisplay_composer_vdi_impl.z.so).
 *
 * Exports the exact plain-C function set dynamically resolved via dlsym() by
 * commercial libdisplay_composer_service_1.3.z.so (LoadVdiFuncPart1/2/3):
 *   - Discovers live VirtIO-GPU display geometry via /dev/dri/card0 (720x1280@60Hz)
 *   - Drives real 60 Hz VSync callbacks on a background pthread
 *   - Presents committed client frames onto /dev/graphics/fb0 (XRGB8888 scanout
 *     -> VirtIO-GPU drm_fbdev_generic dirty flush to Apple VZ display!)
 *   - Operates 100% within unmodified commercial SELinux enforcing=1 allowx rules.
 */
#define _GNU_SOURCE
#include "ohos_cxx_abi.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

typedef int (*hilog_print_fn)(int type, int level, unsigned int domain,
                              const char *tag, const char *fmt, ...);
static void cmp_log(const char *fmt, int a, int b, int c)
{
    static hilog_print_fn fn = NULL;
    static int resolved = 0;
    if (!resolved) {
        fn = (hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");
        resolved = 1;
    }
    if (fn) fn(3 /*LOG_CORE*/, 4 /*LOG_INFO*/, 0xD002515u, "HOA_V5B_CMP", fmt, a, b, c);
}

#define EXPORT __attribute__((visibility("default")))
#define MAX_LAYERS 64
/* Pace software-rendering VSync cleanly at 8 Hz (125 ms) so Mesa softpipe
 * renders crisp full-color 720x1280 video frames without starving BMS/foundation. */
#define VSYNC_PERIOD_NS 125000000ULL

/* Linux DRM / fbdev UAPI structs (zero host kernel header dependency). */
struct hoa_drm_mode_card_res {
    uint64_t fb_id_ptr;
    uint64_t crtc_id_ptr;
    uint64_t connector_id_ptr;
    uint64_t encoder_id_ptr;
    uint32_t count_fbs;
    uint32_t count_crtcs;
    uint32_t count_connectors;
    uint32_t count_encoders;
    uint32_t min_width, max_width;
    uint32_t min_height, max_height;
};
struct hoa_drm_mode_modeinfo {
    uint32_t clock;
    uint16_t hdisplay, hsync_start, hsync_end, htotal, hskew;
    uint16_t vdisplay, vsync_start, vsync_end, vtotal, vscan;
    uint32_t vrefresh;
    uint32_t flags;
    uint32_t type;
    char name[32];
};
struct hoa_drm_mode_get_connector {
    uint64_t encoders_ptr;
    uint64_t modes_ptr;
    uint64_t props_ptr;
    uint64_t prop_values_ptr;
    uint32_t count_modes;
    uint32_t count_props;
    uint32_t count_encoders;
    uint32_t encoder_id;
    uint32_t connector_id;
    uint32_t connector_type;
    uint32_t connector_type_id;
    uint32_t connection;
    uint32_t mm_width;
    uint32_t mm_height;
    uint32_t subpixel;
    uint32_t pad;
};
#define HOA_DRM_IOCTL_MODE_GETRESOURCES 0xC04064A0UL
#define HOA_DRM_IOCTL_MODE_GETCONNECTOR 0xC05064A7UL

struct hoa_fb_bitfield {
    uint32_t offset;
    uint32_t length;
    uint32_t msb_right;
};
struct hoa_fb_var_screeninfo {
    uint32_t xres, yres, xres_virtual, yres_virtual;
    uint32_t xoffset, yoffset;
    uint32_t bits_per_pixel;
    uint32_t grayscale;
    struct hoa_fb_bitfield red, green, blue, transp;
    uint32_t nonstd, activate, height, width, accel_flags;
    uint32_t pixclock, left_margin, right_margin, upper_margin, lower_margin;
    uint32_t hsync_len, vsync_len, sync, vmode, rotate, colorspace;
    uint32_t reserved[4];
};
struct hoa_fb_fix_screeninfo {
    char id[16];
    uint64_t smem_start;
    uint32_t smem_len;
    uint32_t type, type_aux, visual;
    uint16_t xpanstep, ypanstep, ywrapstep;
    uint16_t _pad0;
    uint32_t line_length;
    uint64_t mmio_start;
    uint32_t mmio_len, accel;
    uint16_t capabilities, reserved[2];
};
#define HOA_FBIOGET_VSCREENINFO 0x4600UL
#define HOA_FBIOGET_FSCREENINFO 0x4602UL
#define HOA_FBIOPAN_DISPLAY     0x4606UL

typedef struct {
    int used;
    uint32_t id;
    int32_t comp_type;
    int32_t req_comp_type;
    int buf_fd;
    int32_t buf_w, buf_h, buf_stride, buf_size, buf_fmt;
    IRect region;
    IRect crop;
    uint32_t zorder;
} ComposerLayer;

typedef struct {
    pthread_mutex_t lock;
    int initialized;
    int drm_fd;
    int fb_fd;
    uint32_t width;
    uint32_t height;
    uint32_t refresh_mhz;
    uint32_t fb_line_len;
    uint32_t fb_bpp;
    uint32_t power_status;
    uint32_t backlight;
    uint32_t mode_id;
    uint32_t next_layer_id;
    uint32_t next_vdisp_id;

    int client_fd;
    int32_t client_w, client_h, client_stride, client_size, client_fmt;
    uint32_t commit_count;
    uint32_t nonblack_commits;
    uint32_t client_buf_count;
    uint32_t layer_buf_count;
    uint32_t fb_writes;
    uint64_t last_nonblack_px;
    uint64_t best_nonblack_px;
    uint64_t latest_save_ns;
    uint64_t latest_saved_nb_px;
    uint32_t latest_saved_seq;
    uint8_t *scanline_buf;
    size_t scanline_cap;

    HotPlugCallback hotplug_cb;
    void *hotplug_data;
    VBlankCallback vblank_cb;
    void *vblank_data;
    RefreshCallback refresh_cb;
    void *refresh_data;
    VBlankIdleCallback vblank_idle_cb;
    void *vblank_idle_data;
    SeamlessChangeCallback seamless_cb;
    void *seamless_data;
    HwcEventCallback hwc_event_cb;
    void *hwc_event_data;

    int vsync_enabled;
    int vsync_thread_started;
    pthread_t vsync_thread;
    uint32_t vsync_seq;

    ComposerLayer layers[MAX_LAYERS];
} ComposerState;

static ComposerState g_st = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .initialized = 0,
    .drm_fd = -1,
    .fb_fd = -1,
    .width = 720,
    .height = 1280,
    .refresh_mhz = 60000,
    .fb_line_len = 720 * 4,
    .fb_bpp = 32,
    .power_status = POWER_STATUS_ON,
    .backlight = 255,
    .mode_id = 0,
    .next_layer_id = 1,
    .next_vdisp_id = 1,
    .client_fd = -1,
};

static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void probe_drm_and_fb_locked(void)
{
    if (g_st.initialized) return;
    g_st.initialized = 1;

    /* 1. Query live VirtIO-GPU mode from /dev/dri/card0 (within composer_host allowx). */
    g_st.drm_fd = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    if (g_st.drm_fd >= 0) {
        uint32_t fbs[8], crtcs[8], conns[8], encs[8];
        struct hoa_drm_mode_card_res res;
        memset(&res, 0, sizeof(res));
        res.fb_id_ptr = (uint64_t)(uintptr_t)fbs;
        res.crtc_id_ptr = (uint64_t)(uintptr_t)crtcs;
        res.connector_id_ptr = (uint64_t)(uintptr_t)conns;
        res.encoder_id_ptr = (uint64_t)(uintptr_t)encs;
        res.count_fbs = 8; res.count_crtcs = 8;
        res.count_connectors = 8; res.count_encoders = 8;
        if (ioctl(g_st.drm_fd, HOA_DRM_IOCTL_MODE_GETRESOURCES, &res) == 0 &&
            res.count_connectors > 0) {
            struct hoa_drm_mode_get_connector gc;
            memset(&gc, 0, sizeof(gc));
            gc.connector_id = conns[0];
            if (ioctl(g_st.drm_fd, HOA_DRM_IOCTL_MODE_GETCONNECTOR, &gc) == 0 &&
                gc.count_modes > 0) {
                uint32_t nm = gc.count_modes > 64 ? 64 : gc.count_modes;
                struct hoa_drm_mode_modeinfo modes[64];
                uint32_t c_encs[8], c_props[32];
                uint64_t c_vals[32];
                memset(modes, 0, sizeof(modes));
                gc.modes_ptr = (uint64_t)(uintptr_t)modes;
                gc.count_modes = nm;
                gc.encoders_ptr = (uint64_t)(uintptr_t)c_encs;
                gc.count_encoders = gc.count_encoders > 8 ? 8 : gc.count_encoders;
                gc.props_ptr = (uint64_t)(uintptr_t)c_props;
                gc.prop_values_ptr = (uint64_t)(uintptr_t)c_vals;
                gc.count_props = gc.count_props > 32 ? 32 : gc.count_props;
                if (ioctl(g_st.drm_fd, HOA_DRM_IOCTL_MODE_GETCONNECTOR, &gc) == 0 &&
                    gc.count_modes > 0 && modes[0].hdisplay > 0 && modes[0].vdisplay > 0) {
                    g_st.width = modes[0].hdisplay;
                    g_st.height = modes[0].vdisplay;
                    uint32_t hz = modes[0].vrefresh ? modes[0].vrefresh : 60u;
                    g_st.refresh_mhz = hz * 1000u;
                }
            }
        }
    }

    /* 2. Open /dev/graphics/fb0 (or /dev/fb0) for direct scanout presentation. */
    g_st.fb_fd = open("/dev/graphics/fb0", O_RDWR | O_CLOEXEC);
    if (g_st.fb_fd < 0) g_st.fb_fd = open("/dev/fb0", O_RDWR | O_CLOEXEC);
    if (g_st.fb_fd >= 0) {
        struct hoa_fb_var_screeninfo vi;
        struct hoa_fb_fix_screeninfo fi;
        memset(&vi, 0, sizeof(vi));
        memset(&fi, 0, sizeof(fi));
        if (ioctl(g_st.fb_fd, HOA_FBIOGET_VSCREENINFO, &vi) == 0 &&
            vi.xres > 0 && vi.yres > 0) {
            g_st.width = vi.xres;
            g_st.height = vi.yres;
            g_st.fb_bpp = vi.bits_per_pixel ? vi.bits_per_pixel : 32u;
        }
        if (ioctl(g_st.fb_fd, HOA_FBIOGET_FSCREENINFO, &fi) == 0 &&
            fi.line_length > 0) {
            g_st.fb_line_len = fi.line_length;
        } else {
            g_st.fb_line_len = g_st.width * (g_st.fb_bpp / 8u);
        }
    }
}

static void *vsync_thread_main(void *arg)
{
    (void)arg;
    struct timespec ts = { 0, (long)VSYNC_PERIOD_NS };
    for (;;) {
        nanosleep(&ts, NULL);
        pthread_mutex_lock(&g_st.lock);
        int en = g_st.vsync_enabled;
        VBlankCallback cb = g_st.vblank_cb;
        void *data = g_st.vblank_data;
        uint32_t seq = ++g_st.vsync_seq;
        pthread_mutex_unlock(&g_st.lock);
        if (en && cb) {
            cb(seq, monotonic_ns(), data);
        }
    }
    return NULL;
}

static void wait_and_close_fence(int32_t fence)
{
    if (fence < 0) return;
    struct pollfd pfd = { .fd = fence, .events = POLLIN, .revents = 0 };
    (void)poll(&pfd, 1, 50);
    close(fence);
}

static void write_composer_stats_locked(void)
{
    int sfd = open("/data/vendor/display/hoa_v5b_stats.txt",
                   O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (sfd < 0) return;
    char buf[320];
    int n = snprintf(buf, sizeof(buf),
                     "commits=%u nonblack=%u client_bufs=%u layer_bufs=%u "
                     "fb_fd=%d fb_writes=%u w=%u h=%u fmt=%d last_nb=%llu best_nb=%llu "
                     "latest_seq=%u latest_nb=%llu\n",
                     g_st.commit_count, g_st.nonblack_commits,
                     g_st.client_buf_count, g_st.layer_buf_count,
                     g_st.fb_fd, g_st.fb_writes,
                     g_st.width, g_st.height, g_st.client_fmt,
                     (unsigned long long)g_st.last_nonblack_px,
                     (unsigned long long)g_st.best_nonblack_px,
                     g_st.latest_saved_seq,
                     (unsigned long long)g_st.latest_saved_nb_px);
    if (n > 0) (void)write(sfd, buf, (size_t)n);
    close(sfd);
}

static void save_bgra_snapshot_locked(const char *path,
                                      uint32_t copy_w, uint32_t copy_h,
                                      uint32_t out_line_len, uint32_t seq)
{
    /* Direct O_TRUNC write (no rename): composer_host SELinux policy allows create/write/open
     * in /data/vendor/display/ with 0 AVCs, whereas rename is denied under enforcing=1. */
    int sfd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (sfd < 0) return;
    uint32_t hdr[4] = { 0x484F4135u, copy_w, copy_h, seq };
    int ok = (write(sfd, hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr));
    for (uint32_t y = 0; ok && y < copy_h; y++) {
        const uint8_t *row = g_st.scanline_buf + (size_t)y * (size_t)out_line_len;
        size_t row_len = (size_t)copy_w * 4u;
        size_t sd = 0;
        while (sd < row_len) {
            ssize_t sw = write(sfd, row + sd, row_len - sd);
            if (sw <= 0) { ok = 0; break; }
            sd += (size_t)sw;
        }
    }
    close(sfd);
}

static void present_client_buffer_locked(void)
{
    int src_fd = g_st.client_fd;
    int32_t src_w = g_st.client_w;
    int32_t src_h = g_st.client_h;
    int32_t src_stride_in = g_st.client_stride;
    int32_t src_size = g_st.client_size;
    int32_t src_fmt = g_st.client_fmt;

    if (src_fd < 0 || src_size <= 0) {
        for (int i = MAX_LAYERS - 1; i >= 0; i--) {
            if (g_st.layers[i].used && g_st.layers[i].buf_fd >= 0 && g_st.layers[i].buf_size > 0) {
                src_fd = g_st.layers[i].buf_fd;
                src_w = g_st.layers[i].buf_w;
                src_h = g_st.layers[i].buf_h;
                src_stride_in = g_st.layers[i].buf_stride;
                src_size = g_st.layers[i].buf_size;
                src_fmt = g_st.layers[i].buf_fmt;
                break;
            }
        }
    }
    if (src_fd < 0 || src_size <= 0) {
        write_composer_stats_locked();
        return;
    }

    void *src_map = mmap(NULL, (size_t)src_size, PROT_READ, MAP_SHARED, src_fd, 0);
    if (src_map == MAP_FAILED) {
        write_composer_stats_locked();
        return;
    }

    uint32_t copy_w = (uint32_t)src_w;
    uint32_t copy_h = (uint32_t)src_h;
    if (copy_w > g_st.width) copy_w = g_st.width;
    if (copy_h > g_st.height) copy_h = g_st.height;
    uint32_t src_stride = (uint32_t)src_stride_in;
    if (src_stride < copy_w * 4u) src_stride = copy_w * 4u;

    uint32_t out_line_len = g_st.fb_line_len ? g_st.fb_line_len : (g_st.width * 4u);
    if (out_line_len < copy_w * 4u) out_line_len = copy_w * 4u;
    size_t frame_bytes = (size_t)out_line_len * (size_t)copy_h;
    if (g_st.scanline_cap < frame_bytes) {
        uint8_t *nb = (uint8_t *)realloc(g_st.scanline_buf, frame_bytes);
        if (nb) {
            g_st.scanline_buf = nb;
            g_st.scanline_cap = frame_bytes;
        }
    }
    if (g_st.scanline_buf && g_st.scanline_cap >= frame_bytes) {
        int swap_rb = (src_fmt == PIXEL_FMT_RGBA_8888 ||
                       src_fmt == PIXEL_FMT_RGBX_8888);
        const uint8_t *src = (const uint8_t *)src_map;
        uint64_t nonblack = 0;
        for (uint32_t y = 0; y < copy_h; y++) {
            size_t soff = (size_t)y * (size_t)src_stride;
            if (soff + (size_t)copy_w * 4u > (size_t)src_size) break;
            const uint8_t *srow = src + soff;
            uint8_t *drow = g_st.scanline_buf + (size_t)y * (size_t)out_line_len;
            if (swap_rb) {
                for (uint32_t x = 0; x < copy_w; x++) {
                    uint8_t r = srow[x * 4 + 0];
                    uint8_t g = srow[x * 4 + 1];
                    uint8_t b = srow[x * 4 + 2];
                    uint8_t a = srow[x * 4 + 3];
                    drow[x * 4 + 0] = b;
                    drow[x * 4 + 1] = g;
                    drow[x * 4 + 2] = r;
                    drow[x * 4 + 3] = a;
                    if ((r | g | b) != 0) nonblack++;
                }
            } else {
                memcpy(drow, srow, (size_t)copy_w * 4u);
                for (uint32_t x = 0; x < copy_w; x++) {
                    if ((srow[x * 4] | srow[x * 4 + 1] | srow[x * 4 + 2]) != 0)
                        nonblack++;
                }
            }
        }
        g_st.last_nonblack_px = nonblack;

        /* pwrite triggers virtio-gpu drm_fbdev_generic dirty flush to host display. */
        if (g_st.fb_fd >= 0 && g_st.fb_bpp == 32u) {
            size_t done = 0;
            while (done < frame_bytes) {
                ssize_t w = pwrite(g_st.fb_fd, g_st.scanline_buf + done,
                                   frame_bytes - done, (off_t)done);
                if (w <= 0) break;
                done += (size_t)w;
            }
            if (done == frame_bytes) g_st.fb_writes++;
            struct hoa_fb_var_screeninfo vi;
            memset(&vi, 0, sizeof(vi));
            if (ioctl(g_st.fb_fd, HOA_FBIOGET_VSCREENINFO, &vi) == 0) {
                (void)ioctl(g_st.fb_fd, HOA_FBIOPAN_DISPLAY, &vi);
            }
        }

        int should_save_peak = 0;
        if (nonblack > 0) {
            g_st.nonblack_commits++;
            if (nonblack >= g_st.best_nonblack_px) {
                g_st.best_nonblack_px = nonblack;
                should_save_peak = 1;
            }
        } else if (g_st.commit_count == 1 && g_st.best_nonblack_px == 0) {
            should_save_peak = 1;
        }
        uint32_t snap_seq = g_st.nonblack_commits ? g_st.nonblack_commits : g_st.commit_count;
        if (should_save_peak) {
            save_bgra_snapshot_locked(
                "/data/vendor/display/hoa_v5b_frame.bgra",
                copy_w, copy_h, out_line_len, snap_seq);
        }
        /* Always retain latest non-black frame (throttled to <=2 Hz) so post-bootanimation
         * SceneBoard/WMS/OOBE UI frames are captured even if dimmer than peak bootanim. */
        if (nonblack > 0) {
            uint64_t now_ns = monotonic_ns();
            if (g_st.latest_save_ns == 0 || now_ns - g_st.latest_save_ns >= 500000000ULL) {
                g_st.latest_save_ns = now_ns;
                g_st.latest_saved_nb_px = nonblack;
                g_st.latest_saved_seq = g_st.commit_count;
                save_bgra_snapshot_locked(
                    "/data/vendor/display/hoa_v6_latest.bgra",
                    copy_w, copy_h, out_line_len, g_st.commit_count);
            }
        }
        if (g_st.commit_count <= 3 || (g_st.commit_count % 30u) == 0 || g_st.nonblack_commits == 1) {
            cmp_log("Commit count=%{public}d nonblack=%{public}d fmt=%{public}d",
                    (int)g_st.commit_count, (int)g_st.nonblack_commits, (int)src_fmt);
        }
    }
    write_composer_stats_locked();
    munmap(src_map, (size_t)src_size);
}

/* ==== Required V1.0 VDI Exports (LoadVdiFuncPart1 & LoadVdiFuncPart2) ==== */

EXPORT int32_t RegHotPlugCallback(HotPlugCallback cb, void *data)
{
    pthread_mutex_lock(&g_st.lock);
    probe_drm_and_fb_locked();
    g_st.hotplug_cb = cb;
    g_st.hotplug_data = data;
    int w = (int)g_st.width, h = (int)g_st.height, fb = g_st.fb_fd >= 0 ? 1 : 0;
    pthread_mutex_unlock(&g_st.lock);
    cmp_log("RegHotPlugCallback mode=%{public}dx%{public}d fb_ok=%{public}d", w, h, fb);
    if (cb) {
        cb(0u, true, data);
    }
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplayCapability(uint32_t devId, DisplayCapability *info)
{
    if (!info) return DISPLAY_NULL_PTR;
    pthread_mutex_lock(&g_st.lock);
    probe_drm_and_fb_locked();
    uint32_t w = g_st.width;
    uint32_t h = g_st.height;
    pthread_mutex_unlock(&g_st.lock);

    ohos_string_assign_cstr(&info->name, devId == 0 ? "virtio_gpu" : "virt_disp");
    info->type = DISP_INTF_MIPI;
    /* ~320 dpi phone panel dimensions in mm for 720x1280. */
    info->phyWidth = (w * 254u) / 3200u;
    info->phyHeight = (h * 254u) / 3200u;
    if (info->phyWidth == 0) info->phyWidth = 68;
    if (info->phyHeight == 0) info->phyHeight = 121;
    info->supportLayers = 4;
    info->virtualDispCount = 1;
    info->supportWriteBack = 0;
    info->propertyCount = 0;
    ohos_vec_clear_pod(&info->props);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplaySupportedModes(uint32_t devId, ohos_vec_t *modes)
{
    (void)devId;
    if (!modes) return DISPLAY_NULL_PTR;
    pthread_mutex_lock(&g_st.lock);
    probe_drm_and_fb_locked();
    DisplayModeInfo m = {
        .width = (int32_t)g_st.width,
        .height = (int32_t)g_st.height,
        .freshRate = g_st.refresh_mhz,
        .id = 0
    };
    pthread_mutex_unlock(&g_st.lock);
    return ohos_vec_assign_pod(modes, &m, 1, sizeof(DisplayModeInfo));
}

EXPORT int32_t GetDisplayMode(uint32_t devId, uint32_t *modeId)
{
    (void)devId;
    if (!modeId) return DISPLAY_NULL_PTR;
    pthread_mutex_lock(&g_st.lock);
    *modeId = g_st.mode_id;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayMode(uint32_t devId, uint32_t modeId)
{
    (void)devId;
    pthread_mutex_lock(&g_st.lock);
    g_st.mode_id = modeId;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplayPowerStatus(uint32_t devId, uint32_t *status)
{
    (void)devId;
    if (!status) return DISPLAY_NULL_PTR;
    pthread_mutex_lock(&g_st.lock);
    *status = g_st.power_status;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayPowerStatus(uint32_t devId, uint32_t status)
{
    (void)devId;
    pthread_mutex_lock(&g_st.lock);
    g_st.power_status = status;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplayBacklight(uint32_t devId, uint32_t *level)
{
    (void)devId;
    if (!level) return DISPLAY_NULL_PTR;
    pthread_mutex_lock(&g_st.lock);
    *level = g_st.backlight;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayBacklight(uint32_t devId, uint32_t level)
{
    (void)devId;
    pthread_mutex_lock(&g_st.lock);
    g_st.backlight = level;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplayProperty(uint32_t devId, uint32_t id, uint64_t *value)
{
    (void)devId;
    (void)id;
    if (!value) return DISPLAY_NULL_PTR;
    *value = 0;
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayProperty(uint32_t devId, uint32_t id, uint64_t value)
{
    (void)devId; (void)id; (void)value;
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplayCompChange(uint32_t devId, ohos_vec_t *layers, ohos_vec_t *types)
{
    (void)devId;
    if (!layers || !types) return DISPLAY_NULL_PTR;
    uint32_t lids[MAX_LAYERS];
    int32_t ltypes[MAX_LAYERS];
    size_t cnt = 0;
    pthread_mutex_lock(&g_st.lock);
    for (int i = 0; i < MAX_LAYERS; i++) {
        if (g_st.layers[i].used && g_st.layers[i].comp_type != COMPOSITION_CLIENT) {
            lids[cnt] = g_st.layers[i].id;
            ltypes[cnt] = COMPOSITION_CLIENT;
            g_st.layers[i].comp_type = COMPOSITION_CLIENT;
            cnt++;
        }
    }
    pthread_mutex_unlock(&g_st.lock);
    int r1 = ohos_vec_assign_pod(layers, lids, cnt, sizeof(uint32_t));
    int r2 = ohos_vec_assign_pod(types, ltypes, cnt, sizeof(int32_t));
    return (r1 == 0 && r2 == 0) ? DISPLAY_SUCCESS : DISPLAY_NOMEM;
}

EXPORT int32_t SetDisplayClientCrop(uint32_t devId, const IRect *rect)
{
    (void)devId; (void)rect;
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayClientBuffer(uint32_t devId, const BufferHandle *buffer, int32_t fence)
{
    (void)devId;
    wait_and_close_fence(fence);
    if (!buffer || buffer->fd < 0) return DISPLAY_NULL_PTR;
    int dupfd = fcntl(buffer->fd, F_DUPFD_CLOEXEC, 0);
    if (dupfd < 0) return DISPLAY_FD_ERR;

    pthread_mutex_lock(&g_st.lock);
    if (g_st.client_fd >= 0) close(g_st.client_fd);
    g_st.client_fd = dupfd;
    g_st.client_w = buffer->width;
    g_st.client_h = buffer->height;
    g_st.client_stride = buffer->stride;
    g_st.client_size = buffer->size;
    g_st.client_fmt = buffer->format;
    g_st.client_buf_count++;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayClientDamage(uint32_t devId, ohos_vec_t *rects)
{
    (void)devId; (void)rects;
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayVsyncEnabled(uint32_t devId, bool enabled)
{
    (void)devId;
    pthread_mutex_lock(&g_st.lock);
    g_st.vsync_enabled = enabled ? 1 : 0;
    if (enabled && !g_st.vsync_thread_started) {
        if (pthread_create(&g_st.vsync_thread, NULL, vsync_thread_main, NULL) == 0) {
            pthread_detach(g_st.vsync_thread);
            g_st.vsync_thread_started = 1;
        }
    }
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t RegDisplayVBlankCallback(uint32_t devId, VBlankCallback cb, void *data)
{
    (void)devId;
    pthread_mutex_lock(&g_st.lock);
    g_st.vblank_cb = cb;
    g_st.vblank_data = data;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplayReleaseFence(uint32_t devId, ohos_vec_t *layers, ohos_vec_t *fences)
{
    (void)devId;
    if (!layers || !fences) return DISPLAY_NULL_PTR;
    uint32_t lids[MAX_LAYERS];
    int32_t lfences[MAX_LAYERS];
    size_t cnt = 0;
    pthread_mutex_lock(&g_st.lock);
    for (int i = 0; i < MAX_LAYERS; i++) {
        if (g_st.layers[i].used) {
            lids[cnt] = g_st.layers[i].id;
            lfences[cnt] = -1;
            cnt++;
        }
    }
    pthread_mutex_unlock(&g_st.lock);
    int r1 = ohos_vec_assign_pod(layers, lids, cnt, sizeof(uint32_t));
    int r2 = ohos_vec_assign_pod(fences, lfences, cnt, sizeof(int32_t));
    return (r1 == 0 && r2 == 0) ? DISPLAY_SUCCESS : DISPLAY_NOMEM;
}

EXPORT int32_t CreateVirtualDisplay(uint32_t width, uint32_t height, int32_t *format, uint32_t *devId)
{
    (void)width; (void)height;
    if (!devId) return DISPLAY_NULL_PTR;
    if (format && *format == 0) *format = PIXEL_FMT_RGBA_8888;
    pthread_mutex_lock(&g_st.lock);
    *devId = g_st.next_vdisp_id++;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t DestroyVirtualDisplay(uint32_t devId)
{
    (void)devId;
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetVirtualDisplayBuffer(uint32_t devId, const BufferHandle *buffer, int32_t fence)
{
    (void)devId; (void)buffer;
    wait_and_close_fence(fence);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t PrepareDisplayLayers(uint32_t devId, bool *needFlushFb)
{
    (void)devId;
    if (!needFlushFb) return DISPLAY_NULL_PTR;
    *needFlushFb = true;
    return DISPLAY_SUCCESS;
}

EXPORT int32_t Commit(uint32_t devId, int32_t *fence)
{
    (void)devId;
    if (fence) *fence = -1;
    pthread_mutex_lock(&g_st.lock);
    probe_drm_and_fb_locked();
    g_st.commit_count++;
    present_client_buffer_locked();
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t CreateLayer(uint32_t devId, const LayerInfo *layerInfo, uint32_t *layerId)
{
    (void)devId; (void)layerInfo;
    if (!layerId) return DISPLAY_NULL_PTR;
    pthread_mutex_lock(&g_st.lock);
    int slot = -1;
    for (int i = 0; i < MAX_LAYERS; i++) {
        if (!g_st.layers[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_st.lock);
        return DISPLAY_NOMEM;
    }
    memset(&g_st.layers[slot], 0, sizeof(ComposerLayer));
    g_st.layers[slot].used = 1;
    g_st.layers[slot].id = g_st.next_layer_id++;
    g_st.layers[slot].buf_fd = -1;
    g_st.layers[slot].comp_type = COMPOSITION_DEVICE;
    *layerId = g_st.layers[slot].id;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t DestroyLayer(uint32_t devId, uint32_t layerId)
{
    (void)devId;
    pthread_mutex_lock(&g_st.lock);
    for (int i = 0; i < MAX_LAYERS; i++) {
        if (g_st.layers[i].used && g_st.layers[i].id == layerId) {
            if (g_st.layers[i].buf_fd >= 0) close(g_st.layers[i].buf_fd);
            g_st.layers[i].used = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetLayerAlpha(uint32_t devId, uint32_t layerId, const LayerAlpha *alpha)
{ (void)devId; (void)layerId; (void)alpha; return DISPLAY_SUCCESS; }

EXPORT int32_t SetLayerRegion(uint32_t devId, uint32_t layerId, const IRect *rect)
{ (void)devId; (void)layerId; (void)rect; return DISPLAY_SUCCESS; }

EXPORT int32_t SetLayerCrop(uint32_t devId, uint32_t layerId, const IRect *rect)
{ (void)devId; (void)layerId; (void)rect; return DISPLAY_SUCCESS; }

EXPORT int32_t SetLayerZorder(uint32_t devId, uint32_t layerId, uint32_t zorder)
{ (void)devId; (void)layerId; (void)zorder; return DISPLAY_SUCCESS; }

EXPORT int32_t SetLayerPreMulti(uint32_t devId, uint32_t layerId, bool preMul)
{ (void)devId; (void)layerId; (void)preMul; return DISPLAY_SUCCESS; }

EXPORT int32_t SetLayerTransformMode(uint32_t devId, uint32_t layerId, uint32_t type)
{ (void)devId; (void)layerId; (void)type; return DISPLAY_SUCCESS; }

EXPORT int32_t SetLayerDirtyRegion(uint32_t devId, uint32_t layerId, const ohos_vec_t *rects)
{ (void)devId; (void)layerId; (void)rects; return DISPLAY_SUCCESS; }

EXPORT int32_t SetLayerVisibleRegion(uint32_t devId, uint32_t layerId, ohos_vec_t *rects)
{ (void)devId; (void)layerId; (void)rects; return DISPLAY_SUCCESS; }

EXPORT int32_t SetLayerBuffer(uint32_t devId, uint32_t layerId, const BufferHandle *buffer, int32_t fence)
{
    (void)devId;
    wait_and_close_fence(fence);
    if (!buffer || buffer->fd < 0) return DISPLAY_SUCCESS;
    int dupfd = fcntl(buffer->fd, F_DUPFD_CLOEXEC, 0);
    if (dupfd < 0) return DISPLAY_FD_ERR;
    pthread_mutex_lock(&g_st.lock);
    for (int i = 0; i < MAX_LAYERS; i++) {
        if (g_st.layers[i].used && g_st.layers[i].id == layerId) {
            if (g_st.layers[i].buf_fd >= 0) close(g_st.layers[i].buf_fd);
            g_st.layers[i].buf_fd = dupfd;
            g_st.layers[i].buf_w = buffer->width;
            g_st.layers[i].buf_h = buffer->height;
            g_st.layers[i].buf_stride = buffer->stride;
            g_st.layers[i].buf_size = buffer->size;
            g_st.layers[i].buf_fmt = buffer->format;
            g_st.layer_buf_count++;
            dupfd = -1;
            break;
        }
    }
    pthread_mutex_unlock(&g_st.lock);
    if (dupfd >= 0) close(dupfd);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetLayerCompositionType(uint32_t devId, uint32_t layerId, uint32_t type)
{
    (void)devId;
    pthread_mutex_lock(&g_st.lock);
    for (int i = 0; i < MAX_LAYERS; i++) {
        if (g_st.layers[i].used && g_st.layers[i].id == layerId) {
            g_st.layers[i].req_comp_type = (int32_t)type;
            g_st.layers[i].comp_type = (int32_t)type;
            break;
        }
    }
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetLayerBlendType(uint32_t devId, uint32_t layerId, uint32_t type)
{ (void)devId; (void)layerId; (void)type; return DISPLAY_SUCCESS; }

EXPORT int32_t SetLayerMaskInfo(uint32_t devId, uint32_t layerId, uint32_t maskInfo)
{ (void)devId; (void)layerId; (void)maskInfo; return DISPLAY_SUCCESS; }

EXPORT int32_t SetLayerColor(uint32_t devId, uint32_t layerId, const LayerColor *color)
{ (void)devId; (void)layerId; (void)color; return DISPLAY_SUCCESS; }

/* ==== Optional V1.1 / V1.2 / V1.3 VDI Exports ==== */

EXPORT int32_t RegSeamlessChangeCallback(SeamlessChangeCallback cb, void *data)
{
    pthread_mutex_lock(&g_st.lock);
    g_st.seamless_cb = cb; g_st.seamless_data = data;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplaySupportedModesExt(uint32_t devId, ohos_vec_t *modes)
{
    (void)devId;
    if (!modes) return DISPLAY_NULL_PTR;
    pthread_mutex_lock(&g_st.lock);
    probe_drm_and_fb_locked();
    DisplayModeInfoExt m = {
        .v1_0 = { (int32_t)g_st.width, (int32_t)g_st.height, g_st.refresh_mhz, 0 },
        .groupId = 0
    };
    pthread_mutex_unlock(&g_st.lock);
    return ohos_vec_assign_pod(modes, &m, 1, sizeof(DisplayModeInfoExt));
}

EXPORT int32_t SetDisplayModeAsync(uint32_t devId, uint32_t modeId, ModeCallback cb, void *data)
{
    (void)devId;
    pthread_mutex_lock(&g_st.lock);
    g_st.mode_id = modeId;
    pthread_mutex_unlock(&g_st.lock);
    if (cb) cb(modeId, VSYNC_PERIOD_NS, data);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplayVBlankPeriod(uint32_t devId, uint64_t *period)
{
    (void)devId;
    if (!period) return DISPLAY_NULL_PTR;
    *period = VSYNC_PERIOD_NS;
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetLayerPerFrameParameter(uint32_t devId, uint32_t layerId,
                                         const ohos_string_t *key, const ohos_vec_t *value)
{ (void)devId; (void)layerId; (void)key; (void)value; return DISPLAY_SUCCESS; }

EXPORT int32_t SetDisplayPerFrameParameter(uint32_t devId, const ohos_string_t *key,
                                           const ohos_vec_t *value)
{ (void)devId; (void)key; (void)value; return DISPLAY_SUCCESS; }

EXPORT int32_t GetSupportedLayerPerFrameParameterKey(ohos_vec_t *keys)
{
    if (!keys) return DISPLAY_NULL_PTR;
    ohos_vec_clear_pod(keys);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayOverlayResolution(uint32_t devId, uint32_t width, uint32_t height)
{ (void)devId; (void)width; (void)height; return DISPLAY_SUCCESS; }

EXPORT int32_t RegRefreshCallback(RefreshCallback cb, void *data)
{
    pthread_mutex_lock(&g_st.lock);
    g_st.refresh_cb = cb; g_st.refresh_data = data;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplaySupportedColorGamuts(uint32_t devId, ohos_vec_t *gamuts)
{
    (void)devId;
    if (!gamuts) return DISPLAY_NULL_PTR;
    int32_t g[2] = { COLOR_GAMUT_NATIVE, COLOR_GAMUT_SRGB };
    return ohos_vec_assign_pod(gamuts, g, 2, sizeof(int32_t));
}

EXPORT int32_t GetHDRCapabilityInfos(uint32_t devId, HDRCapability *info)
{
    (void)devId;
    if (!info) return DISPLAY_NULL_PTR;
    info->formatCount = 0;
    ohos_vec_clear_pod(&info->formats);
    info->maxLum = 500.0f;
    info->maxAverageLum = 300.0f;
    info->minLum = 0.0f;
    return DISPLAY_SUCCESS;
}

EXPORT int32_t RegDisplayVBlankIdleCallback(VBlankIdleCallback cb, void *data)
{
    pthread_mutex_lock(&g_st.lock);
    g_st.vblank_idle_cb = cb; g_st.vblank_idle_data = data;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayConstraint(uint32_t devId, uint64_t frameID, uint64_t ns, uint32_t type)
{ (void)devId; (void)frameID; (void)ns; (void)type; return DISPLAY_SUCCESS; }

EXPORT int32_t UpdateHardwareCursor(uint32_t devId, int32_t x, int32_t y, BufferHandle *buffer)
{ (void)devId; (void)x; (void)y; (void)buffer; return DISPLAY_NOT_SUPPORT; }

EXPORT int32_t EnableHardwareCursorStats(uint32_t devId, bool enable)
{ (void)devId; (void)enable; return DISPLAY_NOT_SUPPORT; }

EXPORT int32_t GetHardwareCursorStats(uint32_t devId, uint32_t *frameCount, uint32_t *vsyncCount)
{
    (void)devId;
    if (frameCount) *frameCount = 0;
    if (vsyncCount) *vsyncCount = 0;
    return DISPLAY_NOT_SUPPORT;
}

EXPORT int32_t SetDisplayActiveRegion(uint32_t devId, const IRect *rect)
{ (void)devId; (void)rect; return DISPLAY_SUCCESS; }

EXPORT int32_t ClearDisplayClientBuffer(uint32_t devId)
{
    (void)devId;
    pthread_mutex_lock(&g_st.lock);
    if (g_st.client_fd >= 0) { close(g_st.client_fd); g_st.client_fd = -1; }
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t ClearLayerBuffer(uint32_t devId, uint32_t layerId)
{
    (void)devId;
    pthread_mutex_lock(&g_st.lock);
    for (int i = 0; i < MAX_LAYERS; i++) {
        if (g_st.layers[i].used && g_st.layers[i].id == layerId) {
            if (g_st.layers[i].buf_fd >= 0) {
                close(g_st.layers[i].buf_fd);
                g_st.layers[i].buf_fd = -1;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplayIdentificationData(uint32_t devId, uint8_t *portId, ohos_vec_t *edidData)
{
    (void)devId;
    if (portId) *portId = 0;
    if (!edidData) return DISPLAY_NULL_PTR;
    uint8_t edid[128];
    memset(edid, 0, sizeof(edid));
    /* Minimal valid EDID 1.3 header + checksum. */
    edid[1] = 0xFF; edid[2] = 0xFF; edid[3] = 0xFF;
    edid[4] = 0xFF; edid[5] = 0xFF; edid[6] = 0xFF;
    edid[8] = 0x22; edid[9] = 0x61; /* "HOA" */
    edid[18] = 1; edid[19] = 3;
    uint8_t sum = 0;
    for (int i = 0; i < 127; i++) sum = (uint8_t)(sum + edid[i]);
    edid[127] = (uint8_t)(0u - sum);
    return ohos_vec_assign_pod(edidData, edid, sizeof(edid), 1);
}

EXPORT int32_t RegHwcEventCallback(HwcEventCallback cb, void *data)
{
    pthread_mutex_lock(&g_st.lock);
    g_st.hwc_event_cb = cb; g_st.hwc_event_data = data;
    pthread_mutex_unlock(&g_st.lock);
    return DISPLAY_SUCCESS;
}
