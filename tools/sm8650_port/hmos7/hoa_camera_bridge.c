/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * hoa_camera_bridge — Halium Android 16 Qualcomm SM8650 Camera Provider AIDL
 *                     (`ICameraProvider/vendor_qti/0`) <-> HarmonyOS 7 `camera_host`.
 *
 * Runs inside Halium's `[vendor]` linker namespace (`/data/nativetest64/vendor/hoa_camera_bridge`),
 * dynamically loads `/system/lib64/libbinder_ndk.so` + `/system/lib64/libnativewindow.so`
 * via dlopen/dlsym (zero static C++ / zero FMQ / zero Android Java Cameraserver dependency),
 * connects to Qualcomm's vendor AIDL `android.hardware.camera.provider.ICameraProvider/vendor_qti/0`,
 * allocates real Qualcomm Gralloc DMA-BUF `AHardwareBuffer`s, implements both HAL Buffer
 * Manager (`HIDL_DEVICE_3_5` `requestStreamBuffers` / `returnStreamBuffers`) and legacy
 * buffer attachment, converts live ISP YUV frames to NV21 into a 4-slot memfd ring buffer
 * shared over `@hoa_camera_bridge` via `SCM_RIGHTS`, and enforces SO_PEERCRED UID checks
 * (root UID 0 / HarmonyOS `camera_host` UID 3028).
 *
 * Privacy / Safety invariant:
 *   NEVER writes or logs raw camera pixels. Diagnostic telemetry prints ONLY redacted
 *   numeric summaries (dimensions, frame count, fps, luma mean/stddev, nonzero%).
 *
 * Build (ARM64 Android bionic):
 *   aarch64-linux-android34-clang -std=c11 -O2 -fPIE -pie -Wall -Wextra -Werror \
 *       -I tools/sm8650_port/hmos7 hoa_camera_bridge.c -ldl -lm -o hoa_camera_bridge.arm64
 *
 * Host unit test:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -DHOA_CAMERA_BRIDGE_HOST_TEST \
 *       -I tools/sm8650_port/hmos7 hoa_camera_bridge.c -lpthread -lm -o /tmp/test_cam_bridge
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "camera_bridge_proto.h"

/* Verified AOSP AIDL Camera V2/V3 transaction codes (FIRST_CALL_TRANSACTION = 1) */
enum {
    CAM_PROV_TX_SET_CALLBACK   = 1,
    CAM_PROV_TX_GET_VENDOR_TAG = 2,
    CAM_PROV_TX_GET_ID_LIST    = 3,
    CAM_PROV_TX_GET_DEVICE     = 4,
    CAM_PROV_TX_NOTIFY_STATE   = 5,
};

enum {
    CAM_DEV_TX_GET_CHARS       = 1,
    CAM_DEV_TX_OPEN            = 5,
    CAM_DEV_TX_SET_TORCH       = 7,
};

enum {
    CAM_SESS_TX_CLOSE          = 1,
    CAM_SESS_TX_CONFIG_STREAMS = 2,
    CAM_SESS_TX_DEFAULT_REQ    = 3,
    CAM_SESS_TX_FLUSH          = 4,
    CAM_SESS_TX_PROCESS_REQ    = 8,
    CAM_SESS_TX_SIGNAL_FLUSH   = 9,
};

enum {
    CAM_DEV_CB_NOTIFY          = 1,
    CAM_DEV_CB_PROCESS_RESULT  = 2,
    CAM_DEV_CB_REQUEST_BUFFERS = 3,
    CAM_DEV_CB_RETURN_BUFFERS  = 4,
};

enum {
    AIDL_TX_INTERFACE_VERSION  = 0x00ffffffu,
    AIDL_TX_INTERFACE_HASH     = 0x00fffffeu,
};

/* Official AOSP camera_metadata_t static/request tags (verified against NdkCameraMetadataTags.h) */
enum {
    ANDROID_CONTROL_ZOOM_RATIO          = 0x01002Fu, /* TYPE_FLOAT (ACAMERA_CONTROL_START+47) */
    ANDROID_FLASH_MODE                  = 0x040002u, /* TYPE_BYTE (0=OFF, 1=SINGLE, 2=TORCH; ACAMERA_FLASH_START+2) */
    ANDROID_FLASH_INFO_AVAILABLE        = 0x050000u, /* TYPE_BYTE (ACAMERA_FLASH_INFO_START+0) */
    ANDROID_LENS_FACING                 = 0x080005u, /* TYPE_BYTE (0=FRONT, 1=BACK, 2=EXT) */
    ANDROID_LENS_INFO_FOCAL_LENGTHS     = 0x090002u, /* TYPE_FLOAT[] (mm, ACAMERA_LENS_INFO_START+2) */
    ANDROID_LENS_INFO_MIN_FOCUS_DIST    = 0x090005u, /* TYPE_FLOAT (0.0f = fixed-focus; ACAMERA_LENS_INFO_START+5) */
    ANDROID_SCALER_CROP_REGION          = 0x0D0000u, /* TYPE_INT32[4] (ACAMERA_SCALER_START+0) */
    ANDROID_SENSOR_ORIENTATION          = 0x0E000Eu, /* TYPE_INT32 (ACAMERA_SENSOR_START+14) */
    ANDROID_SENSOR_INFO_ACTIVE_ARRAY    = 0x0F0000u, /* TYPE_INT32[4] (ACAMERA_SENSOR_INFO_START+0) */
    ANDROID_INFO_SUPPORTED_BUF_MGR_VER  = 0x150002u, /* TYPE_BYTE (0=HIDL_3_5, 1=AIDL_DEVICE) */

    /* 3A, Flash & FPS request control tags (exact NdkCameraMetadataTags.h ACAMERA_CONTROL_START = 0x010000) */
    ANDROID_CONTROL_AE_EXPOSURE_COMPENSATION = 0x010001u, /* TYPE_INT32 (+1) */
    ANDROID_CONTROL_AE_MODE                  = 0x010003u, /* TYPE_BYTE (+3: 1=ON, 2=ON_AUTO_FLASH, 3=ON_ALWAYS_FLASH) */
    ANDROID_CONTROL_AE_REGIONS               = 0x010004u, /* TYPE_INT32[5] (+4: x0,y0,x1,y1,weight) */
    ANDROID_CONTROL_AE_TARGET_FPS_RANGE      = 0x010005u, /* TYPE_INT32[2] (+5: min,max) */
    ANDROID_CONTROL_AE_PRECAPTURE_TRIGGER    = 0x010006u, /* TYPE_BYTE (+6: 0=IDLE, 1=START, 2=CANCEL) */
    ANDROID_CONTROL_AF_MODE                  = 0x010007u, /* TYPE_BYTE (+7: 0=OFF, 1=AUTO, 2=MACRO, 3=CONT_VIDEO, 4=CONT_PIC) */
    ANDROID_CONTROL_AF_REGIONS               = 0x010008u, /* TYPE_INT32[5] (+8: x0,y0,x1,y1,weight) */
    ANDROID_CONTROL_AF_TRIGGER               = 0x010009u, /* TYPE_BYTE (+9: 0=IDLE, 1=START, 2=CANCEL) */
    ANDROID_CONTROL_AF_AVAILABLE_MODES       = 0x010017u, /* TYPE_BYTE[] (+23) */
};

/* Android AHardwareBuffer / Gralloc constants */
enum {
    HOA_HAL_FMT_BLOB          = 0x21u,
    HOA_HAL_FMT_YCBCR_420_888 = 0x23u,
    HOA_HAL_FMT_YCRCB_420_SP  = 0x11u,
    HOA_HAL_FMT_QTI_NV12      = 0x109u,
};

#define HOA_USAGE_CPU_READ_OFTEN   0x00000003ULL
#define HOA_USAGE_HW_CAMERA_WRITE  0x00020000ULL
#define HOA_DATASPACE_UNKNOWN      0
#define HOA_DATASPACE_V0_JFIF      0x08C20000

#define HOA_MAX_POOL_BUFS          12u
#define HOA_STREAM_ID_PREVIEW      0
#define HOA_MAX_INFLIGHT           4

#ifndef HOA_CAMERA_BRIDGE_HOST_TEST
static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static uint64_t now_mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void bridge_log(const char *msg, int val)
{
    int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    char buf[224];
    int n = snprintf(buf, sizeof(buf), "<6>hoa_camera_bridge: %s (%d)\n", msg, val);
    if (n > 0) {
        if (fd >= 0) {
            ssize_t r = write(fd, buf, (size_t)n);
            (void)r;
            close(fd);
        }
        fprintf(stderr, "hoa_camera_bridge: %s (%d)\n", msg, val);
    }
}
#endif

/* ---------- Portable memfd / shared memory helper ---------- */

static int create_ring_memfd(size_t total_bytes)
{
    int fd = -1;
#ifdef __NR_memfd_create
    fd = (int)syscall(__NR_memfd_create, "hoa_cam_ring", (unsigned int)MFD_CLOEXEC);
#else
    char tmpl[] = "/tmp/hoa_cam_ring_XXXXXX";
    fd = mkstemp(tmpl);
    if (fd >= 0) {
        unlink(tmpl);
        fcntl(fd, F_SETFD, FD_CLOEXEC);
    }
#endif
    if (fd < 0) return -errno;
    if (ftruncate(fd, (off_t)total_bytes) != 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    return fd;
}

/* ---------- Pure-C Android camera_metadata_t static tag parser ---------- */

typedef struct {
    uint32_t size;
    uint32_t version;
    uint32_t flags;
    uint32_t entry_count;
    uint32_t entry_capacity;
    uint32_t entries_start;
    uint32_t data_count;
    uint32_t data_capacity;
    uint32_t data_start;
    uint32_t padding;
} AndroidCamMetaHdr;

typedef struct {
    uint32_t tag;
    uint32_t count;
    union {
        uint32_t offset;
        uint8_t  u8[4];
        int32_t  i32;
        float    f;
    } data;
    uint8_t type;
    uint8_t reserved[3];
} AndroidCamMetaEntry;

static size_t android_meta_type_size(uint8_t type)
{
    switch (type) {
        case 0: return 1; /* BYTE */
        case 1: return 4; /* INT32 */
        case 2: return 4; /* FLOAT */
        case 3: return 8; /* INT64 */
        case 4: return 8; /* DOUBLE */
        case 5: return 8; /* RATIONAL */
        default: return 0;
    }
}

static bool android_meta_find(
    const uint8_t *blob, size_t blob_len, uint32_t tag,
    uint8_t *out_type, uint32_t *out_count, const uint8_t **out_data)
{
    if (!blob || blob_len < sizeof(AndroidCamMetaHdr)) return false;
    AndroidCamMetaHdr hdr;
    memcpy(&hdr, blob, sizeof(hdr));
    if (hdr.version != 1u || hdr.size > blob_len) return false;
    if (hdr.entries_start > blob_len || hdr.data_start > blob_len) return false;
    uint64_t entries_bytes = (uint64_t)hdr.entry_count * sizeof(AndroidCamMetaEntry);
    if ((uint64_t)hdr.entries_start + entries_bytes > blob_len) return false;

    for (uint32_t i = 0; i < hdr.entry_count; i++) {
        AndroidCamMetaEntry e;
        size_t off = (size_t)hdr.entries_start + (size_t)i * sizeof(AndroidCamMetaEntry);
        memcpy(&e, blob + off, sizeof(e));
        if (e.tag != tag) continue;
        size_t elem_sz = android_meta_type_size(e.type);
        if (elem_sz == 0) return false;
        uint64_t need = (uint64_t)e.count * elem_sz;
        const uint8_t *ptr = NULL;
        if (need <= 4u) {
            ptr = blob + off + offsetof(AndroidCamMetaEntry, data);
        } else {
            uint64_t doff = (uint64_t)hdr.data_start + (uint64_t)e.data.offset;
            if (doff + need > blob_len) return false;
            ptr = blob + doff;
        }
        if (out_type) *out_type = e.type;
        if (out_count) *out_count = e.count;
        if (out_data) *out_data = ptr;
        return true;
    }
    return false;
}

typedef struct {
    uint32_t tag;
    uint8_t  type;
    uint32_t count;
    const uint8_t *bytes;
    size_t   nbytes;
} MetaItemSpec;

static void make_metering_rect(int32_t x_pm, int32_t y_pm, uint32_t active_w, uint32_t active_h,
                               int32_t rect_out[5])
{
    if (x_pm < 0 || y_pm < 0 || active_w < 64u || active_h < 64u) {
        rect_out[0] = 0; rect_out[1] = 0; rect_out[2] = 0; rect_out[3] = 0; rect_out[4] = 0;
        return;
    }
    if (x_pm > 1000) x_pm = 1000;
    if (y_pm > 1000) y_pm = 1000;
    int32_t cx = (int32_t)(((int64_t)x_pm * (int64_t)active_w) / 1000LL);
    int32_t cy = (int32_t)(((int64_t)y_pm * (int64_t)active_h) / 1000LL);
    int32_t half_w = (int32_t)(active_w * 3u / 40u); /* 15% box width */
    int32_t half_h = (int32_t)(active_h * 3u / 40u); /* 15% box height */
    if (half_w < 32) half_w = 32;
    if (half_h < 32) half_h = 32;
    int32_t x0 = cx - half_w;
    int32_t y0 = cy - half_h;
    int32_t x1 = cx + half_w;
    int32_t y1 = cy + half_h;
    if (x0 < 0) { x1 -= x0; x0 = 0; }
    if (y0 < 0) { y1 -= y0; y0 = 0; }
    if (x1 > (int32_t)active_w) { x0 -= (x1 - (int32_t)active_w); x1 = (int32_t)active_w; }
    if (y1 > (int32_t)active_h) { y0 -= (y1 - (int32_t)active_h); y1 = (int32_t)active_h; }
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    rect_out[0] = x0;
    rect_out[1] = y0;
    rect_out[2] = x1;
    rect_out[3] = y1;
    rect_out[4] = 1000;
}

/*
 * Clone an Android camera_metadata_t blob and apply hardware ISP zoom + 3A/FPS
 * controls without double-zooming:
 *   - If the camera's default request template already includes ANDROID_CONTROL_ZOOM_RATIO
 *     (Android 11+ Qualcomm CamX), update ANDROID_CONTROL_ZOOM_RATIO = zoom and keep
 *     ANDROID_SCALER_CROP_REGION at full active array [0, 0, active_w, active_h].
 *   - Otherwise, set ANDROID_SCALER_CROP_REGION to the centered cropped sensor rectangle
 *     [left, top, cw, ch] on active_w x active_h.
 *   - When `s3a != NULL`, patches any flagged AF_MODE, AF_TRIGGER, AF_REGIONS,
 *     AE_REGIONS, AE_EXPOSURE_COMPENSATION, and AE_TARGET_FPS_RANGE tags.
 * Produces a strictly sorted, 8-byte data-aligned camera_metadata_t blob that satisfies
 * Android's validate_camera_metadata_structure().
 */
static uint8_t *android_meta_clone_with_controls_ex(
    const uint8_t *src, size_t src_len, uint32_t zoom_x100,
    const HoaCamSet3AReq *s3a, uint32_t active_w, uint32_t active_h,
    bool allow_af, bool allow_flash, size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!src || src_len < sizeof(AndroidCamMetaHdr)) return NULL;
    AndroidCamMetaHdr shdr;
    memcpy(&shdr, src, sizeof(shdr));
    if (shdr.version != 1u || shdr.size > src_len) return NULL;
    if (shdr.entries_start > src_len || shdr.data_start > src_len) return NULL;
    uint64_t sent_bytes = (uint64_t)shdr.entry_count * sizeof(AndroidCamMetaEntry);
    if ((uint64_t)shdr.entries_start + sent_bytes > src_len) return NULL;
    if (shdr.entry_count > 512u) return NULL;

    if (zoom_x100 < 100u) zoom_x100 = 100u;
    if (zoom_x100 > 1000u) zoom_x100 = 1000u;
    if (active_w < 64u) active_w = 4096u;
    if (active_h < 64u) active_h = 3072u;

    float zoom_f = (float)zoom_x100 / 100.0f;
    bool has_zoom_ratio = android_meta_find(src, src_len, ANDROID_CONTROL_ZOOM_RATIO, NULL, NULL, NULL);

    int32_t crop_rect[4];
    if (has_zoom_ratio || zoom_x100 <= 100u) {
        crop_rect[0] = 0;
        crop_rect[1] = 0;
        crop_rect[2] = (int32_t)active_w;
        crop_rect[3] = (int32_t)active_h;
    } else {
        uint32_t cw = (uint32_t)((double)active_w / (double)zoom_f) & ~1u;
        uint32_t ch = (uint32_t)((double)active_h / (double)zoom_f) & ~1u;
        if (cw < 64u) cw = 64u;
        if (ch < 64u) ch = 64u;
        if (cw > active_w) cw = active_w & ~1u;
        if (ch > active_h) ch = active_h & ~1u;
        crop_rect[0] = (int32_t)(((active_w - cw) / 2u) & ~1u);
        crop_rect[1] = (int32_t)(((active_h - ch) / 2u) & ~1u);
        crop_rect[2] = (int32_t)cw;
        crop_rect[3] = (int32_t)ch;
    }

    uint32_t f3a = s3a ? s3a->flags : 0u;
    /* Fixed-focus front sensors (e.g. OnePlus 12 IMX615) support only AF_MODE_OFF (0);
     * strip AF_TRIGGER/AF_REGIONS and clamp AF_MODE to 0 so Qualcomm CamX never faults. */
    if (!allow_af) {
        f3a &= ~(HCAM_3A_FLAG_AF_TRIGGER | HCAM_3A_FLAG_AF_REGION);
    }
    if (!allow_flash) {
        f3a &= ~HCAM_3A_FLAG_FLASH_MODE;
    }
    uint8_t af_mode_val = !allow_af ? 0u : ((f3a & HCAM_3A_FLAG_AF_MODE) ? s3a->af_mode : 4u);
    if (af_mode_val > 5u) af_mode_val = 4u;
    uint8_t af_trig_val = (f3a & HCAM_3A_FLAG_AF_TRIGGER) ? s3a->af_trigger : 0u;
    if (af_trig_val > 2u) af_trig_val = 0u;
    int32_t ae_comp_val = (f3a & HCAM_3A_FLAG_AE_COMP) ? (int32_t)s3a->ae_comp : 0;
    if (ae_comp_val < -12) ae_comp_val = -12;
    if (ae_comp_val > 12) ae_comp_val = 12;
    int32_t af_rect[5] = { 0, 0, 0, 0, 0 };
    int32_t ae_rect[5] = { 0, 0, 0, 0, 0 };
    if (f3a & HCAM_3A_FLAG_AF_REGION) {
        make_metering_rect(s3a->af_x_pm, s3a->af_y_pm, active_w, active_h, af_rect);
    }
    if (f3a & HCAM_3A_FLAG_AE_REGION) {
        make_metering_rect(s3a->ae_x_pm, s3a->ae_y_pm, active_w, active_h, ae_rect);
    }
    int32_t fps_range[2] = { 15, 30 };
    if (f3a & HCAM_3A_FLAG_FPS_RANGE) {
        int32_t mn = s3a->fps_min, mx = s3a->fps_max;
        if (mn < 15) mn = 15;
        if (mx < mn) mx = mn;
        if (mx > 60) mx = 60;
        if (mn > mx) mn = mx;
        fps_range[0] = mn;
        fps_range[1] = mx;
    }

    bool want_flash_tags = ((f3a & HCAM_3A_FLAG_FLASH_MODE) != 0u);
    uint8_t ae_mode_val = 1u;    /* CONTROL_AE_MODE_ON */
    uint8_t flash_mode_val = 0u; /* FLASH_MODE_OFF */
    if (want_flash_tags && s3a) {
        if (s3a->flash_fire || s3a->flash_mode == HCAM_FLASH_ALWAYS_OPEN) {
            ae_mode_val = 1u;    /* CONTROL_AE_MODE_ON (required when FLASH_MODE == TORCH) */
            flash_mode_val = 2u; /* FLASH_MODE_TORCH */
        } else if (s3a->flash_mode == HCAM_FLASH_OPEN) {
            ae_mode_val = 3u;    /* CONTROL_AE_MODE_ON_ALWAYS_FLASH */
            flash_mode_val = 0u;
        } else if (s3a->flash_mode == HCAM_FLASH_AUTO) {
            ae_mode_val = 2u;    /* CONTROL_AE_MODE_ON_AUTO_FLASH */
            flash_mode_val = 0u;
        }
    }

    uint32_t max_items = shdr.entry_count + 14u;
    MetaItemSpec *items = (MetaItemSpec *)calloc(max_items, sizeof(MetaItemSpec));
    if (!items) return NULL;
    uint32_t n = 0;

    bool wrote_zoom_ratio = false;
    bool wrote_crop = false;
    bool wrote_af_mode = false, wrote_af_trig = false;
    bool wrote_af_reg = false, wrote_ae_reg = false;
    bool wrote_ae_comp = false, wrote_fps = false;
    bool wrote_ae_mode = false, wrote_flash_mode = false;
    for (uint32_t i = 0; i < shdr.entry_count; i++) {
        AndroidCamMetaEntry e;
        size_t off = (size_t)shdr.entries_start + (size_t)i * sizeof(AndroidCamMetaEntry);
        memcpy(&e, src + off, sizeof(e));
        size_t elem_sz = android_meta_type_size(e.type);
        if (elem_sz == 0) { free(items); return NULL; }
        uint64_t need = (uint64_t)e.count * elem_sz;
        const uint8_t *ptr = NULL;
        if (need <= 4u) {
            ptr = src + off + offsetof(AndroidCamMetaEntry, data);
        } else {
            uint64_t doff = (uint64_t)shdr.data_start + (uint64_t)e.data.offset;
            if (doff + need > src_len) { free(items); return NULL; }
            ptr = src + doff;
        }
        if (e.tag == ANDROID_CONTROL_ZOOM_RATIO) {
            items[n].tag = ANDROID_CONTROL_ZOOM_RATIO;
            items[n].type = 2; /* FLOAT */
            items[n].count = 1;
            items[n].bytes = (const uint8_t *)&zoom_f;
            items[n].nbytes = sizeof(zoom_f);
            wrote_zoom_ratio = true;
            n++;
        } else if (e.tag == ANDROID_SCALER_CROP_REGION) {
            items[n].tag = ANDROID_SCALER_CROP_REGION;
            items[n].type = 1; /* INT32 */
            items[n].count = 4;
            items[n].bytes = (const uint8_t *)crop_rect;
            items[n].nbytes = sizeof(crop_rect);
            wrote_crop = true;
            n++;
        } else if ((f3a & HCAM_3A_FLAG_AF_MODE) && e.tag == ANDROID_CONTROL_AF_MODE) {
            items[n].tag = ANDROID_CONTROL_AF_MODE;
            items[n].type = 0;
            items[n].count = 1;
            items[n].bytes = &af_mode_val;
            items[n].nbytes = 1;
            wrote_af_mode = true;
            n++;
        } else if ((f3a & HCAM_3A_FLAG_AF_TRIGGER) && e.tag == ANDROID_CONTROL_AF_TRIGGER) {
            items[n].tag = ANDROID_CONTROL_AF_TRIGGER;
            items[n].type = 0;
            items[n].count = 1;
            items[n].bytes = &af_trig_val;
            items[n].nbytes = 1;
            wrote_af_trig = true;
            n++;
        } else if ((f3a & HCAM_3A_FLAG_AF_REGION) && e.tag == ANDROID_CONTROL_AF_REGIONS) {
            items[n].tag = ANDROID_CONTROL_AF_REGIONS;
            items[n].type = 1;
            items[n].count = 5;
            items[n].bytes = (const uint8_t *)af_rect;
            items[n].nbytes = sizeof(af_rect);
            wrote_af_reg = true;
            n++;
        } else if ((f3a & HCAM_3A_FLAG_AE_REGION) && e.tag == ANDROID_CONTROL_AE_REGIONS) {
            items[n].tag = ANDROID_CONTROL_AE_REGIONS;
            items[n].type = 1;
            items[n].count = 5;
            items[n].bytes = (const uint8_t *)ae_rect;
            items[n].nbytes = sizeof(ae_rect);
            wrote_ae_reg = true;
            n++;
        } else if ((f3a & HCAM_3A_FLAG_AE_COMP) && e.tag == ANDROID_CONTROL_AE_EXPOSURE_COMPENSATION) {
            items[n].tag = ANDROID_CONTROL_AE_EXPOSURE_COMPENSATION;
            items[n].type = 1;
            items[n].count = 1;
            items[n].bytes = (const uint8_t *)&ae_comp_val;
            items[n].nbytes = sizeof(ae_comp_val);
            wrote_ae_comp = true;
            n++;
        } else if ((f3a & HCAM_3A_FLAG_FPS_RANGE) && e.tag == ANDROID_CONTROL_AE_TARGET_FPS_RANGE) {
            items[n].tag = ANDROID_CONTROL_AE_TARGET_FPS_RANGE;
            items[n].type = 1;
            items[n].count = 2;
            items[n].bytes = (const uint8_t *)fps_range;
            items[n].nbytes = sizeof(fps_range);
            wrote_fps = true;
            n++;
        } else if (want_flash_tags && e.tag == ANDROID_CONTROL_AE_MODE) {
            items[n].tag = ANDROID_CONTROL_AE_MODE;
            items[n].type = 0;
            items[n].count = 1;
            items[n].bytes = &ae_mode_val;
            items[n].nbytes = 1;
            wrote_ae_mode = true;
            n++;
        } else if (want_flash_tags && e.tag == ANDROID_FLASH_MODE) {
            items[n].tag = ANDROID_FLASH_MODE;
            items[n].type = 0;
            items[n].count = 1;
            items[n].bytes = &flash_mode_val;
            items[n].nbytes = 1;
            wrote_flash_mode = true;
            n++;
        } else {
            items[n].tag = e.tag;
            items[n].type = e.type;
            items[n].count = e.count;
            items[n].bytes = ptr;
            items[n].nbytes = (size_t)need;
            n++;
        }
    }
    if (!wrote_crop) {
        items[n].tag = ANDROID_SCALER_CROP_REGION;
        items[n].type = 1;
        items[n].count = 4;
        items[n].bytes = (const uint8_t *)crop_rect;
        items[n].nbytes = sizeof(crop_rect);
        n++;
    }
    if (has_zoom_ratio && !wrote_zoom_ratio) {
        items[n].tag = ANDROID_CONTROL_ZOOM_RATIO;
        items[n].type = 2;
        items[n].count = 1;
        items[n].bytes = (const uint8_t *)&zoom_f;
        items[n].nbytes = sizeof(zoom_f);
        n++;
    }
    if ((f3a & HCAM_3A_FLAG_AF_MODE) && !wrote_af_mode) {
        items[n].tag = ANDROID_CONTROL_AF_MODE;
        items[n].type = 0; items[n].count = 1;
        items[n].bytes = &af_mode_val; items[n].nbytes = 1;
        n++;
    }
    if ((f3a & HCAM_3A_FLAG_AF_TRIGGER) && !wrote_af_trig) {
        items[n].tag = ANDROID_CONTROL_AF_TRIGGER;
        items[n].type = 0; items[n].count = 1;
        items[n].bytes = &af_trig_val; items[n].nbytes = 1;
        n++;
    }
    if ((f3a & HCAM_3A_FLAG_AF_REGION) && !wrote_af_reg) {
        items[n].tag = ANDROID_CONTROL_AF_REGIONS;
        items[n].type = 1; items[n].count = 5;
        items[n].bytes = (const uint8_t *)af_rect; items[n].nbytes = sizeof(af_rect);
        n++;
    }
    if ((f3a & HCAM_3A_FLAG_AE_REGION) && !wrote_ae_reg) {
        items[n].tag = ANDROID_CONTROL_AE_REGIONS;
        items[n].type = 1; items[n].count = 5;
        items[n].bytes = (const uint8_t *)ae_rect; items[n].nbytes = sizeof(ae_rect);
        n++;
    }
    if ((f3a & HCAM_3A_FLAG_AE_COMP) && !wrote_ae_comp) {
        items[n].tag = ANDROID_CONTROL_AE_EXPOSURE_COMPENSATION;
        items[n].type = 1; items[n].count = 1;
        items[n].bytes = (const uint8_t *)&ae_comp_val; items[n].nbytes = sizeof(ae_comp_val);
        n++;
    }
    if ((f3a & HCAM_3A_FLAG_FPS_RANGE) && !wrote_fps) {
        items[n].tag = ANDROID_CONTROL_AE_TARGET_FPS_RANGE;
        items[n].type = 1; items[n].count = 2;
        items[n].bytes = (const uint8_t *)fps_range; items[n].nbytes = sizeof(fps_range);
        n++;
    }
    if (want_flash_tags && !wrote_ae_mode) {
        items[n].tag = ANDROID_CONTROL_AE_MODE;
        items[n].type = 0; items[n].count = 1;
        items[n].bytes = &ae_mode_val; items[n].nbytes = 1;
        n++;
    }
    if (want_flash_tags && !wrote_flash_mode) {
        items[n].tag = ANDROID_FLASH_MODE;
        items[n].type = 0; items[n].count = 1;
        items[n].bytes = &flash_mode_val; items[n].nbytes = 1;
        n++;
    }

    /* Insertion-sort by tag ascending (required when FLAG_SORTED = 1) */
    for (uint32_t i = 1; i < n; i++) {
        MetaItemSpec key = items[i];
        uint32_t j = i;
        while (j > 0 && items[j - 1].tag > key.tag) {
            items[j] = items[j - 1];
            j--;
        }
        items[j] = key;
    }

    size_t entries_start = (sizeof(AndroidCamMetaHdr) + 7u) & ~7u;
    size_t entries_sz = (size_t)n * sizeof(AndroidCamMetaEntry);
    size_t data_start = (entries_start + entries_sz + 7u) & ~7u;
    size_t data_bytes = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (items[i].nbytes > 4u) {
            data_bytes = (data_bytes + 7u) & ~7u;
            data_bytes += items[i].nbytes;
        }
    }
    size_t data_cap = (data_bytes + 7u) & ~7u;
    size_t total_sz = data_start + data_cap;

    uint8_t *dst = (uint8_t *)calloc(1, total_sz);
    if (!dst) { free(items); return NULL; }

    AndroidCamMetaHdr dhdr;
    memset(&dhdr, 0, sizeof(dhdr));
    dhdr.size = (uint32_t)total_sz;
    dhdr.version = 1u;
    dhdr.flags = 1u; /* METADATA_FLAG_SORTED */
    dhdr.entry_count = n;
    dhdr.entry_capacity = n;
    dhdr.entries_start = (uint32_t)entries_start;
    dhdr.data_count = (uint32_t)data_bytes;
    dhdr.data_capacity = (uint32_t)data_cap;
    dhdr.data_start = (uint32_t)data_start;
    memcpy(dst, &dhdr, sizeof(dhdr));

    size_t cur_doff = 0;
    for (uint32_t i = 0; i < n; i++) {
        AndroidCamMetaEntry e;
        memset(&e, 0, sizeof(e));
        e.tag = items[i].tag;
        e.type = items[i].type;
        e.count = items[i].count;
        if (items[i].nbytes <= 4u) {
            if (items[i].nbytes > 0) memcpy(e.data.u8, items[i].bytes, items[i].nbytes);
        } else {
            cur_doff = (cur_doff + 7u) & ~7u;
            e.data.offset = (uint32_t)cur_doff;
            memcpy(dst + data_start + cur_doff, items[i].bytes, items[i].nbytes);
            cur_doff += items[i].nbytes;
        }
        memcpy(dst + entries_start + (size_t)i * sizeof(AndroidCamMetaEntry), &e, sizeof(e));
    }

    free(items);
    if (out_len) *out_len = total_sz;
    return dst;
}

static __attribute__((unused)) uint8_t *android_meta_clone_with_controls(
    const uint8_t *src, size_t src_len, uint32_t zoom_x100,
    const HoaCamSet3AReq *s3a, uint32_t active_w, uint32_t active_h, size_t *out_len)
{
    return android_meta_clone_with_controls_ex(
        src, src_len, zoom_x100, s3a, active_w, active_h, true, true, out_len);
}

static __attribute__((unused)) uint8_t *android_meta_clone_with_zoom(
    const uint8_t *src, size_t src_len, uint32_t zoom_x100,
    uint32_t active_w, uint32_t active_h, size_t *out_len)
{
    return android_meta_clone_with_controls_ex(
        src, src_len, zoom_x100, NULL, active_w, active_h, true, true, out_len);
}

static void parse_camera_chars_blob_ex(const uint8_t *blob, size_t len, HoaCamInfo *info, bool *has_af_out)
{
    uint8_t type = 0;
    uint32_t count = 0;
    const uint8_t *data = NULL;

    if (android_meta_find(blob, len, ANDROID_LENS_FACING, &type, &count, &data) &&
        type == 0 && count >= 1) {
        if (data[0] == 0) info->facing = HCAM_FACING_FRONT;
        else if (data[0] == 1) info->facing = HCAM_FACING_BACK;
        else info->facing = HCAM_FACING_EXTERNAL;
    }
    if (android_meta_find(blob, len, ANDROID_SENSOR_ORIENTATION, &type, &count, &data) &&
        type == 1 && count >= 1) {
        int32_t ori = 0;
        memcpy(&ori, data, sizeof(ori));
        if (ori == 0 || ori == 90 || ori == 180 || ori == 270) {
            info->orientation = (uint32_t)ori;
        }
    }
    if (android_meta_find(blob, len, ANDROID_FLASH_INFO_AVAILABLE, &type, &count, &data) &&
        type == 0 && count >= 1) {
        info->has_flash = data[0] ? 1u : 0u;
    }
    if (android_meta_find(blob, len, ANDROID_SENSOR_INFO_ACTIVE_ARRAY, &type, &count, &data) &&
        type == 1 && count >= 4) {
        int32_t rect[4];
        memcpy(rect, data, sizeof(rect));
        if (rect[2] > 0 && rect[3] > 0) {
            info->active_w = (uint32_t)rect[2];
            info->active_h = (uint32_t)rect[3];
        }
    }
    if (android_meta_find(blob, len, ANDROID_INFO_SUPPORTED_BUF_MGR_VER, &type, &count, &data) &&
        type == 0 && count >= 1) {
        info->hal_buf_mgr = (data[0] == 0 || data[0] == 1) ? 1u : 0u;
    }
    if (android_meta_find(blob, len, ANDROID_LENS_INFO_FOCAL_LENGTHS, &type, &count, &data) &&
        type == 2 && count >= 1) {
        float fl = 0.0f;
        memcpy(&fl, data, sizeof(fl));
        if (fl > 0.1f && fl < 500.0f) {
            info->focal_x100 = (uint32_t)(fl * 100.0f + 0.5f);
        }
    }
    if (has_af_out) {
        bool af = (info->facing != HCAM_FACING_FRONT);
        if (android_meta_find(blob, len, ANDROID_CONTROL_AF_AVAILABLE_MODES, &type, &count, &data) &&
            type == 0 && count >= 1) {
            af = false;
            for (uint32_t k = 0; k < count; k++) {
                if (data[k] != 0u) { af = true; break; }
            }
        } else if (android_meta_find(blob, len, ANDROID_LENS_INFO_MIN_FOCUS_DIST, &type, &count, &data) &&
                   type == 2 && count >= 1) {
            float mfd = 0.0f;
            memcpy(&mfd, data, sizeof(mfd));
            af = (mfd > 0.001f);
        }
        *has_af_out = af;
    }
}

static __attribute__((unused)) void parse_camera_chars_blob(
    const uint8_t *blob, size_t len, HoaCamInfo *info)
{
    parse_camera_chars_blob_ex(blob, len, info, NULL);
}

/* ---------- YUV420 (NV12 / NV21 / I420) -> contiguous NV21 + redacted stats ---------- */

typedef struct {
    uint32_t mean_y_x100;
    uint32_t std_y_x100;
    uint32_t nonzero_pct_x100;
} LumaStats;

static void compute_luma_stats(const uint8_t *y_plane, uint32_t w, uint32_t h, LumaStats *st)
{
    memset(st, 0, sizeof(*st));
    uint64_t n = (uint64_t)w * (uint64_t)h;
    if (!y_plane || n == 0) return;

    /* Sample stride 2x2 for fast <0.2ms redacted telemetry on 720p/1080p */
    uint64_t sum = 0;
    uint64_t sum_sq = 0;
    uint64_t nz = 0;
    uint64_t cnt = 0;
    uint32_t step = (w >= 640 && h >= 480) ? 2u : 1u;

    for (uint32_t y = 0; y < h; y += step) {
        const uint8_t *row = y_plane + (size_t)y * w;
        for (uint32_t x = 0; x < w; x += step) {
            uint64_t v = row[x];
            sum += v;
            sum_sq += v * v;
            if (v > 0) nz++;
            cnt++;
        }
    }
    if (cnt == 0) return;
    double mean = (double)sum / (double)cnt;
    double var = ((double)sum_sq / (double)cnt) - (mean * mean);
    if (var < 0.0) var = 0.0;
    double sd = sqrt(var);
    st->mean_y_x100 = (uint32_t)(mean * 100.0 + 0.5);
    st->std_y_x100 = (uint32_t)(sd * 100.0 + 0.5);
    st->nonzero_pct_x100 = (uint32_t)(((double)nz * 10000.0 / (double)cnt) + 0.5);
}

/* Convert locked 3-plane YUV420 (planes: [0]=Y, [1]=Cb(U), [2]=Cr(V)) to packed NV21. */
static size_t pack_yuv420_to_nv21(
    uint8_t *dst_nv21, uint32_t w, uint32_t h,
    const uint8_t *y_ptr, uint32_t y_row_stride, uint32_t y_pix_stride,
    const uint8_t *u_ptr, uint32_t u_row_stride, uint32_t u_pix_stride,
    const uint8_t *v_ptr, uint32_t v_row_stride, uint32_t v_pix_stride)
{
    if (!dst_nv21 || !y_ptr || !u_ptr || !v_ptr || w == 0 || h == 0) return 0;

    /* 1. Copy Y plane */
    for (uint32_t row = 0; row < h; row++) {
        uint8_t *d = dst_nv21 + (size_t)row * w;
        const uint8_t *s = y_ptr + (size_t)row * y_row_stride;
        if (y_pix_stride == 1u) {
            memcpy(d, s, w);
        } else {
            for (uint32_t x = 0; x < w; x++) {
                d[x] = s[(size_t)x * y_pix_stride];
            }
        }
    }

    /* 2. Copy/interleave UV plane as NV21 (V, U, V, U, ...) */
    uint8_t *dst_uv = dst_nv21 + (size_t)w * h;
    uint32_t ch = h / 2u;
    uint32_t cw = w / 2u;

    /* Fast path 1: source is already NV21 (V followed immediately by U, pixelStride == 2) */
    bool src_is_nv21 = (v_pix_stride == 2u && u_pix_stride == 2u &&
                        v_row_stride == u_row_stride && u_ptr == v_ptr + 1);
    /* Fast path 2: source is semi-planar NV12 (U followed immediately by V, pixelStride == 2) */
    bool src_is_nv12 = (v_pix_stride == 2u && u_pix_stride == 2u &&
                        v_row_stride == u_row_stride && v_ptr == u_ptr + 1);
    uint8_t row_tmp[4096];
    for (uint32_t row = 0; row < ch; row++) {
        uint8_t *d = dst_uv + (size_t)row * w;
        if (src_is_nv21) {
            memcpy(d, v_ptr + (size_t)row * v_row_stride, w);
        } else if (src_is_nv12 && w <= sizeof(row_tmp)) {
            /* Burst-copy from uncached Gralloc DMA-BUF to L1 stack buffer, then 64-bit byte-pair swap */
            memcpy(row_tmp, u_ptr + (size_t)row * u_row_stride, w);
            size_t x = 0;
            for (; x + 8u <= w; x += 8u) {
                uint64_t val;
                memcpy(&val, row_tmp + x, 8);
                uint64_t sw = ((val & 0x00FF00FF00FF00FFULL) << 8) |
                              ((val >> 8) & 0x00FF00FF00FF00FFULL);
                memcpy(d + x, &sw, 8);
            }
            for (; x + 1u < w; x += 2u) {
                d[x]     = row_tmp[x + 1u];
                d[x + 1] = row_tmp[x];
            }
        } else {
            const uint8_t *sv = v_ptr + (size_t)row * v_row_stride;
            const uint8_t *su = u_ptr + (size_t)row * u_row_stride;
            for (uint32_t x = 0; x < cw; x++) {
                d[2u * x]     = sv[(size_t)x * v_pix_stride];
                d[2u * x + 1] = su[(size_t)x * u_pix_stride];
            }
        }
    }
    return (size_t)w * h + (size_t)w * ch;
}

#ifndef HOA_CAMERA_BRIDGE_HOST_TEST

/* ---------- Opaque libbinder_ndk + libnativewindow runtime APIs ---------- */

typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef struct AStatus AStatus;
typedef int32_t binder_status_t;
typedef uint32_t transaction_code_t;
typedef uint32_t binder_flags_t;
typedef bool (*AParcel_stringAllocator_t)(void *stringData, int32_t length, char **buffer);
typedef bool (*AParcel_byteArrayAllocator_t)(void *arrayData, int32_t length, int8_t **buffer);
typedef void *(*AIBinder_Class_onCreate_t)(void *args);
typedef void (*AIBinder_Class_onDestroy_t)(void *userData);
typedef binder_status_t (*AIBinder_Class_onTransact_t)(
    AIBinder *binder, transaction_code_t code, const AParcel *in, AParcel *out);

typedef struct AHardwareBuffer AHardwareBuffer;

typedef struct {
    uint32_t width;
    uint32_t height;
    uint32_t layers;
    uint32_t format;
    uint64_t usage;
    uint32_t stride;
    uint32_t rfu0;
    uint64_t rfu1;
} HoaAHBDesc;

typedef struct {
    void    *data;
    uint32_t pixelStride;
    uint32_t rowStride;
} HoaAHBPlane;

typedef struct {
    uint32_t    planeCount;
    HoaAHBPlane planes[4];
} HoaAHBPlanes;

typedef struct {
    int version;
    int numFds;
    int numInts;
    int data[];
} HoaNativeHandle;

struct BinderApi {
    void *dl_binder;
    void *dl_nw;
    AIBinder *(*AServiceManager_checkService)(const char *instance);
    AIBinder *(*AServiceManager_waitForService)(const char *instance);
    void (*ABinderProcess_startThreadPool)(void);
    bool (*ABinderProcess_setThreadPoolMaxThreadCount)(uint32_t numThreads);
    void (*AIBinder_markVintfStability)(AIBinder *binder);
    AIBinder_Class *(*AIBinder_Class_define)(
        const char *interfaceDescriptor,
        AIBinder_Class_onCreate_t onCreate,
        AIBinder_Class_onDestroy_t onDestroy,
        AIBinder_Class_onTransact_t onTransact);
    bool (*AIBinder_associateClass)(AIBinder *binder, const AIBinder_Class *clazz);
    AIBinder *(*AIBinder_new)(const AIBinder_Class *clazz, void *args);
    void (*AIBinder_decStrong)(AIBinder *binder);
    bool (*AIBinder_isAlive)(const AIBinder *binder);
    binder_status_t (*AIBinder_prepareTransaction)(AIBinder *binder, AParcel **in);
    binder_status_t (*AIBinder_transact)(
        AIBinder *binder, transaction_code_t code, AParcel **in, AParcel **out, binder_flags_t flags);
    void (*AParcel_delete)(AParcel *parcel);
    int32_t (*AParcel_getDataPosition)(const AParcel *parcel);
    binder_status_t (*AParcel_setDataPosition)(const AParcel *parcel, int32_t position);
    binder_status_t (*AParcel_writeStrongBinder)(AParcel *parcel, AIBinder *binder);
    binder_status_t (*AParcel_readStrongBinder)(const AParcel *parcel, AIBinder **binder);
    binder_status_t (*AParcel_writeInt32)(AParcel *parcel, int32_t val);
    binder_status_t (*AParcel_writeInt64)(AParcel *parcel, int64_t val);
    binder_status_t (*AParcel_writeBool)(AParcel *parcel, bool val);
    binder_status_t (*AParcel_writeString)(AParcel *parcel, const char *str, int32_t length);
    binder_status_t (*AParcel_writeByteArray)(AParcel *parcel, const int8_t *arr, int32_t length);
    binder_status_t (*AParcel_writeInt32Array)(AParcel *parcel, const int32_t *arr, int32_t length);
    binder_status_t (*AParcel_writeParcelFileDescriptor)(AParcel *parcel, int fd);
    binder_status_t (*AParcel_readInt32)(const AParcel *parcel, int32_t *val);
    binder_status_t (*AParcel_readInt64)(const AParcel *parcel, int64_t *val);
    binder_status_t (*AParcel_readBool)(const AParcel *parcel, bool *val);
    binder_status_t (*AParcel_readString)(
        const AParcel *parcel, void *stringData, AParcel_stringAllocator_t allocator);
    binder_status_t (*AParcel_readByteArray)(
        const AParcel *parcel, void *arrayData, AParcel_byteArrayAllocator_t allocator);
    binder_status_t (*AParcel_readParcelFileDescriptor)(const AParcel *parcel, int *fd);
    binder_status_t (*AParcel_readStatusHeader)(const AParcel *parcel, AStatus **status);
    binder_status_t (*AParcel_writeStatusHeader)(AParcel *parcel, const AStatus *status);
    AStatus *(*AStatus_newOk)(void);
    bool (*AStatus_isOk)(const AStatus *status);
    int32_t (*AStatus_getExceptionCode)(const AStatus *status);
    int32_t (*AStatus_getServiceSpecificError)(const AStatus *status);
    binder_status_t (*AStatus_getStatus)(const AStatus *status);
    void (*AStatus_delete)(AStatus *status);

    /* libnativewindow */
    int (*AHardwareBuffer_allocate)(const HoaAHBDesc *desc, AHardwareBuffer **outBuffer);
    void (*AHardwareBuffer_release)(AHardwareBuffer *buffer);
    const HoaNativeHandle *(*AHardwareBuffer_getNativeHandle)(const AHardwareBuffer *buffer);
    int (*AHardwareBuffer_lockPlanes)(
        AHardwareBuffer *buffer, uint64_t usage, int32_t fence,
        const void *rect, HoaAHBPlanes *outPlanes);
    int (*AHardwareBuffer_lock)(
        AHardwareBuffer *buffer, uint64_t usage, int32_t fence,
        const void *rect, void **outVirtualAddress);
    int (*AHardwareBuffer_unlock)(AHardwareBuffer *buffer, int32_t *fence);
};

typedef struct {
    uint64_t         buffer_id;
    AHardwareBuffer *ahb;
    bool             in_hal;
    bool             cached_in_hal;
} PoolBuf;

typedef struct {
    int32_t  frame_number;
    uint64_t shutter_ns;
} ShutterRec;

typedef struct {
    pthread_mutex_t tx_mu; /* serializes outgoing binder calls */
    pthread_mutex_t mu;    /* protects pool, ring, client_fd, stats (never held across transact) */
    pthread_cond_t  cv;

    struct BinderApi api;
    AIBinder_Class *prov_cls;
    AIBinder_Class *dev_cls;
    AIBinder_Class *sess_cls;
    AIBinder_Class *dev_cb_cls;

    AIBinder *provider;
    AIBinder *device;
    AIBinder *session;
    AIBinder *dev_cb;

    bool       hw_ready;
    HoaCamList cams;
    bool       cam_has_af[HOA_CAM_MAX_CAMERAS];
    int32_t    open_cam_index;
    bool       session_torch_on;
    bool       streaming;
    bool       stop_req;
    bool       thread_started;
    pthread_t  cap_thread;

    uint32_t   stream_w;
    uint32_t   stream_h;
    uint32_t   stream_fmt;
    uint32_t   hal_override_fmt;
    uint64_t   hal_prod_usage;
    uint32_t   hal_max_bufs;
    bool       use_hal_buf_mgr;

    uint8_t       *default_req_meta;
    size_t         default_req_meta_len;
    uint32_t       zoom_x100;
    HoaCamSet3AReq ctrl_3a;
    uint32_t       settings_gen;

    PoolBuf    pool[HOA_MAX_POOL_BUFS];
    uint32_t   pool_count;
    int32_t    in_flight;
    int32_t    next_frame_num;

    /* memfd ring buffer shared with HarmonyOS camera_host */
    int        ring_fd;
    uint8_t   *ring_map;
    size_t     ring_total_bytes;
    uint32_t   ring_slot_bytes;
    uint32_t   ring_next_slot;

    ShutterRec shutters[16];
    uint64_t   frames_delivered;
    uint64_t   self_test_target;
    uint32_t   last_mean_y_x100;
    uint32_t   last_std_y_x100;
    uint32_t   last_nz_pct_x100;
    int32_t    last_err;

    int        client_fd;
    uint32_t   tx_seq;
} BridgeState;

static BridgeState g_st = {
    .tx_mu = PTHREAD_MUTEX_INITIALIZER,
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .cv = PTHREAD_COND_INITIALIZER,
    .open_cam_index = -1,
    .ring_fd = -1,
    .client_fd = -1,
};

static void *noop_create(void *args) { return args; }
static void noop_destroy(void *data) { (void)data; }
static binder_status_t dummy_tx(AIBinder *b, transaction_code_t c, const AParcel *i, AParcel *o)
{
    (void)b; (void)c; (void)i; (void)o;
    return -ENOSYS;
}

static int load_apis(struct BinderApi *a)
{
    memset(a, 0, sizeof(*a));
    a->dl_binder = dlopen("/system/lib64/libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!a->dl_binder) a->dl_binder = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!a->dl_binder) {
        bridge_log("dlopen libbinder_ndk failed", -ENOENT);
        return -ENOENT;
    }
    a->dl_nw = dlopen("/system/lib64/libnativewindow.so", RTLD_NOW | RTLD_LOCAL);
    if (!a->dl_nw) a->dl_nw = dlopen("libnativewindow.so", RTLD_NOW | RTLD_LOCAL);
    if (!a->dl_nw) {
        bridge_log("dlopen libnativewindow failed", -ENOENT);
        return -ENOENT;
    }

#define LOAD_B(name) do { \
    *(void **)(&a->name) = dlsym(a->dl_binder, #name); \
    if (!a->name) { bridge_log("missing binder sym " #name, -1); return -ENOSYS; } \
} while (0)
#define LOAD_NW(name) do { \
    *(void **)(&a->name) = dlsym(a->dl_nw, #name); \
    if (!a->name) { bridge_log("missing nw sym " #name, -1); return -ENOSYS; } \
} while (0)

    LOAD_B(AServiceManager_checkService);
    LOAD_B(AServiceManager_waitForService);
    LOAD_B(ABinderProcess_startThreadPool);
    LOAD_B(ABinderProcess_setThreadPoolMaxThreadCount);
    LOAD_B(AIBinder_markVintfStability);
    LOAD_B(AIBinder_Class_define);
    LOAD_B(AIBinder_associateClass);
    LOAD_B(AIBinder_new);
    LOAD_B(AIBinder_decStrong);
    LOAD_B(AIBinder_isAlive);
    LOAD_B(AIBinder_prepareTransaction);
    LOAD_B(AIBinder_transact);
    LOAD_B(AParcel_delete);
    LOAD_B(AParcel_getDataPosition);
    LOAD_B(AParcel_setDataPosition);
    LOAD_B(AParcel_writeStrongBinder);
    LOAD_B(AParcel_readStrongBinder);
    LOAD_B(AParcel_writeInt32);
    LOAD_B(AParcel_writeInt64);
    LOAD_B(AParcel_writeBool);
    LOAD_B(AParcel_writeString);
    LOAD_B(AParcel_writeByteArray);
    LOAD_B(AParcel_writeInt32Array);
    LOAD_B(AParcel_writeParcelFileDescriptor);
    LOAD_B(AParcel_readInt32);
    LOAD_B(AParcel_readInt64);
    LOAD_B(AParcel_readBool);
    LOAD_B(AParcel_readString);
    LOAD_B(AParcel_readByteArray);
    LOAD_B(AParcel_readParcelFileDescriptor);
    LOAD_B(AParcel_readStatusHeader);
    LOAD_B(AParcel_writeStatusHeader);
    LOAD_B(AStatus_newOk);
    LOAD_B(AStatus_isOk);
    LOAD_B(AStatus_getExceptionCode);
    LOAD_B(AStatus_getServiceSpecificError);
    LOAD_B(AStatus_getStatus);
    LOAD_B(AStatus_delete);

    LOAD_NW(AHardwareBuffer_allocate);
    LOAD_NW(AHardwareBuffer_release);
    LOAD_NW(AHardwareBuffer_getNativeHandle);
    LOAD_NW(AHardwareBuffer_lockPlanes);
    LOAD_NW(AHardwareBuffer_lock);
    LOAD_NW(AHardwareBuffer_unlock);
#undef LOAD_B
#undef LOAD_NW
    return 0;
}

/* ---------- AIDL Stable Parcelable helpers ---------- */

typedef struct {
    char  *dst;
    size_t cap;
    size_t len;
} StrBuf;

static bool str_alloc_cb(void *data, int32_t length, char **buffer)
{
    StrBuf *sb = (StrBuf *)data;
    if (!sb || !sb->dst || sb->cap == 0 || length < 0) {
        *buffer = NULL;
        return false;
    }
    if ((size_t)length > sb->cap) {
        *buffer = NULL;
        return false;
    }
    *buffer = sb->dst;
    sb->len = (length > 0) ? (size_t)(length - 1) : 0;
    return true;
}

typedef struct {
    uint8_t *buf;
    size_t   len;
} ByteBuf;

static bool byte_alloc_cb(void *data, int32_t length, int8_t **buffer)
{
    ByteBuf *bb = (ByteBuf *)data;
    if (!bb || length < 0) {
        *buffer = NULL;
        return false;
    }
    if (length == 0) {
        bb->buf = NULL;
        bb->len = 0;
        *buffer = NULL;
        return true;
    }
    bb->buf = (uint8_t *)malloc((size_t)length);
    if (!bb->buf) {
        *buffer = NULL;
        return false;
    }
    bb->len = (size_t)length;
    *buffer = (int8_t *)bb->buf;
    return true;
}

static int check_reply_status(struct BinderApi *a, const AParcel *out, int32_t *svc_err_out)
{
    AStatus *st = NULL;
    binder_status_t rc = a->AParcel_readStatusHeader(out, &st);
    if (rc != 0 || !st) return -EIO;
    int ret = 0;
    if (!a->AStatus_isOk(st)) {
        int32_t ex = a->AStatus_getExceptionCode(st);
        int32_t se = a->AStatus_getServiceSpecificError(st);
        binder_status_t bs = a->AStatus_getStatus(st);
        if (svc_err_out) *svc_err_out = se;
        ret = (se != 0) ? -se : (bs != 0 ? (bs < 0 ? bs : -bs) : (ex != 0 ? -ex : -EIO));
        if (ret == 0) ret = -EIO;
    }
    a->AStatus_delete(st);
    return ret;
}

static binder_status_t write_ok_status(struct BinderApi *a, AParcel *out)
{
    AStatus *ok = a->AStatus_newOk();
    binder_status_t rc = a->AParcel_writeStatusHeader(out, ok);
    a->AStatus_delete(ok);
    return rc;
}

static int parcel_begin_write(struct BinderApi *a, AParcel *p, int32_t *start_pos)
{
    *start_pos = a->AParcel_getDataPosition(p);
    return a->AParcel_writeInt32(p, 0);
}

static int parcel_end_write(struct BinderApi *a, AParcel *p, int32_t start_pos)
{
    int32_t end_pos = a->AParcel_getDataPosition(p);
    int rc = a->AParcel_setDataPosition(p, start_pos);
    if (rc != 0) return rc;
    rc = a->AParcel_writeInt32(p, end_pos - start_pos);
    if (rc != 0) return rc;
    return a->AParcel_setDataPosition(p, end_pos);
}

static int parcel_begin_read(struct BinderApi *a, const AParcel *p, int32_t *start_pos, int32_t *size_out)
{
    *start_pos = a->AParcel_getDataPosition(p);
    int32_t sz = 0;
    int rc = a->AParcel_readInt32(p, &sz);
    if (rc != 0 || sz < 4) return -EPROTO;
    *size_out = sz;
    return 0;
}

static int parcel_end_read(struct BinderApi *a, const AParcel *p, int32_t start_pos, int32_t sz)
{
    return a->AParcel_setDataPosition(p, start_pos + sz);
}

static bool parcel_has_more(struct BinderApi *a, const AParcel *p, int32_t start_pos, int32_t sz)
{
    return (a->AParcel_getDataPosition(p) - start_pos) < sz;
}

/* NativeHandle: [size, int32 numFds, PFD[numFds], int32[] ints] */
static int write_native_handle(struct BinderApi *a, AParcel *p, const HoaNativeHandle *nh)
{
    int32_t sp = 0;
    if (parcel_begin_write(a, p, &sp) != 0) return -EIO;
    int32_t nfds = nh ? nh->numFds : 0;
    int32_t nints = nh ? nh->numInts : 0;
    if (a->AParcel_writeInt32(p, nfds) != 0) return -EIO;
    for (int32_t i = 0; i < nfds; i++) {
        if (a->AParcel_writeParcelFileDescriptor(p, nh->data[i]) != 0) return -EIO;
    }
    const int32_t *ints = (nh && nints > 0) ? (const int32_t *)&nh->data[nfds] : NULL;
    if (a->AParcel_writeInt32Array(p, ints, nints) != 0) return -EIO;
    return parcel_end_write(a, p, sp);
}

/* Read NativeHandle from parcel, returning first FD if requested (caller owns it) and closing extras. */
static int read_native_handle(struct BinderApi *a, const AParcel *p, int *first_fd_out)
{
    if (first_fd_out) *first_fd_out = -1;
    int32_t sp = 0, sz = 0;
    if (parcel_begin_read(a, p, &sp, &sz) != 0) return -EPROTO;
    if (parcel_has_more(a, p, sp, sz)) {
        int32_t nfds = 0;
        if (a->AParcel_readInt32(p, &nfds) != 0) return -EPROTO;
        if (nfds > 0 && nfds <= 64) {
            for (int32_t i = 0; i < nfds; i++) {
                int fd = -1;
                if (a->AParcel_readParcelFileDescriptor(p, &fd) != 0) {
                    if (first_fd_out && *first_fd_out >= 0) {
                        close(*first_fd_out);
                        *first_fd_out = -1;
                    }
                    return -EPROTO;
                }
                if (i == 0 && first_fd_out) {
                    *first_fd_out = fd;
                } else if (fd >= 0) {
                    close(fd);
                }
            }
        }
    }
    return parcel_end_read(a, p, sp, sz);
}

static int write_camera_metadata(struct BinderApi *a, AParcel *p, const uint8_t *blob, size_t len)
{
    int32_t sp = 0;
    if (parcel_begin_write(a, p, &sp) != 0) return -EIO;
    if (a->AParcel_writeByteArray(p, (const int8_t *)blob, (int32_t)len) != 0) return -EIO;
    return parcel_end_write(a, p, sp);
}

static int read_camera_metadata(struct BinderApi *a, const AParcel *p, ByteBuf *out)
{
    out->buf = NULL;
    out->len = 0;
    int32_t sp = 0, sz = 0;
    if (parcel_begin_read(a, p, &sp, &sz) != 0) return -EPROTO;
    if (parcel_has_more(a, p, sp, sz)) {
        if (a->AParcel_readByteArray(p, out, byte_alloc_cb) != 0) return -EPROTO;
    }
    return parcel_end_read(a, p, sp, sz);
}

static int write_stream_buffer(
    struct BinderApi *a, AParcel *p, int32_t stream_id, uint64_t buffer_id,
    const HoaNativeHandle *buf_handle, int32_t status)
{
    int32_t sp = 0;
    if (parcel_begin_write(a, p, &sp) != 0) return -EIO;
    if (a->AParcel_writeInt32(p, stream_id) != 0) return -EIO;
    if (a->AParcel_writeInt64(p, (int64_t)buffer_id) != 0) return -EIO;
    /* buffer NativeHandle (non-null = 1) */
    if (a->AParcel_writeInt32(p, 1) != 0) return -EIO;
    if (write_native_handle(a, p, buf_handle) != 0) return -EIO;
    /* status (0 = OK) */
    if (a->AParcel_writeInt32(p, status) != 0) return -EIO;
    /* acquireFence (non-null = 1, empty) */
    if (a->AParcel_writeInt32(p, 1) != 0) return -EIO;
    if (write_native_handle(a, p, NULL) != 0) return -EIO;
    /* releaseFence (non-null = 1, empty) */
    if (a->AParcel_writeInt32(p, 1) != 0) return -EIO;
    if (write_native_handle(a, p, NULL) != 0) return -EIO;
    return parcel_end_write(a, p, sp);
}

typedef struct {
    int32_t  stream_id;
    uint64_t buffer_id;
    int32_t  status;
    int      release_fence_fd;
} ParsedStreamBuf;

static int read_stream_buffer(struct BinderApi *a, const AParcel *p, ParsedStreamBuf *out)
{
    memset(out, 0, sizeof(*out));
    out->stream_id = -1;
    out->release_fence_fd = -1;

    int32_t sp = 0, sz = 0;
    if (parcel_begin_read(a, p, &sp, &sz) != 0) return -EPROTO;

    if (parcel_has_more(a, p, sp, sz) && a->AParcel_readInt32(p, &out->stream_id) != 0) return -EPROTO;
    if (parcel_has_more(a, p, sp, sz)) {
        int64_t bid = 0;
        if (a->AParcel_readInt64(p, &bid) != 0) return -EPROTO;
        out->buffer_id = (uint64_t)bid;
    }
    if (parcel_has_more(a, p, sp, sz)) {
        int32_t nn = 0;
        if (a->AParcel_readInt32(p, &nn) != 0) return -EPROTO;
        if (nn != 0 && read_native_handle(a, p, NULL) != 0) return -EPROTO;
    }
    if (parcel_has_more(a, p, sp, sz) && a->AParcel_readInt32(p, &out->status) != 0) return -EPROTO;
    if (parcel_has_more(a, p, sp, sz)) {
        int32_t nn = 0;
        if (a->AParcel_readInt32(p, &nn) != 0) return -EPROTO;
        if (nn != 0 && read_native_handle(a, p, NULL) != 0) return -EPROTO;
    }
    if (parcel_has_more(a, p, sp, sz)) {
        int32_t nn = 0;
        if (a->AParcel_readInt32(p, &nn) != 0) return -EPROTO;
        if (nn != 0 && read_native_handle(a, p, &out->release_fence_fd) != 0) return -EPROTO;
    }
    return parcel_end_read(a, p, sp, sz);
}

static void wait_and_close_fence(int fence_fd)
{
    if (fence_fd < 0) return;
    struct pollfd pfd;
    pfd.fd = fence_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int rc;
    do {
        rc = poll(&pfd, 1, 500);
    } while (rc < 0 && errno == EINTR);
    close(fence_fd);
}

/* ---------- Ring buffer & Gralloc pool management ---------- */

static void free_pool_locked(void)
{
    for (uint32_t i = 0; i < g_st.pool_count; i++) {
        if (g_st.pool[i].ahb) {
            g_st.api.AHardwareBuffer_release(g_st.pool[i].ahb);
            g_st.pool[i].ahb = NULL;
        }
        g_st.pool[i].buffer_id = 0;
        g_st.pool[i].in_hal = false;
        g_st.pool[i].cached_in_hal = false;
    }
    g_st.pool_count = 0;
}

static void free_ring_locked(void)
{
    if (g_st.ring_map && g_st.ring_map != MAP_FAILED) {
        munmap(g_st.ring_map, g_st.ring_total_bytes);
    }
    g_st.ring_map = NULL;
    g_st.ring_total_bytes = 0;
    g_st.ring_slot_bytes = 0;
    g_st.ring_next_slot = 0;
    if (g_st.ring_fd >= 0) {
        close(g_st.ring_fd);
        g_st.ring_fd = -1;
    }
}

static int alloc_pool_and_ring(uint32_t w, uint32_t h, uint32_t fmt, uint32_t hal_fmt,
                               uint64_t hal_usage, uint32_t count)
{
    if (count < 4u) count = 4u;
    if (count > HOA_MAX_POOL_BUFS) count = HOA_MAX_POOL_BUFS;

    size_t raw_bytes = (fmt == HCAM_FMT_JPEG) ? (4u * 1024u * 1024u) : ((size_t)w * h * 3u / 2u);
    uint32_t slot_bytes = (uint32_t)((raw_bytes + 4095u) & ~4095u);
    size_t total_bytes = (size_t)slot_bytes * HOA_CAM_RING_SLOTS;

    int rfd = create_ring_memfd(total_bytes);
    if (rfd < 0) return rfd;
    void *rmap = mmap(NULL, total_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
    if (rmap == MAP_FAILED) {
        int err = -errno;
        close(rfd);
        return err;
    }

    PoolBuf tmp[HOA_MAX_POOL_BUFS];
    memset(tmp, 0, sizeof(tmp));
    static uint64_t s_buf_id_gen = 1;

    uint32_t ahb_fmt = (fmt == HCAM_FMT_JPEG) ? HOA_HAL_FMT_BLOB :
                       (hal_fmt != 0 ? hal_fmt : HOA_HAL_FMT_YCBCR_420_888);
    uint64_t ahb_usage = hal_usage | HOA_USAGE_CPU_READ_OFTEN;

    for (uint32_t i = 0; i < count; i++) {
        HoaAHBDesc d;
        memset(&d, 0, sizeof(d));
        d.width = (fmt == HCAM_FMT_JPEG) ? (uint32_t)raw_bytes : w;
        d.height = (fmt == HCAM_FMT_JPEG) ? 1u : h;
        d.layers = 1u;
        d.format = ahb_fmt;
        d.usage = ahb_usage;
        AHardwareBuffer *ahb = NULL;
        int rc = g_st.api.AHardwareBuffer_allocate(&d, &ahb);
        if (rc != 0 || !ahb) {
            /* Fallback: standard YCBCR_420_888 + SW_READ_OFTEN | HW_CAMERA_WRITE */
            d.format = (fmt == HCAM_FMT_JPEG) ? HOA_HAL_FMT_BLOB : HOA_HAL_FMT_YCBCR_420_888;
            d.usage = HOA_USAGE_CPU_READ_OFTEN | HOA_USAGE_HW_CAMERA_WRITE;
            rc = g_st.api.AHardwareBuffer_allocate(&d, &ahb);
        }
        if (rc != 0 || !ahb) {
            bridge_log("AHardwareBuffer_allocate failed", rc);
            for (uint32_t j = 0; j < i; j++) g_st.api.AHardwareBuffer_release(tmp[j].ahb);
            munmap(rmap, total_bytes);
            close(rfd);
            return rc != 0 ? (rc < 0 ? rc : -rc) : -ENOMEM;
        }
        tmp[i].buffer_id = s_buf_id_gen++;
        tmp[i].ahb = ahb;
        tmp[i].in_hal = false;
        tmp[i].cached_in_hal = false;
    }

    pthread_mutex_lock(&g_st.mu);
    free_pool_locked();
    free_ring_locked();
    memcpy(g_st.pool, tmp, sizeof(tmp));
    g_st.pool_count = count;
    g_st.ring_fd = rfd;
    g_st.ring_map = (uint8_t *)rmap;
    g_st.ring_total_bytes = total_bytes;
    g_st.ring_slot_bytes = slot_bytes;
    g_st.ring_next_slot = 0;
    pthread_mutex_unlock(&g_st.mu);
    return 0;
}

static void record_shutter_locked(int32_t frame_num, uint64_t ts_ns)
{
    g_st.shutters[(uint32_t)frame_num & 15u].frame_number = frame_num;
    g_st.shutters[(uint32_t)frame_num & 15u].shutter_ns = ts_ns;
}

static uint64_t lookup_shutter_locked(int32_t frame_num)
{
    ShutterRec *r = &g_st.shutters[(uint32_t)frame_num & 15u];
    if (r->frame_number == frame_num && r->shutter_ns != 0) return r->shutter_ns;
    return now_mono_ns();
}

/* ---------- ICameraDeviceCallback Binder handler ---------- */

static void handle_completed_output_buffer(int32_t frame_num, const ParsedStreamBuf *sb)
{
    wait_and_close_fence(sb->release_fence_fd);
    if (sb->buffer_id == 0) return;

    AHardwareBuffer *ahb = NULL;
    uint32_t w = 0, h = 0, fmt = 0;
    uint32_t slot = 0;
    uint8_t *slot_ptr = NULL;
    uint32_t slot_cap = 0;
    uint64_t ts_ns = 0;

    pthread_mutex_lock(&g_st.mu);
    int idx = -1;
    for (uint32_t i = 0; i < g_st.pool_count; i++) {
        if (g_st.pool[i].buffer_id == sb->buffer_id) {
            idx = (int)i;
            ahb = g_st.pool[i].ahb;
            break;
        }
    }
    w = g_st.stream_w;
    h = g_st.stream_h;
    fmt = g_st.stream_fmt;
    ts_ns = lookup_shutter_locked(frame_num);
    if (g_st.ring_map && g_st.ring_slot_bytes > 0) {
        slot = g_st.ring_next_slot;
        g_st.ring_next_slot = (g_st.ring_next_slot + 1u) % HOA_CAM_RING_SLOTS;
        slot_ptr = g_st.ring_map + (size_t)slot * g_st.ring_slot_bytes;
        slot_cap = g_st.ring_slot_bytes;
    }
    bool ok_to_copy = (sb->status == 0 && ahb != NULL && slot_ptr != NULL && g_st.streaming);
    pthread_mutex_unlock(&g_st.mu);

    size_t copied = 0;
    LumaStats luma;
    memset(&luma, 0, sizeof(luma));

    if (ok_to_copy) {
        if (fmt == HCAM_FMT_JPEG) {
            void *vaddr = NULL;
            if (g_st.api.AHardwareBuffer_lock(ahb, HOA_USAGE_CPU_READ_OFTEN, -1, NULL, &vaddr) == 0 && vaddr) {
                /* Android CameraBlob footer sits at the end of BLOB buffer, or scan SOI/EOI */
                const uint8_t *src = (const uint8_t *)vaddr;
                size_t max_scan = slot_cap;
                if (max_scan >= 8 && src[0] == 0xFF && src[1] == 0xD8) {
                    /* Look for CameraBlob struct at tail: [uint16 id=0x00FF, uint32 blobSize] */
                    size_t jpeg_len = 0;
                    for (size_t k = 2; k + 1 < max_scan; k++) {
                        if (src[k] == 0xFF && src[k + 1] == 0xD9) jpeg_len = k + 2;
                    }
                    if (jpeg_len > 0 && jpeg_len <= slot_cap) {
                        memcpy(slot_ptr, src, jpeg_len);
                        copied = jpeg_len;
                    }
                }
                g_st.api.AHardwareBuffer_unlock(ahb, NULL);
            }
        } else {
            HoaAHBPlanes planes;
            memset(&planes, 0, sizeof(planes));
            int lrc = g_st.api.AHardwareBuffer_lockPlanes(
                ahb, HOA_USAGE_CPU_READ_OFTEN, -1, NULL, &planes);
            if (lrc == 0 && planes.planeCount >= 3 &&
                planes.planes[0].data && planes.planes[1].data && planes.planes[2].data &&
                (size_t)w * h * 3u / 2u <= slot_cap) {
                copied = pack_yuv420_to_nv21(
                    slot_ptr, w, h,
                    (const uint8_t *)planes.planes[0].data, planes.planes[0].rowStride, planes.planes[0].pixelStride,
                    (const uint8_t *)planes.planes[1].data, planes.planes[1].rowStride, planes.planes[1].pixelStride,
                    (const uint8_t *)planes.planes[2].data, planes.planes[2].rowStride, planes.planes[2].pixelStride);
                if (copied >= (size_t)w * h &&
                    (g_st.self_test_target > 0 || (frame_num <= 2) || ((frame_num & 7) == 0))) {
                    compute_luma_stats(slot_ptr, w, h, &luma);
                }
                g_st.api.AHardwareBuffer_unlock(ahb, NULL);
            } else if (lrc == 0) {
                g_st.api.AHardwareBuffer_unlock(ahb, NULL);
            }
        }
    }

    HoaCamFrameReady ev;
    memset(&ev, 0, sizeof(ev));
    bool send_ev = false;
    int cfd = -1;
    uint32_t seq = 0;

    pthread_mutex_lock(&g_st.mu);
    if (idx >= 0 && (uint32_t)idx < g_st.pool_count && g_st.pool[idx].buffer_id == sb->buffer_id) {
        g_st.pool[idx].in_hal = false;
    }
    if (g_st.in_flight > 0) g_st.in_flight--;
    if (copied > 0) {
        g_st.frames_delivered++;
        if (luma.nonzero_pct_x100 > 0) {
            g_st.last_mean_y_x100 = luma.mean_y_x100;
            g_st.last_std_y_x100 = luma.std_y_x100;
            g_st.last_nz_pct_x100 = luma.nonzero_pct_x100;
        }

        if (g_st.client_fd >= 0 && g_st.streaming) {
            ev.frame_seq = g_st.frames_delivered;
            ev.timestamp_ns = ts_ns;
            ev.width = w;
            ev.height = h;
            ev.stride = w;
            ev.format = fmt;
            ev.slot_index = slot;
            ev.data_bytes = (uint32_t)copied;
            ev.mean_y_x100 = g_st.last_mean_y_x100;
            ev.std_y_x100 = g_st.last_std_y_x100;
            cfd = g_st.client_fd;
            seq = ++g_st.tx_seq;
            send_ev = true;
        }
    }
    pthread_cond_broadcast(&g_st.cv);
    if (send_ev && cfd >= 0) {
        if (hoa_cam_send_msg(cfd, HCAM_EV_FRAME_READY, seq, &ev, sizeof(ev)) != 0) {
            close(cfd);
            g_st.client_fd = -1;
        }
    }
    pthread_mutex_unlock(&g_st.mu);
}

static binder_status_t on_device_cb_tx(
    AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *out)
{
    (void)b;
    struct BinderApi *a = &g_st.api;

    if (code == AIDL_TX_INTERFACE_VERSION) {
        write_ok_status(a, out);
        a->AParcel_writeInt32(out, 2);
        return 0;
    }
    if (code == AIDL_TX_INTERFACE_HASH) {
        write_ok_status(a, out);
        a->AParcel_writeString(out, "", 0);
        return 0;
    }

    if (code == CAM_DEV_CB_NOTIFY) {
        int32_t count = 0;
        if (a->AParcel_readInt32(in, &count) == 0 && count > 0 && count <= 64) {
            for (int32_t i = 0; i < count; i++) {
                int32_t nn = 0, tag = 0, inn = 0;
                if (a->AParcel_readInt32(in, &nn) != 0) break;
                if (nn == 0) continue;
                if (a->AParcel_readInt32(in, &tag) != 0) break;
                if (a->AParcel_readInt32(in, &inn) != 0) break;
                if (inn == 0) continue;
                int32_t sp = 0, sz = 0;
                if (parcel_begin_read(a, in, &sp, &sz) != 0) break;
                if (tag == 0) { /* ErrorMsg: frameNumber, errorStreamId, errorCode */
                    int32_t fn = 0, sid = -1, ec = 0;
                    if (parcel_has_more(a, in, sp, sz)) a->AParcel_readInt32(in, &fn);
                    if (parcel_has_more(a, in, sp, sz)) a->AParcel_readInt32(in, &sid);
                    if (parcel_has_more(a, in, sp, sz)) a->AParcel_readInt32(in, &ec);
                    if (ec == 1 || ec == 2 || ec == 3) {
                        bridge_log("camera NotifyMsg error", ec);
                    }
                } else if (tag == 1) { /* ShutterMsg: frameNumber, timestamp, readoutTimestamp */
                    int32_t fn = 0;
                    int64_t ts = 0;
                    if (parcel_has_more(a, in, sp, sz)) a->AParcel_readInt32(in, &fn);
                    if (parcel_has_more(a, in, sp, sz)) a->AParcel_readInt64(in, &ts);
                    pthread_mutex_lock(&g_st.mu);
                    record_shutter_locked(fn, (uint64_t)ts);
                    pthread_mutex_unlock(&g_st.mu);
                }
                parcel_end_read(a, in, sp, sz);
            }
        }
        return write_ok_status(a, out);
    }

    if (code == CAM_DEV_CB_PROCESS_RESULT) {
        int32_t count = 0;
        if (a->AParcel_readInt32(in, &count) == 0 && count > 0 && count <= 64) {
            for (int32_t i = 0; i < count; i++) {
                int32_t nn = 0;
                if (a->AParcel_readInt32(in, &nn) != 0) break;
                if (nn == 0) continue;
                int32_t sp = 0, sz = 0;
                if (parcel_begin_read(a, in, &sp, &sz) != 0) break;

                int32_t frame_num = 0;
                int64_t fmq_sz = 0;
                if (parcel_has_more(a, in, sp, sz)) a->AParcel_readInt32(in, &frame_num);
                if (parcel_has_more(a, in, sp, sz)) a->AParcel_readInt64(in, &fmq_sz);
                /* result CameraMetadata */
                if (parcel_has_more(a, in, sp, sz)) {
                    int32_t mnn = 0;
                    if (a->AParcel_readInt32(in, &mnn) == 0 && mnn != 0) {
                        ByteBuf meta;
                        if (read_camera_metadata(a, in, &meta) == 0 && meta.buf) {
                            free(meta.buf);
                        }
                    }
                }
                /* outputBuffers: StreamBuffer[] */
                if (parcel_has_more(a, in, sp, sz)) {
                    int32_t nb = 0;
                    if (a->AParcel_readInt32(in, &nb) == 0 && nb > 0 && nb <= 16) {
                        for (int32_t j = 0; j < nb; j++) {
                            int32_t bnn = 0;
                            if (a->AParcel_readInt32(in, &bnn) != 0) break;
                            if (bnn == 0) continue;
                            ParsedStreamBuf sb;
                            if (read_stream_buffer(a, in, &sb) == 0) {
                                handle_completed_output_buffer(frame_num, &sb);
                            }
                        }
                    }
                }
                /* Skip inputBuffer, partialResult, physicalCameraMetadata safely via parcel size */
                parcel_end_read(a, in, sp, sz);
            }
        }
        return write_ok_status(a, out);
    }

    if (code == CAM_DEV_CB_REQUEST_BUFFERS) {
        /* Input: BufferRequest[], int32 out_buffers_hint */
        typedef struct { int32_t stream_id; int32_t num_req; } ReqItem;
        ReqItem reqs[8];
        int32_t nreq = 0;
        if (a->AParcel_readInt32(in, &nreq) == 0 && nreq > 0) {
            if (nreq > 8) nreq = 8;
            for (int32_t i = 0; i < nreq; i++) {
                reqs[i].stream_id = -1;
                reqs[i].num_req = 0;
                int32_t nn = 0;
                if (a->AParcel_readInt32(in, &nn) != 0) { nreq = i; break; }
                if (nn == 0) continue;
                int32_t sp = 0, sz = 0;
                if (parcel_begin_read(a, in, &sp, &sz) != 0) { nreq = i; break; }
                if (parcel_has_more(a, in, sp, sz)) a->AParcel_readInt32(in, &reqs[i].stream_id);
                if (parcel_has_more(a, in, sp, sz)) a->AParcel_readInt32(in, &reqs[i].num_req);
                parcel_end_read(a, in, sp, sz);
            }
        } else {
            nreq = 0;
        }

        /* Pick free buffers from pool for each request */
        typedef struct {
            int32_t  stream_id;
            int32_t  count;
            int32_t  err;
            uint64_t bid[HOA_MAX_POOL_BUFS];
            const HoaNativeHandle *nh[HOA_MAX_POOL_BUFS];
        } RespItem;
        RespItem resps[8];
        memset(resps, 0, sizeof(resps));

        int32_t overall_status = 0; /* STATUS_OK */
        pthread_mutex_lock(&g_st.mu);
        for (int32_t i = 0; i < nreq; i++) {
            resps[i].stream_id = reqs[i].stream_id;
            int32_t want = reqs[i].num_req;
            if (want <= 0 || want > (int32_t)HOA_MAX_POOL_BUFS || !g_st.streaming) {
                resps[i].err = 1; /* FAILED_UNKNOWN / configuring */
                overall_status = 1; /* FAILED_PARTIAL */
                continue;
            }
            int32_t got = 0;
            for (uint32_t k = 0; k < g_st.pool_count && got < want; k++) {
                if (!g_st.pool[k].in_hal && g_st.pool[k].ahb) {
                    g_st.pool[k].in_hal = true;
                    resps[i].bid[got] = g_st.pool[k].buffer_id;
                    if (!g_st.pool[k].cached_in_hal) {
                        resps[i].nh[got] = g_st.api.AHardwareBuffer_getNativeHandle(g_st.pool[k].ahb);
                        g_st.pool[k].cached_in_hal = true;
                    } else {
                        resps[i].nh[got] = NULL;
                    }
                    got++;
                }
            }
            if (got == want) {
                resps[i].count = got;
            } else {
                /* Roll back partial allocation for this stream */
                for (int32_t g = 0; g < got; g++) {
                    for (uint32_t k = 0; k < g_st.pool_count; k++) {
                        if (g_st.pool[k].buffer_id == resps[i].bid[g]) {
                            g_st.pool[k].in_hal = false;
                            break;
                        }
                    }
                }
                resps[i].count = 0;
                resps[i].err = 3; /* MAX_BUFFER_EXCEEDED */
                overall_status = 1; /* FAILED_PARTIAL */
            }
        }
        pthread_mutex_unlock(&g_st.mu);

        /* Write reply: Status OK, BufferRequestStatus, ParcelableArray<StreamBufferRet> */
        write_ok_status(a, out);
        a->AParcel_writeInt32(out, overall_status);
        a->AParcel_writeInt32(out, nreq);
        for (int32_t i = 0; i < nreq; i++) {
            a->AParcel_writeInt32(out, 1); /* non-null StreamBufferRet */
            int32_t sp = 0;
            parcel_begin_write(a, out, &sp);
            a->AParcel_writeInt32(out, resps[i].stream_id);
            a->AParcel_writeInt32(out, 1); /* non-null StreamBuffersVal union */
            if (resps[i].count > 0) {
                a->AParcel_writeInt32(out, 1); /* union tag = 1 (buffers) */
                a->AParcel_writeInt32(out, resps[i].count);
                for (int32_t g = 0; g < resps[i].count; g++) {
                    a->AParcel_writeInt32(out, 1); /* non-null StreamBuffer */
                    write_stream_buffer(a, out, resps[i].stream_id, resps[i].bid[g], resps[i].nh[g], 0);
                }
            } else {
                a->AParcel_writeInt32(out, 0); /* union tag = 0 (failure) */
                a->AParcel_writeInt32(out, resps[i].err ? resps[i].err : 1);
            }
            parcel_end_write(a, out, sp);
        }
        return 0;
    }

    if (code == CAM_DEV_CB_RETURN_BUFFERS) {
        int32_t nb = 0;
        if (a->AParcel_readInt32(in, &nb) == 0 && nb > 0 && nb <= 32) {
            for (int32_t i = 0; i < nb; i++) {
                int32_t nn = 0;
                if (a->AParcel_readInt32(in, &nn) != 0) break;
                if (nn == 0) continue;
                ParsedStreamBuf sb;
                if (read_stream_buffer(a, in, &sb) == 0) {
                    wait_and_close_fence(sb.release_fence_fd);
                    if (sb.buffer_id != 0) {
                        pthread_mutex_lock(&g_st.mu);
                        for (uint32_t k = 0; k < g_st.pool_count; k++) {
                            if (g_st.pool[k].buffer_id == sb.buffer_id) {
                                g_st.pool[k].in_hal = false;
                                break;
                            }
                        }
                        pthread_cond_broadcast(&g_st.cv);
                        pthread_mutex_unlock(&g_st.mu);
                    }
                }
            }
        }
        return write_ok_status(a, out);
    }

    return write_ok_status(a, out);
}

/* ---------- Provider / Device / Session Binder RPCs ---------- */

static int hw_connect_provider(void)
{
    struct BinderApi *a = &g_st.api;
    if (g_st.provider && a->AIBinder_isAlive(g_st.provider)) return 0;

    if (!g_st.prov_cls) {
        g_st.prov_cls = a->AIBinder_Class_define(
            "android.hardware.camera.provider.ICameraProvider", noop_create, noop_destroy, dummy_tx);
        g_st.dev_cls = a->AIBinder_Class_define(
            "android.hardware.camera.device.ICameraDevice", noop_create, noop_destroy, dummy_tx);
        g_st.sess_cls = a->AIBinder_Class_define(
            "android.hardware.camera.device.ICameraDeviceSession", noop_create, noop_destroy, dummy_tx);
        g_st.dev_cb_cls = a->AIBinder_Class_define(
            "android.hardware.camera.device.ICameraDeviceCallback", noop_create, noop_destroy, on_device_cb_tx);
        if (!g_st.prov_cls || !g_st.dev_cls || !g_st.sess_cls || !g_st.dev_cb_cls) {
            return -ENOMEM;
        }
        a->ABinderProcess_setThreadPoolMaxThreadCount(4);
        a->ABinderProcess_startThreadPool();
    }

    AIBinder *prov = NULL;
    for (int attempt = 0; attempt < 20 && !g_stop; attempt++) {
        prov = a->AServiceManager_checkService(
            "android.hardware.camera.provider.ICameraProvider/vendor_qti/0");
        if (prov) break;
        usleep(250000);
    }
    if (!prov) {
        bridge_log("ICameraProvider/vendor_qti/0 not found", -ENOENT);
        return -ENOENT;
    }
    if (!a->AIBinder_associateClass(prov, g_st.prov_cls)) {
        a->AIBinder_decStrong(prov);
        return -EINVAL;
    }

    /*
     * Intentionally do NOT call ICameraProvider::setCallback(): Qualcomm CamX
     * `CameraProvider::binderDied()` calls abort() whenever its registered
     * callback binder dies. Avoiding setCallback keeps vendor_qti/0 alive
     * across CLI probes (--list/--self-test) and daemon reconnects while
     * getCameraIdList/getCameraDeviceInterface/open/setTorchMode work cleanly.
     */

    /* Enumerate cameras via getCameraIdList (tx 3) */
    HoaCamList list;
    memset(&list, 0, sizeof(list));
    AParcel *in = NULL, *out = NULL;
    if (a->AIBinder_prepareTransaction(prov, &in) != 0 ||
        a->AIBinder_transact(prov, CAM_PROV_TX_GET_ID_LIST, &in, &out, 0) != 0 || !out) {
        a->AIBinder_decStrong(prov);
        return -EIO;
    }
    int rc = check_reply_status(a, out, NULL);
    if (rc == 0) {
        int32_t cnt = 0;
        if (a->AParcel_readInt32(out, &cnt) == 0 && cnt > 0) {
            for (int32_t i = 0; i < cnt && list.count < HOA_CAM_MAX_CAMERAS; i++) {
                char idbuf[64];
                memset(idbuf, 0, sizeof(idbuf));
                StrBuf sb = { idbuf, sizeof(idbuf), 0 };
                if (a->AParcel_readString(out, &sb, str_alloc_cb) != 0) break;
                HoaCamInfo *ci = &list.cams[list.count];
                ci->index = list.count;
                ci->facing = (list.count == 1) ? HCAM_FACING_FRONT : HCAM_FACING_BACK;
                ci->orientation = (list.count == 1) ? 270u : 90u;
                ci->active_w = 4096u;
                ci->active_h = 3072u;
                ci->has_flash = (list.count == 0) ? 1u : 0u;
                ci->hal_buf_mgr = 1u;
                snprintf(ci->hw_id, sizeof(ci->hw_id), "%s", idbuf);
                snprintf(ci->ohos_id, sizeof(ci->ohos_id), "lcam%03u", list.count + 1u);
                list.count++;
            }
        }
    }
    a->AParcel_delete(out);
    if (rc != 0 || list.count == 0) {
        a->AIBinder_decStrong(prov);
        bridge_log("getCameraIdList failed", rc);
        return rc != 0 ? rc : -ENODEV;
    }

    /* Probe real hardware characteristics for each camera (read-only metadata) */
    bool af_caps[HOA_CAM_MAX_CAMERAS];
    for (uint32_t i = 0; i < HOA_CAM_MAX_CAMERAS; i++) {
        af_caps[i] = (i != 1u);
    }
    for (uint32_t i = 0; i < list.count; i++) {
        AParcel *di = NULL, *do_ = NULL;
        if (a->AIBinder_prepareTransaction(prov, &di) != 0) continue;
        a->AParcel_writeString(di, list.cams[i].hw_id, (int32_t)strlen(list.cams[i].hw_id));
        if (a->AIBinder_transact(prov, CAM_PROV_TX_GET_DEVICE, &di, &do_, 0) == 0 && do_) {
            AIBinder *dev = NULL;
            if (check_reply_status(a, do_, NULL) == 0 &&
                a->AParcel_readStrongBinder(do_, &dev) == 0 && dev) {
                if (a->AIBinder_associateClass(dev, g_st.dev_cls)) {
                    AParcel *ci_p = NULL, *co_p = NULL;
                    if (a->AIBinder_prepareTransaction(dev, &ci_p) == 0 &&
                        a->AIBinder_transact(dev, CAM_DEV_TX_GET_CHARS, &ci_p, &co_p, 0) == 0 && co_p) {
                        int32_t nn = 0;
                        if (check_reply_status(a, co_p, NULL) == 0 &&
                            a->AParcel_readInt32(co_p, &nn) == 0 && nn != 0) {
                            ByteBuf meta;
                            if (read_camera_metadata(a, co_p, &meta) == 0 && meta.buf) {
                                parse_camera_chars_blob_ex(meta.buf, meta.len, &list.cams[i], &af_caps[i]);
                                free(meta.buf);
                            }
                        }
                        a->AParcel_delete(co_p);
                    }
                }
                a->AIBinder_decStrong(dev);
            }
            a->AParcel_delete(do_);
        }
    }

    g_st.provider = prov;
    pthread_mutex_lock(&g_st.mu);
    g_st.cams = list;
    memcpy(g_st.cam_has_af, af_caps, sizeof(af_caps));
    g_st.hw_ready = true;
    pthread_mutex_unlock(&g_st.mu);
    bridge_log("vendor_qti/0 provider connected, cameras", (int)list.count);
    return 0;
}

static int hw_submit_one_request(int32_t frame_num, bool send_settings,
                                 uint32_t zoom_x100, const HoaCamSet3AReq *s3a)
{
    struct BinderApi *a = &g_st.api;
    if (!g_st.session) return -EINVAL;

    uint64_t direct_bid = 0;
    const HoaNativeHandle *direct_nh = NULL;
    if (!g_st.use_hal_buf_mgr) {
        pthread_mutex_lock(&g_st.mu);
        for (uint32_t k = 0; k < g_st.pool_count; k++) {
            if (!g_st.pool[k].in_hal && g_st.pool[k].ahb) {
                g_st.pool[k].in_hal = true;
                direct_bid = g_st.pool[k].buffer_id;
                if (!g_st.pool[k].cached_in_hal) {
                    direct_nh = a->AHardwareBuffer_getNativeHandle(g_st.pool[k].ahb);
                    g_st.pool[k].cached_in_hal = true;
                }
                break;
            }
        }
        pthread_mutex_unlock(&g_st.mu);
        if (direct_bid == 0) return -EAGAIN;
    }

    uint8_t *patched_meta = NULL;
    size_t patched_len = 0;
    const uint8_t *meta_ptr = NULL;
    size_t meta_len = 0;
    if (send_settings && g_st.default_req_meta && g_st.default_req_meta_len > 0) {
        uint32_t aw = 4096u, ah = 3072u;
        bool allow_af = true;
        bool allow_flash = false;
        pthread_mutex_lock(&g_st.mu);
        if (g_st.open_cam_index >= 0 && (uint32_t)g_st.open_cam_index < g_st.cams.count) {
            aw = g_st.cams.cams[g_st.open_cam_index].active_w;
            ah = g_st.cams.cams[g_st.open_cam_index].active_h;
            allow_af = g_st.cam_has_af[g_st.open_cam_index];
            allow_flash = (g_st.cams.cams[g_st.open_cam_index].has_flash != 0u);
        }
        pthread_mutex_unlock(&g_st.mu);
        patched_meta = android_meta_clone_with_controls_ex(
            g_st.default_req_meta, g_st.default_req_meta_len, zoom_x100, s3a, aw, ah,
            allow_af, allow_flash, &patched_len);
        if (patched_meta && patched_len > 0) {
            meta_ptr = patched_meta;
            meta_len = patched_len;
        } else {
            meta_ptr = g_st.default_req_meta;
            meta_len = g_st.default_req_meta_len;
        }
    }

    AParcel *in = NULL, *out = NULL;
    if (a->AIBinder_prepareTransaction(g_st.session, &in) != 0) {
        free(patched_meta);
        return -EIO;
    }

    /* Arg 1: CaptureRequest[] (count = 1) */
    a->AParcel_writeInt32(in, 1);
    a->AParcel_writeInt32(in, 1); /* non-null CaptureRequest */
    int32_t sp = 0;
    parcel_begin_write(a, in, &sp);
    a->AParcel_writeInt32(in, frame_num);
    a->AParcel_writeInt64(in, 0); /* fmqSettingsSize = 0 (inline!) */
    /* settings CameraMetadata (non-null = 1) */
    a->AParcel_writeInt32(in, 1);
    if (meta_ptr && meta_len > 0) {
        write_camera_metadata(a, in, meta_ptr, meta_len);
    } else {
        write_camera_metadata(a, in, NULL, 0);
    }
    free(patched_meta);
    /* inputBuffer StreamBuffer (non-null = 1, streamId = -1) */
    a->AParcel_writeInt32(in, 1);
    write_stream_buffer(a, in, -1, 0, NULL, 0);
    /* inputWidth, inputHeight */
    a->AParcel_writeInt32(in, 0);
    a->AParcel_writeInt32(in, 0);
    /* outputBuffers: StreamBuffer[1] */
    a->AParcel_writeInt32(in, 1);
    a->AParcel_writeInt32(in, 1); /* non-null */
    write_stream_buffer(a, in, HOA_STREAM_ID_PREVIEW, direct_bid, direct_nh, 0);
    /* physicalCameraSettings: empty array (count = 0) */
    a->AParcel_writeInt32(in, 0);
    parcel_end_write(a, in, sp);

    /* Arg 2: BufferCache[] (count = 0) */
    a->AParcel_writeInt32(in, 0);

    binder_status_t trc = a->AIBinder_transact(g_st.session, CAM_SESS_TX_PROCESS_REQ, &in, &out, 0);
    if (trc != 0 || !out) {
        if (out) a->AParcel_delete(out);
        return -EIO;
    }
    int32_t se = 0;
    int rc = check_reply_status(a, out, &se);
    int32_t processed = 0;
    if (rc == 0) a->AParcel_readInt32(out, &processed);
    a->AParcel_delete(out);
    if (rc != 0) return rc;
    return (processed >= 1) ? 0 : -EIO;
}

static void *capture_thread_main(void *arg)
{
    (void)arg;
    bool first = true;
    uint32_t sent_gen = 0;
    int consec_err = 0;

    while (!g_stop) {
        pthread_mutex_lock(&g_st.mu);
        while (!g_stop && !g_st.stop_req && g_st.streaming && g_st.in_flight >= HOA_MAX_INFLIGHT) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 100000000L; /* 100ms */
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            pthread_cond_timedwait(&g_st.cv, &g_st.mu, &ts);
        }
        if (g_stop || g_st.stop_req || !g_st.streaming) {
            pthread_mutex_unlock(&g_st.mu);
            break;
        }
        int32_t fn = g_st.next_frame_num++;
        uint32_t cur_gen = g_st.settings_gen;
        uint32_t cur_zoom = g_st.zoom_x100 ? g_st.zoom_x100 : 100u;
        HoaCamSet3AReq cur_3a = g_st.ctrl_3a;
        g_st.in_flight++;
        pthread_mutex_unlock(&g_st.mu);

        bool send_meta = first || (cur_gen != sent_gen);
        pthread_mutex_lock(&g_st.tx_mu);
        int rc = hw_submit_one_request(fn, send_meta, cur_zoom, cur_3a.flags ? &cur_3a : NULL);
        pthread_mutex_unlock(&g_st.tx_mu);
        if (rc == 0) {
            first = false;
            sent_gen = cur_gen;
            /* Per Android Camera2 spec, AF_TRIGGER (START/CANCEL) must be sent on a single
             * capture request and reset to IDLE on the very next repeating frame. */
            if (send_meta && (cur_3a.flags & HCAM_3A_FLAG_AF_TRIGGER) && cur_3a.af_trigger != 0u) {
                pthread_mutex_lock(&g_st.mu);
                if (g_st.settings_gen == cur_gen) {
                    g_st.ctrl_3a.af_trigger = 0u;
                    g_st.settings_gen++;
                }
                pthread_mutex_unlock(&g_st.mu);
            }
        }

        if (rc != 0) {
            pthread_mutex_lock(&g_st.mu);
            if (g_st.in_flight > 0) g_st.in_flight--;
            g_st.last_err = rc;
            pthread_mutex_unlock(&g_st.mu);
            consec_err++;
            if (consec_err <= 3) bridge_log("processCaptureRequest err", rc);
            if (consec_err >= 10) break;
            usleep(50000);
        } else {
            consec_err = 0;
        }
    }
    return NULL;
}

static int hw_set_torch_sysfs(uint32_t level_permille);

static void hw_stop_stream(void)
{
    struct BinderApi *a = &g_st.api;

    pthread_mutex_lock(&g_st.mu);
    bool was_streaming = g_st.streaming;
    bool had_thread = g_st.thread_started;
    bool had_session_torch = g_st.session_torch_on;
    g_st.session_torch_on = false;
    g_st.stop_req = true;
    g_st.streaming = false;
    pthread_cond_broadcast(&g_st.cv);
    pthread_mutex_unlock(&g_st.mu);

    if (had_session_torch) {
        (void)hw_set_torch_sysfs(0u);
    }

    if (had_thread) {
        pthread_join(g_st.cap_thread, NULL);
        pthread_mutex_lock(&g_st.mu);
        g_st.thread_started = false;
        pthread_mutex_unlock(&g_st.mu);
    }

    if (was_streaming) {
        pthread_mutex_lock(&g_st.tx_mu);
        if (g_st.session) {
            AParcel *in = NULL, *out = NULL;
            if (a->AIBinder_prepareTransaction(g_st.session, &in) == 0 &&
                a->AIBinder_transact(g_st.session, CAM_SESS_TX_FLUSH, &in, &out, 0) == 0 && out) {
                check_reply_status(a, out, NULL);
                a->AParcel_delete(out);
            }
        }
        pthread_mutex_unlock(&g_st.tx_mu);
        /* Briefly let pending callbacks drain before releasing AHardwareBuffers */
        for (int i = 0; i < 20; i++) {
            pthread_mutex_lock(&g_st.mu);
            int inf = g_st.in_flight;
            pthread_mutex_unlock(&g_st.mu);
            if (inf <= 0) break;
            usleep(20000);
        }
    }

    pthread_mutex_lock(&g_st.mu);
    free_pool_locked();
    free_ring_locked();
    g_st.in_flight = 0;
    pthread_mutex_unlock(&g_st.mu);
}

static void hw_close_camera(void)
{
    struct BinderApi *a = &g_st.api;
    hw_stop_stream();

    pthread_mutex_lock(&g_st.tx_mu);
    if (g_st.session) {
        AParcel *in = NULL, *out = NULL;
        if (a->AIBinder_prepareTransaction(g_st.session, &in) == 0 &&
            a->AIBinder_transact(g_st.session, CAM_SESS_TX_CLOSE, &in, &out, 0) == 0 && out) {
            check_reply_status(a, out, NULL);
            a->AParcel_delete(out);
        }
        a->AIBinder_decStrong(g_st.session);
        g_st.session = NULL;
    }
    if (g_st.device) {
        a->AIBinder_decStrong(g_st.device);
        g_st.device = NULL;
    }
    if (g_st.default_req_meta) {
        free(g_st.default_req_meta);
        g_st.default_req_meta = NULL;
        g_st.default_req_meta_len = 0;
    }
    pthread_mutex_unlock(&g_st.tx_mu);

    pthread_mutex_lock(&g_st.mu);
    g_st.open_cam_index = -1;
    pthread_mutex_unlock(&g_st.mu);
}

static int hw_open_camera(uint32_t cam_idx)
{
    struct BinderApi *a = &g_st.api;
    int rc = hw_connect_provider();
    if (rc != 0) return rc;

    if (cam_idx >= g_st.cams.count) return -EINVAL;
    hw_close_camera();

    pthread_mutex_lock(&g_st.tx_mu);
    const HoaCamInfo *ci = &g_st.cams.cams[cam_idx];

    /* 1. getCameraDeviceInterface */
    AParcel *in = NULL, *out = NULL;
    if (a->AIBinder_prepareTransaction(g_st.provider, &in) != 0) {
        pthread_mutex_unlock(&g_st.tx_mu);
        return -EIO;
    }
    a->AParcel_writeString(in, ci->hw_id, (int32_t)strlen(ci->hw_id));
    if (a->AIBinder_transact(g_st.provider, CAM_PROV_TX_GET_DEVICE, &in, &out, 0) != 0 || !out) {
        pthread_mutex_unlock(&g_st.tx_mu);
        return -EIO;
    }
    rc = check_reply_status(a, out, NULL);
    AIBinder *dev = NULL;
    if (rc == 0 && a->AParcel_readStrongBinder(out, &dev) != 0) rc = -EIO;
    a->AParcel_delete(out);
    if (rc != 0 || !dev) {
        pthread_mutex_unlock(&g_st.tx_mu);
        return rc != 0 ? rc : -ENODEV;
    }
    if (!a->AIBinder_associateClass(dev, g_st.dev_cls)) {
        a->AIBinder_decStrong(dev);
        pthread_mutex_unlock(&g_st.tx_mu);
        return -EINVAL;
    }

    /* 2. open(ICameraDeviceCallback) -> ICameraDeviceSession */
    if (!g_st.dev_cb) {
        g_st.dev_cb = a->AIBinder_new(g_st.dev_cb_cls, NULL);
        if (g_st.dev_cb) a->AIBinder_markVintfStability(g_st.dev_cb);
    }
    in = NULL; out = NULL;
    if (a->AIBinder_prepareTransaction(dev, &in) != 0) {
        a->AIBinder_decStrong(dev);
        pthread_mutex_unlock(&g_st.tx_mu);
        return -EIO;
    }
    a->AParcel_writeStrongBinder(in, g_st.dev_cb);
    if (a->AIBinder_transact(dev, CAM_DEV_TX_OPEN, &in, &out, 0) != 0 || !out) {
        a->AIBinder_decStrong(dev);
        pthread_mutex_unlock(&g_st.tx_mu);
        return -EIO;
    }
    int32_t se = 0;
    rc = check_reply_status(a, out, &se);
    AIBinder *sess = NULL;
    if (rc == 0 && a->AParcel_readStrongBinder(out, &sess) != 0) rc = -EIO;
    a->AParcel_delete(out);
    if (rc != 0 || !sess) {
        a->AIBinder_decStrong(dev);
        bridge_log("ICameraDevice::open failed", rc);
        pthread_mutex_unlock(&g_st.tx_mu);
        return rc != 0 ? rc : -EIO;
    }
    if (!a->AIBinder_associateClass(sess, g_st.sess_cls)) {
        a->AIBinder_decStrong(sess);
        a->AIBinder_decStrong(dev);
        pthread_mutex_unlock(&g_st.tx_mu);
        return -EINVAL;
    }

    /* 3. constructDefaultRequestSettings(PREVIEW = 1) */
    in = NULL; out = NULL;
    if (a->AIBinder_prepareTransaction(sess, &in) == 0) {
        a->AParcel_writeInt32(in, 1); /* RequestTemplate::PREVIEW */
        if (a->AIBinder_transact(sess, CAM_SESS_TX_DEFAULT_REQ, &in, &out, 0) == 0 && out) {
            int32_t nn = 0;
            if (check_reply_status(a, out, NULL) == 0 &&
                a->AParcel_readInt32(out, &nn) == 0 && nn != 0) {
                ByteBuf meta;
                if (read_camera_metadata(a, out, &meta) == 0 && meta.buf) {
                    g_st.default_req_meta = meta.buf;
                    g_st.default_req_meta_len = meta.len;
                }
            }
            a->AParcel_delete(out);
        }
    }

    g_st.device = dev;
    g_st.session = sess;
    g_st.use_hal_buf_mgr = (ci->hal_buf_mgr != 0);
    pthread_mutex_unlock(&g_st.tx_mu);

    pthread_mutex_lock(&g_st.mu);
    g_st.open_cam_index = (int32_t)cam_idx;
    g_st.zoom_x100 = 100u;
    g_st.settings_gen++;
    pthread_mutex_unlock(&g_st.mu);
    bridge_log("opened camera index", (int)cam_idx);
    return 0;
}

static int hw_start_stream_once(uint32_t w, uint32_t h, uint32_t fmt, HoaCamStreamStarted *started_out)
{
    struct BinderApi *a = &g_st.api;
    if (w == 0 || h == 0) { w = 1280u; h = 720u; }
    if (fmt != HCAM_FMT_NV21 && fmt != HCAM_FMT_JPEG) fmt = HCAM_FMT_NV21;

    hw_stop_stream();

    pthread_mutex_lock(&g_st.tx_mu);
    if (!g_st.session) {
        pthread_mutex_unlock(&g_st.tx_mu);
        return -ENODEV;
    }

    /* configureStreams(StreamConfiguration) -> HalStream[] */
    AParcel *in = NULL, *out = NULL;
    if (a->AIBinder_prepareTransaction(g_st.session, &in) != 0) {
        pthread_mutex_unlock(&g_st.tx_mu);
        return -EIO;
    }
    a->AParcel_writeInt32(in, 1); /* non-null StreamConfiguration */
    int32_t cfg_sp = 0;
    parcel_begin_write(a, in, &cfg_sp);
    /* streams: Stream[1] */
    a->AParcel_writeInt32(in, 1);
    a->AParcel_writeInt32(in, 1); /* non-null Stream */
    {
        int32_t s_sp = 0;
        parcel_begin_write(a, in, &s_sp);
        a->AParcel_writeInt32(in, HOA_STREAM_ID_PREVIEW); /* id */
        a->AParcel_writeInt32(in, 0);                     /* streamType = OUTPUT */
        a->AParcel_writeInt32(in, (int32_t)w);
        a->AParcel_writeInt32(in, (int32_t)h);
        a->AParcel_writeInt32(in, (int32_t)(fmt == HCAM_FMT_JPEG ? HOA_HAL_FMT_BLOB : HOA_HAL_FMT_YCBCR_420_888));
        a->AParcel_writeInt64(in, (int64_t)(HOA_USAGE_CPU_READ_OFTEN | HOA_USAGE_HW_CAMERA_WRITE));
        a->AParcel_writeInt32(in, (fmt == HCAM_FMT_JPEG) ? HOA_DATASPACE_V0_JFIF : HOA_DATASPACE_UNKNOWN);
        a->AParcel_writeInt32(in, 0);                     /* rotation = ROTATION_0 */
        a->AParcel_writeString(in, "", 0);                /* physicalCameraId */
        a->AParcel_writeInt32(in, (fmt == HCAM_FMT_JPEG) ? (4 * 1024 * 1024) : 0); /* bufferSize */
        a->AParcel_writeInt32(in, -1);                    /* groupId */
        a->AParcel_writeInt32Array(in, NULL, 0);          /* sensorPixelModesUsed */
        a->AParcel_writeInt64(in, 1);                     /* dynamicRangeProfile = STANDARD */
        a->AParcel_writeInt64(in, 0);                     /* streamUseCase = DEFAULT */
        a->AParcel_writeInt32(in, -1);                    /* colorSpace = UNSPECIFIED */
        parcel_end_write(a, in, s_sp);
    }
    a->AParcel_writeInt32(in, 0); /* operationMode = NORMAL_MODE */
    a->AParcel_writeInt32(in, 1); /* non-null sessionParams */
    write_camera_metadata(a, in, NULL, 0);
    a->AParcel_writeInt32(in, 1);     /* streamConfigCounter */
    a->AParcel_writeBool(in, false);  /* multiResolutionInputImage */
    a->AParcel_writeInt64(in, 0);     /* configFlags */
    parcel_end_write(a, in, cfg_sp);

    if (a->AIBinder_transact(g_st.session, CAM_SESS_TX_CONFIG_STREAMS, &in, &out, 0) != 0 || !out) {
        pthread_mutex_unlock(&g_st.tx_mu);
        return -EIO;
    }
    int32_t se = 0;
    int rc = check_reply_status(a, out, &se);
    int32_t ov_fmt = (int32_t)(fmt == HCAM_FMT_JPEG ? HOA_HAL_FMT_BLOB : HOA_HAL_FMT_YCBCR_420_888);
    int64_t prod_usage = (int64_t)(HOA_USAGE_CPU_READ_OFTEN | HOA_USAGE_HW_CAMERA_WRITE);
    int32_t max_bufs = 6;
    if (rc == 0) {
        int32_t nhal = 0;
        if (a->AParcel_readInt32(out, &nhal) == 0 && nhal >= 1) {
            int32_t nn = 0;
            if (a->AParcel_readInt32(out, &nn) == 0 && nn != 0) {
                int32_t hsp = 0, hsz = 0;
                if (parcel_begin_read(a, out, &hsp, &hsz) == 0) {
                    int32_t sid = 0;
                    int64_t cons_u = 0;
                    if (parcel_has_more(a, out, hsp, hsz)) a->AParcel_readInt32(out, &sid);
                    if (parcel_has_more(a, out, hsp, hsz)) a->AParcel_readInt32(out, &ov_fmt);
                    if (parcel_has_more(a, out, hsp, hsz)) a->AParcel_readInt64(out, &prod_usage);
                    if (parcel_has_more(a, out, hsp, hsz)) a->AParcel_readInt64(out, &cons_u);
                    if (parcel_has_more(a, out, hsp, hsz)) a->AParcel_readInt32(out, &max_bufs);
                    parcel_end_read(a, out, hsp, hsz);
                }
            }
        }
    }
    a->AParcel_delete(out);
    pthread_mutex_unlock(&g_st.tx_mu);

    if (rc != 0) {
        bridge_log("configureStreams failed", rc);
        return rc;
    }

    uint32_t pool_n = (max_bufs > 0 ? (uint32_t)max_bufs + 2u : 6u);
    rc = alloc_pool_and_ring(w, h, fmt, (uint32_t)ov_fmt, (uint64_t)prod_usage, pool_n);
    if (rc != 0) return rc;

    pthread_mutex_lock(&g_st.mu);
    g_st.stream_w = w;
    g_st.stream_h = h;
    g_st.stream_fmt = fmt;
    g_st.hal_override_fmt = (uint32_t)ov_fmt;
    g_st.hal_prod_usage = (uint64_t)prod_usage;
    g_st.hal_max_bufs = (uint32_t)max_bufs;
    g_st.frames_delivered = 0;
    g_st.in_flight = 0;
    g_st.next_frame_num = 1;
    g_st.zoom_x100 = 100u;
    memset(&g_st.ctrl_3a, 0, sizeof(g_st.ctrl_3a));
    g_st.settings_gen++;
    g_st.stop_req = false;
    g_st.streaming = true;
    if (started_out) {
        started_out->width = w;
        started_out->height = h;
        started_out->stride = w;
        started_out->format = fmt;
        started_out->slot_count = HOA_CAM_RING_SLOTS;
        started_out->slot_bytes = g_st.ring_slot_bytes;
        started_out->total_bytes = g_st.ring_total_bytes;
    }
    pthread_mutex_unlock(&g_st.mu);

    if (pthread_create(&g_st.cap_thread, NULL, capture_thread_main, NULL) != 0) {
        hw_stop_stream();
        return -EAGAIN;
    }
    pthread_mutex_lock(&g_st.mu);
    g_st.thread_started = true;
    pthread_mutex_unlock(&g_st.mu);
    return 0;
}

static int hw_start_stream(uint32_t w, uint32_t h, uint32_t fmt, HoaCamStreamStarted *started_out)
{
    int rc = hw_start_stream_once(w, h, fmt, started_out);
    if (rc != 0 && (w != 1280u || h != 720u)) {
        bridge_log("configureStreams fallback to 1280x720 after rc", rc);
        rc = hw_start_stream_once(1280u, 720u, fmt, started_out);
    }
    if (rc != 0 && (w != 640u || h != 480u)) {
        bridge_log("configureStreams fallback to 640x480 after rc", rc);
        rc = hw_start_stream_once(640u, 480u, fmt, started_out);
    }
    return rc;
}

static pthread_mutex_t g_torch_mu = PTHREAD_MUTEX_INITIALIZER;

static bool write_sysfs_str(const char *path, const char *val)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t len = strlen(val);
    ssize_t n = write(fd, val, len);
    close(fd);
    return (n == (ssize_t)len);
}

/*
 * OnePlus 12 (SM8650 / PM8550 flash_led@ee00):
 *   led:switch_0 has qcom,led-mask = 0x09 (torch_0 + torch_3, max 500 mA each).
 *   level_permille: 0 = OFF, 1 = legacy bool ON (default 500 permille), 2..1000 = brightness permille.
 */
static int hw_set_torch_sysfs(uint32_t level_permille)
{
    static const char *const kSw0 = "/sys/class/leds/led:switch_0/brightness";
    static const char *const kT0  = "/sys/class/leds/led:torch_0/brightness";
    static const char *const kT3  = "/sys/class/leds/led:torch_3/brightness";

    if (access(kSw0, W_OK) != 0 || access(kT0, W_OK) != 0) {
        return -ENOENT;
    }
    pthread_mutex_lock(&g_torch_mu);
    if (level_permille == 0u) {
        (void)write_sysfs_str(kSw0, "0\n");
        (void)write_sysfs_str(kT0, "0\n");
        (void)write_sysfs_str(kT3, "0\n");
        pthread_mutex_unlock(&g_torch_mu);
        bridge_log("sysfs torch OFF", 0);
        return 0;
    }

    uint32_t perm = (level_permille == 1u) ? 500u : level_permille;
    if (perm > 1000u) perm = 1000u;
    /* Scale safely to [25, 250] mA per channel (dual-channel PM8550 max is 500 mA each). */
    uint32_t ma = 25u + (perm * 225u) / 1000u;
    char mbuf[24];
    snprintf(mbuf, sizeof(mbuf), "%u\n", ma);

    /* Re-arm switch cleanly so live brightness level adjustments apply immediately. */
    (void)write_sysfs_str(kSw0, "0\n");
    bool ok0 = write_sysfs_str(kT0, mbuf);
    (void)write_sysfs_str(kT3, mbuf);
    bool okSw = write_sysfs_str(kSw0, "1\n");
    pthread_mutex_unlock(&g_torch_mu);

    bridge_log("sysfs torch ON ma", (int)ma);
    return (ok0 && okSw) ? 0 : -EIO;
}

static int hw_set_torch(uint32_t cam_idx, uint32_t level_permille)
{
    /* Prefer PM8550 sysfs torch directly (supports multi-level brightness and never stalls camera HAL). */
    if (hw_set_torch_sysfs(level_permille) == 0) {
        return 0;
    }

    struct BinderApi *a = &g_st.api;
    bool enable = (level_permille != 0u);
    int rc = hw_connect_provider();
    if (rc != 0) return rc;
    if (cam_idx >= g_st.cams.count) return -EINVAL;

    pthread_mutex_lock(&g_st.tx_mu);
    const HoaCamInfo *ci = &g_st.cams.cams[cam_idx];
    AParcel *in = NULL, *out = NULL;
    if (a->AIBinder_prepareTransaction(g_st.provider, &in) != 0) {
        pthread_mutex_unlock(&g_st.tx_mu);
        return -EIO;
    }
    a->AParcel_writeString(in, ci->hw_id, (int32_t)strlen(ci->hw_id));
    if (a->AIBinder_transact(g_st.provider, CAM_PROV_TX_GET_DEVICE, &in, &out, 0) != 0 || !out) {
        pthread_mutex_unlock(&g_st.tx_mu);
        return -EIO;
    }
    rc = check_reply_status(a, out, NULL);
    AIBinder *dev = NULL;
    if (rc == 0 && a->AParcel_readStrongBinder(out, &dev) != 0) rc = -EIO;
    a->AParcel_delete(out);
    if (rc == 0 && dev) {
        if (a->AIBinder_associateClass(dev, g_st.dev_cls)) {
            in = NULL; out = NULL;
            if (a->AIBinder_prepareTransaction(dev, &in) == 0) {
                a->AParcel_writeBool(in, enable);
                if (a->AIBinder_transact(dev, CAM_DEV_TX_SET_TORCH, &in, &out, 0) == 0 && out) {
                    rc = check_reply_status(a, out, NULL);
                    a->AParcel_delete(out);
                } else {
                    rc = -EIO;
                }
            }
        }
        a->AIBinder_decStrong(dev);
    }
    pthread_mutex_unlock(&g_st.tx_mu);
    return rc;
}

/* ---------- Socket server & CLI helpers ---------- */

static int make_sockaddr(const char *spec, struct sockaddr_un *sun, socklen_t *slen)
{
    memset(sun, 0, sizeof(*sun));
    sun->sun_family = AF_UNIX;
    if (spec[0] == '@') {
        size_t n = strlen(spec + 1);
        if (n == 0 || n >= sizeof(sun->sun_path) - 1) return -EINVAL;
        sun->sun_path[0] = '\0';
        memcpy(sun->sun_path + 1, spec + 1, n);
        *slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
    } else {
        size_t n = strlen(spec);
        if (n == 0 || n >= sizeof(sun->sun_path)) return -EINVAL;
        memcpy(sun->sun_path, spec, n + 1);
        *slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + 1);
    }
    return 0;
}

static bool peer_uid_allowed(int fd)
{
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) return false;
    return (cred.uid == HOA_CAM_UID_ROOT || cred.uid == HOA_CAM_UID_HOST);
}

static pthread_mutex_t g_cam_owner_mu = PTHREAD_MUTEX_INITIALIZER;

static void serve_client(int cfd)
{
    uint8_t payload[HOA_CAM_MAX_PAYLOAD];
    bool owns_camera = false;

    while (!g_stop) {
        struct pollfd pfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, -1);
        if (prc == 0) continue;
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) break;

        HoaCamMsgHdr hdr;
        int rc = hoa_cam_recv_msg(cfd, &hdr, payload, sizeof(payload));
        if (rc != 0) break;

        if (hdr.type == HCAM_CMD_PING) {
            if (!g_st.hw_ready) hw_connect_provider();
            HoaCamPong pong;
            pthread_mutex_lock(&g_st.mu);
            pong.hw_ready = g_st.hw_ready ? 1u : 0u;
            pong.num_cameras = g_st.cams.count;
            pong.open_cam_index = g_st.open_cam_index;
            pong.streaming = g_st.streaming ? 1u : 0u;
            pong.frames_delivered = g_st.frames_delivered;
            pong.last_err = g_st.last_err;
            pthread_mutex_unlock(&g_st.mu);
            if (hoa_cam_send_msg(cfd, HCAM_EV_PONG, hdr.seq, &pong, sizeof(pong)) != 0) break;
        } else if (hdr.type == HCAM_CMD_LIST_CAMERAS) {
            int crc = g_st.hw_ready ? 0 : hw_connect_provider();
            if (crc != 0) {
                HoaCamAck ack = { hdr.type, 0, crc };
                if (hoa_cam_send_msg(cfd, HCAM_EV_ACK, hdr.seq, &ack, sizeof(ack)) != 0) break;
            } else {
                HoaCamList copy;
                pthread_mutex_lock(&g_st.mu);
                copy = g_st.cams;
                pthread_mutex_unlock(&g_st.mu);
                if (hoa_cam_send_msg(cfd, HCAM_EV_CAMERA_LIST, hdr.seq, &copy, sizeof(copy)) != 0) break;
            }
        } else if (hdr.type == HCAM_CMD_OPEN) {
            int orc = -EINVAL;
            if (hdr.payload_len == sizeof(HoaCamOpenReq)) {
                HoaCamOpenReq req;
                memcpy(&req, payload, sizeof(req));
                pthread_mutex_lock(&g_cam_owner_mu);
                orc = hw_open_camera(req.cam_index);
                if (orc == 0) {
                    owns_camera = true;
                    pthread_mutex_lock(&g_st.mu);
                    g_st.client_fd = cfd;
                    pthread_mutex_unlock(&g_st.mu);
                }
                pthread_mutex_unlock(&g_cam_owner_mu);
            }
            HoaCamAck ack = { hdr.type, 0, orc };
            if (hoa_cam_send_msg(cfd, HCAM_EV_ACK, hdr.seq, &ack, sizeof(ack)) != 0) break;
        } else if (hdr.type == HCAM_CMD_START_STREAM) {
            HoaCamStreamStarted started;
            memset(&started, 0, sizeof(started));
            int src = -EINVAL;
            if (hdr.payload_len == sizeof(HoaCamStartStreamReq)) {
                HoaCamStartStreamReq req;
                memcpy(&req, payload, sizeof(req));
                pthread_mutex_lock(&g_cam_owner_mu);
                pthread_mutex_lock(&g_st.mu);
                g_st.client_fd = cfd;
                pthread_mutex_unlock(&g_st.mu);
                src = hw_start_stream(req.width, req.height, req.format, &started);
                pthread_mutex_unlock(&g_cam_owner_mu);
            }
            pthread_mutex_lock(&g_st.mu);
            int send_rc;
            if (src == 0 && g_st.ring_fd >= 0) {
                send_rc = hoa_cam_send_msg_fd(
                    cfd, HCAM_EV_STREAM_STARTED, hdr.seq, &started, sizeof(started), g_st.ring_fd);
            } else {
                HoaCamAck ack = { hdr.type, 0, src };
                send_rc = hoa_cam_send_msg(cfd, HCAM_EV_ACK, hdr.seq, &ack, sizeof(ack));
            }
            pthread_mutex_unlock(&g_st.mu);
            if (send_rc != 0) break;
        } else if (hdr.type == HCAM_CMD_STOP_STREAM) {
            pthread_mutex_lock(&g_cam_owner_mu);
            hw_stop_stream();
            pthread_mutex_unlock(&g_cam_owner_mu);
            HoaCamAck ack = { hdr.type, 0, 0 };
            if (hoa_cam_send_msg(cfd, HCAM_EV_ACK, hdr.seq, &ack, sizeof(ack)) != 0) break;
        } else if (hdr.type == HCAM_CMD_CLOSE) {
            pthread_mutex_lock(&g_cam_owner_mu);
            hw_close_camera();
            owns_camera = false;
            pthread_mutex_unlock(&g_cam_owner_mu);
            HoaCamAck ack = { hdr.type, 0, 0 };
            if (hoa_cam_send_msg(cfd, HCAM_EV_ACK, hdr.seq, &ack, sizeof(ack)) != 0) break;
        } else if (hdr.type == HCAM_CMD_SET_TORCH) {
            int trc = -EINVAL;
            if (hdr.payload_len == sizeof(HoaCamSetTorchReq)) {
                HoaCamSetTorchReq req;
                memcpy(&req, payload, sizeof(req));
                trc = hw_set_torch(req.cam_index, req.enable);
            }
            HoaCamAck ack = { hdr.type, 0, trc };
            if (hoa_cam_send_msg(cfd, HCAM_EV_ACK, hdr.seq, &ack, sizeof(ack)) != 0) break;
        } else if (hdr.type == HCAM_CMD_SET_ZOOM) {
            int zrc = -EINVAL;
            if (hdr.payload_len == sizeof(HoaCamSetZoomReq)) {
                HoaCamSetZoomReq req;
                memcpy(&req, payload, sizeof(req));
                uint32_t z = req.zoom_x100;
                if (z < 100u) z = 100u;
                if (z > 1000u) z = 1000u;
                pthread_mutex_lock(&g_st.mu);
                if (g_st.zoom_x100 != z) {
                    g_st.zoom_x100 = z;
                    g_st.settings_gen++;
                }
                pthread_mutex_unlock(&g_st.mu);
                zrc = 0;
            }
            HoaCamAck ack = { hdr.type, 0, zrc };
            if (hoa_cam_send_msg(cfd, HCAM_EV_ACK, hdr.seq, &ack, sizeof(ack)) != 0) break;
        } else if (hdr.type == HCAM_CMD_SET_3A) {
            int arc = -EINVAL;
            if (hdr.payload_len == sizeof(HoaCamSet3AReq)) {
                HoaCamSet3AReq req;
                memcpy(&req, payload, sizeof(req));
                bool want_torch_sysfs = false;
                uint32_t torch_permille = 0u;
                bool do_torch_update = false;
                pthread_mutex_lock(&g_st.mu);
                bool cam_flash = (g_st.open_cam_index >= 0 &&
                                  (uint32_t)g_st.open_cam_index < g_st.cams.count &&
                                  g_st.cams.cams[g_st.open_cam_index].has_flash != 0u);
                if (req.flags & HCAM_3A_FLAG_AF_MODE) {
                    g_st.ctrl_3a.flags |= HCAM_3A_FLAG_AF_MODE;
                    g_st.ctrl_3a.af_mode = (req.af_mode <= 5u) ? req.af_mode : 4u;
                }
                if (req.flags & HCAM_3A_FLAG_AF_TRIGGER) {
                    g_st.ctrl_3a.flags |= HCAM_3A_FLAG_AF_TRIGGER;
                    g_st.ctrl_3a.af_trigger = (req.af_trigger <= 2u) ? req.af_trigger : 0u;
                }
                if (req.flags & HCAM_3A_FLAG_AF_REGION) {
                    g_st.ctrl_3a.flags |= HCAM_3A_FLAG_AF_REGION;
                    g_st.ctrl_3a.af_x_pm = req.af_x_pm;
                    g_st.ctrl_3a.af_y_pm = req.af_y_pm;
                }
                if (req.flags & HCAM_3A_FLAG_AE_REGION) {
                    g_st.ctrl_3a.flags |= HCAM_3A_FLAG_AE_REGION;
                    g_st.ctrl_3a.ae_x_pm = req.ae_x_pm;
                    g_st.ctrl_3a.ae_y_pm = req.ae_y_pm;
                }
                if (req.flags & HCAM_3A_FLAG_AE_COMP) {
                    int16_t c = req.ae_comp;
                    if (c < -12) c = -12;
                    if (c > 12) c = 12;
                    g_st.ctrl_3a.flags |= HCAM_3A_FLAG_AE_COMP;
                    g_st.ctrl_3a.ae_comp = c;
                }
                if (req.flags & HCAM_3A_FLAG_FPS_RANGE) {
                    int32_t mn = req.fps_min, mx = req.fps_max;
                    if (mn < 15) mn = 15;
                    if (mx < mn) mx = mn;
                    if (mx > 60) mx = 60;
                    g_st.ctrl_3a.flags |= HCAM_3A_FLAG_FPS_RANGE;
                    g_st.ctrl_3a.fps_min = mn;
                    g_st.ctrl_3a.fps_max = mx;
                }
                if (req.flags & HCAM_3A_FLAG_FLASH_MODE) {
                    g_st.ctrl_3a.flags |= HCAM_3A_FLAG_FLASH_MODE;
                    g_st.ctrl_3a.flash_mode = (req.flash_mode <= HCAM_FLASH_ALWAYS_OPEN)
                        ? req.flash_mode : HCAM_FLASH_CLOSE;
                    g_st.ctrl_3a.flash_fire = req.flash_fire ? 1u : 0u;
                    if (cam_flash) {
                        want_torch_sysfs = (g_st.ctrl_3a.flash_fire != 0u ||
                                            g_st.ctrl_3a.flash_mode == HCAM_FLASH_ALWAYS_OPEN);
                        if (want_torch_sysfs) {
                            torch_permille = g_st.ctrl_3a.flash_fire ? 850u : 600u;
                            g_st.session_torch_on = true;
                            do_torch_update = true;
                        } else if (g_st.session_torch_on) {
                            torch_permille = 0u;
                            g_st.session_torch_on = false;
                            do_torch_update = true;
                        }
                    }
                }
                if (req.flags != 0u) g_st.settings_gen++;
                pthread_mutex_unlock(&g_st.mu);
                if (do_torch_update) {
                    (void)hw_set_torch_sysfs(torch_permille);
                }
                arc = 0;
            }
            HoaCamAck ack = { hdr.type, 0, arc };
            if (hoa_cam_send_msg(cfd, HCAM_EV_ACK, hdr.seq, &ack, sizeof(ack)) != 0) break;
        } else {
            HoaCamAck ack = { hdr.type, 0, -ENOSYS };
            if (hoa_cam_send_msg(cfd, HCAM_EV_ACK, hdr.seq, &ack, sizeof(ack)) != 0) break;
        }
    }
    /* Only release camera hardware when the owning stream client disconnects. */
    if (owns_camera) {
        pthread_mutex_lock(&g_cam_owner_mu);
        pthread_mutex_lock(&g_st.mu);
        bool is_owner = (g_st.client_fd == cfd);
        if (is_owner) g_st.client_fd = -1;
        pthread_mutex_unlock(&g_st.mu);
        if (is_owner) hw_close_camera();
        pthread_mutex_unlock(&g_cam_owner_mu);
    }
}

static void *client_thread_main(void *arg)
{
    int cfd = (int)(intptr_t)arg;
    serve_client(cfd);
    close(cfd);
    return NULL;
}

static int run_server(const char *sock_spec)
{
    if (load_apis(&g_st.api) != 0) return 1;
    hw_connect_provider(); /* best-effort warm up */

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return 1;

    struct sockaddr_un sun;
    socklen_t slen = 0;
    if (make_sockaddr(sock_spec, &sun, &slen) != 0) { close(lfd); return 1; }
    if (sock_spec[0] != '@') unlink(sock_spec);
    if (bind(lfd, (struct sockaddr *)&sun, slen) != 0 || listen(lfd, 8) != 0) {
        bridge_log("bind/listen failed", -errno);
        close(lfd);
        return 1;
    }
    bridge_log("listening on @hoa_camera_bridge", 0);

    while (!g_stop) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, -1);
        if (prc <= 0) continue;
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        if (!peer_uid_allowed(cfd)) {
            close(cfd);
            continue;
        }
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, client_thread_main, (void *)(intptr_t)cfd) != 0) {
            close(cfd);
        }
        pthread_attr_destroy(&attr);
    }

    hw_close_camera();
    close(lfd);
    return 0;
}

static int run_ping(const char *sock_spec)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 1;
    struct sockaddr_un sun;
    socklen_t slen = 0;
    if (make_sockaddr(sock_spec, &sun, &slen) != 0 ||
        connect(fd, (struct sockaddr *)&sun, slen) != 0) {
        printf("CAMERA_BRIDGE_PING_FAIL errno=%d\n", errno);
        close(fd);
        return 1;
    }
    if (hoa_cam_send_msg(fd, HCAM_CMD_PING, 1, NULL, 0) != 0) { close(fd); return 1; }
    HoaCamMsgHdr hdr;
    HoaCamPong pong;
    if (hoa_cam_recv_msg(fd, &hdr, &pong, sizeof(pong)) != 0 || hdr.type != HCAM_EV_PONG) {
        close(fd);
        return 1;
    }
    printf("CAMERA_BRIDGE_PING_OK hw_ready=%u cams=%u open=%d streaming=%u frames=%llu err=%d\n",
           pong.hw_ready, pong.num_cameras, pong.open_cam_index, pong.streaming,
           (unsigned long long)pong.frames_delivered, pong.last_err);
    close(fd);
    return pong.hw_ready ? 0 : 1;
}

static int run_list(void)
{
    if (load_apis(&g_st.api) != 0) return 1;
    int rc = hw_connect_provider();
    if (rc != 0) {
        printf("CAMERA_LIST_FAIL rc=%d\n", rc);
        return 1;
    }
    printf("CAMERA_LIST_OK count=%u\n", g_st.cams.count);
    for (uint32_t i = 0; i < g_st.cams.count; i++) {
        const HoaCamInfo *c = &g_st.cams.cams[i];
        printf("  cam[%u] ohos=%s hw=%s facing=%u ori=%u active=%ux%u flash=%u bufmgr=%u focal=%.2fmm\n",
               c->index, c->ohos_id, c->hw_id, c->facing, c->orientation,
               c->active_w, c->active_h, c->has_flash, c->hal_buf_mgr,
               (double)c->focal_x100 / 100.0);
    }
    return 0;
}

static int run_probe_gralloc(void)
{
    if (load_apis(&g_st.api) != 0) return 1;
    static const struct { uint32_t w; uint32_t h; uint32_t fmt; const char *name; } cases[] = {
        { 1920, 1080, HOA_HAL_FMT_YCRCB_420_SP, "NV21(0x11)" },
        { 1440, 1080, HOA_HAL_FMT_YCRCB_420_SP, "NV21(0x11)" },
        { 2336, 1080, HOA_HAL_FMT_YCRCB_420_SP, "NV21(0x11)" },
        { 1280, 960,  HOA_HAL_FMT_YCRCB_420_SP, "NV21(0x11)" },
        { 1920, 1080, HOA_HAL_FMT_QTI_NV12,     "NV12(0x109)" },
        { 1440, 1080, HOA_HAL_FMT_QTI_NV12,     "NV12(0x109)" },
        { 1920, 1080, HOA_HAL_FMT_YCBCR_420_888,"YUV420(0x23)" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        HoaAHBDesc d;
        memset(&d, 0, sizeof(d));
        d.width = cases[i].w;
        d.height = cases[i].h;
        d.layers = 1u;
        d.format = cases[i].fmt;
        d.usage = HOA_USAGE_CPU_READ_OFTEN | 0x30ULL; /* SW_READ_OFTEN | SW_WRITE_OFTEN */
        AHardwareBuffer *ahb = NULL;
        int rc = g_st.api.AHardwareBuffer_allocate(&d, &ahb);
        if (rc != 0 || !ahb) {
            printf("GRALLOC %s %ux%u alloc_err=%d\n", cases[i].name, cases[i].w, cases[i].h, rc);
            continue;
        }
        const HoaNativeHandle *nh = g_st.api.AHardwareBuffer_getNativeHandle(ahb);
        HoaAHBPlanes pl;
        memset(&pl, 0, sizeof(pl));
        int lrc = g_st.api.AHardwareBuffer_lockPlanes(ahb, HOA_USAGE_CPU_READ_OFTEN, -1, NULL, &pl);
        ptrdiff_t uv_off = -1;
        if (lrc == 0 && pl.planeCount >= 2 && pl.planes[0].data && pl.planes[1].data) {
            uv_off = (const uint8_t *)pl.planes[1].data - (const uint8_t *)pl.planes[0].data;
            ptrdiff_t v_off = (pl.planeCount >= 3 && pl.planes[2].data)
                ? ((const uint8_t *)pl.planes[2].data - (const uint8_t *)pl.planes[0].data) : -1;
            printf("GRALLOC %s %ux%u lrc=0 planes=%u y_rs=%u u_off=%td v_off=%td u_rs=%u u_ps=%u",
                   cases[i].name, cases[i].w, cases[i].h, pl.planeCount,
                   pl.planes[0].rowStride, uv_off, v_off, pl.planes[1].rowStride, pl.planes[1].pixelStride);
            g_st.api.AHardwareBuffer_unlock(ahb, NULL);
        } else {
            printf("GRALLOC %s %ux%u lrc=%d", cases[i].name, cases[i].w, cases[i].h, lrc);
        }
        if (nh && nh->numInts >= 8) {
            const int *ints = &nh->data[nh->numFds];
            printf(" nfds=%d nints=%d priv=[0x%x,0x%x,%d,%d,%d,%d,0x%x,%d]",
                   nh->numFds, nh->numInts, ints[0], ints[1], ints[2], ints[3],
                   ints[4], ints[5], ints[6], ints[7]);
        }
        printf("\n");
        g_st.api.AHardwareBuffer_release(ahb);
    }
    return 0;
}

static int run_self_test(uint32_t cam_idx, uint32_t target_frames, uint32_t w, uint32_t h)
{
    if (load_apis(&g_st.api) != 0) return 1;
    g_st.self_test_target = target_frames;
    int rc = hw_open_camera(cam_idx);
    if (rc != 0) {
        printf("CAMERA_SELFTEST_FAIL stage=open cam=%u rc=%d\n", cam_idx, rc);
        return 1;
    }
    HoaCamStreamStarted st;
    rc = hw_start_stream(w, h, HCAM_FMT_NV21, &st);
    if (rc != 0) {
        printf("CAMERA_SELFTEST_FAIL stage=start cam=%u rc=%d\n", cam_idx, rc);
        hw_close_camera();
        return 1;
    }

    uint64_t t0 = now_mono_ns();
    uint64_t deadline = t0 + 6000000000ULL; /* 6s max */
    uint64_t got = 0;
    uint32_t mean_y = 0, std_y = 0, nz_pct = 0;

    while (!g_stop && now_mono_ns() < deadline) {
        pthread_mutex_lock(&g_st.mu);
        got = g_st.frames_delivered;
        mean_y = g_st.last_mean_y_x100;
        std_y = g_st.last_std_y_x100;
        nz_pct = g_st.last_nz_pct_x100;
        pthread_mutex_unlock(&g_st.mu);
        if (got >= target_frames) break;
        usleep(50000);
    }
    uint64_t dt_ms = (now_mono_ns() - t0) / 1000000ULL;
    hw_close_camera();

    double fps = (dt_ms > 0) ? ((double)got * 1000.0 / (double)dt_ms) : 0.0;
    if (got >= target_frames) {
        printf("CAMERA_SELFTEST_PASS cam=%u %ux%u frames=%llu dt_ms=%llu fps=%.1f mean_y=%.2f std_y=%.2f nz_pct=%.2f\n",
               cam_idx, st.width, st.height, (unsigned long long)got,
               (unsigned long long)dt_ms, fps,
               (double)mean_y / 100.0, (double)std_y / 100.0, (double)nz_pct / 100.0);
        return 0;
    }
    printf("CAMERA_SELFTEST_FAIL stage=frames cam=%u got=%llu want=%u dt_ms=%llu last_err=%d\n",
           cam_idx, (unsigned long long)got, target_frames, (unsigned long long)dt_ms, g_st.last_err);
    return 1;
}

int main(int argc, char **argv)
{
    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = on_signal;
    sigaction(SIGINT, &sa_stop, NULL);
    sigaction(SIGTERM, &sa_stop, NULL);
    signal(SIGPIPE, SIG_IGN);

    const char *sock_spec = HOA_CAM_SOCK_DEFAULT;
    bool mode_ping = false;
    bool mode_list = false;
    bool mode_probe_gralloc = false;
    bool mode_selftest = false;
    uint32_t st_cam = 0, st_frames = 5, st_w = 1280, st_h = 720;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_spec = argv[++i];
        } else if (strcmp(argv[i], "--ping") == 0) {
            mode_ping = true;
        } else if (strcmp(argv[i], "--list") == 0) {
            mode_list = true;
        } else if (strcmp(argv[i], "--probe-gralloc") == 0) {
            mode_probe_gralloc = true;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            mode_selftest = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') st_cam = (uint32_t)atoi(argv[++i]);
            if (i + 1 < argc && argv[i + 1][0] != '-') st_frames = (uint32_t)atoi(argv[++i]);
            if (i + 1 < argc && argv[i + 1][0] != '-') st_w = (uint32_t)atoi(argv[++i]);
            if (i + 1 < argc && argv[i + 1][0] != '-') st_h = (uint32_t)atoi(argv[++i]);
        }
    }

    if (mode_ping) return run_ping(sock_spec);
    if (mode_list) return run_list();
    if (mode_probe_gralloc) return run_probe_gralloc();
    if (mode_selftest) return run_self_test(st_cam, st_frames, st_w, st_h);
    return run_server(sock_spec);
}

#else /* HOA_CAMERA_BRIDGE_HOST_TEST */

#include <assert.h>

static void test_metadata_parser(void)
{
    uint8_t blob[512];
    memset(blob, 0, sizeof(blob));
    AndroidCamMetaHdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = 1;
    hdr.entry_count = 6;
    hdr.entry_capacity = 6;
    hdr.entries_start = sizeof(AndroidCamMetaHdr);
    hdr.data_start = sizeof(AndroidCamMetaHdr) + 6 * sizeof(AndroidCamMetaEntry);
    hdr.data_count = 16;
    hdr.data_capacity = 16;
    hdr.size = hdr.data_start + 16;
    memcpy(blob, &hdr, sizeof(hdr));

    AndroidCamMetaEntry e[6];
    memset(e, 0, sizeof(e));
    /* 0: LENS_FACING = 0 (FRONT) */
    e[0].tag = ANDROID_LENS_FACING; e[0].type = 0; e[0].count = 1; e[0].data.u8[0] = 0;
    /* 1: SENSOR_ORIENTATION = 270 */
    e[1].tag = ANDROID_SENSOR_ORIENTATION; e[1].type = 1; e[1].count = 1; e[1].data.i32 = 270;
    /* 2: FLASH_INFO_AVAILABLE = 1 */
    e[2].tag = ANDROID_FLASH_INFO_AVAILABLE; e[2].type = 0; e[2].count = 1; e[2].data.u8[0] = 1;
    /* 3: ACTIVE_ARRAY = [0, 0, 3280, 2464] */
    e[3].tag = ANDROID_SENSOR_INFO_ACTIVE_ARRAY; e[3].type = 1; e[3].count = 4; e[3].data.offset = 0;
    /* 4: BUF_MGR = 0 (HIDL_DEVICE_3_5) */
    e[4].tag = ANDROID_INFO_SUPPORTED_BUF_MGR_VER; e[4].type = 0; e[4].count = 1; e[4].data.u8[0] = 0;
    /* 5: FOCAL_LENGTHS = [14.20f] (inline 4-byte float) */
    e[5].tag = ANDROID_LENS_INFO_FOCAL_LENGTHS; e[5].type = 2; e[5].count = 1; e[5].data.f = 14.20f;
    memcpy(blob + hdr.entries_start, e, sizeof(e));
    int32_t rect[4] = { 0, 0, 3280, 2464 };
    memcpy(blob + hdr.data_start, rect, sizeof(rect));

    HoaCamInfo ci;
    memset(&ci, 0, sizeof(ci));
    parse_camera_chars_blob(blob, sizeof(blob), &ci);
    assert(ci.facing == HCAM_FACING_FRONT);
    assert(ci.orientation == 270u);
    assert(ci.has_flash == 1u);
    assert(ci.active_w == 3280u && ci.active_h == 2464u);
    assert(ci.hal_buf_mgr == 1u);
    assert(ci.focal_x100 == 1420u);
}

static void test_yuv_pack_and_luma(void)
{
    /* Test padded semi-planar NV12 -> packed NV21 conversion */
    const uint32_t w = 8, h = 4, y_stride = 16, uv_stride = 16;
    uint8_t y_src[4 * 16];
    uint8_t uv_src[2 * 16];
    memset(y_src, 0xCC, sizeof(y_src));
    memset(uv_src, 0x00, sizeof(uv_src));
    for (uint32_t r = 0; r < h; r++) {
        for (uint32_t x = 0; x < w; x++) y_src[r * y_stride + x] = (uint8_t)(40 + r * 20 + x * 5);
    }
    for (uint32_t r = 0; r < h / 2; r++) {
        for (uint32_t x = 0; x < w / 2; x++) {
            uv_src[r * uv_stride + 2 * x]     = 0x55; /* U */
            uv_src[r * uv_stride + 2 * x + 1] = 0xAA; /* V */
        }
    }
    uint8_t dst[8 * 4 * 3 / 2];
    size_t n = pack_yuv420_to_nv21(
        dst, w, h,
        y_src, y_stride, 1,
        uv_src, uv_stride, 2,
        uv_src + 1, uv_stride, 2);
    assert(n == sizeof(dst));
    assert(dst[0] == 40 && dst[7] == 75);
    /* NV21 chroma must be V(0xAA), U(0x55) */
    assert(dst[w * h] == 0xAA && dst[w * h + 1] == 0x55);

    LumaStats st;
    compute_luma_stats(dst, w, h, &st);
    assert(st.mean_y_x100 > 5000 && st.mean_y_x100 < 12000);
    assert(st.std_y_x100 > 1000);
    assert(st.nonzero_pct_x100 == 10000);
}

static void test_scm_rights_ring_ipc(void)
{
    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);

    size_t sz = 4096 * HOA_CAM_RING_SLOTS;
    int mfd = create_ring_memfd(sz);
    assert(mfd >= 0);
    uint8_t *wmap = (uint8_t *)mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    assert(wmap != MAP_FAILED);
    wmap[0] = 0x42;
    wmap[4096] = 0x99;

    HoaCamStreamStarted s = { 640, 480, 640, HCAM_FMT_NV21, HOA_CAM_RING_SLOTS, 4096, sz };
    assert(hoa_cam_send_msg_fd(sp[0], HCAM_EV_STREAM_STARTED, 7, &s, sizeof(s), mfd) == 0);

    HoaCamMsgHdr hdr;
    HoaCamStreamStarted got_s;
    int rfd = -1;
    assert(hoa_cam_recv_msg_fd(sp[1], &hdr, &got_s, sizeof(got_s), &rfd) == 0);
    assert(hdr.type == HCAM_EV_STREAM_STARTED && hdr.seq == 7);
    assert(got_s.width == 640 && got_s.height == 480 && rfd >= 0);

    uint8_t *rmap = (uint8_t *)mmap(NULL, sz, PROT_READ, MAP_SHARED, rfd, 0);
    assert(rmap != MAP_FAILED);
    assert(rmap[0] == 0x42 && rmap[4096] == 0x99);

    munmap(rmap, sz);
    munmap(wmap, sz);
    close(rfd);
    close(mfd);
    close(sp[0]);
    close(sp[1]);
}

static void test_metadata_zoom_patch(void)
{
    /* Case 1: Template WITHOUT ANDROID_CONTROL_ZOOM_RATIO -> inserts sorted ANDROID_SCALER_CROP_REGION */
    uint8_t base1[256];
    memset(base1, 0, sizeof(base1));
    AndroidCamMetaHdr hdr1;
    memset(&hdr1, 0, sizeof(hdr1));
    hdr1.version = 1;
    hdr1.flags = 1;
    hdr1.entry_count = 2;
    hdr1.entry_capacity = 2;
    hdr1.entries_start = sizeof(AndroidCamMetaHdr);
    hdr1.data_start = sizeof(AndroidCamMetaHdr) + 2 * sizeof(AndroidCamMetaEntry);
    hdr1.size = hdr1.data_start;
    memcpy(base1, &hdr1, sizeof(hdr1));
    AndroidCamMetaEntry e1[2];
    memset(e1, 0, sizeof(e1));
    e1[0].tag = ANDROID_LENS_FACING; e1[0].type = 0; e1[0].count = 1; e1[0].data.u8[0] = 1;
    e1[1].tag = ANDROID_SENSOR_ORIENTATION; e1[1].type = 1; e1[1].count = 1; e1[1].data.i32 = 90;
    memcpy(base1 + hdr1.entries_start, e1, sizeof(e1));

    size_t out_len = 0;
    uint8_t *p1 = android_meta_clone_with_zoom(base1, hdr1.size, 200u, 4096u, 3072u, &out_len);
    assert(p1 != NULL && out_len >= sizeof(AndroidCamMetaHdr));
    uint8_t tp = 0;
    uint32_t cnt = 0;
    const uint8_t *dat = NULL;
    assert(android_meta_find(p1, out_len, ANDROID_SCALER_CROP_REGION, &tp, &cnt, &dat));
    assert(tp == 1 && cnt == 4);
    int32_t rect[4];
    memcpy(rect, dat, sizeof(rect));
    assert(rect[0] == 1024 && rect[1] == 768 && rect[2] == 2048 && rect[3] == 1536);
    /* Verify sorted tag order */
    AndroidCamMetaHdr oh1;
    memcpy(&oh1, p1, sizeof(oh1));
    assert(oh1.entry_count == 3 && oh1.flags == 1);
    uint32_t prev_tag = 0;
    for (uint32_t i = 0; i < oh1.entry_count; i++) {
        AndroidCamMetaEntry ce;
        memcpy(&ce, p1 + oh1.entries_start + i * sizeof(ce), sizeof(ce));
        assert(ce.tag > prev_tag);
        prev_tag = ce.tag;
    }
    free(p1);

    /* Case 2: Template WITH ANDROID_CONTROL_ZOOM_RATIO -> updates ZOOM_RATIO, keeps full crop (no double-zoom!) */
    uint8_t base2[256];
    memset(base2, 0, sizeof(base2));
    AndroidCamMetaHdr hdr2 = hdr1;
    memcpy(base2, &hdr2, sizeof(hdr2));
    AndroidCamMetaEntry e2[2];
    memset(e2, 0, sizeof(e2));
    e2[0].tag = ANDROID_CONTROL_ZOOM_RATIO; e2[0].type = 2; e2[0].count = 1; e2[0].data.f = 1.0f;
    e2[1].tag = ANDROID_SENSOR_ORIENTATION; e2[1].type = 1; e2[1].count = 1; e2[1].data.i32 = 90;
    memcpy(base2 + hdr2.entries_start, e2, sizeof(e2));

    uint8_t *p2 = android_meta_clone_with_zoom(base2, hdr2.size, 250u, 4096u, 3072u, &out_len);
    assert(p2 != NULL);
    assert(android_meta_find(p2, out_len, ANDROID_CONTROL_ZOOM_RATIO, &tp, &cnt, &dat));
    assert(tp == 2 && cnt == 1);
    float zf = 0.0f;
    memcpy(&zf, dat, sizeof(zf));
    assert(fabsf(zf - 2.5f) < 0.01f);
    assert(android_meta_find(p2, out_len, ANDROID_SCALER_CROP_REGION, &tp, &cnt, &dat));
    memcpy(rect, dat, sizeof(rect));
    assert(rect[0] == 0 && rect[1] == 0 && rect[2] == 4096 && rect[3] == 3072);
    free(p2);

    /* Case 3: 3A + Flash + FPS controls (AF mode, trigger, AF/AE regions, AE comp, flash, 60fps target range) */
    HoaCamSet3AReq s3a;
    memset(&s3a, 0, sizeof(s3a));
    s3a.flags = HCAM_3A_FLAG_AF_MODE | HCAM_3A_FLAG_AF_TRIGGER |
                HCAM_3A_FLAG_AF_REGION | HCAM_3A_FLAG_AE_REGION |
                HCAM_3A_FLAG_AE_COMP | HCAM_3A_FLAG_FPS_RANGE |
                HCAM_3A_FLAG_FLASH_MODE;
    s3a.af_mode = 1;    /* AUTO */
    s3a.af_trigger = 1; /* START */
    s3a.ae_comp = 2;
    s3a.af_x_pm = 500; s3a.af_y_pm = 500;
    s3a.ae_x_pm = 250; s3a.ae_y_pm = 750;
    s3a.fps_min = 30;  s3a.fps_max = 60;
    s3a.flash_mode = HCAM_FLASH_OPEN;
    s3a.flash_fire = 1;
    uint8_t *p3 = android_meta_clone_with_controls(base2, hdr2.size, 100u, &s3a, 4096u, 3072u, &out_len);
    assert(p3 != NULL);
    assert(android_meta_find(p3, out_len, ANDROID_CONTROL_AF_MODE, &tp, &cnt, &dat) && tp == 0 && dat[0] == 1);
    assert(android_meta_find(p3, out_len, ANDROID_CONTROL_AF_TRIGGER, &tp, &cnt, &dat) && tp == 0 && dat[0] == 1);
    assert(android_meta_find(p3, out_len, ANDROID_CONTROL_AE_MODE, &tp, &cnt, &dat) && tp == 0 && dat[0] == 1);
    assert(android_meta_find(p3, out_len, ANDROID_FLASH_MODE, &tp, &cnt, &dat) && tp == 0 && dat[0] == 2);
    int32_t got_comp = 0;
    assert(android_meta_find(p3, out_len, ANDROID_CONTROL_AE_EXPOSURE_COMPENSATION, &tp, &cnt, &dat) && tp == 1);
    memcpy(&got_comp, dat, sizeof(got_comp));
    assert(got_comp == 2);
    int32_t got_fps[2] = { 0, 0 };
    assert(android_meta_find(p3, out_len, ANDROID_CONTROL_AE_TARGET_FPS_RANGE, &tp, &cnt, &dat) && tp == 1 && cnt == 2);
    memcpy(got_fps, dat, sizeof(got_fps));
    assert(got_fps[0] == 30 && got_fps[1] == 60);
    int32_t got_af[5] = { 0 };
    assert(android_meta_find(p3, out_len, ANDROID_CONTROL_AF_REGIONS, &tp, &cnt, &dat) && tp == 1 && cnt == 5);
    memcpy(got_af, dat, sizeof(got_af));
    assert(got_af[0] < 2048 && got_af[2] > 2048 && got_af[4] == 1000);
    AndroidCamMetaHdr oh3;
    memcpy(&oh3, p3, sizeof(oh3));
    assert(oh3.flags == 1);
    prev_tag = 0;
    for (uint32_t i = 0; i < oh3.entry_count; i++) {
        AndroidCamMetaEntry ce;
        memcpy(&ce, p3 + oh3.entries_start + i * sizeof(ce), sizeof(ce));
        assert(ce.tag > prev_tag);
        prev_tag = ce.tag;
    }
    free(p3);

    /* Case 4: Fixed-focus front camera (allow_af=false, allow_flash=false) clamps AF_MODE=0 and strips AF_TRIGGER/FLASH */
    uint8_t *p4 = android_meta_clone_with_controls_ex(
        base2, hdr2.size, 100u, &s3a, 4160u, 3120u, false, false, &out_len);
    assert(p4 != NULL);
    assert(android_meta_find(p4, out_len, ANDROID_CONTROL_AF_MODE, &tp, &cnt, &dat) && tp == 0 && dat[0] == 0);
    assert(!android_meta_find(p4, out_len, ANDROID_CONTROL_AF_TRIGGER, &tp, &cnt, &dat));
    assert(!android_meta_find(p4, out_len, ANDROID_CONTROL_AF_REGIONS, &tp, &cnt, &dat));
    assert(!android_meta_find(p4, out_len, ANDROID_FLASH_MODE, &tp, &cnt, &dat));
    free(p4);
}

int main(void)
{
    test_metadata_parser();
    test_yuv_pack_and_luma();
    test_scm_rights_ring_ipc();
    test_metadata_zoom_patch();
    printf("HOA_CAMERA_BRIDGE_HOST_TEST_PASS (4/4)\n");
    return 0;
}

#endif /* HOA_CAMERA_BRIDGE_HOST_TEST */
