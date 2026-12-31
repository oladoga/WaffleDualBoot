/*
 * Copyright (c) 2026 HarmonyOnAndroid contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * HarmonyOS 7 (7.0.0.111 / API 26) SM8650 / OnePlus 12 (BOE AA545 LTPO AMOLED)
 * 60-Symbol Display Composer VDI Bridge with True End-to-End HDR:
 *   - Delegates core HWC2 lifecycle & layer ops to Oniro SM8650 QTI Composer 3
 *     backend (/chip_prod/lib64/hybris/liboniro_composer_vdi.z.so).
 *   - Bridges directly into Android Bionic libhwc2_compat_layer.so
 *     HWC2::impl::Display (via libhybris-common) for real Composer 3 HDR:
 *       * Hardware color mode discovery (Display::getColorModes) and switching
 *         (Display::setColorMode: NATIVE / SRGB / DISPLAY_P3 / BT2100_PQ / BT2100_HLG)
 *       * Hardware HDR capability discovery (Display::getHdrCapabilities)
 *       * True 10-bit RGBA_1010102 (0x2b) & FP16 RGBA16_FLOAT (0x16) client-target
 *         scanout with exact pixel stride (QTI private_handle_t aligned width or
 *         byte_stride / bpp), accurate Android Dataspace (SRGB / DISPLAY_P3 /
 *         BT2020_PQ / BT2020_HLG / V0_SCRGB), and real hdrSdrRatio headroom via
 *         Display::setClientTarget (eliminating liboniro_composer_vdi's byte-stride
 *         bug on format > 20 and libhwc2_compat_layer's hardcoded dataspace=0 /
 *         hdrSdrRatio=1.0f).
 *   - Dual-scale SetDisplayBacklight supporting both 8-bit SDR (0..255) and
 *     HMOS 7 16-bit high-precision HDR luminance (0..65535 -> panel0-backlight
 *     HBM headroom).
 *
 * Zero commercial bytes. Original open-source glue.
 */
#define _GNU_SOURCE
#include "../../vm_lab/hal_v5b/ohos_cxx_abi.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define EXPORT __attribute__((visibility("default")))
#define HYBRIS_DIR "/chip_prod/lib64/hybris"
#define ONIRO_COMPOSER_VDI_PATH HYBRIS_DIR "/liboniro_composer_vdi.z.so"
#define HYBRIS_COMMON_PATH HYBRIS_DIR "/libhybris-common.z.so"

/* Extended OHOS ColorGamut enums (verified against RenderContext::ConvertColorGamutToColorSpace) */
#define HOA_COLOR_GAMUT_BT2020          7
#define HOA_COLOR_GAMUT_BT2100_PQ       8
#define HOA_COLOR_GAMUT_BT2100_HLG      9
#define HOA_COLOR_GAMUT_DISPLAY_BT2020  10

/* Extended OHOS PixelFormat enums */
#define HOA_PIXEL_FMT_YCBCR_P010        35
#define HOA_PIXEL_FMT_YCRCB_P010        36
#define HOA_PIXEL_FMT_RGBA16_FLOAT      39

/* Android HAL_PIXEL_FORMAT_* values */
#define HOA_HAL_FMT_RGBA_8888           1
#define HOA_HAL_FMT_RGBX_8888           2
#define HOA_HAL_FMT_RGB_888             3
#define HOA_HAL_FMT_RGB_565             4
#define HOA_HAL_FMT_BGRA_8888           5
#define HOA_HAL_FMT_RGBA_FP16           0x16
#define HOA_HAL_FMT_RGBA_1010102        0x2b
#define HOA_HAL_FMT_YCBCR_P010          0x36

/* Android hardware::graphics::common::V1_2::ColorMode */
#define HOA_ANDROID_CM_NATIVE           0
#define HOA_ANDROID_CM_DCI_P3           6
#define HOA_ANDROID_CM_SRGB             7
#define HOA_ANDROID_CM_DISPLAY_P3       9
#define HOA_ANDROID_CM_BT2020           10
#define HOA_ANDROID_CM_DISPLAY_BT2020   11
#define HOA_ANDROID_CM_BT2100_PQ        12
#define HOA_ANDROID_CM_BT2100_HLG       13

/* Android hardware::graphics::common::V1_1::RenderIntent */
#define HOA_ANDROID_RI_COLORIMETRIC          0
#define HOA_ANDROID_RI_ENHANCE               1
#define HOA_ANDROID_RI_TONE_MAP_COLORIMETRIC 2

/* Android hardware::graphics::common::V1_2::Dataspace */
#define HOA_ANDROID_DS_UNKNOWN          0
#define HOA_ANDROID_DS_V0_SRGB          0x08810000
#define HOA_ANDROID_DS_V0_SCRGB         0x18810000
#define HOA_ANDROID_DS_DISPLAY_P3       0x088a0000
#define HOA_ANDROID_DS_DISPLAY_BT2020   0x08860000
#define HOA_ANDROID_DS_BT2020_PQ        0x09c60000
#define HOA_ANDROID_DS_BT2020_HLG       0x0a060000

/* Bionic GraphicBuffer / Fence exact ARM64 ABI (verified from libhwc2_compat_layer.so) */
#define HOA_BIONIC_GRAPHIC_BUFFER_SIZE  0xd30u
#define HOA_BIONIC_FENCE_SIZE           0x10u
#define HOA_CLIENT_TARGET_SLOTS         32
#define HOA_MAX_LAYERS                  16
#define HOA_MAX_RETIRED_HANDLES         128

typedef struct {
    int version;
    int numFds;
    int numInts;
    int data[];
} hoa_native_handle_t;

typedef struct {
    void *begin;
    void *end;
    void *cap;
} bionic_vec_t;

typedef struct {
    bionic_vec_t supported_types; /* std::__1::vector<int32_t> */
    float max_lum;
    float max_avg_lum;
    float min_lum;
} bionic_hdr_caps_t;

_Static_assert(sizeof(bionic_hdr_caps_t) == 36 || sizeof(bionic_hdr_caps_t) == 40,
               "bionic_hdr_caps_t layout");

typedef int (*hilog_print_fn)(int type, int level, unsigned int domain,
                              const char *tag, const char *fmt, ...);

static void cmp_log(const char *fmt, int a, int b)
{
    static hilog_print_fn fn = NULL;
    static int probed = 0;
    if (!probed) {
        probed = 1;
        fn = (hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");
    }
    if (fn)
        fn(3 /*LOG_CORE*/, 5 /*LOG_WARN*/, 0xD002515u, "HOA_HMOS7_CMP", fmt, a, b);
}

static void cmp_log3(const char *fmt, int a, int b, int c)
{
    static hilog_print_fn fn = NULL;
    static int probed = 0;
    if (!probed) {
        probed = 1;
        fn = (hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");
    }
    if (fn)
        fn(3 /*LOG_CORE*/, 5 /*LOG_WARN*/, 0xD002515u, "HOA_HMOS7_CMP", fmt, a, b, c);
}

/* Warm ARM64 OHOS musl TLS slot at TPIDR_EL0+0x28 before entering Android Bionic */
static void hoa_warm_musl_tls_slot(void)
{
    void *volatile p = calloc(1, 32);
    if (p)
        free(p);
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
static void hmos7_cmp_ctor(void)
{
    ensure_hybris_env();
}

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_cb_lock = PTHREAD_MUTEX_INITIALIZER;
static void *g_lib = NULL;

static struct {
    int32_t (*RegHotPlugCallback)(HotPlugCallback, void *);
    int32_t (*GetDisplayCapability)(uint32_t, DisplayCapability *);
    int32_t (*GetDisplaySupportedModes)(uint32_t, ohos_vec_t *);
    int32_t (*GetDisplayMode)(uint32_t, uint32_t *);
    int32_t (*SetDisplayMode)(uint32_t, uint32_t);
    int32_t (*GetDisplayPowerStatus)(uint32_t, uint32_t *);
    int32_t (*SetDisplayPowerStatus)(uint32_t, uint32_t);
    int32_t (*GetDisplayBacklight)(uint32_t, uint32_t *);
    int32_t (*SetDisplayBacklight)(uint32_t, uint32_t);
    int32_t (*GetDisplayProperty)(uint32_t, uint32_t, uint64_t *);
    int32_t (*SetDisplayProperty)(uint32_t, uint32_t, uint64_t);
    int32_t (*GetDisplayCompChange)(uint32_t, ohos_vec_t *, ohos_vec_t *);
    int32_t (*SetDisplayClientCrop)(uint32_t, const IRect *);
    int32_t (*SetDisplayClientBuffer)(uint32_t, const BufferHandle *, int32_t);
    int32_t (*SetDisplayClientDamage)(uint32_t, ohos_vec_t *);
    int32_t (*SetDisplayVsyncEnabled)(uint32_t, bool);
    int32_t (*RegDisplayVBlankCallback)(uint32_t, VBlankCallback, void *);
    int32_t (*GetDisplayReleaseFence)(uint32_t, ohos_vec_t *, ohos_vec_t *);
    int32_t (*CreateVirtualDisplay)(uint32_t, uint32_t, int32_t *, uint32_t *);
    int32_t (*DestroyVirtualDisplay)(uint32_t);
    int32_t (*SetVirtualDisplayBuffer)(uint32_t, const BufferHandle *, int32_t);
    int32_t (*PrepareDisplayLayers)(uint32_t, bool *);
    int32_t (*Commit)(uint32_t, int32_t *);
    int32_t (*CreateLayer)(uint32_t, const LayerInfo *, uint32_t *);
    int32_t (*DestroyLayer)(uint32_t, uint32_t);
    int32_t (*SetLayerAlpha)(uint32_t, uint32_t, const LayerAlpha *);
    int32_t (*SetLayerRegion)(uint32_t, uint32_t, const IRect *);
    int32_t (*SetLayerCrop)(uint32_t, uint32_t, const IRect *);
    int32_t (*SetLayerZorder)(uint32_t, uint32_t, uint32_t);
    int32_t (*SetLayerPreMulti)(uint32_t, uint32_t, bool);
    int32_t (*SetLayerTransformMode)(uint32_t, uint32_t, uint32_t);
    int32_t (*SetLayerDirtyRegion)(uint32_t, uint32_t, const ohos_vec_t *);
    int32_t (*SetLayerVisibleRegion)(uint32_t, uint32_t, ohos_vec_t *);
    int32_t (*SetLayerBuffer)(uint32_t, uint32_t, const BufferHandle *, int32_t);
    int32_t (*SetLayerCompositionType)(uint32_t, uint32_t, uint32_t);
    int32_t (*SetLayerBlendType)(uint32_t, uint32_t, uint32_t);
    int32_t (*SetLayerMaskInfo)(uint32_t, uint32_t, uint32_t);
    int32_t (*SetLayerColor)(uint32_t, uint32_t, const LayerColor *);
    void *(*GetDisplay)(void *impl, uint32_t devId);
    void *(*GetLayer)(void *impl, uint32_t devId, uint32_t layerId);
} g_be;

/* Android Bionic Composer 3 HDR function pointers (resolved via libhybris-common) */
static struct {
    bool probed;
    bool ready;
    bool client_target_ready;
    bool layer_hdr_ready;
    void *(*android_dlopen)(const char *, int);
    void *(*android_dlsym)(void *, const char *);
    void *(*bionic_new)(size_t);
    void (*bionic_del)(void *);
    int32_t (*get_color_modes)(const void *disp, bionic_vec_t *out_modes);
    int32_t (*set_color_mode)(void *disp, int32_t mode, int32_t intent);
    int32_t (*set_color_transform)(void *disp, const float *mat16);
    int32_t (*get_hdr_caps)(const void *disp, bionic_hdr_caps_t *out_caps);
    int32_t (*set_client_target)(void *disp, uint32_t slot, void *const *sp_gb,
                                 void *const *sp_fence, int32_t dataspace,
                                 float hdr_sdr_ratio);
    int32_t (*layer_set_buffer)(void *layer, uint32_t slot, void *const *sp_gb,
                                void *const *sp_fence);
    int32_t (*layer_set_dataspace)(void *layer, int32_t dataspace);
    int32_t (*layer_set_brightness)(void *layer, float brightness);
    void (*gb_ctor)(void *self, const hoa_native_handle_t *handle, int32_t method,
                    uint32_t w, uint32_t h, int32_t fmt, uint32_t layers,
                    uint64_t usage, uint32_t stride);
    void (*ref_inc)(const void *refbase, const void *id);
    void (*ref_dec)(const void *refbase, const void *id);
    void (*fence_ctor)(void *self, int32_t fd);
} g_bionic;

static SeamlessChangeCallback g_seamless_cb = NULL;
static void *g_seamless_data = NULL;
static RefreshCallback g_refresh_cb = NULL;
static void *g_refresh_data = NULL;
static VBlankIdleCallback g_vblank_idle_cb = NULL;
static void *g_vblank_idle_data = NULL;
static HwcEventCallback g_hwc_event_cb = NULL;
static void *g_hwc_event_data = NULL;

/* Active HDR / ColorMode / Backlight state (protected by g_cb_lock) */
static void *g_oniro_impl = NULL;
static void *g_hwc2_disp_0 = NULL;
static bool g_hw_caps_probed = false;
static uint32_t g_hw_cm_mask = 0u;
static float g_hw_max_lum = 1400.0f;
static float g_hw_max_avg_lum = 700.1f;
static float g_hw_min_lum = 0.2f;
static uint32_t g_hw_hdr_mask = 0u;

static int32_t g_active_color_gamut = COLOR_GAMUT_DISPLAY_P3;
static int32_t g_applied_android_cm = -1;
static int32_t g_applied_android_ri = -1;
static float g_hdr_sdr_ratio = 1.0f;

/* Backlight sysfs cache for HMOS 7 16-bit HDR brightness (0..65535) */
#define HOA_HMOS7_SDR_MAX_LEVEL16 57800u
#define HOA_AA545_SDR_MAX_HW      3332u

static bool g_bl_probed = false;
static char g_bl_path[128];
static char g_bl_actual_path[128];
static int g_bl_fd = -1;
static int32_t g_bl_last_hw = -1;
static uint32_t g_bl_max_hw = 4094u;
static uint32_t g_last_bl_level = 128u;
static uint32_t g_last_bl_logged_level = 0xffffffffu;
static uint32_t g_sdr_ref_bl_16 = 0u;
static uint32_t g_power_status = 0u; /* 0 = POWER_STATUS_ON, !=0 = OFF/SUSPEND/STANDBY */
static uint32_t g_wake_bl_guard_frames = 0u;
static float g_pf_last_logged_ratio = -1.0f;
static bool g_mode_cache_valid = false;
static uint32_t g_cached_mode_id = 0u;
static uint64_t g_cached_period_ns = 8333333ULL;

/* Cached Android GraphicBuffer per HWC2 slot (preserves stable GraphicBuffer::mId
 * across frames so QTI SDM hits its SMMU buffer cache instead of re-importing at 120 Hz). */
typedef struct {
    bool valid;
    int32_t fd;
    ino_t dmabuf_ino;
    int32_t width;
    int32_t height;
    int32_t format;
    int32_t stride;
    int32_t size;
    uint32_t reserve_fds;
    uint32_t reserve_ints;
    uint64_t usage;
    void *gb;
    hoa_native_handle_t *nh;
} HoaGbSlotCache;

/* Unified 32-slot client target cache + per-layer HDR slot cache + retired handles (devId 0) */
typedef struct {
    bool active;
    uint32_t layer_id;
    int32_t slot_fds[HOA_CLIENT_TARGET_SLOTS];
    HoaGbSlotCache slot_cache[HOA_CLIENT_TARGET_SLOTS];
    uint32_t slot_count;
    int32_t last_fmt;
    int32_t last_ds;
    float sdr_ratio;
    float applied_brightness;
} HoaLayerSlotState;

static HoaLayerSlotState g_layers[HOA_MAX_LAYERS];
static uint32_t g_active_layer_count = 0u;
static uint32_t g_layer_hdr_log_cnt = 0u;
/* 0 = probe HWC3 Layer::setBrightness first; 1 = Layer::setBrightness HW DEVICE ok;
 * -1 = fall back to Display::setColorTransform (DSPP PCC 4x4 matrix). */
static int g_layer_brt_mode = 0;
static float g_applied_ct_scale = 1.0f;
static bool g_applied_ct_valid = false;
static float g_applied_ct_mat[16] = {
    1.0f, 0.0f, 0.0f, 0.0f,
    0.0f, 1.0f, 0.0f, 0.0f,
    0.0f, 0.0f, 1.0f, 0.0f,
    0.0f, 0.0f, 0.0f, 1.0f,
};
/* Active DisplayEngine color temperature (XCC 3x3) & color mode (Standard=0 / Vivid=1) */
static bool g_xcc_active = false;
static float g_xcc_mat[9] = {
    1.0f, 0.0f, 0.0f,
    0.0f, 1.0f, 0.0f,
    0.0f, 0.0f, 1.0f,
};
static int32_t g_color_mode_enhance = 0; /* 0 = Standard (colorimetric), 1 = Vivid (enhanced) */
static int32_t g_eye_protect_enable = 0; /* 0 = Off, 1 = On (warm blue-light filter) */
static int32_t g_eye_protect_level = 0;
static float g_last_sdr_scale = 1.0f;
static uint32_t g_dim_log_cnt = 0u;

/* Active sole-layer 10-bit/FP16 HDR mirror clone (protects against SDM CLIENT fallback) */
static bool g_sole_hdr_active = false;
static uint32_t g_sole_hdr_layer_id = 0u;
static BufferHandle *g_sole_hdr_clone = NULL;
static int32_t g_sole_hdr_orig_fd = -1;
static int32_t g_sole_hdr_fence = -1;

/* Per-frame HMOS 7 HDR luminance telemetry from RenderService */
static float g_pf_display_nit = 0.0f;
static float g_pf_sdr_nit = 0.0f;
static float g_pf_sdr_ratio = 1.0f;
static uint32_t g_pf_log_cnt = 0u;

static int32_t g_ct_slot_fds[HOA_CLIENT_TARGET_SLOTS];
static HoaGbSlotCache g_ct_slot_cache[HOA_CLIENT_TARGET_SLOTS];
static uint32_t g_ct_slot_count = 0u;
static void *g_no_fence_obj = NULL;
static uint64_t g_gb_cache_hits = 0u;
static uint64_t g_gb_cache_misses = 0u;
static hoa_native_handle_t *g_ct_retired[HOA_MAX_RETIRED_HANDLES];
static uint32_t g_ct_retired_count = 0u;
static uint32_t g_ct_log_cnt = 0u;
static int32_t g_ct_last_fmt = -1;
static int32_t g_ct_last_ds = -1;

/* Decode ARM64 ADR instruction (`adr x8, #imm`) at fn_addr + 4 to locate
 * liboniro_composer_vdi.z.so's static HybrisComposerVdiImpl singleton safely
 * across ASLR without hardcoded virtual addresses. */
static void *decode_arm64_adr_target(const void *fn_addr)
{
#if defined(__aarch64__)
    if (!fn_addr)
        return NULL;
    const uint32_t *insns = (const uint32_t *)fn_addr;
    for (int i = 0; i < 4; i++) {
        uint32_t w = insns[i];
        if ((w & 0x9f000000u) == 0x10000000u && (w & 0x1fu) == 8u) {
            uint32_t immlo = (w >> 29) & 0x3u;
            uint32_t immhi = (w >> 5) & 0x7ffffu;
            int32_t imm21 = (int32_t)((immhi << 2) | immlo);
            if (imm21 & (1 << 20))
                imm21 |= ~((1 << 21) - 1);
            uintptr_t pc = (uintptr_t)&insns[i];
            return (void *)(pc + (intptr_t)imm21);
        }
    }
#else
    (void)fn_addr;
#endif
    return NULL;
}

static void init_bionic_hdr_locked(void)
{
    if (g_bionic.probed)
        return;
    g_bionic.probed = true;
    hoa_warm_musl_tls_slot();

    void *hc = dlopen(HYBRIS_COMMON_PATH, RTLD_LAZY | RTLD_LOCAL);
    if (!hc) {
        cmp_log("bionic hdr: dlopen hybris-common failed ok=%{public}d err=%{public}d", 0, -1);
        return;
    }
    *(void **)&g_bionic.android_dlopen = dlsym(hc, "android_dlopen");
    *(void **)&g_bionic.android_dlsym = dlsym(hc, "android_dlsym");
    if (!g_bionic.android_dlopen || !g_bionic.android_dlsym)
        return;

    void *liblog = g_bionic.android_dlopen("/android/system/lib64/liblog.so", RTLD_LAZY);
    if (liblog) {
        int32_t (*set_min_prio)(int32_t) = (int32_t (*)(int32_t))g_bionic.android_dlsym(
            liblog, "__android_log_set_minimum_priority");
        if (set_min_prio)
            (void)set_min_prio(8 /* ANDROID_LOG_SILENT */);
    }

    void *hwc = g_bionic.android_dlopen("libhwc2_compat_layer.so", RTLD_LAZY);
    void *libui = g_bionic.android_dlopen("libui.so", RTLD_LAZY);
    void *libutils = g_bionic.android_dlopen("libutils.so", RTLD_LAZY);
    void *libcxx = g_bionic.android_dlopen("libc++.so", RTLD_LAZY);

    if (libcxx) {
        *(void **)&g_bionic.bionic_new = g_bionic.android_dlsym(libcxx, "_Znwm");
        *(void **)&g_bionic.bionic_del = g_bionic.android_dlsym(libcxx, "_ZdlPv");
    }
    if (hwc) {
        *(void **)&g_bionic.get_color_modes = g_bionic.android_dlsym(
            hwc, "_ZNK7android4HWC24impl7Display13getColorModesEPNSt3__16vectorINS_8hardware8graphics6common4V1_29ColorModeENS3_9allocatorIS9_EEEE");
        *(void **)&g_bionic.set_color_mode = g_bionic.android_dlsym(
            hwc, "_ZN7android4HWC24impl7Display12setColorModeENS_8hardware8graphics6common4V1_29ColorModeENS5_4V1_112RenderIntentE");
        *(void **)&g_bionic.set_color_transform = g_bionic.android_dlsym(
            hwc, "_ZN7android4HWC24impl7Display17setColorTransformERKNS_7details6TMat44IfEE");
        *(void **)&g_bionic.get_hdr_caps = g_bionic.android_dlsym(
            hwc, "_ZNK7android4HWC24impl7Display18getHdrCapabilitiesEPNS_15HdrCapabilitiesE");
        *(void **)&g_bionic.set_client_target = g_bionic.android_dlsym(
            hwc, "_ZN7android4HWC24impl7Display15setClientTargetEjRKNS_2spINS_13GraphicBufferEEERKNS3_INS_5FenceEEENS_8hardware8graphics6common4V1_29DataspaceEf");
        *(void **)&g_bionic.layer_set_buffer = g_bionic.android_dlsym(
            hwc, "_ZN7android4HWC24impl5Layer9setBufferEjRKNS_2spINS_13GraphicBufferEEERKNS3_INS_5FenceEEE");
        *(void **)&g_bionic.layer_set_dataspace = g_bionic.android_dlsym(
            hwc, "_ZN7android4HWC24impl5Layer12setDataspaceENS_8hardware8graphics6common4V1_29DataspaceE");
        *(void **)&g_bionic.layer_set_brightness = g_bionic.android_dlsym(
            hwc, "_ZN7android4HWC24impl5Layer13setBrightnessEf");
    }
    if (libui) {
        *(void **)&g_bionic.gb_ctor = g_bionic.android_dlsym(
            libui, "_ZN7android13GraphicBufferC1EPK13native_handleNS0_16HandleWrapMethodEjjijmj");
        *(void **)&g_bionic.fence_ctor = g_bionic.android_dlsym(
            libui, "_ZN7android5FenceC1Ei");
    }
    if (libutils) {
        *(void **)&g_bionic.ref_inc = g_bionic.android_dlsym(
            libutils, "_ZNK7android7RefBase9incStrongEPKv");
        *(void **)&g_bionic.ref_dec = g_bionic.android_dlsym(
            libutils, "_ZNK7android7RefBase9decStrongEPKv");
    }

    g_bionic.ready = (g_bionic.set_color_mode != NULL && g_bionic.get_color_modes != NULL);
    bool gb_ready = (
        g_bionic.gb_ctor != NULL &&
        g_bionic.fence_ctor != NULL &&
        g_bionic.ref_inc != NULL &&
        g_bionic.ref_dec != NULL &&
        g_bionic.bionic_new != NULL
    );
    g_bionic.client_target_ready = (gb_ready && g_bionic.set_client_target != NULL);
    g_bionic.layer_hdr_ready = (gb_ready && g_bionic.layer_set_buffer != NULL &&
                                g_bionic.layer_set_dataspace != NULL);
    cmp_log3("bionic Composer3 HDR bridge ready=%{public}d ct=%{public}d layer=%{public}d",
             g_bionic.ready ? 1 : 0,
             g_bionic.client_target_ready ? 1 : 0,
             g_bionic.layer_hdr_ready ? 1 : 0);
}

static void *resolve_hwc2_layer_locked(uint32_t devId, uint32_t layerId)
{
    if (devId != 0u || !g_oniro_impl || !g_be.GetLayer)
        return NULL;
    void *hybris_layer = g_be.GetLayer(g_oniro_impl, devId, layerId);
    if (!hybris_layer)
        return NULL;
    /* Verified in HybrisLayer::HybrisLayer (0x12830: str x1, [x0]) */
    void *compat_layer = *(void *const *)hybris_layer;
    if (!compat_layer)
        return NULL;
    /* Verified in hwc2_compat_layer_set_buffer (0x398ec: ldr x0, [x20]) */
    return *(void *const *)compat_layer;
}

static void *resolve_hwc2_display_locked(uint32_t devId)
{
    if (devId != 0u)
        return NULL;
    if (g_hwc2_disp_0)
        return g_hwc2_disp_0;
    if (!g_oniro_impl || !g_be.GetDisplay)
        return NULL;
    void *hybris_disp = g_be.GetDisplay(g_oniro_impl, devId);
    if (!hybris_disp)
        return NULL;
    /* Verified in HybrisDisplay::SetDisplayClientBuffer (0x1034c: ldr x0, [x19, #0x38]) */
    void *compat_disp = *(void *const *)((const uint8_t *)hybris_disp + 0x38);
    if (!compat_disp)
        return NULL;
    /* Verified in hwc2_compat_display_set_client_target (0x39784: ldr x0, [x20]) */
    void *hwc2_disp = *(void *const *)compat_disp;
    if (!hwc2_disp)
        return NULL;
    g_hwc2_disp_0 = hwc2_disp;
    cmp_log("resolved HWC2::impl::Display for dev=%{public}d ok=%{public}d", (int)devId, 1);
    return g_hwc2_disp_0;
}

static void probe_hw_hdr_caps_locked(uint32_t devId)
{
    if (g_hw_caps_probed)
        return;
    init_bionic_hdr_locked();
    void *disp = resolve_hwc2_display_locked(devId);
    if (!disp || !g_bionic.ready)
        return;
    g_hw_caps_probed = true;
    hoa_warm_musl_tls_slot();

    bionic_vec_t cm_vec = { NULL, NULL, NULL };
    int32_t cm_rc = g_bionic.get_color_modes(disp, &cm_vec);
    if (cm_rc == 0 && cm_vec.begin && cm_vec.end >= cm_vec.begin) {
        size_t n = (size_t)((const uint8_t *)cm_vec.end - (const uint8_t *)cm_vec.begin) / sizeof(int32_t);
        const int32_t *modes = (const int32_t *)cm_vec.begin;
        uint32_t mask = 0u;
        for (size_t i = 0; i < n && i < 32u; i++) {
            int32_t m = modes[i];
            if (m >= 0 && m < 31)
                mask |= (1u << (uint32_t)m);
        }
        g_hw_cm_mask = mask;
        cmp_log3("SDM hw ColorModes rc=%{public}d count=%{public}d mask=0x%{public}x",
                 cm_rc, (int)n, (int)mask);
    }
    if (cm_vec.begin && g_bionic.bionic_del)
        g_bionic.bionic_del(cm_vec.begin);

    if (g_bionic.get_hdr_caps) {
        bionic_hdr_caps_t hc;
        memset(&hc, 0, sizeof(hc));
        int32_t hc_rc = g_bionic.get_hdr_caps(disp, &hc);
        if (hc_rc == 0) {
            uint32_t hmask = 0u;
            size_t hn = 0;
            if (hc.supported_types.begin && hc.supported_types.end >= hc.supported_types.begin) {
                hn = (size_t)((const uint8_t *)hc.supported_types.end -
                              (const uint8_t *)hc.supported_types.begin) / sizeof(int32_t);
                const int32_t *types = (const int32_t *)hc.supported_types.begin;
                for (size_t i = 0; i < hn && i < 16u; i++) {
                    if (types[i] >= 0 && types[i] < 16)
                        hmask |= (1u << (uint32_t)types[i]);
                }
            }
            g_hw_hdr_mask = hmask;
            if (hc.max_lum >= 400.0f && hc.max_lum <= 10000.0f)
                g_hw_max_lum = hc.max_lum;
            if (hc.max_avg_lum >= 200.0f && hc.max_avg_lum <= g_hw_max_lum)
                g_hw_max_avg_lum = hc.max_avg_lum;
            if (hc.min_lum >= 0.0f && hc.min_lum <= 10.0f)
                g_hw_min_lum = hc.min_lum;
            cmp_log3("SDM hw HdrCaps types=0x%{public}x maxLum=%{public}d avgLum=%{public}d",
                     (int)hmask, (int)g_hw_max_lum, (int)g_hw_max_avg_lum);
        }
        if (hc.supported_types.begin && g_bionic.bionic_del)
            g_bionic.bionic_del(hc.supported_types.begin);
    }
}

static void init_composer_once(void)
{
    ensure_hybris_env();
    for (int i = 0; i < HOA_CLIENT_TARGET_SLOTS; i++)
        g_ct_slot_fds[i] = -1;

    g_lib = dlopen(ONIRO_COMPOSER_VDI_PATH, RTLD_NOW | RTLD_LOCAL);
    if (!g_lib) {
        cmp_log("dlopen oniro_composer_vdi failed ok=%{public}d err=%{public}d", 0, -1);
        return;
    }
#define LOAD(s) *(void **)&g_be.s = dlsym(g_lib, #s)
    LOAD(RegHotPlugCallback);
    LOAD(GetDisplayCapability);
    LOAD(GetDisplaySupportedModes);
    LOAD(GetDisplayMode);
    LOAD(SetDisplayMode);
    LOAD(GetDisplayPowerStatus);
    LOAD(SetDisplayPowerStatus);
    LOAD(GetDisplayBacklight);
    LOAD(SetDisplayBacklight);
    LOAD(GetDisplayProperty);
    LOAD(SetDisplayProperty);
    LOAD(GetDisplayCompChange);
    LOAD(SetDisplayClientCrop);
    LOAD(SetDisplayClientBuffer);
    LOAD(SetDisplayClientDamage);
    LOAD(SetDisplayVsyncEnabled);
    LOAD(RegDisplayVBlankCallback);
    LOAD(GetDisplayReleaseFence);
    LOAD(CreateVirtualDisplay);
    LOAD(DestroyVirtualDisplay);
    LOAD(SetVirtualDisplayBuffer);
    LOAD(PrepareDisplayLayers);
    LOAD(Commit);
    LOAD(CreateLayer);
    LOAD(DestroyLayer);
    LOAD(SetLayerAlpha);
    LOAD(SetLayerRegion);
    LOAD(SetLayerCrop);
    LOAD(SetLayerZorder);
    LOAD(SetLayerPreMulti);
    LOAD(SetLayerTransformMode);
    LOAD(SetLayerDirtyRegion);
    LOAD(SetLayerVisibleRegion);
    LOAD(SetLayerBuffer);
    LOAD(SetLayerCompositionType);
    LOAD(SetLayerBlendType);
    LOAD(SetLayerMaskInfo);
    LOAD(SetLayerColor);
#undef LOAD
    *(void **)&g_be.GetDisplay = dlsym(
        g_lib, "_ZN4OHOS3HDI7DISPLAY21HybrisComposerVdiImpl10GetDisplayEj");
    *(void **)&g_be.GetLayer = dlsym(
        g_lib, "_ZN4OHOS3HDI7DISPLAY21HybrisComposerVdiImpl8GetLayerEjj");

    void *impl_a = decode_arm64_adr_target((const void *)g_be.SetDisplayClientBuffer);
    void *impl_b = decode_arm64_adr_target((const void *)g_be.SetDisplayBacklight);
    if (impl_a && impl_a == impl_b)
        g_oniro_impl = impl_a;

    cmp_log3("QTI Composer3 VDI backend ready hotplug=%{public}d commit=%{public}d impl=%{public}d",
             g_be.RegHotPlugCallback != NULL, g_be.Commit != NULL, g_oniro_impl != NULL);
}

static inline void ensure_loaded(void)
{
    pthread_once(&g_once, init_composer_once);
}

static uint64_t query_active_period_ns(uint32_t devId)
{
    uint32_t cur_id = 0;
    ohos_vec_t modes = { NULL, NULL, NULL };
    uint64_t period = 8333333ULL; /* 120 Hz OnePlus 12 default */

    if (g_be.GetDisplayMode)
        (void)g_be.GetDisplayMode(devId, &cur_id);
    if (g_be.GetDisplaySupportedModes &&
        g_be.GetDisplaySupportedModes(devId, &modes) == DISPLAY_SUCCESS) {
        size_t n = ((const uint8_t *)modes.end - (const uint8_t *)modes.begin) / sizeof(DisplayModeInfo);
        const DisplayModeInfo *arr = (const DisplayModeInfo *)modes.begin;
        for (size_t i = 0; i < n; i++) {
            if ((uint32_t)arr[i].id == cur_id && arr[i].freshRate > 0) {
                uint64_t mhz = (arr[i].freshRate > 1000u)
                    ? (uint64_t)arr[i].freshRate : (uint64_t)arr[i].freshRate * 1000ULL;
                period = 1000000000000ULL / mhz;
                break;
            }
        }
        if (modes.begin)
            _ZdlPv(modes.begin);
    }
    return period;
}

/* ---- Helpers for 10-bit / FP16 client target scanout & HDR ColorMode ---- */

static uint32_t ohos_fmt_to_android_hal_fmt(int32_t ohos_fmt)
{
    switch (ohos_fmt) {
    case PIXEL_FMT_RGB_565:        return HOA_HAL_FMT_RGB_565;
    case PIXEL_FMT_RGBX_8888:      return HOA_HAL_FMT_RGBX_8888;
    case PIXEL_FMT_RGBA_8888:      return HOA_HAL_FMT_RGBA_8888;
    case PIXEL_FMT_RGB_888:        return HOA_HAL_FMT_RGB_888;
    case PIXEL_FMT_BGRA_8888:      return HOA_HAL_FMT_BGRA_8888;
    case PIXEL_FMT_RGBA_1010102:   return HOA_HAL_FMT_RGBA_1010102;
    case HOA_PIXEL_FMT_YCBCR_P010:
    case HOA_PIXEL_FMT_YCRCB_P010: return HOA_HAL_FMT_YCBCR_P010;
    case HOA_PIXEL_FMT_RGBA16_FLOAT: return HOA_HAL_FMT_RGBA_FP16;
    default:                       return HOA_HAL_FMT_RGBA_8888;
    }
}

static uint32_t ohos_fmt_bpp(int32_t ohos_fmt)
{
    switch (ohos_fmt) {
    case PIXEL_FMT_RGB_565:
    case HOA_PIXEL_FMT_YCBCR_P010:
    case HOA_PIXEL_FMT_YCRCB_P010: return 2u;
    case PIXEL_FMT_RGB_888:        return 3u;
    case PIXEL_FMT_RGBX_8888:
    case PIXEL_FMT_RGBA_8888:
    case PIXEL_FMT_BGRX_8888:
    case PIXEL_FMT_BGRA_8888:
    case PIXEL_FMT_RGBA_1010102:   return 4u;
    case HOA_PIXEL_FMT_RGBA16_FLOAT: return 8u;
    default:                       return 4u;
    }
}

static inline bool is_hdr_pixel_fmt(int32_t ohos_fmt)
{
    return ohos_fmt == PIXEL_FMT_RGBA_1010102 ||
           ohos_fmt == HOA_PIXEL_FMT_RGBA16_FLOAT ||
           ohos_fmt == HOA_PIXEL_FMT_YCBCR_P010 ||
           ohos_fmt == HOA_PIXEL_FMT_YCRCB_P010;
}

static uint32_t ohos_bh_pixel_stride(const BufferHandle *bh)
{
    if (!bh)
        return 1u;
    if (bh->reserveInts >= 6u && bh->reserveInts <= 256u && bh->reserveFds <= 16u) {
        const int32_t *ints = &bh->reserve[bh->reserveFds];
        for (uint32_t i = 0; i + 6u <= bh->reserveInts; i++) {
            uint32_t m = (uint32_t)ints[i];
            if (m == 0x6d736d67u || m == 0x676d736du) {
                int32_t aw = ints[i + 2];
                int32_t uw = ints[i + 4];
                int32_t uh = ints[i + 5];
                if (uw == bh->width && uh == bh->height && aw >= bh->width)
                    return (uint32_t)aw;
            }
        }
    }
    uint32_t w = (bh->width > 0) ? (uint32_t)bh->width : 1u;
    uint32_t bpp = ohos_fmt_bpp(bh->format);
    if (bh->stride > 0) {
        uint32_t s = (uint32_t)bh->stride;
        if (bpp > 1u && s >= w * bpp && (s % bpp) == 0u)
            return s / bpp;
        if (s >= w)
            return s;
    }
    return w;
}

static int32_t choose_client_dataspace(int32_t gamut, int32_t ohos_fmt)
{
    if (gamut == HOA_COLOR_GAMUT_BT2100_PQ)
        return HOA_ANDROID_DS_BT2020_PQ;
    if (gamut == HOA_COLOR_GAMUT_BT2100_HLG)
        return HOA_ANDROID_DS_BT2020_HLG;
    if (gamut == HOA_COLOR_GAMUT_BT2020 || gamut == HOA_COLOR_GAMUT_DISPLAY_BT2020)
        return HOA_ANDROID_DS_DISPLAY_BT2020;
    if (ohos_fmt == HOA_PIXEL_FMT_RGBA16_FLOAT)
        return HOA_ANDROID_DS_V0_SCRGB;
    if (gamut == COLOR_GAMUT_DISPLAY_P3 || gamut == COLOR_GAMUT_DCI_P3)
        return HOA_ANDROID_DS_DISPLAY_P3;
    if (gamut == COLOR_GAMUT_SRGB)
        return HOA_ANDROID_DS_V0_SRGB;
    return HOA_ANDROID_DS_UNKNOWN;
}

static void pick_android_color_mode(int32_t ohos_gamut, uint32_t hw_mask,
                                    int32_t *out_mode, int32_t *out_intent)
{
    int32_t want = HOA_ANDROID_CM_DISPLAY_P3;
    int32_t intent = HOA_ANDROID_RI_COLORIMETRIC;
    bool is_hdr_gamut = false;
    switch (ohos_gamut) {
    case COLOR_GAMUT_NATIVE:
        want = HOA_ANDROID_CM_NATIVE;
        break;
    case COLOR_GAMUT_SRGB:
        want = HOA_ANDROID_CM_SRGB;
        break;
    case COLOR_GAMUT_DCI_P3:
    case COLOR_GAMUT_DISPLAY_P3:
        want = HOA_ANDROID_CM_DISPLAY_P3;
        break;
    case HOA_COLOR_GAMUT_BT2020:
    case HOA_COLOR_GAMUT_DISPLAY_BT2020:
        want = HOA_ANDROID_CM_DISPLAY_BT2020;
        is_hdr_gamut = true;
        break;
    case HOA_COLOR_GAMUT_BT2100_PQ:
        want = HOA_ANDROID_CM_BT2100_PQ;
        intent = HOA_ANDROID_RI_TONE_MAP_COLORIMETRIC;
        is_hdr_gamut = true;
        break;
    case HOA_COLOR_GAMUT_BT2100_HLG:
        want = HOA_ANDROID_CM_BT2100_HLG;
        intent = HOA_ANDROID_RI_TONE_MAP_COLORIMETRIC;
        is_hdr_gamut = true;
        break;
    default:
        want = HOA_ANDROID_CM_DISPLAY_P3;
        break;
    }

    /* In SDR mode, honor DisplayEngine Color Mode (Standard=0 vs Vivid=1):
     *   - Vivid (1): prefer wide-gamut NATIVE / DISPLAY_P3 + ENHANCE intent
     *   - Standard (0): colorimetric SRGB / DISPLAY_P3 (never touch BT2100 HDR!) */
    if (!is_hdr_gamut && g_color_mode_enhance != 0) {
        if (hw_mask == 0u || (hw_mask & (1u << (uint32_t)HOA_ANDROID_CM_NATIVE)) != 0u) {
            want = HOA_ANDROID_CM_NATIVE;
            intent = HOA_ANDROID_RI_COLORIMETRIC;
        } else {
            intent = HOA_ANDROID_RI_ENHANCE;
        }
    }

    if (hw_mask != 0u) {
        if ((hw_mask & (1u << (uint32_t)want)) != 0u) {
            *out_mode = want;
            *out_intent = intent;
            return;
        }
        /* Graceful fallback chain to best hardware-supported wide-gamut mode */
        static const int32_t kFallbacks[] = {
            HOA_ANDROID_CM_DISPLAY_P3,
            HOA_ANDROID_CM_SRGB,
            HOA_ANDROID_CM_NATIVE,
        };
        for (size_t i = 0; i < sizeof(kFallbacks) / sizeof(kFallbacks[0]); i++) {
            if ((hw_mask & (1u << (uint32_t)kFallbacks[i])) != 0u) {
                *out_mode = kFallbacks[i];
                *out_intent = HOA_ANDROID_RI_COLORIMETRIC;
                return;
            }
        }
    }
    *out_mode = HOA_ANDROID_CM_NATIVE;
    *out_intent = HOA_ANDROID_RI_COLORIMETRIC;
}

static hoa_native_handle_t *build_native_handle_from_bh(const BufferHandle *bh);

static void retire_native_handle_locked(hoa_native_handle_t *nh)
{
    if (!nh)
        return;
    if (g_ct_retired_count < HOA_MAX_RETIRED_HANDLES) {
        g_ct_retired[g_ct_retired_count++] = nh;
    } else {
        free(nh);
    }
}

static void release_gb_cache_slot_locked(HoaGbSlotCache *c)
{
    if (!c || !c->valid)
        return;
    if (c->gb && g_bionic.ref_dec) {
        void *sp_gb = c->gb;
        g_bionic.ref_dec(c->gb, &sp_gb);
    }
    retire_native_handle_locked(c->nh);
    memset(c, 0, sizeof(*c));
}

static void *get_or_create_cached_gb_locked(HoaGbSlotCache *c,
                                            const BufferHandle *bh,
                                            uint32_t hal_fmt,
                                            uint64_t gr_usage,
                                            uint32_t px_stride)
{
    if (!c || !bh || bh->fd < 0)
        return NULL;

    struct stat st;
    ino_t ino = (fstat(bh->fd, &st) == 0) ? st.st_ino : 0;

    if (c->valid && ino != 0 &&
        c->fd == bh->fd &&
        c->dmabuf_ino == ino &&
        c->width == bh->width &&
        c->height == bh->height &&
        c->format == bh->format &&
        c->stride == bh->stride &&
        c->size == bh->size &&
        c->reserve_fds == bh->reserveFds &&
        c->reserve_ints == bh->reserveInts &&
        c->usage == gr_usage &&
        c->gb != NULL) {
        g_gb_cache_hits++;
        return c->gb;
    }

    release_gb_cache_slot_locked(c);
    hoa_native_handle_t *nh = build_native_handle_from_bh(bh);
    if (!nh)
        return NULL;

    void *gb = g_bionic.bionic_new(HOA_BIONIC_GRAPHIC_BUFFER_SIZE);
    if (!gb) {
        free(nh);
        return NULL;
    }
    g_bionic.gb_ctor(gb, nh, 0 /* WRAP_HANDLE */,
                     (uint32_t)bh->width, (uint32_t)bh->height,
                     (int32_t)hal_fmt, 1u /* layers */,
                     gr_usage, px_stride);
    void *sp_gb = gb;
    g_bionic.ref_inc(gb, &sp_gb);

    c->valid = true;
    c->fd = bh->fd;
    c->dmabuf_ino = ino;
    c->width = bh->width;
    c->height = bh->height;
    c->format = bh->format;
    c->stride = bh->stride;
    c->size = bh->size;
    c->reserve_fds = bh->reserveFds;
    c->reserve_ints = bh->reserveInts;
    c->usage = gr_usage;
    c->gb = gb;
    c->nh = nh;
    g_gb_cache_misses++;
    return gb;
}

static void *get_no_fence_locked(void)
{
    if (!g_no_fence_obj && g_bionic.bionic_new && g_bionic.fence_ctor) {
        void *f = g_bionic.bionic_new(HOA_BIONIC_FENCE_SIZE);
        if (f) {
            g_bionic.fence_ctor(f, -1);
            _Atomic int32_t *cnt = (_Atomic int32_t *)((uint8_t *)f + 8);
            atomic_fetch_add_explicit(cnt, 2, memory_order_relaxed);
            g_no_fence_obj = f;
        }
    }
    return g_no_fence_obj;
}

static void free_retired_ct_handles_locked(void)
{
    for (uint32_t i = 0; i < g_ct_retired_count; i++) {
        free(g_ct_retired[i]);
        g_ct_retired[i] = NULL;
    }
    g_ct_retired_count = 0u;
}

static uint32_t alloc_ct_slot_locked(int32_t fd)
{
    for (uint32_t i = 0; i < g_ct_slot_count; i++) {
        if (g_ct_slot_fds[i] == fd)
            return i;
    }
    if (g_ct_slot_count >= HOA_CLIENT_TARGET_SLOTS) {
        for (int i = 0; i < HOA_CLIENT_TARGET_SLOTS; i++) {
            g_ct_slot_fds[i] = -1;
            release_gb_cache_slot_locked(&g_ct_slot_cache[i]);
        }
        g_ct_slot_count = 0u;
    }
    uint32_t slot = g_ct_slot_count++;
    g_ct_slot_fds[slot] = fd;
    return slot;
}

static void clear_sole_hdr_clone_locked(void)
{
    if (g_sole_hdr_clone) {
        if (g_sole_hdr_clone->fd >= 0)
            close(g_sole_hdr_clone->fd);
        for (uint32_t i = 0; i < g_sole_hdr_clone->reserveFds; i++) {
            if (g_sole_hdr_clone->reserve[i] >= 0)
                close(g_sole_hdr_clone->reserve[i]);
        }
        free(g_sole_hdr_clone);
        g_sole_hdr_clone = NULL;
    }
    if (g_sole_hdr_fence >= 0) {
        close(g_sole_hdr_fence);
        g_sole_hdr_fence = -1;
    }
    g_sole_hdr_orig_fd = -1;
    g_sole_hdr_active = false;
}

static void update_sole_hdr_clone_locked(uint32_t layerId, const BufferHandle *bh, int32_t fence)
{
    clear_sole_hdr_clone_locked();
    if (!bh || bh->fd < 0 || bh->reserveFds > 16u || bh->reserveInts > 256u)
        return;
    size_t extra = (size_t)(bh->reserveFds + bh->reserveInts) * sizeof(int32_t);
    BufferHandle *c = (BufferHandle *)calloc(1u, sizeof(BufferHandle) + extra);
    if (!c)
        return;
    memcpy(c, bh, sizeof(BufferHandle) + extra);
    c->fd = dup(bh->fd);
    if (c->fd < 0) {
        free(c);
        return;
    }
    for (uint32_t i = 0; i < bh->reserveFds; i++) {
        c->reserve[i] = (bh->reserve[i] >= 0) ? dup(bh->reserve[i]) : -1;
    }
    g_sole_hdr_clone = c;
    g_sole_hdr_orig_fd = bh->fd;
    g_sole_hdr_fence = (fence >= 0) ? dup(fence) : -1;
    g_sole_hdr_layer_id = layerId;
    g_sole_hdr_active = true;
}

static HoaLayerSlotState *get_layer_state_locked(uint32_t layerId, bool create)
{
    HoaLayerSlotState *empty = NULL;
    for (int i = 0; i < HOA_MAX_LAYERS; i++) {
        if (g_layers[i].active && g_layers[i].layer_id == layerId)
            return &g_layers[i];
        if (!g_layers[i].active && !empty)
            empty = &g_layers[i];
    }
    if (!create || !empty)
        return NULL;
    memset(empty, 0, sizeof(*empty));
    empty->active = true;
    empty->layer_id = layerId;
    empty->last_fmt = -1;
    empty->last_ds = -1;
    empty->sdr_ratio = 1.0f;
    empty->applied_brightness = 1.0f;
    for (int j = 0; j < HOA_CLIENT_TARGET_SLOTS; j++)
        empty->slot_fds[j] = -1;
    return empty;
}

static uint32_t alloc_layer_slot_locked(HoaLayerSlotState *ls, int32_t fd)
{
    if (!ls)
        return 0u;
    for (uint32_t i = 0; i < ls->slot_count; i++) {
        if (ls->slot_fds[i] == fd)
            return i;
    }
    if (ls->slot_count >= HOA_CLIENT_TARGET_SLOTS) {
        for (int i = 0; i < HOA_CLIENT_TARGET_SLOTS; i++) {
            ls->slot_fds[i] = -1;
            release_gb_cache_slot_locked(&ls->slot_cache[i]);
        }
        ls->slot_count = 0u;
    }
    uint32_t slot = ls->slot_count++;
    ls->slot_fds[slot] = fd;
    return slot;
}

static hoa_native_handle_t *build_native_handle_from_bh(const BufferHandle *bh)
{
    if (!bh || bh->fd < 0)
        return NULL;
    const uint32_t kPtrSlots = 4u;
    uint32_t num_fds = 1u + bh->reserveFds;
    uint32_t num_ints = (bh->reserveInts > kPtrSlots) ? (bh->reserveInts - kPtrSlots) : bh->reserveInts;
    if (num_fds > 32u || num_ints > 256u)
        return NULL;

    size_t nh_bytes = sizeof(hoa_native_handle_t) + (size_t)(num_fds + num_ints) * sizeof(int);
    hoa_native_handle_t *nh = (hoa_native_handle_t *)calloc(1u, nh_bytes);
    if (!nh)
        return NULL;
    nh->version = (int)sizeof(hoa_native_handle_t);
    nh->numFds = (int)num_fds;
    nh->numInts = (int)num_ints;
    nh->data[0] = bh->fd;
    for (uint32_t i = 0; i < bh->reserveFds; i++)
        nh->data[1u + i] = bh->reserve[i];
    for (uint32_t i = 0; i < num_ints; i++)
        nh->data[num_fds + i] = bh->reserve[bh->reserveFds + i];
    return nh;
}

static int32_t set_client_target_bionic_locked(uint32_t devId,
                                               const BufferHandle *bh,
                                               int32_t slot_fd_key,
                                               int32_t fence)
{
    if (!bh || bh->fd < 0)
        return DISPLAY_NULL_PTR;

    probe_hw_hdr_caps_locked(devId);
    void *disp = resolve_hwc2_display_locked(devId);
    if (!disp || !g_bionic.client_target_ready)
        return DISPLAY_NOT_SUPPORT;

    uint32_t px_stride = ohos_bh_pixel_stride(bh);
    uint32_t hal_fmt = ohos_fmt_to_android_hal_fmt(bh->format);
    int32_t dataspace = choose_client_dataspace(g_active_color_gamut, bh->format);
    /* Only pass hdrSdrRatio > 1.0f for extended-range FP16 (V0_SCRGB) buffers.
     * For full-range DISPLAY_P3 / SRGB 10-bit RGBA_1010102 buffers, HMOS 7
     * RenderService handles SDR-vs-HDR scaling in GPU + 16-bit panel backlight
     * headroom directly; passing hdrSdrRatio > 1.0f on full-range DISPLAY_P3
     * causes QTI SM8650 SDM to double-dim SDR photos/UI in DPU hardware. */
    float hdr_sdr_ratio = (dataspace == HOA_ANDROID_DS_V0_SCRGB) ? g_hdr_sdr_ratio : 1.0f;
    if (hdr_sdr_ratio < 1.0f || hdr_sdr_ratio > 4.5f)
        hdr_sdr_ratio = 1.0f;
    uint32_t slot = alloc_ct_slot_locked(slot_fd_key >= 0 ? slot_fd_key : bh->fd);

    hoa_warm_musl_tls_slot();

    void *gb = get_or_create_cached_gb_locked(&g_ct_slot_cache[slot], bh, hal_fmt,
                                              0xb33ULL, px_stride);
    if (!gb)
        return DISPLAY_NOMEM;
    void *sp_gb = gb;

    bool owned_fence = false;
    void *fence_obj = NULL;
    _Atomic int32_t *fence_cnt = NULL;
    if (fence < 0) {
        fence_obj = get_no_fence_locked();
    }
    if (!fence_obj) {
        fence_obj = g_bionic.bionic_new(HOA_BIONIC_FENCE_SIZE);
        if (!fence_obj)
            return DISPLAY_NOMEM;
        g_bionic.fence_ctor(fence_obj, fence);
        /* LightRefBase<Fence>::mCount lives at +0x8 (verified at 0x39774..0x397bc) */
        fence_cnt = (_Atomic int32_t *)((uint8_t *)fence_obj + 8);
        atomic_fetch_add_explicit(fence_cnt, 1, memory_order_relaxed);
        owned_fence = true;
    }
    void *sp_fence = fence_obj;

    int32_t rc = g_bionic.set_client_target(disp, slot, &sp_gb, &sp_fence,
                                            dataspace, hdr_sdr_ratio);

    if (owned_fence) {
        if (atomic_fetch_sub_explicit(fence_cnt, 1, memory_order_release) == 1) {
            atomic_thread_fence(memory_order_acquire);
            void *const *vt = *(void *const *const *)fence_obj;
            ((void (*)(void *))vt[3])(fence_obj);
        }
    }

    if (bh->format != g_ct_last_fmt || dataspace != g_ct_last_ds || rc != 0 || g_ct_log_cnt < 6u) {
        g_ct_last_fmt = bh->format;
        g_ct_last_ds = dataspace;
        g_ct_log_cnt++;
        cmp_log3("SetClientTarget fmt=%{public}d ds=0x%{public}x rc=%{public}d",
                 bh->format, dataspace, rc);
    }
    return (rc == 0) ? DISPLAY_SUCCESS : DISPLAY_FAILURE;
}

static int32_t set_layer_buffer_bionic_locked(uint32_t devId, uint32_t layerId,
                                              const BufferHandle *bh, int32_t fence)
{
    if (!bh || bh->fd < 0)
        return DISPLAY_NULL_PTR;

    probe_hw_hdr_caps_locked(devId);
    void *hwc2_layer = resolve_hwc2_layer_locked(devId, layerId);
    if (!hwc2_layer || !g_bionic.layer_hdr_ready)
        return DISPLAY_NOT_SUPPORT;

    HoaLayerSlotState *ls = get_layer_state_locked(layerId, true);
    uint32_t slot = alloc_layer_slot_locked(ls, bh->fd);
    uint32_t px_stride = ohos_bh_pixel_stride(bh);
    uint32_t hal_fmt = ohos_fmt_to_android_hal_fmt(bh->format);
    int32_t dataspace = choose_client_dataspace(g_active_color_gamut, bh->format);
    uint64_t gr_usage = (hal_fmt == HOA_HAL_FMT_YCBCR_P010) ? 0x903ULL : 0xb33ULL;

    hoa_warm_musl_tls_slot();

    int32_t ds_rc = 0;
    if (!ls || ls->last_ds != dataspace) {
        ds_rc = g_bionic.layer_set_dataspace(hwc2_layer, dataspace);
    }

    void *gb = ls ? get_or_create_cached_gb_locked(&ls->slot_cache[slot], bh, hal_fmt,
                                                   gr_usage, px_stride)
                  : NULL;
    hoa_native_handle_t *tmp_nh = NULL;
    bool owned_gb = false;
    if (!gb) {
        tmp_nh = build_native_handle_from_bh(bh);
        if (!tmp_nh)
            return DISPLAY_PARAM_ERR;
        gb = g_bionic.bionic_new(HOA_BIONIC_GRAPHIC_BUFFER_SIZE);
        if (!gb) {
            free(tmp_nh);
            return DISPLAY_NOMEM;
        }
        g_bionic.gb_ctor(gb, tmp_nh, 0 /* WRAP_HANDLE */,
                         (uint32_t)bh->width, (uint32_t)bh->height,
                         (int32_t)hal_fmt, 1u, gr_usage, px_stride);
        void *tmp_sp = gb;
        g_bionic.ref_inc(gb, &tmp_sp);
        owned_gb = true;
    }
    void *sp_gb = gb;

    bool owned_fence = false;
    void *fence_obj = NULL;
    _Atomic int32_t *fence_cnt = NULL;
    if (fence < 0) {
        fence_obj = get_no_fence_locked();
    }
    if (!fence_obj) {
        fence_obj = g_bionic.bionic_new(HOA_BIONIC_FENCE_SIZE);
        if (!fence_obj) {
            if (owned_gb) {
                g_bionic.ref_dec(gb, &sp_gb);
                retire_native_handle_locked(tmp_nh);
            }
            return DISPLAY_NOMEM;
        }
        g_bionic.fence_ctor(fence_obj, fence);
        fence_cnt = (_Atomic int32_t *)((uint8_t *)fence_obj + 8);
        atomic_fetch_add_explicit(fence_cnt, 1, memory_order_relaxed);
        owned_fence = true;
    }
    void *sp_fence = fence_obj;

    int32_t rc = g_bionic.layer_set_buffer(hwc2_layer, slot, &sp_gb, &sp_fence);

    if (owned_fence) {
        if (atomic_fetch_sub_explicit(fence_cnt, 1, memory_order_release) == 1) {
            atomic_thread_fence(memory_order_acquire);
            void *const *vt = *(void *const *const *)fence_obj;
            ((void (*)(void *))vt[3])(fence_obj);
        }
    }
    if (owned_gb) {
        g_bionic.ref_dec(gb, &sp_gb);
        retire_native_handle_locked(tmp_nh);
    }

    bool changed = (!ls || ls->last_fmt != bh->format || ls->last_ds != dataspace || rc != 0 || ds_rc != 0);
    if (ls) {
        ls->last_fmt = bh->format;
        ls->last_ds = dataspace;
    }
    if (changed || g_layer_hdr_log_cnt < 8u) {
        g_layer_hdr_log_cnt++;
        cmp_log3("SetLayerBuffer HDR fmt=%{public}d hal=0x%{public}x pxStride=%{public}d",
                 bh->format, (int)hal_fmt, (int)px_stride);
        cmp_log3("SetLayerBuffer HDR ds=0x%{public}x dsRc=%{public}d bufRc=%{public}d",
                 dataspace, ds_rc, rc);
    }
    return (rc == 0) ? DISPLAY_SUCCESS : DISPLAY_FAILURE;
}

/* ---- Backlight sysfs helper for HMOS 7 16-bit HDR brightness (0..65535) ---- */

static void probe_backlight_sysfs_locked(void)
{
    if (g_bl_probed)
        return;
    g_bl_probed = true;
    static const char *const kPaths[] = {
        "/sys/class/backlight/panel0-backlight/brightness",
        "/sys/class/leds/lcd-backlight/brightness",
    };
    static const char *const kMaxPaths[] = {
        "/sys/class/backlight/panel0-backlight/max_brightness",
        "/sys/class/leds/lcd-backlight/max_brightness",
    };
    static const char *const kActPaths[] = {
        "/sys/class/backlight/panel0-backlight/brightness",
        "/sys/class/leds/lcd-backlight/brightness",
    };
    for (size_t i = 0; i < sizeof(kPaths) / sizeof(kPaths[0]); i++) {
        int fd = open(kPaths[i], O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            close(fd);
            strncpy(g_bl_path, kPaths[i], sizeof(g_bl_path) - 1);
            strncpy(g_bl_actual_path, kActPaths[i], sizeof(g_bl_actual_path) - 1);
            int mfd = open(kMaxPaths[i], O_RDONLY | O_CLOEXEC);
            if (mfd >= 0) {
                char buf[32] = { 0 };
                ssize_t n = read(mfd, buf, sizeof(buf) - 1);
                close(mfd);
                if (n > 0) {
                    unsigned long mv = strtoul(buf, NULL, 10);
                    if (mv >= 255ul && mv <= 100000ul)
                        g_bl_max_hw = (uint32_t)mv;
                }
            }
            cmp_log("backlight sysfs probed max_hw=%{public}d idx=%{public}d",
                    (int)g_bl_max_hw, (int)i);
            return;
        }
    }
}

/* Piecewise nit-calibrated mapping matching HMOS 7 hdr_brightness_config.json
 * (20-point brilevel_to_lum_map: 0..57800 = 0..600 nits SDR, 57800..65535 =
 * 600..1200 nits HDR/HBM) onto OnePlus 12 BOE AA545 linear DBV
 * (brightness_normal_max_level=3332, global_hbm_threshold=3333, bl_max_level=4094).
 * Ensures panel luminance ratio (hw_hdr / hw_sdr) matches RSLuminanceControl's
 * GPU SDRBrightnessRatio scaling to <1% across the full 2..1200 nit range,
 * eliminating both SDR low-level glare and HDR photo-entry SDR brightness dip. */
static float hmos7_level16_to_nits(uint32_t level16)
{
    static const struct { uint32_t lv; float nits; } kLut[20] = {
        {     0u,    0.00f }, {    45u,    2.00f }, {   303u,    2.28f }, {   561u,    2.78f },
        {   891u,    3.44f }, {  1076u,    4.21f }, {  1334u,    5.09f }, {  1592u,    6.06f },
        {  1850u,    7.12f }, {  2108u,    8.25f }, {  2366u,    9.46f }, {  2623u,   10.73f },
        {  2881u,   12.08f }, {  3139u,   13.48f }, {  3397u,   14.95f }, {  3655u,   16.47f },
        {  3913u,   18.05f }, {  4170u,   19.68f }, { 57800u,  600.00f }, { 65535u, 1200.00f },
    };
    if (level16 == 0u)
        return 0.0f;
    if (level16 >= 65535u)
        return 1200.0f;
    for (size_t i = 1; i < sizeof(kLut) / sizeof(kLut[0]); i++) {
        if (level16 <= kLut[i].lv) {
            float t = (float)(level16 - kLut[i - 1].lv) /
                      (float)(kLut[i].lv - kLut[i - 1].lv);
            return kLut[i - 1].nits + t * (kLut[i].nits - kLut[i - 1].nits);
        }
    }
    return 1200.0f;
}

static uint32_t map_level16_to_aa545_hw(uint32_t level16, uint32_t max_hw)
{
    if (level16 == 0u)
        return 0u;
    if (level16 > 65535u)
        level16 = 65535u;
    uint32_t sdr_max_hw = (max_hw == 4094u)
        ? HOA_AA545_SDR_MAX_HW
        : (uint32_t)(((uint64_t)max_hw * (uint64_t)HOA_AA545_SDR_MAX_HW + 2047ULL) / 4094ULL);
    if (sdr_max_hw >= max_hw)
        sdr_max_hw = (max_hw > 1u) ? (max_hw - 1u) : max_hw;

    float nits = hmos7_level16_to_nits(level16);
    uint32_t hw_val = 0u;
    if (nits <= 600.0f) {
        hw_val = (uint32_t)((nits / 600.0f) * (float)sdr_max_hw + 0.5f);
    } else {
        float hbm_frac = (nits - 600.0f) / 600.0f;
        if (hbm_frac > 1.0f) hbm_frac = 1.0f;
        hw_val = sdr_max_hw + (uint32_t)(hbm_frac * (float)(max_hw - sdr_max_hw) + 0.5f);
    }
    if (hw_val == 0u)
        hw_val = 1u;
    if (hw_val > max_hw)
        hw_val = max_hw;
    return hw_val;
}

static int32_t read_backlight_actual_locked(void)
{
    if (g_bl_actual_path[0] == '\0')
        return -1;
    int fd = open(g_bl_actual_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    char buf[32] = { 0 };
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    return (int32_t)strtol(buf, NULL, 10);
}

static int32_t write_backlight_16bit_locked(uint32_t level16, uint32_t *out_hw)
{
    probe_backlight_sysfs_locked();
    if (g_bl_path[0] == '\0')
        return DISPLAY_NOT_SUPPORT;
    uint32_t hw_val = map_level16_to_aa545_hw(level16, g_bl_max_hw);
    if (out_hw)
        *out_hw = hw_val;
    if (g_bl_fd >= 0 && g_bl_last_hw == (int32_t)hw_val)
        return DISPLAY_SUCCESS;
    if (g_bl_fd < 0) {
        g_bl_fd = open(g_bl_path, O_WRONLY | O_CLOEXEC);
        if (g_bl_fd < 0)
            return DISPLAY_FAILURE;
    }
    char buf[24];
    int len = snprintf(buf, sizeof(buf), "%u", hw_val);
    ssize_t w = (len > 0) ? pwrite(g_bl_fd, buf, (size_t)len, 0) : -1;
    if (w != len) {
        close(g_bl_fd);
        g_bl_fd = open(g_bl_path, O_WRONLY | O_CLOEXEC);
        if (g_bl_fd >= 0 && len > 0)
            w = pwrite(g_bl_fd, buf, (size_t)len, 0);
    }
    if (w == len) {
        g_bl_last_hw = (int32_t)hw_val;
        return DISPLAY_SUCCESS;
    }
    return DISPLAY_FAILURE;
}

/* ==== 38 Required V1.0 VDI Exports ==== */

EXPORT int32_t RegHotPlugCallback(HotPlugCallback cb, void *data)
{ ensure_loaded(); return g_be.RegHotPlugCallback ? g_be.RegHotPlugCallback(cb, data) : DISPLAY_FAILURE; }

EXPORT int32_t GetDisplayCapability(uint32_t devId, DisplayCapability *info)
{ ensure_loaded(); return g_be.GetDisplayCapability ? g_be.GetDisplayCapability(devId, info) : DISPLAY_FAILURE; }

EXPORT int32_t GetDisplaySupportedModes(uint32_t devId, ohos_vec_t *modes)
{ ensure_loaded(); return g_be.GetDisplaySupportedModes ? g_be.GetDisplaySupportedModes(devId, modes) : DISPLAY_FAILURE; }

EXPORT int32_t GetDisplayMode(uint32_t devId, uint32_t *modeId)
{ ensure_loaded(); return g_be.GetDisplayMode ? g_be.GetDisplayMode(devId, modeId) : DISPLAY_FAILURE; }

EXPORT int32_t SetDisplayMode(uint32_t devId, uint32_t modeId)
{
    ensure_loaded();
    if (devId == 0u) {
        pthread_mutex_lock(&g_cb_lock);
        if (g_mode_cache_valid && g_cached_mode_id == modeId) {
            pthread_mutex_unlock(&g_cb_lock);
            return DISPLAY_SUCCESS;
        }
        pthread_mutex_unlock(&g_cb_lock);
    }
    int32_t rc = g_be.SetDisplayMode ? g_be.SetDisplayMode(devId, modeId) : DISPLAY_FAILURE;
    if (rc == DISPLAY_SUCCESS && devId == 0u) {
        uint64_t p = query_active_period_ns(devId);
        pthread_mutex_lock(&g_cb_lock);
        g_cached_mode_id = modeId;
        g_cached_period_ns = p;
        g_mode_cache_valid = true;
        pthread_mutex_unlock(&g_cb_lock);
    }
    return rc;
}

EXPORT int32_t GetDisplayPowerStatus(uint32_t devId, uint32_t *status)
{ ensure_loaded(); return g_be.GetDisplayPowerStatus ? g_be.GetDisplayPowerStatus(devId, status) : DISPLAY_FAILURE; }

static void invalidate_hwc_brightness_cache_locked(void)
{
    g_applied_ct_scale = -1.0f;
    g_applied_ct_valid = false;
    g_bl_last_hw = -1;
    g_mode_cache_valid = false;
    for (int i = 0; i < HOA_MAX_LAYERS; i++) {
        if (g_layers[i].active)
            g_layers[i].applied_brightness = -1.0f;
    }
}

EXPORT int32_t SetDisplayPowerStatus(uint32_t devId, uint32_t status)
{
    ensure_loaded();
    if (devId != 0u)
        return g_be.SetDisplayPowerStatus ? g_be.SetDisplayPowerStatus(devId, status) : DISPLAY_FAILURE;

    if (status != 0u) {
        /* Entering OFF/SUSPEND/STANDBY: blank panel backlight BEFORE disabling DSI
         * and suppress any late Keep-HDR ramp writes while screen is off. */
        pthread_mutex_lock(&g_cb_lock);
        g_power_status = status;
        g_wake_bl_guard_frames = 0u;
        (void)write_backlight_16bit_locked(0u, NULL);
        invalidate_hwc_brightness_cache_locked();
        pthread_mutex_unlock(&g_cb_lock);

        int32_t rc = g_be.SetDisplayPowerStatus ? g_be.SetDisplayPowerStatus(devId, status) : DISPLAY_FAILURE;

        pthread_mutex_lock(&g_cb_lock);
        (void)write_backlight_16bit_locked(0u, NULL);
        cmp_log3("SetDisplayPowerStatus OFF status=%{public}d rc=%{public}d sdrRef=%{public}d",
                 (int)status, rc, (int)g_sdr_ref_bl_16);
        pthread_mutex_unlock(&g_cb_lock);
        return rc;
    }

    /* Entering POWER_STATUS_ON: force panel0-backlight=0 BEFORE dsi_panel_enable so
     * Frame 1 never flashes a stale pre-sleep HBM/Keep-HDR DBV, then immediately
     * program calm SDR wake level and guard the first 3 Commits against SDM reset. */
    pthread_mutex_lock(&g_cb_lock);
    uint32_t wake_lv = (g_sdr_ref_bl_16 > 0u && g_sdr_ref_bl_16 <= HOA_HMOS7_SDR_MAX_LEVEL16)
        ? g_sdr_ref_bl_16
        : ((g_last_bl_level > 0u && g_last_bl_level <= HOA_HMOS7_SDR_MAX_LEVEL16)
               ? g_last_bl_level
               : 12000u);
    (void)write_backlight_16bit_locked(0u, NULL);
    invalidate_hwc_brightness_cache_locked();
    pthread_mutex_unlock(&g_cb_lock);

    int32_t rc = g_be.SetDisplayPowerStatus ? g_be.SetDisplayPowerStatus(devId, status) : DISPLAY_FAILURE;

    pthread_mutex_lock(&g_cb_lock);
    if (rc == DISPLAY_SUCCESS) {
        g_power_status = 0u;
        g_last_bl_level = wake_lv;
        g_wake_bl_guard_frames = 3u;
        uint32_t hw_val = 0u;
        (void)write_backlight_16bit_locked(wake_lv, &hw_val);
        cmp_log3("SetDisplayPowerStatus ON wakeLv=%{public}d hw=%{public}d rc=%{public}d",
                 (int)wake_lv, (int)hw_val, rc);
    } else {
        cmp_log3("SetDisplayPowerStatus ON failed wakeLv=%{public}d rc=%{public}d status=%{public}d",
                 (int)wake_lv, rc, (int)g_power_status);
    }
    pthread_mutex_unlock(&g_cb_lock);
    return rc;
}

EXPORT int32_t GetDisplayBacklight(uint32_t devId, uint32_t *level)
{
    ensure_loaded();
    if (!level)
        return DISPLAY_NULL_PTR;
    pthread_mutex_lock(&g_cb_lock);
    *level = g_last_bl_level;
    pthread_mutex_unlock(&g_cb_lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayBacklight(uint32_t devId, uint32_t level)
{
    ensure_loaded();
    if (level > 65535u)
        return DISPLAY_PARAM_ERR;

    pthread_mutex_lock(&g_cb_lock);
    uint32_t prev = g_last_bl_level;
    g_last_bl_level = level;
    /* HMOS 7 powermgr & RSLuminanceControl unconditionally pass 16-bit 0..65535
     * (45..57800 SDR, 57800..65535 HBM/HDR, matching orig_vdi.so level/65535.0f). */
    bool is_hdr_mode = (g_sole_hdr_active ||
                        is_hdr_pixel_fmt(g_ct_last_fmt) ||
                        g_active_color_gamut >= HOA_COLOR_GAMUT_BT2020);
    if (!is_hdr_mode) {
        if (level > 0u && level <= HOA_HMOS7_SDR_MAX_LEVEL16)
            g_sdr_ref_bl_16 = level;
        if (g_pf_display_nit <= g_pf_sdr_nit)
            g_hdr_sdr_ratio = 1.0f;
    } else if (g_pf_display_nit > g_pf_sdr_nit && g_pf_sdr_nit >= 1.0f) {
        float r = g_pf_display_nit / g_pf_sdr_nit;
        if (r > 4.5f) r = 4.5f;
        g_hdr_sdr_ratio = r;
    } else if (level > g_sdr_ref_bl_16 && g_sdr_ref_bl_16 > 0u) {
        float r = (float)level / (float)g_sdr_ref_bl_16;
        if (r > 4.5f) r = 4.5f;
        g_hdr_sdr_ratio = r;
    } else {
        g_hdr_sdr_ratio = 1.0f;
    }
    if (devId == 0u && g_power_status != 0u && level > 0u) {
        /* Screen is off/suspended: suppress late Keep-HDR ramp writes to panel0-backlight
         * so panel never stores a bright DBV before wake. */
        pthread_mutex_unlock(&g_cb_lock);
        return DISPLAY_SUCCESS;
    }
    uint32_t hw_val = 0u;
    int32_t rc = write_backlight_16bit_locked(level, &hw_val);
    uint32_t diff = (g_last_bl_logged_level == 0xffffffffu)
        ? 99999u
        : (level > g_last_bl_logged_level ? level - g_last_bl_logged_level
                                          : g_last_bl_logged_level - level);
    if (diff >= 4096u || (prev == 0u && level > 0u) || (prev > 0u && level == 0u) || rc != DISPLAY_SUCCESS) {
        g_last_bl_logged_level = level;
        int32_t act = read_backlight_actual_locked();
        cmp_log3("SetDisplayBacklight lv16=%{public}d hw=%{public}d act=%{public}d",
                 (int)level, (int)hw_val, (int)act);
    }
    pthread_mutex_unlock(&g_cb_lock);
    if (rc == DISPLAY_SUCCESS)
        return DISPLAY_SUCCESS;
    /* Fallback to Oniro 8-bit sysfs writer if direct sysfs open unavailable */
    uint32_t scaled8 = (level == 0u) ? 0u : ((level * 255u + 32767u) / 65535u);
    if (level > 0u && scaled8 == 0u)
        scaled8 = 1u;
    return g_be.SetDisplayBacklight ? g_be.SetDisplayBacklight(devId, scaled8) : DISPLAY_FAILURE;
}

EXPORT int32_t GetDisplayProperty(uint32_t devId, uint32_t id, uint64_t *value)
{ ensure_loaded(); return g_be.GetDisplayProperty ? g_be.GetDisplayProperty(devId, id, value) : DISPLAY_FAILURE; }

EXPORT int32_t SetDisplayProperty(uint32_t devId, uint32_t id, uint64_t value)
{ ensure_loaded(); return g_be.SetDisplayProperty ? g_be.SetDisplayProperty(devId, id, value) : DISPLAY_FAILURE; }

EXPORT int32_t GetDisplayCompChange(uint32_t devId, ohos_vec_t *layers, ohos_vec_t *types)
{ ensure_loaded(); return g_be.GetDisplayCompChange ? g_be.GetDisplayCompChange(devId, layers, types) : DISPLAY_FAILURE; }

EXPORT int32_t SetDisplayClientCrop(uint32_t devId, const IRect *rect)
{ ensure_loaded(); return g_be.SetDisplayClientCrop ? g_be.SetDisplayClientCrop(devId, rect) : DISPLAY_FAILURE; }

EXPORT int32_t SetDisplayClientBuffer(uint32_t devId, const BufferHandle *buffer, int32_t fence)
{
    ensure_loaded();
    if (devId == 0u) {
        pthread_mutex_lock(&g_cb_lock);
        if (g_sole_hdr_active && g_sole_hdr_clone) {
            /* Never let an unrendered dummy client buffer overwrite our live 10-bit/FP16 HDR frame */
            int32_t fdup = (g_sole_hdr_fence >= 0) ? dup(g_sole_hdr_fence) : -1;
            int32_t rc = set_client_target_bionic_locked(devId, g_sole_hdr_clone,
                                                         g_sole_hdr_orig_fd, fdup);
            pthread_mutex_unlock(&g_cb_lock);
            if (rc != DISPLAY_NOT_SUPPORT) {
                if (fence >= 0)
                    close(fence);
                return rc;
            }
        } else if (g_active_layer_count != 1u && buffer) {
            int32_t rc = set_client_target_bionic_locked(devId, buffer, buffer->fd, fence);
            pthread_mutex_unlock(&g_cb_lock);
            if (rc != DISPLAY_NOT_SUPPORT)
                return rc;
        } else {
            pthread_mutex_unlock(&g_cb_lock);
        }
    }
    return g_be.SetDisplayClientBuffer ? g_be.SetDisplayClientBuffer(devId, buffer, fence) : DISPLAY_FAILURE;
}

EXPORT int32_t SetDisplayClientDamage(uint32_t devId, ohos_vec_t *rects)
{ ensure_loaded(); return g_be.SetDisplayClientDamage ? g_be.SetDisplayClientDamage(devId, rects) : DISPLAY_FAILURE; }

EXPORT int32_t SetDisplayVsyncEnabled(uint32_t devId, bool enabled)
{ ensure_loaded(); return g_be.SetDisplayVsyncEnabled ? g_be.SetDisplayVsyncEnabled(devId, enabled) : DISPLAY_FAILURE; }

EXPORT int32_t RegDisplayVBlankCallback(uint32_t devId, VBlankCallback cb, void *data)
{ ensure_loaded(); return g_be.RegDisplayVBlankCallback ? g_be.RegDisplayVBlankCallback(devId, cb, data) : DISPLAY_FAILURE; }

EXPORT int32_t GetDisplayReleaseFence(uint32_t devId, ohos_vec_t *layers, ohos_vec_t *fences)
{ ensure_loaded(); return g_be.GetDisplayReleaseFence ? g_be.GetDisplayReleaseFence(devId, layers, fences) : DISPLAY_FAILURE; }

EXPORT int32_t CreateVirtualDisplay(uint32_t width, uint32_t height, int32_t *format, uint32_t *devId)
{ ensure_loaded(); return g_be.CreateVirtualDisplay ? g_be.CreateVirtualDisplay(width, height, format, devId) : DISPLAY_FAILURE; }

EXPORT int32_t DestroyVirtualDisplay(uint32_t devId)
{ ensure_loaded(); return g_be.DestroyVirtualDisplay ? g_be.DestroyVirtualDisplay(devId) : DISPLAY_FAILURE; }

EXPORT int32_t SetVirtualDisplayBuffer(uint32_t devId, const BufferHandle *buffer, int32_t fence)
{ ensure_loaded(); return g_be.SetVirtualDisplayBuffer ? g_be.SetVirtualDisplayBuffer(devId, buffer, fence) : DISPLAY_FAILURE; }

/* Convert HMOS 7 gamma-2.2 SDRBrightnessRatio = (sdrNit / displayNit)^(1/2.2)
 * (verified in libluminance_ext.z.so:0x21d18 exponent 0x3ee8ba2e = 1/2.2)
 * into linear luminance scale (sdrNit / displayNit) in [0.05, 1.0]. */
static float hoa_sdr_ratio_to_linear(float gamma_ratio)
{
    if (gamma_ratio >= 0.998f)
        return 1.0f;
    if (gamma_ratio < 0.15f)
        gamma_ratio = 0.15f;
    float lin = powf(gamma_ratio, 2.2f);
    if (lin < 0.05f)
        lin = 0.05f;
    if (lin > 1.0f)
        lin = 1.0f;
    return lin;
}

static void build_composed_color_mat16_locked(float scale, float out_col_major[16])
{
    /* Base 3x3 (row-major): XCC color-temperature / eye-protection matrix or identity */
    float xcc[9] = {
        1.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 1.0f,
    };
    if (g_xcc_active) {
        for (int i = 0; i < 9; i++) {
            float v = g_xcc_mat[i];
            if (!isfinite(v))
                v = (i % 4 == 0) ? 1.0f : 0.0f;
            xcc[i] = v;
        }
    }

    /* Color Mode saturation boost (row-major): applied only in SDR Vivid mode;
     * leaves Rec.709 neutral gray/white [1,1,1] invariant (row sums == 1.0). */
    bool is_hdr_active = (g_sole_hdr_active ||
                          is_hdr_pixel_fmt(g_ct_last_fmt) ||
                          g_active_color_gamut >= HOA_COLOR_GAMUT_BT2020);
    float vivid[9] = {
        1.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 1.0f,
    };
    if (!is_hdr_active && g_color_mode_enhance != 0) {
        const float sat = 1.12f;
        const float inv = 1.0f - sat;
        const float wr = 0.2126f * inv;
        const float wg = 0.7152f * inv;
        const float wb = 0.0722f * inv;
        vivid[0] = wr + sat; vivid[1] = wg;       vivid[2] = wb;
        vivid[3] = wr;       vivid[4] = wg + sat; vivid[5] = wb;
        vivid[6] = wr;       vivid[7] = wg;       vivid[8] = wb + sat;
    }

    /* Eye Comfort warm blue-light filter diagonal (R=1.0, G=0.90, B=0.72) */
    float eye_r = 1.0f, eye_g = 1.0f, eye_b = 1.0f;
    if (g_eye_protect_enable != 0) {
        float strength = 1.0f;
        if (g_eye_protect_level > 0 && g_eye_protect_level <= 20)
            strength = 0.55f + 0.04f * (float)g_eye_protect_level;
        if (strength > 1.35f) strength = 1.35f;
        eye_g = 1.0f - 0.10f * strength;
        eye_b = 1.0f - 0.28f * strength;
        if (eye_g < 0.75f) eye_g = 0.75f;
        if (eye_b < 0.50f) eye_b = 0.50f;
    }
    const float eye_diag[3] = { eye_r, eye_g, eye_b };

    /* M3x3 = scale * diag(eye) * (xcc * vivid), transposed into Android TMat44 column-major 4x4 */
    float m3[9];
    for (int r = 0; r < 3; r++) {
        for (int c = 0; c < 3; c++) {
            float acc = 0.0f;
            for (int k = 0; k < 3; k++)
                acc += xcc[r * 3 + k] * vivid[k * 3 + c];
            m3[r * 3 + c] = scale * eye_diag[r] * acc;
        }
    }
    memset(out_col_major, 0, 16u * sizeof(float));
    for (int r = 0; r < 3; r++) {
        for (int c = 0; c < 3; c++) {
            out_col_major[c * 4 + r] = m3[r * 3 + c];
        }
    }
    out_col_major[15] = 1.0f;
}

static int32_t set_display_color_scale_locked(uint32_t devId, float scale)
{
    if (scale >= 0.998f)
        scale = 1.0f;
    if (scale < 0.05f)
        scale = 0.05f;
    g_last_sdr_scale = scale;

    float mat[16];
    build_composed_color_mat16_locked(scale, mat);

    if (g_applied_ct_valid) {
        bool same = true;
        for (int i = 0; i < 16; i++) {
            if (fabsf(mat[i] - g_applied_ct_mat[i]) >= 0.001f) {
                same = false;
                break;
            }
        }
        if (same)
            return 0;
    }

    probe_hw_hdr_caps_locked(devId);
    void *disp = resolve_hwc2_display_locked(devId);
    if (!disp || !g_bionic.set_color_transform)
        return -1;
    hoa_warm_musl_tls_slot();
    int32_t rc = g_bionic.set_color_transform(disp, mat);
    if (rc == 0) {
        float prev = g_applied_ct_scale;
        g_applied_ct_scale = scale;
        memcpy(g_applied_ct_mat, mat, sizeof(mat));
        g_applied_ct_valid = true;
        if (g_dim_log_cnt < 24u || (prev >= 0.998f && scale < 0.998f) ||
            (prev < 0.998f && scale >= 0.998f) || fabsf(scale - prev) >= 0.10f ||
            g_xcc_active || g_color_mode_enhance != 0) {
            g_dim_log_cnt++;
            cmp_log3("Display::setColorTransform rX1000=%{public}d gX1000=%{public}d bX1000=%{public}d",
                     (int)(mat[0] * 1000.0f + 0.5f),
                     (int)(mat[5] * 1000.0f + 0.5f),
                     (int)(mat[10] * 1000.0f + 0.5f));
        }
    } else {
        cmp_log3("Display::setColorTransform failed scaleX1000=%{public}d rc=%{public}d mode=%{public}d",
                 (int)(scale * 1000.0f + 0.5f), rc, g_layer_brt_mode);
    }
    return rc;
}

static void apply_display_color_mode_locked(uint32_t devId)
{
    probe_hw_hdr_caps_locked(devId);
    void *disp = resolve_hwc2_display_locked(devId);
    if (!disp || !g_bionic.set_color_mode)
        return;
    int32_t cm = HOA_ANDROID_CM_NATIVE;
    int32_t ri = HOA_ANDROID_RI_COLORIMETRIC;
    pick_android_color_mode(g_active_color_gamut, g_hw_cm_mask, &cm, &ri);
    if (cm != g_applied_android_cm || ri != g_applied_android_ri) {
        hoa_warm_musl_tls_slot();
        int32_t hw_rc = g_bionic.set_color_mode(disp, cm, ri);
        if (hw_rc == 0) {
            g_applied_android_cm = cm;
            g_applied_android_ri = ri;
            g_applied_ct_valid = false;
            g_applied_ct_scale = -1.0f;
        }
        cmp_log3("apply_color_mode enhance=%{public}d sdm_cm=%{public}d rc=%{public}d",
                 g_color_mode_enhance, cm, hw_rc);
    }
}

/* In-process C hooks called by display_engine_wrapper_service inside composer_host */
EXPORT int32_t HoaComposerSetXccMatrix(const float m3x3[9], int32_t enable)
{
    ensure_loaded();
    RefreshCallback rcb = NULL;
    void *rdata = NULL;
    int32_t rc = 0;

    pthread_mutex_lock(&g_cb_lock);
    if (enable != 0 && m3x3 != NULL) {
        bool is_ident = true;
        for (int i = 0; i < 9; i++) {
            float v = m3x3[i];
            if (!isfinite(v))
                v = (i % 4 == 0) ? 1.0f : 0.0f;
            if (i % 4 == 0) {
                if (v < 0.05f) v = 0.05f;
                if (v > 1.25f) v = 1.25f;
                if (fabsf(v - 1.0f) >= 0.002f)
                    is_ident = false;
            } else {
                if (v < -0.50f) v = -0.50f;
                if (v > 0.50f) v = 0.50f;
                if (fabsf(v) >= 0.002f)
                    is_ident = false;
            }
            g_xcc_mat[i] = v;
        }
        g_xcc_active = !is_ident;
    } else {
        g_xcc_active = false;
        g_xcc_mat[0] = 1.0f; g_xcc_mat[1] = 0.0f; g_xcc_mat[2] = 0.0f;
        g_xcc_mat[3] = 0.0f; g_xcc_mat[4] = 1.0f; g_xcc_mat[5] = 0.0f;
        g_xcc_mat[6] = 0.0f; g_xcc_mat[7] = 0.0f; g_xcc_mat[8] = 1.0f;
    }
    rc = set_display_color_scale_locked(0u, g_last_sdr_scale);
    rcb = g_refresh_cb;
    rdata = g_refresh_data;
    cmp_log3("HoaComposerSetXccMatrix active=%{public}d diagR=%{public}d diagB=%{public}d",
             g_xcc_active ? 1 : 0,
             (int)(g_xcc_mat[0] * 1000.0f + 0.5f),
             (int)(g_xcc_mat[8] * 1000.0f + 0.5f));
    pthread_mutex_unlock(&g_cb_lock);

    if (rcb)
        rcb(0u, rdata);
    return (rc == 0) ? DISPLAY_SUCCESS : DISPLAY_SUCCESS;
}

EXPORT int32_t HoaComposerSetColorModeEnhance(int32_t enhance)
{
    ensure_loaded();
    RefreshCallback rcb = NULL;
    void *rdata = NULL;
    int32_t norm = (enhance != 0) ? 1 : 0;

    pthread_mutex_lock(&g_cb_lock);
    if (g_color_mode_enhance == norm && g_applied_ct_valid && g_applied_android_cm >= 0) {
        pthread_mutex_unlock(&g_cb_lock);
        return DISPLAY_SUCCESS;
    }
    g_color_mode_enhance = norm;
    apply_display_color_mode_locked(0u);
    (void)set_display_color_scale_locked(0u, g_last_sdr_scale);
    rcb = g_refresh_cb;
    rdata = g_refresh_data;
    cmp_log3("HoaComposerSetColorModeEnhance enhance=%{public}d cm=%{public}d xcc=%{public}d",
             g_color_mode_enhance, g_applied_android_cm, g_xcc_active ? 1 : 0);
    pthread_mutex_unlock(&g_cb_lock);

    if (rcb)
        rcb(0u, rdata);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t HoaComposerSetEyeProtect(int32_t enable, int32_t level)
{
    ensure_loaded();
    RefreshCallback rcb = NULL;
    void *rdata = NULL;
    int32_t norm_en = (enable != 0) ? 1 : 0;
    int32_t norm_lv = (level >= 0 && level <= 100) ? level : 0;

    pthread_mutex_lock(&g_cb_lock);
    if (g_eye_protect_enable == norm_en && g_eye_protect_level == norm_lv && g_applied_ct_valid) {
        pthread_mutex_unlock(&g_cb_lock);
        return DISPLAY_SUCCESS;
    }
    g_eye_protect_enable = norm_en;
    g_eye_protect_level = norm_lv;
    (void)set_display_color_scale_locked(0u, g_last_sdr_scale);
    rcb = g_refresh_cb;
    rdata = g_refresh_data;
    cmp_log3("HoaComposerSetEyeProtect enable=%{public}d level=%{public}d cm=%{public}d",
             g_eye_protect_enable, g_eye_protect_level, g_applied_android_cm);
    pthread_mutex_unlock(&g_cb_lock);

    if (rcb)
        rcb(0u, rdata);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t HoaComposerGetDisplayInfo(uint32_t *out_w, uint32_t *out_h, uint32_t *out_max_bl)
{
    ensure_loaded();
    pthread_mutex_lock(&g_cb_lock);
    probe_backlight_sysfs_locked();
    if (out_w) *out_w = 1440u;
    if (out_h) *out_h = 3168u;
    if (out_max_bl) *out_max_bl = g_bl_max_hw;
    pthread_mutex_unlock(&g_cb_lock);
    return DISPLAY_SUCCESS;
}

static void reset_all_layer_brightness_locked(uint32_t devId)
{
    if (!g_bionic.layer_set_brightness)
        return;
    for (int i = 0; i < HOA_MAX_LAYERS; i++) {
        if (!g_layers[i].active)
            continue;
        if (fabsf(g_layers[i].applied_brightness - 1.0f) >= 0.002f) {
            void *hwc2_layer = resolve_hwc2_layer_locked(devId, g_layers[i].layer_id);
            if (hwc2_layer) {
                hoa_warm_musl_tls_slot();
                (void)g_bionic.layer_set_brightness(hwc2_layer, 1.0f);
            }
            g_layers[i].applied_brightness = 1.0f;
        }
    }
}

static void scan_sdr_dimming_locked(bool *out_any_hdr, float *out_min_gamma)
{
    bool any_hdr = false;
    float min_gamma = 1.0f;
    for (int i = 0; i < HOA_MAX_LAYERS; i++) {
        if (!g_layers[i].active)
            continue;
        if (is_hdr_pixel_fmt(g_layers[i].last_fmt)) {
            any_hdr = true;
            continue;
        }
        if (g_layers[i].sdr_ratio < min_gamma)
            min_gamma = g_layers[i].sdr_ratio;
    }
    *out_any_hdr = any_hdr;
    *out_min_gamma = min_gamma;
}

EXPORT int32_t PrepareDisplayLayers(uint32_t devId, bool *needFlushFb)
{
    ensure_loaded();
    bool any_hdr = false;
    float min_gamma = 1.0f;
    int32_t layer_brt_rc = 0;
    bool layer_brt_dimmed = false;

    if (devId == 0u) {
        pthread_mutex_lock(&g_cb_lock);
        probe_hw_hdr_caps_locked(devId);
        scan_sdr_dimming_locked(&any_hdr, &min_gamma);
        if (g_layer_brt_mode >= 0 && g_bionic.layer_set_brightness) {
            /* Keep Display::setColorTransform composed with scale=1.0 * XCC * Vivid
             * while Layer::setBrightness handles per-layer SDR dimming. */
            (void)set_display_color_scale_locked(devId, 1.0f);
            for (int i = 0; i < HOA_MAX_LAYERS; i++) {
                if (!g_layers[i].active)
                    continue;
                float eff_gamma = is_hdr_pixel_fmt(g_layers[i].last_fmt) ? 1.0f : g_layers[i].sdr_ratio;
                float target_lin = hoa_sdr_ratio_to_linear(eff_gamma);
                if (target_lin < 0.995f)
                    layer_brt_dimmed = true;
                if (fabsf(target_lin - g_layers[i].applied_brightness) >= 0.002f) {
                    void *hwc2_layer = resolve_hwc2_layer_locked(devId, g_layers[i].layer_id);
                    if (hwc2_layer) {
                        hoa_warm_musl_tls_slot();
                        int32_t brc = g_bionic.layer_set_brightness(hwc2_layer, target_lin);
                        if (brc != 0)
                            layer_brt_rc = brc;
                        else
                            g_layers[i].applied_brightness = target_lin;
                    }
                }
            }
        } else {
            /* Display::setColorTransform (DSPP PCC) mode: dim uniformly when all layers are SDR */
            float target_ct = (!any_hdr && min_gamma < 0.998f)
                ? hoa_sdr_ratio_to_linear(min_gamma)
                : 1.0f;
            (void)set_display_color_scale_locked(devId, target_ct);
        }
        pthread_mutex_unlock(&g_cb_lock);
    }

    int32_t rc = g_be.PrepareDisplayLayers ? g_be.PrepareDisplayLayers(devId, needFlushFb) : DISPLAY_FAILURE;

    if (rc == DISPLAY_SUCCESS && devId == 0u) {
        bool need_revalidate = false;
        pthread_mutex_lock(&g_cb_lock);
        if (g_layer_brt_mode >= 0 && layer_brt_dimmed) {
            bool client_fb = (needFlushFb && *needFlushFb);
            if (layer_brt_rc != 0 || client_fb) {
                /* SDM rejected Layer::setBrightness or forced CLIENT composition
                 * (which bypasses per-layer brightness since RenderService already
                 * rendered the buffer). Switch permanently to DSPP PCC
                 * Display::setColorTransform and re-validate cleanly. */
                cmp_log3("Layer::setBrightness fallback rc=%{public}d flush=%{public}d linX1000=%{public}d",
                         layer_brt_rc, client_fb ? 1 : 0,
                         (int)(hoa_sdr_ratio_to_linear(min_gamma) * 1000.0f + 0.5f));
                g_layer_brt_mode = -1;
                reset_all_layer_brightness_locked(devId);
                if (!any_hdr && min_gamma < 0.998f)
                    (void)set_display_color_scale_locked(devId, hoa_sdr_ratio_to_linear(min_gamma));
                need_revalidate = true;
            } else if (g_layer_brt_mode == 0) {
                g_layer_brt_mode = 1;
                cmp_log3("Layer::setBrightness HW DEVICE active linX1000=%{public}d gammaX1000=%{public}d rc=%{public}d",
                         (int)(hoa_sdr_ratio_to_linear(min_gamma) * 1000.0f + 0.5f),
                         (int)(min_gamma * 1000.0f + 0.5f), layer_brt_rc);
            }
        }
        if (g_sole_hdr_active && g_sole_hdr_clone) {
            /* Ensure client_target holds the real 10-bit/FP16 HDR buffer (with exact
             * pixel stride, Dataspace, and hdrSdrRatio) if SDM forced CLIENT fallback. */
            int32_t fdup = (g_sole_hdr_fence >= 0) ? dup(g_sole_hdr_fence) : -1;
            int32_t ctrc = set_client_target_bionic_locked(devId, g_sole_hdr_clone,
                                                           g_sole_hdr_orig_fd, fdup);
            if (ctrc == DISPLAY_SUCCESS && needFlushFb && *needFlushFb)
                *needFlushFb = false;
        }
        pthread_mutex_unlock(&g_cb_lock);

        if (need_revalidate && g_be.PrepareDisplayLayers)
            rc = g_be.PrepareDisplayLayers(devId, needFlushFb);
    }
    return rc;
}

EXPORT int32_t Commit(uint32_t devId, int32_t *fence)
{
    ensure_loaded();
    uint32_t guard_lv = 0u;
    if (devId == 0u) {
        pthread_mutex_lock(&g_cb_lock);
        if (g_wake_bl_guard_frames > 0u && g_power_status == 0u && g_last_bl_level > 0u) {
            guard_lv = g_last_bl_level;
            if (!g_sole_hdr_active && !is_hdr_pixel_fmt(g_ct_last_fmt) &&
                guard_lv > HOA_HMOS7_SDR_MAX_LEVEL16)
                guard_lv = HOA_HMOS7_SDR_MAX_LEVEL16;
            (void)write_backlight_16bit_locked(guard_lv, NULL);
        }
        pthread_mutex_unlock(&g_cb_lock);
    }

    int32_t rc = g_be.Commit ? g_be.Commit(devId, fence) : DISPLAY_FAILURE;
    if (devId == 0u) {
        pthread_mutex_lock(&g_cb_lock);
        free_retired_ct_handles_locked();
        if (g_sole_hdr_fence >= 0) {
            close(g_sole_hdr_fence);
            g_sole_hdr_fence = -1;
        }
        if (g_wake_bl_guard_frames > 0u && g_power_status == 0u) {
            g_wake_bl_guard_frames--;
            uint32_t target_lv = (g_last_bl_level > 0u) ? g_last_bl_level : guard_lv;
            if (!g_sole_hdr_active && !is_hdr_pixel_fmt(g_ct_last_fmt) &&
                target_lv > HOA_HMOS7_SDR_MAX_LEVEL16)
                target_lv = HOA_HMOS7_SDR_MAX_LEVEL16;
            if (target_lv > 0u) {
                uint32_t want_hw = map_level16_to_aa545_hw(target_lv, g_bl_max_hw);
                int32_t act_hw = read_backlight_actual_locked();
                if (act_hw < 0 || (uint32_t)act_hw != want_hw) {
                    g_bl_last_hw = -1;
                    (void)write_backlight_16bit_locked(target_lv, NULL);
                    cmp_log3("wake_bl_guard clamp wantHw=%{public}d actHw=%{public}d rem=%{public}d",
                             (int)want_hw, (int)act_hw, (int)g_wake_bl_guard_frames);
                }
            }
        }
        pthread_mutex_unlock(&g_cb_lock);
    }
    return rc;
}

EXPORT int32_t CreateLayer(uint32_t devId, const LayerInfo *layerInfo, uint32_t *layerId)
{
    ensure_loaded();
    int32_t rc = g_be.CreateLayer ? g_be.CreateLayer(devId, layerInfo, layerId) : DISPLAY_FAILURE;
    if (rc == DISPLAY_SUCCESS && devId == 0u && layerId) {
        pthread_mutex_lock(&g_cb_lock);
        (void)get_layer_state_locked(*layerId, true);
        g_active_layer_count++;
        pthread_mutex_unlock(&g_cb_lock);
    }
    return rc;
}

EXPORT int32_t DestroyLayer(uint32_t devId, uint32_t layerId)
{
    ensure_loaded();
    if (devId == 0u) {
        pthread_mutex_lock(&g_cb_lock);
        for (int i = 0; i < HOA_MAX_LAYERS; i++) {
            if (g_layers[i].active && g_layers[i].layer_id == layerId) {
                for (int j = 0; j < HOA_CLIENT_TARGET_SLOTS; j++)
                    release_gb_cache_slot_locked(&g_layers[i].slot_cache[j]);
                g_layers[i].active = false;
                g_layers[i].sdr_ratio = 1.0f;
                g_layers[i].applied_brightness = 1.0f;
                break;
            }
        }
        if (g_active_layer_count > 0u)
            g_active_layer_count--;
        if (g_sole_hdr_active && g_sole_hdr_layer_id == layerId)
            clear_sole_hdr_clone_locked();
        pthread_mutex_unlock(&g_cb_lock);
    }
    return g_be.DestroyLayer ? g_be.DestroyLayer(devId, layerId) : DISPLAY_FAILURE;
}

EXPORT int32_t SetLayerAlpha(uint32_t devId, uint32_t layerId, const LayerAlpha *alpha)
{ ensure_loaded(); return g_be.SetLayerAlpha ? g_be.SetLayerAlpha(devId, layerId, alpha) : DISPLAY_FAILURE; }

EXPORT int32_t SetLayerRegion(uint32_t devId, uint32_t layerId, const IRect *rect)
{ ensure_loaded(); return g_be.SetLayerRegion ? g_be.SetLayerRegion(devId, layerId, rect) : DISPLAY_FAILURE; }

EXPORT int32_t SetLayerCrop(uint32_t devId, uint32_t layerId, const IRect *rect)
{ ensure_loaded(); return g_be.SetLayerCrop ? g_be.SetLayerCrop(devId, layerId, rect) : DISPLAY_FAILURE; }

EXPORT int32_t SetLayerZorder(uint32_t devId, uint32_t layerId, uint32_t zorder)
{ ensure_loaded(); return g_be.SetLayerZorder ? g_be.SetLayerZorder(devId, layerId, zorder) : DISPLAY_FAILURE; }

EXPORT int32_t SetLayerPreMulti(uint32_t devId, uint32_t layerId, bool preMul)
{ ensure_loaded(); return g_be.SetLayerPreMulti ? g_be.SetLayerPreMulti(devId, layerId, preMul) : DISPLAY_FAILURE; }

EXPORT int32_t SetLayerTransformMode(uint32_t devId, uint32_t layerId, uint32_t type)
{ ensure_loaded(); return g_be.SetLayerTransformMode ? g_be.SetLayerTransformMode(devId, layerId, type) : DISPLAY_FAILURE; }

EXPORT int32_t SetLayerDirtyRegion(uint32_t devId, uint32_t layerId, const ohos_vec_t *rects)
{ ensure_loaded(); return g_be.SetLayerDirtyRegion ? g_be.SetLayerDirtyRegion(devId, layerId, rects) : DISPLAY_FAILURE; }

EXPORT int32_t SetLayerVisibleRegion(uint32_t devId, uint32_t layerId, ohos_vec_t *rects)
{ ensure_loaded(); return g_be.SetLayerVisibleRegion ? g_be.SetLayerVisibleRegion(devId, layerId, rects) : DISPLAY_FAILURE; }

EXPORT int32_t SetLayerBuffer(uint32_t devId, uint32_t layerId, const BufferHandle *buffer, int32_t fence)
{
    ensure_loaded();
    if (devId == 0u && buffer) {
        if (is_hdr_pixel_fmt(buffer->format)) {
            pthread_mutex_lock(&g_cb_lock);
            if (g_active_layer_count <= 1u)
                update_sole_hdr_clone_locked(layerId, buffer, fence);
            int32_t fast_rc = set_layer_buffer_bionic_locked(devId, layerId, buffer, fence);
            pthread_mutex_unlock(&g_cb_lock);
            if (fast_rc != DISPLAY_NOT_SUPPORT)
                return fast_rc;
        } else {
            pthread_mutex_lock(&g_cb_lock);
            HoaLayerSlotState *ls_sdr = get_layer_state_locked(layerId, true);
            if (ls_sdr)
                ls_sdr->last_fmt = buffer->format;
            if (g_sole_hdr_active && g_sole_hdr_layer_id == layerId) {
                clear_sole_hdr_clone_locked();
                g_pf_display_nit = 0.0f;
                g_pf_sdr_nit = 0.0f;
                g_hdr_sdr_ratio = 1.0f;
            }
            pthread_mutex_unlock(&g_cb_lock);
        }
    }
    int32_t rc = g_be.SetLayerBuffer ? g_be.SetLayerBuffer(devId, layerId, buffer, fence) : DISPLAY_FAILURE;
    if (rc == DISPLAY_SUCCESS && devId == 0u && buffer) {
        pthread_mutex_lock(&g_cb_lock);
        probe_hw_hdr_caps_locked(devId);
        void *hwc2_layer = resolve_hwc2_layer_locked(devId, layerId);
        if (hwc2_layer && g_bionic.layer_set_dataspace) {
            HoaLayerSlotState *ls = get_layer_state_locked(layerId, true);
            int32_t ds = choose_client_dataspace(g_active_color_gamut, buffer->format);
            if (!ls || ls->last_ds != ds || ls->last_fmt != buffer->format) {
                hoa_warm_musl_tls_slot();
                int32_t ds_rc = g_bionic.layer_set_dataspace(hwc2_layer, ds);
                if (ls) {
                    ls->last_fmt = buffer->format;
                    ls->last_ds = ds;
                }
                if (g_layer_hdr_log_cnt < 8u || ds_rc != 0) {
                    g_layer_hdr_log_cnt++;
                    cmp_log3("SetLayerBuffer SDR fmt=%{public}d ds=0x%{public}x dsRc=%{public}d",
                             buffer->format, ds, ds_rc);
                }
            }
        }
        pthread_mutex_unlock(&g_cb_lock);
    }
    return rc;
}

EXPORT int32_t SetLayerCompositionType(uint32_t devId, uint32_t layerId, uint32_t type)
{ ensure_loaded(); return g_be.SetLayerCompositionType ? g_be.SetLayerCompositionType(devId, layerId, type) : DISPLAY_FAILURE; }

EXPORT int32_t SetLayerBlendType(uint32_t devId, uint32_t layerId, uint32_t type)
{ ensure_loaded(); return g_be.SetLayerBlendType ? g_be.SetLayerBlendType(devId, layerId, type) : DISPLAY_FAILURE; }

EXPORT int32_t SetLayerMaskInfo(uint32_t devId, uint32_t layerId, uint32_t maskInfo)
{ ensure_loaded(); return g_be.SetLayerMaskInfo ? g_be.SetLayerMaskInfo(devId, layerId, maskInfo) : DISPLAY_FAILURE; }

EXPORT int32_t SetLayerColor(uint32_t devId, uint32_t layerId, const LayerColor *color)
{ ensure_loaded(); return g_be.SetLayerColor ? g_be.SetLayerColor(devId, layerId, color) : DISPLAY_FAILURE; }

/* ==== 22 HarmonyOS 7 V1.1 / V1.2 / V1.3 / HDR VDI Exports ==== */

EXPORT int32_t RegSeamlessChangeCallback(SeamlessChangeCallback cb, void *data)
{
    pthread_mutex_lock(&g_cb_lock);
    g_seamless_cb = cb; g_seamless_data = data;
    pthread_mutex_unlock(&g_cb_lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplaySupportedModesExt(uint32_t devId, ohos_vec_t *modes)
{
    ensure_loaded();
    if (!modes)
        return DISPLAY_NULL_PTR;
    ohos_vec_t base = { NULL, NULL, NULL };
    int32_t rc = g_be.GetDisplaySupportedModes ? g_be.GetDisplaySupportedModes(devId, &base) : DISPLAY_FAILURE;
    if (rc != DISPLAY_SUCCESS || !base.begin) {
        if (base.begin)
            _ZdlPv(base.begin);
        return rc;
    }
    size_t n = ((const uint8_t *)base.end - (const uint8_t *)base.begin) / sizeof(DisplayModeInfo);
    DisplayModeInfoExt *ext = (DisplayModeInfoExt *)calloc(n ? n : 1, sizeof(DisplayModeInfoExt));
    if (!ext) {
        _ZdlPv(base.begin);
        return DISPLAY_NOMEM;
    }
    const DisplayModeInfo *src = (const DisplayModeInfo *)base.begin;
    for (size_t i = 0; i < n; i++) {
        ext[i].v1_0 = src[i];
        ext[i].groupId = 0;
    }
    _ZdlPv(base.begin);
    rc = ohos_vec_assign_pod(modes, ext, n, sizeof(DisplayModeInfoExt));
    free(ext);
    return rc;
}

EXPORT int32_t SetDisplayModeAsync(uint32_t devId, uint32_t modeId, ModeCallback cb, void *data)
{
    ensure_loaded();
    if (devId == 0u) {
        pthread_mutex_lock(&g_cb_lock);
        if (g_mode_cache_valid && g_cached_mode_id == modeId) {
            uint64_t cached_p = g_cached_period_ns;
            pthread_mutex_unlock(&g_cb_lock);
            if (cb)
                cb(modeId, cached_p, data);
            return DISPLAY_SUCCESS;
        }
        pthread_mutex_unlock(&g_cb_lock);
    }
    int32_t rc = g_be.SetDisplayMode ? g_be.SetDisplayMode(devId, modeId) : DISPLAY_SUCCESS;
    uint64_t period = query_active_period_ns(devId);
    if (rc == DISPLAY_SUCCESS && devId == 0u) {
        pthread_mutex_lock(&g_cb_lock);
        g_cached_mode_id = modeId;
        g_cached_period_ns = period;
        g_mode_cache_valid = true;
        pthread_mutex_unlock(&g_cb_lock);
    }
    if (cb)
        cb(modeId, period, data);
    return rc;
}

EXPORT int32_t GetDisplayVBlankPeriod(uint32_t devId, uint64_t *period)
{
    ensure_loaded();
    if (!period)
        return DISPLAY_NULL_PTR;
    if (devId == 0u) {
        pthread_mutex_lock(&g_cb_lock);
        if (g_mode_cache_valid) {
            *period = g_cached_period_ns;
            pthread_mutex_unlock(&g_cb_lock);
            return DISPLAY_SUCCESS;
        }
        pthread_mutex_unlock(&g_cb_lock);
    }
    *period = query_active_period_ns(devId);
    return DISPLAY_SUCCESS;
}

static const char *ohos_string_cstr(const ohos_string_t *s, size_t *out_len)
{
    if (!s) {
        if (out_len) *out_len = 0u;
        return "";
    }
    if ((s->s.size_tag & 1u) == 0u) {
        if (out_len) *out_len = (size_t)(s->s.size_tag >> 1);
        return s->s.data;
    }
    if (out_len) *out_len = s->l.size;
    return s->l.data ? s->l.data : "";
}

EXPORT int32_t SetLayerPerFrameParameter(uint32_t devId, uint32_t layerId,
                                         const ohos_string_t *key, const ohos_vec_t *value)
{
    (void)layerId;
    if (devId != 0u || !key || !value || !value->begin || value->end < value->begin)
        return DISPLAY_SUCCESS;
    size_t klen = 0u;
    const char *kstr = ohos_string_cstr(key, &klen);
    size_t vlen = (size_t)((const uint8_t *)value->end - (const uint8_t *)value->begin);
    if (vlen < sizeof(float))
        return DISPLAY_SUCCESS;
    float fv = 0.0f;
    memcpy(&fv, value->begin, sizeof(float));

    pthread_mutex_lock(&g_cb_lock);
    bool updated = false;
    if (klen == 13u && memcmp(kstr, "BrightnessNit", 13u) == 0) {
        if (fv >= 0.0f && fv <= 10000.0f) {
            g_pf_display_nit = fv;
            updated = true;
        }
    } else if (klen == 16u && memcmp(kstr, "SDRBrightnessNit", 16u) == 0) {
        if (fv >= 0.0f && fv <= 10000.0f) {
            g_pf_sdr_nit = fv;
            updated = true;
        }
    } else if (klen == 18u && memcmp(kstr, "SDRBrightnessRatio", 18u) == 0) {
        if (fv > 0.01f && fv <= 1.0f) {
            g_pf_sdr_ratio = fv;
            HoaLayerSlotState *ls = get_layer_state_locked(layerId, true);
            if (ls)
                ls->sdr_ratio = fv;
            updated = true;
        }
    }
    if (updated) {
        float prev_ratio = g_hdr_sdr_ratio;
        float ratio = 1.0f;
        if (g_pf_display_nit > g_pf_sdr_nit && g_pf_sdr_nit >= 1.0f) {
            ratio = g_pf_display_nit / g_pf_sdr_nit;
        } else if (g_pf_sdr_ratio > 0.05f && g_pf_sdr_ratio < 0.999f) {
            ratio = 1.0f / g_pf_sdr_ratio;
        }
        if (ratio < 1.0f) ratio = 1.0f;
        if (ratio > 4.5f) ratio = 4.5f;
        g_hdr_sdr_ratio = ratio;
        float rdiff = ratio - g_pf_last_logged_ratio;
        if (rdiff < 0.0f) rdiff = -rdiff;
        if (g_pf_last_logged_ratio < 0.0f || rdiff >= 0.05f ||
            (prev_ratio <= 1.01f && ratio > 1.01f) || (prev_ratio > 1.01f && ratio <= 1.01f)) {
            g_pf_last_logged_ratio = ratio;
            g_pf_log_cnt++;
            cmp_log3("PerFrame HDR nit=%{public}d sdrNit=%{public}d ratioX100=%{public}d",
                     (int)g_pf_display_nit, (int)g_pf_sdr_nit, (int)(ratio * 100.0f));
        }
    }
    pthread_mutex_unlock(&g_cb_lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayPerFrameParameter(uint32_t devId, const ohos_string_t *key,
                                           const ohos_vec_t *value)
{ (void)devId; (void)key; (void)value; return DISPLAY_SUCCESS; }

EXPORT int32_t GetSupportedLayerPerFrameParameterKey(ohos_vec_t *keys)
{
    if (!keys)
        return DISPLAY_NULL_PTR;
    if (keys->begin) {
        ohos_string_t *old = (ohos_string_t *)keys->begin;
        size_t old_n = (keys->end >= keys->begin)
            ? ((size_t)((const uint8_t *)keys->end - (const uint8_t *)keys->begin) / sizeof(ohos_string_t))
            : 0u;
        for (size_t i = 0; i < old_n; i++) {
            if ((old[i].s.size_tag & 1u) != 0u && old[i].l.data)
                _ZdlPv(old[i].l.data);
        }
        _ZdlPv(keys->begin);
        keys->begin = keys->end = keys->cap = NULL;
    }
    static const char *const kKeys[3] = {
        "SDRBrightnessRatio",
        "BrightnessNit",
        "SDRBrightnessNit",
    };
    ohos_string_t *arr = (ohos_string_t *)_Znwm(3u * sizeof(ohos_string_t));
    if (!arr)
        return DISPLAY_NOMEM;
    memset(arr, 0, 3u * sizeof(ohos_string_t));
    for (size_t i = 0; i < 3u; i++)
        ohos_string_assign_cstr(&arr[i], kKeys[i]);
    keys->begin = arr;
    keys->end = arr + 3u;
    keys->cap = arr + 3u;
    return DISPLAY_SUCCESS;
}

EXPORT int32_t SetDisplayOverlayResolution(uint32_t devId, uint32_t width, uint32_t height)
{ (void)devId; (void)width; (void)height; return DISPLAY_SUCCESS; }

EXPORT int32_t RegRefreshCallback(RefreshCallback cb, void *data)
{
    pthread_mutex_lock(&g_cb_lock);
    g_refresh_cb = cb; g_refresh_data = data;
    pthread_mutex_unlock(&g_cb_lock);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplaySupportedColorGamuts(uint32_t devId, ohos_vec_t *gamuts)
{
    ensure_loaded();
    if (!gamuts)
        return DISPLAY_NULL_PTR;
    pthread_mutex_lock(&g_cb_lock);
    probe_hw_hdr_caps_locked(devId);
    pthread_mutex_unlock(&g_cb_lock);

    /* BOE AA545 OnePlus 12 LTPO AMOLED: SDR + Wide P3 + BT2020/BT2100 HDR */
    int32_t g[7] = {
        COLOR_GAMUT_NATIVE,
        COLOR_GAMUT_DCI_P3,
        COLOR_GAMUT_SRGB,
        COLOR_GAMUT_DISPLAY_P3,
        HOA_COLOR_GAMUT_BT2020,
        HOA_COLOR_GAMUT_BT2100_PQ,
        HOA_COLOR_GAMUT_BT2100_HLG,
    };
    return ohos_vec_assign_pod(gamuts, g, 7, sizeof(int32_t));
}

EXPORT int32_t SetDisplayColorGamut(uint32_t devId, int32_t gamut)
{
    ensure_loaded();
    if (gamut < COLOR_GAMUT_NATIVE || gamut > HOA_COLOR_GAMUT_DISPLAY_BT2020)
        return DISPLAY_PARAM_ERR;

    pthread_mutex_lock(&g_cb_lock);
    g_active_color_gamut = gamut;
    probe_hw_hdr_caps_locked(devId);
    void *disp = resolve_hwc2_display_locked(devId);
    int32_t cm = HOA_ANDROID_CM_NATIVE;
    int32_t ri = HOA_ANDROID_RI_COLORIMETRIC;
    pick_android_color_mode(gamut, g_hw_cm_mask, &cm, &ri);
    int32_t hw_rc = 0;
    if (disp && g_bionic.set_color_mode &&
        (cm != g_applied_android_cm || ri != g_applied_android_ri)) {
        hoa_warm_musl_tls_slot();
        hw_rc = g_bionic.set_color_mode(disp, cm, ri);
        if (hw_rc == 0) {
            g_applied_android_cm = cm;
            g_applied_android_ri = ri;
            /* Force re-application of any active SDR dimming + XCC + ColorMode transform */
            g_applied_ct_scale = -1.0f;
            g_applied_ct_valid = false;
        }
    }
    pthread_mutex_unlock(&g_cb_lock);
    cmp_log3("SetDisplayColorGamut gamut=%{public}d sdm_cm=%{public}d rc=%{public}d",
             gamut, cm, hw_rc);
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetHDRCapabilityInfos(uint32_t devId, HDRCapability *info)
{
    ensure_loaded();
    if (!info)
        return DISPLAY_NULL_PTR;
    pthread_mutex_lock(&g_cb_lock);
    probe_hw_hdr_caps_locked(devId);
    float max_lum = g_hw_max_lum;
    float avg_lum = g_hw_max_avg_lum;
    float min_lum = g_hw_min_lum;
    pthread_mutex_unlock(&g_cb_lock);

    /* BOE AA545 calibrated HDR10 / HLG / HDR10+ panel luminance */
    int32_t fmts[3] = {
        HDR_FORMAT_HDR10,
        HDR_FORMAT_HLG,
        HDR_FORMAT_HDR10_PLUS,
    };
    int32_t rc = ohos_vec_assign_pod(&info->formats, fmts, 3, sizeof(int32_t));
    if (rc != DISPLAY_SUCCESS)
        return rc;
    info->formatCount = 3;
    info->maxLum = max_lum;
    info->maxAverageLum = avg_lum;
    info->minLum = min_lum;
    return DISPLAY_SUCCESS;
}

EXPORT int32_t RegDisplayVBlankIdleCallback(VBlankIdleCallback cb, void *data)
{
    pthread_mutex_lock(&g_cb_lock);
    g_vblank_idle_cb = cb; g_vblank_idle_data = data;
    pthread_mutex_unlock(&g_cb_lock);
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
    if (devId == 0u) {
        pthread_mutex_lock(&g_cb_lock);
        free_retired_ct_handles_locked();
        pthread_mutex_unlock(&g_cb_lock);
    }
    return DISPLAY_SUCCESS;
}

EXPORT int32_t ClearLayerBuffer(uint32_t devId, uint32_t layerId)
{
    if (devId == 0u) {
        pthread_mutex_lock(&g_cb_lock);
        if (g_sole_hdr_active && g_sole_hdr_layer_id == layerId)
            clear_sole_hdr_clone_locked();
        pthread_mutex_unlock(&g_cb_lock);
    }
    return DISPLAY_SUCCESS;
}

EXPORT int32_t GetDisplayIdentificationData(uint32_t devId, uint8_t *portId, ohos_vec_t *edidData)
{
    (void)devId;
    if (portId) *portId = 0;
    if (!edidData) return DISPLAY_NULL_PTR;
    uint8_t edid[128];
    memset(edid, 0, sizeof(edid));
    edid[1] = 0xFF; edid[2] = 0xFF; edid[3] = 0xFF;
    edid[4] = 0xFF; edid[5] = 0xFF; edid[6] = 0xFF;
    edid[8] = 0x09; edid[9] = 0xE5; /* BOE */
    edid[18] = 1; edid[19] = 3;
    uint8_t sum = 0;
    for (int i = 0; i < 127; i++) sum = (uint8_t)(sum + edid[i]);
    edid[127] = (uint8_t)(0u - sum);
    return ohos_vec_assign_pod(edidData, edid, sizeof(edid), 1);
}

EXPORT int32_t RegHwcEventCallback(HwcEventCallback cb, void *data)
{
    pthread_mutex_lock(&g_cb_lock);
    g_hwc_event_cb = cb; g_hwc_event_data = data;
    pthread_mutex_unlock(&g_cb_lock);
    return DISPLAY_SUCCESS;
}
