/* ADR-001-V5b open-source OpenHarmony 6.0 Display VDI ABI definitions (ARM64).
 *
 * Pure C definitions matching the verified OpenHarmony-6.0-Release / L53
 * LLVM libc++ (std::__h) 64-bit little-endian ABI and HDI Display Buffer /
 * Display Composer VDI structs, with compile-time offset assertions.
 *
 * Zero commercial bytes. All code in this directory is original open-source
 * glue for the isolated macOS ARM64 VirtIO-GPU Lab VM.
 */
#ifndef HOA_V5B_OHOS_CXX_ABI_H
#define HOA_V5B_OHOS_CXX_ABI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Resolved dynamically from OpenHarmony /system/lib64/libc++.so (std::__h). */
extern void *_Znwm(size_t n);
extern void _ZdlPv(void *p);

/* LLVM libc++ ABI v1 little-endian 64-bit std::__h::string (24 bytes).
 * Short string: byte[0] = (len << 1) (bit 0 == 0), data in byte[1..len].
 * Long string:  cap_and_flag (bit 0 == 1), size, data pointer.
 */
typedef union {
    struct {
        uint8_t size_tag;
        char data[23];
    } s;
    struct {
        size_t cap_tag;
        size_t size;
        char *data;
    } l;
} ohos_string_t;

_Static_assert(sizeof(ohos_string_t) == 24, "ohos_string_t must be 24B");

static inline void ohos_string_assign_cstr(ohos_string_t *dst, const char *src)
{
    if (!dst) return;
    if (!src) src = "";
    size_t len = strlen(src);
    /* Free any existing long buffer before overwriting. */
    if ((dst->s.size_tag & 1u) != 0 && dst->l.data != NULL) {
        _ZdlPv(dst->l.data);
        dst->l.data = NULL;
    }
    memset(dst, 0, sizeof(*dst));
    if (len <= 22) {
        dst->s.size_tag = (uint8_t)(len << 1);
        if (len > 0) memcpy(dst->s.data, src, len);
        dst->s.data[len] = '\0';
    } else {
        size_t cap = (len + 16u) & ~15u;
        char *buf = (char *)_Znwm(cap);
        if (!buf) return;
        memcpy(buf, src, len);
        buf[len] = '\0';
        dst->l.cap_tag = cap | 1u;
        dst->l.size = len;
        dst->l.data = buf;
    }
}

/* LLVM libc++ ABI v1 std::__h::vector<T> (24 bytes): {begin, end, cap}. */
typedef struct {
    void *begin;
    void *end;
    void *cap;
} ohos_vec_t;

_Static_assert(sizeof(ohos_vec_t) == 24, "ohos_vec_t must be 24B");

static inline void ohos_vec_clear_pod(ohos_vec_t *v)
{
    if (!v) return;
    v->end = v->begin;
}

static inline int ohos_vec_assign_pod(ohos_vec_t *v, const void *items,
                                      size_t count, size_t elem_size)
{
    if (!v) return -4;
    if (v->begin != NULL) {
        _ZdlPv(v->begin);
        v->begin = v->end = v->cap = NULL;
    }
    if (count == 0) return 0;
    size_t bytes = count * elem_size;
    void *buf = _Znwm(bytes);
    if (!buf) return -6;
    if (items) memcpy(buf, items, bytes);
    else memset(buf, 0, bytes);
    v->begin = buf;
    v->end = (uint8_t *)buf + bytes;
    v->cap = (uint8_t *)buf + bytes;
    return 0;
}

/* LLVM libc++ std::__h::vector<bool> (24 bytes): {storage, size_bits, cap_words}. */
typedef struct {
    uint64_t *begin;
    size_t size_bits;
    size_t cap_words;
} ohos_bitvec_t;

_Static_assert(sizeof(ohos_bitvec_t) == 24, "ohos_bitvec_t must be 24B");

/* OpenHarmony base/buffer_handle.h (verified offsets vs L53 binaries). */
typedef struct {
    int32_t fd;
    int32_t width;
    int32_t stride;
    int32_t height;
    int32_t size;
    int32_t format;
    uint64_t usage;
    void *virAddr;
    uint64_t phyAddr;
    uint32_t reserveFds;
    uint32_t reserveInts;
    int32_t reserve[0];
} BufferHandle;

_Static_assert(offsetof(BufferHandle, format) == 0x14, "BufferHandle.format");
_Static_assert(offsetof(BufferHandle, usage) == 0x18, "BufferHandle.usage");
_Static_assert(offsetof(BufferHandle, virAddr) == 0x20, "BufferHandle.virAddr");
_Static_assert(offsetof(BufferHandle, reserveFds) == 0x30, "BufferHandle.reserveFds");
_Static_assert(offsetof(BufferHandle, reserveInts) == 0x34, "BufferHandle.reserveInts");
_Static_assert(sizeof(BufferHandle) == 0x38, "BufferHandle size");

/* ohos.hdi.display.buffer.v1_0.AllocInfo / VerifyAllocInfo */
typedef struct {
    uint32_t width;
    uint32_t height;
    uint64_t usage;
    uint32_t format;
    uint32_t expectedSize;
} AllocInfo;

_Static_assert(sizeof(AllocInfo) == 24, "AllocInfo size");

typedef struct {
    uint32_t width;
    uint32_t height;
    uint64_t usage;
    uint32_t format;
} VerifyAllocInfo;

/* ohos.hdi.display.buffer.v1_2.ImagePlane / ImageLayout */
typedef struct {
    uint32_t offset;
    uint32_t hStride;
    uint32_t vStride;
} ImagePlane;

_Static_assert(sizeof(ImagePlane) == 12, "ImagePlane size");

typedef struct {
    uint32_t pixelFormat;
    uint32_t _pad0;
    ohos_vec_t planes; /* std::__h::vector<ImagePlane> */
} ImageLayout;

_Static_assert(sizeof(ImageLayout) == 32, "ImageLayout size");

/* Display Composer V1_0 / V1_1 / V1_2 / V1_3 types */
enum {
    DISPLAY_SUCCESS = 0,
    DISPLAY_FAILURE = -1,
    DISPLAY_FD_ERR = -2,
    DISPLAY_PARAM_ERR = -3,
    DISPLAY_NULL_PTR = -4,
    DISPLAY_NOT_SUPPORT = -5,
    DISPLAY_NOMEM = -6,
    DISPLAY_SYS_BUSY = -7,
    DISPLAY_NOT_PERM = -8
};

enum {
    PIXEL_FMT_RGB_565 = 3,
    PIXEL_FMT_RGBX_8888 = 11,
    PIXEL_FMT_RGBA_8888 = 12,
    PIXEL_FMT_RGB_888 = 13,
    PIXEL_FMT_BGR_565 = 14,
    PIXEL_FMT_BGRX_8888 = 19,
    PIXEL_FMT_BGRA_8888 = 20,
    PIXEL_FMT_YCBCR_420_SP = 24,
    PIXEL_FMT_YCRCB_420_SP = 25,
    PIXEL_FMT_YCBCR_420_P = 28,
    PIXEL_FMT_YCRCB_420_P = 29,
    PIXEL_FMT_RGBA_1010102 = 34
};

enum {
    DISP_INTF_HDMI = 0,
    DISP_INTF_LCD = 1,
    DISP_INTF_MIPI = 9,
    DISP_INTF_PANEL = 10
};

enum {
    POWER_STATUS_ON = 0,
    POWER_STATUS_STANDBY = 1,
    POWER_STATUS_SUSPEND = 2,
    POWER_STATUS_OFF = 3
};

enum {
    COMPOSITION_CLIENT = 0,
    COMPOSITION_DEVICE = 1
};

enum {
    COLOR_GAMUT_NATIVE = 0,
    COLOR_GAMUT_STANDARD_BT601 = 1,
    COLOR_GAMUT_STANDARD_BT709 = 2,
    COLOR_GAMUT_DCI_P3 = 3,
    COLOR_GAMUT_SRGB = 4,
    COLOR_GAMUT_ADOBE_RGB = 5,
    COLOR_GAMUT_DISPLAY_P3 = 6
};

enum {
    HDR_FORMAT_NOT_SUPPORT = 0,
    HDR_FORMAT_DOLBY_VISION = 1,
    HDR_FORMAT_HDR10 = 2,
    HDR_FORMAT_HLG = 3,
    HDR_FORMAT_HDR10_PLUS = 4,
    HDR_FORMAT_HDR_VIVID = 5
};

typedef struct {
    ohos_string_t name;
    uint32_t propId;
    uint32_t _pad0;
    uint64_t value;
} PropertyObject;

_Static_assert(sizeof(PropertyObject) == 40, "PropertyObject size");

typedef struct {
    ohos_string_t name;          /* +0x00 */
    int32_t type;                /* +0x18 */
    uint32_t phyWidth;           /* +0x1c */
    uint32_t phyHeight;          /* +0x20 */
    uint32_t supportLayers;      /* +0x24 */
    uint32_t virtualDispCount;   /* +0x28 */
    uint8_t supportWriteBack;    /* +0x2c */
    uint8_t _pad0[3];
    uint32_t propertyCount;      /* +0x30 */
    uint32_t _pad1;
    ohos_vec_t props;            /* +0x38 */
} DisplayCapability;

_Static_assert(offsetof(DisplayCapability, type) == 0x18, "DisplayCapability.type");
_Static_assert(offsetof(DisplayCapability, phyWidth) == 0x1c, "DisplayCapability.phyWidth");
_Static_assert(offsetof(DisplayCapability, propertyCount) == 0x30, "DisplayCapability.propertyCount");
_Static_assert(offsetof(DisplayCapability, props) == 0x38, "DisplayCapability.props");
_Static_assert(sizeof(DisplayCapability) == 0x50, "DisplayCapability size");

typedef struct {
    int32_t width;
    int32_t height;
    uint32_t freshRate;
    int32_t id;
} DisplayModeInfo;

_Static_assert(sizeof(DisplayModeInfo) == 16, "DisplayModeInfo size");

typedef struct {
    DisplayModeInfo v1_0;
    uint32_t groupId;
} DisplayModeInfoExt;

_Static_assert(sizeof(DisplayModeInfoExt) == 20, "DisplayModeInfoExt size");

typedef struct {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} IRect;

typedef struct {
    int32_t width;
    int32_t height;
    int32_t type;
    int32_t bpp;
    int32_t pixFormat;
} LayerInfo;

typedef struct {
    uint8_t enGlobalAlpha;
    uint8_t enPixelAlpha;
    uint8_t alpha0;
    uint8_t alpha1;
    uint8_t gAlpha;
} LayerAlpha;

typedef struct {
    uint8_t r;
    uint8_t g;
    uint8_t b;
    uint8_t a;
} LayerColor;

typedef struct {
    uint32_t formatCount;
    uint32_t _pad0;
    ohos_vec_t formats;
    float maxLum;
    float maxAverageLum;
    float minLum;
    uint32_t _pad1;
} HDRCapability;

_Static_assert(sizeof(HDRCapability) == 48, "HDRCapability size");

typedef struct {
    uint32_t isLowLatency;
    uint32_t sliceHeight;
    uint32_t sliceNum;
    uint32_t imageDimension;
    int32_t reserve;
} PresentParam;

typedef void (*HotPlugCallback)(uint32_t devId, bool connected, void *data);
typedef void (*VBlankCallback)(unsigned int sequence, uint64_t ns, void *data);
typedef void (*RefreshCallback)(uint32_t devId, void *data);
typedef void (*VBlankIdleCallback)(uint32_t devId, uint64_t ns, void *data);
typedef void (*SeamlessChangeCallback)(uint32_t devId, void *data);
typedef void (*ModeCallback)(uint32_t modeId, uint64_t vBlankPeriod, void *data);
typedef void (*HwcEventCallback)(uint32_t devId, uint32_t eventId,
                                 const ohos_vec_t *eventData, void *data);

#endif /* HOA_V5B_OHOS_CXX_ABI_H */
