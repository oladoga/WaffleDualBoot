/* ADR-002 Phase 3 — Commercial HarmonyOS 6 (ALN-AL00) Adreno 750 EGL/GLES Bridge
 * (/chip_prod/lib64/hybris/libhvgr_v200.so -> RO bind onto /vendor/lib64/passthrough/libhvgr_v200.so).
 *
 * Commercial ALN-AL00 /system/lib64/libEGL.so & libGLESv3.so load
 * /vendor/lib64/passthrough/libhvgr_v200.so (via libEGL_impl.so & libGLESv{1,2,3}_impl.so
 * symlinks) and resolve EGL + GLES 3.2 entrypoints via dlsym() + eglGetProcAddress().
 *
 * This thin open-source bridge:
 *   1. Ensures SM8650 Adreno 750 + Halium 16 libhybris environment defaults exist even
 *      in commercial processes spawned with sanitized environments (appspawn/render_service).
 *   2. Loads our verified Oniro libhybris Adreno 750 libraries with RTLD_NOW | RTLD_LOCAL
 *      (/chip_prod/lib64/hybris/libEGL_hybris.z.so & libGLESv2_hybris.z.so) so there is
 *      zero global symbol collision with HarmonyOS /system/lib64/libEGL.so & libGLESv3.so.
 *   3. Exports all 59 EGL entrypoints expected by ALN-AL00 EglWrapperLoader and resolves
 *      all GLES 2.0/3.0/3.1/3.2 + KHR/EXT/OES/QCOM extension entrypoints directly through
 *      Adreno 750 hardware acceleration (zero software rendering, zero commercial bytes).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define EXPORT __attribute__((visibility("default")))

typedef int32_t  EGLint;
typedef uint32_t EGLBoolean;
typedef uint32_t EGLenum;
typedef void    *EGLDisplay;
typedef void    *EGLConfig;
typedef void    *EGLSurface;
typedef void    *EGLContext;
typedef void    *EGLClientBuffer;
typedef void    *EGLImage;
typedef void    *EGLImageKHR;
typedef void    *EGLSync;
typedef void    *EGLSyncKHR;
typedef intptr_t EGLAttrib;
typedef uint64_t EGLTimeKHR;
typedef int64_t  EGLnsecsANDROID;
typedef void   (*__eglMustCastToProperFunctionPointerType)(void);

#define EGL_FALSE                0
#define EGL_TRUE                 1
#define EGL_DEFAULT_DISPLAY      ((void *)0)
#define EGL_NO_DISPLAY           ((EGLDisplay)0)
#define EGL_NO_CONTEXT           ((EGLContext)0)
#define EGL_NO_SURFACE           ((EGLSurface)0)
#define EGL_NO_IMAGE             ((EGLImage)0)
#define EGL_NO_SYNC              ((EGLSync)0)
#define EGL_NONE                 0x3038
#define EGL_NOT_INITIALIZED      0x3001
#define EGL_PLATFORM_OHOS_KHR    0x34E0

#define HYBRIS_DIR "/chip_prod/lib64/hybris"
#define HYBRIS_LINKER_DIR_DEFAULT HYBRIS_DIR "/linker"
#define HYBRIS_EGL_PATH   HYBRIS_DIR "/libEGL.z.so"
#define HYBRIS_GLES2_PATH HYBRIS_DIR "/libGLESv2.z.so"
#define HYBRIS_GLES1_PATH HYBRIS_DIR "/libGLESv1_CM.z.so"

typedef int (*hilog_print_fn)(int type, int level, unsigned int domain,
                              const char *tag, const char *fmt, ...);

static hilog_print_fn hoa_resolve_hilog(void)
{
    static hilog_print_fn s_hilog = NULL;
    static int s_probed = 0;
    if (!s_probed) {
        s_probed = 1;
        s_hilog = (hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");
        if (!s_hilog) {
            void *hl = dlopen("libhilog.so", RTLD_LAZY | RTLD_LOCAL);
            if (!hl)
                hl = dlopen("/system/lib64/chipset-pub-sdk/libhilog.so", RTLD_LAZY | RTLD_LOCAL);
            if (!hl)
                hl = dlopen("/system/lib64/libhilog.so", RTLD_LAZY | RTLD_LOCAL);
            if (hl)
                s_hilog = (hilog_print_fn)dlsym(hl, "HiLogPrint");
        }
    }
    return s_hilog;
}

static void hmos6_egl_log(const char *fmt, ...)
{
    hilog_print_fn s_hilog = hoa_resolve_hilog();
    if (!s_hilog)
        return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    s_hilog(3 /*LOG_CORE*/, 4 /*LOG_INFO*/, 0xD001400u, "HOA_HMOS6_EGL", "%{public}s", buf);
}

static void hmos6_ensure_hybris_env(void)
{
    setenv("LIBEGL", "/android/vendor/lib64/egl/libEGL_adreno.so", 0);
    setenv("LIBGLESV2", "/android/vendor/lib64/egl/libGLESv2_adreno.so", 0);
    setenv("LIBGLESV1", "/android/vendor/lib64/egl/libGLESv1_CM_adreno.so", 0);
    setenv("HYBRIS_LIBGLESV2", HYBRIS_GLES2_PATH, 0);
    setenv("HYBRIS_LIBGLESV1", HYBRIS_GLES1_PATH, 0);
    setenv("HYBRIS_EGLPLATFORM", "ohos", 0);
    setenv("HYBRIS_EGLPLATFORM_DIR", HYBRIS_DIR, 0);
    setenv("HYBRIS_LINKER_DIR", HYBRIS_LINKER_DIR_DEFAULT, 0);
    setenv("HYBRIS_GRALLOC_VERSION", "4", 0);
    setenv("HYBRIS_LD_LIBRARY_PATH",
           "/android/vendor/lib64:/android/vendor/lib64/egl:/android/vendor/lib64/hw:"
           "/android/system/lib64:/android/odm/lib64:"
           "/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64:"
           "/apex/com.android.runtime/lib64/bionic",
           0);
}

__attribute__((constructor))
static void hmos6_egl_ctor(void)
{
    hmos6_ensure_hybris_env();
}

static pthread_once_t g_init_once = PTHREAD_ONCE_INIT;
static void *g_egl_lib = NULL;
static void *g_gles2_lib = NULL;
static void *g_gles1_lib = NULL;
static volatile int g_cl_active = 0;
static volatile int g_headless_adreno_egl = 0;

/* Headless direct Adreno EGL/GLES state for active OpenCL compute daemons
 * (e.g. video_processing_service ImageMetadataGen): bypasses libEGL.z.so /
 * libeglplatform_ohos.z.so / libgralloc.z.so completely and talks straight to
 * Adreno libEGL_adreno.so + libGLESv2_adreno.so via the single vendor-ns
 * libhybris-common.z.so instance. */
typedef struct hoa_oh_bh_s {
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
} hoa_oh_bh_t;

typedef struct hoa_native_handle_s {
    int version;
    int numFds;
    int numInts;
    int data[];
} hoa_native_handle_t;

typedef struct hoa_ahb_desc_s {
    uint32_t width;
    uint32_t height;
    uint32_t layers;
    uint32_t format;
    uint64_t usage;
    uint32_t stride;
    uint32_t rfu0;
    uint64_t rfu1;
} hoa_ahb_desc_t;

typedef struct hoa_ahb_s hoa_ahb_t;

#define EGL_NATIVE_BUFFER_ANDROID 0x3140u
#define EGL_NATIVE_BUFFER_OHOS    0x34E1u
#define EGL_EXTENSIONS            0x3055
#define HOA_AHB_METHOD_CLONE      3

static void *g_hl_egl_lib = NULL;
static void *g_hl_gles2_lib = NULL;
static void *(*g_hl_android_dlopen)(const char *, int) = NULL;
static void *(*g_hl_android_dlsym)(void *, const char *) = NULL;
static void (*g_hl_real_glGetIntegerv)(uint32_t, int32_t *) = NULL;
static int   (*g_hl_ahb_create)(const hoa_ahb_desc_t *, const hoa_native_handle_t *, int32_t, hoa_ahb_t **) = NULL;
static void  (*g_hl_ahb_release)(hoa_ahb_t *) = NULL;
static void *(*g_hl_ahb_to_gb)(hoa_ahb_t *) = NULL;
static void *(*g_hl_gb_get_nb)(const void *) = NULL;
static const hoa_oh_bh_t *(*g_hl_get_bh_from_nw)(void *) = NULL;

/* Commercial HMOS 7 VPE LoadGlProgramFromBinaryS0 passes a single stack GLint
 * (8 bytes below the ARM64 stack canary) to glGetIntegerv(GL_PROGRAM_BINARY_FORMATS)
 * assuming Maleoon's 1 binary format; Adreno 750 returns multiple formats and
 * overflows VPE's stack canary (SIGABRT). Clamp to 1 format and safely reject
 * precompiled Huawei Maleoon GL shader binaries so VPE compiles its real GLSL
 * compute shaders natively on Adreno 750. */
#define HOA_GL_NUM_PROGRAM_BINARY_FORMATS 0x87FEu
#define HOA_GL_PROGRAM_BINARY_FORMATS     0x87FFu

static void hoa_hl_glGetIntegerv(uint32_t pname, int32_t *data)
{
    if (!data)
        return;
    if (pname == HOA_GL_NUM_PROGRAM_BINARY_FORMATS) {
        *data = 1;
        return;
    }
    if (pname == HOA_GL_PROGRAM_BINARY_FORMATS) {
        int32_t safe_fmts[32];
        memset(safe_fmts, 0, sizeof(safe_fmts));
        if (g_hl_real_glGetIntegerv)
            g_hl_real_glGetIntegerv(pname, safe_fmts);
        *data = safe_fmts[0];
        return;
    }
    if (g_hl_real_glGetIntegerv)
        g_hl_real_glGetIntegerv(pname, data);
}

static void hoa_hl_glProgramBinary(uint32_t program, uint32_t binaryFormat,
                                   const void *binary, int32_t length)
{
    (void)program;
    (void)binaryFormat;
    (void)binary;
    (void)length;
    static uint32_t s_pb_logs = 0;
    if (s_pb_logs < 4u) {
        s_pb_logs++;
        hmos6_egl_log("hl glProgramBinary skipped foreign shader binary len=%d -> GLSL fallback",
                      length);
    }
}

#define HOA_HL_MAX_IMGS 64
typedef struct {
    EGLImageKHR img;
    hoa_ahb_t  *ahb;
} hoa_hl_img_t;
static pthread_mutex_t g_hl_img_lock = PTHREAD_MUTEX_INITIALIZER;
static hoa_hl_img_t    g_hl_imgs[HOA_HL_MAX_IMGS];
static uint32_t        g_hl_img_log_cnt = 0;

/* ARM64 CFI-safe tail-call trampoline table for direct Bionic GLES/EGL pointers
 * returned via eglGetProcAddress() in headless OpenCL+EGL compute processes. */
#if defined(__aarch64__)
#define HOA_MAX_GL_TRAMPS 1024u

__attribute__((visibility("hidden"), aligned(4096)))
void *g_gl_tramp_targets[HOA_MAX_GL_TRAMPS];

extern const uint8_t hoa_gl_tramp_table[] __attribute__((visibility("hidden")));

__asm__(
    ".section .text.hoa_gl_tramp, \"ax\", @progbits\n"
    ".balign 16\n"
    ".globl hoa_gl_tramp_table\n"
    ".hidden hoa_gl_tramp_table\n"
    ".type hoa_gl_tramp_table, %function\n"
    "hoa_gl_tramp_table:\n"
    ".set hoa_gl_i, 0\n"
    ".rept 1024\n"
    "    hint #38\n"
    "    adrp x16, g_gl_tramp_targets + (hoa_gl_i * 8)\n"
    "    ldr  x16, [x16, :lo12:(g_gl_tramp_targets + (hoa_gl_i * 8))]\n"
    "    br   x16\n"
    ".set hoa_gl_i, hoa_gl_i + 1\n"
    ".endr\n"
    ".size hoa_gl_tramp_table, . - hoa_gl_tramp_table\n"
    ".previous\n"
);

static pthread_mutex_t g_gl_tramp_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t        g_gl_tramp_cnt = 0;

static __eglMustCastToProperFunctionPointerType wrap_gl_trampoline(void *real_fn)
{
    if (!real_fn)
        return NULL;
    uint32_t n = __atomic_load_n(&g_gl_tramp_cnt, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0; i < n; i++) {
        if (__atomic_load_n(&g_gl_tramp_targets[i], __ATOMIC_RELAXED) == real_fn)
            return (__eglMustCastToProperFunctionPointerType)(uintptr_t)(hoa_gl_tramp_table + (size_t)i * 16u);
    }
    pthread_mutex_lock(&g_gl_tramp_lock);
    n = g_gl_tramp_cnt;
    for (uint32_t i = 0; i < n; i++) {
        if (g_gl_tramp_targets[i] == real_fn) {
            pthread_mutex_unlock(&g_gl_tramp_lock);
            return (__eglMustCastToProperFunctionPointerType)(uintptr_t)(hoa_gl_tramp_table + (size_t)i * 16u);
        }
    }
    if (n >= HOA_MAX_GL_TRAMPS) {
        pthread_mutex_unlock(&g_gl_tramp_lock);
        return (__eglMustCastToProperFunctionPointerType)real_fn;
    }
    __atomic_store_n(&g_gl_tramp_targets[n], real_fn, __ATOMIC_RELEASE);
    __atomic_store_n(&g_gl_tramp_cnt, n + 1u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_gl_tramp_lock);
    return (__eglMustCastToProperFunctionPointerType)(uintptr_t)(hoa_gl_tramp_table + (size_t)n * 16u);
}
#else
static __eglMustCastToProperFunctionPointerType wrap_gl_trampoline(void *real_fn)
{
    return (__eglMustCastToProperFunctionPointerType)real_fn;
}
#endif

static void hoa_warm_musl_tls(void)
{
    void *volatile p = calloc(1, 32);
    if (p)
        free(p);
}

static uint32_t hoa_hl_ohos_fmt_to_hal(int32_t ohos_fmt)
{
    switch (ohos_fmt) {
    case 3:  return 4;      /* RGB_565 */
    case 11: return 2;      /* RGBX_8888 */
    case 12: return 1;      /* RGBA_8888 */
    case 13: return 3;      /* RGB_888 */
    case 20: return 5;      /* BGRA_8888 */
    case 21: return 0x14;   /* YCbCr_422_I */
    case 22: return 0x10;   /* YCbCr_422_SP */
    case 23: return 0x11;   /* YCrCb_420_SP */
    case 24: return 0x23;   /* YCbCr_420_888 */
    case 25: return 0x11;   /* YCrCb_420_SP */
    case 34: return 0x2b;   /* RGBA_1010102 */
    case 35: return 0x36;   /* YCBCR_P010 */
    case 36: return 0x36;   /* YCBCR_P010 */
    case 38: return 0x21;   /* BLOB */
    case 39: return 0x16;   /* RGBA_FP16 */
    default: return 0x22;   /* IMPLEMENTATION_DEFINED */
    }
}

static uint32_t hoa_hl_bh_pixel_stride(const hoa_oh_bh_t *bh)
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
    uint32_t bpp = (bh->format == 39) ? 8u
                 : (bh->format == 3 || bh->format == 21 || bh->format == 22 ||
                    bh->format == 35 || bh->format == 36) ? 2u
                 : (bh->format == 13) ? 3u
                 : (bh->format == 23 || bh->format == 24 || bh->format == 25 || bh->format == 38) ? 1u
                 : 4u;
    if (bh->stride > 0) {
        uint32_t s = (uint32_t)bh->stride;
        if (bpp > 1u && s >= w * bpp && (s % bpp) == 0u)
            return s / bpp;
        if (s >= w)
            return s;
    }
    return w;
}

static uint64_t hoa_hl_ohos_usage_to_hal(uint64_t ohos_usage, uint32_t hal_fmt)
{
    bool is_yuv = (hal_fmt == 0x10 || hal_fmt == 0x11 || hal_fmt == 0x14 ||
                   hal_fmt == 0x23 || hal_fmt == 0x36);
    uint64_t u = 0x100ULL; /* GPU_TEXTURE */
    if (ohos_usage & (1ULL << 0)) u |= 0x3ULL;
    if (ohos_usage & (1ULL << 1)) u |= 0x30ULL;
    if ((ohos_usage & (1ULL << 8)) && !is_yuv) u |= 0x200ULL;
    if (ohos_usage & (1ULL << 9)) u |= 0x100ULL;
    if (ohos_usage & (1ULL << 10)) u |= 0x800ULL;
    return u;
}

static struct {
    EGLDisplay (*eglGetDisplay)(void *);
    EGLDisplay (*eglGetPlatformDisplay)(EGLenum, void *, const EGLAttrib *);
    EGLDisplay (*eglGetPlatformDisplayEXT)(EGLenum, void *, const EGLint *);
    EGLBoolean (*eglInitialize)(EGLDisplay, EGLint *, EGLint *);
    EGLBoolean (*eglTerminate)(EGLDisplay);
    EGLint     (*eglGetError)(void);
    const char *(*eglQueryString)(EGLDisplay, EGLint);
    EGLBoolean (*eglGetConfigs)(EGLDisplay, EGLConfig *, EGLint, EGLint *);
    EGLBoolean (*eglChooseConfig)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
    EGLBoolean (*eglGetConfigAttrib)(EGLDisplay, EGLConfig, EGLint, EGLint *);
    EGLSurface (*eglCreateWindowSurface)(EGLDisplay, EGLConfig, void *, const EGLint *);
    EGLSurface (*eglCreatePlatformWindowSurface)(EGLDisplay, EGLConfig, void *, const EGLAttrib *);
    EGLSurface (*eglCreatePbufferSurface)(EGLDisplay, EGLConfig, const EGLint *);
    EGLSurface (*eglCreatePixmapSurface)(EGLDisplay, EGLConfig, void *, const EGLint *);
    EGLSurface (*eglCreatePlatformPixmapSurface)(EGLDisplay, EGLConfig, void *, const EGLAttrib *);
    EGLSurface (*eglCreatePbufferFromClientBuffer)(EGLDisplay, EGLenum, EGLClientBuffer, EGLConfig, const EGLint *);
    EGLBoolean (*eglDestroySurface)(EGLDisplay, EGLSurface);
    EGLBoolean (*eglQuerySurface)(EGLDisplay, EGLSurface, EGLint, EGLint *);
    EGLBoolean (*eglBindAPI)(EGLenum);
    EGLenum    (*eglQueryAPI)(void);
    EGLBoolean (*eglWaitClient)(void);
    EGLBoolean (*eglReleaseThread)(void);
    EGLBoolean (*eglSurfaceAttrib)(EGLDisplay, EGLSurface, EGLint, EGLint);
    EGLBoolean (*eglBindTexImage)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*eglReleaseTexImage)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*eglSwapInterval)(EGLDisplay, EGLint);
    EGLContext (*eglCreateContext)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
    EGLBoolean (*eglDestroyContext)(EGLDisplay, EGLContext);
    EGLBoolean (*eglMakeCurrent)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
    EGLContext (*eglGetCurrentContext)(void);
    EGLSurface (*eglGetCurrentSurface)(EGLint);
    EGLDisplay (*eglGetCurrentDisplay)(void);
    EGLBoolean (*eglQueryContext)(EGLDisplay, EGLContext, EGLint, EGLint *);
    EGLBoolean (*eglWaitGL)(void);
    EGLBoolean (*eglWaitNative)(EGLint);
    EGLBoolean (*eglCopyBuffers)(EGLDisplay, EGLSurface, void *);
    EGLBoolean (*eglSwapBuffers)(EGLDisplay, EGLSurface);
    EGLBoolean (*eglSwapBuffersWithDamageKHR)(EGLDisplay, EGLSurface, const EGLint *, EGLint);
    EGLBoolean (*eglSwapBuffersWithDamageEXT)(EGLDisplay, EGLSurface, const EGLint *, EGLint);
    EGLBoolean (*eglSetDamageRegionKHR)(EGLDisplay, EGLSurface, EGLint *, EGLint);
    EGLBoolean (*eglPresentationTimeANDROID)(EGLDisplay, EGLSurface, EGLnsecsANDROID);
    void       (*eglSetBlobCacheFuncsANDROID)(EGLDisplay, void *, void *);
    EGLClientBuffer (*eglGetNativeClientBufferANDROID)(const void *);
    EGLImageKHR (*eglCreateImageKHR)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLint *);
    EGLImage   (*eglCreateImage)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLAttrib *);
    EGLBoolean (*eglDestroyImageKHR)(EGLDisplay, EGLImageKHR);
    EGLBoolean (*eglDestroyImage)(EGLDisplay, EGLImage);
    EGLSyncKHR (*eglCreateSyncKHR)(EGLDisplay, EGLenum, const EGLint *);
    EGLSync    (*eglCreateSync)(EGLDisplay, EGLenum, const EGLAttrib *);
    EGLBoolean (*eglDestroySyncKHR)(EGLDisplay, EGLSyncKHR);
    EGLBoolean (*eglDestroySync)(EGLDisplay, EGLSync);
    EGLint     (*eglClientWaitSyncKHR)(EGLDisplay, EGLSyncKHR, EGLint, EGLTimeKHR);
    EGLint     (*eglClientWaitSync)(EGLDisplay, EGLSync, EGLint, EGLTimeKHR);
    EGLint     (*eglWaitSyncKHR)(EGLDisplay, EGLSyncKHR, EGLint);
    EGLBoolean (*eglWaitSync)(EGLDisplay, EGLSync, EGLint);
    EGLBoolean (*eglGetSyncAttribKHR)(EGLDisplay, EGLSyncKHR, EGLint, EGLint *);
    EGLBoolean (*eglGetSyncAttrib)(EGLDisplay, EGLSync, EGLint, EGLAttrib *);
    EGLint     (*eglDupNativeFenceFDANDROID)(EGLDisplay, EGLSyncKHR);
    __eglMustCastToProperFunctionPointerType (*eglGetProcAddress)(const char *);
} g_fn;

static void *resolve_egl_sym(const char *name)
{
    void *p = g_egl_lib ? dlsym(g_egl_lib, name) : NULL;
    if (!p && g_fn.eglGetProcAddress)
        p = (void *)g_fn.eglGetProcAddress(name);
    return p;
}

typedef struct {
    char name[256];
} hoa_dl_namespace_t;

/* Detect whether this process is an application (uid >= 10000) or already uses
 * Vulkan (`vulkan.hvgr_v200.so` in the musl `passthrough` namespace, e.g.
 * `com.huawei.hmos.camera`, `render_service`, `Browser`).
 *
 * CRITICAL SINGLE-BIONIC-LINKER INVARIANT:
 *   `vulkan.hvgr_v200.so` (`passthrough` ns) loads `libhybris-common.z.so` +
 *   `linker/libq.z.so` into the `passthrough` namespace via plain `dlopen()`.
 *   If `libhvgr_v200.so` (also in `passthrough` ns!) unconditionally calls
 *   `dlopen_ns("vendor", "libhybris-common.z.so")` when switching to Front
 *   Camera / Portrait (`libRealTimeFilter.so` -> `libimage_effect_impl.so` ->
 *   `libEGL.so` + `libvideoprocessingengine.z.so`), musl loads a SECOND copy
 *   of `libhybris-common.z.so` + `libq.z.so` into the SAME process, colliding
 *   on `libq.z.so`'s `mprotect(PROT_READ)` Bionic linker globals and crashing
 *   worker threads with `SIGSEGV (si_code=2 SEGV_ACCERR)`. */
static bool hoa_is_vulkan_or_app_proc(void)
{
    if (getuid() >= 10000u)
        return true;
    void *vk = dlopen("/vendor/lib64/passthrough/vulkan.hvgr_v200.so", RTLD_NOLOAD | RTLD_LAZY);
    if (vk) {
        dlclose(vk);
        return true;
    }
    vk = dlopen(HYBRIS_DIR "/vulkan.hvgr_v200.so", RTLD_NOLOAD | RTLD_LAZY);
    if (vk) {
        dlclose(vk);
        return true;
    }
    return false;
}

/* Lock onto whichever musl namespace ALREADY holds `libhybris-common.z.so`
 * (checking our own `passthrough` namespace FIRST, then `vendor` second).
 * If neither namespace has loaded it yet, only use `vendor` for headless
 * system OpenCL daemons (e.g. `video_processing_service`, uid < 10000, no
 * Vulkan); all UI apps and Vulkan processes load in their own `passthrough`
 * namespace so EGL, GLES, OpenCL, and Vulkan share ONE single `libq.z.so`. */
static int g_hybris_ns_mode = 0; /* 0 = undecided, 1 = own (passthrough), 2 = vendor */
static pthread_mutex_t g_hybris_ns_lock = PTHREAD_MUTEX_INITIALIZER;

static void *hoa_dlopen_in_vendor_ns(const char *path, int flags)
{
    typedef int (*dlns_get_fn)(const char *, hoa_dl_namespace_t *);
    typedef void *(*dlopen_ns_fn)(hoa_dl_namespace_t *, const char *, int);
    dlns_get_fn p_get = (dlns_get_fn)dlsym(RTLD_DEFAULT, "dlns_get");
    dlopen_ns_fn p_open = (dlopen_ns_fn)dlsym(RTLD_DEFAULT, "dlopen_ns");

    const char *slash = path ? strrchr(path, '/') : NULL;
    const char *soname = (slash && slash[1] != '\0') ? (slash + 1) : path;

    hoa_dl_namespace_t vns;
    memset(&vns, 0, sizeof(vns));
    bool has_vns = (p_get && p_open && p_get("vendor", &vns) == 0);

    pthread_mutex_lock(&g_hybris_ns_lock);
    if (g_hybris_ns_mode == 0) {
        void *own_hc = dlopen("libhybris-common.z.so", RTLD_NOLOAD | RTLD_LAZY);
        if (!own_hc)
            own_hc = dlopen(HYBRIS_DIR "/libhybris-common.z.so", RTLD_NOLOAD | RTLD_LAZY);
        if (own_hc) {
            dlclose(own_hc);
            g_hybris_ns_mode = 1;
        } else if (has_vns) {
            void *vnd_hc = p_open(&vns, "libhybris-common.z.so", RTLD_NOLOAD | RTLD_LAZY);
            if (!vnd_hc)
                vnd_hc = p_open(&vns, HYBRIS_DIR "/libhybris-common.z.so", RTLD_NOLOAD | RTLD_LAZY);
            if (vnd_hc) {
                dlclose(vnd_hc);
                g_hybris_ns_mode = 2;
            }
        }
        if (g_hybris_ns_mode == 0) {
            g_hybris_ns_mode = (!hoa_is_vulkan_or_app_proc() && has_vns) ? 2 : 1;
        }
    }
    int mode = g_hybris_ns_mode;
    pthread_mutex_unlock(&g_hybris_ns_lock);

    if (mode == 2 && has_vns) {
        if (soname && soname != path) {
            void *h = p_open(&vns, soname, flags);
            if (h)
                return h;
        }
        void *h = p_open(&vns, path, flags);
        if (h)
            return h;
    }
    if (soname && soname != path) {
        void *h = dlopen(soname, flags);
        if (h)
            return h;
    }
    return dlopen(path, flags);
}

static void *resolve_hl_egl_sym(const char *name)
{
    void *p = (g_hl_egl_lib && g_hl_android_dlsym) ? g_hl_android_dlsym(g_hl_egl_lib, name) : NULL;
    if (!p && g_fn.eglGetProcAddress)
        p = (void *)g_fn.eglGetProcAddress(name);
    return p;
}

static void hoa_silence_bionic_liblog(void *hc)
{
    if (!hc)
        return;
    void *(*adlopen)(const char *, int) = (void *(*)(const char *, int))dlsym(hc, "android_dlopen");
    void *(*adlsym)(void *, const char *) = (void *(*)(void *, const char *))dlsym(hc, "android_dlsym");
    if (!adlopen || !adlsym)
        return;
    void *liblog = adlopen("/android/system/lib64/liblog.so", RTLD_LAZY);
    if (!liblog)
        return;
    int32_t (*set_min_prio)(int32_t) = (int32_t (*)(int32_t))adlsym(
        liblog, "__android_log_set_minimum_priority");
    if (set_min_prio)
        (void)set_min_prio(8 /* ANDROID_LOG_SILENT */);
}

static void init_headless_adreno_egl(void)
{
    hmos6_ensure_hybris_env();
    hoa_warm_musl_tls();

    void *hc = hoa_dlopen_in_vendor_ns(HYBRIS_DIR "/libhybris-common.z.so", RTLD_NOW | RTLD_GLOBAL);
    if (!hc) {
        hmos6_egl_log("headless EGL: dlopen libhybris-common failed: %s", dlerror() ?: "unknown");
        return;
    }
    hoa_silence_bionic_liblog(hc);
    *(void **)&g_hl_android_dlopen = dlsym(hc, "android_dlopen");
    *(void **)&g_hl_android_dlsym  = dlsym(hc, "android_dlsym");
    if (!g_hl_android_dlopen || !g_hl_android_dlsym) {
        hmos6_egl_log("headless EGL: missing android_dlopen/android_dlsym");
        return;
    }

    g_hl_egl_lib = g_hl_android_dlopen("/android/vendor/lib64/egl/libEGL_adreno.so", RTLD_NOW);
    if (!g_hl_egl_lib) {
        hmos6_egl_log("headless EGL: android_dlopen libEGL_adreno.so failed");
        return;
    }
    g_hl_gles2_lib = g_hl_android_dlopen("/android/vendor/lib64/egl/libGLESv2_adreno.so", RTLD_NOW);
    if (g_hl_gles2_lib)
        *(void **)&g_hl_real_glGetIntegerv = g_hl_android_dlsym(g_hl_gles2_lib, "glGetIntegerv");

    void *anw = g_hl_android_dlopen("/android/system/lib64/libnativewindow.so", RTLD_LAZY);
    if (anw) {
        *(void **)&g_hl_ahb_create  = g_hl_android_dlsym(anw, "AHardwareBuffer_createFromHandle");
        *(void **)&g_hl_ahb_release = g_hl_android_dlsym(anw, "AHardwareBuffer_release");
        *(void **)&g_hl_ahb_to_gb   = g_hl_android_dlsym(
            anw, "_ZN7android32AHardwareBuffer_to_GraphicBufferEP15AHardwareBuffer");
    }
    void *libui = g_hl_android_dlopen("/android/system/lib64/libui.so", RTLD_LAZY);
    if (libui) {
        *(void **)&g_hl_gb_get_nb = g_hl_android_dlsym(
            libui, "_ZNK7android13GraphicBuffer15getNativeBufferEv");
    }

    *(void **)&g_hl_get_bh_from_nw = dlsym(RTLD_DEFAULT, "GetBufferHandleFromNative");
    if (!g_hl_get_bh_from_nw) {
        static const char *const kNwPaths[] = {
            "/system/lib64/platformsdk/libnative_window.so",
            "libnative_window.so",
            "/system/lib64/libnative_window.so",
            NULL,
        };
        for (int i = 0; kNwPaths[i] && !g_hl_get_bh_from_nw; i++) {
            void *nw = dlopen(kNwPaths[i], RTLD_LAZY | RTLD_LOCAL);
            if (nw)
                *(void **)&g_hl_get_bh_from_nw = dlsym(nw, "GetBufferHandleFromNative");
        }
    }

    *(void **)&g_fn.eglGetProcAddress = g_hl_android_dlsym(g_hl_egl_lib, "eglGetProcAddress");

#define LOAD_HL(s) *(void **)&g_fn.s = resolve_hl_egl_sym(#s)
    LOAD_HL(eglGetDisplay);
    LOAD_HL(eglGetPlatformDisplay);
    LOAD_HL(eglGetPlatformDisplayEXT);
    LOAD_HL(eglInitialize);
    LOAD_HL(eglTerminate);
    LOAD_HL(eglGetError);
    LOAD_HL(eglQueryString);
    LOAD_HL(eglGetConfigs);
    LOAD_HL(eglChooseConfig);
    LOAD_HL(eglGetConfigAttrib);
    LOAD_HL(eglCreateWindowSurface);
    LOAD_HL(eglCreatePlatformWindowSurface);
    LOAD_HL(eglCreatePbufferSurface);
    LOAD_HL(eglCreatePixmapSurface);
    LOAD_HL(eglCreatePlatformPixmapSurface);
    LOAD_HL(eglCreatePbufferFromClientBuffer);
    LOAD_HL(eglDestroySurface);
    LOAD_HL(eglQuerySurface);
    LOAD_HL(eglBindAPI);
    LOAD_HL(eglQueryAPI);
    LOAD_HL(eglWaitClient);
    LOAD_HL(eglReleaseThread);
    LOAD_HL(eglSurfaceAttrib);
    LOAD_HL(eglBindTexImage);
    LOAD_HL(eglReleaseTexImage);
    LOAD_HL(eglSwapInterval);
    LOAD_HL(eglCreateContext);
    LOAD_HL(eglDestroyContext);
    LOAD_HL(eglMakeCurrent);
    LOAD_HL(eglGetCurrentContext);
    LOAD_HL(eglGetCurrentSurface);
    LOAD_HL(eglGetCurrentDisplay);
    LOAD_HL(eglQueryContext);
    LOAD_HL(eglWaitGL);
    LOAD_HL(eglWaitNative);
    LOAD_HL(eglCopyBuffers);
    LOAD_HL(eglSwapBuffers);
    LOAD_HL(eglSwapBuffersWithDamageKHR);
    LOAD_HL(eglSwapBuffersWithDamageEXT);
    LOAD_HL(eglSetDamageRegionKHR);
    LOAD_HL(eglPresentationTimeANDROID);
    LOAD_HL(eglSetBlobCacheFuncsANDROID);
    LOAD_HL(eglGetNativeClientBufferANDROID);
    LOAD_HL(eglCreateImageKHR);
    LOAD_HL(eglCreateImage);
    LOAD_HL(eglDestroyImageKHR);
    LOAD_HL(eglDestroyImage);
    LOAD_HL(eglCreateSyncKHR);
    LOAD_HL(eglCreateSync);
    LOAD_HL(eglDestroySyncKHR);
    LOAD_HL(eglDestroySync);
    LOAD_HL(eglClientWaitSyncKHR);
    LOAD_HL(eglClientWaitSync);
    LOAD_HL(eglWaitSyncKHR);
    LOAD_HL(eglWaitSync);
    LOAD_HL(eglGetSyncAttribKHR);
    LOAD_HL(eglGetSyncAttrib);
    LOAD_HL(eglDupNativeFenceFDANDROID);
#undef LOAD_HL

    g_headless_adreno_egl = 1;
    hmos6_egl_log("Adreno 750 headless direct EGL ready: egl=%d gles2=%d getDisp=%d img=%d ahb=%d nb=%d bh=%d",
                  g_hl_egl_lib != NULL, g_hl_gles2_lib != NULL,
                  g_fn.eglGetDisplay != NULL, g_fn.eglCreateImageKHR != NULL,
                  g_hl_ahb_create != NULL, g_hl_gb_get_nb != NULL,
                  g_hl_get_bh_from_nw != NULL);
}

static EGLImageKHR hoa_headless_create_egl_image_ohos(
    EGLDisplay dpy, EGLContext ctx, EGLClientBuffer buffer, const EGLint *attrib_list)
{
    (void)ctx;
    if (!g_fn.eglCreateImageKHR || !g_hl_get_bh_from_nw || !g_hl_ahb_create || !buffer)
        return EGL_NO_IMAGE;

    const hoa_oh_bh_t *bh = g_hl_get_bh_from_nw((void *)buffer);
    if (!bh || bh->fd < 0) {
        hmos6_egl_log("headless eglCreateImageKHR: bad OHBufferHandle");
        return EGL_NO_IMAGE;
    }

    const int kPtrSlots = 4;
    int numFds  = 1 + (int)bh->reserveFds;
    int numInts = ((int)bh->reserveInts > kPtrSlots) ? ((int)bh->reserveInts - kPtrSlots) : 0;
    if (numFds <= 0 || numFds > 32 || numInts < 0 || numInts > 256)
        return EGL_NO_IMAGE;

    size_t nh_bytes = sizeof(hoa_native_handle_t) + (size_t)(numFds + numInts) * sizeof(int);
    hoa_native_handle_t *raw = (hoa_native_handle_t *)calloc(1, nh_bytes);
    if (!raw)
        return EGL_NO_IMAGE;
    raw->version = (int)sizeof(hoa_native_handle_t);
    raw->numFds  = numFds;
    raw->numInts = numInts;
    raw->data[0] = bh->fd;
    for (int i = 0; i < (int)bh->reserveFds; i++)
        raw->data[1 + i] = bh->reserve[i];
    for (int i = 0; i < numInts; i++)
        raw->data[numFds + i] = bh->reserve[bh->reserveFds + i];

    hoa_ahb_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.width  = (uint32_t)(bh->width > 0 ? bh->width : 1);
    desc.height = (uint32_t)(bh->height > 0 ? bh->height : 1);
    desc.layers = 1u;
    desc.format = hoa_hl_ohos_fmt_to_hal(bh->format);
    desc.stride = hoa_hl_bh_pixel_stride(bh);
    uint32_t orig_fmt = desc.format;
    uint64_t orig_usage = hoa_hl_ohos_usage_to_hal(bh->usage, orig_fmt);

    hoa_ahb_t *ahb = NULL;
    int rc = -1;
    const uint64_t usage_ladder[] = {
        orig_usage, 0xb22ULL, 0x322ULL, 0x22ULL, 0x302ULL, 0xb02ULL,
        0xb33ULL, 0x333ULL, 0x10b22ULL, 0x20b22ULL, 0x40b22ULL,
        0x100ULL, 0x133ULL, 0x33ULL
    };
    for (size_t i = 0; i < sizeof(usage_ladder) / sizeof(usage_ladder[0]); i++) {
        desc.format = orig_fmt;
        desc.usage  = usage_ladder[i];
        rc = g_hl_ahb_create(&desc, raw, HOA_AHB_METHOD_CLONE, &ahb);
        if (rc == 0 && ahb)
            break;
    }
    if ((rc != 0 || !ahb) && orig_fmt != 0x22u) {
        desc.format = 0x22u;
        desc.usage  = 0x100ULL;
        rc = g_hl_ahb_create(&desc, raw, HOA_AHB_METHOD_CLONE, &ahb);
    }
    free(raw);
    if (rc != 0 || !ahb) {
        hmos6_egl_log("headless eglCreateImageKHR: AHB wrap fail rc=%d %ux%u st=%u ofmt=%d hfmt=0x%x",
                      rc, desc.width, desc.height, desc.stride, bh->format, orig_fmt);
        return EGL_NO_IMAGE;
    }

    EGLClientBuffer anwb = NULL;
    if (g_fn.eglGetNativeClientBufferANDROID)
        anwb = g_fn.eglGetNativeClientBufferANDROID(ahb);
    if (!anwb && g_hl_gb_get_nb) {
        void *gb = g_hl_ahb_to_gb ? g_hl_ahb_to_gb(ahb) : (void *)ahb;
        if (gb)
            anwb = (EGLClientBuffer)g_hl_gb_get_nb(gb);
    }
    if (!anwb) {
        if (g_hl_ahb_release)
            g_hl_ahb_release(ahb);
        hmos6_egl_log("headless eglCreateImageKHR: failed to get ANativeWindowBuffer");
        return EGL_NO_IMAGE;
    }

    EGLImageKHR img = g_fn.eglCreateImageKHR(
        dpy, EGL_NO_CONTEXT, EGL_NATIVE_BUFFER_ANDROID, anwb, attrib_list);
    if (img == EGL_NO_IMAGE) {
        EGLint err = g_fn.eglGetError ? g_fn.eglGetError() : 0;
        if (g_hl_ahb_release)
            g_hl_ahb_release(ahb);
        hmos6_egl_log("headless eglCreateImageKHR: Adreno fail err=0x%x %ux%u st=%u ofmt=%d hfmt=0x%x",
                      err, desc.width, desc.height, desc.stride, bh->format, orig_fmt);
        return EGL_NO_IMAGE;
    }

    pthread_mutex_lock(&g_hl_img_lock);
    for (int i = 0; i < HOA_HL_MAX_IMGS; i++) {
        if (!g_hl_imgs[i].img) {
            g_hl_imgs[i].img = img;
            g_hl_imgs[i].ahb = ahb;
            break;
        }
    }
    if (g_hl_img_log_cnt < 4u) {
        g_hl_img_log_cnt++;
        hmos6_egl_log("headless eglCreateImageKHR ok %ux%u st=%u ofmt=%d hfmt=0x%x",
                      desc.width, desc.height, desc.stride, bh->format, orig_fmt);
    }
    pthread_mutex_unlock(&g_hl_img_lock);
    return img;
}

static void init_hybris_egl_once(void)
{
    /* Only bypass libEGL.z.so / libeglplatform_ohos.z.so in pure headless
     * OpenCL compute daemons (e.g. video_processing_service, uid < 10000,
     * no Vulkan). UI apps such as com.huawei.hmos.camera use XComponent /
     * ImageEffect (OHOS NativeWindow* eglCreateWindowSurface) alongside VPE
     * OpenCL, so they MUST keep the full windowed OHOS libEGL.z.so stack. */
    if ((g_cl_active || getenv("HOA_OPENCL_ACTIVE") != NULL) && !hoa_is_vulkan_or_app_proc()) {
        init_headless_adreno_egl();
        return;
    }
    hmos6_ensure_hybris_env();
    hoa_warm_musl_tls();

    void *hc = hoa_dlopen_in_vendor_ns(HYBRIS_DIR "/libhybris-common.z.so", RTLD_NOW | RTLD_GLOBAL);
    hoa_silence_bionic_liblog(hc);
    g_egl_lib = hoa_dlopen_in_vendor_ns(HYBRIS_EGL_PATH, RTLD_NOW | RTLD_LOCAL);
    if (!g_egl_lib) {
        hmos6_egl_log("dlopen(%s) failed: %s", HYBRIS_EGL_PATH, dlerror() ?: "unknown");
        return;
    }
    g_gles2_lib = hoa_dlopen_in_vendor_ns(HYBRIS_GLES2_PATH, RTLD_NOW | RTLD_LOCAL);
    if (!g_gles2_lib) {
        hmos6_egl_log("dlopen(%s) failed: %s", HYBRIS_GLES2_PATH, dlerror() ?: "unknown");
    }
    g_gles1_lib = hoa_dlopen_in_vendor_ns(HYBRIS_GLES1_PATH, RTLD_LAZY | RTLD_LOCAL);

    *(void **)&g_fn.eglGetProcAddress = dlsym(g_egl_lib, "eglGetProcAddress");

#define LOAD_SYM(s) *(void **)&g_fn.s = resolve_egl_sym(#s)
    LOAD_SYM(eglGetDisplay);
    LOAD_SYM(eglGetPlatformDisplay);
    LOAD_SYM(eglGetPlatformDisplayEXT);
    LOAD_SYM(eglInitialize);
    LOAD_SYM(eglTerminate);
    LOAD_SYM(eglGetError);
    LOAD_SYM(eglQueryString);
    LOAD_SYM(eglGetConfigs);
    LOAD_SYM(eglChooseConfig);
    LOAD_SYM(eglGetConfigAttrib);
    LOAD_SYM(eglCreateWindowSurface);
    LOAD_SYM(eglCreatePlatformWindowSurface);
    LOAD_SYM(eglCreatePbufferSurface);
    LOAD_SYM(eglCreatePixmapSurface);
    LOAD_SYM(eglCreatePlatformPixmapSurface);
    LOAD_SYM(eglCreatePbufferFromClientBuffer);
    LOAD_SYM(eglDestroySurface);
    LOAD_SYM(eglQuerySurface);
    LOAD_SYM(eglBindAPI);
    LOAD_SYM(eglQueryAPI);
    LOAD_SYM(eglWaitClient);
    LOAD_SYM(eglReleaseThread);
    LOAD_SYM(eglSurfaceAttrib);
    LOAD_SYM(eglBindTexImage);
    LOAD_SYM(eglReleaseTexImage);
    LOAD_SYM(eglSwapInterval);
    LOAD_SYM(eglCreateContext);
    LOAD_SYM(eglDestroyContext);
    LOAD_SYM(eglMakeCurrent);
    LOAD_SYM(eglGetCurrentContext);
    LOAD_SYM(eglGetCurrentSurface);
    LOAD_SYM(eglGetCurrentDisplay);
    LOAD_SYM(eglQueryContext);
    LOAD_SYM(eglWaitGL);
    LOAD_SYM(eglWaitNative);
    LOAD_SYM(eglCopyBuffers);
    LOAD_SYM(eglSwapBuffers);
    LOAD_SYM(eglSwapBuffersWithDamageKHR);
    LOAD_SYM(eglSwapBuffersWithDamageEXT);
    LOAD_SYM(eglSetDamageRegionKHR);
    LOAD_SYM(eglPresentationTimeANDROID);
    LOAD_SYM(eglSetBlobCacheFuncsANDROID);
    LOAD_SYM(eglGetNativeClientBufferANDROID);
    LOAD_SYM(eglCreateImageKHR);
    LOAD_SYM(eglCreateImage);
    LOAD_SYM(eglDestroyImageKHR);
    LOAD_SYM(eglDestroyImage);
    LOAD_SYM(eglCreateSyncKHR);
    LOAD_SYM(eglCreateSync);
    LOAD_SYM(eglDestroySyncKHR);
    LOAD_SYM(eglDestroySync);
    LOAD_SYM(eglClientWaitSyncKHR);
    LOAD_SYM(eglClientWaitSync);
    LOAD_SYM(eglWaitSyncKHR);
    LOAD_SYM(eglWaitSync);
    LOAD_SYM(eglGetSyncAttribKHR);
    LOAD_SYM(eglGetSyncAttrib);
    LOAD_SYM(eglDupNativeFenceFDANDROID);
#undef LOAD_SYM

    if (!g_hl_real_glGetIntegerv && g_gles2_lib)
        *(void **)&g_hl_real_glGetIntegerv = dlsym(g_gles2_lib, "glGetIntegerv");
    if (!g_hl_real_glGetIntegerv && g_fn.eglGetProcAddress)
        *(void **)&g_hl_real_glGetIntegerv = (void *)g_fn.eglGetProcAddress("glGetIntegerv");

    hmos6_egl_log("Adreno 750 hybris EGL bridge ready: egl=%d gles2=%d getDisp=%d ns=%d",
                  g_egl_lib != NULL, g_gles2_lib != NULL, g_fn.eglGetDisplay != NULL,
                  g_hybris_ns_mode);
}

static pthread_key_t  g_tls_warm_key;
static pthread_once_t g_tls_key_once = PTHREAD_ONCE_INIT;
static int            g_tls_key_ok = 0;

static void init_tls_warm_key_once(void)
{
    if (pthread_key_create(&g_tls_warm_key, NULL) == 0)
        g_tls_key_ok = 1;
}

static inline void ensure_thread_tls_warm(void)
{
    pthread_once(&g_tls_key_once, init_tls_warm_key_once);
    if (g_tls_key_ok) {
        if (pthread_getspecific(g_tls_warm_key) == NULL) {
            hoa_warm_musl_tls();
            (void)pthread_setspecific(g_tls_warm_key, (const void *)1);
        }
    } else {
        hoa_warm_musl_tls();
    }
}

static inline void ensure_loaded(void)
{
    ensure_thread_tls_warm();
    pthread_once(&g_init_once, init_hybris_egl_once);
}

static EGLint *attribs_to_ints(const EGLAttrib *in, EGLint *stack_buf, size_t stack_cap)
{
    if (!in)
        return NULL;
    size_t n = 0;
    while (in[n] != EGL_NONE && n < 254) {
        n += 2;
    }
    EGLint *out = (n + 1 <= stack_cap) ? stack_buf : (EGLint *)malloc((n + 1) * sizeof(EGLint));
    if (!out)
        return NULL;
    for (size_t i = 0; i < n; i++)
        out[i] = (EGLint)in[i];
    out[n] = EGL_NONE;
    return out;
}

/* ---- 59 Exported EGL Entrypoints (exact Commercial ALN-AL00 EglWrapperLoader ABI) ---- */

EXPORT EGLDisplay eglGetDisplay(void *display_id)
{
    ensure_loaded();
    return g_fn.eglGetDisplay ? g_fn.eglGetDisplay(display_id) : EGL_NO_DISPLAY;
}

EXPORT EGLDisplay eglGetPlatformDisplay(EGLenum platform, void *native_display,
                                        const EGLAttrib *attrib_list)
{
    ensure_loaded();
    EGLDisplay dpy = EGL_NO_DISPLAY;
    if (g_fn.eglGetPlatformDisplay)
        dpy = g_fn.eglGetPlatformDisplay(platform, native_display, attrib_list);
    if (dpy == EGL_NO_DISPLAY && platform == EGL_PLATFORM_OHOS_KHR && g_fn.eglGetDisplay)
        dpy = g_fn.eglGetDisplay(native_display ? native_display : EGL_DEFAULT_DISPLAY);
    return dpy;
}

EXPORT EGLDisplay eglGetPlatformDisplayEXT(EGLenum platform, void *native_display,
                                           const EGLint *attrib_list)
{
    ensure_loaded();
    EGLDisplay dpy = EGL_NO_DISPLAY;
    if (g_fn.eglGetPlatformDisplayEXT)
        dpy = g_fn.eglGetPlatformDisplayEXT(platform, native_display, attrib_list);
    if (dpy == EGL_NO_DISPLAY && platform == EGL_PLATFORM_OHOS_KHR && g_fn.eglGetDisplay)
        dpy = g_fn.eglGetDisplay(native_display ? native_display : EGL_DEFAULT_DISPLAY);
    return dpy;
}

EXPORT EGLBoolean eglInitialize(EGLDisplay dpy, EGLint *major, EGLint *minor)
{
    ensure_loaded();
    return g_fn.eglInitialize ? g_fn.eglInitialize(dpy, major, minor) : EGL_FALSE;
}

EXPORT EGLBoolean eglTerminate(EGLDisplay dpy)
{
    ensure_loaded();
    return g_fn.eglTerminate ? g_fn.eglTerminate(dpy) : EGL_FALSE;
}

EXPORT EGLint eglGetError(void)
{
    ensure_loaded();
    return g_fn.eglGetError ? g_fn.eglGetError() : EGL_NOT_INITIALIZED;
}

EXPORT const char *eglQueryString(EGLDisplay dpy, EGLint name)
{
    ensure_loaded();
    const char *s = g_fn.eglQueryString ? g_fn.eglQueryString(dpy, name) : "";
    if (g_headless_adreno_egl && name == EGL_EXTENSIONS && s && !strstr(s, "EGL_OHOS_image_native_buffer")) {
        static char s_ext_buf[4096];
        if (s_ext_buf[0] == '\0')
            snprintf(s_ext_buf, sizeof(s_ext_buf), "EGL_OHOS_image_native_buffer %s", s);
        return s_ext_buf;
    }
    return s;
}

EXPORT EGLBoolean eglGetConfigs(EGLDisplay dpy, EGLConfig *configs,
                                EGLint config_size, EGLint *num_config)
{
    ensure_loaded();
    return g_fn.eglGetConfigs ? g_fn.eglGetConfigs(dpy, configs, config_size, num_config) : EGL_FALSE;
}

EXPORT EGLBoolean eglChooseConfig(EGLDisplay dpy, const EGLint *attrib_list,
                                  EGLConfig *configs, EGLint config_size, EGLint *num_config)
{
    ensure_loaded();
    return g_fn.eglChooseConfig
               ? g_fn.eglChooseConfig(dpy, attrib_list, configs, config_size, num_config)
               : EGL_FALSE;
}

EXPORT EGLBoolean eglGetConfigAttrib(EGLDisplay dpy, EGLConfig config,
                                     EGLint attribute, EGLint *value)
{
    ensure_loaded();
    return g_fn.eglGetConfigAttrib ? g_fn.eglGetConfigAttrib(dpy, config, attribute, value) : EGL_FALSE;
}

EXPORT EGLSurface eglCreateWindowSurface(EGLDisplay dpy, EGLConfig config,
                                         void *win, const EGLint *attrib_list)
{
    ensure_loaded();
    return g_fn.eglCreateWindowSurface
               ? g_fn.eglCreateWindowSurface(dpy, config, win, attrib_list)
               : EGL_NO_SURFACE;
}

EXPORT EGLSurface eglCreatePlatformWindowSurface(EGLDisplay dpy, EGLConfig config,
                                                 void *native_window, const EGLAttrib *attrib_list)
{
    ensure_loaded();
    if (g_fn.eglCreatePlatformWindowSurface)
        return g_fn.eglCreatePlatformWindowSurface(dpy, config, native_window, attrib_list);
    if (!g_fn.eglCreateWindowSurface)
        return EGL_NO_SURFACE;
    EGLint sbuf[64];
    EGLint *ints = attribs_to_ints(attrib_list, sbuf, 64);
    EGLSurface surf = g_fn.eglCreateWindowSurface(dpy, config, native_window, ints);
    if (ints && ints != sbuf)
        free(ints);
    return surf;
}

EXPORT EGLSurface eglCreatePbufferSurface(EGLDisplay dpy, EGLConfig config,
                                          const EGLint *attrib_list)
{
    ensure_loaded();
    return g_fn.eglCreatePbufferSurface
               ? g_fn.eglCreatePbufferSurface(dpy, config, attrib_list)
               : EGL_NO_SURFACE;
}

EXPORT EGLSurface eglCreatePixmapSurface(EGLDisplay dpy, EGLConfig config,
                                         void *pixmap, const EGLint *attrib_list)
{
    ensure_loaded();
    return g_fn.eglCreatePixmapSurface
               ? g_fn.eglCreatePixmapSurface(dpy, config, pixmap, attrib_list)
               : EGL_NO_SURFACE;
}

EXPORT EGLSurface eglCreatePlatformPixmapSurface(EGLDisplay dpy, EGLConfig config,
                                                 void *native_pixmap, const EGLAttrib *attrib_list)
{
    ensure_loaded();
    if (g_fn.eglCreatePlatformPixmapSurface)
        return g_fn.eglCreatePlatformPixmapSurface(dpy, config, native_pixmap, attrib_list);
    if (!g_fn.eglCreatePixmapSurface)
        return EGL_NO_SURFACE;
    EGLint sbuf[64];
    EGLint *ints = attribs_to_ints(attrib_list, sbuf, 64);
    EGLSurface surf = g_fn.eglCreatePixmapSurface(dpy, config, native_pixmap, ints);
    if (ints && ints != sbuf)
        free(ints);
    return surf;
}

EXPORT EGLSurface eglCreatePbufferFromClientBuffer(EGLDisplay dpy, EGLenum buftype,
                                                   EGLClientBuffer buffer, EGLConfig config,
                                                   const EGLint *attrib_list)
{
    ensure_loaded();
    return g_fn.eglCreatePbufferFromClientBuffer
               ? g_fn.eglCreatePbufferFromClientBuffer(dpy, buftype, buffer, config, attrib_list)
               : EGL_NO_SURFACE;
}

EXPORT EGLBoolean eglDestroySurface(EGLDisplay dpy, EGLSurface surface)
{
    ensure_loaded();
    return g_fn.eglDestroySurface ? g_fn.eglDestroySurface(dpy, surface) : EGL_FALSE;
}

EXPORT EGLBoolean eglQuerySurface(EGLDisplay dpy, EGLSurface surface,
                                  EGLint attribute, EGLint *value)
{
    ensure_loaded();
    return g_fn.eglQuerySurface ? g_fn.eglQuerySurface(dpy, surface, attribute, value) : EGL_FALSE;
}

EXPORT EGLBoolean eglBindAPI(EGLenum api)
{
    ensure_loaded();
    return g_fn.eglBindAPI ? g_fn.eglBindAPI(api) : EGL_FALSE;
}

EXPORT EGLenum eglQueryAPI(void)
{
    ensure_loaded();
    return g_fn.eglQueryAPI ? g_fn.eglQueryAPI() : EGL_NONE;
}

EXPORT EGLBoolean eglWaitClient(void)
{
    ensure_loaded();
    return g_fn.eglWaitClient ? g_fn.eglWaitClient() : EGL_FALSE;
}

EXPORT EGLBoolean eglReleaseThread(void)
{
    ensure_loaded();
    return g_fn.eglReleaseThread ? g_fn.eglReleaseThread() : EGL_FALSE;
}

EXPORT EGLBoolean eglSurfaceAttrib(EGLDisplay dpy, EGLSurface surface,
                                   EGLint attribute, EGLint value)
{
    ensure_loaded();
    return g_fn.eglSurfaceAttrib ? g_fn.eglSurfaceAttrib(dpy, surface, attribute, value) : EGL_FALSE;
}

EXPORT EGLBoolean eglBindTexImage(EGLDisplay dpy, EGLSurface surface, EGLint buffer)
{
    ensure_loaded();
    return g_fn.eglBindTexImage ? g_fn.eglBindTexImage(dpy, surface, buffer) : EGL_FALSE;
}

EXPORT EGLBoolean eglReleaseTexImage(EGLDisplay dpy, EGLSurface surface, EGLint buffer)
{
    ensure_loaded();
    return g_fn.eglReleaseTexImage ? g_fn.eglReleaseTexImage(dpy, surface, buffer) : EGL_FALSE;
}

EXPORT EGLBoolean eglSwapInterval(EGLDisplay dpy, EGLint interval)
{
    ensure_loaded();
    return g_fn.eglSwapInterval ? g_fn.eglSwapInterval(dpy, interval) : EGL_FALSE;
}

EXPORT EGLContext eglCreateContext(EGLDisplay dpy, EGLConfig config,
                                   EGLContext share_context, const EGLint *attrib_list)
{
    ensure_loaded();
    return g_fn.eglCreateContext
               ? g_fn.eglCreateContext(dpy, config, share_context, attrib_list)
               : EGL_NO_CONTEXT;
}

EXPORT EGLBoolean eglDestroyContext(EGLDisplay dpy, EGLContext ctx)
{
    ensure_loaded();
    return g_fn.eglDestroyContext ? g_fn.eglDestroyContext(dpy, ctx) : EGL_FALSE;
}

EXPORT EGLBoolean eglMakeCurrent(EGLDisplay dpy, EGLSurface draw,
                                 EGLSurface read, EGLContext ctx)
{
    ensure_loaded();
    return g_fn.eglMakeCurrent ? g_fn.eglMakeCurrent(dpy, draw, read, ctx) : EGL_FALSE;
}

EXPORT EGLContext eglGetCurrentContext(void)
{
    ensure_loaded();
    return g_fn.eglGetCurrentContext ? g_fn.eglGetCurrentContext() : EGL_NO_CONTEXT;
}

EXPORT EGLSurface eglGetCurrentSurface(EGLint readdraw)
{
    ensure_loaded();
    return g_fn.eglGetCurrentSurface ? g_fn.eglGetCurrentSurface(readdraw) : EGL_NO_SURFACE;
}

EXPORT EGLDisplay eglGetCurrentDisplay(void)
{
    ensure_loaded();
    return g_fn.eglGetCurrentDisplay ? g_fn.eglGetCurrentDisplay() : EGL_NO_DISPLAY;
}

EXPORT EGLBoolean eglQueryContext(EGLDisplay dpy, EGLContext ctx,
                                  EGLint attribute, EGLint *value)
{
    ensure_loaded();
    return g_fn.eglQueryContext ? g_fn.eglQueryContext(dpy, ctx, attribute, value) : EGL_FALSE;
}

EXPORT EGLBoolean eglWaitGL(void)
{
    ensure_loaded();
    return g_fn.eglWaitGL ? g_fn.eglWaitGL() : EGL_FALSE;
}

EXPORT EGLBoolean eglWaitNative(EGLint engine)
{
    ensure_loaded();
    return g_fn.eglWaitNative ? g_fn.eglWaitNative(engine) : EGL_FALSE;
}

EXPORT EGLBoolean eglCopyBuffers(EGLDisplay dpy, EGLSurface surface, void *target)
{
    ensure_loaded();
    return g_fn.eglCopyBuffers ? g_fn.eglCopyBuffers(dpy, surface, target) : EGL_FALSE;
}

EXPORT EGLBoolean eglSwapBuffers(EGLDisplay dpy, EGLSurface surface)
{
    ensure_loaded();
    return g_fn.eglSwapBuffers ? g_fn.eglSwapBuffers(dpy, surface) : EGL_FALSE;
}

EXPORT EGLBoolean eglSwapBuffersWithDamageKHR(EGLDisplay dpy, EGLSurface surface,
                                              const EGLint *rects, EGLint n_rects)
{
    ensure_loaded();
    /* Oniro libEGL.z.so wraps swap damage under eglSwapBuffersWithDamageEXT
     * (_my_eglSwapBuffersWithDamageEXT -> ws_prepareSwap + Android eglSwapBuffers
     * + ws_finishSwap) and does NOT intercept the KHR alias. Prefer the libhybris
     * EXT entrypoint so damage swaps always run through libhybris rather than
     * bypassing ws_prepareSwap/ws_finishSwap into raw Adreno EGL. */
    if (g_fn.eglSwapBuffersWithDamageEXT)
        return g_fn.eglSwapBuffersWithDamageEXT(dpy, surface, rects, n_rects);
    return g_fn.eglSwapBuffers ? g_fn.eglSwapBuffers(dpy, surface) : EGL_FALSE;
}

EXPORT EGLBoolean eglSwapBuffersWithDamageEXT(EGLDisplay dpy, EGLSurface surface,
                                              const EGLint *rects, EGLint n_rects)
{
    ensure_loaded();
    if (g_fn.eglSwapBuffersWithDamageEXT)
        return g_fn.eglSwapBuffersWithDamageEXT(dpy, surface, rects, n_rects);
    return g_fn.eglSwapBuffers ? g_fn.eglSwapBuffers(dpy, surface) : EGL_FALSE;
}

EXPORT EGLBoolean eglSetDamageRegionKHR(EGLDisplay dpy, EGLSurface surface,
                                        EGLint *rects, EGLint n_rects)
{
    ensure_loaded();
    if (g_fn.eglSetDamageRegionKHR)
        return g_fn.eglSetDamageRegionKHR(dpy, surface, rects, n_rects);
    return EGL_TRUE;
}

EXPORT EGLBoolean eglPresentationTimeANDROID(EGLDisplay dpy, EGLSurface surface,
                                             EGLnsecsANDROID time)
{
    ensure_loaded();
    if (g_fn.eglPresentationTimeANDROID)
        return g_fn.eglPresentationTimeANDROID(dpy, surface, time);
    return EGL_TRUE;
}

EXPORT void eglSetBlobCacheFuncsANDROID(EGLDisplay dpy, void *set, void *get)
{
    ensure_loaded();
    if (g_fn.eglSetBlobCacheFuncsANDROID)
        g_fn.eglSetBlobCacheFuncsANDROID(dpy, set, get);
}

EXPORT EGLClientBuffer eglGetNativeClientBufferANDROID(const void *buffer)
{
    ensure_loaded();
    return g_fn.eglGetNativeClientBufferANDROID
               ? g_fn.eglGetNativeClientBufferANDROID(buffer)
               : NULL;
}

EXPORT EGLImageKHR eglCreateImageKHR(EGLDisplay dpy, EGLContext ctx, EGLenum target,
                                     EGLClientBuffer buffer, const EGLint *attrib_list)
{
    ensure_loaded();
    if (g_headless_adreno_egl && target == EGL_NATIVE_BUFFER_OHOS)
        return hoa_headless_create_egl_image_ohos(dpy, ctx, buffer, attrib_list);
    return g_fn.eglCreateImageKHR
               ? g_fn.eglCreateImageKHR(dpy, ctx, target, buffer, attrib_list)
               : EGL_NO_IMAGE;
}

EXPORT EGLImage eglCreateImage(EGLDisplay dpy, EGLContext ctx, EGLenum target,
                               EGLClientBuffer buffer, const EGLAttrib *attrib_list)
{
    ensure_loaded();
    if (g_fn.eglCreateImage)
        return g_fn.eglCreateImage(dpy, ctx, target, buffer, attrib_list);
    EGLint sbuf[64];
    EGLint *ints = attribs_to_ints(attrib_list, sbuf, 64);
    EGLImage img = eglCreateImageKHR(dpy, ctx, target, buffer, ints);
    if (ints && ints != sbuf)
        free(ints);
    return img;
}

EXPORT EGLBoolean eglDestroyImageKHR(EGLDisplay dpy, EGLImageKHR image)
{
    ensure_loaded();
    EGLBoolean ok = g_fn.eglDestroyImageKHR ? g_fn.eglDestroyImageKHR(dpy, image) : EGL_FALSE;
    if (g_headless_adreno_egl && image) {
        hoa_ahb_t *ahb = NULL;
        pthread_mutex_lock(&g_hl_img_lock);
        for (int i = 0; i < HOA_HL_MAX_IMGS; i++) {
            if (g_hl_imgs[i].img == image) {
                ahb = g_hl_imgs[i].ahb;
                g_hl_imgs[i].img = NULL;
                g_hl_imgs[i].ahb = NULL;
                break;
            }
        }
        pthread_mutex_unlock(&g_hl_img_lock);
        if (ahb && g_hl_ahb_release)
            g_hl_ahb_release(ahb);
    }
    return ok;
}

EXPORT EGLBoolean eglDestroyImage(EGLDisplay dpy, EGLImage image)
{
    ensure_loaded();
    if (g_fn.eglDestroyImage)
        return g_fn.eglDestroyImage(dpy, image);
    return eglDestroyImageKHR(dpy, image);
}

EXPORT EGLSyncKHR eglCreateSyncKHR(EGLDisplay dpy, EGLenum type, const EGLint *attrib_list)
{
    ensure_loaded();
    return g_fn.eglCreateSyncKHR ? g_fn.eglCreateSyncKHR(dpy, type, attrib_list) : EGL_NO_SYNC;
}

EXPORT EGLSync eglCreateSync(EGLDisplay dpy, EGLenum type, const EGLAttrib *attrib_list)
{
    ensure_loaded();
    if (g_fn.eglCreateSync)
        return g_fn.eglCreateSync(dpy, type, attrib_list);
    EGLint sbuf[64];
    EGLint *ints = attribs_to_ints(attrib_list, sbuf, 64);
    EGLSync sync = eglCreateSyncKHR(dpy, type, ints);
    if (ints && ints != sbuf)
        free(ints);
    return sync;
}

EXPORT EGLBoolean eglDestroySyncKHR(EGLDisplay dpy, EGLSyncKHR sync)
{
    ensure_loaded();
    return g_fn.eglDestroySyncKHR ? g_fn.eglDestroySyncKHR(dpy, sync) : EGL_FALSE;
}

EXPORT EGLBoolean eglDestroySync(EGLDisplay dpy, EGLSync sync)
{
    ensure_loaded();
    if (g_fn.eglDestroySync)
        return g_fn.eglDestroySync(dpy, sync);
    return eglDestroySyncKHR(dpy, sync);
}

EXPORT EGLint eglClientWaitSyncKHR(EGLDisplay dpy, EGLSyncKHR sync,
                                   EGLint flags, EGLTimeKHR timeout)
{
    ensure_loaded();
    return g_fn.eglClientWaitSyncKHR
               ? g_fn.eglClientWaitSyncKHR(dpy, sync, flags, timeout)
               : EGL_FALSE;
}

EXPORT EGLint eglClientWaitSync(EGLDisplay dpy, EGLSync sync,
                                EGLint flags, EGLTimeKHR timeout)
{
    ensure_loaded();
    if (g_fn.eglClientWaitSync)
        return g_fn.eglClientWaitSync(dpy, sync, flags, timeout);
    return eglClientWaitSyncKHR(dpy, sync, flags, timeout);
}

EXPORT EGLint eglWaitSyncKHR(EGLDisplay dpy, EGLSyncKHR sync, EGLint flags)
{
    ensure_loaded();
    return g_fn.eglWaitSyncKHR ? g_fn.eglWaitSyncKHR(dpy, sync, flags) : EGL_FALSE;
}

EXPORT EGLBoolean eglWaitSync(EGLDisplay dpy, EGLSync sync, EGLint flags)
{
    ensure_loaded();
    if (g_fn.eglWaitSync)
        return g_fn.eglWaitSync(dpy, sync, flags);
    return (EGLBoolean)eglWaitSyncKHR(dpy, sync, flags);
}

EXPORT EGLBoolean eglGetSyncAttribKHR(EGLDisplay dpy, EGLSyncKHR sync,
                                      EGLint attribute, EGLint *value)
{
    ensure_loaded();
    return g_fn.eglGetSyncAttribKHR
               ? g_fn.eglGetSyncAttribKHR(dpy, sync, attribute, value)
               : EGL_FALSE;
}

EXPORT EGLBoolean eglGetSyncAttrib(EGLDisplay dpy, EGLSync sync,
                                   EGLint attribute, EGLAttrib *value)
{
    ensure_loaded();
    if (g_fn.eglGetSyncAttrib)
        return g_fn.eglGetSyncAttrib(dpy, sync, attribute, value);
    EGLint tmp = 0;
    if (!eglGetSyncAttribKHR(dpy, sync, attribute, &tmp))
        return EGL_FALSE;
    if (value)
        *value = (EGLAttrib)tmp;
    return EGL_TRUE;
}

EXPORT EGLint eglDupNativeFenceFDANDROID(EGLDisplay dpy, EGLSyncKHR sync)
{
    ensure_loaded();
    return g_fn.eglDupNativeFenceFDANDROID
               ? g_fn.eglDupNativeFenceFDANDROID(dpy, sync)
               : -1;
}

EXPORT __eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *procname)
{
    ensure_loaded();
    if (!procname || !procname[0])
        return NULL;

    /* Route GLES 2/3 entrypoints directly to Adreno 750 hardware.
     * Intercept glGetIntegerv(GL_PROGRAM_BINARY_FORMATS) + glProgramBinary in BOTH
     * headless and windowed modes so VPE inside apps (e.g. Camera ImageEffect)
     * never overflows its 1-int Maleoon stack buffer, and wrap any direct Bionic
     * pointers from g_fn.eglGetProcAddress in CFI-safe trampolines. */
    if (procname[0] == 'g' && procname[1] == 'l') {
        if (strcmp(procname, "glGetIntegerv") == 0 && g_hl_real_glGetIntegerv)
            return (__eglMustCastToProperFunctionPointerType)hoa_hl_glGetIntegerv;
        if (strcmp(procname, "glProgramBinary") == 0 ||
            strcmp(procname, "glProgramBinaryOES") == 0)
            return (__eglMustCastToProperFunctionPointerType)hoa_hl_glProgramBinary;
        if (g_headless_adreno_egl) {
            void *p = (g_hl_gles2_lib && g_hl_android_dlsym)
                          ? g_hl_android_dlsym(g_hl_gles2_lib, procname)
                          : NULL;
            if (!p && g_fn.eglGetProcAddress)
                p = (void *)g_fn.eglGetProcAddress(procname);
            return wrap_gl_trampoline(p);
        }
        void *p = g_gles2_lib ? dlsym(g_gles2_lib, procname) : NULL;
        if (p)
            return (__eglMustCastToProperFunctionPointerType)p;
        if (g_fn.eglGetProcAddress) {
            __eglMustCastToProperFunctionPointerType ep = g_fn.eglGetProcAddress(procname);
            if (ep)
                return wrap_gl_trampoline((void *)ep);
        }
        p = g_gles1_lib ? dlsym(g_gles1_lib, procname) : NULL;
        return (__eglMustCastToProperFunctionPointerType)p;
    }

    /* Route wrapped EGL entrypoints through our safe shims first. */
    if (strcmp(procname, "eglGetPlatformDisplay") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglGetPlatformDisplay;
    if (strcmp(procname, "eglGetPlatformDisplayEXT") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglGetPlatformDisplayEXT;
    if (strcmp(procname, "eglCreatePlatformWindowSurface") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglCreatePlatformWindowSurface;
    if (strcmp(procname, "eglSwapBuffersWithDamageKHR") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglSwapBuffersWithDamageKHR;
    if (strcmp(procname, "eglSwapBuffersWithDamageEXT") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglSwapBuffersWithDamageEXT;
    if (strcmp(procname, "eglSetDamageRegionKHR") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglSetDamageRegionKHR;
    if (strcmp(procname, "eglPresentationTimeANDROID") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglPresentationTimeANDROID;
    if (strcmp(procname, "eglSetBlobCacheFuncsANDROID") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglSetBlobCacheFuncsANDROID;
    if (strcmp(procname, "eglCreateImageKHR") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglCreateImageKHR;
    if (strcmp(procname, "eglDestroyImageKHR") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglDestroyImageKHR;
    if (strcmp(procname, "eglCreateSyncKHR") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglCreateSyncKHR;
    if (strcmp(procname, "eglDestroySyncKHR") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglDestroySyncKHR;
    if (strcmp(procname, "eglClientWaitSyncKHR") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglClientWaitSyncKHR;
    if (strcmp(procname, "eglWaitSyncKHR") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglWaitSyncKHR;
    if (strcmp(procname, "eglGetSyncAttribKHR") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglGetSyncAttribKHR;
    if (strcmp(procname, "eglDupNativeFenceFDANDROID") == 0)
        return (__eglMustCastToProperFunctionPointerType)eglDupNativeFenceFDANDROID;

    if (g_headless_adreno_egl) {
        void *p = g_fn.eglGetProcAddress ? (void *)g_fn.eglGetProcAddress(procname) : NULL;
        if (!p && g_hl_egl_lib && g_hl_android_dlsym)
            p = g_hl_android_dlsym(g_hl_egl_lib, procname);
        return wrap_gl_trampoline(p);
    }
    if (g_fn.eglGetProcAddress) {
        __eglMustCastToProperFunctionPointerType ep = g_fn.eglGetProcAddress(procname);
        if (ep)
            return ep;
    }
    return g_egl_lib ? (__eglMustCastToProperFunctionPointerType)dlsym(g_egl_lib, procname) : NULL;
}

/* ============================================================================
 * Adreno 750 OpenCL 3.0 + cl_arm_import_memory Bridge for HarmonyOS 7 VPE
 * (video_processing_service / libopencl_wrapper.so / libvideoprocessingengine.z.so)
 *
 * Commercial HMOS 7 libopencl_wrapper.so and libvideoprocessingengine.z.so both
 * dlopen /vendor/lib64/passthrough/libhvgr_v200.so (this DSO) and resolve all
 * OpenCL 1.2/2.0/3.0 + clImportMemoryARM entrypoints for HDR dual-layer gainmap
 * composition (OpenCLHDRCompose) and color space conversion.
 *
 * Lazy-initialized on first cl* call (zero overhead for EGL/GLES-only apps),
 * loading /chip_prod/lib64/hybris/libhybris-common.z.so via runtime dlopen so
 * DT_NEEDED stays unchanged, then bridging into OnePlus 12 Adreno 750 OpenCL
 * (/android/vendor/lib64/libOpenCL.so -> libOpenCL_adreno.so -> libCB.so).
 * ============================================================================ */

typedef int32_t  cl_int;
typedef uint32_t cl_uint;
typedef uint64_t cl_ulong;
typedef uint32_t cl_bool;
typedef uint64_t cl_bitfield;
typedef cl_bitfield cl_device_type;
typedef cl_uint  cl_platform_info;
typedef cl_uint  cl_device_info;
typedef cl_uint  cl_context_info;
typedef cl_uint  cl_command_queue_info;
typedef cl_uint  cl_program_info;
typedef cl_uint  cl_program_build_info;
typedef cl_uint  cl_kernel_work_group_info;
typedef cl_uint  cl_kernel_sub_group_info;
typedef cl_uint  cl_image_info;
typedef cl_uint  cl_event_info;
typedef cl_uint  cl_profiling_info;
typedef cl_bitfield cl_mem_flags;
typedef cl_bitfield cl_svm_mem_flags;
typedef cl_bitfield cl_map_flags;
typedef cl_bitfield cl_command_queue_properties;
typedef intptr_t cl_context_properties;
typedef uint64_t cl_queue_properties;
typedef uint64_t cl_mem_properties;
typedef intptr_t cl_import_properties_arm;

typedef struct _cl_platform_id   *cl_platform_id;
typedef struct _cl_device_id     *cl_device_id;
typedef struct _cl_context       *cl_context;
typedef struct _cl_command_queue *cl_command_queue;
typedef struct _cl_mem           *cl_mem;
typedef struct _cl_program       *cl_program;
typedef struct _cl_kernel        *cl_kernel;
typedef struct _cl_event         *cl_event;

typedef struct _cl_image_format {
    cl_uint image_channel_order;
    cl_uint image_channel_data_type;
} cl_image_format;

typedef struct _cl_image_desc {
    cl_uint image_type;
    size_t  image_width;
    size_t  image_height;
    size_t  image_depth;
    size_t  image_array_size;
    size_t  image_row_pitch;
    size_t  image_slice_pitch;
    cl_uint num_mip_levels;
    cl_uint num_samples;
    cl_mem  buffer;
} cl_image_desc;

#define HOA_CL_SUCCESS                    0
#define HOA_CL_DEVICE_NOT_FOUND          (-1)
#define HOA_CL_OUT_OF_RESOURCES          (-5)
#define HOA_CL_OUT_OF_HOST_MEMORY        (-6)
#define HOA_CL_INVALID_VALUE             (-30)
#define HOA_CL_INVALID_CONTEXT           (-34)
#define HOA_CL_INVALID_BINARY            (-42)
#define HOA_CL_INVALID_WORK_GROUP_SIZE   (-54)
#define HOA_CL_INVALID_WORK_ITEM_SIZE    (-55)
#define HOA_CL_INVALID_OPERATION         (-59)

#define HOA_CL_DEVICE_EXTENSIONS         0x1030u
#define HOA_CL_QUEUE_CONTEXT             0x1090u
#define HOA_CL_QUEUE_PROPERTIES          0x1093u
#define HOA_CL_PROGRAM_BUILD_LOG         0x1183u

#define HOA_CL_MEM_READ_WRITE            (1ULL << 0)
#define HOA_CL_MEM_WRITE_ONLY            (1ULL << 1)
#define HOA_CL_MEM_READ_ONLY             (1ULL << 2)
#define HOA_CL_MEM_USE_HOST_PTR          (1ULL << 3)
#define HOA_CL_MEM_COPY_HOST_PTR         (1ULL << 5)
#define HOA_CL_MEM_EXT_HOST_PTR_QCOM     (1ULL << 29)

#define HOA_CL_IMPORT_TYPE_ARM           0x40B2
#define HOA_CL_IMPORT_TYPE_HOST_ARM      0x40B3
#define HOA_CL_IMPORT_TYPE_DMA_BUF_ARM   0x40B4

#define HOA_CL_MEM_HOST_UNCACHED_QCOM    0x40A4u
#define HOA_CL_MEM_HOST_IOCOHERENT_QCOM  0x40A9u
#define HOA_CL_MEM_ION_HOST_PTR_QCOM     0x40A8u
#define HOA_CL_MEM_DMABUF_HOST_PTR_QCOM  0x4117u

typedef struct {
    cl_uint allocation_type;
    cl_uint host_cache_policy;
    int     filedesc;
    void   *hostptr;
} hoa_cl_mem_ext_dmabuf_t;

/* Linux kernel <linux/dma-buf.h> DMA_BUF_IOCTL_SYNC ABI */
struct hoa_dma_buf_sync {
    uint64_t flags;
};
#define HOA_DMA_BUF_SYNC_READ  (1ULL << 0)
#define HOA_DMA_BUF_SYNC_WRITE (2ULL << 0)
#define HOA_DMA_BUF_SYNC_RW    (HOA_DMA_BUF_SYNC_READ | HOA_DMA_BUF_SYNC_WRITE)
#define HOA_DMA_BUF_SYNC_START (0ULL << 2)
#define HOA_DMA_BUF_SYNC_END   (1ULL << 2)
#define HOA_DMA_BUF_IOCTL_SYNC _IOW('b', 0, struct hoa_dma_buf_sync)

static void hoa_cl_log(const char *fmt, ...)
{
    hilog_print_fn s_hilog = hoa_resolve_hilog();
    if (!s_hilog)
        return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    s_hilog(3 /*LOG_CORE*/, 5 /*LOG_WARN*/, 0xD001400u, "HOA_HMOS6_CL", "%{public}s", buf);
}

static void hoa_cl_warm_musl_tls(void)
{
    void *volatile p = calloc(1, 32);
    if (p)
        free(p);
}

static pthread_once_t g_cl_once = PTHREAD_ONCE_INIT;
static void *g_cl_hybris_common = NULL;
static void *g_cl_lib = NULL;

static struct {
    cl_int (*clGetPlatformIDs)(cl_uint, cl_platform_id *, cl_uint *);
    cl_int (*clGetPlatformInfo)(cl_platform_id, cl_platform_info, size_t, void *, size_t *);
    cl_int (*clGetDeviceIDs)(cl_platform_id, cl_device_type, cl_uint, cl_device_id *, cl_uint *);
    cl_int (*clGetDeviceInfo)(cl_device_id, cl_device_info, size_t, void *, size_t *);
    cl_int (*clRetainDevice)(cl_device_id);
    cl_int (*clReleaseDevice)(cl_device_id);
    cl_context (*clCreateContext)(const cl_context_properties *, cl_uint, const cl_device_id *,
                                  void (*)(const char *, const void *, size_t, void *), void *, cl_int *);
    cl_context (*clCreateContextFromType)(const cl_context_properties *, cl_device_type,
                                          void (*)(const char *, const void *, size_t, void *), void *, cl_int *);
    cl_int (*clRetainContext)(cl_context);
    cl_int (*clReleaseContext)(cl_context);
    cl_int (*clGetContextInfo)(cl_context, cl_context_info, size_t, void *, size_t *);
    cl_command_queue (*clCreateCommandQueue)(cl_context, cl_device_id, cl_command_queue_properties, cl_int *);
    cl_command_queue (*clCreateCommandQueueWithProperties)(cl_context, cl_device_id, const cl_queue_properties *, cl_int *);
    cl_int (*clRetainCommandQueue)(cl_command_queue);
    cl_int (*clReleaseCommandQueue)(cl_command_queue);
    cl_int (*clGetCommandQueueInfo)(cl_command_queue, cl_command_queue_info, size_t, void *, size_t *);
    cl_mem (*clCreateBuffer)(cl_context, cl_mem_flags, size_t, void *, cl_int *);
    cl_mem (*clCreateBufferWithProperties)(cl_context, const cl_mem_properties *, cl_mem_flags, size_t, void *, cl_int *);
    cl_mem (*clCreateImage)(cl_context, cl_mem_flags, const cl_image_format *, const cl_image_desc *, void *, cl_int *);
    cl_mem (*clCreateImage2D)(cl_context, cl_mem_flags, const cl_image_format *, size_t, size_t, size_t, void *, cl_int *);
    cl_mem (*clCreateImage3D)(cl_context, cl_mem_flags, const cl_image_format *, size_t, size_t, size_t, size_t, size_t, void *, cl_int *);
    cl_int (*clRetainMemObject)(cl_mem);
    cl_int (*clReleaseMemObject)(cl_mem);
    cl_int (*clGetImageInfo)(cl_mem, cl_image_info, size_t, void *, size_t *);
    cl_program (*clCreateProgramWithSource)(cl_context, cl_uint, const char **, const size_t *, cl_int *);
    cl_program (*clCreateProgramWithBinary)(cl_context, cl_uint, const cl_device_id *, const size_t *,
                                            const unsigned char **, cl_int *, cl_int *);
    cl_program (*clCreateProgramWithIL)(cl_context, const void *, size_t, cl_int *);
    cl_int (*clRetainProgram)(cl_program);
    cl_int (*clReleaseProgram)(cl_program);
    cl_int (*clBuildProgram)(cl_program, cl_uint, const cl_device_id *, const char *,
                             void (*)(cl_program, void *), void *);
    cl_int (*clGetProgramInfo)(cl_program, cl_program_info, size_t, void *, size_t *);
    cl_int (*clGetProgramBuildInfo)(cl_program, cl_device_id, cl_program_build_info, size_t, void *, size_t *);
    cl_kernel (*clCreateKernel)(cl_program, const char *, cl_int *);
    cl_int (*clRetainKernel)(cl_kernel);
    cl_int (*clReleaseKernel)(cl_kernel);
    cl_int (*clSetKernelArg)(cl_kernel, cl_uint, size_t, const void *);
    cl_int (*clSetKernelArgSVMPointer)(cl_kernel, cl_uint, const void *);
    cl_int (*clGetKernelWorkGroupInfo)(cl_kernel, cl_device_id, cl_kernel_work_group_info, size_t, void *, size_t *);
    cl_int (*clGetKernelSubGroupInfoKHR)(cl_kernel, cl_device_id, cl_kernel_sub_group_info, size_t, const void *, size_t, void *, size_t *);
    cl_int (*clWaitForEvents)(cl_uint, const cl_event *);
    cl_int (*clGetEventInfo)(cl_event, cl_event_info, size_t, void *, size_t *);
    cl_int (*clRetainEvent)(cl_event);
    cl_int (*clReleaseEvent)(cl_event);
    cl_int (*clGetEventProfilingInfo)(cl_event, cl_profiling_info, size_t, void *, size_t *);
    cl_int (*clFlush)(cl_command_queue);
    cl_int (*clFinish)(cl_command_queue);
    cl_int (*clEnqueueReadBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueReadBufferRect)(cl_command_queue, cl_mem, cl_bool, const size_t *, const size_t *, const size_t *,
                                      size_t, size_t, size_t, size_t, void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueWriteBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, const void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueReadImage)(cl_command_queue, cl_mem, cl_bool, const size_t *, const size_t *, size_t, size_t, void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueWriteImage)(cl_command_queue, cl_mem, cl_bool, const size_t *, const size_t *, size_t, size_t, const void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueFillImage)(cl_command_queue, cl_mem, const void *, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueCopyImage)(cl_command_queue, cl_mem, cl_mem, const size_t *, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueCopyImageToBuffer)(cl_command_queue, cl_mem, cl_mem, const size_t *, const size_t *, size_t, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueCopyBufferToImage)(cl_command_queue, cl_mem, cl_mem, size_t, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *);
    void  *(*clEnqueueMapBuffer)(cl_command_queue, cl_mem, cl_bool, cl_map_flags, size_t, size_t, cl_uint, const cl_event *, cl_event *, cl_int *);
    void  *(*clEnqueueMapImage)(cl_command_queue, cl_mem, cl_bool, cl_map_flags, const size_t *, const size_t *, size_t *, size_t *, cl_uint, const cl_event *, cl_event *, cl_int *);
    cl_int (*clEnqueueUnmapMemObject)(cl_command_queue, cl_mem, void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueNDRangeKernel)(cl_command_queue, cl_kernel, cl_uint, const size_t *, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *);
    void  *(*clSVMAlloc)(cl_context, cl_svm_mem_flags, size_t, cl_uint);
    void   (*clSVMFree)(cl_context, void *);
    cl_int (*clEnqueueSVMMap)(cl_command_queue, cl_bool, cl_map_flags, void *, size_t, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueSVMUnmap)(cl_command_queue, void *, cl_uint, const cl_event *, cl_event *);
    void  *(*clGetExtensionFunctionAddress)(const char *);
    void  *(*clGetExtensionFunctionAddressForPlatform)(cl_platform_id, const char *);
    cl_mem (*clImportMemoryARM)(cl_context, cl_mem_flags, const cl_import_properties_arm *, void *, size_t, cl_int *);
} g_cl;

/* Track imported DMA-BUF cl_mem objects for lifetime & shadow write-back */
#define HOA_CL_MAX_IMPORTS 128
typedef struct {
    cl_mem           mem;
    cl_context       ctx;
    cl_command_queue last_queue;
    void            *mapped;
    size_t           size;
    int              dup_fd;
    uint32_t         refcnt;
    bool             is_shadow;
    bool             is_writable;
    bool             dirty;
} hoa_cl_import_t;

static pthread_mutex_t g_cl_imp_lock = PTHREAD_MUTEX_INITIALIZER;
static hoa_cl_import_t g_cl_imports[HOA_CL_MAX_IMPORTS];
static uint32_t        g_cl_imp_log_cnt = 0;

static void hoa_dmabuf_sync(int fd, uint64_t flags)
{
    if (fd < 0)
        return;
    struct hoa_dma_buf_sync s = { .flags = flags };
    (void)ioctl(fd, HOA_DMA_BUF_IOCTL_SYNC, &s);
}

static void init_adreno_opencl_once(void)
{
    hmos6_ensure_hybris_env();
    hoa_cl_warm_musl_tls();

    g_cl_hybris_common = hoa_dlopen_in_vendor_ns(
        HYBRIS_DIR "/libhybris-common.z.so", RTLD_NOW | RTLD_GLOBAL);
    if (!g_cl_hybris_common) {
        hoa_cl_log("dlopen libhybris-common failed: %s", dlerror() ?: "unknown");
        return;
    }
    void *(*a_dlopen)(const char *, int) = NULL;
    void *(*a_dlsym)(void *, const char *) = NULL;
    *(void **)&a_dlopen = dlsym(g_cl_hybris_common, "android_dlopen");
    *(void **)&a_dlsym  = dlsym(g_cl_hybris_common, "android_dlsym");
    if (!a_dlopen || !a_dlsym) {
        hoa_cl_log("missing android_dlopen/android_dlsym");
        return;
    }

    static const char *const kClPaths[] = {
        "/android/vendor/lib64/libOpenCL.so",
        "/android/vendor/lib64/libOpenCL_adreno.so",
        "/android/vendor/lib64/egl/libOpenCL_adreno.so",
        "/android/vendor/lib64/libCB.so",
        "/android/system/vendor/lib64/libOpenCL.so",
        NULL,
    };
    const char *loaded_path = NULL;
    for (int i = 0; kClPaths[i]; i++) {
        void *h = a_dlopen(kClPaths[i], RTLD_NOW);
        if (!h)
            continue;
        if (a_dlsym(h, "clGetPlatformIDs")) {
            g_cl_lib = h;
            loaded_path = kClPaths[i];
            break;
        }
    }
    if (!g_cl_lib) {
        hoa_cl_log("failed to load Adreno OpenCL library");
        return;
    }
    g_cl_active = 1;
    setenv("HOA_OPENCL_ACTIVE", "1", 1);

#define LOAD_CL(sym) do { *(void **)&g_cl.sym = a_dlsym(g_cl_lib, #sym); } while (0)
    LOAD_CL(clGetPlatformIDs);
    LOAD_CL(clGetPlatformInfo);
    LOAD_CL(clGetDeviceIDs);
    LOAD_CL(clGetDeviceInfo);
    LOAD_CL(clRetainDevice);
    LOAD_CL(clReleaseDevice);
    LOAD_CL(clCreateContext);
    LOAD_CL(clCreateContextFromType);
    LOAD_CL(clRetainContext);
    LOAD_CL(clReleaseContext);
    LOAD_CL(clGetContextInfo);
    LOAD_CL(clCreateCommandQueue);
    LOAD_CL(clCreateCommandQueueWithProperties);
    LOAD_CL(clRetainCommandQueue);
    LOAD_CL(clReleaseCommandQueue);
    LOAD_CL(clGetCommandQueueInfo);
    LOAD_CL(clCreateBuffer);
    LOAD_CL(clCreateBufferWithProperties);
    LOAD_CL(clCreateImage);
    LOAD_CL(clCreateImage2D);
    LOAD_CL(clCreateImage3D);
    LOAD_CL(clRetainMemObject);
    LOAD_CL(clReleaseMemObject);
    LOAD_CL(clGetImageInfo);
    LOAD_CL(clCreateProgramWithSource);
    LOAD_CL(clCreateProgramWithBinary);
    LOAD_CL(clCreateProgramWithIL);
    LOAD_CL(clRetainProgram);
    LOAD_CL(clReleaseProgram);
    LOAD_CL(clBuildProgram);
    LOAD_CL(clGetProgramInfo);
    LOAD_CL(clGetProgramBuildInfo);
    LOAD_CL(clCreateKernel);
    LOAD_CL(clRetainKernel);
    LOAD_CL(clReleaseKernel);
    LOAD_CL(clSetKernelArg);
    LOAD_CL(clSetKernelArgSVMPointer);
    LOAD_CL(clGetKernelWorkGroupInfo);
    LOAD_CL(clGetKernelSubGroupInfoKHR);
    LOAD_CL(clWaitForEvents);
    LOAD_CL(clGetEventInfo);
    LOAD_CL(clRetainEvent);
    LOAD_CL(clReleaseEvent);
    LOAD_CL(clGetEventProfilingInfo);
    LOAD_CL(clFlush);
    LOAD_CL(clFinish);
    LOAD_CL(clEnqueueReadBuffer);
    LOAD_CL(clEnqueueReadBufferRect);
    LOAD_CL(clEnqueueWriteBuffer);
    LOAD_CL(clEnqueueReadImage);
    LOAD_CL(clEnqueueWriteImage);
    LOAD_CL(clEnqueueFillImage);
    LOAD_CL(clEnqueueCopyImage);
    LOAD_CL(clEnqueueCopyImageToBuffer);
    LOAD_CL(clEnqueueCopyBufferToImage);
    LOAD_CL(clEnqueueMapBuffer);
    LOAD_CL(clEnqueueMapImage);
    LOAD_CL(clEnqueueUnmapMemObject);
    LOAD_CL(clEnqueueNDRangeKernel);
    LOAD_CL(clSVMAlloc);
    LOAD_CL(clSVMFree);
    LOAD_CL(clEnqueueSVMMap);
    LOAD_CL(clEnqueueSVMUnmap);
    LOAD_CL(clGetExtensionFunctionAddress);
    LOAD_CL(clGetExtensionFunctionAddressForPlatform);
    LOAD_CL(clImportMemoryARM);
#undef LOAD_CL

    hoa_cl_log("Adreno OpenCL loaded path=%s bufProps=%d impArm=%d",
               loaded_path,
               g_cl.clCreateBufferWithProperties != NULL,
               g_cl.clImportMemoryARM != NULL);
}

static inline void ensure_cl_loaded(void)
{
    ensure_thread_tls_warm();
    pthread_once(&g_cl_once, init_adreno_opencl_once);
}

static void sync_imports_for_queue(cl_command_queue queue, bool force_readback)
{
    cl_context qctx = NULL;
    if (queue && g_cl.clGetCommandQueueInfo) {
        size_t sz = 0;
        (void)g_cl.clGetCommandQueueInfo(queue, HOA_CL_QUEUE_CONTEXT, sizeof(qctx), &qctx, &sz);
    }

    hoa_cl_import_t pending[HOA_CL_MAX_IMPORTS];
    int np = 0;
    pthread_mutex_lock(&g_cl_imp_lock);
    for (int i = 0; i < HOA_CL_MAX_IMPORTS; i++) {
        hoa_cl_import_t *it = &g_cl_imports[i];
        if (!it->mem || !it->is_writable)
            continue;
        if (qctx && it->ctx && it->ctx != qctx)
            continue;
        if (!force_readback && !it->dirty)
            continue;
        pending[np++] = *it;
        if (force_readback)
            it->dirty = false;
    }
    pthread_mutex_unlock(&g_cl_imp_lock);

    for (int i = 0; i < np; i++) {
        hoa_cl_import_t *it = &pending[i];
        if (it->is_shadow) {
            cl_command_queue q = queue ? queue : it->last_queue;
            if (q && g_cl.clEnqueueReadBuffer && it->mapped && it->size > 0) {
                hoa_dmabuf_sync(it->dup_fd, HOA_DMA_BUF_SYNC_START | HOA_DMA_BUF_SYNC_WRITE);
                (void)g_cl.clEnqueueReadBuffer(q, it->mem, 1 /* CL_TRUE */, 0, it->size,
                                               it->mapped, 0, NULL, NULL);
                hoa_dmabuf_sync(it->dup_fd, HOA_DMA_BUF_SYNC_END | HOA_DMA_BUF_SYNC_WRITE);
            }
        } else {
            hoa_dmabuf_sync(it->dup_fd, HOA_DMA_BUF_SYNC_START | HOA_DMA_BUF_SYNC_READ);
            hoa_dmabuf_sync(it->dup_fd, HOA_DMA_BUF_SYNC_END | HOA_DMA_BUF_SYNC_READ);
        }
    }
}

EXPORT cl_mem clImportMemoryARM(cl_context context, cl_mem_flags flags,
                                const cl_import_properties_arm *properties,
                                void *memory, size_t size, cl_int *errcode_ret)
{
    ensure_cl_loaded();
    if (!g_cl.clCreateBuffer || !context || !memory) {
        if (errcode_ret) *errcode_ret = HOA_CL_INVALID_VALUE;
        return NULL;
    }

    intptr_t import_type = HOA_CL_IMPORT_TYPE_HOST_ARM;
    if (properties) {
        for (size_t i = 0; properties[i] != 0; i += 2) {
            if (properties[i] == HOA_CL_IMPORT_TYPE_ARM)
                import_type = properties[i + 1];
        }
    }

    if (import_type == HOA_CL_IMPORT_TYPE_HOST_ARM) {
        cl_mem_flags f = (flags & 0x7ULL) | HOA_CL_MEM_USE_HOST_PTR;
        return g_cl.clCreateBuffer(context, f, size, memory, errcode_ret);
    }

    if (import_type != HOA_CL_IMPORT_TYPE_DMA_BUF_ARM) {
        if (g_cl.clImportMemoryARM)
            return g_cl.clImportMemoryARM(context, flags, properties, memory, size, errcode_ret);
        if (errcode_ret) *errcode_ret = HOA_CL_INVALID_VALUE;
        return NULL;
    }

    int fd = *(const int *)memory;
    if (fd < 0) {
        if (errcode_ret) *errcode_ret = HOA_CL_INVALID_VALUE;
        return NULL;
    }

    size_t fd_size = 0;
    {
        off_t end = lseek(fd, 0, SEEK_END);
        if (end > 0) {
            fd_size = (size_t)end;
            (void)lseek(fd, 0, SEEK_SET);
        } else {
            struct stat st;
            if (fstat(fd, &st) == 0 && st.st_size > 0)
                fd_size = (size_t)st.st_size;
        }
    }
    size_t buf_size = size;
    if (buf_size == 0 || buf_size == (size_t)-1 || (fd_size > 0 && buf_size > fd_size))
        buf_size = fd_size;
    if (buf_size == 0 || buf_size == (size_t)-1) {
        if (errcode_ret) *errcode_ret = HOA_CL_INVALID_VALUE;
        return NULL;
    }

    int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        if (errcode_ret) *errcode_ret = HOA_CL_OUT_OF_HOST_MEMORY;
        return NULL;
    }

    bool is_read_only  = ((flags & HOA_CL_MEM_READ_ONLY) != 0);
    bool is_write_only = ((flags & HOA_CL_MEM_WRITE_ONLY) != 0);
    void *mapped = mmap(NULL, buf_size, PROT_READ | PROT_WRITE, MAP_SHARED, dup_fd, 0);
    if (mapped == MAP_FAILED && is_read_only)
        mapped = mmap(NULL, buf_size, PROT_READ, MAP_SHARED, dup_fd, 0);
    if (mapped == MAP_FAILED) {
        close(dup_fd);
        if (errcode_ret) *errcode_ret = HOA_CL_OUT_OF_HOST_MEMORY;
        return NULL;
    }

    /* Flush any prior CPU writes to the DMA-BUF before GPU import */
    hoa_dmabuf_sync(dup_fd, HOA_DMA_BUF_SYNC_END | HOA_DMA_BUF_SYNC_RW);

    cl_mem mem = NULL;
    cl_int err = HOA_CL_INVALID_VALUE;
    bool is_shadow = false;
    const char *mode_name = "none";

    /* Path A: True zero-copy Qualcomm Adreno DMA-BUF/ION external host pointer */
    const struct { cl_uint alloc_type; cl_uint cache_pol; const char *name; } kQcomTries[] = {
        { HOA_CL_MEM_DMABUF_HOST_PTR_QCOM, HOA_CL_MEM_HOST_IOCOHERENT_QCOM, "dmabuf_iocoherent" },
        { HOA_CL_MEM_DMABUF_HOST_PTR_QCOM, HOA_CL_MEM_HOST_UNCACHED_QCOM,   "dmabuf_uncached"   },
        { HOA_CL_MEM_ION_HOST_PTR_QCOM,    HOA_CL_MEM_HOST_IOCOHERENT_QCOM, "ion_iocoherent"    },
        { HOA_CL_MEM_ION_HOST_PTR_QCOM,    HOA_CL_MEM_HOST_UNCACHED_QCOM,   "ion_uncached"      },
    };
    cl_mem_flags qflags = (flags & 0x7ULL) | HOA_CL_MEM_USE_HOST_PTR | HOA_CL_MEM_EXT_HOST_PTR_QCOM;
    for (size_t i = 0; i < sizeof(kQcomTries) / sizeof(kQcomTries[0]); i++) {
        hoa_cl_mem_ext_dmabuf_t ext;
        memset(&ext, 0, sizeof(ext));
        ext.allocation_type   = kQcomTries[i].alloc_type;
        ext.host_cache_policy = kQcomTries[i].cache_pol;
        ext.filedesc          = dup_fd;
        ext.hostptr           = mapped;
        err = HOA_CL_SUCCESS;
        mem = g_cl.clCreateBuffer(context, qflags, buf_size, &ext, &err);
        if (mem && err == HOA_CL_SUCCESS) {
            mode_name = kQcomTries[i].name;
            break;
        }
        mem = NULL;
    }

    /* Path B: Guaranteed shadow OpenCL buffer with automatic write-back on clFinish/clRelease */
    if (!mem) {
        hoa_dmabuf_sync(dup_fd, HOA_DMA_BUF_SYNC_START | HOA_DMA_BUF_SYNC_READ);
        cl_mem_flags sflags = (flags & 0x7ULL) | (is_write_only ? 0ULL : HOA_CL_MEM_COPY_HOST_PTR);
        err = HOA_CL_SUCCESS;
        mem = g_cl.clCreateBuffer(context, sflags, buf_size, is_write_only ? NULL : mapped, &err);
        hoa_dmabuf_sync(dup_fd, HOA_DMA_BUF_SYNC_END | HOA_DMA_BUF_SYNC_READ);
        if (mem && err == HOA_CL_SUCCESS) {
            is_shadow = true;
            mode_name = "shadow";
        }
    }

    if (!mem || err != HOA_CL_SUCCESS) {
        munmap(mapped, buf_size);
        close(dup_fd);
        if (errcode_ret) *errcode_ret = (err != HOA_CL_SUCCESS) ? err : HOA_CL_OUT_OF_HOST_MEMORY;
        hoa_cl_log("clImportMemoryARM failed fd=%d sz=%zu err=%d", fd, buf_size, err);
        return NULL;
    }

    pthread_mutex_lock(&g_cl_imp_lock);
    for (int i = 0; i < HOA_CL_MAX_IMPORTS; i++) {
        if (!g_cl_imports[i].mem) {
            g_cl_imports[i].mem         = mem;
            g_cl_imports[i].ctx         = context;
            g_cl_imports[i].last_queue  = NULL;
            g_cl_imports[i].mapped      = mapped;
            g_cl_imports[i].size        = buf_size;
            g_cl_imports[i].dup_fd      = dup_fd;
            g_cl_imports[i].refcnt      = 1u;
            g_cl_imports[i].is_shadow   = is_shadow;
            g_cl_imports[i].is_writable = !is_read_only;
            g_cl_imports[i].dirty       = false;
            break;
        }
    }
    if (g_cl_imp_log_cnt < 6u) {
        g_cl_imp_log_cnt++;
        hoa_cl_log("clImportMemoryARM ok mode=%s sz=%zu flags=0x%llx",
                   mode_name, buf_size, (unsigned long long)flags);
    }
    pthread_mutex_unlock(&g_cl_imp_lock);

    if (errcode_ret) *errcode_ret = HOA_CL_SUCCESS;
    return mem;
}

EXPORT cl_int clGetPlatformIDs(cl_uint n, cl_platform_id *p, cl_uint *np)
{ ensure_cl_loaded(); return g_cl.clGetPlatformIDs ? g_cl.clGetPlatformIDs(n, p, np) : HOA_CL_DEVICE_NOT_FOUND; }

EXPORT cl_int clGetPlatformInfo(cl_platform_id p, cl_platform_info pn, size_t sz, void *val, size_t *ret)
{ ensure_cl_loaded(); return g_cl.clGetPlatformInfo ? g_cl.clGetPlatformInfo(p, pn, sz, val, ret) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clGetDeviceIDs(cl_platform_id p, cl_device_type dt, cl_uint n, cl_device_id *d, cl_uint *nd)
{ ensure_cl_loaded(); return g_cl.clGetDeviceIDs ? g_cl.clGetDeviceIDs(p, dt, n, d, nd) : HOA_CL_DEVICE_NOT_FOUND; }

EXPORT cl_int clGetDeviceInfo(cl_device_id d, cl_device_info pn, size_t sz, void *val, size_t *ret)
{
    ensure_cl_loaded();
    if (!g_cl.clGetDeviceInfo)
        return HOA_CL_INVALID_OPERATION;
    if (pn != HOA_CL_DEVICE_EXTENSIONS)
        return g_cl.clGetDeviceInfo(d, pn, sz, val, ret);

    size_t base_sz = 0;
    cl_int rc = g_cl.clGetDeviceInfo(d, pn, 0, NULL, &base_sz);
    if (rc != HOA_CL_SUCCESS || base_sz == 0)
        return g_cl.clGetDeviceInfo(d, pn, sz, val, ret);

    const char *prefix = "cl_arm_import_memory cl_arm_import_memory_dma_buf cl_khr_fp16 ";
    char *tmp = (char *)calloc(1, base_sz + strlen(prefix) + 8u);
    if (!tmp)
        return g_cl.clGetDeviceInfo(d, pn, sz, val, ret);
    char *raw = (char *)calloc(1, base_sz + 4u);
    if (!raw) {
        free(tmp);
        return g_cl.clGetDeviceInfo(d, pn, sz, val, ret);
    }
    rc = g_cl.clGetDeviceInfo(d, pn, base_sz, raw, NULL);
    if (rc != HOA_CL_SUCCESS) {
        free(raw);
        free(tmp);
        return rc;
    }
    if (!strstr(raw, "cl_arm_import_memory")) {
        strcpy(tmp, prefix);
        strcat(tmp, raw);
    } else {
        strcpy(tmp, raw);
    }
    free(raw);
    size_t out_sz = strlen(tmp) + 1u;
    if (ret)
        *ret = out_sz;
    if (val) {
        if (sz < out_sz) {
            /* VPE BuildProgram passes a fixed 1024-byte buffer with ret==NULL;
             * truncate cleanly with our critical extensions at the front. */
            if (sz > 0 && ret == NULL) {
                memcpy(val, tmp, sz - 1u);
                ((char *)val)[sz - 1u] = '\0';
                free(tmp);
                return HOA_CL_SUCCESS;
            }
            free(tmp);
            return HOA_CL_INVALID_VALUE;
        }
        memcpy(val, tmp, out_sz);
    }
    free(tmp);
    return HOA_CL_SUCCESS;
}

EXPORT cl_int clRetainDevice(cl_device_id d)
{ ensure_cl_loaded(); return g_cl.clRetainDevice ? g_cl.clRetainDevice(d) : HOA_CL_SUCCESS; }

EXPORT cl_int clReleaseDevice(cl_device_id d)
{ ensure_cl_loaded(); return g_cl.clReleaseDevice ? g_cl.clReleaseDevice(d) : HOA_CL_SUCCESS; }

EXPORT cl_context clCreateContext(const cl_context_properties *props, cl_uint nd, const cl_device_id *devs,
                                  void (*pfn)(const char *, const void *, size_t, void *), void *ud, cl_int *err)
{
    ensure_cl_loaded();
    if (!g_cl.clCreateContext) { if (err) *err = HOA_CL_INVALID_OPERATION; return NULL; }
    return g_cl.clCreateContext(props, nd, devs, pfn, ud, err);
}

EXPORT cl_context clCreateContextFromType(const cl_context_properties *props, cl_device_type dt,
                                          void (*pfn)(const char *, const void *, size_t, void *), void *ud, cl_int *err)
{
    ensure_cl_loaded();
    if (!g_cl.clCreateContextFromType) { if (err) *err = HOA_CL_INVALID_OPERATION; return NULL; }
    return g_cl.clCreateContextFromType(props, dt, pfn, ud, err);
}

EXPORT cl_int clRetainContext(cl_context c)
{ ensure_cl_loaded(); return g_cl.clRetainContext ? g_cl.clRetainContext(c) : HOA_CL_INVALID_CONTEXT; }

EXPORT cl_int clReleaseContext(cl_context c)
{ ensure_cl_loaded(); return g_cl.clReleaseContext ? g_cl.clReleaseContext(c) : HOA_CL_INVALID_CONTEXT; }

EXPORT cl_int clGetContextInfo(cl_context c, cl_context_info pn, size_t sz, void *val, size_t *ret)
{ ensure_cl_loaded(); return g_cl.clGetContextInfo ? g_cl.clGetContextInfo(c, pn, sz, val, ret) : HOA_CL_INVALID_CONTEXT; }

EXPORT cl_command_queue clCreateCommandQueue(cl_context c, cl_device_id d, cl_command_queue_properties p, cl_int *err)
{
    ensure_cl_loaded();
    if (g_cl.clCreateCommandQueue)
        return g_cl.clCreateCommandQueue(c, d, p, err);
    if (g_cl.clCreateCommandQueueWithProperties) {
        const cl_queue_properties qp[3] = { HOA_CL_QUEUE_PROPERTIES, p, 0 };
        return g_cl.clCreateCommandQueueWithProperties(c, d, p ? qp : NULL, err);
    }
    if (err) *err = HOA_CL_INVALID_OPERATION;
    return NULL;
}

EXPORT cl_command_queue clCreateCommandQueueWithProperties(cl_context c, cl_device_id d, const cl_queue_properties *props, cl_int *err)
{
    ensure_cl_loaded();
    cl_command_queue q = NULL;
    cl_int lerr = HOA_CL_INVALID_OPERATION;
    if (g_cl.clCreateCommandQueueWithProperties) {
        q = g_cl.clCreateCommandQueueWithProperties(c, d, props, &lerr);
        if (!q && props != NULL) {
            /* Commercial HMOS 7 VPE passes Huawei/Mali vendor queue properties
             * (e.g. 0x1096=4) rejected by Adreno OpenCL. Retry with standard
             * CL_QUEUE_PROPERTIES only, then NULL default queue properties. */
            cl_queue_properties std_props[3] = { 0, 0, 0 };
            for (size_t i = 0; props[i] != 0; i += 2) {
                if (props[i] == HOA_CL_QUEUE_PROPERTIES) {
                    std_props[0] = HOA_CL_QUEUE_PROPERTIES;
                    std_props[1] = props[i + 1];
                    break;
                }
            }
            if (std_props[0] != 0)
                q = g_cl.clCreateCommandQueueWithProperties(c, d, std_props, &lerr);
            if (!q)
                q = g_cl.clCreateCommandQueueWithProperties(c, d, NULL, &lerr);
            if (q)
                hoa_cl_log("clCreateCommandQueueWithProperties sanitized vendor prop=0x%llx ok",
                           (unsigned long long)props[0]);
        }
        if (q) {
            if (err) *err = lerr;
            return q;
        }
    }
    cl_command_queue_properties qp = 0;
    if (props) {
        for (size_t i = 0; props[i] != 0; i += 2) {
            if (props[i] == HOA_CL_QUEUE_PROPERTIES)
                qp = (cl_command_queue_properties)props[i + 1];
        }
    }
    return clCreateCommandQueue(c, d, qp, err);
}

EXPORT cl_int clRetainCommandQueue(cl_command_queue q)
{ ensure_cl_loaded(); return g_cl.clRetainCommandQueue ? g_cl.clRetainCommandQueue(q) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clReleaseCommandQueue(cl_command_queue q)
{ ensure_cl_loaded(); return g_cl.clReleaseCommandQueue ? g_cl.clReleaseCommandQueue(q) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clGetCommandQueueInfo(cl_command_queue q, cl_command_queue_info pn, size_t sz, void *val, size_t *ret)
{ ensure_cl_loaded(); return g_cl.clGetCommandQueueInfo ? g_cl.clGetCommandQueueInfo(q, pn, sz, val, ret) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_mem clCreateBuffer(cl_context c, cl_mem_flags f, size_t sz, void *hp, cl_int *err)
{
    ensure_cl_loaded();
    if (!g_cl.clCreateBuffer) { if (err) *err = HOA_CL_INVALID_OPERATION; return NULL; }
    return g_cl.clCreateBuffer(c, f, sz, hp, err);
}

EXPORT cl_mem clCreateBufferWithProperties(cl_context c, const cl_mem_properties *props, cl_mem_flags f, size_t sz, void *hp, cl_int *err)
{
    ensure_cl_loaded();
    if (props && hp == NULL) {
        for (size_t i = 0; props[i] != 0; i += 2) {
            /* Commercial HMOS 7 VPE imports DMA-BUFs via clCreateBufferWithProperties
             * with Huawei key 0x2067 (or ARM 0x40B4) = { key, dmabuf_fd, 0 }.
             * Route into our Adreno DMA-BUF zero-copy / shadow-writeback importer. */
            if (props[i] == 0x2067ULL || props[i] == (cl_mem_properties)HOA_CL_IMPORT_TYPE_DMA_BUF_ARM) {
                int fd = (int)props[i + 1];
                if (fd >= 0) {
                    const cl_import_properties_arm imp_props[3] = {
                        HOA_CL_IMPORT_TYPE_ARM, HOA_CL_IMPORT_TYPE_DMA_BUF_ARM, 0
                    };
                    return clImportMemoryARM(c, f, imp_props, &fd, sz, err);
                }
            }
        }
    }
    if (g_cl.clCreateBufferWithProperties)
        return g_cl.clCreateBufferWithProperties(c, props, f, sz, hp, err);
    return clCreateBuffer(c, f, sz, hp, err);
}

EXPORT cl_mem clCreateImage(cl_context c, cl_mem_flags f, const cl_image_format *fmt, const cl_image_desc *desc, void *hp, cl_int *err)
{
    ensure_cl_loaded();
    if (!g_cl.clCreateImage) { if (err) *err = HOA_CL_INVALID_OPERATION; return NULL; }
    return g_cl.clCreateImage(c, f, fmt, desc, hp, err);
}

EXPORT cl_mem clCreateImage2D(cl_context c, cl_mem_flags f, const cl_image_format *fmt, size_t w, size_t h, size_t rp, void *hp, cl_int *err)
{
    ensure_cl_loaded();
    if (!g_cl.clCreateImage2D) { if (err) *err = HOA_CL_INVALID_OPERATION; return NULL; }
    return g_cl.clCreateImage2D(c, f, fmt, w, h, rp, hp, err);
}

EXPORT cl_mem clCreateImage3D(cl_context c, cl_mem_flags f, const cl_image_format *fmt, size_t w, size_t h, size_t d, size_t rp, size_t sp, void *hp, cl_int *err)
{
    ensure_cl_loaded();
    if (!g_cl.clCreateImage3D) { if (err) *err = HOA_CL_INVALID_OPERATION; return NULL; }
    return g_cl.clCreateImage3D(c, f, fmt, w, h, d, rp, sp, hp, err);
}

EXPORT cl_int clRetainMemObject(cl_mem m)
{
    ensure_cl_loaded();
    cl_int rc = g_cl.clRetainMemObject ? g_cl.clRetainMemObject(m) : HOA_CL_INVALID_OPERATION;
    if (rc == HOA_CL_SUCCESS && m) {
        pthread_mutex_lock(&g_cl_imp_lock);
        for (int i = 0; i < HOA_CL_MAX_IMPORTS; i++) {
            if (g_cl_imports[i].mem == m) {
                g_cl_imports[i].refcnt++;
                break;
            }
        }
        pthread_mutex_unlock(&g_cl_imp_lock);
    }
    return rc;
}

EXPORT cl_int clReleaseMemObject(cl_mem m)
{
    ensure_cl_loaded();
    hoa_cl_import_t to_free;
    memset(&to_free, 0, sizeof(to_free));
    bool freeing = false;

    if (m) {
        pthread_mutex_lock(&g_cl_imp_lock);
        for (int i = 0; i < HOA_CL_MAX_IMPORTS; i++) {
            if (g_cl_imports[i].mem == m) {
                if (g_cl_imports[i].refcnt > 1u) {
                    g_cl_imports[i].refcnt--;
                } else {
                    to_free = g_cl_imports[i];
                    memset(&g_cl_imports[i], 0, sizeof(g_cl_imports[i]));
                    freeing = true;
                }
                break;
            }
        }
        pthread_mutex_unlock(&g_cl_imp_lock);
    }

    if (freeing && to_free.is_shadow && to_free.is_writable && to_free.dirty &&
        to_free.last_queue && g_cl.clEnqueueReadBuffer && to_free.mapped && to_free.size > 0) {
        hoa_dmabuf_sync(to_free.dup_fd, HOA_DMA_BUF_SYNC_START | HOA_DMA_BUF_SYNC_WRITE);
        (void)g_cl.clEnqueueReadBuffer(to_free.last_queue, to_free.mem, 1 /* CL_TRUE */, 0,
                                       to_free.size, to_free.mapped, 0, NULL, NULL);
        hoa_dmabuf_sync(to_free.dup_fd, HOA_DMA_BUF_SYNC_END | HOA_DMA_BUF_SYNC_WRITE);
    }

    cl_int rc = g_cl.clReleaseMemObject ? g_cl.clReleaseMemObject(m) : HOA_CL_INVALID_OPERATION;

    if (freeing) {
        if (!to_free.is_shadow && to_free.is_writable) {
            hoa_dmabuf_sync(to_free.dup_fd, HOA_DMA_BUF_SYNC_START | HOA_DMA_BUF_SYNC_READ);
            hoa_dmabuf_sync(to_free.dup_fd, HOA_DMA_BUF_SYNC_END | HOA_DMA_BUF_SYNC_READ);
        }
        if (to_free.mapped && to_free.mapped != MAP_FAILED)
            munmap(to_free.mapped, to_free.size);
        if (to_free.dup_fd >= 0)
            close(to_free.dup_fd);
    }
    return rc;
}

EXPORT cl_int clGetImageInfo(cl_mem m, cl_image_info pn, size_t sz, void *val, size_t *ret)
{ ensure_cl_loaded(); return g_cl.clGetImageInfo ? g_cl.clGetImageInfo(m, pn, sz, val, ret) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_program clCreateProgramWithSource(cl_context c, cl_uint cnt, const char **strs, const size_t *lens, cl_int *err)
{
    ensure_cl_loaded();
    if (!g_cl.clCreateProgramWithSource) { if (err) *err = HOA_CL_INVALID_OPERATION; return NULL; }
    return g_cl.clCreateProgramWithSource(c, cnt, strs, lens, err);
}

/* Clean open-source Adreno 750 OpenCL C implementation of ISO 21496-1 / ITU-R BT.2100
 * dual-layer HDR gainmap composition (6 kernels matching VPE BuildProgramCompose ABI).
 * Compiled on-device by Adreno libOpenCL.so when VPE passes Huawei Maleoon hdr_compose.bin. */
static const char kHoaHdrComposeClSrc[] =
"static inline float3 hoa_mat3_mul(float3 v,\n"
"    float m00, float m01, float m02,\n"
"    float m10, float m11, float m12,\n"
"    float m20, float m21, float m22) {\n"
"    return (float3)(m00*v.x + m01*v.y + m02*v.z,\n"
"                    m10*v.x + m11*v.y + m12*v.z,\n"
"                    m20*v.x + m21*v.y + m22*v.z);\n"
"}\n"
"static inline float3 hoa_convert_primaries(float3 c, int srcP, int dstP) {\n"
"    if (srcP == dstP || dstP <= 0 || srcP <= 0) return c;\n"
"    /* 1=BT709/sRGB, 4=BT2020, 6=Display-P3 (D65) */\n"
"    if (srcP == 1 && dstP == 6)\n"
"        return hoa_mat3_mul(c, 0.822462f,0.177538f,0.0f, 0.033194f,0.966806f,0.0f, 0.017083f,0.072397f,0.910520f);\n"
"    if (srcP == 1 && dstP == 4)\n"
"        return hoa_mat3_mul(c, 0.627404f,0.329283f,0.043313f, 0.069097f,0.919540f,0.011362f, 0.016391f,0.088013f,0.895595f);\n"
"    if (srcP == 6 && dstP == 4)\n"
"        return hoa_mat3_mul(c, 0.753833f,0.198597f,0.047570f, 0.045744f,0.941777f,0.012479f, -0.001210f,0.017602f,0.983609f);\n"
"    if (srcP == 6 && dstP == 1)\n"
"        return hoa_mat3_mul(c, 1.224940f,-0.224940f,0.0f, -0.042057f,1.042057f,0.0f, -0.019638f,-0.078636f,1.098274f);\n"
"    if (srcP == 4 && dstP == 6)\n"
"        return hoa_mat3_mul(c, 1.343578f,-0.282180f,-0.061399f, -0.065297f,1.075788f,-0.010490f, 0.002822f,-0.019598f,1.016777f);\n"
"    if (srcP == 4 && dstP == 1)\n"
"        return hoa_mat3_mul(c, 1.660491f,-0.587641f,-0.072850f, -0.124550f,1.132900f,-0.008349f, -0.018151f,-0.100579f,1.118730f);\n"
"    return c;\n"
"}\n"
"static inline float hoa_hlg_oetf_ch(float e) {\n"
"    e = clamp(e, 0.0f, 1.0f);\n"
"    if (e <= (1.0f / 12.0f)) return sqrt(3.0f * e);\n"
"    return 0.17883277f * log(12.0f * e - 0.28466892f) + 0.55991073f;\n"
"}\n"
"static inline float hoa_safe_pow(float x, float y) {\n"
"    return (x <= 0.0f) ? 0.0f : pow(x, y);\n"
"}\n"
"static inline float hoa_pq_oetf_ch(float nits) {\n"
"    float y = clamp(nits * 0.0001f, 0.0f, 1.0f);\n"
"    if (y <= 0.0f) return 0.0f;\n"
"    float ym = pow(y, 0.1593017578125f);\n"
"    return pow((0.8359375f + 18.8515625f * ym) / (1.0f + 18.6875f * ym), 78.84375f);\n"
"}\n"
"static inline ushort hoa_f32_to_f16(float f) {\n"
"    uint x = as_uint(f);\n"
"    uint s = (x >> 16) & 0x8000u;\n"
"    int  e = (int)((x >> 23) & 0xffu) - 127 + 15;\n"
"    uint m = x & 0x7fffffu;\n"
"    if (e <= 0) return (ushort)s;\n"
"    if (e >= 31) return (ushort)(s | 0x7bffu);\n"
"    return (ushort)(s | ((uint)e << 10) | (m >> 13));\n"
"}\n"
"static inline float4 hoa_read_sdr(__global const uchar *buf, __global const float *lut,\n"
"    int x, int y, int w, int h, int stride, int uvOff, int fmt, int primaries) {\n"
"    int rawFmt = (fmt >= 1000) ? (fmt - 1000) : fmt;\n"
"    int limited = (fmt >= 1000) ? 1 : 0;\n"
"    if (rawFmt == 12 || rawFmt == 20) {\n"
"        int rb = (stride >= w * 4) ? stride : (stride * 4);\n"
"        int off = y * rb + x * 4;\n"
"        uchar r = buf[off], g = buf[off+1], b = buf[off+2], a = buf[off+3];\n"
"        if (rawFmt == 20) { uchar t = r; r = b; b = t; }\n"
"        return (float4)(lut[r], lut[g], lut[b], (float)a * (1.0f / 255.0f));\n"
"    }\n"
"    int rb = (stride >= w) ? stride : w;\n"
"    int uvo = (uvOff >= rb * h) ? uvOff : (rb * h);\n"
"    float Y = (float)buf[y * rb + x];\n"
"    int uvIdx = uvo + (y >> 1) * rb + ((x >> 1) << 1);\n"
"    float c0 = (float)buf[uvIdx], c1 = (float)buf[uvIdx + 1];\n"
"    float U = (rawFmt == 25) ? c1 : c0;\n"
"    float V = (rawFmt == 25) ? c0 : c1;\n"
"    float yn = limited ? ((Y - 16.0f) * (1.0f / 219.0f)) : (Y * (1.0f / 255.0f));\n"
"    float un = limited ? ((U - 128.0f) * (1.0f / 224.0f)) : ((U - 128.0f) * (1.0f / 255.0f));\n"
"    float vn = limited ? ((V - 128.0f) * (1.0f / 224.0f)) : ((V - 128.0f) * (1.0f / 255.0f));\n"
"    float kr = (primaries == 4) ? 0.2627f : ((primaries == 1 || primaries == 6) ? 0.2126f : 0.299f);\n"
"    float kb = (primaries == 4) ? 0.0593f : ((primaries == 1 || primaries == 6) ? 0.0722f : 0.114f);\n"
"    float kg = 1.0f - kr - kb;\n"
"    float r = clamp(yn + (2.0f - 2.0f * kr) * vn, 0.0f, 1.0f);\n"
"    float b = clamp(yn + (2.0f - 2.0f * kb) * un, 0.0f, 1.0f);\n"
"    float g = clamp((yn - kr * r - kb * b) / kg, 0.0f, 1.0f);\n"
"    return (float4)(lut[(int)(r*255.0f+0.5f)], lut[(int)(g*255.0f+0.5f)], lut[(int)(b*255.0f+0.5f)], 1.0f);\n"
"}\n"
"static inline float3 hoa_sample_gm_px(__global const uchar *buf, int gx, int gy,\n"
"    int gw, int gh, int gStride, int gFmt, int channels) {\n"
"    gx = clamp(gx, 0, gw - 1); gy = clamp(gy, 0, gh - 1);\n"
"    if (gFmt == 12 || gFmt == 20) {\n"
"        int rb = (gStride >= gw * 4) ? gStride : (gStride * 4);\n"
"        int off = gy * rb + gx * 4;\n"
"        float r = (float)buf[off] * (1.0f / 255.0f);\n"
"        if (channels == 1) return (float3)(r, r, r);\n"
"        float g = (float)buf[off+1] * (1.0f / 255.0f);\n"
"        float b = (float)buf[off+2] * (1.0f / 255.0f);\n"
"        return (gFmt == 20) ? (float3)(b, g, r) : (float3)(r, g, b);\n"
"    }\n"
"    int rb = (gStride >= gw) ? gStride : gw;\n"
"    float v = (float)buf[gy * rb + gx] * (1.0f / 255.0f);\n"
"    return (float3)(v, v, v);\n"
"}\n"
"static inline float3 hoa_sample_gm(__global const uchar *buf, int x, int y,\n"
"    float sx, float sy, int gw, int gh, int gStride, int gFmt, int channels) {\n"
"    float fx = ((float)x + 0.5f) * sx - 0.5f;\n"
"    float fy = ((float)y + 0.5f) * sy - 0.5f;\n"
"    int x0 = (int)floor(fx), y0 = (int)floor(fy);\n"
"    float tx = clamp(fx - (float)x0, 0.0f, 1.0f);\n"
"    float ty = clamp(fy - (float)y0, 0.0f, 1.0f);\n"
"    float3 c00 = hoa_sample_gm_px(buf, x0,   y0,   gw, gh, gStride, gFmt, channels);\n"
"    float3 c10 = hoa_sample_gm_px(buf, x0+1, y0,   gw, gh, gStride, gFmt, channels);\n"
"    float3 c01 = hoa_sample_gm_px(buf, x0,   y0+1, gw, gh, gStride, gFmt, channels);\n"
"    float3 c11 = hoa_sample_gm_px(buf, x0+1, y0+1, gw, gh, gStride, gFmt, channels);\n"
"    return mix(mix(c00, c10, tx), mix(c01, c11, tx), ty);\n"
"}\n"
"static inline float3 hoa_encode_hdr(float3 hdrRel, float maxCll, float invMaxCll,\n"
"    float hlgInvExp, int outPrimaries, int hdrTf) {\n"
"    float3 nits = fmax(hdrRel, (float3)(0.0f)) * 203.0f;\n"
"    if (hdrTf == 0) {\n"
"        return (float3)(hoa_pq_oetf_ch(nits.x), hoa_pq_oetf_ch(nits.y), hoa_pq_oetf_ch(nits.z));\n"
"    }\n"
"    float invLw = (invMaxCll > 0.0f) ? invMaxCll : (1.0f / fmax(maxCll, 1000.0f));\n"
"    float3 disp = clamp(nits * invLw, 0.0f, 1.0f);\n"
"    float3 lw = (outPrimaries == 4) ? (float3)(0.2627f, 0.6780f, 0.0593f)\n"
"              : ((outPrimaries == 6) ? (float3)(0.22897f, 0.69174f, 0.07929f)\n"
"                                     : (float3)(0.2126f, 0.7152f, 0.0722f));\n"
"    float yd = dot(disp, lw);\n"
"    float sc = (yd > 1e-7f) ? pow(yd, hlgInvExp) : 0.0f;\n"
"    float3 sc3 = clamp(disp * sc, 0.0f, 1.0f);\n"
"    return (float3)(hoa_hlg_oetf_ch(sc3.x), hoa_hlg_oetf_ch(sc3.y), hoa_hlg_oetf_ch(sc3.z));\n"
"}\n"
"static inline void hoa_write_hdr_rgb(__global uchar *dst, int x, int y,\n"
"    int hdrW, int hdrStride, int hdrFmt, float3 enc, float alpha) {\n"
"    if (hdrFmt == 34) {\n"
"        int rb = (hdrStride >= hdrW * 4) ? hdrStride : (hdrStride * 4);\n"
"        uint r = (uint)clamp((int)(enc.x * 1023.0f + 0.5f), 0, 1023);\n"
"        uint g = (uint)clamp((int)(enc.y * 1023.0f + 0.5f), 0, 1023);\n"
"        uint b = (uint)clamp((int)(enc.z * 1023.0f + 0.5f), 0, 1023);\n"
"        uint a = (uint)clamp((int)(alpha * 3.0f + 0.5f), 0, 3);\n"
"        *(__global uint *)(dst + y * rb + x * 4) = r | (g << 10) | (b << 20) | (a << 30);\n"
"    } else if (hdrFmt == 39) {\n"
"        int rb = (hdrStride >= hdrW * 8) ? hdrStride : (hdrStride * 8);\n"
"        __global ushort *p = (__global ushort *)(dst + y * rb + x * 8);\n"
"        p[0] = hoa_f32_to_f16(enc.x); p[1] = hoa_f32_to_f16(enc.y);\n"
"        p[2] = hoa_f32_to_f16(enc.z); p[3] = hoa_f32_to_f16(alpha);\n"
"    } else if (hdrFmt == 12 || hdrFmt == 20) {\n"
"        int rb = (hdrStride >= hdrW * 4) ? hdrStride : (hdrStride * 4);\n"
"        int off = y * rb + x * 4;\n"
"        uchar r = (uchar)clamp((int)(enc.x*255.0f+0.5f),0,255);\n"
"        uchar g = (uchar)clamp((int)(enc.y*255.0f+0.5f),0,255);\n"
"        uchar b = (uchar)clamp((int)(enc.z*255.0f+0.5f),0,255);\n"
"        uchar a = (uchar)clamp((int)(alpha*255.0f+0.5f),0,255);\n"
"        dst[off] = (hdrFmt==20)?b:r; dst[off+1] = g; dst[off+2] = (hdrFmt==20)?r:b; dst[off+3] = a;\n"
"    }\n"
"}\n"
"static inline void hoa_compose_tile_vivid(\n"
"    __global const uchar *sdrBuf, __global const uchar *gmBuf,\n"
"    __global uchar *hdrBuf, __global const float *srgbLut,\n"
"    float3 invGamma, float3 gMax, float3 gMin, float3 sdrOff, float3 hdrOff,\n"
"    float maxCll, float invMaxCll,\n"
"    int sdrW, int sdrH, int sdrStride, float gmScaleX, float gmScaleY,\n"
"    int gmW, int gmH, int gmStride, int hdrW, int hdrH, int hdrStride,\n"
"    int sdrUvOff, int gmUvOff, int hdrUvOff, int gmCh, float hlgInvExp, int combineCs,\n"
"    int sdrFmt, int hdrFmt, int gmFmt, int sdrPrimaries, int hdrTf) {\n"
"    int bx = (int)get_global_id(0) * 2;\n"
"    int by = (int)get_global_id(1) * 2;\n"
"    if (bx >= hdrW || by >= hdrH) return;\n"
"    int outP = (combineCs > 0) ? combineCs : sdrPrimaries;\n"
"    float3 sumEnc = (float3)(0.0f); int cnt = 0;\n"
"    for (int dy = 0; dy < 2; dy++) {\n"
"        int y = by + dy; if (y >= hdrH || y >= sdrH) continue;\n"
"        for (int dx = 0; dx < 2; dx++) {\n"
"            int x = bx + dx; if (x >= hdrW || x >= sdrW) continue;\n"
"            float4 sp = hoa_read_sdr(sdrBuf, srgbLut, x, y, sdrW, sdrH, sdrStride, sdrUvOff, sdrFmt, sdrPrimaries);\n"
"            float3 sdrLin = hoa_convert_primaries(sp.xyz, sdrPrimaries, outP);\n"
"            float3 gm = hoa_sample_gm(gmBuf, x, y, gmScaleX, gmScaleY, gmW, gmH, gmStride, gmFmt, gmCh);\n"
"            float3 gLin = (float3)(hoa_safe_pow(gm.x, invGamma.x),\n"
"                                   hoa_safe_pow(gm.y, invGamma.y),\n"
"                                   hoa_safe_pow(gm.z, invGamma.z));\n"
"            float3 logG = gMin + gLin * (gMax - gMin);\n"
"            float3 hdrRel = (sdrLin + sdrOff) * exp2(logG) - hdrOff;\n"
"            int dstP = (hdrFmt == 34 || hdrFmt == 35 || hdrFmt == 36) ? 4 : outP;\n"
"            float3 hdrDst = hoa_convert_primaries(hdrRel, outP, dstP);\n"
"            float3 enc = hoa_encode_hdr(hdrDst, maxCll, invMaxCll, hlgInvExp, dstP, hdrTf);\n"
"            if (hdrFmt == 35 || hdrFmt == 36) {\n"
"                int rb = (hdrStride >= hdrW * 2) ? hdrStride : (hdrStride * 2);\n"
"                float yv = clamp(0.2627f*enc.x + 0.6780f*enc.y + 0.0593f*enc.z, 0.0f, 1.0f);\n"
"                ushort y10 = (ushort)clamp((int)(yv * 876.0f + 64.5f), 0, 1023) << 6;\n"
"                *(__global ushort *)(hdrBuf + y * rb + x * 2) = y10;\n"
"                sumEnc += enc; cnt++;\n"
"            } else {\n"
"                hoa_write_hdr_rgb(hdrBuf, x, y, hdrW, hdrStride, hdrFmt, enc, sp.w);\n"
"            }\n"
"        }\n"
"    }\n"
"    if ((hdrFmt == 35 || hdrFmt == 36) && cnt > 0) {\n"
"        float3 avg = sumEnc / (float)cnt;\n"
"        float yv = 0.2627f*avg.x + 0.6780f*avg.y + 0.0593f*avg.z;\n"
"        float cb = clamp((avg.z - yv) / 1.8814f, -0.5f, 0.5f);\n"
"        float cr = clamp((avg.x - yv) / 1.4746f, -0.5f, 0.5f);\n"
"        ushort u10 = (ushort)clamp((int)(cb * 896.0f + 512.5f), 0, 1023) << 6;\n"
"        ushort v10 = (ushort)clamp((int)(cr * 896.0f + 512.5f), 0, 1023) << 6;\n"
"        int rb = (hdrStride >= hdrW * 2) ? hdrStride : (hdrStride * 2);\n"
"        int uvo = (hdrUvOff >= rb * hdrH) ? hdrUvOff : (rb * hdrH);\n"
"        __global ushort *uv = (__global ushort *)(hdrBuf + uvo + (by >> 1) * rb + ((bx >> 1) << 2));\n"
"        if (hdrFmt == 36) { uv[0] = v10; uv[1] = u10; } else { uv[0] = u10; uv[1] = v10; }\n"
"    }\n"
"}\n"
"#define HOA_VIVID_ARGS \\\n"
"    __global const uchar *sdrBuf, __global const uchar *gmBuf, __global uchar *hdrBuf, __global const float *srgbLut, \\\n"
"    float invGR, float invGG, float invGB, float rMax, float gMax, float bMax, float rMin, float gMin, float bMin, \\\n"
"    float sdrOffR, float sdrOffG, float sdrOffB, float hdrOffR, float hdrOffG, float hdrOffB, \\\n"
"    float maxCll, float invMaxCll, int sdrW, int sdrH, int sdrStride, float gmScaleX, float gmScaleY, \\\n"
"    int gmW, int gmH, int gmStride, int hdrW, int hdrH, int hdrStride, \\\n"
"    int sdrUvOff, int gmUvOff, int hdrUvOff, int gmCh, float hlgInvExp, int combineCs, \\\n"
"    int wmX, int wmY, int wmW, int wmH, int sdrFmt, int hdrFmt, int gmFmt, int sdrP, int hdrTf, \\\n"
"    int sdrOddW, int sdrOddH, int hdrOddW, int hdrOddH\n"
"#define HOA_CALL_VIVID hoa_compose_tile_vivid(sdrBuf,gmBuf,hdrBuf,srgbLut, \\\n"
"    (float3)(invGR,invGG,invGB),(float3)(rMax,gMax,bMax),(float3)(rMin,gMin,bMin), \\\n"
"    (float3)(sdrOffR,sdrOffG,sdrOffB),(float3)(hdrOffR,hdrOffG,hdrOffB),maxCll,invMaxCll, \\\n"
"    sdrW,sdrH,sdrStride,gmScaleX,gmScaleY,gmW,gmH,gmStride,hdrW,hdrH,hdrStride, \\\n"
"    sdrUvOff,gmUvOff,hdrUvOff,gmCh,hlgInvExp,combineCs,sdrFmt,hdrFmt,gmFmt,sdrP,hdrTf)\n"
"__kernel void kernelHDRComposeVividLinear(HOA_VIVID_ARGS) { HOA_CALL_VIVID; }\n"
"__kernel void kernelHDRComposeVividCase1(HOA_VIVID_ARGS) { HOA_CALL_VIVID; }\n"
"__kernel void kernelHDRComposeVividLinearSDR2020(HOA_VIVID_ARGS) { HOA_CALL_VIVID; }\n"
"#define HOA_OLD_ARGS \\\n"
"    __global const uchar *sdrBuf, __global const uchar *gmBuf, __global uchar *hdrBuf, __global const float *srgbLut, \\\n"
"    int sdrW, int sdrH, int sdrStride, float gmScaleX, float gmScaleY, \\\n"
"    int gmW, int gmH, int gmStride, int hdrW, int hdrH, int hdrStride, \\\n"
"    int sdrUvOff, int gmUvOff, int hdrUvOff, int sdrFmt, int hdrFmt, int gmFmt, int sdrP, int hdrTf, \\\n"
"    int sdrOddW, int sdrOddH, int hdrOddW, int hdrOddH\n"
"#define HOA_CALL_OLD hoa_compose_tile_vivid(sdrBuf,gmBuf,hdrBuf,srgbLut, \\\n"
"    (float3)(1.0f),(float3)(2.3f),(float3)(0.0f),(float3)(0.0f),(float3)(0.0f),1000.0f,0.001f, \\\n"
"    sdrW,sdrH,sdrStride,gmScaleX,gmScaleY,gmW,gmH,gmStride,hdrW,hdrH,hdrStride, \\\n"
"    sdrUvOff,gmUvOff,hdrUvOff,1,-0.1666667f,sdrP,sdrFmt,hdrFmt,gmFmt,sdrP,hdrTf)\n"
"__kernel void kernelHDRComposeOld(HOA_OLD_ARGS) { HOA_CALL_OLD; }\n"
"__kernel void kernelHDRComposeOldCase1(HOA_OLD_ARGS) { HOA_CALL_OLD; }\n"
"__kernel void kernelDownscaleCalCurve(\n"
"    __global const uchar *sdrBuf, __global const uchar *hdrBuf, __global uint *outCurve,\n"
"    float scaleX, float offX, float scaleY, float offY,\n"
"    int sdrW, int sdrH, int sdrStride, int hdrW, int hdrH, int hdrStride,\n"
"    int sdrUvOff, int hdrUvOff, int sdrFmt, int hdrFmt, int sdrP, int hdrTf) {\n"
"    int gx = (int)get_global_id(0); int gy = (int)get_global_id(1);\n"
"    if (gx >= 256 || gy >= 256) return;\n"
"    int sx = clamp((int)floor((float)gx * scaleX + offX + 0.5f), 0, sdrW - 1);\n"
"    int sy = clamp((int)floor((float)gy * scaleY + offY + 0.5f), 0, sdrH - 1);\n"
"    int hx = clamp((int)floor(((float)gx + 0.5f) * ((float)hdrW * (1.0f / 256.0f))), 0, hdrW - 1);\n"
"    int hy = clamp((int)floor(((float)gy + 0.5f) * ((float)hdrH * (1.0f / 256.0f))), 0, hdrH - 1);\n"
"    float sdrY = 0.0f;\n"
"    int sRaw = (sdrFmt >= 1000) ? (sdrFmt - 1000) : sdrFmt;\n"
"    if (sRaw == 12 || sRaw == 20) {\n"
"        int rb = (sdrStride >= sdrW * 4) ? sdrStride : (sdrStride * 4);\n"
"        int off = sy * rb + sx * 4;\n"
"        float r = (float)sdrBuf[off], g = (float)sdrBuf[off+1], b = (float)sdrBuf[off+2];\n"
"        if (sRaw == 20) { float t = r; r = b; b = t; }\n"
"        sdrY = 0.2126f * r + 0.7152f * g + 0.0722f * b;\n"
"    } else {\n"
"        int rb = (sdrStride >= sdrW) ? sdrStride : sdrW;\n"
"        sdrY = (float)sdrBuf[sy * rb + sx];\n"
"    }\n"
"    float hdrY = 0.0f;\n"
"    if (hdrFmt == 34) {\n"
"        int rb = (hdrStride >= hdrW * 4) ? hdrStride : (hdrStride * 4);\n"
"        uint px = *(__global const uint *)(hdrBuf + hy * rb + hx * 4);\n"
"        float r = (float)(px & 1023u) * (1.0f / 1023.0f);\n"
"        float g = (float)((px >> 10) & 1023u) * (1.0f / 1023.0f);\n"
"        float b = (float)((px >> 20) & 1023u) * (1.0f / 1023.0f);\n"
"        hdrY = 0.2627f * r + 0.6780f * g + 0.0593f * b;\n"
"    } else if (hdrFmt == 35 || hdrFmt == 36) {\n"
"        int rb = (hdrStride >= hdrW * 2) ? hdrStride : (hdrStride * 2);\n"
"        ushort y16 = *(__global const ushort *)(hdrBuf + hy * rb + hx * 2);\n"
"        hdrY = clamp(((float)(y16 >> 6) - 64.0f) * (1.0f / 876.0f), 0.0f, 1.0f);\n"
"    } else if (hdrFmt == 39) {\n"
"        int rb = (hdrStride >= hdrW * 8) ? hdrStride : (hdrStride * 8);\n"
"        __global const ushort *p = (__global const ushort *)(hdrBuf + hy * rb + hx * 8);\n"
"        uint e0 = (p[0] >> 10) & 31u, m0 = p[0] & 1023u;\n"
"        uint e1 = (p[1] >> 10) & 31u, m1 = p[1] & 1023u;\n"
"        uint e2 = (p[2] >> 10) & 31u, m2 = p[2] & 1023u;\n"
"        float r = (e0 > 0) ? as_float(((e0 + 112u) << 23) | (m0 << 13)) : 0.0f;\n"
"        float g = (e1 > 0) ? as_float(((e1 + 112u) << 23) | (m1 << 13)) : 0.0f;\n"
"        float b = (e2 > 0) ? as_float(((e2 + 112u) << 23) | (m2 << 13)) : 0.0f;\n"
"        hdrY = clamp(0.2627f * r + 0.6780f * g + 0.0593f * b, 0.0f, 1.0f);\n"
"    } else {\n"
"        int rb = (hdrStride >= hdrW * 4) ? hdrStride : (hdrStride * 4);\n"
"        int off = hy * rb + hx * 4;\n"
"        hdrY = (0.2627f*(float)hdrBuf[off] + 0.6780f*(float)hdrBuf[off+1] + 0.0593f*(float)hdrBuf[off+2]) * (1.0f / 255.0f);\n"
"    }\n"
"    int bin = clamp((int)(hdrY * 31.999f), 0, 31);\n"
"    atomic_add(&outCurve[bin], (uint)clamp((int)(sdrY + 0.5f), 0, 255));\n"
"    atomic_add(&outCurve[32 + bin], 1u);\n"
"}\n";

static bool hoa_bin_contains_ascii(const unsigned char *buf, size_t len, const char *needle)
{
    if (!buf || !needle)
        return false;
    size_t nlen = strlen(needle);
    if (nlen == 0 || len < nlen)
        return false;
    for (size_t i = 0; i + nlen <= len; i++) {
        if (buf[i] == (unsigned char)needle[0] && memcmp(buf + i, needle, nlen) == 0)
            return true;
    }
    return false;
}

EXPORT cl_program clCreateProgramWithBinary(cl_context c, cl_uint nd, const cl_device_id *devs, const size_t *lens,
                                            const unsigned char **bins, cl_int *bstat, cl_int *err)
{
    ensure_cl_loaded();
    bool is_maleoon = (nd > 0 && lens && bins && bins[0] && lens[0] >= 4u &&
                       memcmp(bins[0], "CLCC", 4) == 0);
    if (is_maleoon) {
        if (g_cl.clCreateProgramWithSource &&
            hoa_bin_contains_ascii(bins[0], lens[0], "kernelHDRComposeVividLinear")) {
            const char *src = kHoaHdrComposeClSrc;
            size_t slen = strlen(kHoaHdrComposeClSrc);
            cl_int lerr = HOA_CL_SUCCESS;
            cl_program prog = g_cl.clCreateProgramWithSource(c, 1, &src, &slen, &lerr);
            if (bstat) {
                for (cl_uint i = 0; i < nd; i++)
                    bstat[i] = lerr;
            }
            if (err)
                *err = lerr;
            hoa_cl_log("clCreateProgramWithBinary bridged Maleoon hdr_compose.bin -> Adreno CL C err=%d", lerr);
            return prog;
        }
        static uint32_t s_bin_reject_logs = 0;
        if (s_bin_reject_logs < 4u) {
            s_bin_reject_logs++;
            hoa_cl_log("clCreateProgramWithBinary reject foreign CLCC binary nd=%u len0=%zu",
                       nd, lens[0]);
        }
        if (bstat) {
            for (cl_uint i = 0; i < nd; i++)
                bstat[i] = HOA_CL_INVALID_BINARY;
        }
        if (err)
            *err = HOA_CL_INVALID_BINARY;
        return NULL;
    }
    if (!g_cl.clCreateProgramWithBinary) {
        if (err) *err = HOA_CL_INVALID_OPERATION;
        return NULL;
    }
    return g_cl.clCreateProgramWithBinary(c, nd, devs, lens, bins, bstat, err);
}

EXPORT cl_program clCreateProgramWithIL(cl_context c, const void *il, size_t len, cl_int *err)
{
    ensure_cl_loaded();
    if (!g_cl.clCreateProgramWithIL) { if (err) *err = HOA_CL_INVALID_OPERATION; return NULL; }
    return g_cl.clCreateProgramWithIL(c, il, len, err);
}

EXPORT cl_int clRetainProgram(cl_program p)
{ ensure_cl_loaded(); return g_cl.clRetainProgram ? g_cl.clRetainProgram(p) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clReleaseProgram(cl_program p)
{ ensure_cl_loaded(); return g_cl.clReleaseProgram ? g_cl.clReleaseProgram(p) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clBuildProgram(cl_program p, cl_uint nd, const cl_device_id *devs, const char *opts,
                             void (*pfn)(cl_program, void *), void *ud)
{
    ensure_cl_loaded();
    if (!g_cl.clBuildProgram)
        return HOA_CL_INVALID_OPERATION;
    const char *eff_opts = opts;
    char *rewritten = NULL;
    if (opts) {
        const char *flag = "-cl-arm-non-uniform-work-group-size";
        const char *pos = strstr(opts, flag);
        if (pos) {
            const char *repl = strstr(opts, "-cl-std=") ? "" : "-cl-std=CL2.0";
            size_t pre = (size_t)(pos - opts);
            size_t flen = strlen(flag);
            rewritten = (char *)calloc(1, strlen(opts) + strlen(repl) + 8u);
            if (rewritten) {
                memcpy(rewritten, opts, pre);
                strcat(rewritten, repl);
                strcat(rewritten, pos + flen);
                eff_opts = rewritten;
            }
        }
    }
    cl_int rc = g_cl.clBuildProgram(p, nd, devs, eff_opts, pfn, ud);
    if (rc != HOA_CL_SUCCESS && g_cl.clGetProgramBuildInfo && devs && nd > 0 && devs[0]) {
        char logbuf[200];
        memset(logbuf, 0, sizeof(logbuf));
        size_t lsz = 0;
        (void)g_cl.clGetProgramBuildInfo(p, devs[0], HOA_CL_PROGRAM_BUILD_LOG,
                                         sizeof(logbuf) - 1u, logbuf, &lsz);
        hoa_cl_log("clBuildProgram rc=%d log=%.180s", rc, logbuf);
    }
    free(rewritten);
    return rc;
}

EXPORT cl_int clGetProgramInfo(cl_program p, cl_program_info pn, size_t sz, void *val, size_t *ret)
{ ensure_cl_loaded(); return g_cl.clGetProgramInfo ? g_cl.clGetProgramInfo(p, pn, sz, val, ret) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clGetProgramBuildInfo(cl_program p, cl_device_id d, cl_program_build_info pn, size_t sz, void *val, size_t *ret)
{ ensure_cl_loaded(); return g_cl.clGetProgramBuildInfo ? g_cl.clGetProgramBuildInfo(p, d, pn, sz, val, ret) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_kernel clCreateKernel(cl_program p, const char *name, cl_int *err)
{
    ensure_cl_loaded();
    if (!g_cl.clCreateKernel) { if (err) *err = HOA_CL_INVALID_OPERATION; return NULL; }
    return g_cl.clCreateKernel(p, name, err);
}

EXPORT cl_int clRetainKernel(cl_kernel k)
{ ensure_cl_loaded(); return g_cl.clRetainKernel ? g_cl.clRetainKernel(k) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clReleaseKernel(cl_kernel k)
{ ensure_cl_loaded(); return g_cl.clReleaseKernel ? g_cl.clReleaseKernel(k) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clSetKernelArg(cl_kernel k, cl_uint idx, size_t sz, const void *val)
{ ensure_cl_loaded(); return g_cl.clSetKernelArg ? g_cl.clSetKernelArg(k, idx, sz, val) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clSetKernelArgSVMPointer(cl_kernel k, cl_uint idx, const void *val)
{ ensure_cl_loaded(); return g_cl.clSetKernelArgSVMPointer ? g_cl.clSetKernelArgSVMPointer(k, idx, val) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clGetKernelWorkGroupInfo(cl_kernel k, cl_device_id d, cl_kernel_work_group_info pn, size_t sz, void *val, size_t *ret)
{ ensure_cl_loaded(); return g_cl.clGetKernelWorkGroupInfo ? g_cl.clGetKernelWorkGroupInfo(k, d, pn, sz, val, ret) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clGetKernelSubGroupInfoKHR(cl_kernel k, cl_device_id d, cl_kernel_sub_group_info pn,
                                         size_t isz, const void *ival, size_t sz, void *val, size_t *ret)
{
    ensure_cl_loaded();
    return g_cl.clGetKernelSubGroupInfoKHR
               ? g_cl.clGetKernelSubGroupInfoKHR(k, d, pn, isz, ival, sz, val, ret)
               : HOA_CL_INVALID_OPERATION;
}

EXPORT cl_int clWaitForEvents(cl_uint n, const cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clWaitForEvents ? g_cl.clWaitForEvents(n, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clGetEventInfo(cl_event e, cl_event_info pn, size_t sz, void *val, size_t *ret)
{ ensure_cl_loaded(); return g_cl.clGetEventInfo ? g_cl.clGetEventInfo(e, pn, sz, val, ret) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clRetainEvent(cl_event e)
{ ensure_cl_loaded(); return g_cl.clRetainEvent ? g_cl.clRetainEvent(e) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clReleaseEvent(cl_event e)
{ ensure_cl_loaded(); return g_cl.clReleaseEvent ? g_cl.clReleaseEvent(e) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clGetEventProfilingInfo(cl_event e, cl_profiling_info pn, size_t sz, void *val, size_t *ret)
{ ensure_cl_loaded(); return g_cl.clGetEventProfilingInfo ? g_cl.clGetEventProfilingInfo(e, pn, sz, val, ret) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clFlush(cl_command_queue q)
{
    ensure_cl_loaded();
    return g_cl.clFlush ? g_cl.clFlush(q) : HOA_CL_INVALID_OPERATION;
}

EXPORT cl_int clFinish(cl_command_queue q)
{
    ensure_cl_loaded();
    cl_int rc = g_cl.clFinish ? g_cl.clFinish(q) : HOA_CL_INVALID_OPERATION;
    if (rc == HOA_CL_SUCCESS)
        sync_imports_for_queue(q, true);
    return rc;
}

EXPORT cl_int clEnqueueReadBuffer(cl_command_queue q, cl_mem b, cl_bool blk, size_t off, size_t sz, void *p,
                                  cl_uint nw, const cl_event *wl, cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clEnqueueReadBuffer ? g_cl.clEnqueueReadBuffer(q, b, blk, off, sz, p, nw, wl, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clEnqueueReadBufferRect(cl_command_queue q, cl_mem b, cl_bool blk, const size_t *bo, const size_t *ho,
                                      const size_t *reg, size_t brp, size_t bsp, size_t hrp, size_t hsp, void *p,
                                      cl_uint nw, const cl_event *wl, cl_event *ev)
{
    ensure_cl_loaded();
    return g_cl.clEnqueueReadBufferRect
               ? g_cl.clEnqueueReadBufferRect(q, b, blk, bo, ho, reg, brp, bsp, hrp, hsp, p, nw, wl, ev)
               : HOA_CL_INVALID_OPERATION;
}

EXPORT cl_int clEnqueueWriteBuffer(cl_command_queue q, cl_mem b, cl_bool blk, size_t off, size_t sz, const void *p,
                                   cl_uint nw, const cl_event *wl, cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clEnqueueWriteBuffer ? g_cl.clEnqueueWriteBuffer(q, b, blk, off, sz, p, nw, wl, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clEnqueueReadImage(cl_command_queue q, cl_mem im, cl_bool blk, const size_t *orig, const size_t *reg,
                                 size_t rp, size_t sp, void *p, cl_uint nw, const cl_event *wl, cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clEnqueueReadImage ? g_cl.clEnqueueReadImage(q, im, blk, orig, reg, rp, sp, p, nw, wl, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clEnqueueWriteImage(cl_command_queue q, cl_mem im, cl_bool blk, const size_t *orig, const size_t *reg,
                                  size_t rp, size_t sp, const void *p, cl_uint nw, const cl_event *wl, cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clEnqueueWriteImage ? g_cl.clEnqueueWriteImage(q, im, blk, orig, reg, rp, sp, p, nw, wl, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clEnqueueFillImage(cl_command_queue q, cl_mem im, const void *fc, const size_t *orig, const size_t *reg,
                                 cl_uint nw, const cl_event *wl, cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clEnqueueFillImage ? g_cl.clEnqueueFillImage(q, im, fc, orig, reg, nw, wl, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clEnqueueCopyImage(cl_command_queue q, cl_mem src, cl_mem dst, const size_t *so, const size_t *doff,
                                 const size_t *reg, cl_uint nw, const cl_event *wl, cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clEnqueueCopyImage ? g_cl.clEnqueueCopyImage(q, src, dst, so, doff, reg, nw, wl, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clEnqueueCopyImageToBuffer(cl_command_queue q, cl_mem src, cl_mem dst, const size_t *so, const size_t *reg,
                                         size_t doff, cl_uint nw, const cl_event *wl, cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clEnqueueCopyImageToBuffer ? g_cl.clEnqueueCopyImageToBuffer(q, src, dst, so, reg, doff, nw, wl, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clEnqueueCopyBufferToImage(cl_command_queue q, cl_mem src, cl_mem dst, size_t soff, const size_t *doff,
                                         const size_t *reg, cl_uint nw, const cl_event *wl, cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clEnqueueCopyBufferToImage ? g_cl.clEnqueueCopyBufferToImage(q, src, dst, soff, doff, reg, nw, wl, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT void *clEnqueueMapBuffer(cl_command_queue q, cl_mem b, cl_bool blk, cl_map_flags mf, size_t off, size_t sz,
                                cl_uint nw, const cl_event *wl, cl_event *ev, cl_int *err)
{
    ensure_cl_loaded();
    if (!g_cl.clEnqueueMapBuffer) { if (err) *err = HOA_CL_INVALID_OPERATION; return NULL; }
    return g_cl.clEnqueueMapBuffer(q, b, blk, mf, off, sz, nw, wl, ev, err);
}

EXPORT void *clEnqueueMapImage(cl_command_queue q, cl_mem im, cl_bool blk, cl_map_flags mf, const size_t *orig,
                               const size_t *reg, size_t *rp, size_t *sp, cl_uint nw, const cl_event *wl, cl_event *ev, cl_int *err)
{
    ensure_cl_loaded();
    if (!g_cl.clEnqueueMapImage) { if (err) *err = HOA_CL_INVALID_OPERATION; return NULL; }
    return g_cl.clEnqueueMapImage(q, im, blk, mf, orig, reg, rp, sp, nw, wl, ev, err);
}

EXPORT cl_int clEnqueueUnmapMemObject(cl_command_queue q, cl_mem m, void *p, cl_uint nw, const cl_event *wl, cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clEnqueueUnmapMemObject ? g_cl.clEnqueueUnmapMemObject(q, m, p, nw, wl, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clEnqueueNDRangeKernel(cl_command_queue q, cl_kernel k, cl_uint dim, const size_t *gwo,
                                     const size_t *gws, const size_t *lws, cl_uint nw, const cl_event *wl, cl_event *ev)
{
    ensure_cl_loaded();
    if (!g_cl.clEnqueueNDRangeKernel)
        return HOA_CL_INVALID_OPERATION;
    cl_int rc = g_cl.clEnqueueNDRangeKernel(q, k, dim, gwo, gws, lws, nw, wl, ev);
    if ((rc == HOA_CL_INVALID_WORK_GROUP_SIZE || rc == HOA_CL_INVALID_WORK_ITEM_SIZE ||
         rc == HOA_CL_OUT_OF_RESOURCES) && lws != NULL)
        rc = g_cl.clEnqueueNDRangeKernel(q, k, dim, gwo, gws, NULL, nw, wl, ev);
    static uint32_t s_nd_logs = 0;
    if (s_nd_logs < 6u) {
        s_nd_logs++;
        hoa_cl_log("clEnqueueNDRangeKernel dim=%u gws=%zux%zu rc=%d",
                   dim, (gws && dim > 0) ? gws[0] : 0, (gws && dim > 1) ? gws[1] : 0, rc);
    }
    if (rc == HOA_CL_SUCCESS) {
        cl_context qctx = NULL;
        if (q && g_cl.clGetCommandQueueInfo) {
            size_t sz = 0;
            (void)g_cl.clGetCommandQueueInfo(q, HOA_CL_QUEUE_CONTEXT, sizeof(qctx), &qctx, &sz);
        }
        pthread_mutex_lock(&g_cl_imp_lock);
        for (int i = 0; i < HOA_CL_MAX_IMPORTS; i++) {
            hoa_cl_import_t *it = &g_cl_imports[i];
            if (it->mem && it->is_writable && (!qctx || !it->ctx || it->ctx == qctx)) {
                it->last_queue = q;
                it->dirty = true;
            }
        }
        pthread_mutex_unlock(&g_cl_imp_lock);
    }
    return rc;
}

EXPORT void *clSVMAlloc(cl_context c, cl_svm_mem_flags f, size_t sz, cl_uint align)
{ ensure_cl_loaded(); return g_cl.clSVMAlloc ? g_cl.clSVMAlloc(c, f, sz, align) : NULL; }

EXPORT void clSVMFree(cl_context c, void *p)
{ ensure_cl_loaded(); if (g_cl.clSVMFree) g_cl.clSVMFree(c, p); }

EXPORT cl_int clEnqueueSVMMap(cl_command_queue q, cl_bool blk, cl_map_flags f, void *p, size_t sz,
                              cl_uint nw, const cl_event *wl, cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clEnqueueSVMMap ? g_cl.clEnqueueSVMMap(q, blk, f, p, sz, nw, wl, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT cl_int clEnqueueSVMUnmap(cl_command_queue q, void *p, cl_uint nw, const cl_event *wl, cl_event *ev)
{ ensure_cl_loaded(); return g_cl.clEnqueueSVMUnmap ? g_cl.clEnqueueSVMUnmap(q, p, nw, wl, ev) : HOA_CL_INVALID_OPERATION; }

EXPORT void *clGetExtensionFunctionAddress(const char *funcname)
{
    ensure_cl_loaded();
    if (!funcname)
        return NULL;
    if (strcmp(funcname, "clImportMemoryARM") == 0)
        return (void *)(uintptr_t)clImportMemoryARM;
    if (strcmp(funcname, "clCreateBufferWithProperties") == 0)
        return (void *)(uintptr_t)clCreateBufferWithProperties;
    return g_cl.clGetExtensionFunctionAddress ? g_cl.clGetExtensionFunctionAddress(funcname) : NULL;
}

EXPORT void *clGetExtensionFunctionAddressForPlatform(cl_platform_id p, const char *funcname)
{
    ensure_cl_loaded();
    if (!funcname)
        return NULL;
    if (strcmp(funcname, "clImportMemoryARM") == 0)
        return (void *)(uintptr_t)clImportMemoryARM;
    if (strcmp(funcname, "clCreateBufferWithProperties") == 0)
        return (void *)(uintptr_t)clCreateBufferWithProperties;
    if (g_cl.clGetExtensionFunctionAddressForPlatform)
        return g_cl.clGetExtensionFunctionAddressForPlatform(p, funcname);
    return g_cl.clGetExtensionFunctionAddress ? g_cl.clGetExtensionFunctionAddress(funcname) : NULL;
}
