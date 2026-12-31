/* ADR-001-V5c open-source OpenHarmony EGL + GLES 3.x Bridge over Mesa softpipe
 * (Zero-JIT, Zero-LLVM, Zero-execmem — 100% SELinux enforcing=1 compatible).
 *
 * Deployed read-only at /chip_prod/lib64/mesa/libhvgr_v200.so and single-file
 * RO bind-mounted onto /vendor/lib64/passthrough/libhvgr_v200.so, which is the
 * unified symlink target of libEGL_impl.so, libGLESv1_impl.so, libGLESv2_impl.so,
 * and libGLESv3_impl.so.
 *
 * Architecture:
 *   - Loads zero-JIT Mesa softpipe libraries (/chip_prod/lib64/mesa/libEGL_mesa.so.1,
 *     libGLESv2_mesa.so.2, libGLESv1_CM_mesa.so.1) with RTLD_NOW | RTLD_LOCAL to avoid
 *     any symbol collision with OpenHarmony /system/lib64/libEGL.so & libGLESv3.so.
 *   - Uses EGL_PLATFORM_SURFACELESS_MESA + softpipe pbuffer backing surfaces for
 *     OHNativeWindow surfaces, presenting rendered frames via glFinish + glReadPixels
 *     -> OH_NativeWindow_NativeWindowRequestBuffer -> BufferHandle mmap copy ->
 *     OH_NativeWindow_NativeWindowFlushBuffer.
 *   - Supports EGL_NATIVE_BUFFER_OHOS (0x34E1) & EGL_NATIVE_BUFFER_ANDROID (0x3140)
 *     in eglCreateImageKHR + glEGLImageTargetTexture2DOES (both GL_TEXTURE_2D and
 *     GL_TEXTURE_EXTERNAL_OES via backing GL_TEXTURE_2D -> EGL_GL_TEXTURE_2D_KHR).
 *   - Delegates all ~400 GLES 1/2/3 entrypoints via eglGetProcAddress() (verified in
 *     OpenHarmony libEGL.so EglWrapperLoader::LoadGl).
 *
 * Zero commercial bytes. Original open-source glue for isolated ARM64 Lab VM.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "ohos_cxx_abi.h"

#define EXPORT __attribute__((visibility("default")))

/* ---- Minimal EGL / GLES constants (Khronos standard) ---- */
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

typedef uint32_t GLenum;
typedef uint32_t GLuint;
typedef int32_t  GLint;
typedef int32_t  GLsizei;

#define EGL_FALSE                         0
#define EGL_TRUE                          1
#define EGL_DEFAULT_DISPLAY               ((void *)0)
#define EGL_NO_DISPLAY                    ((EGLDisplay)0)
#define EGL_NO_CONTEXT                    ((EGLContext)0)
#define EGL_NO_SURFACE                    ((EGLSurface)0)
#define EGL_NO_IMAGE_KHR                  ((EGLImageKHR)0)
#define EGL_NO_SYNC_KHR                   ((EGLSyncKHR)0)

#define EGL_SUCCESS                       0x3000
#define EGL_NOT_INITIALIZED               0x3001
#define EGL_BAD_ALLOC                     0x3003
#define EGL_BAD_ATTRIBUTE                 0x3004
#define EGL_BAD_CONFIG                    0x3005
#define EGL_BAD_DISPLAY                   0x3008
#define EGL_BAD_MATCH                     0x3009
#define EGL_BAD_PARAMETER                 0x300C
#define EGL_BAD_NATIVE_WINDOW             0x300B
#define EGL_BAD_SURFACE                   0x300D

#define EGL_NONE                          0x3038
#define EGL_PBUFFER_BIT                   0x0001
#define EGL_WINDOW_BIT                    0x0004
#define EGL_SURFACE_TYPE                  0x3033
#define EGL_NATIVE_VISUAL_ID              0x302E
#define EGL_NATIVE_VISUAL_TYPE            0x302F
#define EGL_WIDTH                         0x3057
#define EGL_HEIGHT                        0x3056
#define EGL_EXTENSIONS                    0x3055
#define EGL_VERSION                       0x3054
#define EGL_VENDOR                        0x3053
#define EGL_CLIENT_APIS                   0x308D
#define EGL_LARGEST_PBUFFER               0x3058
#define EGL_GL_TEXTURE_2D_KHR             0x30B1
#define EGL_IMAGE_PRESERVED_KHR           0x30D2
#define EGL_SYNC_FENCE_KHR                0x30F9
#define EGL_SYNC_TYPE_KHR                 0x30F7
#define EGL_SYNC_STATUS_KHR               0x30F1
#define EGL_SIGNALED_KHR                  0x30F2
#define EGL_SYNC_CONDITION_KHR            0x30F8
#define EGL_SYNC_PRIOR_COMMANDS_COMPLETE_KHR 0x30F0
#define EGL_CONDITION_SATISFIED_KHR       0x30F6
#define EGL_BUFFER_AGE_EXT                0x313D
#define EGL_NATIVE_BUFFER_ANDROID         0x3140
#define EGL_RECORDABLE_ANDROID            0x3142
#define EGL_SYNC_NATIVE_FENCE_ANDROID     0x3144
#define EGL_FRAMEBUFFER_TARGET_ANDROID    0x3147
#define EGL_PLATFORM_SURFACELESS_MESA     0x31DD
#define EGL_PLATFORM_OHOS_KHR             0x34E0
#define EGL_NATIVE_BUFFER_OHOS            0x34E1

#define GL_TEXTURE_2D                     0x0DE1
#define GL_TEXTURE_EXTERNAL_OES           0x8D65
#define GL_TEXTURE_BINDING_2D             0x8069
#define GL_TEXTURE_MIN_FILTER             0x2801
#define GL_TEXTURE_MAG_FILTER             0x2800
#define GL_TEXTURE_WRAP_S                 0x2802
#define GL_TEXTURE_WRAP_T                 0x2803
#define GL_LINEAR                         0x2601
#define GL_CLAMP_TO_EDGE                  0x812F
#define GL_RGBA                           0x1908
#define GL_UNSIGNED_BYTE                  0x1401
#define GL_UNPACK_ALIGNMENT               0x0CF5
#define GL_PACK_ALIGNMENT                 0x0D05
#define GL_UNPACK_ROW_LENGTH              0x0CF2
#define GL_UNPACK_SKIP_ROWS               0x0CF3
#define GL_UNPACK_SKIP_PIXELS             0x0CF4
#define GL_PACK_ROW_LENGTH                0x0D02
#define GL_PACK_SKIP_ROWS                 0x0D03
#define GL_PACK_SKIP_PIXELS               0x0D04
#define GL_READ_FRAMEBUFFER               0x8CA8
#define GL_READ_FRAMEBUFFER_BINDING       0x8CAA

/* OpenHarmony external_window.h & display_type.h verified ABI */
#define OHOS_NW_GET_BUFFER_GEOMETRY       1
#define OHOS_NW_GET_FORMAT                2
#define OHOS_PIXEL_FMT_RGB_565            3
#define OHOS_PIXEL_FMT_RGBX_8888          11
#define OHOS_PIXEL_FMT_RGBA_8888          12
#define OHOS_PIXEL_FMT_BGRA_8888          20
#define OHOS_PIXEL_FMT_YCBCR_420_SP       24
#define OHOS_PIXEL_FMT_YCRCB_420_SP       25
#define OHOS_PIXEL_FMT_YCBCR_420_P        22
#define OHOS_PIXEL_FMT_YCRCB_420_P        23

typedef struct {
    struct {
        int32_t x;
        int32_t y;
        uint32_t w;
        uint32_t h;
    } *rects;
    int32_t rectNumber;
} OHOSRegion;

/* ---- HiLog bridge (resolved dynamically, never hard-linked) ---- */
typedef int (*hilog_print_fn)(int type, int level, unsigned int domain,
                              const char *tag, const char *fmt, ...);
static hilog_print_fn g_hilog = NULL;
static int g_hilog_probed = 0;

static void egl_log(const char *fmt, ...)
{
    if (!g_hilog_probed) {
        g_hilog_probed = 1;
        g_hilog = (hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");
    }
    if (!g_hilog) return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_hilog(3 /* LOG_CORE */, 4 /* LOG_INFO */, 0xD001400u, "HOA_V5C_EGL",
            "%{public}s", buf);
}

/* ---- Dynamically loaded Mesa & OHNativeWindow function pointers ---- */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_loaded = 0;
static void *g_egl_lib = NULL;
static void *g_gles2_lib = NULL;
static void *g_gles1_lib = NULL;
static void *g_nw_lib = NULL;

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
    EGLSurface (*eglCreatePbufferSurface)(EGLDisplay, EGLConfig, const EGLint *);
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
    EGLBoolean (*eglSwapBuffers)(EGLDisplay, EGLSurface);
    EGLBoolean (*eglCopyBuffers)(EGLDisplay, EGLSurface, void *);
    __eglMustCastToProperFunctionPointerType (*eglGetProcAddress)(const char *);
    EGLImage   (*eglCreateImage)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLAttrib *);
    EGLBoolean (*eglDestroyImage)(EGLDisplay, EGLImage);
    EGLImageKHR (*eglCreateImageKHR)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLint *);
    EGLBoolean (*eglDestroyImageKHR)(EGLDisplay, EGLImageKHR);
    EGLSync    (*eglCreateSync)(EGLDisplay, EGLenum, const EGLAttrib *);
    EGLBoolean (*eglDestroySync)(EGLDisplay, EGLSync);
    EGLint     (*eglClientWaitSync)(EGLDisplay, EGLSync, EGLint, EGLTimeKHR);
    EGLBoolean (*eglGetSyncAttrib)(EGLDisplay, EGLSync, EGLint, EGLAttrib *);
    EGLBoolean (*eglWaitSync)(EGLDisplay, EGLSync, EGLint);

    /* GLES2 helpers from libGLESv2_mesa */
    void   (*glFinish)(void);
    void   (*glReadPixels)(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void *);
    void   (*glGetIntegerv)(GLenum, GLint *);
    void   (*glPixelStorei)(GLenum, GLint);
    void   (*glGenTextures)(GLsizei, GLuint *);
    void   (*glDeleteTextures)(GLsizei, const GLuint *);
    void   (*glBindTexture)(GLenum, GLuint);
    void   (*glTexParameteri)(GLenum, GLenum, GLint);
    void   (*glTexImage2D)(GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void *);
    void   (*glBindFramebuffer)(GLenum, GLuint);
    void   (*glEGLImageTargetTexture2DOES)(GLenum, EGLImageKHR);

    /* OH_NativeWindow helpers from libnative_window.so */
    int32_t (*nwHandleOpt)(void *win, int code, ...);
    int32_t (*nwRequestBuffer)(void *win, void **buf, int *fenceFd);
    int32_t (*nwFlushBuffer)(void *win, void *buf, int fenceFd, OHOSRegion region);
    int32_t (*nwAbortBuffer)(void *win, void *buf);
    BufferHandle *(*nwGetBufferHandle)(void *buf);
    int32_t (*nwObjRef)(void *obj);
    int32_t (*nwObjUnref)(void *obj);
} m;

static void *lookup_nw(const char *sym)
{
    void *p = dlsym(RTLD_DEFAULT, sym);
    if (!p && g_nw_lib) p = dlsym(g_nw_lib, sym);
    return p;
}

static int ensure_mesa_loaded(void)
{
    pthread_mutex_lock(&g_lock);
    if (g_loaded) {
        int ok = (g_egl_lib != NULL && g_gles2_lib != NULL);
        pthread_mutex_unlock(&g_lock);
        return ok;
    }
    g_loaded = 1;

    setenv("GALLIUM_DRIVER", "softpipe", 1);
    setenv("LIBGL_ALWAYS_SOFTWARE", "1", 1);
    setenv("LIBGL_DRIVERS_PATH", "/chip_prod/lib64/mesa", 1);
    setenv("MESA_LOADER_DRIVER_OVERRIDE", "swrast", 1);
    setenv("EGL_PLATFORM", "surfaceless", 1);
    setenv("MESA_SHADER_CACHE_DISABLE", "true", 1);

    /* Pre-load shared glapi (optional depending on Mesa 24.3 build layout) */
    (void)dlopen("/chip_prod/lib64/mesa/libglapi.so.0", RTLD_NOW | RTLD_LOCAL);

    g_egl_lib = dlopen("/chip_prod/lib64/mesa/libEGL_mesa.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!g_egl_lib) {
        egl_log("dlopen libEGL_mesa.so.1 failed: %s", dlerror() ? dlerror() : "?");
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    g_gles2_lib = dlopen("/chip_prod/lib64/mesa/libGLESv2_mesa.so.2", RTLD_NOW | RTLD_LOCAL);
    if (!g_gles2_lib) {
        egl_log("dlopen libGLESv2_mesa.so.2 failed: %s", dlerror() ? dlerror() : "?");
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    g_gles1_lib = dlopen("/chip_prod/lib64/mesa/libGLESv1_CM_mesa.so.1", RTLD_NOW | RTLD_LOCAL);

    g_nw_lib = dlopen("libnative_window.so", RTLD_NOW | RTLD_LOCAL);
    if (!g_nw_lib) {
        g_nw_lib = dlopen("/system/lib64/chipset-sdk-sp/libnative_window.so", RTLD_NOW | RTLD_LOCAL);
    }

#define LOAD_EGL(fn) m.fn = dlsym(g_egl_lib, #fn)
    LOAD_EGL(eglGetDisplay);
    LOAD_EGL(eglGetPlatformDisplay);
    LOAD_EGL(eglInitialize);
    LOAD_EGL(eglTerminate);
    LOAD_EGL(eglGetError);
    LOAD_EGL(eglQueryString);
    LOAD_EGL(eglGetConfigs);
    LOAD_EGL(eglChooseConfig);
    LOAD_EGL(eglGetConfigAttrib);
    LOAD_EGL(eglCreatePbufferSurface);
    LOAD_EGL(eglCreatePbufferFromClientBuffer);
    LOAD_EGL(eglDestroySurface);
    LOAD_EGL(eglQuerySurface);
    LOAD_EGL(eglBindAPI);
    LOAD_EGL(eglQueryAPI);
    LOAD_EGL(eglWaitClient);
    LOAD_EGL(eglReleaseThread);
    LOAD_EGL(eglSurfaceAttrib);
    LOAD_EGL(eglBindTexImage);
    LOAD_EGL(eglReleaseTexImage);
    LOAD_EGL(eglSwapInterval);
    LOAD_EGL(eglCreateContext);
    LOAD_EGL(eglDestroyContext);
    LOAD_EGL(eglMakeCurrent);
    LOAD_EGL(eglGetCurrentContext);
    LOAD_EGL(eglGetCurrentSurface);
    LOAD_EGL(eglGetCurrentDisplay);
    LOAD_EGL(eglQueryContext);
    LOAD_EGL(eglWaitGL);
    LOAD_EGL(eglWaitNative);
    LOAD_EGL(eglSwapBuffers);
    LOAD_EGL(eglCopyBuffers);
    LOAD_EGL(eglGetProcAddress);
    LOAD_EGL(eglCreateImage);
    LOAD_EGL(eglDestroyImage);
    LOAD_EGL(eglCreateSync);
    LOAD_EGL(eglDestroySync);
    LOAD_EGL(eglClientWaitSync);
    LOAD_EGL(eglGetSyncAttrib);
    LOAD_EGL(eglWaitSync);
#undef LOAD_EGL

    if (m.eglGetProcAddress) {
        m.eglGetPlatformDisplayEXT = (void *)m.eglGetProcAddress("eglGetPlatformDisplayEXT");
        m.eglCreateImageKHR = (void *)m.eglGetProcAddress("eglCreateImageKHR");
        m.eglDestroyImageKHR = (void *)m.eglGetProcAddress("eglDestroyImageKHR");
        m.glEGLImageTargetTexture2DOES = (void *)m.eglGetProcAddress("glEGLImageTargetTexture2DOES");
    }

#define LOAD_GL(fn) m.fn = dlsym(g_gles2_lib, #fn)
    LOAD_GL(glFinish);
    LOAD_GL(glReadPixels);
    LOAD_GL(glGetIntegerv);
    LOAD_GL(glPixelStorei);
    LOAD_GL(glGenTextures);
    LOAD_GL(glDeleteTextures);
    LOAD_GL(glBindTexture);
    LOAD_GL(glTexParameteri);
    LOAD_GL(glTexImage2D);
    LOAD_GL(glBindFramebuffer);
#undef LOAD_GL

    m.nwHandleOpt = lookup_nw("OH_NativeWindow_NativeWindowHandleOpt");
    m.nwRequestBuffer = lookup_nw("OH_NativeWindow_NativeWindowRequestBuffer");
    m.nwFlushBuffer = lookup_nw("OH_NativeWindow_NativeWindowFlushBuffer");
    m.nwAbortBuffer = lookup_nw("OH_NativeWindow_NativeWindowAbortBuffer");
    m.nwGetBufferHandle = lookup_nw("OH_NativeWindow_GetBufferHandleFromNative");
    m.nwObjRef = lookup_nw("OH_NativeWindow_NativeObjectReference");
    m.nwObjUnref = lookup_nw("OH_NativeWindow_NativeObjectUnreference");

    egl_log("mesa softpipe loaded egl=%p gles2=%p nw_req=%p nw_flush=%p",
            g_egl_lib, g_gles2_lib, (void *)m.nwRequestBuffer, (void *)m.nwFlushBuffer);
    pthread_mutex_unlock(&g_lock);
    return 1;
}

/* ---- Tracked Window Surfaces (OHNativeWindow <-> Mesa pbuffer) ---- */
#define MAX_WIN_SURFACES 256

typedef struct {
    int in_use;
    EGLDisplay dpy;
    EGLConfig config;
    EGLSurface pbuf;
    void *win;
    int32_t width;
    int32_t height;
    uint8_t *readback;
    size_t readback_cap;
    uint32_t swap_count;
} WinSurf;

static WinSurf g_surfs[MAX_WIN_SURFACES];
static pthread_mutex_t g_surf_lock = PTHREAD_MUTEX_INITIALIZER;

static WinSurf *find_surf_locked(EGLSurface s)
{
    if (!s) return NULL;
    for (int i = 0; i < MAX_WIN_SURFACES; i++) {
        if (g_surfs[i].in_use && g_surfs[i].pbuf == s) return &g_surfs[i];
    }
    return NULL;
}

static WinSurf *alloc_surf_locked(void)
{
    for (int i = 0; i < MAX_WIN_SURFACES; i++) {
        if (!g_surfs[i].in_use) {
            memset(&g_surfs[i], 0, sizeof(g_surfs[i]));
            g_surfs[i].in_use = 1;
            return &g_surfs[i];
        }
    }
    return NULL;
}

static void query_win_geom(void *win, int32_t *w_out, int32_t *h_out)
{
    int32_t h = 0, w = 0;
    if (win && m.nwHandleOpt) {
        /* Verified OpenHarmony external_window.h: GET_BUFFER_GEOMETRY takes (&height, &width)! */
        (void)m.nwHandleOpt(win, OHOS_NW_GET_BUFFER_GEOMETRY, &h, &w);
    }
    if (w <= 0 || w > 8192) w = 720;
    if (h <= 0 || h > 8192) h = 1280;
    *w_out = w;
    *h_out = h;
}

/* ---- Tracked NativeBuffer EGLImages (EGL_NATIVE_BUFFER_OHOS) ---- */
#define HOA_IMG_MAGIC 0x484F4149u
#define HOA_SYNC_MAGIC 0x484F4153u

typedef struct {
    uint32_t magic;
    EGLDisplay dpy;
    void *nwb;
    GLuint backing_tex;
    EGLImageKHR mesa_img;
} HoaEglImage;

typedef struct {
    uint32_t magic;
    EGLenum type;
    EGLint status;
} HoaEglSync;

/* ---- Core EGL Exports ---- */
static EGLDisplay get_surfaceless_display(void)
{
    if (!ensure_mesa_loaded()) return EGL_NO_DISPLAY;
    if (m.eglGetPlatformDisplay) {
        EGLDisplay d = m.eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA,
                                               EGL_DEFAULT_DISPLAY, NULL);
        if (d != EGL_NO_DISPLAY) return d;
    }
    if (m.eglGetPlatformDisplayEXT) {
        EGLDisplay d = m.eglGetPlatformDisplayEXT(EGL_PLATFORM_SURFACELESS_MESA,
                                                  EGL_DEFAULT_DISPLAY, NULL);
        if (d != EGL_NO_DISPLAY) return d;
    }
    return m.eglGetDisplay ? m.eglGetDisplay(EGL_DEFAULT_DISPLAY) : EGL_NO_DISPLAY;
}

EXPORT EGLDisplay eglGetDisplay(void *display_id)
{
    (void)display_id;
    return get_surfaceless_display();
}

EXPORT EGLDisplay eglGetPlatformDisplay(EGLenum platform, void *native_display,
                                        const EGLAttrib *attrib_list)
{
    (void)platform;
    (void)native_display;
    (void)attrib_list;
    return get_surfaceless_display();
}

EXPORT EGLDisplay eglGetPlatformDisplayEXT(EGLenum platform, void *native_display,
                                           const EGLint *attrib_list)
{
    (void)platform;
    (void)native_display;
    (void)attrib_list;
    return get_surfaceless_display();
}

EXPORT EGLBoolean eglInitialize(EGLDisplay dpy, EGLint *major, EGLint *minor)
{
    if (!ensure_mesa_loaded() || !m.eglInitialize) return EGL_FALSE;
    EGLint maj = 0, min = 0;
    EGLBoolean ok = m.eglInitialize(dpy, &maj, &min);
    if (major) *major = maj;
    if (minor) *minor = min;
    static int logged = 0;
    if (!logged) {
        logged = 1;
        egl_log("eglInitialize dpy=%p ok=%u ver=%d.%d", dpy, ok, maj, min);
    }
    return ok;
}

EXPORT EGLBoolean eglTerminate(EGLDisplay dpy)
{
    if (!ensure_mesa_loaded() || !m.eglTerminate) return EGL_FALSE;
    return m.eglTerminate(dpy);
}

EXPORT EGLint eglGetError(void)
{
    if (!ensure_mesa_loaded() || !m.eglGetError) return EGL_NOT_INITIALIZED;
    return m.eglGetError();
}

static char g_ext_buf[4096];
static int g_ext_ready = 0;

EXPORT const char *eglQueryString(EGLDisplay dpy, EGLint name)
{
    if (!ensure_mesa_loaded() || !m.eglQueryString) return NULL;
    const char *base = m.eglQueryString(dpy, name);
    if (name == EGL_EXTENSIONS && dpy != EGL_NO_DISPLAY) {
        pthread_mutex_lock(&g_lock);
        if (!g_ext_ready) {
            static const char extra[] =
                " EGL_KHR_image EGL_KHR_image_base EGL_KHR_gl_texture_2D_image"
                " EGL_KHR_fence_sync EGL_KHR_wait_sync EGL_ANDROID_native_fence_sync"
                " EGL_ANDROID_image_native_buffer EGL_OHOS_image_native_buffer"
                " EGL_KHR_swap_buffers_with_damage EGL_EXT_swap_buffers_with_damage"
                " EGL_KHR_partial_update EGL_KHR_surfaceless_context"
                " EGL_ANDROID_recordable EGL_ANDROID_presentation_time"
                " EGL_ANDROID_get_native_client_buffer EGL_EXT_buffer_age";
            snprintf(g_ext_buf, sizeof(g_ext_buf), "%s%s", base ? base : "", extra);
            g_ext_ready = 1;
        }
        pthread_mutex_unlock(&g_lock);
        return g_ext_buf;
    }
    return base;
}

EXPORT EGLBoolean eglGetConfigs(EGLDisplay dpy, EGLConfig *configs,
                                EGLint config_size, EGLint *num_config)
{
    if (!ensure_mesa_loaded() || !m.eglGetConfigs) return EGL_FALSE;
    return m.eglGetConfigs(dpy, configs, config_size, num_config);
}

EXPORT EGLBoolean eglChooseConfig(EGLDisplay dpy, const EGLint *attrib_list,
                                  EGLConfig *configs, EGLint config_size,
                                  EGLint *num_config)
{
    if (!ensure_mesa_loaded() || !m.eglChooseConfig) return EGL_FALSE;
    EGLint filtered[128];
    int out = 0;
    if (attrib_list) {
        for (int i = 0; attrib_list[i] != EGL_NONE && out < 124; i += 2) {
            EGLint k = attrib_list[i];
            EGLint v = attrib_list[i + 1];
            if (k == EGL_RECORDABLE_ANDROID || k == EGL_FRAMEBUFFER_TARGET_ANDROID ||
                k == EGL_NATIVE_VISUAL_ID || k == EGL_NATIVE_VISUAL_TYPE) {
                continue;
            }
            if (k == EGL_SURFACE_TYPE) {
                v = (v & ~EGL_WINDOW_BIT) | EGL_PBUFFER_BIT;
            }
            filtered[out++] = k;
            filtered[out++] = v;
        }
    }
    filtered[out] = EGL_NONE;
    EGLBoolean ok = m.eglChooseConfig(dpy, filtered, configs, config_size, num_config);
    if (ok && num_config && *num_config == 0) {
        /* Fallback to minimal RGBA8/ES2 config if caller requested exotic bits */
        static const EGLint fallback[] = {
            EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
            EGL_NONE
        };
        ok = m.eglChooseConfig(dpy, fallback, configs, config_size, num_config);
    }
    return ok;
}

EXPORT EGLBoolean eglGetConfigAttrib(EGLDisplay dpy, EGLConfig config,
                                     EGLint attribute, EGLint *value)
{
    if (!ensure_mesa_loaded() || !m.eglGetConfigAttrib) return EGL_FALSE;
    if (attribute == EGL_RECORDABLE_ANDROID || attribute == EGL_FRAMEBUFFER_TARGET_ANDROID) {
        if (value) *value = EGL_TRUE;
        return EGL_TRUE;
    }
    EGLBoolean ok = m.eglGetConfigAttrib(dpy, config, attribute, value);
    if (ok && value) {
        if (attribute == EGL_SURFACE_TYPE) {
            *value |= EGL_WINDOW_BIT | EGL_PBUFFER_BIT;
        } else if (attribute == EGL_NATIVE_VISUAL_ID && *value == 0) {
            *value = OHOS_PIXEL_FMT_RGBA_8888;
        }
    }
    return ok;
}

EXPORT EGLSurface eglCreateWindowSurface(EGLDisplay dpy, EGLConfig config,
                                         void *win, const EGLint *attrib_list)
{
    (void)attrib_list;
    if (!ensure_mesa_loaded() || !m.eglCreatePbufferSurface) return EGL_NO_SURFACE;
    if (!win) return EGL_NO_SURFACE;

    int32_t w = 720, h = 1280;
    query_win_geom(win, &w, &h);

    EGLint pb_attrs[] = {
        EGL_WIDTH, w,
        EGL_HEIGHT, h,
        EGL_NONE
    };
    EGLSurface pbuf = m.eglCreatePbufferSurface(dpy, config, pb_attrs);
    if (pbuf == EGL_NO_SURFACE) {
        egl_log("eglCreateWindowSurface pbuf failed w=%d h=%d err=0x%x",
                w, h, m.eglGetError ? m.eglGetError() : 0);
        return EGL_NO_SURFACE;
    }

    if (m.nwObjRef) (void)m.nwObjRef(win);

    pthread_mutex_lock(&g_surf_lock);
    WinSurf *ws = alloc_surf_locked();
    if (!ws) {
        pthread_mutex_unlock(&g_surf_lock);
        if (m.nwObjUnref) (void)m.nwObjUnref(win);
        if (m.eglDestroySurface) (void)m.eglDestroySurface(dpy, pbuf);
        return EGL_NO_SURFACE;
    }
    ws->dpy = dpy;
    ws->config = config;
    ws->pbuf = pbuf;
    ws->win = win;
    ws->width = w;
    ws->height = h;
    pthread_mutex_unlock(&g_surf_lock);

    egl_log("eglCreateWindowSurface win=%p pbuf=%p %dx%d", win, pbuf, w, h);
    return pbuf;
}

EXPORT EGLSurface eglCreatePlatformWindowSurface(EGLDisplay dpy, EGLConfig config,
                                                 void *native_window,
                                                 const EGLAttrib *attrib_list)
{
    (void)attrib_list;
    return eglCreateWindowSurface(dpy, config, native_window, NULL);
}

EXPORT EGLSurface eglCreatePbufferSurface(EGLDisplay dpy, EGLConfig config,
                                          const EGLint *attrib_list)
{
    if (!ensure_mesa_loaded() || !m.eglCreatePbufferSurface) return EGL_NO_SURFACE;
    return m.eglCreatePbufferSurface(dpy, config, attrib_list);
}

EXPORT EGLSurface eglCreatePixmapSurface(EGLDisplay dpy, EGLConfig config,
                                         void *pixmap, const EGLint *attrib_list)
{
    (void)dpy; (void)config; (void)pixmap; (void)attrib_list;
    return EGL_NO_SURFACE;
}

EXPORT EGLSurface eglCreatePlatformPixmapSurface(EGLDisplay dpy, EGLConfig config,
                                                 void *pixmap, const EGLAttrib *attrib_list)
{
    (void)dpy; (void)config; (void)pixmap; (void)attrib_list;
    return EGL_NO_SURFACE;
}

EXPORT EGLSurface eglCreatePbufferFromClientBuffer(EGLDisplay dpy, EGLenum buftype,
                                                   EGLClientBuffer buffer,
                                                   EGLConfig config,
                                                   const EGLint *attrib_list)
{
    if (!ensure_mesa_loaded() || !m.eglCreatePbufferFromClientBuffer) return EGL_NO_SURFACE;
    return m.eglCreatePbufferFromClientBuffer(dpy, buftype, buffer, config, attrib_list);
}

EXPORT EGLBoolean eglDestroySurface(EGLDisplay dpy, EGLSurface surface)
{
    if (!ensure_mesa_loaded() || !m.eglDestroySurface) return EGL_FALSE;
    void *win_to_unref = NULL;
    uint8_t *rb_to_free = NULL;
    pthread_mutex_lock(&g_surf_lock);
    WinSurf *ws = find_surf_locked(surface);
    if (ws) {
        win_to_unref = ws->win;
        rb_to_free = ws->readback;
        memset(ws, 0, sizeof(*ws));
    }
    pthread_mutex_unlock(&g_surf_lock);
    if (rb_to_free) free(rb_to_free);
    if (win_to_unref && m.nwObjUnref) (void)m.nwObjUnref(win_to_unref);
    return m.eglDestroySurface(dpy, surface);
}

EXPORT EGLBoolean eglQuerySurface(EGLDisplay dpy, EGLSurface surface,
                                  EGLint attribute, EGLint *value)
{
    if (!ensure_mesa_loaded() || !m.eglQuerySurface) return EGL_FALSE;
    if (attribute == EGL_BUFFER_AGE_EXT) {
        if (value) *value = 0;
        return EGL_TRUE;
    }
    pthread_mutex_lock(&g_surf_lock);
    WinSurf *ws = find_surf_locked(surface);
    if (ws && (attribute == EGL_WIDTH || attribute == EGL_HEIGHT)) {
        int32_t w = ws->width, h = ws->height;
        pthread_mutex_unlock(&g_surf_lock);
        if (value) *value = (attribute == EGL_WIDTH) ? w : h;
        return EGL_TRUE;
    }
    pthread_mutex_unlock(&g_surf_lock);
    return m.eglQuerySurface(dpy, surface, attribute, value);
}

EXPORT EGLBoolean eglBindAPI(EGLenum api)
{
    if (!ensure_mesa_loaded() || !m.eglBindAPI) return EGL_FALSE;
    return m.eglBindAPI(api);
}

EXPORT EGLenum eglQueryAPI(void)
{
    if (!ensure_mesa_loaded() || !m.eglQueryAPI) return 0;
    return m.eglQueryAPI();
}

EXPORT EGLBoolean eglWaitClient(void)
{
    if (!ensure_mesa_loaded() || !m.eglWaitClient) return EGL_FALSE;
    return m.eglWaitClient();
}

EXPORT EGLBoolean eglReleaseThread(void)
{
    if (!ensure_mesa_loaded() || !m.eglReleaseThread) return EGL_FALSE;
    return m.eglReleaseThread();
}

EXPORT EGLBoolean eglSurfaceAttrib(EGLDisplay dpy, EGLSurface surface,
                                   EGLint attribute, EGLint value)
{
    if (!ensure_mesa_loaded() || !m.eglSurfaceAttrib) return EGL_FALSE;
    return m.eglSurfaceAttrib(dpy, surface, attribute, value);
}

EXPORT EGLBoolean eglBindTexImage(EGLDisplay dpy, EGLSurface surface, EGLint buffer)
{
    if (!ensure_mesa_loaded() || !m.eglBindTexImage) return EGL_FALSE;
    return m.eglBindTexImage(dpy, surface, buffer);
}

EXPORT EGLBoolean eglReleaseTexImage(EGLDisplay dpy, EGLSurface surface, EGLint buffer)
{
    if (!ensure_mesa_loaded() || !m.eglReleaseTexImage) return EGL_FALSE;
    return m.eglReleaseTexImage(dpy, surface, buffer);
}

EXPORT EGLBoolean eglSwapInterval(EGLDisplay dpy, EGLint interval)
{
    (void)dpy; (void)interval;
    return EGL_TRUE;
}

EXPORT EGLContext eglCreateContext(EGLDisplay dpy, EGLConfig config,
                                   EGLContext share_context,
                                   const EGLint *attrib_list)
{
    if (!ensure_mesa_loaded() || !m.eglCreateContext) return EGL_NO_CONTEXT;
    EGLContext ctx = m.eglCreateContext(dpy, config, share_context, attrib_list);
    static int logged = 0;
    if (!logged) {
        logged = 1;
        egl_log("eglCreateContext dpy=%p cfg=%p ctx=%p err=0x%x",
                dpy, config, ctx, ctx ? EGL_SUCCESS : (m.eglGetError ? m.eglGetError() : 0));
    }
    return ctx;
}

EXPORT EGLBoolean eglDestroyContext(EGLDisplay dpy, EGLContext ctx)
{
    if (!ensure_mesa_loaded() || !m.eglDestroyContext) return EGL_FALSE;
    return m.eglDestroyContext(dpy, ctx);
}

EXPORT EGLBoolean eglMakeCurrent(EGLDisplay dpy, EGLSurface draw,
                                 EGLSurface read, EGLContext ctx)
{
    if (!ensure_mesa_loaded() || !m.eglMakeCurrent) return EGL_FALSE;
    return m.eglMakeCurrent(dpy, draw, read, ctx);
}

EXPORT EGLContext eglGetCurrentContext(void)
{
    if (!ensure_mesa_loaded() || !m.eglGetCurrentContext) return EGL_NO_CONTEXT;
    return m.eglGetCurrentContext();
}

EXPORT EGLSurface eglGetCurrentSurface(EGLint readdraw)
{
    if (!ensure_mesa_loaded() || !m.eglGetCurrentSurface) return EGL_NO_SURFACE;
    return m.eglGetCurrentSurface(readdraw);
}

EXPORT EGLDisplay eglGetCurrentDisplay(void)
{
    if (!ensure_mesa_loaded() || !m.eglGetCurrentDisplay) return EGL_NO_DISPLAY;
    return m.eglGetCurrentDisplay();
}

EXPORT EGLBoolean eglQueryContext(EGLDisplay dpy, EGLContext ctx,
                                  EGLint attribute, EGLint *value)
{
    if (!ensure_mesa_loaded() || !m.eglQueryContext) return EGL_FALSE;
    return m.eglQueryContext(dpy, ctx, attribute, value);
}

EXPORT EGLBoolean eglWaitGL(void)
{
    if (!ensure_mesa_loaded() || !m.eglWaitGL) return EGL_FALSE;
    return m.eglWaitGL();
}

EXPORT EGLBoolean eglWaitNative(EGLint engine)
{
    if (!ensure_mesa_loaded() || !m.eglWaitNative) return EGL_FALSE;
    return m.eglWaitNative(engine);
}

EXPORT EGLBoolean eglCopyBuffers(EGLDisplay dpy, EGLSurface surface, void *target)
{
    if (!ensure_mesa_loaded() || !m.eglCopyBuffers) return EGL_FALSE;
    return m.eglCopyBuffers(dpy, surface, target);
}

static void copy_rgba_to_buffer_handle(const uint8_t *src_gl, int32_t sw, int32_t sh,
                                       BufferHandle *bh)
{
    if (!src_gl || !bh || bh->width <= 0 || bh->height <= 0 || bh->stride <= 0 || bh->size <= 0)
        return;

    uint8_t *dst = (uint8_t *)bh->virAddr;
    int did_mmap = 0;
    if (!dst) {
        if (bh->fd < 0) return;
        void *p = mmap(NULL, (size_t)bh->size, PROT_READ | PROT_WRITE, MAP_SHARED, bh->fd, 0);
        if (p == MAP_FAILED) return;
        dst = (uint8_t *)p;
        did_mmap = 1;
    }

    int32_t cw = (sw < bh->width) ? sw : bh->width;
    int32_t ch = (sh < bh->height) ? sh : bh->height;
    int swap_rb = (bh->format == OHOS_PIXEL_FMT_BGRA_8888);

    for (int32_t y = 0; y < ch; y++) {
        size_t dst_off = (size_t)y * (size_t)bh->stride;
        if (dst_off + (size_t)cw * 4u > (size_t)bh->size) break;
        /* OpenGL glReadPixels is bottom-up from row 0; OHOS BufferHandle is top-down */
        const uint8_t *srow = src_gl + (size_t)(ch - 1 - y) * (size_t)sw * 4u;
        uint8_t *drow = dst + dst_off;
        if (!swap_rb) {
            memcpy(drow, srow, (size_t)cw * 4u);
        } else {
            for (int32_t x = 0; x < cw; x++) {
                drow[x * 4 + 0] = srow[x * 4 + 2];
                drow[x * 4 + 1] = srow[x * 4 + 1];
                drow[x * 4 + 2] = srow[x * 4 + 0];
                drow[x * 4 + 3] = srow[x * 4 + 3];
            }
        }
    }

    if (did_mmap) munmap(dst, (size_t)bh->size);
}

EXPORT EGLBoolean eglSwapBuffers(EGLDisplay dpy, EGLSurface surface)
{
    if (!ensure_mesa_loaded()) return EGL_FALSE;

    void *win = NULL;
    int32_t w = 0, h = 0;
    uint8_t *rb = NULL;
    uint32_t sc = 0;

    pthread_mutex_lock(&g_surf_lock);
    WinSurf *ws = find_surf_locked(surface);
    if (!ws) {
        pthread_mutex_unlock(&g_surf_lock);
        return m.eglSwapBuffers ? m.eglSwapBuffers(dpy, surface) : EGL_TRUE;
    }
    win = ws->win;
    w = ws->width;
    h = ws->height;
    size_t need_bytes = (size_t)w * (size_t)h * 4u;
    if (ws->readback_cap < need_bytes) {
        uint8_t *nb = (uint8_t *)realloc(ws->readback, need_bytes);
        if (!nb) {
            pthread_mutex_unlock(&g_surf_lock);
            return EGL_FALSE;
        }
        ws->readback = nb;
        ws->readback_cap = need_bytes;
    }
    rb = ws->readback;
    sc = ++ws->swap_count;
    pthread_mutex_unlock(&g_surf_lock);

    if (m.glFinish) m.glFinish();
    if (m.glReadPixels && rb) {
        GLint old_fbo = 0, old_align = 4, old_row = 0, old_sk_p = 0, old_sk_r = 0;
        if (m.glGetIntegerv) {
            m.glGetIntegerv(GL_READ_FRAMEBUFFER_BINDING, &old_fbo);
            m.glGetIntegerv(GL_PACK_ALIGNMENT, &old_align);
            m.glGetIntegerv(GL_PACK_ROW_LENGTH, &old_row);
            m.glGetIntegerv(GL_PACK_SKIP_PIXELS, &old_sk_p);
            m.glGetIntegerv(GL_PACK_SKIP_ROWS, &old_sk_r);
        }
        if (m.glBindFramebuffer && old_fbo != 0) {
            m.glBindFramebuffer(GL_READ_FRAMEBUFFER, 0);
        }
        if (m.glPixelStorei) {
            m.glPixelStorei(GL_PACK_ALIGNMENT, 4);
            m.glPixelStorei(GL_PACK_ROW_LENGTH, 0);
            m.glPixelStorei(GL_PACK_SKIP_PIXELS, 0);
            m.glPixelStorei(GL_PACK_SKIP_ROWS, 0);
        }
        m.glReadPixels(0, 0, w, h, GL_RGBA, GL_UNSIGNED_BYTE, rb);
        if (m.glPixelStorei) {
            m.glPixelStorei(GL_PACK_ALIGNMENT, old_align);
            m.glPixelStorei(GL_PACK_ROW_LENGTH, old_row);
            m.glPixelStorei(GL_PACK_SKIP_PIXELS, old_sk_p);
            m.glPixelStorei(GL_PACK_SKIP_ROWS, old_sk_r);
        }
        if (m.glBindFramebuffer && old_fbo != 0) {
            m.glBindFramebuffer(GL_READ_FRAMEBUFFER, (GLuint)old_fbo);
        }
    }

    if (win && m.nwRequestBuffer && m.nwFlushBuffer && m.nwGetBufferHandle) {
        void *nwb = NULL;
        int fence_fd = -1;
        int32_t rc = m.nwRequestBuffer(win, &nwb, &fence_fd);
        if (fence_fd >= 0) close(fence_fd);
        if (rc == 0 && nwb) {
            BufferHandle *bh = m.nwGetBufferHandle(nwb);
            if (bh) {
                copy_rgba_to_buffer_handle(rb, w, h, bh);
            }
            OHOSRegion reg = { NULL, 0 };
            int32_t frc = m.nwFlushBuffer(win, nwb, -1, reg);
            if (sc <= 5 || (sc % 60) == 0) {
                egl_log("eglSwapBuffers #%u win=%p %dx%d bh=%dx%d fmt=%d frc=%d",
                        sc, win, w, h, bh ? bh->width : 0, bh ? bh->height : 0,
                        bh ? bh->format : -1, frc);
            }
        } else if (sc <= 5) {
            egl_log("eglSwapBuffers #%u RequestBuffer rc=%d", sc, rc);
        }
    }
    return EGL_TRUE;
}

EXPORT EGLBoolean eglSwapBuffersWithDamageKHR(EGLDisplay dpy, EGLSurface surface,
                                              EGLint *rects, EGLint n_rects)
{
    (void)rects; (void)n_rects;
    return eglSwapBuffers(dpy, surface);
}

EXPORT EGLBoolean eglSwapBuffersWithDamageEXT(EGLDisplay dpy, EGLSurface surface,
                                              const EGLint *rects, EGLint n_rects)
{
    (void)rects; (void)n_rects;
    return eglSwapBuffers(dpy, surface);
}

EXPORT EGLBoolean eglSetDamageRegionKHR(EGLDisplay dpy, EGLSurface surface,
                                        EGLint *rects, EGLint n_rects)
{
    (void)dpy; (void)surface; (void)rects; (void)n_rects;
    return EGL_TRUE;
}

EXPORT EGLBoolean eglPresentationTimeANDROID(EGLDisplay dpy, EGLSurface surface,
                                             EGLnsecsANDROID time)
{
    (void)dpy; (void)surface; (void)time;
    return EGL_TRUE;
}

EXPORT void eglSetBlobCacheFuncsANDROID(EGLDisplay dpy, void *set, void *get)
{
    (void)dpy; (void)set; (void)get;
}

EXPORT EGLClientBuffer eglGetNativeClientBufferANDROID(const void *buffer)
{
    return (EGLClientBuffer)buffer;
}

/* ---- NativeBuffer EGLImageKHR + glEGLImageTargetTexture2DOES ---- */
EXPORT EGLImageKHR eglCreateImageKHR(EGLDisplay dpy, EGLContext ctx,
                                     EGLenum target, EGLClientBuffer buffer,
                                     const EGLint *attrib_list)
{
    if (!ensure_mesa_loaded()) return EGL_NO_IMAGE_KHR;
    if (target == EGL_NATIVE_BUFFER_OHOS || target == EGL_NATIVE_BUFFER_ANDROID) {
        if (!buffer) return EGL_NO_IMAGE_KHR;
        HoaEglImage *img = (HoaEglImage *)calloc(1, sizeof(*img));
        if (!img) return EGL_NO_IMAGE_KHR;
        img->magic = HOA_IMG_MAGIC;
        img->dpy = dpy;
        img->nwb = (void *)buffer;
        if (m.nwObjRef) (void)m.nwObjRef(img->nwb);
        return (EGLImageKHR)img;
    }
    if (m.eglCreateImageKHR)
        return m.eglCreateImageKHR(dpy, ctx, target, buffer, attrib_list);
    return EGL_NO_IMAGE_KHR;
}

EXPORT EGLImage eglCreateImage(EGLDisplay dpy, EGLContext ctx, EGLenum target,
                               EGLClientBuffer buffer, const EGLAttrib *attrib_list)
{
    if (!ensure_mesa_loaded()) return EGL_NO_IMAGE_KHR;
    if (target == EGL_NATIVE_BUFFER_OHOS || target == EGL_NATIVE_BUFFER_ANDROID) {
        return eglCreateImageKHR(dpy, ctx, target, buffer, NULL);
    }
    if (m.eglCreateImage)
        return m.eglCreateImage(dpy, ctx, target, buffer, attrib_list);
    return EGL_NO_IMAGE_KHR;
}

EXPORT EGLBoolean eglDestroyImageKHR(EGLDisplay dpy, EGLImageKHR image)
{
    if (!ensure_mesa_loaded() || !image) return EGL_FALSE;
    HoaEglImage *hi = (HoaEglImage *)image;
    if (hi->magic == HOA_IMG_MAGIC) {
        if (hi->mesa_img && m.eglDestroyImageKHR)
            (void)m.eglDestroyImageKHR(dpy, hi->mesa_img);
        if (hi->backing_tex && m.glDeleteTextures)
            m.glDeleteTextures(1, &hi->backing_tex);
        if (hi->nwb && m.nwObjUnref) (void)m.nwObjUnref(hi->nwb);
        hi->magic = 0;
        free(hi);
        return EGL_TRUE;
    }
    if (m.eglDestroyImageKHR) return m.eglDestroyImageKHR(dpy, image);
    if (m.eglDestroyImage) return m.eglDestroyImage(dpy, image);
    return EGL_FALSE;
}

EXPORT EGLBoolean eglDestroyImage(EGLDisplay dpy, EGLImage image)
{
    return eglDestroyImageKHR(dpy, image);
}

static inline uint8_t clamp_u8(int v)
{
    return (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v));
}

static void upload_bh_to_bound_tex2d(BufferHandle *bh)
{
    if (!bh || !m.glTexImage2D || bh->width <= 0 || bh->height <= 0 || bh->stride <= 0 || bh->size <= 0)
        return;

    const uint8_t *src = (const uint8_t *)bh->virAddr;
    int did_mmap = 0;
    if (!src) {
        if (bh->fd < 0) return;
        void *p = mmap(NULL, (size_t)bh->size, PROT_READ, MAP_SHARED, bh->fd, 0);
        if (p == MAP_FAILED) return;
        src = (const uint8_t *)p;
        did_mmap = 1;
    }

    int32_t w = bh->width, h = bh->height;
    size_t packed_sz = (size_t)w * (size_t)h * 4u;
    uint8_t *packed = (uint8_t *)malloc(packed_sz);
    if (packed) {
        if (bh->format == OHOS_PIXEL_FMT_YCBCR_420_SP ||
            bh->format == OHOS_PIXEL_FMT_YCRCB_420_SP) {
            /* Fast 2px-at-a-time NV12 (24: U,V) / NV21 (25: V,U) YUV420 -> RGBA8888 */
            int is_nv21 = (bh->format == OHOS_PIXEL_FMT_YCRCB_420_SP);
            size_t y_stride = (size_t)bh->stride;
            size_t ah = (size_t)((h + 1) & ~1);
            size_t uv_base_off = y_stride * ah;
            size_t bsz = (size_t)bh->size;
            for (int32_t y = 0; y < h; y++) {
                size_t yoff = (size_t)y * y_stride;
                size_t uvoff = uv_base_off + (size_t)(y >> 1) * y_stride;
                uint8_t *drow = packed + (size_t)y * (size_t)w * 4u;
                if (yoff + (size_t)w > bsz) {
                    memset(drow, 0, (size_t)w * 4u);
                    continue;
                }
                const uint8_t *yptr = src + yoff;
                int has_uv = (uvoff + (size_t)((w + 1) & ~1) <= bsz);
                const uint8_t *uvptr = has_uv ? (src + uvoff) : NULL;
                for (int32_t x = 0; x < w; x += 2) {
                    int U = 128, V = 128;
                    if (uvptr) {
                        U = is_nv21 ? (int)uvptr[x + 1] : (int)uvptr[x];
                        V = is_nv21 ? (int)uvptr[x]     : (int)uvptr[x + 1];
                    }
                    int d = U - 128;
                    int e = V - 128;
                    int cr = 409 * e + 128;
                    int cg = -100 * d - 208 * e + 128;
                    int cb = 516 * d + 128;
                    int c0 = 298 * ((int)yptr[x] - 16);
                    drow[x * 4 + 0] = clamp_u8((c0 + cr) >> 8);
                    drow[x * 4 + 1] = clamp_u8((c0 + cg) >> 8);
                    drow[x * 4 + 2] = clamp_u8((c0 + cb) >> 8);
                    drow[x * 4 + 3] = 255u;
                    if (x + 1 < w) {
                        int c1 = 298 * ((int)yptr[x + 1] - 16);
                        drow[(x + 1) * 4 + 0] = clamp_u8((c1 + cr) >> 8);
                        drow[(x + 1) * 4 + 1] = clamp_u8((c1 + cg) >> 8);
                        drow[(x + 1) * 4 + 2] = clamp_u8((c1 + cb) >> 8);
                        drow[(x + 1) * 4 + 3] = 255u;
                    }
                }
            }
        } else if (bh->format == OHOS_PIXEL_FMT_YCBCR_420_P ||
                   bh->format == OHOS_PIXEL_FMT_YCRCB_420_P) {
            /* I420 (22: Y,U,V) / YV12 (23: Y,V,U) planar YUV420 -> RGBA8888 */
            int is_yv12 = (bh->format == OHOS_PIXEL_FMT_YCRCB_420_P);
            size_t y_stride = (size_t)bh->stride;
            size_t c_stride = y_stride >> 1;
            size_t ah = (size_t)((h + 1) & ~1);
            size_t p1_off = y_stride * ah;
            size_t p2_off = p1_off + c_stride * (ah >> 1);
            for (int32_t y = 0; y < h; y++) {
                size_t yoff = (size_t)y * y_stride;
                size_t coff = (size_t)(y >> 1) * c_stride;
                uint8_t *drow = packed + (size_t)y * (size_t)w * 4u;
                for (int32_t x = 0; x < w; x++) {
                    int Y = (yoff + (size_t)x < (size_t)bh->size) ? (int)src[yoff + (size_t)x] : 16;
                    size_t cx = (size_t)(x >> 1);
                    int p1 = (p1_off + coff + cx < (size_t)bh->size) ? (int)src[p1_off + coff + cx] : 128;
                    int p2 = (p2_off + coff + cx < (size_t)bh->size) ? (int)src[p2_off + coff + cx] : 128;
                    int U = is_yv12 ? p2 : p1;
                    int V = is_yv12 ? p1 : p2;
                    int c = Y - 16;
                    int d = U - 128;
                    int e = V - 128;
                    drow[x * 4 + 0] = clamp_u8((298 * c + 409 * e + 128) >> 8);
                    drow[x * 4 + 1] = clamp_u8((298 * c - 100 * d - 208 * e + 128) >> 8);
                    drow[x * 4 + 2] = clamp_u8((298 * c + 516 * d + 128) >> 8);
                    drow[x * 4 + 3] = 255u;
                }
            }
        } else if (bh->format == OHOS_PIXEL_FMT_RGB_565) {
            for (int32_t y = 0; y < h; y++) {
                size_t soff = (size_t)y * (size_t)bh->stride;
                uint8_t *drow = packed + (size_t)y * (size_t)w * 4u;
                for (int32_t x = 0; x < w; x++) {
                    if (soff + (size_t)x * 2u + 1u >= (size_t)bh->size) break;
                    uint16_t px = (uint16_t)src[soff + x * 2] | ((uint16_t)src[soff + x * 2 + 1] << 8);
                    drow[x * 4 + 0] = (uint8_t)(((px >> 11) & 0x1Fu) * 255u / 31u);
                    drow[x * 4 + 1] = (uint8_t)(((px >> 5)  & 0x3Fu) * 255u / 63u);
                    drow[x * 4 + 2] = (uint8_t)((px & 0x1Fu) * 255u / 31u);
                    drow[x * 4 + 3] = 255u;
                }
            }
        } else {
            int swap_rb = (bh->format == OHOS_PIXEL_FMT_BGRA_8888);
            for (int32_t y = 0; y < h; y++) {
                size_t soff = (size_t)y * (size_t)bh->stride;
                if (soff + (size_t)w * 4u > (size_t)bh->size) {
                    memset(packed + (size_t)y * (size_t)w * 4u, 0, (size_t)w * 4u);
                    continue;
                }
                const uint8_t *srow = src + soff;
                uint8_t *drow = packed + (size_t)y * (size_t)w * 4u;
                if (!swap_rb) {
                    memcpy(drow, srow, (size_t)w * 4u);
                } else {
                    for (int32_t x = 0; x < w; x++) {
                        drow[x * 4 + 0] = srow[x * 4 + 2];
                        drow[x * 4 + 1] = srow[x * 4 + 1];
                        drow[x * 4 + 2] = srow[x * 4 + 0];
                        drow[x * 4 + 3] = srow[x * 4 + 3];
                    }
                }
            }
        }
        GLint old_align = 4, old_row = 0, old_sk_p = 0, old_sk_r = 0;
        if (m.glGetIntegerv) {
            m.glGetIntegerv(GL_UNPACK_ALIGNMENT, &old_align);
            m.glGetIntegerv(GL_UNPACK_ROW_LENGTH, &old_row);
            m.glGetIntegerv(GL_UNPACK_SKIP_PIXELS, &old_sk_p);
            m.glGetIntegerv(GL_UNPACK_SKIP_ROWS, &old_sk_r);
        }
        if (m.glPixelStorei) {
            m.glPixelStorei(GL_UNPACK_ALIGNMENT, 4);
            m.glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
            m.glPixelStorei(GL_UNPACK_SKIP_PIXELS, 0);
            m.glPixelStorei(GL_UNPACK_SKIP_ROWS, 0);
        }
        m.glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, w, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, packed);
        if (m.glPixelStorei) {
            m.glPixelStorei(GL_UNPACK_ALIGNMENT, old_align);
            m.glPixelStorei(GL_UNPACK_ROW_LENGTH, old_row);
            m.glPixelStorei(GL_UNPACK_SKIP_PIXELS, old_sk_p);
            m.glPixelStorei(GL_UNPACK_SKIP_ROWS, old_sk_r);
        }
        free(packed);
    }

    if (did_mmap) munmap((void *)src, (size_t)bh->size);
}

static void hoa_glEGLImageTargetTexture2DOES(GLenum target, EGLImageKHR image)
{
    if (!ensure_mesa_loaded() || !image) return;
    HoaEglImage *hi = (HoaEglImage *)image;
    if (hi->magic != HOA_IMG_MAGIC) {
        if (m.glEGLImageTargetTexture2DOES)
            m.glEGLImageTargetTexture2DOES(target, image);
        return;
    }
    if (!m.nwGetBufferHandle) return;
    BufferHandle *bh = m.nwGetBufferHandle(hi->nwb);
    if (!bh) return;

    if (target == GL_TEXTURE_2D) {
        upload_bh_to_bound_tex2d(bh);
        return;
    }

    /* For GL_TEXTURE_EXTERNAL_OES: upload into a backing GL_TEXTURE_2D, wrap as a real
     * Mesa EGL_GL_TEXTURE_2D_KHR image, and pass to Mesa's glEGLImageTargetTexture2DOES! */
    if (m.glGenTextures && m.glBindTexture && m.eglCreateImageKHR &&
        m.glEGLImageTargetTexture2DOES && m.eglGetCurrentContext && m.eglGetCurrentDisplay) {
        GLint prev_tex2d = 0;
        if (m.glGetIntegerv) m.glGetIntegerv(GL_TEXTURE_BINDING_2D, &prev_tex2d);
        if (!hi->backing_tex) {
            m.glGenTextures(1, &hi->backing_tex);
        }
        m.glBindTexture(GL_TEXTURE_2D, hi->backing_tex);
        if (m.glTexParameteri) {
            m.glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
            m.glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
            m.glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
            m.glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        }
        upload_bh_to_bound_tex2d(bh);
        m.glBindTexture(GL_TEXTURE_2D, (GLuint)prev_tex2d);

        if (!hi->mesa_img) {
            EGLDisplay cur_dpy = m.eglGetCurrentDisplay();
            EGLContext cur_ctx = m.eglGetCurrentContext();
            if (cur_dpy != EGL_NO_DISPLAY && cur_ctx != EGL_NO_CONTEXT) {
                hi->mesa_img = m.eglCreateImageKHR(
                    cur_dpy, cur_ctx, EGL_GL_TEXTURE_2D_KHR,
                    (EGLClientBuffer)(uintptr_t)hi->backing_tex, NULL);
            }
        }
        if (hi->mesa_img) {
            m.glEGLImageTargetTexture2DOES(target, hi->mesa_img);
        }
    }
}

/* ---- Sync / Fence KHR + ANDROID ---- */
EXPORT EGLSyncKHR eglCreateSyncKHR(EGLDisplay dpy, EGLenum type, const EGLint *attrib_list)
{
    (void)dpy; (void)attrib_list;
    if (!ensure_mesa_loaded()) return EGL_NO_SYNC_KHR;
    HoaEglSync *s = (HoaEglSync *)calloc(1, sizeof(*s));
    if (!s) return EGL_NO_SYNC_KHR;
    s->magic = HOA_SYNC_MAGIC;
    s->type = type;
    s->status = EGL_SIGNALED_KHR;
    if (m.glFinish) m.glFinish();
    return (EGLSyncKHR)s;
}

EXPORT EGLSync eglCreateSync(EGLDisplay dpy, EGLenum type, const EGLAttrib *attrib_list)
{
    (void)attrib_list;
    return eglCreateSyncKHR(dpy, type, NULL);
}

EXPORT EGLBoolean eglDestroySyncKHR(EGLDisplay dpy, EGLSyncKHR sync)
{
    (void)dpy;
    if (!sync) return EGL_FALSE;
    HoaEglSync *s = (HoaEglSync *)sync;
    if (s->magic == HOA_SYNC_MAGIC) {
        s->magic = 0;
        free(s);
        return EGL_TRUE;
    }
    if (m.eglDestroySync) return m.eglDestroySync(dpy, sync);
    return EGL_TRUE;
}

EXPORT EGLBoolean eglDestroySync(EGLDisplay dpy, EGLSync sync)
{
    return eglDestroySyncKHR(dpy, sync);
}

EXPORT EGLint eglClientWaitSyncKHR(EGLDisplay dpy, EGLSyncKHR sync,
                                   EGLint flags, EGLTimeKHR timeout)
{
    (void)dpy; (void)sync; (void)flags; (void)timeout;
    if (m.glFinish) m.glFinish();
    return EGL_CONDITION_SATISFIED_KHR;
}

EXPORT EGLint eglClientWaitSync(EGLDisplay dpy, EGLSync sync,
                                EGLint flags, EGLTimeKHR timeout)
{
    return eglClientWaitSyncKHR(dpy, sync, flags, timeout);
}

EXPORT EGLint eglWaitSyncKHR(EGLDisplay dpy, EGLSyncKHR sync, EGLint flags)
{
    (void)dpy; (void)sync; (void)flags;
    return EGL_TRUE;
}

EXPORT EGLBoolean eglWaitSync(EGLDisplay dpy, EGLSync sync, EGLint flags)
{
    (void)dpy; (void)sync; (void)flags;
    return EGL_TRUE;
}

EXPORT EGLBoolean eglGetSyncAttribKHR(EGLDisplay dpy, EGLSyncKHR sync,
                                      EGLint attribute, EGLint *value)
{
    (void)dpy;
    if (!sync || !value) return EGL_FALSE;
    HoaEglSync *s = (HoaEglSync *)sync;
    if (s->magic == HOA_SYNC_MAGIC) {
        if (attribute == EGL_SYNC_TYPE_KHR) *value = (EGLint)s->type;
        else if (attribute == EGL_SYNC_STATUS_KHR) *value = s->status;
        else if (attribute == EGL_SYNC_CONDITION_KHR) *value = EGL_SYNC_PRIOR_COMMANDS_COMPLETE_KHR;
        else return EGL_FALSE;
        return EGL_TRUE;
    }
    return EGL_FALSE;
}

EXPORT EGLBoolean eglGetSyncAttrib(EGLDisplay dpy, EGLSync sync,
                                   EGLint attribute, EGLAttrib *value)
{
    EGLint v = 0;
    if (!eglGetSyncAttribKHR(dpy, sync, attribute, &v)) return EGL_FALSE;
    if (value) *value = (EGLAttrib)v;
    return EGL_TRUE;
}

EXPORT EGLint eglDupNativeFenceFDANDROID(EGLDisplay dpy, EGLSyncKHR sync)
{
    (void)dpy; (void)sync;
    if (m.glFinish) m.glFinish();
    return -1; /* Already completed; SyncFence(-1) is signaled in OHOS */
}

/* ---- Master eglGetProcAddress (serves ALL EGL extensions + ALL GLES1/2/3 entrypoints!) ---- */
EXPORT __eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *procname)
{
    if (!procname || !ensure_mesa_loaded()) return NULL;

#define MAP_PROC(fn) if (strcmp(procname, #fn) == 0) return (__eglMustCastToProperFunctionPointerType)(fn)
    MAP_PROC(eglGetDisplay);
    MAP_PROC(eglGetPlatformDisplay);
    MAP_PROC(eglGetPlatformDisplayEXT);
    MAP_PROC(eglInitialize);
    MAP_PROC(eglTerminate);
    MAP_PROC(eglGetError);
    MAP_PROC(eglQueryString);
    MAP_PROC(eglGetConfigs);
    MAP_PROC(eglChooseConfig);
    MAP_PROC(eglGetConfigAttrib);
    MAP_PROC(eglCreateWindowSurface);
    MAP_PROC(eglCreatePlatformWindowSurface);
    MAP_PROC(eglCreatePbufferSurface);
    MAP_PROC(eglCreatePixmapSurface);
    MAP_PROC(eglCreatePlatformPixmapSurface);
    MAP_PROC(eglCreatePbufferFromClientBuffer);
    MAP_PROC(eglDestroySurface);
    MAP_PROC(eglQuerySurface);
    MAP_PROC(eglBindAPI);
    MAP_PROC(eglQueryAPI);
    MAP_PROC(eglWaitClient);
    MAP_PROC(eglReleaseThread);
    MAP_PROC(eglSurfaceAttrib);
    MAP_PROC(eglBindTexImage);
    MAP_PROC(eglReleaseTexImage);
    MAP_PROC(eglSwapInterval);
    MAP_PROC(eglCreateContext);
    MAP_PROC(eglDestroyContext);
    MAP_PROC(eglMakeCurrent);
    MAP_PROC(eglGetCurrentContext);
    MAP_PROC(eglGetCurrentSurface);
    MAP_PROC(eglGetCurrentDisplay);
    MAP_PROC(eglQueryContext);
    MAP_PROC(eglWaitGL);
    MAP_PROC(eglWaitNative);
    MAP_PROC(eglSwapBuffers);
    MAP_PROC(eglCopyBuffers);
    MAP_PROC(eglGetProcAddress);
    MAP_PROC(eglSwapBuffersWithDamageKHR);
    MAP_PROC(eglSwapBuffersWithDamageEXT);
    MAP_PROC(eglSetDamageRegionKHR);
    MAP_PROC(eglPresentationTimeANDROID);
    MAP_PROC(eglSetBlobCacheFuncsANDROID);
    MAP_PROC(eglGetNativeClientBufferANDROID);
    MAP_PROC(eglCreateImageKHR);
    MAP_PROC(eglCreateImage);
    MAP_PROC(eglDestroyImageKHR);
    MAP_PROC(eglDestroyImage);
    MAP_PROC(eglCreateSyncKHR);
    MAP_PROC(eglCreateSync);
    MAP_PROC(eglDestroySyncKHR);
    MAP_PROC(eglDestroySync);
    MAP_PROC(eglClientWaitSyncKHR);
    MAP_PROC(eglClientWaitSync);
    MAP_PROC(eglWaitSyncKHR);
    MAP_PROC(eglWaitSync);
    MAP_PROC(eglGetSyncAttribKHR);
    MAP_PROC(eglGetSyncAttrib);
    MAP_PROC(eglDupNativeFenceFDANDROID);
#undef MAP_PROC

    if (strcmp(procname, "glEGLImageTargetTexture2DOES") == 0) {
        return (__eglMustCastToProperFunctionPointerType)hoa_glEGLImageTargetTexture2DOES;
    }

    /* Delegate all GLES 2/3 entrypoints directly to Mesa libGLESv2_mesa.so.2 */
    if (g_gles2_lib) {
        void *sym = dlsym(g_gles2_lib, procname);
        if (sym) return (__eglMustCastToProperFunctionPointerType)sym;
    }
    if (g_gles1_lib) {
        void *sym = dlsym(g_gles1_lib, procname);
        if (sym) return (__eglMustCastToProperFunctionPointerType)sym;
    }
    if (m.eglGetProcAddress) {
        return m.eglGetProcAddress(procname);
    }
    return NULL;
}
