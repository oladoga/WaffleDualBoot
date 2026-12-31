/* ADR-002 Phase 3 — Early-constructor Adreno 750 libhybris environment bootstrapper
 * (/chip_prod/lib64/hybris/libhmos6_hybris_env.so).
 *
 * Linked FIRST in libhvgr_v200.so's DT_NEEDED (ahead of libGLESv2.z.so & libGLESv1_CM.z.so)
 * so musl executes its constructor BEFORE libhybris-common / libEGL / libGLESv2 constructors
 * even inside Commercial HarmonyOS 6 processes spawned with sanitized environments
 * (appspawn, render_service, bootanimation, SceneBoard, ArkUI apps).
 */
#define _GNU_SOURCE
#include <stdlib.h>

__attribute__((constructor))
static void hmos6_hybris_env_init(void)
{
    setenv("LIBEGL", "/android/vendor/lib64/egl/libEGL_adreno.so", 0);
    setenv("LIBGLESV2", "/android/vendor/lib64/egl/libGLESv2_adreno.so", 0);
    setenv("LIBGLESV1", "/android/vendor/lib64/egl/libGLESv1_CM_adreno.so", 0);
    setenv("HYBRIS_EGLPLATFORM", "ohos", 0);
    setenv("HYBRIS_EGLPLATFORM_DIR", "/chip_prod/lib64/hybris", 0);
    setenv("HYBRIS_LINKER_DIR", "/chip_prod/lib64/hybris/linker", 0);
    setenv("HYBRIS_GRALLOC_VERSION", "4", 0);
    setenv("HYBRIS_LD_LIBRARY_PATH",
           "/android/vendor/lib64:/android/vendor/lib64/egl:/android/vendor/lib64/hw:"
           "/android/system/lib64:/android/odm/lib64:"
           "/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64:"
           "/apex/com.android.runtime/lib64/bionic",
           0);
}
