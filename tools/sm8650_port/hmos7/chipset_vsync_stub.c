/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * chipset_vsync_stub.c — Pure Apache-2.0 zero-CFI no-op implementation of
 * `/system/lib64/libchipset_vsync.z.so` for SM8650 (OnePlus 12).
 *
 * Stock Kirin `libchipset_vsync.z.so` spawns a background reconnect loop inside
 * `render_service` that polls `hdf_devmgr` every 1 second forever for the
 * Kirin-only `chipset_vsync_service` HDI (which does not exist on SM8650, where
 * hardware VSync is driven natively by QTI Composer 3 -> `composer_host`).
 *
 * Exporting zero-CFI (`UNCHECKED` in OHOS musl `cfi_shadow`) no-op
 * `InitChipsetVsyncImpl` and `SetVsyncImpl` eliminates 240 failed Binder IPCs
 * and error log writes per minute inside `render_service`.
 */
#include <stdbool.h>
#include <stdint.h>

#define EXPORT __attribute__((visibility("default")))

static const char *volatile g_stub_name = "hoa_sm8650_chipset_vsync_noop";

__attribute__((constructor))
static void hoa_chipset_vsync_ctor(void)
{
    g_stub_name = "hoa_sm8650_chipset_vsync_noop";
}

EXPORT int32_t InitChipsetVsyncImpl(void)
{
    return (g_stub_name != (const char *)0) ? 0 : -1;
}

EXPORT int32_t SetVsyncImpl(int64_t a, uint64_t b, int64_t c, bool d)
{
    (void)a;
    (void)b;
    (void)c;
    (void)d;
    return 0;
}
