/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot Module 2: Display Backend & Resolution-Independent UI Renderer
 *
 * Backends:
 *   - HB_DISP_DRM_KMS : Pure Linux DRM UAPI dumb-buffer KMS (/dev/dri/card0, 0 libdrm/GPU deps)
 *   - HB_DISP_FBDEV   : Linux /dev/fb0 (if SimpleDRM/FBDEV present)
 *   - HB_DISP_MEM     : Offscreen XRGB8888 buffer (unit tests + PPM export)
 *   - HB_DISP_NULL    : Headless fallback (display failure never blocks boot)
 */
#ifndef HB_DISPLAY_H
#define HB_DISPLAY_H

#include "hb_state.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    HB_DISP_NULL    = 0,
    HB_DISP_MEM     = 1,
    HB_DISP_FBDEV   = 2,
    HB_DISP_DRM_KMS = 3
} hb_disp_backend_t;

typedef struct {
    int x, y, w, h;
} hb_rect_t;

typedef struct {
    uint32_t width;
    uint32_t height;
    uint32_t scale;
    bool landscape;
    hb_rect_t header;
    hb_rect_t banner;
    hb_rect_t card_android;
    hb_rect_t card_harmony;
    hb_rect_t progress_bar;
    hb_rect_t footer;
} hb_layout_t;

typedef struct {
    hb_disp_backend_t backend;
    bool active;
    uint32_t width;
    uint32_t height;
    uint32_t stride_px;
    uint32_t *pixels;       /* XRGB8888 host/mapped pixel buffer */
    bool owns_pixels;
    int fd;                 /* Linux fbdev/drm fd (-1 when unused) */
    size_t map_size;
    /* DRM dumb-buffer handles (Linux only; double-buffered to eliminate tearing) */
    uint32_t drm_conn_id;
    uint32_t drm_conn_type;
    uint32_t drm_conn_type_id;
    uint32_t drm_crtc_id;
    uint32_t drm_fb_id;
    uint32_t drm_gem_handle;
    uint32_t drm_fb_ids[2];
    uint32_t drm_gem_handles[2];
    uint32_t *drm_maps[2];
    size_t   drm_sizes[2];
    uint32_t drm_buf_count;
    uint32_t drm_back;
    bool drm_crtc_set;
    bool drm_dropped_master;
    uint32_t drm_flush_count;
    uint8_t drm_mode_raw[72]; /* opaque storage for struct drm_mode_modeinfo */
    /* Diagnostics for unit tests */
    uint32_t frames_rendered;
    uint32_t oob_attempts;
    hb_layout_t last_layout;
} hb_display_t;

/* Compute adaptive proportional layout for any resolution (never hardcoded). */
bool hb_display_compute_layout(uint32_t w, uint32_t h, bool has_banner, hb_layout_t *out);

/* Initialize offscreen memory backend for offline tests / PPM rendering. */
bool hb_display_init_mem(hb_display_t *d, uint32_t width, uint32_t height);

/* Attempt Linux FBDEV or DRM/KMS probe cleanly; returns false without aborting on failure. */
bool hb_display_init_auto(hb_display_t *d, const char *fb_path, const char *drm_path);

/* Render current HarmonyBoot state cleanly in deep-black OpenCore/UniXNU style. */
bool hb_display_render(hb_display_t *d, const hb_state_t *st);

/* Export rendered frame as binary P6 PPM (offline visual verification). */
bool hb_display_write_ppm(const hb_display_t *d, const char *path);

/* Release DRM master / unmap / close fd cleanly before target OS handoff. */
void hb_display_release(hb_display_t *d);

const char *hb_disp_backend_str(hb_disp_backend_t b);

#endif /* HB_DISPLAY_H */
