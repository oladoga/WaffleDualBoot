/* SPDX-License-Identifier: Apache-2.0 */
#include "hb_display.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __linux__
#include <fcntl.h>
#include <linux/fb.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <drm/drm.h>
#include <drm/drm_fourcc.h>
#include <drm/drm_mode.h>

#ifndef DRM_MODE_CONNECTOR_DSI
#define DRM_MODE_CONNECTOR_DSI 16
#endif
#ifndef DRM_MODE_CONNECTOR_VIRTUAL
#define DRM_MODE_CONNECTOR_VIRTUAL 15
#endif
#ifndef DRM_MODE_CONNECTOR_WRITEBACK
#define DRM_MODE_CONNECTOR_WRITEBACK 18
#endif
#ifndef DRM_MODE_TYPE_PREFERRED
#define DRM_MODE_TYPE_PREFERRED (1U << 3)
#endif
#ifndef DRM_FORMAT_XRGB8888
#define DRM_FORMAT_XRGB8888 0x34325258U
#endif

_Static_assert(sizeof(struct drm_mode_modeinfo) <= 72, "drm_mode_raw too small");

static int score_drm_connector(const struct drm_mode_get_connector *c)
{
    if (c->connection != 1 || c->count_modes == 0)
        return -1;
    /* Never pick Virtual or Writeback connectors on SM8650 */
    if (c->connector_type == DRM_MODE_CONNECTOR_VIRTUAL ||
        c->connector_type == DRM_MODE_CONNECTOR_WRITEBACK)
        return -1;
    int s = 10;
    if (c->connector_type == DRM_MODE_CONNECTOR_DSI)
        s += 100;
    if (c->connector_type_id == 1)
        s += 20;
    if (c->encoder_id != 0)
        s += 10;
    return s;
}

static uint32_t pick_drm_crtc(int fd, const struct drm_mode_get_connector *conn,
                              const uint32_t *enc_ids, uint32_t n_encs,
                              const uint32_t *crtcs, uint32_t n_crtcs)
{
    if (conn->encoder_id != 0) {
        struct drm_mode_get_encoder enc;
        memset(&enc, 0, sizeof(enc));
        enc.encoder_id = conn->encoder_id;
        if (ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &enc) == 0) {
            if (enc.crtc_id != 0)
                return enc.crtc_id;
            for (uint32_t k = 0; k < n_crtcs && k < 32; k++) {
                if (enc.possible_crtcs & (1U << k))
                    return crtcs[k];
            }
        }
    }
    for (uint32_t j = 0; j < n_encs; j++) {
        struct drm_mode_get_encoder enc;
        memset(&enc, 0, sizeof(enc));
        enc.encoder_id = enc_ids[j];
        if (ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &enc) != 0)
            continue;
        if (enc.crtc_id != 0)
            return enc.crtc_id;
        for (uint32_t k = 0; k < n_crtcs && k < 32; k++) {
            if (enc.possible_crtcs & (1U << k))
                return crtcs[k];
        }
    }
    return (n_crtcs > 0) ? crtcs[0] : 0;
}
#endif

/* Clean deep-black OpenCore / UniXNU-inspired palette (0x00RRGGBB) */
#define COL_BG           0x08090CU
#define COL_SURFACE      0x10131AU
#define COL_SURFACE_SEL  0x141C2CU
#define COL_BORDER       0x242A36U
#define COL_BORDER_SEL   0x3B82F6U
#define COL_TEXT_PRIMARY 0xECEFF4U
#define COL_TEXT_MUTED   0x8A94A6U
#define COL_ACCENT       0x3B82F6U
#define COL_ACCENT_SOFT  0x1D4ED8U
#define COL_WARN_BG      0x291D0AU
#define COL_WARN_BORDER  0xF59E0BU
#define COL_WARN_TEXT    0xFDE68AU
#define COL_OK           0x10B981U
#define COL_ERR          0xEF4444U
#define COL_BAR_TRACK    0x1C212CU

/* Minimal crisp 5x7 uppercase/ASCII bitmap font (covers 0x20..0x7E via uppercase folding). */
static void glyph_rows_5x7(char ch, uint8_t rows[7])
{
    if (ch >= 'a' && ch <= 'z')
        ch = (char)(ch - 'a' + 'A');
    memset(rows, 0, 7);
    switch (ch) {
    case 'A': { static const uint8_t g[7]={0x0E,0x11,0x11,0x1F,0x11,0x11,0x11}; memcpy(rows,g,7); break; }
    case 'B': { static const uint8_t g[7]={0x1E,0x11,0x11,0x1E,0x11,0x11,0x1E}; memcpy(rows,g,7); break; }
    case 'C': { static const uint8_t g[7]={0x0E,0x11,0x10,0x10,0x10,0x11,0x0E}; memcpy(rows,g,7); break; }
    case 'D': { static const uint8_t g[7]={0x1C,0x12,0x11,0x11,0x11,0x12,0x1C}; memcpy(rows,g,7); break; }
    case 'E': { static const uint8_t g[7]={0x1F,0x10,0x10,0x1E,0x10,0x10,0x1F}; memcpy(rows,g,7); break; }
    case 'F': { static const uint8_t g[7]={0x1F,0x10,0x10,0x1E,0x10,0x10,0x10}; memcpy(rows,g,7); break; }
    case 'G': { static const uint8_t g[7]={0x0E,0x11,0x10,0x17,0x11,0x11,0x0F}; memcpy(rows,g,7); break; }
    case 'H': { static const uint8_t g[7]={0x11,0x11,0x11,0x1F,0x11,0x11,0x11}; memcpy(rows,g,7); break; }
    case 'I': { static const uint8_t g[7]={0x0E,0x04,0x04,0x04,0x04,0x04,0x0E}; memcpy(rows,g,7); break; }
    case 'J': { static const uint8_t g[7]={0x07,0x02,0x02,0x02,0x02,0x12,0x0C}; memcpy(rows,g,7); break; }
    case 'K': { static const uint8_t g[7]={0x11,0x12,0x14,0x18,0x14,0x12,0x11}; memcpy(rows,g,7); break; }
    case 'L': { static const uint8_t g[7]={0x10,0x10,0x10,0x10,0x10,0x10,0x1F}; memcpy(rows,g,7); break; }
    case 'M': { static const uint8_t g[7]={0x11,0x1B,0x15,0x15,0x11,0x11,0x11}; memcpy(rows,g,7); break; }
    case 'N': { static const uint8_t g[7]={0x11,0x19,0x15,0x13,0x11,0x11,0x11}; memcpy(rows,g,7); break; }
    case 'O': { static const uint8_t g[7]={0x0E,0x11,0x11,0x11,0x11,0x11,0x0E}; memcpy(rows,g,7); break; }
    case 'P': { static const uint8_t g[7]={0x1E,0x11,0x11,0x1E,0x10,0x10,0x10}; memcpy(rows,g,7); break; }
    case 'Q': { static const uint8_t g[7]={0x0E,0x11,0x11,0x11,0x15,0x12,0x0D}; memcpy(rows,g,7); break; }
    case 'R': { static const uint8_t g[7]={0x1E,0x11,0x11,0x1E,0x14,0x12,0x11}; memcpy(rows,g,7); break; }
    case 'S': { static const uint8_t g[7]={0x0F,0x10,0x10,0x0E,0x01,0x01,0x1E}; memcpy(rows,g,7); break; }
    case 'T': { static const uint8_t g[7]={0x1F,0x04,0x04,0x04,0x04,0x04,0x04}; memcpy(rows,g,7); break; }
    case 'U': { static const uint8_t g[7]={0x11,0x11,0x11,0x11,0x11,0x11,0x0E}; memcpy(rows,g,7); break; }
    case 'V': { static const uint8_t g[7]={0x11,0x11,0x11,0x11,0x11,0x0A,0x04}; memcpy(rows,g,7); break; }
    case 'W': { static const uint8_t g[7]={0x11,0x11,0x11,0x15,0x15,0x1B,0x11}; memcpy(rows,g,7); break; }
    case 'X': { static const uint8_t g[7]={0x11,0x11,0x0A,0x04,0x0A,0x11,0x11}; memcpy(rows,g,7); break; }
    case 'Y': { static const uint8_t g[7]={0x11,0x11,0x0A,0x04,0x04,0x04,0x04}; memcpy(rows,g,7); break; }
    case 'Z': { static const uint8_t g[7]={0x1F,0x01,0x02,0x04,0x08,0x10,0x1F}; memcpy(rows,g,7); break; }
    case '0': { static const uint8_t g[7]={0x0E,0x11,0x13,0x15,0x19,0x11,0x0E}; memcpy(rows,g,7); break; }
    case '1': { static const uint8_t g[7]={0x04,0x0C,0x04,0x04,0x04,0x04,0x0E}; memcpy(rows,g,7); break; }
    case '2': { static const uint8_t g[7]={0x0E,0x11,0x01,0x02,0x04,0x08,0x1F}; memcpy(rows,g,7); break; }
    case '3': { static const uint8_t g[7]={0x1E,0x01,0x01,0x0E,0x01,0x01,0x1E}; memcpy(rows,g,7); break; }
    case '4': { static const uint8_t g[7]={0x02,0x06,0x0A,0x12,0x1F,0x02,0x02}; memcpy(rows,g,7); break; }
    case '5': { static const uint8_t g[7]={0x1F,0x10,0x1E,0x01,0x01,0x11,0x0E}; memcpy(rows,g,7); break; }
    case '6': { static const uint8_t g[7]={0x0E,0x10,0x1E,0x11,0x11,0x11,0x0E}; memcpy(rows,g,7); break; }
    case '7': { static const uint8_t g[7]={0x1F,0x01,0x02,0x04,0x08,0x08,0x08}; memcpy(rows,g,7); break; }
    case '8': { static const uint8_t g[7]={0x0E,0x11,0x11,0x0E,0x11,0x11,0x0E}; memcpy(rows,g,7); break; }
    case '9': { static const uint8_t g[7]={0x0E,0x11,0x11,0x0F,0x01,0x01,0x0E}; memcpy(rows,g,7); break; }
    case ':': { static const uint8_t g[7]={0x00,0x04,0x04,0x00,0x04,0x04,0x00}; memcpy(rows,g,7); break; }
    case '.': { static const uint8_t g[7]={0x00,0x00,0x00,0x00,0x00,0x0C,0x0C}; memcpy(rows,g,7); break; }
    case '-': { static const uint8_t g[7]={0x00,0x00,0x00,0x1F,0x00,0x00,0x00}; memcpy(rows,g,7); break; }
    case '+': { static const uint8_t g[7]={0x00,0x04,0x04,0x1F,0x04,0x04,0x00}; memcpy(rows,g,7); break; }
    case '/': { static const uint8_t g[7]={0x01,0x02,0x02,0x04,0x08,0x08,0x10}; memcpy(rows,g,7); break; }
    case '|': { static const uint8_t g[7]={0x04,0x04,0x04,0x04,0x04,0x04,0x04}; memcpy(rows,g,7); break; }
    case '>': { static const uint8_t g[7]={0x10,0x08,0x04,0x02,0x04,0x08,0x10}; memcpy(rows,g,7); break; }
    case '(': { static const uint8_t g[7]={0x02,0x04,0x08,0x08,0x08,0x04,0x02}; memcpy(rows,g,7); break; }
    case ')': { static const uint8_t g[7]={0x08,0x04,0x02,0x02,0x02,0x04,0x08}; memcpy(rows,g,7); break; }
    case '[': { static const uint8_t g[7]={0x0E,0x08,0x08,0x08,0x08,0x08,0x0E}; memcpy(rows,g,7); break; }
    case ']': { static const uint8_t g[7]={0x0E,0x02,0x02,0x02,0x02,0x02,0x0E}; memcpy(rows,g,7); break; }
    case '!': { static const uint8_t g[7]={0x04,0x04,0x04,0x04,0x04,0x00,0x04}; memcpy(rows,g,7); break; }
    case '_': { static const uint8_t g[7]={0x00,0x00,0x00,0x00,0x00,0x00,0x1F}; memcpy(rows,g,7); break; }
    case ',': { static const uint8_t g[7]={0x00,0x00,0x00,0x00,0x04,0x04,0x08}; memcpy(rows,g,7); break; }
    default: break;
    }
}

const char *hb_disp_backend_str(hb_disp_backend_t b)
{
    switch (b) {
    case HB_DISP_MEM:     return "mem";
    case HB_DISP_FBDEV:   return "fbdev";
    case HB_DISP_DRM_KMS: return "drm_kms";
    default:              return "null";
    }
}

bool hb_display_compute_layout(uint32_t w, uint32_t h, bool has_banner, hb_layout_t *out)
{
    if (!out || w < 240 || h < 240)
        return false;
    memset(out, 0, sizeof(*out));
    out->width = w;
    out->height = h;
    out->landscape = (w > h);
    uint32_t min_dim = (w < h) ? w : h;
    uint32_t scale = min_dim / 260U;
    if (scale < 1U) scale = 1U;
    if (scale > 6U) scale = 6U;
    out->scale = scale;

    int pad_x = (int)(w * 7U / 100U);
    int pad_y = (int)(h * 5U / 100U);
    int content_w = (int)w - 2 * pad_x;
    int gap = (int)(min_dim * 3U / 100U);
    if (gap < 8) gap = 8;

    int header_h = (int)(h * 10U / 100U);
    if (header_h < (int)(scale * 22U)) header_h = (int)(scale * 22U);

    int footer_h = (int)(h * 14U / 100U);
    if (footer_h < (int)(scale * 28U)) footer_h = (int)(scale * 28U);

    out->header = (hb_rect_t){ pad_x, pad_y, content_w, header_h };
    int cur_y = pad_y + header_h + gap;

    if (has_banner) {
        int bh = (int)(h * 7U / 100U);
        if (bh < (int)(scale * 16U)) bh = (int)(scale * 16U);
        out->banner = (hb_rect_t){ pad_x, cur_y, content_w, bh };
        cur_y += bh + gap;
    }

    int footer_y = (int)h - pad_y - footer_h;
    int bar_h = (int)(scale * 3U);
    if (bar_h < 4) bar_h = 4;
    out->progress_bar = (hb_rect_t){ pad_x, footer_y, content_w, bar_h };
    out->footer = (hb_rect_t){ pad_x, footer_y + bar_h + gap / 2, content_w, footer_h - bar_h - gap / 2 };

    int cards_top = cur_y;
    int cards_avail_h = footer_y - gap - cards_top;
    if (cards_avail_h < 40)
        return false;

    if (out->landscape) {
        int card_w = (content_w - gap) / 2;
        int card_h = cards_avail_h * 72 / 100;
        if (card_h < 40) card_h = cards_avail_h;
        int cy = cards_top + (cards_avail_h - card_h) / 2;
        out->card_android = (hb_rect_t){ pad_x, cy, card_w, card_h };
        out->card_harmony = (hb_rect_t){ pad_x + card_w + gap, cy, card_w, card_h };
    } else {
        int max_two_h = cards_avail_h * 68 / 100;
        int card_h = (max_two_h - gap) / 2;
        if (card_h < 36) card_h = (cards_avail_h - gap) / 2;
        int total_h = card_h * 2 + gap;
        int cy = cards_top + (cards_avail_h - total_h) / 2;
        out->card_android = (hb_rect_t){ pad_x, cy, content_w, card_h };
        out->card_harmony = (hb_rect_t){ pad_x, cy + card_h + gap, content_w, card_h };
    }
    return true;
}

static void put_px(hb_display_t *d, int x, int y, uint32_t col)
{
    if (x < 0 || y < 0 || (uint32_t)x >= d->width || (uint32_t)y >= d->height) {
        d->oob_attempts++;
        return;
    }
    d->pixels[(size_t)y * d->stride_px + (size_t)x] = col;
}

static void fill_rect(hb_display_t *d, hb_rect_t r, uint32_t col)
{
    if (r.w <= 0 || r.h <= 0)
        return;
    int x0 = r.x < 0 ? 0 : r.x;
    int y0 = r.y < 0 ? 0 : r.y;
    int x1 = r.x + r.w;
    int y1 = r.y + r.h;
    if (x1 > (int)d->width)  x1 = (int)d->width;
    if (y1 > (int)d->height) y1 = (int)d->height;
    for (int y = y0; y < y1; y++) {
        uint32_t *row = d->pixels + (size_t)y * d->stride_px;
        for (int x = x0; x < x1; x++)
            row[x] = col;
    }
}

static void stroke_rect(hb_display_t *d, hb_rect_t r, int thick, uint32_t col)
{
    if (thick < 1) thick = 1;
    fill_rect(d, (hb_rect_t){ r.x, r.y, r.w, thick }, col);
    fill_rect(d, (hb_rect_t){ r.x, r.y + r.h - thick, r.w, thick }, col);
    fill_rect(d, (hb_rect_t){ r.x, r.y, thick, r.h }, col);
    fill_rect(d, (hb_rect_t){ r.x + r.w - thick, r.y, thick, r.h }, col);
}

static void draw_text_clipped(hb_display_t *d, int x, int y, int max_w,
                              uint32_t scale, uint32_t col, const char *s)
{
    if (!s || scale == 0 || max_w <= 0)
        return;
    int adv = (int)(6U * scale);
    int cur_x = x;
    int limit_x = x + max_w;
    while (*s && cur_x + (int)(5U * scale) <= limit_x) {
        uint8_t rows[7];
        glyph_rows_5x7(*s++, rows);
        for (int gy = 0; gy < 7; gy++) {
            for (int gx = 0; gx < 5; gx++) {
                if (rows[gy] & (1U << (4 - gx))) {
                    for (uint32_t sy = 0; sy < scale; sy++) {
                        for (uint32_t sx = 0; sx < scale; sx++) {
                            put_px(d, cur_x + gx * (int)scale + (int)sx,
                                   y + gy * (int)scale + (int)sy, col);
                        }
                    }
                }
            }
        }
        cur_x += adv;
    }
}

bool hb_display_init_mem(hb_display_t *d, uint32_t width, uint32_t height)
{
    if (!d || width < 240 || height < 240)
        return false;
    memset(d, 0, sizeof(*d));
    d->fd = -1;
    size_t count = (size_t)width * (size_t)height;
    d->pixels = (uint32_t *)calloc(count, sizeof(uint32_t));
    if (!d->pixels)
        return false;
    d->backend = HB_DISP_MEM;
    d->active = true;
    d->width = width;
    d->height = height;
    d->stride_px = width;
    d->owns_pixels = true;
    return true;
}

bool hb_display_init_auto(hb_display_t *d, const char *fb_path, const char *drm_path)
{
    if (!d)
        return false;
    memset(d, 0, sizeof(*d));
    d->fd = -1;
    d->backend = HB_DISP_NULL;
    d->active = false;
#ifdef __linux__
    /* 1. Try FBDEV first if present (zero driver side-effects when SimpleDRM/FBDEV exists). */
    if (fb_path && fb_path[0]) {
        int fd = open(fb_path, O_RDWR | O_CLOEXEC);
        if (fd >= 0) {
            struct fb_var_screeninfo vinfo;
            struct fb_fix_screeninfo finfo;
            if (ioctl(fd, FBIOGET_VSCREENINFO, &vinfo) == 0 &&
                ioctl(fd, FBIOGET_FSCREENINFO, &finfo) == 0 &&
                vinfo.bits_per_pixel == 32 && vinfo.xres >= 240 && vinfo.yres >= 240) {
                size_t sz = (size_t)finfo.line_length * (size_t)vinfo.yres;
                void *mem = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                if (mem != MAP_FAILED) {
                    d->backend = HB_DISP_FBDEV;
                    d->active = true;
                    d->fd = fd;
                    d->pixels = (uint32_t *)mem;
                    d->map_size = sz;
                    d->width = vinfo.xres;
                    d->height = vinfo.yres;
                    d->stride_px = finfo.line_length / 4U;
                    return true;
                }
            }
            close(fd);
        }
    }
    /* 2. Fallback: Pure Linux DRM/KMS dumb buffer (/dev/dri/card0, zero libdrm/GPU).
     *    Uses Step 4 real-device-verified SM8650 DSI-1 connector/CRTC/mode selection. */
    if (drm_path && drm_path[0]) {
        int fd = open(drm_path, O_RDWR | O_CLOEXEC);
        if (fd >= 0) {
            if (ioctl(fd, DRM_IOCTL_SET_MASTER, 0) == 0) {
                struct drm_mode_card_res res;
                memset(&res, 0, sizeof(res));
                if (ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) == 0 &&
                    res.count_connectors > 0 && res.count_crtcs > 0) {
                    uint32_t conns[16] = {0}, crtcs[16] = {0};
                    if (res.count_connectors > 16) res.count_connectors = 16;
                    if (res.count_crtcs > 16) res.count_crtcs = 16;
                    res.connector_id_ptr = (uint64_t)(uintptr_t)conns;
                    res.crtc_id_ptr = (uint64_t)(uintptr_t)crtcs;
                    res.count_fbs = 0;
                    res.count_encoders = 0;
                    if (ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) == 0) {
                        int best_score = -1;
                        uint32_t best_idx = 0;
                        for (uint32_t i = 0; i < res.count_connectors; i++) {
                            struct drm_mode_get_connector c;
                            memset(&c, 0, sizeof(c));
                            c.connector_id = conns[i];
                            if (ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &c) != 0)
                                continue;
                            int sc = score_drm_connector(&c);
                            if (sc > best_score) {
                                best_score = sc;
                                best_idx = i;
                            }
                        }
                        if (best_score >= 0) {
                            struct drm_mode_get_connector conn;
                            struct drm_mode_modeinfo modes[32];
                            uint32_t enc_ids[8] = {0};
                            memset(&conn, 0, sizeof(conn));
                            conn.connector_id = conns[best_idx];
                            if (ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) == 0 && conn.count_modes > 0) {
                                if (conn.count_modes > 32) conn.count_modes = 32;
                                if (conn.count_encoders > 8) conn.count_encoders = 8;
                                conn.modes_ptr = (uint64_t)(uintptr_t)modes;
                                conn.encoders_ptr = (uint64_t)(uintptr_t)enc_ids;
                                conn.count_props = 0;
                                if (ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) == 0) {
                                    uint32_t crtc_id = pick_drm_crtc(fd, &conn, enc_ids,
                                                                     conn.count_encoders,
                                                                     crtcs, res.count_crtcs);
                                    struct drm_mode_modeinfo chosen = modes[0];
                                    bool have_active = false;
                                    if (crtc_id != 0) {
                                        struct drm_mode_crtc cur;
                                        memset(&cur, 0, sizeof(cur));
                                        cur.crtc_id = crtc_id;
                                        if (ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &cur) == 0 &&
                                            cur.mode_valid && cur.mode.hdisplay >= 240 &&
                                            cur.mode.vdisplay >= 240) {
                                            chosen = cur.mode;
                                            have_active = true;
                                        }
                                    }
                                    if (!have_active) {
                                        for (uint32_t m = 0; m < conn.count_modes; m++) {
                                            if (modes[m].type & DRM_MODE_TYPE_PREFERRED) {
                                                chosen = modes[m];
                                                break;
                                            }
                                        }
                                    }
                                    uint32_t ok_bufs = 0;
                                    uint32_t buf_w = chosen.hdisplay;
                                    uint32_t buf_h = chosen.vdisplay;
                                    uint32_t buf_pitch = 0;
                                    for (uint32_t bi = 0; bi < 2U; bi++) {
                                        struct drm_mode_create_dumb creq;
                                        memset(&creq, 0, sizeof(creq));
                                        creq.width = buf_w;
                                        creq.height = buf_h;
                                        creq.bpp = 32;
                                        if (ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &creq) != 0)
                                            break;
                                        uint32_t fb_id = 0;
                                        struct drm_mode_fb_cmd2 fb2;
                                        memset(&fb2, 0, sizeof(fb2));
                                        fb2.width = creq.width;
                                        fb2.height = creq.height;
                                        fb2.pixel_format = DRM_FORMAT_XRGB8888;
                                        fb2.handles[0] = creq.handle;
                                        fb2.pitches[0] = creq.pitch;
                                        if (ioctl(fd, DRM_IOCTL_MODE_ADDFB2, &fb2) == 0) {
                                            fb_id = fb2.fb_id;
                                        } else {
                                            struct drm_mode_fb_cmd fb1;
                                            memset(&fb1, 0, sizeof(fb1));
                                            fb1.width = creq.width;
                                            fb1.height = creq.height;
                                            fb1.pitch = creq.pitch;
                                            fb1.bpp = 32;
                                            fb1.depth = 24;
                                            fb1.handle = creq.handle;
                                            if (ioctl(fd, DRM_IOCTL_MODE_ADDFB, &fb1) == 0)
                                                fb_id = fb1.fb_id;
                                        }
                                        if (fb_id == 0) {
                                            struct drm_mode_destroy_dumb dreq = { .handle = creq.handle };
                                            (void)ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dreq);
                                            break;
                                        }
                                        struct drm_mode_map_dumb mreq;
                                        memset(&mreq, 0, sizeof(mreq));
                                        mreq.handle = creq.handle;
                                        if (ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &mreq) != 0) {
                                            (void)ioctl(fd, DRM_IOCTL_MODE_RMFB, &fb_id);
                                            struct drm_mode_destroy_dumb dreq = { .handle = creq.handle };
                                            (void)ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dreq);
                                            break;
                                        }
                                        void *mem = mmap(NULL, creq.size, PROT_READ | PROT_WRITE,
                                                         MAP_SHARED, fd, (off_t)mreq.offset);
                                        if (mem == MAP_FAILED) {
                                            (void)ioctl(fd, DRM_IOCTL_MODE_RMFB, &fb_id);
                                            struct drm_mode_destroy_dumb dreq = { .handle = creq.handle };
                                            (void)ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dreq);
                                            break;
                                        }
                                        d->drm_fb_ids[bi] = fb_id;
                                        d->drm_gem_handles[bi] = creq.handle;
                                        d->drm_maps[bi] = (uint32_t *)mem;
                                        d->drm_sizes[bi] = (size_t)creq.size;
                                        if (bi == 0U) buf_pitch = creq.pitch;
                                        ok_bufs++;
                                    }
                                    if (ok_bufs >= 1U) {
                                        d->backend = HB_DISP_DRM_KMS;
                                        d->active = true;
                                        d->fd = fd;
                                        d->drm_buf_count = ok_bufs;
                                        d->drm_back = 0U;
                                        d->pixels = d->drm_maps[0];
                                        d->map_size = d->drm_sizes[0];
                                        d->width = buf_w;
                                        d->height = buf_h;
                                        d->stride_px = buf_pitch / 4U;
                                        d->drm_conn_id = conn.connector_id;
                                        d->drm_conn_type = conn.connector_type;
                                        d->drm_conn_type_id = conn.connector_type_id;
                                        d->drm_crtc_id = crtc_id;
                                        d->drm_fb_id = d->drm_fb_ids[0];
                                        d->drm_gem_handle = d->drm_gem_handles[0];
                                        d->drm_crtc_set = false;
                                        memcpy(d->drm_mode_raw, &chosen, sizeof(chosen));
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
                (void)ioctl(fd, DRM_IOCTL_DROP_MASTER, 0);
            }
            close(fd);
        }
    }
#else
    (void)fb_path;
    (void)drm_path;
#endif
    return false;
}

static void render_card(hb_display_t *d, hb_rect_t r, uint32_t scale,
                        const char *title, const char *sub, const char *badge,
                        bool selected)
{
    uint32_t bg = selected ? COL_SURFACE_SEL : COL_SURFACE;
    uint32_t border = selected ? COL_BORDER_SEL : COL_BORDER;
    int border_w = selected ? (int)(scale + 1U) : (int)(scale > 1U ? scale / 2U : 1U);

    fill_rect(d, r, bg);
    stroke_rect(d, r, border_w, border);
    if (selected) {
        /* Left accent indicator bar */
        fill_rect(d, (hb_rect_t){ r.x, r.y, border_w * 2, r.h }, COL_ACCENT);
    }

    int pad = (int)(scale * 6U);
    uint32_t title_scale = scale + (scale >= 2U ? 1U : 0U);
    uint32_t sub_scale = scale > 1U ? scale - 1U : 1U;
    int ty = r.y + r.h / 2 - (int)(title_scale * 7U);
    if (ty < r.y + pad) ty = r.y + pad;

    char line[64];
    snprintf(line, sizeof(line), "%s %s", selected ? ">" : " ", title);
    draw_text_clipped(d, r.x + pad, ty, r.w - 2 * pad, title_scale, COL_TEXT_PRIMARY, line);

    int sy = ty + (int)(title_scale * 10U);
    if (sy + (int)(sub_scale * 7U) < r.y + r.h - pad / 2) {
        draw_text_clipped(d, r.x + pad + (int)(title_scale * 12U), sy,
                          r.w - 2 * pad - (int)(title_scale * 12U),
                          sub_scale, selected ? COL_TEXT_PRIMARY : COL_TEXT_MUTED, sub);
    }

    /* Top-right status tag */
    int badge_chars = (int)strlen(badge);
    int badge_w = badge_chars * (int)(6U * sub_scale) + pad;
    if (badge_w < r.w / 2) {
        draw_text_clipped(d, r.x + r.w - badge_w, r.y + pad, badge_w - pad / 2,
                          sub_scale, selected ? COL_ACCENT : COL_TEXT_MUTED, badge);
    }
}

bool hb_display_render(hb_display_t *d, const hb_state_t *st)
{
    if (!d || !d->active || !d->pixels || !st)
        return false;

#ifdef __linux__
    /* Render strictly into off-screen back buffer when double-buffered */
    uint32_t cur_slot = 0U;
    if (d->backend == HB_DISP_DRM_KMS && d->drm_buf_count >= 2U) {
        cur_slot = d->drm_back & 1U;
        if (d->drm_maps[cur_slot])
            d->pixels = d->drm_maps[cur_slot];
    }
#endif

    bool has_banner = (st->anomaly_banner[0] != '\0');
    hb_layout_t lay;
    if (!hb_display_compute_layout(d->width, d->height, has_banner, &lay))
        return false;
    d->last_layout = lay;

    /* 1. Deep-black canvas */
    fill_rect(d, (hb_rect_t){ 0, 0, (int)d->width, (int)d->height }, COL_BG);

    uint32_t s = lay.scale;
    uint32_t sm = (s > 1U) ? (s - 1U) : 1U;

    /* 2. Minimal header: title + version + USB status */
    char title_buf[64];
    snprintf(title_buf, sizeof(title_buf), "HARMONYBOOT  V%s", st->version);
    draw_text_clipped(d, lay.header.x, lay.header.y, lay.header.w, s, COL_TEXT_PRIMARY, title_buf);

    char usb_buf[48];
    uint32_t usb_col = COL_TEXT_MUTED;
    switch (st->usb_state) {
    case HB_USB_STATE_AUTHED:   snprintf(usb_buf, sizeof(usb_buf), "USB: CONNECTED [AUTH]"); usb_col = COL_OK; break;
    case HB_USB_STATE_ATTACHED: snprintf(usb_buf, sizeof(usb_buf), "USB: CONNECTED");        usb_col = COL_ACCENT; break;
    case HB_USB_STATE_READY:    snprintf(usb_buf, sizeof(usb_buf), "USB: READY");            usb_col = COL_TEXT_MUTED; break;
    case HB_USB_STATE_ERROR:    snprintf(usb_buf, sizeof(usb_buf), "USB: FAULT (NON-FATAL)");usb_col = COL_ERR; break;
    case HB_USB_STATE_DISABLED: snprintf(usb_buf, sizeof(usb_buf), "MODE: LOCAL  |  ENFORCING"); usb_col = COL_TEXT_MUTED; break;
    default:                    snprintf(usb_buf, sizeof(usb_buf), "USB: INIT");             usb_col = COL_TEXT_MUTED; break;
    }
    draw_text_clipped(d, lay.header.x, lay.header.y + (int)(s * 10U), lay.header.w, sm, usb_col, usb_buf);
    fill_rect(d, (hb_rect_t){ lay.header.x, lay.header.y + lay.header.h - 2, lay.header.w, 2 }, COL_BORDER);

    /* 3. Optional anomaly banner */
    if (has_banner) {
        fill_rect(d, lay.banner, COL_WARN_BG);
        stroke_rect(d, lay.banner, (int)(s > 1U ? 2 : 1), COL_WARN_BORDER);
        int pad = (int)(s * 4U);
        draw_text_clipped(d, lay.banner.x + pad,
                          lay.banner.y + (lay.banner.h - (int)(sm * 7U)) / 2,
                          lay.banner.w - 2 * pad, sm, COL_WARN_TEXT, st->anomaly_banner);
    }

    /* 4. Two OS selection cards */
    render_card(d, lay.card_android, s,
                "ANDROID 16", "SHARED KERNEL  |  ENFORCING",
                (st->selected == HB_OS_ANDROID) ? "[SELECTED]" : "[DEFAULT]",
                st->selected == HB_OS_ANDROID);
    render_card(d, lay.card_harmony, s,
                "HARMONYOS NEXT", "HARMONYOS 7    |  ENFORCING",
                (st->selected == HB_OS_HARMONY) ? "[SELECTED]" : "[OS 2]",
                st->selected == HB_OS_HARMONY);

    /* 5. Progress bar & footer status */
    fill_rect(d, lay.progress_bar, COL_BAR_TRACK);
    if (st->phase == HB_PHASE_COUNTDOWN && st->initial_countdown_ms > 0) {
        int fill_w = (int)((uint64_t)lay.progress_bar.w * st->remaining_ms / st->initial_countdown_ms);
        if (fill_w > 0)
            fill_rect(d, (hb_rect_t){ lay.progress_bar.x, lay.progress_bar.y, fill_w, lay.progress_bar.h }, COL_ACCENT);
    } else if (st->phase == HB_PHASE_HELD) {
        fill_rect(d, lay.progress_bar, COL_WARN_BORDER);
    } else if (st->phase == HB_PHASE_BOOTING) {
        fill_rect(d, lay.progress_bar, COL_OK);
    }

    char status_buf[96];
    if (st->phase == HB_PHASE_COUNTDOWN) {
        unsigned sec = (st->remaining_ms + 999U) / 1000U;
        snprintf(status_buf, sizeof(status_buf), "BOOTING %s IN %uS",
                 hb_os_label_str(st->selected), sec);
    } else if (st->phase == HB_PHASE_HELD) {
        snprintf(status_buf, sizeof(status_buf), "COUNTDOWN PAUSED (HELD)  -  READY");
    } else {
        snprintf(status_buf, sizeof(status_buf), "STARTING %s (%s)...",
                 hb_os_label_str(st->boot_target), hb_boot_source_str(st->boot_source));
    }
    draw_text_clipped(d, lay.footer.x, lay.footer.y, lay.footer.w, sm, COL_TEXT_PRIMARY, status_buf);

    char hint_buf[96];
    snprintf(hint_buf, sizeof(hint_buf),
             "VOL+/- SELECT  |  POWER CONFIRM  |  ROLLBACK: %s",
             st->auto_rollback_supported ? "ACTIVE" : "OFF (NO PERSIST)");
    draw_text_clipped(d, lay.footer.x, lay.footer.y + (int)(sm * 10U), lay.footer.w, sm, COL_TEXT_MUTED, hint_buf);

    d->frames_rendered++;
#ifdef __linux__
    /* Commit rendered off-screen buffer cleanly:
     *   - Initial frame: DRM_IOCTL_MODE_SETCRTC (+ DIRTYFB) once to attach CRTC/mode.
     *   - Subsequent double-buffered frames: VSync-aligned DRM_IOCTL_MODE_PAGE_FLIP
     *     (avoids SM8650 dual-LM split-screen modeset flash on Volume Up/Down),
     *     falling back to SETCRTC only if PAGE_FLIP is unsupported or busy. */
    if (d->backend == HB_DISP_DRM_KMS && d->fd >= 0) {
        uint32_t fb_id = (d->drm_buf_count >= 1U) ? d->drm_fb_ids[cur_slot] : d->drm_fb_id;
        bool flushed = false;
        bool did_page_flip = false;
        if (d->drm_crtc_set && d->drm_buf_count >= 2U) {
            struct drm_mode_crtc_page_flip pf;
            memset(&pf, 0, sizeof(pf));
            pf.crtc_id = d->drm_crtc_id;
            pf.fb_id = fb_id;
            pf.flags = 0;
            pf.user_data = 0;
            for (int tries = 0; tries < 4; tries++) {
                if (ioctl(d->fd, DRM_IOCTL_MODE_PAGE_FLIP, &pf) == 0) {
                    d->drm_fb_id = fb_id;
                    flushed = true;
                    did_page_flip = true;
                    break;
                }
                usleep(8500);
            }
        }
        if (!did_page_flip && (!d->drm_crtc_set || d->drm_buf_count >= 2U)) {
            struct drm_mode_crtc crtc;
            memset(&crtc, 0, sizeof(crtc));
            crtc.crtc_id = d->drm_crtc_id;
            crtc.fb_id = fb_id;
            crtc.set_connectors_ptr = (uint64_t)(uintptr_t)&d->drm_conn_id;
            crtc.count_connectors = 1;
            memcpy(&crtc.mode, d->drm_mode_raw, sizeof(crtc.mode));
            crtc.mode_valid = 1;
            if (ioctl(d->fd, DRM_IOCTL_MODE_SETCRTC, &crtc) == 0) {
                d->drm_crtc_set = true;
                d->drm_fb_id = fb_id;
                flushed = true;
            }
        }
        if (d->drm_crtc_set && !did_page_flip) {
            struct drm_clip_rect clip = {
                0, 0, (unsigned short)d->width, (unsigned short)d->height
            };
            struct drm_mode_fb_dirty_cmd dcmd;
            memset(&dcmd, 0, sizeof(dcmd));
            dcmd.fb_id = fb_id;
            dcmd.num_clips = 1;
            dcmd.clips_ptr = (uint64_t)(uintptr_t)&clip;
            if (ioctl(d->fd, DRM_IOCTL_MODE_DIRTYFB, &dcmd) == 0)
                flushed = true;
        }
        if (flushed) {
            d->drm_flush_count++;
            if (d->drm_buf_count >= 2U)
                d->drm_back = (cur_slot ^ 1U);
        }
    }
#endif
    return true;
}

bool hb_display_write_ppm(const hb_display_t *d, const char *path)
{
    if (!d || !d->active || !d->pixels || !path)
        return false;
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    fprintf(f, "P6\n%u %u\n255\n", d->width, d->height);
    for (uint32_t y = 0; y < d->height; y++) {
        const uint32_t *row = d->pixels + (size_t)y * d->stride_px;
        for (uint32_t x = 0; x < d->width; x++) {
            uint32_t p = row[x];
            uint8_t rgb[3] = {
                (uint8_t)((p >> 16) & 0xFFU),
                (uint8_t)((p >> 8) & 0xFFU),
                (uint8_t)(p & 0xFFU)
            };
            if (fwrite(rgb, 1, 3, f) != 3) {
                fclose(f);
                return false;
            }
        }
    }
    fclose(f);
    return true;
}

void hb_display_release(hb_display_t *d)
{
    if (!d)
        return;
    if (d->owns_pixels && d->pixels) {
        free(d->pixels);
    }
#ifdef __linux__
    if (d->backend == HB_DISP_FBDEV && d->pixels && d->map_size > 0) {
        munmap(d->pixels, d->map_size);
    }
    if (d->backend == HB_DISP_DRM_KMS && d->fd >= 0) {
        uint32_t cnt = d->drm_buf_count ? d->drm_buf_count : 1U;
        if (cnt > 2U) cnt = 2U;
        for (uint32_t bi = 0; bi < cnt; bi++) {
            if (d->drm_maps[bi] && d->drm_sizes[bi] > 0) {
                munmap(d->drm_maps[bi], d->drm_sizes[bi]);
                d->drm_maps[bi] = NULL;
                d->drm_sizes[bi] = 0;
            }
            if (d->drm_fb_ids[bi]) {
                (void)ioctl(d->fd, DRM_IOCTL_MODE_RMFB, &d->drm_fb_ids[bi]);
                d->drm_fb_ids[bi] = 0;
            }
            if (d->drm_gem_handles[bi]) {
                struct drm_mode_destroy_dumb dreq = { .handle = d->drm_gem_handles[bi] };
                (void)ioctl(d->fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dreq);
                d->drm_gem_handles[bi] = 0;
            }
        }
        d->drm_buf_count = 0;
        d->drm_dropped_master = (ioctl(d->fd, DRM_IOCTL_DROP_MASTER, 0) == 0);
    }
    if (d->fd >= 0) {
        close(d->fd);
    }
#endif
    d->pixels = NULL;
    d->owns_pixels = false;
    d->fd = -1;
    d->active = false;
    d->backend = HB_DISP_NULL;
}
