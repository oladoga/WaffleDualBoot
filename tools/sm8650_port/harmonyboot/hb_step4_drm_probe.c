/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot Step 4 Minimal Display Probe (strictly single-variable!)
 *
 * Scope:
 *   - NO USB gadget / ConfigFS / ACM
 *   - NO physical key input / evdev
 *   - NO watchdog
 *   - NO full interactive boot menu
 *
 * Actions ONLY:
 *   1. Honestly probe whether /dev/fb0 exists (never assumes SimpleDRM/FBDEV)
 *   2. Open /dev/dri/card0 (or --sim-mem offline), enumerate connectors, select
 *      the active physical DSI connector + bound CRTC + active/preferred mode,
 *      create a 32-bit XRGB8888 dumb buffer, draw minimal colored verification
 *      bars + "HARMONYBOOT STEP4 DRM" text, and commit via SETCRTC (+ DIRTYFB)
 *   3. Hold briefly (--hold-ms, default 2000 ms)
 *   4. Cleanly destroy fb/dumb buffer, DRM_IOCTL_DROP_MASTER, close fd
 *   5. Print structured JSON verdict (and optional /dev/kmsg line via --kmsg)
 *      and return cleanly for Android /init handoff
 */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __linux__
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <drm/drm.h>
#include <drm/drm_fourcc.h>
#include <drm/drm_mode.h>
#endif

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

static void kmsg_emit(bool use_kmsg, const char *msg)
{
#ifdef __linux__
    if (!use_kmsg || !msg)
        return;
    int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (kfd >= 0) {
        dprintf(kfd, "<5>hb_step4 %s\n", msg);
        close(kfd);
    }
#else
    (void)use_kmsg;
    (void)msg;
#endif
}

static int read_int_file(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    int v = -1;
    if (fscanf(f, "%d", &v) != 1)
        v = -1;
    fclose(f);
    return v;
}

static void glyph5x7(char c, uint8_t r[7])
{
    static const uint8_t Z[7] = {0, 0, 0, 0, 0, 0, 0};
    const uint8_t *p = Z;
    switch (c) {
    case 'A': { static const uint8_t g[7]={0x0E,0x11,0x11,0x1F,0x11,0x11,0x11}; p=g; break; }
    case 'B': { static const uint8_t g[7]={0x1E,0x11,0x11,0x1E,0x11,0x11,0x1E}; p=g; break; }
    case 'D': { static const uint8_t g[7]={0x1E,0x11,0x11,0x11,0x11,0x11,0x1E}; p=g; break; }
    case 'E': { static const uint8_t g[7]={0x1F,0x10,0x10,0x1E,0x10,0x10,0x1F}; p=g; break; }
    case 'H': { static const uint8_t g[7]={0x11,0x11,0x11,0x1F,0x11,0x11,0x11}; p=g; break; }
    case 'M': { static const uint8_t g[7]={0x11,0x1B,0x15,0x15,0x11,0x11,0x11}; p=g; break; }
    case 'N': { static const uint8_t g[7]={0x11,0x19,0x15,0x13,0x11,0x11,0x11}; p=g; break; }
    case 'O': { static const uint8_t g[7]={0x0E,0x11,0x11,0x11,0x11,0x11,0x0E}; p=g; break; }
    case 'P': { static const uint8_t g[7]={0x1E,0x11,0x11,0x1E,0x10,0x10,0x10}; p=g; break; }
    case 'R': { static const uint8_t g[7]={0x1E,0x11,0x11,0x1E,0x14,0x12,0x11}; p=g; break; }
    case 'S': { static const uint8_t g[7]={0x0F,0x10,0x10,0x0E,0x01,0x01,0x1E}; p=g; break; }
    case 'T': { static const uint8_t g[7]={0x1F,0x04,0x04,0x04,0x04,0x04,0x04}; p=g; break; }
    case 'Y': { static const uint8_t g[7]={0x11,0x11,0x0A,0x04,0x04,0x04,0x04}; p=g; break; }
    case '4': { static const uint8_t g[7]={0x02,0x06,0x0A,0x12,0x1F,0x02,0x02}; p=g; break; }
    default:  p = Z; break;
    }
    memcpy(r, p, 7);
}

static void draw_minimal_text(uint32_t *px, uint32_t w, uint32_t h, uint32_t stride_px,
                              const char *txt, uint32_t y0, uint32_t col)
{
    size_t len = strlen(txt);
    uint32_t scale = w / 160U;
    if (scale < 1U) scale = 1U;
    if (scale > 6U) scale = 6U;
    uint32_t total_w = (uint32_t)len * 6U * scale;
    uint32_t x0 = (w > total_w) ? (w - total_w) / 2U : 0U;

    for (size_t i = 0; i < len; i++) {
        uint8_t rows[7];
        glyph5x7(txt[i], rows);
        uint32_t gx = x0 + (uint32_t)i * 6U * scale;
        for (uint32_t ry = 0; ry < 7U; ry++) {
            for (uint32_t cx = 0; cx < 5U; cx++) {
                if (((rows[ry] >> (4U - cx)) & 1U) == 0U)
                    continue;
                for (uint32_t sy = 0; sy < scale; sy++) {
                    uint32_t py = y0 + ry * scale + sy;
                    if (py >= h) continue;
                    uint32_t *row = px + (size_t)py * stride_px;
                    for (uint32_t sx = 0; sx < scale; sx++) {
                        uint32_t pxx = gx + cx * scale + sx;
                        if (pxx < w)
                            row[pxx] = col;
                    }
                }
            }
        }
    }
}

static void draw_minimal_bars(uint32_t *px, uint32_t w, uint32_t h, uint32_t stride_px)
{
    /* Deep black canvas + minimal verification text + 3 colored blocks */
    for (uint32_t y = 0; y < h; y++) {
        uint32_t *row = px + (size_t)y * stride_px;
        for (uint32_t x = 0; x < w; x++)
            row[x] = 0x08090CU;
    }
    draw_minimal_text(px, w, h, stride_px, "HARMONYBOOT STEP4 DRM", h / 8U, 0xF1F5F9U);
    uint32_t bar_h = h / 12U;
    uint32_t pad_x = w / 10U;
    uint32_t bar_w = w - 2U * pad_x;
    static const uint32_t cols[3] = { 0x2563EBU, 0x10B981U, 0x334155U };
    for (uint32_t i = 0; i < 3; i++) {
        uint32_t y0 = h / 4U + i * (bar_h + bar_h / 2U);
        for (uint32_t y = y0; y < y0 + bar_h && y < h; y++) {
            uint32_t *row = px + (size_t)y * stride_px;
            for (uint32_t x = pad_x; x < pad_x + bar_w && x < w; x++)
                row[x] = cols[i];
        }
    }
}

#ifdef __linux__
static uint32_t pick_crtc_for_connector(int fd, const struct drm_mode_get_connector *conn,
                                        const uint32_t *enc_ids, uint32_t n_encs,
                                        const uint32_t *crtcs, uint32_t n_crtcs,
                                        uint32_t *out_enc_id)
{
    *out_enc_id = 0;
    /* 1. Prefer currently bound encoder + CRTC (e.g. live cont_splash CRTC). */
    if (conn->encoder_id != 0) {
        struct drm_mode_get_encoder enc;
        memset(&enc, 0, sizeof(enc));
        enc.encoder_id = conn->encoder_id;
        if (ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &enc) == 0) {
            *out_enc_id = enc.encoder_id;
            if (enc.crtc_id != 0)
                return enc.crtc_id;
            for (uint32_t k = 0; k < n_crtcs && k < 32; k++) {
                if (enc.possible_crtcs & (1U << k))
                    return crtcs[k];
            }
        }
    }
    /* 2. Fallback: scan connector's encoder list for first compatible CRTC. */
    for (uint32_t j = 0; j < n_encs; j++) {
        struct drm_mode_get_encoder enc;
        memset(&enc, 0, sizeof(enc));
        enc.encoder_id = enc_ids[j];
        if (ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &enc) != 0)
            continue;
        *out_enc_id = enc.encoder_id;
        if (enc.crtc_id != 0)
            return enc.crtc_id;
        for (uint32_t k = 0; k < n_crtcs && k < 32; k++) {
            if (enc.possible_crtcs & (1U << k))
                return crtcs[k];
        }
    }
    return (n_crtcs > 0) ? crtcs[0] : 0;
}

static int score_connector(const struct drm_mode_get_connector *c)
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
#endif

int main(int argc, char **argv)
{
    bool sim_mem = false;
    bool use_kmsg = false;
    uint32_t sim_w = 720, sim_h = 1280;
    uint32_t hold_ms = 2000;
    const char *ppm_out = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sim-mem") == 0) sim_mem = true;
        else if (strcmp(argv[i], "--kmsg") == 0) use_kmsg = true;
        else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) sim_w = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--height") == 0 && i + 1 < argc) sim_h = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--hold-ms") == 0 && i + 1 < argc) hold_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--ppm") == 0 && i + 1 < argc) ppm_out = argv[++i];
    }

    bool fb0_present = (access("/dev/fb0", F_OK) == 0);
    bool drm_open = false;
    bool drm_ok = false;
    bool dropped_master = false;
    bool fd_closed = true;
    uint32_t out_w = 0, out_h = 0;
    uint32_t sel_conn_id = 0, sel_conn_type = 0, sel_conn_type_id = 0, sel_crtc_id = 0;
    int set_master_err = 0, addfb_err = 0, setcrtc_err = 0, dirtyfb_err = 0, rmfb_err = 0, destroy_err = 0;
    int bl_before = read_int_file("/sys/class/backlight/panel0-backlight/actual_brightness");
    int bl_after = -1;
    char mode_name[40] = "";

    if (sim_mem) {
        if (sim_w >= 240 && sim_h >= 240) {
            uint32_t *buf = (uint32_t *)calloc((size_t)sim_w * (size_t)sim_h, sizeof(uint32_t));
            if (buf) {
                draw_minimal_bars(buf, sim_w, sim_h, sim_w);
                if (ppm_out) {
                    FILE *f = fopen(ppm_out, "wb");
                    if (f) {
                        fprintf(f, "P6\n%u %u\n255\n", sim_w, sim_h);
                        for (size_t k = 0; k < (size_t)sim_w * (size_t)sim_h; k++) {
                            uint8_t rgb[3] = {
                                (uint8_t)((buf[k] >> 16) & 0xFFU),
                                (uint8_t)((buf[k] >> 8) & 0xFFU),
                                (uint8_t)(buf[k] & 0xFFU)
                            };
                            (void)fwrite(rgb, 1, 3, f);
                        }
                        fclose(f);
                    }
                }
                free(buf);
                drm_open = true;
                drm_ok = true;
                dropped_master = true;
                out_w = sim_w;
                out_h = sim_h;
                snprintf(mode_name, sizeof(mode_name), "%ux%u", sim_w, sim_h);
            }
        }
    } else {
#ifdef __linux__
        int fd = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            char msg[128];
            snprintf(msg, sizeof(msg), "open_card0_err=%d fb0=%d", errno, fb0_present ? 1 : 0);
            kmsg_emit(use_kmsg, msg);
        } else {
            drm_open = true;
            fd_closed = false;
            if (ioctl(fd, DRM_IOCTL_SET_MASTER, 0) != 0) {
                set_master_err = errno;
            } else {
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
                        /* Pass 1: enumerate all connectors and choose best physical DSI display */
                        int best_score = -1;
                        uint32_t best_idx = 0;
                        char summary[320] = "conns=";
                        size_t spos = strlen(summary);
                        for (uint32_t i = 0; i < res.count_connectors; i++) {
                            struct drm_mode_get_connector c;
                            memset(&c, 0, sizeof(c));
                            c.connector_id = conns[i];
                            if (ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &c) != 0)
                                continue;
                            int n = snprintf(summary + spos, sizeof(summary) - spos,
                                             "%s%u:t%u-%u:c%u:e%u:m%u",
                                             i ? "," : "", c.connector_id,
                                             c.connector_type, c.connector_type_id,
                                             c.connection, c.encoder_id, c.count_modes);
                            if (n > 0 && spos + (size_t)n < sizeof(summary))
                                spos += (size_t)n;
                            int sc = score_connector(&c);
                            if (sc > best_score) {
                                best_score = sc;
                                best_idx = i;
                            }
                        }
                        kmsg_emit(use_kmsg, summary);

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
                                    sel_conn_id = conn.connector_id;
                                    sel_conn_type = conn.connector_type;
                                    sel_conn_type_id = conn.connector_type_id;
                                    uint32_t enc_id = 0;
                                    sel_crtc_id = pick_crtc_for_connector(
                                        fd, &conn, enc_ids, conn.count_encoders,
                                        crtcs, res.count_crtcs, &enc_id);

                                    /* Prefer current active CRTC mode (cont_splash) or preferred mode */
                                    struct drm_mode_modeinfo chosen = modes[0];
                                    bool have_active = false;
                                    if (sel_crtc_id != 0) {
                                        struct drm_mode_crtc cur;
                                        memset(&cur, 0, sizeof(cur));
                                        cur.crtc_id = sel_crtc_id;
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
                                    snprintf(mode_name, sizeof(mode_name), "%.31s", chosen.name);

                                    struct drm_mode_create_dumb creq;
                                    memset(&creq, 0, sizeof(creq));
                                    creq.width = chosen.hdisplay;
                                    creq.height = chosen.vdisplay;
                                    creq.bpp = 32;
                                    if (ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &creq) == 0) {
                                        uint32_t fb_id = 0;
                                        struct drm_mode_fb_cmd2 fb2;
                                        memset(&fb2, 0, sizeof(fb2));
                                        fb2.width = creq.width;
                                        fb2.height = creq.height;
                                        fb2.pixel_format = DRM_FORMAT_XRGB8888;
                                        fb2.handles[0] = creq.handle;
                                        fb2.pitches[0] = creq.pitch;
                                        fb2.offsets[0] = 0;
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
                                            else
                                                addfb_err = errno;
                                        }

                                        if (fb_id != 0) {
                                            struct drm_mode_map_dumb mreq;
                                            memset(&mreq, 0, sizeof(mreq));
                                            mreq.handle = creq.handle;
                                            if (ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &mreq) == 0) {
                                                void *mem = mmap(NULL, creq.size, PROT_READ | PROT_WRITE,
                                                                 MAP_SHARED, fd, (off_t)mreq.offset);
                                                if (mem != MAP_FAILED) {
                                                    draw_minimal_bars((uint32_t *)mem, creq.width,
                                                                      creq.height, creq.pitch / 4U);
                                                    struct drm_mode_crtc crtc;
                                                    memset(&crtc, 0, sizeof(crtc));
                                                    crtc.crtc_id = sel_crtc_id;
                                                    crtc.fb_id = fb_id;
                                                    crtc.set_connectors_ptr = (uint64_t)(uintptr_t)&sel_conn_id;
                                                    crtc.count_connectors = 1;
                                                    crtc.mode = chosen;
                                                    crtc.mode_valid = 1;
                                                    if (ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &crtc) == 0) {
                                                        drm_ok = true;
                                                        out_w = creq.width;
                                                        out_h = creq.height;
                                                        /* Command-mode DSI flush hint (non-fatal) */
                                                        struct drm_clip_rect clip = {
                                                            0, 0, (unsigned short)creq.width,
                                                            (unsigned short)creq.height
                                                        };
                                                        struct drm_mode_fb_dirty_cmd dcmd;
                                                        memset(&dcmd, 0, sizeof(dcmd));
                                                        dcmd.fb_id = fb_id;
                                                        dcmd.num_clips = 1;
                                                        dcmd.clips_ptr = (uint64_t)(uintptr_t)&clip;
                                                        if (ioctl(fd, DRM_IOCTL_MODE_DIRTYFB, &dcmd) != 0)
                                                            dirtyfb_err = errno;
                                                        bl_after = read_int_file(
                                                            "/sys/class/backlight/panel0-backlight/actual_brightness");
                                                        if (hold_ms > 0)
                                                            usleep(hold_ms * 1000U);
                                                    } else {
                                                        setcrtc_err = errno;
                                                    }
                                                    munmap(mem, creq.size);
                                                }
                                            }
                                            if (ioctl(fd, DRM_IOCTL_MODE_RMFB, &fb_id) != 0)
                                                rmfb_err = errno;
                                        }
                                        struct drm_mode_destroy_dumb dreq = { .handle = creq.handle };
                                        if (ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dreq) != 0)
                                            destroy_err = errno;
                                    }
                                }
                            }
                        }
                    }
                }
                dropped_master = (ioctl(fd, DRM_IOCTL_DROP_MASTER, 0) == 0);
            }
            close(fd);
            fd_closed = true;
        }
#else
        (void)hold_ms;
#endif
    }

    char out[512];
    snprintf(out, sizeof(out),
             "{\"probe\":\"step4_minimal_drm\",\"sim\":%s,\"fb0_present\":%s,"
             "\"drm_open\":%s,\"drm_ok\":%s,\"conn_id\":%u,\"conn_type\":%u,"
             "\"conn_type_id\":%u,\"crtc_id\":%u,\"mode\":\"%s\","
             "\"width\":%u,\"height\":%u,\"bl_before\":%d,\"bl_after\":%d,"
             "\"err\":{\"master\":%d,\"addfb\":%d,\"setcrtc\":%d,\"dirtyfb\":%d,"
             "\"rmfb\":%d,\"destroy\":%d},\"dropped_master\":%s,"
             "\"fd_closed\":%s,\"next_handoff\":\"android\"}",
             sim_mem ? "true" : "false",
             fb0_present ? "true" : "false",
             drm_open ? "true" : "false",
             drm_ok ? "true" : "false",
             sel_conn_id, sel_conn_type, sel_conn_type_id, sel_crtc_id,
             mode_name, out_w, out_h, bl_before, bl_after,
             set_master_err, addfb_err, setcrtc_err, dirtyfb_err, rmfb_err, destroy_err,
             dropped_master ? "true" : "false",
             fd_closed ? "true" : "false");
    printf("%s\n", out);
    kmsg_emit(use_kmsg, out);
    return drm_ok ? 0 : 1;
}
