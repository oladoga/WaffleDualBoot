/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot Coordinator (Offline Simulation + Live SM8650 DRM/evdev Mode)
 *
 * Strictly safe: NEVER flashes UFS, NEVER accepts literal secrets on CLI argv
 * (loads per-device key ONLY from 0600 file or fd and scrubs memory via
 * hb_proto_clear() before handoff).
 */
#define _DARWIN_C_SOURCE
#define _GNU_SOURCE

#include "hb_display.h"
#include "hb_handoff.h"
#include "hb_input.h"
#include "hb_log.h"
#include "hb_proto.h"
#include "hb_recovery.h"
#include "hb_state.h"
#include "hb_usb_transport.h"

#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void kmsg_emit(bool use_kmsg, const char *msg)
{
#ifdef __linux__
    if (!use_kmsg || !msg)
        return;
    int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (kfd >= 0) {
        dprintf(kfd, "<5>hb_menu %s\n", msg);
        close(kfd);
    }
#else
    (void)use_kmsg;
    (void)msg;
#endif
}

typedef struct {
    hb_state_t *st;
    hb_log_ring_t *log;
} proto_bridge_t;

static void bridge_get_status(void *ud, hb_status_snapshot_t *out)
{
    proto_bridge_t *b = (proto_bridge_t *)ud;
    const hb_state_t *st = b->st;
    out->phase = hb_phase_str(st->phase);
    out->selected = hb_os_id_str(st->selected);
    out->default_os = hb_os_id_str(st->default_os);
    out->remaining_ms = st->remaining_ms;
    out->version = st->version;
    out->usb_state = hb_usb_state_str(st->usb_state);
    out->display_ok = st->display_ok;
    out->input_ok = st->input_ok;
    out->persistence_available = st->persistence_available;
    out->auto_rollback_supported = st->auto_rollback_supported;
    out->rollback_triggered = st->rollback_triggered;
    out->anomaly = st->anomaly_banner;
}

static bool bridge_on_hold(void *ud, uint64_t now_ms)
{
    proto_bridge_t *b = (proto_bridge_t *)ud;
    return hb_state_hold(b->st, now_ms, b->log);
}

static bool bridge_on_resume(void *ud, uint64_t now_ms)
{
    proto_bridge_t *b = (proto_bridge_t *)ud;
    return hb_state_resume(b->st, now_ms, b->log);
}

static bool bridge_on_boot(void *ud, hb_os_t target, uint64_t now_ms)
{
    proto_bridge_t *b = (proto_bridge_t *)ud;
    return hb_state_request_boot(b->st, target, HB_BOOT_SOURCE_USB_CMD, now_ms, b->log);
}

static void bridge_on_handshake(void *ud, uint64_t now_ms)
{
    proto_bridge_t *b = (proto_bridge_t *)ud;
    hb_state_set_usb_state(b->st, HB_USB_STATE_ATTACHED, now_ms, b->log);
}

static void bridge_on_authed(void *ud, uint64_t now_ms)
{
    proto_bridge_t *b = (proto_bridge_t *)ud;
    hb_state_set_usb_state(b->st, HB_USB_STATE_AUTHED, now_ms, b->log);
}

static int create_sim_pty(const char *link_path)
{
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0)
        return -1;
    if (grantpt(master) != 0 || unlockpt(master) != 0) {
        close(master);
        return -1;
    }
    const char *slave = ptsname(master);
    if (!slave) {
        close(master);
        return -1;
    }
    struct termios tio;
    if (tcgetattr(master, &tio) == 0) {
        tio.c_iflag = 0; tio.c_oflag = 0; tio.c_lflag = 0;
        tio.c_cflag = CS8 | CREAD | CLOCAL;
        tcsetattr(master, TCSANOW, &tio);
    }
    if (link_path && link_path[0]) {
        (void)unlink(link_path);
        if (symlink(slave, link_path) != 0) {
            close(master);
            return -1;
        }
    }
    return master;
}

static bool mock_cleanup_mounts(void *ud, uint64_t now_ms, hb_log_ring_t *log)
{
    (void)ud;
    hb_log_append(log, now_ms, HB_LOG_INFO, "handoff", "temporary selector mounts cleaned (handoff)");
    return true;
}

int main(int argc, char **argv)
{
    hb_state_config_t cfg;
    hb_state_default_config(&cfg);

    const char *pty_link = NULL;
    const char *ppm_path = NULL;
    const char *auth_key_file = NULL;
    const char *target_out = NULL;
    int auth_key_fd = -1;
    const char *nonce_hex = NULL;
    const char *stage_str = "boot_selector";
    const char *device_id = "sm8650-waffle";
    const char *anomaly_msg = NULL;
    uint32_t width = 720, height = 1280;
    uint32_t usb_delay_ms = 0;
    uint32_t boot_guard_ms = HB_POWER_BOOT_GUARD_MS;
    bool fault_display = false, fault_input = false, fault_usb = false;
    bool live_mode = false;
    bool use_kmsg = false;
    bool render_only = false;
    bool select_harmony_for_render = false;
    bool hold_for_render = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--countdown-ms") == 0 && i + 1 < argc) {
            cfg.countdown_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--boot-guard-ms") == 0 && i + 1 < argc) {
            boot_guard_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--live") == 0) {
            live_mode = true;
        } else if (strcmp(argv[i], "--kmsg") == 0) {
            use_kmsg = true;
        } else if (strcmp(argv[i], "--target-out") == 0 && i + 1 < argc) {
            target_out = argv[++i];
        } else if (strcmp(argv[i], "--no-usb") == 0) {
            cfg.usb_enabled = false;
        } else if (strcmp(argv[i], "--no-usb-grace") == 0) {
            cfg.usb_attach_grace_enabled = false;
        } else if (strcmp(argv[i], "--usb-delay-ms") == 0 && i + 1 < argc) {
            usb_delay_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--sim-pty-link") == 0 && i + 1 < argc) {
            pty_link = argv[++i];
        } else if (strcmp(argv[i], "--auth-key-file") == 0 && i + 1 < argc) {
            auth_key_file = argv[++i];
        } else if (strcmp(argv[i], "--auth-key-fd") == 0 && i + 1 < argc) {
            auth_key_fd = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--stage") == 0 && i + 1 < argc) {
            stage_str = argv[++i];
        } else if (strcmp(argv[i], "--device-id") == 0 && i + 1 < argc) {
            device_id = argv[++i];
        } else if (strcmp(argv[i], "--nonce") == 0 && i + 1 < argc) {
            nonce_hex = argv[++i];
        } else if (strcmp(argv[i], "--oneshot") == 0 && i + 1 < argc) {
            const char *t = argv[++i];
            cfg.has_oneshot_request = true;
            cfg.oneshot_target = (strcmp(t, "harmony") == 0) ? HB_OS_HARMONY : HB_OS_ANDROID;
        } else if (strcmp(argv[i], "--oneshot-skip") == 0) {
            cfg.oneshot_skip_menu = true;
        } else if (strcmp(argv[i], "--render-ppm") == 0 && i + 1 < argc) {
            ppm_path = argv[++i];
            render_only = true;
        } else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) {
            width = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--height") == 0 && i + 1 < argc) {
            height = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--anomaly") == 0 && i + 1 < argc) {
            anomaly_msg = argv[++i];
        } else if (strcmp(argv[i], "--select-harmony") == 0) {
            select_harmony_for_render = true;
        } else if (strcmp(argv[i], "--hold") == 0) {
            hold_for_render = true;
        } else if (strcmp(argv[i], "--fault-display") == 0) {
            fault_display = true;
        } else if (strcmp(argv[i], "--fault-input") == 0) {
            fault_input = true;
        } else if (strcmp(argv[i], "--fault-usb") == 0) {
            fault_usb = true;
        } else if (strcmp(argv[i], "--help") == 0) {
            fprintf(stderr, "Usage: harmonyboot [--live] [--kmsg] [--target-out PATH] [--countdown-ms N]\n"
                            "                   [--boot-guard-ms N] [--no-usb] [--sim-pty-link PATH]\n"
                            "                   [--usb-delay-ms N] [--auth-key-file 0600_PATH | --auth-key-fd FD]\n"
                            "                   [--stage STAGE] [--device-id ID] [--render-ppm PATH]\n"
                            "                   [--width W] [--height H] [--fault-display|--fault-input|--fault-usb]\n");
            return 0;
        }
    }

    if (anomaly_msg && anomaly_msg[0]) {
        snprintf(cfg.recovery.banner, sizeof(cfg.recovery.banner), "%s", anomaly_msg);
    }

    uint64_t t0 = mono_ms();
    hb_log_ring_t log;
    hb_log_init(&log);

    /* Load per-device key ONLY from 0600 file or fd (never from CLI argv or hardcoded default). */
    char loaded_key[HB_AUTH_KEY_MAX_LEN + 1];
    memset(loaded_key, 0, sizeof(loaded_key));
    bool have_key = false;
    if (auth_key_fd >= 0) {
        have_key = hb_proto_load_key_fd(auth_key_fd, loaded_key, sizeof(loaded_key));
        if (!have_key)
            hb_log_append(&log, t0, HB_LOG_WARN, "auth", "auth-key-fd invalid; control locked");
    } else if (auth_key_file && auth_key_file[0]) {
        have_key = hb_proto_load_key_file(auth_key_file, loaded_key, sizeof(loaded_key));
        if (!have_key)
            hb_log_append(&log, t0, HB_LOG_WARN, "auth", "auth-key-file rejected (perm/size); control locked");
    }

    hb_state_t st;
    hb_state_init(&st, &cfg, t0, &log);

    hb_display_t disp;
    memset(&disp, 0, sizeof(disp));
    disp.fd = -1;
    if (!fault_display) {
        bool dok = live_mode
            ? hb_display_init_auto(&disp, "/dev/fb0", "/dev/dri/card0")
            : hb_display_init_mem(&disp, width, height);
        hb_state_set_display_ok(&st, dok, t0, &log);
    } else {
        hb_state_set_display_ok(&st, false, t0, &log);
    }

    hb_input_t inp;
    memset(&inp, 0, sizeof(inp));
    if (!fault_input) {
        if (live_mode) {
            bool iok = hb_input_init_linux(&inp, t0, boot_guard_ms, &log);
            hb_state_set_input_ok(&st, iok, t0, &log);
        } else {
            hb_input_init_mock(&inp, t0, false, boot_guard_ms);
            hb_state_set_input_ok(&st, true, t0, &log);
        }
    } else {
        hb_state_set_input_ok(&st, false, t0, &log);
    }

    if (use_kmsg) {
        char imsg[384];
        snprintf(imsg, sizeof(imsg),
                 "init live=%d disp_ok=%d backend=%s %ux%u conn=%u crtc=%u inp_ok=%d fds=%zu pwr_held=%d devs=%s",
                 live_mode ? 1 : 0, st.display_ok ? 1 : 0, hb_disp_backend_str(disp.backend),
                 disp.width, disp.height, disp.drm_conn_id, disp.drm_crtc_id,
                 st.input_ok ? 1 : 0, inp.fd_count, inp.power_held_at_boot ? 1 : 0,
                 inp.dev_summary[0] ? inp.dev_summary : "none");
        kmsg_emit(use_kmsg, imsg);
    }

    proto_bridge_t bridge = { .st = &st, .log = &log };
    hb_proto_handlers_t handlers = {
        .userdata = &bridge,
        .get_status = bridge_get_status,
        .on_hold = bridge_on_hold,
        .on_resume = bridge_on_resume,
        .on_boot = bridge_on_boot,
        .on_handshake = bridge_on_handshake,
        .on_authenticated = bridge_on_authed
    };
    hb_proto_ctx_t proto;
    hb_proto_init(&proto, "HarmonyBoot", stage_str, device_id, HB_VERSION_STR,
                  have_key ? loaded_key : NULL, nonce_hex, &handlers, &log);
    hb_secure_zero(loaded_key, sizeof(loaded_key));

    hb_usb_transport_t usb;
    hb_usb_init_disabled(&usb);
    bool usb_pending_delayed = false;
    if (cfg.usb_enabled) {
        if (fault_usb) {
            hb_state_set_usb_state(&st, HB_USB_STATE_ERROR, t0, &log);
        } else if (pty_link && usb_delay_ms > 0) {
            usb_pending_delayed = true;
            hb_state_set_usb_state(&st, HB_USB_STATE_WAIT_UDC, t0, &log);
        } else if (pty_link) {
            int pty_fd = create_sim_pty(pty_link);
            if (pty_fd >= 0 && hb_usb_init_fd(&usb, pty_fd, true, t0, &log)) {
                hb_state_set_usb_state(&st, HB_USB_STATE_READY, t0, &log);
            } else {
                hb_state_set_usb_state(&st, HB_USB_STATE_ERROR, t0, &log);
            }
        } else {
            hb_state_set_usb_state(&st, HB_USB_STATE_WAIT_UDC, t0, &log);
        }
    }

    if (render_only) {
        if (select_harmony_for_render)
            hb_state_select_next(&st, t0 + 100, &log);
        if (hold_for_render)
            hb_state_hold(&st, t0 + 120, &log);
        bool ok = hb_display_render(&disp, &st) && hb_display_write_ppm(&disp, ppm_path);
        uint32_t oob = disp.oob_attempts;
        uint32_t fr = disp.frames_rendered;
        hb_proto_clear(&proto);
        hb_display_release(&disp);
        hb_input_release(&inp);
        printf("{\"ok\":%s,\"mode\":\"render_ppm\",\"width\":%u,\"height\":%u,"
               "\"frames_rendered\":%u,\"oob_attempts\":%u,\"landscape\":%s}\n",
               ok ? "true" : "false", width, height, fr, oob,
               disp.last_layout.landscape ? "true" : "false");
        return ok ? 0 : 1;
    }

    hb_phase_t prev_phase = (hb_phase_t)-1;
    hb_os_t prev_sel = (hb_os_t)-1;
    hb_usb_state_t prev_usb = (hb_usb_state_t)-1;
    unsigned prev_sec = 99999U;

    while (st.phase != HB_PHASE_BOOTING) {
        uint64_t now = mono_ms();
        if (usb_pending_delayed && (now - t0) >= usb_delay_ms) {
            usb_pending_delayed = false;
            int pty_fd = create_sim_pty(pty_link);
            if (pty_fd >= 0 && hb_usb_init_fd(&usb, pty_fd, true, now, &log)) {
                hb_state_set_usb_state(&st, HB_USB_STATE_READY, now, &log);
            } else {
                hb_state_set_usb_state(&st, HB_USB_STATE_ERROR, now, &log);
            }
        }
        if (live_mode && inp.available) {
            hb_key_action_t act = hb_input_poll_linux(&inp, now, &log);
            if (act == HB_ACTION_UP) {
                hb_state_select_prev(&st, now, &log);
                if (use_kmsg) {
                    char km[96];
                    snprintf(km, sizeof(km), "key=vol_up selected=%s phase=%s",
                             hb_os_id_str(st.selected), hb_phase_str(st.phase));
                    kmsg_emit(use_kmsg, km);
                }
            } else if (act == HB_ACTION_DOWN) {
                hb_state_select_next(&st, now, &log);
                if (use_kmsg) {
                    char km[96];
                    snprintf(km, sizeof(km), "key=vol_down selected=%s phase=%s",
                             hb_os_id_str(st.selected), hb_phase_str(st.phase));
                    kmsg_emit(use_kmsg, km);
                }
            } else if (act == HB_ACTION_CONFIRM) {
                hb_state_confirm_local(&st, now, &log);
                if (use_kmsg) {
                    char km[96];
                    snprintf(km, sizeof(km), "key=power_confirm target=%s",
                             hb_os_id_str(st.boot_target));
                    kmsg_emit(use_kmsg, km);
                }
            }
        }
        hb_usb_poll(&usb, &proto, now, &log);
        hb_state_tick(&st, now, &log);

        unsigned cur_sec = (st.remaining_ms + 999U) / 1000U;
        bool dirty = (disp.frames_rendered == 0) ||
                     (st.phase != prev_phase) ||
                     (st.selected != prev_sel) ||
                     (st.usb_state != prev_usb) ||
                     (st.phase == HB_PHASE_COUNTDOWN && cur_sec != prev_sec);
        if (disp.active && dirty) {
            (void)hb_display_render(&disp, &st);
            prev_phase = st.phase;
            prev_sel = st.selected;
            prev_usb = st.usb_state;
            prev_sec = cur_sec;
        }
        if (st.phase == HB_PHASE_BOOTING)
            break;
        usleep(10000);
    }

    uint64_t t_end = mono_ms();
    if (disp.active) {
        (void)hb_display_render(&disp, &st);
        if (live_mode)
            usleep(150000);
    }
    uint32_t frames = disp.frames_rendered;
    uint32_t flushes = disp.drm_flush_count;
    uint32_t oob = disp.oob_attempts;
    const char *disp_backend = hb_disp_backend_str(disp.backend);
    uint32_t disp_w = disp.width;
    uint32_t disp_h = disp.height;
    size_t input_fds_opened = inp.fd_count;
    bool has_pw = inp.has_power_key, has_vu = inp.has_vol_up, has_vd = inp.has_vol_down;
    uint32_t residue_filtered = inp.filtered_residue_events;
    uint32_t keys_accepted = inp.key_events_accepted;
    char dev_summary_copy[256];
    snprintf(dev_summary_copy, sizeof(dev_summary_copy), "%s", inp.dev_summary);

    if (usb.fd >= 0)
        usleep(30000);

    hb_handoff_trace_t trace;
    bool handoff_ok = hb_handoff_execute(st.boot_target, &proto, &usb, &inp, &disp,
                                         mock_cleanup_mounts, NULL, !live_mode,
                                         t_end, &log, &trace);
    bool dropped_master = disp.drm_dropped_master;
    if (pty_link)
        (void)unlink(pty_link);

    if (target_out && target_out[0]) {
        FILE *tf = fopen(target_out, "wb");
        if (tf) {
            fprintf(tf, "%s\n", hb_os_id_str(st.boot_target));
            fclose(tf);
        }
    }

    char out[1024];
    int pos = snprintf(
        out, sizeof(out),
        "{\"ok\":%s,\"live\":%s,\"target\":\"%s\",\"source\":\"%s\",\"elapsed_ms\":%llu,"
        "\"display_ok\":%s,\"display_backend\":\"%s\",\"width\":%u,\"height\":%u,"
        "\"input_ok\":%s,\"input_fds\":%zu,\"keys\":{\"pwr\":%s,\"vol_up\":%s,\"vol_down\":%s},"
        "\"input_devs\":\"%s\",\"residue_filtered\":%u,\"keys_accepted\":%u,"
        "\"usb_enabled\":%s,\"usb_fd_closed\":%s,\"usb_gadget_unbound\":%s,"
        "\"auth_secret_scrubbed\":%s,\"input_released\":%s,\"display_released\":%s,"
        "\"dropped_master\":%s,\"temp_mounts_cleaned\":%s,"
        "\"frames_rendered\":%u,\"drm_flushes\":%u,\"oob_attempts\":%u,\"steps\":[",
        handoff_ok ? "true" : "false",
        live_mode ? "true" : "false",
        hb_os_id_str(st.boot_target),
        hb_boot_source_str(st.boot_source),
        (unsigned long long)(t_end - t0),
        st.display_ok ? "true" : "false",
        disp_backend, disp_w, disp_h,
        st.input_ok ? "true" : "false",
        input_fds_opened,
        has_pw ? "true" : "false", has_vu ? "true" : "false", has_vd ? "true" : "false",
        dev_summary_copy,
        residue_filtered, keys_accepted,
        st.usb_enabled ? "true" : "false",
        trace.usb_fd_closed ? "true" : "false",
        trace.usb_gadget_unbound ? "true" : "false",
        trace.auth_secret_scrubbed ? "true" : "false",
        trace.input_released ? "true" : "false",
        trace.display_released ? "true" : "false",
        dropped_master ? "true" : "false",
        trace.temp_mounts_cleaned ? "true" : "false",
        frames, flushes, oob);
    for (size_t i = 0; i < trace.step_count && pos > 0 && (size_t)pos < sizeof(out) - 32; i++) {
        pos += snprintf(out + pos, sizeof(out) - (size_t)pos, "%s\"%s\"",
                        (i > 0) ? "," : "", hb_handoff_step_str(trace.steps[i]));
    }
    if (pos > 0 && (size_t)pos < sizeof(out) - 4)
        snprintf(out + pos, sizeof(out) - (size_t)pos, "]}");

    printf("%s\n", out);
    kmsg_emit(use_kmsg, out);
    return handoff_ok ? 0 : 1;
}
