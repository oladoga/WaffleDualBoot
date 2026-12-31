/* SPDX-License-Identifier: Apache-2.0 */
/* Comprehensive pure-C unit tests for all 8 decoupled HarmonyBoot modules + HMAC key security. */
#include "hb_display.h"
#include "hb_handoff.h"
#include "hb_input.h"
#include "hb_log.h"
#include "hb_proto.h"
#include "hb_recovery.h"
#include "hb_state.h"
#include "hb_usb_transport.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static uint64_t pixel_fnv1a(const hb_display_t *d)
{
    uint64_t h = 14695981039346656037ULL;
    size_t n = (size_t)d->width * (size_t)d->height;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)d->pixels[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void test_log_ring(void)
{
    hb_log_ring_t ring;
    hb_log_init(&ring);
    for (uint32_t i = 0; i < HB_LOG_CAPACITY + 10U; i++) {
        hb_log_appendf(&ring, i * 10ULL, HB_LOG_INFO, "test", "entry_%u \"quoted\"", i);
    }
    assert(ring.count == HB_LOG_CAPACITY);
    assert(ring.dropped == 10U);
    hb_log_entry_t out[16];
    size_t n = hb_log_read_since(&ring, HB_LOG_CAPACITY + 5U, out, 16);
    assert(n == 6);
    assert(out[0].seq == HB_LOG_CAPACITY + 5U);
    assert(strchr(out[0].msg, '"') == NULL);
}

static void test_recovery_and_health_contract(void)
{
    char reason[96];
    hb_health_signals_t sig = {
        .selinux_enforcing = true,
        .boot_completed_genuine = true,
        .compositor_alive = true,
        .shell_alive = true,
        .hardware_ready = true,
        .stable_uptime_s = 30
    };
    assert(hb_recovery_confirm_health(HB_OS_HARMONY, &sig, 20, reason, sizeof(reason)));

    hb_health_signals_t bad = sig; bad.selinux_enforcing = false;
    assert(!hb_recovery_confirm_health(HB_OS_HARMONY, &bad, 20, reason, sizeof(reason)));
    bad = sig; bad.boot_completed_genuine = false;
    assert(!hb_recovery_confirm_health(HB_OS_HARMONY, &bad, 20, reason, sizeof(reason)));
    bad = sig; bad.compositor_alive = false;
    assert(!hb_recovery_confirm_health(HB_OS_HARMONY, &bad, 20, reason, sizeof(reason)));
    bad = sig; bad.stable_uptime_s = 10;
    assert(!hb_recovery_confirm_health(HB_OS_HARMONY, &bad, 20, reason, sizeof(reason)));

    assert(hb_recovery_classify_exit(true,  false, true,  false, false) == HB_EXIT_USER_POWEROFF);
    assert(hb_recovery_classify_exit(true,  true,  false, false, false) == HB_EXIT_NORMAL_REBOOT);
    assert(hb_recovery_classify_exit(false, false, false, true,  false) == HB_EXIT_UNEXPECTED_POWERLOSS);
    assert(hb_recovery_classify_exit(false, false, false, false, true)  == HB_EXIT_BOOT_FAILURE);
    assert(hb_recovery_classify_exit(false, false, false, false, false) == HB_EXIT_UNKNOWN);

    hb_persist_record_t none_rec;
    memset(&none_rec, 0, sizeof(none_rec));
    none_rec.persistence_available = false;
    hb_recovery_decision_t dec;
    hb_recovery_evaluate(&none_rec, 2, &dec);
    assert(!dec.persistence_available && !dec.auto_rollback_supported && !dec.rollback_triggered);

    hb_persist_record_t fail_rec = {
        .valid = true, .persistence_available = true,
        .last_attempted_os = HB_OS_HARMONY, .prev_exit = HB_EXIT_BOOT_FAILURE,
        .consecutive_failures = 2
    };
    hb_recovery_evaluate(&fail_rec, 2, &dec);
    assert(dec.persistence_available && dec.auto_rollback_supported && dec.rollback_triggered);
    assert(dec.recommended_default == HB_OS_ANDROID);
    assert(strstr(dec.banner, "Recovery:") != NULL);

    fail_rec.prev_exit = HB_EXIT_UNEXPECTED_POWERLOSS;
    hb_recovery_evaluate(&fail_rec, 2, &dec);
    assert(!dec.rollback_triggered && strstr(dec.banner, "power loss") != NULL);
}

static void test_state_machine_policies(void)
{
    hb_log_ring_t log;
    hb_log_init(&log);
    hb_state_config_t cfg;
    hb_state_default_config(&cfg);
    hb_state_t st;

    hb_state_init(&st, &cfg, 1000, &log);
    assert(st.phase == HB_PHASE_COUNTDOWN && st.selected == HB_OS_ANDROID && st.remaining_ms == 5000);
    hb_state_set_display_ok(&st, false, 1010, &log);
    hb_state_set_input_ok(&st, false, 1020, &log);
    hb_state_set_usb_state(&st, HB_USB_STATE_ERROR, 1030, &log);
    hb_state_tick(&st, 3500, &log);
    assert(st.phase == HB_PHASE_COUNTDOWN && st.remaining_ms == 2500);
    hb_state_tick(&st, 6000, &log);
    assert(st.phase == HB_PHASE_BOOTING && st.boot_target == HB_OS_ANDROID && st.boot_source == HB_BOOT_SOURCE_TIMEOUT);

    hb_state_init(&st, &cfg, 1000, &log);
    hb_state_tick(&st, 2000, &log);
    hb_state_select_next(&st, 2100, &log);
    assert(st.phase == HB_PHASE_HELD && st.selected == HB_OS_HARMONY);
    hb_state_tick(&st, 99999, &log);
    assert(st.phase == HB_PHASE_HELD);
    hb_state_confirm_local(&st, 100000, &log);
    assert(st.phase == HB_PHASE_BOOTING && st.boot_target == HB_OS_HARMONY && st.boot_source == HB_BOOT_SOURCE_LOCAL_KEY);

    hb_state_init(&st, &cfg, 1000, &log);
    hb_state_tick(&st, 5600, &log);
    assert(st.remaining_ms == 400);
    hb_state_set_usb_state(&st, HB_USB_STATE_ATTACHED, 5600, &log);
    assert(st.remaining_ms == HB_USB_GRACE_MAX_MS && st.usb_grace_used);

    cfg.has_oneshot_request = true;
    cfg.oneshot_target = HB_OS_HARMONY;
    cfg.oneshot_skip_menu = true;
    hb_state_init(&st, &cfg, 1000, &log);
    assert(st.phase == HB_PHASE_BOOTING && st.boot_target == HB_OS_HARMONY && st.boot_source == HB_BOOT_SOURCE_ONESHOT);
}

static void test_power_key_residue_filter(void)
{
    hb_log_ring_t log;
    hb_log_init(&log);
    hb_input_t in;

    hb_input_init_mock(&in, 1000, true, 350);
    assert(hb_input_process_raw(&in, HB_EV_KEY, HB_KEY_POWER, 2, 1050, &log) == HB_ACTION_NONE);
    assert(hb_input_process_raw(&in, HB_EV_KEY, HB_KEY_POWER, 0, 1200, &log) == HB_ACTION_NONE);
    assert(!in.power_held_at_boot);
    assert(hb_input_process_raw(&in, HB_EV_KEY, HB_KEY_POWER, 1, 1300, &log) == HB_ACTION_NONE);
    assert(hb_input_process_raw(&in, HB_EV_KEY, HB_KEY_POWER, 1, 1400, &log) == HB_ACTION_CONFIRM);
    assert(in.filtered_residue_events == 3);

    hb_input_init_mock(&in, 2000, false, 350);
    assert(hb_input_process_raw(&in, HB_EV_KEY, HB_KEY_POWER, 0, 2500, &log) == HB_ACTION_NONE);
    assert(hb_input_process_raw(&in, HB_EV_KEY, HB_KEY_VOLUMEDOWN, 1, 2050, &log) == HB_ACTION_DOWN);
    assert(hb_input_process_raw(&in, HB_EV_KEY, HB_KEY_VOLUMEUP, 1, 2080, &log) == HB_ACTION_UP);
    assert(hb_input_process_raw(&in, HB_EV_KEY, HB_KEY_POWER, 1, 2600, &log) == HB_ACTION_CONFIRM);
}

static void test_adaptive_display_resolutions(void)
{
    static const uint32_t dims[][2] = {
        {1440, 3168}, {1080, 2400}, {720, 1280}, {1920, 1080}, {480, 320}
    };
    hb_log_ring_t log;
    hb_log_init(&log);
    hb_state_config_t cfg;
    hb_state_default_config(&cfg);
    snprintf(cfg.recovery.banner, sizeof(cfg.recovery.banner),
             "Warning: Previous HarmonyOS NEXT boot unconfirmed");

    for (size_t i = 0; i < sizeof(dims) / sizeof(dims[0]); i++) {
        uint32_t w = dims[i][0], h = dims[i][1];
        hb_display_t d;
        assert(hb_display_init_mem(&d, w, h));
        hb_state_t st;
        hb_state_init(&st, &cfg, 1000, &log);
        assert(hb_display_render(&d, &st) && d.oob_attempts == 0);
        hb_rect_t a = d.last_layout.card_android, b = d.last_layout.card_harmony;
        assert(a.x >= 0 && a.y >= 0 && a.x + a.w <= (int)w && a.y + a.h <= (int)h);
        assert(b.x >= 0 && b.y >= 0 && b.x + b.w <= (int)w && b.y + b.h <= (int)h);
        if (w > h) assert(a.x + a.w < b.x);
        else       assert(a.y + a.h < b.y);
        uint64_t h1 = pixel_fnv1a(&d);
        hb_state_select_next(&st, 1200, &log);
        assert(hb_display_render(&d, &st) && d.oob_attempts == 0);
        assert(h1 != pixel_fnv1a(&d));
        hb_display_release(&d);
        assert(!d.active && d.pixels == NULL);
    }
}

static void test_auth_key_security_and_csprng(void)
{
    hb_log_ring_t log;
    hb_log_init(&log);
    hb_proto_handlers_t empty_h = {0};
    hb_proto_ctx_t p1, p2;

    /* 1. Missing key -> fail-closed (ERR_AUTH_NOT_CONFIGURED), NO hardcoded default key! */
    hb_proto_init(&p1, "HarmonyBoot", "boot_selector", "sm8650-waffle", HB_VERSION_STR, NULL, NULL, &empty_h, &log);
    hb_proto_init(&p2, "HarmonyBoot", "boot_selector", "sm8650-waffle", HB_VERSION_STR, NULL, NULL, &empty_h, &log);
    assert(p1.auth_required && !p1.auth_configured);
    assert(strcmp(p1.session_nonce, p2.session_nonce) != 0); /* Distinct CSPRNG nonces */
    assert(strcmp(p1.session_id, p2.session_id) != 0);       /* Distinct CSPRNG session IDs */

    char resp[HB_PROTO_MAX_RESP];
    assert(hb_proto_handle_line(&p1, "{\"cmd\":\"hello\",\"protocol\":\"hb-proto/1\"}", 10, resp, sizeof(resp)));
    assert(strstr(resp, "\"stage\":\"boot_selector\"") != NULL);
    assert(strstr(resp, "\"device_id\":\"sm8650-waffle\"") != NULL);
    assert(strstr(resp, "\"auth_configured\":false") != NULL);
    assert(!hb_proto_handle_line(&p1, "{\"cmd\":\"hold\"}", 20, resp, sizeof(resp)));
    assert(strstr(resp, "ERR_AUTH_NOT_CONFIGURED") != NULL);

    /* 2. Key file loader rejects 0644 world-readable files and short keys, accepts 0600 >=16B */
    char tmpl[] = "/tmp/hb_key_test_XXXXXX";
    int fd = mkstemp(tmpl);
    assert(fd >= 0);
    const char *good_key = "0123456789abcdef0123456789abcdef\n";
    assert(write(fd, good_key, strlen(good_key)) == (ssize_t)strlen(good_key));
    close(fd);
    char loaded[HB_AUTH_KEY_MAX_LEN + 1];
    assert(chmod(tmpl, 0644) == 0);
    assert(!hb_proto_load_key_file(tmpl, loaded, sizeof(loaded))); /* Must reject 0644! */
    assert(chmod(tmpl, 0600) == 0);
    assert(hb_proto_load_key_file(tmpl, loaded, sizeof(loaded)));  /* Accepts 0600 */
    assert(strlen(loaded) == 32);
    unlink(tmpl);
    hb_secure_zero(loaded, sizeof(loaded));
    assert(loaded[0] == '\0');
}

typedef struct { hb_state_t *st; hb_log_ring_t *log; } tbridge_t;
static void tb_status(void *ud, hb_status_snapshot_t *o) {
    tbridge_t *b = (tbridge_t *)ud;
    o->phase = hb_phase_str(b->st->phase);
    o->selected = hb_os_id_str(b->st->selected);
    o->default_os = hb_os_id_str(b->st->default_os);
    o->remaining_ms = b->st->remaining_ms;
    o->version = b->st->version;
    o->usb_state = hb_usb_state_str(b->st->usb_state);
    o->display_ok = b->st->display_ok;
    o->input_ok = b->st->input_ok;
    o->persistence_available = b->st->persistence_available;
    o->auto_rollback_supported = b->st->auto_rollback_supported;
    o->rollback_triggered = b->st->rollback_triggered;
    o->anomaly = b->st->anomaly_banner;
}
static bool tb_hold(void *ud, uint64_t now)   { tbridge_t *b=(tbridge_t*)ud; return hb_state_hold(b->st, now, b->log); }
static bool tb_resume(void *ud, uint64_t now) { tbridge_t *b=(tbridge_t*)ud; return hb_state_resume(b->st, now, b->log); }
static bool tb_boot(void *ud, hb_os_t t, uint64_t now) {
    tbridge_t *b=(tbridge_t*)ud;
    return hb_state_request_boot(b->st, t, HB_BOOT_SOURCE_USB_CMD, now, b->log);
}
static bool cleanup_cb(void *ud, uint64_t now, hb_log_ring_t *log) {
    *(bool *)ud = true;
    hb_log_append(log, now, HB_LOG_INFO, "test", "cleaned");
    return true;
}

static void test_proto_usb_and_handoff_order(void)
{
    hb_log_ring_t log;
    hb_log_init(&log);
    hb_state_config_t cfg;
    hb_state_default_config(&cfg);
    hb_state_t st;
    hb_state_init(&st, &cfg, 1000, &log);

    tbridge_t tb = { &st, &log };
    hb_proto_handlers_t h = { .userdata=&tb, .get_status=tb_status, .on_hold=tb_hold, .on_resume=tb_resume, .on_boot=tb_boot };
    hb_proto_ctx_t proto;
    const char *key = "per-device-secret-key-256bit-test";
    const char *nonce = "00112233445566778899aabbccddeeff";
    hb_proto_init(&proto, "HarmonyBoot", "boot_selector", "sm8650-waffle", HB_VERSION_STR, key, nonce, &h, &log);

    char resp[HB_PROTO_MAX_RESP];
    assert(!hb_proto_handle_line(&proto, "{\"cmd\":\"hold\"}", 1010, resp, sizeof(resp)));
    assert(strstr(resp, "ERR_NO_HANDSHAKE") != NULL);
    assert(!hb_proto_handle_line(&proto, "{\"cmd\":\"sh -c id\"}", 1015, resp, sizeof(resp)));
    assert(strstr(resp, "ERR_UNKNOWN_CMD") != NULL);

    assert(hb_proto_handle_line(&proto, "{\"cmd\":\"hello\",\"protocol\":\"hb-proto/1\"}", 1020, resp, sizeof(resp)));
    assert(strstr(resp, "\"ok\":true") && strstr(resp, nonce) && strstr(resp, "\"stage\":\"boot_selector\""));
    assert(hb_proto_handle_line(&proto, "{\"cmd\":\"status\"}", 1025, resp, sizeof(resp)));
    assert(strstr(resp, "\"persistence_available\":false") != NULL);
    assert(hb_proto_handle_line(&proto, "{\"cmd\":\"list\"}", 1030, resp, sizeof(resp)));
    assert(hb_proto_handle_line(&proto, "{\"cmd\":\"logs\"}", 1035, resp, sizeof(resp)));
    /* Key MUST NEVER appear in ring-buffer logs! */
    assert(strstr(resp, key) == NULL);

    assert(!hb_proto_handle_line(&proto, "{\"cmd\":\"hold\"}", 1040, resp, sizeof(resp)));
    assert(strstr(resp, "ERR_UNAUTHORIZED") != NULL);
    char mac[65], req[256];
    hb_proto_hmac_hex(key, "00112233445566778899aabbccddeeff:hold", mac);
    snprintf(req, sizeof(req), "{\"cmd\":\"hold\",\"auth\":\"%s\"}", mac);
    assert(hb_proto_handle_line(&proto, req, 1045, resp, sizeof(resp)));
    assert(st.phase == HB_PHASE_HELD);

    hb_proto_hmac_hex(key, "00112233445566778899aabbccddeeff:resume", mac);
    snprintf(req, sizeof(req), "{\"cmd\":\"resume\",\"auth\":\"%s\"}", mac);
    assert(hb_proto_handle_line(&proto, req, 1050, resp, sizeof(resp)));
    assert(st.phase == HB_PHASE_COUNTDOWN);

    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    hb_usb_transport_t usb;
    assert(hb_usb_init_fd(&usb, sp[0], true, 1060, &log));
    hb_proto_hmac_hex(key, "00112233445566778899aabbccddeeff:boot harmony", mac);
    snprintf(req, sizeof(req), "{\"cmd\":\"boot harmony\",\"auth\":\"%s\"}\n", mac);
    assert(write(sp[1], req, strlen(req)) == (ssize_t)strlen(req));
    hb_usb_poll(&usb, &proto, 1070, &log);
    assert(st.phase == HB_PHASE_BOOTING && st.boot_target == HB_OS_HARMONY);
    char wire[512];
    ssize_t rn = read(sp[1], wire, sizeof(wire) - 1);
    assert(rn > 0);
    wire[rn] = '\0';
    assert(strstr(wire, "\"boot harmony\"") && strstr(wire, "\"ok\":true"));

    hb_display_t disp;
    assert(hb_display_init_mem(&disp, 320, 480));
    hb_input_t inp;
    hb_input_init_mock(&inp, 1000, false, 350);
    bool mounts_cleaned = false;
    hb_handoff_trace_t tr;
    assert(hb_handoff_execute(HB_OS_HARMONY, &proto, &usb, &inp, &disp, cleanup_cb, &mounts_cleaned,
                              true, 1080, &log, &tr));
    assert(mounts_cleaned && tr.usb_fd_closed && tr.usb_gadget_unbound &&
           tr.auth_secret_scrubbed && tr.input_released && tr.display_released);
    assert(proto.auth_key[0] == '\0' && !proto.auth_configured);
    assert(tr.step_count == 5 && tr.steps[0] == HB_STEP_USB_RELEASE && tr.steps[4] == HB_STEP_TARGET_LAUNCH);
    close(sp[1]);
}

int main(void)
{
    test_log_ring();
    test_recovery_and_health_contract();
    test_state_machine_policies();
    test_power_key_residue_filter();
    test_adaptive_display_resolutions();
    test_auth_key_security_and_csprng();
    test_proto_usb_and_handoff_order();
    printf("HB_C_TESTS_ALL_PASS (7/7 suites)\n");
    return 0;
}
