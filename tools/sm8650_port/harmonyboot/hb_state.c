/* SPDX-License-Identifier: Apache-2.0 */
#include "hb_state.h"

#include <stdio.h>
#include <string.h>

const char *hb_phase_str(hb_phase_t phase)
{
    switch (phase) {
    case HB_PHASE_COUNTDOWN: return "countdown";
    case HB_PHASE_HELD:      return "held";
    case HB_PHASE_BOOTING:   return "booting";
    default:                 return "unknown";
    }
}

const char *hb_boot_source_str(hb_boot_source_t src)
{
    switch (src) {
    case HB_BOOT_SOURCE_TIMEOUT:   return "timeout";
    case HB_BOOT_SOURCE_LOCAL_KEY: return "local_key";
    case HB_BOOT_SOURCE_USB_CMD:   return "usb_cmd";
    case HB_BOOT_SOURCE_ONESHOT:   return "oneshot";
    case HB_BOOT_SOURCE_ROLLBACK:  return "rollback";
    default:                       return "none";
    }
}

void hb_state_default_config(hb_state_config_t *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->countdown_ms = HB_DEFAULT_COUNTDOWN_MS;
    cfg->usb_enabled = true;
    cfg->usb_attach_grace_enabled = true;
    cfg->usb_grace_ms = HB_USB_GRACE_MAX_MS;
    cfg->has_oneshot_request = false;
    cfg->oneshot_target = HB_OS_ANDROID;
    cfg->oneshot_skip_menu = false;
    cfg->recovery.recommended_default = HB_OS_ANDROID;
}

void hb_state_init(hb_state_t *st, const hb_state_config_t *cfg, uint64_t now_ms, hb_log_ring_t *log)
{
    hb_state_config_t def;
    if (!st)
        return;
    if (!cfg) {
        hb_state_default_config(&def);
        cfg = &def;
    }

    memset(st, 0, sizeof(*st));
    snprintf(st->version, sizeof(st->version), "%s", HB_VERSION_STR);

    /* Policy: default is ALWAYS Android 16 (never remembers last OS by default). */
    st->default_os = HB_OS_ANDROID;
    st->selected = HB_OS_ANDROID;
    st->boot_target = HB_OS_ANDROID;
    st->boot_source = HB_BOOT_SOURCE_NONE;

    st->initial_countdown_ms = cfg->countdown_ms ? cfg->countdown_ms : HB_DEFAULT_COUNTDOWN_MS;
    st->remaining_ms = st->initial_countdown_ms;
    st->last_tick_ms = now_ms;

    st->usb_enabled = cfg->usb_enabled;
    st->usb_state = cfg->usb_enabled ? HB_USB_STATE_INIT : HB_USB_STATE_DISABLED;
    st->usb_attach_grace_enabled = cfg->usb_attach_grace_enabled;
    st->usb_grace_ms = (cfg->usb_grace_ms <= HB_USB_GRACE_MAX_MS)
                           ? cfg->usb_grace_ms
                           : HB_USB_GRACE_MAX_MS;

    st->persistence_available = cfg->recovery.persistence_available;
    st->auto_rollback_supported = cfg->recovery.auto_rollback_supported;
    st->rollback_triggered = cfg->recovery.rollback_triggered;
    if (cfg->recovery.banner[0] != '\0') {
        snprintf(st->anomaly_banner, sizeof(st->anomaly_banner), "%s", cfg->recovery.banner);
    }

    st->phase = HB_PHASE_COUNTDOWN;

    /* Rollback overrides any non-Android one-shot request safely. */
    if (st->rollback_triggered) {
        st->selected = HB_OS_ANDROID;
        hb_log_appendf(log, now_ms, HB_LOG_WARN, "state",
                       "rollback active -> forcing default android (%s)", st->anomaly_banner);
    } else if (cfg->has_oneshot_request) {
        st->oneshot_consumed = true;
        st->selected = cfg->oneshot_target;
        hb_log_appendf(log, now_ms, HB_LOG_INFO, "state",
                       "oneshot request consumed: target=%s skip_menu=%d",
                       hb_os_id_str(cfg->oneshot_target), cfg->oneshot_skip_menu ? 1 : 0);
        if (cfg->oneshot_skip_menu) {
            st->phase = HB_PHASE_BOOTING;
            st->boot_target = cfg->oneshot_target;
            st->boot_source = HB_BOOT_SOURCE_ONESHOT;
            st->remaining_ms = 0;
        }
    } else {
        hb_log_appendf(log, now_ms, HB_LOG_INFO, "state",
                       "menu ready default=%s countdown_ms=%u usb=%s persist=%d",
                       hb_os_id_str(st->default_os), st->initial_countdown_ms,
                       st->usb_enabled ? "on" : "off",
                       st->persistence_available ? 1 : 0);
    }
}

void hb_state_tick(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!st || st->phase != HB_PHASE_COUNTDOWN) {
        if (st && now_ms > st->last_tick_ms)
            st->last_tick_ms = now_ms;
        return;
    }
    if (now_ms <= st->last_tick_ms)
        return;

    uint64_t delta = now_ms - st->last_tick_ms;
    st->last_tick_ms = now_ms;
    if (delta >= st->remaining_ms) {
        st->remaining_ms = 0;
        st->phase = HB_PHASE_BOOTING;
        st->boot_target = st->selected;
        st->boot_source = st->rollback_triggered ? HB_BOOT_SOURCE_ROLLBACK
                                                 : HB_BOOT_SOURCE_TIMEOUT;
        hb_log_appendf(log, now_ms, HB_LOG_INFO, "state",
                       "countdown expired -> boot %s (%s)",
                       hb_os_id_str(st->boot_target),
                       hb_boot_source_str(st->boot_source));
    } else {
        st->remaining_ms -= (uint32_t)delta;
    }
}

static void pause_on_user_action(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log, const char *why)
{
    if (st->phase == HB_PHASE_COUNTDOWN) {
        st->phase = HB_PHASE_HELD;
        st->last_tick_ms = now_ms;
        hb_log_appendf(log, now_ms, HB_LOG_INFO, "state",
                       "countdown paused (%s) remaining_ms=%u", why, st->remaining_ms);
    }
}

void hb_state_select_next(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!st || st->phase == HB_PHASE_BOOTING)
        return;
    pause_on_user_action(st, now_ms, log, "vol_down");
    st->selected = (st->selected == HB_OS_ANDROID) ? HB_OS_HARMONY : HB_OS_ANDROID;
    hb_log_appendf(log, now_ms, HB_LOG_INFO, "state", "selected=%s", hb_os_id_str(st->selected));
}

void hb_state_select_prev(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!st || st->phase == HB_PHASE_BOOTING)
        return;
    pause_on_user_action(st, now_ms, log, "vol_up");
    st->selected = (st->selected == HB_OS_ANDROID) ? HB_OS_HARMONY : HB_OS_ANDROID;
    hb_log_appendf(log, now_ms, HB_LOG_INFO, "state", "selected=%s", hb_os_id_str(st->selected));
}

void hb_state_confirm_local(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!st || st->phase == HB_PHASE_BOOTING)
        return;
    st->phase = HB_PHASE_BOOTING;
    st->boot_target = st->selected;
    st->boot_source = HB_BOOT_SOURCE_LOCAL_KEY;
    st->remaining_ms = 0;
    hb_log_appendf(log, now_ms, HB_LOG_INFO, "state",
                   "local confirm -> boot %s", hb_os_id_str(st->boot_target));
}

bool hb_state_hold(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!st || st->phase == HB_PHASE_BOOTING)
        return false;
    if (st->phase == HB_PHASE_COUNTDOWN) {
        st->phase = HB_PHASE_HELD;
        st->last_tick_ms = now_ms;
        hb_log_appendf(log, now_ms, HB_LOG_INFO, "state",
                       "usb hold -> countdown paused remaining_ms=%u", st->remaining_ms);
    }
    return true;
}

bool hb_state_resume(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!st || st->phase == HB_PHASE_BOOTING)
        return false;
    if (st->phase == HB_PHASE_HELD) {
        st->phase = HB_PHASE_COUNTDOWN;
        st->last_tick_ms = now_ms;
        if (st->remaining_ms == 0)
            st->remaining_ms = st->initial_countdown_ms;
        hb_log_appendf(log, now_ms, HB_LOG_INFO, "state",
                       "usb resume -> countdown active remaining_ms=%u", st->remaining_ms);
    }
    return true;
}

bool hb_state_request_boot(hb_state_t *st, hb_os_t target, hb_boot_source_t src,
                           uint64_t now_ms, hb_log_ring_t *log)
{
    if (!st || st->phase == HB_PHASE_BOOTING)
        return false;
    st->selected = target;
    st->boot_target = target;
    st->boot_source = src;
    st->phase = HB_PHASE_BOOTING;
    st->remaining_ms = 0;
    hb_log_appendf(log, now_ms, HB_LOG_INFO, "state",
                   "boot requested target=%s source=%s",
                   hb_os_id_str(target), hb_boot_source_str(src));
    return true;
}

void hb_state_set_usb_state(hb_state_t *st, hb_usb_state_t usb_state,
                            uint64_t now_ms, hb_log_ring_t *log)
{
    if (!st || !st->usb_enabled)
        return;
    if (st->usb_state == usb_state)
        return;
    hb_usb_state_t prev = st->usb_state;
    st->usb_state = usb_state;
    hb_log_appendf(log, now_ms, (usb_state == HB_USB_STATE_ERROR) ? HB_LOG_WARN : HB_LOG_INFO,
                   "usb", "state %s -> %s", hb_usb_state_str(prev), hb_usb_state_str(usb_state));

    /* Conditional handshake grace: ONLY if host actually connects during final grace window.
     * NEVER adds wait when USB is disconnected or errored! */
    if (st->phase == HB_PHASE_COUNTDOWN &&
        st->usb_attach_grace_enabled && !st->usb_grace_used &&
        (usb_state == HB_USB_STATE_ATTACHED || usb_state == HB_USB_STATE_AUTHED) &&
        st->remaining_ms < st->usb_grace_ms) {
        st->usb_grace_used = true;
        st->remaining_ms = st->usb_grace_ms;
        hb_log_appendf(log, now_ms, HB_LOG_INFO, "usb",
                       "granted one-time attach handshake grace (%u ms)", st->usb_grace_ms);
    }
}

void hb_state_set_display_ok(hb_state_t *st, bool ok, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!st)
        return;
    st->display_ok = ok;
    if (!ok) {
        hb_log_append(log, now_ms, HB_LOG_WARN, "display",
                      "display unavailable; continuing headless non-blocking boot");
    }
}

void hb_state_set_input_ok(hb_state_t *st, bool ok, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!st)
        return;
    st->input_ok = ok;
    if (!ok) {
        hb_log_append(log, now_ms, HB_LOG_WARN, "input",
                      "key input unavailable; continuing non-blocking countdown");
    }
}
