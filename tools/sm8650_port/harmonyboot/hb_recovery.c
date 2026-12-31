/* SPDX-License-Identifier: Apache-2.0 */
#include "hb_recovery.h"

#include <stdio.h>
#include <string.h>

const char *hb_os_id_str(hb_os_t os)
{
    return (os == HB_OS_HARMONY) ? "harmony" : "android";
}

const char *hb_os_label_str(hb_os_t os)
{
    return (os == HB_OS_HARMONY) ? "HarmonyOS NEXT" : "Android 16";
}

const char *hb_prev_exit_str(hb_prev_exit_t ex)
{
    switch (ex) {
    case HB_EXIT_CONFIRMED_BOOT_OK:    return "confirmed_boot_ok";
    case HB_EXIT_NORMAL_REBOOT:        return "normal_reboot";
    case HB_EXIT_USER_POWEROFF:        return "user_poweroff";
    case HB_EXIT_UNEXPECTED_POWERLOSS: return "unexpected_powerloss";
    case HB_EXIT_BOOT_FAILURE:         return "boot_failure";
    default:                           return "unknown";
    }
}

bool hb_recovery_confirm_health(hb_os_t target, const hb_health_signals_t *sig,
                                uint32_t min_stable_s, char *reason_out, size_t reason_cap)
{
    if (!sig) {
        if (reason_out && reason_cap)
            snprintf(reason_out, reason_cap, "missing_health_signals");
        return false;
    }
    if (!sig->selinux_enforcing) {
        if (reason_out && reason_cap)
            snprintf(reason_out, reason_cap, "selinux_not_enforcing");
        return false;
    }
    if (!sig->boot_completed_genuine) {
        if (reason_out && reason_cap)
            snprintf(reason_out, reason_cap, "boot_completed_unconfirmed");
        return false;
    }
    if (!sig->compositor_alive) {
        if (reason_out && reason_cap)
            snprintf(reason_out, reason_cap, "%s_compositor_down", hb_os_id_str(target));
        return false;
    }
    if (!sig->shell_alive) {
        if (reason_out && reason_cap)
            snprintf(reason_out, reason_cap, "%s_shell_down", hb_os_id_str(target));
        return false;
    }
    if (!sig->hardware_ready) {
        if (reason_out && reason_cap)
            snprintf(reason_out, reason_cap, "%s_hardware_not_ready", hb_os_id_str(target));
        return false;
    }
    if (sig->stable_uptime_s < min_stable_s) {
        if (reason_out && reason_cap)
            snprintf(reason_out, reason_cap, "stability_window_incomplete_%u_lt_%u",
                     sig->stable_uptime_s, min_stable_s);
        return false;
    }
    if (reason_out && reason_cap)
        snprintf(reason_out, reason_cap, "confirmed_healthy_%s", hb_os_id_str(target));
    return true;
}

hb_prev_exit_t hb_recovery_classify_exit(bool boot_confirmed,
                                         bool normal_reboot_flag,
                                         bool user_poweroff_flag,
                                         bool powerloss_indicator,
                                         bool watchdog_or_panic_flag)
{
    /* Explicit clean user/OS lifecycle events take precedence when boot was healthy. */
    if (user_poweroff_flag)
        return HB_EXIT_USER_POWEROFF;
    if (normal_reboot_flag && !watchdog_or_panic_flag)
        return HB_EXIT_NORMAL_REBOOT;
    if (watchdog_or_panic_flag && !boot_confirmed)
        return HB_EXIT_BOOT_FAILURE;
    if (powerloss_indicator)
        return HB_EXIT_UNEXPECTED_POWERLOSS;
    if (boot_confirmed)
        return HB_EXIT_CONFIRMED_BOOT_OK;
    if (watchdog_or_panic_flag)
        return HB_EXIT_BOOT_FAILURE;
    /* Without explicit failure or powerloss evidence, NEVER guess boot crash from timeout alone. */
    return HB_EXIT_UNKNOWN;
}

void hb_recovery_evaluate(const hb_persist_record_t *rec,
                          uint8_t failure_threshold,
                          hb_recovery_decision_t *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    out->recommended_default = HB_OS_ANDROID;
    out->classified_prev_exit = HB_EXIT_UNKNOWN;

    if (!rec || !rec->persistence_available) {
        /* Honest contract: without verified persistence, auto-rollback is NOT active. */
        out->persistence_available = false;
        out->auto_rollback_supported = false;
        out->rollback_triggered = false;
        out->banner[0] = '\0';
        return;
    }

    out->persistence_available = true;
    out->auto_rollback_supported = true;
    if (!rec->valid) {
        snprintf(out->banner, sizeof(out->banner),
                 "Notice: Boot state record unreadable; defaulting safely to Android 16");
        return;
    }

    out->classified_prev_exit = rec->prev_exit;
    if (failure_threshold == 0)
        failure_threshold = 1;

    if (rec->prev_exit == HB_EXIT_BOOT_FAILURE &&
        rec->consecutive_failures >= failure_threshold) {
        out->rollback_triggered = true;
        out->recommended_default = HB_OS_ANDROID;
        snprintf(out->banner, sizeof(out->banner),
                 "Recovery: %s boot failed (%u/%u) - falling back to Android 16",
                 hb_os_label_str(rec->last_attempted_os),
                 (unsigned)rec->consecutive_failures,
                 (unsigned)failure_threshold);
    } else if (rec->prev_exit == HB_EXIT_UNEXPECTED_POWERLOSS) {
        out->rollback_triggered = false;
        snprintf(out->banner, sizeof(out->banner),
                 "Notice: Unexpected power loss detected (not counted as OS boot crash)");
    } else if (rec->prev_exit == HB_EXIT_BOOT_FAILURE) {
        snprintf(out->banner, sizeof(out->banner),
                 "Warning: Previous %s boot unconfirmed (%u/%u)",
                 hb_os_label_str(rec->last_attempted_os),
                 (unsigned)rec->consecutive_failures,
                 (unsigned)failure_threshold);
    }
}
