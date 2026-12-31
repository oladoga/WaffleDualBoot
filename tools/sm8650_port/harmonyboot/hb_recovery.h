/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot Module 8: Boot Health Confirmation & Failure Recovery Contract
 *
 * Strictly distinguishes:
 *   - CONFIRMED_BOOT_OK (verified multi-signal OS health, never hardcoded)
 *   - NORMAL_REBOOT (explicit OS-initiated reboot)
 *   - USER_POWEROFF (explicit user-initiated shutdown)
 *   - UNEXPECTED_POWERLOSS (power loss / brownout without crash evidence)
 *   - BOOT_FAILURE (unconfirmed boot aborted by crash/panic/watchdog)
 *
 * Explicitly refuses to claim automatic cross-reboot rollback unless a
 * verified persistence backend is attached (never writes UFS unilaterally).
 */
#ifndef HB_RECOVERY_H
#define HB_RECOVERY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    HB_OS_ANDROID = 0,
    HB_OS_HARMONY = 1
} hb_os_t;

typedef enum {
    HB_EXIT_UNKNOWN              = 0,
    HB_EXIT_CONFIRMED_BOOT_OK    = 1,
    HB_EXIT_NORMAL_REBOOT        = 2,
    HB_EXIT_USER_POWEROFF        = 3,
    HB_EXIT_UNEXPECTED_POWERLOSS = 4,
    HB_EXIT_BOOT_FAILURE         = 5
} hb_prev_exit_t;

typedef struct {
    bool selinux_enforcing;
    bool boot_completed_genuine; /* Must come from real OS completion, never hardcoded */
    bool compositor_alive;       /* Android: SurfaceFlinger / Harmony: render_service+composer_host */
    bool shell_alive;            /* Android: system_server  / Harmony: sceneboard */
    bool hardware_ready;         /* Core HAL / ADSP ready */
    uint32_t stable_uptime_s;    /* Continuous healthy uptime after boot_completed */
} hb_health_signals_t;

typedef struct {
    bool valid;
    bool persistence_available;  /* False until a verified cross-reboot store exists */
    hb_os_t last_attempted_os;
    hb_prev_exit_t prev_exit;
    uint8_t consecutive_failures;
    bool has_oneshot_request;
    hb_os_t oneshot_target;
    char detail[96];
} hb_persist_record_t;

typedef struct {
    bool persistence_available;
    bool auto_rollback_supported;
    bool rollback_triggered;
    hb_os_t recommended_default;
    hb_prev_exit_t classified_prev_exit;
    char banner[128];
} hb_recovery_decision_t;

/* Evaluate genuine OS health confirmation (never relies solely on elapsed time). */
bool hb_recovery_confirm_health(hb_os_t target, const hb_health_signals_t *sig,
                                uint32_t min_stable_s, char *reason_out, size_t reason_cap);

/* Classify previous session exit cleanly without conflating powerloss/shutdown with boot crash. */
hb_prev_exit_t hb_recovery_classify_exit(bool boot_confirmed,
                                         bool normal_reboot_flag,
                                         bool user_poweroff_flag,
                                         bool powerloss_indicator,
                                         bool watchdog_or_panic_flag);

/* Produce honest boot-time recovery decision from persistence record (or NONE backend). */
void hb_recovery_evaluate(const hb_persist_record_t *rec,
                          uint8_t failure_threshold,
                          hb_recovery_decision_t *out);

const char *hb_prev_exit_str(hb_prev_exit_t ex);
const char *hb_os_id_str(hb_os_t os);
const char *hb_os_label_str(hb_os_t os);

#endif /* HB_RECOVERY_H */
