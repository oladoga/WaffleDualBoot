/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot Module 1: Boot State Machine
 * Default 5s countdown -> Android 16; user input or USB hold pauses countdown;
 * supports one-shot request; does NOT remember last OS by default;
 * non-blocking under display/input/USB faults. */
#ifndef HB_STATE_H
#define HB_STATE_H

#include "hb_log.h"
#include "hb_recovery.h"
#include "hb_usb_transport.h"

#include <stdbool.h>
#include <stdint.h>

#define HB_VERSION_STR          "0.1.0-offline"
#define HB_DEFAULT_COUNTDOWN_MS 5000U
#define HB_USB_GRACE_MAX_MS     1500U

typedef enum {
    HB_PHASE_COUNTDOWN = 0,
    HB_PHASE_HELD      = 1,
    HB_PHASE_BOOTING   = 2
} hb_phase_t;

typedef enum {
    HB_BOOT_SOURCE_NONE = 0,
    HB_BOOT_SOURCE_TIMEOUT,
    HB_BOOT_SOURCE_LOCAL_KEY,
    HB_BOOT_SOURCE_USB_CMD,
    HB_BOOT_SOURCE_ONESHOT,
    HB_BOOT_SOURCE_ROLLBACK
} hb_boot_source_t;

typedef struct {
    uint32_t countdown_ms;
    bool usb_enabled;
    bool usb_attach_grace_enabled;
    uint32_t usb_grace_ms;
    bool has_oneshot_request;
    hb_os_t oneshot_target;
    bool oneshot_skip_menu;
    hb_recovery_decision_t recovery;
} hb_state_config_t;

typedef struct {
    hb_phase_t phase;
    hb_os_t selected;
    hb_os_t default_os;
    hb_os_t boot_target;
    hb_boot_source_t boot_source;

    uint32_t initial_countdown_ms;
    uint32_t remaining_ms;
    uint64_t last_tick_ms;

    bool oneshot_consumed;
    bool usb_enabled;
    hb_usb_state_t usb_state;
    bool usb_attach_grace_enabled;
    uint32_t usb_grace_ms;
    bool usb_grace_used;

    bool display_ok;
    bool input_ok;
    bool persistence_available;
    bool auto_rollback_supported;
    bool rollback_triggered;

    char anomaly_banner[128];
    char version[32];
} hb_state_t;

void hb_state_default_config(hb_state_config_t *cfg);
void hb_state_init(hb_state_t *st, const hb_state_config_t *cfg, uint64_t now_ms, hb_log_ring_t *log);

/* Advance monotonic clock. May transition COUNTDOWN -> BOOTING on expiry. */
void hb_state_tick(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log);

/* Local key interactions (automatically pause countdown on navigation). */
void hb_state_select_next(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log);
void hb_state_select_prev(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log);
void hb_state_confirm_local(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log);

/* Remote/programmatic controls (strictly validated). */
bool hb_state_hold(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log);
bool hb_state_resume(hb_state_t *st, uint64_t now_ms, hb_log_ring_t *log);
bool hb_state_request_boot(hb_state_t *st, hb_os_t target, hb_boot_source_t src,
                           uint64_t now_ms, hb_log_ring_t *log);

/* Async subsystem health notifications (never block normal boot on error). */
void hb_state_set_usb_state(hb_state_t *st, hb_usb_state_t usb_state,
                            uint64_t now_ms, hb_log_ring_t *log);
void hb_state_set_display_ok(hb_state_t *st, bool ok, uint64_t now_ms, hb_log_ring_t *log);
void hb_state_set_input_ok(hb_state_t *st, bool ok, uint64_t now_ms, hb_log_ring_t *log);

const char *hb_phase_str(hb_phase_t phase);
const char *hb_boot_source_str(hb_boot_source_t src);

#endif /* HB_STATE_H */
