/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot Module 3: Physical Key Input + Boot-Residue Power Key Filter
 *
 * Interaction priority:
 *   1. VolUp / VolDown -> navigate & pause countdown; Power -> confirm
 *   2. Strict filter against power-on button hold residue:
 *      - Queries initial key bitmap (EVIOCGKEY / mock flag)
 *      - Swallows held boot Power key until released
 *      - Drops orphan Power release (value==0 without prior fresh press)
 *      - Applies configurable startup guard window (default 350 ms)
 *   3. Reserved non-blocking hook for alert slider evaluation (future)
 *   4. Missing/failed input devices NEVER block normal boot.
 */
#ifndef HB_INPUT_H
#define HB_INPUT_H

#include "hb_log.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HB_INPUT_MAX_FDS       8
#define HB_POWER_BOOT_GUARD_MS 350U

/* Standard Linux input keycodes (defined portably for macOS offline tests). */
#define HB_EV_KEY          0x01U
#define HB_KEY_VOLUMEDOWN  114U
#define HB_KEY_VOLUMEUP    115U
#define HB_KEY_POWER       116U

typedef enum {
    HB_ACTION_NONE    = 0,
    HB_ACTION_UP      = 1,
    HB_ACTION_DOWN    = 2,
    HB_ACTION_CONFIRM = 3
} hb_key_action_t;

typedef struct {
    int fds[HB_INPUT_MAX_FDS];
    size_t fd_count;
    bool available;
    uint64_t init_ts_ms;
    uint32_t boot_guard_ms;

    /* Hardware capability summary (populated on Linux evdev probe) */
    bool has_power_key;
    bool has_vol_up;
    bool has_vol_down;
    char dev_summary[256];

    /* Boot-residue power-key filter state */
    bool power_held_at_boot;
    bool power_fresh_press_seen;
    uint32_t filtered_residue_events;
    uint32_t key_events_accepted;
} hb_input_t;

void hb_input_init_mock(hb_input_t *in, uint64_t now_ms, bool power_held_at_boot,
                        uint32_t boot_guard_ms);

/* Probe Linux /dev/input/event* non-blocking; returns false safely if unavailable. */
bool hb_input_init_linux(hb_input_t *in, uint64_t now_ms, uint32_t boot_guard_ms,
                         hb_log_ring_t *log);

/* Process one raw key event through the residue filter & mapper. */
hb_key_action_t hb_input_process_raw(hb_input_t *in, uint16_t type, uint16_t code,
                                     int32_t value, uint64_t now_ms, hb_log_ring_t *log);

/* Non-blocking poll on open Linux evdev descriptors. */
hb_key_action_t hb_input_poll_linux(hb_input_t *in, uint64_t now_ms, hb_log_ring_t *log);

/* Close all evdev descriptors cleanly before target OS handoff. */
void hb_input_release(hb_input_t *in);

#endif /* HB_INPUT_H */
