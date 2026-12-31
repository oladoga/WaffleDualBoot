/* SPDX-License-Identifier: Apache-2.0 */
#include "hb_input.h"

#include <stdio.h>
#include <string.h>

#ifdef __linux__
#include <fcntl.h>
#include <linux/input.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif

void hb_input_init_mock(hb_input_t *in, uint64_t now_ms, bool power_held_at_boot,
                        uint32_t boot_guard_ms)
{
    if (!in)
        return;
    memset(in, 0, sizeof(*in));
    for (size_t i = 0; i < HB_INPUT_MAX_FDS; i++)
        in->fds[i] = -1;
    in->available = true;
    in->has_power_key = true;
    in->has_vol_up = true;
    in->has_vol_down = true;
    snprintf(in->dev_summary, sizeof(in->dev_summary), "mock(pw,vu,vd)");
    in->init_ts_ms = now_ms;
    in->boot_guard_ms = boot_guard_ms;
    in->power_held_at_boot = power_held_at_boot;
    in->power_fresh_press_seen = false;
}

bool hb_input_init_linux(hb_input_t *in, uint64_t now_ms, uint32_t boot_guard_ms,
                         hb_log_ring_t *log)
{
    if (!in)
        return false;
    memset(in, 0, sizeof(*in));
    for (size_t i = 0; i < HB_INPUT_MAX_FDS; i++)
        in->fds[i] = -1;
    in->init_ts_ms = now_ms;
    in->boot_guard_ms = boot_guard_ms;

#ifdef __linux__
    size_t spos = 0;
    for (int idx = 0; idx < 16 && in->fd_count < HB_INPUT_MAX_FDS; idx++) {
        char path[32];
        snprintf(path, sizeof(path), "/dev/input/event%d", idx);
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0)
            continue;
        unsigned char keybits[(KEY_MAX + 7) / 8];
        memset(keybits, 0, sizeof(keybits));
        bool pwr = false, vu = false, vd = false;
        if (ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(keybits)), keybits) >= 0) {
            pwr = (keybits[KEY_POWER / 8] & (1U << (KEY_POWER % 8))) != 0;
            vu  = (keybits[KEY_VOLUMEUP / 8] & (1U << (KEY_VOLUMEUP % 8))) != 0;
            vd  = (keybits[KEY_VOLUMEDOWN / 8] & (1U << (KEY_VOLUMEDOWN % 8))) != 0;
        }
        if (!pwr && !vu && !vd) {
            close(fd);
            continue;
        }
        if (pwr) in->has_power_key = true;
        if (vu)  in->has_vol_up = true;
        if (vd)  in->has_vol_down = true;

        char devname[48] = "unknown";
        if (ioctl(fd, EVIOCGNAME(sizeof(devname)), devname) < 0)
            snprintf(devname, sizeof(devname), "unknown");
        /* Sanitize device name for safe JSON/kmsg logging */
        for (size_t c = 0; devname[c]; c++) {
            char ch = devname[c];
            if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                  (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'))
                devname[c] = '_';
        }
        int n = snprintf(in->dev_summary + spos, sizeof(in->dev_summary) - spos,
                         "%sevent%d:%s(%s%s%s)",
                         spos ? "," : "", idx, devname,
                         pwr ? "P" : "", vu ? "U" : "", vd ? "D" : "");
        if (n > 0 && spos + (size_t)n < sizeof(in->dev_summary))
            spos += (size_t)n;

        /* Check if KEY_POWER is STILL held down from powering on the phone. */
        if (pwr) {
            unsigned char curkeys[(KEY_MAX + 7) / 8];
            memset(curkeys, 0, sizeof(curkeys));
            if (ioctl(fd, EVIOCGKEY(sizeof(curkeys)), curkeys) >= 0) {
                if (curkeys[KEY_POWER / 8] & (1U << (KEY_POWER % 8))) {
                    in->power_held_at_boot = true;
                    hb_log_appendf(log, now_ms, HB_LOG_INFO, "input",
                                   "boot-held power key detected on %s; armed residue filter", path);
                }
            }
        }
        in->fds[in->fd_count++] = fd;
    }
    in->available = (in->fd_count > 0);
    hb_log_appendf(log, now_ms, in->available ? HB_LOG_INFO : HB_LOG_WARN, "input",
                   "probed %zu evdev key device(s) power_held=%d [%s]",
                   in->fd_count, in->power_held_at_boot ? 1 : 0, in->dev_summary);
    return in->available;
#else
    (void)log;
    in->available = false;
    return false;
#endif
}

hb_key_action_t hb_input_process_raw(hb_input_t *in, uint16_t type, uint16_t code,
                                     int32_t value, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!in || type != HB_EV_KEY)
        return HB_ACTION_NONE;

    if (code == HB_KEY_VOLUMEUP && value == 1) {
        in->key_events_accepted++;
        return HB_ACTION_UP;
    }
    if (code == HB_KEY_VOLUMEDOWN && value == 1) {
        in->key_events_accepted++;
        return HB_ACTION_DOWN;
    }

    if (code == HB_KEY_POWER) {
        /* Auto-repeat events (value == 2) never confirm. */
        if (value == 2) {
            in->filtered_residue_events++;
            return HB_ACTION_NONE;
        }
        /* If Power was still held from turning on the device, swallow everything until release. */
        if (in->power_held_at_boot) {
            in->filtered_residue_events++;
            if (value == 0) {
                in->power_held_at_boot = false;
                hb_log_append(log, now_ms, HB_LOG_INFO, "input",
                              "filtered boot-residue power release; fresh press now enabled");
            }
            return HB_ACTION_NONE;
        }
        /* Guard window immediately after menu init drops residual bounce/early power events. */
        if (now_ms >= in->init_ts_ms && (now_ms - in->init_ts_ms) < in->boot_guard_ms) {
            in->filtered_residue_events++;
            hb_log_appendf(log, now_ms, HB_LOG_INFO, "input",
                           "filtered early power event val=%d during %u ms boot guard",
                           value, in->boot_guard_ms);
            return HB_ACTION_NONE;
        }
        if (value == 1) {
            in->power_fresh_press_seen = true;
            in->key_events_accepted++;
            return HB_ACTION_CONFIRM;
        }
        /* Orphan release (value == 0) with no fresh press is boot residue: ignore cleanly. */
        if (value == 0 && !in->power_fresh_press_seen) {
            in->filtered_residue_events++;
            hb_log_append(log, now_ms, HB_LOG_INFO, "input",
                          "filtered orphan power release (boot residue)");
            return HB_ACTION_NONE;
        }
        if (value == 0) {
            in->power_fresh_press_seen = false;
        }
    }
    return HB_ACTION_NONE;
}

hb_key_action_t hb_input_poll_linux(hb_input_t *in, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!in || !in->available)
        return HB_ACTION_NONE;
#ifdef __linux__
    for (size_t i = 0; i < in->fd_count; i++) {
        struct input_event ev;
        while (in->fds[i] >= 0 && read(in->fds[i], &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
            hb_key_action_t act = hb_input_process_raw(in, ev.type, ev.code, ev.value, now_ms, log);
            if (act != HB_ACTION_NONE)
                return act;
        }
    }
#else
    (void)now_ms;
    (void)log;
#endif
    return HB_ACTION_NONE;
}

void hb_input_release(hb_input_t *in)
{
    if (!in)
        return;
#ifdef __linux__
    for (size_t i = 0; i < in->fd_count; i++) {
        if (in->fds[i] >= 0) {
            close(in->fds[i]);
            in->fds[i] = -1;
        }
    }
#endif
    in->fd_count = 0;
    in->available = false;
}
