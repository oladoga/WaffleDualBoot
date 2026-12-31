/* SPDX-License-Identifier: Apache-2.0 */
#include "hb_handoff.h"

#include <string.h>

const char *hb_handoff_step_str(hb_handoff_step_t s)
{
    switch (s) {
    case HB_STEP_USB_RELEASE:     return "usb_release";
    case HB_STEP_INPUT_RELEASE:   return "input_release";
    case HB_STEP_DISPLAY_RELEASE: return "display_release";
    case HB_STEP_MOUNT_CLEANUP:   return "mount_cleanup";
    case HB_STEP_TARGET_LAUNCH:   return "target_launch";
    default:                      return "unknown";
    }
}

static void record_step(hb_handoff_trace_t *tr, hb_handoff_step_t s)
{
    if (tr && tr->step_count < HB_HANDOFF_MAX_STEPS)
        tr->steps[tr->step_count++] = s;
}

bool hb_handoff_execute(hb_os_t target,
                        hb_proto_ctx_t *proto,
                        hb_usb_transport_t *usb,
                        hb_input_t *input,
                        hb_display_t *display,
                        hb_mount_cleanup_fn cleanup_mounts,
                        void *cleanup_ud,
                        bool dry_run,
                        uint64_t now_ms,
                        hb_log_ring_t *log,
                        hb_handoff_trace_t *trace_out)
{
    hb_handoff_trace_t local;
    memset(&local, 0, sizeof(local));
    local.launched_target = target;
    local.dry_run = dry_run;

    hb_log_appendf(log, now_ms, HB_LOG_INFO, "handoff",
                   "beginning ordered teardown for target=%s dry_run=%d",
                   hb_os_id_str(target), dry_run ? 1 : 0);

    /* 1. Release USB fd, unbind ConfigFS gadget, and scrub auth secret from memory FIRST */
    if (usb) {
        hb_usb_release(usb, now_ms, log);
        local.usb_fd_closed = (usb->fd < 0);
        local.usb_gadget_unbound = !usb->gadget_bound;
    } else {
        local.usb_fd_closed = true;
        local.usb_gadget_unbound = true;
    }
    if (proto) {
        hb_proto_clear(proto);
        local.auth_secret_scrubbed = (!proto->auth_configured && proto->auth_key[0] == '\0');
    } else {
        local.auth_secret_scrubbed = true;
    }
    record_step(&local, HB_STEP_USB_RELEASE);

    /* 2. Close physical key evdev fds */
    if (input)
        hb_input_release(input);
    local.input_released = (!input || !input->available);
    record_step(&local, HB_STEP_INPUT_RELEASE);

    /* 3. Drop DRM master / unmap / close display */
    if (display)
        hb_display_release(display);
    local.display_released = (!display || !display->active);
    record_step(&local, HB_STEP_DISPLAY_RELEASE);

    /* 4. Unmount temporary vendor_dlkm / dm-linear mappings before Android /init */
    if (cleanup_mounts) {
        local.temp_mounts_cleaned = cleanup_mounts(cleanup_ud, now_ms, log);
    } else {
        local.temp_mounts_cleaned = true;
    }
    record_step(&local, HB_STEP_MOUNT_CLEANUP);

    /* 5. Target OS launch (real execv only when integrated on device with dry_run=false) */
    record_step(&local, HB_STEP_TARGET_LAUNCH);
    hb_log_appendf(log, now_ms, HB_LOG_INFO, "handoff",
                   "teardown complete -> handoff target=%s", hb_os_id_str(target));

    if (trace_out)
        *trace_out = local;
    return local.usb_fd_closed && local.usb_gadget_unbound && local.auth_secret_scrubbed &&
           local.input_released && local.display_released && local.temp_mounts_cleaned;
}
