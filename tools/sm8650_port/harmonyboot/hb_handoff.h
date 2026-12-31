/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot Module 7: Ordered Resource Release & Target OS Handoff
 *
 * Guarantees strict teardown sequence BEFORE launching Android 16 (/init)
 * or HarmonyOS NEXT (/sbin/hoa_init):
 *   1. Close USB transport fd
 *   2. Unbind USB Gadget UDC & clean ConfigFS (so Android ADB/MTP & HMOS USB take over)
 *   3. Close all physical key evdev fds
 *   4. Release display (DRM_IOCTL_DROP_MASTER / munmap / close)
 *   5. Unmount temporary vendor_dlkm / dm-linear mappings if created by selector
 *   6. Invoke target OS launcher (simulated in offline tests)
 */
#ifndef HB_HANDOFF_H
#define HB_HANDOFF_H

#include "hb_display.h"
#include "hb_input.h"
#include "hb_log.h"
#include "hb_proto.h"
#include "hb_recovery.h"
#include "hb_usb_transport.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HB_HANDOFF_MAX_STEPS 8

typedef enum {
    HB_STEP_USB_RELEASE     = 1,
    HB_STEP_INPUT_RELEASE   = 2,
    HB_STEP_DISPLAY_RELEASE = 3,
    HB_STEP_MOUNT_CLEANUP   = 4,
    HB_STEP_TARGET_LAUNCH   = 5
} hb_handoff_step_t;

typedef struct {
    hb_handoff_step_t steps[HB_HANDOFF_MAX_STEPS];
    size_t step_count;
    hb_os_t launched_target;
    bool usb_fd_closed;
    bool usb_gadget_unbound;
    bool auth_secret_scrubbed;
    bool input_released;
    bool display_released;
    bool temp_mounts_cleaned;
    bool dry_run;
} hb_handoff_trace_t;

typedef bool (*hb_mount_cleanup_fn)(void *ud, uint64_t now_ms, hb_log_ring_t *log);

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
                        hb_handoff_trace_t *trace_out);

const char *hb_handoff_step_str(hb_handoff_step_t s);

#endif /* HB_HANDOFF_H */
