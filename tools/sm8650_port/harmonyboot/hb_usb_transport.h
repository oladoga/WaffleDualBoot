/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot Module 4: Async Non-Blocking USB Transport Abstraction
 *
 * Completely decoupled from boot UI so future runtime diagnostic services can
 * reuse the exact same transport + ConfigFS CDC-ACM gadget lifecycle.
 *
 * Key guarantees:
 *   - Async non-blocking initialization & polling (zero forced wait if disconnected)
 *   - Can be disabled independently at runtime (HB_USB_BACKEND_DISABLED)
 *   - Explicit clean teardown (close fd -> unbind UDC -> remove ConfigFS dirs)
 *     before target OS handoff so Android ADB/MTP and HarmonyOS USB take over cleanly.
 */
#ifndef HB_USB_TRANSPORT_H
#define HB_USB_TRANSPORT_H

#include "hb_log.h"
#include "hb_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    HB_USB_STATE_DISABLED = 0,
    HB_USB_STATE_INIT     = 1,
    HB_USB_STATE_WAIT_UDC = 2,
    HB_USB_STATE_READY    = 3, /* Gadget bound, waiting for host */
    HB_USB_STATE_ATTACHED = 4, /* Host opened / sent hello */
    HB_USB_STATE_AUTHED   = 5, /* Host authenticated for control */
    HB_USB_STATE_ERROR    = 6  /* Non-fatal: never blocks boot */
} hb_usb_state_t;

const char *hb_usb_state_str(hb_usb_state_t us);

typedef enum {
    HB_USB_BACKEND_DISABLED = 0,
    HB_USB_BACKEND_FD_MOCK  = 1, /* POSIX fd / PTY / socketpair for offline simulation */
    HB_USB_BACKEND_LINUX_ACM = 2 /* Linux ConfigFS CDC-ACM (/dev/ttyGS0 + /config/usb_gadget) */
} hb_usb_backend_t;

typedef struct {
    hb_usb_backend_t backend;
    hb_usb_state_t state;
    int fd;
    bool owns_fd;
    bool gadget_bound;
    char gadget_root[128];
    char udc_name[64];
    char rx_buf[HB_PROTO_MAX_LINE];
    size_t rx_len;
    bool rx_overflow;
    /* Teardown audit flags for deterministic verification */
    bool fd_closed_on_release;
    bool gadget_unbound_on_release;
} hb_usb_transport_t;

void hb_usb_init_disabled(hb_usb_transport_t *t);
bool hb_usb_init_fd(hb_usb_transport_t *t, int fd, bool owns_fd,
                    uint64_t now_ms, hb_log_ring_t *log);
bool hb_usb_init_linux_acm(hb_usb_transport_t *t, const char *gadget_root,
                           uint64_t now_ms, hb_log_ring_t *log);

/* Non-blocking step: advance async setup, read complete lines, dispatch via hb_proto. */
void hb_usb_poll(hb_usb_transport_t *t, hb_proto_ctx_t *proto,
                 uint64_t now_ms, hb_log_ring_t *log);

/* Clean release: flush/close tty fd FIRST, then unbind UDC and remove ConfigFS gadget. */
void hb_usb_release(hb_usb_transport_t *t, uint64_t now_ms, hb_log_ring_t *log);

#endif /* HB_USB_TRANSPORT_H */
