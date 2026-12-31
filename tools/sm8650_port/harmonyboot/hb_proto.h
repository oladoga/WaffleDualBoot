/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot Module 5: Restricted Authenticated Command Protocol (hb-proto/1)
 *
 * Strictly decoupled from boot UI: interacts only through registered callbacks
 * and hb_log_ring_t so future runtime diagnostic services can reuse the exact
 * same framing, stage/device/session identity, version negotiation, and
 * HMAC-SHA256 authentication layer.
 *
 * Security invariants:
 *   - ZERO arbitrary shell execution (8 allowlisted v1 commands ONLY)
 *   - Fail-closed: NO hardcoded shared default key; missing/short key rejects
 *     all privileged control commands (ERR_AUTH_NOT_CONFIGURED)
 *   - Per-session CSPRNG nonce & session_id from /dev/urandom
 *   - Explicit key memory scrubbing via hb_proto_clear() before OS handoff
 */
#ifndef HB_PROTO_H
#define HB_PROTO_H

#include "hb_log.h"
#include "hb_recovery.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HB_PROTO_VERSION    "hb-proto/1"
#define HB_PROTO_MAX_LINE   1024
#define HB_PROTO_MAX_RESP   4096
#define HB_PROTO_NONCE_HEX  32
#define HB_PROTO_SESS_HEX   16
#define HB_AUTH_KEY_MIN_LEN 16
#define HB_AUTH_KEY_MAX_LEN 128

typedef struct {
    const char *phase;
    const char *selected;
    const char *default_os;
    uint32_t remaining_ms;
    const char *version;
    const char *usb_state;
    bool display_ok;
    bool input_ok;
    bool persistence_available;
    bool auto_rollback_supported;
    bool rollback_triggered;
    const char *anomaly;
} hb_status_snapshot_t;

typedef struct {
    void *userdata;
    void (*get_status)(void *ud, hb_status_snapshot_t *out);
    bool (*on_hold)(void *ud, uint64_t now_ms);
    bool (*on_resume)(void *ud, uint64_t now_ms);
    bool (*on_boot)(void *ud, hb_os_t target, uint64_t now_ms);
    void (*on_handshake)(void *ud, uint64_t now_ms);
    void (*on_authenticated)(void *ud, uint64_t now_ms);
} hb_proto_handlers_t;

typedef struct {
    char service_name[32];
    char stage[24];             /* "boot_selector" or future "runtime_diag" */
    char device_id[40];         /* Non-PII hardware/board profile, e.g. "sm8650-waffle" */
    char version[32];
    char capabilities[64];
    bool auth_required;         /* Always true by default (fail-closed) */
    bool auth_configured;       /* True only when valid >=16B per-device key loaded */
    char auth_key[HB_AUTH_KEY_MAX_LEN + 1];
    char session_id[HB_PROTO_SESS_HEX + 1];
    char session_nonce[HB_PROTO_NONCE_HEX + 1];
    bool handshake_done;
    bool ever_authed;
    hb_proto_handlers_t handlers;
    hb_log_ring_t *log;
    uint32_t cmds_ok;
    uint32_t cmds_rejected;
} hb_proto_ctx_t;

/* Explicit compiler-barrier memory scrub for secrets. */
void hb_secure_zero(void *ptr, size_t len);

/* Generate CSPRNG lowercase hex bytes from /dev/urandom. */
bool hb_proto_random_hex(char *out_hex, size_t num_bytes);

/* Read per-device key safely from a 0600 file or open fd (never from argv). */
bool hb_proto_load_key_file(const char *path, char *out, size_t cap);
bool hb_proto_load_key_fd(int fd, char *out, size_t cap);

void hb_proto_init(hb_proto_ctx_t *ctx,
                   const char *service_name,
                   const char *stage,
                   const char *device_id,
                   const char *version,
                   const char *auth_key,
                   const char *session_nonce_override,
                   const hb_proto_handlers_t *handlers,
                   hb_log_ring_t *log);

/* Scrub auth_key from memory prior to target OS handoff. */
void hb_proto_clear(hb_proto_ctx_t *ctx);

/* Compute HMAC-SHA256(key, msg) as 64-char lowercase hex. */
void hb_proto_hmac_hex(const char *key, const char *msg, char out_hex[65]);

/* Handle one newline-stripped JSON line; writes NUL-terminated JSON response. */
bool hb_proto_handle_line(hb_proto_ctx_t *ctx, const char *line, uint64_t now_ms,
                          char *resp_out, size_t resp_cap);

#endif /* HB_PROTO_H */
