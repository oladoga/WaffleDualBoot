/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot Module 6: Bounded Structured Ring-Buffer Log Manager
 * Decoupled from boot UI so future runtime diagnostic services can reuse it. */
#ifndef HB_LOG_H
#define HB_LOG_H

#include <stddef.h>
#include <stdint.h>

#define HB_LOG_CAPACITY 64
#define HB_LOG_TAG_MAX  16
#define HB_LOG_MSG_MAX  128

typedef enum {
    HB_LOG_INFO  = 0,
    HB_LOG_WARN  = 1,
    HB_LOG_ERROR = 2
} hb_log_level_t;

typedef struct {
    uint32_t seq;
    uint64_t ts_ms;
    hb_log_level_t level;
    char tag[HB_LOG_TAG_MAX];
    char msg[HB_LOG_MSG_MAX];
} hb_log_entry_t;

typedef struct {
    hb_log_entry_t entries[HB_LOG_CAPACITY];
    uint32_t next_seq;
    size_t count;
    uint32_t dropped;
} hb_log_ring_t;

void hb_log_init(hb_log_ring_t *ring);
void hb_log_append(hb_log_ring_t *ring, uint64_t ts_ms, hb_log_level_t level,
                   const char *tag, const char *msg);
void hb_log_appendf(hb_log_ring_t *ring, uint64_t ts_ms, hb_log_level_t level,
                    const char *tag, const char *fmt, ...);
const char *hb_log_level_str(hb_log_level_t level);

/* Copy up to max_out entries with seq >= since_seq into out. Returns count copied. */
size_t hb_log_read_since(const hb_log_ring_t *ring, uint32_t since_seq,
                         hb_log_entry_t *out, size_t max_out);

#endif /* HB_LOG_H */
