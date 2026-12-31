/* SPDX-License-Identifier: Apache-2.0 */
#include "hb_log.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void copy_sanitized(char *dst, size_t cap, const char *src)
{
    size_t i = 0;
    if (!dst || cap == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    while (*src && i + 1 < cap) {
        unsigned char c = (unsigned char)*src++;
        if (c == '"' || c == '\\')
            dst[i++] = '\'';
        else if (c < 0x20 || c > 0x7e)
            dst[i++] = ' ';
        else
            dst[i++] = (char)c;
    }
    dst[i] = '\0';
}

void hb_log_init(hb_log_ring_t *ring)
{
    if (!ring)
        return;
    memset(ring, 0, sizeof(*ring));
}

void hb_log_append(hb_log_ring_t *ring, uint64_t ts_ms, hb_log_level_t level,
                   const char *tag, const char *msg)
{
    if (!ring)
        return;
    size_t idx = (size_t)(ring->next_seq % HB_LOG_CAPACITY);
    if (ring->count == HB_LOG_CAPACITY)
        ring->dropped++;
    else
        ring->count++;

    hb_log_entry_t *e = &ring->entries[idx];
    e->seq = ++ring->next_seq;
    e->ts_ms = ts_ms;
    e->level = level;
    copy_sanitized(e->tag, sizeof(e->tag), tag ? tag : "core");
    copy_sanitized(e->msg, sizeof(e->msg), msg ? msg : "");
}

void hb_log_appendf(hb_log_ring_t *ring, uint64_t ts_ms, hb_log_level_t level,
                    const char *tag, const char *fmt, ...)
{
    char buf[HB_LOG_MSG_MAX];
    va_list ap;
    if (!ring || !fmt)
        return;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    hb_log_append(ring, ts_ms, level, tag, buf);
}

const char *hb_log_level_str(hb_log_level_t level)
{
    switch (level) {
    case HB_LOG_INFO:  return "info";
    case HB_LOG_WARN:  return "warn";
    case HB_LOG_ERROR: return "error";
    default:           return "info";
    }
}

size_t hb_log_read_since(const hb_log_ring_t *ring, uint32_t since_seq,
                         hb_log_entry_t *out, size_t max_out)
{
    if (!ring || !out || max_out == 0 || ring->count == 0)
        return 0;

    uint32_t oldest_seq = (ring->next_seq >= (uint32_t)ring->count)
                              ? (ring->next_seq - (uint32_t)ring->count + 1U)
                              : 1U;
    size_t written = 0;
    for (size_t i = 0; i < ring->count && written < max_out; i++) {
        uint32_t target_seq = oldest_seq + (uint32_t)i;
        if (target_seq < since_seq)
            continue;
        size_t idx = (size_t)((target_seq - 1U) % HB_LOG_CAPACITY);
        out[written++] = ring->entries[idx];
    }
    return written;
}
