/* SPDX-License-Identifier: Apache-2.0 */
#include "hb_proto.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------------- Constant-time scrub & CSPRNG helpers ---------------- */

void hb_secure_zero(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    if (!p)
        return;
    while (len--)
        *p++ = 0;
}

bool hb_proto_random_hex(char *out_hex, size_t num_bytes)
{
    static const char hex[] = "0123456789abcdef";
    uint8_t raw[32];
    if (!out_hex || num_bytes == 0 || num_bytes > sizeof(raw))
        return false;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    size_t got = 0;
    while (got < num_bytes) {
        ssize_t n = read(fd, raw + got, num_bytes - got);
        if (n <= 0) {
            close(fd);
            hb_secure_zero(raw, sizeof(raw));
            return false;
        }
        got += (size_t)n;
    }
    close(fd);
    for (size_t i = 0; i < num_bytes; i++) {
        out_hex[i * 2]     = hex[(raw[i] >> 4) & 0xFU];
        out_hex[i * 2 + 1] = hex[raw[i] & 0xFU];
    }
    out_hex[num_bytes * 2] = '\0';
    hb_secure_zero(raw, sizeof(raw));
    return true;
}

static bool sanitize_loaded_key(char *buf, size_t n)
{
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' '  || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    if (n < HB_AUTH_KEY_MIN_LEN || n > HB_AUTH_KEY_MAX_LEN) {
        hb_secure_zero(buf, n);
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x21 || c > 0x7e) {
            hb_secure_zero(buf, n);
            return false;
        }
    }
    return true;
}

bool hb_proto_load_key_fd(int fd, char *out, size_t cap)
{
    if (fd < 0 || !out || cap <= HB_AUTH_KEY_MAX_LEN)
        return false;
    memset(out, 0, cap);
    size_t got = 0;
    while (got + 1 < cap) {
        ssize_t n = read(fd, out + got, cap - 1 - got);
        if (n <= 0)
            break;
        got += (size_t)n;
    }
    out[got] = '\0';
    return sanitize_loaded_key(out, got);
}

bool hb_proto_load_key_file(const char *path, char *out, size_t cap)
{
    if (!path || !path[0] || !out || cap <= HB_AUTH_KEY_MAX_LEN)
        return false;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0077) != 0) {
        /* Reject symlinks, non-regular files, or group/world-readable key files! */
        close(fd);
        return false;
    }
    bool ok = hb_proto_load_key_fd(fd, out, cap);
    close(fd);
    return ok;
}

/* ---------------- Minimal FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256 ---------------- */

typedef struct {
    uint32_t h[8];
    uint64_t total_bits;
    uint8_t buf[64];
    size_t buf_len;
} hb_sha256_t;

static const uint32_t SHA256_K[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32U - n)); }

static void sha256_compress(hb_sha256_t *s, const uint8_t b[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)b[i * 4] << 24) | ((uint32_t)b[i * 4 + 1] << 16) |
               ((uint32_t)b[i * 4 + 2] << 8) | (uint32_t)b[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a=s->h[0], b0=s->h[1], c=s->h[2], d=s->h[3], e=s->h[4], f=s->h[5], g=s->h[6], h=s->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b0) ^ (a & c) ^ (b0 & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b0; b0 = a; a = t1 + t2;
    }
    s->h[0]+=a; s->h[1]+=b0; s->h[2]+=c; s->h[3]+=d;
    s->h[4]+=e; s->h[5]+=f; s->h[6]+=g; s->h[7]+=h;
}

static void sha256_init(hb_sha256_t *s)
{
    static const uint32_t iv[8] = {
        0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,
        0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U
    };
    memcpy(s->h, iv, sizeof(iv));
    s->total_bits = 0;
    s->buf_len = 0;
}

static void sha256_update(hb_sha256_t *s, const uint8_t *data, size_t len)
{
    s->total_bits += (uint64_t)len * 8ULL;
    while (len > 0) {
        size_t take = 64 - s->buf_len;
        if (take > len) take = len;
        memcpy(s->buf + s->buf_len, data, take);
        s->buf_len += take;
        data += take;
        len -= take;
        if (s->buf_len == 64) {
            sha256_compress(s, s->buf);
            s->buf_len = 0;
        }
    }
}

static void sha256_final(hb_sha256_t *s, uint8_t out[32])
{
    uint64_t bits = s->total_bits;
    uint8_t pad = 0x80;
    sha256_update(s, &pad, 1);
    uint8_t zero = 0;
    while (s->buf_len != 56)
        sha256_update(s, &zero, 1);
    uint8_t len_be[8];
    for (int i = 0; i < 8; i++)
        len_be[i] = (uint8_t)((bits >> (56 - i * 8)) & 0xFFU);
    sha256_update(s, len_be, 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)((s->h[i] >> 24) & 0xFFU);
        out[i * 4 + 1] = (uint8_t)((s->h[i] >> 16) & 0xFFU);
        out[i * 4 + 2] = (uint8_t)((s->h[i] >> 8) & 0xFFU);
        out[i * 4 + 3] = (uint8_t)(s->h[i] & 0xFFU);
    }
}

void hb_proto_hmac_hex(const char *key, const char *msg, char out_hex[65])
{
    static const char hex[] = "0123456789abcdef";
    uint8_t kblock[64];
    memset(kblock, 0, sizeof(kblock));
    size_t klen = key ? strlen(key) : 0;
    if (klen > 64) {
        hb_sha256_t ks;
        sha256_init(&ks);
        sha256_update(&ks, (const uint8_t *)key, klen);
        sha256_final(&ks, kblock);
    } else if (klen > 0) {
        memcpy(kblock, key, klen);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(kblock[i] ^ 0x36U);
        opad[i] = (uint8_t)(kblock[i] ^ 0x5cU);
    }

    uint8_t inner[32], digest[32];
    hb_sha256_t s;
    sha256_init(&s);
    sha256_update(&s, ipad, 64);
    if (msg && msg[0])
        sha256_update(&s, (const uint8_t *)msg, strlen(msg));
    sha256_final(&s, inner);

    sha256_init(&s);
    sha256_update(&s, opad, 64);
    sha256_update(&s, inner, 32);
    sha256_final(&s, digest);

    for (int i = 0; i < 32; i++) {
        out_hex[i * 2]     = hex[(digest[i] >> 4) & 0xFU];
        out_hex[i * 2 + 1] = hex[digest[i] & 0xFU];
    }
    out_hex[64] = '\0';
    hb_secure_zero(kblock, sizeof(kblock));
    hb_secure_zero(ipad, sizeof(ipad));
    hb_secure_zero(opad, sizeof(opad));
    hb_secure_zero(inner, sizeof(inner));
    hb_secure_zero(digest, sizeof(digest));
}

static bool ct_eq(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    if (la != lb)
        return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < la; i++)
        diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

/* ---------------- Minimal safe JSON field extractor ---------------- */

static bool json_get_str(const char *json, const char *key, char *out, size_t cap)
{
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p)
        return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ':')
        return false;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"')
        return false;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1])
            p++;
        out[i++] = *p++;
    }
    if (*p != '"')
        return false;
    out[i] = '\0';
    return true;
}

static bool json_get_u32(const char *json, const char *key, uint32_t *out)
{
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p)
        return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ':')
        return false;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (!isdigit((unsigned char)*p))
        return false;
    char *end = NULL;
    unsigned long v = strtoul(p, &end, 10);
    if (!end || end == p)
        return false;
    *out = (uint32_t)v;
    return true;
}

static void json_escape(const char *src, char *dst, size_t cap)
{
    size_t i = 0;
    if (!dst || cap == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    while (*src && i + 2 < cap) {
        unsigned char c = (unsigned char)*src++;
        if (c == '"' || c == '\\') {
            dst[i++] = '\\';
            dst[i++] = (char)c;
        } else if (c < 0x20 || c > 0x7e) {
            dst[i++] = ' ';
        } else {
            dst[i++] = (char)c;
        }
    }
    dst[i] = '\0';
}

/* ---------------- Protocol Core ---------------- */

void hb_proto_init(hb_proto_ctx_t *ctx,
                   const char *service_name,
                   const char *stage,
                   const char *device_id,
                   const char *version,
                   const char *auth_key,
                   const char *session_nonce_override,
                   const hb_proto_handlers_t *handlers,
                   hb_log_ring_t *log)
{
    if (!ctx)
        return;
    memset(ctx, 0, sizeof(*ctx));
    snprintf(ctx->service_name, sizeof(ctx->service_name), "%s",
             (service_name && service_name[0]) ? service_name : "HarmonyBoot");
    snprintf(ctx->stage, sizeof(ctx->stage), "%s",
             (stage && stage[0]) ? stage : "boot_selector");
    snprintf(ctx->device_id, sizeof(ctx->device_id), "%s",
             (device_id && device_id[0]) ? device_id : "sm8650-waffle");
    snprintf(ctx->version, sizeof(ctx->version), "%s",
             (version && version[0]) ? version : "0.1.0");
    snprintf(ctx->capabilities, sizeof(ctx->capabilities), "boot_control");

    /* Fail-closed: NEVER ship a hardcoded shared default key.
     * Control commands remain locked unless a >=16B per-device key is provisioned. */
    ctx->auth_required = true;
    if (auth_key && strlen(auth_key) >= HB_AUTH_KEY_MIN_LEN &&
        strlen(auth_key) <= HB_AUTH_KEY_MAX_LEN) {
        snprintf(ctx->auth_key, sizeof(ctx->auth_key), "%s", auth_key);
        ctx->auth_configured = true;
    } else {
        ctx->auth_configured = false;
    }

    if (!hb_proto_random_hex(ctx->session_id, 8)) {
        ctx->auth_configured = false; /* Refuse control if CSPRNG unavailable */
        snprintf(ctx->session_id, sizeof(ctx->session_id), "0000000000000000");
    }
    if (session_nonce_override && strlen(session_nonce_override) == HB_PROTO_NONCE_HEX) {
        snprintf(ctx->session_nonce, sizeof(ctx->session_nonce), "%s", session_nonce_override);
    } else if (!hb_proto_random_hex(ctx->session_nonce, 16)) {
        ctx->auth_configured = false; /* Never fall back to a static nonce for auth! */
        ctx->session_nonce[0] = '\0';
    }
    if (handlers)
        ctx->handlers = *handlers;
    ctx->log = log;
}

void hb_proto_clear(hb_proto_ctx_t *ctx)
{
    if (!ctx)
        return;
    hb_secure_zero(ctx->auth_key, sizeof(ctx->auth_key));
    hb_secure_zero(ctx->session_nonce, sizeof(ctx->session_nonce));
    ctx->auth_configured = false;
    ctx->handshake_done = false;
}

static bool write_err(hb_proto_ctx_t *ctx, char *resp_out, size_t resp_cap,
                      const char *code, const char *detail)
{
    ctx->cmds_rejected++;
    char esc[128];
    json_escape(detail ? detail : "", esc, sizeof(esc));
    snprintf(resp_out, resp_cap, "{\"ok\":false,\"error\":\"%s\",\"detail\":\"%s\"}", code, esc);
    return false;
}

static bool verify_auth(hb_proto_ctx_t *ctx, const char *line, const char *canonical_cmd,
                        uint64_t now_ms, char *resp_out, size_t resp_cap)
{
    if (!ctx->handshake_done) {
        return write_err(ctx, resp_out, resp_cap, "ERR_NO_HANDSHAKE",
                         "send hello before control commands");
    }
    if (!ctx->auth_required)
        return true;
    if (!ctx->auth_configured || ctx->session_nonce[0] == '\0') {
        hb_log_appendf(ctx->log, now_ms, HB_LOG_WARN, "proto",
                       "rejected cmd=%s (per-device auth key not provisioned)", canonical_cmd);
        return write_err(ctx, resp_out, resp_cap, "ERR_AUTH_NOT_CONFIGURED",
                         "control locked: per-device key not provisioned");
    }

    char got[96];
    if (!json_get_str(line, "auth", got, sizeof(got))) {
        hb_log_appendf(ctx->log, now_ms, HB_LOG_WARN, "proto",
                       "rejected unauthorized cmd=%s (missing auth)", canonical_cmd);
        return write_err(ctx, resp_out, resp_cap, "ERR_UNAUTHORIZED", "missing auth hmac");
    }
    char msg[128];
    char expected[65];
    snprintf(msg, sizeof(msg), "%s:%s", ctx->session_nonce, canonical_cmd);
    hb_proto_hmac_hex(ctx->auth_key, msg, expected);
    bool match = ct_eq(got, expected);
    hb_secure_zero(expected, sizeof(expected));
    hb_secure_zero(got, sizeof(got));
    if (!match) {
        hb_log_appendf(ctx->log, now_ms, HB_LOG_WARN, "proto",
                       "rejected unauthorized cmd=%s (bad hmac)", canonical_cmd);
        return write_err(ctx, resp_out, resp_cap, "ERR_UNAUTHORIZED", "invalid auth hmac");
    }
    if (!ctx->ever_authed) {
        ctx->ever_authed = true;
        if (ctx->handlers.on_authenticated)
            ctx->handlers.on_authenticated(ctx->handlers.userdata, now_ms);
    }
    return true;
}

bool hb_proto_handle_line(hb_proto_ctx_t *ctx, const char *line, uint64_t now_ms,
                          char *resp_out, size_t resp_cap)
{
    if (!ctx || !resp_out || resp_cap < 64)
        return false;
    if (!line)
        return write_err(ctx, resp_out, resp_cap, "ERR_BAD_REQUEST", "null line");
    size_t len = strlen(line);
    if (len == 0 || len >= HB_PROTO_MAX_LINE)
        return write_err(ctx, resp_out, resp_cap, "ERR_BAD_REQUEST", "empty or oversized frame");

    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '{')
        return write_err(ctx, resp_out, resp_cap, "ERR_BAD_REQUEST", "expected json object");

    char cmd[48];
    if (!json_get_str(line, "cmd", cmd, sizeof(cmd)))
        return write_err(ctx, resp_out, resp_cap, "ERR_BAD_REQUEST", "missing cmd field");

    /* 1. hello (reusable identity/stage/protocol/session negotiation) */
    if (strcmp(cmd, "hello") == 0) {
        char client_proto[32] = "";
        if (json_get_str(line, "protocol", client_proto, sizeof(client_proto)) &&
            client_proto[0] && strcmp(client_proto, HB_PROTO_VERSION) != 0) {
            return write_err(ctx, resp_out, resp_cap, "ERR_UNSUPPORTED_PROTOCOL", client_proto);
        }
        ctx->handshake_done = true;
        ctx->cmds_ok++;
        if (ctx->handlers.on_handshake)
            ctx->handlers.on_handshake(ctx->handlers.userdata, now_ms);
        hb_log_appendf(ctx->log, now_ms, HB_LOG_INFO, "proto",
                       "hello stage=%s dev=%s sess=%s",
                       ctx->stage, ctx->device_id, ctx->session_id);
        snprintf(resp_out, resp_cap,
                 "{\"ok\":true,\"cmd\":\"hello\",\"protocol\":\"%s\",\"service\":\"%s\","
                 "\"stage\":\"%s\",\"device_id\":\"%s\",\"session_id\":\"%s\","
                 "\"version\":\"%s\",\"capabilities\":[\"%s\"],"
                 "\"auth_required\":%s,\"auth_configured\":%s,\"session_nonce\":\"%s\"}",
                 HB_PROTO_VERSION, ctx->service_name, ctx->stage, ctx->device_id,
                 ctx->session_id, ctx->version, ctx->capabilities,
                 ctx->auth_required ? "true" : "false",
                 ctx->auth_configured ? "true" : "false",
                 ctx->session_nonce);
        return true;
    }

    /* 2. status */
    if (strcmp(cmd, "status") == 0) {
        hb_status_snapshot_t snap;
        memset(&snap, 0, sizeof(snap));
        if (ctx->handlers.get_status)
            ctx->handlers.get_status(ctx->handlers.userdata, &snap);
        char anom[192];
        json_escape(snap.anomaly ? snap.anomaly : "", anom, sizeof(anom));
        ctx->cmds_ok++;
        snprintf(resp_out, resp_cap,
                 "{\"ok\":true,\"cmd\":\"status\",\"stage\":\"%s\",\"device_id\":\"%s\","
                 "\"session_id\":\"%s\",\"phase\":\"%s\",\"selected\":\"%s\","
                 "\"default_os\":\"%s\",\"remaining_ms\":%u,\"version\":\"%s\","
                 "\"usb_state\":\"%s\",\"display_ok\":%s,\"input_ok\":%s,"
                 "\"persistence_available\":%s,\"auto_rollback_supported\":%s,"
                 "\"rollback_triggered\":%s,\"anomaly\":\"%s\"}",
                 ctx->stage, ctx->device_id, ctx->session_id,
                 snap.phase ? snap.phase : "unknown",
                 snap.selected ? snap.selected : "android",
                 snap.default_os ? snap.default_os : "android",
                 snap.remaining_ms,
                 snap.version ? snap.version : ctx->version,
                 snap.usb_state ? snap.usb_state : "unknown",
                 snap.display_ok ? "true" : "false",
                 snap.input_ok ? "true" : "false",
                 snap.persistence_available ? "true" : "false",
                 snap.auto_rollback_supported ? "true" : "false",
                 snap.rollback_triggered ? "true" : "false",
                 anom);
        return true;
    }

    /* 3. list */
    if (strcmp(cmd, "list") == 0) {
        ctx->cmds_ok++;
        snprintf(resp_out, resp_cap,
                 "{\"ok\":true,\"cmd\":\"list\",\"systems\":["
                 "{\"id\":\"android\",\"label\":\"Android 16\",\"default\":true,\"selinux\":\"enforcing\"},"
                 "{\"id\":\"harmony\",\"label\":\"HarmonyOS NEXT\",\"default\":false,\"selinux\":\"enforcing\"}"
                 "]}");
        return true;
    }

    /* 4. hold */
    if (strcmp(cmd, "hold") == 0) {
        if (!verify_auth(ctx, line, "hold", now_ms, resp_out, resp_cap))
            return false;
        bool ok = ctx->handlers.on_hold ? ctx->handlers.on_hold(ctx->handlers.userdata, now_ms) : false;
        if (!ok)
            return write_err(ctx, resp_out, resp_cap, "ERR_INVALID_STATE", "cannot hold while booting");
        ctx->cmds_ok++;
        snprintf(resp_out, resp_cap, "{\"ok\":true,\"cmd\":\"hold\",\"phase\":\"held\"}");
        return true;
    }

    /* 5. resume */
    if (strcmp(cmd, "resume") == 0) {
        if (!verify_auth(ctx, line, "resume", now_ms, resp_out, resp_cap))
            return false;
        bool ok = ctx->handlers.on_resume ? ctx->handlers.on_resume(ctx->handlers.userdata, now_ms) : false;
        if (!ok)
            return write_err(ctx, resp_out, resp_cap, "ERR_INVALID_STATE", "cannot resume while booting");
        ctx->cmds_ok++;
        snprintf(resp_out, resp_cap, "{\"ok\":true,\"cmd\":\"resume\",\"phase\":\"countdown\"}");
        return true;
    }

    /* 6 & 7. boot android / boot harmony */
    if (strcmp(cmd, "boot android") == 0 || strcmp(cmd, "boot harmony") == 0 || strcmp(cmd, "boot") == 0) {
        char target_str[32] = "";
        if (strcmp(cmd, "boot android") == 0) {
            snprintf(target_str, sizeof(target_str), "android");
        } else if (strcmp(cmd, "boot harmony") == 0) {
            snprintf(target_str, sizeof(target_str), "harmony");
        } else {
            if (!json_get_str(line, "target", target_str, sizeof(target_str)))
                return write_err(ctx, resp_out, resp_cap, "ERR_INVALID_TARGET", "missing boot target");
        }
        hb_os_t target;
        const char *canon = NULL;
        if (strcmp(target_str, "android") == 0) {
            target = HB_OS_ANDROID;
            canon = "boot android";
        } else if (strcmp(target_str, "harmony") == 0) {
            target = HB_OS_HARMONY;
            canon = "boot harmony";
        } else {
            return write_err(ctx, resp_out, resp_cap, "ERR_INVALID_TARGET", target_str);
        }
        if (!verify_auth(ctx, line, canon, now_ms, resp_out, resp_cap))
            return false;
        bool ok = ctx->handlers.on_boot ? ctx->handlers.on_boot(ctx->handlers.userdata, target, now_ms) : false;
        if (!ok)
            return write_err(ctx, resp_out, resp_cap, "ERR_INVALID_STATE", "boot already in progress");
        ctx->cmds_ok++;
        snprintf(resp_out, resp_cap,
                 "{\"ok\":true,\"cmd\":\"%s\",\"target\":\"%s\",\"phase\":\"booting\"}",
                 canon, hb_os_id_str(target));
        return true;
    }

    /* 8. logs */
    if (strcmp(cmd, "logs") == 0) {
        uint32_t since_seq = 0;
        uint32_t limit = 32;
        (void)json_get_u32(line, "since_seq", &since_seq);
        if (json_get_u32(line, "limit", &limit)) {
            if (limit == 0) limit = 1;
            if (limit > 32) limit = 32;
        }
        hb_log_entry_t entries[32];
        size_t n = ctx->log ? hb_log_read_since(ctx->log, since_seq, entries, limit) : 0;
        size_t pos = (size_t)snprintf(resp_out, resp_cap,
                                      "{\"ok\":true,\"cmd\":\"logs\",\"dropped\":%u,\"entries\":[",
                                      ctx->log ? ctx->log->dropped : 0U);
        for (size_t i = 0; i < n && pos + 180 < resp_cap; i++) {
            char emsg[192];
            json_escape(entries[i].msg, emsg, sizeof(emsg));
            pos += (size_t)snprintf(resp_out + pos, resp_cap - pos,
                                    "%s{\"seq\":%u,\"ts_ms\":%llu,\"level\":\"%s\",\"tag\":\"%s\",\"msg\":\"%s\"}",
                                    (i > 0) ? "," : "",
                                    entries[i].seq,
                                    (unsigned long long)entries[i].ts_ms,
                                    hb_log_level_str(entries[i].level),
                                    entries[i].tag, emsg);
        }
        snprintf(resp_out + pos, resp_cap - pos, "]}");
        ctx->cmds_ok++;
        return true;
    }

    /* Strict allowlist: NO shell, NO arbitrary command execution. */
    hb_log_appendf(ctx->log, now_ms, HB_LOG_WARN, "proto", "rejected unknown cmd=%s", cmd);
    return write_err(ctx, resp_out, resp_cap, "ERR_UNKNOWN_CMD", cmd);
}
