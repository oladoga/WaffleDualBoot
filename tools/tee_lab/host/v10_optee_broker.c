/*
 * ADR-001-V10: Live ARM64 OP-TEE vHSM Co-Processor Broker (N-EL0 inside QEMU
 * -machine virt,secure=on,gic-version=3 talking to real OP-TEE OS 4.4.0 S-EL1
 * and signed S-EL0 TA hoa_tee_core via /dev/tee0).
 *
 * Bridges line-framed hex RPC messages over VirtIO serial (/dev/vport0p1) so
 * unmodified commercial HarmonyOS 6 daemons (huks_service, dcm_service, etc.)
 * running in the adjacent Apple VZ VM execute real ARM64 S-EL1/S-EL0 OP-TEE
 * cryptographic operations, persistent non-extractable HUK sealing/unsealing,
 * S-EL0 CSPRNG, and real S-EL1 TA UUID session lookup.
 *
 * Honesty & Safety Boundary:
 *   - LAB_ONLY_NOT_DEVICE_EVIDENCE
 *   - Never logs plaintext key material or secrets
 *   - Never forges Huawei CBG attestation certificates or closed-source .sec TAs
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include <tee_client_api.h>
#include "hoa_tee_ta.h"

#define MAX_LINE_BYTES (32 * 1024)
#define MAX_BIN_BYTES  (12 * 1024)

struct broker_stats {
    uint64_t total;
    uint64_t ping;
    uint64_t ensure_huk;
    uint64_t huk_created;
    uint64_t huk_reused;
    uint64_t seal;
    uint64_t unseal;
    uint64_t rng;
    uint64_t sha256;
    uint64_t open_uuid_ok;
    uint64_t open_uuid_miss;
    uint64_t errors;
};

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *hex, uint8_t *out, size_t max_out, size_t *out_len)
{
    if (!hex || !out || !out_len) return -1;
    if (strcmp(hex, "-") == 0) {
        *out_len = 0;
        return 0;
    }
    size_t slen = strlen(hex);
    if ((slen & 1u) != 0 || slen / 2 > max_out) return -1;
    for (size_t i = 0; i < slen / 2; i++) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = slen / 2;
    return 0;
}

static void hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = d[in[i] >> 4];
        out[2 * i + 1] = d[in[i] & 0x0fu];
    }
    out[2 * len] = '\0';
}

static int parse_uuid_str(const char *s, TEEC_UUID *u)
{
    if (!s || !u || strlen(s) != 36) return -1;
    unsigned int tl = 0, tm = 0, th = 0;
    unsigned int b[8] = {0};
    int n = sscanf(s, "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
                   &tl, &tm, &th,
                   &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]);
    if (n != 11) return -1;
    u->timeLow = (uint32_t)tl;
    u->timeMid = (uint16_t)tm;
    u->timeHiAndVersion = (uint16_t)th;
    for (int i = 0; i < 8; i++) u->clockSeqAndNode[i] = (uint8_t)b[i];
    return 0;
}

static int write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static ssize_t read_line(int fd, char *buf, size_t cap)
{
    size_t len = 0;
    while (len + 1 < cap) {
        char c = 0;
        ssize_t r = read(fd, &c, 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN) { usleep(1000); continue; }
            return -1;
        }
        if (r == 0) {
            if (len == 0) { usleep(2000); continue; }
            break;
        }
        if (c == '\r') continue;
        if (c == '\n') {
            buf[len] = '\0';
            return (ssize_t)len;
        }
        buf[len++] = c;
    }
    buf[len] = '\0';
    return (ssize_t)len;
}

static void emit_stats_console(const struct broker_stats *st, const char *tag)
{
    printf("%s total=%llu ping=%llu ensure_huk=%llu huk_created=%llu huk_reused=%llu "
           "seal=%llu unseal=%llu rng=%llu sha256=%llu open_uuid_ok=%llu open_uuid_miss=%llu errors=%llu\n",
           tag,
           (unsigned long long)st->total,
           (unsigned long long)st->ping,
           (unsigned long long)st->ensure_huk,
           (unsigned long long)st->huk_created,
           (unsigned long long)st->huk_reused,
           (unsigned long long)st->seal,
           (unsigned long long)st->unseal,
           (unsigned long long)st->rng,
           (unsigned long long)st->sha256,
           (unsigned long long)st->open_uuid_ok,
           (unsigned long long)st->open_uuid_miss,
           (unsigned long long)st->errors);
    fflush(stdout);
}

static void sanitize_token(const char *in, char *out, size_t cap)
{
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 1 < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        if (isalnum(c) || c == '_' || c == '-' || c == '.') {
            out[j++] = (char)c;
        }
    }
    if (j == 0 && cap > 1) {
        out[j++] = 'u';
    }
    out[j] = '\0';
}

static int send_resp(int fd, unsigned long long seq, const char *status,
                     const char *payload, const struct broker_stats *st)
{
    char *line = malloc(MAX_LINE_BYTES);
    if (!line) return -1;
    int n = snprintf(line, MAX_LINE_BYTES, "V10RSP %llu %s %s total=%llu\n",
                     seq, status, payload ? payload : "-",
                     (unsigned long long)st->total);
    int rc = -1;
    if (n > 0 && (size_t)n < MAX_LINE_BYTES) {
        rc = write_all(fd, line, (size_t)n);
    }
    free(line);
    return rc;
}

static TEEC_Result do_sel0_ping(TEEC_Session *sess, const uint8_t *in, size_t in_len,
                                uint8_t *out, size_t *out_len)
{
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INOUT, TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
    op.params[0].value.a = 0x10203040u;
    op.params[0].value.b = 0u;
    op.params[1].tmpref.buffer = (void *)in;
    op.params[1].tmpref.size = in_len;
    op.params[2].tmpref.buffer = out;
    op.params[2].tmpref.size = *out_len;
    uint32_t origin = 0;
    TEEC_Result res = TEEC_InvokeCommand(sess, HOA_CMD_PING_ECHO, &op, &origin);
    if (res == TEEC_SUCCESS) {
        if (op.params[0].value.b != 0x56395445u) return TEEC_ERROR_GENERIC;
        *out_len = op.params[2].tmpref.size;
    }
    return res;
}

static TEEC_Result do_sel0_rng(TEEC_Session *sess, uint8_t *out, size_t len)
{
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = out;
    op.params[0].tmpref.size = len;
    uint32_t origin = 0;
    return TEEC_InvokeCommand(sess, HOA_CMD_GEN_RANDOM, &op, &origin);
}

static TEEC_Result do_sel0_sha256(TEEC_Session *sess, const uint8_t *in, size_t in_len, uint8_t out[32])
{
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)in;
    op.params[0].tmpref.size = in_len;
    op.params[1].tmpref.buffer = out;
    op.params[1].tmpref.size = 32;
    uint32_t origin = 0;
    return TEEC_InvokeCommand(sess, HOA_CMD_SHA256, &op, &origin);
}

static TEEC_Result do_sel0_ensure_huk(TEEC_Session *sess, const uint8_t *alias, size_t alias_len,
                                      uint32_t *created, uint32_t *usage, uint32_t *extractable)
{
    TEEC_Operation op;
    uint32_t origin = 0;
    *created = 0;
    *usage = 0;
    *extractable = 1;

    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_VALUE_OUTPUT, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = alias_len;
    TEEC_Result res = TEEC_InvokeCommand(sess, HOA_CMD_KEY_CHECK_NON_EXTRACT, &op, &origin);
    if (res == TEEC_SUCCESS) {
        *usage = op.params[1].value.a;
        *extractable = op.params[1].value.b;
        return (*extractable == 0u) ? TEEC_SUCCESS : TEEC_ERROR_SECURITY;
    }
    if (res != TEEC_ERROR_ITEM_NOT_FOUND) {
        return res;
    }

    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = alias_len;
    res = TEEC_InvokeCommand(sess, HOA_CMD_KEY_GEN_AES_PERSIST, &op, &origin);
    if (res != TEEC_SUCCESS) return res;
    *created = 1;

    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_VALUE_OUTPUT, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = alias_len;
    res = TEEC_InvokeCommand(sess, HOA_CMD_KEY_CHECK_NON_EXTRACT, &op, &origin);
    if (res != TEEC_SUCCESS) return res;
    *usage = op.params[1].value.a;
    *extractable = op.params[1].value.b;
    return (*extractable == 0u) ? TEEC_SUCCESS : TEEC_ERROR_SECURITY;
}

static TEEC_Result do_sel0_seal(TEEC_Session *sess, const uint8_t *alias, size_t alias_len,
                                const uint8_t *plain, size_t plain_len,
                                uint8_t *out_iv_ct_tag, size_t *out_len)
{
    if (*out_len < 12 + plain_len + 16) return TEEC_ERROR_SHORT_BUFFER;
    uint8_t iv[12];
    TEEC_Result res = do_sel0_rng(sess, iv, sizeof(iv));
    if (res != TEEC_SUCCESS) return res;

    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = alias_len;
    op.params[1].tmpref.buffer = iv;
    op.params[1].tmpref.size = sizeof(iv);
    op.params[2].tmpref.buffer = (void *)plain;
    op.params[2].tmpref.size = plain_len;
    op.params[3].tmpref.buffer = out_iv_ct_tag + 12;
    op.params[3].tmpref.size = *out_len - 12;
    uint32_t origin = 0;
    res = TEEC_InvokeCommand(sess, HOA_CMD_KEY_AES_GCM_ENCRYPT, &op, &origin);
    if (res == TEEC_SUCCESS) {
        memcpy(out_iv_ct_tag, iv, 12);
        *out_len = 12 + op.params[3].tmpref.size;
    }
    return res;
}

static TEEC_Result do_sel0_unseal(TEEC_Session *sess, const uint8_t *alias, size_t alias_len,
                                  const uint8_t *in_iv_ct_tag, size_t in_len,
                                  uint8_t *out_plain, size_t *out_len)
{
    if (in_len < 12 + 16) return TEEC_ERROR_BAD_PARAMETERS;
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = alias_len;
    op.params[1].tmpref.buffer = (void *)in_iv_ct_tag;
    op.params[1].tmpref.size = 12;
    op.params[2].tmpref.buffer = (void *)(in_iv_ct_tag + 12);
    op.params[2].tmpref.size = in_len - 12;
    op.params[3].tmpref.buffer = out_plain;
    op.params[3].tmpref.size = *out_len;
    uint32_t origin = 0;
    TEEC_Result res = TEEC_InvokeCommand(sess, HOA_CMD_KEY_AES_GCM_DECRYPT, &op, &origin);
    if (res == TEEC_SUCCESS) {
        *out_len = op.params[3].tmpref.size;
    }
    return res;
}

int main(int argc, char **argv)
{
    const char *dev_path = "/dev/vport0p1";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            dev_path = argv[++i];
        }
    }

    int rpc_fd = open(dev_path, O_RDWR | O_NOCTTY);
    if (rpc_fd < 0) {
        fprintf(stderr, "HOA_V10_BROKER_ERR open(%s) errno=%d\n", dev_path, errno);
        return 2;
    }
    /* Ensure raw non-echo mode if tty-like */
    struct termios tio;
    if (tcgetattr(rpc_fd, &tio) == 0) {
        cfmakeraw(&tio);
        tcsetattr(rpc_fd, TCSANOW, &tio);
    }

    TEEC_Context ctx;
    TEEC_Session sess;
    TEEC_UUID hoa_uuid = HOA_TEE_TA_UUID;
    uint32_t origin = 0;

    TEEC_Result res = TEEC_InitializeContext(NULL, &ctx);
    if (res != TEEC_SUCCESS) {
        fprintf(stderr, "HOA_V10_BROKER_ERR TEEC_InitializeContext=0x%08x\n", res);
        close(rpc_fd);
        return 3;
    }
    res = TEEC_OpenSession(&ctx, &sess, &hoa_uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
    if (res != TEEC_SUCCESS) {
        fprintf(stderr, "HOA_V10_BROKER_ERR TEEC_OpenSession=0x%08x origin=%u\n", res, origin);
        TEEC_FinalizeContext(&ctx);
        close(rpc_fd);
        return 4;
    }

    /* Startup S-EL0 liveness ping */
    const uint8_t boot_msg[] = "V10BOOT";
    uint8_t boot_echo[16];
    size_t boot_echo_len = sizeof(boot_echo);
    res = do_sel0_ping(&sess, boot_msg, sizeof(boot_msg) - 1, boot_echo, &boot_echo_len);
    if (res != TEEC_SUCCESS || boot_echo_len != sizeof(boot_msg) - 1) {
        fprintf(stderr, "HOA_V10_BROKER_ERR boot_ping=0x%08x\n", res);
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        close(rpc_fd);
        return 5;
    }

    printf("HOA_V10_OPTEE_BROKER_READY dev=%s ta=8a3f9c20-6b41-4e7a-9c52-010203040506 sel0_boot_ping=OK\n",
           dev_path);
    fflush(stdout);

    const char *ready_line = "V10READY optee_os=4.4.0 ta=8a3f9c20-6b41-4e7a-9c52-010203040506\n";
    (void)write_all(rpc_fd, ready_line, strlen(ready_line));

    struct broker_stats st;
    memset(&st, 0, sizeof(st));

    char *line = malloc(MAX_LINE_BYTES);
    uint8_t *bin1 = malloc(MAX_BIN_BYTES);
    uint8_t *bin2 = malloc(MAX_BIN_BYTES);
    uint8_t *bin3 = malloc(MAX_BIN_BYTES);
    char *hex_out = malloc(MAX_LINE_BYTES);
    if (!line || !bin1 || !bin2 || !bin3 || !hex_out) {
        fprintf(stderr, "HOA_V10_BROKER_ERR oom\n");
        return 6;
    }

    for (;;) {
        ssize_t n = read_line(rpc_fd, line, MAX_LINE_BYTES);
        if (n < 0) {
            fprintf(stderr, "HOA_V10_BROKER_ERR read_line errno=%d\n", errno);
            break;
        }
        if (n == 0) continue;

        /* Format: V10REQ <seq> <op> <caller> [arg1] [arg2] */
        char *saveptr = NULL;
        char *tok_hdr = strtok_r(line, " \t", &saveptr);
        char *tok_seq = strtok_r(NULL, " \t", &saveptr);
        char *tok_op  = strtok_r(NULL, " \t", &saveptr);
        char *tok_cal = strtok_r(NULL, " \t", &saveptr);
        char *tok_a1  = strtok_r(NULL, " \t", &saveptr);
        char *tok_a2  = strtok_r(NULL, " \t", &saveptr);

        if (!tok_hdr || strcmp(tok_hdr, "V10REQ") != 0 || !tok_seq || !tok_op || !tok_cal) {
            continue;
        }
        unsigned long long seq = strtoull(tok_seq, NULL, 10);
        char caller[48];
        sanitize_token(tok_cal, caller, sizeof(caller));

        if (strcmp(tok_op, "SHUTDOWN") == 0) {
            emit_stats_console(&st, "HOA_V10_OPTEE_STATS_FINAL");
            send_resp(rpc_fd, seq, "OK", "00", &st);
            printf("HOA_V10_OPTEE_BROKER_SHUTDOWN caller=%s\n", caller);
            fflush(stdout);
            break;
        }

        st.total++;

        if (strcmp(tok_op, "PING") == 0 && tok_a1) {
            size_t in_len = 0, out_len = MAX_BIN_BYTES;
            if (hex_decode(tok_a1, bin1, MAX_BIN_BYTES, &in_len) == 0 &&
                do_sel0_ping(&sess, bin1, in_len, bin2, &out_len) == TEEC_SUCCESS) {
                st.ping++;
                hex_encode(bin2, out_len, hex_out);
                printf("HOA_V10_OPTEE_CALL seq=%llu caller=%s op=PING bytes=%zu res=OK total=%llu\n",
                       seq, caller, in_len, (unsigned long long)st.total);
                fflush(stdout);
                send_resp(rpc_fd, seq, "OK", hex_out, &st);
            } else {
                st.errors++;
                send_resp(rpc_fd, seq, "ERR", "ffff0006", &st);
            }
        } else if (strcmp(tok_op, "ENSURE_HUK") == 0 && tok_a1) {
            size_t alias_len = 0;
            uint32_t created = 0, usage = 0, extractable = 1;
            if (hex_decode(tok_a1, bin1, 128, &alias_len) == 0 && alias_len > 0) {
                res = do_sel0_ensure_huk(&sess, bin1, alias_len, &created, &usage, &extractable);
                if (res == TEEC_SUCCESS) {
                    st.ensure_huk++;
                    if (created) st.huk_created++; else st.huk_reused++;
                    snprintf(hex_out, 64, "%u:%08x:%u", created, usage, extractable);
                    printf("HOA_V10_OPTEE_CALL seq=%llu caller=%s op=ENSURE_HUK created=%u usage=0x%08x non_extract=1 res=OK total=%llu\n",
                           seq, caller, created, usage, (unsigned long long)st.total);
                    fflush(stdout);
                    send_resp(rpc_fd, seq, "OK", hex_out, &st);
                } else {
                    st.errors++;
                    snprintf(hex_out, 32, "%08x", res);
                    printf("HOA_V10_OPTEE_CALL seq=%llu caller=%s op=ENSURE_HUK res=0x%08x total=%llu\n",
                           seq, caller, res, (unsigned long long)st.total);
                    fflush(stdout);
                    send_resp(rpc_fd, seq, "ERR", hex_out, &st);
                }
            } else {
                st.errors++;
                send_resp(rpc_fd, seq, "ERR", "ffff0006", &st);
            }
        } else if (strcmp(tok_op, "SEAL") == 0 && tok_a1 && tok_a2) {
            size_t alias_len = 0, plain_len = 0, out_len = MAX_BIN_BYTES;
            if (hex_decode(tok_a1, bin1, 128, &alias_len) == 0 && alias_len > 0 &&
                hex_decode(tok_a2, bin2, MAX_BIN_BYTES - 64, &plain_len) == 0 && plain_len > 0) {
                res = do_sel0_seal(&sess, bin1, alias_len, bin2, plain_len, bin3, &out_len);
                memset(bin2, 0, plain_len);
                if (res == TEEC_SUCCESS) {
                    st.seal++;
                    hex_encode(bin3, out_len, hex_out);
                    printf("HOA_V10_OPTEE_CALL seq=%llu caller=%s op=SEAL plain_bytes=%zu sealed_bytes=%zu res=OK total=%llu\n",
                           seq, caller, plain_len, out_len, (unsigned long long)st.total);
                    fflush(stdout);
                    send_resp(rpc_fd, seq, "OK", hex_out, &st);
                } else {
                    st.errors++;
                    snprintf(hex_out, 32, "%08x", res);
                    printf("HOA_V10_OPTEE_CALL seq=%llu caller=%s op=SEAL res=0x%08x total=%llu\n",
                           seq, caller, res, (unsigned long long)st.total);
                    fflush(stdout);
                    send_resp(rpc_fd, seq, "ERR", hex_out, &st);
                }
            } else {
                st.errors++;
                send_resp(rpc_fd, seq, "ERR", "ffff0006", &st);
            }
        } else if (strcmp(tok_op, "UNSEAL") == 0 && tok_a1 && tok_a2) {
            size_t alias_len = 0, blob_len = 0, out_len = MAX_BIN_BYTES;
            if (hex_decode(tok_a1, bin1, 128, &alias_len) == 0 && alias_len > 0 &&
                hex_decode(tok_a2, bin2, MAX_BIN_BYTES, &blob_len) == 0 && blob_len >= 28) {
                res = do_sel0_unseal(&sess, bin1, alias_len, bin2, blob_len, bin3, &out_len);
                if (res == TEEC_SUCCESS) {
                    st.unseal++;
                    hex_encode(bin3, out_len, hex_out);
                    memset(bin3, 0, out_len);
                    printf("HOA_V10_OPTEE_CALL seq=%llu caller=%s op=UNSEAL sealed_bytes=%zu plain_bytes=%zu res=OK total=%llu\n",
                           seq, caller, blob_len, out_len, (unsigned long long)st.total);
                    fflush(stdout);
                    send_resp(rpc_fd, seq, "OK", hex_out, &st);
                    memset(hex_out, 0, out_len * 2);
                } else {
                    st.errors++;
                    snprintf(hex_out, 32, "%08x", res);
                    printf("HOA_V10_OPTEE_CALL seq=%llu caller=%s op=UNSEAL res=0x%08x total=%llu\n",
                           seq, caller, res, (unsigned long long)st.total);
                    fflush(stdout);
                    send_resp(rpc_fd, seq, "ERR", hex_out, &st);
                }
            } else {
                st.errors++;
                send_resp(rpc_fd, seq, "ERR", "ffff0006", &st);
            }
        } else if (strcmp(tok_op, "RNG") == 0 && tok_a1) {
            unsigned long nbytes = strtoul(tok_a1, NULL, 10);
            if (nbytes >= 1 && nbytes <= 1024) {
                res = do_sel0_rng(&sess, bin1, (size_t)nbytes);
                if (res == TEEC_SUCCESS) {
                    st.rng++;
                    hex_encode(bin1, (size_t)nbytes, hex_out);
                    memset(bin1, 0, (size_t)nbytes);
                    printf("HOA_V10_OPTEE_CALL seq=%llu caller=%s op=RNG bytes=%lu res=OK total=%llu\n",
                           seq, caller, nbytes, (unsigned long long)st.total);
                    fflush(stdout);
                    send_resp(rpc_fd, seq, "OK", hex_out, &st);
                    memset(hex_out, 0, (size_t)nbytes * 2);
                } else {
                    st.errors++;
                    snprintf(hex_out, 32, "%08x", res);
                    send_resp(rpc_fd, seq, "ERR", hex_out, &st);
                }
            } else {
                st.errors++;
                send_resp(rpc_fd, seq, "ERR", "ffff0006", &st);
            }
        } else if (strcmp(tok_op, "SHA256") == 0 && tok_a1) {
            size_t in_len = 0;
            uint8_t dg[32];
            if (hex_decode(tok_a1, bin1, MAX_BIN_BYTES, &in_len) == 0 &&
                do_sel0_sha256(&sess, bin1, in_len, dg) == TEEC_SUCCESS) {
                st.sha256++;
                hex_encode(dg, 32, hex_out);
                printf("HOA_V10_OPTEE_CALL seq=%llu caller=%s op=SHA256 bytes=%zu res=OK total=%llu\n",
                       seq, caller, in_len, (unsigned long long)st.total);
                fflush(stdout);
                send_resp(rpc_fd, seq, "OK", hex_out, &st);
            } else {
                st.errors++;
                send_resp(rpc_fd, seq, "ERR", "ffff0006", &st);
            }
        } else if (strcmp(tok_op, "OPEN_UUID") == 0 && tok_a1) {
            TEEC_UUID target_uuid;
            if (parse_uuid_str(tok_a1, &target_uuid) == 0) {
                TEEC_Session tmp_sess;
                uint32_t tmp_origin = 0;
                res = TEEC_OpenSession(&ctx, &tmp_sess, &target_uuid,
                                       TEEC_LOGIN_PUBLIC, NULL, NULL, &tmp_origin);
                if (res == TEEC_SUCCESS) {
                    TEEC_CloseSession(&tmp_sess);
                    st.open_uuid_ok++;
                    printf("HOA_V10_OPTEE_CALL seq=%llu caller=%s op=OPEN_UUID uuid=%s res=OK origin=%u total=%llu\n",
                           seq, caller, tok_a1, tmp_origin, (unsigned long long)st.total);
                    fflush(stdout);
                    send_resp(rpc_fd, seq, "OK", "00000000", &st);
                } else {
                    st.open_uuid_miss++;
                    snprintf(hex_out, 48, "%08x:%u", res, tmp_origin);
                    printf("HOA_V10_OPTEE_CALL seq=%llu caller=%s op=OPEN_UUID uuid=%s res=0x%08x origin=%u total=%llu\n",
                           seq, caller, tok_a1, res, tmp_origin, (unsigned long long)st.total);
                    fflush(stdout);
                    send_resp(rpc_fd, seq, "ERR", hex_out, &st);
                }
            } else {
                st.errors++;
                send_resp(rpc_fd, seq, "ERR", "ffff0006", &st);
            }
        } else if (strcmp(tok_op, "STATS") == 0) {
            char sbuf[512];
            snprintf(sbuf, sizeof(sbuf),
                     "total=%llu,ping=%llu,ensure_huk=%llu,huk_created=%llu,huk_reused=%llu,"
                     "seal=%llu,unseal=%llu,rng=%llu,sha256=%llu,open_uuid_ok=%llu,open_uuid_miss=%llu,errors=%llu",
                     (unsigned long long)st.total, (unsigned long long)st.ping,
                     (unsigned long long)st.ensure_huk, (unsigned long long)st.huk_created,
                     (unsigned long long)st.huk_reused, (unsigned long long)st.seal,
                     (unsigned long long)st.unseal, (unsigned long long)st.rng,
                     (unsigned long long)st.sha256, (unsigned long long)st.open_uuid_ok,
                     (unsigned long long)st.open_uuid_miss, (unsigned long long)st.errors);
            hex_encode((const uint8_t *)sbuf, strlen(sbuf), hex_out);
            emit_stats_console(&st, "HOA_V10_OPTEE_STATS");
            send_resp(rpc_fd, seq, "OK", hex_out, &st);
        } else {
            st.errors++;
            send_resp(rpc_fd, seq, "ERR", "ffff000a", &st);
        }
    }

    free(hex_out);
    free(bin3);
    free(bin2);
    free(bin1);
    free(line);
    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    close(rpc_fd);
    return 0;
}
