/*
 * ADR-001-V10: SELinux-Native Abstract AF_UNIX Socket (Primary) + Zero-Rename
 * File-Mailbox (Container Selftest Fallback) RPC Client for commercial
 * HarmonyOS 6 daemons -> live ARM64 TrustZone OP-TEE OS 4.4.0 S-EL1/S-EL0.
 *
 * Uses abstract AF_UNIX socket "\0hoa_v10_optee_rpc" served by v10_sock_hub
 * (u:r:kernel:s0), which unmodified commercial SELinux policy ALREADY permits
 * via (allow huks_service kernel (unix_stream_socket (connectto))) and
 * (allow dcm_service kernel (unix_stream_socket (connectto))) with ZERO
 * filesystem traversal and ZERO SELinux AVCs under enforcing=1.
 *
 * LAB_ONLY_NOT_DEVICE_EVIDENCE.
 */
#ifndef HOA_V10_TEE_MAILBOX_H
#define HOA_V10_TEE_MAILBOX_H

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#define HOA_V10_RPC_MAX_LINE (28 * 1024)
#define HOA_V10_ABSTRACT_SOCK_NAME "hoa_v10_optee_rpc"

static pthread_mutex_t g_v10_rpc_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_v10_rpc_seq = 0;

static inline int v10_hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline void v10_hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = d[in[i] >> 4];
        out[2 * i + 1] = d[in[i] & 0x0fu];
    }
    out[2 * len] = '\0';
}

static inline int v10_hex_decode(const char *hex, uint8_t *out, size_t max_out, size_t *out_len)
{
    if (!hex || !out || !out_len) return -1;
    if (strcmp(hex, "-") == 0) {
        *out_len = 0;
        return 0;
    }
    size_t slen = strlen(hex);
    if ((slen & 1u) != 0 || slen / 2 > max_out) return -1;
    for (size_t i = 0; i < slen / 2; i++) {
        int hi = v10_hex_val(hex[2 * i]);
        int lo = v10_hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = slen / 2;
    return 0;
}

static inline int v10_write_fd_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (w == 0) return -EPIPE;
        off += (size_t)w;
    }
    return 0;
}

static inline int v10_read_fd_line(int fd, char *buf, size_t cap, size_t *out_len)
{
    size_t off = 0;
    while (off + 1 < cap) {
        char c = 0;
        ssize_t r = read(fd, &c, 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (r == 0) break;
        if (c == '\r') continue;
        buf[off++] = c;
        if (c == '\n') break;
    }
    buf[off] = '\0';
    if (out_len) *out_len = off;
    return (off > 0) ? 0 : -EIO;
}

static inline int v10_sock_rpc_line(const char *req_line, size_t req_len,
                                    char *rsp_buf, size_t rsp_cap, size_t *rsp_len,
                                    int timeout_ms)
{
    int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0) return -errno;

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)setsockopt(sfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(sfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t nlen = strlen(HOA_V10_ABSTRACT_SOCK_NAME);
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, HOA_V10_ABSTRACT_SOCK_NAME, nlen);
    socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + nlen);

    if (connect(sfd, (struct sockaddr *)&addr, alen) != 0) {
        int e = -errno;
        close(sfd);
        return e;
    }
    int rc = v10_write_fd_all(sfd, req_line, req_len);
    if (rc == 0) {
        rc = v10_read_fd_line(sfd, rsp_buf, rsp_cap, rsp_len);
    }
    close(sfd);
    return rc;
}

static inline int v10_write_file_once(const char *path, const void *buf, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    int rc = v10_write_fd_all(fd, buf, len);
    close(fd);
    return rc;
}

static inline int v10_read_file_all(const char *path, char *buf, size_t cap, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t off = 0;
    while (off + 1 < cap) {
        ssize_t r = read(fd, buf + off, cap - 1 - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (r == 0) break;
        off += (size_t)r;
    }
    buf[off] = '\0';
    close(fd);
    if (out_len) *out_len = off;
    return 0;
}

/*
 * Performs one synchronous RPC roundtrip against the live OP-TEE co-processor.
 * Always tries abstract AF_UNIX socket "\0hoa_v10_optee_rpc" first (zero filesystem
 * traversal, zero SELinux AVCs in both huks_service & dcm_service). Only falls back
 * to file-mailbox if rpc_dir is explicitly provided and socket is not present (e.g.,
 * offline container ABI self-test).
 */
static inline int v10_mailbox_rpc(const char *rpc_dir,
                                  const char *op,
                                  const char *caller,
                                  const char *arg1,
                                  const char *arg2,
                                  char *status_out, size_t status_cap,
                                  char *payload_out, size_t payload_cap,
                                  uint64_t *total_out,
                                  int timeout_ms)
{
    if (!op || !caller || !status_out || !payload_out) return -EINVAL;
    status_out[0] = '\0';
    payload_out[0] = '\0';
    if (total_out) *total_out = 0;

    pthread_mutex_lock(&g_v10_rpc_mu);
    uint64_t seq = ((uint64_t)(uint32_t)getpid() * 1000000ULL) + (++g_v10_rpc_seq);

    char *line = (char *)malloc(HOA_V10_RPC_MAX_LINE);
    if (!line) {
        pthread_mutex_unlock(&g_v10_rpc_mu);
        return -ENOMEM;
    }

    int n = 0;
    if (arg1 && arg2) {
        n = snprintf(line, HOA_V10_RPC_MAX_LINE, "V10REQ %llu %s %s %s %s\n",
                     (unsigned long long)seq, op, caller, arg1, arg2);
    } else if (arg1) {
        n = snprintf(line, HOA_V10_RPC_MAX_LINE, "V10REQ %llu %s %s %s\n",
                     (unsigned long long)seq, op, caller, arg1);
    } else {
        n = snprintf(line, HOA_V10_RPC_MAX_LINE, "V10REQ %llu %s %s\n",
                     (unsigned long long)seq, op, caller);
    }
    if (n <= 0 || (size_t)n >= HOA_V10_RPC_MAX_LINE) {
        free(line);
        pthread_mutex_unlock(&g_v10_rpc_mu);
        return -E2BIG;
    }

    size_t rlen = 0;
    int rc = v10_sock_rpc_line(line, (size_t)n, line, HOA_V10_RPC_MAX_LINE, &rlen, timeout_ms);
    if (rc != 0 && rpc_dir && rpc_dir[0] == '/') {
        /* Fallback: file-mailbox (used in offline container ABI self-test) */
        char req_dat[320], req_go[320], rsp_dat[320], rsp_ok[320];
        snprintf(req_dat, sizeof(req_dat), "%s/req_%llu.dat", rpc_dir, (unsigned long long)seq);
        snprintf(req_go,  sizeof(req_go),  "%s/req_%llu.go",  rpc_dir, (unsigned long long)seq);
        snprintf(rsp_dat, sizeof(rsp_dat), "%s/rsp_%llu.dat", rpc_dir, (unsigned long long)seq);
        snprintf(rsp_ok,  sizeof(rsp_ok),  "%s/rsp_%llu.ok",  rpc_dir, (unsigned long long)seq);

        rc = v10_write_file_once(req_dat, line, (size_t)n);
        if (rc == 0) {
            int gfd = open(req_go, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (gfd < 0) {
                rc = -errno;
                (void)unlink(req_dat);
            } else {
                close(gfd);
                int waited = 0, got_ok = 0;
                while (waited < timeout_ms) {
                    if (access(rsp_ok, F_OK) == 0) { got_ok = 1; break; }
                    usleep(2000);
                    waited += 2;
                }
                if (!got_ok) {
                    (void)unlink(req_go);
                    (void)unlink(req_dat);
                    rc = -ETIMEDOUT;
                } else {
                    rc = v10_read_file_all(rsp_dat, line, HOA_V10_RPC_MAX_LINE, &rlen);
                    (void)unlink(rsp_ok);
                    (void)unlink(rsp_dat);
                }
            }
        }
    }

    if (rc != 0) {
        memset(line, 0, HOA_V10_RPC_MAX_LINE);
        free(line);
        pthread_mutex_unlock(&g_v10_rpc_mu);
        return rc;
    }

    while (rlen > 0 && (line[rlen - 1] == '\n' || line[rlen - 1] == '\r')) {
        line[--rlen] = '\0';
    }

    char *sp = NULL;
    char *t_hdr = strtok_r(line, " \t", &sp);
    char *t_seq = strtok_r(NULL, " \t", &sp);
    char *t_st  = strtok_r(NULL, " \t", &sp);
    char *t_pay = strtok_r(NULL, " \t", &sp);
    char *t_tot = strtok_r(NULL, " \t", &sp);

    int parse_rc = -EPROTO;
    if (t_hdr && strcmp(t_hdr, "V10RSP") == 0 && t_seq && t_st && t_pay) {
        unsigned long long rseq = strtoull(t_seq, NULL, 10);
        if (rseq == seq) {
            snprintf(status_out, status_cap, "%s", t_st);
            snprintf(payload_out, payload_cap, "%s", t_pay);
            if (total_out && t_tot && strncmp(t_tot, "total=", 6) == 0) {
                *total_out = strtoull(t_tot + 6, NULL, 10);
            }
            parse_rc = 0;
        }
    }

    memset(line, 0, HOA_V10_RPC_MAX_LINE);
    free(line);
    pthread_mutex_unlock(&g_v10_rpc_mu);
    return parse_rc;
}

#endif /* HOA_V10_TEE_MAILBOX_H */
