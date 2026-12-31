/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot v43r12 atomic one-shot dual-OS switch token protocol (`HBO1`).
 *
 * Stored exclusively on the dedicated unencrypted 80 GiB `hmos_data` (`sda15`)
 * F2FS partition at `<hmos_data>/vendor/harmonyboot/next_boot`.
 * NEVER touches `misc`, `boot_b`, GPT, or Android `userdata`.
 *
 * Format (strict ASCII, LF-terminated, <= 256 bytes, IEEE 802.3 CRC32):
 *   magic=HBO1\n
 *   target=<harmony|android|menu>\n
 *   origin=<[a-z0-9_-]{1,24}>\n
 *   crc32=<8 lowercase hex digits of CRC32 over the preceding 3 lines>\n
 *
 * Zero-bootloop invariant: early PID-1 `hb_v42_run` reads, verifies, and
 * atomically UNLINKS + fsyncs `next_boot` BEFORE launching the target OS.
 */
#ifndef HB_ONESHOT_H
#define HB_ONESHOT_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HB_ONESHOT_MAGIC       "HBO1"
#define HB_ONESHOT_REL_DIR     "vendor/harmonyboot"
#define HB_ONESHOT_REL_FILE    "vendor/harmonyboot/next_boot"
#define HB_ONESHOT_MAX_BYTES   256u
#define HB_ONESHOT_ORIGIN_MAX  24u

typedef enum {
    HB_TARGET_NONE = 0,
    HB_TARGET_ANDROID = 1,
    HB_TARGET_HARMONY = 2,
    HB_TARGET_MENU = 3,
} hb_oneshot_target_t;

typedef struct {
    hb_oneshot_target_t target;
    char origin[HB_ONESHOT_ORIGIN_MAX + 1];
    uint32_t crc32;
} hb_oneshot_record_t;

static inline uint32_t hb_oneshot_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static inline const char *hb_target_to_str(hb_oneshot_target_t t)
{
    switch (t) {
    case HB_TARGET_ANDROID: return "android";
    case HB_TARGET_HARMONY: return "harmony";
    case HB_TARGET_MENU:    return "menu";
    default:                return "none";
    }
}

static inline hb_oneshot_target_t hb_target_from_str(const char *s)
{
    if (!s) return HB_TARGET_NONE;
    if (strcmp(s, "android") == 0) return HB_TARGET_ANDROID;
    if (strcmp(s, "harmony") == 0) return HB_TARGET_HARMONY;
    if (strcmp(s, "menu") == 0)    return HB_TARGET_MENU;
    return HB_TARGET_NONE;
}

static inline bool hb_origin_valid(const char *origin)
{
    if (!origin || origin[0] == '\0') return false;
    size_t n = strlen(origin);
    if (n == 0 || n > HB_ONESHOT_ORIGIN_MAX) return false;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)origin[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

/* Format a validated record into `buf` (returns byte length or -1 on error). */
static inline int hb_oneshot_format(hb_oneshot_target_t target,
                                    const char *origin,
                                    char *buf,
                                    size_t cap)
{
    const char *tstr = hb_target_to_str(target);
    if (target == HB_TARGET_NONE || !hb_origin_valid(origin) || !buf || cap < 64u) {
        return -1;
    }
    char body[160];
    int blen = snprintf(body, sizeof(body),
                        "magic=" HB_ONESHOT_MAGIC "\n"
                        "target=%s\n"
                        "origin=%s\n",
                        tstr, origin);
    if (blen <= 0 || (size_t)blen >= sizeof(body)) {
        return -1;
    }
    uint32_t crc = hb_oneshot_crc32((const uint8_t *)body, (size_t)blen);
    int total = snprintf(buf, cap, "%scrc32=%08x\n", body, crc);
    if (total <= 0 || (size_t)total >= cap || (size_t)total > HB_ONESHOT_MAX_BYTES) {
        return -1;
    }
    return total;
}

/* Parse & strictly verify an ASCII HBO1 token buffer. Returns 0 on valid token, <0 otherwise. */
static inline int hb_oneshot_parse(const char *raw, size_t len, hb_oneshot_record_t *out)
{
    if (!raw || !out || len == 0 || len > HB_ONESHOT_MAX_BYTES) {
        return -1;
    }
    if (memchr(raw, '\0', len) != NULL) {
        return -2;
    }
    char buf[HB_ONESHOT_MAX_BYTES + 1];
    memcpy(buf, raw, len);
    buf[len] = '\0';

    /* Find the final `crc32=` line boundary so CRC is checked over exact raw bytes. */
    const char *crc_tag = strstr(buf, "\ncrc32=");
    if (!crc_tag) {
        return -3;
    }
    size_t body_len = (size_t)((crc_tag + 1) - buf); /* includes trailing '\n' of origin line */
    const char *hex = crc_tag + 7;
    if (strlen(hex) != 9 || hex[8] != '\n') {
        return -4;
    }
    uint32_t parsed_crc = 0;
    for (int i = 0; i < 8; ++i) {
        unsigned char c = (unsigned char)hex[i];
        uint32_t nib;
        if (c >= '0' && c <= '9') nib = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') nib = (uint32_t)(c - 'a' + 10);
        else return -5;
        parsed_crc = (parsed_crc << 4) | nib;
    }
    uint32_t calc_crc = hb_oneshot_crc32((const uint8_t *)buf, body_len);
    if (parsed_crc != calc_crc) {
        return -6;
    }

    /* Parse the exact 3 header lines: magic, target, origin (no extra or duplicate lines). */
    char body[HB_ONESHOT_MAX_BYTES + 1];
    memcpy(body, buf, body_len);
    body[body_len] = '\0';

    char *l1 = body;
    char *nl1 = strchr(l1, '\n');
    if (!nl1) return -7;
    *nl1 = '\0';
    char *l2 = nl1 + 1;
    char *nl2 = strchr(l2, '\n');
    if (!nl2) return -7;
    *nl2 = '\0';
    char *l3 = nl2 + 1;
    char *nl3 = strchr(l3, '\n');
    if (!nl3 || nl3[1] != '\0') return -7;
    *nl3 = '\0';

    if (strcmp(l1, "magic=" HB_ONESHOT_MAGIC) != 0) return -8;
    if (strncmp(l2, "target=", 7) != 0) return -9;
    if (strncmp(l3, "origin=", 7) != 0) return -10;

    hb_oneshot_target_t t = hb_target_from_str(l2 + 7);
    if (t == HB_TARGET_NONE) return -11;
    const char *orig = l3 + 7;
    if (!hb_origin_valid(orig)) return -12;

    memset(out, 0, sizeof(*out));
    out->target = t;
    memcpy(out->origin, orig, strlen(orig) + 1);
    out->crc32 = parsed_crc;
    return 0;
}

static inline int hb_oneshot_fsync_dir(const char *dir_path)
{
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dfd < 0) return -1;
    int rc = fsync(dfd);
    close(dfd);
    return rc;
}

static inline int hb_oneshot_mkdir_nosym(const char *path, mode_t mode)
{
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            errno = ENOTDIR;
            return -1;
        }
        return 0;
    }
    if (mkdir(path, mode) != 0 && errno != EEXIST) {
        return -1;
    }
    if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    return 0;
}

/* Atomically write `<root>/vendor/harmonyboot/next_boot` (tmp -> fsync -> rename -> dir fsync). */
static inline int hb_oneshot_write_file(const char *root,
                                        hb_oneshot_target_t target,
                                        const char *origin)
{
    if (!root || !root[0]) return -1;
    char payload[HB_ONESHOT_MAX_BYTES + 1];
    int plen = hb_oneshot_format(target, origin, payload, sizeof(payload));
    if (plen <= 0) return -2;

    char vendor_dir[512], hb_dir[512], final_path[512], tmp_path[512];
    if (snprintf(vendor_dir, sizeof(vendor_dir), "%s/vendor", root) >= (int)sizeof(vendor_dir) ||
        snprintf(hb_dir, sizeof(hb_dir), "%s/" HB_ONESHOT_REL_DIR, root) >= (int)sizeof(hb_dir) ||
        snprintf(final_path, sizeof(final_path), "%s/" HB_ONESHOT_REL_FILE, root) >= (int)sizeof(final_path) ||
        snprintf(tmp_path, sizeof(tmp_path), "%s/" HB_ONESHOT_REL_DIR "/.next_boot.tmp.%ld",
                 root, (long)getpid()) >= (int)sizeof(tmp_path)) {
        return -3;
    }

    if (hb_oneshot_mkdir_nosym(vendor_dir, 0770) != 0) return -4;
    if (hb_oneshot_mkdir_nosym(hb_dir, 0770) != 0) return -5;

    (void)unlink(tmp_path);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0660);
    if (fd < 0) return -6;

    size_t off = 0;
    while (off < (size_t)plen) {
        ssize_t w = write(fd, payload + off, (size_t)plen - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            (void)unlink(tmp_path);
            return -7;
        }
        off += (size_t)w;
    }
    if (fsync(fd) != 0) {
        close(fd);
        (void)unlink(tmp_path);
        return -8;
    }
    if (close(fd) != 0) {
        (void)unlink(tmp_path);
        return -9;
    }

    /* Ensure final_path isn't a directory or symlink before rename. */
    struct stat st;
    if (lstat(final_path, &st) == 0 && S_ISDIR(st.st_mode)) {
        (void)unlink(tmp_path);
        return -10;
    }
    if (rename(tmp_path, final_path) != 0) {
        (void)unlink(tmp_path);
        return -11;
    }
    (void)hb_oneshot_fsync_dir(hb_dir);
    return 0;
}

/* Read & validate `<root>/vendor/harmonyboot/next_boot`.
 * Returns: 1 if valid record read into *out, 0 if absent, <0 if invalid/corrupt/symlink. */
static inline int hb_oneshot_read_file(const char *root, hb_oneshot_record_t *out)
{
    if (!root || !root[0] || !out) return -1;
    char final_path[512];
    if (snprintf(final_path, sizeof(final_path), "%s/" HB_ONESHOT_REL_FILE, root) >= (int)sizeof(final_path)) {
        return -2;
    }
    struct stat st;
    if (lstat(final_path, &st) != 0) {
        return (errno == ENOENT || errno == ENOTDIR) ? 0 : -3;
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 || (uint64_t)st.st_size > HB_ONESHOT_MAX_BYTES) {
        return -4;
    }
    int fd = open(final_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -5;

    char buf[HB_ONESHOT_MAX_BYTES + 2];
    size_t total = 0;
    while (total < sizeof(buf)) {
        ssize_t r = read(fd, buf + total, sizeof(buf) - total);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -6;
        }
        if (r == 0) break;
        total += (size_t)r;
    }
    close(fd);
    if (total == 0 || total > HB_ONESHOT_MAX_BYTES) return -7;
    if (hb_oneshot_parse(buf, total, out) != 0) return -8;
    return 1;
}

/* Strictly single-use consume: read+validate, then UNCONDITIONALLY unlink+fsync
 * (even if corrupt/oversized/symlink) so a bad token can NEVER cause a boot loop!
 * Returns: 1 if valid record consumed into *out, 0 if absent/invalid (now cleared). */
static inline int hb_oneshot_consume_file(const char *root, hb_oneshot_record_t *out)
{
    if (!root || !root[0] || !out) return 0;
    memset(out, 0, sizeof(*out));
    int rc = hb_oneshot_read_file(root, out);

    char hb_dir[512], final_path[512];
    if (snprintf(hb_dir, sizeof(hb_dir), "%s/" HB_ONESHOT_REL_DIR, root) < (int)sizeof(hb_dir) &&
        snprintf(final_path, sizeof(final_path), "%s/" HB_ONESHOT_REL_FILE, root) < (int)sizeof(final_path)) {
        if (unlink(final_path) == 0) {
            (void)hb_oneshot_fsync_dir(hb_dir);
        }
    }
    return (rc == 1) ? 1 : 0;
}

static inline int hb_oneshot_clear_file(const char *root)
{
    if (!root || !root[0]) return -1;
    char hb_dir[512], final_path[512];
    if (snprintf(hb_dir, sizeof(hb_dir), "%s/" HB_ONESHOT_REL_DIR, root) >= (int)sizeof(hb_dir) ||
        snprintf(final_path, sizeof(final_path), "%s/" HB_ONESHOT_REL_FILE, root) >= (int)sizeof(final_path)) {
        return -2;
    }
    if (unlink(final_path) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) return 0;
        return -3;
    }
    (void)hb_oneshot_fsync_dir(hb_dir);
    return 0;
}

#endif /* HB_ONESHOT_H */
