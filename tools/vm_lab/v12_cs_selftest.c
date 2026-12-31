/* ADR-001-V12 Positive + Negative Real Cryptographic CodeSign & Persistent F2FS
 * Cold-Reload Self-Test (LAB_ONLY_NOT_DEVICE_EVIDENCE).
 *
 * Runs inside an isolated zero-commercial-disk ARM64 VM on the EXACT pinned
 * 6.6.101-erofs-v12 kernel + F2FS (-O extra_attr,verity,quota) image.
 *
 * Proves end-to-end kernel cryptographic enforcement with require_signatures=1:
 *   Cases 1-8 (V7a baseline preserved 100%):
 *     1-4. Negative: unsigned, untrusted CA, tampered sig, tampered data rejected
 *     5.   Positive: valid FS_IOC_ENABLE_VERITY accepted + measure + read match
 *     6.   Positive: valid FS_IOC_ENABLE_CODE_SIGN (cs_version=1, FLAG_INSIDE_TREE,
 *                    data_size < i_size) accepted + read match
 *     7-8. Negative: tampered CodeSign sig and wrong CodeSign root_hash rejected
 *   Cases 9-12 (NEW V12 persistent F2FS cold-reload proofs after sync + umount2 + remount):
 *     9.   Positive: cold-reopen + measure + read of CodeSign file (t6) SUCCEEDS
 *                    (fails -EINVAL "Reserved bits set in descriptor" on unpatched 6.6!)
 *    10.   Positive: cold-reopen + read of standard fs-verity file (t5) SUCCEEDS
 *    11.   Negative: 1 non-zero byte poked into on-disk code_sign_descriptor.__reserved2
 *                    of t9 -> remount -> open() REJECTED with -EINVAL (-22)
 *    12.   Negative: 1 bit flipped in on-disk data block of t10 -> remount ->
 *                    read() REJECTED with -EIO (-5) by Merkle tree verification
 */
#include "sys.h"
#include <linux/loop.h>

#ifndef MS_NOATIME
#define MS_NOATIME 1024
#endif
#ifndef MNT_DETACH
#define MNT_DETACH 2
#endif
#ifndef F2FS_SUPER_MAGIC
#define F2FS_SUPER_MAGIC 0xF2F52010U
#endif
#ifndef __NR_mkdirat
#define __NR_mkdirat 34
#endif
#ifndef __NR_unlinkat
#define __NR_unlinkat 35
#endif
#ifndef __NR_umount2
#define __NR_umount2 39
#endif
#ifndef __NR_ftruncate
#define __NR_ftruncate 46
#endif
#ifndef __NR_pread64
#define __NR_pread64 67
#endif
#ifndef __NR_pwrite64
#define __NR_pwrite64 68
#endif
#ifndef __NR_ioctl
#define __NR_ioctl 29
#endif
#ifndef __NR_add_key
#define __NR_add_key 217
#endif
#ifndef __NR_keyctl
#define __NR_keyctl 219
#endif
#ifndef __NR_getrandom
#define __NR_getrandom 278
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef STATX_BASIC_STATS
#define STATX_BASIC_STATS 0x7ffU
#endif
#ifndef GRND_NONBLOCK
#define GRND_NONBLOCK 1
#endif
#ifndef RNDADDENTROPY
#define RNDADDENTROPY 0x40085203
#endif
#ifndef KEYCTL_RESTRICT_KEYRING
#define KEYCTL_RESTRICT_KEYRING 29
#endif
#ifndef LOOP_CLR_FD
#define LOOP_CLR_FD 0x4C01
#endif

#define FS_VERITY_HASH_ALG_SHA256 1U
#define FLAG_INSIDE_TREE          1U
#define FS_IOC_ENABLE_VERITY      0x40806685UL
#define FS_IOC_MEASURE_VERITY     0xc0046686UL
#define FS_IOC_ENABLE_CODE_SIGN   0x408066c8UL

struct v12_fsverity_enable_arg {
    u32 version;
    u32 hash_algorithm;
    u32 block_size;
    u32 salt_size;
    u64 salt_ptr;
    u32 sig_size;
    u32 reserved1;
    u64 sig_ptr;
    u64 reserved2[11];
};

struct v12_fsverity_digest {
    u16 digest_algorithm;
    u16 digest_size;
    u8 digest[64];
};

struct v12_code_sign_enable_arg {
    u32 version;
    u32 hash_algorithm;
    u32 block_size;
    u32 salt_size;
    u64 salt_ptr;
    u32 sig_size;
    u32 reserved1;
    u64 sig_ptr;
    u64 reserved2[5];
    u32 reserved3;
    u32 pgtypeinfo_size;
    u64 pgtypeinfo_off;
    u64 tree_offset;
    u64 root_hash_ptr;
    u64 data_size;
    u32 flags;
    u32 cs_version;
};

typedef struct { char b[768]; int n; } Line;
static void lc(Line *l, char c) { if (l->n < 767) l->b[l->n++] = c; }
static void ls(Line *l, const char *s) { while (*s) lc(l, *s++); }
static void lu(Line *l, u64 v) { char t[24]; int p = 0; do { t[p++] = (char)('0' + v % 10); v /= 10; } while (v); while (p) lc(l, t[--p]); }
static void li(Line *l, long v) { if (v < 0) { lc(l, '-'); lu(l, (u64)(-v)); } else lu(l, (u64)v); }
static void lx(Line *l, u64 v) { static const char h[] = "0123456789abcdef"; char t[16]; int p = 0; do { t[p++] = h[v & 15]; v >>= 4; } while (v); ls(l, "0x"); while (p) lc(l, t[--p]); }
static void send_line(Line *l)
{
    char out[772];
    int m = 0;
    out[m++] = '\n';
    memcpy(out + m, l->b, (usize)l->n);
    m += l->n;
    out[m++] = '\n';
    (void)wr(1, out, (usize)m);
}

__attribute__((noreturn)) static void poweroff_guest(void)
{
    (void)S(sync, 0, 0, 0);
    delay_ms(100);
    (void)syscall6(__NR_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                   LINUX_REBOOT_CMD_POWER_OFF, 0, 0, 0);
    park_forever();
}

__attribute__((noreturn)) static void abort_test(const char *stage, long rc)
{
    Line l = {{0}, 0};
    ls(&l, "ADR001V12_CS_SELFTEST_ABORT stage="); ls(&l, stage);
    ls(&l, " rc="); li(&l, rc);
    send_line(&l);
    poweroff_guest();
}

static int statx_path(const char *p, struct statx *st)
{
    return (int)syscall6(__NR_statx, -100, (long)p, AT_SYMLINK_NOFOLLOW,
                         STATX_BASIC_STATS, (long)st, 0);
}

static int hv(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_seed(const char *cmd, int n, u8 out[32])
{
    for (int i = 0; i + 9 + 64 <= n; i++) {
        if ((i == 0 || cmd[i - 1] == ' ') && starts(cmd + i, "hoa.seed=")) {
            int j = i + 9;
            for (int k = 0; k < 32; k++) {
                int a = hv(cmd[j + 2 * k]), b = hv(cmd[j + 2 * k + 1]);
                if (a < 0 || b < 0) return -1;
                out[k] = (u8)((a << 4) | b);
            }
            return 0;
        }
    }
    return -1;
}

static long read_full(int fd, void *buf, usize n)
{
    u8 *p = (u8 *)buf;
    usize got = 0;
    while (got < n) {
        long r = S(read, fd, p + got, n - got);
        if (r == -4) continue;
        if (r <= 0) return r < 0 ? r : -5;
        got += (usize)r;
    }
    return 0;
}

static long pread_full(int fd, void *buf, usize n, u64 off)
{
    u8 *p = (u8 *)buf;
    usize got = 0;
    while (got < n) {
        long r = syscall6(__NR_pread64, fd, (long)(p + got),
                          (long)(n - got), (long)(off + got), 0, 0);
        if (r == -4) continue;
        if (r <= 0) return r < 0 ? r : -5;
        got += (usize)r;
    }
    return 0;
}

static long pwrite_full(int fd, const void *buf, usize n, u64 off)
{
    const u8 *p = (const u8 *)buf;
    usize done = 0;
    while (done < n) {
        long r = syscall6(__NR_pwrite64, fd, (long)(p + done),
                          (long)(n - done), (long)(off + done), 0, 0);
        if (r == -4) continue;
        if (r <= 0) return r < 0 ? r : -5;
        done += (usize)r;
    }
    return 0;
}

static u32 le32(const u8 p[4])
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static int substr(const char *h, const char *n)
{
    usize nl = slen(n);
    if (!nl) return 1;
    for (usize i = 0; h[i]; i++) {
        usize j = 0;
        while (j < nl && h[i + j] == n[j]) j++;
        if (j == nl) return 1;
    }
    return 0;
}

static int memeq(const u8 *a, const u8 *b, usize n)
{
    for (usize i = 0; i < n; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

static long load_file(const char *path, u8 *buf, usize cap)
{
    long fd = S4(openat, -100, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return fd;
    usize total = 0;
    while (total < cap) {
        long r = S(read, fd, buf + total, cap - total);
        if (r == -4) continue;
        if (r < 0) { close_fd((int)fd); return r; }
        if (r == 0) break;
        total += (usize)r;
    }
    close_fd((int)fd);
    return (long)total;
}

static long write_new_file(const char *path, const u8 *buf, usize len)
{
    (void)syscall6(__NR_unlinkat, -100, (long)path, 0, 0, 0, 0);
    long fd = S4(openat, -100, path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return fd;
    long w = wr((int)fd, buf, len);
    close_fd((int)fd);
    return (w == (long)len) ? 0 : (w < 0 ? w : -5);
}

static long find_fsverity_keyring(void)
{
    static char kbuf[8192];
    int n = cat_file("/proc/keys", kbuf, sizeof(kbuf) - 1);
    if (n <= 0) return -2;
    kbuf[n] = 0;
    char *p = kbuf;
    while (*p) {
        char *eol = p;
        while (*eol && *eol != '\n') eol++;
        char saved = *eol;
        *eol = 0;
        if (substr(p, "keyring") && substr(p, ".fs-verity:")) {
            u64 id = 0;
            char *q = p;
            while (*q == ' ') q++;
            while (*q) {
                int d = hv(*q);
                if (d < 0) break;
                id = (id << 4) | (u64)d;
                q++;
            }
            if (id != 0) return (long)id;
        }
        *eol = saved;
        p = saved ? (eol + 1) : eol;
    }
    return -2;
}

static u8 g_blk[4096];
static u8 g_scan[65536];
static u8 g_ca[4096];
static u8 g_payload[8192];
static u8 g_cs_payload[16384];
static u8 g_cs9_payload[16384];
static u8 g_cs10_payload[16384];
static u8 g_sig_good[4096];
static u8 g_sig_wrong[4096];
static u8 g_sig_cs[4096];
static u8 g_sig_cs9[4096];
static u8 g_sig_cs10[4096];
static u8 g_want_digest[64];
static u8 g_cs_root[64];
static u8 g_cs_digest[64];
static u8 g_cs9_root[64];
static u8 g_cs10_root[64];

/* Scan raw F2FS backing file to tamper 1 byte inside t9's on-disk code_sign_descriptor.__reserved2
 * and 1 byte inside t10's on-disk verified data block while filesystem is cleanly unmounted. */
static int tamper_f2fs_backing(const char *img_path, u64 img_bytes,
                               const u8 t9_root[32], const u8 t10_prefix[32],
                               int *patched_t9, int *patched_t10)
{
    *patched_t9 = 0;
    *patched_t10 = 0;
    long fd = S4(openat, -100, img_path, O_RDWR | O_CLOEXEC, 0);
    if (fd < 0) return (int)fd;

    for (u64 off = 0; off < img_bytes; off += sizeof(g_scan)) {
        usize chunk = sizeof(g_scan);
        if (off + chunk > img_bytes) chunk = (usize)(img_bytes - off);
        if (pread_full((int)fd, g_scan, chunk, off) != 0) break;

        /* Walk 4 KiB blocks inside chunk */
        for (usize b = 0; b + 4096 <= chunk; b += 4096) {
            u8 *p = g_scan + b;
            /* Check for t9's code_sign_descriptor at offset 0 of a 4 KiB metadata block:
             * version=1, hash_alg=1, log_blocksize=12, salt_size=0, root_hash at +16, cs_version=1 at +255 */
            if (!*patched_t9 &&
                p[0] == 1 && p[1] == 1 && p[2] == 12 && p[3] == 0 && p[255] == 1 &&
                memeq(p + 16, t9_root, 32)) {
                u8 dirty = 0x42;
                /* Offset 200 is inside code_sign_descriptor.__reserved2[119] (offsets 136..254) */
                if (pwrite_full((int)fd, &dirty, 1, off + b + 200) == 0)
                    *patched_t9 = 1;
            }
            /* Check for t10's unique 4 KiB verified data block */
            if (!*patched_t10 && memeq(p, t10_prefix, 32)) {
                u8 flipped = (u8)(p[64] ^ 0x01);
                if (pwrite_full((int)fd, &flipped, 1, off + b + 64) == 0)
                    *patched_t10 = 1;
            }
        }
        if (*patched_t9 && *patched_t10) break;
    }
    close_fd((int)fd);
    return 0;
}

static long enable_cs_file(const char *path, const u8 *payload, usize plen,
                           const u8 *sig, usize slen_sig, const u8 *root)
{
    if (write_new_file(path, payload, plen) != 0) return -5;
    long fd = S4(openat, -100, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return fd;
    struct v12_code_sign_enable_arg arg;
    memset(&arg, 0, sizeof(arg));
    arg.version = 1;
    arg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
    arg.block_size = 4096;
    arg.sig_size = (u32)slen_sig;
    arg.sig_ptr = (u64)sig;
    arg.tree_offset = 8192;
    arg.root_hash_ptr = (u64)root;
    arg.data_size = 8192;
    arg.flags = FLAG_INSIDE_TREE;
    arg.cs_version = 1;
    long rc = syscall6(__NR_ioctl, fd, (long)FS_IOC_ENABLE_CODE_SIGN, (long)&arg, 0, 0, 0);
    close_fd((int)fd);
    return rc;
}

__attribute__((noreturn)) void _start(void)
{
    if (ID(getpid) != 1) finish(120);
    struct statfs sf;
    if (S(statfs, "/dev", &sf, 0) != 0 || (u32)sf.f_type != 0x1373u) {
        if (syscall6(__NR_mount, (long)"devtmpfs", (long)"/dev", (long)"devtmpfs",
                     MS_NOSUID | MS_NOEXEC, 0, 0) != 0)
            park_forever();
    }
    long cfd = S4(openat, -100, "/dev/console", O_RDWR | O_NOCTTY, 0);
    if (cfd >= 0) {
        for (int i = 0; i < 3; i++)
            if (cfd != i) (void)syscall6(__NR_dup3, cfd, i, 0, 0, 0, 0);
        if (cfd > 2) close_fd((int)cfd);
    }

    {
        Line l = {{0}, 0};
        ls(&l, "ADR001V12_CS_SELFTEST_BEGIN");
        send_line(&l);
    }

    if (syscall6(__NR_mount, (long)"proc", (long)"/proc", (long)"proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0, 0) != 0)
        abort_test("mount_proc", -1);
    if (syscall6(__NR_mount, (long)"sysfs", (long)"/sys", (long)"sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0, 0) != 0)
        abort_test("mount_sys", -1);

    /* Seed CRNG */
    char cmd[1024];
    int cn = cat_file("/proc/cmdline", cmd, sizeof(cmd) - 1);
    if (cn <= 0) abort_test("cmdline", cn);
    cmd[cn] = 0;
    u8 seed[32];
    if (parse_seed(cmd, cn, seed) == 0) {
        long rfd = S4(openat, -100, "/dev/random", O_RDWR | O_CLOEXEC, 0);
        if (rfd >= 0) {
            struct { int entropy_count; int buf_size; u8 buf[32]; } info = {256, 32, {0}};
            memcpy(info.buf, seed, 32);
            (void)syscall6(__NR_ioctl, rfd, RNDADDENTROPY, (long)&info, 0, 0, 0);
            close_fd((int)rfd);
        }
    }
    memset(seed, 0, sizeof(seed));
    memset(cmd, 0, sizeof(cmd));

    /* Expand and mount F2FS /mnt_f2fs in pure guest RAM */
    (void)syscall6(__NR_mkdirat, -100, (long)"/data_backing", 0700, 0, 0, 0);
    (void)syscall6(__NR_mkdirat, -100, (long)"/mnt_f2fs", 0755, 0, 0, 0);
    if (syscall6(__NR_mount, (long)"tmpfs", (long)"/data_backing", (long)"tmpfs",
                 MS_NOSUID | MS_NODEV | MS_NOEXEC, (long)"size=1207959552,mode=0700", 0) != 0)
        abort_test("mount_tmpfs", -1);

    long sfd = S4(openat, -100, "/data_f2fs.sparse", O_RDONLY | O_CLOEXEC, 0);
    if (sfd < 0) abort_test("open_sparse", sfd);
    u8 hdr[20];
    if (read_full((int)sfd, hdr, sizeof(hdr)) != 0) abort_test("read_hdr", -1);
    u32 bs = le32(hdr + 8), total_blocks = le32(hdr + 12), nz_blocks = le32(hdr + 16);
    if (bs != 4096 || total_blocks == 0 || nz_blocks == 0) abort_test("sparse_geom", (long)total_blocks);
    u64 img_bytes = (u64)total_blocks * 4096ULL;

    long bfd = S4(openat, -100, "/data_backing/data.f2fs", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (bfd < 0) abort_test("create_f2fs", bfd);
    if (syscall6(__NR_ftruncate, bfd, (long)img_bytes, 0, 0, 0, 0) != 0)
        abort_test("trunc_f2fs", -1);
    for (u32 i = 0; i < nz_blocks; i++) {
        u8 ir[4];
        if (read_full((int)sfd, ir, 4) != 0) abort_test("read_idx", -1);
        u32 bi = le32(ir);
        if (read_full((int)sfd, g_blk, 4096) != 0) abort_test("read_blk", -1);
        if (pwrite_full((int)bfd, g_blk, 4096, (u64)bi * 4096ULL) != 0) abort_test("pwrite_blk", -1);
    }
    close_fd((int)sfd);

    long lfd = S4(openat, -100, "/dev/loop0", O_RDWR | O_CLOEXEC, 0);
    if (lfd < 0) abort_test("open_loop0", lfd);
    if (syscall6(__NR_ioctl, lfd, LOOP_SET_FD, bfd, 0, 0, 0) != 0) abort_test("loop_set_fd", -1);
    close_fd((int)bfd);

    long mrc = syscall6(__NR_mount, (long)"/dev/loop0", (long)"/mnt_f2fs", (long)"f2fs",
                        MS_NOSUID | MS_NODEV | MS_NOATIME, (long)"usrquota,grpquota,prjquota", 0);
    close_fd((int)lfd);
    if (mrc != 0) abort_test("mount_f2fs", mrc);

    struct statfs fsf;
    memset(&fsf, 0, sizeof(fsf));
    if (S(statfs, "/mnt_f2fs", &fsf, 0) != 0 || (u32)fsf.f_type != F2FS_SUPER_MAGIC)
        abort_test("statfs_f2fs", (long)(u32)fsf.f_type);

    struct statx st_cs, st_xpm;
    int has_cs = (statx_path("/dev/code_sign", &st_cs) == 0) ? 1 : 0;
    int has_xpm = (statx_path("/dev/xpm", &st_xpm) == 0) ? 1 : 0;
    char dsmm[96] = {0};
    int dn = cat_file("/proc/dsmm/developer", dsmm, sizeof(dsmm) - 1);
    int dsmm_false = (dn > 0 && substr(dsmm, "=false")) ? 1 : 0;

    long rfd = S4(openat, -100, "/proc/sys/fs/verity/require_signatures", O_WRONLY | O_CLOEXEC, 0);
    if (rfd < 0) abort_test("open_req_sig", rfd);
    if (wr((int)rfd, "1\n", 2) != 2) abort_test("write_req_sig", -1);
    close_fd((int)rfd);
    char rback[16] = {0};
    int rbn = cat_file("/proc/sys/fs/verity/require_signatures", rback, sizeof(rback) - 1);
    int req_sig_1 = (rbn > 0 && rback[0] == '1') ? 1 : 0;

    long ring_id = find_fsverity_keyring();
    if (ring_id <= 0) abort_test("find_keyring", ring_id);
    long ca_len = load_file("/test_ca.der", g_ca, sizeof(g_ca));
    if (ca_len <= 0) abort_test("load_ca", ca_len);
    long key_id = syscall6(__NR_add_key, (long)"asymmetric", (long)"hoa_v12_test_root",
                           (long)g_ca, ca_len, ring_id, 0);
    long restrict_rc = syscall6(__NR_keyctl, KEYCTL_RESTRICT_KEYRING, ring_id, 0, 0, 0, 0);

    {
        Line l = {{0}, 0};
        ls(&l, "ADR001V12_CS_SELFTEST_ENV f2fs_magic="); lx(&l, (u32)fsf.f_type);
        ls(&l, " dev_code_sign="); li(&l, has_cs);
        ls(&l, " dev_xpm="); li(&l, has_xpm);
        ls(&l, " dsmm_dev_false="); li(&l, dsmm_false);
        ls(&l, " require_signatures="); li(&l, req_sig_1);
        ls(&l, " ring_id="); lx(&l, (u64)ring_id);
        ls(&l, " add_key_rc="); li(&l, key_id);
        ls(&l, " restrict_rc="); li(&l, restrict_rc);
        send_line(&l);
    }

    /* Load test fixtures */
    long plen = load_file("/test_good.bin", g_payload, sizeof(g_payload));
    long sgood_len = load_file("/test_good.sig", g_sig_good, sizeof(g_sig_good));
    long swrong_len = load_file("/test_wrong.sig", g_sig_wrong, sizeof(g_sig_wrong));
    long dlen = load_file("/test_good.digest", g_want_digest, sizeof(g_want_digest));
    long cslen = load_file("/test_cs.bin", g_cs_payload, sizeof(g_cs_payload));
    long scs_len = load_file("/test_cs.sig", g_sig_cs, sizeof(g_sig_cs));
    long rlen = load_file("/test_cs.root", g_cs_root, sizeof(g_cs_root));
    long csdlen = load_file("/test_cs.digest", g_cs_digest, sizeof(g_cs_digest));
    long cs9len = load_file("/test_cs9.bin", g_cs9_payload, sizeof(g_cs9_payload));
    long scs9_len = load_file("/test_cs9.sig", g_sig_cs9, sizeof(g_sig_cs9));
    long r9len = load_file("/test_cs9.root", g_cs9_root, sizeof(g_cs9_root));
    long cs10len = load_file("/test_cs10.bin", g_cs10_payload, sizeof(g_cs10_payload));
    long scs10_len = load_file("/test_cs10.sig", g_sig_cs10, sizeof(g_sig_cs10));
    long r10len = load_file("/test_cs10.root", g_cs10_root, sizeof(g_cs10_root));
    if (plen != 4096 || sgood_len <= 0 || swrong_len <= 0 || dlen != 32 ||
        cslen != 12288 || scs_len <= 0 || rlen != 32 || csdlen != 32 ||
        cs9len != 12288 || scs9_len <= 0 || r9len != 32 ||
        cs10len != 12288 || scs10_len <= 0 || r10len != 32)
        abort_test("load_fixtures", plen);

    /* Case 1: Negative — unsigned */
    long rc_neg_unsigned = 0;
    {
        if (write_new_file("/mnt_f2fs/t1_unsigned.bin", g_payload, (usize)plen) != 0) abort_test("write_t1", -1);
        long fd = S4(openat, -100, "/mnt_f2fs/t1_unsigned.bin", O_RDONLY | O_CLOEXEC, 0);
        struct v12_fsverity_enable_arg arg;
        memset(&arg, 0, sizeof(arg));
        arg.version = 1; arg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256; arg.block_size = 4096;
        rc_neg_unsigned = syscall6(__NR_ioctl, fd, (long)FS_IOC_ENABLE_VERITY, (long)&arg, 0, 0, 0);
        close_fd((int)fd);
    }

    /* Case 2: Negative — untrusted CA */
    long rc_neg_wrong_key = 0;
    {
        if (write_new_file("/mnt_f2fs/t2_wrong_key.bin", g_payload, (usize)plen) != 0) abort_test("write_t2", -1);
        long fd = S4(openat, -100, "/mnt_f2fs/t2_wrong_key.bin", O_RDONLY | O_CLOEXEC, 0);
        struct v12_fsverity_enable_arg arg;
        memset(&arg, 0, sizeof(arg));
        arg.version = 1; arg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256; arg.block_size = 4096;
        arg.sig_size = (u32)swrong_len; arg.sig_ptr = (u64)g_sig_wrong;
        rc_neg_wrong_key = syscall6(__NR_ioctl, fd, (long)FS_IOC_ENABLE_VERITY, (long)&arg, 0, 0, 0);
        close_fd((int)fd);
    }

    /* Case 3: Negative — tampered sig */
    long rc_neg_tampered_sig = 0;
    {
        static u8 bad_sig[4096];
        memcpy(bad_sig, g_sig_good, (usize)sgood_len);
        bad_sig[sgood_len - 8] ^= 0x01;
        if (write_new_file("/mnt_f2fs/t3_bad_sig.bin", g_payload, (usize)plen) != 0) abort_test("write_t3", -1);
        long fd = S4(openat, -100, "/mnt_f2fs/t3_bad_sig.bin", O_RDONLY | O_CLOEXEC, 0);
        struct v12_fsverity_enable_arg arg;
        memset(&arg, 0, sizeof(arg));
        arg.version = 1; arg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256; arg.block_size = 4096;
        arg.sig_size = (u32)sgood_len; arg.sig_ptr = (u64)bad_sig;
        rc_neg_tampered_sig = syscall6(__NR_ioctl, fd, (long)FS_IOC_ENABLE_VERITY, (long)&arg, 0, 0, 0);
        close_fd((int)fd);
    }

    /* Case 4: Negative — tampered data */
    long rc_neg_tampered_data = 0;
    {
        static u8 bad_data[4096];
        memcpy(bad_data, g_payload, (usize)plen);
        bad_data[123] ^= 0xFF;
        if (write_new_file("/mnt_f2fs/t4_bad_data.bin", bad_data, (usize)plen) != 0) abort_test("write_t4", -1);
        long fd = S4(openat, -100, "/mnt_f2fs/t4_bad_data.bin", O_RDONLY | O_CLOEXEC, 0);
        struct v12_fsverity_enable_arg arg;
        memset(&arg, 0, sizeof(arg));
        arg.version = 1; arg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256; arg.block_size = 4096;
        arg.sig_size = (u32)sgood_len; arg.sig_ptr = (u64)g_sig_good;
        rc_neg_tampered_data = syscall6(__NR_ioctl, fd, (long)FS_IOC_ENABLE_VERITY, (long)&arg, 0, 0, 0);
        close_fd((int)fd);
    }

    /* Case 5: Positive — valid standard fs-verity */
    long rc_pos_verity = -1, rc_measure = -1;
    int digest_match = 0, read_ok = 0;
    {
        if (write_new_file("/mnt_f2fs/t5_good.bin", g_payload, (usize)plen) != 0) abort_test("write_t5", -1);
        long fd = S4(openat, -100, "/mnt_f2fs/t5_good.bin", O_RDONLY | O_CLOEXEC, 0);
        struct v12_fsverity_enable_arg arg;
        memset(&arg, 0, sizeof(arg));
        arg.version = 1; arg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256; arg.block_size = 4096;
        arg.sig_size = (u32)sgood_len; arg.sig_ptr = (u64)g_sig_good;
        rc_pos_verity = syscall6(__NR_ioctl, fd, (long)FS_IOC_ENABLE_VERITY, (long)&arg, 0, 0, 0);
        if (rc_pos_verity == 0) {
            struct v12_fsverity_digest d;
            memset(&d, 0, sizeof(d));
            d.digest_size = 32;
            rc_measure = syscall6(__NR_ioctl, fd, (long)FS_IOC_MEASURE_VERITY, (long)&d, 0, 0, 0);
            if (rc_measure == 0 && d.digest_algorithm == FS_VERITY_HASH_ALG_SHA256 && d.digest_size == 32)
                digest_match = memeq(d.digest, g_want_digest, 32);
            static u8 rbuf[4096];
            if (S(read, fd, rbuf, 4096) == 4096)
                read_ok = memeq(rbuf, g_payload, 4096);
        }
        close_fd((int)fd);
    }

    /* Case 6: Positive — valid CodeSign */
    long rc_pos_cs = enable_cs_file("/mnt_f2fs/t6_good_cs.bin", g_cs_payload, (usize)cslen,
                                    g_sig_cs, (usize)scs_len, g_cs_root);
    int cs_read_ok = 0;
    if (rc_pos_cs == 0) {
        long fd = S4(openat, -100, "/mnt_f2fs/t6_good_cs.bin", O_RDONLY | O_CLOEXEC, 0);
        if (fd >= 0) {
            static u8 rbuf[8192];
            if (S(read, fd, rbuf, 8192) == 8192)
                cs_read_ok = memeq(rbuf, g_cs_payload, 8192);
            close_fd((int)fd);
        }
    }

    /* Case 7 & 8: Negative CodeSign */
    long rc_neg_cs_bad_sig = 0;
    {
        static u8 bad_cs_sig[4096];
        memcpy(bad_cs_sig, g_sig_cs, (usize)scs_len);
        bad_cs_sig[scs_len - 8] ^= 0x01;
        rc_neg_cs_bad_sig = enable_cs_file("/mnt_f2fs/t7_bad_cs_sig.bin", g_cs_payload, (usize)cslen,
                                           bad_cs_sig, (usize)scs_len, g_cs_root);
    }
    long rc_neg_cs_bad_root = 0;
    {
        static u8 bad_root[32];
        memcpy(bad_root, g_cs_root, 32);
        bad_root[0] ^= 0x80;
        rc_neg_cs_bad_root = enable_cs_file("/mnt_f2fs/t8_bad_cs_root.bin", g_cs_payload, (usize)cslen,
                                            g_sig_cs, (usize)scs_len, bad_root);
    }

    /* Stage t9 (for post-umount __reserved2 tamper test) and t10 (for post-umount data tamper test) */
    long rc_stage_t9 = enable_cs_file("/mnt_f2fs/t9_cs_dirty_res.bin", g_cs9_payload, (usize)cs9len,
                                      g_sig_cs9, (usize)scs9_len, g_cs9_root);
    long rc_stage_t10 = enable_cs_file("/mnt_f2fs/t10_cs_bad_data.bin", g_cs10_payload, (usize)cs10len,
                                       g_sig_cs10, (usize)scs10_len, g_cs10_root);

    /* FULL COLD UNMOUNT -> evict all F2FS inodes & i_verity_info -> tamper t9/t10 on raw disk -> COLD REMOUNT */
    (void)S(sync, 0, 0, 0);
    long umrc = syscall6(__NR_umount2, (long)"/mnt_f2fs", 0, 0, 0, 0, 0);
    if (umrc != 0) abort_test("umount_f2fs", umrc);
    long lfd2 = S4(openat, -100, "/dev/loop0", O_RDWR | O_CLOEXEC, 0);
    if (lfd2 < 0) abort_test("open_loop0_clr", lfd2);
    (void)syscall6(__NR_ioctl, lfd2, LOOP_CLR_FD, 0, 0, 0, 0);
    close_fd((int)lfd2);

    int patched_t9 = 0, patched_t10 = 0;
    (void)tamper_f2fs_backing("/data_backing/data.f2fs", img_bytes,
                              g_cs9_root, g_cs10_payload,
                              &patched_t9, &patched_t10);

    long bfd2 = S4(openat, -100, "/data_backing/data.f2fs", O_RDWR | O_CLOEXEC, 0);
    if (bfd2 < 0) abort_test("reopen_f2fs", bfd2);
    long lfd3 = S4(openat, -100, "/dev/loop0", O_RDWR | O_CLOEXEC, 0);
    if (lfd3 < 0) abort_test("reopen_loop0", lfd3);
    if (syscall6(__NR_ioctl, lfd3, LOOP_SET_FD, bfd2, 0, 0, 0) != 0) abort_test("re_loop_set_fd", -1);
    close_fd((int)bfd2);
    long mrc2 = syscall6(__NR_mount, (long)"/dev/loop0", (long)"/mnt_f2fs", (long)"f2fs",
                         MS_NOSUID | MS_NODEV | MS_NOATIME, (long)"usrquota,grpquota,prjquota", 0);
    close_fd((int)lfd3);
    if (mrc2 != 0) abort_test("remount_f2fs", mrc2);

    /* Case 9: Positive COLD RELOAD of CodeSign file (t6_good_cs.bin) */
    long cold_cs_open_rc = -1;
    long cold_cs_measure_rc = -1;
    int cold_cs_digest_match = 0;
    int cold_cs_read_ok = 0;
    {
        long fd = S4(openat, -100, "/mnt_f2fs/t6_good_cs.bin", O_RDONLY | O_CLOEXEC, 0);
        cold_cs_open_rc = (fd >= 0) ? 0 : fd;
        if (fd >= 0) {
            struct v12_fsverity_digest d;
            memset(&d, 0, sizeof(d));
            d.digest_size = 32;
            cold_cs_measure_rc = syscall6(__NR_ioctl, fd, (long)FS_IOC_MEASURE_VERITY, (long)&d, 0, 0, 0);
            if (cold_cs_measure_rc == 0 && d.digest_algorithm == FS_VERITY_HASH_ALG_SHA256 && d.digest_size == 32)
                cold_cs_digest_match = memeq(d.digest, g_cs_digest, 32);
            static u8 rbuf[8192];
            if (S(read, fd, rbuf, 8192) == 8192)
                cold_cs_read_ok = memeq(rbuf, g_cs_payload, 8192);
            close_fd((int)fd);
        }
    }

    /* Case 10: Positive COLD RELOAD of standard fs-verity file (t5_good.bin) */
    long cold_verity_open_rc = -1;
    int cold_verity_read_ok = 0;
    {
        long fd = S4(openat, -100, "/mnt_f2fs/t5_good.bin", O_RDONLY | O_CLOEXEC, 0);
        cold_verity_open_rc = (fd >= 0) ? 0 : fd;
        if (fd >= 0) {
            static u8 rbuf[4096];
            if (S(read, fd, rbuf, 4096) == 4096)
                cold_verity_read_ok = memeq(rbuf, g_payload, 4096);
            close_fd((int)fd);
        }
    }

    /* Case 11: Negative COLD RELOAD — dirty __reserved2 byte in t9 MUST be rejected (-EINVAL) */
    long cold_neg_dirty_res_rc = 0;
    {
        long fd = S4(openat, -100, "/mnt_f2fs/t9_cs_dirty_res.bin", O_RDONLY | O_CLOEXEC, 0);
        if (fd >= 0) {
            cold_neg_dirty_res_rc = 0;
            close_fd((int)fd);
        } else {
            cold_neg_dirty_res_rc = fd;
        }
    }

    /* Case 12: Negative COLD RELOAD — tampered data block in t10 MUST fail read (-EIO) */
    long cold_neg_bad_data_open_rc = -1;
    long cold_neg_bad_data_read_rc = 0;
    {
        long fd = S4(openat, -100, "/mnt_f2fs/t10_cs_bad_data.bin", O_RDONLY | O_CLOEXEC, 0);
        cold_neg_bad_data_open_rc = (fd >= 0) ? 0 : fd;
        if (fd >= 0) {
            static u8 rbuf[4096];
            cold_neg_bad_data_read_rc = S(read, fd, rbuf, 4096);
            close_fd((int)fd);
        }
    }

    {
        Line l = {{0}, 0};
        ls(&l, "ADR001V12_CS_SELFTEST_RESULTS");
        ls(&l, " neg_unsigned="); li(&l, rc_neg_unsigned);
        ls(&l, " neg_wrong_key="); li(&l, rc_neg_wrong_key);
        ls(&l, " neg_tampered_sig="); li(&l, rc_neg_tampered_sig);
        ls(&l, " neg_tampered_data="); li(&l, rc_neg_tampered_data);
        ls(&l, " pos_verity="); li(&l, rc_pos_verity);
        ls(&l, " pos_measure="); li(&l, rc_measure);
        ls(&l, " digest_match="); li(&l, digest_match);
        ls(&l, " read_ok="); li(&l, read_ok);
        ls(&l, " pos_codesign="); li(&l, rc_pos_cs);
        ls(&l, " cs_read_ok="); li(&l, cs_read_ok);
        ls(&l, " neg_cs_bad_sig="); li(&l, rc_neg_cs_bad_sig);
        ls(&l, " neg_cs_bad_root="); li(&l, rc_neg_cs_bad_root);
        send_line(&l);
    }
    {
        Line l = {{0}, 0};
        ls(&l, "ADR001V12_CS_COLD_RELOAD");
        ls(&l, " stage_t9="); li(&l, rc_stage_t9);
        ls(&l, " stage_t10="); li(&l, rc_stage_t10);
        ls(&l, " patched_t9="); li(&l, patched_t9);
        ls(&l, " patched_t10="); li(&l, patched_t10);
        ls(&l, " cold_cs_open_rc="); li(&l, cold_cs_open_rc);
        ls(&l, " cold_cs_measure_rc="); li(&l, cold_cs_measure_rc);
        ls(&l, " cold_cs_digest_match="); li(&l, cold_cs_digest_match);
        ls(&l, " cold_cs_read_ok="); li(&l, cold_cs_read_ok);
        ls(&l, " cold_verity_open_rc="); li(&l, cold_verity_open_rc);
        ls(&l, " cold_verity_read_ok="); li(&l, cold_verity_read_ok);
        ls(&l, " cold_neg_dirty_res_rc="); li(&l, cold_neg_dirty_res_rc);
        ls(&l, " cold_neg_bad_data_open_rc="); li(&l, cold_neg_bad_data_open_rc);
        ls(&l, " cold_neg_bad_data_read_rc="); li(&l, cold_neg_bad_data_read_rc);
        send_line(&l);
    }
    {
        Line l = {{0}, 0};
        ls(&l, "ADR001V12_CS_SELFTEST_DONE");
        send_line(&l);
    }
    poweroff_guest();
}
