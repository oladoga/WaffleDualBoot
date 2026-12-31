/* ADR-001-V7c minimal ARM64 bootstrap (layered on V7b, leaving V7b untouched):
 *   - Identical 6.6.101-erofs-v7b kernel + 4 unmodified commercial RO EROFS images
 *   - Native read-only open-source HAL ext4 onto /newroot/chip_prod + RO file binds:
 *       V7b: display buffer/composer VDI, Mesa EGL, Audio Primary VDI, LAB_ONLY HUKS HDI 1.1,
 *            ueventd.config, hw_defaults.para, display_manager_config.xml
 *       V7c: official Apache-2.0 OpenHarmony 6.0 UserAuth v4.0 + PinAuth v3.0 HDIs
 *            (LAB_ONLY_SOFTWARE_USERIAM_NON_TEE; ZERO fake auth, real OpenSSL crypto)
 *   - Bounded guest-RAM 4,608 MiB native F2FS /data (verity + quota + extra_attr)
 *   - switch_root + execve(/system/bin/init) under SELinux enforcing=1 + real CodeSign + XPM
 *   - Longitudinal probe + multi-step OOBE / Home Desktop / Native App frame streaming
 */
#include "sys.h"
#include <linux/loop.h>

#ifndef MS_MOVE
#define MS_MOVE 8192
#endif
#ifndef MS_NOATIME
#define MS_NOATIME 1024
#endif
#ifndef MNT_DETACH
#define MNT_DETACH 2
#endif
#ifndef EROFS_MAGIC
#define EROFS_MAGIC 0xE0F5E1E2U
#endif
#ifndef F2FS_SUPER_MAGIC
#define F2FS_SUPER_MAGIC 0xF2F52010U
#endif
#ifndef __NR_lsetxattr
#define __NR_lsetxattr 6
#endif
#ifndef __NR_lgetxattr
#define __NR_lgetxattr 9
#endif
#ifndef __NR_mknodat
#define __NR_mknodat 33
#endif
#ifndef __NR_mkdirat
#define __NR_mkdirat 34
#endif
#ifndef __NR_unlinkat
#define __NR_unlinkat 35
#endif
#ifndef __NR_ftruncate
#define __NR_ftruncate 46
#endif
#ifndef __NR_fchmodat
#define __NR_fchmodat 53
#endif
#ifndef __NR_fchownat
#define __NR_fchownat 54
#endif
#ifndef __NR_pwrite64
#define __NR_pwrite64 68
#endif
#ifndef __NR_ioctl
#define __NR_ioctl 29
#endif
#ifndef __NR_umask
#define __NR_umask 166
#endif
#ifndef __NR_execve
#define __NR_execve 221
#endif
#ifndef __NR_getrandom
#define __NR_getrandom 278
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_sync
#define __NR_sync 81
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
#ifndef S_IFCHR
#define S_IFCHR 0020000
#endif
#ifndef S_IFBLK
#define S_IFBLK 0060000
#endif
#ifndef EROFS_SUPER_MAGIC_V1
#define EROFS_SUPER_MAGIC_V1 0xE0F5E1E2U
#endif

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
    int n = (l->n > 767) ? 767 : l->n;
    memcpy(out + m, l->b, (usize)n);
    m += n;
    out[m++] = '\n';
    (void)wr(1, out, (usize)m);
}

__attribute__((noreturn)) static void abort_stage(const char *s, long r)
{
    Line l = {{0}, 0};
    ls(&l, "ADR001V4_INIT_ABORT stage="); ls(&l, s);
    ls(&l, " errno="); li(&l, r < 0 ? -r : r);
    send_line(&l);
    park_forever();
}
static void mark(const char *m) { Line l = {{0}, 0}; ls(&l, "ADR001V4_INIT_"); ls(&l, m); send_line(&l); }

static int statx_path(const char *p, struct statx *st, int nofollow)
{
    return (int)syscall6(__NR_statx, -100, (long)p, nofollow ? AT_SYMLINK_NOFOLLOW : 0,
                         STATX_BASIC_STATS, (long)st, 0);
}

static void mount_req(const char *src, const char *dst, const char *fstype,
                      unsigned long flags, const char *data, const char *stage)
{
    long rc = syscall6(__NR_mount, (long)src, (long)dst, (long)fstype,
                       (long)flags, (long)data, 0);
    if (rc != 0) abort_stage(stage, rc);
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
            if (j + 64 < n && cmd[j + 64] != ' ' && cmd[j + 64] != '\n') return -1;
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

static int console_setup(void)
{
    struct statfs sf;
    int have = (S(statfs, "/dev", &sf, 0) == 0 && (u32)sf.f_type == 0x1373u);
    if (!have) mount_req("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, 0, "devtmpfs");
    long fd = S4(openat, -100, "/dev/console", 2 | 0400, 0);
    if (fd < 0) return (int)fd;
    for (int i = 0; i < 3; i++) {
        if (fd == i) continue;
        if (syscall6(__NR_dup3, fd, i, 0, 0, 0, 0) != i) return -1;
    }
    if (fd > 2) close_fd((int)fd);
    return 0;
}

static long seed_add_and_wait(const u8 seed[32])
{
    long fd = S4(openat, -100, "/dev/random", 2 | 02000000, 0);
    if (fd < 0) abort_stage("seed_open", fd);
    struct { int entropy_count; int buf_size; u8 buf[32]; } info;
    info.entropy_count = 256;
    info.buf_size = 32;
    memcpy(info.buf, seed, 32);
    long rc = syscall6(__NR_ioctl, fd, RNDADDENTROPY, (long)&info, 0, 0, 0);
    close_fd((int)fd);
    if (rc != 0) abort_stage("seed_add", rc);
    long start = now_ms();
    u8 out[8];
    for (;;) {
        long n = syscall6(__NR_getrandom, (long)out, 8, GRND_NONBLOCK, 0, 0, 0);
        if (n == 8) return now_ms() - start;
        if (n != -11) abort_stage("crng_err", n);
        if (now_ms() - start > 3000) abort_stage("crng_timeout", 0);
        delay_ms(10);
    }
}

static void wait_blk(const char *path, u32 *maj, u32 *min, const char *stage)
{
    long start = now_ms();
    struct statx st;
    for (;;) {
        memset(&st, 0, sizeof(st));
        int rc = statx_path(path, &st, 0);
        if (rc == 0 && (st.stx_mode & 0170000) == 0060000) {
            *maj = st.stx_rdev_major;
            *min = st.stx_rdev_minor;
            return;
        }
        if (now_ms() - start > 5000) abort_stage(stage, rc ? rc : 0);
        delay_ms(20);
    }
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

static u8 g_blk[4096];

static void mount_ro_partition(const char *slot, const char *expect_serial,
                               const char *fstype, u32 expect_magic,
                               const char *target, const char *stage)
{
    static const char *const dev_names[6] = {"vda", "vdb", "vdc", "vdd", "vde", "vdf"};
    const char *found = 0;
    long start = now_ms();
    for (;;) {
        for (int i = 0; i < 6; i++) {
            char spath[64], sbuf[64];
            char *q = spath;
            const char *p1 = "/sys/block/"; while (*p1) *q++ = *p1++;
            const char *dn = dev_names[i]; while (*dn) *q++ = *dn++;
            const char *p2 = "/serial"; while (*p2) *q++ = *p2++;
            *q = 0;
            int sn = cat_file(spath, sbuf, sizeof(sbuf) - 1);
            if (sn > 0) {
                while (sn > 0 && (sbuf[sn - 1] == 0 || sbuf[sn - 1] == '\n' ||
                                  sbuf[sn - 1] == '\r' || sbuf[sn - 1] == ' '))
                    sn--;
                sbuf[sn] = 0;
                if (seq(sbuf, expect_serial) == 0) {
                    found = dev_names[i];
                    break;
                }
            }
        }
        if (found) break;
        if (now_ms() - start > 5000) abort_stage(stage, -19);
        delay_ms(20);
    }

    char dpath[32];
    char *q = dpath;
    const char *dp = "/dev/"; while (*dp) *q++ = *dp++;
    const char *fn = found; while (*fn) *q++ = *fn++;
    *q = 0;
    u32 maj = 0, min = 0;
    wait_blk(dpath, &maj, &min, stage);
    mount_req(dpath, target, fstype, MS_RDONLY | MS_NODEV, 0, stage);

    struct statfs sf;
    memset(&sf, 0, sizeof(sf));
    if (S(statfs, target, &sf, 0) != 0 || (u32)sf.f_type != expect_magic)
        abort_stage(stage, -22);

    char rpath[64], rbuf[16];
    {
        char *rq = rpath;
        const char *p1 = "/sys/block/"; while (*p1) *rq++ = *p1++;
        const char *dn = found; while (*dn) *rq++ = *dn++;
        const char *p2 = "/ro"; while (*p2) *rq++ = *p2++;
        *rq = 0;
    }
    int ro_flag = 0;
    if (cat_file(rpath, rbuf, sizeof(rbuf) - 1) > 0 && rbuf[0] == '1') ro_flag = 1;

    Line l = {{0}, 0};
    if (expect_magic == EROFS_MAGIC) {
        ls(&l, "ADR001V4_INIT_EROFS_MOUNT slot="); ls(&l, slot);
        ls(&l, " serial="); ls(&l, expect_serial);
        ls(&l, " dev="); ls(&l, dpath);
        ls(&l, " target="); ls(&l, target);
        ls(&l, " fstype=erofs ftype_ok=1 sysfs_ro="); li(&l, ro_flag);
    } else {
        ls(&l, "ADR001V5B_INIT_HAL slot="); ls(&l, slot);
        ls(&l, " serial="); ls(&l, expect_serial);
        ls(&l, " dev="); ls(&l, dpath);
        ls(&l, " ftype="); lx(&l, (u32)sf.f_type);
        ls(&l, " sysfs_ro="); li(&l, ro_flag);
    }
    send_line(&l);
}

static void require_dir(const char *path, const char *stage)
{
    struct statx st;
    memset(&st, 0, sizeof(st));
    int rc = statx_path(path, &st, 1);
    if (rc != 0 || (st.stx_mode & 0170000) != 0040000) abort_stage(stage, rc);
}

static int mknod_char(const char *p, u32 mode, u32 maj, u32 min)
{
    u32 dev = ((maj & 0xfffu) << 8) | (min & 0xffu) | ((min & 0xfff00u) << 12);
    long rc = syscall6(__NR_mknodat, -100, (long)p, (long)(S_IFCHR | mode), (long)dev, 0, 0);
    return (rc == 0 || rc == -17) ? 0 : (int)rc;
}

static int g_data_persist = 0;
static int g_persisted_boot = 0;
static int g_persist_marker_existed = 0;
static int g_persist_marker_bytes = 0;

static const char *find_virtio_disk_by_serial(const char *expect_serial)
{
    static const char *const dev_names[6] = {"vda", "vdb", "vdc", "vdd", "vde", "vdf"};
    for (int i = 0; i < 6; i++) {
        char spath[64], sbuf[64];
        char *q = spath;
        const char *p1 = "/sys/block/"; while (*p1) *q++ = *p1++;
        const char *dn = dev_names[i]; while (*dn) *q++ = *dn++;
        const char *p2 = "/serial"; while (*p2) *q++ = *p2++;
        *q = 0;
        int sn = cat_file(spath, sbuf, sizeof(sbuf) - 1);
        if (sn > 0) {
            while (sn > 0 && (sbuf[sn - 1] == 0 || sbuf[sn - 1] == '\n' ||
                              sbuf[sn - 1] == '\r' || sbuf[sn - 1] == ' '))
                sn--;
            sbuf[sn] = 0;
            if (seq(sbuf, expect_serial) == 0) return dev_names[i];
        }
    }
    return 0;
}

static void setup_ram_data_f2fs(void)
{
    /* Capture exact raw security.selinux xattr from unmodified commercial system.img:/data
     * BEFORE mounting F2FS over /newroot/data (zero hardcoded labels in repo!). */
    char data_sel[160];
    memset(data_sel, 0, sizeof(data_sel));
    long sel_len = syscall6(__NR_lgetxattr, (long)"/newroot/data",
                            (long)"security.selinux", (long)data_sel,
                            (long)(sizeof(data_sel) - 1), 0, 0);
    if (sel_len <= 0) abort_stage("data_selinux_read", sel_len);

    /* Optional out-of-repo persistent F2FS /data disk (serial=hoa-data, RW).
     * When absent (default), falls back to the exact pure-RAM tmpfs loop0 path. */
    const char *pdata_dev = find_virtio_disk_by_serial("hoa-data");
    if (pdata_dev) {
        char dpath[32];
        char *q = dpath;
        const char *dp = "/dev/"; while (*dp) *q++ = *dp++;
        const char *fn = pdata_dev; while (*fn) *q++ = *fn++;
        *q = 0;
        u32 maj = 0, min = 0;
        wait_blk(dpath, &maj, &min, "persist_data_wait");
        mount_req(dpath, "/newroot/data", "f2fs",
                  MS_NOSUID | MS_NODEV | MS_NOATIME,
                  "usrquota,grpquota,prjquota", "persist_data_f2fs_mount");

        struct statfs dsf;
        if (S(statfs, "/newroot/data", &dsf, 0) || (u32)dsf.f_type != F2FS_SUPER_MAGIC)
            abort_stage("persist_data_f2fs_statfs", (long)(u32)dsf.f_type);

        struct statx pst;
        memset(&pst, 0, sizeof(pst));
        g_persisted_boot = (statx_path("/newroot/data/app/el1/bundle/public", &pst, 1) == 0) ? 1 : 0;
        g_data_persist = 1;

        /* Pre-switch_root persistent F2FS durability marker (before SELinux policy load;
         * touches ONLY our own single marker file, zero commercial files modified). */
        {
            char mbuf[64] = {0};
            int mn = cat_file("/newroot/data/hoa_v12_persist_marker.txt", mbuf, sizeof(mbuf) - 1);
            if (mn > 0) {
                g_persist_marker_existed = 1;
                g_persist_marker_bytes = mn;
            } else {
                long mfd = S4(openat, -100, "/newroot/data/hoa_v12_persist_marker.txt",
                              O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (mfd >= 0) {
                    static const char tag[] = "HOA_ADR001_V12_PERSIST_OK_BOOT1\n";
                    (void)wr((int)mfd, tag, sizeof(tag) - 1);
                    (void)syscall6(__NR_fsync, mfd, 0, 0, 0, 0, 0);
                    close_fd((int)mfd);
                    (void)syscall6(__NR_lsetxattr, (long)"/newroot/data/hoa_v12_persist_marker.txt",
                                   (long)"security.selinux", (long)data_sel, sel_len, 0, 0);
                }
            }
            Line ml = {{0}, 0};
            ls(&ml, "ADR001V12_PERSIST_MARKER existed="); li(&ml, g_persist_marker_existed);
            ls(&ml, " bytes="); li(&ml, g_persist_marker_bytes);
            ls(&ml, " stage=pre_switchroot");
            send_line(&ml);
        }

        /* Apply exact commercial /data root metadata ONLY to root mount dir itself
         * (AT_SYMLINK_NOFOLLOW, never altering existing child files/xattrs). */
        long rc = syscall6(__NR_fchownat, -100, (long)"/newroot/data", 1000, 1000, AT_SYMLINK_NOFOLLOW, 0);
        if (rc) abort_stage("persist_data_chown", rc);
        rc = syscall6(__NR_fchmodat, -100, (long)"/newroot/data", 0771, 0, 0, 0);
        if (rc) abort_stage("persist_data_chmod", rc);
        rc = syscall6(__NR_lsetxattr, (long)"/newroot/data", (long)"security.selinux",
                      (long)data_sel, sel_len, 0, 0);
        if (rc) abort_stage("persist_data_setxattr", rc);
        memset(data_sel, 0, sizeof(data_sel));

        Line l = {{0}, 0};
        ls(&l, "ADR001V7_INIT_DATA_F2FS loop="); ls(&l, dpath);
        ls(&l, " mode=persist persisted_boot="); li(&l, g_persisted_boot);
        ls(&l, " blocks="); lu(&l, (u64)dsf.f_blocks);
        ls(&l, " fstype=f2fs ftype=0xf2f52010 uid=1000 gid=1000 mode=0771 selinux_xattr_len=");
        li(&l, sel_len);
        lc(&l, ' ');
        send_line(&l);
        return;
    }

    mount_req("tmpfs", "/data_backing", "tmpfs",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=5033164800,mode=0700",
              "data_backing_mount");

    long sfd = S4(openat, -100, "/data_f2fs.sparse", 0 | 02000000, 0);
    if (sfd < 0) abort_stage("data_sparse_open", sfd);

    u8 hdr[20];
    long rc = read_full((int)sfd, hdr, sizeof(hdr));
    if (rc) abort_stage("data_sparse_hdr", rc);
    static const char magic[8] = "ADR1SP4K";
    for (int i = 0; i < 8; i++)
        if (hdr[i] != (u8)magic[i]) abort_stage("data_sparse_magic", i);

    u32 bs = le32(hdr + 8);
    u32 total_blocks = le32(hdr + 12);
    u32 nz_blocks = le32(hdr + 16);
    if (bs != 4096 || total_blocks == 0 || total_blocks > 1179648 ||
        nz_blocks == 0 || nz_blocks > total_blocks)
        abort_stage("data_sparse_geom", (long)total_blocks);

    long bfd = S4(openat, -100, "/data_backing/data.f2fs",
                  2 | 0100 | 0200 | 02000000, 0600);
    if (bfd < 0) abort_stage("data_backing_create", bfd);

    rc = syscall6(__NR_ftruncate, bfd, (long)((u64)total_blocks * 4096ULL), 0, 0, 0, 0);
    if (rc) abort_stage("data_backing_trunc", rc);

    for (u32 i = 0; i < nz_blocks; i++) {
        u8 idx_raw[4];
        rc = read_full((int)sfd, idx_raw, 4);
        if (rc) abort_stage("data_sparse_idx", rc);
        u32 blk_idx = le32(idx_raw);
        if (blk_idx >= total_blocks) abort_stage("data_sparse_oob", (long)blk_idx);
        rc = read_full((int)sfd, g_blk, 4096);
        if (rc) abort_stage("data_sparse_blk", rc);
        rc = pwrite_full((int)bfd, g_blk, 4096, (u64)blk_idx * 4096ULL);
        if (rc) abort_stage("data_backing_pwrite", rc);
    }
    close_fd((int)sfd);

    u32 lmaj = 0, lmin = 0;
    wait_blk("/dev/loop0", &lmaj, &lmin, "loop0_wait");
    if (lmaj != 7 || lmin != 0) abort_stage("loop0_rdev", (long)lmaj);

    long lfd = S4(openat, -100, "/dev/loop0", 2 | 02000000, 0);
    if (lfd < 0) abort_stage("loop0_open", lfd);
    rc = syscall6(__NR_ioctl, lfd, LOOP_SET_FD, bfd, 0, 0, 0);
    if (rc) abort_stage("loop0_set_fd", rc);

    struct loop_info64 linfo;
    memset(&linfo, 0, sizeof(linfo));
    rc = syscall6(__NR_ioctl, lfd, LOOP_GET_STATUS64, (long)&linfo, 0, 0, 0);
    if (rc) abort_stage("loop0_get_status", rc);
    linfo.lo_flags |= LO_FLAGS_AUTOCLEAR;
    rc = syscall6(__NR_ioctl, lfd, LOOP_SET_STATUS64, (long)&linfo, 0, 0, 0);
    if (rc) abort_stage("loop0_set_status", rc);
    close_fd((int)bfd);

    mount_req("/dev/loop0", "/newroot/data", "f2fs",
              MS_NOSUID | MS_NODEV | MS_NOATIME,
              "usrquota,grpquota,prjquota", "data_f2fs_mount");
    close_fd((int)lfd);

    struct statfs dsf;
    if (S(statfs, "/newroot/data", &dsf, 0) || (u32)dsf.f_type != F2FS_SUPER_MAGIC)
        abort_stage("data_f2fs_statfs", (long)(u32)dsf.f_type);

    /* Apply exact commercial /data root metadata (1000:1000 0771 + raw security.selinux xattr) */
    rc = syscall6(__NR_fchownat, -100, (long)"/newroot/data", 1000, 1000, AT_SYMLINK_NOFOLLOW, 0);
    if (rc) abort_stage("data_f2fs_chown", rc);
    rc = syscall6(__NR_fchmodat, -100, (long)"/newroot/data", 0771, 0, 0, 0);
    if (rc) abort_stage("data_f2fs_chmod", rc);
    rc = syscall6(__NR_lsetxattr, (long)"/newroot/data", (long)"security.selinux",
                  (long)data_sel, sel_len, 0, 0);
    if (rc) abort_stage("data_f2fs_setxattr", rc);
    memset(data_sel, 0, sizeof(data_sel));

    struct statx dst;
    memset(&dst, 0, sizeof(dst));
    int src = statx_path("/newroot/data", &dst, 1);
    if (src || (dst.stx_mode & 0170000) != 0040000 ||
        (dst.stx_mode & 07777) != 0771 || dst.stx_uid != 1000 || dst.stx_gid != 1000)
        abort_stage("data_f2fs_stat", src);

    rc = syscall6(__NR_unlinkat, -100, (long)"/data_backing/data.f2fs", 0, 0, 0, 0);
    if (rc) abort_stage("data_backing_unlink", rc);
    rc = S(umount2, "/data_backing", MNT_DETACH, 0);
    if (rc) abort_stage("data_backing_umount", rc);

    /* Emit both backward-compatible V4 marker and V7 F2FS marker */
    Line l = {{0}, 0};
    ls(&l, "ADR001V7_INIT_DATA_F2FS loop=/dev/loop0 mode=ram persisted_boot=0 blocks="); lu(&l, total_blocks);
    ls(&l, " sparse_blocks="); lu(&l, nz_blocks);
    ls(&l, " fstype=f2fs ftype=0xf2f52010 uid=1000 gid=1000 mode=0771 selinux_xattr_len=");
    li(&l, sel_len);
    lc(&l, ' ');
    send_line(&l);
}

static void setup_ram_mounts(void)
{
    setup_ram_data_f2fs();
    mount_req("tmpfs", "/newroot/tmp", "tmpfs", MS_NOSUID | MS_NODEV,
              "size=67108864,mode=1777", "tmp_mount");
    mount_req("tmpfs", "/newroot/dev", "tmpfs", MS_NOSUID | MS_NOEXEC,
              "size=16777216,mode=0755", "dev_mount");
    mark("RAM_MOUNTS data=4608MiB_f2fs_ram tmp=64MiB dev=16MiB");
    struct { const char *p; unsigned m; u32 ma, mi; } nodes[] = {
        {"/newroot/dev/console", 0600, 5, 1},
        {"/newroot/dev/null", 0666, 1, 3},
        {"/newroot/dev/zero", 0666, 1, 5},
        {"/newroot/dev/random", 0666, 1, 8},
        {"/newroot/dev/urandom", 0666, 1, 9},
    };
    struct statx st;
    for (unsigned i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
        long mrc = mknod_char(nodes[i].p, nodes[i].m, nodes[i].ma, nodes[i].mi);
        if (mrc) abort_stage("dev_mknod", mrc);
        memset(&st, 0, sizeof(st));
        int src = statx_path(nodes[i].p, &st, 1);
        if (src) abort_stage("dev_verify", src);
        if ((st.stx_mode & 0170000) != 0020000 ||
            (st.stx_mode & 07777) != nodes[i].m ||
            st.stx_rdev_major != nodes[i].ma || st.stx_rdev_minor != nodes[i].mi ||
            st.stx_uid != 0 || st.stx_gid != 0)
            abort_stage("dev_verify", 0);
    }
    mark("DEVNODES count=5 ok=1");
}

#include "v4_probe.h"
#include "v5_probe.h"
#include "v5b_probe.h"
#include "v6_probe.h"
#include "v7_probe.h"

static void v7b_emit_huks_diag(int tick)
{
    int huks_pid = 0;
    int map_hdi = 0, map_ca = 0;
    long dfd = S4(openat, -100, "/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            for (long off = 0; off < n;) {
                u16 reclen = (u16)(dbuf[off + 16] | ((u16)dbuf[off + 17] << 8));
                const char *dname = (const char *)(dbuf + off + 19);
                off += reclen;
                if (dname[0] < '1' || dname[0] > '9') continue;
                char pbuf[64], cbuf[64];
                char *q = pbuf;
                const char *a = "/proc/"; while (*a) *q++ = *a++;
                const char *b = dname; while (*b && q < pbuf + 48) *q++ = *b++;
                const char *c = "/comm"; while (*c) *q++ = *c++;
                *q = 0;
                int cn = cat_file(pbuf, cbuf, sizeof(cbuf) - 1);
                if (cn > 0) {
                    cn = v4_trim(cbuf, cn);
                    cbuf[cn] = 0;
                    if (seq(cbuf, "huks_service") == 0) {
                        int pid = 0;
                        for (const char *p = dname; *p >= '0' && *p <= '9'; p++)
                            pid = pid * 10 + (*p - '0');
                        huks_pid = pid;
                        break;
                    }
                }
            }
            if (huks_pid > 0) break;
        }
        close_fd((int)dfd);
    }

    if (huks_pid > 0) {
        char mpath[64];
        Line mp = {{0}, 0};
        ls(&mp, "/proc/"); li(&mp, huks_pid); ls(&mp, "/maps");
        mp.b[mp.n] = 0;
        memcpy(mpath, mp.b, (usize)mp.n + 1);
        long mfd = S4(openat, -100, mpath, O_RDONLY | O_CLOEXEC, 0);
        if (mfd >= 0) {
            static char mbuf[65536];
            long got = 0;
            for (;;) {
                long r = S(read, (int)mfd, mbuf + got, sizeof(mbuf) - 1 - (usize)got);
                if (r <= 0) break;
                got += r;
                if ((usize)got >= sizeof(mbuf) - 1) break;
            }
            mbuf[got] = 0;
            close_fd((int)mfd);
            if (v5b_substr(mbuf, "libhuks_hdi_service_1.1.z.so")) map_hdi = 1;
            if (v5b_substr(mbuf, "libhuks_ca_hdi.z.so")) map_ca = 1;
        }
    }

    int maindata_files = 0, rkc_files = 0;
    char md_names[160];
    int md_pos = 0;
    md_names[0] = 0;
    struct statx mdst;
    memset(&mdst, 0, sizeof(mdst));
    int md_stat_rc = statx_path("/data/service/el1/public/huks_service/maindata", &mdst, 1);
    long mdfd = S4(openat, -100, "/data/service/el1/public/huks_service/maindata",
                   O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (mdfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, mdfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            for (long off = 0; off < n;) {
                u16 reclen = (u16)(dbuf[off + 16] | ((u16)dbuf[off + 17] << 8));
                const char *dname = (const char *)(dbuf + off + 19);
                off += reclen;
                if (dname[0] == '.') continue;
                maindata_files++;
                if (starts(dname, "lab_rkc_")) rkc_files++;
                if (md_pos < 130) {
                    if (md_pos > 0) md_names[md_pos++] = ',';
                    for (int k = 0; dname[k] && md_pos < 155; k++)
                        md_names[md_pos++] = dname[k];
                    md_names[md_pos] = 0;
                }
            }
        }
        close_fd((int)mdfd);
    }

    char tbuf[256];
    int tn = cat_file("/data/service/el1/public/huks_service/maindata/lab_huks_trace.log",
                      tbuf, sizeof(tbuf) - 1);
    if (tn > 0) {
        for (int i = 0; i < tn; i++) {
            if (tbuf[i] == '\n' || tbuf[i] == '\r') tbuf[i] = ';';
        }
        tbuf[tn] = 0;
    } else {
        tbuf[0] = 0;
    }

    Line hl = {{0}, 0};
    ls(&hl, "ADR001V7B_PROBE_HUKS tick="); li(&hl, tick);
    ls(&hl, " pid="); li(&hl, huks_pid);
    ls(&hl, " map_hdi="); li(&hl, map_hdi);
    ls(&hl, " map_ca="); li(&hl, map_ca);
    ls(&hl, " md_uid="); lu(&hl, md_stat_rc == 0 ? mdst.stx_uid : 99999);
    ls(&hl, " md_mode="); v4_loct(&hl, md_stat_rc == 0 ? (mdst.stx_mode & 07777) : 0);
    ls(&hl, " maindata_files="); li(&hl, maindata_files);
    ls(&hl, " rkc_files="); li(&hl, rkc_files);
    ls(&hl, " names="); ls(&hl, md_pos > 0 ? md_names : "empty");
    ls(&hl, " trace_rc="); li(&hl, tn);
    ls(&hl, " trace="); ls(&hl, tn > 0 ? tbuf : "none");
    send_line(&hl);
}

static void v7b_emit_audio_diag(int tick)
{
    int audio_pid = 0;
    int map_vdi = 0, map_vendor = 0;
    long dfd = S4(openat, -100, "/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            for (long off = 0; off < n;) {
                u16 reclen = (u16)(dbuf[off + 16] | ((u16)dbuf[off + 17] << 8));
                const char *dname = (const char *)(dbuf + off + 19);
                off += reclen;
                if (dname[0] < '1' || dname[0] > '9') continue;
                char pbuf[64], cbuf[64];
                char *q = pbuf;
                const char *a = "/proc/"; while (*a) *q++ = *a++;
                const char *b = dname; while (*b && q < pbuf + 48) *q++ = *b++;
                const char *c = "/comm"; while (*c) *q++ = *c++;
                *q = 0;
                int cn = cat_file(pbuf, cbuf, sizeof(cbuf) - 1);
                if (cn > 0) {
                    cn = v4_trim(cbuf, cn);
                    cbuf[cn] = 0;
                    if (seq(cbuf, "audio_host") == 0) {
                        int pid = 0;
                        for (const char *p = dname; *p >= '0' && *p <= '9'; p++)
                            pid = pid * 10 + (*p - '0');
                        audio_pid = pid;
                        break;
                    }
                }
            }
            if (audio_pid > 0) break;
        }
        close_fd((int)dfd);
    }
    if (audio_pid > 0) {
        char mpath[64];
        Line mp = {{0}, 0};
        ls(&mp, "/proc/"); li(&mp, audio_pid); ls(&mp, "/maps");
        mp.b[mp.n] = 0;
        memcpy(mpath, mp.b, (usize)mp.n + 1);
        long mfd = S4(openat, -100, mpath, O_RDONLY | O_CLOEXEC, 0);
        if (mfd >= 0) {
            static char mbuf[65536];
            long got = 0;
            for (;;) {
                long r = S(read, (int)mfd, mbuf + got, sizeof(mbuf) - 1 - (usize)got);
                if (r <= 0) break;
                got += r;
                if ((usize)got >= sizeof(mbuf) - 1) break;
            }
            mbuf[got] = 0;
            close_fd((int)mfd);
            if (v5b_substr(mbuf, "libaudio_primary_impl.z.so")) map_vdi = 1;
            if (v5b_substr(mbuf, "libaudio_primary_impl_vendor.z.so")) map_vendor = 1;
        }
    }
    Line al = {{0}, 0};
    ls(&al, "ADR001V7B_PROBE_AUDIO tick="); li(&al, tick);
    ls(&al, " pid="); li(&al, audio_pid);
    ls(&al, " map_vdi="); li(&al, map_vdi);
    ls(&al, " map_vendor="); li(&al, map_vendor);
    send_line(&al);
}

static int v7c_count_dir_entries(const char *path)
{
    int cnt = 0;
    long dfd = S4(openat, -100, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) return -1;
    u8 dbuf[2048];
    for (;;) {
        long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
        if (n <= 0) break;
        for (long off = 0; off < n;) {
            u16 reclen = (u16)(dbuf[off + 16] | ((u16)dbuf[off + 17] << 8));
            const char *dname = (const char *)(dbuf + off + 19);
            off += reclen;
            if (dname[0] == '.') continue;
            cnt++;
        }
    }
    close_fd((int)dfd);
    return cnt;
}


/* ADR-001-V8a read-only guest network & newly installed bundle telemetry. */
struct v8a_ifreq {
    char ifr_name[16];
    u16 sin_family;
    u16 sin_port;
    u8 sin_addr[4];
    u8 pad[16];
};

static void v8a_trim_first_line(char *buf, int n)
{
    if (n <= 0) { buf[0] = 0; return; }
    for (int i = 0; i < n; i++) {
        if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == 0) {
            buf[i] = 0;
            return;
        }
    }
    buf[n - 1] = 0;
}

static void v8a_emit_net_diag(int tick)
{
    char oper[32], carr[16], route[4096], netdev[4096];
    int rn;
    oper[0] = 0; carr[0] = 0;
    rn = cat_file("/sys/class/net/eth0/operstate", oper, sizeof(oper) - 1);
    if (rn > 0) { oper[rn] = 0; v8a_trim_first_line(oper, rn + 1); }
    else { oper[0] = 'm'; oper[1] = 'i'; oper[2] = 's'; oper[3] = 's'; oper[4] = 0; }

    rn = cat_file("/sys/class/net/eth0/carrier", carr, sizeof(carr) - 1);
    if (rn > 0) { carr[rn] = 0; v8a_trim_first_line(carr, rn + 1); }
    else { carr[0] = '?'; carr[1] = 0; }

    int ip_ok = 0;
    u8 ipb[4] = {0, 0, 0, 0};
    long sfd = S(socket, 2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
    if (sfd >= 0) {
        struct v8a_ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        ifr.ifr_name[0] = 'e'; ifr.ifr_name[1] = 't'; ifr.ifr_name[2] = 'h'; ifr.ifr_name[3] = '0';
        if (S(ioctl, sfd, 0x8915 /* SIOCGIFADDR */, &ifr) == 0) {
            ip_ok = 1;
            for (int i = 0; i < 4; i++) ipb[i] = ifr.sin_addr[i];
        }
        close_fd((int)sfd);
    }

    int def_gw = 0;
    rn = cat_file("/proc/net/route", route, sizeof(route) - 1);
    if (rn > 0) {
        route[rn] = 0;
        for (int i = 0; i < rn; ) {
            int ls0 = i;
            while (i < rn && route[i] != '\n') i++;
            int le0 = i;
            if (i < rn) i++;
            if (le0 - ls0 >= 14 && starts(route + ls0, "eth0\t00000000\t")) {
                def_gw = 1;
                break;
            }
        }
    }

    u64 rx_bytes = 0, tx_bytes = 0;
    (void)netdev;
    {
        char sb[48];
        int sn = cat_file("/sys/class/net/eth0/statistics/rx_bytes", sb, sizeof(sb) - 1);
        if (sn > 0) {
            sb[sn] = 0;
            for (int k = 0; k < sn && sb[k] >= '0' && sb[k] <= '9'; k++)
                rx_bytes = rx_bytes * 10ULL + (u64)(sb[k] - '0');
        }
        sn = cat_file("/sys/class/net/eth0/statistics/tx_bytes", sb, sizeof(sb) - 1);
        if (sn > 0) {
            sb[sn] = 0;
            for (int k = 0; k < sn && sb[k] >= '0' && sb[k] <= '9'; k++)
                tx_bytes = tx_bytes * 10ULL + (u64)(sb[k] - '0');
        }
    }

    int pub_bundles = 0;
    int dfd = (int)S4(openat, -100, "/data/app/el1/bundle/public", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        char dbuf[4096];
        for (;;) {
            long nr = S(getdents64, dfd, dbuf, sizeof(dbuf));
            if (nr <= 0) break;
            long off = 0;
            while (off < nr) {
                u16 rlen = *(u16 *)(dbuf + off + 16);
                const char *nm = dbuf + off + 19;
                if (rlen == 0) break;
                if (nm[0] != '.') {
                    pub_bundles++;
                    if (tick >= 3 &&
                        !starts(nm, "com.huawei.") &&
                        !starts(nm, "com.ohos.") &&
                        !starts(nm, "ohos.") &&
                        !starts(nm, "com.hisilicon.")) {
                        Line bl = {{0}, 0};
                        ls(&bl, "ADR001V8A_EXTRA_BUNDLE tick="); li(&bl, tick);
                        ls(&bl, " name="); ls(&bl, nm); lc(&bl, ' ');
                        send_line(&bl);
                    }
                }
                off += rlen;
            }
        }
        close_fd(dfd);
    }

    Line l = {{0}, 0};
    ls(&l, "ADR001V8A_NET_DIAG tick="); li(&l, tick);
    ls(&l, " oper="); ls(&l, oper);
    ls(&l, " carrier="); ls(&l, carr);
    ls(&l, " ip=");
    if (ip_ok) {
        lu(&l, ipb[0]); lc(&l, '.'); lu(&l, ipb[1]); lc(&l, '.');
        lu(&l, ipb[2]); lc(&l, '.'); lu(&l, ipb[3]);
    } else {
        ls(&l, "none");
    }
    ls(&l, " def_gw="); li(&l, def_gw);
    ls(&l, " rx="); lu(&l, rx_bytes);
    ls(&l, " tx="); lu(&l, tx_bytes);
    ls(&l, " pub_bundles="); li(&l, pub_bundles);
    lc(&l, ' ');
    send_line(&l);
}

static int v8b_count_dir_entries(const char *dir)
{
    int cnt = 0;
    long dfd = S4(openat, -100, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) return -1;
    u8 dbuf[4096];
    for (;;) {
        long nr = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
        if (nr <= 0) break;
        long off = 0;
        while (off < nr) {
            u16 rlen = (u16)(dbuf[off + 16] | ((u16)dbuf[off + 17] << 8));
            const char *nm = (const char *)(dbuf + off + 19);
            if (rlen == 0) break;
            if (nm[0] != '.') cnt++;
            off += rlen;
        }
    }
    close_fd((int)dfd);
    return cnt;
}

static u64 v8b_fnv1a64(const char *s, int n)
{
    u64 h = 14695981039346656037ULL;
    for (int i = 0; i < n; i++) {
        h ^= (u64)(u8)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static const char *v8b_find_str(const char *hay, const char *ndl)
{
    if (!hay || !ndl || !*ndl) return 0;
    for (const char *p = hay; *p; p++) {
        const char *a = p, *b = ndl;
        while (*a && *b && *a == *b) { a++; b++; }
        if (!*b) return p;
    }
    return 0;
}

static int v8b_is_uuid36(const char *s, int n)
{
    if (n != 36) return 0;
    if (s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-') return 0;
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) continue;
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return 0;
    }
    return 1;
}

static void v8b_scan_odid_in_dir(const char *dir, int *out_len, u64 *out_hash)
{
    if (*out_len > 0) return;
    long dfd = S4(openat, -100, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) return;
    static char xbuf[16384];
    u8 dbuf[4096];
    for (;;) {
        long nr = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
        if (nr <= 0) break;
        long off = 0;
        while (off < nr && *out_len == 0) {
            u16 rlen = (u16)(dbuf[off + 16] | ((u16)dbuf[off + 17] << 8));
            const char *nm = (const char *)(dbuf + off + 19);
            if (rlen == 0) break;
            off += rlen;
            if (nm[0] == '.') continue;
            char fp[256];
            char *q = fp;
            const char *p1 = dir; while (*p1 && (q - fp) < 200) *q++ = *p1++;
            if (q > fp && *(q - 1) != '/') *q++ = '/';
            const char *p2 = nm; while (*p2 && (q - fp) < 250) *q++ = *p2++;
            *q = 0;
            int n = cat_file(fp, xbuf, sizeof(xbuf) - 1);
            if (n <= 0) continue;
            xbuf[n] = 0;
            /* Scan for an exact 36-char UUID following an odid/ODID key (immune to directory order). */
            const char *cur = xbuf;
            while (*cur && *out_len == 0) {
                const char *h1 = v8b_find_str(cur, "ODID");
                const char *h2 = v8b_find_str(cur, "odid");
                const char *hit = 0;
                if (h1 && h2) hit = (h1 < h2) ? h1 : h2;
                else hit = h1 ? h1 : h2;
                if (!hit) break;
                const char *v = v8b_find_str(hit, "value=\"");
                if (v && (v - hit) < 120) {
                    v += 7;
                    int vl = 0;
                    while (v[vl] && v[vl] != '"' && vl < 64) vl++;
                    if (v8b_is_uuid36(v, vl)) {
                        *out_len = vl;
                        *out_hash = v8b_fnv1a64(v, vl);
                        break;
                    }
                }
                const char *gt = hit;
                while (*gt && *gt != '>' && (gt - hit) < 120) gt++;
                if (*gt == '>') {
                    gt++;
                    int vl = 0;
                    while (gt[vl] && gt[vl] != '<' && gt[vl] != '\n' && vl < 64) vl++;
                    if (v8b_is_uuid36(gt, vl)) {
                        *out_len = vl;
                        *out_hash = v8b_fnv1a64(gt, vl);
                        break;
                    }
                }
                cur = hit + 4;
            }
        }
    }
    close_fd((int)dfd);
}

static int v8b_pid_has_gid(int pid, int target_gid)
{
    if (pid <= 0) return 0;
    Line p = {{0}, 0};
    ls(&p, "/proc/"); li(&p, pid); ls(&p, "/status");
    p.b[p.n] = 0;
    char sbuf[4096];
    int n = cat_file(p.b, sbuf, sizeof(sbuf) - 1);
    if (n <= 0) return 0;
    sbuf[n] = 0;
    const char *g = v8b_find_str(sbuf, "Groups:");
    if (!g) return 0;
    g += 7;
    while (*g && *g != '\n') {
        while (*g == ' ' || *g == '\t') g++;
        if (*g < '0' || *g > '9') break;
        int v = 0;
        while (*g >= '0' && *g <= '9') {
            v = v * 10 + (*g - '0');
            g++;
        }
        if (v == target_gid) return 1;
    }
    return 0;
}

static void v8b_emit_identity_probe(int tick)
{
    int hwid_pid = 0, devauth_pid = 0, dcm_pid = 0, cloudauth_pid = 0, huks_pid = 0, devinfo_pid = 0;
    long dfd = S4(openat, -100, "/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            for (long off = 0; off < n;) {
                u16 reclen = (u16)(dbuf[off + 16] | ((u16)dbuf[off + 17] << 8));
                const char *dname = (const char *)(dbuf + off + 19);
                off += reclen;
                if (dname[0] < '1' || dname[0] > '9') continue;
                char pbuf[64], cbuf[64];
                char *q = pbuf;
                const char *a = "/proc/"; while (*a) *q++ = *a++;
                const char *b = dname; while (*b && q < pbuf + 48) *q++ = *b++;
                const char *c = "/comm"; while (*c) *q++ = *c++;
                *q = 0;
                int cn = cat_file(pbuf, cbuf, sizeof(cbuf) - 1);
                if (cn > 0) {
                    cn = v4_trim(cbuf, cn);
                    cbuf[cn] = 0;
                    int pid = 0;
                    for (const char *pp = dname; *pp >= '0' && *pp <= '9'; pp++)
                        pid = pid * 10 + (*pp - '0');
                    if (seq(cbuf, "huawei_id_svc") == 0) hwid_pid = pid;
                    else if (seq(cbuf, "deviceauth_serv") == 0 || seq(cbuf, "deviceauth_service") == 0) devauth_pid = pid;
                    else if (seq(cbuf, "dcm_service") == 0) dcm_pid = pid;
                    else if (seq(cbuf, "cloudinterfacea") == 0 || seq(cbuf, "cloudinterfaceauth") == 0) cloudauth_pid = pid;
                    else if (seq(cbuf, "huks_service") == 0) huks_pid = pid;
                    else if (seq(cbuf, "deviceinfoserv") == 0 || seq(cbuf, "deviceinfoservi") == 0) devinfo_pid = pid;
                }
            }
        }
        close_fd((int)dfd);
    }

    int hwid_files = v8b_count_dir_entries("/data/service/el1/public/huaweiid/files");
    int devauth_files = v8b_count_dir_entries("/data/service/el1/public/deviceauth");
    int huks_files = v8b_count_dir_entries("/data/service/el1/public/huks_service/maindata");
    int huks_rkc_files = v8b_count_dir_entries("/data/service/el1/public/huks_service/rkc");
    int dcm_files = v8b_count_dir_entries("/data/service/el1/public/device_cert_manager_server");
    int acct_files = v8b_count_dir_entries("/data/service/el1/public/account");
    int push_pref_files = v8b_count_dir_entries("/data/service/el1/public/push/push_manager_service/preferences");
    int ha_pref_files = v8b_count_dir_entries("/data/service/el1/public/hianalytics/preferences");

    int odid_len = 0;
    u64 odid_hash = 0;
    v8b_scan_odid_in_dir("/data/service/el1/public/push/push_manager_service/preferences", &odid_len, &odid_hash);
    v8b_scan_odid_in_dir("/data/service/el1/public/hianalytics/preferences", &odid_len, &odid_hash);
    int hwid_devpriv = v8b_pid_has_gid(hwid_pid, 1053);

    Line l = {{0}, 0};
    ls(&l, "ADR001V8B_ID_DIAG tick="); li(&l, tick);
    ls(&l, " data_mode="); ls(&l, g_data_persist ? "persist" : "ram");
    ls(&l, " persisted_boot="); li(&l, g_persisted_boot);
    ls(&l, " hwid_files="); li(&l, hwid_files);
    ls(&l, " devauth_files="); li(&l, devauth_files);
    ls(&l, " huks_files="); li(&l, huks_files);
    ls(&l, " huks_rkc_files="); li(&l, huks_rkc_files);
    ls(&l, " dcm_files="); li(&l, dcm_files);
    ls(&l, " acct_files="); li(&l, acct_files);
    ls(&l, " push_pref_files="); li(&l, push_pref_files);
    ls(&l, " ha_pref_files="); li(&l, ha_pref_files);
    ls(&l, " odid_len="); li(&l, odid_len);
    ls(&l, " odid_fnv64="); lx(&l, odid_hash);
    ls(&l, " hwid_pid="); li(&l, hwid_pid);
    ls(&l, " hwid_has_devpriv="); li(&l, hwid_devpriv);
    ls(&l, " devauth_pid="); li(&l, devauth_pid);
    ls(&l, " dcm_pid="); li(&l, dcm_pid);
    ls(&l, " cloudauth_pid="); li(&l, cloudauth_pid);
    ls(&l, " huks_pid="); li(&l, huks_pid);
    ls(&l, " devinfo_pid="); li(&l, devinfo_pid);
    lc(&l, ' ');
    send_line(&l);
}

static void v8b_emit_identity_params(int tick)
{
    v7_run_param_get(tick, "ohos.boot.sn");
    v7_run_param_get(tick, "const.product.udid");
    v7_run_param_get(tick, "const.product.devUdid");
    v7_run_param_get(tick, "const.product.model");
    v7_run_param_get(tick, "const.software.model");
    v7_run_param_get(tick, "const.product.software.version");
    v7_run_param_get(tick, "const.product.manufacturer");
    v7_run_param_get(tick, "const.product.brand");
    v7_run_param_get(tick, "const.product.name");
    v7_run_param_get(tick, "const.build.characteristics");
    v7_run_param_get(tick, "const.comp.hl.product_cust_version");
    v7_run_param_get(tick, "const.comp.hl.product_preload_version");
}

struct v8b_sent_gz {
    char name[64];
    long size;
};
static struct v8b_sent_gz g_v8b_post_sent[16];
static int g_v8b_post_sent_n = 0;

static void v8b_hold_wakelock_path(const char *path)
{
    /* Hold a standard Linux kernel wakelock (/sys/power/wake_lock, CONFIG_PM_WAKELOCKS=y)
     * before SELinux policy loads so powermgr's idle timeout never freezes the VZ guest
     * into s2idle (where macOS VirtIO mouse clicks cannot wake a frozen guest). */
    long fd = S4(openat, -100, path, 1 | O_CLOEXEC, 0);
    long wrc = fd;
    if (fd >= 0) {
        static const char tag[] = "hoa_v8b_lab_keepalive";
        wrc = wr((int)fd, tag, sizeof(tag) - 1);
        close_fd((int)fd);
    }
    Line l = {{0}, 0};
    ls(&l, "ADR001V8B_WAKELOCK rc="); li(&l, wrc); lc(&l, ' ');
    send_line(&l);
}

static void v8b_hold_wakelock(void)
{
    long fd = S4(openat, -100, "/sys/power/wake_lock", 1 | O_CLOEXEC, 0);
    if (fd >= 0) {
        static const char tag[] = "hoa_v8b_lab_keepalive";
        (void)wr((int)fd, tag, sizeof(tag) - 1);
        close_fd((int)fd);
    }
}

static void v8b_stream_post_hilog_to_hvc1(int lap)
{
    char *av_ref[] = {"/system/bin/hilog", "-w", "refresh", 0};
    long nb = 0;
    int rrc = v5b_run_hilog_logd(av_ref, -1, &nb);
    delay_ms(300);

    long pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    if (pfd < 0) {
        (void)mknod_char("/dev/hvc1", 0600, 229, 1);
        pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    }
    if (pfd < 0) return;

    int sent_files = 0;
    long sent_bytes = 0;
    long dfd = S4(openat, -100, "/data/log/hilog", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        u8 dbuf[4096];
        int began = 0;
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n && sent_bytes < 4096 * 1024) {
                u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                const char *name = (const char *)(dbuf + pos + 19);
                pos += reclen;
                if (!starts(name, "v8b_post.")) continue;
                usize nl = slen(name);
                if (nl < 12 || name[nl - 3] != '.' || name[nl - 2] != 'g' || name[nl - 1] != 'z') continue;
                char fp[160];
                char *q = fp;
                const char *pr = "/data/log/hilog/"; while (*pr) *q++ = *pr++;
                const char *nm = name; while (*nm && (q - fp) < 155) *q++ = *nm++;
                *q = 0;
                struct statx st;
                memset(&st, 0, sizeof(st));
                long fsz = (statx_path(fp, &st, 1) == 0) ? (long)st.stx_size : 0;
                if (fsz <= 0 || fsz > 2048 * 1024) continue;
                int slot = -1;
                for (int i = 0; i < g_v8b_post_sent_n; i++) {
                    if (seq(g_v8b_post_sent[i].name, name) == 0) { slot = i; break; }
                }
                if (slot >= 0 && g_v8b_post_sent[slot].size == fsz) continue;
                if (!began) {
                    const char *hdr = "\n===HOA_V6_DIAG_BEGIN===\n";
                    (void)wr((int)pfd, hdr, slen(hdr));
                    began = 1;
                }
                v6_stream_file_b64_to_fd(fp, name, (int)pfd, fsz);
                sent_files++;
                sent_bytes += fsz;
                if (slot < 0 && g_v8b_post_sent_n < 16) {
                    slot = g_v8b_post_sent_n++;
                    usize k = 0;
                    while (name[k] && k < 63) { g_v8b_post_sent[slot].name[k] = name[k]; k++; }
                    g_v8b_post_sent[slot].name[k] = 0;
                }
                if (slot >= 0) g_v8b_post_sent[slot].size = fsz;
            }
        }
        if (began) {
            const char *ftr = "\n===HOA_V6_DIAG_END===\n";
            (void)wr((int)pfd, ftr, slen(ftr));
        }
        close_fd((int)dfd);
    }
    close_fd((int)pfd);

    Line l = {{0}, 0};
    ls(&l, "ADR001V8B_POST_HILOG lap="); li(&l, lap);
    ls(&l, " refresh_rc="); li(&l, rrc);
    ls(&l, " files="); li(&l, sent_files);
    ls(&l, " bytes="); li(&l, sent_bytes);
    lc(&l, ' ');
    send_line(&l);
}

static void v7c_emit_auth_diag(int tick)
{
    int ua_pid = 0, pa_pid = 0, uiam_pid = 0;
    int pwr_pid = 0, vib_pid = 0, lgt_pid = 0;
    int ua_map_drv = 0, ua_map_svc = 0, pa_map_drv = 0, pa_map_svc = 0;
    long dfd = S4(openat, -100, "/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            for (long off = 0; off < n;) {
                u16 reclen = (u16)(dbuf[off + 16] | ((u16)dbuf[off + 17] << 8));
                const char *dname = (const char *)(dbuf + off + 19);
                off += reclen;
                if (dname[0] < '1' || dname[0] > '9') continue;
                char pbuf[64], cbuf[64];
                char *q = pbuf;
                const char *a = "/proc/"; while (*a) *q++ = *a++;
                const char *b = dname; while (*b && q < pbuf + 48) *q++ = *b++;
                const char *c = "/comm"; while (*c) *q++ = *c++;
                *q = 0;
                int cn = cat_file(pbuf, cbuf, sizeof(cbuf) - 1);
                if (cn > 0) {
                    cn = v4_trim(cbuf, cn);
                    cbuf[cn] = 0;
                    int pid = 0;
                    for (const char *p = dname; *p >= '0' && *p <= '9'; p++)
                        pid = pid * 10 + (*p - '0');
                    if (seq(cbuf, "user_auth_host") == 0) ua_pid = pid;
                    else if (seq(cbuf, "pin_auth_host") == 0) pa_pid = pid;
                    else if (seq(cbuf, "useriam") == 0) uiam_pid = pid;
                    else if (seq(cbuf, "power_host") == 0) pwr_pid = pid;
                    else if (seq(cbuf, "vibrator_host") == 0) vib_pid = pid;
                    else if (seq(cbuf, "light_host") == 0) lgt_pid = pid;
                }
            }
        }
        close_fd((int)dfd);
    }
    static char mbuf[65536];
    if (ua_pid > 0) {
        Line mp = {{0}, 0};
        ls(&mp, "/proc/"); li(&mp, ua_pid); ls(&mp, "/maps");
        mp.b[mp.n] = 0;
        long mfd = S4(openat, -100, mp.b, O_RDONLY | O_CLOEXEC, 0);
        if (mfd >= 0) {
            long got = 0;
            for (;;) {
                long r = S(read, (int)mfd, mbuf + got, sizeof(mbuf) - 1 - (usize)got);
                if (r <= 0) break;
                got += r;
                if ((usize)got >= sizeof(mbuf) - 1) break;
            }
            mbuf[got] = 0;
            close_fd((int)mfd);
            if (v5b_substr(mbuf, "libuser_auth_driver.z.so")) ua_map_drv = 1;
            if (v5b_substr(mbuf, "libuser_auth_interface_service_4.0.z.so")) ua_map_svc = 1;
        }
    }
    if (pa_pid > 0) {
        Line mp = {{0}, 0};
        ls(&mp, "/proc/"); li(&mp, pa_pid); ls(&mp, "/maps");
        mp.b[mp.n] = 0;
        long mfd = S4(openat, -100, mp.b, O_RDONLY | O_CLOEXEC, 0);
        if (mfd >= 0) {
            long got = 0;
            for (;;) {
                long r = S(read, (int)mfd, mbuf + got, sizeof(mbuf) - 1 - (usize)got);
                if (r <= 0) break;
                got += r;
                if ((usize)got >= sizeof(mbuf) - 1) break;
            }
            mbuf[got] = 0;
            close_fd((int)mfd);
            if (v5b_substr(mbuf, "libpin_auth_driver.z.so")) pa_map_drv = 1;
            if (v5b_substr(mbuf, "libpin_auth_interface_service_3.0.z.so")) pa_map_svc = 1;
        }
    }
    int ua_files = v7c_count_dir_entries("/data/service/el1/public/userauth");
    int pa_files = v7c_count_dir_entries("/data/service/el1/public/pinauth");

    Line al = {{0}, 0};
    ls(&al, "ADR001V7C_PROBE_AUTH tick="); li(&al, tick);
    ls(&al, " ua_pid="); li(&al, ua_pid);
    ls(&al, " pa_pid="); li(&al, pa_pid);
    ls(&al, " uiam_pid="); li(&al, uiam_pid);
    ls(&al, " ua_map_drv="); li(&al, ua_map_drv);
    ls(&al, " ua_map_svc="); li(&al, ua_map_svc);
    ls(&al, " pa_map_drv="); li(&al, pa_map_drv);
    ls(&al, " pa_map_svc="); li(&al, pa_map_svc);
    ls(&al, " ua_files="); li(&al, ua_files);
    ls(&al, " pa_files="); li(&al, pa_files);
    ls(&al, " pwr_pid="); li(&al, pwr_pid);
    ls(&al, " vib_pid="); li(&al, vib_pid);
    ls(&al, " lgt_pid="); li(&al, lgt_pid);
    send_line(&al);
}

static void v7b_stream_tagged_frame(const char *tag)
{
    const char *fpath = "/data/vendor/display/hoa_v6_latest.bgra";
    u32 fw = 0, fh = 0, fseq = 0, fseq_after = 0;
    int ok = 0;
    for (int attempt = 0; attempt < 3 && !ok; attempt++) {
        struct statx fst;
        memset(&fst, 0, sizeof(fst));
        if (statx_path(fpath, &fst, 1) != 0 || fst.stx_size < (u64)(16 + 720 * 1280 * 4)) {
            delay_ms(120);
            continue;
        }
        long ffd = S4(openat, -100, fpath, O_RDONLY | O_CLOEXEC, 0);
        if (ffd < 0) break;
        u32 hdr[4] = {0, 0, 0, 0};
        if (S(read, ffd, hdr, sizeof(hdr)) == (long)sizeof(hdr) &&
            hdr[0] == 0x484F4135u && hdr[1] == 720u && hdr[2] == 1280u &&
            fst.stx_size == (u64)(16u + hdr[1] * hdr[2] * 4u)) {
            fw = hdr[1]; fh = hdr[2]; fseq = hdr[3];
            long pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_CLOEXEC, 0);
            if (pfd >= 0) {
                v5b_stream_bgra_b64_fd((int)ffd, (int)pfd, fw, fh, fseq, tag);
                close_fd((int)pfd);
                u32 hdr2[4] = {0, 0, 0, 0};
                long ffd2 = S4(openat, -100, fpath, O_RDONLY | O_CLOEXEC, 0);
                if (ffd2 >= 0) {
                    if (S(read, ffd2, hdr2, sizeof(hdr2)) == (long)sizeof(hdr2))
                        fseq_after = hdr2[3];
                    close_fd((int)ffd2);
                }
                if (fseq_after == fseq) ok = 1;
            }
        }
        close_fd((int)ffd);
        if (!ok) delay_ms(150);
    }
    Line l = {{0}, 0};
    ls(&l, "ADR001V7B_FRAME tag="); ls(&l, tag);
    ls(&l, " ok="); li(&l, ok);
    ls(&l, " seq="); lu(&l, fseq);
    ls(&l, " seq_after="); lu(&l, fseq_after);
    send_line(&l);
}

static void v7b_run_logged_cmd(const char *label, char *const argv[], int uid, int gid, long timeout_ms)
{
    long pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    if (pfd < 0) return;
    Line hdr = {{0}, 0};
    ls(&hdr, "\n===HOA_V7B_CMD_BEGIN name="); ls(&hdr, label); ls(&hdr, "===\n");
    (void)wr((int)pfd, hdr.b, (usize)hdr.n);
    long nbytes = v6_run_cmd_to_fd(argv, (int)pfd, uid, gid, 65536, timeout_ms);
    const char *ftr = "\n===HOA_V7B_CMD_END===\n";
    (void)wr((int)pfd, ftr, slen(ftr));
    close_fd((int)pfd);
    Line cl = {{0}, 0};
    ls(&cl, "ADR001V7B_CMD name="); ls(&cl, label);
    ls(&cl, " bytes="); li(&cl, nbytes);
    send_line(&cl);
}

static void v7b_dump_appfreeze_to_hvc1(void)
{
    long pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    if (pfd < 0) return;
    long dfd = S4(openat, -100, "/data/log/faultlog/faultlogger", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    int dumped = 0;
    if (dfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            for (long pos = 0; pos < n && dumped < 3;) {
                u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                const char *name = (const char *)(dbuf + pos + 19);
                pos += reclen;
                if (!starts(name, "appfreeze-") && !starts(name, "sysfreeze-")) continue;
                char fp[192];
                char *q = fp;
                const char *pr = "/data/log/faultlog/faultlogger/"; while (*pr) *q++ = *pr++;
                const char *nm = name; while (*nm && (q - fp) < 185) *q++ = *nm++;
                *q = 0;
                v6_stream_file_b64_to_fd(fp, name, (int)pfd, 96 * 1024);
                dumped++;
            }
        }
        close_fd((int)dfd);
    }
    close_fd((int)pfd);
    Line l = {{0}, 0};
    ls(&l, "ADR001V7B_APPFREEZE_DUMP count="); li(&l, dumped);
    send_line(&l);
}

static void v7b_run_interactive_probe(void)
{
    v7b_stream_tagged_frame("HOA_V7B_FRAME_PRE_HID");
    {
        char *a[] = {"/system/bin/hidumper", "-s", "WindowManagerService", "-a", "-a", 0};
        v7b_run_logged_cmd("wms_pre", a, -1, -1, 4000);
    }
    /* Tap PIN digits '1' (72, 470) and '2' (360, 470) via native OpenHarmony uinput */
    {
        char *a[] = {"/system/bin/uinput", "-T", "-c", "72", "470", 0};
        v7b_run_logged_cmd("uinput_tap1", a, -1, -1, 3000);
    }
    delay_ms(600);
    {
        char *a[] = {"/system/bin/uinput", "-T", "-c", "360", "470", 0};
        v7b_run_logged_cmd("uinput_tap2", a, -1, -1, 3000);
    }
    delay_ms(600);
    {
        char *a[] = {"/system/bin/uinput", "-K", "-c", "2000", 0};
        v7b_run_logged_cmd("uinput_key", a, -1, -1, 3000);
    }
    delay_ms(1800);
    v7b_stream_tagged_frame("HOA_V7B_FRAME_POST_HID");
    /* Try launching native commercial system apps: Calculator & Settings */
    {
        char *a[] = {"/system/bin/aa", "start", "-b", "com.huawei.hmos.calculator",
                     "-a", "CalculatorAbility", 0};
        v7b_run_logged_cmd("aa_calc", a, -1, -1, 5000);
    }
    delay_ms(2000);
    {
        char *a[] = {"/system/bin/aa", "start", "-b", "com.huawei.hmos.settings",
                     "-a", "com.huawei.hmos.settings.MainAbility", 0};
        v7b_run_logged_cmd("aa_settings", a, -1, -1, 5000);
    }
    delay_ms(3000);
    v6_scan_app_procs(2);
    v7b_stream_tagged_frame("HOA_V7B_FRAME_POST_APP");
    {
        char *a[] = {"/system/bin/hidumper", "-s", "WindowManagerService", "-a", "-a", 0};
        v7b_run_logged_cmd("wms_post", a, -1, -1, 4000);
    }
}


static int v12_copy_file(const char *src, const char *dst)
{
    long in_fd = S4(openat, -100, src, O_RDONLY | O_CLOEXEC, 0);
    if (in_fd < 0) return (int)in_fd;
    (void)syscall6(__NR_unlinkat, -100, (long)dst, 0, 0, 0, 0);
    long out_fd = S4(openat, -100, dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out_fd < 0) { close_fd((int)in_fd); return (int)out_fd; }
    static u8 cbuf[32768];
    int rc = 0;
    for (;;) {
        long r = S(read, (int)in_fd, cbuf, sizeof(cbuf));
        if (r == -4) continue;
        if (r < 0) { rc = (int)r; break; }
        if (r == 0) break;
        long w = wr((int)out_fd, cbuf, (usize)r);
        if (w != r) { rc = (w < 0) ? (int)w : -5; break; }
    }
    close_fd((int)out_fd);
    close_fd((int)in_fd);
    if (rc == 0) {
        (void)syscall6(__NR_fchmodat, -100, (long)dst, 0644, 0, 0, 0);
        (void)syscall6(__NR_fchownat, -100, (long)dst, 2000, 2000, 0, 0);
        static const char ctx[] = "u:object_r:data_local_tmp:s0";
        (void)syscall6(__NR_lsetxattr, (long)dst, (long)"security.selinux",
                       (long)ctx, (long)sizeof(ctx), 0, 0);
    }
    return rc;
}

static void v12_wait_until_ms(long target_ms)
{
    for (;;) {
        long cur = now_ms();
        if (cur < 0 || cur >= target_ms) break;
        long rem = target_ms - cur;
        delay_ms(rem > 500 ? 500 : rem);
    }
}

static void v12_run_app_lifecycle_suite(void)
{
    (void)v12_copy_file;
    Line bl = {{0}, 0};
    ls(&bl, "ADR001V12_APP_SUITE_BEGIN persisted_boot="); li(&bl, g_persisted_boot);
    ls(&bl, " data_persist="); li(&bl, g_data_persist);
    ls(&bl, " t_ms="); li(&bl, now_ms());
    send_line(&bl);

    /* Re-emit pre-switch_root persistent F2FS marker state cleanly after boot */
    {
        Line ml = {{0}, 0};
        ls(&ml, "ADR001V12_PERSIST_MARKER existed="); li(&ml, g_persist_marker_existed);
        ls(&ml, " bytes="); li(&ml, g_persist_marker_bytes);
        ls(&ml, " stage=post_boot");
        send_line(&ml);
    }

    /* Probe consumer-mode SELinux boundary on bm_exec (read-only stat + expected enforcing deny) */
    {
        struct statx bmst, aast;
        memset(&bmst, 0, sizeof(bmst));
        memset(&aast, 0, sizeof(aast));
        int bm_ex = (statx_path("/system/bin/bm", &bmst, 1) == 0) ? 1 : 0;
        int aa_ex = (statx_path("/system/bin/aa", &aast, 1) == 0) ? 1 : 0;
        char dsmm_buf[32] = {0};
        int dn = cat_file("/proc/dsmm/developer", dsmm_buf, sizeof(dsmm_buf) - 1);
        if (dn > 0) dn = v4_trim(dsmm_buf, dn);
        Line sl = {{0}, 0};
        ls(&sl, "ADR001V12_CONSUMER_POLICY bm_exists="); li(&sl, bm_ex);
        ls(&sl, " aa_exists="); li(&sl, aa_ex);
        ls(&sl, " dsmm_dev="); ls(&sl, dn > 0 ? dsmm_buf : "unknown");
        send_line(&sl);
    }

    /* Synchronized with real virtual HID touchscreen + Meta+D Home walkthrough (runner_v12_net.m):
     *   t=91s/93.5s: unlock swipe + neutral tap -> Home Desktop (proven in V12 Boot1 & Boot2)
     *   t=96s:   capture Home Desktop
     *   t=98s:   tap AppGallery (104,1003) [+ Boot1 consent tap @ 110s]
     *   t=122s:  capture AppGallery + scan procs + net stats
     *   t=124.5s: Meta+D (home:0) -> t=129s: tap Huawei Browser (448,1162)
     *   t=152s:  capture Huawei Browser (60.7 MiB, 37 .so + ArkWeb) + scan procs + net stats
     *   t=154.5s: Meta+D (home:0) -> t=159s: tap Settings (616,1003)
     *   t=173s:  capture Settings + scan procs
     *   t=175.5s: Meta+D (home:0) -> t=180s: tap Huawei Music (616,815)
     *   t=196s:  capture Huawei Music (69.7 MiB, 37 .so) + scan procs + net stats */
    v12_wait_until_ms(96000);
    v6_scan_app_procs(9);
    v7b_stream_tagged_frame("HOA_V12_FRAME_DESKTOP");

    v12_wait_until_ms(122000);
    v6_scan_app_procs(10);
    v8a_emit_net_diag(10);
    v7b_stream_tagged_frame("HOA_V12_FRAME_APPGALLERY");

    v12_wait_until_ms(152000);
    v6_scan_app_procs(11);
    v8a_emit_net_diag(11);
    v7b_stream_tagged_frame("HOA_V12_FRAME_BROWSER");

    v12_wait_until_ms(173000);
    v6_scan_app_procs(12);
    v7b_stream_tagged_frame("HOA_V12_FRAME_SETTINGS");

    v12_wait_until_ms(196000);
    v6_scan_app_procs(13);
    v8a_emit_net_diag(13);
    v7b_stream_tagged_frame("HOA_V12_FRAME_MUSIC");

    Line el = {{0}, 0};
    ls(&el, "ADR001V12_APP_SUITE_DONE persisted_boot="); li(&el, g_persisted_boot);
    ls(&el, " t_ms="); li(&el, now_ms());
    send_line(&el);
}

static void v7b_emit_sys_and_datafs(int tick)
{
    /* Emit twice (40 ms apart) so a random concurrent kernel printk interleaving
     * on /dev/console can never corrupt the sole ADR001V4_PROBE_DATAFS / SYS line. */
    v7_emit_sys_and_datafs(tick);
    delay_ms(40);
    v7_emit_sys_and_datafs(tick);
}

static void v7b_start_hilog_persist(void)
{
    /* Do NOT call `hilog -w stop` here: HarmonyOS starts its default compressed
     * hilog.000..005.gz persist task around t=18-20s, so stopping at t=19s raced
     * with it and occasionally truncated hilog.000.gz to ~79 KiB. Starting our
     * named v5b_gfx task without stopping preserves both streams reliably. */
    char *av[] = {"/system/bin/hilog", "-w", "start", "-m", "none", "-f", "v5b_gfx", "-l", "2M", "-n", "1", 0};
    long b = 0;
    int rc = v5b_run_hilog_logd(av, -1, &b);
    Line l = {{0}, 0};
    ls(&l, "ADR001V5B_PROBE_HILOG_START rc="); li(&l, rc);
    ls(&l, " out_bytes="); li(&l, b);
    send_line(&l);
    (void)v5b_start_hilog_persist;
}

static void v7b_dump_ui_diagnostics_to_hvc1(void)
{
    /* Same schema as v7_dump_ui_diagnostics_to_hvc1 (HOA_V6_DIAG_BEGIN/END) but
     * with an 8 MiB hilog .gz budget so late t=85-110s HID/MMI/app-launch logs in
     * hilog.005..007.gz are never truncated by the 4 MiB V7a cap. */
    long pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    if (pfd < 0) {
        (void)mknod_char("/dev/hvc1", 0600, 229, 1);
        pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    }
    if (pfd < 0) return;

    const char *hdr = "\n===HOA_V6_DIAG_BEGIN===\n";
    (void)wr((int)pfd, hdr, slen(hdr));

    long gz_total = 0;
    long dfd = S4(openat, -100, "/data/log/hilog", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n && gz_total < 8192 * 1024) {
                u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                const char *name = (const char *)(dbuf + pos + 19);
                pos += reclen;
                if (seq(name, ".") == 0 || seq(name, "..") == 0) continue;
                usize nl = slen(name);
                int is_gz = (nl >= 3 && name[nl - 3] == '.' && name[nl - 2] == 'g' && name[nl - 1] == 'z');
                if (!is_gz) continue;
                char fp[160];
                char *q = fp;
                const char *pr = "/data/log/hilog/"; while (*pr) *q++ = *pr++;
                const char *nm = name; while (*nm && (q - fp) < 155) *q++ = *nm++;
                *q = 0;
                struct statx st;
                memset(&st, 0, sizeof(st));
                long fsz = (statx_path(fp, &st, 1) == 0) ? (long)st.stx_size : 0;
                if (fsz > 0 && fsz <= 1536 * 1024) {
                    v6_stream_file_b64_to_fd(fp, name, (int)pfd, fsz);
                    gz_total += fsz;
                }
            }
        }
        close_fd((int)dfd);
    }

    long fl_total = 0;
    long fdfd = S4(openat, -100, "/data/log/faultlog/faultlogger", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fdfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, fdfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n && fl_total < 512 * 1024) {
                u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                const char *name = (const char *)(dbuf + pos + 19);
                pos += reclen;
                if (seq(name, ".") == 0 || seq(name, "..") == 0) continue;
                char fp[192];
                char *q = fp;
                const char *pr = "/data/log/faultlog/faultlogger/"; while (*pr) *q++ = *pr++;
                const char *nm = name; while (*nm && (q - fp) < 185) *q++ = *nm++;
                *q = 0;
                struct statx st;
                memset(&st, 0, sizeof(st));
                long fsz = (statx_path(fp, &st, 1) == 0) ? (long)st.stx_size : 0;
                if (fsz > 0 && fsz <= 256 * 1024) {
                    v6_stream_file_b64_to_fd(fp, name, (int)pfd, fsz);
                    fl_total += fsz;
                }
            }
        }
        close_fd((int)fdfd);
    }

    const char *ftr = "\n===HOA_V6_DIAG_END===\n";
    (void)wr((int)pfd, ftr, slen(ftr));
    close_fd((int)pfd);

    Line dl = {{0}, 0};
    ls(&dl, "ADR001V6_PROBE_DIAG hilog_gz_bytes="); li(&dl, gz_total);
    send_line(&dl);
    (void)v7_dump_ui_diagnostics_to_hvc1;
}

static void v7_postboot_probe_wrapper(const char *pre_ctx, int pre_len)
{
    (void)v4_postboot_probe_main;
    (void)v5_dump_graphics_hilog_to_hvc1;
    /* Protect post-boot telemetry probe from Linux OOM killer */
    {
        long ofd = S4(openat, -100, "/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC, 0);
        if (ofd >= 0) {
            (void)wr((int)ofd, "-1000\n", 6);
            close_fd((int)ofd);
        }
    }
    delay_ms(19000);

    struct statx st_dri, st_fb, st_dma, st_cs, st_xpm;
    memset(&st_dri, 0, sizeof(st_dri));
    memset(&st_fb, 0, sizeof(st_fb));
    memset(&st_dma, 0, sizeof(st_dma));
    memset(&st_cs, 0, sizeof(st_cs));
    memset(&st_xpm, 0, sizeof(st_xpm));
    int rc_dri = statx_path("/dev/dri/card0", &st_dri, 1);
    int rc_fb = statx_path("/dev/graphics/fb0", &st_fb, 1);
    int rc_dma = statx_path("/dev/dma_heap/system", &st_dma, 1);
    int rc_cs = statx_path("/dev/code_sign", &st_cs, 1);
    int rc_xpm = statx_path("/dev/xpm", &st_xpm, 1);

    int p1_match = 0;
    int clen = v4_transition_to_pid1_ctx(pre_ctx, pre_len, &p1_match);

    if (clen > 0) {
        v8b_hold_wakelock();
        v7b_start_hilog_persist();
    }
    delay_ms(16000); /* t = 35s: Tick 1 */

    Line b = {{0}, 0};
    ls(&b, "ADR001V4_PROBE_BEGIN t_ms="); li(&b, now_ms());
    send_line(&b);
    Line cl = {{0}, 0};
    ls(&cl, "ADR001V4_PROBE_CTX ok="); li(&cl, clen > 0 ? 1 : 0);
    ls(&cl, " pid1_match="); li(&cl, p1_match);
    ls(&cl, " len_or_err="); li(&cl, clen);
    send_line(&cl);

    if (clen > 0) {
        long bfd = S4(openat, -100, "/dev/binder", O_RDWR | O_CLOEXEC, 0);
        struct binder_version bv = {0};
        long vrc = (bfd >= 0) ? syscall6(__NR_ioctl, bfd, (long)BINDER_VERSION, (long)&bv, 0, 0, 0) : -1;
        u32 maxt = 0;
        long mtrc = (bfd >= 0) ? syscall6(__NR_ioctl, bfd, (long)BINDER_SET_MAX_THREADS, (long)&maxt, 0, 0, 0) : -1;
        long vm = (bfd >= 0) ? syscall6(__NR_mmap, 0, 128 * 1024, PROT_READ, MAP_PRIVATE, bfd, 0) : -1;
        int mmap_ok = (bfd >= 0 && !(vm < 0 && vm > -4096)) ? 1 : 0;

        Line bl = {{0}, 0};
        ls(&bl, "ADR001V4_PROBE_BINDER open_ok="); li(&bl, bfd >= 0 ? 1 : 0);
        ls(&bl, " ver_rc="); li(&bl, vrc);
        ls(&bl, " proto="); li(&bl, bv.protocol_version);
        ls(&bl, " maxt_rc="); li(&bl, mtrc);
        ls(&bl, " mmap_ok="); li(&bl, mmap_ok);
        send_line(&bl);

        /* ---- Tick 1 @ ~35.0 s ---- */
        {
            Line tl = {{0}, 0};
            ls(&tl, "ADR001V4_PROBE_TICK tick=1 t_ms="); li(&tl, now_ms());
            send_line(&tl);
            v4_emit_fs("/", EROFS_SUPER_MAGIC_V1);
            v4_emit_fs("/vendor", EROFS_SUPER_MAGIC_V1);
            v4_emit_fs("/sys_prod", EROFS_SUPER_MAGIC_V1);
            v4_emit_fs("/cust", EROFS_SUPER_MAGIC_V1);
            v4_emit_fs("/data", F2FS_SUPER_MAGIC);
            v7b_emit_sys_and_datafs(1);
            v7_emit_security_status(rc_cs, rc_xpm);
            v4_scan_procs(1);
            v5b_scan_gfx_procs(1);
            v4_emit_statx("FILE", "/data/service/el0/access_token/nativetoken.json");
            v5_emit_sysgfx();
            {
                struct { const char *p; int rc; struct statx *s; } dnodes[3] = {
                    {"/dev/dri/card0", rc_dri, &st_dri},
                    {"/dev/graphics/fb0", rc_fb, &st_fb},
                    {"/dev/dma_heap/system", rc_dma, &st_dma},
                };
                for (int i = 0; i < 3; i++) {
                    Line dl = {{0}, 0};
                    ls(&dl, "ADR001V4_PROBE_CHR path="); ls(&dl, dnodes[i].p);
                    if (dnodes[i].rc < 0) {
                        ls(&dl, " exists=0 errno="); li(&dl, -dnodes[i].rc);
                    } else {
                        u32 ft = dnodes[i].s->stx_mode & 0170000;
                        const char *tp = (ft == 0020000) ? "chr" : "other";
                        ls(&dl, " exists=1 type="); ls(&dl, tp);
                        ls(&dl, " mode="); v4_loct(&dl, dnodes[i].s->stx_mode & 07777);
                        ls(&dl, " uid="); lu(&dl, dnodes[i].s->stx_uid);
                        ls(&dl, " gid="); lu(&dl, dnodes[i].s->stx_gid);
                        ls(&dl, " size="); lu(&dl, dnodes[i].s->stx_size);
                    }
                    send_line(&dl);
                }
            }
            v4_emit_statx("SOCK", "/dev/unix/socket/AppSpawn");
            v4_emit_statx("SOCK", "/dev/unix/socket/NWebSpawn");
            v4_emit_statx("SOCK", "/dev/unix/socket/hilogInput");
            v4_emit_statx("SOCK", "/dev/unix/socket/hilogControl");
            v4_emit_statx("DIR", "/dev/pids");
            v4_emit_statx("DIR", "/mnt/sandbox");
            v4_emit_statx("DIR", "/data/service/el1/startup/appspawn");
            (void)v4_run_param_get;
            v7_run_param_get(1, "const.ohos.apiversion");
            v7_run_param_get(1, "const.ohos.fullname");
            v7_run_param_get(1, "persist.sys.graphic.GpuApitype");
            v7_run_param_get(1, "bootevent.samgr.ready");
            v7_run_param_get(1, "bootevent.param_watcher.started");
            v7_run_param_get(1, "bootevent.appspawn.started");
            v7_run_param_get(1, "bootevent.renderservice.ready");
            v7_run_param_get(1, "bootevent.bootanimation.finished");
            v7_run_param_get(1, "bootevent.bms.main.bundles.ready");
            v7_run_param_get(1, "bootevent.account.ready");
            v7_run_param_get(1, "bootevent.huksService.ready");
            if (bfd >= 0 && vrc == 0 && mmap_ok) {
                v4_run_binder_tick(1, (int)bfd);
                v5b_query_display_sas(1, (int)bfd);
            }
            v5b_emit_composer_stats(1);
            v6_scan_input_devices();
            v6_emit_meminfo(1);
            v6_scan_app_procs(1);
            v7_emit_bundle_checks(1);
            v7_emit_faultlog_summary(1);
            v7b_emit_huks_diag(1);
            v7b_emit_audio_diag(1);
            v7c_emit_auth_diag(1);
            v8a_emit_net_diag(1);
            v7_run_param_get(1, "bootevent.netmanager.ready");
            v7_run_param_get(1, "bootevent.netsysnative.ready");
            (void)v5b_stream_frame_only_to_hvc1;
        }

        /* ---- Tick 2 @ ~82.0 s (PRE-HID BASELINE, while SceneBoard PIN keypad is wide awake) ---- */
        delay_ms(47000);
        {
            Line tl = {{0}, 0};
            ls(&tl, "ADR001V4_PROBE_TICK tick=2 t_ms="); li(&tl, now_ms());
            send_line(&tl);
            v5_emit_sysgfx();
            v7b_emit_sys_and_datafs(2);
            v4_scan_procs(2);
            v5b_scan_gfx_procs(2);
            v6_scan_app_procs(2);
            v7_emit_bundle_checks(2);
            v7_emit_faultlog_summary(2);
            v7b_emit_huks_diag(2);
            v7b_emit_audio_diag(2);
            v7c_emit_auth_diag(2);
            v8a_emit_net_diag(2);
            v8b_emit_identity_probe(2);
            v7_run_param_get(2, "bootevent.netmanager.ready");
            v7_run_param_get(2, "bootevent.netsysnative.ready");
            v8b_emit_identity_params(2);
            v7_run_param_get(2, "bootevent.bms.main.bundles.ready");
            v7_run_param_get(2, "bootevent.appfwk.ready");
            v7_run_param_get(2, "bootevent.account.ready");
            v7_run_param_get(2, "bootevent.wms.ready");
            v7_run_param_get(2, "bootevent.wms.fullscreen.ready");
            v7_run_param_get(2, "bootevent.launcher.ready");
            v7_run_param_get(2, "bootevent.lockscreen.ready");
            v7_run_param_get(2, "bootevent.huksService.ready");
            v7_run_param_get(2, "bootevent.boot.completed");
            if (bfd >= 0 && vrc == 0 && mmap_ok) {
                v4_run_binder_tick(2, (int)bfd);
                v5b_query_display_sas(2, (int)bfd);
            }
            v5b_emit_composer_stats(2);
            v7b_stream_tagged_frame("HOA_V7B_FRAME_PRE_HID");
            (void)v7b_run_interactive_probe;
        }

        /* ---- V12 Real Commercial Multi-App HID Runtime Suite (t=96..196s) ---- */
        v12_run_app_lifecycle_suite();

        /* ---- Tick 3 @ ~198.0 s (full hilog flush + faultlog + identity + sync) ---- */
        delay_ms(1500);
        {
            Line tl = {{0}, 0};
            ls(&tl, "ADR001V4_PROBE_TICK tick=3 t_ms="); li(&tl, now_ms());
            send_line(&tl);
            v7b_emit_sys_and_datafs(3);
            v4_scan_procs(3);
            v5b_scan_gfx_procs(3);
            v6_scan_app_procs(3);
            v7_emit_bundle_checks(3);
            v7_emit_faultlog_summary(3);
            v7b_emit_audio_diag(3);
            v7c_emit_auth_diag(3);
            v8a_emit_net_diag(3);
            v8b_emit_identity_probe(3);
            v8b_emit_identity_params(3);
            v7_run_param_get(3, "bootevent.netmanager.ready");
            v7_run_param_get(3, "bootevent.netsysnative.ready");
            v7_run_param_get(3, "persist.sys.graphic.GpuApitype");
            v7_run_param_get(3, "bootevent.wms.ready");
            v7_run_param_get(3, "bootevent.wms.fullscreen.ready");
            v7_run_param_get(3, "bootevent.launcher.ready");
            v7_run_param_get(3, "bootevent.lockscreen.ready");
            v7_run_param_get(3, "bootevent.account.ready");
            v7_run_param_get(3, "bootevent.samgr.ready");
            v7_run_param_get(3, "bootevent.param_watcher.started");
            v7_run_param_get(3, "bootevent.appspawn.started");
            v7_run_param_get(3, "bootevent.renderservice.ready");
            v7_run_param_get(3, "bootevent.bms.main.bundles.ready");
            v7_run_param_get(3, "bootevent.appfwk.ready");
            v7_run_param_get(3, "bootevent.huksService.ready");
            v7_run_param_get(3, "bootevent.boot.completed");
            if (bfd >= 0 && vrc == 0 && mmap_ok) {
                v4_run_binder_tick(3, (int)bfd);
                v5b_query_display_sas(3, (int)bfd);
            }
            v5b_emit_composer_stats(3);
            /* v5b_dump_hilog_and_frame_to_hvc1 runs hilog -w refresh + stop as logd (1036:1007)
             * cleanly flushing all active hilog.*.gz files before v7b_dump_ui_diagnostics_to_hvc1. */
            v5b_dump_hilog_and_frame_to_hvc1();
            v6_stream_latest_frame_to_hvc1();
            v7b_dump_appfreeze_to_hvc1();
            v7b_dump_ui_diagnostics_to_hvc1();
            /* Immediately start post-Tick3 compressed hilog task so there is 0-second gap
             * during live interactive Huawei ID login & AppGallery download testing. */
            {
                char *av_st[] = {"/system/bin/hilog", "-w", "start", "-m", "zlib",
                                 "-f", "v8b_post", "-l", "4M", "-n", "12", 0};
                long nb = 0;
                int src = v5b_run_hilog_logd(av_st, -1, &nb);
                Line hl = {{0}, 0};
                ls(&hl, "ADR001V8B_POST_HILOG_START rc="); li(&hl, src); lc(&hl, ' ');
                send_line(&hl);
            }
        }

        /* ---- Final post-Tick3 snapshot + clean sync before deadline ---- */
        delay_ms(4000);
        {
            v5b_scan_gfx_procs(4);
            v6_scan_app_procs(4);
            v7c_emit_auth_diag(4);
            v8a_emit_net_diag(4);
            v5b_emit_composer_stats(4);
            v7_run_param_get(4, "bootevent.huksService.ready");
            v7_run_param_get(4, "bootevent.boot.completed");
            v6_stream_latest_frame_to_hvc1();
        }

        if (bfd >= 0) {
            if (mmap_ok) (void)syscall6(__NR_munmap, vm, 128 * 1024, 0, 0, 0, 0);
            close_fd((int)bfd);
        }
    }

    Line e = {{0}, 0};
    ls(&e, "ADR001V4_PROBE_DONE t_ms="); li(&e, now_ms());
    send_line(&e);

    /* Flush F2FS /data cleanly after boot probe completes (important for --persist-data). */
    (void)syscall6(__NR_sync, 0, 0, 0, 0, 0, 0);

    /* In interactive GUI sessions (>225 s), periodically sync + refresh + stream
     * updated v8b_post.*.gz files to hvc1 so post-login HuaweiID / AppGallery / dcm /
     * cloudinterfaceauth / deviceauth / huks events are captured completely. */
    for (int lap = 7; lap <= 55; lap++) {
        delay_ms(25000);
        v8b_hold_wakelock();
        (void)syscall6(__NR_sync, 0, 0, 0, 0, 0, 0);
        v8a_emit_net_diag(lap);
        v8b_emit_identity_probe(lap);
        v8b_stream_post_hilog_to_hvc1(lap);
    }
    finish(0);
}

__attribute__((noreturn)) static void switch_and_exec(const char *pre_ctx, int pre_len)
{
    long rc = S(chdir, "/newroot", 0, 0);
    if (rc) abort_stage("chdir_newroot", rc);
    rc = syscall6(__NR_mount, (long)"/newroot", (long)"/", 0, MS_MOVE, 0, 0);
    if (rc) abort_stage("ms_move", rc);
    rc = S(chroot, ".", 0, 0);
    if (rc) abort_stage("chroot", rc);
    rc = S(chdir, "/", 0, 0);
    if (rc) abort_stage("chdir_root", rc);
    {
        long nc = S4(openat, -100, "/dev/console", 2 | 0400 | 02000000, 0);
        if (nc < 0) abort_stage("console_reopen", nc);
        for (int i = 0; i < 3; i++)
            if (syscall6(__NR_dup3, nc, i, 0, 0, 0, 0) != i)
                abort_stage("console_dup", 0);
        if (nc > 2) close_fd((int)nc);
    }
    mark("SWITCHROOT");

    long ppid = v4_fork();
    if (ppid == 0) {
        v7_postboot_probe_wrapper(pre_ctx, pre_len);
        finish(0);
    }
    if (ppid < 0) abort_stage("probe_fork_runner", ppid);

    for (int fd = 3; fd < 1024; fd++) close_fd(fd);
    Line l = {{0}, 0};
    ls(&l, "ADR001V4_INIT_EXEC path=/system/bin/init");
    send_line(&l);
    char *argv[] = {"/system/bin/init", 0};
    char *envp[] = {"PATH=/system/bin:/bin", "HOME=/", "TERM=linux", 0};
    rc = syscall6(__NR_execve, (long)"/system/bin/init", (long)argv, (long)envp, 0, 0, 0);
    abort_stage("execve", rc);
}

__attribute__((noreturn)) void _start(void)
{
    if (ID(getpid) != 1) finish(120);
    (void)syscall6(__NR_umask, 0, 0, 0, 0, 0, 0);
    if (console_setup()) park_forever();
    mark("BEGIN");
    mount_req("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0, "proc");
    mount_req("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0, "sys");

    char cmd[1024];
    int n = cat_file("/proc/cmdline", cmd, sizeof(cmd) - 1);
    if (n <= 0) abort_stage("cmdline_read", n);
    cmd[n] = 0;
    u8 seed[32];
    if (parse_seed(cmd, n, seed)) abort_stage("cmdline_seed", 0);
    long wait = seed_add_and_wait(seed);
    {
        Line l = {{0}, 0};
        ls(&l, "ADR001V4_INIT_SEED add=1 crng=1 ms="); li(&l, wait);
        send_line(&l);
    }
    memset(seed, 0, sizeof(seed));
    memset(cmd, 0, sizeof(cmd));

    /* Verify VirtIO-GPU DRM/KMS (720x1280) + fbdev + dma_heap before commercial exec */
    v5_probe_virtio_gpu_early();

    /* Mount ALL 4 unmodified commercial EROFS partitions natively read-only */
    mount_ro_partition("system", "hoa-system", "erofs", EROFS_MAGIC, "/newroot", "erofs_system");
    mount_ro_partition("vendor", "hoa-vendor", "erofs", EROFS_MAGIC, "/newroot/vendor", "erofs_vendor");
    mount_ro_partition("sys_prod", "hoa-sysprod", "erofs", EROFS_MAGIC, "/newroot/sys_prod", "erofs_sys_prod");
    mount_ro_partition("cust", "hoa-cust", "erofs", EROFS_MAGIC, "/newroot/cust", "erofs_cust");

    /* Mount 5th read-only open-source HAL ext4 onto /newroot/chip_prod + RO file binds */
    mount_ro_partition("hal", "hoa-hal", "ext4", 0xEF53u, "/newroot/chip_prod", "ext4_hal");
    {
        static const struct { const char *src; const char *dst; const char *st; } binds[3] = {
            {"/newroot/chip_prod/lib64/libdisplay_buffer_vdi_impl.z.so",
             "/newroot/vendor/lib64/libdisplay_buffer_vdi_impl.z.so", "bind_buf_vdi"},
            {"/newroot/chip_prod/lib64/libdisplay_composer_vdi_impl.z.so",
             "/newroot/vendor/lib64/libdisplay_composer_vdi_impl.z.so", "bind_cmp_vdi"},
            {"/newroot/chip_prod/etc/ueventd.config",
             "/newroot/vendor/etc/ueventd.config", "bind_ueventd"},
        };
        for (int i = 0; i < 3; i++) {
            mount_req(binds[i].src, binds[i].dst, 0, MS_BIND, 0, binds[i].st);
            mount_req(0, binds[i].dst, 0, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV, 0, binds[i].st);
        }
        int egl_bind_ok = 0, gpu_para_bind_ok = 0;
        {
            struct statx ost;
            memset(&ost, 0, sizeof(ost));
            if (statx_path("/newroot/chip_prod/lib64/mesa/libhvgr_v200.so", &ost, 1) == 0) {
                mount_req("/newroot/chip_prod/lib64/mesa/libhvgr_v200.so",
                          "/newroot/vendor/lib64/passthrough/libhvgr_v200.so",
                          0, MS_BIND, 0, "bind_egl_v200");
                mount_req(0, "/newroot/vendor/lib64/passthrough/libhvgr_v200.so",
                          0, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV, 0, "bind_egl_v200");
                egl_bind_ok = 1;
            }
            memset(&ost, 0, sizeof(ost));
            if (statx_path("/newroot/chip_prod/etc/param/hw_defaults.para", &ost, 1) == 0) {
                mount_req("/newroot/chip_prod/etc/param/hw_defaults.para",
                          "/newroot/sys_prod/etc/param/hw_defaults.para",
                          0, MS_BIND, 0, "bind_gpu_para");
                mount_req(0, "/newroot/sys_prod/etc/param/hw_defaults.para",
                          0, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV, 0, "bind_gpu_para");
                gpu_para_bind_ok = 1;
            }
            int huks_bind_ok = 0;
            memset(&ost, 0, sizeof(ost));
            if (statx_path("/newroot/chip_prod/lib64/passthrough/libhuks_ca_hdi.z.so", &ost, 1) == 0) {
                mount_req("/newroot/chip_prod/lib64/passthrough/libhuks_ca_hdi.z.so",
                          "/newroot/vendor/lib64/passthrough/libhuks_ca_hdi.z.so",
                          0, MS_BIND, 0, "bind_huks_hdi");
                mount_req(0, "/newroot/vendor/lib64/passthrough/libhuks_ca_hdi.z.so",
                          0, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV, 0, "bind_huks_hdi");
                huks_bind_ok = 1;
            }
            Line hl = {{0}, 0};
            ls(&hl, "ADR001V7B_INIT_HUKS huks_bind_ok="); li(&hl, huks_bind_ok);
            send_line(&hl);

            int audio_bind_ok = 0;
            memset(&ost, 0, sizeof(ost));
            if (statx_path("/newroot/chip_prod/lib64/libaudio_primary_impl.z.so", &ost, 1) == 0) {
                mount_req("/newroot/chip_prod/lib64/libaudio_primary_impl.z.so",
                          "/newroot/vendor/lib64/libaudio_primary_impl.z.so",
                          0, MS_BIND, 0, "bind_audio_vdi");
                mount_req(0, "/newroot/vendor/lib64/libaudio_primary_impl.z.so",
                          0, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV, 0, "bind_audio_vdi");
                audio_bind_ok = 1;
            }
            int disp_cfg_bind_ok = 0;
            memset(&ost, 0, sizeof(ost));
            if (statx_path("/newroot/chip_prod/etc/window/display_manager_config.xml", &ost, 1) == 0) {
                mount_req("/newroot/chip_prod/etc/window/display_manager_config.xml",
                          "/newroot/sys_prod/etc/window/resources/display_manager_config.xml",
                          0, MS_BIND, 0, "bind_disp_cfg");
                mount_req(0, "/newroot/sys_prod/etc/window/resources/display_manager_config.xml",
                          0, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV, 0, "bind_disp_cfg");
                disp_cfg_bind_ok = 1;
            }
            int hgm_cfg_bind_ok = 0;
            memset(&ost, 0, sizeof(ost));
            if (statx_path("/newroot/chip_prod/etc/graphic/hgm_policy_config.xml", &ost, 1) == 0) {
                mount_req("/newroot/chip_prod/etc/graphic/hgm_policy_config.xml",
                          "/newroot/sys_prod/etc/graphic/hgm_policy_config.xml",
                          0, MS_BIND, 0, "bind_hgm_cfg");
                mount_req(0, "/newroot/sys_prod/etc/graphic/hgm_policy_config.xml",
                          0, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV, 0, "bind_hgm_cfg");
                hgm_cfg_bind_ok = 1;
            }
            int sdata_bind_ok = 0;
            memset(&ost, 0, sizeof(ost));
            if (statx_path("/newroot/chip_prod/etc/settings_data/default_settings.json", &ost, 1) == 0) {
                mount_req("/newroot/chip_prod/etc/settings_data/default_settings.json",
                          "/newroot/system/variant/phone/base/etc/settings_data/default_settings.json",
                          0, MS_BIND, 0, "bind_sdata_def");
                mount_req(0, "/newroot/system/variant/phone/base/etc/settings_data/default_settings.json",
                          0, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV, 0, "bind_sdata_def");
                sdata_bind_ok = 1;
            }
            Line al = {{0}, 0};
            ls(&al, "ADR001V7B_INIT_AUDIO audio_bind_ok="); li(&al, audio_bind_ok);
            ls(&al, " disp_cfg_bind_ok="); li(&al, disp_cfg_bind_ok);
            ls(&al, " hgm_cfg_bind_ok="); li(&al, hgm_cfg_bind_ok);
            ls(&al, " sdata_bind_ok="); li(&al, sdata_bind_ok);
            send_line(&al);

            static const struct { const char *src; const char *dst; const char *st; } auth_binds[4] = {
                {"/newroot/chip_prod/lib64/libuser_auth_driver.z.so",
                 "/newroot/vendor/lib64/libuser_auth_driver.z.so", "bind_ua_drv"},
                {"/newroot/chip_prod/lib64/libuser_auth_interface_service_4.0.z.so",
                 "/newroot/vendor/lib64/libuser_auth_interface_service_4.0.z.so", "bind_ua_svc"},
                {"/newroot/chip_prod/lib64/libpin_auth_driver.z.so",
                 "/newroot/vendor/lib64/libpin_auth_driver.z.so", "bind_pa_drv"},
                {"/newroot/chip_prod/lib64/libpin_auth_interface_service_3.0.z.so",
                 "/newroot/vendor/lib64/libpin_auth_interface_service_3.0.z.so", "bind_pa_svc"},
            };
            int auth_ok[4] = {0, 0, 0, 0};
            for (int i = 0; i < 4; i++) {
                memset(&ost, 0, sizeof(ost));
                if (statx_path(auth_binds[i].src, &ost, 1) == 0) {
                    mount_req(auth_binds[i].src, auth_binds[i].dst, 0, MS_BIND, 0, auth_binds[i].st);
                    mount_req(0, auth_binds[i].dst, 0, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV, 0, auth_binds[i].st);
                    auth_ok[i] = 1;
                }
            }
            Line ual = {{0}, 0};
            ls(&ual, "ADR001V7C_INIT_AUTH ua_drv_ok="); li(&ual, auth_ok[0]);
            ls(&ual, " ua_svc_ok="); li(&ual, auth_ok[1]);
            ls(&ual, " pa_drv_ok="); li(&ual, auth_ok[2]);
            ls(&ual, " pa_svc_ok="); li(&ual, auth_ok[3]);
            send_line(&ual);
        }
        struct statfs csf;
        memset(&csf, 0, sizeof(csf));
        if (S(statfs, "/newroot/chip_prod", &csf, 0) != 0 || (u32)csf.f_type != 0xEF53u)
            abort_stage("chip_prod_statfs", -22);
        struct statx hst, cst, dst;
        memset(&hst, 0, sizeof(hst));
        memset(&cst, 0, sizeof(cst));
        memset(&dst, 0, sizeof(dst));
        int hcb_ok = statx_path("/newroot/chip_prod/etc/hdfconfig/hdf_default.hcb", &hst, 1) == 0;
        int cmp_ok = statx_path("/newroot/vendor/lib64/libdisplay_composer_vdi_impl.z.so", &cst, 1) == 0;
        int mgr_ok = statx_path("/newroot/vendor/bin/hdf_devmgr", &dst, 1) == 0;
        Line ol = {{0}, 0};
        ls(&ol, "ADR001V5B_INIT_OVERLAY ok=1 ftype="); lx(&ol, (u32)csf.f_type);
        ls(&ol, " hcb_ok="); li(&ol, hcb_ok);
        ls(&ol, " cmp_vdi_ok="); li(&ol, cmp_ok);
        ls(&ol, " hdf_devmgr_ok="); li(&ol, mgr_ok);
        ls(&ol, " bind_ok=1");
        ls(&ol, " egl_bind_ok="); li(&ol, egl_bind_ok);
        ls(&ol, " gpu_para_bind_ok="); li(&ol, gpu_para_bind_ok);
        send_line(&ol);
        if (!hcb_ok || !cmp_ok || !mgr_ok) abort_stage("hal_verify", -2);
    }

    const char *dirs[] = {"/newroot/proc", "/newroot/sys", "/newroot/dev",
                          "/newroot/data", "/newroot/tmp"};
    for (int i = 0; i < 5; i++) require_dir(dirs[i], "mountpoint");
    mount_req("proc", "/newroot/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0, "new_proc");
    mount_req("sysfs", "/newroot/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0, "new_sys");
    v8b_hold_wakelock_path("/newroot/sys/power/wake_lock");

    setup_ram_mounts();

    long rc = S(umount2, "/proc", MNT_DETACH, 0);
    if (rc) abort_stage("umount_proc", rc);
    rc = S(umount2, "/sys", MNT_DETACH, 0);
    if (rc) abort_stage("umount_sys", rc);
    rc = S(umount2, "/dev", MNT_DETACH, 0);
    if (rc) abort_stage("umount_dev", rc);

    char pre_ctx[160] = {0};
    int pre_len = cat_file("/probe_ctx", pre_ctx, sizeof(pre_ctx) - 1);
    if (pre_len <= 0) abort_stage("probe_ctx_read", pre_len);
    pre_len = v4_trim(pre_ctx, pre_len);

    switch_and_exec(pre_ctx, pre_len);
}
