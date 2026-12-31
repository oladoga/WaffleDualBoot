/* ADR-001-V4 minimal static ARM64 /init for native multi-disk EROFS boot
 * (open-source, lab VM only).
 * Duties:
 *  1) umask 0; console setup; early /proc + /sys; RNDADDENTROPY from host
 *     cmdline seed (never logged, wiped from stack);
 *  2) discover all 4 read-only virtio-blk disks by /sys/block/vd{a..d}/serial
 *     (hoa-system, hoa-vendor, hoa-sysprod, hoa-cust), verify ro==1 on each,
 *     and mount unmodified commercial EROFS directly (MS_RDONLY|MS_NODEV,
 *     statfs f_type == 0xE0F5E1E2) onto /newroot, /newroot/vendor,
 *     /newroot/sys_prod, and /newroot/cust;
 *  3) pure guest-RAM /newroot/data: unpack sparse empty 192 MiB ext4 template
 *     into a 256 MiB bounded RAM tmpfs, attach /dev/loop0 (LO_FLAGS_AUTOCLEAR),
 *     mount ext4 (labeledfs, rw,nosuid,nodev) onto /newroot/data, unlink &
 *     detach temporary backing mount;
 *  4) bounded RAM tmpfs /tmp (64 MiB, 1777) & /dev (16 MiB, 0755) + 5 verified
 *     char nodes; MS_MOVE + chroot + reopen /dev/console; fork silent
 *     post-boot longitudinal probe; close fds 3..1023; execve /system/bin/init
 *     as real PID 1.
 */
#include "sys.h"
#include <linux/loop.h>

#ifndef MS_MOVE
#define MS_MOVE 8192
#endif
#ifndef MNT_DETACH
#define MNT_DETACH 2
#endif
#ifndef EROFS_SUPER_MAGIC_V1
#define EROFS_SUPER_MAGIC_V1 0xE0F5E1E2U
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_mknodat
#define __NR_mknodat 33
#endif
#ifndef __NR_unlinkat
#define __NR_unlinkat 35
#endif
#ifndef __NR_ftruncate
#define __NR_ftruncate 46
#endif
#ifndef __NR_pwrite64
#define __NR_pwrite64 68
#endif
#ifndef __NR_ioctl
#define __NR_ioctl 29
#endif
#ifndef __NR_getrandom
#define __NR_getrandom 278
#endif
#ifndef __NR_execve
#define __NR_execve 221
#endif
#ifndef __NR_umask
#define __NR_umask 166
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

typedef struct { char b[768]; int n; } Line;
static void lc(Line *l, char c) { if (l->n < 767) l->b[l->n++] = c; }
static void ls(Line *l, const char *s) { while (*s) lc(l, *s++); }
static void lu(Line *l, u64 v)
{
    char t[24]; int p = 0;
    do { t[p++] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (p) lc(l, t[--p]);
}
static void li(Line *l, long v) { if (v < 0) { lc(l, '-'); lu(l, (u64)(-v)); } else lu(l, (u64)v); }
static void send_line(Line *l)
{
    lc(l, '\n');
    (void)wr(1, l->b, (usize)l->n);
    l->n = 0;
}
static void mark(const char *name)
{
    Line l = {{0}, 0};
    ls(&l, "ADR001V4_INIT_");
    ls(&l, name);
    send_line(&l);
}
__attribute__((noreturn)) static void abort_stage(const char *stage, long rc)
{
    Line l = {{0}, 0};
    ls(&l, "ADR001V4_INIT_ABORT stage="); ls(&l, stage);
    if (rc < 0) ls(&l, " errno=");
    else ls(&l, " detail=");
    li(&l, rc < 0 ? -rc : rc);
    send_line(&l);
    park_forever();
}

static int is_hex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }
static int hexval(char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }
static int parse_seed(const char *cmd, int n, u8 seed[32])
{
    for (int i = 0; i + 9 <= n; i++) {
        if ((i == 0 || cmd[i - 1] == ' ') && starts(cmd + i, "hoa.seed=")) {
            int j = i + 9;
            for (int k = 0; k < 64; k++)
                if (j + k >= n || !is_hex(cmd[j + k])) return -1;
            if (j + 64 < n && cmd[j + 64] != ' ' && cmd[j + 64] != '\n' &&
                cmd[j + 64] != '\r' && cmd[j + 64] != 0) return -1;
            for (int k = 0; k < 32; k++)
                seed[k] = (u8)((hexval(cmd[j + 2 * k]) << 4) | hexval(cmd[j + 2 * k + 1]));
            return 0;
        }
    }
    return -1;
}

static int statx_path(const char *path, struct statx *st, int nofollow)
{
    return (int)syscall6(__NR_statx, -100, (long)path,
                         nofollow ? AT_SYMLINK_NOFOLLOW : 0,
                         STATX_BASIC_STATS, (long)st, 0);
}

static void mount_req(const char *src, const char *tgt, const char *fstype,
                      u64 flags, const char *data, const char *stage)
{
    long rc = syscall6(__NR_mount, (long)src, (long)tgt, (long)fstype,
                       (long)flags, (long)data, 0);
    if (rc) abort_stage(stage, rc);
}

static void require_dir(const char *path, const char *stage)
{
    struct statx st;
    memset(&st, 0, sizeof(st));
    int rc = statx_path(path, &st, 1);
    if (rc) abort_stage(stage, rc);
    if ((st.stx_mode & 0170000) != 0040000) abort_stage(stage, 0);
}

static long mknod_char(const char *path, unsigned mode, u32 major, u32 minor)
{
    u64 dev = ((u64)major << 8) | minor;
    return syscall6(__NR_mknodat, -100, (long)path,
                    (long)(0020000u | mode), (long)dev, 0, 0);
}

static int console_setup(void)
{
    struct statfs sf;
    int have = (S(statfs, "/dev", &sf, 0) == 0 && (u32)sf.f_type == 0x1373u);
    if (!have)
        mount_req("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, 0, "devtmpfs");
    long fd = S4(openat, -100, "/dev/console", 2 | 0400, 0);
    if (fd < 0) return (int)fd;
    for (int i = 0; i < 3; i++) {
        if (fd == i) continue;
        long rc = syscall6(__NR_dup3, fd, i, 0, 0, 0, 0);
        if (rc != i) return -1;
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

static void mount_erofs_partition(const char *slot, const char *expect_serial,
                                  const char *target, const char *stage)
{
    static const char *const dev_names[4] = {"vda", "vdb", "vdc", "vdd"};
    const char *found = 0;
    long start = now_ms();
    for (;;) {
        for (int i = 0; i < 4; i++) {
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

    char devpath[32], ropath[64], robuf[8];
    {
        char *q = devpath;
        const char *p = "/dev/"; while (*p) *q++ = *p++;
        const char *dn = found; while (*dn) *q++ = *dn++;
        *q = 0;
    }
    u32 maj = 0, min = 0;
    wait_blk(devpath, &maj, &min, stage);
    {
        char *q = ropath;
        const char *p1 = "/sys/block/"; while (*p1) *q++ = *p1++;
        const char *dn = found; while (*dn) *q++ = *dn++;
        const char *p2 = "/ro"; while (*p2) *q++ = *p2++;
        *q = 0;
    }
    int rn = cat_file(ropath, robuf, sizeof(robuf) - 1);
    if (rn <= 0 || robuf[0] != '1') abort_stage(stage, -30);

    require_dir(target, stage);
    mount_req(devpath, target, "erofs", MS_RDONLY | MS_NODEV, 0, stage);
    struct statfs sf;
    memset(&sf, 0, sizeof(sf));
    if (S(statfs, target, &sf, 0) || (u32)sf.f_type != EROFS_SUPER_MAGIC_V1)
        abort_stage(stage, -22);

    Line l = {{0}, 0};
    ls(&l, "ADR001V4_INIT_EROFS_MOUNT slot="); ls(&l, slot);
    ls(&l, " serial="); ls(&l, expect_serial);
    ls(&l, " dev="); ls(&l, devpath);
    ls(&l, " target="); ls(&l, target);
    ls(&l, " fstype=erofs ftype_ok=1 sysfs_ro=1");
    send_line(&l);
}

static void setup_ram_data_ext4(void)
{
    require_dir("/data_backing", "data_backing_dir");
    mount_req("tmpfs", "/data_backing", "tmpfs",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=335544320,mode=0700",
              "data_backing_mount");

    long sfd = S4(openat, -100, "/data_ext4.sparse", 0 | 02000000, 0);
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
    if (bs != 4096 || total_blocks == 0 || total_blocks > 73728 ||
        nz_blocks == 0 || nz_blocks > total_blocks)
        abort_stage("data_sparse_geom", (long)total_blocks);

    long bfd = S4(openat, -100, "/data_backing/data.ext4",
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

    mount_req("/dev/loop0", "/newroot/data", "ext4", MS_NOSUID | MS_NODEV,
              0, "data_ext4_mount");
    close_fd((int)lfd);

    struct statfs dsf;
    if (S(statfs, "/newroot/data", &dsf, 0) || (u32)dsf.f_type != 0xEF53u)
        abort_stage("data_ext4_statfs", 0);

    struct statx dst;
    memset(&dst, 0, sizeof(dst));
    int src = statx_path("/newroot/data", &dst, 1);
    if (src || (dst.stx_mode & 0170000) != 0040000 ||
        (dst.stx_mode & 07777) != 0771 || dst.stx_uid != 1000 || dst.stx_gid != 1000)
        abort_stage("data_ext4_stat", src);

    rc = syscall6(__NR_unlinkat, -100, (long)"/data_backing/data.ext4", 0, 0, 0, 0);
    if (rc) abort_stage("data_backing_unlink", rc);
    rc = S(umount2, "/data_backing", MNT_DETACH, 0);
    if (rc) abort_stage("data_backing_umount", rc);

    Line l = {{0}, 0};
    ls(&l, "ADR001V4_INIT_DATA_EXT4 loop=/dev/loop0 blocks="); lu(&l, total_blocks);
    ls(&l, " sparse_blocks="); lu(&l, nz_blocks);
    ls(&l, " ram_cap_mib=320 fstype=ext4 uid=1000 gid=1000 mode=0771");
    send_line(&l);
}

static void setup_ram_mounts(void)
{
    setup_ram_data_ext4();
    mount_req("tmpfs", "/newroot/tmp", "tmpfs", MS_NOSUID | MS_NODEV,
              "size=67108864,mode=1777", "tmp_mount");
    mount_req("tmpfs", "/newroot/dev", "tmpfs", MS_NOSUID | MS_NOEXEC,
              "size=16777216,mode=0755", "dev_mount");
    mark("RAM_MOUNTS data=256MiB_ext4_ram_cap320MiB tmp=64MiB dev=16MiB");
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
        v4_postboot_probe_main(pre_ctx, pre_len);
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

    /* Mount all 4 unmodified L53 EROFS partitions read-only */
    mount_erofs_partition("system", "hoa-system", "/newroot", "erofs_system");
    mount_erofs_partition("vendor", "hoa-vendor", "/newroot/vendor", "erofs_vendor");
    mount_erofs_partition("sys_prod", "hoa-sysprod", "/newroot/sys_prod", "erofs_sys_prod");
    mount_erofs_partition("cust", "hoa-cust", "/newroot/cust", "erofs_cust");

    const char *dirs[] = {"/newroot/proc", "/newroot/sys", "/newroot/dev",
                          "/newroot/data", "/newroot/tmp"};
    for (int i = 0; i < 5; i++) require_dir(dirs[i], "mountpoint");
    mount_req("proc", "/newroot/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0, "new_proc");
    mount_req("sysfs", "/newroot/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0, "new_sys");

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
