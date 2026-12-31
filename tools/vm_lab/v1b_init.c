/* ADR-001-V1b minimal static ARM64 /init (open-source, lab VM only).
 * Duties:
 *  1) umask 0; console setup; RNDADDENTROPY from host cmdline seed (never logged);
 *  2) bounded wait /dev/vda; read-only ext4 /newroot (ro,nodev);
 *  3) pure guest-RAM /newroot/data: unpack sparse empty ext4 template into a
 *     64 MiB bounded RAM tmpfs, attach /dev/loop0 (LO_FLAGS_AUTOCLEAR), mount
 *     ext4 (labeledfs, rw,nosuid,nodev) onto /newroot/data, unlink & detach
 *     temporary backing mount;
 *  4) bounded RAM tmpfs /tmp (64 MiB, 1777) & /dev (16 MiB, 0755) + 5 verified
 *     char nodes; MS_MOVE + chroot + reopen /dev/console + close fds 3..1023;
 *     execve /system/bin/init as real PID 1 (zero helper processes, zero AVC spam).
 */
#include "sys.h"
#include <linux/loop.h>

#ifndef MS_MOVE
#define MS_MOVE 8192
#endif
#ifndef MNT_DETACH
#define MNT_DETACH 2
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
    ls(&l, "ADR001V1B_INIT_");
    ls(&l, name);
    send_line(&l);
}
__attribute__((noreturn)) static void abort_stage(const char *stage, long rc)
{
    Line l = {{0}, 0};
    ls(&l, "ADR001V1B_INIT_ABORT stage="); ls(&l, stage);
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

static void setup_ram_data_ext4(void)
{
    /* Mount a 64 MiB RAM tmpfs solely to back /dev/loop0 with an empty 48 MiB
     * ext4 filesystem (labeledfs / fsuse xattr), then unlink & detach backing. */
    require_dir("/data_backing", "data_backing_dir");
#ifdef V3_ENABLE_POSTBOOT_PROBE
    mount_req("tmpfs", "/data_backing", "tmpfs",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=134217728,mode=0700",
              "data_backing_mount");
#else
    mount_req("tmpfs", "/data_backing", "tmpfs",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=67108864,mode=0700",
              "data_backing_mount");
#endif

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
#ifdef V3_ENABLE_POSTBOOT_PROBE
    if (bs != 4096 || total_blocks == 0 || total_blocks > 28672 ||
        nz_blocks == 0 || nz_blocks > total_blocks)
        abort_stage("data_sparse_geom", (long)total_blocks);
#else
    if (bs != 4096 || total_blocks == 0 || total_blocks > 14336 ||
        nz_blocks == 0 || nz_blocks > total_blocks)
        abort_stage("data_sparse_geom", (long)total_blocks);
#endif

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

    /* Keep lfd open until mount() acquires its own block-device opener,
     * otherwise LO_FLAGS_AUTOCLEAR would tear down loop0 on close(lfd). */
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
    ls(&l, "ADR001V1B_INIT_DATA_EXT4 loop=/dev/loop0 blocks="); lu(&l, total_blocks);
    ls(&l, " sparse_blocks="); lu(&l, nz_blocks);
    ls(&l, " ram_cap_mib=64 fstype=ext4 uid=1000 gid=1000 mode=0771");
    send_line(&l);
}

static void setup_ram_mounts(void)
{
    setup_ram_data_ext4();
    mount_req("tmpfs", "/newroot/tmp", "tmpfs", MS_NOSUID | MS_NODEV,
              "size=67108864,mode=1777", "tmp_mount");
    mount_req("tmpfs", "/newroot/dev", "tmpfs", MS_NOSUID | MS_NOEXEC,
              "size=16777216,mode=0755", "dev_mount");
    mark("RAM_MOUNTS data=48MiB_ext4_ram_cap64MiB tmp=64MiB dev=16MiB");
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

#ifdef V1B_ENABLE_POSTBOOT_PROBE
#include "v1b_probe.h"

static void fd_dec(int fd, char out[16])
{
    char t[16]; int n = 0;
    unsigned v = fd < 0 ? 0 : (unsigned)fd;
    do { t[n++] = (char)('0' + (v % 10)); v /= 10; } while (v);
    int i = 0; while (n) out[i++] = t[--n];
    out[i] = 0;
}
#elif defined(V2_ENABLE_POSTBOOT_PROBE)
#include "v2_probe.h"
#elif defined(V3_ENABLE_POSTBOOT_PROBE)
#include "v3_probe.h"
#endif

__attribute__((noreturn)) static void switch_and_exec(long writer_fd,
                                                    const char *pre_ctx, int pre_len)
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

#ifdef V1B_ENABLE_POSTBOOT_PROBE
    int ready[2];
    if (syscall6(__NR_pipe2, (long)ready, 0, 0, 0, 0, 0) < 0)
        abort_stage("probe_pipe", 0);

    long wpid = p_fork();
    if (wpid == 0) {
        close_fd(ready[0]);
        char a1[16], a2[16];
        fd_dec(ready[1], a1); fd_dec((int)writer_fd, a2);
        char *wargv[] = {"/v1b_hilog_writer", a1, a2, "16220", (char *)pre_ctx, 0};
        char *wenvp[] = {"PATH=/system/bin:/bin", "HOME=/", "TERM=linux", 0};
        syscall6(__NR_execveat, writer_fd, (long)"", (long)wargv, (long)wenvp, AT_EMPTY_PATH, 0);
        finish(127);
    }
    if (wpid < 0) abort_stage("probe_fork_writer", wpid);
    close_fd((int)writer_fd);
    close_fd(ready[1]);
    if (p_ppoll(ready[0], 1, 2000) <= 0) abort_stage("probe_writer_ready", 0);
    { char rdy = 0; if (S(read, ready[0], &rdy, 1) != 1) abort_stage("probe_writer_ready", -5); }
    close_fd(ready[0]);

    long ppid = p_fork();
    if (ppid == 0) {
        v1b_postboot_probe_main(pre_ctx, pre_len);
        finish(0);
    }
    if (ppid < 0) abort_stage("probe_fork_runner", ppid);
#elif defined(V2_ENABLE_POSTBOOT_PROBE)
    (void)writer_fd;
    long ppid = v2_fork();
    if (ppid == 0) {
        v2_postboot_probe_main(pre_ctx, pre_len);
        finish(0);
    }
    if (ppid < 0) abort_stage("probe_fork_runner", ppid);
#elif defined(V3_ENABLE_POSTBOOT_PROBE)
    (void)writer_fd;
    long ppid = v3_fork();
    if (ppid == 0) {
        v3_postboot_probe_main(pre_ctx, pre_len);
        finish(0);
    }
    if (ppid < 0) abort_stage("probe_fork_runner", ppid);
#else
    (void)writer_fd;
    (void)pre_ctx;
    (void)pre_len;
#endif

    for (int fd = 3; fd < 1024; fd++) close_fd(fd);
    Line l = {{0}, 0};
    ls(&l, "ADR001V1B_INIT_EXEC path=/system/bin/init");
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
    char cmd[1024];
    int n = cat_file("/proc/cmdline", cmd, sizeof(cmd) - 1);
    if (n <= 0) abort_stage("cmdline_read", n);
    cmd[n] = 0;
    u8 seed[32];
    if (parse_seed(cmd, n, seed)) abort_stage("cmdline_seed", 0);
    long wait = seed_add_and_wait(seed);
    {
        Line l = {{0}, 0};
        ls(&l, "ADR001V1B_INIT_SEED add=1 crng=1 ms="); li(&l, wait);
        send_line(&l);
    }
    memset(seed, 0, sizeof(seed));
    memset(cmd, 0, sizeof(cmd));
    u32 maj = 0, min = 0;
    wait_blk("/dev/vda", &maj, &min, "vda_wait");
    {
        Line l = {{0}, 0};
        ls(&l, "ADR001V1B_INIT_DEV vda=1 major="); lu(&l, maj);
        ls(&l, " minor="); lu(&l, min);
        send_line(&l);
    }
    mount_req("/dev/vda", "/newroot", "ext4", MS_RDONLY | MS_NODEV, 0, "ext4_mount");
    struct statfs sf;
    if (S(statfs, "/newroot", &sf, 0) || (u32)sf.f_type != 0xEF53u)
        abort_stage("ext4_statfs", 0);
    const char *dirs[] = {"/newroot/proc", "/newroot/sys", "/newroot/dev",
                          "/newroot/data", "/newroot/tmp"};
    for (int i = 0; i < 5; i++) require_dir(dirs[i], "mountpoint");
    mount_req("proc", "/newroot/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0, "new_proc");
    mount_req("sysfs", "/newroot/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0, "new_sys");
    char ro[8];
    int rn = cat_file("/newroot/sys/block/vda/ro", ro, sizeof(ro) - 1);
    if (rn <= 0 || ro[0] != '1') abort_stage("vda_ro", rn > 0 ? 0 : rn);
    {
        Line l = {{0}, 0};
        ls(&l, "ADR001V1B_INIT_MOUNT dev=/dev/vda root=/newroot fstype=ext4 opts=ro,nodev sysfs_ro=1");
        send_line(&l);
    }
    setup_ram_mounts();
    long rc = S(umount2, "/proc", MNT_DETACH, 0);
    if (rc) abort_stage("umount_proc", rc);
    rc = S(umount2, "/dev", MNT_DETACH, 0);
    if (rc) abort_stage("umount_dev", rc);
    long writer_fd = -1;
    char pre_ctx[160] = {0};
    int pre_len = 0;
#ifdef V1B_ENABLE_POSTBOOT_PROBE
    writer_fd = S4(openat, -100, "/v1b_hilog_writer", 0, 0);
    if (writer_fd < 3) abort_stage("writer_open", writer_fd);
    pre_len = cat_file("/probe_ctx", pre_ctx, sizeof(pre_ctx) - 1);
    if (pre_len <= 0) abort_stage("probe_ctx_read", pre_len);
    pre_len = p_trim(pre_ctx, pre_len);
#elif defined(V2_ENABLE_POSTBOOT_PROBE)
    pre_len = cat_file("/probe_ctx", pre_ctx, sizeof(pre_ctx) - 1);
    if (pre_len <= 0) abort_stage("probe_ctx_read", pre_len);
    pre_len = v2_trim(pre_ctx, pre_len);
#elif defined(V3_ENABLE_POSTBOOT_PROBE)
    pre_len = cat_file("/probe_ctx", pre_ctx, sizeof(pre_ctx) - 1);
    if (pre_len <= 0) abort_stage("probe_ctx_read", pre_len);
    pre_len = v3_trim(pre_ctx, pre_len);
#endif
    switch_and_exec(writer_fd, pre_ctx, pre_len);
}
