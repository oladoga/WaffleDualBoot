/* ADR-001 minimal static ARM64 /init (open-source, lab VM only).
 * Only: umask 0; RNDADDENTROPY from one random host cmdline seed (never
 * logged); bounded wait /dev/vda; read-only ext4 /newroot (ro,nodev);
 * bounded RAM tmpfs /data /tmp /dev (preserving original /data identity/
 * mode); proc/sys; verified char device nodes; MS_MOVE+chroot+fds; execve
 * /system/bin/init as PID 1. All failures are closed with real errno.
 */
#include "sys.h"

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
static void mark(const char *name) { Line l = {{0}, 0}; ls(&l, "ADR001_INIT_"); ls(&l, name); send_line(&l); }
__attribute__((noreturn)) static void abort_stage(const char *stage, long rc)
{
    Line l = {{0}, 0};
    ls(&l, "ADR001_INIT_ABORT stage="); ls(&l, stage);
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

static void wait_vda(u32 *maj, u32 *min)
{
    long start = now_ms();
    struct statx st;
    for (;;) {
        memset(&st, 0, sizeof(st));
        int rc = statx_path("/dev/vda", &st, 0);
        if (rc == 0 && (st.stx_mode & 0170000) == 0060000) {
            *maj = st.stx_rdev_major;
            *min = st.stx_rdev_minor;
            return;
        }
        if (now_ms() - start > 5000) abort_stage("vda_wait", rc ? rc : 0);
        delay_ms(20);
    }
}

static char *put_dec(char *p, u64 v)
{
    char t[24]; int n = 0;
    do { t[n++] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (n) *p++ = t[--n];
    return p;
}
static char *put_oct(char *p, u32 v)
{
    char t[16]; int n = 0;
    do { t[n++] = (char)('0' + (v & 7)); v >>= 3; } while (v);
    while (n) *p++ = t[--n];
    return p;
}
static char *put_str(char *p, const char *s) { while (*s) *p++ = *s++; return p; }

static void setup_ram_mounts(void)
{
    struct statx st;
    memset(&st, 0, sizeof(st));
    int rc = statx_path("/newroot/data", &st, 1);
    if (rc) abort_stage("data_stat", rc);
    if ((st.stx_mode & 0170000) != 0040000) abort_stage("data_stat", 0);
    char data_opts[128], *p = data_opts;
    p = put_str(p, "size=67108864,mode=0");
    p = put_oct(p, st.stx_mode & 07777);
    p = put_str(p, ",uid="); p = put_dec(p, st.stx_uid);
    p = put_str(p, ",gid="); p = put_dec(p, st.stx_gid);
    *p = 0;
    mount_req("tmpfs", "/newroot/data", "tmpfs", MS_NOSUID | MS_NODEV,
              data_opts, "data_mount");
    mount_req("tmpfs", "/newroot/tmp", "tmpfs", MS_NOSUID | MS_NODEV,
              "size=67108864,mode=1777", "tmp_mount");
    mount_req("tmpfs", "/newroot/dev", "tmpfs", MS_NOSUID | MS_NOEXEC,
              "size=16777216,mode=0755", "dev_mount");
    mark("RAM_MOUNTS data=64MiB tmp=64MiB dev=16MiB tmp_mode=1777_choice");
    struct { const char *p; unsigned m; u32 ma, mi; } nodes[] = {
        {"/newroot/dev/console", 0600, 5, 1},
        {"/newroot/dev/null", 0666, 1, 3},
        {"/newroot/dev/zero", 0666, 1, 5},
        {"/newroot/dev/random", 0666, 1, 8},
        {"/newroot/dev/urandom", 0666, 1, 9},
    };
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

__attribute__((noreturn)) static void switch_and_exec(void)
{
    long rc = S(chdir, "/newroot", 0, 0);
    if (rc) abort_stage("chdir_newroot", rc);
    rc = syscall6(__NR_mount, (long)"/newroot", (long)"/", 0, MS_MOVE, 0, 0);
    if (rc) abort_stage("ms_move", rc);
    rc = S(chroot, ".", 0, 0);
    if (rc) abort_stage("chroot", rc);
    rc = S(chdir, "/", 0, 0);
    if (rc) abort_stage("chdir_root", rc);
    for (int fd = 3; fd < 1024; fd++) close_fd(fd);
    mark("SWITCHROOT");
    Line l = {{0}, 0};
    ls(&l, "ADR001_INIT_EXEC path=/system/bin/init");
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
        ls(&l, "ADR001_INIT_SEED add=1 crng=1 ms="); li(&l, wait);
        send_line(&l);
    }
    memset(seed, 0, sizeof(seed));
    memset(cmd, 0, sizeof(cmd));
    u32 maj = 0, min = 0;
    wait_vda(&maj, &min);
    {
        Line l = {{0}, 0};
        ls(&l, "ADR001_INIT_DEV vda=1 major="); lu(&l, maj);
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
        ls(&l, "ADR001_INIT_MOUNT dev=/dev/vda root=/newroot fstype=ext4 opts=ro,nodev sysfs_ro=1");
        send_line(&l);
    }
    setup_ram_mounts();
    long rc = S(umount2, "/proc", MNT_DETACH, 0);
    if (rc) abort_stage("umount_proc", rc);
    rc = S(umount2, "/dev", MNT_DETACH, 0);
    if (rc) abort_stage("umount_dev", rc);
    switch_and_exec();
}
