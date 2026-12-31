/* ADR-001-V1 minimal static ARM64 /init + read-only guest observer (lab only).
 * /init system duties are unchanged from ADR-001 stage1: umask 0; RNDADDENTROPY
 * from one random host-cmdline seed (never logged); bounded wait /dev/vda;
 * read-only ext4 /newroot (ro,nodev); bounded RAM tmpfs /data /tmp /dev
 * preserving original /data identity/mode; proc/sys; verified char nodes;
 * switch_root (MS_MOVE+chroot); then fork one read-only observer probe and
 * execve /system/bin/init as real PID 1 with no extra fds.
 * The observer never edits vendor files/config/policy/permissions/processes;
 * it only samples procfs/sysfs/devfs/net sockets, runs the real commercial
 * /system/bin/hilog one-shot client, and signals a separately linked hilog
 * writer client (real libhilog HiLogPrint) once. All raw labels are hashed
 * inside the guest and never written to serial. All failures fail closed. */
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
#ifndef __NR_execveat
#define __NR_execveat 281
#endif
#ifndef __NR_umask
#define __NR_umask 166
#endif
#ifndef __NR_pipe2
#define __NR_pipe2 59
#endif
#ifndef __NR_clone
#define __NR_clone 220
#endif
#ifndef __NR_wait4
#define __NR_wait4 260
#endif
#ifndef __NR_getdents64
#define __NR_getdents64 61
#endif
#ifndef __NR_readlinkat
#define __NR_readlinkat 78
#endif
#ifndef __NR_setuid
#define __NR_setuid 146
#endif
#ifndef __NR_setgid
#define __NR_setgid 144
#endif
#ifndef __NR_setgroups
#define __NR_setgroups 159
#endif
#ifndef __NR_getuid
#define __NR_getuid 174
#endif
#ifndef __NR_kill
#define __NR_kill 129
#endif
#ifndef __NR_ppoll
#define __NR_ppoll 73
#endif
#ifndef __NR_reboot
#define __NR_reboot 142
#endif
#ifndef __NR_dup3
#define __NR_dup3 24
#endif
#ifndef __NR_getpid
#define __NR_getpid 172
#endif
#ifndef __NR_getppid
#define __NR_getppid 173
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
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
#ifndef SIGCHLD
#define SIGCHLD 17
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY 0200000
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 02000000
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK 04000
#endif
#define AF_UNIX_ 1
#define SOCK_DGRAM_ 2
#define SOCK_SEQPACKET_ 5
#define O_WRONLY_ 1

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
static void loct(Line *l, u32 v)
{
    char t[16]; int p = 0;
    do { t[p++] = (char)('0' + (v & 7)); v >>= 3; } while (v);
    lc(l, '0'); while (p) lc(l, t[--p]);
}
static void send_line(Line *l)
{
    lc(l, '\n');
    (void)wr(1, l->b, (usize)l->n);
    l->n = 0;
}
static Line line_of(const char *s) { Line l = {{0}, 0}; ls(&l, s); return l; }
static void mark(const char *name) { Line l = line_of("ADR001V1_INIT_"); ls(&l, name); send_line(&l); }
__attribute__((noreturn)) static void abort_stage(const char *stage, long rc)
{
    Line l = line_of("ADR001V1_INIT_ABORT stage="); ls(&l, stage);
    if (rc < 0) ls(&l, " errno="); else ls(&l, " detail=");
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

/* ===================== read-only guest observer ===================== */
static char ob[65536];
static int ob_len;
static void ob_flush(void)
{
    int off = 0;
    while (off < ob_len) {
        long r = wr(1, ob + off, (usize)(ob_len - off));
        if (r <= 0) break;
        off += (int)r;
    }
    if (off > 0) {
        if (off < ob_len) memcpy(ob, ob + off, (usize)(ob_len - off));
        ob_len -= off;
    }
}
static void ob_line(Line *l)
{
    lc(l, '\n');
    if (l->n > (int)sizeof(ob) - 16) l->n = (int)sizeof(ob) - 16;
    if (ob_len + l->n > (int)sizeof(ob)) {
        ob_flush();
        if (ob_len + l->n > (int)sizeof(ob)) return; /* drop, never overflow */
    }
    memcpy(ob + ob_len, l->b, (usize)l->n);
    ob_len += l->n;
    l->n = 0;
}
static int memcmp_(const void *a, const void *b, usize n)
{
    const u8 *x = (const u8 *)a, *y = (const u8 *)b;
    for (usize i = 0; i < n; i++) if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    return 0;
}
static int slen_(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void s_cpy(char *d, const char *s, int cap)
{
    int i = 0;
    while (s[i] && i < cap - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}

/* Minimal SHA-256 for hashing SELinux context text (never emit raw labels). */
typedef struct { u32 h[8]; u64 len; u8 buf[64]; int n; } Sha;
static const u32 K256[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static u32 rr_(u32 x, int n) { return (x >> n) | (x << (32 - n)); }
static void sha_block(Sha *s, const u8 *p)
{
    u32 w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((u32)p[4*i] << 24) | ((u32)p[4*i+1] << 16) | ((u32)p[4*i+2] << 8) | p[4*i+3];
    for (int i = 16; i < 64; i++) {
        u32 s0 = rr_(w[i-15],7) ^ rr_(w[i-15],18) ^ (w[i-15] >> 3);
        u32 s1 = rr_(w[i-2],17) ^ rr_(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    u32 a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],e=s->h[4],f=s->h[5],g=s->h[6],h=s->h[7];
    for (int i = 0; i < 64; i++) {
        u32 S1 = rr_(e,6) ^ rr_(e,11) ^ rr_(e,25);
        u32 ch = (e & f) ^ (~e & g);
        u32 t1 = h + S1 + ch + K256[i] + w[i];
        u32 S0 = rr_(a,2) ^ rr_(a,13) ^ rr_(a,22);
        u32 mj = (a & b) ^ (a & c) ^ (b & c);
        u32 t2 = S0 + mj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    s->h[0]+=a; s->h[1]+=b; s->h[2]+=c; s->h[3]+=d;
    s->h[4]+=e; s->h[5]+=f; s->h[6]+=g; s->h[7]+=h;
}
static void sha_init(Sha *s)
{
    u32 iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                 0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(s->h, iv, sizeof(iv)); s->len = 0; s->n = 0;
}
static void sha_update(Sha *s, const u8 *p, usize n)
{
    s->len += n;
    while (n) {
        usize c = 64 - (usize)s->n; if (c > n) c = n;
        memcpy(s->buf + s->n, p, c); s->n += (int)c; p += c; n -= c;
        if (s->n == 64) { sha_block(s, s->buf); s->n = 0; }
    }
}
static void sha_final(Sha *s, u8 out[32])
{
    u64 bits = s->len * 8;
    u8 one = 0x80; sha_update(s, &one, 1);
    u8 zero = 0;
    while (s->n != 56) sha_update(s, &zero, 1);
    u8 lb[8]; for (int i = 0; i < 8; i++) lb[i] = (u8)(bits >> (56 - 8*i));
    sha_update(s, lb, 8);
    for (int i = 0; i < 8; i++) {
        out[4*i]=(u8)(s->h[i]>>24); out[4*i+1]=(u8)(s->h[i]>>16);
        out[4*i+2]=(u8)(s->h[i]>>8); out[4*i+3]=(u8)s->h[i];
    }
}
static void sha_hex16(const void *data, usize n, char out[17])
{
    Sha s; u8 d[32]; static const char h[] = "0123456789abcdef";
    sha_init(&s); sha_update(&s, (const u8 *)data, n); sha_final(&s, d);
    for (int i = 0; i < 8; i++) { out[2*i]=h[d[i]>>4]; out[2*i+1]=h[d[i]&15]; }
    out[16] = 0;
}
static int read_fd_all(int fd, char *buf, int cap, int maxbytes)
{
    int n = 0;
    if (maxbytes > cap) maxbytes = cap;
    while (n < maxbytes) {
        long r = S(read, fd, buf + n, (usize)(maxbytes - n));
        if (r == -4) continue;
        if (r < 0) return (int)r;
        if (!r) break;
        n += (int)r;
    }
    return n;
}
static int read_file_cap(const char *path, char *buf, int cap)
{
    int fd = (int)S4(openat, -100, path, 02000000, 0);
    if (fd < 0) return fd;
    int n = read_fd_all(fd, buf, cap - 1, cap - 1);
    close_fd(fd);
    if (n < 0) return n;
    buf[n] = 0;
    return n;
}
static int trim_len(char *buf, int n)
{
    int i = n;
    while (i > 0 && (buf[i-1] == '\n' || buf[i-1] == '\r' ||
                     buf[i-1] == ' ' || buf[i-1] == '\t')) i--;
    buf[i] = 0;
    return i;
}
static long ppoll_fd(int fd, short ev, long timeout_ms)
{
    struct { int fd; short events; short revents; } p;
    long ts[2];
    p.fd = fd; p.events = ev; p.revents = 0;
    ts[0] = timeout_ms / 1000;
    ts[1] = (timeout_ms % 1000) * 1000000L;
    long nfds = 1;
    return syscall6(__NR_ppoll, (long)&p, nfds, (long)ts, 0, 0, 0);
}
static long getdents_names(const char *dir, char names[][64], int maxn, int *count)
{
    int fd = (int)S4(openat, -100, dir, O_RDONLY | O_DIRECTORY | 02000000, 0);
    if (fd < 0) return fd;
    char buf[4096];
    int n = 0;
    *count = 0;
    for (;;) {
        long r = S(getdents64, fd, buf, sizeof(buf));
        if (r == -4) continue;
        if (r <= 0) { close_fd(fd); return r; }
        int off = 0;
        while (off < (int)r) {
            struct {
                u64 ino; s64 off; u16 reclen; u8 type; char name[];
            } *de = (void *)(buf + off);
            const char *nm = de->name;
            if (nm[0] != '.' || (nm[1] && !(nm[1] == '.' && nm[2] == 0))) {
                if (*count < maxn) {
                    int k = 0;
                    while (nm[k] && k < 63) { names[*count][k] = nm[k]; k++; }
                    names[*count][k] = 0;
                    (*count)++;
                }
            }
            off += (int)de->reclen;
        }
        n += (int)r;
        if (n > 400000) { close_fd(fd); return -7; }
    }
}
static long v1_fork(void)
{
    return syscall6(__NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
}
static int parse_u64(const char *buf, int n, const char *key, int after_colon)
{
    (void)after_colon;
    int kl = slen_(key);
    for (int i = 0; i + kl <= n; i++) {
        if (memcmp_(buf + i, key, (usize)kl) == 0) {
            int j = i + kl;
            while (j < n && (buf[j] == ' ' || buf[j] == '\t')) j++;
            int v = 0, any = 0;
            while (j < n && buf[j] >= '0' && buf[j] <= '9') {
                v = v * 10 + (buf[j] - '0'); j++; any = 1;
            }
            if (any) return v;
        }
    }
    return -1;
}
static void parse_status(const char *buf, int n, int *ppid, int *uid, int *gid,
                         int *rss, char *state)
{
    *ppid = -1; *uid = -1; *gid = -1; *rss = -1; *state = '?';
    for (int i = 0; i < n; ) {
        int j = i; while (j < n && buf[j] != '\n') j++;
        int len = j - i;
        if (len > 8 && memcmp_(buf + i, "State:\t", 7) == 0) {
            int k = i + 7; while (k < j && buf[k] == ' ') k++;
            if (k < j) *state = buf[k];
        } else if (len > 6 && memcmp_(buf + i, "PPid:", 5) == 0) {
            *ppid = parse_u64(buf + i, len, "PPid:", 1);
        } else if (len > 5 && memcmp_(buf + i, "Uid:", 4) == 0) {
            *uid = parse_u64(buf + i, len, "Uid:", 1);
        } else if (len > 5 && memcmp_(buf + i, "Gid:", 4) == 0) {
            *gid = parse_u64(buf + i, len, "Gid:", 1);
        } else if (len > 7 && memcmp_(buf + i, "VmRSS:", 6) == 0) {
            *rss = parse_u64(buf + i, len, "VmRSS:", 1);
        }
        i = j + 1;
    }
}
static u64 parse_starttime(const char *buf, int n)
{
    int rp = -1;
    for (int i = 0; i < n; i++) if (buf[i] == ')') rp = i;
    if (rp < 0) return 0;
    int i = rp + 1;
    int token = 0;
    while (i < n) {
        while (i < n && buf[i] == ' ') i++;
        if (i >= n) break;
        int j = i; while (j < n && buf[j] != ' ' && buf[j] != '\n') j++;
        if (token == 19) {
            u64 v = 0;
            for (int k = i; k < j && buf[k] >= '0' && buf[k] <= '9'; k++)
                v = v * 10 + (u64)(buf[k] - '0');
            return v;
        }
        token++;
        i = j;
    }
    return 0;
}

typedef struct {
    long pid;
    u64 start_ticks;
    int present;
    int gone_emitted;
    int first_ms;
    int last_ms;
    int ppid, uid, gid, rss;
    char state;
    char comm[32];
    char arg0[128];
    char exe[128];
} Proc;
static int str_eq_path(const char *a, const char *b);
static Proc procs[64];
static int nprocs;
static int g_pid1_rss;
static Proc *find_proc(long pid, u64 st)
{
    for (int i = 0; i < nprocs; i++)
        if (procs[i].pid == pid && procs[i].start_ticks == st && !procs[i].gone_emitted)
            return &procs[i];
    return 0;
}
static void emit_proc(const char *tag, Proc *p, int ms)
{
    Line l = line_of("ADR001V1_"); ls(&l, tag);
    ls(&l, " ms="); li(&l, ms);
    ls(&l, " pid="); li(&l, p->pid);
    ls(&l, " ppid="); li(&l, p->ppid);
    ls(&l, " state="); lc(&l, p->state ? p->state : '?');
    ls(&l, " uid="); li(&l, p->uid);
    ls(&l, " gid="); li(&l, p->gid);
    ls(&l, " rss_kb="); li(&l, p->rss);
    ls(&l, " start_ticks="); lu(&l, p->start_ticks);
    ls(&l, " comm="); ls(&l, p->comm);
    ls(&l, " arg0="); ls(&l, p->arg0);
    ls(&l, " exe="); ls(&l, p->exe);
    ob_line(&l);
}
static void scan_one_pid(const char *nm, int ms, int *pid1_ok, char *pid1_state, int *pid1_ppid)
{
    long pid = 0;
    for (int k = 0; nm[k]; k++) pid = pid * 10 + (nm[k] - '0');
    if (pid <= 0 || pid > 100000) return;
    char path[64], buf[1024], cmd[160], comm[32], exe[160];
    Line tmp = {{0}, 0};
    ls(&tmp, "/proc/"); ls(&tmp, nm); tmp.b[tmp.n] = 0;
    s_cpy(path, tmp.b, sizeof(path));
    Line cp = line_of(path); ls(&cp, "/cmdline"); cp.b[cp.n] = 0;
    int cn = read_file_cap(cp.b, cmd, sizeof(cmd));
    if (cn <= 0) return;
    s_cpy(comm, "?", sizeof(comm));
    Line commp = line_of(path); ls(&commp, "/comm"); commp.b[commp.n] = 0;
    int mn = read_file_cap(commp.b, comm, sizeof(comm) - 1);
    if (mn > 0) { comm[mn] = 0; trim_len(comm, mn); }
    Line statp = line_of(path); ls(&statp, "/stat"); statp.b[statp.n] = 0;
    int sn = read_file_cap(statp.b, buf, sizeof(buf) - 1);
    u64 stt = sn > 0 ? parse_starttime(buf, sn) : 0;
    char arg0[128]; int a0 = 0;
    while (a0 < cn && cmd[a0] && a0 < 127) { arg0[a0] = cmd[a0]; a0++; }
    arg0[a0] = 0;
    Line stp = line_of(path); ls(&stp, "/status"); stp.b[stp.n] = 0;
    int stn = read_file_cap(stp.b, buf, sizeof(buf) - 1);
    int ppid = -1, uid = -1, gid = -1, rss = -1; char state = '?';
    if (stn > 0) parse_status(buf, stn, &ppid, &uid, &gid, &rss, &state);
    Line exp = line_of(path); ls(&exp, "/exe"); exp.b[exp.n] = 0;
    long er = syscall6(__NR_readlinkat, -100, (long)exp.b, (long)exe,
                       sizeof(exe) - 1, 0, 0);
    if (er >= 0) exe[er] = 0;
    else { Line el = line_of("ERR"); li(&el, -er); el.b[el.n] = 0; s_cpy(exe, el.b, sizeof(exe)); }
    Proc *p = find_proc(pid, stt);
    int newp = 0, ident_changed = 0;
    if (!p) {
        if (nprocs >= 64) return;
        p = &procs[nprocs++];
        memset(p, 0, sizeof(*p));
        p->pid = pid; p->start_ticks = stt; p->first_ms = ms;
        newp = 1; ident_changed = 1;
    } else if (!str_eq_path(p->arg0, arg0) || !str_eq_path(p->exe, exe) ||
               !str_eq_path(p->comm, comm)) {
        ident_changed = 1;
    }
    p->present = 1; p->last_ms = ms;
    p->ppid = ppid; p->uid = uid; p->gid = gid; p->rss = rss;
    p->state = state;
    s_cpy(p->comm, comm, sizeof(p->comm));
    s_cpy(p->arg0, arg0, sizeof(p->arg0));
    s_cpy(p->exe, exe, sizeof(p->exe));
    if (newp || ident_changed) emit_proc("PROC", p, ms);
    if (p->pid == 1) {
        *pid1_ok = 1; *pid1_state = p->state; *pid1_ppid = p->ppid;
        g_pid1_rss = rss;
    }
}
static void scan_procs(int ms, int *pid1_ok, char *pid1_state, int *pid1_ppid)
{
    int fd = (int)S4(openat, -100, "/proc", O_RDONLY | O_DIRECTORY | 02000000, 0);
    if (fd < 0) return;
    for (int i = 0; i < nprocs; i++) procs[i].present = 0;
    char buf[8192];
    int ok_scan = 0;
    for (;;) {
        long r = S(getdents64, fd, buf, sizeof(buf));
        if (r == -4) continue;
        if (r <= 0) { if (r == 0) ok_scan = 1; break; }
        int off = 0;
        while (off < (int)r) {
            struct { u64 ino; s64 off; u16 reclen; u8 type; char name[]; } *de = (void *)(buf + off);
            const char *nm = de->name;
            int numeric = nm[0] != 0;
            for (int k = 0; nm[k]; k++) if (nm[k] < '0' || nm[k] > '9') numeric = 0;
            if (numeric) scan_one_pid(nm, ms, pid1_ok, pid1_state, pid1_ppid);
            off += (int)de->reclen;
        }
    }
    close_fd(fd);
    if (!ok_scan) return;
    for (int i = 0; i < nprocs; i++) {
        if (!procs[i].present && !procs[i].gone_emitted) {
            emit_proc("PROC_GONE", &procs[i], ms);
            procs[i].gone_emitted = 1;
        }
    }
}
static int str_eq_path(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int base_eq(const char *path, const char *base)
{
    int pl = slen_(path), bl = slen_(base);
    if (pl == bl) return memcmp_(path, base, (usize)bl) == 0;
    if (pl > bl && path[pl - bl - 1] == '/')
        return memcmp_(path + pl - bl, base, (usize)bl) == 0;
    return 0;
}
static Proc *proc_by_base(const char *base)
{
    for (int i = 0; i < nprocs; i++)
        if (!procs[i].gone_emitted && procs[i].present &&
            (base_eq(procs[i].arg0, base) || base_eq(procs[i].exe, base)))
            return &procs[i];
    return 0;
}
static const char *node_paths[] = {
    "/dev/console", "/dev/null", "/dev/zero", "/dev/random", "/dev/urandom",
    "/dev/binder", "/dev/hwbinder", "/dev/vndbinder", "/dev/access_token_id",
    "/dev/watchdog", "/dev/kmsg", "/dev/unix", "/dev/unix/socket",
    "/dev/unix/socket/hilogInput", "/dev/unix/socket/hilogOutput",
    "/dev/unix/socket/hilogControl", "/dev/unix/socket/hilogControlPub",
    "/dev/unix/socket/ueventd", "/dev/unix/socket/paramservice",
    "/dev/unix/socket/fd_holder", "/dev/unix/socket/init_control_fd",
    "/system/bin/init", "/system/bin/ueventd", "/system/bin/watchdog_service",
    "/system/bin/hilogd", "/system/bin/hilog", "/data", "/tmp", "/sys/fs/selinux",
};
#define NNODES ((int)(sizeof(node_paths) / sizeof(node_paths[0])))
static struct {
    int init;
    int exists;
    long errno;
    u32 type, mode, uid, gid, maj, min;
    u64 size;
} nstate[NNODES];
static int is_hilog_sock_path(const char *p)
{
    static const char *hp[4] = {"/dev/unix/socket/hilogInput",
        "/dev/unix/socket/hilogOutput", "/dev/unix/socket/hilogControl",
        "/dev/unix/socket/hilogControlPub"};
    for (int k = 0; k < 4; k++) if (str_eq_path(p, hp[k])) return 1;
    return 0;
}
static int scan_nodes(int ms, int *hilog_count, int *hilog_mask)
{
    int cnt = 0, mask = 0;
    for (int i = 0; i < NNODES; i++) {
        struct statx st;
        memset(&st, 0, sizeof(st));
        int rc = statx_path(node_paths[i], &st, 1);
        int ex = rc == 0 ? 1 : 0;
        long er = rc ? -rc : 0;
        u32 ty = ex ? (st.stx_mode & 0170000) : 0;
        u32 mo = ex ? (st.stx_mode & 07777) : 0;
        u32 ui = ex ? st.stx_uid : 0, gi = ex ? st.stx_gid : 0;
        u32 ma = ex ? st.stx_rdev_major : 0, mi = ex ? st.stx_rdev_minor : 0;
        u64 sz = ex ? st.stx_size : 0;
        int changed = !nstate[i].init || nstate[i].exists != ex ||
                      nstate[i].errno != er || nstate[i].type != ty ||
                      nstate[i].mode != mo || nstate[i].uid != ui ||
                      nstate[i].gid != gi || nstate[i].maj != ma ||
                      nstate[i].min != mi || nstate[i].size != sz;
        if (changed) {
            nstate[i].init = 1; nstate[i].exists = ex; nstate[i].errno = er;
            nstate[i].type = ty; nstate[i].mode = mo; nstate[i].uid = ui;
            nstate[i].gid = gi; nstate[i].maj = ma; nstate[i].min = mi;
            nstate[i].size = sz;
            Line l = line_of("ADR001V1_NODE ms="); li(&l, ms);
            ls(&l, " path="); ls(&l, node_paths[i]);
            ls(&l, " exists="); li(&l, ex);
            if (!ex) {
                ls(&l, " errno="); li(&l, er);
            } else {
                ls(&l, " type=");
                if (ty == 0020000) ls(&l, "chr");
                else if (ty == 0040000) ls(&l, "dir");
                else if (ty == 0140000) ls(&l, "sock");
                else if (ty == 0100000) ls(&l, "reg");
                else if (ty == 0120000) ls(&l, "lnk");
                else if (ty == 0060000) ls(&l, "blk");
                else ls(&l, "other");
                ls(&l, " mode="); loct(&l, ty | mo);
                ls(&l, " uid="); lu(&l, ui);
                ls(&l, " gid="); lu(&l, gi);
                ls(&l, " major="); lu(&l, ma);
                ls(&l, " minor="); lu(&l, mi);
                ls(&l, " size="); lu(&l, sz);
            }
            ob_line(&l);
        }
        if (ex && ty == 0140000 && is_hilog_sock_path(node_paths[i])) {
            cnt++;
            mask |= 1;
        }
    }
    if (hilog_count) *hilog_count = cnt;
    if (hilog_mask) *hilog_mask = mask;
    return cnt;
}
static const char *mount_points[] = {"/", "/data", "/tmp", "/dev", "/proc",
    "/sys", "/sys/fs/selinux", "/dev/unix", "/config", "/sys/kernel/debug",
    "/sys/kernel/tracing"};
#define NMOUNT ((int)(sizeof(mount_points) / sizeof(mount_points[0])))
static struct { int init; char source[128], fstype[64], opts[256]; } mstate[NMOUNT];
static void scan_mounts(int ms)
{
    char buf[8192];
    int n = read_file_cap("/proc/mounts", buf, sizeof(buf));
    if (n <= 0) return;
    int i = 0;
    while (i < n) {
        int j = i; while (j < n && buf[j] != '\n') j++;
        int lim = j;
        char *f[4] = {0, 0, 0, 0}; int nf = 0, k = i;
        while (k < lim && nf < 4) {
            while (k < lim && buf[k] == ' ') k++;
            if (k >= lim) break;
            f[nf++] = &buf[k];
            while (k < lim && buf[k] != ' ') k++;
            if (k < lim) buf[k++] = 0;
        }
        if (nf == 4) {
            for (int z = 0; z < NMOUNT; z++) {
                if (str_eq_path(f[1], mount_points[z])) {
                    if (!mstate[z].init || str_eq_path(mstate[z].source, f[0]) == 0 ||
                        str_eq_path(mstate[z].fstype, f[2]) == 0 ||
                        str_eq_path(mstate[z].opts, f[3]) == 0) {
                        mstate[z].init = 1;
                        s_cpy(mstate[z].source, f[0], sizeof(mstate[z].source));
                        s_cpy(mstate[z].fstype, f[2], sizeof(mstate[z].fstype));
                        s_cpy(mstate[z].opts, f[3], sizeof(mstate[z].opts));
                        Line l = line_of("ADR001V1_MOUNT ms="); li(&l, ms);
                        ls(&l, " point="); ls(&l, f[1]);
                        ls(&l, " source="); ls(&l, f[0]);
                        ls(&l, " fstype="); ls(&l, f[2]);
                        ls(&l, " opts="); ls(&l, f[3]);
                        ob_line(&l);
                    }
                }
            }
        }
        i = j + 1;
    }
}
static char prev_sockdir[512];
static int prev_sockdir_init;
static void scan_sockdir(int ms)
{
    char names[64][64];
    int nn = 0;
    long r = getdents_names("/dev/unix/socket", names, 64, &nn);
    char cur[512]; int p = 0;
    if (r < 0) {
        p = 0; cur[p++] = '-'; cur[p] = 0;
        if (r == -2) { cur[0] = 0; }
    } else {
        for (int a = 0; a < nn; a++)
            for (int b = a + 1; b < nn; b++)
                if (seq(names[a], names[b]) > 0) {
                    char t[64]; s_cpy(t, names[a], 64); s_cpy(names[a], names[b], 64); s_cpy(names[b], t, 64);
                }
        for (int a = 0; a < nn && p < 500; a++) {
            if (a) cur[p++] = ',';
            for (int k = 0; names[a][k] && p < 500; k++) cur[p++] = names[a][k];
        }
        cur[p] = 0;
    }
    if (!prev_sockdir_init || !str_eq_path(prev_sockdir, cur)) {
        prev_sockdir_init = 1;
        s_cpy(prev_sockdir, cur, sizeof(prev_sockdir));
        Line l = line_of("ADR001V1_SOCKDIR ms="); li(&l, ms);
        ls(&l, " count="); li(&l, nn);
        ls(&l, " names="); ls(&l, cur[0] ? cur : "-");
        ob_line(&l);
    }
}
static char unix_seen[32][128];
static int nunix_seen;
static int unix_seen_has(const char *p)
{
    for (int i = 0; i < nunix_seen; i++) if (str_eq_path(unix_seen[i], p)) return 1;
    return 0;
}
static void scan_unixproc(int ms)
{
    char buf[16384];
    int n = read_file_cap("/proc/net/unix", buf, sizeof(buf));
    if (n <= 0) return;
    int i = 0;
    int first = 1;
    while (i < n) {
        int j = i; while (j < n && buf[j] != '\n') j++;
        if (!first) {
            int lim = j;
            int k = i;
            int tok = 0;
            char *path = 0; char state[8] = "?"; char type[16] = "?"; char ino[24] = "?";
            while (k < lim) {
                while (k < lim && (buf[k] == ' ' || buf[k] == '\t')) k++;
                if (k >= lim) break;
                int s = k;
                while (k < lim && buf[k] != ' ' && buf[k] != '\t') k++;
                int len = k - s;
                if (tok == 4 && len < 15) { for (int z = 0; z < len; z++) type[z] = buf[s+z]; type[len]=0; }
                if (tok == 5 && len < 7) { for (int z = 0; z < len; z++) state[z] = buf[s+z]; state[len]=0; }
                if (tok == 6 && len < 23) { for (int z = 0; z < len; z++) ino[z] = buf[s+z]; ino[len]=0; }
                if (tok == 7) { buf[k] = 0; path = &buf[s]; break; }
                tok++;
            }
            if (path && path[0] == '/' && !unix_seen_has(path) && nunix_seen < 32) {
                s_cpy(unix_seen[nunix_seen++], path, 128);
                if (slen_(path) <= 110) {
                    Line l = line_of("ADR001V1_UNIXPROC ms="); li(&l, ms);
                    ls(&l, " path="); ls(&l, path);
                    ls(&l, " state="); ls(&l, state);
                    ls(&l, " type="); ls(&l, type);
                    ls(&l, " ino="); ls(&l, ino);
                    ob_line(&l);
                }
            }
        }
        first = 0;
        i = j + 1;
    }
}
static char prev_pid1fds[256];
static void scan_pid1fds(int ms)
{
    char names[64][64]; int nn = 0;
    long r = getdents_names("/proc/1/fd", names, 64, &nn);
    if (r < 0) return;
    for (int a = 0; a < nn; a++)
        for (int b = a + 1; b < nn; b++)
            if (seq(names[a], names[b]) > 0) {
                char t[64]; s_cpy(t, names[a], 64); s_cpy(names[a], names[b], 64); s_cpy(names[b], t, 64);
            }
    char cur[256]; int p = 0;
    for (int a = 0; a < nn && p < 240; a++) {
        if (a) cur[p++] = ',';
        for (int k = 0; names[a][k] && p < 240; k++) cur[p++] = names[a][k];
    }
    cur[p] = 0;
    if (!str_eq_path(prev_pid1fds, cur)) {
        s_cpy(prev_pid1fds, cur, sizeof(prev_pid1fds));
        Line l = line_of("ADR001V1_PID1_FDS ms="); li(&l, ms);
        ls(&l, " count="); li(&l, nn);
        ls(&l, " names="); ls(&l, cur[0] ? cur : "-");
        ob_line(&l);
    }
}
static void emit_mem(int ms)
{
    char buf[4096];
    int n = read_file_cap("/proc/meminfo", buf, sizeof(buf));
    if (n <= 0) return;
    int tot = parse_u64(buf, n, "MemTotal:", 1);
    int av = parse_u64(buf, n, "MemAvailable:", 1);
    int fr = parse_u64(buf, n, "MemFree:", 1);
    Line l = line_of("ADR001V1_MEM ms="); li(&l, ms);
    ls(&l, " total_kb="); li(&l, tot);
    ls(&l, " avail_kb="); li(&l, av);
    ls(&l, " free_kb="); li(&l, fr);
    ob_line(&l);
}
static char last_enforce[16], last_policyvers[32];
static u64 last_policy_bytes;
static int have_selinux_state;
static void poll_selinux(int ms)
{
    char buf[64];
    int n = read_file_cap("/sys/fs/selinux/enforce", buf, sizeof(buf));
    char enf[16] = "";
    if (n > 0) { trim_len(buf, n); s_cpy(enf, buf, sizeof(enf)); }
    else enf[0] = 0;
    n = read_file_cap("/sys/fs/selinux/policyvers", buf, sizeof(buf));
    char pv[32] = "";
    if (n > 0) { trim_len(buf, n); s_cpy(pv, buf, sizeof(pv)); }
    else pv[0] = 0;
    struct statx st;
    memset(&st, 0, sizeof(st));
    int prc = statx_path("/sys/fs/selinux/policy", &st, 0);
    u64 pb = prc == 0 ? (u64)st.stx_size : 0;
    if (!have_selinux_state || !str_eq_path(last_enforce, enf) ||
        !str_eq_path(last_policyvers, pv) || last_policy_bytes != pb) {
        have_selinux_state = 1;
        s_cpy(last_enforce, enf, sizeof(last_enforce));
        s_cpy(last_policyvers, pv, sizeof(last_policyvers));
        last_policy_bytes = pb;
        Line l = line_of("ADR001V1_SELINUX ms="); li(&l, ms);
        ls(&l, " enforce="); ls(&l, enf[0] ? enf : "absent");
        ls(&l, " policy_bytes="); lu(&l, pb);
        ls(&l, " policyvers="); ls(&l, pv[0] ? pv : "absent");
        ob_line(&l);
    }
}
static char last_ctx_pid1[17], last_ctx_self[17];
static void poll_ctx(int ms, char *self_ctx, int *self_len, char *pid1_ctx, int *pid1_len)
{
    char b1[160], b2[160];
    int n1 = read_file_cap("/proc/1/attr/current", b1, sizeof(b1));
    int n2 = read_file_cap("/proc/self/attr/current", b2, sizeof(b2));
    if (n1 > 0) { trim_len(b1, n1); *pid1_len = n1; memcpy(pid1_ctx, b1, (usize)n1 + 1); }
    else { b1[0] = 0; *pid1_len = 0; }
    if (n2 > 0) { trim_len(b2, n2); *self_len = n2; memcpy(self_ctx, b2, (usize)n2 + 1); }
    else { b2[0] = 0; *self_len = 0; }
    char h1[17] = "none", h2[17] = "none";
    if (*pid1_len > 0) sha_hex16(pid1_ctx, (usize)*pid1_len, h1);
    if (*self_len > 0) sha_hex16(self_ctx, (usize)*self_len, h2);
    if (!last_ctx_pid1[0] || !str_eq_path(last_ctx_pid1, h1) || !str_eq_path(last_ctx_self, h2)) {
        s_cpy(last_ctx_pid1, h1, sizeof(last_ctx_pid1));
        s_cpy(last_ctx_self, h2, sizeof(last_ctx_self));
        Line l = line_of("ADR001V1_CTX ms="); li(&l, ms);
        ls(&l, " pid1="); ls(&l, h1);
        ls(&l, " self="); ls(&l, h2);
        ls(&l, " same="); li(&l, *pid1_len > 0 && *self_len > 0 &&
                               str_eq_path(pid1_ctx, self_ctx) ? 1 : 0);
        ob_line(&l);
    }
}
static char pre_ctx[160];
static int pre_len;
static void preload_init_ctx(void)
{
    static char buf[16384];
    int n = read_file_cap("/system/lib64/init/libselinuxadp.z.so", buf, sizeof(buf));
    if (n <= 0) return;
    int start = 0;
    for (int i = 0; i <= n; i++) {
        if (i == n || buf[i] == 0) {
            int len = i - start;
            if (len > 0 && len < 128) {
                char h[17];
                sha_hex16(buf + start, (usize)len, h);
                if (str_eq_path(h, "3f0a37056cd5874c")) {
                    memcpy(pre_ctx, buf + start, (usize)len);
                    pre_ctx[len] = 0;
                    pre_len = len;
                    break;
                }
            }
            start = i + 1;
        }
    }
}
static int do_self_transition(int *ok, int *match, long *last_err)
{
    char ctx[160], back[160];
    int n = 0;
    if (pre_len > 0 && pre_len < (int)sizeof(ctx)) {
        memcpy(ctx, pre_ctx, (usize)pre_len);
        ctx[pre_len] = 0;
        n = pre_len;
    } else {
        n = read_file_cap("/sys/fs/selinux/initial_contexts/init", ctx, sizeof(ctx));
    }
    if (n <= 0) { *last_err = n; return -1; }
    {
        char en[16];
        int enlen = read_file_cap("/sys/fs/selinux/enforce", en, sizeof(en));
        if (enlen <= 0) { *last_err = enlen; return -1; }
    }
    trim_len(ctx, n); n = slen_(ctx);
    if (n <= 0) { *last_err = -22; return -1; }
    int bn = read_file_cap("/proc/self/attr/current", back, sizeof(back));
    if (bn > 0) {
        trim_len(back, bn);
        if (str_eq_path(back, ctx)) {
            *ok = 1; *match = 1; *last_err = 0; return 1;
        }
    }
    int fd = (int)S4(openat, -100, "/proc/self/attr/current", O_WRONLY_ | 02000000, 0);
    if (fd < 0) { *last_err = fd; return -1; }
    long w = S(write, fd, ctx, (usize)n);
    close_fd(fd);
    if (w != n) { *last_err = w; return -1; }
    bn = read_file_cap("/proc/self/attr/current", back, sizeof(back));
    if (bn <= 0) { *last_err = bn; return -1; }
    trim_len(back, bn);
    if (!str_eq_path(back, ctx)) { *last_err = -13; return -1; }
    *ok = 1;
    *match = 1;
    *last_err = 0;
    return 1;
}

static long v1_pipe2(int p[2]);
static long v1_run_cli(const char *tag, int uid, int gid, int ms, const char *nonce)
{
    int pp[2];
    if (v1_pipe2(pp) < 0) return -1;
    long pid = v1_fork();
    if (pid == 0) {
        close_fd(pp[0]);
        int nul = (int)S4(openat, -100, "/dev/null", 0, 0);
        if (nul >= 0) {
            syscall6(__NR_dup3, nul, 0, 0, 0, 0, 0);
            if (nul > 2) close_fd(nul);
        }
        syscall6(__NR_dup3, pp[1], 1, 0, 0, 0, 0);
        syscall6(__NR_dup3, pp[1], 2, 0, 0, 0, 0);
        if (pp[1] > 2) close_fd(pp[1]);
        if (uid != 0 || gid != 0) {
            (void)S(setgroups, 0, 0, 0);
            (void)S(setgid, gid, 0, 0);
            (void)S(setuid, uid, 0, 0);
        }
        char *argv[] = {"/system/bin/hilog", "-x", 0};
        char *envp[] = {"PATH=/system/bin:/bin", "HOME=/", "TERM=linux", 0};
        syscall6(__NR_execve, (long)argv[0], (long)argv, (long)envp, 0, 0, 0);
        wr(1, "EXECFAIL\n", 9);
        finish(127);
    }
    if (pid < 0) { close_fd(pp[0]); close_fd(pp[1]); return -2; }
    close_fd(pp[1]);
    long deadline = now_ms() + 2500;
    int total = 0, lines = 0, found = 0, eof = 0, match = 0;
    int nl = slen_(nonce);
    char buf[4096];
    for (;;) {
        if (total >= (1 << 20)) break;
        long rem = deadline - now_ms();
        if (rem <= 0) break;
        long pr = ppoll_fd(pp[0], 1, rem);
        if (pr <= 0) break;
        long r = S(read, pp[0], buf, sizeof(buf));
        if (r == -4) continue;
        if (r == 0) { eof = 1; break; }
        if (r < 0) break;
        total += (int)r;
        for (int k = 0; k < (int)r; k++) {
            char c = buf[k];
            if (c == '\n') lines++;
            if (nl > 0) {
                if (c == nonce[match]) {
                    match++;
                    if (match == nl) { found = 1; match = 0; }
                } else {
                    match = (c == nonce[0]) ? 1 : 0;
                }
            }
        }
    }
    if (!eof) (void)S(kill, pid, 9, 0);
    close_fd(pp[0]);
    int st = 0; long wr4;
    do { wr4 = syscall6(__NR_wait4, pid, (long)&st, 0, 0, 0, 0); } while (wr4 == -4);
    int rc;
    if ((st & 0x7f) == 0) rc = (st >> 8) & 0xff;
    else rc = 128 + (st & 0x7f);
    Line l = line_of("ADR001V1_HILOGCLI ms="); li(&l, ms);
    ls(&l, " client="); ls(&l, tag);
    ls(&l, " uid="); li(&l, uid);
    ls(&l, " gid="); li(&l, gid);
    ls(&l, " rc="); li(&l, rc);
    ls(&l, " bytes="); li(&l, total);
    ls(&l, " lines="); li(&l, lines);
    ls(&l, " nonce_found="); li(&l, found);
    ls(&l, " eof="); li(&l, eof);
    ob_line(&l);
    return found;
}
static void run_node_access(const char *path, int uid, int ms)
{
    int pp[2];
    if (v1_pipe2(pp) < 0) return;
    long pid = v1_fork();
    if (pid == 0) {
        close_fd(pp[0]);
        if (uid != 0) {
            (void)S(setgroups, 0, 0, 0);
            (void)S(setgid, uid, 0, 0);
            (void)S(setuid, uid, 0, 0);
        }
        long fd = S4(openat, -100, path, 2 /*O_RDWR*/ | 02000000, 0);
        long opened = fd >= 0 ? 1 : 0, er = fd < 0 ? -fd : 0;
        long bv_rc = -9999, bv_ver = 0;
        int is_binder = base_eq(path, "binder") || base_eq(path, "hwbinder") ||
                        base_eq(path, "vndbinder");
        if (is_binder && fd >= 0) {
            int ver = 0;
            long r = syscall6(__NR_ioctl, fd, 0xC0046209L, (long)&ver, 0, 0, 0);
            bv_rc = r; if (r == 0) bv_ver = ver;
        }
        if (fd >= 0) close_fd((int)fd);
        Line l = line_of("ADR001V1_NODEACCESS ms="); li(&l, ms);
        ls(&l, " path="); ls(&l, path);
        ls(&l, " uid="); li(&l, uid);
        ls(&l, " opened="); li(&l, opened);
        ls(&l, " errno="); li(&l, er);
        if (is_binder) {
            ls(&l, " binder_ioctl_rc="); li(&l, bv_rc);
            ls(&l, " binder_version="); li(&l, bv_ver);
        }
        lc(&l, '\n');
        (void)wr(pp[1], l.b, (usize)l.n);
        close_fd(pp[1]);
        finish(0);
    }
    if (pid < 0) { close_fd(pp[0]); close_fd(pp[1]); return; }
    close_fd(pp[1]);
    char out[512];
    int n = 0;
    long pr = ppoll_fd(pp[0], 1, 1000);
    if (pr > 0) {
        n = read_fd_all(pp[0], out, sizeof(out), (int)sizeof(out));
        if (n < 0) n = 0;
    }
    close_fd(pp[0]);
    int st = 0; long wr4;
    do { wr4 = syscall6(__NR_wait4, pid, (long)&st, 0, 0, 0, 0); } while (wr4 == -4);
    (void)st;
    if (n > 0) {
        if (ob_len + n > (int)sizeof(ob)) ob_flush();
        if (ob_len + n <= (int)sizeof(ob)) {
            memcpy(ob + ob_len, out, (usize)n);
            ob_len += n;
        }
    }
}

static void v1_observer_main(const char *nonce, int go_w, int done_r, int oready_w)
{
    preload_init_ctx();
    {
        char hdr = (char)(pre_len > 0 ? pre_len : 0);
        (void)S(write, go_w, &hdr, 1);
        if (pre_len > 0) (void)S(write, go_w, pre_ctx, (usize)pre_len);
        char rb = 'O';
        (void)S(write, oready_w, &rb, 1);
        close_fd(oready_w);
    }
    ob_flush();
    char line0[256];
    {
        Line l = line_of("ADR001V1_OBS_BEGIN pid="); li(&l, (long)ID(getpid));
        ls(&l, " ppid="); li(&l, (long)ID(getppid));
        ls(&l, " uid="); li(&l, (long)ID(geteuid));
        ls(&l, " gid="); li(&l, (long)ID(getegid));
        ls(&l, " ms=0");
        ob_line(&l);
        l = line_of("ADR001V1_NONCE value="); ls(&l, nonce);
        ob_line(&l);
        long sf = S4(openat, -100, "/OLDROOT_SENTINEL", 02000000, 0);
        long serr = sf < 0 ? -sf : 0;
        if (sf >= 0) close_fd((int)sf);
        struct statx ist;
        memset(&ist, 0, sizeof(ist));
        int irc = statx_path("/init", &ist, 1);
        Line rc = line_of("ADR001V1_ROOTCHECK oldroot_sentinel_errno="); li(&rc, serr);
        ls(&rc, " init_rc="); li(&rc, irc);
        ls(&rc, " init_type=");
        if (irc == 0) {
            u32 ity = ist.stx_mode & 0170000;
            if (ity == 0120000) ls(&rc, "sym");
            else if (ity == 0100000) ls(&rc, "reg");
            else ls(&rc, "other");
        } else ls(&rc, "none");
        ob_line(&rc);
    }
    (void)line0;
    long t0 = now_ms();
    int next_proc = 0, next_mem = 0, next_ctx = 0, next_sel = 0;
    int pid1_alive_samples = 0, last_pid1_state = '?';
    int ctx_ok = 0, ctx_match = 0, ctx_fail_logged = 0;
    long ctx_last_err = 0;
    long next_transition = 0;
    int go_sent = 0, hilog_done = 0;
    int cli_root_found = 0, cli_logd_found = 0, cli_sys_found = 0, cli_shell_found = 0;
    char self_ctx[160] = "", pid1_ctx[160] = "";
    int self_len = 0, pid1_len = 0;
    int access_done = 0;
    int hilog_sockets = 0;
    int cur_p1_ok = 0; char cur_p1_state = '?'; int cur_p1_ppid = -1;
    for (;;) {
        long ms_l = now_ms() - t0;
        int ms = (int)ms_l;
        if (ms >= 12000) break;
        if (next_proc == 0 || ms >= next_proc) {
            int p1_ok = 0; char p1_state = '?'; int p1_ppid = -1;
            scan_procs(ms, &p1_ok, &p1_state, &p1_ppid);
            cur_p1_ok = p1_ok; cur_p1_state = p1_state; cur_p1_ppid = p1_ppid;
            if (p1_ok) pid1_alive_samples++;
            int hm = 0;
            scan_nodes(ms, &hilog_sockets, &hm);
            scan_sockdir(ms);
            scan_unixproc(ms);
            scan_mounts(ms);
            scan_pid1fds(ms);
            next_proc = ms + 200;
        }
        if (ms >= next_mem) {
            emit_mem(ms);
            next_mem = ms + 500;
        }
        if (ms >= next_ctx) {
            poll_ctx(ms, self_ctx, &self_len, pid1_ctx, &pid1_len);
            poll_selinux(ms);
            next_ctx = ms + 200;
        }
        /* pid1 heartbeat */
        if (ms >= next_sel) {
            last_pid1_state = cur_p1_ok ? cur_p1_state : 'X';
            Line h = line_of("ADR001V1_HEARTBEAT ms="); li(&h, ms);
            ls(&h, " pid1="); li(&h, cur_p1_ok);
            ls(&h, " state="); lc(&h, last_pid1_state);
            ls(&h, " ppid="); li(&h, cur_p1_ppid);
            ls(&h, " procs="); li(&h, nprocs);
            ls(&h, " pid1_rss="); li(&h, g_pid1_rss);
            Proc *pu = proc_by_base("ueventd");
            Proc *pw = proc_by_base("watchdog_service");
            Proc *ph = proc_by_base("hilogd");
            ls(&h, " ueventd_pid="); li(&h, pu ? pu->pid : 0);
            ls(&h, " ueventd_rss="); li(&h, pu ? pu->rss : -1);
            ls(&h, " watchdog_pid="); li(&h, pw ? pw->pid : 0);
            ls(&h, " watchdog_rss="); li(&h, pw ? pw->rss : -1);
            ls(&h, " hilogd_pid="); li(&h, ph ? ph->pid : 0);
            ls(&h, " hilogd_rss="); li(&h, ph ? ph->rss : -1);
            ob_line(&h);
            next_sel = ms + 500;
        }
        /* SELinux context transition attempt (policy-authorized path only) */
        if (!ctx_ok && ms >= next_transition) {
            int ok = 0, match = 0; long er = 0;
            int r = do_self_transition(&ok, &match, &er);
            if (r > 0) {
                ctx_ok = ok; ctx_match = match; ctx_last_err = er;
                Line l = line_of("ADR001V1_CTX_TRANSITION ms="); li(&l, ms);
                ls(&l, " ok="); li(&l, ok);
                ls(&l, " match="); li(&l, match);
                ls(&l, " errno="); li(&l, er < 0 ? -er : er);
                ob_line(&l);
            } else if (!ctx_fail_logged || ms - next_transition >= 600) {
                ctx_last_err = er;
                if (!ctx_fail_logged) {
                    Line l = line_of("ADR001V1_CTX_TRANSITION ms="); li(&l, ms);
                    ls(&l, " ok=0 match=0 errno="); li(&l, er < 0 ? -er : er);
                    ob_line(&l);
                    ctx_fail_logged = 1;
                }
            }
            next_transition = ms + 200;
        }
        /* trigger writer + hilog end-to-end once ready under enforcing policy */
        if (!go_sent && !hilog_done && ms >= 400) {
            int policy_ok = str_eq_path(last_enforce, "1") && last_policy_bytes > 0;
            Proc *hd = proc_by_base("hilogd");
            int ready = policy_ok && ctx_ok && hilog_sockets == 4 && hd != 0;
            if (ready) {
                delay_ms(80);
                char g = 'G';
                (void)S(write, go_w, &g, 1);
                close_fd(go_w);
                go_sent = 1;
                Line l = line_of("ADR001V1_HILOG_GO ms="); li(&l, ms);
                ls(&l, " sockets="); li(&l, hilog_sockets);
                ls(&l, " policy_ok=1");
                ob_line(&l);
                long pr = ppoll_fd(done_r, 1, 3000);
                int got = 0;
                if (pr > 0) {
                    char b;
                    long r = S(read, done_r, &b, 1);
                    if (r == 1) got = 1;
                }
                close_fd(done_r);
                l = line_of("ADR001V1_HILOG_DONE ms="); li(&l, (int)(now_ms() - t0));
                ls(&l, " got="); li(&l, got);
                ob_line(&l);
                ob_flush();
                int msnow = (int)(now_ms() - t0);
                cli_root_found = v1_run_cli("root", 0, 0, msnow, nonce);
                ob_flush();
                msnow = (int)(now_ms() - t0);
                cli_logd_found = v1_run_cli("logd", 1036, 1007, msnow, nonce);
                ob_flush();
                msnow = (int)(now_ms() - t0);
                cli_sys_found = v1_run_cli("system", 1000, 1000, msnow, nonce);
                ob_flush();
                msnow = (int)(now_ms() - t0);
                cli_shell_found = v1_run_cli("shell", 2000, 2000, msnow, nonce);
                (void)cli_root_found; (void)cli_logd_found;
                (void)cli_sys_found; (void)cli_shell_found;
                ob_flush();
                hilog_done = 1;
                int ms2 = (int)(now_ms() - t0);
                run_node_access("/dev/binder", 0, ms2);
                run_node_access("/dev/binder", 2000, (int)(now_ms() - t0));
                run_node_access("/dev/access_token_id", 0, (int)(now_ms() - t0));
                run_node_access("/dev/access_token_id", 2000, (int)(now_ms() - t0));
                ob_flush();
                access_done = 1;
            }
        }
        if (!go_sent && !hilog_done && ms >= 9000) {
            Line l = line_of("ADR001V1_HILOG_SKIP ms="); li(&l, ms);
            ls(&l, " enforce="); ls(&l, last_enforce[0] ? last_enforce : "absent");
            ls(&l, " policy_bytes="); lu(&l, last_policy_bytes);
            ls(&l, " sockets="); li(&l, hilog_sockets);
            ls(&l, " hilogd="); li(&l, proc_by_base("hilogd") ? 1 : 0);
            ob_line(&l);
            close_fd(go_w);
            close_fd(done_r);
            run_node_access("/dev/binder", 0, (int)(now_ms() - t0));
            run_node_access("/dev/binder", 2000, (int)(now_ms() - t0));
            run_node_access("/dev/access_token_id", 0, (int)(now_ms() - t0));
            run_node_access("/dev/access_token_id", 2000, (int)(now_ms() - t0));
            access_done = 1;
            hilog_done = 1;
        }
        ob_flush();
        delay_ms(25);
    }
    int final_ms = (int)(now_ms() - t0);
    {
        Line l = line_of("ADR001V1_OBS_END ms="); li(&l, final_ms);
        ls(&l, " window_ms=12000");
        ls(&l, " pid1_alive_samples="); li(&l, pid1_alive_samples);
        ls(&l, " pid1_last_state="); lc(&l, last_pid1_state);
        ls(&l, " ctx_ok="); li(&l, ctx_ok);
        ls(&l, " ctx_match="); li(&l, ctx_match);
        ls(&l, " ctx_errno="); li(&l, ctx_last_err < 0 ? -ctx_last_err : ctx_last_err);
        ls(&l, " procs_seen="); li(&l, nprocs);
        ls(&l, " access_done="); li(&l, access_done);
        ob_line(&l);
    }
    ob_flush();
    delay_ms(120);
    ob_flush();
    long rc = syscall6(__NR_reboot, 0xfee1deadL, 672274793L, 0x4321fedcL, 0, 0, 0);
    {
        Line l = line_of("ADR001V1_POWEROFF rc="); li(&l, rc); ob_line(&l);
    }
    ob_flush();
    park_forever();
}

/* ===================== init main ===================== */
static long v1_pipe2(int p[2]) { return syscall6(__NR_pipe2, (long)p, 0, 0, 0, 0, 0); }
static void fd_to_dec(int fd, char *out)
{
    char t[16]; int n = 0;
    unsigned v = fd < 0 ? 0 : (unsigned)fd;
    do { t[n++] = (char)('0' + (v % 10)); v /= 10; } while (v);
    int i = 0; while (n) out[i++] = t[--n];
    out[i] = 0;
}
static void nonce_gen(char out[33])
{
    u8 raw[16];
    int got = 0;
    while (got < 16) {
        long n = syscall6(__NR_getrandom, (long)(raw + got), 16 - got, 0, 0, 0, 0);
        if (n == -4) continue;
        if (n <= 0) abort_stage("nonce_gen", n);
        got += (int)n;
    }
    static const char h[] = "0123456789abcdef";
    for (int i = 0; i < 16; i++) {
        out[2*i] = h[raw[i] >> 4];
        out[2*i+1] = h[raw[i] & 15];
    }
    out[32] = 0;
    memset(raw, 0, sizeof(raw));
}
static long read_one_bounded(int fd, long timeout_ms, int *got)
{
    *got = 0;
    long pr = ppoll_fd(fd, 1, timeout_ms);
    if (pr <= 0) return pr < 0 ? pr : 0;
    char c;
    long r = S(read, fd, &c, 1);
    if (r == 1) { *got = 1; return 1; }
    return r;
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
        Line l = line_of("ADR001V1_INIT_SEED add=1 crng=1 ms="); li(&l, wait);
        send_line(&l);
    }
    memset(seed, 0, sizeof(seed));
    memset(cmd, 0, sizeof(cmd));
    u32 maj = 0, min = 0;
    wait_vda(&maj, &min);
    {
        Line l = line_of("ADR001V1_INIT_DEV vda=1 major="); lu(&l, maj);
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
        Line l = line_of("ADR001V1_INIT_MOUNT dev=/dev/vda root=/newroot fstype=ext4 opts=ro,nodev sysfs_ro=1");
        send_line(&l);
    }
    setup_ram_mounts();
    long rc = S(umount2, "/proc", MNT_DETACH, 0);
    if (rc) abort_stage("umount_proc", rc);
    rc = S(umount2, "/dev", MNT_DETACH, 0);
    if (rc) abort_stage("umount_dev", rc);
    long helper_fd = S4(openat, -100, "/v1_hilog_client", 0 | 0, 0);
    if (helper_fd < 3) abort_stage("helper_open", helper_fd);
    rc = S(chdir, "/newroot", 0, 0);
    if (rc) abort_stage("chdir_newroot", rc);
    rc = syscall6(__NR_mount, (long)"/newroot", (long)"/", 0, MS_MOVE, 0, 0);
    if (rc) abort_stage("ms_move", rc);
    rc = S(chroot, ".", 0, 0);
    if (rc) abort_stage("chroot", rc);
    rc = S(chdir, "/", 0, 0);
    if (rc) abort_stage("chdir_root", rc);
    {
        long nc = S4(openat, -100, "/dev/console", 2 | 02000000, 0);
        if (nc < 0) abort_stage("console_reopen", nc);
        for (int i = 0; i < 3; i++)
            if (syscall6(__NR_dup3, nc, i, 0, 0, 0, 0) != i)
                abort_stage("console_dup", 0);
        if (nc > 2) close_fd((int)nc);
    }
    mark("SWITCHROOT");

    int ready[2], go[2], done[2], oready[2];
    if (v1_pipe2(ready) < 0 || v1_pipe2(go) < 0 || v1_pipe2(done) < 0 ||
        v1_pipe2(oready) < 0)
        abort_stage("pipe2", 0);
    char nonce[33];
    nonce_gen(nonce);
    /* writer child: exec the open-source dynamic client (real libhilog client) */
    long wpid = v1_fork();
    if (wpid == 0) {
        close_fd(ready[0]); close_fd(go[1]); close_fd(done[0]);
        close_fd(oready[0]); close_fd(oready[1]);
        char f3[16], f4[16], f5[16], f6[16];
        fd_to_dec(ready[1], f3); fd_to_dec(go[0], f4);
        fd_to_dec(done[1], f5); fd_to_dec(helper_fd, f6);
        char *argv[] = {"/system/bin/hilog", nonce, f3, f4, f5, f6, "2000", 0};
        char *envp[] = {"PATH=/system/bin:/bin", "HOME=/", "TERM=linux", 0};
        syscall6(__NR_execveat, (long)helper_fd, (long)"", (long)argv,
                 (long)envp, AT_EMPTY_PATH, 0);
        Line l = line_of("ADR001V1_INIT_WRITER_EXEC_FAIL detail="); li(&l, -1);
        send_line(&l);
        park_forever();
    }
    if (wpid < 0) abort_stage("fork_writer", wpid);
    close_fd(ready[1]); close_fd(go[0]); close_fd(done[1]);
    /* observer child stays in memory; PID1 continues to exec commercial init */
    long opid = v1_fork();
    if (opid == 0) {
        close_fd(ready[0]); close_fd(ready[1]); close_fd(helper_fd);
        close_fd(go[0]); close_fd(done[1]); close_fd(oready[0]);
        v1_observer_main(nonce, go[1], done[0], oready[1]);
        park_forever();
    }
    if (opid < 0) abort_stage("fork_observer", opid);
    close_fd(helper_fd);
    close_fd(go[0]); close_fd(go[1]); close_fd(done[0]); close_fd(done[1]);
    close_fd(oready[1]);
    int got = 0;
    long rr = read_one_bounded(ready[0], 4000, &got);
    close_fd(ready[0]);
    if (!got) abort_stage("writer_ready", rr < 0 ? rr : 0);
    int ogot = 0;
    long orr = read_one_bounded(oready[0], 4000, &ogot);
    close_fd(oready[0]);
    if (!ogot) abort_stage("observer_preload", orr < 0 ? orr : 0);
    {
        Line l = line_of("ADR001V1_INIT_FORK writer="); li(&l, wpid);
        ls(&l, " observer="); li(&l, opid);
        send_line(&l);
    }
    for (int fd = 3; fd < 1024; fd++) close_fd(fd);
    {
        Line l = line_of("ADR001V1_INIT_EXEC path=/system/bin/init");
        send_line(&l);
    }
    char *argv[] = {"/system/bin/init", 0};
    char *envp[] = {"PATH=/system/bin:/bin", "HOME=/", "TERM=linux", 0};
    rc = syscall6(__NR_execve, (long)"/system/bin/init", (long)argv, (long)envp, 0, 0, 0);
    abort_stage("execve", rc);
}
