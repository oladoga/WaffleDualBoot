/* ADR-001 open-source PID 1 probe (freestanding static AArch64, lab only).
 * Runs as /system/bin/init after the minimal /init switch_root. Observes real
 * guest state only: PID 1, fds, mounts, block ro flag, metadata/xattrs via
 * kernel syscalls, read-only write failures, bounded RAM writes, MemAvailable
 * and RSS, hardlinks/symlinks, old-root escape. Emits ADR001_* records and
 * requests guest poweroff. Never contains commercial bytes or label text. */
#include "sys.h"

#ifndef __NR_lgetxattr
#define __NR_lgetxattr 9
#endif
#ifndef __NR_readlinkat
#define __NR_readlinkat 78
#endif
#ifndef __NR_statfs
#define __NR_statfs 43
#endif
#ifndef __NR_reboot
#define __NR_reboot 142
#endif
#ifndef __NR_dup3
#define __NR_dup3 24
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef STATX_BASIC_STATS
#define STATX_BASIC_STATS 0x7ffU
#endif

typedef struct { char b[1200]; int n; } Line;
static void lc(Line *l, char c) { if (l->n < 1199) l->b[l->n++] = c; }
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
static Line line(const char *m) { Line l = {{0}, 0}; ls(&l, m); return l; }
static void loct(Line *l, u32 v)
{
    char t[16]; int p = 0;
    do { t[p++] = (char)('0' + (v & 7)); v >>= 3; } while (v);
    lc(l, '0');
    while (p) lc(l, t[--p]);
}
static void lhval(Line *l, u64 v)
{
    static const char h[] = "0123456789abcdef";
    char t[16]; int p = 0;
    do { t[p++] = h[v & 15]; v >>= 4; } while (v);
    ls(l, "0x"); while (p) lc(l, t[--p]);
}
static int memcmp(const void *a, const void *b, usize n);
__attribute__((noreturn)) static void abort_probe(const char *stage, long err)
{
    Line l = line("ADR001_PROBE_ABORT stage="); ls(&l, stage);
    ls(&l, " errno="); li(&l, err); send_line(&l);
    park_forever();
}

/* Minimal SHA-256 for xattr/data digests (no raw label text in logs). */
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
static u32 rr(u32 x, int n) { return (x >> n) | (x << (32 - n)); }
static void sha_block(Sha *s, const u8 *p)
{
    u32 w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((u32)p[4*i] << 24) | ((u32)p[4*i+1] << 16) | ((u32)p[4*i+2] << 8) | p[4*i+3];
    for (int i = 16; i < 64; i++) {
        u32 s0 = rr(w[i-15],7) ^ rr(w[i-15],18) ^ (w[i-15] >> 3);
        u32 s1 = rr(w[i-2],17) ^ rr(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    u32 a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],e=s->h[4],f=s->h[5],g=s->h[6],h=s->h[7];
    for (int i = 0; i < 64; i++) {
        u32 S1 = rr(e,6) ^ rr(e,11) ^ rr(e,25);
        u32 ch = (e & f) ^ (~e & g);
        u32 t1 = h + S1 + ch + K256[i] + w[i];
        u32 S0 = rr(a,2) ^ rr(a,13) ^ rr(a,22);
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
static void sha_hex(const u8 *data, usize n, char out[65])
{
    Sha s; u8 d[32]; static const char h[] = "0123456789abcdef";
    sha_init(&s); sha_update(&s, data, n); sha_final(&s, d);
    for (int i = 0; i < 32; i++) { out[2*i]=h[d[i]>>4]; out[2*i+1]=h[d[i]&15]; }
    out[64] = 0;
}

static int read_fd_all(int fd, char *buf, usize cap)
{
    usize n = 0;
    while (n < cap) {
        long r = S(read, fd, buf + n, cap - n);
        if (r == -4) continue;
        if (r < 0) return (int)r;
        if (!r) break;
        n += (usize)r;
    }
    return (int)n;
}

static void emit_mounts(void)
{
    char buf[8192];
    int fd = S4(openat, -100, "/proc/mounts", 02000000 /* CLOEXEC */, 0);
    if (fd < 0) { Line l = line("ADR001_MOUNTS_ERR errno="); li(&l, -fd); send_line(&l); return; }
    int n = read_fd_all(fd, buf, sizeof(buf) - 1);
    close_fd(fd);
    if (n <= 0) { Line l = line("ADR001_MOUNTS_ERR errno="); li(&l, -n); send_line(&l); return; }
    buf[n] = 0;
    int i = 0;
    while (i < n) {
        int j = i;
        while (j < n && buf[j] != '\n') j++;
        buf[j] = 0;
        char *f[5] = {0,0,0,0,0};
        int nf = 0, k = i;
        while (k < j && nf < 5) {
            while (k < j && buf[k] == ' ') k++;
            if (k >= j) break;
            f[nf++] = &buf[k];
            while (k < j && buf[k] != ' ') k++;
            if (k < j) buf[k++] = 0;
        }
        if (nf >= 4) {
            const char *pts[] = {"/", "/data", "/tmp", "/dev", "/proc", "/sys"};
            int hit = 0;
            for (unsigned z = 0; z < sizeof(pts)/sizeof(pts[0]); z++)
                if (seq(f[1], pts[z]) == 0) hit = 1;
            if (hit) {
                Line l = line("ADR001_MOUNT point="); ls(&l, f[1]);
                ls(&l, " source="); ls(&l, f[0]);
                ls(&l, " fstype="); ls(&l, f[2]);
                ls(&l, " opts="); ls(&l, f[3]);
                send_line(&l);
            }
        }
        i = j + 1;
    }
}

static void emit_stat(const char *path)
{
    struct statx st;
    memset(&st, 0, sizeof(st));
    int rc = (int)syscall6(__NR_statx, -100, (long)path, AT_SYMLINK_NOFOLLOW,
                           STATX_BASIC_STATS, (long)&st, 0);
    Line l = line("ADR001_STAT path="); ls(&l, path);
    if (rc) { ls(&l, " rc="); li(&l, rc); send_line(&l); return; }
    ls(&l, " mode="); loct(&l, st.stx_mode);
    ls(&l, " uid="); lu(&l, st.stx_uid);
    ls(&l, " gid="); lu(&l, st.stx_gid);
    ls(&l, " size="); lu(&l, st.stx_size);
    ls(&l, " ino="); lu(&l, st.stx_ino);
    ls(&l, " nlink="); lu(&l, st.stx_nlink);
    ls(&l, " type=");
    u32 ty = st.stx_mode & 0170000;
    if (ty == 0100000) ls(&l, "reg"); else if (ty == 0040000) ls(&l, "dir");
    else if (ty == 0120000) ls(&l, "sym"); else ls(&l, "other");
    send_line(&l);
}

static void emit_xattr(const char *path, const char *name)
{
    u8 val[256];
    long rc = syscall6(__NR_lgetxattr, (long)path, (long)name, (long)val,
                       sizeof(val), 0, 0);
    Line l = line("ADR001_XATTR path="); ls(&l, path);
    ls(&l, " name="); ls(&l, name);
    if (rc >= 0) {
        char hex[65];
        sha_hex(val, (usize)rc, hex);
        ls(&l, " len="); lu(&l, (u64)rc);
        ls(&l, " sha256="); ls(&l, hex);
    } else {
        ls(&l, " len=-1 errno="); li(&l, -rc);
    }
    send_line(&l);
}

static void write_ro_check(const char *path, int creat)
{
    long fd = S4(openat, -100, path, 1 /*O_WRONLY*/ | (creat ? 0100 | 0200 : 0), 0600);
    Line l = line("ADR001_WRITE_RO path="); ls(&l, path);
    if (fd >= 0) {
        long w = S(write, fd, "x", 1);
        close_fd((int)fd);
        ls(&l, " unexpectedly_opened=1 write_rc="); li(&l, w);
    } else {
        ls(&l, " opened=0 errno="); li(&l, -fd);
        if (-fd == 30 || -fd == 13 || -fd == 1) ls(&l, " fail_as_expected=1");
        else ls(&l, " fail_as_expected=0");
    }
    send_line(&l);
}

static void ram_write_check(const char *path)
{
    static const char data[] = "ADR001-RAM-WRITE-OK\n";
    int fd = (int)S4(openat, -100, path, 1 | 0100 | 01000, 0644);
    Line l = line("ADR001_RAM_WRITE path="); ls(&l, path);
    if (fd < 0) { ls(&l, " open_errno="); li(&l, -fd); send_line(&l); return; }
    long w = S(write, fd, data, sizeof(data) - 1);
    close_fd(fd);
    ls(&l, " write_rc="); li(&l, w);
    char rb[64];
    int rfd = (int)S4(openat, -100, path, 02000000, 0);
    int got = rfd < 0 ? rfd : read_fd_all(rfd, rb, sizeof(rb));
    if (rfd >= 0) close_fd(rfd);
    int ok = (w == (long)(sizeof(data) - 1) && got == (int)(sizeof(data) - 1) &&
              memcmp(rb, data, sizeof(data) - 1) == 0);
    ls(&l, " readback_ok="); li(&l, ok ? 1 : 0);
    long ur = S(unlinkat, -100, path, 0);
    ls(&l, " cleanup_ok="); li(&l, ur == 0 ? 1 : 0);
    send_line(&l);
}

static int memcmp(const void *a, const void *b, usize n)
{
    const u8 *x = a, *y = b;
    for (usize i = 0; i < n; i++) if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    return 0;
}

static void emit_statfs(const char *pt)
{
    struct statfs sf;
    memset(&sf, 0, sizeof(sf));
    long rc = S(statfs, pt, &sf, 0);
    Line l = line("ADR001_STATFS point="); ls(&l, pt);
    if (rc) { ls(&l, " rc="); li(&l, rc); send_line(&l); return; }
    ls(&l, " ftype="); lhval(&l, (u64)(u32)sf.f_type);
    ls(&l, " bsize="); lu(&l, (u64)sf.f_bsize);
    ls(&l, " blocks="); lu(&l, (u64)sf.f_blocks);
    ls(&l, " bfree="); lu(&l, (u64)sf.f_bfree);
    send_line(&l);
}

static u64 scan_kb(const char *buf, int n, const char *key)
{
    int kl = (int)slen(key);
    for (int i = 0; i + kl < n; i++) {
        if (memcmp(buf + i, key, (usize)kl) == 0) {
            int j = i + kl;
            while (j < n && (buf[j] == ' ' || buf[j] == '\t')) j++;
            u64 v = 0;
            while (j < n && buf[j] >= '0' && buf[j] <= '9') { v = v * 10 + (u64)(buf[j] - '0'); j++; }
            return v;
        }
    }
    return 0;
}

static void emit_mem(void)
{
    char buf[4096];
    int n = cat_file("/proc/meminfo", buf, sizeof(buf) - 1);
    u64 tot = n > 0 ? scan_kb(buf, n, "MemTotal:") : 0;
    u64 av = n > 0 ? scan_kb(buf, n, "MemAvailable:") : 0;
    Line l = line("ADR001_MEM total_kb="); lu(&l, tot);
    ls(&l, " avail_kb="); lu(&l, av); send_line(&l);
    n = cat_file("/proc/self/status", buf, sizeof(buf) - 1);
    u64 rss = n > 0 ? scan_kb(buf, n, "VmRSS:") : 0;
    l = line("ADR001_RSS kb="); lu(&l, rss); send_line(&l);
}

static void emit_runtime_checks(void)
{
    int extra = 0;
    char path[64], target[64];
    const char *pfx = "/proc/self/fd/";
    int pl = (int)slen(pfx);
    for (int i = 0; i < pl; i++) path[i] = pfx[i];
    for (int fd = 3; fd < 16; fd++) {
        int p = pl, v = fd;
        char num[4]; int q = 0;
        do { num[q++] = (char)('0' + v % 10); v /= 10; } while (v);
        while (q) path[p++] = num[--q];
        path[p] = 0;
        long r = syscall6(__NR_readlinkat, -100, (long)path, (long)target, 63, 0, 0);
        if (r >= 0) extra++;
    }
    Line l = line("ADR001_FDS extra="); li(&l, extra);
    char cwd[64]; long rc = syscall6(__NR_readlinkat, -100, (long)"/proc/self/cwd",
                                     (long)cwd, 63, 0, 0);
    if (rc < 0) { cwd[0] = '?'; cwd[1] = 0; } else cwd[rc] = 0;
    ls(&l, " cwd="); ls(&l, cwd);
    ls(&l, " pid="); li(&l, (long)ID(getpid));
    ls(&l, " ppid="); li(&l, (long)ID(getppid));
    ls(&l, " uid="); li(&l, (long)ID(geteuid));
    send_line(&l);
    int fd = (int)S4(openat, -100, "/OLDROOT_SENTINEL", 02000000, 0);
    l = line("ADR001_OLDROOT_ESCAPE opened="); li(&l, fd >= 0 ? 1 : 0);
    ls(&l, " errno="); li(&l, fd >= 0 ? 0 : -fd);
    send_line(&l);
    if (fd >= 0) close_fd(fd);
    struct statx st;
    memset(&st, 0, sizeof(st));
    rc = (int)syscall6(__NR_statx, -100, (long)"/init", AT_SYMLINK_NOFOLLOW,
                       STATX_BASIC_STATS, (long)&st, 0);
    l = line("ADR001_OLDROOT_INIT exists=");
    li(&l, rc == 0 ? 1 : 0);
    ls(&l, " type=");
    if (rc == 0) {
        if ((st.stx_mode & 0170000) == 0120000) ls(&l, "symlink");
        else if ((st.stx_mode & 0170000) == 0100000) ls(&l, "regular");
        else ls(&l, "other");
    } else ls(&l, "none");
    send_line(&l);
}


static void emit_mountpoint(const char *path)
{
    struct statx st;
    memset(&st, 0, sizeof(st));
    int rc = (int)syscall6(__NR_statx, -100, (long)path, 0,
                           STATX_BASIC_STATS, (long)&st, 0);
    Line l = line("ADR001_MPOINT path="); ls(&l, path);
    if (rc) { ls(&l, " rc="); li(&l, rc); send_line(&l); return; }
    ls(&l, " type=");
    u32 ty = st.stx_mode & 0170000;
    if (ty == 0040000) ls(&l, "dir");
    else if (ty == 0100000) ls(&l, "reg");
    else if (ty == 0120000) ls(&l, "sym");
    else ls(&l, "other");
    ls(&l, " mode="); loct(&l, st.stx_mode);
    ls(&l, " uid="); lu(&l, st.stx_uid);
    ls(&l, " gid="); lu(&l, st.stx_gid);
    send_line(&l);
}

static void emit_devnodes(void)
{
    const struct { const char *p; u32 maj, mi; } dn[] = {
        {"/dev/console", 5, 1}, {"/dev/null", 1, 3}, {"/dev/zero", 1, 5},
        {"/dev/random", 1, 8}, {"/dev/urandom", 1, 9},
    };
    for (unsigned i = 0; i < sizeof(dn) / sizeof(dn[0]); i++) {
        struct statx st;
        memset(&st, 0, sizeof(st));
        int rc = (int)syscall6(__NR_statx, -100, (long)dn[i].p,
                               AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS,
                               (long)&st, 0);
        Line l = line("ADR001_DEVNODE path="); ls(&l, dn[i].p);
        if (rc) {
            ls(&l, " exists=0 errno="); li(&l, -rc);
            send_line(&l);
            continue;
        }
        ls(&l, " exists=1 type=");
        u32 ty = st.stx_mode & 0170000;
        if (ty == 0020000) ls(&l, "chr");
        else if (ty == 0100000) ls(&l, "reg");
        else ls(&l, "other");
        ls(&l, " mode="); loct(&l, st.stx_mode);
        ls(&l, " uid="); lu(&l, st.stx_uid);
        ls(&l, " gid="); lu(&l, st.stx_gid);
        ls(&l, " major="); lu(&l, st.stx_rdev_major);
        ls(&l, " minor="); lu(&l, st.stx_rdev_minor);
        ls(&l, " expect_major="); lu(&l, dn[i].maj);
        ls(&l, " expect_minor="); lu(&l, dn[i].mi);
        send_line(&l);
    }
}

static void emit_dev_behavior(void)
{
    char b[8];
    int fd = (int)S4(openat, -100, "/dev/null", 1 | 02000000, 0);
    long wr = fd < 0 ? fd : S(write, fd, "test", 4);
    if (fd >= 0) close_fd(fd);
    fd = (int)S4(openat, -100, "/dev/null", 02000000, 0);
    long nr = fd < 0 ? fd : S(read, fd, b, 4);
    if (fd >= 0) close_fd(fd);
    fd = (int)S4(openat, -100, "/dev/zero", 02000000, 0);
    long nz = fd < 0 ? fd : S(read, fd, b, 4);
    if (fd >= 0) close_fd(fd);
    int allz = (nz == 4 && b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0);
    Line l = line("ADR001_DEVBEHAVIOR null_write_rc="); li(&l, wr);
    ls(&l, " null_read_rc="); li(&l, nr);
    ls(&l, " zero_read_rc="); li(&l, nz);
    ls(&l, " zero_all_zero="); li(&l, allz ? 1 : 0);
    send_line(&l);
}

__attribute__((noreturn)) void _start(void)
{
    if (ID(getpid) != 1) { abort_probe("pid", ID(getpid)); }
    Line l = line("ADR001_PROBE_BEGIN pid="); li(&l, (long)ID(getpid));
    ls(&l, " uid="); li(&l, (long)ID(geteuid));
    send_line(&l);
    emit_runtime_checks();
    emit_mounts();
    emit_mountpoint("/data");
    emit_mountpoint("/tmp");
    emit_mountpoint("/dev");
    emit_mountpoint("/proc");
    emit_mountpoint("/sys");
    emit_devnodes();
    emit_dev_behavior();
    {
        char b[64];
        int n = cat_file("/sys/block/vda/ro", b, sizeof(b) - 1);
        Line m = line("ADR001_BLOCK ro=");
        if (n > 0 && (b[0] == '1' || b[0] == '0')) lc(&m, b[0]); else ls(&m, "unknown");
        n = cat_file("/sys/block/vda/dev", b, sizeof(b) - 1);
        ls(&m, " dev=");
        if (n > 0) { for (int i = 0; i < n; i++) if (b[i] != '\n' && b[i] != '\r') lc(&m, b[i]); }
        else ls(&m, "unknown");
        send_line(&m);
    }
    const char *paths[] = {
        "/system/bin/init", "/system/etc/init.cfg", "/system/etc/adr001_cap",
        "/system/etc/adr001_hard_a", "/system/etc/adr001_hard_b",
        "/system/etc/adr001_link", "/system/etc/adr001_target",
    };
    int np = (int)(sizeof(paths) / sizeof(paths[0]));
    for (int i = 0; i < np; i++) emit_stat(paths[i]);
    for (int i = 0; i < np; i++) {
        emit_xattr(paths[i], "security.selinux");
        emit_xattr(paths[i], "security.capability");
        emit_xattr(paths[i], "user.adr001");
    }
    {
        char lb[128];
        long r = syscall6(__NR_readlinkat, -100, (long)"/system/etc/adr001_link",
                          (long)lb, sizeof(lb) - 1, 0, 0);
        Line m = line("ADR001_READLINK path=/system/etc/adr001_link ");
        if (r >= 0) { lb[r] = 0; ls(&m, "target="); ls(&m, lb); }
        else { ls(&m, "errno="); li(&m, -r); }
        send_line(&m);
    }
    write_ro_check("/system/ro_write_test", 1);
    write_ro_check("/system/bin/init", 0);
    ram_write_check("/tmp/adr001_probe");
    ram_write_check("/data/adr001_probe");
    ram_write_check("/dev/adr001_probe");
    emit_statfs("/tmp");
    emit_statfs("/data");
    emit_statfs("/dev");
    emit_mem();
    l = line("ADR001_PROBE_END rc=0");
    send_line(&l);
    long rc = syscall6(__NR_reboot, 0xfee1deadL, 672274793L, 0x4321fedcL, 0, 0, 0);
    Line p = line("ADR001_POWEROFF rc="); li(&p, rc); send_line(&p);
    park_forever();
}
