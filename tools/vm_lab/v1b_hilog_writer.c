/* ADR-001-V1b honest one-shot libhilog writer test client (lab VM only).
 * Dynamically linked against L53 ld-musl-aarch64.so.1 and libhilog.so.
 * Starts silent before policy load (zero syscalls/AVCs during commercial boot),
 * wakes once after boot settles (t ~ 16.6 s) on pipe signal, transitions via
 * policy-allowed kernel->init path, drops to verified non-root uid/gid 2000
 * (asserting every syscall == 0 and getuid/geteuid/getgid/getegid == 2000),
 * calls commercial HiLogPrint with a random nonce, reports results, and exits.
 */
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long usize;

static long sc(long n, long a, long b, long c, long d, long e, long f)
{
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc 0" : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory", "cc");
    return x0;
}

#define NR_openat     56
#define NR_close      57
#define NR_read       63
#define NR_write      64
#define NR_exit_group 94
#define NR_nanosleep  101
#define NR_setgid     144
#define NR_setuid     146
#define NR_setgroups  159
#define NR_getuid     174
#define NR_geteuid    175
#define NR_getgid     176
#define NR_getegid    177
#define AT_FDCWD      (-100)

extern int HiLogPrint(int type, int level, unsigned int domain,
                      const char *tag, const char *fmt, ...);
extern int HiLogPrintNoDict(int type, int level, unsigned int domain,
                            const char *tag, const char *fmt, ...);

static int p_int(const char *s)
{
    int v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v;
}

static void sleep_ms(long ms)
{
    struct { long sec; long nsec; } ts = {ms / 1000, (ms % 1000) * 1000000L};
    (void)sc(NR_nanosleep, (long)&ts, 0, 0, 0, 0, 0);
}

static int read_file_exact(const char *path, void *buf, usize n)
{
    long fd = sc(NR_openat, AT_FDCWD, (long)path, 0 | 02000000, 0, 0, 0);
    if (fd < 0) return -1;
    u8 *p = (u8 *)buf;
    usize got = 0;
    while (got < n) {
        long r = sc(NR_read, fd, (long)(p + got), (long)(n - got), 0, 0, 0);
        if (r == -4) continue;
        if (r <= 0) { (void)sc(NR_close, fd, 0, 0, 0, 0, 0); return -1; }
        got += (usize)r;
    }
    (void)sc(NR_close, fd, 0, 0, 0, 0, 0);
    return 0;
}

static char *ap_s(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *ap_i(char *p, long v)
{
    if (v < 0) { *p++ = '-'; v = -v; }
    char t[24]; int n = 0;
    unsigned long u = (unsigned long)v;
    do { t[n++] = (char)('0' + (u % 10)); u /= 10; } while (u);
    while (n) *p++ = t[--n];
    return p;
}

static void emit(const char *s, usize n)
{
    usize off = 0;
    while (off < n) {
        long r = sc(NR_write, 1, (long)(s + off), (long)(n - off), 0, 0, 0);
        if (r == -4) continue;
        if (r <= 0) break;
        off += (usize)r;
    }
}

static int transition_self(const char *ctx, int ctx_len)
{
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/attr/current", 1 /*O_WRONLY*/ | 02000000, 0, 0, 0);
    if (fd < 0) return (int)fd;
    long w = sc(NR_write, fd, (long)ctx, ctx_len, 0, 0, 0);
    (void)sc(NR_close, fd, 0, 0, 0, 0, 0);
    if (w != ctx_len) return w < 0 ? (int)w : -5;

    char back[160];
    fd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/attr/current", 0 | 02000000, 0, 0, 0);
    if (fd < 0) return (int)fd;
    long r = sc(NR_read, fd, (long)back, sizeof(back) - 1, 0, 0, 0);
    (void)sc(NR_close, fd, 0, 0, 0, 0, 0);
    if (r <= 0) return -5;
    while (r > 0 && (back[r - 1] == 0 || back[r - 1] == '\n')) r--;
    if (r != ctx_len) return -13;
    for (int i = 0; i < ctx_len; i++) if (back[i] != ctx[i]) return -13;
    return 0;
}

int v1b_writer_main(int argc, char **argv)
{
    if (argc < 5) (void)sc(NR_exit_group, 2, 0, 0, 0, 0, 0);
    int ready_w = p_int(argv[1]);
    int self_fd = p_int(argv[2]);
    int delay_ms_arg = p_int(argv[3]);
    const char *ctx = argv[4];
    int ctx_len = 0;
    while (ctx[ctx_len]) ctx_len++;
    if (self_fd >= 3) (void)sc(NR_close, self_fd, 0, 0, 0, 0, 0);

    char rdy = 'R';
    (void)sc(NR_write, ready_w, (long)&rdy, 1, 0, 0, 0);
    (void)sc(NR_close, ready_w, 0, 0, 0, 0, 0);

    /* Sleep silently during commercial boot (0 syscalls, 0 AVCs), then transition
     * kernel -> init and read the nonce file written on /tmp by the probe. */
    sleep_ms(delay_ms_arg > 0 ? delay_ms_arg : 16250);

    int ctx_rc = transition_self(ctx, ctx_len);
    if (ctx_rc == 0) {
        long cfd = sc(NR_openat, AT_FDCWD, (long)"/dev/console", 1 | 0400 | 02000000, 0, 0, 0);
        if (cfd >= 0) {
            (void)sc(24 /*__NR_dup3*/, cfd, 1, 0, 0, 0, 0);
            if (cfd > 2) (void)sc(NR_close, cfd, 0, 0, 0, 0, 0);
        }
    }

    char nonce[33];
    int got_nonce = 0;
    for (int i = 0; i < 60; i++) {
        if (read_file_exact("/tmp/v1b_nonce", nonce, 32) == 0) {
            nonce[32] = 0;
            got_nonce = 1;
            break;
        }
        sleep_ms(20);
    }

    long sg_rc = sc(NR_setgroups, 0, 0, 0, 0, 0, 0);
    long gid_rc = sc(NR_setgid, 2000, 0, 0, 0, 0, 0);
    long uid_rc = sc(NR_setuid, 2000, 0, 0, 0, 0, 0);
    long uid = sc(NR_getuid, 0, 0, 0, 0, 0, 0);
    long euid = sc(NR_geteuid, 0, 0, 0, 0, 0, 0);
    long gid = sc(NR_getgid, 0, 0, 0, 0, 0, 0);
    long egid = sc(NR_getegid, 0, 0, 0, 0, 0, 0);

    int core_rc = -9999, app_rc = -9999;
    int creds_ok = (ctx_rc == 0 && got_nonce == 1 && sg_rc == 0 && gid_rc == 0 &&
                    uid_rc == 0 && uid == 2000 && euid == 2000 &&
                    gid == 2000 && egid == 2000);
    if (creds_ok) {
        core_rc = HiLogPrintNoDict(3 /*LOG_CORE*/, 4 /*LOG_INFO*/, 0xD002D00u,
                                   "ADR001V1C", "V1C_NONCE=%{public}s", nonce);
        app_rc = HiLogPrint(3 /*LOG_CORE*/, 4 /*LOG_INFO*/, 0xD002D00u,
                            "ADR001V1C", "V1C_DICT=%{public}s", nonce);
    }

    char out[320], *p = out;
    p = ap_s(p, "ADR001V1B_WRITER ctx_rc="); p = ap_i(p, ctx_rc);
    p = ap_s(p, " got_nonce="); p = ap_i(p, got_nonce);
    p = ap_s(p, " setgroups_rc="); p = ap_i(p, sg_rc);
    p = ap_s(p, " setgid_rc="); p = ap_i(p, gid_rc);
    p = ap_s(p, " setuid_rc="); p = ap_i(p, uid_rc);
    p = ap_s(p, " uid="); p = ap_i(p, uid);
    p = ap_s(p, " euid="); p = ap_i(p, euid);
    p = ap_s(p, " gid="); p = ap_i(p, gid);
    p = ap_s(p, " egid="); p = ap_i(p, egid);
    p = ap_s(p, " core_rc="); p = ap_i(p, core_rc);
    p = ap_s(p, " app_rc="); p = ap_i(p, app_rc);
    *p++ = '\n';
    emit(out, (usize)(p - out));

    long dfd = sc(NR_openat, AT_FDCWD, (long)"/tmp/v1b_writer_done",
                  1 | 0100 | 01000 /*O_WRONLY|O_CREAT|O_TRUNC*/ | 02000000, 0644, 0, 0);
    if (dfd >= 0) {
        char dn = 'D';
        (void)sc(NR_write, dfd, (long)&dn, 1, 0, 0, 0);
        (void)sc(NR_close, dfd, 0, 0, 0, 0, 0);
    }
    (void)sc(NR_exit_group, creds_ok ? 0 : 1, 0, 0, 0, 0, 0);
    return 0;
}

__attribute__((naked, used)) void _start(void)
{
    __asm__ volatile(
        "mov x29, #0\n"
        "mov x30, #0\n"
        "mov x0, sp\n"
        "and sp, x0, #0xfffffffffffffff0\n"
        "ldr w1, [x0]\n"
        "add x2, x0, #8\n"
        "adrp x0, v1b_writer_main\n"
        "add x0, x0, :lo12:v1b_writer_main\n"
        "mov x3, #0\n"
        "mov x4, #0\n"
        "mov x5, #0\n"
        "mov x6, #0\n"
        "bl __libc_start_main\n"
        "brk #0\n");
}
