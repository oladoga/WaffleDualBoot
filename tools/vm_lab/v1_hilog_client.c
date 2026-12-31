/* ADR-001-V1 open-source one-shot hilog writer client (lab only).
 * Dynamically linked against the commercial musl loader/libc and libhilog.so
 * exactly like factory clients; only the symbol call/ABI is open source.
 * Invoked via execveat before policy load; after receiving a go byte from the
 * observer it transitions to the PID1 SELinux context using the policy-allowed
 * kernel->init/init->init path, drops to a non-root UID, calls HiLogPrint once
 * with the unique non-sensitive nonce, reports raw markers, and exits.
 * Never contains commercial label text or hardcoded security contexts. */
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long usize;
typedef long ssize;
typedef long s64;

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
#define NR_readlinkat 78
#define NR_openat 56
#define NR_close 57
#define NR_read 63
#define NR_write 64
#define NR_nanosleep 101
#define NR_getuid 174
#define NR_setuid 146
#define NR_setgid 144
#define NR_setgroups 159
#define NR_exit_group 94
#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CLOEXEC 02000000

extern int HiLogPrint(int type, int level, unsigned int domain,
                      const char *tag, const char *fmt, ...);
extern int __libc_start_main(int (*main)(int, char **), int argc, char **argv,
                             void (*init)(void), void (*fini)(void),
                             void (*rtld_fini)(void), void *stack_end);

static int atoi_(const char *s)
{
    int neg = 0, v = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return neg ? -v : v;
}
static void put_str(char *b, int *n, const char *s)
{
    while (*s && *n < 220) b[(*n)++] = *s++;
}
static void put_num(char *b, int *n, long v)
{
    char t[24]; int p = 0;
    unsigned long u = v < 0 ? (unsigned long)(-v) : (unsigned long)v;
    if (v < 0) { if (*n < 220) b[(*n)++] = '-'; }
    do { t[p++] = (char)('0' + (u % 10)); u /= 10; } while (u);
    while (p && *n < 220) b[(*n)++] = t[--p];
}
static void fmt_line(const char *a, const char *b, long v1, const char *c,
                     long v2, const char *d, long v3)
{
    char buf[256]; int n = 0;
    put_str(buf, &n, a);
    put_str(buf, &n, b); put_num(buf, &n, v1);
    put_str(buf, &n, c); put_num(buf, &n, v2);
    put_str(buf, &n, d); put_num(buf, &n, v3);
    if (n < 254) buf[n++] = '\n';
    else { n = 0; }
    (void)sc(NR_write, 1, (long)buf, n, 0, 0, 0);
}
static void sleep_ms(long ms)
{
    /* __kernel_timespec { s64 tv_sec; s64 tv_nsec; } */
    s64 ts[2];
    ts[0] = ms / 1000;
    ts[1] = (ms % 1000) * 1000000L;
    (void)sc(NR_nanosleep, (long)ts, 0, 0, 0, 0, 0);
}
static int read_file(const char *path, char *buf, int cap)
{
    long fd = sc(NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return (int)fd;
    long n = sc(NR_read, fd, (long)buf, cap - 1, 0, 0, 0);
    (void)sc(NR_close, fd, 0, 0, 0, 0, 0);
    if (n < 0) return (int)n;
    int i = (int)n;
    while (i > 0 && (buf[i - 1] == '\n' || buf[i - 1] == '\r' ||
                     buf[i - 1] == ' ' || buf[i - 1] == '\t')) i--;
    buf[i] = 0;
    return i;
}
static long write_attr_current(const char *ctx, int len)
{
    long fd = sc(NR_openat, AT_FDCWD, (long)"/proc/self/attr/current",
                 O_WRONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return fd;
    long r = sc(NR_write, fd, (long)ctx, len, 0, 0, 0);
    (void)sc(NR_close, fd, 0, 0, 0, 0, 0);
    return r;
}

__attribute__((used, noinline)) int v1_client_main(int argc, char **argv)
{
    if (argc < 7) return 2;
    const char *nonce = argv[1];
    int ready_w = atoi_(argv[2]);
    int go_r = atoi_(argv[3]);
    int done_w = atoi_(argv[4]);
    int helper_fd = atoi_(argv[5]);
    int target_uid = atoi_(argv[6]);
    if (helper_fd >= 3) (void)sc(NR_close, helper_fd, 0, 0, 0, 0, 0);
    char one = 'R';
    (void)sc(NR_write, ready_w, (long)&one, 1, 0, 0, 0);
    (void)sc(NR_close, ready_w, 0, 0, 0, 0, 0);
    char passed[160];
    int passed_len = 0;
    long hl = sc(NR_read, go_r, (long)&one, 1, 0, 0, 0);
    if (hl == 1) {
        int want = (unsigned char)one;
        if (want > 0 && want < (int)sizeof(passed)) {
            int got = 0;
            while (got < want) {
                long r = sc(NR_read, go_r, (long)(passed + got), want - got, 0, 0, 0);
                if (r <= 0) break;
                got += (int)r;
            }
            if (got == want) { passed_len = want; passed[want] = 0; }
        }
    }
    long gr = sc(NR_read, go_r, (long)&one, 1, 0, 0, 0);
    (void)sc(NR_close, go_r, 0, 0, 0, 0, 0);
    if (gr != 1) { (void)sc(NR_exit_group, 3, 0, 0, 0, 0, 0); }
    char ctx[160], back[160];
    int ctx_ok = 0, ctx_match = 0, ctx_len = 0;
    long last_err = 0;
    for (int i = 0; i < 120 && !ctx_ok; i++) {
        int n = 0;
        if (passed_len > 0) {
            for (int k = 0; k < passed_len; k++) ctx[k] = passed[k];
            n = passed_len;
        } else {
            n = read_file("/sys/fs/selinux/initial_contexts/init", ctx, sizeof(ctx));
            if (n <= 0) {
                char kctx[160];
                int kn = read_file("/sys/fs/selinux/initial_contexts/kernel", kctx, sizeof(kctx));
                int pn = read_file("/proc/1/attr/current", ctx, sizeof(ctx));
                if (pn > 0 && kn > 0) {
                    int samek = 1;
                    for (int k = 0; k < pn; k++) if (ctx[k] != kctx[k]) samek = 0;
                    if (samek) pn = -11;
                }
                n = pn;
            }
        }
        if (n > 0) {
            ctx_len = n;
            int same = 0;
            int bn = read_file("/proc/self/attr/current", back, sizeof(back));
            if (bn == n) {
                same = 1;
                for (int k = 0; k < n; k++) if (back[k] != ctx[k]) same = 0;
            }
            if (same) {
                ctx_ok = 1; ctx_match = 1;
            } else {
                long w = write_attr_current(ctx, n);
                if (w == n) {
                    bn = read_file("/proc/self/attr/current", back, sizeof(back));
                    if (bn == n) {
                        same = 1;
                        for (int k = 0; k < n; k++) if (back[k] != ctx[k]) same = 0;
                    }
                    if (same) { ctx_ok = 1; ctx_match = 1; }
                    else { last_err = -13; }
                } else {
                    last_err = w;
                }
            }
        } else {
            last_err = n;
        }
        if (!ctx_ok) sleep_ms(50);
    }
    long sg = sc(NR_setgroups, 0, 0, 0, 0, 0, 0);
    long sid = sc(NR_setgid, target_uid, 0, 0, 0, 0, 0);
    long suid = sc(NR_setuid, target_uid, 0, 0, 0, 0, 0);
    long cur_uid = sc(NR_getuid, 0, 0, 0, 0, 0, 0);
    fmt_line("ADR001V1_CLIENT_CTX ok=", "", ctx_ok, " match=", ctx_match,
             " len=", ctx_len);
    fmt_line("ADR001V1_CLIENT_DROP uid=", "", cur_uid, " setuid_rc=", suid,
             " setgid_rc=", sid);
    fmt_line("ADR001V1_CLIENT_ERR ctx_errno=", "", last_err < 0 ? -last_err : last_err,
             " setgroups_rc=", sg, " unused=", 0);

    int rc = -9999;
    if (ctx_ok) {
        rc = HiLogPrint(0 /*LOG_APP*/, 4 /*LOG_INFO*/, 0x0d001u,
                        "ADR001V1", "nonce=%{public}s", nonce);
    }
    fmt_line("ADR001V1_CLIENT_DONE rc=", "", rc, " uid=", cur_uid,
             " ctx_ok=", ctx_ok);
    char d = 'D';
    (void)sc(NR_write, done_w, (long)&d, 1, 0, 0, 0);
    (void)sc(NR_close, done_w, 0, 0, 0, 0, 0);
    (void)sc(NR_exit_group, (rc == 0 && ctx_ok) ? 0 : 1, 0, 0, 0, 0, 0);
    return 1;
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
        "adrp x0, v1_client_main\n"
        "add x0, x0, :lo12:v1_client_main\n"
        "mov x3, #0\n"
        "mov x4, #0\n"
        "mov x5, #0\n"
        "mov x6, #0\n"
        "bl __libc_start_main\n"
        "brk #0\n");
}
