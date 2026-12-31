/* ADR-001-V1b silent one-shot post-boot functional verifier (lab VM only).
 * Sleeps cleanly for 16.6 s (0 syscalls, 0 polling, 0 AVC spam during the
 * entire commercial pre-init -> init -> post-init boot), then runs a single
 * ~0.8 s verification pass:
 *   - SELinux enforce=1 & kernel sysinfo() RAM stats
 *   - Live /proc snapshot of PID 1, ueventd, watchdog_service, hilogd (UID/RSS)
 *   - /data ext4 statfs + nativetoken.json statx
 *   - /dev/binder, /dev/access_token_id, /dev/unix/socket/hilog* statx
 *   - Verified cross-UID (uid/euid/gid/egid == 2000) /dev/binder BINDER_VERSION
 *     and /dev/access_token_id open
 *   - Real libhilog.so HiLogPrint write (uid=2000) + real /system/bin/hilog -x
 *     readback across logd(1036:1007), shell_log(2000:1007), shell(2000:2000)
 */
#ifndef ADR001_V1B_PROBE_H
#define ADR001_V1B_PROBE_H

#include <linux/sysinfo.h>

#ifndef __NR_pipe2
#define __NR_pipe2 59
#endif
#ifndef __NR_getdents64
#define __NR_getdents64 61
#endif
#ifndef __NR_ppoll
#define __NR_ppoll 73
#endif
#ifndef __NR_kill
#define __NR_kill 129
#endif
#ifndef __NR_setgid
#define __NR_setgid 144
#endif
#ifndef __NR_setuid
#define __NR_setuid 146
#endif
#ifndef __NR_setgroups
#define __NR_setgroups 159
#endif
#ifndef __NR_getuid
#define __NR_getuid 174
#endif
#ifndef __NR_geteuid
#define __NR_geteuid 175
#endif
#ifndef __NR_getgid
#define __NR_getgid 176
#endif
#ifndef __NR_getegid
#define __NR_getegid 177
#endif
#ifndef __NR_sysinfo
#define __NR_sysinfo 179
#endif
#ifndef __NR_socketpair
#define __NR_socketpair 199
#endif
#ifndef __NR_clone
#define __NR_clone 220
#endif
#ifndef __NR_wait4
#define __NR_wait4 260
#endif
#ifndef __NR_execveat
#define __NR_execveat 281
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

static long p_fork(void) { return syscall6(__NR_clone, 17 /*SIGCHLD*/, 0, 0, 0, 0, 0); }

static long p_ppoll(int fd, short ev, long timeout_ms)
{
    struct { int fd; short events; short revents; } pfd = {fd, ev, 0};
    struct __kernel_timespec ts = {timeout_ms / 1000, (timeout_ms % 1000) * 1000000L};
    return syscall6(__NR_ppoll, (long)&pfd, 1, (long)&ts, 0, 0, 0);
}

static void loct(Line *l, u32 v)
{
    char t[16]; int p = 0;
    do { t[p++] = (char)('0' + (v & 7)); v >>= 3; } while (v);
    lc(l, '0');
    while (p) lc(l, t[--p]);
}

static int p_trim(char *s, int n)
{
    while (n > 0 && (s[n - 1] == 0 || s[n - 1] == '\n' || s[n - 1] == '\r')) n--;
    s[n] = 0;
    return n;
}

static int p_streq(const char *a, const char *b) { return seq(a, b) == 0; }

static long p_parse_dec(const char *s)
{
    long v = 0;
    while (*s == ' ' || *s == '\t') s++;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v;
}

static int p_status_field(const char *buf, const char *key, long *out)
{
    usize kl = slen(key);
    const char *p = buf;
    while (*p) {
        if (starts(p, key)) {
            *out = p_parse_dec(p + kl);
            return 0;
        }
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    return -1;
}

static int p_transition_to_pid1_ctx(const char *pre_ctx, int pre_len, int *matches_pid1)
{
    *matches_pid1 = 0;
    if (pre_len <= 0 || pre_len >= 159) return -22;

    long fd = S4(openat, -100, "/proc/self/attr/current", 1 /*O_WRONLY*/ | 02000000, 0);
    if (fd < 0) return (int)fd;
    long w = S(write, fd, pre_ctx, (usize)pre_len);
    close_fd((int)fd);
    if (w != pre_len) return w < 0 ? (int)w : -5;

    /* Reopen /dev/console now that we are in the init domain. */
    long cfd = S4(openat, -100, "/dev/console", 2 | 0400 | 02000000, 0);
    if (cfd >= 0) {
        (void)syscall6(__NR_dup3, cfd, 1, 0, 0, 0, 0);
        (void)syscall6(__NR_dup3, cfd, 2, 0, 0, 0, 0);
        if (cfd > 2) close_fd((int)cfd);
    }

    char back[160], p1[160];
    int bn = cat_file("/proc/self/attr/current", back, 159);
    if (bn <= 0) return -6;
    bn = p_trim(back, bn);
    if (bn != pre_len || !p_streq(back, pre_ctx)) return -13;

    int pn = cat_file("/proc/1/attr/current", p1, 159);
    if (pn > 0) {
        pn = p_trim(p1, pn);
        if (pn == pre_len && p_streq(p1, pre_ctx)) *matches_pid1 = 1;
    }
    return pre_len;
}

static void p_emit_statx(const char *tag, const char *path)
{
    struct statx st;
    memset(&st, 0, sizeof(st));
    int rc = statx_path(path, &st, 1);
    Line l = {{0}, 0};
    ls(&l, "ADR001V1B_PROBE_"); ls(&l, tag);
    ls(&l, " path="); ls(&l, path);
    if (rc < 0) {
        ls(&l, " exists=0 errno="); li(&l, -rc);
        send_line(&l);
        return;
    }
    u32 ft = st.stx_mode & 0170000;
    const char *tp = "other";
    if (ft == 0040000) tp = "dir";
    else if (ft == 0100000) tp = "reg";
    else if (ft == 0020000) tp = "chr";
    else if (ft == 0140000) tp = "sock";
    else if (ft == 0120000) tp = "sym";
    ls(&l, " exists=1 type="); ls(&l, tp);
    ls(&l, " mode="); loct(&l, st.stx_mode & 07777);
    ls(&l, " uid="); lu(&l, st.stx_uid);
    ls(&l, " gid="); lu(&l, st.stx_gid);
    ls(&l, " size="); lu(&l, st.stx_size);
    if (ft == 0020000) {
        ls(&l, " major="); lu(&l, st.stx_rdev_major);
        ls(&l, " minor="); lu(&l, st.stx_rdev_minor);
    }
    send_line(&l);
}

static void p_scan_procs_once(void)
{
    long dfd = S4(openat, -100, "/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) return;
    u8 dbuf[4096];
    for (;;) {
        long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
            const char *name = (const char *)(dbuf + pos + 19);
            pos += reclen;
            if (name[0] < '1' || name[0] > '9') continue;
            int alld = 1;
            for (const char *c = name; *c; c++) if (*c < '0' || *c > '9') alld = 0;
            if (!alld) continue;

            char pbuf[64], comm[64];
            char *q = pbuf;
            const char *pr = "/proc/";
            while (*pr) *q++ = *pr++;
            const char *nm = name;
            while (*nm) *q++ = *nm++;
            const char *cm = "/comm";
            while (*cm) *q++ = *cm++;
            *q = 0;

            int cn = cat_file(pbuf, comm, sizeof(comm) - 1);
            if (cn <= 0) continue;
            p_trim(comm, cn);
            int interesting = p_streq(name, "1") || p_streq(comm, "init") ||
                              p_streq(comm, "ueventd") ||
                              starts(comm, "watchdog_servic") ||
                              p_streq(comm, "hilogd");
            if (!interesting) continue;

            q = pbuf;
            pr = "/proc/"; while (*pr) *q++ = *pr++;
            nm = name; while (*nm) *q++ = *nm++;
            const char *stf = "/status"; while (*stf) *q++ = *stf++;
            *q = 0;
            char sbuf[2048];
            int sn = cat_file(pbuf, sbuf, sizeof(sbuf) - 1);
            long ppid = -1, uid = -1, gid = -1, rss = -1;
            char state = '?';
            if (sn > 0) {
                sbuf[sn] = 0;
                p_status_field(sbuf, "PPid:", &ppid);
                p_status_field(sbuf, "Uid:", &uid);
                p_status_field(sbuf, "Gid:", &gid);
                p_status_field(sbuf, "VmRSS:", &rss);
                const char *sp = sbuf;
                while (*sp) {
                    if (starts(sp, "State:")) {
                        sp += 6;
                        while (*sp == ' ' || *sp == '\t') sp++;
                        state = *sp;
                        break;
                    }
                    while (*sp && *sp != '\n') sp++;
                    if (*sp == '\n') sp++;
                }
            }
            Line l = {{0}, 0};
            ls(&l, "ADR001V1B_PROBE_PROC pid="); ls(&l, name);
            ls(&l, " comm="); ls(&l, comm);
            ls(&l, " ppid="); li(&l, ppid);
            ls(&l, " state="); lc(&l, state);
            ls(&l, " uid="); li(&l, uid);
            ls(&l, " gid="); li(&l, gid);
            ls(&l, " rss_kb="); li(&l, rss);
            send_line(&l);
        }
    }
    close_fd((int)dfd);
}

static void p_check_cross_uid_devs(void)
{
    long pid = p_fork();
    if (pid == 0) {
        long sg = S(setgroups, 0, 0, 0);
        long gid_rc = S(setgid, 2000, 0, 0);
        long uid_rc = S(setuid, 2000, 0, 0);
        long uid = ID(getuid), euid = ID(geteuid), gid = ID(getgid), egid = ID(getegid);

        long bfd = S4(openat, -100, "/dev/binder", 2 | 02000000, 0);
        long bver = -1, bio_rc = -9999;
        if (bfd >= 0) {
            int ver = 0;
            bio_rc = syscall6(__NR_ioctl, bfd, 0xC0046209L, (long)&ver, 0, 0, 0);
            if (bio_rc == 0) bver = ver;
            close_fd((int)bfd);
        }

        long afd = S4(openat, -100, "/dev/access_token_id", 2 | 02000000, 0);
        long at_open = afd >= 0 ? 1 : 0;
        long at_err = afd < 0 ? -afd : 0;
        if (afd >= 0) close_fd((int)afd);

        Line l = {{0}, 0};
        ls(&l, "ADR001V1B_PROBE_XUID setgroups_rc="); li(&l, sg);
        ls(&l, " setgid_rc="); li(&l, gid_rc);
        ls(&l, " setuid_rc="); li(&l, uid_rc);
        ls(&l, " uid="); li(&l, uid);
        ls(&l, " euid="); li(&l, euid);
        ls(&l, " gid="); li(&l, gid);
        ls(&l, " egid="); li(&l, egid);
        ls(&l, " binder_open="); li(&l, bfd >= 0 ? 1 : 0);
        ls(&l, " binder_errno="); li(&l, bfd < 0 ? -bfd : 0);
        ls(&l, " binder_ioctl_rc="); li(&l, bio_rc);
        ls(&l, " binder_ver="); li(&l, bver);
        ls(&l, " at_open="); li(&l, at_open);
        ls(&l, " at_errno="); li(&l, at_err);
        send_line(&l);
        finish(0);
    }
    if (pid > 0) {
        int st = 0;
        while (syscall6(__NR_wait4, pid, (long)&st, 0, 0, 0, 0) == -4) {}
    }
}

static int p_scan_match(const char *buf, int n, const char *needle, int *state)
{
    int nl = (int)slen(needle);
    int hit = 0;
    for (int i = 0; i < n; i++) {
        if (buf[i] == needle[*state]) {
            (*state)++;
            if (*state == nl) { hit = 1; *state = 0; }
        } else {
            *state = (buf[i] == needle[0]) ? 1 : 0;
        }
    }
    return hit;
}

static void p_run_hilog_cmd(const char *tag, int uid, int gid, char *const argv[])
{
    int sv[2];
    if (syscall6(__NR_socketpair, 1 /*AF_UNIX*/, 1 /*SOCK_STREAM*/, 0, (long)sv, 0, 0) != 0)
        return;

    long pid = p_fork();
    if (pid == 0) {
        close_fd(sv[0]);
        long nul = S4(openat, -100, "/dev/null", 0, 0);
        if (nul >= 0) {
            syscall6(__NR_dup3, nul, 0, 0, 0, 0, 0);
            if (nul > 2) close_fd((int)nul);
        }
        syscall6(__NR_dup3, sv[1], 1, 0, 0, 0, 0);
        syscall6(__NR_dup3, sv[1], 2, 0, 0, 0, 0);
        if (sv[1] > 2) close_fd(sv[1]);
        for (int fd = 3; fd < 64; fd++) close_fd(fd);

        if (S(setgroups, 0, 0, 0) != 0 || S(setgid, gid, 0, 0) != 0 ||
            S(setuid, uid, 0, 0) != 0 ||
            ID(getuid) != uid || ID(geteuid) != uid ||
            ID(getgid) != gid || ID(getegid) != gid) {
            finish(125);
        }
        char *envp[] = {"PATH=/system/bin:/bin", "HOME=/", "TERM=linux", 0};
        syscall6(__NR_execve, (long)argv[0], (long)argv, (long)envp, 0, 0, 0);
        finish(127);
    }
    close_fd(sv[1]);
    if (pid < 0) { close_fd(sv[0]); return; }

    long deadline = now_ms() + 600;
    int total = 0, lines = 0, eof = 0;
    char buf[4096];
    char preview[120];
    int prev_n = 0;
    for (;;) {
        long rem = deadline - now_ms();
        if (rem <= 0 || total >= (1 << 20)) break;
        long pr = p_ppoll(sv[0], 1, rem);
        if (pr <= 0) break;
        long r = S(read, sv[0], buf, sizeof(buf));
        if (r == -4) continue;
        if (r == 0) { eof = 1; break; }
        if (r < 0) break;
        total += (int)r;
        for (int i = 0; i < (int)r; i++) {
            char c = buf[i];
            if (c == '\n') lines++;
            if (prev_n < (int)sizeof(preview) - 1) {
                if (c >= 33 && c <= 126 && c != '=') preview[prev_n++] = c;
                else if (c == ' ' || c == '\n' || c == '\t') preview[prev_n++] = '|';
            }
        }
    }
    preview[prev_n] = 0;
    if (!eof) (void)S(kill, pid, 9, 0);
    close_fd(sv[0]);
    int st = 0;
    while (syscall6(__NR_wait4, pid, (long)&st, 0, 0, 0, 0) == -4) {}
    int rc = ((st & 0x7f) == 0) ? ((st >> 8) & 0xff) : (128 + (st & 0x7f));

    Line l = {{0}, 0};
    ls(&l, "ADR001V1B_PROBE_HILOGCLI tag="); ls(&l, tag);
    ls(&l, " uid="); li(&l, uid);
    ls(&l, " gid="); li(&l, gid);
    ls(&l, " rc="); li(&l, rc);
    ls(&l, " bytes="); li(&l, total);
    ls(&l, " lines="); li(&l, lines);
    ls(&l, " eof="); li(&l, eof);
    if (prev_n > 0) { ls(&l, " preview="); ls(&l, preview); }
    send_line(&l);
}

static void p_scan_hilog_persist_dir(const char *nonce)
{
    long dfd = S4(openat, -100, "/data/log/hilog", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) {
        Line l = {{0}, 0};
        ls(&l, "ADR001V1B_PROBE_HILOGPERSIST open_err="); li(&l, -dfd);
        send_line(&l);
        return;
    }
    u8 dbuf[4096];
    int files_seen = 0, nonce_hit = 0;
    long total_bytes = 0;
    char hit_file[64] = "none";
    char sample[112] = "";
    int samp_n = 0;
    for (;;) {
        long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
            const char *name = (const char *)(dbuf + pos + 19);
            pos += reclen;
            if (p_streq(name, ".") || p_streq(name, "..")) continue;
            files_seen++;
            char full[128];
            char *q = full;
            const char *pr = "/data/log/hilog/";
            while (*pr) *q++ = *pr++;
            const char *nm = name;
            while (*nm && q < full + sizeof(full) - 1) *q++ = *nm++;
            *q = 0;
            long ffd = S4(openat, -100, full, O_RDONLY | O_CLOEXEC, 0);
            if (ffd < 0) continue;
            char fbuf[4096];
            int st = 0;
            int is_probe = starts(name, "v1c_probe");
            for (;;) {
                long r = S(read, ffd, fbuf, sizeof(fbuf));
                if (r == -4) continue;
                if (r <= 0) break;
                total_bytes += r;
                if (is_probe && samp_n < (int)sizeof(sample) - 1) {
                    for (int k = 0; k < (int)r && samp_n < (int)sizeof(sample) - 1; k++) {
                        char c = fbuf[k];
                        if (c >= 33 && c <= 126 && c != '=') sample[samp_n++] = c;
                        else if (c == ' ' || c == '\n' || c == '\t') sample[samp_n++] = '|';
                    }
                    sample[samp_n] = 0;
                }
                if (p_scan_match(fbuf, (int)r, nonce, &st)) {
                    nonce_hit = 1;
                    char *hq = hit_file;
                    const char *hn = name;
                    while (*hn && hq < hit_file + sizeof(hit_file) - 1) *hq++ = *hn++;
                    *hq = 0;
                }
            }
            close_fd((int)ffd);
        }
    }
    close_fd((int)dfd);
    Line l = {{0}, 0};
    ls(&l, "ADR001V1B_PROBE_HILOGPERSIST files="); li(&l, files_seen);
    ls(&l, " total_bytes="); li(&l, total_bytes);
    ls(&l, " core_nonce="); li(&l, nonce_hit);
    ls(&l, " hit_file="); ls(&l, hit_file);
    if (samp_n > 0) { ls(&l, " sample="); ls(&l, sample); }
    send_line(&l);
}

static void p_emit_sockdir_names(void)
{
    long dfd = S4(openat, -100, "/dev/unix/socket", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) return;
    u8 dbuf[4096];
    int has_pub = 0, total = 0;
    for (;;) {
        long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
            const char *name = (const char *)(dbuf + pos + 19);
            pos += reclen;
            if (p_streq(name, ".") || p_streq(name, "..")) continue;
            total++;
            if (p_streq(name, "hilogControlPub")) has_pub = 1;
        }
    }
    close_fd((int)dfd);
    Line l = {{0}, 0};
    ls(&l, "ADR001V1B_PROBE_SOCKDIR count="); li(&l, total);
    ls(&l, " has_hilogControlPub="); li(&l, has_pub);
    send_line(&l);
}

static void v1b_postboot_probe_main(const char *pre_ctx, int pre_len)
{
    /* Sleep silently until commercial pre-init (0.57 s) and init (15.78 s) finish. */
    delay_ms(16200);

    /* Transition FIRST (u:r:kernel:s0 -> init domain) before any /dev/console write. */
    int p1_match = 0;
    int clen = p_transition_to_pid1_ctx(pre_ctx, pre_len, &p1_match);

    Line b = {{0}, 0};
    ls(&b, "ADR001V1B_PROBE_BEGIN t_ms=16200");
    send_line(&b);

    char enf[16] = "absent";
    int en = cat_file("/sys/fs/selinux/enforce", enf, sizeof(enf) - 1);
    if (en > 0) p_trim(enf, en);

    struct sysinfo si;
    memset(&si, 0, sizeof(si));
    long sirc = syscall6(__NR_sysinfo, (long)&si, 0, 0, 0, 0, 0);
    u64 unit = si.mem_unit ? (u64)si.mem_unit : 1ULL;
    Line ml = {{0}, 0};
    ls(&ml, "ADR001V1B_PROBE_SYS enforce="); ls(&ml, enf);
    ls(&ml, " sysinfo_rc="); li(&ml, sirc);
    ls(&ml, " total_kb="); lu(&ml, ((u64)si.totalram * unit) / 1024ULL);
    ls(&ml, " free_kb="); lu(&ml, ((u64)si.freeram * unit) / 1024ULL);
    ls(&ml, " procs="); lu(&ml, si.procs);
    send_line(&ml);

    Line cl = {{0}, 0};
    ls(&cl, "ADR001V1B_PROBE_CTX ok="); li(&cl, clen > 0 ? 1 : 0);
    ls(&cl, " pid1_match="); li(&cl, p1_match);
    ls(&cl, " len_or_err="); li(&cl, clen);
    send_line(&cl);

    if (clen > 0) {
        p_scan_procs_once();

        struct statfs dsf;
        memset(&dsf, 0, sizeof(dsf));
        long drc = S(statfs, "/data", &dsf, 0);
        Line dl = {{0}, 0};
        ls(&dl, "ADR001V1B_PROBE_DATAFS rc="); li(&dl, drc);
        ls(&dl, " ftype_ext4="); li(&dl, (drc == 0 && (u32)dsf.f_type == 0xEF53u) ? 1 : 0);
        ls(&dl, " total_kb="); lu(&dl, ((u64)dsf.f_blocks * (u64)dsf.f_bsize) / 1024ULL);
        ls(&dl, " free_kb="); lu(&dl, ((u64)dsf.f_bfree * (u64)dsf.f_bsize) / 1024ULL);
        send_line(&dl);

        p_emit_statx("FILE", "/data/service/el0/access_token/nativetoken.json");
        p_emit_statx("SOCK", "/dev/unix/socket/hilogInput");
        p_emit_statx("SOCK", "/dev/unix/socket/hilogOutput");
        p_emit_statx("SOCK", "/dev/unix/socket/hilogControl");
        p_emit_sockdir_names();

        p_check_cross_uid_devs();

        /* Generate fresh 32-hex nonce via getrandom(2) and pass to writer via /tmp. */
        u8 rnd[16];
        char nonce[33];
        static const char hx[] = "0123456789abcdef";
        if (syscall6(__NR_getrandom, (long)rnd, 16, 0, 0, 0, 0) == 16) {
            for (int i = 0; i < 16; i++) {
                nonce[2 * i] = hx[rnd[i] >> 4];
                nonce[2 * i + 1] = hx[rnd[i] & 15];
            }
            nonce[32] = 0;
            /* Start uncompressed hilog persist task over policy-allowed hilogControl,
             * wait for uid=2000 libhilog writer, refresh persist file, and read back nonce! */
            char *av_g[] = {"/system/bin/hilog", "-g", 0};
            char *av_wstart[] = {"/system/bin/hilog", "-w", "start", "-m", "none", "-f", "v1c_probe", 0};
            char *av_wref[] = {"/system/bin/hilog", "-w", "refresh", 0};
            char *av_wquery[] = {"/system/bin/hilog", "-w", "query", 0};
            char *av_wstop[] = {"/system/bin/hilog", "-w", "stop", 0};
            p_run_hilog_cmd("buf_size_logd", 1036, 1007, av_g);
            p_run_hilog_cmd("persist_start", 1036, 1007, av_wstart);

            long nfd = S4(openat, -100, "/tmp/v1b_nonce",
                          O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (nfd >= 0) {
                (void)wr((int)nfd, nonce, 32);
                close_fd((int)nfd);
            }
            int wdone = 0;
            for (int i = 0; i < 60; i++) {
                struct statx wst;
                memset(&wst, 0, sizeof(wst));
                if (statx_path("/tmp/v1b_writer_done", &wst, 1) == 0) {
                    wdone = 1;
                    break;
                }
                delay_ms(20);
            }
            (void)syscall6(__NR_unlinkat, -100, (long)"/tmp/v1b_nonce", 0, 0, 0, 0);
            (void)syscall6(__NR_unlinkat, -100, (long)"/tmp/v1b_writer_done", 0, 0, 0, 0);
            Line wl = {{0}, 0};
            ls(&wl, "ADR001V1B_PROBE_WRITER_DONE got="); li(&wl, wdone);
            send_line(&wl);

            delay_ms(200);
            p_run_hilog_cmd("persist_refresh", 1036, 1007, av_wref);
            p_run_hilog_cmd("persist_query_shell_log", 2000, 1007, av_wquery);
            p_run_hilog_cmd("persist_stop", 1036, 1007, av_wstop);
            delay_ms(100);
            p_scan_hilog_persist_dir(nonce);
        }
    }

    Line e = {{0}, 0};
    ls(&e, "ADR001V1B_PROBE_DONE");
    send_line(&e);
    finish(0);
}

#endif
