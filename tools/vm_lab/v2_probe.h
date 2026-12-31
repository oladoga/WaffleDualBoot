/* ADR-001-V2 silent one-shot post-boot verifier (lab VM only).
 * Sleeps silently for 18.0 s (0 syscalls, 0 polling, 0 AVC spam during
 * pre-init -> init -> boot-service:000/001 -> post-init), then transitions
 * via policy-authorized kernel->init dyntransition and verifies:
 *   - SELinux enforce=1 & kernel sysinfo() RAM stats
 *   - Live /proc snapshot (PID/PPID/UID/GID/State/VmRSS/cmdline) of init,
 *     ueventd, hilogd, watchdog_service, samgr, param_watcher,
 *     storage_manager, appspawn, sa_main, accesstoken_service
 *   - Key sockets/files statx (/dev/unix/socket/AppSpawn, /dev/binder,
 *     /dev/access_token_id, /dev/pids, nativetoken.json)
 *   - Real commercial /system/bin/param get bootevent.{samgr.ready,
 *     param_watcher.started, appspawn.started}
 *   - Real /dev/binder IPC round-trips (unmodified commercial enforcing=1):
 *       1) Handle 0 (samgr): PING_TRANSACTION + INTERFACE_TRANSACTION
 *       2) samgr CheckSystemAbilityTransaction(3901 param_watcher) ->
 *          live BINDER_TYPE_HANDLE -> direct PING + INTERFACE_TRANSACTION
 *       3) samgr CheckSystemAbilityTransaction(5003 storage_manager) ->
 *          live BINDER_TYPE_HANDLE -> direct PING + INTERFACE_TRANSACTION
 *       4) samgr CheckSystemAbilityTransaction(3503 accesstoken_service) (obs)
 *       5) samgr ListSystemAbilities(0xff) (obs)
 */
#ifndef ADR001_V2_PROBE_H
#define ADR001_V2_PROBE_H

#include <linux/android/binder.h>
#include <linux/fcntl.h>
#include <linux/sysinfo.h>

#ifndef __NR_getdents64
#define __NR_getdents64 61
#endif
#ifndef __NR_ppoll
#define __NR_ppoll 73
#endif
#ifndef __NR_kill
#define __NR_kill 129
#endif
#ifndef __NR_sysinfo
#define __NR_sysinfo 179
#endif
#ifndef __NR_socketpair
#define __NR_socketpair 199
#endif
#ifndef __NR_munmap
#define __NR_munmap 215
#endif
#ifndef __NR_clone
#define __NR_clone 220
#endif
#ifndef __NR_mmap
#define __NR_mmap 222
#endif
#ifndef __NR_wait4
#define __NR_wait4 260
#endif

#ifndef PROT_READ
#define PROT_READ 1
#endif
#ifndef MAP_PRIVATE
#define MAP_PRIVATE 2
#endif

#define V2_PING_TRANSACTION      0x5f504e47U /* '_PNG' */
#define V2_INTERFACE_TRANSACTION 0x5f4e5446U /* '_NTF' */
#define V2_SAMGR_CHECK_SA_CODE   2U
#define V2_SAMGR_LIST_SA_CODE    5U

static long v2_fork(void) { return syscall6(__NR_clone, 17 /*SIGCHLD*/, 0, 0, 0, 0, 0); }

static long v2_ppoll(int fd, short ev, long timeout_ms)
{
    struct { int fd; short events; short revents; } pfd = {fd, ev, 0};
    struct __kernel_timespec ts = {timeout_ms / 1000, (timeout_ms % 1000) * 1000000L};
    return syscall6(__NR_ppoll, (long)&pfd, 1, (long)&ts, 0, 0, 0);
}

static void v2_loct(Line *l, u32 v)
{
    char t[16]; int p = 0;
    do { t[p++] = (char)('0' + (v & 7)); v >>= 3; } while (v);
    lc(l, '0');
    while (p) lc(l, t[--p]);
}

static void v2_lhex(Line *l, u32 v)
{
    static const char hx[] = "0123456789abcdef";
    lc(l, '0'); lc(l, 'x');
    for (int s = 28; s >= 0; s -= 4) lc(l, hx[(v >> s) & 15U]);
}

static int v2_trim(char *s, int n)
{
    while (n > 0 && (s[n - 1] == 0 || s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' '))
        n--;
    s[n] = 0;
    return n;
}

static int v2_streq(const char *a, const char *b) { return seq(a, b) == 0; }

static long v2_parse_dec(const char *s)
{
    long v = 0;
    while (*s == ' ' || *s == '\t') s++;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v;
}

static int v2_status_field(const char *buf, const char *key, long *out)
{
    usize kl = slen(key);
    const char *p = buf;
    while (*p) {
        if (starts(p, key)) {
            *out = v2_parse_dec(p + kl);
            return 0;
        }
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    return -1;
}

static int v2_transition_to_pid1_ctx(const char *pre_ctx, int pre_len, int *matches_pid1)
{
    *matches_pid1 = 0;
    if (pre_len <= 0 || pre_len >= 159) return -22;

    long fd = S4(openat, -100, "/proc/self/attr/current", O_WRONLY | O_CLOEXEC, 0);
    if (fd < 0) return (int)fd;
    long w = S(write, fd, pre_ctx, (usize)pre_len);
    close_fd((int)fd);
    if (w != pre_len) return w < 0 ? (int)w : -5;

    long cfd = S4(openat, -100, "/dev/console", O_RDWR | O_NOCTTY | O_CLOEXEC, 0);
    if (cfd >= 0) {
        (void)syscall6(__NR_dup3, cfd, 1, 0, 0, 0, 0);
        (void)syscall6(__NR_dup3, cfd, 2, 0, 0, 0, 0);
        if (cfd > 2) close_fd((int)cfd);
    }

    char back[160], p1[160];
    int bn = cat_file("/proc/self/attr/current", back, 159);
    if (bn <= 0) return -6;
    bn = v2_trim(back, bn);
    if (bn != pre_len || !v2_streq(back, pre_ctx)) return -13;

    int pn = cat_file("/proc/1/attr/current", p1, 159);
    if (pn > 0) {
        pn = v2_trim(p1, pn);
        if (pn == pre_len && v2_streq(p1, pre_ctx)) *matches_pid1 = 1;
    }
    return pre_len;
}

static void v2_emit_statx(const char *tag, const char *path)
{
    struct statx st;
    memset(&st, 0, sizeof(st));
    int rc = statx_path(path, &st, 1);
    Line l = {{0}, 0};
    ls(&l, "ADR001V2_PROBE_"); ls(&l, tag);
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
    ls(&l, " mode="); v2_loct(&l, st.stx_mode & 07777);
    ls(&l, " uid="); lu(&l, st.stx_uid);
    ls(&l, " gid="); lu(&l, st.stx_gid);
    ls(&l, " size="); lu(&l, st.stx_size);
    if (ft == 0020000) {
        ls(&l, " major="); lu(&l, st.stx_rdev_major);
        ls(&l, " minor="); lu(&l, st.stx_rdev_minor);
    }
    send_line(&l);
}

static void v2_scan_procs_once(void)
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
            const char *pr = "/proc/"; while (*pr) *q++ = *pr++;
            const char *nm = name; while (*nm) *q++ = *nm++;
            const char *cm = "/comm"; while (*cm) *q++ = *cm++;
            *q = 0;

            int cn = cat_file(pbuf, comm, sizeof(comm) - 1);
            if (cn <= 0) continue;
            v2_trim(comm, cn);
            int interesting = v2_streq(name, "1") || v2_streq(comm, "init") ||
                              v2_streq(comm, "ueventd") ||
                              starts(comm, "watchdog_servic") ||
                              v2_streq(comm, "hilogd") ||
                              v2_streq(comm, "samgr") ||
                              v2_streq(comm, "param_watcher") ||
                              v2_streq(comm, "storage_manager") ||
                              v2_streq(comm, "appspawn") ||
                              v2_streq(comm, "sa_main") ||
                              starts(comm, "accesstoken_ser") ||
                              v2_streq(comm, "cadaemon");
            if (!interesting) continue;

            q = pbuf;
            pr = "/proc/"; while (*pr) *q++ = *pr++;
            nm = name; while (*nm) *q++ = *nm++;
            const char *stf = "/status"; while (*stf) *q++ = *stf++;
            *q = 0;
            char sbuf[2048];
            int sn = cat_file(pbuf, sbuf, sizeof(sbuf) - 1);
            long ppid = -1, uid = -1, gid = -1, rss = -1, threads = -1;
            char state = '?';
            if (sn > 0) {
                sbuf[sn] = 0;
                v2_status_field(sbuf, "PPid:", &ppid);
                v2_status_field(sbuf, "Uid:", &uid);
                v2_status_field(sbuf, "Gid:", &gid);
                v2_status_field(sbuf, "VmRSS:", &rss);
                v2_status_field(sbuf, "Threads:", &threads);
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

            q = pbuf;
            pr = "/proc/"; while (*pr) *q++ = *pr++;
            nm = name; while (*nm) *q++ = *nm++;
            const char *wcf = "/wchan"; while (*wcf) *q++ = *wcf++;
            *q = 0;
            char wchan[48];
            wchan[0] = 0;
            int wn = cat_file(pbuf, wchan, sizeof(wchan) - 1);
            if (wn > 0) {
                wn = v2_trim(wchan, wn);
                for (int i = 0; i < wn; i++)
                    if (wchan[i] < 0x21 || wchan[i] > 0x7e) wchan[i] = '_';
            }

            /* Read first ~80 chars of /proc/<pid>/cmdline (replace NUL/space with '|'). */
            q = pbuf;
            pr = "/proc/"; while (*pr) *q++ = *pr++;
            nm = name; while (*nm) *q++ = *nm++;
            const char *clf = "/cmdline"; while (*clf) *q++ = *clf++;
            *q = 0;
            char cbuf[128], cmd_s[96];
            int cln = cat_file(pbuf, cbuf, sizeof(cbuf) - 1);
            int co = 0;
            if (cln > 0) {
                while (cln > 0 && cbuf[cln - 1] == 0) cln--;
                for (int i = 0; i < cln && co < 90; i++) {
                    char ch = cbuf[i];
                    if (ch == 0 || ch == ' ' || ch == '\t') ch = '|';
                    else if (ch < 0x21 || ch > 0x7e) ch = '.';
                    cmd_s[co++] = ch;
                }
            }
            cmd_s[co] = 0;

            Line l = {{0}, 0};
            ls(&l, "ADR001V2_PROBE_PROC pid="); ls(&l, name);
            ls(&l, " ppid="); li(&l, ppid);
            ls(&l, " uid="); li(&l, uid);
            ls(&l, " gid="); li(&l, gid);
            ls(&l, " state="); lc(&l, state);
            ls(&l, " threads="); li(&l, threads);
            ls(&l, " rss_kb="); li(&l, rss);
            if (wchan[0]) { ls(&l, " wchan="); ls(&l, wchan); }
            ls(&l, " comm="); ls(&l, comm);
            if (co > 0) { ls(&l, " cmd="); ls(&l, cmd_s); }
            send_line(&l);
        }
    }
    close_fd((int)dfd);
}

static void v2_run_param_get(const char *key)
{
    int sv[2];
    if (syscall6(__NR_socketpair, 1 /*AF_UNIX*/, 1 /*SOCK_STREAM*/, 0, (long)sv, 0, 0) < 0) {
        Line l = {{0}, 0};
        ls(&l, "ADR001V2_PROBE_PARAM key="); ls(&l, key);
        ls(&l, " rc=-1 val=");
        send_line(&l);
        return;
    }
    long pid = v2_fork();
    if (pid == 0) {
        close_fd(sv[0]);
        (void)syscall6(__NR_dup3, sv[1], 1, 0, 0, 0, 0);
        (void)syscall6(__NR_dup3, sv[1], 2, 0, 0, 0, 0);
        if (sv[1] > 2) close_fd(sv[1]);
        char *argv[] = {"/system/bin/param", "get", (char *)key, 0};
        char *envp[] = {"PATH=/system/bin:/bin", "HOME=/", "TERM=linux", 0};
        syscall6(__NR_execve, (long)"/system/bin/param", (long)argv, (long)envp, 0, 0, 0);
        finish(127);
    }
    close_fd(sv[1]);
    char buf[256];
    int total = 0;
    long start = now_ms();
    while (total < 240 && now_ms() - start < 800) {
        long pr = v2_ppoll(sv[0], 1, 100);
        if (pr <= 0) break;
        long r = S(read, sv[0], buf + total, (usize)(240 - total));
        if (r <= 0) break;
        total += (int)r;
    }
    close_fd(sv[0]);
    int st = 0;
    long wrc = 0;
    for (int i = 0; i < 40; i++) {
        wrc = syscall6(__NR_wait4, pid, (long)&st, 1 /*WNOHANG*/, 0, 0, 0);
        if (wrc == pid) break;
        delay_ms(10);
    }
    if (wrc != pid) {
        (void)syscall6(__NR_kill, pid, 9, 0, 0, 0, 0);
        (void)syscall6(__NR_wait4, pid, (long)&st, 0, 0, 0, 0);
    }
    int exit_rc = (wrc == pid && (st & 0x7f) == 0) ? ((st >> 8) & 0xff) : -((st & 0x7f) ? (st & 0x7f) : 99);
    buf[total] = 0;
    total = v2_trim(buf, total);
    for (int i = 0; i < total; i++) {
        if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == ' ' || buf[i] == '\t') buf[i] = '|';
        else if (buf[i] < 0x21 || buf[i] > 0x7e) buf[i] = '.';
    }
    Line l = {{0}, 0};
    ls(&l, "ADR001V2_PROBE_PARAM key="); ls(&l, key);
    ls(&l, " rc="); li(&l, exit_rc);
    ls(&l, " val="); ls(&l, buf);
    send_line(&l);
}

/* ---------- Pure-C Linux ARM64 Binder + OHOS MessageParcel client ---------- */

static void v2_put_u32(u8 *buf, usize *pos, u32 val)
{
    buf[(*pos)++] = (u8)(val & 0xffU);
    buf[(*pos)++] = (u8)((val >> 8) & 0xffU);
    buf[(*pos)++] = (u8)((val >> 16) & 0xffU);
    buf[(*pos)++] = (u8)((val >> 24) & 0xffU);
}

static u32 v2_get_u32(const u8 *buf, usize pos)
{
    return (u32)buf[pos] | ((u32)buf[pos + 1] << 8) |
           ((u32)buf[pos + 2] << 16) | ((u32)buf[pos + 3] << 24);
}

static void v2_parcel_write_string16_ascii(u8 *buf, usize *pos, const char *s)
{
    u32 len = (u32)slen(s);
    v2_put_u32(buf, pos, len);
    for (u32 i = 0; i < len; i++) {
        buf[(*pos)++] = (u8)s[i];
        buf[(*pos)++] = 0;
    }
    buf[(*pos)++] = 0;
    buf[(*pos)++] = 0;
    while ((*pos & 3U) != 0) buf[(*pos)++] = 0;
}

/* Verified from L53 libipc_core.z.so: MessageParcel::WriteInterfaceToken writes
 * int32(0x100) + int32(0) + Parcel::WriteString16(token). */
static void v2_parcel_write_iface_token(u8 *buf, usize *pos, const char *tok)
{
    v2_put_u32(buf, pos, 0x100U);
    v2_put_u32(buf, pos, 0U);
    v2_parcel_write_string16_ascii(buf, pos, tok);
}

static int v2_parcel_read_string16_ascii(const u8 *buf, usize len, usize *pos,
                                         char *out, usize cap)
{
    if (*pos + 4 > len) return -1;
    u32 sl = v2_get_u32(buf, *pos);
    if (sl > 256U) return -2;
    usize byte_len = (usize)sl * 2U + 2U;
    usize padded = (byte_len + 3U) & ~(usize)3U;
    if (*pos + 4U + padded > len) return -3;
    usize base = *pos + 4U;
    usize o = 0;
    for (u32 i = 0; i < sl && o + 1 < cap; i++) {
        u16 ch = (u16)buf[base + (usize)i * 2U] |
                 ((u16)buf[base + (usize)i * 2U + 1U] << 8);
        if (ch >= 0x21U && ch <= 0x7eU) out[o++] = (char)ch;
        else if (ch == 0x20U) out[o++] = '|';
        else out[o++] = '.';
    }
    out[o] = 0;
    *pos += 4U + padded;
    return (int)sl;
}

typedef struct {
    int status;         /* 0=BR_REPLY, <0=error */
    u32 br_err;         /* BR_ERROR / BR_FAILED_REPLY / BR_DEAD_REPLY */
    usize data_size;
    usize offsets_size;
    int has_handle;
    u32 handle;
    u32 obj_type;
    u8 data[1024];
} V2BinderReply;

static void v2_binder_cmd_handle(int bfd, u32 cmd, u32 handle)
{
    u8 wbuf[8];
    memcpy(wbuf, &cmd, 4);
    memcpy(wbuf + 4, &handle, 4);
    struct binder_write_read bwr;
    memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = sizeof(wbuf);
    bwr.write_buffer = (binder_uintptr_t)wbuf;
    (void)syscall6(__NR_ioctl, bfd, (long)BINDER_WRITE_READ, (long)&bwr, 0, 0, 0);
}

static void v2_binder_free_buffer(int bfd, binder_uintptr_t ptr)
{
    u8 wbuf[4 + sizeof(binder_uintptr_t)];
    u32 cmd = BC_FREE_BUFFER;
    memcpy(wbuf, &cmd, 4);
    memcpy(wbuf + 4, &ptr, sizeof(ptr));
    struct binder_write_read bwr;
    memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = sizeof(wbuf);
    bwr.write_buffer = (binder_uintptr_t)wbuf;
    (void)syscall6(__NR_ioctl, bfd, (long)BINDER_WRITE_READ, (long)&bwr, 0, 0, 0);
}

static int v2_binder_transact(int bfd, u32 target_handle, u32 code,
                              const u8 *req, usize req_len, V2BinderReply *rep)
{
    memset(rep, 0, sizeof(*rep));
    rep->status = -1;

    u8 wbuf[4 + sizeof(struct binder_transaction_data)];
    u32 wcmd = BC_TRANSACTION;
    struct binder_transaction_data tr;
    memset(&tr, 0, sizeof(tr));
    tr.target.handle = target_handle;
    tr.code = code;
    tr.flags = TF_ACCEPT_FDS;
    tr.data_size = (binder_size_t)req_len;
    tr.offsets_size = 0;
    tr.data.ptr.buffer = (binder_uintptr_t)req;
    tr.data.ptr.offsets = 0;
    memcpy(wbuf, &wcmd, 4);
    memcpy(wbuf + 4, &tr, sizeof(tr));

    u8 rbuf[512];
    int sent = 0;
    for (int iter = 0; iter < 16; iter++) {
        struct binder_write_read bwr;
        memset(&bwr, 0, sizeof(bwr));
        if (!sent) {
            bwr.write_size = sizeof(wbuf);
            bwr.write_buffer = (binder_uintptr_t)wbuf;
            sent = 1;
        }
        bwr.read_size = sizeof(rbuf);
        bwr.read_buffer = (binder_uintptr_t)rbuf;
        long irc = syscall6(__NR_ioctl, bfd, (long)BINDER_WRITE_READ, (long)&bwr, 0, 0, 0);
        if (irc < 0) {
            rep->status = (int)irc;
            return rep->status;
        }
        usize pos = 0;
        while (pos + 4 <= (usize)bwr.read_consumed) {
            u32 br = 0;
            memcpy(&br, rbuf + pos, 4);
            pos += 4;
            if (br == BR_NOOP || br == BR_TRANSACTION_COMPLETE ||
                br == BR_SPAWN_LOOPER || br == BR_FINISHED || br == BR_OK) {
                continue;
            } else if (br == BR_ERROR) {
                if (pos + 4 <= (usize)bwr.read_consumed) {
                    memcpy(&rep->br_err, rbuf + pos, 4);
                    pos += 4;
                }
                rep->status = -100;
                return rep->status;
            } else if (br == BR_FAILED_REPLY) {
                rep->br_err = br;
                rep->status = -101;
                return rep->status;
            } else if (br == BR_DEAD_REPLY) {
                rep->br_err = br;
                rep->status = -102;
                return rep->status;
            } else if (br == BR_INCREFS || br == BR_ACQUIRE ||
                       br == BR_RELEASE || br == BR_DECREFS) {
                pos += sizeof(struct binder_ptr_cookie);
            } else if (br == BR_DEAD_BINDER || br == BR_CLEAR_DEATH_NOTIFICATION_DONE) {
                pos += sizeof(binder_uintptr_t);
            } else if (br == BR_ATTEMPT_ACQUIRE) {
                pos += sizeof(struct binder_pri_ptr_cookie);
            } else if (br == BR_REPLY) {
                if (pos + sizeof(struct binder_transaction_data) > (usize)bwr.read_consumed) {
                    rep->status = -103;
                    return rep->status;
                }
                struct binder_transaction_data rtr;
                memcpy(&rtr, rbuf + pos, sizeof(rtr));
                pos += sizeof(rtr);
                rep->data_size = (usize)rtr.data_size;
                rep->offsets_size = (usize)rtr.offsets_size;
                usize cpy = rep->data_size < sizeof(rep->data) ? rep->data_size : sizeof(rep->data);
                if (cpy > 0 && rtr.data.ptr.buffer != 0)
                    memcpy(rep->data, (const void *)(usize)rtr.data.ptr.buffer, cpy);
                if (rtr.offsets_size >= sizeof(binder_size_t) &&
                    rtr.data.ptr.offsets != 0 && rtr.data.ptr.buffer != 0) {
                    binder_size_t off0 = 0;
                    memcpy(&off0, (const void *)(usize)rtr.data.ptr.offsets, sizeof(off0));
                    if (off0 + sizeof(struct flat_binder_object) <= rtr.data_size) {
                        struct flat_binder_object fbo;
                        memcpy(&fbo, (const u8 *)(usize)rtr.data.ptr.buffer + off0, sizeof(fbo));
                        rep->obj_type = fbo.hdr.type;
                        if (fbo.hdr.type == BINDER_TYPE_HANDLE) {
                            rep->has_handle = 1;
                            rep->handle = fbo.handle;
                            v2_binder_cmd_handle(bfd, BC_INCREFS, fbo.handle);
                            v2_binder_cmd_handle(bfd, BC_ACQUIRE, fbo.handle);
                        }
                    }
                }
                if (rtr.data.ptr.buffer != 0)
                    v2_binder_free_buffer(bfd, rtr.data.ptr.buffer);
                rep->status = 0;
                return 0;
            } else if (br == BR_TRANSACTION) {
                pos += sizeof(struct binder_transaction_data);
            } else {
                rep->br_err = br;
                rep->status = -104;
                return rep->status;
            }
        }
    }
    rep->status = -105;
    return rep->status;
}

static void v2_probe_sa_via_samgr(int bfd, int sa_id, const char *name)
{
    u8 req[128];
    usize rlen = 0;
    v2_parcel_write_iface_token(req, &rlen, "ohos.samgr.accessToken");
    v2_put_u32(req, &rlen, (u32)sa_id);

    V2BinderReply rep;
    int rc = v2_binder_transact(bfd, 0U, V2_SAMGR_CHECK_SA_CODE, req, rlen, &rep);

    int ping_ok = 0;
    long ping_val = -1;
    int ping_rc = -1;
    int iface_ok = 0;
    int iface_rc = -1;
    char iface_str[96];
    iface_str[0] = 0;

    if (rc == 0 && rep.has_handle) {
        V2BinderReply prep;
        ping_rc = v2_binder_transact(bfd, rep.handle, V2_PING_TRANSACTION, 0, 0, &prep);
        if (ping_rc == 0 && prep.data_size >= 4) {
            ping_val = (int)v2_get_u32(prep.data, 0);
            if (ping_val == 0) ping_ok = 1;
        }
        V2BinderReply irep;
        iface_rc = v2_binder_transact(bfd, rep.handle, V2_INTERFACE_TRANSACTION, 0, 0, &irep);
        if (iface_rc == 0 && irep.data_size >= 4) {
            usize ipos = 0;
            int sl = v2_parcel_read_string16_ascii(irep.data, irep.data_size, &ipos,
                                                   iface_str, sizeof(iface_str));
            if (sl > 0) iface_ok = 1;
        }
        v2_binder_cmd_handle(bfd, BC_RELEASE, rep.handle);
        v2_binder_cmd_handle(bfd, BC_DECREFS, rep.handle);
    }

    Line l = {{0}, 0};
    ls(&l, "ADR001V2_PROBE_SA name="); ls(&l, name);
    ls(&l, " sa="); li(&l, sa_id);
    ls(&l, " lookup_rc="); li(&l, rc);
    ls(&l, " data_sz="); lu(&l, rep.data_size);
    ls(&l, " off_sz="); lu(&l, rep.offsets_size);
    ls(&l, " obj_type="); v2_lhex(&l, rep.obj_type);
    ls(&l, " has_handle="); li(&l, rep.has_handle);
    ls(&l, " handle="); lu(&l, rep.handle);
    ls(&l, " ping_rc="); li(&l, ping_rc);
    ls(&l, " ping_ok="); li(&l, ping_ok);
    ls(&l, " ping_val="); li(&l, ping_val);
    ls(&l, " iface_rc="); li(&l, iface_rc);
    ls(&l, " iface_ok="); li(&l, iface_ok);
    if (iface_str[0]) { ls(&l, " iface="); ls(&l, iface_str); }
    send_line(&l);
}

static void v2_binder_probe(void)
{
    long bfd = S4(openat, -100, "/dev/binder", O_RDWR | O_CLOEXEC, 0);
    if (bfd < 0) {
        Line l = {{0}, 0};
        ls(&l, "ADR001V2_PROBE_BINDER open_ok=0 errno="); li(&l, -bfd);
        send_line(&l);
        return;
    }
    struct binder_version bv = {0};
    long vrc = syscall6(__NR_ioctl, bfd, (long)BINDER_VERSION, (long)&bv, 0, 0, 0);
    u32 maxt = 0;
    long mtrc = syscall6(__NR_ioctl, bfd, (long)BINDER_SET_MAX_THREADS, (long)&maxt, 0, 0, 0);
    long vm = syscall6(__NR_mmap, 0, 128 * 1024, PROT_READ, MAP_PRIVATE, bfd, 0);
    int mmap_ok = (vm < 0 && vm > -4096) ? 0 : 1;

    Line bl = {{0}, 0};
    ls(&bl, "ADR001V2_PROBE_BINDER open_ok=1 ver_rc="); li(&bl, vrc);
    ls(&bl, " proto="); li(&bl, bv.protocol_version);
    ls(&bl, " maxt_rc="); li(&bl, mtrc);
    ls(&bl, " mmap_ok="); li(&bl, mmap_ok);
    send_line(&bl);

    if (vrc != 0 || !mmap_ok) {
        close_fd((int)bfd);
        return;
    }

    /* 1) Direct Handle 0 (samgr) PING + INTERFACE_TRANSACTION (retry once after 400ms if early) */
    V2BinderReply sp, si;
    int sp_rc = v2_binder_transact((int)bfd, 0U, V2_PING_TRANSACTION, 0, 0, &sp);
    if (sp_rc != 0) {
        delay_ms(400);
        sp_rc = v2_binder_transact((int)bfd, 0U, V2_PING_TRANSACTION, 0, 0, &sp);
    }
    int sp_ok = 0;
    long sp_val = -1;
    if (sp_rc == 0 && sp.data_size >= 4) {
        sp_val = (int)v2_get_u32(sp.data, 0);
        if (sp_val == 0) sp_ok = 1;
    }
    int si_rc = v2_binder_transact((int)bfd, 0U, V2_INTERFACE_TRANSACTION, 0, 0, &si);
    char s_iface[96];
    s_iface[0] = 0;
    int si_ok = 0;
    if (si_rc == 0 && si.data_size >= 4) {
        usize pos = 0;
        if (v2_parcel_read_string16_ascii(si.data, si.data_size, &pos, s_iface, sizeof(s_iface)) > 0)
            si_ok = 1;
    }
    Line sl = {{0}, 0};
    ls(&sl, "ADR001V2_PROBE_SAMGR ping_rc="); li(&sl, sp_rc);
    ls(&sl, " ping_ok="); li(&sl, sp_ok);
    ls(&sl, " ping_val="); li(&sl, sp_val);
    ls(&sl, " iface_rc="); li(&sl, si_rc);
    ls(&sl, " iface_ok="); li(&sl, si_ok);
    if (s_iface[0]) { ls(&sl, " iface="); ls(&sl, s_iface); }
    send_line(&sl);

    /* 2) Real SA lookups via samgr + direct Binder PING & INTERFACE_TRANSACTION to each SA */
    v2_probe_sa_via_samgr((int)bfd, 3901, "param_watcher");
    v2_probe_sa_via_samgr((int)bfd, 5003, "storage_manager");
    v2_probe_sa_via_samgr((int)bfd, 3503, "accesstoken_service");

    /* 3) Observational ListSystemAbilities(0xff) */
    u8 lreq[128];
    usize lrlen = 0;
    v2_parcel_write_iface_token(lreq, &lrlen, "ohos.samgr.accessToken");
    v2_put_u32(lreq, &lrlen, 0xffU);
    V2BinderReply lrep;
    int lrc = v2_binder_transact((int)bfd, 0U, V2_SAMGR_LIST_SA_CODE, lreq, lrlen, &lrep);
    long lerr = -1, lcnt = -1;
    if (lrc == 0 && lrep.data_size >= 4) {
        lerr = (int)v2_get_u32(lrep.data, 0);
        if (lerr == 0 && lrep.data_size >= 8)
            lcnt = (int)v2_get_u32(lrep.data, 4);
    }
    Line ll = {{0}, 0};
    ls(&ll, "ADR001V2_PROBE_SAMGR_LIST rc="); li(&ll, lrc);
    ls(&ll, " data_sz="); lu(&ll, lrep.data_size);
    ls(&ll, " err="); li(&ll, lerr);
    ls(&ll, " count="); li(&ll, lcnt);
    send_line(&ll);

    (void)syscall6(__NR_munmap, vm, 128 * 1024, 0, 0, 0, 0);
    close_fd((int)bfd);
}

static void v2_postboot_probe_main(const char *pre_ctx, int pre_len)
{
    /* Sleep silently until commercial pre-init (0.57 s), init (15.85 s), and
     * boot-service:000/001 (samgr, storage_manager, param_watcher, appspawn @ ~15.86 s)
     * have had ~2.53 s to settle. Zero syscalls / zero AVCs during boot. */
    delay_ms(18400);

    int p1_match = 0;
    int clen = v2_transition_to_pid1_ctx(pre_ctx, pre_len, &p1_match);

    Line b = {{0}, 0};
    ls(&b, "ADR001V2_PROBE_BEGIN t_ms=18400");
    send_line(&b);

    char enf[16] = "absent";
    int en = cat_file("/sys/fs/selinux/enforce", enf, sizeof(enf) - 1);
    if (en > 0) v2_trim(enf, en);

    struct sysinfo si;
    memset(&si, 0, sizeof(si));
    long sirc = syscall6(__NR_sysinfo, (long)&si, 0, 0, 0, 0, 0);
    u64 unit = si.mem_unit ? (u64)si.mem_unit : 1ULL;
    Line ml = {{0}, 0};
    ls(&ml, "ADR001V2_PROBE_SYS enforce="); ls(&ml, enf);
    ls(&ml, " sysinfo_rc="); li(&ml, sirc);
    ls(&ml, " total_kb="); lu(&ml, ((u64)si.totalram * unit) / 1024ULL);
    ls(&ml, " free_kb="); lu(&ml, ((u64)si.freeram * unit) / 1024ULL);
    ls(&ml, " procs="); lu(&ml, si.procs);
    send_line(&ml);

    Line cl = {{0}, 0};
    ls(&cl, "ADR001V2_PROBE_CTX ok="); li(&cl, clen > 0 ? 1 : 0);
    ls(&cl, " pid1_match="); li(&cl, p1_match);
    ls(&cl, " len_or_err="); li(&cl, clen);
    send_line(&cl);

    if (clen > 0) {
        v2_scan_procs_once();

        v2_emit_statx("FILE", "/data/service/el0/access_token/nativetoken.json");
        v2_emit_statx("DEV", "/dev/binder");
        v2_emit_statx("DEV", "/dev/access_token_id");
        v2_emit_statx("SOCK", "/dev/unix/socket/AppSpawn");
        v2_emit_statx("SOCK", "/dev/unix/socket/hilogInput");
        v2_emit_statx("SOCK", "/dev/unix/socket/hilogControl");
        v2_emit_statx("DIR", "/dev/pids");

        v2_run_param_get("const.ohos.apiversion");
        v2_run_param_get("const.ohos.fullname");
        v2_run_param_get("bootevent.samgr.ready");
        v2_run_param_get("bootevent.param_watcher.started");
        v2_run_param_get("bootevent.appspawn.started");

        v2_binder_probe();
    }

    Line e = {{0}, 0};
    ls(&e, "ADR001V2_PROBE_DONE");
    send_line(&e);
    finish(0);
}

#endif
