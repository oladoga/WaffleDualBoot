/* ADR-001-V4 native-EROFS full commercial boot longitudinal verifier (lab VM only).
 * Sleeps silently for 35.0 s (0 syscalls, 0 polling, 0 AVC spam during the
 * entire commercial pre-init -> init -> early-fs -> post-fs-data -> early-boot
 * -> boot chain), then transitions via policy-authorized kernel->init
 * dyntransition and executes 3 longitudinal checkpoints in the same clean VM:
 *   - Tick 1 @ t=35.0 s: native EROFS statfs checks on /, /vendor, /sys_prod,
 *     /cust + ext4 /data, full userland proc scan (all RSS>0 + PID 1), key
 *     statx (/dev/dev_mgr, AppSpawn socket, hilog sockets, /mnt/sandbox),
 *     param get (const.* & bootevent.*), and direct /dev/binder RPCs
 *   - Tick 2 @ t=60.0 s: enforce, sysinfo, /data statfs, proc scan, Binder RPCs
 *   - Tick 3 @ t=80.0 s: enforce, sysinfo, /data statfs, proc scan, bootevent.*
 *     re-check, direct /dev/binder RPCs
 */
#ifndef ADR001_V4_PROBE_H
#define ADR001_V4_PROBE_H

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
#ifndef EROFS_SUPER_MAGIC_V1
#define EROFS_SUPER_MAGIC_V1 0xE0F5E1E2U
#endif
#ifndef ST_RDONLY
#define ST_RDONLY 1U
#endif

#define V4_PING_TRANSACTION      0x5f504e47U /* '_PNG' */
#define V4_INTERFACE_TRANSACTION 0x5f4e5446U /* '_NTF' */
#define V4_SAMGR_CHECK_SA_CODE   2U

static long v4_fork(void) { return syscall6(__NR_clone, 17 /*SIGCHLD*/, 0, 0, 0, 0, 0); }

static long v4_ppoll(int fd, short ev, long timeout_ms)
{
    struct { int fd; short events; short revents; } pfd = {fd, ev, 0};
    struct __kernel_timespec ts = {timeout_ms / 1000, (timeout_ms % 1000) * 1000000L};
    return syscall6(__NR_ppoll, (long)&pfd, 1, (long)&ts, 0, 0, 0);
}

static void v4_loct(Line *l, u32 v)
{
    char t[16]; int p = 0;
    do { t[p++] = (char)('0' + (v & 7)); v >>= 3; } while (v);
    lc(l, '0');
    while (p) lc(l, t[--p]);
}

static void v4_lhex(Line *l, u32 v)
{
    static const char hx[] = "0123456789abcdef";
    lc(l, '0'); lc(l, 'x');
    for (int s = 28; s >= 0; s -= 4) lc(l, hx[(v >> s) & 15U]);
}

static int v4_trim(char *s, int n)
{
    while (n > 0 && (s[n - 1] == 0 || s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' '))
        n--;
    s[n] = 0;
    return n;
}

static int v4_streq(const char *a, const char *b) { return seq(a, b) == 0; }

static long v4_parse_dec(const char *s)
{
    long v = 0;
    while (*s == ' ' || *s == '\t') s++;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v;
}

static int v4_status_field(const char *buf, const char *key, long *out)
{
    usize kl = slen(key);
    const char *p = buf;
    while (*p) {
        if (starts(p, key)) {
            *out = v4_parse_dec(p + kl);
            return 0;
        }
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    return -1;
}

static int v4_transition_to_pid1_ctx(const char *pre_ctx, int pre_len, int *matches_pid1)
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
    bn = v4_trim(back, bn);
    if (bn != pre_len || !v4_streq(back, pre_ctx)) return -13;

    int pn = cat_file("/proc/1/attr/current", p1, 159);
    if (pn > 0) {
        pn = v4_trim(p1, pn);
        if (pn == pre_len && v4_streq(p1, pre_ctx)) *matches_pid1 = 1;
    }
    return pre_len;
}

static void v4_emit_fs(const char *path, u32 expect_magic)
{
    struct statfs sf;
    memset(&sf, 0, sizeof(sf));
    long rc = S(statfs, path, &sf, 0);
    Line l = {{0}, 0};
    ls(&l, "ADR001V4_PROBE_FS path="); ls(&l, path);
    ls(&l, " rc="); li(&l, rc);
    ls(&l, " ftype="); v4_lhex(&l, (u32)sf.f_type);
    ls(&l, " magic_ok="); li(&l, (rc == 0 && (u32)sf.f_type == expect_magic) ? 1 : 0);
    ls(&l, " rdonly="); li(&l, (rc == 0 && ((u64)sf.f_flags & ST_RDONLY)) ? 1 : 0);
    ls(&l, " total_kb="); lu(&l, rc == 0 ? ((u64)sf.f_blocks * (u64)sf.f_bsize) / 1024ULL : 0ULL);
    send_line(&l);
}

static void v4_emit_statx(const char *tag, const char *path)
{
    struct statx st;
    memset(&st, 0, sizeof(st));
    int rc = statx_path(path, &st, 1);
    Line l = {{0}, 0};
    ls(&l, "ADR001V4_PROBE_"); ls(&l, tag);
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
    ls(&l, " mode="); v4_loct(&l, st.stx_mode & 07777);
    ls(&l, " uid="); lu(&l, st.stx_uid);
    ls(&l, " gid="); lu(&l, st.stx_gid);
    ls(&l, " size="); lu(&l, st.stx_size);
    send_line(&l);
}

static void v4_scan_procs(int tick)
{
    long dfd = S4(openat, -100, "/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) return;
    long total_pids = 0, user_procs = 0, emitted = 0;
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
            total_pids++;

            char pbuf[64], comm[64];
            char *q = pbuf;
            const char *pr = "/proc/"; while (*pr) *q++ = *pr++;
            const char *nm = name; while (*nm) *q++ = *nm++;
            const char *stf = "/status"; while (*stf) *q++ = *stf++;
            *q = 0;

            char sbuf[2048];
            int sn = cat_file(pbuf, sbuf, sizeof(sbuf) - 1);
            if (sn <= 0) continue;
            sbuf[sn] = 0;
            long ppid = -1, uid = -1, gid = -1, rss = -1, threads = -1;
            char state = '?';
            v4_status_field(sbuf, "PPid:", &ppid);
            v4_status_field(sbuf, "Uid:", &uid);
            v4_status_field(sbuf, "Gid:", &gid);
            v4_status_field(sbuf, "VmRSS:", &rss);
            v4_status_field(sbuf, "Threads:", &threads);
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

            /* Skip pure kernel threads (kthreadd and its children, no VmRSS) */
            if (ppid == 2 || v4_streq(name, "2")) continue;
            if (rss <= 0 && !v4_streq(name, "1") && state != 'Z') continue;
            user_procs++;
            if (emitted >= 160) continue;

            q = pbuf;
            pr = "/proc/"; while (*pr) *q++ = *pr++;
            nm = name; while (*nm) *q++ = *nm++;
            const char *cm = "/comm"; while (*cm) *q++ = *cm++;
            *q = 0;
            comm[0] = 0;
            int cn = cat_file(pbuf, comm, sizeof(comm) - 1);
            if (cn > 0) {
                cn = v4_trim(comm, cn);
                for (int i = 0; i < cn; i++)
                    if (comm[i] < 0x21 || comm[i] > 0x7e) comm[i] = '_';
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
                wn = v4_trim(wchan, wn);
                for (int i = 0; i < wn; i++)
                    if (wchan[i] < 0x21 || wchan[i] > 0x7e) wchan[i] = '_';
            }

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
            ls(&l, "ADR001V4_PROBE_PROC tick="); li(&l, tick);
            ls(&l, " pid="); ls(&l, name);
            ls(&l, " ppid="); li(&l, ppid);
            ls(&l, " uid="); li(&l, uid);
            ls(&l, " gid="); li(&l, gid);
            ls(&l, " state="); lc(&l, state);
            ls(&l, " threads="); li(&l, threads);
            ls(&l, " rss_kb="); li(&l, rss);
            if (wchan[0]) { ls(&l, " wchan="); ls(&l, wchan); }
            ls(&l, " comm="); ls(&l, comm[0] ? comm : "?");
            if (co > 0) { ls(&l, " cmd="); ls(&l, cmd_s); }
            send_line(&l);
            emitted++;
        }
    }
    close_fd((int)dfd);

    Line sm = {{0}, 0};
    ls(&sm, "ADR001V4_PROBE_PROCSUM tick="); li(&sm, tick);
    ls(&sm, " total_pids="); li(&sm, total_pids);
    ls(&sm, " user_procs="); li(&sm, user_procs);
    ls(&sm, " emitted="); li(&sm, emitted);
    send_line(&sm);
}

static void v4_run_param_get(int tick, const char *key)
{
    int sv[2];
    if (syscall6(__NR_socketpair, 1, 1, 0, (long)sv, 0, 0) < 0) {
        Line l = {{0}, 0};
        ls(&l, "ADR001V4_PROBE_PARAM tick="); li(&l, tick);
        ls(&l, " key="); ls(&l, key); ls(&l, " rc=-1 val=");
        send_line(&l);
        return;
    }
    long pid = v4_fork();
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
        long pr = v4_ppoll(sv[0], 1, 100);
        if (pr <= 0) break;
        long r = S(read, sv[0], buf + total, (usize)(240 - total));
        if (r <= 0) break;
        total += (int)r;
    }
    close_fd(sv[0]);
    int st = 0;
    long wrc = 0;
    for (int i = 0; i < 40; i++) {
        wrc = syscall6(__NR_wait4, pid, (long)&st, 1, 0, 0, 0);
        if (wrc == pid) break;
        delay_ms(10);
    }
    if (wrc != pid) {
        (void)syscall6(__NR_kill, pid, 9, 0, 0, 0, 0);
        (void)syscall6(__NR_wait4, pid, (long)&st, 0, 0, 0, 0);
    }
    int exit_rc = (wrc == pid && (st & 0x7f) == 0) ? ((st >> 8) & 0xff) : -((st & 0x7f) ? (st & 0x7f) : 99);
    buf[total] = 0;
    total = v4_trim(buf, total);
    for (int i = 0; i < total; i++) {
        if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == ' ' || buf[i] == '\t') buf[i] = '|';
        else if (buf[i] < 0x21 || buf[i] > 0x7e) buf[i] = '.';
    }
    Line l = {{0}, 0};
    ls(&l, "ADR001V4_PROBE_PARAM tick="); li(&l, tick);
    ls(&l, " key="); ls(&l, key);
    ls(&l, " rc="); li(&l, exit_rc);
    ls(&l, " val="); ls(&l, buf);
    send_line(&l);
}

/* ---------- Linux ARM64 Binder + OHOS MessageParcel client ---------- */

static void v4_put_u32(u8 *buf, usize *pos, u32 val)
{
    buf[(*pos)++] = (u8)(val & 0xffU);
    buf[(*pos)++] = (u8)((val >> 8) & 0xffU);
    buf[(*pos)++] = (u8)((val >> 16) & 0xffU);
    buf[(*pos)++] = (u8)((val >> 24) & 0xffU);
}

static u32 v4_get_u32(const u8 *buf, usize pos)
{
    return (u32)buf[pos] | ((u32)buf[pos + 1] << 8) |
           ((u32)buf[pos + 2] << 16) | ((u32)buf[pos + 3] << 24);
}

static void v4_parcel_write_string16_ascii(u8 *buf, usize *pos, const char *s)
{
    u32 len = (u32)slen(s);
    v4_put_u32(buf, pos, len);
    for (u32 i = 0; i < len; i++) {
        buf[(*pos)++] = (u8)s[i];
        buf[(*pos)++] = 0;
    }
    buf[(*pos)++] = 0;
    buf[(*pos)++] = 0;
    while ((*pos & 3U) != 0) buf[(*pos)++] = 0;
}

static void v4_parcel_write_iface_token(u8 *buf, usize *pos, const char *tok)
{
    v4_put_u32(buf, pos, 0x100U);
    v4_put_u32(buf, pos, 0U);
    v4_parcel_write_string16_ascii(buf, pos, tok);
}

static int v4_parcel_read_string16_ascii(const u8 *buf, usize len, usize *pos,
                                         char *out, usize cap)
{
    if (*pos + 4 > len) return -1;
    u32 sl = v4_get_u32(buf, *pos);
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
    int status;
    u32 br_err;
    usize data_size;
    usize offsets_size;
    int has_handle;
    u32 handle;
    u32 obj_type;
    u8 data[1024];
} V4BinderReply;

static void v4_binder_cmd_handle(int bfd, u32 cmd, u32 handle)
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

static void v4_binder_free_buffer(int bfd, binder_uintptr_t ptr)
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

static int v4_binder_transact(int bfd, u32 target_handle, u32 code,
                              const u8 *req, usize req_len, V4BinderReply *rep)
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
                            v4_binder_cmd_handle(bfd, BC_INCREFS, fbo.handle);
                            v4_binder_cmd_handle(bfd, BC_ACQUIRE, fbo.handle);
                        }
                    }
                }
                if (rtr.data.ptr.buffer != 0)
                    v4_binder_free_buffer(bfd, rtr.data.ptr.buffer);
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

static void v4_probe_sa(int tick, int bfd, int sa_id, const char *name)
{
    u8 req[128];
    usize rlen = 0;
    v4_parcel_write_iface_token(req, &rlen, "ohos.samgr.accessToken");
    v4_put_u32(req, &rlen, (u32)sa_id);

    V4BinderReply rep;
    int rc = v4_binder_transact(bfd, 0U, V4_SAMGR_CHECK_SA_CODE, req, rlen, &rep);

    int ping_ok = 0, ping_rc = -1, iface_ok = 0, iface_rc = -1;
    long ping_val = -1;
    char iface_str[96];
    iface_str[0] = 0;

    if (rc == 0 && rep.has_handle) {
        V4BinderReply prep;
        ping_rc = v4_binder_transact(bfd, rep.handle, V4_PING_TRANSACTION, 0, 0, &prep);
        if (ping_rc == 0 && prep.data_size >= 4) {
            ping_val = (int)v4_get_u32(prep.data, 0);
            if (ping_val == 0) ping_ok = 1;
        }
        V4BinderReply irep;
        iface_rc = v4_binder_transact(bfd, rep.handle, V4_INTERFACE_TRANSACTION, 0, 0, &irep);
        if (iface_rc == 0 && irep.data_size >= 4) {
            usize ipos = 0;
            if (v4_parcel_read_string16_ascii(irep.data, irep.data_size, &ipos,
                                              iface_str, sizeof(iface_str)) > 0)
                iface_ok = 1;
        }
        v4_binder_cmd_handle(bfd, BC_RELEASE, rep.handle);
        v4_binder_cmd_handle(bfd, BC_DECREFS, rep.handle);
    }

    Line l = {{0}, 0};
    ls(&l, "ADR001V4_PROBE_SA tick="); li(&l, tick);
    ls(&l, " name="); ls(&l, name);
    ls(&l, " sa="); li(&l, sa_id);
    ls(&l, " lookup_rc="); li(&l, rc);
    ls(&l, " obj_type="); v4_lhex(&l, rep.obj_type);
    ls(&l, " has_handle="); li(&l, rep.has_handle);
    ls(&l, " ping_rc="); li(&l, ping_rc);
    ls(&l, " ping_ok="); li(&l, ping_ok);
    ls(&l, " ping_val="); li(&l, ping_val);
    ls(&l, " iface_rc="); li(&l, iface_rc);
    ls(&l, " iface_ok="); li(&l, iface_ok);
    if (iface_str[0]) { ls(&l, " iface="); ls(&l, iface_str); }
    send_line(&l);
}

static void v4_emit_sys_and_datafs(int tick)
{
    char enf[16] = "absent";
    int en = cat_file("/sys/fs/selinux/enforce", enf, sizeof(enf) - 1);
    if (en > 0) v4_trim(enf, en);

    struct sysinfo si;
    memset(&si, 0, sizeof(si));
    long sirc = syscall6(__NR_sysinfo, (long)&si, 0, 0, 0, 0, 0);
    u64 unit = si.mem_unit ? (u64)si.mem_unit : 1ULL;
    long avail_kb = -1;
    char mbuf[512];
    int mn = cat_file("/proc/meminfo", mbuf, sizeof(mbuf) - 1);
    if (mn > 0) {
        mbuf[mn] = 0;
        v4_status_field(mbuf, "MemAvailable:", &avail_kb);
    }
    Line ml = {{0}, 0};
    ls(&ml, "ADR001V4_PROBE_SYS tick="); li(&ml, tick);
    ls(&ml, " enforce="); ls(&ml, enf);
    ls(&ml, " sysinfo_rc="); li(&ml, sirc);
    ls(&ml, " total_kb="); lu(&ml, ((u64)si.totalram * unit) / 1024ULL);
    ls(&ml, " free_kb="); lu(&ml, ((u64)si.freeram * unit) / 1024ULL);
    ls(&ml, " avail_kb="); li(&ml, avail_kb);
    ls(&ml, " procs="); lu(&ml, si.procs);
    send_line(&ml);

    struct statfs dsf;
    memset(&dsf, 0, sizeof(dsf));
    long drc = S(statfs, "/data", &dsf, 0);
    Line dl = {{0}, 0};
    ls(&dl, "ADR001V4_PROBE_DATAFS tick="); li(&dl, tick);
    ls(&dl, " rc="); li(&dl, drc);
    ls(&dl, " ftype_ext4="); li(&dl, (drc == 0 && (u32)dsf.f_type == 0xEF53u) ? 1 : 0);
    ls(&dl, " total_kb="); lu(&dl, ((u64)dsf.f_blocks * (u64)dsf.f_bsize) / 1024ULL);
    ls(&dl, " free_kb="); lu(&dl, ((u64)dsf.f_bfree * (u64)dsf.f_bsize) / 1024ULL);
    send_line(&dl);
}

static void v4_run_binder_tick(int tick, int bfd)
{
    V4BinderReply sp, si;
    int sp_rc = v4_binder_transact(bfd, 0U, V4_PING_TRANSACTION, 0, 0, &sp);
    int sp_ok = (sp_rc == 0 && sp.data_size >= 4 && v4_get_u32(sp.data, 0) == 0U) ? 1 : 0;
    long sp_val = (sp_rc == 0 && sp.data_size >= 4) ? (long)(int)v4_get_u32(sp.data, 0) : -1;

    int si_rc = v4_binder_transact(bfd, 0U, V4_INTERFACE_TRANSACTION, 0, 0, &si);
    char s_iface[96];
    s_iface[0] = 0;
    int si_ok = 0;
    if (si_rc == 0 && si.data_size >= 4) {
        usize pos = 0;
        if (v4_parcel_read_string16_ascii(si.data, si.data_size, &pos, s_iface, sizeof(s_iface)) > 0)
            si_ok = 1;
    }
    Line sl = {{0}, 0};
    ls(&sl, "ADR001V4_PROBE_SAMGR tick="); li(&sl, tick);
    ls(&sl, " ping_rc="); li(&sl, sp_rc);
    ls(&sl, " ping_ok="); li(&sl, sp_ok);
    ls(&sl, " ping_val="); li(&sl, sp_val);
    ls(&sl, " iface_rc="); li(&sl, si_rc);
    ls(&sl, " iface_ok="); li(&sl, si_ok);
    if (s_iface[0]) { ls(&sl, " iface="); ls(&sl, s_iface); }
    send_line(&sl);

    v4_probe_sa(tick, bfd, 3901, "param_watcher");
    v4_probe_sa(tick, bfd, 5003, "storage_manager");
    v4_probe_sa(tick, bfd, 200, "accountmgr");
    v4_probe_sa(tick, bfd, 401, "foundation_bms");
    v4_probe_sa(tick, bfd, 180, "foundation_ams");
    v4_probe_sa(tick, bfd, 5100, "hdf_devmgr");
    v4_probe_sa(tick, bfd, 10, "render_service");
}

static void v4_postboot_probe_main(const char *pre_ctx, int pre_len)
{
    delay_ms(35000);

    int p1_match = 0;
    int clen = v4_transition_to_pid1_ctx(pre_ctx, pre_len, &p1_match);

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
            v4_emit_fs("/data", 0xEF53U);
            v4_emit_sys_and_datafs(1);
            v4_scan_procs(1);
            v4_emit_statx("FILE", "/data/service/el0/access_token/nativetoken.json");
            v4_emit_statx("CHR", "/dev/dev_mgr");
            v4_emit_statx("CHR", "/dev/dri/card0");
            v4_emit_statx("SOCK", "/dev/unix/socket/AppSpawn");
            v4_emit_statx("SOCK", "/dev/unix/socket/NWebSpawn");
            v4_emit_statx("SOCK", "/dev/unix/socket/hilogInput");
            v4_emit_statx("SOCK", "/dev/unix/socket/hilogControl");
            v4_emit_statx("DIR", "/dev/pids");
            v4_emit_statx("DIR", "/mnt/sandbox");
            v4_emit_statx("DIR", "/data/service/el1/startup/appspawn");
            v4_run_param_get(1, "const.ohos.apiversion");
            v4_run_param_get(1, "const.ohos.fullname");
            v4_run_param_get(1, "bootevent.samgr.ready");
            v4_run_param_get(1, "bootevent.param_watcher.started");
            v4_run_param_get(1, "bootevent.appspawn.started");
            v4_run_param_get(1, "bootevent.hdf_devmgr.ready");
            v4_run_param_get(1, "bootevent.bms.main.bundles.ready");
            v4_run_param_get(1, "bootevent.boot.completed");
            if (bfd >= 0 && vrc == 0 && mmap_ok) v4_run_binder_tick(1, (int)bfd);
        }

        /* ---- Tick 2 @ ~60.0 s ---- */
        delay_ms(25000);
        {
            Line tl = {{0}, 0};
            ls(&tl, "ADR001V4_PROBE_TICK tick=2 t_ms="); li(&tl, now_ms());
            send_line(&tl);
            v4_emit_sys_and_datafs(2);
            v4_scan_procs(2);
            if (bfd >= 0 && vrc == 0 && mmap_ok) v4_run_binder_tick(2, (int)bfd);
        }

        /* ---- Tick 3 @ ~80.0 s ---- */
        delay_ms(20000);
        {
            Line tl = {{0}, 0};
            ls(&tl, "ADR001V4_PROBE_TICK tick=3 t_ms="); li(&tl, now_ms());
            send_line(&tl);
            v4_emit_sys_and_datafs(3);
            v4_scan_procs(3);
            v4_run_param_get(3, "bootevent.samgr.ready");
            v4_run_param_get(3, "bootevent.param_watcher.started");
            v4_run_param_get(3, "bootevent.appspawn.started");
            v4_run_param_get(3, "bootevent.hdf_devmgr.ready");
            v4_run_param_get(3, "bootevent.bms.main.bundles.ready");
            v4_run_param_get(3, "bootevent.wms.fullscreen.ready");
            v4_run_param_get(3, "bootevent.boot.completed");
            if (bfd >= 0 && vrc == 0 && mmap_ok) v4_run_binder_tick(3, (int)bfd);
        }

        if (bfd >= 0) {
            if (mmap_ok) (void)syscall6(__NR_munmap, vm, 128 * 1024, 0, 0, 0, 0);
            close_fd((int)bfd);
        }
    }

    Line e = {{0}, 0};
    ls(&e, "ADR001V4_PROBE_DONE t_ms="); li(&e, now_ms());
    send_line(&e);
    finish(0);
}

#endif
