/* ADR-001-V7a CodeSign / XPM / F2FS / BMS HSP / SceneBoard / Faultlog Probe Extensions
 * (layered cleanly on top of v4_probe.h + v5_probe.h + v5b_probe.h + v6_probe.h;
 *  leaves V1-V6b untouched).
 */
#ifndef ADR001_V7_PROBE_H
#define ADR001_V7_PROBE_H

#ifndef F2FS_SUPER_MAGIC
#define F2FS_SUPER_MAGIC 0xF2F52010U
#endif

static void v7_emit_sys_and_datafs(int tick)
{
    char enf[16] = "absent";
    int en = cat_file("/sys/fs/selinux/enforce", enf, sizeof(enf) - 1);
    if (en > 0) v4_trim(enf, en);

    struct sysinfo si;
    memset(&si, 0, sizeof(si));
    long sirc = syscall6(__NR_sysinfo, (long)&si, 0, 0, 0, 0, 0);
    u64 unit = si.mem_unit ? (u64)si.mem_unit : 1ULL;

    Line sl = {{0}, 0};
    ls(&sl, "ADR001V4_PROBE_SYS tick="); li(&sl, tick);
    ls(&sl, " enforce="); ls(&sl, enf);
    ls(&sl, " sysinfo_rc="); li(&sl, sirc);
    if (sirc == 0) {
        ls(&sl, " total_kb="); lu(&sl, ((u64)si.totalram * unit) / 1024ULL);
        ls(&sl, " free_kb="); lu(&sl, ((u64)si.freeram * unit) / 1024ULL);
        ls(&sl, " avail_kb=-1");
        ls(&sl, " procs="); lu(&sl, si.procs);
    }
    send_line(&sl);

    struct statfs sf;
    memset(&sf, 0, sizeof(sf));
    long drc = S(statfs, "/data", &sf, 0);
    Line dl = {{0}, 0};
    ls(&dl, "ADR001V4_PROBE_DATAFS tick="); li(&dl, tick);
    ls(&dl, " rc="); li(&dl, drc);
    if (drc == 0) {
        u64 bs = sf.f_bsize ? (u64)sf.f_bsize : 4096ULL;
        ls(&dl, " ftype_f2fs="); li(&dl, (u32)sf.f_type == F2FS_SUPER_MAGIC ? 1 : 0);
        ls(&dl, " total_kb="); lu(&dl, ((u64)sf.f_blocks * bs) / 1024ULL);
        ls(&dl, " free_kb="); lu(&dl, ((u64)sf.f_bavail * bs) / 1024ULL);
    }
    send_line(&dl);
    (void)v4_emit_sys_and_datafs;
}

static void v7_run_param_get(int tick, const char *key)
{
    int sv[2];
    if (syscall6(__NR_socketpair, 1, 1, 0, (long)sv, 0, 0) != 0) return;
    long pid = v4_fork();
    if (pid == 0) {
        close_fd(sv[0]);
        long nul = S4(openat, -100, "/dev/null", 0, 0);
        if (nul >= 0) {
            (void)syscall6(__NR_dup3, nul, 0, 0, 0, 0, 0);
            if (nul > 2) close_fd((int)nul);
        }
        (void)syscall6(__NR_dup3, sv[1], 1, 0, 0, 0, 0);
        (void)syscall6(__NR_dup3, sv[1], 2, 0, 0, 0, 0);
        if (sv[1] > 2) close_fd(sv[1]);
        for (int fd = 3; fd < 64; fd++) close_fd(fd);
        char *argv[] = {"/system/bin/param", "get", (char *)key, 0};
        char *envp[] = {"PATH=/system/bin:/bin", "HOME=/", "TERM=linux", 0};
        syscall6(__NR_execve, (long)"/system/bin/param", (long)argv, (long)envp, 0, 0, 0);
        finish(127);
    }
    close_fd(sv[1]);
    char buf[160];
    int got = 0;
    long start = now_ms();
    while (got < (int)sizeof(buf) - 1 && now_ms() - start < 2500) {
        long pr = v4_ppoll(sv[0], 1, 1500);
        if (pr <= 0) break;
        long r = S(read, sv[0], buf + got, (usize)(sizeof(buf) - 1 - got));
        if (r <= 0) break;
        got += (int)r;
    }
    close_fd(sv[0]);
    int st = 0;
    long wrc = 0;
    for (int i = 0; i < 40; i++) {
        wrc = syscall6(__NR_wait4, pid, (long)&st, 1, 0, 0, 0);
        if (wrc == pid) break;
        delay_ms(20);
    }
    if (wrc != pid) {
        (void)syscall6(__NR_kill, pid, 9, 0, 0, 0, 0);
        (void)syscall6(__NR_wait4, pid, (long)&st, 0, 0, 0, 0);
    }
    buf[got] = 0;
    got = v4_trim(buf, got);
    for (int i = 0; i < got; i++) {
        if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == ' ' || buf[i] == '\t')
            buf[i] = '_';
    }
    int exit_code = ((st & 0x7f) == 0) ? ((st >> 8) & 0xff) : -(st & 0x7f);
    Line l = {{0}, 0};
    ls(&l, "ADR001V4_PROBE_PARAM tick="); li(&l, tick);
    ls(&l, " key="); ls(&l, key);
    ls(&l, " rc="); li(&l, exit_code);
    ls(&l, " val="); ls(&l, got > 0 ? buf : "empty");
    send_line(&l);
    (void)v5b_run_param_get;
}

static void v7_emit_security_status(int cs_rc, int xpm_rc)
{
    char cs_dev[32] = {0}, xpm_dev[32] = {0};
    int cs_sys = (cat_file("/sys/class/misc/code_sign/dev", cs_dev, sizeof(cs_dev) - 1) > 0) ? 1 : 0;
    int xpm_sys = (cat_file("/sys/class/misc/xpm/dev", xpm_dev, sizeof(xpm_dev) - 1) > 0) ? 1 : 0;

    char req_sig[32] = {0};
    int rn = cat_file("/proc/sys/fs/verity/require_signatures", req_sig, sizeof(req_sig) - 1);
    if (rn > 0) v4_trim(req_sig, rn); else req_sig[0] = 0;

    char dev_mode[96] = {0};
    int dn = cat_file("/proc/dsmm/developer", dev_mode, sizeof(dev_mode) - 1);
    int dev_false = 0, dev_true = 0;
    if (dn > 0) {
        v4_trim(dev_mode, dn);
        if (v5b_substr(dev_mode, "=false")) dev_false = 1;
        if (v5b_substr(dev_mode, "=true")) dev_true = 1;
    }

    Line l = {{0}, 0};
    ls(&l, "ADR001V7_PROBE_SECURITY dev_code_sign="); li(&l, cs_rc == 0 ? 1 : 0);
    ls(&l, " cs_rc="); li(&l, cs_rc);
    ls(&l, " cs_sys="); li(&l, cs_sys);
    ls(&l, " dev_xpm="); li(&l, xpm_rc == 0 ? 1 : 0);
    ls(&l, " xpm_rc="); li(&l, xpm_rc);
    ls(&l, " xpm_sys="); li(&l, xpm_sys);
    ls(&l, " require_signatures="); ls(&l, req_sig[0] ? req_sig : "missing");
    ls(&l, " dsmm_dev_exists="); li(&l, dn > 0 ? 1 : 0);
    ls(&l, " dsmm_dev_false="); li(&l, dev_false);
    ls(&l, " dsmm_dev_true="); li(&l, dev_true);
    send_line(&l);
}

static void v7_emit_bundle_checks(int tick)
{
    int total = 0;
    int animatronix = 0;
    int sceneboard = 0;
    int cloudcommon = 0;
    int photobrowser = 0;
    int pickersheet = 0;
    int startupguide = 0;

    long dfd = S4(openat, -100, "/data/app/el1/bundle/public", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n) {
                u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                const char *name = (const char *)(dbuf + pos + 19);
                pos += reclen;
                if (seq(name, ".") == 0 || seq(name, "..") == 0) continue;
                total++;
                if (v5b_substr(name, "animatronix")) animatronix = 1;
                if (v5b_substr(name, "sceneboard")) sceneboard = 1;
                if (v5b_substr(name, "cloudcommon")) cloudcommon = 1;
                if (v5b_substr(name, "photobrowser")) photobrowser = 1;
                if (v5b_substr(name, "pickersheet")) pickersheet = 1;
                if (v5b_substr(name, "startupguide") || v5b_substr(name, "oobe")) startupguide = 1;
            }
        }
        close_fd((int)dfd);
    }

    Line l = {{0}, 0};
    ls(&l, "ADR001V7_PROBE_BUNDLES tick="); li(&l, tick);
    ls(&l, " total="); li(&l, total);
    ls(&l, " animatronix="); li(&l, animatronix);
    ls(&l, " sceneboard="); li(&l, sceneboard);
    ls(&l, " cloudcommon="); li(&l, cloudcommon);
    ls(&l, " photobrowser="); li(&l, photobrowser);
    ls(&l, " pickersheet="); li(&l, pickersheet);
    ls(&l, " startupguide="); li(&l, startupguide);
    send_line(&l);
}

static void v7_emit_faultlog_summary(int tick)
{
    int total = 0, cppcrash = 0, jscrash = 0, appfreeze = 0;
    int emitted = 0;
    long dfd = S4(openat, -100, "/data/log/faultlog/faultlogger", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n) {
                u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                const char *name = (const char *)(dbuf + pos + 19);
                pos += reclen;
                if (seq(name, ".") == 0 || seq(name, "..") == 0) continue;
                total++;
                if (starts(name, "cppcrash-")) cppcrash++;
                else if (starts(name, "jscrash-")) jscrash++;
                else if (starts(name, "appfreeze-")) appfreeze++;
                if (emitted < 24) {
                    Line fl = {{0}, 0};
                    ls(&fl, "ADR001V7_PROBE_FAULTFILE tick="); li(&fl, tick);
                    ls(&fl, " file="); ls(&fl, name);
                    send_line(&fl);
                    emitted++;
                }
            }
        }
        close_fd((int)dfd);
    }
    Line l = {{0}, 0};
    ls(&l, "ADR001V7_PROBE_FAULTLOG tick="); li(&l, tick);
    ls(&l, " total="); li(&l, total);
    ls(&l, " cppcrash="); li(&l, cppcrash);
    ls(&l, " jscrash="); li(&l, jscrash);
    ls(&l, " appfreeze="); li(&l, appfreeze);
    send_line(&l);
}

static void v7_dump_ui_diagnostics_to_hvc1(void)
{
    long pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    if (pfd < 0) return;
    const char *hdr = "\n===HOA_V6_DIAG_BEGIN===\n";
    (void)wr((int)pfd, hdr, slen(hdr));

    v6_list_dir_to_fd("/data/app/el1/bundle/public", (int)pfd);
    v6_list_dir_to_fd("/data/app/el2/100/base", (int)pfd);
    v6_list_dir_to_fd("/data/log/hilog", (int)pfd);
    v6_list_dir_to_fd("/data/log/faultlog/faultlogger", (int)pfd);

    /* Stream up to 4.0 MiB of compressed hilog .gz files over hvc1 */
    long gz_total = 0;
    long dfd = S4(openat, -100, "/data/log/hilog", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n && gz_total < 4096 * 1024) {
                u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                const char *name = (const char *)(dbuf + pos + 19);
                pos += reclen;
                if (seq(name, ".") == 0 || seq(name, "..") == 0) continue;
                usize nl = slen(name);
                int is_gz = (nl >= 3 && name[nl - 3] == '.' && name[nl - 2] == 'g' && name[nl - 1] == 'z');
                if (!is_gz) continue;
                char fp[160];
                char *q = fp;
                const char *pr = "/data/log/hilog/"; while (*pr) *q++ = *pr++;
                const char *nm = name; while (*nm && (q - fp) < 155) *q++ = *nm++;
                *q = 0;
                struct statx st;
                memset(&st, 0, sizeof(st));
                long fsz = (statx_path(fp, &st, 1) == 0) ? (long)st.stx_size : 0;
                if (fsz > 0 && fsz <= 1024 * 1024) {
                    v6_stream_file_b64_to_fd(fp, name, (int)pfd, fsz);
                    gz_total += fsz;
                }
            }
        }
        close_fd((int)dfd);
    }

    /* Also stream any faultlogger crash logs (up to 512 KiB total) for exact diagnosis */
    long fl_total = 0;
    long fdfd = S4(openat, -100, "/data/log/faultlog/faultlogger", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fdfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, fdfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n && fl_total < 512 * 1024) {
                u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                const char *name = (const char *)(dbuf + pos + 19);
                pos += reclen;
                if (seq(name, ".") == 0 || seq(name, "..") == 0) continue;
                char fp[192];
                char *q = fp;
                const char *pr = "/data/log/faultlog/faultlogger/"; while (*pr) *q++ = *pr++;
                const char *nm = name; while (*nm && (q - fp) < 185) *q++ = *nm++;
                *q = 0;
                struct statx st;
                memset(&st, 0, sizeof(st));
                long fsz = (statx_path(fp, &st, 1) == 0) ? (long)st.stx_size : 0;
                if (fsz > 0 && fsz <= 256 * 1024) {
                    v6_stream_file_b64_to_fd(fp, name, (int)pfd, fsz);
                    fl_total += fsz;
                }
            }
        }
        close_fd((int)fdfd);
    }

    const char *ftr = "\n===HOA_V6_DIAG_END===\n";
    (void)wr((int)pfd, ftr, slen(ftr));
    close_fd((int)pfd);

    Line dl = {{0}, 0};
    ls(&dl, "ADR001V6_PROBE_DIAG hilog_gz_bytes="); li(&dl, gz_total);
    send_line(&dl);
    (void)v6_dump_ui_diagnostics_to_hvc1;
    (void)v6_run_cmd_to_fd;
}

#endif /* ADR001_V7_PROBE_H */
