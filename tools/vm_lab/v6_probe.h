/* ADR-001-V6 SceneBoard / WMS / Virtual HID Input / MemAvailable / UI Diagnostics /
 * Latest-Frame Probe Extensions (compiled only with -DHOA_V6_BUILD; keeps V5b-V5e unchanged).
 */
#ifndef ADR001_V6_PROBE_H
#define ADR001_V6_PROBE_H

static void v6_sanitize_token(char *s)
{
    for (; *s; s++) {
        if (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') *s = '_';
    }
}

static void v6_emit_meminfo(int tick)
{
    /* Avoid reading /proc/meminfo from init domain (triggers SELinux AVC on proc_meminfo
     * that can interleave console lines); sysinfo() already emits total_kb and free_kb cleanly. */
    (void)tick;
}

static void v6_scan_input_devices(void)
{
    int found = 0;
    for (int idx = 0; idx < 12; idx++) {
        char devp[32], sysp[64], devnump[64], name[96], devnum[32];
        char *q = devp;
        const char *p1 = "/dev/input/event"; while (*p1) *q++ = *p1++;
        if (idx >= 10) *q++ = (char)('0' + idx / 10);
        *q++ = (char)('0' + (idx % 10));
        *q = 0;

        struct statx st;
        memset(&st, 0, sizeof(st));
        int drc = statx_path(devp, &st, 1);

        q = sysp;
        const char *s1 = "/sys/class/input/event"; while (*s1) *q++ = *s1++;
        if (idx >= 10) *q++ = (char)('0' + idx / 10);
        *q++ = (char)('0' + (idx % 10));
        const char *s2 = "/device/name"; while (*s2) *q++ = *s2++;
        *q = 0;

        q = devnump;
        s1 = "/sys/class/input/event"; while (*s1) *q++ = *s1++;
        if (idx >= 10) *q++ = (char)('0' + idx / 10);
        *q++ = (char)('0' + (idx % 10));
        const char *s3 = "/dev"; while (*s3) *q++ = *s3++;
        *q = 0;

        int nn = cat_file(sysp, name, sizeof(name) - 1);
        int dn = cat_file(devnump, devnum, sizeof(devnum) - 1);
        if (drc != 0 && nn <= 0 && dn <= 0) continue;
        found++;
        if (nn > 0) {
            v4_trim(name, nn);
            v6_sanitize_token(name);
        } else {
            name[0] = 0;
        }
        if (dn > 0) {
            v4_trim(devnum, dn);
            v6_sanitize_token(devnum);
        } else {
            devnum[0] = 0;
        }
        Line l = {{0}, 0};
        ls(&l, "ADR001V6_PROBE_INPUT event=event"); li(&l, idx);
        ls(&l, " dev_exists="); li(&l, (drc == 0 || dn > 0) ? 1 : 0);
        ls(&l, " statx_ok="); li(&l, drc == 0 ? 1 : 0);
        if (devnum[0]) { ls(&l, " devnum="); ls(&l, devnum); }
        if (drc == 0) {
            ls(&l, " mode="); v4_loct(&l, st.stx_mode & 07777);
            ls(&l, " uid="); lu(&l, st.stx_uid);
            ls(&l, " gid="); lu(&l, st.stx_gid);
        }
        ls(&l, " name="); ls(&l, name[0] ? name : "unknown");
        send_line(&l);
    }
    Line sum = {{0}, 0};
    ls(&sum, "ADR001V6_PROBE_INPUT_SUMMARY count="); li(&sum, found);
    send_line(&sum);
}

static void v6_scan_app_procs(int tick)
{
    long dfd = S4(openat, -100, "/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) return;
    u8 dbuf[4096];
    int app_count = 0;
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

            char path[64], sbuf[2048], comm[64], cmdline[160];
            char *q = path;
            const char *s1 = "/proc/"; while (*s1) *q++ = *s1++;
            const char *nm = name; while (*nm) *q++ = *nm++;
            const char *s4 = "/status"; while (*s4) *q++ = *s4++;
            *q = 0;
            int sn = cat_file(path, sbuf, sizeof(sbuf) - 1);
            if (sn <= 0) continue;
            sbuf[sn] = 0;
            long uid = -1, gid = -1, ppid = -1, rss = 0, thr = 0;
            v4_status_field(sbuf, "Uid:", &uid);
            v4_status_field(sbuf, "Gid:", &gid);
            v4_status_field(sbuf, "PPid:", &ppid);
            v4_status_field(sbuf, "VmRSS:", &rss);
            v4_status_field(sbuf, "Threads:", &thr);

            q = path;
            s1 = "/proc/"; while (*s1) *q++ = *s1++;
            nm = name; while (*nm) *q++ = *nm++;
            const char *s2 = "/comm"; while (*s2) *q++ = *s2++;
            *q = 0;
            int cn = cat_file(path, comm, sizeof(comm) - 1);
            if (cn > 0) v4_trim(comm, cn); else comm[0] = 0;

            q = path;
            s1 = "/proc/"; while (*s1) *q++ = *s1++;
            nm = name; while (*nm) *q++ = *nm++;
            const char *s3 = "/cmdline"; while (*s3) *q++ = *s3++;
            *q = 0;
            int cln = cat_file(path, cmdline, sizeof(cmdline) - 1);
            if (cln > 0) {
                for (int i = 0; i < cln; i++) if (cmdline[i] == 0) cmdline[i] = '|';
                cmdline[cln] = 0;
                while (cln > 0 && (cmdline[cln - 1] == '|' || cmdline[cln - 1] == ' '))
                    cmdline[--cln] = 0;
            } else {
                cmdline[0] = 0;
            }

            int is_ui_app = (uid >= 20000000L) ||
                            v5b_substr(comm, "sceneboard") || v5b_substr(cmdline, "sceneboard") ||
                            v5b_substr(cmdline, "hwstartupguide") || v5b_substr(cmdline, "launcher") ||
                            v5b_substr(cmdline, "systemui") || v5b_substr(cmdline, "lockscreen") ||
                            v5b_substr(cmdline, "com.ohos.") || v5b_substr(cmdline, "com.huawei.");
            if (!is_ui_app) continue;
            app_count++;
            v6_sanitize_token(comm);
            v6_sanitize_token(cmdline);
            Line l = {{0}, 0};
            ls(&l, "ADR001V6_PROBE_APP tick="); li(&l, tick);
            ls(&l, " pid="); ls(&l, name);
            ls(&l, " ppid="); li(&l, ppid);
            ls(&l, " uid="); li(&l, uid);
            ls(&l, " gid="); li(&l, gid);
            ls(&l, " rss_kb="); li(&l, rss);
            ls(&l, " threads="); li(&l, thr);
            ls(&l, " comm="); ls(&l, comm[0] ? comm : "none");
            ls(&l, " cmd="); ls(&l, cmdline[0] ? cmdline : "none");
            send_line(&l);
        }
    }
    close_fd((int)dfd);
    Line sum = {{0}, 0};
    ls(&sum, "ADR001V6_PROBE_APP_SUMMARY tick="); li(&sum, tick);
    ls(&sum, " count="); li(&sum, app_count);
    send_line(&sum);
}

static long v6_run_cmd_to_fd(char *const argv[], int out_fd, int as_uid, int as_gid, long max_bytes, long timeout_ms)
{
    int sv[2];
    if (syscall6(__NR_socketpair, 1, 1, 0, (long)sv, 0, 0) != 0) return -1;
    long pid = v4_fork();
    if (pid == 0) {
        close_fd(sv[0]);
        if (out_fd >= 3) close_fd(out_fd);
        long nul = S4(openat, -100, "/dev/null", 0, 0);
        if (nul >= 0) {
            (void)syscall6(__NR_dup3, nul, 0, 0, 0, 0, 0);
            if (nul > 2) close_fd((int)nul);
        }
        (void)syscall6(__NR_dup3, sv[1], 1, 0, 0, 0, 0);
        (void)syscall6(__NR_dup3, sv[1], 2, 0, 0, 0, 0);
        if (sv[1] > 2) close_fd(sv[1]);
        for (int fd = 3; fd < 64; fd++) close_fd(fd);
        if (as_gid >= 0) {
            (void)syscall6(__NR_setgroups, 0, 0, 0, 0, 0, 0);
            (void)syscall6(__NR_setresgid, as_gid, as_gid, as_gid, 0, 0, 0);
        }
        if (as_uid >= 0) {
            (void)syscall6(__NR_setresuid, as_uid, as_uid, as_uid, 0, 0, 0);
        }
        char *envp[] = {"PATH=/system/bin:/bin", "HOME=/", "TERM=linux", 0};
        syscall6(__NR_execve, (long)argv[0], (long)argv, (long)envp, 0, 0, 0);
        finish(127);
    }
    close_fd(sv[1]);
    u8 buf[4096];
    long total = 0;
    long start = now_ms();
    while (total < max_bytes && now_ms() - start < timeout_ms) {
        long pr = v4_ppoll(sv[0], 1, 400);
        if (pr <= 0) break;
        long r = S(read, sv[0], buf, sizeof(buf));
        if (r <= 0) break;
        if (out_fd >= 0) (void)wr(out_fd, buf, (usize)r);
        total += r;
    }
    close_fd(sv[0]);
    int st = 0;
    long wrc = 0;
    for (int i = 0; i < 30; i++) {
        wrc = syscall6(__NR_wait4, pid, (long)&st, 1, 0, 0, 0);
        if (wrc == pid) break;
        delay_ms(10);
    }
    if (wrc != pid) {
        (void)syscall6(__NR_kill, pid, 9, 0, 0, 0, 0);
        (void)syscall6(__NR_wait4, pid, (long)&st, 0, 0, 0, 0);
    }
    return total;
}

static void v6_list_dir_to_fd(const char *path, int pfd)
{
    Line hdr = {{0}, 0};
    ls(&hdr, "\n--- DIR "); ls(&hdr, path); ls(&hdr, " ---\n");
    (void)wr(pfd, hdr.b, (usize)hdr.n);
    long dfd = S4(openat, -100, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) return;
    u8 dbuf[4096];
    int count = 0;
    for (;;) {
        long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
        if (n <= 0) break;
        long pos = 0;
        while (pos < n && count < 300) {
            u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
            const char *name = (const char *)(dbuf + pos + 19);
            pos += reclen;
            if (seq(name, ".") == 0 || seq(name, "..") == 0) continue;
            count++;
            (void)wr(pfd, name, slen(name));
            (void)wr(pfd, "\n", 1);
        }
    }
    close_fd((int)dfd);
}

static void v6_stream_file_b64_to_fd(const char *path, const char *label, int pfd, long max_bytes)
{
    long fd = S4(openat, -100, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return;
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static u8 inbuf[570];
    static char outbuf[768];
    Line hdr = {{0}, 0};
    ls(&hdr, "\n===HOA_V6B_FILE_B64_BEGIN name="); ls(&hdr, label); ls(&hdr, "===\n");
    (void)wr(pfd, hdr.b, (usize)hdr.n);
    long total = 0;
    while (total < max_bytes) {
        long want = max_bytes - total;
        if (want > (long)sizeof(inbuf)) want = (long)sizeof(inbuf);
        long r = S(read, fd, inbuf, (usize)want);
        if (r <= 0) break;
        total += r;
        long op = 0;
        for (long i = 0; i < r; i += 3) {
            u32 v = ((u32)inbuf[i] << 16) |
                    ((i + 1 < r ? (u32)inbuf[i + 1] : 0u) << 8) |
                    (i + 2 < r ? (u32)inbuf[i + 2] : 0u);
            outbuf[op++] = b64[(v >> 18) & 63u];
            outbuf[op++] = b64[(v >> 12) & 63u];
            outbuf[op++] = (i + 1 < r) ? b64[(v >> 6) & 63u] : '=';
            outbuf[op++] = (i + 2 < r) ? b64[v & 63u] : '=';
            if (op >= 76) {
                outbuf[op++] = '\n';
                (void)wr(pfd, outbuf, (usize)op);
                op = 0;
            }
        }
        if (op > 0) {
            outbuf[op++] = '\n';
            (void)wr(pfd, outbuf, (usize)op);
        }
    }
    const char *ftr = "===HOA_V6B_FILE_B64_END===\n";
    (void)wr(pfd, ftr, slen(ftr));
    close_fd((int)fd);
}

static void v6_dump_ui_diagnostics_to_hvc1(void)
{
    long pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    if (pfd < 0) return;
    const char *hdr = "\n===HOA_V6_DIAG_BEGIN===\n";
    (void)wr((int)pfd, hdr, slen(hdr));

    /* 1. List installed bundle directories & /data/log/hilog files */
    v6_list_dir_to_fd("/data/app/el1/bundle/public", (int)pfd);
    v6_list_dir_to_fd("/data/app/el2/100/base", (int)pfd);
    v6_list_dir_to_fd("/data/log/hilog", (int)pfd);

    /* 2. Stream compressed hilog .gz files (and small non-dict logs) from /data/log/hilog
     *    over hvc1 in base64 so host can decompress and inspect exact BMS/AMS/SceneBoard logs! */
    long gz_total = 0;
    long dfd = S4(openat, -100, "/data/log/hilog", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n && gz_total < 1536 * 1024) {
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

    const char *ftr = "\n===HOA_V6_DIAG_END===\n";
    (void)wr((int)pfd, ftr, slen(ftr));
    close_fd((int)pfd);

    Line dl = {{0}, 0};
    ls(&dl, "ADR001V6_PROBE_DIAG hilog_gz_bytes="); li(&dl, gz_total);
    send_line(&dl);
    (void)v6_run_cmd_to_fd;
}

static void v6_stream_latest_frame_to_hvc1(void)
{
    const char *fpath = "/data/vendor/display/hoa_v6_latest.bgra";
    long ffd = S4(openat, -100, fpath, O_RDONLY | O_CLOEXEC, 0);
    int exists = 0;
    u32 fw = 0, fh = 0, fseq = 0;
    long fsize = 0;
    if (ffd >= 0) {
        struct statx st;
        memset(&st, 0, sizeof(st));
        if (statx_path(fpath, &st, 1) == 0) fsize = (long)st.stx_size;
        u32 hdr[4] = {0, 0, 0, 0};
        if (S(read, ffd, hdr, sizeof(hdr)) == (long)sizeof(hdr) && hdr[0] == 0x484F4135u) {
            exists = 1;
            fw = hdr[1];
            fh = hdr[2];
            fseq = hdr[3];
            long pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_CLOEXEC, 0);
            if (pfd >= 0) {
                v5b_stream_bgra_b64_fd((int)ffd, (int)pfd, fw, fh, fseq, "HOA_V6_LATEST_B64");
                close_fd((int)pfd);
            }
        }
        close_fd((int)ffd);
    }
    Line fl = {{0}, 0};
    ls(&fl, "ADR001V6_PROBE_LATEST_FRAME exists="); li(&fl, exists);
    ls(&fl, " w="); lu(&fl, fw);
    ls(&fl, " h="); lu(&fl, fh);
    ls(&fl, " seq="); lu(&fl, fseq);
    ls(&fl, " bytes="); li(&fl, fsize);
    send_line(&fl);
}

#endif /* ADR001_V6_PROBE_H */
