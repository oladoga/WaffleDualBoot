/* ADR-001-V5b Display/HDF/render_service/SceneBoard post-boot probe extensions.
 * Reuses v4_probe.h & v5_probe.h cleanly and adds:
 *   - Targeted /proc scan for composer_host, allocator_host, render_service,
 *     bootanimation, hdf_devmgr, foundation, appspawn, com.ohos.sceneboard
 *   - Direct Binder SA lookup for SA 10 (render_service), SA 4606 (WMS),
 *     SA 4607 (DisplayManagerService), SA 5100 (hdf_devmgr)
 *   - Reliable commercial hilog capture via logd (1036:1007, setgroups=0)
 *     using hilog -w start/refresh/stop + streaming matched lines to hvc1
 *   - Detection & streaming of non-black committed frame (/data/vendor/hoa_v5b_frame.bgra)
 */
#ifndef ADR001_V5B_PROBE_H
#define ADR001_V5B_PROBE_H

#ifndef __NR_setgroups
#define __NR_setgroups 159
#endif

static int v5b_run_hilog_logd(char *const argv[], int out_fd, long *out_bytes)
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
        /* Drop to logd (1036:1007) with cleared supplementary groups — verified in V1c! */
        (void)syscall6(__NR_setgroups, 0, 0, 0, 0, 0, 0);
        (void)syscall6(__NR_setresgid, 1007, 1007, 1007, 0, 0, 0);
        (void)syscall6(__NR_setresuid, 1036, 1036, 1036, 0, 0, 0);
        char *envp[] = {"PATH=/system/bin:/bin", "HOME=/", "TERM=linux", 0};
        syscall6(__NR_execve, (long)argv[0], (long)argv, (long)envp, 0, 0, 0);
        finish(127);
    }
    close_fd(sv[1]);
    u8 buf[4096];
    long total = 0;
    long start = now_ms();
    while (total < 512 * 1024 && now_ms() - start < 3500) {
        long pr = v4_ppoll(sv[0], 1, 250);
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
    if (out_bytes) *out_bytes = total;
    return (st >> 8) & 0xff;
}

static int v5b_substr(const char *hay, const char *needle)
{
    usize nl = slen(needle);
    if (nl == 0) return 1;
    for (const char *p = hay; *p; p++) {
        usize i = 0;
        while (i < nl && p[i] == needle[i]) i++;
        if (i == nl) return 1;
    }
    return 0;
}

static void v5b_scan_gfx_procs(int tick)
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

            char path[64], comm[64], cmdline[160];
            char *q = path;
            const char *s1 = "/proc/"; while (*s1) *q++ = *s1++;
            const char *nm = name; while (*nm) *q++ = *nm++;
            const char *s2 = "/comm"; while (*s2) *q++ = *s2++;
            *q = 0;
            int cn = cat_file(path, comm, sizeof(comm) - 1);
            if (cn <= 0) continue;
            v4_trim(comm, cn);

            q = path;
            s1 = "/proc/"; while (*s1) *q++ = *s1++;
            nm = name; while (*nm) *q++ = *nm++;
            const char *s3 = "/cmdline"; while (*s3) *q++ = *s3++;
            *q = 0;
            int cln = cat_file(path, cmdline, sizeof(cmdline) - 1);
            if (cln > 0) {
                for (int i = 0; i < cln; i++) if (cmdline[i] == 0) cmdline[i] = ' ';
                cmdline[cln] = 0;
                v4_trim(cmdline, cln);
            } else {
                cmdline[0] = 0;
            }

            int hit = v5b_substr(comm, "composer") || v5b_substr(comm, "allocator") ||
                      v5b_substr(comm, "render_service") || v5b_substr(comm, "bootanim") ||
                      v5b_substr(comm, "hdf_dev") || v5b_substr(comm, "sceneboard") ||
                      v5b_substr(cmdline, "composer_host") || v5b_substr(cmdline, "allocator_host") ||
                      v5b_substr(cmdline, "sceneboard") || v5b_substr(cmdline, "bootanimation");
            if (!hit) continue;

            q = path;
            s1 = "/proc/"; while (*s1) *q++ = *s1++;
            nm = name; while (*nm) *q++ = *nm++;
            const char *s4 = "/status"; while (*s4) *q++ = *s4++;
            *q = 0;
            char sbuf[2048];
            int sn = cat_file(path, sbuf, sizeof(sbuf) - 1);
            long uid = -1, gid = -1, rss = 0, thr = 0;
            if (sn > 0) {
                sbuf[sn] = 0;
                v4_status_field(sbuf, "Uid:", &uid);
                v4_status_field(sbuf, "Gid:", &gid);
                v4_status_field(sbuf, "VmRSS:", &rss);
                v4_status_field(sbuf, "Threads:", &thr);
            }
            const char *tag = comm;
            if (v5b_substr(cmdline, "composer_host")) tag = "composer_host";
            else if (v5b_substr(cmdline, "allocator_host")) tag = "allocator_host";
            else if (v5b_substr(cmdline, "sceneboard")) tag = "com.ohos.sceneboard";

            Line l = {{0}, 0};
            ls(&l, "ADR001V5B_PROBE_GFXPROC tick="); li(&l, tick);
            ls(&l, " pid="); ls(&l, name);
            ls(&l, " name="); ls(&l, tag);
            ls(&l, " comm="); ls(&l, comm);
            ls(&l, " uid="); li(&l, uid);
            ls(&l, " gid="); li(&l, gid);
            ls(&l, " rss_kb="); li(&l, rss);
            ls(&l, " threads="); li(&l, thr);
            send_line(&l);
        }
    }
    close_fd((int)dfd);
}

static void v5b_query_display_sas(int tick, int bfd)
{
    /* Query + live PING & INTERFACE_TRANSACTION for SA 10 (render_service),
     * SA 4606 (WMS), SA 4607 (DisplayMgr), SA 5100 (hdf_devmgr). */
    static const struct { int id; const char *name; } sas[] = {
        { 10, "render_service" },
        { 4606, "wms" },
        { 4607, "dms" },
        { 5100, "hdf_devmgr" },
    };
    for (int i = 0; i < 4; i++) {
        u8 req[128];
        usize rlen = 0;
        v4_parcel_write_iface_token(req, &rlen, "ohos.samgr.accessToken");
        v4_put_u32(req, &rlen, (u32)sas[i].id);
        V4BinderReply rep;
        int rc = v4_binder_transact(bfd, 0U, V4_SAMGR_CHECK_SA_CODE, req, rlen, &rep);
        int ping_ok = 0;
        char iface_str[96];
        iface_str[0] = 0;
        if (rc == 0 && rep.has_handle) {
            V4BinderReply prep;
            if (v4_binder_transact(bfd, rep.handle, V4_PING_TRANSACTION, 0, 0, &prep) == 0 &&
                prep.data_size >= 4 && (int)v4_get_u32(prep.data, 0) == 0) {
                ping_ok = 1;
            }
            V4BinderReply irep;
            if (v4_binder_transact(bfd, rep.handle, V4_INTERFACE_TRANSACTION, 0, 0, &irep) == 0 &&
                irep.data_size >= 4) {
                usize ipos = 0;
                (void)v4_parcel_read_string16_ascii(irep.data, irep.data_size, &ipos,
                                                    iface_str, sizeof(iface_str));
            }
            v4_binder_cmd_handle(bfd, BC_RELEASE, rep.handle);
            v4_binder_cmd_handle(bfd, BC_DECREFS, rep.handle);
        }
        Line l = {{0}, 0};
        ls(&l, "ADR001V5B_PROBE_SA tick="); li(&l, tick);
        ls(&l, " said="); li(&l, sas[i].id);
        ls(&l, " name="); ls(&l, sas[i].name);
        ls(&l, " ok="); li(&l, rc == 0 ? 1 : 0);
        ls(&l, " found="); li(&l, (rc == 0 && rep.has_handle) ? 1 : 0);
        ls(&l, " ping_ok="); li(&l, ping_ok);
        if (iface_str[0]) { ls(&l, " iface="); ls(&l, iface_str); }
        send_line(&l);
    }
}

static void v5b_start_hilog_persist(void)
{
    /* Stop any default compressed persist task first so our uncompressed v5b_gfx
     * task captures the full in-memory ring buffer cleanly! */
    char *av_stop[] = {"/system/bin/hilog", "-w", "stop", 0};
    (void)v5b_run_hilog_logd(av_stop, -1, 0);
    delay_ms(50);
#ifdef HOA_V6_BUILD
    char *av[] = {"/system/bin/hilog", "-w", "start", "-m", "none", "-f", "v5b_gfx", "-l", "2M", "-n", "1", 0};
#else
    char *av[] = {"/system/bin/hilog", "-w", "start", "-m", "none", "-f", "v5b_gfx", "-l", "1M", "-n", "1", 0};
#endif
    long b = 0;
    int rc = v5b_run_hilog_logd(av, -1, &b);
    Line l = {{0}, 0};
    ls(&l, "ADR001V5B_PROBE_HILOG_START rc="); li(&l, rc);
    ls(&l, " out_bytes="); li(&l, b);
    send_line(&l);
}

static void v5b_run_param_get(int tick, const char *key)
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
    while (total < 240 && now_ms() - start < 6000) {
        long pr = v4_ppoll(sv[0], 1, 5000);
        if (pr <= 0) break;
        long r = S(read, sv[0], buf + total, (usize)(240 - total));
        if (r <= 0) break;
        total += (int)r;
    }
    close_fd(sv[0]);
    int st = 0;
    long wrc = 0;
    for (int i = 0; i < 150; i++) {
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
    int len = v4_trim(buf, total);
    for (int i = 0; i < len; i++) {
        if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == ' ') buf[i] = '_';
    }
    Line l = {{0}, 0};
    ls(&l, "ADR001V4_PROBE_PARAM tick="); li(&l, tick);
    ls(&l, " key="); ls(&l, key);
    ls(&l, " rc="); li(&l, exit_rc);
    ls(&l, " val="); ls(&l, buf);
    send_line(&l);
}

static void v5b_stream_bgra_b64_fd(int ffd, int pfd, u32 fw, u32 fh_px, u32 fseq, const char *tag)
{
    if (fw == 0 || fw > 1440 || fh_px == 0 || fh_px > 2560) return;
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    u32 row_bytes = fw * 4u;
    static u8 r0[1440 * 4];
    static u8 r1[1440 * 4];
    static u8 rgb[720 * 3];
    static char b64r[(720 * 3 + 2) / 3 * 4 + 4];
    Line fh = {{0}, 0};
    ls(&fh, "\n==="); ls(&fh, tag);
    ls(&fh, "_BEGIN w="); lu(&fh, fw / 2u);
    ls(&fh, " h="); lu(&fh, fh_px / 2u);
    ls(&fh, " seq="); lu(&fh, fseq);
    ls(&fh, "===\n");
    (void)wr(pfd, fh.b, (usize)fh.n);
    for (u32 y = 0; y + 1 < fh_px; y += 2u) {
        if (read_full(ffd, r0, row_bytes) != 0) break;
        if (read_full(ffd, r1, row_bytes) != 0) break;
        u32 ow = fw / 2u;
        for (u32 x = 0; x < ow; x++) {
            u32 o0 = (x * 2u) * 4u;
            u32 o1 = (x * 2u + 1u) * 4u;
            u32 b = (u32)r0[o0] + r0[o1] + r1[o0] + r1[o1];
            u32 g = (u32)r0[o0 + 1] + r0[o1 + 1] + r1[o0 + 1] + r1[o1 + 1];
            u32 r = (u32)r0[o0 + 2] + r0[o1 + 2] + r1[o0 + 2] + r1[o1 + 2];
            rgb[x * 3u + 0u] = (u8)(r >> 2);
            rgb[x * 3u + 1u] = (u8)(g >> 2);
            rgb[x * 3u + 2u] = (u8)(b >> 2);
        }
        u32 nbytes = ow * 3u;
        u32 op = 0;
        for (u32 i = 0; i < nbytes; i += 3u) {
            u32 v = ((u32)rgb[i] << 16) |
                    ((i + 1 < nbytes ? (u32)rgb[i + 1] : 0u) << 8) |
                    (i + 2 < nbytes ? (u32)rgb[i + 2] : 0u);
            b64r[op++] = b64[(v >> 18) & 63u];
            b64r[op++] = b64[(v >> 12) & 63u];
            b64r[op++] = (i + 1 < nbytes) ? b64[(v >> 6) & 63u] : '=';
            b64r[op++] = (i + 2 < nbytes) ? b64[v & 63u] : '=';
        }
        b64r[op++] = '\n';
        (void)wr(pfd, b64r, op);
    }
    Line ff = {{0}, 0};
    ls(&ff, "==="); ls(&ff, tag); ls(&ff, "_END===\n");
    (void)wr(pfd, ff.b, (usize)ff.n);
}

static void v5b_stream_frame_only_to_hvc1(void)
{
    long pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    if (pfd < 0) {
        (void)mknod_char("/dev/hvc1", 0600, 229, 1);
        pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    }
    if (pfd < 0) return;
    long ffd = S4(openat, -100, "/data/vendor/display/hoa_v5b_frame.bgra", O_RDONLY | O_CLOEXEC, 0);
    if (ffd >= 0) {
        u32 hdr[4] = {0, 0, 0, 0};
        if (S(read, ffd, hdr, sizeof(hdr)) == (long)sizeof(hdr) && hdr[0] == 0x484F4135u) {
            v5b_stream_bgra_b64_fd((int)ffd, (int)pfd, hdr[1], hdr[2], hdr[3], "HOA_V5B_FRAME_B64");
        }
        close_fd((int)ffd);
    }
    close_fd((int)pfd);
}

static void v5b_emit_composer_stats(int tick)
{
    char buf[256];
    int n = cat_file("/data/vendor/display/hoa_v5b_stats.txt", buf, sizeof(buf) - 1);
    Line l = {{0}, 0};
    ls(&l, "ADR001V5B_PROBE_CMPSTATS tick="); li(&l, tick);
    if (n > 0) {
        v4_trim(buf, n);
        ls(&l, " ok=1 "); ls(&l, buf);
    } else {
        ls(&l, " ok=0");
    }
    send_line(&l);
}

static void v5b_dump_cppcrash_to_hvc1(int pfd)
{
    const char *hdr = "\n===HOA_V5B_CPPCRASH_BEGIN===\n";
    (void)wr(pfd, hdr, slen(hdr));
    long dfd = S4(openat, -100, "/data/log/faultlog/temp", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    int cfiles = 0;
    long cbytes = 0;
    if (dfd >= 0) {
        u8 dbuf[4096];
        for (;;) {
            long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n && cbytes < 256 * 1024) {
                u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                const char *name = (const char *)(dbuf + pos + 19);
                pos += reclen;
                if (seq(name, ".") == 0 || seq(name, "..") == 0) continue;
                cfiles++;
                char fh[192];
                char *q = fh;
                const char *s0 = "\n--- CRASH_FILE: "; while (*s0) *q++ = *s0++;
                const char *nm = name; while (*nm && (q - fh) < 170) *q++ = *nm++;
                const char *s1 = " ---\n"; while (*s1) *q++ = *s1++;
                *q = 0;
                (void)wr(pfd, fh, slen(fh));
                char fp[192];
                q = fp;
                const char *pr = "/data/log/faultlog/temp/"; while (*pr) *q++ = *pr++;
                nm = name; while (*nm && (q - fp) < 185) *q++ = *nm++;
                *q = 0;
                long ffd = S4(openat, -100, fp, O_RDONLY | O_CLOEXEC, 0);
                if (ffd < 0) continue;
                u8 rbuf[4096];
                long per_file = 0;
                while (per_file < 32 * 1024 && cbytes < 256 * 1024) {
                    long rr = S(read, ffd, rbuf, sizeof(rbuf));
                    if (rr <= 0) break;
                    (void)wr(pfd, rbuf, (usize)rr);
                    per_file += rr;
                    cbytes += rr;
                }
                close_fd((int)ffd);
            }
        }
        close_fd((int)dfd);
    }
    const char *ftr = "\n===HOA_V5B_CPPCRASH_END===\n";
    (void)wr(pfd, ftr, slen(ftr));
    Line cl = {{0}, 0};
    ls(&cl, "ADR001V5B_PROBE_CPPCRASH files="); li(&cl, cfiles);
    ls(&cl, " bytes="); li(&cl, cbytes);
    send_line(&cl);
}

static void v5b_dump_hilog_and_frame_to_hvc1(void)
{
    char *av_ref[] = {"/system/bin/hilog", "-w", "refresh", 0};
    char *av_stop[] = {"/system/bin/hilog", "-w", "stop", 0};
    (void)v5b_run_hilog_logd(av_ref, -1, 0);
    delay_ms(100);
    (void)v5b_run_hilog_logd(av_stop, -1, 0);
    delay_ms(150);

    long pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    if (pfd < 0) {
        (void)mknod_char("/dev/hvc1", 0600, 229, 1);
        pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    }
    long hilog_x_bytes = 0;
    long persist_bytes = 0;
    int files_seen = 0;
    long dir_total_bytes = 0;
    int frame_exists = 0;
    u32 frame_w = 0, frame_h = 0, frame_seq = 0;
    long frame_size = 0;

    if (pfd >= 0) {
        const char *hdr2 = "\n===HOA_V5B_HILOG_PERSIST_BEGIN===\n";
        (void)wr((int)pfd, hdr2, slen(hdr2));
        long dfd = S4(openat, -100, "/data/log/hilog", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (dfd >= 0) {
            u8 dbuf[4096];
            for (;;) {
                long n = syscall6(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
                if (n <= 0) break;
                long pos = 0;
                while (pos < n && persist_bytes < 768 * 1024) {
                    u16 reclen = (u16)(dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
                    const char *name = (const char *)(dbuf + pos + 19);
                    pos += reclen;
                    if (seq(name, ".") == 0 || seq(name, "..") == 0) continue;
                    files_seen++;
                    /* Skip .gz compressed files; scan all uncompressed files (e.g. v5b_gfx.*) */
                    usize nl = slen(name);
                    if (nl >= 3 && name[nl - 3] == '.' && name[nl - 2] == 'g' && name[nl - 1] == 'z')
                        continue;
                    char fp[160];
                    char *q = fp;
                    const char *pr = "/data/log/hilog/"; while (*pr) *q++ = *pr++;
                    const char *nm = name; while (*nm && (q - fp) < 155) *q++ = *nm++;
                    *q = 0;
                    long ffd = S4(openat, -100, fp, O_RDONLY | O_CLOEXEC, 0);
                    if (ffd < 0) continue;
                    char linebuf[512];
                    int llen = 0;
                    u8 rbuf[4096];
                    for (;;) {
                        long rr = S(read, ffd, rbuf, sizeof(rbuf));
                        if (rr <= 0) break;
                        dir_total_bytes += rr;
                        for (long i = 0; i < rr; i++) {
                            char ch = (char)rbuf[i];
                            if (ch == '\n' || llen >= (int)sizeof(linebuf) - 2) {
                                linebuf[llen] = '\n';
                                linebuf[llen + 1] = 0;
                                if (v5b_substr(linebuf, "HOA_V5B") ||
                                    v5b_substr(linebuf, "HOA_V5C") ||
                                    v5b_substr(linebuf, "softpipe") ||
                                    v5b_substr(linebuf, "composer") ||
                                    v5b_substr(linebuf, "Composer") ||
                                    v5b_substr(linebuf, "allocator") ||
                                    v5b_substr(linebuf, "Allocator") ||
                                    v5b_substr(linebuf, "render_service") ||
                                    v5b_substr(linebuf, "Rosen") ||
                                    v5b_substr(linebuf, "BootAnim") ||
                                    v5b_substr(linebuf, "bootanim") ||
                                    v5b_substr(linebuf, "EGL") ||
                                    v5b_substr(linebuf, "GLES") ||
                                    v5b_substr(linebuf, "Vulkan") ||
                                    v5b_substr(linebuf, "vulkan") ||
                                    v5b_substr(linebuf, "DDGR") ||
                                    v5b_substr(linebuf, "hvgr") ||
                                    v5b_substr(linebuf, "WMS") ||
                                    v5b_substr(linebuf, "SceneBoard") ||
                                    v5b_substr(linebuf, "hdf_dev") ||
                                    v5b_substr(linebuf, "HDF") ||
                                    v5b_substr(linebuf, "Display") ||
                                    v5b_substr(linebuf, "VDI") ||
                                    v5b_substr(linebuf, "vdi")
#ifdef HOA_V6_BUILD
                                    || v5b_substr(linebuf, "ScreenSession")
                                    || v5b_substr(linebuf, "Window")
                                    || v5b_substr(linebuf, "Ability")
                                    || v5b_substr(linebuf, "AppSpawn")
                                    || v5b_substr(linebuf, "BundleMgr")
                                    || v5b_substr(linebuf, "MMI")
                                    || v5b_substr(linebuf, "Input")
                                    || v5b_substr(linebuf, "Launcher")
                                    || v5b_substr(linebuf, "LockScreen")
                                    || v5b_substr(linebuf, "StartupGuide")
                                    || v5b_substr(linebuf, "OOBE")
                                    || v5b_substr(linebuf, "ArkUI")
#endif
                                    ) {
                                    if (persist_bytes < 768 * 1024) {
                                        (void)wr((int)pfd, linebuf, (usize)(llen + 1));
                                        persist_bytes += (llen + 1);
                                    }
                                }
                                llen = 0;
                            } else {
                                linebuf[llen++] = ch;
                            }
                        }
                    }
                    close_fd((int)ffd);
                }
            }
            close_fd((int)dfd);
        }
        const char *ftr2 = "\n===HOA_V5B_HILOG_PERSIST_END===\n";
        (void)wr((int)pfd, ftr2, slen(ftr2));
        v5b_dump_cppcrash_to_hvc1((int)pfd);

        /* Check if composer_host saved a live committed frame in /data/vendor/display/,
         * falling back to /data/vendor/ or direct /dev/graphics/fb0 scanout readback! */
        const char *fpath = "/data/vendor/display/hoa_v5b_frame.bgra";
        long ffd = S4(openat, -100, fpath, O_RDONLY | O_CLOEXEC, 0);
        if (ffd < 0) {
            fpath = "/data/vendor/hoa_v5b_frame.bgra";
            ffd = S4(openat, -100, fpath, O_RDONLY | O_CLOEXEC, 0);
        }
        int is_raw_fb0 = 0;
        if (ffd < 0) {
            fpath = "/dev/graphics/fb0";
            ffd = S4(openat, -100, fpath, O_RDONLY | O_CLOEXEC, 0);
            if (ffd >= 0) is_raw_fb0 = 1;
        }
        if (ffd >= 0) {
            struct statx st;
            memset(&st, 0, sizeof(st));
            if (statx_path(fpath, &st, 1) == 0) {
                frame_size = (long)st.stx_size;
            }
            int valid_hdr = 0;
            if (is_raw_fb0) {
                frame_exists = 1;
                frame_w = 720;
                frame_h = 1280;
                frame_seq = 0;
                frame_size = 720L * 1280L * 4L;
                valid_hdr = 1;
            } else {
                u32 hdr[4] = {0, 0, 0, 0};
                if (S(read, ffd, hdr, sizeof(hdr)) == (long)sizeof(hdr) && hdr[0] == 0x484F4135u) {
                    frame_exists = 1;
                    frame_w = hdr[1];
                    frame_h = hdr[2];
                    frame_seq = hdr[3];
                    valid_hdr = 1;
                }
            }
            if (valid_hdr) {
                v5b_stream_bgra_b64_fd((int)ffd, (int)pfd, frame_w, frame_h, frame_seq,
                                       "HOA_V5B_FRAME_B64");
            }
            close_fd((int)ffd);
        }
        close_fd((int)pfd);
    }

    Line hl = {{0}, 0};
    ls(&hl, "ADR001V5B_PROBE_HILOG ok="); li(&hl, (hilog_x_bytes > 200 || persist_bytes > 200) ? 1 : 0);
    ls(&hl, " x_bytes="); li(&hl, hilog_x_bytes);
    ls(&hl, " persist_bytes="); li(&hl, persist_bytes);
    ls(&hl, " files="); li(&hl, files_seen);
    ls(&hl, " raw_bytes="); li(&hl, dir_total_bytes);
    send_line(&hl);

    Line fl = {{0}, 0};
    ls(&fl, "ADR001V5B_PROBE_FRAME exists="); li(&fl, frame_exists);
    ls(&fl, " w="); lu(&fl, frame_w);
    ls(&fl, " h="); lu(&fl, frame_h);
    ls(&fl, " seq="); lu(&fl, frame_seq);
    ls(&fl, " bytes="); li(&fl, frame_size);
    send_line(&fl);
}

#endif /* ADR001_V5B_PROBE_H */
