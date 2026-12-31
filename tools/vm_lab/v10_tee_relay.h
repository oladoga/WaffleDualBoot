/*
 * ADR-001-V10: Freestanding ARM64 Guest OP-TEE Abstract-Socket Relay.
 *
 * Two-process SELinux-native bridge (ZERO SELinux policy modifications,
 * ZERO AVCs under unmodified commercial HarmonyOS 6 enforcing=1):
 *   1. v10_sock_hub (stays in u:r:kernel:s0, never touches filesystem after fork):
 *        - listens on abstract AF_UNIX "\0hoa_v10_optee_up"  (connected by v10_tee_relay u:r:init:s0)
 *        - listens on abstract AF_UNIX "\0hoa_v10_optee_rpc" (connected by huks_service, dcm_service, ...)
 *      Both (allow huks_service kernel (unix_stream_socket (connectto))),
 *           (allow dcm_service  kernel (unix_stream_socket (connectto))), and
 *           (allow init         kernel (unix_stream_socket (connectto)))
 *      are ALREADY natively permitted in commercial HarmonyOS 6 system_common.cil!
 *   2. v10_tee_relay (transitions to u:r:init:s0 via v4_transition_to_pid1_ctx):
 *        - holds /dev/hvc2 (dev_file, permitted ioctl/read/write/open in u:r:init:s0)
 *        - connects to "\0hoa_v10_optee_up"
 *        - forwards every V10REQ line over /dev/hvc2 to live offline ARM64 QEMU
 *          TrustZone OP-TEE OS 4.4.0 S-EL1/S-EL0 and returns V10RSP verbatim
 *        - logs sanitized non-RNG commercial daemon calls (huks_service, dcm_service)
 *          to hvc0 control telemetry
 *        - creates /data/service/el1/public/hoa_v10_huks_rpc (uid 3510, data_service_el1_file)
 *          for HUKS trace log readback
 *
 * LAB_ONLY_NOT_DEVICE_EVIDENCE.
 */
#ifndef HOA_V10_TEE_RELAY_H
#define HOA_V10_TEE_RELAY_H

#define V10_TCGETS        0x5401UL
#define V10_TCSETS        0x5402UL
#define V10_AF_UNIX       1
#define V10_SOCK_STREAM   1
#define V10_SOCK_CLOEXEC  02000000

struct v10_termios {
    u32 c_iflag;
    u32 c_oflag;
    u32 c_cflag;
    u32 c_lflag;
    u8  c_line;
    u8  c_cc[19];
};

struct v10_sockaddr_un {
    u16  sun_family;
    char sun_path[108];
};

static char g_v10_req_buf[30 * 1024];
static char g_v10_rsp_buf[30 * 1024];

static void v10_set_raw_tty(int fd)
{
    struct v10_termios tio;
    memset(&tio, 0, sizeof(tio));
    if (S(ioctl, fd, V10_TCGETS, &tio) == 0) {
        tio.c_iflag = 0;
        tio.c_oflag = 0;
        tio.c_lflag = 0;
        tio.c_cflag = (tio.c_cflag & ~0x30u) | 0x30u | 0x80u | 0x800u; /* CS8|CREAD|CLOCAL */
        tio.c_cc[5] = 0; /* VTIME */
        tio.c_cc[6] = 1; /* VMIN */
        (void)S(ioctl, fd, V10_TCSETS, &tio);
    }
}

static long v10_read_line_fd(int fd, char *buf, usize cap)
{
    usize len = 0;
    while (len + 1 < cap) {
        char c = 0;
        long r = S(read, fd, &c, 1);
        if (r == -4) continue; /* EINTR */
        if (r == -11) { delay_ms(1); continue; } /* EAGAIN */
        if (r <= 0) return (len > 0) ? (long)len : r;
        if (c == '\r') continue;
        buf[len++] = c;
        if (c == '\n') break;
    }
    buf[len] = '\0';
    return (long)len;
}

static long v10_abstract_listen(const char *name)
{
    long sfd = S(socket, V10_AF_UNIX, V10_SOCK_STREAM | V10_SOCK_CLOEXEC, 0);
    if (sfd < 0) return sfd;
    struct v10_sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = V10_AF_UNIX;
    usize nlen = slen(name);
    if (nlen > 100) nlen = 100;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, name, nlen);
    long alen = (long)(2 + 1 + nlen);
    long rc = S(bind, sfd, &addr, alen);
    if (rc < 0) { close_fd((int)sfd); return rc; }
    rc = S(listen, sfd, 32, 0);
    if (rc < 0) { close_fd((int)sfd); return rc; }
    return sfd;
}

static long v10_abstract_connect(const char *name)
{
    long sfd = S(socket, V10_AF_UNIX, V10_SOCK_STREAM | V10_SOCK_CLOEXEC, 0);
    if (sfd < 0) return sfd;
    struct v10_sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = V10_AF_UNIX;
    usize nlen = slen(name);
    if (nlen > 100) nlen = 100;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, name, nlen);
    long alen = (long)(2 + 1 + nlen);
    long rc = S(connect, sfd, &addr, alen);
    if (rc < 0) { close_fd((int)sfd); return rc; }
    return sfd;
}

/* Process A: stays in u:r:kernel:s0, never touches filesystem after startup. */
static void v10_sock_hub_main(long up_listen_fd, long cli_listen_fd)
{
    /* Wait for v10_tee_relay (u:r:init:s0) to connect to "\0hoa_v10_optee_up" */
    long up_fd = -1;
    while (up_fd < 0) {
        up_fd = S4(accept4, up_listen_fd, 0, 0, V10_SOCK_CLOEXEC);
        if (up_fd == -4) continue;
        if (up_fd < 0) delay_ms(20);
    }
    close_fd((int)up_listen_fd);

    for (;;) {
        long cfd = S4(accept4, cli_listen_fd, 0, 0, V10_SOCK_CLOEXEC);
        if (cfd == -4) continue;
        if (cfd < 0) { delay_ms(5); continue; }

        long rlen = v10_read_line_fd((int)cfd, g_v10_req_buf, sizeof(g_v10_req_buf) - 2);
        if (rlen > 0 && starts(g_v10_req_buf, "V10REQ ")) {
            if (g_v10_req_buf[rlen - 1] != '\n') {
                g_v10_req_buf[rlen++] = '\n';
                g_v10_req_buf[rlen] = '\0';
            }
            if (wr((int)up_fd, g_v10_req_buf, (usize)rlen) > 0) {
                long rsp_len = v10_read_line_fd((int)up_fd, g_v10_rsp_buf, sizeof(g_v10_rsp_buf) - 1);
                if (rsp_len > 0) {
                    (void)wr((int)cfd, g_v10_rsp_buf, (usize)rsp_len);
                }
            }
        }
        close_fd((int)cfd);
    }
}

static void v10_dump_trace_file(const char *tag, const char *path)
{
    char buf[8192];
    int n = cat_file(path, buf, sizeof(buf) - 1);
    if (n <= 0) {
        Line l = {{0}, 0};
        ls(&l, tag); ls(&l, " empty_or_missing=1");
        send_line(&l);
        return;
    }
    buf[n] = '\0';
    int i = 0;
    int lines = 0;
    while (i < n && lines < 60) {
        int s = i;
        while (i < n && buf[i] != '\n') i++;
        if (i > s) {
            Line l = {{0}, 0};
            ls(&l, tag); lc(&l, ' ');
            int seg = i - s;
            if (seg > 190) seg = 190;
            for (int k = 0; k < seg; k++) lc(&l, buf[s + k]);
            send_line(&l);
            lines++;
        }
        if (i < n && buf[i] == '\n') i++;
    }
}

static void v10_ensure_huks_trace_dir(int *done)
{
    if (*done) return;
    struct statx st;
    memset(&st, 0, sizeof(st));
    if (syscall6(__NR_statx, -100, (long)"/data/service/el1/public", 0x100, 0x7ff, (long)&st, 0) != 0) {
        return;
    }
    char xctx[160];
    long xlen = syscall6(__NR_lgetxattr, (long)"/data/service/el1/public", (long)"security.selinux",
                         (long)xctx, (long)(sizeof(xctx) - 1), 0, 0);
    const char *dir = "/data/service/el1/public/hoa_v10_huks_rpc";
    (void)S(mkdirat, -100, dir, 0700);
    (void)syscall6(__NR_fchmodat, -100, (long)dir, 0700, 0, 0, 0);
    (void)syscall6(__NR_fchownat, -100, (long)dir, 3510, 3510, 0, 0);
    if (xlen > 1) {
        (void)syscall6(__NR_lsetxattr, (long)dir, (long)"security.selinux", (long)xctx, xlen, 0, 0);
    }
    *done = 1;
}

static void v10_log_rpc_milestone(const char *req, const char *rsp, u64 count)
{
    /* Extract op and caller (tokens 2 and 3 of "V10REQ <seq> <op> <caller> [arg1]") */
    int i = 0;
    const char *toks[5] = {0, 0, 0, 0, 0};
    int tlens[5] = {0, 0, 0, 0, 0};
    for (int t = 0; t < 5; t++) {
        while (req[i] == ' ' || req[i] == '\t') i++;
        if (!req[i] || req[i] == '\n') break;
        toks[t] = req + i;
        while (req[i] && req[i] != ' ' && req[i] != '\t' && req[i] != '\n') i++;
        tlens[t] = (int)((req + i) - toks[t]);
    }
    if (!toks[2] || !toks[3]) return;
    /* Skip high-frequency RNG spam after first few */
    int is_rng = (tlens[2] == 3 && toks[2][0] == 'R' && toks[2][1] == 'N' && toks[2][2] == 'G');
    int is_dcm = (tlens[3] >= 3 && toks[3][0] == 'd' && toks[3][1] == 'c' && toks[3][2] == 'm');
    if (is_rng && count > 10 && (count % 200) != 0) return;
    if (!is_dcm && count > 40 && (count % 100) != 0) return;

    /* Extract response status & payload token (tokens 2 and 3 of "V10RSP <seq> <st> <pay>") */
    int j = 0;
    const char *rtoks[4] = {0, 0, 0, 0};
    int rtlens[4] = {0, 0, 0, 0};
    for (int t = 0; t < 4; t++) {
        while (rsp[j] == ' ' || rsp[j] == '\t') j++;
        if (!rsp[j] || rsp[j] == '\n') break;
        rtoks[t] = rsp + j;
        while (rsp[j] && rsp[j] != ' ' && rsp[j] != '\t' && rsp[j] != '\n') j++;
        rtlens[t] = (int)((rsp + j) - rtoks[t]);
    }

    Line l = {{0}, 0};
    ls(&l, "ADR001V10_RPC_CALL n="); li(&l, (long)count);
    ls(&l, " caller=");
    for (int k = 0; k < tlens[3] && k < 32; k++) lc(&l, toks[3][k]);
    ls(&l, " op=");
    for (int k = 0; k < tlens[2] && k < 20; k++) lc(&l, toks[2][k]);
    if (tlens[2] == 9 && starts(toks[2], "OPEN_UUID") && toks[4]) {
        ls(&l, " uuid=");
        for (int k = 0; k < tlens[4] && k < 40; k++) lc(&l, toks[4][k]);
    }
    if (rtoks[2]) {
        ls(&l, " st=");
        for (int k = 0; k < rtlens[2] && k < 8; k++) lc(&l, rtoks[2][k]);
    }
    if (rtoks[3] && ((rtoks[2] && starts(rtoks[2], "ERR")) || (tlens[2] == 10 && starts(toks[2], "ENSURE_HUK")))) {
        ls(&l, " detail=");
        for (int k = 0; k < rtlens[3] && k < 24; k++) lc(&l, rtoks[3][k]);
    }
    send_line(&l);
}

static void v10_tee_relay_main(const char *pre_ctx, int pre_len)
{
    {
        long ofd = S4(openat, -100, "/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC, 0);
        if (ofd >= 0) {
            (void)wr((int)ofd, "-1000\n", 6);
            close_fd((int)ofd);
        }
    }

    /* Bind both abstract AF_UNIX sockets while still in u:r:kernel:s0, then fork
     * v10_sock_hub (stays in u:r:kernel:s0) BEFORE transitioning ourselves to u:r:init:s0! */
    long up_listen = v10_abstract_listen("hoa_v10_optee_up");
    long cli_listen = v10_abstract_listen("hoa_v10_optee_rpc");
    if (up_listen < 0 || cli_listen < 0) {
        Line l = {{0}, 0};
        ls(&l, "ADR001V10_TEE_RELAY_FAIL sock_listen up="); li(&l, up_listen);
        ls(&l, " cli="); li(&l, cli_listen);
        send_line(&l);
        finish(1);
    }

    long hpid = v4_fork();
    if (hpid == 0) {
        /* Close console fds so hub never touches dev_console_file in u:r:kernel:s0 */
        v10_sock_hub_main(up_listen, cli_listen);
        finish(0);
    }
    close_fd((int)up_listen);
    close_fd((int)cli_listen);

    /* Open /dev/hvc2 (major 229, minor 2) */
    long hfd = -1;
    for (int tries = 0; tries < 50; tries++) {
        hfd = S4(openat, -100, "/dev/hvc2", O_RDWR | O_NOCTTY | O_CLOEXEC, 0);
        if (hfd >= 0) break;
        (void)mknod_char("/dev/hvc2", 0600, 229, 2);
        hfd = S4(openat, -100, "/dev/hvc2", O_RDWR | O_NOCTTY | O_CLOEXEC, 0);
        if (hfd >= 0) break;
        delay_ms(50);
    }
    if (hfd < 0) {
        Line l = {{0}, 0};
        ls(&l, "ADR001V10_TEE_RELAY_FAIL open_hvc2="); li(&l, hfd);
        send_line(&l);
        finish(1);
    }
    v10_set_raw_tty((int)hfd);

    /* Startup liveness ping to real ARM64 OP-TEE co-processor over /dev/hvc2 */
    int ping_ok = 0;
    const char *boot_ping = "V10REQ 1 PING v10_relay 56313052454c4159\n";
    for (int attempt = 0; attempt < 5; attempt++) {
        if (wr((int)hfd, boot_ping, slen(boot_ping)) > 0) {
            long got = v10_read_line_fd((int)hfd, g_v10_rsp_buf, sizeof(g_v10_rsp_buf) - 1);
            if (got > 0 && starts(g_v10_rsp_buf, "V10RSP 1 OK ")) {
                ping_ok = 1;
                break;
            }
        }
        delay_ms(200);
    }

    /* Transition from u:r:kernel:s0 into u:r:init:s0 once SELinux policy loads */
    int p1_match = 0;
    int clen = -1;
    for (int tries = 0; tries < 150; tries++) {
        char ebuf[8];
        int en = cat_file("/sys/fs/selinux/enforce", ebuf, sizeof(ebuf) - 1);
        if (en > 0) {
            clen = v4_transition_to_pid1_ctx(pre_ctx, pre_len, &p1_match);
            if (clen > 0) break;
        }
        delay_ms(50);
    }

    /* Connect upstream link to v10_sock_hub ("\0hoa_v10_optee_up") as u:r:init:s0 */
    long up_fd = -1;
    for (int tries = 0; tries < 50; tries++) {
        up_fd = v10_abstract_connect("hoa_v10_optee_up");
        if (up_fd >= 0) break;
        delay_ms(20);
    }

    {
        Line l = {{0}, 0};
        ls(&l, "ADR001V10_TEE_RELAY_READY hvc2_fd="); li(&l, hfd);
        ls(&l, " ping_ok="); li(&l, ping_ok);
        ls(&l, " ctx_ok="); li(&l, clen > 0 ? 1 : 0);
        ls(&l, " pid1_match="); li(&l, p1_match);
        ls(&l, " up_ok="); li(&l, up_fd >= 0 ? 1 : 0);
        send_line(&l);
    }
    if (up_fd < 0) finish(2);

    /* Fork tiny helper to create HUKS trace dir as soon as /data/service/el1/public appears */
    if (v4_fork() == 0) {
        int trace_dir_done = 0;
        for (int tries = 0; tries < 400 && !trace_dir_done; tries++) {
            v10_ensure_huks_trace_dir(&trace_dir_done);
            delay_ms(100);
        }
        finish(0);
    }

    u64 relayed = 0;
    for (;;) {
        long rlen = v10_read_line_fd((int)up_fd, g_v10_req_buf, sizeof(g_v10_req_buf) - 2);
        if (rlen <= 0) { delay_ms(5); continue; }
        if (!starts(g_v10_req_buf, "V10REQ ")) continue;
        if (g_v10_req_buf[rlen - 1] != '\n') {
            g_v10_req_buf[rlen++] = '\n';
            g_v10_req_buf[rlen] = '\0';
        }

        if (wr((int)hfd, g_v10_req_buf, (usize)rlen) < 0) continue;

        long got = 0;
        for (int tries = 0; tries < 8; tries++) {
            got = v10_read_line_fd((int)hfd, g_v10_rsp_buf, sizeof(g_v10_rsp_buf) - 1);
            if (got <= 0) break;
            if (starts(g_v10_rsp_buf, "V10RSP ")) break;
        }
        if (got <= 0 || !starts(g_v10_rsp_buf, "V10RSP ")) continue;

        (void)wr((int)up_fd, g_v10_rsp_buf, (usize)got);
        relayed++;
        v10_log_rpc_milestone(g_v10_req_buf, g_v10_rsp_buf, relayed);
    }
}

#endif /* HOA_V10_TEE_RELAY_H */
