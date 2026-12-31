// SPDX-License-Identifier: Apache-2.0
/*
 * hoa_debugd.c — Unkillable pre-chroot ARM64 remote debug daemon for
 * OnePlus 12 (SM8650 / waffle) unattended USB bring-up.
 *
 * Listens simultaneously on:
 *   1) TCP over macOS-native USB CDC-ECM/NCM Ethernet (default 172.16.42.1:5556)
 *   2) Serial TTY over macOS-native USB CDC-ACM (/dev/ttyGS0 -> /dev/cu.usbmodem*)
 *
 * Lives in the pre-chroot initramfs PID/mount namespace (outside OHOS SELinux
 * and chroot) with oom_score_adj=-1000, so even if OHOS /system/bin/init,
 * androidd, or render_service crashes or hangs, the Mac host retains full
 * live observability and clean remote reboot control (Android fallback or
 * Fastboot bootloader) without a single physical button press.
 *
 * Framed wire protocol (identical over TCP and USB serial):
 *   Client sends:  <CMD> [args...]\n
 *   Daemon replies:
 *     ===HOA_BEGIN cmd=<CMD>===
 *     <payload>
 *     ===HOA_END cmd=<CMD> rc=<N>===
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifndef LINUX_REBOOT_MAGIC1
#define LINUX_REBOOT_MAGIC1       0xfee1deadU
#define LINUX_REBOOT_MAGIC2       0x28121969U
#define LINUX_REBOOT_CMD_RESTART  0x01234567U
#define LINUX_REBOOT_CMD_RESTART2 0xA1B2C3D4U
#endif

#define MAX_CLIENTS 4
#define LINE_BUF_SZ 1024

typedef struct {
    int fd;
    int is_tty;
    char buf[LINE_BUF_SZ];
    size_t len;
} Client;

static volatile sig_atomic_t g_stop = 0;
static const char *g_run_dir = "/run/hoa_debug";
static int g_no_reboot = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static long mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void write_all(int fd, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(fd, p + done, n - done);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd = { .fd = fd, .events = POLLOUT };
                if (poll(&pfd, 1, 2000) <= 0)
                    return;
                continue;
            }
            return;
        }
        if (w == 0)
            return;
        done += (size_t)w;
    }
}

static void dprintf_fd(int fd, const char *fmt, ...)
{
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t sz = (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1;
        write_all(fd, tmp, sz);
    }
}

static int dump_file_fd(int out_fd, const char *path, size_t max_bytes)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    char buf[4096];
    size_t total = 0;
    while (total < max_bytes) {
        size_t chunk = max_bytes - total;
        if (chunk > sizeof(buf))
            chunk = sizeof(buf);
        ssize_t r = read(fd, buf, chunk);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0)
            break;
        write_all(out_fd, buf, (size_t)r);
        total += (size_t)r;
    }
    close(fd);
    return (int)total;
}

static void write_pmsg(const char *msg)
{
    int fd = open("/dev/pmsg0", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        (void)write(fd, msg, strlen(msg));
        close(fd);
    }
}

static void cmd_status(int fd)
{
    struct utsname u;
    memset(&u, 0, sizeof(u));
    (void)uname(&u);
    dprintf_fd(fd, "kernel=%s %s %s\n", u.sysname, u.release, u.machine);
    dprintf_fd(fd, "uptime_ms=%ld\n", mono_ms());
    dprintf_fd(fd, "pid=%d ppid=%d uid=%d\n", (int)getpid(), (int)getppid(), (int)getuid());

    char wsp[256];
    snprintf(wsp, sizeof(wsp), "%s/watchdog.status", g_run_dir);
    dprintf_fd(fd, "--- watchdog ---\n");
    if (dump_file_fd(fd, wsp, 512) < 0)
        dprintf_fd(fd, "watchdog=not_running\n");

    dprintf_fd(fd, "--- udc ---\n");
    DIR *d = opendir("/sys/class/udc");
    if (d) {
        struct dirent *de;
        int cnt = 0;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            dprintf_fd(fd, "udc=%s\n", de->d_name);
            cnt++;
        }
        closedir(d);
        if (!cnt) dprintf_fd(fd, "udc=none\n");
    } else {
        dprintf_fd(fd, "udc=unavailable\n");
    }

    dprintf_fd(fd, "--- root_stage ---\n");
    dprintf_fd(fd, "ohos_init_exists=%d\n", access("/root/system/bin/init", X_OK) == 0 ? 1 : 0);
    dprintf_fd(fd, "android_vendor_exists=%d\n", access("/root/android/vendor", F_OK) == 0 ? 1 : 0);
    dprintf_fd(fd, "kgsl_exists=%d\n", access("/dev/kgsl-3d0", F_OK) == 0 ? 1 : 0);
    dprintf_fd(fd, "dri_card0_exists=%d\n", access("/dev/dri/card0", F_OK) == 0 ? 1 : 0);
    dprintf_fd(fd, "pstore_exists=%d\n", access("/sys/fs/pstore", F_OK) == 0 ? 1 : 0);

    char blp[256];
    snprintf(blp, sizeof(blp), "%s/boot.log", g_run_dir);
    if (access(blp, R_OK) == 0) {
        dprintf_fd(fd, "--- boot_log ---\n");
        (void)dump_file_fd(fd, blp, 4096);
    }
}

static int cmd_dmesg(int fd, const char *arg)
{
    size_t want = 32768;
    if (arg && *arg) {
        long v = strtol(arg, NULL, 10);
        if (v >= 512 && v <= 524288)
            want = (size_t)v;
    }
    int ksz = klogctl(10 /* SYSLOG_ACTION_SIZE_BUFFER */, NULL, 0);
    if (ksz <= 0)
        ksz = 65536;
    if (ksz > 524288)
        ksz = 524288;
    char *buf = (char *)malloc((size_t)ksz + 1);
    if (!buf)
        return -ENOMEM;
    int got = klogctl(3 /* SYSLOG_ACTION_READ_ALL */, buf, ksz);
    if (got < 0) {
        int err = errno;
        free(buf);
        dprintf_fd(fd, "klogctl_error=%d (%s)\n", err, strerror(err));
        return err;
    }
    size_t off = ((size_t)got > want) ? ((size_t)got - want) : 0;
    write_all(fd, buf + off, (size_t)got - off);
    if (got > 0 && buf[got - 1] != '\n')
        write_all(fd, "\n", 1);
    free(buf);
    return 0;
}

static int cmd_pstore(int fd)
{
    DIR *d = opendir("/sys/fs/pstore");
    if (!d) {
        dprintf_fd(fd, "pstore_open_error=%d\n", errno);
        return errno;
    }
    struct dirent *de;
    int files = 0;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char fp[512];
        snprintf(fp, sizeof(fp), "/sys/fs/pstore/%s", de->d_name);
        dprintf_fd(fd, ">>> PSTORE %s <<<\n", de->d_name);
        (void)dump_file_fd(fd, fp, 32768);
        dprintf_fd(fd, "\n");
        files++;
    }
    closedir(d);
    if (!files)
        dprintf_fd(fd, "pstore_files=0\n");
    return 0;
}

static int cmd_ps(int fd)
{
    DIR *d = opendir("/proc");
    if (!d)
        return errno;
    dprintf_fd(fd, "PID\tPPID\tRSS_KB\tCOMM\tCMDLINE\n");
    struct dirent *de;
    int count = 0;
    while ((de = readdir(d)) != NULL && count < 400) {
        if (!isdigit((unsigned char)de->d_name[0]))
            continue;
        char stpath[300], cmpath[300], stbuf[1024], cmdbuf[256];
        snprintf(stpath, sizeof(stpath), "/proc/%s/status", de->d_name);
        snprintf(cmpath, sizeof(cmpath), "/proc/%s/cmdline", de->d_name);
        int sfd = open(stpath, O_RDONLY | O_CLOEXEC);
        if (sfd < 0) continue;
        ssize_t sn = read(sfd, stbuf, sizeof(stbuf) - 1);
        close(sfd);
        if (sn <= 0) continue;
        stbuf[sn] = '\0';

        char comm[64] = "?";
        long ppid = 0, rss = 0;
        char *line = stbuf;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            if (strncmp(line, "Name:\t", 6) == 0)
                snprintf(comm, sizeof(comm), "%.63s", line + 6);
            else if (strncmp(line, "PPid:\t", 6) == 0)
                ppid = strtol(line + 6, NULL, 10);
            else if (strncmp(line, "VmRSS:", 6) == 0)
                rss = strtol(line + 6, NULL, 10);
            line = nl ? nl + 1 : NULL;
        }

        cmdbuf[0] = '\0';
        int cfd = open(cmpath, O_RDONLY | O_CLOEXEC);
        if (cfd >= 0) {
            ssize_t cn = read(cfd, cmdbuf, sizeof(cmdbuf) - 1);
            close(cfd);
            if (cn > 0) {
                for (ssize_t i = 0; i < cn; i++) {
                    if (cmdbuf[i] == '\0') cmdbuf[i] = ' ';
                }
                while (cn > 0 && cmdbuf[cn - 1] == ' ') cn--;
                cmdbuf[cn] = '\0';
            }
        }
        dprintf_fd(fd, "%s\t%ld\t%ld\t%s\t%s\n",
                   de->d_name, ppid, rss, comm, cmdbuf[0] ? cmdbuf : "-");
        count++;
    }
    closedir(d);
    return 0;
}

static int cmd_hilog_tail(int fd)
{
    static const char *const dirs[] = {
        "/root/data/log/hilog",
        "/root/data/log/faultlog/faultlogger",
        "/data/log/hilog",
    };
    int found = 0;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        DIR *d = opendir(dirs[i]);
        if (!d) continue;
        dprintf_fd(fd, "--- DIR %s ---\n", dirs[i]);
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char fp[512];
            struct stat st;
            snprintf(fp, sizeof(fp), "%s/%s", dirs[i], de->d_name);
            long sz = (stat(fp, &st) == 0) ? (long)st.st_size : -1;
            dprintf_fd(fd, "%s\t%ld\n", de->d_name, sz);
            found++;
        }
        closedir(d);
    }
    if (!found)
        dprintf_fd(fd, "hilog_files=0\n");
    return 0;
}

static int cmd_exec(int fd, const char *cmdline)
{
    if (!cmdline || !*cmdline) {
        dprintf_fd(fd, "error=empty_cmd\n");
        return 2;
    }
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0)
        return errno;
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(pfd[0]);
        close(pfd[1]);
        return e;
    }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        dup2(pfd[1], 2);
        close(pfd[1]);
        int nul = open("/dev/null", O_RDONLY);
        if (nul >= 0) {
            dup2(nul, 0);
            if (nul > 2) close(nul);
        }
        execl("/bin/sh", "sh", "-c", cmdline, (char *)NULL);
        execl("/system/bin/sh", "sh", "-c", cmdline, (char *)NULL);
        _exit(127);
    }
    close(pfd[1]);
    long start = mono_ms();
    char buf[4096];
    size_t total = 0;
    const size_t cap = 65536;
    while (total < cap && mono_ms() - start < 15000) {
        struct pollfd pf = { .fd = pfd[0], .events = POLLIN };
        int pr = poll(&pf, 1, 250);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            int st = 0;
            if (waitpid(pid, &st, WNOHANG) == pid)
                break;
            continue;
        }
        ssize_t r = read(pfd[0], buf, sizeof(buf));
        if (r <= 0)
            break;
        write_all(fd, buf, (size_t)r);
        total += (size_t)r;
    }
    close(pfd[0]);
    int st = 0;
    int reaped = 0;
    for (int i = 0; i < 20; i++) {
        if (waitpid(pid, &st, WNOHANG) == pid) {
            reaped = 1;
            break;
        }
        usleep(50000);
    }
    if (!reaped) {
        kill(pid, SIGKILL);
        waitpid(pid, &st, 0);
        dprintf_fd(fd, "\n[hoa_debugd] EXEC_TIMEOUT\n");
        return 124;
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

static int cmd_heartbeat(int fd, const char *arg)
{
    char hp[256];
    snprintf(hp, sizeof(hp), "%s/heartbeat", g_run_dir);
    (void)mkdir(g_run_dir, 0755);
    int hfd = open(hp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (hfd < 0)
        return errno;
    long sec = 180;
    if (arg && *arg) {
        long v = strtol(arg, NULL, 10);
        if (v >= 1 && v <= 3600) sec = v;
    }
    char b[32];
    int n = snprintf(b, sizeof(b), "%ld\n", sec);
    (void)write(hfd, b, (size_t)n);
    close(hfd);
    dprintf_fd(fd, "heartbeat_extended_s=%ld\n", sec);
    return 0;
}

static int cmd_disarm(int fd)
{
    char dp[256];
    snprintf(dp, sizeof(dp), "%s/disarm", g_run_dir);
    (void)mkdir(g_run_dir, 0755);
    int dfd = open(dp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (dfd < 0)
        return errno;
    (void)write(dfd, "1\n", 2);
    close(dfd);
    dprintf_fd(fd, "watchdog_disarmed=1\n");
    return 0;
}

static int cmd_reboot(int fd, const char *target)
{
    char msg[128];
    snprintf(msg, sizeof(msg), "[hoa_debugd] REMOTE_REBOOT target=%s no_reboot=%d\n",
             target, g_no_reboot);
    write_pmsg(msg);
    dprintf_fd(fd, "reboot_target=%s dry_run=%d\n", target, g_no_reboot);
    if (g_no_reboot)
        return 0;

    dprintf_fd(fd, "===HOA_END cmd=REBOOT rc=0===\n");
    sync();
    usleep(150000);
    if (strcmp(target, "android") == 0 || strcmp(target, "normal") == 0) {
        (void)syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                      LINUX_REBOOT_CMD_RESTART, 0);
    } else {
        (void)syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                      LINUX_REBOOT_CMD_RESTART2, target);
    }
    int sfd = open("/proc/sysrq-trigger", O_WRONLY | O_CLOEXEC);
    if (sfd >= 0) {
        (void)write(sfd, "b", 1);
        close(sfd);
    }
    return 0;
}

static int cmd_sysrq(int fd, const char *arg)
{
    if (!arg || !arg[0] || arg[1] != '\0') {
        dprintf_fd(fd, "error=sysrq_requires_single_char\n");
        return 2;
    }
    char c = arg[0];
    if (c != 'm' && c != 't' && c != 'w' && c != 's' && c != 'u' && c != 'b') {
        dprintf_fd(fd, "error=sysrq_char_not_allowed\n");
        return 2;
    }
    if (g_no_reboot) {
        dprintf_fd(fd, "sysrq=%c dry_run=1\n", c);
        return 0;
    }
    int sfd = open("/proc/sysrq-trigger", O_WRONLY | O_CLOEXEC);
    if (sfd < 0)
        return errno;
    (void)write(sfd, &c, 1);
    close(sfd);
    dprintf_fd(fd, "sysrq=%c sent=1\n", c);
    return 0;
}

static void handle_line(int fd, char *line)
{
    while (*line && isspace((unsigned char)*line)) line++;
    size_t n = strlen(line);
    while (n > 0 && isspace((unsigned char)line[n - 1])) line[--n] = '\0';
    if (!n)
        return;

    char cmd[64];
    const char *arg = NULL;
    size_t i = 0;
    while (line[i] && !isspace((unsigned char)line[i]) && i + 1 < sizeof(cmd)) {
        cmd[i] = (char)toupper((unsigned char)line[i]);
        i++;
    }
    cmd[i] = '\0';
    if (line[i]) {
        const char *a = line + i;
        while (*a && isspace((unsigned char)*a)) a++;
        if (*a) arg = a;
    }

    dprintf_fd(fd, "===HOA_BEGIN cmd=%s===\n", cmd);
    int rc = 0;
    if (strcmp(cmd, "PING") == 0) {
        dprintf_fd(fd, "PONG uptime_ms=%ld no_reboot=%d\n", mono_ms(), g_no_reboot);
    } else if (strcmp(cmd, "STATUS") == 0) {
        cmd_status(fd);
    } else if (strcmp(cmd, "DMESG") == 0) {
        rc = cmd_dmesg(fd, arg);
    } else if (strcmp(cmd, "PSTORE") == 0) {
        rc = cmd_pstore(fd);
    } else if (strcmp(cmd, "PS") == 0) {
        rc = cmd_ps(fd);
    } else if (strcmp(cmd, "MOUNTS") == 0) {
        if (dump_file_fd(fd, "/proc/mounts", 32768) < 0) rc = errno;
    } else if (strcmp(cmd, "KMODS") == 0) {
        if (dump_file_fd(fd, "/proc/modules", 65536) < 0) rc = errno;
    } else if (strcmp(cmd, "MEMINFO") == 0) {
        if (dump_file_fd(fd, "/proc/meminfo", 8192) < 0) rc = errno;
    } else if (strcmp(cmd, "HILOG_TAIL") == 0) {
        rc = cmd_hilog_tail(fd);
    } else if (strcmp(cmd, "EXEC") == 0) {
        rc = cmd_exec(fd, arg);
    } else if (strcmp(cmd, "HEARTBEAT") == 0) {
        rc = cmd_heartbeat(fd, arg);
    } else if (strcmp(cmd, "DISARM") == 0) {
        rc = cmd_disarm(fd);
    } else if (strcmp(cmd, "REBOOT_ANDROID") == 0) {
        rc = cmd_reboot(fd, "android");
    } else if (strcmp(cmd, "REBOOT_BOOTLOADER") == 0) {
        rc = cmd_reboot(fd, "bootloader");
    } else if (strcmp(cmd, "REBOOT_RECOVERY") == 0) {
        rc = cmd_reboot(fd, "recovery");
    } else if (strcmp(cmd, "SYSRQ") == 0) {
        rc = cmd_sysrq(fd, arg);
    } else if (strcmp(cmd, "HELP") == 0) {
        dprintf_fd(fd,
                   "PING STATUS DMESG PSTORE PS MOUNTS KMODS MEMINFO HILOG_TAIL "
                   "EXEC HEARTBEAT DISARM REBOOT_ANDROID REBOOT_BOOTLOADER "
                   "REBOOT_RECOVERY SYSRQ\n");
    } else {
        dprintf_fd(fd, "error=unknown_cmd\n");
        rc = 127;
    }
    dprintf_fd(fd, "===HOA_END cmd=%s rc=%d===\n", cmd, rc);
}

static int open_listen_tcp(const char *bind_ip, int port)
{
    int one = 1;
    int zero = 0;
    /* Dual-stack IPv6+IPv4 socket for "::" or "0.0.0.0": enables zero-config
     * macOS IPv6 link-local fe80::48:4fff:fe41:1201%enX AND IPv4 172.16.42.1! */
    if (!bind_ip || strcmp(bind_ip, "::") == 0 || strcmp(bind_ip, "0.0.0.0") == 0 ||
        strchr(bind_ip, ':') != NULL) {
        int s6 = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (s6 >= 0) {
            setsockopt(s6, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            if (!bind_ip || strcmp(bind_ip, "::") == 0 || strcmp(bind_ip, "0.0.0.0") == 0)
                setsockopt(s6, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
            struct sockaddr_in6 sa6;
            memset(&sa6, 0, sizeof(sa6));
            sa6.sin6_family = AF_INET6;
            sa6.sin6_port = htons((uint16_t)port);
            if (!bind_ip || strcmp(bind_ip, "::") == 0 || strcmp(bind_ip, "0.0.0.0") == 0)
                sa6.sin6_addr = in6addr_any;
            else if (inet_pton(AF_INET6, bind_ip, &sa6.sin6_addr) != 1)
                sa6.sin6_addr = in6addr_any;
            if (bind(s6, (struct sockaddr *)&sa6, sizeof(sa6)) == 0 && listen(s6, 4) == 0)
                return s6;
            close(s6);
        }
    }

    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0)
        return -1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (!bind_ip || inet_pton(AF_INET, bind_ip, &sa.sin_addr) != 1)
        sa.sin_addr.s_addr = INADDR_ANY;
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(s, 4) != 0) {
        close(s);
        return -1;
    }
    return s;
}

static int open_serial_tty(const char *path)
{
    if (!path || !*path)
        return -1;
    int fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct termios tio;
    if (tcgetattr(fd, &tio) == 0) {
        cfmakeraw(&tio);
        tio.c_cflag |= (CLOCAL | CREAD);
        tcsetattr(fd, TCSANOW, &tio);
    }
    return fd;
}

static int drain_client(Client *c)
{
    char tmp[256];
    ssize_t r = read(c->fd, tmp, sizeof(tmp));
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return 0;
        return -1;
    }
    if (r == 0)
        return c->is_tty ? 0 : -1;

    for (ssize_t i = 0; i < r; i++) {
        char ch = tmp[i];
        if (ch == '\r') continue;
        if (ch == '\n') {
            c->buf[c->len] = '\0';
            handle_line(c->fd, c->buf);
            c->len = 0;
        } else if (c->len + 1 < sizeof(c->buf)) {
            c->buf[c->len++] = ch;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *bind_ip = "::";
    int port = 5556;
    const char *tty_path = "/dev/ttyGS0";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_ip = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = (int)strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--tty") == 0 && i + 1 < argc) {
            tty_path = argv[++i];
        } else if (strcmp(argv[i], "--run-dir") == 0 && i + 1 < argc) {
            g_run_dir = argv[++i];
        } else if (strcmp(argv[i], "--no-reboot") == 0) {
            g_no_reboot = 1;
        }
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    int ofd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
    if (ofd >= 0) {
        (void)write(ofd, "-1000\n", 6);
        close(ofd);
    }
    (void)mkdir(g_run_dir, 0755);

    int lfd = (port > 0) ? open_listen_tcp(bind_ip, port) : -1;
    Client tty_c;
    memset(&tty_c, 0, sizeof(tty_c));
    tty_c.fd = open_serial_tty(tty_path);
    tty_c.is_tty = 1;

    Client tcp_c[MAX_CLIENTS];
    memset(tcp_c, 0, sizeof(tcp_c));
    for (int i = 0; i < MAX_CLIENTS; i++) tcp_c[i].fd = -1;

    char start_msg[192];
    snprintf(start_msg, sizeof(start_msg),
             "[hoa_debugd] LISTENING tcp=%s:%d(fd=%d) tty=%s(fd=%d) no_reboot=%d\n",
             bind_ip, port, lfd, tty_path, tty_c.fd, g_no_reboot);
    write_pmsg(start_msg);
    fputs(start_msg, stderr);
    fflush(stderr);

    long last_tty_retry = mono_ms();
    long last_tcp_retry = mono_ms();

    while (!g_stop) {
        if (tty_c.fd < 0 && tty_path && tty_path[0] && mono_ms() - last_tty_retry >= 1000) {
            tty_c.fd = open_serial_tty(tty_path);
            tty_c.len = 0;
            last_tty_retry = mono_ms();
        }
        if (lfd < 0 && port > 0 && mono_ms() - last_tcp_retry >= 1000) {
            lfd = open_listen_tcp(bind_ip, port);
            last_tcp_retry = mono_ms();
        }

        struct pollfd pfds[2 + MAX_CLIENTS];
        int map[2 + MAX_CLIENTS];
        nfds_t nf = 0;

        if (lfd >= 0) {
            pfds[nf].fd = lfd;
            pfds[nf].events = POLLIN;
            map[nf++] = -1;
        }
        if (tty_c.fd >= 0) {
            pfds[nf].fd = tty_c.fd;
            pfds[nf].events = POLLIN;
            map[nf++] = -2;
        }
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (tcp_c[i].fd >= 0) {
                pfds[nf].fd = tcp_c[i].fd;
                pfds[nf].events = POLLIN;
                map[nf++] = i;
            }
        }

        int pr = poll(pfds, nf, 500);
        if (pr <= 0)
            continue;

        for (nfds_t k = 0; k < nf; k++) {
            short re = pfds[k].revents;
            if (!re) continue;
            int id = map[k];
            if (id == -1) {
                int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (cfd >= 0) {
                    int placed = 0;
                    for (int i = 0; i < MAX_CLIENTS; i++) {
                        if (tcp_c[i].fd < 0) {
                            tcp_c[i].fd = cfd;
                            tcp_c[i].is_tty = 0;
                            tcp_c[i].len = 0;
                            placed = 1;
                            break;
                        }
                    }
                    if (!placed) close(cfd);
                }
            } else if (id == -2) {
                if ((re & (POLLERR | POLLHUP | POLLNVAL)) || drain_client(&tty_c) < 0) {
                    close(tty_c.fd);
                    tty_c.fd = -1;
                    tty_c.len = 0;
                }
            } else {
                if ((re & (POLLERR | POLLHUP | POLLNVAL)) || drain_client(&tcp_c[id]) < 0) {
                    close(tcp_c[id].fd);
                    tcp_c[id].fd = -1;
                    tcp_c[id].len = 0;
                }
            }
        }
    }

    if (lfd >= 0) close(lfd);
    if (tty_c.fd >= 0) close(tty_c.fd);
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (tcp_c[i].fd >= 0) close(tcp_c[i].fd);
    return 0;
}
