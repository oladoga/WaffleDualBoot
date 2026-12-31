// SPDX-License-Identifier: Apache-2.0
/*
 * hoa_watchdog.c — Independent pre-chroot bring-up watchdog for OnePlus 12
 * (SM8650 / waffle) unattended remote bring-up.
 *
 * Runs in the pre-chroot initramfs namespace (immune to OHOS init/SELinux/
 * render_service hangs). Protects remote unattended sessions:
 *   - Reads hoa.bringup_timer=<sec> (default 180) and
 *     hoa.watchdog_target=<android|bootloader> (default android) from
 *     /proc/cmdline (overridable via CLI flags for offline testing).
 *   - Writes periodic alive/stage breadcrumbs into /dev/pmsg0 (pstore-ramoops)
 *     and /run/hoa_debug/watchdog.status.
 *   - Watches /run/hoa_debug/disarm (cleanly cancels auto-reboot) and
 *     /run/hoa_debug/heartbeat (mtime change or integer seconds extends timer).
 *   - On expiry, syncs and calls reboot(RESTART / RESTART2 "bootloader")
 *     with sysrq-b fallback so a remote phone at home never needs a physical
 *     button hold to recover.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef LINUX_REBOOT_MAGIC1
#define LINUX_REBOOT_MAGIC1       0xfee1deadU
#define LINUX_REBOOT_MAGIC2       0x28121969U
#define LINUX_REBOOT_CMD_RESTART  0x01234567U
#define LINUX_REBOOT_CMD_RESTART2 0xA1B2C3D4U
#endif

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static long mono_sec(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (long)ts.tv_sec;
}

static void write_str_file(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    (void)write(fd, s, strlen(s));
    close(fd);
}

static void write_status_file(const char *dir, const char *state,
                              long remaining, const char *target, long ticks)
{
    char p[256], tmp[272], buf[256];
    snprintf(p, sizeof(p), "%s/watchdog.status", dir);
    snprintf(tmp, sizeof(tmp), "%s/.watchdog.status.tmp", dir);
    int n = snprintf(buf, sizeof(buf),
                     "state=%s remaining_s=%ld target=%s ticks=%ld uptime_s=%ld\n",
                     state, remaining, target, ticks, mono_sec());
    if (n <= 0)
        return;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        (void)write(fd, buf, (size_t)n);
        close(fd);
        (void)rename(tmp, p);
    }
}

static void log_pstore(const char *msg)
{
    write_str_file("/dev/pmsg0", msg);
    write_str_file("/dev/kmsg", msg);
    fputs(msg, stderr);
    fflush(stderr);
}

static void parse_cmdline(long *timer_s, char *target, size_t target_cap)
{
    char buf[4096];
    int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return;
    buf[n] = '\0';

    const char *p = strstr(buf, "hoa.bringup_timer=");
    if (p) {
        long v = strtol(p + 18, NULL, 10);
        if (v >= 0 && v <= 3600)
            *timer_s = v;
    }
    const char *t = strstr(buf, "hoa.watchdog_target=");
    if (t) {
        t += 20;
        size_t i = 0;
        while (t[i] && t[i] != ' ' && t[i] != '\n' && t[i] != '\r' && i + 1 < target_cap) {
            target[i] = t[i];
            i++;
        }
        if (i > 0)
            target[i] = '\0';
    }
}

static long read_heartbeat_extension(const char *hb_path, long default_ext)
{
    char buf[64];
    int fd = open(hb_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return default_ext;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return default_ext;
    buf[n] = '\0';
    long v = strtol(buf, NULL, 10);
    if (v >= 1 && v <= 3600)
        return v;
    return default_ext;
}

static void protect_from_oom(void)
{
    write_str_file("/proc/self/oom_score_adj", "-1000\n");
}

int main(int argc, char **argv)
{
    long timer_s = 180;
    int timer_overridden = 0;
    char target[32] = "android";
    int target_overridden = 0;
    const char *run_dir = "/run/hoa_debug";
    int dry_run = 0;
    int tick_ms = 1000;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--timer") == 0 && i + 1 < argc) {
            timer_s = strtol(argv[++i], NULL, 10);
            timer_overridden = 1;
        } else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) {
            snprintf(target, sizeof(target), "%s", argv[++i]);
            target_overridden = 1;
        } else if (strcmp(argv[i], "--run-dir") == 0 && i + 1 < argc) {
            run_dir = argv[++i];
        } else if (strcmp(argv[i], "--tick-ms") == 0 && i + 1 < argc) {
            tick_ms = (int)strtol(argv[++i], NULL, 10);
            if (tick_ms < 50) tick_ms = 50;
            if (tick_ms > 5000) tick_ms = 5000;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = 1;
        }
    }

    if (!timer_overridden || !target_overridden) {
        long cmd_timer = timer_s;
        char cmd_target[32];
        snprintf(cmd_target, sizeof(cmd_target), "%s", target);
        parse_cmdline(&cmd_timer, cmd_target, sizeof(cmd_target));
        if (!timer_overridden) timer_s = cmd_timer;
        if (!target_overridden) snprintf(target, sizeof(target), "%s", cmd_target);
    }

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    signal(SIGPIPE, SIG_IGN);
    protect_from_oom();
    (void)mkdir(run_dir, 0755);

    if (timer_s <= 0) {
        write_status_file(run_dir, "disabled", 0, target, 0);
        log_pstore("[hoa_watchdog] disabled (timer=0)\n");
        return 0;
    }

    char disarm_path[256], ohos_ok_path[256], hb_path[256], msg[256];
    snprintf(disarm_path, sizeof(disarm_path), "%s/disarm", run_dir);
    snprintf(ohos_ok_path, sizeof(ohos_ok_path), "/root/data/local/tmp/.bringup-ok");
    snprintf(hb_path, sizeof(hb_path), "%s/heartbeat", run_dir);

    struct stat st;
    time_t last_hb_mtime = 0;
    long last_hb_nsec = 0;
    if (stat(hb_path, &st) == 0) {
        last_hb_mtime = st.st_mtim.tv_sec;
        last_hb_nsec = st.st_mtim.tv_nsec;
    }

    long deadline = mono_sec() + timer_s;
    long ticks = 0;
    snprintf(msg, sizeof(msg),
             "[hoa_watchdog] ARMED timer_s=%ld target=%s run_dir=%s dry_run=%d\n",
             timer_s, target, run_dir, dry_run);
    log_pstore(msg);

    while (!g_stop) {
        if (access(disarm_path, F_OK) == 0 || access(ohos_ok_path, F_OK) == 0) {
            write_status_file(run_dir, "disarmed", 0, target, ticks);
            log_pstore("[hoa_watchdog] DISARMED cleanly\n");
            return 0;
        }

        if (stat(hb_path, &st) == 0) {
            if (st.st_mtim.tv_sec != last_hb_mtime || st.st_mtim.tv_nsec != last_hb_nsec) {
                last_hb_mtime = st.st_mtim.tv_sec;
                last_hb_nsec = st.st_mtim.tv_nsec;
                long ext = read_heartbeat_extension(hb_path, timer_s);
                deadline = mono_sec() + ext;
                snprintf(msg, sizeof(msg),
                         "[hoa_watchdog] HEARTBEAT extended remaining_s=%ld target=%s\n",
                         ext, target);
                log_pstore(msg);
            }
        }

        long now = mono_sec();
        long rem = deadline - now;
        if (rem <= 0) {
            write_status_file(run_dir, dry_run ? "timeout_dry_run" : "timeout_rebooting",
                              0, target, ticks);
            snprintf(msg, sizeof(msg),
                     "[hoa_watchdog] TIMEOUT expired -> target=%s dry_run=%d\n",
                     target, dry_run);
            log_pstore(msg);
            if (dry_run)
                return 42;

            sync();
            if (strcmp(target, "android") == 0 || strcmp(target, "normal") == 0) {
                (void)syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                              LINUX_REBOOT_CMD_RESTART, 0);
            } else {
                (void)syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                              LINUX_REBOOT_CMD_RESTART2, target);
            }
            write_str_file("/proc/sysrq-trigger", "b");
            return 1;
        }

        write_status_file(run_dir, "armed", rem, target, ticks);
        if (ticks % 15 == 0) {
            snprintf(msg, sizeof(msg),
                     "[hoa_watchdog] alive remaining_s=%ld target=%s\n", rem, target);
            write_str_file("/dev/pmsg0", msg);
        }
        ticks++;
        struct timespec sl = {
            .tv_sec = tick_ms / 1000,
            .tv_nsec = (tick_ms % 1000) * 1000000L,
        };
        nanosleep(&sl, NULL);
    }

    write_status_file(run_dir, "stopped", 0, target, ticks);
    return 0;
}
