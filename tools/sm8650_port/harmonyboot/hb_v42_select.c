/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot v42 PID-1 persistent dual-OS dispatcher.
 * - Default (no hoa.next) or any non-normal boot mode (recovery, fastbootd,
 *   charger, ffbm, slot != _b, locked/green) immediately execs Android /init.
 * - Normal _b unlocked boot with `hoa.next=hb-v42` (and optional one-shot
 *   `hoa.oneshot=harmony|android`) runs /sbin/hb_v42_run (1440x3168 OLED
 *   menu + 3 physical keys + 5s default countdown -> Android 16).
 * - Strictly rejects `enforcing=0` / `selinux=0` and conflicting boot args.
 */
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define V42_REQ "hoa.next=hb-v42"

static bool single_setting(const char *config, const char *key, const char *value)
{
    size_t len = strlen(key);
    bool seen = false;
    for (const char *p = config; *p; ) {
        const char *e = strchr(p, '\n');
        if (!e) e = p + strlen(p);
        if ((size_t)(e - p) > len && !memcmp(p, key, len) &&
            (p[len] == '=' || isspace((unsigned char)p[len]))) {
            const char *v = p + len;
            if (seen || (size_t)(e - v) != strlen(value) || memcmp(v, value, strlen(value)))
                return false;
            seen = true;
        }
        p = e + !!*e;
    }
    return seen;
}

static const char *choose(char *cmdline, const char *config, const char **oneshot_out)
{
    unsigned next = 0, oneshot = 0;
    const char *os_req = "";
    char *save = NULL;
    for (char *t = strtok_r(cmdline, " \n\t\r", &save); t; t = strtok_r(NULL, " \n\t\r", &save)) {
        if (!strncmp(t, "hoa.next", 8)) {
            if (strcmp(t, V42_REQ) || ++next != 1)
                return "invalid-request";
        } else if (!strncmp(t, "hoa.oneshot", 11)) {
            if (++oneshot != 1)
                return "invalid-oneshot";
            if (!strcmp(t, "hoa.oneshot=harmony"))
                os_req = "harmony";
            else if (!strcmp(t, "hoa.oneshot=android"))
                os_req = "android";
            else
                return "invalid-oneshot";
        } else if (!strncmp(t, "hoa.", 4) || !strcmp(t, "--") ||
                   !strncmp(t, "androidboot.mode=", 17) ||
                   !strncmp(t, "androidboot.slot_suffix=", 24) ||
                   (!strncmp(t, "init=", 5) && strcmp(t, "init=/init")) ||
                   !strcmp(t, "enforcing=0") || !strcmp(t, "selinux=0")) {
            return "conflict";
        }
    }
    if (!next)
        return oneshot ? "orphan-oneshot" : "default";
    if ((!single_setting(config, "androidboot.mode", " = \"normal\"") &&
         !single_setting(config, "androidboot.mode", " = \"reboot\"")) ||
        !single_setting(config, "androidboot.slot_suffix", " = \"_b\"") ||
        !single_setting(config, "androidboot.vbmeta.device_state", " = \"unlocked\"") ||
        !single_setting(config, "androidboot.verifiedbootstate", " = \"orange\""))
        return "bootconfig";
    if (oneshot_out)
        *oneshot_out = os_req;
    return "hb-v42";
}

#ifdef HOST_TEST
int main(int argc, char **argv)
{
    if (argc != 3)
        return 2;
    const char *os_req = "";
    const char *why = choose(argv[1], argv[2], &os_req);
    if (os_req[0])
        printf("%s:%s\n", why, os_req);
    else
        puts(why);
    return 0;
}
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static int read_proc(const char *path, char *dest, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    size_t n = 0;
    ssize_t r = -1;
    while (n < cap - 1 && (r = read(fd, dest + n, cap - 1 - n)) > 0)
        n += (size_t)r;
    close(fd);
    if (r != 0 || !n || memchr(dest, 0, n))
        return -1;
    dest[n] = '\0';
    return 0;
}

static void marker(const char *mode, const char *why)
{
    const char *path = "/.hb42-kmsg";
    if (mknod(path, S_IFCHR | 0600, makedev(1, 11)))
        return;
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    unlink(path);
    if (fd >= 0) {
        dprintf(fd, "<5>hb_v42_select mode=%s reason=%s\n", mode, why);
        close(fd);
    }
}

int main(void)
{
    static char cmd[8192], cfg[65536];
    if (getpid() != 1)
        return 2;
    const char *why = "no-proc";
    const char *os_req = "";
    if (!mount("proc", "/proc", "proc", MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL)) {
        if (!read_proc("/proc/cmdline", cmd, sizeof(cmd)) &&
            !read_proc("/proc/bootconfig", cfg, sizeof(cfg)))
            why = choose(cmd, cfg, &os_req);
        if (umount2("/proc", MNT_DETACH)) {
            marker("stop", "proc-detach");
            reboot(RB_AUTOBOOT);
            return 3;
        }
    }
    if (!strcmp(why, "hb-v42")) {
        marker("v42_menu", os_req[0] ? os_req : why);
        char os_env[48];
        snprintf(os_env, sizeof(os_env), "HB_ONESHOT=%s", os_req);
        char *args[] = {"/sbin/hb_v42_run", NULL};
        char *env[] = {"HOME=/", "PATH=/bin:/sbin", "TERM=linux", "HB_V42=persistent", os_env, NULL};
        execve(args[0], args, env);
        why = "v42-exec-failed";
    }
    marker("android", why);
    char *args[] = {"/init", NULL};
    execv(args[0], args);
    marker("stop", "android-exec-failed");
    reboot(RB_AUTOBOOT);
    return 4;
}
#endif
