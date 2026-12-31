/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonyBoot Step 4 minimal PID-1 dispatcher (strictly RAM-only, no UFS writes).
 * Default (no opt-in) immediately execs Android /init untouched.
 * Exact volatile opt-in `hoa.next=hb-step4` runs /sbin/hb_step4_run (minimal DRM
 * display probe + full cleanup), which unconditionally hands off to /init.
 */
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STEP4_REQ "hoa.next=hb-step4"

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

static const char *choose(char *cmdline, const char *config)
{
    unsigned next = 0;
    char *save = NULL;
    for (char *t = strtok_r(cmdline, " \n\t\r", &save); t; t = strtok_r(NULL, " \n\t\r", &save)) {
        if (!strncmp(t, "hoa.next", 8)) {
            if (strcmp(t, STEP4_REQ) || ++next != 1)
                return "invalid-request";
        } else if (!strncmp(t, "hoa.", 4) || !strcmp(t, "--") ||
                   !strncmp(t, "androidboot.mode=", 17) ||
                   !strncmp(t, "androidboot.slot_suffix=", 24) ||
                   (!strncmp(t, "init=", 5) && strcmp(t, "init=/init")) ||
                   !strcmp(t, "enforcing=0") || !strcmp(t, "selinux=0")) {
            return "conflict";
        }
    }
    if (!next)
        return "default";
    if (!single_setting(config, "androidboot.mode", " = \"normal\"") ||
        !single_setting(config, "androidboot.slot_suffix", " = \"_b\"") ||
        !single_setting(config, "androidboot.vbmeta.device_state", " = \"unlocked\"") ||
        !single_setting(config, "androidboot.verifiedbootstate", " = \"orange\""))
        return "bootconfig";
    return "hb-step4";
}

#ifdef HOST_TEST
int main(int argc, char **argv)
{
    if (argc != 3)
        return 2;
    puts(choose(argv[1], argv[2]));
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
    const char *path = "/.hb4-kmsg";
    if (mknod(path, S_IFCHR | 0600, makedev(1, 11)))
        return;
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    unlink(path);
    if (fd >= 0) {
        dprintf(fd, "<5>hb_step4_select mode=%s reason=%s\n", mode, why);
        close(fd);
    }
}

int main(void)
{
    static char cmd[8192], cfg[65536];
    if (getpid() != 1)
        return 2;
    const char *why = "no-proc";
    if (!mount("proc", "/proc", "proc", MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL)) {
        if (!read_proc("/proc/cmdline", cmd, sizeof(cmd)) &&
            !read_proc("/proc/bootconfig", cfg, sizeof(cfg)))
            why = choose(cmd, cfg);
        if (umount2("/proc", MNT_DETACH)) {
            marker("stop", "proc-detach");
            reboot(RB_AUTOBOOT);
            return 3;
        }
    }
    if (!strcmp(why, "hb-step4")) {
        marker("step4_probe", why);
        char *args[] = {"/sbin/hb_step4_run", NULL};
        char *env[] = {"HOME=/", "PATH=/bin:/sbin", "TERM=linux", "HB_STEP4=ram-only", NULL};
        execve(args[0], args, env);
        why = "step4-exec-failed";
    }
    marker("android", why);
    char *args[] = {"/init", NULL};
    execv(args[0], args);
    marker("stop", "android-exec-failed");
    reboot(RB_AUTOBOOT);
    return 4;
}
#endif
