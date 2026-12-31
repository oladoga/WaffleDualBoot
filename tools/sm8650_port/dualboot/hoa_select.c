// SPDX-License-Identifier: Apache-2.0
// v40 experimental first process. No persistent selection or device writes.
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define REQUEST "hoa.next=hmos-ram"
#define TIMER "hoa.bringup_timer=240"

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

// Only one exact, volatile opt-in can reach the RAM-data experiment. Android
// remains responsible for normal recovery, charging, and any unknown modes.
static const char *choose(char *cmdline, const char *config)
{
    unsigned next = 0, timer = 0;
    char *save = NULL;
    for (char *t = strtok_r(cmdline, " \n\t\r", &save); t; t = strtok_r(NULL, " \n\t\r", &save)) {
        if (!strncmp(t, "hoa.next", 8)) {
            if (strcmp(t, REQUEST) || ++next != 1) return "invalid-request";
        } else if (!strncmp(t, "hoa.bringup_timer", 17)) {
            if (strcmp(t, TIMER) || ++timer != 1) return "invalid-timer";
        } else if (!strncmp(t, "hoa.", 4) || !strcmp(t, "--") ||
                   !strncmp(t, "androidboot.mode=", 17) || !strncmp(t,"androidboot.slot_suffix=",24) ||
                   (!strncmp(t, "init=", 5) && strcmp(t,"init=/init")) ||
                   !strcmp(t, "enforcing=0") || !strcmp(t, "selinux=0")) {
            return "conflict";
        }
    }
    if (!next) return "default";
    if (timer != 1) return "no-watchdog";
    if (!single_setting(config, "androidboot.mode", " = \"normal\"") ||
        !single_setting(config, "androidboot.slot_suffix", " = \"_b\"") ||
        !single_setting(config, "androidboot.vbmeta.device_state", " = \"unlocked\"") ||
        !single_setting(config, "androidboot.verifiedbootstate", " = \"orange\"")) return "bootconfig";
    return "hmos-ram";
}

#ifdef HOST_TEST
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    puts(choose(argv[1],argv[2]));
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
    if (fd < 0) return -1;
    size_t n = 0;
    ssize_t r = -1;
    while (n < cap - 1 && (r = read(fd,dest+n,cap-1-n)) > 0) n += (size_t)r;
    close(fd);
    if (r != 0 || !n || memchr(dest, 0, n)) return -1;
    dest[n] = 0;
    return 0;
}

static void marker(const char *os, const char *why)
{
    // This node lives in the kernel's temporary rootfs only.
    const char *path = "/.hoa40-kmsg";
    if (mknod(path,S_IFCHR | 0600,makedev(1,11))) return;
    int fd=open(path,O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    unlink(path);
    if (fd>=0) {
        dprintf(fd, "<5>hoa_select_v40 os=%s reason=%s\n",os,why);
        close(fd);
    }
}

int main(void)
{
    static char cmd[8192], cfg[65536];
    if (getpid()!=1) return 2;
    const char *why = "no-proc";
    if (!mount("proc","/proc","proc",MS_NODEV|MS_NOEXEC|MS_NOSUID,NULL)) {
        if (!read_proc("/proc/cmdline",cmd,sizeof(cmd)) && !read_proc("/proc/bootconfig",cfg,sizeof(cfg)))
            why=choose(cmd,cfg);
        if (umount2("/proc",MNT_DETACH)) {
            marker("stop","proc-detach");
            reboot(RB_AUTOBOOT);
            return 3;
        }
    }
    if (!strcmp(why,"hmos-ram")) {
        marker("hmos",why);
        char *args[]={"/sbin/hoa_init",NULL};
        char *env[]={"HOME=/","PATH=/bin:/sbin","TERM=linux","HOA_V40=ram-only",NULL};
        execve(args[0],args,env);
        why="hmos-exec-failed";
    }
    // The embedded archive deliberately has no /init. Only the device's
    // normal first-stage init from the external ramdisks can be executed here.
    marker("android",why);
    char *args[]={"/init",NULL};
    execv(args[0],args);
    marker("stop","android-exec-failed");
    reboot(RB_AUTOBOOT);
    return 4;
}
#endif
