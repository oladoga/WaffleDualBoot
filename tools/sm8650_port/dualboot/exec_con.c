// SPDX-License-Identifier: Apache-2.0
// Minimal static ARM64 helper for v41r1:
// Sets /proc/self/attr/exec strictly to an allowlisted Enforcing HarmonyOS domain
// (u:r:hoa_androidd:s0) and execv()s the requested command so post-boot hardware
// bring-up runs inside hoa_androidd rather than granting sys_module/sys_admin to kernel_40.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char ALLOWED_CTX[] = "u:r:hoa_androidd:s0";

static int valid_prog(const char *p)
{
    return p && (strcmp(p, "/bin/sh") == 0 || strcmp(p, "/bin/hoa_touch_bridge") == 0);
}

int main(int argc, char **argv)
{
    int fd;
    ssize_t n;
    size_t len;

    if (getuid() != 0 || argc < 3)
        return 2;
    if (strcmp(argv[1], ALLOWED_CTX) != 0 || !valid_prog(argv[2]))
        return 2;
    fd = open("/proc/self/attr/exec", O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        dprintf(2, "exec_con open attr/exec failed errno=%d\n", errno);
        return 3;
    }
    len = sizeof(ALLOWED_CTX);
    n = write(fd, ALLOWED_CTX, len);
    close(fd);
    if (n != (ssize_t)len) {
        dprintf(2, "exec_con write attr/exec failed n=%zd errno=%d\n", n, errno);
        return 4;
    }
    execv(argv[2], &argv[2]);
    dprintf(2, "exec_con execv failed errno=%d\n", errno);
    return 127;
}
