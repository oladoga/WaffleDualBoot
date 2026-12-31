// SPDX-License-Identifier: Apache-2.0
/* Minimal static ARM64 clean reboot helper (supports normal / bootloader / recovery). */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef LINUX_REBOOT_MAGIC1
#define LINUX_REBOOT_MAGIC1       0xfee1deadU
#define LINUX_REBOOT_MAGIC2       0x28121969U
#define LINUX_REBOOT_CMD_RESTART  0x01234567U
#define LINUX_REBOOT_CMD_RESTART2 0xA1B2C3D4U
#endif

int main(int argc, char **argv)
{
    const char *reason = (argc >= 2 && argv[1][0]) ? argv[1] : "normal";
    sync();
    sync();
    if (strcmp(reason, "normal") == 0) {
        syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                LINUX_REBOOT_CMD_RESTART, 0);
    } else {
        syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                LINUX_REBOOT_CMD_RESTART2, reason);
    }
    perror("hb_reboot");
    return 1;
}
