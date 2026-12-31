// SPDX-License-Identifier: Apache-2.0
/*
 * hoa_rebootbl.c — Static, libc-free ARM64 reboot/recovery/bootloader helper
 * for OnePlus 12 (SM8650 / pineapple) unattended remote bring-up.
 *
 * Uses raw Linux ARM64 syscalls so it works in minimal initramfs without
 * libc or busybox reboot argument limitations. Logs a breadcrumb to
 * /dev/pmsg0 (pstore-ramoops) and /dev/kmsg before calling sync() and
 * reboot(LINUX_REBOOT_CMD_RESTART2, arg) via Qualcomm qcom-reboot-reason.ko.
 *
 * Usage:
 *   hoa_rebootbl [--dry-run] [bootloader|android|normal|recovery|sysrq_b]
 */
#include <stdint.h>

#ifndef __aarch64__
#error "hoa_rebootbl.c targets AArch64 Linux"
#endif

#define SYS_openat      56
#define SYS_close       57
#define SYS_write       64
#define SYS_sync        81
#define SYS_exit_group  94
#define SYS_reboot      142

#define AT_FDCWD        (-100)
#define O_WRONLY        1
#define O_CLOEXEC       02000000

#define LINUX_REBOOT_MAGIC1         0xfee1deadUL
#define LINUX_REBOOT_MAGIC2         0x28121969UL
#define LINUX_REBOOT_CMD_RESTART    0x01234567UL
#define LINUX_REBOOT_CMD_RESTART2   0xA1B2C3D4UL

static inline long sc4(long n, long a, long b, long c, long d)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc 0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
                     : "memory", "cc");
    return x0;
}

static int str_eq(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static unsigned long str_len(const char *s)
{
    unsigned long n = 0;
    while (s[n]) n++;
    return n;
}

static void write_path(const char *path, const char *msg)
{
    long fd = sc4(SYS_openat, AT_FDCWD, (long)path, O_WRONLY | O_CLOEXEC, 0);
    if (fd >= 0) {
        (void)sc4(SYS_write, fd, (long)msg, (long)str_len(msg), 0);
        (void)sc4(SYS_close, fd, 0, 0, 0);
    }
}

static void log_msg(const char *prefix, const char *target)
{
    char buf[192];
    unsigned long p = 0;
    const char *s;
    for (s = prefix; *s && p < sizeof(buf) - 2; s++) buf[p++] = *s;
    for (s = target; *s && p < sizeof(buf) - 2; s++) buf[p++] = *s;
    buf[p++] = '\n';
    buf[p] = '\0';
    (void)sc4(SYS_write, 1, (long)buf, (long)p, 0);
    write_path("/dev/pmsg0", buf);
    write_path("/dev/kmsg", buf);
}

__attribute__((noreturn)) void _start_c(long *sp)
{
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    int dry_run = 0;
    const char *target = "bootloader";

    for (long i = 1; i < argc; i++) {
        if (str_eq(argv[i], "--dry-run")) {
            dry_run = 1;
        } else if (argv[i][0] != '-') {
            target = argv[i];
        }
    }

    if (dry_run) {
        log_msg("[hoa_rebootbl] DRY_RUN target=", target);
        sc4(SYS_exit_group, 0, 0, 0, 0);
        __builtin_unreachable();
    }

    log_msg("[hoa_rebootbl] REBOOTING target=", target);
    sc4(SYS_sync, 0, 0, 0, 0);

    if (str_eq(target, "sysrq_b")) {
        write_path("/proc/sysrq-trigger", "s");
        write_path("/proc/sysrq-trigger", "u");
        write_path("/proc/sysrq-trigger", "b");
    } else if (str_eq(target, "android") || str_eq(target, "normal")) {
        sc4(SYS_reboot, (long)LINUX_REBOOT_MAGIC1, (long)LINUX_REBOOT_MAGIC2,
            (long)LINUX_REBOOT_CMD_RESTART, 0);
    } else {
        /* "bootloader", "recovery", "fastboot", etc. handled by qcom-reboot-reason.ko */
        sc4(SYS_reboot, (long)LINUX_REBOOT_MAGIC1, (long)LINUX_REBOOT_MAGIC2,
            (long)LINUX_REBOOT_CMD_RESTART2, (long)target);
    }

    /* Emergency fallback if reboot syscall returned (e.g., missing CAP_SYS_BOOT) */
    write_path("/proc/sysrq-trigger", "b");
    for (;;) {
        sc4(SYS_exit_group, 1, 0, 0, 0);
    }
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "    mov x0, sp\n"
    "    b _start_c\n"
);
