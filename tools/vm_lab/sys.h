/* Minimal freestanding ARM64 Linux syscall/runtime helpers for ADR-001 init/probe. */
#ifndef ADR001_SYS_H
#define ADR001_SYS_H
#ifndef __aarch64__
#error "ADR-001 guest programs must target AArch64"
#endif
#include <asm/unistd.h>
#include <linux/mount.h>
#include <linux/random.h>
#include <linux/reboot.h>
#include <linux/stat.h>
#include <asm/statfs.h>
#include <linux/magic.h>
#include <linux/fcntl.h>
#include <linux/time_types.h>
#include <linux/prctl.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long s64;
typedef unsigned long usize;
typedef long ssize;

static inline long syscall6(long n, long a, long b, long c, long d, long e, long f)
{
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc 0" : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory", "cc");
    return x0;
}
#define S(n, a, b, c) syscall6(__NR_##n, (long)(a), (long)(b), (long)(c), 0, 0, 0)
#define ID(n) syscall6(__NR_##n, 0, 0, 0, 0, 0, 0)
#define S4(n, a, b, c, d) syscall6(__NR_##n, (long)(a), (long)(b), (long)(c), (long)(d), 0, 0)

void *memset(void *dst, int c, usize n)
{
    u8 *p = (u8 *)dst;
    while (n--) *p++ = (u8)c;
    return dst;
}
void *memcpy(void *dst, const void *src, usize n)
{
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    while (n--) *d++ = *s++;
    return dst;
}
static __attribute__((unused)) usize slen(const char *s)
{
    usize n = 0;
    while (s[n]) n++;
    return n;
}
static __attribute__((unused)) int seq(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (u8)*a - (u8)*b;
}
static __attribute__((unused)) int starts(const char *s, const char *p)
{
    while (*p) if (*s++ != *p++) return 0;
    return 1;
}
static __attribute__((unused)) int close_fd(int fd)
{
    return fd < 3 ? 0 : (int)S(close, fd, 0, 0);
}
static __attribute__((unused)) long now_ms(void)
{
    struct __kernel_timespec t;
    if (S(clock_gettime, 1, &t, 0)) return -1;
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}
static __attribute__((unused)) void delay_ms(long ms)
{
    struct __kernel_timespec t = {.tv_sec = ms / 1000,
                                  .tv_nsec = (ms % 1000) * 1000000L};
    S(nanosleep, &t, 0, 0);
}
__attribute__((noreturn, unused)) static void finish(int code)
{
    S(exit_group, code, 0, 0);
    __builtin_unreachable();
}
__attribute__((noreturn, unused)) static void park_forever(void)
{
    for (;;) delay_ms(500);
}
static __attribute__((unused)) ssize wr(int fd, const void *buf, usize n)
{
    const u8 *p = (const u8 *)buf;
    usize done = 0;
    while (done < n) {
        long r = S(write, fd, p + done, n - done);
        if (r == -4) continue; /* EINTR */
        if (r <= 0) return r ? r : (long)done - (long)n;
        done += (usize)r;
    }
    return (ssize)done;
}
static __attribute__((unused)) int cat_file(const char *path, char *buf, usize cap)
{
    int fd = S(openat, -100, path, 0 /* O_RDONLY */ | 02000000 /* CLOEXEC */);
    if (fd < 0) return (int)fd;
    usize n = 0;
    while (n < cap) {
        long r = S(read, fd, buf + n, cap - n);
        if (r == -4) continue;
        if (r < 0) { close_fd(fd); return (int)r; }
        if (!r) break;
        n += (usize)r;
    }
    close_fd(fd);
    return (int)n;
}
#endif
