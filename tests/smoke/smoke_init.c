/*
 * HOA smoke ELF (todo.md T06) -- freestanding AArch64 Linux test program.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Deliberately zero-dependency: no libc, no dynamic loader, no file, no
 * network, no device access.  It only issues four raw AArch64 syscalls:
 * getpid(172), getppid(173), write(64), exit_group(94).
 *
 * stdout: HOA_SMOKE_OK pid=<pid> ppid=<ppid>\n
 * stderr: HOA_SMOKE_STDERR_OK\n
 * exit status: 0
 *
 * This file is BUILD_ONLY.  It must never be pushed to a device without the
 * T16 gate and explicit authorization.
 */

typedef unsigned long u64;

#define SYS_write 64
#define SYS_exit_group 94
#define SYS_getpid 172
#define SYS_getppid 173

static long hoa_syscall0(long n)
{
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = 0;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
	return x0;
}

static long hoa_syscall1(long n, long a0)
{
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a0;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
	return x0;
}

static long hoa_syscall3(long n, long a0, long a1, long a2)
{
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	register long x2 __asm__("x2") = a2;
	__asm__ volatile("svc #0"
			 : "+r"(x0)
			 : "r"(x8), "r"(x1), "r"(x2)
			 : "memory");
	return x0;
}

static u64 hoa_strlen(const char *s)
{
	u64 n = 0;
	while (s[n] != '\0')
		n++;
	return n;
}

static char *hoa_put_u64(char *out, u64 v)
{
	char tmp[20];
	int n = 0;

	do {
		tmp[n++] = (char)('0' + (v % 10u));
		v /= 10u;
	} while (v != 0);

	while (n > 0)
		*out++ = tmp[--n];

	return out;
}

static void hoa_write_all(int fd, const char *buf, u64 len)
{
	while (len > 0) {
		long rc = hoa_syscall3(SYS_write, fd, (long)buf, (long)len);

		if (rc < 0) {
			/* Nothing sane to do without libc: drop the remainder. */
			return;
		}
		buf += rc;
		len -= (u64)rc;
	}
}

static void hoa_write_str(int fd, const char *s)
{
	hoa_write_all(fd, s, hoa_strlen(s));
}

void _start(void)
{
	char line[64];
	char *p = line;

	/* "HOA_SMOKE_OK pid=" */
	static const char head[] = "HOA_SMOKE_OK pid=";
	for (u64 i = 0; i < sizeof(head) - 1; i++)
		*p++ = head[i];

	p = hoa_put_u64(p, (u64)hoa_syscall0(SYS_getpid));

	static const char mid[] = " ppid=";
	for (u64 i = 0; i < sizeof(mid) - 1; i++)
		*p++ = mid[i];

	p = hoa_put_u64(p, (u64)hoa_syscall0(SYS_getppid));

	*p++ = '\n';

	hoa_write_all(1, line, (u64)(p - line));
	hoa_write_str(2, "HOA_SMOKE_STDERR_OK\n");

	hoa_syscall1(SYS_exit_group, 0);

	/* Not reachable; keep the compiler from assuming a return path. */
	for (;;)
		;
}
