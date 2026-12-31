/* SPDX-License-Identifier: Apache-2.0
 *
 * T10/R06 pure guards shared by the launcher and the watchdog.
 *
 * Everything in guard.c is platform-neutral C11 so the same code can be
 * compiled by the Android NDK for the device binary and by the host compiler
 * for ``runtime/guard_native_test.c``.  The native test drives these functions
 * with a simulated backend (tables, limits and identities); it is not a source
 * string audit.
 */

#ifndef HOA_GUARD_H
#define HOA_GUARD_H

#include <stddef.h>
#include <sys/types.h>

#define HOA_HARD_BUDGET_BYTES (2ull << 30)
#define HOA_ROOTFS_MAX_BYTES (32ull << 20)
#define HOA_TIMEOUT_MAX_SECONDS 30u
#define HOA_CGROUP_PATH_MAX 512
#define HOA_MAX_MEMBER_ENTRIES 256
#define HOA_MAX_PID_TABLE_BYTES 8192
#define HOA_MAX_MOUNT_TABLE_BYTES (256u << 10)
#define HOA_ELF_MAX_PHDRS 32u
#define HOA_ELF_PREFIX_BYTES 4096u

enum hoa_run_mode {
	HOA_RUN_MODE_INVALID = 0,
	HOA_RUN_MODE_SELFCHECK,
	HOA_RUN_MODE_SMOKE,
};

enum hoa_guard_reason {
	HOA_GUARD_OK = 0,
	HOA_GUARD_ERR_NULL,
	HOA_GUARD_ERR_PATH,
	HOA_GUARD_ERR_RUN_ID,
	HOA_GUARD_ERR_TIMEOUT,
	HOA_GUARD_ERR_MEMORY,
	HOA_GUARD_ERR_MEMSW,
	HOA_GUARD_ERR_BUDGET,
	HOA_GUARD_ERR_READBACK,
	HOA_GUARD_ERR_MEMBER_TABLE,
	HOA_GUARD_ERR_MEMBER_INCOMPLETE,
	HOA_GUARD_ERR_MEMBER_MALFORMED,
	HOA_GUARD_ERR_MEMBER_UNEXPECTED,
	HOA_GUARD_ERR_MEMBER_MISSING,
	HOA_GUARD_ERR_MOUNT_TABLE,
	HOA_GUARD_ERR_MOUNT_INCOMPLETE,
	HOA_GUARD_ERR_MOUNT_SHARED,
	HOA_GUARD_ERR_ROOTFS,
	HOA_GUARD_ERR_PAYLOAD,
	HOA_GUARD_ERR_FD,
	HOA_GUARD_ERR_STAT,
	HOA_GUARD_ERR_ELF,
	HOA_GUARD_ERR_ELF_MACHINE,
	HOA_GUARD_ERR_ELF_DYNAMIC,
	HOA_GUARD_ERR_ELF_RWE,
};

struct hoa_limits {
	unsigned long long memory_bytes;
	unsigned long long memsw_bytes;
	unsigned long long budget_bytes;
	unsigned long long memory_readback_bytes;
	unsigned long long memsw_readback_bytes;
	int readback_present;
};

struct hoa_member_identity {
	pid_t pid;
	unsigned long long start_time_ticks;
	int valid;
	int is_target;
};

enum hoa_kill_role {
	HOA_KILL_ALLOW = 0,
	HOA_KILL_SELF,
	HOA_KILL_STALE,
	HOA_KILL_UNKNOWN,
	HOA_KILL_SPARED,
};

enum hoa_supervise_reason {
	HOA_SUPERVISE_OK = 0,
	HOA_SUPERVISE_WAIT_ERROR,
	HOA_SUPERVISE_CONTROL_LOST,
	HOA_SUPERVISE_WATCHDOG_EARLY,
	HOA_SUPERVISE_WATCHDOG_STOP,
	HOA_SUPERVISE_WATCHDOG_REAP,
	HOA_SUPERVISE_TIMEOUT,
	HOA_SUPERVISE_CHILD_SIGNAL,
	HOA_SUPERVISE_CHILD_EXIT,
	HOA_SUPERVISE_INVALID,
};

#define HOA_SUPERVISE_EXIT_WAIT 90
#define HOA_SUPERVISE_EXIT_CONTROL 91
#define HOA_SUPERVISE_EXIT_WATCHDOG 92
#define HOA_SUPERVISE_EXIT_INVALID 96

/* The round's cgroup must be a dedicated group named exactly after run_id:
 * "/" and any shared parent or sibling name is refused. */
int hoa_cgroup_path_matches_run(const char *path, const char *run_id);

/* T10 keeps the hard watchdog deadline at or below 30 seconds. */
int hoa_timeout_ok(unsigned int timeout_seconds);

/* T17 self-check never reads a payload or executes a guest.  T18 smoke
 * requires the T06-bound static ELF. */
int hoa_run_mode_parse(const char *text);
int hoa_run_mode_uses_payload(int mode);

/* R07: the smoke payload must be a static ELF64 little-endian AArch64
 * executable: ET_EXEC, no PT_INTERP, no PT_DYNAMIC, no writable+executable
 * PT_LOAD, and an entry point inside an executable PT_LOAD.  The caller may
 * pass just the first HOA_ELF_PREFIX_BYTES bytes. */
int hoa_static_elf64_aarch64(const unsigned char *buf, size_t len);

/* 0 < memory <= memsw <= budget <= 2 GiB, with exact v1 readback values. */
int hoa_limits_ok(const struct hoa_limits *limits);

/* RootFS is a RAM tmpfs of at most 32 MiB; the payload must fit with room to
 * spare (strictly smaller than the filesystem). */
int hoa_rootfs_size_ok(unsigned long long bytes);
int hoa_payload_size_ok(unsigned long long payload_bytes,
			unsigned long long rootfs_bytes);

/* Parse a cgroup.procs snapshot.  A read that filled the buffer without
 * reaching EOF is rejected as incomplete, never silently truncated. */
int hoa_parse_member_table(const char *buf, size_t len, int eof, pid_t *out,
			   size_t cap, size_t *count);

/* Read a whole file (normally cgroup.procs, mountinfo or /proc/<pid>/stat).
 * Sets *eof=1 only after read() returned 0.  A file that fills the buffer
 * without EOF is refused with errno=E2BIG and *eof=0; short reads and EINTR
 * are retried, never treated as a complete table.  Returns the length, or -1
 * with errno. */
int hoa_read_file_complete(const char *path, char *buf, size_t cap, int *eof);

/* Exact set comparison: missing, extra or duplicate members are refused. */
int hoa_members_match(const pid_t *pids, size_t count, const pid_t *expected,
		      size_t expected_count);

/* Scan a complete mountinfo snapshot; any shared:/master: propagation or an
 * incomplete read is refused. */
int hoa_mount_table_private(const char *buf, size_t len, int eof);

/* Parse /proc/<pid>/stat without trusting comm: field 22 is starttime. */
int hoa_parse_proc_stat(const char *buf, size_t len, pid_t *pid,
			pid_t *ppid, unsigned long long *start_time_ticks);

/* PID reuse guard: a matching PID with a different start time is stale and
 * must never be signalled. */
enum hoa_kill_role hoa_kill_role(const struct hoa_member_identity *recorded,
				 size_t count, pid_t pid,
				 unsigned long long start_time_ticks,
				 pid_t self);

struct hoa_supervise_state {
	int child_wait_errno;
	int child_reaped;
	int child_status;
	int watchdog_reaped_before_stop;
	int watchdog_status;
	int watchdog_stop_errno;
	int watchdog_reaped;
	int watchdog_reap_errno;
	int control_lost;
};

struct hoa_supervise_result {
	int code;
	int reason;
};

/* Decide the launcher exit code.  A lost control channel, an interrupted or
 * failed wait, a watchdog that died before being stopped, or a watchdog
 * timeout can never produce success, even if the child status says zero. */
struct hoa_supervise_result hoa_supervise(const struct hoa_supervise_state *state);

/* Close every FD >= 3 up to the current limit, including descriptors above
 * 1023.  Returns HOA_GUARD_OK or HOA_GUARD_ERR_FD. */
int hoa_close_extra_fds(void);

#endif /* HOA_GUARD_H */
