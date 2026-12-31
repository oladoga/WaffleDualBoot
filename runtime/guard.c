/* SPDX-License-Identifier: Apache-2.0
 *
 * T10/R06 pure guards.  No Linux-only headers are used here so the host
 * compiler can run the same logic against a simulated backend.
 */

#include "guard.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/syscall.h>
#endif

#include "watchdog.h"

static int ascii_digits(const char *buf, size_t len, unsigned long long *out)
{
	unsigned long long value = 0;
	size_t i;

	if (len == 0)
		return -1;
	for (i = 0; i < len; i++) {
		unsigned int digit;

		if (buf[i] < '0' || buf[i] > '9')
			return -1;
		digit = (unsigned int)(buf[i] - '0');
		if (value > (ULLONG_MAX - digit) / 10ULL)
			return -1;
		value = value * 10ULL + digit;
	}
	*out = value;
	return 0;
}

static int safe_run_id(const char *run_id)
{
	size_t len;
	size_t i;

	if (run_id == NULL)
		return -1;
	len = strlen(run_id);
	if (len == 0)
		return -1;
	if (strcmp(run_id, ".") == 0 || strcmp(run_id, "..") == 0)
		return -1;
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)run_id[i];

		if (c <= ' ' || c == 0x7f || c == '/' || c == '\\')
			return -1;
	}
	return 0;
}

static int safe_cgroup_path(const char *path, size_t path_len)
{
	size_t offset = 1;

	if (path_len == 0 || path_len >= HOA_CGROUP_PATH_MAX)
		return -1;
	if (path[0] != '/' || path[path_len - 1] == '/')
		return -1;
	while (offset < path_len) {
		const char *slash = memchr(path + offset, '/',
					   path_len - offset);
		size_t start = offset;
		size_t end;

		if (slash == NULL)
			end = path_len;
		else
			end = (size_t)(slash - path);
		if (end == start)
			return -1;
		if (end - start == 1 && path[start] == '.')
			return -1;
		if (end - start == 2 && path[start] == '.' && path[start + 1] == '.')
			return -1;
		for (size_t i = start; i < end; i++) {
			unsigned char c = (unsigned char)path[i];

			if (c < ' ' || c == 0x7f || c == '\\')
				return -1;
		}
		if (slash == NULL)
			break;
		offset = end + 1;
	}
	return 0;
}

int hoa_cgroup_path_matches_run(const char *path, const char *run_id)
{
	const char *base;
	size_t path_len;

	if (path == NULL || run_id == NULL)
		return HOA_GUARD_ERR_NULL;
	path_len = strlen(path);
	if (safe_run_id(run_id) != 0)
		return HOA_GUARD_ERR_RUN_ID;
	if (safe_cgroup_path(path, path_len) != 0)
		return HOA_GUARD_ERR_PATH;
	base = strrchr(path, '/');
	if (base == NULL || base[1] == '\0')
		return HOA_GUARD_ERR_PATH;
	if (strcmp(base + 1, run_id) != 0)
		return HOA_GUARD_ERR_RUN_ID;
	return HOA_GUARD_OK;
}

int hoa_timeout_ok(unsigned int timeout_seconds)
{
	if (timeout_seconds == 0 || timeout_seconds > HOA_TIMEOUT_MAX_SECONDS)
		return HOA_GUARD_ERR_TIMEOUT;
	return HOA_GUARD_OK;
}

int hoa_run_mode_parse(const char *text)
{
	if (text == NULL)
		return HOA_RUN_MODE_INVALID;
	if (strcmp(text, "selfcheck") == 0)
		return HOA_RUN_MODE_SELFCHECK;
	if (strcmp(text, "smoke") == 0)
		return HOA_RUN_MODE_SMOKE;
	return HOA_RUN_MODE_INVALID;
}

int hoa_run_mode_uses_payload(int mode)
{
	if (mode == HOA_RUN_MODE_SMOKE)
		return 1;
	if (mode == HOA_RUN_MODE_SELFCHECK)
		return 0;
	return -1;
}

/* AArch64 uses ELF64 little-endian (EI_DATA == 1); every header and
 * program-header field below is decoded in that byte order. */
static unsigned int read_le16(const unsigned char *p)
{
	return (unsigned int)p[0] | ((unsigned int)p[1] << 8);
}

static unsigned int read_le32(const unsigned char *p)
{
	return (unsigned int)p[0] | ((unsigned int)p[1] << 8) |
	       ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

static unsigned long long read_le64(const unsigned char *p)
{
	unsigned long long value = 0;
	unsigned int i;

	for (i = 0; i < 8; i++)
		value |= (unsigned long long)p[i] << (8u * i);
	return value;
}

int hoa_static_elf64_aarch64(const unsigned char *buf, size_t len)
{
	unsigned long long entry;
	unsigned long long phoff;
	unsigned int phnum;
	unsigned int phentsize;
	unsigned int i;
	unsigned int loads = 0;
	unsigned int exec_loads = 0;
	int entry_covered = 0;

	if (buf == NULL)
		return HOA_GUARD_ERR_NULL;
	if (len < 64)
		return HOA_GUARD_ERR_ELF;
	if (buf[0] != 0x7f || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F')
		return HOA_GUARD_ERR_ELF;
	if (buf[4] != 2 || buf[5] != 1 || buf[6] != 1)
		return HOA_GUARD_ERR_ELF;
	if (read_le16(buf + 16) != 2) /* ET_EXEC: never a shared object */
		return HOA_GUARD_ERR_ELF;
	if (read_le16(buf + 18) != 183) /* EM_AARCH64 */
		return HOA_GUARD_ERR_ELF_MACHINE;
	if (read_le32(buf + 20) != 1)
		return HOA_GUARD_ERR_ELF;
	if (read_le16(buf + 52) != 64 || read_le16(buf + 54) != 56)
		return HOA_GUARD_ERR_ELF;
	entry = read_le64(buf + 24);
	phoff = read_le64(buf + 32);
	phnum = read_le16(buf + 56);
	phentsize = read_le16(buf + 54);
	if (phnum == 0 || phnum > HOA_ELF_MAX_PHDRS || phoff < 64 ||
	    phoff > len || (unsigned long long)phnum > (len - phoff) / phentsize)
		return HOA_GUARD_ERR_ELF;

	for (i = 0; i < phnum; i++) {
		const unsigned char *ph = buf + phoff + (unsigned long long)i * phentsize;
		unsigned int type = read_le32(ph);
		unsigned int flags = read_le32(ph + 4);

		if (type == 2 || type == 3) /* PT_DYNAMIC / PT_INTERP */
			return HOA_GUARD_ERR_ELF_DYNAMIC;
		if (type == 1) { /* PT_LOAD */
			unsigned long long vaddr = read_le64(ph + 16);
			unsigned long long memsz = read_le64(ph + 40);

			loads++;
			if ((flags & 0x3u) == 0x3u)
				return HOA_GUARD_ERR_ELF_RWE;
			if ((flags & 0x1u) != 0) {
				exec_loads++;
				if (entry >= vaddr && entry - vaddr < memsz)
					entry_covered = 1;
			}
		}
	}
	if (loads == 0 || exec_loads == 0 || !entry_covered)
		return HOA_GUARD_ERR_ELF;
	return HOA_GUARD_OK;
}

int hoa_limits_ok(const struct hoa_limits *limits)
{
	if (limits == NULL)
		return HOA_GUARD_ERR_NULL;
	if (limits->budget_bytes == 0 ||
	    limits->budget_bytes > HOA_HARD_BUDGET_BYTES)
		return HOA_GUARD_ERR_BUDGET;
	if (limits->memory_bytes == 0 ||
	    limits->memory_bytes > limits->budget_bytes)
		return HOA_GUARD_ERR_MEMORY;
	if (limits->memsw_bytes == 0 ||
	    limits->memsw_bytes < limits->memory_bytes ||
	    limits->memsw_bytes > limits->budget_bytes)
		return HOA_GUARD_ERR_MEMSW;
	if (!limits->readback_present)
		return HOA_GUARD_ERR_READBACK;
	if (limits->memory_readback_bytes != limits->memory_bytes)
		return HOA_GUARD_ERR_READBACK;
	if (limits->memsw_readback_bytes != limits->memsw_bytes)
		return HOA_GUARD_ERR_READBACK;
	return HOA_GUARD_OK;
}

int hoa_rootfs_size_ok(unsigned long long bytes)
{
	if (bytes == 0 || bytes > HOA_ROOTFS_MAX_BYTES)
		return HOA_GUARD_ERR_ROOTFS;
	return HOA_GUARD_OK;
}

int hoa_payload_size_ok(unsigned long long payload_bytes,
			unsigned long long rootfs_bytes)
{
	if (payload_bytes == 0 || rootfs_bytes == 0 ||
	    payload_bytes >= rootfs_bytes)
		return HOA_GUARD_ERR_PAYLOAD;
	if (hoa_rootfs_size_ok(rootfs_bytes) != HOA_GUARD_OK)
		return HOA_GUARD_ERR_ROOTFS;
	return HOA_GUARD_OK;
}

int hoa_read_file_complete(const char *path, char *buf, size_t cap, int *eof)
{
	int fd;
	size_t total = 0;

	if (path == NULL || buf == NULL || eof == NULL || cap < 2 ||
	    cap > (size_t)INT_MAX) {
		errno = EINVAL;
		return -1;
	}
	*eof = 0;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	for (;;) {
		ssize_t got;

		if (total == cap - 1) {
			char extra;

			got = read(fd, &extra, 1);
			if (got > 0) {
				close(fd);
				errno = E2BIG;
				return -1;
			}
			if (got < 0) {
				if (errno == EINTR)
					continue;
				close(fd);
				return -1;
			}
			*eof = 1;
			break;
		}
		got = read(fd, buf + total, cap - 1 - total);
		if (got < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		if (got == 0) {
			*eof = 1;
			break;
		}
		total += (size_t)got;
	}
	close(fd);
	buf[total] = '\0';
	return (int)total;
}

static int member_seen(const pid_t *pids, size_t count, pid_t candidate)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (pids[i] == candidate)
			return 1;
	return 0;
}

int hoa_parse_member_table(const char *buf, size_t len, int eof, pid_t *out,
			   size_t cap, size_t *count)
{
	size_t offset = 0;
	size_t used = 0;

	if (buf == NULL || out == NULL || count == NULL)
		return HOA_GUARD_ERR_NULL;
	*count = 0;
	if (len == 0)
		return HOA_GUARD_ERR_MEMBER_TABLE;
	if (!eof)
		return HOA_GUARD_ERR_MEMBER_INCOMPLETE;
	if (buf[len - 1] != '\n')
		return HOA_GUARD_ERR_MEMBER_INCOMPLETE;

	while (offset < len) {
		const char *line = buf + offset;
		const char *newline = memchr(line, '\n', len - offset);
		size_t line_len;
		unsigned long long value;

		if (newline == NULL)
			return HOA_GUARD_ERR_MEMBER_INCOMPLETE;
		line_len = (size_t)(newline - line);
		if (line_len == 0)
			return HOA_GUARD_ERR_MEMBER_MALFORMED;
		if (ascii_digits(line, line_len, &value) != 0 || value <= 1 ||
		    value > (unsigned long long)INT_MAX)
			return HOA_GUARD_ERR_MEMBER_MALFORMED;
		if (used >= cap)
			return HOA_GUARD_ERR_MEMBER_TABLE;
		if (member_seen(out, used, (pid_t)value))
			return HOA_GUARD_ERR_MEMBER_MALFORMED;
		out[used++] = (pid_t)value;
		offset += line_len + 1;
	}
	*count = used;
	return HOA_GUARD_OK;
}

int hoa_members_match(const pid_t *pids, size_t count, const pid_t *expected,
		      size_t expected_count)
{
	size_t i;
	size_t j;

	if ((count != 0 && pids == NULL) ||
	    (expected_count != 0 && expected == NULL))
		return HOA_GUARD_ERR_NULL;
	if (count != expected_count)
		return count < expected_count ? HOA_GUARD_ERR_MEMBER_MISSING
					      : HOA_GUARD_ERR_MEMBER_UNEXPECTED;
	for (i = 0; i < expected_count; i++) {
		for (j = 0; j < i; j++)
			if (expected[j] == expected[i])
				return HOA_GUARD_ERR_MEMBER_MALFORMED;
		if (!member_seen(pids, count, expected[i]))
			return HOA_GUARD_ERR_MEMBER_MISSING;
	}
	return HOA_GUARD_OK;
}

static int contains_bytes(const char *buf, size_t len, const char *needle)
{
	size_t needle_len = strlen(needle);
	size_t i;

	if (needle_len == 0 || needle_len > len)
		return 0;
	for (i = 0; i + needle_len <= len; i++)
		if (memcmp(buf + i, needle, needle_len) == 0)
			return 1;
	return 0;
}

int hoa_mount_table_private(const char *buf, size_t len, int eof)
{
	if (buf == NULL)
		return HOA_GUARD_ERR_NULL;
	if (len == 0)
		return HOA_GUARD_ERR_MOUNT_TABLE;
	if (!eof || buf[len - 1] != '\n')
		return HOA_GUARD_ERR_MOUNT_INCOMPLETE;
	if (contains_bytes(buf, len, " shared:") ||
	    contains_bytes(buf, len, " master:"))
		return HOA_GUARD_ERR_MOUNT_SHARED;
	return HOA_GUARD_OK;
}

static int next_token(const char *buf, size_t len, size_t *offset,
		      const char **token, size_t *token_len)
{
	size_t at = *offset;

	while (at < len && (buf[at] == ' ' || buf[at] == '\t' ||
			    buf[at] == '\n'))
		at++;
	if (at >= len)
		return -1;
	*token = buf + at;
	*token_len = 0;
	while (at + *token_len < len) {
		char c = buf[at + *token_len];

		if (c == ' ' || c == '\t' || c == '\n')
			break;
		(*token_len)++;
	}
	*offset = at + *token_len;
	return 0;
}

int hoa_parse_proc_stat(const char *buf, size_t len, pid_t *pid, pid_t *ppid,
			unsigned long long *start_time_ticks)
{
	const char *open_paren;
	const char *close_paren = NULL;
	size_t i;
	size_t offset;
	unsigned long long parsed_pid = 0;
	unsigned long long parsed_ppid = 0;
	unsigned long long parsed_start = 0;
	int token_index;
	int have_ppid = 0;
	int have_start = 0;

	if (buf == NULL || len == 0)
		return HOA_GUARD_ERR_NULL;
	open_paren = memchr(buf, '(', len);
	if (open_paren == NULL || open_paren == buf)
		return HOA_GUARD_ERR_STAT;
	for (i = len; i > (size_t)(open_paren - buf); i--) {
		if (buf[i - 1] == ')') {
			close_paren = buf + i - 1;
			break;
		}
	}
	if (close_paren == NULL || close_paren < open_paren)
		return HOA_GUARD_ERR_STAT;

	{
		size_t prefix_len = (size_t)(open_paren - buf);
		size_t digits = 0;

		while (digits < prefix_len && buf[digits] >= '0' &&
		       buf[digits] <= '9')
			digits++;
		if (digits == 0)
			return HOA_GUARD_ERR_STAT;
		if (ascii_digits(buf, digits, &parsed_pid) != 0 ||
		    parsed_pid == 0 || parsed_pid > (unsigned long long)INT_MAX)
			return HOA_GUARD_ERR_STAT;
		while (digits < prefix_len && buf[digits] == ' ')
			digits++;
		if (digits != prefix_len)
			return HOA_GUARD_ERR_STAT;
	}

	offset = (size_t)(close_paren - buf) + 1;
	for (token_index = 0; token_index < 20; token_index++) {
		const char *token = NULL;
		size_t token_len = 0;

		if (next_token(buf, len, &offset, &token, &token_len) != 0)
			return HOA_GUARD_ERR_STAT;
		if (token_index == 1) {
			if (ascii_digits(token, token_len, &parsed_ppid) != 0 ||
			    parsed_ppid > (unsigned long long)INT_MAX)
				return HOA_GUARD_ERR_STAT;
			have_ppid = 1;
		}
		if (token_index == 19) {
			if (ascii_digits(token, token_len, &parsed_start) != 0 ||
			    parsed_start == 0)
				return HOA_GUARD_ERR_STAT;
			have_start = 1;
		}
	}
	if (!have_ppid || !have_start)
		return HOA_GUARD_ERR_STAT;
	if (pid != NULL)
		*pid = (pid_t)parsed_pid;
	if (ppid != NULL)
		*ppid = (pid_t)parsed_ppid;
	if (start_time_ticks != NULL)
		*start_time_ticks = parsed_start;
	return HOA_GUARD_OK;
}

enum hoa_kill_role hoa_kill_role(const struct hoa_member_identity *recorded,
				 size_t count, pid_t pid,
				 unsigned long long start_time_ticks,
				 pid_t self)
{
	size_t i;

	if (pid == self)
		return HOA_KILL_SELF;
	if (recorded == NULL)
		return HOA_KILL_UNKNOWN;
	for (i = 0; i < count; i++) {
		if (!recorded[i].valid || recorded[i].pid != pid)
			continue;
		if (recorded[i].start_time_ticks != start_time_ticks)
			return HOA_KILL_STALE;
		if (!recorded[i].is_target)
			return HOA_KILL_SPARED;
		return HOA_KILL_ALLOW;
	}
	return HOA_KILL_UNKNOWN;
}

static struct hoa_supervise_result supervise_result(int code, int reason)
{
	struct hoa_supervise_result result;

	result.code = code;
	result.reason = reason;
	return result;
}

struct hoa_supervise_result hoa_supervise(const struct hoa_supervise_state *state)
{
	int child_code;
	int watchdog_code;

	if (state == NULL)
		return supervise_result(HOA_SUPERVISE_EXIT_INVALID,
					HOA_SUPERVISE_INVALID);
	if (state->control_lost)
		return supervise_result(HOA_SUPERVISE_EXIT_CONTROL,
					HOA_SUPERVISE_CONTROL_LOST);
	if (state->child_wait_errno != 0)
		return supervise_result(HOA_SUPERVISE_EXIT_WAIT,
					HOA_SUPERVISE_WAIT_ERROR);
	if (!state->child_reaped)
		return supervise_result(HOA_SUPERVISE_EXIT_WAIT,
					HOA_SUPERVISE_WAIT_ERROR);
	if (state->watchdog_reaped_before_stop) {
		if (WIFEXITED(state->watchdog_status) &&
		    WEXITSTATUS(state->watchdog_status) ==
			    HOA_WATCHDOG_EXIT_TIMEOUT)
			return supervise_result(HOA_SUPERVISE_EXIT_WATCHDOG,
						HOA_SUPERVISE_TIMEOUT);
		return supervise_result(HOA_SUPERVISE_EXIT_WATCHDOG,
					HOA_SUPERVISE_WATCHDOG_EARLY);
	}
	if (state->watchdog_stop_errno != 0)
		return supervise_result(HOA_SUPERVISE_EXIT_WATCHDOG,
					HOA_SUPERVISE_WATCHDOG_STOP);
	if (!state->watchdog_reaped || state->watchdog_reap_errno != 0)
		return supervise_result(HOA_SUPERVISE_EXIT_WATCHDOG,
					HOA_SUPERVISE_WATCHDOG_REAP);

	if (WIFEXITED(state->watchdog_status)) {
		watchdog_code = WEXITSTATUS(state->watchdog_status);
		if (watchdog_code == HOA_WATCHDOG_EXIT_TIMEOUT)
			return supervise_result(HOA_SUPERVISE_EXIT_WATCHDOG,
						HOA_SUPERVISE_TIMEOUT);
		if (watchdog_code != 0)
			return supervise_result(HOA_SUPERVISE_EXIT_WATCHDOG,
						HOA_SUPERVISE_WATCHDOG_EARLY);
		return supervise_result(HOA_SUPERVISE_EXIT_WATCHDOG,
					HOA_SUPERVISE_TIMEOUT);
	}
	if (WIFSIGNALED(state->watchdog_status)) {
		if (WTERMSIG(state->watchdog_status) != SIGTERM)
			return supervise_result(HOA_SUPERVISE_EXIT_WATCHDOG,
						HOA_SUPERVISE_WATCHDOG_EARLY);
	} else {
		return supervise_result(HOA_SUPERVISE_EXIT_WATCHDOG,
					HOA_SUPERVISE_WATCHDOG_EARLY);
	}

	if (WIFEXITED(state->child_status)) {
		child_code = WEXITSTATUS(state->child_status);
		if (child_code == 0)
			return supervise_result(0, HOA_SUPERVISE_OK);
		return supervise_result(child_code, HOA_SUPERVISE_CHILD_EXIT);
	}
	if (WIFSIGNALED(state->child_status))
		return supervise_result(128 + WTERMSIG(state->child_status),
					HOA_SUPERVISE_CHILD_SIGNAL);
	return supervise_result(HOA_SUPERVISE_EXIT_INVALID,
				HOA_SUPERVISE_INVALID);
}

int hoa_close_extra_fds(void)
{
	struct rlimit limit;
	unsigned long long maximum;
	unsigned long long fd;

#if defined(__linux__) && defined(SYS_close_range)
	if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0)
		return HOA_GUARD_OK;
#endif
	if (getrlimit(RLIMIT_NOFILE, &limit) != 0)
		return HOA_GUARD_ERR_FD;
	if (limit.rlim_cur == RLIM_INFINITY)
		maximum = 1ULL << 20;
	else
		maximum = (unsigned long long)limit.rlim_cur;
	for (fd = 3; fd < maximum; fd++)
		(void)close((int)fd);
	return HOA_GUARD_OK;
}
