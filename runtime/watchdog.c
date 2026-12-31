/* SPDX-License-Identifier: Apache-2.0
 *
 * Device-side local watchdog (todo.md T10, R06).  Compiled into the launcher
 * and run as a forked child before the guest PID namespace is created.
 *
 * BUILD_ONLY: this code is never executed on a device in T10.
 */

#include "watchdog.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/syscall.h>
#endif

#include "guard.h"

#define HOA_WATCHDOG_MAX_MEMBERS 8
#define HOA_WATCHDOG_MAX_LINE 128
#define HOA_WATCHDOG_PATH_MAX 640

static int read_member_table(const char *cgroup_path, pid_t *pids,
			     size_t cap, size_t *count)
{
	char path[HOA_WATCHDOG_PATH_MAX];
	char buf[HOA_MAX_PID_TABLE_BYTES];
	int eof = 0;
	int length;

	if (snprintf(path, sizeof(path), "%s/cgroup.procs", cgroup_path) >=
	    (int)sizeof(path)) {
		errno = ENAMETOOLONG;
		return HOA_GUARD_ERR_MEMBER_TABLE;
	}
	length = hoa_read_file_complete(path, buf, sizeof(buf), &eof);
	if (length < 0) {
		if (!eof && errno == E2BIG)
			return HOA_GUARD_ERR_MEMBER_INCOMPLETE;
		return HOA_GUARD_ERR_MEMBER_TABLE;
	}
	return hoa_parse_member_table(buf, (size_t)length, eof, pids, cap,
				      count);
}

static int read_identity(pid_t pid, struct hoa_member_identity *identity)
{
	char path[64];
	char buf[1024];
	int eof = 0;
	int length;
	pid_t parsed_pid;
	unsigned long long start = 0;

	if (snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid) >=
	    (int)sizeof(path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	length = hoa_read_file_complete(path, buf, sizeof(buf), &eof);
	if (length < 0 || !eof)
		return -1;
	if (hoa_parse_proc_stat(buf, (size_t)length, &parsed_pid, NULL,
				&start) != HOA_GUARD_OK) {
		errno = EINVAL;
		return -1;
	}
	if (parsed_pid != pid || start == 0) {
		errno = EINVAL;
		return -1;
	}
	identity->pid = pid;
	identity->start_time_ticks = start;
	identity->valid = 1;
	return 0;
}

static long long monotonic_ms(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
		return -1;
	return (long long)now.tv_sec * 1000LL + (long long)now.tv_nsec / 1000000LL;
}

static int write_all(int fd, const char *data, size_t len)
{
	size_t done = 0;

	while (done < len) {
		ssize_t wrote = write(fd, data + done, len - done);

		if (wrote < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (wrote == 0) {
			errno = EIO;
			return -1;
		}
		done += (size_t)wrote;
	}
	return 0;
}

static int parse_guest_line(char *line, size_t len,
			    struct hoa_member_identity *identity)
{
	char *cursor;
	char *end = NULL;
	long pid;
	unsigned long long start = 0;

	if (line == NULL || identity == NULL || len < 8)
		return -1;
	if (line[len - 1] != '\n' || line[len] != '\0')
		return -1;
	if (strncmp(line, HOA_WATCHDOG_GUEST_TOKEN " ", 6) != 0)
		return -1;
	errno = 0;
	pid = strtol(line + 6, &end, 10);
	if (errno != 0 || end == line + 6 || pid <= 1 ||
	    pid > (long)INT_MAX || *end != ' ')
		return -1;
	cursor = end + 1;
	errno = 0;
	start = strtoull(cursor, &end, 10);
	if (errno != 0 || end == cursor || start == 0 || *end != '\n')
		return -1;
	if (end[1] != '\0')
		return -1;
	identity->pid = (pid_t)pid;
	identity->start_time_ticks = start;
	identity->valid = 1;
	return 0;
}

/* Wait for the launcher's GUEST line until the watchdog deadline.  Returns 0
 * on timeout (no guest seen), 1 when recorded, -1 on protocol/IO error, and
 * -2 when the control channel was lost before any guest line. */
static int wait_for_guest(int control_fd, long long deadline_ms,
			  struct hoa_member_identity *guest)
{
	char line[HOA_WATCHDOG_MAX_LINE];
	size_t used = 0;

	for (;;) {
		struct pollfd poll_fd;
		struct hoa_member_identity current;
		long long now_ms;
		long long remaining;
		int ready;

		now_ms = monotonic_ms();
		if (now_ms < 0)
			return -1;
		remaining = deadline_ms - now_ms;
		if (remaining <= 0)
			return 0;
		if (remaining > 60000)
			remaining = 60000;
		poll_fd.fd = control_fd;
		poll_fd.events = POLLIN;
		poll_fd.revents = 0;
		ready = poll(&poll_fd, 1, (int)remaining);
		if (ready < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (ready == 0)
			return 0;
		if (poll_fd.revents & (POLLERR | POLLNVAL)) {
			errno = EIO;
			return -1;
		}
		if (poll_fd.revents & (POLLIN | POLLHUP)) {
			ssize_t got = read(control_fd, line + used,
					   sizeof(line) - 1 - used);

			if (got < 0) {
				if (errno == EINTR)
					continue;
				return -1;
			}
			if (got == 0)
				return -2;
			used += (size_t)got;
			line[used] = '\0';
			if (memchr(line, '\n', used) == NULL) {
				if (used == sizeof(line) - 1) {
					errno = E2BIG;
					return -1;
				}
				continue;
			}
			if (parse_guest_line(line, used, guest) != 0) {
				errno = EINVAL;
				return -1;
			}
			if (read_identity(guest->pid, &current) != 0)
				return -1;
			if (current.start_time_ticks !=
			    guest->start_time_ticks) {
				errno = ESRCH;
				return -1;
			}
			return 1;
		}
	}
}

static int wait_until(long long deadline_ms)
{
	for (;;) {
		long long now_ms = monotonic_ms();
		long long remaining;
		struct timespec delay;
		long long slice;

		if (now_ms < 0)
			return -1;
		remaining = deadline_ms - now_ms;
		if (remaining <= 0)
			break;
		slice = remaining > 1000 ? 1000 : remaining;
		delay.tv_sec = (time_t)(slice / 1000);
		delay.tv_nsec = (long)((slice % 1000) * 1000000LL);
		if (nanosleep(&delay, NULL) != 0 && errno != EINTR)
			return -1;
	}
	return 0;
}

static int kill_identity(const struct hoa_member_identity *identity)
{
	struct hoa_member_identity current;

	if (identity == NULL || !identity->valid)
		return -2;
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
	{
		int pid_fd = (int)syscall(SYS_pidfd_open, identity->pid, 0);

		if (pid_fd >= 0) {
			long result;
			int saved;

			if (read_identity(identity->pid, &current) != 0 ||
			    current.start_time_ticks !=
				    identity->start_time_ticks) {
				close(pid_fd);
				return -2;
			}
			result = syscall(SYS_pidfd_send_signal, pid_fd, SIGKILL,
					 NULL, 0);
			saved = errno;
			close(pid_fd);
			if (result == 0 || saved == ESRCH)
				return 0;
			errno = saved;
			return -1;
		}
	}
#endif
	if (read_identity(identity->pid, &current) != 0 ||
	    current.start_time_ticks != identity->start_time_ticks)
		return -2;
	if (kill(identity->pid, SIGKILL) == 0 || errno == ESRCH)
		return 0;
	return -1;
}

static int reclaim(const char *cgroup_path,
		   const struct hoa_member_identity *recorded, size_t recorded_count,
		   pid_t self)
{
	pid_t members[HOA_WATCHDOG_MAX_MEMBERS];
	struct hoa_member_identity current;
	size_t count = 0;
	size_t i;
	int unexpected = 0;
	int killed = 0;

	if (read_member_table(cgroup_path, members,
			      HOA_WATCHDOG_MAX_MEMBERS, &count) != HOA_GUARD_OK)
		return HOA_WATCHDOG_EXIT_ERROR;
	for (i = 0; i < count; i++) {
		enum hoa_kill_role role;
		int result;

		if (members[i] == self)
			continue;
		if (read_identity(members[i], &current) != 0) {
			unexpected = 1;
			continue;
		}
		role = hoa_kill_role(recorded, recorded_count, current.pid,
				     current.start_time_ticks, self);
		if (role == HOA_KILL_SPARED)
			continue;
		if (role != HOA_KILL_ALLOW) {
			unexpected = 1;
			continue;
		}
		result = kill_identity(&current);
		if (result == 0)
			killed++;
		else
			unexpected = 1;
	}
	if (unexpected)
		return HOA_WATCHDOG_EXIT_ERROR;
	if (killed == 0)
		return HOA_WATCHDOG_EXIT_TIMEOUT;
	return HOA_WATCHDOG_EXIT_TIMEOUT;
}

int hoa_watchdog_main(const char *cgroup_path, const char *run_id,
		      unsigned int timeout_seconds, int ready_fd, int control_fd)
{
	struct hoa_member_identity recorded[2];
	struct hoa_member_identity guest;
	pid_t members[HOA_WATCHDOG_MAX_MEMBERS];
	pid_t expected[2];
	pid_t self;
	pid_t launcher;
	size_t count = 0;
	long long deadline_ms;
	int guest_state = 0;
	int control_lost = 0;
	int result;

	if (cgroup_path == NULL ||
	    hoa_cgroup_path_matches_run(cgroup_path, run_id) != HOA_GUARD_OK)
		return HOA_WATCHDOG_EXIT_ERROR;
	if (hoa_timeout_ok(timeout_seconds) != HOA_GUARD_OK)
		return HOA_WATCHDOG_EXIT_ERROR;
	(void)signal(SIGPIPE, SIG_IGN);

	self = getpid();
	launcher = getppid();
	if (self <= 1 || launcher <= 1)
		return HOA_WATCHDOG_EXIT_ERROR;
	if (read_member_table(cgroup_path, members,
			      HOA_WATCHDOG_MAX_MEMBERS, &count) != HOA_GUARD_OK)
		return HOA_WATCHDOG_EXIT_ERROR;
	expected[0] = launcher;
	expected[1] = self;
	if (hoa_members_match(members, count, expected, 2) != HOA_GUARD_OK)
		return HOA_WATCHDOG_EXIT_ERROR;

	memset(recorded, 0, sizeof(recorded));
	recorded[0].is_target = 0;
	if (read_identity(launcher, &recorded[0]) != 0)
		return HOA_WATCHDOG_EXIT_ERROR;

	if (ready_fd >= 0) {
		if (write_all(ready_fd, HOA_WATCHDOG_READY_TOKEN,
			      strlen(HOA_WATCHDOG_READY_TOKEN)) != 0) {
			close(ready_fd);
			return HOA_WATCHDOG_EXIT_ERROR;
		}
		close(ready_fd);
	}

	deadline_ms = monotonic_ms();
	if (deadline_ms < 0)
		return HOA_WATCHDOG_EXIT_ERROR;
	deadline_ms += (long long)timeout_seconds * 1000LL;
	if (deadline_ms < (long long)timeout_seconds * 1000LL)
		return HOA_WATCHDOG_EXIT_ERROR;

	memset(&guest, 0, sizeof(guest));
	if (control_fd >= 0) {
		guest_state = wait_for_guest(control_fd, deadline_ms, &guest);
		close(control_fd);
		if (guest_state < 0)
			control_lost = 1;
	}
	if (control_lost) {
		deadline_ms = monotonic_ms();
	} else {
		if (guest_state == 1) {
			guest.is_target = 1;
			recorded[1] = guest;
		}
		if (wait_until(deadline_ms) != 0)
			return HOA_WATCHDOG_EXIT_ERROR;
	}

	fprintf(stderr, "HOA_WATCHDOG_TIMEOUT cgroup=%s\n", cgroup_path);
	result = reclaim(cgroup_path, recorded,
			 guest_state == 1 ? 2 : 1, self);
	if (control_lost)
		return HOA_WATCHDOG_EXIT_ERROR;
	return result;
}
