/* SPDX-License-Identifier: Apache-2.0
 *
 * T10/R06 native guard tests.  This is a real executable compiled by the host
 * compiler; it drives guard.c with simulated tables, limits and identities.
 * It is deliberately not built into the device launcher.
 */

#include "guard.h"
#include "sha256.h"
#include "watchdog.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static int checks;

#define CHECK(cond)                                                            \
	do {                                                                   \
		checks++;                                                      \
		if (!(cond)) {                                                 \
			fprintf(stderr, "NATIVE_GUARD_FAIL %s:%d %s\n",         \
				__FILE__, __LINE__, #cond);                    \
			return 1;                                              \
		}                                                              \
	} while (0)

static int test_cgroup_path(void)
{
	CHECK(hoa_cgroup_path_matches_run(
		      "/sys/fs/cgroup/memory/hoa-p1/run-1", "run-1") ==
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/", "run-1") != HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/cgroup/memory/hoa-p1",
					  "run-1") != HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run(
		      "/sys/fs/cgroup/memory/hoa-p1/run-1/", "run-1") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("sys/fs/cgroup/run-1", "run-1") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("//sys/fs/cgroup/run-1", "run-1") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/cgroup/../run-1", "run-1") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/cgroup/run-1", "") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/cgroup/run/1", "run/1") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/cgroup/run-1", "run-1") ==
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/cgroup/..", "..") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/cgroup/.", ".") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/cgroup/run 1", "run 1") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/cgroup/run\\1", "run\\1") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/./run-1", "run-1") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys//cgroup/run-1", "run-1") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/cgroup/run-1\n", "run-1") !=
	      HOA_GUARD_OK);
	CHECK(hoa_cgroup_path_matches_run("/sys/fs/cgroup/run-1", "run-2") !=
	      HOA_GUARD_OK);
	return 0;
}

static int test_timeout(void)
{
	CHECK(hoa_timeout_ok(0) != HOA_GUARD_OK);
	CHECK(hoa_timeout_ok(1) == HOA_GUARD_OK);
	CHECK(hoa_timeout_ok(30) == HOA_GUARD_OK);
	CHECK(hoa_timeout_ok(31) != HOA_GUARD_OK);
	CHECK(hoa_timeout_ok(600) != HOA_GUARD_OK);
	return 0;
}

static struct hoa_limits limits_of(unsigned long long memory,
				   unsigned long long memsw,
				   unsigned long long budget)
{
	struct hoa_limits limits;

	memset(&limits, 0, sizeof(limits));
	limits.memory_bytes = memory;
	limits.memsw_bytes = memsw;
	limits.budget_bytes = budget;
	limits.memory_readback_bytes = memory;
	limits.memsw_readback_bytes = memsw;
	limits.readback_present = 1;
	return limits;
}

static int test_limits(void)
{
	struct hoa_limits limits;

	limits = limits_of(128ull << 20, 128ull << 20, 128ull << 20);
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_OK);
	limits = limits_of(64ull << 20, 128ull << 20, 128ull << 20);
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_OK);
	limits = limits_of(0, 128ull << 20, 128ull << 20);
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_ERR_MEMORY);
	limits = limits_of(128ull << 20, 0, 128ull << 20);
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_ERR_MEMSW);
	limits = limits_of(128ull << 20, 64ull << 20, 128ull << 20);
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_ERR_MEMSW);
	limits = limits_of(128ull << 20, 128ull << 20, 64ull << 20);
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_ERR_MEMORY);
	limits = limits_of(64ull << 20, 128ull << 20, 64ull << 20);
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_ERR_MEMSW);
	limits = limits_of(1ull << 30, 1ull << 30, (2ull << 30) + 1);
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_ERR_BUDGET);
	limits = limits_of(128ull << 20, 128ull << 20, 128ull << 20);
	limits.memory_readback_bytes += 1;
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_ERR_READBACK);
	limits = limits_of(128ull << 20, 128ull << 20, 128ull << 20);
	limits.memsw_readback_bytes += 1;
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_ERR_READBACK);
	limits = limits_of(128ull << 20, 128ull << 20, 128ull << 20);
	limits.readback_present = 0;
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_ERR_READBACK);
	limits = limits_of(2ull << 30, 2ull << 30, 2ull << 30);
	CHECK(hoa_limits_ok(&limits) == HOA_GUARD_OK);
	return 0;
}

static int test_rootfs(void)
{
	CHECK(hoa_rootfs_size_ok(HOA_ROOTFS_MAX_BYTES) == HOA_GUARD_OK);
	CHECK(hoa_rootfs_size_ok(HOA_ROOTFS_MAX_BYTES + 1) ==
	      HOA_GUARD_ERR_ROOTFS);
	CHECK(hoa_rootfs_size_ok(0) != HOA_GUARD_OK);
	CHECK(hoa_payload_size_ok(24ull << 20, 32ull << 20) == HOA_GUARD_OK);
	CHECK(hoa_payload_size_ok(32ull << 20, 32ull << 20) ==
	      HOA_GUARD_ERR_PAYLOAD);
	CHECK(hoa_payload_size_ok(0, 32ull << 20) == HOA_GUARD_ERR_PAYLOAD);
	CHECK(hoa_payload_size_ok(1, 0) == HOA_GUARD_ERR_PAYLOAD);
	return 0;
}

static int test_members(void)
{
	pid_t out[8];
	size_t count = 0;
	pid_t one[] = { 100 };
	pid_t two[] = { 100, 200 };
	pid_t duplicate[] = { 100, 100 };

	CHECK(hoa_parse_member_table("100\n200\n", 8, 1, out, 8, &count) ==
	      HOA_GUARD_OK);
	CHECK(count == 2 && out[0] == 100 && out[1] == 200);
	CHECK(hoa_parse_member_table("100\n200\n", 8, 0, out, 8, &count) ==
	      HOA_GUARD_ERR_MEMBER_INCOMPLETE);
	CHECK(hoa_parse_member_table("100\n200", 7, 1, out, 8, &count) ==
	      HOA_GUARD_ERR_MEMBER_INCOMPLETE);
	CHECK(hoa_parse_member_table("100\nabc\n", 8, 1, out, 8, &count) ==
	      HOA_GUARD_ERR_MEMBER_MALFORMED);
	CHECK(hoa_parse_member_table("100\n100\n", 8, 1, out, 8, &count) ==
	      HOA_GUARD_ERR_MEMBER_MALFORMED);
	CHECK(hoa_parse_member_table("\n", 1, 1, out, 8, &count) ==
	      HOA_GUARD_ERR_MEMBER_MALFORMED);
	CHECK(hoa_parse_member_table("0\n", 2, 1, out, 8, &count) ==
	      HOA_GUARD_ERR_MEMBER_MALFORMED);
	CHECK(hoa_parse_member_table("2147483648\n", 11, 1, out, 8, &count) ==
	      HOA_GUARD_ERR_MEMBER_MALFORMED);
	CHECK(hoa_parse_member_table("100\n200\n", 8, 1, out, 1, &count) ==
	      HOA_GUARD_ERR_MEMBER_TABLE);
	CHECK(hoa_members_match(one, 1, one, 1) == HOA_GUARD_OK);
	CHECK(hoa_members_match(two, 2, one, 1) ==
	      HOA_GUARD_ERR_MEMBER_UNEXPECTED);
	CHECK(hoa_members_match(&two[1], 1, one, 1) ==
	      HOA_GUARD_ERR_MEMBER_MISSING);
	CHECK(hoa_members_match(NULL, 0, one, 1) ==
	      HOA_GUARD_ERR_MEMBER_MISSING);
	CHECK(hoa_members_match(two, 2, duplicate, 2) ==
	      HOA_GUARD_ERR_MEMBER_MALFORMED);
	return 0;
}

static int test_read_complete(void)
{
	char path[] = "/tmp/hoa-guard-native-XXXXXX";
	char buf[16];
	pid_t pids[8];
	size_t count = 0;
	int eof = 0;
	int fd;
	int length;
	const char *table = "100\n200\n";
	const char *short_table = "100\n200";

	fd = mkstemp(path);
	CHECK(fd >= 0);
	CHECK(write(fd, table, strlen(table)) == (ssize_t)strlen(table));
	CHECK(close(fd) == 0);

	length = hoa_read_file_complete(path, buf, sizeof(buf), &eof);
	CHECK(length == (int)strlen(table) && eof == 1);
	CHECK(hoa_parse_member_table(buf, (size_t)length, eof, pids, 8,
				     &count) == HOA_GUARD_OK);
	CHECK(count == 2);

	/* Buffer exactly one byte short: the extra read sees data, so this is
	 * an incomplete snapshot, not a silently truncated table. */
	eof = 0;
	length = hoa_read_file_complete(path, buf, strlen(table), &eof);
	CHECK(length == -1 && errno == E2BIG && eof == 0);

	fd = open(path, O_WRONLY | O_TRUNC);
	CHECK(fd >= 0);
	CHECK(write(fd, short_table, strlen(short_table)) ==
	      (ssize_t)strlen(short_table));
	CHECK(close(fd) == 0);
	eof = 0;
	length = hoa_read_file_complete(path, buf, sizeof(buf), &eof);
	CHECK(length == (int)strlen(short_table) && eof == 1);
	CHECK(hoa_parse_member_table(buf, (size_t)length, eof, pids, 8,
				     &count) ==
	      HOA_GUARD_ERR_MEMBER_INCOMPLETE);

	fd = open(path, O_WRONLY | O_TRUNC);
	CHECK(fd >= 0);
	CHECK(close(fd) == 0);
	eof = 0;
	length = hoa_read_file_complete(path, buf, sizeof(buf), &eof);
	CHECK(length == 0 && eof == 1);
	CHECK(hoa_parse_member_table(buf, 0, eof, pids, 8, &count) ==
	      HOA_GUARD_ERR_MEMBER_TABLE);

	CHECK(hoa_read_file_complete("/nonexistent/hoa-guard", buf,
				     sizeof(buf), &eof) == -1);
	CHECK(unlink(path) == 0);
	return 0;
}

static int test_mount_table(void)
{
	const char *private_table =
		"36 25 0:32 / / rw,relatime - tmpfs tmpfs rw\n"
		"37 36 0:33 / /dev rw,nosuid - tmpfs tmpfs rw\n";
	const char *shared_table =
		"36 25 0:32 / / rw shared:1 - tmpfs tmpfs rw\n";
	const char *master_table =
		"36 25 0:32 / / rw master:7 - tmpfs tmpfs rw\n";

	CHECK(hoa_mount_table_private(private_table, strlen(private_table), 1) ==
	      HOA_GUARD_OK);
	CHECK(hoa_mount_table_private(shared_table, strlen(shared_table), 1) ==
	      HOA_GUARD_ERR_MOUNT_SHARED);
	CHECK(hoa_mount_table_private(master_table, strlen(master_table), 1) ==
	      HOA_GUARD_ERR_MOUNT_SHARED);
	CHECK(hoa_mount_table_private(private_table, strlen(private_table), 0) ==
	      HOA_GUARD_ERR_MOUNT_INCOMPLETE);
	CHECK(hoa_mount_table_private(private_table,
				      strlen(private_table) - 1, 1) ==
	      HOA_GUARD_ERR_MOUNT_INCOMPLETE);
	CHECK(hoa_mount_table_private("", 0, 1) ==
	      HOA_GUARD_ERR_MOUNT_TABLE);
	return 0;
}

static int test_proc_stat(void)
{
	const char *stat =
		"123 (init) S 1 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 "
		"987654 0 0\n";
	const char *paren_stat =
		"77 (a b) c) S 42 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 "
		"555 0 0\n";
	pid_t pid = 0;
	pid_t ppid = 0;
	unsigned long long start = 0;

	CHECK(hoa_parse_proc_stat(stat, strlen(stat), &pid, &ppid, &start) ==
	      HOA_GUARD_OK);
	CHECK(pid == 123 && ppid == 1 && start == 987654ULL);
	CHECK(hoa_parse_proc_stat(paren_stat, strlen(paren_stat), &pid, &ppid,
				  &start) == HOA_GUARD_OK);
	CHECK(pid == 77 && ppid == 42 && start == 555ULL);
	{
		const char *long_stat =
			"321 (init) S 1 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 "
			"9999999999 0 0\n";

		CHECK(hoa_parse_proc_stat(long_stat, strlen(long_stat), &pid,
					  &ppid, &start) == HOA_GUARD_OK);
		CHECK(pid == 321 && start == 9999999999ULL);
	}
	CHECK(hoa_parse_proc_stat("123 (init) S 1 0 0 0 -1 0 0 0 0\n",
				  strlen("123 (init) S 1 0 0 0 -1 0 0 0 0\n"),
				  &pid, &ppid, &start) ==
	      HOA_GUARD_ERR_STAT);
	CHECK(hoa_parse_proc_stat("not-a-stat", 10, &pid, &ppid, &start) ==
	      HOA_GUARD_ERR_STAT);
	return 0;
}

static int test_kill_role(void)
{
	struct hoa_member_identity recorded[2];

	memset(recorded, 0, sizeof(recorded));
	recorded[0].pid = 100;
	recorded[0].start_time_ticks = 10;
	recorded[0].valid = 1;
	recorded[0].is_target = 0;
	recorded[1].pid = 200;
	recorded[1].start_time_ticks = 20;
	recorded[1].valid = 1;
	recorded[1].is_target = 1;

	CHECK(hoa_kill_role(recorded, 2, 100, 10, 300) == HOA_KILL_SPARED);
	CHECK(hoa_kill_role(recorded, 2, 200, 20, 300) == HOA_KILL_ALLOW);
	CHECK(hoa_kill_role(recorded, 2, 100, 11, 300) == HOA_KILL_STALE);
	CHECK(hoa_kill_role(recorded, 2, 300, 30, 300) == HOA_KILL_SELF);
	CHECK(hoa_kill_role(recorded, 2, 400, 40, 300) == HOA_KILL_UNKNOWN);
	recorded[0].valid = 0;
	CHECK(hoa_kill_role(recorded, 2, 100, 10, 300) == HOA_KILL_UNKNOWN);
	return 0;
}

static struct hoa_supervise_state healthy_state(void)
{
	struct hoa_supervise_state state;

	memset(&state, 0, sizeof(state));
	state.child_reaped = 1;
	state.child_status = 0;
	state.watchdog_reaped = 1;
	state.watchdog_status = SIGTERM;
	return state;
}

static int test_supervise(void)
{
	struct hoa_supervise_state state;
	struct hoa_supervise_result result;

	state = healthy_state();
	result = hoa_supervise(&state);
	CHECK(result.code == 0 && result.reason == HOA_SUPERVISE_OK);

	state = healthy_state();
	state.control_lost = 1;
	result = hoa_supervise(&state);
	CHECK(result.code == HOA_SUPERVISE_EXIT_CONTROL);
	CHECK(result.reason == HOA_SUPERVISE_CONTROL_LOST);

	state = healthy_state();
	state.child_wait_errno = ECHILD;
	state.child_reaped = 0;
	result = hoa_supervise(&state);
	CHECK(result.code == HOA_SUPERVISE_EXIT_WAIT);
	CHECK(result.reason == HOA_SUPERVISE_WAIT_ERROR);

	state = healthy_state();
	state.child_wait_errno = EINTR;
	state.child_reaped = 0;
	result = hoa_supervise(&state);
	CHECK(result.code != 0);
	CHECK(result.reason == HOA_SUPERVISE_WAIT_ERROR);

	state = healthy_state();
	state.child_reaped = 0;
	result = hoa_supervise(&state);
	CHECK(result.code == HOA_SUPERVISE_EXIT_WAIT);

	state = healthy_state();
	state.watchdog_reaped_before_stop = 1;
	state.watchdog_status = HOA_WATCHDOG_EXIT_TIMEOUT;
	result = hoa_supervise(&state);
	CHECK(result.code != 0);
	CHECK(result.reason == HOA_SUPERVISE_TIMEOUT);

	state = healthy_state();
	state.watchdog_reaped_before_stop = 1;
	state.watchdog_status = HOA_WATCHDOG_EXIT_ERROR << 8;
	result = hoa_supervise(&state);
	CHECK(result.code == HOA_SUPERVISE_EXIT_WATCHDOG);
	CHECK(result.reason == HOA_SUPERVISE_WATCHDOG_EARLY);

	state = healthy_state();
	state.watchdog_stop_errno = ESRCH;
	result = hoa_supervise(&state);
	CHECK(result.code == HOA_SUPERVISE_EXIT_WATCHDOG);
	CHECK(result.reason == HOA_SUPERVISE_WATCHDOG_STOP);

	state = healthy_state();
	state.watchdog_reap_errno = ECHILD;
	result = hoa_supervise(&state);
	CHECK(result.code == HOA_SUPERVISE_EXIT_WATCHDOG);
	CHECK(result.reason == HOA_SUPERVISE_WATCHDOG_REAP);

	state = healthy_state();
	state.watchdog_status = HOA_WATCHDOG_EXIT_TIMEOUT;
	state.child_status = 9;
	result = hoa_supervise(&state);
	CHECK(result.code != 0);
	CHECK(result.reason == HOA_SUPERVISE_TIMEOUT);

	state = healthy_state();
	state.watchdog_status = HOA_WATCHDOG_EXIT_ERROR << 8;
	result = hoa_supervise(&state);
	CHECK(result.code == HOA_SUPERVISE_EXIT_WATCHDOG);

	state = healthy_state();
	state.child_status = 2 << 8;
	result = hoa_supervise(&state);
	CHECK(result.code == 2 && result.reason == HOA_SUPERVISE_CHILD_EXIT);

	state = healthy_state();
	state.child_status = 9;
	result = hoa_supervise(&state);
	CHECK(result.code == 137 && result.reason == HOA_SUPERVISE_CHILD_SIGNAL);

	state = healthy_state();
	state.watchdog_status = 0x7f;
	result = hoa_supervise(&state);
	CHECK(result.code == HOA_SUPERVISE_EXIT_WATCHDOG);

	state = healthy_state();
	state.child_status = 0x7f;
	result = hoa_supervise(&state);
	CHECK(result.code == HOA_SUPERVISE_EXIT_INVALID);
	return 0;
}

static int test_close_extra_fds(void)
{
	struct rlimit old_limit;
	struct rlimit new_limit;
	int low_fd;
	int high_fd;

	if (getrlimit(RLIMIT_NOFILE, &old_limit) != 0)
		return 1;
	new_limit = old_limit;
	if (new_limit.rlim_cur != RLIM_INFINITY && new_limit.rlim_cur < 4096)
		new_limit.rlim_cur = 4096;
	if (new_limit.rlim_max != RLIM_INFINITY && new_limit.rlim_cur > new_limit.rlim_max)
		new_limit.rlim_cur = new_limit.rlim_max;
	if (setrlimit(RLIMIT_NOFILE, &new_limit) != 0) {
		fprintf(stderr, "NATIVE_GUARD_FAIL setrlimit errno=%d\n", errno);
		return 1;
	}
	low_fd = open("/dev/null", O_RDONLY);
	CHECK(low_fd >= 3);
	high_fd = fcntl(low_fd, F_DUPFD, 3000);
	CHECK(high_fd >= 3000);
	CHECK(hoa_close_extra_fds() == HOA_GUARD_OK);
	errno = 0;
	CHECK(fcntl(low_fd, F_GETFD) == -1 && errno == EBADF);
	errno = 0;
	CHECK(fcntl(high_fd, F_GETFD) == -1 && errno == EBADF);
	CHECK(fcntl(STDOUT_FILENO, F_GETFD) != -1);
	CHECK(fcntl(STDERR_FILENO, F_GETFD) != -1);
	(void)setrlimit(RLIMIT_NOFILE, &old_limit);
	return 0;
}

static int test_sha256(void)
{
	static const char empty_hex[] =
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
	static const char abc_hex[] =
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
	static const char long_hex[] =
		"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
	const char *long_input =
		"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
	unsigned char digest[32];
	unsigned char parsed[32];
	char hex[65];
	struct hoa_sha256_ctx ctx;

	hoa_sha256("", 0, digest);
	hoa_sha256_hex(digest, hex);
	CHECK(strcmp(hex, empty_hex) == 0);

	hoa_sha256("abc", 3, digest);
	hoa_sha256_hex(digest, hex);
	CHECK(strcmp(hex, abc_hex) == 0);
	CHECK(hoa_sha256_parse_hex(hex, parsed) == 0);
	CHECK(memcmp(parsed, digest, sizeof(digest)) == 0);

	hoa_sha256_init(&ctx);
	hoa_sha256_update(&ctx, "a", 1);
	hoa_sha256_update(&ctx, "bc", 2);
	hoa_sha256_final(&ctx, digest);
	hoa_sha256_hex(digest, hex);
	CHECK(strcmp(hex, abc_hex) == 0);

	hoa_sha256(long_input, strlen(long_input), digest);
	hoa_sha256_hex(digest, hex);
	CHECK(strcmp(hex, long_hex) == 0);
	CHECK(hoa_sha256_parse_hex(hex, parsed) == 0);
	CHECK(memcmp(parsed, digest, sizeof(digest)) == 0);

	CHECK(hoa_sha256_parse_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
				   parsed) != 0);
	CHECK(hoa_sha256_parse_hex("abc", parsed) != 0);
	CHECK(hoa_sha256_parse_hex(NULL, parsed) != 0);
	return 0;
}

static void put_le16(unsigned char *p, unsigned int value)
{
	p[0] = (unsigned char)value;
	p[1] = (unsigned char)(value >> 8);
}

static void put_le32(unsigned char *p, unsigned int value)
{
	p[0] = (unsigned char)value;
	p[1] = (unsigned char)(value >> 8);
	p[2] = (unsigned char)(value >> 16);
	p[3] = (unsigned char)(value >> 24);
}

static void put_le64(unsigned char *p, unsigned long long value)
{
	unsigned int i;

	for (i = 0; i < 8; i++)
		p[i] = (unsigned char)(value >> (8u * i));
}

static void make_test_elf(unsigned char *buf, size_t len)
{
	memset(buf, 0, len);
	buf[0] = 0x7f;
	buf[1] = 'E';
	buf[2] = 'L';
	buf[3] = 'F';
	buf[4] = 2; /* ELFCLASS64 */
	buf[5] = 1; /* little-endian */
	buf[6] = 1; /* EV_CURRENT */
	put_le16(buf + 16, 2);   /* ET_EXEC */
	put_le16(buf + 18, 183); /* EM_AARCH64 */
	put_le32(buf + 20, 1);   /* e_version */
	put_le64(buf + 24, 0x400000);
	put_le64(buf + 32, 64); /* e_phoff */
	put_le16(buf + 52, 64); /* e_ehsize */
	put_le16(buf + 54, 56); /* e_phentsize */
	put_le16(buf + 56, 1);  /* e_phnum */

	/* One PT_LOAD: R-X at 0x400000, covering the entry point. */
	put_le32(buf + 64, 1);
	put_le32(buf + 68, 5);
	put_le64(buf + 72, 0); /* p_offset */
	put_le64(buf + 80, 0x400000);
	put_le64(buf + 88, 0);
	put_le64(buf + 96, 120);
	put_le64(buf + 104, 120);
	put_le64(buf + 112, 0x1000);
}

static int test_elf_payload(void)
{
	unsigned char elf[120];

	make_test_elf(elf, sizeof(elf));
	CHECK(hoa_static_elf64_aarch64(elf, sizeof(elf)) == HOA_GUARD_OK);
	CHECK(hoa_static_elf64_aarch64(elf, 63) == HOA_GUARD_ERR_ELF);
	CHECK(hoa_static_elf64_aarch64(NULL, sizeof(elf)) ==
	      HOA_GUARD_ERR_NULL);

	make_test_elf(elf, sizeof(elf));
	elf[5] = 2; /* EI_DATA=2: big-endian ELF is not the T06 payload */
	CHECK(hoa_static_elf64_aarch64(elf, sizeof(elf)) == HOA_GUARD_ERR_ELF);

	make_test_elf(elf, sizeof(elf));
	put_le16(elf + 18, 62); /* EM_X86_64 */
	CHECK(hoa_static_elf64_aarch64(elf, sizeof(elf)) ==
	      HOA_GUARD_ERR_ELF_MACHINE);

	make_test_elf(elf, sizeof(elf));
	elf[4] = 1; /* ELFCLASS32 */
	CHECK(hoa_static_elf64_aarch64(elf, sizeof(elf)) == HOA_GUARD_ERR_ELF);

	make_test_elf(elf, sizeof(elf));
	put_le16(elf + 16, 3); /* ET_DYN is not the T06 executable */
	CHECK(hoa_static_elf64_aarch64(elf, sizeof(elf)) == HOA_GUARD_ERR_ELF);

	make_test_elf(elf, sizeof(elf));
	put_le32(elf + 64, 2); /* PT_DYNAMIC */
	CHECK(hoa_static_elf64_aarch64(elf, sizeof(elf)) ==
	      HOA_GUARD_ERR_ELF_DYNAMIC);

	make_test_elf(elf, sizeof(elf));
	put_le32(elf + 64, 3); /* PT_INTERP */
	CHECK(hoa_static_elf64_aarch64(elf, sizeof(elf)) ==
	      HOA_GUARD_ERR_ELF_DYNAMIC);

	make_test_elf(elf, sizeof(elf));
	put_le32(elf + 68, 7); /* W+X PT_LOAD */
	CHECK(hoa_static_elf64_aarch64(elf, sizeof(elf)) ==
	      HOA_GUARD_ERR_ELF_RWE);

	make_test_elf(elf, sizeof(elf));
	put_le64(elf + 24, 0x500000); /* entry outside executable load */
	CHECK(hoa_static_elf64_aarch64(elf, sizeof(elf)) == HOA_GUARD_ERR_ELF);
	return 0;
}

static int test_run_modes(void)
{
	CHECK(hoa_run_mode_parse("selfcheck") == HOA_RUN_MODE_SELFCHECK);
	CHECK(hoa_run_mode_parse("smoke") == HOA_RUN_MODE_SMOKE);
	CHECK(hoa_run_mode_parse("SELFCHECK") == HOA_RUN_MODE_INVALID);
	CHECK(hoa_run_mode_parse("") == HOA_RUN_MODE_INVALID);
	CHECK(hoa_run_mode_parse(NULL) == HOA_RUN_MODE_INVALID);
	CHECK(hoa_run_mode_uses_payload(HOA_RUN_MODE_SELFCHECK) == 0);
	CHECK(hoa_run_mode_uses_payload(HOA_RUN_MODE_SMOKE) == 1);
	CHECK(hoa_run_mode_uses_payload(HOA_RUN_MODE_INVALID) == -1);
	return 0;
}

/* Parse the real T06-bound payload when the caller passes its path.  This
 * catches host/ELF byte-order mistakes that a synthetic fixture can hide. */
static int test_real_payload(const char *path)
{
	unsigned char buf[HOA_ELF_PREFIX_BYTES];
	size_t got = 0;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0) {
		fprintf(stderr, "NATIVE_GUARD_FAIL open %s\n", path);
		return 1;
	}
	while (got < sizeof(buf)) {
		ssize_t chunk = read(fd, buf + got, sizeof(buf) - got);

		if (chunk < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			fprintf(stderr, "NATIVE_GUARD_FAIL read %s\n", path);
			return 1;
		}
		if (chunk == 0)
			break;
		got += (size_t)chunk;
	}
	close(fd);
	CHECK(hoa_static_elf64_aarch64(buf, got) == HOA_GUARD_OK);
	if (got >= 64) {
		buf[18] = 62; /* EM_X86_64 low byte: parser must re-read it */
		buf[19] = 0;
		CHECK(hoa_static_elf64_aarch64(buf, got) ==
		      HOA_GUARD_ERR_ELF_MACHINE);
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc > 2) {
		fprintf(stderr, "usage: %s [t06-elf]\n", argv[0]);
		return 1;
	}
	if (test_cgroup_path() != 0 || test_timeout() != 0 ||
	    test_limits() != 0 || test_rootfs() != 0 || test_members() != 0 ||
	    test_read_complete() != 0 || test_mount_table() != 0 || test_proc_stat() != 0 ||
	    test_kill_role() != 0 || test_supervise() != 0 ||
	    test_close_extra_fds() != 0 || test_sha256() != 0 ||
	    test_elf_payload() != 0 || test_run_modes() != 0)
		return 1;
	if (argc == 2 && test_real_payload(argv[1]) != 0)
		return 1;
	printf("NATIVE_GUARD_OK checks=%d\n", checks);
	return 0;
}
