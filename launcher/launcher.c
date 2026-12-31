/* SPDX-License-Identifier: Apache-2.0
 *
 * T10 Native launcher: the only device-side entry point selected by T05.
 *
 * Hard-coded, non-skippable pipeline (see ../isolation/pipeline.h):
 *   gate -> limits -> watchdog -> namespaces -> propagation -> rootfs -> dev
 *        -> payload -> switch_root -> drop -> seccomp -> exec
 *
 * BUILD_ONLY in this task: compiled and audited offline, never executed on a
 * device.  Device behaviour (SELinux, mount, clone errno) needs the T16 gate
 * and T17 authorization.  There is deliberately NO LD_PRELOAD shim, NO
 * chroot() fallback and NO write to /data/local/tmp.
 *
 * R06 hardening:
 *   - the cgroup path must be the dedicated group named after run_id, the
 *     member table must contain exactly this launcher, and both v1 readbacks
 *     must equal the requested limits inside the round budget;
 *   - member and mount tables are read to EOF or refused, never truncated;
 *   - the watchdog records identities and only kills recorded PIDs whose
 *     starttime still matches (PID reuse is never signalled);
 *   - waitpid errors, interrupted waits, a watchdog that dies first or a lost
 *     control channel always produce a non-zero launcher result;
 *   - every FD >= 3 is closed through the current limit, including >1023;
 *   - the RAM root is a 32 MiB tmpfs and the payload must fit inside it.
 *
 * R07 mode split:
 *   - ``selfcheck`` accepts no payload at all, completes the isolation
 *     pipeline and exits successfully without any guest exec path;
 *   - ``smoke`` accepts only the T06-bound static ELF: the launcher recomputes
 *     its SHA-256 while copying into RAM, then rejects PT_INTERP, PT_DYNAMIC,
 *     non-ELF64/AArch64/EXEC and writable-executable LOAD segments.
 *
 * The guest PID 1 is the first child of the new PID namespace and exec()s the
 * payload directly.  There is no second fork, so no PID 2 exists.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../isolation/pipeline.h"
#include "../runtime/guard.h"
#include "../runtime/sha256.h"
#include "../runtime/watchdog.h"

#define HOA_EXIT_STAGE_BASE 100
#define HOA_MAX_PAYLOAD (24u << 20)
#define HOA_WATCHDOG_UID 65534
#define HOA_PAYLOAD_COPY "/mnt/hoa/payload"
#define HOA_ROOTFS_BYTES HOA_ROOTFS_MAX_BYTES
#define HOA_NAMESPACE_FILES                                                    \
	{ "pid", "mnt", "ipc", "net", "uts" }

static int stage_advance(enum hoa_stage *cursor, enum hoa_stage expected)
{
	if (*cursor != expected) {
		fprintf(stderr,
			"HOA_LAUNCHER_FAIL stage_order expected=%s got=%s\n",
			hoa_stage_name(expected), hoa_stage_name(*cursor));
		return -1;
	}
	*cursor = (enum hoa_stage)(*cursor + 1);
	return 0;
}

static int write_all(int fd, const char *data, size_t len);

static int fail(enum hoa_stage stage, const char *what)
{
	fprintf(stderr, "HOA_LAUNCHER_FAIL stage=%s step=%s errno=%d\n",
		hoa_stage_name(stage), what, errno);
	return HOA_EXIT_STAGE_BASE + (int)stage;
}

static int read_uint_file(const char *path, unsigned long long *out)
{
	char buf[64];
	char *end = NULL;
	unsigned long long value;
	int eof = 0;

	if (hoa_read_file_complete(path, buf, sizeof(buf), &eof) < 0 || !eof)
		return -1;
	errno = 0;
	value = strtoull(buf, &end, 10);
	if (errno != 0 || end == buf)
		return -1;
	while (*end == '\n' || *end == ' ' || *end == '\t')
		end++;
	if (*end != '\0')
		return -1;
	*out = value;
	return 0;
}

static int read_member_table(const char *cgroup, pid_t *pids, size_t cap,
			     size_t *count)
{
	char path[HOA_CGROUP_PATH_MAX + 32];
	char buf[HOA_MAX_PID_TABLE_BYTES];
	int eof = 0;
	int length;

	if (snprintf(path, sizeof(path), "%s/cgroup.procs", cgroup) >=
	    (int)sizeof(path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	length = hoa_read_file_complete(path, buf, sizeof(buf), &eof);
	if (length < 0) {
		if (!eof && errno == E2BIG)
			errno = EINVAL;
		return -1;
	}
	if (hoa_parse_member_table(buf, (size_t)length, eof, pids, cap,
				   count) != HOA_GUARD_OK) {
		errno = EINVAL;
		return -1;
	}
	return 0;
}

static int read_start_time(pid_t pid, unsigned long long *start_time)
{
	char path[64];
	char buf[1024];
	int eof = 0;
	int length;
	pid_t parsed_pid;
	unsigned long long parsed_start = 0;

	if (snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid) >=
	    (int)sizeof(path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	length = hoa_read_file_complete(path, buf, sizeof(buf), &eof);
	if (length < 0 || !eof)
		return -1;
	if (hoa_parse_proc_stat(buf, (size_t)length, &parsed_pid, NULL,
				&parsed_start) != HOA_GUARD_OK) {
		errno = EINVAL;
		return -1;
	}
	if (parsed_pid != pid || parsed_start == 0) {
		errno = EINVAL;
		return -1;
	}
	*start_time = parsed_start;
	return 0;
}

/* R2/R3: the round's experimental subtree must be the dedicated run group,
 * carry both v1 limits, read back exactly what was requested and contain this
 * process and nothing else.  A root, parent or shared group is rejected. */
static int verify_cgroup(const char *cgroup, const char *run_id, pid_t pid,
			 struct hoa_limits *limits)
{
	unsigned long long memory = 0;
	unsigned long long memsw = 0;
	pid_t members[HOA_MAX_MEMBER_ENTRIES];
	pid_t expected[1];
	size_t count = 0;
	char path[HOA_CGROUP_PATH_MAX + 64];

	if (hoa_cgroup_path_matches_run(cgroup, run_id) != HOA_GUARD_OK) {
		errno = EINVAL;
		return -1;
	}
	if (snprintf(path, sizeof(path), "%s/memory.limit_in_bytes", cgroup) >=
	    (int)sizeof(path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	if (read_uint_file(path, &memory) < 0) {
		errno = EINVAL;
		return -1;
	}
	if (snprintf(path, sizeof(path), "%s/memory.memsw.limit_in_bytes",
		     cgroup) >= (int)sizeof(path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	if (read_uint_file(path, &memsw) < 0) {
		errno = EINVAL;
		return -1;
	}
	if (read_member_table(cgroup, members, HOA_MAX_MEMBER_ENTRIES,
			      &count) < 0)
		return -1;
	expected[0] = pid;
	if (hoa_members_match(members, count, expected, 1) != HOA_GUARD_OK) {
		errno = EINVAL;
		return -1;
	}

	limits->memory_readback_bytes = memory;
	limits->memsw_readback_bytes = memsw;
	limits->readback_present = 1;
	if (hoa_limits_ok(limits) != HOA_GUARD_OK) {
		errno = EINVAL;
		return -1;
	}
	return 0;
}

/* The payload is copied straight into the RAM root; its size comes from
 * fstat, not from a transport header, so a short or oversized stream fails. */
static int copy_payload(const char *src, const char *dst,
			unsigned long long want, const char *expected_sha256)
{
	char buf[65536];
	unsigned long long total = 0;
	unsigned char expected[32];
	unsigned char actual[32];
	struct hoa_sha256_ctx hash;
	int in_fd, out_fd;
	ssize_t got;

	if (want == 0 || want > HOA_MAX_PAYLOAD ||
	    hoa_payload_size_ok(want, HOA_ROOTFS_BYTES) != HOA_GUARD_OK ||
	    hoa_sha256_parse_hex(expected_sha256, expected) != 0) {
		errno = EFBIG;
		return -1;
	}
	in_fd = open(src, O_RDONLY | O_CLOEXEC);
	if (in_fd < 0)
		return -1;
	out_fd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
	if (out_fd < 0) {
		close(in_fd);
		return -1;
	}
	hoa_sha256_init(&hash);
	while ((got = read(in_fd, buf, sizeof(buf))) > 0) {
		total += (unsigned long long)got;
		if (total > want) {
			close(in_fd);
			close(out_fd);
			errno = EFBIG;
			return -1;
		}
		hoa_sha256_update(&hash, buf, (size_t)got);
		if (write(out_fd, buf, (size_t)got) != got) {
			close(in_fd);
			close(out_fd);
			return -1;
		}
	}
	close(in_fd);
	if (got < 0 || total != want) {
		close(out_fd);
		errno = EINVAL;
		return -1;
	}
	hoa_sha256_final(&hash, actual);
	if (memcmp(actual, expected, sizeof(actual)) != 0) {
		close(out_fd);
		errno = EKEYREJECTED;
		return -1;
	}
	if (fchmod(out_fd, 0700) < 0) {
		close(out_fd);
		return -1;
	}
	/* The guest drops to HOA_WATCHDOG_UID before exec, so hand it ownership
	 * of the payload while the launcher still holds CAP_CHOWN. */
	if (fchown(out_fd, HOA_WATCHDOG_UID, HOA_WATCHDOG_UID) < 0) {
		close(out_fd);
		return -1;
	}
	return close(out_fd);
}

/* R07: inspect a bounded prefix of the copied payload.  The parser rejects
 * shared objects, interpreters, dynamic dependencies, W+X loads and an entry
 * point outside an executable load.  Hash binding happens during the copy. */
static int check_static_payload(const char *path)
{
	unsigned char prefix[HOA_ELF_PREFIX_BYTES];
	size_t got = 0;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return -1;
	while (got < sizeof(prefix)) {
		ssize_t chunk = read(fd, prefix + got, sizeof(prefix) - got);

		if (chunk < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		if (chunk == 0)
			break;
		got += (size_t)chunk;
	}
	close(fd);
	if (hoa_static_elf64_aarch64(prefix, got) != HOA_GUARD_OK) {
		errno = ENOEXEC;
		return -1;
	}
	return 0;
}

static int propagation_is_private(void)
{
	static char buf[HOA_MAX_MOUNT_TABLE_BYTES];
	int eof = 0;
	int length;

	length = hoa_read_file_complete("/proc/self/mountinfo", buf, sizeof(buf),
				    &eof);
	if (length < 0)
		return -1;
	if (hoa_mount_table_private(buf, (size_t)length, eof) != HOA_GUARD_OK) {
		errno = EBUSY;
		return -1;
	}
	return 0;
}

static int namespace_differs_from_host(const char *name)
{
	char self_path[64];
	char host_path[64];
	struct stat self_st, host_st;

	if (snprintf(self_path, sizeof(self_path), "/proc/self/ns/%s", name) >=
		    (int)sizeof(self_path) ||
	    snprintf(host_path, sizeof(host_path), "/proc/1/ns/%s", name) >=
		    (int)sizeof(host_path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	if (stat(self_path, &self_st) < 0 || stat(host_path, &host_st) < 0)
		return -1;
	if (self_st.st_ino == host_st.st_ino) {
		errno = EINVAL;
		return -1;
	}
	return 0;
}

static int install_seccomp(void)
{
	struct sock_filter filter[64];
	size_t n = 0;
	struct sock_fprog prog;

	/* Reject any non-AArch64 ABI before looking at syscall numbers. */
	filter[n++] = (struct sock_filter)BPF_STMT(
		BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
	filter[n++] = (struct sock_filter)BPF_JUMP(
		BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0);
	filter[n++] = (struct sock_filter)BPF_STMT(
		BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

	filter[n++] = (struct sock_filter)BPF_STMT(
		BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

#define HOA_ALLOW(name)                                                        \
	filter[n++] = (struct sock_filter)BPF_JUMP(                            \
		BPF_JMP | BPF_JEQ | BPF_K, (unsigned int)__NR_##name, 0, 1);    \
	filter[n++] = (struct sock_filter)BPF_STMT(                            \
		BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
	HOA_ALLOWED_SYSCALLS(HOA_ALLOW)
#undef HOA_ALLOW

	filter[n++] = (struct sock_filter)BPF_STMT(
		BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

	prog.len = (unsigned short)n;
	prog.filter = filter;

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
		return -1;
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

static int drop_privileges(void)
{
	struct __user_cap_header_struct hdr;
	struct __user_cap_data_struct data[2];

	if (setgroups(0, NULL) < 0)
		return -1;
	if (setgid(HOA_WATCHDOG_UID) < 0)
		return -1;
	if (setuid(HOA_WATCHDOG_UID) < 0)
		return -1;

	memset(&hdr, 0, sizeof(hdr));
	memset(data, 0, sizeof(data));
	hdr.version = _LINUX_CAPABILITY_VERSION_3;
	hdr.pid = 0;
	return (int)syscall(SYS_capset, &hdr, data);
}

static void child_main(enum hoa_run_mode mode, const char *payload,
		       unsigned long long payload_size,
		       const char *payload_sha256)
{
	enum hoa_stage cursor = HOA_STAGE_namespaces;
	const char *namespaces[] = HOA_NAMESPACE_FILES;
	size_t i;

	/* namespaces: prove every new namespace differs from the host's. */
	if (stage_advance(&cursor, HOA_STAGE_namespaces) < 0)
		_exit(HOA_EXIT_STAGE_BASE + HOA_STAGE_namespaces);
	for (i = 0; i < sizeof(namespaces) / sizeof(namespaces[0]); i++)
		if (namespace_differs_from_host(namespaces[i]) < 0)
			_exit(fail(HOA_STAGE_namespaces, namespaces[i]));

	/* propagation: only inside the new mount namespace, then re-check. */
	if (stage_advance(&cursor, HOA_STAGE_propagation) < 0)
		_exit(HOA_EXIT_STAGE_BASE + HOA_STAGE_propagation);
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0)
		_exit(fail(HOA_STAGE_propagation, "make-rprivate"));
	if (propagation_is_private() < 0)
		_exit(fail(HOA_STAGE_propagation, "shared-mount-remains"));

	/* rootfs: tmpfs on the existing /mnt, then a bind mount makes the new
	 * root a mount point.  No directory is created on the UFS root.  The
	 * filesystem is capped at 32 MiB and the payload at 24 MiB so metadata
	 * and the empty dev/tmp trees always fit. */
	if (stage_advance(&cursor, HOA_STAGE_rootfs) < 0)
		_exit(HOA_EXIT_STAGE_BASE + HOA_STAGE_rootfs);
	/* nosuid/nodev are VFS flags, not tmpfs data options: passing them in the
	 * option string makes mount(2) fail with EINVAL.  noexec is deliberately
	 * absent because PID 1 must exec the payload from this tree. */
	if (mount("tmpfs", "/mnt", "tmpfs", MS_NOSUID | MS_NODEV,
		  "size=32m,mode=0700") < 0)
		_exit(fail(HOA_STAGE_rootfs, "mount-tmpfs"));
	/* The guest runs as 65534 after the drop stage and still has to traverse
	 * "/" to exec /payload, so the new root cannot stay 0700 root-only. */
	if (mkdir("/mnt/hoa", 0755) < 0)
		_exit(fail(HOA_STAGE_rootfs, "mkdir-root"));
	if (mount("/mnt/hoa", "/mnt/hoa", NULL, MS_BIND | MS_REC, NULL) < 0)
		_exit(fail(HOA_STAGE_rootfs, "bind-root"));

	/* dev: empty private tree, no host nodes and no device nodes at all. */
	if (stage_advance(&cursor, HOA_STAGE_dev) < 0)
		_exit(HOA_EXIT_STAGE_BASE + HOA_STAGE_dev);
	if (mkdir("/mnt/hoa/dev", 0755) < 0)
		_exit(fail(HOA_STAGE_dev, "mkdir-dev"));
	if (mkdir("/mnt/hoa/tmp", 01777) < 0)
		_exit(fail(HOA_STAGE_dev, "mkdir-tmp"));

	/* payload: T17 selfcheck advances the stage without accepting a single
	 * payload byte or opening a payload path.  T18 smoke copies the bounded
	 * stream into RAM, verifies the T06-bound SHA-256, then parses the static
	 * AArch64 ELF header. */
	if (stage_advance(&cursor, HOA_STAGE_payload) < 0)
		_exit(HOA_EXIT_STAGE_BASE + HOA_STAGE_payload);
	if (mode == HOA_RUN_MODE_SMOKE) {
		if (copy_payload(payload, HOA_PAYLOAD_COPY, payload_size,
				 payload_sha256) < 0)
			_exit(fail(HOA_STAGE_payload, "copy-payload"));
		if (check_static_payload(HOA_PAYLOAD_COPY) < 0)
			_exit(fail(HOA_STAGE_payload, "payload-not-static-elf"));
	}

	/* switch_root: pivot, chdir, detach the old root. */
	if (stage_advance(&cursor, HOA_STAGE_switch_root) < 0)
		_exit(HOA_EXIT_STAGE_BASE + HOA_STAGE_switch_root);
	if (mkdir("/mnt/hoa/.oldroot", 0700) < 0)
		_exit(fail(HOA_STAGE_switch_root, "mkdir-oldroot"));
	if (syscall(SYS_pivot_root, "/mnt/hoa", "/mnt/hoa/.oldroot") < 0)
		_exit(fail(HOA_STAGE_switch_root, "pivot_root"));
	if (chdir("/") < 0)
		_exit(fail(HOA_STAGE_switch_root, "chdir"));
	if (umount2("/.oldroot", MNT_DETACH) < 0)
		_exit(fail(HOA_STAGE_switch_root, "umount-oldroot"));
	if (rmdir("/.oldroot") < 0)
		_exit(fail(HOA_STAGE_switch_root, "rmdir-oldroot"));

	/* drop: clear groups, uid/gid and every capability. */
	if (stage_advance(&cursor, HOA_STAGE_drop) < 0)
		_exit(HOA_EXIT_STAGE_BASE + HOA_STAGE_drop);
	if (drop_privileges() < 0)
		_exit(fail(HOA_STAGE_drop, "drop-privileges"));
	if (hoa_close_extra_fds() != HOA_GUARD_OK)
		_exit(fail(HOA_STAGE_drop, "close-fds"));

	/* seccomp: default deny, single-process allowlist, no_new_privs. */
	if (stage_advance(&cursor, HOA_STAGE_seccomp) < 0)
		_exit(HOA_EXIT_STAGE_BASE + HOA_STAGE_seccomp);
	if (install_seccomp() < 0)
		_exit(fail(HOA_STAGE_seccomp, "install-seccomp"));

	/* T17 selfcheck has no guest exec path at all: it reports success and
	 * exits while still inside the sealed namespaces/rootfs/seccomp. */
	if (mode == HOA_RUN_MODE_SELFCHECK) {
		static const char marker[] = "HOA_SELFCHECK_OK pid=1\n";

		if (write_all(STDOUT_FILENO, marker, sizeof(marker) - 1) < 0)
			_exit(fail(HOA_STAGE_seccomp, "selfcheck-marker"));
		_exit(0);
	}

	/* exec: PID 1 exec()s the payload directly; no fork, no PID 2. */
	if (stage_advance(&cursor, HOA_STAGE_exec) < 0)
		_exit(HOA_EXIT_STAGE_BASE + HOA_STAGE_exec);
	{
		char *const argv[] = { (char *)"/payload", NULL };
		char *const envp[] = { "PATH=/", NULL };

		execve("/payload", argv, envp);
		_exit(fail(HOA_STAGE_exec, "execve"));
	}
}

static void usage(const char *argv0)
{
	fprintf(stderr,
		"usage: %s --mode selfcheck|smoke "
		"--gate-decision READY_FOR_P1 --gate-id ID "
		"--run-id ID --cgroup PATH "
		"--memory-bytes N --memsw-bytes N --budget-bytes N "
		"--timeout SECONDS "
		"[--payload PATH --payload-size BYTES --payload-sha256 HEX]\n"
		"selfcheck accepts no payload; smoke requires all three payload "
		"options bound to the T06 smoke ELF.\n",
		argv0);
}

static int parse_ull(const char *text, unsigned long long *out)
{
	char *end = NULL;
	unsigned long long value;

	errno = 0;
	value = strtoull(text, &end, 10);
	if (errno != 0 || end == text || *end != '\0')
		return -1;
	*out = value;
	return 0;
}

static int parse_timeout(const char *text, unsigned int *out)
{
	unsigned long long value;

	if (parse_ull(text, &value) != 0 || value > UINT_MAX)
		return -1;
	if (hoa_timeout_ok((unsigned int)value) != HOA_GUARD_OK)
		return -1;
	*out = (unsigned int)value;
	return 0;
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

static int send_guest_identity(int fd, pid_t child)
{
	char line[128];
	unsigned long long start = 0;
	int length;

	if (read_start_time(child, &start) < 0)
		return -1;
	length = snprintf(line, sizeof(line), "GUEST %d %llu\n", (int)child,
			  start);
	if (length < 0 || length >= (int)sizeof(line)) {
		errno = E2BIG;
		return -1;
	}
	return write_all(fd, line, (size_t)length);
}

static void sleep_briefly(void)
{
	struct timespec pause;

	pause.tv_sec = 0;
	pause.tv_nsec = 10 * 1000 * 1000;
	while (nanosleep(&pause, &pause) != 0 && errno == EINTR)
		;
}

static int reap_child_blocking(pid_t child, int *status)
{
	for (;;) {
		pid_t got = waitpid(child, status, 0);

		if (got == child)
			return 0;
		if (got < 0 && errno == EINTR)
			continue;
		return -1;
	}
}

static int reap_watchdog_blocking(pid_t watchdog, int *status)
{
	for (;;) {
		pid_t got = waitpid(watchdog, status, 0);

		if (got == watchdog)
			return 0;
		if (got < 0 && errno == EINTR)
			continue;
		return -1;
	}
}

int main(int argc, char **argv)
{
	const char *gate = NULL, *gate_id = NULL, *run_id = NULL, *cgroup = NULL;
	const char *mode_text = NULL, *payload = NULL, *payload_sha256 = NULL;
	enum hoa_run_mode mode;
	unsigned long long payload_size = 0;
	unsigned long long memory_bytes = 0, memsw_bytes = 0, budget_bytes = 0;
	unsigned int timeout = 0;
	struct hoa_limits limits;
	enum hoa_stage cursor = HOA_STAGE_gate;
	pid_t watchdog = -1, child;
	int ready_pipe[2] = { -1, -1 };
	int control_pipe[2] = { -1, -1 };
	int child_status = 0, watchdog_status = 0;
	struct hoa_supervise_state state;
	struct hoa_supervise_result result;
	int i;

	memset(&limits, 0, sizeof(limits));
	memset(&state, 0, sizeof(state));
	(void)signal(SIGPIPE, SIG_IGN);

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc)
			mode_text = argv[++i];
		else if (strcmp(argv[i], "--gate-decision") == 0 && i + 1 < argc)
			gate = argv[++i];
		else if (strcmp(argv[i], "--gate-id") == 0 && i + 1 < argc)
			gate_id = argv[++i];
		else if (strcmp(argv[i], "--run-id") == 0 && i + 1 < argc)
			run_id = argv[++i];
		else if (strcmp(argv[i], "--cgroup") == 0 && i + 1 < argc)
			cgroup = argv[++i];
		else if (strcmp(argv[i], "--payload") == 0 && i + 1 < argc)
			payload = argv[++i];
		else if (strcmp(argv[i], "--payload-size") == 0 && i + 1 < argc) {
			if (parse_ull(argv[++i], &payload_size) != 0)
				return 2;
		} else if (strcmp(argv[i], "--payload-sha256") == 0 &&
			   i + 1 < argc) {
			payload_sha256 = argv[++i];
		} else if (strcmp(argv[i], "--memory-bytes") == 0 &&
			   i + 1 < argc) {
			unsigned long long value;

			if (parse_ull(argv[++i], &value) != 0)
				return 2;
			memory_bytes = value;
		} else if (strcmp(argv[i], "--memsw-bytes") == 0 &&
			   i + 1 < argc) {
			unsigned long long value;

			if (parse_ull(argv[++i], &value) != 0)
				return 2;
			memsw_bytes = value;
		} else if (strcmp(argv[i], "--budget-bytes") == 0 &&
			   i + 1 < argc) {
			unsigned long long value;

			if (parse_ull(argv[++i], &value) != 0)
				return 2;
			budget_bytes = value;
		} else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
			if (parse_timeout(argv[++i], &timeout) != 0)
				return 2;
		} else {
			usage(argv[0]);
			return 2;
		}
	}

	mode = hoa_run_mode_parse(mode_text);
	if (gate == NULL || gate_id == NULL || run_id == NULL ||
	    cgroup == NULL || memory_bytes == 0 || memsw_bytes == 0 ||
	    budget_bytes == 0 || timeout == 0 ||
	    mode == HOA_RUN_MODE_INVALID) {
		usage(argv[0]);
		return 2;
	}

	/* R07: T17 selfcheck has no payload at all.  T18 smoke requires the
	 * three payload arguments and refuses anything else before the gate. */
	if (hoa_run_mode_uses_payload(mode) == 0) {
		if (payload != NULL || payload_size != 0 ||
		    payload_sha256 != NULL) {
			errno = EPERM;
			fprintf(stderr,
				"HOA_LAUNCHER_FAIL stage=gate step=selfcheck-payload-forbidden\n");
			return 2;
		}
	} else {
		if (payload == NULL || payload_size == 0 ||
		    payload_sha256 == NULL ||
		    hoa_payload_size_ok(payload_size, HOA_ROOTFS_BYTES) !=
			    HOA_GUARD_OK) {
			usage(argv[0]);
			return 2;
		}
	}

	/* gate: only a T16 READY_FOR_P1 binding is accepted.  Full JSON binding
	 * verification is a T17 self-check; here the one-time gate id and run id
	 * must be present and match the dedicated cgroup name. */
	if (stage_advance(&cursor, HOA_STAGE_gate) < 0)
		return HOA_EXIT_STAGE_BASE + HOA_STAGE_gate;
	if (strcmp(gate, "READY_FOR_P1") != 0 || run_id[0] == '\0' ||
	    gate_id[0] == '\0') {
		errno = EPERM;
		return fail(HOA_STAGE_gate, "gate-not-ready");
	}
	if (hoa_cgroup_path_matches_run(cgroup, run_id) != HOA_GUARD_OK) {
		errno = EINVAL;
		return fail(HOA_STAGE_gate, "cgroup-not-run-group");
	}
	if (hoa_timeout_ok(timeout) != HOA_GUARD_OK) {
		errno = EINVAL;
		return fail(HOA_STAGE_gate, "timeout-over-30s");
	}

	/* limits: verify the round's subtree, both v1 readbacks and the member
	 * table before the watchdog is armed. */
	if (stage_advance(&cursor, HOA_STAGE_limits) < 0)
		return HOA_EXIT_STAGE_BASE + HOA_STAGE_limits;
	limits.memory_bytes = memory_bytes;
	limits.memsw_bytes = memsw_bytes;
	limits.budget_bytes = budget_bytes;
	if (verify_cgroup(cgroup, run_id, getpid(), &limits) < 0)
		return fail(HOA_STAGE_limits, "cgroup-limits");

	/* watchdog: fork before the guest PID ns, then wait for its arm token.
	 * The control pipe carries the guest's host PID + starttime so the
	 * watchdog never kills an unrecorded or reused PID. */
	if (stage_advance(&cursor, HOA_STAGE_watchdog) < 0)
		return HOA_EXIT_STAGE_BASE + HOA_STAGE_watchdog;
	if (pipe2(ready_pipe, O_CLOEXEC) < 0)
		return fail(HOA_STAGE_watchdog, "pipe-ready");
	if (pipe2(control_pipe, O_CLOEXEC) < 0)
		return fail(HOA_STAGE_watchdog, "pipe-control");
	watchdog = fork();
	if (watchdog < 0)
		return fail(HOA_STAGE_watchdog, "fork-watchdog");
	if (watchdog == 0) {
		close(ready_pipe[0]);
		close(control_pipe[1]);
		_exit(hoa_watchdog_main(cgroup, run_id, timeout, ready_pipe[1],
					control_pipe[0]));
	}
	close(ready_pipe[1]);
	close(control_pipe[0]);
	{
		char token[sizeof(HOA_WATCHDOG_READY_TOKEN)];
		ssize_t got;

		do {
			got = read(ready_pipe[0], token, sizeof(token) - 1);
		} while (got < 0 && errno == EINTR);
		close(ready_pipe[0]);
		if (got != (ssize_t)strlen(HOA_WATCHDOG_READY_TOKEN) ||
		    memcmp(token, HOA_WATCHDOG_READY_TOKEN, (size_t)got) != 0) {
			kill(watchdog, SIGKILL);
			(void)reap_watchdog_blocking(watchdog, &watchdog_status);
			errno = ECHILD;
			return fail(HOA_STAGE_watchdog, "watchdog-not-armed");
		}
	}

	/* namespaces: first child of the new PID namespace becomes PID 1. */
	if (stage_advance(&cursor, HOA_STAGE_namespaces) < 0)
		return HOA_EXIT_STAGE_BASE + HOA_STAGE_namespaces;
	child = (pid_t)syscall(SYS_clone,
			       CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC |
				       CLONE_NEWNET | CLONE_NEWUTS | SIGCHLD,
			       0, 0, 0, 0);
	if (child < 0) {
		int saved = errno;

		fprintf(stderr,
			"HOA_LAUNCHER_FAIL stage=namespaces step=clone errno=%d\n",
			saved);
		kill(watchdog, SIGKILL);
		(void)reap_watchdog_blocking(watchdog, &watchdog_status);
		return HOA_EXIT_STAGE_BASE + HOA_STAGE_namespaces;
	}
	if (child == 0) {
		close(control_pipe[1]);
		child_main(mode, payload, payload_size, payload_sha256);
		_exit(HOA_EXIT_STAGE_BASE + HOA_STAGE_COUNT);
	}

	if (send_guest_identity(control_pipe[1], child) < 0) {
		state.control_lost = 1;
		kill(child, SIGKILL);
		(void)reap_child_blocking(child, &child_status);
		close(control_pipe[1]);
		kill(watchdog, SIGTERM);
		(void)reap_watchdog_blocking(watchdog, &watchdog_status);
		result = hoa_supervise(&state);
		fprintf(stderr, "HOA_SUPERVISE_FAIL code=%d reason=%d\n",
			result.code, result.reason);
		return result.code;
	}
	close(control_pipe[1]);

	/* Supervise both processes.  Never treat an interrupted/failed wait or a
	 * watchdog that exited first as success. */
	for (;;) {
		pid_t got = waitpid(child, &child_status, WNOHANG);

		if (got == child) {
			state.child_reaped = 1;
			state.child_status = child_status;
			break;
		}
		if (got < 0) {
			if (errno == EINTR)
				continue;
			state.child_wait_errno = errno;
			break;
		}
		got = waitpid(watchdog, &watchdog_status, WNOHANG);
		if (got == watchdog) {
			state.watchdog_reaped = 1;
			state.watchdog_status = watchdog_status;
			state.watchdog_reaped_before_stop = 1;
			break;
		}
		if (got < 0) {
			if (errno == EINTR)
				continue;
			state.watchdog_reap_errno = errno;
			break;
		}
		sleep_briefly();
	}

	if (!state.child_reaped) {
		(void)kill(child, SIGKILL);
		if (reap_child_blocking(child, &child_status) == 0) {
			state.child_reaped = 1;
			state.child_status = child_status;
		} else if (state.child_wait_errno == 0) {
			state.child_wait_errno = errno;
		}
	}
	if (!state.watchdog_reaped) {
		pid_t got = waitpid(watchdog, &watchdog_status, WNOHANG);

		if (got == watchdog) {
			state.watchdog_reaped = 1;
			state.watchdog_status = watchdog_status;
			state.watchdog_reaped_before_stop = 1;
		} else if (got < 0 && errno != EINTR) {
			state.watchdog_reap_errno = errno;
		} else {
			if (kill(watchdog, SIGTERM) < 0) {
				state.watchdog_stop_errno = errno;
				if (errno == ESRCH)
					state.watchdog_reaped_before_stop = 1;
			}
			if (reap_watchdog_blocking(watchdog, &watchdog_status) == 0) {
				state.watchdog_reaped = 1;
				state.watchdog_status = watchdog_status;
			} else {
				state.watchdog_reap_errno = errno;
			}
		}
	}

	result = hoa_supervise(&state);
	if (result.code != 0)
		fprintf(stderr, "HOA_SUPERVISE_FAIL code=%d reason=%d\n",
			result.code, result.reason);
	return result.code;
}
