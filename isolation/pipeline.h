/* SPDX-License-Identifier: Apache-2.0
 *
 * T10 launcher policy: the single, ordered pipeline.  Nothing here is
 * optional and nothing may be reordered.  The device-side launcher hard-codes
 * this order; `tests/test_runtime_build.py` audits both the order and the
 * single-process syscall allowlist.
 */

#ifndef HOA_PIPELINE_H
#define HOA_PIPELINE_H

#define HOA_STAGES(X)   \
	X(gate)         \
	X(limits)       \
	X(watchdog)     \
	X(namespaces)   \
	X(propagation)  \
	X(rootfs)       \
	X(dev)          \
	X(payload)      \
	X(switch_root)  \
	X(drop)         \
	X(seccomp)      \
	X(exec)

enum hoa_stage {
#define HOA_ENUM(name) HOA_STAGE_##name,
	HOA_STAGES(HOA_ENUM)
#undef HOA_ENUM
	HOA_STAGE_COUNT
};

static inline const char *hoa_stage_name(enum hoa_stage stage)
{
	switch (stage) {
#define HOA_NAME(name) case HOA_STAGE_##name: return #name;
		HOA_STAGES(HOA_NAME)
#undef HOA_NAME
	default:
		return "unknown";
	}
}

/* Syscalls the guest may use after the filter is installed.  execve is
 * required because the filter is installed before the final exec.  Fork,
 * clone, mount, reboot, module and swap calls are intentionally absent: the
 * filter's default action is SECCOMP_RET_KILL_PROCESS. */
#define HOA_ALLOWED_SYSCALLS(X) \
	X(read)                 \
	X(write)                \
	X(close)                \
	X(exit)                 \
	X(exit_group)           \
	X(getpid)               \
	X(getppid)              \
	X(brk)                  \
	X(mmap)                 \
	X(munmap)               \
	X(mprotect)             \
	X(rt_sigreturn)         \
	X(execve)

/* Names that must never appear in the allowlist (default-deny covers them). */
#define HOA_FORBIDDEN_SYSCALLS(X) \
	X(clone)                  \
	X(clone3)                 \
	X(fork)                   \
	X(vfork)                  \
	X(mount)                  \
	X(umount2)                \
	X(reboot)                 \
	X(init_module)            \
	X(finit_module)           \
	X(delete_module)          \
	X(swapon)                 \
	X(swapoff)                \
	X(pivot_root)             \
	X(setns)                  \
	X(unshare)

#endif /* HOA_PIPELINE_H */
