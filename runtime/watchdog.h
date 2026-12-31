/* SPDX-License-Identifier: Apache-2.0
 *
 * Device-side watchdog contract (todo.md T10, R06).
 *
 * The watchdog is a separate process forked by the launcher *before* the new
 * PID namespace exists.  It therefore lives outside the guest PID space while
 * still being a child of the launcher, so its memory is charged to the same
 * v1 memory+memsw subtree and counted in the 2 GiB experiment budget.
 *
 * The cgroup path must be the dedicated group named after ``run_id``.  At arm
 * time the member table must contain exactly the launcher and the watchdog.
 * The launcher then sends the guest's host PID and starttime over a second
 * pipe; on expiry the watchdog re-reads the complete member table and kills
 * only identities it recorded.  A PID that was reused (same number, different
 * starttime) or a member that was never recorded is never signalled.
 */

#ifndef HOA_WATCHDOG_H
#define HOA_WATCHDOG_H

#define HOA_WATCHDOG_EXIT_TIMEOUT 0
#define HOA_WATCHDOG_EXIT_ERROR 2
#define HOA_WATCHDOG_READY_TOKEN "OK\n"
#define HOA_WATCHDOG_GUEST_TOKEN "GUEST"

/* Returns HOA_WATCHDOG_EXIT_TIMEOUT after reclaiming this round's recorded
 * members, or HOA_WATCHDOG_EXIT_ERROR when the cgroup path, member table or
 * identity check is unusable.  ``ready_fd``/``control_fd`` may be -1 to skip
 * the arm/guest handshake (native tests only). */
int hoa_watchdog_main(const char *cgroup_path, const char *run_id,
		      unsigned int timeout_seconds, int ready_fd, int control_fd);

#endif /* HOA_WATCHDOG_H */
