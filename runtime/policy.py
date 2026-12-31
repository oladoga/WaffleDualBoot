#!/usr/bin/env python3
"""Offline audits for the T10 launcher and its runtime configuration.

Two independent checks:

``audit_launcher``
    Parses the shipped C sources and the pipeline header.  It proves the stage
    order is the only one possible, that the first-byte protections (gate,
    hard limits, armed watchdog) run before ``clone``, that the guest PID
    namespace is a real kernel namespace, that propagation is made private
    inside the new mount namespace, that the watchdog kills by cgroup member
    list rather than by name, and that seccomp defaults to kill-process with a
    single-process allowlist.

``audit_config``
    Validates the JSON runtime profile the supervisor passes to the launcher.
    A missing PID namespace, missing hard limit, missing watchdog, reordered
    first-byte protection, process-creation syscall or missing ``no_new_privs``
    is a hard rejection.  R07 also pins the one T06 smoke payload by length and
    SHA-256 and requires both run modes to be explicitly selected.

Offline only: no ADB, no subprocess, no network.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Sequence

from runtime.payload import T06_BYTES, T06_BINDING, T06_SHA256

STAGE_ORDER = (
    "gate",
    "limits",
    "watchdog",
    "namespaces",
    "propagation",
    "rootfs",
    "dev",
    "payload",
    "switch_root",
    "drop",
    "seccomp",
    "exec",
)

# Protections that must already hold when the first payload byte is accepted
# (T07 ordering) plus the final direct exec.
FIRST_BYTE_ORDER = (
    "gate",
    "limits",
    "watchdog",
    "namespaces",
    "propagation",
    "rootfs",
    "payload",
    "exec",
)

FORBIDDEN_SYSCALLS = (
    "clone",
    "clone3",
    "fork",
    "vfork",
    "mount",
    "umount2",
    "pivot_root",
    "reboot",
    "init_module",
    "finit_module",
    "delete_module",
    "swapon",
    "swapoff",
    "setns",
    "unshare",
)

REQUIRED_ALLOWED = ("read", "write", "exit", "execve")

SCHEME_V1 = "v1_memory_memsw"
SCHEME_V2 = "v2_memory_max"
HARD_BUDGET_BYTES = 2_147_483_648
SMOKE_BUDGET_BYTES = 134_217_728
MAX_PAYLOAD_BYTES = 25_165_824
ROOTFS_MAX_BYTES = 33_554_432
WATCHDOG_MAX_SECONDS = 30

R_STAGE_ORDER = "REJECT_STAGE_ORDER"
R_NO_PID_NS = "REJECT_NO_PID_NS"
R_NO_HARD_LIMIT = "REJECT_NO_HARD_LIMIT"
R_LIMIT_READBACK = "REJECT_LIMIT_READBACK"
R_NO_WATCHDOG = "REJECT_NO_WATCHDOG"
R_WATCHDOG_ORDER = "REJECT_WATCHDOG_NOT_ARMED_FIRST"
R_WATCHDOG_NAME_KILL = "REJECT_WATCHDOG_KILLS_BY_NAME"
R_FIRST_BYTE_ORDER = "REJECT_FIRST_BYTE_ORDER"
R_MULTI_PROCESS = "REJECT_MULTI_PROCESS"
R_NO_NEW_PRIVS = "REJECT_NO_NEW_PRIVS"
R_FORBIDDEN_SYSCALL = "REJECT_FORBIDDEN_SYSCALL"
R_MISSING_SYSCALL = "REJECT_MISSING_SYSCALL"
R_SECCOMP_NOT_DENY = "REJECT_SECCOMP_NOT_DEFAULT_DENY"
R_PAYLOAD = "REJECT_PAYLOAD_LIMIT"
R_BUDGET = "REJECT_BUDGET"
R_ROOTFS = "REJECT_ROOTFS_LIMIT"
R_WATCHDOG_TIMEOUT = "REJECT_WATCHDOG_TIMEOUT"
R_GUARD = "REJECT_MISSING_GUARD"
R_LD_PRELOAD = "REJECT_LD_PRELOAD"
R_CHROOT_FALLBACK = "REJECT_CHROOT_FALLBACK"
R_PROPAGATION = "REJECT_PROPAGATION_ORDER"
R_PIVOT_ROOT = "REJECT_PIVOT_ROOT_MISSING"
R_NAMESPACE_PROOF = "REJECT_NAMESPACE_NOT_VERIFIED"
R_RUN_MODE = "REJECT_RUN_MODE_MISSING"
R_SELFCHECK_EXEC = "REJECT_SELFCHECK_EXEC_PATH"
R_PAYLOAD_ORDER = "REJECT_PAYLOAD_BEFORE_PROTECTION"
R_PAYLOAD_BINDING = "REJECT_PAYLOAD_BINDING"


class ConfigError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _is_subsequence(candidate: Sequence[str], full: Sequence[str]) -> bool:
    iterator = iter(full)
    return all(any(item == wanted for item in iterator) for wanted in candidate)


def _strip_comments(text: str) -> str:
    """Remove C comments so audit tokens only match real code."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def _parse_pipeline_stages(header: str) -> tuple[str, ...]:
    block = re.search(r"#define HOA_STAGES\(X\)(.*?)\n\n", header, re.S)
    if not block:
        return ()
    return tuple(re.findall(r"X\((\w+)\)", block.group(1)))


def _parse_allowed(header: str) -> tuple[str, ...]:
    block = re.search(
        r"#define HOA_ALLOWED_SYSCALLS\(X\)(.*?)\n\n", header, re.S
    )
    if not block:
        return ()
    return tuple(re.findall(r"X\((\w+)\)", block.group(1)))


def _index(text: str, token: str) -> int:
    return text.find(token)


def _ordered(text: str, tokens: Iterable[tuple[str, str]]) -> bool:
    positions = []
    for _label, token in tokens:
        found = _index(text, token)
        if found < 0:
            return False
        positions.append(found)
    return positions == sorted(positions) and len(set(positions)) == len(positions)


def audit_launcher(
    *, launcher: str, watchdog: str, pipeline_header: str
) -> list[str]:
    reasons: list[str] = []
    launcher = _strip_comments(launcher)
    watchdog = _strip_comments(watchdog)
    pipeline_header = _strip_comments(pipeline_header)
    stages = _parse_pipeline_stages(pipeline_header)
    if stages != STAGE_ORDER:
        reasons.append(R_STAGE_ORDER)

    allowed = _parse_allowed(pipeline_header)
    if not allowed:
        reasons.append(R_MISSING_SYSCALL)
    else:
        for name in FORBIDDEN_SYSCALLS:
            if name in allowed:
                reasons.append(R_FORBIDDEN_SYSCALL)
        for name in REQUIRED_ALLOWED:
            if name not in allowed:
                reasons.append(R_MISSING_SYSCALL)

    if "LD_PRELOAD" in launcher:
        reasons.append(R_LD_PRELOAD)
    if re.search(r"\bchroot\s*\(", launcher):
        reasons.append(R_CHROOT_FALLBACK)

    for flag in (
        "CLONE_NEWPID",
        "CLONE_NEWNS",
        "CLONE_NEWIPC",
        "CLONE_NEWNET",
        "CLONE_NEWUTS",
    ):
        if flag not in launcher:
            reasons.append(R_NO_PID_NS)
            break

    # First-byte protection order: gate -> limits -> armed watchdog -> clone.
    if not _ordered(
        launcher,
        (
            ("gate", 'stage_advance(&cursor, HOA_STAGE_gate)'),
            ("limits", "verify_cgroup(cgroup, run_id, getpid(), &limits)"),
            ("watchdog", "hoa_watchdog_main(cgroup, run_id, timeout"),
            ("arm", "HOA_WATCHDOG_READY_TOKEN"),
            ("clone", "syscall(SYS_clone"),
        ),
    ):
        reasons.append(R_WATCHDOG_ORDER)

    # R06 guards must be wired into the real code path.  The native guard test
    # exercises their behaviour; these tokens only prove the device binary
    # actually calls them.
    for token in (
        "hoa_cgroup_path_matches_run",
        "hoa_limits_ok",
        "hoa_parse_member_table",
        "hoa_mount_table_private",
        "hoa_close_extra_fds",
        "hoa_supervise",
    ):
        if token not in launcher:
            reasons.append(R_GUARD)
            break

    # R07: two explicit run modes.  Selfcheck must reach success and exit before
    # the only execve path; smoke must copy/hash/parse strictly after the
    # protection stages, never before the watchdog or the private rootfs.
    if (
        "hoa_run_mode_parse" not in launcher
        or "hoa_run_mode_uses_payload" not in launcher
        or "HOA_RUN_MODE_SELFCHECK" not in launcher
        or "HOA_RUN_MODE_SMOKE" not in launcher
    ):
        reasons.append(R_RUN_MODE)
    if not _ordered(
        launcher,
        (
            ("selfcheck", "if (mode == HOA_RUN_MODE_SELFCHECK)"),
            ("marker", "HOA_SELFCHECK_OK"),
            ("exit", "_exit(0)"),
            ("exec", 'execve("/payload"'),
        ),
    ):
        reasons.append(R_SELFCHECK_EXEC)
    child_start = launcher.find("static void child_main(")
    child_end = launcher.find("static void usage(", child_start)
    main_start = launcher.find("int main(")
    child_body = (
        launcher[child_start:child_end]
        if child_start >= 0 and child_end > child_start
        else ""
    )
    main_body = launcher[main_start:] if main_start >= 0 else ""
    if not _ordered(
        child_body,
        (
            ("payload-stage", "stage_advance(&cursor, HOA_STAGE_payload)"),
            ("payload-copy", "copy_payload(payload, HOA_PAYLOAD_COPY"),
            ("payload-elf", "check_static_payload(HOA_PAYLOAD_COPY)"),
            ("pivot", "SYS_pivot_root"),
            ("exec", 'execve("/payload"'),
        ),
    ):
        reasons.append(R_PAYLOAD_ORDER)
    if not _ordered(
        main_body,
        (
            ("watchdog", "hoa_watchdog_main(cgroup, run_id, timeout"),
            ("arm", "HOA_WATCHDOG_READY_TOKEN"),
            ("clone", "syscall(SYS_clone"),
            ("child", "child_main(mode, payload, payload_size"),
        ),
    ):
        reasons.append(R_PAYLOAD_ORDER)
    for token in (
        "hoa_sha256_parse_hex",
        "hoa_sha256_final",
        "memcmp(actual, expected",
        "hoa_static_elf64_aarch64",
    ):
        if token not in launcher:
            reasons.append(R_PAYLOAD_BINDING)
            break
    if "size=32m" not in launcher or "size=64m" in launcher:
        reasons.append(R_ROOTFS)
    if "fd < 1024" in launcher:
        reasons.append(R_GUARD)

    if "namespace_differs_from_host" not in launcher:
        reasons.append(R_NAMESPACE_PROOF)

    if not _ordered(
        launcher,
        (
            ("rprivate", "MS_REC | MS_PRIVATE"),
            ("tmpfs", 'mount("tmpfs", "/mnt"'),
            ("pivot", "SYS_pivot_root"),
            ("seccomp", "install_seccomp()"),
            ("exec", 'execve("/payload"'),
        ),
    ):
        reasons.append(R_FIRST_BYTE_ORDER)

    if "MS_PRIVATE" not in launcher or "propagation_is_private" not in launcher:
        reasons.append(R_PROPAGATION)
    if "SYS_pivot_root" not in launcher:
        reasons.append(R_PIVOT_ROOT)

    if "cgroup.procs" not in watchdog:
        reasons.append(R_NO_WATCHDOG)
    if "hoa_parse_member_table" not in watchdog or "hoa_kill_role" not in watchdog:
        reasons.append(R_GUARD)
    for banned in ("pkill", "killall", "pgrep", "pidof"):
        if banned in watchdog:
            reasons.append(R_WATCHDOG_NAME_KILL)
            break

    if "SECCOMP_RET_KILL_PROCESS" not in launcher:
        reasons.append(R_SECCOMP_NOT_DENY)
    if "PR_SET_NO_NEW_PRIVS" not in launcher:
        reasons.append(R_NO_NEW_PRIVS)
    return reasons


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def audit_config(config: Mapping[str, Any]) -> list[str]:
    reasons: list[str] = []

    stages = tuple(config.get("stage_order") or ())
    if stages != STAGE_ORDER:
        reasons.append(R_STAGE_ORDER)

    first_byte = tuple(config.get("first_byte_order") or ())
    if first_byte != FIRST_BYTE_ORDER or not _is_subsequence(first_byte, STAGE_ORDER):
        reasons.append(R_FIRST_BYTE_ORDER)

    namespaces = config.get("namespaces") or {}
    if not all(namespaces.get(name) is True for name in ("pid", "mount", "ipc", "net", "uts")):
        reasons.append(R_NO_PID_NS)

    limits = config.get("limits") or {}
    scheme = limits.get("scheme")
    memory = limits.get("memory_bytes")
    if scheme not in (SCHEME_V1, SCHEME_V2):
        reasons.append(R_NO_HARD_LIMIT)
    elif not _int(memory) or memory <= 0 or memory > HARD_BUDGET_BYTES:
        reasons.append(R_NO_HARD_LIMIT)
    else:
        if limits.get("subtree") is not True or limits.get("covers_all_processes") is not True:
            reasons.append(R_NO_HARD_LIMIT)
        if limits.get("readback_verified") is not True:
            reasons.append(R_LIMIT_READBACK)
        if scheme == SCHEME_V1:
            memsw = limits.get("memsw_bytes")
            if (
                not _int(memsw)
                or memsw < memory
                or memsw > HARD_BUDGET_BYTES
            ):
                reasons.append(R_NO_HARD_LIMIT)

    watchdog = config.get("watchdog") or {}
    required = (
        "independent_process",
        "outside_guest_pid_namespace",
        "armed_before_clone",
        "inside_budget",
    )
    if not all(watchdog.get(key) is True for key in required):
        reasons.append(R_NO_WATCHDOG)
    timeout = watchdog.get("timeout_seconds")
    if not _int(timeout) or timeout <= 0:
        reasons.append(R_NO_WATCHDOG)
    elif timeout > WATCHDOG_MAX_SECONDS:
        reasons.append(R_WATCHDOG_TIMEOUT)

    single = config.get("single_process") or {}
    if single.get("default_deny") is not True:
        reasons.append(R_MULTI_PROCESS)
    if single.get("forbids_process_creation") is not True:
        reasons.append(R_MULTI_PROCESS)
    if single.get("forbids_mount_reboot_module_swap") is not True:
        reasons.append(R_MULTI_PROCESS)
    if single.get("no_new_privs") is not True:
        reasons.append(R_NO_NEW_PRIVS)
    allowlist = tuple(single.get("allowlist") or ())
    if not allowlist:
        reasons.append(R_MULTI_PROCESS)
    else:
        for name in FORBIDDEN_SYSCALLS:
            if name in allowlist:
                reasons.append(R_FORBIDDEN_SYSCALL)
        for name in REQUIRED_ALLOWED:
            if name not in allowlist:
                reasons.append(R_MISSING_SYSCALL)

    rootfs = config.get("rootfs") or {}
    rootfs_bytes = rootfs.get("bytes")
    if (
        not _int(rootfs_bytes)
        or rootfs_bytes <= 0
        or rootfs_bytes > ROOTFS_MAX_BYTES
    ):
        reasons.append(R_ROOTFS)

    payload = config.get("payload") or {}
    maximum = payload.get("max_bytes")
    if (
        not _int(maximum)
        or maximum <= 0
        or maximum > MAX_PAYLOAD_BYTES
        or (_int(rootfs_bytes) and _int(maximum) and maximum >= rootfs_bytes)
        or payload.get("require_elf64_aarch64") is not True
        or payload.get("sha256_verified") is not True
    ):
        reasons.append(R_PAYLOAD)
    if (
        payload.get("binding") != T06_BINDING
        or payload.get("sha256") != T06_SHA256
        or payload.get("bytes") != T06_BYTES
        or (_int(maximum) and maximum < T06_BYTES)
    ):
        reasons.append(R_PAYLOAD_BINDING)

    budget = config.get("budget") or {}
    if (
        budget.get("hard_limit_bytes") != HARD_BUDGET_BYTES
        or not _int(budget.get("smoke_limit_bytes"))
        or budget.get("smoke_limit_bytes") > SMOKE_BUDGET_BYTES
    ):
        reasons.append(R_BUDGET)

    ordered: list[str] = []
    for reason in reasons:
        if reason not in ordered:
            ordered.append(reason)
    return ordered


__all__ = [
    "STAGE_ORDER",
    "FIRST_BYTE_ORDER",
    "FORBIDDEN_SYSCALLS",
    "REQUIRED_ALLOWED",
    "HARD_BUDGET_BYTES",
    "SMOKE_BUDGET_BYTES",
    "MAX_PAYLOAD_BYTES",
    "ROOTFS_MAX_BYTES",
    "WATCHDOG_MAX_SECONDS",
    "audit_launcher",
    "audit_config",
    "ConfigError",
]
