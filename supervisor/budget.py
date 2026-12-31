#!/usr/bin/env python3
"""R2/R3 budget admission and host-health evaluation (todo.md T08).

Two pure functions:

``check_admission(request)``
    Launch-time gate.  Enforces the fixed 2 GiB hard cap (128 MiB in smoke
    mode), the 2 GiB host reserve, and -- critically -- that the memory limit
    comes from an independent v1 ``memory`` + ``memory.memsw`` subtree with
    ``0 < memory <= memsw <= budget`` and matching readbacks.  This host has no
    v2 ``memory.max`` evidence, so v2 is rejected rather than substituted.
    ``tmpfs size=`` and RSS polling never qualify.

``evaluate_tick(snapshot)``
    One R3 monitoring sample.  Any of: heartbeat > 2.0 s, system_server PID
    drift, lost root channel, LMKD kill growth or counter regression,
    unknown/SEVERE thermal state, MemAvailable < 2 GiB, cgroup usage over
    limit, non-finite/negative metrics, timestamp regression/stale sample,
    runtime over budget, or a missing required metric aborts.

All memory quantities are bytes and end in ``_bytes``.  No unit conversion is
performed anywhere in this module.

No function here performs I/O, spawns processes, or imports subprocess.
"""

from __future__ import annotations

import math
from typing import Any, Mapping

# --- R2 constants -----------------------------------------------------------

HARD_BUDGET_BYTES = 2_147_483_648  # 2 GiB, absolute experiment cap
SMOKE_BUDGET_BYTES = 134_217_728  # 128 MiB, first smoke rounds
HOST_RESERVE_BYTES = 2_147_483_648  # MemAvailable must keep 2 GiB free
MIN_MEM_AVAILABLE_BYTES = 2_147_483_648  # R3 abort threshold

# --- R3 constants -----------------------------------------------------------

MAX_HEARTBEAT_SECONDS = 2.0
SEVERE_THERMAL_STATES = ("SEVERE", "CRITICAL", "EMERGENCY", "SHUTDOWN")
KNOWN_THERMAL_STATES = (
    "NONE",
    "LIGHT",
    "MODERATE",
    "SEVERE",
    "CRITICAL",
    "EMERGENCY",
    "SHUTDOWN",
)
DEFAULT_SAMPLE_TTL_SECONDS = 2.0

SCHEME_V1 = "v1_memory_memsw"
SCHEME_V2 = "v2_memory_max"

# --- Reason codes -----------------------------------------------------------

R_INVALID_BUDGET = "REJECT_INVALID_BUDGET"
R_BUDGET_TOO_LARGE = "REJECT_BUDGET_TOO_LARGE"
R_SMOKE_BUDGET = "REJECT_SMOKE_BUDGET"
R_MEM_AVAILABLE = "REJECT_MEM_AVAILABLE"
R_NO_HARD_LIMIT = "REJECT_NO_HARD_LIMIT"
R_V2_NOT_LOCAL = "REJECT_V2_NOT_LOCAL_HARD_LIMIT"
R_V1_NO_MEMSW = "REJECT_V1_NO_MEMSW"
R_LIMIT_READBACK = "REJECT_LIMIT_READBACK"
R_ROOT_LIMIT = "REJECT_ROOT_LIMIT_NOT_SUBTREE"
R_UNCOVERED_PROCESSES = "REJECT_UNCOVERED_PROCESSES"
R_UNACCOUNTED_BOOTSTRAP = "REJECT_UNACCOUNTED_BOOTSTRAP"
R_ACCOUNTING_OVER_BUDGET = "REJECT_ACCOUNTING_EXCEEDS_BUDGET"
R_SWAP_UNKNOWN = "REJECT_SWAP_UNKNOWN"
R_NO_TASK_LIMIT = "REJECT_NO_TASK_LIMIT"
R_LIMIT_ABOVE_BUDGET = "REJECT_LIMIT_ABOVE_BUDGET"
R_MISSING_METRIC = "REJECT_MISSING_METRIC"
R_INVALID_METRIC = "REJECT_INVALID_METRIC"
R_HEARTBEAT = "REJECT_HEARTBEAT_TIMEOUT"
R_PID_DRIFT = "REJECT_SYSTEM_SERVER_RESTART"
R_ROOT_LOST = "REJECT_ROOT_LOST"
R_LMKD = "REJECT_LMKD_KILL"
R_THERMAL = "REJECT_THERMAL_SEVERE"
R_THERMAL_UNKNOWN = "REJECT_THERMAL_UNKNOWN"
R_MEM_LOW = "REJECT_MEM_AVAILABLE_LOW"
R_CGROUP_OVER = "REJECT_CGROUP_OVER_LIMIT"
R_COUNTER_REGRESSION = "REJECT_COUNTER_REGRESSION"
R_TS_REGRESSION = "REJECT_TIMESTAMP_REGRESSION"
R_STALE = "REJECT_SAMPLE_STALE"
R_RUNTIME = "REJECT_RUNTIME_EXCEEDED"


def _as_int(value: Any) -> int | None:
    """Return an int, rejecting bools/floats/strings."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number):
        return None
    return number


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def _get_int(source: Mapping[str, Any], key: str) -> int | None:
    return _as_int(source.get(key))


def _missing(request: Mapping[str, Any], keys) -> list[str]:
    return [k for k in keys if k not in request]


def check_admission(request: Mapping[str, Any]) -> dict:
    """Evaluate R2 launch admission.

    ``request`` keys:

    ``budget_bytes``            requested hard cap
    ``mode``                    ``"full"`` (default) or ``"smoke"``
    ``mem_available_bytes``     host MemAvailable at admission time
    ``accounted_bytes``         expected usage covered by the cgroup limit
    ``cgroup``                  see ``_check_cgroup``
    ``bootstrap_buffer_bytes``  bytes buffered before the guest exists
    ``bootstrap_included``      whether those buffers sit inside the cgroup
    ``swap_accounting_included`` swap accounted to the same limit
    ``persistent_writeback_ruled_out``  no persistent writeback path
    ``cgroup_pids_available``   kernel exposes the pids controller
    ``single_process_enforced`` launcher blocks fork/clone/threads
    ``single_process_verified`` that policy was actually verified

    Returns ``{"allowed": bool, "reasons": [...], "budget_bytes": int|None}``.
    Reasons are stable codes; order is deterministic.
    """

    reasons: list[str] = []

    budget = _get_int(request, "budget_bytes")
    if budget is None or budget <= 0:
        reasons.append(R_INVALID_BUDGET)
        budget = None
    elif budget > HARD_BUDGET_BYTES:
        reasons.append(R_BUDGET_TOO_LARGE)

    mode = request.get("mode", "full")
    if mode == "smoke":
        if budget is not None and budget > SMOKE_BUDGET_BYTES:
            reasons.append(R_SMOKE_BUDGET)
    elif mode != "full":
        reasons.append(R_INVALID_METRIC)

    if "mem_available_bytes" not in request:
        reasons.append(R_MISSING_METRIC)
    else:
        mem_available = _get_int(request, "mem_available_bytes")
        if mem_available is None or mem_available < 0:
            reasons.append(R_INVALID_METRIC)
        elif budget is not None and mem_available < budget + HOST_RESERVE_BYTES:
            reasons.append(R_MEM_AVAILABLE)

    reasons.extend(_check_cgroup(request.get("cgroup"), budget))

    accounted = _get_int(request, "accounted_bytes")
    bootstrap = _get_int(request, "bootstrap_buffer_bytes")
    included = _as_bool(request.get("bootstrap_included"))

    if bootstrap is None or bootstrap < 0 or accounted is None or accounted < 0:
        reasons.append(R_INVALID_METRIC)
    else:
        if bootstrap > 0 and included is not True:
            reasons.append(R_UNACCOUNTED_BOOTSTRAP)
        limit = None
        cgroup = request.get("cgroup")
        if isinstance(cgroup, Mapping) and cgroup.get("scheme") == SCHEME_V1:
            limit = _get_int(cgroup, "memory_limit_bytes")
        if limit is None:
            limit = budget
        if limit is not None and accounted + bootstrap > limit:
            reasons.append(R_ACCOUNTING_OVER_BUDGET)

    swap_included = _as_bool(request.get("swap_accounting_included"))
    writeback_excluded = _as_bool(request.get("persistent_writeback_ruled_out"))
    if swap_included is not True or writeback_excluded is not True:
        reasons.append(R_SWAP_UNKNOWN)

    pids_available = _as_bool(request.get("cgroup_pids_available"))
    if pids_available is None:
        reasons.append(R_MISSING_METRIC)
    elif pids_available is False:
        enforced = _as_bool(request.get("single_process_enforced"))
        verified = _as_bool(request.get("single_process_verified"))
        if enforced is not True or verified is not True:
            reasons.append(R_NO_TASK_LIMIT)

    ordered: list[str] = []
    for reason in reasons:
        if reason not in ordered:
            ordered.append(reason)

    return {
        "allowed": not ordered,
        "reasons": ordered,
        "budget_bytes": budget,
    }


def _check_cgroup(cgroup: Any, budget: int | None) -> list[str]:
    if not isinstance(cgroup, Mapping):
        return [R_MISSING_METRIC]

    reasons: list[str] = []
    scheme = cgroup.get("scheme")

    if scheme == SCHEME_V1:
        memory = _get_int(cgroup, "memory_limit_bytes")
        memsw = _get_int(cgroup, "memsw_limit_bytes")
        memory_back = _get_int(cgroup, "memory_readback_bytes")
        memsw_back = _get_int(cgroup, "memsw_readback_bytes")

        if memory is None or memory <= 0:
            reasons.append(R_NO_HARD_LIMIT)
        elif memory_back != memory:
            reasons.append(R_LIMIT_READBACK)

        if memsw is None or memsw <= 0:
            reasons.append(R_V1_NO_MEMSW)
        elif memsw_back != memsw:
            reasons.append(R_LIMIT_READBACK)

        if memory is not None and memsw is not None and memsw < memory:
            reasons.append(R_V1_NO_MEMSW)
    elif scheme == SCHEME_V2:
        # This host only has v1 /dev/memcg with an independent memory+memsw
        # subtree.  v2 memory.max is not a substitute for that evidence.
        reasons.append(R_V2_NOT_LOCAL)
        return reasons
    else:
        # tmpfs size=, RSS polling, missing cgroup, or anything else.
        reasons.append(R_NO_HARD_LIMIT)
        return reasons

    if _as_bool(cgroup.get("subtree")) is not True:
        reasons.append(R_ROOT_LIMIT)
    if _as_bool(cgroup.get("covers_all_processes")) is not True:
        reasons.append(R_UNCOVERED_PROCESSES)

    if budget is not None:
        memory = _get_int(cgroup, "memory_limit_bytes")
        memsw = _get_int(cgroup, "memsw_limit_bytes")
        if memory is not None and memory > budget:
            reasons.append(R_LIMIT_ABOVE_BUDGET)
        if memsw is not None and memsw > budget:
            reasons.append(R_LIMIT_ABOVE_BUDGET)

    return reasons


_TICK_REQUIRED = (
    "elapsed_seconds",
    "max_runtime_seconds",
    "heartbeat_latency_seconds",
    "system_server_pid",
    "expected_system_server_pid",
    "root_available",
    "lmkd_kill_count",
    "previous_lmkd_kill_count",
    "thermal_status",
    "mem_available_bytes",
    "cgroup_usage_bytes",
    "cgroup_limit_bytes",
    "sample_timestamp_s",
    "previous_timestamp_s",
    "now_s",
)


def evaluate_tick(snapshot: Mapping[str, Any]) -> dict:
    """Evaluate one R3 sample.  Returns ``{action, reasons}``."""

    if not isinstance(snapshot, Mapping):
        return {"action": "ABORT", "reasons": [R_MISSING_METRIC]}

    missing = _missing(snapshot, _TICK_REQUIRED)
    if missing:
        return {"action": "ABORT", "reasons": [R_MISSING_METRIC]}

    reasons: list[str] = []

    elapsed = _as_float(snapshot.get("elapsed_seconds"))
    max_runtime = _as_float(snapshot.get("max_runtime_seconds"))
    if elapsed is None or max_runtime is None or elapsed < 0 or max_runtime <= 0:
        reasons.append(R_INVALID_METRIC)
    elif elapsed > max_runtime:
        reasons.append(R_RUNTIME)

    heartbeat = _as_float(snapshot.get("heartbeat_latency_seconds"))
    if heartbeat is None or heartbeat < 0:
        reasons.append(R_INVALID_METRIC)
    elif heartbeat > MAX_HEARTBEAT_SECONDS:
        reasons.append(R_HEARTBEAT)

    pid = _get_int(snapshot, "system_server_pid")
    expected_pid = _get_int(snapshot, "expected_system_server_pid")
    if pid is None or expected_pid is None or pid <= 0 or expected_pid <= 0:
        reasons.append(R_INVALID_METRIC)
    elif pid != expected_pid:
        reasons.append(R_PID_DRIFT)

    root = _as_bool(snapshot.get("root_available"))
    if root is None:
        reasons.append(R_INVALID_METRIC)
    elif root is False:
        reasons.append(R_ROOT_LOST)

    lmkd = _get_int(snapshot, "lmkd_kill_count")
    prev_lmkd = _get_int(snapshot, "previous_lmkd_kill_count")
    if lmkd is None or prev_lmkd is None or lmkd < 0 or prev_lmkd < 0:
        reasons.append(R_INVALID_METRIC)
    elif lmkd < prev_lmkd:
        reasons.append(R_COUNTER_REGRESSION)
    elif lmkd > prev_lmkd:
        reasons.append(R_LMKD)

    thermal = snapshot.get("thermal_status")
    if not isinstance(thermal, str):
        reasons.append(R_INVALID_METRIC)
    else:
        state = thermal.strip().upper()
        if state not in KNOWN_THERMAL_STATES:
            reasons.append(R_THERMAL_UNKNOWN)
        elif state in SEVERE_THERMAL_STATES:
            reasons.append(R_THERMAL)

    mem_available = _get_int(snapshot, "mem_available_bytes")
    if mem_available is None or mem_available < 0:
        reasons.append(R_INVALID_METRIC)
    elif mem_available < MIN_MEM_AVAILABLE_BYTES:
        reasons.append(R_MEM_LOW)

    usage = _get_int(snapshot, "cgroup_usage_bytes")
    limit = _get_int(snapshot, "cgroup_limit_bytes")
    if usage is None or limit is None or usage < 0 or limit <= 0:
        reasons.append(R_INVALID_METRIC)
    elif usage > limit:
        reasons.append(R_CGROUP_OVER)

    sample_ts = _as_float(snapshot.get("sample_timestamp_s"))
    prev_ts = _as_float(snapshot.get("previous_timestamp_s"))
    now_ts = _as_float(snapshot.get("now_s"))
    ttl = _as_float(snapshot.get("sample_ttl_seconds", DEFAULT_SAMPLE_TTL_SECONDS))

    if sample_ts is None or prev_ts is None or now_ts is None or ttl is None:
        reasons.append(R_INVALID_METRIC)
    else:
        if ttl <= 0:
            reasons.append(R_INVALID_METRIC)
        if sample_ts < prev_ts or sample_ts > now_ts or now_ts < prev_ts:
            reasons.append(R_TS_REGRESSION)
        if now_ts - sample_ts > ttl:
            reasons.append(R_STALE)

    # De-duplicate while preserving first-seen order.
    ordered: list[str] = []
    for reason in reasons:
        if reason not in ordered:
            ordered.append(reason)

    return {
        "action": "ABORT" if ordered else "CONTINUE",
        "reasons": ordered,
    }


__all__ = [
    "HARD_BUDGET_BYTES",
    "SMOKE_BUDGET_BYTES",
    "HOST_RESERVE_BYTES",
    "MIN_MEM_AVAILABLE_BYTES",
    "MAX_HEARTBEAT_SECONDS",
    "check_admission",
    "evaluate_tick",
]
