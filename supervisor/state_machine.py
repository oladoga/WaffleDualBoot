#!/usr/bin/env python3
"""Supervisor lifecycle state machine with an abstract Transport (T09).

The lifecycle is fixed and cannot be skipped:

    preflight -> prepare -> run -> stop -> verify_cleanup -> report

Gate contract
-------------
``build_gate`` is the producer and ``gate_rejections`` is the consumer of one
schema (``hoa-p1-gate/2``).  A ready gate binds all of the following to one
authorized round: the device and its connection, the kernel release/build id,
the host snapshot digest, every build digest, the policy digest, the operation
phase, the validity window, the evidence class and a one-time ``gate_id``.
A gate is consumed before ``prepare``; replaying the same ``gate_id`` against
the same evidence root is refused with zero transport calls.  Legacy four-field
gates (``source``/``decision``/``device_id``/``expires_at_s``) and records with
``usable=false`` or ``admission=null`` are rejected as malformed/not ready.

Lifecycle rules
---------------
* A blocked gate stops at ``preflight``; ``prepare`` and ``run`` are never
  invoked.
* Any stage error, timeout or lost stream still goes through ``stop`` and
  ``verify_cleanup``.  A partially prepared round raises ``PrepareError`` with
  its ``ProcessHandle`` so rollback can be verified.
* ``stop`` is idempotent and only receives the round's ``ProcessHandle``
  (run_id + pid + start time).  Nothing is matched or killed by name.
* A transport exit code is never used as the guest exit code.  Without a
  device confirmation frame the verdict is ``TRANSPORT_LOST``.  Mutually
  exclusive exit fields, empty metrics or non-monotonic metrics can never
  produce ``PASS``.
* Cleanup that is not verified is persisted in ``.cleanup-lock.json`` and
  blocks every later ``Supervisor`` instance using the same evidence root
  until ``try_unlock`` verifies the stored handle is clean.

Offline only: no ADB, no network, no subprocess, no real process signalling.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence

from . import evidence

GATE_SCHEMA = "hoa-p1-gate/2"
GATE_SOURCE = "T16"
GATE_READY = "READY_FOR_P1"
PHASE_DEFAULT = "P1_MINIMAL_SELFTEST"
EVIDENCE_CLASSES = ("simulated", "lab", "device")

R_GATE_SCHEMA = "GATE_SCHEMA_MISMATCH"
R_GATE_NOT_T16 = "GATE_NOT_T16"
R_GATE_NOT_READY = "GATE_NOT_READY"
R_GATE_NOT_USABLE = "GATE_NOT_USABLE"
R_GATE_NO_ADMISSION = "GATE_NO_ADMISSION"
R_GATE_MALFORMED = "GATE_MALFORMED"
R_GATE_DEVICE = "GATE_DEVICE_MISMATCH"
R_GATE_CONNECTION = "GATE_CONNECTION_MISMATCH"
R_GATE_KERNEL = "GATE_KERNEL_MISMATCH"
R_GATE_SNAPSHOT = "GATE_SNAPSHOT_MISMATCH"
R_GATE_BUILD = "GATE_BUILD_MISMATCH"
R_GATE_POLICY = "GATE_POLICY_MISMATCH"
R_GATE_PHASE = "GATE_PHASE_MISMATCH"
R_GATE_TIER = "GATE_TIER_MISMATCH"
R_GATE_RUN = "GATE_RUN_MISMATCH"
R_GATE_EXPIRED = "GATE_EXPIRED"
R_GATE_INVALID_TIME = "GATE_INVALID_TIME"
R_GATE_REPLAYED = "GATE_REPLAYED"
R_GATE_LEDGER = "GATE_LEDGER_ERROR"
R_LOCKED = "LOCKED_UNVERIFIED_CLEANUP"
R_STAGE_EXCEPTION = "STAGE_EXCEPTION"
R_TIMEOUT = "TIMED_OUT"
R_TRANSPORT_LOST = "TRANSPORT_LOST"
R_EXEC_ERROR = "EXEC_ERROR"
R_SIGNALED = "GUEST_SIGNALED"
R_EXIT_NONZERO = "GUEST_EXIT_NONZERO"
R_EXIT_CONFLICT = "EXIT_STATE_CONFLICT"
R_NO_METRICS = "NO_METRICS"
R_BAD_METRICS = "BAD_METRICS"
R_CLEANUP_RESIDUE = "CLEANUP_RESIDUE"
R_CLEANUP_UNVERIFIED = "CLEANUP_UNVERIFIED"
R_RUNTIME = "RUNTIME_EXCEEDED"

GATE_REQUIRED_FIELDS = (
    "schema_version",
    "gate_id",
    "source",
    "decision",
    "usable",
    "admission",
    "evidence_class",
    "run_id",
    "device_id",
    "connection_id",
    "kernel_release",
    "kernel_build_id",
    "snapshot_sha256",
    "build_digests",
    "policy_sha256",
    "phase",
    "issued_at_s",
    "expires_at_s",
)


@dataclass(frozen=True)
class ProcessHandle:
    """Identity of this round's process tree.  Never a name."""

    run_id: str
    pid: int
    start_time_s: float
    tree: tuple[int, ...] = ()

    def pid_candidates(self) -> tuple[int, ...]:
        return (self.pid, *self.tree)


def same_process(left: ProcessHandle, right: ProcessHandle) -> bool:
    """PID-reuse guard: same pid alone is never enough."""

    return (
        left.run_id == right.run_id
        and left.pid == right.pid
        and abs(left.start_time_s - right.start_time_s) < 1e-6
    )


class PrepareError(RuntimeError):
    """``prepare`` failed after allocating some resources.

    ``handle`` identifies the partial process tree so the supervisor can stop
    it and verify rollback instead of leaving an untracked residue.
    """

    def __init__(self, detail: str, handle: ProcessHandle | None = None) -> None:
        super().__init__(detail)
        self.handle = handle


@dataclass(frozen=True)
class RunOptions:
    run_id: str
    device_id: str
    max_runtime_s: float
    connection_id: str = ""
    kernel_release: str = ""
    kernel_build_id: str = ""
    snapshot_sha256: str = ""
    build_digests: Mapping[str, str] = field(default_factory=dict)
    policy_sha256: str = ""
    phase: str = PHASE_DEFAULT
    evidence_class: str = "simulated"
    before: Mapping[str, Any] = field(default_factory=dict)
    after: Mapping[str, Any] = field(default_factory=dict)


@dataclass
class RunResult:
    guest_exit_code: int | None = None
    guest_signal: int | None = None
    exec_errno: int | None = None
    transport_exit_code: int | None = None
    device_confirmed: bool = False
    timed_out: bool = False
    stream_lost: bool = False
    duration_s: float = 0.0
    stdout: str = ""
    stderr: str = ""
    metrics: Sequence[Mapping[str, Any]] = ()


@dataclass
class CleanupReport:
    clean: bool
    residual: Sequence[str] = ()
    detail: str = ""


class Transport(Protocol):
    def prepare(self, run_id: str, options: RunOptions) -> ProcessHandle: ...

    def run(self, handle: ProcessHandle, options: RunOptions) -> RunResult: ...

    def stop(self, handle: ProcessHandle) -> None: ...

    def verify_cleanup(self, handle: ProcessHandle) -> CleanupReport: ...


@dataclass(frozen=True)
class GateExpectation:
    """The run's actual context, used to consume a gate."""

    run_id: str
    device_id: str
    connection_id: str
    kernel_release: str
    kernel_build_id: str
    snapshot_sha256: str
    build_digests: Mapping[str, str]
    policy_sha256: str
    phase: str = PHASE_DEFAULT
    evidence_class: str = "simulated"

    @classmethod
    def from_options(cls, options: RunOptions) -> "GateExpectation":
        return cls(
            run_id=options.run_id,
            device_id=options.device_id,
            connection_id=options.connection_id,
            kernel_release=options.kernel_release,
            kernel_build_id=options.kernel_build_id,
            snapshot_sha256=options.snapshot_sha256,
            build_digests=dict(options.build_digests),
            policy_sha256=options.policy_sha256,
            phase=options.phase,
            evidence_class=options.evidence_class,
        )


def canonical_digest(payload: Mapping[str, Any]) -> str:
    """Stable SHA-256 of a JSON mapping (sorted keys, compact separators)."""

    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _finite_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number):
        return None
    return number


def _gate_material(gate: Mapping[str, Any]) -> dict:
    return {key: gate[key] for key in GATE_REQUIRED_FIELDS if key != "gate_id"}


def build_gate(
    *,
    run_id: str,
    device_id: str,
    connection_id: str,
    kernel_release: str,
    kernel_build_id: str,
    snapshot_sha256: str,
    build_digests: Mapping[str, str],
    policy: Mapping[str, Any] | str,
    issued_at_s: float,
    expires_at_s: float,
    phase: str = PHASE_DEFAULT,
    evidence_class: str = "simulated",
    decision: str = GATE_READY,
    admission: Mapping[str, Any] | None = None,
    gate_id: str | None = None,
    nonce: str = "",
) -> dict:
    """Produce one gate record, the only shape ``gate_rejections`` accepts."""

    issued = _finite_number(issued_at_s)
    expires = _finite_number(expires_at_s)
    if issued is None or expires is None or expires <= issued:
        raise ValueError("gate validity window must be finite and increasing")
    if evidence_class not in EVIDENCE_CLASSES:
        raise ValueError(f"unknown evidence_class {evidence_class!r}")

    if isinstance(policy, Mapping):
        policy_sha256 = canonical_digest(policy)
    elif isinstance(policy, str) and len(policy) == 64:
        policy_sha256 = policy
    else:
        raise ValueError("policy must be a mapping or a 64-char digest")

    if not isinstance(build_digests, Mapping) or not build_digests:
        raise ValueError("build_digests must be a non-empty mapping")
    normalized_builds = {}
    for key, value in build_digests.items():
        if not isinstance(key, str) or not key or not isinstance(value, str) or not value:
            raise ValueError("build_digests keys/values must be non-empty strings")
        normalized_builds[key] = value

    for name, value in (
        ("run_id", run_id),
        ("device_id", device_id),
        ("connection_id", connection_id),
        ("kernel_release", kernel_release),
        ("kernel_build_id", kernel_build_id),
        ("snapshot_sha256", snapshot_sha256),
        ("phase", phase),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} must be a non-empty string")

    if decision == GATE_READY:
        if not isinstance(admission, Mapping) or not admission:
            raise ValueError("READY gate requires a non-empty admission mapping")
        usable = True
    else:
        if admission is not None:
            raise ValueError("blocked gate must not carry an admission")
        usable = False

    gate = {
        "schema_version": GATE_SCHEMA,
        "source": GATE_SOURCE,
        "decision": decision,
        "usable": usable,
        "admission": dict(admission) if isinstance(admission, Mapping) else None,
        "evidence_class": evidence_class,
        "run_id": run_id,
        "device_id": device_id,
        "connection_id": connection_id,
        "kernel_release": kernel_release,
        "kernel_build_id": kernel_build_id,
        "snapshot_sha256": snapshot_sha256,
        "build_digests": normalized_builds,
        "policy_sha256": policy_sha256,
        "phase": phase,
        "issued_at_s": issued,
        "expires_at_s": expires,
    }
    material = {**_gate_material(gate), "nonce": nonce}
    gate["gate_id"] = gate_id or f"gate-{canonical_digest(material)[:32]}"
    return gate


def gate_rejections(
    gate: Mapping[str, Any] | None,
    expectation: GateExpectation,
    *,
    now_s: float,
    consumed: Sequence[str] = (),
) -> list[str]:
    """Return stable rejection codes; an empty list means the gate is usable."""

    if not isinstance(gate, Mapping):
        return [R_GATE_MALFORMED]
    if gate.get("schema_version") != GATE_SCHEMA:
        return [R_GATE_SCHEMA]

    reasons: list[str] = []

    if gate.get("decision") != GATE_READY:
        reasons.append(R_GATE_NOT_READY)
    if gate.get("usable") is not True:
        reasons.append(R_GATE_NOT_USABLE)
    admission = gate.get("admission")
    if not isinstance(admission, Mapping) or not admission:
        reasons.append(R_GATE_NO_ADMISSION)
    if reasons:
        return _ordered(reasons)

    missing = [key for key in GATE_REQUIRED_FIELDS if key not in gate]
    if missing:
        return [R_GATE_MALFORMED]

    if gate.get("source") != GATE_SOURCE:
        reasons.append(R_GATE_NOT_T16)
    if not isinstance(gate.get("gate_id"), str) or not gate["gate_id"]:
        reasons.append(R_GATE_MALFORMED)
    elif gate["gate_id"] in consumed:
        reasons.append(R_GATE_REPLAYED)

    if gate.get("run_id") != expectation.run_id:
        reasons.append(R_GATE_RUN)
    if gate.get("device_id") != expectation.device_id:
        reasons.append(R_GATE_DEVICE)
    if gate.get("connection_id") != expectation.connection_id:
        reasons.append(R_GATE_CONNECTION)
    if gate.get("kernel_release") != expectation.kernel_release:
        reasons.append(R_GATE_KERNEL)
    if gate.get("kernel_build_id") != expectation.kernel_build_id:
        reasons.append(R_GATE_KERNEL)
    if gate.get("snapshot_sha256") != expectation.snapshot_sha256:
        reasons.append(R_GATE_SNAPSHOT)
    if gate.get("build_digests") != dict(expectation.build_digests):
        reasons.append(R_GATE_BUILD)
    if gate.get("policy_sha256") != expectation.policy_sha256:
        reasons.append(R_GATE_POLICY)
    if gate.get("phase") != expectation.phase:
        reasons.append(R_GATE_PHASE)
    if gate.get("evidence_class") != expectation.evidence_class:
        reasons.append(R_GATE_TIER)

    issued = _finite_number(gate.get("issued_at_s"))
    expires = _finite_number(gate.get("expires_at_s"))
    now = _finite_number(now_s)
    if issued is None or expires is None or now is None or expires <= issued:
        reasons.append(R_GATE_INVALID_TIME)
    else:
        if issued > now or expires <= now:
            reasons.append(R_GATE_EXPIRED)

    return _ordered(reasons)


def _ordered(reasons: Sequence[str]) -> list[str]:
    ordered: list[str] = []
    for reason in reasons:
        if reason not in ordered:
            ordered.append(reason)
    return ordered


@dataclass
class _Outcome:
    status: str
    verdict: str
    reasons: list[str]
    cleanup_clean: bool
    exec_errno: int | None
    exit_code: int | None
    signal: int | None
    timed_out: bool
    transport_exit_code: int | None


def _exit_field_count(result: RunResult) -> int:
    return sum(
        1
        for value in (result.exec_errno, result.guest_exit_code, result.guest_signal)
        if value is not None
    )


def _metrics_valid(
    metrics: Sequence[Mapping[str, Any]], started: float, now_s: float
) -> bool:
    last = -1.0
    for record in metrics:
        if not isinstance(record, Mapping):
            return False
        ts = _finite_number(record.get("ts"))
        if ts is None or ts < 0 or ts < last:
            return False
        if ts < started - 1e-9 or ts > now_s + 1e-9:
            return False
        last = ts
    return True


def _derive_outcome(
    result: RunResult | None,
    failure: str | None,
    cleanup: CleanupReport | None,
    options: RunOptions,
    *,
    started: float,
    now_s: float,
) -> _Outcome:
    reasons: list[str] = []

    if failure is not None:
        status, verdict = "FAILED", "STAGE_EXCEPTION"
        reasons.append(R_STAGE_EXCEPTION)
    elif result is None:
        status, verdict = "FAILED", "NO_RESULT"
        reasons.append(R_STAGE_EXCEPTION)
    elif result.stream_lost or not result.device_confirmed:
        status, verdict = "FAILED", "TRANSPORT_LOST"
        reasons.append(R_TRANSPORT_LOST)
    elif result.duration_s > options.max_runtime_s and not result.timed_out:
        status, verdict = "FAILED", "TIMED_OUT"
        reasons.append(R_RUNTIME)
    elif result.timed_out:
        status, verdict = "FAILED", "TIMED_OUT"
        reasons.append(R_TIMEOUT)
    elif _exit_field_count(result) > 1:
        status, verdict = "FAILED", "INVALID_EXIT_STATE"
        reasons.append(R_EXIT_CONFLICT)
    elif result.exec_errno is not None:
        status, verdict = "FAILED", "EXEC_ERROR"
        reasons.append(R_EXEC_ERROR)
    elif result.guest_signal is not None:
        status, verdict = "FAILED", "SIGNALED"
        reasons.append(R_SIGNALED)
    elif result.guest_exit_code is None:
        status, verdict = "FAILED", "TRANSPORT_LOST"
        reasons.append(R_TRANSPORT_LOST)
    elif result.guest_exit_code == 0:
        if not result.metrics:
            status, verdict = "FAILED", "NO_METRICS"
            reasons.append(R_NO_METRICS)
        elif not _metrics_valid(result.metrics, started, now_s):
            status, verdict = "FAILED", "BAD_METRICS"
            reasons.append(R_BAD_METRICS)
        else:
            status, verdict = "PASS", "GUEST_EXIT_0"
    else:
        status, verdict = "FAILED", "GUEST_EXIT_NONZERO"
        reasons.append(R_EXIT_NONZERO)

    cleanup_clean = bool(cleanup is not None and cleanup.clean)
    if cleanup is None:
        reasons.append(R_CLEANUP_UNVERIFIED)
        status = "FAILED"
    elif not cleanup.clean:
        reasons.append(R_CLEANUP_RESIDUE)
        status = "FAILED"

    return _Outcome(
        status=status,
        verdict=verdict,
        reasons=_ordered(reasons),
        cleanup_clean=cleanup_clean,
        exec_errno=None if result is None else result.exec_errno,
        exit_code=None if result is None else result.guest_exit_code,
        signal=None if result is None else result.guest_signal,
        timed_out=bool(result is not None and result.timed_out),
        transport_exit_code=None if result is None else result.transport_exit_code,
    )


class Supervisor:
    """Runs one round at a time through a ``Transport`` implementation."""

    def __init__(
        self,
        transport: Transport,
        evidence_root: Path,
        clock=None,
    ) -> None:
        self._transport = transport
        self._evidence_root = Path(evidence_root)
        self._clock = clock or time.time
        self._last_ts = 0.0
        self._active: ProcessHandle | None = None
        self._lock_path = self._evidence_root / ".cleanup-lock.json"
        self._consumed_path = self._evidence_root / ".consumed-gates.json"

    @property
    def locked(self) -> bool:
        return self._lock_path.exists()

    def _now(self) -> float:
        value = float(self._clock())
        if not math.isfinite(value) or value < self._last_ts:
            value = self._last_ts
        self._last_ts = value
        return value

    def stop(self) -> None:
        """Idempotent stop of the current round only (by handle)."""
        if self._active is not None:
            self._transport.stop(self._active)

    def try_unlock(self) -> bool:
        """Clear the persistent lock only after verifying the stored handle."""
        payload = self._read_json(self._lock_path)
        if payload is None:
            return True
        if not isinstance(payload, Mapping):
            return False
        pid = payload.get("pid")
        start = payload.get("start_time_s")
        run_id = payload.get("run_id")
        if (
            not isinstance(run_id, str)
            or isinstance(pid, bool)
            or not isinstance(pid, int)
            or pid <= 0
            or _finite_number(start) is None
        ):
            return False
        tree = payload.get("tree", ())
        if not isinstance(tree, (list, tuple)) or any(
            isinstance(item, bool) or not isinstance(item, int) for item in tree
        ):
            return False
        handle = ProcessHandle(run_id, pid, float(start), tuple(tree))
        try:
            report = self._transport.verify_cleanup(handle)
        except Exception:  # noqa: BLE001 - unverified stays locked
            return False
        if not report.clean:
            return False
        self._lock_path.unlink(missing_ok=True)
        self._active = None
        return True

    def _consumed_gate_ids(self) -> list[str]:
        payload = self._read_json(self._consumed_path)
        if not isinstance(payload, Mapping):
            return []
        values = payload.get("consumed")
        if not isinstance(values, list):
            return []
        return [value for value in values if isinstance(value, str) and value]

    def _consume_gate(self, gate_id: str) -> None:
        consumed = self._consumed_gate_ids()
        if gate_id not in consumed:
            consumed.append(gate_id)
        self._write_json(self._consumed_path, {"consumed": consumed})

    def _write_lock(self, handle: ProcessHandle | None, reasons: Sequence[str]) -> None:
        payload: dict[str, Any] = {
            "run_id": None if handle is None else handle.run_id,
            "pid": None if handle is None else handle.pid,
            "start_time_s": None if handle is None else handle.start_time_s,
            "tree": [] if handle is None else list(handle.tree),
            "reasons": list(reasons),
        }
        self._write_json(self._lock_path, payload)

    @staticmethod
    def _read_json(path: Path) -> Any:
        try:
            return json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            return None

    @staticmethod
    def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(
            json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        )
        tmp.replace(path)

    def run(self, gate: Mapping[str, Any] | None, options: RunOptions) -> dict:
        started = self._now()
        events: list[dict] = []
        audit: list[dict] = []

        def record(state: str, **detail) -> None:
            events.append({"ts": self._now(), "state": state, **detail})
            audit.append(
                {"ts": self._now(), "action": state, "run_id": options.run_id}
            )

        expectation = GateExpectation.from_options(options)
        preflight_reasons: list[str] = []
        if self.locked:
            preflight_reasons.append(R_LOCKED)
        preflight_reasons.extend(
            gate_rejections(
                gate,
                expectation,
                now_s=started,
                consumed=self._consumed_gate_ids(),
            )
        )
        preflight_reasons = _ordered(preflight_reasons)

        if not preflight_reasons:
            gate_id = gate["gate_id"]  # type: ignore[index]
            try:
                self._consume_gate(gate_id)
            except OSError:
                preflight_reasons = [R_GATE_LEDGER]

        if preflight_reasons:
            record("preflight_blocked", reasons=preflight_reasons)
            verdict_code = (
                "LOCKED_UNVERIFIED_CLEANUP"
                if R_LOCKED in preflight_reasons
                else "BLOCKED_GATE"
            )
            return self._report(
                options=options,
                started=started,
                gate=gate,
                outcome=_Outcome(
                    status="BLOCKED",
                    verdict=verdict_code,
                    reasons=preflight_reasons,
                    cleanup_clean=True,
                    exec_errno=None,
                    exit_code=None,
                    signal=None,
                    timed_out=False,
                    transport_exit_code=None,
                ),
                events=events,
                audit=audit,
                result=None,
            )

        record("preflight")
        handle: ProcessHandle | None = None
        result: RunResult | None = None
        cleanup: CleanupReport | None = None
        failure: str | None = None

        try:
            handle = self._transport.prepare(options.run_id, options)
            self._active = handle
            record("prepare", pid=handle.pid, start_time_s=handle.start_time_s)

            result = self._transport.run(handle, options)
            record(
                "run",
                guest_exit_code=result.guest_exit_code,
                guest_signal=result.guest_signal,
                device_confirmed=result.device_confirmed,
                timed_out=result.timed_out,
                stream_lost=result.stream_lost,
            )
        except PrepareError as exc:
            failure = f"{type(exc).__name__}: {exc}"
            handle = exc.handle
            self._active = handle
            record("prepare_error", detail=str(exc), has_handle=handle is not None)
        except Exception as exc:  # noqa: BLE001 - recorded, not swallowed
            failure = f"{type(exc).__name__}: {exc}"
            record("stage_error", detail=failure)
        finally:
            if handle is not None:
                try:
                    self._transport.stop(handle)
                    record("stop")
                except Exception as exc:  # noqa: BLE001
                    failure = failure or f"stop: {type(exc).__name__}: {exc}"
                    record("stop_error", detail=str(exc))

                try:
                    cleanup = self._transport.verify_cleanup(handle)
                    record(
                        "verify_cleanup",
                        clean=cleanup.clean,
                        residual=list(cleanup.residual),
                    )
                except Exception as exc:  # noqa: BLE001
                    failure = failure or f"verify: {type(exc).__name__}: {exc}"
                    cleanup = None
                    record("verify_error", detail=str(exc))

        outcome = _derive_outcome(
            result, failure, cleanup, options, started=started, now_s=self._now()
        )

        if handle is not None and not outcome.cleanup_clean:
            self._write_lock(handle, outcome.reasons)
        elif handle is not None:
            self._lock_path.unlink(missing_ok=True)
        elif failure is not None and cleanup is None:
            self._write_lock(None, outcome.reasons)

        return self._report(
            options=options,
            started=started,
            gate=gate,
            outcome=outcome,
            events=events,
            audit=audit,
            result=result,
        )

    def _report(
        self,
        *,
        options: RunOptions,
        started: float,
        gate: Mapping[str, Any] | None,
        outcome: _Outcome,
        events: list[dict],
        audit: list[dict],
        result: RunResult | None,
    ) -> dict:
        finished = self._now()
        run_dir = self._evidence_root / options.run_id

        metrics = []
        if result is not None:
            for record in result.metrics:
                if not isinstance(record, Mapping):
                    metrics.append({"ts": finished, "invalid_metric": True})
                    continue
                item = dict(record)
                ts = _finite_number(item.get("ts"))
                if ts is None or ts < 0:
                    item["ts"] = finished
                item.setdefault("ts", finished)
                metrics.append(item)
            metrics.sort(key=lambda item: float(item["ts"]))

        meta = {
            "run_id": options.run_id,
            "device_id": options.device_id,
            "started_at_s": started,
            "finished_at_s": finished,
            "adb_calls": 0,
            "evidence_class": options.evidence_class,
            "phase": options.phase,
            "connection_id": options.connection_id,
            "kernel_release": options.kernel_release,
            "kernel_build_id": options.kernel_build_id,
            "snapshot_sha256": options.snapshot_sha256,
            "policy_sha256": options.policy_sha256,
            "gate_schema": None if gate is None else gate.get("schema_version"),
            "gate_id": None if gate is None else gate.get("gate_id"),
            "gate_source": None if gate is None else gate.get("source"),
            "gate_decision": None if gate is None else gate.get("decision"),
            "gate_expires_at_s": None if gate is None else gate.get("expires_at_s"),
        }
        before = {"ts": started, **dict(options.before)}
        after = {"ts": finished, **dict(options.after)}
        verdict = {
            "ts": finished,
            "status": outcome.status,
            "verdict": outcome.verdict,
            "reasons": outcome.reasons,
            "exec_errno": outcome.exec_errno,
            "exit_code": outcome.exit_code,
            "signal": outcome.signal,
            "timed_out": outcome.timed_out,
            "cleanup_clean": outcome.cleanup_clean,
            "transport_exit_code": outcome.transport_exit_code,
        }

        evidence.write_evidence(
            run_dir,
            meta=meta,
            before=before,
            after=after,
            events=events,
            audit=audit,
            metrics=metrics,
            verdict=verdict,
            stdout="" if result is None else result.stdout,
            stderr="" if result is None else result.stderr,
        )

        return {
            "status": outcome.status,
            "verdict": outcome.verdict,
            "reasons": outcome.reasons,
            "run_id": options.run_id,
            "evidence_dir": str(run_dir),
            "locked": self.locked,
        }


__all__ = [
    "GATE_SCHEMA",
    "GATE_SOURCE",
    "GATE_READY",
    "PHASE_DEFAULT",
    "EVIDENCE_CLASSES",
    "ProcessHandle",
    "PrepareError",
    "RunOptions",
    "RunResult",
    "CleanupReport",
    "GateExpectation",
    "Transport",
    "Supervisor",
    "build_gate",
    "canonical_digest",
    "gate_rejections",
    "same_process",
]
