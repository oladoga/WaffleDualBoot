#!/usr/bin/env python3
"""Offline supervisor CLI for T10: ``start`` / ``status`` / ``stop`` / ``verify``.

Safety rules enforced here:

* ``--dry-run`` is the default.  ``--no-dry-run`` is refused because this task
  deliberately does not implement a real ADB transport.
* ``start`` requires a T16 ``READY_FOR_P1`` gate for the same device and a
  fresh expiry.  Anything else is ``BLOCKED`` and the transport is never
  touched (prepare/run calls stay at zero).
* R07 splits ``--mode selfcheck`` (no payload, no guest exec, no T07 frame)
  from ``--mode smoke`` (only the pinned T06 static ELF, hash/length/ELF
  checked before the transport exists).  There is no fallback payload.
* ``stop`` and ``verify`` are *not* blocked by an expired gate: an experiment
  that already started must always be stoppable and auditable.
* The ``lab`` profile is offline-only and can never present a device gate.
* ``adb_calls`` is always 0; this module never imports ``subprocess``.

Every completed round writes a nine-file R5 evidence bundle under
``artifacts/runtime/evidence/<run_id>`` (git-ignored).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
import time
from pathlib import Path
from typing import Any, Mapping

if __package__ in (None, ""):  # allow `python3 supervisor/cli.py ...`
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from supervisor import budget, evidence  # type: ignore
    from runtime.payload import PayloadError, verify_smoke_payload  # type: ignore
    from runtime.policy import audit_config, audit_launcher  # type: ignore
    from supervisor.state_machine import (  # type: ignore
        CleanupReport,
        PHASE_DEFAULT,
        ProcessHandle,
        RunOptions,
        RunResult,
        Supervisor,
        canonical_digest,
    )
else:
    from . import budget, evidence
    from runtime.payload import PayloadError, verify_smoke_payload
    from runtime.policy import audit_config, audit_launcher
    from .state_machine import (
        CleanupReport,
        PHASE_DEFAULT,
        ProcessHandle,
        RunOptions,
        RunResult,
        Supervisor,
        canonical_digest,
    )

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = ROOT / "runtime" / "runtime.json"
DEFAULT_EVIDENCE = ROOT / "artifacts" / "runtime" / "evidence"
DEFAULT_PAYLOAD = ROOT / "artifacts" / "smoke" / "smoke_init"

MODE_SELFCHECK = "selfcheck"
MODE_SMOKE = "smoke"
RUN_MODES = (MODE_SELFCHECK, MODE_SMOKE)

EXIT_PASS = 0
EXIT_FAILED = 1
EXIT_BLOCKED = 3
EXIT_REFUSED_TRANSPORT = 4
EXIT_REFUSED_CONFIG = 5
EXIT_EVIDENCE = 6

FAULTS = (
    "none",
    "exit-nonzero",
    "signal",
    "timeout",
    "stream-lost",
    "cleanup-residue",
    "prepare-error",
    "r3-abort",
)

R_REAL_TRANSPORT = "REAL_TRANSPORT_NOT_IMPLEMENTED"
R_BAD_CONFIG = "CONFIG_AUDIT_FAILED"
R_SOURCE_AUDIT = "SOURCE_AUDIT_FAILED"
R_EVIDENCE = "EVIDENCE_WRITE_FAILED"
R_T07 = "T07_BOOTSTRAP_FAILED"
R_LAB_GATE = "LAB_CANNOT_SIGN_DEVICE_GATE"
R_RUN_MODE = "MODE_NOT_AUTHORIZED"
R_SELFCHECK_PAYLOAD = "SELFCHECK_PAYLOAD_FORBIDDEN"
R_PAYLOAD = "PAYLOAD_BINDING_FAILED"

# T10 is an offline dry-run.  The fake transport has its own simulated context;
# the gate must bind exactly this context, which is never copied from the gate
# file itself.  A real device gate (other connection/kernel/build/evidence
# class) is rejected until R07/R10a adds the real transport.
SIM_CONNECTION_ID = "offline-simulated"
SIM_KERNEL_RELEASE = "simulated-arm64-6.1"
SIM_KERNEL_BUILD_ID = "simulated-build-id"
SIM_SNAPSHOT_BYTES = b"HOA-T10-OFFLINE-SNAPSHOT\n"
SIM_EVIDENCE_CLASS = "simulated"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def simulated_build_digests() -> dict[str, str]:
    return {
        "guard": _sha256_file(ROOT / "runtime" / "guard.c"),
        "launcher": _sha256_file(ROOT / "launcher" / "launcher.c"),
        "pipeline": _sha256_file(ROOT / "isolation" / "pipeline.h"),
        "sha256": _sha256_file(ROOT / "runtime" / "sha256.c"),
        "watchdog": _sha256_file(ROOT / "runtime" / "watchdog.c"),
    }


def simulated_binding(config: Mapping[str, Any], run_id: str, device_id: str) -> dict:
    """The run's actual offline context; a gate must match every field."""

    return {
        "run_id": run_id,
        "device_id": device_id,
        "connection_id": SIM_CONNECTION_ID,
        "kernel_release": SIM_KERNEL_RELEASE,
        "kernel_build_id": SIM_KERNEL_BUILD_ID,
        "snapshot_sha256": hashlib.sha256(SIM_SNAPSHOT_BYTES).hexdigest(),
        "build_digests": simulated_build_digests(),
        "policy_sha256": canonical_digest(config),
        "phase": PHASE_DEFAULT,
        "evidence_class": SIM_EVIDENCE_CLASS,
    }


class CliError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _load_json_file(path: Path) -> Any:
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise CliError(R_BAD_CONFIG, f"{path.name}: {exc}") from exc


def load_config(path: Path) -> dict:
    payload = _load_json_file(path)
    if not isinstance(payload, dict):
        raise CliError(R_BAD_CONFIG, "config must be an object")
    return payload


def load_ram_stream():
    spec = importlib.util.spec_from_file_location(
        "hoa_ram_stream", ROOT / "tools" / "ram_stream.py"
    )
    if spec is None or spec.loader is None:
        raise CliError(R_T07, "ram_stream.py not importable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_bootstrap_frame(payload: bytes, max_total: int) -> dict:
    """Round-trip the payload through the T07 frame before touching anything."""

    ram = load_ram_stream()
    frame = ram.encode_frame([("payload", payload, 0o700)], max_total=max_total)
    entries = ram.decode_frame(frame, max_total=max_total)
    if len(entries) != 1 or entries[0][0] != "payload" or entries[0][1] != payload:
        raise CliError(R_T07, "frame round-trip mismatch")
    body = frame[: -ram.TRAILER.size]
    return {
        "frame_bytes": len(frame),
        "frame_sha256": hashlib.sha256(frame).hexdigest(),
        "package_sha256": hashlib.sha256(body).hexdigest(),
        "payload_bytes": len(payload),
        "entries": len(entries),
        "roundtrip": True,
        "max_total_bytes": max_total,
    }


class _Clock:
    def __init__(self, start: float) -> None:
        self._value = float(start)

    def __call__(self) -> float:
        self._value += 0.05
        return self._value


def _tick_snapshots() -> list[dict]:
    ticks = []
    for index in range(3):
        ticks.append(
            {
                "elapsed_seconds": 0.5 + index,
                "max_runtime_seconds": 30.0,
                "heartbeat_latency_seconds": 0.1 + index * 0.01,
                "system_server_pid": 3596,
                "expected_system_server_pid": 3596,
                "root_available": True,
                "lmkd_kill_count": 10,
                "previous_lmkd_kill_count": 10,
                "thermal_status": "MODERATE",
                "mem_available_bytes": 4 << 30,
                "cgroup_usage_bytes": (32 + index) << 20,
                "cgroup_limit_bytes": 128 << 20,
                "sample_timestamp_s": 1000.0 + index,
                "previous_timestamp_s": 999.0 + index,
                "now_s": 1000.2 + index,
            }
        )
    return ticks


class DryRunTransport:
    """Deterministic in-memory transport.  Never contacts a device."""

    def __init__(
        self,
        *,
        fault: str = "none",
        tick_count: int = 3,
        clock=None,
        mode: str = MODE_SELFCHECK,
    ) -> None:
        if fault not in FAULTS:
            raise CliError(R_BAD_CONFIG, f"unknown fault {fault}")
        if mode not in RUN_MODES:
            raise CliError(R_RUN_MODE, mode)
        self._fault = fault
        self._tick_count = max(1, tick_count)
        self._clock = clock or time.time
        self._mode = mode
        self.calls: list[tuple] = []
        self._stopped: set[tuple[str, int]] = set()
        self.r3_results: list[dict] = []

    def count(self, name: str) -> int:
        return sum(1 for call in self.calls if call[0] == name)

    def prepare(self, run_id: str, options: RunOptions) -> ProcessHandle:
        self.calls.append(("prepare", run_id))
        if self._fault == "prepare-error":
            raise RuntimeError("dry-run prepare failure")
        return ProcessHandle(run_id, 4321, 1000.0, (4321, 4322))

    def run(self, handle: ProcessHandle, options: RunOptions) -> RunResult:
        self.calls.append(("run", handle.run_id))
        snapshots = _tick_snapshots()[: self._tick_count]
        if self._fault == "r3-abort":
            snapshots[-1] = dict(snapshots[-1])
            snapshots[-1]["mem_available_bytes"] = budget.MIN_MEM_AVAILABLE_BYTES - 1

        metrics = []
        abort_reasons: list[str] = []
        for snapshot in snapshots:
            verdict = budget.evaluate_tick(snapshot)
            self.r3_results.append(verdict)
            metrics.append(
                {
                    "ts": float(self._clock()),
                    "kind": "r3_tick",
                    "action": verdict["action"],
                    "reasons": verdict["reasons"],
                }
            )
            if verdict["action"] != "CONTINUE":
                abort_reasons.extend(verdict["reasons"])

        if self._fault == "timeout":
            return RunResult(
                timed_out=True,
                device_confirmed=True,
                duration_s=30.5,
                metrics=metrics,
            )
        if self._fault == "stream-lost":
            return RunResult(
                stream_lost=True,
                device_confirmed=False,
                transport_exit_code=0,
                metrics=metrics,
            )
        if self._fault == "exit-nonzero":
            return RunResult(
                guest_exit_code=2,
                device_confirmed=True,
                duration_s=1.0,
                metrics=metrics,
            )
        if self._fault in ("signal", "r3-abort"):
            return RunResult(
                guest_signal=9,
                device_confirmed=True,
                duration_s=1.0 if self._fault == "signal" else 1.4,
                stderr=(
                    "HOA_R3_ABORT reasons=" + ",".join(abort_reasons) + "\n"
                    if abort_reasons
                    else ""
                ),
                metrics=metrics,
            )
        if self._mode == MODE_SELFCHECK:
            return RunResult(
                guest_exit_code=0,
                device_confirmed=True,
                duration_s=1.0,
                stdout="HOA_SELFCHECK_OK pid=1\n",
                stderr="",
                metrics=metrics,
            )
        return RunResult(
            guest_exit_code=0,
            device_confirmed=True,
            duration_s=1.25,
            stdout="HOA_SMOKE_OK pid=1 ppid=0\n",
            stderr="HOA_SMOKE_STDERR_OK\n",
            metrics=metrics,
        )

    def stop(self, handle: ProcessHandle) -> None:
        self.calls.append(("stop", handle.run_id, handle.pid, handle.start_time_s))
        self._stopped.add((handle.run_id, handle.pid))

    def verify_cleanup(self, handle: ProcessHandle) -> CleanupReport:
        self.calls.append(("verify_cleanup", handle.run_id))
        if self._fault == "cleanup-residue":
            return CleanupReport(clean=False, residual=("mount:/mnt", "cgroup"))
        return CleanupReport(clean=True)


def _read_gate(path: Path | None) -> Mapping[str, Any] | None:
    if path is None:
        return None
    if not path.is_file():
        return None
    payload = _load_json_file(path)
    if not isinstance(payload, dict):
        return None
    return payload


def _emit(payload: Mapping[str, Any], code: int) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True))
    return code


def _cmd_start(args: argparse.Namespace) -> int:
    if not args.dry_run:
        return _emit(
            {
                "status": "REFUSED",
                "verdict": R_REAL_TRANSPORT,
                "dry_run": False,
                "adb_calls": 0,
                "detail": "T10 implements no real ADB transport; use --dry-run",
            },
            EXIT_REFUSED_TRANSPORT,
        )

    mode = args.mode
    if mode not in RUN_MODES:
        return _emit(
            {
                "status": "REFUSED",
                "verdict": R_RUN_MODE,
                "run_mode": mode,
                "detail": "only selfcheck and smoke are authorized",
                "dry_run": True,
                "adb_calls": 0,
                "transport_calls": [],
            },
            EXIT_REFUSED_CONFIG,
        )
    if mode == MODE_SELFCHECK and args.payload is not None:
        return _emit(
            {
                "status": "REFUSED",
                "verdict": R_SELFCHECK_PAYLOAD,
                "run_mode": mode,
                "detail": "selfcheck accepts no payload; use --mode smoke",
                "dry_run": True,
                "adb_calls": 0,
                "transport_calls": [],
            },
            EXIT_REFUSED_CONFIG,
        )

    if args.profile == "lab" and args.gate_file:
        return _emit(
            {
                "status": "REFUSED",
                "verdict": R_LAB_GATE,
                "dry_run": True,
                "adb_calls": 0,
                "detail": "lab runs offline only and cannot present a device gate",
            },
            EXIT_REFUSED_CONFIG,
        )

    config = load_config(Path(args.config))
    config_reasons = audit_config(config)
    if config_reasons:
        return _emit(
            {
                "status": "REFUSED",
                "verdict": R_BAD_CONFIG,
                "reasons": config_reasons,
                "dry_run": True,
                "adb_calls": 0,
            },
            EXIT_REFUSED_CONFIG,
        )

    source_reasons = _audit_sources()
    if source_reasons:
        return _emit(
            {
                "status": "REFUSED",
                "verdict": R_SOURCE_AUDIT,
                "reasons": source_reasons,
                "dry_run": True,
                "adb_calls": 0,
            },
            EXIT_REFUSED_CONFIG,
        )

    payload_info = None
    payload_path = None
    frame = None
    if mode == MODE_SMOKE:
        payload_cfg = config.get("payload") or {}
        payload_path = Path(args.payload) if args.payload else DEFAULT_PAYLOAD
        try:
            payload_info = verify_smoke_payload(
                payload_path,
                expected_sha256=str(payload_cfg.get("sha256", "")),
                expected_bytes=int(payload_cfg.get("bytes", 0)),
                max_bytes=int(payload_cfg.get("max_bytes", 0)),
            )
            payload_bytes = payload_path.read_bytes()
            if hashlib.sha256(payload_bytes).hexdigest() != payload_info["sha256"]:
                raise PayloadError(
                    "PAYLOAD_CHANGED_AFTER_BIND", payload_path.name
                )
            frame = build_bootstrap_frame(
                payload_bytes, int(payload_cfg.get("max_bytes", 0))
            )
        except PayloadError as exc:
            return _emit(
                {
                    "status": "REFUSED",
                    "verdict": R_PAYLOAD,
                    "code": exc.code,
                    "detail": exc.detail,
                    "run_mode": mode,
                    "dry_run": True,
                    "adb_calls": 0,
                    "transport_calls": [],
                },
                EXIT_REFUSED_CONFIG,
            )
        except Exception as exc:  # noqa: BLE001 - reported as a refusal
            return _emit(
                {
                    "status": "REFUSED",
                    "verdict": R_T07,
                    "detail": f"{type(exc).__name__}: {exc}",
                    "run_mode": mode,
                    "dry_run": True,
                    "adb_calls": 0,
                },
                EXIT_REFUSED_CONFIG,
            )

    gate = _read_gate(Path(args.gate_file) if args.gate_file else None)
    if args.profile == "lab":
        gate = None

    binding = simulated_binding(config, args.run_id, args.device_id)
    clock = _Clock(args.now_s if args.now_s is not None else time.time())
    transport = DryRunTransport(
        fault=args.fault, tick_count=args.ticks, clock=clock, mode=mode
    )
    supervisor = Supervisor(transport, Path(args.evidence_dir), clock=clock)

    before = {
        "profile": args.profile,
        "run_mode": mode,
        "guest_exec_planned": mode == MODE_SMOKE,
    }
    after = {"dry_run": True, "run_mode": mode}
    if frame is not None and payload_info is not None:
        before.update(
            {
                "t07_frame_bytes": frame["frame_bytes"],
                "t07_package_sha256": frame["package_sha256"],
                "payload_bytes": frame["payload_bytes"],
                "payload_sha256": payload_info["sha256"],
                "payload_binding": payload_info["binding"],
            }
        )
        after["t07_roundtrip"] = frame["roundtrip"]

    options = RunOptions(
        run_id=args.run_id,
        device_id=args.device_id,
        max_runtime_s=args.max_runtime_s,
        connection_id=binding["connection_id"],
        kernel_release=binding["kernel_release"],
        kernel_build_id=binding["kernel_build_id"],
        snapshot_sha256=binding["snapshot_sha256"],
        build_digests=binding["build_digests"],
        policy_sha256=binding["policy_sha256"],
        phase=binding["phase"],
        evidence_class=binding["evidence_class"],
        before=before,
        after=after,
    )

    try:
        result = supervisor.run(gate, options)
    except evidence.EvidenceError as exc:
        return _emit(
            {
                "status": "REFUSED",
                "verdict": R_EVIDENCE,
                "detail": str(exc),
                "adb_calls": 0,
            },
            EXIT_EVIDENCE,
        )

    r3_actions = [item["action"] for item in transport.r3_results]
    gate_id = (
        str(gate.get("gate_id"))
        if isinstance(gate, Mapping) and gate.get("gate_id")
        else "UNBOUND"
    )
    limits_cfg = config.get("limits") or {}
    launcher_argv = [
        "--mode",
        mode,
        "--gate-decision",
        "READY_FOR_P1",
        "--gate-id",
        gate_id,
        "--run-id",
        args.run_id,
        "--cgroup",
        f"/sys/fs/cgroup/memory/hoa-p1/{args.run_id}",
        "--memory-bytes",
        str(limits_cfg.get("memory_bytes", 0)),
        "--memsw-bytes",
        str(limits_cfg.get("memsw_bytes", 0)),
        "--budget-bytes",
        str((config.get("budget") or {}).get("smoke_limit_bytes", 0)),
        "--timeout",
        str((config.get("watchdog") or {}).get("timeout_seconds", 0)),
    ]
    if payload_info is not None:
        launcher_argv.extend(
            [
                "--payload",
                str(payload_path),
                "--payload-size",
                str(payload_info["bytes"]),
                "--payload-sha256",
                payload_info["sha256"],
            ]
        )

    summary = dict(result)
    summary.update(
        {
            "dry_run": True,
            "adb_calls": 0,
            "profile": args.profile,
            "run_mode": mode,
            "launcher_argv": launcher_argv,
            "r3_action": "ABORT" if "ABORT" in r3_actions else "CONTINUE",
            "r3_reasons": sorted(
                {
                    reason
                    for item in transport.r3_results
                    for reason in item["reasons"]
                }
            ),
            "transport_calls": [call[0] for call in transport.calls],
            "lab_refused_device_gate": args.profile == "lab" and bool(args.gate_file),
        }
    )
    if frame is not None:
        summary["t07_bootstrap"] = frame
    if payload_info is not None:
        summary["payload_binding"] = payload_info
    else:
        summary["guest_exec_path"] = "none"

    code = {
        "PASS": EXIT_PASS,
        "FAILED": EXIT_FAILED,
        "BLOCKED": EXIT_BLOCKED,
    }.get(result["status"], EXIT_FAILED)
    return _emit(summary, code)


def _audit_sources() -> list[str]:
    return audit_launcher(
        launcher=(ROOT / "launcher" / "launcher.c").read_text(),
        watchdog=(ROOT / "runtime" / "watchdog.c").read_text(),
        pipeline_header=(ROOT / "isolation" / "pipeline.h").read_text(),
    )


def _cmd_status(args: argparse.Namespace) -> int:
    root = Path(args.evidence_dir)
    if args.run_id:
        run_dir = root / args.run_id
        if not run_dir.is_dir():
            return _emit(
                {"status": "MISSING", "run_id": args.run_id, "adb_calls": 0},
                1,
            )
        summary = evidence.validate_evidence_dir(run_dir)
        meta = _load_json_file(run_dir / "meta.json")
        verdict = _load_json_file(run_dir / "verdict.json")
        return _emit(
            {
                "status": verdict["status"],
                "verdict": verdict["verdict"],
                "run_id": args.run_id,
                "started_at_s": meta["started_at_s"],
                "finished_at_s": meta["finished_at_s"],
                "cleanup_clean": summary["cleanup_clean"],
                "adb_calls": 0,
            },
            0,
        )

    runs = sorted(p.name for p in root.iterdir() if p.is_dir()) if root.is_dir() else []
    return _emit({"status": "OK", "runs": runs, "adb_calls": 0}, 0)


def _cmd_stop(args: argparse.Namespace) -> int:
    # Stop and cleanup are never gated: an already-started experiment must
    # always be stoppable even if the T16 decision has since expired.
    run_dir = Path(args.evidence_dir) / args.run_id
    cleanup_clean = None
    if (run_dir / "verdict.json").is_file():
        try:
            cleanup_clean = evidence.validate_evidence_dir(run_dir)["cleanup_clean"]
        except evidence.EvidenceError:
            cleanup_clean = False
    return _emit(
        {
            "status": "STOPPED",
            "run_id": args.run_id,
            "dry_run": True,
            "gate_checked": False,
            "idempotent": True,
            "cleanup_clean": cleanup_clean,
            "adb_calls": 0,
        },
        0,
    )


def _cmd_verify(args: argparse.Namespace) -> int:
    run_dir = Path(args.evidence_dir) / args.run_id
    try:
        summary = evidence.validate_evidence_dir(run_dir)
    except evidence.EvidenceError as exc:
        return _emit(
            {
                "status": "INVALID",
                "run_id": args.run_id,
                "code": exc.code,
                "detail": exc.detail,
                "adb_calls": 0,
            },
            1,
        )
    return _emit({**summary, "status": "VALID", "adb_calls": 0}, 0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="supervisor.cli",
        description="Offline HOA supervisor CLI (T10, dry-run by default)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def common(target: argparse.ArgumentParser) -> None:
        target.add_argument("--evidence-dir", default=str(DEFAULT_EVIDENCE))
        target.add_argument("--run-id")

    start = sub.add_parser("start", help="run one dry-run round")
    common(start)
    start.add_argument("--device-id", required=True)
    start.add_argument("--config", default=str(DEFAULT_CONFIG))
    start.add_argument("--gate-file")
    start.add_argument(
        "--mode",
        default=MODE_SELFCHECK,
        help="selfcheck (no payload, no guest exec) or smoke (T06-bound ELF)",
    )
    start.add_argument(
        "--payload",
        default=None,
        help="smoke only; must match the pinned T06 SHA-256 and length",
    )
    start.add_argument("--profile", choices=("device", "lab"), default="device")
    start.add_argument("--fault", choices=FAULTS, default="none")
    start.add_argument("--ticks", type=int, default=3)
    start.add_argument("--max-runtime-s", type=float, default=30.0)
    start.add_argument("--now-s", type=float, default=None)
    start.add_argument(
        "--dry-run",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="dry-run is the default and cannot be disabled in T10",
    )
    start.set_defaults(handler=_cmd_start)

    status = sub.add_parser("status", help="read the latest round status")
    common(status)
    status.set_defaults(handler=_cmd_status)

    stop = sub.add_parser("stop", help="idempotent cleanup acknowledgement")
    common(stop)
    stop.set_defaults(handler=_cmd_stop)

    verify = sub.add_parser("verify", help="validate an R5 evidence bundle")
    common(verify)
    verify.set_defaults(handler=_cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in ("start", "status", "stop", "verify") and not args.run_id:
        if args.command != "status":
            parser.error(f"{args.command} requires --run-id")
    try:
        return int(args.handler(args))
    except CliError as exc:
        return _emit(
            {"status": "ERROR", "code": exc.code, "detail": exc.detail, "adb_calls": 0},
            EXIT_REFUSED_CONFIG,
        )


if __name__ == "__main__":
    raise SystemExit(main())
