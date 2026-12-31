#!/usr/bin/env python3
"""R5 evidence bundle writer and validator (todo.md T09).

Every run gets a directory with exactly these nine files:

``meta.json``, ``audit.jsonl``, ``before.json``, ``events.jsonl``,
``stdout.log``, ``stderr.log``, ``metrics.jsonl``, ``after.json``,
``verdict.json``

Timestamps are finite, non-negative seconds and must lie inside the run's
``started_at_s..finished_at_s`` window and be non-decreasing inside each
JSON/JSONL file.  ``verdict.json`` keeps ``exec_errno``, ``exit_code``,
``signal``, ``timed_out`` and ``cleanup_clean`` as separate fields so a
transport exit code can never be mistaken for a guest exit code.

A ``PASS`` bundle must be internally consistent: guest exit 0, no signal,
no exec error, no timeout, verified clean cleanup, at least one metric, and a
non-empty gate id.  Mutually exclusive exit fields, contradictory PASS flags
or a ``device`` bundle with zero ADB calls are rejected.  Evidence classes are
``simulated``, ``lab`` and ``device``; only ``device`` may report non-zero ADB
calls, and it must report at least one.

Offline only: no ADB, no network, no subprocess.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Iterable, Mapping

EVIDENCE_FILES = (
    "meta.json",
    "audit.jsonl",
    "before.json",
    "events.jsonl",
    "stdout.log",
    "stderr.log",
    "metrics.jsonl",
    "after.json",
    "verdict.json",
)

JSON_FILES = ("meta.json", "before.json", "after.json", "verdict.json")
JSONL_FILES = ("audit.jsonl", "events.jsonl", "metrics.jsonl")
LOG_FILES = ("stdout.log", "stderr.log")

EVIDENCE_CLASSES = ("simulated", "lab", "device")

VERDICT_KEYS = (
    "status",
    "verdict",
    "exec_errno",
    "exit_code",
    "signal",
    "timed_out",
    "cleanup_clean",
)


class EvidenceError(ValueError):
    """Invalid or incomplete evidence bundle."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _is_number(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
        and float(value) >= 0
    )


def _require_ts(record: Any, where: str) -> float:
    if not isinstance(record, Mapping):
        raise EvidenceError("EVIDENCE_BAD_RECORD", where)
    ts = record.get("ts")
    if not _is_number(ts):
        raise EvidenceError("EVIDENCE_BAD_TS", where)
    return float(ts)


def _jsonl_records(text: str, where: str) -> list[dict]:
    records: list[dict] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise EvidenceError(
                "EVIDENCE_BAD_JSONL", f"{where}:{lineno}: {exc}"
            ) from exc
        if not isinstance(record, dict):
            raise EvidenceError("EVIDENCE_BAD_JSONL", f"{where}:{lineno}")
        records.append(record)
    return records


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    )


def _write_jsonl(path: Path, records: Iterable[Mapping[str, Any]]) -> None:
    lines = []
    for record in records:
        lines.append(json.dumps(record, sort_keys=True, ensure_ascii=False))
    path.write_text("\n".join(lines) + ("\n" if lines else ""))


def write_evidence(
    run_dir: Path,
    *,
    meta: Mapping[str, Any],
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    events: Iterable[Mapping[str, Any]],
    audit: Iterable[Mapping[str, Any]],
    metrics: Iterable[Mapping[str, Any]],
    verdict: Mapping[str, Any],
    stdout: str = "",
    stderr: str = "",
) -> Path:
    """Write all nine files.  Refuses to overwrite an existing bundle."""

    run_dir = Path(run_dir)
    if run_dir.exists():
        raise EvidenceError("EVIDENCE_EXISTS", str(run_dir))
    run_dir.mkdir(parents=True)

    _write_json(run_dir / "meta.json", meta)
    _write_jsonl(run_dir / "audit.jsonl", audit)
    _write_json(run_dir / "before.json", before)
    _write_jsonl(run_dir / "events.jsonl", events)
    (run_dir / "stdout.log").write_text(stdout)
    (run_dir / "stderr.log").write_text(stderr)
    _write_jsonl(run_dir / "metrics.jsonl", metrics)
    _write_json(run_dir / "after.json", after)
    _write_json(run_dir / "verdict.json", verdict)

    validate_evidence_dir(run_dir)
    return run_dir


def _check_jsonl(
    path: Path,
    name: str,
    started: float,
    finished: float,
    *,
    strict: bool = True,
) -> list[dict]:
    records = _jsonl_records(path.read_text(), name)
    last = -1.0
    for record in records:
        ts = _require_ts(record, name)
        if strict:
            if ts < last:
                raise EvidenceError("EVIDENCE_TS_ORDER", name)
            if ts < started - 1e-9 or ts > finished + 1e-9:
                raise EvidenceError("EVIDENCE_TS_ORDER", f"{name} outside run window")
        last = ts
    return records


def validate_evidence_dir(path: Path) -> dict:
    """Validate a bundle; returns a summary or raises ``EvidenceError``."""

    path = Path(path)
    if not path.is_dir():
        raise EvidenceError("EVIDENCE_NOT_DIR", str(path))

    for name in EVIDENCE_FILES:
        if not (path / name).is_file():
            raise EvidenceError("EVIDENCE_MISSING_FILE", name)

    meta = _load_json(path / "meta.json", "meta.json")
    before = _load_json(path / "before.json", "before.json")
    after = _load_json(path / "after.json", "after.json")
    verdict = _load_json(path / "verdict.json", "verdict.json")

    if not isinstance(meta.get("run_id"), str) or not meta["run_id"]:
        raise EvidenceError("EVIDENCE_BAD_META", "run_id")
    started = meta.get("started_at_s")
    finished = meta.get("finished_at_s")
    if not _is_number(started) or not _is_number(finished):
        raise EvidenceError("EVIDENCE_BAD_META", "timestamps")
    if float(started) > float(finished):
        raise EvidenceError("EVIDENCE_TS_ORDER", "meta started > finished")

    evidence_class = meta.get("evidence_class")
    if evidence_class not in EVIDENCE_CLASSES:
        raise EvidenceError("EVIDENCE_BAD_META", "evidence_class")
    adb_calls = meta.get("adb_calls")
    if (
        isinstance(adb_calls, bool)
        or not isinstance(adb_calls, int)
        or adb_calls < 0
    ):
        raise EvidenceError("EVIDENCE_BAD_META", "adb_calls")
    if evidence_class == "device" and adb_calls == 0 and verdict["status"] == "PASS":
        raise EvidenceError("EVIDENCE_DEVICE_WITHOUT_ADB", "adb_calls=0")
    if evidence_class != "device" and adb_calls != 0:
        raise EvidenceError("EVIDENCE_ADB_NOT_ZERO", evidence_class)

    for name in VERDICT_KEYS:
        if name not in verdict:
            raise EvidenceError("EVIDENCE_BAD_VERDICT", name)
    if not isinstance(verdict["status"], str) or not verdict["status"]:
        raise EvidenceError("EVIDENCE_BAD_VERDICT", "status")
    if verdict["status"] not in ("PASS", "FAILED", "BLOCKED"):
        raise EvidenceError("EVIDENCE_BAD_VERDICT", "status")
    if not isinstance(verdict["verdict"], str) or not verdict["verdict"]:
        raise EvidenceError("EVIDENCE_BAD_VERDICT", "verdict")
    if not isinstance(verdict["timed_out"], bool):
        raise EvidenceError("EVIDENCE_BAD_VERDICT", "timed_out")
    if not isinstance(verdict["cleanup_clean"], bool):
        raise EvidenceError("EVIDENCE_BAD_VERDICT", "cleanup_clean")
    for name in ("exec_errno", "exit_code", "signal"):
        value = verdict[name]
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, int)
        ):
            raise EvidenceError("EVIDENCE_BAD_VERDICT", name)

    exit_fields = [
        verdict[name] for name in ("exec_errno", "exit_code", "signal")
        if verdict[name] is not None
    ]

    if verdict["status"] == "PASS":
        if (
            verdict["verdict"] != "GUEST_EXIT_0"
            or verdict["exit_code"] != 0
            or len(exit_fields) != 1
            or verdict["signal"] is not None
            or verdict["exec_errno"] is not None
            or verdict["timed_out"] is not False
            or verdict["cleanup_clean"] is not True
        ):
            raise EvidenceError("EVIDENCE_BAD_PASS", "contradictory PASS flags")
        gate_id = meta.get("gate_id")
        if not isinstance(gate_id, str) or not gate_id:
            raise EvidenceError("EVIDENCE_BAD_PASS", "missing gate_id")

    verdict_ts = _require_ts(verdict, "verdict.json")
    if verdict_ts < float(started) - 1e-9 or verdict_ts > float(finished) + 1e-9:
        raise EvidenceError("EVIDENCE_TS_ORDER", "verdict outside run window")

    for name, payload in (
        ("before.json", before),
        ("after.json", after),
    ):
        ts = _require_ts(payload, name)
        if ts < float(started) - 1e-9 or ts > float(finished) + 1e-9:
            raise EvidenceError("EVIDENCE_TS_ORDER", f"{name} outside run window")

    events = _check_jsonl(path / "events.jsonl", "events.jsonl", float(started), float(finished))
    if not events:
        raise EvidenceError("EVIDENCE_EMPTY_EVENTS", "events.jsonl")

    _check_jsonl(path / "audit.jsonl", "audit.jsonl", float(started), float(finished))
    metrics = _check_jsonl(
        path / "metrics.jsonl",
        "metrics.jsonl",
        float(started),
        float(finished),
        strict=verdict["status"] == "PASS",
    )
    if verdict["status"] == "PASS" and not metrics:
        raise EvidenceError("EVIDENCE_EMPTY_METRICS", "PASS requires a metric")

    return {
        "ok": True,
        "run_id": meta["run_id"],
        "status": verdict["status"],
        "verdict": verdict["verdict"],
        "evidence_class": evidence_class,
        "cleanup_clean": verdict["cleanup_clean"],
        "metrics_count": len(metrics),
        "files": list(EVIDENCE_FILES),
    }


def _load_json(path: Path, where: str) -> dict:
    try:
        payload = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise EvidenceError("EVIDENCE_BAD_JSON", f"{where}: {exc}") from exc
    if not isinstance(payload, dict):
        raise EvidenceError("EVIDENCE_BAD_JSON", where)
    return payload
    return payload


__all__ = [
    "EVIDENCE_FILES",
    "EVIDENCE_CLASSES",
    "EvidenceError",
    "write_evidence",
    "validate_evidence_dir",
]
