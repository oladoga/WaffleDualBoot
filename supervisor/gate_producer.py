#!/usr/bin/env python3
"""T16 v2 gate producer (R11).

This module is the only production path from a T16 review record to a
``hoa-p1-gate/2`` gate.  It is offline-only: it never imports ``subprocess``,
never talks to ADB, and never reads ``/proc`` or ``/sys``.  The historical
``hoa-p1-gate/1`` record is rejected rather than converted, and no gate is ever
hand-filled.

A review record must carry one explicit item for every T16 check, each with a
``source``, ``observed_at_s`` and ``value``.  Missing items stay missing (they
block); they are never defaulted to success.  A ready gate additionally needs
a valid R3 reading and a non-empty admission mapping.  Any unknown, failed,
stale, regressed or untrusted input produces ``BLOCKED_<first cause>`` with
``usable=false`` and ``admission=null``, never ``READY_FOR_P1``.

Usage::

    python3 -B supervisor/gate_producer.py \\
        --review artifacts/r11/review.json \\
        --out artifacts/r11/gate.json \\
        --now-s 1800000000

Exit codes: ``0`` ready, ``20`` blocked, ``21`` refused/invalid input.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

if __package__ in (None, ""):  # allow `python3 supervisor/gate_producer.py ...`
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from supervisor import r3_source  # type: ignore
    from supervisor.budget import SEVERE_THERMAL_STATES  # type: ignore
    from supervisor.state_machine import (  # type: ignore
        GATE_READY,
        GateExpectation,
        build_gate,
        canonical_digest,
        gate_rejections,
    )
else:
    from . import r3_source
    from .budget import SEVERE_THERMAL_STATES
    from .state_machine import (
        GATE_READY,
        GateExpectation,
        build_gate,
        canonical_digest,
        gate_rejections,
    )

REVIEW_SCHEMA = "hoa-t16-review/1"
PRODUCER_SCHEMA = "hoa-t16-gate-producer/1"

REQUIRED_CHECKS = (
    "unique_device",
    "build_identity_and_kernel_build_id",
    "config_digest",
    "preflight_static_pass",
    "host_health_at_snapshot",
    "t11_lab_pass",
    "t10_launcher_evidence",
    "t07_first_byte_plan_documented",
    "r3_thermal_status_source",
    "r3_lmkd_kill_counter",
    "r3_cgroup_usage_metric",
    "persistent_swap_exchange_risk",
    "independent_v1_experimental_subtree_limit_readback",
    "device_single_process_policy_verification",
    "no_pty_channel_and_device_timeout_tool",
    "ksu_domain_mount_and_mknod_permissions",
)

EXPECTED_CHECK_VALUES: dict[str, Any] = {check: True for check in REQUIRED_CHECKS}
EXPECTED_CHECK_VALUES["preflight_static_pass"] = "STATIC_PASS"

ALLOWED_BLOCKING_REASONS = frozenset(
    {
        "BLOCKED_MONITORING",
        "BLOCKED_SWAP_UNKNOWN",
        "BLOCKED_RESOURCE_CONTROL",
        "BLOCKED_NO_RAM_BOOTSTRAP",
        "BLOCKED_DEVICE_OFFLINE",
        "BLOCKED_NO_LAB",
        "BLOCKED_NO_PID_NS",
        "BLOCKED_EVIDENCE_MISSING",
        "BLOCKED_EVIDENCE_MISMATCH",
    }
)

TRUSTED_CHECK_PREFIXES = (
    "t16:",
    "t03:",
    "t07:",
    "t08:",
    "t09:",
    "t10:",
    "t11:",
    "preflight:",
    "probe_host:",
)
_BAD_SOURCE_TOKENS = (
    "synthetic",
    "constant",
    "dry_run",
    "dry-run",
    "placeholder",
    "unknown",
)

PRODUCER_INPUT_INVALID = "PRODUCER_INPUT_INVALID"
PRODUCER_DEVICE_ONLY = "PRODUCER_DEVICE_ONLY"
PRODUCER_WINDOW_INVALID = "PRODUCER_WINDOW_INVALID"
PRODUCER_ADMISSION_MISSING = "PRODUCER_ADMISSION_MISSING"
PRODUCER_CHECK_VALUE_MISMATCH = "PRODUCER_CHECK_VALUE_MISMATCH"
PRODUCER_OUTPUT_EXISTS = "PRODUCER_OUTPUT_EXISTS"
PRODUCER_OUTPUT_ERROR = "PRODUCER_OUTPUT_ERROR"
PRODUCER_SELF_CHECK_FAILED = "PRODUCER_SELF_CHECK_FAILED"
GATE_SCHEMA_MISMATCH = "GATE_SCHEMA_MISMATCH"
GATE_EXPIRED = "GATE_EXPIRED"

R3_MISSING_FIELD = "R3_MISSING_FIELD"
R3_THERMAL_SEVERE = "R3_THERMAL_SEVERE"
R3_LMKD_KILL = "R3_LMKD_KILL"
R3_CGROUP_OVER_LIMIT = "R3_CGROUP_OVER_LIMIT"


class GateProducerError(ValueError):
    """A stable refusal with a machine-readable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class ProducerResult:
    status: str
    verdict: str
    reasons: tuple[str, ...]
    gate: dict[str, Any] | None
    detail: str = ""
    gate_path: str | None = None
    now_s: float | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "producer_schema": PRODUCER_SCHEMA,
            "status": self.status,
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "gate": self.gate,
            "gate_path": self.gate_path,
            "detail": self.detail,
            "now_s": self.now_s,
            "adb_calls": 0,
        }


def _dedupe(values: list[str] | tuple[str, ...]) -> list[str]:
    ordered: list[str] = []
    for value in values:
        if value not in ordered:
            ordered.append(value)
    return ordered


def _number(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GateProducerError(PRODUCER_INPUT_INVALID, f"{field} must be numeric")
    number = float(value)
    if not math.isfinite(number):
        raise GateProducerError(PRODUCER_INPUT_INVALID, f"{field} must be finite")
    return number


def _string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GateProducerError(
            PRODUCER_INPUT_INVALID, f"{field} must be a non-empty string"
        )
    return value.strip()


def _sha256(value: Any, field: str) -> str:
    text = _string(value, field)
    if len(text) != 64 or any(char not in "0123456789abcdef" for char in text):
        raise GateProducerError(
            PRODUCER_INPUT_INVALID, f"{field} must be a lowercase SHA-256"
        )
    return text


def _mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise GateProducerError(
            PRODUCER_INPUT_INVALID, f"{field} must be an object"
        )
    return value


def _only_keys(value: Mapping[str, Any], allowed: set[str], field: str) -> None:
    extra = set(value) - allowed
    if extra:
        raise GateProducerError(
            PRODUCER_INPUT_INVALID,
            f"{field}: unknown keys {sorted(extra, key=str)}",
        )


def _check_source(value: Any, *, trusted: bool) -> str:
    text = _string(value, "source")
    lowered = text.lower()
    if any(token in lowered for token in _BAD_SOURCE_TOKENS):
        raise GateProducerError(PRODUCER_INPUT_INVALID, f"untrusted source {text}")
    if trusted and not any(
        lowered.startswith(prefix) for prefix in TRUSTED_CHECK_PREFIXES
    ):
        raise GateProducerError(PRODUCER_INPUT_INVALID, f"untrusted source {text}")
    return text


def _digest_map(value: Any, field: str) -> dict[str, str]:
    mapping = _mapping(value, field)
    if not mapping:
        raise GateProducerError(PRODUCER_INPUT_INVALID, f"{field} must not be empty")
    digests: dict[str, str] = {}
    for name, digest in mapping.items():
        key = _string(name, f"{field} key")
        digests[key] = _sha256(digest, f"{field}.{key}")
    return digests


def _policy(value: Any) -> dict[str, Any] | str:
    if isinstance(value, Mapping):
        if not value:
            raise GateProducerError(PRODUCER_INPUT_INVALID, "policy must not be empty")
        return dict(value)
    return _sha256(value, "policy")


def _parse_checklist(
    items: Any, *, now_s: float
) -> dict[str, dict[str, Any]]:
    if not isinstance(items, list):
        raise GateProducerError(PRODUCER_INPUT_INVALID, "checklist must be a list")
    parsed: dict[str, dict[str, Any]] = {}
    for index, raw in enumerate(items):
        item = _mapping(raw, f"checklist[{index}]")
        _only_keys(
            item,
            {
                "id",
                "status",
                "source",
                "observed_at_s",
                "value",
                "blocking_reason",
            },
            f"checklist[{index}]",
        )
        check_id = _string(item.get("id"), f"checklist[{index}].id")
        if check_id not in REQUIRED_CHECKS:
            raise GateProducerError(
                PRODUCER_INPUT_INVALID, f"unknown check id {check_id}"
            )
        if check_id in parsed:
            raise GateProducerError(
                PRODUCER_INPUT_INVALID, f"duplicate check id {check_id}"
            )
        status = _string(item.get("status"), f"checklist[{index}].status")
        if status not in ("satisfied", "unknown", "failed"):
            raise GateProducerError(
                PRODUCER_INPUT_INVALID, f"bad status {status}"
            )
        source = _check_source(
            item.get("source"), trusted=(status == "satisfied")
        )
        observed = _number(
            item.get("observed_at_s"), f"checklist[{index}].observed_at_s"
        )
        if observed > now_s:
            raise GateProducerError(
                PRODUCER_INPUT_INVALID,
                f"checklist[{index}] observed in the future",
            )
        if "value" not in item:
            raise GateProducerError(
                PRODUCER_INPUT_INVALID,
                f"checklist[{index}] is missing value",
            )

        if status == "satisfied":
            expected = EXPECTED_CHECK_VALUES[check_id]
            value = item["value"]
            if expected is True:
                if value is not True:
                    raise GateProducerError(
                        PRODUCER_CHECK_VALUE_MISMATCH,
                        f"{check_id} must be exactly true",
                    )
            elif value != expected:
                raise GateProducerError(
                    PRODUCER_CHECK_VALUE_MISMATCH,
                    f"{check_id} must be {expected!r}",
                )
            if "blocking_reason" in item:
                raise GateProducerError(
                    PRODUCER_INPUT_INVALID,
                    f"{check_id} is satisfied but has a blocking_reason",
                )
            reason = None
        else:
            reason = item.get("blocking_reason")
            if reason not in ALLOWED_BLOCKING_REASONS:
                raise GateProducerError(
                    PRODUCER_INPUT_INVALID,
                    f"{check_id} needs a known blocking_reason",
                )

        parsed[check_id] = {
            "id": check_id,
            "status": status,
            "source": source,
            "observed_at_s": observed,
            "value": item["value"],
            "blocking_reason": reason,
        }
    return parsed


def _blocked_reasons(parsed: Mapping[str, Mapping[str, Any]]) -> list[str]:
    reasons: list[str] = []
    for check in REQUIRED_CHECKS:
        item = parsed.get(check)
        if item is None:
            reasons.append("BLOCKED_EVIDENCE_MISSING")
        elif item["status"] != "satisfied":
            reasons.append(str(item["blocking_reason"]))
    return _dedupe(reasons)


def _evaluate_r3(
    raw: Any,
    *,
    now_s: float,
    max_age_s: float,
) -> tuple[r3_source.R3Reading | None, list[str]]:
    if raw is None:
        return None, [R3_MISSING_FIELD]
    try:
        reading = r3_source.parse_reading(
            raw, now_s=now_s, max_age_s=max_age_s
        )
    except r3_source.R3Error as exc:
        return None, [exc.code]
    reasons: list[str] = []
    if reading.thermal in SEVERE_THERMAL_STATES:
        reasons.append(R3_THERMAL_SEVERE)
    if reading.lmkd_kills > reading.previous_lmkd_kills:
        reasons.append(R3_LMKD_KILL)
    if reading.cgroup_usage_bytes > reading.cgroup_limit_bytes:
        reasons.append(R3_CGROUP_OVER_LIMIT)
    return reading, reasons


def _parse_review(
    review: Any, *, now_s: float, max_age_s: float
) -> dict[str, Any]:
    if not isinstance(review, Mapping):
        raise GateProducerError(PRODUCER_INPUT_INVALID, "review must be an object")
    schema = review.get("schema_version")
    if isinstance(schema, str) and schema.startswith("hoa-p1-gate/"):
        raise GateProducerError(
            GATE_SCHEMA_MISMATCH,
            "a gate record is not a T16 review record",
        )
    if schema != REVIEW_SCHEMA:
        raise GateProducerError(
            PRODUCER_INPUT_INVALID, f"unexpected schema_version {schema!r}"
        )
    _only_keys(
        review,
        {
            "schema_version",
            "run_id",
            "device",
            "kernel",
            "snapshot",
            "build_digests",
            "policy",
            "phase",
            "evidence_class",
            "issued_at_s",
            "expires_at_s",
            "admission",
            "checklist",
            "r3",
        },
        "review",
    )

    now = _number(now_s, "now_s")
    age = _number(max_age_s, "max_age_s")
    if age <= 0:
        raise GateProducerError(PRODUCER_INPUT_INVALID, "max_age_s must be positive")

    device = _mapping(review.get("device"), "device")
    _only_keys(device, {"device_id", "connection_id"}, "device")
    kernel = _mapping(review.get("kernel"), "kernel")
    _only_keys(kernel, {"release", "build_id"}, "kernel")
    snapshot = _mapping(review.get("snapshot"), "snapshot")
    _only_keys(snapshot, {"sha256"}, "snapshot")

    evidence_class = _string(review.get("evidence_class"), "evidence_class")
    if evidence_class != "device":
        raise GateProducerError(
            PRODUCER_DEVICE_ONLY,
            f"T16 gates are device evidence, not {evidence_class}",
        )

    issued = _number(review.get("issued_at_s"), "issued_at_s")
    expires = _number(review.get("expires_at_s"), "expires_at_s")
    if expires <= issued:
        raise GateProducerError(
            PRODUCER_WINDOW_INVALID, "expires_at_s must exceed issued_at_s"
        )
    if issued > now:
        raise GateProducerError(
            PRODUCER_WINDOW_INVALID, "issued_at_s is in the future"
        )
    if now >= expires:
        raise GateProducerError(GATE_EXPIRED, "gate validity window has expired")

    admission = review.get("admission")
    if admission is not None:
        admission = dict(_mapping(admission, "admission"))

    checklist = _parse_checklist(review.get("checklist"), now_s=now)

    return {
        "run_id": _string(review.get("run_id"), "run_id"),
        "device_id": _string(device.get("device_id"), "device.device_id"),
        "connection_id": _string(
            device.get("connection_id"), "device.connection_id"
        ),
        "kernel_release": _string(kernel.get("release"), "kernel.release"),
        "kernel_build_id": _string(kernel.get("build_id"), "kernel.build_id"),
        "snapshot_sha256": _sha256(snapshot.get("sha256"), "snapshot.sha256"),
        "build_digests": _digest_map(
            review.get("build_digests"), "build_digests"
        ),
        "policy": _policy(review.get("policy")),
        "phase": _string(review.get("phase"), "phase"),
        "evidence_class": evidence_class,
        "issued_at_s": issued,
        "expires_at_s": expires,
        "admission": admission,
        "checklist": checklist,
        "r3": review.get("r3"),
        "now_s": now,
        "max_age_s": age,
    }


def _build_gate(
    binding: Mapping[str, Any],
    decision: str,
    admission: Mapping[str, Any] | None,
) -> dict[str, Any]:
    try:
        return build_gate(
            run_id=binding["run_id"],
            device_id=binding["device_id"],
            connection_id=binding["connection_id"],
            kernel_release=binding["kernel_release"],
            kernel_build_id=binding["kernel_build_id"],
            snapshot_sha256=binding["snapshot_sha256"],
            build_digests=binding["build_digests"],
            policy=binding["policy"],
            issued_at_s=binding["issued_at_s"],
            expires_at_s=binding["expires_at_s"],
            phase=binding["phase"],
            evidence_class=binding["evidence_class"],
            decision=decision,
            admission=admission,
        )
    except ValueError as exc:
        raise GateProducerError(PRODUCER_INPUT_INVALID, str(exc)) from exc


def _expectation(binding: Mapping[str, Any]) -> GateExpectation:
    policy = binding["policy"]
    policy_sha256 = (
        canonical_digest(policy) if isinstance(policy, Mapping) else policy
    )
    return GateExpectation(
        run_id=binding["run_id"],
        device_id=binding["device_id"],
        connection_id=binding["connection_id"],
        kernel_release=binding["kernel_release"],
        kernel_build_id=binding["kernel_build_id"],
        snapshot_sha256=binding["snapshot_sha256"],
        build_digests=dict(binding["build_digests"]),
        policy_sha256=policy_sha256,
        phase=binding["phase"],
        evidence_class=binding["evidence_class"],
    )


def _write_gate(path: Path | str, gate: Mapping[str, Any]) -> str:
    target = Path(path)
    if target.exists():
        raise GateProducerError(PRODUCER_OUTPUT_EXISTS, str(target))
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(gate, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise GateProducerError(PRODUCER_OUTPUT_ERROR, str(exc)) from exc
    return str(target)


def produce_gate(
    review: Mapping[str, Any],
    *,
    now_s: float,
    max_age_s: float = r3_source.MAX_AGE_S,
    output_path: Path | str | None = None,
) -> ProducerResult:
    """Produce one v2 gate from an explicit T16 review record."""

    binding = _parse_review(review, now_s=now_s, max_age_s=max_age_s)
    checklist_reasons = _blocked_reasons(binding["checklist"])
    reading, r3_reasons = _evaluate_r3(
        binding["r3"],
        now_s=binding["now_s"],
        max_age_s=binding["max_age_s"],
    )

    if checklist_reasons or r3_reasons:
        gate_reasons = list(checklist_reasons)
        if not gate_reasons:
            gate_reasons.append("BLOCKED_MONITORING")
        decision = gate_reasons[0]
        gate = _build_gate(binding, decision, None)
        reasons = _dedupe(gate_reasons + list(r3_reasons))
        path = _write_gate(output_path, gate) if output_path else None
        return ProducerResult(
            status="BLOCKED",
            verdict=decision,
            reasons=tuple(reasons),
            gate=gate,
            detail="; ".join(r3_reasons),
            gate_path=path,
            now_s=binding["now_s"],
        )

    if reading is None:
        raise GateProducerError(
            PRODUCER_SELF_CHECK_FAILED, "valid checklist without an R3 reading"
        )

    admission = binding["admission"]
    if not isinstance(admission, Mapping) or not admission:
        raise GateProducerError(
            PRODUCER_ADMISSION_MISSING,
            "READY_FOR_P1 requires a non-empty admission",
        )
    if admission.get("gate_decision") not in (None, GATE_READY):
        raise GateProducerError(
            PRODUCER_ADMISSION_MISSING,
            "admission gate_decision is not READY_FOR_P1",
        )

    gate = _build_gate(binding, GATE_READY, dict(admission))
    rejections = gate_rejections(
        gate, _expectation(binding), now_s=binding["now_s"]
    )
    if rejections:
        raise GateProducerError(
            PRODUCER_SELF_CHECK_FAILED, ",".join(rejections)
        )
    path = _write_gate(output_path, gate) if output_path else None
    return ProducerResult(
        status="READY",
        verdict=GATE_READY,
        reasons=(),
        gate=gate,
        gate_path=path,
        now_s=binding["now_s"],
    )


def _refused(code: str, detail: str, now_s: float | None) -> dict[str, Any]:
    return {
        "producer_schema": PRODUCER_SCHEMA,
        "status": "REFUSED",
        "verdict": code,
        "reasons": [code],
        "gate": None,
        "gate_path": None,
        "detail": detail,
        "now_s": now_s,
        "adb_calls": 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Produce one hoa-p1-gate/2 from an explicit T16 review record"
    )
    parser.add_argument("--review", required=True)
    parser.add_argument("--out")
    parser.add_argument("--now-s", type=float)
    parser.add_argument(
        "--max-age-s", type=float, default=r3_source.MAX_AGE_S
    )
    args = parser.parse_args(argv)

    now_s = args.now_s if args.now_s is not None else time.time()
    try:
        payload = json.loads(Path(args.review).read_text(encoding="utf-8"))
    except OSError as exc:
        print(json.dumps(_refused("PRODUCER_INPUT_IO", str(exc), now_s), indent=2))
        return 21
    except json.JSONDecodeError as exc:
        print(json.dumps(_refused("PRODUCER_INPUT_JSON", str(exc), now_s), indent=2))
        return 21

    try:
        result = produce_gate(
            payload,
            now_s=now_s,
            max_age_s=args.max_age_s,
            output_path=args.out,
        )
    except GateProducerError as exc:
        print(json.dumps(_refused(exc.code, exc.detail, now_s), indent=2))
        return 21

    print(json.dumps(result.as_dict(), indent=2, sort_keys=True))
    return 0 if result.status == "READY" else 20


if __name__ == "__main__":
    raise SystemExit(main())
