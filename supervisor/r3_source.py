#!/usr/bin/env python3
"""Read-only R3 source contract for T16 gate production (R11).

The T16 gate may only be produced from explicitly supplied R3 readings.  This
module validates a normalized reading record and never reads ``/proc``,
``/sys``, ADB or the network.  A caller may load an explicit JSON file, but
there is no implicit probe, no default value and no synthetic fallback.

Normalized record (``hoa-r3-reading/1``)::

    {
      "schema_version": "hoa-r3-reading/1",
      "thermal": {
        "value": "MODERATE",
        "source": "probe_host:health.thermal",
        "observed_at_s": 999.0
      },
      "lmkd": {
        "value": 12,
        "previous_value": 12,
        "source": "probe_host:health.lmkd",
        "observed_at_s": 999.0,
        "previous_observed_at_s": 998.0
      },
      "cgroup": {
        "usage_bytes": 33554432,
        "limit_bytes": 134217728,
        "source": "probe_host:memory.usage_in_bytes",
        "observed_at_s": 999.0
      }
    }

Every metric carries its own source and observation time.  Missing, unknown,
non-finite, negative, stale, future, regressed or untrusted values are rejected
with a stable ``R3_*`` code.  Health severity (SEVERE thermal, LMKD growth,
usage over limit) is evaluated by the gate producer, not hidden here.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .budget import DEFAULT_SAMPLE_TTL_SECONDS, KNOWN_THERMAL_STATES

R3_SCHEMA = "hoa-r3-reading/1"
MAX_AGE_S = DEFAULT_SAMPLE_TTL_SECONDS
TRUSTED_SOURCE_PREFIXES = ("probe_host:", "t03:")

R3_INPUT_INVALID = "R3_INPUT_INVALID"
R3_SCHEMA_MISMATCH = "R3_SCHEMA_MISMATCH"
R3_UNKNOWN_FIELD = "R3_UNKNOWN_FIELD"
R3_MISSING_FIELD = "R3_MISSING_FIELD"
R3_INVALID_TIME = "R3_INVALID_TIME"
R3_FUTURE = "R3_FUTURE"
R3_STALE = "R3_STALE"
R3_UNTRUSTED_SOURCE = "R3_UNTRUSTED_SOURCE"
R3_THERMAL_INVALID = "R3_THERMAL_INVALID"
R3_LMKD_INVALID = "R3_LMKD_INVALID"
R3_LMKD_REGRESSION = "R3_LMKD_REGRESSION"
R3_LMKD_GAP = "R3_LMKD_GAP"
R3_TIME_REGRESSION = "R3_TIME_REGRESSION"
R3_CGROUP_INVALID = "R3_CGROUP_INVALID"
R3_IO_ERROR = "R3_IO_ERROR"
R3_JSON_INVALID = "R3_JSON_INVALID"

_UNTRUSTED_TOKENS = (
    "synthetic",
    "constant",
    "dry_run",
    "dry-run",
    "placeholder",
    "unknown",
)


class R3Error(ValueError):
    """A stable R3 rejection with a machine-readable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class R3Reading:
    """Validated R3 values and their provenance."""

    thermal: str
    thermal_source: str
    thermal_observed_at_s: float
    lmkd_kills: int
    previous_lmkd_kills: int
    lmkd_source: str
    lmkd_observed_at_s: float
    previous_lmkd_observed_at_s: float
    cgroup_usage_bytes: int
    cgroup_limit_bytes: int
    cgroup_source: str
    cgroup_observed_at_s: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": R3_SCHEMA,
            "thermal": {
                "value": self.thermal,
                "source": self.thermal_source,
                "observed_at_s": self.thermal_observed_at_s,
            },
            "lmkd": {
                "value": self.lmkd_kills,
                "previous_value": self.previous_lmkd_kills,
                "source": self.lmkd_source,
                "observed_at_s": self.lmkd_observed_at_s,
                "previous_observed_at_s": self.previous_lmkd_observed_at_s,
            },
            "cgroup": {
                "usage_bytes": self.cgroup_usage_bytes,
                "limit_bytes": self.cgroup_limit_bytes,
                "source": self.cgroup_source,
                "observed_at_s": self.cgroup_observed_at_s,
            },
        }


def _number(value: Any, code: str, detail: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise R3Error(code, detail)
    number = float(value)
    if not math.isfinite(number):
        raise R3Error(code, detail)
    return number


def _nonnegative_int(value: Any, code: str, detail: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise R3Error(code, detail)
    if value < 0:
        raise R3Error(code, f"{detail}: negative")
    return value


def _source(value: Any, *, trusted: bool = True) -> str:
    if not isinstance(value, str) or not value.strip():
        raise R3Error(R3_UNTRUSTED_SOURCE, "empty source")
    text = value.strip()
    lowered = text.lower()
    if any(token in lowered for token in _UNTRUSTED_TOKENS):
        raise R3Error(R3_UNTRUSTED_SOURCE, text)
    if trusted and not any(
        lowered.startswith(prefix) for prefix in TRUSTED_SOURCE_PREFIXES
    ):
        raise R3Error(R3_UNTRUSTED_SOURCE, text)
    return text


def _fresh(
    value: Any,
    *,
    now_s: float,
    max_age_s: float,
    field: str,
) -> float:
    observed = _number(value, R3_INVALID_TIME, field)
    if observed > now_s:
        raise R3Error(R3_FUTURE, f"{field} {observed} > now {now_s}")
    age = now_s - observed
    if age > max_age_s:
        raise R3Error(R3_STALE, f"{field} age {age:.3f}s > {max_age_s:.3f}s")
    return observed


def _mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise R3Error(R3_INPUT_INVALID, f"{field} must be an object")
    return value


def _only_keys(value: Mapping[str, Any], allowed: set[str], field: str) -> None:
    extra = set(value) - allowed
    if extra:
        raise R3Error(R3_UNKNOWN_FIELD, f"{field}: {sorted(extra)}")


def parse_reading(
    record: Mapping[str, Any],
    *,
    now_s: float,
    max_age_s: float = MAX_AGE_S,
) -> R3Reading:
    """Validate one explicit R3 reading record.

    ``now_s`` and ``max_age_s`` are supplied by the caller.  The record cannot
    extend its own freshness window or assert a future observation time.
    """

    now = _number(now_s, R3_INPUT_INVALID, "now_s")
    age = _number(max_age_s, R3_INPUT_INVALID, "max_age_s")
    if age <= 0:
        raise R3Error(R3_INPUT_INVALID, "max_age_s must be positive")

    if not isinstance(record, Mapping):
        raise R3Error(R3_INPUT_INVALID, "record must be an object")
    if record.get("schema_version") != R3_SCHEMA:
        raise R3Error(R3_SCHEMA_MISMATCH, str(record.get("schema_version")))
    _only_keys(
        record,
        {"schema_version", "thermal", "lmkd", "cgroup"},
        "record",
    )

    for key in ("thermal", "lmkd", "cgroup"):
        if key not in record:
            raise R3Error(R3_MISSING_FIELD, key)

    thermal = _mapping(record["thermal"], "thermal")
    _only_keys(thermal, {"value", "source", "observed_at_s"}, "thermal")
    thermal_value = thermal.get("value")
    if not isinstance(thermal_value, str):
        raise R3Error(R3_THERMAL_INVALID, "thermal.value must be a string")
    thermal_value = thermal_value.strip().upper()
    if thermal_value not in KNOWN_THERMAL_STATES:
        raise R3Error(R3_THERMAL_INVALID, thermal_value)
    thermal_source = _source(thermal.get("source"))
    thermal_observed = _fresh(
        thermal.get("observed_at_s"),
        now_s=now,
        max_age_s=age,
        field="thermal.observed_at_s",
    )

    lmkd = _mapping(record["lmkd"], "lmkd")
    _only_keys(
        lmkd,
        {
            "value",
            "previous_value",
            "source",
            "observed_at_s",
            "previous_observed_at_s",
        },
        "lmkd",
    )
    lmkd_value = _nonnegative_int(
        lmkd.get("value"), R3_LMKD_INVALID, "lmkd.value"
    )
    previous_value = _nonnegative_int(
        lmkd.get("previous_value"), R3_LMKD_INVALID, "lmkd.previous_value"
    )
    if lmkd_value < previous_value:
        raise R3Error(
            R3_LMKD_REGRESSION,
            f"lmkd {lmkd_value} < previous {previous_value}",
        )
    lmkd_source = _source(lmkd.get("source"))
    lmkd_observed = _fresh(
        lmkd.get("observed_at_s"),
        now_s=now,
        max_age_s=age,
        field="lmkd.observed_at_s",
    )
    previous_observed = _number(
        lmkd.get("previous_observed_at_s"),
        R3_INVALID_TIME,
        "lmkd.previous_observed_at_s",
    )
    if previous_observed > lmkd_observed:
        raise R3Error(
            R3_TIME_REGRESSION,
            f"previous {previous_observed} > current {lmkd_observed}",
        )
    gap = lmkd_observed - previous_observed
    if gap > age:
        raise R3Error(R3_LMKD_GAP, f"gap {gap:.3f}s > {age:.3f}s")

    cgroup = _mapping(record["cgroup"], "cgroup")
    _only_keys(
        cgroup,
        {"usage_bytes", "limit_bytes", "source", "observed_at_s"},
        "cgroup",
    )
    usage = _nonnegative_int(
        cgroup.get("usage_bytes"), R3_CGROUP_INVALID, "cgroup.usage_bytes"
    )
    limit = _nonnegative_int(
        cgroup.get("limit_bytes"), R3_CGROUP_INVALID, "cgroup.limit_bytes"
    )
    if limit <= 0:
        raise R3Error(R3_CGROUP_INVALID, "cgroup.limit_bytes must be positive")
    cgroup_source = _source(cgroup.get("source"))
    cgroup_observed = _fresh(
        cgroup.get("observed_at_s"),
        now_s=now,
        max_age_s=age,
        field="cgroup.observed_at_s",
    )

    return R3Reading(
        thermal=thermal_value,
        thermal_source=thermal_source,
        thermal_observed_at_s=thermal_observed,
        lmkd_kills=lmkd_value,
        previous_lmkd_kills=previous_value,
        lmkd_source=lmkd_source,
        lmkd_observed_at_s=lmkd_observed,
        previous_lmkd_observed_at_s=previous_observed,
        cgroup_usage_bytes=usage,
        cgroup_limit_bytes=limit,
        cgroup_source=cgroup_source,
        cgroup_observed_at_s=cgroup_observed,
    )


def reading_from_metrics(
    *,
    thermal_value: str,
    thermal_source: str,
    thermal_observed_at_s: float,
    lmkd_value: int,
    previous_lmkd_value: int,
    lmkd_source: str,
    lmkd_observed_at_s: float,
    previous_lmkd_observed_at_s: float,
    cgroup_usage_bytes: int,
    cgroup_limit_bytes: int,
    cgroup_source: str,
    cgroup_observed_at_s: float,
    now_s: float,
    max_age_s: float = MAX_AGE_S,
) -> R3Reading:
    """Build and validate a reading from explicit metric arguments."""

    record = {
        "schema_version": R3_SCHEMA,
        "thermal": {
            "value": thermal_value,
            "source": thermal_source,
            "observed_at_s": thermal_observed_at_s,
        },
        "lmkd": {
            "value": lmkd_value,
            "previous_value": previous_lmkd_value,
            "source": lmkd_source,
            "observed_at_s": lmkd_observed_at_s,
            "previous_observed_at_s": previous_lmkd_observed_at_s,
        },
        "cgroup": {
            "usage_bytes": cgroup_usage_bytes,
            "limit_bytes": cgroup_limit_bytes,
            "source": cgroup_source,
            "observed_at_s": cgroup_observed_at_s,
        },
    }
    return parse_reading(record, now_s=now_s, max_age_s=max_age_s)


def load_reading(
    path: Path | str,
    *,
    now_s: float,
    max_age_s: float = MAX_AGE_S,
) -> R3Reading:
    """Load a normalized reading from one explicit JSON file.

    This is the only I/O in the module.  It never probes the host.
    """

    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise R3Error(R3_IO_ERROR, f"{target}: {exc}") from exc
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise R3Error(R3_JSON_INVALID, f"{target}: {exc}") from exc
    return parse_reading(payload, now_s=now_s, max_age_s=max_age_s)


__all__ = [
    "MAX_AGE_S",
    "R3_SCHEMA",
    "R3_CGROUP_INVALID",
    "R3_FUTURE",
    "R3_INPUT_INVALID",
    "R3_IO_ERROR",
    "R3_JSON_INVALID",
    "R3_LMKD_GAP",
    "R3_LMKD_INVALID",
    "R3_LMKD_REGRESSION",
    "R3_MISSING_FIELD",
    "R3_SCHEMA_MISMATCH",
    "R3_STALE",
    "R3_THERMAL_INVALID",
    "R3_TIME_REGRESSION",
    "R3_UNKNOWN_FIELD",
    "R3_UNTRUSTED_SOURCE",
    "R3Error",
    "R3Reading",
    "TRUSTED_SOURCE_PREFIXES",
    "load_reading",
    "parse_reading",
    "reading_from_metrics",
]
