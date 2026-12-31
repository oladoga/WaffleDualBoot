#!/usr/bin/env python3
"""R11 tests: read-only R3 source contract (offline, 0 ADB)."""

from __future__ import annotations

import copy
import json
import math
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from supervisor import r3_source as r3  # noqa: E402

NOW = 1000.0
AGE = 5.0


def base_record():
    return {
        "schema_version": r3.R3_SCHEMA,
        "thermal": {
            "value": "MODERATE",
            "source": "probe_host:health.thermal",
            "observed_at_s": 999.0,
        },
        "lmkd": {
            "value": 12,
            "previous_value": 12,
            "source": "probe_host:health.lmkd",
            "observed_at_s": 999.0,
            "previous_observed_at_s": 998.0,
        },
        "cgroup": {
            "usage_bytes": 32 << 20,
            "limit_bytes": 128 << 20,
            "source": "probe_host:memory.usage_in_bytes",
            "observed_at_s": 999.0,
        },
    }


class R3SourceTest(unittest.TestCase):
    def record(self):
        return copy.deepcopy(base_record())

    def assert_code(self, code, record, *, now_s=NOW, max_age_s=AGE):
        with self.assertRaises(r3.R3Error) as ctx:
            r3.parse_reading(record, now_s=now_s, max_age_s=max_age_s)
        self.assertEqual(ctx.exception.code, code)

    # --- valid records and helpers --------------------------------------

    def test_valid_reading(self):
        reading = r3.parse_reading(self.record(), now_s=NOW)
        self.assertEqual(reading.thermal, "MODERATE")
        self.assertEqual(reading.thermal_source, "probe_host:health.thermal")
        self.assertEqual(reading.lmkd_kills, 12)
        self.assertEqual(reading.previous_lmkd_kills, 12)
        self.assertEqual(reading.cgroup_usage_bytes, 32 << 20)
        self.assertEqual(reading.cgroup_limit_bytes, 128 << 20)
        self.assertEqual(reading.lmkd_observed_at_s, 999.0)
        self.assertEqual(reading.previous_lmkd_observed_at_s, 998.0)

    def test_as_dict_roundtrip(self):
        reading = r3.parse_reading(self.record(), now_s=NOW)
        again = r3.parse_reading(reading.as_dict(), now_s=NOW)
        self.assertEqual(again, reading)

    def test_reading_from_metrics(self):
        reading = r3.reading_from_metrics(
            thermal_value="moderate",
            thermal_source="probe_host:health.thermal",
            thermal_observed_at_s=999.0,
            lmkd_value=13,
            previous_lmkd_value=12,
            lmkd_source="probe_host:health.lmkd",
            lmkd_observed_at_s=999.0,
            previous_lmkd_observed_at_s=998.0,
            cgroup_usage_bytes=1 << 20,
            cgroup_limit_bytes=128 << 20,
            cgroup_source="probe_host:memory.usage_in_bytes",
            cgroup_observed_at_s=999.0,
            now_s=NOW,
        )
        self.assertEqual(reading.thermal, "MODERATE")
        self.assertEqual(reading.lmkd_kills, 13)

    def test_source_is_trimmed(self):
        record = self.record()
        record["thermal"]["source"] = "  Probe_Host:health.thermal  "
        reading = r3.parse_reading(record, now_s=NOW)
        self.assertEqual(reading.thermal_source, "Probe_Host:health.thermal")

    def test_lmkd_growth_is_a_valid_reading(self):
        record = self.record()
        record["lmkd"]["value"] = 13
        reading = r3.parse_reading(record, now_s=NOW)
        self.assertEqual(reading.lmkd_kills, 13)

    def test_cgroup_over_limit_is_a_reading(self):
        record = self.record()
        record["cgroup"]["usage_bytes"] = record["cgroup"]["limit_bytes"] + 1
        reading = r3.parse_reading(record, now_s=NOW)
        self.assertGreater(
            reading.cgroup_usage_bytes, reading.cgroup_limit_bytes
        )

    # --- file loading ---------------------------------------------------

    def test_load_reading_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r3.json"
            path.write_text(json.dumps(self.record()))
            reading = r3.load_reading(path, now_s=NOW)
        self.assertEqual(reading.thermal, "MODERATE")

    def test_load_reading_missing_file(self):
        with self.assertRaises(r3.R3Error) as ctx:
            r3.load_reading(ROOT / "does-not-exist-r3.json", now_s=NOW)
        self.assertEqual(ctx.exception.code, r3.R3_IO_ERROR)

    def test_load_reading_bad_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r3.json"
            path.write_text("{not json")
            with self.assertRaises(r3.R3Error) as ctx:
                r3.load_reading(path, now_s=NOW)
        self.assertEqual(ctx.exception.code, r3.R3_JSON_INVALID)

    # --- schema and required fields ------------------------------------

    def test_input_not_mapping(self):
        self.assert_code(r3.R3_INPUT_INVALID, [])

    def test_schema_mismatch(self):
        record = self.record()
        record["schema_version"] = "hoa-r3-reading/2"
        self.assert_code(r3.R3_SCHEMA_MISMATCH, record)

    def test_unknown_top_level_field(self):
        record = self.record()
        record["note"] = "not allowed"
        self.assert_code(r3.R3_UNKNOWN_FIELD, record)

    def test_missing_section(self):
        for key in ("thermal", "lmkd", "cgroup"):
            with self.subTest(key=key):
                record = self.record()
                del record[key]
                self.assert_code(r3.R3_MISSING_FIELD, record)

    def test_unknown_metric_field(self):
        record = self.record()
        record["thermal"]["extra"] = 1
        self.assert_code(r3.R3_UNKNOWN_FIELD, record)

    def test_missing_observed_at(self):
        record = self.record()
        del record["thermal"]["observed_at_s"]
        self.assert_code(r3.R3_INVALID_TIME, record)

    def test_missing_previous_observed_at(self):
        record = self.record()
        del record["lmkd"]["previous_observed_at_s"]
        self.assert_code(r3.R3_INVALID_TIME, record)

    # --- thermal --------------------------------------------------------

    def test_thermal_invalid_value(self):
        for value in ("UNKNOWN", "HOT", None, 3):
            with self.subTest(value=value):
                record = self.record()
                record["thermal"]["value"] = value
                self.assert_code(r3.R3_THERMAL_INVALID, record)

    def test_thermal_lowercase_is_normalized(self):
        record = self.record()
        record["thermal"]["value"] = "moderate"
        reading = r3.parse_reading(record, now_s=NOW)
        self.assertEqual(reading.thermal, "MODERATE")

    def test_thermal_source_untrusted(self):
        for source in ("", "synthetic", "t16:unknown", "t16:health.thermal", "constant:0", None):
            with self.subTest(source=source):
                record = self.record()
                record["thermal"]["source"] = source
                self.assert_code(r3.R3_UNTRUSTED_SOURCE, record)

    def test_thermal_future(self):
        record = self.record()
        record["thermal"]["observed_at_s"] = NOW + 0.001
        self.assert_code(r3.R3_FUTURE, record)

    def test_thermal_stale(self):
        record = self.record()
        record["thermal"]["observed_at_s"] = NOW - AGE - 0.001
        self.assert_code(r3.R3_STALE, record)

    def test_thermal_non_finite_time(self):
        for value in (math.nan, math.inf, -math.inf, True):
            with self.subTest(value=value):
                record = self.record()
                record["thermal"]["observed_at_s"] = value
                self.assert_code(r3.R3_INVALID_TIME, record)

    # --- LMKD -----------------------------------------------------------

    def test_lmkd_invalid_value(self):
        for value in (-1, 1.5, True, "12", None):
            with self.subTest(value=value):
                record = self.record()
                record["lmkd"]["value"] = value
                self.assert_code(r3.R3_LMKD_INVALID, record)

    def test_lmkd_regression(self):
        record = self.record()
        record["lmkd"]["value"] = 9
        self.assert_code(r3.R3_LMKD_REGRESSION, record)

    def test_lmkd_time_regression(self):
        record = self.record()
        record["lmkd"]["previous_observed_at_s"] = 999.5
        self.assert_code(r3.R3_TIME_REGRESSION, record)

    def test_lmkd_gap(self):
        record = self.record()
        record["lmkd"]["previous_observed_at_s"] = 990.0
        self.assert_code(r3.R3_LMKD_GAP, record)

    def test_lmkd_source_untrusted(self):
        record = self.record()
        record["lmkd"]["source"] = "constant:10"
        self.assert_code(r3.R3_UNTRUSTED_SOURCE, record)

    # --- cgroup ---------------------------------------------------------

    def test_cgroup_invalid_value(self):
        for usage, limit in ((-1, 100), (1, 0), (1, -1), (1.5, 100), (1, True)):
            with self.subTest(usage=usage, limit=limit):
                record = self.record()
                record["cgroup"]["usage_bytes"] = usage
                record["cgroup"]["limit_bytes"] = limit
                self.assert_code(r3.R3_CGROUP_INVALID, record)

    def test_cgroup_future(self):
        record = self.record()
        record["cgroup"]["observed_at_s"] = NOW + 1
        self.assert_code(r3.R3_FUTURE, record)

    def test_cgroup_stale(self):
        record = self.record()
        record["cgroup"]["observed_at_s"] = NOW - AGE - 1
        self.assert_code(r3.R3_STALE, record)

    def test_cgroup_source_untrusted(self):
        record = self.record()
        record["cgroup"]["source"] = "dry-run:usage"
        self.assert_code(r3.R3_UNTRUSTED_SOURCE, record)

    # --- clock parameters ----------------------------------------------

    def test_now_s_must_be_finite(self):
        for value in (math.nan, math.inf, True, "1000"):
            with self.subTest(value=value):
                with self.assertRaises(r3.R3Error) as ctx:
                    r3.parse_reading(self.record(), now_s=value)
                self.assertEqual(ctx.exception.code, r3.R3_INPUT_INVALID)

    def test_max_age_must_be_positive(self):
        for value in (0, -1, math.nan, True):
            with self.subTest(value=value):
                with self.assertRaises(r3.R3Error) as ctx:
                    r3.parse_reading(
                        self.record(), now_s=NOW, max_age_s=value
                    )
                self.assertEqual(ctx.exception.code, r3.R3_INPUT_INVALID)


if __name__ == "__main__":
    unittest.main()
