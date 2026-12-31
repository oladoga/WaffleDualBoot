#!/usr/bin/env python3
"""R11 tests: T16 v2 gate producer (offline, 0 ADB)."""

from __future__ import annotations

import ast
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from supervisor import gate_producer as gp  # noqa: E402
from supervisor import state_machine as sm  # noqa: E402

GATE_V1 = ROOT / "artifacts/t16-gate/t16-20261213T015308Z/gate.json"
NOW = 1000.0
SNAPSHOT = "a" * 64
LAUNCHER = "b" * 64
SMOKE = "c" * 64
KERNEL_BUILD = "d" * 64


def checklist():
    return [
        {
            "id": check,
            "status": "satisfied",
            "source": "t16:probe",
            "observed_at_s": 999.0,
            "value": gp.EXPECTED_CHECK_VALUES[check],
        }
        for check in gp.REQUIRED_CHECKS
    ]


def r3_record():
    return {
        "schema_version": "hoa-r3-reading/1",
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


def base_review():
    return {
        "schema_version": gp.REVIEW_SCHEMA,
        "run_id": "r11-test",
        "device": {
            "device_id": "offline-fixture",
            "connection_id": "conn-1",
        },
        "kernel": {"release": "6.1.157-test", "build_id": KERNEL_BUILD},
        "snapshot": {"sha256": SNAPSHOT},
        "build_digests": {
            "launcher_sha256": LAUNCHER,
            "smoke_init_sha256": SMOKE,
        },
        "policy": {"scope": "READ_ONLY_ADB", "writes_to_device": 0},
        "phase": sm.PHASE_DEFAULT,
        "evidence_class": "device",
        "issued_at_s": 900.0,
        "expires_at_s": 2000.0,
        "admission": {
            "gate_decision": sm.GATE_READY,
            "scope": "READ_ONLY_ADB",
        },
        "checklist": checklist(),
        "r3": r3_record(),
    }


def expectation(review):
    return sm.GateExpectation(
        run_id=review["run_id"],
        device_id=review["device"]["device_id"],
        connection_id=review["device"]["connection_id"],
        kernel_release=review["kernel"]["release"],
        kernel_build_id=review["kernel"]["build_id"],
        snapshot_sha256=review["snapshot"]["sha256"],
        build_digests=review["build_digests"],
        policy_sha256=sm.canonical_digest(review["policy"]),
        phase=review["phase"],
        evidence_class=review["evidence_class"],
    )


def check_item(review, check_id):
    for item in review["checklist"]:
        if item["id"] == check_id:
            return item
    raise AssertionError(f"missing check {check_id}")


class GateProducerTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def review(self):
        return copy.deepcopy(base_review())

    def ready(self, review=None, *, now_s=NOW, output_path=None):
        return gp.produce_gate(
            review if review is not None else self.review(),
            now_s=now_s,
            output_path=output_path,
        )

    def assert_error(
        self, code, review, *, now_s=NOW, output_path=None
    ):
        with self.assertRaises(gp.GateProducerError) as ctx:
            gp.produce_gate(
                review,
                now_s=now_s,
                output_path=output_path,
            )
        self.assertEqual(ctx.exception.code, code)

    # --- ready gate -----------------------------------------------------

    def test_ready_gate_roundtrip(self):
        review = self.review()
        result = self.ready(review)
        self.assertEqual(result.status, "READY")
        self.assertEqual(result.verdict, sm.GATE_READY)
        gate = result.gate
        self.assertEqual(gate["schema_version"], sm.GATE_SCHEMA)
        self.assertEqual(gate["source"], "T16")
        self.assertEqual(gate["decision"], sm.GATE_READY)
        self.assertTrue(gate["usable"])
        self.assertTrue(gate["admission"])
        self.assertTrue(gate["gate_id"].startswith("gate-"))
        self.assertEqual(
            sm.gate_rejections(
                gate, expectation(review), now_s=NOW + 0.5
            ),
            [],
        )

    def test_gate_id_is_deterministic(self):
        review = self.review()
        first = self.ready(review).gate
        second = self.ready(review).gate
        self.assertEqual(first["gate_id"], second["gate_id"])

    def test_ready_gate_binds_every_field(self):
        review = self.review()
        gate = self.ready(review).gate
        base = expectation(review)
        cases = (
            ("GATE_RUN_MISMATCH", replace(base, run_id="other")),
            ("GATE_DEVICE_MISMATCH", replace(base, device_id="other")),
            ("GATE_CONNECTION_MISMATCH", replace(base, connection_id="other")),
            ("GATE_KERNEL_MISMATCH", replace(base, kernel_release="other")),
            ("GATE_KERNEL_MISMATCH", replace(base, kernel_build_id="e" * 64)),
            ("GATE_SNAPSHOT_MISMATCH", replace(base, snapshot_sha256="e" * 64)),
            (
                "GATE_BUILD_MISMATCH",
                replace(base, build_digests={"launcher_sha256": "e" * 64}),
            ),
            ("GATE_POLICY_MISMATCH", replace(base, policy_sha256="e" * 64)),
            ("GATE_PHASE_MISMATCH", replace(base, phase="other")),
            ("GATE_TIER_MISMATCH", replace(base, evidence_class="lab")),
        )
        for code, exp in cases:
            with self.subTest(code=code):
                self.assertIn(
                    code, sm.gate_rejections(gate, exp, now_s=NOW)
                )

    def test_ready_gate_expires(self):
        review = self.review()
        gate = self.ready(review).gate
        self.assertIn(
            "GATE_EXPIRED",
            sm.gate_rejections(
                gate, expectation(review), now_s=review["expires_at_s"]
            ),
        )

    def test_replayed_gate_rejected(self):
        review = self.review()
        gate = self.ready(review).gate
        self.assertIn(
            "GATE_REPLAYED",
            sm.gate_rejections(
                gate,
                expectation(review),
                now_s=NOW,
                consumed=[gate["gate_id"]],
            ),
        )

    def test_tampered_ready_gate_rejected(self):
        review = self.review()
        gate = self.ready(review).gate
        base = expectation(review)
        cases = (
            ("schema_version", "hoa-p1-gate/1", "GATE_SCHEMA_MISMATCH"),
            ("decision", "BLOCKED_MONITORING", "GATE_NOT_READY"),
            ("usable", False, "GATE_NOT_USABLE"),
            ("admission", None, "GATE_NO_ADMISSION"),
            ("source", "OTHER", "GATE_NOT_T16"),
            ("gate_id", "", "GATE_MALFORMED"),
        )
        for field, value, code in cases:
            with self.subTest(field=field):
                tampered = copy.deepcopy(gate)
                tampered[field] = value
                self.assertIn(
                    code, sm.gate_rejections(tampered, base, now_s=NOW)
                )

    # --- blocked gates --------------------------------------------------

    def test_unknown_check_blocks(self):
        review = self.review()
        item = check_item(review, "r3_lmkd_kill_counter")
        item["status"] = "unknown"
        item["blocking_reason"] = "BLOCKED_MONITORING"
        result = self.ready(review)
        self.assertEqual(result.status, "BLOCKED")
        self.assertEqual(result.verdict, "BLOCKED_MONITORING")
        self.assertEqual(result.gate["decision"], "BLOCKED_MONITORING")
        self.assertFalse(result.gate["usable"])
        self.assertIsNone(result.gate["admission"])
        reasons = sm.gate_rejections(
            result.gate, expectation(review), now_s=NOW
        )
        self.assertIn("GATE_NOT_READY", reasons)
        self.assertIn("GATE_NOT_USABLE", reasons)
        self.assertIn("GATE_NO_ADMISSION", reasons)

    def test_failed_check_blocks(self):
        review = self.review()
        item = check_item(review, "persistent_swap_exchange_risk")
        item["status"] = "failed"
        item["blocking_reason"] = "BLOCKED_SWAP_UNKNOWN"
        result = self.ready(review)
        self.assertEqual(result.status, "BLOCKED")
        self.assertEqual(result.verdict, "BLOCKED_SWAP_UNKNOWN")
        self.assertIn("BLOCKED_SWAP_UNKNOWN", result.reasons)

    def test_missing_check_blocks(self):
        review = self.review()
        review["checklist"] = [
            item
            for item in review["checklist"]
            if item["id"] != "no_pty_channel_and_device_timeout_tool"
        ]
        result = self.ready(review)
        self.assertEqual(result.status, "BLOCKED")
        self.assertEqual(result.verdict, "BLOCKED_EVIDENCE_MISSING")
        self.assertIn("BLOCKED_EVIDENCE_MISSING", result.reasons)

    def test_first_blocking_reason_wins(self):
        review = self.review()
        first = check_item(review, "r3_thermal_status_source")
        first["status"] = "unknown"
        first["blocking_reason"] = "BLOCKED_MONITORING"
        later = check_item(review, "no_pty_channel_and_device_timeout_tool")
        later["status"] = "unknown"
        later["blocking_reason"] = "BLOCKED_NO_RAM_BOOTSTRAP"
        result = self.ready(review)
        self.assertEqual(result.verdict, "BLOCKED_MONITORING")
        self.assertEqual(
            result.reasons,
            ("BLOCKED_MONITORING", "BLOCKED_NO_RAM_BOOTSTRAP"),
        )

    # --- input integrity ------------------------------------------------

    def test_unknown_check_without_reason_refused(self):
        review = self.review()
        item = check_item(review, "r3_lmkd_kill_counter")
        item["status"] = "unknown"
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_satisfied_check_with_reason_refused(self):
        review = self.review()
        check_item(review, "t11_lab_pass")["blocking_reason"] = "BLOCKED_NO_LAB"
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_duplicate_check_refused(self):
        review = self.review()
        review["checklist"].append(copy.deepcopy(review["checklist"][0]))
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_check_value_mismatch_refused(self):
        review = self.review()
        check_item(review, "t11_lab_pass")["value"] = False
        self.assert_error("PRODUCER_CHECK_VALUE_MISMATCH", review)

    def test_preflight_value_mismatch_refused(self):
        review = self.review()
        check_item(review, "preflight_static_pass")["value"] = True
        self.assert_error("PRODUCER_CHECK_VALUE_MISMATCH", review)

    def test_check_source_untrusted_refused(self):
        review = self.review()
        check_item(review, "t11_lab_pass")["source"] = "synthetic"
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_check_future_timestamp_refused(self):
        review = self.review()
        check_item(review, "t11_lab_pass")["observed_at_s"] = NOW + 1
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_missing_check_value_refused(self):
        review = self.review()
        del check_item(review, "t11_lab_pass")["value"]
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_wrong_review_schema_refused(self):
        review = self.review()
        review["schema_version"] = "hoa-t16-review/2"
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_unknown_review_key_refused(self):
        review = self.review()
        review["note"] = "hand-filled"
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_unknown_check_key_refused(self):
        review = self.review()
        check_item(review, "t11_lab_pass")["note"] = "hand-filled"
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_v2_gate_input_refused(self):
        review = self.review()
        review["schema_version"] = sm.GATE_SCHEMA
        self.assert_error("GATE_SCHEMA_MISMATCH", review)

    def test_v1_gate_input_refused(self):
        if not GATE_V1.is_file():
            self.skipTest("historical T16 gate is absent")
        gate = json.loads(GATE_V1.read_text())
        out = self.tmp / "must-not-exist.json"
        self.assert_error(
            "GATE_SCHEMA_MISMATCH", gate, output_path=out
        )
        self.assertFalse(out.exists())

    def test_missing_connection_refused(self):
        review = self.review()
        del review["device"]["connection_id"]
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_bad_snapshot_digest_refused(self):
        review = self.review()
        review["snapshot"]["sha256"] = "x"
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_bad_build_digest_refused(self):
        review = self.review()
        review["build_digests"]["launcher_sha256"] = "z" * 64
        self.assert_error("PRODUCER_INPUT_INVALID", review)

    def test_lab_evidence_refused(self):
        review = self.review()
        review["evidence_class"] = "lab"
        self.assert_error("PRODUCER_DEVICE_ONLY", review)

    def test_expired_window_refused(self):
        review = self.review()
        self.assert_error("GATE_EXPIRED", review, now_s=2000.0)

    def test_future_issue_refused(self):
        review = self.review()
        self.assert_error(
            "PRODUCER_WINDOW_INVALID", review, now_s=899.0
        )

    def test_empty_admission_refused(self):
        review = self.review()
        review["admission"] = {}
        self.assert_error("PRODUCER_ADMISSION_MISSING", review)

    def test_conflicting_admission_refused(self):
        review = self.review()
        review["admission"]["gate_decision"] = "BLOCKED_MONITORING"
        self.assert_error("PRODUCER_ADMISSION_MISSING", review)

    # --- R3 blockers ----------------------------------------------------

    def test_missing_r3_blocks_monitoring(self):
        review = self.review()
        del review["r3"]
        result = self.ready(review)
        self.assertEqual(result.status, "BLOCKED")
        self.assertEqual(result.verdict, "BLOCKED_MONITORING")
        self.assertIn("R3_MISSING_FIELD", result.reasons)

    def test_r3_unknown_lmkd_blocks(self):
        review = self.review()
        review["r3"]["lmkd"]["value"] = None
        result = self.ready(review)
        self.assertEqual(result.verdict, "BLOCKED_MONITORING")
        self.assertIn("R3_LMKD_INVALID", result.reasons)

    def test_r3_regression_blocks(self):
        review = self.review()
        review["r3"]["lmkd"]["value"] = 11
        result = self.ready(review)
        self.assertIn("R3_LMKD_REGRESSION", result.reasons)

    def test_r3_stale_blocks(self):
        review = self.review()
        review["r3"]["thermal"]["observed_at_s"] = 900.0
        result = self.ready(review)
        self.assertIn("R3_STALE", result.reasons)

    def test_r3_severe_thermal_blocks(self):
        review = self.review()
        review["r3"]["thermal"]["value"] = "SEVERE"
        result = self.ready(review)
        self.assertEqual(result.verdict, "BLOCKED_MONITORING")
        self.assertIn("R3_THERMAL_SEVERE", result.reasons)

    def test_r3_lmkd_growth_blocks(self):
        review = self.review()
        review["r3"]["lmkd"]["value"] = 13
        result = self.ready(review)
        self.assertEqual(result.verdict, "BLOCKED_MONITORING")
        self.assertIn("R3_LMKD_KILL", result.reasons)

    def test_r3_cgroup_over_limit_blocks(self):
        review = self.review()
        review["r3"]["cgroup"]["usage_bytes"] = (
            review["r3"]["cgroup"]["limit_bytes"] + 1
        )
        result = self.ready(review)
        self.assertEqual(result.verdict, "BLOCKED_MONITORING")
        self.assertIn("R3_CGROUP_OVER_LIMIT", result.reasons)

    def test_r3_valid_but_check_unknown_blocks(self):
        review = self.review()
        item = check_item(review, "r3_cgroup_usage_metric")
        item["status"] = "unknown"
        item["blocking_reason"] = "BLOCKED_MONITORING"
        result = self.ready(review)
        self.assertEqual(result.verdict, "BLOCKED_MONITORING")

    # --- output files ---------------------------------------------------

    def test_output_written(self):
        out = self.tmp / "gate.json"
        result = self.ready(output_path=out)
        self.assertEqual(result.gate_path, str(out))
        gate = json.loads(out.read_text())
        self.assertEqual(gate["schema_version"], sm.GATE_SCHEMA)
        self.assertEqual(gate["decision"], sm.GATE_READY)

    def test_output_not_overwritten(self):
        out = self.tmp / "gate.json"
        out.write_text("{}\n")
        self.assert_error(
            "PRODUCER_OUTPUT_EXISTS", self.review(), output_path=out
        )
        self.assertEqual(out.read_text(), "{}\n")

    def test_blocked_gate_can_be_written(self):
        review = self.review()
        item = check_item(review, "r3_lmkd_kill_counter")
        item["status"] = "unknown"
        item["blocking_reason"] = "BLOCKED_MONITORING"
        out = self.tmp / "blocked.json"
        result = self.ready(review, output_path=out)
        self.assertEqual(result.status, "BLOCKED")
        gate = json.loads(out.read_text())
        self.assertEqual(gate["decision"], "BLOCKED_MONITORING")
        self.assertFalse(gate["usable"])
        self.assertIsNone(gate["admission"])

    # --- CLI ------------------------------------------------------------

    def run_cli(self, review, *, out=None, now_s=NOW):
        review_path = self.tmp / "review.json"
        review_path.write_text(json.dumps(review))
        args = [
            sys.executable,
            "-B",
            str(ROOT / "supervisor" / "gate_producer.py"),
            "--review",
            str(review_path),
            "--now-s",
            str(now_s),
        ]
        if out is not None:
            args.extend(["--out", str(out)])
        return subprocess.run(
            args,
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_ready(self):
        out = self.tmp / "gate.json"
        proc = self.run_cli(self.review(), out=out)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "READY")
        self.assertEqual(payload["verdict"], sm.GATE_READY)
        self.assertTrue(out.is_file())

    def test_cli_blocked(self):
        review = self.review()
        item = check_item(review, "r3_lmkd_kill_counter")
        item["status"] = "unknown"
        item["blocking_reason"] = "BLOCKED_MONITORING"
        proc = self.run_cli(review)
        self.assertEqual(proc.returncode, 20, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "BLOCKED")
        self.assertEqual(payload["verdict"], "BLOCKED_MONITORING")

    def test_cli_v1_refused(self):
        if not GATE_V1.is_file():
            self.skipTest("historical T16 gate is absent")
        out = self.tmp / "gate.json"
        proc = self.run_cli(json.loads(GATE_V1.read_text()), out=out)
        self.assertEqual(proc.returncode, 21, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["verdict"], "GATE_SCHEMA_MISMATCH")
        self.assertFalse(out.exists())

    # --- static boundary ------------------------------------------------

    def test_no_forbidden_imports(self):
        forbidden = {"subprocess", "socket", "urllib", "http", "requests", "adb"}
        for name in (
            "supervisor/r3_source.py",
            "supervisor/gate_producer.py",
        ):
            with self.subTest(module=name):
                tree = ast.parse((ROOT / name).read_text())
                found = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        found.update(
                            alias.name.split(".")[0]
                            for alias in node.names
                        )
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        found.add(node.module.split(".")[0])
                self.assertFalse(found & forbidden, found & forbidden)


if __name__ == "__main__":
    unittest.main()
