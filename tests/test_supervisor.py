"""T09 acceptance tests: supervisor lifecycle + R5 evidence (offline, 0 ADB)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from supervisor import evidence  # noqa: E402
from supervisor.state_machine import (  # noqa: E402
    GATE_READY,
    GATE_SCHEMA,
    PHASE_DEFAULT,
    CleanupReport,
    GateExpectation,
    PrepareError,
    ProcessHandle,
    RunOptions,
    RunResult,
    Supervisor,
    build_gate,
    canonical_digest,
    gate_rejections,
    same_process,
)

RUN_ID = "run-0001"
DEVICE = "device-A"
CONNECTION = "usb-1-1"
KERNEL_RELEASE = "6.1.157-android14-11"
KERNEL_BUILD = "d3d61f252e1a58931404f4b397271879fc9af025"
SNAPSHOT = "a" * 64
POLICY = {
    "scope": "READ_ONLY_ADB",
    "writes_to_device": 0,
    "guest_executions": 0,
}
BUILDS = {
    "launcher_sha256": "1" * 64,
    "smoke_init_sha256": "2" * 64,
}
NOW = 1000.0
CLOCK = lambda: NOW  # noqa: E731 - deterministic clock
METRIC = {"ts": NOW, "kind": "r3_tick", "action": "CONTINUE"}


def make_gate(**over):
    values = {
        "run_id": RUN_ID,
        "device_id": DEVICE,
        "connection_id": CONNECTION,
        "kernel_release": KERNEL_RELEASE,
        "kernel_build_id": KERNEL_BUILD,
        "snapshot_sha256": SNAPSHOT,
        "build_digests": BUILDS,
        "policy": POLICY,
        "issued_at_s": 900.0,
        "expires_at_s": 2000.0,
        "phase": PHASE_DEFAULT,
        "evidence_class": "simulated",
        "decision": GATE_READY,
        "admission": {"device_id": DEVICE},
    }
    values.update(over)
    return build_gate(**values)


def make_options(run_id=RUN_ID, **over):
    values = {
        "run_id": run_id,
        "device_id": DEVICE,
        "max_runtime_s": 30.0,
        "connection_id": CONNECTION,
        "kernel_release": KERNEL_RELEASE,
        "kernel_build_id": KERNEL_BUILD,
        "snapshot_sha256": SNAPSHOT,
        "build_digests": BUILDS,
        "policy_sha256": canonical_digest(POLICY),
        "phase": PHASE_DEFAULT,
        "evidence_class": "simulated",
    }
    values.update(over)
    return RunOptions(**values)


def expectation(options=None):
    return GateExpectation.from_options(options or make_options())


def passing_result(**over):
    values = {
        "guest_exit_code": 0,
        "device_confirmed": True,
        "duration_s": 1.0,
        "metrics": (dict(METRIC),),
    }
    values.update(over)
    return RunResult(**values)


class FakeTransport:
    def __init__(
        self,
        *,
        result=None,
        prepare_error=None,
        run_error=None,
        cleanup=None,
        stop_error=None,
    ):
        self.result = result if result is not None else passing_result()
        self.prepare_error = prepare_error
        self.run_error = run_error
        self.cleanup = cleanup or CleanupReport(clean=True)
        self.stop_error = stop_error
        self.calls = []
        self.handle = None

    def prepare(self, run_id, options):
        self.calls.append(("prepare", run_id))
        if self.prepare_error:
            raise self.prepare_error
        self.handle = ProcessHandle(run_id, 4321, NOW, (4321, 4322))
        return self.handle

    def run(self, handle, options):
        self.calls.append(("run", handle.run_id))
        if self.run_error:
            raise self.run_error
        return self.result

    def stop(self, handle):
        self.calls.append(("stop", handle.run_id, handle.pid, handle.start_time_s))
        if self.stop_error:
            raise self.stop_error

    def verify_cleanup(self, handle):
        self.calls.append(("verify_cleanup", handle.run_id))
        return self.cleanup

    def count(self, name):
        return sum(1 for call in self.calls if call[0] == name)


class SupervisorTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def supervisor(self, transport):
        return Supervisor(transport, self.root, clock=CLOCK)

    def assert_evidence_ok(self, result):
        summary = evidence.validate_evidence_dir(Path(result["evidence_dir"]))
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["run_id"], result["run_id"])
        return summary

    # --- gate producer/consumer contract ---------------------------------

    def test_gate_producer_consumer_roundtrip(self):
        gate = make_gate()
        self.assertEqual(gate["schema_version"], GATE_SCHEMA)
        self.assertTrue(gate["gate_id"].startswith("gate-"))
        self.assertEqual(
            gate_rejections(gate, expectation(), now_s=NOW), []
        )
        again = make_gate()
        self.assertEqual(gate["gate_id"], again["gate_id"])
        self.assertNotEqual(gate["gate_id"], make_gate(nonce="other")["gate_id"])

    def test_legacy_four_field_gate_is_rejected_with_zero_transport(self):
        legacy = {
            "source": "T16",
            "decision": "READY_FOR_P1",
            "device_id": DEVICE,
            "issued_at_s": 900.0,
            "expires_at_s": 2000.0,
        }
        self.assertEqual(
            gate_rejections(legacy, expectation(), now_s=NOW),
            ["GATE_SCHEMA_MISMATCH"],
        )
        transport = FakeTransport()
        result = self.supervisor(transport).run(legacy, make_options())
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(transport.calls, [])
        self.assert_evidence_ok(result)

    def test_real_blocked_fixture_is_not_ready(self):
        blocked = make_gate(
            decision="BLOCKED_MONITORING",
            admission=None,
        )
        reasons = gate_rejections(blocked, expectation(), now_s=NOW)
        self.assertIn("GATE_NOT_READY", reasons)
        self.assertIn("GATE_NOT_USABLE", reasons)
        transport = FakeTransport()
        result = self.supervisor(transport).run(blocked, make_options())
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(transport.calls, [])
        self.assert_evidence_ok(result)

    def test_missing_gate_field_is_malformed(self):
        gate = make_gate()
        del gate["kernel_build_id"]
        self.assertEqual(
            gate_rejections(gate, expectation(), now_s=NOW),
            ["GATE_MALFORMED"],
        )

    def test_gate_time_and_expiry_rejections(self):
        expired = make_gate(expires_at_s=NOW)
        self.assertEqual(
            gate_rejections(expired, expectation(), now_s=NOW),
            ["GATE_EXPIRED"],
        )

        boundary = make_gate(expires_at_s=NOW + 0.1)
        self.assertEqual(
            gate_rejections(boundary, expectation(), now_s=NOW), []
        )

        for field, value in (
            ("issued_at_s", float("nan")),
            ("expires_at_s", float("inf")),
            ("issued_at_s", "900"),
        ):
            gate = make_gate()
            gate[field] = value
            reasons = gate_rejections(gate, expectation(), now_s=NOW)
            self.assertIn("GATE_INVALID_TIME", reasons, field)

        self.assertIn(
            "GATE_INVALID_TIME",
            gate_rejections(make_gate(), expectation(), now_s=float("nan")),
        )

    def test_every_binding_is_enforced(self):
        cases = [
            (make_gate(device_id="device-B"), "GATE_DEVICE_MISMATCH"),
            (make_gate(connection_id="usb-9"), "GATE_CONNECTION_MISMATCH"),
            (make_gate(kernel_release="6.6.0"), "GATE_KERNEL_MISMATCH"),
            (make_gate(kernel_build_id="0" * 40), "GATE_KERNEL_MISMATCH"),
            (make_gate(snapshot_sha256="b" * 64), "GATE_SNAPSHOT_MISMATCH"),
            (
                make_gate(build_digests={**BUILDS, "smoke_init_sha256": "3" * 64}),
                "GATE_BUILD_MISMATCH",
            ),
            (
                make_gate(policy={**POLICY, "writes_to_device": 1}),
                "GATE_POLICY_MISMATCH",
            ),
            (make_gate(phase="OTHER_PHASE"), "GATE_PHASE_MISMATCH"),
            (make_gate(evidence_class="lab"), "GATE_TIER_MISMATCH"),
            (make_gate(run_id="run-0002"), "GATE_RUN_MISMATCH"),
        ]
        for gate, expected in cases:
            reasons = gate_rejections(gate, expectation(), now_s=NOW)
            self.assertIn(expected, reasons, (gate["gate_id"], expected))

    def test_replayed_gate_is_zero_transport(self):
        transport = FakeTransport()
        supervisor = self.supervisor(transport)
        first_gate = make_gate()
        first = supervisor.run(first_gate, make_options())
        self.assertEqual(first["status"], "PASS")
        calls_before = list(transport.calls)

        replay = make_gate(run_id="run-0002", gate_id=first_gate["gate_id"])
        second = supervisor.run(replay, make_options("run-0002"))
        self.assertEqual(second["status"], "BLOCKED")
        self.assertIn("GATE_REPLAYED", second["reasons"])
        self.assertEqual(transport.calls, calls_before)
        self.assert_evidence_ok(second)

    # --- lifecycle -------------------------------------------------------

    def test_guest_exit_zero_passes(self):
        transport = FakeTransport(
            result=passing_result(stdout="HOA_SMOKE_OK\n", stderr="")
        )
        result = self.supervisor(transport).run(make_gate(), make_options())
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["verdict"], "GUEST_EXIT_0")
        self.assertEqual(
            [call[0] for call in transport.calls],
            ["prepare", "run", "stop", "verify_cleanup"],
        )
        summary = self.assert_evidence_ok(result)
        self.assertTrue(summary["cleanup_clean"])
        self.assertGreaterEqual(summary["metrics_count"], 1)
        self.assertEqual(summary["evidence_class"], "simulated")

    def test_guest_signal_fails(self):
        transport = FakeTransport(
            result=RunResult(
                guest_signal=9,
                device_confirmed=True,
                duration_s=0.5,
                metrics=(dict(METRIC),),
            )
        )
        result = self.supervisor(transport).run(make_gate(), make_options())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["verdict"], "SIGNALED")
        self.assertIn("GUEST_SIGNALED", result["reasons"])
        self.assertEqual(transport.count("stop"), 1)
        self.assert_evidence_ok(result)

    def test_timeout_still_stops(self):
        transport = FakeTransport(
            result=RunResult(
                timed_out=True,
                device_confirmed=True,
                duration_s=30.5,
                metrics=(dict(METRIC),),
            )
        )
        result = self.supervisor(transport).run(make_gate(), make_options())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["verdict"], "TIMED_OUT")
        self.assertEqual(transport.count("stop"), 1)
        self.assert_evidence_ok(result)

    def test_transport_lost_is_not_success(self):
        transport = FakeTransport(
            result=RunResult(
                stream_lost=True,
                device_confirmed=False,
                transport_exit_code=0,
                guest_exit_code=None,
                metrics=(dict(METRIC),),
            )
        )
        result = self.supervisor(transport).run(make_gate(), make_options())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["verdict"], "TRANSPORT_LOST")
        self.assertNotEqual(result["status"], "PASS")
        self.assert_evidence_ok(result)

    def test_conflicting_exit_fields_cannot_pass(self):
        transport = FakeTransport(
            result=passing_result(guest_signal=9)
        )
        result = self.supervisor(transport).run(make_gate(), make_options())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["verdict"], "INVALID_EXIT_STATE")
        self.assertIn("EXIT_STATE_CONFLICT", result["reasons"])
        self.assert_evidence_ok(result)

    def test_empty_metrics_cannot_pass(self):
        transport = FakeTransport(result=passing_result(metrics=()))
        result = self.supervisor(transport).run(make_gate(), make_options())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["verdict"], "NO_METRICS")
        self.assertIn("NO_METRICS", result["reasons"])
        self.assert_evidence_ok(result)

    def test_bad_metric_time_order_cannot_pass(self):
        transport = FakeTransport(
            result=passing_result(
                metrics=(
                    {"ts": NOW, "kind": "r3_tick"},
                    {"ts": NOW - 0.1, "kind": "r3_tick"},
                )
            )
        )
        result = self.supervisor(transport).run(make_gate(), make_options())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["verdict"], "BAD_METRICS")
        self.assert_evidence_ok(result)

    def test_non_finite_metric_cannot_pass(self):
        transport = FakeTransport(
            result=passing_result(metrics=({"ts": float("nan")},))
        )
        result = self.supervisor(transport).run(make_gate(), make_options())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["verdict"], "BAD_METRICS")
        self.assertIn("BAD_METRICS", result["reasons"])
        self.assert_evidence_ok(result)

    def test_cleanup_residue_locks_across_instances(self):
        first_transport = FakeTransport(
            cleanup=CleanupReport(clean=False, residual=("cgroup", "mount"))
        )
        first_supervisor = self.supervisor(first_transport)
        first = first_supervisor.run(make_gate(), make_options())
        self.assertEqual(first["status"], "FAILED")
        self.assertIn("CLEANUP_RESIDUE", first["reasons"])
        self.assertTrue(first["locked"])
        self.assert_evidence_ok(first)

        second_transport = FakeTransport()
        second_supervisor = self.supervisor(second_transport)
        second = second_supervisor.run(
            make_gate(run_id="run-0002"), make_options("run-0002")
        )
        self.assertEqual(second["status"], "BLOCKED")
        self.assertEqual(second["verdict"], "LOCKED_UNVERIFIED_CLEANUP")
        self.assertEqual(second_transport.calls, [])
        self.assert_evidence_ok(second)

        self.assertTrue(second_supervisor.try_unlock())
        self.assertFalse(second_supervisor.locked)
        third = second_supervisor.run(
            make_gate(run_id="run-0003"), make_options("run-0003")
        )
        self.assertEqual(third["status"], "PASS")
        self.assert_evidence_ok(third)

    def test_pid_reuse_guard(self):
        handle = ProcessHandle(RUN_ID, 4321, NOW)
        reused = ProcessHandle(RUN_ID, 4321, 5555.0)
        other_round = ProcessHandle("run-9999", 4321, NOW)
        self.assertTrue(same_process(handle, ProcessHandle(RUN_ID, 4321, NOW)))
        self.assertFalse(same_process(handle, reused))
        self.assertFalse(same_process(handle, other_round))

        transport = FakeTransport()
        result = self.supervisor(transport).run(make_gate(), make_options())
        stop_calls = [c for c in transport.calls if c[0] == "stop"]
        self.assertEqual(stop_calls, [("stop", RUN_ID, 4321, NOW)])
        self.assertNotIn("kill", str(result["verdict"]).lower())
        self.assert_evidence_ok(result)

    def test_repeated_stop_is_idempotent(self):
        transport = FakeTransport()
        supervisor = self.supervisor(transport)
        supervisor.run(make_gate(), make_options())
        before = transport.count("stop")
        supervisor.stop()
        supervisor.stop()
        self.assertEqual(transport.count("stop"), before + 2)

    def test_prepare_partial_failure_rolls_back(self):
        partial = ProcessHandle("run-partial", 4321, NOW, (4321,))
        transport = FakeTransport(
            prepare_error=PrepareError("cgroup created, mount failed", partial)
        )
        result = self.supervisor(transport).run(
            make_gate(run_id="run-partial"),
            make_options("run-partial"),
        )
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["verdict"], "STAGE_EXCEPTION")
        self.assertEqual(transport.count("prepare"), 1)
        self.assertEqual(transport.count("run"), 0)
        self.assertEqual(transport.count("stop"), 1)
        self.assertEqual(transport.count("verify_cleanup"), 1)
        self.assertFalse(result["locked"])
        self.assert_evidence_ok(result)

    def test_prepare_unknown_failure_locks_across_instances(self):
        transport = FakeTransport(prepare_error=RuntimeError("unknown partial"))
        supervisor = self.supervisor(transport)
        result = supervisor.run(
            make_gate(run_id="run-unknown"),
            make_options("run-unknown"),
        )
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["verdict"], "STAGE_EXCEPTION")
        self.assertEqual(transport.count("run"), 0)
        self.assertTrue(result["locked"])
        self.assert_evidence_ok(result)

        second = self.supervisor(FakeTransport())
        blocked = second.run(
            make_gate(run_id="run-next"), make_options("run-next")
        )
        self.assertEqual(blocked["status"], "BLOCKED")
        self.assertFalse(second.try_unlock())
        self.assert_evidence_ok(blocked)

    def test_run_error_still_cleans_up(self):
        transport = FakeTransport(run_error=RuntimeError("heartbeat lost"))
        result = self.supervisor(transport).run(make_gate(), make_options())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(transport.count("stop"), 1)
        self.assertEqual(transport.count("verify_cleanup"), 1)
        self.assert_evidence_ok(result)

    def test_evidence_tier_mismatch_blocks(self):
        gate = make_gate(evidence_class="lab")
        transport = FakeTransport()
        result = self.supervisor(transport).run(
            gate, make_options(evidence_class="device")
        )
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("GATE_TIER_MISMATCH", result["reasons"])
        self.assertEqual(transport.calls, [])
        self.assert_evidence_ok(result)


def bundle_payloads(**over):
    meta = {
        "run_id": "evidence-1",
        "started_at_s": 1000.0,
        "finished_at_s": 1000.5,
        "adb_calls": 0,
        "evidence_class": "simulated",
        "phase": PHASE_DEFAULT,
        "gate_id": "gate-1",
    }
    before = {"ts": 1000.0}
    after = {"ts": 1000.5}
    events = [{"ts": 1000.1, "state": "preflight"}]
    audit = [{"ts": 1000.1, "action": "preflight", "run_id": "evidence-1"}]
    metrics = [{"ts": 1000.2, "kind": "r3_tick"}]
    verdict = {
        "ts": 1000.5,
        "status": "PASS",
        "verdict": "GUEST_EXIT_0",
        "reasons": [],
        "exec_errno": None,
        "exit_code": 0,
        "signal": None,
        "timed_out": False,
        "cleanup_clean": True,
        "transport_exit_code": None,
    }
    meta.update(over.pop("meta", {}))
    verdict.update(over.pop("verdict", {}))
    payload = {
        "meta": meta,
        "before": before,
        "after": after,
        "events": events,
        "audit": audit,
        "metrics": metrics,
        "verdict": verdict,
    }
    payload.update(over)
    return payload


class EvidenceValidatorTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._counter = 0

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, **over):
        payload = bundle_payloads(**over)
        self._counter += 1
        return evidence.write_evidence(
            self.root / f"bundle-{self._counter}", **payload
        )

    def test_valid_bundle_passes(self):
        path = self.write()
        summary = evidence.validate_evidence_dir(path)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["metrics_count"], 1)
        self.assertEqual(summary["evidence_class"], "simulated")

    def test_pass_with_signal_is_rejected(self):
        with self.assertRaises(evidence.EvidenceError) as caught:
            self.write(verdict={"exit_code": None, "signal": 9})
        self.assertEqual(caught.exception.code, "EVIDENCE_BAD_PASS")

    def test_pass_with_conflicting_exit_fields_is_rejected(self):
        with self.assertRaises(evidence.EvidenceError) as caught:
            self.write(
                meta={"run_id": "evidence-2"},
                verdict={"exit_code": 0, "signal": 9},
            )
        self.assertEqual(caught.exception.code, "EVIDENCE_BAD_PASS")

    def test_pass_without_cleanup_is_rejected(self):
        with self.assertRaises(evidence.EvidenceError) as caught:
            self.write(verdict={"cleanup_clean": False})
        self.assertEqual(caught.exception.code, "EVIDENCE_BAD_PASS")

    def test_pass_without_metrics_is_rejected(self):
        with self.assertRaises(evidence.EvidenceError) as caught:
            self.write(metrics=[])
        self.assertEqual(caught.exception.code, "EVIDENCE_EMPTY_METRICS")

    def test_decreasing_metric_time_is_rejected(self):
        with self.assertRaises(evidence.EvidenceError) as caught:
            self.write(
                metrics=[
                    {"ts": 1000.2, "kind": "r3_tick"},
                    {"ts": 1000.1, "kind": "r3_tick"},
                ]
            )
        self.assertEqual(caught.exception.code, "EVIDENCE_TS_ORDER")

    def test_metric_outside_run_window_is_rejected(self):
        with self.assertRaises(evidence.EvidenceError) as caught:
            self.write(metrics=[{"ts": 2000.0, "kind": "r3_tick"}])
        self.assertEqual(caught.exception.code, "EVIDENCE_TS_ORDER")

    def test_device_bundle_needs_adb_calls(self):
        with self.assertRaises(evidence.EvidenceError) as caught:
            self.write(meta={"evidence_class": "device"})
        self.assertEqual(caught.exception.code, "EVIDENCE_DEVICE_WITHOUT_ADB")

    def test_simulated_bundle_cannot_claim_adb_calls(self):
        with self.assertRaises(evidence.EvidenceError) as caught:
            self.write(meta={"adb_calls": 1})
        self.assertEqual(caught.exception.code, "EVIDENCE_ADB_NOT_ZERO")


if __name__ == "__main__":
    unittest.main()
