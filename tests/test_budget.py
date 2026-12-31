"""T08 acceptance tests: R2 admission and R3 tick evaluation (offline)."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_budget():
    spec = importlib.util.spec_from_file_location(
        "hoa_budget", ROOT / "supervisor" / "budget.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load_budget()
MiB = 1 << 20
GiB = 1 << 30


def v1_cgroup(limit: int, **over):
    cgroup = {
        "scheme": "v1_memory_memsw",
        "memory_limit_bytes": limit,
        "memsw_limit_bytes": limit,
        "memory_readback_bytes": limit,
        "memsw_readback_bytes": limit,
        "subtree": True,
        "covers_all_processes": True,
    }
    cgroup.update(over)
    return cgroup


def admission_request(**over):
    budget = over.get("budget_bytes", 128 * MiB)
    request = {
        "budget_bytes": budget,
        "mode": "smoke",
        "mem_available_bytes": 128 * MiB + 2 * GiB,
        "accounted_bytes": 100 * MiB,
        "cgroup": v1_cgroup(budget),
        "bootstrap_buffer_bytes": 16 * MiB,
        "bootstrap_included": True,
        "swap_accounting_included": True,
        "persistent_writeback_ruled_out": True,
        "cgroup_pids_available": False,
        "single_process_enforced": True,
        "single_process_verified": True,
    }
    request.update(over)
    return request


def tick_snapshot(**over):
    snapshot = {
        "elapsed_seconds": 10.0,
        "max_runtime_seconds": 30.0,
        "heartbeat_latency_seconds": 0.2,
        "system_server_pid": 3596,
        "expected_system_server_pid": 3596,
        "root_available": True,
        "lmkd_kill_count": 10,
        "previous_lmkd_kill_count": 10,
        "thermal_status": "MODERATE",
        "mem_available_bytes": 4 * GiB,
        "cgroup_usage_bytes": 64 * MiB,
        "cgroup_limit_bytes": 128 * MiB,
        "sample_timestamp_s": 100.0,
        "previous_timestamp_s": 99.0,
        "now_s": 100.3,
        "sample_ttl_seconds": 2.0,
    }
    snapshot.update(over)
    return snapshot


class AdmissionTest(unittest.TestCase):
    def test_normal_smoke_admission_allowed(self):
        result = B.check_admission(admission_request())
        self.assertTrue(result["allowed"], result["reasons"])
        self.assertEqual(result["reasons"], [])
        self.assertEqual(result["budget_bytes"], 128 * MiB)

    def test_full_budget_two_gib_allowed(self):
        request = admission_request(
            budget_bytes=B.HARD_BUDGET_BYTES,
            mode="full",
            mem_available_bytes=B.HARD_BUDGET_BYTES + B.HOST_RESERVE_BYTES,
            accounted_bytes=B.HARD_BUDGET_BYTES - 16 * MiB,
            cgroup=v1_cgroup(B.HARD_BUDGET_BYTES),
        )
        self.assertTrue(B.check_admission(request)["allowed"])

    def test_budget_above_two_gib_rejected(self):
        request = admission_request(
            budget_bytes=B.HARD_BUDGET_BYTES + 1,
            mode="full",
            mem_available_bytes=B.HARD_BUDGET_BYTES + 8 * GiB,
            accounted_bytes=0,
            cgroup=v1_cgroup(B.HARD_BUDGET_BYTES + 1),
        )
        result = B.check_admission(request)
        self.assertFalse(result["allowed"])
        self.assertIn(B.R_BUDGET_TOO_LARGE, result["reasons"])

    def test_smoke_budget_over_128_mib_rejected(self):
        request = admission_request(budget_bytes=B.SMOKE_BUDGET_BYTES + 1)
        request["cgroup"] = v1_cgroup(B.SMOKE_BUDGET_BYTES + 1)
        result = B.check_admission(request)
        self.assertIn(B.R_SMOKE_BUDGET, result["reasons"])

    def test_mem_available_boundary(self):
        budget = 128 * MiB
        exact = admission_request(
            budget_bytes=budget,
            accounted_bytes=0,
            bootstrap_buffer_bytes=0,
            mem_available_bytes=budget + B.HOST_RESERVE_BYTES,
        )
        self.assertTrue(B.check_admission(exact)["allowed"])

        short = admission_request(
            budget_bytes=budget,
            accounted_bytes=0,
            bootstrap_buffer_bytes=0,
            mem_available_bytes=budget + B.HOST_RESERVE_BYTES - 1,
        )
        result = B.check_admission(short)
        self.assertIn(B.R_MEM_AVAILABLE, result["reasons"])

    def test_tmpfs_size_only_rejected(self):
        request = admission_request(cgroup={"scheme": "tmpfs_size"})
        result = B.check_admission(request)
        self.assertIn(B.R_NO_HARD_LIMIT, result["reasons"])

    def test_rss_polling_rejected(self):
        request = admission_request(cgroup={"scheme": "rss_polling"})
        self.assertIn(B.R_NO_HARD_LIMIT, B.check_admission(request)["reasons"])

    def test_missing_cgroup_rejected(self):
        request = admission_request()
        del request["cgroup"]
        self.assertIn(B.R_MISSING_METRIC, B.check_admission(request)["reasons"])

    def test_v1_missing_memsw_rejected(self):
        cgroup = v1_cgroup(128 * MiB, memsw_limit_bytes=None)
        request = admission_request(cgroup=cgroup)
        result = B.check_admission(request)
        self.assertIn(B.R_V1_NO_MEMSW, result["reasons"])

    def test_v1_readback_mismatch_rejected(self):
        cgroup = v1_cgroup(128 * MiB, memsw_readback_bytes=64 * MiB)
        result = B.check_admission(admission_request(cgroup=cgroup))
        self.assertIn(B.R_LIMIT_READBACK, result["reasons"])

    def test_root_cgroup_value_rejected(self):
        cgroup = v1_cgroup(128 * MiB, subtree=False)
        result = B.check_admission(admission_request(cgroup=cgroup))
        self.assertIn(B.R_ROOT_LIMIT, result["reasons"])

    def test_limit_must_cover_all_processes(self):
        cgroup = v1_cgroup(128 * MiB, covers_all_processes=False)
        result = B.check_admission(admission_request(cgroup=cgroup))
        self.assertIn(B.R_UNCOVERED_PROCESSES, result["reasons"])

    def test_limit_above_budget_rejected(self):
        cgroup = v1_cgroup(256 * MiB)
        result = B.check_admission(admission_request(cgroup=cgroup))
        self.assertIn(B.R_LIMIT_ABOVE_BUDGET, result["reasons"])

    def test_v1_memsw_over_budget_by_one_byte_rejected(self):
        budget = 128 * MiB
        cgroup = v1_cgroup(
            budget,
            memsw_limit_bytes=budget + 1,
            memsw_readback_bytes=budget + 1,
        )
        result = B.check_admission(admission_request(budget_bytes=budget, cgroup=cgroup))
        self.assertFalse(result["allowed"])
        self.assertIn(B.R_LIMIT_ABOVE_BUDGET, result["reasons"])

    def test_v1_one_gib_memsw_over_128_mib_budget_rejected(self):
        budget = 128 * MiB
        cgroup = v1_cgroup(
            budget,
            memsw_limit_bytes=1 * GiB,
            memsw_readback_bytes=1 * GiB,
        )
        result = B.check_admission(admission_request(budget_bytes=budget, cgroup=cgroup))
        self.assertIn(B.R_LIMIT_ABOVE_BUDGET, result["reasons"])

    def test_v1_memsw_below_memory_rejected(self):
        cgroup = v1_cgroup(128 * MiB, memsw_limit_bytes=64 * MiB, memsw_readback_bytes=64 * MiB)
        result = B.check_admission(admission_request(cgroup=cgroup))
        self.assertIn(B.R_V1_NO_MEMSW, result["reasons"])

    def test_v1_memsw_readback_mismatch_rejected(self):
        cgroup = v1_cgroup(128 * MiB, memsw_readback_bytes=128 * MiB - 1)
        result = B.check_admission(admission_request(cgroup=cgroup))
        self.assertIn(B.R_LIMIT_READBACK, result["reasons"])

    def test_full_one_gib_budget_allowed(self):
        budget = 1 * GiB
        request = admission_request(
            budget_bytes=budget,
            mode="full",
            mem_available_bytes=budget + B.HOST_RESERVE_BYTES,
            accounted_bytes=budget - 16 * MiB,
            cgroup=v1_cgroup(budget),
        )
        self.assertTrue(B.check_admission(request)["allowed"])

    def test_smoke_one_gib_budget_rejected(self):
        budget = 1 * GiB
        request = admission_request(
            budget_bytes=budget,
            mode="smoke",
            accounted_bytes=budget - 16 * MiB,
            cgroup=v1_cgroup(budget),
        )
        result = B.check_admission(request)
        self.assertIn(B.R_SMOKE_BUDGET, result["reasons"])

    def test_accounting_is_checked_against_memory_limit(self):
        budget = 128 * MiB
        cgroup = v1_cgroup(64 * MiB)
        request = admission_request(
            budget_bytes=budget,
            accounted_bytes=100 * MiB,
            bootstrap_buffer_bytes=0,
            cgroup=cgroup,
        )
        result = B.check_admission(request)
        self.assertIn(B.R_ACCOUNTING_OVER_BUDGET, result["reasons"])

    def test_accounting_exact_memory_limit_allowed(self):
        request = admission_request(
            accounted_bytes=100 * MiB,
            bootstrap_buffer_bytes=28 * MiB,
        )
        self.assertTrue(B.check_admission(request)["allowed"])
        request["bootstrap_buffer_bytes"] = 29 * MiB
        self.assertIn(
            B.R_ACCOUNTING_OVER_BUDGET,
            B.check_admission(request)["reasons"],
        )

    def test_reasons_are_deduplicated(self):
        cgroup = v1_cgroup(256 * MiB)
        result = B.check_admission(admission_request(cgroup=cgroup))
        self.assertEqual(result["reasons"].count(B.R_LIMIT_ABOVE_BUDGET), 1)

    def test_unaccounted_bootstrap_rejected(self):
        request = admission_request(bootstrap_buffer_bytes=16 * MiB, bootstrap_included=False)
        result = B.check_admission(request)
        self.assertIn(B.R_UNACCOUNTED_BOOTSTRAP, result["reasons"])

    def test_accounting_over_budget_rejected(self):
        request = admission_request(accounted_bytes=128 * MiB, bootstrap_buffer_bytes=1)
        result = B.check_admission(request)
        self.assertIn(B.R_ACCOUNTING_OVER_BUDGET, result["reasons"])

    def test_swap_unknown_rejected(self):
        for field in ("swap_accounting_included", "persistent_writeback_ruled_out"):
            request = admission_request(**{field: False})
            result = B.check_admission(request)
            self.assertIn(B.R_SWAP_UNKNOWN, result["reasons"], field)

    def test_multi_process_without_pids_controller_rejected(self):
        request = admission_request(
            cgroup_pids_available=False,
            single_process_enforced=False,
            single_process_verified=False,
        )
        result = B.check_admission(request)
        self.assertIn(B.R_NO_TASK_LIMIT, result["reasons"])

    def test_single_process_verified_allowed_without_pids(self):
        request = admission_request(
            cgroup_pids_available=False,
            single_process_enforced=True,
            single_process_verified=True,
        )
        self.assertTrue(B.check_admission(request)["allowed"])

    def test_v2_memory_max_is_not_a_substitute(self):
        cgroup = {
            "scheme": "v2_memory_max",
            "memory_limit_bytes": 128 * MiB,
            "memory_readback_bytes": 128 * MiB,
            "subtree": True,
            "covers_all_processes": True,
        }
        request = admission_request(cgroup=cgroup)
        result = B.check_admission(request)
        self.assertFalse(result["allowed"])
        self.assertIn(B.R_V2_NOT_LOCAL, result["reasons"])

    def test_v2_missing_limit_is_still_v2(self):
        cgroup = {
            "scheme": "v2_memory_max",
            "memory_limit_bytes": None,
            "memory_readback_bytes": None,
            "subtree": True,
            "covers_all_processes": True,
        }
        result = B.check_admission(admission_request(cgroup=cgroup))
        self.assertIn(B.R_V2_NOT_LOCAL, result["reasons"])

    def test_invalid_budget_rejected(self):
        for bad in (0, -1, True, "128MiB", 128.0):
            result = B.check_admission(admission_request(budget_bytes=bad))
            self.assertIn(B.R_INVALID_BUDGET, result["reasons"], repr(bad))

    def test_bytes_only_naming(self):
        # Quantity fields must be byte-named ints, never KiB/MiB floats.
        request = admission_request()
        quantities = [
            "budget_bytes",
            "mem_available_bytes",
            "accounted_bytes",
            "bootstrap_buffer_bytes",
        ]
        for key in quantities:
            self.assertIn(key, request)
            self.assertNotIsInstance(request[key], bool)
            self.assertIsInstance(request[key], int)
        for key in request:
            self.assertNotRegex(key, r"(_kb|_mb|_gb|_kib|_mib|_gib)$")


class TickTest(unittest.TestCase):
    def test_healthy_tick_continues(self):
        result = B.evaluate_tick(tick_snapshot())
        self.assertEqual(result, {"action": "CONTINUE", "reasons": []})

    def test_heartbeat_exactly_two_seconds_allowed(self):
        result = B.evaluate_tick(tick_snapshot(heartbeat_latency_seconds=2.0))
        self.assertEqual(result["action"], "CONTINUE")

    def test_heartbeat_timeout_aborts(self):
        result = B.evaluate_tick(tick_snapshot(heartbeat_latency_seconds=2.001))
        self.assertEqual(result["action"], "ABORT")
        self.assertIn(B.R_HEARTBEAT, result["reasons"])

    def test_system_server_restart_aborts(self):
        result = B.evaluate_tick(tick_snapshot(system_server_pid=4000))
        self.assertIn(B.R_PID_DRIFT, result["reasons"])

    def test_root_lost_aborts(self):
        result = B.evaluate_tick(tick_snapshot(root_available=False))
        self.assertIn(B.R_ROOT_LOST, result["reasons"])

    def test_lmkd_growth_aborts(self):
        result = B.evaluate_tick(tick_snapshot(lmkd_kill_count=11))
        self.assertIn(B.R_LMKD, result["reasons"])

    def test_thermal_threshold(self):
        self.assertEqual(
            B.evaluate_tick(tick_snapshot(thermal_status="MODERATE"))["action"],
            "CONTINUE",
        )
        for state in ("SEVERE", "CRITICAL", "EMERGENCY", "SHUTDOWN"):
            result = B.evaluate_tick(tick_snapshot(thermal_status=state))
            self.assertIn(B.R_THERMAL, result["reasons"], state)

    def test_mem_available_threshold(self):
        exact = B.evaluate_tick(
            tick_snapshot(mem_available_bytes=B.MIN_MEM_AVAILABLE_BYTES)
        )
        self.assertEqual(exact["action"], "CONTINUE")
        low = B.evaluate_tick(
            tick_snapshot(mem_available_bytes=B.MIN_MEM_AVAILABLE_BYTES - 1)
        )
        self.assertIn(B.R_MEM_LOW, low["reasons"])

    def test_cgroup_over_limit_aborts(self):
        over = B.evaluate_tick(
            tick_snapshot(cgroup_usage_bytes=128 * MiB + 1)
        )
        self.assertIn(B.R_CGROUP_OVER, over["reasons"])
        equal = B.evaluate_tick(tick_snapshot(cgroup_usage_bytes=128 * MiB))
        self.assertEqual(equal["action"], "CONTINUE")

    def test_timestamp_regression_aborts(self):
        result = B.evaluate_tick(
            tick_snapshot(sample_timestamp_s=98.0, previous_timestamp_s=99.0)
        )
        self.assertIn(B.R_TS_REGRESSION, result["reasons"])

    def test_stale_sample_aborts(self):
        result = B.evaluate_tick(tick_snapshot(now_s=103.0))
        self.assertIn(B.R_STALE, result["reasons"])

    def test_runtime_over_budget_aborts(self):
        result = B.evaluate_tick(tick_snapshot(elapsed_seconds=31.0))
        self.assertIn(B.R_RUNTIME, result["reasons"])

    def test_missing_key_aborts(self):
        snapshot = tick_snapshot()
        del snapshot["root_available"]
        result = B.evaluate_tick(snapshot)
        self.assertEqual(result["action"], "ABORT")
        self.assertIn(B.R_MISSING_METRIC, result["reasons"])

    def test_invalid_metric_aborts(self):
        result = B.evaluate_tick(tick_snapshot(heartbeat_latency_seconds=False))
        self.assertIn(B.R_INVALID_METRIC, result["reasons"])

    def test_unknown_thermal_state_aborts(self):
        for state in ("UNKNOWN", "", "banana", "  "):
            result = B.evaluate_tick(tick_snapshot(thermal_status=state))
            self.assertEqual(result["action"], "ABORT", repr(state))
            self.assertIn(B.R_THERMAL_UNKNOWN, result["reasons"], repr(state))

    def test_thermal_state_is_case_insensitive(self):
        result = B.evaluate_tick(tick_snapshot(thermal_status="none"))
        self.assertEqual(result["action"], "CONTINUE")

    def test_non_finite_metrics_abort(self):
        for field, value in (
            ("heartbeat_latency_seconds", float("nan")),
            ("heartbeat_latency_seconds", float("inf")),
            ("elapsed_seconds", float("nan")),
            ("max_runtime_seconds", float("inf")),
            ("sample_timestamp_s", float("nan")),
            ("now_s", float("inf")),
            ("sample_ttl_seconds", float("-inf")),
        ):
            result = B.evaluate_tick(tick_snapshot(**{field: value}))
            self.assertEqual(result["action"], "ABORT", field)
            self.assertIn(B.R_INVALID_METRIC, result["reasons"], field)

    def test_negative_elapsed_aborts(self):
        result = B.evaluate_tick(tick_snapshot(elapsed_seconds=-0.1))
        self.assertIn(B.R_INVALID_METRIC, result["reasons"])

    def test_counter_regression_aborts(self):
        result = B.evaluate_tick(
            tick_snapshot(lmkd_kill_count=9, previous_lmkd_kill_count=10)
        )
        self.assertEqual(result["action"], "ABORT")
        self.assertIn(B.R_COUNTER_REGRESSION, result["reasons"])

    def test_missing_ttl_uses_finite_default(self):
        snapshot = tick_snapshot()
        del snapshot["sample_ttl_seconds"]
        result = B.evaluate_tick(snapshot)
        self.assertEqual(result["action"], "CONTINUE")

    def test_now_before_previous_timestamp_aborts(self):
        result = B.evaluate_tick(
            tick_snapshot(sample_timestamp_s=99.0, now_s=98.0)
        )
        self.assertIn(B.R_TS_REGRESSION, result["reasons"])

    def test_every_required_metric_is_enforced(self):
        for key in B._TICK_REQUIRED:
            snapshot = tick_snapshot()
            del snapshot[key]
            result = B.evaluate_tick(snapshot)
            self.assertEqual(result["action"], "ABORT", key)
            self.assertIn(B.R_MISSING_METRIC, result["reasons"], key)

    def test_multiple_reasons_reported_deterministically(self):
        result = B.evaluate_tick(
            tick_snapshot(
                heartbeat_latency_seconds=5.0,
                system_server_pid=1,
                root_available=False,
            )
        )
        self.assertEqual(result["action"], "ABORT")
        self.assertEqual(
            result["reasons"], [B.R_HEARTBEAT, B.R_PID_DRIFT, B.R_ROOT_LOST]
        )


if __name__ == "__main__":
    unittest.main()
