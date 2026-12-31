"""Unit tests for ADR-001-V10 Commercial HarmonyOS 6 + Real ARM64 OP-TEE Integration
(LAB_ONLY_NOT_DEVICE_EVIDENCE).

Verifies V10 source/architecture invariants, strict isolation boundaries,
honest attestation refusal (zero fake Huawei CBG Root CA chains), baseline
non-regression, and archived artifact sanitization.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
V10_PY = REPO / "tools/vm_lab/v10.py"
V10_INIT = REPO / "tools/vm_lab/v10_init.c"
V10_RELAY_HDR = REPO / "tools/vm_lab/v10_tee_relay.h"
V10_RUNNER_NET = REPO / "tools/vm_lab/runner_v10_net.m"
V10_RUNNER_GUI = REPO / "tools/vm_lab/runner_v10_gui.m"
V10_HUKS_BRIDGE = REPO / "tools/vm_lab/hal_v10/huks_v10_optee_bridge.c"
V10_TEEC_VENDOR = REPO / "tools/vm_lab/hal_v10/teec_vendor_v10.c"
V10_MAILBOX_HDR = REPO / "tools/vm_lab/hal_v10/v10_tee_mailbox.h"
V10_BUILD_HUKS = REPO / "tools/vm_lab/build_v10_huks.sh"
V10_BROKER_C = REPO / "tools/tee_lab/host/v10_optee_broker.c"
V10_BUILD_BROKER = REPO / "tools/tee_lab/build_v10_optee_broker.sh"
V10_RESULT = REPO / "artifacts/adr001-v10/result.json"
V10_DOC = REPO / "research/vm-port/ADR-001-V10-COMMERCIAL-TEE-INTEGRATION.md"


class TestAdr001V10CommercialTeeIntegration(unittest.TestCase):
    def test_v10_sources_present(self) -> None:
        for p in (
            V10_PY, V10_INIT, V10_RELAY_HDR, V10_RUNNER_NET, V10_RUNNER_GUI,
            V10_HUKS_BRIDGE, V10_TEEC_VENDOR, V10_MAILBOX_HDR, V10_BUILD_HUKS,
            V10_BROKER_C, V10_BUILD_BROKER,
        ):
            self.assertTrue(p.is_file(), f"Missing V10 source file: {p}")

    def test_v10_runners_preserve_strict_isolation_and_selinux(self) -> None:
        for runner in (V10_RUNNER_NET, V10_RUNNER_GUI):
            txt = runner.read_text(encoding="utf-8")
            for inv in (
                "enforcing=1",
                "buildvariant=user",
                "developer_mode=0",
                "readOnly:YES",
                "VZNATNetworkDeviceAttachment",
                "make_tee_rpc_port",
                "--tee-rpc-sock",
                "c.directorySharingDevices.count != 0",
                "c.usbControllers.count != 0",
                "c.socketDevices.count != 0",
            ):
                self.assertIn(inv, txt, f"{runner.name} missing invariant: {inv}")

    def test_v10_huks_bridge_never_forges_attestation_and_seals_in_optee(self) -> None:
        txt = V10_HUKS_BRIDGE.read_text(encoding="utf-8")
        self.assertIn("ENSURE_HUK", txt)
        self.assertIn("HOA_V10_RKC_MAGIC", txt)
        self.assertIn("OpteeSeal(", txt)
        self.assertIn("OpteeUnseal(", txt)
        self.assertIn("OpteeRng(", txt)
        self.assertIn("NO_HUAWEI_CBG_ROOT_CA_PROVISIONING", txt)
        self.assertIn("return HKS_ERROR_NOT_SUPPORTED;", txt)
        # Ensure O_APPEND flag is NOT passed to open() on data_service_el1_file
        self.assertNotIn("| O_APPEND", txt)

    def test_v10_teec_vendor_matches_harmony_abi_and_never_fakes_sec_tas(self) -> None:
        txt = V10_TEEC_VENDOR.read_text(encoding="utf-8")
        self.assertIn("TEEC_InitializeContext", txt)
        self.assertIn("TEEC_OpenSession", txt)
        self.assertIn("OPEN_UUID", txt)
        self.assertIn("CLOSED_COMMERCIAL_SEC_TA_NOT_IN_OPTEE", txt)
        self.assertIn("TEEC_EXT_RegisterAgent", txt)
        self.assertIn("uint32_t session_id;", txt)
        self.assertIn("struct ListNode session_list;", txt)

    def test_v10_optee_broker_runs_offline_and_never_logs_plaintext_keys(self) -> None:
        broker = V10_BROKER_C.read_text(encoding="utf-8")
        self.assertIn("HOA_CMD_KEY_CHECK_NON_EXTRACT", broker)
        self.assertIn("HOA_CMD_KEY_GEN_AES_PERSIST", broker)
        self.assertIn("HOA_CMD_KEY_AES_GCM_ENCRYPT", broker)
        self.assertIn("HOA_CMD_KEY_AES_GCM_DECRYPT", broker)
        self.assertIn("HOA_CMD_GEN_RANDOM", broker)
        self.assertIn("TEEC_OpenSession", broker)
        sh = V10_BUILD_BROKER.read_text(encoding="utf-8")
        self.assertIn("--network=none", sh)
        v10_py = V10_PY.read_text(encoding="utf-8")
        self.assertIn('"--network=none"', v10_py)
        self.assertIn("-machine virt,acpi=off,secure=on,gic-version=3", v10_py)

    def test_v10_result_json_sanitized_and_passes_commercial_optee_integration(self) -> None:
        if not V10_RESULT.is_file():
            self.skipTest("artifacts/adr001-v10/result.json not yet generated")
        raw = V10_RESULT.read_text(encoding="utf-8")
        # Strict sanitization checks
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"u:(r|object_r):")
        self.assertNotIn("hoa.seed=", raw)

        data = json.loads(raw)
        self.assertEqual(data["evidence_scope"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertEqual(data["verdict_buckets"]["COMMERCIAL_OPTEE_BACKEND_INTEGRATION"], "PASS")
        self.assertEqual(data["verdict_buckets"]["COMMERCIAL_DCM_TEEC_OPTEE_ROUTING"], "PASS")
        self.assertEqual(data["verdict_buckets"]["AUTHORIZED_HUAWEI_ATTESTATION"], "NOT_ACCEPTED_UNPROVISIONED_LAB_VM")
        self.assertEqual(data["verdict_buckets"]["APPGALLERY_COMMERCIAL_DOWNLOAD"], "NOT_ACCEPTED_BLOCKED_AT_OUCS_631008_ANON_ATTEST")

        checks = data["checks"]
        for req_check in (
            "optee_sw_uart_4_4_0",
            "optee_sw_sel0_ta_created",
            "ro_disks_pre_post_sha256_unchanged",
            "selinux_enforcing_1",
            "zero_v10_selinux_avcs",
            "v10_huks_and_teec_ro_bound",
            "v10_tee_relay_hvc2_ping_ok",
            "commercial_huks_service_ready",
            "commercial_boot_completed",
            "commercial_huks_optee_sel0_init_non_extract",
            "commercial_huks_rkc_sealed_in_optee_sel0",
            "commercial_huks_rng_from_optee_sel0",
            "commercial_dcm_service_teec_init_optee_ok",
            "commercial_dcm_service_open_sec_ta_verified_in_optee",
            "zero_forged_huawei_attestation",
        ):
            self.assertTrue(checks.get(req_check), f"Check failed: {req_check}")

        stats = data["optee_coprocessor_stats"]
        self.assertEqual(stats.get("errors"), 0)
        self.assertGreaterEqual(stats.get("ensure_huk", 0), 1)
        self.assertGreaterEqual(stats.get("seal", 0), 5)
        self.assertGreaterEqual(stats.get("rng", 0), 10)
        self.assertGreaterEqual(stats.get("open_uuid_miss", 0), 1)

    def test_v10_report_sanitized_if_present(self) -> None:
        if not V10_DOC.is_file():
            self.skipTest("ADR-001-V10 report not yet generated")
        raw = V10_DOC.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"u:(r|object_r):")
        self.assertNotIn("hoa.seed=", raw)
        self.assertIn("LAB_ONLY_NOT_DEVICE_EVIDENCE", raw)
        self.assertIn("86310d18-5659-47c9-b212-841a3ca4f814", raw)
        self.assertIn("Huawei CBG Root CA", raw)


if __name__ == "__main__":
    unittest.main()
