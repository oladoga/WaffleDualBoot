"""Unit tests for ADR-001-V11 Commercial Attestation & AppGallery Cloud-Chain Verification
(LAB_ONLY_NOT_DEVICE_EVIDENCE).

Verifies V11 source invariants, strict isolation boundaries, zero forged Huawei CBG
Root CA credentials, sanitization helpers, and archived report/artifact schemas.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from tools.vm_lab import v11

REPO = Path(__file__).resolve().parents[1]
V11_PY = REPO / "tools/vm_lab/v11.py"
V11_INIT = REPO / "tools/vm_lab/v11_init.c"
V11_BUILD = REPO / "tools/vm_lab/build_v11_huks.sh"
V11_HUKS = REPO / "tools/vm_lab/hal_v11/huks_v11_optee_bridge.c"
V11_TEEC = REPO / "tools/vm_lab/hal_v11/teec_vendor_v11.c"
V11_DCM_EMU = REPO / "tools/vm_lab/hal_v11/dcm_sdk_v11_emu.c"
V11_DCM_MAP = REPO / "tools/vm_lab/hal_v11/libdcm_sdk_v11.map"
V11_RESULT = REPO / "artifacts/adr001-v11/result.json"
V11_DOC = REPO / "research/vm-port/ADR-001-V11-APPGALLERY-COMPAT-RESEARCH.md"


class TestAdr001V11AppGalleryCompatResearch(unittest.TestCase):
    def test_v11_sources_present(self) -> None:
        for p in (V11_PY, V11_INIT, V11_BUILD, V11_HUKS, V11_TEEC, V11_DCM_EMU, V11_DCM_MAP):
            self.assertTrue(p.is_file(), f"Missing V11 source file: {p}")

    def test_v11_huks_bridge_enables_stage1_optee_measured_attestation_without_forging(self) -> None:
        txt = V11_HUKS.read_text(encoding="utf-8")
        self.assertIn("HksCoreAttestKey_Upstream", txt)
        self.assertIn("HKS_TAG_ATTESTATION_CERT_TYPE", txt)
        self.assertIn('"SHA256"', txt)
        self.assertIn("HOA_V11_OPTEE_ATTEST", txt)
        self.assertNotIn("| O_APPEND", txt)
        self.assertNotIn("Huawei CBG Root CA", txt.split("STRICT HONESTY INVARIANT")[0])

    def test_v11_teec_vendor_probes_real_optee_first_and_separates_strict_vs_cloud_probe(self) -> None:
        txt = V11_TEEC.read_text(encoding="utf-8")
        self.assertIn("HOA_V11_DCM_CLOUD_PROBE", txt)
        self.assertIn("OPEN_UUID", txt)
        self.assertIn("0x50002711", txt)
        self.assertIn("SHA256", txt)
        self.assertIn("TEEC_InitializeContext", txt)
        self.assertIn("TEEC_OpenSession", txt)
        self.assertIn("TEEC_InvokeCommand", txt)

    def test_v11_dcm_sdk_emu_async_callback_and_exports(self) -> None:
        c_txt = V11_DCM_EMU.read_text(encoding="utf-8")
        m_txt = V11_DCM_MAP.read_text(encoding="utf-8")
        self.assertIn("AsyncCallbackWorker", c_txt)
        self.assertIn("pthread_create", c_txt)
        self.assertIn("UnpackCertChain", c_txt)
        for sym in ("DcmAnonymousAttestKey", "DcmLocalAnonymousAttestKey", "DcmInitCertChain"):
            self.assertIn(sym, c_txt)
            self.assertIn(sym, m_txt)

    def test_v11_init_has_optional_mode_c_ro_bind_and_preserves_v10_relay(self) -> None:
        txt = V11_INIT.read_text(encoding="utf-8")
        self.assertIn("ADR001V11_INIT_ATTEST", txt)
        self.assertIn("ADR001V11_HUKS_TRACE", txt)
        self.assertIn("/newroot/system/lib64/libdevice_cert_mgr_sdk.z.so", txt)
        self.assertIn("MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV", txt)
        self.assertIn('#include "v10_tee_relay.h"', txt)

    def test_v11_sanitize_log_line_scrubs_secrets_and_paths(self) -> None:
        dirty = (
            "err at /Users/alice/secret token=abcdef1234567890 "
            "ctx=u:r:huks_service:s0 jwt=eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk "
            "ip=192.168.1.42 mail=test@example.com"
        )
        clean = v11.sanitize_log_line(dirty)
        self.assertNotIn("/Users/", clean)
        self.assertNotIn("abcdef1234567890", clean)
        self.assertNotIn("u:r:", clean)
        self.assertNotIn("eyJhbGci", clean)
        self.assertNotIn("192.168.1.42", clean)
        self.assertNotIn("test@example.com", clean)

    def test_v11_result_json_sanitized_and_complete(self) -> None:
        if not V11_RESULT.is_file():
            self.skipTest("artifacts/adr001-v11/result.json not yet generated")
        raw = V11_RESULT.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"u:(r|object_r):")
        self.assertNotIn("hoa.seed=", raw)
        self.assertNotIn("eyJhbGci", raw)

        data = json.loads(raw)
        self.assertEqual(data["schema"], "hoa.adr001.v11.appgallery_attest_cloud_probe.v1")
        self.assertEqual(data["evidence_scope"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertEqual(sorted(data["modes_executed"]), ["cloud_probe", "emulator_tsms_probe", "strict"])
        self.assertTrue(data["six_layer_separation"]["layer1_local_huks_stage1_attest_fixed"])
        self.assertTrue(data["six_layer_separation"]["layer6_zero_forged_huawei_root_ca"])

        for mode in ("strict", "cloud_probe", "emulator_tsms_probe"):
            checks = data["modes"][mode]["checks"]
            for inv in (
                "optee_sw_uart_4_4_0",
                "optee_sw_sel0_ta_created",
                "ro_disks_pre_post_sha256_unchanged",
                "selinux_enforcing_1",
                "zero_v11_selinux_avcs",
                "v11_ro_mounts_exact",
                "v11_huks_stage1_attest_succeeded",
                "zero_forged_huawei_attestation",
            ):
                self.assertTrue(checks.get(inv), f"Mode {mode} check failed: {inv}")

    def test_v11_report_sanitized_and_contains_required_sections(self) -> None:
        if not V11_DOC.is_file():
            self.skipTest("ADR-001-V11 report not yet generated")
        raw = V11_DOC.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"u:(r|object_r):")
        self.assertNotIn("hoa.seed=", raw)
        for req in (
            "LAB_ONLY_NOT_DEVICE_EVIDENCE",
            "oosexgang/hakios-xnu-kernel",
            "sapd",
            "OneiOS",
            "ios-redfin",
            "emulator_anon_cert",
            "clouddevelopproxy.debugToken",
            "SM8475",
            "ca-drcn.platform.dbankcloud.cn",
            "tsms-drcn.security.dbankcloud.cn",
        ):
            self.assertIn(req, raw, f"ADR-001-V11 report missing required topic: {req}")


if __name__ == "__main__":
    unittest.main()
