"""Unit tests for ADR-001-V12 Persistent F2FS Cold-Reload fs-verity/CodeSign Fix
& Real Commercial HarmonyOS App Runtime Verification (LAB_ONLY_NOT_DEVICE_EVIDENCE).
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from tools.vm_lab import v12

REPO = Path(__file__).resolve().parents[1]
V12_KBUILD = REPO / "tools/vm_lab/build_v12_kernel.sh"
V12_SELFTEST_C = REPO / "tools/vm_lab/v12_cs_selftest.c"
V12_INIT_C = REPO / "tools/vm_lab/v12_init.c"
V12_RUNNER_M = REPO / "tools/vm_lab/runner_v12_net.m"
V12_PY = REPO / "tools/vm_lab/v12.py"
V12_SELFTEST_JSON = REPO / "artifacts/adr001-v12/selftest.json"
V12_RESULT_JSON = REPO / "artifacts/adr001-v12/result.json"
V12_HAP_AUDIT_JSON = REPO / "artifacts/adr001-v12/hap_audit.json"
V12_DOC = REPO / "research/vm-port/ADR-001-V12-REAL-APPS-PERSIST-F2FS.md"


class TestAdr001V12RealAppsAndPersistF2fs(unittest.TestCase):
    def test_v12_sources_present(self) -> None:
        for p in (V12_KBUILD, V12_SELFTEST_C, V12_INIT_C, V12_RUNNER_M, V12_PY):
            self.assertTrue(p.is_file(), f"Missing V12 source: {p}")

    def test_v12_kernel_patch_preserves_codesign_and_reserved2_checks(self) -> None:
        txt = V12_KBUILD.read_text(encoding="utf-8")
        self.assertIn("-erofs-v12", txt)
        self.assertIn("CONST_CAST_CODE_SIGN_DESC(desc)", txt)
        self.assertIn("cs_desc->__reserved2", txt)
        self.assertIn("Reserved bits set in code sign descriptor", txt)
        self.assertIn("code_sign_check_descriptor_hook(inode, desc)", txt)
        self.assertIn("CONFIG_SECURITY_CODE_SIGN=y", txt)
        self.assertIn("CONFIG_SECURITY_XPM=y", txt)
        self.assertIn("CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y", txt)

    def test_v12_runner_preserves_isolation_and_v12_kernel_pin(self) -> None:
        txt = V12_RUNNER_M.read_text(encoding="utf-8")
        self.assertIn("605a19fa8afd677e6e5f656914126509f7fdfa232ea411b0bb4099b4b0d49481", txt)
        self.assertIn("876e8a684a2991b4b5831c2559517b12b65e83a50905136e2f6a40bde441d76f", txt)
        for inv in ("enforcing=1", "buildvariant=user", "developer_mode=0", "readOnly:YES", "c.usbControllers.count != 0"):
            self.assertIn(inv, txt)

    def test_v12_selftest_source_covers_cold_reload_positive_and_negative(self) -> None:
        txt = V12_SELFTEST_C.read_text(encoding="utf-8")
        for sym in (
            "FS_IOC_ENABLE_CODE_SIGN",
            "__NR_umount2",
            "LOOP_CLR_FD",
            "tamper_f2fs_backing",
            "cold_cs_open_rc",
            "cold_neg_dirty_res_rc",
            "cold_neg_bad_data_read_rc",
        ):
            self.assertIn(sym, txt)

    def test_v12_sanitize_text_scrubs_secrets_and_paths(self) -> None:
        dirty = "path=/Users/bob/f seed=hoa.seed=deadbeef ctx=u:r:bms:s0 ip=192.168.10.5"
        clean = v12.sanitize_text(dirty)
        self.assertNotIn("/Users/", clean)
        self.assertNotIn("deadbeef", clean)
        self.assertNotIn("u:r:", clean)
        self.assertNotIn("192.168.10.5", clean)

    def test_v12_selftest_artifact_19_of_19_passed(self) -> None:
        if not V12_SELFTEST_JSON.is_file():
            self.skipTest("artifacts/adr001-v12/selftest.json not yet generated")
        raw = V12_SELFTEST_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"u:(r|object_r):")
        data = json.loads(raw)
        self.assertEqual(data["evidence_scope"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertTrue(data["passed"])
        self.assertEqual(data["pass_count"], 19)
        self.assertEqual(data["total_checks"], 19)
        self.assertEqual(data["cold_reload"]["cold_cs_open_rc"], "0")
        self.assertEqual(data["cold_reload"]["cold_neg_dirty_res_rc"], "-22")
        self.assertEqual(data["cold_reload"]["cold_neg_bad_data_read_rc"], "-5")

    def test_v12_result_artifact_sanitized_and_cold_boot_verified(self) -> None:
        if not V12_RESULT_JSON.is_file():
            self.skipTest("artifacts/adr001-v12/result.json not yet generated")
        raw = V12_RESULT_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"u:(r|object_r):")
        self.assertNotIn("hoa.seed=", raw)
        data = json.loads(raw)
        self.assertEqual(data["schema"], "hoa.adr001.v12.persistent_f2fs_and_real_apps.v1")
        self.assertEqual(data["evidence_scope"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        b2 = data["boot2_cold_reboot_persist"]
        self.assertEqual(b2["persisted_boot"], 1)
        self.assertEqual(b2["persist_marker_existed"], 1)
        self.assertEqual(b2["fsverity_metrics"]["reserved_bits_descriptor_hits"], 0)
        self.assertEqual(b2["fsverity_metrics"]["fsverity_error_count"], 0)
        self.assertTrue(b2["checks"]["ro_disks_pre_post_sha256_unchanged"])
        self.assertTrue(b2["checks"]["selinux_enforcing_1"])
        self.assertTrue(b2["apps"]["appgallery_live"])
        self.assertEqual(b2["apps"]["target_app_cppcrashes"], [])
        b3 = data["boot3_cold_reboot_browser"]
        self.assertEqual(b3["persisted_boot"], 1)
        self.assertEqual(b3["persist_marker_existed"], 1)
        self.assertEqual(b3["fsverity_metrics"]["reserved_bits_descriptor_hits"], 0)
        self.assertEqual(b3["fsverity_metrics"]["fsverity_error_count"], 0)
        self.assertTrue(b3["apps"]["huawei_browser_live"])
        self.assertTrue(b3["apps"]["arkweb_child_live"])
        self.assertTrue(b3["apps"]["music_live"])
        self.assertEqual(b3["apps"]["target_app_cppcrashes"], [])
        self.assertEqual(data["verdict_buckets"]["PERSISTENT_F2FS_FSVERITY_CODESIGN_COLD_RELOAD"], "PASS")
        self.assertEqual(data["verdict_buckets"]["REAL_COMMERCIAL_APPS_RUNTIME_AND_REBOOT_PERSISTENCE"], "PASS")
        self.assertEqual(data["verdict_buckets"]["APPGALLERY_COMMERCIAL_DOWNLOAD"], "NOT_ACCEPTED_UNCHANGED_FROM_V11_CLOUD_TSMS_403")

    def test_v12_hap_audit_artifact_sanitized_and_complete(self) -> None:
        self.assertTrue(V12_HAP_AUDIT_JSON.is_file(), "Missing hap_audit.json")
        raw = V12_HAP_AUDIT_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"u:(r|object_r):")
        data = json.loads(raw)
        self.assertEqual(data["evidence_scope"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertGreaterEqual(data["audited_count"], 15)
        files = {h["file"] for h in data["haps"]}
        self.assertIn("Browser/HuaweiBrowser.hap", files)
        self.assertIn("Music/Music.hap", files)
        self.assertIn("soc-search-1.0.25-signed.hap", files)

    def test_v12_report_sanitized_and_complete(self) -> None:
        if not V12_DOC.is_file():
            self.skipTest("ADR-001-V12 report not yet written")
        raw = V12_DOC.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"u:(r|object_r):")
        for req in (
            "LAB_ONLY_NOT_DEVICE_EVIDENCE",
            "validate_fsverity_descriptor",
            "6.6.101-erofs-v12",
            "HuaweiBrowser.hap",
            "soc-search",
        ):
            self.assertIn(req, raw, f"Missing {req} in V12 report")


if __name__ == "__main__":
    unittest.main()
