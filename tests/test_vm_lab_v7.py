"""Unit tests for ADR-001-V7a CodeSign + XPM + F2FS /data harness (pure offline, 0 VM runs)."""
from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from tools.vm_lab import v7


class TestV7aHarness(unittest.TestCase):
    def test_cs_selftest_fixture_geometry(self) -> None:
        fix = v7.build_cs_selftest_fixtures()
        self.assertEqual(len(fix["test_good.bin"]), 4096)
        self.assertEqual(len(fix["test_good.digest"]), 32)
        self.assertEqual(len(fix["test_cs.bin"]), 12288)
        self.assertEqual(len(fix["test_cs.root"]), 32)
        self.assertGreater(len(fix["test_ca.der"]), 200)
        self.assertGreater(len(fix["test_good.sig"]), 100)
        self.assertGreater(len(fix["test_wrong.sig"]), 100)
        self.assertGreater(len(fix["test_cs.sig"]), 100)
        self.assertNotEqual(fix["test_good.sig"], fix["test_wrong.sig"])

    def test_analyze_selftest_log_accepts_positive_and_rejects_negative(self) -> None:
        kmeta = {"image_sha256": "a" * 64, "config_sha256": "b" * 64}
        run_json = {
            "started": True,
            "storage_devices": 0,
            "network_devices": 0,
            "usb_controllers": 0,
            "kernel_sha256": "a" * 64,
            "config_sha256": "b" * 64,
            "timed_out": False,
        }
        good_log = "\n".join([
            "ADR001V7_CS_SELFTEST_BEGIN",
            "ADR001V7_CS_SELFTEST_ENV f2fs_magic=0xf2f52010 dev_code_sign=1 dev_xpm=1 "
            "dsmm_dev_false=1 require_signatures=1 ring_id=0x1234 add_key_rc=555 restrict_rc=0",
            "ADR001V7_CS_SELFTEST_RESULTS neg_unsigned=-74 neg_wrong_key=-129 "
            "neg_tampered_sig=-129 neg_tampered_data=-129 pos_verity=0 pos_measure=0 "
            "digest_match=1 read_ok=1 pos_codesign=0 cs_read_ok=1 neg_cs_bad_sig=-129 neg_cs_bad_root=-129",
            "ADR001V7_CS_SELFTEST_DONE",
        ])
        res = v7.analyze_selftest_log(good_log, run_json, kmeta)
        self.assertTrue(res["passed"], f"unexpected failures: {[k for k, v in res['checks'].items() if not v]}")
        self.assertEqual(res["pass_count"], res["total_checks"])

        # Negative check: accepting an unsigned file or returning ENOTTY (-25) MUST FAIL!
        bad_unsigned = good_log.replace("neg_unsigned=-74", "neg_unsigned=0")
        res_bad1 = v7.analyze_selftest_log(bad_unsigned, run_json, kmeta)
        self.assertFalse(res_bad1["passed"])
        self.assertFalse(res_bad1["checks"]["neg_unsigned_rejected"])

        enotty_log = good_log.replace("neg_cs_bad_sig=-129", "neg_cs_bad_sig=-25")
        res_bad2 = v7.analyze_selftest_log(enotty_log, run_json, kmeta)
        self.assertFalse(res_bad2["passed"])
        self.assertFalse(res_bad2["checks"]["neg_codesign_bad_sig_rejected"])

        # Negative check: developer mode enabled MUST FAIL!
        dev_log = good_log.replace("dsmm_dev_false=1", "dsmm_dev_false=0")
        res_bad3 = v7.analyze_selftest_log(dev_log, run_json, kmeta)
        self.assertFalse(res_bad3["passed"])
        self.assertFalse(res_bad3["checks"]["dsmm_release_mode_false"])

    def test_hilog_analyzer_counts_codesign_and_sceneboard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "hilog.000.txt"
            p.write_text(
                "EnableCodeSignForFile ioctl failed errno: 25 Not a typewriter\n"
                "com.huawei.hmos.animatronix RollBack\n"
                "SceneBoard CheckDependency failed\n"
                "ProcessMainBundleInstallFailed\n"
                "HksTeeModuleInit failed\n"
                "bootevent.account.ready timeout 105\n",
                encoding="utf-8",
            )
            stats = v7.analyze_v7a_hilog(Path(td))
            self.assertEqual(stats["enotty_codesign"], 1)
            self.assertEqual(stats["animatronix_rollback"], 1)
            self.assertEqual(stats["sceneboard_dep_fail"], 1)
            self.assertEqual(stats["main_bundle_install_failed"], 1)
            self.assertEqual(stats["huks_tee_init_fail"], 1)
            self.assertEqual(stats["account_ready_timeout"], 1)

    def test_cpio_newc_roundtrip_structure(self) -> None:
        blob = v7._cpio_newc([("init", 0o100755, b"ELF"), ("dev", 0o040755, b"")])
        self.assertTrue(blob.startswith(b"070701"))
        self.assertIn(b"TRAILER!!!", blob)
        self.assertEqual(len(blob) % 4, 0)

    def test_selftest_runner_source_isolation(self) -> None:
        txt = v7.RUNNER_V7_SELFTEST_SRC.read_text(encoding="utf-8")
        self.assertIn("buildvariant=user developer_mode=0", txt)
        self.assertIn("c.storageDevices.count != 0", txt)
        self.assertIn("c.networkDevices.count != 0", txt)
        self.assertIn("c.usbControllers.count != 0", txt)
        self.assertNotIn("/Users/", txt)

    def test_fault_module_classification_critical_vs_optional(self) -> None:
        self.assertEqual(
            v7._fault_module_from_filename("cppcrash-anti_fraud_service-6668-20261217020751003.log"),
            "anti_fraud_service",
        )
        self.assertFalse(v7._is_critical_module("anti_fraud_service"))
        self.assertTrue(v7._is_critical_module("render_service"))
        self.assertTrue(v7._is_critical_module("com.ohos.sceneboard"))
        self.assertTrue(v7._is_critical_module("foundation"))
        self.assertTrue(v7._is_critical_module("appspawn"))
        self.assertTrue(v7._is_critical_module("com.huawei.hmos.hwstartupguide"))


if __name__ == "__main__":
    unittest.main()
