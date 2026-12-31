"""Unit tests for OnePlus 12 (SM8650 / waffle) Unattended Remote-Debug &
Self-Recovery Bring-Up Stack (ADR-002 Phase 1, LAB_ONLY_NOT_DEVICE_EVIDENCE).
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DEBUG_DIR = REPO / "tools/sm8650_port/debug"
if str(DEBUG_DIR) not in sys.path:
    sys.path.insert(0, str(DEBUG_DIR))

import pack_waffle_bootimg as packer  # noqa: E402
import remote_ctrl as rc  # noqa: E402

SELFTEST_JSON = REPO / "artifacts/adr002-sm8650/remote_debug_selftest.json"
FULL_KERNEL_JSON = REPO / "artifacts/adr002-sm8650/full_kernel_build.json"
DEVICE_RECON_JSON = REPO / "artifacts/adr002-sm8650/device_p2_0_recon.json"
DEVICE_GKI_CFI_JSON = REPO / "artifacts/adr002-sm8650/device_gki_cfi_build.json"
DEVICE_157_GKI_CFI_JSON = REPO / "artifacts/adr002-sm8650/device_157_gki_cfi_build.json"
DEVICE_157_ALL977_JSON = REPO / "artifacts/adr002-sm8650/device_157_all977_ota_gate.json"
DEVICE_P2_2A_JSON = REPO / "artifacts/adr002-sm8650/device_p2_2a_boot_result.json"
DEVICE_P2_2B_ATTEMPT1_JSON = REPO / "artifacts/adr002-sm8650/device_p2_2b_attempt1_result.json"
DEVICE_P2_2B_LIVE_PASS_JSON = REPO / "artifacts/adr002-sm8650/device_p2_2b_live_pass.json"
ONIRO_WAFFLE_P3_JSON = REPO / "artifacts/adr002-sm8650/oniro_waffle_p3_build.json"
ONIRO_WAFFLE_ROOTFS_JSON = REPO / "artifacts/adr002-sm8650/oniro_waffle_rootfs_build.json"
DEVICE_P2_3_ONIRO_FIRST_BOOT_JSON = REPO / "artifacts/adr002-sm8650/device_p2_3_oniro_first_boot.json"


class TestSm8650RemoteDebugStack(unittest.TestCase):
    def test_all_remote_debug_sources_present_and_sanitized(self) -> None:
        files = [
            DEBUG_DIR / "hoa_rebootbl.c",
            DEBUG_DIR / "hoa_watchdog.c",
            DEBUG_DIR / "hoa_debugd.c",
            DEBUG_DIR / "hoa_dynparts.c",
            DEBUG_DIR / "hoa_touch_bridge.c",
            DEBUG_DIR / "init-waffle-chainload.sh",
            DEBUG_DIR / "remote_ctrl.py",
            DEBUG_DIR / "pack_waffle_bootimg.py",
            DEBUG_DIR / "build_debug_ramdisk.py",
        ]
        for p in files:
            self.assertTrue(p.is_file(), f"Missing debug source: {p}")
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("/" + "Users/", txt)
            self.assertNotRegex(txt, r"\bu:(?:r|object_r):")

    def test_chainload_init_enforces_unattended_safety_invariants(self) -> None:
        txt = (DEBUG_DIR / "init-waffle-chainload.sh").read_text(encoding="utf-8")
        for req in (
            "echo 5 > /proc/sys/kernel/panic",
            "/dev/pmsg0",
            "/bin/hoa_watchdog",
            "/bin/hoa_debugd",
            "/bin/hoa_dynparts",
            "oplus_bsp_dfr_pmic_watchdog",
            "oplus_bsp_dfr_init_watchdog",
            "a600000.dwc3",
            "acm.gs0",
            "ecm.usb0",
            "qcom-reboot-reason",
            "debug_only",
            "/root/android/vendor/firmware_mnt",
            "/root/android/vendor/dsp",
            "/root/android/vendor/bt_firmware",
            "/root/vendor/lib64/hw",
            "/root/vendor/lib64/egl",
        ):
            self.assertIn(req, txt, f"Missing safety/HW invariant in init-waffle-chainload.sh: {req}")

    def test_remote_ctrl_framed_parser_and_safety_refusals(self) -> None:
        sample = "===HOA_BEGIN cmd=PING===\nPONG uptime_ms=123\n===HOA_END cmd=PING rc=0===\n"
        parsed = rc.parse_framed_response(sample, "PING")
        self.assertEqual(parsed["cmd"], "PING")
        self.assertEqual(parsed["rc"], 0)
        self.assertIn("PONG", parsed["body"])

        with self.assertRaises(rc.RemoteDebugError):
            rc.parse_framed_response(sample, "STATUS")

        # Hard safety refusal on any persistent fastboot verb
        for verb in ("flash", "erase", "format", "oem", "flashing", "set_active", "update"):
            with self.assertRaises(rc.RemoteDebugError):
                rc.assert_safe_fastboot_argv(["fastboot", verb, "boot", "x.img"])

        # RAM-only fastboot boot is allowed by validator
        rc.assert_safe_fastboot_argv(["fastboot", "boot", "x.img"])

        # Remote reboot command via CLI must refuse without --allow-device-control
        self.assertEqual(rc.main(["cmd", "REBOOT_BOOTLOADER"]), 2)
        self.assertEqual(rc.main(["cmd", "SYSRQ", "b"]), 2)

    def test_pack_boot_v4_roundtrip_and_timer_enforcement(self) -> None:
        cmd = packer.build_safe_cmdline(mode="debug_only", bringup_timer=180, watchdog_target="android")
        self.assertIn("hoa.bringup_timer=180", cmd)
        self.assertIn("panic=5", cmd)

        with self.assertRaises(ValueError):
            packer.build_safe_cmdline(mode="debug_only", bringup_timer=0)
        with self.assertRaises(ValueError):
            packer.pack_boot_v4_bytes(b"KERN", b"RD", "ohos.boot.hardware=waffle")

        img = packer.pack_boot_v4_bytes(b"FAKE_ARM64_KERNEL" * 64, b"FAKE_RD" * 32, cmd)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "test_v4.img"
            p.write_bytes(img)
            info = rc.inspect_boot_image_safety(p)
            self.assertEqual(info["header_version"], 4)
            self.assertTrue(info["has_bringup_timer"])
            self.assertEqual(info["bringup_timer_s"], 180)
            self.assertIn("hoa.mode=debug_only", info["cmdline"])
            # CLI dry-run succeeds cleanly without touching fastboot
            self.assertEqual(rc.main(["safe-boot", "--dry-run", str(p)]), 0)
            # Without --allow-device-control and without --dry-run -> refuses with rc=2
            self.assertEqual(rc.main(["safe-boot", str(p)]), 2)

            # Stale AVB footer must be hard-refused even in --dry-run (Pitfall #5)
            p_avb = Path(td) / "stale_avb.img"
            p_avb.write_bytes(img + b"\x00" * 4000 + b"AVBf" + b"\x00" * 92)
            self.assertEqual(rc.main(["safe-boot", "--dry-run", str(p_avb)]), 2)

            # kernel_only mode (ramdisk_size=0, clean no-AVB v4, panic=5)
            cmd_ko = packer.build_safe_cmdline(mode="kernel_only")
            self.assertIn("panic=5", cmd_ko)
            self.assertNotIn("rdinit=", cmd_ko)
            img_ko = packer.pack_boot_v4_bytes(b"FAKE_ARM64_KERNEL" * 64, b"", cmd_ko)
            p_ko = Path(td) / "kernel_only_v4.img"
            p_ko.write_bytes(img_ko)
            info_ko = rc.inspect_boot_image_safety(p_ko)
            self.assertTrue(info_ko["kernel_only"])
            self.assertTrue(info_ko["has_panic_reboot"])
            self.assertFalse(info_ko["has_stale_avb_footer"])
            self.assertEqual(rc.main(["safe-boot", "--dry-run", str(p_ko)]), 0)

    def test_remote_debug_selftest_artifact_22_of_22_passed(self) -> None:
        self.assertTrue(SELFTEST_JSON.is_file(), f"Missing {SELFTEST_JSON}")
        raw = SELFTEST_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"\bu:(?:r|object_r):")
        data = json.loads(raw)
        self.assertEqual(data["evidence_label"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertFalse(data["environment"]["physical_device_touched"])
        self.assertTrue(data["passed"])
        self.assertEqual(data["pass_count"], 22)
        self.assertEqual(data["total_checks"], 22)
        for bname in ("hoa_rebootbl", "hoa_watchdog", "hoa_debugd", "hoa_dynparts", "busybox"):
            self.assertTrue(data["binaries"][bname]["static_aarch64_elf"])
        self.assertTrue(data["checks"]["debugd_tcp6_dualstack_ping_ok"])
        self.assertTrue(data["checks"]["dynparts_synthetic_super_slot_b_ok"])
        self.assertTrue(data["checks"]["dynparts_only_vendor_dlkm_filter_ok"])
        self.assertTrue(data["checks"]["standalone_chroot_init_syntax_ok"])
        self.assertTrue(data["checks"]["standalone_chroot_applets_and_rebootbl_ok"])
        self.assertTrue(data["checks"]["rdinit_hoa_init_collision_proof_ok"])

    def test_device_p2_0_readonly_recon_artifact(self) -> None:
        self.assertTrue(DEVICE_RECON_JSON.is_file(), f"Missing {DEVICE_RECON_JSON}")
        raw = DEVICE_RECON_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"\bu:(?:r|object_r):")
        data = json.loads(raw)
        self.assertEqual(data["evidence_label"], "DEVICE_READONLY_RECON")
        self.assertEqual(data["safety_accounting"]["adb_writes"], 0)
        self.assertEqual(data["safety_accounting"]["block_dev_reads"], 0)
        self.assertEqual(data["safety_accounting"]["reboots"], 0)
        self.assertEqual(data["safety_accounting"]["fastboot_calls"], 0)
        self.assertTrue(data["bootloader_unlock_verification"]["bootloader_genuinely_unlocked"])
        self.assertEqual(data["device_identity"]["usb_udc"], "a600000.dwc3")
        self.assertTrue(data["pstore_ramoops_hardware"]["pstore_mounted"])
        self.assertEqual(data["pstore_ramoops_hardware"]["mem_size_bytes"], 2359296)
        stg = data["module_architecture_and_crc_gold_standard"]["vs_op12_6_1_141_abi_gki_stg"]
        self.assertEqual(stg["exact_match"], 2634)
        self.assertEqual(stg["mismatch"], 0)

    def test_full_sm8650_kernel_build_artifact_and_zero_kmi_drift(self) -> None:
        self.assertTrue(FULL_KERNEL_JSON.is_file(), f"Missing {FULL_KERNEL_JSON}")
        raw = FULL_KERNEL_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"\bu:(?:r|object_r):")
        data = json.loads(raw)
        self.assertEqual(data["evidence_label"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertFalse(data["environment"]["device_adb_fastboot_used"])
        self.assertEqual(data["environment"]["commercial_mounts"], 0)

        v = data["verdict"]
        for key in (
            "overall_pass",
            "qcom_kmi_gate_pass",
            "oplus_kmi_gate_pass",
            "whole_vmlinux_kmi_gate_pass",
            "zero_protected_header_mutations",
            "zero_struct_layout_drift",
            "arm64_image_valid",
            "all_ohos_subsystems_linked",
        ):
            self.assertTrue(v[key], f"Verdict failed: {key}")

        # All 5 Oniro patches applied with 0 protected header mutations
        pa = data["patch_audit"]
        self.assertEqual(pa["total_patches"], 5)
        self.assertTrue(pa["all_patches_applied"])
        self.assertEqual(pa["protected_headers_changed"], [])
        self.assertTrue(pa["protected_header_sha256_unchanged"])

        # All 9 struct layout metrics have 0-byte delta
        for metric, info in data["struct_layout_comparison"].items():
            self.assertEqual(info["delta_bytes"], 0, f"Struct layout drift in {metric}")

        # Full QCOM, OPLUS, and whole-vmlinux KMI gates: 0 missing, 0 drifted
        kmi = data["full_kmi_gate"]
        self.assertEqual(kmi["abi_gki_aarch64_qcom"]["matched_count"], 3958)
        self.assertEqual(kmi["abi_gki_aarch64_qcom"]["missing_in_ohos_count"], 0)
        self.assertEqual(kmi["abi_gki_aarch64_qcom"]["drifted_count"], 0)
        self.assertEqual(kmi["abi_gki_aarch64_oplus"]["matched_count"], 399)
        self.assertEqual(kmi["abi_gki_aarch64_oplus"]["missing_in_ohos_count"], 0)
        self.assertEqual(kmi["abi_gki_aarch64_oplus"]["drifted_count"], 0)
        self.assertEqual(kmi["whole_vmlinux_symvers"]["stock_matched_in_ohos"], 15358)
        self.assertEqual(kmi["whole_vmlinux_symvers"]["stock_missing_in_ohos_count"], 0)
        self.assertEqual(kmi["whole_vmlinux_symvers"]["stock_drifted_in_ohos_count"], 0)

        # Embedded IKCONFIG matches .config and remote-debug + OHOS flags are enabled
        kc = data["kconfig_verification"]
        self.assertTrue(kc["dot_config"]["passed"])
        self.assertTrue(kc["embedded_ikconfig_in_image"]["passed"])
        self.assertTrue(kc["embedded_ikconfig_in_image"]["matches_dot_config"])
        for opt in ("CONFIG_PSTORE_RAM", "CONFIG_PSTORE_CONSOLE", "CONFIG_PSTORE_PMSG",
                    "CONFIG_USB_CONFIGFS_ACM", "CONFIG_USB_CONFIGFS_ECM", "CONFIG_MAGIC_SYSRQ"):
            self.assertEqual(kc["dot_config"]["remote_debug_essentials"][opt], "y")
        self.assertEqual(kc["dot_config"]["kmi_safety_exclusions"]["CONFIG_CGROUP_PIDS"], "not_set")

    def test_kernel_patcher_and_builder_sources_sanitized(self) -> None:
        for rel in (
            "tools/sm8650_port/build_sm8650_gki_image.py",
            "tools/sm8650_port/build_sm8650_gki_cfi_image.py",
            "tools/sm8650_port/build_sm8650_157_gki_cfi_image.py",
            "tools/sm8650_port/kernel/sm8650_ohos_full_patcher.py",
            "tools/sm8650_port/kernel/waffle_ohos_stage2_debug.fragment",
            "tools/sm8650_port/kernel/waffle_ohos_gki_cfi.fragment",
            "tools/sm8650_port/kernel/waffle_ohos_157_gki_cfi.fragment",
        ):
            p = REPO / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("/" + "Users/", txt)
            self.assertNotIn("192." + "168.", txt)
            self.assertNotRegex(txt, r"\bu:(?:r|object_r):")

    def test_device_gki_cfi_build_100pct_real_device_crc_and_kcfi_match(self) -> None:
        self.assertTrue(DEVICE_GKI_CFI_JSON.is_file(), f"Missing {DEVICE_GKI_CFI_JSON}")
        raw = DEVICE_GKI_CFI_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotRegex(raw, r"\bu:(?:r|object_r):")
        data = json.loads(raw)
        self.assertEqual(data["evidence_label"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertFalse(data["environment"]["device_adb_fastboot_used"])
        self.assertEqual(data["environment"]["commercial_mounts"], 0)
        self.assertTrue(data["verdict"]["overall_pass"])
        # Real OnePlus 12 433-.ko gold standard: 2,634 / 2,634 (0 mismatch, 0 missing)
        gold = data["real_device_gold_crc_gate"]
        self.assertTrue(gold["gate_pass"])
        self.assertEqual(gold["matched_count"], 2634)
        self.assertEqual(gold["mismatch_count"], 0)
        self.assertEqual(gold["missing_count"], 0)
        # Whole STG reference: 8,465 / 8,465 (0 mismatch)
        stg = data["stg_and_abi_reference_gate"]
        self.assertEqual(stg["abi_gki_aarch64_stg_all"]["exact_match_count"], 8465)
        self.assertEqual(stg["abi_gki_aarch64_stg_all"]["mismatch_count"], 0)
        self.assertEqual(stg["abi_gki_aarch64_qcom"]["stg_exact_match_count"], 4215)
        self.assertEqual(stg["abi_gki_aarch64_oplus"]["stg_exact_match_count"], 376)
        # Bit-for-bit kCFI runtime type-ID check vs Android Clang 17.0.2 real .ko: 8 / 8
        kcfi = data["kcfi_typeid_compatibility_gate"]
        self.assertTrue(kcfi["all_compared_signatures_match"])
        self.assertEqual(kcfi["bit_for_bit_matched_signatures"], 8)
        self.assertEqual(kcfi["compared_signatures"], 8)

    def test_device_157_anti900e_build_and_all977_ota_gate_pass(self) -> None:
        for path in (DEVICE_157_GKI_CFI_JSON, DEVICE_157_ALL977_JSON):
            self.assertTrue(path.is_file(), f"Missing {path}")
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("/" + "Users/", raw)
            self.assertNotIn("192." + "168.", raw)
            self.assertNotRegex(raw, r"\bu:(?:r|object_r):")

        b = json.loads(DEVICE_157_GKI_CFI_JSON.read_text(encoding="utf-8"))
        self.assertEqual(b["evidence_label"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertEqual(b["kernel_source"]["linux_version"], "6.1.157")
        self.assertEqual(b["kernel_source"]["commit"], "7a7ae28e849b0f9b42b8b6fc26feebe1864bf7ac")
        self.assertTrue(b["verdict"]["overall_pass"])
        self.assertTrue(b["gate_1_stock_vs_waffle_symvers"]["gate_pass"])
        self.assertEqual(b["gate_2_real_device_gold_crc"]["matched_count"], 2634)
        self.assertEqual(b["gate_2_real_device_gold_crc"]["mismatch_count"], 0)
        self.assertEqual(b["gate_3_stg_and_abi_reference"]["abi_gki_aarch64_stg_all"]["exact_match_count"], 8744)
        self.assertEqual(b["gate_3_stg_and_abi_reference"]["abi_gki_aarch64_stg_all"]["mismatch_count"], 0)
        self.assertTrue(b["gate_4_anti_900e_and_parity"]["gate_pass"])
        self.assertEqual(b["gate_5_kcfi_typeid_compatibility"]["bit_for_bit_matched_signatures"], 8)

        g = json.loads(DEVICE_157_ALL977_JSON.read_text(encoding="utf-8"))
        self.assertEqual(g["evidence_label"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertTrue(g["vs_proven_booted_phase3_6_1_157"]["pass"])
        self.assertEqual(g["vs_proven_booted_phase3_6_1_157"]["drifted_count"], 0)
        self.assertTrue(g["first_stage_143_vendor_boot_gate"]["pass"])
        self.assertEqual(g["first_stage_143_vendor_boot_gate"]["unique_vmlinux_imports"], 1476)
        self.assertEqual(g["first_stage_143_vendor_boot_gate"]["missing_count"], 0)
        self.assertEqual(g["first_stage_143_vendor_boot_gate"]["crc_mismatch_count"], 0)
        self.assertTrue(g["all_977_ota_modules_gate"]["pass"])
        self.assertEqual(g["all_977_ota_modules_gate"]["crc_mismatch_count"], 0)
        self.assertEqual(g["all_977_ota_modules_gate"]["kernel_vs_module_duplicate_exports_count"], 0)

    def test_device_p2_2a_ram_only_boot_evidence_pass(self) -> None:
        self.assertTrue(DEVICE_P2_2A_JSON.is_file(), f"Missing {DEVICE_P2_2A_JSON}")
        raw = DEVICE_P2_2A_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotIn("192." + "168.", raw)
        self.assertNotIn("@" + "gmail.com", raw)
        self.assertNotRegex(raw, r"\bu:(?:r|object_r):")

        d = json.loads(raw)
        self.assertEqual(d["evidence_label"], "DEVICE_RAM_ONLY_EVIDENCE")
        self.assertTrue(d["verdict"]["overall_pass"])
        self.assertTrue(d["verdict"]["step_p2_2a_ram_only_ohos_kernel_boot_pass"])
        self.assertTrue(d["verdict"]["zero_900e_zero_crc_zero_kcfi_zero_panic"])
        self.assertTrue(d["verdict"]["ohos_kernel_subsystems_live_on_real_sm8650"])
        self.assertTrue(d["verdict"]["clean_remote_reboot_back_to_stock_ufs_pass"])

        # Hard safety invariants: RAM-only boot, 0 persistent writes
        sa = d["safety_accounting"]
        self.assertEqual(sa["boot_mechanism"], "fastboot_boot_ram_only")
        self.assertEqual(sa["fastboot_flash_calls"], 0)
        self.assertEqual(sa["fastboot_erase_calls"], 0)
        self.assertEqual(sa["persistent_partition_writes"], 0)
        self.assertEqual(sa["adb_file_pushes"], 0)
        self.assertTrue(sa["ufs_untouched_verified_after_reboot"])

        # Pre-boot official clang-r487747c gates: 8454/8454 phase3 + 1995/1995 kCFI
        kb = d["kernel_build_and_preboot_gates"]
        self.assertEqual(kb["vs_proven_booted_phase3_vmlinux_symvers"]["matched"], 8454)
        self.assertEqual(kb["vs_proven_booted_phase3_vmlinux_symvers"]["drifted"], 0)
        self.assertEqual(kb["vs_proven_booted_phase3_kcfi_typeids"]["matched"], 1995)
        self.assertEqual(kb["vs_proven_booted_phase3_kcfi_typeids"]["mismatch"], 0)
        self.assertEqual(kb["all_977_ota_modules_gate"]["total_crc_mismatch"], 0)
        self.assertEqual(kb["all_977_ota_modules_gate"]["kernel_vs_module_duplicate_exports"], 0)
        self.assertFalse(kb["boot_header_v4"]["has_stale_avb_footer"])

        # Live device proof & clean recovery
        self.assertFalse(d["live_boot_timeline_seconds"]["dload_900e_detected"])
        lv = d["live_device_verification"]
        self.assertEqual(lv["sys_boot_completed"], "1")
        self.assertEqual(lv["qcom_dload_mode_param_live"], 0)
        self.assertTrue(lv["ohos_live_kernel_interfaces"]["dev_access_token_id"]["present"])
        self.assertTrue(lv["ohos_live_kernel_interfaces"]["dev_dec"]["present"])
        self.assertTrue(lv["ohos_live_kernel_interfaces"]["dev_bbox"]["present"])
        self.assertEqual(lv["ohos_live_kernel_interfaces"]["proc_devices_hilog_major"], 504)
        self.assertEqual(lv["ohos_live_kernel_interfaces"]["proc_filesystems"], ["hmdfs", "sharefs", "epfs"])
        self.assertEqual(lv["stock_hardware_modules"]["total_loaded_modules"], 624)
        self.assertTrue(lv["stock_hardware_modules"]["oplus_binder_coexistence_verified"])
        self.assertEqual(lv["dmesg_audit"]["crc_mismatch_disagrees_count"], 0)
        self.assertEqual(lv["dmesg_audit"]["kcfi_failure_count"], 0)
        self.assertEqual(lv["dmesg_audit"]["kernel_oops_or_panic_count"], 0)
        self.assertEqual(lv["dmesg_audit"]["binder_token_store_error_count"], 0)

        rec = d["unattended_recovery_to_stock_ufs"]
        self.assertTrue(rec["clean_recovery_verified"])
        self.assertFalse(rec["stock_access_token_id_present"])
        self.assertFalse(rec["stock_hmdfs_present"])
        self.assertEqual(rec["stock_qcom_dload_mode_param"], 1)

    def test_device_p2_2b_attempt1_honest_failure_and_p3_oniro_waffle_pass(self) -> None:
        # 1. Step P2-2B Attempt 1 honest failure record
        self.assertTrue(DEVICE_P2_2B_ATTEMPT1_JSON.is_file())
        raw_2b = DEVICE_P2_2B_ATTEMPT1_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw_2b)
        self.assertNotIn("192." + "168.", raw_2b)
        self.assertNotRegex(raw_2b, r"\bu:(?:r|object_r):")
        d2b = json.loads(raw_2b)
        self.assertEqual(d2b["evidence_label"], "DEVICE_RAM_ONLY_EVIDENCE")
        self.assertFalse(d2b["passed"])
        self.assertEqual(d2b["safety_accounting"]["fastboot_flash_calls"], 0)
        self.assertEqual(d2b["safety_accounting"]["persistent_partition_writes"], 0)
        self.assertTrue(d2b["safety_accounting"]["stock_ufs_untouched"])
        self.assertFalse(d2b["observed_timeline_host_usb_logs"]["retried"])

        # 2. Step P2-3 Oniro 7.0 DELTA-02..08 + Halium 16 ARM64 build & self-test
        self.assertTrue(ONIRO_WAFFLE_P3_JSON.is_file())
        raw_p3 = ONIRO_WAFFLE_P3_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw_p3)
        self.assertNotIn("192." + "168.", raw_p3)
        self.assertNotRegex(raw_p3, r"\bu:(?:r|object_r):")
        p3 = json.loads(raw_p3)
        self.assertEqual(p3["evidence_label"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertFalse(p3["environment"]["physical_device_touched"])
        self.assertEqual(p3["environment"]["adb_fastboot_calls"], 0)
        self.assertTrue(p3["passed"])
        self.assertEqual(p3["pass_count"], 12)
        self.assertEqual(p3["total_checks"], 12)
        self.assertEqual(len(p3["deltas_implemented_and_verified"]), 7)
        self.assertTrue(p3["compiled_arm64_binaries"]["androidd_waffle"]["static_aarch64_elf"])
        self.assertTrue(p3["compiled_arm64_binaries"]["rebootbl_waffle"]["static_aarch64_elf"])
        self.assertTrue(p3["halium16_waffle_images_out_of_repo"]["halium_system_waffle_img"]["e2fsck_clean"])
        self.assertTrue(p3["halium16_waffle_images_out_of_repo"]["halium_apex_waffle_img"]["e2fsck_clean"])
        self.assertEqual(p3["halium16_waffle_images_out_of_repo"]["halium_apex_waffle_img"]["total_flattened_files"], 279)

        # 3. Verify new oniro_waffle scripts are sanitized and support both ohos + flat layouts
        for rel in (
            "tools/sm8650_port/oniro_waffle/apply_waffle_oniro_deltas.py",
            "tools/sm8650_port/oniro_waffle/build_and_test_waffle_oniro.py",
        ):
            txt = (REPO / rel).read_text(encoding="utf-8")
            self.assertNotIn("/" + "Users/", txt)
            self.assertNotIn("192." + "168.", txt)
            self.assertNotRegex(txt, r"\bu:(?:r|object_r):")

        oniro_dir = REPO / "tools/sm8650_port/oniro_waffle"
        if str(oniro_dir) not in sys.path:
            sys.path.insert(0, str(oniro_dir))
        import apply_waffle_oniro_deltas as delta_mod

        with tempfile.TemporaryDirectory() as td:
            ohos_root = Path(td) / "ohos"
            for sub in ("device/board/oniro", "device/soc/oniro", "vendor/oniro", "third_party/libhybris"):
                (ohos_root / sub).mkdir(parents=True)
            layout, repos = delta_mod._resolve_repos(ohos_root)
            self.assertEqual(layout, "ohos")
            self.assertEqual(repos["libhybris"], ohos_root / "third_party/libhybris")

            flat_root = Path(td) / "flat"
            for sub in ("device_board_oniro", "device_soc_oniro", "vendor_oniro", "libhybris"):
                (flat_root / sub).mkdir(parents=True)
            layout2, repos2 = delta_mod._resolve_repos(flat_root)
            self.assertEqual(layout2, "flat")
            self.assertEqual(repos2["board"], flat_root / "device_board_oniro")

    def test_oniro_waffle_full_rootfs_build_16_of_16_pass(self) -> None:
        self.assertTrue(ONIRO_WAFFLE_ROOTFS_JSON.is_file(), f"Missing {ONIRO_WAFFLE_ROOTFS_JSON}")
        raw = ONIRO_WAFFLE_ROOTFS_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotIn("192." + "168.", raw)
        self.assertNotRegex(raw, r"\bu:(?:r|object_r):")
        d = json.loads(raw)
        self.assertEqual(d["evidence_label"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertFalse(d["environment"]["physical_device_touched"])
        self.assertEqual(d["environment"]["adb_fastboot_calls"], 0)
        self.assertEqual(d["environment"]["build_product"], "hybris_generic")
        self.assertEqual(d["environment"]["target_cpu"], "arm64")
        self.assertTrue(d["passed"])
        self.assertEqual(d["pass_count"], 16)
        self.assertEqual(d["total_checks"], 16)

        for img in ("system.img", "vendor.img", "sys_prod.img", "chip_prod.img"):
            self.assertTrue(d["ohos_images"][img]["e2fsck_clean"], f"{img} not e2fsck clean")
        for himg in ("halium_system_waffle.img", "halium_apex_waffle.img"):
            self.assertTrue(d["halium16_images"][himg]["e2fsck_clean"], f"{himg} not e2fsck clean")

        self.assertEqual(d["config_audits"]["display_manager_config_waffle"]["dpi"], "560")
        for cfg in (
            "init_waffle_cfg",
            "init_waffle_usb_cfg",
            "fstab_waffle",
            "ueventd_config",
            "waffle_para",
            "display_manager_config_waffle",
        ):
            self.assertTrue(d["config_audits"][cfg]["pass"], f"Config audit failed: {cfg}")

        for elf_key in (
            "delta02_display_buffer_vdi",
            "delta03_display_composer_vdi",
            "delta04_libhybris_egl_ohos",
            "delta04_test_hwcomposer",
            "delta05_libhybris_common_hooks",
            "delta07_androidd_waffle",
        ):
            ea = d["compiled_elf_audits"][elf_key]
            self.assertTrue(ea["pass"], f"ELF audit failed: {elf_key}")
            self.assertTrue(ea["aarch64"], f"Not AArch64: {elf_key}")
            self.assertTrue(ea["all_needles_present"], f"Missing needles in {elf_key}")

        self.assertLess(d["super_partition_footprint"]["combined_6_partitions_mib"], 4096.0)

        # Verify verifier script is sanitized and sparse decoder roundtrips cleanly
        vpath = REPO / "tools/sm8650_port/oniro_waffle/verify_waffle_rootfs_images.py"
        vtxt = vpath.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", vtxt)
        self.assertNotIn("192." + "168.", vtxt)
        self.assertNotRegex(vtxt, r"\bu:(?:r|object_r):")

        import struct
        oniro_dir = REPO / "tools/sm8650_port/oniro_waffle"
        if str(oniro_dir) not in sys.path:
            sys.path.insert(0, str(oniro_dir))
        import verify_waffle_rootfs_images as verifier

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            blk = bytearray(4096)
            struct.pack_into("<H", blk, 1024 + 0x38, 0xEF53)
            hdr = struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, 28, 12, 4096, 2, 2, 0)
            c1 = struct.pack("<HHII", 0xCAC1, 0, 1, 12 + 4096) + bytes(blk)
            c2 = struct.pack("<HHII", 0xCAC3, 0, 1, 12)
            sp = tdir / "synthetic.sparse"
            sp.write_bytes(hdr + c1 + c2)
            self.assertEqual(verifier.detect_image_format(sp), "android_sparse")
            out_raw = tdir / "synthetic.raw"
            verifier.unsparse_android_image(sp, out_raw)
            self.assertEqual(out_raw.stat().st_size, 8192)
            self.assertEqual(verifier.detect_image_format(out_raw), "ext4")

    def test_device_p2_2b_live_pass_evidence(self) -> None:
        self.assertTrue(DEVICE_P2_2B_LIVE_PASS_JSON.is_file(), f"Missing {DEVICE_P2_2B_LIVE_PASS_JSON}")
        raw = DEVICE_P2_2B_LIVE_PASS_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotIn("192." + "168.", raw)
        self.assertNotRegex(raw, r"\bu:(?:r|object_r):")
        d = json.loads(raw)
        self.assertEqual(d["evidence_label"], "DEVICE_RAM_ONLY_EVIDENCE")
        self.assertTrue(d["passed"])
        self.assertEqual(d["safety_accounting"]["fastboot_flash_calls"], 0)
        self.assertEqual(d["safety_accounting"]["persistent_partition_writes"], 0)
        self.assertTrue(d["safety_accounting"]["stock_ufs_untouched_verified_after_reboot"])
        gates = d["preboot_zero_drift_gates"]
        self.assertEqual(gates["boot_v4_ramdisk_size"], 0)
        self.assertFalse(gates["boot_v4_has_stale_avb_footer"])
        self.assertEqual(gates["vs_p2_2a_vmlinux_symvers_matched"], 8454)
        self.assertEqual(gates["vs_p2_2a_vmlinux_symvers_drifted"], 0)
        self.assertEqual(gates["vs_p2_2a_kcfi_typeids_matched"], 2042)
        self.assertEqual(gates["vs_p2_2a_kcfi_typeids_mismatch"], 0)
        self.assertTrue(d["stage2_watchdog_auto_recovery_proof"]["watchdog_auto_returned_to_stock_android_without_human_touch"])
        s2b = d["stage2b_live_hoa_debugd_and_remote_reboot_proof"]
        self.assertEqual(s2b["first_stage_modules_loaded"], 163)
        self.assertEqual(s2b["first_stage_modules_failed"], 0)
        self.assertTrue(s2b["hoa_dynparts_mapped_vendor_dlkm_ro"])
        self.assertEqual(s2b["udc_bound"], "a600000.dwc3")
        self.assertEqual(s2b["remote_reboot_android_rc"], 0)
        self.assertFalse(s2b["dload_900e_detected"])
        self.assertFalse(s2b["post_return_stock_access_token_id_present"])
        self.assertTrue(d["verdict"]["step_p2_2b_unattended_remote_debug_pass"])
        self.assertFalse(d["verdict"]["ohos_userspace_booted_on_device"])

    def test_qcom_900e_sahara_codecs_safety_and_crash_parser(self) -> None:
        import struct
        import qcom_900e_diag as q9

        # 1. Sahara HELLO_REQ / HELLO_RESP / RESET / MEM_DEBUG64 / MEM_READ64 wire codecs
        hello_raw = struct.pack("<6I6I", 0x01, 48, 2, 1, 1024, 0x02, 0, 0, 0, 0, 0, 0)
        h = q9.parse_sahara_hello_req(hello_raw)
        self.assertEqual((h.version, h.compatible, h.max_len, h.mode), (2, 1, 1024, 0x02))

        rsp = q9.build_sahara_hello_resp(2, 1, 0, q9.SAHARA_MODE_MEMORY_DEBUG)
        self.assertEqual(len(rsp), 48)
        self.assertEqual(struct.unpack_from("<6I", rsp, 0), (0x02, 48, 2, 1, 0, 0x02))

        rst = q9.build_sahara_reset_req()
        self.assertEqual(rst, struct.pack("<II", 0x07, 8))

        dbg64 = struct.pack("<IIQQ", 0x10, 24, 0x80001000, 128)
        self.assertEqual(q9.parse_sahara_mem_debug(dbg64), (True, 0x80001000, 128))
        rd64 = q9.build_sahara_mem_read(0x80001000, 128, is_64bit=True)
        self.assertEqual(rd64, struct.pack("<IIQQ", 0x11, 24, 0x80001000, 128))

        dbg32 = struct.pack("<IIII", 0x09, 16, 0x14680000, 52)
        self.assertEqual(q9.parse_sahara_mem_debug(dbg32), (False, 0x14680000, 52))

        # 2. 64-bit Sahara region table parsing & selective diagnostic filter (skips 16 GiB DDR!)
        entry_klog = struct.pack("<QQQ20s20s", 0, 0xBFFD0000, 262144, b"KLOG\x00", b"md_KLOG.BIN\x00")
        entry_ddr = struct.pack("<QQQ20s20s", 0, 0x80000000, 8 * 1024 * 1024 * 1024, b"EBI1\x00", b"DDRCS0.BIN\x00")
        regions = q9.parse_debug_region_table(entry_klog + entry_ddr, is_64bit=True)
        self.assertEqual(len(regions), 2)
        self.assertEqual(regions[0].filename, "md_KLOG.BIN")
        self.assertTrue(q9.region_matches_patterns(regions[0], q9.DEFAULT_DIAG_PATTERNS))
        self.assertFalse(q9.region_matches_patterns(regions[1], q9.DEFAULT_DIAG_PATTERNS))

        # 3. Hard safety gate: unconditionally refuse flashing/writing/erasing via qdl
        q9.assert_safe_qdl_argv(["qdl", "list"])
        q9.assert_safe_qdl_argv(["qdl", "reset"])
        q9.assert_safe_qdl_argv(["qdl", "-R", "ramdump", "--debug", "-o", "/tmp/d", "*KLOG*"])
        for bad in (
            ["qdl", "flash", "contents.xml"],
            ["qdl", "prog_firehose_ddr.elf", "rawprogram0.xml"],
            ["qdl", "prog.elf", "erase", "0/1"],
            ["qdl", "prog.elf", "write", "0/1", "x.bin"],
        ):
            with self.assertRaises(q9.Qcom900eError):
                q9.assert_safe_qdl_argv(bad)

        # 4. Offline crash-summary parser & CLI reset refusal without --allow-device-control
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "md_KLOG.BIN").write_bytes(
                b"\x00\x00[    1.234567] [waffle-init] stage=6 exec OHOS /system/bin/init\x00"
                b"[    1.345678] Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000100\x00"
            )
            summary = q9.extract_crash_summary(d)
            self.assertIn("md_KLOG.BIN", summary["scanned_files"])
            self.assertGreaterEqual(summary["matched_count"], 2)
            self.assertTrue(any("Attempted to kill init" in x["line"] for x in summary["matched_lines"]))

        self.assertEqual(q9.main(["reset"]), 2)
        self.assertEqual(q9.main(["dump-and-reset", "-o", "/tmp/unused"]), 2)

    def test_device_p2_3_oniro_daily_driver_v15_pass(self) -> None:
        self.assertTrue(DEVICE_P2_3_ONIRO_FIRST_BOOT_JSON.is_file(), f"Missing {DEVICE_P2_3_ONIRO_FIRST_BOOT_JSON}")
        raw = DEVICE_P2_3_ONIRO_FIRST_BOOT_JSON.read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users/", raw)
        self.assertNotIn("192." + "168.", raw)
        self.assertNotIn("4fe3" + "9ffd", raw)
        self.assertNotRegex(raw, r"\bu:(?:r|object_r):")
        d = json.loads(raw)

        self.assertEqual(d["evidence_label"], "DEVICE_RAM_ONLY_EVIDENCE")
        self.assertTrue(d["verdict"]["overall_pass"])
        self.assertTrue(d["verdict"]["zero_touch_oniro_daily_driver_boot_pass"])
        self.assertTrue(d["verdict"]["user_live_visual_and_interaction_confirmed"])

        # Dual-boot safety invariants
        sa = d["safety_accounting"]
        self.assertFalse(sa["boot_partition_flashed"])
        self.assertEqual(sa["fastboot_flash_boot_calls"], 0)
        self.assertEqual(sa["stock_android_b_partitions_preserved"], 15)
        self.assertTrue(sa["stock_android_userdata_466gib_untouched"])
        self.assertTrue(sa["fstab_userdata_shadowed_ro"])
        self.assertEqual(sa["dload_900e_events_on_v15_boot"], 0)

        # Boot image v15 & zero-touch bringup invariants
        bi = d["boot_image"]
        self.assertEqual(bi["header_version"], 4)
        self.assertEqual(bi["ramdisk_size"], 0)
        self.assertFalse(bi["has_stale_avb_footer"])
        self.assertEqual(bi["kmi_symbol_list_violations"], 0)

        zt = d["zero_touch_bringup_verification"]
        self.assertEqual(zt["manual_commands_required_after_fastboot_boot"], 0)
        self.assertEqual(zt["stage_5e_overrides_mounted_before_pid1"], 6)
        self.assertEqual(zt["kgsl_gpu_page_faults"], 0)
        self.assertTrue(zt["bootevent_boot_completed"])

        # All 6 daily-driver subsystems verified live
        subs = d["subsystem_results"]
        self.assertEqual(subs["display_and_gpu"]["active_refresh_rate_hz"], 120)
        self.assertEqual(subs["display_and_gpu"]["kgsl_page_fault_count"], 0)
        self.assertTrue(subs["display_and_gpu"]["power_key_lock_and_cold_wake_pass"])
        self.assertTrue(subs["touch_and_double_tap_to_wake"]["wake_from_sleep_verified"])
        self.assertEqual(subs["touch_and_double_tap_to_wake"]["wake_reason_code"], 103)
        self.assertTrue(subs["wifi_and_arkweb_browser"]["auto_connected_ipv4_on_boot"])
        self.assertTrue(subs["wifi_and_arkweb_browser"]["nwebspawn_arkweb_running"])
        self.assertEqual(subs["battery_and_adsp"]["remoteproc1_state"], "running")
        self.assertEqual(subs["battery_and_adsp"]["battery_service_total_energy_uah"], 5400000)
        self.assertEqual(subs["audio"]["alsa_card0"], "pineapple-mtp-snd-card")
        self.assertEqual(subs["haptics"]["driver"], "qcom-hv-haptics")

        # Verify source scripts contain the key zero-touch & DT2W invariants
        tb_src = (DEBUG_DIR / "hoa_touch_bridge.c").read_text(encoding="utf-8")
        for needle in ("waffle-touchscreen", "waffle-wakeup-keys", "KEY_F4", "KEY_WAKEUP"):
            self.assertIn(needle, tb_src)

        init_src = (DEBUG_DIR / "init-waffle-chainload.sh").read_text(encoding="utf-8")
        for needle in (
            "libdisplay_composer_vdi_impl.z.so",
            "4080000.remoteproc-mss/driver_override",
            "swr_ctrl_dlkm",
            "lpass_cdc_rx_macro_dlkm",
            "vendor.oplus.hardware.touch.IOplusTouch/default 4 i32 0 i32 21 s16 2",
        ):
            self.assertIn(needle, init_src)

        delta_src = (REPO / "tools/sm8650_port/oniro_waffle/apply_waffle_oniro_deltas.py").read_text(encoding="utf-8")
        for needle in ("DELTA-09", "DELTA-10", "DELTA-11", "DELTA-12", "DELTA-13", "QCOM_PRIMITIVE_BIT", "SwitchHwcConfig"):
            self.assertIn(needle, delta_src)


if __name__ == "__main__":
    unittest.main()
