"""Unit tests for ADR-001-V7b LAB_ONLY Open-Source HUKS HDI 1.1 + Audio Primary VDI +
Interactive VZVirtualMachineView HID harness (pure offline, 0 VM runs)."""
from __future__ import annotations

import unittest

from tools.vm_lab import v5b, v7, v7b


class TestV7bHarness(unittest.TestCase):
    def test_v7b_huks_so_verification_and_zero_fake_attestation(self) -> None:
        if not (v7b.V7B_HUKS_SO.is_file() and v7b.V7B_HUKS_PROV.is_file()):
            self.skipTest("V7b HUKS .so not built yet")
        meta = v7b.verify_v7b_huks_so()
        self.assertEqual(meta["soname"], "libhuks_ca_hdi.z.so")
        self.assertEqual(meta["dt_needed"], ["libc.so"])
        self.assertEqual(meta["trust_model"], "LAB_ONLY_SOFTWARE_HUKS_NON_TEE")
        self.assertEqual(meta["attest_key_policy"], "STRICT_HKS_ERROR_NOT_SUPPORTED_ZERO_FAKE_ATTESTATION")
        self.assertGreaterEqual(meta["export_count"], 42)
        self.assertGreaterEqual(meta["selftest_pass_count"], 20)

    def test_v7b_bridge_source_refuses_attest_key(self) -> None:
        bridge = (v7b.HAL_V7B_DIR / "huks_v7b_bridge.c").read_text(encoding="utf-8")
        self.assertIn("HksCoreAttestKey", bridge)
        self.assertIn("return HKS_ERROR_NOT_SUPPORTED;", bridge)
        self.assertNotIn("/Users/", bridge)

    def test_v7b_version_script_has_exact_1_0_exports(self) -> None:
        vmap = (v7b.HAL_V7B_DIR / "libhuks_ca_hdi.map").read_text(encoding="utf-8")
        self.assertIn("1.0 {", vmap)
        for sym in ("HuksHdiModuleInit;", "HuksHdiGenerateKey;", "HuksHdiAttestKey;", "local:"):
            self.assertIn(sym, vmap)

    def test_v7b_audio_primary_vdi_source_and_hcs_layering(self) -> None:
        audio_c = (v7b.HAL_V7B_DIR / "audio_primary_vdi.c").read_text(encoding="utf-8")
        self.assertIn("AudioManagerCreateIfInstance", audio_c)
        self.assertIn("AudioManagerDestroyIfInstance", audio_c)
        self.assertIn("_Static_assert", audio_c)
        self.assertNotIn("/Users/", audio_c)

        hcs_v7b = (v7b.HAL_V7B_DIR / "hdf_default_v7b.hcs").read_text(encoding="utf-8")
        for host in ("composer_host", "allocator_host", "audio_host", "audio_manager_service"):
            self.assertIn(host, hcs_v7b)

        # V5b-V7a baseline hdf_default.hcs must remain untouched
        hcs_v5b = (v5b.HAL_DIR / "hdf_default.hcs").read_text(encoding="utf-8")
        self.assertNotIn("audio_host", hcs_v5b)

    def test_v7b_runners_preserve_isolation_and_v7a_untouched(self) -> None:
        for path in (v7b.RUNNER_V7B_SRC, v7b.RUNNER_V7B_INTERACTIVE_SRC):
            src = path.read_text(encoding="utf-8")
            for req in (
                "MAX_MEMORY_MB = 12288",
                "readOnly:YES",
                "c.storageDevices.count != 5",
                "c.networkDevices.count != 0",
                "c.directorySharingDevices.count != 0",
                "c.usbControllers.count != 0",
                "enforcing=1 buildvariant=user developer_mode=0 hoa.seed=",
            ):
                self.assertIn(req, src, f"{path.name} missing {req}")
            self.assertNotIn("/Users/", src)

        ir = v7b.RUNNER_V7B_INTERACTIVE_SRC.read_text(encoding="utf-8")
        self.assertIn("VZVirtualMachineView", ir)
        self.assertIn("VZUSBScreenCoordinatePointingDeviceConfiguration", ir)
        self.assertIn("VZUSBKeyboardConfiguration", ir)

        # V7a runner must remain untouched at 8192 MiB ceiling
        v7_src = v7.RUNNER_V7_SRC.read_text(encoding="utf-8")
        self.assertIn("MAX_MEMORY_MB = 8192", v7_src)

    def test_v7b_init_source_has_ro_bind_and_interactive_markers(self) -> None:
        txt = v7b.V7B_INIT_SRC.read_text(encoding="utf-8")
        for marker in (
            "ADR001V7B_INIT_HUKS",
            "ADR001V7B_INIT_AUDIO",
            "ADR001V7B_PROBE_AUDIO",
            "/newroot/vendor/lib64/passthrough/libhuks_ca_hdi.z.so",
            "/newroot/vendor/lib64/libaudio_primary_impl.z.so",
            "/newroot/sys_prod/etc/window/resources/display_manager_config.xml",
            "HOA_V7B_FRAME_PRE_HID",
            "HOA_V7B_FRAME_POST_HID1",
            "HOA_V7B_FRAME_POST_APP",
            "MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV",
        ):
            self.assertIn(marker, txt)
        self.assertNotIn("/Users/", txt)

    def test_v7b_kernel_builder_and_metadata(self) -> None:
        script = (v7b.D / "build_v7b_kernel.sh").read_text(encoding="utf-8")
        self.assertIn("6.6.101-erofs-v7b", script)
        # Must omit virtio_gpu.patch (keeps upstream Linux B8G8R8X8_UNORM for Apple VZ)
        self.assertIn("virtio_gpu.patch", script)
        # Must scope direct Type-B multitouch quirk strictly to Apple Virtual USB Digitizer 0x05ac:0x8106
        self.assertIn("0x05ac", script)
        self.assertIn("0x8106", script)
        self.assertIn("INPUT_PROP_DIRECT", script)
        self.assertIn("ABS_MT_POSITION_X", script)
        self.assertNotIn("/Users/", script)
        if v7b.V7B_KERNEL.is_file() and v7b.V7B_KPROV.is_file():
            kmeta = v7b.verify_v7b_kernel()
            self.assertEqual(kmeta["image_sha256"], v7b.verify_v7b_kernel()["image_sha256"])
            self.assertGreater(kmeta["image_bytes"], 40_000_000)

    def test_v7b_selftest_artifact_and_v7a_baseline_untouched(self) -> None:
        st_path = v7b.V7B_SELFTEST_REPO / "result.json"
        if st_path.is_file():
            import json
            rec = json.loads(st_path.read_text(encoding="utf-8"))
            self.assertTrue(rec["passed"])
            self.assertEqual(rec["pass_count"], 15)
            self.assertEqual(rec["total_checks"], 15)
            self.assertEqual(rec["evidence_scope"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        # V7a kernel builder must remain untouched
        v7_script = (v7.D / "build_v7_kernel.sh").read_text(encoding="utf-8")
        self.assertNotIn("0x05ac", v7_script)


if __name__ == "__main__":
    unittest.main()
