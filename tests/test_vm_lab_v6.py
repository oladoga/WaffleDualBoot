"""Offline unit tests for ADR-001-V6 (4 GiB RAM, virtual HID input, dual peak+latest frame capture)."""
import base64
import tempfile
import unittest
from pathlib import Path

from tools.vm_lab import v5b, v6, v6b


class TestVmLabV6(unittest.TestCase):
    def test_runner_v6_and_gui_isolation_audit(self):
        audit = v6.audit_runner_v6_source(v6.RUNNER_V6_SRC)
        self.assertTrue(audit["enforcing_1"])
        self.assertTrue(audit["readonly_five_disks"])
        self.assertTrue(audit["virtual_hid_input"])
        self.assertTrue(audit["zero_network_shares_usb_passthrough"])
        self.assertEqual(audit["max_memory_mb"], 4096)

        gui_txt = v6.RUNNER_V6_GUI_SRC.read_text(encoding="utf-8")
        for req in (
            "enforcing=1",
            "readOnly:YES",
            "MAX_MEMORY_MB = 4096",
            "c.storageDevices.count != 5",
            "c.graphicsDevices.count != 1",
            "c.pointingDevices.count != 1",
            "c.keyboards.count != 1",
            "c.networkDevices.count != 0",
            "c.directorySharingDevices.count != 0",
            "c.usbControllers.count != 0",
            "VZUSBScreenCoordinatePointingDeviceConfiguration",
            "VZUSBKeyboardConfiguration",
            "VZVirtualMachineView",
        ):
            self.assertIn(req, gui_txt, f"runner_v6_gui.m missing {req}")
        for forb in (
            "enforcing=0",
            "readOnly:NO",
            "VZVirtioNetworkDevice",
            "VZVirtioFileSystemDevice",
            "VZVirtioSocketDevice",
            "VZUSBPassthroughDevice",
            "/Users/",
        ):
            self.assertNotIn(forb, gui_txt, f"runner_v6_gui.m contains forbidden {forb}")

    def test_dual_snapshot_and_v6_probe_contracts(self):
        cmp_src = (v5b.HAL_DIR / "display_composer_vdi.c").read_text(encoding="utf-8")
        for req in (
            "hoa_v5b_frame.bgra",
            "hoa_v6_latest.bgra",
            "save_bgra_snapshot_locked",
            "latest_seq=",
            "latest_nb=",
        ):
            self.assertIn(req, cmp_src)
        self.assertNotIn("rename(", cmp_src)
        self.assertNotIn("/Users/", cmp_src)

        p6_src = (v5b.D / "v6_probe.h").read_text(encoding="utf-8")
        for req in (
            "ADR001V6_PROBE_INPUT",
            "ADR001V6_PROBE_APP",
            "ADR001V6_PROBE_LATEST_FRAME",
            "HOA_V6_LATEST_B64",
        ):
            self.assertIn(req, p6_src)
        self.assertNotIn("/Users/", p6_src)

    def test_extract_tagged_png_and_v6_gates(self):
        # 2x2 synthetic RGB24 frame encoded under HOA_V6_LATEST_B64
        row0 = base64.b64encode(bytes([10, 20, 30, 0, 0, 0])).decode("ascii")
        row1 = base64.b64encode(bytes([40, 50, 60, 70, 80, 90])).decode("ascii")
        payload = (
            "noise\n"
            "===HOA_V6_LATEST_B64_BEGIN w=2 h=2 seq=99===\n"
            f"{row0}\n{row1}\n"
            "===HOA_V6_LATEST_B64_END===\n"
        )
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "latest.png"
            meta = v6.extract_tagged_png_from_payload(payload, "HOA_V6_LATEST_B64", out)
            self.assertIsNotNone(meta)
            self.assertEqual(meta["width"], 2)
            self.assertEqual(meta["height"], 2)
            self.assertEqual(meta["seq"], 99)
            self.assertEqual(meta["nonblack_pixels"], 3)
            self.assertTrue(out.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

        erofs_meta = {
            slot: {"pinned_sha256": "b" * 64}
            for slot in ("system", "vendor", "sys_prod", "cust")
        }
        # Empty log must fail all 4 new V6 gates
        res = v6.analyze_v6_attempt("", {}, erofs_meta, "", None, None)
        self.assertFalse(res["passed"])
        self.assertFalse(res["checks"]["memory_4gib_zero_oom_kills"])
        self.assertFalse(res["checks"]["virtual_hid_input_devices_enumerated"])
        self.assertFalse(res["checks"]["latest_frame_png_captured_nonblack"])
        self.assertFalse(res["checks"]["appspawn_commercial_apps_live"])

        # Synthetic positive V6 markers satisfy the 4 new V6 gates (and OOM kill fails memory gate)
        ctrl = "\n".join([
            "ADR001V4_PROBE_SYS tick=1 enforce=1 sysinfo_rc=0 total_kb=4090000 free_kb=2100000 procs=900",
            "ADR001V4_PROBE_SYS tick=2 enforce=1 sysinfo_rc=0 total_kb=4090000 free_kb=1900000 procs=950",
            "ADR001V4_PROBE_SYS tick=3 enforce=1 sysinfo_rc=0 total_kb=4090000 free_kb=1850000 procs=960",
            "ADR001V6_PROBE_INPUT event=event0 dev_exists=1 mode=0660 uid=0 gid=0 name=Virtual_Pointer",
            "ADR001V6_PROBE_INPUT event=event1 dev_exists=1 mode=0660 uid=0 gid=0 name=Virtual_Keyboard",
            "ADR001V6_PROBE_APP tick=3 pid=5000 ppid=130 uid=20020001 gid=20020001 rss_kb=50000 threads=12 comm=sceneboard cmd=com.ohos.sceneboard",
        ])
        rj = {"memory_mb": 4096, "keyboards": 1, "pointing_devices": 1, "usb_controllers": 0}
        latest = {"width": 360, "height": 640, "nonblack_pixels": 12000}
        res_ok = v6.analyze_v6_attempt(ctrl, rj, erofs_meta, "", latest, latest)
        self.assertTrue(res_ok["checks"]["memory_4gib_zero_oom_kills"])
        self.assertTrue(res_ok["checks"]["virtual_hid_input_devices_enumerated"])
        self.assertTrue(res_ok["checks"]["latest_frame_png_captured_nonblack"])
        self.assertTrue(res_ok["checks"]["appspawn_commercial_apps_live"])
        self.assertTrue(res_ok["v6_metrics"]["sceneboard_live"])

        # Adding an OOM kill must fail memory_4gib_zero_oom_kills
        res_oom = v6.analyze_v6_attempt(
            ctrl + "\n[83.9] Out of memory: Killed process 339 (theme_manager_s)\n",
            rj, erofs_meta, "", latest, latest,
        )
        self.assertFalse(res_oom["checks"]["memory_4gib_zero_oom_kills"])

    def test_v6b_hilog_gz_extractor(self):
        import gzip
        sample = b"hello commercial hilog line\n"
        gz = gzip.compress(sample)
        b64 = base64.b64encode(gz).decode("ascii")
        payload = f"===HOA_V6B_FILE_B64_BEGIN name=hilog.000.gz===\n{b64}\n===HOA_V6B_FILE_B64_END===\n"
        with tempfile.TemporaryDirectory() as td:
            out = v6b.extract_hilog_gz_from_payload(payload, Path(td))
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0]["name"], "hilog.000.gz")
            self.assertEqual(out[0]["decoded_bytes"], len(sample))
            self.assertEqual((Path(td) / "hilog.000.txt").read_bytes(), sample)


if __name__ == "__main__":
    unittest.main()
