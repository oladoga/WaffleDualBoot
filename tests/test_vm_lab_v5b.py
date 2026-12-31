"""Offline unit tests for ADR-001-V5b open-source VirtIO-GPU HAL & vendor overlay."""
import tempfile
import unittest
from pathlib import Path

from tests.test_vm_lab_v5 import _good_v5_serial
from tools.vm_lab import v5b


class TestVmLabV5b(unittest.TestCase):
    def test_runner_v5b_audit_and_compile(self):
        with tempfile.TemporaryDirectory() as td:
            audit = v5b.compile_runner_v5b(Path(td) / "runner_v5b")
        self.assertTrue(audit["enforcing_1"])
        self.assertTrue(audit["readonly_five_disks"])
        self.assertEqual(audit["virtio_gpu_scanout"], "720x1280")
        self.assertTrue(audit["zero_network_shares_usb"])

    def test_v5b_init_compiles_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            data = v5b.compile_v5b_init(Path(td) / "v5b_init")
        self.assertGreater(len(data), 4096)
        self.assertLess(len(data), 131072)

    def test_analyze_v5b_pass_and_fail_gates(self):
        erofs_meta = {
            "system": {"pinned_sha256": "a" * 64},
            "vendor": {"pinned_sha256": "b" * 64},
            "sys_prod": {"pinned_sha256": "c" * 64},
            "cust": {"pinned_sha256": "d" * 64},
        }
        run_json = {
            "started": True,
            "stop_clean": True,
            "storage_devices": 5,
            "graphics_devices": 1,
            "scanout_width": 720,
            "scanout_height": 1280,
            "all_disks_readonly": True,
            "all_disks_unchanged": True,
            "disks": {
                "system": {"before_sha256": "a" * 64, "after_sha256": "a" * 64, "unchanged": True},
                "vendor": {"before_sha256": "b" * 64, "after_sha256": "b" * 64, "unchanged": True},
                "sys_prod": {"before_sha256": "c" * 64, "after_sha256": "c" * 64, "unchanged": True},
                "cust": {"before_sha256": "d" * 64, "after_sha256": "d" * 64, "unchanged": True},
                "hal": {"before_sha256": "e" * 64, "after_sha256": "e" * 64, "unchanged": True},
            },
        }
        ctrl = _good_v5_serial() + "\n".join([
            "ADR001V5B_INIT_OVERLAY ok=1 ftype=0xef53 hcb_ok=1 cmp_vdi_ok=1 hdf_devmgr_ok=1 bind_ok=1",
            "ADR001V5B_PROBE_GFXPROC tick=3 pid=501 name=allocator_host comm=hdf_devhost uid=3041 gid=3041 rss_kb=8000 threads=4",
            "ADR001V5B_PROBE_GFXPROC tick=3 pid=502 name=composer_host comm=hdf_devhost uid=3036 gid=3036 rss_kb=12000 threads=6",
            "ADR001V5B_PROBE_SA tick=3 said=10 ok=1 found=1 handle=42",
            "ADR001V5B_PROBE_HILOG ok=1 x_bytes=4096 persist_bytes=8192",
            "ADR001V5B_PROBE_FRAME exists=0 w=0 h=0 seq=0 bytes=0",
        ]) + "\n"
        res = v5b.analyze_v5b_attempt(ctrl, run_json, erofs_meta, "HOA_V5B_BUF HOA_V5B_CMP")
        self.assertTrue(res["passed"], [k for k, v in res["checks"].items() if not v])
        self.assertEqual(res["total_checks"], 33)

        bad = v5b.analyze_v5b_attempt(
            ctrl.replace("said=10 ok=1 found=1", "said=10 ok=1 found=0"),
            run_json, erofs_meta)
        self.assertFalse(bad["passed"])
        self.assertFalse(bad["checks"]["render_service_sa10_live"])


if __name__ == "__main__":
    unittest.main()
