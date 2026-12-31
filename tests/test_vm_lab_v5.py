#!/usr/bin/env python3
"""Offline unit tests for ADR-001-V5a VirtIO-GPU + native EROFS harness."""
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tests.test_vm_lab_v4 import _good_v4_serial  # noqa: E402
from tools.vm_lab import v5  # noqa: E402


def _good_v5_serial() -> str:
    extra = "\n".join([
        "ADR001V5_INIT_DRM open_ok=1 driver=virtio_gpu ver_ok=1 res_ok=1 crtcs=1 conns=1 conn_status=1 mode=720x1280 dumb_ok=1 prime_ok=1 fb_ok=1 crtc_ok=1",
        "ADR001V5_INIT_FBDEV open_ok=1 vinfo_ok=1 xres=720 yres=1280 bpp=32",
        "ADR001V5_INIT_DMAHEAP open_ok=1 alloc_ok=1 mmap_rw_ok=1",
        "ADR001V5_PROBE_SYSGFX drm_status=connected drm_mode=720x1280 fb_vsize=720,1280 dma_heap_dev=252:0",
        "ADR001V4_PROBE_CHR path=/dev/dri/card0 exists=0 errno=13",
        "ADR001V4_PROBE_CHR path=/dev/graphics/fb0 exists=0 errno=13",
        "ADR001V4_PROBE_CHR path=/dev/dma_heap/system exists=0 errno=13",
        "ADR001V5_PROBE_HILOG_GFX ok=1 bytes=1234",
    ]) + "\n"
    return extra + _good_v4_serial()


class TestVmLabV5(unittest.TestCase):
    def test_runner_v5_audit_and_compile(self):
        with tempfile.TemporaryDirectory() as td:
            audit = v5.compile_runner_v5(Path(td) / "runner_v5")
        self.assertTrue(audit["enforcing_1"])
        self.assertTrue(audit["readonly_quad_erofs_disks"])
        self.assertEqual(audit["virtio_gpu_scanout"], "720x1280")
        self.assertTrue(audit["zero_network_shares_usb"])

    def test_v5_init_compiles_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            data = v5.compile_v5_init(Path(td) / "v5_init")
        self.assertGreater(len(data), 4096)
        self.assertLess(len(data), 131072)

    def test_v5_analyze_positive_and_negative(self):
        good = _good_v5_serial()
        res = v5.analyze_serial(good.encode("utf-8"))
        self.assertTrue(res["all_checks_passed"], f"failed: {res['checks']}")

        bad_drm = good.replace("crtc_ok=1", "crtc_ok=0")
        self.assertFalse(v5.analyze_serial(bad_drm.encode("utf-8"))["checks"]["virtio_gpu_drm_kms_720x1280_live"])

        bad_fb = good.replace("bpp=32", "bpp=16")
        self.assertFalse(v5.analyze_serial(bad_fb.encode("utf-8"))["checks"]["virtio_gpu_fbdev_720x1280x32"])

        bad_dma = good.replace("alloc_ok=1", "alloc_ok=0")
        self.assertFalse(v5.analyze_serial(bad_dma.encode("utf-8"))["checks"]["dma_heap_system_alloc_mmap_ok"])

        bad_node = good.replace("path=/dev/dri/card0 exists=0 errno=13", "path=/dev/dri/card0 exists=0 errno=2")
        self.assertFalse(v5.analyze_serial(bad_node.encode("utf-8"))["checks"]["postboot_sysfs_and_selinux_gated_gfx_nodes"])


if __name__ == "__main__":
    unittest.main()
