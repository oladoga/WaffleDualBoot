"""Offline unit tests for ADR-001-V5d/V5e graphics stack, GUI isolation, and strict gating."""
import unittest
from pathlib import Path

from tools.vm_lab import v5b, v5d


class TestVmLabV5d(unittest.TestCase):
    def test_runner_v5_gui_isolation_audit(self):
        src = v5b.D / "runner_v5_gui.m"
        self.assertTrue(src.is_file())
        txt = src.read_text(encoding="utf-8")
        for req in (
            "enforcing=1",
            "readOnly:YES",
            "c.storageDevices.count != 5",
            "c.graphicsDevices.count != 1",
            "c.networkDevices.count != 0",
            "c.directorySharingDevices.count != 0",
            "c.usbControllers.count != 0",
            "VZVirtioGraphicsDeviceConfiguration",
            "VZVirtualMachineView",
        ):
            self.assertIn(req, txt, f"runner_v5_gui.m missing {req}")
        for forb in (
            "enforcing=0",
            "readOnly:NO",
            "VZVirtioNetworkDevice",
            "VZVirtioFileSystemDevice",
            "VZVirtioSocketDevice",
            "/Users/",
        ):
            self.assertNotIn(forb, txt, f"runner_v5_gui.m contains forbidden token {forb}")

    def test_egl_softpipe_and_musl_compat_sources(self):
        egl_src = (v5b.HAL_DIR / "ohos_egl_softpipe.c").read_text(encoding="utf-8")
        for req in (
            "EGL_PLATFORM_SURFACELESS_MESA",
            "EGL_NATIVE_BUFFER_OHOS",
            "OHOS_PIXEL_FMT_YCBCR_420_SP",
            "OHOS_PIXEL_FMT_YCRCB_420_SP",
            "GL_READ_FRAMEBUFFER_BINDING",
            "hoa_glEGLImageTargetTexture2DOES",
        ):
            self.assertIn(req, egl_src)
        self.assertNotIn("/Users/", egl_src)

        compat_src = (v5b.HAL_DIR / "mesa_musl_compat.c").read_text(encoding="utf-8")
        self.assertIn("void qsort_r(", compat_src)
        self.assertNotIn("/Users/", compat_src)

    def test_v5d_analyzer_rejects_empty_and_black_frames(self):
        erofs_meta = {
            slot: {"pinned_sha256": "a" * 64}
            for slot in ("system", "vendor", "sys_prod", "cust")
        }
        res = v5d.analyze_v5d_attempt("", {}, erofs_meta, "", None)
        self.assertFalse(res["passed"])
        self.assertFalse(res["checks"]["rendered_frame_png_captured_nonblack"])
        self.assertFalse(res["checks"]["composer_commits_and_fb0_scanout_live"])
        self.assertFalse(res["checks"]["render_service_sa10_registered_ready_and_stable"])

        # Black/near-black PNG must fail rendered_frame_png_captured_nonblack
        res2 = v5d.analyze_v5d_attempt(
            "", {}, erofs_meta, "",
            {"width": 360, "height": 640, "nonblack_pixels": 500},
        )
        self.assertFalse(res2["checks"]["rendered_frame_png_captured_nonblack"])

        # Rich non-black PNG passes rendered_frame_png_captured_nonblack
        res3 = v5d.analyze_v5d_attempt(
            "", {}, erofs_meta, "",
            {"width": 360, "height": 640, "nonblack_pixels": 85000},
        )
        self.assertTrue(res3["checks"]["rendered_frame_png_captured_nonblack"])


if __name__ == "__main__":
    unittest.main()
