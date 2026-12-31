"""Offline unit tests for ADR-001-V5c PNG frame decoder and musl-clean VDI relocs."""
import base64
import tempfile
import unittest
from pathlib import Path

from tools.vm_lab import v5c


class TestVmLabV5c(unittest.TestCase):
    def test_extract_frame_png_from_payload(self):
        # 4x2 RGB24 synthetic test pattern
        rgb = bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255] * 2)
        b64 = base64.b64encode(rgb).decode("ascii")
        payload = f"noise\n===HOA_V5B_FRAME_B64_BEGIN w=4 h=2 seq=7===\n{b64}\n===HOA_V5B_FRAME_B64_END===\n"
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.png"
            meta = v5c.extract_frame_png_from_payload(payload, out)
            self.assertIsNotNone(meta)
            self.assertEqual(meta["width"], 4)
            self.assertEqual(meta["height"], 2)
            self.assertEqual(meta["seq"], 7)
            self.assertEqual(meta["nonblack_pixels"], 8)
            self.assertTrue(out.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))


if __name__ == "__main__":
    unittest.main()
