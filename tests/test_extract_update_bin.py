#!/usr/bin/env python3
"""Synthetic-container tests for tools/extract_update_bin.py (no commercial data)."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.extract_update_bin import EXIT_BLOCKED, EXIT_OK, main  # noqa: E402


def build_container(components, *, magic=b"hisi", tamper=False):
    table = bytearray()
    payload = bytearray()
    for name, size in components:
        record = bytearray(87)
        encoded = name.encode("ascii")
        record[: len(encoded)] = encoded
        record[47:55] = struct.pack("<Q", size)
        table += record
        payload += bytes((i * 7 + 3) & 0xFF for i in range(size))
    header = bytearray(180)
    header[12:16] = magic
    header[178:180] = struct.pack("<H", len(table))
    tail = b"\x00" * 16 + struct.pack("<H", 8) + struct.pack("<I", 32) + b"\xAB" * 32
    blob = bytes(header) + bytes(table) + tail + bytes(payload)
    if tamper:
        blob += b"\x00"
    return blob


def make_zip(path: Path, blob: bytes) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("update.bin", blob)
    return path


class ExtractorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.blob = build_container([("system", 4096), ("boot", 1024), ("vendor", 512)])
        self.zip = make_zip(self.root / "pkg.zip", self.blob)

    def tearDown(self):
        self.tmp.cleanup()

    def test_list(self):
        buf = io.StringIO()
        old, sys.stdout = sys.stdout, buf
        try:
            rc = main(["--zip", str(self.zip), "--list", "--json"])
        finally:
            sys.stdout = old
        self.assertEqual(rc, EXIT_OK)
        data = json.loads(buf.getvalue())
        self.assertEqual([c["name"] for c in data["components"]], ["system", "boot", "vendor"])
        self.assertEqual(data["components"][0]["bytes"], 4096)
        self.assertEqual(data["components"][0]["offset"], data["data0"])
        self.assertEqual(
            data["components"][1]["offset"], data["data0"] + 4096
        )

    def test_extract_bytes_and_hash(self):
        out = self.root / "out"
        buf = io.StringIO()
        old, sys.stdout = sys.stdout, buf
        try:
            rc = main([
                "--zip", str(self.zip), "--out", str(out),
                "--component", "vendor", "--component", "system", "--json",
            ])
        finally:
            sys.stdout = old
        self.assertEqual(rc, EXIT_OK)
        result = json.loads(buf.getvalue())
        for entry in result["components"]:
            data = (out / f"{entry['name']}.img").read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), entry["sha256"])
            self.assertEqual(len(data), entry["bytes"])
        self.assertFalse((out / "boot.img").exists())

    def test_verify_writes_nothing(self):
        out = self.root / "never"
        buf = io.StringIO()
        old, sys.stdout = sys.stdout, buf
        try:
            rc = main(["--zip", str(self.zip), "--verify", "--out", str(out), "--component", "system"])
        finally:
            sys.stdout = old
        self.assertEqual(rc, EXIT_OK)
        self.assertFalse(out.exists())

    def test_bad_magic(self):
        bad = make_zip(self.root / "bad.zip", build_container([("system", 16)], magic=b"nope"))
        self.assertEqual(main(["--zip", str(bad), "--list"]), EXIT_BLOCKED)

    def test_size_mismatch(self):
        bad = make_zip(self.root / "tampered.zip", build_container([("system", 16)], tamper=True))
        self.assertEqual(main(["--zip", str(bad), "--list"]), EXIT_BLOCKED)

    def test_unsafe_name(self):
        bad = make_zip(self.root / "evil.zip", build_container([("../evil", 16)]))
        self.assertEqual(main(["--zip", str(bad), "--list"]), EXIT_BLOCKED)

    def test_duplicate_name(self):
        bad = make_zip(self.root / "dup.zip", build_container([("system", 16), ("system", 16)]))
        self.assertEqual(main(["--zip", str(bad), "--list"]), EXIT_BLOCKED)

    def test_unknown_component(self):
        rc = main(["--zip", str(self.zip), "--out", str(self.root / "o"), "--component", "nope"])
        self.assertEqual(rc, EXIT_BLOCKED)

    def test_refuse_git_worktree(self):
        repo = self.root / "repo"
        (repo / ".git").mkdir(parents=True)
        rc = main(["--zip", str(self.zip), "--out", str(repo / "out"), "--component", "system"])
        self.assertEqual(rc, EXIT_BLOCKED)
        self.assertFalse((repo / "out").exists())

    def test_missing_update_bin(self):
        bad = self.root / "empty.zip"
        with zipfile.ZipFile(bad, "w") as zf:
            zf.writestr("readme.txt", "nope")
        self.assertEqual(main(["--zip", str(bad), "--list"]), EXIT_BLOCKED)


if __name__ == "__main__":
    unittest.main()
