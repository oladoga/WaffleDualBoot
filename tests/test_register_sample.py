#!/usr/bin/env python3
"""Synthetic tests for tools/register_sample.py (T14).

No real commercial sample is read or written here.  Every input is built in a
temporary directory; the repository register file is never touched.
"""

from __future__ import annotations

import json
import hashlib
import os
import shutil
import stat
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.elf_manifest import scan  # noqa: E402
from tools.register_sample import main  # noqa: E402

FIXED_TIME = "2026-12-13"


class RegisterBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.tree = self.base / "tree"
        self.tree.mkdir()
        (self.tree / "system/bin").mkdir(parents=True)
        (self.tree / "system/etc").mkdir(parents=True)
        (self.tree / "system/bin/init").write_bytes(b"\x7fELF synthetic init\n")
        (self.tree / "system/etc/init.cfg").write_text("service x /bin/y\n")
        self.out = self.base / "register.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def args(self, **overrides: object) -> list[str]:
        values: dict[str, object] = {
            "input": str(self.tree),
            "scope": "STATIC_ANALYSIS_ONLY",
            "kind": "TREE",
            "sample_id": "synth",
            "donor": "Synthetic Donor",
            "version": "1.0-test",
            "source": "synthetic fixture, not a real package",
            "trace": "built by tests/test_register_sample.py",
            "registered_at": FIXED_TIME,
            "out": str(self.out),
        }
        values.update(overrides)
        argv = ["--check"]
        for key, value in values.items():
            if value is None:
                continue
            if key == "replace":
                if value:
                    argv.append("--replace")
                continue
            argv.extend(["--" + key.replace("_", "-"), str(value)])
        return argv

    def register(self, **overrides: object) -> int:
        return main(self.args(**overrides))

    def sample(self) -> dict:
        data = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(len(data["samples"]), 1)
        return data["samples"][0]


class AuthorizationTests(RegisterBase):
    def test_missing_authorization_returns_20_without_touching_input(self) -> None:
        with mock.patch("tools.register_sample.os.open") as opened, mock.patch(
            "tools.register_sample.os.lstat"
        ) as lstat:
            self.assertEqual(main(["--check", "--input", str(self.tree), "--out", str(self.out)]), 20)
            opened.assert_not_called()
            lstat.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_missing_input_returns_20(self) -> None:
        self.assertEqual(main(["--check", "--out", str(self.out)]), 20)
        self.assertFalse(self.out.exists())

    def test_disallowed_scope_returns_21_before_read(self) -> None:
        with mock.patch("tools.register_sample._scan_tree") as scan_mock:
            self.assertEqual(self.register(scope="RUN_ON_DEVICE"), 21)
            scan_mock.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_kind_mismatch_returns_22(self) -> None:
        self.assertEqual(self.register(kind="OTA"), 22)
        self.assertFalse(self.out.exists())

    def test_missing_metadata_returns_28(self) -> None:
        self.assertEqual(self.register(donor=None), 28)
        self.assertFalse(self.out.exists())


class TreeRegistrationTests(RegisterBase):
    def test_tree_success_is_desensitised_and_eligible_for_t15(self) -> None:
        self.assertEqual(self.register(), 0)
        sample = self.sample()
        self.assertEqual(sample["input_type"], "TREE")
        self.assertEqual(sample["scope"], "STATIC_ANALYSIS_ONLY")
        self.assertEqual(sample["signature_verification"], "NOT_VERIFIED")
        self.assertFalse(sample["self_hash_is_signature"])
        self.assertEqual(sample["digest_verification"], "SELF_COMPUTED_ONLY")
        self.assertTrue(sample["input_path_recorded"] is False)
        self.assertTrue(sample["t15_eligible"])
        self.assertEqual(sample["next_step"], "T15")
        self.assertRegex(sample["sha256"], r"^[a-f0-9]{64}$")
        self.assertEqual(sample["file_count"], 2)
        expected = scan(self.tree, 64 << 20, 256 << 20, strict=True)
        self.assertEqual(sample["sha256"], expected["input_root_hash"])
        text = self.out.read_text(encoding="utf-8")
        self.assertNotIn(str(self.tree), text)
        self.assertNotIn("/Users/", text)
        self.assertNotIn("/private/", text)

    def test_two_runs_are_byte_identical(self) -> None:
        self.assertEqual(self.register(), 0)
        first = self.out.read_bytes()
        self.assertEqual(self.register(), 0)
        self.assertEqual(first, self.out.read_bytes())

    def test_register_conflict_requires_replace(self) -> None:
        self.assertEqual(self.register(), 0)
        first = self.out.read_bytes()
        (self.tree / "system/etc/init.cfg").write_text("changed\n")
        self.assertEqual(self.register(), 29)
        self.assertEqual(first, self.out.read_bytes())
        self.assertEqual(self.register(replace=True), 0)
        self.assertNotEqual(first, self.out.read_bytes())

    def test_trusted_digest_match_and_conflict(self) -> None:
        digest = scan(self.tree, 64 << 20, 256 << 20, strict=True)["input_root_hash"]
        wrong = "0" * 64
        self.assertEqual(
            self.register(trusted_digest=wrong, trusted_digest_source="prior manifest"),
            25,
        )
        self.assertFalse(self.out.exists())
        self.assertEqual(
            self.register(trusted_digest=digest, trusted_digest_source="prior manifest"),
            0,
        )
        sample = self.sample()
        self.assertEqual(sample["digest_verification"], "MATCHED_PROVIDED_DIGEST")
        self.assertTrue(sample["trusted_digest"]["match"])
        self.assertEqual(sample["trusted_digest"]["sha256"], digest)

    def test_symlink_escape_returns_27(self) -> None:
        outside = self.base / "outside.bin"
        outside.write_bytes(b"secret")
        (self.tree / "leak").symlink_to(outside)
        self.assertEqual(self.register(), 27)
        self.assertFalse(self.out.exists())

    def test_directory_symlink_escape_returns_27(self) -> None:
        outside = self.base / "outside-dir"
        outside.mkdir()
        (outside / "secret.bin").write_bytes(b"secret")
        (self.tree / "leakdir").symlink_to(outside, target_is_directory=True)
        self.assertEqual(self.register(), 27)
        self.assertFalse(self.out.exists())

    def test_internal_symlink_tree_is_not_registered_as_usable(self) -> None:
        (self.tree / "system/etc/alias").symlink_to(
            self.tree / "system/etc/init.cfg"
        )
        self.assertEqual(self.register(), 27)
        self.assertFalse(self.out.exists())

    def test_empty_tree_is_not_registered_as_usable(self) -> None:
        empty = self.base / "empty-tree"
        empty.mkdir()
        self.assertEqual(self.register(input=str(empty)), 28)
        self.assertFalse(self.out.exists())

    def test_unreadable_file_is_not_registered_as_usable(self) -> None:
        (self.tree / "system/etc/locked.bin").write_bytes(b"x")
        real_open = os.open

        def deny(path, *args, **kwargs):
            if str(path).endswith("locked.bin"):
                raise PermissionError(13, "Permission denied", str(path))
            return real_open(path, *args, **kwargs)

        with mock.patch("tools.elf_manifest.os.open", side_effect=deny):
            self.assertEqual(self.register(), 27)
        self.assertFalse(self.out.exists())

    def test_replacement_during_scan_is_not_registered_as_usable(self) -> None:
        target = self.tree / "system/etc/swap.bin"
        target.write_bytes(b"old")
        real_open = os.open

        def swap(path, *args, **kwargs):
            if str(path).endswith("swap.bin"):
                fresh = self.tree / "system/etc/swap.new"
                fresh.write_bytes(b"new")
                os.replace(fresh, target)
            return real_open(path, *args, **kwargs)

        with mock.patch("tools.elf_manifest.os.open", side_effect=swap):
            self.assertEqual(self.register(), 27)
        self.assertFalse(self.out.exists())

    def test_top_level_symlink_returns_27(self) -> None:
        alias = self.base / "alias"
        alias.symlink_to(self.tree)
        self.assertEqual(self.register(input=str(alias)), 27)
        self.assertFalse(self.out.exists())

    def test_fifo_returns_27(self) -> None:
        os.mkfifo(self.tree / "pipe")
        self.assertEqual(self.register(), 27)
        self.assertFalse(self.out.exists())

    def test_dotdot_returns_27_before_open(self) -> None:
        with mock.patch(
            "tools.elf_manifest.os.walk",
            return_value=[(str(self.tree.resolve()), [], [".."])],
        ), mock.patch("tools.register_sample.os.open") as opened:
            self.assertEqual(self.register(), 27)
            opened.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_limit_exceeded_returns_23(self) -> None:
        (self.tree / "big.bin").write_bytes(b"x" * 128)
        self.assertEqual(self.register(max_file_bytes=16), 23)
        self.assertFalse(self.out.exists())

    def test_tree_requires_trace(self) -> None:
        self.assertEqual(self.register(trace=None), 28)
        self.assertFalse(self.out.exists())

    def test_private_path_metadata_returns_26(self) -> None:
        self.assertEqual(self.register(trace="extracted into /Users/somebody/tree"), 26)
        self.assertFalse(self.out.exists())

    def test_emulator_is_control_only(self) -> None:
        self.assertEqual(self.register(kind="EMULATOR", sample_id="emu"), 0)
        sample = self.sample()
        self.assertFalse(sample["t15_eligible"])
        self.assertTrue(sample["comparison_only"])
        self.assertEqual(sample["next_step"], "CONTROL_ONLY")


class OtaRegistrationTests(RegisterBase):
    def make_ota(self, size: int = 9 * 1024 * 1024) -> Path:
        path = self.base / "update.bin"
        pattern = b"0123456789abcdef"
        with path.open("wb") as handle:
            written = 0
            while written < size:
                handle.write(pattern[: size - written])
                written += min(len(pattern), size - written)
        self.assertEqual(path.stat().st_size, size)
        return path

    def test_ota_is_chunked_and_not_eligible_for_t15(self) -> None:
        ota = self.make_ota()
        self.assertEqual(self.register(input=str(ota), kind="OTA", trace=None), 0)
        sample = self.sample()
        self.assertEqual(sample["hash_scope"], "WHOLE_FILE_CHUNKED")
        self.assertFalse(sample["t15_eligible"])
        self.assertEqual(sample["next_step"], "BLOCKED_NEED_EXTRACTED_TREE")
        self.assertEqual(sample["bytes"], ota.stat().st_size)
        self.assertEqual(sample["chunk_size_bytes"], 4 << 20)
        self.assertEqual(len(sample["chunk_hashes"]), 3)
        self.assertEqual(sample["archive"]["container"], "OPAQUE")
        data = ota.read_bytes()
        expected = [
            hashlib.sha256(data[i : i + (4 << 20)]).hexdigest()
            for i in range(0, len(data), 4 << 20)
        ]
        self.assertEqual(sample["chunk_hashes"], expected)

    def _zip(self, entries) -> Path:
        path = self.base / "pkg.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name, data, mode in entries:
                info = zipfile.ZipInfo(name)
                info.external_attr = (mode & 0xFFFF) << 16
                archive.writestr(info, data)
        return path

    def _expect_archive_rejected(self, path: Path) -> None:
        self.assertEqual(self.register(input=str(path), kind="OTA", trace=None), 24)
        self.assertFalse(self.out.exists())

    def test_zip_traversal_is_rejected(self) -> None:
        self._expect_archive_rejected(self._zip([("../../escape", b"x", 0o100644)]))

    def test_zip_duplicate_is_rejected(self) -> None:
        path = self._zip([("a.bin", b"x", 0o100644), ("a.bin", b"y", 0o100644)])
        self._expect_archive_rejected(path)

    def test_zip_symlink_member_is_rejected(self) -> None:
        self._expect_archive_rejected(
            self._zip([("link", b"/etc/passwd", stat.S_IFLNK | 0o777)])
        )

    def test_zip_encrypted_member_is_rejected(self) -> None:
        path = self._zip([("secret.bin", b"payload", 0o100644)])
        blob = bytearray(path.read_bytes())
        for magic, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            pos = blob.find(magic)
            self.assertGreaterEqual(pos, 0)
            flags = struct.unpack_from("<H", blob, pos + offset)[0] | 0x1
            struct.pack_into("<H", blob, pos + offset, flags)
        path.write_bytes(blob)
        self._expect_archive_rejected(path)


class CliSurfaceTests(unittest.TestCase):
    def test_check_without_arguments_returns_20(self) -> None:
        self.assertEqual(main(["--check"]), 20)


if __name__ == "__main__":
    unittest.main()
