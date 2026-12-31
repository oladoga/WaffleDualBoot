#!/usr/bin/env python3
"""Tests for tools/elf_manifest.py using synthetic ELF64 fixtures only."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.elf_manifest import (  # noqa: E402
    Blocked,
    check_relative,
    main,
    parse_elf,
    scan,
)

ROOT = Path(__file__).resolve().parents[1]
SMOKE = ROOT / "artifacts/smoke/smoke_init"
SMOKE_BUILDER = ROOT / "tests/smoke/build_smoke.py"
FIXTURE = ROOT / "artifacts/ohos-public/openharmony_abi_fixture"
FIXTURE_BUILDER = ROOT / "tests/openharmony_Check/build_fixture.py"
SCHEMA = ROOT / "abi-analysis/ROOTFS-MANIFEST.schema.json"


def build_elf(interp: str | None = "/lib/ld-musl-aarch64.so.1",
              needed=("libc.so", "libm.so"), soname="libx.so", tls=False,
              features=b"", relr=b"") -> bytes:
    strtab = bytearray(b"\x00")
    offsets = {}

    def add(s):
        if s in offsets:
            return offsets[s]
        off = len(strtab)
        strtab.extend(s.encode() + b"\x00")
        offsets[s] = off
        return off

    needed_offs = [add(n) for n in needed]
    soname_off = add(soname) if soname else 0

    ehsize, phentsize = 64, 56
    phnum = 2 + (1 if interp else 0) + (1 if tls else 0)
    phoff = ehsize
    cur = phoff + phnum * phentsize
    interp_bytes = (interp.encode() + b"\x00") if interp else b""
    interp_off = cur
    cur += len(interp_bytes)
    cur = (cur + 7) & ~7
    strtab_off = cur
    cur += len(strtab)
    cur = (cur + 7) & ~7
    dyn_count = len(needed) + (1 if soname else 0) + 2 + 3 + (1 if tls else 0) + (3 if relr else 0) + 1
    dyn_off = cur
    cur += dyn_count * 16
    cur = (cur + 7) & ~7
    rela_off = cur
    cur += 2 * 24
    relr_off = cur
    cur += len(relr)
    total = cur + len(features)

    dyn = [(1, o) for o in needed_offs]
    if soname:
        dyn.append((14, soname_off))
    dyn += [
        (5, 0x10000 + strtab_off),
        (10, len(strtab)),
        (7, 0x10000 + rela_off),
        (8, 2 * 24),
        (9, 24),
    ]
    if tls:
        dyn.append((7, 0x10000))
    if relr:
        dyn += [(0x24, 0x10000 + relr_off), (0x23, len(relr)), (0x25, 8)]
    dyn.append((0, 0))
    assert len(dyn) == dyn_count, (len(dyn), dyn_count)

    data = bytearray(total)
    data[0:4] = b"\x7fELF"
    data[4] = 2
    data[5] = 1
    struct.pack_into("<HHI", data, 16, 3, 0xB7, 1)
    struct.pack_into("<Q", data, 24, 0x10000)
    struct.pack_into("<Q", data, 32, phoff)
    struct.pack_into("<H", data, 52, ehsize)
    struct.pack_into("<H", data, 54, phentsize)
    struct.pack_into("<H", data, 56, phnum)

    ph = phoff

    def phdr(ptype, flags, off, vaddr, filesz, align=0x1000):
        nonlocal ph
        struct.pack_into("<IIQQQQQQ", data, ph, ptype, flags, off, vaddr, vaddr, filesz, filesz, align)
        ph += phentsize

    phdr(1, 5, 0, 0x10000, total)
    if interp:
        phdr(3, 4, interp_off, 0x10000 + interp_off, len(interp_bytes))
    phdr(2, 6, dyn_off, 0x10000 + dyn_off, len(dyn) * 16)
    if tls:
        phdr(7, 4, 0, 0x10000, 0)

    if interp:
        data[interp_off:interp_off + len(interp_bytes)] = interp_bytes
    data[strtab_off:strtab_off + len(strtab)] = strtab
    for i, (tag, val) in enumerate(dyn):
        struct.pack_into("<QQ", data, dyn_off + i * 16, tag, val)
    for i, (off, info) in enumerate(((0x10000 + 8, (1 << 32) | 1027), (0x10000 + 16, (2 << 32) | 1026))):
        struct.pack_into("<QQq", data, rela_off + i * 24, off, info, 0)
    if relr:
        data[relr_off:relr_off + len(relr)] = relr
    if features:
        data[total - len(features):total] = features
    return bytes(data)

class ParseTests(unittest.TestCase):
    def test_header_and_dynamic(self):
        elf = build_elf()
        out = parse_elf(elf)
        self.assertEqual(out["elf_class"], "ELF64")
        self.assertEqual(out["machine"], "AArch64")
        self.assertEqual(out["elf_type"], "DYN")
        self.assertEqual(out["pt_interp"], "/lib/ld-musl-aarch64.so.1")
        self.assertEqual(out["dt_needed"], ["libc.so", "libm.so"])
        self.assertEqual(out["soname"], "libx.so")
        self.assertFalse(out["tls_segment"])
        self.assertEqual(out["reloc_summary"]["total"], 2)
        names = {t["type"]: t["count"] for t in out["reloc_summary"]["types"]}
        self.assertEqual(names["R_AARCH64_RELATIVE"], 1)
        self.assertEqual(names["R_AARCH64_JUMP_SLOT"], 1)

    def test_relr_bitmap_counting(self):
        relr = struct.pack("<QQ", 0x10008, (1 << 0) | (1 << 1) | (1 << 3))
        out = parse_elf(build_elf(relr=relr))
        types = {t["type"]: t["count"] for t in out["reloc_summary"]["types"]}
        self.assertEqual(types["R_AARCH64_RELR"], 3)
        self.assertEqual(out["reloc_summary"]["total"], 5)

    def test_tls_and_sensitive_features(self):
        out = parse_elf(
            build_elf(
                tls=True,
                features=(
                    b"/dev/binder\x00/dev/access_token_id\x00/dev/hdf\x00"
                    b"mount\x00reboot\x00init_module\x00ptrace\x00"
                    b"seccomp\x00/proc/sys\x00"
                ),
            )
        )
        self.assertTrue(out["tls_segment"])
        self.assertTrue(all(out["features"].values()), out["features"])


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        self.root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_deterministic_bytes(self):
        (self.root / "libx.so").write_bytes(build_elf())
        (self.root / "readme.txt").write_text("hello\n")
        a = json.dumps(scan(self.root, 1 << 20, 1 << 20, strict=True), sort_keys=True, indent=2)
        b = json.dumps(scan(self.root, 1 << 20, 1 << 20, strict=True), sort_keys=True, indent=2)
        self.assertEqual(a, b)
        self.assertIn('"kind": "elf"', a)

    def test_total_budget(self):
        (self.root / "a.bin").write_bytes(b"x" * 64)
        (self.root / "b.bin").write_bytes(b"y" * 64)
        with self.assertRaises(Blocked):
            scan(self.root, 1 << 20, 100, strict=True)
        out = scan(self.root, 1 << 20, 100, strict=False)
        self.assertEqual(out["limits"]["scanned_bytes"], 64)
        self.assertEqual(len(out["limits"]["skipped"]), 1)

    def test_symlink_escape(self):
        outside = Path(self.tmp.name) / "outside.txt"
        outside.write_text("secret")
        (self.root / "link").symlink_to(outside)
        with self.assertRaises(Blocked):
            scan(self.root, 1 << 20, 1 << 20, strict=True)

    def test_fifo_rejected(self):
        os.mkfifo(self.root / "pipe")
        with self.assertRaises(Blocked):
            scan(self.root, 1 << 20, 1 << 20, strict=True)

    def test_socket_rejected(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(str(self.root / "sock"))
            with self.assertRaises(Blocked):
                scan(self.root, 1 << 20, 1 << 20, strict=True)
        finally:
            sock.close()

    def test_dotdot_rejected(self):
        with self.assertRaises(Blocked):
            check_relative("/system/lib/../../etc/passwd")

    def test_cli_exit_codes(self):
        (self.root / "big.bin").write_bytes(b"z" * 128)
        self.assertEqual(main(["--root", str(self.root), "--max-file-bytes", "16"]), 20)
        self.assertEqual(
            main(["--root", str(self.root), "--max-file-bytes", "16", "--allow-skip", "--out", str(Path(self.tmp.name) / "m.json")]),
            0,
        )
        manifest = json.loads((Path(self.tmp.name) / "m.json").read_text())
        self.assertEqual(manifest["limits"]["skipped"][0]["reason"], "TOO_LARGE")

    def test_root_hash_changes_with_content(self):
        (self.root / "a").write_text("one")
        h1 = scan(self.root, 1 << 20, 1 << 20, strict=True)["input_root_hash"]
        (self.root / "a").write_text("two")
        h2 = scan(self.root, 1 << 20, 1 << 20, strict=True)["input_root_hash"]
        self.assertNotEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_internal_symlink_is_recorded_not_followed(self):
        (self.root / "target.txt").write_text("payload")
        (self.root / "alias").symlink_to(self.root / "target.txt")
        out = scan(self.root, 1 << 20, 1 << 20, strict=True)
        self.assertEqual([f["path"] for f in out["files"]], ["/target.txt"])
        self.assertEqual(
            out["limits"]["skipped"],
            [{"path": "/alias", "reason": "NOT_REGULAR"}],
        )

    def test_directory_symlink_escape_is_rejected_and_not_followed(self):
        outside = Path(self.tmp.name) / "outside-dir"
        outside.mkdir()
        (outside / "secret.txt").write_text("secret")
        (self.root / "linkdir").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(Blocked):
            scan(self.root, 1 << 20, 1 << 20, strict=True)
        out = scan(self.root, 1 << 20, 1 << 20, strict=False)
        self.assertEqual(out["files"], [])
        self.assertEqual(
            out["limits"]["skipped"],
            [{"path": "/linkdir", "reason": "SYMLINK_ESCAPE"}],
        )
        self.assertNotIn("secret", json.dumps(out))

    def test_internal_directory_symlink_is_recorded_not_followed(self):
        (self.root / "real").mkdir()
        (self.root / "real" / "a.txt").write_text("a")
        (self.root / "alias").symlink_to(
            self.root / "real", target_is_directory=True
        )
        out = scan(self.root, 1 << 20, 1 << 20, strict=True)
        self.assertEqual([f["path"] for f in out["files"]], ["/real/a.txt"])
        self.assertEqual(
            out["limits"]["skipped"],
            [{"path": "/alias", "reason": "NOT_REGULAR"}],
        )

    def test_unreadable_file_strict_rejects_and_non_strict_records(self):
        (self.root / "locked.bin").write_bytes(b"x")
        real_open = os.open

        def deny(path, *args, **kwargs):
            if str(path).endswith("locked.bin"):
                raise PermissionError(13, "Permission denied", str(path))
            return real_open(path, *args, **kwargs)

        with mock.patch("tools.elf_manifest.os.open", side_effect=deny):
            with self.assertRaises(Blocked):
                scan(self.root, 1 << 20, 1 << 20, strict=True)
            out = scan(self.root, 1 << 20, 1 << 20, strict=False)
        self.assertEqual(out["files"], [])
        self.assertEqual(
            out["limits"]["skipped"],
            [{"path": "/locked.bin", "reason": "UNREADABLE"}],
        )

    def test_unreadable_directory_strict_rejects(self):
        def fake_walk(root, followlinks=False, onerror=None):
            onerror(PermissionError(13, "Permission denied", str(root / "denied")))
            return iter(())

        with mock.patch("tools.elf_manifest.os.walk", side_effect=fake_walk):
            with self.assertRaises(Blocked):
                scan(self.root, 1 << 20, 1 << 20, strict=True)
            out = scan(self.root, 1 << 20, 1 << 20, strict=False)
        self.assertEqual(
            out["limits"]["skipped"],
            [{"path": "/denied", "reason": "UNREADABLE"}],
        )

    def test_replacement_during_scan_strict_rejects_and_non_strict_records(self):
        target = self.root / "swap.bin"
        target.write_bytes(b"old")
        real_open = os.open

        def swap(path, *args, **kwargs):
            if str(path).endswith("swap.bin"):
                fresh = self.root / "swap.new"
                fresh.write_bytes(b"new")
                os.replace(fresh, target)
            return real_open(path, *args, **kwargs)

        with mock.patch("tools.elf_manifest.os.open", side_effect=swap):
            with self.assertRaises(Blocked):
                scan(self.root, 1 << 20, 1 << 20, strict=True)
            out = scan(self.root, 1 << 20, 1 << 20, strict=False)
        self.assertEqual(out["files"], [])
        self.assertEqual(
            out["limits"]["skipped"],
            [{"path": "/swap.bin", "reason": "CHANGED_DURING_SCAN"}],
        )


def _ensure_artifacts() -> None:
    """Build the T06/T12 samples through their own scripts when missing."""
    if not SMOKE.is_file():
        subprocess.run([sys.executable, str(SMOKE_BUILDER)], cwd=ROOT, check=True)
    if not FIXTURE.is_file():
        subprocess.run([sys.executable, str(FIXTURE_BUILDER)], cwd=ROOT, check=True)


class RealSampleTests(unittest.TestCase):
    """T13 acceptance: T06 + T12 samples and synthetic library in one tree."""

    @classmethod
    def setUpClass(cls) -> None:
        _ensure_artifacts()
        cls.tmp = tempfile.mkdtemp(prefix="hoa-t13-")
        cls.root = Path(cls.tmp) / "root"
        cls.out = Path(cls.tmp) / "out"
        cls.out.mkdir()
        (cls.root / "system/bin").mkdir(parents=True)
        (cls.root / "system/lib64").mkdir(parents=True)
        (cls.root / "system/etc").mkdir(parents=True)
        shutil.copy2(SMOKE, cls.root / "system/bin/smoke_init")
        shutil.copy2(FIXTURE, cls.root / "system/lib64/openharmony_abi_fixture")
        relr = struct.pack("<QQ", 0x10008, (1 << 0) | (1 << 2))
        (cls.root / "system/lib64/libfake.so").write_bytes(
            build_elf(
                interp="/system/bin/linker64",
                needed=("libc.so", "liblog.so", "libm.so"),
                soname="libfake.so",
                tls=True,
                relr=relr,
            )
        )
        # ELF magic but truncated: must be recorded, never crash the scan.
        (cls.root / "system/lib64/libbroken.so").write_bytes(
            b"\x7fELF\x02\x01\x01" + b"\x00" * 8
        )
        (cls.root / "system/etc/motd.txt").write_text("hello t13\n")
        (cls.root / "system/etc/blob.bin").write_bytes(bytes(range(256)) * 2)
        cls.args = [
            "--root",
            str(cls.root),
            "--source-kind",
            "PUBLIC_FIXTURE",
            "--sample-id",
            "t13-acceptance",
        ]

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _run(self, name: str) -> bytes:
        out = self.out / name
        self.assertEqual(main([*self.args, "--out", str(out)]), 0)
        return out.read_bytes()

    def test_two_cli_runs_are_byte_identical(self) -> None:
        first = self._run("one.json")
        second = self._run("two.json")
        self.assertEqual(first, second)
        self.assertGreater(len(first), 0)

    def test_manifest_reports_real_sample_structure(self) -> None:
        manifest = json.loads(self._run("manifest.json"))
        self.assertEqual(manifest["schema_version"], "1.0")
        self.assertEqual(manifest["source_kind"], "PUBLIC_FIXTURE")
        self.assertEqual(manifest["sample_id"], "t13-acceptance")
        self.assertRegex(manifest["input_root_hash"], r"^[a-f0-9]{64}$")
        files = {f["path"]: f for f in manifest["files"]}
        self.assertEqual(
            sorted(files),
            [
                "/system/bin/smoke_init",
                "/system/etc/blob.bin",
                "/system/etc/motd.txt",
                "/system/lib64/libbroken.so",
                "/system/lib64/libfake.so",
                "/system/lib64/openharmony_abi_fixture",
            ],
        )
        # Every entry: normalised path, size, mode, digest, type.
        for path, entry in files.items():
            source = self.root / path.lstrip("/")
            self.assertEqual(entry["bytes"], source.stat().st_size)
            self.assertRegex(entry["mode"], r"^[0-7]{4}$")
            self.assertEqual(entry["sha256"], hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertIn(entry["kind"], ("elf", "text", "data", "other"))

        # T06: static, no interpreter, no dynamic dependencies.
        smoke = files["/system/bin/smoke_init"]["elf"]
        self.assertEqual(smoke["elf_type"], "EXEC")
        self.assertEqual(smoke["machine"], "AArch64")
        self.assertEqual(smoke["entry"], "0x204150")
        self.assertIsNone(smoke["pt_interp"])
        self.assertEqual(smoke["dt_needed"], [])
        self.assertFalse(smoke["tls_segment"])
        self.assertFalse(any(s["rwx"] for s in smoke["load_segments"]))

        # T12: PIE with PT_INTERP, three DT_NEEDED, TLS and real relocations.
        fixture = files["/system/lib64/openharmony_abi_fixture"]["elf"]
        self.assertEqual(fixture["elf_type"], "DYN")
        self.assertEqual(fixture["pt_interp"], "/system/bin/linker64")
        self.assertEqual(fixture["dt_needed"], ["libc.so", "libdl.so", "libm.so"])
        self.assertTrue(fixture["tls_segment"])
        relocs = {r["type"]: r["count"] for r in fixture["reloc_summary"]["types"]}
        self.assertEqual(relocs["R_AARCH64_JUMP_SLOT"], 9)
        self.assertEqual(relocs["R_AARCH64_RELR"], 4)
        self.assertEqual(fixture["reloc_summary"]["total"], 13)
        self.assertFalse(any(s["rwx"] for s in fixture["load_segments"]))

        # Synthetic shared library keeps SONAME/TLS/needed and RELR coverage.
        fake = files["/system/lib64/libfake.so"]["elf"]
        self.assertEqual(fake["soname"], "libfake.so")
        self.assertTrue(fake["tls_segment"])
        self.assertEqual(fake["pt_interp"], "/system/bin/linker64")
        self.assertEqual(fake["dt_needed"], ["libc.so", "liblog.so", "libm.so"])

        # Truncated ELF magic must not be presented as a parsed ELF.
        broken = files["/system/lib64/libbroken.so"]
        self.assertNotEqual(broken["kind"], "elf")
        self.assertNotIn("elf", broken)

    def test_input_root_hash_is_self_consistent(self) -> None:
        manifest = json.loads(self._run("hash.json"))
        recomputed = hashlib.sha256(
            "".join(
                f"{f['path']}\0{f['bytes']}\0{f['sha256']}\n"
                for f in manifest["files"]
            ).encode()
        ).hexdigest()
        self.assertEqual(manifest["input_root_hash"], recomputed)

    def test_output_matches_schema_shape(self) -> None:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        required = set(schema["required"])
        elf_required = set(schema["definitions"]["elf"]["required"])
        manifest = json.loads(self._run("schema.json"))
        self.assertTrue(required <= set(manifest))
        self.assertIn(
            manifest["source_kind"], schema["properties"]["source_kind"]["enum"]
        )
        self.assertEqual(
            set(schema["properties"]["files"]["items"]["required"]),
            {"path", "bytes", "mode", "sha256", "kind"},
        )
        for entry in manifest["files"]:
            self.assertTrue(entry["path"].startswith("/"))
            self.assertIn(entry["kind"], ("elf", "text", "data", "other"))
            if "elf" in entry:
                self.assertTrue(elf_required <= set(entry["elf"]))
                self.assertIn(
                    entry["elf"]["elf_type"],
                    schema["definitions"]["elf"]["properties"]["elf_type"]["enum"],
                )
                for feature in schema["definitions"]["elf"]["properties"]["features"]["required"]:
                    self.assertIsInstance(entry["elf"]["features"][feature], bool)


class CliRejectionTests(unittest.TestCase):
    """Every hard rejection must happen before reading and exit non-zero."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "root"
        self.root.mkdir()
        self.out = self.base / "manifest.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _expect_blocked(self, extra=()) -> None:
        self.assertEqual(
            main(["--root", str(self.root), "--out", str(self.out), *extra]),
            20,
        )
        self.assertFalse(self.out.exists())

    def test_symlink_escape_exits_nonzero_without_output(self) -> None:
        outside = self.base / "outside.txt"
        outside.write_text("secret")
        (self.root / "link").symlink_to(outside)
        self._expect_blocked()

    def test_directory_symlink_escape_exits_nonzero_without_output(self) -> None:
        outside = self.base / "outside-dir"
        outside.mkdir()
        (outside / "secret.txt").write_text("secret")
        (self.root / "linkdir").symlink_to(outside, target_is_directory=True)
        self._expect_blocked()

    def test_unreadable_file_exits_nonzero_without_output(self) -> None:
        (self.root / "locked.bin").write_bytes(b"x")
        real_open = os.open

        def deny(path, *args, **kwargs):
            if str(path).endswith("locked.bin"):
                raise PermissionError(13, "Permission denied", str(path))
            return real_open(path, *args, **kwargs)

        with mock.patch("tools.elf_manifest.os.open", side_effect=deny):
            self._expect_blocked()

    def test_replacement_during_scan_exits_nonzero_without_output(self) -> None:
        target = self.root / "swap.bin"
        target.write_bytes(b"old")
        real_open = os.open

        def swap(path, *args, **kwargs):
            if str(path).endswith("swap.bin"):
                fresh = self.root / "swap.new"
                fresh.write_bytes(b"new")
                os.replace(fresh, target)
            return real_open(path, *args, **kwargs)

        with mock.patch("tools.elf_manifest.os.open", side_effect=swap):
            self._expect_blocked()

    def test_fifo_exits_nonzero_without_output(self) -> None:
        os.mkfifo(self.root / "pipe")
        self._expect_blocked()

    def test_socket_exits_nonzero_without_output(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(str(self.root / "sock"))
            self._expect_blocked()
        finally:
            sock.close()

    def test_single_file_limit_exits_nonzero(self) -> None:
        (self.root / "big.bin").write_bytes(b"z" * 128)
        self._expect_blocked(("--max-file-bytes", "16"))

    def test_total_budget_exits_nonzero(self) -> None:
        (self.root / "a.bin").write_bytes(b"a" * 64)
        (self.root / "b.bin").write_bytes(b"b" * 64)
        self._expect_blocked(("--max-total-bytes", "100"))

    def test_dotdot_path_is_rejected_before_access(self) -> None:
        # A hostile archive can surface a `..` component; os.walk cannot, so
        # inject the listing and prove the guard runs before lstat/open.
        with mock.patch(
            "tools.elf_manifest.os.walk",
            return_value=[(str(self.root.resolve()), [], [".."])],
        ):
            with mock.patch("tools.elf_manifest.os.open") as opened:
                self._expect_blocked()
                opened.assert_not_called()
        with self.assertRaises(Blocked):
            check_relative("/system/lib/../../etc/passwd")

    def test_missing_root_exits_nonzero(self) -> None:
        missing = self.base / "nope"
        self.assertEqual(
            main(["--root", str(missing), "--out", str(self.out)]),
            20,
        )
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
