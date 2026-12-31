"""T06 acceptance tests for the freestanding smoke ELF (Mac only, 0 ADB).

The build runs in ``setUpClass`` so the artifact is always derived from the
current source.  No test executes the binary or contacts a device.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "tests" / "smoke" / "build_smoke.py"
SRC = ROOT / "tests" / "smoke" / "smoke_init.c"
LICENSE = ROOT / "tests" / "smoke" / "LICENSE"
BIN = ROOT / "artifacts" / "smoke" / "smoke_init"
META = ROOT / "artifacts" / "smoke" / "smoke_init.json"


def load_build_module():
    spec = importlib.util.spec_from_file_location("hoa_build_smoke", BUILD)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SmokeElfTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BUILD.exists():
            raise unittest.SkipTest(f"missing builder: {BUILD}")
        proc = subprocess.run(
            [sys.executable, str(BUILD)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"build failed rc={proc.returncode}\n{proc.stderr}")
        cls.build_mod = load_build_module()
        readelf = Path(
            str(cls.build_mod.DEFAULT_READELF)
        )
        meta = json.loads(META.read_text())
        cls.readelf_output = subprocess.run(
            [str(readelf), "-h", "-l", "-d", str(BIN)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        ).stdout
        cls.meta = meta

    def test_magic_is_elf(self):
        self.assertEqual(BIN.read_bytes()[:4], b"\x7fELF")

    def test_header_architecture(self):
        header = self.build_mod.parse_header(self.readelf_output)
        self.assertEqual(header["class"], "ELF64")
        self.assertEqual(header["data"], "2's complement, little endian")
        self.assertEqual(header["machine"], "AArch64")
        self.assertEqual(header["type"], "EXEC")

    def test_no_interpreter(self):
        has_interp, _ = self.build_mod.parse_segments(self.readelf_output)
        self.assertFalse(has_interp)
        self.assertNotIn("PT_INTERP", self.readelf_output)
        self.assertIs(self.meta["elf"]["has_pt_interp"], False)

    def test_no_dynamic_needed(self):
        self.assertEqual(self.build_mod.parse_needed(self.readelf_output), [])
        self.assertEqual(self.meta["elf"]["needed"], [])
        self.assertNotIn("(NEEDED)", self.readelf_output)
        self.assertNotIn(".dynamic", self.readelf_output)

    def test_no_rwe_segment(self):
        _, rwe = self.build_mod.parse_segments(self.readelf_output)
        self.assertEqual(rwe, 0)
        self.assertEqual(self.meta["elf"]["rwe_load_segments"], 0)

    def test_sha256_contract(self):
        digest = hashlib.sha256(BIN.read_bytes()).hexdigest()
        self.assertEqual(len(digest), 64)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(self.meta["binary"]["sha256"], digest)
        self.assertEqual(self.meta["binary"]["size"], len(BIN.read_bytes()))

    def test_build_only_status(self):
        self.assertEqual(self.meta["execution_status"], "BUILD_ONLY")
        self.assertEqual(self.meta["adb_calls"], 0)

    def test_output_contract_embedded(self):
        blob = BIN.read_bytes()
        # LLVM may suffix-merge rodata literals, so assert fragments rather
        # than one contiguous line; the exact literals are checked in source.
        self.assertIn(b"HOA_SMOKE_OK pid", blob)
        self.assertIn(b"ppid", blob)
        self.assertIn(b"HOA_SMOKE_STDERR_OK\n", blob)
        source = SRC.read_text()
        self.assertIn('"HOA_SMOKE_OK pid="', source)
        self.assertIn('" ppid="', source)

    def test_source_is_minimal_and_licensed(self):
        source = SRC.read_text()
        syscalls = set(re.findall(r"\bSYS_([a-z_]+)\b", source))
        self.assertEqual(syscalls, {"write", "exit_group", "getpid", "getppid"})
        for forbidden in ("open", "socket", "mount", "execve", "fork"):
            self.assertNotRegex(
                source,
                rf"\bSYS_{forbidden}\b|\bsys_{forbidden}\s*\(",
                msg=f"forbidden syscall reference: {forbidden}",
            )
        self.assertIn("SPDX-License-Identifier: Apache-2.0", source)
        self.assertIn("Apache License", LICENSE.read_text())

    def test_artifacts_under_ignored_dir(self):
        self.assertEqual(BIN.parent.name, "smoke")
        self.assertEqual(BIN.parent.parent.name, "artifacts")


if __name__ == "__main__":
    unittest.main()
