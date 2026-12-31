#!/usr/bin/env python3
"""T12 acceptance: public OpenHarmony ABI report and fixture.

The test rebuilds the fixture (BUILD_ONLY), parses the ELF without executing it,
and checks that the report contains the fixed commits, disclaimer and three
evidence tables.  It never invokes adb and never touches a phone.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "abi-analysis/openharmony-public-fixture.md"
BUILDER = ROOT / "tests/openharmony_Check/build_fixture.py"
SOURCE = ROOT / "tests/openharmony_Check/openharmony_abi_fixture.c"
OUT_DIR = ROOT / "artifacts/ohos-public"
FIXTURE = OUT_DIR / "openharmony_abi_fixture"
METADATA = OUT_DIR / "openharmony_abi_fixture.json"

COMMITS = {
    "third_party_musl": "50b8006bc29b8c14dee54dc0e11247da90820857",
    "communication_ipc": "aa4cde3ae634c4ddb030fcfd39a9e964e33a684c",
    "startup_init": "970d25f5bda91afa7e02fce69d134b716d0b141d",
    "systemabilitymgr_samgr": "b664566aea14f09bdd058ad2edfffe50369cc88f",
    "startup_appspawn": "ed1d9b85201f9c7c3fb5da05ed073622af61cb85",
    "security_access_token": "53287abcc13b418c091154fdb629c37dcfa34ce6",
    "drivers_hdf_core": "9bb86f79c7e5b9939679cb0164e97a517800360b",
    "HarmonyMac": "34b2b9d29811cdcc39c642c8fb90b861fe601a6d",
    "anyhmos_xiaomi_sheng": "8095782bddbb9e9a74a4b5aaf9b9aef82c743ebb",
}

DISCLAIMER = (
    "OpenHarmony 公开源码 ≠ 商业 HarmonyOS NEXT / 6 用户态，"
    "本文件不得作为商业 P2/P3 证据"
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def cstring(data: bytes, offset: int) -> str:
    end = data.find(b"\0", offset)
    if end < 0:
        raise AssertionError("unterminated string in ELF")
    return data[offset:end].decode("utf-8", "strict")


class ElfFacts:
    """Small read-only ELF64 parser; it never maps or executes the file."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        if len(data) < 64 or data[:4] != b"\x7fELF":
            raise AssertionError("not an ELF file")
        if data[4] != 2 or data[5] != 1 or data[6] != 1:
            raise AssertionError("not little-endian ELF64")
        if struct.unpack_from("<H", data, 16)[0] != 3:
            raise AssertionError("not ET_DYN")
        if struct.unpack_from("<H", data, 18)[0] != 183:
            raise AssertionError("not AArch64")
        self.entry = struct.unpack_from("<Q", data, 24)[0]
        self.phoff = struct.unpack_from("<Q", data, 32)[0]
        self.phentsize = struct.unpack_from("<H", data, 54)[0]
        self.phnum = struct.unpack_from("<H", data, 56)[0]
        self.shoff = struct.unpack_from("<Q", data, 40)[0]
        self.shentsize = struct.unpack_from("<H", data, 58)[0]
        self.shnum = struct.unpack_from("<H", data, 60)[0]
        self.shstrndx = struct.unpack_from("<H", data, 62)[0]
        if self.phentsize != 56 or self.phnum == 0:
            raise AssertionError("bad program header table")
        self.phdrs = [self._phdr(i) for i in range(self.phnum)]
        self.sections = self._sections()

    def _phdr(self, index: int) -> dict:
        off = self.phoff + index * self.phentsize
        values = struct.unpack_from("<IIQQQQQQ", self.data, off)
        return {
            "type": values[0],
            "flags": values[1],
            "offset": values[2],
            "vaddr": values[3],
            "paddr": values[4],
            "filesz": values[5],
            "memsz": values[6],
            "align": values[7],
        }

    def _sections(self) -> dict[str, dict]:
        if self.shoff == 0 or self.shnum == 0:
            return {}
        raw = []
        for index in range(self.shnum):
            off = self.shoff + index * self.shentsize
            values = struct.unpack_from("<IIQQQQIIQQ", self.data, off)
            raw.append(
                {
                    "name_off": values[0],
                    "type": values[1],
                    "flags": values[2],
                    "addr": values[3],
                    "offset": values[4],
                    "size": values[5],
                    "link": values[6],
                    "info": values[7],
                    "addralign": values[8],
                    "entsize": values[9],
                }
            )
        if self.shstrndx >= len(raw):
            raise AssertionError("bad section name table index")
        strtab = self.data[
            raw[self.shstrndx]["offset"] : raw[self.shstrndx]["offset"]
            + raw[self.shstrndx]["size"]
        ]
        result = {}
        for section in raw:
            name = cstring(strtab, section["name_off"])
            result[name] = section
        return result

    def vaddr_to_offset(self, address: int) -> int:
        for phdr in self.phdrs:
            if phdr["type"] != 1:
                continue
            start = phdr["vaddr"]
            if start <= address < start + phdr["filesz"]:
                return phdr["offset"] + (address - start)
        raise AssertionError(f"vaddr 0x{address:x} is not in a file-backed PT_LOAD")

    def dynamic(self) -> dict[int, list[int]]:
        tag_values: dict[int, list[int]] = {}
        for phdr in self.phdrs:
            if phdr["type"] != 2:
                continue
            for index in range(phdr["filesz"] // 16):
                off = phdr["offset"] + index * 16
                tag, value = struct.unpack_from("<QQ", self.data, off)
                if tag == 0:
                    break
                tag_values.setdefault(tag, []).append(value)
        return tag_values

    def needed(self, dynamic: dict[int, list[int]]) -> list[str]:
        strtab_vaddr = dynamic.get(5, [None])[0]
        strsz = dynamic.get(10, [None])[0]
        if strtab_vaddr is None or strsz is None:
            raise AssertionError("dynamic string table missing")
        strtab_off = self.vaddr_to_offset(strtab_vaddr)
        strtab = self.data[strtab_off : strtab_off + strsz]
        names = []
        for offset in dynamic.get(1, []):
            names.append(cstring(strtab, offset))
        return names

    def interp(self) -> str:
        for phdr in self.phdrs:
            if phdr["type"] == 3:
                return cstring(self.data, phdr["offset"])
        raise AssertionError("PT_INTERP missing")

    def tls(self) -> dict:
        for phdr in self.phdrs:
            if phdr["type"] == 7:
                return phdr
        raise AssertionError("PT_TLS missing")

    def load_has_wx(self) -> bool:
        return any(
            phdr["type"] == 1 and (phdr["flags"] & 3) == 3 for phdr in self.phdrs
        )


class TestOhosPublicAbi(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        result = subprocess.run(
            [sys.executable, str(BUILDER)],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if result.returncode != 0:
            raise AssertionError(
                f"fixture build failed with {result.returncode}\n"
                f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        cls.metadata = json.loads(METADATA.read_text(encoding="utf-8"))
        cls.data = FIXTURE.read_bytes()
        cls.elf = ElfFacts(cls.data)
        cls.report = REPORT.read_text(encoding="utf-8")

    def test_report_exists_and_disclaimer_is_first(self) -> None:
        self.assertTrue(REPORT.is_file(), REPORT)
        first_lines = self.report.splitlines()[:12]
        disclaimer_lines = [line for line in first_lines if DISCLAIMER in line]
        self.assertEqual(len(disclaimer_lines), 1)
        self.assertIn(f"**{DISCLAIMER}**", disclaimer_lines[0])

    def test_fixed_commits_are_complete(self) -> None:
        for component, commit in COMMITS.items():
            self.assertIn(commit, self.report, component)

    def test_three_evidence_tables_exist(self) -> None:
        for heading in ("## 表 1", "## 表 2", "## 表 3"):
            self.assertIn(heading, self.report)
        self.assertIn("SHA-256", self.report)
        self.assertIn("PT_INTERP", self.report)
        self.assertIn("PT_TLS", self.report)
        self.assertIn("DT_NEEDED", self.report)
        self.assertIn("R_AARCH64_JUMP_SLOT", self.report)
        self.assertIn("/lib/ld-musl-aarch64.so.1", self.report)
        for token in (
            "mount",
            "/proc/sys",
            "cgroup",
            "pids",
            "/dev/access_token_id",
            "watchdog",
            "reboot",
        ):
            self.assertIn(token, self.report)
        for token in (
            "binderfs",
            "/dev/access_token_id",
            "BINDER_FEATURE_SET",
            "BINDER_GET_ACCESS_TOKEN",
            "BINDER_GET_SENDER_INFO",
            "BINDER_THREAD_RECLAIM",
            "ACCESS_TOKENID_GET_TOKENID",
        ):
            self.assertIn(token, self.report)

    def test_fixture_is_aarch64_elf64(self) -> None:
        self.assertEqual(self.elf.entry, 0x4870)
        self.assertEqual(self.elf.phnum, 12)
        self.assertEqual(self.elf.interp(), "/system/bin/linker64")
        tls = self.elf.tls()
        self.assertEqual(tls["filesz"], 8)
        self.assertEqual(tls["memsz"], 8)
        self.assertEqual(tls["align"], 0x40)
        self.assertFalse(self.elf.load_has_wx())
        self.assertIn(".tdata", self.elf.sections)
        self.assertEqual(self.elf.sections[".tdata"]["size"], 8)
        self.assertIn(".rela.plt", self.elf.sections)
        self.assertIn(".relr.dyn", self.elf.sections)

    def test_fixture_has_multiple_needed_and_relocations(self) -> None:
        dynamic = self.elf.dynamic()
        needed = self.elf.needed(dynamic)
        self.assertEqual(needed, ["libm.so", "libdl.so", "libc.so"])
        self.assertIn(30, dynamic)  # DT_FLAGS
        self.assertIn(0x6FFFFFFB, dynamic)  # DT_FLAGS_1
        rela_plt = self.elf.sections[".rela.plt"]
        self.assertEqual(rela_plt["size"], 9 * 24)
        self.assertIn(".relr.dyn", self.elf.sections)
        self.assertGreater(self.elf.sections[".relr.dyn"]["size"], 0)

    def test_sha256_metadata_and_report_agree(self) -> None:
        digest = sha256_file(FIXTURE)
        self.assertEqual(self.metadata["binary_sha256"], digest)
        self.assertEqual(self.metadata["binary_size"], len(self.data))
        self.assertEqual(self.metadata["source_sha256"], sha256_file(SOURCE))
        self.assertEqual(self.metadata["execution_status"], "BUILD_ONLY")
        self.assertEqual(self.metadata["evidence_class"], "fixture")
        self.assertTrue(self.metadata["not_commercial"])
        self.assertIn(digest, self.report)
        self.assertIn(f"{len(self.data):,} B", self.report)
        self.assertIn("Machine:                           AArch64", self.metadata["readelf"])

    def test_report_has_no_private_absolute_paths(self) -> None:
        self.assertNotIn("/Users/", self.report)
        self.assertNotIn("/private/", self.report)

    def test_local_markdown_links_exist(self) -> None:
        for target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", self.report):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            path_text = target.split("#", 1)[0]
            if not path_text:
                continue
            local = (REPORT.parent / path_text).resolve()
            self.assertTrue(local.exists(), f"broken local link: {target}")

    def test_temporary_sparse_tree_is_removed(self) -> None:
        self.assertFalse(
            Path("/tmp/hoa-ohos-t12").exists(),
            "temporary T12 sparse tree must be removed before acceptance",
        )

    def test_no_adb_in_builder_or_report(self) -> None:
        builder = BUILDER.read_text(encoding="utf-8")
        for text in (builder, self.report):
            lowered = text.lower()
            self.assertNotIn("subprocess.run([\"adb\"", lowered)
            self.assertNotIn(" adb ", lowered)


if __name__ == "__main__":
    unittest.main()
