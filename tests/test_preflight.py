#!/usr/bin/env python3
"""Tests for tools/preflight.py (synthetic mutations of recorded snapshots)."""

from __future__ import annotations

import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.preflight import SnapshotError, main, parse_snapshot  # noqa: E402

OLD = ROOT / "research/evidence/p0-20261212.txt"
NEW = ROOT / "research/evidence/p0-20261212-recheck.txt"


def load(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def mutate(text: str, *, drop_pid_ns=False, drop_config=False, extra_device=False,
           persistent_swap=False, bad_note=False) -> str:
    lines = text.splitlines()
    out = []
    for line in lines:
        if drop_pid_ns and re.search(r"\bpid(_for_children)?\s+->", line):
            continue
        if drop_config and re.match(r"^(CONFIG_[A-Z0-9_]+=)|^# CONFIG_[A-Z0-9_]+ is not set$", line):
            continue
        out.append(line)
        if extra_device and re.match(r"^\S+\s+device(?:\s|$)", line):
            out.append("<redacted2> device usb:1 product:CPH2581 model:CPH2581 device:OP595DL1 transport_id:5")
        if persistent_swap and line.strip() == "/dev/block/zram0                        partition	10485756	1113344		32758":
            out.append("/dev/block/sda2                        partition	1048576	0		-2")
    text = "\n".join(out) + "\n"
    if bad_note:
        text = re.sub(r"(?m)^bytes=(\d+) hex=", "bytes=83 hex=", text, count=1)
    return text


UNAME_AARCH64 = (
    "Linux 6.1.157-android14-11-o-g7a7ae28e849b-dirty #1 SMP PREEMPT "
    "Fri Oct 30 03:06:06 UTC 2026 aarch64"
)
ZRAM_ROW = (
    "/dev/block/zram0                        partition\t10485756\t1113344\t\t32758"
)


def replace_once(text: str, old: str, new: str) -> str:
    if old not in text:
        raise AssertionError(f"missing mutation target: {old!r}")
    return text.replace(old, new, 1)


def replace_last(text: str, old: str, new: str) -> str:
    pos = text.rfind(old)
    if pos < 0:
        raise AssertionError(f"missing mutation target: {old!r}")
    return text[:pos] + new + text[pos + len(old):]


def non_aarch64(text: str) -> str:
    mutated = replace_once(text, UNAME_AARCH64, UNAME_AARCH64[:-len("aarch64")] + "x86_64")
    if "arm64-v8a" not in mutated:
        raise AssertionError("other ARM evidence was unexpectedly removed")
    return mutated


def extra_file_swap(text: str) -> str:
    return replace_once(
        text,
        ZRAM_ROW,
        ZRAM_ROW + "\n/swapfile                                file\t\t1048576\t0\t\t-2",
    )


def file_only_swap(text: str) -> str:
    return replace_once(
        text,
        ZRAM_ROW,
        "/swapfile                                file\t\t1048576\t0\t\t-2",
    )


def last_selinux_permissive(text: str) -> str:
    mutated = replace_last(text, "\nEnforcing\n", "\nPermissive\n")
    if mutated.count("\nEnforcing\n") != 1:
        raise AssertionError("the earlier Enforcing record was not preserved")
    return mutated


def memcg_command_only(text: str) -> str:
    lines = text.splitlines()
    out = []
    skip = 0
    removed_mount = 0
    removed_tags = 0
    for line in lines:
        if line.startswith("91 54 0:38 / /dev/memcg "):
            removed_mount += 1
            continue
        if line.startswith("[/dev/memcg/"):
            skip = 2  # value + read_rc
            removed_tags += 1
            continue
        if skip:
            skip -= 1
            continue
        out.append(line)
    if removed_mount != 1 or removed_tags != 3:
        raise AssertionError(
            f"unexpected memcg mutation: mount={removed_mount} tags={removed_tags}"
        )
    mutated = "\n".join(out) + "\n"
    responses = [line for line in mutated.splitlines() if not line.startswith("$ ")]
    if any("/dev/memcg" in line for line in responses):
        raise AssertionError("memcg response still present")
    if not any("/dev/memcg" in line for line in mutated.splitlines() if line.startswith("$ ")):
        raise AssertionError("command text mentioning /dev/memcg was not retained")
    return mutated


def pid1_missing_pid_links(text: str) -> str:
    lines = text.splitlines()
    out = []
    seen_total = 0
    in_pid1 = False
    removed = 0
    for line in lines:
        if line.strip().startswith("total "):
            seen_total += 1
            in_pid1 = seen_total == 2
            out.append(line)
            continue
        if in_pid1 and (" pid -> " in line or " pid_for_children -> " in line):
            removed += 1
            continue
        out.append(line)
    if removed != 2:
        raise AssertionError(f"expected 2 PID 1 pid links, removed {removed}")
    mutated = "\n".join(out) + "\n"
    self_block = mutated.split("total 0", 2)[1]
    if " pid -> " not in self_block:
        raise AssertionError("self pid evidence was unexpectedly removed")
    return mutated


def swap_table_missing(text: str) -> str:
    lines = text.splitlines()
    out = []
    removed_header = 0
    removed_row = 0
    for line in lines:
        if line.startswith("Filename") and "Type" in line and "Priority" in line:
            removed_header += 1
            continue
        if line.startswith("/dev/block/zram0") and " partition\t" in line:
            removed_row += 1
            continue
        out.append(line)
    if removed_header != 1 or removed_row != 1:
        raise AssertionError(
            f"unexpected swap mutation: header={removed_header} row={removed_row}"
        )
    return "\n".join(out) + "\n"


def swap_row_truncated(text: str) -> str:
    return replace_once(
        text,
        ZRAM_ROW,
        "/dev/block/zram0                        partition\t10485756",
    )


def swap_table_empty(text: str) -> str:
    return replace_once(text, ZRAM_ROW + "\n", "")


def non_hex_note(text: str) -> str:
    if "hex=" not in text:
        raise AssertionError("missing note hex dump")
    return text.replace("hex=", "hex=zz", 1)


def single_namespace_block(text: str) -> str:
    lines = text.splitlines()
    out = []
    seen_total = 0
    removing = False
    for line in lines:
        if line.strip().startswith("total "):
            seen_total += 1
            removing = seen_total == 2
            if removing:
                continue
        if removing:
            if re.match(r"^[l-][rwxStTs-]{9}\s+", line):
                continue
            removing = False
        out.append(line)
    if seen_total != 2:
        raise AssertionError(f"expected 2 namespace blocks, saw {seen_total}")
    mutated = "\n".join(out) + "\n"
    if mutated.count("total 0") != 1:
        raise AssertionError("the first namespace block was not preserved")
    return mutated


class ParseTests(unittest.TestCase):
    def test_old_snapshot_blocks_with_pid_reason(self):
        out = parse_snapshot(load(OLD), str(OLD))
        self.assertEqual(out["decision"], "BLOCKED")
        self.assertIn("NO_PID_NS", out["reasons"])
        self.assertEqual(out["page_bytes"], 4096)
        self.assertEqual(out["kernel_build_id"], "96eedb885ba691544c3786e3e66fc017c92a04c2")
        self.assertEqual(out["device"]["model"], "CPH2581")
        self.assertEqual(out["features"]["pid_ns"], "no")

    def test_recheck_snapshot_static_pass(self):
        out = parse_snapshot(load(NEW), str(NEW))
        self.assertEqual(out["decision"], "STATIC_PASS")
        self.assertEqual(out["reasons"], [])
        self.assertEqual(out["warnings"], ["NO_PIDS_CONTROLLER", "RECHECK_SWAP_PATH"])
        self.assertEqual(out["features"]["pid_ns"], "yes")
        self.assertEqual(out["features"]["user_ns"], "yes")
        self.assertEqual(out["features"]["cgroup_pids"], "no")
        self.assertEqual(out["page_bytes"], 4096)
        self.assertEqual(
            out["kernel_build_id"], "d3d61f252e1a58931404f4b397271879fc9af025"
        )

    def test_missing_config_is_invalid(self):
        with self.assertRaises(SnapshotError):
            parse_snapshot(mutate(load(NEW), drop_config=True), "synthetic")

    def test_pid_config_vs_ns_conflict(self):
        out = parse_snapshot(mutate(load(NEW), drop_pid_ns=True), "synthetic")
        self.assertEqual(out["decision"], "BLOCKED")
        self.assertIn("NS_EVIDENCE_CONFLICT", out["reasons"])
        self.assertEqual(out["features"]["pid_ns"], "no")

    def test_persistent_swap_blocks(self):
        out = parse_snapshot(mutate(load(NEW), persistent_swap=True), "synthetic")
        self.assertEqual(out["decision"], "BLOCKED")
        self.assertIn("PERSISTENT_SWAP_RISK", out["reasons"])

    def test_multiple_devices_invalid(self):
        with self.assertRaises(SnapshotError):
            parse_snapshot(mutate(load(NEW), extra_device=True), "synthetic")

    def test_malformed_note_invalid(self):
        with self.assertRaises(SnapshotError):
            parse_snapshot(mutate(load(NEW), bad_note=True), "synthetic")

    def test_source_is_only_rename_difference(self):
        a = parse_snapshot(load(NEW), "a.txt")
        b = parse_snapshot(load(NEW), "b.txt")
        a.pop("source")
        b.pop("source")
        self.assertEqual(a, b)

    def test_synthetic_all_required_pass(self):
        out = parse_snapshot(load(NEW), "synthetic")
        self.assertEqual(out["decision"], "STATIC_PASS")
        for name in (
            "pid_ns", "mnt_ns", "ipc_ns", "net_ns", "uts_ns",
            "memcg", "tmpfs", "seccomp_filter", "binderfs", "memfd",
        ):
            self.assertEqual(out["features"][name], "yes", name)


class ReviewRegressionTests(unittest.TestCase):
    def run_variant(self, name: str, text: str) -> tuple:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / f"{name}.txt"
            path.write_text(text, encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["--from", str(path)])
            payload = json.loads(buf.getvalue())
        return rc, payload

    def test_non_aarch64_uname_blocks(self):
        rc, out = self.run_variant("arch", non_aarch64(load(NEW)))
        self.assertEqual(rc, 20)
        self.assertEqual(out["decision"], "BLOCKED")
        self.assertIn("MISSING_REQUIRED_FEATURE:aarch64", out["reasons"])

    def test_extra_file_swap_blocks(self):
        rc, out = self.run_variant("swap-extra", extra_file_swap(load(NEW)))
        self.assertEqual(rc, 20)
        self.assertEqual(out["decision"], "BLOCKED")
        self.assertIn("PERSISTENT_SWAP_RISK", out["reasons"])

    def test_file_only_swap_blocks(self):
        rc, out = self.run_variant("swap-file", file_only_swap(load(NEW)))
        self.assertEqual(rc, 20)
        self.assertEqual(out["decision"], "BLOCKED")
        self.assertIn("PERSISTENT_SWAP_RISK", out["reasons"])

    def test_last_selinux_permissive_blocks(self):
        rc, out = self.run_variant("selinux", last_selinux_permissive(load(NEW)))
        self.assertEqual(rc, 20)
        self.assertEqual(out["decision"], "BLOCKED")
        self.assertEqual(out["selinux"], "Permissive")
        self.assertIn("MISSING_REQUIRED_FEATURE:selinux_enforcing", out["reasons"])

    def test_memcg_command_text_is_not_evidence(self):
        text = memcg_command_only(load(NEW))
        text += "ls: /dev/memcg: No such file or directory\n"
        rc, out = self.run_variant("memcg", text)
        self.assertEqual(rc, 20)
        self.assertEqual(out["decision"], "BLOCKED")
        self.assertNotEqual(out["features"]["memcg"], "yes")
        self.assertTrue(any("memcg" in reason for reason in out["reasons"]))

    def test_embedded_preflight_summary_is_not_evidence(self):
        text = memcg_command_only(load(NEW))
        text += "\n[preflight]\nexit=0\ndecision=STATIC_PASS\nreasons=[]\nwarnings=[]\n"
        rc, out = self.run_variant("summary", text)
        self.assertEqual(rc, 20)
        self.assertEqual(out["decision"], "BLOCKED")
        self.assertTrue(any("memcg" in reason for reason in out["reasons"]))

    def test_pid1_missing_pid_links_conflicts_without_no_pid_ns(self):
        rc, out = self.run_variant("pid1", pid1_missing_pid_links(load(NEW)))
        self.assertEqual(rc, 20)
        self.assertEqual(out["decision"], "BLOCKED")
        self.assertIn("NS_EVIDENCE_CONFLICT", out["reasons"])
        self.assertNotIn("NO_PID_NS", out["reasons"])
        self.assertNotEqual(out["features"]["pid_ns"], "yes")

    def test_missing_swap_table_is_invalid(self):
        rc, out = self.run_variant("swap-missing", swap_table_missing(load(NEW)))
        self.assertEqual(rc, 21)
        self.assertEqual(out["decision"], "INVALID_INPUT")
        self.assertTrue(any("swap" in reason.lower() for reason in out["reasons"]))

    def test_truncated_swap_row_is_invalid(self):
        rc, out = self.run_variant("swap-truncated", swap_row_truncated(load(NEW)))
        self.assertEqual(rc, 21)
        self.assertEqual(out["decision"], "INVALID_INPUT")
        self.assertTrue(any("swap" in reason.lower() for reason in out["reasons"]))

    def test_header_only_swap_table_is_empty_not_missing(self):
        rc, out = self.run_variant("swap-empty", swap_table_empty(load(NEW)))
        self.assertEqual(rc, 0)
        self.assertEqual(out["decision"], "STATIC_PASS")
        self.assertEqual(out["reasons"], [])
        self.assertIn("RECHECK_SWAP_PATH", out["warnings"])

    def test_single_namespace_block_is_invalid(self):
        rc, out = self.run_variant("ns-single", single_namespace_block(load(NEW)))
        self.assertEqual(rc, 21)
        self.assertEqual(out["decision"], "INVALID_INPUT")
        self.assertTrue(any("/proc/1/ns" in reason for reason in out["reasons"]))

    def test_non_hex_note_is_invalid(self):
        rc, out = self.run_variant("note-hex", non_hex_note(load(NEW)))
        self.assertEqual(rc, 21)
        self.assertEqual(out["decision"], "INVALID_INPUT")
        self.assertTrue(any("note" in reason.lower() for reason in out["reasons"]))


class CliTests(unittest.TestCase):
    def test_cli_exit_codes_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            old = tmp / "old.txt"
            old.write_text(load(OLD), encoding="utf-8")
            new = tmp / "new.txt"
            new.write_text(load(NEW), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--from", str(old)]), 20)
                self.assertEqual(main(["--from", str(new)]), 0)
                self.assertEqual(main(["--from", str(tmp / "missing.txt")]), 21)

    def test_cli_accepts_json_flag(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--from", str(NEW), "--json"]), 0)


if __name__ == "__main__":
    unittest.main()
