#!/usr/bin/env python3
"""Tests for kernel-compat/check_gaps.py (T04, offline only)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

_spec = importlib.util.spec_from_file_location(
    "check_gaps", ROOT / "kernel-compat" / "check_gaps.py"
)
check_gaps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_gaps)

REPORT = ROOT / "kernel-compat" / "gaps.md"
SNAPSHOT = ROOT / "research" / "evidence" / "p0-20261212-recheck.txt"


class GapTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.report_text = REPORT.read_text(encoding="utf-8")
        self.snapshot_text = SNAPSHOT.read_text(encoding="utf-8")

    def _run(self, report: str | None = None, snapshot: str | None = None):
        report_path = self.tmp / "gaps.md"
        snapshot_path = self.tmp / "snapshot.txt"
        report_path.write_text(
            self.report_text if report is None else report, encoding="utf-8"
        )
        snapshot_path.write_text(
            self.snapshot_text if snapshot is None else snapshot, encoding="utf-8"
        )
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = check_gaps.main(
                ["--report", str(report_path), "--snapshot", str(snapshot_path)]
            )
        return rc, out.getvalue() + err.getvalue()

    @staticmethod
    def _drop_row(text: str, rid: str) -> str:
        return "\n".join(
            line for line in text.splitlines() if not line.startswith(f"| {rid} |")
        ) + "\n"

    @staticmethod
    def _set_cell(text: str, rid: str, index: int, value: str) -> str:
        lines = []
        for line in text.splitlines():
            if line.startswith(f"| {rid} |"):
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                cells[index] = value
                line = "| " + " | ".join(cells) + " |"
            lines.append(line)
        return "\n".join(lines) + "\n"

    def test_valid_report_passes(self):
        rc, output = self._run()
        self.assertEqual(rc, 0, output)
        self.assertIn("12 categories", output)

    def test_all_rows_and_columns_present(self):
        rows = check_gaps.parse_rows(self.report_text)
        self.assertEqual(sorted(rows), list(check_gaps.ROW_IDS))
        for rid, cells in rows.items():
            self.assertEqual(len(cells), 5, rid)
            self.assertTrue(all(cells), rid)

    def test_missing_row_fails(self):
        rc, output = self._run(report=self._drop_row(self.report_text, "K12"))
        self.assertEqual(rc, 1)
        self.assertIn("missing row K12", output)

    def test_empty_cell_fails(self):
        text = self._set_cell(self.report_text, "K04", 4, "")
        rc, output = self._run(report=text)
        self.assertEqual(rc, 1)
        self.assertIn("K04 has an empty required cell", output)

    def test_bad_phase_fails(self):
        text = self._set_cell(self.report_text, "K01", 3, "`MAYBE_PASS`")
        rc, output = self._run(report=text)
        self.assertEqual(rc, 1)
        self.assertIn("K01 has unsupported phase", output)

    def test_floating_link_fails(self):
        text = self.report_text.replace(
            "torvalds/linux/blob/v6.1/kernel/pid_namespace.c",
            "torvalds/linux/blob/main/kernel/pid_namespace.c",
        )
        rc, output = self._run(report=text)
        self.assertEqual(rc, 1)
        self.assertIn("not pinned to a fixed ref", output)

    def test_missing_hard_conclusion_fails(self):
        text = self.report_text.replace(
            "无等价用户态安全替代", "存在用户态替代", 1
        )
        rc, output = self._run(report=text)
        self.assertEqual(rc, 1)
        self.assertIn("lacks hard conclusion", output)

    def test_snapshot_config_mismatch_fails(self):
        text = self.snapshot_text.replace(
            "CONFIG_PID_NS=y", "# CONFIG_PID_NS is not set"
        )
        rc, output = self._run(snapshot=text)
        self.assertEqual(rc, 1)
        self.assertIn("expects CONFIG_PID_NS=y", output)

    def test_snapshot_missing_binderfs_fails(self):
        text = self.snapshot_text.replace("/dev/binderfs", "/dev/not-binderfs")
        rc, output = self._run(snapshot=text)
        self.assertEqual(rc, 1)
        self.assertIn("lacks /dev/binderfs", output)

    def test_snapshot_missing_access_absence_fails(self):
        text = self.snapshot_text.replace(
            "ls: /dev/access*: No such file or directory", "access: present"
        )
        rc, output = self._run(snapshot=text)
        self.assertEqual(rc, 1)
        self.assertIn("does not record the /dev/access", output)

    def test_parse_config_handles_not_set(self):
        cfg = check_gaps.parse_config(self.snapshot_text)
        self.assertEqual(cfg["CONFIG_PID_NS"], "y")
        self.assertEqual(cfg["CONFIG_CGROUP_PIDS"], "n")
        self.assertEqual(cfg["CONFIG_ZRAM"], "m")


if __name__ == "__main__":
    unittest.main()
