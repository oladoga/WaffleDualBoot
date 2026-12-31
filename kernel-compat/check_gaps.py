#!/usr/bin/env python3
"""Validate kernel-compat/gaps.md against a read-only P0 snapshot (todo.md T04).

Only reads two local text files.  It never runs ADB, never executes commands
from the snapshot, and never changes kernel or device state.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROW_IDS = tuple(f"K{i:02d}" for i in range(1, 13))

PHASES = {
    "STATIC_PRESENT",
    "NEEDS_RUNTIME_TEST",
    "P1_HARD_BLOCKER",
    "P1_RESOURCE_LIMIT",
    "P3_P4_SERVICE_RISK",
    "UNKNOWN_UNTIL_P2",
}

# Expected runtime config values, cross-checked against the snapshot.
EXPECTED_CONFIG = {
    "K01": {"CONFIG_PID_NS": "y"},
    "K02": {"CONFIG_USER_NS": "y"},
    "K03": {
        "CONFIG_NAMESPACES": "y",
        "CONFIG_UTS_NS": "y",
        "CONFIG_IPC_NS": "y",
        "CONFIG_NET_NS": "y",
    },
    "K04": {"CONFIG_SECCOMP": "y", "CONFIG_SECCOMP_FILTER": "y"},
    "K05": {"CONFIG_MEMCG": "y"},
    "K06": {"CONFIG_CGROUP_PIDS": "n"},
    "K07": {"CONFIG_TMPFS": "y", "CONFIG_MEMFD_CREATE": "y"},
    "K08": {"CONFIG_ARM64_4K_PAGES": "y"},
    "K09": {"CONFIG_ZRAM": "m", "CONFIG_ZRAM_WRITEBACK": "n"},
    "K10": {"CONFIG_ANDROID_BINDERFS": "y"},
    "K11": {},
    "K12": {},
}

# Tokens that must literally appear in the report's "current value" cell.
REQUIRED_ROW_TOKENS = {
    "K01": ["CONFIG_PID_NS=y"],
    "K02": ["CONFIG_USER_NS=y"],
    "K03": [
        "CONFIG_NAMESPACES=y",
        "CONFIG_UTS_NS=y",
        "CONFIG_IPC_NS=y",
        "CONFIG_NET_NS=y",
    ],
    "K04": ["CONFIG_SECCOMP=y", "CONFIG_SECCOMP_FILTER=y"],
    "K05": ["CONFIG_MEMCG=y"],
    "K06": ["# CONFIG_CGROUP_PIDS is not set"],
    "K07": ["CONFIG_TMPFS=y", "CONFIG_MEMFD_CREATE=y"],
    "K08": ["CONFIG_ARM64_4K_PAGES=y"],
    "K09": ["CONFIG_ZRAM=m", "# CONFIG_ZRAM_WRITEBACK is not set"],
    "K10": ["CONFIG_ANDROID_BINDERFS=y"],
    "K11": ["未知"],
    "K12": ["未知"],
}

HARD_CONCLUSIONS = (
    "无等价用户态安全替代",
    "不会自动变出鸿蒙 `access_token_id` 内核语义",
    "v1 根限额可读不证明独立子树限额生效",
)

FIXED_REF = re.compile(r"/(?:blob|tree)/(v6\.1|[0-9a-f]{7,40})/")


def parse_config(text: str) -> dict:
    cfg = {}
    for line in text.splitlines():
        m = re.match(r"^(CONFIG_[A-Z0-9_]+)=(.*)$", line)
        if m:
            cfg[m.group(1)] = m.group(2)
            continue
        m = re.match(r"^# (CONFIG_[A-Z0-9_]+) is not set$", line)
        if m:
            cfg[m.group(1)] = "n"
    return cfg


def parse_rows(text: str) -> dict:
    rows = {}
    for line in text.splitlines():
        if not re.match(r"^\|\s*K\d{2}\s*\|", line):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        rows[cells[0]] = cells[1:]
    return rows


def _check_links(cell: str, errors: list) -> None:
    links = re.findall(r"https://[^\s)<>]+", cell)
    if not links:
        errors.append("upstream cell has no source link")
        return
    for link in links:
        if not FIXED_REF.search(link):
            errors.append(f"link is not pinned to a fixed ref: {link}")


def validate(report: str, snapshot: str) -> list:
    errors = []
    rows = parse_rows(report)
    cfg = parse_config(snapshot)

    for rid in ROW_IDS:
        if rid not in rows:
            errors.append(f"missing row {rid}")
        elif len(rows[rid]) != 5:
            errors.append(f"{rid} has {len(rows[rid])} columns, expected 5")

    for rid, cells in rows.items():
        if rid not in ROW_IDS:
            errors.append(f"unexpected row {rid}")
            continue
        if len(cells) != 5:
            continue
        device, upstream, phase, substitute, advice = cells
        if not all(cells):
            errors.append(f"{rid} has an empty required cell")

        phase_name = phase.strip("`")
        if phase_name not in PHASES:
            errors.append(f"{rid} has unsupported phase: {phase}")
        _check_links(upstream, errors)

        for token in REQUIRED_ROW_TOKENS.get(rid, []):
            if token not in device:
                errors.append(f"{rid} device cell is missing {token!r}")
        if rid in ("K11", "K12") and "未知" not in device:
            errors.append(f"{rid} must mark unknown evidence explicitly")

        for key, expected in EXPECTED_CONFIG.get(rid, {}).items():
            actual = cfg.get(key, "<missing>")
            if actual != expected:
                errors.append(
                    f"{rid} expects {key}={expected} but snapshot has {actual}"
                )

    def need(condition: bool, message: str) -> None:
        if not condition:
            errors.append(message)

    need(cfg.get("CONFIG_PID_NS") == "y", "snapshot lacks CONFIG_PID_NS=y")
    need(
        "pids" not in re.findall(r"(?m)^pids\s", snapshot),
        "snapshot unexpectedly lists a pids controller",
    )
    for name in ("mnt", "ipc", "net", "uts", "pid", "user"):
        need(
            re.search(rf"\b{name} -> {name}:\[\d+\]", snapshot) is not None,
            f"snapshot lacks /proc namespace link for {name}",
        )

    need("/dev/memcg" in snapshot, "snapshot lacks /dev/memcg")
    need("/dev/binderfs" in snapshot, "snapshot lacks /dev/binderfs")
    need(
        "ls: /dev/access*: No such file or directory" in snapshot,
        "snapshot does not record the /dev/access* absence",
    )
    need(
        "ls: /dev/hdf*: No such file or directory" in snapshot,
        "snapshot does not record the /dev/hdf* absence",
    )

    for fragment in HARD_CONCLUSIONS:
        need(fragment in report, f"report lacks hard conclusion: {fragment}")

    return errors


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Validate kernel-compat/gaps.md")
    parser.add_argument("--report", type=Path, default=Path("kernel-compat/gaps.md"))
    parser.add_argument(
        "--snapshot",
        type=Path,
        default=Path("research/evidence/p0-20261212-recheck.txt"),
    )
    args = parser.parse_args(argv)

    try:
        report = args.report.read_text(encoding="utf-8")
        snapshot = args.snapshot.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"FAIL: cannot read input: {exc}", file=sys.stderr)
        return 1

    errors = validate(report, snapshot)
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1

    print(f"OK: {len(ROW_IDS)} categories, 5 non-empty columns each, snapshot-consistent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
