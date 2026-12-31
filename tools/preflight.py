#!/usr/bin/env python3
"""Static admission parser for read-only P0 snapshots (todo.md T02).

Pure text parsing: this module never executes commands found in a snapshot and
never touches ADB.  It only turns a recorded snapshot into the fixed JSON
contract used by the gate.

Exit codes:
  0   STATIC_PASS  (necessary static conditions only; never deployment approval)
  20  BLOCKED
  21  INVALID_INPUT
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA_VERSION = "1.0"

FEATURE_NAMES = (
    "pid_ns",
    "mnt_ns",
    "ipc_ns",
    "net_ns",
    "user_ns",
    "uts_ns",
    "time_ns",
    "memcg",
    "cgroup_pids",
    "tmpfs",
    "memfd",
    "binderfs",
    "seccomp_filter",
    "zram_writeback",
    "access_token_dev",
)

NS_CONFIG = {
    "pid_ns": "CONFIG_PID_NS",
    "mnt_ns": "CONFIG_NAMESPACES",
    "ipc_ns": "CONFIG_IPC_NS",
    "net_ns": "CONFIG_NET_NS",
    "user_ns": "CONFIG_USER_NS",
    "uts_ns": "CONFIG_UTS_NS",
    "time_ns": "CONFIG_TIME_NS",
}

REQUIRED_FEATURES = (
    "pid_ns",
    "mnt_ns",
    "ipc_ns",
    "net_ns",
    "uts_ns",
    "memcg",
    "tmpfs",
    "seccomp_filter",
)

PROP_KEYS = (
    "ro.product.model",
    "ro.product.device",
    "ro.board.platform",
    "ro.product.cpu.abilist",
    "ro.build.version.release",
)


class SnapshotError(Exception):
    """Malformed or incomplete snapshot; maps to INVALID_INPUT."""


def _prop(text: str) -> dict:
    props = {}
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9._]+)=(.*)$", line)
        if m and m.group(1) in PROP_KEYS:
            props[m.group(1)] = m.group(2).strip()
    return props


COMMAND_RE = re.compile(r"^\$\s")
UNAME_RE = re.compile(r"(?m)^Linux\s+(\S+)\s+#\S+\s+.*\s+(\S+)\s*$")
NS_LINK_RE = re.compile(r"\b([a-z_]+)\s+->\s+[A-Za-z0-9_]+:\[\d+\]")
SELINUX_RE = re.compile(r"(?m)^(Enforcing|Permissive|Disabled)\s*$")
SWAP_HEADER_RE = re.compile(r"^Filename\s+Type\s+Size\s+Used\s+Priority\s*$")
SWAP_BOUNDARY_RE = re.compile(
    r"^(?:/sys/block/|\[[^\]]+\]\s*$|total\s+\d+\s*$|MemTotal:|SwapTotal:|"
    r"#subsys_name|uid=|Linux\s)"
)
ERROR_LINE_RE = re.compile(r"(?:No such file|Permission denied|not found|No such device)", re.I)


def _path_present(text: str, path: str) -> bool:
    """True only for a non-error response line that names ``path``."""
    for line in text.splitlines():
        if path in line and not ERROR_LINE_RE.search(line):
            return True
    return False


def _response_text(text: str) -> str:
    """Remove recorded shell commands and an appended preflight summary.

    Snapshots interleave ``$ <command>`` lines with their responses.  Only the
    response bytes are evidence; command text must never satisfy a check.  The
    same applies to the summary appended by ``tools/probe_host.py``.
    """
    out = []
    in_summary = False
    for line in text.splitlines():
        if line.strip() == "[preflight]":
            in_summary = True
            continue
        if in_summary:
            if re.match(r"^\s*(exit|decision|reasons|warnings)=", line):
                continue
            if not line.strip():
                continue
            in_summary = False
        if COMMAND_RE.match(line) or line.strip() == "$":
            continue
        out.append(line)
    return "\n".join(out) + ("\n" if out else "")


def _uname(text: str) -> tuple:
    matches = UNAME_RE.findall(text)
    if not matches:
        raise SnapshotError("missing uname -srmv Linux line")
    releases = {release for release, _machine in matches}
    machines = {machine for _release, machine in matches}
    if len(releases) != 1 or len(machines) != 1:
        raise SnapshotError("inconsistent uname records")
    release, machine = matches[0]
    return release, machine == "aarch64"


def _page_bytes(text: str) -> int | None:
    # Only a bare getconf PAGE_SIZE result qualifies; never the Mac hw.pagesize.
    m = re.search(r"(?m)^(4096|16384|65536)$", text)
    return int(m.group(1)) if m else None


def _config(text: str) -> dict:
    cfg = {}
    for line in text.splitlines():
        m = re.match(r"^(CONFIG_[A-Z0-9_]+)=([ymn]|-?\d+|\".*\")$", line)
        if m:
            cfg[m.group(1)] = m.group(2)
        m = re.match(r"^# (CONFIG_[A-Z0-9_]+) is not set$", line)
        if m:
            cfg[m.group(1)] = "n"
    return cfg


def _namespace_blocks(text: str) -> tuple:
    """Return the self and PID 1 namespace name sets, in recorded order.

    Each ``ls -l /proc/.../ns/`` block starts with ``total N``.  The snapshot
    command lists ``/proc/self/ns/`` first and ``/proc/1/ns/`` second, so the
    blocks must be paired explicitly instead of pooled into one set.
    """
    lines = text.splitlines()
    blocks = []
    i = 0
    while i < len(lines):
        if re.match(r"^\s*total\s+\d+\s*$", lines[i]):
            names = set()
            j = i + 1
            while j < len(lines):
                m = NS_LINK_RE.search(lines[j])
                if m:
                    names.add(m.group(1))
                    j += 1
                    continue
                if re.match(r"^[l-][rwxStTs-]{9}\s+", lines[j]):
                    j += 1
                    continue
                break
            if names:
                blocks.append(names)
            i = j
        else:
            i += 1
    if len(blocks) < 2:
        raise SnapshotError("missing /proc/self/ns or /proc/1/ns listing")
    if len(blocks) > 2:
        raise SnapshotError("ambiguous namespace listings")
    return blocks[0], blocks[1]


def _has_ns(names: set, leaf: str) -> bool:
    if leaf == "pid":
        return "pid" in names or "pid_for_children" in names
    if leaf == "time":
        return "time" in names or "time_for_children" in names
    return leaf in names


def _selinux(text: str) -> str:
    statuses = SELINUX_RE.findall(text)
    if not statuses:
        return "unknown"
    non_enforcing = [status for status in statuses if status != "Enforcing"]
    return non_enforcing[-1] if non_enforcing else "Enforcing"


def _swap_rows(text: str) -> list:
    """Parse every /proc/swaps row; a missing table is invalid, not empty."""
    lines = text.splitlines()
    header = None
    for index, line in enumerate(lines):
        if SWAP_HEADER_RE.match(line):
            header = index
            break
    if header is None:
        raise SnapshotError("missing /proc/swaps table")

    rows = []
    for line in lines[header + 1:]:
        stripped = line.strip()
        if not stripped:
            continue
        if SWAP_BOUNDARY_RE.match(stripped):
            break
        fields = stripped.split()
        if len(fields) != 5 or fields[1] not in ("partition", "file"):
            raise SnapshotError(f"malformed /proc/swaps row: {stripped}")
        try:
            size, used, priority = int(fields[2]), int(fields[3]), int(fields[4])
        except ValueError:
            raise SnapshotError(f"malformed /proc/swaps row: {stripped}") from None
        rows.append({
            "name": fields[0],
            "type": fields[1],
            "size": size,
            "used": used,
            "priority": priority,
        })
    return rows


def _notes(text: str) -> str:
    m = re.search(r"(?m)^bytes=(\d+) hex=([0-9a-fA-F]+)$", text)
    if not m:
        raise SnapshotError("missing /sys/kernel/notes byte dump")
    claimed = int(m.group(1))
    try:
        blob = bytes.fromhex(m.group(2))
    except ValueError as exc:
        raise SnapshotError("malformed ELF note hex") from exc
    if claimed != len(blob):
        raise SnapshotError("note byte count mismatch")

    build_ids = []
    pos = 0
    while pos + 12 <= len(blob):
        namesz, descsz, ntype = (
            int.from_bytes(blob[pos:pos + 4], "little"),
            int.from_bytes(blob[pos + 4:pos + 8], "little"),
            int.from_bytes(blob[pos + 8:pos + 12], "little"),
        )
        name_start = pos + 12
        desc_start = name_start + ((namesz + 3) & ~3)
        next_pos = desc_start + ((descsz + 3) & ~3)
        if next_pos > len(blob):
            raise SnapshotError("truncated ELF note")
        name = blob[name_start:name_start + namesz].rstrip(b"\x00")
        desc = blob[desc_start:desc_start + descsz]
        if name == b"GNU" and ntype == 3:
            if len(desc) != 20:
                raise SnapshotError("unexpected GNU build-id length")
            build_ids.append(desc.hex())
        if next_pos <= pos:
            raise SnapshotError("non-advancing ELF note")
        pos = next_pos

    if len(build_ids) != 1:
        raise SnapshotError("expected exactly one GNU build-id note")
    shown = re.search(r"(?m)^GNU Build ID:\s*([0-9a-f]{40})\s*$", text)
    if not shown:
        raise SnapshotError("missing displayed GNU Build ID")
    if shown.group(1) != build_ids[0]:
        raise SnapshotError("displayed GNU Build ID does not match note bytes")
    return build_ids[0]


def _single_device(text: str) -> int:
    devices = 0
    for line in text.splitlines():
        if re.match(r"^\S+\s+device(?:\s|$)", line):
            devices += 1
    if devices == 0:
        raise SnapshotError("no adb device record")
    if devices > 1:
        raise SnapshotError("multiple adb devices")
    return devices


def _swap_risk(rows: list, cfg: dict, text: str) -> bool:
    if cfg.get("CONFIG_ZRAM_WRITEBACK") == "y":
        return True
    for row in rows:
        if row["type"] == "file":
            return True
        if "zram" not in row["name"]:
            return True
    m = re.search(r"(?m)^\[backing_dev\]\n([^\n]*)", text)
    if m and m.group(1).strip():
        return True
    return False


def parse_snapshot(text: str, source: str) -> dict:
    text = _response_text(text)
    props = _prop(text)
    kernel_release, aarch64 = _uname(text)
    page = _page_bytes(text)
    cfg = _config(text)
    self_names, pid1_names = _namespace_blocks(text)
    swap_rows = _swap_rows(text)
    build_id = _notes(text)
    _single_device(text)

    if not props.get("ro.product.model"):
        raise SnapshotError("missing ro.product.model")
    if page is None:
        raise SnapshotError("missing getconf PAGE_SIZE")
    if not cfg:
        raise SnapshotError("missing kernel config")

    has = {
        "tmpfs": ("nodev\ttmpfs" in text) or (" tmpfs " in text),
        "memcg": _path_present(text, "/dev/memcg"),
        "binderfs": _path_present(text, "/dev/binderfs") or "nodev\tbinder" in text,
    }

    features = {}
    ns_conflict = False
    for name, key in NS_CONFIG.items():
        cfg_v = cfg.get(key)
        leaf = name[:-3]
        self_has = _has_ns(self_names, leaf)
        pid1_has = _has_ns(pid1_names, leaf)
        if cfg_v == "y":
            if self_has and pid1_has:
                features[name] = "yes"
            elif not self_has and not pid1_has:
                features[name] = "no"
            else:
                features[name] = "unknown"
            if not (self_has and pid1_has):
                ns_conflict = True
        elif cfg_v == "n":
            features[name] = "no"
            if self_has or pid1_has:
                ns_conflict = True
        else:
            features[name] = "unknown"

    def tri(config_value, evidence):
        if config_value == "y":
            return "yes" if evidence else "unknown"
        if config_value == "n":
            return "no"
        return "unknown"

    features["memcg"] = tri(cfg.get("CONFIG_MEMCG"), has["memcg"])
    features["tmpfs"] = tri(cfg.get("CONFIG_TMPFS"), has["tmpfs"])
    features["binderfs"] = tri(cfg.get("CONFIG_ANDROID_BINDERFS"), has["binderfs"])
    features["cgroup_pids"] = tri(cfg.get("CONFIG_CGROUP_PIDS"), True)
    features["memfd"] = tri(cfg.get("CONFIG_MEMFD_CREATE") or cfg.get("CONFIG_MEMFD_ASHMEM_SHIM"), True)
    features["seccomp_filter"] = tri(cfg.get("CONFIG_SECCOMP_FILTER"), True)
    features["zram_writeback"] = tri(cfg.get("CONFIG_ZRAM_WRITEBACK"), True)

    access = bool(re.search(r"(?m)^/dev/access\w*\s", text)) and not re.search(
        r"ls: /dev/access\*: No such file", text
    )
    features["access_token_dev"] = "yes" if access else "no"

    root = bool(re.search(r"(?m)^uid=0\(root\)", text))
    selinux = _selinux(text)
    warnings = []

    reasons = []
    if ns_conflict:
        reasons.append("NS_EVIDENCE_CONFLICT")
    if cfg.get("CONFIG_PID_NS") == "n":
        reasons.append("NO_PID_NS")
    swap_risk = _swap_risk(swap_rows, cfg, text)
    if swap_risk:
        reasons.append("PERSISTENT_SWAP_RISK")

    if not aarch64:
        reasons.append("MISSING_REQUIRED_FEATURE:aarch64")
    if page != 4096:
        reasons.append("MISSING_REQUIRED_FEATURE:page_bytes_4096")
    if cfg.get("CONFIG_BINFMT_ELF") != "y":
        reasons.append("MISSING_REQUIRED_FEATURE:binfmt_elf")
    if not root:
        reasons.append("MISSING_REQUIRED_FEATURE:root")
    if selinux != "Enforcing":
        reasons.append("MISSING_REQUIRED_FEATURE:selinux_enforcing")

    for name in REQUIRED_FEATURES:
        value = features.get(name, "unknown")
        if value == "no":
            reasons.append(f"MISSING_REQUIRED_FEATURE:{name}")
        elif value == "unknown":
            reasons.append(f"UNKNOWN_REQUIRED_FEATURE:{name}")

    if features["cgroup_pids"] != "yes":
        warnings.append("NO_PIDS_CONTROLLER")
    if features["zram_writeback"] != "yes" and not swap_risk:
        warnings.append("RECHECK_SWAP_PATH")

    reasons = list(dict.fromkeys(reasons))
    decision = "BLOCKED" if reasons else "STATIC_PASS"
    return {
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "device": {
            "model": props.get("ro.product.model"),
            "device": props.get("ro.product.device"),
            "platform": props.get("ro.board.platform"),
            "android_release": props.get("ro.build.version.release"),
        },
        "kernel_release": kernel_release,
        "kernel_build_id": build_id,
        "page_bytes": page,
        "selinux": selinux,
        "root_available": root,
        "features": features,
        "decision": decision,
        "reasons": reasons,
        "warnings": warnings,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Parse a read-only P0 snapshot (no ADB, no execution)")
    parser.add_argument("--from", dest="source", required=True, type=Path)
    parser.add_argument("--json", action="store_true", help="emit JSON (always JSON today)")
    args = parser.parse_args(argv)

    try:
        text = args.source.read_text(encoding="utf-8", errors="replace")
        result = parse_snapshot(text, str(args.source))
    except (OSError, SnapshotError) as exc:
        result = {
            "schema_version": SCHEMA_VERSION,
            "source": str(args.source),
            "device": {},
            "kernel_release": None,
            "kernel_build_id": None,
            "page_bytes": None,
            "selinux": "unknown",
            "root_available": False,
            "features": {name: "unknown" for name in FEATURE_NAMES},
            "decision": "INVALID_INPUT",
            "reasons": [str(exc)],
            "warnings": [],
        }
        print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False))
        return 21

    print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if result["decision"] == "STATIC_PASS" else 20


if __name__ == "__main__":
    sys.exit(main())
