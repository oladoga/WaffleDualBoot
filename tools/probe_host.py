#!/usr/bin/env python3
"""Read-only host re-probe (todo.md T03 / TASKS.md R02).

Runs a fixed, read-only ADB whitelist, records per-block return codes, start/end
health, v1 cgroup usage/peak/limits, swap/ZRAM evidence, mount propagation and
explicit R3 unknowns, then validates the snapshot with ``tools/preflight.py``.

There is intentionally no ``--cmd`` or arbitrary remote-command option.
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.preflight import SnapshotError, main as preflight_main, parse_snapshot  # noqa: E402

ADB = os.environ.get("HOA_ADB", "adb")
MAX_TOTAL_SECONDS = 60.0
MAX_COMMAND_SECONDS = 10.0

SHELL_PROPS = (
    "for i in ro.product.brand ro.product.model ro.product.name ro.product.device "
    "ro.product.board ro.product.vendor.device ro.board.platform ro.soc.model "
    "ro.product.cpu.abilist ro.build.version.release ro.build.version.sdk "
    "ro.build.version.security_patch ro.build.id ro.build.display.id "
    "ro.boot.verifiedbootstate ro.boot.flash.locked sys.boot_completed; do "
    "echo \"$i=$(getprop \"$i\")\"; done; "
    "echo [proc_version]; cat /proc/version; echo read_rc=$?; "
    "echo [page_size]; getconf PAGE_SIZE; echo read_rc=$?; "
    "echo [id]; id; "
    "echo [selinux]; getenforce; echo read_rc=$?; "
    "echo [system_server]; pidof system_server; echo read_rc=$?; "
    "echo [su]; command -v su; echo read_rc=$?; "
    "echo [unshare]; command -v unshare; echo read_rc=$?; true"
)

SHELL_NS = (
    "su -c '"
    "echo [status]; grep -E \"^(CapEff|CapBnd|NoNewPrivs|Seccomp|NSpid):\" /proc/self/status; "
    "echo [self_ns]; ls -l /proc/self/ns/; echo read_rc=$?; "
    "echo [pid1_ns]; ls -l /proc/1/ns/; echo read_rc=$?; "
    "echo [meminfo]; grep -E \"^(MemTotal|MemAvailable|SwapTotal|SwapFree|Shmem):\" /proc/meminfo; "
    "echo [swaps]; cat /proc/swaps; echo read_rc=$?; "
    "for i in /sys/block/zram*; do [ -e \"$i\" ] || continue; echo \"[$i]\"; "
    "for j in disksize backing_dev bd_stat writeback_limit_enable writeback_limit; do "
    "echo \"[$j]\"; cat \"$i/$j\" 2>&1; echo read_rc=$?; done; done; "
    "echo [zram_count]; ls -d /sys/block/zram* 2>/dev/null | wc -l; true'"
)

SHELL_CGROUP = (
    "su -c '"
    "echo [proc_cgroups]; cat /proc/cgroups; "
    "echo [self_cgroup]; cat /proc/self/cgroup; "
    "echo [filesystems]; grep -E \"(binder|tmpfs|cgroup|overlay|proc|sysfs)\" /proc/filesystems; "
    "echo [mount_root]; grep -E \" / / \" /proc/1/mountinfo | head -n 20; "
    "echo [mount_dev]; grep -E \" /dev (rw|ro)\" /proc/1/mountinfo | head -n 20; "
    "echo [mount_memcg]; grep \" /dev/memcg \" /proc/1/mountinfo | head -n 20; "
    "echo [mount_cgroup]; grep \" /sys/fs/cgroup \" /proc/1/mountinfo | head -n 20; "
    "echo [mount_binder]; grep \" /dev/binderfs \" /proc/1/mountinfo | head -n 20; "
    "echo [mount_shared_count]; grep -c \" shared:\" /proc/1/mountinfo; "
    "echo [mount_master_count]; grep -c \" master:\" /proc/1/mountinfo; "
    "for f in /sys/fs/cgroup/cgroup.controllers /sys/fs/cgroup/cgroup.subtree_control "
    "/dev/memcg/memory.limit_in_bytes /dev/memcg/memory.memsw.limit_in_bytes "
    "/dev/memcg/memory.use_hierarchy /dev/memcg/memory.usage_in_bytes "
    "/dev/memcg/memory.max_usage_in_bytes /dev/memcg/memory.memsw.usage_in_bytes "
    "/dev/memcg/memory.memsw.max_usage_in_bytes /proc/sys/user/max_pid_namespaces "
    "/proc/sys/user/max_user_namespaces /proc/sys/user/max_mnt_namespaces; do "
    "echo \"[$f]\"; cat \"$f\" 2>&1; echo read_rc=$?; done; "
    "cg=$(sed -n \"s/^[0-9]*:memory:\\(.*\\)$/\\1/p\" /proc/self/cgroup | head -n 1); "
    "case \"$cg\" in *[!A-Za-z0-9_./-]*) cg=\"\";; esac; "
    "if [ -n \"$cg\" ]; then for f in memory.usage_in_bytes memory.max_usage_in_bytes "
    "memory.limit_in_bytes memory.memsw.usage_in_bytes memory.memsw.max_usage_in_bytes "
    "memory.memsw.limit_in_bytes; do echo \"[/dev/memcg$cg/$f]\"; "
    "cat \"/dev/memcg$cg/$f\" 2>&1; echo read_rc=$?; done; fi; "
    "echo [memory_stat_root]; grep -E \"^(cache|rss|swap|shmem) \" /dev/memcg/memory.stat 2>&1; "
    "echo [memory_stat_self]; grep -E \"^(cache|rss|swap|shmem) \" \"/dev/memcg$cg/memory.stat\" 2>&1; "
    "ls -ld /dev/binderfs /dev/binder /dev/hwbinder /dev/vndbinder 2>&1; "
    "ls -d /dev/access* /dev/hdf* 2>&1; true'"
)

SHELL_HEALTH = (
    "su -c '"
    "echo [id]; id; "
    "echo [boot]; getprop sys.boot_completed; "
    "echo [pid]; pidof system_server; "
    "echo [selinux]; getenforce; "
    "echo [uptime]; cat /proc/uptime; "
    "echo [vmstat]; grep -E \"^(pgscan_kswapd|pgscan_direct|pgsteal_kswapd|pgsteal_direct|allocstall|oom_kill|compact_stall|compact_fail):\" /proc/vmstat 2>&1; "
    "echo [pressure]; cat /proc/pressure/memory 2>&1; "
    "echo [thermal]; dumpsys thermalservice 2>&1 | grep \"Thermal Status:\" | head -n 1; "
    "echo [thermal_zones]; for z in /sys/class/thermal/thermal_zone*; do [ -e \"$z\" ] || continue; "
    "t=$(cat \"$z/type\" 2>/dev/null); v=$(cat \"$z/temp\" 2>/dev/null); "
    "echo \"thermal_zone=$z type=$t temp=$v\"; done; "
    "echo [lmkd]; ls -l /sys/module/lowmemorykiller/parameters 2>&1; "
    "cat /sys/module/lowmemorykiller/parameters/minfree 2>&1; true'"
)

SHELL_UNAME = "uname -srmv"
SHELL_BLOCKS = (SHELL_PROPS, SHELL_NS, SHELL_CGROUP)

CONFIG_KEYS = (
    "CONFIG_SYSVIPC", "CONFIG_POSIX_MQUEUE", "CONFIG_IKCONFIG_PROC",
    "CONFIG_CGROUPS", "CONFIG_MEMCG", "CONFIG_CGROUP_SCHED", "CONFIG_CGROUP_PIDS",
    "CONFIG_CPUSETS", "CONFIG_CGROUP_BPF", "CONFIG_NAMESPACES", "CONFIG_UTS_NS",
    "CONFIG_TIME_NS", "CONFIG_IPC_NS", "CONFIG_USER_NS", "CONFIG_PID_NS",
    "CONFIG_NET_NS", "CONFIG_SHMEM", "CONFIG_ARM64_4K_PAGES",
    "CONFIG_ARM64_16K_PAGES", "CONFIG_ARM64_64K_PAGES", "CONFIG_SECCOMP",
    "CONFIG_SECCOMP_FILTER", "CONFIG_BINFMT_ELF", "CONFIG_SWAP",
    "CONFIG_MEMFD_ASHMEM_SHIM", "CONFIG_ZRAM", "CONFIG_ZRAM_WRITEBACK",
    "CONFIG_ASHMEM", "CONFIG_ANDROID_BINDER_IPC", "CONFIG_ANDROID_BINDERFS",
    "CONFIG_ANDROID_BINDER_DEVICES", "CONFIG_OVERLAY_FS", "CONFIG_TMPFS",
    "CONFIG_TMPFS_POSIX_ACL", "CONFIG_TMPFS_XATTR", "CONFIG_TMPFS_INODE64",
    "CONFIG_MEMFD_CREATE", "CONFIG_EROFS_FS", "CONFIG_SECURITY_SELINUX",
)

SECTION_RE = re.compile(r"(?m)^\[([A-Za-z0-9_.-]+)\]\s*$")
PATH_RE = re.compile(r"(?m)^\[(/[^\]]+)\]\s*$")
THERMAL = {0: "NONE", 1: "LIGHT", 2: "MODERATE", 3: "SEVERE",
           4: "CRITICAL", 5: "EMERGENCY", 6: "SHUTDOWN"}


class ProbeError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.code = code
        self.detail = detail


def _decode(raw) -> str:
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else (raw or "")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _exec(argv: list, start: float) -> dict:
    left = MAX_TOTAL_SECONDS - (time.monotonic() - start)
    if left <= 0:
        raise ProbeError("TOTAL_TIMEOUT")
    try:
        proc = subprocess.run(
            [ADB] + list(argv),
            capture_output=True, timeout=min(MAX_COMMAND_SECONDS, left), check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ProbeError("ADB_TIMEOUT", " ".join(argv)) from exc
    except OSError as exc:
        raise ProbeError("ADB_UNAVAILABLE", str(exc)) from exc
    rc = getattr(proc, "returncode", 0)
    return {
        "argv": list(argv),
        "rc": int(rc) if rc is not None else 0,
        "stdout": getattr(proc, "stdout", b"") or b"",
        "stderr": getattr(proc, "stderr", b"") or b"",
    }


def _pick_device(text: str) -> tuple:
    records = []
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+(device|unauthorized|offline)(?:\s|$)", line)
        if m:
            records.append((m.group(1), m.group(2), line))
    if not records:
        raise ProbeError("NO_DEVICE")
    if len(records) > 1:
        raise ProbeError("MULTIPLE_DEVICES", str(len(records)))
    serial, state, line = records[0]
    if state != "device":
        raise ProbeError("DEVICE_NOT_READY", state)
    m = re.search(r"\btransport_id:(\d+)\b", line)
    if not m:
        raise ProbeError("NO_TRANSPORT_ID")
    return serial, m.group(1), line


def _notes_text(blob: bytes) -> str:
    build_ids = []
    pos = 0
    while pos + 12 <= len(blob):
        namesz = int.from_bytes(blob[pos:pos + 4], "little")
        descsz = int.from_bytes(blob[pos + 4:pos + 8], "little")
        ntype = int.from_bytes(blob[pos + 8:pos + 12], "little")
        name_start = pos + 12
        desc_start = name_start + ((namesz + 3) & ~3)
        next_pos = desc_start + ((descsz + 3) & ~3)
        if next_pos > len(blob):
            raise ProbeError("BAD_NOTES", "truncated")
        name = blob[name_start:name_start + namesz].rstrip(b"\x00")
        if name == b"GNU" and ntype == 3 and descsz == 20:
            build_ids.append(blob[desc_start:desc_start + 20].hex())
        if next_pos <= pos:
            raise ProbeError("BAD_NOTES", "non-advancing")
        pos = next_pos
    if len(build_ids) != 1:
        raise ProbeError("BAD_NOTES", f"build_ids={len(build_ids)}")
    return f"bytes={len(blob)} hex={blob.hex()}\nGNU Build ID: {build_ids[0]}\n"


def _config_text(blob: bytes) -> str:
    try:
        plain = gzip.decompress(blob)
    except OSError as exc:
        raise ProbeError("CONFIG_UNREADABLE", str(exc)) from exc
    digest = hashlib.sha256(plain).hexdigest()
    lines = [
        line for line in plain.decode("utf-8", "replace").splitlines()
        if any(line.startswith(key + "=") or line == f"# {key} is not set" for key in CONFIG_KEYS)
    ]
    return f"uncompressed_sha256={digest}\n" + "\n".join(lines) + "\n"


def _section(text: str, name: str):
    start = None
    for m in SECTION_RE.finditer(text):
        if m.group(1) == name:
            start = m.end()
            break
    if start is None:
        return None
    nxt = SECTION_RE.search(text, start)
    return text[start:(nxt.start() if nxt else len(text))].strip("\n")


def _path_values(text: str) -> dict:
    out = {}
    matches = list(PATH_RE.finditer(text))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        out[match.group(1)] = text[match.end():end].strip("\n")
    return out


def _first_int(body: str):
    m = re.search(r"(?m)^\s*(-?\d+)\s*$", body or "")
    return int(m.group(1)) if m else None


def _parse_health(text: str) -> dict:
    pid_text = _section(text, "pid") or ""
    pids = [int(x) for x in re.findall(r"\b\d+\b", pid_text)]
    selinux_text = _section(text, "selinux") or ""
    m = re.search(r"(?m)^(Enforcing|Permissive|Disabled)\s*$", selinux_text)
    uptime = (_section(text, "uptime") or "").split()
    vmstat = {
        key: int(value)
        for key, value in re.findall(r"(?m)^([a-z_]+):\s+(\d+)$", _section(text, "vmstat") or "")
    }
    pressure = {}
    for kind, a10, a60, a300, total in re.findall(
        r"(?m)^(some|full)\s+avg10=([\d.]+)\s+avg60=([\d.]+)\s+avg300=([\d.]+)\s+total=(\d+)$",
        _section(text, "pressure") or "",
    ):
        pressure[f"{kind}_total_us"] = int(total)
        pressure[f"{kind}_avg10"] = float(a10)
        pressure[f"{kind}_avg60"] = float(a60)
        pressure[f"{kind}_avg300"] = float(a300)
    thermal_text = _section(text, "thermal") or ""
    tm = re.search(r"Thermal Status:\s*(\d+)", thermal_text)
    status = THERMAL.get(int(tm.group(1))) if tm else None
    zones = []
    for zone, kind, temp in re.findall(
        r"(?m)^thermal_zone=(\S+)\s+type=(.*?)\s+temp=(-?\d*)\s*$",
        _section(text, "thermal_zones") or "",
    ):
        zones.append({"path": zone, "type": kind, "temp_millic": int(temp) if temp else None})
    return {
        "root": "uid=0(root)" in (_section(text, "id") or ""),
        "boot": (_section(text, "boot") or "").strip(),
        "pids": pids,
        "pid": pids[0] if len(pids) == 1 else None,
        "selinux": m.group(1) if m else "unknown",
        "uptime_s": float(uptime[0]) if uptime else None,
        "vmstat": vmstat,
        "pressure": pressure,
        "thermal_status": status,
        "thermal_zones": zones,
        "lmkd_section_present": _section(text, "lmkd") is not None,
    }


def _parse_meminfo(text: str) -> dict:
    out = {}
    for key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree", "Shmem"):
        m = re.search(rf"(?m)^{key}:\s+(\d+)\s+kB\s*$", text)
        out[key] = int(m.group(1)) * 1024 if m else None
    return out


def _memory_stat(body: str) -> dict:
    return {k: int(v) for k, v in re.findall(r"(?m)^(cache|rss|swap|shmem)\s+(\d+)$", body or "")}


def _parse_cgroup(text: str) -> dict:
    values = _path_values(text)
    self_cg = _section(text, "self_cgroup") or ""
    m = re.search(r"(?m)^\d+:memory:(.*)$", self_cg)
    path = m.group(1).strip() if m else None
    base = "" if path in (None, "/") else path.rstrip("/")
    names = {
        "memory.usage_in_bytes": "usage_bytes",
        "memory.max_usage_in_bytes": "peak_bytes",
        "memory.limit_in_bytes": "limit_bytes",
        "memory.memsw.usage_in_bytes": "memsw_usage_bytes",
        "memory.memsw.max_usage_in_bytes": "memsw_peak_bytes",
        "memory.memsw.limit_in_bytes": "memsw_limit_bytes",
    }
    root = {
        short: _first_int(values.get(f"/dev/memcg/{name}", ""))
        for name, short in names.items()
    }
    own = {
        short: _first_int(values.get(f"/dev/memcg{base}/{name}", ""))
        for name, short in names.items()
    } if path else {}
    return {
        "self_path": path,
        "root": root,
        "self": own,
        "memory_stat_root": _memory_stat(_section(text, "memory_stat_root") or ""),
        "memory_stat_self": _memory_stat(_section(text, "memory_stat_self") or "") if path else {},
    }


def _parse_mounts(text: str) -> dict:
    out = {}
    for name in ("mount_root", "mount_dev", "mount_memcg", "mount_cgroup", "mount_binder"):
        entries = []
        for line in (_section(text, name) or "").splitlines():
            if not line.strip():
                continue
            shared = re.search(r"\bshared:(\d+)", line)
            master = re.search(r"\bmaster:(\d+)", line)
            entries.append({
                "line": line.strip(),
                "shared": int(shared.group(1)) if shared else None,
                "master": int(master.group(1)) if master else None,
            })
        out[name] = entries
    for name in ("mount_shared_count", "mount_master_count"):
        m = re.search(r"\d+", _section(text, name) or "")
        out[name] = int(m.group(0)) if m else None
    return out


def _command_line(argv: list) -> str:
    rendered = [repr(arg) if (" " in arg or "\n" in arg) else arg for arg in [ADB] + list(argv)]
    return "$ " + " ".join(rendered)


def _unique_path(out_dir: Path) -> Path:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    candidate = out_dir / f"p0-{stamp}.txt"
    index = 1
    while candidate.exists():
        candidate = out_dir / f"p0-{stamp}-{index}.txt"
        index += 1
    return candidate


def probe(out_dir: Path) -> dict:
    start = time.monotonic()
    out_dir.mkdir(parents=True, exist_ok=True)
    parts, blocks = [], []

    def record(name: str, result: dict, body: str, required: bool = True) -> str:
        parts.append(_command_line(result["argv"]))
        parts.append(body.rstrip("\n"))
        parts.append(f"[probe:{name}:rc={result['rc']}]")
        if result["stderr"]:
            parts.append(f"[probe:{name}:stderr_bytes={len(result['stderr'])}]")
        blocks.append({
            "name": name, "rc": result["rc"], "required": required,
            "status": "ok" if result["rc"] == 0 else ("blocked" if required else "unknown"),
        })
        if required and result["rc"] != 0:
            raise ProbeError("BLOCK_READ_FAILED", f"{name} rc={result['rc']}")
        return body

    def shell(name: str, block: str, required: bool = True) -> str:
        result = _exec(["-t", transport, "shell", block], start)
        return record(name, result, _decode(result["stdout"]), required)

    devices = _exec(["devices", "-l"], start)
    if devices["rc"] != 0:
        raise ProbeError("ADB_DEVICES_FAILED", f"rc={devices['rc']}")
    serial, transport, _ = _pick_device(_decode(devices["stdout"]))
    parts.append(_command_line(devices["argv"]))
    parts.append(_decode(devices["stdout"]).replace(serial, "<redacted>").rstrip("\n"))
    parts.append(f"[probe:devices:rc={devices['rc']}]")
    blocks.append({"name": "devices", "rc": devices["rc"], "required": True, "status": "ok"})

    health_start_text = shell("health_start", SHELL_HEALTH)
    h_start = _parse_health(health_start_text)
    if not h_start["root"]:
        raise ProbeError("SU_DENIED")
    if h_start["boot"] != "1":
        raise ProbeError("BOOT_INCOMPLETE", h_start["boot"])
    if h_start["pid"] is None:
        raise ProbeError("SYSTEM_SERVER_UNKNOWN", f"pids={h_start['pids']}")

    shell("props", SHELL_PROPS)
    shell("ns", SHELL_NS)
    shell("cgroup", SHELL_CGROUP)

    config_result = _exec(["-t", transport, "exec-out", "su", "-c", "cat /proc/config.gz"], start)
    config_body = _config_text(config_result["stdout"])
    record("config", config_result, config_body)

    notes_result = _exec(["-t", transport, "exec-out", "su", "-c", "cat /sys/kernel/notes"], start)
    notes_body = _notes_text(notes_result["stdout"])
    record("notes", notes_result, notes_body)

    health_end_text = shell("health_end", SHELL_HEALTH)
    h_end = _parse_health(health_end_text)
    if not h_end["root"]:
        raise ProbeError("ROOT_LOST")
    if h_end["boot"] != "1":
        raise ProbeError("BOOT_INCOMPLETE", h_end["boot"])
    if h_end["pids"] != h_start["pids"]:
        raise ProbeError("HEALTH_CHANGED", f"pid {h_start['pids']} -> {h_end['pids']}")
    if h_end["selinux"] != h_start["selinux"]:
        raise ProbeError("HEALTH_CHANGED", f"selinux {h_start['selinux']} -> {h_end['selinux']}")

    devices_end = _exec(["devices", "-l"], start)
    try:
        serial_end, transport_end, _ = _pick_device(_decode(devices_end["stdout"]))
    except ProbeError as exc:
        raise ProbeError("CONNECTION_CHANGED", exc.code) from exc
    if (serial_end, transport_end) != (serial, transport):
        raise ProbeError("CONNECTION_CHANGED", "device identity changed")
    state = _exec(["-t", transport, "get-state"], start)
    if state["rc"] != 0 or _decode(state["stdout"]).strip() != "device":
        raise ProbeError("CONNECTION_CHANGED", "get-state")

    # Keep the strict `uname -srmv` line as the final evidence line.  It must
    # not be followed by another non-space token, or the line-oriented parser
    # in tools/preflight.py could fold the next token into the machine field.
    uname = _exec(["-t", transport, "shell", SHELL_UNAME], start)
    parts.append(_command_line(uname["argv"]))
    parts.append(f"[probe:uname:rc={uname['rc']}]")
    if uname["stderr"]:
        parts.append(f"[probe:uname:stderr_bytes={len(uname['stderr'])}]")
    parts.append(_decode(uname["stdout"]).rstrip("\n"))
    blocks.append({
        "name": "uname", "rc": uname["rc"], "required": True,
        "status": "ok" if uname["rc"] == 0 else "blocked",
    })
    if uname["rc"] != 0:
        raise ProbeError("BLOCK_READ_FAILED", f"uname rc={uname['rc']}")

    text = "\n".join(parts) + "\n"
    text = text.replace(serial, "<redacted>")
    try:
        parsed = parse_snapshot(text, "<probe>")
    except SnapshotError as exc:
        raise ProbeError("PARTIAL_EVIDENCE", str(exc)) from exc

    path = _unique_path(out_dir)
    with path.open("x", encoding="utf-8") as handle:
        handle.write(text)

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = preflight_main(["--from", str(path)])
    result = json.loads(buf.getvalue())
    summary = (
        f"\n[preflight]\nexit={rc}\ndecision={result['decision']}\n"
        f"reasons={json.dumps(result['reasons'], ensure_ascii=False)}\n"
        f"warnings={json.dumps(result['warnings'], ensure_ascii=False)}\n"
    )
    with path.open("a", encoding="utf-8") as handle:
        handle.write(summary)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    path.with_suffix(path.suffix + ".sha256").write_text(
        f"{digest}  {path.name}\n", encoding="utf-8"
    )

    reset = []
    for key in sorted(set(h_start["vmstat"]) & set(h_end["vmstat"])):
        if h_end["vmstat"][key] < h_start["vmstat"][key]:
            reset.append(key)
    for key in ("some_total_us", "full_total_us"):
        before, after = h_start["pressure"].get(key), h_end["pressure"].get(key)
        if before is not None and after is not None and after < before:
            reset.append(key)
    unknowns = []
    if reset:
        unknowns.append("COUNTER_RESET")
    if h_start["thermal_status"] in (None, "UNKNOWN"):
        unknowns.append("THERMAL_STATUS_SOURCE_UNKNOWN")
    unknowns.append("LMKD_COUNTER_SOURCE_UNKNOWN")

    out = {
        "path": str(path),
        "sha256": digest,
        "adb_calls": 11,
        "preflight_exit": rc,
        "decision": result["decision"],
        "reasons": result["reasons"],
        "warnings": result["warnings"],
        "kernel_build_id": result.get("kernel_build_id"),
        "blocks": blocks,
        "health": {
            "start": h_start,
            "end": h_end,
            "system_server_pid_stable": h_start["pids"] == h_end["pids"],
            "selinux_stable": h_start["selinux"] == h_end["selinux"],
            "counter_reset": reset,
        },
        "r3": {
            "thermal_status": h_start["thermal_status"],
            "thermal_status_end": h_end["thermal_status"],
            "thermal_zones": h_start["thermal_zones"],
            "lmkd_kill_count": None,
            "lmkd_source": "UNKNOWN_NO_TRUSTED_READ_ONLY_COUNTER",
            "psi": h_start["pressure"],
            "vmstat": h_start["vmstat"],
            "meminfo": _parse_meminfo(text),
            "cgroup": _parse_cgroup(text),
            "mounts": _parse_mounts(text),
        },
        "unknowns": unknowns,
    }
    path.with_suffix(path.suffix + ".status.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Read-only P0 host re-probe (fixed whitelist)")
    parser.add_argument("--out", type=Path, default=Path("artifacts/p0-reprobe"))
    args = parser.parse_args(argv)

    try:
        result = probe(args.out)
    except ProbeError as exc:
        print(f"BLOCKED: {exc.code}" + (f" ({exc.detail})" if exc.detail else ""), file=sys.stderr)
        return 20
    except OSError as exc:
        print(f"BLOCKED: IO_ERROR ({exc})", file=sys.stderr)
        return 20

    print(json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True))
    if result["preflight_exit"] == 21:
        return 21
    return result["preflight_exit"]


if __name__ == "__main__":
    sys.exit(main())
