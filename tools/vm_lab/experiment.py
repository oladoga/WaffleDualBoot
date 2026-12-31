#!/usr/bin/env python3
"""ADR-001 open-source validation harness (v2 remediation, lab only).

- Offline build/verify and strict isolation prechecks.
- Raw serial/runner stdout/stderr and any private-path temp stay out-of-repo
  under dedicated 0700/0600 dirs; repository only receives sanitized JSON.
- Attempt numbers are atomically reserved before launch (max 3), never
  overwritten; launch/timeout/parse/validation failures still persist evidence.
- Strict validator rejects panics, wrong root device, wrong RO errno,
  duplicate/conflicting keys, lifecycle reorder, session/memory mismatches.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import guest, pack, runner  # noqa: E402

ART = runner.ART
ATTEMPTS = ART / "attempts"
RAW_BASE = Path.home() / "harmony-firmware/hoa-adr001-raw"
MAX_ATTEMPTS = 3
EXPECTED_DEV = {
    "/dev/console": {"major": 5, "minor": 1, "mode": 0o020600},
    "/dev/null": {"major": 1, "minor": 3, "mode": 0o020666},
    "/dev/zero": {"major": 1, "minor": 5, "mode": 0o020666},
    "/dev/random": {"major": 1, "minor": 8, "mode": 0o020666},
    "/dev/urandom": {"major": 1, "minor": 9, "mode": 0o020666},
}
EXPECTED_RAM_WRITE = len(b"ADR001-RAM-WRITE-OK\n")
PANIC_PATTERNS = ("kernel panic", "attempted to kill init", "not syncing")


class ExpError(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise ExpError(msg)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sanitize_text(s: str) -> str:
    s = re.sub(r"/" r"Users/[^\s:'\"]+", "<private-path>", s)
    s = re.sub(r"/" r"private/[^\s:'\"]+", "<private-path>", s)
    return s.replace("hoa.seed=", "hoa.seed=<redacted>")


def _is_inside(p: Path, parent: Path) -> bool:
    try:
        p.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def verify_runner_artifact(art: Path = ART, source: Path = runner.D / "runner.m"):
    audit = runner.static_audit_source(source.read_bytes())
    rp = Path(art) / "build/runner"
    need(rp.is_file(), "runner artifact missing")
    st = os.lstat(rp)
    need(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
         st.st_uid == os.getuid() and st.st_nlink == 1 and
         stat.S_IMODE(st.st_mode) == 0o700, "runner artifact unsafe")
    tmp = guest.out_of_repo_temp("hoa-adr001-runner-check-")
    try:
        rebuilt = tmp / "runner"
        ra = runner.compile_runner(rebuilt)
        need(ra["binary_sha256"] == pack.sha256_file(rp),
             "runner artifact differs from source rebuild")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {"static_audit": audit, "source_sha256": pack.sha256_file(source),
            "artifact_sha256": pack.sha256_file(rp),
            "artifact_bytes": st.st_size, "rebuilt_matches_artifact": True}


def build_offline(rebuild_compare=True):
    ART.mkdir(parents=True, exist_ok=True)
    build = ART / "build"
    build.mkdir(mode=0o700, exist_ok=True)
    kaudit = runner.verify_kernel_config()
    audit = runner.static_audit_source()
    ra = runner.compile_runner(build / "runner")
    parity = verify_runner_artifact(ART)
    gman, _ = guest.build_all(ART, rebuild_compare=rebuild_compare)
    out = {
        "schema": "adr001-offline-build-v2",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "kernel_config_audit": kaudit,
        "runner_static_audit": audit,
        "runner_build": ra,
        "runner_parity": parity,
        "guest": {
            "init_bytes": gman["init"]["bytes"],
            "init_sha256": gman["init"]["sha256"],
            "probe_bytes": gman["probe"]["bytes"],
            "probe_sha256": gman["probe"]["sha256"],
            "initramfs_bytes": gman["initramfs"]["bytes"],
            "initramfs_sha256": gman["initramfs"]["sha256"],
            "disk_bytes": gman["disk"]["bytes"],
            "disk_sha256": gman["disk"]["sha256"],
            "disk_rebuild_identical": gman["disk"]["rebuild_identical"],
            "e2fsck_exit": gman["disk"]["e2fsck"]["exit"],
        },
    }
    txt = json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    pack.safe_write_manifest(
        ART / "offline-build.json", txt, allow_replace=True,
        existing_schema_prefix="adr001-offline-build")
    return out


def verify_pre_run(art: Path = ART):
    kaudit = runner.verify_kernel_config()
    audit = runner.static_audit_source()
    v = guest.verify_open_source_build(art)
    parity = verify_runner_artifact(art)
    man = json.loads((Path(art) / "open-source-manifest.json").read_text())
    need(man["schema"] == "adr001-open-source-build-v2", "open-source schema")
    need(man["required_mount_dirs"] == list(pack.REQUIRED_MOUNT_DIRS),
         "required mount dirs manifest")
    txt = (Path(art) / "open-source-manifest.json").read_text()
    need("/" + "Users/" not in txt and "hoa.seed" not in txt, "manifest clean")
    return {"kernel_config_audit": kaudit, "static_audit": audit,
            "runner_parity": parity, "guest": v,
            "manifest_entries": len(man["entries"])}


def parse_records(text: str):
    p = runner.parse_serial(text)
    by = {}
    for r in p["records"]:
        by.setdefault(r["marker"], []).append(r)
    return p, by


def _int(v, name):
    try:
        return int(v)
    except Exception:
        raise ExpError("bad int field %s=%r" % (name, v))


def validate_open_source(control_text: str, manifest: dict, result: dict,
                         expected_session: str | None = None,
                         expected_memory_mb: int | None = None):
    low = control_text.lower()
    for pat in PANIC_PATTERNS:
        need(pat not in low, "panic pattern in serial: " + pat)
    parsed, by = parse_records(control_text)
    checks = {}
    details = {}
    need(not parsed["malformed"], "malformed ADR001 lines: %r" % parsed["malformed"][:2])

    def one(marker):
        rs = by.get(marker, [])
        need(len(rs) == 1, "expected exactly one %s record, got %d" % (marker, len(rs)))
        return rs[0]

    def keyed(marker, keys):
        out = {}
        for r in by.get(marker, []):
            key = tuple(r.get(k) for k in keys)
            need(all(v is not None for v in key), "missing key in %s: %r" % (marker, key))
            need(key not in out, "duplicate/conflicting key %s: %r" % (marker, key))
            out[key] = r
        return out

    for bad in ("ADR001_INIT_ABORT", "ADR001_PROBE_ABORT"):
        need(not by.get(bad), "abort marker present: " + bad)
    checks["no_abort_or_panic"] = True

    # Lifecycle order
    order = ["ADR001_INIT_BEGIN", "ADR001_INIT_SEED", "ADR001_INIT_DEV",
             "ADR001_INIT_MOUNT", "ADR001_INIT_RAM_MOUNTS", "ADR001_INIT_DEVNODES",
             "ADR001_INIT_SWITCHROOT", "ADR001_INIT_EXEC", "ADR001_PROBE_BEGIN",
             "ADR001_FDS", "ADR001_OLDROOT_ESCAPE", "ADR001_OLDROOT_INIT",
             "ADR001_BLOCK", "ADR001_PROBE_END"]
    pos = {}
    for marker in order:
        one(marker)
        idxs = [i for i, r in enumerate(parsed["records"]) if r["marker"] == marker]
        need(len(idxs) == 1, "single lifecycle marker " + marker)
        pos[marker] = idxs[0]
    prev = -1
    for marker in order:
        need(pos[marker] > prev, "lifecycle order violated at " + marker)
        prev = pos[marker]
    ib, pe = pos["ADR001_PROBE_BEGIN"], pos["ADR001_PROBE_END"]
    px = pos["ADR001_INIT_EXEC"]
    probe_markers = {
        "ADR001_PROBE_BEGIN", "ADR001_PROBE_END", "ADR001_FDS",
        "ADR001_OLDROOT_ESCAPE", "ADR001_OLDROOT_INIT", "ADR001_MOUNT",
        "ADR001_MPOINT", "ADR001_DEVNODE", "ADR001_DEVBEHAVIOR",
        "ADR001_BLOCK", "ADR001_STAT", "ADR001_XATTR", "ADR001_READLINK",
        "ADR001_WRITE_RO", "ADR001_RAM_WRITE", "ADR001_STATFS",
        "ADR001_MEM", "ADR001_RSS"}
    for i, r in enumerate(parsed["records"]):
        m = r["marker"]
        if m.startswith("ADR001_INIT_"):
            need(i < ib, "INIT record after probe begin: " + m)
        elif m in probe_markers:
            need(ib <= i <= pe, "probe record outside probe lifecycle: " + m)
        elif m == "ADR001_POWEROFF":
            need(i > pe, "poweroff before probe end")
        else:
            raise ExpError("unknown ADR001 marker " + m)
    need(px < ib, "INIT_EXEC before PROBE_BEGIN")
    checks["lifecycle_order_strict"] = True

    # INIT markers
    one("ADR001_INIT_BEGIN")
    seed = one("ADR001_INIT_SEED")
    need(seed.get("add") == "1" and seed.get("crng") == "1", "seed add/crng")
    ms = _int(seed.get("ms"), "seed_ms")
    need(0 <= ms < 3000, "seed wait bounded")
    details["seed_ms"] = ms
    checks["init_seed_added_crng"] = True
    dev = one("ADR001_INIT_DEV")
    vmaj, vmin = _int(dev.get("major"), "major"), _int(dev.get("minor"), "minor")
    need(dev.get("vda") == "1" and vmaj >= 0 and vmin >= 0, "vda identity")
    details["vda_major_minor"] = [vmaj, vmin]
    checks["vda_identified"] = True
    im = one("ADR001_INIT_MOUNT")
    need(im.get("dev") == "/dev/vda" and im.get("root") == "/newroot" and
         im.get("fstype") == "ext4" and im.get("opts") == "ro,nodev" and
         im.get("sysfs_ro") == "1", "init ext4 mount marker")
    checks["ext4_mounted_ro_nodev_sysfs_ro"] = True
    rm = one("ADR001_INIT_RAM_MOUNTS")
    need(rm.get("data") == "64MiB" and rm.get("tmp") == "64MiB" and
         rm.get("dev") == "16MiB" and rm.get("tmp_mode") == "1777_choice",
         "ram mount marker and tmp 1777 choice disclosure")
    checks["ram_mounts_configured"] = True
    dn = one("ADR001_INIT_DEVNODES")
    need(dn.get("count") == "5" and dn.get("ok") == "1", "init devnodes marker")
    checks["init_devnodes_verified"] = True
    one("ADR001_INIT_SWITCHROOT")
    need(one("ADR001_INIT_EXEC").get("path") == "/system/bin/init", "exec path")
    checks["switchroot_exec"] = True

    # Probe identity / fd / old root
    pb = one("ADR001_PROBE_BEGIN")
    need(pb.get("pid") == "1" and pb.get("uid") == "0", "probe pid1 uid0")
    fds = one("ADR001_FDS")
    need(fds.get("extra") == "0" and fds.get("cwd") == "/" and
         fds.get("pid") == "1" and fds.get("ppid") == "0" and fds.get("uid") == "0",
         "probe fd clean/pid1")
    checks["probe_is_pid1_uid0_no_extra_fds"] = True
    oe = one("ADR001_OLDROOT_ESCAPE")
    need(oe.get("opened") == "0" and oe.get("errno") == "2", "old root sentinel")
    oi = one("ADR001_OLDROOT_INIT")
    need(oi.get("exists") == "1" and oi.get("type") == "symlink",
         "new root /init symlink (old root replaced)")
    checks["old_root_not_reachable_new_root_active"] = True

    # mounts
    mounts = keyed("ADR001_MOUNT", ("point",))
    need(set(mounts) == {("/",), ("/data",), ("/tmp",), ("/dev",),
                         ("/proc",), ("/sys",)}, "mount point set")
    root = mounts[("/",)]
    need(root.get("source") == "/dev/vda" and root.get("fstype") == "ext4",
         "root source/fstype")
    root_opts = root.get("opts", "").split(",")
    need("ro" in root_opts and "nodev" in root_opts, "root ro,nodev")
    need("nosuid" not in root_opts and "noexec" not in root_opts,
         "root must not be nosuid/noexec")
    details["root_mount"] = {k: root.get(k) for k in ("source", "fstype", "opts")}
    need(mounts[("/proc",)].get("fstype") == "proc", "/proc mounted")
    need(mounts[("/sys",)].get("fstype") == "sysfs", "/sys mounted")
    for pt in ("/data", "/tmp", "/dev"):
        r = mounts[(pt,)]
        need(r.get("fstype") == "tmpfs", pt + " tmpfs")
        opts = r.get("opts", "").split(",")
        need("nosuid" in opts and any(o.startswith("size=") for o in opts),
             pt + " bounded opts")
    checks["mounts_ro_ext4_bounded_ram_tmpfs"] = True

    # probe mountpoint identity/mode
    mp = keyed("ADR001_MPOINT", ("path",))
    need(set(mp) == {(p,) for p in ("/data", "/tmp", "/dev", "/proc", "/sys")},
         "mountpoint stat set")
    ent = {e["path"]: e for e in manifest["entries"]}
    for p in pack.REQUIRED_MOUNT_DIRS:
        need(p in ent and ent[p]["kind"] == "dir", "manifest mount dir " + p)
    for p in ("/data", "/tmp", "/dev", "/proc", "/sys"):
        need(mp[(p,)].get("type") == "dir", "mountpoint type dir " + p)
    d = ent["/data"]
    need(int(mp[("/data",)]["mode"], 8) == int(d["mode"], 8) and
         _int(mp[("/data",)]["uid"], "uid") == d["uid"] and
         _int(mp[("/data",)]["gid"], "gid") == d["gid"],
         "/data tmpfs must preserve original dir identity/mode")
    need(int(mp[("/tmp",)]["mode"], 8) == 0o041777 and
         mp[("/tmp",)]["uid"] == "0" and mp[("/tmp",)]["gid"] == "0",
         "/tmp tmpfs sticky 1777 0:0 choice")
    need(int(mp[("/dev",)]["mode"], 8) == 0o040755 and
         mp[("/dev",)]["uid"] == "0" and mp[("/dev",)]["gid"] == "0",
         "/dev tmpfs 0755 0:0 choice")
    checks["tmpfs_identity_mode_and_bounds"] = True

    # Device nodes + minimal behavior
    dns = keyed("ADR001_DEVNODE", ("path",))
    need(set(dns) == {(p,) for p in EXPECTED_DEV}, "devnode set")
    for path, exp in EXPECTED_DEV.items():
        r = dns[(path,)]
        need(r.get("exists") == "1" and r.get("type") == "chr",
             "char device " + path)
        need(int(r["mode"], 8) == exp["mode"], "devnode mode " + path)
        need(r.get("uid") == "0" and r.get("gid") == "0", "devnode uid/gid " + path)
        need(_int(r.get("major"), "major") == exp["major"] and
             _int(r.get("minor"), "minor") == exp["minor"], "devnode rdev " + path)
        need(_int(r.get("expect_major"), "emaj") == exp["major"] and
             _int(r.get("expect_minor"), "emin") == exp["minor"],
             "devnode expect rdev " + path)
    checks["device_nodes_char_rdev_mode_exact"] = True
    db = one("ADR001_DEVBEHAVIOR")
    need(_int(db.get("null_write_rc"), "nwr") == 4 and
         _int(db.get("null_read_rc"), "nrd") == 0 and
         _int(db.get("zero_read_rc"), "zrd") == 4 and
         db.get("zero_all_zero") == "1", "dev behavior null/zero")
    checks["device_minimal_behavior"] = True

    blk = one("ADR001_BLOCK")
    need(blk.get("ro") == "1" and blk.get("dev") == "%d:%d" % (vmaj, vmin),
         "virtio-blk ro flag and identity")
    details["block"] = {"ro": blk.get("ro"), "dev": blk.get("dev")}
    checks["block_device_readonly"] = True

    # stat/xattr/link checks
    stats = keyed("ADR001_STAT", ("path",))
    tmap = {"reg": "file", "dir": "dir", "sym": "symlink"}
    for path in ("/system/bin/init", "/system/etc/init.cfg",
                 "/system/etc/adr001_cap", "/system/etc/adr001_hard_a",
                 "/system/etc/adr001_hard_b", "/system/etc/adr001_link",
                 "/system/etc/adr001_target"):
        need((path,) in stats, "stat record " + path)
        st = stats[(path,)]
        e = ent[path]
        need(tmap.get(st.get("type")) == e["kind"], "stat type " + path)
        need(int(st["mode"], 8) == int(e["mode"], 8), "stat mode " + path)
        need(_int(st.get("uid"), "uid") == e["uid"] and
             _int(st.get("gid"), "gid") == e["gid"], "stat uid/gid " + path)
        if e["kind"] in ("file", "symlink"):
            need(_int(st.get("size"), "size") == e["size"], "stat size " + path)
    need(set(stats) == {(p,) for p in (
        "/system/bin/init", "/system/etc/init.cfg", "/system/etc/adr001_cap",
        "/system/etc/adr001_hard_a", "/system/etc/adr001_hard_b",
        "/system/etc/adr001_link", "/system/etc/adr001_target")},
        "stat path set")
    st_a, st_b = stats[("/system/etc/adr001_hard_a",)], stats[("/system/etc/adr001_hard_b",)]
    need(st_a["ino"] == st_b["ino"] and _int(st_a["nlink"], "nlink") == 2 and
         _int(st_b["nlink"], "nlink") == 2, "hardlink identity in guest")
    rl = one("ADR001_READLINK")
    need(rl.get("target") == "adr001_target", "symlink target in guest")
    checks["guest_metadata_hardlink_symlink"] = True

    xr = keyed("ADR001_XATTR", ("path", "name"))
    for path in ("/system/bin/init", "/system/etc/init.cfg",
                 "/system/etc/adr001_cap", "/system/etc/adr001_hard_a",
                 "/system/etc/adr001_hard_b", "/system/etc/adr001_link",
                 "/system/etc/adr001_target"):
        e = ent[path]
        xm = {x["name"]: x for x in e["xattrs"]}
        for name in ("security.selinux", "security.capability", "user.adr001"):
            r = xr.get((path, name))
            need(r is not None, "xattr record %s %s" % (path, name))
            if name in xm:
                need(_int(r.get("len"), "xlen") == xm[name]["bytes"] and
                     r.get("sha256") == xm[name]["sha256"],
                     "xattr exact %s %s" % (path, name))
            else:
                need(r.get("len") == "-1" and r.get("errno") == "61",
                     "xattr absent ENODATA %s %s" % (path, name))
    checks["guest_xattr_raw_bytes_exact"] = True

    wro = keyed("ADR001_WRITE_RO", ("path",))
    need(set(wro) == {("/system/ro_write_test",), ("/system/bin/init",)},
         "ro write check set")
    for path in ("/system/ro_write_test", "/system/bin/init"):
        r = wro[(path,)]
        need(r.get("fail_as_expected") == "1" and r.get("opened") == "0" and
             r.get("errno") == "30", "read-only EROFS write failure " + path)
    checks["readonly_write_failure_erofs"] = True

    rw = keyed("ADR001_RAM_WRITE", ("path",))
    need(set(rw) == {("/tmp/adr001_probe",), ("/data/adr001_probe",),
                     ("/dev/adr001_probe",)}, "ram write check set")
    for path in ("/tmp/adr001_probe", "/data/adr001_probe", "/dev/adr001_probe"):
        r = rw[(path,)]
        need(_int(r.get("write_rc"), "wrc") == EXPECTED_RAM_WRITE and
             r.get("readback_ok") == "1" and r.get("cleanup_ok") == "1",
             "bounded RAM write/readback/cleanup " + path)
    checks["ram_tmpfs_write_readback_cleanup"] = True

    sfs = keyed("ADR001_STATFS", ("point",))
    need(set(sfs) == {("/tmp",), ("/data",), ("/dev",)}, "statfs set")
    bounds = {"/tmp": 64 << 20, "/data": 64 << 20, "/dev": 16 << 20}
    details["tmpfs_statfs"] = {}
    for pt, limit in bounds.items():
        r = sfs[(pt,)]
        need(r.get("ftype") == "0x1021994", "tmpfs statfs " + pt)
        bs = _int(r.get("bsize"), "bsize")
        blocks = _int(r.get("blocks"), "blocks")
        need(bs == 4096 and 0 < blocks * bs <= limit,
             "tmpfs size bound %s %d*%d" % (pt, blocks, bs))
        details["tmpfs_statfs"][pt] = {"blocks": blocks, "bytes": blocks * bs,
                                       "limit": limit}
    checks["ram_tmpfs_bounded_statfs"] = True

    mem = one("ADR001_MEM")
    tot = _int(mem.get("total_kb"), "total")
    av = _int(mem.get("avail_kb"), "avail")
    if expected_memory_mb is None:
        expected_memory_mb = 1024
    need(isinstance(expected_memory_mb, int) and 512 <= expected_memory_mb <= 2048,
         "expected memory bounds")
    need(int(expected_memory_mb * 1024 * 0.5) <= tot <=
         int(expected_memory_mb * 1024 * 1.02), "guest MemTotal inconsistent")
    need(0 < av < tot, "guest MemAvailable values")
    rss = _int(one("ADR001_RSS").get("kb"), "rss")
    need(0 < rss < 131072, "guest probe RSS plausible")
    details["mem"] = {"total_kb": tot, "avail_kb": av, "probe_rss_kb": rss}
    checks["guest_memavailable_rss_measured"] = True

    need(one("ADR001_PROBE_END").get("rc") == "0", "probe end rc")
    checks["probe_end"] = True

    # runner result checks
    need(result.get("task") == "ADR001" and result.get("started") is True,
         "runner started")
    need(result.get("stop_clean") is True, "runner stop_clean")
    need(result.get("guest_stop") is True and result.get("timed_out") is False,
         "guest-initiated clean stop")
    need(result.get("storage_devices") == 1 and result.get("disk_readonly") is True,
         "single read-only disk result")
    need(result.get("disk_unchanged") is True and
         result.get("disk_sha256_before") == manifest["disk"]["sha256"] and
         result.get("disk_sha256_after") == manifest["disk"]["sha256"],
         "disk digest unchanged")
    need(result.get("initrd_sha256") == manifest["initramfs"]["sha256"] and
         result.get("initrd_bytes") == manifest["initramfs"]["bytes"],
         "initramfs digest result")
    need(result.get("kernel_sha256") == runner.KERNEL_SHA and
         result.get("config_sha256") == runner.CONFIG_SHA, "kernel/config pins")
    need(result.get("cpu") == 2, "2 CPUs")
    need(result.get("memory_mb") == expected_memory_mb,
         "runner memory_mb must match requested memory_mb")
    if expected_session is not None:
        need(re.fullmatch(r"[0-9a-f]{16}", expected_session) is not None and
             expected_session != "0" * 16, "expected session format")
        need(result.get("session") == expected_session,
             "runner result session must match attempt session")
    checks["runner_result_strict"] = True
    details["runner"] = {k: result.get(k) for k in (
        "session", "elapsed_ms", "deadline_ms", "timed_out", "stop_clean",
        "guest_stop", "memory_mb", "storage_devices", "disk_readonly",
        "disk_unchanged", "disk_sha256_before", "disk_sha256_after",
        "initrd_sha256")}
    return {"checks": checks, "details": details,
            "records_total": len(parsed["records"])}


def ensure_raw_dir(root: Path) -> Path:
    root = Path(root)
    need(root.is_absolute(), "raw base must be absolute")
    need(root == root.resolve(), "raw base must be canonical/no symlinks")
    need(not _is_inside(root, REPO), "raw base inside repository")
    if not root.exists():
        os.mkdir(root, 0o700)
    st = os.lstat(root)
    need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
         st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
         "raw base must be private 0700 dir")
    return root


def verify_attempts_dir(attempts_dir: Path):
    st = os.lstat(attempts_dir)
    need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
         st.st_uid == os.getuid(), "attempts dir unsafe")
    return attempts_dir


def _attempt_numbers(attempts_dir: Path):
    consumed = set()
    for p in attempts_dir.iterdir():
        m = re.fullmatch(r"attempt-(\d+)\.json", p.name)
        if not m:
            m = re.fullmatch(r"attempt-(\d+)\.reserve\.json", p.name)
        if m:
            consumed.add(int(m.group(1)))
    return consumed


def next_attempt_number(attempts_dir: Path) -> int:
    verify_attempts_dir(attempts_dir)
    consumed = _attempt_numbers(attempts_dir)
    if consumed:
        top = max(consumed)
        need(consumed == set(range(1, top + 1)),
             "non-contiguous attempt numbers %r" % sorted(consumed))
        need(top < MAX_ATTEMPTS, "maximum 3 measured attempts reached")
        return top + 1
    return 1


def _write_json_exclusive(path: Path, payload: dict):
    p = Path(path)
    marks = (b"/" + b"Users/", b"/" + b"private/")
    need(not any(m in json.dumps(payload).encode() for m in marks), "private path in record")
    data = (json.dumps(payload, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode()
    need(not any(m in data for m in marks), "record private path leak")
    need(b"hoa.seed=" not in data, "record seed leak")
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise ExpError("refusing to overwrite " + p.name) from None
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    finally:
        pass
    return p, sha256_bytes(data)


def write_attempt_immutable(attempts_dir: Path, number: int, payload: dict):
    need(1 <= number <= MAX_ATTEMPTS, "attempt number")
    return _write_json_exclusive(Path(attempts_dir) / ("attempt-%d.json" % number), payload)


def _write_raw_file(path: Path, data: bytes, exclusive=True):
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if exclusive else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(path, 0o600)


def _raw_file_info(p: Path):
    if not p.is_file() or p.is_symlink():
        return None
    b = p.read_bytes()
    return {"name": p.name, "bytes": len(b), "sha256": sha256_bytes(b)}


def _launch_real(session, raw_dir, memory_mb):
    parity = verify_runner_artifact(ART)
    signed = raw_dir / "runner.signed"
    need(not signed.exists(), "signed copy collision")
    sign = runner.sign_runner_copy(ART / "build/runner", signed)
    argv = [str(signed), session, str(runner.KERNEL), str(runner.KCONFIG),
            str(ART / "initramfs.cpio"), str(ART / "openroot.ext4"),
            str(raw_dir), str(memory_mb)]
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TMPDIR": str(raw_dir)}
    rc = -1
    timed_out = False
    stdout = stderr = ""
    try:
        try:
            p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, timeout=35, env=env, cwd=str(raw_dir))
            rc, stdout, stderr = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = 124
            stdout = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode(errors="replace")
            stderr = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode(errors="replace")
    finally:
        if signed.exists():
            signed.unlink()
    need(not signed.exists(), "signed copy cleanup failed")
    return {"rc": rc, "stdout": stdout, "stderr": stderr,
            "timed_out": timed_out, "runner_parity": parity,
            "signing": sign, "signed_copy_removed": True}


def execute_attempt(reason: str, memory_mb: int = 1024,
                    attempts_dir: Path = ATTEMPTS, raw_base: Path = RAW_BASE,
                    art: Path = ART, launcher=None, pre_run_override=None,
                    manifest_override=None, precheck: bool = True):
    need(isinstance(memory_mb, int) and 512 <= memory_mb <= 2048,
         "memory_mb must be 512..2048")
    need(reason and isinstance(reason, str), "reason required")
    attempts_dir = Path(attempts_dir)
    if pre_run_override is None:
        pre = verify_pre_run(art) if precheck else {"skipped": True}
    else:
        pre = pre_run_override
    raw_base = ensure_raw_dir(raw_base)
    verify_attempts_dir(attempts_dir)
    n = next_attempt_number(attempts_dir)
    session = secrets.token_hex(8)
    raw_dir = raw_base / ("attempt-%d" % n)
    need(not raw_dir.exists() and not raw_dir.is_symlink(),
         "raw attempt dir already exists")
    started = runner.utcnow()
    _, reserve_sha = _write_json_exclusive(
        attempts_dir / ("attempt-%d.reserve.json" % n),
        {"schema": "adr001-attempt-reserve-v2", "attempt": n,
         "reason": reason, "session": session, "memory_mb": memory_mb,
         "started_utc": started, "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
         "open_source_only": True, "commercial_execution": False})
    first_error = None
    launch = None
    result = None
    validation = None
    timed_out = False
    rc = -1
    signing = None
    parity = None
    signed_removed = False
    try:
        os.mkdir(raw_dir, 0o700)
    except FileExistsError:
        first_error = {"stage": "raw_dir_collision",
                       "message": "raw attempt dir already existed"}
    if first_error is None:
        try:
            if launcher is not None:
                launch = launcher(session, raw_dir, memory_mb)
            else:
                launch = _launch_real(session, raw_dir, memory_mb)
            rc = int(launch.get("rc", -1))
            timed_out = bool(launch.get("timed_out", False))
            signing = launch.get("signing")
            parity = launch.get("runner_parity")
            signed_removed = bool(launch.get("signed_copy_removed",
                                            not (raw_dir / "runner.signed").exists()))
        except Exception as exc:
            first_error = {"stage": "launch_exception", "message": sanitize_text(str(exc))}
            signed_removed = not (raw_dir / "runner.signed").exists()
    if launch is not None:
        for name, key in (("runner.stdout", "stdout"), ("runner.stderr", "stderr")):
            p = raw_dir / name
            if not p.exists():
                try:
                    _write_raw_file(p, str(launch.get(key, "")).encode())
                except Exception as exc:
                    if first_error is None:
                        first_error = {"stage": "stdout_store",
                                       "message": sanitize_text(str(exc))}
        if first_error is None:
            lines = [l for l in str(launch.get("stdout", "")).strip().splitlines()
                     if l.startswith("{")]
            if timed_out:
                first_error = {"stage": "runner_timeout",
                               "message": "runner timed out"}
            elif rc != 0:
                first_error = {"stage": "runner_exit",
                               "message": "runner return code %d" % rc}
            elif len(lines) != 1:
                first_error = {"stage": "result_parse",
                               "message": "runner result line count %d" % len(lines)}
            else:
                try:
                    result = json.loads(lines[0])
                except Exception as exc:
                    first_error = {"stage": "result_parse",
                                   "message": sanitize_text(str(exc))}
    cpath = raw_dir / ("control-%s.log" % session)
    ppath = raw_dir / ("payload-%s.log" % session)
    if first_error is None:
        if not cpath.is_file() or not ppath.is_file():
            first_error = {"stage": "raw_logs_missing",
                           "message": "control/payload serial logs missing"}
        else:
            try:
                control = cpath.read_text(encoding="utf-8", errors="replace")
                if "hoa.seed" in control:
                    raise ExpError("seed marker leaked into serial log")
                if manifest_override is not None:
                    man = manifest_override
                else:
                    man = json.loads((Path(art) / "open-source-manifest.json").read_text())
                validation = validate_open_source(
                    control, man, result, expected_session=session,
                    expected_memory_mb=memory_mb)
                need(all(validation["checks"].values()),
                     "validation checks failed: %r" %
                     [k for k, v in validation["checks"].items() if not v])
            except Exception as exc:
                first_error = {"stage": "validation", "message": sanitize_text(str(exc))}
    raw_refs = {
        "dir_ref": "attempt-%d" % n,
        "raw_base_id": Path(raw_base).name,
        "control_log": _raw_file_info(cpath),
        "payload_log": _raw_file_info(ppath),
        "runner_stdout": _raw_file_info(raw_dir / "runner.stdout"),
        "runner_stderr": _raw_file_info(raw_dir / "runner.stderr"),
    }
    passed = first_error is None and validation is not None and \
        all(validation["checks"].values())
    payload = {
        "schema": "adr001-open-source-attempt-v2",
        "attempt": n,
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "open_source_only": True,
        "commercial_execution": False,
        "status": "PASSED_OPEN_SOURCE_CHECKS" if passed else "FAILED",
        "all_checks_passed": passed,
        "reason_for_attempt": reason,
        "started_utc": started,
        "finished_utc": runner.utcnow(),
        "reserve_sha256": reserve_sha,
        "session": session,
        "memory_mb": memory_mb,
        "return_code": rc,
        "timed_out": timed_out,
        "signed_copy_removed": signed_removed,
        "runner_signing": signing,
        "runner_parity": parity,
        "pre_run": pre,
        "result": result,
        "validation": validation,
        "first_error": first_error,
        "raw": raw_refs,
        "raw_logs_out_of_repo": True,
    }
    apath, asha = write_attempt_immutable(attempts_dir, n, payload)
    summary = {"attempt": n, "attempt_file": str(apath),
               "attempt_sha256": asha, "reserve_file": str(
                   attempts_dir / ("attempt-%d.reserve.json" % n)),
               "status": payload["status"], "all_checks_passed": passed,
               "session": session, "memory_mb": memory_mb,
               "first_error": first_error, "result": result,
               "validation": validation, "raw": raw_refs,
               "finished_utc": payload["finished_utc"]}
    return summary


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    sub.add_parser("verify-build")
    pa = sub.add_parser("attempt")
    pa.add_argument("--reason", required=True)
    pa.add_argument("--memory-mb", type=int, default=1024)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "build":
            out = build_offline()
            print(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True))
        elif args.cmd == "verify-build":
            print(json.dumps(verify_pre_run(), ensure_ascii=False, indent=1,
                             sort_keys=True))
        else:
            out = execute_attempt(args.reason, args.memory_mb)
            print(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True))
            if not out["all_checks_passed"]:
                return 2
        return 0
    except (ExpError, guest.GuestError, pack.PackError, runner.RunnerError,
            OSError) as exc:
        print("ADR001_EXP_ERROR: %s" % sanitize_text(str(exc)), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
