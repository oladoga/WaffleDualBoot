#!/usr/bin/env python3
"""ADR-001-V2 commercial samgr + real SystemAbility Binder RPC + appspawn harness.

Reuses frozen tools/vm_lab/runner.m, R70 kernel/config, R71 entitlements,
tools/vm_lab/pack.py, and tools/vm_lab/v1b.py (pure guest-RAM loop0 ext4 /data).
Strictly isolated macOS ARM64 Lab VM only (LAB_ONLY_NOT_DEVICE_EVIDENCE):
  - Single read-only virtio-blk ext4 (/dev/vda, ro,nodev), disk SHA verified pre/post
  - 0 network, 0 virtio-fs/9p host shares, 0 USB/GPU/ADB/phone
  - Unmodified commercial SELinux enforcing=1
  - Bounded 3-attempt cap with immutable O_EXCL attempt records
  - Zero commercial bytes, raw logs, raw SELinux labels, or private paths in Git
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO / "tools"))

from tools.vm_lab import guest, pack, runner, v1b  # noqa: E402
from vm_lab.erofs import ErofsImage  # noqa: E402

D = REPO / "tools/vm_lab"
V2_ART = REPO / "artifacts/adr001-v2"
V2_BUILD_REPO = V2_ART / "build"
V2_ATTEMPTS = V2_ART / "attempts"
V2_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v2-build"
V2_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v2-raw"
MAX_ATTEMPTS = 3
MEMORY_MB = 1536

V2_EXTRA_FILES = (
    "/system/bin/samgr",
    "/system/bin/sa_main",
    "/system/bin/appspawn",
    "/system/bin/param",
    "/system/bin/hidumper",
    "/system/lib64/libparam_watcher.z.so",
    "/system/lib64/libstorage_manager.z.so",
    "/system/lib64/libaccesstoken_manager_service.z.so",
    "/system/lib64/libappspawn_helper.z.so",
    "/system/lib64/appspawn/appspawn/libappspawn_ace.z.so",
)
V2_EXTRA_DIRS = (
    "/system/profile",
    "/system/lib64/appspawn/common",
    "/system/etc/appspawn",
    "/system/etc/sandbox",
)


class V2Error(Exception):
    pass


def need(cond, msg: str):
    if not cond:
        raise V2Error(msg)


def build_v2_closure(img_root: Path = pack.L53_IMAGES):
    pins = pack.verify_source_images(img_root)
    with ErofsImage(str(Path(img_root) / "system.img")) as S, \
         ErofsImage(str(Path(img_root) / "vendor.img")) as V:
        root = pack.LogicalRoot(S, V)
        entries, elfs, unresolved, search = pack.build_full_closure(root)
        for p in v1b.V1B_EXTRA_FILES + v1b.V1B_EXTRA_MOUNTPOINTS + V2_EXTRA_FILES:
            pack.collect_path(root, p, entries)
        for d in v1b.V1B_EXTRA_DIRS + V2_EXTRA_DIRS:
            pack.collect_tree(root, d, entries)
        initial = []
        for p in sorted(entries):
            e = entries[p]
            elf = pack._parse_selected_elf(e)
            if elf is not None:
                initial.append((p, e, elf))
        elfs, unresolved = pack._resolve_elf_deps(root, entries, initial, search)
        missing = pack.verify_packed_elf_closure(entries, elfs, search)
        pack.assert_required_mount_dirs(entries)
    need(not unresolved, f"unresolved ELF deps: {unresolved[:5]}")
    need(not missing, f"packed-view ELF missing: {missing[:5]}")
    return pins, entries, elfs, unresolved, search, missing


def compile_v2_init(out: Path) -> bytes:
    src = D / "v1b_init.c"
    need(src.is_file(), "v1b_init.c missing")
    need((D / "v2_probe.h").is_file(), "v2_probe.h missing")
    r = subprocess.run([str(guest.CC), *guest.GUEST_FLAGS, "-DV2_ENABLE_POSTBOOT_PROBE",
                        "-I", str(D), str(src), "-o", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=60)
    need(r.returncode == 0, "v2_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    r = subprocess.run([str(guest.READELF), "-h", "-l", "-d", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=30)
    need(r.returncode == 0, "v2_init readelf failed")
    txt = r.stdout
    need("ELF64" in txt and "AArch64" in txt and "EXEC" in txt, "v2_init AArch64 EXEC")
    need("INTERP" not in txt and "(NEEDED)" not in txt, "v2_init freestanding static only")
    need("RWE" not in txt, "v2_init must have 0 RWE segments")
    data = out.read_bytes()
    need(len(data) < 65536, f"v2_init unexpectedly large ({len(data)})")
    need(b"ADR001V1B_INIT_" in data and b"ADR001V2_PROBE_" in data, "v2_init markers missing")
    v1b.assert_sanitized_bytes(data, "v2_init binary")
    return data


def build_all(rebuild_disk: bool = True) -> dict:
    kcfg = runner.verify_kernel_config()
    parity = v1b._check_runner_parity()
    v1b._ensure_priv_dir(V2_PRIV_BUILD)
    V2_ART.mkdir(parents=True, exist_ok=True)
    V2_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V2_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V2_ART, 0o700)

    init_out = V2_BUILD_REPO / "init"
    init_bytes = compile_v2_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)

    data_sel = v1b.read_data_root_selinux_from_l53(pack.L53_IMAGES)
    sparse_bytes, sparse_meta = v1b.build_ram_data_ext4_sparse(data_sel)
    initrd_bytes, initrd_manifest = v1b.build_v1b_initramfs(
        init_bytes, sparse_bytes, writer_bytes=None, probe_ctx=probe_ctx)

    initrd_priv = V2_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    disk_priv = V2_PRIV_BUILD / "root.ext4"
    pack_manifest_path = V2_ART / "pack-manifest-v2.json"
    if rebuild_disk or not disk_priv.exists():
        pins, entries, elfs, unresolved, search, missing = build_v2_closure(pack.L53_IMAGES)
        work_parent = guest.out_of_repo_temp("hoa-v2-pack-")
        try:
            ext4_meta = pack.build_ext4(
                entries, disk_priv, work_parent, rebuild_compare=False, allow_replace=True)
        finally:
            shutil.rmtree(work_parent, ignore_errors=True)
        os.chmod(disk_priv, 0o600)
        pman = {
            "schema": "hoa.adr001.v2.pack.v1",
            "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
            "source_image_pins": pins,
            "entry_count": len(entries),
            "elf_count": len(elfs),
            "reg_file_bytes": sum(e.size for e in entries.values() if e.kind == "file"),
            "unresolved_elf_deps": len(unresolved),
            "packed_view_missing_elf_deps": len(missing),
            "v2_extra_files": list(V2_EXTRA_FILES),
            "v2_extra_dirs": list(V2_EXTRA_DIRS),
            "ext4": {
                "bytes": ext4_meta["path_bytes"],
                "blocks": ext4_meta["blocks"],
                "sha256": ext4_meta["sha256"],
                "e2fsck": ext4_meta["e2fsck"],
                "readback_checked": ext4_meta["readback"]["entries_checked"],
            },
        }
        pman_bytes = (json.dumps(pman, indent=1, sort_keys=True) + "\n").encode("utf-8")
        v1b.assert_sanitized_bytes(pman_bytes, "v2 pack-manifest")
        v1b._write_priv_file(pack_manifest_path, pman_bytes)
    else:
        need(pack_manifest_path.is_file(), "pack-manifest-v2.json missing")
        pman = json.loads(pack_manifest_path.read_text())
        need(v1b.sha256_file(disk_priv) == pman["ext4"]["sha256"],
             "existing V2 root.ext4 sha mismatch")

    bman = {
        "schema": "hoa.adr001.v2.build.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "kernel_config": kcfg,
        "runner_parity": parity,
        "init_binary": {"bytes": len(init_bytes), "sha256": v1b.sha256_bytes(init_bytes)},
        "data_ext4_sparse": sparse_meta,
        "initramfs": {
            "bytes": len(initrd_bytes),
            "sha256": v1b.sha256_bytes(initrd_bytes),
            "entries": initrd_manifest,
            "stored_out_of_repo": True,
        },
        "disk": pman["ext4"],
        "entry_count": pman["entry_count"],
        "elf_count": pman["elf_count"],
        "reg_file_bytes": pman["reg_file_bytes"],
    }
    bman_bytes = (json.dumps(bman, indent=1, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(bman_bytes, "v2 build-manifest")
    v1b._write_priv_file(V2_BUILD_REPO / "build-manifest.json", bman_bytes)
    return bman


def _parse_kv(rest: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in rest.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def analyze_serial(control_bytes: bytes, seed_hex: str) -> dict:
    text = control_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()

    init_markers = [l for l in lines if "ADR001V1B_INIT_" in l]
    init_aborts = [l for l in lines if "ADR001V1B_INIT_ABORT" in l]
    boot_jobs = []
    for l in lines:
        m = re.search(
            r"boot job ([A-Za-z0-9_.:-]+) (start|finish)(?:\s+diff\s+\d+\s+us)?\.", l)
        if m:
            boot_jobs.append({"job": m.group(1), "event": m.group(2)})

    service_starts: list[str] = []
    service_execs: list[dict] = []
    service_exits: list[dict] = []
    for l in lines:
        ms = re.search(r"Start service ([A-Za-z0-9_.-]+)\b", l)
        if ms:
            service_starts.append(ms.group(1))
        me = re.search(r"ServiceExec ([A-Za-z0-9_.-]+) pid (\d+)", l)
        if me:
            service_execs.append({"service": me.group(1), "pid": int(me.group(2))})
        mx = re.search(r"Service ([A-Za-z0-9_.-]+)\(pid (\d+)\) exited", l)
        if mx:
            service_exits.append({"service": mx.group(1), "pid": int(mx.group(2))})

    probe: dict = {
        "begin": False, "done": False, "sys": {}, "ctx": {},
        "procs": [], "statx": {}, "params": {}, "binder": {},
        "samgr": {}, "sas": {}, "samgr_list": {},
    }
    for l in lines:
        if "ADR001V2_PROBE_BEGIN" in l:
            probe["begin"] = True
        elif "ADR001V2_PROBE_DONE" in l:
            probe["done"] = True
        elif "ADR001V2_PROBE_SYS " in l:
            probe["sys"] = _parse_kv(l.split("ADR001V2_PROBE_SYS ", 1)[1])
        elif "ADR001V2_PROBE_CTX " in l:
            probe["ctx"] = _parse_kv(l.split("ADR001V2_PROBE_CTX ", 1)[1])
        elif "ADR001V2_PROBE_PROC " in l:
            probe["procs"].append(_parse_kv(l.split("ADR001V2_PROBE_PROC ", 1)[1]))
        elif "ADR001V2_PROBE_PARAM " in l:
            kv = _parse_kv(l.split("ADR001V2_PROBE_PARAM ", 1)[1])
            if "key" in kv:
                probe["params"][kv["key"]] = kv
        elif "ADR001V2_PROBE_BINDER " in l:
            probe["binder"] = _parse_kv(l.split("ADR001V2_PROBE_BINDER ", 1)[1])
        elif "ADR001V2_PROBE_SAMGR " in l:
            probe["samgr"] = _parse_kv(l.split("ADR001V2_PROBE_SAMGR ", 1)[1])
        elif "ADR001V2_PROBE_SA " in l:
            kv = _parse_kv(l.split("ADR001V2_PROBE_SA ", 1)[1])
            if "name" in kv:
                probe["sas"][kv["name"]] = kv
        elif "ADR001V2_PROBE_SAMGR_LIST " in l:
            probe["samgr_list"] = _parse_kv(l.split("ADR001V2_PROBE_SAMGR_LIST ", 1)[1])
        else:
            for tag in ("FILE", "DEV", "SOCK", "DIR"):
                marker = f"ADR001V2_PROBE_{tag} "
                if marker in l:
                    kv = _parse_kv(l.split(marker, 1)[1])
                    if "path" in kv:
                        probe["statx"][kv["path"]] = kv

    bad = {
        "kernel_panic": sum(1 for l in lines if "Kernel panic" in l),
        "not_syncing": sum(1 for l in lines if "not syncing:" in l),
        "sigsegv": sum(1 for l in lines if "SIGSEGV" in l or "Process 1 (init) has crashed" in l),
        "kill_init": sum(1 for l in lines if "Attempted to kill init" in l),
        "execreboot": sum(1 for l in lines if "ExecReboot" in l),
        "reboot_call": sum(1 for l in lines if "DoReboot" in l),
    }

    lock_errno13 = sum(1 for l in lines if "LockNativeTokenFile" in l and "errno=13" in l)
    restorecon_data_fail = sum(
        1 for l in lines if "Restorecon" in l and "/data" in l and "fail" in l.lower())
    avc_denied = sum(1 for l in lines if "avc:  denied" in l or "avc: denied" in l)
    audit_lost = sum(1 for l in lines if "audit: audit_lost=" in l)
    kauditd_supp = sum(1 for l in lines if "kauditd_printk_skb:" in l)
    hilogd_no_target = sum(1 for l in lines if "binder:" in l and "cannot find target node" in l)
    seed_leaked = (
        bool(re.search(r"hoa\.seed=[0-9a-f]{16,}", text)) or
        (bool(seed_hex) and (seed_hex in text))
    )

    def has_job(name: str, ev: str) -> bool:
        return any(j["job"] == name and j["event"] == ev for j in boot_jobs)

    def live_proc(comm_match: str, cmd_substr: str = "") -> bool:
        for p in probe["procs"]:
            if p.get("state") in ("Z", "X", "?"):
                continue
            try:
                if int(p.get("rss_kb", "0")) <= 0:
                    continue
            except ValueError:
                continue
            c = p.get("comm", "")
            cmd = p.get("cmd", "")
            if c == comm_match or c.startswith(comm_match[:15]) or (cmd_substr and cmd_substr in cmd):
                return True
        return False

    def sa_rpc_ok(name: str) -> bool:
        sa = probe["sas"].get(name, {})
        return (sa.get("lookup_rc") == "0" and
                sa.get("has_handle") == "1" and
                sa.get("ping_ok") == "1" and
                sa.get("ping_val") == "0" and
                sa.get("iface_ok") == "1" and
                bool(sa.get("iface")))

    appspawn_sock = probe["statx"].get("/dev/unix/socket/AppSpawn", {})
    p_api = probe["params"].get("const.ohos.apiversion", {})
    p_pw_started = probe["params"].get("bootevent.param_watcher.started", {})

    samgr_init_logged = (
        any("SAMGR: InitProfile spend" in l for l in lines) and
        any("SAMGR: System Ability Manager enter init" in l for l in lines)
    )
    sa_3901_inserted = any("SAMGR: insert SA:3901" in l for l in lines)
    sa_5003_inserted = any("SAMGR: insert SA:5003" in l for l in lines)

    checks = {
        "no_init_abort": len(init_aborts) == 0,
        "no_seed_leak": not seed_leaked,
        "ram_data_ext4_mounted": any("ADR001V1B_INIT_DATA_EXT4" in l for l in init_markers),
        "exec_commercial_init": any("ADR001V1B_INIT_EXEC path=/system/bin/init" in l for l in init_markers),
        "selinux_policy_loaded": (
            any("main, load_policy success." in l for l in lines) and
            any("lsm=selinux res=1" in l for l in lines)
        ),
        "restorecon_data_zero_failures": restorecon_data_fail == 0,
        "access_token_lock_zero_errno13": lock_errno13 == 0,
        "pre_init_start_and_finish": has_job("pre-init", "start") and has_job("pre-init", "finish"),
        "init_start_and_finish": has_job("init", "start") and has_job("init", "finish"),
        "boot_services_000_001_finished": (
            has_job("boot-service:service-1-000", "finish") and
            has_job("boot-service:service-1-001", "finish")
        ),
        "zero_panic_sigsegv_reboot": all(v == 0 for v in bad.values()),
        "probe_completed": (
            probe["begin"] and probe["done"] and
            probe["ctx"].get("ok") == "1" and probe["ctx"].get("pid1_match") == "1"
        ),
        "probe_enforcing_and_sysinfo": (
            probe["sys"].get("enforce") == "1" and
            probe["sys"].get("sysinfo_rc") == "0" and
            int(probe["sys"].get("total_kb", "0")) >= 1400000 and
            int(probe["sys"].get("free_kb", "0")) > 0
        ),
        "v1_core_services_alive": (
            live_proc("init") and live_proc("ueventd") and live_proc("hilogd")
        ),
        "param_cli_const_ok": (
            p_api.get("rc") == "0" and p_api.get("val") == "20"
        ),
        "samgr_alive_and_ready": (
            live_proc("samgr") and samgr_init_logged and
            probe["samgr"].get("iface_ok") == "1" and
            probe["samgr"].get("iface") == "OHOS.ISystemAbilityManager"
        ),
        "samgr_binder_ping_ok": (
            probe["binder"].get("open_ok") == "1" and
            probe["binder"].get("proto") == "8" and
            probe["binder"].get("mmap_ok") == "1" and
            probe["samgr"].get("ping_ok") == "1" and
            probe["samgr"].get("ping_val") == "0"
        ),
        "sa_param_watcher_live_and_binder_rpc_ok": (
            live_proc("param_watcher", "param_watcher.json") and
            sa_3901_inserted and
            sa_rpc_ok("param_watcher")
        ),
        "sa_storage_manager_live_and_binder_rpc_ok": (
            live_proc("storage_manager", "storage_manager.json") and
            sa_5003_inserted and
            sa_rpc_ok("storage_manager")
        ),
        "appspawn_alive_and_socket_ready": (
            live_proc("appspawn") and
            appspawn_sock.get("exists") == "1" and
            appspawn_sock.get("type") == "sock" and
            appspawn_sock.get("mode") == "0666"
        ),
    }

    return {
        "line_count": len(lines),
        "bytes": len(control_bytes),
        "init_markers": init_markers,
        "init_aborts": init_aborts,
        "boot_jobs": boot_jobs,
        "service_starts": service_starts,
        "service_execs": service_execs,
        "service_exits": service_exits,
        "bad": bad,
        "audit": {
            "avc_denied_lines": avc_denied,
            "audit_lost_lines": audit_lost,
            "kauditd_suppressed_lines": kauditd_supp,
            "hilogd_binder_no_target_lines": hilogd_no_target,
        },
        "bootevent_param_watcher_started": p_pw_started,
        "probe": probe,
        "checks": checks,
        "all_checks_passed": all(checks.values()),
    }


def _next_attempt_number() -> int:
    V2_ATTEMPTS.mkdir(parents=True, exist_ok=True)
    nums = []
    for p in V2_ATTEMPTS.iterdir():
        m = re.fullmatch(r"attempt-(\d+)\.json", p.name)
        if m:
            nums.append(int(m.group(1)))
    nums.sort()
    if nums != list(range(1, len(nums) + 1)):
        raise V2Error(f"non-contiguous V2 attempts: {nums}")
    nxt = len(nums) + 1
    need(nxt <= MAX_ATTEMPTS, f"V2 3-attempt cap reached ({len(nums)}/{MAX_ATTEMPTS})")
    return nxt


def run_attempt(reason: str) -> dict:
    need(reason and len(reason.strip()) >= 8, "attempt reason required")
    bman_path = V2_BUILD_REPO / "build-manifest.json"
    need(bman_path.is_file(), "V2 build-manifest.json missing; run build first")
    bman = json.loads(bman_path.read_text())

    disk_priv = V2_PRIV_BUILD / "root.ext4"
    initrd_priv = V2_PRIV_BUILD / "initramfs.cpio"
    need(disk_priv.is_file() and initrd_priv.is_file(), "out-of-repo V2 disk/initramfs missing")
    disk_pre_sha = v1b.sha256_file(disk_priv)
    need(disk_pre_sha == bman["disk"]["sha256"], "disk sha mismatch vs build manifest")
    initrd_sha = v1b.sha256_file(initrd_priv)
    need(initrd_sha == bman["initramfs"]["sha256"], "initramfs sha mismatch vs build manifest")

    num = _next_attempt_number()
    reserve_path = V2_ATTEMPTS / f"attempt-{num}.reserve.json"
    out_path = V2_ATTEMPTS / f"attempt-{num}.json"
    raw_dir = V2_RAW_BASE / f"attempt-{num}"
    need(not raw_dir.exists(), f"raw dir already exists: attempt-{num}")
    v1b._ensure_priv_dir(V2_RAW_BASE)
    os.mkdir(raw_dir, 0o700)

    session = secrets.token_hex(8)
    seed_hex = secrets.token_hex(32)
    rsv = {
        "schema": "hoa.adr001.v2.reserve.v1",
        "attempt": num,
        "max_attempts": MAX_ATTEMPTS,
        "session": session,
        "reason": v1b.sanitize_text(reason),
        "memory_mb": MEMORY_MB,
        "disk_pre_sha256": disk_pre_sha,
        "initrd_sha256": initrd_sha,
    }
    rsv_bytes = (json.dumps(rsv, indent=1, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(rsv_bytes, "v2 reserve")
    fd = os.open(reserve_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, rsv_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)

    sign_dir = guest.out_of_repo_temp(f"hoa-v2-run-{num}-")
    runner_meta = None
    signed_info = None
    run_err = None
    control_bytes = b""
    try:
        un_runner = sign_dir / "runner"
        runner.compile_runner(un_runner)
        need(v1b.sha256_file(un_runner) == v1b.RUNNER_PIN, "pre-sign runner hash mismatch")
        signed_runner = sign_dir / "runner.signed"
        signed_info = runner.sign_runner_copy(un_runner, signed_runner)
        cmd = [str(signed_runner), session, str(runner.KERNEL), str(runner.KCONFIG),
               str(initrd_priv), str(disk_priv), str(raw_dir), str(MEMORY_MB)]
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        v1b._write_priv_file(raw_dir / "runner-stdout.txt", r.stdout)
        v1b._write_priv_file(raw_dir / "runner-stderr.txt", r.stderr)
        stdout_txt = r.stdout.decode("utf-8", errors="replace")
        for ln in stdout_txt.splitlines():
            if ln.strip().startswith("{"):
                runner_meta = json.loads(ln)
                break
        ctrl = raw_dir / f"control-{session}.log"
        if ctrl.is_file():
            os.chmod(ctrl, 0o600)
            control_bytes = ctrl.read_bytes()
        for f in raw_dir.iterdir():
            if f.is_file():
                os.chmod(f, 0o600)
        if r.returncode != 0:
            run_err = f"runner exited {r.returncode}"
    except Exception as ex:
        run_err = v1b.sanitize_text(str(ex))
    finally:
        shutil.rmtree(sign_dir, ignore_errors=True)
    signed_cleaned = not sign_dir.exists()

    disk_post_sha = v1b.sha256_file(disk_priv)
    disk_unchanged = (disk_post_sha == disk_pre_sha)
    analysis = analyze_serial(control_bytes, seed_hex)

    iso_ok = (
        runner_meta is not None and
        runner_meta.get("started") is True and
        runner_meta.get("stop_clean") is True and
        runner_meta.get("storage_devices") == 1 and
        runner_meta.get("disk_readonly") is True and
        runner_meta.get("disk_unchanged") is True and
        runner_meta.get("memory_mb") == MEMORY_MB and
        disk_unchanged and signed_cleaned
    )

    record = {
        "schema": "hoa.adr001.v2.attempt.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "attempt": num,
        "max_attempts": MAX_ATTEMPTS,
        "session": session,
        "reason": v1b.sanitize_text(reason),
        "memory_mb": MEMORY_MB,
        "disk_pre_sha256": disk_pre_sha,
        "disk_post_sha256": disk_post_sha,
        "disk_unchanged": disk_unchanged,
        "initrd_sha256": initrd_sha,
        "signed_runner_cleaned": signed_cleaned,
        "runner_signing": signed_info,
        "run_error": run_err,
        "runner_meta": runner_meta,
        "raw_control_bytes": len(control_bytes),
        "raw_control_sha256": v1b.sha256_bytes(control_bytes),
        "raw_stored_out_of_repo": True,
        "isolation_ok": iso_ok,
        "analysis": analysis,
        "passed": bool(iso_ok and run_err is None and analysis["all_checks_passed"]),
    }
    rec_bytes = (json.dumps(record, indent=1, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(rec_bytes, f"v2 attempt-{num}")
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, rec_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)
    return record


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V2 samgr + SA Binder + appspawn harness")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pb = sub.add_parser("build")
    pb.add_argument("--no-rebuild-disk", action="store_true")
    pr = sub.add_parser("run")
    pr.add_argument("--reason", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        res = build_all(rebuild_disk=not args.no_rebuild_disk)
        print(json.dumps({
            "ok": True,
            "init_bytes": res["init_binary"]["bytes"],
            "initrd_bytes": res["initramfs"]["bytes"],
            "disk_bytes": res["disk"]["bytes"],
            "disk_sha256": res["disk"]["sha256"],
            "entry_count": res["entry_count"],
            "elf_count": res["elf_count"],
            "reg_file_bytes": res["reg_file_bytes"],
            "readback_checked": res["disk"]["readback_checked"],
        }, indent=2))
        return 0
    if args.cmd == "run":
        rec = run_attempt(args.reason)
        print(json.dumps({
            "attempt": rec["attempt"],
            "passed": rec["passed"],
            "isolation_ok": rec["isolation_ok"],
            "run_error": rec["run_error"],
            "checks": rec["analysis"]["checks"],
            "audit": rec["analysis"]["audit"],
            "probe_params": rec["analysis"]["probe"]["params"],
            "probe_samgr": rec["analysis"]["probe"]["samgr"],
            "probe_sas": rec["analysis"]["probe"]["sas"],
            "probe_samgr_list": rec["analysis"]["probe"]["samgr_list"],
        }, indent=2))
        return 0 if rec["passed"] else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
