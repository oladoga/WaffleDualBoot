#!/usr/bin/env python3
"""ADR-001-V2b / V3 extended commercial boot + 3x 60s stability harness.

Uses tools/vm_lab/runner_v3.m (identical isolation guarantees to frozen runner.m,
plus bounded configurable deadline 10..120 s) so commercial boot crosses early-fs
(30.95 s) into post-fs-data -> early-boot -> boot, enabling verification of:
  - bootevent.{samgr.ready, param_watcher.started, appspawn.started} == true
  - accesstoken_service (SA 3503), accountmgr (SA 200), privacy_service (SA 3505),
    foundation (BMS SA 401 + 15 SAs), appspawn (in LE_RunLoop + /mnt/sandbox)
  - 3 longitudinal checkpoints per clean VM (t=35s, 60s, 80s; >64s continuous
    core service uptime with 0 PID churn/restarts, 0 panic/SIGSEGV/ExecReboot)
  - V3: 3 independent clean VM runs reproducing all checks (LAB_ONLY_NOT_DEVICE_EVIDENCE)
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
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO / "tools"))

from tools.vm_lab import guest, pack, runner, v1b, v2  # noqa: E402
from vm_lab.erofs import ErofsImage  # noqa: E402

D = REPO / "tools/vm_lab"
RUNNER_V3_SRC = D / "runner_v3.m"
V3_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v3-build"
MAX_ATTEMPTS = 3
MEMORY_MB = 2048
DEFAULT_DEADLINE_S = 85
V3_DATA_EXT4_BLOCKS = 24576  # 96 MiB @ 4096 B/block (inside 128 MiB guest-RAM tmpfs)

V3_EXTRA_PROFILES = (
    "accountmgr.json",
    "privacy_service.json",
    "foundation.json",
    "installs.json",
)
V3_EXTRA_CONFIG_PATHS = (
    "/system/etc/ams_service_config.json",
)
V3_EXTRA_CONFIG_DIRS = (
    "/system/etc/app",
    "/system/etc/account",
    "/system/etc/window",
)


class V3Error(Exception):
    pass


def need(cond, msg: str):
    if not cond:
        raise V3Error(msg)


def _series_paths(series: str) -> tuple[Path, Path, Path, Path]:
    need(series in ("v2b", "v3"), f"unsupported series: {series}")
    art = REPO / f"artifacts/adr001-{series}"
    build_repo = art / "build"
    attempts = art / "attempts"
    raw_base = Path.home() / "harmony-firmware" / f"hoa-adr001-{series}-raw"
    return art, build_repo, attempts, raw_base


def audit_runner_v3_source(src: Path = RUNNER_V3_SRC) -> dict:
    txt = src.read_text(encoding="utf-8")
    need("enforcing=1" in txt, "runner_v3.m missing enforcing=1")
    need("enforcing=0" not in txt, "runner_v3.m must not contain enforcing=0")
    need("readOnly:YES" in txt, "runner_v3.m missing readOnly:YES")
    need("c.storageDevices.count != 1" in txt, "runner_v3.m missing storageDevices==1 check")
    need("c.networkDevices.count != 0" in txt, "runner_v3.m missing networkDevices==0 check")
    need("c.directorySharingDevices.count != 0" in txt, "runner_v3.m missing directorySharingDevices==0 check")
    need("c.usbControllers.count != 0" in txt, "runner_v3.m missing usbControllers==0 check")
    need("MAX_DEADLINE_S = 120" in txt, "runner_v3.m missing bounded MAX_DEADLINE_S")
    for forb in ("VZVirtioNetworkDevice", "VZVirtioFileSystemDevice", "VZVirtioSocketDevice",
                 "VZVirtioGraphicsDevice", "readOnly:NO", "/Users/"):
        need(forb not in txt, f"runner_v3.m contains forbidden token: {forb}")
    return {
        "source_sha256": v1b.sha256_file(src),
        "enforcing_1": True,
        "readonly_single_disk": True,
        "zero_network_shares_usb": True,
        "max_deadline_s": 120,
    }


def compile_runner_v3(out: Path) -> dict:
    audit = audit_runner_v3_source(RUNNER_V3_SRC)
    cmd = [
        "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
        "-framework", "Foundation", "-framework", "Virtualization",
        str(RUNNER_V3_SRC), "-o", str(out),
    ]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    need(r.returncode == 0, "runner_v3 compile failed: " + r.stderr[-500:])
    os.chmod(out, 0o700)
    audit["binary_sha256"] = v1b.sha256_file(out)
    audit["binary_bytes"] = out.stat().st_size
    return audit


def compile_v3_init(out: Path) -> bytes:
    src = D / "v1b_init.c"
    need(src.is_file() and (D / "v3_probe.h").is_file(), "v1b_init.c or v3_probe.h missing")
    r = subprocess.run(
        [str(guest.CC), *guest.GUEST_FLAGS, "-DV3_ENABLE_POSTBOOT_PROBE",
         "-I", str(D), str(src), "-o", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    need(r.returncode == 0, "v3_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    r = subprocess.run([str(guest.READELF), "-h", "-l", "-d", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    need(r.returncode == 0, "v3_init readelf failed")
    txt = r.stdout
    need("ELF64" in txt and "AArch64" in txt and "EXEC" in txt, "v3_init AArch64 EXEC")
    need("INTERP" not in txt and "(NEEDED)" not in txt, "v3_init freestanding static only")
    need("RWE" not in txt, "v3_init must have 0 RWE segments")
    data = out.read_bytes()
    need(len(data) < 65536, f"v3_init too large ({len(data)})")
    need(b"ADR001V1B_INIT_" in data and b"ADR001V3_PROBE_" in data, "v3_init markers missing")
    v1b.assert_sanitized_bytes(data, "v3_init binary")
    return data


def build_v3_closure(img_root: Path = pack.L53_IMAGES):
    pins = pack.verify_source_images(img_root)
    with ErofsImage(str(Path(img_root) / "system.img")) as S, \
         ErofsImage(str(Path(img_root) / "vendor.img")) as V:
        root = pack.LogicalRoot(S, V)
        entries, elfs, unresolved, search = pack.build_full_closure(root)
        for p in (v1b.V1B_EXTRA_FILES + v1b.V1B_EXTRA_MOUNTPOINTS +
                  v2.V2_EXTRA_FILES + V3_EXTRA_CONFIG_PATHS):
            pack.collect_path(root, p, entries)
        for d in v1b.V1B_EXTRA_DIRS + v2.V2_EXTRA_DIRS + V3_EXTRA_CONFIG_DIRS:
            pack.collect_tree(root, d, entries)

        # Collect all present SA libraries listed in critical V2b/V3 profiles
        skipped_absent_libs = []
        added_sa_libs = []
        for prof in V3_EXTRA_PROFILES:
            f = root.find_file("/system/profile/" + prof)
            need(f is not None, f"profile missing: {prof}")
            pj = json.loads(f[0].data(f[1]).decode("utf-8", errors="replace"))
            for sa in pj.get("systemability", []):
                lib = sa.get("libpath")
                if not lib:
                    continue
                found = None
                for sd in search:
                    cand = sd.rstrip("/") + "/" + lib
                    if root.find_file(cand) is not None:
                        found = cand
                        break
                if found:
                    pack.collect_path(root, found, entries)
                    added_sa_libs.append(found)
                else:
                    skipped_absent_libs.append(lib)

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
    return (pins, entries, elfs, unresolved, search, missing,
            sorted(set(added_sa_libs)), sorted(set(skipped_absent_libs)))


def build_all(rebuild_disk: bool = True) -> dict:
    kcfg = runner.verify_kernel_config()
    tmp_r = guest.out_of_repo_temp("hoa-v3-raudit-")
    try:
        r_audit = compile_runner_v3(tmp_r / "runner_v3")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V3_PRIV_BUILD)
    art, build_repo, attempts, _ = _series_paths("v3")
    art.mkdir(parents=True, exist_ok=True)
    build_repo.mkdir(mode=0o700, exist_ok=True)
    attempts.mkdir(mode=0o700, exist_ok=True)
    os.chmod(art, 0o700)

    init_out = build_repo / "init"
    init_bytes = compile_v3_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)

    data_sel = v1b.read_data_root_selinux_from_l53(pack.L53_IMAGES)
    sparse_bytes, sparse_meta = v1b.build_ram_data_ext4_sparse(
        data_sel, blocks=V3_DATA_EXT4_BLOCKS)
    initrd_bytes, initrd_manifest = v1b.build_v1b_initramfs(
        init_bytes, sparse_bytes, writer_bytes=None, probe_ctx=probe_ctx)

    initrd_priv = V3_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    disk_priv = V3_PRIV_BUILD / "root.ext4"
    pack_manifest_path = art / "pack-manifest-v3.json"
    if rebuild_disk or not disk_priv.exists():
        (pins, entries, elfs, unresolved, search, missing,
         added_sa_libs, skipped_absent) = build_v3_closure(pack.L53_IMAGES)
        work_parent = guest.out_of_repo_temp("hoa-v3-pack-")
        try:
            ext4_meta = pack.build_ext4(
                entries, disk_priv, work_parent, rebuild_compare=False, allow_replace=True)
        finally:
            shutil.rmtree(work_parent, ignore_errors=True)
        os.chmod(disk_priv, 0o600)
        pman = {
            "schema": "hoa.adr001.v3.pack.v1",
            "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
            "source_image_pins": pins,
            "entry_count": len(entries),
            "elf_count": len(elfs),
            "reg_file_bytes": sum(e.size for e in entries.values() if e.kind == "file"),
            "unresolved_elf_deps": len(unresolved),
            "packed_view_missing_elf_deps": len(missing),
            "v3_added_sa_libs": added_sa_libs,
            "v3_skipped_absent_profile_libs": skipped_absent,
            "ext4": {
                "bytes": ext4_meta["path_bytes"],
                "blocks": ext4_meta["blocks"],
                "sha256": ext4_meta["sha256"],
                "e2fsck": ext4_meta["e2fsck"],
                "readback_checked": ext4_meta["readback"]["entries_checked"],
            },
        }
        pman_bytes = (json.dumps(pman, indent=1, sort_keys=True) + "\n").encode("utf-8")
        v1b.assert_sanitized_bytes(pman_bytes, "v3 pack-manifest")
        v1b._write_priv_file(pack_manifest_path, pman_bytes)
    else:
        need(pack_manifest_path.is_file(), "pack-manifest-v3.json missing")
        pman = json.loads(pack_manifest_path.read_text())
        need(v1b.sha256_file(disk_priv) == pman["ext4"]["sha256"],
             "existing V3 root.ext4 sha mismatch")

    bman = {
        "schema": "hoa.adr001.v3.build.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "kernel_config": kcfg,
        "runner_v3_audit": r_audit,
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
    v1b.assert_sanitized_bytes(bman_bytes, "v3 build-manifest")
    v1b._write_priv_file(build_repo / "build-manifest.json", bman_bytes)
    return bman


def _parse_kv(rest: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in rest.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def analyze_serial(control_bytes: bytes, seed_hex: str = "") -> dict:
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

    inserted_sas: list[str] = []
    for l in lines:
        ms = re.search(r"SAMGR:\s+insert SA:(\d+)", l)
        if ms:
            inserted_sas.append(ms.group(1))

    probe: dict = {
        "begin_ms": None, "done_ms": None, "ctx": {}, "binder": {},
        "ticks": {}, "sys": {}, "datafs": {}, "procs": {}, "statx": {},
        "params": {}, "samgr": {}, "sas": {},
    }
    for l in lines:
        if "ADR001V3_PROBE_BEGIN " in l:
            kv = _parse_kv(l.split("ADR001V3_PROBE_BEGIN ", 1)[1])
            probe["begin_ms"] = int(kv.get("t_ms", "-1"))
        elif "ADR001V3_PROBE_DONE " in l:
            kv = _parse_kv(l.split("ADR001V3_PROBE_DONE ", 1)[1])
            probe["done_ms"] = int(kv.get("t_ms", "-1"))
        elif "ADR001V3_PROBE_CTX " in l:
            probe["ctx"] = _parse_kv(l.split("ADR001V3_PROBE_CTX ", 1)[1])
        elif "ADR001V3_PROBE_BINDER " in l:
            probe["binder"] = _parse_kv(l.split("ADR001V3_PROBE_BINDER ", 1)[1])
        elif "ADR001V3_PROBE_TICK " in l:
            kv = _parse_kv(l.split("ADR001V3_PROBE_TICK ", 1)[1])
            if "tick" in kv:
                probe["ticks"][kv["tick"]] = int(kv.get("t_ms", "-1"))
        elif "ADR001V3_PROBE_SYS " in l:
            kv = _parse_kv(l.split("ADR001V3_PROBE_SYS ", 1)[1])
            if "tick" in kv:
                probe["sys"][kv["tick"]] = kv
        elif "ADR001V3_PROBE_DATAFS " in l:
            kv = _parse_kv(l.split("ADR001V3_PROBE_DATAFS ", 1)[1])
            if "tick" in kv:
                probe["datafs"][kv["tick"]] = kv
        elif "ADR001V3_PROBE_PROC " in l:
            kv = _parse_kv(l.split("ADR001V3_PROBE_PROC ", 1)[1])
            t = kv.get("tick", "0")
            probe["procs"].setdefault(t, []).append(kv)
        elif "ADR001V3_PROBE_PARAM " in l:
            kv = _parse_kv(l.split("ADR001V3_PROBE_PARAM ", 1)[1])
            t = kv.get("tick", "0")
            if "key" in kv:
                probe["params"].setdefault(t, {})[kv["key"]] = kv
        elif "ADR001V3_PROBE_SAMGR " in l:
            kv = _parse_kv(l.split("ADR001V3_PROBE_SAMGR ", 1)[1])
            if "tick" in kv:
                probe["samgr"][kv["tick"]] = kv
        elif "ADR001V3_PROBE_SA " in l:
            kv = _parse_kv(l.split("ADR001V3_PROBE_SA ", 1)[1])
            t = kv.get("tick", "0")
            if "name" in kv:
                probe["sas"].setdefault(t, {})[kv["name"]] = kv
        else:
            for tag in ("FILE", "SOCK", "DIR"):
                marker = f"ADR001V3_PROBE_{tag} "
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
    seed_leaked = (
        bool(re.search(r"hoa\.seed=[0-9a-f]{16,}", text)) or
        (bool(seed_hex) and (seed_hex in text))
    )

    def has_job(name: str, ev: str) -> bool:
        return any(j["job"] == name and j["event"] == ev for j in boot_jobs)

    def find_live_pid(tick: str, comm_match: str, cmd_substr: str = "") -> str | None:
        for p in probe["procs"].get(tick, []):
            if p.get("state") in ("Z", "X", "?"):
                continue
            try:
                if int(p.get("rss_kb", "0")) <= 0:
                    continue
            except ValueError:
                continue
            c = p.get("comm", "")
            cmd = p.get("cmd", "")
            # Avoid matching probe's own /init process when checking PID 1 init
            if comm_match == "init" and p.get("pid") != "1":
                continue
            if c == comm_match or c.startswith(comm_match[:15]) or (cmd_substr and cmd_substr in cmd):
                return p.get("pid")
        return None

    def pid_stable(comm_match: str, cmd_substr: str = "") -> tuple[bool, list[str | None]]:
        pids = [find_live_pid(t, comm_match, cmd_substr) for t in ("1", "2", "3")]
        ok = all(x is not None for x in pids) and len(set(pids)) == 1
        return ok, pids

    def sa_rpc_tick(tick: str, name: str) -> bool:
        sa = probe["sas"].get(tick, {}).get(name, {})
        return (sa.get("lookup_rc") == "0" and
                sa.get("has_handle") == "1" and
                sa.get("ping_ok") == "1" and
                sa.get("ping_val") == "0" and
                sa.get("iface_ok") == "1" and
                bool(sa.get("iface")))

    def param_val(key: str) -> str:
        for t in ("3", "1"):
            kv = probe["params"].get(t, {}).get(key)
            if kv and kv.get("rc") == "0" and kv.get("val") == "true":
                return "true"
        return probe["params"].get("1", {}).get(key, {}).get("val", "")

    core_stability = {}
    for svc in ("init", "ueventd", "hilogd", "samgr", "param_watcher",
                "storage_manager", "appspawn"):
        ok, pids = pid_stable(svc)
        core_stability[svc] = {"stable": ok, "pids": pids}

    ext_stability = {}
    for svc in ("accesstoken_service", "accountmgr", "privacy_service", "foundation"):
        ok, pids = pid_stable(svc)
        ext_stability[svc] = {"stable": ok, "pids": pids}

    t1 = probe["ticks"].get("1", -1)
    t2 = probe["ticks"].get("2", -1)
    t3 = probe["ticks"].get("3", -1)

    st_appspawn_sock = probe["statx"].get("/dev/unix/socket/AppSpawn", {})
    st_pids = probe["statx"].get("/dev/pids", {})
    st_sandbox = probe["statx"].get("/mnt/sandbox", {})
    st_as_dir = probe["statx"].get("/data/service/el1/startup/appspawn", {})

    appspawn_t3_wchan = ""
    for p in probe["procs"].get("3", []):
        if p.get("comm") == "appspawn":
            appspawn_t3_wchan = p.get("wchan", "")

    foundation_core_sas = {"180", "182", "403", "501", "3203", "3299", "4607"}
    inserted_sa_set = set(inserted_sas)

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
        "boot_chain_through_early_boot_and_boot": (
            has_job("pre-init", "finish") and
            has_job("init", "finish") and
            has_job("boot-service:service-1-000", "finish") and
            has_job("boot-service:service-1-001", "finish") and
            has_job("post-init", "finish") and
            has_job("fs", "finish") and
            has_job("post-fs", "finish") and
            has_job("late-fs", "finish") and
            has_job("post-fs-data", "finish") and
            has_job("early-boot", "finish") and
            has_job("boot", "finish") and
            has_job("boot-service:service-2-000", "finish")
        ),
        "zero_panic_sigsegv_reboot": all(v == 0 for v in bad.values()),
        "probe_3_ticks_over_60s": (
            probe["begin_ms"] is not None and probe["done_ms"] is not None and
            probe["ctx"].get("ok") == "1" and probe["ctx"].get("pid1_match") == "1" and
            t1 >= 30000 and t2 > t1 and t3 >= 75000 and (t3 - t1) >= 40000
        ),
        "enforcing_and_sysinfo_all_ticks": all(
            probe["sys"].get(t, {}).get("enforce") == "1" and
            probe["sys"].get(t, {}).get("sysinfo_rc") == "0" and
            int(probe["sys"].get(t, {}).get("total_kb", "0")) >= 1800000 and
            int(probe["sys"].get(t, {}).get("free_kb", "0")) > 0
            for t in ("1", "2", "3")
        ),
        "data_ext4_healthy_all_ticks": all(
            probe["datafs"].get(t, {}).get("rc") == "0" and
            probe["datafs"].get(t, {}).get("ftype_ext4") == "1" and
            int(probe["datafs"].get(t, {}).get("free_kb", "0")) > 0
            for t in ("1", "2", "3")
        ),
        "bootevents_and_const_params_true": (
            probe["params"].get("1", {}).get("const.ohos.apiversion", {}).get("val") == "20" and
            param_val("bootevent.samgr.ready") == "true" and
            param_val("bootevent.param_watcher.started") == "true" and
            param_val("bootevent.appspawn.started") == "true"
        ),
        "core_services_pid_stable_across_60s": all(
            v["stable"] for v in core_stability.values()
        ),
        "appspawn_eventloop_socket_and_sandbox_ready": (
            appspawn_t3_wchan == "do_epoll_wait" and
            st_appspawn_sock.get("exists") == "1" and
            st_appspawn_sock.get("type") == "sock" and
            st_appspawn_sock.get("mode") == "0666" and
            st_pids.get("exists") == "1" and st_pids.get("type") == "dir" and
            st_sandbox.get("exists") == "1" and st_sandbox.get("type") == "dir" and
            st_as_dir.get("exists") == "1" and st_as_dir.get("type") == "dir"
        ),
        "samgr_binder_rpc_all_ticks": (
            probe["binder"].get("open_ok") == "1" and
            probe["binder"].get("proto") == "8" and
            probe["binder"].get("mmap_ok") == "1" and
            all(
                probe["samgr"].get(t, {}).get("ping_ok") == "1" and
                probe["samgr"].get(t, {}).get("ping_val") == "0" and
                probe["samgr"].get(t, {}).get("iface") == "OHOS.ISystemAbilityManager"
                for t in ("1", "2", "3")
            )
        ),
        "sa_param_watcher_rpc_all_ticks": all(sa_rpc_tick(t, "param_watcher") for t in ("1", "2", "3")),
        "sa_storage_manager_rpc_all_ticks": all(sa_rpc_tick(t, "storage_manager") for t in ("1", "2", "3")),
        "accesstoken_and_privacy_alive_and_registered": (
            ext_stability["accesstoken_service"]["stable"] and
            ext_stability["privacy_service"]["stable"] and
            "3503" in inserted_sa_set and "3505" in inserted_sa_set
        ),
        "sa_accountmgr_rpc_steady_state": (
            ext_stability["accountmgr"]["stable"] and
            "200" in inserted_sa_set and
            all(sa_rpc_tick(t, "accountmgr") for t in ("2", "3"))
        ),
        "foundation_alive_with_core_sas_registered": (
            ext_stability["foundation"]["stable"] and
            foundation_core_sas.issubset(inserted_sa_set) and
            len(inserted_sa_set) >= 20
        ),
        "sa_foundation_bms_and_installs_rpc_all_ticks": (
            "401" in inserted_sa_set and "511" in inserted_sa_set and
            all(sa_rpc_tick(t, "foundation_bms") for t in ("1", "2", "3"))
        ),
    }

    return {
        "line_count": len(lines),
        "bytes": len(control_bytes),
        "init_markers": init_markers,
        "init_aborts": init_aborts,
        "boot_jobs": boot_jobs,
        "inserted_sas": sorted(set(inserted_sas), key=lambda x: int(x)),
        "inserted_sa_count": len(set(inserted_sas)),
        "bad": bad,
        "audit": {
            "avc_denied_lines": avc_denied,
            "audit_lost_lines": audit_lost,
            "kauditd_suppressed_lines": kauditd_supp,
        },
        "core_stability": core_stability,
        "ext_stability": ext_stability,
        "probe": probe,
        "checks": checks,
        "all_checks_passed": all(checks.values()),
    }


def _next_attempt_number(attempts_dir: Path) -> int:
    attempts_dir.mkdir(parents=True, exist_ok=True)
    nums = sorted(
        int(m.group(1))
        for p in attempts_dir.iterdir()
        if (m := re.fullmatch(r"attempt-(\d+)\.json", p.name))
    )
    if nums != list(range(1, len(nums) + 1)):
        raise V3Error(f"non-contiguous attempts in {attempts_dir.name}: {nums}")
    nxt = len(nums) + 1
    need(nxt <= MAX_ATTEMPTS, f"3-attempt cap reached in {attempts_dir.name} ({len(nums)}/{MAX_ATTEMPTS})")
    return nxt


def run_attempt(series: str, reason: str, deadline_s: int = DEFAULT_DEADLINE_S) -> dict:
    need(10 <= deadline_s <= 120, f"deadline_s out of 10..120: {deadline_s}")
    need(reason and len(reason.strip()) >= 8, "attempt reason required")
    _, v3_build_repo, _, _ = _series_paths("v3")
    bman_path = v3_build_repo / "build-manifest.json"
    need(bman_path.is_file(), "V3 build-manifest.json missing; run build first")
    bman = json.loads(bman_path.read_text())

    disk_priv = V3_PRIV_BUILD / "root.ext4"
    initrd_priv = V3_PRIV_BUILD / "initramfs.cpio"
    need(disk_priv.is_file() and initrd_priv.is_file(), "out-of-repo V3 disk/initramfs missing")
    disk_pre_sha = v1b.sha256_file(disk_priv)
    need(disk_pre_sha == bman["disk"]["sha256"], "disk sha mismatch vs build manifest")
    initrd_sha = v1b.sha256_file(initrd_priv)
    need(initrd_sha == bman["initramfs"]["sha256"], "initramfs sha mismatch vs build manifest")

    art, _, attempts_dir, raw_base = _series_paths(series)
    art.mkdir(parents=True, exist_ok=True)
    attempts_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(art, 0o700)

    num = _next_attempt_number(attempts_dir)
    reserve_path = attempts_dir / f"attempt-{num}.reserve.json"
    out_path = attempts_dir / f"attempt-{num}.json"
    raw_dir = raw_base / f"attempt-{num}"
    need(not raw_dir.exists(), f"raw dir already exists: {series}/attempt-{num}")
    v1b._ensure_priv_dir(raw_base)
    os.mkdir(raw_dir, 0o700)

    session = secrets.token_hex(8)
    rsv = {
        "schema": f"hoa.adr001.{series}.reserve.v1",
        "series": series,
        "attempt": num,
        "max_attempts": MAX_ATTEMPTS,
        "session": session,
        "reason": v1b.sanitize_text(reason),
        "memory_mb": MEMORY_MB,
        "deadline_s": deadline_s,
        "disk_pre_sha256": disk_pre_sha,
        "initrd_sha256": initrd_sha,
    }
    rsv_bytes = (json.dumps(rsv, indent=1, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(rsv_bytes, f"{series} reserve")
    fd = os.open(reserve_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, rsv_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)

    sign_dir = guest.out_of_repo_temp(f"hoa-{series}-run-{num}-")
    runner_meta = None
    runner_audit = None
    signed_info = None
    run_err = None
    control_bytes = b""
    try:
        un_runner = sign_dir / "runner_v3"
        runner_audit = compile_runner_v3(un_runner)
        signed_runner = sign_dir / "runner_v3.signed"
        signed_info = runner.sign_runner_copy(un_runner, signed_runner)
        cmd = [str(signed_runner), session, str(runner.KERNEL), str(runner.KCONFIG),
               str(initrd_priv), str(disk_priv), str(raw_dir),
               str(MEMORY_MB), str(deadline_s)]
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=deadline_s + 30)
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
            run_err = f"runner_v3 exited {r.returncode}"
    except Exception as ex:
        run_err = v1b.sanitize_text(str(ex))
    finally:
        shutil.rmtree(sign_dir, ignore_errors=True)
    signed_cleaned = not sign_dir.exists()

    disk_post_sha = v1b.sha256_file(disk_priv)
    disk_unchanged = (disk_post_sha == disk_pre_sha)
    analysis = analyze_serial(control_bytes)

    iso_ok = (
        runner_meta is not None and
        runner_meta.get("started") is True and
        runner_meta.get("stop_clean") is True and
        runner_meta.get("storage_devices") == 1 and
        runner_meta.get("disk_readonly") is True and
        runner_meta.get("disk_unchanged") is True and
        runner_meta.get("memory_mb") == MEMORY_MB and
        runner_meta.get("deadline_ms") == deadline_s * 1000 and
        disk_unchanged and signed_cleaned
    )

    record = {
        "schema": f"hoa.adr001.{series}.attempt.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "series": series,
        "attempt": num,
        "max_attempts": MAX_ATTEMPTS,
        "session": session,
        "reason": v1b.sanitize_text(reason),
        "memory_mb": MEMORY_MB,
        "deadline_s": deadline_s,
        "disk_pre_sha256": disk_pre_sha,
        "disk_post_sha256": disk_post_sha,
        "disk_unchanged": disk_unchanged,
        "initrd_sha256": initrd_sha,
        "signed_runner_cleaned": signed_cleaned,
        "runner_v3_audit": runner_audit,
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
    v1b.assert_sanitized_bytes(rec_bytes, f"{series} attempt-{num}")
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, rec_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)
    return record


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V2b / V3 extended boot & 60s stability harness")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pb = sub.add_parser("build")
    pb.add_argument("--no-rebuild-disk", action="store_true")
    pr = sub.add_parser("run")
    pr.add_argument("--series", default="v2b", choices=("v2b", "v3"))
    pr.add_argument("--deadline-s", type=int, default=DEFAULT_DEADLINE_S)
    pr.add_argument("--reason", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        res = build_all(rebuild_disk=not args.no_rebuild_disk)
        print(json.dumps({
            "ok": True,
            "init_bytes": res["init_binary"]["bytes"],
            "initrd_bytes": res["initramfs"]["bytes"],
            "data_ext4_blocks": res["data_ext4_sparse"]["total_blocks"],
            "data_ext4_sparse_bytes": res["data_ext4_sparse"]["sparse_bytes"],
            "disk_bytes": res["disk"]["bytes"],
            "disk_sha256": res["disk"]["sha256"],
            "entry_count": res["entry_count"],
            "elf_count": res["elf_count"],
            "reg_file_bytes": res["reg_file_bytes"],
            "readback_checked": res["disk"]["readback_checked"],
        }, indent=2))
        return 0
    if args.cmd == "run":
        rec = run_attempt(args.series, args.reason, deadline_s=args.deadline_s)
        a = rec["analysis"]
        print(json.dumps({
            "series": rec["series"],
            "attempt": rec["attempt"],
            "session": rec["session"],
            "passed": rec["passed"],
            "isolation_ok": rec["isolation_ok"],
            "run_error": rec["run_error"],
            "elapsed_ms": (rec["runner_meta"] or {}).get("elapsed_ms"),
            "inserted_sa_count": a["inserted_sa_count"],
            "inserted_sas": a["inserted_sas"],
            "checks": a["checks"],
            "audit": a["audit"],
            "core_stability": a["core_stability"],
            "ext_stability": a["ext_stability"],
            "params_t1": a["probe"]["params"].get("1", {}),
            "params_t3": a["probe"]["params"].get("3", {}),
            "sas_t3": a["probe"]["sas"].get("3", {}),
        }, indent=2))
        return 0 if rec["passed"] else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
