#!/usr/bin/env python3
"""ADR-001-V5d End-to-End Commercial HarmonyOS 6 Graphics Bring-Up & Live Frame Capture
(Route G, LAB_ONLY_NOT_DEVICE_EVIDENCE).

Verifies the complete unmodified commercial HarmonyOS 6 graphics pipeline inside
an isolated ARM64 Apple Virtualization.framework VM (5 read-only disks, 0 network,
0 host shares, 0 USB, unmodified SELinux enforcing=1):
  - Native 4-EROFS read-only commercial partitions (pre+post SHA-256 unchanged)
  - 5th read-only open-source HAL ext4 at /chip_prod with Buffer VDI, Composer VDI
    (10 Hz software VSync pacing), zero-JIT Mesa 24.3.4 softpipe (GLES 3.1 + EGL 1.5,
    0 LLVM / 0 execmem), OHOS EGL bridge (libhvgr_v200.so), and GpuApitype=0
  - Full 3-tick steady-state over >60 s (all core SAs, PID stability, 0 panic/SIGSEGV)
  - Live render_service (SAMGR SA 10 registered, bootevent.renderservice.ready=true,
    PID stable across all 3 ticks, 0 crashes), allocator_host & composer_host live
  - Live VirtIO-GPU /dev/graphics/fb0 scanout commits with >10,000 non-black pixels
  - Decoded out-of-repo RGB24 PNG frame captured directly from committed scanout
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import guest, pack, runner, v1b, v4, v5, v5b, v5c  # noqa: E402

V5D_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v5d-build"
V5D_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v5d-raw"
V5D_ART = REPO / "artifacts/adr001-v5d"
V5D_BUILD_REPO = V5D_ART / "build"
V5D_ATTEMPTS = V5D_ART / "attempts"

MAX_ATTEMPTS = 3
MEMORY_MB = 2048
DEFAULT_DEADLINE_S = 105


def build_all() -> dict:
    kmeta = v4.verify_v4_kernel()
    erofs_meta = v4.verify_commercial_erofs_images()
    tmp_r = guest.out_of_repo_temp("hoa-v5d-raudit-")
    try:
        r_audit = v5b.compile_runner_v5b(tmp_r / "runner_v5b")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V5D_PRIV_BUILD)
    V5D_ART.mkdir(parents=True, exist_ok=True)
    V5D_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V5D_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V5D_ART, 0o700)

    init_out = V5D_BUILD_REPO / "init"
    init_bytes = v5b.compile_v5b_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    data_sel = v1b.read_data_root_selinux_from_l53(pack.L53_IMAGES)
    sparse_bytes, sparse_meta = v1b.build_ram_data_ext4_sparse(
        data_sel, blocks=v4.V4_DATA_EXT4_BLOCKS)
    initrd_bytes, initrd_manifest = v1b.build_v1b_initramfs(
        init_bytes, sparse_bytes, writer_bytes=None, probe_ctx=probe_ctx)

    initrd_priv = V5D_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    hal_priv = V5D_PRIV_BUILD / "hal_overlay.ext4"
    hal_meta = v5c.build_hal_overlay_v5c_ext4(hal_priv)

    bman = {
        "schema": "hoa.adr001.v5d.build.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "kernel": kmeta,
        "commercial_erofs_partitions": {
            slot: {
                "bytes": m["bytes"],
                "mode_oct": m["mode_oct"],
                "erofs_magic": m["erofs_magic"],
                "pinned_sha256": m["pinned_sha256"],
            }
            for slot, m in erofs_meta.items()
        },
        "hal_overlay": hal_meta,
        "runner_v5b_audit": r_audit,
        "init_binary": {"bytes": len(init_bytes), "sha256": v1b.sha256_bytes(init_bytes)},
        "data_ext4_sparse": sparse_meta,
        "initrd": {
            "bytes": len(initrd_bytes),
            "sha256": v1b.sha256_bytes(initrd_bytes),
            "entries": initrd_manifest,
        },
        "gpu_stack": "zero-JIT Mesa 24.3.4 softpipe (GLES 3.1 + EGL 1.5, 0 execmem) + GpuApitype=0 + 10Hz VSync",
    }
    raw_json = (json.dumps(bman, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_json, "v5d build manifest")
    (V5D_BUILD_REPO / "manifest.json").write_bytes(raw_json)
    return bman


def analyze_v5d_attempt(ctrl_text: str, run_json: dict, erofs_meta: dict,
                        payload_text: str, png_meta: dict | None) -> dict:
    base = v5.analyze_serial(ctrl_text.encode("utf-8", errors="replace"))
    checks = dict(base["checks"])

    # Strict 5-disk read-only + unchanged + VirtIO-GPU isolation check
    disks = run_json.get("disks", {})
    checks["five_disks_ro_and_unchanged"] = (
        run_json.get("started") is True
        and run_json.get("stop_clean") is True
        and run_json.get("storage_devices") == 5
        and run_json.get("graphics_devices") == 1
        and run_json.get("scanout_width") == 720
        and run_json.get("scanout_height") == 1280
        and run_json.get("all_disks_readonly") is True
        and run_json.get("all_disks_unchanged") is True
        and set(disks.keys()) == {"system", "vendor", "sys_prod", "cust", "hal"}
        and all(disks[k].get("unchanged") is True for k in disks)
        and all(
            disks.get(slot, {}).get("before_sha256") == erofs_meta[slot]["pinned_sha256"]
            and disks.get(slot, {}).get("after_sha256") == erofs_meta[slot]["pinned_sha256"]
            for slot in ("system", "vendor", "sys_prod", "cust")
        )
    )

    overlay_kv = {}
    gfx_procs = []
    sa_queries = {}
    hilog_kv = {}
    frame_kv = {}
    cmp_stats = []
    cppcrash_kv = {}
    for ln in ctrl_text.splitlines():
        if "ADR001V5B_INIT_OVERLAY " in ln:
            overlay_kv = v4._parse_kv(ln.split("ADR001V5B_INIT_OVERLAY ", 1)[1])
        elif "ADR001V5B_PROBE_GFXPROC " in ln:
            gfx_procs.append(v4._parse_kv(ln.split("ADR001V5B_PROBE_GFXPROC ", 1)[1]))
        elif "ADR001V5B_PROBE_SA " in ln:
            kv = v4._parse_kv(ln.split("ADR001V5B_PROBE_SA ", 1)[1])
            sa_queries[(kv.get("tick"), kv.get("said"))] = kv
        elif "ADR001V5B_PROBE_HILOG " in ln:
            hilog_kv = v4._parse_kv(ln.split("ADR001V5B_PROBE_HILOG ", 1)[1])
        elif "ADR001V5B_PROBE_FRAME " in ln:
            frame_kv = v4._parse_kv(ln.split("ADR001V5B_PROBE_FRAME ", 1)[1])
        elif "ADR001V5B_PROBE_CMPSTATS " in ln:
            cmp_stats.append(v4._parse_kv(ln.split("ADR001V5B_PROBE_CMPSTATS ", 1)[1]))
        elif "ADR001V5B_PROBE_CPPCRASH " in ln:
            cppcrash_kv = v4._parse_kv(ln.split("ADR001V5B_PROBE_CPPCRASH ", 1)[1])

    def _stable_gfx_pid(name: str) -> tuple[bool, list[str]]:
        by_tick = {}
        for p in gfx_procs:
            if p.get("name") == name and p.get("tick") in ("1", "2", "3") and p.get("pid"):
                by_tick[p["tick"]] = p["pid"]
        pids = [by_tick.get(t, "") for t in ("1", "2", "3")]
        return (len(by_tick) == 3 and len(set(by_tick.values())) == 1), pids

    alloc_stable, alloc_pids = _stable_gfx_pid("allocator_host")
    comp_stable, comp_pids = _stable_gfx_pid("composer_host")
    rs_stable, rs_pids = _stable_gfx_pid("render_service")

    params = base.get("probe", {}).get("params", {})
    gpu_api_val = params.get("1", {}).get("persist.sys.graphic.GpuApitype", {}).get("val", "")
    rs_ready_val = (
        params.get("3", {}).get("bootevent.renderservice.ready", {}).get("val")
        or params.get("1", {}).get("bootevent.renderservice.ready", {}).get("val")
        or ""
    )
    sa10_inserted = "SAMGR: insert SA:10_" in ctrl_text
    sa5100_ping = any(
        kv.get("found") == "1" and kv.get("ping_ok") == "1"
        for (_, sid), kv in sa_queries.items() if sid == "5100"
    )

    def _int(d: dict, k: str) -> int:
        v = str(d.get(k, "0"))
        return int(v) if v.isdigit() else 0

    best_cmp = max(cmp_stats, key=lambda c: _int(c, "commits"), default={})
    commits = _int(best_cmp, "commits")
    nonblack_commits = _int(best_cmp, "nonblack")
    fb_writes = _int(best_cmp, "fb_writes")
    best_nb_px = _int(best_cmp, "best_nb")

    checks["ro_vendor_overlay_and_egl_binds_active"] = (
        overlay_kv.get("ok") == "1"
        and overlay_kv.get("ftype") == "0xef53"
        and overlay_kv.get("hcb_ok") == "1"
        and overlay_kv.get("cmp_vdi_ok") == "1"
        and overlay_kv.get("hdf_devmgr_ok") == "1"
        and overlay_kv.get("bind_ok") == "1"
        and overlay_kv.get("egl_bind_ok") == "1"
        and overlay_kv.get("gpu_para_bind_ok") == "1"
    )
    checks["gpu_apitype_opengl_es_active"] = (gpu_api_val == "0")
    checks["hdf_devmgr_sa5100_ping_ok"] = sa5100_ping
    checks["allocator_and_composer_host_pid_stable"] = (alloc_stable and comp_stable)
    checks["render_service_sa10_registered_ready_and_stable"] = (
        sa10_inserted and rs_ready_val == "true" and rs_stable
        and cppcrash_kv.get("files") == "0"
    )
    checks["composer_commits_and_fb0_scanout_live"] = (
        commits >= 1 and nonblack_commits >= 1 and fb_writes >= 1 and best_nb_px > 10000
    )
    checks["rendered_frame_png_captured_nonblack"] = (
        png_meta is not None
        and png_meta.get("width", 0) >= 360
        and png_meta.get("height", 0) >= 640
        and png_meta.get("nonblack_pixels", 0) > 10000
    )
    checks["hilog_gfx_capture_ok"] = (hilog_kv.get("ok") == "1")

    diag = {
        "overlay": overlay_kv,
        "gpu_apitype": gpu_api_val,
        "renderservice_ready_param": rs_ready_val,
        "samgr_sa10_inserted": sa10_inserted,
        "samgr_sa4607_dms_inserted": "SAMGR: insert SA:4607_" in ctrl_text,
        "samgr_sa4606_wms_inserted": "SAMGR: insert SA:4606_" in ctrl_text,
        "samgr_sa5100_ping_ok": sa5100_ping,
        "gfx_procs_by_name": sorted({p.get("name", "") for p in gfx_procs}),
        "pid_stability": {
            "allocator_host": {"stable": alloc_stable, "pids": alloc_pids},
            "composer_host": {"stable": comp_stable, "pids": comp_pids},
            "render_service": {"stable": rs_stable, "pids": rs_pids},
        },
        "composer_stats": cmp_stats,
        "cppcrash": cppcrash_kv,
        "hilog": hilog_kv,
        "frame": frame_kv,
    }
    passed = all(checks.values())
    return {
        "passed": passed,
        "checks": checks,
        "pass_count": sum(1 for v in checks.values() if v),
        "total_checks": len(checks),
        "metrics": base.get("probe", {}),
        "v5_metrics": base.get("v5_graphics", {}),
        "v5d_metrics": diag,
    }


def _next_attempt_num() -> int:
    V5D_ATTEMPTS.mkdir(parents=True, exist_ok=True)
    n = len(sorted(V5D_ATTEMPTS.glob("attempt-*.json"))) + 1
    v5b.need(n <= MAX_ATTEMPTS, f"ADR-001-V5d reached attempt cap ({MAX_ATTEMPTS})")
    return n


def run_v5d_attempt(deadline_s: int = DEFAULT_DEADLINE_S) -> dict:
    v5b.need(10 <= deadline_s <= 120, f"deadline_s must be 10..120 (got {deadline_s})")
    bman = build_all()
    erofs_meta = v4.verify_commercial_erofs_images()
    attempt_num = _next_attempt_num()

    att_file = V5D_ATTEMPTS / f"attempt-{attempt_num}.json"
    v5b.need(not att_file.exists(), f"{att_file} already exists")

    v1b._ensure_priv_dir(V5D_RAW_BASE)
    raw_dir = V5D_RAW_BASE / f"attempt-{attempt_num}"
    v5b.need(not raw_dir.exists(), f"raw dir already exists: {raw_dir}")
    raw_dir.mkdir(mode=0o700)

    tmp_r = guest.out_of_repo_temp("hoa-v5d-run-")
    sid = secrets.token_hex(8)
    try:
        un_rbin = tmp_r / "runner_v5b"
        v5b.compile_runner_v5b(un_rbin)
        rbin = tmp_r / "runner_v5b.signed"
        runner.sign_runner_copy(un_rbin, rbin)
        cmd = [
            str(rbin), sid,
            str(v4.V4_KERNEL),
            str(v4.V4_KCONFIG),
            str(V5D_PRIV_BUILD / "initramfs.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V5D_PRIV_BUILD / "hal_overlay.ext4"),
            str(raw_dir),
            str(MEMORY_MB),
            str(deadline_s),
        ]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=deadline_s + 180)
        run_json = {}
        for ln in proc.stdout.splitlines():
            ln = ln.strip()
            if ln.startswith("{") and ln.endswith("}"):
                run_json = json.loads(ln)
                break
        v5b.need(run_json, f"runner_v5b emitted no JSON (rc={proc.returncode}, stderr={proc.stderr[-300:]})")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    ctrl_log = raw_dir / f"control-{sid}.log"
    pay_log = raw_dir / f"payload-{sid}.log"
    ctrl_text = ctrl_log.read_text(encoding="utf-8", errors="replace") if ctrl_log.is_file() else ""
    pay_text = pay_log.read_text(encoding="utf-8", errors="replace") if pay_log.is_file() else ""

    png_path = raw_dir / f"frame-{sid}.png"
    png_meta = v5c.extract_frame_png_from_payload(pay_text, png_path)
    analysis = analyze_v5d_attempt(ctrl_text, run_json, erofs_meta, pay_text, png_meta)

    record = {
        "schema": "hoa.adr001.v5d.attempt.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "attempt": attempt_num,
        "max_attempts": MAX_ATTEMPTS,
        "session": sid,
        "passed": analysis["passed"],
        "pass_count": analysis["pass_count"],
        "total_checks": analysis["total_checks"],
        "checks": analysis["checks"],
        "metrics": analysis["metrics"],
        "v5_metrics": analysis["v5_metrics"],
        "v5d_metrics": analysis["v5d_metrics"],
        "captured_frame_png": png_meta,
        "runner": {
            "started": run_json.get("started"),
            "elapsed_ms": run_json.get("elapsed_ms"),
            "deadline_ms": run_json.get("deadline_ms"),
            "timed_out": run_json.get("timed_out"),
            "stop_clean": run_json.get("stop_clean"),
            "cpu": run_json.get("cpu"),
            "memory_mb": run_json.get("memory_mb"),
            "storage_devices": run_json.get("storage_devices"),
            "graphics_devices": run_json.get("graphics_devices"),
            "scanout_width": run_json.get("scanout_width"),
            "scanout_height": run_json.get("scanout_height"),
            "all_disks_readonly": run_json.get("all_disks_readonly"),
            "all_disks_unchanged": run_json.get("all_disks_unchanged"),
            "kernel_sha256": run_json.get("kernel_sha256"),
            "config_sha256": run_json.get("config_sha256"),
            "initrd_sha256": run_json.get("initrd_sha256"),
            "disks": run_json.get("disks"),
        },
        "raw_log_digests": {
            "control_bytes": ctrl_log.stat().st_size if ctrl_log.is_file() else 0,
            "control_sha256": v1b.sha256_file(ctrl_log) if ctrl_log.is_file() else None,
            "payload_bytes": pay_log.stat().st_size if pay_log.is_file() else 0,
            "payload_sha256": v1b.sha256_file(pay_log) if pay_log.is_file() else None,
        },
        "hal_overlay_sha256": bman["hal_overlay"]["sha256"],
    }
    raw_rec = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_rec, f"v5d attempt-{attempt_num}")
    fd = os.open(str(att_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw_rec)
    finally:
        os.close(fd)
    return record


def launch_gui_viewer(memory_mb: int = MEMORY_MB) -> int:
    """Build (if needed), sign, and launch the isolated macOS AppKit VZVirtualMachineView window."""
    v5b.need(512 <= memory_mb <= 2048, f"memory_mb must be 512..2048 (got {memory_mb})")
    build_all()
    gui_src = v5b.D / "runner_v5_gui.m"
    v5b.need(gui_src.is_file(), "runner_v5_gui.m missing")
    tmp_r = guest.out_of_repo_temp("hoa-v5d-gui-")
    try:
        un_bin = tmp_r / "runner_v5_gui"
        cmd_cc = [
            "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
            "-framework", "Cocoa", "-framework", "Virtualization",
            str(gui_src), "-o", str(un_bin),
        ]
        subprocess.run(cmd_cc, check=True)
        signed = tmp_r / "runner_v5_gui.signed"
        runner.sign_runner_copy(un_bin, signed)
        cmd = [
            str(signed),
            str(v4.V4_KERNEL),
            str(v4.V4_KCONFIG),
            str(V5D_PRIV_BUILD / "initramfs.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V5D_PRIV_BUILD / "hal_overlay.ext4"),
            str(memory_mb),
        ]
        return subprocess.run(cmd).returncode
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V5d End-to-End Commercial HarmonyOS 6 Graphics & Frame Capture")
    ap.add_argument("cmd", choices=["build", "run", "gui"])
    ap.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE_S)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        print(json.dumps(build_all(), indent=2, sort_keys=True))
        return 0
    if args.cmd == "gui":
        return launch_gui_viewer()
    rec = run_v5d_attempt(deadline_s=args.deadline)
    print(json.dumps({
        "attempt": rec["attempt"],
        "passed": rec["passed"],
        "pass_count": rec["pass_count"],
        "total_checks": rec["total_checks"],
        "failed_checks": [k for k, v in rec["checks"].items() if not v],
        "v5d_metrics": rec["v5d_metrics"],
        "captured_frame_png": rec["captured_frame_png"],
        "elapsed_ms": rec["runner"]["elapsed_ms"],
        "control_bytes": rec["raw_log_digests"]["control_bytes"],
        "payload_bytes": rec["raw_log_digests"]["payload_bytes"],
    }, indent=2, sort_keys=True))
    return 0 if rec["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
