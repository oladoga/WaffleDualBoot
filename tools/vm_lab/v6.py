#!/usr/bin/env python3
"""ADR-001-V6 4 GiB RAM + Virtual HID Input + BMS/WMS/SceneBoard Bring-Up &
Dual Peak+Latest Frame Capture (Route G, LAB_ONLY_NOT_DEVICE_EVIDENCE).

User-authorized V6 upgrades (preserving all hard safety boundaries):
  - Bounded Lab VM RAM lifted from 2048 MiB to 4096 MiB (eliminating EROFS page-cache
    thrashing and OOM kills that stalled BMS SA 401 -> WMS SA 4606 -> SceneBoard)
  - Bounded guest-RAM /data ext4 expanded from 256 MiB to 384 MiB (0 host disk writes)
  - Virtual HID absolute pointer + keyboard (0 host USB passthrough; usbControllers==0)
  - Dual atomic frame capture: peak bootanimation frame + latest post-bootanimation UI frame
  - Interactive 4 GiB macOS AppKit GUI viewer with live pointer + keyboard (`v6.py gui`)
"""
from __future__ import annotations

import argparse
import base64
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
    sys.path.insert(0, str(REPO))

from tools.vm_lab import guest, pack, runner, v1b, v4, v5b, v5c, v5d  # noqa: E402

RUNNER_V6_SRC = v5b.D / "runner_v6.m"
RUNNER_V6_GUI_SRC = v5b.D / "runner_v6_gui.m"
V6_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v6-build"
V6_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v6-raw"
V6_ART = REPO / "artifacts/adr001-v6"
V6_BUILD_REPO = V6_ART / "build"
V6_ATTEMPTS = V6_ART / "attempts"

MAX_ATTEMPTS = 3
MEMORY_MB = 4096
DEFAULT_DEADLINE_S = 125
V6_DATA_EXT4_BLOCKS = 98304  # 384 MiB (4 KiB blocks) pure guest RAM ext4


def audit_runner_v6_source(src: Path = RUNNER_V6_SRC) -> dict:
    txt = src.read_text(encoding="utf-8")
    for req in (
        "enforcing=1",
        "readOnly:YES",
        "MAX_MEMORY_MB = 4096",
        "MAX_DEADLINE_S = 180",
        "c.storageDevices.count != 5",
        "!all_ro",
        "c.graphicsDevices.count != 1",
        "c.keyboards.count != 1",
        "c.pointingDevices.count != 1",
        "c.networkDevices.count != 0",
        "c.directorySharingDevices.count != 0",
        "c.usbControllers.count != 0",
        "VZVirtioGraphicsDeviceConfiguration",
        "VZUSBScreenCoordinatePointingDeviceConfiguration",
        "VZUSBKeyboardConfiguration",
    ):
        v5b.need(req in txt, f"{src.name} missing required clause: {req}")
    for forb in (
        "enforcing=0",
        "readOnly:NO",
        "VZVirtioNetworkDevice",
        "VZVirtioFileSystemDevice",
        "VZVirtioSocketDevice",
        "VZUSBPassthroughDevice",
        "/Users/",
    ):
        v5b.need(forb not in txt, f"{src.name} contains forbidden token: {forb}")
    return {
        "source_sha256": v1b.sha256_file(src),
        "enforcing_1": True,
        "readonly_five_disks": True,
        "virtio_gpu_scanout": "720x1280",
        "virtual_hid_input": True,
        "zero_network_shares_usb_passthrough": True,
        "max_memory_mb": 4096,
        "max_deadline_s": 180,
    }


def compile_runner_v6(out: Path) -> dict:
    audit = audit_runner_v6_source(RUNNER_V6_SRC)
    cmd = [
        "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
        "-framework", "Foundation", "-framework", "Virtualization",
        str(RUNNER_V6_SRC), "-o", str(out),
    ]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    v5b.need(r.returncode == 0, "runner_v6 compile failed: " + r.stderr[-500:])
    os.chmod(out, 0o700)
    audit["binary_sha256"] = v1b.sha256_file(out)
    audit["binary_bytes"] = out.stat().st_size
    return audit


def compile_v6_init(out: Path) -> bytes:
    src = v5b.D / "v5b_init.c"
    v5b.need(src.is_file() and (v5b.D / "v5b_probe.h").is_file() and (v5b.D / "v6_probe.h").is_file(),
             "v5b_init.c / v5b_probe.h / v6_probe.h missing")
    r = subprocess.run(
        [str(guest.CC), *guest.GUEST_FLAGS, "-DHOA_V6_BUILD", "-I", str(v5b.D), str(src), "-o", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    v5b.need(r.returncode == 0, "v6_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    r = subprocess.run([str(guest.READELF), "-h", "-l", "-d", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    v5b.need(r.returncode == 0, "v6_init readelf failed")
    txt = r.stdout
    v5b.need("ELF64" in txt and "AArch64" in txt and "EXEC" in txt, "v6_init AArch64 EXEC")
    v5b.need("INTERP" not in txt and "(NEEDED)" not in txt, "v6_init freestanding static only")
    v5b.need("RWE" not in txt, "v6_init must have 0 RWE segments")
    data = out.read_bytes()
    v5b.need(len(data) < 262144, f"v6_init too large ({len(data)})")
    v5b.need(b"ADR001V6_PROBE_INPUT" in data and b"ADR001V6_PROBE_APP" in data,
             "v6_init markers missing")
    v1b.assert_sanitized_bytes(data, "v6_init binary")
    return data


def extract_tagged_png_from_payload(payload_text: str, tag: str, out_png: Path) -> dict | None:
    """Decode latest ===<tag>_BEGIN w=W h=H seq=S=== block into an out-of-repo PNG."""
    pat = re.compile(
        rf"==={re.escape(tag)}_BEGIN w=(\d+) h=(\d+) seq=(\d+)===\n(.*?)==={re.escape(tag)}_END===",
        re.S,
    )
    matches = list(pat.finditer(payload_text))
    if not matches:
        return None
    m = matches[-1]
    w, h, seq = int(m.group(1)), int(m.group(2)), int(m.group(3))
    rows = []
    for ln in m.group(4).splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            rows.append(base64.b64decode(ln))
        except Exception:
            break
    rgb = b"".join(rows)
    expected = w * h * 3
    if len(rgb) < expected:
        rgb = rgb + b"\x00" * (expected - len(rgb))
    else:
        rgb = rgb[:expected]
    nonblack = 0
    for i in range(0, expected, 3):
        if rgb[i] | rgb[i + 1] | rgb[i + 2]:
            nonblack += 1
    v5c._write_png_rgb24(out_png, w, h, rgb)
    return {
        "width": w,
        "height": h,
        "seq": seq,
        "total_pixels": w * h,
        "nonblack_pixels": nonblack,
        "png_bytes": out_png.stat().st_size,
        "png_sha256": v1b.sha256_file(out_png),
    }


def build_all() -> dict:
    kmeta = v4.verify_v4_kernel()
    erofs_meta = v4.verify_commercial_erofs_images()
    tmp_r = guest.out_of_repo_temp("hoa-v6-raudit-")
    try:
        r_audit = compile_runner_v6(tmp_r / "runner_v6")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V6_PRIV_BUILD)
    V6_ART.mkdir(parents=True, exist_ok=True)
    V6_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V6_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V6_ART, 0o700)

    init_out = V6_BUILD_REPO / "init"
    init_bytes = compile_v6_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    data_sel = v1b.read_data_root_selinux_from_l53(pack.L53_IMAGES)
    sparse_bytes, sparse_meta = v1b.build_ram_data_ext4_sparse(
        data_sel, blocks=V6_DATA_EXT4_BLOCKS)
    initrd_bytes, initrd_manifest = v1b.build_v1b_initramfs(
        init_bytes, sparse_bytes, writer_bytes=None, probe_ctx=probe_ctx)

    initrd_priv = V6_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    hal_priv = V6_PRIV_BUILD / "hal_overlay.ext4"
    hal_meta = v5c.build_hal_overlay_v5c_ext4(hal_priv)

    bman = {
        "schema": "hoa.adr001.v6.build.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "memory_mb": MEMORY_MB,
        "data_ext4_mib": V6_DATA_EXT4_BLOCKS * 4096 // (1024 * 1024),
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
        "runner_v6_audit": r_audit,
        "init_binary": {"bytes": len(init_bytes), "sha256": v1b.sha256_bytes(init_bytes)},
        "data_ext4_sparse": sparse_meta,
        "initrd": {
            "bytes": len(initrd_bytes),
            "sha256": v1b.sha256_bytes(initrd_bytes),
            "entries": initrd_manifest,
        },
        "gpu_stack": "4 GiB RAM + 384 MiB RAM /data + virtual HID input + zero-JIT Mesa 24.3.4 softpipe (NV12/NV21) + dual peak+latest frame capture",
    }
    raw_json = (json.dumps(bman, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_json, "v6 build manifest")
    (V6_BUILD_REPO / "manifest.json").write_bytes(raw_json)
    return bman


def analyze_v6_attempt(ctrl_text: str, run_json: dict, erofs_meta: dict,
                       payload_text: str, peak_png: dict | None,
                       latest_png: dict | None) -> dict:
    base = v5d.analyze_v5d_attempt(ctrl_text, run_json, erofs_meta, payload_text, peak_png)
    checks = dict(base["checks"])

    inputs = []
    apps = []
    latest_frame_kv = {}
    meminfo_ticks = {}
    diag_kv = {}
    oom_kills = 0
    for ln in ctrl_text.splitlines():
        if "ADR001V6_PROBE_INPUT " in ln:
            inputs.append(v4._parse_kv(ln.split("ADR001V6_PROBE_INPUT ", 1)[1]))
        elif "ADR001V6_PROBE_APP " in ln:
            apps.append(v4._parse_kv(ln.split("ADR001V6_PROBE_APP ", 1)[1]))
        elif "ADR001V6_PROBE_LATEST_FRAME " in ln:
            latest_frame_kv = v4._parse_kv(ln.split("ADR001V6_PROBE_LATEST_FRAME ", 1)[1])
        elif "ADR001V6_PROBE_MEMINFO " in ln:
            kv = v4._parse_kv(ln.split("ADR001V6_PROBE_MEMINFO ", 1)[1])
            if kv.get("tick"):
                meminfo_ticks[kv["tick"]] = kv
        elif "ADR001V6_PROBE_DIAG " in ln:
            diag_kv = v4._parse_kv(ln.split("ADR001V6_PROBE_DIAG ", 1)[1])
        elif "Out of memory: Killed process" in ln:
            oom_kills += 1

    sys_ticks = base["metrics"].get("sys", {})
    def _tick_ram_ok(t: str) -> bool:
        st = sys_ticks.get(t, {})
        mt = meminfo_ticks.get(t, {})
        mt_tot = mt.get("total_kb", "")
        tot_s = mt_tot if (mt_tot.isdigit() and int(mt_tot) > 0) else st.get("total_kb", "0")
        if not (tot_s.isdigit() and int(tot_s) >= 3500000):
            return False
        av_s = mt.get("avail_kb", "")
        if av_s.isdigit() and int(av_s) > 0:
            return int(av_s) >= 500000
        fr_s = st.get("free_kb", "0")
        return fr_s.isdigit() and int(fr_s) >= 50000

    mem_4gib_ok = (
        run_json.get("memory_mb") == 4096
        and oom_kills == 0
        and all(_tick_ram_ok(t) for t in ("1", "2", "3"))
    )
    hid_ok = (
        run_json.get("keyboards") == 1
        and run_json.get("pointing_devices") == 1
        and run_json.get("usb_controllers") == 0
        and sum(1 for d in inputs if d.get("dev_exists") == "1") >= 2
    )
    latest_png_ok = (
        latest_png is not None
        and latest_png.get("width", 0) >= 360
        and latest_png.get("height", 0) >= 640
        and latest_png.get("nonblack_pixels", 0) > 1000
    )
    t23_apps = [a for a in apps if a.get("tick") in ("2", "3")]
    unique_apps = sorted({a.get("cmd") or a.get("comm", "") for a in t23_apps})
    sceneboard_live = any("sceneboard" in s.lower() for s in unique_apps)

    checks["memory_4gib_zero_oom_kills"] = mem_4gib_ok
    checks["virtual_hid_input_devices_enumerated"] = hid_ok
    checks["latest_frame_png_captured_nonblack"] = latest_png_ok
    checks["appspawn_commercial_apps_live"] = len(unique_apps) >= 1

    params = base["metrics"].get("params", {})
    bootevents = {}
    for k in (
        "bootevent.bms.main.bundles.ready",
        "bootevent.appfwk.ready",
        "bootevent.wms.ready",
        "bootevent.wms.fullscreen.ready",
        "bootevent.launcher.ready",
        "bootevent.lockscreen.ready",
        "bootevent.renderservice.ready",
        "bootevent.bootanimation.finished",
        "bootevent.boot.completed",
        "persist.sys.graphic.GpuApitype",
    ):
        bootevents[k] = {
            t: params.get(t, {}).get(k, {}).get("val", "")
            for t in ("1", "2", "3")
            if k in params.get(t, {})
        }

    inserted_sas = sorted(set(re.findall(r"SAMGR: insert SA:(\d+)_", ctrl_text)), key=int)
    v6_metrics = {
        "oom_kills": oom_kills,
        "meminfo": meminfo_ticks,
        "diag": diag_kv,
        "input_devices": inputs,
        "app_procs_t23": unique_apps,
        "app_proc_samples": apps,
        "sceneboard_live": sceneboard_live,
        "latest_frame_marker": latest_frame_kv,
        "bootevents": bootevents,
        "inserted_sa_count": len(inserted_sas),
        "sa_401_bms_inserted": "401" in inserted_sas,
        "sa_180_ams_inserted": "180" in inserted_sas,
        "sa_3101_mmi_inserted": "3101" in inserted_sas,
        "sa_4606_wms_inserted": "4606" in inserted_sas,
        "sa_4607_dms_inserted": "4607" in inserted_sas,
        "sa_10_rs_inserted": "10" in inserted_sas,
    }
    passed = all(checks.values())
    return {
        "passed": passed,
        "checks": checks,
        "pass_count": sum(1 for v in checks.values() if v),
        "total_checks": len(checks),
        "metrics": base["metrics"],
        "v5_metrics": base["v5_metrics"],
        "v5d_metrics": base["v5d_metrics"],
        "v6_metrics": v6_metrics,
    }


def _next_attempt_num() -> int:
    V6_ATTEMPTS.mkdir(parents=True, exist_ok=True)
    n = len(sorted(V6_ATTEMPTS.glob("attempt-*.json"))) + 1
    v5b.need(n <= MAX_ATTEMPTS, f"ADR-001-V6 reached attempt cap ({MAX_ATTEMPTS})")
    return n


def run_v6_attempt(deadline_s: int = DEFAULT_DEADLINE_S) -> dict:
    v5b.need(10 <= deadline_s <= 180, f"deadline_s must be 10..180 (got {deadline_s})")
    bman = build_all()
    erofs_meta = v4.verify_commercial_erofs_images()
    attempt_num = _next_attempt_num()

    att_file = V6_ATTEMPTS / f"attempt-{attempt_num}.json"
    v5b.need(not att_file.exists(), f"{att_file} already exists")

    v1b._ensure_priv_dir(V6_RAW_BASE)
    raw_dir = V6_RAW_BASE / f"attempt-{attempt_num}"
    v5b.need(not raw_dir.exists(), f"raw dir already exists: {raw_dir}")
    raw_dir.mkdir(mode=0o700)

    tmp_r = guest.out_of_repo_temp("hoa-v6-run-")
    sid = secrets.token_hex(8)
    try:
        un_rbin = tmp_r / "runner_v6"
        compile_runner_v6(un_rbin)
        rbin = tmp_r / "runner_v6.signed"
        runner.sign_runner_copy(un_rbin, rbin)
        cmd = [
            str(rbin), sid,
            str(v4.V4_KERNEL),
            str(v4.V4_KCONFIG),
            str(V6_PRIV_BUILD / "initramfs.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V6_PRIV_BUILD / "hal_overlay.ext4"),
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
        v5b.need(run_json, f"runner_v6 emitted no JSON (rc={proc.returncode}, stderr={proc.stderr[-300:]})")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    ctrl_log = raw_dir / f"control-{sid}.log"
    pay_log = raw_dir / f"payload-{sid}.log"
    ctrl_text = ctrl_log.read_text(encoding="utf-8", errors="replace") if ctrl_log.is_file() else ""
    pay_text = pay_log.read_text(encoding="utf-8", errors="replace") if pay_log.is_file() else ""

    peak_png_path = raw_dir / f"frame-peak-{sid}.png"
    latest_png_path = raw_dir / f"frame-latest-{sid}.png"
    peak_png = extract_tagged_png_from_payload(pay_text, "HOA_V5B_FRAME_B64", peak_png_path)
    latest_png = extract_tagged_png_from_payload(pay_text, "HOA_V6_LATEST_B64", latest_png_path)
    analysis = analyze_v6_attempt(ctrl_text, run_json, erofs_meta, pay_text, peak_png, latest_png)

    record = {
        "schema": "hoa.adr001.v6.attempt.v1",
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
        "v6_metrics": analysis["v6_metrics"],
        "captured_peak_png": peak_png,
        "captured_latest_png": latest_png,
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
            "keyboards": run_json.get("keyboards"),
            "pointing_devices": run_json.get("pointing_devices"),
            "usb_controllers": run_json.get("usb_controllers"),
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
    v1b.assert_sanitized_bytes(raw_rec, f"v6 attempt-{attempt_num}")
    fd = os.open(str(att_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw_rec)
    finally:
        os.close(fd)
    return record


def launch_gui_viewer(memory_mb: int = MEMORY_MB) -> int:
    """Build (if needed), sign, and launch the isolated 4 GiB interactive macOS AppKit window."""
    v5b.need(512 <= memory_mb <= 4096, f"memory_mb must be 512..4096 (got {memory_mb})")
    build_all()
    v5b.need(RUNNER_V6_GUI_SRC.is_file(), "runner_v6_gui.m missing")
    tmp_r = guest.out_of_repo_temp("hoa-v6-gui-")
    try:
        un_bin = tmp_r / "runner_v6_gui"
        cmd_cc = [
            "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
            "-framework", "Cocoa", "-framework", "Virtualization",
            str(RUNNER_V6_GUI_SRC), "-o", str(un_bin),
        ]
        subprocess.run(cmd_cc, check=True)
        signed = tmp_r / "runner_v6_gui.signed"
        runner.sign_runner_copy(un_bin, signed)
        cmd = [
            str(signed),
            str(v4.V4_KERNEL),
            str(v4.V4_KCONFIG),
            str(V6_PRIV_BUILD / "initramfs.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V6_PRIV_BUILD / "hal_overlay.ext4"),
            str(memory_mb),
        ]
        return subprocess.run(cmd).returncode
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V6 4 GiB HarmonyOS 6 Graphics + HID Input + SceneBoard Bring-Up")
    ap.add_argument("cmd", choices=["build", "run", "gui"])
    ap.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE_S)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        print(json.dumps(build_all(), indent=2, sort_keys=True))
        return 0
    if args.cmd == "gui":
        return launch_gui_viewer()
    rec = run_v6_attempt(deadline_s=args.deadline)
    print(json.dumps({
        "attempt": rec["attempt"],
        "passed": rec["passed"],
        "pass_count": rec["pass_count"],
        "total_checks": rec["total_checks"],
        "failed_checks": [k for k, v in rec["checks"].items() if not v],
        "v5d_metrics": rec["v5d_metrics"],
        "v6_metrics": {k: v for k, v in rec["v6_metrics"].items() if k != "app_proc_samples"},
        "captured_peak_png": rec["captured_peak_png"],
        "captured_latest_png": rec["captured_latest_png"],
        "elapsed_ms": rec["runner"]["elapsed_ms"],
        "control_bytes": rec["raw_log_digests"]["control_bytes"],
        "payload_bytes": rec["raw_log_digests"]["payload_bytes"],
    }, indent=2, sort_keys=True))
    return 0 if rec["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
