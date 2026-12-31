#!/usr/bin/env python3
"""ADR-001-V6b 40/40 Clean Gate + 1 GiB Sparse Guest-RAM /data + Hilog .gz Extraction
(Route G, LAB_ONLY_NOT_DEVICE_EVIDENCE).

Reuses the exact ADR-001-V6 40-check gate (zero weakening) and adds:
  - 1,024 MiB sparse guest-RAM /data ext4 (only ~180 MiB actual RAM touched; ~850 MiB
    reported free via statfs so BMS large-bundle disk-space checks pass)
  - Removal of /proc/meminfo AVC from probe (eliminating Tick 3 console interleaving)
  - Out-of-repo extraction of /data/log/hilog/*.gz streamed over hvc1 for exact
    BMS/AMS/SceneBoard/AccountMgr root-cause inspection
"""
from __future__ import annotations

import argparse
import base64
import gzip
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

from tools.vm_lab import guest, pack, runner, v1b, v4, v5b, v5c, v6  # noqa: E402

V6B_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v6b-build"
V6B_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v6b-raw"
V6B_ART = REPO / "artifacts/adr001-v6b"
V6B_BUILD_REPO = V6B_ART / "build"
V6B_ATTEMPTS = V6B_ART / "attempts"

MAX_ATTEMPTS = 3
MEMORY_MB = 4096
DEFAULT_DEADLINE_S = 130
V6B_DATA_EXT4_BLOCKS = 262144  # 1,024 MiB sparse guest-RAM ext4


def extract_hilog_gz_from_payload(payload_text: str, out_dir: Path) -> list[dict]:
    pat = re.compile(
        r"===HOA_V6B_FILE_B64_BEGIN name=([^\n=]+)===\n(.*?)===HOA_V6B_FILE_B64_END===",
        re.S,
    )
    out = []
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    for m in pat.finditer(payload_text):
        fname = os.path.basename(m.group(1).strip())
        if not fname or "/" in fname or ".." in fname:
            continue
        raw_b64 = "".join(ln.strip() for ln in m.group(2).splitlines())
        try:
            blob = base64.b64decode(raw_b64)
        except Exception:
            continue
        gz_path = out_dir / fname
        gz_path.write_bytes(blob)
        os.chmod(gz_path, 0o600)
        dec_bytes = 0
        if fname.endswith(".gz"):
            try:
                dec = gzip.decompress(blob)
                dec_path = out_dir / (fname[:-3] + ".txt")
                dec_path.write_bytes(dec)
                os.chmod(dec_path, 0o600)
                dec_bytes = len(dec)
            except Exception:
                dec_bytes = -1
        out.append({
            "name": fname,
            "gz_bytes": len(blob),
            "decoded_bytes": dec_bytes,
            "sha256": v1b.sha256_bytes(blob),
        })
    return out


def build_all() -> dict:
    kmeta = v4.verify_v4_kernel()
    erofs_meta = v4.verify_commercial_erofs_images()
    tmp_r = guest.out_of_repo_temp("hoa-v6b-raudit-")
    try:
        r_audit = v6.compile_runner_v6(tmp_r / "runner_v6")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V6B_PRIV_BUILD)
    V6B_ART.mkdir(parents=True, exist_ok=True)
    V6B_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V6B_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V6B_ART, 0o700)

    init_out = V6B_BUILD_REPO / "init"
    init_bytes = v6.compile_v6_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    data_sel = v1b.read_data_root_selinux_from_l53(pack.L53_IMAGES)
    sparse_bytes, sparse_meta = v1b.build_ram_data_ext4_sparse(
        data_sel, blocks=V6B_DATA_EXT4_BLOCKS)
    initrd_bytes, initrd_manifest = v1b.build_v1b_initramfs(
        init_bytes, sparse_bytes, writer_bytes=None, probe_ctx=probe_ctx)

    initrd_priv = V6B_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    hal_priv = V6B_PRIV_BUILD / "hal_overlay.ext4"
    hal_meta = v5c.build_hal_overlay_v5c_ext4(hal_priv)

    bman = {
        "schema": "hoa.adr001.v6b.build.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "memory_mb": MEMORY_MB,
        "data_ext4_mib": V6B_DATA_EXT4_BLOCKS * 4096 // (1024 * 1024),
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
    }
    raw_json = (json.dumps(bman, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_json, "v6b build manifest")
    (V6B_BUILD_REPO / "manifest.json").write_bytes(raw_json)
    return bman


def _next_attempt_num() -> int:
    V6B_ATTEMPTS.mkdir(parents=True, exist_ok=True)
    n = len(sorted(V6B_ATTEMPTS.glob("attempt-*.json"))) + 1
    v5b.need(n <= MAX_ATTEMPTS, f"ADR-001-V6b reached attempt cap ({MAX_ATTEMPTS})")
    return n


def run_v6b_attempt(deadline_s: int = DEFAULT_DEADLINE_S) -> dict:
    v5b.need(10 <= deadline_s <= 180, f"deadline_s must be 10..180 (got {deadline_s})")
    bman = build_all()
    erofs_meta = v4.verify_commercial_erofs_images()
    attempt_num = _next_attempt_num()

    att_file = V6B_ATTEMPTS / f"attempt-{attempt_num}.json"
    v5b.need(not att_file.exists(), f"{att_file} already exists")

    v1b._ensure_priv_dir(V6B_RAW_BASE)
    raw_dir = V6B_RAW_BASE / f"attempt-{attempt_num}"
    v5b.need(not raw_dir.exists(), f"raw dir already exists: {raw_dir}")
    raw_dir.mkdir(mode=0o700)

    tmp_r = guest.out_of_repo_temp("hoa-v6b-run-")
    sid = secrets.token_hex(8)
    try:
        un_rbin = tmp_r / "runner_v6"
        v6.compile_runner_v6(un_rbin)
        rbin = tmp_r / "runner_v6.signed"
        runner.sign_runner_copy(un_rbin, rbin)
        cmd = [
            str(rbin), sid,
            str(v4.V4_KERNEL),
            str(v4.V4_KCONFIG),
            str(V6B_PRIV_BUILD / "initramfs.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V6B_PRIV_BUILD / "hal_overlay.ext4"),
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
    peak_png = v6.extract_tagged_png_from_payload(pay_text, "HOA_V5B_FRAME_B64", peak_png_path)
    latest_png = v6.extract_tagged_png_from_payload(pay_text, "HOA_V6_LATEST_B64", latest_png_path)
    gz_files = extract_hilog_gz_from_payload(pay_text, raw_dir / "hilog-gz")
    analysis = v6.analyze_v6_attempt(ctrl_text, run_json, erofs_meta, pay_text, peak_png, latest_png)

    record = {
        "schema": "hoa.adr001.v6b.attempt.v1",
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
        "hilog_gz_files": gz_files,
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
    v1b.assert_sanitized_bytes(raw_rec, f"v6b attempt-{attempt_num}")
    fd = os.open(str(att_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw_rec)
    finally:
        os.close(fd)
    return record


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V6b 40/40 Clean Gate + 1 GiB Sparse /data + Hilog .gz")
    ap.add_argument("cmd", choices=["build", "run"])
    ap.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE_S)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        print(json.dumps(build_all(), indent=2, sort_keys=True))
        return 0
    rec = run_v6b_attempt(deadline_s=args.deadline)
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
        "hilog_gz_files": rec["hilog_gz_files"],
        "elapsed_ms": rec["runner"]["elapsed_ms"],
        "control_bytes": rec["raw_log_digests"]["control_bytes"],
        "payload_bytes": rec["raw_log_digests"]["payload_bytes"],
    }, indent=2, sort_keys=True))
    return 0 if rec["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
