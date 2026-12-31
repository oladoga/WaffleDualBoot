#!/usr/bin/env python3
"""ADR-001-V5a VirtIO-GPU DRM/KMS + fbdev + dma_heap bring-up on unmodified
6.46 GiB commercial HarmonyOS 6 EROFS partitions (Route G, LAB_ONLY_NOT_DEVICE_EVIDENCE).

Reuses v4.py kernel/EROFS verification and 23 baseline checks, adding:
  - Apple Virtualization VZVirtioGraphicsDeviceConfiguration (720x1280 scanout)
  - Early Linux 6.6.101-erofs-v4 DRM/KMS probe (/dev/dri/card0: virtio_gpu,
    720x1280 connected mode, CREATE_DUMB, PRIME_HANDLE_TO_FD, ADDFB, SETCRTC)
  - Early /dev/fb0 (FBIOGET_VSCREENINFO 720x1280x32) & /dev/dma_heap/system
    (DMA_HEAP_IOCTL_ALLOC + mmap rw) verification
  - Post-boot commercial ueventd node verification (/dev/dri/card0 0666 0:1003,
    /dev/dma_heap/system) + out-of-repo hvc1 commercial hilog graphics capture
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
    sys.path.insert(0, str(REPO / "tools"))

from tools.vm_lab import guest, pack, runner, v1b, v4  # noqa: E402

D = REPO / "tools/vm_lab"
RUNNER_V5_SRC = D / "runner_v5.m"
V5_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v5-build"
V5_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v5-raw"
V5_ART = REPO / "artifacts/adr001-v5"
V5_BUILD_REPO = V5_ART / "build"
V5_ATTEMPTS = V5_ART / "attempts"

MAX_ATTEMPTS = 3
MEMORY_MB = 2048
DEFAULT_DEADLINE_S = 85


class V5Error(Exception):
    pass


def need(cond, msg: str):
    if not cond:
        raise V5Error(msg)


def audit_runner_v5_source(src: Path = RUNNER_V5_SRC) -> dict:
    txt = src.read_text(encoding="utf-8")
    need("enforcing=1" in txt, "runner_v5.m missing enforcing=1")
    need("enforcing=0" not in txt, "runner_v5.m must not contain enforcing=0")
    need("readOnly:YES" in txt, "runner_v5.m missing readOnly:YES")
    need("c.storageDevices.count != 4" in txt, "runner_v5.m missing storageDevices==4 check")
    need("!all_ro" in txt, "runner_v5.m missing all_ro check")
    need("c.graphicsDevices.count != 1" in txt, "runner_v5.m missing graphicsDevices==1 check")
    need("VZVirtioGraphicsDeviceConfiguration" in txt, "runner_v5.m missing VZVirtioGraphicsDeviceConfiguration")
    need("c.networkDevices.count != 0" in txt, "runner_v5.m missing networkDevices==0 check")
    need("c.directorySharingDevices.count != 0" in txt, "runner_v5.m missing directorySharingDevices==0 check")
    need("c.usbControllers.count != 0" in txt, "runner_v5.m missing usbControllers==0 check")
    need("MAX_DEADLINE_S = 120" in txt, "runner_v5.m missing bounded MAX_DEADLINE_S")
    for forb in ("VZVirtioNetworkDevice", "VZVirtioFileSystemDevice", "VZVirtioSocketDevice",
                 "readOnly:NO", "/Users/"):
        need(forb not in txt, f"runner_v5.m contains forbidden token: {forb}")
    return {
        "source_sha256": v1b.sha256_file(src),
        "enforcing_1": True,
        "readonly_quad_erofs_disks": True,
        "virtio_gpu_scanout": "720x1280",
        "zero_network_shares_usb": True,
        "max_deadline_s": 120,
    }


def compile_runner_v5(out: Path) -> dict:
    audit = audit_runner_v5_source(RUNNER_V5_SRC)
    cmd = [
        "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
        "-framework", "Foundation", "-framework", "Virtualization",
        str(RUNNER_V5_SRC), "-o", str(out),
    ]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    need(r.returncode == 0, "runner_v5 compile failed: " + r.stderr[-500:])
    os.chmod(out, 0o700)
    audit["binary_sha256"] = v1b.sha256_file(out)
    audit["binary_bytes"] = out.stat().st_size
    return audit


def compile_v5_init(out: Path) -> bytes:
    src = D / "v5_init.c"
    need(src.is_file() and (D / "v5_probe.h").is_file(), "v5_init.c or v5_probe.h missing")
    r = subprocess.run(
        [str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D), str(src), "-o", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    need(r.returncode == 0, "v5_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    r = subprocess.run([str(guest.READELF), "-h", "-l", "-d", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    need(r.returncode == 0, "v5_init readelf failed")
    txt = r.stdout
    need("ELF64" in txt and "AArch64" in txt and "EXEC" in txt, "v5_init AArch64 EXEC")
    need("INTERP" not in txt and "(NEEDED)" not in txt, "v5_init freestanding static only")
    need("RWE" not in txt, "v5_init must have 0 RWE segments")
    data = out.read_bytes()
    need(len(data) < 131072, f"v5_init too large ({len(data)})")
    need(b"ADR001V5_INIT_DRM" in data and b"ADR001V4_PROBE_" in data, "v5_init markers missing")
    v1b.assert_sanitized_bytes(data, "v5_init binary")
    return data


def build_all() -> dict:
    kmeta = v4.verify_v4_kernel()
    erofs_meta = v4.verify_commercial_erofs_images()
    tmp_r = guest.out_of_repo_temp("hoa-v5-raudit-")
    try:
        r_audit = compile_runner_v5(tmp_r / "runner_v5")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V5_PRIV_BUILD)
    V5_ART.mkdir(parents=True, exist_ok=True)
    V5_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V5_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V5_ART, 0o700)

    init_out = V5_BUILD_REPO / "init"
    init_bytes = compile_v5_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    data_sel = v1b.read_data_root_selinux_from_l53(pack.L53_IMAGES)
    sparse_bytes, sparse_meta = v1b.build_ram_data_ext4_sparse(
        data_sel, blocks=v4.V4_DATA_EXT4_BLOCKS)
    initrd_bytes, initrd_manifest = v1b.build_v1b_initramfs(
        init_bytes, sparse_bytes, writer_bytes=None, probe_ctx=probe_ctx)

    initrd_priv = V5_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    bman = {
        "schema": "hoa.adr001.v5.build.v1",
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
        "runner_v5_audit": r_audit,
        "init_binary": {"bytes": len(init_bytes), "sha256": v1b.sha256_bytes(init_bytes)},
        "data_ext4_sparse": sparse_meta,
        "initramfs": {
            "bytes": len(initrd_bytes),
            "sha256": v1b.sha256_bytes(initrd_bytes),
            "entries": initrd_manifest,
            "stored_out_of_repo": True,
        },
    }
    bman_bytes = (json.dumps(bman, indent=1, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(bman_bytes, "v5 build-manifest")
    v1b._write_priv_file(V5_BUILD_REPO / "build-manifest.json", bman_bytes)
    return bman


def analyze_serial(control_bytes: bytes, seed_hex: str = "") -> dict:
    base = v4.analyze_serial(control_bytes, seed_hex=seed_hex)
    text = control_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()

    v5_gfx: dict = {"drm": {}, "fbdev": {}, "dmaheap": {}, "sysgfx": {}, "hilog_gfx": {}}
    for l in lines:
        if "ADR001V5_INIT_DRM " in l:
            v5_gfx["drm"] = v4._parse_kv(l.split("ADR001V5_INIT_DRM ", 1)[1])
        elif "ADR001V5_INIT_FBDEV " in l:
            v5_gfx["fbdev"] = v4._parse_kv(l.split("ADR001V5_INIT_FBDEV ", 1)[1])
        elif "ADR001V5_INIT_DMAHEAP " in l:
            v5_gfx["dmaheap"] = v4._parse_kv(l.split("ADR001V5_INIT_DMAHEAP ", 1)[1])
        elif "ADR001V5_PROBE_SYSGFX " in l:
            v5_gfx["sysgfx"] = v4._parse_kv(l.split("ADR001V5_PROBE_SYSGFX ", 1)[1])
        elif "ADR001V5_PROBE_HILOG_GFX " in l:
            v5_gfx["hilog_gfx"] = v4._parse_kv(l.split("ADR001V5_PROBE_HILOG_GFX ", 1)[1])

    st_card0 = base["probe"]["statx"].get("/dev/dri/card0", {})
    st_dma = base["probe"]["statx"].get("/dev/dma_heap/system", {})
    st_gfb0 = base["probe"]["statx"].get("/dev/graphics/fb0", {})
    sysgfx = v5_gfx["sysgfx"]

    drm = v5_gfx["drm"]
    fbdev = v5_gfx["fbdev"]
    dma = v5_gfx["dmaheap"]

    def _node_present_or_selinux_gated(st: dict) -> bool:
        return (st.get("exists") == "1" and st.get("type") == "chr") or (st.get("errno") == "13")

    base["checks"]["virtio_gpu_drm_kms_720x1280_live"] = (
        drm.get("open_ok") == "1" and
        drm.get("driver") == "virtio_gpu" and
        drm.get("ver_ok") == "1" and
        drm.get("res_ok") == "1" and
        drm.get("mode") == "720x1280" and
        drm.get("dumb_ok") == "1" and
        drm.get("prime_ok") == "1" and
        drm.get("fb_ok") == "1" and
        drm.get("crtc_ok") == "1"
    )
    base["checks"]["virtio_gpu_fbdev_720x1280x32"] = (
        fbdev.get("open_ok") == "1" and
        fbdev.get("vinfo_ok") == "1" and
        fbdev.get("xres") == "720" and
        fbdev.get("yres") == "1280" and
        fbdev.get("bpp") == "32"
    )
    base["checks"]["dma_heap_system_alloc_mmap_ok"] = (
        dma.get("open_ok") == "1" and
        dma.get("alloc_ok") == "1" and
        dma.get("mmap_rw_ok") == "1"
    )
    base["checks"]["postboot_sysfs_and_selinux_gated_gfx_nodes"] = (
        sysgfx.get("drm_status") == "connected" and
        sysgfx.get("drm_mode") == "720x1280" and
        sysgfx.get("fb_vsize") == "720,1280" and
        ":" in sysgfx.get("dma_heap_dev", "") and
        _node_present_or_selinux_gated(st_card0) and
        _node_present_or_selinux_gated(st_gfb0) and
        _node_present_or_selinux_gated(st_dma)
    )

    base["v5_graphics"] = v5_gfx
    base["all_checks_passed"] = all(base["checks"].values())
    return base


def run_attempt(reason: str, deadline_s: int = DEFAULT_DEADLINE_S) -> dict:
    need(10 <= deadline_s <= 120, f"deadline_s out of 10..120: {deadline_s}")
    need(reason and len(reason.strip()) >= 8, "attempt reason required")
    bman_path = V5_BUILD_REPO / "build-manifest.json"
    need(bman_path.is_file(), "V5 build-manifest.json missing; run build first")
    bman = json.loads(bman_path.read_text())

    v4.verify_v4_kernel()
    pre_erofs = v4.verify_commercial_erofs_images()
    initrd_priv = V5_PRIV_BUILD / "initramfs.cpio"
    need(initrd_priv.is_file(), "out-of-repo V5 initramfs missing")
    initrd_sha = v1b.sha256_file(initrd_priv)
    need(initrd_sha == bman["initramfs"]["sha256"], "initramfs sha mismatch vs build manifest")

    V5_ART.mkdir(parents=True, exist_ok=True)
    V5_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V5_ART, 0o700)

    num = v4._next_attempt_number(V5_ATTEMPTS)
    reserve_path = V5_ATTEMPTS / f"attempt-{num}.reserve.json"
    out_path = V5_ATTEMPTS / f"attempt-{num}.json"
    raw_dir = V5_RAW_BASE / f"attempt-{num}"
    need(not raw_dir.exists(), f"raw dir already exists: v5/attempt-{num}")
    v1b._ensure_priv_dir(V5_RAW_BASE)
    os.mkdir(raw_dir, 0o700)

    session = secrets.token_hex(8)
    rsv = {
        "schema": "hoa.adr001.v5.reserve.v1",
        "attempt": num,
        "max_attempts": MAX_ATTEMPTS,
        "session": session,
        "reason": v1b.sanitize_text(reason),
        "memory_mb": MEMORY_MB,
        "deadline_s": deadline_s,
        "kernel_sha256": bman["kernel"]["image_sha256"],
        "initrd_sha256": initrd_sha,
        "pinned_erofs_sha256": {k: v["sha256"] for k, v in v4.V4_SOURCE_PINS.items()},
    }
    rsv_bytes = (json.dumps(rsv, indent=1, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(rsv_bytes, "v5 reserve")
    fd = os.open(reserve_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, rsv_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)

    sign_dir = guest.out_of_repo_temp(f"hoa-v5-run-{num}-")
    runner_meta = None
    runner_audit = None
    signed_info = None
    run_err = None
    control_bytes = b""
    payload_bytes = b""
    try:
        un_runner = sign_dir / "runner_v5"
        runner_audit = compile_runner_v5(un_runner)
        signed_runner = sign_dir / "runner_v5.signed"
        signed_info = runner.sign_runner_copy(un_runner, signed_runner)
        cmd = [
            str(signed_runner), session,
            str(v4.V4_KERNEL), str(v4.V4_KCONFIG), str(initrd_priv),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(raw_dir), str(MEMORY_MB), str(deadline_s),
        ]
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=deadline_s + 90)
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
        pay = raw_dir / f"payload-{session}.log"
        if pay.is_file():
            os.chmod(pay, 0o600)
            payload_bytes = pay.read_bytes()
        for f in raw_dir.iterdir():
            if f.is_file():
                os.chmod(f, 0o600)
        if r.returncode != 0:
            run_err = f"runner_v5 exited {r.returncode}: {v1b.sanitize_text(r.stderr.decode('utf-8', 'replace')[-200:])}"
    except Exception as ex:
        run_err = v1b.sanitize_text(str(ex))
    finally:
        shutil.rmtree(sign_dir, ignore_errors=True)
    signed_cleaned = not sign_dir.exists()

    post_erofs = v4.verify_commercial_erofs_images()
    stat_unchanged = all(
        pre_erofs[s]["bytes"] == post_erofs[s]["bytes"] and
        pre_erofs[s]["mtime_ns"] == post_erofs[s]["mtime_ns"] and
        pre_erofs[s]["ino"] == post_erofs[s]["ino"] and
        pre_erofs[s]["mode_oct"] == post_erofs[s]["mode_oct"]
        for s in v4.V4_SOURCE_PINS
    )
    disks_sha_verified = (
        runner_meta is not None and
        runner_meta.get("all_disks_unchanged") is True and
        all(
            runner_meta.get("disks", {}).get(s, {}).get("before_sha256") == v4.V4_SOURCE_PINS[s]["sha256"] and
            runner_meta.get("disks", {}).get(s, {}).get("after_sha256") == v4.V4_SOURCE_PINS[s]["sha256"] and
            runner_meta.get("disks", {}).get(s, {}).get("unchanged") is True
            for s in v4.V4_SOURCE_PINS
        )
    )

    analysis = analyze_serial(control_bytes)
    iso_ok = (
        runner_meta is not None and
        runner_meta.get("started") is True and
        runner_meta.get("stop_clean") is True and
        runner_meta.get("storage_devices") == 4 and
        runner_meta.get("graphics_devices") == 1 and
        runner_meta.get("scanout_width") == 720 and
        runner_meta.get("scanout_height") == 1280 and
        runner_meta.get("all_disks_readonly") is True and
        disks_sha_verified and stat_unchanged and
        runner_meta.get("memory_mb") == MEMORY_MB and
        runner_meta.get("deadline_ms") == deadline_s * 1000 and
        signed_cleaned
    )

    record = {
        "schema": "hoa.adr001.v5.attempt.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "attempt": num,
        "max_attempts": MAX_ATTEMPTS,
        "session": session,
        "reason": v1b.sanitize_text(reason),
        "memory_mb": MEMORY_MB,
        "deadline_s": deadline_s,
        "stat_unchanged": stat_unchanged,
        "disks_sha_verified": disks_sha_verified,
        "initrd_sha256": initrd_sha,
        "signed_runner_cleaned": signed_cleaned,
        "runner_v5_audit": runner_audit,
        "runner_signing": signed_info,
        "run_error": run_err,
        "runner_meta": runner_meta,
        "raw_control_bytes": len(control_bytes),
        "raw_control_sha256": v1b.sha256_bytes(control_bytes),
        "raw_payload_bytes": len(payload_bytes),
        "raw_payload_sha256": v1b.sha256_bytes(payload_bytes),
        "raw_stored_out_of_repo": True,
        "isolation_ok": iso_ok,
        "analysis": analysis,
        "passed": bool(iso_ok and run_err is None and analysis["all_checks_passed"]),
    }
    rec_bytes = (json.dumps(record, indent=1, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(rec_bytes, f"v5 attempt-{num}")
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, rec_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)
    return record


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V5a VirtIO-GPU DRM/KMS + native EROFS harness")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    pr = sub.add_parser("run")
    pr.add_argument("--deadline-s", type=int, default=DEFAULT_DEADLINE_S)
    pr.add_argument("--reason", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        res = build_all()
        print(json.dumps({
            "ok": True,
            "kernel_release": res["kernel"]["release"],
            "init_bytes": res["init_binary"]["bytes"],
            "initrd_bytes": res["initramfs"]["bytes"],
            "virtio_gpu_scanout": res["runner_v5_audit"]["virtio_gpu_scanout"],
        }, indent=2))
        return 0
    if args.cmd == "run":
        rec = run_attempt(args.reason, deadline_s=args.deadline_s)
        a = rec["analysis"]
        print(json.dumps({
            "attempt": rec["attempt"],
            "session": rec["session"],
            "passed": rec["passed"],
            "isolation_ok": rec["isolation_ok"],
            "disks_sha_verified": rec["disks_sha_verified"],
            "run_error": rec["run_error"],
            "elapsed_ms": (rec["runner_meta"] or {}).get("elapsed_ms"),
            "raw_payload_bytes": rec["raw_payload_bytes"],
            "inserted_sa_count": a["inserted_sa_count"],
            "live_user_comm_count_t3": a["live_user_comm_count_t3"],
            "v5_graphics": a["v5_graphics"],
            "display_nodes": {
                k: a["probe"]["statx"].get(k)
                for k in ("/dev/dri/card0", "/dev/fb0", "/dev/graphics/fb0", "/dev/dma_heap/system")
            },
            "bad": a["bad"],
            "checks": a["checks"],
        }, indent=2))
        return 0 if rec["passed"] else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
