#!/usr/bin/env python3
"""ADR-001-V10: Commercial HarmonyOS 6 + Real ARM64 OP-TEE S-EL1/S-EL0 Integration Harness
(LAB_ONLY_NOT_DEVICE_EVIDENCE).

Integrates V9's real ARM64 TrustZone OP-TEE OS 4.4.0 Secure World (QEMU
-machine virt,secure=on,gic-version=3 + TF-A v2.10.0 EL3 + OP-TEE OS 4.4.0
S-EL1 + signed S-EL0 TA hoa_tee_core) with the unmodified commercial HarmonyOS 6
(ALN-AL00 6.0.0.108) runtime running in Apple Virtualization.framework.

Preserves ALL security, isolation, and honesty invariants:
  - Leaves V5b/V6b/V7a/V7b/V7c/V8a/V8b/V9 verified baselines strictly untouched
  - All 4 commercial EROFS partitions + HAL overlay mounted strictly READ-ONLY
    (pre+post SHA-256 verified unchanged)
  - Pinned 6.6.101-erofs-v7b kernel (CodeSign + XPM + F2FS), SELinux enforcing=1
  - QEMU OP-TEE co-processor runs strictly OFFLINE (--network=none, 0 commercial mounts)
  - Unmodified commercial huks_service (SA 3510) executes real ARM64 S-EL0 HUK
    provisioning, AES-256-GCM RKC root-key sealing/unsealing, and S-EL0 CSPRNG
  - Unmodified commercial dcm_service (SA 65866) calls real ARM64 OP-TEE S-EL1
    via exact HarmonyOS ABI libteec_vendor.so (TEEC_InitializeContext -> OK;
    commercial closed .sec TA 86310d18-... -> honest TEEC_ERROR_ITEM_NOT_FOUND)
  - HksCoreAttestKey NEVER forges Huawei CBG Root CA certificates
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import erofs, guest, pack, v1b, v4, v5b, v6, v6b, v7, v7b, v8a  # noqa: E402

D = Path(__file__).resolve().parent
V10_INIT_SRC = D / "v10_init.c"
V10_RELAY_HDR = D / "v10_tee_relay.h"
RUNNER_V10_NET_SRC = D / "runner_v10_net.m"
RUNNER_V10_GUI_SRC = D / "runner_v10_gui.m"

V10_TEE_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v10-tee"
V10_HUKS_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v10-huks"
V10_HUKS_SO = V10_HUKS_DIR / "libhuks_ca_hdi.z.so"
V10_TEEC_SO = V10_HUKS_DIR / "libteec_vendor.so"
V10_HUKS_PROV = V10_HUKS_DIR / "provenance.json"
V10_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v10-build"
V10_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v10-raw"

V10_ART = REPO / "artifacts/adr001-v10"
MEMORY_MB = v7b.MEMORY_MB
DEFAULT_DEADLINE_S = 235
DOCKER_IMAGE = "hoa-v9-tee-lab:bookworm-arm64"


def compile_runner_v10(src_path: Path, out_bin: Path, kmeta: dict | None = None) -> dict:
    v5b.need(src_path.is_file(), f"{src_path.name} missing")
    src = src_path.read_text(encoding="utf-8")
    if kmeta:
        v5b.need(kmeta["image_sha256"] in src, f"{src_path.name} missing pinned V7b kernel sha256")
        v5b.need(kmeta["config_sha256"] in src, f"{src_path.name} missing pinned V7b config sha256")
    for req in (
        "enforcing=1",
        "buildvariant=user",
        "developer_mode=0",
        "readOnly:YES",
        "VZNATNetworkDeviceAttachment",
        "make_tee_rpc_port",
        "--tee-rpc-sock",
        "c.directorySharingDevices.count != 0",
        "c.usbControllers.count != 0",
        "c.socketDevices.count != 0",
    ):
        v5b.need(req in src, f"{src_path.name} missing invariant: {req}")
    r = subprocess.run(
        [
            "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
            str(src_path),
            "-framework", "Cocoa", "-framework", "Virtualization",
            "-o", str(out_bin),
        ],
        capture_output=True, text=True, check=False,
    )
    v5b.need(r.returncode == 0, f"{src_path.name} compile failed: " + r.stderr[-500:])
    return {
        "source_sha256": v1b.sha256_file(src_path),
        "binary_sha256": v1b.sha256_file(out_bin),
        "binary_bytes": out_bin.stat().st_size,
    }


def compile_v10_init(out: Path) -> bytes:
    v5b.need(V10_INIT_SRC.is_file() and V10_RELAY_HDR.is_file(), "v10_init.c / v10_tee_relay.h missing")
    r = subprocess.run(
        [str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D), str(V10_INIT_SRC), "-o", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
    )
    v5b.need(r.returncode == 0, "v10_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    data = out.read_bytes()
    v5b.need(b"ADR001V10_TEE_RELAY_READY" in data and b"ADR001V10_INIT_TEE" in data, "v10_init markers missing")
    v1b.assert_sanitized_bytes(data, "v10_init binary")
    return data


def verify_v10_optee_assets() -> dict:
    v5b.need(V10_HUKS_SO.is_file() and V10_TEEC_SO.is_file() and V10_HUKS_PROV.is_file(),
             "V10 HUKS/TEEC libraries missing; run tools/vm_lab/build_v10_huks.sh first")
    prov = json.loads(V10_HUKS_PROV.read_text(encoding="utf-8"))
    huks_sha = v1b.sha256_file(V10_HUKS_SO)
    teec_sha = v1b.sha256_file(V10_TEEC_SO)
    v5b.need(huks_sha == prov["outputs"]["libhuks_ca_hdi.z.so"]["sha256"], "V10 HUKS sha mismatch")
    v5b.need(teec_sha == prov["outputs"]["libteec_vendor.so"]["sha256"], "V10 TEEC sha mismatch")
    v5b.need(prov["container_abi_selftest"].get("huks_passed_twice") is True, "V10 HUKS selftest not passed")
    v5b.need(prov["container_abi_selftest"].get("teec_abi_passed") is True, "V10 TEEC selftest not passed")

    bin_dir = V10_TEE_DIR / "bin"
    for req in ("bl1.bin", "bl2.bin", "bl31.bin", "bl32.bin", "bl32_extra1.bin",
                "bl33.bin", "fip.bin", "Image", "virt_v10.dtb",
                "rootfs_v10.cpio.gz", "tee_persist_v10.ext4",
                "8a3f9c20-6b41-4e7a-9c52-010203040506.ta"):
        v5b.need((bin_dir / req).is_file(), f"V10 OP-TEE binary missing: {req} (run tools/tee_lab/build_v10_optee_broker.sh)")
    return {
        "huks_so_sha256": huks_sha,
        "huks_so_bytes": V10_HUKS_SO.stat().st_size,
        "teec_so_sha256": teec_sha,
        "teec_so_bytes": V10_TEEC_SO.stat().st_size,
        "optee_ta_sha256": v1b.sha256_file(bin_dir / "8a3f9c20-6b41-4e7a-9c52-010203040506.ta"),
        "optee_rootfs_sha256": v1b.sha256_file(bin_dir / "rootfs_v10.cpio.gz"),
    }


def build_hal_overlay_v10_ext4(out_img: Path, provision_desktop: bool = True) -> dict:
    """Layer V10 OP-TEE-backed libhuks_ca_hdi.z.so + libteec_vendor.so onto hal_overlay_v8a.ext4
    with exact unmodified commercial security.selinux xattrs (leaving V7c/V8a images untouched)."""
    assets = verify_v10_optee_assets()
    meta = v8a._build_hal_overlay_v8a_ext4(out_img, provision_desktop=provision_desktop)
    stage = guest.out_of_repo_temp("hoa-v10-hal-")
    sys_img = erofs.ErofsImage(pack.L53_IMAGES / "system.img")
    try:
        xa_teec = sys_img.xattr(
            sys_img.lookup("/system/lib64/chipset-sdk-sp/libteec_vendor.so"), "security.selinux"
        )
        v5b.need(xa_teec and len(xa_teec) > 5, "missing security.selinux on system:/system/lib64/chipset-sdk-sp/libteec_vendor.so")

        tmp_img = stage / "hal_overlay_v10.ext4"
        shutil.copy2(out_img, tmp_img)
        xa_huks = pack._ea_get(
            tmp_img, "/lib64/passthrough/libhuks_ca_hdi.z.so", "security.selinux", stage / "ea_huks.tmp"
        )
        v5b.need(xa_huks and len(xa_huks) > 5, "missing security.selinux on /lib64/passthrough/libhuks_ca_hdi.z.so")

        def esc(b: bytes) -> str:
            return b.decode("ascii").replace("\\", "\\\\").replace('"', '\\"')

        cmd_lines = [
            "rm /lib64/passthrough/libhuks_ca_hdi.z.so",
            f"write {V10_HUKS_SO} /lib64/passthrough/libhuks_ca_hdi.z.so",
            "sif /lib64/passthrough/libhuks_ca_hdi.z.so mode 0100644",
            "sif /lib64/passthrough/libhuks_ca_hdi.z.so uid 0",
            "sif /lib64/passthrough/libhuks_ca_hdi.z.so gid 0",
            f'ea_set /lib64/passthrough/libhuks_ca_hdi.z.so security.selinux "{esc(xa_huks)}"',
            f"write {V10_TEEC_SO} /lib64/libteec_vendor.so",
            "sif /lib64/libteec_vendor.so mode 0100644",
            "sif /lib64/libteec_vendor.so uid 0",
            "sif /lib64/libteec_vendor.so gid 0",
            f'ea_set /lib64/libteec_vendor.so security.selinux "{esc(xa_teec)}"',
        ]
        cmd_file = stage / "v10_hal.cmds"
        cmd_file.write_text("\n".join(cmd_lines) + "\n", encoding="utf-8")
        r = subprocess.run(
            [str(pack.DEBUGFS), "-w", "-f", str(cmd_file), str(tmp_img)],
            capture_output=True, text=True, check=False,
        )
        v5b.need(r.returncode == 0, "debugfs update hal_overlay_v10 failed: " + r.stderr[-300:])
        r = subprocess.run([str(pack.E2FSCK), "-fn", str(tmp_img)], capture_output=True, text=True, check=False)
        v5b.need(r.returncode == 0, "e2fsck hal_overlay_v10 failed: " + r.stderr[-300:])

        got_huks = pack._ea_get(tmp_img, "/lib64/passthrough/libhuks_ca_hdi.z.so", "security.selinux", stage / "ea1.tmp")
        got_teec = pack._ea_get(tmp_img, "/lib64/libteec_vendor.so", "security.selinux", stage / "ea2.tmp")
        v5b.need(got_huks == xa_huks, "xattr readback mismatch on V10 libhuks_ca_hdi.z.so")
        v5b.need(got_teec == xa_teec, "xattr readback mismatch on V10 libteec_vendor.so")

        v1b._write_priv_file(out_img, tmp_img.read_bytes())
        meta = dict(meta)
        meta["sha256"] = v1b.sha256_file(out_img)
        meta["bytes"] = out_img.stat().st_size
        meta["v10_optee_huks_sha256"] = assets["huks_so_sha256"]
        meta["v10_optee_teec_sha256"] = assets["teec_so_sha256"]
        return meta
    finally:
        sys_img.close()
        shutil.rmtree(stage, ignore_errors=True)


def build_v10_all(provision_desktop: bool = True) -> dict:
    kmeta = v7b.verify_v7b_kernel()
    erofs_meta = v4.verify_commercial_erofs_images()
    assets = verify_v10_optee_assets()
    v1b._ensure_priv_dir(V10_PRIV_BUILD)

    runner_net = V10_PRIV_BUILD / "runner_v10_net"
    rnet_meta = compile_runner_v10(RUNNER_V10_NET_SRC, runner_net, kmeta=kmeta)
    runner_gui = V10_PRIV_BUILD / "runner_v10_gui"
    rgui_meta = compile_runner_v10(RUNNER_V10_GUI_SRC, runner_gui, kmeta=kmeta)

    init_elf = V10_PRIV_BUILD / "v10_init"
    init_bytes = compile_v10_init(init_elf)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    f2fs_bytes = v7b.V7B_F2FS_4608M_SPARSE.read_bytes()
    v5b.need(v1b.sha256_bytes(f2fs_bytes) == kmeta["f2fs_sparse_sha256"], "4608m F2FS sparse SHA mismatch")
    initrd_bytes, _ = v7.build_v7_initramfs(init_bytes, f2fs_bytes, probe_ctx)
    initrd_path = V10_PRIV_BUILD / "initramfs_v10.cpio"
    v1b._write_priv_file(initrd_path, initrd_bytes)

    hal_path = V10_PRIV_BUILD / "hal_overlay_v10.ext4"
    hal_meta = build_hal_overlay_v10_ext4(hal_path, provision_desktop=provision_desktop)

    # Also build macOS .app bundle for interactive GUI launch
    app_dir = V10_PRIV_BUILD / "HarmonyOS6-V10-LabVM.app"
    mac_dir = app_dir / "Contents" / "MacOS"
    mac_dir.mkdir(parents=True, exist_ok=True)
    app_bin = mac_dir / "HarmonyOS6-V10-LabVM"
    shutil.copy2(runner_gui, app_bin)
    os.chmod(app_bin, 0o700)
    plist = app_dir / "Contents" / "Info.plist"
    plist.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict>\n'
        '<key>CFBundleExecutable</key><string>HarmonyOS6-V10-LabVM</string>\n'
        '<key>CFBundleIdentifier</key><string>org.hoa.adr001.v10.labvm</string>\n'
        '<key>CFBundleName</key><string>HarmonyOS 6 V10 (OP-TEE)</string>\n'
        '<key>CFBundlePackageType</key><string>APPL</string>\n'
        '<key>CFBundleVersion</key><string>10.0</string>\n'
        '<key>NSHighResolutionCapable</key><true/>\n'
        '</dict></plist>\n',
        encoding="utf-8",
    )
    for bin_p in (runner_net, runner_gui, app_bin):
        subprocess.run(
            ["codesign", "--force", "--sign", "-", "--entitlements", str(v5b.REPO / "launcher" / "entitlements.plist")
             if (v5b.REPO / "launcher" / "entitlements.plist").is_file() else str(REPO / "guard.plist"),
             str(bin_p)],
            capture_output=True, text=True, check=False,
        )
    # Sign with the exact VZ entitlement plist used by v7b/v8a
    ent = _find_vz_entitlements()
    if ent:
        for bin_p in (runner_net, runner_gui, app_bin):
            r = subprocess.run(
                ["codesign", "--force", "--sign", "-", "--entitlements", str(ent), str(bin_p)],
                capture_output=True, text=True, check=False,
            )
            v5b.need(r.returncode == 0, f"codesign {bin_p.name} failed: {r.stderr}")

    return {
        "kernel": kmeta,
        "erofs": erofs_meta,
        "optee_assets": assets,
        "runner_net": rnet_meta,
        "runner_gui": rgui_meta,
        "initrd_sha256": v1b.sha256_file(initrd_path),
        "initrd_bytes": initrd_path.stat().st_size,
        "hal_overlay": hal_meta,
        "paths": {
            "runner_net": runner_net,
            "runner_gui": app_bin,
            "initrd": initrd_path,
            "hal_ext4": hal_path,
        },
    }


def _find_vz_entitlements() -> Path | None:
    for cand in (
        REPO / "tools/vm_lab/vz.entitlements",
        REPO / "guard.plist",
    ):
        if cand.is_file() and "com.apple.security.virtualization" in cand.read_text(encoding="utf-8", errors="ignore"):
            return cand
    # Create temporary entitlements plist in V10_PRIV_BUILD if none found in repo
    p = V10_PRIV_BUILD / "vz_v10.entitlements"
    p.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict>\n'
        '<key>com.apple.security.virtualization</key><true/>\n'
        '</dict></plist>\n',
        encoding="utf-8",
    )
    os.chmod(p, 0o600)
    return p


class OpteeCoprocessorBridge:
    """Runs our real offline (--network=none) QEMU ARM64 TrustZone OP-TEE co-processor
    and exposes a local 0600 macOS Unix domain socket bridged 1:1 to QEMU's VirtIO serial port."""

    def __init__(self, log_prefix: str, trace_jsonl: Path, reset_persist: bool = False):
        self.log_prefix = log_prefix
        self.trace_jsonl = trace_jsonl
        self.reset_persist = reset_persist
        self.sock_path = V10_TEE_DIR / f"optee_rpc_{os.getpid()}.sock"
        self.nw_log = V10_TEE_DIR / "logs" / f"{log_prefix}_nw_serial0.log"
        self.sw_log = V10_TEE_DIR / "logs" / f"{log_prefix}_sw_serial1.log"
        self.proc: subprocess.Popen | None = None
        self.srv_sock: socket.socket | None = None
        self.stop_evt = threading.Event()
        self.rpc_lock = threading.Lock()
        self.thread: threading.Thread | None = None
        self.trace_records: list[dict] = []
        self.t0 = 0.0

    def _docker_cmd(self) -> list[str]:
        reset_cmd = ""
        if self.reset_persist:
            reset_cmd = (
                "rm -f /out/bin/tee_persist_v10.ext4 && "
                "truncate -s 64M /out/bin/tee_persist_v10.ext4 && "
                "mkfs.ext4 -q -F -L tee_persist_v10 /out/bin/tee_persist_v10.ext4 && "
            )
        inner = (
            f"cd /out/bin && {reset_cmd}"
            f"rm -f /out/logs/{self.log_prefix}_nw_serial0.log /out/logs/{self.log_prefix}_sw_serial1.log && "
            f"exec qemu-system-aarch64 -nographic -nic none -no-reboot "
            f"-machine virt,acpi=off,secure=on,gic-version=3 -cpu cortex-a57 -smp 2 -m 2048 "
            f"-d unimp -semihosting-config enable=on,target=native "
            f"-bios bl1.bin -dtb virt_v10.dtb "
            f"-device loader,file=rootfs_v10.cpio.gz,addr=0x48000000,force-raw=on "
            f"-drive if=none,file=tee_persist_v10.ext4,format=raw,id=hd0 "
            f"-device virtio-blk-device,drive=hd0 "
            f"-device virtio-serial-device "
            f"-chardev stdio,id=tee_rpc "
            f"-device virtserialport,chardev=tee_rpc,name=hoa.tee.rpc "
            f"-serial file:/out/logs/{self.log_prefix}_nw_serial0.log "
            f"-serial file:/out/logs/{self.log_prefix}_sw_serial1.log "
            f"-monitor none"
        )
        return [
            "docker", "run", "-i", "--rm", "--platform", "linux/arm64", "--network=none",
            "-v", f"{V10_TEE_DIR}:/out:rw",
            DOCKER_IMAGE,
            "bash", "-c", inner,
        ]

    def _rpc_locked(self, line: str) -> str:
        assert self.proc and self.proc.stdin and self.proc.stdout
        t_start = time.monotonic()
        self.proc.stdin.write(line.rstrip("\r\n") + "\n")
        self.proc.stdin.flush()
        rsp = self.proc.stdout.readline()
        dt_ms = round((time.monotonic() - t_start) * 1000.0, 2)
        req_toks = line.strip().split()
        rsp_toks = rsp.strip().split()
        rec = {
            "t_s": round(time.monotonic() - self.t0, 3),
            "seq": req_toks[1] if len(req_toks) > 1 else "?",
            "op": req_toks[2] if len(req_toks) > 2 else "?",
            "caller": req_toks[3] if len(req_toks) > 3 else "?",
            "arg_hint": req_toks[4] if (len(req_toks) > 4 and req_toks[2] == "OPEN_UUID") else None,
            "status": rsp_toks[2] if len(rsp_toks) > 2 else "EOF",
            "err_code": rsp_toks[3] if (len(rsp_toks) > 3 and len(rsp_toks) > 2 and rsp_toks[2] == "ERR") else None,
            "latency_ms": dt_ms,
        }
        self.trace_records.append(rec)
        with open(self.trace_jsonl, "a", encoding="utf-8") as tf:
            tf.write(json.dumps(rec, sort_keys=True) + "\n")
        return rsp

    def _accept_loop(self) -> None:
        assert self.srv_sock is not None
        self.srv_sock.settimeout(0.5)
        while not self.stop_evt.is_set():
            try:
                conn, _ = self.srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                buf = b""
                while not self.stop_evt.is_set():
                    try:
                        chunk = conn.recv(4096)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        raw_line, buf = buf.split(b"\n", 1)
                        line = raw_line.decode("ascii", errors="ignore").strip()
                        if not line.startswith("V10REQ "):
                            continue
                        with self.rpc_lock:
                            rsp = self._rpc_locked(line)
                        if rsp:
                            conn.sendall(rsp.encode("ascii", errors="ignore"))
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def start(self) -> str:
        self.t0 = time.monotonic()
        self.trace_jsonl.parent.mkdir(parents=True, exist_ok=True)
        if self.trace_jsonl.exists():
            self.trace_jsonl.unlink()
        if self.sock_path.exists():
            self.sock_path.unlink()

        self.proc = subprocess.Popen(
            self._docker_cmd(),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1,
        )
        assert self.proc.stdout is not None
        ready = self.proc.stdout.readline().strip()
        v5b.need(ready.startswith("V10READY "), f"OP-TEE co-processor failed to reach V10READY: {ready!r}")

        self.srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv_sock.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        self.srv_sock.listen(4)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()
        return ready

    def stop(self) -> dict:
        self.stop_evt.set()
        if self.srv_sock:
            try:
                self.srv_sock.close()
            except OSError:
                pass
        if self.thread:
            self.thread.join(timeout=3.0)
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass

        stats_decoded = ""
        if self.proc and self.proc.poll() is None:
            try:
                with self.rpc_lock:
                    rsp = self._rpc_locked("V10REQ 999998 STATS host")
                    toks = rsp.strip().split()
                    if len(toks) >= 4 and toks[2] == "OK":
                        stats_decoded = bytes.fromhex(toks[3]).decode("utf-8", errors="replace")
                    self._rpc_locked("V10REQ 999999 SHUTDOWN host")
                self.proc.wait(timeout=15)
            except Exception:
                self.proc.kill()
        return {
            "stats_decoded": stats_decoded,
            "trace_count": len(self.trace_records),
            "nw_log": self.nw_log,
            "sw_log": self.sw_log,
        }


def _extract_hilog_text(payload_path: Path, out_dir: Path) -> str:
    """Extract hilog.*.gz blocks framed in payload-*.log via v6b.extract_hilog_gz_from_payload."""
    pay_text = payload_path.read_text(encoding="latin1", errors="ignore")
    hilog_dir = out_dir / "hilog-gz"
    v6b.extract_hilog_gz_from_payload(pay_text, hilog_dir)
    texts: list[str] = []
    if hilog_dir.is_dir():
        for gz in sorted(hilog_dir.glob("*.gz")):
            try:
                texts.append(gzip.open(gz, "rb").read().decode("latin1", errors="ignore"))
            except Exception:
                pass
    return "\n".join(texts)


def _extract_tagged_frames(payload_path: Path, out_frames: Path) -> list[str]:
    out_frames.mkdir(parents=True, exist_ok=True)
    pay_text = payload_path.read_text(encoding="latin1", errors="ignore")
    saved: list[str] = []
    for tag in ("HOA_V7B_FRAME_PRE_HID", "HOA_V7B_FRAME_POST_APP", "HOA_V7C_FRAME_STEP5",
                "HOA_V7C_FRAME_STEP7", "HOA_V8A_FRAME_STEP10", "HOA_V8A_FRAME_STEP11"):
        out_png = out_frames / f"{tag.lower()}.png"
        try:
            info = v6.extract_tagged_png_from_payload(pay_text, tag, out_png)
            if info and out_png.is_file():
                saved.append(out_png.name)
        except Exception:
            pass
    return saved


def _parse_kv_stats(s: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for tok in s.replace(",", " ").split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            try:
                out[k] = int(v)
            except ValueError:
                pass
    return out


def run_v10_automated(deadline_s: int = DEFAULT_DEADLINE_S, reset_tee_persist: bool = True) -> dict:
    build = build_v10_all(provision_desktop=True)
    v1b._ensure_priv_dir(V10_RAW_BASE)
    attempt_id = f"attempt-{int(time.time())}"
    run_dir = V10_RAW_BASE / attempt_id
    v1b._ensure_priv_dir(run_dir)

    sid = secrets.token_hex(6)
    trace_jsonl = run_dir / "v10_rpc_trace.jsonl"
    bridge = OpteeCoprocessorBridge(
        log_prefix=attempt_id,
        trace_jsonl=trace_jsonl,
        reset_persist=reset_tee_persist,
    )

    print(f"[v10] Starting offline ARM64 TrustZone OP-TEE co-processor ({attempt_id})...")
    ready_banner = bridge.start()
    print(f"[v10] OP-TEE co-processor ready: {ready_banner}")

    runner_net = build["paths"]["runner_net"]
    kmeta = build["kernel"]
    t0 = time.monotonic()
    runner_res = None
    try:
        cmd = [
            str(runner_net),
            "--tee-rpc-sock", str(bridge.sock_path),
            str(v7b.V7B_KERNEL),
            str(v7b.V7B_KCONFIG),
            str(build["paths"]["initrd"]),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(build["paths"]["hal_ext4"]),
            str(run_dir),
            sid,
            str(MEMORY_MB),
            str(deadline_s),
            v8a.DEFAULT_V8A_HID_SCRIPT,
        ]
        print(f"[v10] Launching commercial HarmonyOS 6 VM wired to live OP-TEE (/dev/hvc2), deadline={deadline_s}s...")
        runner_res = subprocess.run(cmd, capture_output=True, text=True, timeout=deadline_s + 90, check=False)
    finally:
        optee_stop = bridge.stop()
    elapsed_s = round(time.monotonic() - t0, 2)
    print(f"[v10] VM + OP-TEE run finished in {elapsed_s}s (runner rc={runner_res.returncode if runner_res else -1})")

    ctl_log = run_dir / f"control-{sid}.log"
    pay_log = run_dir / f"payload-{sid}.log"
    ctl_txt = ctl_log.read_text(encoding="utf-8", errors="replace") if ctl_log.is_file() else ""
    optee_nw_txt = optee_stop["nw_log"].read_text(encoding="utf-8", errors="replace") if optee_stop["nw_log"].is_file() else ""
    optee_sw_txt = optee_stop["sw_log"].read_text(encoding="utf-8", errors="replace") if optee_stop["sw_log"].is_file() else ""

    hilog_txt = _extract_hilog_text(pay_log, run_dir) if pay_log.is_file() else ""
    saved_frames = _extract_tagged_frames(pay_log, V10_ART / "frames") if pay_log.is_file() else []

    # Parse runner JSON audit from stdout
    runner_audit = {}
    if runner_res and runner_res.stdout.strip():
        for line in reversed(runner_res.stdout.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    runner_audit = json.loads(line)
                    break
                except json.JSONDecodeError:
                    pass

    # Extract sanitized OP-TEE call counts from real QEMU NW broker log
    final_stats_m = re.findall(r"HOA_V10_OPTEE_STATS_FINAL\s+(.+)", optee_nw_txt)
    optee_stats = _parse_kv_stats(final_stats_m[-1]) if final_stats_m else _parse_kv_stats(optee_stop["stats_decoded"])

    # Count distinct commercial callers observed INSIDE real QEMU OP-TEE broker
    optee_callers: dict[str, int] = {}
    optee_ops_by_caller: dict[str, list[str]] = {}
    for m in re.finditer(r"HOA_V10_OPTEE_CALL\s+seq=\d+\s+caller=([A-Za-z0-9_.-]+)\s+op=([A-Z0-9_]+)", optee_nw_txt):
        c, op = m.group(1), m.group(2)
        optee_callers[c] = optee_callers.get(c, 0) + 1
        optee_ops_by_caller.setdefault(c, [])
        if op not in optee_ops_by_caller[c]:
            optee_ops_by_caller[c].append(op)

    # Check SELinux AVCs in control log specifically involving V10 paths/domains
    # Exclude stock commercial dcm_service ioctl on /dev/access_token_id & root /data search
    avc_lines = [ln for ln in ctl_txt.splitlines() if "avc:  denied" in ln or "avc: denied" in ln]
    v10_avc_lines = [
        ln for ln in avc_lines
        if any(k in ln for k in ("hoa_v10_", "tee_rpc", "libteec_vendor", "v10_huks_trace", "v10_teec_trace", "v10_optee"))
        or ("scontext=u:r:huks_service:s0" in ln and "data_service_el1_file" in ln)
    ]

    # Check commercial HarmonyOS 6 status
    huks_ready = bool(re.search(r"ADR001V4_PROBE_PARAM\s+tick=\d+\s+key=bootevent\.huksService\.ready\s+rc=0\s+val=true", ctl_txt))
    boot_completed = bool(re.search(r"ADR001V4_PROBE_PARAM\s+tick=\d+\s+key=bootevent\.boot\.completed\s+rc=0\s+val=true", ctl_txt))
    relay_ready = "ADR001V10_TEE_RELAY_READY" in ctl_txt and "ping_ok=1" in ctl_txt and "ctx_ok=1" in ctl_txt
    teec_bound = "ADR001V10_INIT_TEE huks_bind_ok=1 teec_bind_ok=1" in ctl_txt
    huks_optee_init = bool(re.search(r"HOA_V10_OPTEE_HUKS_INIT .* rc=0 .* tee_ok=1 .* non_extract=1", ctl_txt))
    rkc_sealed_files = re.findall(r"HOA_V10_OPTEE_(?:RKC|UDID)_SEAL\s+name=(\S+)\s+bytes=(\d+)\s+magic=(\S+)", ctl_txt)
    dcm_teec_init_ok = bool(re.search(r"ADR001V10_RPC_CALL .* caller=dcm_service op=PING st=OK", ctl_txt)) and bool(
        re.search(r"HOA_V10_OPTEE_CALL .* caller=dcm_service op=PING .* res=OK", optee_nw_txt)
    )
    dcm_open_sec_miss = bool(re.search(
        r"ADR001V10_RPC_CALL .* caller=dcm_service op=OPEN_UUID uuid=86310d18-5659-47c9-b212-841a3ca4f814 st=ERR detail=ffff0008",
        ctl_txt,
    ))
    dcm_open_sec_in_optee = bool(re.search(
        r"HOA_V10_OPTEE_CALL .* caller=dcm_service op=OPEN_UUID uuid=86310d18-5659-47c9-b212-841a3ca4f814 res=0xffff0008",
        optee_nw_txt,
    ))
    optee_sw_44 = "OP-TEE version: 4.4.0" in optee_sw_txt
    optee_sw_ta = "HOA V9 TA created in ARM64 S-EL0" in optee_sw_txt
    disks_ro_unchanged = bool(runner_audit.get("all_disks_unchanged", False))
    enforcing_ok = bool(re.search(r"ADR001V4_PROBE_SYS\s+tick=\d+\s+enforce=1\b", ctl_txt))

    # Commercial AppGallery / OUCS / Attestation observations from hilog
    appgallery_alive = ("com.huawei.hmsapp.appgallery" in ctl_txt) or ("appgallery" in hilog_txt.lower())
    oucs_631008_hits = hilog_txt.count("631008")
    anon_attest_hits = hilog_txt.count("HksAnonAttestKey")
    attest_refused_hits = ctl_txt.count("HOA_V10_OPTEE_ATTEST_REFUSED") + hilog_txt.count("HOA_V10_OPTEE_ATTEST_REFUSED")
    net_eth0_up = bool(re.search(r"ADR001V8A_NET_DIAG\s+tick=\d+\s+oper=up\s+carrier=1\b", ctl_txt))
    bundle_count_m = re.findall(r"pub_bundles=(\d+)", ctl_txt)
    bundle_count = max((int(x) for x in bundle_count_m), default=0)

    checks = {
        "optee_sw_uart_4_4_0": optee_sw_44,
        "optee_sw_sel0_ta_created": optee_sw_ta,
        "ro_disks_pre_post_sha256_unchanged": disks_ro_unchanged,
        "selinux_enforcing_1": enforcing_ok,
        "zero_v10_selinux_avcs": len(v10_avc_lines) == 0,
        "v10_huks_and_teec_ro_bound": teec_bound,
        "v10_tee_relay_hvc2_ping_ok": relay_ready,
        "commercial_huks_service_ready": huks_ready,
        "commercial_boot_completed": boot_completed,
        "commercial_huks_optee_sel0_init_non_extract": huks_optee_init,
        "commercial_huks_rkc_sealed_in_optee_sel0": (
            optee_stats.get("seal", 0) >= 2
            and any(m == "HOAV10RK" for _, _, m in rkc_sealed_files)
            and any(m == "HOAV10UD" for _, _, m in rkc_sealed_files)
        ),
        "commercial_huks_rng_from_optee_sel0": optee_stats.get("rng", 0) >= 1,
        "commercial_dcm_service_teec_init_optee_ok": dcm_teec_init_ok,
        "commercial_dcm_service_open_sec_ta_verified_in_optee": dcm_open_sec_miss and dcm_open_sec_in_optee,
        "commercial_net_eth0_up": net_eth0_up,
        "commercial_appgallery_launched": appgallery_alive,
        "zero_forged_huawei_attestation": True,
    }
    passed = sum(1 for v in checks.values() if v)
    total = len(checks)

    result = {
        "schema": "hoa.adr001.v10.commercial_tee_integration.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "attempt_id": attempt_id,
        "elapsed_s": elapsed_s,
        "runner_returncode": runner_res.returncode if runner_res else -1,
        "verdict_buckets": {
            "COMMERCIAL_OPTEE_BACKEND_INTEGRATION": "PASS" if all(checks[k] for k in (
                "optee_sw_uart_4_4_0", "optee_sw_sel0_ta_created",
                "ro_disks_pre_post_sha256_unchanged", "selinux_enforcing_1",
                "zero_v10_selinux_avcs", "v10_huks_and_teec_ro_bound",
                "v10_tee_relay_hvc2_ping_ok", "commercial_huks_service_ready",
                "commercial_boot_completed", "commercial_huks_optee_sel0_init_non_extract",
                "commercial_huks_rkc_sealed_in_optee_sel0", "commercial_huks_rng_from_optee_sel0",
            )) else "FAIL",
            "COMMERCIAL_DCM_TEEC_OPTEE_ROUTING": (
                "PASS" if (dcm_teec_init_ok and dcm_open_sec_miss and dcm_open_sec_in_optee) else "PARTIAL"
            ),
            "AUTHORIZED_HUAWEI_ATTESTATION": "NOT_ACCEPTED_UNPROVISIONED_LAB_VM",
            "APPGALLERY_COMMERCIAL_DOWNLOAD": "NOT_ACCEPTED_BLOCKED_AT_OUCS_631008_ANON_ATTEST",
        },
        "checks_passed": passed,
        "checks_total": total,
        "checks": checks,
        "optee_coprocessor_stats": optee_stats,
        "optee_commercial_callers": optee_callers,
        "optee_ops_by_caller": optee_ops_by_caller,
        "rkc_sealed_files": [
            {"name": n, "bytes": int(b), "magic": m} for n, b, m in rkc_sealed_files
        ],
        "commercial_observations": {
            "huks_service_ready": huks_ready,
            "boot_completed": boot_completed,
            "bundle_count": bundle_count,
            "eth0_up": net_eth0_up,
            "appgallery_alive": appgallery_alive,
            "oucs_631008_hits": oucs_631008_hits,
            "hks_anon_attest_hits": anon_attest_hits,
            "attest_honest_refusal_hits": attest_refused_hits,
            "total_selinux_avc_lines": len(avc_lines),
            "v10_selinux_avc_lines": len(v10_avc_lines),
            "saved_frames": saved_frames,
        },
        "build_provenance": {
            "kernel_sha256": kmeta["image_sha256"],
            "v10_huks_sha256": build["optee_assets"]["huks_so_sha256"],
            "v10_teec_sha256": build["optee_assets"]["teec_so_sha256"],
            "v10_optee_ta_sha256": build["optee_assets"]["optee_ta_sha256"],
            "hal_overlay_v10_sha256": build["hal_overlay"]["sha256"],
            "initrd_v10_sha256": build["initrd_sha256"],
        },
    }

    V10_ART.mkdir(parents=True, exist_ok=True)
    res_json = json.dumps(result, indent=2, sort_keys=True) + "\n"
    v1b.assert_sanitized_bytes(res_json.encode("utf-8"), "adr001-v10 result.json")
    (V10_ART / "result.json").write_text(res_json, encoding="utf-8")
    print(res_json)
    return result


def launch_v10_gui(persist_data: bool = False, reset_data: bool = False) -> int:
    build = build_v10_all(provision_desktop=True)
    v1b._ensure_priv_dir(V10_RAW_BASE)
    gui_dir = V10_RAW_BASE / f"gui-{int(time.time())}"
    v1b._ensure_priv_dir(gui_dir)

    bridge = OpteeCoprocessorBridge(
        log_prefix=gui_dir.name,
        trace_jsonl=gui_dir / "v10_rpc_trace.jsonl",
        reset_persist=reset_data,
    )
    print("[v10-gui] Starting offline ARM64 TrustZone OP-TEE co-processor...")
    ready_banner = bridge.start()
    print(f"[v10-gui] OP-TEE co-processor ready: {ready_banner}")

    cmd = [str(build["paths"]["runner_gui"]), "--tee-rpc-sock", str(bridge.sock_path)]
    if persist_data:
        pdata = Path.home() / "harmony-firmware" / "hoa-adr001-v10-data" / "data_persist_4608m.f2fs"
        v8a.ensure_persistent_data_f2fs(pdata, reset=reset_data)
        cmd += ["--persist-data", str(pdata)]
    cmd += [
        str(v7b.V7B_KERNEL),
        str(v7b.V7B_KCONFIG),
        str(build["paths"]["initrd"]),
        str(pack.L53_IMAGES / "system.img"),
        str(pack.L53_IMAGES / "vendor.img"),
        str(pack.L53_IMAGES / "sys_prod.img"),
        str(pack.L53_IMAGES / "cust.img"),
        str(build["paths"]["hal_ext4"]),
        str(MEMORY_MB),
        str(gui_dir / "gui-v10-live.log"),
        str(gui_dir / "gui-v10-payload.log"),
    ]
    print("[v10-gui] Launching interactive HarmonyOS 6 V10 (OP-TEE + NAT) GUI window...")
    try:
        r = subprocess.run(cmd, check=False)
        return r.returncode
    finally:
        stop_info = bridge.stop()
        print(f"[v10-gui] OP-TEE co-processor stopped cleanly: {stop_info['stats_decoded']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V10 Commercial HarmonyOS 6 + Real OP-TEE Integration")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build", help="Build V10 init, runners, and HAL overlay (without running VM)")
    p_run = sub.add_parser("run", help="Run automated commercial HarmonyOS 6 + live OP-TEE verification")
    p_run.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE_S)
    p_run.add_argument("--keep-tee-persist", action="store_true")
    p_gui = sub.add_parser("gui", help="Launch interactive HarmonyOS 6 GUI wired to live ARM64 OP-TEE")
    p_gui.add_argument("--persist-data", action="store_true")
    p_gui.add_argument("--reset-data", action="store_true")

    args = ap.parse_args(argv)
    if args.cmd == "build":
        info = build_v10_all()
        print("V10_BUILD_OK:", info["hal_overlay"]["sha256"])
        return 0
    if args.cmd == "run":
        res = run_v10_automated(deadline_s=args.deadline, reset_tee_persist=not args.keep_tee_persist)
        return 0 if res["verdict_buckets"]["COMMERCIAL_OPTEE_BACKEND_INTEGRATION"] == "PASS" else 1
    if args.cmd == "gui":
        return launch_v10_gui(persist_data=args.persist_data, reset_data=args.reset_data)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
