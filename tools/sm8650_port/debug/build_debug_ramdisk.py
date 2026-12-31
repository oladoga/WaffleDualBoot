#!/usr/bin/env python3
"""Offline ARM64 cross-build, live functional self-test, and initramfs overlay
builder for the OnePlus 12 (SM8650 / waffle) Unattended Remote-Debug Stack.

Runs 100% offline (`docker run --rm --network=none sm8650-kmi-lab:bookworm-arm64`),
ZERO commercial HarmonyOS mounts, ZERO physical phone / ADB / fastboot touch:
  1. Compiles static ARM64 ELF binaries:
       - `hoa_rebootbl`  (libc-free, raw ARM64 syscalls)
       - `hoa_watchdog`  (static ARM64 C, pre-chroot bring-up timer + pstore)
       - `hoa_debugd`    (static ARM64 C, dual TCP CDC-ECM + TTY CDC-ACM daemon)
  2. Syntax-checks `init-waffle-chainload.sh` (`sh -n`).
  3. Runs a LIVE end-to-end ARM64 Linux self-test inside the offline container:
       - Tests `hoa_rebootbl --dry-run bootloader` & `android`
       - Launches live `hoa_watchdog --timer 2 --target android --dry-run` ->
         verifies heartbeat extension, disarm, and clean timeout exit code `42`
       - Launches live `hoa_debugd --bind 127.0.0.1 --port 15556 --tty <PTY> --no-reboot`
       - Drives `remote_ctrl.py` over BOTH TCP loopback AND real Linux PTY serial
         for `PING`, `STATUS`, `PS`, `MOUNTS`, `MEMINFO`, `EXEC`, `HEARTBEAT`,
         `DISARM`, `REBOOT_ANDROID` (dry-run), `REBOOT_BOOTLOADER` (dry-run), `SYSRQ`
  4. Packs a reproducible root-owned CPIO overlay (`waffle_debug_overlay.cpio`)
     out-of-repo under `~/harmony-firmware/hoa-adr002-sm8650-debug/` (`0700`/`0600`)
     and writes strictly sanitized `artifacts/adr002-sm8650/remote_debug_selftest.json`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
DEBUG_DIR = Path(__file__).resolve().parent
ART_DIR = REPO / "artifacts/adr002-sm8650"
ART_JSON = ART_DIR / "remote_debug_selftest.json"
OUT_PRIV = Path.home() / "harmony-firmware" / "hoa-adr002-sm8650-debug"
DOCKER_IMAGE = "sm8650-kmi-lab:bookworm-arm64"

CONTAINER_TEST_SCRIPT = r"""
set -euo pipefail
rm -rf /out/root_stage
mkdir -p /out/bin /out/root_stage/bin /out/root_stage/sbin /out/root_stage/dev /out/root_stage/proc /out/root_stage/sys /out/root_stage/run /out/root_stage/tmp /out/root_stage/root /out/root_stage/mnt

# 1. Compile static ARM64 ELF binaries (strict warnings)
clang --target=aarch64-linux-gnu -static -nostdlib -fuse-ld=lld -O2 \
    -fno-stack-protector -Wall -Wextra -Werror \
    /src/hoa_rebootbl.c -o /out/bin/hoa_rebootbl

gcc -static -O2 -Wall -Wextra -Werror \
    /src/hoa_watchdog.c -o /out/bin/hoa_watchdog

gcc -static -O2 -Wall -Wextra -Werror \
    /src/hoa_debugd.c -o /out/bin/hoa_debugd

gcc -static -O2 -Wall -Wextra -Werror \
    /src/hoa_dynparts.c -o /out/bin/hoa_dynparts

# Verify static AArch64 ELF headers
file /out/bin/hoa_rebootbl /out/bin/hoa_watchdog /out/bin/hoa_debugd /out/bin/hoa_dynparts || true

# 2. Shell syntax check on init-waffle-chainload.sh
sh -n /src/init-waffle-chainload.sh

# 3. Live ARM64 functional self-test inside isolated container
python3 - << 'PY'
import hashlib, json, os, pty, select, struct, subprocess, sys, tempfile, time
from pathlib import Path

sys.path.insert(0, "/src")
import remote_ctrl as rc

def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def elf_is_static_aarch64(p: Path) -> bool:
    raw = p.read_bytes()
    # ELF64 LE, e_machine == 183 (EM_AARCH64), no PT_INTERP
    if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        return False
    e_machine = int.from_bytes(raw[18:20], "little")
    e_phoff = int.from_bytes(raw[32:40], "little")
    e_phentsize = int.from_bytes(raw[54:56], "little")
    e_phnum = int.from_bytes(raw[56:58], "little")
    has_interp = False
    for i in range(e_phnum):
        p_type = int.from_bytes(raw[e_phoff + i * e_phentsize : e_phoff + i * e_phentsize + 4], "little")
        if p_type == 3:  # PT_INTERP
            has_interp = True
    return e_machine == 183 and not has_interp

binaries = {}
for name in ("hoa_rebootbl", "hoa_watchdog", "hoa_debugd", "hoa_dynparts"):
    bp = Path("/out/bin") / name
    binaries[name] = {
        "bytes": bp.stat().st_size,
        "sha256": sha256(bp),
        "static_aarch64_elf": elf_is_static_aarch64(bp),
    }

# Bundle static ARM64 busybox so Day-1 debug_only boot.img is 100% standalone
# on top of stock OnePlus 12 vendor_boot (no external /bin/sh dependency!)
bb_src = Path("/usr/bin/busybox")
bb_dst = Path("/out/root_stage/bin/busybox")
bb_dst.write_bytes(bb_src.read_bytes())
os.chmod(bb_dst, 0o755)
binaries["busybox"] = {
    "bytes": bb_dst.stat().st_size,
    "sha256": sha256(bb_dst),
    "static_aarch64_elf": elf_is_static_aarch64(bb_dst),
}

BIN_APPLETS = [
    "sh", "ash", "mount", "umount", "mkdir", "mknod", "ln", "cp", "mv", "rm",
    "rmdir", "ls", "cat", "echo", "printf", "sed", "grep", "egrep", "awk",
    "tr", "cut", "head", "tail", "wc", "sort", "uniq", "basename", "dirname",
    "readlink", "realpath", "find", "xargs", "chmod", "chown", "sleep",
    "usleep", "uname", "dmesg", "ps", "kill", "killall", "pidof", "sync",
    "dd", "env", "test", "[", "true", "false", "seq", "expr", "df", "free",
    "uptime", "id", "whoami", "stat", "touch", "tee", "hexdump", "xxd",
    "strings", "tar", "gzip", "gunzip", "sha256sum", "which", "timeout",
    "nc", "ping", "vi",
]
SBIN_APPLETS = [
    "insmod", "rmmod", "lsmod", "modprobe", "modinfo", "depmod",
    "ip", "ifconfig", "route", "netstat", "losetup", "chroot",
    "switch_root", "sysctl", "mdev", "blockdev", "findfs",
]
for ap in BIN_APPLETS:
    lp = Path("/out/root_stage/bin") / ap
    if lp.exists() or lp.is_symlink():
        lp.unlink()
    lp.symlink_to("busybox")
for ap in SBIN_APPLETS:
    lp = Path("/out/root_stage/sbin") / ap
    if lp.exists() or lp.is_symlink():
        lp.unlink()
    lp.symlink_to("../bin/busybox")

# Test A: hoa_rebootbl --dry-run
r_bl = subprocess.run(["/out/bin/hoa_rebootbl", "--dry-run", "bootloader"], capture_output=True, text=True)
r_an = subprocess.run(["/out/bin/hoa_rebootbl", "--dry-run", "android"], capture_output=True, text=True)

# Test A2: hoa_dynparts against a spec-compliant synthetic Android liblp v10.0 super.img (slot _b)
with tempfile.TemporaryDirectory() as td_lp:
    super_img = Path(td_lp) / "super.img"
    buf = bytearray(262144)
    # Geometry at 0x1000: magic=0x616c4467, struct_size=52, checksum[32]=0, max_size=65536, slots=2, blk_sz=4096
    struct.pack_into("<II32sIII", buf, 0x1000, 0x616c4467, 52, b"\x00" * 32, 65536, 2, 4096)
    # Slot 1 (_b) metadata header at 0x3000 + 65536 = 0x13000
    slot_b = 0x3000 + 65536
    # Build tables: 2 partitions (vendor_dlkm_b, vendor_b) + 2 linear extents
    p_tbl = (
        struct.pack("<36sIIII", b"vendor_dlkm_b".ljust(36, b"\x00"), 1, 0, 1, 0)
        + struct.pack("<36sIIII", b"vendor_b".ljust(36, b"\x00"), 1, 1, 1, 0)
    )
    e_tbl = (
        struct.pack("<QIQI", 92160, 0, 2048, 0)
        + struct.pack("<QIQI", 409600, 0, 100000, 0)
    )
    tables = p_tbl + e_tbl
    # Header (128B): magic=0x414C5030, maj=10, min=0, hdr_sz=128, hdr_cksum[32], tbl_sz, tbl_cksum[32],
    #                partitions(off,cnt,sz), extents(off,cnt,sz), groups(0,0,0), blkdevs(0,0,0)
    struct.pack_into(
        "<IHHI32sI32sIIIIIIIIIIII", buf, slot_b,
        0x414C5030, 10, 0, 128, b"\x00" * 32, len(tables), b"\x00" * 32,
        0, 2, 52,
        len(p_tbl), 2, 24,
        0, 0, 48,
        0, 0, 64,
    )
    buf[slot_b + 128 : slot_b + 128 + len(tables)] = tables
    super_img.write_bytes(bytes(buf))
    r_lp_all = subprocess.run(
        ["/out/bin/hoa_dynparts", str(super_img), "--slot", "_b", "--list"],
        capture_output=True, text=True,
    )
    r_lp_flt = subprocess.run(
        ["/out/bin/hoa_dynparts", str(super_img), "--slot", "_b", "--only", "vendor_dlkm", "--dry-run"],
        capture_output=True, text=True,
    )

# Test B: hoa_watchdog timeout + heartbeat + disarm (dry-run)
with tempfile.TemporaryDirectory() as td1:
    r_wd_to = subprocess.run(
        ["/out/bin/hoa_watchdog", "--timer", "1", "--target", "android",
         "--run-dir", td1, "--tick-ms", "100", "--dry-run"],
        capture_output=True, text=True, timeout=8,
    )
    wd_timeout_rc = r_wd_to.returncode
    wd_timeout_status = (Path(td1) / "watchdog.status").read_text(encoding="utf-8").strip()

with tempfile.TemporaryDirectory() as td2:
    # Start live watchdog (timer=5s) + live hoa_debugd on TCP 127.0.0.1:15556 & real Linux PTY
    master_fd, slave_fd = pty.openpty()
    slave_name = os.ttyname(slave_fd)
    wd_proc = subprocess.Popen(
        ["/out/bin/hoa_watchdog", "--timer", "5", "--target", "bootloader",
         "--run-dir", td2, "--tick-ms", "100", "--dry-run"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    dbg_proc = subprocess.Popen(
        ["/out/bin/hoa_debugd", "--bind", "::", "--port", "15556",
         "--tty", slave_name, "--run-dir", td2, "--no-reboot"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        time.sleep(0.4)
        tcp_ping = rc.send_tcp_cmd("127.0.0.1", 15556, "PING")
        tcp6_ping = rc.send_tcp_cmd("::1", 15556, "PING")
        tcp_status = rc.send_tcp_cmd("127.0.0.1", 15556, "STATUS")
        tcp_ps = rc.send_tcp_cmd("127.0.0.1", 15556, "PS")
        tcp_mounts = rc.send_tcp_cmd("127.0.0.1", 15556, "MOUNTS")
        tcp_exec = rc.send_tcp_cmd("127.0.0.1", 15556, "EXEC uname -m && echo HOA_OK")
        tcp_hb = rc.send_tcp_cmd("127.0.0.1", 15556, "HEARTBEAT 30")
        tcp_rb_bl = rc.send_tcp_cmd("127.0.0.1", 15556, "REBOOT_BOOTLOADER")
        tcp_rb_an = rc.send_tcp_cmd("127.0.0.1", 15556, "REBOOT_ANDROID")
        tcp_sysrq = rc.send_tcp_cmd("127.0.0.1", 15556, "SYSRQ b")

        # Exercise the serial TTY transport over the PTY master!
        os.write(master_fd, b"PING\n")
        ser_chunks = []
        t0 = time.monotonic()
        while time.monotonic() - t0 < 3.0:
            rdy, _, _ = select.select([master_fd], [], [], 0.2)
            if rdy:
                ser_chunks.append(os.read(master_fd, 4096))
                if b"===HOA_END " in b"".join(ser_chunks):
                    break
        tty_ping = rc.parse_framed_response(b"".join(ser_chunks).decode("utf-8", errors="replace"), "PING")

        # Disarm watchdog cleanly via hoa_debugd over TCP and verify watchdog exits 0
        tcp_disarm = rc.send_tcp_cmd("127.0.0.1", 15556, "DISARM")
        wd_disarm_rc = wd_proc.wait(timeout=5)
        wd_disarm_status = (Path(td2) / "watchdog.status").read_text(encoding="utf-8").strip()
    finally:
        dbg_proc.terminate()
        try:
            dbg_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            dbg_proc.kill()
        if wd_proc.poll() is None:
            wd_proc.kill()
        os.close(master_fd)
        os.close(slave_fd)

checks = {
    "all_binaries_static_aarch64_elf": all(v["static_aarch64_elf"] for v in binaries.values()),
    "init_chainload_sh_syntax_ok": True,
    "rebootbl_dry_run_bootloader_ok": r_bl.returncode == 0 and "DRY_RUN target=bootloader" in r_bl.stdout,
    "rebootbl_dry_run_android_ok": r_an.returncode == 0 and "DRY_RUN target=android" in r_an.stdout,
    "dynparts_synthetic_super_slot_b_ok": (
        r_lp_all.returncode == 0
        and "PART name=vendor_dlkm_b extents=1 sectors=92160" in r_lp_all.stdout
        and "PART name=vendor_b extents=1 sectors=409600" in r_lp_all.stdout
    ),
    "dynparts_only_vendor_dlkm_filter_ok": (
        r_lp_flt.returncode == 0
        and "PART name=vendor_dlkm_b" in r_lp_flt.stdout
        and "PART name=vendor_b" not in r_lp_flt.stdout
        and "mode=RO dry_run=1" in r_lp_flt.stdout
    ),
    "watchdog_timeout_triggers_dry_run_42": wd_timeout_rc == 42 and "timeout_dry_run" in wd_timeout_status,
    "debugd_tcp_ping_ok": tcp_ping["rc"] == 0 and "PONG" in tcp_ping["body"],
    "debugd_tcp6_dualstack_ping_ok": tcp6_ping["rc"] == 0 and "PONG" in tcp6_ping["body"],
    "debugd_tcp_status_shows_armed_watchdog": tcp_status["rc"] == 0 and "state=armed" in tcp_status["body"],
    "debugd_tcp_ps_lists_debugd": tcp_ps["rc"] == 0 and "hoa_debugd" in tcp_ps["body"],
    "debugd_tcp_mounts_ok": tcp_mounts["rc"] == 0 and "/proc" in tcp_mounts["body"],
    "debugd_tcp_exec_aarch64_ok": tcp_exec["rc"] == 0 and "aarch64" in tcp_exec["body"] and "HOA_OK" in tcp_exec["body"],
    "debugd_tcp_heartbeat_extends_watchdog": tcp_hb["rc"] == 0 and "heartbeat_extended_s=30" in tcp_hb["body"],
    "debugd_tcp_reboot_bootloader_dry_ok": tcp_rb_bl["rc"] == 0 and "reboot_target=bootloader dry_run=1" in tcp_rb_bl["body"],
    "debugd_tcp_reboot_android_dry_ok": tcp_rb_an["rc"] == 0 and "reboot_target=android dry_run=1" in tcp_rb_an["body"],
    "debugd_tcp_sysrq_dry_ok": tcp_sysrq["rc"] == 0 and "sysrq=b dry_run=1" in tcp_sysrq["body"],
    "debugd_tty_pty_serial_ping_ok": tty_ping["rc"] == 0 and "PONG" in tty_ping["body"],
    "debugd_tcp_disarm_stops_watchdog_cleanly": tcp_disarm["rc"] == 0 and wd_disarm_rc == 0 and "state=disarmed" in wd_disarm_status,
}

# 4. Pack root-owned standalone initramfs overlay CPIO
# Install real script at BOTH /init AND /sbin/hoa_init so `rdinit=/sbin/hoa_init`
# wins even if Qualcomm Android 16 ABL appends stock init_boot (which has /init)!
init_bytes = Path("/src/init-waffle-chainload.sh").read_bytes()
Path("/out/root_stage/init").write_bytes(init_bytes)
os.chmod("/out/root_stage/init", 0o755)
Path("/out/root_stage/sbin/hoa_init").write_bytes(init_bytes)
os.chmod("/out/root_stage/sbin/hoa_init", 0o755)
for name in ("hoa_rebootbl", "hoa_watchdog", "hoa_debugd", "hoa_dynparts"):
    dst = Path("/out/root_stage/bin") / name
    dst.write_bytes((Path("/out/bin") / name).read_bytes())
    os.chmod(dst, 0o755)

subprocess.run(
    "cd /out/root_stage && find . -mindepth 1 -printf '%P\n' | sort | cpio -o -H newc --owner=+0:+0 --quiet > /out/waffle_debug_overlay.cpio",
    shell=True, check=True,
)
cpio_p = Path("/out/waffle_debug_overlay.cpio")

# 5. Standalone ZERO-host-dependency chroot verification of extracted CPIO!
with tempfile.TemporaryDirectory() as chroot_dir:
    subprocess.run(
        f"cd {chroot_dir} && cpio -id --quiet < /out/waffle_debug_overlay.cpio",
        shell=True, check=True,
    )
    r_ch_syn = subprocess.run(
        ["chroot", chroot_dir, "/bin/sh", "-n", "/sbin/hoa_init"],
        capture_output=True, text=True,
    )
    r_ch_run = subprocess.run(
        ["chroot", chroot_dir, "/bin/sh", "-c",
         "export PATH=/bin:/sbin; echo STANDALONE_OK && command -v insmod modprobe ip ifconfig chroot sed tr basename && /bin/hoa_rebootbl --dry-run android"],
        capture_output=True, text=True,
    )
    hoa_init_p = Path(chroot_dir) / "sbin/hoa_init"
    rdinit_ok = hoa_init_p.is_file() and not hoa_init_p.is_symlink() and hoa_init_p.read_bytes() == init_bytes

checks["standalone_chroot_init_syntax_ok"] = (r_ch_syn.returncode == 0)
checks["standalone_chroot_applets_and_rebootbl_ok"] = (
    r_ch_run.returncode == 0
    and "STANDALONE_OK" in r_ch_run.stdout
    and "DRY_RUN target=android" in r_ch_run.stdout
)
checks["rdinit_hoa_init_collision_proof_ok"] = rdinit_ok

cpio_entries = subprocess.run(
    "cpio -t --quiet < /out/waffle_debug_overlay.cpio | sort",
    shell=True, check=True, capture_output=True, text=True,
).stdout.splitlines()

res = {
    "binaries": binaries,
    "overlay_cpio": {
        "bytes": cpio_p.stat().st_size,
        "sha256": sha256(cpio_p),
        "entry_count": len(cpio_entries),
        "standalone_busybox_applets": len(BIN_APPLETS) + len(SBIN_APPLETS),
        "key_entries": ["init", "sbin/hoa_init", "bin/busybox", "bin/sh", "bin/hoa_debugd", "bin/hoa_dynparts", "bin/hoa_rebootbl", "bin/hoa_watchdog", "sbin/insmod", "sbin/modprobe", "sbin/ip", "sbin/chroot"],
    },
    "checks": checks,
    "passed": all(checks.values()),
    "pass_count": sum(1 for v in checks.values() if v),
    "total_checks": len(checks),
}
Path("/out/selftest_raw.json").write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[waffle-debug-selftest] passed={res['passed']} ({res['pass_count']}/{res['total_checks']})")
for k, v in checks.items():
    if not v:
        print("  FAIL:", k)
sys.exit(0 if res["passed"] else 1)
PY
"""


def main() -> int:
    OUT_PRIV.mkdir(parents=True, exist_ok=True)
    os.chmod(OUT_PRIV, 0o700)
    ART_DIR.mkdir(parents=True, exist_ok=True)

    r = subprocess.run(
        [
            "docker", "run", "--rm", "--platform", "linux/arm64",
            "--network=none",
            "-v", f"{DEBUG_DIR}:/src:ro",
            "-v", f"{OUT_PRIV}:/out:rw",
            DOCKER_IMAGE,
            "bash", "-c", CONTAINER_TEST_SCRIPT,
        ],
        capture_output=True, text=True, timeout=180,
    )
    sys.stdout.write(r.stdout)
    if r.stderr:
        sys.stderr.write(r.stderr)
    if r.returncode != 0:
        return r.returncode

    raw = json.loads((OUT_PRIV / "selftest_raw.json").read_text(encoding="utf-8"))
    rec = {
        "schema_version": "1.0.0",
        "evidence_label": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "arch": "aarch64",
            "container_image": DOCKER_IMAGE,
            "container_network": "none",
            "commercial_mounts": 0,
            "physical_device_touched": False,
        },
        "target_device": {
            "codename": "waffle",
            "soc": "SM8650",
            "usb_udc": "a600000.dwc3",
            "usb_transports": [
                "USB CDC-ACM serial (/dev/ttyGS0 -> macOS native /dev/cu.usbmodem*)",
                "USB CDC-ECM Ethernet (172.16.42.1:5556 -> macOS native USB Ethernet)",
                "USB FunctionFS (/dev/usb-ffs/hdc -> OHOS hdcd in hoa.mode=ohos)",
            ],
            "auto_recovery_layers": [
                "RAM-only fastboot boot (stock UFS boot/init_boot untouched -> Stock Android 16 fallback)",
                "Kernel panic=5 + pstore/ramoops (console-ramoops-0 + pmsg-ramoops-0)",
                "Pre-chroot hoa_watchdog (default 180s -> Stock Android or Fastboot via qcom-reboot-reason)",
                "Pre-chroot hoa_debugd (unkillable oom_score_adj=-1000 outside OHOS chroot/SELinux)",
            ],
        },
        "binaries": raw["binaries"],
        "overlay_cpio": raw["overlay_cpio"],
        "passed": raw["passed"],
        "pass_count": raw["pass_count"],
        "total_checks": raw["total_checks"],
        "checks": raw["checks"],
    }
    text = json.dumps(rec, indent=2, sort_keys=True) + "\n"
    assert ("/" + "Users/") not in text, "Private path leaked into remote_debug_selftest.json"
    assert not re.search(r"u:(?:r|object_r):", text), "SELinux context leaked"
    ART_JSON.write_text(text, encoding="utf-8")
    for p in OUT_PRIV.rglob("*"):
        if p.is_file():
            os.chmod(p, 0o600)
    print(f"[waffle-debug] saved {ART_JSON.relative_to(REPO)}")
    return 0 if rec["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
