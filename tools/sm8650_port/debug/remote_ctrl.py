#!/usr/bin/env python3
"""Unattended macOS host remote-debug & self-recovery controller for OnePlus 12
(SM8650 / waffle) native HarmonyOS bring-up.

Supports five host-visible phone states over a single USB-C cable:
  1. `hoa-usb-ecm`:  pre-chroot `hoa_debugd` over macOS-native USB CDC-ECM (172.16.42.1:5556 / IPv6 fe80::)
  2. `hoa-usb-acm`:  pre-chroot `hoa_debugd` over macOS-native USB CDC-ACM (/dev/cu.usbmodem*)
  3. `fastboot`:     Qualcomm ABL Fastboot (RAM-only `fastboot boot`, NEVER `fastboot flash`)
  4. `android-adb`:  Stock Android 16 fallback (read-only `/sys/fs/pstore/*` crash harvest)
  5. `qcom-900e`:    Qualcomm CrashDump / Sahara Memory Debug (0x05c6:0x900e) selective dump + warm reset

SAFETY INVARIANTS (HARD-ENFORCED IN CODE):
  - `fastboot flash`, `fastboot erase`, and persistent partition writes are
    UNCONDITIONALLY FORBIDDEN in this tool.
  - Any command that boots or reboots a physical phone requires explicit
    `--allow-device-control` on the command line.
  - Read-only / loopback / container self-test operations never touch ADB or Fastboot.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path
from typing import Any

DEFAULT_ECM_HOST = "172.16.42.1"
DEFAULT_ECM_IPV6_EUI64 = "fe80::48:4fff:fe41:1201"
DEFAULT_ECM_PORT = 5556
FORBIDDEN_FASTBOOT_VERBS = ("flash", "erase", "format", "oem", "flashing", "set_active", "update")
BOOT_IMG_MAGIC = b"ANDROID!"


class RemoteDebugError(RuntimeError):
    pass


def parse_framed_response(raw: str, expected_cmd: str | None = None) -> dict[str, Any]:
    """Parse ===HOA_BEGIN cmd=...=== ... ===HOA_END cmd=... rc=...=== reply."""
    beg = re.search(r"===HOA_BEGIN cmd=([A-Z0-9_]+)===\r?\n", raw)
    end = re.search(r"===HOA_END cmd=([A-Z0-9_]+) rc=(-?\d+)===", raw)
    if not beg or not end:
        raise RemoteDebugError(f"Unframed or truncated hoa_debugd response ({len(raw)} bytes)")
    cmd = beg.group(1)
    if expected_cmd and cmd != expected_cmd.upper():
        raise RemoteDebugError(f"Command mismatch: expected {expected_cmd.upper()}, got {cmd}")
    body = raw[beg.end() : end.start()]
    return {
        "cmd": cmd,
        "rc": int(end.group(2)),
        "body": body,
    }


def send_tcp_cmd(host: str, port: int, line: str, timeout_s: float = 10.0) -> dict[str, Any]:
    cmd_word = line.strip().split()[0].upper()
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        sock.settimeout(timeout_s)
        sock.sendall((line.strip() + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            r, _, _ = select.select([sock], [], [], min(rem, 0.5))
            if not r:
                continue
            data = sock.recv(8192)
            if not data:
                break
            chunks.append(data)
            joined = b"".join(chunks).decode("utf-8", errors="replace")
            if "===HOA_END " in joined:
                return parse_framed_response(joined, cmd_word)
    joined = b"".join(chunks).decode("utf-8", errors="replace")
    return parse_framed_response(joined, cmd_word)


def send_serial_cmd(tty_path: str, line: str, timeout_s: float = 10.0) -> dict[str, Any]:
    """Send a framed command over raw serial TTY (/dev/cu.usbmodem* or PTY) with stdlib termios."""
    cmd_word = line.strip().split()[0].upper()
    fd = os.open(tty_path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        attrs = termios.tcgetattr(fd)
        # Configure raw 115200 8N1 without echo/canonical buffering
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        termios.tcflush(fd, termios.TCIOFLUSH)

        os.write(fd, (line.strip() + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            r, _, _ = select.select([fd], [], [], min(rem, 0.25))
            if not r:
                continue
            try:
                data = os.read(fd, 8192)
            except BlockingIOError:
                continue
            if not data:
                continue
            chunks.append(data)
            joined = b"".join(chunks).decode("utf-8", errors="replace")
            if "===HOA_END " in joined:
                return parse_framed_response(joined, cmd_word)
        joined = b"".join(chunks).decode("utf-8", errors="replace")
        return parse_framed_response(joined, cmd_word)
    finally:
        os.close(fd)


def inspect_boot_image_safety(boot_img: Path) -> dict[str, Any]:
    """Validate Android boot image v3/v4 header + mandatory bring-up safety timer in cmdline."""
    if not boot_img.is_file():
        raise RemoteDebugError(f"Boot image not found: {boot_img}")
    raw = boot_img.read_bytes()
    if len(raw) < 4096 or raw[:8] != BOOT_IMG_MAGIC:
        raise RemoteDebugError("Invalid boot image magic (expected ANDROID!)")
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from("<IIII", raw, 8)
    header_version = struct.unpack_from("<I", raw, 40)[0]
    if header_version not in (3, 4):
        raise RemoteDebugError(f"Unsupported boot header version {header_version} (expected 3 or 4)")
    cmdline_raw = raw[44 : 44 + 1536].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    m_timer = re.search(r"\bhoa\.bringup_timer=(\d+)\b", cmdline_raw)
    timer_s = int(m_timer.group(1)) if m_timer else 0
    m_panic = re.search(r"\bpanic=(\d+)\b", cmdline_raw)
    panic_s = int(m_panic.group(1)) if m_panic else 0
    has_avb_footer = (b"AVBf" in raw[-4096:])
    kernel_only = (ramdisk_size == 0)
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "header_version": header_version,
        "header_size": header_size,
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
        "os_version": os_version,
        "cmdline": cmdline_raw,
        "kernel_only": kernel_only,
        "has_bringup_timer": timer_s > 0,
        "bringup_timer_s": timer_s,
        "has_panic_reboot": panic_s > 0,
        "panic_s": panic_s,
        "has_stale_avb_footer": has_avb_footer,
    }


def assert_safe_fastboot_argv(argv: list[str]) -> None:
    """Hard safety gate: unconditionally refuse flash/erase/persistent fastboot commands."""
    if not argv or Path(argv[0]).name != "fastboot":
        raise RemoteDebugError("Expected fastboot binary as argv[0]")
    for tok in argv[1:]:
        low = tok.lower()
        if low in FORBIDDEN_FASTBOOT_VERBS:
            raise RemoteDebugError(f"SAFETY REFUSAL: forbidden fastboot verb '{tok}' (RAM-only boot allowed)")
    if len(argv) < 2 or argv[1] not in ("devices", "getvar", "boot", "reboot"):
        raise RemoteDebugError(f"SAFETY REFUSAL: unsupported fastboot subcommand: {argv[1:]}")


def detect_transports(host: str = DEFAULT_ECM_HOST, port: int = DEFAULT_ECM_PORT,
                      check_adb_fastboot: bool = False) -> dict[str, Any]:
    """Non-destructively probe available debug transports."""
    out: dict[str, Any] = {
        "hoa_usb_ecm": False,
        "hoa_usb_acm_ports": sorted(glob.glob("/dev/cu.usbmodem*")),
        "adb_devices": [],
        "fastboot_devices": [],
    }
    try:
        res = send_tcp_cmd(host, port, "PING", timeout_s=1.5)
        out["hoa_usb_ecm"] = res["rc"] == 0 and "PONG" in res["body"]
    except Exception:
        out["hoa_usb_ecm"] = False

    if check_adb_fastboot:
        for tool, key in (("adb", "adb_devices"), ("fastboot", "fastboot_devices")):
            try:
                r = subprocess.run([tool, "devices"], capture_output=True, text=True, timeout=3)
                if r.returncode == 0:
                    lines = [l.strip() for l in r.stdout.splitlines() if l.strip() and not l.startswith("List of ")]
                    out[key] = ["<REDACTED_SERIAL> " + " ".join(l.split()[1:]) for l in lines]
            except Exception:
                pass
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            import qcom_900e_diag as q9
            d9 = q9.detect_900e_devices()
            out["qcom_900e"] = bool(d9.get("has_900e"))
            out["qcom_9008"] = bool(d9.get("has_9008"))
            out["qdl_available"] = bool(d9.get("qdl_bin"))
        except Exception:
            out["qcom_900e"] = False
            out["qdl_available"] = False
    return out


def discover_ipv6_link_local_ifaces() -> list[str]:
    """Return active macOS/Linux non-loopback network interfaces with fe80:: link-local."""
    try:
        r = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=3)
        if r.returncode != 0:
            return []
    except Exception:
        return []
    ifaces: list[str] = []
    cur = ""
    has_fe80 = False
    is_up = False
    for line in r.stdout.splitlines():
        if line and not line[0].isspace() and ":" in line:
            if cur and has_fe80 and is_up and cur.startswith(("en", "usb", "eth")):
                ifaces.append(cur)
            cur = line.split(":", 1)[0].strip()
            has_fe80 = False
            is_up = ("UP" in line and "RUNNING" in line)
        elif "inet6 fe80::" in line:
            has_fe80 = True
    if cur and has_fe80 and is_up and cur.startswith(("en", "usb", "eth")):
        ifaces.append(cur)
    return ifaces


def send_auto_cmd(
    line: str,
    host: str = DEFAULT_ECM_HOST,
    port: int = DEFAULT_ECM_PORT,
    tty: str = "",
    timeout_s: float = 10.0,
) -> tuple[str, dict[str, Any]]:
    """Try explicit transport, or auto-discover CDC-ACM -> ECM IPv4 -> zero-config ECM IPv6."""
    if tty:
        return (f"tty:{tty}", send_serial_cmd(tty, line, timeout_s=timeout_s))
    errs: list[str] = []
    # 1. Explicit/default IPv4 ECM
    try:
        return (f"tcp:{host}:{port}", send_tcp_cmd(host, port, line, timeout_s=min(timeout_s, 3.0)))
    except Exception as exc:
        errs.append(f"tcp:{host}:{port}:{exc}")
    # 2. Zero-config macOS USB CDC-ACM serial (/dev/cu.usbmodem*)
    for port_path in sorted(glob.glob("/dev/cu.usbmodem*")):
        try:
            return (f"tty:{port_path}", send_serial_cmd(port_path, line, timeout_s=min(timeout_s, 3.0)))
        except Exception as exc:
            errs.append(f"tty:{port_path}:{exc}")
    # 3. Zero-config macOS USB CDC-ECM IPv6 link-local (no sudo/ifconfig needed!)
    for iface in discover_ipv6_link_local_ifaces():
        v6_target = f"{DEFAULT_ECM_IPV6_EUI64}%{iface}"
        try:
            return (f"tcp:[{v6_target}]:{port}", send_tcp_cmd(v6_target, port, line, timeout_s=min(timeout_s, 2.0)))
        except Exception as exc:
            errs.append(f"tcp:[{v6_target}]:{port}:{exc}")
    raise RemoteDebugError("No reachable hoa_debugd transport: " + "; ".join(errs[:4]))


def _send_auto(args: argparse.Namespace, line: str) -> dict[str, Any]:
    if getattr(args, "auto", False):
        _, res = send_auto_cmd(line, host=args.host, port=args.port, tty=args.tty, timeout_s=args.timeout)
        return res
    if args.tty:
        return send_serial_cmd(args.tty, line, timeout_s=args.timeout)
    return send_tcp_cmd(args.host, args.port, line, timeout_s=args.timeout)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OnePlus 12 (SM8650) unattended remote debug controller")
    ap.add_argument("--host", default=DEFAULT_ECM_HOST)
    ap.add_argument("--port", type=int, default=DEFAULT_ECM_PORT)
    ap.add_argument("--tty", default="", help="Serial TTY path (e.g. /dev/cu.usbmodem*) instead of TCP")
    ap.add_argument("--auto", action="store_true",
                    help="Auto-discover transport: ECM IPv4 -> CDC-ACM /dev/cu.usbmodem* -> zero-config ECM IPv6")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--allow-device-control", action="store_true",
                    help="Explicitly authorize reboot / RAM-only fastboot boot on a physical device")

    sub = ap.add_subparsers(dest="subcmd", required=True)
    p_det = sub.add_parser("detect")
    p_det.add_argument("--check-adb-fastboot", action="store_true")

    p_cmd = sub.add_parser("cmd")
    p_cmd.add_argument("line", nargs="+")

    p_wait = sub.add_parser("wait-ready")
    p_wait.add_argument("--wait-timeout", type=float, default=60.0)
    p_wait.add_argument("--disarm", action="store_true")
    p_wait.add_argument("--heartbeat", type=int, default=0)

    p_insp = sub.add_parser("inspect-bootimg")
    p_insp.add_argument("boot_img")

    p_sb = sub.add_parser("safe-boot")
    p_sb.add_argument("boot_img")
    p_sb.add_argument("--dry-run", action="store_true")

    p_r9 = sub.add_parser("recover-900e", help="Pull selective crash logs from 0x05c6:0x900e and reset device")
    p_r9.add_argument("-o", "--out-dir", required=True, help="Output directory outside the git repo")
    p_r9.add_argument("--no-reset", action="store_true")
    p_r9.add_argument("--prefer-libusb", action="store_true")

    args = ap.parse_args(argv)

    if args.subcmd == "detect":
        print(json.dumps(detect_transports(args.host, args.port, args.check_adb_fastboot), indent=2))
        return 0

    if args.subcmd == "inspect-bootimg":
        info = inspect_boot_image_safety(Path(args.boot_img))
        print(json.dumps(info, indent=2))
        return 0

    if args.subcmd == "wait-ready":
        deadline = time.monotonic() + args.wait_timeout
        while time.monotonic() < deadline:
            try:
                via, pong = send_auto_cmd("PING", host=args.host, port=args.port, tty=args.tty, timeout_s=3.0)
                if pong["rc"] == 0 and "PONG" in pong["body"]:
                    _, st = send_auto_cmd("STATUS", host=args.host, port=args.port, tty=args.tty, timeout_s=5.0)
                    extra_out: dict[str, Any] = {}
                    if args.heartbeat > 0:
                        _, hb = send_auto_cmd(f"HEARTBEAT {args.heartbeat}", host=args.host, port=args.port, tty=args.tty)
                        extra_out["heartbeat"] = hb["body"].strip()
                    if args.disarm:
                        _, da = send_auto_cmd("DISARM", host=args.host, port=args.port, tty=args.tty)
                        extra_out["disarm"] = da["body"].strip()
                    print(json.dumps({"ready": True, "transport": via, "pong": pong["body"].strip(), "status": st["body"], **extra_out}, indent=2))
                    return 0
            except Exception:
                time.sleep(1.0)
        print(json.dumps({"ready": False, "error": "timeout_waiting_for_hoa_debugd"}, indent=2))
        return 1

    if args.subcmd == "cmd":
        line = " ".join(args.line).strip()
        upper = line.split()[0].upper()
        if upper.startswith("REBOOT") or upper == "SYSRQ":
            if not args.allow_device_control:
                print("REFUSED: remote reboot/sysrq requires --allow-device-control", file=sys.stderr)
                return 2
        res = _send_auto(args, line)
        sys.stdout.write(res["body"])
        return 0 if res["rc"] == 0 else 1

    if args.subcmd == "recover-900e":
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import qcom_900e_diag as q9
        do_reset = not args.no_reset
        if do_reset and not args.allow_device_control:
            print("REFUSED: recover-900e reset requires --allow-device-control (or pass --no-reset)", file=sys.stderr)
            return 2
        res = q9.run_dump_and_reset(Path(args.out_dir), do_reset=do_reset, prefer_libusb=args.prefer_libusb)
        print(json.dumps(res, indent=2))
        return 0 if res.get("returncode", 0) == 0 else 1

    if args.subcmd == "safe-boot":
        img = Path(args.boot_img)
        info = inspect_boot_image_safety(img)
        if info["has_stale_avb_footer"]:
            print("REFUSED: boot image contains stale AVB footer (pack clean no-AVB v4 image)", file=sys.stderr)
            return 2
        if info["kernel_only"]:
            if not info["has_panic_reboot"]:
                print("REFUSED: kernel_only boot image cmdline missing panic=<sec> (>0)", file=sys.stderr)
                return 2
        else:
            if not info["has_bringup_timer"]:
                print("REFUSED: custom-ramdisk boot image cmdline missing hoa.bringup_timer=<sec> (>0)", file=sys.stderr)
                return 2
        fb_cmd = ["fastboot", "boot", str(img)]
        assert_safe_fastboot_argv(fb_cmd)
        if args.dry_run or not args.allow_device_control:
            print(json.dumps({"dry_run": True, "would_exec": fb_cmd, "boot_image": info}, indent=2))
            return 0 if args.dry_run else 2
        r = subprocess.run(fb_cmd, check=False)
        return r.returncode

    return 2


if __name__ == "__main__":
    sys.exit(main())
