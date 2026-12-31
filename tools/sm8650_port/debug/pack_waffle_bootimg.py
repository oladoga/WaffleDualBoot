#!/usr/bin/env python3
"""Stdlib-only Android Boot Image v4 RAM-only bring-up packer for OnePlus 12
(SM8650 / waffle / pineapple).

Produces a spec-compliant Android Boot Image v4 (`ANDROID!`, header_size=1584,
page_size=4096) carrying:
  - Our KMI-safe SM8650 GKI 6.1 `Image`
  - Our LZ4-legacy compressed ramdisk (optionally layering `waffle_debug_overlay.cpio`
    onto a donor ramdisk)
  - Hard-enforced unattended safety cmdline flags:
      `panic=5`, `hoa.bringup_timer=<N>` (>0), `hoa.watchdog_target=<android|bootloader>`,
      `hoa.mode=<debug_only|ohos>`, `ohos.boot.hardware=waffle`, `log_buf_len=4M`

Designed strictly for RAM-only `fastboot boot` testing (NEVER flashes persistent
`boot` / `init_boot` / `vendor_boot` partitions).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

BOOT_MAGIC = b"ANDROID!"
BOOT_V4_HEADER_SIZE = 1584
PAGE_SIZE = 4096
CMDLINE_MAX = 1536


def _align(n: int, page: int = PAGE_SIZE) -> int:
    return ((n + page - 1) // page) * page


def encode_os_version(os_ver: str, patch_level: str) -> int:
    """Encode Android os_version ('16.0.0') and patch_level ('2026-10') into uint32."""
    parts = [int(x) for x in os_ver.split(".")]
    while len(parts) < 3:
        parts.append(0)
    a, b, c = parts[0], parts[1], parts[2]
    y, m = [int(x) for x in patch_level.split("-")]
    ver_bits = ((a & 0x7F) << 14) | ((b & 0x7F) << 7) | (c & 0x7F)
    pl_bits = (((y - 2000) & 0x7F) << 4) | (m & 0x0F)
    return ((ver_bits << 11) | pl_bits) & 0xFFFFFFFF


def build_safe_cmdline(
    mode: str = "debug_only",
    bringup_timer: int = 180,
    watchdog_target: str = "android",
    extra: str = "",
) -> str:
    if mode not in ("kernel_only", "debug_only", "ohos"):
        raise ValueError(f"Unsupported hoa.mode={mode!r}")
    if mode == "kernel_only":
        # Step P2-2A ultra-safe mode: ramdisk_size=0, boots untouched stock Android 16
        # init_boot + vendor_boot + all 624 stock modules (no custom rdinit!).
        tokens = [
            "panic=5",
            "log_buf_len=4M",
        ]
        if extra.strip():
            tokens.append(extra.strip())
        cmd = " ".join(tokens)
        if len(cmd.encode("utf-8")) >= CMDLINE_MAX:
            raise ValueError("cmdline exceeds 1535 bytes")
        return cmd
    if bringup_timer < 30 or bringup_timer > 1800:
        raise ValueError(f"Unsafe hoa.bringup_timer={bringup_timer} (must be 30..1800s)")
    if watchdog_target not in ("android", "bootloader"):
        raise ValueError(f"Unsupported hoa.watchdog_target={watchdog_target!r}")
    tokens = [
        "rdinit=/sbin/hoa_init",
        "ohos.boot.hardware=waffle",
        f"hoa.mode={mode}",
        f"hoa.bringup_timer={bringup_timer}",
        f"hoa.watchdog_target={watchdog_target}",
        "panic=5",
        "log_buf_len=4M",
        "sysrq_always_enabled=1",
    ]
    if extra.strip():
        tokens.append(extra.strip())
    cmd = " ".join(tokens)
    if len(cmd.encode("utf-8")) >= CMDLINE_MAX:
        raise ValueError("cmdline exceeds 1535 bytes")
    return cmd


def compress_lz4_legacy(raw_cpio: bytes) -> bytes:
    """Compress raw CPIO using LZ4 legacy frame format (`lz4 -9 -l`, required by Linux kernel)."""
    r = subprocess.run(["lz4", "-9", "-l", "-c"], input=raw_cpio, capture_output=True, check=True)
    if not r.stdout.startswith(b"\x02\x21\x4c\x18"):
        raise RuntimeError("lz4 output missing legacy frame magic 0x184c2102")
    return r.stdout


def pack_boot_v4_bytes(
    kernel_bytes: bytes,
    ramdisk_bytes: bytes,
    cmdline: str,
    os_version_str: str = "14.0.0",
    patch_level_str: str = "2026-10",
) -> bytes:
    """Pack a clean no-AVB Android Boot Image v4 in memory with zero external dependencies."""
    if not kernel_bytes:
        raise ValueError("kernel_bytes must not be empty")
    if ramdisk_bytes:
        if not re.search(r"\bhoa\.bringup_timer=([1-9]\d*)\b", cmdline):
            raise ValueError("SAFETY REFUSAL: custom-ramdisk boot.img cmdline must contain hoa.bringup_timer=<positive_sec>")
    else:
        if not re.search(r"\bpanic=([1-9]\d*)\b", cmdline):
            raise ValueError("SAFETY REFUSAL: kernel_only boot.img cmdline must contain panic=<positive_sec>")
    cmd_b = cmdline.encode("utf-8")
    if len(cmd_b) >= CMDLINE_MAX:
        raise ValueError("cmdline too long for boot v4 header")

    os_ver_u32 = encode_os_version(os_version_str, patch_level_str)
    # boot_img_hdr_v4:
    #   magic[8], kernel_size(u32), ramdisk_size(u32), os_version(u32),
    #   header_size(u32), reserved[4](16B), header_version(u32),
    #   cmdline[1536], signature_size(u32)  => total 1584 bytes
    hdr = struct.pack(
        "<8sIIII4II1536sI",
        BOOT_MAGIC,
        len(kernel_bytes),
        len(ramdisk_bytes),
        os_ver_u32,
        BOOT_V4_HEADER_SIZE,
        0, 0, 0, 0,
        4,
        cmd_b.ljust(CMDLINE_MAX, b"\x00"),
        0,
    )
    assert len(hdr) == BOOT_V4_HEADER_SIZE
    hdr_padded = hdr.ljust(PAGE_SIZE, b"\x00")
    k_padded = kernel_bytes.ljust(_align(len(kernel_bytes)), b"\x00")
    r_padded = ramdisk_bytes.ljust(_align(len(ramdisk_bytes)), b"\x00") if ramdisk_bytes else b""
    return hdr_padded + k_padded + r_padded


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Pack RAM-only clean no-AVB v4 bring-up boot.img for OnePlus 12 (SM8650)")
    ap.add_argument("--kernel", required=True, help="Path to ARM64 kernel Image")
    ap.add_argument("--ramdisk-cpio", default="", help="Path to uncompressed CPIO ramdisk (omit for --mode kernel_only)")
    ap.add_argument("--output", required=True, help="Output boot.img path (out-of-repo)")
    ap.add_argument("--mode", default="debug_only", choices=("kernel_only", "debug_only", "ohos"))
    ap.add_argument("--timer", type=int, default=180, help="Auto-recovery bring-up watchdog timer (30..1800s)")
    ap.add_argument("--watchdog-target", default="android", choices=("android", "bootloader"))
    ap.add_argument("--extra-cmdline", default="")
    args = ap.parse_args(argv)

    cmdline = build_safe_cmdline(args.mode, args.timer, args.watchdog_target, args.extra_cmdline)
    k_bytes = Path(args.kernel).read_bytes()
    if args.mode == "kernel_only":
        if args.ramdisk_cpio:
            raise ValueError("--ramdisk-cpio must not be passed with --mode kernel_only")
        rd_lz4 = b""
    else:
        if not args.ramdisk_cpio:
            raise ValueError("--ramdisk-cpio is required for debug_only and ohos modes")
        rd_raw = Path(args.ramdisk_cpio).read_bytes()
        rd_lz4 = rd_raw if rd_raw.startswith(b"\x02\x21\x4c\x18") else compress_lz4_legacy(rd_raw)
    img = pack_boot_v4_bytes(k_bytes, rd_lz4, cmdline)

    out_p = Path(args.output)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_bytes(img)
    print(json.dumps({
        "output": str(out_p.name),
        "bytes": len(img),
        "sha256": hashlib.sha256(img).hexdigest(),
        "kernel_bytes": len(k_bytes),
        "ramdisk_lz4_bytes": len(rd_lz4),
        "cmdline": cmdline,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
