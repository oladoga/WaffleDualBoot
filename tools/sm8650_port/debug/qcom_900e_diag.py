#!/usr/bin/env python3
"""Qualcomm 0x05c6:0x900e (CrashDump / Sahara Memory Debug) diagnostic & reset tool.

Designed for unattended OnePlus 12 (SM8650 / waffle) bring-up on macOS/Linux:
  - Detects Qualcomm 0x05c6:0x900e (QUSB_BULK / Sahara Memory Debug) devices
    via macOS ioreg, official `qdl list`, and/or libusb-1.0.
  - Extracts small diagnostic RAM dump regions (KLOG / DMESG / PSTORE /
    MINIDUMP / OCIMEM / RST_STAT / PMIC_PON / load.cmm) without downloading
    multi-gigabyte full DDR images.
  - Parses extracted dumps for kernel panic lines, `[waffle-init]` breadcrumbs,
    and call traces.
  - Issues `SAHARA_RESET_CMD` (0x07) via `qdl ramdump` / `qdl reset` or direct
    libusb Sahara fallback to reboot out of 900E automatically without human
    key presses.

SAFETY INVARIANTS (HARD-ENFORCED IN CODE):
  - Flashing / writing / erasing via EDL/Firehose is UNCONDITIONALLY FORBIDDEN.
  - Only read-only ramdump extraction and Sahara reset are permitted.
  - Any command that resets a physical device requires `--allow-device-control`.
"""
from __future__ import annotations

import argparse
import ctypes
import fnmatch
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

QCOM_VID = 0x05C6
QCOM_PID_900E = 0x900E
QCOM_PID_9008 = 0x9008

# Qualcomm Sahara v2/v3 protocol constants (aligned with linux-msm/qdl src/sahara.c)
SAHARA_HELLO_CMD = 0x01
SAHARA_HELLO_RESP_CMD = 0x02
SAHARA_RESET_CMD = 0x07
SAHARA_RESET_RESP_CMD = 0x08
SAHARA_MEM_DEBUG_CMD = 0x09
SAHARA_MEM_READ_CMD = 0x0A
SAHARA_MEM_DEBUG64_CMD = 0x10
SAHARA_MEM_READ64_CMD = 0x11
SAHARA_RESET_STATE_CMD = 0x13

SAHARA_MODE_IMAGE_TX_PENDING = 0x00
SAHARA_MODE_IMAGE_TX_COMPLETE = 0x01
SAHARA_MODE_MEMORY_DEBUG = 0x02
SAHARA_MODE_COMMAND = 0x03

SAHARA_HELLO_LENGTH = 48
SAHARA_RESET_LENGTH = 8
SAHARA_MEM_DEBUG_LENGTH = 16
SAHARA_MEM_READ_LENGTH = 16
SAHARA_MEM_DEBUG64_LENGTH = 24
SAHARA_MEM_READ64_LENGTH = 24

SAHARA_REGION32_SIZE = 52   # <III20s20s
SAHARA_REGION64_SIZE = 64   # <QQQ20s20s

# Default selective segment filter: captures kernel logs, pstore, minidump,
# reset reason, OCIMEM, and crash metadata while skipping 16 GiB DDRCS*.BIN.
DEFAULT_DIAG_PATTERNS = (
    "*KCONSOLE*",
    "*KLOG*",
    "*DMESG*",
    "*LOG*",
    "*PSTORE*",
    "*RAMOOPS*",
    "*RST*",
    "*PON*",
    "*OCIMEM*",
    "*MINIDUMP*",
    "*MD_*",
    "*LOAD*",
    "*CMM*",
    "*TZ*",
    "*BOOT*",
    "*PANIC*",
)
DEFAULT_QDL_FILTER = ",".join(DEFAULT_DIAG_PATTERNS)

ALLOWED_QDL_SUBCOMMANDS = frozenset({"list", "ramdump", "reset", "chipinfo"})
FORBIDDEN_QDL_TOKENS = frozenset({
    "flash", "write", "erase", "program", "patch", "ks", "create-zip",
    "create-sahara-archive", "--finalize-provisioning",
})

CRASH_INTEREST_RE = re.compile(
    r"(\[waffle-init\]|Kernel panic|Attempted to kill init|Unable to handle kernel|"
    r"Internal error:|Call trace:|PC is at |LR is at |BUG:|Oops:|SELinux:|"
    r"kCFI|CFI failure|Watchdog|qcom_dload|pstore:|ramoops:|OHOS_NATIVE_BOOT|"
    r"stage=[0-9a-z]+|RESCUE_HOLD|hoa_dynparts|hoa_debugd|hoa_watchdog)",
    re.IGNORECASE,
)


class Qcom900eError(RuntimeError):
    pass


@dataclass(frozen=True)
class SaharaHello:
    version: int
    compatible: int
    max_len: int
    mode: int


@dataclass(frozen=True)
class SaharaDebugRegion:
    region_type: int
    addr: int
    length: int
    region: str
    filename: str
    is_64bit: bool = True


# ---------------------------------------------------------------------------
# Pure-Python Sahara v2/v3 packet codecs (unit-testable offline)
# ---------------------------------------------------------------------------

def parse_sahara_hello_req(data: bytes) -> SaharaHello:
    if len(data) < SAHARA_HELLO_LENGTH:
        raise Qcom900eError(f"Short SAHARA_HELLO_REQ ({len(data)} bytes)")
    cmd, length, ver, compat, max_len, mode = struct.unpack_from("<6I", data, 0)
    if cmd != SAHARA_HELLO_CMD or length != SAHARA_HELLO_LENGTH:
        raise Qcom900eError(f"Invalid SAHARA_HELLO_REQ header: cmd=0x{cmd:x} len={length}")
    return SaharaHello(version=ver, compatible=compat, max_len=max_len, mode=mode)


def build_sahara_hello_resp(version: int = 2, compatible: int = 1,
                            status: int = 0, mode: int = SAHARA_MODE_MEMORY_DEBUG) -> bytes:
    return struct.pack(
        "<6I6I",
        SAHARA_HELLO_RESP_CMD,
        SAHARA_HELLO_LENGTH,
        version,
        compatible,
        status,
        mode,
        0, 0, 0, 0, 0, 0,
    )


def build_sahara_reset_req() -> bytes:
    return struct.pack("<II", SAHARA_RESET_CMD, SAHARA_RESET_LENGTH)


def parse_sahara_mem_debug(data: bytes) -> tuple[bool, int, int]:
    """Return (is_64bit, table_addr, table_len) from MEM_DEBUG or MEM_DEBUG64."""
    if len(data) < 8:
        raise Qcom900eError(f"Short Sahara packet ({len(data)} bytes)")
    cmd, length = struct.unpack_from("<II", data, 0)
    if cmd == SAHARA_MEM_DEBUG64_CMD:
        if len(data) < SAHARA_MEM_DEBUG64_LENGTH or length != SAHARA_MEM_DEBUG64_LENGTH:
            raise Qcom900eError(f"Malformed SAHARA_MEM_DEBUG64 (len={length}, got={len(data)})")
        addr, tbl_len = struct.unpack_from("<QQ", data, 8)
        return True, addr, tbl_len
    if cmd == SAHARA_MEM_DEBUG_CMD:
        if len(data) < SAHARA_MEM_DEBUG_LENGTH or length != SAHARA_MEM_DEBUG_LENGTH:
            raise Qcom900eError(f"Malformed SAHARA_MEM_DEBUG (len={length}, got={len(data)})")
        addr, tbl_len = struct.unpack_from("<II", data, 8)
        return False, addr, tbl_len
    raise Qcom900eError(f"Expected MEM_DEBUG/MEM_DEBUG64, got cmd=0x{cmd:x} len={length}")


def build_sahara_mem_read(addr: int, length: int, is_64bit: bool = True) -> bytes:
    if is_64bit:
        return struct.pack("<IIQQ", SAHARA_MEM_READ64_CMD, SAHARA_MEM_READ64_LENGTH, addr, length)
    return struct.pack("<IIII", SAHARA_MEM_READ_CMD, SAHARA_MEM_READ_LENGTH, addr, length)


def _clean_cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()


def parse_debug_region_table(raw: bytes, is_64bit: bool = True) -> list[SaharaDebugRegion]:
    entry_size = SAHARA_REGION64_SIZE if is_64bit else SAHARA_REGION32_SIZE
    fmt = "<QQQ20s20s" if is_64bit else "<III20s20s"
    regions: list[SaharaDebugRegion] = []
    count = len(raw) // entry_size
    for idx in range(count):
        rtype, addr, length, reg_b, fn_b = struct.unpack_from(fmt, raw, idx * entry_size)
        regions.append(
            SaharaDebugRegion(
                region_type=rtype,
                addr=addr,
                length=length,
                region=_clean_cstr(reg_b),
                filename=_clean_cstr(fn_b),
                is_64bit=is_64bit,
            )
        )
    return regions


def region_matches_patterns(region: SaharaDebugRegion, patterns: tuple[str, ...] | list[str],
                            max_bytes: int = 16 * 1024 * 1024) -> bool:
    if region.length == 0 or region.length > max_bytes:
        return False
    fname_u = region.filename.upper()
    reg_u = region.region.upper()
    for pat in patterns:
        pu = pat.strip().upper()
        if not pu:
            continue
        if fnmatch.fnmatchcase(fname_u, pu) or fnmatch.fnmatchcase(reg_u, pu):
            return True
    return False


# ---------------------------------------------------------------------------
# Safety gate for official `qdl` CLI wrapper
# ---------------------------------------------------------------------------

def assert_safe_qdl_argv(argv: list[str]) -> None:
    """Unconditionally forbid flashing/writing/erasing via qdl."""
    if not argv or Path(argv[0]).name != "qdl":
        raise Qcom900eError("Expected qdl binary as argv[0]")
    subcmd = None
    skip_next = False
    for tok in argv[1:]:
        if skip_next:
            skip_next = False
            continue
        low = tok.lower()
        if low in FORBIDDEN_QDL_TOKENS:
            raise Qcom900eError(f"SAFETY REFUSAL: forbidden qdl token '{tok}'")
        if tok in ("-o", "-S", "--serial", "--backend", "--color"):
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        subcmd = low
        break
    if subcmd not in ALLOWED_QDL_SUBCOMMANDS:
        raise Qcom900eError(f"SAFETY REFUSAL: unsupported qdl subcommand '{subcmd}' (allowed: {sorted(ALLOWED_QDL_SUBCOMMANDS)})")


def find_qdl_binary() -> str | None:
    for cand in (shutil.which("qdl"), "/opt/homebrew/bin/qdl", "/usr/local/bin/qdl"):
        if cand and os.access(cand, os.X_OK):
            return cand
    return None


def find_libusb_path() -> str | None:
    for cand in (
        os.environ.get("HOA_LIBUSB_PATH", ""),
        "/opt/homebrew/lib/libusb-1.0.dylib",
        "/usr/local/lib/libusb-1.0.dylib",
        "/usr/lib/x86_64-linux-gnu/libusb-1.0.so.0",
        "/usr/lib/aarch64-linux-gnu/libusb-1.0.so.0",
        "/usr/lib64/libusb-1.0.so.0",
    ):
        if cand and os.path.exists(cand):
            return cand
    return None


# ---------------------------------------------------------------------------
# Host detection (macOS ioreg + qdl list)
# ---------------------------------------------------------------------------

def detect_900e_devices() -> dict[str, Any]:
    """Detect Qualcomm 0x05c6:0x900e (CrashDump/RAMDump) and 0x9008 (EDL) devices."""
    info: dict[str, Any] = {
        "qdl_bin": find_qdl_binary(),
        "libusb_path": find_libusb_path(),
        "has_900e": False,
        "has_9008": False,
        "usb_matches": [],
    }

    # 1. Check macOS ioreg (fast, read-only, works even if qdl is absent)
    if sys.platform == "darwin":
        try:
            r = subprocess.run(["ioreg", "-p", "IOUSB", "-l", "-w", "0"],
                               capture_output=True, text=True, timeout=4)
            if r.returncode == 0:
                txt = r.stdout
                # Scan blocks around idVendor = 1478 (0x05c6)
                for m in re.finditer(r'"idVendor"\s*=\s*1478\b', txt):
                    window = txt[max(0, m.start() - 600) : min(len(txt), m.end() + 600)]
                    pm = re.search(r'"idProduct"\s*=\s*(\d+)', window)
                    if not pm:
                        continue
                    pid = int(pm.group(1))
                    if pid == QCOM_PID_900E:
                        info["has_900e"] = True
                        info["usb_matches"].append({"vid": "0x05c6", "pid": "0x900e", "mode": "ramdump_900e"})
                    elif pid == QCOM_PID_9008:
                        info["has_9008"] = True
                        info["usb_matches"].append({"vid": "0x05c6", "pid": "0x9008", "mode": "edl_9008"})
        except Exception:
            pass

    # 2. Cross-check with official `qdl list` if installed
    if info["qdl_bin"]:
        try:
            argv = [info["qdl_bin"], "list"]
            assert_safe_qdl_argv(argv)
            r = subprocess.run(argv, capture_output=True, text=True, timeout=4)
            combined = (r.stdout + "\n" + r.stderr).strip()
            if "900e" in combined.lower():
                info["has_900e"] = True
            if "9008" in combined.lower():
                info["has_9008"] = True
            # Sanitize any serial token (both "serial: XXXX" and "05c6:900e\tXXXX") before surfacing
            san = re.sub(r"(?i)(serial[=:\s]+)[0-9a-f]{4,16}", r"\1<REDACTED>", combined)
            san = re.sub(r"(?i)(05c6:900[8e]\s+)[0-9a-f]{4,16}", r"\1<REDACTED>", san)
            info["qdl_list_summary"] = san.splitlines()[:10]
        except Exception:
            pass

    return info


# ---------------------------------------------------------------------------
# Direct libusb-1.0 Sahara client (fallback when qdl is unavailable or targeted)
# ---------------------------------------------------------------------------

class _LibusbDeviceDescriptor(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8), ("bDescriptorType", ctypes.c_uint8),
        ("bcdUSB", ctypes.c_uint16), ("bDeviceClass", ctypes.c_uint8),
        ("bDeviceSubClass", ctypes.c_uint8), ("bDeviceProtocol", ctypes.c_uint8),
        ("bMaxPacketSize0", ctypes.c_uint8), ("idVendor", ctypes.c_uint16),
        ("idProduct", ctypes.c_uint16), ("bcdDevice", ctypes.c_uint16),
        ("iManufacturer", ctypes.c_uint8), ("iProduct", ctypes.c_uint8),
        ("iSerialNumber", ctypes.c_uint8), ("bNumConfigurations", ctypes.c_uint8),
    ]


class _LibusbEndpointDescriptor(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8), ("bDescriptorType", ctypes.c_uint8),
        ("bEndpointAddress", ctypes.c_uint8), ("bmAttributes", ctypes.c_uint8),
        ("wMaxPacketSize", ctypes.c_uint16), ("bInterval", ctypes.c_uint8),
        ("bRefresh", ctypes.c_uint8), ("bSynchAddress", ctypes.c_uint8),
        ("extra", ctypes.c_void_p), ("extra_length", ctypes.c_int),
    ]


class _LibusbInterfaceDescriptor(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8), ("bDescriptorType", ctypes.c_uint8),
        ("bInterfaceNumber", ctypes.c_uint8), ("bAlternateSetting", ctypes.c_uint8),
        ("bNumEndpoints", ctypes.c_uint8), ("bInterfaceClass", ctypes.c_uint8),
        ("bInterfaceSubClass", ctypes.c_uint8), ("bInterfaceProtocol", ctypes.c_uint8),
        ("iInterface", ctypes.c_uint8),
        ("endpoint", ctypes.POINTER(_LibusbEndpointDescriptor)),
        ("extra", ctypes.c_void_p), ("extra_length", ctypes.c_int),
    ]


class _LibusbInterface(ctypes.Structure):
    _fields_ = [("altsetting", ctypes.POINTER(_LibusbInterfaceDescriptor)), ("num_altsetting", ctypes.c_int)]


class _LibusbConfigDescriptor(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8), ("bDescriptorType", ctypes.c_uint8),
        ("wTotalLength", ctypes.c_uint16), ("bNumInterfaces", ctypes.c_uint8),
        ("bConfigurationValue", ctypes.c_uint8), ("iConfiguration", ctypes.c_uint8),
        ("bmAttributes", ctypes.c_uint8), ("MaxPower", ctypes.c_uint8),
        ("interface", ctypes.POINTER(_LibusbInterface)),
        ("extra", ctypes.c_void_p), ("extra_length", ctypes.c_int),
    ]


class LibusbSaharaSession:
    """Minimal ctypes libusb-1.0 Sahara v2/v3 session for 0x05c6:0x900e."""

    def __init__(self, pid: int = QCOM_PID_900E):
        lib_path = find_libusb_path()
        if not lib_path:
            raise Qcom900eError("libusb-1.0 not found (install via `brew install libusb`)")
        self.pid = pid
        self.lib = ctypes.CDLL(lib_path)
        self._bind_prototypes()
        self.ctx = ctypes.c_void_p()
        self.handle = ctypes.c_void_p()
        self.iface_num = 0
        self.ep_in = 0
        self.ep_out = 0

    def _bind_prototypes(self) -> None:
        lib = self.lib
        lib.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        lib.libusb_init.restype = ctypes.c_int
        lib.libusb_exit.argtypes = [ctypes.c_void_p]
        lib.libusb_get_device_list.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))]
        lib.libusb_get_device_list.restype = ctypes.c_ssize_t
        lib.libusb_free_device_list.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_int]
        lib.libusb_get_device_descriptor.argtypes = [ctypes.c_void_p, ctypes.POINTER(_LibusbDeviceDescriptor)]
        lib.libusb_get_device_descriptor.restype = ctypes.c_int
        lib.libusb_get_active_config_descriptor.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(_LibusbConfigDescriptor))]
        lib.libusb_get_active_config_descriptor.restype = ctypes.c_int
        lib.libusb_free_config_descriptor.argtypes = [ctypes.POINTER(_LibusbConfigDescriptor)]
        lib.libusb_open.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        lib.libusb_open.restype = ctypes.c_int
        lib.libusb_close.argtypes = [ctypes.c_void_p]
        lib.libusb_claim_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_claim_interface.restype = ctypes.c_int
        lib.libusb_release_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_release_interface.restype = ctypes.c_int
        lib.libusb_bulk_transfer.argtypes = [
            ctypes.c_void_p, ctypes.c_uint8, ctypes.c_void_p,
            ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.c_uint,
        ]
        lib.libusb_bulk_transfer.restype = ctypes.c_int

    def __enter__(self) -> "LibusbSaharaSession":
        if self.lib.libusb_init(ctypes.byref(self.ctx)) != 0:
            raise Qcom900eError("libusb_init failed")
        devs = ctypes.POINTER(ctypes.c_void_p)()
        cnt = self.lib.libusb_get_device_list(self.ctx, ctypes.byref(devs))
        target = None
        try:
            for i in range(cnt):
                dev = devs[i]
                desc = _LibusbDeviceDescriptor()
                if self.lib.libusb_get_device_descriptor(dev, ctypes.byref(desc)) != 0:
                    continue
                if desc.idVendor != QCOM_VID or desc.idProduct != self.pid:
                    continue
                cfg = ctypes.POINTER(_LibusbConfigDescriptor)()
                if self.lib.libusb_get_active_config_descriptor(dev, ctypes.byref(cfg)) == 0:
                    try:
                        c = cfg.contents
                        for j in range(c.bNumInterfaces):
                            ifc = c.interface[j]
                            for k in range(ifc.num_altsetting):
                                alt = ifc.altsetting[k]
                                ep_in = ep_out = 0
                                for e in range(alt.bNumEndpoints):
                                    ep = alt.endpoint[e]
                                    if (ep.bmAttributes & 0x03) == 2:
                                        if ep.bEndpointAddress & 0x80:
                                            ep_in = ep.bEndpointAddress
                                        else:
                                            ep_out = ep.bEndpointAddress
                                if ep_in and ep_out:
                                    self.iface_num = alt.bInterfaceNumber
                                    self.ep_in = ep_in
                                    self.ep_out = ep_out
                                    target = dev
                                    break
                            if target:
                                break
                    finally:
                        self.lib.libusb_free_config_descriptor(cfg)
                if target:
                    break
            if not target:
                raise Qcom900eError(f"No USB device 0x{QCOM_VID:04x}:0x{self.pid:04x} with bulk IN/OUT endpoints found")
            rc = self.lib.libusb_open(target, ctypes.byref(self.handle))
            if rc != 0:
                raise Qcom900eError(f"libusb_open failed rc={rc}")
            rc2 = self.lib.libusb_claim_interface(self.handle, self.iface_num)
            if rc2 != 0:
                self.lib.libusb_close(self.handle)
                self.handle = ctypes.c_void_p()
                raise Qcom900eError(f"libusb_claim_interface({self.iface_num}) failed rc={rc2}")
        finally:
            self.lib.libusb_free_device_list(devs, 1)
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self.handle:
            self.lib.libusb_release_interface(self.handle, self.iface_num)
            self.lib.libusb_close(self.handle)
            self.handle = ctypes.c_void_p()
        if self.ctx:
            self.lib.libusb_exit(self.ctx)
            self.ctx = ctypes.c_void_p()

    def write(self, data: bytes, timeout_ms: int = 5000) -> int:
        buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        xfer = ctypes.c_int(0)
        rc = self.lib.libusb_bulk_transfer(self.handle, self.ep_out, buf, len(data), ctypes.byref(xfer), timeout_ms)
        if rc != 0:
            raise Qcom900eError(f"bulk_write failed rc={rc} xfer={xfer.value}")
        return xfer.value

    def read(self, size: int = 4096, timeout_ms: int = 5000) -> bytes:
        buf = (ctypes.c_ubyte * size)()
        xfer = ctypes.c_int(0)
        rc = self.lib.libusb_bulk_transfer(self.handle, self.ep_in, buf, size, ctypes.byref(xfer), timeout_ms)
        if rc != 0 and xfer.value == 0:
            raise Qcom900eError(f"bulk_read failed rc={rc}")
        return bytes(buf[: xfer.value])

    def read_exact(self, total: int, chunk_size: int = 65536, timeout_ms: int = 10000) -> bytes:
        out = bytearray()
        while len(out) < total:
            want = min(chunk_size, total - len(out))
            part = self.read(want, timeout_ms=timeout_ms)
            if not part:
                break
            out.extend(part)
        return bytes(out)

    def send_reset(self, retries: int = 5) -> dict[str, Any]:
        acked = False
        bus_dropped = False
        # Drain/handshake HELLO if waiting
        try:
            pkt = self.read(4096, timeout_ms=1000)
            if len(pkt) >= SAHARA_HELLO_LENGTH:
                hello = parse_sahara_hello_req(pkt)
                mode = SAHARA_MODE_MEMORY_DEBUG if hello.mode == SAHARA_MODE_MEMORY_DEBUG else SAHARA_MODE_COMMAND
                self.write(build_sahara_hello_resp(hello.version, hello.compatible, 0, mode))
        except Exception:
            pass

        req = build_sahara_reset_req()
        for _ in range(retries):
            try:
                self.write(req, timeout_ms=2000)
            except Qcom900eError:
                bus_dropped = True
                break
            try:
                resp = self.read(4096, timeout_ms=2000)
            except Qcom900eError:
                bus_dropped = True
                break
            if len(resp) >= 8:
                cmd, _ = struct.unpack_from("<II", resp, 0)
                if cmd == SAHARA_RESET_RESP_CMD:
                    acked = True
                    break
        if acked and not bus_dropped:
            try:
                self.read(64, timeout_ms=3000)
            except Qcom900eError:
                bus_dropped = True
        return {"acked": acked, "bus_dropped": bus_dropped, "ok": acked or bus_dropped}

    def dump_selective(self, out_dir: Path, patterns: tuple[str, ...] = DEFAULT_DIAG_PATTERNS,
                       max_region_bytes: int = 16 * 1024 * 1024, do_reset: bool = True) -> dict[str, Any]:
        out_dir.mkdir(parents=True, exist_ok=True)
        hello_raw = self.read(4096, timeout_ms=5000)
        hello = parse_sahara_hello_req(hello_raw)
        self.write(build_sahara_hello_resp(hello.version, hello.compatible, 0, SAHARA_MODE_MEMORY_DEBUG))

        dbg_raw = self.read(4096, timeout_ms=5000)
        is_64bit, tbl_addr, tbl_len = parse_sahara_mem_debug(dbg_raw)
        if tbl_len > 256 * 1024:
            raise Qcom900eError(f"Refusing oversized Sahara debug table: {tbl_len} bytes")

        self.write(build_sahara_mem_read(tbl_addr, tbl_len, is_64bit=is_64bit))
        tbl_raw = self.read_exact(tbl_len, timeout_ms=10000)
        regions = parse_debug_region_table(tbl_raw, is_64bit=is_64bit)

        manifest = []
        dumped_files = []
        for reg in regions:
            entry = {
                "filename": reg.filename,
                "region": reg.region,
                "addr": hex(reg.addr),
                "length": reg.length,
                "dumped": False,
            }
            if region_matches_patterns(reg, patterns, max_bytes=max_region_bytes):
                safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", reg.filename or reg.region or f"seg_{reg.addr:x}")
                dst = out_dir / safe_name
                self.write(build_sahara_mem_read(reg.addr, reg.length, is_64bit=is_64bit))
                payload = self.read_exact(reg.length, timeout_ms=15000)
                dst.write_bytes(payload)
                entry["dumped"] = True
                entry["saved_as"] = safe_name
                entry["saved_bytes"] = len(payload)
                dumped_files.append(str(dst))
            manifest.append(entry)

        (out_dir / "sahara_table.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        reset_res = self.send_reset() if do_reset else {"skipped": True}
        return {
            "backend": "libusb_sahara",
            "hello": {"version": hello.version, "compatible": hello.compatible, "mode": hello.mode},
            "is_64bit": is_64bit,
            "total_regions": len(regions),
            "dumped_count": len(dumped_files),
            "dumped_files": [Path(p).name for p in dumped_files],
            "reset": reset_res,
        }


# ---------------------------------------------------------------------------
# Forensic crash-log extractor (works offline on any ramdump directory)
# ---------------------------------------------------------------------------

def extract_crash_summary(dump_dir: Path, max_lines: int = 80) -> dict[str, Any]:
    """Scan dumped 900E crash files for kernel dmesg, panic traces, and [waffle-init] breadcrumbs."""
    matched_lines: list[dict[str, Any]] = []
    dmesg_tail: list[str] = []
    scanned_files: list[str] = []

    if not dump_dir.is_dir():
        return {"scanned_files": [], "matched_lines": [], "dmesg_tail": []}

    for fp in sorted(dump_dir.iterdir()):
        if not fp.is_file() or fp.stat().st_size == 0 or fp.stat().st_size > 64 * 1024 * 1024:
            continue
        if fp.name == "sahara_table.json":
            continue
        scanned_files.append(fp.name)
        raw = fp.read_bytes()
        # Extract printable ASCII lines >= 8 chars from binary/text dumps
        for m in re.finditer(rb"[\x20-\x7e]{8,512}", raw):
            line = m.group(0).decode("ascii", errors="ignore").strip()
            if not line:
                continue
            if re.match(r"^\[\s*\d+\.\d{6}\]\s+", line):
                dmesg_tail.append(line)
                if len(dmesg_tail) > 200:
                    dmesg_tail = dmesg_tail[-200:]
            if CRASH_INTEREST_RE.search(line):
                if len(matched_lines) < max_lines:
                    matched_lines.append({"file": fp.name, "line": line})

    return {
        "scanned_files": scanned_files,
        "matched_count": len(matched_lines),
        "matched_lines": matched_lines,
        "dmesg_tail": dmesg_tail[-max_lines:],
    }


# ---------------------------------------------------------------------------
# High-level dump + reset orchestrator (qdl primary, libusb fallback)
# ---------------------------------------------------------------------------

def run_dump_and_reset(out_dir: Path, segment_filter: str = DEFAULT_QDL_FILTER,
                       do_reset: bool = True, prefer_libusb: bool = False,
                       timeout_s: int = 90) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    qdl_bin = find_qdl_binary()

    if qdl_bin and not prefer_libusb:
        argv = [qdl_bin]
        if not do_reset:
            argv.append("-R")
        argv.extend(["ramdump", "--debug", "-o", str(out_dir), segment_filter])
        assert_safe_qdl_argv(argv)
        t0 = time.monotonic()
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s)
        summary = extract_crash_summary(out_dir)
        return {
            "backend": "qdl",
            "returncode": r.returncode,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "stdout_tail": r.stdout.splitlines()[-40:],
            "stderr_tail": r.stderr.splitlines()[-40:],
            "crash_summary": summary,
        }

    patterns = tuple(p.strip() for p in segment_filter.split(",") if p.strip()) or DEFAULT_DIAG_PATTERNS
    with LibusbSaharaSession(pid=QCOM_PID_900E) as sess:
        res = sess.dump_selective(out_dir, patterns=patterns, do_reset=do_reset)
    res["crash_summary"] = extract_crash_summary(out_dir)
    return res


def run_reset_only(prefer_libusb: bool = False, timeout_s: int = 30) -> dict[str, Any]:
    qdl_bin = find_qdl_binary()
    if qdl_bin and not prefer_libusb:
        argv = [qdl_bin, "reset"]
        assert_safe_qdl_argv(argv)
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s)
        if r.returncode == 0:
            return {
                "backend": "qdl",
                "ok": True,
                "returncode": 0,
                "output": (r.stdout + "\n" + r.stderr).strip().splitlines()[-15:],
            }
    with LibusbSaharaSession(pid=QCOM_PID_900E) as sess:
        res = sess.send_reset()
    return {"backend": "libusb_sahara", **res}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Qualcomm 0x05c6:0x900e CrashDump/Sahara diagnostic & reset tool")
    ap.add_argument("--allow-device-control", action="store_true",
                    help="Explicitly authorize Sahara reset on a physical 0x05c6:0x900e device")
    ap.add_argument("--prefer-libusb", action="store_true",
                    help="Use direct ctypes libusb-1.0 Sahara client instead of qdl")

    sub = ap.add_subparsers(dest="subcmd", required=True)
    sub.add_parser("detect", help="Detect Qualcomm 0x05c6:0x900e / 0x9008 devices")

    p_dr = sub.add_parser("dump-and-reset", help="Pull selective crash logs from 900E and optionally reset")
    p_dr.add_argument("-o", "--out-dir", required=True, help="Output directory outside the git repo")
    p_dr.add_argument("--filter", default=DEFAULT_QDL_FILTER, help="Comma-separated glob filter")
    p_dr.add_argument("--no-reset", action="store_true", help="Do not send SAHARA_RESET_CMD after dump")

    sub.add_parser("reset", help="Send SAHARA_RESET_CMD (0x07) to exit 900E without touching hardware keys")

    p_parse = sub.add_parser("parse-dir", help="Offline crash-log extraction on an existing ramdump directory")
    p_parse.add_argument("dump_dir")

    args = ap.parse_args(argv)

    if args.subcmd == "detect":
        print(json.dumps(detect_900e_devices(), indent=2))
        return 0

    if args.subcmd == "parse-dir":
        print(json.dumps(extract_crash_summary(Path(args.dump_dir)), indent=2))
        return 0

    if args.subcmd == "reset":
        if not args.allow_device_control:
            print("REFUSED: 900E reset requires --allow-device-control", file=sys.stderr)
            return 2
        res = run_reset_only(prefer_libusb=args.prefer_libusb)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.subcmd == "dump-and-reset":
        do_reset = not args.no_reset
        if do_reset and not args.allow_device_control:
            print("REFUSED: dump-and-reset requires --allow-device-control (or pass --no-reset)", file=sys.stderr)
            return 2
        res = run_dump_and_reset(
            Path(args.out_dir),
            segment_filter=args.filter,
            do_reset=do_reset,
            prefer_libusb=args.prefer_libusb,
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("returncode", 0) == 0 else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
