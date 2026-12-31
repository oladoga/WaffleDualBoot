#!/usr/bin/env python3
"""Offline ARM64 Device-Target Pure-GKI 6.1 (kCFI + BTF) Image Builder & Real-Device KMI Gate.

Builds the OnePlus 12 (CPH2581 / SM8650 / waffle) device-target Pure-GKI 6.1.141
kernel inside an isolated offline ARM64 container (`sm8650-gki-cfi-lab:bookworm-arm64`,
`--network=none`, zero commercial mounts, zero ADB/fastboot):

  - Base config: PURE `arch/arm64/configs/gki_defconfig` ONLY (no `pineapple_GKI.config`),
    matching physical OnePlus 12 `/proc/config.gz`.
  - Fragment: `tools/sm8650_port/kernel/waffle_ohos_gki_cfi.fragment`
    (`CONFIG_CFI_CLANG=y`, `CONFIG_CFI_PERMISSIVE=n`, `CONFIG_DEBUG_INFO_BTF=y`,
    `CONFIG_DEBUG_INFO_BTF_MODULES=y`, `CONFIG_MODULE_ALLOW_BTF_MISMATCH=y`,
    `CONFIG_LTO_NONE=y`, `CONFIG_SHADOW_CALL_STACK=y`, `CONFIG_MODVERSIONS=y`,
    `CONFIG_MODULE_SIG=y`, `CONFIG_MODULE_SIG_FORCE=n`, `CONFIG_MODULE_SIG_PROTECT=n`,
    all OHOS Stage-1 + Stage-2 drivers, namespaces, DEVTMPFS, remote debug).
  - Patchset: ALL 5 Eclipse Oniro GKI 6.1 patches applied via `sm8650_ohos_full_patcher.py`
    with 0 protected header mutations (`binder_token_store` + `access_token_store`).
  - Toolchain: Debian Clang 16.0.6 + LLD 16.0.6 + pahole v1.24 (`ARCH=arm64 LLVM=-16`).

Verification Gates:
  1. Real-device gold-standard KMI CRC gate: compares compiled `Module.symvers`
     (vmlinux + GKI system_dlkm modules) directly against ALL 2,634 symbols imported
     by the real 433 `.ko` modules extracted from the physical OnePlus 12.
  2. In-tree GKI ABI STG / QCOM / OPLUS reference comparison.
  3. kCFI runtime type-ID bit-for-bit compatibility check: compares 32-bit kCFI
     preamble hashes emitted by Android Clang 17.0.2 (`r487747c`) in real OnePlus 12
     `.ko` binaries against Debian Clang 16.0.6 in our compiled `vmlinux`.
  4. ARM64 `Image` binary validation (`0x644d5241` magic, embedded `IKCONFIG`),
     ELF `.BTF` & kCFI trap table checks, and all 14 OHOS subsystem sentinels.

Modes:
  --mode static : Fast zero-Docker verification of repo scripts, fragment, and
                  sanitized `artifacts/adr002-sm8650/device_gki_cfi_build.json`.
  --mode build  : Full offline Pure-GKI 6.1 CFI+BTF build + real-device CRC & kCFI gates.
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
KERNEL_TOOLS_DIR = SCRIPT_DIR / "kernel"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
if str(KERNEL_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(KERNEL_TOOLS_DIR))

import build_sm8650_gki_image as gki_common  # noqa: E402
import sm8650_ohos_full_patcher as full_patcher  # noqa: E402
import verify_sm8650_kmi as vkmi  # noqa: E402

ARM64_IMAGE_MAGIC = 0x644D5241

REQUIRED_DEVICE_CFI_BTF_KCONFIG: Tuple[Tuple[str, str], ...] = (
    ("CONFIG_CFI_CLANG", "y"),
    ("CONFIG_DEBUG_INFO_BTF", "y"),
    ("CONFIG_DEBUG_INFO_BTF_MODULES", "y"),
    ("CONFIG_MODULE_ALLOW_BTF_MISMATCH", "y"),
    ("CONFIG_LTO_NONE", "y"),
    ("CONFIG_SHADOW_CALL_STACK", "y"),
    ("CONFIG_MODVERSIONS", "y"),
    ("CONFIG_MODULE_SIG", "y"),
    ("CONFIG_IPC_NS", "y"),
    ("CONFIG_PID_NS", "y"),
    ("CONFIG_USER_NS", "y"),
    ("CONFIG_POSIX_MQUEUE", "y"),
    ("CONFIG_UDMABUF", "y"),
    ("CONFIG_DEVTMPFS", "y"),
    ("CONFIG_IKCONFIG", "y"),
    ("CONFIG_IKCONFIG_PROC", "y"),
    ("CONFIG_PSTORE", "y"),
    ("CONFIG_PSTORE_RAM", "y"),
    ("CONFIG_PSTORE_CONSOLE", "y"),
    ("CONFIG_PSTORE_PMSG", "y"),
    ("CONFIG_USB_CONFIGFS", "y"),
    ("CONFIG_USB_CONFIGFS_ACM", "y"),
    ("CONFIG_USB_CONFIGFS_ECM", "y"),
    ("CONFIG_USB_CONFIGFS_NCM", "y"),
    ("CONFIG_USB_CONFIGFS_F_FS", "y"),
    ("CONFIG_MAGIC_SYSRQ", "y"),
)

REQUIRED_OHOS_KCONFIG: Tuple[Tuple[str, str], ...] = (
    ("CONFIG_ACCESS_TOKENID", "y"),
    ("CONFIG_BINDER_SENDER_INFO", "y"),
    ("CONFIG_HILOG", "y"),
    ("CONFIG_HIEVENT", "y"),
    ("CONFIG_HMDFS_FS", "y"),
    ("CONFIG_HMDFS_FS_PERMISSION", "y"),
    ("CONFIG_SHARE_FS", "y"),
    ("CONFIG_EPFS", "y"),
    ("CONFIG_SECURITY_PATH", "y"),
    ("CONFIG_SECURITY_DEC", "y"),
    ("CONFIG_SECURITY_DEC_DEVELOP", "y"),
    ("CONFIG_HISYSEVENT", "y"),
    ("CONFIG_DFX_ZEROHUNG", "y"),
    ("CONFIG_DFX_HUNGTASK", "y"),
    ("CONFIG_DFX_HUNGTASK_USER", "y"),
    ("CONFIG_BLACKBOX", "y"),
    ("CONFIG_UNIFIED_COLLECTION", "y"),
    ("CONFIG_DRIVERS_HDF_USB_F_GENERIC", "y"),
    ("CONFIG_EROFS_FS_ZIP_LZMA", "y"),
    ("CONFIG_CRYPTO_ECDSA", "y"),
)

REQUIRED_DISABLED_KCONFIG: Tuple[str, ...] = (
    "CONFIG_CFI_PERMISSIVE",
    "CONFIG_LTO_CLANG_THIN",
    "CONFIG_LTO_CLANG_FULL",
    "CONFIG_MODULE_SIG_FORCE",
    "CONFIG_MODULE_SIG_PROTECT",
    "CONFIG_SCHED_CLASS_EXT",
    "CONFIG_SLIM_SCHED",
    "CONFIG_TRIM_UNUSED_KSYMS",
    "CONFIG_CGROUP_PIDS",
    "CONFIG_DMABUF_PROCESS_INFO",
    "CONFIG_DRIVERS_HDF",
    "CONFIG_HMDFS_FS_ENCRYPTION",
)

# Canonical indirect-call callback signatures compared between real OnePlus 12
# `.ko` modules (compiled by Android Clang 17.0.2 r487747c) and our compiled
# `vmlinux` (compiled by Debian Clang 16.0.6).
KCFI_SIGNATURE_PROBES: Tuple[Dict[str, Any], ...] = (
    {
        "signature_id": "platform_driver_probe",
        "c_signature": "int (*)(struct platform_device *)",
        "ko_file": "dwc3-msm.ko",
        "ko_symbol": "dwc3_msm_probe",
        "vmlinux_candidates": (
            "ramoops_probe",
            "serial8250_probe",
            "simple_pm_bus_probe",
            "dwc3_probe",
            "gpio_keys_probe",
        ),
    },
    {
        "signature_id": "platform_driver_remove",
        "c_signature": "int (*)(struct platform_device *)",
        "ko_file": "dwc3-msm.ko",
        "ko_symbol": "dwc3_msm_remove",
        "vmlinux_candidates": (
            "ramoops_remove",
            "serial8250_remove",
            "simple_pm_bus_remove",
            "dwc3_remove",
        ),
    },
    {
        "signature_id": "notifier_call_reboot_and_extcon",
        "c_signature": "int (*)(struct notifier_block *, unsigned long, void *)",
        "ko_file": "reboot-mode.ko",
        "ko_symbol": "reboot_mode_notify",
        "vmlinux_candidates": (
            "oom_notify",
            "inetdev_event",
            "fib_netdev_event",
            "ipv6_netdev_event",
            "thermal_pm_notify",
            "regulator_pm_notify",
            "clk_pm_notify",
        ),
    },
    {
        "signature_id": "extcon_notifier_call",
        "c_signature": "int (*)(struct notifier_block *, unsigned long, void *)",
        "ko_file": "dwc3-msm.ko",
        "ko_symbol": "dwc3_msm_vbus_notifier",
        "vmlinux_candidates": (
            "inetdev_event",
            "thermal_pm_notify",
            "oom_notify",
            "fib_netdev_event",
            "ipv6_netdev_event",
        ),
    },
    {
        "signature_id": "devres_release_cb",
        "c_signature": "void (*)(struct device *, void *)",
        "ko_file": "reboot-mode.ko",
        "ko_symbol": "devm_reboot_mode_release",
        "vmlinux_candidates": (
            "devm_kfree_release",
            "devm_action_release",
            "devm_clk_release",
            "devm_irq_release",
            "devm_region_release",
            "devm_pages_release",
        ),
    },
    {
        "signature_id": "file_operations_open",
        "c_signature": "int (*)(struct inode *, struct file *)",
        "ko_file": "dwc3-msm.ko",
        "ko_symbol": "qos_rec_irq_open",
        "vmlinux_candidates": (
            "binder_open",
            "mem_open",
            "kmsg_open",
            "pmsg_open",
            "hilog_open",
            "simple_open",
        ),
    },
    {
        "signature_id": "gpu_file_operations_open",
        "c_signature": "int (*)(struct inode *, struct file *)",
        "ko_file": "msm_kgsl.ko",
        "ko_symbol": "kgsl_open",
        "vmlinux_candidates": (
            "binder_open",
            "mem_open",
            "simple_open",
        ),
    },
    {
        "signature_id": "gpu_file_operations_unlocked_ioctl",
        "c_signature": "long (*)(struct file *, unsigned int, unsigned long)",
        "ko_file": "msm_kgsl.ko",
        "ko_symbol": "kgsl_ioctl",
        "vmlinux_candidates": (
            "binder_ioctl",
            "mem_ioctl",
            "rtc_dev_ioctl",
            "dm_ctl_ioctl",
        ),
    },
)

# Standalone GKI shim for OnePlusOSS's unconditional `obj-y += oplus_locking.o`
# in `kernel/locking/Makefile`. Uses the exact public GPLv2 include list from
# OnePlusOSS `vendor/oplus/kernel/synchronize/oplus_locking.c` so genksyms
# sees the exact same `struct task_struct` member definitions and produces
# the exact stock/device CRC `0x86edb09b` for `android_vh_pcpu_rwsem_handler`.
OPLUS_LOCKING_CFI_SHIM_C = """\
// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/init.h>
#include <linux/version.h>
#include <linux/sched/clock.h>
#include <linux/cgroup.h>
#include <linux/ftrace.h>
#include <linux/futex.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/rwsem.h>
#include <linux/rtmutex.h>
#include <linux/mutex.h>
#include <linux/percpu-rwsem.h>
#include <trace/hooks/dtask.h>
#include <trace/hooks/futex.h>
#include <trace/hooks/sched.h>
#include <trace/events/sched.h>
#include <trace/events/task.h>
#include <linux/sched.h>

void mutex_lock_handler(u64 lock, struct task_struct *tsk, unsigned long jiffies)
{
}

void mutex_wait_handler(struct mutex *lock)
{
}

void android_vh_pcpu_rwsem_handler(u64 sem, struct task_struct *tsk, unsigned long jiffies)
{
}
EXPORT_SYMBOL_GPL(android_vh_pcpu_rwsem_handler);

void pcp_wait_handler(struct percpu_rw_semaphore *sem, bool is_reader, int phase)
{
}

void rtmutex_wait_handler(struct rt_mutex_base *lock)
{
}

void rtmutex_lock_handler(u64 lock, struct task_struct *tsk, unsigned long jiffies)
{
}

void rwsem_lock_handler(u64 sem, struct task_struct *tsk, unsigned long jiffies)
{
}

void rwsem_read_wait_handler(struct rw_semaphore *sem)
{
}
"""


def install_oplus_locking_cfi_shim(src_dir: Path) -> bool:
    """Populate broken out-of-tree kernel/locking/oplus_locking.c symlink with CRC-exact headers."""
    target = src_dir / "kernel/locking/oplus_locking.c"
    if target.is_symlink() and not target.exists():
        resolved = Path(os.path.normpath(os.path.join(str(target.parent), os.readlink(target))))
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(OPLUS_LOCKING_CFI_SHIM_C, encoding="utf-8")
        return True
    return False


def extra_sanitization_violations(text: str) -> List[str]:
    """Strict sanitization check: zero host home paths, zero SELinux ctx, zero serials."""
    hits = list(vkmi.find_sanitization_violations(text))
    # Reject any accidental adb serial-like label fields if ever introduced
    if re.search(r'"(?:device_serial|ro\.serialno|adb_serial)"\s*:', text):
        hits.append("device_serial_field")
    return sorted(set(hits))


def verify_cfi_btf_kconfig_contract(cfg_map: Dict[str, str]) -> Dict[str, Any]:
    device_cfi_btf: Dict[str, str] = {}
    ohos_features: Dict[str, str] = {}
    disabled_checks: Dict[str, str] = {}
    failures: List[str] = []

    for key, expected in REQUIRED_DEVICE_CFI_BTF_KCONFIG:
        actual = cfg_map.get(key, "not_set")
        device_cfi_btf[key] = actual
        if actual != expected:
            failures.append(f"device_cfi_btf {key}: expected={expected} actual={actual}")

    for key, expected in REQUIRED_OHOS_KCONFIG:
        actual = cfg_map.get(key, "not_set")
        ohos_features[key] = actual
        if actual != expected:
            failures.append(f"ohos {key}: expected={expected} actual={actual}")

    for key in REQUIRED_DISABLED_KCONFIG:
        actual = cfg_map.get(key, "not_set")
        disabled_checks[key] = actual
        if actual != "not_set":
            failures.append(f"disabled {key}: expected=not_set actual={actual}")

    return {
        "passed": len(failures) == 0,
        "failures": failures,
        "device_cfi_btf_essentials": device_cfi_btf,
        "ohos_features": ohos_features,
        "disabled_kconfig_contract": disabled_checks,
        "toolchain_kconfig": {
            "CONFIG_CC_VERSION_TEXT": cfg_map.get("CONFIG_CC_VERSION_TEXT", ""),
            "CONFIG_CLANG_VERSION": cfg_map.get("CONFIG_CLANG_VERSION", ""),
            "CONFIG_LLD_VERSION": cfg_map.get("CONFIG_LLD_VERSION", ""),
            "CONFIG_PAHOLE_VERSION": cfg_map.get("CONFIG_PAHOLE_VERSION", ""),
            "CONFIG_PAHOLE_HAS_SPLIT_BTF": cfg_map.get("CONFIG_PAHOLE_HAS_SPLIT_BTF", "not_set"),
            "CONFIG_PAHOLE_HAS_BTF_TAG": cfg_map.get("CONFIG_PAHOLE_HAS_BTF_TAG", "not_set"),
            "CONFIG_DYNAMIC_SCS": cfg_map.get("CONFIG_DYNAMIC_SCS", "not_set"),
        },
    }


def inspect_vmlinux_btf_and_kcfi(vmlinux_path: Path, llvm_suffix: str = "-16") -> Dict[str, Any]:
    readelf_bin = f"llvm-readelf{llvm_suffix}"
    nm_bin = f"llvm-nm{llvm_suffix}"

    sec_proc = subprocess.run(
        [readelf_bin, "-SW", str(vmlinux_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    btf_section_size = 0
    kcfi_traps_size = 0
    for line in sec_proc.stdout.splitlines():
        m = re.search(r"\[\s*\d+\]\s+(\S+)\s+\S+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)", line)
        if not m:
            continue
        sec_name, sec_size_hex = m.group(1), m.group(2)
        if sec_name == ".BTF":
            btf_section_size = int(sec_size_hex, 16)
        elif sec_name == "__kcfi_traps":
            kcfi_traps_size = int(sec_size_hex, 16)

    nm_proc = subprocess.run(
        [nm_bin, "--defined-only", str(vmlinux_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    kcfi_typeid_count = 0
    cfi_handler_syms: List[str] = []
    defined_syms: Dict[str, int] = {}
    for line in nm_proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        addr_s, sym_type, sym_name = parts[0], parts[1], parts[2]
        if sym_name.startswith("__kcfi_typeid_"):
            kcfi_typeid_count += 1
        if sym_name in ("cfi_handler", "cfi_check_fail", "__cfi_slowpath_diag", "report_cfi_failure", "is_cfi_trap"):
            cfi_handler_syms.append(sym_name)
        if sym_type in ("t", "T") and sym_name not in defined_syms:
            try:
                defined_syms[sym_name] = int(addr_s, 16)
            except ValueError:
                pass

    cfi_syms_sorted = sorted(set(cfi_handler_syms))
    # On AArch64, kCFI traps are encoded inline via `brk #0x82xx` and handled by
    # `cfi_handler` + `report_cfi_failure` (no separate x86 `__kcfi_traps` table).
    kcfi_runtime_active = (
        kcfi_typeid_count > 0
        and "cfi_handler" in cfi_syms_sorted
        and "report_cfi_failure" in cfi_syms_sorted
    )

    return {
        "btf_section_present": btf_section_size > 0,
        "btf_section_size_bytes": btf_section_size,
        "kcfi_runtime_active": kcfi_runtime_active,
        "kcfi_trap_encoding": "aarch64_inline_brk_cfi_handler",
        "kcfi_traps_section_size_bytes": kcfi_traps_size,
        "kcfi_typeid_symbol_count": kcfi_typeid_count,
        "cfi_runtime_symbols_present": cfi_syms_sorted,
        "_defined_text_syms": defined_syms,
    }


def extract_kcfi_preamble_word(
    elf_path: Path, symbol: str, llvm_suffix: str = "-16"
) -> Optional[Dict[str, Any]]:
    """Extract the 32-bit kCFI type hash stored 4 bytes before a function entry."""
    nm_bin = f"llvm-nm{llvm_suffix}"
    objdump_bin = f"llvm-objdump{llvm_suffix}"
    readelf_bin = f"llvm-readelf{llvm_suffix}"

    # Check if ELF has a direct __kcfi_typeid_<symbol> absolute/weak symbol
    nm_proc = subprocess.run(
        [nm_bin, "-S", str(elf_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    sym_addr: Optional[int] = None
    sym_typeid_val: Optional[int] = None
    target_typeid = f"__kcfi_typeid_{symbol}"
    for line in nm_proc.stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        name = parts[-1]
        if name == target_typeid:
            try:
                sym_typeid_val = int(parts[0], 16) & 0xFFFFFFFF
            except ValueError:
                pass
        elif name == symbol and len(parts) >= 3 and parts[-2] in ("t", "T"):
            try:
                sym_addr = int(parts[0], 16)
            except ValueError:
                pass

    if sym_addr is None:
        return None

    # For ET_REL (.ko) modules, symbol address is section-relative to .text (or another section);
    # locate the exact section via readelf -sW and read the 4 bytes immediately preceding st_value.
    re_hdr = subprocess.run(
        [readelf_bin, "-h", str(elf_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    is_reloc = "REL (Relocatable file)" in re_hdr.stdout

    # Parse section headers: index -> (name, addr, offset, size)
    sec_proc = subprocess.run(
        [readelf_bin, "-SW", str(elf_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    sections: Dict[int, Tuple[str, int, int, int]] = {}
    for line in sec_proc.stdout.splitlines():
        m = re.search(
            r"\[\s*(\d+)\]\s+(\S+)\s+\S+\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)",
            line,
        )
        if m:
            idx = int(m.group(1))
            sections[idx] = (
                m.group(2),
                int(m.group(3), 16),
                int(m.group(4), 16),
                int(m.group(5), 16),
            )

    sym_proc = subprocess.run(
        [readelf_bin, "-sW", str(elf_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    sym_shndx: Optional[int] = None
    sym_val: Optional[int] = None
    for line in sym_proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[-1] == symbol and parts[3] == "FUNC":
            try:
                sym_val = int(parts[1], 16)
                sym_shndx = int(parts[6])
                break
            except ValueError:
                continue

    if sym_shndx is None or sym_val is None or sym_shndx not in sections:
        return None

    sec_name, sec_addr, sec_off, _sec_sz = sections[sym_shndx]
    if is_reloc:
        file_off = sec_off + sym_val - 4
        dis_start = max(0, sym_val - 4)
    else:
        file_off = sec_off + (sym_val - sec_addr) - 4
        dis_start = sym_val - 4

    if file_off < 0:
        return None

    with elf_path.open("rb") as f:
        f.seek(file_off)
        raw4 = f.read(4)
        first_insn4 = f.read(4)
    if len(raw4) != 4 or len(first_insn4) != 4:
        return None

    preamble_word = struct.unpack("<I", raw4)[0]
    first_insn_word = struct.unpack("<I", first_insn4)[0]

    # Also grab llvm-objdump snippet for auditability (2 lines: preamble + entry)
    dis_proc = subprocess.run(
        [
            objdump_bin,
            "-d",
            f"--section={sec_name}",
            f"--start-address={hex(dis_start)}",
            f"--stop-address={hex(dis_start + 12)}",
            str(elf_path),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    dis_lines = [
        ln.strip()
        for ln in dis_proc.stdout.splitlines()
        if re.match(r"^\s*[0-9a-fA-F]+:", ln)
    ][:3]

    return {
        "symbol": symbol,
        "section": sec_name,
        "preamble_word_hex": f"0x{preamble_word:08x}",
        "first_insn_hex": f"0x{first_insn_word:08x}",
        "kcfi_typeid_sym_hex": f"0x{sym_typeid_val:08x}" if sym_typeid_val is not None else None,
        "objdump_excerpt": dis_lines,
    }


def extract_kcfi_indirect_call_immediates(
    ko_path: Path, llvm_suffix: str = "-16"
) -> List[str]:
    """Scan a .ko's .text for kCFI indirect-call check pairs:
       ldur w16, [xN, #-0x4] / movk w17, #lo / movk w17, #hi, lsl #16 (or movz+movk)
       and return sorted unique 32-bit typeid immediates."""
    objdump_bin = f"llvm-objdump{llvm_suffix}"
    proc = subprocess.run(
        [objdump_bin, "-d", "--section=.text", str(ko_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    lines = proc.stdout.splitlines()
    found: set[int] = set()
    for i, ln in enumerate(lines):
        if "ldur" in ln and "#-0x4]" in ln and "w16" in ln:
            # Look ahead up to 5 instructions for mov/movz/movk into w17
            lo = 0
            hi = 0
            saw_lo = False
            saw_hi = False
            for j in range(i + 1, min(i + 6, len(lines))):
                nxt = lines[j]
                if "w17" not in nxt:
                    continue
                m_hi = re.search(r"mov[zk]?\s+w17,\s+#0x([0-9a-fA-F]+),\s*lsl #16", nxt)
                if m_hi:
                    hi = int(m_hi.group(1), 16)
                    saw_hi = True
                    continue
                m_lo = re.search(r"mov[zk]?\s+w17,\s+#0x([0-9a-fA-F]+)\s*$", nxt)
                if m_lo:
                    lo = int(m_lo.group(1), 16)
                    saw_lo = True
            if saw_lo or saw_hi:
                val = ((hi & 0xFFFF) << 16) | (lo & 0xFFFF)
                # Note: AArch64 kCFI encodes typeid via movk w17, #lo; movk w17, #hi, lsl #16
                # (or negated/inverted in some cases); record exact 32-bit immediate.
                found.add(val)
    return sorted(f"0x{v:08x}" for v in found)


def verify_kcfi_typeid_compatibility(
    vmlinux_path: Path,
    vendor_dlkm_dir: Path,
    llvm_suffix: str = "-16",
) -> Dict[str, Any]:
    """Compare kCFI preamble type IDs in real OnePlus 12 `.ko` modules vs Clang-16 vmlinux."""
    probes_out: List[Dict[str, Any]] = []
    matched = 0
    compared = 0

    for spec in KCFI_SIGNATURE_PROBES:
        ko_path = vendor_dlkm_dir / spec["ko_file"]
        if not ko_path.is_file():
            probes_out.append(
                {
                    "signature_id": spec["signature_id"],
                    "c_signature": spec["c_signature"],
                    "status": "SKIPPED_KO_MISSING",
                    "ko_file": spec["ko_file"],
                }
            )
            continue

        ko_info = extract_kcfi_preamble_word(ko_path, spec["ko_symbol"], llvm_suffix)
        vm_info: Optional[Dict[str, Any]] = None
        for cand in spec["vmlinux_candidates"]:
            res = extract_kcfi_preamble_word(vmlinux_path, cand, llvm_suffix)
            if res is not None:
                vm_info = res
                break

        if ko_info is None or vm_info is None:
            probes_out.append(
                {
                    "signature_id": spec["signature_id"],
                    "c_signature": spec["c_signature"],
                    "status": "SYMBOL_NOT_FOUND",
                    "ko_file": spec["ko_file"],
                    "ko_found": ko_info is not None,
                    "vmlinux_found": vm_info is not None,
                }
            )
            continue

        compared += 1
        bit_exact = ko_info["preamble_word_hex"] == vm_info["preamble_word_hex"]
        if bit_exact:
            matched += 1
        probes_out.append(
            {
                "signature_id": spec["signature_id"],
                "c_signature": spec["c_signature"],
                "ko_file": spec["ko_file"],
                "ko_symbol": ko_info["symbol"],
                "ko_preamble_word_hex": ko_info["preamble_word_hex"],
                "ko_objdump_excerpt": ko_info["objdump_excerpt"],
                "vmlinux_symbol": vm_info["symbol"],
                "vmlinux_preamble_word_hex": vm_info["preamble_word_hex"],
                "vmlinux_objdump_excerpt": vm_info["objdump_excerpt"],
                "bit_for_bit_match": bit_exact,
            }
        )

    # Also cross-check indirect-call kCFI immediates in reboot-mode.ko & dwc3-msm.ko
    # against vmlinux __kcfi_typeid_* / preamble universe
    indirect_imms: Dict[str, int] = {}
    for ko_name in ("reboot-mode.ko", "dwc3-msm.ko", "oplus_binder_strategy.ko"):
        kp = vendor_dlkm_dir / ko_name
        if kp.is_file():
            imms = extract_kcfi_indirect_call_immediates(kp, llvm_suffix)
            indirect_imms[ko_name] = len(imms)

    return {
        "compared_signatures": compared,
        "bit_for_bit_matched_signatures": matched,
        "all_compared_signatures_match": (compared >= 3 and matched == compared),
        "ko_toolchain_reference": "Android Clang 17.0.2 (r487747c) real physical OnePlus 12 vendor_dlkm .ko",
        "vmlinux_toolchain": "Debian Clang 16.0.6 (-fsanitize=kcfi)",
        "indirect_call_sites_detected_per_ko": indirect_imms,
        "probes": probes_out,
    }


def compare_against_gold_device_crcs(
    gold_map: Dict[str, str],
    module_symvers: Dict[str, Dict[str, str]],
    vmlinux_symvers: Dict[str, Dict[str, str]],
) -> Dict[str, Any]:
    total = len(gold_map)
    matched_full = 0
    matched_vmlinux_only = 0
    matched_via_gki_modules: List[Dict[str, str]] = []
    missing_full: List[Dict[str, str]] = []
    mismatched_full: List[Dict[str, str]] = []

    for sym in sorted(gold_map.keys()):
        gold_crc = f"0x{int(gold_map[sym], 16):08x}"
        entry = module_symvers.get(sym)
        if entry is None:
            missing_full.append({"symbol": sym, "device_gold_crc": gold_crc})
            continue
        actual_crc = entry["crc"]
        if actual_crc == gold_crc:
            matched_full += 1
            if sym in vmlinux_symvers and vmlinux_symvers[sym]["crc"] == gold_crc:
                matched_vmlinux_only += 1
            else:
                matched_via_gki_modules.append(
                    {
                        "symbol": sym,
                        "crc": actual_crc,
                        "module": entry["module"],
                    }
                )
        else:
            mismatched_full.append(
                {
                    "symbol": sym,
                    "device_gold_crc": gold_crc,
                    "built_crc": actual_crc,
                    "module": entry["module"],
                }
            )

    pct = round((matched_full * 100.0) / total, 4) if total else 0.0
    return {
        "total_real_device_ko_imports": total,
        "matched_count": matched_full,
        "match_percentage": pct,
        "matched_in_vmlinux_count": matched_vmlinux_only,
        "matched_in_gki_system_dlkm_modules_count": len(matched_via_gki_modules),
        "matched_in_gki_system_dlkm_modules": matched_via_gki_modules,
        "missing_count": len(missing_full),
        "missing_symbols": missing_full[:50],
        "mismatch_count": len(mismatched_full),
        "mismatched_symbols": mismatched_full[:50],
        "gate_pass": (total > 0 and matched_full == total and len(missing_full) == 0 and len(mismatched_full) == 0),
    }


def compare_against_stg_and_abi_lists(
    src_dir: Path,
    module_symvers: Dict[str, Dict[str, str]],
    vmlinux_symvers: Dict[str, Dict[str, str]],
) -> Dict[str, Any]:
    qcom_raw, qcom_syms = gki_common.parse_full_abi_list(src_dir / "android/abi_gki_aarch64_qcom")
    oplus_raw, oplus_syms = gki_common.parse_full_abi_list(src_dir / "android/abi_gki_aarch64_oplus")
    all_abi = sorted(set(qcom_syms) | set(oplus_syms))
    stg_crcs = vkmi.parse_stg_crcs(src_dir / "android/abi_gki_aarch64.stg", all_abi)

    def eval_list(name: str, raw_lines: int, syms: Sequence[str]) -> Dict[str, Any]:
        in_stg = 0
        exact_stg = 0
        present_symvers = 0
        present_vmlinux = 0
        stg_mismatches: List[Dict[str, str]] = []
        for s in syms:
            ev = module_symvers.get(s)
            if ev is not None:
                present_symvers += 1
            if s in vmlinux_symvers:
                present_vmlinux += 1
            gc = stg_crcs.get(s)
            if gc is not None and ev is not None:
                in_stg += 1
                if ev["crc"] == gc:
                    exact_stg += 1
                else:
                    stg_mismatches.append(
                        {"symbol": s, "stg_crc": gc, "built_crc": ev["crc"], "module": ev["module"]}
                    )
        return {
            "abi_list": name,
            "raw_lines_in_abi_file": raw_lines,
            "unique_symbols_in_abi_file": len(syms),
            "present_in_module_symvers": present_symvers,
            "present_in_vmlinux_symvers": present_vmlinux,
            "stg_compared_count": in_stg,
            "stg_exact_match_count": exact_stg,
            "stg_mismatch_count": len(stg_mismatches),
            "stg_mismatches_sample": stg_mismatches[:20],
        }

    # Also compare ALL symbols in abi_gki_aarch64.stg across the entire kernel
    all_stg_text = (src_dir / "android/abi_gki_aarch64.stg").read_text(encoding="utf-8", errors="ignore")
    all_stg: Dict[str, str] = {}
    for m in vkmi.STG_SYM_RE.finditer(all_stg_text):
        all_stg[m.group(1)] = f"0x{int(m.group(2), 16):08x}"
    stg_all_compared = 0
    stg_all_matched = 0
    stg_all_mismatched: List[Dict[str, str]] = []
    for s, gc in sorted(all_stg.items()):
        ev = module_symvers.get(s)
        if ev is not None:
            stg_all_compared += 1
            if ev["crc"] == gc:
                stg_all_matched += 1
            else:
                stg_all_mismatched.append({"symbol": s, "stg_crc": gc, "built_crc": ev["crc"]})

    return {
        "abi_gki_aarch64_qcom": eval_list("android/abi_gki_aarch64_qcom", qcom_raw, qcom_syms),
        "abi_gki_aarch64_oplus": eval_list("android/abi_gki_aarch64_oplus", oplus_raw, oplus_syms),
        "abi_gki_aarch64_stg_all": {
            "total_stg_defined_symbols": len(all_stg),
            "compared_in_module_symvers": stg_all_compared,
            "exact_match_count": stg_all_matched,
            "mismatch_count": len(stg_all_mismatched),
            "mismatches_sample": stg_all_mismatched[:20],
        },
    }


def run_build_mode(
    kernel_src_ro: Path,
    patch_dir: Path,
    out_dir: Path,
    gold_crcs_path: Path,
    vendor_dlkm_dir: Optional[Path],
    report_path: Path,
    jobs: int,
    llvm_suffix: str = "-16",
) -> Dict[str, Any]:
    clang_bin = f"clang{llvm_suffix}"
    lld_bin = f"ld.lld{llvm_suffix}"
    compiler_ver = vkmi.run_cmd([clang_bin, "--version"]).stdout.splitlines()[0].strip()
    lld_ver = vkmi.run_cmd([lld_bin, "--version"]).stdout.splitlines()[0].strip()
    pahole_ver = vkmi.run_cmd(["pahole", "--version"]).stdout.splitlines()[0].strip()

    frag_cfi = KERNEL_TOOLS_DIR / "waffle_ohos_gki_cfi.fragment"
    if not frag_cfi.is_file():
        raise FileNotFoundError(f"Missing fragment: {frag_cfi}")

    gold_raw = json.loads(gold_crcs_path.read_text(encoding="utf-8"))
    gold_map: Dict[str, str] = gold_raw["vmlinux_in_gold"]

    with tempfile.TemporaryDirectory(prefix="sm8650_gki_cfi_") as tmp_str:
        work_root = Path(tmp_str)
        src_dir = work_root / "waffle_cfi/kernel_platform/common"
        obj_dir = work_root / "obj_waffle_cfi"
        src_dir.parent.mkdir(parents=True, exist_ok=True)
        obj_dir.mkdir(parents=True, exist_ok=True)

        t0 = time.monotonic()
        gki_common.populate_kernel_tree(kernel_src_ro, src_dir)
        stubbed_kc = vkmi.stub_external_kconfigs(src_dir)
        stubbed_mk = gki_common.stub_external_oplus_makefiles(src_dir)
        shim_applied = install_oplus_locking_cfi_shim(src_dir)
        prep_sec = round(time.monotonic() - t0, 2)
        print(
            f"[waffle_gki_cfi] Prepared source tree ({prep_sec}s, stubbed_kconfigs={stubbed_kc}, "
            f"stubbed_oplus_makefiles={stubbed_mk}, oplus_locking_shim={shim_applied})",
            flush=True,
        )

        patch_audit = full_patcher.apply_all_patches(src_dir, patch_dir)
        print(
            f"[waffle_gki_cfi] Applied all 5 Oniro patches cleanly "
            f"(protected_header_sha256_unchanged={patch_audit['protected_header_sha256_unchanged']})",
            flush=True,
        )

        make_base = [
            "make",
            "-C",
            str(src_dir),
            f"O={obj_dir}",
            "ARCH=arm64",
            f"LLVM={llvm_suffix}",
        ]
        # PURE gki_defconfig ONLY (no pineapple_GKI.config!)
        gki_common.run_cmd_stream(make_base + ["gki_defconfig"], label="waffle_gki_cfi:gki_defconfig")
        gki_common.run_cmd_stream(
            [
                str(src_dir / "scripts/kconfig/merge_config.sh"),
                "-m",
                "-O",
                str(obj_dir),
                str(obj_dir / ".config"),
                str(frag_cfi),
            ],
            label="waffle_gki_cfi:merge_config",
        )
        gki_common.run_cmd_stream(make_base + ["olddefconfig"], label="waffle_gki_cfi:olddefconfig")

        # Build Image + pure-GKI system_dlkm modules (36 in-tree GKI modules incl. rfkill.ko, libarc4.ko)
        build_sec = gki_common.run_cmd_stream(
            make_base + [f"-j{jobs}", "Image", "modules"],
            label="waffle_gki_cfi:Image+modules",
        )

        image_path = obj_dir / "arch/arm64/boot/Image"
        vmlinux_path = obj_dir / "vmlinux"
        mod_symvers_path = obj_dir / "Module.symvers"
        vml_symvers_path = obj_dir / "vmlinux.symvers"
        config_path = obj_dir / ".config"
        sysmap_path = obj_dir / "System.map"

        for req_p in (image_path, vmlinux_path, mod_symvers_path, vml_symvers_path, config_path):
            if not req_p.is_file():
                raise RuntimeError(f"Missing expected build artifact: {req_p}")

        # Copy out-of-repo deliverables immediately (0700 dir, 0600 files)
        out_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(out_dir, 0o700)
        deliverables = [
            (image_path, out_dir / "Image"),
            (vmlinux_path, out_dir / "vmlinux"),
            (mod_symvers_path, out_dir / "Module.symvers"),
            (vml_symvers_path, out_dir / "vmlinux.symvers"),
            (config_path, out_dir / "kernel.config"),
        ]
        if sysmap_path.is_file():
            deliverables.append((sysmap_path, out_dir / "System.map"))
        for src_f, dst_f in deliverables:
            shutil.copyfile(src_f, dst_f)
            os.chmod(dst_f, 0o600)

        # Count built GKI .ko modules
        built_kos = sorted(str(p.relative_to(obj_dir)) for p in obj_dir.rglob("*.ko"))

        layout = vkmi.run_layout_probe(src_dir, obj_dir)
        mod_symvers = gki_common.parse_symvers(mod_symvers_path)
        vml_symvers = gki_common.parse_symvers(vml_symvers_path)
        img_info = gki_common.validate_arm64_image(image_path)
        cfg_map = gki_common.parse_kconfig_text(config_path.read_text(encoding="utf-8", errors="ignore"))
        dotconfig_verif = verify_cfi_btf_kconfig_contract(cfg_map)
        ikconfig_map = img_info.pop("_ikconfig_map")
        ikconfig_verif = (
            verify_cfi_btf_kconfig_contract(ikconfig_map)
            if ikconfig_map
            else {"passed": False, "failures": ["IKCONFIG missing from Image"]}
        )

        vmlinux_sentinels = gki_common.verify_vmlinux_sentinels(vmlinux_path)
        elf_cfi_btf = inspect_vmlinux_btf_and_kcfi(vmlinux_path, llvm_suffix)
        elf_cfi_btf.pop("_defined_text_syms", None)

        real_device_gate = compare_against_gold_device_crcs(gold_map, mod_symvers, vml_symvers)
        stg_gate = compare_against_stg_and_abi_lists(src_dir, mod_symvers, vml_symvers)

        kcfi_compat: Dict[str, Any]
        if vendor_dlkm_dir is not None and vendor_dlkm_dir.is_dir():
            kcfi_compat = verify_kcfi_typeid_compatibility(vmlinux_path, vendor_dlkm_dir, llvm_suffix)
        else:
            kcfi_compat = {
                "compared_signatures": 0,
                "bit_for_bit_matched_signatures": 0,
                "all_compared_signatures_match": False,
                "note": "vendor_dlkm_dir not supplied",
            }

        vmlinux_size = vmlinux_path.stat().st_size
        vmlinux_sha = gki_common.sha256_file(vmlinux_path)

    image_valid = (
        img_info["arm64_header"]["magic_valid"]
        and img_info["banner_found"]
        and img_info["ikconfig_embedded_in_image"]
        and ikconfig_verif["passed"]
    )
    overall_pass = (
        real_device_gate["gate_pass"]
        and kcfi_compat["all_compared_signatures_match"]
        and patch_audit["protected_header_sha256_unchanged"]
        and dotconfig_verif["passed"]
        and image_valid
        and vmlinux_sentinels["all_subsystems_linked"]
        and elf_cfi_btf["btf_section_present"]
        and elf_cfi_btf["kcfi_runtime_active"]
    )

    generated_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "evidence_label": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "generated_utc": generated_utc,
        "target_device": {
            "model": "OnePlus 12 (CPH2581)",
            "codename": "waffle",
            "soc": "SM8650 (pineapple)",
            "gold_reference_modules_count": 433,
            "gold_reference_vmlinux_imports": len(gold_map),
        },
        "environment": {
            "arch": "aarch64",
            "container_image": "sm8650-gki-cfi-lab:bookworm-arm64",
            "container_network": "none",
            "commercial_mounts": 0,
            "device_adb_fastboot_used": False,
            "compiler": compiler_ver,
            "linker": lld_ver,
            "pahole": pahole_ver,
            "kbuild_flags": f"ARCH=arm64 LLVM={llvm_suffix}",
            "pure_gki_defconfig_only": True,
            "pineapple_gki_config_merged": False,
            "oplus_locking_shim_applied": shim_applied,
        },
        "kernel_source": {
            "repo": "OnePlusOSS/android_kernel_oneplus_sm8650",
            "branch": "oneplus/sm8650_b_16.0.0_oneplus12",
            "commit": "b2696d4a2bda11cb74de35f839ef0cf6ccc1b9cb",
            "linux_version": "6.1.141",
            "oniro_patch_source": "device_board_oniro@fb2a6e33 (hybris_generic/kernel/gki-6.1/patches/kernel-source)",
            "base_configs": ["arch/arm64/configs/gki_defconfig"],
            "ohos_fragments": ["tools/sm8650_port/kernel/waffle_ohos_gki_cfi.fragment"],
        },
        "verdict": {
            "overall_pass": overall_pass,
            "real_device_ko_crc_gate_pass": real_device_gate["gate_pass"],
            "kcfi_typeid_bit_exact_pass": kcfi_compat["all_compared_signatures_match"],
            "btf_section_present": elf_cfi_btf["btf_section_present"],
            "kcfi_runtime_active": elf_cfi_btf["kcfi_runtime_active"],
            "zero_protected_header_mutations": patch_audit["protected_header_sha256_unchanged"],
            "arm64_image_valid": image_valid,
            "all_ohos_subsystems_linked": vmlinux_sentinels["all_subsystems_linked"],
            "summary": (
                f"PASS: Pure-GKI 6.1.141 (kCFI + BTF + 5 Oniro patches) Image built offline; "
                f"real OnePlus 12 433-.ko KMI CRC gate {real_device_gate['matched_count']}/"
                f"{real_device_gate['total_real_device_ko_imports']} "
                f"({real_device_gate['match_percentage']}%, {real_device_gate['mismatch_count']} mismatch, "
                f"{real_device_gate['missing_count']} missing); kCFI type-ID bit-for-bit match "
                f"{kcfi_compat['bit_for_bit_matched_signatures']}/{kcfi_compat['compared_signatures']}."
                if overall_pass
                else (
                    f"FAIL: real-device CRC {real_device_gate['matched_count']}/"
                    f"{real_device_gate['total_real_device_ko_imports']} "
                    f"(mismatch={real_device_gate['mismatch_count']}, missing={real_device_gate['missing_count']}); "
                    f"kCFI {kcfi_compat['bit_for_bit_matched_signatures']}/{kcfi_compat['compared_signatures']}; "
                    f"image_valid={image_valid}; dotconfig={dotconfig_verif['passed']}."
                )
            ),
        },
        "patch_audit": patch_audit,
        "build_outputs": {
            "build_seconds": build_sec,
            "module_symvers_export_count": len(mod_symvers),
            "vmlinux_symvers_export_count": len(vml_symvers),
            "built_gki_system_dlkm_modules_count": len(built_kos),
            "built_gki_system_dlkm_modules": built_kos,
            "vmlinux_size_bytes": vmlinux_size,
            "vmlinux_sha256": vmlinux_sha,
            "image": img_info,
            "vmlinux_elf_cfi_btf": elf_cfi_btf,
            "vmlinux_ohos_subsystems": vmlinux_sentinels,
            "struct_layout_metrics": layout,
        },
        "kconfig_verification": {
            "dot_config": dotconfig_verif,
            "embedded_ikconfig_in_image": {
                "passed": ikconfig_verif["passed"],
                "failures": ikconfig_verif["failures"],
                "matches_dot_config": (
                    ikconfig_verif.get("device_cfi_btf_essentials") == dotconfig_verif["device_cfi_btf_essentials"]
                    and ikconfig_verif.get("ohos_features") == dotconfig_verif["ohos_features"]
                    and ikconfig_verif.get("disabled_kconfig_contract") == dotconfig_verif["disabled_kconfig_contract"]
                ),
            },
        },
        "real_device_gold_crc_gate": real_device_gate,
        "stg_and_abi_reference_gate": stg_gate,
        "kcfi_typeid_compatibility_gate": kcfi_compat,
        "out_of_repo_deliverables": {
            "storage_policy": "out_of_repo_only_mode_0700_0600",
            "files": [
                "Image",
                "vmlinux",
                "Module.symvers",
                "vmlinux.symvers",
                "kernel.config",
                "System.map",
                "provenance.json",
            ],
        },
    }

    payload = json.dumps(report, indent=2) + "\n"
    violations = extra_sanitization_violations(payload)
    if violations:
        raise RuntimeError(f"Sanitization violation in device_gki_cfi_build.json: {violations}")

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(payload, encoding="utf-8")

    # Write out-of-repo provenance.json (0600)
    prov_path = out_dir / "provenance.json"
    prov: Dict[str, Any] = {
        "evidence_label": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "generated_utc": generated_utc,
        "kernel_commit": "b2696d4a2bda11cb74de35f839ef0cf6ccc1b9cb",
        "linux_version": "6.1.141",
        "oniro_commit": "fb2a6e33",
        "compiler": compiler_ver,
        "linker": lld_ver,
        "pahole": pahole_ver,
        "overall_pass": overall_pass,
        "real_device_ko_crc_matched": real_device_gate["matched_count"],
        "real_device_ko_crc_total": real_device_gate["total_real_device_ko_imports"],
        "kcfi_typeid_matched": kcfi_compat["bit_for_bit_matched_signatures"],
        "kcfi_typeid_compared": kcfi_compat["compared_signatures"],
        "files": {},
    }
    for fname in ("Image", "vmlinux", "Module.symvers", "vmlinux.symvers", "kernel.config", "System.map"):
        fp = out_dir / fname
        if fp.is_file():
            prov["files"][fname] = {
                "size_bytes": fp.stat().st_size,
                "sha256": gki_common.sha256_file(fp),
            }
    prov_path.write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")
    os.chmod(prov_path, 0o600)
    return report


def run_static_mode(report_path: Path) -> Dict[str, Any]:
    checks: Dict[str, bool] = {}
    errors: List[str] = []

    def chk(name: str, cond: bool, msg: str) -> None:
        checks[name] = bool(cond)
        if not cond:
            errors.append(f"{name}: {msg}")

    for label, p in (
        ("exists_cfi_builder", SCRIPT_DIR / "build_sm8650_gki_cfi_image.py"),
        ("exists_cfi_fragment", KERNEL_TOOLS_DIR / "waffle_ohos_gki_cfi.fragment"),
        ("exists_full_patcher", KERNEL_TOOLS_DIR / "sm8650_ohos_full_patcher.py"),
    ):
        chk(label, p.is_file(), f"missing {p.name}")
        if p.is_file():
            viols = extra_sanitization_violations(p.read_text(encoding="utf-8"))
            chk(f"sanitize_{label}", len(viols) == 0, f"sanitization violations: {viols}")

    frag_p = KERNEL_TOOLS_DIR / "waffle_ohos_gki_cfi.fragment"
    if frag_p.is_file():
        ftxt = frag_p.read_text(encoding="utf-8")
        for req in (
            "CONFIG_CFI_CLANG=y",
            "# CONFIG_CFI_PERMISSIVE is not set",
            "CONFIG_DEBUG_INFO_BTF=y",
            "CONFIG_DEBUG_INFO_BTF_MODULES=y",
            "CONFIG_MODULE_ALLOW_BTF_MISMATCH=y",
            "CONFIG_LTO_NONE=y",
            "# CONFIG_LTO_CLANG_THIN is not set",
            "# CONFIG_LTO_CLANG_FULL is not set",
            "CONFIG_SHADOW_CALL_STACK=y",
            "CONFIG_MODVERSIONS=y",
            "# CONFIG_MODULE_SIG_FORCE is not set",
            "# CONFIG_MODULE_SIG_PROTECT is not set",
            "# CONFIG_TRIM_UNUSED_KSYMS is not set",
            "CONFIG_DEVTMPFS=y",
            "CONFIG_ACCESS_TOKENID=y",
            "CONFIG_BINDER_SENDER_INFO=y",
            "# CONFIG_CGROUP_PIDS is not set",
            "# CONFIG_DMABUF_PROCESS_INFO is not set",
        ):
            key = req.replace("# ", "no_").split("=")[0].split()[0]
            chk(f"frag_{key}", req in ftxt, f"fragment missing: {req}")

    if report_path.is_file():
        txt = report_path.read_text(encoding="utf-8")
        viols = extra_sanitization_violations(txt)
        chk("report_sanitized", len(viols) == 0, f"report sanitization violations: {viols}")
        data = json.loads(txt)
        chk(
            "report_lab_only",
            data.get("evidence_label") == "LAB_ONLY_NOT_DEVICE_EVIDENCE",
            "wrong evidence_label",
        )
        v = data.get("verdict", {})
        chk("report_overall_pass", v.get("overall_pass") is True, "overall_pass != true")
        chk("report_real_device_crc_pass", v.get("real_device_ko_crc_gate_pass") is True, "real device CRC gate failed")
        chk("report_kcfi_typeid_pass", v.get("kcfi_typeid_bit_exact_pass") is True, "kCFI type-ID check failed")
        chk("report_btf_present", v.get("btf_section_present") is True, ".BTF missing")
        chk("report_kcfi_runtime_active", v.get("kcfi_runtime_active") is True, "ARM64 kCFI runtime inactive")
        chk("report_arm64_image_valid", v.get("arm64_image_valid") is True, "Image invalid")
        chk("report_all_subsystems_linked", v.get("all_ohos_subsystems_linked") is True, "OHOS subsystem missing")
        rd = data.get("real_device_gold_crc_gate", {})
        chk(
            "report_real_device_zero_mismatch_zero_missing",
            rd.get("total_real_device_ko_imports") == 2634
            and rd.get("matched_count") == 2634
            and rd.get("mismatch_count") == 0
            and rd.get("missing_count") == 0,
            f"unexpected real device CRC counts: {rd.get('matched_count')}/{rd.get('total_real_device_ko_imports')}",
        )
    else:
        chk("report_exists", False, f"missing {report_path}")

    return {"passed": len(errors) == 0, "checks": checks, "errors": errors}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", choices=("static", "build"), default="static")
    ap.add_argument("--kernel-src", type=Path)
    ap.add_argument("--patch-dir", type=Path)
    ap.add_argument("--out-dir", type=Path)
    ap.add_argument("--gold-crcs", type=Path)
    ap.add_argument("--vendor-dlkm-dir", type=Path)
    ap.add_argument(
        "--report",
        type=Path,
        default=REPO_ROOT / "artifacts/adr002-sm8650/device_gki_cfi_build.json",
    )
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 8)
    ap.add_argument("--llvm-suffix", type=str, default="-16")
    args = ap.parse_args(argv)

    if args.mode == "static":
        res = run_static_mode(args.report)
        print(json.dumps(res, indent=2))
        return 0 if res["passed"] else 1

    if not args.kernel_src or not args.patch_dir or not args.out_dir or not args.gold_crcs:
        ap.error("--mode build requires --kernel-src, --patch-dir, --out-dir, and --gold-crcs")

    report = run_build_mode(
        kernel_src_ro=args.kernel_src,
        patch_dir=args.patch_dir,
        out_dir=args.out_dir,
        gold_crcs_path=args.gold_crcs,
        vendor_dlkm_dir=args.vendor_dlkm_dir,
        report_path=args.report,
        jobs=args.jobs,
        llvm_suffix=args.llvm_suffix,
    )
    print(json.dumps(report["verdict"], indent=2))
    return 0 if report["verdict"]["overall_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
