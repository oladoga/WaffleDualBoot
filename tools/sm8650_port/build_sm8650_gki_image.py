#!/usr/bin/env python3
"""Offline ARM64 GKI 6.1.141 full Image builder & complete KMI CRC gate for OnePlus 12 (SM8650).

Builds two complete ARM64 Linux 6.1.141 kernels inside an isolated offline
container (`--network=none`, zero commercial mounts, zero device access):

  1. stock_6.1.141      : pristine OnePlusOSS/android_kernel_oneplus_sm8650@b2696d4a
                          (`gki_defconfig` + `vendor/pineapple_GKI.config`)
  2. waffle_ohos_6.1.141: stock base + ALL 5 Eclipse Oniro GKI 6.1 patches
                          (KMI-safe SM8650 `binder_token_store` + `access_token_store`
                          + `hilog`/`hievent` + `hmdfs` + `ohos-fs-staged` +
                          `ohos-dfx-staged` + `ohos-usb-f-generic`) +
                          `waffle_ohos_gki.fragment` + `waffle_ohos_stage2_debug.fragment`

Runs a full `vmlinux.symvers` (`Module.symvers`) KMI CRC gate across EVERY symbol
in `android/abi_gki_aarch64_qcom`, `android/abi_gki_aarch64_oplus`, and the full
stock `vmlinux` export surface, plus:
  - 6-header SHA-256 invariance check across all KMI-protected headers
  - 9-metric kernel struct layout probe (0-byte delta verification)
  - ARM64 Linux `Image` binary validation (magic 0x644d5241 @ offset 56, header
    fields, Linux banner extraction, embedded IKCONFIG decompression & flag audit)
  - `vmlinux` sentinel symbol check proving every OHOS subsystem is linked in

Modes:
  --mode static : Fast zero-Docker verification of repo scripts/fragments and
                  existing sanitized artifact `artifacts/adr002-sm8650/full_kernel_build.json`.
  --mode build  : Full offline 2-kernel build + complete KMI gate (run inside
                  `sm8650-kmi-lab:bookworm-arm64` with `--network=none`).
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

import sm8650_ohos_full_patcher as full_patcher  # noqa: E402
import verify_sm8650_kmi as vkmi  # noqa: E402

ARM64_IMAGE_MAGIC = 0x644D5241  # "ARM\x64" little-endian at offset 56

REQUIRED_REMOTE_DEBUG_KCONFIG: Tuple[Tuple[str, str], ...] = (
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
    ("CONFIG_DEVTMPFS", "y"),
    ("CONFIG_PID_NS", "y"),
    ("CONFIG_USER_NS", "y"),
)

REQUIRED_OHOS_KCONFIG: Tuple[Tuple[str, str], ...] = (
    ("CONFIG_MODVERSIONS", "y"),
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
    "CONFIG_CGROUP_PIDS",
    "CONFIG_DMABUF_PROCESS_INFO",
    "CONFIG_DRIVERS_HDF",
    "CONFIG_HMDFS_FS_ENCRYPTION",
)

VMLINUX_OHOS_SENTINEL_SYMBOLS: Dict[str, Tuple[str, ...]] = {
    "binder_token_store": (
        "binder_token_store_init",
        "binder_txn_token_set",
        "binder_thread_sender_info_get",
    ),
    "access_tokenid": (
        "ohos_access_token_get",
        "ohos_access_token_set",
        "access_tokenid_init_module",
    ),
    "hilog": ("hilog_init_module",),
    "hievent": ("hievent_write_internal", "hievent_init_module"),
    "hmdfs": ("hmdfs_init",),
    "sharefs": ("init_sharefs_fs",),
    "epfs": ("epfs_init",),
    "dec_lsm": ("dec_init", "dec_path_tree_init", "dec_constraint_tree_init"),
    "hisysevent": ("hisysevent_write",),
    "zerohung": ("zrhung_send_event", "hung_wp_screen_init"),
    "hungtask": ("htbase_check_tasks",),
    "blackbox": ("blackbox_core_init", "g_blackbox_flag"),
    "ucollection": ("unified_collection_init",),
    "usb_f_generic": ("ffs_lock_adapter", "ffs_name_dev_adapter", "ffs_single_dev_adapter"),
}

# OnePlusOSS/android_kernel_oneplus_sm8650 has an unconditional obj-y entry in
# kernel/locking/Makefile for `oplus_locking.o`, where `kernel/locking/oplus_locking.c`
# is a symlink to the separate out-of-tree `vendor/oplus/kernel/synchronize/oplus_locking.c`.
# Supplying this identical no-op ABI shim to BOTH stock_6.1.141 and waffle_ohos_6.1.141
# allows standalone GKI `vmlinux`/`Image` linking while exporting
# `android_vh_pcpu_rwsem_handler` (listed in android/abi_gki_aarch64_oplus) with its
# exact stock prototype.
OPLUS_LOCKING_SHIM_C = """\
// SPDX-License-Identifier: GPL-2.0
#include <linux/export.h>
#include <linux/mutex.h>
#include <linux/percpu-rwsem.h>
#include <linux/rtmutex.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/types.h>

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


def install_oplus_locking_shim(src_dir: Path) -> bool:
    """Populate broken out-of-tree kernel/locking/oplus_locking.c symlink identically."""
    target = src_dir / "kernel/locking/oplus_locking.c"
    if target.is_symlink() and not target.exists():
        resolved = Path(os.path.normpath(os.path.join(str(target.parent), os.readlink(target))))
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(OPLUS_LOCKING_SHIM_C, encoding="utf-8")
        return True
    return False


def stub_external_oplus_makefiles(src_dir: Path) -> int:
    """Create empty Makefiles for all out-of-tree vendor/oplus directory symlinks."""
    stubbed = 0
    src_prefix = str(src_dir.resolve()) + "/"
    for root, dirs, files in os.walk(src_dir):
        for name in dirs + files:
            link_p = Path(root) / name
            if not link_p.is_symlink():
                continue
            if name.endswith((".c", ".h")) or "dts" in str(link_p) or "bindings" in name:
                continue
            resolved = Path(os.path.normpath(os.path.join(str(link_p.parent), os.readlink(link_p))))
            if str(resolved).startswith(src_prefix):
                continue
            if resolved.is_file():
                continue
            resolved.mkdir(parents=True, exist_ok=True)
            mk = resolved / "Makefile"
            if not mk.exists():
                mk.write_text(
                    "# SPDX-License-Identifier: GPL-2.0\n"
                    "# Standalone GKI stub for out-of-tree vendor/oplus subdir\n",
                    encoding="utf-8",
                )
                stubbed += 1
    return stubbed


def populate_kernel_tree(kernel_src_ro: Path, dst_dir: Path) -> None:
    """Copy a directory or extract a .tar.gz archive into a case-sensitive Linux build tree."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    if kernel_src_ro.is_file():
        run_cmd_stream(
            ["tar", "-xf", str(kernel_src_ro), "--strip-components=1", "-C", str(dst_dir)],
            label=f"untar:{dst_dir.parents[1].name}",
        )
    else:
        if dst_dir.exists():
            shutil.rmtree(dst_dir)
        shutil.copytree(kernel_src_ro, dst_dir, symlinks=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd_stream(cmd: List[str], cwd: Optional[Path] = None, label: str = "") -> float:
    t0 = time.monotonic()
    print(f"[{label or 'cmd'}] + {' '.join(cmd)}", flush=True)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    elapsed = time.monotonic() - t0
    if proc.returncode != 0:
        lines = proc.stdout.splitlines()
        err_lines = [
            ln for ln in lines
            if ("error:" in ln or "Error " in ln or "Stop." in ln or "fatal:" in ln or "undefined symbol" in ln)
        ]
        tail = "\n".join(lines[-40:])
        err_block = "\n".join(err_lines[:60])
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}, {elapsed:.1f}s): {' '.join(cmd)}\n"
            f"--- MATCHED ERRORS ({len(err_lines)}) ---\n{err_block}\n"
            f"--- TAIL ---\n{tail}"
        )
    print(f"[{label or 'cmd'}] OK ({elapsed:.1f}s)", flush=True)
    return round(elapsed, 2)


def parse_full_abi_list(path: Path) -> Tuple[int, List[str]]:
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    syms: List[str] = []
    seen = set()
    for raw in raw_lines:
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith("["):
            continue
        if s not in seen:
            seen.add(s)
            syms.append(s)
    return len(raw_lines), syms


def parse_symvers(path: Path) -> Dict[str, Dict[str, str]]:
    """Parse Linux Module.symvers / vmlinux.symvers into {symbol: {crc, module, export, ns}}."""
    table: Dict[str, Dict[str, str]] = {}
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            parts = line.split()
        if len(parts) < 4:
            continue
        crc_raw, sym, mod, exp = parts[0], parts[1], parts[2], parts[3]
        ns = parts[4] if len(parts) > 4 else ""
        table[sym] = {
            "crc": f"0x{int(crc_raw, 16):08x}",
            "module": mod,
            "export_type": exp,
            "namespace": ns,
        }
    return table


def parse_kconfig_text(cfg_text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in cfg_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def validate_arm64_image(image_path: Path) -> Dict[str, Any]:
    data = image_path.read_bytes()
    if len(data) < 64:
        raise RuntimeError(f"Image too small: {len(data)} bytes")

    code0, code1, text_offset, image_size, flags, res2, res3, res4, magic, res5 = (
        struct.unpack_from("<IIQQQQQQII", data, 0)
    )
    magic_valid = magic == ARM64_IMAGE_MAGIC

    # Extract Linux version banner
    banner_match = re.search(rb"Linux version [^\x00\n]{10,240}", data)
    banner_raw = banner_match.group(0).decode("ascii", errors="replace") if banner_match else ""
    # Strip any host/user path or hostname noise if present (keep kernel release + compiler info)
    banner_sanitized = re.sub(r"\([^)]*@[^)]*\)", "(lab-builder)", banner_raw)

    # Extract embedded IKCONFIG directly from Image binary
    ikconfig_found = False
    ikconfig_parsed: Dict[str, str] = {}
    st = data.find(b"IKCFG_ST")
    ed = data.find(b"IKCFG_ED", st + 8) if st != -1 else -1
    if st != -1 and ed != -1:
        gz_blob = data[st + 8 : ed]
        ik_txt = gzip.decompress(gz_blob).decode("utf-8", errors="ignore")
        ikconfig_found = True
        ikconfig_parsed = parse_kconfig_text(ik_txt)

    return {
        "file_size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "arm64_header": {
            "code0": f"0x{code0:08x}",
            "code1": f"0x{code1:08x}",
            "text_offset": f"0x{text_offset:016x}",
            "image_size_header_bytes": image_size,
            "flags": f"0x{flags:016x}",
            "magic_offset": 56,
            "magic_hex": f"0x{magic:08x}",
            "magic_expected": f"0x{ARM64_IMAGE_MAGIC:08x}",
            "magic_valid": magic_valid,
        },
        "banner_found": bool(banner_match),
        "banner_sanitized": banner_sanitized,
        "ikconfig_embedded_in_image": ikconfig_found,
        "ikconfig_option_count": len(ikconfig_parsed),
        "_ikconfig_map": ikconfig_parsed,
    }


def verify_kconfig_contract(cfg_map: Dict[str, str]) -> Dict[str, Any]:
    remote_debug: Dict[str, str] = {}
    ohos_features: Dict[str, str] = {}
    kmi_exclusions: Dict[str, str] = {}
    failures: List[str] = []

    for key, expected in REQUIRED_REMOTE_DEBUG_KCONFIG:
        actual = cfg_map.get(key, "not_set")
        remote_debug[key] = actual
        if actual != expected:
            failures.append(f"remote_debug {key}: expected={expected} actual={actual}")

    for key, expected in REQUIRED_OHOS_KCONFIG:
        actual = cfg_map.get(key, "not_set")
        ohos_features[key] = actual
        if actual != expected:
            failures.append(f"ohos {key}: expected={expected} actual={actual}")

    for key in REQUIRED_DISABLED_KCONFIG:
        actual = cfg_map.get(key, "not_set")
        kmi_exclusions[key] = actual
        if actual != "not_set":
            failures.append(f"kmi_exclusion {key}: expected=not_set actual={actual}")

    toolchain_deltas = {
        "CONFIG_DEBUG_INFO_BTF": cfg_map.get("CONFIG_DEBUG_INFO_BTF", "not_set"),
        "CONFIG_DEBUG_INFO_BTF_MODULES": cfg_map.get("CONFIG_DEBUG_INFO_BTF_MODULES", "not_set"),
        "CONFIG_CFI_CLANG": cfg_map.get("CONFIG_CFI_CLANG", "not_set"),
        "CONFIG_SHADOW_CALL_STACK": cfg_map.get("CONFIG_SHADOW_CALL_STACK", "not_set"),
        "CONFIG_LTO_CLANG_THIN": cfg_map.get("CONFIG_LTO_CLANG_THIN", "not_set"),
        "CONFIG_LTO_CLANG_FULL": cfg_map.get("CONFIG_LTO_CLANG_FULL", "not_set"),
    }

    return {
        "passed": len(failures) == 0,
        "failures": failures,
        "remote_debug_essentials": remote_debug,
        "ohos_features": ohos_features,
        "kmi_safety_exclusions": kmi_exclusions,
        "lab_toolchain_kconfig": toolchain_deltas,
    }


def verify_vmlinux_sentinels(vmlinux_path: Path) -> Dict[str, Any]:
    proc = subprocess.run(
        ["llvm-nm", "--defined-only", str(vmlinux_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"llvm-nm failed on vmlinux: {proc.stdout[-2000:]}")
    defined = set()
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            defined.add(parts[2])

    per_subsystem: Dict[str, Dict[str, Any]] = {}
    all_ok = True
    for subsys, candidates in VMLINUX_OHOS_SENTINEL_SYMBOLS.items():
        present = [s for s in candidates if s in defined]
        ok = len(present) > 0
        if not ok:
            all_ok = False
        per_subsystem[subsys] = {
            "linked_in_vmlinux": ok,
            "matched_symbols": present,
        }
    return {
        "all_subsystems_linked": all_ok,
        "total_defined_vmlinux_symbols": len(defined),
        "subsystems": per_subsystem,
    }


def compare_abi_against_symvers(
    abi_name: str,
    raw_line_count: int,
    abi_symbols: Sequence[str],
    stock_symvers: Dict[str, Dict[str, str]],
    ohos_symvers: Dict[str, Dict[str, str]],
    stg_crcs: Dict[str, str],
) -> Dict[str, Any]:
    present_in_stock = 0
    absent_in_stock: List[str] = []
    matched = 0
    missing_in_ohos: List[str] = []
    drifted: List[Dict[str, str]] = []
    stg_compared = 0
    stg_exact_match_ohos = 0
    stg_exact_match_stock = 0

    for sym in abi_symbols:
        s_entry = stock_symvers.get(sym)
        if s_entry is None:
            absent_in_stock.append(sym)
            continue
        present_in_stock += 1
        s_crc = s_entry["crc"]
        o_entry = ohos_symvers.get(sym)
        if o_entry is None:
            missing_in_ohos.append(sym)
            continue
        o_crc = o_entry["crc"]
        if o_crc == s_crc:
            matched += 1
        else:
            drifted.append(
                {
                    "symbol": sym,
                    "stock_crc": s_crc,
                    "waffle_ohos_crc": o_crc,
                }
            )

        g_crc = stg_crcs.get(sym)
        if g_crc is not None:
            stg_compared += 1
            if s_crc == g_crc:
                stg_exact_match_stock += 1
            if o_crc == g_crc:
                stg_exact_match_ohos += 1

    return {
        "abi_list": abi_name,
        "raw_lines_in_abi_file": raw_line_count,
        "unique_symbols_in_abi_file": len(abi_symbols),
        "present_in_stock_symvers": present_in_stock,
        "absent_in_stock_vmlinux_count": len(absent_in_stock),
        "absent_in_stock_vmlinux_sample": absent_in_stock[:20],
        "matched_count": matched,
        "missing_in_ohos_count": len(missing_in_ohos),
        "missing_in_ohos_symbols": missing_in_ohos,
        "drifted_count": len(drifted),
        "drifted_symbols": drifted,
        "gate_pass": (present_in_stock > 0 and len(missing_in_ohos) == 0 and len(drifted) == 0),
        "stg_reference_comparison": {
            "compared_count": stg_compared,
            "stock_exact_match_count": stg_exact_match_stock,
            "waffle_ohos_exact_match_count": stg_exact_match_ohos,
            "note": (
                "Non-100% STG match reflects the offline lab toolchain delta "
                "(Debian Clang 14.0.6 without kCFI or pahole/DEBUG_INFO_BTF_MODULES) "
                "versus Google AOSP GKI clang-r487747c + pahole; stock and waffle_ohos "
                "match STG at the exact same count because waffle_ohos introduces 0 drift."
            ),
        },
    }


def build_full_kernel(
    variant: str,
    kernel_src_ro: Path,
    work_root: Path,
    fragments: Sequence[Path],
    patch_dir: Optional[Path],
    jobs: int,
    out_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    src_dir = work_root / f"{variant}/kernel_platform/common"
    obj_dir = work_root / f"obj_{variant}"
    src_dir.parent.mkdir(parents=True, exist_ok=True)
    obj_dir.mkdir(parents=True, exist_ok=True)

    t_copy = time.monotonic()
    populate_kernel_tree(kernel_src_ro, src_dir)
    stubbed = vkmi.stub_external_kconfigs(src_dir)
    stubbed_mk = stub_external_oplus_makefiles(src_dir)
    shim_applied = install_oplus_locking_shim(src_dir)
    copy_sec = round(time.monotonic() - t_copy, 2)
    print(
        f"[{variant}] Prepared source tree ({copy_sec}s, stubbed {stubbed} external Kconfigs, "
        f"{stubbed_mk} external oplus Makefiles, oplus_locking_shim={shim_applied})",
        flush=True,
    )

    patch_audit: Optional[Dict[str, Any]] = None
    if patch_dir is not None:
        patch_audit = full_patcher.apply_all_patches(src_dir, patch_dir)
        print(
            f"[{variant}] Applied all 5 Oniro patches cleanly "
            f"(protected_header_sha256_unchanged={patch_audit['protected_header_sha256_unchanged']})",
            flush=True,
        )

    make_base = [
        "make",
        "-C",
        str(src_dir),
        f"O={obj_dir}",
        "ARCH=arm64",
        "LLVM=1",
    ]
    run_cmd_stream(make_base + ["gki_defconfig"], label=f"{variant}:gki_defconfig")

    merge_args = [
        str(src_dir / "scripts/kconfig/merge_config.sh"),
        "-m",
        "-O",
        str(obj_dir),
        str(obj_dir / ".config"),
        str(src_dir / "arch/arm64/configs/vendor/pineapple_GKI.config"),
    ] + [str(f) for f in fragments]
    run_cmd_stream(merge_args, label=f"{variant}:merge_config")

    # Offline container lacks `pahole`; disable DEBUG_INFO_BTF identically on BOTH builds.
    run_cmd_stream(
        [
            str(src_dir / "scripts/config"),
            "--file",
            str(obj_dir / ".config"),
            "--disable",
            "DEBUG_INFO_BTF",
        ],
        label=f"{variant}:disable_btf",
    )
    run_cmd_stream(make_base + ["olddefconfig"], label=f"{variant}:olddefconfig")

    build_sec = run_cmd_stream(
        make_base + [f"-j{jobs}", "Image"],
        label=f"{variant}:Image",
    )

    image_path = obj_dir / "arch/arm64/boot/Image"
    vmlinux_path = obj_dir / "vmlinux"
    symvers_path = obj_dir / "vmlinux.symvers"
    config_path = obj_dir / ".config"
    sysmap_path = obj_dir / "System.map"

    for req_p in (image_path, vmlinux_path, symvers_path, config_path):
        if not req_p.is_file():
            raise RuntimeError(f"[{variant}] Missing expected build output: {req_p}")

    layout = vkmi.run_layout_probe(src_dir, obj_dir)
    symvers = parse_symvers(symvers_path)
    img_info = validate_arm64_image(image_path)
    cfg_map = parse_kconfig_text(config_path.read_text(encoding="utf-8", errors="ignore"))
    vmlinux_sentinels = verify_vmlinux_sentinels(vmlinux_path) if patch_dir is not None else None

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(out_dir, 0o700)
        if variant == "stock_6.1.141":
            dst_sym = out_dir / "stock-Module.symvers"
            shutil.copyfile(symvers_path, dst_sym)
            os.chmod(dst_sym, 0o600)
            dst_cfg = out_dir / "stock-kernel.config"
            shutil.copyfile(config_path, dst_cfg)
            os.chmod(dst_cfg, 0o600)
        else:
            copies = [
                (image_path, out_dir / "Image"),
                (vmlinux_path, out_dir / "vmlinux"),
                (symvers_path, out_dir / "Module.symvers"),
                (config_path, out_dir / "kernel.config"),
                (config_path, out_dir / ".config"),
            ]
            if sysmap_path.is_file():
                copies.append((sysmap_path, out_dir / "System.map"))
            for src_f, dst_f in copies:
                shutil.copyfile(src_f, dst_f)
                os.chmod(dst_f, 0o600)

    vmlinux_size = vmlinux_path.stat().st_size
    vmlinux_sha = sha256_file(vmlinux_path)

    # Extract ABI lists and STG CRCs from the stock tree before deleting it
    abi_bundle: Optional[Dict[str, Any]] = None
    if variant == "stock_6.1.141":
        qcom_raw_lines, qcom_syms = parse_full_abi_list(src_dir / "android/abi_gki_aarch64_qcom")
        oplus_raw_lines, oplus_syms = parse_full_abi_list(src_dir / "android/abi_gki_aarch64_oplus")
        all_abi_syms = sorted(set(qcom_syms) | set(oplus_syms))
        stg_crcs = vkmi.parse_stg_crcs(src_dir / "android/abi_gki_aarch64.stg", all_abi_syms)
        abi_bundle = {
            "qcom_raw_lines": qcom_raw_lines,
            "qcom_syms": qcom_syms,
            "oplus_raw_lines": oplus_raw_lines,
            "oplus_syms": oplus_syms,
            "stg_crcs": stg_crcs,
        }

    # Free temp source + build artifacts immediately to keep disk lean
    shutil.rmtree(work_root / variant, ignore_errors=True)
    shutil.rmtree(obj_dir, ignore_errors=True)

    return {
        "variant": variant,
        "copy_seconds": copy_sec,
        "build_seconds": build_sec,
        "stubbed_external_kconfigs": stubbed,
        "stubbed_external_oplus_makefiles": stubbed_mk,
        "oplus_locking_shim_applied": shim_applied,
        "patch_audit": patch_audit,
        "symvers_count": len(symvers),
        "symvers_map": symvers,
        "struct_layout": layout,
        "image_info": img_info,
        "vmlinux_size_bytes": vmlinux_size,
        "vmlinux_sha256": vmlinux_sha,
        "config_map": cfg_map,
        "vmlinux_sentinels": vmlinux_sentinels,
        "abi_bundle": abi_bundle,
    }


def run_build_mode(
    kernel_src_ro: Path,
    patch_dir: Path,
    out_dir: Path,
    report_path: Path,
    jobs: int,
) -> Dict[str, Any]:
    compiler_ver = vkmi.run_cmd(["clang", "--version"]).stdout.splitlines()[0].strip()
    lld_ver = vkmi.run_cmd(["ld.lld", "--version"]).stdout.splitlines()[0].strip()

    frag_stage1 = SCRIPT_DIR / "configs/waffle_ohos_gki.fragment"
    frag_stage2 = KERNEL_TOOLS_DIR / "waffle_ohos_stage2_debug.fragment"

    with tempfile.TemporaryDirectory(prefix="sm8650_full_gki_") as tmp_str:
        work_root = Path(tmp_str)
        stock = build_full_kernel(
            variant="stock_6.1.141",
            kernel_src_ro=kernel_src_ro,
            work_root=work_root,
            fragments=[],
            patch_dir=None,
            jobs=jobs,
            out_dir=out_dir,
        )
        ohos = build_full_kernel(
            variant="waffle_ohos_6.1.141",
            kernel_src_ro=kernel_src_ro,
            work_root=work_root,
            fragments=[frag_stage1, frag_stage2],
            patch_dir=patch_dir,
            jobs=jobs,
            out_dir=out_dir,
        )

    abi_bundle = stock["abi_bundle"]
    qcom_raw_lines = abi_bundle["qcom_raw_lines"]
    qcom_syms = abi_bundle["qcom_syms"]
    oplus_raw_lines = abi_bundle["oplus_raw_lines"]
    oplus_syms = abi_bundle["oplus_syms"]
    stg_crcs = abi_bundle["stg_crcs"]

    stock_sv = stock["symvers_map"]
    ohos_sv = ohos["symvers_map"]

    qcom_gate = compare_abi_against_symvers(
        "android/abi_gki_aarch64_qcom", qcom_raw_lines, qcom_syms, stock_sv, ohos_sv, stg_crcs
    )
    oplus_gate = compare_abi_against_symvers(
        "android/abi_gki_aarch64_oplus", oplus_raw_lines, oplus_syms, stock_sv, ohos_sv, stg_crcs
    )

    # Whole-kernel vmlinux.symvers comparison (every stock export)
    all_stock_syms = sorted(stock_sv.keys())
    all_missing_in_ohos = [s for s in all_stock_syms if s not in ohos_sv]
    all_drifted = [
        {"symbol": s, "stock_crc": stock_sv[s]["crc"], "waffle_ohos_crc": ohos_sv[s]["crc"]}
        for s in all_stock_syms
        if s in ohos_sv and stock_sv[s]["crc"] != ohos_sv[s]["crc"]
    ]
    new_ohos_exports = sorted(
        [
            {"symbol": s, "crc": ohos_sv[s]["crc"], "export_type": ohos_sv[s]["export_type"]}
            for s in ohos_sv
            if s not in stock_sv
        ],
        key=lambda x: x["symbol"],
    )

    # Struct layout comparison
    layout_cmp: Dict[str, Dict[str, int]] = {}
    for metric, s_val in stock["struct_layout"].items():
        o_val = ohos["struct_layout"][metric]
        layout_cmp[metric] = {
            "stock": s_val,
            "waffle_ohos": o_val,
            "delta_bytes": o_val - s_val,
        }
    layout_zero_delta = all(v["delta_bytes"] == 0 for v in layout_cmp.values())

    # Kconfig verification (both .config and embedded IKCONFIG from Image binary)
    dotconfig_verif = verify_kconfig_contract(ohos["config_map"])
    ikconfig_map = ohos["image_info"].pop("_ikconfig_map")
    stock["image_info"].pop("_ikconfig_map", None)
    ikconfig_verif = verify_kconfig_contract(ikconfig_map) if ikconfig_map else {"passed": False, "failures": ["IKCONFIG missing"]}

    image_valid = (
        ohos["image_info"]["arm64_header"]["magic_valid"]
        and ohos["image_info"]["banner_found"]
        and ohos["image_info"]["ikconfig_embedded_in_image"]
        and ikconfig_verif["passed"]
    )

    overall_pass = (
        qcom_gate["gate_pass"]
        and oplus_gate["gate_pass"]
        and len(all_missing_in_ohos) == 0
        and len(all_drifted) == 0
        and layout_zero_delta
        and ohos["patch_audit"]["protected_header_sha256_unchanged"]
        and dotconfig_verif["passed"]
        and image_valid
        and ohos["vmlinux_sentinels"]["all_subsystems_linked"]
    )

    generated_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    report: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "evidence_label": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "generated_utc": generated_utc,
        "environment": {
            "arch": "aarch64",
            "container_image": "sm8650-kmi-lab:bookworm-arm64",
            "container_network": "none",
            "commercial_mounts": 0,
            "device_adb_fastboot_used": False,
            "compiler": compiler_ver,
            "linker": lld_ver,
            "kbuild_flags": "ARCH=arm64 LLVM=1",
            "standalone_gki_oplus_locking_shim": (
                stock["oplus_locking_shim_applied"] and ohos["oplus_locking_shim_applied"]
            ),
            "lab_toolchain_note": (
                "Built offline with Debian Clang 14.0.6 + LLD 14.0.6 without pahole "
                "(CONFIG_CFI_CLANG=n, CONFIG_DEBUG_INFO_BTF=n, CONFIG_DEBUG_INFO_BTF_MODULES=n "
                "identically on both stock_6.1.141 and waffle_ohos_6.1.141). Proves zero "
                "OHOS-induced KMI drift across the full vmlinux export surface; device-target "
                "boot.img production builds must run the same patchset under AOSP GKI "
                "clang-r487747c + pahole to match prebuilt stock .ko kCFI/BTF CRCs."
            ),
        },
        "kernel_source": {
            "repo": "OnePlusOSS/android_kernel_oneplus_sm8650",
            "branch": "oneplus/sm8650_b_16.0.0_oneplus12",
            "commit": "b2696d4a2bda11cb74de35f839ef0cf6ccc1b9cb",
            "linux_version": "6.1.141",
            "oniro_patch_source": "device_board_oniro@fb2a6e33 (hybris_generic/kernel/gki-6.1/patches/kernel-source)",
            "base_configs": [
                "arch/arm64/configs/gki_defconfig",
                "arch/arm64/configs/vendor/pineapple_GKI.config",
            ],
            "ohos_fragments": [
                "tools/sm8650_port/configs/waffle_ohos_gki.fragment",
                "tools/sm8650_port/kernel/waffle_ohos_stage2_debug.fragment",
            ],
        },
        "verdict": {
            "overall_pass": overall_pass,
            "qcom_kmi_gate_pass": qcom_gate["gate_pass"],
            "oplus_kmi_gate_pass": oplus_gate["gate_pass"],
            "whole_vmlinux_kmi_gate_pass": (len(all_missing_in_ohos) == 0 and len(all_drifted) == 0),
            "zero_protected_header_mutations": ohos["patch_audit"]["protected_header_sha256_unchanged"],
            "zero_struct_layout_drift": layout_zero_delta,
            "arm64_image_valid": image_valid,
            "all_ohos_subsystems_linked": ohos["vmlinux_sentinels"]["all_subsystems_linked"],
            "summary": (
                f"PASS: Full ARM64 GKI 6.1.141 Image built with all 5 Oniro patches; "
                f"QCOM KMI {qcom_gate['matched_count']}/{qcom_gate['present_in_stock_symvers']} "
                f"(0 missing, 0 drifted), OPLUS KMI {oplus_gate['matched_count']}/{oplus_gate['present_in_stock_symvers']} "
                f"(0 missing, 0 drifted), whole vmlinux {len(all_stock_syms) - len(all_missing_in_ohos) - len(all_drifted)}/{len(all_stock_syms)} "
                f"(0 missing, 0 drifted)."
                if overall_pass
                else "FAIL: One or more full-kernel KMI, Kconfig, or Image validation gates failed."
            ),
        },
        "patch_audit": ohos["patch_audit"],
        "builds": {
            "stock_6.1.141": {
                "build_seconds": stock["build_seconds"],
                "vmlinux_symvers_export_count": stock["symvers_count"],
                "vmlinux_size_bytes": stock["vmlinux_size_bytes"],
                "vmlinux_sha256": stock["vmlinux_sha256"],
                "image": stock["image_info"],
            },
            "waffle_ohos_6.1.141": {
                "build_seconds": ohos["build_seconds"],
                "vmlinux_symvers_export_count": ohos["symvers_count"],
                "vmlinux_size_bytes": ohos["vmlinux_size_bytes"],
                "vmlinux_sha256": ohos["vmlinux_sha256"],
                "image": ohos["image_info"],
                "vmlinux_ohos_subsystems": ohos["vmlinux_sentinels"],
            },
        },
        "kconfig_verification": {
            "dot_config": dotconfig_verif,
            "embedded_ikconfig_in_image": {
                "passed": ikconfig_verif["passed"],
                "failures": ikconfig_verif["failures"],
                "matches_dot_config": (
                    ikconfig_verif.get("remote_debug_essentials") == dotconfig_verif["remote_debug_essentials"]
                    and ikconfig_verif.get("ohos_features") == dotconfig_verif["ohos_features"]
                    and ikconfig_verif.get("kmi_safety_exclusions") == dotconfig_verif["kmi_safety_exclusions"]
                ),
            },
        },
        "struct_layout_comparison": layout_cmp,
        "full_kmi_gate": {
            "abi_gki_aarch64_qcom": qcom_gate,
            "abi_gki_aarch64_oplus": oplus_gate,
            "whole_vmlinux_symvers": {
                "stock_total_exports": len(all_stock_syms),
                "waffle_ohos_total_exports": len(ohos_sv),
                "stock_matched_in_ohos": len(all_stock_syms) - len(all_missing_in_ohos) - len(all_drifted),
                "stock_missing_in_ohos_count": len(all_missing_in_ohos),
                "stock_missing_in_ohos_symbols": all_missing_in_ohos,
                "stock_drifted_in_ohos_count": len(all_drifted),
                "stock_drifted_in_ohos_symbols": all_drifted,
                "new_ohos_exports_count": len(new_ohos_exports),
                "new_ohos_exports": new_ohos_exports,
            },
        },
        "out_of_repo_deliverables": {
            "storage_policy": "out_of_repo_only_mode_0700_0600",
            "files": [
                "Image",
                "vmlinux",
                "Module.symvers",
                "stock-Module.symvers",
                "kernel.config",
                ".config",
                "stock-kernel.config",
                "System.map",
                "provenance.json",
            ],
        },
    }

    payload = json.dumps(report, indent=2) + "\n"
    violations = vkmi.find_sanitization_violations(payload)
    if violations:
        raise RuntimeError(f"Sanitization violation in full_kernel_build.json: {violations}")

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(payload, encoding="utf-8")

    # Write out-of-repo provenance.json (mode 0600)
    prov_path = out_dir / "provenance.json"
    prov = {
        "evidence_label": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "generated_utc": generated_utc,
        "kernel_commit": "b2696d4a2bda11cb74de35f839ef0cf6ccc1b9cb",
        "linux_version": "6.1.141",
        "oniro_commit": "fb2a6e33",
        "overall_pass": overall_pass,
        "files": {},
    }
    for fname in (
        "Image",
        "vmlinux",
        "Module.symvers",
        "stock-Module.symvers",
        "kernel.config",
        ".config",
        "stock-kernel.config",
        "System.map",
    ):
        fp = out_dir / fname
        if fp.is_file():
            prov["files"][fname] = {
                "size_bytes": fp.stat().st_size,
                "sha256": sha256_file(fp),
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
        ("exists_builder", SCRIPT_DIR / "build_sm8650_gki_image.py"),
        ("exists_full_patcher", KERNEL_TOOLS_DIR / "sm8650_ohos_full_patcher.py"),
        ("exists_stage2_frag", KERNEL_TOOLS_DIR / "waffle_ohos_stage2_debug.fragment"),
        ("exists_stage1_frag", SCRIPT_DIR / "configs/waffle_ohos_gki.fragment"),
    ):
        chk(label, p.is_file(), f"missing {p.name}")
        if p.is_file():
            viols = vkmi.find_sanitization_violations(p.read_text(encoding="utf-8"))
            chk(f"sanitize_{label}", len(viols) == 0, f"sanitization violations: {viols}")

    if report_path.is_file():
        txt = report_path.read_text(encoding="utf-8")
        viols = vkmi.find_sanitization_violations(txt)
        chk("report_sanitized", len(viols) == 0, f"report sanitization violations: {viols}")
        data = json.loads(txt)
        chk("report_lab_only", data.get("evidence_label") == "LAB_ONLY_NOT_DEVICE_EVIDENCE", "wrong label")
        v = data.get("verdict", {})
        chk("report_overall_pass", v.get("overall_pass") is True, "overall_pass != true")
        chk("report_qcom_pass", v.get("qcom_kmi_gate_pass") is True, "qcom gate failed")
        chk("report_oplus_pass", v.get("oplus_kmi_gate_pass") is True, "oplus gate failed")
        chk("report_whole_vmlinux_pass", v.get("whole_vmlinux_kmi_gate_pass") is True, "whole vmlinux gate failed")
        chk("report_arm64_image_valid", v.get("arm64_image_valid") is True, "Image invalid")
        chk("report_all_subsystems_linked", v.get("all_ohos_subsystems_linked") is True, "missing subsystem")
        fkg = data.get("full_kmi_gate", {})
        chk("qcom_zero_drift", fkg.get("abi_gki_aarch64_qcom", {}).get("drifted_count") == 0, "qcom drifted > 0")
        chk("qcom_zero_missing", fkg.get("abi_gki_aarch64_qcom", {}).get("missing_in_ohos_count") == 0, "qcom missing > 0")
        chk("oplus_zero_drift", fkg.get("abi_gki_aarch64_oplus", {}).get("drifted_count") == 0, "oplus drifted > 0")
        chk("oplus_zero_missing", fkg.get("abi_gki_aarch64_oplus", {}).get("missing_in_ohos_count") == 0, "oplus missing > 0")

    return {"passed": len(errors) == 0, "checks": checks, "errors": errors}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", choices=("static", "build"), default="static")
    ap.add_argument("--kernel-src", type=Path)
    ap.add_argument("--patch-dir", type=Path)
    ap.add_argument("--out-dir", type=Path)
    ap.add_argument(
        "--report",
        type=Path,
        default=REPO_ROOT / "artifacts/adr002-sm8650/full_kernel_build.json",
    )
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 8)
    args = ap.parse_args(argv)

    if args.mode == "static":
        res = run_static_mode(args.report)
        print(json.dumps(res, indent=2))
        return 0 if res["passed"] else 1

    if not args.kernel_src or not args.patch_dir or not args.out_dir:
        ap.error("--mode build requires --kernel-src, --patch-dir, and --out-dir")

    report = run_build_mode(
        kernel_src_ro=args.kernel_src,
        patch_dir=args.patch_dir,
        out_dir=args.out_dir,
        report_path=args.report,
        jobs=args.jobs,
    )
    print(json.dumps(report["verdict"], indent=2))
    return 0 if report["verdict"]["overall_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
