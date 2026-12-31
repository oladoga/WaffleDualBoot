#!/usr/bin/env python3
"""Offline SM8650 (OnePlus 12 waffle) GKI 6.1 KMI verifier & lab build runner.

Supports two modes:
  1. --mode static (default, fast, zero-Docker):
     Validates all repository-local ADR-002 SM8650 deliverables:
       - tools/sm8650_port/kernel/binder_token_store.{c,h}
       - tools/sm8650_port/kernel/sm8650_ohos_kmi_safe.py
       - tools/sm8650_port/configs/waffle_ohos_gki.fragment
       - tools/sm8650_port/configs/waffle_hal_manifest.json
       - artifacts/adr002-sm8650/kmi_verification.json (if present)
     Enforces strict sanitization (zero private host paths, zero raw SELinux
     context tuples, LAB_ONLY_NOT_DEVICE_EVIDENCE labeling).

  2. --mode compile (inside isolated ARM64 Linux build container, --network=none):
     Runs a 3-way empirical A/B/C compile & genksyms CRC + struct-layout check
     against OnePlusOSS/android_kernel_oneplus_sm8650@b2696d4a:
       A. stock          (gki_defconfig + vendor/pineapple_GKI.config)
       B. oniro_verbatim (struct-mutating binder_internal.h + waffle fragment)
       C. kmi_safe       (binder_token_store + access_token_store + waffle fragment)
     Writes strictly sanitized JSON output to --output.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent

FORBIDDEN_SANITIZATION_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("host_home_path", "/" + "Users/"),
    ("linux_home_path", "/" + "home/[a-zA-Z0-9._-]+/"),
    ("selinux_role_ctx", "u:" + "r:[a-zA-Z0-9_]+"),
    ("selinux_obj_ctx", "u:" + "object_r:[a-zA-Z0-9_]+"),
)

CRC_RE = re.compile(
    r"^(?:\s*#SYMVER\s+([A-Za-z0-9_]+)\s+(0x[0-9a-fA-F]+)\s*"
    r"|\s*__crc_([A-Za-z0-9_]+)\s*=\s*(0x[0-9a-fA-F]+)\s*;\s*)$"
)
STG_SYM_RE = re.compile(
    r'elf_symbol\s*\{\s*'
    r'id:\s*0x[0-9a-f]+\s+'
    r'name:\s*"([^"]+)"\s+'
    r'is_defined:\s*true\s+'
    r'symbol_type:\s*\w+\s+'
    r'crc:\s*(0x[0-9a-f]+)',
    re.MULTILINE,
)

LAYOUT_PROBE_C = r"""
#include <linux/stddef.h>
#include <linux/sched.h>
#include <linux/dma-buf.h>
#include <linux/mm_types.h>
#include <linux/fs.h>
#include "binder_internal.h"

#define KMI_EMIT(name, val) \
	asm volatile("\n.ascii \"KMI_PROBE " #name "=%0\\n\"" : : "i" ((unsigned long)(val)))

void kmi_layout_probe_fn(void)
{
	KMI_EMIT(sizeof_binder_thread, sizeof(struct binder_thread));
	KMI_EMIT(offsetof_binder_thread_task, offsetof(struct binder_thread, task));
	KMI_EMIT(offsetof_binder_thread_prio_lock, offsetof(struct binder_thread, prio_lock));
	KMI_EMIT(sizeof_binder_transaction, sizeof(struct binder_transaction));
	KMI_EMIT(offsetof_binder_transaction_android_vendor_data1,
		 offsetof(struct binder_transaction, android_vendor_data1));
	KMI_EMIT(sizeof_task_struct, sizeof(struct task_struct));
	KMI_EMIT(sizeof_dma_buf, sizeof(struct dma_buf));
	KMI_EMIT(sizeof_mm_struct, sizeof(struct mm_struct));
	KMI_EMIT(sizeof_inode, sizeof(struct inode));
}
"""


def find_sanitization_violations(text: str) -> List[str]:
    hits: List[str] = []
    for name, pat in FORBIDDEN_SANITIZATION_PATTERNS:
        if re.search(pat, text):
            hits.append(name)
    return hits


def parse_cmd_crcs(cmd_path: Path) -> Dict[str, str]:
    crcs: Dict[str, str] = {}
    if not cmd_path.exists():
        return crcs
    for line in cmd_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = CRC_RE.match(line)
        if m:
            sym = m.group(1) or m.group(3)
            val = (m.group(2) or m.group(4)).lower()
            crcs[sym] = f"0x{int(val, 16):08x}"
    return crcs


def parse_abi_list(path: Path, filter_substr: str) -> List[str]:
    syms: List[str] = []
    seen = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith("["):
            continue
        if filter_substr in s.lower() and s not in seen:
            seen.add(s)
            syms.append(s)
    return syms


def parse_stg_crcs(stg_path: Path, wanted: Sequence[str]) -> Dict[str, str]:
    if not stg_path.exists():
        return {}
    wanted_set = set(wanted)
    out: Dict[str, str] = {}
    text = stg_path.read_text(encoding="utf-8", errors="ignore")
    for m in STG_SYM_RE.finditer(text):
        sym, crc = m.group(1), m.group(2)
        if sym in wanted_set:
            out[sym] = f"0x{int(crc, 16):08x}"
    return out


def stub_external_kconfigs(kernel_src: Path) -> int:
    """Create empty stubs for out-of-tree vendor/oplus Kconfigs referenced via symlinks."""
    missing = set()
    for kc in kernel_src.rglob("Kconfig*"):
        if not kc.is_file() or kc.is_symlink():
            continue
        txt = kc.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r'^\s*source\s+"([^"]+)"', txt, re.M):
            rel = m.group(1)
            if "$" in rel:
                continue
            if not (kernel_src / rel).exists():
                missing.add(rel)

    stubbed = 0
    src_prefix = str(kernel_src.resolve()) + "/"
    for rel in sorted(missing):
        p = kernel_src
        for part in Path(rel).parts:
            nxt = p / part
            if nxt.is_symlink():
                p = Path(os.path.normpath(os.path.join(str(p), os.readlink(nxt))))
            else:
                p = nxt
        if not str(p).startswith(src_prefix):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.touch()
            stubbed += 1
    return stubbed


def run_cmd(cmd: List[str], cwd: Optional[Path] = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode != 0:
        tail = "\n".join(proc.stdout.splitlines()[-60:])
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n{tail}")
    return proc


def extract_binder_c_cmd(cmd_file: Path) -> List[str]:
    text = cmd_file.read_text(encoding="utf-8", errors="ignore")
    for line in text.splitlines():
        if line.startswith("cmd_drivers/android/binder.o :="):
            raw = line.split(":=", 1)[1].strip()
            # Drop trailing shell fragments (genksyms/objtool) after ';'
            raw = raw.split(";", 1)[0].strip()
            return shlex.split(raw)
    raise RuntimeError(f"Could not locate cmd_drivers/android/binder.o in {cmd_file}")


def run_layout_probe(kernel_src: Path, obj_dir: Path) -> Dict[str, int]:
    cmd_file = obj_dir / "drivers/android/.binder.o.cmd"
    tokens = extract_binder_c_cmd(cmd_file)

    probe_c = obj_dir / "drivers/android/kmi_layout_probe.c"
    probe_s = obj_dir / "drivers/android/kmi_layout_probe.s"
    probe_c.write_text(LAYOUT_PROBE_C, encoding="utf-8")

    new_tokens: List[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "-c":
            new_tokens.append("-S")
            i += 1
        elif tok == "-o":
            new_tokens.extend(["-o", str(probe_s)])
            i += 2
        elif tok in ("-MD", "-MMD", "-MF", "-MT", "-MQ"):
            i += 2 if tok in ("-MF", "-MT", "-MQ") else 1
        elif tok.startswith("-Wp,-MMD") or tok.startswith("-Wp,-MD"):
            i += 1
        elif tok.endswith("drivers/android/binder.c"):
            new_tokens.append(str(probe_c))
            i += 1
        else:
            new_tokens.append(tok)
            i += 1

    # Ensure drivers/android include dir is present
    new_tokens.extend(["-I", str(kernel_src / "drivers/android")])
    run_cmd(new_tokens, cwd=obj_dir)

    asm_text = probe_s.read_text(encoding="utf-8", errors="ignore")
    metrics: Dict[str, int] = {}
    for m in re.finditer(r"KMI_PROBE ([a-z0-9_]+)=#?(\d+)", asm_text):
        metrics[m.group(1)] = int(m.group(2))
    expected_keys = (
        "sizeof_binder_thread",
        "offsetof_binder_thread_task",
        "offsetof_binder_thread_prio_lock",
        "sizeof_binder_transaction",
        "offsetof_binder_transaction_android_vendor_data1",
        "sizeof_task_struct",
        "sizeof_dma_buf",
        "sizeof_mm_struct",
        "sizeof_inode",
    )
    missing = [k for k in expected_keys if k not in metrics]
    if missing:
        raise RuntimeError(f"Layout probe missing metrics: {missing}")
    return metrics


def count_ksymtab_exports(obj_path: Path, nm_bin: str = "llvm-nm") -> List[str]:
    proc = run_cmd([nm_bin, str(obj_path)])
    exports: List[str] = []
    for line in proc.stdout.splitlines():
        parts = line.split()
        if parts and (parts[-1].startswith("__ksymtab_") or parts[-1].startswith("__crc_")):
            exports.append(parts[-1])
    return sorted(exports)


def build_variant(
    variant_name: str,
    kernel_src: Path,
    obj_dir: Path,
    fragment: Optional[Path],
    targets: List[str],
    jobs: int,
    llvm: bool = True,
) -> Dict[str, Any]:
    obj_dir.mkdir(parents=True, exist_ok=True)
    make_base = ["make", "-C", str(kernel_src), f"O={obj_dir}", "ARCH=arm64"]
    if llvm:
        make_base.append("LLVM=1")

    run_cmd(make_base + ["gki_defconfig"])
    merge_sh = kernel_src / "scripts/kconfig/merge_config.sh"
    merge_args = [
        str(merge_sh),
        "-m",
        "-O",
        str(obj_dir),
        str(obj_dir / ".config"),
        str(kernel_src / "arch/arm64/configs/vendor/pineapple_GKI.config"),
    ]
    if fragment is not None:
        merge_args.append(str(fragment))
    run_cmd(merge_args)
    run_cmd(make_base + ["olddefconfig"])
    run_cmd(make_base + [f"-j{jobs}", "prepare", "scripts"])
    run_cmd(make_base + ["KBUILD_SYMTYPES=1", f"-j{jobs}"] + targets)

    crcs: Dict[str, str] = {}
    object_status: Dict[str, Dict[str, Any]] = {}
    for t in targets:
        obj_path = obj_dir / t
        cmd_path = obj_path.parent / f".{obj_path.name}.cmd"
        symtypes_path = obj_path.with_suffix(".symtypes")
        obj_crcs = parse_cmd_crcs(cmd_path)
        crcs.update(obj_crcs)
        ksymtab_all = count_ksymtab_exports(obj_path, "llvm-nm" if llvm else "nm")
        object_status[t] = {
            "compiled": obj_path.exists(),
            "size_bytes": obj_path.stat().st_size if obj_path.exists() else 0,
            "symtypes_generated": symtypes_path.exists(),
            "exported_crc_count": len(obj_crcs),
            "ksymtab_symbol_count": len(ksymtab_all),
            "ksymtab_symbols_sample": ksymtab_all[:10] if len(ksymtab_all) > 30 else ksymtab_all,
        }

    layout = run_layout_probe(kernel_src, obj_dir)
    cfg_text = (obj_dir / ".config").read_text(encoding="utf-8", errors="ignore")
    effective_kconfig: Dict[str, str] = {}
    for key in (
        "CONFIG_MODVERSIONS",
        "CONFIG_ANDROID_BINDER_IPC",
        "CONFIG_ANDROID_VENDOR_HOOKS",
        "CONFIG_ACCESS_TOKENID",
        "CONFIG_BINDER_SENDER_INFO",
        "CONFIG_PID_NS",
        "CONFIG_USER_NS",
        "CONFIG_DEVTMPFS",
        "CONFIG_CGROUP_PIDS",
        "CONFIG_DMABUF_PROCESS_INFO",
        "CONFIG_EROFS_FS_ZIP_LZMA",
        "CONFIG_CRYPTO_ECDSA",
        "CONFIG_CFI_CLANG",
        "CONFIG_SHADOW_CALL_STACK",
    ):
        m = re.search(rf"^{key}=(.*)$", cfg_text, re.M)
        effective_kconfig[key] = m.group(1) if m else "not_set"

    return {
        "variant": variant_name,
        "targets": targets,
        "objects": object_status,
        "effective_kconfig": effective_kconfig,
        "struct_layout": layout,
        "crcs": crcs,
    }


def run_compile_verification(
    kernel_src_ro: Path,
    oniro_patch: Path,
    output_path: Path,
    jobs: int,
) -> Dict[str, Any]:
    sys.path.insert(0, str(SCRIPT_DIR / "kernel"))
    import sm8650_ohos_kmi_safe as patcher

    fragment = SCRIPT_DIR / "configs/waffle_ohos_gki.fragment"

    # Parse stock ABI symbol lists before copying/building
    qcom_binder_all = parse_abi_list(kernel_src_ro / "android/abi_gki_aarch64_qcom", "binder")
    oplus_binder_all = parse_abi_list(kernel_src_ro / "android/abi_gki_aarch64_oplus", "binder")
    qcom_dmabuf_all = parse_abi_list(kernel_src_ro / "android/abi_gki_aarch64_qcom", "dma_buf_")

    qcom_binder_iters = [s for s in qcom_binder_all if s.startswith("__traceiter_")]
    oplus_binder_iters = [s for s in oplus_binder_all if s.startswith("__traceiter_")]
    combined_binder_iters = sorted(set(qcom_binder_iters + oplus_binder_iters))

    stg_crcs = parse_stg_crcs(
        kernel_src_ro / "android/abi_gki_aarch64.stg",
        combined_binder_iters
        + qcom_binder_all
        + oplus_binder_all
        + qcom_dmabuf_all
        + ["binder_alloc_copy_from_buffer"],
    )

    compiler_ver = run_cmd(["clang", "--version"]).stdout.splitlines()[0].strip()
    lld_ver = run_cmd(["ld.lld", "--version"]).stdout.splitlines()[0].strip()

    with tempfile.TemporaryDirectory(prefix="sm8650_kmi_") as tmp_root_str:
        tmp_root = Path(tmp_root_str)
        # Preserve OnePlus relative symlink depth: /tmp/.../kernel_platform/common -> ../../../vendor/...
        src_stock = tmp_root / "stock/kernel_platform/common"
        src_oniro = tmp_root / "oniro/kernel_platform/common"
        src_safe = tmp_root / "safe/kernel_platform/common"

        def clone_tree(dst: Path) -> None:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(kernel_src_ro, dst, symlinks=True)
            stub_external_kconfigs(dst)

        # Build A: Stock unmodified OnePlus 12 6.1.141
        clone_tree(src_stock)
        stock_targets = [
            "drivers/android/binder.o",
            "drivers/android/binder_alloc.o",
            "drivers/android/vendor_hooks.o",
            "drivers/dma-buf/dma-buf.o",
        ]
        res_stock = build_variant(
            "stock", src_stock, tmp_root / "obj_stock", None, stock_targets, jobs
        )
        # Free stock source tree early to keep /tmp lean
        shutil.rmtree(tmp_root / "stock", ignore_errors=True)

        # Build B: Oniro verbatim (reproducing the SM8650 Binder KMI Trap)
        clone_tree(src_oniro)
        patch_oniro = patcher.apply_patch(src_oniro, oniro_patch, mode="oniro-verbatim")
        oniro_targets = [
            "drivers/android/binder.o",
            "drivers/android/binder_alloc.o",
            "drivers/android/vendor_hooks.o",
            "drivers/accesstokenid/access_token_store.o",
            "drivers/accesstokenid/access_tokenid.o",
            "drivers/dma-buf/dma-buf.o",
        ]
        res_oniro = build_variant(
            "oniro_verbatim", src_oniro, tmp_root / "obj_oniro", fragment, oniro_targets, jobs
        )
        shutil.rmtree(tmp_root / "oniro", ignore_errors=True)

        # Build C: Our KMI-safe SM8650 side-table implementation
        clone_tree(src_safe)
        patch_safe = patcher.apply_patch(src_safe, oniro_patch, mode="kmi-safe")
        safe_targets = [
            "drivers/android/binder.o",
            "drivers/android/binder_token_store.o",
            "drivers/android/binder_alloc.o",
            "drivers/android/vendor_hooks.o",
            "drivers/accesstokenid/access_token_store.o",
            "drivers/accesstokenid/access_tokenid.o",
            "drivers/dma-buf/dma-buf.o",
        ]
        res_safe = build_variant(
            "kmi_safe", src_safe, tmp_root / "obj_safe", fragment, safe_targets, jobs
        )
        shutil.rmtree(tmp_root / "safe", ignore_errors=True)

    # Build comparison tables
    def compare_symbols(symbols: Sequence[str]) -> Dict[str, Any]:
        rows: List[Dict[str, Any]] = []
        exported_in_stock = 0
        oniro_drifted: List[str] = []
        safe_drifted: List[str] = []
        stg_matched_safe = 0
        stg_compared = 0

        for sym in symbols:
            s_crc = res_stock["crcs"].get(sym)
            o_crc = res_oniro["crcs"].get(sym)
            k_crc = res_safe["crcs"].get(sym)
            g_crc = stg_crcs.get(sym)

            if s_crc is not None:
                exported_in_stock += 1
                o_drift = o_crc != s_crc
                k_drift = k_crc != s_crc
                if o_drift:
                    oniro_drifted.append(sym)
                if k_drift:
                    safe_drifted.append(sym)
                status = "EXPORTED_AND_VERIFIED"
            else:
                o_drift = False
                k_drift = False
                status = "LISTED_IN_ABI_NOT_DEFINED_AT_COMMIT_b2696d4a"

            if g_crc is not None and k_crc is not None:
                stg_compared += 1
                if g_crc == k_crc:
                    stg_matched_safe += 1

            rows.append(
                {
                    "symbol": sym,
                    "status": status,
                    "stock_crc": s_crc,
                    "oniro_verbatim_crc": o_crc,
                    "kmi_safe_crc": k_crc,
                    "stg_reference_crc": g_crc,
                    "oniro_verbatim_drifted": o_drift,
                    "kmi_safe_drifted": k_drift,
                }
            )
        return {
            "total_listed": len(symbols),
            "exported_in_stock_b2696d4a": exported_in_stock,
            "oniro_verbatim_drift_count": len(oniro_drifted),
            "oniro_verbatim_drifted_symbols": oniro_drifted,
            "kmi_safe_drift_count": len(safe_drifted),
            "kmi_safe_drifted_symbols": safe_drifted,
            "stg_compared_count": stg_compared,
            "stg_exact_match_count": stg_matched_safe,
            "symbols": rows,
        }

    # All binder symbols exported across binder.o + binder_alloc.o + vendor_hooks.o
    all_compiled_binder_syms = sorted(
        s for s in res_stock["crcs"] if "binder" in s.lower()
    )
    all_compiled_dmabuf_syms = sorted(
        s for s in res_stock["crcs"] if "dma_buf" in s.lower()
    )

    qcom_oplus_binder_cmp = compare_symbols(combined_binder_iters)
    all_binder_cmp = compare_symbols(all_compiled_binder_syms)
    qcom_dmabuf_cmp = compare_symbols(qcom_dmabuf_all)
    all_dmabuf_cmp = compare_symbols(all_compiled_dmabuf_syms)

    # Struct layout delta comparison
    layout_comparison: Dict[str, Dict[str, int]] = {}
    for metric, stock_val in res_stock["struct_layout"].items():
        oniro_val = res_oniro["struct_layout"][metric]
        safe_val = res_safe["struct_layout"][metric]
        layout_comparison[metric] = {
            "stock": stock_val,
            "oniro_verbatim": oniro_val,
            "oniro_delta_bytes": oniro_val - stock_val,
            "kmi_safe": safe_val,
            "kmi_safe_delta_bytes": safe_val - stock_val,
        }

    kmi_safe_passed = (
        qcom_oplus_binder_cmp["exported_in_stock_b2696d4a"] >= 31
        and qcom_oplus_binder_cmp["kmi_safe_drift_count"] == 0
        and all_binder_cmp["exported_in_stock_b2696d4a"] >= 35
        and all_binder_cmp["kmi_safe_drift_count"] == 0
        and qcom_dmabuf_cmp["exported_in_stock_b2696d4a"] == 16
        and qcom_dmabuf_cmp["kmi_safe_drift_count"] == 0
        and all_dmabuf_cmp["exported_in_stock_b2696d4a"] >= 20
        and all_dmabuf_cmp["kmi_safe_drift_count"] == 0
        and all(v["kmi_safe_delta_bytes"] == 0 for v in layout_comparison.values())
        and patch_safe["protected_header_sha256_unchanged"] is True
        and res_safe["objects"]["drivers/android/binder_token_store.o"]["ksymtab_symbol_count"] == 0
        and res_safe["objects"]["drivers/accesstokenid/access_token_store.o"]["ksymtab_symbol_count"] == 0
    )

    oniro_trap_reproduced = (
        qcom_oplus_binder_cmp["oniro_verbatim_drift_count"] > 0
        and layout_comparison["sizeof_binder_thread"]["oniro_delta_bytes"] > 0
        and layout_comparison["sizeof_binder_transaction"]["oniro_delta_bytes"] > 0
    )

    report: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "evidence_label": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "arch": "aarch64",
            "container_network": "none",
            "commercial_mounts": 0,
            "compiler": compiler_ver,
            "linker": lld_ver,
            "kbuild_flags": "ARCH=arm64 LLVM=1 KBUILD_SYMTYPES=1",
        },
        "kernel_source": {
            "repo": "OnePlusOSS/android_kernel_oneplus_sm8650",
            "branch": "oneplus/sm8650_b_16.0.0_oneplus12",
            "commit": "b2696d4a2bda11cb74de35f839ef0cf6ccc1b9cb",
            "linux_version": "6.1.141",
            "base_configs": [
                "arch/arm64/configs/gki_defconfig",
                "arch/arm64/configs/vendor/pineapple_GKI.config",
            ],
            "ohos_fragment": "tools/sm8650_port/configs/waffle_ohos_gki.fragment",
        },
        "verdict": {
            "kmi_safe_pass": kmi_safe_passed,
            "oniro_binder_kmi_trap_reproduced": oniro_trap_reproduced,
            "zero_protected_header_mutations": patch_safe["protected_header_sha256_unchanged"],
            "zero_new_ksymtab_exports": (
                res_safe["objects"]["drivers/android/binder_token_store.o"]["ksymtab_symbol_count"] == 0
                and res_safe["objects"]["drivers/accesstokenid/access_token_store.o"]["ksymtab_symbol_count"] == 0
            ),
            "summary": (
                "PASS: All compiled SM8650 QCOM/OPLUS binder KMI symbols and dma_buf_* symbols "
                "show 0x00000000 CRC drift and 0-byte struct layout drift under kmi_safe, while "
                "oniro_verbatim reproduces both CRC drift and binder struct offset shifts."
                if (kmi_safe_passed and oniro_trap_reproduced)
                else "FAIL: Verification gate did not meet all criteria."
            ),
        },
        "patch_audit": {
            "oniro_verbatim": patch_oniro,
            "kmi_safe": patch_safe,
        },
        "compiled_objects": {
            "stock": res_stock["objects"],
            "oniro_verbatim": res_oniro["objects"],
            "kmi_safe": res_safe["objects"],
        },
        "effective_kconfig": {
            "stock": res_stock["effective_kconfig"],
            "oniro_verbatim": res_oniro["effective_kconfig"],
            "kmi_safe": res_safe["effective_kconfig"],
        },
        "struct_layout_comparison": layout_comparison,
        "kmi_crc_verification": {
            "qcom_oplus_binder_traceiter": qcom_oplus_binder_cmp,
            "all_compiled_binder_exports": all_binder_cmp,
            "qcom_dma_buf": qcom_dmabuf_cmp,
            "all_compiled_dma_buf_exports": all_dmabuf_cmp,
        },
    }

    payload = json.dumps(report, indent=2) + "\n"
    violations = find_sanitization_violations(payload)
    if violations:
        raise RuntimeError(f"Sanitization violation in generated report: {violations}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(payload, encoding="utf-8")
    return report


def run_static_verification(artifact_path: Optional[Path] = None) -> Dict[str, Any]:
    checks: Dict[str, bool] = {}
    errors: List[str] = []

    def check(name: str, cond: bool, msg: str) -> None:
        checks[name] = bool(cond)
        if not cond:
            errors.append(f"{name}: {msg}")

    store_h = SCRIPT_DIR / "kernel/binder_token_store.h"
    store_c = SCRIPT_DIR / "kernel/binder_token_store.c"
    patcher_py = SCRIPT_DIR / "kernel/sm8650_ohos_kmi_safe.py"
    fragment = SCRIPT_DIR / "configs/waffle_ohos_gki.fragment"
    manifest = SCRIPT_DIR / "configs/waffle_hal_manifest.json"

    for label, p in (
        ("exists_store_h", store_h),
        ("exists_store_c", store_c),
        ("exists_patcher_py", patcher_py),
        ("exists_fragment", fragment),
        ("exists_manifest", manifest),
    ):
        check(label, p.is_file(), f"missing {p.name}")

    if errors:
        return {"passed": False, "checks": checks, "errors": errors}

    h_txt = store_h.read_text(encoding="utf-8")
    c_txt = store_c.read_text(encoding="utf-8")
    p_txt = patcher_py.read_text(encoding="utf-8")
    f_txt = fragment.read_text(encoding="utf-8")
    m_txt = manifest.read_text(encoding="utf-8")

    # 1. C/H invariants
    check("spdx_header_c", "SPDX-License-Identifier: GPL-2.0" in c_txt, "missing SPDX in .c")
    check("spdx_header_h", "SPDX-License-Identifier: GPL-2.0" in h_txt, "missing SPDX in .h")
    check(
        "zero_export_symbol_in_store",
        re.search(r"EXPORT_SYMBOL(?:_GPL|_NS|_NS_GPL)?\s*\(", c_txt) is None,
        "side-table must not invoke EXPORT_SYMBOL*",
    )
    check("uses_rcu_hlist", "hlist_add_head_rcu" in c_txt and "hlist_del_rcu" in c_txt and "call_rcu" in c_txt,
          "txn side-table must use RCU hlist + call_rcu")
    check("uses_sharded_locks", "BINDER_META_LOCK_SHARDS" in c_txt and "binder_meta_shard" in c_txt,
          "must shard spinlocks with bucket affinity")
    check("uses_kmem_cache", "kmem_cache_create" in c_txt and "kmem_cache_zalloc" in c_txt,
          "must use dedicated slab caches")
    for fn in (
        "binder_token_store_init",
        "binder_txn_token_set",
        "binder_txn_token_get",
        "binder_txn_token_free",
        "binder_thread_tokens_set",
        "binder_thread_tokens_get",
        "binder_thread_sender_pid_set",
        "binder_thread_sender_info_get",
        "binder_thread_meta_free",
    ):
        check(f"api_{fn}", f"{fn}(" in h_txt and f"{fn}(" in c_txt, f"missing API {fn}")

    # 2. Patcher invariants
    for hdr in (
        "drivers/android/binder_internal.h",
        "include/linux/sched.h",
        "include/linux/dma-buf.h",
        "include/linux/mm_types.h",
        "include/linux/fs.h",
    ):
        check(f"protected_header_{Path(hdr).name}", hdr in p_txt, f"missing protected header {hdr}")
    check("frees_t_outdated", "binder_txn_token_free(t_outdated)" in p_txt, "must free t_outdated")
    check("frees_thread_meta", "binder_thread_meta_free(thread)" in p_txt, "must free thread meta")

    # 3. Kconfig fragment invariants
    for req in (
        "CONFIG_PID_NS=y",
        "CONFIG_USER_NS=y",
        "CONFIG_DEVTMPFS=y",
        "CONFIG_ACCESS_TOKENID=y",
        "CONFIG_BINDER_SENDER_INFO=y",
        "# CONFIG_CGROUP_PIDS is not set",
        "# CONFIG_DMABUF_PROCESS_INFO is not set",
    ):
        check(f"kconfig_{req.split()[0].lstrip('#') or req}", req in f_txt, f"missing {req}")
    check("kconfig_cgroup_pids_not_enabled", "CONFIG_CGROUP_PIDS=y" not in f_txt,
          "CONFIG_CGROUP_PIDS=y breaks task_struct/css_set KMI")
    check("kconfig_dmabuf_proc_info_not_enabled", "CONFIG_DMABUF_PROCESS_INFO=y" not in f_txt,
          "CONFIG_DMABUF_PROCESS_INFO=y risks dma_buf KMI")

    # 4. Manifest invariants
    m_data = json.loads(m_txt)
    check("manifest_device_waffle", m_data.get("device", {}).get("codename") == "waffle", "wrong codename")
    check("manifest_adreno_750", "Adreno 750" in m_data["graphics"]["gpu"]["name"], "missing Adreno 750")
    check("manifest_hwc3_v3", m_data["graphics"]["display_hwc"]["aidl_version"] == 3, "missing HWC3 v3")
    check("manifest_allocator_v1", m_data["graphics"]["gralloc_allocator"]["aidl_version"] == 1, "missing IAllocator v1")
    check("manifest_qti_mapper_4_0",
          "mapper@4.0-impl-qti-display.so" in m_data["graphics"]["gralloc_mapper"]["library_path"],
          "missing QTI mapper 4.0")
    check("manifest_hbp_touchdaemon",
          "odm/bin/touchDaemon" in m_data["input_and_touch"]["androidd_required_daemons"],
          "missing HBP touchDaemon")
    check("manifest_thermal_pm",
          "vendor/bin/thermal-engine-v2" in m_data["power_thermal_scheduler"]["androidd_required_daemons"]
          and "vendor/bin/pm-service" in m_data["power_thermal_scheduler"]["androidd_required_daemons"],
          "missing thermal-engine-v2 / pm-service")
    nv_parts = m_data["storage_mounts"]["copy_not_factory_nv_partitions"]
    check("manifest_nv_copy_not_factory",
          len(nv_parts) >= 4 and all(p.get("policy") == "copy_once_factory_untouched" for p in nv_parts),
          "all NV partitions must enforce copy-not-factory policy")

    # 5. Sanitization across all static files
    for name, txt in (
        ("sanitize_store_h", h_txt),
        ("sanitize_store_c", c_txt),
        ("sanitize_patcher_py", p_txt),
        ("sanitize_fragment", f_txt),
        ("sanitize_manifest", m_txt),
    ):
        viols = find_sanitization_violations(txt)
        check(name, len(viols) == 0, f"sanitization violations: {viols}")

    # 6. Optional artifact check
    if artifact_path is not None and artifact_path.is_file():
        a_txt = artifact_path.read_text(encoding="utf-8")
        viols = find_sanitization_violations(a_txt)
        check("artifact_sanitized", len(viols) == 0, f"artifact sanitization violations: {viols}")
        a_data = json.loads(a_txt)
        check("artifact_lab_only_label",
              a_data.get("evidence_label") == "LAB_ONLY_NOT_DEVICE_EVIDENCE",
              "missing LAB_ONLY_NOT_DEVICE_EVIDENCE label")
        check("artifact_kmi_safe_pass",
              a_data.get("verdict", {}).get("kmi_safe_pass") is True,
              "kmi_safe_pass must be true")
        check("artifact_trap_reproduced",
              a_data.get("verdict", {}).get("oniro_binder_kmi_trap_reproduced") is True,
              "oniro_binder_kmi_trap_reproduced must be true")
        kcv = a_data.get("kmi_crc_verification", {})
        check("artifact_zero_binder_drift",
              kcv.get("qcom_oplus_binder_traceiter", {}).get("kmi_safe_drift_count") == 0
              and kcv.get("all_compiled_binder_exports", {}).get("kmi_safe_drift_count") == 0,
              "non-zero binder CRC drift")
        check("artifact_zero_dmabuf_drift",
              kcv.get("qcom_dma_buf", {}).get("kmi_safe_drift_count") == 0
              and kcv.get("all_compiled_dma_buf_exports", {}).get("kmi_safe_drift_count") == 0,
              "non-zero dma_buf CRC drift")

    return {"passed": len(errors) == 0, "checks": checks, "errors": errors}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", choices=("static", "compile"), default="static")
    ap.add_argument("--kernel-src", type=Path)
    ap.add_argument("--oniro-patch", type=Path)
    ap.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "artifacts/adr002-sm8650/kmi_verification.json",
    )
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    args = ap.parse_args(argv)

    if args.mode == "static":
        res = run_static_verification(artifact_path=args.output)
        print(json.dumps(res, indent=2))
        return 0 if res["passed"] else 1

    if not args.kernel_src or not args.oniro_patch:
        ap.error("--mode compile requires --kernel-src and --oniro-patch")

    report = run_compile_verification(
        kernel_src_ro=args.kernel_src,
        oniro_patch=args.oniro_patch,
        output_path=args.output,
        jobs=args.jobs,
    )
    print(json.dumps(report["verdict"], indent=2))
    return 0 if report["verdict"]["kmi_safe_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
