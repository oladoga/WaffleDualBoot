#!/usr/bin/env python3
"""Full 5-patch KMI-safe Eclipse Oniro GKI 6.1 patcher for OnePlus 12 (SM8650).

Applies ALL 5 Eclipse Oniro GKI 6.1 kernel patches (`device_board_oniro@fb2a6e33`)
onto `OnePlusOSS/android_kernel_oneplus_sm8650` (Linux 6.1.141) in Oniro's exact
staging order while preserving 100% KMI compatibility with stock QCOM & OPLUS
vendor modules:

  1. ohos-adaptation.patch  -> ADAPTED_KMI_SAFE
       - drivers/accesstokenid/* + include/linux/ohos_access_token.h: exact Oniro
         out-of-task_struct RCU store (via sm8650_ohos_kmi_safe.py).
       - drivers/android/binder.c + include/uapi/linux/android/binder.h:
         replaced struct-mutating binder_internal.h hunks with KMI-safe
         drivers/android/binder_token_store.{c,h} (via sm8650_ohos_kmi_safe.py).
       - drivers/staging/{hilog,hievent}/* + drivers/staging/{Kconfig,Makefile}:
         extracted verbatim from ohos-adaptation.patch.
       - Omitted: drivers/android/binder_internal.h (KMI-hostile on SM8650) and
         arch/arm64/configs/openharmony.config (replaced by waffle fragments).
  2. hmdfs.patch            -> APPLIED_VERBATIM (git apply --whitespace=nowarn)
  3. ohos-fs-staged.patch   -> APPLIED_VERBATIM (after hmdfs.patch)
  4. ohos-dfx-staged.patch  -> APPLIED_VERBATIM (after hilog/hievent anchors)
  5. ohos-usb-f-generic.patch -> APPLIED_VERBATIM

Verifies SHA-256 invariance of all 6 KMI-protected headers before and after the
entire 5-patch sequence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import sm8650_ohos_kmi_safe as stage1  # noqa: E402

ONIRO_HILOG_HIEVENT_FILES: Tuple[str, ...] = (
    "drivers/staging/hievent/Kconfig",
    "drivers/staging/hievent/Makefile",
    "drivers/staging/hievent/hievent_driver.c",
    "drivers/staging/hievent/hievent_driver.h",
    "drivers/staging/hievent/hiview_hievent.c",
    "drivers/staging/hievent/hiview_hievent.h",
    "drivers/staging/hilog/Kconfig",
    "drivers/staging/hilog/Makefile",
    "drivers/staging/hilog/hilog.c",
)

VERBATIM_STAGE2_PATCHES: Tuple[str, ...] = (
    "hmdfs.patch",
    "ohos-fs-staged.patch",
    "ohos-dfx-staged.patch",
    "ohos-usb-f-generic.patch",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_patch_files(patch_path: Path) -> Dict[str, Any]:
    txt = patch_path.read_text(encoding="utf-8", errors="ignore")
    chunks = re.split(r"(?=^diff --git )", txt, flags=re.M)
    new_files: List[str] = []
    modified_files: List[str] = []
    protected_touched: List[str] = []
    protected_set = set(stage1.KMI_PROTECTED_HEADERS)
    for ch in chunks:
        if not ch.startswith("diff --git "):
            continue
        first = ch.splitlines()[0]
        m = re.match(r"diff --git a/(.+?) b/(.+)", first)
        if not m:
            continue
        fname = m.group(2)
        if "\nnew file mode " in ch[:400]:
            new_files.append(fname)
        else:
            modified_files.append(fname)
        if fname in protected_set:
            protected_touched.append(fname)
    return {
        "sha256": sha256_file(patch_path),
        "new_file_count": len(new_files),
        "modified_existing_files": sorted(modified_files),
        "touches_kmi_protected_headers_verbatim": sorted(protected_touched),
    }


def apply_hilog_hievent(kernel_dir: Path, oniro_adaptation_patch: Path) -> List[str]:
    """Install hilog + hievent drivers & staging Kconfig/Makefile anchors."""
    files = stage1.extract_new_files_from_patch(
        oniro_adaptation_patch, ONIRO_HILOG_HIEVENT_FILES
    )
    written: List[str] = []
    for rel, content in files.items():
        dst = kernel_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content, encoding="utf-8")
        written.append(rel)

    stage1.replace_exact_once(
        kernel_dir / "drivers/staging/Kconfig",
        'source "drivers/staging/greybus/Kconfig"\n\n'
        'source "drivers/staging/vc04_services/Kconfig"\n',
        'source "drivers/staging/greybus/Kconfig"\n\n'
        'source "drivers/staging/hilog/Kconfig"\n\n'
        'source "drivers/staging/hievent/Kconfig"\n\n'
        'source "drivers/staging/vc04_services/Kconfig"\n',
        "drivers/staging/Kconfig:hilog+hievent",
    )
    stage1.replace_exact_once(
        kernel_dir / "drivers/staging/Makefile",
        "obj-$(CONFIG_GREYBUS)\t\t+= greybus/\n"
        "obj-$(CONFIG_BCM2835_VCHIQ)\t+= vc04_services/\n",
        "obj-$(CONFIG_GREYBUS)\t\t+= greybus/\n"
        "obj-$(CONFIG_HILOG)\t\t+= hilog/\n"
        "obj-$(CONFIG_HIEVENT)\t\t+= hievent/\n"
        "obj-$(CONFIG_BCM2835_VCHIQ)\t+= vc04_services/\n",
        "drivers/staging/Makefile:hilog+hievent",
    )
    written.extend(["drivers/staging/Kconfig", "drivers/staging/Makefile"])
    return written


def git_apply_patch(kernel_dir: Path, patch_path: Path) -> str:
    """Apply a unified diff cleanly via `git apply --whitespace=nowarn`."""
    proc = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", str(patch_path)],
        cwd=str(kernel_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"git apply failed for {patch_path.name} (rc={proc.returncode}):\n{proc.stdout}"
        )
    return proc.stdout.strip()


def apply_all_patches(kernel_dir: Path, patch_dir: Path) -> Dict[str, Any]:
    """Apply all 5 Oniro GKI 6.1 patches in KMI-safe mode and return audit report."""
    before_hashes = {
        rel: sha256_file(kernel_dir / rel) for rel in stage1.KMI_PROTECTED_HEADERS
    }

    adaptation_patch = patch_dir / "ohos-adaptation.patch"
    if not adaptation_patch.is_file():
        raise FileNotFoundError(f"Missing {adaptation_patch}")
    for pname in VERBATIM_STAGE2_PATCHES:
        if not (patch_dir / pname).is_file():
            raise FileNotFoundError(f"Missing {patch_dir / pname}")

    patch_records: Dict[str, Dict[str, Any]] = {}

    # 1. ohos-adaptation.patch (KMI-safe SM8650 adaptation + verbatim hilog/hievent)
    adapt_meta = inspect_patch_files(adaptation_patch)
    stage1_res = stage1.apply_patch(kernel_dir, adaptation_patch, mode="kmi-safe")
    # Fix upstream Oniro modpost section-mismatch: access_tokenid_init_module (.text)
    # calls ohos_access_token_store_init (.init.text); marking it __init keeps strict
    # CONFIG_SECTION_MISMATCH_WARN_ONLY=n intact.
    stage1.replace_exact_once(
        kernel_dir / "drivers/accesstokenid/access_tokenid.c",
        "static int access_tokenid_init_module(void)\n",
        "static int __init access_tokenid_init_module(void)\n",
        "drivers/accesstokenid/access_tokenid.c:section_mismatch_init",
    )
    hilog_written = apply_hilog_hievent(kernel_dir, adaptation_patch)
    patch_records["ohos-adaptation.patch"] = {
        "order": 1,
        "status": "ADAPTED_KMI_SAFE",
        "patch_sha256": adapt_meta["sha256"],
        "verbatim_touches_kmi_protected_headers": adapt_meta[
            "touches_kmi_protected_headers_verbatim"
        ],
        "applied_components": [
            "drivers/accesstokenid/* (verbatim Oniro external RCU store + __init annotation on access_tokenid_init_module for strict modpost section check)",
            "include/linux/ohos_access_token.h (verbatim)",
            "include/uapi/linux/android/binder.h (additive OHOS ioctls)",
            "drivers/android/binder_token_store.{c,h} (SM8650 KMI-safe side-table)",
            "drivers/android/{Kconfig,Makefile,binder.c} (wired to binder_token_store)",
            "drivers/staging/{hilog,hievent}/* + drivers/staging/{Kconfig,Makefile} (verbatim)",
        ],
        "omitted_or_replaced_hunks": [
            "drivers/android/binder_internal.h: OMITTED verbatim struct mutations to "
            "struct binder_thread and struct binder_transaction; replaced by "
            "drivers/android/binder_token_store.{c,h} to preserve 100% QCOM+OPLUS binder KMI",
            "arch/arm64/configs/openharmony.config: OMITTED in-tree copy; replaced by "
            "tools/sm8650_port/configs/waffle_ohos_gki.fragment + "
            "tools/sm8650_port/kernel/waffle_ohos_stage2_debug.fragment",
        ],
        "files_touched_count": len(set(stage1_res["modified_files"]) | set(hilog_written)),
        "warnings": [],
    }

    # 2-5. Remaining 4 Oniro GKI 6.1 patches applied verbatim in exact order
    for idx, pname in enumerate(VERBATIM_STAGE2_PATCHES, start=2):
        ppath = patch_dir / pname
        meta = inspect_patch_files(ppath)
        if meta["touches_kmi_protected_headers_verbatim"]:
            raise RuntimeError(
                f"Patch {pname} unexpectedly touches KMI-protected headers: "
                f"{meta['touches_kmi_protected_headers_verbatim']}"
            )
        out = git_apply_patch(kernel_dir, ppath)
        warnings = [ln for ln in out.splitlines() if ln.strip()]
        patch_records[pname] = {
            "order": idx,
            "status": "APPLIED_VERBATIM_CLEAN",
            "patch_sha256": meta["sha256"],
            "verbatim_touches_kmi_protected_headers": [],
            "new_file_count": meta["new_file_count"],
            "modified_existing_files": meta["modified_existing_files"],
            "omitted_or_replaced_hunks": [],
            "warnings": warnings,
        }

    after_hashes = {
        rel: sha256_file(kernel_dir / rel) for rel in stage1.KMI_PROTECTED_HEADERS
    }
    changed_protected = [
        rel for rel in stage1.KMI_PROTECTED_HEADERS if before_hashes[rel] != after_hashes[rel]
    ]
    if changed_protected:
        raise RuntimeError(
            f"KMI VIOLATION: protected headers mutated after full patch sequence: {changed_protected}"
        )

    return {
        "total_patches": 5,
        "all_patches_applied": True,
        "protected_headers_checked": list(stage1.KMI_PROTECTED_HEADERS),
        "protected_headers_changed": changed_protected,
        "protected_header_sha256_unchanged": len(changed_protected) == 0,
        "protected_header_sha256": after_hashes,
        "patches": patch_records,
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel-dir", type=Path, required=True)
    ap.add_argument("--patch-dir", type=Path, required=True)
    args = ap.parse_args(argv)
    summary = apply_all_patches(args.kernel_dir, args.patch_dir)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
