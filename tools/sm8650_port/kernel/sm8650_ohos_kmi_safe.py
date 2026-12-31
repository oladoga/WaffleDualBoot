#!/usr/bin/env python3
"""KMI-safe SM8650 (OnePlus 12 waffle) OpenHarmony binder + access_tokenid patcher.

Applies the OpenHarmony Stage-1 binder token/sender and access_tokenid drivers
onto OnePlusOSS/android_kernel_oneplus_sm8650 (oneplus/sm8650_b_16.0.0_oneplus12,
Linux 6.1.141) with ZERO mutations to any GKI KMI-protected kernel struct:

  - struct binder_transaction  (drivers/android/binder_internal.h: UNTOUCHED)
  - struct binder_thread       (drivers/android/binder_internal.h: UNTOUCHED)
  - struct task_struct         (include/linux/sched.h: UNTOUCHED)
  - struct dma_buf             (include/linux/dma-buf.h: UNTOUCHED)
  - struct mm_struct           (include/linux/mm_types.h: UNTOUCHED)
  - struct inode               (include/linux/fs.h: UNTOUCHED)

Also supports `--mode oniro-verbatim` (for isolated A/B lab testing ONLY) to
reproduce the SM8650 Binder KMI Trap empirically and compare genksyms CRCs and
struct layouts against stock and `--mode kmi-safe`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Dict, List, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent

KMI_PROTECTED_HEADERS: Tuple[str, ...] = (
    "drivers/android/binder_internal.h",
    "include/linux/sched.h",
    "include/linux/dma-buf.h",
    "include/linux/mm_types.h",
    "include/linux/fs.h",
    "include/trace/hooks/binder.h",
)

ONIRO_ACCESSTOKEN_FILES: Tuple[str, ...] = (
    "drivers/accesstokenid/Kconfig",
    "drivers/accesstokenid/Makefile",
    "drivers/accesstokenid/access_token_store.c",
    "drivers/accesstokenid/access_tokenid.c",
    "drivers/accesstokenid/access_tokenid.h",
    "include/linux/ohos_access_token.h",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def replace_exact_once(path: Path, anchor: str, replacement: str, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    count = text.count(anchor)
    if count != 1:
        raise RuntimeError(
            f"[{label}] expected exactly 1 match in {path.name}, found {count}"
        )
    path.write_text(text.replace(anchor, replacement, 1), encoding="utf-8")


def extract_new_files_from_patch(patch_path: Path, wanted: Tuple[str, ...]) -> Dict[str, str]:
    """Extract newly created files (`new file mode`) from a unified git diff."""
    lines = patch_path.read_text(encoding="utf-8").splitlines(keepends=True)
    wanted_set = set(wanted)
    extracted: Dict[str, str] = {}
    cur_file: str | None = None
    in_hunk = False
    buf: List[str] = []

    def flush() -> None:
        nonlocal cur_file, in_hunk, buf
        if cur_file is not None and cur_file in wanted_set:
            extracted[cur_file] = "".join(buf)
        cur_file = None
        in_hunk = False
        buf = []

    for line in lines:
        if line.startswith("diff --git "):
            flush()
            parts = line.strip().split()
            if len(parts) >= 4 and parts[3].startswith("b/"):
                cand = parts[3][2:]
                if cand in wanted_set:
                    cur_file = cand
            continue
        if cur_file is None:
            continue
        if line.startswith("@@ "):
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if line.startswith("+"):
            buf.append(line[1:])
        elif line.startswith("\\ No newline at end of file"):
            if buf and buf[-1].endswith("\n"):
                buf[-1] = buf[-1][:-1]

    flush()
    missing = [f for f in wanted if f not in extracted]
    if missing:
        raise RuntimeError(f"Missing expected files in {patch_path}: {missing}")
    return extracted


def apply_accesstoken_driver(kernel_dir: Path, oniro_patch: Path) -> List[str]:
    """Install Oniro's KMI-safe out-of-task_struct access_tokenid driver."""
    files = extract_new_files_from_patch(oniro_patch, ONIRO_ACCESSTOKEN_FILES)
    written: List[str] = []
    for rel, content in files.items():
        dst = kernel_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content, encoding="utf-8")
        written.append(rel)

    replace_exact_once(
        kernel_dir / "drivers/Kconfig",
        'source "drivers/android/Kconfig"\n',
        'source "drivers/android/Kconfig"\n\nsource "drivers/accesstokenid/Kconfig"\n',
        "drivers/Kconfig:accesstokenid",
    )
    replace_exact_once(
        kernel_dir / "drivers/Makefile",
        "obj-y\t\t\t\t+= android/\n",
        "obj-y\t\t\t\t+= android/\nobj-$(CONFIG_ACCESS_TOKENID)\t+= accesstokenid/\n",
        "drivers/Makefile:accesstokenid",
    )
    written.extend(["drivers/Kconfig", "drivers/Makefile"])
    return written


def apply_uapi_binder_h(kernel_dir: Path) -> str:
    """Add OpenHarmony additive UAPI ioctl structs/commands to binder.h."""
    uapi_h = kernel_dir / "include/uapi/linux/android/binder.h"
    replace_exact_once(
        uapi_h,
        "struct binder_extended_error {\n"
        "\t__u32\tid;\n"
        "\t__u32\tcommand;\n"
        "\t__s32\tparam;\n"
        "};\n",
        "struct binder_extended_error {\n"
        "\t__u32\tid;\n"
        "\t__u32\tcommand;\n"
        "\t__s32\tparam;\n"
        "};\n\n"
        "struct binder_feature_set {\n"
        "\t__u64 feature_set;\n"
        "};\n\n"
        "struct access_token {\n"
        "\t__u64 sender_tokenid;\n"
        "\t__u64 first_tokenid;\n"
        "\t__u64 reserved[2];\n"
        "};\n\n"
        "struct binder_sender_info {\n"
        "\tstruct access_token tokens;\n"
        "\t__u64 sender_pid_nr;\n"
        "};\n",
        "uapi/binder.h:structs",
    )
    replace_exact_once(
        uapi_h,
        "#define BINDER_GET_EXTENDED_ERROR\t_IOWR('b', 17, struct binder_extended_error)\n",
        "#define BINDER_GET_EXTENDED_ERROR\t_IOWR('b', 17, struct binder_extended_error)\n\n"
        "#define BINDER_FEATURE_SET\t_IOWR('b', 30, struct binder_feature_set)\n"
        "#define BINDER_GET_ACCESS_TOKEN\t_IOWR('b', 31, struct access_token)\n"
        "#define BINDER_GET_SENDER_INFO\t_IOWR('b', 32, struct binder_sender_info)\n",
        "uapi/binder.h:ioctls",
    )
    return "include/uapi/linux/android/binder.h"


def apply_android_kconfig(kernel_dir: Path) -> str:
    kconfig = kernel_dir / "drivers/android/Kconfig"
    replace_exact_once(
        kconfig,
        "endmenu\n",
        "config BINDER_SENDER_INFO\n"
        '\tbool "Get binder sender info"\n'
        "\tdefault n\n"
        "\thelp\n"
        "\t  Record the sender pid/tokens of the last delivered binder\n"
        "\t  transaction on the receiving thread and expose them via the\n"
        "\t  BINDER_GET_SENDER_INFO ioctl (OpenHarmony IPC).\n\n"
        "endmenu\n",
        "drivers/android/Kconfig:BINDER_SENDER_INFO",
    )
    return "drivers/android/Kconfig"


def apply_kmi_safe_binder(kernel_dir: Path) -> List[str]:
    """Wire KMI-safe binder_token_store into drivers/android/ without touching binder_internal.h."""
    written: List[str] = []
    for fname in ("binder_token_store.h", "binder_token_store.c"):
        src = SCRIPT_DIR / fname
        dst = kernel_dir / "drivers/android" / fname
        shutil.copyfile(src, dst)
        written.append(f"drivers/android/{fname}")

    makefile = kernel_dir / "drivers/android/Makefile"
    replace_exact_once(
        makefile,
        "obj-$(CONFIG_ANDROID_BINDER_IPC)\t+= binder.o binder_alloc.o\n",
        "obj-$(CONFIG_ANDROID_BINDER_IPC)\t+= binder.o binder_alloc.o\n"
        "binder-token-store-$(CONFIG_ACCESS_TOKENID)\t:= binder_token_store.o\n"
        "binder-token-store-$(CONFIG_BINDER_SENDER_INFO)\t:= binder_token_store.o\n"
        "obj-$(CONFIG_ANDROID_BINDER_IPC)\t+= $(binder-token-store-y)\n",
        "drivers/android/Makefile:binder_token_store",
    )
    written.append("drivers/android/Makefile")

    binder_c = kernel_dir / "drivers/android/binder.c"

    # 1. Includes and feature-set flags
    replace_exact_once(
        binder_c,
        '#include "binder_internal.h"\n#include "binder_trace.h"\n',
        "#include <linux/ohos_access_token.h>\n"
        '#include "binder_internal.h"\n'
        '#include "binder_token_store.h"\n'
        '#include "binder_trace.h"\n\n'
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "#define ENABLE_ACCESS_TOKENID 1\n"
        "#else\n"
        "#define ENABLE_ACCESS_TOKENID 0\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "#define ENABLE_BINDER_SENDER_INFO 1\n"
        "#else\n"
        "#define ENABLE_BINDER_SENDER_INFO 0\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n\n"
        "#define ACCESS_TOKENID_FEATURE_VALUE (ENABLE_ACCESS_TOKENID << 0)\n"
        "#define BINDER_SENDER_INFO_FEATURE_VALUE (ENABLE_BINDER_SENDER_INFO << 2)\n"
        "#define BINDER_CURRENT_FEATURE_SET (ACCESS_TOKENID_FEATURE_VALUE | BINDER_SENDER_INFO_FEATURE_VALUE)\n",
        "binder.c:includes",
    )

    # 2. Teardown path 1: binder_free_transaction()
    replace_exact_once(
        binder_c,
        "\tbinder_free_txn_fixups(t);\n\tkfree(t);\n",
        "\tbinder_free_txn_fixups(t);\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\tbinder_txn_token_free(t);\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n"
        "\tkfree(t);\n",
        "binder.c:binder_free_transaction",
    )

    # 3. Teardown path 2: t_outdated in binder_proc_transaction()
    replace_exact_once(
        binder_c,
        "\t\tbinder_alloc_free_buf(&proc->alloc, buffer);\n\t\tkfree(t_outdated);\n",
        "\t\tbinder_alloc_free_buf(&proc->alloc, buffer);\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\t\tbinder_txn_token_free(t_outdated);\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n"
        "\t\tkfree(t_outdated);\n",
        "binder.c:t_outdated_free",
    )

    # 4. Transaction creation: binder_transaction()
    replace_exact_once(
        binder_c,
        "\tt->from_pid = proc->pid;\n"
        "\tt->from_tid = thread->pid;\n"
        "\tt->sender_euid = task_euid(proc->tsk);\n",
        "\tt->from_pid = proc->pid;\n"
        "\tt->from_tid = thread->pid;\n"
        "\tt->sender_euid = task_euid(proc->tsk);\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\tbinder_txn_token_set(t, ohos_access_token_get(current),\n"
        "\t\t\t     ohos_access_ftoken_get(current));\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n",
        "binder.c:txn_token_set",
    )

    # 5. Teardown path 3: error cleanup in binder_transaction()
    replace_exact_once(
        binder_c,
        "err_alloc_tcomplete_failed:\n"
        "\tif (trace_binder_txn_latency_free_enabled())\n"
        "\t\tbinder_txn_latency_free(t);\n"
        "\tkfree(t);\n",
        "err_alloc_tcomplete_failed:\n"
        "\tif (trace_binder_txn_latency_free_enabled())\n"
        "\t\tbinder_txn_latency_free(t);\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\tbinder_txn_token_free(t);\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n"
        "\tkfree(t);\n",
        "binder.c:txn_error_free",
    )

    # 6. Delivery sender_pid capture in binder_thread_read()
    replace_exact_once(
        binder_c,
        "\t\t\ttrd->sender_pid =\n"
        "\t\t\t\ttask_tgid_nr_ns(sender,\n"
        "\t\t\t\t\t\ttask_active_pid_ns(current));\n"
        "\t\t\ttrace_android_vh_sync_txn_recvd(thread->task, t_from->task);\n"
        "\t\t} else {\n"
        "\t\t\ttrd->sender_pid = 0;\n"
        "\t\t}\n",
        "\t\t\ttrd->sender_pid =\n"
        "\t\t\t\ttask_tgid_nr_ns(sender,\n"
        "\t\t\t\t\t\ttask_active_pid_ns(current));\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "\t\t\tbinder_thread_sender_pid_set(thread, task_tgid_nr(sender));\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n"
        "\t\t\ttrace_android_vh_sync_txn_recvd(thread->task, t_from->task);\n"
        "\t\t} else {\n"
        "\t\t\ttrd->sender_pid = 0;\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "\t\t\tbinder_thread_sender_pid_set(thread, 0);\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n"
        "\t\t}\n",
        "binder.c:sender_pid_set",
    )

    # 7. Delivery token transfer from txn -> thread in binder_thread_read()
    replace_exact_once(
        binder_c,
        "\t\tt->buffer->allow_user_free = 1;\n"
        "\t\tif (cmd != BR_REPLY && !(t->flags & TF_ONE_WAY)) {\n",
        "\t\tt->buffer->allow_user_free = 1;\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\t\t{\n"
        "\t\t\tu64 sender_tokenid = 0, first_tokenid = 0;\n\n"
        "\t\t\tbinder_txn_token_get(t, &sender_tokenid, &first_tokenid);\n"
        "\t\t\tbinder_thread_tokens_set(thread, sender_tokenid, first_tokenid);\n"
        "\t\t}\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n"
        "\t\tif (cmd != BR_REPLY && !(t->flags & TF_ONE_WAY)) {\n",
        "binder.c:thread_tokens_set",
    )

    # 8. Thread teardown: binder_free_thread()
    replace_exact_once(
        binder_c,
        "\tput_task_struct(thread->task);\n\tkfree(thread);\n",
        "\tput_task_struct(thread->task);\n"
        "\tbinder_thread_meta_free(thread);\n"
        "\tkfree(thread);\n",
        "binder.c:binder_free_thread",
    )

    # 9. OHOS binder ioctls: BINDER_FEATURE_SET, BINDER_GET_ACCESS_TOKEN, BINDER_GET_SENDER_INFO
    replace_exact_once(
        binder_c,
        "\tcase BINDER_GET_EXTENDED_ERROR:\n"
        "\t\tret = binder_ioctl_get_extended_error(thread, ubuf);\n"
        "\t\tif (ret < 0)\n"
        "\t\t\tgoto err;\n"
        "\t\tbreak;\n",
        "\tcase BINDER_GET_EXTENDED_ERROR:\n"
        "\t\tret = binder_ioctl_get_extended_error(thread, ubuf);\n"
        "\t\tif (ret < 0)\n"
        "\t\t\tgoto err;\n"
        "\t\tbreak;\n"
        "\tcase BINDER_FEATURE_SET: {\n"
        "\t\tstruct binder_feature_set __user *features = ubuf;\n\n"
        "\t\tif (size != sizeof(struct binder_feature_set)) {\n"
        "\t\t\tret = -EINVAL;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tif (put_user(BINDER_CURRENT_FEATURE_SET, &features->feature_set)) {\n"
        "\t\t\tret = -EFAULT;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tbreak;\n"
        "\t}\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\tcase BINDER_GET_ACCESS_TOKEN: {\n"
        "\t\tstruct access_token out = { 0 };\n\n"
        "\t\tif (size != sizeof(struct access_token)) {\n"
        "\t\t\tret = -EINVAL;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tbinder_thread_tokens_get(thread, &out.sender_tokenid,\n"
        "\t\t\t\t\t &out.first_tokenid);\n"
        "\t\tif (copy_to_user(ubuf, &out, sizeof(out))) {\n"
        "\t\t\tret = -EFAULT;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tbreak;\n"
        "\t}\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "\tcase BINDER_GET_SENDER_INFO: {\n"
        "\t\tstruct binder_sender_info out = { { 0 } };\n\n"
        "\t\tif (size != sizeof(struct binder_sender_info)) {\n"
        "\t\t\tret = -EINVAL;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tbinder_thread_sender_info_get(thread,\n"
        "\t\t\t\t\t      &out.tokens.sender_tokenid,\n"
        "\t\t\t\t\t      &out.tokens.first_tokenid,\n"
        "\t\t\t\t\t      &out.sender_pid_nr);\n"
        "#ifndef CONFIG_ACCESS_TOKENID\n"
        "\t\tout.tokens.sender_tokenid = 0;\n"
        "\t\tout.tokens.first_tokenid = 0;\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n"
        "\t\tif (copy_to_user(ubuf, &out, sizeof(out))) {\n"
        "\t\t\tret = -EFAULT;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tbreak;\n"
        "\t}\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n",
        "binder.c:ioctls",
    )

    # 10. Init side-table in binder_init()
    replace_exact_once(
        binder_c,
        "\tret = binder_alloc_shrinker_init();\n\tif (ret)\n\t\treturn ret;\n",
        "\tret = binder_token_store_init();\n\tif (ret)\n\t\treturn ret;\n\n"
        "\tret = binder_alloc_shrinker_init();\n\tif (ret)\n\t\treturn ret;\n",
        "binder.c:binder_init",
    )

    written.append("drivers/android/binder.c")
    return written


def apply_oniro_verbatim_binder(kernel_dir: Path) -> List[str]:
    """Apply Oniro's struct-mutating binder hunks (LAB A/B REPRODUCER ONLY)."""
    internal_h = kernel_dir / "drivers/android/binder_internal.h"
    replace_exact_once(
        internal_h,
        "\tatomic_t tmp_ref;\n\tbool is_dead;\n\tstruct task_struct *task;\n",
        "\tatomic_t tmp_ref;\n"
        "\tbool is_dead;\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\tstruct access_token tokens;\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "\t__u64 sender_pid_nr;\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n"
        "\tstruct task_struct *task;\n",
        "oniro-verbatim:binder_thread",
    )
    replace_exact_once(
        internal_h,
        "\tspinlock_t lock;\n\tANDROID_VENDOR_DATA(1);\n",
        "\tspinlock_t lock;\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\tu64 sender_tokenid;\n"
        "\tu64 first_tokenid;\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n"
        "\tANDROID_VENDOR_DATA(1);\n",
        "oniro-verbatim:binder_transaction",
    )

    binder_c = kernel_dir / "drivers/android/binder.c"
    replace_exact_once(
        binder_c,
        '#include "binder_internal.h"\n#include "binder_trace.h"\n',
        "#include <linux/ohos_access_token.h>\n"
        '#include "binder_internal.h"\n'
        '#include "binder_trace.h"\n\n'
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "#define ENABLE_ACCESS_TOKENID 1\n"
        "#else\n"
        "#define ENABLE_ACCESS_TOKENID 0\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "#define ENABLE_BINDER_SENDER_INFO 1\n"
        "#else\n"
        "#define ENABLE_BINDER_SENDER_INFO 0\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n\n"
        "#define ACCESS_TOKENID_FEATURE_VALUE (ENABLE_ACCESS_TOKENID << 0)\n"
        "#define BINDER_SENDER_INFO_FEATURE_VALUE (ENABLE_BINDER_SENDER_INFO << 2)\n"
        "#define BINDER_CURRENT_FEATURE_SET (ACCESS_TOKENID_FEATURE_VALUE | BINDER_SENDER_INFO_FEATURE_VALUE)\n",
        "oniro-verbatim:includes",
    )
    replace_exact_once(
        binder_c,
        "\tt->from_pid = proc->pid;\n"
        "\tt->from_tid = thread->pid;\n"
        "\tt->sender_euid = task_euid(proc->tsk);\n",
        "\tt->from_pid = proc->pid;\n"
        "\tt->from_tid = thread->pid;\n"
        "\tt->sender_euid = task_euid(proc->tsk);\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\tt->sender_tokenid = ohos_access_token_get(current);\n"
        "\tt->first_tokenid = ohos_access_ftoken_get(current);\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n",
        "oniro-verbatim:txn_set",
    )
    replace_exact_once(
        binder_c,
        "\t\t\ttrd->sender_pid =\n"
        "\t\t\t\ttask_tgid_nr_ns(sender,\n"
        "\t\t\t\t\t\ttask_active_pid_ns(current));\n"
        "\t\t\ttrace_android_vh_sync_txn_recvd(thread->task, t_from->task);\n"
        "\t\t} else {\n"
        "\t\t\ttrd->sender_pid = 0;\n"
        "\t\t}\n",
        "\t\t\ttrd->sender_pid =\n"
        "\t\t\t\ttask_tgid_nr_ns(sender,\n"
        "\t\t\t\t\t\ttask_active_pid_ns(current));\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "\t\t\tbinder_inner_proc_lock(thread->proc);\n"
        "\t\t\tthread->sender_pid_nr = task_tgid_nr(sender);\n"
        "\t\t\tbinder_inner_proc_unlock(thread->proc);\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n"
        "\t\t\ttrace_android_vh_sync_txn_recvd(thread->task, t_from->task);\n"
        "\t\t} else {\n"
        "\t\t\ttrd->sender_pid = 0;\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "\t\t\tbinder_inner_proc_lock(thread->proc);\n"
        "\t\t\tthread->sender_pid_nr = 0;\n"
        "\t\t\tbinder_inner_proc_unlock(thread->proc);\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n"
        "\t\t}\n",
        "oniro-verbatim:sender_pid",
    )
    replace_exact_once(
        binder_c,
        "\t\tt->buffer->allow_user_free = 1;\n"
        "\t\tif (cmd != BR_REPLY && !(t->flags & TF_ONE_WAY)) {\n",
        "\t\tt->buffer->allow_user_free = 1;\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\t\tbinder_inner_proc_lock(thread->proc);\n"
        "\t\tthread->tokens.sender_tokenid = t->sender_tokenid;\n"
        "\t\tthread->tokens.first_tokenid = t->first_tokenid;\n"
        "\t\tbinder_inner_proc_unlock(thread->proc);\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n"
        "\t\tif (cmd != BR_REPLY && !(t->flags & TF_ONE_WAY)) {\n",
        "oniro-verbatim:thread_tokens",
    )
    replace_exact_once(
        binder_c,
        "\tcase BINDER_GET_EXTENDED_ERROR:\n"
        "\t\tret = binder_ioctl_get_extended_error(thread, ubuf);\n"
        "\t\tif (ret < 0)\n"
        "\t\t\tgoto err;\n"
        "\t\tbreak;\n",
        "\tcase BINDER_GET_EXTENDED_ERROR:\n"
        "\t\tret = binder_ioctl_get_extended_error(thread, ubuf);\n"
        "\t\tif (ret < 0)\n"
        "\t\t\tgoto err;\n"
        "\t\tbreak;\n"
        "\tcase BINDER_FEATURE_SET: {\n"
        "\t\tstruct binder_feature_set __user *features = ubuf;\n\n"
        "\t\tif (size != sizeof(struct binder_feature_set)) {\n"
        "\t\t\tret = -EINVAL;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tif (put_user(BINDER_CURRENT_FEATURE_SET, &features->feature_set)) {\n"
        "\t\t\tret = -EINVAL;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tbreak;\n"
        "\t}\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\tcase BINDER_GET_ACCESS_TOKEN: {\n"
        "\t\tstruct access_token __user *tokens = ubuf;\n"
        "\t\tu64 token, ftoken;\n\n"
        "\t\tif (size != sizeof(struct access_token)) {\n"
        "\t\t\tret = -EINVAL;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tbinder_inner_proc_lock(proc);\n"
        "\t\ttoken = thread->tokens.sender_tokenid;\n"
        "\t\tftoken = thread->tokens.first_tokenid;\n"
        "\t\tbinder_inner_proc_unlock(proc);\n"
        "\t\tif (put_user(token, &tokens->sender_tokenid) ||\n"
        "\t\t    put_user(ftoken, &tokens->first_tokenid)) {\n"
        "\t\t\tret = -EINVAL;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tbreak;\n"
        "\t}\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "\tcase BINDER_GET_SENDER_INFO: {\n"
        "\t\tstruct binder_sender_info __user *sender = ubuf;\n"
        "\t\tu64 token = 0, ftoken = 0, sender_pid_nr;\n\n"
        "\t\tif (size != sizeof(struct binder_sender_info)) {\n"
        "\t\t\tret = -EINVAL;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tbinder_inner_proc_lock(proc);\n"
        "#ifdef CONFIG_ACCESS_TOKENID\n"
        "\t\ttoken = thread->tokens.sender_tokenid;\n"
        "\t\tftoken = thread->tokens.first_tokenid;\n"
        "#endif /* CONFIG_ACCESS_TOKENID */\n"
        "\t\tsender_pid_nr = thread->sender_pid_nr;\n"
        "\t\tbinder_inner_proc_unlock(proc);\n"
        "\t\tif (put_user(token, &sender->tokens.sender_tokenid) ||\n"
        "\t\t    put_user(ftoken, &sender->tokens.first_tokenid) ||\n"
        "\t\t    put_user(sender_pid_nr, &sender->sender_pid_nr)) {\n"
        "\t\t\tret = -EFAULT;\n"
        "\t\t\tgoto err;\n"
        "\t\t}\n"
        "\t\tbreak;\n"
        "\t}\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n",
        "oniro-verbatim:ioctls",
    )
    return ["drivers/android/binder_internal.h", "drivers/android/binder.c"]


def apply_patch(kernel_dir: Path, oniro_patch: Path, mode: str) -> Dict[str, object]:
    before_hashes = {
        rel: sha256_file(kernel_dir / rel) for rel in KMI_PROTECTED_HEADERS
    }
    modified: List[str] = []
    modified.extend(apply_accesstoken_driver(kernel_dir, oniro_patch))
    modified.append(apply_uapi_binder_h(kernel_dir))
    modified.append(apply_android_kconfig(kernel_dir))
    if mode == "kmi-safe":
        modified.extend(apply_kmi_safe_binder(kernel_dir))
    elif mode == "oniro-verbatim":
        modified.extend(apply_oniro_verbatim_binder(kernel_dir))
    else:
        raise ValueError(f"Unsupported mode: {mode}")

    after_hashes = {
        rel: sha256_file(kernel_dir / rel) for rel in KMI_PROTECTED_HEADERS
    }
    changed_protected = [
        rel for rel in KMI_PROTECTED_HEADERS if before_hashes[rel] != after_hashes[rel]
    ]
    if mode == "kmi-safe" and changed_protected:
        raise RuntimeError(
            f"KMI VIOLATION: protected headers changed in kmi-safe mode: {changed_protected}"
        )

    return {
        "mode": mode,
        "modified_files": sorted(set(modified)),
        "protected_headers_changed": changed_protected,
        "protected_header_sha256_unchanged": len(changed_protected) == 0,
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel-dir", type=Path, required=True)
    ap.add_argument("--oniro-patch", type=Path, required=True)
    ap.add_argument(
        "--mode",
        choices=("kmi-safe", "oniro-verbatim"),
        default="kmi-safe",
    )
    args = ap.parse_args(argv)
    summary = apply_patch(args.kernel_dir, args.oniro_patch, args.mode)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
