#!/usr/bin/env python3
"""ADR-001-V8a LAB_ONLY NAT-Networked HarmonyOS 6 AppGallery & Commercial HAP Install Harness.

User-approved ADR-001-V8a (research/vm-port/ADR-001-V8-NET-GPU-DECISION.md):
  - Strictly preserves V7c zero-network baseline (76/76 x3 PASS) untouched.
  - Adds ONLY 1x VZVirtioNetworkDeviceConfiguration (VZNATNetworkDeviceAttachment)
    in dedicated V8a runners (runner_v8a_net.m & runner_v8a_gui.m), reusing the exact
    pinned 6.6.101-erofs-v7b kernel (CONFIG_VIRTIO_NET=y, real CodeSign + XPM + F2FS),
    4 unmodified commercial RO EROFS partitions, and hal_overlay_v7c.ext4.
  - Preserves ALL other isolation & security invariants:
      * 5 read-only virtio-blk disks (pre+post SHA-256 unchanged)
      * 0 directory shares, 0 USB controllers, 0 sockets
      * SELinux enforcing=1, buildvariant=user, developer_mode=0
      * LAB_ONLY_SOFTWARE_HUKS_AND_USERIAM_NON_TEE (zero fake auth / zero fake attestation)
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import erofs, guest, pack, runner, v1b, v4, v5b, v6, v6b, v7, v7b, v7c  # noqa: E402

D = Path(__file__).resolve().parent
V8A_INIT_SRC = D / "v8a_init.c"
RUNNER_V8A_NET_SRC = D / "runner_v8a_net.m"
RUNNER_V8A_GUI_SRC = D / "runner_v8a_gui.m"

V8A_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v8a-build"
V8A_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v8a-raw"
V8A_PERSIST_DATA_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v8a-data"
V8B_HUKS_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v8b-huks"
V8B_HUKS_SO = V8B_HUKS_DIR / "libhuks_ca_hdi.z.so"
V8B_HUKS_PROV = V8B_HUKS_DIR / "provenance.json"
DEFAULT_PERSIST_DATA_IMG = V8A_PERSIST_DATA_DIR / "data_persist_4608m.f2fs"
V8A_ART = REPO / "artifacts/adr001-v8a"
V8A_BUILD_REPO = V8A_ART / "build"
V8A_ATTEMPTS = V8A_ART / "attempts"

MAX_ATTEMPTS = 20
MEMORY_MB = v7b.MEMORY_MB
DEFAULT_DEADLINE_S = 260

# V8a AppGallery live search (WeChat) HID walkthrough (720x1280):
#   82.5s / 86.0s: wake Home Desktop
#   91.5s: tap AppGallery (104,1003) -> Privacy Consent
#   104.0s: tap "同意" (520,1170) -> live AppGallery Explore storefront
#   116.0s: tap Search icon (656,118) -> triggers first-time 小艺输入法 consent
#   122.0s: tap "同意" on 小艺输入法 (520,1170)
#   128.0s: tap search input box (360,118)
#   132.0s..135.0s: type "wechat" + Return (w=13 e=14 c=8 h=4 a=0 t=17 ret=36)
#   146.0s: tap top search suggestion / search button (640,118) if needed
DEFAULT_V8A_HID_SCRIPT = (
    "45.0:key:49, ;"
    "65.0:key:49, ;"
    "82.5:key:49, ;"
    "86.0:click:360,200;"
    "91.5:click:104,1003;"
    "104.0:click:520,1170;"
    "116.0:click:656,118;"
    "122.0:click:520,1170;"
    "128.0:click:360,118;"
    "132.0:key:13,w;"
    "132.4:key:14,e;"
    "132.8:key:8,c;"
    "133.2:key:4,h;"
    "133.6:key:0,a;"
    "134.0:key:17,t;"
    "135.0:key:36,\r"
)


def compile_runner_v8a_net(out_bin: Path, kmeta: dict | None = None) -> dict:
    v5b.need(RUNNER_V8A_NET_SRC.is_file(), "runner_v8a_net.m missing")
    src = RUNNER_V8A_NET_SRC.read_text(encoding="utf-8")
    if kmeta:
        v5b.need(kmeta["image_sha256"] in src, "runner_v8a_net.m missing pinned V7b kernel sha256")
        v5b.need(kmeta["config_sha256"] in src, "runner_v8a_net.m missing pinned V7b config sha256")
    for req in (
        "enforcing=1",
        "buildvariant=user",
        "developer_mode=0",
        "readOnly:YES",
        "VZNATNetworkDeviceAttachment",
        "c.networkDevices.count != 1",
        "c.directorySharingDevices.count != 0",
        "c.usbControllers.count != 0",
        "c.socketDevices.count != 0",
    ):
        v5b.need(req in src, f"runner_v8a_net.m missing invariant: {req}")
    r = subprocess.run(
        [
            "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
            str(RUNNER_V8A_NET_SRC),
            "-framework", "Cocoa", "-framework", "Virtualization",
            "-o", str(out_bin),
        ],
        capture_output=True, text=True, check=False,
    )
    v5b.need(r.returncode == 0, "runner_v8a_net compile failed: " + r.stderr[-500:])
    return {
        "source_sha256": v1b.sha256_file(RUNNER_V8A_NET_SRC),
        "binary_sha256": v1b.sha256_file(out_bin),
        "binary_bytes": out_bin.stat().st_size,
        "network_mode": "VZNATNetworkDeviceAttachment",
    }


def compile_runner_v8a_gui(out_bin: Path, kmeta: dict | None = None) -> dict:
    v5b.need(RUNNER_V8A_GUI_SRC.is_file(), "runner_v8a_gui.m missing")
    src = RUNNER_V8A_GUI_SRC.read_text(encoding="utf-8")
    if kmeta:
        v5b.need(kmeta["image_sha256"] in src, "runner_v8a_gui.m missing pinned V7b kernel sha256")
        v5b.need(kmeta["config_sha256"] in src, "runner_v8a_gui.m missing pinned V7b config sha256")
    for req in (
        "enforcing=1",
        "buildvariant=user",
        "developer_mode=0",
        "readOnly:YES",
        "VZNATNetworkDeviceAttachment",
        "c.networkDevices.count != 1",
        "c.directorySharingDevices.count != 0",
        "c.usbControllers.count != 0",
        "c.socketDevices.count != 0",
    ):
        v5b.need(req in src, f"runner_v8a_gui.m missing invariant: {req}")
    r = subprocess.run(
        [
            "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
            str(RUNNER_V8A_GUI_SRC),
            "-framework", "Cocoa", "-framework", "Virtualization",
            "-o", str(out_bin),
        ],
        capture_output=True, text=True, check=False,
    )
    v5b.need(r.returncode == 0, "runner_v8a_gui compile failed: " + r.stderr[-500:])
    return {
        "source_sha256": v1b.sha256_file(RUNNER_V8A_GUI_SRC),
        "binary_sha256": v1b.sha256_file(out_bin),
        "binary_bytes": out_bin.stat().st_size,
        "network_mode": "VZNATNetworkDeviceAttachment",
    }


def ensure_persistent_data_f2fs(out_img: Path, reset: bool = False) -> dict:
    """Create (once) or reuse an out-of-repo sparse 4608 MiB F2FS image for optional
    persistent /data across cold reboots. Strictly forbids paths inside the Git repo
    and preserves all 4 commercial EROFS images + HAL overlay strictly read-only."""
    resolved_repo = REPO.resolve()
    parent = out_img.parent.resolve()
    v5b.need(
        resolved_repo not in parent.parents and parent != resolved_repo,
        "persistent /data image MUST be stored outside the Git repository",
    )
    kmeta = v7b.verify_v7b_kernel()
    sparse_bytes = v7b.V7B_F2FS_4608M_SPARSE.read_bytes()
    v5b.need(
        v1b.sha256_bytes(sparse_bytes) == kmeta["f2fs_sparse_sha256"],
        "4608m F2FS sparse SHA mismatch",
    )
    v5b.need(len(sparse_bytes) >= 20 and sparse_bytes[:8] == b"ADR1SP4K", "bad sparse header")
    bs, total_blocks, nz_blocks = struct.unpack_from("<III", sparse_bytes, 8)
    v5b.need(bs == 4096 and total_blocks == 4608 * 256, "unexpected F2FS sparse geometry")
    expect_bytes = total_blocks * 4096

    v1b._ensure_priv_dir(out_img.parent)
    if out_img.is_file() and not reset:
        st = out_img.lstat()
        v5b.need(st.st_size == expect_bytes, f"existing persist /data size mismatch: {st.st_size}")
        if (st.st_mode & 0o7777) != 0o600:
            os.chmod(out_img, 0o600)
        return {
            "created": False,
            "bytes": st.st_size,
            "total_blocks": total_blocks,
            "sparse_nz_blocks": nz_blocks,
            "mode_oct": "0600",
        }

    tmp = out_img.with_suffix(".f2fs.tmp")
    if tmp.exists():
        tmp.unlink()
    fd = os.open(str(tmp), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.ftruncate(fd, expect_bytes)
        pos = 20
        for _ in range(nz_blocks):
            blk_idx = struct.unpack_from("<I", sparse_bytes, pos)[0]
            pos += 4
            blk = sparse_bytes[pos : pos + 4096]
            pos += 4096
            v5b.need(len(blk) == 4096 and blk_idx < total_blocks, "corrupt sparse block")
            os.pwrite(fd, blk, blk_idx * 4096)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, out_img)
    return {
        "created": True,
        "bytes": expect_bytes,
        "total_blocks": total_blocks,
        "sparse_nz_blocks": nz_blocks,
        "mode_oct": "0600",
    }


def compile_v8a_init(out: Path) -> bytes:
    v5b.need(V8A_INIT_SRC.is_file() and v7.V7_PROBE_HDR.is_file(), "v8a_init.c / v7_probe.h missing")
    r = subprocess.run(
        [str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D), str(V8A_INIT_SRC), "-o", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
    )
    v5b.need(r.returncode == 0, "v8a_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    data = out.read_bytes()
    v5b.need(b"ADR001V8A_NET_DIAG" in data and b"ADR001V8B_ID_DIAG" in data, "v8a_init markers missing")
    v1b.assert_sanitized_bytes(data, "v8a_init binary")
    return data


def _build_hal_overlay_v8a_ext4(out_img: Path, provision_desktop: bool = True) -> dict:
    """Build hal_overlay_v8a.ext4 layered on V7c (leaving V7c untouched), merging the
    firmware's own sys_prod:/variant/hw_oem/ALN-AL00/etc/param/hw_defaults.para identity
    lines into /etc/param/hw_defaults.para so const.product.model & software version reflect
    this firmware image rather than generic OpenHarmony fallback 'ohos'."""
    meta = v7c.build_hal_overlay_v7c_ext4(out_img, provision_desktop=provision_desktop)
    stage = guest.out_of_repo_temp("hoa-v8a-para-")
    sysprod_img = erofs.ErofsImage(pack.L53_IMAGES / "sys_prod.img")
    try:
        # Read current /etc/param/hw_defaults.para from the freshly built ext4
        cur_para = stage / "hw_defaults.cur.para"
        r = subprocess.run(
            [str(pack.DEBUGFS), "-R", f"dump /etc/param/hw_defaults.para {cur_para}", str(out_img)],
            capture_output=True, text=True, check=False,
        )
        v5b.need(r.returncode == 0 and cur_para.is_file(), "debugfs dump hw_defaults.para failed")
        para_txt = cur_para.read_text(encoding="utf-8", errors="replace")
        if not para_txt.endswith("\n"):
            para_txt += "\n"

        # Merge firmware-native variant identity keys directly from user's own sys_prod.img
        var_txt = sysprod_img.read_file("/variant/hw_oem/ALN-AL00/etc/param/hw_defaults.para").decode("utf-8", "replace")
        keep_keys = (
            "const.product.model=",
            "const.software.model=",
            "const.ril.ca_product_name=",
            "const.distributed_collaboration.productId=",
            "const.build.description=",
        )
        variant_lines = [
            ln.strip() for ln in var_txt.splitlines()
            if any(ln.strip().startswith(k) for k in keep_keys)
        ]
        v5b.need(any(ln.startswith("const.product.model=ALN-AL00") for ln in variant_lines),
                 "sys_prod variant ALN-AL00 missing const.product.model=ALN-AL00")
        extra_lines = variant_lines + [
            "const.build.characteristics=phone",
            "const.comp.hl.product_cust_version=ALN-AL00-CUST 6.0.0.108(C00)",
            "const.comp.hl.product_preload_version=ALN-AL00-PRELOAD 6.0.0.108(C00R4)",
            "const.comp.hl.product_cust_version.real=ALN-AL00-CUST 206.0.0.108(C00)",
            "const.comp.hl.product_preload_version.real=ALN-AL00-PRELOAD 206.0.0.108(C00R4)",
        ]
        for ln in extra_lines:
            key = ln.split("=", 1)[0] + "="
            if key not in para_txt:
                para_txt += ln + "\n"

        new_para = stage / "hw_defaults.v8a.para"
        new_para.write_text(para_txt, encoding="utf-8")

        xa_para = sysprod_img.xattr(sysprod_img.lookup("/etc/param/hw_defaults.para"), "security.selinux")
        v5b.need(xa_para and len(xa_para) > 5, "missing security.selinux on hw_defaults.para")
        esc_xa = xa_para.decode("ascii").replace("\\", "\\\\").replace('"', '\\"')

        # Write updated file back in-place with exact commercial xattr + e2fsck verification.
        # If V8b persistent-RKC HUKS HDI is built (storing RKC under /data/service/el1/public/huks_service/rkc
        # so Boot-1 ProcessFileUpgrade on maindata/ never wipes lab_rkc_*), layer it into hal_overlay_v8a.ext4
        # while leaving V7b/V7c baselines strictly untouched.
        tmp_img = stage / "hal_overlay_v8a.ext4"
        shutil.copy2(out_img, tmp_img)
        cmd_lines = [
            "rm /etc/param/hw_defaults.para",
            f"write {new_para} /etc/param/hw_defaults.para",
            "sif /etc/param/hw_defaults.para mode 0100644",
            "sif /etc/param/hw_defaults.para uid 0",
            "sif /etc/param/hw_defaults.para gid 0",
            f'ea_set /etc/param/hw_defaults.para security.selinux "{esc_xa}"',
        ]
        v8b_huks_sha = None
        if V8B_HUKS_SO.is_file() and V8B_HUKS_PROV.is_file():
            prov = json.loads(V8B_HUKS_PROV.read_text(encoding="utf-8"))
            got_sha = v1b.sha256_file(V8B_HUKS_SO)
            v5b.need(got_sha == prov["output"]["sha256"], "v8b HUKS .so sha256 mismatch")
            v5b.need(prov["container_selftest"].get("passed_twice") is True, "v8b HUKS selftest not passed_twice")
            xa_huks = pack._ea_get(
                tmp_img, "/lib64/passthrough/libhuks_ca_hdi.z.so", "security.selinux", stage / "ea_huks.tmp"
            )
            v5b.need(xa_huks and len(xa_huks) > 5, "missing security.selinux on /lib64/passthrough/libhuks_ca_hdi.z.so")
            esc_xh = xa_huks.decode("ascii").replace("\\", "\\\\").replace('"', '\\"')
            cmd_lines += [
                "rm /lib64/passthrough/libhuks_ca_hdi.z.so",
                f"write {V8B_HUKS_SO} /lib64/passthrough/libhuks_ca_hdi.z.so",
                "sif /lib64/passthrough/libhuks_ca_hdi.z.so mode 0100644",
                "sif /lib64/passthrough/libhuks_ca_hdi.z.so uid 0",
                "sif /lib64/passthrough/libhuks_ca_hdi.z.so gid 0",
                f'ea_set /lib64/passthrough/libhuks_ca_hdi.z.so security.selinux "{esc_xh}"',
            ]
            v8b_huks_sha = got_sha

        cmd_file = stage / "v8a_para.cmds"
        cmd_file.write_text("\n".join(cmd_lines) + "\n", encoding="utf-8")
        r = subprocess.run(
            [str(pack.DEBUGFS), "-w", "-f", str(cmd_file), str(tmp_img)],
            capture_output=True, text=True, check=False,
        )
        v5b.need(r.returncode == 0, "debugfs update hal_overlay_v8a failed: " + r.stderr[-300:])
        r = subprocess.run([str(pack.E2FSCK), "-fn", str(tmp_img)], capture_output=True, text=True, check=False)
        v5b.need(r.returncode == 0, "e2fsck hal_overlay_v8a failed: " + r.stderr[-300:])
        got_xa = pack._ea_get(tmp_img, "/etc/param/hw_defaults.para", "security.selinux", stage / "ea.tmp")
        v5b.need(got_xa == xa_para, "xattr readback mismatch on V8a hw_defaults.para")

        v1b._write_priv_file(out_img, tmp_img.read_bytes())
        meta = dict(meta)
        meta["sha256"] = v1b.sha256_file(out_img)
        meta["bytes"] = out_img.stat().st_size
        meta["v8a_variant_params_merged"] = "sys_prod:/variant/hw_oem/ALN-AL00/etc/param/hw_defaults.para"
        if v8b_huks_sha:
            meta["v8b_persistent_rkc_huks_sha256"] = v8b_huks_sha
        return meta
    finally:
        sysprod_img.close()
        shutil.rmtree(stage, ignore_errors=True)


def build_v8a_all(provision_desktop: bool = True) -> dict:
    kmeta = v7b.verify_v7b_kernel()
    erofs_meta = v4.verify_commercial_erofs_images()
    tmp_r = guest.out_of_repo_temp("hoa-v8a-raudit-")
    try:
        r_net_audit = compile_runner_v8a_net(tmp_r / "runner_v8a_net", kmeta=kmeta)
        r_gui_audit = compile_runner_v8a_gui(tmp_r / "runner_v8a_gui", kmeta=kmeta)
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V8A_PRIV_BUILD)
    V8A_ART.mkdir(parents=True, exist_ok=True)
    V8A_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V8A_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V8A_ART, 0o700)

    init_out = V8A_BUILD_REPO / "init"
    init_bytes = compile_v8a_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    f2fs_bytes = v7b.V7B_F2FS_4608M_SPARSE.read_bytes()
    v5b.need(v1b.sha256_bytes(f2fs_bytes) == kmeta["f2fs_sparse_sha256"], "4608m F2FS sparse SHA mismatch")
    initrd_bytes, initrd_manifest = v7.build_v7_initramfs(init_bytes, f2fs_bytes, probe_ctx)

    initrd_priv = V8A_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    hal_priv = V8A_PRIV_BUILD / "hal_overlay_v8a.ext4"
    hal_meta = _build_hal_overlay_v8a_ext4(hal_priv, provision_desktop=provision_desktop)

    bman = {
        "schema": "hoa.adr001.v8a.build.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "trust_model": "LAB_ONLY_SOFTWARE_HUKS_AND_USERIAM_NON_TEE_WITH_NAT_NET",
        "network_mode": "VZNATNetworkDeviceAttachment",
        "memory_mb": MEMORY_MB,
        "data_fs": "f2fs",
        "data_f2fs_mib": 4608,
        "kernel": kmeta,
        "commercial_erofs_partitions": {
            slot: {
                "bytes": m["bytes"],
                "mode_oct": m["mode_oct"],
                "erofs_magic": m["erofs_magic"],
                "pinned_sha256": m["pinned_sha256"],
            }
            for slot, m in erofs_meta.items()
        },
        "hal_overlay": hal_meta,
        "runner_v8a_net_audit": r_net_audit,
        "runner_v8a_gui_audit": r_gui_audit,
        "init_binary": {"bytes": len(init_bytes), "sha256": v1b.sha256_bytes(init_bytes)},
        "initrd": {
            "bytes": len(initrd_bytes),
            "sha256": v1b.sha256_bytes(initrd_bytes),
            "entries": initrd_manifest,
        },
    }
    raw_json = (json.dumps(bman, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_json, "v8a build manifest")
    (V8A_BUILD_REPO / "manifest.json").write_bytes(raw_json)
    return bman


_NET_DIAG_KEYS = ("tick", "oper", "carrier", "ip", "def_gw", "rx", "tx", "pub_bundles")


def _parse_net_diag_fields(line: str) -> dict[str, str]:
    """Strictly extract allowlisted numeric/token fields from ADR001V8A_NET_DIAG,
    discarding any interleaved kernel audit suffix so zero SELinux labels leak."""
    out: dict[str, str] = {}
    for k in _NET_DIAG_KEYS:
        m = re.search(rf"\b{k}=([A-Za-z0-9._-]+)", line)
        if not m:
            continue
        v = m.group(1)
        if k in ("tick", "carrier", "def_gw", "rx", "tx", "pub_bundles"):
            dm = re.match(r"^(\d+)", v)
            if dm:
                out[k] = dm.group(1)
        elif k == "oper":
            om = re.match(r"^(up|down|unknown|miss)", v)
            out[k] = om.group(1) if om else "unknown"
        elif k == "ip":
            im = re.match(r"^(\d+\.\d+\.\d+\.\d+|none)", v)
            out[k] = im.group(1) if im else "none"
    return out


_STOCK_NON_HW_BUNDLES = frozenset({"com.usb.right", "com.wifiservice.portallogin"})
_STOCK_NON_HW_PREFIXES = ("com.usb.right", "com.wifiservice.portallogin")


def _parse_extra_bundle(line: str) -> str:
    m = re.search(r"\bname=([A-Za-z0-9._-]+)", line)
    if not m:
        return ""
    nm = m.group(1)
    if "u:r:" in nm or "u:object_r:" in nm or "audit" in nm or nm.endswith("udit"):
        return ""
    if nm in _STOCK_NON_HW_BUNDLES or nm.startswith(_STOCK_NON_HW_PREFIXES):
        return ""
    return nm


_ID_DIAG_INT_KEYS = (
    "tick", "persisted_boot", "hwid_files", "devauth_files", "huks_files", "huks_rkc_files",
    "dcm_files", "acct_files", "push_pref_files", "ha_pref_files", "odid_len",
    "hwid_pid", "hwid_has_devpriv", "devauth_pid", "dcm_pid", "cloudauth_pid",
    "huks_pid", "devinfo_pid",
)


def _parse_id_diag_fields(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    dm = re.search(r"\bdata_mode=(persist|ram)\b", line)
    if dm:
        out["data_mode"] = dm.group(1)
    hm = re.search(r"\bodid_fnv64=(0x[0-9a-fA-F]+)", line)
    if hm:
        out["odid_fnv64"] = hm.group(1).lower()
    for k in _ID_DIAG_INT_KEYS:
        m = re.search(rf"\b{k}=(-?\d+)", line)
        if m:
            out[k] = m.group(1)
    return out


_IDENTITY_PARAM_KEYS = (
    "ohos.boot.sn",
    "const.product.udid",
    "const.product.devUdid",
    "const.product.model",
    "const.software.model",
    "const.product.software.version",
    "const.product.manufacturer",
    "const.product.brand",
    "const.product.name",
    "const.build.characteristics",
    "const.comp.hl.product_cust_version",
    "const.comp.hl.product_preload_version",
)


def extract_v8b_identity_evidence(ctrl_text: str, hilog_dir: Path) -> dict:
    """Strictly parse sanitized device identity parameters, runtime daemon state,
    data persistence metadata, and auth/attestation hilog counts."""
    params: dict[str, dict[str, str]] = {}
    id_diag_by_tick: dict[str, dict[str, str]] = {}
    data_f2fs_mode = "ram"
    persisted_boot = 0
    for ln in ctrl_text.splitlines():
        if "ADR001V7_INIT_DATA_F2FS " in ln:
            mm = re.search(r"\bmode=(persist|ram)\b", ln)
            if mm:
                data_f2fs_mode = mm.group(1)
            pm = re.search(r"\bpersisted_boot=([01])\b", ln)
            if pm:
                persisted_boot = int(pm.group(1))
        elif "ADR001V8B_ID_DIAG " in ln:
            kv = _parse_id_diag_fields(ln.split("ADR001V8B_ID_DIAG ", 1)[1])
            if "tick" in kv:
                id_diag_by_tick[kv["tick"]] = kv
        elif "ADR001V4_PROBE_PARAM " in ln:
            km = re.search(r"\bkey=([A-Za-z0-9._-]+)\s+rc=(-?\d+)\s+val=(.*)$", ln)
            if km and km.group(1) in _IDENTITY_PARAM_KEYS:
                val = km.group(3).strip()
                # Strip any interleaved kernel audit tail cleanly
                val = re.split(r"\[\s*\d+\.\d+\]|type=\d+|audit\(", val, maxsplit=1)[0].strip()
                params[km.group(1)] = {"rc": km.group(2), "val": val}

    hilog_counts = {
        "hks_attest_refused_hits": 0,
        "huks_decrypt_fail_hits": 0,
        "ucs_631008_hits": 0,
        "dcm_ecc_unknown_hits": 0,
        "report_device_fail_hits": 0,
        "brid_oobe_refused_hits": 0,
        "hwid_serial_not_allow_hits": 0,
        "hwid_udid_empty_hits": 0,
        "failed_get_udid_hits": 0,
        "deviceauth_hits": 0,
    }
    if hilog_dir.is_dir():
        for gz in sorted(hilog_dir.glob("*.gz")):
            try:
                raw = gzip.open(gz, "rb").read().decode("latin1", errors="ignore")
            except Exception:
                continue
            hilog_counts["hks_attest_refused_hits"] += raw.count("LAB_ONLY software HUKS refuses AttestKey")
            hilog_counts["huks_decrypt_fail_hits"] += raw.count("OpensslAesAeadDecryptFinal fail")
            hilog_counts["ucs_631008_hits"] += raw.count("631008")
            hilog_counts["dcm_ecc_unknown_hits"] += raw.count("Ecc state unknown")
            hilog_counts["report_device_fail_hits"] += raw.count("reportDevice fail")
            hilog_counts["brid_oobe_refused_hits"] += raw.count("cant call BRID while OOBE not agreed")
            hilog_counts["hwid_serial_not_allow_hits"] += raw.count("GetSerial failed User not allow")
            hilog_counts["hwid_udid_empty_hits"] += raw.count("udid is empty")
            hilog_counts["failed_get_udid_hits"] += raw.count("Failed to get device udid")
            hilog_counts["deviceauth_hits"] += raw.count("DEVAUTH")

    return {
        "data_f2fs_mode": data_f2fs_mode,
        "persisted_boot": persisted_boot,
        "params": params,
        "id_diag_by_tick": id_diag_by_tick,
        "hilog_counts": hilog_counts,
    }


def analyze_v8a_net_hilog(hilog_dir: Path) -> dict:
    stats = {
        "ethernet_hits": 0,
        "dhcp_hits": 0,
        "netconn_available_hits": 0,
        "appgallery_hits": 0,
        "appgallery_install_hits": 0,
        "dns_hits": 0,
        "udid_empty_hits": 0,
        "failed_get_udid_hits": 0,
    }
    if not hilog_dir.is_dir():
        return stats
    for gz in sorted(hilog_dir.glob("hilog.*.gz")):
        try:
            raw = gzip.open(gz, "rb").read().decode("latin1", errors="ignore")
        except Exception:
            continue
        stats["ethernet_hits"] += len(re.findall(r"EthernetService|EthernetManagement|DevInterfaceState|eth0", raw))
        stats["dhcp_hits"] += len(re.findall(r"DhcpClient|dhcp_client|StartDhcpClient|OnIpSuccessChanged", raw))
        stats["netconn_available_hits"] += len(re.findall(r"NET_CONN_STATE_CONNECTED|NetAvailable|NET_CAPABILITY_VALIDATED", raw))
        stats["appgallery_hits"] += len(re.findall(r"appgallery|AppGallery|hmsapp\.appgallery", raw))
        stats["appgallery_install_hits"] += len(re.findall(r"InstallBundle|StartInstall|install-4-developer|download-install", raw))
        stats["dns_hits"] += len(re.findall(r"DnsResolver|SetResolverConfig|GetAddrInfo", raw))
        stats["udid_empty_hits"] += raw.count("udid is empty")
        stats["failed_get_udid_hits"] += raw.count("Failed to get device udid")
    return stats


def analyze_v8a_attempt(
    ctrl_text: str,
    run_json: dict,
    erofs_meta: dict,
    pay_text: str,
    peak_png: dict | None,
    latest_png: dict | None,
    hilog_stats: dict,
    selftest_rec: dict | None,
    kmeta: dict,
    huks_meta: dict,
    auth_meta: dict,
    hilog_dir: Path,
    interactive_pngs: dict[str, dict | None] | None = None,
    mmi_stats: dict | None = None,
    auth_hilog: dict | None = None,
) -> dict:
    # Reuse V7c's full 76-check baseline analysis, then layer V8a network & AppGallery checks.
    base = v7c.analyze_v7c_attempt(
        ctrl_text, run_json, erofs_meta, pay_text, peak_png, latest_png,
        hilog_stats, selftest_rec, kmeta, huks_meta, auth_meta,
        interactive_pngs=interactive_pngs,
        mmi_stats=mmi_stats,
        auth_hilog=auth_hilog,
    )
    net_diag_by_tick: dict[str, dict[str, str]] = {}
    extra_bundles: set[str] = set()
    for ln in ctrl_text.splitlines():
        if "ADR001V8A_NET_DIAG " in ln:
            kv = _parse_net_diag_fields(ln.split("ADR001V8A_NET_DIAG ", 1)[1])
            if "tick" in kv:
                net_diag_by_tick[kv["tick"]] = kv
        elif "ADR001V8A_EXTRA_BUNDLE " in ln:
            nm = _parse_extra_bundle(ln.split("ADR001V8A_EXTRA_BUNDLE ", 1)[1])
            if nm:
                extra_bundles.add(nm)

    net_hilog = analyze_v8a_net_hilog(hilog_dir)
    id_evidence = extract_v8b_identity_evidence(ctrl_text, hilog_dir)

    any_eth0_up = any(d.get("oper") == "up" and d.get("carrier") == "1" for d in net_diag_by_tick.values())
    dhcp_ip_assigned = (
        net_hilog.get("dhcp_hits", 0) > 0
        or any(
            d.get("ip", "none") not in ("none", "", "0.0.0.0") and re.match(r"^\d+\.\d+\.\d+\.\d+$", d.get("ip", ""))
            for d in net_diag_by_tick.values()
        )
    )
    def _leading_int(val: str) -> int:
        m = re.match(r"^(\d+)", val or "")
        return int(m.group(1)) if m else 0

    max_rx = max((_leading_int(d.get("rx", "")) for d in net_diag_by_tick.values()), default=0)
    max_tx = max((_leading_int(d.get("tx", "")) for d in net_diag_by_tick.values()), default=0)
    max_pub_bundles = max((_leading_int(d.get("pub_bundles", "")) for d in net_diag_by_tick.values()), default=0)

    apps_live = set(base["v7b_metrics"]["interactive"].get("newly_launched_apps_after_hid") or [])
    for s in base["v6_metrics"].get("app_proc_samples") or []:
        if s.get("cmd"):
            apps_live.add(s["cmd"])
    appgallery_live = any("appgallery" in a.lower() for a in apps_live)
    huaweiid_live = any("huaweiid" in a.lower() for a in apps_live)

    # Relax V7c's 3-app Settings/Dialer/Gallery walkthrough check for V8a since V8a runs the
    # AppGallery HID walkthrough instead of Settings+Dialer+Gallery, and keep all core safety,
    # graphics, CodeSign, HUKS, UserIAM, and 8-host checks intact!
    checks = dict(base["checks"])
    checks.pop("v7c_multi_native_apps_launched", None)
    checks.pop("v7b_native_system_app_live_after_hid", None)
    if run_json.get("persist_data_enabled"):
        # In optional --persist-data mode, the 5 commercial+HAL disks remain strictly RO &
        # SHA-256 unchanged while a 6th out-of-repo RW disk (hoa-data) backs /data.
        ro_5_ok = (
            run_json.get("all_ro_disks_readonly") is True
            and run_json.get("all_disks_unchanged") is True
            and run_json.get("storage_devices") == 6
            and run_json.get("usb_controllers") == 0
        )
        checks["five_disks_ro_and_unchanged"] = ro_5_ok
        checks["v7_runner_isolated_8gb_5disks_hid"] = (
            ro_5_ok
            and run_json.get("graphics_devices") == 1
            and run_json.get("pointing_devices") == 1
            and run_json.get("keyboards") == 1
        )
    checks.update({
        "v8a_nat_nic_attached_and_isolated": (
            run_json.get("network_devices") == 1
            and run_json.get("network_mode") == "VZNATNetworkDeviceAttachment"
            and run_json.get("all_ro_disks_readonly", run_json.get("all_disks_readonly")) is True
            and run_json.get("all_disks_unchanged") is True
            and run_json.get("usb_controllers") == 0
        ),
        "v8a_eth0_link_up": any_eth0_up,
        "v8a_eth0_dhcp_online": dhcp_ip_assigned and net_hilog.get("ethernet_hits", 0) > 0,
        "v8a_eth0_traffic_flowing": max_rx > 100000 and max_tx > 10000,
        "v8a_appgallery_launched": appgallery_live,
        "v8a_appgallery_install_flow_live": huaweiid_live or len(extra_bundles) > 0 or max_pub_bundles > 192,
    })

    passed = all(checks.values())
    base["checks"] = checks
    base["passed"] = passed
    base["pass_count"] = sum(1 for v in checks.values() if v)
    base["total_checks"] = len(checks)
    base["v8a_metrics"] = {
        "network_mode": "VZNATNetworkDeviceAttachment",
        "net_diag_by_tick": net_diag_by_tick,
        "net_hilog": net_hilog,
        "identity_evidence": id_evidence,
        "eth0_max_rx_bytes": max_rx,
        "eth0_max_tx_bytes": max_tx,
        "max_pub_bundles": max_pub_bundles,
        "extra_third_party_bundles": sorted(extra_bundles),
        "appgallery_live": appgallery_live,
        "huaweiid_login_modal_live": huaweiid_live,
    }
    return base


def _next_attempt_num() -> int:
    V8A_ATTEMPTS.mkdir(parents=True, exist_ok=True)
    used = []
    for p in V8A_ATTEMPTS.glob("attempt-*.json"):
        try:
            used.append(int(p.stem.split("-")[1]))
        except Exception:
            pass
    return (max(used) + 1) if used else 1


def run_v8a_attempt(
    deadline_s: int = DEFAULT_DEADLINE_S,
    interactive_hid_script: str = DEFAULT_V8A_HID_SCRIPT,
    provision_desktop: bool = True,
    persist_data_path: Path | None = None,
    reset_data: bool = False,
) -> dict:
    attempt_num = _next_attempt_num()
    v5b.need(attempt_num <= MAX_ATTEMPTS, f"V8a attempt budget exhausted ({MAX_ATTEMPTS})")

    bman = build_v8a_all(provision_desktop=provision_desktop)
    persist_meta = None
    if persist_data_path is not None:
        persist_meta = ensure_persistent_data_f2fs(persist_data_path, reset=reset_data)
    kmeta = bman["kernel"]
    erofs_meta = v4.verify_commercial_erofs_images()
    huks_meta = v7b.verify_v7b_huks_so()
    auth_meta = v7c.verify_v7c_auth_sos()
    st_file = v7b.V7B_SELFTEST_REPO / "result.json"
    selftest_rec = json.loads(st_file.read_text(encoding="utf-8")) if st_file.is_file() else None
    sid = secrets.token_hex(8)
    raw_dir = V8A_RAW_BASE / f"attempt-{attempt_num}"
    v1b._ensure_priv_dir(V8A_RAW_BASE)
    v1b._ensure_priv_dir(raw_dir)
    att_file = V8A_ATTEMPTS / f"attempt-{attempt_num}.json"
    v5b.need(not att_file.exists(), f"{att_file} already exists")

    tmp_r = guest.out_of_repo_temp("hoa-v8a-run-")
    try:
        un_rbin = tmp_r / "runner_v8a_net"
        compile_runner_v8a_net(un_rbin, kmeta=kmeta)
        rbin = tmp_r / "runner_v8a_net.signed"
        runner.sign_runner_copy(un_rbin, rbin)
        run_cmd = [str(rbin)]
        if persist_data_path is not None:
            run_cmd += ["--persist-data", str(persist_data_path.resolve())]
        run_cmd += [
            str(v7b.V7B_KERNEL),
            str(v7b.V7B_KCONFIG),
            str(V8A_PRIV_BUILD / "initramfs.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V8A_PRIV_BUILD / "hal_overlay_v8a.ext4"),
            str(raw_dir),
            sid,
            str(MEMORY_MB),
            str(deadline_s),
            interactive_hid_script,
        ]
        r = subprocess.run(run_cmd, capture_output=True, text=True, timeout=deadline_s + 90)
        v5b.need(
            r.returncode == 0,
            f"runner_v8a_net failed rc={r.returncode}: {r.stderr[-600:]} | {r.stdout[-400:]}",
        )
        run_json = json.loads(r.stdout.strip().splitlines()[-1])
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    ctrl_log = raw_dir / f"control-{sid}.log"
    pay_log = raw_dir / f"payload-{sid}.log"
    ctrl_text = ctrl_log.read_text(encoding="utf-8", errors="replace") if ctrl_log.is_file() else ""
    pay_text = pay_log.read_text(encoding="utf-8", errors="replace") if pay_log.is_file() else ""

    hilog_dir = raw_dir / "hilog-gz"
    v1b._ensure_priv_dir(hilog_dir)
    gz_files = v6b.extract_hilog_gz_from_payload(pay_text, hilog_dir)
    peak_png = v6.extract_tagged_png_from_payload(pay_text, "HOA_V5B_FRAME_B64", raw_dir / f"frame-peak-{sid}.png")
    latest_png = v6.extract_tagged_png_from_payload(pay_text, "HOA_V6_LATEST_B64", raw_dir / f"frame-latest-{sid}.png")
    extra_frames = {
        "pre_hid": v6.extract_tagged_png_from_payload(pay_text, "HOA_V7B_FRAME_PRE_HID", raw_dir / f"frame-pre-hid-{sid}.png"),
        "post_hid1": v6.extract_tagged_png_from_payload(pay_text, "HOA_V7B_FRAME_POST_HID1", raw_dir / f"frame-post-hid1-{sid}.png"),
        "post_app": v6.extract_tagged_png_from_payload(pay_text, "HOA_V7B_FRAME_POST_APP", raw_dir / f"frame-post-app-{sid}.png"),
        "post_app_hid": v6.extract_tagged_png_from_payload(pay_text, "HOA_V7B_FRAME_POST_APP_HID", raw_dir / f"frame-post-app-hid-{sid}.png"),
    }
    for n in range(4, 10):
        extra_frames[f"step{n}"] = v6.extract_tagged_png_from_payload(
            pay_text, f"HOA_V7C_FRAME_STEP{n}", raw_dir / f"frame-step{n}-{sid}.png"
        )
    for n in (10, 11):
        extra_frames[f"step{n}"] = v6.extract_tagged_png_from_payload(
            pay_text, f"HOA_V8A_FRAME_STEP{n}", raw_dir / f"frame-step{n}-{sid}.png"
        )

    hilog_stats = v7.analyze_v7a_hilog(hilog_dir)
    mmi_stats = v7b.analyze_v7b_mmi_hilog(hilog_dir)
    auth_hilog = v7c.analyze_v7c_auth_hilog(hilog_dir)

    analysis = analyze_v8a_attempt(
        ctrl_text, run_json, erofs_meta, pay_text, peak_png, latest_png,
        hilog_stats, selftest_rec, kmeta, huks_meta, auth_meta,
        hilog_dir=hilog_dir,
        interactive_pngs=extra_frames,
        mmi_stats=mmi_stats,
        auth_hilog=auth_hilog,
    )
    record = {
        "schema": "hoa.adr001.v8a.attempt.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "trust_model": "LAB_ONLY_SOFTWARE_HUKS_AND_USERIAM_NON_TEE_WITH_NAT_NET",
        "network_mode": "VZNATNetworkDeviceAttachment",
        "attempt": attempt_num,
        "max_attempts": MAX_ATTEMPTS,
        "session": sid,
        "passed": analysis["passed"],
        "pass_count": analysis["pass_count"],
        "total_checks": analysis["total_checks"],
        "checks": analysis["checks"],
        "metrics": analysis["metrics"],
        "v5_metrics": analysis["v5_metrics"],
        "v5d_metrics": analysis["v5d_metrics"],
        "v6_metrics": analysis["v6_metrics"],
        "v7_metrics": analysis["v7_metrics"],
        "v7b_metrics": analysis["v7b_metrics"],
        "v7c_metrics": analysis["v7c_metrics"],
        "v8a_metrics": analysis["v8a_metrics"],
        "captured_peak_png": peak_png,
        "captured_latest_png": latest_png,
        "hilog_gz_files": gz_files,
        "runner": {
            k: run_json.get(k)
            for k in (
                "started", "elapsed_ms", "deadline_ms", "timed_out", "stop_clean",
                "cpu", "memory_mb", "storage_devices", "graphics_devices", "keyboards",
                "pointing_devices", "usb_controllers", "network_devices", "network_mode",
                "persist_data_enabled", "all_ro_disks_readonly",
                "scanout_width", "scanout_height", "fb_view_width", "fb_view_height",
                "all_disks_readonly", "all_disks_unchanged", "kernel_sha256",
                "config_sha256", "initrd_sha256", "disks",
            )
        },
        "persist_data_meta": persist_meta,
        "raw_log_digests": {
            "control_bytes": ctrl_log.stat().st_size if ctrl_log.is_file() else 0,
            "control_sha256": v1b.sha256_file(ctrl_log) if ctrl_log.is_file() else None,
            "payload_bytes": pay_log.stat().st_size if pay_log.is_file() else 0,
            "payload_sha256": v1b.sha256_file(pay_log) if pay_log.is_file() else None,
        },
        "hal_overlay_sha256": bman["hal_overlay"]["sha256"],
    }
    raw_rec = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_rec, f"v8a attempt-{attempt_num}")
    fd = os.open(str(att_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw_rec)
    finally:
        os.close(fd)
    return record


def build_v8a_gui_app(kmeta: dict) -> Path:
    app_dir = V8A_PRIV_BUILD / "HarmonyOS6-LabVM-V8a-NAT.app"
    macos_dir = app_dir / "Contents" / "MacOS"
    if app_dir.exists():
        shutil.rmtree(app_dir)
    macos_dir.mkdir(parents=True, exist_ok=True)
    (app_dir / "Contents" / "Info.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        '<dict>\n'
        '  <key>CFBundleExecutable</key><string>HarmonyOS6-LabVM-V8a-NAT</string>\n'
        '  <key>CFBundleIdentifier</key><string>com.hoa.labvm.v8a.nat</string>\n'
        '  <key>CFBundleName</key><string>HarmonyOS 6 V8a NAT</string>\n'
        '  <key>CFBundleDisplayName</key><string>HarmonyOS 6 V8a NAT</string>\n'
        '  <key>CFBundlePackageType</key><string>APPL</string>\n'
        '  <key>CFBundleVersion</key><string>8.1</string>\n'
        '  <key>CFBundleShortVersionString</key><string>8.1</string>\n'
        '  <key>NSHighResolutionCapable</key><true/>\n'
        '  <key>LSMinimumSystemVersion</key><string>13.0</string>\n'
        '</dict>\n'
        '</plist>\n',
        encoding="utf-8",
    )
    bin_path = macos_dir / "HarmonyOS6-LabVM-V8a-NAT"
    compile_runner_v8a_gui(bin_path, kmeta=kmeta)
    ent_path = V8A_PRIV_BUILD / "gui_entitlements.plist"
    ent_path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict>'
        '<key>com.apple.security.virtualization</key><true/>'
        '</dict></plist>\n',
        encoding="utf-8",
    )
    r = subprocess.run(
        ["codesign", "--force", "--sign", "-", "--entitlements", str(ent_path), str(app_dir)],
        capture_output=True, text=True, check=False,
    )
    v5b.need(r.returncode == 0, "codesign v8a .app failed: " + r.stderr[-400:])
    return app_dir


def run_v8a_gui(
    log_path: str | None = None,
    payload_path: str | None = None,
    provision_desktop: bool = True,
    detach: bool = False,
    persist_data_path: Path | None = None,
    reset_data: bool = False,
) -> int:
    bman = build_v8a_all(provision_desktop=provision_desktop)
    if persist_data_path is not None:
        ensure_persistent_data_f2fs(persist_data_path, reset=reset_data)
    app_dir = build_v8a_gui_app(kmeta=bman["kernel"])
    vm_args: list[str] = []
    if persist_data_path is not None:
        vm_args += ["--persist-data", str(persist_data_path.resolve())]
    vm_args += [
        str(v7b.V7B_KERNEL),
        str(v7b.V7B_KCONFIG),
        str(V8A_PRIV_BUILD / "initramfs.cpio"),
        str(pack.L53_IMAGES / "system.img"),
        str(pack.L53_IMAGES / "vendor.img"),
        str(pack.L53_IMAGES / "sys_prod.img"),
        str(pack.L53_IMAGES / "cust.img"),
        str(V8A_PRIV_BUILD / "hal_overlay_v8a.ext4"),
        str(MEMORY_MB),
    ]
    if log_path:
        vm_args.append(log_path)
        if payload_path:
            vm_args.append(payload_path)
    open_cmd = ["open", "-n"]
    if not detach:
        open_cmd.append("-W")
    open_cmd += ["-a", str(app_dir), "--args"] + vm_args
    return subprocess.call(open_cmd)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V8a LAB_ONLY NAT-Networked AppGallery Harness")
    ap.add_argument("cmd", choices=["build", "run-interactive", "gui"])
    ap.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE_S)
    ap.add_argument("--hid-script", default=DEFAULT_V8A_HID_SCRIPT)
    ap.add_argument("--oobe-mode", action="store_true")
    ap.add_argument("--detach", action="store_true")
    ap.add_argument("--log", default=None)
    ap.add_argument("--payload-log", default=None)
    ap.add_argument("--persist-data", nargs="?", const=str(DEFAULT_PERSIST_DATA_IMG), default=None)
    ap.add_argument("--reset-data", action="store_true")
    args = ap.parse_args(argv)
    provision = not args.oobe_mode
    persist_path = Path(args.persist_data).expanduser() if args.persist_data else None
    if args.cmd == "build":
        print(json.dumps(build_v8a_all(provision_desktop=provision), indent=2, sort_keys=True))
        return 0
    if args.cmd == "gui":
        return run_v8a_gui(
            log_path=args.log,
            payload_path=args.payload_log,
            provision_desktop=provision,
            detach=args.detach,
            persist_data_path=persist_path,
            reset_data=args.reset_data,
        )
    rec = run_v8a_attempt(
        deadline_s=args.deadline,
        interactive_hid_script=args.hid_script,
        provision_desktop=provision,
        persist_data_path=persist_path,
        reset_data=args.reset_data,
    )
    print(json.dumps({
        "attempt": rec["attempt"],
        "passed": rec["passed"],
        "pass_count": rec["pass_count"],
        "total_checks": rec["total_checks"],
        "failed_checks": [k for k, v in rec["checks"].items() if not v],
        "v8a_metrics": rec["v8a_metrics"],
        "elapsed_ms": rec["runner"]["elapsed_ms"],
    }, indent=2, sort_keys=True))
    return 0 if rec["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
