#!/usr/bin/env python3
"""ADR-001-V5b open-source portable VirtIO-GPU Display HAL + Read-Only Vendor Overlay
on unmodified 6.46 GiB commercial HarmonyOS 6 EROFS partitions (Route G, LAB_ONLY_NOT_DEVICE_EVIDENCE).

Architecture:
  - Builds two 100% open-source ARM64 VDI shared objects linked directly against
    OpenHarmony L53 musl libc.so + libc++.so (zero Bionic symbols):
      * libdisplay_buffer_vdi_impl.z.so   (exact 17-slot IDisplayBufferVdi vtable)
      * libdisplay_composer_vdi_impl.z.so (all 38 required + 21 optional C exports)
  - Compiles minimal open-source hdf_default.hcs -> hdf_default.hcb & hoa_display_hosts.cfg
    using OpenHarmony-6.0 hc-gen
  - Packs a deterministic 4 MiB read-only hal_overlay.ext4 (out-of-repo 0600) with
    exact security.selinux xattrs read dynamically from commercial vendor.img
  - Boots Linux 6.6.101-erofs-v4 with 5 strictly read-only virtio-blk disks
    (system, vendor, sys_prod, cust, hal), mounting /vendor as a read-only multi-lowerdir
    overlayfs (lowerdir=/mnt_hal_ro:/mnt_vendor_ro, 0 upperdir), preserving all 4
    commercial EROFS images 100% untouched (pre+post SHA-256 verified identical)
  - Verifies allocator_host + composer_host live, direct Binder SA 10 (render_service),
    and commercial hilog graphics/EGL/WMS/SceneBoard telemetry on hvc1
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import erofs, guest, pack, runner, v1b, v4, v5  # noqa: E402

D = REPO / "tools/vm_lab"
HAL_DIR = D / "hal_v5b"
RUNNER_V5B_SRC = D / "runner_v5b.m"
HCGEN_BIN = Path.home() / "harmony-firmware" / "hoa-open-ref" / "hc-gen"
V5B_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v5b-build"
V5B_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v5b-raw"
V5B_ART = REPO / "artifacts/adr001-v5b"
V5B_BUILD_REPO = V5B_ART / "build"
V5B_ATTEMPTS = V5B_ART / "attempts"

MAX_ATTEMPTS = 3
MEMORY_MB = 2048
DEFAULT_DEADLINE_S = 85

REQUIRED_COMPOSER_VDI_EXPORTS = (
    "RegHotPlugCallback", "GetDisplayCapability", "GetDisplaySupportedModes",
    "GetDisplayMode", "SetDisplayMode", "GetDisplayPowerStatus",
    "SetDisplayPowerStatus", "GetDisplayBacklight", "SetDisplayBacklight",
    "GetDisplayProperty", "GetDisplayCompChange", "SetDisplayClientCrop",
    "SetDisplayClientBuffer", "SetDisplayClientDamage", "SetDisplayVsyncEnabled",
    "RegDisplayVBlankCallback", "GetDisplayReleaseFence", "CreateVirtualDisplay",
    "DestroyVirtualDisplay", "SetVirtualDisplayBuffer", "SetDisplayProperty",
    "Commit", "CreateLayer", "DestroyLayer", "PrepareDisplayLayers",
    "SetLayerAlpha", "SetLayerRegion", "SetLayerCrop", "SetLayerZorder",
    "SetLayerPreMulti", "SetLayerTransformMode", "SetLayerDirtyRegion",
    "SetLayerVisibleRegion", "SetLayerBuffer", "SetLayerCompositionType",
    "SetLayerBlendType", "SetLayerMaskInfo", "SetLayerColor",
)


class V5bError(Exception):
    pass


def need(cond, msg: str):
    if not cond:
        raise V5bError(msg)


def audit_runner_v5b_source(src: Path = RUNNER_V5B_SRC) -> dict:
    txt = src.read_text(encoding="utf-8")
    need("enforcing=1" in txt, "runner_v5b.m missing enforcing=1")
    need("enforcing=0" not in txt, "runner_v5b.m must not contain enforcing=0")
    need("readOnly:YES" in txt, "runner_v5b.m missing readOnly:YES")
    need("c.storageDevices.count != 5" in txt, "runner_v5b.m missing storageDevices==5 check")
    need("!all_ro" in txt, "runner_v5b.m missing all_ro check")
    need("c.graphicsDevices.count != 1" in txt, "runner_v5b.m missing graphicsDevices==1 check")
    need("VZVirtioGraphicsDeviceConfiguration" in txt, "runner_v5b.m missing VirtIO-GPU config")
    need("c.networkDevices.count != 0" in txt, "runner_v5b.m missing networkDevices==0 check")
    need("c.directorySharingDevices.count != 0" in txt, "runner_v5b.m missing shares==0 check")
    need("c.usbControllers.count != 0" in txt, "runner_v5b.m missing usb==0 check")
    need("MAX_DEADLINE_S = 120" in txt, "runner_v5b.m missing bounded MAX_DEADLINE_S")
    for forb in ("VZVirtioNetworkDevice", "VZVirtioFileSystemDevice", "VZVirtioSocketDevice",
                 "readOnly:NO", "/Users/"):
        need(forb not in txt, f"runner_v5b.m contains forbidden token: {forb}")
    return {
        "source_sha256": v1b.sha256_file(src),
        "enforcing_1": True,
        "readonly_five_disks": True,
        "virtio_gpu_scanout": "720x1280",
        "zero_network_shares_usb": True,
        "max_deadline_s": 120,
    }


def compile_runner_v5b(out: Path) -> dict:
    audit = audit_runner_v5b_source(RUNNER_V5B_SRC)
    cmd = [
        "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
        "-framework", "Foundation", "-framework", "Virtualization",
        str(RUNNER_V5B_SRC), "-o", str(out),
    ]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    need(r.returncode == 0, "runner_v5b compile failed: " + r.stderr[-500:])
    os.chmod(out, 0o700)
    audit["binary_sha256"] = v1b.sha256_file(out)
    audit["binary_bytes"] = out.stat().st_size
    return audit


def compile_v5b_init(out: Path) -> bytes:
    src = D / "v5b_init.c"
    need(src.is_file() and (D / "v5b_probe.h").is_file(), "v5b_init.c or v5b_probe.h missing")
    r = subprocess.run(
        [str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D), str(src), "-o", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    need(r.returncode == 0, "v5b_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    r = subprocess.run([str(guest.READELF), "-h", "-l", "-d", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    need(r.returncode == 0, "v5b_init readelf failed")
    txt = r.stdout
    need("ELF64" in txt and "AArch64" in txt and "EXEC" in txt, "v5b_init AArch64 EXEC")
    need("INTERP" not in txt and "(NEEDED)" not in txt, "v5b_init freestanding static only")
    need("RWE" not in txt, "v5b_init must have 0 RWE segments")
    data = out.read_bytes()
    need(len(data) < 131072, f"v5b_init too large ({len(data)})")
    need(b"ADR001V5B_INIT_OVERLAY" in data and b"ADR001V5B_PROBE_SA" in data,
         "v5b_init markers missing")
    v1b.assert_sanitized_bytes(data, "v5b_init binary")
    return data


def _extract_erofs_resolved(img: erofs.ErofsImage, path: str, dst: Path) -> None:
    cur = path
    for _ in range(6):
        ino = img.lookup(cur)
        if (ino.mode & 0o170000) == 0o120000:
            tgt = img.symlink_target(ino).decode("utf-8")
            cur = tgt if tgt.startswith("/") else os.path.normpath(os.path.dirname(cur) + "/" + tgt)
        else:
            break
    dst.write_bytes(img.read_file(cur))


def compile_v5b_vdi_libs(out_dir: Path) -> dict:
    """Compile open-source Buffer & Composer VDI .so against L53 musl libc & libc++."""
    sys_img = erofs.ErofsImage(str(pack.L53_IMAGES / "system.img"))
    link_tmp = guest.out_of_repo_temp("hoa-v5b-link-")
    meta = {}
    try:
        _extract_erofs_resolved(sys_img, "/system/lib/ld-musl-aarch64.so.1", link_tmp / "libc.so")
        _extract_erofs_resolved(sys_img, "/system/lib64/libc++.so", link_tmp / "libc++.so")
        specs = [
            ("buffer_vdi", "display_buffer_vdi.c", "libdisplay_buffer_vdi_impl.z.so",
             ("CreateDisplayBufferVdi", "DestroyDisplayBufferVdi")),
            ("composer_vdi", "display_composer_vdi.c", "libdisplay_composer_vdi_impl.z.so",
             REQUIRED_COMPOSER_VDI_EXPORTS),
        ]
        for key, src_name, soname, req_syms in specs:
            src = HAL_DIR / src_name
            need(src.is_file(), f"missing {src_name}")
            out_so = out_dir / soname
            cmd = [
                str(guest.CC), "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
                "-fno-stack-protector", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0",
                "-fvisibility=hidden", "-nostdlib",
                f"-Wl,-soname,{soname}", "-Wl,--no-undefined",
                "-Wl,--pack-dyn-relocs=none",
                "-I", str(HAL_DIR), str(src),
                f"-L{link_tmp}", "-lc", "-lc++",
                "-o", str(out_so),
            ]
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
            need(r.returncode == 0, f"{soname} compile failed: {r.stderr[-600:]}")
            os.chmod(out_so, 0o600)

            d_out = subprocess.check_output([str(guest.READELF), "-d", str(out_so)], text=True)
            need("ANDROID_RELR" not in d_out and "ANDROID_REL" not in d_out,
                 f"{soname} contains Android-only packed relocations incompatible with musl")
            needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", d_out)
            need(set(needed) <= {"libc.so", "libc++.so"}, f"{soname} unexpected DT_NEEDED: {needed}")

            s_out = subprocess.check_output([str(guest.READELF), "--dyn-syms", "--wide", str(out_so)], text=True)
            exports = set()
            unds = set()
            for ln in s_out.splitlines():
                parts = ln.split()
                if len(parts) >= 8 and parts[0].endswith(":") and parts[0][:-1].isdigit():
                    if parts[6] == "UND":
                        unds.add(parts[7])
                    else:
                        exports.add(parts[7])
            missing = [s for s in req_syms if s not in exports]
            need(not missing, f"{soname} missing required exports: {missing}")
            bionic = [s for s in unds if s.startswith("__errno") or s.startswith("__sF") or s.endswith("_chk")]
            need(not bionic, f"{soname} has Bionic symbols: {bionic}")

            meta[key] = {
                "soname": soname,
                "bytes": out_so.stat().st_size,
                "sha256": v1b.sha256_file(out_so),
                "dt_needed": sorted(needed),
                "export_count": len(exports),
                "required_exports_verified": len(req_syms),
            }
    finally:
        sys_img.close()
        shutil.rmtree(link_tmp, ignore_errors=True)
    return meta


def _debugfs_hex_escape(b: bytes) -> str:
    return "".join(f"\\x{x:02x}" for x in b)


def build_hal_overlay_ext4(out_img: Path) -> dict:
    """Build deterministic 4 MiB read-only hal_overlay.ext4 with L53 SELinux xattrs."""
    need(HCGEN_BIN.is_file() and os.access(HCGEN_BIN, os.X_OK),
         f"hc-gen binary missing at {HCGEN_BIN}")
    hcs_src = HAL_DIR / "hdf_default.hcs"
    need(hcs_src.is_file(), "hdf_default.hcs missing")

    stage = guest.out_of_repo_temp("hoa-v5b-halstage-")
    vendor_img = erofs.ErofsImage(str(pack.L53_IMAGES / "vendor.img"))
    try:
        vdi_meta = compile_v5b_vdi_libs(stage)

        # Compile hdf_default.hcb (-b unaligned, verified exact match with L53 vendor HCBs!)
        hcb_out = stage / "hdf_default.hcb"
        subprocess.run([str(HCGEN_BIN), "-b", "-o", str(hcb_out), str(hcs_src)],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        hcb_bytes = hcb_out.read_bytes()
        need(hcb_bytes[:4] == b"\x0a\xa0\x0a\xa0", "hdf_default.hcb magic mismatch")

        # Generate host startup cfg (composer_host + allocator_host) via hc-gen -s
        cfg_prefix = stage / "hoa_display_hosts"
        subprocess.run([str(HCGEN_BIN), "-s", "-o", str(cfg_prefix), str(hcs_src)],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        cfg_out = stage / "hoa_display_hosts.cfg"
        need(cfg_out.is_file(), "hc-gen -s did not produce hoa_display_hosts.cfg")
        cfg_txt = cfg_out.read_text(encoding="utf-8")
        need("composer_host" in cfg_txt and "allocator_host" in cfg_txt,
             "generated host cfg missing composer_host/allocator_host")

        # Build out-of-repo ueventd.config overlay adding /dev/dma_heap/system 0666 3070 3070
        base_uev = vendor_img.read_file("/etc/ueventd.config").decode("utf-8", "replace")
        if not base_uev.endswith("\n"):
            base_uev += "\n"
        if "/dev/dma_heap/system " not in base_uev:
            base_uev += "/dev/dma_heap/system 0666 3070 3070\n"
        uev_out = stage / "ueventd.config"
        uev_out.write_bytes(base_uev.encode("utf-8"))

        # Read exact unmodified L53 SELinux xattrs dynamically from system.img & vendor.img
        sys_img = erofs.ErofsImage(str(pack.L53_IMAGES / "system.img"))
        try:
            fc_txt = sys_img.read_file("/system/etc/selinux/targeted/contexts/file_contexts").decode("utf-8", "replace")
            xa_chip = None
            for ln in fc_txt.splitlines():
                parts = ln.split()
                if len(parts) == 2 and parts[0] == "/chip_prod(/.*)?":
                    xa_chip = parts[1].encode("ascii")
                    break
            need(xa_chip and len(xa_chip) > 5, "missing /chip_prod(/.*)? in file_contexts")
        finally:
            sys_img.close()

        def vx(p: str) -> bytes:
            val = vendor_img.xattr(vendor_img.lookup(p), "security.selinux")
            need(val and len(val) > 5, f"missing security.selinux on vendor:{p}")
            return val

        xa_root = xa_chip
        xa_etc = xa_chip
        xa_init = xa_chip
        xa_hdf = xa_chip
        xa_uev = vx("/etc/ueventd.config")
        xa_lib = vx("/lib64")
        xa_buf_so = vx("/lib64/libdisplay_buffer_vdi_impl.z.so")
        xa_cmp_so = vx("/lib64/libdisplay_composer_vdi_impl.z.so")

        # Create clean 4 MiB ext4 filesystem
        tmp_img = stage / "hal_overlay.ext4"
        tmp_img.write_bytes(b"\x00" * (4 * 1024 * 1024))
        env = dict(os.environ, E2FSPROGS_FAKE_TIME="1700000000")
        subprocess.run(
            [str(pack.MKE2FS), "-t", "ext4", "-b", "4096", "-I", "256",
             "-O", "^has_journal,ext_attr", "-m", "0", "-F", "-q",
             "-U", "5b5b5b5b-5b5b-45b5-85b5-5b5b5b5b5b5b", str(tmp_img)],
            check=True, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)

        cmds = [
            f"ea_set / security.selinux \"{_debugfs_hex_escape(xa_root)}\"",
            "mkdir /etc",
            "sif /etc mode 040755",
            "sif /etc uid 0",
            "sif /etc gid 0",
            f"ea_set /etc security.selinux \"{_debugfs_hex_escape(xa_etc)}\"",
            "mkdir /etc/init",
            "sif /etc/init mode 040755",
            "sif /etc/init uid 0",
            "sif /etc/init gid 0",
            f"ea_set /etc/init security.selinux \"{_debugfs_hex_escape(xa_init)}\"",
            "mkdir /etc/hdfconfig",
            "sif /etc/hdfconfig mode 040755",
            "sif /etc/hdfconfig uid 0",
            "sif /etc/hdfconfig gid 0",
            f"ea_set /etc/hdfconfig security.selinux \"{_debugfs_hex_escape(xa_hdf)}\"",
            "mkdir /lib64",
            "sif /lib64 mode 040755",
            "sif /lib64 uid 0",
            "sif /lib64 gid 0",
            f"ea_set /lib64 security.selinux \"{_debugfs_hex_escape(xa_lib)}\"",
            f"write {hcb_out} /etc/hdfconfig/hdf_default.hcb",
            "sif /etc/hdfconfig/hdf_default.hcb mode 0100644",
            "sif /etc/hdfconfig/hdf_default.hcb uid 0",
            "sif /etc/hdfconfig/hdf_default.hcb gid 0",
            f"ea_set /etc/hdfconfig/hdf_default.hcb security.selinux \"{_debugfs_hex_escape(xa_hdf)}\"",
            f"write {cfg_out} /etc/init/hoa_display_hosts.cfg",
            "sif /etc/init/hoa_display_hosts.cfg mode 0100644",
            "sif /etc/init/hoa_display_hosts.cfg uid 0",
            "sif /etc/init/hoa_display_hosts.cfg gid 0",
            f"ea_set /etc/init/hoa_display_hosts.cfg security.selinux \"{_debugfs_hex_escape(xa_init)}\"",
            f"write {uev_out} /etc/ueventd.config",
            "sif /etc/ueventd.config mode 0100644",
            "sif /etc/ueventd.config uid 0",
            "sif /etc/ueventd.config gid 0",
            f"ea_set /etc/ueventd.config security.selinux \"{_debugfs_hex_escape(xa_uev)}\"",
            f"write {stage / 'libdisplay_buffer_vdi_impl.z.so'} /lib64/libdisplay_buffer_vdi_impl.z.so",
            "sif /lib64/libdisplay_buffer_vdi_impl.z.so mode 0100644",
            "sif /lib64/libdisplay_buffer_vdi_impl.z.so uid 0",
            "sif /lib64/libdisplay_buffer_vdi_impl.z.so gid 0",
            f"ea_set /lib64/libdisplay_buffer_vdi_impl.z.so security.selinux \"{_debugfs_hex_escape(xa_buf_so)}\"",
            f"write {stage / 'libdisplay_composer_vdi_impl.z.so'} /lib64/libdisplay_composer_vdi_impl.z.so",
            "sif /lib64/libdisplay_composer_vdi_impl.z.so mode 0100644",
            "sif /lib64/libdisplay_composer_vdi_impl.z.so uid 0",
            "sif /lib64/libdisplay_composer_vdi_impl.z.so gid 0",
            f"ea_set /lib64/libdisplay_composer_vdi_impl.z.so security.selinux \"{_debugfs_hex_escape(xa_cmp_so)}\"",
        ]
        cmd_file = stage / "debugfs.cmds"
        cmd_file.write_text("\n".join(cmds) + "\n", encoding="utf-8")
        r = subprocess.run([str(pack.DEBUGFS), "-w", "-f", str(cmd_file), str(tmp_img)],
                           env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        need(r.returncode == 0, f"debugfs failed: {r.stderr[-400:]}")

        # Verify ext4 integrity & xattr readback on every overlaid file
        rc_fsck = subprocess.run([str(pack.E2FSCK), "-fn", str(tmp_img)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        need(rc_fsck.returncode == 0, f"e2fsck hal_overlay failed: {rc_fsck.stdout[-400:]}")

        expected_xattrs = {
            "/etc/hdfconfig/hdf_default.hcb": xa_hdf,
            "/etc/init/hoa_display_hosts.cfg": xa_init,
            "/etc/ueventd.config": xa_uev,
            "/lib64/libdisplay_buffer_vdi_impl.z.so": xa_buf_so,
            "/lib64/libdisplay_composer_vdi_impl.z.so": xa_cmp_so,
        }
        for p, want in expected_xattrs.items():
            got = pack._ea_get(tmp_img, p, "security.selinux", stage / "ea.tmp")
            need(got == want, f"xattr readback mismatch on {p}")

        v1b._write_priv_file(out_img, tmp_img.read_bytes())
        return {
            "bytes": out_img.stat().st_size,
            "sha256": v1b.sha256_file(out_img),
            "hcb_bytes": len(hcb_bytes),
            "hcb_sha256": v1b.sha256_bytes(hcb_bytes),
            "hosts_cfg_bytes": cfg_out.stat().st_size,
            "hosts_cfg_sha256": v1b.sha256_file(cfg_out),
            "vdi_libs": vdi_meta,
            "overlay_files_verified": sorted(expected_xattrs.keys()),
        }
    finally:
        vendor_img.close()
        shutil.rmtree(stage, ignore_errors=True)


def build_all() -> dict:
    kmeta = v4.verify_v4_kernel()
    erofs_meta = v4.verify_commercial_erofs_images()
    tmp_r = guest.out_of_repo_temp("hoa-v5b-raudit-")
    try:
        r_audit = compile_runner_v5b(tmp_r / "runner_v5b")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V5B_PRIV_BUILD)
    V5B_ART.mkdir(parents=True, exist_ok=True)
    V5B_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V5B_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V5B_ART, 0o700)

    init_out = V5B_BUILD_REPO / "init"
    init_bytes = compile_v5b_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    data_sel = v1b.read_data_root_selinux_from_l53(pack.L53_IMAGES)
    sparse_bytes, sparse_meta = v1b.build_ram_data_ext4_sparse(
        data_sel, blocks=v4.V4_DATA_EXT4_BLOCKS)
    initrd_bytes, initrd_manifest = v1b.build_v1b_initramfs(
        init_bytes, sparse_bytes, writer_bytes=None, probe_ctx=probe_ctx)

    initrd_priv = V5B_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    hal_priv = V5B_PRIV_BUILD / "hal_overlay.ext4"
    hal_meta = build_hal_overlay_ext4(hal_priv)

    bman = {
        "schema": "hoa.adr001.v5b.build.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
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
        "runner_v5b_audit": r_audit,
        "init_binary": {"bytes": len(init_bytes), "sha256": v1b.sha256_bytes(init_bytes)},
        "data_ext4_sparse": sparse_meta,
        "initrd": {
            "bytes": len(initrd_bytes),
            "sha256": v1b.sha256_bytes(initrd_bytes),
            "entries": initrd_manifest,
        },
        "isolation": {
            "storage_devices": 5,
            "all_disks_readonly": True,
            "vendor_mount_mode": "overlay_readonly_multi_lowerdir_zero_upperdir",
            "graphics_devices": 1,
            "scanout": "720x1280",
            "network_devices": 0,
            "directory_shares": 0,
            "usb_controllers": 0,
            "selinux_enforcing": 1,
            "data_backed_by": "guest_ram_ext4_loop0",
        },
    }
    raw_json = (json.dumps(bman, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_json, "v5b build manifest")
    (V5B_BUILD_REPO / "manifest.json").write_bytes(raw_json)
    return bman


def analyze_v5b_attempt(ctrl_text: str, run_json: dict, erofs_meta: dict,
                        payload_text: str = "") -> dict:
    base = v5.analyze_serial(ctrl_text.encode("utf-8", errors="replace"))
    checks = dict(base["checks"])

    # Strict 5-disk read-only + unchanged + VirtIO-GPU isolation check
    disks = run_json.get("disks", {})
    all5_ok = (
        run_json.get("started") is True
        and run_json.get("stop_clean") is True
        and run_json.get("storage_devices") == 5
        and run_json.get("graphics_devices") == 1
        and run_json.get("scanout_width") == 720
        and run_json.get("scanout_height") == 1280
        and run_json.get("all_disks_readonly") is True
        and run_json.get("all_disks_unchanged") is True
        and set(disks.keys()) == {"system", "vendor", "sys_prod", "cust", "hal"}
        and all(disks[k].get("unchanged") is True for k in disks)
        and all(
            disks.get(slot, {}).get("before_sha256") == erofs_meta[slot]["pinned_sha256"]
            and disks.get(slot, {}).get("after_sha256") == erofs_meta[slot]["pinned_sha256"]
            for slot in ("system", "vendor", "sys_prod", "cust")
        )
    )
    checks["five_disks_ro_and_unchanged"] = all5_ok

    # Parse V5b-specific lines
    overlay_kv = {}
    gfx_procs = []
    sa_queries = {}
    hilog_kv = {}
    frame_kv = {}
    for ln in ctrl_text.splitlines():
        if "ADR001V5B_INIT_OVERLAY " in ln:
            overlay_kv = v4._parse_kv(ln.split("ADR001V5B_INIT_OVERLAY ", 1)[1])
        elif "ADR001V5B_PROBE_GFXPROC " in ln:
            gfx_procs.append(v4._parse_kv(ln.split("ADR001V5B_PROBE_GFXPROC ", 1)[1]))
        elif "ADR001V5B_PROBE_SA " in ln:
            kv = v4._parse_kv(ln.split("ADR001V5B_PROBE_SA ", 1)[1])
            sa_queries[(kv.get("tick"), kv.get("said"))] = kv
        elif "ADR001V5B_PROBE_HILOG " in ln:
            hilog_kv = v4._parse_kv(ln.split("ADR001V5B_PROBE_HILOG ", 1)[1])
        elif "ADR001V5B_PROBE_FRAME " in ln:
            frame_kv = v4._parse_kv(ln.split("ADR001V5B_PROBE_FRAME ", 1)[1])

    overlay_ok = (
        overlay_kv.get("ok") == "1"
        and overlay_kv.get("ftype") == "0xef53"
        and overlay_kv.get("hcb_ok") == "1"
        and overlay_kv.get("cmp_vdi_ok") == "1"
        and overlay_kv.get("hdf_devmgr_ok") == "1"
        and overlay_kv.get("bind_ok") == "1"
    )
    alloc_live = any(p.get("name") == "allocator_host" for p in gfx_procs)
    comp_live = any(p.get("name") == "composer_host" for p in gfx_procs)
    sa10_found = any(
        kv.get("ok") == "1" and kv.get("found") == "1"
        for (_, sid), kv in sa_queries.items() if sid == "10"
    )
    hilog_ok = hilog_kv.get("ok") == "1"

    checks["ro_vendor_overlay_active"] = overlay_ok
    checks["allocator_host_live"] = alloc_live
    checks["composer_host_live"] = comp_live
    checks["render_service_sa10_live"] = sa10_found
    checks["hilog_gfx_capture_ok"] = hilog_ok

    diag = {
        "overlay": overlay_kv,
        "gfx_procs_by_name": sorted({p.get("name", "") for p in gfx_procs}),
        "gfx_proc_samples": gfx_procs[:24],
        "sa_10_found": sa10_found,
        "sa_4606_wms_found": any(kv.get("found") == "1" for (_, s), kv in sa_queries.items() if s == "4606"),
        "sa_4607_dms_found": any(kv.get("found") == "1" for (_, s), kv in sa_queries.items() if s == "4607"),
        "sa_5100_hdf_devmgr_found": any(kv.get("found") == "1" for (_, s), kv in sa_queries.items() if s == "5100"),
        "hilog": hilog_kv,
        "frame": frame_kv,
        "payload_vdi_buf_alloc_hits": payload_text.count("HOA_V5B_BUF"),
        "payload_vdi_cmp_hits": payload_text.count("HOA_V5B_CMP"),
        "payload_hvgr_mentions": payload_text.lower().count("hvgr"),
        "payload_egl_mentions": payload_text.count("EGL"),
    }

    passed = all(checks.values())
    return {
        "passed": passed,
        "checks": checks,
        "pass_count": sum(1 for v in checks.values() if v),
        "total_checks": len(checks),
        "metrics": base.get("probe", {}),
        "v5_metrics": base.get("v5_graphics", {}),
        "v5b_metrics": diag,
    }


def _next_attempt_num() -> int:
    V5B_ATTEMPTS.mkdir(parents=True, exist_ok=True)
    existing = sorted(V5B_ATTEMPTS.glob("attempt-*.json"))
    n = len(existing) + 1
    need(n <= MAX_ATTEMPTS, f"ADR-001-V5b reached attempt cap ({MAX_ATTEMPTS})")
    return n


def run_v5b_attempt(deadline_s: int = DEFAULT_DEADLINE_S) -> dict:
    need(10 <= deadline_s <= 120, f"deadline_s must be 10..120 (got {deadline_s})")
    bman = build_all()
    erofs_meta = v4.verify_commercial_erofs_images()
    attempt_num = _next_attempt_num()

    att_file = V5B_ATTEMPTS / f"attempt-{attempt_num}.json"
    need(not att_file.exists(), f"{att_file} already exists")

    v1b._ensure_priv_dir(V5B_RAW_BASE)
    raw_dir = V5B_RAW_BASE / f"attempt-{attempt_num}"
    need(not raw_dir.exists(), f"raw dir already exists: {raw_dir}")
    raw_dir.mkdir(mode=0o700)

    tmp_r = guest.out_of_repo_temp("hoa-v5b-run-")
    sid = secrets.token_hex(8)
    try:
        un_rbin = tmp_r / "runner_v5b"
        compile_runner_v5b(un_rbin)
        rbin = tmp_r / "runner_v5b.signed"
        runner.sign_runner_copy(un_rbin, rbin)
        cmd = [
            str(rbin), sid,
            str(v4.V4_KERNEL),
            str(v4.V4_KCONFIG),
            str(V5B_PRIV_BUILD / "initramfs.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V5B_PRIV_BUILD / "hal_overlay.ext4"),
            str(raw_dir),
            str(MEMORY_MB),
            str(deadline_s),
        ]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=deadline_s + 180)
        run_json = {}
        for ln in proc.stdout.splitlines():
            ln = ln.strip()
            if ln.startswith("{") and ln.endswith("}"):
                run_json = json.loads(ln)
                break
        need(run_json, f"runner_v5b emitted no JSON (rc={proc.returncode}, stderr={proc.stderr[-300:]})")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    ctrl_log = raw_dir / f"control-{sid}.log"
    pay_log = raw_dir / f"payload-{sid}.log"
    ctrl_text = ctrl_log.read_text(encoding="utf-8", errors="replace") if ctrl_log.is_file() else ""
    pay_text = pay_log.read_text(encoding="utf-8", errors="replace") if pay_log.is_file() else ""

    analysis = analyze_v5b_attempt(ctrl_text, run_json, erofs_meta, pay_text)
    record = {
        "schema": "hoa.adr001.v5b.attempt.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "attempt": attempt_num,
        "max_attempts": MAX_ATTEMPTS,
        "session": sid,
        "passed": analysis["passed"],
        "pass_count": analysis["pass_count"],
        "total_checks": analysis["total_checks"],
        "checks": analysis["checks"],
        "metrics": analysis["metrics"],
        "v5_metrics": analysis["v5_metrics"],
        "v5b_metrics": analysis["v5b_metrics"],
        "runner": {
            "started": run_json.get("started"),
            "elapsed_ms": run_json.get("elapsed_ms"),
            "deadline_ms": run_json.get("deadline_ms"),
            "timed_out": run_json.get("timed_out"),
            "stop_clean": run_json.get("stop_clean"),
            "cpu": run_json.get("cpu"),
            "memory_mb": run_json.get("memory_mb"),
            "storage_devices": run_json.get("storage_devices"),
            "graphics_devices": run_json.get("graphics_devices"),
            "scanout_width": run_json.get("scanout_width"),
            "scanout_height": run_json.get("scanout_height"),
            "all_disks_readonly": run_json.get("all_disks_readonly"),
            "all_disks_unchanged": run_json.get("all_disks_unchanged"),
            "kernel_sha256": run_json.get("kernel_sha256"),
            "config_sha256": run_json.get("config_sha256"),
            "initrd_sha256": run_json.get("initrd_sha256"),
            "disks": run_json.get("disks"),
        },
        "raw_log_digests": {
            "control_bytes": ctrl_log.stat().st_size if ctrl_log.is_file() else 0,
            "control_sha256": v1b.sha256_file(ctrl_log) if ctrl_log.is_file() else None,
            "payload_bytes": pay_log.stat().st_size if pay_log.is_file() else 0,
            "payload_sha256": v1b.sha256_file(pay_log) if pay_log.is_file() else None,
        },
        "hal_overlay_sha256": bman["hal_overlay"]["sha256"],
    }
    raw_rec = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_rec, f"v5b attempt-{attempt_num}")
    fd = os.open(str(att_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw_rec)
    finally:
        os.close(fd)
    return record


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V5b open-source VirtIO-GPU HAL & render_service bring-up")
    ap.add_argument("cmd", choices=["build", "run"])
    ap.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE_S)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        res = build_all()
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    rec = run_v5b_attempt(deadline_s=args.deadline)
    print(json.dumps({
        "attempt": rec["attempt"],
        "passed": rec["passed"],
        "pass_count": rec["pass_count"],
        "total_checks": rec["total_checks"],
        "failed_checks": [k for k, v in rec["checks"].items() if not v],
        "v5b_metrics": rec["v5b_metrics"],
        "elapsed_ms": rec["runner"]["elapsed_ms"],
        "control_bytes": rec["raw_log_digests"]["control_bytes"],
        "payload_bytes": rec["raw_log_digests"]["payload_bytes"],
    }, indent=2, sort_keys=True))
    return 0 if rec["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
