#!/usr/bin/env python3
"""ADR-001-V5c VirtIO-GPU Display HAL + Zero-JIT Mesa softpipe GLES 3.1 +
render_service SA 10 + Live Frame Capture (Route G, LAB_ONLY_NOT_DEVICE_EVIDENCE).

Architecture:
  - Native 4-EROFS read-only mount of unmodified commercial partitions
    (system, vendor, sys_prod, cust — pre+post SHA-256 verified unchanged)
  - 5th read-only open-source HAL ext4 mounted at /chip_prod containing:
      * libdisplay_buffer_vdi_impl.z.so & libdisplay_composer_vdi_impl.z.so
        (compiled with -Wl,--pack-dyn-relocs=none, 0 ANDROID_RELR)
      * Zero-JIT (-Dllvm=disabled) Mesa 24.3.4 softpipe (GLES 3.1 + EGL 1.5,
        0 execmem — unmodified commercial SELinux enforcing=1 compatible)
      * libhvgr_v200.so (open-source OHOS EGL/GLES bridge over Mesa softpipe)
      * hdf_default.hcb, hoa_display_hosts.cfg, ueventd.config
      * hw_defaults.para (persist.sys.graphic.GpuApitype=0 -> OpenGL ES path)
  - 5 single-file read-only MS_BIND mounts (0 overlayfs, 0 SELinux policy edits)
  - Automatic PNG decoding of live non-black rendered frame captured over hvc1
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import erofs, guest, pack, runner, v1b, v4, v5b  # noqa: E402

V5C_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v5c-build"
V5C_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v5c-raw"
V5C_MESA_LIB_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v5c-mesa" / "lib"
V5C_ART = REPO / "artifacts/adr001-v5c"
V5C_BUILD_REPO = V5C_ART / "build"
V5C_ATTEMPTS = V5C_ART / "attempts"

MAX_ATTEMPTS = 3
MEMORY_MB = 2048
DEFAULT_DEADLINE_S = 85

REQUIRED_EGL_BRIDGE_EXPORTS = (
    "eglGetDisplay", "eglGetPlatformDisplay", "eglGetPlatformDisplayEXT",
    "eglInitialize", "eglTerminate", "eglGetError", "eglQueryString",
    "eglChooseConfig", "eglGetConfigAttrib", "eglCreateWindowSurface",
    "eglCreatePbufferSurface", "eglDestroySurface", "eglQuerySurface",
    "eglBindAPI", "eglCreateContext", "eglDestroyContext", "eglMakeCurrent",
    "eglSwapBuffers", "eglSwapBuffersWithDamageKHR", "eglSwapBuffersWithDamageEXT",
    "eglCreateImageKHR", "eglDestroyImageKHR", "eglCreateSyncKHR",
    "eglDestroySyncKHR", "eglClientWaitSyncKHR", "eglDupNativeFenceFDANDROID",
    "eglGetNativeClientBufferANDROID", "eglGetProcAddress",
)


def _write_png_rgb24(path: Path, width: int, height: int, rgb: bytes) -> None:
    """Minimal zero-dependency RGB24 PNG encoder."""
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    stride = width * 3
    for y in range(height):
        raw_rows.append(0)
        raw_rows.extend(rgb[y * stride : (y + 1) * stride])
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(raw_rows), 6))
        + chunk(b"IEND", b"")
    )
    path.write_bytes(png)
    os.chmod(path, 0o600)


def extract_frame_png_from_payload(payload_text: str, out_png: Path) -> dict | None:
    """Decode latest ===HOA_V5B_FRAME_B64_BEGIN ...=== block into an out-of-repo PNG."""
    pat = re.compile(
        r"===HOA_V5B_FRAME_B64_BEGIN w=(\d+) h=(\d+) seq=(\d+)===\n(.*?)===HOA_V5B_FRAME_B64_END===",
        re.S,
    )
    matches = list(pat.finditer(payload_text))
    if not matches:
        return None
    m = matches[-1]
    w, h, seq = int(m.group(1)), int(m.group(2)), int(m.group(3))
    b64_body = "".join(m.group(4).split())
    rgb = base64.b64decode(b64_body)
    if len(rgb) < w * h * 3:
        return None
    rgb = rgb[: w * h * 3]
    nonblack = sum(1 for i in range(0, len(rgb), 3) if rgb[i] or rgb[i + 1] or rgb[i + 2])
    _write_png_rgb24(out_png, w, h, rgb)
    return {
        "width": w,
        "height": h,
        "seq": seq,
        "nonblack_pixels": nonblack,
        "total_pixels": w * h,
        "png_bytes": out_png.stat().st_size,
        "png_sha256": v1b.sha256_file(out_png),
    }


def _read_elf_syms(elf_path: Path) -> tuple[set[str], set[str], set[str]]:
    """Return (defined_syms, strong_undef_syms, weak_undef_syms)."""
    s_out = subprocess.check_output(
        [str(guest.READELF), "--dyn-syms", "--wide", str(elf_path)], text=True
    )
    defined: set[str] = set()
    strong_und: set[str] = set()
    weak_und: set[str] = set()
    for ln in s_out.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[0].endswith(":") and parts[0][:-1].isdigit():
            bind = parts[4]
            ndx = parts[6]
            name = parts[7].split("@", 1)[0]
            if not name:
                continue
            if ndx == "UND":
                if bind == "WEAK":
                    weak_und.add(name)
                else:
                    strong_und.add(name)
            else:
                defined.add(name)
    return defined, strong_und, weak_und


def compile_egl_softpipe_bridge(out_so: Path, link_tmp: Path) -> dict:
    """Compile open-source ohos_egl_softpipe.c -> libhvgr_v200.so against L53 musl."""
    src = v5b.HAL_DIR / "ohos_egl_softpipe.c"
    v5b.need(src.is_file(), "missing ohos_egl_softpipe.c")
    cmd = [
        str(guest.CC), "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fno-stack-protector", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0",
        "-fvisibility=hidden", "-nostdlib",
        "-Wl,-soname,libhvgr_v200.so", "-Wl,--no-undefined",
        "-Wl,--pack-dyn-relocs=none",
        "-I", str(v5b.HAL_DIR), str(src),
        f"-L{link_tmp}", "-lc",
        "-o", str(out_so),
    ]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    v5b.need(r.returncode == 0, f"libhvgr_v200.so compile failed: {r.stderr[-600:]}")
    os.chmod(out_so, 0o600)

    d_out = subprocess.check_output([str(guest.READELF), "-d", str(out_so)], text=True)
    v5b.need("ANDROID_RELR" not in d_out and "ANDROID_REL" not in d_out,
             "libhvgr_v200.so contains ANDROID_RELR")
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", d_out)
    v5b.need(set(needed) <= {"libc.so"}, f"libhvgr_v200.so unexpected DT_NEEDED: {needed}")

    exports, strong_und, weak_und = _read_elf_syms(out_so)
    missing = [s for s in REQUIRED_EGL_BRIDGE_EXPORTS if s not in exports]
    v5b.need(not missing, f"libhvgr_v200.so missing required exports: {missing}")
    bionic = [s for s in (strong_und | weak_und)
              if s.startswith("__errno") or s.startswith("__sF") or s.endswith("_chk")]
    v5b.need(not bionic, f"libhvgr_v200.so has Bionic symbols: {bionic}")

    return {
        "soname": "libhvgr_v200.so",
        "bytes": out_so.stat().st_size,
        "sha256": v1b.sha256_file(out_so),
        "dt_needed": sorted(needed),
        "export_count": len(exports),
        "required_exports_verified": len(REQUIRED_EGL_BRIDGE_EXPORTS),
    }


def verify_mesa_softpipe_bundle(mesa_dir: Path, libc_path: Path) -> tuple[list[Path], dict]:
    """Audit out-of-repo zero-JIT Mesa softpipe .so bundle against L53 musl libc.so."""
    v5b.need(mesa_dir.is_dir(), f"Mesa softpipe directory missing: {mesa_dir}")
    sos = sorted(p for p in mesa_dir.iterdir() if p.is_file() and not p.is_symlink() and ".so" in p.name)
    names = {p.name for p in sos}
    v5b.need("libEGL_mesa.so.1" in names and "libGLESv2_mesa.so.2" in names,
             f"Mesa bundle missing libEGL_mesa.so.1 or libGLESv2_mesa.so.2 (got {sorted(names)})")

    libc_exports, _, _ = _read_elf_syms(libc_path)
    all_defined = set(libc_exports)
    per_lib_info = {}
    per_lib_strong_und: dict[str, set[str]] = {}

    for so in sos:
        hl_out = subprocess.check_output([str(guest.READELF), "-h", "-l", "-d", str(so)], text=True)
        v5b.need("ELF64" in hl_out and "AArch64" in hl_out and "DYN" in hl_out,
                 f"{so.name} must be AArch64 ELF64 DYN")
        v5b.need("RWE" not in hl_out, f"{so.name} has RWE segment (SELinux execmem forbidden)")
        v5b.need("ANDROID_RELR" not in hl_out and "ANDROID_REL" not in hl_out,
                 f"{so.name} has ANDROID_RELR")
        needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", hl_out)
        allowed_needed = {"libc.so"} | names
        bad_needed = [n for n in needed if n not in allowed_needed]
        v5b.need(not bad_needed, f"{so.name} unexpected DT_NEEDED: {bad_needed}")
        defined, strong_und, _ = _read_elf_syms(so)
        all_defined |= defined
        per_lib_strong_und[so.name] = strong_und
        per_lib_info[so.name] = {
            "bytes": so.stat().st_size,
            "sha256": v1b.sha256_file(so),
            "dt_needed": sorted(needed),
            "export_count": len(defined),
        }

    # Verify 100% of strong undefined symbols across Mesa resolve cleanly in L53 musl + Mesa
    unresolved: dict[str, list[str]] = {}
    for name, unds in per_lib_strong_und.items():
        miss = sorted(s for s in unds if s not in all_defined)
        if miss:
            unresolved[name] = miss
    v5b.need(not unresolved, f"Mesa bundle has unresolved symbols vs L53 musl: {unresolved}")

    return sos, {
        "file_count": len(sos),
        "total_bytes": sum(p.stat().st_size for p in sos),
        "zero_llvm_zero_execmem": True,
        "all_strong_undefs_resolved_against_l53_musl": True,
        "files": per_lib_info,
    }


def build_hal_overlay_v5c_ext4(out_img: Path, mesa_dir: Path = V5C_MESA_LIB_DIR) -> dict:
    """Build deterministic read-only /chip_prod ext4 with VDIs + zero-JIT Mesa softpipe + GpuApitype=0."""
    v5b.need(v5b.HCGEN_BIN.is_file() and os.access(v5b.HCGEN_BIN, os.X_OK),
             f"hc-gen binary missing at {v5b.HCGEN_BIN}")
    hcs_src = v5b.HAL_DIR / "hdf_default.hcs"
    v5b.need(hcs_src.is_file(), "hdf_default.hcs missing")

    stage = guest.out_of_repo_temp("hoa-v5c-halstage-")
    vendor_img = erofs.ErofsImage(str(pack.L53_IMAGES / "vendor.img"))
    sys_img = erofs.ErofsImage(str(pack.L53_IMAGES / "system.img"))
    sysprod_img = erofs.ErofsImage(str(pack.L53_IMAGES / "sys_prod.img"))
    try:
        vdi_meta = v5b.compile_v5b_vdi_libs(stage)

        link_tmp = stage / "link"
        link_tmp.mkdir(mode=0o700)
        v5b._extract_erofs_resolved(sys_img, "/system/lib/ld-musl-aarch64.so.1", link_tmp / "libc.so")
        egl_bridge_out = stage / "libhvgr_v200.so"
        egl_bridge_meta = compile_egl_softpipe_bridge(egl_bridge_out, link_tmp)
        mesa_sos, mesa_meta = verify_mesa_softpipe_bundle(mesa_dir, link_tmp / "libc.so")

        # Compile hdf_default.hcb (-b unaligned) + hoa_display_hosts.cfg (-s)
        hcb_out = stage / "hdf_default.hcb"
        subprocess.run([str(v5b.HCGEN_BIN), "-b", "-o", str(hcb_out), str(hcs_src)],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        hcb_bytes = hcb_out.read_bytes()
        v5b.need(hcb_bytes[:4] == b"\x0a\xa0\x0a\xa0", "hdf_default.hcb magic mismatch")

        cfg_prefix = stage / "hoa_display_hosts"
        subprocess.run([str(v5b.HCGEN_BIN), "-s", "-o", str(cfg_prefix), str(hcs_src)],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        cfg_out = stage / "hoa_display_hosts.cfg"
        v5b.need(cfg_out.is_file(), "hc-gen -s did not produce hoa_display_hosts.cfg")

        # Build ueventd.config overlay (+ /dev/dma_heap/system & /dev/graphics/fb0)
        base_uev = vendor_img.read_file("/etc/ueventd.config").decode("utf-8", "replace")
        if not base_uev.endswith("\n"):
            base_uev += "\n"
        for rule in (
            "/dev/dma_heap/system 0666 3070 3070\n",
            "/dev/graphics/fb0 0666 1000 1003\n",
            "/dev/fb0 0666 1000 1003\n",
        ):
            if rule.split()[0] + " " not in base_uev:
                base_uev += rule
        uev_out = stage / "ueventd.config"
        uev_out.write_bytes(base_uev.encode("utf-8"))

        # Build sys_prod hw_defaults.para overlay switching GpuApitype 2 (Vulkan) -> 0 (OpenGL ES)
        base_para = sysprod_img.read_file("/etc/param/hw_defaults.para").decode("utf-8", "replace")
        v5b.need("persist.sys.graphic.GpuApitype=2" in base_para,
                 "sys_prod:/etc/param/hw_defaults.para missing persist.sys.graphic.GpuApitype=2")
        mod_para = base_para.replace("persist.sys.graphic.GpuApitype=2",
                                     "persist.sys.graphic.GpuApitype=0", 1)
        para_out = stage / "hw_defaults.para"
        para_out.write_bytes(mod_para.encode("utf-8"))

        # Read exact unmodified L53 SELinux xattrs dynamically
        fc_txt = sys_img.read_file("/system/etc/selinux/targeted/contexts/file_contexts").decode("utf-8", "replace")
        xa_chip = None
        for ln in fc_txt.splitlines():
            parts = ln.split()
            if len(parts) == 2 and parts[0] == "/chip_prod(/.*)?":
                xa_chip = parts[1].encode("ascii")
                break
        v5b.need(xa_chip and len(xa_chip) > 5, "missing /chip_prod(/.*)? in file_contexts")

        def vx(p: str) -> bytes:
            val = vendor_img.xattr(vendor_img.lookup(p), "security.selinux")
            v5b.need(val and len(val) > 5, f"missing security.selinux on vendor:{p}")
            return val

        xa_uev = vx("/etc/ueventd.config")
        xa_lib = vx("/lib64")
        xa_buf_so = vx("/lib64/libdisplay_buffer_vdi_impl.z.so")
        xa_cmp_so = vx("/lib64/libdisplay_composer_vdi_impl.z.so")
        xa_vlib = vx("/lib64/passthrough/libhvgr_v200.so")
        xa_para = sysprod_img.xattr(sysprod_img.lookup("/etc/param/hw_defaults.para"), "security.selinux")
        v5b.need(xa_para and len(xa_para) > 5, "missing security.selinux on sys_prod:/etc/param/hw_defaults.para")

        # Size ext4 cleanly with generous metadata headroom (aligned to 4 MiB)
        payload_bytes = (
            hcb_out.stat().st_size + cfg_out.stat().st_size + uev_out.stat().st_size
            + para_out.stat().st_size + egl_bridge_out.stat().st_size
            + (stage / "libdisplay_buffer_vdi_impl.z.so").stat().st_size
            + (stage / "libdisplay_composer_vdi_impl.z.so").stat().st_size
            + sum(p.stat().st_size for p in mesa_sos)
        )
        img_mb = max(16, ((payload_bytes + 8 * 1024 * 1024) // (4 * 1024 * 1024) + 1) * 4)
        tmp_img = stage / "hal_overlay.ext4"
        tmp_img.write_bytes(b"\x00" * (img_mb * 1024 * 1024))
        env = dict(os.environ, E2FSPROGS_FAKE_TIME="1700000000")
        subprocess.run(
            [str(pack.MKE2FS), "-t", "ext4", "-b", "4096", "-I", "256",
             "-O", "^has_journal,ext_attr", "-m", "0", "-F", "-q",
             "-U", "5c5c5c5c-5c5c-45c5-85c5-5c5c5c5c5c5c", str(tmp_img)],
            check=True, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)

        esc = v5b._debugfs_hex_escape
        cmds = [
            f"ea_set / security.selinux \"{esc(xa_chip)}\"",
            "mkdir /etc", "sif /etc mode 040755", "sif /etc uid 0", "sif /etc gid 0",
            f"ea_set /etc security.selinux \"{esc(xa_chip)}\"",
            "mkdir /etc/init", "sif /etc/init mode 040755", "sif /etc/init uid 0", "sif /etc/init gid 0",
            f"ea_set /etc/init security.selinux \"{esc(xa_chip)}\"",
            "mkdir /etc/hdfconfig", "sif /etc/hdfconfig mode 040755", "sif /etc/hdfconfig uid 0", "sif /etc/hdfconfig gid 0",
            f"ea_set /etc/hdfconfig security.selinux \"{esc(xa_chip)}\"",
            "mkdir /etc/param", "sif /etc/param mode 040755", "sif /etc/param uid 0", "sif /etc/param gid 0",
            f"ea_set /etc/param security.selinux \"{esc(xa_chip)}\"",
            "mkdir /lib64", "sif /lib64 mode 040755", "sif /lib64 uid 0", "sif /lib64 gid 0",
            f"ea_set /lib64 security.selinux \"{esc(xa_lib)}\"",
            "mkdir /lib64/mesa", "sif /lib64/mesa mode 040755", "sif /lib64/mesa uid 0", "sif /lib64/mesa gid 0",
            f"ea_set /lib64/mesa security.selinux \"{esc(xa_lib)}\"",
        ]
        expected_xattrs: dict[str, bytes] = {}

        def add_file(src_path: Path, dst_path: str, xa: bytes, mode: str = "0100644"):
            cmds.extend([
                f"write {src_path} {dst_path}",
                f"sif {dst_path} mode {mode}",
                f"sif {dst_path} uid 0",
                f"sif {dst_path} gid 0",
                f"ea_set {dst_path} security.selinux \"{esc(xa)}\"",
            ])
            expected_xattrs[dst_path] = xa

        add_file(hcb_out, "/etc/hdfconfig/hdf_default.hcb", xa_chip)
        add_file(cfg_out, "/etc/init/hoa_display_hosts.cfg", xa_chip)
        add_file(uev_out, "/etc/ueventd.config", xa_uev)
        add_file(para_out, "/etc/param/hw_defaults.para", xa_para)
        add_file(stage / "libdisplay_buffer_vdi_impl.z.so", "/lib64/libdisplay_buffer_vdi_impl.z.so", xa_buf_so)
        add_file(stage / "libdisplay_composer_vdi_impl.z.so", "/lib64/libdisplay_composer_vdi_impl.z.so", xa_cmp_so)
        add_file(egl_bridge_out, "/lib64/mesa/libhvgr_v200.so", xa_vlib)
        for so in mesa_sos:
            add_file(so, f"/lib64/mesa/{so.name}", xa_vlib)

        cmd_file = stage / "debugfs.cmds"
        cmd_file.write_text("\n".join(cmds) + "\n", encoding="utf-8")
        r = subprocess.run([str(pack.DEBUGFS), "-w", "-f", str(cmd_file), str(tmp_img)],
                           env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        v5b.need(r.returncode == 0, f"debugfs failed: {r.stderr[-400:]}")

        rc_fsck = subprocess.run([str(pack.E2FSCK), "-fn", str(tmp_img)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        v5b.need(rc_fsck.returncode == 0, f"e2fsck hal_overlay failed: {rc_fsck.stdout[-400:]}")

        for p, want in expected_xattrs.items():
            got = pack._ea_get(tmp_img, p, "security.selinux", stage / "ea.tmp")
            v5b.need(got == want, f"xattr readback mismatch on {p}")

        v1b._write_priv_file(out_img, tmp_img.read_bytes())
        return {
            "bytes": out_img.stat().st_size,
            "sha256": v1b.sha256_file(out_img),
            "hcb_bytes": len(hcb_bytes),
            "hcb_sha256": v1b.sha256_bytes(hcb_bytes),
            "hosts_cfg_bytes": cfg_out.stat().st_size,
            "hosts_cfg_sha256": v1b.sha256_file(cfg_out),
            "gpu_apitype_override": "persist.sys.graphic.GpuApitype=0",
            "vdi_libs": vdi_meta,
            "egl_bridge": egl_bridge_meta,
            "mesa_softpipe": mesa_meta,
            "overlay_files_verified": sorted(expected_xattrs.keys()),
        }
    finally:
        vendor_img.close()
        sys_img.close()
        sysprod_img.close()
        shutil.rmtree(stage, ignore_errors=True)


def build_all() -> dict:
    kmeta = v4.verify_v4_kernel()
    erofs_meta = v4.verify_commercial_erofs_images()
    tmp_r = guest.out_of_repo_temp("hoa-v5c-raudit-")
    try:
        r_audit = v5b.compile_runner_v5b(tmp_r / "runner_v5b")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V5C_PRIV_BUILD)
    V5C_ART.mkdir(parents=True, exist_ok=True)
    V5C_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V5C_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V5C_ART, 0o700)

    init_out = V5C_BUILD_REPO / "init"
    init_bytes = v5b.compile_v5b_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    data_sel = v1b.read_data_root_selinux_from_l53(pack.L53_IMAGES)
    sparse_bytes, sparse_meta = v1b.build_ram_data_ext4_sparse(
        data_sel, blocks=v4.V4_DATA_EXT4_BLOCKS)
    initrd_bytes, initrd_manifest = v1b.build_v1b_initramfs(
        init_bytes, sparse_bytes, writer_bytes=None, probe_ctx=probe_ctx)

    initrd_priv = V5C_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    hal_priv = V5C_PRIV_BUILD / "hal_overlay.ext4"
    hal_meta = build_hal_overlay_v5c_ext4(hal_priv)

    bman = {
        "schema": "hoa.adr001.v5c.build.v2",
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
        "reloc_fix": "pack-dyn-relocs=none (standard ELF R_AARCH64_RELATIVE for musl, 0 ANDROID_RELR)",
        "gpu_stack": "zero-JIT Mesa 24.3.4 softpipe (GLES 3.1 + EGL 1.5, 0 execmem) + GpuApitype=0",
    }
    raw_json = (json.dumps(bman, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_json, "v5c build manifest")
    (V5C_BUILD_REPO / "manifest.json").write_bytes(raw_json)
    return bman


def _next_attempt_num() -> int:
    V5C_ATTEMPTS.mkdir(parents=True, exist_ok=True)
    n = len(sorted(V5C_ATTEMPTS.glob("attempt-*.json"))) + 1
    v5b.need(n <= MAX_ATTEMPTS, f"ADR-001-V5c reached attempt cap ({MAX_ATTEMPTS})")
    return n


def run_v5c_attempt(deadline_s: int = DEFAULT_DEADLINE_S) -> dict:
    v5b.need(10 <= deadline_s <= 120, f"deadline_s must be 10..120 (got {deadline_s})")
    bman = build_all()
    erofs_meta = v4.verify_commercial_erofs_images()
    attempt_num = _next_attempt_num()

    att_file = V5C_ATTEMPTS / f"attempt-{attempt_num}.json"
    v5b.need(not att_file.exists(), f"{att_file} already exists")

    v1b._ensure_priv_dir(V5C_RAW_BASE)
    raw_dir = V5C_RAW_BASE / f"attempt-{attempt_num}"
    v5b.need(not raw_dir.exists(), f"raw dir already exists: {raw_dir}")
    raw_dir.mkdir(mode=0o700)

    tmp_r = guest.out_of_repo_temp("hoa-v5c-run-")
    sid = secrets.token_hex(8)
    try:
        un_rbin = tmp_r / "runner_v5b"
        v5b.compile_runner_v5b(un_rbin)
        rbin = tmp_r / "runner_v5b.signed"
        runner.sign_runner_copy(un_rbin, rbin)
        cmd = [
            str(rbin), sid,
            str(v4.V4_KERNEL),
            str(v4.V4_KCONFIG),
            str(V5C_PRIV_BUILD / "initramfs.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V5C_PRIV_BUILD / "hal_overlay.ext4"),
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
        v5b.need(run_json, f"runner_v5b emitted no JSON (rc={proc.returncode}, stderr={proc.stderr[-300:]})")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    ctrl_log = raw_dir / f"control-{sid}.log"
    pay_log = raw_dir / f"payload-{sid}.log"
    ctrl_text = ctrl_log.read_text(encoding="utf-8", errors="replace") if ctrl_log.is_file() else ""
    pay_text = pay_log.read_text(encoding="utf-8", errors="replace") if pay_log.is_file() else ""

    analysis = v5b.analyze_v5b_attempt(ctrl_text, run_json, erofs_meta, pay_text)
    analysis["v5b_metrics"]["payload_egl_bridge_hits"] = pay_text.count("HOA_V5C_EGL")
    cmp_stats = []
    for ln in ctrl_text.splitlines():
        if "ADR001V5B_PROBE_CMPSTATS " in ln:
            cmp_stats.append(v4._parse_kv(ln.split("ADR001V5B_PROBE_CMPSTATS ", 1)[1]))
    analysis["v5b_metrics"]["composer_stats"] = cmp_stats
    png_meta = extract_frame_png_from_payload(pay_text, raw_dir / f"frame-{sid}.png")

    record = {
        "schema": "hoa.adr001.v5c.attempt.v2",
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
        "captured_frame_png": png_meta,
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
    v1b.assert_sanitized_bytes(raw_rec, f"v5c attempt-{attempt_num}")
    fd = os.open(str(att_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw_rec)
    finally:
        os.close(fd)
    return record


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V5c VirtIO-GPU HAL + Zero-JIT Mesa softpipe GLES3 & SA 10 bring-up")
    ap.add_argument("cmd", choices=["build", "run"])
    ap.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE_S)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        print(json.dumps(build_all(), indent=2, sort_keys=True))
        return 0
    rec = run_v5c_attempt(deadline_s=args.deadline)
    print(json.dumps({
        "attempt": rec["attempt"],
        "passed": rec["passed"],
        "pass_count": rec["pass_count"],
        "total_checks": rec["total_checks"],
        "failed_checks": [k for k, v in rec["checks"].items() if not v],
        "v5b_metrics": rec["v5b_metrics"],
        "captured_frame_png": rec["captured_frame_png"],
        "elapsed_ms": rec["runner"]["elapsed_ms"],
        "control_bytes": rec["raw_log_digests"]["control_bytes"],
        "payload_bytes": rec["raw_log_digests"]["payload_bytes"],
    }, indent=2, sort_keys=True))
    return 0 if rec["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
