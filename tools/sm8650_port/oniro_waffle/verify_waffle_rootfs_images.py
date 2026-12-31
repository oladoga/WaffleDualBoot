#!/usr/bin/env python3
"""Rootless verifier for Eclipse Oniro 7.0 hybris_generic ARM64 RootFS images
built with OnePlus 12 (SM8650 / waffle) DELTA-02..DELTA-08.

Inspects system.img, vendor.img, sys_prod.img, and chip_prod.img (handling both
raw ext4 and Android sparse ext4 transparently without root or loop mounts) and
verifies every OnePlus 12 config, compiled AArch64 ELF, QTI mapper entry,
SM8650 hooks redirect, and waffle androidd symbol baked into the real build.

Usage:
  python3 verify_waffle_rootfs_images.py \
      --images-dir /mnt/ohos-build/oniro7/out/hybris_generic/packages/phone/images \
      [--halium-dir ~/oneplus/waffle-oniro-p3/halium16] \
      [--out /mnt/ohos-build/oniro_waffle_rootfs_build.json]
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

SPARSE_MAGIC = 0xED26FF3A
EXT4_SUPER_OFFSET = 1024
EXT4_MAGIC = 0xEF53
EROFS_SUPER_OFFSET = 1024
EROFS_MAGIC = 0xE0F5E1E2
ELF_MAGIC = b"\x7fELF"
EM_AARCH64 = 183


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_image_format(path: Path) -> str:
    with path.open("rb") as f:
        head = f.read(2048)
    if len(head) >= 4 and struct.unpack_from("<I", head, 0)[0] == SPARSE_MAGIC:
        return "android_sparse"
    if len(head) >= EXT4_SUPER_OFFSET + 0x3A:
        if struct.unpack_from("<H", head, EXT4_SUPER_OFFSET + 0x38)[0] == EXT4_MAGIC:
            return "ext4"
    if len(head) >= EROFS_SUPER_OFFSET + 4:
        if struct.unpack_from("<I", head, EROFS_SUPER_OFFSET)[0] == EROFS_MAGIC:
            return "erofs"
    return "unknown"


def unsparse_android_image(src: Path, dst: Path) -> dict:
    """Convert an Android sparse image (magic 0xED26FF3A) to a raw image.
    Uses simg2img if available, falling back to a pure-Python sparse decoder."""
    simg2img = shutil.which("simg2img")
    if simg2img:
        subprocess.run([simg2img, str(src), str(dst)], check=True)
        return {"tool": "simg2img", "raw_bytes": dst.stat().st_size}

    with src.open("rb") as fin, dst.open("wb") as fout:
        hdr = fin.read(28)
        magic, maj, min_, fh_sz, ch_sz, blk_sz, tot_blks, tot_chunks, _ = struct.unpack("<IHHHHIIII", hdr)
        if magic != SPARSE_MAGIC:
            raise ValueError(f"Not an Android sparse image: {src}")
        if fh_sz > 28:
            fin.seek(fh_sz)
        for _ in range(tot_chunks):
            ch = fin.read(12)
            ctype, _res, c_blks, total_sz = struct.unpack("<HHII", ch)
            if ch_sz > 12:
                fin.seek(ch_sz - 12, 1)
            payload_sz = total_sz - ch_sz
            out_bytes = c_blks * blk_sz
            if ctype == 0xCAC1:  # RAW
                rem = payload_sz
                while rem > 0:
                    buf = fin.read(min(rem, 4 * 1024 * 1024))
                    if not buf:
                        raise EOFError("Unexpected EOF in RAW chunk")
                    fout.write(buf)
                    rem -= len(buf)
            elif ctype == 0xCAC2:  # FILL
                fill_word = fin.read(4)
                block = fill_word * (blk_sz // 4)
                for _b in range(c_blks):
                    fout.write(block)
            elif ctype == 0xCAC3:  # DONT_CARE
                fout.seek(out_bytes, 1)
            elif ctype == 0xCAC4:  # CRC32
                fin.read(payload_sz)
            else:
                raise ValueError(f"Unknown sparse chunk type 0x{ctype:x}")
        final_size = tot_blks * blk_sz
        fout.truncate(final_size)
    return {"tool": "python_sparse_decoder", "raw_bytes": dst.stat().st_size}


def run_cmd(argv: list[str]) -> tuple[int, str, str]:
    p = subprocess.run(argv, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def check_ext4_clean(raw_img: Path) -> tuple[bool, str]:
    e2fsck = shutil.which("e2fsck") or "/usr/sbin/e2fsck" or "/sbin/e2fsck"
    if not Path(e2fsck).exists():
        for cand in ("/sbin/e2fsck", "/usr/sbin/e2fsck"):
            if Path(cand).exists():
                e2fsck = cand
                break
    rc, out, err = run_cmd([e2fsck, "-fn", str(raw_img)])
    return rc == 0, (out + "\n" + err).strip()[-400:]


def _debugfs_bin() -> str:
    for cand in (shutil.which("debugfs"), "/sbin/debugfs", "/usr/sbin/debugfs"):
        if cand and Path(cand).exists():
            return cand
    raise FileNotFoundError("debugfs not found")


def debugfs_exists(raw_img: Path, inner_path: str) -> bool:
    rc, out, err = run_cmd([_debugfs_bin(), "-R", f"stat {inner_path}", str(raw_img)])
    return rc == 0 and "Inode:" in out and "File not found" not in err


def debugfs_dump(raw_img: Path, inner_path: str, dst: Path) -> bool:
    if not debugfs_exists(raw_img, inner_path):
        return False
    if dst.exists():
        dst.unlink()
    rc, _out, err = run_cmd([_debugfs_bin(), "-R", f"dump {inner_path} {dst}", str(raw_img)])
    return rc == 0 and dst.is_file() and dst.stat().st_size > 0 and "File not found" not in err


def parse_elf_header(path: Path) -> dict:
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return {"is_elf": False, "size_bytes": len(data)}
    ei_class = data[4]
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    return {
        "is_elf": True,
        "elf64": ei_class == 2,
        "aarch64": e_machine == EM_AARCH64,
        "e_type": e_type,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def elf_contains_all(path: Path, needles: list[str]) -> dict:
    raw = path.read_bytes()
    info = parse_elf_header(path)
    missing = [n for n in needles if n.encode("utf-8") not in raw]
    info["checked_needles"] = needles
    info["missing_needles"] = missing
    info["all_needles_present"] = len(missing) == 0
    return info


def locate_and_dump(raw_imgs: dict[str, Path], candidates: list[tuple[str, str]], out_file: Path) -> tuple[str | None, str | None]:
    """Search (image_name, inner_path) pairs and dump the first existing file."""
    for img_name, inner in candidates:
        raw_img = raw_imgs.get(img_name)
        if raw_img is None:
            continue
        if debugfs_dump(raw_img, inner, out_file):
            return img_name, inner
    return None, None


def verify_rootfs(images_dir: Path, halium_dir: Path | None) -> dict:
    expected_imgs = ["system.img", "vendor.img", "sys_prod.img", "chip_prod.img"]
    optional_imgs = ["updater.img", "ramdisk.img", "userdata.img"]
    images_meta: dict[str, dict] = {}
    raw_imgs: dict[str, Path] = {}
    checks: dict[str, bool] = {}

    with tempfile.TemporaryDirectory(prefix="waffle_rootfs_verify_") as td:
        tdir = Path(td)
        for name in expected_imgs + optional_imgs:
            p = images_dir / name
            if not p.is_file():
                if name in expected_imgs:
                    images_meta[name] = {"present": False}
                    checks[f"image_{name}_present"] = False
                continue
            fmt = detect_image_format(p)
            meta = {
                "present": True,
                "file_bytes": p.stat().st_size,
                "file_sha256": sha256_file(p),
                "container_format": fmt,
            }
            if fmt == "android_sparse":
                raw_path = tdir / f"{name}.raw"
                unsp = unsparse_android_image(p, raw_path)
                meta["unsparsed"] = unsp
                meta["inner_fs_format"] = detect_image_format(raw_path)
                inspect_path = raw_path
            else:
                meta["inner_fs_format"] = fmt
                meta["raw_bytes"] = p.stat().st_size
                inspect_path = p

            if meta["inner_fs_format"] == "ext4":
                clean, log_tail = check_ext4_clean(inspect_path)
                meta["e2fsck_clean"] = clean
                if not clean:
                    meta["e2fsck_tail"] = log_tail
                if name in expected_imgs:
                    checks[f"image_{name}_e2fsck_clean"] = clean
                raw_imgs[name] = inspect_path
            elif name in expected_imgs:
                checks[f"image_{name}_e2fsck_clean"] = False
            images_meta[name] = meta

        # 1. Verify DELTA-08 config files inside vendor.img and sys_prod.img
        config_audits: dict[str, dict] = {}

        # init.waffle.cfg
        tmp_cfg = tdir / "init.waffle.cfg"
        img_hit, path_hit = locate_and_dump(
            raw_imgs,
            [("vendor.img", "/etc/init.waffle.cfg"), ("vendor.img", "/etc/init/init.waffle.cfg")],
            tmp_cfg,
        )
        if img_hit:
            txt = tmp_cfg.read_text(encoding="utf-8")
            parsed = json.loads(txt)
            req = [
                "libEGL_adreno.so",
                "libGLESv2_adreno.so",
                "/android/vendor/firmware_mnt/image",
                "/sys_prod/devices/waffle",
                "/data/vendor/halium-nv",
            ]
            missing = [r for r in req if r not in txt]
            ok = len(missing) == 0 and "jobs" in parsed
            config_audits["init_waffle_cfg"] = {
                "found_in": f"{img_hit}:{path_hit}",
                "sha256": sha256_file(tmp_cfg),
                "json_valid": True,
                "missing": missing,
                "pass": ok,
            }
            checks["delta08_init_waffle_cfg_in_vendor_img"] = ok
        else:
            config_audits["init_waffle_cfg"] = {"found_in": None, "pass": False}
            checks["delta08_init_waffle_cfg_in_vendor_img"] = False

        # init.waffle.usb.cfg
        tmp_usb = tdir / "init.waffle.usb.cfg"
        img_hit, path_hit = locate_and_dump(
            raw_imgs,
            [("vendor.img", "/etc/init.waffle.usb.cfg"), ("vendor.img", "/etc/init/init.waffle.usb.cfg")],
            tmp_usb,
        )
        if img_hit:
            txt = tmp_usb.read_text(encoding="utf-8")
            parsed = json.loads(txt)
            req = ["a600000.dwc3", "a600000.ssusb/mode", "usb_udc_bind", "ffs.hdc"]
            missing = [r for r in req if r not in txt]
            ok = len(missing) == 0 and "services" in parsed
            config_audits["init_waffle_usb_cfg"] = {
                "found_in": f"{img_hit}:{path_hit}",
                "sha256": sha256_file(tmp_usb),
                "json_valid": True,
                "missing": missing,
                "pass": ok,
            }
            checks["delta08_init_waffle_usb_cfg_in_vendor_img"] = ok
        else:
            config_audits["init_waffle_usb_cfg"] = {"found_in": None, "pass": False}
            checks["delta08_init_waffle_usb_cfg_in_vendor_img"] = False

        # fstab.waffle
        tmp_fstab = tdir / "fstab.waffle"
        img_hit, path_hit = locate_and_dump(
            raw_imgs,
            [("vendor.img", "/etc/fstab.waffle"), ("vendor.img", "/etc/fstab/fstab.waffle")],
            tmp_fstab,
        )
        if img_hit:
            txt = tmp_fstab.read_text(encoding="utf-8")
            req = ["1d84000.ufshc/by-name/userdata", "1d84000.ufshc/by-name/misc"]
            missing = [r for r in req if r not in txt]
            ok = len(missing) == 0
            config_audits["fstab_waffle"] = {
                "found_in": f"{img_hit}:{path_hit}",
                "sha256": sha256_file(tmp_fstab),
                "missing": missing,
                "pass": ok,
            }
            checks["delta08_fstab_waffle_in_vendor_img"] = ok
        else:
            config_audits["fstab_waffle"] = {"found_in": None, "pass": False}
            checks["delta08_fstab_waffle_in_vendor_img"] = False

        # ueventd.config (Adreno 750 + QCOM DMA-BUF heaps + Synx + QSEE + HBP touch)
        tmp_uev = tdir / "ueventd.config"
        img_hit, path_hit = locate_and_dump(
            raw_imgs,
            [("vendor.img", "/etc/ueventd.config"), ("vendor.img", "/etc/ueventd/ueventd.config")],
            tmp_uev,
        )
        if img_hit:
            txt = tmp_uev.read_text(encoding="utf-8")
            req = [
                "/dev/kgsl-3d0",
                "/dev/synx",
                "/dev/dma_heap/qcom,system",
                "/dev/dma_heap/qcom,display",
                "/dev/hbtp_input",
                "/dev/smcinvoke",
                "/dev/qseecom",
            ]
            missing = [r for r in req if r not in txt]
            ok = len(missing) == 0
            config_audits["ueventd_config"] = {
                "found_in": f"{img_hit}:{path_hit}",
                "sha256": sha256_file(tmp_uev),
                "missing": missing,
                "pass": ok,
            }
            checks["delta08_ueventd_adreno_nodes_in_vendor_img"] = ok
        else:
            config_audits["ueventd_config"] = {"found_in": None, "pass": False}
            checks["delta08_ueventd_adreno_nodes_in_vendor_img"] = False

        # waffle.para in sys_prod.img
        tmp_para = tdir / "waffle.para"
        img_hit, path_hit = locate_and_dump(
            raw_imgs,
            [("sys_prod.img", "/etc/param/device/waffle.para")],
            tmp_para,
        )
        if img_hit:
            txt = tmp_para.read_text(encoding="utf-8")
            req = ["OnePlus 12", "CPH2581", "OnePlus"]
            missing = [r for r in req if r not in txt]
            ok = len(missing) == 0
            config_audits["waffle_para"] = {
                "found_in": f"{img_hit}:{path_hit}",
                "sha256": sha256_file(tmp_para),
                "missing": missing,
                "pass": ok,
            }
            checks["delta08_waffle_para_in_sys_prod_img"] = ok
        else:
            config_audits["waffle_para"] = {"found_in": None, "pass": False}
            checks["delta08_waffle_para_in_sys_prod_img"] = False

        # display_manager_config.xml (560 DPI for OnePlus 12 1440x3168) in sys_prod.img
        tmp_disp = tdir / "display_manager_config.xml"
        img_hit, path_hit = locate_and_dump(
            raw_imgs,
            [("sys_prod.img", "/devices/waffle/etc/window/resources/display_manager_config.xml")],
            tmp_disp,
        )
        if img_hit:
            txt = tmp_disp.read_text(encoding="utf-8")
            root_el = ET.fromstring(txt)
            dpi_el = root_el.find("dpi")
            dpi_val = dpi_el.text.strip() if dpi_el is not None and dpi_el.text else ""
            ok = dpi_val == "560"
            config_audits["display_manager_config_waffle"] = {
                "found_in": f"{img_hit}:{path_hit}",
                "sha256": sha256_file(tmp_disp),
                "dpi": dpi_val,
                "pass": ok,
            }
            checks["delta08_display_560dpi_in_sys_prod_img"] = ok
        else:
            config_audits["display_manager_config_waffle"] = {"found_in": None, "pass": False}
            checks["delta08_display_560dpi_in_sys_prod_img"] = False

        # 2. Verify compiled AArch64 ELFs carrying DELTA-02, DELTA-03, DELTA-04, DELTA-05, DELTA-07
        elf_audits: dict[str, dict] = {}
        qti_mapper = "android.hardware.graphics.mapper@4.0-impl-qti-display.so"

        elf_specs = [
            (
                "delta02_display_buffer_vdi",
                [
                    ("vendor.img", "/lib64/passthrough/libdisplay_buffer_vdi_impl.z.so"),
                    ("vendor.img", "/lib64/libdisplay_buffer_vdi_impl.z.so"),
                ],
                [qti_mapper],
            ),
            (
                "delta03_display_composer_vdi",
                [
                    ("vendor.img", "/lib64/passthrough/libdisplay_composer_vdi_impl.z.so"),
                    ("vendor.img", "/lib64/libdisplay_composer_vdi_impl.z.so"),
                ],
                [qti_mapper],
            ),
            (
                "delta04_libhybris_egl_ohos",
                [
                    ("system.img", "/lib64/libhybris/libeglplatform_ohos.z.so"),
                    ("vendor.img", "/lib64/libhybris/libeglplatform_ohos.z.so"),
                ],
                [qti_mapper],
            ),
            (
                "delta04_test_hwcomposer",
                [
                    ("system.img", "/bin/test_hwcomposer"),
                ],
                [qti_mapper],
            ),
            (
                "delta05_libhybris_common_hooks",
                [
                    ("system.img", "/lib64/libhybris-common.z.so"),
                    ("vendor.img", "/lib64/libhybris-common.z.so"),
                ],
                [
                    "/vendor/firmware_mnt",
                    "/odm/etc/mixer_paths",
                    "/vendor/dsp",
                    "/vendor/bt_firmware",
                ],
            ),
            (
                "delta07_androidd_waffle",
                [
                    ("system.img", "/bin/androidd"),
                    ("vendor.img", "/bin/androidd"),
                ],
                [
                    "oplusreserve2.img",
                    "qmcs.img",
                    "spunvm.img",
                    "/dev/kgsl-3d0",
                    "/dev/hbtp_input",
                ],
            ),
        ]

        for key, cands, needles in elf_specs:
            out_bin = tdir / f"{key}.bin"
            img_hit, path_hit = locate_and_dump(raw_imgs, cands, out_bin)
            if img_hit:
                info = elf_contains_all(out_bin, needles)
                info["found_in"] = f"{img_hit}:{path_hit}"
                ok = info.get("is_elf") and info.get("aarch64") and info.get("all_needles_present")
                info["pass"] = bool(ok)
                elf_audits[key] = info
                checks[key] = bool(ok)
            else:
                elf_audits[key] = {"found_in": None, "pass": False}
                checks[key] = False

    # 3. Optional Halium 16 images + super partition budget calculation
    halium_meta = {}
    if halium_dir and halium_dir.is_dir():
        for hname in ("halium_system_waffle.img", "halium_apex_waffle.img"):
            hp = halium_dir / hname
            if hp.is_file():
                fmt = detect_image_format(hp)
                clean, _ = check_ext4_clean(hp) if fmt == "ext4" else (False, "")
                halium_meta[hname] = {
                    "present": True,
                    "raw_bytes": hp.stat().st_size,
                    "sha256": sha256_file(hp),
                    "format": fmt,
                    "e2fsck_clean": clean,
                }

    # Calculate combined 6-partition Oniro+Halium logical footprint inside OnePlus 12 super
    ohos_raw_sum = 0
    for name in expected_imgs:
        m = images_meta.get(name, {})
        ohos_raw_sum += m.get("unsparsed", {}).get("raw_bytes", m.get("raw_bytes", 0))
    halium_raw_sum = sum(v.get("raw_bytes", 0) for v in halium_meta.values())
    combined_mib = round((ohos_raw_sum + halium_raw_sum) / (1024 * 1024), 2)

    pass_count = sum(1 for v in checks.values() if v)
    total_checks = len(checks)
    return {
        "schema_version": "1.0.0",
        "evidence_label": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "physical_device_touched": False,
            "adb_fastboot_calls": 0,
            "commercial_mounts": 0,
            "build_product": "hybris_generic",
            "target_cpu": "arm64",
            "oniro_branch": "OpenHarmony-7.0-Release",
        },
        "passed": pass_count == total_checks and total_checks > 0,
        "pass_count": pass_count,
        "total_checks": total_checks,
        "checks": checks,
        "ohos_images": images_meta,
        "config_audits": config_audits,
        "compiled_elf_audits": elf_audits,
        "halium16_images": halium_meta,
        "super_partition_footprint": {
            "ohos_4_partitions_raw_bytes": ohos_raw_sum,
            "halium_2_partitions_raw_bytes": halium_raw_sum,
            "combined_6_partitions_raw_bytes": ohos_raw_sum + halium_raw_sum,
            "combined_6_partitions_mib": combined_mib,
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify built Eclipse Oniro 7.0 OnePlus 12 waffle RootFS images")
    ap.add_argument("--images-dir", required=True, help="Path to out/hybris_generic/packages/phone/images")
    ap.add_argument("--halium-dir", default=None, help="Optional path to staged halium16 waffle images")
    ap.add_argument("--out", default=None, help="Optional JSON output path")
    args = ap.parse_args(argv)

    result = verify_rootfs(
        Path(args.images_dir).resolve(),
        Path(args.halium_dir).resolve() if args.halium_dir else None,
    )
    rendered = json.dumps(result, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
