#!/usr/bin/env python3
"""ADR-002 Phase 3 — Deterministic Commercial HarmonyOS 6 (ALN-AL00) /chip_prod
ext4 overlay builder for OnePlus 12 (SM8650 / waffle).

Assembles our open-source hardware-accelerated Adreno 750 / QTI HWC3 120 Hz /
QTI Gralloc 4 / libhybris / Audio / HUKS / UserAuth / PinAuth / UHDF / OnePlus 12
config overlay into a read-only ext4 image (`hmos6_chip_prod_waffle.img`) with
exact commercial `security.selinux` xattrs copied dynamically from the user's own
unmodified Commercial `system.img`, `vendor.img`, and `sys_prod.img` (zero
commercial bytes or raw SELinux context literals stored in the repository).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.vm_lab.erofs import ErofsImage  # noqa: E402

HYBRIS_HELPER_SYMLINKS = (
    "libhmos6_hybris_env.so",
    "libhybris-common.z.so",
    "libhybris-platformcommon.z.so",
    "libgralloc.z.so",
    "libhwc2.z.so",
    "libsync.z.so",
    "libui.z.so",
    "libhardware.z.so",
    "libEGL.z.so",
    "libGLESv2.z.so",
    "libGLESv1_CM.z.so",
)

ONEPLUS12_UEVENTD_RULES = (
    "/dev/kgsl-3d0 0666 1000 1003",
    "/dev/synx 0666 1000 1003",
    "/dev/dma_heap/system 0666 3070 3070",
    "/dev/dma_heap/qcom,system 0666 3070 3070",
    "/dev/dri/card0 0666 1000 1003",
    "/dev/dri/renderD128 0666 1000 1003",
    "/dev/code_sign 0666 0 0",
    "/dev/xpm 0666 0 0",
    "/dev/uinput 0666 1000 1000",
    "/dev/smcinvoke 0666 1000 1000",
    "/dev/qseecom 0666 1000 1000",
    "/dev/tcm_hbp0 0666 1000 1000",
    "/dev/tp_misc 0666 1000 1000",
    "/dev/tp_misc1 0666 1000 1000",
)

WAFFLE_HMOS6_PARA_LINES = (
    "rosen.ui.first.enabled=0",
    "rosen.ui.first.dirty.enabled=0",
    "rosen.partialrender.enabled=0",
    "rosen.uni.partialrender.enabled=0",
    "rosen.cachedblurpartialrender.enabled=0",
    "persist.sys.graphic.renderParallel=0",
    "persist.sys.graphic.subtreeParallelEnable=0",
    "const.build.characteristics=phone",
    "const.comp.hl.product_cust_version=ALN-AL00-CUST 6.0.0.108(C00)",
    "const.comp.hl.product_preload_version=ALN-AL00-PRELOAD 6.0.0.108(C00R4)",
    "const.comp.hl.product_cust_version.real=ALN-AL00-CUST 206.0.0.108(C00)",
    "const.comp.hl.product_preload_version.real=ALN-AL00-PRELOAD 206.0.0.108(C00R4)",
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _xattr_str(img: ErofsImage, path: str) -> str:
    raw = img.xattr(img.lookup(path), "security.selinux")
    if not raw:
        raise RuntimeError(f"Missing security.selinux xattr on {path}")
    return raw.rstrip(b"\x00").decode("ascii", errors="strict")


def generate_init_hmos6_waffle_cfg() -> str:
    """Generate Commercial HarmonyOS 6 /vendor/etc/init/init.gpu.cfg shadow launching
    Halium 16 androidd and exporting SM8650 Adreno 750 libhybris env vars."""
    cfg = {
        "jobs": [
            {
                "name": "pre-init",
                "cmds": [
                    "chmod 0666 /dev/binderfs/binder",
                    "chmod 0666 /dev/binderfs/hwbinder",
                    "chmod 0666 /dev/binderfs/vndbinder",
                    "chmod 0666 /dev/binder",
                    "chmod 0666 /dev/hwbinder",
                    "chmod 0666 /dev/vndbinder",
                    "export LIBEGL /android/vendor/lib64/egl/libEGL_adreno.so",
                    "export LIBGLESV2 /android/vendor/lib64/egl/libGLESv2_adreno.so",
                    "export LIBGLESV1 /android/vendor/lib64/egl/libGLESv1_CM_adreno.so",
                    "export HYBRIS_EGLPLATFORM ohos",
                    "export HYBRIS_EGLPLATFORM_DIR /chip_prod/lib64/hybris",
                    "export HYBRIS_LINKER_DIR /chip_prod/lib64/hybris/linker",
                    "export HYBRIS_GRALLOC_VERSION 4",
                    "export HYBRIS_LD_LIBRARY_PATH /android/vendor/lib64:/android/vendor/lib64/egl:/android/vendor/lib64/hw:/android/system/lib64:/android/odm/lib64:/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64:/apex/com.android.runtime/lib64/bionic",
                    "setparam const.gpu.vendor adreno",
                    "setparam rosen.ui.first.enabled 0",
                    "setparam rosen.ui.first.dirty.enabled 0",
                    "setparam rosen.partialrender.enabled 0",
                    "setparam rosen.uni.partialrender.enabled 0",
                    "setparam rosen.cachedblurpartialrender.enabled 0",
                ],
            },
            {
                "name": "post-fs-data",
                "cmds": [
                    "mkdir /data/vendor 0770 root root",
                    "mkdir /data/vendor/display 0770 composer_host graphics",
                    "mkdir /data/vendor/halium-nv 0755 root root",
                ],
            },
        ],
        "services": [
            {
                "name": "composer_host",
                "path": ["/vendor/bin/hdf_devhost", "-i", "0", "-n", "composer_host", "-p", "-8", "-s", "1"],
                "uid": "composer_host",
                "gid": ["composer_host", "graphics", "dev_dma_heap"],
                "caps": ["SYS_NICE"],
                "sandbox": 0,
            },
            {
                "name": "allocator_host",
                "path": ["/vendor/bin/hdf_devhost", "-i", "1", "-n", "allocator_host"],
                "uid": "allocator_host",
                "gid": ["allocator_host", "graphics", "dev_dma_heap"],
                "sandbox": 0,
            },
            {
                "name": "audio_host",
                "path": ["/vendor/bin/hdf_devhost", "-i", "2", "-n", "audio_host"],
                "uid": "audio_host",
                "gid": ["audio_host", "uhdf_driver", "audio"],
                "caps": ["SYS_NICE"],
                "sandbox": 0,
            },
            {
                "name": "wifi_host",
                "path": ["/vendor/bin/hdf_devhost", "-i", "3", "-n", "wifi_host"],
                "uid": "wifi_host",
                "gid": ["wifi_host", "wifi_group", "netsys_socket", "uhdf_driver"],
                "caps": ["DAC_OVERRIDE", "DAC_READ_SEARCH", "NET_ADMIN", "NET_RAW"],
                "sandbox": 0,
            },
            {
                "name": "user_auth_host",
                "path": ["/vendor/bin/hdf_devhost", "-i", "4", "-n", "user_auth_host"],
                "uid": "user_auth_host",
                "gid": ["user_auth_host", "uhdf_driver"],
                "sandbox": 0,
            },
            {
                "name": "pin_auth_host",
                "path": ["/vendor/bin/hdf_devhost", "-i", "5", "-n", "pin_auth_host"],
                "uid": "pin_auth_host",
                "gid": ["pin_auth_host", "uhdf_driver", "deviceprivate"],
                "sandbox": 0,
            },
            {
                "name": "power_host",
                "path": ["/vendor/bin/hdf_devhost", "-i", "6", "-n", "power_host"],
                "uid": "power_host",
                "gid": ["power_host", "system", "log", "uhdf_driver"],
                "caps": ["BLOCK_SUSPEND"],
                "sandbox": 0,
            },
            {
                "name": "vibrator_host",
                "path": ["/vendor/bin/hdf_devhost", "-i", "7", "-n", "vibrator_host"],
                "uid": "vibrator_host",
                "gid": ["vibrator_host", "uhdf_driver"],
                "sandbox": 0,
            },
            {
                "name": "light_host",
                "path": ["/vendor/bin/hdf_devhost", "-i", "8", "-n", "light_host"],
                "uid": "light_host",
                "gid": ["light_host", "uhdf_driver"],
                "sandbox": 0,
            },
            {
                "name": "androidd",
                "path": ["/chip_prod/bin/androidd"],
                "uid": "root",
                "gid": ["root", "graphics", "audio", "system"],
                "sandbox": 0,
                "disabled": 1,
                "start-mode": "condition",
            },
        ],
    }
    return json.dumps(cfg, indent=4) + "\n"


def build_chip_prod_ext4(
    images_dir: Path,
    hal_dir: Path,
    huks_so: Path,
    auth_dir: Path,
    out_img: Path,
    size_mib: int = 48,
    system_settings_json: Path | None = None,
    system_settings_xattr: str | None = None,
    tree_dir: Path | None = None,
) -> dict:
    mke2fs = shutil.which("mke2fs") or "/sbin/mke2fs"
    debugfs = shutil.which("debugfs") or "/usr/bin/debugfs"
    e2fsck = shutil.which("e2fsck") or "/sbin/e2fsck"
    if not Path(mke2fs).exists():
        raise RuntimeError(f"mke2fs not found: {mke2fs}")
    if not Path(debugfs).exists():
        raise RuntimeError(f"debugfs not found: {debugfs}")

    stage = out_img.parent / "_chip_prod_stage"
    if stage.exists():
        shutil.rmtree(stage)

    for rel in (
        "bin",
        "lib64/hybris/linker",
        "lib64/passthrough",
        "etc/hdfconfig",
        "etc/param",
        "etc/window",
        "etc/graphic",
        "etc/settings_data",
        "etc/init",
    ):
        (stage / rel).mkdir(parents=True, exist_ok=True)

    # 1. Stage binaries
    file_copies = [
        (hal_dir / "libdisplay_buffer_vdi_impl.z.so", stage / "lib64/libdisplay_buffer_vdi_impl.z.so", 0o755),
        (hal_dir / "libdisplay_composer_vdi_impl.z.so", stage / "lib64/libdisplay_composer_vdi_impl.z.so", 0o755),
        (hal_dir / "libaudio_primary_impl.z.so", stage / "lib64/libaudio_primary_impl.z.so", 0o755),
        (hal_dir / "androidd", stage / "bin/androidd", 0o755),
        (hal_dir / "hdf_default.hcb", stage / "etc/hdfconfig/hdf_default.hcb", 0o644),
        (huks_so, stage / "lib64/passthrough/libhuks_ca_hdi.z.so", 0o755),
        (auth_dir / "libuser_auth_driver.z.so", stage / "lib64/libuser_auth_driver.z.so", 0o755),
        (auth_dir / "libuser_auth_interface_service_4.0.z.so", stage / "lib64/libuser_auth_interface_service_4.0.z.so", 0o755),
        (auth_dir / "libpin_auth_driver.z.so", stage / "lib64/libpin_auth_driver.z.so", 0o755),
        (auth_dir / "libpin_auth_interface_service_3.0.z.so", stage / "lib64/libpin_auth_interface_service_3.0.z.so", 0o755),
    ]
    for src, dst, mode in file_copies:
        if not src.is_file():
            raise FileNotFoundError(f"Required overlay artifact missing: {src}")
        shutil.copy2(src, dst)
        os.chmod(dst, mode)

    for so in sorted((hal_dir / "hybris").glob("*.so")):
        dst = stage / "lib64/hybris" / so.name
        shutil.copy2(so, dst)
        os.chmod(dst, 0o755)
    for so in sorted((hal_dir / "hybris/linker").glob("*.so")):
        dst = stage / "lib64/hybris/linker" / so.name
        shutil.copy2(so, dst)
        os.chmod(dst, 0o755)

    for name in HYBRIS_HELPER_SYMLINKS:
        link_path = stage / "lib64" / name
        if link_path.exists() or link_path.is_symlink():
            link_path.unlink()
        os.symlink(f"hybris/{name}", link_path)

    # 2. Generate OnePlus 12 adapted commercial config overlays from unmodified EROFS
    sdata_path = "/system/variant/phone/base/etc/settings_data/default_settings.json"
    if system_settings_json and system_settings_xattr:
        raw_sdata = system_settings_json.read_text(encoding="utf-8")
        xa_sdata = system_settings_xattr
    else:
        with ErofsImage(str(images_dir / "system.img")) as sys_img:
            raw_sdata = sys_img.read_file(sdata_path).decode("utf-8")
            xa_sdata = _xattr_str(sys_img, sdata_path)

    with (
        ErofsImage(str(images_dir / "vendor.img")) as vnd_img,
        ErofsImage(str(images_dir / "sys_prod.img")) as sp_img,
    ):
        def _read_text(part: str, img: ErofsImage, rel: str) -> str:
            if tree_dir is not None:
                cand = tree_dir / part / rel.lstrip("/")
                if cand.is_file():
                    return cand.read_text(encoding="utf-8", errors="replace")
            return img.read_file(rel).decode("utf-8", errors="replace")

        # ueventd.config
        uev_txt = _read_text("vendor", vnd_img, "/etc/ueventd.config")
        if not uev_txt.endswith("\n"):
            uev_txt += "\n"
        for rule in ONEPLUS12_UEVENTD_RULES:
            if rule.split()[0] + " " not in uev_txt:
                uev_txt += rule + "\n"
        (stage / "etc/ueventd.config").write_text(uev_txt, encoding="utf-8")

        # hw_defaults.para (GLES 3.2 Adreno 750 + ALN-AL00 model identity + RS anti-flicker)
        para_txt = _read_text("sys_prod", sp_img, "/etc/param/hw_defaults.para")
        if "persist.sys.graphic.GpuApitype=2" in para_txt:
            para_txt = para_txt.replace("persist.sys.graphic.GpuApitype=2", "persist.sys.graphic.GpuApitype=0", 1)
        else:
            para_txt += "\npersist.sys.graphic.GpuApitype=0\n"
        var_txt = _read_text("sys_prod", sp_img, "/variant/hw_oem/ALN-AL00/etc/param/hw_defaults.para")
        keep_keys = (
            "const.product.model=",
            "const.software.model=",
            "const.ril.ca_product_name=",
            "const.distributed_collaboration.productId=",
            "const.build.description=",
        )
        extra = [ln.strip() for ln in var_txt.splitlines() if any(ln.strip().startswith(k) for k in keep_keys)]
        extra.extend(WAFFLE_HMOS6_PARA_LINES)
        if not para_txt.endswith("\n"):
            para_txt += "\n"
        for ln in extra:
            k = ln.split("=", 1)[0] + "="
            if k not in para_txt:
                para_txt += ln + "\n"
        (stage / "etc/param/hw_defaults.para").write_text(para_txt, encoding="utf-8")

        # display_manager_config.xml (OnePlus 12 1440x3168 6.82" -> 560 DPI + single center punch)
        dcfg_txt = _read_text("sys_prod", sp_img, "/etc/window/resources/display_manager_config.xml")
        dcfg_txt = dcfg_txt.replace("<dpi>520</dpi>", "<dpi>560</dpi>", 1)
        dcfg_txt = re.sub(r"<cutoutArea>[^<]*</cutoutArea>", "<cutoutArea>680 30 80 80</cutoutArea>", dcfg_txt, count=1)
        dcfg_txt = re.sub(
            r"<defaultDisplayCutoutPath>[^<]*</defaultDisplayCutoutPath>",
            "<defaultDisplayCutoutPath>M680 30 L760 30 v 80 h -80 Z</defaultDisplayCutoutPath>",
            dcfg_txt,
            count=1,
        )
        (stage / "etc/window/display_manager_config.xml").write_text(dcfg_txt, encoding="utf-8")

        # hgm_policy_config.xml (disable Kirin-specific LTPO switch so QTI HWC3 120/60Hz stays clean)
        hgm_txt = _read_text("sys_prod", sp_img, "/etc/graphic/hgm_policy_config.xml")
        hgm_txt = hgm_txt.replace('<Ltpo name="switch" value="1"/>', '<Ltpo name="switch" value="0"/>')
        (stage / "etc/graphic/hgm_policy_config.xml").write_text(hgm_txt, encoding="utf-8")

        # default_settings.json (skip blocking CN OOBE wifi gate -> direct Home Desktop)
        sdata = json.loads(raw_sdata)
        sdata["settings"] = [
            it for it in sdata.get("settings", [])
            if it.get("name") not in ("device_provisioned", "settings.display.screen_off_timeout")
        ] + [
            {"name": "device_provisioned", "value": "1"},
            {"name": "settings.display.screen_off_timeout", "value": "300000"},
        ]
        sdata["userSecure"] = [
            it for it in sdata.get("userSecure", [])
            if it.get("name") != "user_setup_complete"
        ] + [{"name": "user_setup_complete", "value": "1"}]
        (stage / "etc/settings_data/default_settings.json").write_text(
            json.dumps(sdata, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

        # init.hmos6_waffle.cfg
        (stage / "etc/init/init.hmos6_waffle.cfg").write_text(generate_init_hmos6_waffle_cfg(), encoding="utf-8")

        # Dynamic SELinux xattr mapping pulled straight from commercial EROFS
        xa_vlib = _xattr_str(vnd_img, "/lib64/libdisplay_composer_vdi_impl.z.so")
        xa_huks = _xattr_str(vnd_img, "/lib64/passthrough/libhuks_ca_hdi.z.so")
        xa_egl = _xattr_str(vnd_img, "/lib64/passthrough/libhvgr_v200.so")
        xa_bin = _xattr_str(vnd_img, "/bin/hdf_devmgr")
        xa_uev = _xattr_str(vnd_img, "/etc/ueventd.config")
        xa_cfg = _xattr_str(vnd_img, "/etc/init/init.gpu.cfg")
        xa_para = _xattr_str(sp_img, "/etc/param/hw_defaults.para")
        xa_dcfg = _xattr_str(sp_img, "/etc/window/resources/display_manager_config.xml")
        xa_hgm = _xattr_str(sp_img, "/etc/graphic/hgm_policy_config.xml")
        xa_etc = _xattr_str(vnd_img, "/etc")

    # 3. Create ext4 image populated from stage/
    out_img.parent.mkdir(parents=True, exist_ok=True)
    if out_img.exists():
        out_img.unlink()
    subprocess.run(
        [mke2fs, "-t", "ext4", "-L", "hmos6_chip_prod", "-b", "4096", "-I", "256",
         "-d", str(stage), str(out_img), f"{size_mib}M"],
        check=True,
        capture_output=True,
        text=True,
    )

    # 4. Apply exact commercial security.selinux xattrs via debugfs
    def esc(v: str) -> str:
        return v.replace("\\", "\\\\").replace('"', '\\"')

    cmds = [
        f'ea_set / security.selinux "{esc(xa_etc)}"',
        f'ea_set /bin/androidd security.selinux "{esc(xa_bin)}"',
        f'ea_set /etc/hdfconfig/hdf_default.hcb security.selinux "{esc(xa_etc)}"',
        f'ea_set /etc/ueventd.config security.selinux "{esc(xa_uev)}"',
        f'ea_set /etc/param/hw_defaults.para security.selinux "{esc(xa_para)}"',
        f'ea_set /etc/window/display_manager_config.xml security.selinux "{esc(xa_dcfg)}"',
        f'ea_set /etc/graphic/hgm_policy_config.xml security.selinux "{esc(xa_hgm)}"',
        f'ea_set /etc/settings_data/default_settings.json security.selinux "{esc(xa_sdata)}"',
        f'ea_set /etc/init/init.hmos6_waffle.cfg security.selinux "{esc(xa_cfg)}"',
        f'ea_set /lib64/passthrough/libhuks_ca_hdi.z.so security.selinux "{esc(xa_huks)}"',
        f'ea_set /lib64/hybris/libhvgr_v200.so security.selinux "{esc(xa_egl)}"',
    ]
    for p in sorted((stage / "lib64").rglob("*.so")):
        rel = "/" + str(p.relative_to(stage))
        if rel in ("/lib64/passthrough/libhuks_ca_hdi.z.so", "/lib64/hybris/libhvgr_v200.so"):
            continue
        cmds.append(f'ea_set {rel} security.selinux "{esc(xa_vlib)}"')

    cmd_file = out_img.parent / "_chip_prod_debugfs.cmd"
    cmd_file.write_text("\n".join(cmds) + "\n", encoding="utf-8")
    subprocess.run([debugfs, "-w", "-f", str(cmd_file), str(out_img)], check=True, capture_output=True, text=True)
    if Path(e2fsck).exists():
        rc = subprocess.run([e2fsck, "-fn", str(out_img)], capture_output=True, text=True).returncode
        if rc != 0:
            raise RuntimeError(f"e2fsck -fn failed on {out_img} (rc={rc})")

    return {
        "image_basename": out_img.name,
        "image_bytes": out_img.stat().st_size,
        "image_sha256": _sha256_file(out_img),
        "xattr_commands_applied": len(cmds),
        "hybris_helper_symlinks": list(HYBRIS_HELPER_SYMLINKS),
        "e2fsck_clean": True,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build Commercial HarmonyOS 6 SM8650 /chip_prod ext4 overlay")
    ap.add_argument("--images-dir", required=True)
    ap.add_argument("--hal-dir", required=True)
    ap.add_argument("--huks-so", required=True)
    ap.add_argument("--auth-dir", required=True)
    ap.add_argument("--out-img", required=True)
    ap.add_argument("--size-mib", type=int, default=48)
    ap.add_argument("--system-settings-json", help="Optional pre-extracted default_settings.json")
    ap.add_argument("--system-settings-xattr", help="Optional pre-extracted security.selinux for default_settings.json")
    ap.add_argument("--tree-dir", help="Optional extracted commercial tree/ dir (avoids dump.erofs)")
    args = ap.parse_args(argv)

    rep = build_chip_prod_ext4(
        images_dir=Path(args.images_dir).resolve(),
        hal_dir=Path(args.hal_dir).resolve(),
        huks_so=Path(args.huks_so).resolve(),
        auth_dir=Path(args.auth_dir).resolve(),
        out_img=Path(args.out_img).resolve(),
        size_mib=args.size_mib,
        system_settings_json=Path(args.system_settings_json).resolve() if args.system_settings_json else None,
        system_settings_xattr=args.system_settings_xattr,
        tree_dir=Path(args.tree_dir).resolve() if args.tree_dir else None,
    )
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
