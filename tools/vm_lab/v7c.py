#!/usr/bin/env python3
"""ADR-001-V7c LAB_ONLY Open-Source OpenHarmony 6.0 UserAuth v4.0 + PinAuth v3.0
HDF HDIs -> Unlock Commercial OOBE & HarmonyOS 6 Home Desktop (Route G).

Layers cleanly on top of verified ADR-001-V6b (40/40), ADR-001-V7a (50/50), and
ADR-001-V7b (65/65 x3) without touching any earlier baseline:
  - Uses the exact same pinned 6.6.101-erofs-v7b kernel (real CodeSign + XPM + F2FS)
    and 4 unmodified read-only commercial EROFS images (6.46 GiB, SHA-256 unchanged).
  - Adds ONLY 4 open-source Apache-2.0 OpenHarmony 6.0 vendor HAL libraries inside
    the 5th RO hal_overlay_v7c.ext4 (plus user_auth_host & pin_auth_host in
    hdf_default_v7c.hcs):
      /lib64/libuser_auth_driver.z.so
      /lib64/libuser_auth_interface_service_4.0.z.so
      /lib64/libpin_auth_driver.z.so
      /lib64/libpin_auth_interface_service_3.0.z.so
    all RO bind-mounted over /vendor/lib64/ with exact commercial vendor.img
    security.selinux xattrs.
  - Trust model: LAB_ONLY_SOFTWARE_USERIAM_NON_TEE (real OpenSSL PBKDF2/AES-GCM/HMAC/
    Ed25519 crypto, ZERO fake authentication — empty /data legitimately reports 0
    enrolled credentials; enrolling a PIN genuinely rejects wrong PINs).
"""
from __future__ import annotations

import argparse
import gzip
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

from tools.vm_lab import erofs, guest, pack, runner, v1b, v4, v5b, v5c, v6, v6b, v7, v7b  # noqa: E402

D = Path(__file__).resolve().parent
HAL_V7C_DIR = D / "hal_v7c"
V7C_INIT_SRC = D / "v7c_init.c"

V7C_AUTH_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v7c-auth"
V7C_AUTH_PROV = V7C_AUTH_DIR / "provenance.json"
V7C_AUTH_SELFTEST = V7C_AUTH_DIR / "selftest.log"
V7C_AUTH_LIBS = (
    "libuser_auth_driver.z.so",
    "libuser_auth_interface_service_4.0.z.so",
    "libpin_auth_driver.z.so",
    "libpin_auth_interface_service_3.0.z.so",
)

V7C_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v7c-build"
V7C_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v7c-raw"
V7C_ART = REPO / "artifacts/adr001-v7c"
V7C_BUILD_REPO = V7C_ART / "build"
V7C_ATTEMPTS = V7C_ART / "attempts"

MAX_ATTEMPTS = 20
MEMORY_MB = v7b.MEMORY_MB
DEFAULT_DEADLINE_S = 225
# V7c golden daily-use desktop & multi-app HID walkthrough (720x1280):
#   82.5s/86s: wake Home Desktop | 91.5s: tap Settings (621,1003)
#   99.0s: scroll Settings | 106.0s: tap Battery (360,780) | 112.0s: Back (80,105)
#   118.0s: tap Biometrics & Password (360,870) | 126.0s: Home gesture (360,1268->700)
#   133.0s: tap Dialer (104,1162) | 140.0s: Home gesture (360,1268->700)
#   147.0s: tap Gallery (444,1003)
DEFAULT_V7C_HID_SCRIPT = (
    "82.5:key:49, ;"
    "86.0:click:360,200;"
    "91.5:click:621,1003;"
    "99.0:swipe:360,950,360,350;"
    "106.0:click:360,780;"
    "112.0:click:80,105;"
    "118.0:click:360,870;"
    "126.0:swipe:360,1268,360,700;"
    "133.0:click:104,1162;"
    "140.0:swipe:360,1268,360,700;"
    "147.0:click:444,1003"
)


def verify_v7c_auth_sos() -> dict:
    """Verify the 4 open-source OpenHarmony 6.0 UserAuth v4.0 + PinAuth v3.0 .so libs."""
    v5b.need(
        V7C_AUTH_PROV.is_file() and V7C_AUTH_SELFTEST.is_file(),
        "V7c UserAuth/PinAuth artifacts missing; run bash tools/vm_lab/build_v7c_auth.sh first",
    )
    prov = json.loads(V7C_AUTH_PROV.read_text(encoding="utf-8"))
    v5b.need(prov.get("trust_model") == "LAB_ONLY_SOFTWARE_USERIAM_NON_TEE", "unexpected V7c trust_model")
    v5b.need(prov.get("auth_policy") == "REAL_CRYPTO_EMPTY_DB_ZERO_FAKE_AUTH", "missing zero-fake-auth policy")
    v5b.need(prov.get("vtable_abi_verified_exact_against_l53") is True, "vtable ABI check must be True")

    st_txt = V7C_AUTH_SELFTEST.read_text(encoding="utf-8", errors="replace")
    for req in (
        "V7C_UA_SELFTEST abi_pod_sizes_exact=PASS",
        "V7C_UA_SELFTEST empty_db_zero_credentials=PASS",
        "V7C_UA_SELFTEST token_sign_aes_gcm_hmac=PASS",
        "V7C_UA_SELFTEST token_verify_valid=PASS",
        "V7C_UA_SELFTEST token_verify_tampered_rejected=PASS",
        "V7C_PA_SELFTEST pin_db_load_empty=PASS",
        "V7C_PA_SELFTEST pin_db_enroll=PASS",
        "V7C_PA_SELFTEST pin_db_wrong_pin_rejected=PASS",
        "V7C_PA_SELFTEST pin_db_correct_pin_accepted=PASS",
        "V7C_PA_SELFTEST pin_db_delete=PASS",
    ):
        v5b.need(req in st_txt, f"V7c auth selftest missing required check: {req}")

    v5b.need(
        v1b.sha256_file(V7C_AUTH_SELFTEST) == prov.get("selftest_log_sha256"),
        "V7c auth selftest.log SHA mismatch vs provenance",
    )

    verified_libs: dict[str, dict] = {}
    for name in V7C_AUTH_LIBS:
        p = V7C_AUTH_DIR / name
        v5b.need(p.is_file(), f"missing V7c auth library: {p}")
        sha = v1b.sha256_file(p)
        v5b.need(prov["libraries"][name]["sha256"] == sha, f"{name} SHA mismatch vs provenance")
        d_out = subprocess.check_output([str(guest.READELF), "-d", str(p)], text=True)
        v5b.need("ANDROID_RELR" not in d_out and "ANDROID_REL" not in d_out, f"{name} has Android-only packed relocs")
        soname = re.findall(r"\(SONAME\)\s+Library soname: \[([^\]]+)\]", d_out)
        v5b.need(soname == [name], f"{name} unexpected SONAME: {soname}")
        s_out = subprocess.check_output([str(guest.READELF), "--dyn-syms", "--wide", str(p)], text=True)
        v5b.need("__1" not in s_out, f"{name} leaked std::__1 symbol")
        needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", d_out)
        verified_libs[name] = {
            "bytes": p.stat().st_size,
            "sha256": sha,
            "dt_needed": needed,
        }

    return {
        "trust_model": prov["trust_model"],
        "auth_policy": prov["auth_policy"],
        "toolchain": prov["toolchain"],
        "upstream_commits": prov["upstream_commits"],
        "libraries": verified_libs,
        "selftest_log_sha256": prov["selftest_log_sha256"],
        "selftest_pass_count": sum(1 for ln in st_txt.splitlines() if ln.endswith("=PASS")),
        "vtable_abi_verified_exact_against_l53": True,
    }


def build_hal_overlay_v7c_ext4(
    out_img: Path,
    mesa_dir: Path = v5c.V5C_MESA_LIB_DIR,
    provision_desktop: bool = True,
) -> dict:
    """Build deterministic RO /chip_prod ext4 = V7b HAL + OpenHarmony 6.0 UserAuth v4.0 + PinAuth v3.0 HDIs."""
    v5b.need(v5b.HCGEN_BIN.is_file() and os.access(v5b.HCGEN_BIN, os.X_OK),
             f"hc-gen binary missing at {v5b.HCGEN_BIN}")
    hcs_src = HAL_V7C_DIR / "hdf_default_v7c.hcs"
    v5b.need(hcs_src.is_file(), "hdf_default_v7c.hcs missing")

    auth_meta = verify_v7c_auth_sos()

    stage = guest.out_of_repo_temp("hoa-v7c-halstage-")
    vendor_img = erofs.ErofsImage(str(pack.L53_IMAGES / "vendor.img"))
    sys_img = erofs.ErofsImage(str(pack.L53_IMAGES / "system.img"))
    sysprod_img = erofs.ErofsImage(str(pack.L53_IMAGES / "sys_prod.img"))
    try:
        vdi_meta = v5b.compile_v5b_vdi_libs(stage)

        link_tmp = stage / "link"
        link_tmp.mkdir(mode=0o700)
        v5b._extract_erofs_resolved(sys_img, "/system/lib/ld-musl-aarch64.so.1", link_tmp / "libc.so")
        v5b._extract_erofs_resolved(sys_img, "/system/lib64/libc++.so", link_tmp / "libc++.so")

        # macOS-VM-only software-EGL VSync pacing:
        #   - 200 ms VBlank period (5 Hz) matches VSYNC_MODE_LTPS (non-LTPO VirtIO-GPU)
        #     so ArkUI <Canvas> Lottie animations never pile up >1 DrawCmdList per frame
        #     on zero-JIT Mesa softpipe.
        #   - 200 ms latest-frame composer snapshot catches every UI transition cleanly.
        cmp_src_txt = (v5b.HAL_DIR / "display_composer_vdi.c").read_text(encoding="utf-8")
        vsync_needle = "#define VSYNC_PERIOD_NS 125000000ULL"
        v5b.need(vsync_needle in cmp_src_txt, "display_composer_vdi.c missing VSYNC_PERIOD_NS")
        throttle_needle = "if (g_st.latest_save_ns == 0 || now_ns - g_st.latest_save_ns >= 500000000ULL)"
        v5b.need(throttle_needle in cmp_src_txt, "display_composer_vdi.c missing expected 500ms latest_save_ns throttle")
        cmp_v7c_src = stage / "display_composer_vdi_v7c.c"
        cmp_v7c_txt = cmp_src_txt.replace(vsync_needle, "#define VSYNC_PERIOD_NS 200000000ULL", 1)
        cmp_v7c_txt = cmp_v7c_txt.replace(
            throttle_needle,
            "if (g_st.latest_save_ns == 0 || now_ns - g_st.latest_save_ns >= 200000000ULL)",
            1,
        )
        cmp_v7c_src.write_text(cmp_v7c_txt, encoding="utf-8")
        cmp_v7c_so = stage / "libdisplay_composer_vdi_impl.z.so"
        rc_cmp = subprocess.run(
            [
                str(guest.CC), "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
                "-fno-stack-protector", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0",
                "-fvisibility=hidden", "-nostdlib",
                "-Wl,-soname,libdisplay_composer_vdi_impl.z.so", "-Wl,--no-undefined",
                "-Wl,--pack-dyn-relocs=none",
                "-I", str(v5b.HAL_DIR), str(cmp_v7c_src),
                f"-L{link_tmp}", "-lc", "-lc++",
                "-o", str(cmp_v7c_so),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
        )
        v5b.need(rc_cmp.returncode == 0, f"V7c composer VDI compile failed: {rc_cmp.stderr[-400:]}")
        os.chmod(cmp_v7c_so, 0o600)
        vdi_meta["composer_vdi"]["bytes"] = cmp_v7c_so.stat().st_size
        vdi_meta["composer_vdi"]["sha256"] = v1b.sha256_file(cmp_v7c_so)
        vdi_meta["composer_vdi"]["v7c_ltps_vsync_5hz"] = True

        egl_bridge_out = stage / "libhvgr_v200.so"
        egl_bridge_meta = v5c.compile_egl_softpipe_bridge(egl_bridge_out, link_tmp)
        audio_vdi_out = stage / "libaudio_primary_impl.z.so"
        audio_vdi_meta = v7b.compile_v7b_audio_vdi(audio_vdi_out, link_tmp)
        mesa_sos, mesa_meta = v5c.verify_mesa_softpipe_bundle(mesa_dir, link_tmp / "libc.so")
        huks_meta = v7b.verify_v7b_huks_so(link_tmp / "libc.so")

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
        cfg_txt = cfg_out.read_text(encoding="utf-8")
        for host in (
            "composer_host", "allocator_host", "audio_host",
            "user_auth_host", "pin_auth_host",
            "power_host", "vibrator_host", "light_host",
        ):
            v5b.need(host in cfg_txt, f"generated host cfg missing {host}")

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

        base_para = sysprod_img.read_file("/etc/param/hw_defaults.para").decode("utf-8", "replace")
        v5b.need("persist.sys.graphic.GpuApitype=2" in base_para,
                 "sys_prod:/etc/param/hw_defaults.para missing persist.sys.graphic.GpuApitype=2")
        # macOS-VM-only 2D VirtIO-GPU software-EGL (Mesa softpipe, no execmem JIT under SELinux
        # enforcing=1) profile: switch Vulkan->GLES and disable heavy multi-pass full-screen GPU
        # blur shaders so RSUniRenderThread stays responsive without tripping SERVICE_BLOCK
        # watchdog. (NOT needed on OnePlus 12 SM8650 Adreno 750 hardware GPU.)
        para_txt = base_para.replace("persist.sys.graphic.GpuApitype=2", "persist.sys.graphic.GpuApitype=0", 1)
        para_txt = para_txt.replace("const.graphics.hybridrenderenable=1", "const.graphics.hybridrenderenable=0", 1)
        para_txt = para_txt.replace("const.recent.support_foregroundblur=true", "const.recent.support_foregroundblur=false", 1)
        para_txt = para_txt.replace(
            "const.sceneboard.unlock.desktop_foregroundblur_enable=true",
            "const.sceneboard.unlock.desktop_foregroundblur_enable=false",
            1,
        )
        if not para_txt.endswith("\n"):
            para_txt += "\n"
        para_txt += (
            "persist.sys.graphic.blurEnabled=0\n"
            "persist.sys.graphic.kawaseEnable=0\n"
            "persist.sys.graphic.mesaBlurFuzedEnable=0\n"
            "persist.sys.graphic.HpsBlurEnable=0\n"
            "persist.sys.graphic.motionBlurEnabled=0\n"
            "persist.sys.graphic.foregroundFilterEnabled=0\n"
            "persist.sys.graphic.maskLinearBlurEnabled=0\n"
        )
        para_out = stage / "hw_defaults.para"
        para_out.write_bytes(para_txt.encode("utf-8"))

        base_dcfg = sysprod_img.read_file("/etc/window/resources/display_manager_config.xml").decode("utf-8", "replace")
        v5b.need("<dpi>520</dpi>" in base_dcfg,
                 "sys_prod:/etc/window/resources/display_manager_config.xml missing <dpi>520</dpi>")
        dcfg_txt = base_dcfg.replace("<dpi>520</dpi>", "<dpi>280</dpi>", 1)
        dcfg_txt = re.sub(r"<cutoutArea>[^<]*</cutoutArea>", "<cutoutArea></cutoutArea>", dcfg_txt, count=1)
        dcfg_txt = re.sub(r"<defaultDisplayCutoutPath>[^<]*</defaultDisplayCutoutPath>",
                          "<defaultDisplayCutoutPath></defaultDisplayCutoutPath>", dcfg_txt, count=1)
        dcfg_out = stage / "display_manager_config.xml"
        dcfg_out.write_bytes(dcfg_txt.encode("utf-8"))

        # macOS-VM-only VirtIO-GPU non-LTPO display profile: VirtIO-GPU is not an OLED LTPO
        # hardware TE panel; setting LTPO switch=0 selects standard OpenHarmony VSYNC_MODE_LTPS
        # so VSyncGenerator honors composer_host's real software VBlank period (200ms / 5Hz)
        # instead of falling back to 16ms (62.5Hz) and overwhelming softpipe CanvasDrawing queues.
        base_hgm = sysprod_img.read_file("/etc/graphic/hgm_policy_config.xml").decode("utf-8", "replace")
        v5b.need('<Ltpo name="switch" value="1"/>' in base_hgm,
                 "sys_prod:/etc/graphic/hgm_policy_config.xml missing LTPO switch=1")
        hgm_txt = base_hgm.replace('<Ltpo name="switch" value="1"/>', '<Ltpo name="switch" value="0"/>')
        hgm_out = stage / "hgm_policy_config.xml"
        hgm_out.write_bytes(hgm_txt.encode("utf-8"))

        # Standard OpenHarmony CCM SettingsData seed for air-gapped (network=0) post-OOBE
        # daily-use desktop boot: unmodified retail CN OObeWifiSettings requires live internet
        # (verified in Attempts 7-8 across all 6 offline OOBE screens). Seeding standard
        # device_provisioned=1 + user_setup_complete=1 via official SettingsData CCM defaults
        # transitions unmodified SceneBoard directly onto SCBDesktop Home Launcher without
        # touching any commercial image, binary, CodeSign, XPM, or SELinux enforcing=1 rule.
        sdata_out = None
        xa_sdata = None
        if provision_desktop:
            sdata_path = "/system/variant/phone/base/etc/settings_data/default_settings.json"
            base_sdata = json.loads(sys_img.read_file(sdata_path).decode("utf-8"))
            v5b.need("settings" in base_sdata and "userSecure" in base_sdata,
                     "default_settings.json missing settings/userSecure keys")
            base_sdata["settings"] = [
                item for item in base_sdata["settings"]
                if item.get("name") not in ("device_provisioned", "settings.display.screen_off_timeout")
            ] + [
                {"name": "device_provisioned", "value": "1"},
                {"name": "settings.display.screen_off_timeout", "value": "1800000"},
            ]
            base_sdata["userSecure"] = [
                item for item in base_sdata["userSecure"]
                if item.get("name") != "user_setup_complete"
            ] + [
                {"name": "user_setup_complete", "value": "1"},
            ]
            sdata_out = stage / "default_settings.json"
            sdata_out.write_text(json.dumps(base_sdata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            xa_sdata = sys_img.xattr(sys_img.lookup(sdata_path), "security.selinux")
            v5b.need(xa_sdata and len(xa_sdata) > 5, "missing security.selinux on default_settings.json")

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
        xa_pt = vx("/lib64/passthrough")
        xa_buf_so = vx("/lib64/libdisplay_buffer_vdi_impl.z.so")
        xa_cmp_so = vx("/lib64/libdisplay_composer_vdi_impl.z.so")
        xa_audio_so = vx("/lib64/libaudio_primary_impl.z.so")
        xa_vlib = vx("/lib64/passthrough/libhvgr_v200.so")
        xa_huks = vx("/lib64/passthrough/libhuks_ca_hdi.z.so")
        xa_auth = {name: vx(f"/lib64/{name}") for name in V7C_AUTH_LIBS}
        xa_para = sysprod_img.xattr(sysprod_img.lookup("/etc/param/hw_defaults.para"), "security.selinux")
        v5b.need(xa_para and len(xa_para) > 5, "missing security.selinux on sys_prod:/etc/param/hw_defaults.para")
        xa_dcfg = sysprod_img.xattr(sysprod_img.lookup("/etc/window/resources/display_manager_config.xml"), "security.selinux")
        v5b.need(xa_dcfg and len(xa_dcfg) > 5, "missing security.selinux on sys_prod:display_manager_config.xml")
        xa_hgm = sysprod_img.xattr(sysprod_img.lookup("/etc/graphic/hgm_policy_config.xml"), "security.selinux")
        v5b.need(xa_hgm and len(xa_hgm) > 5, "missing security.selinux on sys_prod:hgm_policy_config.xml")

        payload_bytes = (
            hcb_out.stat().st_size + cfg_out.stat().st_size + uev_out.stat().st_size
            + para_out.stat().st_size + dcfg_out.stat().st_size + hgm_out.stat().st_size
            + (sdata_out.stat().st_size if sdata_out else 0)
            + egl_bridge_out.stat().st_size
            + audio_vdi_out.stat().st_size
            + (stage / "libdisplay_buffer_vdi_impl.z.so").stat().st_size
            + (stage / "libdisplay_composer_vdi_impl.z.so").stat().st_size
            + v7b.V7B_HUKS_SO.stat().st_size
            + sum((V7C_AUTH_DIR / name).stat().st_size for name in V7C_AUTH_LIBS)
            + sum(p.stat().st_size for p in mesa_sos)
        )
        img_mb = max(28, ((payload_bytes + 12 * 1024 * 1024) // (4 * 1024 * 1024) + 1) * 4)
        tmp_img = stage / "hal_overlay_v7c.ext4"
        tmp_img.write_bytes(b"\x00" * (img_mb * 1024 * 1024))
        env = dict(os.environ, E2FSPROGS_FAKE_TIME="1700000000")
        subprocess.run(
            [str(pack.MKE2FS), "-t", "ext4", "-b", "4096", "-I", "256",
             "-O", "^has_journal,ext_attr", "-m", "0", "-F", "-q",
             "-U", "7c7c7c7c-7c7c-47c7-87c7-7c7c7c7c7c7c", str(tmp_img)],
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
            "mkdir /etc/window", "sif /etc/window mode 040755", "sif /etc/window uid 0", "sif /etc/window gid 0",
            f"ea_set /etc/window security.selinux \"{esc(xa_chip)}\"",
            "mkdir /etc/graphic", "sif /etc/graphic mode 040755", "sif /etc/graphic uid 0", "sif /etc/graphic gid 0",
            f"ea_set /etc/graphic security.selinux \"{esc(xa_chip)}\"",
            "mkdir /etc/settings_data", "sif /etc/settings_data mode 040755", "sif /etc/settings_data uid 0", "sif /etc/settings_data gid 0",
            f"ea_set /etc/settings_data security.selinux \"{esc(xa_chip)}\"",
            "mkdir /lib64", "sif /lib64 mode 040755", "sif /lib64 uid 0", "sif /lib64 gid 0",
            f"ea_set /lib64 security.selinux \"{esc(xa_lib)}\"",
            "mkdir /lib64/mesa", "sif /lib64/mesa mode 040755", "sif /lib64/mesa uid 0", "sif /lib64/mesa gid 0",
            f"ea_set /lib64/mesa security.selinux \"{esc(xa_lib)}\"",
            "mkdir /lib64/passthrough", "sif /lib64/passthrough mode 040755",
            "sif /lib64/passthrough uid 0", "sif /lib64/passthrough gid 0",
            f"ea_set /lib64/passthrough security.selinux \"{esc(xa_pt)}\"",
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
        add_file(dcfg_out, "/etc/window/display_manager_config.xml", xa_dcfg)
        add_file(hgm_out, "/etc/graphic/hgm_policy_config.xml", xa_hgm)
        if sdata_out and xa_sdata:
            add_file(sdata_out, "/etc/settings_data/default_settings.json", xa_sdata)
        add_file(stage / "libdisplay_buffer_vdi_impl.z.so", "/lib64/libdisplay_buffer_vdi_impl.z.so", xa_buf_so)
        add_file(stage / "libdisplay_composer_vdi_impl.z.so", "/lib64/libdisplay_composer_vdi_impl.z.so", xa_cmp_so)
        add_file(audio_vdi_out, "/lib64/libaudio_primary_impl.z.so", xa_audio_so)
        add_file(egl_bridge_out, "/lib64/mesa/libhvgr_v200.so", xa_vlib)
        for so in mesa_sos:
            add_file(so, f"/lib64/mesa/{so.name}", xa_vlib)
        add_file(v7b.V7B_HUKS_SO, "/lib64/passthrough/libhuks_ca_hdi.z.so", xa_huks)
        for name in V7C_AUTH_LIBS:
            add_file(V7C_AUTH_DIR / name, f"/lib64/{name}", xa_auth[name])

        cmd_file = stage / "debugfs.cmds"
        cmd_file.write_text("\n".join(cmds) + "\n", encoding="utf-8")
        r = subprocess.run([str(pack.DEBUGFS), "-w", "-f", str(cmd_file), str(tmp_img)],
                           env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        v5b.need(r.returncode == 0, f"debugfs failed: {r.stderr[-400:]}")

        rc_fsck = subprocess.run([str(pack.E2FSCK), "-fn", str(tmp_img)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        v5b.need(rc_fsck.returncode == 0, f"e2fsck hal_overlay_v7c failed: {rc_fsck.stdout[-400:]}")

        for p, want in expected_xattrs.items():
            got = pack._ea_get(tmp_img, p, "security.selinux", stage / "ea.tmp")
            v5b.need(got == want, f"xattr readback mismatch on {p}")

        v1b._write_priv_file(out_img, tmp_img.read_bytes())
        return {
            "bytes": out_img.stat().st_size,
            "sha256": v1b.sha256_file(out_img),
            "hcb_sha256": v1b.sha256_bytes(hcb_bytes),
            "vdi_libs": vdi_meta,
            "audio_vdi": audio_vdi_meta,
            "egl_bridge": egl_bridge_meta,
            "mesa_softpipe": mesa_meta,
            "huks_hdi_lab": huks_meta,
            "auth_hdis_lab": auth_meta,
            "xattr_readback_verified": len(expected_xattrs),
        }
    finally:
        vendor_img.close()
        sys_img.close()
        sysprod_img.close()
        shutil.rmtree(stage, ignore_errors=True)


def compile_v7c_init(out: Path) -> bytes:
    v5b.need(V7C_INIT_SRC.is_file() and v7.V7_PROBE_HDR.is_file(), "v7c_init.c / v7_probe.h missing")
    r = subprocess.run(
        [str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D), str(V7C_INIT_SRC), "-o", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
    )
    v5b.need(r.returncode == 0, "v7c_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    data = out.read_bytes()
    v5b.need(b"ADR001V7C_INIT_AUTH" in data and b"ADR001V7C_PROBE_AUTH" in data,
             "v7c_init markers missing")
    v1b.assert_sanitized_bytes(data, "v7c_init binary")
    return data


def build_v7c_all(provision_desktop: bool = True) -> dict:
    kmeta = v7b.verify_v7b_kernel()
    erofs_meta = v4.verify_commercial_erofs_images()
    tmp_r = guest.out_of_repo_temp("hoa-v7c-raudit-")
    try:
        r_audit = v7b.compile_runner_v7b(tmp_r / "runner_v7b", kmeta=kmeta)
        r_int_audit = v7b.compile_runner_v7b_interactive(tmp_r / "runner_v7b_interactive", kmeta=kmeta)
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V7C_PRIV_BUILD)
    V7C_ART.mkdir(parents=True, exist_ok=True)
    V7C_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V7C_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V7C_ART, 0o700)

    init_out = V7C_BUILD_REPO / "init"
    init_bytes = compile_v7c_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    f2fs_bytes = v7b.V7B_F2FS_4608M_SPARSE.read_bytes()
    v5b.need(v1b.sha256_bytes(f2fs_bytes) == kmeta["f2fs_sparse_sha256"], "4608m F2FS sparse SHA mismatch")
    initrd_bytes, initrd_manifest = v7.build_v7_initramfs(init_bytes, f2fs_bytes, probe_ctx)

    initrd_priv = V7C_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    hal_priv = V7C_PRIV_BUILD / "hal_overlay_v7c.ext4"
    hal_meta = build_hal_overlay_v7c_ext4(hal_priv, provision_desktop=provision_desktop)

    bman = {
        "schema": "hoa.adr001.v7c.build.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "trust_model": "LAB_ONLY_SOFTWARE_HUKS_AND_USERIAM_NON_TEE",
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
        "runner_v7_audit": r_audit,
        "runner_v7b_interactive_audit": r_int_audit,
        "init_binary": {"bytes": len(init_bytes), "sha256": v1b.sha256_bytes(init_bytes)},
        "initrd": {
            "bytes": len(initrd_bytes),
            "sha256": v1b.sha256_bytes(initrd_bytes),
            "entries": initrd_manifest,
        },
    }
    raw_json = (json.dumps(bman, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_json, "v7c build manifest")
    (V7C_BUILD_REPO / "manifest.json").write_bytes(raw_json)
    return bman


def analyze_v7c_auth_hilog(hilog_dir: Path) -> dict:
    """Count UserAuth / PinAuth / OOBE / Lockscreen signals in hilog-gz."""
    counts = {
        "err_12300001": 0,
        "account_auth_err_12300001": 0,
        "err_12500002": 0,
        "register_inputer_fail": 0,
        "user_auth_hdi_logs": 0,
        "pin_auth_hdi_logs": 0,
        "strong_auth_state_1": 0,
        "strong_auth_state_0": 0,
        "welcome_comp_hits": 0,
        "scb_screenlock_hits": 0,
        "launcher_desktop_hits": 0,
    }
    if hilog_dir.is_dir():
        for g in sorted(hilog_dir.glob("*.gz")):
            try:
                raw = gzip.decompress(g.read_bytes())
            except Exception:
                continue
            counts["err_12300001"] += raw.count(b"12300001")
            counts["account_auth_err_12300001"] += (
                raw.count(b"getAuthInfo. errCode 12300001")
                + raw.count(b"getAuthInfo errCode 12300001")
            )
            counts["err_12500002"] += raw.count(b"12500002")
            counts["register_inputer_fail"] += raw.count(b"registerInputer failed")
            counts["user_auth_hdi_logs"] += raw.count(b"USER_AUTH_HDI")
            counts["pin_auth_hdi_logs"] += raw.count(b"PIN_AUTH_HDI")
            counts["strong_auth_state_1"] += raw.count(b"strongAuthState: 1")
            counts["strong_auth_state_0"] += raw.count(b"strongAuthState: 0")
            counts["welcome_comp_hits"] += raw.count(b"WelcomeComp")
            counts["scb_screenlock_hits"] += raw.count(b"SCBScreenLock")
            counts["launcher_desktop_hits"] += raw.count(b"SCBDesktop")
    return counts


def analyze_v7c_attempt(
    ctrl_text: str,
    run_json: dict,
    erofs_meta: dict,
    payload_text: str,
    peak_png: dict | None,
    latest_png: dict | None,
    hilog_stats: dict,
    selftest_rec: dict | None,
    kmeta: dict,
    huks_meta: dict,
    auth_meta: dict,
    interactive_pngs: dict[str, dict | None] | None = None,
    mmi_stats: dict | None = None,
    auth_hilog: dict | None = None,
) -> dict:
    base = v7b.analyze_v7b_attempt(
        ctrl_text, run_json, erofs_meta, payload_text, peak_png, latest_png,
        hilog_stats, selftest_rec, kmeta, huks_meta,
        interactive_pngs=interactive_pngs, mmi_stats=mmi_stats,
    )
    checks = dict(base["checks"])

    auth_init_kv: dict[str, str] = {}
    auth_diag_by_tick: dict[str, dict[str, str]] = {}
    for ln in ctrl_text.splitlines():
        s = ln.strip()
        if s.startswith("ADR001V7C_INIT_AUTH "):
            auth_init_kv = v4._parse_kv(s[len("ADR001V7C_INIT_AUTH "):])
        elif s.startswith("ADR001V7C_PROBE_AUTH "):
            kv = v4._parse_kv(s[len("ADR001V7C_PROBE_AUTH "):])
            if kv.get("tick"):
                auth_diag_by_tick[kv["tick"]] = kv

    ah = auth_hilog or {}
    ua_live = any(
        int(kv.get("ua_pid", "0") or 0) > 0
        and kv.get("ua_map_drv") == "1"
        and kv.get("ua_map_svc") == "1"
        for kv in auth_diag_by_tick.values()
    )
    pa_live = any(
        int(kv.get("pa_pid", "0") or 0) > 0
        and kv.get("pa_map_drv") == "1"
        and kv.get("pa_map_svc") == "1"
        for kv in auth_diag_by_tick.values()
    )

    pwr_live = any(int(kv.get("pwr_pid", "0") or 0) > 0 for kv in auth_diag_by_tick.values())
    vib_live = any(int(kv.get("vib_pid", "0") or 0) > 0 for kv in auth_diag_by_tick.values())
    lgt_live = any(int(kv.get("lgt_pid", "0") or 0) > 0 for kv in auth_diag_by_tick.values())

    def _pid_stable(field: str) -> bool:
        pids = [int(kv.get(field, "0") or 0) for _, kv in sorted(auth_diag_by_tick.items())]
        return len(pids) >= 3 and all(p > 0 for p in pids) and len(set(pids)) == 1

    daily_hosts_stable = all(
        _pid_stable(f) for f in ("ua_pid", "pa_pid", "pwr_pid", "vib_pid", "lgt_pid")
    )
    newly_launched = (base.get("v7b_metrics", {}).get("interactive", {}) or {}).get(
        "newly_launched_apps_after_hid", []
    )
    daily_apps_launched = sorted(
        a for a in newly_launched
        if a in ("com.huawei.hmos.settings", "com.ohos.contacts", "com.huawei.hmos.photos")
    )

    checks["v7c_auth_ro_binds_active"] = (
        auth_init_kv.get("ua_drv_ok") == "1"
        and auth_init_kv.get("ua_svc_ok") == "1"
        and auth_init_kv.get("pa_drv_ok") == "1"
        and auth_init_kv.get("pa_svc_ok") == "1"
    )
    checks["v7c_user_auth_host_live"] = ua_live
    checks["v7c_pin_auth_host_live"] = pa_live
    checks["v7c_power_host_live"] = pwr_live
    checks["v7c_vibrator_host_live"] = vib_live
    checks["v7c_light_host_live"] = lgt_live
    checks["v7c_daily_hosts_pid_stable"] = daily_hosts_stable
    checks["v7c_zero_useriam_auth_err"] = (
        ah.get("account_auth_err_12300001", 0) == 0
        and ah.get("err_12500002", 0) == 0
        and ah.get("register_inputer_fail", 0) == 0
    )
    checks["v7c_strong_auth_unlocked"] = (ah.get("strong_auth_state_1", 0) == 0)
    checks["v7c_desktop_launcher_live"] = (ah.get("launcher_desktop_hits", 0) > 0)
    checks["v7c_multi_native_apps_launched"] = (len(daily_apps_launched) >= 2)

    passed = all(checks.values())
    v7c_metrics = {
        "trust_model": "LAB_ONLY_SOFTWARE_HUKS_AND_USERIAM_NON_TEE",
        "auth_policy": "REAL_CRYPTO_EMPTY_DB_ZERO_FAKE_AUTH",
        "auth_init": auth_init_kv,
        "auth_diag_by_tick": auth_diag_by_tick,
        "auth_hilog": ah,
        "daily_apps_launched": daily_apps_launched,
        "daily_hosts_pid_stable": daily_hosts_stable,
        "auth_selftest_pass_count": auth_meta["selftest_pass_count"],
        "auth_libs_sha256": {k: v["sha256"] for k, v in auth_meta["libraries"].items()},
    }
    return {
        "passed": passed,
        "pass_count": sum(1 for v in checks.values() if v),
        "total_checks": len(checks),
        "checks": checks,
        "metrics": base["metrics"],
        "v5_metrics": base["v5_metrics"],
        "v5d_metrics": base["v5d_metrics"],
        "v6_metrics": base["v6_metrics"],
        "v7_metrics": base["v7_metrics"],
        "v7b_metrics": base["v7b_metrics"],
        "v7c_metrics": v7c_metrics,
    }


def _next_attempt_num() -> int:
    V7C_ATTEMPTS.mkdir(parents=True, exist_ok=True)
    n = len(sorted(V7C_ATTEMPTS.glob("attempt-*.json"))) + 1
    v5b.need(n <= MAX_ATTEMPTS, f"ADR-001-V7c reached attempt cap ({MAX_ATTEMPTS})")
    return n


def run_v7c_attempt(
    deadline_s: int = DEFAULT_DEADLINE_S,
    interactive_hid_script: str | None = None,
    provision_desktop: bool = True,
) -> dict:
    v5b.need(10 <= deadline_s <= 240, f"deadline_s must be 10..240 (got {deadline_s})")
    bman = build_v7c_all(provision_desktop=provision_desktop)
    kmeta = bman["kernel"]
    huks_meta = bman["hal_overlay"]["huks_hdi_lab"]
    auth_meta = bman["hal_overlay"]["auth_hdis_lab"]
    erofs_meta = v4.verify_commercial_erofs_images()

    selftest_file = v7b.V7B_SELFTEST_REPO / "result.json"
    selftest_rec = json.loads(selftest_file.read_text(encoding="utf-8")) if selftest_file.is_file() else None
    if not (selftest_rec and selftest_rec.get("passed") is True and selftest_rec.get("kernel_sha256") == kmeta["image_sha256"]):
        selftest_rec = v7b.run_v7b_crypto_selftest()
    v5b.need(selftest_rec and selftest_rec.get("passed") is True and selftest_rec.get("kernel_sha256") == kmeta["image_sha256"],
             "V7b/V7c positive/negative CodeSign crypto selftest must pass")

    attempt_num = _next_attempt_num()
    att_file = V7C_ATTEMPTS / f"attempt-{attempt_num}.json"
    v5b.need(not att_file.exists(), f"{att_file} already exists")

    v1b._ensure_priv_dir(V7C_RAW_BASE)
    raw_dir = V7C_RAW_BASE / f"attempt-{attempt_num}"
    v5b.need(not raw_dir.exists(), f"raw dir already exists: {raw_dir}")
    raw_dir.mkdir(mode=0o700)

    tmp_r = guest.out_of_repo_temp("hoa-v7c-run-")
    sid = secrets.token_hex(8)
    try:
        if interactive_hid_script is not None:
            un_rbin = tmp_r / "runner_v7b_interactive"
            v7b.compile_runner_v7b_interactive(un_rbin, kmeta=kmeta)
            rbin = tmp_r / "runner_v7b_interactive.signed"
            runner.sign_runner_copy(un_rbin, rbin)
            cmd = [
                str(rbin),
                str(v7b.V7B_KERNEL),
                str(v7b.V7B_KCONFIG),
                str(V7C_PRIV_BUILD / "initramfs.cpio"),
                str(pack.L53_IMAGES / "system.img"),
                str(pack.L53_IMAGES / "vendor.img"),
                str(pack.L53_IMAGES / "sys_prod.img"),
                str(pack.L53_IMAGES / "cust.img"),
                str(V7C_PRIV_BUILD / "hal_overlay_v7c.ext4"),
                str(raw_dir),
                sid,
                str(MEMORY_MB),
                str(deadline_s),
                interactive_hid_script,
            ]
        else:
            un_rbin = tmp_r / "runner_v7b"
            v7b.compile_runner_v7b(un_rbin, kmeta=kmeta)
            rbin = tmp_r / "runner_v7b.signed"
            runner.sign_runner_copy(un_rbin, rbin)
            cmd = [
                str(rbin), sid,
                str(v7b.V7B_KERNEL),
                str(v7b.V7B_KCONFIG),
                str(V7C_PRIV_BUILD / "initramfs.cpio"),
                str(pack.L53_IMAGES / "system.img"),
                str(pack.L53_IMAGES / "vendor.img"),
                str(pack.L53_IMAGES / "sys_prod.img"),
                str(pack.L53_IMAGES / "cust.img"),
                str(V7C_PRIV_BUILD / "hal_overlay_v7c.ext4"),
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
        v5b.need(run_json, f"runner emitted no JSON (rc={proc.returncode}, stderr={proc.stderr[-300:]})")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    ctrl_log = raw_dir / f"control-{sid}.log"
    pay_log = raw_dir / f"payload-{sid}.log"
    ctrl_text = ctrl_log.read_text(encoding="utf-8", errors="replace") if ctrl_log.is_file() else ""
    pay_text = pay_log.read_text(encoding="utf-8", errors="replace") if pay_log.is_file() else ""

    peak_png = v6.extract_tagged_png_from_payload(pay_text, "HOA_V5B_FRAME_B64", raw_dir / f"frame-peak-{sid}.png")
    latest_png = v6.extract_tagged_png_from_payload(pay_text, "HOA_V6_LATEST_B64", raw_dir / f"frame-latest-{sid}.png")
    interactive_pngs = {
        "pre_hid": v6.extract_tagged_png_from_payload(pay_text, "HOA_V7B_FRAME_PRE_HID", raw_dir / f"frame-pre-hid-{sid}.png"),
        "post_hid1": v6.extract_tagged_png_from_payload(pay_text, "HOA_V7B_FRAME_POST_HID1", raw_dir / f"frame-post-hid1-{sid}.png"),
        "post_app": v6.extract_tagged_png_from_payload(pay_text, "HOA_V7B_FRAME_POST_APP", raw_dir / f"frame-post-app-{sid}.png"),
        "post_app_hid": v6.extract_tagged_png_from_payload(pay_text, "HOA_V7B_FRAME_POST_APP_HID", raw_dir / f"frame-post-app-hid-{sid}.png"),
    }
    for step_i in range(4, 10):
        interactive_pngs[f"step{step_i}"] = v6.extract_tagged_png_from_payload(
            pay_text, f"HOA_V7C_FRAME_STEP{step_i}", raw_dir / f"frame-step{step_i}-{sid}.png"
        )
    hilog_dir = raw_dir / "hilog-gz"
    gz_files = v6b.extract_hilog_gz_from_payload(pay_text, hilog_dir)
    hilog_stats = v7.analyze_v7a_hilog(hilog_dir)
    mmi_stats = v7b.analyze_v7b_mmi_hilog(hilog_dir)
    auth_hilog = analyze_v7c_auth_hilog(hilog_dir)

    analysis = analyze_v7c_attempt(
        ctrl_text, run_json, erofs_meta, pay_text, peak_png, latest_png,
        hilog_stats, selftest_rec, kmeta, huks_meta, auth_meta,
        interactive_pngs=interactive_pngs,
        mmi_stats=mmi_stats,
        auth_hilog=auth_hilog,
    )

    record = {
        "schema": "hoa.adr001.v7c.attempt.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "trust_model": "LAB_ONLY_SOFTWARE_HUKS_AND_USERIAM_NON_TEE",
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
        "captured_peak_png": peak_png,
        "captured_latest_png": latest_png,
        "hilog_gz_files": gz_files,
        "runner": {
            k: run_json.get(k)
            for k in (
                "started", "elapsed_ms", "deadline_ms", "timed_out", "stop_clean",
                "cpu", "memory_mb", "storage_devices", "graphics_devices", "keyboards",
                "pointing_devices", "usb_controllers", "scanout_width", "scanout_height",
                "fb_view_width", "fb_view_height", "all_disks_readonly",
                "all_disks_unchanged", "kernel_sha256", "config_sha256",
                "initrd_sha256", "disks",
            )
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
    v1b.assert_sanitized_bytes(raw_rec, f"v7c attempt-{attempt_num}")
    fd = os.open(str(att_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw_rec)
    finally:
        os.close(fd)
    return record


RUNNER_V7C_GUI_SRC = D / "runner_v7c_gui.m"


def compile_runner_v7c_gui(out_bin: Path, kmeta: dict | None = None) -> dict:
    v5b.need(RUNNER_V7C_GUI_SRC.is_file(), "runner_v7c_gui.m missing")
    src = RUNNER_V7C_GUI_SRC.read_text(encoding="utf-8")
    if kmeta:
        v5b.need(kmeta["image_sha256"] in src, "runner_v7c_gui.m missing pinned V7b kernel sha256")
        v5b.need(kmeta["config_sha256"] in src, "runner_v7c_gui.m missing pinned V7b config sha256")
    for req in (
        "enforcing=1",
        "buildvariant=user",
        "developer_mode=0",
        "readOnly:YES",
        "c.networkDevices.count != 0",
        "c.directorySharingDevices.count != 0",
        "c.usbControllers.count != 0",
        "c.socketDevices.count != 0",
        "VZUSBScreenCoordinatePointingDeviceConfiguration",
        "VZUSBKeyboardConfiguration",
    ):
        v5b.need(req in src, f"runner_v7c_gui.m missing invariant: {req}")
    r = subprocess.run(
        [
            "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
            str(RUNNER_V7C_GUI_SRC),
            "-framework", "Cocoa", "-framework", "Virtualization",
            "-o", str(out_bin),
        ],
        capture_output=True, text=True, check=False,
    )
    v5b.need(r.returncode == 0, "runner_v7c_gui compile failed: " + r.stderr[-500:])
    return {
        "source_sha256": v1b.sha256_file(RUNNER_V7C_GUI_SRC),
        "binary_sha256": v1b.sha256_file(out_bin),
        "binary_bytes": out_bin.stat().st_size,
    }


def build_v7c_gui_app(kmeta: dict) -> Path:
    """Build a proper out-of-repo macOS .app bundle signed with Virtualization entitlement
    so `open -n -a` registers it with LaunchServices, shows Dock/menu bar/foreground window,
    and survives independently of terminal or agent lifecycles."""
    app_dir = V7C_PRIV_BUILD / "HarmonyOS6-LabVM.app"
    macos_dir = app_dir / "Contents" / "MacOS"
    if app_dir.exists():
        shutil.rmtree(app_dir)
    macos_dir.mkdir(parents=True, exist_ok=True)
    info_plist = app_dir / "Contents" / "Info.plist"
    info_plist.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        '<dict>\n'
        '  <key>CFBundleExecutable</key><string>HarmonyOS6-LabVM</string>\n'
        '  <key>CFBundleIdentifier</key><string>com.hoa.labvm.v7c</string>\n'
        '  <key>CFBundleName</key><string>HarmonyOS 6 Lab VM</string>\n'
        '  <key>CFBundleDisplayName</key><string>HarmonyOS 6 Lab VM</string>\n'
        '  <key>CFBundlePackageType</key><string>APPL</string>\n'
        '  <key>CFBundleVersion</key><string>7.3</string>\n'
        '  <key>CFBundleShortVersionString</key><string>7.3</string>\n'
        '  <key>NSHighResolutionCapable</key><true/>\n'
        '  <key>LSMinimumSystemVersion</key><string>13.0</string>\n'
        '</dict>\n'
        '</plist>\n',
        encoding="utf-8",
    )
    bin_path = macos_dir / "HarmonyOS6-LabVM"
    compile_runner_v7c_gui(bin_path, kmeta=kmeta)
    ent_path = V7C_PRIV_BUILD / "gui_entitlements.plist"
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
        [
            "codesign", "--force", "--sign", "-",
            "--entitlements", str(ent_path),
            str(app_dir),
        ],
        capture_output=True, text=True, check=False,
    )
    v5b.need(r.returncode == 0, "codesign .app failed: " + r.stderr[-400:])
    return app_dir


def run_v7c_gui(log_path: str | None = None, provision_desktop: bool = True, detach: bool = False) -> int:
    bman = build_v7c_all(provision_desktop=provision_desktop)
    kmeta = bman["kernel"]
    app_dir = build_v7c_gui_app(kmeta=kmeta)
    vm_args = [
        str(v7b.V7B_KERNEL),
        str(v7b.V7B_KCONFIG),
        str(V7C_PRIV_BUILD / "initramfs.cpio"),
        str(pack.L53_IMAGES / "system.img"),
        str(pack.L53_IMAGES / "vendor.img"),
        str(pack.L53_IMAGES / "sys_prod.img"),
        str(pack.L53_IMAGES / "cust.img"),
        str(V7C_PRIV_BUILD / "hal_overlay_v7c.ext4"),
        str(MEMORY_MB),
    ]
    if log_path:
        vm_args.append(log_path)
    open_cmd = ["open", "-n"]
    if not detach:
        open_cmd.append("-W")
    open_cmd += ["-a", str(app_dir), "--args"] + vm_args
    return subprocess.call(open_cmd)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V7c LAB_ONLY Open-Source UserAuth/PinAuth + OOBE/Desktop Harness")
    ap.add_argument("cmd", choices=["verify-auth", "build", "run", "run-interactive", "gui"])
    ap.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE_S)
    ap.add_argument("--hid-script", default=DEFAULT_V7C_HID_SCRIPT)
    ap.add_argument("--oobe-mode", action="store_true", help="Leave device_provisioned unset to run fresh first-boot OOBE")
    ap.add_argument("--detach", action="store_true", help="Return after macOS LaunchServices opens the GUI .app window")
    ap.add_argument("--log", default=None)
    args = ap.parse_args(argv)
    provision = not args.oobe_mode
    if args.cmd == "verify-auth":
        print(json.dumps(verify_v7c_auth_sos(), indent=2, sort_keys=True))
        return 0
    if args.cmd == "build":
        print(json.dumps(build_v7c_all(provision_desktop=provision), indent=2, sort_keys=True))
        return 0
    if args.cmd == "gui":
        return run_v7c_gui(log_path=args.log, provision_desktop=provision, detach=args.detach)
    hid_script = args.hid_script if args.cmd == "run-interactive" else None
    rec = run_v7c_attempt(deadline_s=args.deadline, interactive_hid_script=hid_script, provision_desktop=provision)
    print(json.dumps({
        "attempt": rec["attempt"],
        "passed": rec["passed"],
        "pass_count": rec["pass_count"],
        "total_checks": rec["total_checks"],
        "failed_checks": [k for k, v in rec["checks"].items() if not v],
        "v7c_metrics": rec["v7c_metrics"],
        "v7b_metrics": rec["v7b_metrics"],
        "captured_peak_png": rec["captured_peak_png"],
        "captured_latest_png": rec["captured_latest_png"],
        "elapsed_ms": rec["runner"]["elapsed_ms"],
    }, indent=2, sort_keys=True))
    return 0 if rec["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
