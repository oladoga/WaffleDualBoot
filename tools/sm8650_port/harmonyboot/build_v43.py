"""Offline, standalone builder for HarmonyBoot v43 (Persistent Android 16 + HarmonyOS 7.0.0.111 Dual-OS).

Strictly independent from build_v40.py / build_v41.py / build_v42.py:
  - Never modifies any v39 / v40 / v41 / v42 sealed artifacts or images.
  - Exact same pinned raw 6.1.157 kernel bytes (`17f60ee4...`), strict SELinux Enforcing
    on BOTH Android 16 and HarmonyOS 7 (zero `enforcing=0` / `selinux=0`).
  - Mounts persistent 80 GiB native 4 KiB F2FS `PARTNAME=hmos_data` (`sda15`) RW with
    `usrquota,grpquota,prjquota`, attaches 4 RO loop devices (`/dev/loop10..13`) to
    `/mnt/hmos_data/hmos7_ro/{system,vendor,sys_prod,cust}.img`, locks `hmos7_ro`
    (`0700 root:root` + `FS_IMMUTABLE_FL` + `u:object_r:system_file:s0`), and executes
    `mount --move /mnt/hmos_data /root/data` so HarmonyOS 7 gets ~73.3 GiB persistent
    `/data` with full native `quotactl` support (Settings -> Storage & About Phone).
  - Includes all proven HarmonyOS 7 (API 26 / `OpenHarmony-7.0.0.111`) SM8650 adapters:
      * Linux 6.1 EROFS cross-block inline symlink recovery (`/root/{lib,bin,etc,...}`)
        and `ld-musl-namespace-aarch64.ini` search-order fix.
      * `libhuks_ca_hdi_7.z.so` (HUKS 1.2 Encapsulate/Decapsulate + UID 3510 RKC guard)
        + `passthrough/indirect` recursive bind overlay (`--rbind`).
      * Pure-software Apache-2.0 `UserAuth V4.1` HDI (`libuser_auth_driver.z.so` +
        `libuser_auth_interface_service_4.1.z.so`).
      * `libaudio_primary_impl_7.z.so` (Audio HDI 6.1 `SetVolumeWithRamp` +8 shift
        forwarding adapter onto SM8650 `audio.primary.pineapple`).
      * `v43_hmos7_sm8650.cil` (Enforcing rules for `vibrator_host` -> `dev_input_file`,
        `audio_host` -> `system_usr_file`/`data_file`, `dlp_hide_service_sa`).
      * Native HarmonyOS 7 `sys_prod/etc/param/hw_defaults.para` (`7.0.0.111(SP10)` +
        `a2dp_offload=false`) bound onto BOTH `sys_prod` and `chip_prod`.
  - Produces strictly separated `prod` (192 MiB AVB 2.0 `SHA256_RSA4096` flashable
    `boot_b` with ZERO `hoa_debugd`, ZERO `ram_data`, ZERO observer `.ko`) and `diag`
    (RAM-only USB serial verification) image families.

Usage:
  python3 -B tools/sm8650_port/harmonyboot/build_v43.py --build
  python3 -B tools/sm8650_port/harmonyboot/build_v43.py --verify
"""
from pathlib import Path
import json
import os
import struct
import subprocess
import sys

HB_DIR = Path(__file__).resolve().parent
DUALBOOT_DIR = HB_DIR.parent / 'dualboot'
HMOS7_DIR = HB_DIR.parent / 'hmos7'
sys.path.insert(0, str(DUALBOOT_DIR))
sys.path.insert(0, str(HB_DIR))
import build_v40 as b40
import build_v41 as b41
import build_v42 as b42

ROOT = b40.ROOT
OUT_DIR = ROOT / 'artifacts/adr002-v43-hmos7'
PRIVATE = b40.STORE / 'selector-v43-hmos7'
HMOS7_LAB = b40.STORE / 'hmos7-lab'
FIRMWARE_ROOT = Path(os.environ.get('HOA_FIRMWARE_DIR', Path.home() / 'harmony-firmware'))
TEEC_STRICT_SO = FIRMWARE_ROOT / 'hoa-adr001-v11-huks/libteec_vendor_strict.so'
HMOS7_CHIP_PROD_IMG = FIRMWARE_ROOT / 'mate60pro-7.0.0.111-sp10/images/chip_prod.img'
GRS_ROUTE_JSON = HMOS7_LAB / 'grs_app_global_route_config.json'

BASE_CMD = b42.BASE_CMD
# Pass native SM8650 kernel DSMM `buildvariant=user developer_mode=1` so
# `get_developer_mode_state()` returns true and `/proc/dsmm/developer` emits
# `const.security.developermode.state=true` BEFORE OHOS init loads `ohos_const`
# (otherwise `hdcd` exits with "non developer mode, hdcd does not start" and UDC stays unbound).
# v43r28: Pass a deterministic synthetic `sn=<HMOS_FIXED_SN>` directly on the kernel
# cmdline (override locally via `HOA_HMOS_SN` without modifying tracked files; default
# is a 16-char synthetic placeholder, never a real OEM serial). Disassembly of HMOS 7
# `/system/bin/init` proves:
#   1) `MountBasicFs()` (0x4b6fc) mounts a fresh `proc` (`gid=3009,hidepid=2`) onto
#      `/proc` BEFORE `LoadParamFromCmdLine()` (0x8a43c), burying any pre-exec bind
#      mount on `/root/proc/cmdline`;
#   2) `LoadParamFromCmdLine()` matches both `ohos.boot.sn` and bare `sn` (`0xbcb48`
#      -> `0x8b570`, writing `ohos.boot.sn` and locking `ctx.sn_already_set=1` at
#      `0x8a7ec` so ABL's later `oplusboot.serialno=` is ignored);
#   3) Using bare `sn=` (19 B) instead of `ohos.boot.sn=` (29 B) keeps `prod_menu`
#      cmdline at 216 B (< 220 B), avoiding Linux ARM64 `COMMAND_LINE_SIZE=2048`
#      truncation of ABL's trailing `rootwait ro init=/init` (which at 226 B sliced
#      `init=/init` into `init=/i` and tripped `hb_v42_select` conflict guard).
# `libudidmodule.z.so` automatically derives `const.product.devUdid` and
# `init.waffle.usb.cfg` writes `${ohos.boot.sn}` to USB gadget `serialnumber`.
# `prod_android` (`BASE_CMD`) stays untouched, and Android 16 ignores `sn=`.
DEFAULT_HMOS_SYNTHETIC_SN = 'HOASM8650V430001'
HMOS_FIXED_SN = os.environ.get('HOA_HMOS_SN', DEFAULT_HMOS_SYNTHETIC_SN).strip() or DEFAULT_HMOS_SYNTHETIC_SN
HMOS_HW_ARGS = b42.HMOS_HW_ARGS + f' buildvariant=user developer_mode=1 sn={HMOS_FIXED_SN}'

PROD_ARGS = {
    'prod_android': BASE_CMD,
    'prod_menu': BASE_CMD + ' hoa.next=hb-v42' + HMOS_HW_ARGS,
}
DIAG_ARGS = {
    'diag_hmos': BASE_CMD + ' hoa.next=hb-v42 hoa.oneshot=harmony' + HMOS_HW_ARGS,
}
NAMES = {
    'prod_android': 'boot_hb_v43_prod_android.img',
    'prod_menu': 'boot_hb_v43_prod_menu.img',
    'diag_hmos': 'boot_hb_v43_diag_hmos.img',
}
FLASH_MENU_NAME = 'boot_hb_v43_prod_menu_flash.img'
V43_CIL = DUALBOOT_DIR / 'v43_hmos7_sm8650.cil'
HUKS7_SRC = HMOS7_DIR / 'huks_ca_hdi_7.c'
HUKS7_MAP = HMOS7_DIR / 'huks12.map'
AUDIO7_SRC = HMOS7_DIR / 'audio_primary_vdi_7.c'
AUDIO_BASE_VDI_SRC = ROOT / 'tools/vm_lab/hal_v7b/audio_primary_vdi.c'
AUDIO_PATCHER_PY = HB_DIR.parent / 'hmos6_waffle/patch_hmos6_hybris_display.py'
LOOP7_SRC = HMOS7_DIR / 'hmos7_loop.c'
GNSS_BRIDGE_SRC = HMOS7_DIR / 'hoa_gnss_bridge.c'
GNSS_PROTO_HDR = HMOS7_DIR / 'gnss_bridge_proto.h'
BT_BRIDGE_SRC = HMOS7_DIR / 'hoa_bt_bridge.c'
BT_PROTO_HDR = HMOS7_DIR / 'bt_bridge_proto.h'
CAMERA_BRIDGE_SRC = HMOS7_DIR / 'hoa_camera_bridge.c'
CAMERA_PROTO_HDR = HMOS7_DIR / 'camera_bridge_proto.h'
RIL_BRIDGE_SRC = HMOS7_DIR / 'hoa_ril_bridge.c'
RIL_PROTO_HDR = HMOS7_DIR / 'ril_bridge_proto.h'
BMS_OPLUS_SRC = HMOS7_DIR / 'bms_oplus_chg.c'
OPLUS_CHG_HDR = HMOS7_DIR / 'oplus_chg_telemetry.h'
USB_CFG_SRC = HMOS7_DIR / 'init.waffle.usb.cfg'
THERMAL_GEN_SRC = HMOS7_DIR / 'gen_sm8650_thermal_xml.sh'
DISPLAY_CFG_GEN_SRC = HMOS7_DIR / 'gen_sm8650_display_cfg.sh'
AUDIO_CFG_GEN_SRC = HMOS7_DIR / 'gen_sm8650_audio_cfg.sh'
CAMERA_CFG_GEN_SRC = HMOS7_DIR / 'gen_sm8650_camera_cfg.sh'
BG_FIXES_GEN_SRC = HMOS7_DIR / 'gen_sm8650_bg_fixes.sh'
SYS_PARA_GEN_SRC = HMOS7_DIR / 'gen_sm8650_sys_para.sh'
PERF_TUNE_SRC = HMOS7_DIR / 'tune_sm8650_perf.sh'
RT_TUNE_SRC = HMOS7_DIR / 'hoa_rt_tune.c'
REBOOT_OS_SRC = HMOS7_DIR / 'hoa_reboot_os.sh'
CHIPSET_VSYNC_SRC = HMOS7_DIR / 'chipset_vsync_stub.c'
BUF_VDI7_SRC = HMOS7_DIR / 'hmos7_buffer_vdi_hybris.c'
VULKAN_ICD_SRC = HB_DIR.parent / 'hmos6_waffle/hmos6_vulkan_adreno.c'
HDF_V43_HCS = HMOS7_DIR / 'hdf_default_v43.hcs'
HDF_V43_HCB = HMOS7_LAB / 'hdf_default_v43.hcb'


def v43_menu_run_script() -> bytes:
    """v43r12 HarmonyBoot menu runner: extends v42 OLED menu with strictly single-use
    consume-before-boot `hb_switch` token reader on `PARTNAME=hmos_data` (`sda15`).
    NEVER touches `misc`, `boot_b`, GPT, or Android `userdata`; unlinks + syncs token
    and unmounts `hmos_data` BEFORE launching HarmonyBoot UI or target OS."""
    base = b42.v42_menu_run_script('prod').decode()
    anchor = 'pmsg "stage=super up=$(up_s) dev=${super_dev:-none}"\n'
    oneshot_block = (
        anchor
        + '\n'
        '# v43r12: Strictly single-use (consume-before-boot) dual-OS one-shot token on hmos_data.\n'
        'find_hmos_data() {\n'
        '    for cand in /dev/block/bootdevice/by-name/hmos_data /dev/block/by-name/hmos_data; do\n'
        '        [ -b "$cand" ] && echo "$cand" && return 0\n'
        '    done\n'
        '    for ue in /sys/block/sd*/sd*/uevent; do\n'
        '        [ -f "$ue" ] || continue\n'
        '        if grep -q \'^PARTNAME=hmos_data$\' "$ue" 2>/dev/null; then\n'
        '            devn="$(sed -n \'s/^DEVNAME=//p\' "$ue" | head -n 1)"\n'
        '            [ -b "/dev/$devn" ] && echo "/dev/$devn" && return 0\n'
        '        fi\n'
        '    done\n'
        '    return 1\n'
        '}\n'
        'if [ -z "$HB_ONESHOT" ] && [ -x /bin/hb_switch ]; then\n'
        '    hd_dev="$(find_hmos_data)" || hd_dev=""\n'
        '    if [ -n "$hd_dev" ]; then\n'
        '        mkdir -p /tmp/.hb42/hmos_data 2>/dev/null || true\n'
        '        if mount -t f2fs -o rw,nosuid,nodev "$hd_dev" /tmp/.hb42/hmos_data 2>/dev/null; then\n'
        '            os_req="$(/bin/hb_switch --consume --root /tmp/.hb42/hmos_data 2>/dev/null | tr -d \' \\r\\n\')"\n'
        '            sync\n'
        '            umount /tmp/.hb42/hmos_data 2>/dev/null || umount -l /tmp/.hb42/hmos_data 2>/dev/null || true\n'
        '            rmdir /tmp/.hb42/hmos_data 2>/dev/null || true\n'
        '            pmsg "stage=oneshot_consume up=$(up_s) dev=${hd_dev} req=${os_req:-none}"\n'
        '            if [ "$os_req" = "harmony" ] || [ "$os_req" = "android" ]; then\n'
        '                HB_ONESHOT="$os_req"\n'
        '            fi\n'
        '        fi\n'
        '    fi\n'
        'fi\n'
    )
    out = _rep1(base, anchor, oneshot_block, 'v43_menu_run oneshot consume')
    subprocess.run(['sh', '-n'], input=out.encode(), check=True)
    return out.encode()


def _rep1(text: str, old: str, new: str, label: str) -> str:
    cnt = text.count(old)
    b40.check(cnt == 1, f'v43 anchor {label!r}: expected 1 match, got {cnt}')
    return text.replace(old, new, 1)


def compile_huks12_shim(out: Path) -> bytes:
    cc = b40.NDK / 'aarch64-linux-android34-clang'
    if not cc.exists():
        cc = next(b40.NDK.glob('aarch64-linux-android*-clang'))
    strip = b40.NDK / 'llvm-strip'
    readelf = b40.NDK / 'llvm-readelf'
    libc = b42.L53_LIB64 / 'libc.so'
    b40.check(HUKS7_SRC.is_file() and HUKS7_MAP.is_file() and libc.is_file(), 'missing HUKS 1.2 build inputs')
    subprocess.run([
        str(cc), '-std=c11', '-O2', '-fPIC', '-fvisibility=hidden',
        '-fno-stack-protector', '-mno-outline-atomics',
        '-Wall', '-Wextra', '-Werror', '-shared', '-nostdlib',
        '-Wl,-z,now', '-Wl,--no-undefined', '-Wl,--pack-dyn-relocs=none',
        '-Wl,--hash-style=both', '-Wl,-z,max-page-size=4096',
        '-Wl,--enable-new-dtags',
        '-Wl,-rpath,/vendor/lib64/passthrough/indirect:/chip_prod/lib64/passthrough:/system/lib64',
        '-Wl,-soname,libhuks_ca_hdi.z.so',
        f'-Wl,--version-script={HUKS7_MAP}',
        str(HUKS7_SRC), str(libc), '-o', str(out),
    ], check=True)
    subprocess.run([str(strip), '--strip-unneeded', str(out)], check=True)
    blob = out.read_bytes()
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[16] == 3 and blob[18] == 183, 'bad huks7 elf')
    b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/tmp/')), 'path leak in huks7')
    dyn = subprocess.check_output([str(readelf), '-d', '-W', str(out)], text=True)
    b40.check('RELR' not in dyn and 'VERNEED' not in dyn, f'bad huks7 tags:\n{dyn}')
    b40.check('Library soname: [libhuks_ca_hdi.z.so]' in dyn, 'bad huks7 soname')
    syms = subprocess.check_output([str(readelf), '--dyn-syms', '-W', str(out)], text=True)
    exported = {
        ln.split()[7] for ln in syms.splitlines()
        if len(ln.split()) >= 8 and ln.split()[0].endswith(':') and ln.split()[6] != 'UND'
        and ln.split()[4] in ('GLOBAL', 'WEAK')
    }
    for req in ('HuksHdiModuleInit@@1.0', 'HuksHdiEncapsulate@@1.0', 'HuksHdiDecapsulate@@1.0'):
        b40.check(req in exported, f'missing huks7 export: {req}')
    return blob


def compile_audio7_shim(out: Path) -> bytes:
    cc = b40.NDK / 'aarch64-linux-android34-clang'
    if not cc.exists():
        cc = next(b40.NDK.glob('aarch64-linux-android*-clang'))
    strip = b40.NDK / 'llvm-strip'
    readelf = b40.NDK / 'llvm-readelf'
    libc = b42.L53_LIB64 / 'libc.so'
    b40.check(AUDIO7_SRC.is_file() and libc.is_file(), 'missing audio7 build inputs')
    subprocess.run([
        str(cc), '-std=c11', '-O2', '-fPIC', '-fvisibility=hidden',
        '-fno-stack-protector', '-mno-outline-atomics',
        '-Wall', '-Wextra', '-Werror', '-shared', '-nostdlib',
        '-Wl,-z,now', '-Wl,--no-undefined', '-Wl,--pack-dyn-relocs=none',
        '-Wl,--hash-style=both', '-Wl,-z,max-page-size=4096',
        '-Wl,--enable-new-dtags',
        '-Wl,-rpath,/chip_prod/lib64:/vendor/lib64:/system/lib64',
        '-Wl,-soname,libaudio_primary_impl.z.so',
        str(AUDIO7_SRC), str(libc), '-o', str(out),
    ], check=True)
    subprocess.run([str(strip), '--strip-unneeded', str(out)], check=True)
    blob = out.read_bytes()
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[16] == 3 and blob[18] == 183, 'bad audio7 elf')
    b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/tmp/')), 'path leak in audio7')
    dyn = subprocess.check_output([str(readelf), '-d', '-W', str(out)], text=True)
    b40.check('RELR' not in dyn and 'VERNEED' not in dyn, f'bad audio7 tags:\n{dyn}')
    b40.check('Library soname: [libaudio_primary_impl.z.so]' in dyn, 'bad audio7 soname')
    b40.check('Shared library: [libc.so]' in dyn, 'missing libc.so in audio7')
    syms = subprocess.check_output([str(readelf), '--dyn-syms', '-W', str(out)], text=True)
    exported = {
        ln.split()[7] for ln in syms.splitlines()
        if len(ln.split()) >= 8 and ln.split()[0].endswith(':') and ln.split()[6] != 'UND'
        and ln.split()[4] in ('GLOBAL', 'WEAK')
    }
    for req in ('AudioManagerCreateIfInstance', 'AudioManagerDestroyIfInstance'):
        b40.check(req in exported, f'missing audio7 export: {req}')
    return blob


def generate_audio_base_v43_source() -> str:
    """Generate SM8650 HMOS 7 base Audio VDI source from open-source audio_primary_vdi.c."""
    sys.path.insert(0, str(HB_DIR.parent / 'hmos6_waffle'))
    import patch_hmos6_hybris_display as ph
    b40.check(AUDIO_BASE_VDI_SRC.is_file(), f'missing {AUDIO_BASE_VDI_SRC}')
    src = AUDIO_BASE_VDI_SRC.read_text(encoding='utf-8')
    src, _ = ph.patch_audio_primary_vdi_hybris_source(src)

    # 1. Standalone AOSP Audio HAL ABI header (zero external Android SDK headers)
    src = _rep1(
        src,
        '#include <hardware/audio.h>\n#include <hardware/hardware.h>\n',
        '#include <fcntl.h>\n#include <stdio.h>\n#include "audio_hal_compat.h"\n',
        'audio_base compat header',
    )
    # 1b. Extend AudioPortPinVdi with complete OHOS input pins + exact 56-byte AudioRouteNodeVdi ABI
    src = _rep1(
        src,
        '    PIN_VDI_IN_MIC = (1 << 27) | (1 << 0),\n'
        '    PIN_VDI_IN_HS_MIC = (1 << 27) | (1 << 1),\n'
        '    PIN_VDI_IN_BUTT,\n',
        '    PIN_VDI_IN_MIC = (1 << 27) | (1 << 0),\n'
        '    PIN_VDI_IN_HS_MIC = (1 << 27) | (1 << 1),\n'
        '    PIN_VDI_IN_LINEIN = (1 << 27) | (1 << 2),\n'
        '    PIN_VDI_IN_USB_EXT = (1 << 27) | (1 << 3),\n'
        '    PIN_VDI_IN_BLUETOOTH_SCO_HEADSET = (1 << 27) | (1 << 4),\n'
        '    PIN_VDI_IN_DAUDIO_DEFAULT = (1 << 27) | (1 << 5),\n'
        '    PIN_VDI_IN_USB_HEADSET = (1 << 27) | (1 << 6),\n'
        '    PIN_VDI_IN_BUTT,\n',
        'audio_base extended input pins',
    )
    src = _rep1(
        src,
        'struct AudioRouteNodeVdi;\n'
        'struct AudioRouteVdi {\n'
        '    struct AudioRouteNodeVdi *sources;\n'
        '    uint32_t sourcesLen;\n'
        '    struct AudioRouteNodeVdi *sinks;\n'
        '    uint32_t sinksLen;\n'
        '};\n',
        'struct AudioDevExtInfoVdi {\n'
        '    int32_t moduleId;\n'
        '    enum AudioPortPinVdi type;\n'
        '    char *desc;\n'
        '};\n'
        'struct AudioMixExtInfoVdi {\n'
        '    int32_t moduleId;\n'
        '    int32_t streamId;\n'
        '    int32_t source;\n'
        '    int32_t reserved;\n'
        '};\n'
        'struct AudioSessionExtInfoVdi {\n'
        '    int32_t sessionType;\n'
        '    int32_t reserved;\n'
        '};\n'
        'struct AudioInfoVdi {\n'
        '    struct AudioDevExtInfoVdi device;\n'
        '    struct AudioMixExtInfoVdi mix;\n'
        '    struct AudioSessionExtInfoVdi session;\n'
        '};\n'
        'struct AudioRouteNodeVdi {\n'
        '    int32_t portId;\n'
        '    int32_t role;\n'
        '    int32_t type;\n'
        '    struct AudioInfoVdi ext;\n'
        '};\n'
        '_Static_assert(sizeof(struct AudioRouteNodeVdi) == 0x38, "AudioRouteNodeVdi 56B ABI");\n'
        '_Static_assert(offsetof(struct AudioRouteNodeVdi, ext) == 0x10, "AudioRouteNodeVdi::ext");\n'
        '_Static_assert(offsetof(struct AudioRouteNodeVdi, ext.device.type) == 0x14, "AudioRouteNodeVdi::ext.device.type");\n'
        '_Static_assert(offsetof(struct AudioRouteNodeVdi, ext.session.sessionType) == 0x30, "AudioRouteNodeVdi::ext.session");\n'
        'struct AudioRouteVdi {\n'
        '    struct AudioRouteNodeVdi *sources;\n'
        '    uint32_t sourcesLen;\n'
        '    struct AudioRouteNodeVdi *sinks;\n'
        '    uint32_t sinksLen;\n'
        '};\n',
        'audio_base AudioRouteNodeVdi ABI',
    )
    # 2. Match HMOS 7 168-byte AudioSampleAttributesVdi (0x98 rawFormat, 0x9c rawSampleRate,
    #    0xa0 rawChannelLayout — verified against libaudio_primary_impl_vendor.z.so & libhdiadapter_new.z.so)
    src = _rep1(
        src,
        '    struct EcSampleAttributesVdi ecSampleAttributes;\n'
        '} __attribute__((aligned(8)));\n',
        '    struct EcSampleAttributesVdi ecSampleAttributes;\n'
        '    uint32_t rawFormat;\n'
        '    uint32_t rawSampleRate;\n'
        '    uint64_t rawChannelLayout;\n'
        '} __attribute__((aligned(8)));\n'
        '_Static_assert(offsetof(struct AudioSampleAttributesVdi, rawFormat) == 0x98, "HMOS7 rawFormat");\n'
        '_Static_assert(offsetof(struct AudioSampleAttributesVdi, rawSampleRate) == 0x9c, "HMOS7 rawSampleRate");\n'
        '_Static_assert(offsetof(struct AudioSampleAttributesVdi, rawChannelLayout) == 0xa0, "HMOS7 rawChannelLayout");\n'
        '_Static_assert(sizeof(struct AudioSampleAttributesVdi) == 0xa8, "HMOS7 AudioSampleAttributesVdi 168B");\n',
        'audio_base hmos7 AudioSampleAttributesVdi size',
    )
    # 2b. Account for HMOS 7 interleaved micIn raw channels (mainCh + popcount(rawChannelLayout))
    #     so 16kHz 1ch+4ch micIn frames (3200 B = 320 frames = 20ms) pace & resample at 1:1 real-time
    #     instead of reading 100ms per 20ms buffer (5x slow + CaptureFrame over-time).
    src = _rep1(
        src,
        'static uint64_t calc_frame_size(const struct AudioSampleAttributesVdi *a)\n'
        '{\n'
        '    uint32_t ch = (a && a->channelCount > 0 && a->channelCount <= 16) ? a->channelCount : 2;\n'
        '    uint32_t bps = a ? bytes_per_sample(a->format) : 2;\n'
        '    return (uint64_t)ch * (uint64_t)bps;\n'
        '}\n',
        'static uint32_t hoa_attrs_raw_channels(const struct AudioSampleAttributesVdi *a)\n'
        '{\n'
        '    if (!a || a->rawSampleRate == 0u || a->rawChannelLayout == 0u) return 0u;\n'
        '    uint32_t n = (uint32_t)__builtin_popcountll(a->rawChannelLayout);\n'
        '    return (n > 0u && n <= 8u) ? n : 0u;\n'
        '}\n'
        '\n'
        'static uint32_t hoa_attrs_total_channels(const struct AudioSampleAttributesVdi *a)\n'
        '{\n'
        '    uint32_t mainCh = (a && a->channelCount > 0u && a->channelCount <= 16u) ? a->channelCount : 2u;\n'
        '    uint32_t rawCh = hoa_attrs_raw_channels(a);\n'
        '    uint32_t tot = mainCh + rawCh;\n'
        '    return (tot > 0u && tot <= 16u) ? tot : mainCh;\n'
        '}\n'
        '\n'
        'static uint64_t calc_frame_size(const struct AudioSampleAttributesVdi *a)\n'
        '{\n'
        '    uint32_t ch = hoa_attrs_total_channels(a);\n'
        '    uint32_t bps = a ? bytes_per_sample(a->format) : 2;\n'
        '    return (uint64_t)ch * (uint64_t)bps;\n'
        '}\n',
        'audio_base hmos7 interleaved micIn channel frame size',
    )
    # 3. Resolve HiLogPrint via RTLD_DEFAULT + wait for card_state=='1' & bounded open retry
    src = _rep1(
        src,
        '    if (!g_hoa_hilog) {\n'
        '        void *h = dlopen("libhilog.so", RTLD_LAZY | RTLD_NOLOAD);\n'
        '        if (!h) h = dlopen("libhilog.so", RTLD_LAZY);\n'
        '        if (h) g_hoa_hilog = (hoa_hilog_print_fn)dlsym(h, "HiLogPrint");\n'
        '    }\n',
        '    if (!g_hoa_hilog) {\n'
        '        g_hoa_hilog = (hoa_hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");\n'
        '        if (!g_hoa_hilog) {\n'
        '            void *h = dlopen("libhilog.so", RTLD_LAZY | RTLD_NOLOAD);\n'
        '            if (!h) h = dlopen("libhilog.so", RTLD_LAZY);\n'
        '            if (h) g_hoa_hilog = (hoa_hilog_print_fn)dlsym(h, "HiLogPrint");\n'
        '        }\n'
        '    }\n',
        'audio_base hilog RTLD_DEFAULT',
    )
    src = _rep1(
        src,
        '    /* Wait up to 150s for postboot ADSP + FastRPC + snd_card bring-up without blocking audio_host. */\n'
        '    for (int i = 0; i < 300; ++i) {\n'
        '        if (access("/dev/snd/controlC0", R_OK | W_OK) == 0 &&\n'
        '            access("/dev/aud_pasthru_adsp", R_OK | W_OK) == 0 &&\n'
        '            access("/dev/adsprpc-smd", R_OK | W_OK) == 0 &&\n'
        '            access("/sys/kernel/snd_card/card_state", R_OK) == 0) {\n'
        '            break;\n'
        '        }\n'
        '        usleep(500000);\n'
        '    }\n',
        '    /* Wait up to 150s for postboot ADSP + FastRPC + msm_audio_ion + card_state==1 (ONLINE). */\n'
        '    int card_online = 0;\n'
        '    for (int i = 0; i < 300; ++i) {\n'
        '        if (access("/dev/snd/controlC0", R_OK | W_OK) == 0 &&\n'
        '            access("/dev/aud_pasthru_adsp", R_OK | W_OK) == 0 &&\n'
        '            access("/dev/adsprpc-smd", R_OK | W_OK) == 0 &&\n'
        '            access("/dev/msm_audio_ion", R_OK | W_OK) == 0) {\n'
        '            int sfd = open("/sys/kernel/snd_card/card_state", O_RDONLY | O_CLOEXEC);\n'
        '            if (sfd >= 0) {\n'
        '                char sb[16];\n'
        '                ssize_t nr = read(sfd, sb, sizeof(sb) - 1u);\n'
        '                close(sfd);\n'
        '                if (nr > 0) {\n'
        '                    sb[nr] = \'\\0\';\n'
        '                    for (ssize_t k = 0; k < nr; ++k) {\n'
        '                        if (sb[k] == \'1\') { card_online = 1; break; }\n'
        '                        if (sb[k] != \' \' && sb[k] != \'\\t\' && sb[k] != \'\\r\' && sb[k] != \'\\n\') break;\n'
        '                    }\n'
        '                }\n'
        '            }\n'
        '            if (card_online) break;\n'
        '        }\n'
        '        usleep(500000);\n'
        '    }\n'
        '    hoa_audio_log("snd_card online wait done", card_online);\n',
        'audio_base wait for card_state==1 + msm_audio_ion',
    )
    src = _rep1(
        src,
        '    struct audio_hw_device *adev = NULL;\n'
        '    if (mod && mod->methods && mod->methods->open) {\n'
        '        struct hw_device_t *dev = NULL;\n'
        '        int rc = mod->methods->open(mod, AUDIO_HARDWARE_INTERFACE, &dev);\n'
        '        hoa_audio_log("audio_hw_device_open(pineapple)", rc);\n'
        '        if (rc == 0 && dev) {\n'
        '            adev = (struct audio_hw_device *)dev;\n'
        '            if (adev->init_check) {\n'
        '                int irc = adev->init_check(adev);\n'
        '                hoa_audio_log("audio_hw_device->init_check", irc);\n'
        '                if (irc != 0) {\n'
        '                    if (dev->close) dev->close(dev);\n'
        '                    adev = NULL;\n'
        '                }\n'
        '            }\n'
        '            if (adev && adev->set_master_volume) {\n'
        '                (void)adev->set_master_volume(adev, 1.0f);\n'
        '            }\n'
        '            if (adev && adev->set_mode) {\n'
        '                (void)adev->set_mode(adev, AUDIO_MODE_NORMAL);\n'
        '            }\n'
        '            if (adev && adev->set_mic_mute) {\n'
        '                (void)adev->set_mic_mute(adev, g_hw_mic_mute);\n'
        '            }\n'
        '        }\n'
        '    }\n',
        '    struct audio_hw_device *adev = NULL;\n'
        '    if (mod && mod->methods && mod->methods->open) {\n'
        '        for (int attempt = 0; attempt < 5 && !adev; ++attempt) {\n'
        '            if (attempt > 0) sleep(3);\n'
        '            struct hw_device_t *dev = NULL;\n'
        '            int rc = mod->methods->open(mod, AUDIO_HARDWARE_INTERFACE, &dev);\n'
        '            hoa_audio_log("audio_hw_device_open(pineapple)", rc);\n'
        '            if (rc == 0 && dev) {\n'
        '                adev = (struct audio_hw_device *)dev;\n'
        '                if (adev->init_check) {\n'
        '                    int irc = adev->init_check(adev);\n'
        '                    hoa_audio_log("audio_hw_device->init_check", irc);\n'
        '                    if (irc != 0) {\n'
        '                        if (dev->close) dev->close(dev);\n'
        '                        adev = NULL;\n'
        '                    }\n'
        '                }\n'
        '                if (adev && adev->set_master_volume) {\n'
        '                    (void)adev->set_master_volume(adev, 1.0f);\n'
        '                }\n'
        '                if (adev && adev->set_mode) {\n'
        '                    (void)adev->set_mode(adev, AUDIO_MODE_NORMAL);\n'
        '                }\n'
        '                if (adev && adev->set_mic_mute) {\n'
        '                    (void)adev->set_mic_mute(adev, g_hw_mic_mute);\n'
        '                }\n'
        '            }\n'
        '        }\n'
        '    }\n',
        'audio_base bounded open retry',
    )
    # 3b. Pin-to-Android-PAL device mappers + dynamic stream routing helpers
    routing_helpers = (
        '\nstatic audio_devices_t hoa_out_pin_to_android_dev(uint32_t pins)\n'
        '{\n'
        '    /* NOTE: PIN_VDI_OUT_EARPIECE == (1<<5)|(1<<4) == 0x30; check BEFORE USB_EXT/USB! */\n'
        '    if (pins == (uint32_t)PIN_VDI_OUT_EARPIECE || (pins & 0x30u) == 0x30u)\n'
        '        return AUDIO_DEVICE_OUT_EARPIECE;\n'
        '    if (pins & ((uint32_t)PIN_VDI_OUT_USB_HEADSET | (uint32_t)PIN_VDI_OUT_USB_EXT | (uint32_t)PIN_VDI_OUT_USB))\n'
        '        return AUDIO_DEVICE_OUT_USB_HEADSET;\n'
        '    if (pins & (uint32_t)PIN_VDI_OUT_BLUETOOTH_SCO)\n'
        '        return AUDIO_DEVICE_OUT_BLUETOOTH_SCO_HEADSET;\n'
        '    if (pins & (uint32_t)PIN_VDI_OUT_HEADSET)\n'
        '        return AUDIO_DEVICE_OUT_WIRED_HEADSET;\n'
        '    if (pins & (uint32_t)PIN_VDI_OUT_HEADPHONE)\n'
        '        return AUDIO_DEVICE_OUT_WIRED_HEADPHONE;\n'
        '    return AUDIO_DEVICE_OUT_SPEAKER;\n'
        '}\n\n'
        'static audio_devices_t hoa_in_pin_to_android_dev(uint32_t pins)\n'
        '{\n'
        '    if (pins == (uint32_t)PIN_VDI_IN_USB_HEADSET || pins == (uint32_t)PIN_VDI_IN_USB_EXT)\n'
        '        return AUDIO_DEVICE_IN_USB_HEADSET;\n'
        '    if (pins == (uint32_t)PIN_VDI_IN_BLUETOOTH_SCO_HEADSET)\n'
        '        return AUDIO_DEVICE_IN_BLUETOOTH_SCO_HEADSET;\n'
        '    if (pins == (uint32_t)PIN_VDI_IN_HS_MIC)\n'
        '        return AUDIO_DEVICE_IN_WIRED_HEADSET;\n'
        '    return AUDIO_DEVICE_IN_BUILTIN_MIC;\n'
        '}\n\n'
        'static void hoa_set_hw_audio_mode(audio_mode_t mode)\n'
        '{\n'
        '    struct audio_hw_device *adev = NULL;\n'
        '    pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '    adev = g_hw_adev;\n'
        '    pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '    if (adev && adev->set_mode) {\n'
        '        hoa_warm_musl_tls_slot();\n'
        '        int rc = adev->set_mode(adev, mode);\n'
        '        hoa_audio_log("adev->set_mode", rc);\n'
        '    }\n'
        '}\n\n'
        'struct HoaRenderVdi;\n'
        'struct HoaCaptureVdi;\n'
        '#define HOA_MAX_TRACKED_STREAMS 16\n'
        'static struct HoaRenderVdi *g_hoa_renders[HOA_MAX_TRACKED_STREAMS];\n'
        'static struct HoaCaptureVdi *g_hoa_captures[HOA_MAX_TRACKED_STREAMS];\n'
        'static audio_devices_t g_hoa_default_out_dev = AUDIO_DEVICE_OUT_SPEAKER;\n'
        'static audio_devices_t g_hoa_default_in_dev = AUDIO_DEVICE_IN_BUILTIN_MIC;\n\n'
        'static void hoa_track_render_add(struct HoaRenderVdi *r)\n'
        '{\n'
        '    pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '    for (int i = 0; i < HOA_MAX_TRACKED_STREAMS; ++i) {\n'
        '        if (!g_hoa_renders[i]) { g_hoa_renders[i] = r; break; }\n'
        '    }\n'
        '    pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '}\n\n'
        'static void hoa_track_render_del(struct HoaRenderVdi *r)\n'
        '{\n'
        '    pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '    for (int i = 0; i < HOA_MAX_TRACKED_STREAMS; ++i) {\n'
        '        if (g_hoa_renders[i] == r) { g_hoa_renders[i] = NULL; break; }\n'
        '    }\n'
        '    pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '}\n\n'
        'static void hoa_track_capture_add(struct HoaCaptureVdi *c)\n'
        '{\n'
        '    pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '    for (int i = 0; i < HOA_MAX_TRACKED_STREAMS; ++i) {\n'
        '        if (!g_hoa_captures[i]) { g_hoa_captures[i] = c; break; }\n'
        '    }\n'
        '    pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '}\n\n'
        'static void hoa_track_capture_del(struct HoaCaptureVdi *c)\n'
        '{\n'
        '    pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '    for (int i = 0; i < HOA_MAX_TRACKED_STREAMS; ++i) {\n'
        '        if (g_hoa_captures[i] == c) { g_hoa_captures[i] = NULL; break; }\n'
        '    }\n'
        '    pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '}\n'
    )
    src = _rep1(
        src,
        '/* ---------------- IAudioRenderVdi implementation ---------------- */\n',
        routing_helpers + '\n/* ---------------- IAudioRenderVdi implementation ---------------- */\n',
        'audio_base routing helpers',
    )
    # 4. Bounded retry + dynamic device routing (SPEAKER / EARPIECE / USB_HEADSET / WIRED / BT_SCO) on render
    src = _rep1(
        src,
        '    struct audio_stream_out *hwStream;\n'
        '    bool hwOpenAttempted;\n',
        '    struct audio_stream_out *hwStream;\n'
        '    int hwOpenRetries;\n'
        '    int64_t hwNextRetryNs;\n'
        '    audio_devices_t targetOutDev;\n'
        '    audio_devices_t openedOutDev;\n'
        '    uint32_t activeScene;\n'
        '    bool routeDirty;\n',
        'audio_base render retry fields',
    )
    src = _rep1(
        src,
        'static int32_t rnd_SelectScene(struct IAudioRenderVdi *self,\n'
        '                               const struct AudioSceneDescriptorVdi *scene)\n'
        '{\n'
        '    (void)scene;\n'
        '    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;\n'
        '}\n',
        'static void hoa_render_request_route(struct HoaRenderVdi *r, audio_devices_t dev)\n'
        '{\n'
        '    if (!r || dev == 0u) return;\n'
        '    if (r->targetOutDev == dev && !r->routeDirty) return;\n'
        '    r->targetOutDev = dev;\n'
        '    r->hwOpenRetries = 0;\n'
        '    r->hwNextRetryNs = 0;\n'
        '    if (r->hwStream && r->hwStream->common.set_parameters) {\n'
        '        char kv[48];\n'
        '        snprintf(kv, sizeof(kv), "routing=%u", (unsigned)dev);\n'
        '        hoa_warm_musl_tls_slot();\n'
        '        int rc = r->hwStream->common.set_parameters(&r->hwStream->common, kv);\n'
        '        hoa_audio_log("render set_parameters(routing)", rc);\n'
        '        if (rc == 0) {\n'
        '            r->openedOutDev = dev;\n'
        '            r->routeDirty = false;\n'
        '            return;\n'
        '        }\n'
        '    }\n'
        '    r->routeDirty = true;\n'
        '}\n\n'
        'static int32_t rnd_SelectScene(struct IAudioRenderVdi *self,\n'
        '                               const struct AudioSceneDescriptorVdi *scene)\n'
        '{\n'
        '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n'
        '    if (!r) return HDF_ERR_INVALID_PARAM;\n'
        '    if (scene) {\n'
        '        r->activeScene = scene->scene.id;\n'
        '        if (scene->scene.id == (uint32_t)AUDIO_VDI_IN_CALL)\n'
        '            hoa_set_hw_audio_mode(AUDIO_MODE_IN_CALL);\n'
        '        else if (scene->scene.id == (uint32_t)AUDIO_VDI_IN_COMMUNICATION)\n'
        '            hoa_set_hw_audio_mode(AUDIO_MODE_IN_COMMUNICATION);\n'
        '        else if (scene->scene.id == (uint32_t)AUDIO_VDI_IN_RINGTONE)\n'
        '            hoa_set_hw_audio_mode(AUDIO_MODE_RINGTONE);\n'
        '        else\n'
        '            hoa_set_hw_audio_mode(AUDIO_MODE_NORMAL);\n'
        '        if (scene->desc.pins != PIN_VDI_NONE) {\n'
        '            audio_devices_t dev = hoa_out_pin_to_android_dev((uint32_t)scene->desc.pins);\n'
        '            hoa_render_request_route(r, dev);\n'
        '        }\n'
        '    }\n'
        '    return HDF_SUCCESS;\n'
        '}\n',
        'audio_base render SelectScene routing',
    )
    src = _rep1(
        src,
        '    if (!r->hwStream && !r->hwOpenAttempted) {\n'
        '        struct audio_hw_device *adev = NULL;\n'
        '        pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '        adev = g_hw_adev;\n'
        '        if (adev || g_hw_init_done) {\n'
        '            r->hwOpenAttempted = true;\n'
        '        }\n'
        '        uint32_t handle = g_hw_stream_handle++;\n'
        '        pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '        if (adev && adev->open_output_stream) {\n'
        '            struct audio_config cfg;\n'
        '            memset(&cfg, 0, sizeof(cfg));\n'
        '            cfg.sample_rate = (r->attrs.sampleRate >= 8000u && r->attrs.sampleRate <= 192000u)\n'
        '                ? r->attrs.sampleRate : 48000u;\n'
        '            /* Always open SM8650 PAL speaker stream in proven 48kHz-class stereo S16_LE;\n'
        '             * Commercial OHOS primary_output feeds S32_LE (Q31), which ADSP speaker modules\n'
        '             * reject directly, so we convert S32/S24/FLOAT/MONO -> S16_LE stereo below. */\n'
        '            cfg.channel_mask = AUDIO_CHANNEL_OUT_STEREO;\n'
        '            cfg.format = AUDIO_FORMAT_PCM_16_BIT;\n'
        '            struct audio_stream_out *out = NULL;\n'
        '            const audio_output_flags_t flagList[3] = {\n'
        '                AUDIO_OUTPUT_FLAG_PRIMARY,\n'
        '                AUDIO_OUTPUT_FLAG_NONE,\n'
        '                AUDIO_OUTPUT_FLAG_DEEP_BUFFER,\n'
        '            };\n'
        '            int rc = -1;\n'
        '            for (int fi = 0; fi < 3; ++fi) {\n'
        '                out = NULL;\n'
        '                rc = adev->open_output_stream(adev, (audio_io_handle_t)handle,\n'
        '                    AUDIO_DEVICE_OUT_SPEAKER, flagList[fi], &cfg, &out, "");\n'
        '                if (rc == 0 && out && out->write) break;\n'
        '            }\n'
        '            hoa_audio_log("open_output_stream(SPEAKER S16_LE)", rc);\n'
        '            if (rc == 0 && out && out->write) {\n'
        '                r->hwStream = out;\n'
        '                if (out->set_volume) {\n'
        '                    float v = r->mute ? 0.0f : (r->volumeExplicit ? r->volume : 1.0f);\n'
        '                    r->hwHasVolume = (out->set_volume(out, v, v) == 0);\n'
        '                }\n'
        '            }\n'
        '        }\n'
        '    }\n',
        '    if (r->hwStream && r->routeDirty) {\n'
        '        struct audio_hw_device *adev = NULL;\n'
        '        pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '        adev = g_hw_adev;\n'
        '        pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '        if (adev && adev->close_output_stream) {\n'
        '            adev->close_output_stream(adev, r->hwStream);\n'
        '        }\n'
        '        r->hwStream = NULL;\n'
        '        r->openedOutDev = 0u;\n'
        '        r->routeDirty = false;\n'
        '        r->hwOpenRetries = 0;\n'
        '        r->hwNextRetryNs = 0;\n'
        '    }\n'
        '    if (!r->hwStream && r->hwOpenRetries < 16) {\n'
        '        int64_t nowNs = hoa_now_ns();\n'
        '        if (r->hwNextRetryNs == 0 || nowNs >= r->hwNextRetryNs) {\n'
        '            struct audio_hw_device *adev = NULL;\n'
        '            uint32_t handle = 0;\n'
        '            pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '            adev = g_hw_adev;\n'
        '            if (adev) handle = g_hw_stream_handle++;\n'
        '            pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '            if (adev && adev->open_output_stream) {\n'
        '                struct audio_config cfg;\n'
        '                memset(&cfg, 0, sizeof(cfg));\n'
        '                cfg.sample_rate = (r->attrs.sampleRate >= 8000u && r->attrs.sampleRate <= 192000u)\n'
        '                    ? r->attrs.sampleRate : 48000u;\n'
        '                cfg.channel_mask = AUDIO_CHANNEL_OUT_STEREO;\n'
        '                cfg.format = AUDIO_FORMAT_PCM_16_BIT;\n'
        '                audio_devices_t wantDev = r->targetOutDev ? r->targetOutDev : g_hoa_default_out_dev;\n'
        '                audio_devices_t devList[4];\n'
        '                int nDevs = 0;\n'
        '                devList[nDevs++] = wantDev;\n'
        '                if (wantDev == AUDIO_DEVICE_OUT_USB_HEADSET) devList[nDevs++] = AUDIO_DEVICE_OUT_USB_DEVICE;\n'
        '                if (wantDev == AUDIO_DEVICE_OUT_BLUETOOTH_SCO_HEADSET) devList[nDevs++] = AUDIO_DEVICE_OUT_BLUETOOTH_SCO;\n'
        '                if (wantDev != AUDIO_DEVICE_OUT_SPEAKER) devList[nDevs++] = AUDIO_DEVICE_OUT_SPEAKER;\n'
        '                const audio_output_flags_t flagList[3] = {\n'
        '                    AUDIO_OUTPUT_FLAG_PRIMARY,\n'
        '                    AUDIO_OUTPUT_FLAG_DEEP_BUFFER,\n'
        '                    AUDIO_OUTPUT_FLAG_NONE,\n'
        '                };\n'
        '                struct audio_stream_out *out = NULL;\n'
        '                audio_devices_t gotDev = 0u;\n'
        '                int rc = -1;\n'
        '                for (int di = 0; di < nDevs && !(rc == 0 && out && out->write); ++di) {\n'
        '                    for (int fi = 0; fi < 3; ++fi) {\n'
        '                        out = NULL;\n'
        '                        rc = adev->open_output_stream(adev, (audio_io_handle_t)handle,\n'
        '                            devList[di], flagList[fi], &cfg, &out, "");\n'
        '                        if (rc == 0 && out && out->write) { gotDev = devList[di]; break; }\n'
        '                        pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '                        handle = g_hw_stream_handle++;\n'
        '                        pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '                    }\n'
        '                }\n'
        '                hoa_audio_log("open_output_stream(routed S16_LE)", rc == 0 ? (int)gotDev : rc);\n'
        '                if (rc == 0 && out && out->write) {\n'
        '                    r->hwStream = out;\n'
        '                    r->openedOutDev = gotDev;\n'
        '                    r->hwOpenRetries = 0;\n'
        '                    r->hwNextRetryNs = 0;\n'
        '                    if (out->set_volume) {\n'
        '                        float v = r->mute ? 0.0f : (r->volumeExplicit ? r->volume : 1.0f);\n'
        '                        r->hwHasVolume = (out->set_volume(out, v, v) == 0);\n'
        '                    }\n'
        '                } else {\n'
        '                    r->hwOpenRetries++;\n'
        '                    r->hwNextRetryNs = nowNs + 1000000000LL;\n'
        '                }\n'
        '            } else {\n'
        '                r->hwNextRetryNs = nowNs + 500000000LL;\n'
        '            }\n'
        '        }\n'
        '    }\n',
        'audio_base render open retry',
    )
    src = _rep1(
        src,
        'static int32_t rnd_Start(struct IAudioRenderVdi *self)\n'
        '{\n'
        '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n'
        '    if (!r) return HDF_ERR_INVALID_PARAM;\n'
        '    r->started = true;\n'
        '    r->paused = false;\n'
        '    r->pacingActive = false;\n'
        '    return HDF_SUCCESS;\n'
        '}\n',
        'static int32_t rnd_Start(struct IAudioRenderVdi *self)\n'
        '{\n'
        '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n'
        '    if (!r) return HDF_ERR_INVALID_PARAM;\n'
        '    r->started = true;\n'
        '    r->paused = false;\n'
        '    r->pacingActive = false;\n'
        '    r->hwOpenRetries = 0;\n'
        '    r->hwNextRetryNs = 0;\n'
        '    r->hwWriteErrLogged = false;\n'
        '    return HDF_SUCCESS;\n'
        '}\n',
        'audio_base render Start reset retry',
    )
    # 5. Fix OnePlus 12 microphone + multi-device input routing (BUILTIN_MIC / USB_HEADSET / WIRED_HEADSET / BT_SCO)
    src = _rep1(
        src,
        '    struct audio_stream_in *hwStream;\n'
        '    bool hwOpenAttempted;\n',
        '    struct audio_stream_in *hwStream;\n'
        '    int hwOpenRetries;\n'
        '    int64_t hwNextRetryNs;\n'
        '    audio_devices_t targetInDev;\n'
        '    audio_devices_t openedInDev;\n'
        '    uint32_t activeScene;\n'
        '    bool routeDirty;\n'
        '    float dcPrevIn[2];\n'
        '    float dcPrevOut[2];\n',
        'audio_base capture retry fields',
    )
    src = _rep1(
        src,
        'static int32_t cap_SelectScene(struct IAudioCaptureVdi *self,\n'
        '                               const struct AudioSceneDescriptorVdi *scene)\n'
        '{\n'
        '    (void)scene;\n'
        '    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;\n'
        '}\n',
        'static void hoa_capture_request_route(struct HoaCaptureVdi *c, audio_devices_t dev)\n'
        '{\n'
        '    if (!c || dev == 0u) return;\n'
        '    if (c->targetInDev == dev && !c->routeDirty) return;\n'
        '    c->targetInDev = dev;\n'
        '    c->hwOpenRetries = 0;\n'
        '    c->hwNextRetryNs = 0;\n'
        '    c->routeDirty = true;\n'
        '}\n\n'
        'static int32_t cap_SelectScene(struct IAudioCaptureVdi *self,\n'
        '                               const struct AudioSceneDescriptorVdi *scene)\n'
        '{\n'
        '    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n'
        '    if (!c) return HDF_ERR_INVALID_PARAM;\n'
        '    if (scene) {\n'
        '        c->activeScene = scene->scene.id;\n'
        '        if (scene->desc.pins != PIN_VDI_NONE) {\n'
        '            audio_devices_t dev = hoa_in_pin_to_android_dev((uint32_t)scene->desc.pins);\n'
        '            hoa_capture_request_route(c, dev);\n'
        '        }\n'
        '    }\n'
        '    return HDF_SUCCESS;\n'
        '}\n',
        'audio_base capture SelectScene routing',
    )
    src = _rep1(
        src,
        'static void hoa_capture_open_hw_if_needed(struct HoaCaptureVdi *c)\n'
        '{\n'
        '    if (!c || c->hwStream || c->hwOpenAttempted) return;\n'
        '    struct audio_hw_device *adev = NULL;\n'
        '    pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '    adev = g_hw_adev;\n'
        '    if (adev || g_hw_init_done) {\n'
        '        c->hwOpenAttempted = true;\n'
        '    }\n'
        '    uint32_t handle = g_hw_stream_handle++;\n'
        '    pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '    if (!adev || !adev->open_input_stream) return;\n'
        '\n'
        '    uint32_t reqRate = (c->attrs.sampleRate == 16000u) ? 16000u : 48000u;\n'
        '    uint32_t reqCh = (c->attrs.channelCount == 1u) ? 1u : 2u;\n'
        '    struct audio_config cfg;\n'
        '    memset(&cfg, 0, sizeof(cfg));\n'
        '    cfg.sample_rate = reqRate;\n'
        '    cfg.channel_mask = (reqCh == 1u) ? AUDIO_CHANNEL_IN_MONO : AUDIO_CHANNEL_IN_STEREO;\n'
        '    cfg.format = AUDIO_FORMAT_PCM_16_BIT;\n'
        '\n'
        '    struct audio_stream_in *in = NULL;\n'
        '    int rc = adev->open_input_stream(adev, (audio_io_handle_t)handle,\n'
        '        AUDIO_DEVICE_IN_BUILTIN_MIC, &cfg, &in, AUDIO_INPUT_FLAG_NONE, "", AUDIO_SOURCE_MIC);\n'
        '    if (rc != 0 || !in || !in->read) {\n'
        '        /* Fallback to proven 48kHz stereo S16_LE handset-mic config if PAL rejects rate/ch */\n'
        '        memset(&cfg, 0, sizeof(cfg));\n'
        '        cfg.sample_rate = 48000u;\n'
        '        cfg.channel_mask = AUDIO_CHANNEL_IN_STEREO;\n'
        '        cfg.format = AUDIO_FORMAT_PCM_16_BIT;\n'
        '        in = NULL;\n'
        '        pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '        handle = g_hw_stream_handle++;\n'
        '        pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '        rc = adev->open_input_stream(adev, (audio_io_handle_t)handle,\n'
        '            AUDIO_DEVICE_IN_BUILTIN_MIC, &cfg, &in, AUDIO_INPUT_FLAG_NONE, "", AUDIO_SOURCE_MIC);\n'
        '    }\n'
        '    hoa_audio_log("open_input_stream(BUILTIN_MIC S16_LE)", rc);\n'
        '    if (rc == 0 && in && in->read) {\n'
        '        uint32_t arate = in->common.get_sample_rate ? in->common.get_sample_rate(&in->common) : cfg.sample_rate;\n'
        '        audio_channel_mask_t ach = in->common.get_channels ? in->common.get_channels(&in->common) : cfg.channel_mask;\n'
        '        c->hwRate = (arate >= 8000u && arate <= 192000u) ? arate : 48000u;\n'
        '        c->hwChannels = (ach == AUDIO_CHANNEL_IN_MONO) ? 1u : 2u;\n'
        '        c->hwStream = in;\n'
        '    }\n'
        '}\n',
        'static void hoa_capture_open_hw_if_needed(struct HoaCaptureVdi *c)\n'
        '{\n'
        '    if (!c) return;\n'
        '    if (c->hwStream && c->routeDirty) {\n'
        '        hoa_capture_close_hw(c);\n'
        '        c->openedInDev = 0u;\n'
        '        c->routeDirty = false;\n'
        '        c->hwOpenRetries = 0;\n'
        '        c->hwNextRetryNs = 0;\n'
        '    }\n'
        '    if (c->hwStream || c->hwOpenRetries >= 16) return;\n'
        '    int64_t nowNs = hoa_now_ns();\n'
        '    if (c->hwNextRetryNs != 0 && nowNs < c->hwNextRetryNs) return;\n'
        '    struct audio_hw_device *adev = NULL;\n'
        '    pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '    adev = g_hw_adev;\n'
        '    pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '    if (!adev || !adev->open_input_stream) {\n'
        '        c->hwNextRetryNs = nowNs + 500000000LL;\n'
        '        return;\n'
        '    }\n'
        '    audio_devices_t wantDev = c->targetInDev ? c->targetInDev : g_hoa_default_in_dev;\n'
        '    audio_devices_t devList[3];\n'
        '    int nDevs = 0;\n'
        '    devList[nDevs++] = wantDev;\n'
        '    if (wantDev == AUDIO_DEVICE_IN_USB_HEADSET) devList[nDevs++] = AUDIO_DEVICE_IN_USB_DEVICE;\n'
        '    if (wantDev != AUDIO_DEVICE_IN_BUILTIN_MIC) devList[nDevs++] = AUDIO_DEVICE_IN_BUILTIN_MIC;\n'
        '    audio_source_t prefSrc = (c->activeScene == (uint32_t)AUDIO_VDI_IN_COMMUNICATION ||\n'
        '                              c->activeScene == (uint32_t)AUDIO_VDI_IN_CALL)\n'
        '        ? AUDIO_SOURCE_VOICE_COMMUNICATION : AUDIO_SOURCE_UNPROCESSED;\n'
        '    const struct { audio_channel_mask_t ch; audio_source_t src; } tries[3] = {\n'
        '        { AUDIO_CHANNEL_IN_STEREO, prefSrc },\n'
        '        { AUDIO_CHANNEL_IN_STEREO, AUDIO_SOURCE_MIC },\n'
        '        { AUDIO_CHANNEL_IN_MONO,   AUDIO_SOURCE_UNPROCESSED },\n'
        '    };\n'
        '    struct audio_stream_in *in = NULL;\n'
        '    struct audio_config cfg;\n'
        '    audio_devices_t gotDev = 0u;\n'
        '    int rc = -1;\n'
        '    for (int di = 0; di < nDevs && !(rc == 0 && in && in->read); ++di) {\n'
        '        for (int ti = 0; ti < 3; ++ti) {\n'
        '            memset(&cfg, 0, sizeof(cfg));\n'
        '            cfg.sample_rate = 48000u;\n'
        '            cfg.channel_mask = tries[ti].ch;\n'
        '            cfg.format = AUDIO_FORMAT_PCM_16_BIT;\n'
        '            in = NULL;\n'
        '            pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '            uint32_t handle = g_hw_stream_handle++;\n'
        '            pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '            rc = adev->open_input_stream(adev, (audio_io_handle_t)handle,\n'
        '                devList[di], &cfg, &in, AUDIO_INPUT_FLAG_NONE, "", tries[ti].src);\n'
        '            if (rc == 0 && in && in->read) { gotDev = devList[di]; break; }\n'
        '        }\n'
        '    }\n'
        '    hoa_audio_log("open_input_stream(routed 48k S16_LE)", rc == 0 ? (int)gotDev : rc);\n'
        '    if (rc == 0 && in && in->read) {\n'
        '        uint32_t arate = in->common.get_sample_rate ? in->common.get_sample_rate(&in->common) : 48000u;\n'
        '        audio_channel_mask_t ach = in->common.get_channels ? in->common.get_channels(&in->common) : cfg.channel_mask;\n'
        '        c->hwRate = (arate >= 8000u && arate <= 192000u) ? arate : 48000u;\n'
        '        c->hwChannels = (ach == AUDIO_CHANNEL_IN_MONO) ? 1u : 2u;\n'
        '        c->hwStream = in;\n'
        '        c->openedInDev = gotDev;\n'
        '        c->hwOpenRetries = 0;\n'
        '        c->hwNextRetryNs = 0;\n'
        '    } else {\n'
        '        c->hwOpenRetries++;\n'
        '        c->hwNextRetryNs = nowNs + 1000000000LL;\n'
        '    }\n'
        '}\n'
        '\n'
        '/* SM8650 AUDIO_SOURCE_UNPROCESSED raw WCD939x AMIC has an ultra-low noise floor\n'
        ' * (~3.6 RMS / -79 dBFS) and low raw gain (~1477 RMS even for chassis speaker tone).\n'
        ' * Apply a 1st-order DC-blocking HPF + +15.6 dB (6.0x) soft-knee limiter so normal\n'
        ' * speech in Voice Recorder and XiaoYi ASR is clear and loud without harsh clipping. */\n'
        'static void hoa_capture_apply_gain_s16(struct HoaCaptureVdi *c, int16_t *pcm,\n'
        '                                       uint64_t nframes, uint32_t ch)\n'
        '{\n'
        '    if (!c || !pcm || nframes == 0u || ch == 0u) return;\n'
        '    float boost = 6.0f;\n'
        '    if (c->volume > 0.0f && c->volume < 0.999f && c->volume != 0.5f) {\n'
        '        boost *= c->volume;\n'
        '    }\n'
        '    for (uint64_t f = 0; f < nframes; ++f) {\n'
        '        for (uint32_t ci = 0; ci < ch; ++ci) {\n'
        '            float x = (float)pcm[f * ch + ci];\n'
        '            float y = x;\n'
        '            if (ci < 2u) {\n'
        '                y = x - c->dcPrevIn[ci] + 0.995f * c->dcPrevOut[ci];\n'
        '                c->dcPrevIn[ci] = x;\n'
        '                c->dcPrevOut[ci] = y;\n'
        '            }\n'
        '            float s = y * boost;\n'
        '            float a = (s < 0.0f) ? -s : s;\n'
        '            if (a > 24576.0f) {\n'
        '                float over = a - 24576.0f;\n'
        '                float lim = 24576.0f + (over * 8191.0f) / (over + 8191.0f);\n'
        '                s = (s < 0.0f) ? -lim : lim;\n'
        '            }\n'
        '            if (s > 32767.0f) s = 32767.0f;\n'
        '            else if (s < -32767.0f) s = -32767.0f;\n'
        '            pcm[f * ch + ci] = (int16_t)s;\n'
        '        }\n'
        '    }\n'
        '}\n',
        'audio_base capture 48k stereo unprocessed + retry + mic gain',
    )
    src = _rep1(
        src,
        '        uint32_t outCh = (c->attrs.channelCount > 0u) ? c->attrs.channelCount : 2u;\n',
        '        uint32_t outCh = hoa_attrs_total_channels(&c->attrs);\n',
        'audio_base capture read total micIn channels',
    )
    src = _rep1(
        src,
        '            int16_t v = (outCh == 1u) ? sM : ((ch & 1u) == 0u ? sL : sR);\n',
        '            int16_t v = (outCh == 1u || (ch == 0u && (outCh & 1u) == 1u)) ? sM : ((ch & 1u) == 0u ? sL : sR);\n',
        'audio_base capture mono main + stereo micIn channel mix',
    )
    src = _rep1(
        src,
        '                if (c->mute || g_hw_mic_mute) {\n'
        '                    memset(frame, 0, (size_t)got);\n'
        '                }\n'
        '                c->totalFrames += (fsz > 0u) ? ((uint64_t)got / fsz) : 0u;\n',
        '                if (c->mute || g_hw_mic_mute) {\n'
        '                    memset(frame, 0, (size_t)got);\n'
        '                } else {\n'
        '                    uint64_t gf = (fsz > 0u) ? ((uint64_t)got / fsz) : 0u;\n'
        '                    hoa_capture_apply_gain_s16(c, (int16_t *)frame, gf, outCh);\n'
        '                }\n'
        '                c->totalFrames += (fsz > 0u) ? ((uint64_t)got / fsz) : 0u;\n',
        'audio_base capture direct mic gain',
    )
    src = _rep1(
        src,
        '                    } else {\n'
        '                        hoa_capture_convert_from_s16(frame, c->attrs.format, outCh, outRate, nframes,\n'
        '                                                     (const int16_t *)c->hwBuf, c->hwChannels,\n'
        '                                                     c->hwRate, gotHwFrames);\n'
        '                    }\n',
        '                    } else {\n'
        '                        hoa_capture_apply_gain_s16(c, (int16_t *)c->hwBuf, gotHwFrames, c->hwChannels);\n'
        '                        hoa_capture_convert_from_s16(frame, c->attrs.format, outCh, outRate, nframes,\n'
        '                                                     (const int16_t *)c->hwBuf, c->hwChannels,\n'
        '                                                     c->hwRate, gotHwFrames);\n'
        '                    }\n',
        'audio_base capture resampled mic gain',
    )
    # 6. Wire CreateRender/DestroyRender/CreateCapture/DestroyCapture/UpdateAudioRoute/SetVoiceVolume/SetExtraParams
    src = _rep1(
        src,
        '    r->bufferSize = 7680;\n'
        '    *render = &r->vtable;\n'
        '    return HDF_SUCCESS;\n'
        '}\n',
        '    r->bufferSize = 7680;\n'
        '    r->targetOutDev = (desc && desc->pins != PIN_VDI_NONE)\n'
        '        ? hoa_out_pin_to_android_dev((uint32_t)desc->pins) : g_hoa_default_out_dev;\n'
        '    hoa_track_render_add(r);\n'
        '    *render = &r->vtable;\n'
        '    return HDF_SUCCESS;\n'
        '}\n',
        'audio_base CreateRender pin + tracking',
    )
    src = _rep1(
        src,
        '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)render;\n'
        '    if (r->hwStream) {\n',
        '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)render;\n'
        '    hoa_track_render_del(r);\n'
        '    if (r->hwStream) {\n',
        'audio_base DestroyRender untrack',
    )
    src = _rep1(
        src,
        '    c->bufferSize = hoa_calc_capture_bufsize(&c->attrs);\n'
        '    *capture = &c->vtable;\n'
        '    return HDF_SUCCESS;\n'
        '}\n',
        '    c->bufferSize = hoa_calc_capture_bufsize(&c->attrs);\n'
        '    c->targetInDev = (desc && desc->pins != PIN_VDI_NONE)\n'
        '        ? hoa_in_pin_to_android_dev((uint32_t)desc->pins) : g_hoa_default_in_dev;\n'
        '    hoa_track_capture_add(c);\n'
        '    *capture = &c->vtable;\n'
        '    return HDF_SUCCESS;\n'
        '}\n',
        'audio_base CreateCapture pin + tracking',
    )
    src = _rep1(
        src,
        '    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)capture;\n'
        '    hoa_capture_close_hw(c);\n',
        '    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)capture;\n'
        '    hoa_track_capture_del(c);\n'
        '    hoa_capture_close_hw(c);\n',
        'audio_base DestroyCapture untrack',
    )
    src = _rep1(
        src,
        'static int32_t adp_UpdateAudioRoute(struct IAudioAdapterVdi *self,\n'
        '                                    const struct AudioRouteVdi *route, int32_t *routeHandle)\n'
        '{\n'
        '    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;\n'
        '    (void)route;\n'
        '    if (!a || !routeHandle) return HDF_ERR_INVALID_PARAM;\n'
        '    if (a->nextRouteHandle <= 0) a->nextRouteHandle = 1;\n'
        '    *routeHandle = a->nextRouteHandle++;\n'
        '    return HDF_SUCCESS;\n'
        '}\n',
        'static int32_t adp_UpdateAudioRoute(struct IAudioAdapterVdi *self,\n'
        '                                    const struct AudioRouteVdi *route, int32_t *routeHandle)\n'
        '{\n'
        '    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;\n'
        '    if (!a || !routeHandle) return HDF_ERR_INVALID_PARAM;\n'
        '    if (a->nextRouteHandle <= 0) a->nextRouteHandle = 1;\n'
        '    *routeHandle = a->nextRouteHandle++;\n'
        '    if (route) {\n'
        '        if (route->sinks && route->sinksLen > 0u) {\n'
        '            for (uint32_t i = 0; i < route->sinksLen && i < 8u; ++i) {\n'
        '                if (route->sinks[i].type == 1 && route->sinks[i].ext.device.type != PIN_VDI_NONE) {\n'
        '                    audio_devices_t dev = hoa_out_pin_to_android_dev((uint32_t)route->sinks[i].ext.device.type);\n'
        '                    g_hoa_default_out_dev = dev;\n'
        '                    struct HoaRenderVdi *snap[HOA_MAX_TRACKED_STREAMS];\n'
        '                    pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '                    memcpy(snap, g_hoa_renders, sizeof(snap));\n'
        '                    pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '                    for (int s = 0; s < HOA_MAX_TRACKED_STREAMS; ++s) {\n'
        '                        if (snap[s]) hoa_render_request_route(snap[s], dev);\n'
        '                    }\n'
        '                    hoa_audio_log("UpdateAudioRoute(OUT)", (int)dev);\n'
        '                    break;\n'
        '                }\n'
        '            }\n'
        '        }\n'
        '        if (route->sources && route->sourcesLen > 0u) {\n'
        '            for (uint32_t i = 0; i < route->sourcesLen && i < 8u; ++i) {\n'
        '                if (route->sources[i].type == 1 && route->sources[i].ext.device.type != PIN_VDI_NONE) {\n'
        '                    audio_devices_t dev = hoa_in_pin_to_android_dev((uint32_t)route->sources[i].ext.device.type);\n'
        '                    g_hoa_default_in_dev = dev;\n'
        '                    struct HoaCaptureVdi *snap[HOA_MAX_TRACKED_STREAMS];\n'
        '                    pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '                    memcpy(snap, g_hoa_captures, sizeof(snap));\n'
        '                    pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '                    for (int s = 0; s < HOA_MAX_TRACKED_STREAMS; ++s) {\n'
        '                        if (snap[s]) hoa_capture_request_route(snap[s], dev);\n'
        '                    }\n'
        '                    hoa_audio_log("UpdateAudioRoute(IN)", (int)dev);\n'
        '                    break;\n'
        '                }\n'
        '            }\n'
        '        }\n'
        '    }\n'
        '    return HDF_SUCCESS;\n'
        '}\n',
        'audio_base UpdateAudioRoute dynamic re-routing',
    )
    src = _rep1(
        src,
        'static int32_t adp_SetVoiceVolume(struct IAudioAdapterVdi *self, float volume)\n'
        '{\n'
        '    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;\n'
        '    if (!a) return HDF_ERR_INVALID_PARAM;\n'
        '    a->voiceVolume = volume;\n'
        '    return HDF_SUCCESS;\n'
        '}\n'
        '\n'
        'static int32_t adp_SetExtraParams(struct IAudioAdapterVdi *self, enum AudioExtParamKeyVdi key,\n'
        '                                  const char *condition, const char *value)\n'
        '{\n'
        '    (void)key; (void)condition; (void)value;\n'
        '    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;\n'
        '}\n',
        'static int32_t adp_SetVoiceVolume(struct IAudioAdapterVdi *self, float volume)\n'
        '{\n'
        '    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;\n'
        '    if (!a) return HDF_ERR_INVALID_PARAM;\n'
        '    a->voiceVolume = volume;\n'
        '    struct audio_hw_device *adev = NULL;\n'
        '    pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '    adev = g_hw_adev;\n'
        '    pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '    if (adev && adev->set_voice_volume) {\n'
        '        hoa_warm_musl_tls_slot();\n'
        '        (void)adev->set_voice_volume(adev, volume);\n'
        '    }\n'
        '    return HDF_SUCCESS;\n'
        '}\n'
        '\n'
        'static int32_t adp_SetExtraParams(struct IAudioAdapterVdi *self, enum AudioExtParamKeyVdi key,\n'
        '                                  const char *condition, const char *value)\n'
        '{\n'
        '    (void)key;\n'
        '    if (!self) return HDF_ERR_INVALID_PARAM;\n'
        '    if (condition && strcmp(condition, "hoa_phone_call_scene") == 0 && value) {\n'
        '        struct audio_hw_device *adev = NULL;\n'
        '        pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '        adev = g_hw_adev;\n'
        '        pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '        if (strcmp(value, "in_call") == 0) {\n'
        '            hoa_set_hw_audio_mode(AUDIO_MODE_IN_CALL);\n'
        '            if (adev && adev->set_parameters) {\n'
        '                hoa_warm_musl_tls_slot();\n'
        '                (void)adev->set_parameters(adev, "call_state=2;vsid=297816064");\n'
        '            }\n'
        '        } else if (strcmp(value, "in_comm") == 0) {\n'
        '            hoa_set_hw_audio_mode(AUDIO_MODE_IN_COMMUNICATION);\n'
        '        } else {\n'
        '            if (adev && adev->set_parameters) {\n'
        '                hoa_warm_musl_tls_slot();\n'
        '                (void)adev->set_parameters(adev, "call_state=1;vsid=297816064");\n'
        '            }\n'
        '            hoa_set_hw_audio_mode(AUDIO_MODE_NORMAL);\n'
        '        }\n'
        '        return HDF_SUCCESS;\n'
        '    }\n'
        '    if (value && (strstr(value, "bt_") || strstr(value, "BT_") || strstr(value, "connect=") || strstr(value, "card="))) {\n'
        '        struct audio_hw_device *adev = NULL;\n'
        '        pthread_mutex_lock(&g_hw_audio_mtx);\n'
        '        adev = g_hw_adev;\n'
        '        pthread_mutex_unlock(&g_hw_audio_mtx);\n'
        '        if (adev && adev->set_parameters) {\n'
        '            hoa_warm_musl_tls_slot();\n'
        '            (void)adev->set_parameters(adev, value);\n'
        '        }\n'
        '    }\n'
        '    return HDF_SUCCESS;\n'
        '}\n',
        'audio_base SetVoiceVolume + SetExtraParams PAL bridge',
    )
    src = _rep1(
        src,
        '    if (changed && c->hwStream) {\n'
        '        hoa_capture_close_hw(c);\n'
        '        c->hwOpenAttempted = false;\n'
        '        c->hwReadErrLogged = false;\n'
        '    }\n',
        '    if (changed && c->hwStream) {\n'
        '        hoa_capture_close_hw(c);\n'
        '        c->hwOpenRetries = 0;\n'
        '        c->hwNextRetryNs = 0;\n'
        '        c->hwReadErrLogged = false;\n'
        '    }\n',
        'audio_base capture SetSampleAttributes retry reset',
    )
    src = _rep1(
        src,
        '    c->pacingActive = false;\n'
        '    c->hwReadErrLogged = false;\n'
        '    return HDF_SUCCESS;\n'
        '}\n'
        '\n'
        'static int32_t cap_Stop',
        '    c->pacingActive = false;\n'
        '    c->hwOpenRetries = 0;\n'
        '    c->hwNextRetryNs = 0;\n'
        '    c->hwReadErrLogged = false;\n'
        '    return HDF_SUCCESS;\n'
        '}\n'
        '\n'
        'static int32_t cap_Stop',
        'audio_base capture Start retry reset',
    )
    return src


def compile_audio_base_v43(out: Path) -> bytes:
    cc = b40.NDK / 'aarch64-linux-android34-clang'
    if not cc.exists():
        cc = next(b40.NDK.glob('aarch64-linux-android*-clang'))
    strip = b40.NDK / 'llvm-strip'
    readelf = b40.NDK / 'llvm-readelf'
    libc = b42.L53_LIB64 / 'libc.so'
    b40.check(libc.is_file() and (HMOS7_DIR / 'audio_hal_compat.h').is_file(), 'missing audio base build inputs')
    gen_c = PRIVATE / 'audio_primary_base_v43.gen.c'
    gen_c.write_text(generate_audio_base_v43_source(), encoding='utf-8')
    subprocess.run([
        str(cc), '-std=c11', '-O2', '-fPIC', '-fvisibility=hidden',
        '-fno-stack-protector', '-mno-outline-atomics',
        '-Wall', '-Wextra', '-Wno-unused-function', '-Wno-unused-parameter',
        '-I', str(HMOS7_DIR),
        '-shared', '-nostdlib',
        '-Wl,-z,now', '-Wl,--no-undefined', '-Wl,--pack-dyn-relocs=none',
        '-Wl,--hash-style=both', '-Wl,-z,max-page-size=4096',
        '-Wl,--enable-new-dtags',
        '-Wl,-rpath,/chip_prod/lib64/hybris:/chip_prod/lib64:/vendor/lib64:/system/lib64',
        '-Wl,-soname,libaudio_primary_impl.z.so',
        str(gen_c), str(libc), '-o', str(out),
    ], check=True)
    subprocess.run([str(strip), '--strip-unneeded', str(out)], check=True)
    blob = out.read_bytes()
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[16] == 3 and blob[18] == 183, 'bad audio_base elf')
    b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/tmp/')), 'path leak in audio_base')
    dyn = subprocess.check_output([str(readelf), '-d', '-W', str(out)], text=True)
    b40.check('RELR' not in dyn and 'VERNEED' not in dyn, f'bad audio_base tags:\n{dyn}')
    b40.check('Shared library: [libc.so]' in dyn, 'missing libc.so in audio_base')
    syms = subprocess.check_output([str(readelf), '--dyn-syms', '-W', str(out)], text=True)
    exported = {
        ln.split()[7] for ln in syms.splitlines()
        if len(ln.split()) >= 8 and ln.split()[0].endswith(':') and ln.split()[6] != 'UND'
        and ln.split()[4] in ('GLOBAL', 'WEAK')
    }
    for req in ('AudioManagerCreateIfInstance', 'AudioManagerDestroyIfInstance'):
        b40.check(req in exported, f'missing audio_base export: {req}')
    return blob


def compile_composer_vdi_v43(out: Path) -> bytes:
    """Compile SM8650 HMOS 7 Display Composer VDI (60-symbol: True HDR ColorMode/Dataspace/10-bit/FP16 + LTPO)."""
    src_path = HMOS7_DIR / 'hmos7_composer_vdi_hybris.c'
    b40.check(src_path.is_file(), f'missing {src_path}')
    cc = b40.NDK / 'aarch64-linux-android34-clang'
    if not cc.exists():
        cc = next(b40.NDK.glob('aarch64-linux-android*-clang'))
    strip = b40.NDK / 'llvm-strip'
    readelf = b40.NDK / 'llvm-readelf'
    libc = b42.L53_LIB64 / 'libc.so'
    libcxx = b42.L53_LIB64 / 'libc++.so'
    b40.check(libc.is_file() and libcxx.is_file(), 'missing composer vdi link libs')
    subprocess.run([
        str(cc), '-std=c11', '-O2', '-fPIC', '-fvisibility=hidden',
        '-fno-stack-protector', '-mno-outline-atomics',
        '-Wall', '-Wextra', '-Wno-unused-parameter',
        '-I', str(ROOT / 'tools/vm_lab/hal_v5b'),
        '-shared', '-nostdlib',
        '-Wl,-z,now', '-Wl,--no-undefined', '-Wl,--pack-dyn-relocs=none',
        '-Wl,--hash-style=both', '-Wl,-z,max-page-size=4096',
        '-Wl,--enable-new-dtags',
        '-Wl,-rpath,/chip_prod/lib64/hybris:/system/lib64/chipset-pub-sdk:/system/lib64',
        '-Wl,-soname,libdisplay_composer_vdi_impl.z.so',
        str(src_path), str(libc), str(libcxx), '-o', str(out),
    ], check=True)
    subprocess.run([str(strip), '--strip-unneeded', str(out)], check=True)
    blob = out.read_bytes()
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[16] == 3 and blob[18] == 183, 'bad composer_vdi elf')
    b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/tmp/')), 'path leak in composer_vdi')
    dyn = subprocess.check_output([str(readelf), '-d', '-W', str(out)], text=True)
    b40.check('RELR' not in dyn and 'VERNEED' not in dyn, f'bad composer_vdi tags:\n{dyn}')
    b40.check('Library soname: [libdisplay_composer_vdi_impl.z.so]' in dyn, 'bad composer_vdi soname')
    syms = subprocess.check_output([str(readelf), '--dyn-syms', '-W', str(out)], text=True)
    exported = {
        ln.split()[7] for ln in syms.splitlines()
        if len(ln.split()) >= 8 and ln.split()[0].endswith(':') and ln.split()[6] != 'UND'
        and ln.split()[4] in ('GLOBAL', 'WEAK')
    }
    for req in ('RegHotPlugCallback', 'GetDisplaySupportedColorGamuts', 'SetDisplayColorGamut',
                'GetHDRCapabilityInfos', 'SetDisplayMode', 'SetDisplayModeAsync',
                'SetDisplayBacklight', 'Commit',
                'HoaComposerSetXccMatrix', 'HoaComposerSetColorModeEnhance',
                'HoaComposerSetEyeProtect', 'HoaComposerGetDisplayInfo'):
        b40.check(req in exported, f'missing composer_vdi export: {req}')
    return blob


def compile_bms_oplus_chg(out: Path) -> bytes:
    """Compile pure Apache-2.0 OnePlus 12 oplus_chg_v2 BMS plugin (`libbms_hidl_interface.so`)."""
    cc = b40.NDK / 'aarch64-linux-android34-clang'
    if not cc.exists():
        cc = next(b40.NDK.glob('aarch64-linux-android*-clang'))
    strip = b40.NDK / 'llvm-strip'
    readelf = b40.NDK / 'llvm-readelf'
    libc = b42.L53_LIB64 / 'libc.so'
    b40.check(BMS_OPLUS_SRC.is_file() and OPLUS_CHG_HDR.is_file() and libc.is_file(),
              'missing bms_oplus_chg build inputs')
    subprocess.run([
        str(cc), '-std=c11', '-O2', '-fPIC', '-fvisibility=hidden',
        '-fno-stack-protector', '-mno-outline-atomics',
        '-Wall', '-Wextra', '-Werror',
        '-I', str(HMOS7_DIR),
        '-shared', '-nostdlib',
        '-Wl,-z,now', '-Wl,--no-undefined', '-Wl,--pack-dyn-relocs=none',
        '-Wl,--hash-style=both', '-Wl,-z,max-page-size=4096',
        '-Wl,--enable-new-dtags',
        '-Wl,-rpath,/vendor/lib64:/system/lib64',
        '-Wl,-soname,libbms_hidl_interface.so',
        str(BMS_OPLUS_SRC), str(libc), '-o', str(out),
    ], check=True)
    subprocess.run([str(strip), '--strip-unneeded', str(out)], check=True)
    blob = out.read_bytes()
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[16] == 3 and blob[18] == 183, 'bad bms_oplus elf')
    b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/tmp/')), 'path leak in bms_oplus')
    dyn = subprocess.check_output([str(readelf), '-d', '-W', str(out)], text=True)
    b40.check('RELR' not in dyn and 'VERNEED' not in dyn, f'bad bms_oplus tags:\n{dyn}')
    b40.check('Library soname: [libbms_hidl_interface.so]' in dyn, 'bad bms_oplus soname')
    b40.check('Shared library: [libc.so]' in dyn, 'missing libc.so in bms_oplus')
    syms = subprocess.check_output([str(readelf), '--dyn-syms', '-W', str(out)], text=True)
    exported = {
        ln.split()[7] for ln in syms.splitlines()
        if len(ln.split()) >= 8 and ln.split()[0].endswith(':') and ln.split()[6] != 'UND'
        and ln.split()[4] in ('GLOBAL', 'WEAK')
    }
    for req in ('PowerHidlGetState', 'PowerHidlSetState', 'PowerHidlFactoryTest'):
        b40.check(req in exported, f'missing bms_oplus export: {req}')
    return blob


def compile_gnss_bridge(out: Path) -> bytes:
    """Compile Android bionic hoa_gnss_bridge (IGnss V3 AIDL <-> @hoa_gnss_bridge)."""
    cc = b40.NDK / 'aarch64-linux-android34-clang'
    if not cc.exists():
        cc = next(b40.NDK.glob('aarch64-linux-android*-clang'))
    strip = b40.NDK / 'llvm-strip'
    readelf = b40.NDK / 'llvm-readelf'
    b40.check(GNSS_BRIDGE_SRC.is_file() and GNSS_PROTO_HDR.is_file(), 'missing gnss bridge inputs')
    subprocess.run([
        str(cc), '-std=c11', '-O2', '-fPIE', '-pie',
        '-Wall', '-Wextra', '-Werror',
        '-I', str(HMOS7_DIR),
        str(GNSS_BRIDGE_SRC), '-ldl', '-o', str(out),
    ], check=True)
    subprocess.run([str(strip), '--strip-unneeded', str(out)], check=True)
    blob = out.read_bytes()
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[16] == 3 and blob[18] == 183, 'bad gnss_bridge elf')
    b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/tmp/')), 'path leak in gnss_bridge')
    dyn = subprocess.check_output([str(readelf), '-d', '-W', str(out)], text=True)
    b40.check('Shared library: [libdl.so]' in dyn and 'Shared library: [libc.so]' in dyn,
              f'unexpected gnss_bridge NEEDED:\n{dyn}')
    return blob


def compile_bt_bridge(out: Path) -> bytes:
    """Compile Android bionic hoa_bt_bridge (WCN7850 libbt-hidlclient.so <-> @hoa_bt_bridge)."""
    cc = b40.NDK / 'aarch64-linux-android34-clang'
    if not cc.exists():
        cc = next(b40.NDK.glob('aarch64-linux-android*-clang'))
    strip = b40.NDK / 'llvm-strip'
    readelf = b40.NDK / 'llvm-readelf'
    b40.check(BT_BRIDGE_SRC.is_file() and BT_PROTO_HDR.is_file(), 'missing bt bridge inputs')
    subprocess.run([
        str(cc), '-std=c11', '-O2', '-fPIE', '-pie',
        '-Wall', '-Wextra', '-Werror',
        '-I', str(HMOS7_DIR),
        str(BT_BRIDGE_SRC), '-ldl', '-o', str(out),
    ], check=True)
    subprocess.run([str(strip), '--strip-unneeded', str(out)], check=True)
    blob = out.read_bytes()
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[16] == 3 and blob[18] == 183, 'bad bt_bridge elf')
    b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/tmp/')), 'path leak in bt_bridge')
    dyn = subprocess.check_output([str(readelf), '-d', '-W', str(out)], text=True)
    b40.check('Shared library: [libdl.so]' in dyn and 'Shared library: [libc.so]' in dyn,
              f'unexpected bt_bridge NEEDED:\n{dyn}')
    return blob


def compile_camera_bridge(out: Path) -> bytes:
    """Compile Android bionic hoa_camera_bridge (SM8650 vendor_qti/0 AIDL <-> @hoa_camera_bridge)."""
    cc = b40.NDK / 'aarch64-linux-android34-clang'
    if not cc.exists():
        cc = next(b40.NDK.glob('aarch64-linux-android*-clang'))
    strip = b40.NDK / 'llvm-strip'
    readelf = b40.NDK / 'llvm-readelf'
    b40.check(CAMERA_BRIDGE_SRC.is_file() and CAMERA_PROTO_HDR.is_file(), 'missing camera bridge inputs')
    subprocess.run([
        str(cc), '-std=c11', '-O2', '-fPIE', '-pie',
        '-Wall', '-Wextra', '-Werror',
        '-I', str(HMOS7_DIR),
        str(CAMERA_BRIDGE_SRC), '-ldl', '-lm', '-o', str(out),
    ], check=True)
    subprocess.run([str(strip), '--strip-unneeded', str(out)], check=True)
    blob = out.read_bytes()
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[16] == 3 and blob[18] == 183, 'bad camera_bridge elf')
    b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/tmp/')), 'path leak in camera_bridge')
    dyn = subprocess.check_output([str(readelf), '-d', '-W', str(out)], text=True)
    b40.check('Shared library: [libdl.so]' in dyn and 'Shared library: [libc.so]' in dyn,
              f'unexpected camera_bridge NEEDED:\n{dyn}')
    return blob


def compile_ril_bridge(out: Path) -> bytes:
    """Compile Android bionic hoa_ril_bridge (SM8650 QRTR QMI <-> @hoa_ril_bridge)."""
    cc = b40.NDK / 'aarch64-linux-android34-clang'
    if not cc.exists():
        cc = next(b40.NDK.glob('aarch64-linux-android*-clang'))
    strip = b40.NDK / 'llvm-strip'
    readelf = b40.NDK / 'llvm-readelf'
    b40.check(RIL_BRIDGE_SRC.is_file() and RIL_PROTO_HDR.is_file(), 'missing ril bridge inputs')
    subprocess.run([
        str(cc), '-std=c11', '-O2', '-fPIE', '-pie',
        '-Wall', '-Wextra', '-Werror',
        '-I', str(HMOS7_DIR),
        str(RIL_BRIDGE_SRC), '-ldl', '-o', str(out),
    ], check=True)
    subprocess.run([str(strip), '--strip-unneeded', str(out)], check=True)
    blob = out.read_bytes()
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[16] == 3 and blob[18] == 183, 'bad ril_bridge elf')
    b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/tmp/')), 'path leak in ril_bridge')
    dyn = subprocess.check_output([str(readelf), '-d', '-W', str(out)], text=True)
    b40.check('Shared library: [libdl.so]' in dyn and 'Shared library: [libc.so]' in dyn,
              f'unexpected ril_bridge NEEDED:\n{dyn}')
    return blob


def v43_hmos_init_script(mode: str) -> bytes:
    """Build v43 persistent HarmonyOS 7.0.0.111 init script (`prod` or `diag`)."""
    b40.check(mode in ('prod', 'diag'), f'bad mode: {mode}')
    sc = b41.v41_script('r16').decode()

    # 0. Match hb_v42_run's `export HOA_V42=persistent`
    sc = _rep1(
        sc,
        '[ "$$" = 1 ] && [ "$HOA_V40" = ram-only ] || exit 1\n',
        '[ "$$" = 1 ] && [ "$HOA_V42" = persistent ] || exit 1\n',
        'pid1 HOA_V42 persistent guard',
    )

    # 0b. v43r28: Fallback `oh_sn` matches configured `HMOS_FIXED_SN` (synthetic by
    # default; never reads the OnePlus 12 mainboard serial from `/proc/bootconfig` or
    # `WAFFLEHMOS601`). In normal boots `HMOS_HW_ARGS` already puts `sn=<HMOS_FIXED_SN>`
    # on the real kernel `/proc/cmdline`, which survives HMOS 7 init's `MountBasicFs`
    # procfs remount (`gid=3009,hidepid=2`) with zero race and zero post-switch_root helper.
    sc = _rep1(
        sc,
        '    oh_sn="$(sed -n \'s/^androidboot\\.serialno = "\\(.*\\)"$/\\1/p\' /proc/bootconfig 2>/dev/null | tail -n 1)"\n'
        '    [ -n "$oh_sn" ] || oh_sn="WAFFLEHMOS601"\n',
        f'    oh_sn="{HMOS_FIXED_SN}"\n',
        'v43r28 fixed ohos.boot.sn',
    )

    wd_timer = 180 if mode == 'prod' else 240
    # 1. Health-gated watchdog -> android
    sc = _rep1(
        sc,
        'HOA_TIMER=240\n'
        'HOA_WD_TARGET=android\n',
        f'HOA_TIMER={wd_timer}\n'
        'HOA_WD_TARGET=android\n',
        'timer/target vars',
    )
    sc = _rep1(
        sc,
        '/bin/hoa_watchdog --timer 240 --target android --run-dir "$HOA_RUN_DIR" &\n'
        'v40_wd=$!\n'
        'for wait_tick in 1 2 3 4 5; do\n'
        '    grep -q \'^state=armed .*target=android \' "$HOA_RUN_DIR/watchdog.status" 2>/dev/null && break\n'
        '    sleep 1\n'
        'done\n'
        'kill -0 "$v40_wd" && grep -q \'^state=armed .*target=android \' "$HOA_RUN_DIR/watchdog.status" || exit 1\n'
        'pmsg "v40 selected=hmos-ram watchdog=armed timer=240"\n',
        f'/bin/hoa_watchdog --timer {wd_timer} --target android --run-dir "$HOA_RUN_DIR" &\n'
        'v43_wd=$!\n'
        'echo "$v43_wd" > "$HOA_RUN_DIR/watchdog.pid" 2>/dev/null || true\n'
        'for wait_tick in 1 2 3 4 5; do\n'
        '    grep -q \'^state=armed .*target=android \' "$HOA_RUN_DIR/watchdog.status" 2>/dev/null && break\n'
        '    sleep 1\n'
        'done\n'
        'kill -0 "$v43_wd" && grep -q \'^state=armed .*target=android \' "$HOA_RUN_DIR/watchdog.status" || exit 1\n'
        f'pmsg "v43 mode={mode} selected=hmos7-persist watchdog=health-gated timer={wd_timer} target=android"\n',
        'watchdog launch',
    )

    # 2. USB debug gadget / debugd / observer handling
    if mode == 'prod':
        sc = _rep1(
            sc,
            'setup_usb_debug_gadget\n'
            '\n'
            'start_debugd() {\n'
            '    if [ -x /bin/hoa_debugd ]; then\n'
            '        (\n'
            '            trap \'\' HUP INT TERM\n'
            '            while [ ! -f "${HOA_RUN_DIR}/stop_debugd" ]; do\n'
            '                /bin/hoa_debugd --port 0 --tty /dev/ttyGS0 --run-dir "$HOA_RUN_DIR" >/dev/null 2>&1 &\n'
            '                echo "$!" > "${HOA_RUN_DIR}/debugd.pid"\n'
            '                wait "$!"\n'
            '                rc=$?\n'
            '                echo "hoa_debugd exited rc=${rc} up=$(cut -d\' \' -f1 /proc/uptime 2>/dev/null || echo 0)" >> "${HOA_RUN_DIR}/debugd_supervisor.log" 2>/dev/null || true\n'
            '                [ -f "${HOA_RUN_DIR}/stop_debugd" ] && break\n'
            '                sleep 1\n'
            '            done\n'
            '        ) &\n'
            '        HOA_DEBUGD_PID="$!"\n'
            '        pmsg "hoa_debugd supervisor started pid=${HOA_DEBUGD_PID}"\n'
            '    fi\n'
            '}\n'
            'start_debugd\n'
            '\n'
            'rescue_loop() {\n'
            '    pmsg "RESCUE_HOLD reason=$1 (hoa_debugd + hoa_watchdog remain active)"\n'
            '    echo "rescue:$1" > "${HOA_RUN_DIR}/stage" 2>/dev/null || true\n'
            '    while true; do\n'
            '        if [ -n "$HOA_DEBUGD_PID" ] && ! kill -0 "$HOA_DEBUGD_PID" 2>/dev/null; then\n'
            '            start_debugd\n'
            '        fi\n'
            '        sleep 5\n'
            '    done\n'
            '}\n'
            '\n'
            '[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r21_port_mismatch"\n'
            '[ -f /hoa_boot_events_v41r12.ko ] && insmod /hoa_boot_events_v41r12.ko 2>/dev/null || rescue_loop "v41_observer_failed"\n'
            'pmsg "r5 observer=ready"\n',
            '# v43-prod: zero unauthenticated USB debug gadget, zero hoa_debugd, zero observer .ko\n'
            'force_usb_peripheral_role\n'
            'command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true\n'
            'restore_dev_perms\n'
            'ip link set lo up 2>/dev/null || true\n'
            '\n'
            'rescue_loop() {\n'
            '    pmsg "V43_PROD_RESCUE_REBOOT reason=$1"\n'
            '    echo "rescue:$1" > "${HOA_RUN_DIR}/stage" 2>/dev/null || true\n'
            '    sleep 8\n'
            '    [ -x /bin/hb_reboot ] && /bin/hb_reboot normal\n'
            '    while true; do sleep 5; done\n'
            '}\n',
            'prod remove debugd/observer',
        )
        # v43r9-prod: do NOT let inherited v40 hoa.keep_debug_usb over-mount init.usb.configfs.cfg
        # or force sys.usb.configfs=0; mask ONLY Kirin legacy USB configs with empty jobs.
        sc = _rep1(
            sc,
            'if [ "$(cmdline_param hoa.keep_debug_usb 1)" = "1" ]; then\n'
            '    printf \'{"jobs":[{"name":"init","cmds":["setparam sys.usb.configfs 0","setparam persist.hdc.mode.usb disable","setparam persist.hdc.mode.tcp disable"]}]}\\n\' > /root/tmp/.hoa_xattr/.ohos_usb_keepdbg.cfg\n'
            '    chmod 0644 /root/tmp/.hoa_xattr/.ohos_usb_keepdbg.cfg\n'
            '    /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 /root/tmp/.hoa_xattr/.ohos_usb_keepdbg.cfg || rescue_loop "usb_cfg_con"\n'
            '    for ousb in \\\n'
            '        /root/vendor/etc/init/init.usb.configfs.cfg \\\n'
            '        /root/vendor/etc/init/init.hw_usb.cfg \\\n'
            '        /root/vendor/etc/init.kirin9000s.usb.cfg \\\n'
            '        /root/vendor/etc/init.product.phone.usb.cfg; do\n'
            '        [ -f "$ousb" ] && bind_xattr_ro /root/tmp/.hoa_xattr/.ohos_usb_keepdbg.cfg "$ousb" 2>/dev/null || true\n'
            '    done\n'
            '    # v40r5: omit stale pre-switch_root devtmpfs chmod loop (prevents u:r:kernel device AVC flood).\n'
            'fi\n',
            '# v43r9-prod: keep SM8650 init.waffle.usb.cfg on init.usb.configfs.cfg; mask ONLY Kirin legacy USB cfgs.\n'
            'for ousb in \\\n'
            '    /root/vendor/etc/init/init.hw_usb.cfg \\\n'
            '    /root/vendor/etc/init/usb_port.cfg \\\n'
            '    /root/vendor/etc/init/usb_port_set_mode.cfg \\\n'
            '    /root/vendor/etc/init.kirin9000s.usb.cfg \\\n'
            '    /root/vendor/etc/init.product.phone.usb.cfg; do\n'
            '    [ -f "$ousb" ] && bind_xattr_ro /root/tmp/.hoa_xattr/.empty_cfg.json "$ousb" 2>/dev/null || true\n'
            'done\n',
            'prod preserve init.waffle.usb.cfg over legacy keep_debug_usb',
        )
        sc = _rep1(
            sc,
            ': > "${HOA_RUN_DIR}/v41r16_ready"\n'
            'pmsg "r5 window=begin"\n'
            'sleep 4\n'
            ': > "${HOA_RUN_DIR}/stop_debugd"\n'
            'dpid="$(cat "${HOA_RUN_DIR}/debugd.pid" 2>/dev/null || true)"\n'
            '[ -n "$dpid" ] && kill "$dpid" 2>/dev/null || true\n'
            'pmsg "r5 debugd=stopped"\n',
            ': > "${HOA_RUN_DIR}/v43_prod_ready"\n'
            'pmsg "v43 prod pre_switch=ready"\n',
            'prod ready marker',
        )
    else:
        sc = _rep1(
            sc,
            '[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r21_port_mismatch"\n'
            '[ -f /hoa_boot_events_v41r12.ko ] && insmod /hoa_boot_events_v41r12.ko 2>/dev/null || rescue_loop "v41_observer_failed"\n'
            'pmsg "r5 observer=ready"\n',
            'pmsg "v43_diag acm0_ready_no_wdt_ko"\n',
            'diag drop observer ko',
        )
        sc = _rep1(
            sc,
            ': > "${HOA_RUN_DIR}/v41r16_ready"\n'
            'pmsg "r5 window=begin"\n'
            'sleep 4\n',
            ': > "${HOA_RUN_DIR}/v43_diag_ready"\n'
            'pmsg "v43_diag pre_switch=ready"\n',
            'diag ready marker',
        )
        # Keep USB ACM gadget alive during diag verification
        sc = _rep1(
            sc,
            '        /root/vendor/etc/init/init.hw_usb.cfg \\\n',
            '        /root/vendor/etc/init/init.hw_usb.cfg \\\n'
            '        /root/vendor/etc/init/usb_port.cfg \\\n'
            '        /root/vendor/etc/init/usb_port_set_mode.cfg \\\n',
            'diag mask hmos7 usb_port cfg',
        )

    # 2b. Map my_region & my_manifest RO from super so MPSS rmt_storage dynamically
    #     receives this device's exact sar_regionmark & oplus_nv_id without hardcoding,
    #     and keep ONLY oplus_network_rf_cable_monitor.ko un-zeroed for /proc/oplus_rf/rf_cable.
    sc = _rep1(
        sc,
        'vendor_dlkm,system_dlkm,my_product || rescue_loop "dynparts_failed"\n',
        'vendor_dlkm,system_dlkm,my_product,my_region,my_manifest || rescue_loop "dynparts_failed"\n',
        'add my_region and my_manifest RO to hoa_dynparts',
    )
    sc = _rep1(
        sc,
        'if [ -b "/dev/mapper/my_product${slot}" ] && [ -d "${ANDROID_ROOT}/my_product" ]; then\n'
        '    mount_ro_opt "/dev/mapper/my_product${slot}" "${ANDROID_ROOT}/my_product" "" || true\n'
        'fi\n',
        'if [ -b "/dev/mapper/my_product${slot}" ] && [ -d "${ANDROID_ROOT}/my_product" ]; then\n'
        '    mount_ro_opt "/dev/mapper/my_product${slot}" "${ANDROID_ROOT}/my_product" "" || true\n'
        'fi\n'
        ': > "${HOA_RUN_DIR}/oplus_radio.env" 2>/dev/null || true\n'
        'for rop_name in my_region my_manifest; do\n'
        '    rop_dev="/dev/mapper/${rop_name}${slot}"\n'
        '    rop_mnt="/mnt/hoa_${rop_name}"\n'
        '    if [ -b "$rop_dev" ] && mount_ro_opt "$rop_dev" "$rop_mnt" ""; then\n'
        '        if [ -r "${rop_mnt}/build.prop" ]; then\n'
        '            awk -F= \'\n'
        '                $1 == "ro.vendor.oplus.radio.sar_regionmark" ||\n'
        '                $1 == "ro.vendor.oplus.regionmark" ||\n'
        '                $1 == "ro.vendor.oplus.radio.carrier_detect_mode" ||\n'
        '                $1 == "ro.build.oplus_nv_id" {\n'
        '                    gsub(/[\\r\\n]/, "", $2);\n'
        '                    if ($2 ~ /^[A-Za-z0-9_.-]+$/) print $1 "=" $2;\n'
        '                }\n'
        '            \' "${rop_mnt}/build.prop" >> "${HOA_RUN_DIR}/oplus_radio.env" 2>/dev/null || true\n'
        '        fi\n'
        '        umount "$rop_mnt" 2>/dev/null || true\n'
        '        rmdir "$rop_mnt" 2>/dev/null || true\n'
        '    fi\n'
        'done\n'
        'pmsg "stage=2 v43_oplus_radio_props count=$(wc -l < "${HOA_RUN_DIR}/oplus_radio.env" 2>/dev/null | tr -cd \'0-9\')"\n',
        'extract whitelisted Oplus radio props RO from my_region/my_manifest',
    )
    sc = _rep1(
        sc,
        '    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/dmesg_dumper.ko; do\n'
        '    [ -f "$bad_ko" ] && mount -o bind,ro /root/mnt/.empty_stub "$bad_ko" 2>/dev/null || true\n'
        'done\n',
        '    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/dmesg_dumper.ko; do\n'
        '    [ "${bad_ko##*/}" = "oplus_network_rf_cable_monitor.ko" ] && continue\n'
        '    [ -f "$bad_ko" ] && mount -o bind,ro /root/mnt/.empty_stub "$bad_ko" 2>/dev/null || true\n'
        'done\n',
        'preserve oplus_network_rf_cable_monitor.ko while masking all other oplus_network_*.ko',
    )

    # 3. Stage 2: Mount persistent 80 GiB PARTNAME=hmos_data (/dev/block/sda15) RW at /mnt/hmos_data
    #    with quota+zstd, attach 4 RO loop devices for HarmonyOS 7.0.0.111 images inside
    #    /mnt/hmos_data/hmos7_ro/, lock hmos7_ro (0700 root:root + FS_IMMUTABLE_FL + system_file),
    #    and keep hmos6_chip_prod_b + Android _b RO from super.
    hmos7_stage2 = """# v43 Stage 2: Mount persistent 80 GiB PARTNAME=hmos_data (/dev/block/sda15) RW
# with usrquota/grpquota/prjquota, attach 4 RO loop devices for HarmonyOS 7.0.0.111
# from /mnt/hmos_data/hmos7_ro/, protect hmos7_ro immutable, and move /mnt/hmos_data -> /root/data.
# NEVER touches Android userdata (sda14) or super/GPT. ZERO formatting code.
find_hmos_data_dev() {
    for ue in /sys/block/sd*/sd*/uevent; do
        [ -f "$ue" ] || continue
        if grep -q '^PARTNAME=hmos_data$' "$ue" 2>/dev/null; then
            devn="$(sed -n 's/^DEVNAME=//p' "$ue" | head -n 1)"
            sz512="$(cat "${ue%/uevent}/size" 2>/dev/null | tr -cd '0-9')"
            if [ -b "/dev/$devn" ] && [ -n "$sz512" ] && [ "$sz512" -ge 159383552 ]; then
                mkdir -p /dev/block 2>/dev/null || true
                [ -b "/dev/block/$devn" ] || cp -a "/dev/$devn" "/dev/block/$devn" 2>/dev/null || true
                if [ -b "/dev/block/$devn" ]; then
                    echo "/dev/block/$devn"
                else
                    echo "/dev/$devn"
                fi
                return 0
            fi
        fi
    done
    return 1
}

HMOS_DATA_DEV="$(find_hmos_data_dev)" || rescue_loop "v43_hmos_data_not_found"
mkdir -p /mnt/hmos_data 2>/dev/null || true
[ -w /sys/fs/f2fs/features/may_compress ] && echo 1 > /sys/fs/f2fs/features/may_compress 2>/dev/null || true
[ -w /sys/fs/f2fs/features/may_set_compr_fl ] && echo 1 > /sys/fs/f2fs/features/may_set_compr_fl 2>/dev/null || true

if ! mount -t f2fs -o rw,nosuid,nodev,noatime,lazytime,usrquota,grpquota,prjquota,compress_layout=fixed-input,compress_mode=fs,compress_algorithm=zstd:6,compress_log_size=3,compress_chksum,compress_extension=*,nocompress_extension=jpg,nocompress_extension=jpeg,nocompress_extension=png,nocompress_extension=webp,nocompress_extension=mp4,nocompress_extension=mp3,nocompress_extension=ogg,nocompress_extension=zip "$HMOS_DATA_DEV" /mnt/hmos_data 2>/dev/null; then
    if ! mount -t f2fs -o rw,nosuid,nodev,noatime,lazytime,usrquota,grpquota,prjquota "$HMOS_DATA_DEV" /mnt/hmos_data 2>/dev/null; then
        mount -t f2fs -o rw,nosuid,nodev,noatime,lazytime "$HMOS_DATA_DEV" /mnt/hmos_data || rescue_loop "v43_hmos_data_mount_failed"
    fi
fi
grep -q "^${HMOS_DATA_DEV} /mnt/hmos_data f2fs rw," /proc/mounts || rescue_loop "v43_hmos_data_verify_failed"

for img in system.img vendor.img sys_prod.img cust.img; do
    [ -f "/mnt/hmos_data/hmos7_ro/${img}" ] || rescue_loop "v43_missing_${img}"
done
# Lock hmos7_ro RO images against accidental deletion/modification from HarmonyOS 7 userspace
chown 0:0 /mnt/hmos_data/hmos7_ro /mnt/hmos_data/hmos7_ro/*.img 2>/dev/null || true
chmod 0700 /mnt/hmos_data/hmos7_ro 2>/dev/null || true
chmod 0400 /mnt/hmos_data/hmos7_ro/*.img 2>/dev/null || true
/bin/stage_con --setcon u:object_r:system_file:s0 /mnt/hmos_data/hmos7_ro 2>/dev/null || true
for img in system.img vendor.img sys_prod.img cust.img; do
    /bin/stage_con --setcon u:object_r:system_file:s0 "/mnt/hmos_data/hmos7_ro/${img}" 2>/dev/null || true
    /bin/hmos7_loop --protect "/mnt/hmos_data/hmos7_ro/${img}" 2>/dev/null || true
done
/bin/hmos7_loop --protect /mnt/hmos_data/hmos7_ro 2>/dev/null || true

P_SYS="$(/bin/hmos7_loop 10 /mnt/hmos_data/hmos7_ro/system.img)"   || rescue_loop "v43_loop_sys"
P_VND="$(/bin/hmos7_loop 11 /mnt/hmos_data/hmos7_ro/vendor.img)"   || rescue_loop "v43_loop_vnd"
P_SPR="$(/bin/hmos7_loop 12 /mnt/hmos_data/hmos7_ro/sys_prod.img)" || rescue_loop "v43_loop_spr"
P_CST="$(/bin/hmos7_loop 13 /mnt/hmos_data/hmos7_ro/cust.img)"     || rescue_loop "v43_loop_cst"
P_CPR="$(resolve_part hmos6_chip_prod chip_prod)"                  || rescue_loop "missing_hmos6_chip_prod"
pmsg "stage=2 v43_hmos7_loops_ok dev=${HMOS_DATA_DEV} sys=${P_SYS} vnd=${P_VND} spr=${P_SPR} cst=${P_CST} cpr=${P_CPR}"
"""
    sc = _rep1(
        sc,
        'P_SYS="$(resolve_part hmos6_system ohos_system)"       || rescue_loop "missing_hmos6_system"\n'
        'P_VND="$(resolve_part hmos6_vendor ohos_vendor)"       || rescue_loop "missing_hmos6_vendor"\n'
        'P_SPR="$(resolve_part hmos6_sys_prod sys_prod)"        || rescue_loop "missing_hmos6_sys_prod"\n'
        'P_CPR="$(resolve_part hmos6_chip_prod chip_prod)"      || rescue_loop "missing_hmos6_chip_prod"\n'
        'P_CST="$(resolve_part hmos6_cust cust)"                || P_CST=""\n',
        hmos7_stage2,
        'stage 2 hmos7 persistent sda15 + RO loops',
    )

    # 3b. Fix Linux 6.1 EROFS cross-block inline symlink bug (nid 127 /lib -> /system/lib)
    sc = _rep1(
        sc,
        'mkdir -p /root/android /root/apex /root/vendor /root/sys_prod /root/chip_prod /root/cust /root/data /root/mnt /root/storage /root/proc /root/sys /root/dev /root/tmp 2>/dev/null || true\n',
        'mkdir -p /root/android /root/apex /root/vendor /root/sys_prod /root/chip_prod /root/cust /root/data /root/mnt /root/storage /root/proc /root/sys /root/dev /root/tmp 2>/dev/null || true\n'
        'rm -f /root/lib /root/bin /root/etc /root/chipset /root/usr /root/init 2>/dev/null || true\n'
        'ln -s /system/lib /root/lib\n'
        'ln -s /system/bin /root/bin\n'
        'ln -s /system/etc /root/etc\n'
        'ln -s /vendor /root/chipset\n'
        'ln -s /system/usr /root/usr\n'
        'ln -s /system/bin/init /root/init\n'
        '[ "$(readlink /root/lib 2>/dev/null)" = "/system/lib" ] && [ -e /root/system/lib/ld-musl-aarch64.so.1 ] || rescue_loop "v43_ld_musl_missing"\n',
        'fix /root/lib cross-block symlink',
    )

    # 4. Move single-superblock /mnt/hmos_data -> /root/data + root metadata & HUKS 3510 guard
    persist_move_block = """# v43: move persistent 80 GiB F2FS sda15 from /mnt/hmos_data -> /root/data (single superblock, full quota).
mkdir -p /root/data /root/tmp /root/run/hoa_debug 2>/dev/null || true
mount -t tmpfs -o nosuid,nodev,mode=1777,size=64M tmpfs /root/tmp 2>/dev/null || true
mount --bind "$HOA_RUN_DIR" /root/run/hoa_debug 2>/dev/null || true

mount --move /mnt/hmos_data /root/data || rescue_loop "v43_move_hmos_data_failed"
grep -q "^${HMOS_DATA_DEV} /root/data f2fs rw," /proc/mounts || rescue_loop "v43_root_data_verify_failed"
meta_out="$(/bin/hmos_data_meta 2>&1)" || { pmsg "v43 meta_err_${meta_out}"; rescue_loop "v43_hmos_data_meta_failed"; }
for hdir in \\
    "/root/data/service:0:0:0711:u:object_r:data_service_file:s0" \\
    "/root/data/service/el1:0:0:0711:u:object_r:data_service_el1_file:s0" \\
    "/root/data/service/el1/public:0:0:0711:u:object_r:data_service_el1_file:s0" \\
    "/root/data/service/el1/public/huks_service:3510:3510:0711:u:object_r:data_service_el1_public_huksService_file:s0" \\
    "/root/data/service/el1/public/huks_service/maindata:3510:3510:0711:u:object_r:data_service_el1_public_huksService_file:s0"; do
    hp="${hdir%%:*}"; hr="${hdir#*:}"
    hu="${hr%%:*}"; hr="${hr#*:}"
    hg="${hr%%:*}"; hr="${hr#*:}"
    hm="${hr%%:*}"; hc="${hr#*:}"
    if [ ! -d "$hp" ]; then
        mkdir -p "$hp" 2>/dev/null || true
        chown "${hu}:${hg}" "$hp" 2>/dev/null || true
        chmod "$hm" "$hp" 2>/dev/null || true
        /bin/stage_con --setcon "$hc" "$hp" 2>/dev/null || true
    fi
done
for hkf in /root/data/service/el1/public/huks_service/maindata/lab_*; do
    [ -f "$hkf" ] && chown 3510:3510 "$hkf" 2>/dev/null || true
done
for ldir in \\
    "/root/data/service/el1/public/location:1021:1021:0711:u:object_r:data_service_el1_file:s0" \\
    "/root/data/service/el1/public/location/cccs_grs:1021:1021:0700:u:object_r:data_service_el1_file:s0" \\
    "/root/data/service/el1/public/location/cccs_grs/router:1021:1021:0700:u:object_r:data_service_el1_file:s0" \\
    "/root/data/service/el1/public/location/cccs_grs/cache:1021:1021:0700:u:object_r:data_service_el1_file:s0"; do
    lp="${ldir%%:*}"; lr="${ldir#*:}"
    lu="${lr%%:*}"; lr="${lr#*:}"
    lg="${lr%%:*}"; lr="${lr#*:}"
    lm="${lr%%:*}"; lc="${lr#*:}"
    if [ ! -d "$lp" ]; then
        mkdir -p "$lp" 2>/dev/null || true
        chown "${lu}:${lg}" "$lp" 2>/dev/null || true
        chmod "$lm" "$lp" 2>/dev/null || true
        /bin/stage_con --setcon "$lc" "$lp" 2>/dev/null || true
    fi
done
if [ -f /hoa_grs_route_config.json ] && [ ! -s /root/data/service/el1/public/location/cccs_grs/router/grs_app_global_route_config.json ]; then
    cp -f /hoa_grs_route_config.json /root/data/service/el1/public/location/cccs_grs/router/grs_app_global_route_config.json 2>/dev/null || true
    chown 1021:1021 /root/data/service/el1/public/location/cccs_grs/router/grs_app_global_route_config.json 2>/dev/null || true
    chmod 0644 /root/data/service/el1/public/location/cccs_grs/router/grs_app_global_route_config.json 2>/dev/null || true
    /bin/stage_con --setcon u:object_r:data_service_el1_file:s0 /root/data/service/el1/public/location/cccs_grs/router/grs_app_global_route_config.json 2>/dev/null || true
fi
mkdir -p /root/data/service/el1/public/videoprocessingservice 2>/dev/null || true
chown 1013:1013 /root/data/service/el1/public/videoprocessingservice 2>/dev/null || true
chmod 0711 /root/data/service/el1/public/videoprocessingservice 2>/dev/null || true
/bin/stage_con --setcon u:object_r:data_service_el1_file:s0 /root/data/service/el1/public/videoprocessingservice 2>/dev/null || true
mkdir -p /root/data/vendor /root/data/vendor/harmonyboot 2>/dev/null || true
chown 0:0 /root/data/vendor 2>/dev/null || true
chmod 0771 /root/data/vendor 2>/dev/null || true
/bin/stage_con --setcon u:object_r:data_vendor:s0 /root/data/vendor 2>/dev/null || true
chown 0:1000 /root/data/vendor/harmonyboot 2>/dev/null || true
chmod 1777 /root/data/vendor/harmonyboot 2>/dev/null || true
/bin/stage_con --setcon u:object_r:harmonyboot_switch_file:s0 /root/data/vendor/harmonyboot 2>/dev/null || true
echo "$HMOS_DATA_DEV" > "${HOA_RUN_DIR}/hmos_data_dev" 2>/dev/null || true
echo "$meta_out" > "${HOA_RUN_DIR}/hmos_data_meta" 2>/dev/null || true
pmsg "v43 data=persistent_hmos7 dev=${HMOS_DATA_DEV} ${meta_out}"
"""
    sc = _rep1(
        sc,
        '# Never resolve a physical data partition.\n'
        'mkdir -p /root/data /root/tmp /root/run/hoa_debug 2>/dev/null || true\n'
        'mount -t tmpfs -o nosuid,nodev,mode=1777,size=64M tmpfs /root/tmp 2>/dev/null || true\n'
        'mount --bind "$HOA_RUN_DIR" /root/run/hoa_debug 2>/dev/null || true\n'
        '\n'
        '/bin/ram_data || rescue_loop "v40_memfd_mount_failed"\n'
        'grep -q \'^/dev/hoa40-loop[0-9]* /root/data f2fs rw,\' /proc/mounts || rescue_loop "v40_memfd_check_failed"\n'
        'pmsg "v40 data=memfd f2fs fresh"\n',
        persist_move_block,
        'move persistent sda15 to /root/data',
    )

    # 5. Mask untrimmed HwAIEngine to save boot time/RAM
    sc = _rep1(
        sc,
        '    /root/sys_prod/app/RemoteController; do\n',
        '    /root/sys_prod/app/RemoteController \\\n'
        '    /root/sys_prod/app/HwAIEngine; do\n',
        'mask HwAIEngine',
    )

    # 6. HarmonyOS 7 HAL & passthrough/indirect overlays + UserAuth V4.1 + Audio HDI 6.1 + musl ini
    sc = _rep1(
        sc,
        'if bind_ro_if_present /hoa_hal/libeglplatform_ohos.z.so /root/chip_prod/lib64/hybris/libeglplatform_ohos.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libeglplatform_ohos.z.so -> /root/chip_prod/lib64/hybris/libeglplatform_ohos.z.so"\n'
        'fi\n',
        'if bind_ro_if_present /hoa_hal/libeglplatform_ohos.z.so /root/chip_prod/lib64/hybris/libeglplatform_ohos.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libeglplatform_ohos.z.so -> /root/chip_prod/lib64/hybris/libeglplatform_ohos.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libdisplay_buffer_vdi_impl.z.so /root/chip_prod/lib64/libdisplay_buffer_vdi_impl.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libdisplay_buffer_vdi_impl.z.so -> /root/chip_prod/lib64/libdisplay_buffer_vdi_impl.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libdisplay_composer_vdi_impl.z.so /root/chip_prod/lib64/libdisplay_composer_vdi_impl.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libdisplay_composer_vdi_impl.z.so -> /root/chip_prod/lib64/libdisplay_composer_vdi_impl.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libdisplay_composer_vdi_impl.z.so /root/vendor/lib64/libdisplay_composer_vdi_impl.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libdisplay_composer_vdi_impl.z.so -> /root/vendor/lib64/libdisplay_composer_vdi_impl.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libhvgr_v200.so /root/chip_prod/lib64/hybris/libhvgr_v200.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libhvgr_v200.so -> /root/chip_prod/lib64/hybris/libhvgr_v200.so"\n'
        'fi\n'
        '# Keep native HMOS 7 /vendor/etc/audio/{audio_policy_config,audio_concurrency_config}.xml\n'
        '# (HMOS 7 adds primary_input_AI and renamed concurrency streams; overwriting with HMOS 6 XMLs\n'
        '# breaks mic concurrency and causes false "mic in use" errors). /hoa_hal/libaudio_primary_impl.z.so\n'
        '# is our freshly compiled SM8650 v43 base VDI bound onto /root/chip_prod/lib64/libaudio_primary_impl.z.so.\n'
        '# HMOS 7 HUKS 1.2 + OMX Core + Adreno VDI overlay in passthrough & passthrough/indirect\n'
        'if [ -d /root/chip_prod/lib64/passthrough ] && [ -f /hoa_hal/libhuks_ca_hdi_7.z.so ]; then\n'
        '    mkdir -p /run/hoa_cp_pass_orig /root/tmp/.hoa_xattr/cp_pass || rescue_loop "v43_cppass_mkdir"\n'
        '    mount -o bind /root/chip_prod/lib64/passthrough /run/hoa_cp_pass_orig || rescue_loop "v43_cppass_orig"\n'
        '    chmod 0755 /root/tmp/.hoa_xattr/cp_pass\n'
        '    /bin/stage_con --copycon /run/hoa_cp_pass_orig /root/tmp/.hoa_xattr/cp_pass || /bin/stage_con --setcon u:object_r:vendor_lib_file:s0 /root/tmp/.hoa_xattr/cp_pass\n'
        '    for pf in /run/hoa_cp_pass_orig/*; do\n'
        '        [ -e "$pf" ] || [ -L "$pf" ] || continue\n'
        '        pb="${pf#/run/hoa_cp_pass_orig/}"\n'
        '        if [ "$pb" = "libhuks_ca_hdi.z.so" ]; then\n'
        '            cp -f "$pf" /root/tmp/.hoa_xattr/cp_pass/libhuks_ca_hdi_base.z.so || rescue_loop "v43_huks_base_cp"\n'
        '            chmod 0644 /root/tmp/.hoa_xattr/cp_pass/libhuks_ca_hdi_base.z.so\n'
        '            /bin/stage_con --copycon "$pf" /root/tmp/.hoa_xattr/cp_pass/libhuks_ca_hdi_base.z.so || /bin/stage_con --setcon u:object_r:vendor_lib_file:s0 /root/tmp/.hoa_xattr/cp_pass/libhuks_ca_hdi_base.z.so\n'
        '            cp -f /hoa_hal/libhuks_ca_hdi_7.z.so /root/tmp/.hoa_xattr/cp_pass/libhuks_ca_hdi.z.so || rescue_loop "v43_huks7_cp"\n'
        '            chmod 0644 /root/tmp/.hoa_xattr/cp_pass/libhuks_ca_hdi.z.so\n'
        '            /bin/stage_con --copycon "$pf" /root/tmp/.hoa_xattr/cp_pass/libhuks_ca_hdi.z.so || /bin/stage_con --setcon u:object_r:vendor_lib_file:s0 /root/tmp/.hoa_xattr/cp_pass/libhuks_ca_hdi.z.so\n'
        '        elif [ -L "$pf" ]; then\n'
        '            ln -s "$(readlink "$pf")" "/root/tmp/.hoa_xattr/cp_pass/${pb}" 2>/dev/null || true\n'
        '        elif [ -f "$pf" ]; then\n'
        '            cp -f "$pf" "/root/tmp/.hoa_xattr/cp_pass/${pb}" 2>/dev/null || true\n'
        '            chmod 0644 "/root/tmp/.hoa_xattr/cp_pass/${pb}"\n'
        '            /bin/stage_con --copycon "$pf" "/root/tmp/.hoa_xattr/cp_pass/${pb}" || true\n'
        '        fi\n'
        '    done\n'
        '    if [ -f /hoa_hal/libOMX_Core.z.so ]; then\n'
        '        cp -f /hoa_hal/libOMX_Core.z.so /root/tmp/.hoa_xattr/cp_pass/libOMX_Core.z.so || rescue_loop "v43_omx_cp"\n'
        '        chmod 0644 /root/tmp/.hoa_xattr/cp_pass/libOMX_Core.z.so\n'
        '        /bin/stage_con --setcon u:object_r:vendor_lib_file:s0 /root/tmp/.hoa_xattr/cp_pass/libOMX_Core.z.so || true\n'
        '    fi\n'
        '    if [ -f /hoa_hal/libteec_vendor.so ]; then\n'
        '        cp -f /hoa_hal/libteec_vendor.so /root/tmp/.hoa_xattr/cp_pass/libteec_vendor.so || rescue_loop "v43_teec_cp"\n'
        '        chmod 0644 /root/tmp/.hoa_xattr/cp_pass/libteec_vendor.so\n'
        '        /bin/stage_con --setcon u:object_r:vendor_lib_file:s0 /root/tmp/.hoa_xattr/cp_pass/libteec_vendor.so || true\n'
        '    fi\n'
        '    for hso in libhybris-common.z.so libhybris-platformcommon.z.so libgralloc.z.so \\\n'
        '               libui.z.so libhardware.z.so libsync.z.so libhwc2.z.so \\\n'
        '               libEGL.z.so libGLESv2.z.so libGLESv1_CM.z.so \\\n'
        '               libeglplatform_ohos.z.so libhmos6_hybris_env.so; do\n'
        '        if [ -e "/root/chip_prod/lib64/hybris/${hso}" ] && [ ! -e "/root/tmp/.hoa_xattr/cp_pass/${hso}" ] && [ ! -L "/root/tmp/.hoa_xattr/cp_pass/${hso}" ]; then\n'
        '            ln -s "../hybris/${hso}" "/root/tmp/.hoa_xattr/cp_pass/${hso}" || rescue_loop "v43_cppass_hybris_ln"\n'
        '            /bin/stage_con --setcon u:object_r:vendor_lib_file:s0 "/root/tmp/.hoa_xattr/cp_pass/${hso}" || true\n'
        '        fi\n'
        '    done\n'
        '    bind_xattr_ro /root/tmp/.hoa_xattr/cp_pass /root/chip_prod/lib64/passthrough || rescue_loop "v43_cppass_bind"\n'
        '    if [ -d /root/vendor/lib64/passthrough/indirect ]; then\n'
        '        mkdir -p /run/hoa_vnd_ind_orig /root/tmp/.hoa_xattr/vnd_ind || rescue_loop "v43_vndind_mkdir"\n'
        '        mount -o bind /root/vendor/lib64/passthrough/indirect /run/hoa_vnd_ind_orig || rescue_loop "v43_vndind_orig"\n'
        '        chmod 0755 /root/tmp/.hoa_xattr/vnd_ind\n'
        '        /bin/stage_con --copycon /run/hoa_vnd_ind_orig /root/tmp/.hoa_xattr/vnd_ind || /bin/stage_con --setcon u:object_r:vendor_lib_file:s0 /root/tmp/.hoa_xattr/vnd_ind\n'
        '        for vf in /run/hoa_vnd_ind_orig/*; do\n'
        '            [ -e "$vf" ] || [ -L "$vf" ] || continue\n'
        '            vb="${vf#/run/hoa_vnd_ind_orig/}"\n'
        '            if [ "$vb" = "libdisplay_buffer_vdi_impl.z.so" ] || [ "$vb" = "libhuks_ca_hdi.z.so" ] || [ "$vb" = "libOMX_Core.z.so" ]; then\n'
        '                continue\n'
        '            elif [ -L "$vf" ]; then\n'
        '                ln -s "$(readlink "$vf")" "/root/tmp/.hoa_xattr/vnd_ind/${vb}" 2>/dev/null || true\n'
        '            elif [ -f "$vf" ]; then\n'
        '                : > "/root/tmp/.hoa_xattr/vnd_ind/${vb}"\n'
        '                chmod 0644 "/root/tmp/.hoa_xattr/vnd_ind/${vb}"\n'
        '                /bin/stage_con --copycon "$vf" "/root/tmp/.hoa_xattr/vnd_ind/${vb}" || true\n'
        '                mount -o bind "$vf" "/root/tmp/.hoa_xattr/vnd_ind/${vb}" 2>/dev/null || true\n'
        '            fi\n'
        '        done\n'
        '        cp -f /hoa_hal/libdisplay_buffer_vdi_impl.z.so /root/tmp/.hoa_xattr/vnd_ind/libdisplay_buffer_vdi_impl.z.so || rescue_loop "v43_ind_buf"\n'
        '        cp -f /hoa_hal/libhuks_ca_hdi_7.z.so /root/tmp/.hoa_xattr/vnd_ind/libhuks_ca_hdi.z.so || rescue_loop "v43_ind_huks7"\n'
        '        cp -f /hoa_hal/libOMX_Core.z.so /root/tmp/.hoa_xattr/vnd_ind/libOMX_Core.z.so || rescue_loop "v43_ind_omx"\n'
        '        cp -f /hoa_hal/libteec_vendor.so /root/tmp/.hoa_xattr/vnd_ind/libteec_vendor.so || rescue_loop "v43_ind_teec"\n'
        '        : > /root/tmp/.hoa_xattr/vnd_ind/libhuks_ca_hdi_base.z.so\n'
        '        chmod 0644 /root/tmp/.hoa_xattr/vnd_ind/libdisplay_buffer_vdi_impl.z.so /root/tmp/.hoa_xattr/vnd_ind/libhuks_ca_hdi.z.so /root/tmp/.hoa_xattr/vnd_ind/libOMX_Core.z.so /root/tmp/.hoa_xattr/vnd_ind/libteec_vendor.so /root/tmp/.hoa_xattr/vnd_ind/libhuks_ca_hdi_base.z.so\n'
        '        for nf in libdisplay_buffer_vdi_impl.z.so libhuks_ca_hdi.z.so libOMX_Core.z.so libteec_vendor.so libhuks_ca_hdi_base.z.so; do\n'
        '            /bin/stage_con --setcon u:object_r:vendor_lib_file:s0 "/root/tmp/.hoa_xattr/vnd_ind/${nf}" || true\n'
        '        done\n'
        '        mount -o bind /run/hoa_cp_pass_orig/libhuks_ca_hdi.z.so /root/tmp/.hoa_xattr/vnd_ind/libhuks_ca_hdi_base.z.so || rescue_loop "v43_ind_base_bind"\n'
        '        /bin/hmos7_loop --rbind /root/tmp/.hoa_xattr/vnd_ind /root/vendor/lib64/passthrough/indirect || rescue_loop "v43_vndind_rbind"\n'
        '    fi\n'
        '    pmsg "stage=3b v43_huks12_omx_indirect_overlay=ok"\n'
        'fi\n'
        'if [ -d /root/vendor/bin ] && [ -x /bin/hoa_reboot_os.sh ]; then\n'
        '    mkdir -p /run/hoa_vnd_bin_orig /root/tmp/.hoa_xattr/vnd_bin || rescue_loop "v43_vndbin_mkdir"\n'
        '    mount -o bind /root/vendor/bin /run/hoa_vnd_bin_orig || rescue_loop "v43_vndbin_orig"\n'
        '    chmod 0755 /root/tmp/.hoa_xattr/vnd_bin\n'
        '    /bin/stage_con --copycon /run/hoa_vnd_bin_orig /root/tmp/.hoa_xattr/vnd_bin || /bin/stage_con --setcon u:object_r:vendor_bin_file:s0 /root/tmp/.hoa_xattr/vnd_bin\n'
        '    for vbf in /run/hoa_vnd_bin_orig/*; do\n'
        '        [ -e "$vbf" ] || [ -L "$vbf" ] || continue\n'
        '        vbn="${vbf#/run/hoa_vnd_bin_orig/}"\n'
        '        if [ -d "$vbf" ]; then\n'
        '            mkdir -p "/root/tmp/.hoa_xattr/vnd_bin/${vbn}"\n'
        '            chmod 0755 "/root/tmp/.hoa_xattr/vnd_bin/${vbn}"\n'
        '            /bin/stage_con --copycon "$vbf" "/root/tmp/.hoa_xattr/vnd_bin/${vbn}" || true\n'
        '            mount -o bind "$vbf" "/root/tmp/.hoa_xattr/vnd_bin/${vbn}" || rescue_loop "v43_vndbin_dir_bind"\n'
        '        elif [ -L "$vbf" ]; then\n'
        '            ln -s "$(readlink "$vbf")" "/root/tmp/.hoa_xattr/vnd_bin/${vbn}" 2>/dev/null || true\n'
        '        elif [ -f "$vbf" ]; then\n'
        '            : > "/root/tmp/.hoa_xattr/vnd_bin/${vbn}"\n'
        '            chmod 0755 "/root/tmp/.hoa_xattr/vnd_bin/${vbn}"\n'
        '            /bin/stage_con --copycon "$vbf" "/root/tmp/.hoa_xattr/vnd_bin/${vbn}" || true\n'
        '            mount -o bind "$vbf" "/root/tmp/.hoa_xattr/vnd_bin/${vbn}" || rescue_loop "v43_vndbin_file_bind"\n'
        '        fi\n'
        '    done\n'
        '    cp -f /bin/hoa_reboot_os.sh /root/tmp/.hoa_xattr/vnd_bin/hoa_reboot_os.sh || rescue_loop "v43_vndbin_rbs"\n'
        '    ln -sf hoa_reboot_os.sh /root/tmp/.hoa_xattr/vnd_bin/hoa_reboot_os\n'
        '    chmod 0755 /root/tmp/.hoa_xattr/vnd_bin/hoa_reboot_os.sh\n'
        '    for nvb in hoa_reboot_os.sh hoa_reboot_os; do\n'
        '        /bin/stage_con --setcon u:object_r:vendor_bin_file:s0 "/root/tmp/.hoa_xattr/vnd_bin/${nvb}" || true\n'
        '    done\n'
        '    /bin/hmos7_loop --rbind /root/tmp/.hoa_xattr/vnd_bin /root/vendor/bin || rescue_loop "v43_vndbin_rbind"\n'
        '    pmsg "stage=3b v43_vndbin_reboot_switch_overlay=ok"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libuser_auth_driver.z.so /root/vendor/lib64/libuser_auth_driver.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libuser_auth_driver.z.so -> /root/vendor/lib64/libuser_auth_driver.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libuser_auth_interface_service_4.1.z.so /root/vendor/lib64/libuser_auth_interface_service_4.1.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libuser_auth_interface_service_4.1.z.so -> /root/vendor/lib64/libuser_auth_interface_service_4.1.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/liblocation_gnss_hdi_driver.z.so /root/vendor/lib64/liblocation_gnss_hdi_driver.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/liblocation_gnss_hdi_driver.z.so -> /root/vendor/lib64/liblocation_gnss_hdi_driver.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libgnss_interface_service_2.0.z.so /root/vendor/lib64/libgnss_interface_service_2.0.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libgnss_interface_service_2.0.z.so -> /root/vendor/lib64/libgnss_interface_service_2.0.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libbluetooth_hci_hdi_driver.z.so /root/vendor/lib64/libbluetooth_hci_hdi_driver.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libbluetooth_hci_hdi_driver.z.so -> /root/vendor/lib64/libbluetooth_hci_hdi_driver.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libhci_interface_service_1.0.z.so /root/vendor/lib64/libhci_interface_service_1.0.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libhci_interface_service_1.0.z.so -> /root/vendor/lib64/libhci_interface_service_1.0.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libcamera_host_service_1.0.z.so /root/vendor/lib64/libcamera_host_service_1.0.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libcamera_host_service_1.0.z.so -> /root/vendor/lib64/libcamera_host_service_1.0.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libbattery_interface_service_2.0.z.so /root/vendor/lib64/libbattery_interface_service_2.0.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libbattery_interface_service_2.0.z.so -> /root/vendor/lib64/libbattery_interface_service_2.0.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libbms_hidl_interface.so /root/vendor/lib64/libbms_hidl_interface.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libbms_hidl_interface.so -> /root/vendor/lib64/libbms_hidl_interface.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libusb_device_driver.z.so /root/vendor/lib64/libusb_device_driver.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libusb_device_driver.z.so -> /root/vendor/lib64/libusb_device_driver.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libusb_port_driver.z.so /root/vendor/lib64/libusb_port_driver.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libusb_port_driver.z.so -> /root/vendor/lib64/libusb_port_driver.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libusbfn_mtp_interface_service_1.0.z.so /root/vendor/lib64/passthrough/libusbfn_mtp_interface_service_1.0.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libusbfn_mtp_interface_service_1.0.z.so -> /root/vendor/lib64/passthrough/libusbfn_mtp_interface_service_1.0.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libril_driver.z.so /root/vendor/lib64/libril_driver.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libril_driver.z.so -> /root/vendor/lib64/libril_driver.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libril_service_1.5.z.so /root/vendor/lib64/libril_service_1.5.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libril_service_1.5.z.so -> /root/vendor/lib64/libril_service_1.5.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libnfc_hdi_driver.z.so /root/vendor/lib64/libnfc_hdi_driver.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libnfc_hdi_driver.z.so -> /root/vendor/lib64/libnfc_hdi_driver.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libnfc_interface_service_1.1.z.so /root/vendor/lib64/libnfc_interface_service_1.1.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libnfc_interface_service_1.1.z.so -> /root/vendor/lib64/libnfc_interface_service_1.1.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libconsumer_ir_service_1.0.z.so /root/vendor/lib64/libconsumer_ir_service_1.0.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libconsumer_ir_service_1.0.z.so -> /root/vendor/lib64/libconsumer_ir_service_1.0.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libhdi_audio_bluetooth.z.so /root/vendor/lib64/libhdi_audio_bluetooth.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libhdi_audio_bluetooth.z.so -> /root/vendor/lib64/libhdi_audio_bluetooth.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libaudio_bluetooth_hdi_adapter_server.z.so /root/vendor/lib64/libaudio_bluetooth_hdi_adapter_server.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libaudio_bluetooth_hdi_adapter_server.z.so -> /root/vendor/lib64/libaudio_bluetooth_hdi_adapter_server.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libpin_auth_driver.z.so /root/vendor/lib64/libpin_auth_driver.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libpin_auth_driver.z.so -> /root/vendor/lib64/libpin_auth_driver.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libpin_auth_interface_service_3.0.z.so /root/vendor/lib64/libpin_auth_interface_service_3.0.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libpin_auth_interface_service_3.0.z.so -> /root/vendor/lib64/libpin_auth_interface_service_3.0.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/liblight_interface_service_1.0.z.so /root/vendor/lib64/liblight_interface_service_1.0.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/liblight_interface_service_1.0.z.so -> /root/vendor/lib64/liblight_interface_service_1.0.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libdisplay_engine_wrapper_service_1.1.z.so /root/vendor/lib64/libdisplay_engine_wrapper_service_1.1.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libdisplay_engine_wrapper_service_1.1.z.so -> /root/vendor/lib64/libdisplay_engine_wrapper_service_1.1.z.so"\n'
        'fi\n'
        'if bind_ro_if_present /hoa_hal/libperfgenius_service_1.0.z.so /root/vendor/lib64/libperfgenius_service_1.0.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libperfgenius_service_1.0.z.so -> /root/vendor/lib64/libperfgenius_service_1.0.z.so"\n'
        'fi\n'
        'if [ -x /bin/gen_sm8650_audio_cfg.sh ] && [ -f /root/vendor/etc/audio/audio_policy_config.xml ]; then\n'
        '    mkdir -p /root/tmp/.hoa_xattr/vnd_aud\n'
        '    for af in /root/vendor/etc/audio/*; do\n'
        '        [ -e "$af" ] || continue\n'
        '        abn="${af##*/}"\n'
        '        [ "$abn" = "audio_policy_config.xml" ] && continue\n'
        '        [ "$abn" = "audio_source_strategy.xml" ] && continue\n'
        '        [ "$abn" = "audio_concurrency_config.xml" ] && continue\n'
        '        if [ -d "$af" ]; then\n'
        '            mkdir -p "/root/tmp/.hoa_xattr/vnd_aud/${abn}"\n'
        '            mount -o bind "$af" "/root/tmp/.hoa_xattr/vnd_aud/${abn}" || rescue_loop "v43_aud_dir_bind"\n'
        '        else\n'
        '            : > "/root/tmp/.hoa_xattr/vnd_aud/${abn}"\n'
        '            mount -o bind "$af" "/root/tmp/.hoa_xattr/vnd_aud/${abn}" || rescue_loop "v43_aud_file_bind"\n'
        '        fi\n'
        '    done\n'
        '    if /bin/gen_sm8650_audio_cfg.sh policy /root/vendor/etc/audio/audio_policy_config.xml /root/tmp/.hoa_xattr/vnd_aud/audio_policy_config.xml 2>/dev/null && \\\n'
        '       /bin/gen_sm8650_audio_cfg.sh strategy /root/tmp/.hoa_xattr/vnd_aud/audio_source_strategy.xml 2>/dev/null && \\\n'
        '       ( [ ! -f /root/vendor/etc/audio/audio_concurrency_config.xml ] || /bin/gen_sm8650_audio_cfg.sh concurrency /root/vendor/etc/audio/audio_concurrency_config.xml /root/tmp/.hoa_xattr/vnd_aud/audio_concurrency_config.xml 2>/dev/null ); then\n'
        '        chmod 0755 /root/tmp/.hoa_xattr/vnd_aud\n'
        '        chmod 0644 /root/tmp/.hoa_xattr/vnd_aud/audio_policy_config.xml /root/tmp/.hoa_xattr/vnd_aud/audio_source_strategy.xml\n'
        '        [ -f /root/tmp/.hoa_xattr/vnd_aud/audio_concurrency_config.xml ] && chmod 0644 /root/tmp/.hoa_xattr/vnd_aud/audio_concurrency_config.xml\n'
        '        /bin/stage_con --copycon /root/vendor/etc/audio /root/tmp/.hoa_xattr/vnd_aud || /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 /root/tmp/.hoa_xattr/vnd_aud\n'
        '        for axf in audio_policy_config.xml audio_source_strategy.xml audio_concurrency_config.xml; do\n'
        '            [ -f "/root/tmp/.hoa_xattr/vnd_aud/${axf}" ] || continue\n'
        '            /bin/stage_con --copycon /root/vendor/etc/audio/audio_policy_config.xml "/root/tmp/.hoa_xattr/vnd_aud/${axf}" || /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 "/root/tmp/.hoa_xattr/vnd_aud/${axf}"\n'
        '        done\n'
        '        /bin/hmos7_loop --rbind /root/tmp/.hoa_xattr/vnd_aud /root/vendor/etc/audio || rescue_loop "v43_vnd_aud_rbind"\n'
        '        bind_ok=$((bind_ok + 3))\n'
        '        pmsg "stage=3b v43_sm8650_hmos7_audio_ai_route_bound=ok"\n'
        '    fi\n'
        'fi\n'
        'if [ -x /bin/gen_sm8650_display_cfg.sh ]; then\n'
        '    if [ -f /root/sys_prod/etc/window/resources/display_manager_config.xml ] && \\\n'
        '       /bin/gen_sm8650_display_cfg.sh display /root/sys_prod/etc/window/resources/display_manager_config.xml /root/tmp/.hoa_xattr/.display_mgr_waffle.xml 2>/dev/null; then\n'
        '        chmod 0644 /root/tmp/.hoa_xattr/.display_mgr_waffle.xml\n'
        '        /bin/stage_con --copycon /root/sys_prod/etc/window/resources/display_manager_config.xml /root/tmp/.hoa_xattr/.display_mgr_waffle.xml || /bin/stage_con --setcon u:object_r:sys_prod_file:s0 /root/tmp/.hoa_xattr/.display_mgr_waffle.xml\n'
        '        bind_xattr_ro /root/tmp/.hoa_xattr/.display_mgr_waffle.xml /root/sys_prod/etc/window/resources/display_manager_config.xml && bind_ok=$((bind_ok + 1))\n'
        '        pmsg "stage=3b v43_sm8650_hmos7_display_manager_cfg_bound=ok"\n'
        '    fi\n'
        '    if [ -f /root/sys_prod/etc/graphic/hgm_policy_config.xml ] && \\\n'
        '       /bin/gen_sm8650_display_cfg.sh hgm /root/sys_prod/etc/graphic/hgm_policy_config.xml /root/tmp/.hoa_xattr/.hgm_policy_waffle.xml 2>/dev/null; then\n'
        '        chmod 0644 /root/tmp/.hoa_xattr/.hgm_policy_waffle.xml\n'
        '        /bin/stage_con --copycon /root/sys_prod/etc/graphic/hgm_policy_config.xml /root/tmp/.hoa_xattr/.hgm_policy_waffle.xml || /bin/stage_con --setcon u:object_r:sys_prod_file:s0 /root/tmp/.hoa_xattr/.hgm_policy_waffle.xml\n'
        '        bind_xattr_ro /root/tmp/.hoa_xattr/.hgm_policy_waffle.xml /root/sys_prod/etc/graphic/hgm_policy_config.xml && bind_ok=$((bind_ok + 1))\n'
        '        pmsg "stage=3b v43_sm8650_hmos7_hgm_policy_cfg_bound=ok"\n'
        '    fi\n'
        '    if [ -f /root/sys_prod/etc/display/RoundCornerDisplay/config.xml ] && \\\n'
        '       /bin/gen_sm8650_display_cfg.sh rcd /root/sys_prod/etc/display/RoundCornerDisplay/config.xml /root/tmp/.hoa_xattr/.rcd_waffle.xml 2>/dev/null; then\n'
        '        chmod 0644 /root/tmp/.hoa_xattr/.rcd_waffle.xml\n'
        '        /bin/stage_con --copycon /root/sys_prod/etc/display/RoundCornerDisplay/config.xml /root/tmp/.hoa_xattr/.rcd_waffle.xml || /bin/stage_con --setcon u:object_r:sys_prod_file:s0 /root/tmp/.hoa_xattr/.rcd_waffle.xml\n'
        '        bind_xattr_ro /root/tmp/.hoa_xattr/.rcd_waffle.xml /root/sys_prod/etc/display/RoundCornerDisplay/config.xml && bind_ok=$((bind_ok + 1))\n'
        '        pmsg "stage=3b v43_sm8650_hmos7_rcd_disabled_bound=ok"\n'
        '    fi\n'
        'fi\n'
        'if [ -x /bin/gen_sm8650_camera_cfg.sh ]; then\n'
        '    cam_cfg_idx=0\n'
        '    for cam_dst in \\\n'
        '        /root/sys_prod/etc/camera/CameraProfiles.json \\\n'
        '        /root/sys_prod/variant/hw_oem/ALN-AL10/etc/camera/CameraProfiles.json \\\n'
        '        /root/sys_prod/variant/hw_oem/ALN-AL10P/etc/camera/CameraProfiles.json; do\n'
        '        [ -f "$cam_dst" ] || continue\n'
        '        cam_tmp="/root/tmp/.hoa_xattr/.camera_profiles_waffle_${cam_cfg_idx}.json"\n'
        '        cam_cfg_idx=$((cam_cfg_idx + 1))\n'
        '        if /bin/gen_sm8650_camera_cfg.sh profiles "$cam_dst" "$cam_tmp" 2>/dev/null; then\n'
        '            chmod 0644 "$cam_tmp"\n'
        '            /bin/stage_con --copycon "$cam_dst" "$cam_tmp" || /bin/stage_con --setcon u:object_r:sys_prod_file:s0 "$cam_tmp"\n'
        '            bind_xattr_ro "$cam_tmp" "$cam_dst" && bind_ok=$((bind_ok + 1))\n'
        '        fi\n'
        '    done\n'
        '    [ "$cam_cfg_idx" -gt 0 ] && pmsg "stage=3b v43_sm8650_hmos7_camera_profiles_bound=${cam_cfg_idx}"\n'
        'fi\n'
        'if [ -x /bin/gen_sm8650_thermal_xml.sh ]; then\n'
        '    /bin/gen_sm8650_thermal_xml.sh "" /root/tmp/.hoa_xattr/.thermal_hdi_waffle.xml 2>/dev/null || true\n'
        '    if [ -s /root/tmp/.hoa_xattr/.thermal_hdi_waffle.xml ] && grep -q \'<thermal_node \' /root/tmp/.hoa_xattr/.thermal_hdi_waffle.xml 2>/dev/null; then\n'
        '        chmod 0644 /root/tmp/.hoa_xattr/.thermal_hdi_waffle.xml\n'
        '        for th_dst in /root/sys_prod/etc/thermal_config/thermal_hdi_config.xml /root/vendor/etc/thermal_config/thermal_hdi_config.xml; do\n'
        '            if [ -f "$th_dst" ]; then\n'
        '                /bin/stage_con --copycon "$th_dst" /root/tmp/.hoa_xattr/.thermal_hdi_waffle.xml || /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 /root/tmp/.hoa_xattr/.thermal_hdi_waffle.xml\n'
        '                bind_xattr_ro /root/tmp/.hoa_xattr/.thermal_hdi_waffle.xml "$th_dst" && bind_ok=$((bind_ok + 1))\n'
        '            fi\n'
        '        done\n'
        '        pmsg "stage=3b v43_sm8650_thermal_hdi_xml_bound=ok"\n'
        '    fi\n'
        'fi\n'
        'if [ -f /root/vendor/etc/param/thermal.para ]; then\n'
        '    sed \'s/^persist\\.thermal\\.log\\.enable=.*/persist.thermal.log.enable=false/\' \\\n'
        '        /root/vendor/etc/param/thermal.para > /root/tmp/.hoa_xattr/.thermal_waffle.para 2>/dev/null || true\n'
        '    if [ -s /root/tmp/.hoa_xattr/.thermal_waffle.para ]; then\n'
        '        chmod 0644 /root/tmp/.hoa_xattr/.thermal_waffle.para\n'
        '        /bin/stage_con --copycon /root/vendor/etc/param/thermal.para /root/tmp/.hoa_xattr/.thermal_waffle.para || /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 /root/tmp/.hoa_xattr/.thermal_waffle.para\n'
        '        bind_xattr_ro /root/tmp/.hoa_xattr/.thermal_waffle.para /root/vendor/etc/param/thermal.para && bind_ok=$((bind_ok + 1))\n'
        '        pmsg "stage=3b v43_sm8650_thermal_log_disabled_bound=ok"\n'
        '    fi\n'
        'fi\n'
        'for h_nfc_ir_rc in \\\n'
        '    "${ANDROID_ROOT}"/odm/etc/init/vendor.oplus.hardware.nfc*.rc \\\n'
        '    "${ANDROID_ROOT}"/vendor/etc/init/android.hardware.nfc*.rc \\\n'
        '    "${ANDROID_ROOT}"/odm/etc/init/vendor.oplus.hardware.ir*.rc \\\n'
        '    "${ANDROID_ROOT}"/vendor/etc/init/android.hardware.ir*.rc; do\n'
        '    [ -f "$h_nfc_ir_rc" ] && mount -o bind,ro /root/mnt/.masked_halium_svc.rc "$h_nfc_ir_rc" 2>/dev/null || true\n'
        'done\n'
        'printf \'{"jobs":[]}\\n\' > /root/tmp/.hoa_xattr/.empty_cfg.json 2>/dev/null || true\n'
        'chmod 0644 /root/tmp/.hoa_xattr/.empty_cfg.json 2>/dev/null || true\n'
        '/bin/stage_con --setcon u:object_r:vendor_etc_file:s0 /root/tmp/.hoa_xattr/.empty_cfg.json 2>/dev/null || true\n'
        'for k_usb_cfg in /root/vendor/etc/init/usb_port.cfg /root/vendor/etc/init/usb_port_set_mode.cfg /root/vendor/etc/init/init.hw_usb.cfg /root/vendor/etc/init/init.modem_entry.cfg /root/vendor/etc/init/riladapter_host.cfg; do\n'
        '    [ -f "$k_usb_cfg" ] && bind_xattr_ro /root/tmp/.hoa_xattr/.empty_cfg.json "$k_usb_cfg" 2>/dev/null || true\n'
        'done\n'
        'if [ -f /root/system/etc/param/telephony.para ]; then\n'
        '    sed \'s/^const\\.telephony\\.slotCount=.*/const.telephony.slotCount=2/\' /root/system/etc/param/telephony.para > /root/tmp/.hoa_xattr/.telephony_dual.para 2>/dev/null || true\n'
        '    if [ -s /root/tmp/.hoa_xattr/.telephony_dual.para ]; then\n'
        '        chmod 0644 /root/tmp/.hoa_xattr/.telephony_dual.para\n'
        '        /bin/stage_con --copycon /root/system/etc/param/telephony.para /root/tmp/.hoa_xattr/.telephony_dual.para || /bin/stage_con --setcon u:object_r:system_etc_file:s0 /root/tmp/.hoa_xattr/.telephony_dual.para\n'
        '        bind_xattr_ro /root/tmp/.hoa_xattr/.telephony_dual.para /root/system/etc/param/telephony.para 2>/dev/null || true\n'
        '        pmsg "stage=3b v43_telephony_slotcount2_bound=ok"\n'
        '    fi\n'
        'fi\n'
        + (
            'if [ -f /hoa_hal/init.waffle.usb.cfg ] && [ -f /root/vendor/etc/init/init.usb.configfs.cfg ]; then\n'
            '    cp -f /hoa_hal/init.waffle.usb.cfg /root/tmp/.hoa_xattr/.init_waffle_usb.cfg || rescue_loop "v43_usb_cfg_cp"\n'
            '    chmod 0644 /root/tmp/.hoa_xattr/.init_waffle_usb.cfg\n'
            '    /bin/stage_con --copycon /root/vendor/etc/init/init.usb.configfs.cfg /root/tmp/.hoa_xattr/.init_waffle_usb.cfg || /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 /root/tmp/.hoa_xattr/.init_waffle_usb.cfg\n'
            '    bind_xattr_ro /root/tmp/.hoa_xattr/.init_waffle_usb.cfg /root/vendor/etc/init/init.usb.configfs.cfg && bind_ok=$((bind_ok + 1))\n'
            '    pmsg "stage=3b v43_prod_usb_configfs_bound=ok"\n'
            'fi\n'
            'for upara in /root/system/variant/phone/base/etc/param/hw_defaults.para /root/system/variant/phone/china/etc/param/hw_defaults.para; do\n'
            '    if [ -f "$upara" ]; then\n'
            '        utag="$(echo "$upara" | sed \'s#.*/phone/##; s#/.*##\')"\n'
            '        sed \'s/^const\\.usb\\.port\\.user_hdc\\.disable=true$/const.usb.port.user_hdc.disable=false/\' "$upara" > "/root/tmp/.hoa_xattr/.hw_def_${utag}.para" 2>/dev/null || continue\n'
            '        chmod 0644 "/root/tmp/.hoa_xattr/.hw_def_${utag}.para"\n'
            '        /bin/stage_con --copycon "$upara" "/root/tmp/.hoa_xattr/.hw_def_${utag}.para" || /bin/stage_con --setcon u:object_r:system_etc_file:s0 "/root/tmp/.hoa_xattr/.hw_def_${utag}.para"\n'
            '        bind_xattr_ro "/root/tmp/.hoa_xattr/.hw_def_${utag}.para" "$upara" 2>/dev/null || true\n'
            '    fi\n'
            'done\n'
            'if [ -f /root/system/etc/param/ohos_const/ohos.para ]; then\n'
            '    cp -f /root/system/etc/param/ohos_const/ohos.para /root/tmp/.hoa_xattr/.ohos_const_dev.para 2>/dev/null || true\n'
            '    if [ -f /root/tmp/.hoa_xattr/.ohos_const_dev.para ]; then\n'
            '        grep -q \'^const\\.security\\.developermode\\.state=\' /root/tmp/.hoa_xattr/.ohos_const_dev.para || printf \'\\nconst.security.developermode.state=true\\n\' >> /root/tmp/.hoa_xattr/.ohos_const_dev.para\n'
            '        chmod 0644 /root/tmp/.hoa_xattr/.ohos_const_dev.para\n'
            '        /bin/stage_con --copycon /root/system/etc/param/ohos_const/ohos.para /root/tmp/.hoa_xattr/.ohos_const_dev.para || /bin/stage_con --setcon u:object_r:system_etc_file:s0 /root/tmp/.hoa_xattr/.ohos_const_dev.para\n'
            '        bind_xattr_ro /root/tmp/.hoa_xattr/.ohos_const_dev.para /root/system/etc/param/ohos_const/ohos.para 2>/dev/null || true\n'
            '        pmsg "stage=3b v43_prod_devmode_param_bound=ok"\n'
            '    fi\n'
            'fi\n'
            if mode == 'prod' else ''
        ) +
        'for cam_cfg in /root/chip_prod/etc/init/CameraDaemon.cfg /root/vendor/etc/init/CameraDaemon.cfg; do\n'
        '    [ -f "$cam_cfg" ] && mount -o bind,ro /root/mnt/.empty_stub "$cam_cfg" 2>/dev/null || true\n'
        'done\n'
        'if [ -f /root/system/etc/ld-musl-namespace-aarch64.ini ]; then\n'
        '    sed \'s|^\\([[:space:]]*namespace\\.default\\.lib\\.paths[[:space:]]*=[[:space:]]*\\)|\\1/system/lib64/chipset-sdk-sp:/vendor/lib64/passthrough/indirect:|\' \\\n'
        '        /root/system/etc/ld-musl-namespace-aarch64.ini > /root/tmp/.hoa_xattr/.ld_musl_hmos7.ini || rescue_loop "v43_musl_ini_sed"\n'
        '    chmod 0644 /root/tmp/.hoa_xattr/.ld_musl_hmos7.ini\n'
        '    /bin/stage_con --copycon /root/system/etc/ld-musl-namespace-aarch64.ini /root/tmp/.hoa_xattr/.ld_musl_hmos7.ini || /bin/stage_con --setcon u:object_r:system_etc_file:s0 /root/tmp/.hoa_xattr/.ld_musl_hmos7.ini\n'
        '    bind_xattr_ro /root/tmp/.hoa_xattr/.ld_musl_hmos7.ini /root/system/etc/ld-musl-namespace-aarch64.ini || rescue_loop "v43_musl_ini_bind"\n'
        '    pmsg "stage=3b v43_ld_musl_ini_patched=ok"\n'
        'fi\n'
        '# Omit Kirin SensorHub SA 2903 (libmovement_service.z.so -> nonexistent activity_interface_service)\n'
        '# from msdp.json in RAM so msdp stops 10s XCollie kill/restart loops that stall locationhub/hmos.location/wifi_manager_service.\n'
        'if [ -f /root/system/profile/msdp.json ]; then\n'
        '    awk \'\n'
        '        /^        \\{[[:space:]]*$/ { buf = $0 "\\n"; in_sa = 1; next }\n'
        '        in_sa {\n'
        '            buf = buf $0 "\\n"\n'
        '            if (/^        \\},?[[:space:]]*$/) {\n'
        '                in_sa = 0\n'
        '                if (buf !~ /"name":[[:space:]]*2903[,[:space:]]/) printf "%s", buf\n'
        '                buf = ""\n'
        '            }\n'
        '            next\n'
        '        }\n'
        '        { print }\n'
        '    \' /root/system/profile/msdp.json > /root/tmp/.hoa_xattr/.msdp_hmos7.json || rescue_loop "v43_msdp_awk"\n'
        '    chmod 0644 /root/tmp/.hoa_xattr/.msdp_hmos7.json\n'
        '    /bin/stage_con --copycon /root/system/profile/msdp.json /root/tmp/.hoa_xattr/.msdp_hmos7.json || /bin/stage_con --setcon u:object_r:system_file:s0 /root/tmp/.hoa_xattr/.msdp_hmos7.json\n'
        '    bind_xattr_ro /root/tmp/.hoa_xattr/.msdp_hmos7.json /root/system/profile/msdp.json || rescue_loop "v43_msdp_bind"\n'
        '    pmsg "stage=3b v43_msdp_no_2903_bound=ok"\n'
        'fi\n'
        '# Grant CAP_SYS_NICE (already allowed in system_common.cil) to resource_schedule_service\n'
        '# so SM8650 Linux 6.1 GKI __cgroup1_procs_write permits moving foreground apps into top-app.\n'
        'if [ -f /root/system/etc/init/resource_schedule_service.cfg ]; then\n'
        '    sed \'s/"uid"[[:space:]]*:[[:space:]]*"ressched",/"uid" : "ressched", "caps" : ["SYS_NICE"],/\' \\\n'
        '        /root/system/etc/init/resource_schedule_service.cfg > /root/tmp/.hoa_xattr/.ressched_svc_v43.cfg || rescue_loop "v43_ressched_sed"\n'
        '    grep -q \'"SYS_NICE"\' /root/tmp/.hoa_xattr/.ressched_svc_v43.cfg || rescue_loop "v43_ressched_verify"\n'
        '    chmod 0644 /root/tmp/.hoa_xattr/.ressched_svc_v43.cfg\n'
        '    /bin/stage_con --copycon /root/system/etc/init/resource_schedule_service.cfg /root/tmp/.hoa_xattr/.ressched_svc_v43.cfg || /bin/stage_con --setcon u:object_r:system_etc_file:s0 /root/tmp/.hoa_xattr/.ressched_svc_v43.cfg\n'
        '    bind_xattr_ro /root/tmp/.hoa_xattr/.ressched_svc_v43.cfg /root/system/etc/init/resource_schedule_service.cfg || rescue_loop "v43_ressched_bind"\n'
        '    pmsg "stage=3b v43_ressched_sys_nice_bound=ok"\n'
        'fi\n'
        '# Silence stock Kirin libchipset_vsync.z.so 1 Hz hdf_devmgr polling thread inside render_service.\n'
        'if [ -f /hoa_hal/libchipset_vsync.z.so ] && [ -f /root/system/lib64/libchipset_vsync.z.so ]; then\n'
        '    cp -f /hoa_hal/libchipset_vsync.z.so /root/tmp/.hoa_xattr/.libchipset_vsync.z.so || rescue_loop "v43_vsync_cp"\n'
        '    chmod 0644 /root/tmp/.hoa_xattr/.libchipset_vsync.z.so\n'
        '    /bin/stage_con --copycon /root/system/lib64/libchipset_vsync.z.so /root/tmp/.hoa_xattr/.libchipset_vsync.z.so || /bin/stage_con --setcon u:object_r:system_lib_file:s0 /root/tmp/.hoa_xattr/.libchipset_vsync.z.so\n'
        '    bind_xattr_ro /root/tmp/.hoa_xattr/.libchipset_vsync.z.so /root/system/lib64/libchipset_vsync.z.so && bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b v43_chipset_vsync_stub_bound=ok"\n'
        'fi\n'
        '# v43r25: Background daemon error/CPU fixes (SA 1910 SuspendManager netlink-30 strip,\n'
        '# hiview XPower /dev/dubai strip, MediaCV running config JSON, TagSched Kirin qosSwitch=0).\n'
        'if [ -x /bin/gen_sm8650_bg_fixes.sh ]; then\n'
        '    if [ -f /root/system/profile/resource_schedule_service.json ] && \\\n'
        '       /bin/gen_sm8650_bg_fixes.sh ressched_profile /root/system/profile/resource_schedule_service.json /root/tmp/.hoa_xattr/.ressched_hmos7.json 2>/dev/null; then\n'
        '        /bin/stage_con --copycon /root/system/profile/resource_schedule_service.json /root/tmp/.hoa_xattr/.ressched_hmos7.json || /bin/stage_con --setcon u:object_r:system_file:s0 /root/tmp/.hoa_xattr/.ressched_hmos7.json\n'
        '        bind_xattr_ro /root/tmp/.hoa_xattr/.ressched_hmos7.json /root/system/profile/resource_schedule_service.json && bind_ok=$((bind_ok + 1))\n'
        '    fi\n'
        '    if [ -f /root/system/etc/hiview/bundle/plugin_bundle_ext.json ] && \\\n'
        '       /bin/gen_sm8650_bg_fixes.sh plugin_bundle /root/system/etc/hiview/bundle/plugin_bundle_ext.json /root/tmp/.hoa_xattr/.plugin_bundle_ext.json 2>/dev/null; then\n'
        '        /bin/stage_con --copycon /root/system/etc/hiview/bundle/plugin_bundle_ext.json /root/tmp/.hoa_xattr/.plugin_bundle_ext.json || /bin/stage_con --setcon u:object_r:system_etc_file:s0 /root/tmp/.hoa_xattr/.plugin_bundle_ext.json\n'
        '        bind_xattr_ro /root/tmp/.hoa_xattr/.plugin_bundle_ext.json /root/system/etc/hiview/bundle/plugin_bundle_ext.json && bind_ok=$((bind_ok + 1))\n'
        '    fi\n'
        '    if [ -f /root/system/etc/hiview/xpowerservice_plugin_config ] && \\\n'
        '       /bin/gen_sm8650_bg_fixes.sh xpower_cfg /root/system/etc/hiview/xpowerservice_plugin_config /root/tmp/.hoa_xattr/.xpowerservice_plugin_config 2>/dev/null; then\n'
        '        /bin/stage_con --copycon /root/system/etc/hiview/xpowerservice_plugin_config /root/tmp/.hoa_xattr/.xpowerservice_plugin_config || /bin/stage_con --setcon u:object_r:system_etc_file:s0 /root/tmp/.hoa_xattr/.xpowerservice_plugin_config\n'
        '        bind_xattr_ro /root/tmp/.hoa_xattr/.xpowerservice_plugin_config /root/system/etc/hiview/xpowerservice_plugin_config && bind_ok=$((bind_ok + 1))\n'
        '    fi\n'
        '    if [ -d /root/system/etc/multimedia ]; then\n'
        '        mkdir -p /run/hoa_mm_orig /root/tmp/.hoa_xattr/mm_etc\n'
        '        if mount -o bind /root/system/etc/multimedia /run/hoa_mm_orig 2>/dev/null; then\n'
        '            chmod 0755 /root/tmp/.hoa_xattr/mm_etc\n'
        '            for mm_e in /run/hoa_mm_orig/*; do\n'
        '                [ -e "$mm_e" ] || continue\n'
        '                mm_b="${mm_e##*/}"\n'
        '                if [ -d "$mm_e" ]; then\n'
        '                    mkdir -p "/root/tmp/.hoa_xattr/mm_etc/${mm_b}"\n'
        '                    mount -o bind "$mm_e" "/root/tmp/.hoa_xattr/mm_etc/${mm_b}" 2>/dev/null || true\n'
        '                else\n'
        '                    : > "/root/tmp/.hoa_xattr/mm_etc/${mm_b}"\n'
        '                    mount -o bind "$mm_e" "/root/tmp/.hoa_xattr/mm_etc/${mm_b}" 2>/dev/null || true\n'
        '                fi\n'
        '            done\n'
        '            if /bin/gen_sm8650_bg_fixes.sh mediacv /root/tmp/.hoa_xattr/mm_etc/media_analysis_service_runing_config.json 2>/dev/null; then\n'
        '                /bin/stage_con --setcon u:object_r:system_etc_file:s0 /root/tmp/.hoa_xattr/mm_etc /root/tmp/.hoa_xattr/mm_etc/media_analysis_service_runing_config.json || true\n'
        '                /bin/hmos7_loop --rbind /root/tmp/.hoa_xattr/mm_etc /root/system/etc/multimedia && bind_ok=$((bind_ok + 1))\n'
        '            fi\n'
        '        fi\n'
        '    fi\n'
        '    if [ -d /root/chip_prod/etc ]; then\n'
        '        mkdir -p /run/hoa_cp_etc_orig /root/tmp/.hoa_xattr/cp_etc/ressched\n'
        '        if mount -o bind /root/chip_prod/etc /run/hoa_cp_etc_orig 2>/dev/null; then\n'
        '            chmod 0755 /root/tmp/.hoa_xattr/cp_etc /root/tmp/.hoa_xattr/cp_etc/ressched\n'
        '            for cpe in /run/hoa_cp_etc_orig/*; do\n'
        '                [ -e "$cpe" ] || continue\n'
        '                cpb="${cpe##*/}"\n'
        '                [ "$cpb" = "ressched" ] && continue\n'
        '                if [ -d "$cpe" ]; then\n'
        '                    mkdir -p "/root/tmp/.hoa_xattr/cp_etc/${cpb}"\n'
        '                    mount -o bind "$cpe" "/root/tmp/.hoa_xattr/cp_etc/${cpb}" 2>/dev/null || true\n'
        '                else\n'
        '                    : > "/root/tmp/.hoa_xattr/cp_etc/${cpb}"\n'
        '                    mount -o bind "$cpe" "/root/tmp/.hoa_xattr/cp_etc/${cpb}" 2>/dev/null || true\n'
        '                fi\n'
        '            done\n'
        '            if /bin/gen_sm8650_bg_fixes.sh tagsched_xml "" /root/tmp/.hoa_xattr/cp_etc/ressched/res_sched_config.xml 2>/dev/null; then\n'
        '                /bin/stage_con --setcon u:object_r:chip_prod_file:s0 /root/tmp/.hoa_xattr/cp_etc /root/tmp/.hoa_xattr/cp_etc/ressched /root/tmp/.hoa_xattr/cp_etc/ressched/res_sched_config.xml || true\n'
        '                /bin/hmos7_loop --rbind /root/tmp/.hoa_xattr/cp_etc /root/chip_prod/etc && bind_ok=$((bind_ok + 1))\n'
        '            fi\n'
        '        fi\n'
        '    fi\n'
        '    pmsg "stage=3b v43r25_bg_fixes_bound=ok"\n'
        'fi\n',
        'v43 graphics + audio xml + huks12 + userauth41 + musl ini',
    )

    # 6b. Audio HDI 6.1 forwarding shim: keep SM8650 pineapple VDI at /chip_prod/lib64/libaudio_primary_impl.z.so
    #     and bind our 6.1 forwarding adapter onto /vendor/lib64/libaudio_primary_impl.z.so!
    sc = _rep1(
        sc,
        '    "/root/chip_prod/lib64/libaudio_primary_impl.z.so:/root/vendor/lib64/libaudio_primary_impl.z.so" \\\n',
        '',
        'skip raw chip_prod audio_primary copy to vendor',
    )
    sc = _rep1(
        sc,
        'bind_ro_if_present /hoa_hal/libaudio_primary_impl.z.so /root/vendor/lib64/libaudio_primary_impl.z.so && bind_ok=$((bind_ok + 1))\n',
        'if bind_ro_if_present /hoa_hal/libaudio_primary_impl_7.z.so /root/vendor/lib64/libaudio_primary_impl.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libaudio_primary_impl_7.z.so -> /root/vendor/lib64/libaudio_primary_impl.z.so"\n'
        'fi\n',
        'bind audio_primary_impl_7 onto vendor',
    )

    # 6c. Keep HarmonyOS 7 native UserAuth V4.1, PinAuth V3.0 + native 7.0.0.111 hw_defaults.para on BOTH sys_prod & chip_prod
    sc = _rep1(
        sc,
        '    "/root/chip_prod/lib64/libuser_auth_driver.z.so:/root/vendor/lib64/libuser_auth_driver.z.so" \\\n',
        '',
        'keep v43 UserAuth V4.1 driver',
    )
    sc = _rep1(
        sc,
        '    "/root/chip_prod/lib64/libpin_auth_driver.z.so:/root/vendor/lib64/libpin_auth_driver.z.so" \\\n'
        '    "/root/chip_prod/lib64/libpin_auth_interface_service_3.0.z.so:/root/vendor/lib64/libpin_auth_interface_service_3.0.z.so" \\\n',
        '',
        'keep v43 native HMOS 7 PinAuth V3.0',
    )
    sc = _rep1(
        sc,
        '    "/root/chip_prod/etc/param/hw_defaults.para:/root/sys_prod/etc/param/hw_defaults.para" \\\n',
        '',
        'skip hmos6 hw_defaults overwrite on sys_prod',
    )
    sc = _rep1(
        sc,
        '    "/root/chip_prod/etc/window/display_manager_config.xml:/root/sys_prod/etc/window/resources/display_manager_config.xml" \\\n'
        '    "/root/chip_prod/etc/graphic/hgm_policy_config.xml:/root/sys_prod/etc/graphic/hgm_policy_config.xml" \\\n',
        '',
        'keep v43 HMOS 7-native display_manager & hgm_policy XMLs',
    )
    sc = _rep1(
        sc,
        'bind_ro_if_present /hoa_hal/hgm_policy_config.xml /root/sys_prod/etc/graphic/hgm_policy_config.xml && bind_ok=$((bind_ok + 1))\n',
        '',
        'drop legacy hgm_policy bind after HMOS 7-native patcher',
    )
    sc = _rep1(
        sc,
        'if [ -f /root/chip_prod/etc/param/hw_defaults.para ]; then\n'
        '    sed \'s/^const\\.bluetooth\\.a2dp_offload\\.supported=true$/const.bluetooth.a2dp_offload.supported=false/\' \\\n'
        '        /root/chip_prod/etc/param/hw_defaults.para > /run/hoa_debug/hw_defaults.para 2>/dev/null \\\n'
        '        && chmod 0644 /run/hoa_debug/hw_defaults.para \\\n'
        '        && bind_ro_if_present /run/hoa_debug/hw_defaults.para /root/chip_prod/etc/param/hw_defaults.para \\\n'
        '        && bind_ro_if_present /run/hoa_debug/hw_defaults.para /root/sys_prod/etc/param/hw_defaults.para \\\n'
        '        && bind_ok=$((bind_ok + 2))\n'
        'fi\n',
        'if [ -f /root/sys_prod/etc/param/hw_defaults.para ]; then\n'
        '    sed -e \'s/^const\\.bluetooth\\.a2dp_offload\\.supported=true$/const.bluetooth.a2dp_offload.supported=false/\' \\\n'
        '        -e \'s/^persist\\.sys\\.graphic\\.GpuApitype=.*/persist.sys.graphic.GpuApitype=1/\' \\\n'
        '        -e \'s/^const\\.hds\\.immersive_material_level=.*/const.hds.immersive_material_level=0/\' \\\n'
        '        -e \'s/^const\\.display\\.support_aihdr_picture=true$/const.display.support_aihdr_picture=false/\' \\\n'
        '        -e \'s/^const\\.display\\.aihdr_picture_default_enable=true$/const.display.aihdr_picture_default_enable=false/\' \\\n'
        '        /root/sys_prod/etc/param/hw_defaults.para > /run/hoa_debug/hw_defaults.para 2>/dev/null\n'
        '    grep -q \'^persist\\.sys\\.graphic\\.GpuApitype=\' /run/hoa_debug/hw_defaults.para 2>/dev/null || echo \'persist.sys.graphic.GpuApitype=1\' >> /run/hoa_debug/hw_defaults.para\n'
        '    grep -q \'^const\\.hds\\.immersive_material_level=\' /run/hoa_debug/hw_defaults.para 2>/dev/null || echo \'const.hds.immersive_material_level=0\' >> /run/hoa_debug/hw_defaults.para\n'
        '    grep -q \'^const\\.display\\.hdr_picture_support=\' /run/hoa_debug/hw_defaults.para 2>/dev/null || echo \'const.display.hdr_picture_support=true\' >> /run/hoa_debug/hw_defaults.para\n'
        '    cat >> /run/hoa_debug/hw_defaults.para <<\'EOF_V43_PARA\'\n'
        'const.hds.support_immersive=true\n'
        'rosen.ui.first.enabled=0\n'
        'rosen.ui.first.dirty.enabled=0\n'
        'rosen.partialrender.enabled=1\n'
        'rosen.uni.partialrender.enabled=1\n'
        'rosen.cachedblurpartialrender.enabled=1\n'
        'persist.sys.graphic.renderParallel=1\n'
        'persist.sys.graphic.subtreeParallelEnable=1\n'
        'persist.sys.graphic.HpsBlurEnable=0\n'
        'persist.rosen.screenroundcornerrcd.enabled=0\n'
        'persist.thermal.log.enable=false\n'
        'persist.sys.graphic.hdrimage.enabled=1\n'
        'persist.sys.graphic.hdrvideo.enabled=1\n'
        'persist.rosen.heterogeneous.hdr.enabled=0\n'
        'persist.multimedia.image.dma.enabled=true\n'
        'persist.multimedia.image.decodeDma.enabled=true\n'
        'persist.multimedia.image.surfacebuffer.enabled=true\n'
        'persist.gralloc.nopadding.enabled=false\n'
        'persist.multimedia.defaultDmaNopadding.enabled=false\n'
        'const.build.characteristics=phone\n'
        'const.product.model=ALN-AL00\n'
        'const.software.model=ALN-AL00\n'
        'const.ril.ca_product_name=ALN-AL00\n'
        'const.distributed_collaboration.productId=P14U0\n'
        'const.build.description=ALN-AL00-user 207.0.0 HUAWEIALN-AL00 111SP10-CHN-LGRP1 release-keys\n'
        'const.comp.hl.product_cust_version=ALN-AL00-CUST 7.0.0.111(C00)\n'
        'const.comp.hl.product_preload_version=ALN-AL00-PRELOAD 7.0.0.111(C00R4)\n'
        'const.comp.hl.product_cust_version.real=ALN-AL00-CUST 207.0.0.111(C00)\n'
        'const.comp.hl.product_preload_version.real=ALN-AL00-PRELOAD 207.0.0.111(C00R4)\n'
        'const.location.nlp_service_name=com.huawei.hmos.location\n'
        'const.location.nlp_ability_name=LocationServiceExtensionAbility\n'
        'const.location.geocode_service_name=com.huawei.hmos.location\n'
        'const.location.geocode_ability_name=GeocodeServiceExtensionAbility\n'
        'const.location.supl_mode=2\n'
        'const.location.agnss_server_addr=supl.platform.dbankcloud.cn\n'
        'const.location.agnss_server_port=7275\n'
        'const.location.settings_bundle_name=com.huawei.hmos.security.privacycenter\n'
        'EOF_V43_PARA\n'
        '    if [ -x /bin/gen_sm8650_sys_para.sh ]; then\n'
        '        /bin/gen_sm8650_sys_para.sh hw_defaults /run/hoa_debug/hw_defaults.para /run/hoa_debug/hw_defaults.para 2>/dev/null || true\n'
        '    fi\n'
        '    chmod 0644 /run/hoa_debug/hw_defaults.para \\\n'
        '        && bind_ro_if_present /run/hoa_debug/hw_defaults.para /root/sys_prod/etc/param/hw_defaults.para \\\n'
        '        && bind_ro_if_present /run/hoa_debug/hw_defaults.para /root/chip_prod/etc/param/hw_defaults.para \\\n'
        '        && bind_ok=$((bind_ok + 2))\n'
        '    pmsg "stage=3b v43_hw_defaults_700111_vk_partial_bound=ok"\n'
        'fi\n',
        'bind native HMOS 7 hw_defaults.para to both sys_prod and chip_prod',
    )

    # 7. HarmonyOS 7 hdf_devmgr path + location_host service + HWC/DirectComposition off + GPU sandbox + v43 CIL + quota symlink
    sc = _rep1(
        sc,
        '            "path": ["/vendor/bin/hdf_devmgr"],\n',
        '            "path": ["/system/bin/hdf_devmgr"],\n',
        'hmos7 hdf_devmgr path',
    )
    sc = _rep1(
        sc,
        '        {\n'
        '            "name": "a2dp_host",\n'
        '            "path": ["/vendor/bin/hdf_devhost", "-i", "14", "-n", "a2dp_host"],\n'
        '            "uid": "a2dp_host",\n'
        '            "gid": ["a2dp_host", "uhdf_driver", "audio", "bluetooth"],\n'
        '            "secon": "u:r:a2dp_host:s0",\n'
        '            "sandbox": 0\n'
        '        },\n',
        '        {\n'
        '            "name": "a2dp_host",\n'
        '            "path": ["/vendor/bin/hdf_devhost", "-i", "14", "-n", "a2dp_host"],\n'
        '            "uid": "a2dp_host",\n'
        '            "gid": ["a2dp_host", "uhdf_driver", "audio", "bluetooth"],\n'
        '            "secon": "u:r:a2dp_host:s0",\n'
        '            "sandbox": 0\n'
        '        },\n'
        '        {\n'
        '            "name": "location_host",\n'
        '            "path": ["/vendor/bin/hdf_devhost", "-i", "15", "-n", "location_host"],\n'
        '            "uid": "location_host",\n'
        '            "gid": ["location_host", "uhdf_driver", "gps"],\n'
        '            "secon": "u:r:location_host:s0",\n'
        '            "sandbox": 0\n'
        '        },\n'
        '        {\n'
        '            "name": "camera_host",\n'
        '            "path": ["/vendor/bin/hdf_devhost", "-i", "16", "-n", "camera_host"],\n'
        '            "uid": "camera_host",\n'
        '            "gid": ["camera_host", "uhdf_driver", "dev_camera", "dev_dma_heap", "graphics"],\n'
        '            "secon": "u:r:camera_host:s0",\n'
        '            "sandbox": 0\n'
        '        },\n'
        '        {\n'
        '            "name": "battery_extra_host",\n'
        '            "path": ["/vendor/bin/hdf_devhost", "-i", "17", "-n", "battery_extra_host"],\n'
        '            "uid": "battery_extra_host",\n'
        '            "gid": ["battery_extra_host", "uhdf_driver", "system"],\n'
        '            "secon": "u:r:battery_extra_host:s0",\n'
        '            "sandbox": 0\n'
        '        },\n'
        '        {\n'
        '            "name": "usb_host",\n'
        '            "path": ["/vendor/bin/hdf_devhost", "-i", "18", "-n", "usb_host"],\n'
        '            "uid": "usb_host",\n'
        '            "gid": ["usb_host", "uhdf_driver", "usb", "shell"],\n'
        '            "caps": ["DAC_OVERRIDE"],\n'
        '            "secon": "u:r:usb_host:s0",\n'
        '            "sandbox": 0\n'
        '        },\n'
        '        {\n'
        '            "name": "riladapter_host",\n'
        '            "path": ["/vendor/bin/hdf_devhost", "-i", "19", "-n", "riladapter_host"],\n'
        '            "uid": "riladapter_host",\n'
        '            "gid": ["riladapter_host", "uhdf_driver", "radio"],\n'
        '            "secon": "u:r:riladapter_host:s0",\n'
        '            "sandbox": 0\n'
        '        },\n'
        '        {\n'
        '            "name": "nfc_host",\n'
        '            "path": ["/vendor/bin/hdf_devhost", "-i", "20", "-n", "nfc_host"],\n'
        '            "uid": "nfc_host",\n'
        '            "gid": ["nfc_host", "uhdf_driver", "nfc"],\n'
        '            "secon": "u:r:nfc_host:s0",\n'
        '            "sandbox": 0\n'
        '        },\n'
        '        {\n'
        '            "name": "consumerir_host",\n'
        '            "path": ["/vendor/bin/hdf_devhost", "-i", "21", "-n", "consumerir_host"],\n'
        '            "uid": "consumerir_host",\n'
        '            "gid": ["consumerir_host", "uhdf_driver"],\n'
        '            "secon": "u:r:consumerir_host:s0",\n'
        '            "sandbox": 0\n'
        '        },\n'
        '        {\n'
        '            "name": "perfgenius_host",\n'
        '            "path": ["/vendor/bin/hdf_devhost", "-i", "22", "-n", "perfgenius_host", "-p", "-8", "-s", "5"],\n'
        '            "uid": "perfgenius_host",\n'
        '            "gid": ["perfgenius_host", "system"],\n'
        '            "caps": ["SYS_NICE"],\n'
        '            "secon": "u:r:perfgenius_host:s0",\n'
        '            "sandbox": 0\n'
        '        },\n',
        'add location_host to init.hmos6_waffle.cfg',
    )
    sc = _rep1(
        sc,
        '                "setparam rosen.ui.first.enabled 1",\n'
        '                "setparam rosen.ui.first.dirty.enabled 1",\n'
        '                "setparam rosen.partialrender.enabled 1",\n'
        '                "setparam rosen.uni.partialrender.enabled 1",\n'
        '                "setparam rosen.cachedblurpartialrender.enabled 1"\n'
        '            ]\n'
        '        },\n'
        '        {\n'
        '            "name": "post-fs-data",\n'
        '            "cmds": [\n'
        '                "mkdir /data/vendor 0770 root root",\n'
        '                "mkdir /data/vendor/display 0770 composer_host graphics",\n'
        '                "mkdir /data/vendor/halium-nv 0755 root root"\n'
        '            ]\n'
        '        }',
        '                "setparam rosen.ui.first.enabled 0",\n'
        '                "setparam rosen.ui.first.dirty.enabled 0",\n'
        '                "setparam rosen.partialrender.enabled 1",\n'
        '                "setparam rosen.uni.partialrender.enabled 1",\n'
        '                "setparam rosen.cachedblurpartialrender.enabled 1",\n'
        '                "setparam persist.rosen.hardwarecomposer.enabled 0",\n'
        '                "setparam persist.rosen.doDirectComposition.enabled 0",\n'
        '                "setparam vendor.setup_mpxx_dir_mode success",\n'
        '                "chown nfc_host nfc_host /dev/nq-nci",\n'
        '                "chmod 0660 /dev/nq-nci",\n'
        '                "chown consumerir_host consumerir_host /dev/oplus_consumer_ir",\n'
        '                "chmod 0660 /dev/oplus_consumer_ir"\n'
        '            ]\n'
        '        },\n'
        '        {\n'
        '            "name": "post-fs-data",\n'
        '            "cmds": [\n'
        '                "mkdir /data/vendor 0771 root root",\n'
        '                "mkdir /data/vendor/display 0770 composer_host graphics",\n'
        '                "mkdir /data/vendor/halium-nv 0755 root root",\n'
        '                "mkdir /data/vendor/harmonyboot 1777 root system",\n'
        '                "mkdir /data/service/el1/public 0711 root root",\n'
        '                "mkdir /data/service/el1/public/shader_cache 0771 system system",\n'
        '                "mkdir /data/service/el1/public/shader_cache/local 0771 system system",\n'
        '                "mkdir /data/service/el1/public/shader_cache/local/render_service 0771 graphics system",\n'
        '                "restorecon /data/service/el1/public/shader_cache",\n'
        '                "setparam persist.rosen.hardwarecomposer.enabled 0",\n'
        '                "setparam persist.rosen.doDirectComposition.enabled 0",\n'
        '                "setparam ohos.boot.minisys.mode normal",\n'
        '                "setparam vendor.setup_mpxx_dir_mode success"\n'
        '            ]\n'
        '        },\n'
        '        {\n'
        '            "name": "reboot",\n'
        '            "cmds": [\n'
        '                "write /sys/class/remoteproc/remoteproc3/state stop",\n'
        '                "sleep 1"\n'
        '            ]\n'
        '        },\n'
        '        {\n'
        '            "name": "suspend",\n'
        '            "cmds": [\n'
        '                "write /sys/class/remoteproc/remoteproc3/state stop",\n'
        '                "sleep 1"\n'
        '            ]\n'
        '        }',
        'disable rosen ui.first/cachedblur RSSubThread crash + HWC/direct composition',
    )
    sc = _rep1(
        sc,
        '        /"sandbox-path":[[:space:]]*"\\/chip_prod\\/lib64\\/passthrough"/ { in_cp = 1; next }\n'
        '        in_cp && /"check-action-status"/ {\n',
        '        /"sandbox-path":[[:space:]]*"\\/chip_prod\\/lib64\\/passthrough"/ { in_cp = 1; next }\n'
        '        /"__internal__\\.com\\.ohos\\.gpu"[[:space:]]*:/ { in_gpu = 1; next }\n'
        '        in_gpu && /"sandbox-path":[[:space:]]*"\\/vendor\\/lib64"/ { in_gpu_v64 = 1; next }\n'
        '        /"individual"[[:space:]]*:[[:space:]]*\\[/ { in_indiv = 1; next }\n'
        '        in_indiv && /^[[:space:]]*\\{[[:space:]]*$/ && !hs_added {\n'
        '            print "      \\"dev.harmonyonandroid.harmonyswitch\\": ["\n'
        '            print "        {"\n'
        '            print "          \\"sandbox-switch\\": \\"ON\\","\n'
        '            print "          \\"mount-paths\\": ["\n'
        '            print "            {"\n'
        '            print "              \\"src-path\\": \\"/data/vendor/harmonyboot\\","\n'
        '            print "              \\"sandbox-path\\": \\"/data/vendor/harmonyboot\\","\n'
        '            print "              \\"sandbox-flags\\": [\\"bind\\"],"\n'
        '            print "              \\"check-action-status\\": \\"false\\""\n'
        '            print "            }"\n'
        '            print "          ]"\n'
        '            print "        }"\n'
        '            print "      ],"\n'
        '            in_indiv = 0\n'
        '            hs_added = 1\n'
        '        }\n'
        '        (in_cp || in_gpu_v64) && /"check-action-status"/ {\n',
        'appdata-sandbox GPU trigger',
    )
    sc = _rep1(
        sc,
        '            print "              \\"check-action-status\\": \\"false\\""\n'
        '            in_cp = 0\n'
        '        }\n',
        '            print "              \\"check-action-status\\": \\"false\\""\n'
        '            if (in_cp) in_cp = 0\n'
        '            if (in_gpu_v64) { in_gpu_v64 = 0; in_gpu = 0 }\n'
        '        }\n',
        'appdata-sandbox GPU reset',
    )
    sc = sc.replace('/hoa_v41r3_sm8650.cil', '/hoa_v43_hmos7_sm8650.cil')
    b40.check('/hoa_v43_hmos7_sm8650.cil' in sc, 'v43 CIL hook missing')
    # With kernel cmdline `buildvariant=user developer_mode=1`, `/proc/dsmm/developer` returns
    # `const.security.developermode.state=true`, so libload_policy.z.so compares
    # `system_developer.cil.sha256` against `prebuild_sepolicy.system_developer.cil.sha256`
    # and would skip secilc (dropping hoa_v43_hmos7_sm8650.cil!) unless BOTH sha256 files are
    # mismatched. Mismatch both sha256 files AND keep *_developer.cil bound as fallback so
    # secilc ALWAYS compiles official Enforcing developer policy + hoa_v43_hmos7_sm8650.cil.
    sc = _rep1(
        sc,
        'bind_xattr_ro /root/tmp/.hoa_xattr/.prebuild_sepolicy_mismatch /root/vendor/etc/selinux/prebuild_sepolicy.system.cil.sha256 || rescue_loop "r5_sha_bind"\n',
        'bind_xattr_ro /root/tmp/.hoa_xattr/.prebuild_sepolicy_mismatch /root/vendor/etc/selinux/prebuild_sepolicy.system.cil.sha256 || rescue_loop "r5_sha_bind"\n'
        'if [ -f /root/vendor/etc/selinux/prebuild_sepolicy.system_developer.cil.sha256 ]; then\n'
        '    bind_xattr_ro /root/tmp/.hoa_xattr/.prebuild_sepolicy_mismatch /root/vendor/etc/selinux/prebuild_sepolicy.system_developer.cil.sha256 || rescue_loop "v43_dev_sha_bind"\n'
        '    [ "$(cat /root/system/etc/selinux/system_developer.cil.sha256 2>/dev/null)" != "$(cat /root/vendor/etc/selinux/prebuild_sepolicy.system_developer.cil.sha256 2>/dev/null)" ] || rescue_loop "v43_dev_sha_verify"\n'
        '    pmsg "v43 selinux_dev_sha=mismatched"\n'
        'fi\n'
        'if [ -f /root/system/etc/selinux/system_developer.cil ] && [ -f /root/vendor/etc/selinux/vendor_developer.cil ] && [ -f /root/vendor/etc/selinux/public_developer.cil ] && [ -f /root/system/etc/selinux/compatible_developer/40.cil ]; then\n'
        '    mount -o bind,ro /root/system/etc/selinux/system_developer.cil /root/system/etc/selinux/system.cil || rescue_loop "v43_dev_sys_cil"\n'
        '    mount -o bind,ro /root/vendor/etc/selinux/vendor_developer.cil /root/vendor/etc/selinux/vendor.cil || rescue_loop "v43_dev_vnd_cil"\n'
        '    mount -o bind,ro /root/vendor/etc/selinux/public_developer.cil /root/vendor/etc/selinux/public.cil || rescue_loop "v43_dev_pub_cil"\n'
        '    mount -o bind,ro /root/system/etc/selinux/compatible_developer/40.cil /root/system/etc/selinux/compatible/40.cil || rescue_loop "v43_dev_cmp_cil"\n'
        '    pmsg "v43 selinux_dev_cil=bound"\n'
        'fi\n',
        'bind official Enforcing developer CIL files',
    )

    sc = _rep1(
        sc,
        '[ -d /root/dev/dri ] && /bin/stage_con --setcon u:object_r:dev_dri_file:s0 /root/dev/dri 2>/dev/null || true\n'
        'for dr in /root/dev/dri/*; do [ -c "$dr" ] && /bin/stage_con --setcon u:object_r:dev_dri_file:s0 "$dr" 2>/dev/null || true; done\n',
        '[ -d /root/dev/dri ] && /bin/stage_con --setcon u:object_r:dev_dri_file:s0 /root/dev/dri 2>/dev/null || true\n'
        'for dr in /root/dev/dri/*; do [ -c "$dr" ] && /bin/stage_con --setcon u:object_r:dev_dri_file:s0 "$dr" 2>/dev/null || true; done\n'
        '[ -d /root/dev/block ] && /bin/stage_con --setcon u:object_r:dev_block_volfile:s0 /root/dev/block 2>/dev/null || true\n'
        'for bd in /root/dev/block/*; do [ -b "$bd" ] && /bin/stage_con --setcon u:object_r:dev_block_file:s0 "$bd" 2>/dev/null || true; done\n'
        'mkdir -p /root/dev/hoa_shm 2>/dev/null || true\n'
        'chmod 1777 /root/dev/hoa_shm 2>/dev/null || true\n'
        ': > /root/dev/hoa_shm/hoa_buf_meta_v1 2>/dev/null || true\n'
        'chmod 0666 /root/dev/hoa_shm/hoa_buf_meta_v1 2>/dev/null || true\n'
        '/bin/stage_con --setcon u:object_r:dev_shm:s0 /root/dev/hoa_shm 2>/dev/null || true\n'
        '/bin/stage_con --setcon u:object_r:dev_shm:s0 /root/dev/hoa_shm/hoa_buf_meta_v1 2>/dev/null || true\n',
        'pre-label /root/dev/block for quota mounts',
    )
    sc = _rep1(
        sc,
        'pb_ctx="$(tr \'\\0\' \'\\n\' < /proc/self/attr/current 2>/dev/null | head -n 1 | cut -d: -f3)"\n'
        'pmsg "v41r1 postboot_exec_con ctx=${pb_ctx:-none}"\n',
        'pb_ctx="$(tr \'\\0\' \'\\n\' < /proc/self/attr/current 2>/dev/null | head -n 1 | cut -d: -f3)"\n'
        'pmsg "v41r1 postboot_exec_con ctx=${pb_ctx:-none}"\n'
        'hmos_dev="$(cat /run/hoa_debug/hmos_data_dev 2>/dev/null | tr -d \' \\r\\n\')"\n'
        'if [ -n "$hmos_dev" ] && [ -b "/proc/1/root${hmos_dev}" ]; then\n'
        '    ud_ok=0\n'
        '    for ulink in \\\n'
        '        /proc/1/root/dev/block/by-name/userdata \\\n'
        '        /proc/1/root/dev/block/platform/soc/1d84000.ufshc/by-name/userdata; do\n'
        '        udir="${ulink%/*}"\n'
        '        if [ -d "$udir" ]; then\n'
        '            rm -f "$ulink" 2>/dev/null || true\n'
        '            ln -s "$hmos_dev" "$ulink" 2>/dev/null || true\n'
        '            chroot /proc/1/root /system/bin/toybox chcon -h u:object_r:dev_block_file:s0 "${ulink#/proc/1/root}" 2>/dev/null || true\n'
        '            got_tgt="$(readlink "$ulink" 2>/dev/null || chroot /proc/1/root /system/bin/toybox readlink "${ulink#/proc/1/root}" 2>/dev/null || true)"\n'
        '            [ "$got_tgt" = "$hmos_dev" ] && ud_ok=$((ud_ok + 1))\n'
        '        fi\n'
        '    done\n'
        '    pmsg "v43 userdata_quota_link target=${hmos_dev} ok=${ud_ok}"\n'
        'fi\n'
        '# Start hoa_bt_bridge early inside Halium [vendor] linker namespace (/data/nativetest64/vendor)\n'
        '# so @hoa_bt_bridge is listening before bluetooth_service finishes dependency checks.\n'
        'bt_sm_pid="$(pidof servicemanager 2>/dev/null | awk \'{print $1}\')"\n'
        '# v43r15: /dev/nq-nci and /dev/oplus_consumer_ir are created asynchronously by Halium vendor_dlkm;\n'
        '# apply exact HDF host UID/GID ownership (nfc_host=3042, consumerir_host=5201) once nodes appear.\n'
        '(\n'
        '    trap \'\' HUP INT TERM\n'
        '    n_ok=0; ir_ok=0; di=0\n'
        '    while [ "$di" -lt 20 ] && { [ "$n_ok" = "0" ] || [ "$ir_ok" = "0" ]; }; do\n'
        '        if [ "$n_ok" = "0" ] && [ -c /proc/1/root/dev/nq-nci ]; then\n'
        '            chown 3042:3042 /proc/1/root/dev/nq-nci 2>/dev/null || true\n'
        '            chmod 0660 /proc/1/root/dev/nq-nci 2>/dev/null || true\n'
        '            n_ok=1\n'
        '        fi\n'
        '        if [ "$ir_ok" = "0" ] && [ -c /proc/1/root/dev/oplus_consumer_ir ]; then\n'
        '            chown 5201:5201 /proc/1/root/dev/oplus_consumer_ir 2>/dev/null || true\n'
        '            chmod 0660 /proc/1/root/dev/oplus_consumer_ir 2>/dev/null || true\n'
        '            ir_ok=1\n'
        '        fi\n'
        '        [ "$n_ok" = "1" ] && [ "$ir_ok" = "1" ] && break\n'
        '        sleep 1; di=$((di + 1))\n'
        '    done\n'
        '    echo "v43_nfc_ir_dev nfc=${n_ok} ir=${ir_ok} tries=${di}" > /dev/kmsg 2>/dev/null || true\n'
        ') </dev/null >/dev/null 2>&1 &\n'
        '# v43r24: One-shot SM8650 scheduler/WALT-UAG/bus_dcvs/Adreno750/cpuset/uclamp tuner\n'
        '# (initial pass once cgroups appear + reinforcement pass after render_service/HWC settle).\n'
        'if [ -x /bin/tune_sm8650_perf.sh ]; then\n'
        '    (\n'
        '        trap \'\' HUP INT TERM\n'
        '        [ -x /bin/gen_sm8650_bg_fixes.sh ] && /bin/gen_sm8650_bg_fixes.sh freezer /proc/1/root/dev 2>/dev/null || true\n'
        '        pi=0\n'
        '        while [ "$pi" -lt 15 ]; do\n'
        '            [ -f /proc/1/root/dev/cpuctl/top-app/cpu.uclamp.min ] && break\n'
        '            sleep 1; pi=$((pi + 1))\n'
        '        done\n'
        '        /bin/tune_sm8650_perf.sh all\n'
        '        sleep 18\n'
        '        /bin/tune_sm8650_perf.sh all\n'
        '        sleep 25\n'
        '        /bin/tune_sm8650_perf.sh cgroups\n'
        '    ) </dev/null >/dev/null 2>&1 &\n'
        'fi\n'
        'if [ -x /hoa_hal/hoa_bt_bridge ] && [ -n "$bt_sm_pid" ] && [ -d "/proc/${bt_sm_pid}/root/data" ]; then\n'
        '    mkdir -p "/proc/${bt_sm_pid}/root/data/nativetest64/vendor" 2>/dev/null || true\n'
        '    cp -f /hoa_hal/hoa_bt_bridge "/proc/${bt_sm_pid}/root/data/nativetest64/vendor/hoa_bt_bridge" 2>/dev/null || true\n'
        '    chmod 0755 "/proc/${bt_sm_pid}/root/data/nativetest64/vendor/hoa_bt_bridge" 2>/dev/null || true\n'
        '    /bin/stage_con --setcon u:object_r:halium_file:s0 "/proc/${bt_sm_pid}/root/data/nativetest64/vendor/hoa_bt_bridge" 2>/dev/null || true\n'
        '    (\n'
        '        trap \'\' HUP INT TERM\n'
        '        bt_tgt="$bt_sm_pid"\n'
        '        while true; do\n'
        '            [ -d "/proc/${bt_tgt}" ] || bt_tgt="$(pidof servicemanager 2>/dev/null | awk \'{print $1}\')"\n'
        '            [ -n "$bt_tgt" ] || break\n'
        '            /bin/busybox nsenter -t "$bt_tgt" -m -p -u -i /data/nativetest64/vendor/hoa_bt_bridge --sock @hoa_bt_bridge >>/run/hoa_debug/bt_bridge.log 2>&1\n'
        '            sleep 2\n'
        '        done\n'
        '    ) </dev/null >/dev/null 2>&1 &\n'
        '    pmsg "stage=5f v43 hoa_bt_bridge supervisor started sm_pid=${bt_sm_pid}"\n'
        'fi\n'
        'if [ -x /hoa_hal/hoa_camera_bridge ] && [ -n "$bt_sm_pid" ] && [ -d "/proc/${bt_sm_pid}/root/data" ]; then\n'
        '    mkdir -p "/proc/${bt_sm_pid}/root/data/nativetest64/vendor" 2>/dev/null || true\n'
        '    cp -f /hoa_hal/hoa_camera_bridge "/proc/${bt_sm_pid}/root/data/nativetest64/vendor/hoa_camera_bridge" 2>/dev/null || true\n'
        '    chmod 0755 "/proc/${bt_sm_pid}/root/data/nativetest64/vendor/hoa_camera_bridge" 2>/dev/null || true\n'
        '    /bin/stage_con --setcon u:object_r:halium_file:s0 "/proc/${bt_sm_pid}/root/data/nativetest64/vendor/hoa_camera_bridge" 2>/dev/null || true\n'
        '    (\n'
        '        trap \'\' HUP INT TERM\n'
        '        cam_tgt="$bt_sm_pid"\n'
        '        # Ensure Qualcomm SM8650 EVA/CVP (/dev/cvp) module is loaded for CamX Titan 880 pipelines.\n'
        '        eva_ko="/proc/${cam_tgt}/root/vendor_dlkm/lib/modules/msm-eva.ko"\n'
        '        ei=0\n'
        '        while [ ! -d /sys/module/msm_eva ] && [ "$ei" -lt 30 ]; do\n'
        '            [ -d "/proc/${cam_tgt}" ] || cam_tgt="$(pidof servicemanager 2>/dev/null | awk \'{print $1}\')"\n'
        '            eva_ko="/proc/${cam_tgt}/root/vendor_dlkm/lib/modules/msm-eva.ko"\n'
        '            if [ -n "$cam_tgt" ] && [ -d /sys/module/synx_driver ] && [ -d /sys/module/frpc_adsprpc ] && [ -f "$eva_ko" ]; then\n'
        '                /bin/busybox insmod "$eva_ko" 2>/dev/null || true\n'
        '                [ -d /sys/module/msm_eva ] && break\n'
        '            fi\n'
        '            sleep 2\n'
        '            ei=$((ei + 1))\n'
        '        done\n'
        '        [ -d /sys/module/msm_eva ] && sleep 1\n'
        '        [ -w /sys/devices/virtual/cvp/cvp/boot ] && echo 1 > /sys/devices/virtual/cvp/cvp/boot 2>/dev/null || true\n'
        '        echo "v43_cam_eva msm_eva=$([ -d /sys/module/msm_eva ] && echo 1 || echo 0) cvp=$([ -c "/proc/${cam_tgt}/root/dev/cvp" ] && echo 1 || echo 0) tries=${ei}" > /dev/kmsg 2>/dev/null || true\n'
        '        while true; do\n'
        '            [ -d "/proc/${cam_tgt}" ] || cam_tgt="$(pidof servicemanager 2>/dev/null | awk \'{print $1}\')"\n'
        '            [ -n "$cam_tgt" ] || break\n'
        '            /bin/busybox nsenter -t "$cam_tgt" -m -p -u -i /data/nativetest64/vendor/hoa_camera_bridge --sock @hoa_camera_bridge >>/run/hoa_debug/camera_bridge.log 2>&1\n'
        '            sleep 2\n'
        '        done\n'
        '    ) </dev/null >/dev/null 2>&1 &\n'
        '    pmsg "stage=5f v43 hoa_camera_bridge supervisor started sm_pid=${bt_sm_pid}"\n'
        'fi\n',
        'redirect RAM-only userdata symlink to hmos_data for quotactl',
    )

    # 8. Strip legacy v41 diagnostic CPU burners
    probe_start = sc.index('start_v41r1_desktop_probe() {\n')
    probe_end = sc.index('\n# Stage 5f: Asynchronous post-boot SM8650', probe_start)
    sc = sc[:probe_start] + sc[probe_end:]

    hilog_pipe_start = sc.index('# v41r11: bounded, anti-recursion streaming hilog forwarder')
    hilog_pipe_end = sc.index('\nAR="/proc/1/root/android"\n', hilog_pipe_start)
    sc = sc[:hilog_pipe_start] + sc[hilog_pipe_end + 1:]

    if mode == 'diag':
        sc = _rep1(
            sc,
            'start_waffle_hmos6_postboot </dev/null >"${HOA_RUN_DIR}/postboot_bringup.log" 2>&1 &\n',
            'start_hmos7_early_debugd() {\n'
            '    i=0\n'
            '    while [ "$i" -lt 16 ]; do\n'
            '        [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ] && break\n'
            '        usleep 500000 2>/dev/null || sleep 1\n'
            '        i=$((i + 1))\n'
            '    done\n'
            '    sleep 1\n'
            '    if [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ] && [ -x /bin/exec_con ]; then\n'
            '        exec /bin/exec_con u:r:hoa_androidd:s0 /bin/sh -c \'trap "" HUP INT TERM; while true; do [ -w /sys/kernel/config/usb_gadget/hoa_dbg/UDC ] && [ -z "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null)" ] && echo a600000.dwc3 > /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null || true; /bin/hoa_debugd --port 0 --tty /dev/ttyGS0 --run-dir /run/hoa_debug >/dev/null 2>&1; sleep 1; done\'\n'
            '    else\n'
            '        trap "" HUP INT TERM\n'
            '        while true; do /bin/hoa_debugd --port 0 --tty /dev/ttyGS0 --run-dir /run/hoa_debug >/dev/null 2>&1; sleep 1; done\n'
            '    fi\n'
            '}\n'
            'start_hmos7_early_debugd </dev/null >/dev/null 2>&1 &\n'
            'start_waffle_hmos6_postboot </dev/null >"${HOA_RUN_DIR}/postboot_bringup.log" 2>&1 &\n',
            'diag early postboot debugd',
        )

    sc = _rep1(
        sc,
        '    pmsg "stage=5f sm8650 sensors multihal_cnt=${sns_cnt} sensorservice_pid=$(pidof sensorservice 2>/dev/null | awk \'{print $1}\') sensors_sa_pid=$(pidof sensors 2>/dev/null | awk \'{print $1}\')"\n'
        'fi\n',
        '    pmsg "stage=5f sm8650 sensors multihal_cnt=${sns_cnt} sensorservice_pid=$(pidof sensorservice 2>/dev/null | awk \'{print $1}\') sensors_sa_pid=$(pidof sensors 2>/dev/null | awk \'{print $1}\')"\n'
        '    # Stage 5f-mpss: Controlled SM8650 MPSS bringup for hardware multi-constellation GNSS.\n'
        '    # Hard safety invariants: (1) kill-switch hoa.disable_mpss=1, (2) requires dynamic\n'
        '    # sar_regionmark from RO my_region + /proc/oplus_rf/rf_cable + restarted rmt_storage,\n'
        '    # (3) ALWAYS forces recovery=enabled and verifies readback BEFORE writing start\n'
        '    # (NEVER writes disabled to recovery), (4) best-effort non-blocking on error.\n'
        '    mpss_st="skipped"\n'
        '    if ! grep -qw "hoa.disable_mpss=1" /proc/cmdline 2>/dev/null && grep -q "^ro\\.vendor\\.oplus\\.radio\\.sar_regionmark=" /run/hoa_debug/oplus_radio.env 2>/dev/null; then\n'
        '        rf_ko="/proc/${sm_pid}/root/vendor_dlkm/lib/modules/oplus_network_rf_cable_monitor.ko"\n'
        '        [ -r /proc/oplus_rf/rf_cable ] || { [ -s "$rf_ko" ] && insmod "$rf_ko" 2>/dev/null || true; }\n'
        '        if [ -r /proc/oplus_rf/rf_cable ]; then\n'
        '            while IFS="=" read -r rk rv; do\n'
        '                [ -n "$rk" ] && [ -n "$rv" ] && $NSENTER_BIN -t "$sm_pid" -m -p /system/bin/setprop "$rk" "$rv" 2>/dev/null || true\n'
        '            done < /run/hoa_debug/oplus_radio.env\n'
        '            $NSENTER_BIN -t "$sm_pid" -m -p /system/bin/setprop ctl.restart vendor.rmt_storage 2>/dev/null || true\n'
        '            ri=0\n'
        '            while [ "$ri" -lt 6 ]; do\n'
        '                [ -n "$(pidof rmt_storage 2>/dev/null)" ] && break\n'
        '                usleep 500000 2>/dev/null || sleep 1\n'
        '                ri=$((ri + 1))\n'
        '            done\n'
        '            if [ -n "$(pidof rmt_storage 2>/dev/null)" ]; then\n'
        '                if [ ! -e /sys/bus/platform/devices/4080000.remoteproc-mss/driver ] && [ -w /sys/bus/platform/devices/4080000.remoteproc-mss/driver_override ]; then\n'
        '                    echo "" > /sys/bus/platform/devices/4080000.remoteproc-mss/driver_override 2>/dev/null || true\n'
        '                    echo "4080000.remoteproc-mss" > /sys/bus/platform/drivers/qcom_q6v5_pas/bind 2>/dev/null || true\n'
        '                fi\n'
        '                mss_rproc=""\n'
        '                for rp in /sys/class/remoteproc/remoteproc*; do\n'
        '                    [ -d "$rp" ] || continue\n'
        '                    if [ "$(readlink "${rp}/device" 2>/dev/null | sed \'s#.*/##\')" = "4080000.remoteproc-mss" ]; then\n'
        '                        mss_rproc="$rp"\n'
        '                        break\n'
        '                    fi\n'
        '                done\n'
        '                if [ -n "$mss_rproc" ] && [ -w "${mss_rproc}/recovery" ] && [ -w "${mss_rproc}/state" ]; then\n'
        '                    echo enabled > "${mss_rproc}/recovery" 2>/dev/null || true\n'
        '                    if [ "$(cat "${mss_rproc}/recovery" 2>/dev/null)" = "enabled" ]; then\n'
        '                        if [ -z "$(pidof pm-service 2>/dev/null)" ] && [ -x "/proc/${sm_pid}/root/vendor/bin/pm-service" ]; then\n'
        '                            $NSENTER_BIN -t "$sm_pid" -m -p -u -i /vendor/bin/pm-service </dev/null >/dev/null 2>&1 &\n'
        '                            sleep 1\n'
        '                        fi\n'
        '                        if [ "$(cat "${mss_rproc}/state" 2>/dev/null)" != "running" ]; then\n'
        '                            echo start > "${mss_rproc}/state" 2>/dev/null || true\n'
        '                            sleep 2\n'
        '                        fi\n'
        '                        mpss_st="$(cat "${mss_rproc}/state" 2>/dev/null || echo unknown)"\n'
        '                    else\n'
        '                        mpss_st="recovery_guard_refused"\n'
        '                    fi\n'
        '                else\n'
        '                    mpss_st="rproc_missing"\n'
        '                fi\n'
        '            else\n'
        '                mpss_st="rmt_storage_missing"\n'
        '            fi\n'
        '        else\n'
        '            mpss_st="rf_cable_missing"\n'
        '        fi\n'
        '    fi\n'
        '    pmsg "stage=5f v43_mpss state=${mpss_st}"\n'
        '    if [ -x /hoa_hal/hoa_gnss_bridge ] && [ -d "/proc/${sm_pid}/root/data" ]; then\n'
        '        mkdir -p "/proc/${sm_pid}/root/data/hoa_bin" 2>/dev/null || true\n'
        '        mount -t tmpfs -o mode=0755,size=2M tmpfs "/proc/${sm_pid}/root/data/hoa_bin" 2>/dev/null || true\n'
        '        cp -f /hoa_hal/hoa_gnss_bridge "/proc/${sm_pid}/root/data/hoa_bin/hoa_gnss_bridge" 2>/dev/null || true\n'
        '        chmod 0755 "/proc/${sm_pid}/root/data/hoa_bin/hoa_gnss_bridge" 2>/dev/null || true\n'
        '        /bin/stage_con --setcon u:object_r:halium_file:s0 "/proc/${sm_pid}/root/data/hoa_bin/hoa_gnss_bridge" 2>/dev/null || true\n'
        '        (\n'
        '            trap \'\' HUP INT TERM\n'
        '            gnss_tgt="$sm_pid"\n'
        '            while true; do\n'
        '                [ -d "/proc/${gnss_tgt}" ] || gnss_tgt="$(pidof servicemanager 2>/dev/null | awk \'{print $1}\')"\n'
        '                [ -n "$gnss_tgt" ] || break\n'
        '                $NSENTER_BIN -t "$gnss_tgt" -m -p -u -i /data/hoa_bin/hoa_gnss_bridge --sock @hoa_gnss_bridge >>/run/hoa_debug/gnss_bridge.log 2>&1\n'
        '                sleep 2\n'
        '            done\n'
        '        ) </dev/null >/dev/null 2>&1 &\n'
        '        pmsg "stage=5f v43 hoa_gnss_bridge supervisor started sm_pid=${sm_pid}"\n'
        '    fi\n'
        '    if [ -x /hoa_hal/hoa_ril_bridge ] && [ -d "/proc/${sm_pid}/root/data" ]; then\n'
        '        mkdir -p "/proc/${sm_pid}/root/data/hoa_bin" 2>/dev/null || true\n'
        '        cp -f /hoa_hal/hoa_ril_bridge "/proc/${sm_pid}/root/data/hoa_bin/hoa_ril_bridge" 2>/dev/null || true\n'
        '        chmod 0755 "/proc/${sm_pid}/root/data/hoa_bin/hoa_ril_bridge" 2>/dev/null || true\n'
        '        /bin/stage_con --setcon u:object_r:halium_file:s0 "/proc/${sm_pid}/root/data/hoa_bin/hoa_ril_bridge" 2>/dev/null || true\n'
        '        (\n'
        '            trap \'\' HUP INT TERM\n'
        '            ril_tgt="$sm_pid"\n'
        '            while true; do\n'
        '                [ -d "/proc/${ril_tgt}" ] || ril_tgt="$(pidof servicemanager 2>/dev/null | awk \'{print $1}\')"\n'
        '                [ -n "$ril_tgt" ] || break\n'
        '                $NSENTER_BIN -t "$ril_tgt" -m -p -u -i /data/hoa_bin/hoa_ril_bridge --sock @hoa_ril_bridge >>/run/hoa_debug/ril_bridge.log 2>&1\n'
        '                sleep 2\n'
        '            done\n'
        '        ) </dev/null >/dev/null 2>&1 &\n'
        '        pmsg "stage=5f v43 hoa_ril_bridge supervisor started sm_pid=${sm_pid}"\n'
        '    fi\n'
        'fi\n',
        'start hoa_gnss_bridge inside Halium namespace',
    )

    pb_anchor = (
        'if [ -w /sys/kernel/config/usb_gadget/hoa_dbg/UDC ] && [ -z "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null)" ]; then\n'
        '    echo "a600000.dwc3" > /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null || true\n'
        'fi\n'
    )
    pb_tail_start = sc.index(pb_anchor)
    pb_tail_end = sc.index('HOA_V41_PB_EOF\n')

    if mode == 'prod':
        pb_tail = """pb_a="$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null | cut -c1)"
pb_b="$(cat /sys/class/power_supply/battery/capacity 2>/dev/null | tr -cd '0-9')"
pb_c=0; [ -e /proc/asound/card0 ] && pb_c=1
pb_w=0; [ -d /sys/class/net/wlan0 ] && pb_w=1
pb_v=0; [ -c /proc/1/root/dev/video32 ] && pb_v=1
pb_t=0; [ -n "$(pidof touchDaemon 2>/dev/null)" ] && pb_t=1
pb_m="$(printf '%s' "${mpss_st:-n}" | cut -c1)"
pmsg "v43_prod postboot_hw A${pb_a:-n}_B${pb_b:-n}_C${pb_c}_W${pb_w}_V${pb_v}_T${pb_t}_S${sns_cnt:-0}_M${pb_m:-n}"

# Low-space /data/log safety guard (< 2 GiB free -> purge expired log archives only; never touch hmos7_ro or app data)
avail_kb="$(chroot /proc/1/root /system/bin/toybox df -k /data 2>/dev/null | awk 'NR==2 {print $4}' | tr -cd '0-9')"
if [ -n "$avail_kb" ] && [ "$avail_kb" -lt 2097152 ]; then
    rm -f /proc/1/root/data/log/hilog/*.gz /proc/1/root/data/log/faultlog/faultlogger/* \\
          /proc/1/root/data/log/faultlog/temp/* /proc/1/root/data/log/warninglog/* \\
          /proc/1/root/data/log/eventlog/* 2>/dev/null || true
    pmsg "v43_prod log_trim triggered avail_kb=${avail_kb}"
fi

# Health-Gated Watchdog Disarm: require 2 consecutive live checks (~5s apart) of ALL 5 real signals
ok_streak=0
disarmed=0
hi=0
while [ "$hi" -lt 32 ]; do
    enf="$(cat /sys/fs/selinux/enforce 2>/dev/null | tr -cd '0-9')"
    bc="$(chroot /proc/1/root /system/bin/param get bootevent.boot.completed 2>/dev/null | tr -d ' \\r\\n')"
    p_rs="$(pidof render_service 2>/dev/null | awk '{print $1}')"
    p_sb="$(pidof com.ohos.sceneboard 2>/dev/null | awk '{print $1}')"
    p_ch="$(pidof composer_host 2>/dev/null | awk '{print $1}')"
    if [ "$enf" = "1" ] && [ "$bc" = "true" ] && [ -n "$p_rs" ] && [ -n "$p_sb" ] && [ -n "$p_ch" ]; then
        ok_streak=$((ok_streak + 1))
        if [ "$ok_streak" -ge 2 ]; then
            up_now="$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0)"
            printf 'disarm_health_ok up=%s rs=%s sb=%s ch=%s\\n' "$up_now" "$p_rs" "$p_sb" "$p_ch" > /run/hoa_debug/disarm 2>/dev/null || true
            sleep 2
            wd_st="$(awk '{print $1}' /run/hoa_debug/watchdog.status 2>/dev/null || true)"
            if [ "$wd_st" != "state=disarmed" ]; then
                wd_pid="$(cat /run/hoa_debug/watchdog.pid 2>/dev/null | tr -cd '0-9')"
                [ -n "$wd_pid" ] && kill -TERM "$wd_pid" 2>/dev/null || true
                sleep 1
                wd_st="$(awk '{print $1}' /run/hoa_debug/watchdog.status 2>/dev/null || true)"
            fi
            pmsg "v43_prod health_watchdog_disarmed up=${up_now} ${wd_st:-unknown} avail_kb=${avail_kb:-0}"
            disarmed=1
            break
        fi
    else
        ok_streak=0
    fi
    sleep 5
    hi=$((hi + 1))
done
[ "$disarmed" = "1" ] || pmsg "v43_prod health_gate_not_met_keeping_watchdog_armed"
"""
    else:
        pb_tail = """if [ -w /sys/kernel/config/usb_gadget/hoa_dbg/UDC ] && [ -z "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null)" ]; then
    echo "a600000.dwc3" > /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null || true
fi
ok_streak=0
hi=0
while [ "$hi" -lt 44 ]; do
    enf="$(cat /sys/fs/selinux/enforce 2>/dev/null | tr -cd '0-9')"
    bc="$(chroot /proc/1/root /system/bin/param get bootevent.boot.completed 2>/dev/null | tr -d ' \\r\\n')"
    p_rs="$(pidof render_service 2>/dev/null | awk '{print $1}')"
    p_sb="$(pidof com.ohos.sceneboard 2>/dev/null | awk '{print $1}')"
    p_ch="$(pidof composer_host 2>/dev/null | awk '{print $1}')"
    if [ "$enf" = "1" ] && [ "$bc" = "true" ] && [ -n "$p_rs" ] && [ -n "$p_sb" ] && [ -n "$p_ch" ]; then
        ok_streak=$((ok_streak + 1))
        if [ "$ok_streak" -ge 2 ]; then
            printf 'disarm_v43_diag_ok\\n' > /run/hoa_debug/disarm 2>/dev/null || true
            sleep 2
            wd_pid="$(cat /run/hoa_debug/watchdog.pid 2>/dev/null | tr -cd '0-9')"
            [ -n "$wd_pid" ] && kill -TERM "$wd_pid" 2>/dev/null || true
            pmsg "v43_diag watchdog_disarmed rs=${p_rs} sb=${p_sb} ch=${p_ch}"
            break
        fi
    else
        ok_streak=0
    fi
    sleep 5
    hi=$((hi + 1))
done
"""

    sc = sc[:pb_tail_start] + pb_tail + sc[pb_tail_end:]
    sc = sc.replace('/bin/ram_xattr', 'HOA_V40=ram-only /bin/ram_xattr')
    sc = sc.replace('v41r16_sm8650_enforcing_full_hw_215s_audio_xattr_zero_copy',
                    f'v43_{mode}_hmos7_700111_sm8650_enforcing_persist_80g')
    subprocess.run(['sh', '-n'], input=sc.encode(), check=True)
    return sc.encode()


def make_initramfs(image: bytes, mode: str):
    b40.check(mode in ('prod', 'diag'), f'bad mode: {mode}')
    start, end, v41_payload, _ = b41.make_initramfs(image, b41.R16_DIR, 'r16')
    base_items = b40.parse_cpio(v41_payload)

    PRIVATE.mkdir(mode=0o700, exist_ok=True, parents=True)
    OUT_DIR.mkdir(mode=0o700, exist_ok=True, parents=True)

    subprocess.run(['make', '-C', str(HB_DIR), 'all', 'arm64'], check=True)
    hb_bin = (b42.HB_BIN_DIR / 'harmonyboot.arm64').read_bytes()
    sw_bin = (b42.HB_BIN_DIR / 'hb_switch.arm64').read_bytes()
    b40.check(sw_bin[:4] == b'\x7fELF' and sw_bin[4] == 2 and sw_bin[18] == 183, 'bad hb_switch elf')
    b40.check(not any(w in sw_bin for w in (b'/Users/', b'/home/', b'/system/bin/linker64')), 'unsafe hb_switch content')
    dm_rm_bin = (b42.HB_BIN_DIR / 'hb_dm_remove.arm64').read_bytes()
    sel_bin = b42.compile_static_arm64(HB_DIR / 'hb_v42_select.c', PRIVATE / 'hb_v42_select.arm64')
    meta_bin = b42.compile_static_arm64(DUALBOOT_DIR / 'hmos_data_meta.c', PRIVATE / 'hmos_data_meta.arm64')
    reb_bin = b42.compile_static_arm64(DUALBOOT_DIR / 'hb_reboot.c', PRIVATE / 'hb_reboot.arm64')
    loop_bin = b42.compile_static_arm64(LOOP7_SRC, PRIVATE / 'hmos7_loop.arm64')
    rt_tune_bin = b42.compile_static_arm64(RT_TUNE_SRC, PRIVATE / 'hoa_rt_tune.arm64')

    buf_vdi_so = b42.compile_ohos_shared(
        src=BUF_VDI7_SRC,
        out=PRIVATE / 'libdisplay_buffer_vdi_impl.z.so',
        soname='libdisplay_buffer_vdi_impl.z.so',
        link_libs=[b42.L53_LIB64 / 'libc.so', b42.L53_LIB64 / 'libc++.so'],
        expected_needed=['libc.so', 'libc++.so'],
        required_exports=['CreateDisplayBufferVdi', 'DestroyDisplayBufferVdi'],
        rpath='/chip_prod/lib64/hybris:/system/lib64/chipset-pub-sdk:/system/lib64',
    )
    hvgr_so = b42.compile_ohos_shared(
        src=b42.HVGR_EGL_SRC,
        out=PRIVATE / 'libhvgr_v200.so',
        soname='libhvgr_v200.so',
        link_libs=[
            b42.HYBRIS_OUT / 'libhmos6_hybris_env.so',
            b42.L53_LIB64 / 'libc.so',
        ],
        expected_needed=['libhmos6_hybris_env.so', 'libc.so'],
        required_exports=[
            'eglGetDisplay', 'eglInitialize', 'eglMakeCurrent',
            'eglSwapBuffers', 'eglSwapBuffersWithDamageKHR',
            'eglSwapBuffersWithDamageEXT', 'eglCreateImageKHR', 'eglGetProcAddress',
            'clGetPlatformIDs', 'clCreateBufferWithProperties', 'clImportMemoryARM',
        ],
        rpath='$ORIGIN:/chip_prod/lib64/hybris:/chip_prod/lib64:/system/lib64/chipset-pub-sdk:/system/lib64',
        use_rpath_tag=True,
        no_as_needed=True,
        nodelete=True,
    )
    vulkan_icd_so = b42.compile_ohos_shared(
        src=VULKAN_ICD_SRC,
        out=PRIVATE / 'vulkan.adreno_ohos.so',
        soname='vulkan.hvgr_v200.so',
        link_libs=[b42.L53_LIB64 / 'libc.so'],
        expected_needed=['libc.so'],
        required_exports=[
            'vk_icdNegotiateLoaderICDInterfaceVersion',
            'vk_icdGetInstanceProcAddr',
            'vkGetInstanceProcAddr',
            'vkGetDeviceProcAddr',
        ],
        rpath='/chip_prod/lib64/hybris:/system/lib64/chipset-pub-sdk:/system/lib64',
        nodelete=True,
    )
    chipset_vsync_so = b42.compile_ohos_shared(
        src=CHIPSET_VSYNC_SRC,
        out=PRIVATE / 'libchipset_vsync.z.so',
        soname='libchipset_vsync.z.so',
        link_libs=[b42.L53_LIB64 / 'libc.so'],
        expected_needed=['libc.so'],
        required_exports=['InitChipsetVsyncImpl', 'SetVsyncImpl'],
        rpath='/system/lib64',
        no_as_needed=True,
    )
    huks7_so = compile_huks12_shim(PRIVATE / 'libhuks_ca_hdi_7.z.so')
    audio7_so = compile_audio7_shim(PRIVATE / 'libaudio_primary_impl_7.z.so')
    audio_base_so = compile_audio_base_v43(PRIVATE / 'libaudio_primary_base_v43.z.so')
    composer_vdi_so = compile_composer_vdi_v43(PRIVATE / 'libdisplay_composer_vdi_impl.z.so')
    bms_oplus_so = compile_bms_oplus_chg(PRIVATE / 'libbms_hidl_interface.so')
    gnss_bridge_bin = compile_gnss_bridge(PRIVATE / 'hoa_gnss_bridge.arm64')
    bt_bridge_bin = compile_bt_bridge(PRIVATE / 'hoa_bt_bridge.arm64')
    cam_bridge_bin = compile_camera_bridge(PRIVATE / 'hoa_camera_bridge.arm64')
    ril_bridge_bin = compile_ril_bridge(PRIVATE / 'hoa_ril_bridge.arm64')

    ua41_drv_path = HMOS7_LAB / 'libuser_auth_driver.z.so'
    ua41_svc_path = HMOS7_LAB / 'libuser_auth_interface_service_4.1.z.so'
    gnss_drv_path = HMOS7_LAB / 'liblocation_gnss_hdi_driver.z.so'
    gnss_svc_path = HMOS7_LAB / 'libgnss_interface_service_2.0.z.so'
    bt_drv_path = HMOS7_LAB / 'libbluetooth_hci_hdi_driver.z.so'
    bt_svc_path = HMOS7_LAB / 'libhci_interface_service_1.0.z.so'
    cam_host_path = HMOS7_LAB / 'libcamera_host_service_1.0.z.so'
    omx_core_path = HMOS7_LAB / 'libOMX_Core.z.so'
    batt20_svc_path = HMOS7_LAB / 'libbattery_interface_service_2.0.z.so'
    usb_dev_drv_path = HMOS7_LAB / 'libusb_device_driver.z.so'
    usb_port_drv_path = HMOS7_LAB / 'libusb_port_driver.z.so'
    usbfn_mtp_svc_path = HMOS7_LAB / 'libusbfn_mtp_interface_service_1.0.z.so'
    ril_drv_path = HMOS7_LAB / 'libril_driver.z.so'
    ril_svc_path = HMOS7_LAB / 'libril_service_1.5.z.so'
    nfc_drv_path = HMOS7_LAB / 'libnfc_hdi_driver.z.so'
    nfc_svc_path = HMOS7_LAB / 'libnfc_interface_service_1.1.z.so'
    ir_svc_path = HMOS7_LAB / 'libconsumer_ir_service_1.0.z.so'
    a2dp_pt_path = HMOS7_LAB / 'libhdi_audio_bluetooth.z.so'
    a2dp_srv_path = HMOS7_LAB / 'libaudio_bluetooth_hdi_adapter_server.z.so'
    pin_drv_path = HMOS7_LAB / 'libpin_auth_driver.z.so'
    pin_svc_path = HMOS7_LAB / 'libpin_auth_interface_service_3.0.z.so'
    sensor_vdi_path = HMOS7_LAB / 'libhdi_sensor_impl.z.so'
    light_svc_path = HMOS7_LAB / 'liblight_interface_service_1.0.z.so'
    de_svc_path = HMOS7_LAB / 'libdisplay_engine_wrapper_service_1.1.z.so'
    pg_svc_path = HMOS7_LAB / 'libperfgenius_service_1.0.z.so'
    b40.check(ua41_drv_path.is_file() and ua41_svc_path.is_file(), 'missing UserAuth V4.1 .so (run build_userauth41.sh)')
    b40.check(gnss_drv_path.is_file() and gnss_svc_path.is_file(), 'missing GNSS V2.0 .so (run build_gnss20.sh)')
    b40.check(bt_drv_path.is_file() and bt_svc_path.is_file(), 'missing Bluetooth HCI V1.0 .so (run build_bt10.sh)')
    b40.check(cam_host_path.is_file(), 'missing Camera V1.0 .so (run build_camera10.sh)')
    b40.check(omx_core_path.is_file(), 'missing OMX Core .so (run build_omx_vidc.sh)')
    b40.check(batt20_svc_path.is_file(), 'missing Battery V2.0 .so (run build_battery20.sh)')
    b40.check(usb_dev_drv_path.is_file() and usb_port_drv_path.is_file() and usbfn_mtp_svc_path.is_file(),
              'missing USB/MTP V2.1 .so (run build_usb21.sh)')
    b40.check(ril_drv_path.is_file() and ril_svc_path.is_file(), 'missing RIL V1.5 .so (run build_ril15.sh)')
    b40.check(nfc_drv_path.is_file() and nfc_svc_path.is_file(), 'missing NFC V1.1 .so (run build_nfc11.sh)')
    b40.check(ir_svc_path.is_file(), 'missing ConsumerIR V1.0 .so (run build_consumerir10.sh)')
    b40.check(a2dp_pt_path.is_file() and a2dp_srv_path.is_file(), 'missing A2DP Audio zero-CFI .so (run build_a2dp_audio.sh)')
    b40.check(pin_drv_path.is_file() and pin_svc_path.is_file(), 'missing PinAuth V3.0 zero-CFI .so (run build_pinauth30.sh)')
    b40.check(sensor_vdi_path.is_file(), 'missing Sensor VDI zero-CFI .so (run build_sensor31.sh)')
    b40.check(light_svc_path.is_file(), 'missing Light V1.0 zero-CFI .so (run build_light10.sh)')
    b40.check(de_svc_path.is_file(), 'missing DisplayEngine V1.1 zero-CFI .so (run build_displayengine11.sh)')
    b40.check(pg_svc_path.is_file(), 'missing Perfgenius V1.0 zero-CFI .so (run build_perfgenius10.sh)')
    b40.check(PERF_TUNE_SRC.is_file(), f'missing {PERF_TUNE_SRC}')
    b40.check(BG_FIXES_GEN_SRC.is_file(), f'missing {BG_FIXES_GEN_SRC}')
    b40.check(SYS_PARA_GEN_SRC.is_file(), f'missing {SYS_PARA_GEN_SRC}')
    b40.check(REBOOT_OS_SRC.is_file(), f'missing {REBOOT_OS_SRC}')
    b40.check(THERMAL_GEN_SRC.is_file(), f'missing {THERMAL_GEN_SRC}')
    b40.check(DISPLAY_CFG_GEN_SRC.is_file(), f'missing {DISPLAY_CFG_GEN_SRC}')
    b40.check(USB_CFG_SRC.is_file(), f'missing {USB_CFG_SRC}')
    b40.check(HDF_V43_HCB.is_file(), f'missing {HDF_V43_HCB}')
    hdf_v43_hcb = HDF_V43_HCB.read_bytes()
    b40.check(hdf_v43_hcb[:4] == b'\x0a\xa0\x0a\xa0'
              and b'location_host' in hdf_v43_hcb
              and b'gnss_interface_service' in hdf_v43_hcb
              and b'camera_host' in hdf_v43_hcb
              and b'camera_service' in hdf_v43_hcb
              and b'battery_extra_host' in hdf_v43_hcb
              and b'battery_extra_service' in hdf_v43_hcb
              and b'usb_host' in hdf_v43_hcb
              and b'usb_device_interface_service' in hdf_v43_hcb
              and b'usb_port_interface_service' in hdf_v43_hcb
              and b'usbfn_mtp_interface_service' in hdf_v43_hcb
              and b'riladapter_host' in hdf_v43_hcb
              and b'ril_service' in hdf_v43_hcb
              and b'nfc_host' in hdf_v43_hcb
              and b'nfc_interface_service' in hdf_v43_hcb
              and b'consumerir_host' in hdf_v43_hcb
              and b'consumerir_service' in hdf_v43_hcb
              and b'displayengine_device' in hdf_v43_hcb
              and b'display_engine_wrapper_service' in hdf_v43_hcb
              and b'perfgenius_host' in hdf_v43_hcb
              and b'perfgenius_service' in hdf_v43_hcb,
              'invalid hdf_default_v43.hcb')
    b40.check(TEEC_STRICT_SO.is_file(), f'missing {TEEC_STRICT_SO}')
    b40.check(V43_CIL.is_file(), f'missing {V43_CIL}')
    if not GRS_ROUTE_JSON.is_file() and HMOS7_CHIP_PROD_IMG.is_file():
        sys.path.insert(0, str(ROOT / 'tools/vm_lab'))
        import erofs as _erofs
        with _erofs.ErofsImage(HMOS7_CHIP_PROD_IMG) as _ce:
            GRS_ROUTE_JSON.write_bytes(_ce.read_file('/etc/gps/grs_app_global_route_config.json'))
    b40.check(GRS_ROUTE_JSON.is_file(), f'missing {GRS_ROUTE_JSON}')

    edits = {
        'sbin/hb_v42_select': sel_bin,
        'sbin/hb_v42_run': v43_menu_run_script(),
        'bin/harmonyboot': hb_bin,
        'bin/hb_switch': sw_bin,
        'bin/gen_sm8650_thermal_xml.sh': THERMAL_GEN_SRC.read_bytes(),
        'bin/gen_sm8650_display_cfg.sh': DISPLAY_CFG_GEN_SRC.read_bytes(),
        'bin/gen_sm8650_audio_cfg.sh': AUDIO_CFG_GEN_SRC.read_bytes(),
        'bin/gen_sm8650_camera_cfg.sh': CAMERA_CFG_GEN_SRC.read_bytes(),
        'bin/gen_sm8650_bg_fixes.sh': BG_FIXES_GEN_SRC.read_bytes(),
        'bin/gen_sm8650_sys_para.sh': SYS_PARA_GEN_SRC.read_bytes(),
        'bin/tune_sm8650_perf.sh': PERF_TUNE_SRC.read_bytes(),
        'bin/hoa_rt_tune': rt_tune_bin,
        'bin/hoa_reboot_os.sh': REBOOT_OS_SRC.read_bytes(),
        'bin/hb_dm_remove': dm_rm_bin,
        'bin/hmos_data_meta': meta_bin,
        'bin/hb_reboot': reb_bin,
        'bin/hmos7_loop': loop_bin,
        'sbin/hoa_init': v43_hmos_init_script(mode),
        'hoa_v43_hmos7_sm8650.cil': (
            V43_CIL.read_bytes()
            if mode == 'prod' else
            V43_CIL.read_bytes() + (
                b'\n; diag-only RAM probe helper: let hoa_halium_all exec into authentic locationhub_40 / bluetooth_service_40\n'
                b'(allow hoa_halium_all locationhub_40 (process (transition)))\n'
                b'(allow hoa_halium_all locationhub_40 (process2 (nosuid_transition nnp_transition)))\n'
                b'(allow locationhub_40 hoa_halium_all (fd (use)))\n'
                b'(allow locationhub_40 hoa_halium_all (fifo_file (read write getattr)))\n'
                b'(allow hoa_halium_all bluetooth_service_40 (process (transition)))\n'
                b'(allow hoa_halium_all bluetooth_service_40 (process2 (nosuid_transition nnp_transition)))\n'
                b'(allow bluetooth_service_40 hoa_halium_all (fd (use)))\n'
                b'(allow bluetooth_service_40 hoa_halium_all (fifo_file (read write getattr)))\n'
                b'(allow hoa_halium_all camera_service_40 (process (transition)))\n'
                b'(allow hoa_halium_all camera_service_40 (process2 (nosuid_transition nnp_transition)))\n'
                b'(allow camera_service_40 hoa_halium_all (fd (use)))\n'
                b'(allow camera_service_40 hoa_halium_all (fifo_file (read write getattr)))\n'
                b'(allow hoa_halium_all telephony_sa_40 (process (transition)))\n'
                b'(allow hoa_halium_all telephony_sa_40 (process2 (nosuid_transition nnp_transition)))\n'
                b'(allow telephony_sa_40 hoa_halium_all (fd (use)))\n'
                b'(allow telephony_sa_40 hoa_halium_all (fifo_file (read write getattr)))\n'
                b'(allow hoa_halium_all nfc_service_40 (process (transition)))\n'
                b'(allow hoa_halium_all nfc_service_40 (process2 (nosuid_transition nnp_transition)))\n'
                b'(allow nfc_service_40 hoa_halium_all (fd (use)))\n'
                b'(allow nfc_service_40 hoa_halium_all (fifo_file (read write getattr)))\n'
                b'(allow hoa_halium_all multimodalinput_40 (process (transition)))\n'
                b'(allow hoa_halium_all multimodalinput_40 (process2 (nosuid_transition nnp_transition)))\n'
                b'(allow multimodalinput_40 hoa_halium_all (fd (use)))\n'
                b'(allow multimodalinput_40 hoa_halium_all (fifo_file (read write getattr)))\n'
                b'(allow hoa_halium_all audio_server_40 (process (transition)))\n'
                b'(allow hoa_halium_all audio_server_40 (process2 (nosuid_transition nnp_transition)))\n'
                b'(allow audio_server_40 hoa_halium_all (fd (use)))\n'
                b'(allow audio_server_40 hoa_halium_all (fifo_file (read write getattr)))\n'
                b'(allow hoa_halium_all pinauth_40 (process (transition)))\n'
                b'(allow hoa_halium_all pinauth_40 (process2 (nosuid_transition nnp_transition)))\n'
                b'(allow pinauth_40 hoa_halium_all (fd (use)))\n'
                b'(allow pinauth_40 hoa_halium_all (fifo_file (read write getattr)))\n'
                b'(allow hoa_halium_all sensors_40 (process (transition)))\n'
                b'(allow hoa_halium_all sensors_40 (process2 (nosuid_transition nnp_transition)))\n'
                b'(allow sensors_40 hoa_halium_all (fd (use)))\n'
                b'(allow sensors_40 hoa_halium_all (fifo_file (read write getattr)))\n'
                b'(allow samain_exec tmpfs (filesystem (associate)))\n'
            )
        ),
        'hoa_hal/hdf_default.hcb': hdf_v43_hcb,
        'hoa_hal/libdisplay_buffer_vdi_impl.z.so': buf_vdi_so,
        'hoa_hal/libdisplay_composer_vdi_impl.z.so': composer_vdi_so,
        'hoa_hal/libhvgr_v200.so': hvgr_so,
        'hoa_hal/vulkan.adreno_ohos.so': vulkan_icd_so,
        'hoa_hal/libhuks_ca_hdi_7.z.so': huks7_so,
        'hoa_hal/libaudio_primary_impl.z.so': audio_base_so,
        'hoa_hal/libaudio_primary_impl_7.z.so': audio7_so,
        'hoa_hal/libteec_vendor.so': TEEC_STRICT_SO.read_bytes(),
        'hoa_hal/libuser_auth_driver.z.so': ua41_drv_path.read_bytes(),
        'hoa_hal/libuser_auth_interface_service_4.1.z.so': ua41_svc_path.read_bytes(),
        'hoa_hal/liblocation_gnss_hdi_driver.z.so': gnss_drv_path.read_bytes(),
        'hoa_hal/libgnss_interface_service_2.0.z.so': gnss_svc_path.read_bytes(),
        'hoa_hal/hoa_gnss_bridge': gnss_bridge_bin,
        'hoa_hal/libbluetooth_hci_hdi_driver.z.so': bt_drv_path.read_bytes(),
        'hoa_hal/libhci_interface_service_1.0.z.so': bt_svc_path.read_bytes(),
        'hoa_hal/hoa_bt_bridge': bt_bridge_bin,
        'hoa_hal/libcamera_host_service_1.0.z.so': cam_host_path.read_bytes(),
        'hoa_hal/hoa_camera_bridge': cam_bridge_bin,
        'hoa_hal/libOMX_Core.z.so': omx_core_path.read_bytes(),
        'hoa_hal/libbattery_interface_service_2.0.z.so': batt20_svc_path.read_bytes(),
        'hoa_hal/libbms_hidl_interface.so': bms_oplus_so,
        'hoa_hal/libusb_device_driver.z.so': usb_dev_drv_path.read_bytes(),
        'hoa_hal/libusb_port_driver.z.so': usb_port_drv_path.read_bytes(),
        'hoa_hal/libusbfn_mtp_interface_service_1.0.z.so': usbfn_mtp_svc_path.read_bytes(),
        'hoa_hal/libril_driver.z.so': ril_drv_path.read_bytes(),
        'hoa_hal/libril_service_1.5.z.so': ril_svc_path.read_bytes(),
        'hoa_hal/hoa_ril_bridge': ril_bridge_bin,
        'hoa_hal/libnfc_hdi_driver.z.so': nfc_drv_path.read_bytes(),
        'hoa_hal/libnfc_interface_service_1.1.z.so': nfc_svc_path.read_bytes(),
        'hoa_hal/libconsumer_ir_service_1.0.z.so': ir_svc_path.read_bytes(),
        'hoa_hal/libhdi_audio_bluetooth.z.so': a2dp_pt_path.read_bytes(),
        'hoa_hal/libaudio_bluetooth_hdi_adapter_server.z.so': a2dp_srv_path.read_bytes(),
        'hoa_hal/libpin_auth_driver.z.so': pin_drv_path.read_bytes(),
        'hoa_hal/libpin_auth_interface_service_3.0.z.so': pin_svc_path.read_bytes(),
        'hoa_hal/libhdi_sensor_impl.z.so': sensor_vdi_path.read_bytes(),
        'hoa_hal/liblight_interface_service_1.0.z.so': light_svc_path.read_bytes(),
        'hoa_hal/libdisplay_engine_wrapper_service_1.1.z.so': de_svc_path.read_bytes(),
        'hoa_hal/libperfgenius_service_1.0.z.so': pg_svc_path.read_bytes(),
        'hoa_hal/libchipset_vsync.z.so': chipset_vsync_so,
        'hoa_grs_route_config.json': GRS_ROUTE_JSON.read_bytes(),
    }
    if mode == 'prod':
        edits['hoa_hal/init.waffle.usb.cfg'] = USB_CFG_SRC.read_bytes()
    if mode == 'diag':
        ohos_gnss_probe = HMOS7_LAB / 'hoa_ohos_gnss_probe'
        b40.check(ohos_gnss_probe.is_file(), f'missing {ohos_gnss_probe}; run tools/sm8650_port/hmos7/build_gnss20.sh')
        edits['hoa_hal/hoa_ohos_gnss_probe'] = ohos_gnss_probe.read_bytes()
        ohos_bt_probe = HMOS7_LAB / 'hoa_ohos_bt_probe'
        b40.check(ohos_bt_probe.is_file(), f'missing {ohos_bt_probe}; run tools/sm8650_port/hmos7/build_bt10.sh')
        edits['hoa_hal/hoa_ohos_bt_probe'] = ohos_bt_probe.read_bytes()
        ohos_cam_probe = HMOS7_LAB / 'hoa_ohos_camera_probe'
        b40.check(ohos_cam_probe.is_file(), f'missing {ohos_cam_probe}; run tools/sm8650_port/hmos7/build_camera10.sh')
        edits['hoa_hal/hoa_ohos_camera_probe'] = ohos_cam_probe.read_bytes()
        ohos_ril_probe = HMOS7_LAB / 'hoa_ohos_ril_probe'
        b40.check(ohos_ril_probe.is_file(), f'missing {ohos_ril_probe}; run tools/sm8650_port/hmos7/build_ril15.sh')
        edits['hoa_hal/hoa_ohos_ril_probe'] = ohos_ril_probe.read_bytes()
        ohos_nfc_probe = HMOS7_LAB / 'hoa_ohos_nfc_probe'
        b40.check(ohos_nfc_probe.is_file(), f'missing {ohos_nfc_probe}; run tools/sm8650_port/hmos7/build_nfc11.sh')
        edits['hoa_hal/hoa_ohos_nfc_probe'] = ohos_nfc_probe.read_bytes()
        ohos_ir_probe = HMOS7_LAB / 'hoa_ohos_ir_probe'
        b40.check(ohos_ir_probe.is_file(), f'missing {ohos_ir_probe}; run tools/sm8650_port/hmos7/build_consumerir10.sh')
        edits['hoa_hal/hoa_ohos_ir_probe'] = ohos_ir_probe.read_bytes()
        ohos_a2dp_probe = HMOS7_LAB / 'hoa_ohos_a2dp_probe'
        b40.check(ohos_a2dp_probe.is_file(), f'missing {ohos_a2dp_probe}; run tools/sm8650_port/hmos7/build_a2dp_audio.sh')
        edits['hoa_hal/hoa_ohos_a2dp_probe'] = ohos_a2dp_probe.read_bytes()
        ohos_pin_probe = HMOS7_LAB / 'hoa_ohos_pin_auth_probe'
        b40.check(ohos_pin_probe.is_file(), f'missing {ohos_pin_probe}; run tools/sm8650_port/hmos7/build_pinauth30.sh')
        edits['hoa_hal/hoa_ohos_pin_auth_probe'] = ohos_pin_probe.read_bytes()
        ohos_sensor_probe = HMOS7_LAB / 'hoa_ohos_sensor_probe'
        b40.check(ohos_sensor_probe.is_file(), f'missing {ohos_sensor_probe}; run tools/sm8650_port/hmos7/build_sensor31.sh')
        edits['hoa_hal/hoa_ohos_sensor_probe'] = ohos_sensor_probe.read_bytes()
        ohos_light_probe = HMOS7_LAB / 'hoa_ohos_light_probe'
        b40.check(ohos_light_probe.is_file(), f'missing {ohos_light_probe}; run tools/sm8650_port/hmos7/build_light10.sh')
        edits['hoa_hal/hoa_ohos_light_probe'] = ohos_light_probe.read_bytes()

    drop_names = {
        'sbin/hoa_select',
        'bin/ram_data',
        'data-ram-v40.f2fs',
        'hoa_boot_events_v41r12.ko',
        'hoa_v41r3_sm8650.cil',
    }
    if mode == 'prod':
        drop_names.add('bin/hoa_debugd')

    replace_names = set(edits) | drop_names
    keep = [e for e in base_items[:-1] if e['name'] not in replace_names]
    out = b''.join(v41_payload[e['start']:e['end']] for e in keep)
    for i, (name, blob) in enumerate(edits.items()):
        mode_bits = 0o644 if name.endswith(('.ko', '.cil', '.so', '.json', '.hcb', '.cfg')) else 0o755
        out += b40.member(name, blob, 0x540000 + i, mode_bits)
    out += v41_payload[base_items[-1]['start']:base_items[-1]['end']]
    out += bytes(-len(out) % 512)

    items = b40.parse_cpio(out)
    item_map = {e['name']: e['data'] for e in items}
    b40.check(all(item_map.get(k) == v for k, v in edits.items()), f'v43 {mode} cpio edit mismatch')
    if mode == 'prod':
        b40.check('hoa_hal/hoa_ohos_gnss_probe' not in item_map, 'diag gnss probe leaked into prod')
        b40.check('hoa_hal/hoa_ohos_bt_probe' not in item_map, 'diag bt probe leaked into prod')
        b40.check('hoa_hal/hoa_ohos_camera_probe' not in item_map, 'diag camera probe leaked into prod')
        b40.check('hoa_hal/hoa_ohos_ril_probe' not in item_map, 'diag ril probe leaked into prod')
        b40.check('hoa_hal/hoa_ohos_nfc_probe' not in item_map, 'diag nfc probe leaked into prod')
        b40.check('hoa_hal/hoa_ohos_ir_probe' not in item_map, 'diag ir probe leaked into prod')
        b40.check('hoa_hal/hoa_ohos_a2dp_probe' not in item_map, 'diag a2dp probe leaked into prod')
        b40.check('hoa_hal/hoa_ohos_pin_auth_probe' not in item_map, 'diag pin_auth probe leaked into prod')
        b40.check('hoa_hal/hoa_ohos_sensor_probe' not in item_map, 'diag sensor probe leaked into prod')
        b40.check('hoa_hal/hoa_ohos_light_probe' not in item_map, 'diag light probe leaked into prod')
        b40.check(b'allow hoa_halium_all locationhub_40' not in item_map['hoa_v43_hmos7_sm8650.cil']
                  and b'allow hoa_halium_all bluetooth_service_40' not in item_map['hoa_v43_hmos7_sm8650.cil']
                  and b'allow hoa_halium_all camera_service_40' not in item_map['hoa_v43_hmos7_sm8650.cil']
                  and b'allow hoa_halium_all telephony_sa_40' not in item_map['hoa_v43_hmos7_sm8650.cil']
                  and b'allow hoa_halium_all nfc_service_40' not in item_map['hoa_v43_hmos7_sm8650.cil']
                  and b'allow hoa_halium_all multimodalinput_40' not in item_map['hoa_v43_hmos7_sm8650.cil']
                  and b'allow hoa_halium_all audio_server_40' not in item_map['hoa_v43_hmos7_sm8650.cil']
                  and b'allow hoa_halium_all pinauth_40' not in item_map['hoa_v43_hmos7_sm8650.cil']
                  and b'allow hoa_halium_all sensors_40' not in item_map['hoa_v43_hmos7_sm8650.cil'],
                  'diag cil rule leaked into prod')
    b40.check('bin/ram_data' not in item_map and 'data-ram-v40.f2fs' not in item_map, 'ram_data leaked')
    b40.check('hoa_boot_events_v41r12.ko' not in item_map, '250s-wdt observer leaked')
    b40.check('bin/hb_gpt_split' not in item_map, 'gpt splitter leaked')
    b40.check('hoa_v43_hmos7_sm8650.cil' in item_map and 'hoa_v41r3_sm8650.cil' not in item_map, 'v43 CIL check failed')
    b40.check('hoa_hal/libaudio_primary_impl_7.z.so' in item_map, 'audio 6.1 shim missing')
    b40.check('hoa_hal/libhuks_ca_hdi_7.z.so' in item_map, 'huks 1.2 shim missing')
    b40.check('hoa_hal/libuser_auth_interface_service_4.1.z.so' in item_map, 'userauth 4.1 missing')
    b40.check('hoa_hal/liblocation_gnss_hdi_driver.z.so' in item_map
              and 'hoa_hal/libgnss_interface_service_2.0.z.so' in item_map
              and 'hoa_hal/hoa_gnss_bridge' in item_map,
              'gnss bridge artifacts missing')
    b40.check('hoa_hal/libbluetooth_hci_hdi_driver.z.so' in item_map
              and 'hoa_hal/libhci_interface_service_1.0.z.so' in item_map
              and 'hoa_hal/hoa_bt_bridge' in item_map,
              'bt bridge artifacts missing')
    b40.check('hoa_hal/libcamera_host_service_1.0.z.so' in item_map
              and 'hoa_hal/hoa_camera_bridge' in item_map
              and 'hoa_hal/libOMX_Core.z.so' in item_map,
              'camera/omx artifacts missing')
    b40.check('hoa_hal/libbattery_interface_service_2.0.z.so' in item_map
              and 'hoa_hal/libbms_hidl_interface.so' in item_map,
              'battery/supervooc artifacts missing')
    b40.check('hoa_hal/libusb_device_driver.z.so' in item_map
              and 'hoa_hal/libusb_port_driver.z.so' in item_map
              and 'hoa_hal/libusbfn_mtp_interface_service_1.0.z.so' in item_map,
              'usb/mtp artifacts missing')
    b40.check('hoa_hal/libril_driver.z.so' in item_map
              and 'hoa_hal/libril_service_1.5.z.so' in item_map
              and 'hoa_hal/hoa_ril_bridge' in item_map,
              'ril cellular artifacts missing')
    b40.check('hoa_hal/libnfc_hdi_driver.z.so' in item_map
              and 'hoa_hal/libnfc_interface_service_1.1.z.so' in item_map,
              'nfc hardware artifacts missing')
    b40.check('hoa_hal/libconsumer_ir_service_1.0.z.so' in item_map,
              'consumerir hardware artifact missing')
    b40.check('hoa_hal/libhdi_audio_bluetooth.z.so' in item_map
              and 'hoa_hal/libaudio_bluetooth_hdi_adapter_server.z.so' in item_map,
              'a2dp zero-cfi audio artifacts missing')
    b40.check('hoa_hal/libpin_auth_driver.z.so' in item_map
              and 'hoa_hal/libpin_auth_interface_service_3.0.z.so' in item_map,
              'pin_auth v3.0 zero-cfi artifacts missing')
    b40.check('hoa_hal/libhdi_sensor_impl.z.so' in item_map
              and 'hoa_hal/liblight_interface_service_1.0.z.so' in item_map
              and 'hoa_hal/libdisplay_engine_wrapper_service_1.1.z.so' in item_map
              and 'hoa_hal/libperfgenius_service_1.0.z.so' in item_map
              and 'hoa_hal/libchipset_vsync.z.so' in item_map,
              'sensor vdi, light v1.0, displayengine v1.1, perfgenius v1.0, or chipset_vsync zero-cfi artifacts missing')
    b40.check('bin/hb_switch' in item_map
              and 'bin/gen_sm8650_thermal_xml.sh' in item_map
              and 'bin/gen_sm8650_display_cfg.sh' in item_map
              and 'bin/gen_sm8650_audio_cfg.sh' in item_map
              and 'bin/gen_sm8650_camera_cfg.sh' in item_map
              and 'bin/gen_sm8650_bg_fixes.sh' in item_map
              and 'bin/gen_sm8650_sys_para.sh' in item_map
              and 'bin/tune_sm8650_perf.sh' in item_map
              and 'bin/hoa_rt_tune' in item_map
              and 'bin/hoa_reboot_os.sh' in item_map,
              'hb_switch, thermal xml, display cfg, audio cfg, camera cfg, bg fixes, sys para, perf tune, or reboot helper script missing')
    if mode == 'prod':
        b40.check('hoa_hal/init.waffle.usb.cfg' in item_map, 'prod usb configfs missing')
        b40.check('bin/hoa_debugd' not in item_map, 'hoa_debugd leaked into prod')
        b40.check(not any(k.endswith('.ko') and 'hoa_boot_events' in k for k in item_map), 'observer ko leaked into prod')
    else:
        b40.check('hoa_hal/init.waffle.usb.cfg' not in item_map, 'prod usb configfs leaked into diag')
    return start, end, out, edits, len(items)


def _pack_v43(image: bytes, start: int, end: int, payload: bytes, cmd: str,
              max_cmd_len: int = 220) -> tuple[bytes, int]:
    """Pack a v43 boot.img v4 header while keeping prod cmdline < 220 B so ABL's
    trailing `rootwait ro init=/init` never gets sliced at ARM64 COMMAND_LINE_SIZE=2048."""
    b40.check(len(cmd) < max_cmd_len and 'enforcing=' not in cmd and 'selinux=' not in cmd,
              f'unsafe cmd (len={len(cmd)} >= {max_cmd_len}): {cmd}')
    z = subprocess.run(['zstd', '-19', '--no-check', '--zstd=wlog=23', '-c'],
                       input=payload, capture_output=True, check=True).stdout
    b40.check(0 < len(z) <= b40.SLOT, f'zstd too large: {len(z)} > {b40.SLOT}')
    body = image[1580:start] + z.ljust(b40.SLOT, b'\0') + struct.pack('<Q', len(z)) + image[end + 8:]
    return image[:44] + cmd.encode().ljust(1536, b'\0') + body, len(z)


def build():
    PRIVATE.mkdir(mode=0o700, exist_ok=True, parents=True)
    OUT_DIR.mkdir(mode=0o700, exist_ok=True, parents=True)
    b40.check(not PRIVATE.is_symlink() and PRIVATE.stat().st_mode & 0o077 == 0, 'unsafe dest')

    image = b40.read_source()
    prod_menu_raw = None
    for mode, arg_map in (('prod', PROD_ARGS), ('diag', DIAG_ARGS)):
        start, end, payload, edits, _ = make_initramfs(image, mode)
        for k, cmd in arg_map.items():
            # prod_menu MUST stay < 220 B so ABL's trailing `rootwait ro init=/init` stays
            # intact under Linux ARM64 COMMAND_LINE_SIZE=2048; diag_hmos appends
            # `hoa.oneshot=harmony` (+20 B, truncating cleanly before `rootwait`).
            limit = 220 if mode == 'prod' else 256
            blob, _ = _pack_v43(image, start, end, payload, cmd, max_cmd_len=limit)
            b42._save_replace(PRIVATE / NAMES[k], blob)
            if k == 'prod_menu':
                prod_menu_raw = blob
        b42._save_replace(OUT_DIR / f'hoa_init_v43_{mode}.sh', edits['sbin/hoa_init'])
        if mode == 'prod':
            b42._save_replace(OUT_DIR / 'hb_v43_run.sh', edits['sbin/hb_v42_run'])
    b40.check(prod_menu_raw is not None, 'prod_menu missing')
    flash_blob = b42.pack_flashable_avb_boot(
        prod_menu_raw,
        b42.AVB_KEY_PEM,
        partition_size=b42.BOOT_PARTITION_SIZE,
        prop_descs=b42._extract_stock_boot_props(b42.STOCK_BOOT_B),
    )
    b42._save_replace(PRIVATE / FLASH_MENU_NAME, flash_blob)
    rec = OUT_DIR / 'build_report.json'
    if rec.exists():
        rec.unlink()


def verify():
    image = b40.read_source()
    report = {
        'scope': 'V43_PERSISTENT_DUAL_OS_80G_HMOS7_700111',
        'hmos_runtime_target': 'OpenHarmony-7.0.0.111 (API 26)',
        'images': {},
        'variants': {},
    }
    for mode, arg_map in (('prod', PROD_ARGS), ('diag', DIAG_ARGS)):
        start, end, payload, edits, cpio_count = make_initramfs(image, mode)
        b40.check((OUT_DIR / f'hoa_init_v43_{mode}.sh').read_bytes() == edits['sbin/hoa_init'], f'{mode} script mismatch')
        prev = None
        for k, cmd in arg_map.items():
            path = PRIVATE / NAMES[k]
            b40.check(not path.is_symlink() and path.is_file() and path.stat().st_mode & 0o777 == 0o600, 'not private')
            blob = path.read_bytes()
            b40.check(blob[:44] == image[:44] and blob[44:1580] == cmd.encode().ljust(1536, b'\0') and
                      blob[1580:start] == image[1580:start] and blob[end + 8:] == image[end + 8:],
                      f'{k} outside approved layout')
            b40.check(b40.archive(blob)[2] == payload, f'{k} unexpected initramfs')
            b40.check(prev is None or prev[1580:] == blob[1580:], f'{k} kernel mismatch')
            prev = blob
            raw_sha = b40.digest(blob[4096:start] + blob[end + 8:4096 + 39881216])
            b40.check(raw_sha == b42.RAW_KERNEL_SHA_EXPECTED, f'raw kernel changed: {raw_sha}')
            for command in (['inspect-bootimg'], ['safe-boot', '--dry-run']):
                proc = subprocess.run([sys.executable, '-B', str(ROOT / 'tools/sm8650_port/debug/remote_ctrl.py'),
                                       *command, str(path)], capture_output=True, check=True)
                parsed = json.loads(proc.stdout)
                if len(command) > 1:
                    b40.check(parsed['dry_run'], 'expected dry run')
                    parsed = parsed['boot_image']
                b40.check(parsed['kernel_only'] and parsed['panic_s'] == 5 and
                          parsed['sha256'] == b40.digest(blob) and parsed['cmdline'] == cmd and
                          not parsed['has_stale_avb_footer'] and
                          'enforcing=' not in cmd and 'selinux=' not in cmd, f'{k} header')
            report['images'][k] = {
                'name': path.name,
                'sha256': b40.digest(blob),
                'command': cmd,
                'zstd_size': struct.unpack_from('<Q', blob, end)[0],
                'raw_kernel_without_initramfs_sha256': raw_sha,
            }
        report['variants'][mode] = {
            'cpio_entries': cpio_count,
            'entries': {k: b40.digest(v) for k, v in edits.items()},
        }
    flash_path = PRIVATE / FLASH_MENU_NAME
    b40.check(not flash_path.is_symlink() and flash_path.is_file() and flash_path.stat().st_mode & 0o777 == 0o600,
              'flashable image not private')
    prod_menu_raw = (PRIVATE / NAMES['prod_menu']).read_bytes()
    flash_blob = flash_path.read_bytes()
    avb_info = b42.verify_avb_boot(flash_blob, prod_menu_raw, partition_size=b42.BOOT_PARTITION_SIZE)
    report['images']['prod_menu_flash'] = {
        'name': flash_path.name,
        'sha256': b40.digest(flash_blob),
        'raw_boot_sha256': b40.digest(prod_menu_raw),
        'avb': avb_info,
    }
    rec = OUT_DIR / 'build_report.json'
    if not rec.exists():
        b40.save(rec, (json.dumps(report, indent=2) + '\n').encode())
    else:
        b40.check(json.loads(rec.read_text()) == report, 'v43 report mismatch')
    return report


if __name__ == '__main__':
    b40.check(len(sys.argv) == 2 and sys.argv[1] in ('--build', '--verify'), 'specify --build|--verify')
    if sys.argv[1] == '--build':
        build()
    print(json.dumps(verify(), indent=2))
