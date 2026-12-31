"""Offline, standalone builder for HarmonyBoot v42 (Persistent Dual-OS + 80 GiB hmos_data).

Strictly independent from build_v40.py / build_v41.py / build_step4.py / build_step5.py:
  - Never modifies any v39 / v40 / v41 / Step 4 / Step 5 sealed artifacts or images.
  - Exact same pinned raw 6.1.157 kernel bytes (`17f60ee4...`), strict SELinux Enforcing
    on BOTH Android 16 and HarmonyOS NEXT (zero `enforcing=0` / `selinux=0`).
  - Replaces RAM-only /data (`ram_data`) with persistent UFS `PARTNAME=hmos_data`
    (sda15, 80.0 GiB native 4 KiB F2FS) + non-destructive `hmos_data_meta` root guard.
  - Replaces unconditional 240s/250s reboot timers with a real Health-Gated Watchdog:
    arms `--timer 180` during HarmonyOS boot, disarms ONLY after 2 consecutive live
    checks confirm `selinux=1`, `bootevent.boot.completed=true`, `render_service`,
    `com.ohos.sceneboard`, and `composer_host` are alive.
  - Produces TWO strictly separated image families:
      1. `prod` (`boot_hb_v42_prod_menu.img`, `boot_hb_v42_prod_android.img`):
         Production persistent `boot_b` candidate: ZERO `hoa_debugd`, ZERO
         `hoa_boot_events*.ko`, ZERO `ram_data`, ZERO `hb_gpt_split`, ZERO
         formatting tools, ZERO ACM debug gadget hijack.
      2. `diag` (`boot_hb_v42_diag_hmos.img`):
         RAM-only unattended verification variant for proving >5.5 min stability,
         watchdog auto-disarm, and 2x cross-reboot persistence on 80 GiB `hmos_data`
         (uses passive zero-WDT `hoa_boot_events_v41r9.ko` + non-blocking `/dev/ttyGS0`
         telemetry + clean `hb_reboot bootloader` at uptime >= 335s).

Usage:
  python3 -B tools/sm8650_port/harmonyboot/build_v42.py --build
  python3 -B tools/sm8650_port/harmonyboot/build_v42.py --verify
"""
from pathlib import Path
import hashlib
import json
import os
import struct
import subprocess
import sys

HB_DIR = Path(__file__).resolve().parent
DUALBOOT_DIR = HB_DIR.parent / 'dualboot'
sys.path.insert(0, str(DUALBOOT_DIR))
sys.path.insert(0, str(HB_DIR))
import build_v40 as b40
import build_v41 as b41
import build_step4 as b4
import build_step5 as b5

ROOT = b40.ROOT
OUT_DIR = ROOT / 'artifacts/adr002-v42-persist'
HB_BIN_DIR = ROOT / 'artifacts/harmonyboot'
PRIVATE = b40.STORE / 'selector-v42-persist'

BASE_CMD = 'rdinit=/sbin/hb_v42_select panic=5 log_buf_len=4M qcom_dload_mode.download_mode=0'
HMOS_HW_ARGS = ' ohos.boot.hardware=waffle default_boot_device=soc/1d84000.ufshc'

PROD_ARGS = {
    'prod_android': BASE_CMD,
    'prod_menu': BASE_CMD + ' hoa.next=hb-v42' + HMOS_HW_ARGS,
}
DIAG_ARGS = {
    'diag_hmos': BASE_CMD + ' hoa.next=hb-v42 hoa.oneshot=harmony' + HMOS_HW_ARGS,
}
FIELD_ARGS = {
    'field_diag': BASE_CMD + ' hoa.next=hb-v42' + HMOS_HW_ARGS,
    'field_diag_hmos': BASE_CMD + ' hoa.next=hb-v42 hoa.oneshot=harmony' + HMOS_HW_ARGS,
}
NAMES = {
    'prod_android': 'boot_hb_v42_prod_android.img',
    'prod_menu': 'boot_hb_v42_prod_menu.img',
    'diag_hmos': 'boot_hb_v42_diag_hmos.img',
    'field_diag': 'boot_hb_v42_field_diag.img',
    'field_diag_hmos': 'boot_hb_v42_field_diag_hmos.img',
}
RAW_KERNEL_SHA_EXPECTED = b4.RAW_KERNEL_SHA_EXPECTED
BOOT_PARTITION_SIZE = 201326592  # 192 MiB (0xC000000) audited OnePlus 12 boot_b size
FLASH_MENU_NAME = 'boot_hb_v42_prod_menu_flash.img'
STOCK_BOOT_B = b40.STORE / 'stock-backups-20261224/boot_b.img'
AVB_KEY_PEM = PRIVATE / 'avb_boot_rsa4096.pem'
R9_OBSERVER_KO = b40.STORE / 'selector-v41r9/hoa_boot_events_v41r9.ko'
V42R1_CIL = DUALBOOT_DIR / 'v42r1_sm8650.cil'
HMOS6_WAFFLE_DIR = HB_DIR.parent / 'hmos6_waffle'
L53_LIB64 = b40.STORE.parent / 'L53-abi-tree/system/lib64'
HYBRIS_OUT = b40.STORE / 'hal_out/hybris'
BUFFER_VDI_SRC = HMOS6_WAFFLE_DIR / 'hmos6_buffer_vdi_hybris.c'
HVGR_EGL_SRC = HMOS6_WAFFLE_DIR / 'hmos6_libhvgr_adreno.c'


def compile_static_arm64(src: Path, out: Path) -> bytes:
    cc = b40.NDK / 'aarch64-linux-android35-clang'
    if not cc.exists():
        cc = next(b40.NDK.glob('aarch64-linux-android*-clang'))
    subprocess.run([
        str(cc), '-std=c11', '-Os', '-s', '-static',
        '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
        '-Wall', '-Wextra', '-Werror',
        str(src), '-o', str(out),
    ], check=True)
    blob = out.read_bytes()
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[18] == 183, f'not aarch64 elf: {out}')
    b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/system/bin/linker64', b'libdrm.so')),
              f'unsafe binary content: {out}')
    return blob


def compile_ohos_shared(
    src: Path,
    out: Path,
    soname: str,
    link_libs: list[Path],
    expected_needed: list[str],
    required_exports: list[str],
    rpath: str,
    use_rpath_tag: bool = False,
    no_as_needed: bool = False,
    nodelete: bool = False,
) -> bytes:
    """Compile an open-source C11 shim into an OHOS musl-ABI ARM64 shared library."""
    b40.check(src.is_file(), f'missing OHOS shim source: {src}')
    for lib in link_libs:
        b40.check(lib.is_file(), f'missing OHOS link library: {lib}')
    cc = b40.NDK / 'aarch64-linux-android34-clang'
    if not cc.exists():
        cc = next(b40.NDK.glob('aarch64-linux-android*-clang'))
    strip = b40.NDK / 'llvm-strip'
    readelf = b40.NDK / 'llvm-readelf'

    dtags = '--disable-new-dtags' if use_rpath_tag else '--enable-new-dtags'
    cmd = [
        str(cc), '-std=c11', '-O2', '-fPIC', '-fvisibility=hidden',
        '-fno-stack-protector', '-mno-outline-atomics',
        '-Wall', '-Wextra', '-Werror', '-shared', '-nostdlib',
        '-Wl,-z,now', '-Wl,--no-undefined', '-Wl,--pack-dyn-relocs=none',
        '-Wl,--hash-style=both', '-Wl,-z,max-page-size=4096',
        f'-Wl,{dtags}', f'-Wl,-rpath,{rpath}', f'-Wl,-soname,{soname}',
        str(src),
    ]
    if nodelete:
        cmd.append('-Wl,-z,nodelete')
    if no_as_needed:
        cmd.append('-Wl,--no-as-needed')
    cmd.extend(str(lib) for lib in link_libs)
    cmd.extend(['-o', str(out)])
    subprocess.run(cmd, check=True)
    subprocess.run([str(strip), '--strip-unneeded', str(out)], check=True)

    blob = out.read_bytes()
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[16] == 3 and blob[18] == 183,
              f'not aarch64 shared elf: {out}')
    b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/tmp/')),
              f'private path leaked into OHOS shim: {out}')

    dyn = subprocess.check_output([str(readelf), '-d', '-W', str(out)], text=True)
    b40.check('ANDROID_RELR' not in dyn and 'RELR' not in dyn and 'VERNEED' not in dyn,
              f'OHOS musl-incompatible ELF tags in {out}:\n{dyn}')
    for req_tag in ('(RELA)', '(GNU_HASH)', '(HASH)', '(INIT_ARRAY)'):
        b40.check(req_tag in dyn, f'missing {req_tag} in {out}')
    if nodelete:
        b40.check('NODELETE' in dyn, f'missing DF_1_NODELETE in {out}:\n{dyn}')
    b40.check(f'Library soname: [{soname}]' in dyn, f'SONAME mismatch in {out}')
    needed = []
    for ln in dyn.splitlines():
        if '(NEEDED)' in ln and 'Shared library: [' in ln:
            needed.append(ln.split('Shared library: [', 1)[1].split(']', 1)[0])
    b40.check(needed == expected_needed, f'DT_NEEDED mismatch in {out}: {needed} != {expected_needed}')

    phdr = subprocess.check_output([str(readelf), '-l', '-W', str(out)], text=True)
    load_lines = [ln for ln in phdr.splitlines() if ln.lstrip().startswith('LOAD')]
    b40.check(load_lines and all(ln.split()[-1] == '0x1000' for ln in load_lines),
              f'non-4KiB PT_LOAD alignment in {out}: {load_lines}')

    syms = subprocess.check_output([str(readelf), '--dyn-syms', '-W', str(out)], text=True)
    defined = set()
    for ln in syms.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[0].endswith(':') and parts[6] != 'UND' and parts[4] in ('GLOBAL', 'WEAK'):
            defined.add(parts[7])
    missing = [s for s in required_exports if s not in defined]
    b40.check(not missing, f'missing exports in {out}: {missing}')
    return blob


def v42_menu_run_script(mode: str = 'prod') -> bytes:
    """Reuse verified Step 5r1 OLED menu runner with /tmp/.hb42 namespace."""
    base = b5.step5_run_script().decode()
    out = base.replace('hb_step5', 'hb_v42').replace('/tmp/.hb5', '/tmp/.hb42')
    out = out.replace('export HOA_V40=ram-only', 'export HOA_V42=persistent')
    if mode == 'field_diag':
        out = out.replace('--countdown-ms 5000', '--countdown-ms 12000')
    subprocess.run(['sh', '-n'], input=out.encode(), check=True)
    return out.encode()


def _replace_once(text: str, old: str, new: str, label: str) -> str:
    cnt = text.count(old)
    b40.check(cnt == 1, f'v42 anchor {label!r}: expected 1 match, got {cnt}')
    return text.replace(old, new, 1)


def v42_hmos_init_script(mode: str) -> bytes:
    """Build v42 HarmonyOS init script (`prod`, `diag`, or `field_diag`) from sealed v41r16 base."""
    b40.check(mode in ('prod', 'diag', 'field_diag'), f'bad mode: {mode}')
    sc = b41.v41_script('r16').decode()

    # 0. Update PID-1 invocation guard to match hb_v42_run's `export HOA_V42=persistent`
    sc = _replace_once(
        sc,
        '[ "$$" = 1 ] && [ "$HOA_V40" = ram-only ] || exit 1\n',
        '[ "$$" = 1 ] && [ "$HOA_V42" = persistent ] || exit 1\n',
        'pid1 HOA_V42 persistent guard',
    )

    wd_target = 'bootloader' if mode == 'diag' else 'android'
    diag_backstop = (
        '\n/bin/hoa_watchdog --timer 420 --target bootloader --run-dir /run/hoa_diag_backstop &\n'
        if mode == 'diag' else '\n'
    )

    # 1. Stage 0 watchdog: 180s health-gated watchdog (disarmed on real desktop health)
    sc = _replace_once(
        sc,
        'HOA_TIMER=240\n'
        'HOA_WD_TARGET=android\n',
        f'HOA_TIMER=180\n'
        f'HOA_WD_TARGET={wd_target}\n',
        'timer/target vars',
    )
    sc = _replace_once(
        sc,
        '/bin/hoa_watchdog --timer 240 --target android --run-dir "$HOA_RUN_DIR" &\n'
        'v40_wd=$!\n'
        'for wait_tick in 1 2 3 4 5; do\n'
        '    grep -q \'^state=armed .*target=android \' "$HOA_RUN_DIR/watchdog.status" 2>/dev/null && break\n'
        '    sleep 1\n'
        'done\n'
        'kill -0 "$v40_wd" && grep -q \'^state=armed .*target=android \' "$HOA_RUN_DIR/watchdog.status" || exit 1\n'
        'pmsg "v40 selected=hmos-ram watchdog=armed timer=240"\n',
        f'/bin/hoa_watchdog --timer 180 --target {wd_target} --run-dir "$HOA_RUN_DIR" &\n'
        'v42_wd=$!\n'
        'echo "$v42_wd" > "$HOA_RUN_DIR/watchdog.pid" 2>/dev/null || true\n'
        'for wait_tick in 1 2 3 4 5; do\n'
        f'    grep -q \'^state=armed .*target={wd_target} \' "$HOA_RUN_DIR/watchdog.status" 2>/dev/null && break\n'
        '    sleep 1\n'
        'done\n'
        f'kill -0 "$v42_wd" && grep -q \'^state=armed .*target={wd_target} \' "$HOA_RUN_DIR/watchdog.status" || exit 1\n'
        f'pmsg "v42 mode={mode} selected=hmos-persist watchdog=health-gated timer=180 target={wd_target}"\n'
        f'{diag_backstop}',
        'watchdog launch',
    )

    # 2. USB debug gadget / debugd / observer handling
    if mode == 'prod':
        sc = _replace_once(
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
            '# v42-prod: zero unauthenticated USB debug gadget, zero hoa_debugd, zero observer .ko\n'
            'command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true\n'
            'restore_dev_perms\n'
            'ip link set lo up 2>/dev/null || true\n'
            '\n'
            'rescue_loop() {\n'
            '    pmsg "V42_PROD_RESCUE_REBOOT reason=$1"\n'
            '    echo "rescue:$1" > "${HOA_RUN_DIR}/stage" 2>/dev/null || true\n'
            '    sleep 8\n'
            '    [ -x /bin/hb_reboot ] && /bin/hb_reboot normal\n'
            '    while true; do sleep 5; done\n'
            '}\n',
            'prod remove debugd/observer',
        )
        sc = _replace_once(
            sc,
            ': > "${HOA_RUN_DIR}/v41r16_ready"\n'
            'pmsg "r5 window=begin"\n'
            'sleep 4\n'
            ': > "${HOA_RUN_DIR}/stop_debugd"\n'
            'dpid="$(cat "${HOA_RUN_DIR}/debugd.pid" 2>/dev/null || true)"\n'
            '[ -n "$dpid" ] && kill "$dpid" 2>/dev/null || true\n'
            'pmsg "r5 debugd=stopped"\n',
            ': > "${HOA_RUN_DIR}/v42_prod_ready"\n'
            'pmsg "v42 prod pre_switch=ready"\n',
            'prod remove pre-switch sleep 4',
        )
    elif mode == 'field_diag':
        # Interactive field-diag on 80 GiB sda15: no 250s observer, no forced reboot;
        # launches hoa_debugd inside u:r:hoa_androidd:s0 after load_policy for live read-only AVC/hilog capture!
        sc = _replace_once(
            sc,
            '[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r21_port_mismatch"\n'
            '[ -f /hoa_boot_events_v41r12.ko ] && insmod /hoa_boot_events_v41r12.ko 2>/dev/null || rescue_loop "v41_observer_failed"\n'
            'pmsg "r5 observer=ready"\n',
            'pmsg "v42_field_diag acm0_ready_no_ko"\n',
            'field_diag drop observer ko',
        )
        sc = _replace_once(
            sc,
            ': > "${HOA_RUN_DIR}/v41r16_ready"\n'
            'pmsg "r5 window=begin"\n'
            'sleep 4\n',
            ': > "${HOA_RUN_DIR}/v42_field_diag_ready"\n'
            'pmsg "v42_field_diag pre_switch=ready"\n',
            'field_diag ready marker',
        )
    else:
        # diag mode: swap 250s-WDT v41r12.ko for passive zero-WDT v41r9.ko
        sc = _replace_once(
            sc,
            '[ -f /hoa_boot_events_v41r12.ko ] && insmod /hoa_boot_events_v41r12.ko 2>/dev/null || rescue_loop "v41_observer_failed"\n',
            '[ -f /hoa_boot_events_v41r9.ko ] && insmod /hoa_boot_events_v41r9.ko 2>/dev/null || rescue_loop "v42_diag_observer_failed"\n',
            'diag swap observer to zero-wdt v41r9',
        )
        sc = _replace_once(
            sc,
            ': > "${HOA_RUN_DIR}/v41r16_ready"\n',
            ': > "${HOA_RUN_DIR}/v42_diag_ready"\n',
            'diag ready marker',
        )

    # 3. Replace RAM-only /bin/ram_data with persistent UFS 80 GiB PARTNAME=hmos_data (sda15)
    persist_mount_block = """# v42: mount persistent native 4 KiB F2FS UFS partition (PARTNAME=hmos_data, >= 76 GiB).
# NEVER touches Android userdata (sda14) or super/ohos_data_b. ZERO formatting code.
mkdir -p /root/data /root/tmp /root/run/hoa_debug 2>/dev/null || true
mount -t tmpfs -o nosuid,nodev,mode=1777,size=64M tmpfs /root/tmp 2>/dev/null || true
mount --bind "$HOA_RUN_DIR" /root/run/hoa_debug 2>/dev/null || true

find_hmos_data_dev() {
    for ue in /sys/block/sd*/sd*/uevent; do
        [ -f "$ue" ] || continue
        if grep -q '^PARTNAME=hmos_data$' "$ue" 2>/dev/null; then
            devn="$(sed -n 's/^DEVNAME=//p' "$ue" | head -n 1)"
            sz512="$(cat "${ue%/uevent}/size" 2>/dev/null | tr -cd '0-9')"
            # Safety guard: require >= 76 GiB (159383552 * 512B sectors)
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

HMOS_DATA_DEV="$(find_hmos_data_dev)" || rescue_loop "v42_hmos_data_not_found"
[ -w /sys/fs/f2fs/features/may_compress ] && echo 1 > /sys/fs/f2fs/features/may_compress 2>/dev/null || true
[ -w /sys/fs/f2fs/features/may_set_compr_fl ] && echo 1 > /sys/fs/f2fs/features/may_set_compr_fl 2>/dev/null || true

if ! mount -t f2fs -o rw,nosuid,nodev,noatime,lazytime,usrquota,grpquota,prjquota,compress_layout=fixed-input,compress_mode=fs,compress_algorithm=zstd:6,compress_log_size=3,compress_chksum,compress_extension=*,nocompress_extension=jpg,nocompress_extension=jpeg,nocompress_extension=png,nocompress_extension=webp,nocompress_extension=mp4,nocompress_extension=mp3,nocompress_extension=ogg,nocompress_extension=zip "$HMOS_DATA_DEV" /root/data 2>/dev/null; then
    if ! mount -t f2fs -o rw,nosuid,nodev,noatime,lazytime,compress_layout=fixed-input,compress_mode=fs,compress_algorithm=zstd:6,compress_log_size=3,compress_chksum,compress_extension=*,nocompress_extension=jpg,nocompress_extension=jpeg,nocompress_extension=png,nocompress_extension=webp,nocompress_extension=mp4,nocompress_extension=mp3,nocompress_extension=ogg,nocompress_extension=zip "$HMOS_DATA_DEV" /root/data 2>/dev/null; then
        mount -t f2fs -o rw,nosuid,nodev,noatime,lazytime "$HMOS_DATA_DEV" /root/data || rescue_loop "v42_hmos_data_mount_failed"
    fi
fi
grep -q "^${HMOS_DATA_DEV} /root/data f2fs rw," /proc/mounts || rescue_loop "v42_hmos_data_verify_failed"
meta_out="$(/bin/hmos_data_meta 2>&1)" || { pmsg "v42 meta_err_${meta_out}"; rescue_loop "v42_hmos_data_meta_failed"; }
# v42r1: ensure HUKS software RKC store exists as 3510:3510 with stock SELinux labels
# before switch_root so storage_daemon (UID 0) never locks huks_service (UID 3510) out.
for hdir in \
    "/root/data/service:0:0:0711:u:object_r:data_service_file:s0" \
    "/root/data/service/el1:0:0:0711:u:object_r:data_service_el1_file:s0" \
    "/root/data/service/el1/public:0:0:0711:u:object_r:data_service_el1_file:s0" \
    "/root/data/service/el1/public/huks_service:3510:3510:0711:u:object_r:data_service_el1_public_huksService_file:s0" \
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
echo "$HMOS_DATA_DEV" > "${HOA_RUN_DIR}/hmos_data_dev" 2>/dev/null || true
echo "$meta_out" > "${HOA_RUN_DIR}/hmos_data_meta" 2>/dev/null || true
pmsg "v42 data=persistent dev=${HMOS_DATA_DEV} ${meta_out}"
"""
    sc = _replace_once(
        sc,
        '# Never resolve a physical data partition.\n'
        'mkdir -p /root/data /root/tmp /root/run/hoa_debug 2>/dev/null || true\n'
        'mount -t tmpfs -o nosuid,nodev,mode=1777,size=64M tmpfs /root/tmp 2>/dev/null || true\n'
        'mount --bind "$HOA_RUN_DIR" /root/run/hoa_debug 2>/dev/null || true\n'
        '\n'
        '/bin/ram_data || rescue_loop "v40_memfd_mount_failed"\n'
        'grep -q \'^/dev/hoa40-loop[0-9]* /root/data f2fs rw,\' /proc/mounts || rescue_loop "v40_memfd_check_failed"\n'
        'pmsg "v40 data=memfd f2fs fresh"\n',
        persist_mount_block,
        'replace ram_data with persistent hmos_data',
    )

    # 3b. v42r1: also bind-mount /chip_prod/lib64, /android, /apex into __internal__.com.ohos.gpu
    #     (ArkWeb GPU process sandbox) inside appdata-sandbox.json, keeping __internal__.com.ohos.render untouched.
    sc = _replace_once(
        sc,
        'if [ -f /root/system/etc/sandbox/appdata-sandbox.json ]; then\n'
        '    awk \'\n'
        '        { print }\n'
        '        /"sandbox-path":[[:space:]]*"\\/chip_prod\\/lib64\\/passthrough"/ { in_cp = 1; next }\n'
        '        in_cp && /"check-action-status"/ {\n'
        '            print "            },"\n'
        '            print "            {"\n'
        '            print "              \\"src-path\\": \\"/chip_prod/lib64\\","\n'
        '            print "              \\"sandbox-path\\": \\"/chip_prod/lib64\\","\n'
        '            print "              \\"sandbox-flags\\": [\\"bind\\", \\"rec\\"],"\n'
        '            print "              \\"check-action-status\\": \\"false\\""\n'
        '            print "            },"\n'
        '            print "            {"\n'
        '            print "              \\"src-path\\": \\"/android\\","\n'
        '            print "              \\"sandbox-path\\": \\"/android\\","\n'
        '            print "              \\"sandbox-flags\\": [\\"bind\\", \\"rec\\"],"\n'
        '            print "              \\"check-action-status\\": \\"false\\""\n'
        '            print "            },"\n'
        '            print "            {"\n'
        '            print "              \\"src-path\\": \\"/apex\\","\n'
        '            print "              \\"sandbox-path\\": \\"/apex\\","\n'
        '            print "              \\"sandbox-flags\\": [\\"bind\\", \\"rec\\"],"\n'
        '            print "              \\"check-action-status\\": \\"false\\""\n'
        '            in_cp = 0\n'
        '        }\n'
        '    \' /root/system/etc/sandbox/appdata-sandbox.json',
        'if [ -f /root/system/etc/sandbox/appdata-sandbox.json ]; then\n'
        '    awk \'\n'
        '        { print }\n'
        '        /"sandbox-path":[[:space:]]*"\\/chip_prod\\/lib64\\/passthrough"/ { in_cp = 1; next }\n'
        '        /"__internal__\\.com\\.ohos\\.gpu"[[:space:]]*:/ { in_gpu = 1; next }\n'
        '        in_gpu && /"sandbox-path":[[:space:]]*"\\/vendor\\/lib64"/ { in_gpu_v64 = 1; next }\n'
        '        (in_cp || in_gpu_v64) && /"check-action-status"/ {\n'
        '            print "            },"\n'
        '            print "            {"\n'
        '            print "              \\"src-path\\": \\"/chip_prod/lib64\\","\n'
        '            print "              \\"sandbox-path\\": \\"/chip_prod/lib64\\","\n'
        '            print "              \\"sandbox-flags\\": [\\"bind\\", \\"rec\\"],"\n'
        '            print "              \\"check-action-status\\": \\"false\\""\n'
        '            print "            },"\n'
        '            print "            {"\n'
        '            print "              \\"src-path\\": \\"/android\\","\n'
        '            print "              \\"sandbox-path\\": \\"/android\\","\n'
        '            print "              \\"sandbox-flags\\": [\\"bind\\", \\"rec\\"],"\n'
        '            print "              \\"check-action-status\\": \\"false\\""\n'
        '            print "            },"\n'
        '            print "            {"\n'
        '            print "              \\"src-path\\": \\"/apex\\","\n'
        '            print "              \\"sandbox-path\\": \\"/apex\\","\n'
        '            print "              \\"sandbox-flags\\": [\\"bind\\", \\"rec\\"],"\n'
        '            print "              \\"check-action-status\\": \\"false\\""\n'
        '            if (in_cp) in_cp = 0\n'
        '            if (in_gpu_v64) { in_gpu_v64 = 0; in_gpu = 0 }\n'
        '        }\n'
        '    \' /root/system/etc/sandbox/appdata-sandbox.json',
        'patch appdata-sandbox.json __internal__.com.ohos.gpu',
    )

    # 3c. v42r1: switch HarmonyOS SELinux bridge CIL from v41r3 to v42r1
    sc = sc.replace('/hoa_v41r3_sm8650.cil', '/hoa_v42r1_sm8650.cil')
    b40.check('/hoa_v42r1_sm8650.cil' in sc, 'v42r1 CIL hook missing')

    # 3d. v42r2: bind updated open-source Display Buffer VDI (RegisterBuffer + DMA-BUF
    #     metadata store) & Adreno EGL shim (eglSwapBuffersWithDamageKHR -> libhybris EXT)
    #     onto /chip_prod BEFORE the bspec loop so /vendor mirrors inherit them with exact
    #     commercial security.selinux xattrs; disable multi-layer HWC / direct composition
    #     in init.hmos6_waffle.cfg; pre-label /root/dev/block/sda15 for InitialiseQuotaMounts;
    #     and redirect HarmonyOS RAM-only /dev/block/**/by-name/userdata -> /dev/block/sda15
    #     so commercial storage_daemon quotactl("/dev/block/by-name/userdata") queries sda15.
    sc = _replace_once(
        sc,
        '[ -d /root/dev/dri ] && /bin/stage_con --setcon u:object_r:dev_dri_file:s0 /root/dev/dri 2>/dev/null || true\n'
        'for dr in /root/dev/dri/*; do [ -c "$dr" ] && /bin/stage_con --setcon u:object_r:dev_dri_file:s0 "$dr" 2>/dev/null || true; done\n',
        '[ -d /root/dev/dri ] && /bin/stage_con --setcon u:object_r:dev_dri_file:s0 /root/dev/dri 2>/dev/null || true\n'
        'for dr in /root/dev/dri/*; do [ -c "$dr" ] && /bin/stage_con --setcon u:object_r:dev_dri_file:s0 "$dr" 2>/dev/null || true; done\n'
        '[ -d /root/dev/block ] && /bin/stage_con --setcon u:object_r:dev_block_volfile:s0 /root/dev/block 2>/dev/null || true\n'
        'for bd in /root/dev/block/*; do [ -b "$bd" ] && /bin/stage_con --setcon u:object_r:dev_block_file:s0 "$bd" 2>/dev/null || true; done\n',
        'v42r2 pre-label /root/dev/block for quota mounts',
    )
    sc = _replace_once(
        sc,
        'pb_ctx="$(tr \'\\0\' \'\\n\' < /proc/self/attr/current 2>/dev/null | head -n 1 | cut -d: -f3)"\n'
        'pmsg "v41r1 postboot_exec_con ctx=${pb_ctx:-none}"\n',
        'pb_ctx="$(tr \'\\0\' \'\\n\' < /proc/self/attr/current 2>/dev/null | head -n 1 | cut -d: -f3)"\n'
        'pmsg "v41r1 postboot_exec_con ctx=${pb_ctx:-none}"\n'
        '# v42r2: Redirect HarmonyOS RAM-only /dev/block/**/by-name/userdata symlinks to\n'
        '# PARTNAME=hmos_data (/dev/block/sda15) so commercial storage_daemon quotactl()\n'
        '# queries mounted quota-enabled sda15 instead of Android unmounted sda14 (ENODEV).\n'
        '# Strictly RAM tmpfs inside HarmonyOS /proc/1/root/dev; Android & UFS GPT untouched.\n'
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
        '    pmsg "v42r2 userdata_quota_link target=${hmos_dev} ok=${ud_ok}"\n'
        'fi\n',
        'v42r2 redirect RAM-only userdata symlink to hmos_data for storage_daemon quotactl',
    )
    sc = _replace_once(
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
        'if bind_ro_if_present /hoa_hal/libhvgr_v200.so /root/chip_prod/lib64/hybris/libhvgr_v200.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libhvgr_v200.so -> /root/chip_prod/lib64/hybris/libhvgr_v200.so"\n'
        'fi\n',
        'v42r2 bind buffer VDI and hvgr EGL shims',
    )
    sc = _replace_once(
        sc,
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
        '                "setparam rosen.cachedblurpartialrender.enabled 1",\n'
        '                "setparam persist.rosen.hardwarecomposer.enabled 0",\n'
        '                "setparam persist.rosen.doDirectComposition.enabled 0"\n'
        '            ]\n'
        '        },\n'
        '        {\n'
        '            "name": "post-fs-data",\n'
        '            "cmds": [\n'
        '                "mkdir /data/vendor 0770 root root",\n'
        '                "mkdir /data/vendor/display 0770 composer_host graphics",\n'
        '                "mkdir /data/vendor/halium-nv 0755 root root",\n'
        '                "setparam persist.rosen.hardwarecomposer.enabled 0",\n'
        '                "setparam persist.rosen.doDirectComposition.enabled 0"\n'
        '            ]\n'
        '        }',
        'v42r2 disable multi-layer HWC / direct composition in init.hmos6_waffle.cfg',
    )

    # 3e. v42r1: strip legacy v41 diagnostic CPU burners (start_v41r1_desktop_probe,
    #     watch_v41r1_sd, and the unbounded streaming hilog pipe inside postboot_v41.sh)
    probe_start = sc.index('start_v41r1_desktop_probe() {\n')
    probe_end = sc.index('\n# Stage 5f: Asynchronous post-boot SM8650', probe_start)
    sc = sc[:probe_start] + sc[probe_end:]

    hilog_pipe_start = sc.index('# v41r11: bounded, anti-recursion streaming hilog forwarder')
    hilog_pipe_end = sc.index('\nAR="/proc/1/root/android"\n', hilog_pipe_start)
    sc = sc[:hilog_pipe_start] + sc[hilog_pipe_end + 1:]

    # 4. Update post-boot section: replace v41 telemetry loop with v42 health-gated watchdog disarm
    #    (+ low-space /data/log guard; in diag mode, also emit live /dev/ttyGS0 telemetry past 335s
    #    and verify cross-reboot persistence before clean reboot to bootloader)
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
pmsg "v42_prod postboot_hw A${pb_a:-n}_B${pb_b:-n}_C${pb_c}_W${pb_w}_V${pb_v}_T${pb_t}_S${sns_cnt:-0}"

# Low-space /data/log safety guard (< 2 GiB free -> purge expired log archives only; never touch dict or app data)
avail_kb="$(chroot /proc/1/root /system/bin/toybox df -k /data 2>/dev/null | awk 'NR==2 {print $4}' | tr -cd '0-9')"
if [ -n "$avail_kb" ] && [ "$avail_kb" -lt 2097152 ]; then
    rm -f /proc/1/root/data/log/hilog/*.gz /proc/1/root/data/log/faultlog/faultlogger/* \
          /proc/1/root/data/log/faultlog/temp/* /proc/1/root/data/log/warninglog/* \
          /proc/1/root/data/log/eventlog/* 2>/dev/null || true
    pmsg "v42_prod log_trim triggered avail_kb=${avail_kb}"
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
            pmsg "v42_prod health_watchdog_disarmed up=${up_now} ${wd_st:-unknown} avail_kb=${avail_kb:-0}"
            disarmed=1
            break
        fi
    else
        ok_streak=0
    fi
    sleep 5
    hi=$((hi + 1))
done
[ "$disarmed" = "1" ] || pmsg "v42_prod health_gate_not_met_keeping_watchdog_armed"
"""
    elif mode == 'field_diag':
        pb_tail = """if [ -w /sys/kernel/config/usb_gadget/hoa_dbg/UDC ] && [ -z "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null)" ]; then
    echo "a600000.dwc3" > /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null || true
fi
# Start hoa_debugd inside u:r:hoa_androidd:s0 (authorized chr_file/proc/sysfs in Enforcing)
# for live read-only AVC/hilog/storage/net diagnostics while user interacts with desktop.
(
    trap '' HUP INT TERM
    while true; do
        if [ -w /sys/kernel/config/usb_gadget/hoa_dbg/UDC ] && [ -z "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null)" ]; then
            echo "a600000.dwc3" > /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null || true
        fi
        /bin/hoa_debugd --port 0 --tty /dev/ttyGS0 --run-dir /run/hoa_debug >/dev/null 2>&1
        sleep 1
    done
) &

ok_streak=0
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
            printf 'disarm_field_diag\\n' > /run/hoa_debug/disarm 2>/dev/null || true
            sleep 2
            pmsg "v42_field_diag watchdog_disarmed"
            break
        fi
    else
        ok_streak=0
    fi
    sleep 5
    hi=$((hi + 1))
done
"""
    else:
        pb_tail = """if [ -w /sys/kernel/config/usb_gadget/hoa_dbg/UDC ] && [ -z "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null)" ]; then
    echo "a600000.dwc3" > /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null || true
fi
emit() {
    pmsg "$*"
    [ -x /bin/hb_tty_emit ] && /bin/hb_tty_emit /dev/ttyGS0 "$*" 2>/dev/null || true
}
up_int() {
    cut -d. -f1 /proc/uptime 2>/dev/null | tr -cd '0-9'
}

pb_a="$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null | cut -c1)"
pb_b="$(cat /sys/class/power_supply/battery/capacity 2>/dev/null | tr -cd '0-9')"
pb_c=0; [ -e /proc/asound/card0 ] && pb_c=1
pb_w=0; [ -d /sys/class/net/wlan0 ] && pb_w=1
pb_v=0; [ -c /proc/1/root/dev/video32 ] && pb_v=1
pb_t=0; [ -n "$(pidof touchDaemon 2>/dev/null)" ] && pb_t=1
emit "V42_DIAG hw_init up=$(cut -d' ' -f1 /proc/uptime 2>/dev/null) A${pb_a:-n}_B${pb_b:-n}_C${pb_c}_W${pb_w}_V${pb_v}_T${pb_t}_S${sns_cnt:-0}"

# Persistence probe on real 80 GiB sda15 (/proc/1/root/data/local/tmp/.v42_persist_boots)
mkdir -p /proc/1/root/data/local/tmp 2>/dev/null || true
pfile="/proc/1/root/data/local/tmp/.v42_persist_boots"
prev_boots="$(cat "$pfile" 2>/dev/null | tr -cd '0-9')"
[ -n "$prev_boots" ] || prev_boots=0
cur_boots=$((prev_boots + 1))
printf '%s\\n' "$cur_boots" > "$pfile" 2>/dev/null || true
sync
df_line="$(chroot /proc/1/root /system/bin/toybox df -k /data 2>/dev/null | awk 'NR==2 {printf "dev=%s total_kb=%s used_kb=%s avail_kb=%s", $1, $2, $3, $4}')"
meta_line="$(cat /run/hoa_debug/hmos_data_meta 2>/dev/null | tr -s ' ' '_')"
emit "V42_DIAG persist_info boot_num=${cur_boots} prev_boots=${prev_boots} ${df_line} meta=${meta_line}"

# Continuous health-gated watchdog disarm + >5.5 min (335s) stability monitoring
ok_streak=0
disarmed=0
disarm_up="0"
mkdir -p /run/hoa_debug/c11 2>/dev/null || true
crit_restarts=0
while true; do
    now_s="$(up_int)"
    [ -n "$now_s" ] || now_s=0
    enf="$(cat /sys/fs/selinux/enforce 2>/dev/null | tr -cd '0-9')"
    bc="$(chroot /proc/1/root /system/bin/param get bootevent.boot.completed 2>/dev/null | tr -d ' \\r\\n')"
    p_rs="$(pidof render_service 2>/dev/null | awk '{print $1}')"
    p_sb="$(pidof com.ohos.sceneboard 2>/dev/null | awk '{print $1}')"
    p_ch="$(pidof composer_host 2>/dev/null | awk '{print $1}')"
    p_fn="$(pidof foundation 2>/dev/null | awk '{print $1}')"
    p_sm="$(pidof samgr 2>/dev/null | awk '{print $1}')"
    p_ap="$(pidof appspawn 2>/dev/null | awk '{print $1}')"
    p_au="$(pidof audio_server 2>/dev/null | awk '{print $1}')"
    p_sd="$(pidof storage_daemon 2>/dev/null | awk '{print $1}')"
    bl="$(cat /sys/class/backlight/panel0-backlight/brightness 2>/dev/null | tr -cd '0-9')"

    # Track restarts of core services
    for cn in samgr foundation appspawn render_service com.ohos.sceneboard storage_daemon audio_server; do
        cpid="$(pidof "$cn" 2>/dev/null | awk '{print $1}')"
        [ -n "$cpid" ] || continue
        cst="$(awk '{for(i=2;i<=NF;i++) if($i ~ /\\)$/) {print $(i+20); exit}}' "/proc/${cpid}/stat" 2>/dev/null)"
        cval="${cpid}_${cst:-0}"
        cprev="$(cat "/run/hoa_debug/c11/${cn}.st" 2>/dev/null || true)"
        if [ -n "$cprev" ] && [ "$cprev" != "$cval" ]; then
            crit_restarts=$((crit_restarts + 1))
            emit "V42_DIAG restart svc=${cn} prev=${cprev} now=${cval} up=${now_s}"
        fi
        printf '%s' "$cval" > "/run/hoa_debug/c11/${cn}.st" 2>/dev/null || true
    done

    # Exact production health-gated watchdog disarm logic
    if [ "$disarmed" = "0" ]; then
        if [ "$enf" = "1" ] && [ "$bc" = "true" ] && [ -n "$p_rs" ] && [ -n "$p_sb" ] && [ -n "$p_ch" ]; then
            ok_streak=$((ok_streak + 1))
            if [ "$ok_streak" -ge 2 ]; then
                disarm_up="$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0)"
                printf 'disarm_health_ok up=%s rs=%s sb=%s ch=%s\\n' "$disarm_up" "$p_rs" "$p_sb" "$p_ch" > /run/hoa_debug/disarm 2>/dev/null || true
                sleep 2
                wd_st="$(awk '{print $1}' /run/hoa_debug/watchdog.status 2>/dev/null || true)"
                if [ "$wd_st" != "state=disarmed" ]; then
                    wd_pid="$(cat /run/hoa_debug/watchdog.pid 2>/dev/null | tr -cd '0-9')"
                    [ -n "$wd_pid" ] && kill -TERM "$wd_pid" 2>/dev/null || true
                    sleep 1
                    wd_st="$(awk '{print $1}' /run/hoa_debug/watchdog.status 2>/dev/null || true)"
                fi
                disarmed=1
                emit "V42_DIAG watchdog_disarmed up=${disarm_up} ${wd_st:-unknown}"
            fi
        else
            ok_streak=0
        fi
    fi

    wd_st="$(awk '{print $1}' /run/hoa_debug/watchdog.status 2>/dev/null || true)"
    af_cnt="$(ls -1 /proc/1/root/data/log/faultlog/faultlogger/appfreeze-* /proc/1/root/data/log/faultlog/temp/appfreeze-* 2>/dev/null | wc -l | tr -cd '0-9')"
    el1_cnt="$(ls -1 /proc/1/root/data/service/el1/public 2>/dev/null | wc -l | tr -cd '0-9')"
    pb_a="$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null | cut -c1)"
    pb_b="$(cat /sys/class/power_supply/battery/capacity 2>/dev/null | tr -cd '0-9')"
    pb_c=0; [ -e /proc/asound/card0 ] && pb_c=1
    pb_w=0; [ -d /sys/class/net/wlan0 ] && pb_w=1
    pb_v=0; [ -c /proc/1/root/dev/video32 ] && pb_v=1
    pb_t=0; [ -n "$(pidof touchDaemon 2>/dev/null)" ] && pb_t=1
    emit "V42_DIAG sample up=${now_s} enf=${enf:-0} bc=${bc:-0} rs=${p_rs:-0} sb=${p_sb:-0} ch=${p_ch:-0} fn=${p_fn:-0} sm=${p_sm:-0} ap=${p_ap:-0} au=${p_au:-0} sd=${p_sd:-0} bl=${bl:-0} ${wd_st:-state=na} disarmed=${disarmed} af=${af_cnt:-0} cr=${crit_restarts} el1=${el1_cnt:-0} boot=${cur_boots} hw=A${pb_a:-n}B${pb_b:-n}C${pb_c}W${pb_w}V${pb_v}T${pb_t}"

    # Target observation window:
    #   Boot 1: >= 335s (>5.5 min, proves 180s watchdog disarmed & no 135s/240s/250s reset)
    #   Boot 2+: >= 150s (proves cross-reboot persistence + full healthy desktop + watchdog disarm)
    target_s=335
    [ "$cur_boots" -ge 2 ] && target_s=150
    if [ "$now_s" -ge "$target_s" ]; then
        df_end="$(chroot /proc/1/root /system/bin/toybox df -k /data 2>/dev/null | awk 'NR==2 {printf "dev=%s total_kb=%s used_kb=%s avail_kb=%s", $1, $2, $3, $4}')"
        emit "V42_DIAG COMPLETE up=${now_s} boot=${cur_boots} disarmed=${disarmed} disarm_up=${disarm_up} cr=${crit_restarts} af=${af_cnt:-0} ${df_end}"
        sync
        sleep 2
        /bin/hb_reboot bootloader
        break
    fi
    sleep 10
done
"""

    sc = sc[:pb_tail_start] + pb_tail + sc[pb_tail_end:]
    # Scope HOA_V40=ram-only exclusively to sealed /bin/ram_xattr invocations (RAM ext4 xattr overlay)
    sc = sc.replace('/bin/ram_xattr', 'HOA_V40=ram-only /bin/ram_xattr')
    sc = sc.replace('v41r16_sm8650_enforcing_full_hw_215s_audio_xattr_zero_copy',
                    f'v42r2_{mode}_sm8650_enforcing_persist_80g')
    subprocess.run(['sh', '-n'], input=sc.encode(), check=True)
    return sc.encode()


def make_initramfs(image: bytes, mode: str):
    b40.check(mode in ('prod', 'diag', 'field_diag'), f'bad mode: {mode}')
    # Reuse sealed v41r16 initramfs payload as HarmonyOS Enforcing base
    start, end, v41_payload, _ = b41.make_initramfs(image, b41.R16_DIR, 'r16')
    base_items = b40.parse_cpio(v41_payload)

    PRIVATE.mkdir(mode=0o700, exist_ok=True, parents=True)
    OUT_DIR.mkdir(mode=0o700, exist_ok=True, parents=True)

    # Ensure HarmonyBoot core ARM64 binaries are up to date
    subprocess.run(['make', '-C', str(HB_DIR), 'all', 'arm64'], check=True)
    hb_bin = (HB_BIN_DIR / 'harmonyboot.arm64').read_bytes()
    dm_rm_bin = (HB_BIN_DIR / 'hb_dm_remove.arm64').read_bytes()
    sel_bin = compile_static_arm64(HB_DIR / 'hb_v42_select.c', PRIVATE / 'hb_v42_select.arm64')
    meta_bin = compile_static_arm64(DUALBOOT_DIR / 'hmos_data_meta.c', PRIVATE / 'hmos_data_meta.arm64')
    reb_bin = compile_static_arm64(DUALBOOT_DIR / 'hb_reboot.c', PRIVATE / 'hb_reboot.arm64')

    buf_vdi_so = compile_ohos_shared(
        src=BUFFER_VDI_SRC,
        out=PRIVATE / 'libdisplay_buffer_vdi_impl.z.so',
        soname='libdisplay_buffer_vdi_impl.z.so',
        link_libs=[L53_LIB64 / 'libc.so', L53_LIB64 / 'libc++.so'],
        expected_needed=['libc.so', 'libc++.so'],
        required_exports=['CreateDisplayBufferVdi', 'DestroyDisplayBufferVdi'],
        rpath='/chip_prod/lib64/hybris:/system/lib64/chipset-pub-sdk:/system/lib64',
        use_rpath_tag=False,
        no_as_needed=False,
    )
    hvgr_so = compile_ohos_shared(
        src=HVGR_EGL_SRC,
        out=PRIVATE / 'libhvgr_v200.so',
        soname='libhvgr_v200.so',
        link_libs=[
            HYBRIS_OUT / 'libhmos6_hybris_env.so',
            HYBRIS_OUT / 'libGLESv2.z.so',
            HYBRIS_OUT / 'libGLESv1_CM.z.so',
            L53_LIB64 / 'libc.so',
        ],
        expected_needed=['libhmos6_hybris_env.so', 'libGLESv2.z.so', 'libGLESv1_CM.z.so', 'libc.so'],
        required_exports=[
            'eglGetDisplay', 'eglInitialize', 'eglMakeCurrent',
            'eglSwapBuffers', 'eglSwapBuffersWithDamageKHR',
            'eglSwapBuffersWithDamageEXT', 'eglCreateImageKHR', 'eglGetProcAddress',
        ],
        rpath='$ORIGIN:/chip_prod/lib64/hybris:/chip_prod/lib64:/system/lib64/chipset-pub-sdk:/system/lib64',
        use_rpath_tag=True,
        no_as_needed=True,
    )

    b40.check(V42R1_CIL.is_file(), f'missing v42r1 CIL: {V42R1_CIL}')
    edits = {
        'sbin/hb_v42_select': sel_bin,
        'sbin/hb_v42_run': v42_menu_run_script(mode),
        'bin/harmonyboot': hb_bin,
        'bin/hb_dm_remove': dm_rm_bin,
        'bin/hmos_data_meta': meta_bin,
        'bin/hb_reboot': reb_bin,
        'sbin/hoa_init': v42_hmos_init_script(mode),
        'hoa_v42r1_sm8650.cil': V42R1_CIL.read_bytes(),
        'hoa_hal/libdisplay_buffer_vdi_impl.z.so': buf_vdi_so,
        'hoa_hal/libhvgr_v200.so': hvgr_so,
    }

    drop_names = {
        'sbin/hoa_select',
        'bin/ram_data',
        'data-ram-v40.f2fs',
        'hoa_boot_events_v41r12.ko',
        'hoa_v41r3_sm8650.cil',
    }
    if mode == 'prod':
        drop_names.add('bin/hoa_debugd')
    elif mode == 'field_diag':
        pass
    else:
        b40.check(R9_OBSERVER_KO.is_file(), f'missing zero-wdt observer: {R9_OBSERVER_KO}')
        tty_bin = compile_static_arm64(DUALBOOT_DIR / 'hb_tty_emit.c', PRIVATE / 'hb_tty_emit.arm64')
        edits['bin/hb_tty_emit'] = tty_bin
        edits['hoa_boot_events_v41r9.ko'] = R9_OBSERVER_KO.read_bytes()

    replace_names = set(edits) | drop_names
    keep = [e for e in base_items[:-1] if e['name'] not in replace_names]
    out = b''.join(v41_payload[e['start']:e['end']] for e in keep)
    for i, (name, blob) in enumerate(edits.items()):
        mode_bits = 0o644 if name.endswith(('.ko', '.cil', '.so')) else 0o755
        out += b40.member(name, blob, 0x480000 + i, mode_bits)
    out += v41_payload[base_items[-1]['start']:base_items[-1]['end']]
    out += bytes(-len(out) % 512)

    items = b40.parse_cpio(out)
    item_map = {e['name']: e['data'] for e in items}
    b40.check(all(item_map.get(k) == v for k, v in edits.items()), f'v42 {mode} cpio edit mismatch')
    # Hard safety invariants for both prod & diag
    b40.check('bin/ram_data' not in item_map and 'data-ram-v40.f2fs' not in item_map, 'ram_data leaked')
    b40.check('hoa_boot_events_v41r12.ko' not in item_map, '250s-wdt observer leaked')
    b40.check('bin/hb_gpt_split' not in item_map, 'gpt splitter leaked into v42')
    b40.check('hoa_v42r1_sm8650.cil' in item_map and 'hoa_v41r3_sm8650.cil' not in item_map, 'v42r1 CIL check failed')
    if mode == 'prod':
        b40.check('bin/hoa_debugd' not in item_map, 'hoa_debugd leaked into prod')
        b40.check(not any(k.endswith('.ko') and 'hoa_boot_events' in k for k in item_map),
                  'observer ko leaked into prod')
        b40.check('bin/hb_tty_emit' not in item_map, 'diag tty emitter leaked into prod')
    return start, end, out, edits, len(items)


def _pack(image: bytes, start: int, end: int, payload: bytes, cmd: str) -> tuple[bytes, int]:
    b40.check(len(cmd) < 220 and 'enforcing=' not in cmd and 'selinux=' not in cmd, f'unsafe cmd: {cmd}')
    z = subprocess.run(['zstd', '-19', '--no-check', '--zstd=wlog=23', '-c'],
                       input=payload, capture_output=True, check=True).stdout
    b40.check(0 < len(z) <= b40.SLOT, f'zstd too large: {len(z)} > {b40.SLOT}')
    body = image[1580:start] + z.ljust(b40.SLOT, b'\0') + struct.pack('<Q', len(z)) + image[end + 8:]
    return image[:44] + cmd.encode().ljust(1536, b'\0') + body, len(z)


def _save_replace(path: Path, blob: bytes) -> None:
    b40.check(not path.is_symlink(), f'refusing symlink: {path}')
    if path.exists():
        path.unlink()
    b40.save(path, blob)


def _round_up(val: int, align: int) -> int:
    return (val + align - 1) // align * align


def _ensure_rsa4096_key(key_pem: Path) -> None:
    b40.check(not key_pem.is_symlink(), f'refusing symlink key: {key_pem}')
    if key_pem.is_file():
        b40.check(key_pem.stat().st_mode & 0o077 == 0, f'unsafe key permissions: {key_pem}')
        return
    key_pem.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
    fd = os.open(str(key_pem), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    subprocess.run(['openssl', 'genrsa', '-out', str(key_pem), '4096'],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.chmod(key_pem, 0o600)


def _extract_stock_boot_props(stock_boot: Path) -> bytes:
    """Copy exact AvbPropertyDescriptor records (tag==0) from stock boot_b backup."""
    if not stock_boot.is_file() or stock_boot.stat().st_size < 4096:
        return b''
    b = stock_boot.read_bytes()
    if b[-64:-60] != b'AVBf':
        return b''
    _, _, _, _, vb_off, vb_sz = struct.unpack_from('>4sIIQQQ', b, len(b) - 64)
    vb = b[vb_off:vb_off + vb_sz]
    if vb[:4] != b'AVB0':
        return b''
    _, _, _, auth_sz, aux_sz = struct.unpack_from('>4sIIQQ', vb, 0)
    desc_off, desc_sz = struct.unpack_from('>QQ', vb, 96)
    aux = vb[256 + auth_sz:256 + auth_sz + aux_sz]
    props = bytearray()
    pos = desc_off
    while pos < desc_off + desc_sz:
        tag, nb = struct.unpack_from('>QQ', aux, pos)
        rec = aux[pos:pos + 16 + nb]
        if tag == 0:
            props += rec
        pos += 16 + nb
    return bytes(props)


def pack_flashable_avb_boot(
    raw_boot: bytes,
    key_pem: Path,
    partition_size: int = BOOT_PARTITION_SIZE,
    prop_descs: bytes = b'',
) -> bytes:
    """Wrap a clean no-AVB v4 boot image into a full-partition AVB 2.0 SHA256_RSA4096 image."""
    b40.check(raw_boot[:8] == b'ANDROID!', 'raw_boot missing ANDROID! magic')
    b40.check(len(raw_boot) % 4096 == 0, f'raw_boot not 4KiB aligned: {len(raw_boot)}')
    b40.check(b'AVBf' not in raw_boot[-4096:], 'raw_boot already has AVBf tail')
    b40.check(partition_size >= len(raw_boot) + 8192 and partition_size % 4096 == 0,
              f'invalid partition_size: {partition_size}')
    b40.check(len(prop_descs) % 8 == 0, 'prop_descs must be 8-byte aligned')

    _ensure_rsa4096_key(key_pem)
    mod_out = subprocess.check_output(
        ['openssl', 'rsa', '-in', str(key_pem), '-noout', '-modulus'], text=True
    ).strip()
    b40.check(mod_out.startswith('Modulus='), f'bad openssl modulus output: {mod_out[:32]}')
    mod_bytes = bytes.fromhex(mod_out.split('=', 1)[1])
    b40.check(len(mod_bytes) == 512, f'expected 4096-bit RSA key, got {len(mod_bytes) * 8} bits')
    n_int = int.from_bytes(mod_bytes, 'big')
    n0inv = (-pow(n_int & 0xffffffff, -1, 1 << 32)) & 0xffffffff
    rr_bytes = pow(1 << 4096, 2, n_int).to_bytes(512, 'big')
    pubkey_blob = struct.pack('>II', 4096, n0inv) + mod_bytes + rr_bytes
    b40.check(len(pubkey_blob) == 1032, 'unexpected pubkey_blob len')

    part_name = b'boot'
    salt = hashlib.sha256(b'harmonyboot-v42-boot-salt:' + hashlib.sha256(raw_boot).digest()).digest()[:16]
    digest = hashlib.sha256(salt + raw_boot).digest()
    hash_body = (
        struct.pack('>Q', len(raw_boot))
        + b'sha256'.ljust(32, b'\0')
        + struct.pack('>IIII', len(part_name), len(salt), len(digest), 0)
        + bytes(60)
        + part_name + salt + digest
    )
    b40.check(len(hash_body) == 168, f'unexpected hash_body len: {len(hash_body)}')
    hash_desc = struct.pack('>QQ', 2, len(hash_body)) + hash_body
    descs = hash_desc + prop_descs
    desc_sz = len(descs)

    auth_sz = 576
    aux_raw = descs + pubkey_blob
    aux_sz = _round_up(len(aux_raw), 64)
    aux = aux_raw.ljust(aux_sz, b'\0')

    hdr = (
        struct.pack(
            '>4sIIQQIQQQQQQQQQQQII',
            b'AVB0', 1, 0,
            auth_sz, aux_sz, 2,
            0, 32,
            32, 512,
            desc_sz, len(pubkey_blob),
            desc_sz + len(pubkey_blob), 0,
            0, desc_sz,
            0, 0, 0,
        )
        + b'avbtool 1.2.0'.ljust(48, b'\0')
        + bytes(80)
    )
    b40.check(len(hdr) == 256, f'unexpected AVB0 header len: {len(hdr)}')

    to_sign = hdr + aux
    vb_hash = hashlib.sha256(to_sign).digest()
    sig = subprocess.run(
        ['openssl', 'dgst', '-sha256', '-sign', str(key_pem)],
        input=to_sign, capture_output=True, check=True,
    ).stdout
    b40.check(len(sig) == 512, f'unexpected RSA-4096 signature len: {len(sig)}')
    auth = (vb_hash + sig).ljust(auth_sz, b'\0')
    vbmeta = hdr + auth + aux
    b40.check(len(vbmeta) == 256 + auth_sz + aux_sz and len(vbmeta) % 64 == 0, 'bad vbmeta size')

    vb_off = len(raw_boot)
    gap_sz = partition_size - 64 - (vb_off + len(vbmeta))
    b40.check(gap_sz >= 0, 'boot + vbmeta exceeds partition_size')
    footer = struct.pack('>4sIIQQQ', b'AVBf', 1, 0, len(raw_boot), vb_off, len(vbmeta)) + bytes(28)
    b40.check(len(footer) == 64, 'bad AVBf footer len')

    out = raw_boot + vbmeta + bytes(gap_sz) + footer
    b40.check(len(out) == partition_size, 'unexpected final flashable boot size')
    return out


def verify_avb_boot(
    flash_img: bytes,
    expected_raw: bytes,
    partition_size: int = BOOT_PARTITION_SIZE,
) -> dict:
    """Strictly verify a full-partition AVB 2.0 SHA256_RSA4096 boot image against libavb rules."""
    b40.check(len(flash_img) == partition_size, f'size {len(flash_img)} != {partition_size}')
    b40.check(flash_img[:len(expected_raw)] == expected_raw, 'raw boot payload mismatch')

    ftr = flash_img[-64:]
    f_magic, f_maj, f_min, orig_sz, vb_off, vb_sz = struct.unpack_from('>4sIIQQQ', ftr, 0)
    b40.check(f_magic == b'AVBf' and f_maj == 1 and f_min == 0, 'invalid AVBf footer magic/version')
    b40.check(ftr[36:] == bytes(28), 'non-zero AVBf reserved bytes')
    b40.check(orig_sz == len(expected_raw) and vb_off >= orig_sz and vb_off % 4096 == 0,
              f'invalid AVBf offsets: orig={orig_sz} vb_off={vb_off}')
    b40.check(vb_sz >= 256 and vb_sz % 64 == 0 and vb_off + vb_sz <= partition_size - 64,
              f'invalid AVBf vbmeta bounds: vb_off={vb_off} vb_sz={vb_sz}')
    b40.check(not any(flash_img[vb_off + vb_sz:partition_size - 64]),
              'non-zero stale bytes between vbmeta and AVBf footer')

    vb = flash_img[vb_off:vb_off + vb_sz]
    (m0, rmaj, rmin, auth_sz, aux_sz, alg,
     hash_off, hash_sz, sig_off, sig_sz,
     pk_off, pk_sz, pkm_off, pkm_sz,
     desc_off, desc_sz, rb_idx, flags, rloc) = struct.unpack_from('>4sIIQQIQQQQQQQQQQQII', vb, 0)
    b40.check(m0 == b'AVB0' and rmaj == 1 and rmin == 0 and alg == 2, 'invalid AVB0 header/alg')
    b40.check(auth_sz % 64 == 0 and aux_sz % 64 == 0 and 256 + auth_sz + aux_sz == vb_sz,
              'invalid AVB0 block sizes')
    b40.check(hash_sz == 32 and sig_sz == 512 and pk_sz == 1032 and pkm_sz == 0,
              'unexpected RSA4096 auth/pk sizes')
    b40.check(rb_idx == 0 and flags == 0 and rloc == 0, 'unexpected rollback/flags')

    hdr = vb[:256]
    auth = vb[256:256 + auth_sz]
    aux = vb[256 + auth_sz:256 + auth_sz + aux_sz]
    calc_hash = hashlib.sha256(hdr + aux).digest()
    b40.check(auth[hash_off:hash_off + hash_sz] == calc_hash, 'AVB0 auth hash mismatch')

    pk = aux[pk_off:pk_off + pk_sz]
    key_bits, n0inv = struct.unpack_from('>II', pk, 0)
    mod_bytes = pk[8:8 + 512]
    rr_bytes = pk[8 + 512:8 + 1024]
    n_int = int.from_bytes(mod_bytes, 'big')
    b40.check(key_bits == 4096, f'bad key_bits: {key_bits}')
    b40.check(n0inv == ((-pow(n_int & 0xffffffff, -1, 1 << 32)) & 0xffffffff), 'n0inv mismatch')
    b40.check(int.from_bytes(rr_bytes, 'big') == pow(1 << 4096, 2, n_int), 'rr mismatch')

    sig_int = int.from_bytes(auth[sig_off:sig_off + sig_sz], 'big')
    em = pow(sig_int, 65537, n_int).to_bytes(512, 'big')
    digest_info = bytes.fromhex('3031300d060960864801650304020105000420') + calc_hash
    expected_em = b'\x00\x01' + b'\xff' * (512 - 3 - len(digest_info)) + b'\x00' + digest_info
    b40.check(em == expected_em, 'RSA-4096 PKCS#1 v1.5 signature verification failed')

    pos = desc_off
    found_boot_hash = False
    prop_count = 0
    while pos < desc_off + desc_sz:
        tag, nb = struct.unpack_from('>QQ', aux, pos)
        b40.check(nb % 8 == 0 and pos + 16 + nb <= desc_off + desc_sz, 'corrupt descriptor bounds')
        d = aux[pos + 16:pos + 16 + nb]
        if tag == 2:
            isz = struct.unpack_from('>Q', d, 0)[0]
            halg = d[8:40].split(b'\0', 1)[0]
            pn_len, salt_len, dig_len, hflags = struct.unpack_from('>IIII', d, 40)
            pn = d[116:116 + pn_len].decode('ascii')
            salt = d[116 + pn_len:116 + pn_len + salt_len]
            dig = d[116 + pn_len + salt_len:116 + pn_len + salt_len + dig_len]
            b40.check(pn == 'boot' and halg == b'sha256' and hflags == 0 and isz == len(expected_raw),
                      f'bad hash descriptor: pn={pn} halg={halg} isz={isz}')
            b40.check(hashlib.sha256(salt + expected_raw).digest() == dig, 'boot image SHA256 mismatch')
            found_boot_hash = True
        elif tag == 0:
            prop_count += 1
        pos += 16 + nb
    b40.check(found_boot_hash, 'missing boot AvbHashDescriptor')
    return {
        'partition_size': partition_size,
        'original_image_size': orig_sz,
        'vbmeta_offset': vb_off,
        'vbmeta_size': vb_sz,
        'algorithm': 'SHA256_RSA4096',
        'prop_descriptors': prop_count,
        'pubkey_sha256': b40.digest(pk),
    }


def build():
    PRIVATE.mkdir(mode=0o700, exist_ok=True, parents=True)
    OUT_DIR.mkdir(mode=0o700, exist_ok=True, parents=True)
    b40.check(not PRIVATE.is_symlink() and PRIVATE.stat().st_mode & 0o077 == 0, 'unsafe dest')

    image = b40.read_source()
    prod_menu_raw = None
    for mode, arg_map in (('prod', PROD_ARGS), ('diag', DIAG_ARGS), ('field_diag', FIELD_ARGS)):
        start, end, payload, edits, _ = make_initramfs(image, mode)
        for k, cmd in arg_map.items():
            blob, _ = _pack(image, start, end, payload, cmd)
            _save_replace(PRIVATE / NAMES[k], blob)
            if k == 'prod_menu':
                prod_menu_raw = blob
        _save_replace(OUT_DIR / f'hoa_init_v42_{mode}.sh', edits['sbin/hoa_init'])
        if mode == 'prod':
            _save_replace(OUT_DIR / 'hb_v42_run.sh', edits['sbin/hb_v42_run'])
    b40.check(prod_menu_raw is not None, 'prod_menu missing')
    flash_blob = pack_flashable_avb_boot(
        prod_menu_raw,
        AVB_KEY_PEM,
        partition_size=BOOT_PARTITION_SIZE,
        prop_descs=_extract_stock_boot_props(STOCK_BOOT_B),
    )
    _save_replace(PRIVATE / FLASH_MENU_NAME, flash_blob)
    rec = OUT_DIR / 'build_report.json'
    if rec.exists():
        rec.unlink()


def verify():
    image = b40.read_source()
    report = {
        'scope': 'V42_PERSISTENT_DUAL_OS_80G_HMOS_DATA',
        'hmos_runtime_base': 'v41r16',
        'images': {},
        'variants': {},
    }
    for mode, arg_map in (('prod', PROD_ARGS), ('diag', DIAG_ARGS), ('field_diag', FIELD_ARGS)):
        start, end, payload, edits, cpio_count = make_initramfs(image, mode)
        b40.check((OUT_DIR / f'hoa_init_v42_{mode}.sh').read_bytes() == edits['sbin/hoa_init'], f'{mode} script mismatch')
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
            b40.check(raw_sha == RAW_KERNEL_SHA_EXPECTED, f'raw kernel changed: {raw_sha}')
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
    avb_info = verify_avb_boot(flash_blob, prod_menu_raw, partition_size=BOOT_PARTITION_SIZE)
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
        b40.check(json.loads(rec.read_text()) == report, 'v42 report mismatch')
    return report


if __name__ == '__main__':
    b40.check(len(sys.argv) == 2 and sys.argv[1] in ('--build', '--verify'), 'specify --build|--verify')
    if sys.argv[1] == '--build':
        build()
    print(json.dumps(verify(), indent=2))
