"""Offline builder for the strictly one-shot RAM-only UFS maintenance image.

NEVER flashed to any partition and NEVER included in daily v42 boot images.
Boots into a pre-chroot maintenance shell over USB CDC-ACM (/dev/ttyGS0 via
hoa_debugd) with:
  - hoa_watchdog --timer 300 --target bootloader (always returns to fastboot)
  - Read-only vendor_dlkm_b + system_b mounted at /mnt/sys so native Android 16
    sgdisk (1.0.9.2), make_f2fs (1.16.0), and fsck.f2fs (1.16.0) run cleanly via
    /mnt/sys/system/bin/bootstrap/linker64 on unmounted /dev/block/sda
  - Invariant-checked /bin/hb_gpt_split and /bin/hb_reboot
  - ZERO automatic disk writes on boot: every action requires an explicit command
    from the host over USB CDC-ACM.

Usage:
  python3 -B tools/sm8650_port/dualboot/build_gpt_maint.py --build
  python3 -B tools/sm8650_port/dualboot/build_gpt_maint.py --verify
"""
from pathlib import Path
import json
import struct
import subprocess
import sys

DUALBOOT_DIR = Path(__file__).resolve().parent
HB_DIR = DUALBOOT_DIR.parent / 'harmonyboot'
sys.path.insert(0, str(DUALBOOT_DIR))
sys.path.insert(0, str(HB_DIR))
import build_v40 as b40
import build_step4 as b4

ROOT = b40.ROOT
OUT_DIR = ROOT / 'artifacts/adr002-v42-persist/maint'
PRIVATE = b40.STORE / 'maint-gpt-80g'
IMG_NAME = 'boot_hb_gpt_maint.img'
MIGRATE_IMG_NAME = 'boot_hb_quota_migrate.img'
CMD = (
    'rdinit=/sbin/hb_maint_init panic=5 log_buf_len=4M '
    'qcom_dload_mode.download_mode=0 hoa.maint=gpt-80g'
)
MIGRATE_CMD = (
    'rdinit=/sbin/hb_v42_select panic=5 log_buf_len=4M '
    'qcom_dload_mode.download_mode=0 hoa.next=hb-v42 hoa.oneshot=harmony '
    'ohos.boot.hardware=waffle default_boot_device=soc/1d84000.ufshc'
)
RAW_KERNEL_SHA_EXPECTED = b4.RAW_KERNEL_SHA_EXPECTED

USB_VDLKM_MODS = (
    'qcom-dload-mode eud pinctrl-spmi-gpio pinctrl-spmi-mpp msm_gpi i2c-msm-geni '
    'repeater repeater-qti-pmic-eusb2 redriver ufcs_class qmi_helpers qcom_smd '
    'qcom_glink qcom_glink_smem rproc_qcom_common pdr_interface pmic_glink '
    'oplus_bsp_fw_update panel_event_notifier oplus_chg_v2 ucsi_glink '
    'oplus_mm_kevent oplus_mm_kevent_fb wcd_usbss_i2c phy-msm-ssusb-qmp '
    'phy-msm-snps-eusb2 nb7vpq904m dwc3-msm reboot-mode qcom-pon'
)


def maint_init_script() -> bytes:
    script = f"""#!/bin/sh
# One-shot RAM-only UFS maintenance init (ZERO automatic writes on boot).
PATH=/bin:/sbin
export PATH

mkdir -p /proc /sys /dev /tmp /run/hoa_debug /mnt/vdlkm /mnt/sys /config 2>/dev/null || true
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs -o mode=0755,size=16M tmpfs /run/hoa_debug 2>/dev/null || true

exec > /dev/kmsg 2>&1
pmsg() {{ echo "<5>hb_maint $*" > /dev/kmsg 2>/dev/null || true; }}
up_s() {{ cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0; }}

pmsg "stage=start up=$(up_s)"

# Safety watchdog: return to bootloader (fastboot) after 180s unless disarmed/extended
/bin/hoa_watchdog --timer 180 --target bootloader --run-dir /run/hoa_debug &

cmdline_mod_params() {{
    mod_us="$(printf '%s' "$1" | tr '-' '_')"
    mod_hy="$(printf '%s' "$1" | tr '_' '-')"
    out=""
    for tok in $(cat /proc/cmdline 2>/dev/null); do
        case "$tok" in
            "${{mod_us}}."*=*) p="${{tok#${{mod_us}}.}}"; out="${{out:+$out }}$p" ;;
            "${{mod_hy}}."*=*) p="${{tok#${{mod_hy}}.}}"; out="${{out:+$out }}$p" ;;
        esac
    done
    printf '%s' "$out"
}}

# 1. Load vendor_boot first-stage modules (UFS + DM + SPMI + clocks) in topological order
fs_ok=0
for listf in /lib/modules/modules.load /first_stage_ramdisk/lib/modules/modules.load; do
    [ -f "$listf" ] || continue
    moddir="$(dirname "$listf")"
    depf="${{moddir}}/modules.dep"
    if [ -f "$depf" ]; then
        ordered="$(awk -F: '
            NR==FNR {{
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", $1);
                deps[$1] = $2;
                n = split($1, a, "/");
                bybase[a[n]] = $1;
                next;
            }}
            function dfs(k,   arr, cnt, i) {{
                if (k == "" || (k in seen)) return;
                seen[k] = 1;
                cnt = split(deps[k], arr, /[[:space:]]+/);
                for (i = 1; i <= cnt; i++) if (arr[i] != "") dfs(arr[i]);
                print k;
            }}
            !/^[[:space:]]*(#|$)/ {{
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0);
                n = split($0, a, "/"); bn = a[n];
                k = ($0 in deps) ? $0 : ((bn in bybase) ? bybase[bn] : $0);
                dfs(k);
            }}
        ' "$depf" "$listf" 2>/dev/null)"
    else
        ordered="$(grep -vE '^[[:space:]]*(#|$)' "$listf" 2>/dev/null)"
    fi
    retry=""
    for rel in $ordered; do
        bn="$(basename "$rel" .ko)"
        case "$(printf '%s' "$bn" | tr '-' '_')" in
            qcom_enhance_watchdog|oplus_bsp_dfr_init_watchdog|oplus_bsp_dfr_pmic_watchdog|oplus_bsp_dfr_phoenix) continue ;;
        esac
        ko="${{moddir}}/${{bn}}.ko"
        [ -f "$ko" ] || continue
        mp="$(cmdline_mod_params "$bn")"
        # shellcheck disable=SC2086
        if insmod "$ko" $mp 2>/dev/null; then fs_ok=$((fs_ok + 1)); else retry="${{retry}} ${{bn}}"; fi
    done
    for pass in 1 2; do
        next_retry=""; progressed=0
        for bn in $retry; do
            ko="${{moddir}}/${{bn}}.ko"
            [ -f "$ko" ] || continue
            mp="$(cmdline_mod_params "$bn")"
            # shellcheck disable=SC2086
            if insmod "$ko" $mp 2>/dev/null; then fs_ok=$((fs_ok + 1)); progressed=1; else next_retry="${{next_retry}} ${{bn}}"; fi
        done
        retry="$next_retry"
        [ "$progressed" = "0" ] && break
    done
    break
done
[ -w /sys/module/qcom_dload_mode/parameters/download_mode ] && echo 0 > /sys/module/qcom_dload_mode/parameters/download_mode 2>/dev/null || true
pmsg "stage=first_stage up=$(up_s) ok=${{fs_ok}}"

# 2. Wait for UFS sda and super
find_super() {{
    for ue in /sys/block/sd*/sd*/uevent; do
        [ -f "$ue" ] || continue
        if grep -q '^PARTNAME=super$' "$ue" 2>/dev/null; then
            devn="$(sed -n 's/^DEVNAME=//p' "$ue" | head -n 1)"
            [ -b "/dev/$devn" ] && echo "/dev/$devn" && return 0
        fi
    done
    return 1
}}
super_dev=""
i=0
while [ -z "$super_dev" ] && [ "$i" -lt 32 ]; do
    super_dev="$(find_super)" || super_dev=""
    [ -n "$super_dev" ] || {{ usleep 250000 2>/dev/null || sleep 1; i=$((i + 1)); }}
done
pmsg "stage=super up=$(up_s) dev=${{super_dev:-none}}"

# 3. Map ONLY vendor_dlkm_b + system_b + hmos6_system_b strictly RO (NEVER userdata!)
if [ -n "$super_dev" ] && [ -x /bin/hoa_dynparts ]; then
    /bin/hoa_dynparts "$super_dev" --slot _b --only vendor_dlkm,system,hmos6_system >/dev/null 2>&1 || true
    [ -b /dev/mapper/vendor_dlkm_b ] && (mount -t erofs -o ro /dev/mapper/vendor_dlkm_b /mnt/vdlkm 2>/dev/null || mount -o ro /dev/mapper/vendor_dlkm_b /mnt/vdlkm 2>/dev/null) || true
    [ -b /dev/mapper/system_b ] && (mount -t erofs -o ro /dev/mapper/system_b /mnt/sys 2>/dev/null || mount -o ro /dev/mapper/system_b /mnt/sys 2>/dev/null) || true
    mkdir -p /sys_ro 2>/dev/null || true
    [ -b /dev/mapper/hmos6_system_b ] && (mount -t erofs -o ro /dev/mapper/hmos6_system_b /sys_ro 2>/dev/null || mount -o ro /dev/mapper/hmos6_system_b /sys_ro 2>/dev/null) || true
fi

# 4. Load exact proven v41r16 vendor_dlkm USB/PON closure + peripheral role + CDC-ACM (/dev/ttyGS0)
if [ -d /mnt/vdlkm/lib/modules ]; then
    for m in {USB_VDLKM_MODS}; do
        ko="/mnt/vdlkm/lib/modules/${{m}}.ko"
        [ -f "$ko" ] && insmod "$ko" 2>/dev/null || true
    done
fi
[ -w /sys/module/qcom_dload_mode/parameters/download_mode ] && echo 0 > /sys/module/qcom_dload_mode/parameters/download_mode 2>/dev/null || true

force_usb_peripheral_role() {{
    [ -w /sys/devices/platform/soc/a600000.ssusb/mode ] && echo peripheral > /sys/devices/platform/soc/a600000.ssusb/mode 2>/dev/null || true
    for rsw in /sys/class/usb_role/a600000.ssusb-role-switch/role /sys/class/usb_role/a600000.dwc3-role-switch/role /sys/class/usb_role/*/role; do
        [ -w "$rsw" ] && echo device > "$rsw" 2>/dev/null || true
    done
}}

mount -t configfs none /sys/kernel/config 2>/dev/null || true
force_usb_peripheral_role

# Wait for UDC a600000.dwc3
udc=""
ui=0
while [ -z "$udc" ] && [ "$ui" -lt 40 ]; do
    if [ -e /sys/class/udc/a600000.dwc3 ]; then
        udc="a600000.dwc3"
    else
        udc="$(ls /sys/class/udc 2>/dev/null | head -n 1)"
    fi
    if [ -z "$udc" ]; then
        [ $((ui % 4)) -eq 0 ] && force_usb_peripheral_role
        usleep 250000 2>/dev/null || sleep 1
        ui=$((ui + 1))
    fi
done

G=/sys/kernel/config/usb_gadget/hoa_maint
mkdir -p "$G/strings/0x409" "$G/configs/c.1/strings/0x409" "$G/functions/acm.gs0" 2>/dev/null || true
echo 0x1d6b > "$G/idVendor"
echo 0x0104 > "$G/idProduct"
echo 0x0200 > "$G/bcdUSB"
echo 0xEF   > "$G/bDeviceClass"
echo 0x02   > "$G/bDeviceSubClass"
echo 0x01   > "$G/bDeviceProtocol"
echo "WAFFLEMAINT" > "$G/strings/0x409/serialnumber"
echo "HarmonyOnAndroid" > "$G/strings/0x409/manufacturer"
echo "OnePlus12-SM8650-Maint" > "$G/strings/0x409/product"
echo "Local USB diagnostics" > "$G/configs/c.1/strings/0x409/configuration"
echo 500 > "$G/configs/c.1/MaxPower"
ln -sf "$G/functions/acm.gs0" "$G/configs/c.1/acm.gs0" 2>/dev/null || true
[ -n "$udc" ] && echo "$udc" > "$G/UDC" 2>/dev/null || true
force_usb_peripheral_role
command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true

# Helper wrapper for native Android 16 system_b tools (sgdisk, make_f2fs, fsck.f2fs)
cat <<'EOF' > /bin/sys_tool
#!/bin/sh
tool="$1"; shift
export LD_LIBRARY_PATH=/mnt/sys/system/lib64:/mnt/sys/system/lib64/bootstrap
exec /mnt/sys/system/bin/bootstrap/linker64 "/mnt/sys/system/bin/${{tool}}" "$@"
EOF
chmod 0755 /bin/sys_tool

: > /run/hoa_debug/maint_ready
pmsg "stage=ready up=$(up_s) udc=${{udc:-none}} sys_b=$(test -x /mnt/sys/system/bin/make_f2fs && echo 1 || echo 0)"

while true; do
    /bin/hoa_debugd --port 0 --tty /dev/ttyGS0 --run-dir /run/hoa_debug >/dev/null 2>&1
    sleep 1
done
"""
    subprocess.run(['sh', '-n'], input=script.encode(), check=True)
    return script.encode()


def compile_static_arm64(src: Path, out: Path):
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
    b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[18] == 183, f'bad arm64 elf: {out}')
    return blob


def make_initramfs(image):
    start, end, donor_payload, _ = b40.archive(image)
    base_items = b40.parse_cpio(donor_payload)

    OUT_DIR.mkdir(mode=0o700, exist_ok=True, parents=True)
    PRIVATE.mkdir(mode=0o700, exist_ok=True, parents=True)

    gpt_bin = compile_static_arm64(DUALBOOT_DIR / 'hb_gpt_split.c', PRIVATE / 'hb_gpt_split.arm64')
    reb_bin = compile_static_arm64(DUALBOOT_DIR / 'hb_reboot.c', PRIVATE / 'hb_reboot.arm64')
    meta_bin = compile_static_arm64(DUALBOOT_DIR / 'hmos_data_meta.c', PRIVATE / 'hmos_data_meta.arm64')
    arch_bin = compile_static_arm64(DUALBOOT_DIR / 'hmos_data_archive.c', PRIVATE / 'hmos_data_archive.arm64')

    # Keep only minimal busybox/kmod/debugd/watchdog/dynparts + modules from donor; drop all HarmonyOS overlay payloads
    drop_prefixes = (
        'hoa_audio/', 'hoa_halium/', 'hoa_hmos6/', 'data-ram', 'xattr-ram',
        'hoa_v40', 'hoa_v41', 'hoa_boot_events',
    )
    drop_exact = {
        'sbin/hoa_init', 'sbin/hoa_select', 'bin/ram_data', 'bin/ram_xattr',
        'bin/hoa_touch_bridge', 'bin/prop_peek', 'bin/stage_con', 'bin/exec_con',
    }
    keep = [
        e for e in base_items[:-1]
        if e['name'] not in drop_exact and not any(e['name'].startswith(p) for p in drop_prefixes)
    ]
    edits = {
        'sbin/hb_maint_init': maint_init_script(),
        'bin/hb_gpt_split': gpt_bin,
        'bin/hb_reboot': reb_bin,
        'bin/hmos_data_meta': meta_bin,
        'bin/hmos_data_archive': arch_bin,
    }
    out = b''.join(donor_payload[e['start']:e['end']] for e in keep)
    for i, (name, blob) in enumerate(edits.items()):
        out += b40.member(name, blob, 0x470000 + i, 0o755)
    out += donor_payload[base_items[-1]['start']:base_items[-1]['end']]
    out += bytes(-len(out) % 512)
    items = b40.parse_cpio(out)
    item_map = {e['name']: e['data'] for e in items}
    b40.check(all(item_map.get(k) == v for k, v in edits.items()), 'maint cpio edit mismatch')
    b40.check('bin/hoa_debugd' in item_map and 'bin/hoa_watchdog' in item_map and 'bin/hoa_dynparts' in item_map,
              'missing core maint tools')
    return start, end, out, edits, len(items)


def _save_replace(path: Path, blob: bytes) -> None:
    b40.check(not path.is_symlink(), f'refusing symlink: {path}')
    if path.exists():
        path.unlink()
    b40.save(path, blob)


def build():
    PRIVATE.mkdir(mode=0o700, exist_ok=True, parents=True)
    OUT_DIR.mkdir(mode=0o700, exist_ok=True, parents=True)
    image = b40.read_source()
    start, end, payload, edits, _ = make_initramfs(image)
    z = subprocess.run(['zstd', '-19', '--no-check', '--zstd=wlog=23', '-c'],
                       input=payload, capture_output=True, check=True).stdout
    b40.check(0 < len(z) <= b40.SLOT, f'zstd too large: {len(z)} > {b40.SLOT}')
    body = image[1580:start] + z.ljust(b40.SLOT, b'\0') + struct.pack('<Q', len(z)) + image[end + 8:]
    _save_replace(PRIVATE / IMG_NAME, image[:44] + CMD.encode().ljust(1536, b'\0') + body)
    _save_replace(OUT_DIR / 'hb_maint_init.sh', edits['sbin/hb_maint_init'])
    rep_path = OUT_DIR / 'build_report.json'
    if rep_path.exists():
        rep_path.unlink()


def verify():
    image = b40.read_source()
    start, end, payload, edits, cpio_count = make_initramfs(image)
    path = PRIVATE / IMG_NAME
    blob = path.read_bytes()
    b40.check(blob[:44] == image[:44] and blob[44:1580] == CMD.encode().ljust(1536, b'\0') and
              blob[1580:start] == image[1580:start] and blob[end + 8:] == image[end + 8:],
              'outside approved layout')
    b40.check(b40.archive(blob)[2] == payload, 'unexpected maint initramfs')
    raw_sha = b40.digest(blob[4096:start] + blob[end + 8:4096 + 39881216])
    b40.check(raw_sha == RAW_KERNEL_SHA_EXPECTED, f'raw kernel changed: {raw_sha}')
    proc = subprocess.run([sys.executable, '-B', str(ROOT / 'tools/sm8650_port/debug/remote_ctrl.py'),
                           'safe-boot', '--dry-run', str(path)], capture_output=True, check=True)
    parsed = json.loads(proc.stdout)
    b40.check(parsed['dry_run'] and parsed['boot_image']['kernel_only'] and
              parsed['boot_image']['panic_s'] == 5 and
              parsed['boot_image']['sha256'] == b40.digest(blob), 'header check')
    rep = {
        'scope': 'ONE_SHOT_RAM_ONLY_GPT_MAINT_NOT_FOR_FLASH',
        'image': IMG_NAME,
        'sha256': b40.digest(blob),
        'raw_kernel_without_initramfs_sha256': raw_sha,
        'zstd_size': struct.unpack_from('<Q', blob, end)[0],
        'cpio_entries': cpio_count,
        'cmdline': CMD,
    }
    rep_path = OUT_DIR / 'build_report.json'
    if not rep_path.exists():
        b40.save(rep_path, (json.dumps(rep, indent=2) + '\n').encode())
    else:
        b40.check(json.loads(rep_path.read_text()) == rep, 'report mismatch')
    return rep


def make_quota_migrate_initramfs(image):
    """One-shot RAM-only HarmonyOS Enforcing migration initramfs.

    Boots HarmonyOS on ephemeral 3 GiB RAM /data (`ram_data`) so stock
    `/system/bin/key_enable` legitimately initializes `.fs-verity` and
    `/dev/code_sign` under strict SELinux Enforcing while physical `sda15`
    (`PARTNAME=hmos_data`) stays completely unmounted for lossless backup,
    quota reformat, and byte-exact verification via `/bin/hmos_data_archive`.
    NEVER flashed to boot_b and NEVER included in daily v42 images.
    """
    import build_v41 as b41
    import build_v42 as b42

    start, end, v41_payload, _ = b41.make_initramfs(image, b41.R16_DIR, 'r16')
    base_items = b40.parse_cpio(v41_payload)

    OUT_DIR.mkdir(mode=0o700, exist_ok=True, parents=True)
    PRIVATE.mkdir(mode=0o700, exist_ok=True, parents=True)

    subprocess.run(['make', '-C', str(HB_DIR), 'all', 'arm64'], check=True)
    hb_bin = (b42.HB_BIN_DIR / 'harmonyboot.arm64').read_bytes()
    dm_rm_bin = (b42.HB_BIN_DIR / 'hb_dm_remove.arm64').read_bytes()
    sel_bin = compile_static_arm64(HB_DIR / 'hb_v42_select.c', PRIVATE / 'hb_v42_select.arm64')
    reb_bin = compile_static_arm64(DUALBOOT_DIR / 'hb_reboot.c', PRIVATE / 'hb_reboot.arm64')
    arch_bin = compile_static_arm64(DUALBOOT_DIR / 'hmos_data_archive.c', PRIVATE / 'hmos_data_archive.arm64')

    # Start from v42 field_diag init script, then swap persistent sda15 mount back to
    # ephemeral ram_data so physical sda15 is NEVER mounted by HarmonyOS during migration.
    sc = b42.v42_hmos_init_script('field_diag').decode()
    p_start = sc.index('# v42: mount persistent native 4 KiB F2FS UFS partition')
    p_end = sc.index('pmsg "v42 data=persistent dev=${HMOS_DATA_DEV} ${meta_out}"\n', p_start)
    p_end += len('pmsg "v42 data=persistent dev=${HMOS_DATA_DEV} ${meta_out}"\n')
    ram_block = (
        '# quota-migrate: boot HarmonyOS on ephemeral ram_data so physical sda15 stays unmounted.\n'
        'mkdir -p /root/data /root/tmp /root/run/hoa_debug 2>/dev/null || true\n'
        'mount -t tmpfs -o nosuid,nodev,mode=1777,size=64M tmpfs /root/tmp 2>/dev/null || true\n'
        'mount --bind "$HOA_RUN_DIR" /root/run/hoa_debug 2>/dev/null || true\n'
        'HOA_V40=ram-only /bin/ram_data || rescue_loop "migrate_memfd_mount_failed"\n'
        'grep -q \'^/dev/hoa40-loop[0-9]* /root/data f2fs rw,\' /proc/mounts || rescue_loop "migrate_memfd_check_failed"\n'
        'pmsg "v42_quota_migrate data=memfd_ram sda15=unmounted"\n'
    )
    sc = sc[:p_start] + ram_block + sc[p_end:]
    # Add 900s failsafe bootloader watchdog so an unattended disconnect never hangs the device
    sc = sc.replace(
        'pmsg "v42 mode=field_diag selected=hmos-persist watchdog=health-gated timer=180 target=android"\n',
        'pmsg "v42 mode=quota_migrate selected=hmos-ram watchdog=health-gated timer=180 backstop=900"\n'
        '/bin/hoa_watchdog --timer 900 --target bootloader --run-dir /run/hoa_mig_backstop &\n',
        1,
    )
    # Remove v42r2 HAL binds not staged in this lean migration initramfs (uses donor /chip_prod HALs)
    for drop_so in (
        'if bind_ro_if_present /hoa_hal/libdisplay_buffer_vdi_impl.z.so /root/chip_prod/lib64/libdisplay_buffer_vdi_impl.z.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libdisplay_buffer_vdi_impl.z.so -> /root/chip_prod/lib64/libdisplay_buffer_vdi_impl.z.so"\n'
        'fi\n',
        'if bind_ro_if_present /hoa_hal/libhvgr_v200.so /root/chip_prod/lib64/hybris/libhvgr_v200.so; then\n'
        '    bind_ok=$((bind_ok + 1))\n'
        '    pmsg "stage=3b bound RO /hoa_hal/libhvgr_v200.so -> /root/chip_prod/lib64/hybris/libhvgr_v200.so"\n'
        'fi\n',
    ):
        sc = sc.replace(drop_so, '')
    subprocess.run(['sh', '-n'], input=sc.encode(), check=True)

    mig_cil = (
        b42.V42R1_CIL.read_bytes()
        + b'\n; One-shot quota_migrate only: allow archiving/relabeling aoco_usbaccessory_device on unmounted sda15\n'
        + b'(allow hoa_halium_all aoco_usbaccessory_device (file (ioctl read write create getattr setattr lock relabelfrom relabelto append map unlink link rename open)))\n'
    )
    edits = {
        'sbin/hb_v42_select': sel_bin,
        'sbin/hb_v42_run': b42.v42_menu_run_script('field_diag'),
        'bin/harmonyboot': hb_bin,
        'bin/hb_dm_remove': dm_rm_bin,
        'bin/hb_reboot': reb_bin,
        'bin/hmos_data_archive': arch_bin,
        'sbin/hoa_init': sc.encode(),
        'hoa_v42r1_sm8650.cil': mig_cil,
    }
    drop_names = {
        'sbin/hoa_select',
        'hoa_boot_events_v41r12.ko',
        'hoa_v41r3_sm8650.cil',
    }
    replace_names = set(edits) | drop_names
    keep = [e for e in base_items[:-1] if e['name'] not in replace_names]
    out = b''.join(v41_payload[e['start']:e['end']] for e in keep)
    for i, (name, blob) in enumerate(edits.items()):
        mode_bits = 0o644 if name.endswith(('.ko', '.cil', '.so')) else 0o755
        out += b40.member(name, blob, 0x490000 + i, mode_bits)
    out += v41_payload[base_items[-1]['start']:base_items[-1]['end']]
    out += bytes(-len(out) % 512)

    items = b40.parse_cpio(out)
    item_map = {e['name']: e['data'] for e in items}
    b40.check(all(item_map.get(k) == v for k, v in edits.items()), 'quota_migrate cpio mismatch')
    b40.check('bin/ram_data' in item_map, 'ram_data missing')
    b40.check('bin/hmos_data_archive' in item_map and 'bin/hoa_debugd' in item_map, 'migrate tools missing')
    return start, end, out, edits, len(items)


def build_migrate():
    PRIVATE.mkdir(mode=0o700, exist_ok=True, parents=True)
    OUT_DIR.mkdir(mode=0o700, exist_ok=True, parents=True)
    image = b40.read_source()
    start, end, payload, edits, _ = make_quota_migrate_initramfs(image)
    z = subprocess.run(['zstd', '-19', '--no-check', '--zstd=wlog=23', '-c'],
                       input=payload, capture_output=True, check=True).stdout
    b40.check(0 < len(z) <= b40.SLOT, f'migrate zstd too large: {len(z)} > {b40.SLOT}')
    body = image[1580:start] + z.ljust(b40.SLOT, b'\0') + struct.pack('<Q', len(z)) + image[end + 8:]
    _save_replace(PRIVATE / MIGRATE_IMG_NAME, image[:44] + MIGRATE_CMD.encode().ljust(1536, b'\0') + body)
    _save_replace(OUT_DIR / 'hoa_init_quota_migrate.sh', edits['sbin/hoa_init'])


def verify_migrate():
    image = b40.read_source()
    start, end, payload, _, cpio_count = make_quota_migrate_initramfs(image)
    path = PRIVATE / MIGRATE_IMG_NAME
    blob = path.read_bytes()
    b40.check(blob[:44] == image[:44] and blob[44:1580] == MIGRATE_CMD.encode().ljust(1536, b'\0') and
              blob[1580:start] == image[1580:start] and blob[end + 8:] == image[end + 8:],
              'migrate outside approved layout')
    b40.check(b40.archive(blob)[2] == payload, 'unexpected migrate initramfs')
    raw_sha = b40.digest(blob[4096:start] + blob[end + 8:4096 + 39881216])
    b40.check(raw_sha == RAW_KERNEL_SHA_EXPECTED, f'raw kernel changed: {raw_sha}')
    proc = subprocess.run([sys.executable, '-B', str(ROOT / 'tools/sm8650_port/debug/remote_ctrl.py'),
                           'safe-boot', '--dry-run', str(path)], capture_output=True, check=True)
    parsed = json.loads(proc.stdout)
    b40.check(parsed['dry_run'] and parsed['boot_image']['kernel_only'] and
              parsed['boot_image']['panic_s'] == 5 and
              'enforcing=' not in MIGRATE_CMD and 'selinux=' not in MIGRATE_CMD, 'migrate header check')
    return {
        'scope': 'ONE_SHOT_RAM_ONLY_QUOTA_MIGRATE_NOT_FOR_FLASH',
        'image': MIGRATE_IMG_NAME,
        'sha256': b40.digest(blob),
        'raw_kernel_without_initramfs_sha256': raw_sha,
        'zstd_size': struct.unpack_from('<Q', blob, end)[0],
        'cpio_entries': cpio_count,
        'cmdline': MIGRATE_CMD,
    }


if __name__ == '__main__':
    b40.check(len(sys.argv) == 2 and sys.argv[1] in ('--build', '--verify', '--build-migrate', '--verify-migrate'),
              'specify --build|--verify|--build-migrate|--verify-migrate')
    if sys.argv[1] == '--build':
        build()
        print(json.dumps(verify(), indent=2))
    elif sys.argv[1] == '--verify':
        print(json.dumps(verify(), indent=2))
    elif sys.argv[1] == '--build-migrate':
        build_migrate()
        print(json.dumps(verify_migrate(), indent=2))
    else:
        print(json.dumps(verify_migrate(), indent=2))
