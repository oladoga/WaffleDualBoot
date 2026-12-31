"""Offline, standalone RAM-only builder for HarmonyBoot Step 4 Minimal DRM Display Probe.

Strictly independent from build_v40.py / build_v41.py:
  - Never modifies any v39 / v40 / v41r1..r16 sealed artifacts or private images.
  - Strips hoa_init, hoa_init_hmos6, hoa_debugd, hoa_watchdog, and hoa_touch_bridge
    from the Step 4 embedded initramfs so the Step 4 boot image physically contains
    ZERO USB gadget/debugd, ZERO evdev/keys, ZERO watchdog, ZERO full menu, and ZERO
    HarmonyOS userspace code.
  - Uses the exact same pinned 6.1.157 raw kernel bytes (raw_kernel_without_initramfs_sha256)
    and never sets enforcing=0 / selinux=0.

Usage:
  python3 -B tools/sm8650_port/harmonyboot/build_step4.py --build
  python3 -B tools/sm8650_port/harmonyboot/build_step4.py --verify
"""
from pathlib import Path
import json
import struct
import subprocess
import sys

HB_DIR = Path(__file__).resolve().parent
DUALBOOT_DIR = HB_DIR.parent / 'dualboot'
sys.path.insert(0, str(DUALBOOT_DIR))
import build_v40 as b40

ROOT = b40.ROOT
OUT_DIR = ROOT / 'artifacts/harmonyboot/step4'
R1_OUT_DIR = OUT_DIR / 'r1'
HB_BIN_DIR = ROOT / 'artifacts/harmonyboot'
PRIVATE = b40.STORE / 'selector-hb-step4'
R1_PRIVATE = b40.STORE / 'selector-hb-step4-r1'

BASE_CMD = 'rdinit=/sbin/hb_step4_select panic=5 log_buf_len=4M qcom_dload_mode.download_mode=0'
ARGS = {
    'android': BASE_CMD,
    'probe': BASE_CMD + ' hoa.next=hb-step4',
}
NAMES = {
    'android': 'boot_hb_step4_android.img',
    'probe': 'boot_hb_step4_probe.img',
}
R1_NAMES = {
    'android': 'boot_hb_step4r1_android.img',
    'probe': 'boot_hb_step4r1_probe.img',
}
RAW_KERNEL_SHA_EXPECTED = '17f60ee4b487209f321408eb569e91194d1b91ff34e698b9e9030ee2126681fc'

# Exact 34-module msm_drm.ko closure + 4 DT bus drivers from physical SM8650 vendor_dlkm
# (strictly no USB gadget/ConfigFS, no evdev/keys, no touch, no GPU/kgsl).
MSM_DRM_VDLKM_MODS = (
    'pinctrl-spmi-gpio pinctrl-spmi-mpp msm_gpi i2c-msm-geni '
    'oplus_trackpoint_report sync_fence qmi_helpers qcom_smd qcom_glink qcom_glink_smem '
    'rproc_qcom_common pdr_interface pmic_glink altmode-glink qseecom_proxy smcinvoke_dlkm '
    'hdcp_qseecom_dlkm drm_display_helper gh_irq_lend msm_hw_fence llcc-qcom msm-mmrm '
    'gh_mem_notifier repeater redriver ufcs_class oplus_bsp_fw_update panel_event_notifier '
    'oplus_chg_v2 ucsi_glink oplus_mm_kevent oplus_mm_kevent_fb wcd_usbss_i2c dwc3-msm '
    'fsa4480-i2c msm_ext_display oplus_bsp_tp_notify msm_drm'
)


def layout(rev='r0'):
    if rev == 'r0':
        return OUT_DIR, PRIVATE, NAMES
    if rev == 'r1':
        return R1_OUT_DIR, R1_PRIVATE, R1_NAMES
    raise ValueError(f'unknown step4 rev: {rev!r}')


def step4_run_script(rev='r0') -> bytes:
    if rev == 'r1':
        first_stage_block = r"""# 1. Load vendor_boot first-stage modules read-only in topological modules.dep order
#    (zero writes to /lib/modules; 2nd pass catches softdeps cleanly).
fs_ok=0
fs_fail=0
for listf in /lib/modules/modules.load /first_stage_ramdisk/lib/modules/modules.load; do
    [ -f "$listf" ] || continue
    moddir="$(dirname "$listf")"
    depf="${moddir}/modules.dep"
    if [ -f "$depf" ]; then
        ordered="$(awk -F: '
            NR==FNR {
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", $1);
                deps[$1] = $2;
                n = split($1, a, "/");
                bybase[a[n]] = $1;
                next;
            }
            function dfs(k,   arr, cnt, i) {
                if (k == "" || (k in seen)) return;
                seen[k] = 1;
                cnt = split(deps[k], arr, /[[:space:]]+/);
                for (i = 1; i <= cnt; i++) {
                    if (arr[i] != "") dfs(arr[i]);
                }
                print k;
            }
            !/^[[:space:]]*(#|$)/ {
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0);
                n = split($0, a, "/");
                bn = a[n];
                k = ($0 in deps) ? $0 : ((bn in bybase) ? bybase[bn] : $0);
                dfs(k);
            }
        ' "$depf" "$listf" 2>/dev/null)"
    else
        ordered="$(grep -vE '^[[:space:]]*(#|$)' "$listf" 2>/dev/null)"
    fi
    retry=""
    for rel in $ordered; do
        bn="$(basename "$rel" .ko)"
        ko="${moddir}/${bn}.ko"
        [ -f "$ko" ] || continue
        mp="$(cmdline_mod_params "$bn")"
        # shellcheck disable=SC2086
        if insmod "$ko" $mp 2>/dev/null; then
            fs_ok=$((fs_ok + 1))
        else
            retry="${retry} ${bn}"
        fi
    done
    for pass in 1 2; do
        next_retry=""
        progressed=0
        for bn in $retry; do
            ko="${moddir}/${bn}.ko"
            [ -f "$ko" ] || continue
            mp="$(cmdline_mod_params "$bn")"
            # shellcheck disable=SC2086
            if insmod "$ko" $mp 2>/dev/null; then
                fs_ok=$((fs_ok + 1))
                progressed=1
            else
                next_retry="${next_retry} ${bn}"
            fi
        done
        retry="$next_retry"
        [ "$progressed" = "0" ] && break
    done
    for bn in $retry; do
        fs_fail=$((fs_fail + 1))
    done
    break
done"""
    else:
        first_stage_block = r"""# 1. Load vendor_boot first-stage modules read-only (never mutate /lib/modules)
fs_ok=0
fs_fail=0
for listf in /lib/modules/modules.load /first_stage_ramdisk/lib/modules/modules.load; do
    [ -f "$listf" ] || continue
    moddir="$(dirname "$listf")"
    while IFS= read -r line; do
        case "$line" in ""|\#*) continue ;; esac
        bn="$(basename "$line" .ko)"
        ko="${moddir}/${bn}.ko"
        if [ -f "$ko" ]; then
            mp="$(cmdline_mod_params "$bn")"
            # shellcheck disable=SC2086
            if insmod "$ko" $mp 2>/dev/null; then
                fs_ok=$((fs_ok + 1))
            else
                fs_fail=$((fs_fail + 1))
            fi
        fi
    done < "$listf"
    break
done"""

    script = f"""#!/bin/sh
# HarmonyBoot Step 4 minimal DRM display probe wrapper (RAM-only, fail-open to Android /init).
# Zero USB gadget, zero evdev/keys, zero watchdog, zero HarmonyOS, zero UFS writes.
PATH=/bin:/sbin
export PATH

mkdir -p /proc /sys /dev /tmp/.hb4/vdlkm /tmp/.hb4/odm 2>/dev/null || true
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

pmsg() {{
    echo "<5>hb_step4 $*" > /dev/kmsg 2>/dev/null || true
}}

up_s() {{
    cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0
}}

pmsg "stage=start up=$(up_s) fb0=$(test -e /dev/fb0 && echo 1 || echo 0)"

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

{first_stage_block}
if [ -w /sys/module/qcom_dload_mode/parameters/download_mode ]; then
    echo 0 > /sys/module/qcom_dload_mode/parameters/download_mode 2>/dev/null || true
fi
pmsg "stage=first_stage up=$(up_s) ok=${{fs_ok}} fail=${{fs_fail}}"

# 2. Locate super block device (bounded <= 8s)
find_super() {{
    for cand in /dev/block/bootdevice/by-name/super /dev/block/by-name/super; do
        [ -b "$cand" ] && echo "$cand" && return 0
    done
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

probe_rc=99
vdlkm_mounted=0
odm_mounted=0
orig_fw_path=""
fw_path_changed=0

if [ -n "$super_dev" ] && [ -x /bin/hoa_dynparts ]; then
    /bin/hoa_dynparts "$super_dev" --slot _b --only vendor_dlkm,odm >/dev/null 2>&1
    dp_rc=$?
    pmsg "stage=dynparts up=$(up_s) rc=${{dp_rc}}"
    if [ -b /dev/mapper/vendor_dlkm_b ]; then
        if mount -t erofs -o ro /dev/mapper/vendor_dlkm_b /tmp/.hb4/vdlkm 2>/dev/null || \
           mount -o ro /dev/mapper/vendor_dlkm_b /tmp/.hb4/vdlkm 2>/dev/null; then
            vdlkm_mounted=1
        fi
    fi
    if [ -b /dev/mapper/odm_b ]; then
        if mount -t erofs -o ro /dev/mapper/odm_b /tmp/.hb4/odm 2>/dev/null || \
           mount -o ro /dev/mapper/odm_b /tmp/.hb4/odm 2>/dev/null; then
            odm_mounted=1
        fi
    fi
    pmsg "stage=mounts up=$(up_s) vdlkm=${{vdlkm_mounted}} odm=${{odm_mounted}}"

    if [ "$odm_mounted" = "1" ] && [ -d /tmp/.hb4/odm/firmware ] && \
       [ -w /sys/module/firmware_class/parameters/path ]; then
        orig_fw_path="$(cat /sys/module/firmware_class/parameters/path 2>/dev/null || true)"
        printf '%s' "/tmp/.hb4/odm/firmware" > /sys/module/firmware_class/parameters/path 2>/dev/null && fw_path_changed=1 || true
    fi

    if [ "$vdlkm_mounted" = "1" ]; then
        drm_ok_mods=0
        drm_fail_mods=0
        for m in {MSM_DRM_VDLKM_MODS}; do
            ko="/tmp/.hb4/vdlkm/lib/modules/${{m}}.ko"
            if [ -f "$ko" ]; then
                mp="$(cmdline_mod_params "$m")"
                # shellcheck disable=SC2086
                if insmod "$ko" $mp 2>/dev/null; then
                    drm_ok_mods=$((drm_ok_mods + 1))
                else
                    drm_fail_mods=$((drm_fail_mods + 1))
                fi
            fi
        done
        pmsg "stage=drm_mods up=$(up_s) ok=${{drm_ok_mods}} fail=${{drm_fail_mods}}"

        # Wait up to 4s for /dev/dri/card0 (with sysfs mknod fallback)
        gi=0
        while [ "$gi" -lt 20 ]; do
            if [ ! -c /dev/dri/card0 ] && [ -r /sys/class/drm/card0/dev ]; then
                mm="$(cat /sys/class/drm/card0/dev 2>/dev/null || true)"
                maj="${{mm%%:*}}"
                min="${{mm#*:}}"
                if [ -n "$maj" ] && [ -n "$min" ]; then
                    mkdir -p /dev/dri 2>/dev/null || true
                    mknod /dev/dri/card0 c "$maj" "$min" 2>/dev/null || true
                fi
            fi
            [ -c /dev/dri/card0 ] && break
            usleep 200000 2>/dev/null || sleep 1
            gi=$((gi + 1))
        done
        pmsg "stage=card0_wait up=$(up_s) card0=$(test -c /dev/dri/card0 && echo 1 || echo 0) fb0=$(test -e /dev/fb0 && echo 1 || echo 0) tries=${{gi}}"

        if [ -x /bin/hb_step4_drm_probe ]; then
            /bin/hb_step4_drm_probe --kmsg --hold-ms 2500 >/dev/null 2>&1
            probe_rc=$?
        fi
        pmsg "stage=probe_done up=$(up_s) rc=${{probe_rc}}"
    fi
fi

# 3. Strict reverse-order teardown before Android /init handoff
if [ "$fw_path_changed" = "1" ] && [ -w /sys/module/firmware_class/parameters/path ]; then
    printf '%s' "$orig_fw_path" > /sys/module/firmware_class/parameters/path 2>/dev/null || true
fi

um_odm=0
um_vdl=0
if [ "$odm_mounted" = "1" ]; then
    umount /tmp/.hb4/odm 2>/dev/null || umount -l /tmp/.hb4/odm 2>/dev/null
    um_odm=$?
fi
if [ "$vdlkm_mounted" = "1" ]; then
    umount /tmp/.hb4/vdlkm 2>/dev/null || umount -l /tmp/.hb4/vdlkm 2>/dev/null
    um_vdl=$?
fi

dm_rc=0
if [ -x /bin/hb_dm_remove ]; then
    /bin/hb_dm_remove odm_b vendor_dlkm_b >/dev/null 2>&1
    dm_rc=$?
fi
rm -rf /tmp/.hb4 /dev/mapper/odm_b /dev/mapper/vendor_dlkm_b /dev/mapper/control 2>/dev/null || true
rmdir /dev/mapper 2>/dev/null || true
rmdir /tmp 2>/dev/null || true

pmsg "stage=handoff_android up=$(up_s) probe_rc=${{probe_rc}} um_odm=${{um_odm}} um_vdl=${{um_vdl}} dm_rc=${{dm_rc}}"

umount /dev 2>/dev/null || umount -l /dev 2>/dev/null || true
umount /sys 2>/dev/null || umount -l /sys 2>/dev/null || true
umount /proc 2>/dev/null || umount -l /proc 2>/dev/null || true

exec /init
"""
    subprocess.run(['sh', '-n'], input=script.encode(), check=True)
    return script.encode()


def compile_step4_binaries():
    subprocess.run(['make', '-C', str(HB_DIR), 'step4', 'step4-arm64'], check=True)


def make_initramfs(image, rev='r0'):
    start, end, raw, entries = b40.archive(image)
    probe_bin = (HB_BIN_DIR / 'hb_step4_drm_probe.arm64').read_bytes()
    dm_rm_bin = (HB_BIN_DIR / 'hb_dm_remove.arm64').read_bytes()
    sel_bin = (HB_BIN_DIR / 'hb_step4_select.arm64').read_bytes()
    for name, blob in (('hb_step4_drm_probe.arm64', probe_bin),
                       ('hb_dm_remove.arm64', dm_rm_bin),
                       ('hb_step4_select.arm64', sel_bin)):
        b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[18] == 183, f'not aarch64 elf: {name}')
        b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/system/bin/linker64', b'libdrm.so')),
                  f'unsafe binary content: {name}')
    for forbidden in (b'usb_gadget', b'ttyGS', b'hb-proto/1', b'/dev/input', b'HARMONYOS NEXT', b'watchdog'):
        b40.check(forbidden not in probe_bin, f'forbidden symbol in step4 probe: {forbidden}')

    edits = {
        'sbin/hb_step4_select': sel_bin,
        'sbin/hb_step4_run': step4_run_script(rev),
        'bin/hb_step4_drm_probe': probe_bin,
        'bin/hb_dm_remove': dm_rm_bin,
    }
    # Strip HarmonyOS/USB-debug/watchdog/touch components so Step 4 is strictly minimal.
    strip_names = {
        'init', 'sbin/hoa_init', 'sbin/hoa_init_hmos6',
        'bin/hoa_debugd', 'bin/hoa_watchdog', 'bin/hoa_touch_bridge',
    }
    keep = [e for e in entries[:-1] if e['name'] not in strip_names]
    out = b''.join(raw[e['start']:e['end']] for e in keep)
    for i, (name, blob) in enumerate(edits.items()):
        out += b40.member(name, blob, 0x450000 + i, 0o755)
    out += raw[entries[-1]['start']:entries[-1]['end']]
    out += bytes(-len(out) % 512)
    items = b40.parse_cpio(out)
    item_map = {e['name']: e['data'] for e in items}
    b40.check(all(n not in item_map for n in strip_names), 'stripped entry still present')
    b40.check(all(item_map.get(k) == v for k, v in edits.items()), 'cpio edit mismatch')
    b40.check('bin/hoa_dynparts' in item_map and 'bin/busybox' in item_map, 'missing base helpers')
    return start, end, out, edits, len(items)


def build(rev='r0'):
    out_dir, private, names = layout(rev)
    private.mkdir(mode=0o700, exist_ok=True, parents=True)
    out_dir.mkdir(mode=0o700, exist_ok=True, parents=True)
    b40.check(not private.is_symlink() and private.stat().st_mode & 0o077 == 0, 'unsafe destination')
    outputs = [private / name for name in names.values()]
    outputs.extend(out_dir / name for name in ('hb_step4_run.sh', 'build_report.json'))
    b40.check(all(not p.exists() and not p.is_symlink() for p in outputs), 'refusing to overwrite existing step4 build')

    compile_step4_binaries()
    image = b40.read_source()
    start, end, payload, edits, _ = make_initramfs(image, rev)
    z = subprocess.run(['zstd', '-19', '--no-check', '--zstd=wlog=23', '-c'],
                       input=payload, capture_output=True, check=True).stdout
    b40.check(0 < len(z) <= b40.SLOT, f'zstd too large: {len(z)}')
    body = image[1580:start] + z.ljust(b40.SLOT, b'\0') + struct.pack('<Q', len(z)) + image[end + 8:]
    for k, cmd in ARGS.items():
        b40.check(len(cmd) < 200 and 'enforcing=' not in cmd and 'selinux=' not in cmd, 'cmdline')
        b40.save(private / names[k], image[:44] + cmd.encode().ljust(1536, b'\0') + body)
    b40.save(out_dir / 'hb_step4_run.sh', edits['sbin/hb_step4_run'])


def verify(rev='r0'):
    out_dir, private, names = layout(rev)
    image = b40.read_source()
    start, end, payload, edits, cpio_count = make_initramfs(image, rev)
    b40.check((out_dir / 'hb_step4_run.sh').read_bytes() == edits['sbin/hb_step4_run'], 'script mismatch')
    report = {
        'source': b40.V38,
        'scope': 'OFFLINE_ONLY_STEP4_MINIMAL_DRM',
        'cpio_entries': cpio_count,
        'images': {},
        'entries': {k: b40.digest(v) for k, v in edits.items()},
    }
    previous = None
    for k, cmd in ARGS.items():
        path = private / names[k]
        b40.check(not path.is_symlink() and path.is_file() and path.stat().st_mode & 0o777 == 0o600, 'not private')
        blob = path.read_bytes()
        b40.check(blob[:44] == image[:44] and blob[44:1580] == cmd.encode().ljust(1536, b'\0') and
                  blob[1580:start] == image[1580:start] and blob[end + 8:] == image[end + 8:],
                  'outside approved layout')
        b40.check(b40.archive(blob)[2] == payload, 'unexpected initramfs')
        b40.check(previous is None or previous[1580:] == blob[1580:], 'kernel mismatch')
        previous = blob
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
                      'enforcing=' not in cmd and 'selinux=' not in cmd, 'header')
        report['images'][k] = {
            'name': path.name,
            'sha256': b40.digest(blob),
            'command': cmd,
            'inspection_exit': 0,
            'dry_run_exit': 0,
        }
    report['kernel_sha256'] = b40.digest(previous[4096:4096 + 39881216])
    raw_sha = b40.digest(previous[4096:start] + previous[end + 8:4096 + 39881216])
    b40.check(raw_sha == RAW_KERNEL_SHA_EXPECTED, f'raw kernel changed: {raw_sha}')
    report['raw_kernel_without_initramfs_sha256'] = raw_sha
    report['zstd_size'] = struct.unpack_from('<Q', previous, end)[0]
    return report


if __name__ == '__main__':
    allowed = ('--build', '--verify', '--build-r1', '--verify-r1')
    b40.check(len(sys.argv) == 2 and sys.argv[1] in allowed, 'specify --build|--verify|--build-r1|--verify-r1')
    arg = sys.argv[1]
    rev = 'r1' if arg.endswith('-r1') else 'r0'
    record = layout(rev)[0] / 'build_report.json'
    if arg.startswith('--build'):
        build(rev)
        rep = verify(rev)
        b40.save(record, (json.dumps(rep, indent=2) + '\n').encode())
    else:
        rep = verify(rev)
        b40.check(json.loads(record.read_text()) == rep, 'report mismatch')
    print(json.dumps(rep, indent=2))
