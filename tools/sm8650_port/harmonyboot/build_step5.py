"""Offline, standalone RAM-only builder for HarmonyBoot Step 5 (Physical Keys + Dual-OS Handoff).

Strictly independent from build_v40.py / build_v41.py / build_step4.py:
  - Never modifies any v39 / v40 / v41r1..r16 or Step 4 sealed artifacts or private images.
  - Reuses the exact verified v41r16 HarmonyOS Enforcing 215s full-HW runtime (`sbin/hoa_init`
    + `ram_data` + `ram_xattr` + `stage_con` + `exec_con` + `prop_peek` + `hoa_v41r3_sm8650.cil`
    + `hoa_boot_events_v41r12.ko`) alongside HarmonyBoot (`bin/harmonyboot`, `bin/hb_dm_remove`,
    `sbin/hb_step5_select`, `sbin/hb_step5_run`).
  - Menu stage runs with `--no-usb` (ZERO USB Gadget/ACM in menu stage; Step 6 is USB).
  - Exact same pinned raw 6.1.157 kernel bytes (`17f60ee4...`), zero `enforcing=0` / `selinux=0`.

Usage:
  python3 -B tools/sm8650_port/harmonyboot/build_step5.py --build
  python3 -B tools/sm8650_port/harmonyboot/build_step5.py --verify
"""
from pathlib import Path
import json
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

ROOT = b40.ROOT
OUT_DIR = ROOT / 'artifacts/harmonyboot/step5'
R1_OUT_DIR = OUT_DIR / 'r1'
HB_BIN_DIR = ROOT / 'artifacts/harmonyboot'
PRIVATE = b40.STORE / 'selector-hb-step5'
R1_PRIVATE = b40.STORE / 'selector-hb-step5-r1'

BASE_CMD = 'rdinit=/sbin/hb_step5_select panic=5 log_buf_len=4M qcom_dload_mode.download_mode=0'
HMOS_HW_ARGS = ' ohos.boot.hardware=waffle default_boot_device=soc/1d84000.ufshc'
ARGS = {
    'android': BASE_CMD,
    'menu': BASE_CMD + ' hoa.next=hb-step5',
    'oneshot_hmos': BASE_CMD + ' hoa.next=hb-step5 hoa.oneshot=harmony',
}
R1_ARGS = {
    'android': BASE_CMD,
    'menu': BASE_CMD + ' hoa.next=hb-step5' + HMOS_HW_ARGS,
    'oneshot_hmos': BASE_CMD + ' hoa.next=hb-step5 hoa.oneshot=harmony' + HMOS_HW_ARGS,
}
NAMES = {
    'android': 'boot_hb_step5_android.img',
    'menu': 'boot_hb_step5_menu.img',
    'oneshot_hmos': 'boot_hb_step5_oneshot_hmos.img',
}
R1_NAMES = {
    'android': 'boot_hb_step5r1_android.img',
    'menu': 'boot_hb_step5r1_menu.img',
    'oneshot_hmos': 'boot_hb_step5r1_oneshot_hmos.img',
}
RAW_KERNEL_SHA_EXPECTED = b4.RAW_KERNEL_SHA_EXPECTED


def layout(rev='r0'):
    if rev == 'r0':
        return OUT_DIR, PRIVATE, NAMES, ARGS
    if rev == 'r1':
        return R1_OUT_DIR, R1_PRIVATE, R1_NAMES, R1_ARGS
    raise ValueError(f'unknown step5 rev: {rev!r}')

# Exact 38-module msm_drm closure + 3 physical key modules (reboot-mode, qcom-pon, pm8941-pwrkey).
# Strictly NO USB gadget / ConfigFS / ACM in menu stage.
STEP5_VDLKM_MODS = b4.MSM_DRM_VDLKM_MODS + ' reboot-mode qcom-pon pm8941-pwrkey'


def step5_run_script() -> bytes:
    script = f"""#!/bin/sh
# HarmonyBoot Step 5 live dual-OS menu runner (DRM KMS + Physical Keys, --no-usb, RAM-only).
# Unconditionally cleans all temporary mounts/DM mappings before handing off to either
# Android 16 (/init) or HarmonyOS NEXT v41r16 (/sbin/hoa_init), both SELinux Enforcing.
PATH=/bin:/sbin
export PATH

mkdir -p /proc /sys /dev /tmp/.hb5/vdlkm /tmp/.hb5/odm 2>/dev/null || true
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

pmsg() {{
    echo "<5>hb_step5 $*" > /dev/kmsg 2>/dev/null || true
}}

up_s() {{
    cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0
}}

pmsg "stage=start up=$(up_s) oneshot=${{HB_ONESHOT:-none}} fb0=$(test -e /dev/fb0 && echo 1 || echo 0)"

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

# 1. Load vendor_boot first-stage modules read-only in topological modules.dep order
fs_ok=0
fs_fail=0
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
                for (i = 1; i <= cnt; i++) {{
                    if (arr[i] != "") dfs(arr[i]);
                }}
                print k;
            }}
            !/^[[:space:]]*(#|$)/ {{
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0);
                n = split($0, a, "/");
                bn = a[n];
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
        ko="${{moddir}}/${{bn}}.ko"
        [ -f "$ko" ] || continue
        mp="$(cmdline_mod_params "$bn")"
        # shellcheck disable=SC2086
        if insmod "$ko" $mp 2>/dev/null; then
            fs_ok=$((fs_ok + 1))
        else
            retry="${{retry}} ${{bn}}"
        fi
    done
    for pass in 1 2; do
        next_retry=""
        progressed=0
        for bn in $retry; do
            ko="${{moddir}}/${{bn}}.ko"
            [ -f "$ko" ] || continue
            mp="$(cmdline_mod_params "$bn")"
            # shellcheck disable=SC2086
            if insmod "$ko" $mp 2>/dev/null; then
                fs_ok=$((fs_ok + 1))
                progressed=1
            else
                next_retry="${{next_retry}} ${{bn}}"
            fi
        done
        retry="$next_retry"
        [ "$progressed" = "0" ] && break
    done
    for bn in $retry; do
        fs_fail=$((fs_fail + 1))
    done
    break
done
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

menu_rc=99
target="android"
vdlkm_mounted=0
odm_mounted=0
orig_fw_path=""
fw_path_changed=0

if [ -n "$super_dev" ] && [ -x /bin/hoa_dynparts ]; then
    /bin/hoa_dynparts "$super_dev" --slot _b --only vendor_dlkm,odm >/dev/null 2>&1
    dp_rc=$?
    pmsg "stage=dynparts up=$(up_s) rc=${{dp_rc}}"
    if [ -b /dev/mapper/vendor_dlkm_b ]; then
        if mount -t erofs -o ro /dev/mapper/vendor_dlkm_b /tmp/.hb5/vdlkm 2>/dev/null || \
           mount -o ro /dev/mapper/vendor_dlkm_b /tmp/.hb5/vdlkm 2>/dev/null; then
            vdlkm_mounted=1
        fi
    fi
    if [ -b /dev/mapper/odm_b ]; then
        if mount -t erofs -o ro /dev/mapper/odm_b /tmp/.hb5/odm 2>/dev/null || \
           mount -o ro /dev/mapper/odm_b /tmp/.hb5/odm 2>/dev/null; then
            odm_mounted=1
        fi
    fi
    pmsg "stage=mounts up=$(up_s) vdlkm=${{vdlkm_mounted}} odm=${{odm_mounted}}"

    if [ "$odm_mounted" = "1" ] && [ -d /tmp/.hb5/odm/firmware ] && \
       [ -w /sys/module/firmware_class/parameters/path ]; then
        orig_fw_path="$(cat /sys/module/firmware_class/parameters/path 2>/dev/null || true)"
        printf '%s' "/tmp/.hb5/odm/firmware" > /sys/module/firmware_class/parameters/path 2>/dev/null && fw_path_changed=1 || true
    fi

    if [ "$vdlkm_mounted" = "1" ]; then
        mod_ok=0
        mod_fail=0
        for m in {STEP5_VDLKM_MODS}; do
            ko="/tmp/.hb5/vdlkm/lib/modules/${{m}}.ko"
            if [ -f "$ko" ]; then
                mp="$(cmdline_mod_params "$m")"
                # shellcheck disable=SC2086
                if insmod "$ko" $mp 2>/dev/null; then
                    mod_ok=$((mod_ok + 1))
                else
                    mod_fail=$((mod_fail + 1))
                fi
            fi
        done
        pmsg "stage=mods up=$(up_s) ok=${{mod_ok}} fail=${{mod_fail}}"

        # Ensure /dev/dri/card0 and /dev/input/event* nodes are ready (with sysfs mknod fallback)
        gi=0
        while [ "$gi" -lt 20 ]; do
            if [ ! -c /dev/dri/card0 ] && [ -r /sys/class/drm/card0/dev ]; then
                mm="$(cat /sys/class/drm/card0/dev 2>/dev/null || true)"
                maj="${{mm%%:*}}"; min="${{mm#*:}}"
                if [ -n "$maj" ] && [ -n "$min" ]; then
                    mkdir -p /dev/dri 2>/dev/null || true
                    mknod /dev/dri/card0 c "$maj" "$min" 2>/dev/null || true
                fi
            fi
            ev_cnt=0
            for ed in /sys/class/input/event*; do
                [ -r "$ed/dev" ] || continue
                en="$(basename "$ed")"
                if [ ! -c "/dev/input/$en" ]; then
                    mm="$(cat "$ed/dev" 2>/dev/null || true)"
                    maj="${{mm%%:*}}"; min="${{mm#*:}}"
                    if [ -n "$maj" ] && [ -n "$min" ]; then
                        mkdir -p /dev/input 2>/dev/null || true
                        mknod "/dev/input/$en" c "$maj" "$min" 2>/dev/null || true
                    fi
                fi
                [ -c "/dev/input/$en" ] && ev_cnt=$((ev_cnt + 1))
            done
            [ -c /dev/dri/card0 ] && [ "$ev_cnt" -ge 3 ] && break
            usleep 150000 2>/dev/null || sleep 1
            gi=$((gi + 1))
        done
        pmsg "stage=hw_ready up=$(up_s) card0=$(test -c /dev/dri/card0 && echo 1 || echo 0) ev_cnt=${{ev_cnt}} tries=${{gi}}"

        if [ -x /bin/harmonyboot ]; then
            if [ "$HB_ONESHOT" = "harmony" ] || [ "$HB_ONESHOT" = "android" ]; then
                /bin/harmonyboot --live --no-usb --kmsg --countdown-ms 2500 \
                    --oneshot "$HB_ONESHOT" --target-out /tmp/.hb5/target >/dev/null 2>&1
                menu_rc=$?
            else
                /bin/harmonyboot --live --no-usb --kmsg --countdown-ms 5000 \
                    --target-out /tmp/.hb5/target >/dev/null 2>&1
                menu_rc=$?
            fi
            if [ -r /tmp/.hb5/target ]; then
                sel="$(cat /tmp/.hb5/target 2>/dev/null | tr -d ' \\r\\n')"
                if [ "$sel" = "harmony" ] || [ "$sel" = "android" ]; then
                    target="$sel"
                fi
            fi
        fi
        pmsg "stage=menu_done up=$(up_s) rc=${{menu_rc}} target=${{target}}"
    fi
fi

# 3. Strict reverse-order teardown before target OS handoff
if [ "$fw_path_changed" = "1" ] && [ -w /sys/module/firmware_class/parameters/path ]; then
    printf '%s' "$orig_fw_path" > /sys/module/firmware_class/parameters/path 2>/dev/null || true
fi

um_odm=0
um_vdl=0
if [ "$odm_mounted" = "1" ]; then
    umount /tmp/.hb5/odm 2>/dev/null || umount -l /tmp/.hb5/odm 2>/dev/null
    um_odm=$?
fi
if [ "$vdlkm_mounted" = "1" ]; then
    umount /tmp/.hb5/vdlkm 2>/dev/null || umount -l /tmp/.hb5/vdlkm 2>/dev/null
    um_vdl=$?
fi

dm_rc=0
if [ -x /bin/hb_dm_remove ]; then
    /bin/hb_dm_remove odm_b vendor_dlkm_b >/dev/null 2>&1
    dm_rc=$?
fi
rm -rf /tmp/.hb5 /dev/mapper/odm_b /dev/mapper/vendor_dlkm_b /dev/mapper/control 2>/dev/null || true
rmdir /dev/mapper 2>/dev/null || true
rmdir /tmp 2>/dev/null || true

pmsg "stage=handoff up=$(up_s) target=${{target}} menu_rc=${{menu_rc}} um_odm=${{um_odm}} um_vdl=${{um_vdl}} dm_rc=${{dm_rc}}"

umount /dev 2>/dev/null || umount -l /dev 2>/dev/null || true
umount /sys 2>/dev/null || umount -l /sys 2>/dev/null || true
umount /proc 2>/dev/null || umount -l /proc 2>/dev/null || true

if [ "$target" = "harmony" ] && [ -x /sbin/hoa_init ]; then
    export HOA_V40=ram-only
    exec /sbin/hoa_init
fi

exec /init
"""
    subprocess.run(['sh', '-n'], input=script.encode(), check=True)
    return script.encode()


def step5_hmos_init_script(rev='r0') -> bytes:
    """r1 uses byte-for-byte identical v41r16 hoa_init; r0 shadowed hardware in .ohos-cmdline."""
    if rev == 'r1':
        return b41.v41_script('r16')
    base = b41.v41_script('r16').decode()
    old = '    echo "ohos.boot.sn=${oh_sn} $(cat /proc/cmdline)" > /root/tmp/.hoa_xattr/.ohos-cmdline'
    new = ('    echo "ohos.boot.sn=${oh_sn} ohos.boot.hardware=waffle '
           'default_boot_device=soc/1d84000.ufshc $(cat /proc/cmdline)" > /root/tmp/.hoa_xattr/.ohos-cmdline')
    b40.check(base.count(old) == 1, 'v41r16 .ohos-cmdline anchor missing')
    patched = base.replace(old, new, 1)
    subprocess.run(['sh', '-n'], input=patched.encode(), check=True)
    return patched.encode()


def compile_step5_binaries():
    subprocess.run(['make', '-C', str(HB_DIR), 'all', 'arm64'], check=True)


def make_initramfs(image, rev='r0'):
    # Reuse the exact verified v41r16 initramfs payload as the HarmonyOS Enforcing base
    start, end, v41_payload, v41_edits = b41.make_initramfs(image, b41.R16_DIR, 'r16')
    base_items = b40.parse_cpio(v41_payload)

    hb_bin = (HB_BIN_DIR / 'harmonyboot.arm64').read_bytes()
    dm_rm_bin = (HB_BIN_DIR / 'hb_dm_remove.arm64').read_bytes()
    sel_bin = (HB_BIN_DIR / 'hb_step5_select.arm64').read_bytes()
    for name, blob in (('harmonyboot.arm64', hb_bin),
                       ('hb_dm_remove.arm64', dm_rm_bin),
                       ('hb_step5_select.arm64', sel_bin)):
        b40.check(blob[:4] == b'\x7fELF' and blob[4] == 2 and blob[18] == 183, f'not aarch64 elf: {name}')
        b40.check(not any(w in blob for w in (b'/Users/', b'/home/', b'/system/bin/linker64', b'libdrm.so')),
                  f'unsafe binary content: {name}')

    step5_edits = {
        'sbin/hb_step5_select': sel_bin,
        'sbin/hb_step5_run': step5_run_script(),
        'bin/harmonyboot': hb_bin,
        'bin/hb_dm_remove': dm_rm_bin,
        'sbin/hoa_init': step5_hmos_init_script(rev),
    }
    replace_names = set(step5_edits) | {'sbin/hoa_select'}
    keep = [e for e in base_items[:-1] if e['name'] not in replace_names]
    out = b''.join(v41_payload[e['start']:e['end']] for e in keep)
    for i, (name, blob) in enumerate(step5_edits.items()):
        out += b40.member(name, blob, 0x460000 + i, 0o755)
    out += v41_payload[base_items[-1]['start']:base_items[-1]['end']]
    out += bytes(-len(out) % 512)
    items = b40.parse_cpio(out)
    item_map = {e['name']: e['data'] for e in items}
    b40.check(all(item_map.get(k) == v for k, v in step5_edits.items()), 'step5 cpio edit mismatch')
    b40.check('hoa_v41r3_sm8650.cil' in item_map and 'hoa_boot_events_v41r12.ko' in item_map,
              'missing v41r16 enforcing runtime components')
    return start, end, out, step5_edits, len(items)


def build(rev='r0'):
    out_dir, private, names, args = layout(rev)
    private.mkdir(mode=0o700, exist_ok=True, parents=True)
    out_dir.mkdir(mode=0o700, exist_ok=True, parents=True)
    b40.check(not private.is_symlink() and private.stat().st_mode & 0o077 == 0, 'unsafe destination')
    outputs = [private / name for name in names.values()]
    outputs.extend(out_dir / name for name in ('hb_step5_run.sh', 'build_report.json'))
    b40.check(all(not p.exists() and not p.is_symlink() for p in outputs), 'refusing to overwrite existing step5 build')

    compile_step5_binaries()
    image = b40.read_source()
    start, end, payload, edits, _ = make_initramfs(image, rev)
    z = subprocess.run(['zstd', '-19', '--no-check', '--zstd=wlog=23', '-c'],
                       input=payload, capture_output=True, check=True).stdout
    b40.check(0 < len(z) <= b40.SLOT, f'zstd too large: {len(z)} > {b40.SLOT}')
    body = image[1580:start] + z.ljust(b40.SLOT, b'\0') + struct.pack('<Q', len(z)) + image[end + 8:]
    for k, cmd in args.items():
        b40.check(len(cmd) < 220 and 'enforcing=' not in cmd and 'selinux=' not in cmd,
                  f'unsafe cmdline: {cmd}')
        b40.save(private / names[k], image[:44] + cmd.encode().ljust(1536, b'\0') + body)
    b40.save(out_dir / 'hb_step5_run.sh', edits['sbin/hb_step5_run'])


def verify(rev='r0'):
    out_dir, private, names, args = layout(rev)
    image = b40.read_source()
    start, end, payload, edits, cpio_count = make_initramfs(image, rev)
    b40.check((out_dir / 'hb_step5_run.sh').read_bytes() == edits['sbin/hb_step5_run'], 'script mismatch')
    report = {
        'source': b40.V38,
        'hmos_runtime_base': 'v41r16',
        'scope': 'OFFLINE_ONLY_STEP5_KEYS_AND_DUAL_OS_MENU',
        'cpio_entries': cpio_count,
        'images': {},
        'entries': {k: b40.digest(v) for k, v in edits.items()},
    }
    previous = None
    for k, cmd in args.items():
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
