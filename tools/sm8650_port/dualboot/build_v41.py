"""Offline, pinned v38 -> v41 shared-kernel Enforcing full-hardware + >210s stability builder.

Builds strictly RAM-only dual-boot candidates outside Git without modifying any v40..v40r26
artifacts or build_v40.py outputs.
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r1
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r1
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r2
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r2
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r3
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r3
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r4
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r4
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r5
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r5
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r6
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r6
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r7
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r7
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r8
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r8
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r9
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r9
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r10
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r10
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r11
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r11
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r12
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r12
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r13
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r13
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r14
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r14
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r15
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r15
  python3 -B tools/sm8650_port/dualboot/build_v41.py --build-r16
  python3 -B tools/sm8650_port/dualboot/build_v41.py --verify-r16
"""
from pathlib import Path
import json
import struct
import subprocess
import sys

SRC = Path(__file__).resolve().parent
sys.path.insert(0, str(SRC))
import build_v40 as b40

ROOT = b40.ROOT
DIR = ROOT / 'artifacts/adr002-v41-enforcing'
STORE = b40.STORE

R1_DIR = DIR / 'r1'
R1_PRIVATE = STORE / 'selector-v41r1'
R1_NAMES = {k: 'boot_hoa_v41r1_' + k + '.img' for k in b40.ARGS}
R1_CIL = SRC / 'v41r1_sm8650.cil'
R2_DIR = DIR / 'r2'
R2_PRIVATE = STORE / 'selector-v41r2'
R2_NAMES = {k: 'boot_hoa_v41r2_' + k + '.img' for k in b40.ARGS}
R2_CIL = SRC / 'v41r2_sm8650.cil'
R3_DIR = DIR / 'r3'
R3_PRIVATE = STORE / 'selector-v41r3'
R3_NAMES = {k: 'boot_hoa_v41r3_' + k + '.img' for k in b40.ARGS}
R3_CIL = SRC / 'v41r3_sm8650.cil'
R4_DIR = DIR / 'r4'
R4_PRIVATE = STORE / 'selector-v41r4'
R4_NAMES = {k: 'boot_hoa_v41r4_' + k + '.img' for k in b40.ARGS}
R5_DIR = DIR / 'r5'
R5_PRIVATE = STORE / 'selector-v41r5'
R5_NAMES = {k: 'boot_hoa_v41r5_' + k + '.img' for k in b40.ARGS}
R6_DIR = DIR / 'r6'
R6_PRIVATE = STORE / 'selector-v41r6'
R6_NAMES = {k: 'boot_hoa_v41r6_' + k + '.img' for k in b40.ARGS}
R7_DIR = DIR / 'r7'
R7_PRIVATE = STORE / 'selector-v41r7'
R7_NAMES = {k: 'boot_hoa_v41r7_' + k + '.img' for k in b40.ARGS}
R8_DIR = DIR / 'r8'
R8_PRIVATE = STORE / 'selector-v41r8'
R8_NAMES = {k: 'boot_hoa_v41r8_' + k + '.img' for k in b40.ARGS}
R9_DIR = DIR / 'r9'
R9_PRIVATE = STORE / 'selector-v41r9'
R9_NAMES = {k: 'boot_hoa_v41r9_' + k + '.img' for k in b40.ARGS}
R10_DIR = DIR / 'r10'
R10_PRIVATE = STORE / 'selector-v41r10'
R10_NAMES = {k: 'boot_hoa_v41r10_' + k + '.img' for k in b40.ARGS}
R11_DIR = DIR / 'r11'
R11_PRIVATE = STORE / 'selector-v41r11'
R11_NAMES = {k: 'boot_hoa_v41r11_' + k + '.img' for k in b40.ARGS}
R12_DIR = DIR / 'r12'
R12_PRIVATE = STORE / 'selector-v41r12'
R12_NAMES = {k: 'boot_hoa_v41r12_' + k + '.img' for k in b40.ARGS}
R13_DIR = DIR / 'r13'
R13_PRIVATE = STORE / 'selector-v41r13'
R13_NAMES = {k: 'boot_hoa_v41r13_' + k + '.img' for k in b40.ARGS}
R14_DIR = DIR / 'r14'
R14_PRIVATE = STORE / 'selector-v41r14'
R14_NAMES = {k: 'boot_hoa_v41r14_' + k + '.img' for k in b40.ARGS}
R15_DIR = DIR / 'r15'
R15_PRIVATE = STORE / 'selector-v41r15'
R15_NAMES = {k: 'boot_hoa_v41r15_' + k + '.img' for k in b40.ARGS}
R16_DIR = DIR / 'r16'
R16_PRIVATE = STORE / 'selector-v41r16'
R16_NAMES = {k: 'boot_hoa_v41r16_' + k + '.img' for k in b40.ARGS}
OBSERVER_V41_KO = R1_PRIVATE / 'hoa_boot_events_v41.ko'
OBSERVER_V41_SHA = '06a21776faa33bd4ace403aa56f2d6859cafa14c2bc0baa77a4ae47500a9ee48'
OBSERVER_V41R8_KO = R8_PRIVATE / 'hoa_boot_events_v41r8.ko'
OBSERVER_V41R8_SHA = '2211cd18b1c2590e2b76004e69501c966e199680e8f50e14652d55319632e7cd'
OBSERVER_V41R9_KO = R9_PRIVATE / 'hoa_boot_events_v41r9.ko'
OBSERVER_V41R9_SHA = '53ddcd0f366da4105e87224c00505bbf6e714f25237171e8c347a59f5a4dcda8'
OBSERVER_V41R11_KO = R11_PRIVATE / 'hoa_boot_events_v41r11.ko'
OBSERVER_V41R11_SHA = '0a0f69d9e59a00346ff588569e1f9401c04ac5b78c1369437df33760f186ce8e'
OBSERVER_V41R12_KO = R12_PRIVATE / 'hoa_boot_events_v41r12.ko'
OBSERVER_V41R12_SHA = '749c368c90de494b30d770bfabe151ea073f122ae4d360036ea0fe00aa086e81'


def norm_rev(rev):
    if rev in ('r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16'):
        return rev
    raise ValueError(f'unknown v41 revision {rev!r}')


def layout(rev):
    r = norm_rev(rev)
    if r == 'r16':
        return R16_DIR, R16_PRIVATE, R16_NAMES
    if r == 'r15':
        return R15_DIR, R15_PRIVATE, R15_NAMES
    if r == 'r14':
        return R14_DIR, R14_PRIVATE, R14_NAMES
    if r == 'r13':
        return R13_DIR, R13_PRIVATE, R13_NAMES
    if r == 'r12':
        return R12_DIR, R12_PRIVATE, R12_NAMES
    if r == 'r11':
        return R11_DIR, R11_PRIVATE, R11_NAMES
    if r == 'r10':
        return R10_DIR, R10_PRIVATE, R10_NAMES
    if r == 'r9':
        return R9_DIR, R9_PRIVATE, R9_NAMES
    if r == 'r8':
        return R8_DIR, R8_PRIVATE, R8_NAMES
    if r == 'r7':
        return R7_DIR, R7_PRIVATE, R7_NAMES
    if r == 'r6':
        return R6_DIR, R6_PRIVATE, R6_NAMES
    if r == 'r5':
        return R5_DIR, R5_PRIVATE, R5_NAMES
    if r == 'r4':
        return R4_DIR, R4_PRIVATE, R4_NAMES
    if r == 'r3':
        return R3_DIR, R3_PRIVATE, R3_NAMES
    if r == 'r2':
        return R2_DIR, R2_PRIVATE, R2_NAMES
    if r == 'r1':
        return R1_DIR, R1_PRIVATE, R1_NAMES
    raise ValueError(f'unknown v41 revision {rev!r}')


def replace_once(text, old, new, label):
    cnt = text.count(old)
    b40.check(cnt == 1, f'expected exactly 1 occurrence of {label}, found {cnt}')
    return text.replace(old, new, 1)


def v41_script(rev='r1'):
    r = norm_rev(rev)
    is_r2 = (r in ('r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16'))
    is_r3 = (r in ('r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16'))
    is_r4 = (r in ('r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16'))
    is_r5 = (r in ('r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16'))
    is_r6 = (r in ('r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16'))
    is_r7 = (r in ('r7', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16'))
    is_r8 = (r in ('r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16'))
    is_r9 = (r in ('r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16'))
    is_r10 = (r == 'r10')
    is_r11 = (r in ('r11', 'r12', 'r13', 'r14', 'r15', 'r16'))
    is_r12 = (r in ('r12', 'r13', 'r14', 'r15', 'r16'))
    is_r13 = (r in ('r13', 'r14', 'r15', 'r16'))
    is_r14 = (r in ('r14', 'r15', 'r16'))
    is_r15 = (r in ('r15', 'r16'))
    is_r16 = (r == 'r16')
    script = b40.lab_script(b40.SHELL.read_bytes(), r26=True).decode()

    # 1. Switch observer module, CIL policy, mismatch label, and ready gate to v41r1..r13
    obs_ko_name = (
        'hoa_boot_events_v41r12.ko' if is_r12 else
        ('hoa_boot_events_v41r11.ko' if is_r11 else
         ('hoa_boot_events_v41r9.ko' if is_r9 else
          ('hoa_boot_events_v41r8.ko' if is_r8 else 'hoa_boot_events_v41.ko')))
    )
    script = replace_once(
        script,
        '[ -f /hoa_boot_events_r21.ko ] && insmod /hoa_boot_events_r21.ko 2>/dev/null || rescue_loop "r21_observer_failed"',
        f'[ -f /{obs_ko_name} ] && insmod /{obs_ko_name} 2>/dev/null || rescue_loop "v41_observer_failed"',
        'observer insmod',
    )
    cil_name = '/hoa_v41r3_sm8650.cil' if is_r3 else ('/hoa_v41r2_sm8650.cil' if is_r2 else '/hoa_v41r1_sm8650.cil')
    script = script.replace('/hoa_v40r21_sm8650.cil', cil_name)
    mismatch_lbl = (
        'v41r16_sm8650_enforcing_full_hw_215s_audio_xattr_zero_copy' if is_r16 else
        ('v41r15_sm8650_enforcing_full_hw_215s_audio_xattr_fix' if is_r15 else
        ('v41r14_sm8650_enforcing_full_hw_215s_audio_peer_diag' if is_r14 else
        ('v41r13_sm8650_enforcing_full_hw_215s_scb_freeze_stack' if is_r13 else
        ('v41r12_sm8650_enforcing_full_hw_215s_lateinit_diag' if is_r12 else
         ('v41r11_sm8650_enforcing_full_hw_215s_kwdt_crit11_hilog' if is_r11 else
          ('v41r10_sm8650_enforcing_full_hw_215s_proc2_sysrq_bind' if is_r10 else
           ('v41r9_sm8650_enforcing_full_hw_215s_restart_kmsg' if is_r9 else
            ('v41r8_sm8650_enforcing_full_hw_215s_reboot_notifier' if is_r8 else
             ('v41r7_sm8650_enforcing_full_hw_215s_s2idle_ro_pstate' if is_r7 else
              ('v41r6_sm8650_enforcing_full_hw_215s_wakelock' if is_r6 else
               ('v41r5_sm8650_enforcing_full_hw_135s_diag' if is_r5 else
                ('v41r4_sm8650_enforcing_full_hw_215s_sysfs_input' if is_r4 else
                 ('v41r3_sm8650_enforcing_full_hw_215s_persist_loop' if is_r3 else
                  ('v41r2_sm8650_enforcing_full_hw_215s_multiprop' if is_r2 else 'v41r1_sm8650_enforcing_full_hw_215s'))))))))))))))
    )
    script = replace_once(
        script,
        'v40r26_sm8650_enforcing_at_secure_egl_only',
        mismatch_lbl,
        'policy mismatch label',
    )
    script = replace_once(
        script,
        'v40r21 stage_con=ok cil=r21_ready',
        'v41r1 stage_con=ok cil=v41r1_ready',
        'stage_con marker',
    )
    script = replace_once(
        script,
        'v40r21 halium_ctx=ok',
        'v41r1 halium_ctx=ok',
        'halium_ctx marker',
    )
    ready_tag = (
        'v41r16_ready' if is_r16 else
        ('v41r15_ready' if is_r15 else
        ('v41r14_ready' if is_r14 else
        ('v41r13_ready' if is_r13 else
        ('v41r12_ready' if is_r12 else
         ('v41r11_ready' if is_r11 else
          ('v41r10_ready' if is_r10 else
           ('v41r9_ready' if is_r9 else
            ('v41r8_ready' if is_r8 else
             ('v41r7_ready' if is_r7 else
              ('v41r6_ready' if is_r6 else
               ('v41r5_ready' if is_r5 else
                ('v41r4_ready' if is_r4 else
                 ('v41r3_ready' if is_r3 else
                  ('v41r2_ready' if is_r2 else 'v41r1_ready'))))))))))))))
    )
    script = replace_once(
        script,
        ': > "${HOA_RUN_DIR}/r26_ready"',
        f': > "${{HOA_RUN_DIR}}/{ready_tag}"',
        'ready gate',
    )
    if is_r3:
        script = replace_once(
            script,
            'mount -t tmpfs -o nosuid,nodev,mode=0755,size=48M tmpfs /root/data/vendor/halium-nv 2>/dev/null || true',
            'mount -t tmpfs -o nosuid,nodev,mode=0755,size=96M tmpfs /root/data/vendor/halium-nv 2>/dev/null || true',
            'halium-nv tmpfs size',
        )
        script = replace_once(
            script,
            '    if [ -x /bin/hoa_touch_bridge ]; then\n'
            '        /bin/hoa_touch_bridge </dev/null >/run/hoa_debug/touch_bridge.log 2>&1 &\n'
            '        pmsg "stage=4e started /bin/hoa_touch_bridge pid=$!"\n'
            '    fi',
            '    if [ -x /bin/hoa_touch_bridge ]; then\n'
            '        (\n'
            '            while [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; do\n'
            '                sleep 1\n'
            '            done\n'
            '            pmsg "stage=4e launching /bin/hoa_touch_bridge via exec_con hoa_androidd"\n'
            '            exec /bin/exec_con u:r:hoa_androidd:s0 /bin/hoa_touch_bridge </dev/null >/run/hoa_debug/touch_bridge.log 2>&1\n'
            '        ) &\n'
            '        pmsg "stage=4e armed /bin/hoa_touch_bridge exec_con supervisor pid=$!"\n'
            '    fi',
            'hoa_touch_bridge exec_con',
        )
    if is_r2:
        script = replace_once(
            script,
            "printf '* u:object_r:default_prop:s0\\n' > /root/tmp/.hoa_xattr/.halium_plat_pc",
            "printf 'vendor.all.modules. u:object_r:default_prop:s0\\nhwservicemanager. u:object_r:default_prop:s0\\napexd. u:object_r:default_prop:s0\\ninit.svc.vold u:object_r:default_prop:s0\\ninit.svc.apexd u:object_r:default_prop:s0\\ninit.svc.vendor.modprobe u:object_r:default_prop:s0\\nsys.boot_completed u:object_r:default_prop:s0\\nro.vendor. u:object_r:halium_prop_ro_vendor:s0\\nro.odm. u:object_r:halium_prop_ro_odm:s0\\nro.product. u:object_r:halium_prop_ro_product:s0\\nro.boot. u:object_r:halium_prop_ro_boot:s0\\nro. u:object_r:halium_prop_ro:s0\\npersist.vendor. u:object_r:halium_prop_persist_vendor:s0\\npersist. u:object_r:halium_prop_persist:s0\\nvendor. u:object_r:halium_prop_vendor:s0\\ninit.svc. u:object_r:halium_prop_init:s0\\ninit.svc_debug_pid. u:object_r:halium_prop_init:s0\\nsys. u:object_r:halium_prop_sys:s0\\ndebug. u:object_r:halium_prop_debug:s0\\nctl. u:object_r:halium_prop_ctl:s0\\n* u:object_r:default_prop:s0\\n' > /root/tmp/.hoa_xattr/.halium_plat_pc",
            'multi-bucket halium plat_property_contexts',
        )

    if is_r15:
        # Remove u:r:kernel rootfs overlayfs on /root/vendor/etc (which left /vendor/etc/audio/*.xml
        # labeled u:object_r:rootfs:s0 under Enforcing and caused ovl_override_creds getattr AVCs),
        # replacing it after ram_xattr mount with a genuine ext4+erofs /vendor/etc mirror where
        # /vendor/etc/audio/*.xml carry real u:object_r:vendor_etc_file:s0 xattrs and all 21 EROFS
        # subdirectories keep their exact original read-only EROFS mounts & SELinux xattrs.
        script = replace_once(
            script,
            'if [ ! -r /root/vendor/etc/audio/audio_policy_config.xml ] && [ -r /hoa_audio/etc/audio/audio_policy_config.xml ]; then\n'
            '    if mount -t overlay overlay -o ro,lowerdir=/hoa_audio/etc:/root/vendor/etc /root/vendor/etc 2>/dev/null; then\n'
            '        pmsg "stage=3 mounted RO audio overlayfs on /root/vendor/etc (direct)"\n'
            '    else\n'
            '        mkdir -p /run/hoa_audio_merge 2>/dev/null || true\n'
            '        if mount -t overlay overlay -o ro,lowerdir=/hoa_audio/etc:/root/vendor/etc /run/hoa_audio_merge 2>/dev/null \\\n'
            '            && mount --bind /run/hoa_audio_merge /root/vendor/etc 2>/dev/null; then\n'
            '            mount -o bind,remount,ro /root/vendor/etc 2>/dev/null || true\n'
            '            pmsg "stage=3 mounted RO audio overlayfs on /root/vendor/etc (bind)"\n'
            '        else\n'
            '            pmsg "stage=3 warn: audio overlayfs mount failed"\n'
            '        fi\n'
            '    fi\n'
            'fi\n'
            'if [ -r /root/vendor/etc/audio/audio_policy_config.xml ] && [ -r /root/vendor/etc/audio/audio_concurrency_config.xml ]; then\n'
            '    pmsg "stage=3 verified /root/vendor/etc/audio XMLs ($(wc -c < /root/vendor/etc/audio/audio_policy_config.xml 2>/dev/null)+$(wc -c < /root/vendor/etc/audio/audio_concurrency_config.xml 2>/dev/null) B)"\n'
            'fi\n',
            '# v41r15: defer /root/vendor/etc/audio staging until ram_xattr ext4 is mounted (zero overlayfs / zero rootfs labels)\n',
            'v41r15 remove Stage 3 rootfs overlayfs on /root/vendor/etc',
        )
        script = replace_once(
            script,
            'bind_xattr_ro() {\n'
            '    mount -o bind "$1" "$2" 2>/dev/null && mount -o bind,remount,ro,nodev "$2" 2>/dev/null\n'
            '}\n',
            'bind_xattr_ro() {\n'
            '    mount -o bind "$1" "$2" 2>/dev/null && mount -o bind,remount,ro,nodev "$2" 2>/dev/null\n'
            '}\n'
            'if [ ! -r /root/vendor/etc/audio/audio_policy_config.xml ] && [ -r /hoa_audio/etc/audio/audio_policy_config.xml ]; then\n'
            '    mkdir -p /root/tmp/.hoa_xattr/v_etc /run/hoa_vnd_etc_orig || rescue_loop "v41r15_vetc_mkdir"\n'
            '    chmod 0755 /root/tmp/.hoa_xattr/v_etc\n'
            '    /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 /root/tmp/.hoa_xattr/v_etc || rescue_loop "v41r15_vetc_con"\n'
            '    for ve in /root/vendor/etc/*; do\n'
            '        [ -e "$ve" ] || [ -L "$ve" ] || continue\n'
            '        vb="${ve#/root/vendor/etc/}"\n'
            '        if [ -L "$ve" ]; then\n'
            '            ln -s "$(readlink "$ve")" "/root/tmp/.hoa_xattr/v_etc/${vb}" || rescue_loop "v41r15_vetc_lnk"\n'
            '        elif [ -d "$ve" ]; then\n'
            '            mkdir "/root/tmp/.hoa_xattr/v_etc/${vb}" || rescue_loop "v41r15_vetc_dir"\n'
            '            chmod 0755 "/root/tmp/.hoa_xattr/v_etc/${vb}"\n'
            '            /bin/stage_con --copycon "$ve" "/root/tmp/.hoa_xattr/v_etc/${vb}" || /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 "/root/tmp/.hoa_xattr/v_etc/${vb}" || rescue_loop "v41r15_vetc_dcon"\n'
            '        elif [ -f "$ve" ]; then\n'
            '            cp -f "$ve" "/root/tmp/.hoa_xattr/v_etc/${vb}" || rescue_loop "v41r15_vetc_cp"\n'
            '            chmod 0644 "/root/tmp/.hoa_xattr/v_etc/${vb}"\n'
            '            /bin/stage_con --copycon "$ve" "/root/tmp/.hoa_xattr/v_etc/${vb}" || /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 "/root/tmp/.hoa_xattr/v_etc/${vb}" || rescue_loop "v41r15_vetc_fcon"\n'
            '        fi\n'
            '    done\n'
            '    mkdir -p /root/tmp/.hoa_xattr/v_etc/audio || rescue_loop "v41r15_aud_dir"\n'
            '    chmod 0755 /root/tmp/.hoa_xattr/v_etc/audio\n'
            '    /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 /root/tmp/.hoa_xattr/v_etc/audio || rescue_loop "v41r15_aud_dcon"\n'
            '    for ax in audio_policy_config.xml audio_concurrency_config.xml; do\n'
            '        cp -f "/hoa_audio/etc/audio/${ax}" "/root/tmp/.hoa_xattr/v_etc/audio/${ax}" || rescue_loop "v41r15_aud_cp"\n'
            '        chmod 0644 "/root/tmp/.hoa_xattr/v_etc/audio/${ax}"\n'
            '        /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 "/root/tmp/.hoa_xattr/v_etc/audio/${ax}" || rescue_loop "v41r15_aud_fcon"\n'
            '    done\n'
            '    mount -o bind /root/vendor/etc /run/hoa_vnd_etc_orig || rescue_loop "v41r15_vetc_orig_bind"\n'
            '    bind_xattr_ro /root/tmp/.hoa_xattr/v_etc /root/vendor/etc || rescue_loop "v41r15_vetc_bind"\n'
            '    for ve in /run/hoa_vnd_etc_orig/*; do\n'
            '        [ -d "$ve" ] && [ ! -L "$ve" ] || continue\n'
            '        vb="${ve#/run/hoa_vnd_etc_orig/}"\n'
            '        mount -o bind "$ve" "/root/vendor/etc/${vb}" || rescue_loop "v41r15_vetc_subbind"\n'
            '        mount -o bind,remount,ro,nodev "/root/vendor/etc/${vb}" 2>/dev/null || true\n'
            '    done\n'
            '    umount -l /run/hoa_vnd_etc_orig 2>/dev/null || true\n'
            '    rmdir /run/hoa_vnd_etc_orig 2>/dev/null || true\n'
            '    [ "$(/bin/ram_xattr --getcon /root/vendor/etc/audio 2>/dev/null)" = "u:object_r:vendor_etc_file:s0" ] || rescue_loop "v41r15_aud_dir_chk"\n'
            '    [ "$(/bin/ram_xattr --getcon /root/vendor/etc/audio/audio_policy_config.xml 2>/dev/null)" = "u:object_r:vendor_etc_file:s0" ] || rescue_loop "v41r15_aud_pol_chk"\n'
            '    [ "$(/bin/ram_xattr --getcon /root/vendor/etc/audio/audio_concurrency_config.xml 2>/dev/null)" = "u:object_r:vendor_etc_file:s0" ] || rescue_loop "v41r15_aud_con_chk"\n'
            '    [ -f /root/vendor/etc/selinux/vendor_common.cil ] || rescue_loop "v41r15_vetc_selinux_chk"\n'
            '    pmsg "stage=3 v41r15 vendor_etc ext4+erofs audio_xml=vendor_etc_file"\n'
            'fi\n',
            'v41r15 ext4+erofs /root/vendor/etc staging with genuine vendor_etc_file xattrs',
        )
    if is_r16:
        # v41r16: Avoid copying 6.06 MiB of >32 KiB regular files (110 Kirin .ini + NOTICE.txt) into the
        # 31.83 MiB ram_xattr ext4 volume (which hit ENOSPC at mask_create in v41r15 after Stage 3b .so copies);
        # use 0-byte placeholders + direct RO EROFS bind mounts for >32 KiB files (0.18 MiB total used).
        script = replace_once(
            script,
            '        elif [ -f "$ve" ]; then\n'
            '            cp -f "$ve" "/root/tmp/.hoa_xattr/v_etc/${vb}" || rescue_loop "v41r15_vetc_cp"\n'
            '            chmod 0644 "/root/tmp/.hoa_xattr/v_etc/${vb}"\n'
            '            /bin/stage_con --copycon "$ve" "/root/tmp/.hoa_xattr/v_etc/${vb}" || /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 "/root/tmp/.hoa_xattr/v_etc/${vb}" || rescue_loop "v41r15_vetc_fcon"\n'
            '        fi\n',
            '        elif [ -f "$ve" ]; then\n'
            '            vsz="$(stat -c \'%s\' "$ve" 2>/dev/null | tr -cd \'0-9\')"\n'
            '            if [ -n "$vsz" ] && [ "$vsz" -le 32768 ]; then\n'
            '                cp -f "$ve" "/root/tmp/.hoa_xattr/v_etc/${vb}" || rescue_loop "v41r15_vetc_cp"\n'
            '            else\n'
            '                : > "/root/tmp/.hoa_xattr/v_etc/${vb}" || rescue_loop "v41r16_vetc_stub"\n'
            '            fi\n'
            '            chmod 0644 "/root/tmp/.hoa_xattr/v_etc/${vb}"\n'
            '            /bin/stage_con --copycon "$ve" "/root/tmp/.hoa_xattr/v_etc/${vb}" || /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 "/root/tmp/.hoa_xattr/v_etc/${vb}" || rescue_loop "v41r15_vetc_fcon"\n'
            '        fi\n',
            'v41r16 0-byte placeholder for >32KiB /vendor/etc files',
        )
        script = replace_once(
            script,
            '    for ve in /run/hoa_vnd_etc_orig/*; do\n'
            '        [ -d "$ve" ] && [ ! -L "$ve" ] || continue\n'
            '        vb="${ve#/run/hoa_vnd_etc_orig/}"\n'
            '        mount -o bind "$ve" "/root/vendor/etc/${vb}" || rescue_loop "v41r15_vetc_subbind"\n'
            '        mount -o bind,remount,ro,nodev "/root/vendor/etc/${vb}" 2>/dev/null || true\n'
            '    done\n',
            '    for ve in /run/hoa_vnd_etc_orig/*; do\n'
            '        [ ! -L "$ve" ] || continue\n'
            '        vb="${ve#/run/hoa_vnd_etc_orig/}"\n'
            '        if [ -d "$ve" ]; then\n'
            '            mount -o bind "$ve" "/root/vendor/etc/${vb}" || rescue_loop "v41r15_vetc_subbind"\n'
            '            mount -o bind,remount,ro,nodev "/root/vendor/etc/${vb}" 2>/dev/null || true\n'
            '        elif [ -f "$ve" ]; then\n'
            '            vsz="$(stat -c \'%s\' "$ve" 2>/dev/null | tr -cd \'0-9\')"\n'
            '            if [ -z "$vsz" ] || [ "$vsz" -gt 32768 ]; then\n'
            '                mount -o bind "$ve" "/root/vendor/etc/${vb}" || rescue_loop "v41r16_vetc_fbind"\n'
            '                mount -o bind,remount,ro,nodev "/root/vendor/etc/${vb}" 2>/dev/null || true\n'
            '            fi\n'
            '        fi\n'
            '    done\n',
            'v41r16 direct RO EROFS bind mount for >32KiB /vendor/etc files',
        )
    if is_r7:
        script = replace_once(
            script,
            '[ -e /root/proc/sysrq-trigger ] && mount --bind /root/dev/null /root/proc/sysrq-trigger 2>/dev/null || true',
            '[ -e /root/proc/sysrq-trigger ] && mount --bind /root/dev/null /root/proc/sysrq-trigger 2>/dev/null || true\n'
            '# Match Stock Android SM8650 init.target.rc:158 (OnePlus 12 uses s2idle, NEVER PSCI S3 deep)\n'
            '[ -w /root/sys/power/mem_sleep ] && echo s2idle > /root/sys/power/mem_sleep 2>/dev/null || true\n'
            '# Guard HarmonyOS /root/sys/power/state with a genuine sysfs_state-labeled read-only ext4\n'
            '# bind mount so power_host ForceSuspend() returns clean EROFS instead of entering broken\n'
            '# SM8650 S3 deep or freezing USB ACM1 (Android branch never runs hoa_init, 100% untouched).\n'
            'if [ -e /root/sys/power/state ]; then\n'
            '    printf \'%s\\n\' "freeze mem disk" > /root/tmp/.hoa_xattr/.hoa-ro-power-state\n'
            '    chmod 0444 /root/tmp/.hoa_xattr/.hoa-ro-power-state\n'
            '    /bin/stage_con --setcon u:object_r:sysfs_state:s0 /root/tmp/.hoa_xattr/.hoa-ro-power-state || rescue_loop "v41r7_pstate_con"\n'
            '    bind_xattr_ro /root/tmp/.hoa_xattr/.hoa-ro-power-state /root/sys/power/state || rescue_loop "v41r7_pstate_bind"\n'
            'fi',
            'v41r7 s2idle and ro /sys/power/state guard',
        )
    # 2. Retag all SVC7 probe/diagnostic messages from v40r21 to v41r1
    script = script.replace('v40r21 ', 'v41r1 ')

    # 3. Extend desktop probe schedule to ~211s and add live hardware & touch telemetry
    script = replace_once(
        script,
        'start_v40r21_desktop_probe()',
        'start_v41r1_desktop_probe()',
        'probe fn def',
    )
    script = replace_once(
        script,
        'start_v40r21_desktop_probe &',
        'start_v41r1_desktop_probe &',
        'probe fn call',
    )
    script = replace_once(
        script,
        'for p_delay in 12 18 20 20 20 15; do',
        'for p_delay in 12 18 20 20 20 25 25 25 25; do',
        'probe delays',
    )
    script = replace_once(
        script,
        'pmsg "v41r1 oparam A${p_acr}_C${p_chr}_R${p_rsr}_W${p_wfr}_L${p_lr}_B${p_bc}"',
        '''pmsg "v41r1 oparam A${p_acr}_C${p_chr}_R${p_rsr}_W${p_wfr}_L${p_lr}_B${p_bc}"
        h_adsp="n"
        if [ -r /sys/class/remoteproc/remoteproc1/state ]; then
            case "$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null)" in
                running*) h_adsp="r" ;;
                offline*) h_adsp="o" ;;
                *) h_adsp="x" ;;
            esac
        fi
        h_bat="$(cat /sys/class/power_supply/battery/capacity 2>/dev/null | tr -cd '0-9')"
        [ -n "$h_bat" ] || h_bat="n"
        h_c0=0; [ -e /proc/asound/card0 ] && h_c0=1
        h_wl=0; [ -d /sys/class/net/wlan0 ] && h_wl=1
        h_v32=0; [ -c /proc/1/root/dev/video32 ] && h_v32=1
        h_ta=0; [ -n "$(pidof vendor-oplus-hardware-touch-V2-service 2>/dev/null)" ] && h_ta=1
        h_tb=0; [ -n "$(pidof hoa_touch_bridge 2>/dev/null)" ] && h_tb=1
        h_pw=0; [ -n "$(pidof power_host 2>/dev/null)" ] && h_pw=1
''' + ('''        h_ws=0; grep -q '^waffle-touchscreen$' /sys/class/input/input*/name 2>/dev/null && h_ws=1
        h_tn=0; grep -q '^touchpanel$' /sys/class/input/input*/name 2>/dev/null && h_tn=1''' if is_r4 else '''        h_ws=0; grep -q 'waffle-touchscreen' /proc/bus/input/devices 2>/dev/null && h_ws=1
        h_tn=0; grep -q 'Name="touchpanel"' /proc/bus/input/devices 2>/dev/null && h_tn=1''') + '''
        pmsg "v41r1 hw A${h_adsp}_B${h_bat}_C${h_c0}_W${h_wl}_V${h_v32}_T${p_tp}_H${h_ta}_R${h_tb}_S${h_ws}_N${h_tn}_P${h_pw}"
''' + ('''        if [ "${p_tp_diag:-0}" -lt 2 ] && { [ "$p_tp" = "0" ] || [ "$h_ws" = "0" ]; }; then
            p_tp_diag=$(( ${p_tp_diag:-0} + 1 ))
            p_hbp=0; [ -c /proc/1/root/dev/tcm_hbp0 ] && p_hbp=1
            p_tbc="$(tail -n 1 /run/hoa_debug/touch_bridge.log 2>/dev/null | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"
            pmsg "v41r1 hdag tp_hbp_${p_hbp}_ta_${h_ta}_tb_${h_tb}_l_${p_tbc:-empty}"
            for hpf in /proc/[0-9]*/cmdline; do
                hcl="$(tr '\\0' ' ' < "$hpf" 2>/dev/null)"
                case "$hcl" in
                    *touch*|*hbp*|*tcm*)
                        hslug="$(printf '%s' "$hcl" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-46)"
                        pmsg "v41r1 hdag tpp_${hslug}"
                        ;;
                esac
            done
''' + ('''            p_inames="$(cat /sys/class/input/input*/name 2>/dev/null | tr '\\n' ',' | tr -cs 'A-Za-z0-9_.,-' '_' | cut -c1-48)"''' if is_r4 else '''            p_inames="$(sed -n 's/^N: Name="\\(.*\\)"/\\1/p' /proc/bus/input/devices 2>/dev/null | tr '\\n' ',' | tr -cs 'A-Za-z0-9_.,-' '_' | cut -c1-48)"''') + '''
            pmsg "v41r1 hdag inp_${p_inames:-none}"
        fi''' if is_r3 else '''        if [ "${p_tp_diag:-0}" -lt 2 ] && [ "$p_tp" = "0" ]; then
            p_tp_diag=$(( ${p_tp_diag:-0} + 1 ))
            p_hbp=0; [ -c /proc/1/root/dev/tcm_hbp0 ] && p_hbp=1
            p_tbc="$(tail -n 1 /run/hoa_debug/touch_bridge.log 2>/dev/null | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"
            pmsg "v41r1 hdag tp_hbp_${p_hbp}_ta_${h_ta}_tb_${h_tb}_l_${p_tbc:-empty}"
            for hpf in /proc/[0-9]*/cmdline; do
                hcl="$(tr '\\0' ' ' < "$hpf" 2>/dev/null)"
                case "$hcl" in
                    *touch*|*hbp*|*tcm*)
                        hslug="$(printf '%s' "$hcl" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-46)"
                        pmsg "v41r1 hdag tpp_${hslug}"
                        ;;
                esac
            done
        fi'''),
        'hw telemetry hook',
    )

    # 4. Upgrade watch_v40r26_sd -> watch_v41r1_sd (extends to ~200s + captures battery/power/reboot/touch hilog)
    old_watch = '''watch_v40r26_sd() {
    while [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; do
        sleep 1
    done
    sleep 2
    for xspec in \\
        "sfc:/proc/1/root/system/etc/selinux/targeted/contexts/file_contexts" \\
        "spc:/proc/1/root/system/etc/selinux/targeted/contexts/parameter_contexts" \\
        "ssb:/proc/1/root/system/etc/sandbox/system-sandbox.json" \\
        "huk:/proc/1/root/vendor/lib64/passthrough/libhuks_ca_hdi.z.so" \\
        "egl:/proc/1/root/chip_prod/lib64/hybris/libEGL.z.so" \\
        "hl:/proc/1/root/data/log/hilog"; do
        xk="${xspec%%:*}"
        xp="${xspec#*:}"
        xv="$(/bin/ram_xattr --getcon "$xp" 2>/dev/null | tr -cd 'A-Za-z0-9_.:-' | cut -d: -f3 | cut -c1-36)"
        pmsg "v41r1 hdag xc_${xk}_${xv:-err}"
    done
    sleep 4
    w_seen=""
    for w_tick in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36; do
        for ccf in /proc/1/root/data/log/faultlog/temp/cppcrash-*; do
            [ -r "$ccf" ] || continue
            ccb="$(basename "$ccf" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"
            case "$w_seen" in *"|$ccb|"*) continue ;; esac
            w_seen="${w_seen}|${ccb}|"
            pmsg "v41r1 hdag cc_f_${ccb}"
            grep -E '^(Process name:|Reason:|LastFatalMessage:|#0[0-5] )' "$ccf" 2>/dev/null | head -n 10 | while IFS= read -r ccline; do
                scc="$(printf '%s' "$ccline" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$scc" ] && pmsg "v41r1 hdag cc_${scc}"
            done
        done
        if [ "$w_tick" = "1" ] || [ "$w_tick" = "3" ] || [ "$w_tick" = "8" ] || [ "$w_tick" = "16" ] || [ "$w_tick" = "26" ]; then
            chroot /proc/1/root /system/bin/hilog -x > "/run/hoa_debug/hl_r26_${w_tick}.txt" 2>&1; w_hlrc=$?
            w_hlln="$(wc -l < "/run/hoa_debug/hl_r26_${w_tick}.txt" 2>/dev/null | tr -cd '0-9')"
            pmsg "v41r1 hdag sd${w_tick}_rc_${w_hlrc}_ln_${w_hlln:-0}"
            w_hc=0
            grep -iE 'HOA_HMOS6|Egl|EGL|hybris|libq|sensor_host|RenderService|render_service|composer_host|allocator_host|SceneBoard|WindowManager|AbilityManager|AppSpawn|StorageDaemon|Huks|dlopen' "/run/hoa_debug/hl_r26_${w_tick}.txt" 2>/dev/null | tail -n 24 | while IFS= read -r hline; do
                [ "$w_hc" -ge 24 ] && break
                shl="$(printf '%s' "$hline" | sed 's/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///' | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$shl" ] || continue
                pmsg "v41r1 hdag sd${w_tick}_${shl}"
                w_hc=$((w_hc + 1))
            done
        fi
        sleep 2
    done
}
watch_v40r26_sd &'''
    new_watch = '''watch_v41r1_sd() {
    while [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; do
        sleep 1
    done
    sleep 2
    for xspec in \\
        "sfc:/proc/1/root/system/etc/selinux/targeted/contexts/file_contexts" \\
        "spc:/proc/1/root/system/etc/selinux/targeted/contexts/parameter_contexts" \\
        "ssb:/proc/1/root/system/etc/sandbox/system-sandbox.json" \\
        "huk:/proc/1/root/vendor/lib64/passthrough/libhuks_ca_hdi.z.so" \\
        "egl:/proc/1/root/chip_prod/lib64/hybris/libEGL.z.so" \\
        "hl:/proc/1/root/data/log/hilog"; do
        xk="${xspec%%:*}"
        xp="${xspec#*:}"
        xv="$(/bin/ram_xattr --getcon "$xp" 2>/dev/null | tr -cd 'A-Za-z0-9_.:-' | cut -d: -f3 | cut -c1-36)"
        pmsg "v41r1 hdag xc_${xk}_${xv:-err}"
    done
    sleep 4
    w_seen=""
    w_tick=0
    while [ "$w_tick" -lt 96 ]; do
        w_tick=$((w_tick + 1))
        for ccf in /proc/1/root/data/log/faultlog/temp/cppcrash-*; do
            [ -r "$ccf" ] || continue
            ccb="$(basename "$ccf" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"
            case "$w_seen" in *"|$ccb|"*) continue ;; esac
            w_seen="${w_seen}|${ccb}|"
            pmsg "v41r1 hdag cc_f_${ccb}"
            grep -E '^(Process name:|Reason:|LastFatalMessage:|#0[0-2] )' "$ccf" 2>/dev/null | head -n 6 | while IFS= read -r ccline; do
                scc="$(printf '%s' "$ccline" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$scc" ] && pmsg "v41r1 hdag cc_${scc}"
            done
        done
''' + ('        if [ "$w_tick" = "1" ] || [ "$w_tick" = "15" ] || [ "$w_tick" = "35" ] || [ "$w_tick" = "55" ] || [ "$w_tick" = "75" ]; then' if is_r4 else '        if [ "$w_tick" = "1" ] || [ "$w_tick" = "15" ] || [ "$w_tick" = "45" ] || [ "$w_tick" = "70" ] || [ "$w_tick" = "90" ]; then') + '''
            chroot /proc/1/root /system/bin/hilog -x > "/run/hoa_debug/hl_v41_${w_tick}.txt" 2>&1; w_hlrc=$?
            w_hlln="$(wc -l < "/run/hoa_debug/hl_v41_${w_tick}.txt" 2>/dev/null | tr -cd '0-9')"
            pmsg "v41r1 hdag sd${w_tick}_rc_${w_hlrc}_ln_${w_hlln:-0}"
            w_hc=0
            grep -iE 'Battery|PowerMgr|PowerHost|Shutdown|Reboot|Touch|waffle-touch|AudioHost|WifiHost|SensorHost|boot_detector|RenderService|SceneBoard' "/run/hoa_debug/hl_v41_${w_tick}.txt" 2>/dev/null | tail -n 16 | while IFS= read -r hline; do
                [ "$w_hc" -ge 16 ] && break
                shl="$(printf '%s' "$hline" | sed 's/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///' | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$shl" ] || continue
                pmsg "v41r1 hdag sd${w_tick}_${shl}"
                w_hc=$((w_hc + 1))
            done
''' + ('''            if [ "$w_tick" = "55" ] || [ "$w_tick" = "75" ]; then
                w_pc=0
                grep -iE 'DoSuspend|ForceSuspend|StartSuspend|SuspendController|suspendStateFd|power_host|PowerStateMachine|bootfail|bootdetector' "/run/hoa_debug/hl_v41_${w_tick}.txt" 2>/dev/null | tail -n 8 | while IFS= read -r pline; do
                    [ "$w_pc" -ge 8 ] && break
                    spl="$(printf '%s' "$pline" | sed 's/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///' | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                    [ -n "$spl" ] || continue
                    pmsg "v41r1 hdag pm${w_tick}_${spl}"
                    w_pc=$((w_pc + 1))
                done
            fi
''' if is_r7 else '') + '''        fi
        sleep 2
    done
}
watch_v41r1_sd &'''
    script = replace_once(script, old_watch, new_watch, 'watch_v40r26_sd')

    # 5. Replace start_waffle_hmos6_postboot() so hardware bring-up executes inside
    #    u:r:hoa_androidd:s0 via /bin/exec_con (keeping kernel_40 free of sys_module/sys_admin)
    #    and syncs/chmods hardware nodes into /proc/1/root/dev (tmpfs).
    pb_start = script.index('start_waffle_hmos6_postboot() {')
    pb_end = script.index('start_waffle_hmos6_postboot </dev/null', pb_start)
    new_postboot = '''start_waffle_hmos6_postboot() {
    [ "$(cmdline_param hoa.enable_postboot 1)" = "1" ] || { pmsg "stage=5f postboot disabled by cmdline"; return 0; }
    while true; do
        [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ] || { sleep 2; continue; }
        rs_ok="$(chroot /proc/1/root /system/bin/param get bootevent.renderservice.ready 2>/dev/null | tr -d ' \\r\\n')"
        if [ "$rs_ok" = "true" ] && [ -n "$(pidof cnss-daemon 2>/dev/null)" ] && [ -z "$(pidof modprobe 2>/dev/null)" ]; then
            break
        fi
        sleep 2
    done
    sleep 3
    cat <<'HOA_V41_PB_EOF' > /run/hoa_debug/postboot_v41.sh
#!/bin/sh
pmsg() {
    printf '<6>[hoa-init] %s\\n' "$1" > /dev/kmsg 2>/dev/null || true
}
pb_ctx="$(tr '\\0' '\\n' < /proc/self/attr/current 2>/dev/null | head -n 1 | cut -d: -f3)"
pmsg "v41r1 postboot_exec_con ctx=${pb_ctx:-none}"

AR="/proc/1/root/android"
[ -d "${AR}/odm" ] || AR="/android"
mkdir -p /dev/.hoa_fw/kiwi /dev/.hoa_fw/wlan/qca_cld/kiwi_v2 2>/dev/null || true
cp -f "${AR}/odm/etc/wifi/kiwi/"* /dev/.hoa_fw/kiwi/ 2>/dev/null || true
cp -f "${AR}/vendor/etc/wifi/kiwi_v2/WCNSS_qcom_cfg.ini" /dev/.hoa_fw/wlan/ 2>/dev/null || true
cp -f "${AR}/vendor/etc/wifi/kiwi_v2/WCNSS_qcom_cfg.ini" /dev/.hoa_fw/wlan/qca_cld/kiwi_v2/ 2>/dev/null || true
if [ -w /sys/module/firmware_class/parameters/path ]; then
    printf '%s' "/dev/.hoa_fw,/vendor/firmware_mnt/image,/vendor/firmware,/odm/firmware,/vendor/bt_firmware/image,/vendor/dsp/adsp,/vendor/dsp/cdsp,/vendor/dsp/sdsp" > /sys/module/firmware_class/parameters/path 2>/dev/null || true
fi

# Anti-900E guard: lock out modem remoteproc before qcom_q6v5_pas
if [ -w /sys/bus/platform/devices/4080000.remoteproc-mss/driver_override ]; then
    echo hoa_disabled > /sys/bus/platform/devices/4080000.remoteproc-mss/driver_override 2>/dev/null || true
fi

MOD_DIR="/vendor_dlkm/lib/modules"
[ -d "$MOD_DIR" ] || MOD_DIR="${AR}/vendor_dlkm/lib/modules"
adsp_ok=0
for m in qcom_ramdump qcom_q6v5_pas adsp_loader_dlkm frpc-adsprpc swr_ctrl_dlkm oplus_audio_extend \\
         lpass_cdc_rx_macro_dlkm lpass_cdc_wsa_macro_dlkm lpass_cdc_wsa2_macro_dlkm \\
         lpass_cdc_va_macro_dlkm stub_dlkm machine_dlkm; do
    if [ -f "${MOD_DIR}/${m}.ko" ]; then
        insmod "${MOD_DIR}/${m}.ko" 2>/dev/null && adsp_ok=$((adsp_ok + 1)) || true
    fi
done
ai=0
while [ "$ai" -lt 10 ]; do
    [ -e /sys/class/remoteproc/remoteproc1/state ] && break
    sleep 1
    ai=$((ai + 1))
done
if [ -w /sys/class/remoteproc/remoteproc1/state ]; then
    st="$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null || echo unknown)"
    [ "$st" = "offline" ] && echo start > /sys/class/remoteproc/remoteproc1/state 2>/dev/null || true
fi
[ -w /sys/kernel/boot_adsp/boot ] && echo 1 > /sys/kernel/boot_adsp/boot 2>/dev/null || true

bi=0
while [ "$bi" -lt 15 ]; do
    [ -r /sys/class/power_supply/battery/capacity ] && [ -e /proc/asound/card0 ] && break
    sleep 1
    bi=$((bi + 1))
done

# Ensure BatteryService el0 directory exists before refreshing power_host
mkdir -p /proc/1/root/data/service/el0/battery 2>/dev/null || true
chown 3025:3025 /proc/1/root/data/service/el0/battery 2>/dev/null || true
chmod 0770 /proc/1/root/data/service/el0/battery 2>/dev/null || true

# Load Iris 3.3 VPU driver (msm_video -> /dev/video32, /dev/video33)
if [ ! -c /dev/video32 ] && [ -f "${MOD_DIR}/msm_video.ko" ]; then
    insmod "${MOD_DIR}/msm_video.ko" 2>/dev/null || true
    sleep 1
fi

# Sync newly created ADSP/Audio/VPU char nodes into HarmonyOS /proc/1/root/dev (tmpfs)
mkdir -p /proc/1/root/dev/snd 2>/dev/null || true
for sn in /dev/snd/*; do
    [ -c "$sn" ] || continue
    sb="${sn#/dev/snd/}"
    [ -c "/proc/1/root/dev/snd/${sb}" ] || cp -a "$sn" "/proc/1/root/dev/snd/${sb}" 2>/dev/null || true
done
for dn in aud_pasthru_adsp msm_audio_ion msm_audio_ion_cma adsprpc-smd adsprpc-smd-secure video32 video33; do
    if [ -c "/dev/${dn}" ] && [ ! -c "/proc/1/root/dev/${dn}" ]; then
        cp -a "/dev/${dn}" "/proc/1/root/dev/${dn}" 2>/dev/null || true
    fi
done
chmod 0666 /proc/1/root/dev/snd/* /proc/1/root/dev/aud_pasthru_adsp /proc/1/root/dev/msm_audio_ion \\
    /proc/1/root/dev/msm_audio_ion_cma /proc/1/root/dev/adsprpc-smd /proc/1/root/dev/adsprpc-smd-secure \\
    /proc/1/root/dev/video32 /proc/1/root/dev/video33 \\
    /dev/snd/* /dev/video32 /dev/video33 \\
    /sys/kernel/snd_card/card_state /sys/kernel/aud_dev/state /sys/kernel/boot_adsp/ssr_defer 2>/dev/null || true

for hdir in /sys/class/input/input*; do
    if [ "$(cat "$hdir/name" 2>/dev/null)" = "qcom-hv-haptics" ]; then
        for hev in "$hdir"/event*; do
            eb="${hev##*/}"
            [ -c "/proc/1/root/dev/input/${eb}" ] && chmod 0666 "/proc/1/root/dev/input/${eb}" 2>/dev/null || true
        done
    fi
done

# Refresh power_host cleanly by exact PID once ADSP exposes real battery capacity
if [ -r /sys/class/power_supply/battery/capacity ]; then
    ph_pid="$(pidof power_host 2>/dev/null | awk '{print $1}')"
    [ -n "$ph_pid" ] && kill -TERM "$ph_pid" 2>/dev/null || true
fi

# Bring up WCN7850 Wi-Fi 7 (cnss2 + qca_cld3_kiwi_v2 -> wlan0)
wifi_ok=0
for wm in cnss2 qca_cld3_kiwi_v2; do
    if [ -f "${MOD_DIR}/${wm}.ko" ]; then
        insmod "${MOD_DIR}/${wm}.ko" 2>/dev/null && wifi_ok=$((wifi_ok + 1)) || true
    fi
done
sleep 1
cn_pid="$(pidof cnss-daemon 2>/dev/null | awk '{print $1}')"
[ -n "$cn_pid" ] && kill -TERM "$cn_pid" 2>/dev/null || true
sleep 2
[ -w /sys/kernel/cnss/fs_ready ] && echo 1 > /sys/kernel/cnss/fs_ready 2>/dev/null || true
fi_w=0
while [ "$fi_w" -lt 15 ]; do
    [ -d /sys/class/net/wlan0 ] && break
    sleep 1
    fi_w=$((fi_w + 1))
done
if [ ! -d /sys/class/net/wlan0 ] && [ -f "${MOD_DIR}/qca_cld3_kiwi_v2.ko" ]; then
    rmmod qca_cld3_kiwi_v2 2>/dev/null || true
    insmod "${MOD_DIR}/qca_cld3_kiwi_v2.ko" 2>/dev/null || true
    sleep 2
fi

NSENTER_BIN=""
if command -v nsenter >/dev/null 2>&1; then
    NSENTER_BIN="nsenter"
elif [ -x /bin/busybox ]; then
    NSENTER_BIN="/bin/busybox nsenter"
fi
tp_pid="$(pidof vendor-oplus-hardware-touch-V2-service 2>/dev/null | awk '{print $1}')"
if [ -n "$tp_pid" ] && [ -n "$NSENTER_BIN" ]; then
    $NSENTER_BIN -t "$tp_pid" -m -p -u -i /system/bin/service call vendor.oplus.hardware.touch.IOplusTouch/default 4 i32 0 i32 1 s16 1 >/dev/null 2>&1 || true
    $NSENTER_BIN -t "$tp_pid" -m -p -u -i /system/bin/service call vendor.oplus.hardware.touch.IOplusTouch/default 4 i32 0 i32 21 s16 2 >/dev/null 2>&1 || true
    pmsg "stage=5f armed Synaptics S3910 DT2W pid=${tp_pid}"
fi
sm_pid="$(pidof servicemanager 2>/dev/null | awk '{print $1}')"
if [ -n "$sm_pid" ] && [ -n "$NSENTER_BIN" ]; then
    sns_cnt="$($NSENTER_BIN -t "$sm_pid" -m -p /system/bin/dumpsys android.hardware.sensors.ISensors/default 2>/dev/null | awk '/# of non-dynamic sensors/ {print $NF; exit}')"
    case "$sns_cnt" in ''|*[!0-9]*) sns_cnt=0 ;; esac
    if [ "$sns_cnt" -lt 5 ]; then
        mh_pid="$(pidof android.hardware.sensors-service.multihal 2>/dev/null | awk '{print $1}')"
        [ -n "$mh_pid" ] && kill -9 "$mh_pid" 2>/dev/null || true
        si_w=0
        while [ "$si_w" -lt 8 ]; do
            sleep 1
            sns_cnt="$($NSENTER_BIN -t "$sm_pid" -m -p /system/bin/dumpsys android.hardware.sensors.ISensors/default 2>/dev/null | awk '/# of non-dynamic sensors/ {print $NF; exit}')"
            case "$sns_cnt" in ''|*[!0-9]*) sns_cnt=0 ;; esac
            [ "$sns_cnt" -ge 10 ] && break
            si_w=$((si_w + 1))
        done
    fi
    if [ -z "$(pidof sensorservice 2>/dev/null)" ]; then
        $NSENTER_BIN -t "$sm_pid" -m -p /system/bin/sh -c 'nohup /system/bin/sensorservice >/dev/null 2>&1 &' 2>/dev/null || true
        sleep 3
    fi
    sleep 2
    sens_sa_pid="$(pidof sensors 2>/dev/null | awk '{print $1}')"
    if [ -n "$sens_sa_pid" ]; then
        if ! chroot /proc/1/root /system/bin/hidumper -s 3601 -a -l 2>/dev/null | grep -qiE 'bmi26x|ak0991x|tcs3720|gravity'; then
            kill -9 "$sens_sa_pid" 2>/dev/null || true
            sleep 2
        fi
    fi
    pmsg "stage=5f sm8650 sensors multihal_cnt=${sns_cnt} sensorservice_pid=$(pidof sensorservice 2>/dev/null | awk '{print $1}') sensors_sa_pid=$(pidof sensors 2>/dev/null | awk '{print $1}')"
fi

pmsg "stage=5f hmos6_postboot done adsp=$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null || echo na) bat=$(cat /sys/class/power_supply/battery/capacity 2>/dev/null || echo na) card0=$(test -e /proc/asound/card0 && echo yes || echo no) wlan0=$(test -d /sys/class/net/wlan0 && echo yes || echo no) vid32=$(test -c /proc/1/root/dev/video32 && echo yes || echo no) touchDaemon=$(pidof touchDaemon 2>/dev/null || echo none) adsp_ok=${adsp_ok} wifi_ok=${wifi_ok} v41r1=1"
HOA_V41_PB_EOF
    chmod 0755 /run/hoa_debug/postboot_v41.sh
    exec /bin/exec_con u:r:hoa_androidd:s0 /bin/sh /run/hoa_debug/postboot_v41.sh
}
'''
    if is_r2:
        new_postboot = new_postboot.replace(
            'mkdir -p /dev/.hoa_fw/kiwi /dev/.hoa_fw/wlan/qca_cld/kiwi_v2 2>/dev/null || true\n'
            'cp -f "${AR}/odm/etc/wifi/kiwi/"* /dev/.hoa_fw/kiwi/ 2>/dev/null || true\n'
            'cp -f "${AR}/vendor/etc/wifi/kiwi_v2/WCNSS_qcom_cfg.ini" /dev/.hoa_fw/wlan/ 2>/dev/null || true\n'
            'cp -f "${AR}/vendor/etc/wifi/kiwi_v2/WCNSS_qcom_cfg.ini" /dev/.hoa_fw/wlan/qca_cld/kiwi_v2/ 2>/dev/null || true\n'
            'if [ -w /sys/module/firmware_class/parameters/path ]; then\n'
            '    printf \'%s\' "/dev/.hoa_fw,/vendor/firmware_mnt/image,/vendor/firmware,/odm/firmware,/vendor/bt_firmware/image,/vendor/dsp/adsp,/vendor/dsp/cdsp,/vendor/dsp/sdsp" > /sys/module/firmware_class/parameters/path 2>/dev/null || true\n'
            'fi',
            'for fwd in /proc/1/root/dev/.hoa_fw /dev/.hoa_fw; do\n'
            '    mkdir -p "${fwd}/kiwi" "${fwd}/wlan/qca_cld/kiwi_v2" 2>/dev/null || true\n'
            '    cp -f "${AR}/odm/etc/wifi/kiwi/"* "${fwd}/kiwi/" 2>/dev/null || true\n'
            '    cp -f "${AR}/vendor/etc/wifi/kiwi_v2/WCNSS_qcom_cfg.ini" "${fwd}/wlan/" 2>/dev/null || true\n'
            '    cp -f "${AR}/vendor/etc/wifi/kiwi_v2/WCNSS_qcom_cfg.ini" "${fwd}/wlan/qca_cld/kiwi_v2/" 2>/dev/null || true\n'
            'done\n'
            'chmod -R a+rX /proc/1/root/dev/.hoa_fw /dev/.hoa_fw 2>/dev/null || true\n'
            'if [ -w /sys/module/firmware_class/parameters/path ]; then\n'
            '    printf \'%s\' "/dev/.hoa_fw,/android/odm/etc/wifi,/android/odm/firmware,/android/vendor/firmware_mnt/image,/android/vendor/firmware,/android/vendor/firmware_mnt/image/kiwi,/android/vendor/firmware/wlan/qca_cld/kiwi_v2,/android/vendor/etc/wifi" > /sys/module/firmware_class/parameters/path 2>/dev/null || true\n'
            'fi\n'
            'fw_adsp=0; [ -r "${AR}/vendor/firmware_mnt/image/adsp.mdt" ] && fw_adsp=1\n'
            'fw_amss=0; [ -r "${AR}/vendor/firmware_mnt/image/kiwi/amss20.bin" ] && fw_amss=1\n'
            'fw_cfg=0; [ -r /proc/1/root/dev/.hoa_fw/wlan/qca_cld/kiwi_v2/WCNSS_qcom_cfg.ini ] && fw_cfg=1\n'
            'pmsg "v41r1 postboot_exec_con fw_gate_adsp_${fw_adsp}_amss_${fw_amss}_cfg_${fw_cfg}"',
        )
        new_postboot = new_postboot.replace(
            'wifi_ok=0\n'
            'for wm in cnss2 qca_cld3_kiwi_v2; do\n'
            '    if [ -f "${MOD_DIR}/${wm}.ko" ]; then\n'
            '        insmod "${MOD_DIR}/${wm}.ko" 2>/dev/null && wifi_ok=$((wifi_ok + 1)) || true\n'
            '    fi\n'
            'done',
            'wifi_ok=0\n'
            'if [ "$fw_amss" = "1" ] && [ "$fw_cfg" = "1" ]; then\n'
            '    for wm in cnss2 qca_cld3_kiwi_v2; do\n'
            '        if [ -f "${MOD_DIR}/${wm}.ko" ]; then\n'
            '            insmod "${MOD_DIR}/${wm}.ko" 2>/dev/null && wifi_ok=$((wifi_ok + 1)) || true\n'
            '        fi\n'
            '    done\n'
            'else\n'
            '    pmsg "v41r1 postboot_exec_con skip_cnss_missing_fw"\n'
            'fi',
        )
        new_postboot = new_postboot.replace('v41r1=1"', 'v41r10=1"' if is_r10 else ('v41r9=1"' if is_r9 else ('v41r8=1"' if is_r8 else ('v41r7=1"' if is_r7 else ('v41r6=1"' if is_r6 else ('v41r5=1"' if is_r5 else ('v41r4=1"' if is_r4 else ('v41r3=1"' if is_r3 else 'v41r2=1"'))))))))
    if is_r3:
        new_postboot = replace_once(
            new_postboot,
            'adsp_ok=0\n'
            'for m in qcom_ramdump qcom_q6v5_pas adsp_loader_dlkm frpc-adsprpc swr_ctrl_dlkm oplus_audio_extend \\\n'
            '         lpass_cdc_rx_macro_dlkm lpass_cdc_wsa_macro_dlkm lpass_cdc_wsa2_macro_dlkm \\\n'
            '         lpass_cdc_va_macro_dlkm stub_dlkm machine_dlkm; do\n'
            '    if [ -f "${MOD_DIR}/${m}.ko" ]; then\n'
            '        insmod "${MOD_DIR}/${m}.ko" 2>/dev/null && adsp_ok=$((adsp_ok + 1)) || true\n'
            '    fi\n'
            'done\n'
            'ai=0\n'
            'while [ "$ai" -lt 10 ]; do\n'
            '    [ -e /sys/class/remoteproc/remoteproc1/state ] && break\n'
            '    sleep 1\n'
            '    ai=$((ai + 1))\n'
            'done\n'
            'if [ -w /sys/class/remoteproc/remoteproc1/state ]; then\n'
            '    st="$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null || echo unknown)"\n'
            '    [ "$st" = "offline" ] && echo start > /sys/class/remoteproc/remoteproc1/state 2>/dev/null || true\n'
            'fi\n'
            '[ -w /sys/kernel/boot_adsp/boot ] && echo 1 > /sys/kernel/boot_adsp/boot 2>/dev/null || true',
            'p_mnt=0; p_sns=0; p_reg=0; pi=0\n'
            'while [ "$pi" -lt 8 ]; do\n'
            '    grep -q \' /mnt/vendor/persist ext4 \' /proc/1/mounts 2>/dev/null && p_mnt=1\n'
            '    [ -d /proc/1/root/mnt/vendor/persist/sensors ] && p_sns=1\n'
            '    [ -d /proc/1/root/mnt/vendor/persist/sensors/registry ] && p_reg=1\n'
            '    [ "$p_mnt" = "1" ] && [ "$p_sns" = "1" ] && break\n'
            '    sleep 1\n'
            '    pi=$((pi + 1))\n'
            'done\n'
            'pmsg "v41r1 postboot_exec_con persist_gate_mnt_${p_mnt}_sns_${p_sns}_reg_${p_reg}"\n'
            'adsp_ok=0\n'
            'if [ "$fw_adsp" = "1" ] && [ "$p_mnt" = "1" ] && [ "$p_sns" = "1" ]; then\n'
            '    for m in qcom_ramdump qcom_q6v5_pas adsp_loader_dlkm frpc-adsprpc swr_ctrl_dlkm oplus_audio_extend \\\n'
            '             lpass_cdc_rx_macro_dlkm lpass_cdc_wsa_macro_dlkm lpass_cdc_wsa2_macro_dlkm \\\n'
            '             lpass_cdc_va_macro_dlkm stub_dlkm machine_dlkm; do\n'
            '        if [ -f "${MOD_DIR}/${m}.ko" ]; then\n'
            '            insmod "${MOD_DIR}/${m}.ko" 2>/dev/null && adsp_ok=$((adsp_ok + 1)) || true\n'
            '        fi\n'
            '    done\n'
            '    ai=0\n'
            '    while [ "$ai" -lt 10 ]; do\n'
            '        [ -e /sys/class/remoteproc/remoteproc1/state ] && break\n'
            '        sleep 1\n'
            '        ai=$((ai + 1))\n'
            '    done\n'
            '    [ -w /sys/class/remoteproc/remoteproc1/recovery ] && echo enabled > /sys/class/remoteproc/remoteproc1/recovery 2>/dev/null || true\n'
            '    if [ -w /sys/class/remoteproc/remoteproc1/state ]; then\n'
            '        st="$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null || echo unknown)"\n'
            '        [ "$st" = "offline" ] && echo start > /sys/class/remoteproc/remoteproc1/state 2>/dev/null || true\n'
            '    fi\n'
            '    [ -w /sys/kernel/boot_adsp/boot ] && echo 1 > /sys/kernel/boot_adsp/boot 2>/dev/null || true\n'
            'else\n'
            '    pmsg "v41r1 postboot_exec_con skip_adsp_missing_persist"\n'
            'fi',
            'v41r3 persist gate before ADSP',
        )
        new_postboot = replace_once(
            new_postboot,
            'for hdir in /sys/class/input/input*; do\n'
            '    if [ "$(cat "$hdir/name" 2>/dev/null)" = "qcom-hv-haptics" ]; then\n'
            '        for hev in "$hdir"/event*; do\n'
            '            eb="${hev##*/}"\n'
            '            [ -c "/proc/1/root/dev/input/${eb}" ] && chmod 0666 "/proc/1/root/dev/input/${eb}" 2>/dev/null || true\n'
            '        done\n'
            '    fi\n'
            'done',
            'mkdir -p /proc/1/root/dev/input 2>/dev/null || true\n'
            'for iev in /dev/input/event*; do\n'
            '    [ -c "$iev" ] || continue\n'
            '    ieb="${iev#/dev/input/}"\n'
            '    [ -c "/proc/1/root/dev/input/${ieb}" ] || cp -a "$iev" "/proc/1/root/dev/input/${ieb}" 2>/dev/null || true\n'
            'done\n'
            'for hdir in /sys/class/input/input*; do\n'
            '    case "$(cat "$hdir/name" 2>/dev/null)" in\n'
            '        qcom-hv-haptics|waffle-touchscreen|waffle-wakeup-keys)\n'
            '            for hev in "$hdir"/event*; do\n'
            '                eb="${hev##*/}"\n'
            '                [ -c "/proc/1/root/dev/input/${eb}" ] && chmod 0666 "/proc/1/root/dev/input/${eb}" 2>/dev/null || true\n'
            '            done\n'
            '            ;;\n'
            '    esac\n'
            'done',
            'v41r3 input node sync',
        )
    if is_r4:
        new_postboot = replace_once(
            new_postboot,
            'pmsg "stage=5f hmos6_postboot done ',
            'if [ -w /sys/kernel/config/usb_gadget/hoa_dbg/UDC ] && [ -z "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null)" ]; then\n'
            '    echo "a600000.dwc3" > /sys/kernel/config/usb_gadget/hoa_dbg/UDC 2>/dev/null || true\n'
            'fi\n'
            'pb_a="$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null | cut -c1)"\n'
            'pb_b="$(cat /sys/class/power_supply/battery/capacity 2>/dev/null | tr -cd \'0-9\')"\n'
            'pb_c=0; [ -e /proc/asound/card0 ] && pb_c=1\n'
            'pb_w=0; [ -d /sys/class/net/wlan0 ] && pb_w=1\n'
            'pb_v=0; [ -c /proc/1/root/dev/video32 ] && pb_v=1\n'
            'pb_t=0; [ -n "$(pidof touchDaemon 2>/dev/null)" ] && pb_t=1\n'
            'pmsg "v41r1 postboot_exec_con done_A${pb_a:-n}_B${pb_b:-n}_C${pb_c}_W${pb_w}_V${pb_v}_T${pb_t}_S${sns_cnt:-0}"\n'
            'pmsg "stage=5f hmos6_postboot done ',
            'v41r4 compact postboot done summary',
        )
    if is_r5:
        new_postboot = replace_once(
            new_postboot,
            '\nHOA_V41_PB_EOF\n',
            '''
# Read-only 135s stability telemetry inside hoa_androidd (has proc_attr + sysfs_attr read):
# logs hung_task_panic/timeout, backlight, watchdog remaining, and any D-state task + wchan.
for st_wait in 10 20 20 20 8 4 4 10 20 20; do
    sleep "$st_wait"
    htp="$(cat /proc/sys/kernel/hung_task_panic 2>/dev/null | tr -cd '0-9')"
    htt="$(cat /proc/sys/kernel/hung_task_timeout_secs 2>/dev/null | tr -cd '0-9')"
    bl="$(cat /sys/class/backlight/panel0-backlight/brightness 2>/dev/null | tr -cd '0-9')"
    wd="$(cut -d' ' -f2 /run/hoa_debug/watchdog.status 2>/dev/null | cut -d= -f2 | tr -cd '0-9')"
    dcnt=0
    for dsf in /proc/[0-9]*/stat; do
        [ -r "$dsf" ] || continue
        dst="$(awk '{for(i=2;i<=NF;i++) if($i ~ /\\)$/) {print $(i+1); exit}}' "$dsf" 2>/dev/null)"
        if [ "$dst" = "D" ]; then
            dcnt=$((dcnt + 1))
            if [ "$dcnt" -le 6 ]; then
                dpid="${dsf#/proc/}"; dpid="${dpid%/stat}"
                dcom="$(tr -cs 'A-Za-z0-9_.-' '_' < "/proc/${dpid}/comm" 2>/dev/null | cut -c1-18)"
                dwch="$(tr -cs 'A-Za-z0-9_.-' '_' < "/proc/${dpid}/wchan" 2>/dev/null | cut -c1-24)"
                pmsg "v41r1 hdag dt_${dpid}_${dcom:-na}_${dwch:-na}"
            fi
        fi
    done
    pmsg "v41r1 hdag st_htp_${htp:-e}_htt_${htt:-e}_bl_${bl:-e}_wd_${wd:-e}_dt_${dcnt}"
done
HOA_V41_PB_EOF
''',
            'v41r5 read-only 135s D-state and hung_task telemetry',
        )
    if is_r6:
        new_postboot = replace_once(
            new_postboot,
            'pmsg "v41r1 postboot_exec_con ctx=${pb_ctx:-none}"\n',
            'pmsg "v41r1 postboot_exec_con ctx=${pb_ctx:-none}"\n'
            '# Hold a standard Linux kernel PM wakelock so HarmonyOS power_host cannot enter\n'
            '# SM8650 S3 PM_SUSPEND_MEM while modem (4080000.remoteproc-mss) is locked out\n'
            '# (display off / DT2W / ADSP / battery / watchdog all remain fully active).\n'
            'wl_ok=0\n'
            'if [ -w /sys/power/wake_lock ]; then\n'
            '    printf \'%s\\n\' "hoa_sm8650_nosuspend" > /sys/power/wake_lock 2>/dev/null || true\n'
            '    grep -qw hoa_sm8650_nosuspend /sys/power/wake_lock 2>/dev/null && wl_ok=1\n'
            'fi\n'
            'pmsg "v41r1 postboot_exec_con wakelock_ok_${wl_ok}"\n',
            'v41r6 PM wakelock guard against modem-less SM8650 S3 suspend reset',
        )
        new_postboot = replace_once(
            new_postboot,
            'pmsg "v41r1 hdag st_htp_${htp:-e}_htt_${htt:-e}_bl_${bl:-e}_wd_${wd:-e}_dt_${dcnt}"',
            'wla=0; grep -qw hoa_sm8650_nosuspend /sys/power/wake_lock 2>/dev/null && wla=1\n'
            '    pmsg "v41r1 hdag st_wl_${wla}_bl_${bl:-e}_wd_${wd:-e}_dt_${dcnt}"',
            'v41r6 wakelock status in stability telemetry',
        )
    if is_r7:
        new_postboot = replace_once(
            new_postboot,
            'pmsg "v41r1 postboot_exec_con wakelock_ok_${wl_ok}"\n',
            'pmsg "v41r1 postboot_exec_con wakelock_ok_${wl_ok}"\n'
            'ms_s2=0; grep -q \'\\[s2idle\\]\' /sys/power/mem_sleep 2>/dev/null && ms_s2=1\n'
            'ps_ro=0; awk \'$2=="/sys/power/state" && $4 ~ /(^|,)ro(,|$)/ {ok=1} END{exit(ok?0:1)}\' /proc/1/mounts 2>/dev/null && ps_ro=1\n'
            'pmsg "v41r1 postboot_exec_con pm_guard_wl_${wl_ok}_s2_${ms_s2}_psro_${ps_ro}"\n',
            'v41r7 pm_guard verification telemetry',
        )
        new_postboot = replace_once(
            new_postboot,
            'for st_wait in 10 20 20 20 8 4 4 10 20 20; do',
            'for st_wait in 10 20 20 20 8 4 4 10 20 20 20 20; do',
            'v41r7 extended 215s stability telemetry schedule',
        )
    if is_r9:
        rebind_srq = (
            '# Commercial HarmonyOS 6 PID 1 mounts a second procfs on /proc (proc_2), hiding\n'
            '# Stage 5s /root/proc/sysrq-trigger bind mount. Re-bind /proc/sysrq-trigger onto\n'
            '# /dev/null on top of proc_2 (HarmonyOS only; Android never runs hoa_init) so\n'
            '# PID 1 DoRebootPanic cannot trigger sysrq-c emergency_restart.\n'
            'if [ -e /proc/1/root/proc/sysrq-trigger ] && [ -c /proc/1/root/dev/null ]; then\n'
            '    mount --bind /proc/1/root/dev/null /proc/1/root/proc/sysrq-trigger 2>/dev/null || true\n'
            'fi\n'
        ) if is_r10 else ''
        new_postboot = replace_once(
            new_postboot,
            'pmsg "v41r1 postboot_exec_con pm_guard_wl_${wl_ok}_s2_${ms_s2}_psro_${ps_ro}"\n',
            'pmsg "v41r1 postboot_exec_con pm_guard_wl_${wl_ok}_s2_${ms_s2}_psro_${ps_ro}"\n'
            + rebind_srq +
            'srq_b="$(grep -c \' /proc/sysrq-trigger \' /proc/1/mounts 2>/dev/null || echo 0)"\n'
            'proc_c="$(grep -c \' /proc proc \' /proc/1/mounts 2>/dev/null || echo 0)"\n'
            'pmsg "v41r1 postboot_exec_con sysrq_b_${srq_b}_proc_${proc_c}"\n',
            'v41r9/r10 sysrq mount state probe and proc_2 rebind',
        )
    if is_r11:
        new_postboot = replace_once(
            new_postboot,
            'pmsg "v41r1 postboot_exec_con sysrq_b_${srq_b}_proc_${proc_c}"\n',
            'pmsg "v41r1 postboot_exec_con sysrq_b_${srq_b}_proc_${proc_c}"\n'
            '# v41r11: bounded, anti-recursion streaming hilog forwarder (-t init,core,app excludes kmsg;\n'
            '# self-echo lines dropped; consecutive duplicates skipped; hard cap 96 lines; 25ms poll is design target).\n'
            '(\n'
            '    hlast=""\n'
            '    hcnt=0\n'
            '    chroot /proc/1/root /system/bin/hilog -t init,core,app 2>/dev/null | '
            'while IFS= read -r hln; do\n'
            '        [ "$hcnt" -ge 96 ] && break\n'
            '        case "$hln" in\n'
            '            *hoa-init*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*) continue ;;\n'
            '        esac\n'
            '        case "$hln" in\n'
            '            *ExecReboot*|*DoReboot*|*ServiceReap*|*StopAllServices*|*powerctrl*|*bootfail*|*BootDetector*|*Bootdetector*|*BootCompleted*|*HandleLogsSave*|*SYS_FREEZE*|*APP_FREEZE*|*ProcessCriticalProcessFault*|*init.sceneboard.finish*|*"critical service crashed"*|*Init*reboot*|*Init*panic*|*Init*crash*)\n'
            '                hpay="$(printf \'%s\' "$hln" | sed \'s/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///\')"\n'
            '                htok="$(printf \'%s\' "${hpay:-$hln}" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-52)"\n'
            '                if [ -n "$htok" ] && [ "$htok" != "$hlast" ]; then\n'
            '                    hlast="$htok"\n'
            '                    hcnt=$((hcnt + 1))\n'
            '                    pmsg "v41r11 hinit ${htok}"\n'
            '                fi\n'
            '                ;;\n'
            '        esac\n'
            '    done\n'
            ') &\n',
            'v41r11 real-time streaming hilog Init/Freeze/Reboot forwarder',
        )
        new_postboot = replace_once(
            new_postboot,
            'for st_wait in 10 20 20 20 8 4 4 10 20 20 20 20; do',
            'mkdir -p /run/hoa_debug/c11 2>/dev/null || true\n'
            'for st_wait in 10 15 15 15 10 10 5 5 5 5 5 10 20 20; do',
            'v41r11 denser pre-135s stability schedule with c11 restart tracker dir',
        )
        new_postboot = replace_once(
            new_postboot,
            '    pmsg "v41r1 hdag st_wl_${wla}_bl_${bl:-e}_wd_${wd:-e}_dt_${dcnt}"',
            '    pmsg "v41r1 hdag st_wl_${wla}_bl_${bl:-e}_wd_${wd:-e}_dt_${dcnt}"\n'
            '    # v41r11: track PID, /proc/<pid>/stat starttime, and restart count for all 11\n'
            '    # critical=[1,...] services so any exit/respawn emits cmeta immediately.\n'
            '    c11a="a"\n'
            '    for cn in accesstoken_service accountmgr appspawn foundation render_service param_watcher; do\n'
            '        cpid="$(pidof "$cn" 2>/dev/null | awk \'{print $1}\')"\n'
            '        c11a="${c11a}_${cpid:-0}"\n'
            '        cst="0"\n'
            '        [ -n "$cpid" ] && [ -r "/proc/${cpid}/stat" ] && cst="$(awk \'{for(i=2;i<=NF;i++) if($i ~ /\\)$/) {print $(i+20); exit}}\' "/proc/${cpid}/stat" 2>/dev/null)"\n'
            '        cval="${cpid:-0}_${cst:-0}"\n'
            '        cprev="$(cat "/run/hoa_debug/c11/${cn}.st" 2>/dev/null || true)"\n'
            '        if [ "$cprev" != "$cval" ]; then\n'
            '            ccnt="$(cat "/run/hoa_debug/c11/${cn}.cnt" 2>/dev/null || echo 0)"\n'
            '            [ -n "$cprev" ] && ccnt=$((ccnt + 1))\n'
            '            printf \'%s\' "$cval" > "/run/hoa_debug/c11/${cn}.st" 2>/dev/null || true\n'
            '            printf \'%s\' "$ccnt" > "/run/hoa_debug/c11/${cn}.cnt" 2>/dev/null || true\n'
            '            [ -n "$cprev" ] && pmsg "v41r11 cmeta ${cn}_p${cpid:-0}_s${cst:-0}_r${ccnt}"\n'
            '        fi\n'
            '    done\n'
            '    c11b="b"\n'
            '    for cn in privacy_service samgr storage_daemon storage_manager hdf_devmgr; do\n'
            '        cpid="$(pidof "$cn" 2>/dev/null | awk \'{print $1}\')"\n'
            '        c11b="${c11b}_${cpid:-0}"\n'
            '        cst="0"\n'
            '        [ -n "$cpid" ] && [ -r "/proc/${cpid}/stat" ] && cst="$(awk \'{for(i=2;i<=NF;i++) if($i ~ /\\)$/) {print $(i+20); exit}}\' "/proc/${cpid}/stat" 2>/dev/null)"\n'
            '        cval="${cpid:-0}_${cst:-0}"\n'
            '        cprev="$(cat "/run/hoa_debug/c11/${cn}.st" 2>/dev/null || true)"\n'
            '        if [ "$cprev" != "$cval" ]; then\n'
            '            ccnt="$(cat "/run/hoa_debug/c11/${cn}.cnt" 2>/dev/null || echo 0)"\n'
            '            [ -n "$cprev" ] && ccnt=$((ccnt + 1))\n'
            '            printf \'%s\' "$cval" > "/run/hoa_debug/c11/${cn}.st" 2>/dev/null || true\n'
            '            printf \'%s\' "$ccnt" > "/run/hoa_debug/c11/${cn}.cnt" 2>/dev/null || true\n'
            '            [ -n "$cprev" ] && pmsg "v41r11 cmeta ${cn}_p${cpid:-0}_s${cst:-0}_r${ccnt}"\n'
            '        fi\n'
            '    done\n'
            '    pmsg "v41r11 crit11 ${c11a}"\n'
            '    pmsg "v41r11 crit11 ${c11b}"\n'
            '    for flf in /proc/1/root/data/log/faultlog/temp/appfreeze-* /proc/1/root/data/log/faultlog/temp/sysfreeze-*; do\n'
            '        [ -f "$flf" ] || continue\n'
            '        fln="$(basename "$flf" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"\n'
            '        if [ ! -f "/run/hoa_debug/c11/seen_${fln}" ]; then\n'
            '            : > "/run/hoa_debug/c11/seen_${fln}" 2>/dev/null || true\n'
            '            pmsg "v41r11 cmeta fz_${fln}"\n'
            '        fi\n'
            '    done\n'
            '    # v41r11: read-only boot-completion & bootfail stage snapshot (two-stage timeout check)\n'
            '    bev=""\n'
            '    for bp in bootevent.samgr.ready bootevent.param_watcher.started bootevent.appspawn.started \\\n'
            '              bootevent.account.ready bootevent.avsessionservice.ready bootevent.powermgr.ready \\\n'
            '              bootevent.huksService.ready bootevent.bms.main.bundles.ready bootevent.appfwk.ready \\\n'
            '              bootevent.wms.ready bootevent.lockscreen.ready bootevent.useriam.fwkready \\\n'
            '              bootevent.netmanager.ready bootevent.netsysnative.ready bootevent.bootanimation.finished \\\n'
            '              init.sceneboard.finish bootevent.boot.completed; do\n'
            '        bv="$(chroot /proc/1/root /system/bin/param get "$bp" 2>/dev/null | tr -d \' \\r\\n\')"\n'
            '        if [ "$bv" = "true" ] || [ "$bv" = "1" ]; then bev="${bev}1"; else bev="${bev}0"; fi\n'
            '    done\n'
            '    bdp="$(pidof bootdetector 2>/dev/null | awk \'{print $1}\')"\n'
            '    bns="$(chroot /proc/1/root /system/bin/param get hiviewdfx.bootfail.notify_state 2>/dev/null | tr -d \' \\r\\n\')"\n'
            '    bns_b=0; [ "$bns" = "true" ] && bns_b=1\n'
            '    bfc="$(ls -1 /proc/1/root/data/log/reliability/bootfail 2>/dev/null | wc -l | tr -cd \'0-9\')"\n'
            '    bsum="ev_${bev}_bd${bdp:-0}_ns${bns_b}_bf${bfc:-0}"\n'
            '    bprev="$(cat /run/hoa_debug/c11/bstat.last 2>/dev/null || true)"\n'
            '    if [ "$bsum" != "$bprev" ]; then\n'
            '        printf \'%s\' "$bsum" > /run/hoa_debug/c11/bstat.last 2>/dev/null || true\n'
            '        pmsg "v41r11 bstat ${bsum}"\n'
            '    fi\n'
            '    for bfk in timerctrl errinfo bootCheck; do\n'
            '        bfv="$(chroot /proc/1/root /system/bin/param get "hiviewdfx.bootfail.${bfk}" 2>/dev/null | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-36)"\n'
            '        if [ -n "$bfv" ]; then\n'
            '            bfprev="$(cat "/run/hoa_debug/c11/bf_${bfk}.last" 2>/dev/null || true)"\n'
            '            if [ "$bfv" != "$bfprev" ]; then\n'
            '                printf \'%s\' "$bfv" > "/run/hoa_debug/c11/bf_${bfk}.last" 2>/dev/null || true\n'
            '                pmsg "v41r11 bstat bf_${bfk}_${bfv}"\n'
            '            fi\n'
            '        fi\n'
            '    done',
            'v41r11 crit11 starttime/restart-count and appfreeze/sysfreeze capture',
        )
    if is_r12:
        new_postboot = replace_once(
            new_postboot,
            '            *hoa-init*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*) continue ;;\n'
            '        esac\n'
            '        case "$hln" in\n'
            '            *ExecReboot*|*DoReboot*|*ServiceReap*|*StopAllServices*|*powerctrl*|*bootfail*|*BootDetector*|*Bootdetector*|*BootCompleted*|*HandleLogsSave*|*SYS_FREEZE*|*APP_FREEZE*|*ProcessCriticalProcessFault*|*init.sceneboard.finish*|*"critical service crashed"*|*Init*reboot*|*Init*panic*|*Init*crash*)\n'
            '                hpay="$(printf \'%s\' "$hln" | sed \'s/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///\')"\n',
            '            *hoa-init*|*v41r12*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*) continue ;;\n'
            '        esac\n'
            '        case "$hln" in\n'
            '            *ExecReboot*|*DoReboot*|*DoRebootExt*|*ServiceReap*|*StopAllServices*|*powerctrl*|*ohos.startup.powerctrl*|*bootfail*|*BootDetector*|*Bootdetector*|*BootCompleted*|*HandleLogsSave*|*SYS_FREEZE*|*APP_FREEZE*|*FreezeDetector*|*Appfreeze*|*faultData*|*SCBCrash*|*scb_crash*|*RebootTask*|*"reboot task"*|*KillApplication*|*ProcessCriticalProcessFault*|*init.sceneboard.finish*|*"critical service crashed"*|*Init*reboot*|*Init*panic*|*Init*crash*)\n'
            '                hpay="$(printf \'%s\' "$hln" | sed \'s/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///; s/[A-Za-z0-9_]*\\.cpp:[0-9]*//; s/[A-Za-z0-9_]*\\.c:[0-9]*//\')"\n',
            'v41r12 expanded hilog DoRebootExt/SCBCrash/FreezeDetector/faultData capture',
        )
        new_postboot = replace_once(
            new_postboot,
            '    for bfk in timerctrl errinfo bootCheck; do\n'
            '        bfv="$(chroot /proc/1/root /system/bin/param get "hiviewdfx.bootfail.${bfk}" 2>/dev/null | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-36)"\n'
            '        if [ -n "$bfv" ]; then\n',
            '    for bfk in timerctrl errinfo bootCheck; do\n'
            '        braw="$(chroot /proc/1/root /system/bin/param get "hiviewdfx.bootfail.${bfk}" 2>/dev/null)"\n'
            '        case "$braw" in *"Get parameter "*) braw="" ;; esac\n'
            '        bfv="$(printf \'%s\' "$braw" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-36)"\n'
            '        if [ -n "$bfv" ]; then\n',
            'v41r12 skip param get error text for unset bootfail params',
        )
    if is_r13:
        new_postboot = replace_once(
            new_postboot,
            '            *hoa-init*|*v41r12*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*) continue ;;\n'
            '        esac\n'
            '        case "$hln" in\n'
            '            *ExecReboot*|*DoReboot*|*DoRebootExt*|*ServiceReap*|*StopAllServices*|*powerctrl*|*ohos.startup.powerctrl*|*bootfail*|*BootDetector*|*Bootdetector*|*BootCompleted*|*HandleLogsSave*|*SYS_FREEZE*|*APP_FREEZE*|*FreezeDetector*|*Appfreeze*|*faultData*|*SCBCrash*|*scb_crash*|*RebootTask*|*"reboot task"*|*KillApplication*|*ProcessCriticalProcessFault*|*init.sceneboard.finish*|*"critical service crashed"*|*Init*reboot*|*Init*panic*|*Init*crash*)\n',
            '            *hoa-init*|*v41r13*|*v41r12*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*) continue ;;\n'
            '        esac\n'
            '        case "$hln" in\n'
            '            *ExecReboot*|*DoReboot*|*DoRebootExt*|*ServiceReap*|*StopAllServices*|*powerctrl*|*ohos.startup.powerctrl*|*bootfail*|*BootDetector*|*Bootdetector*|*BootCompleted*|*HandleLogsSave*|*SYS_FREEZE*|*APP_FREEZE*|*FreezeDetector*|*Appfreeze*|*faultData*|*SCBCrash*|*scb_crash*|*RebootTask*|*"reboot task"*|*KillApplication*|*ProcessCriticalProcessFault*|*init.sceneboard.finish*|*"critical service crashed"*|*Init*reboot*|*Init*panic*|*Init*crash*|*THREAD_BLOCK*|*"Current Running"*|*PeerBinder*|*BinderCatcher*)\n',
            'v41r13 hilog add THREAD_BLOCK/Current Running/PeerBinder',
        )
        new_postboot = replace_once(
            new_postboot,
            '    for flf in /proc/1/root/data/log/faultlog/temp/appfreeze-* /proc/1/root/data/log/faultlog/temp/sysfreeze-*; do\n'
            '        [ -f "$flf" ] || continue\n'
            '        fln="$(basename "$flf" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"\n'
            '        if [ ! -f "/run/hoa_debug/c11/seen_${fln}" ]; then\n'
            '            : > "/run/hoa_debug/c11/seen_${fln}" 2>/dev/null || true\n'
            '            pmsg "v41r11 cmeta fz_${fln}"\n'
            '        fi\n'
            '    done\n',
            '    # v41r13: live read-only com.ohos.sceneboard main-thread kernel wchan/stack/binder probe\n'
            '    sbp="$(pidof com.ohos.sceneboard 2>/dev/null | awk \'{print $1}\')"\n'
            '    if [ -n "$sbp" ] && [ -r "/proc/${sbp}/wchan" ]; then\n'
            '        sbw="$(tr -cs \'A-Za-z0-9_.-\' \'_\' < "/proc/${sbp}/wchan" 2>/dev/null | cut -c1-28)"\n'
            '        pmsg "v41r11 cmeta sb_p${sbp}_w_${sbw:-na}"\n'
            '        if [ ! -f "/run/hoa_debug/c11/sbs_${sbp}" ] && [ -r "/proc/${sbp}/stack" ]; then\n'
            '            : > "/run/hoa_debug/c11/sbs_${sbp}" 2>/dev/null || true\n'
            '            head -n 6 "/proc/${sbp}/stack" 2>/dev/null | while IFS= read -r kst; do\n'
            '                ks="$(printf \'%s\' "$kst" | sed \'s/^\\[[^]]*\\][[:space:]]*//\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"\n'
            '                [ -n "$ks" ] && pmsg "v41r11 cmeta sbs_${sbp}_${ks}"\n'
            '            done\n'
            '        fi\n'
            '        for bproc in "/proc/1/root/dev/binderfs/binder_logs/proc/${sbp}" "/sys/kernel/debug/binder/proc/${sbp}"; do\n'
            '            if [ -r "$bproc" ]; then\n'
            '                grep -E \'outgoing transaction|incoming transaction\' "$bproc" 2>/dev/null | head -n 4 | while IFS= read -r bln; do\n'
            '                    bt="$(printf \'%s\' "$bln" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-46)"\n'
            '                    [ -n "$bt" ] && pmsg "v41r11 cmeta sbb_${bt}"\n'
            '                done\n'
            '                break\n'
            '            fi\n'
            '        done\n'
            '    fi\n'
            '    # v41r13: scan BOTH faultlogger/ and temp/ for appfreeze-com.ohos.sceneboard-* and stream blocked stack\n'
            '    for flf in /proc/1/root/data/log/faultlog/faultlogger/appfreeze-* /proc/1/root/data/log/faultlog/temp/appfreeze-* /proc/1/root/data/log/faultlog/faultlogger/sysfreeze-* /proc/1/root/data/log/faultlog/temp/sysfreeze-*; do\n'
            '        [ -f "$flf" ] || continue\n'
            '        fln="$(basename "$flf" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"\n'
            '        if [ ! -f "/run/hoa_debug/c11/seen_${fln}" ]; then\n'
            '            : > "/run/hoa_debug/c11/seen_${fln}" 2>/dev/null || true\n'
            '            flc="$(wc -l < "$flf" 2>/dev/null | tr -cd \'0-9\')"\n'
            '            pmsg "v41r11 cmeta fz_${fln}"\n'
            '            pmsg "v41r11 cmeta fzl_${flc:-0}"\n'
            '            if [ ! -f /run/hoa_debug/c11/fz_dumped ]; then\n'
            '                : > /run/hoa_debug/c11/fz_dumped 2>/dev/null || true\n'
            '                # 1. Reason / Msg / EventHandler blocked task / PeerBinder summary (cap 20)\n'
            '                grep -E \'^(Reason:|EventName:|Msg:|SUMMARY:|Process name:|Module name:|Tid:|Name:|Current Running|History event|PeerBinder|Binder|outgoing|incoming)\' "$flf" 2>/dev/null | head -n 20 | while IFS= read -r fzl; do\n'
            '                    ft="$(printf \'%s\' "$fzl" | sed \'s/\\/system\\/lib64\\//s\\//g; s/0000000000//g\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-48)"\n'
            '                    [ -n "$ft" ] && pmsg "v41r11 cmeta fzm_${ft}"\n'
            '                done\n'
            '                # 2. First 18 main-thread frames (#00..#17) stripped of zero-padding & /system/lib64/\n'
            '                grep -E \'^#[0-9][0-9] \' "$flf" 2>/dev/null | head -n 18 | while IFS= read -r fzs; do\n'
            '                    fs="$(printf \'%s\' "$fzs" | sed \'s/\\/system\\/lib64\\/platformsdk\\//sp\\//g; s/\\/system\\/lib64\\//s\\//g; s/\\/vendor\\/lib64\\//v\\//g; s/0000000000//g; s/ pc /_/g\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-48)"\n'
            '                    [ -n "$fs" ] && pmsg "v41r11 cmeta fzs_${fs}"\n'
            '                done\n'
            '            fi\n'
            '        fi\n'
            '    done\n',
            'v41r13 faultlogger appfreeze stack & sceneboard wchan/stack/binder capture',
        )
    if is_r14:
        new_postboot = replace_once(
            new_postboot,
            '            *hoa-init*|*v41r13*|*v41r12*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*) continue ;;\n',
            '            *hoa-init*|*v41r14*|*v41r13*|*v41r12*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*) continue ;;\n',
            'v41r14 hilog anti-recursion filter',
        )
        new_postboot = replace_once(
            new_postboot,
            '                grep -E \'outgoing transaction|incoming transaction\' "$bproc" 2>/dev/null | head -n 4 | while IFS= read -r bln; do\n'
            '                    bt="$(printf \'%s\' "$bln" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-46)"\n'
            '                    [ -n "$bt" ] && pmsg "v41r11 cmeta sbb_${bt}"\n'
            '                done\n',
            '                grep -E \'outgoing transaction|incoming transaction\' "$bproc" 2>/dev/null | head -n 4 | while IFS= read -r bln; do\n'
            '                    bt="$(printf \'%s\\n\' "$bln" | awk \'{for(i=1;i<=NF;i++){if($i=="outgoing")o="out";else if($i=="incoming")o="in";else if($i=="transaction")id=$(i+1);else if($i=="from")fr=$(i+1);else if($i=="to")to=$(i+1);else if($i=="code")cd=$(i+1)}} END{gsub(/:/,"_",id);gsub(/:/,"_",fr);gsub(/:/,"_",to);printf "%s_%s_f%s_t%s_c%s",o,id,fr,to,cd}\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-48)"\n'
            '                    [ -n "$bt" ] && pmsg "v41r11 cmeta sbb_${bt}"\n'
            '                    tpid="$(printf \'%s\\n\' "$bln" | awk \'{for(i=1;i<=NF;i++) if($i=="to"){split($(i+1),a,":"); print a[1]; exit}}\')"\n'
            '                    if [ -n "$tpid" ] && [ -r "/proc/${tpid}/comm" ]; then\n'
            '                        tcom="$(tr -cs \'A-Za-z0-9_.-\' \'_\' < "/proc/${tpid}/comm" 2>/dev/null | cut -c1-18)"\n'
            '                        twch="$(tr -cs \'A-Za-z0-9_.-\' \'_\' < "/proc/${tpid}/wchan" 2>/dev/null | cut -c1-20)"\n'
            '                        pmsg "v41r11 cmeta sbp_${tpid}_${tcom:-na}_${twch:-na}"\n'
            '                    fi\n'
            '                done\n',
            'v41r14 sceneboard binder peer pid/comm/wchan capture',
        )
        new_postboot = replace_once(
            new_postboot,
            '    # v41r11: read-only boot-completion & bootfail stage snapshot (two-stage timeout check)\n',
            '    # v41r14: one-shot read-only audio_server / audio_host / overlayfs / hilog diagnostic probe\n'
            '    if [ ! -f /run/hoa_debug/c11/aud_diag_done ]; then\n'
            '        : > /run/hoa_debug/c11/aud_diag_done 2>/dev/null || true\n'
            '        avfs="$(awk \'$2=="/vendor/etc" {print $3; exit}\' /proc/1/mounts 2>/dev/null)"\n'
            '        pmsg "v41r11 cmeta aud_vetc_${avfs:-none}"\n'
            '        for axspec in \\\n'
            '            "adir:/proc/1/root/vendor/etc/audio" \\\n'
            '            "apol:/proc/1/root/vendor/etc/audio/audio_policy_config.xml" \\\n'
            '            "acon:/proc/1/root/vendor/etc/audio/audio_concurrency_config.xml" \\\n'
            '            "apls:/proc/1/root/data/data/.pulse_dir" \\\n'
            '            "adb:/proc/1/root/data/service/el1/public/database/audio_policy_manager"; do\n'
            '            axk="${axspec%%:*}"; axp="${axspec#*:}"\n'
            '            axr=0; [ -e "$axp" ] && axr=1\n'
            '            axsz="$(stat -c \'%s\' "$axp" 2>/dev/null | tr -cd \'0-9\')"\n'
            '            axc="$(/bin/ram_xattr --getcon "$axp" 2>/dev/null | tr -cd \'A-Za-z0-9_.:-\' | awk -F: \'{if(NF>=3) print $3; else print $1}\' | cut -c1-24)"\n'
            '            pmsg "v41r11 cmeta aud_${axk}_e${axr}_s${axsz:-e}_${axc:-err}"\n'
            '        done\n'
            '        asp=""; ahp=""\n'
            '        for apf in /proc/[0-9]*/cmdline; do\n'
            '            acl="$(tr \'\\0\' \' \' < "$apf" 2>/dev/null)"\n'
            '            case "$acl" in\n'
            '                *audio_server*) apid="${apf#/proc/}"; asp="${apid%/cmdline}" ;;\n'
            '                *audio_host*) apid="${apf#/proc/}"; ahp="${apid%/cmdline}" ;;\n'
            '            esac\n'
            '        done\n'
            '        for apair in "as:${asp}" "ah:${ahp}"; do\n'
            '            apk="${apair%%:*}"; app="${apair#*:}"\n'
            '            if [ -n "$app" ] && [ -r "/proc/${app}/wchan" ]; then\n'
            '                apst="$(sed -n \'s/^State:[[:space:]]*\\([A-Za-z]\\).*/\\1/p\' "/proc/${app}/status" 2>/dev/null | head -n 1)"\n'
            '                apw="$(tr -cs \'A-Za-z0-9_.-\' \'_\' < "/proc/${app}/wchan" 2>/dev/null | cut -c1-24)"\n'
            '                pmsg "v41r11 cmeta aud_${apk}_p${app}_${apst:-x}_${apw:-na}"\n'
            '                atc=0\n'
            '                for tf in "/proc/${app}/task/"[0-9]*/wchan; do\n'
            '                    [ -r "$tf" ] || continue\n'
            '                    tw="$(tr -cs \'A-Za-z0-9_.-\' \'_\' < "$tf" 2>/dev/null | cut -c1-18)"\n'
            '                    case "$tw" in do_epoll_wait|binder_thread_read|""|0) continue ;; esac\n'
            '                    tdir="${tf%/wchan}"; tid="${tdir##*/}"\n'
            '                    tc="$(tr -cs \'A-Za-z0-9_.-\' \'_\' < "${tdir}/comm" 2>/dev/null | cut -c1-16)"\n'
            '                    pmsg "v41r11 cmeta aud_${apk}t_${tid}_${tc:-na}_${tw}"\n'
            '                    atc=$((atc + 1)); [ "$atc" -ge 8 ] && break\n'
            '                done\n'
            '                for abp in "/proc/1/root/dev/binderfs/binder_logs/proc/${app}" "/sys/kernel/debug/binder/proc/${app}"; do\n'
            '                    if [ -r "$abp" ]; then\n'
            '                        grep -E \'outgoing transaction|incoming transaction\' "$abp" 2>/dev/null | head -n 4 | while IFS= read -r abln; do\n'
            '                            abt="$(printf \'%s\\n\' "$abln" | awk \'{for(i=1;i<=NF;i++){if($i=="outgoing")o="out";else if($i=="incoming")o="in";else if($i=="transaction")id=$(i+1);else if($i=="from")fr=$(i+1);else if($i=="to")to=$(i+1);else if($i=="code")cd=$(i+1)}} END{gsub(/:/,"_",id);gsub(/:/,"_",fr);gsub(/:/,"_",to);printf "%s_%s_f%s_t%s_c%s",o,id,fr,to,cd}\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"\n'
            '                            [ -n "$abt" ] && pmsg "v41r11 cmeta aud_${apk}b_${abt}"\n'
            '                        done\n'
            '                        break\n'
            '                    fi\n'
            '                done\n'
            '            else\n'
            '                pmsg "v41r11 cmeta aud_${apk}_absent"\n'
            '            fi\n'
            '        done\n'
            '        chroot /proc/1/root /system/bin/hilog -x > /run/hoa_debug/hl_aud.txt 2>&1 || true\n'
            '        ahln="$(wc -l < /run/hoa_debug/hl_aud.txt 2>/dev/null | tr -cd \'0-9\')"\n'
            '        pmsg "v41r11 cmeta ahl_ln_${ahln:-0}"\n'
            '        grep -iE \'AudioPolicy|audio_policy|audio_server|audio_host|HoaAudioVdi|AudioGroupManager|GetNetworkIdByGroupId|GetVolumeGroupInfos|adapter primary|audio_policy_config|InitAudioPolicy|Kvstore|audio\\.primary\' /run/hoa_debug/hl_aud.txt 2>/dev/null > /run/hoa_debug/hl_aud_f.txt || true\n'
            '        ahfc="$(wc -l < /run/hoa_debug/hl_aud_f.txt 2>/dev/null | tr -cd \'0-9\')"\n'
            '        pmsg "v41r11 cmeta ahl_hits_${ahfc:-0}"\n'
            '        grep -iE \'[[:space:]][EW][[:space:]]|fail|err|null|timeout|denied|EACCES|ENOENT|READY|fallback|OnStart|Start|Init|Open|Load|Xml|Config\' /run/hoa_debug/hl_aud_f.txt 2>/dev/null | head -n 24 | while IFS= read -r aln; do\n'
            '            asl="$(printf \'%s\' "$aln" | sed \'s/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///; s/\\[[A-Za-z0-9_]*\\.[a-z]*:[0-9]*\\]//g\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-48)"\n'
            '            [ -n "$asl" ] && pmsg "v41r11 cmeta ahl_${asl}"\n'
            '        done\n'
            '        grep -E \'samgr.*(3009|3001|audio_server)|SA:3009|SA:3001\' /run/hoa_debug/hl_aud.txt 2>/dev/null | head -n 8 | while IFS= read -r sln; do\n'
            '            ssl="$(printf \'%s\' "$sln" | sed \'s/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-48)"\n'
            '            [ -n "$ssl" ] && pmsg "v41r11 cmeta asa_${ssl}"\n'
            '        done\n'
            '    fi\n'
            '    # v41r11: read-only boot-completion & bootfail stage snapshot (two-stage timeout check)\n',
            'v41r14 one-shot audio_server/audio_host/overlayfs/hilog probe',
        )
    if is_r15:
        new_postboot = replace_once(
            new_postboot,
            '            *hoa-init*|*v41r14*|*v41r13*|*v41r12*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*) continue ;;\n',
            '            *hoa-init*|*v41r15*|*v41r14*|*v41r13*|*v41r12*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*) continue ;;\n',
            'v41r15 hilog anti-recursion filter',
        )
        new_postboot = replace_once(
            new_postboot,
            'InitAudioPolicy|Kvstore|audio\\.primary',
            'InitAudioPolicy|InitAudioPolicyKvStore|audio\\.primary',
            'v41r15 tighten audio hilog filter to exclude unrelated KVStore apps',
        )
    if is_r16:
        new_postboot = replace_once(
            new_postboot,
            '            *hoa-init*|*v41r15*|*v41r14*|*v41r13*|*v41r12*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*) continue ;;\n',
            '            *hoa-init*|*v41r16*|*v41r15*|*v41r14*|*v41r13*|*v41r12*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*) continue ;;\n',
            'v41r16 hilog anti-recursion filter',
        )
    script = script[:pb_start] + new_postboot + script[pb_end:]

    # Safety invariants identical to v40 + v41-specific checks
    for term in ['mkfs', 'allow_data_format', '--rw ', 'P_DAT=', 'hmos6_data,', 'ohos_data_b',
                 'setenforce', '> /proc/sys/', 'killall ', '/data/log/warninglog',
                 'set bootevent.boot.completed', 'usb0', '--bind ::', 'tcp enable']:
        b40.check(term not in script, 'forbidden ' + term)
    b40.check(script.count('/bin/ram_data ||') == 1 and 'mount -t f2fs' not in script, 'unexpected data path')
    b40.check('/bin/exec_con u:r:hoa_androidd:s0 /bin/sh /run/hoa_debug/postboot_v41.sh' in script
              and f'insmod /{obs_ko_name}' in script
              and cil_name in script
              and ready_tag in script
              and 'start_v41r1_desktop_probe' in script
              and 'watch_v41r1_sd' in script
              and '/bin/ram_xattr --patch-egl ' in script
              and '/bin/ram_xattr --patch-libq ' not in script,
              f'missing v41{r} hooks')
    if is_r2:
        b40.check('/android/vendor/firmware_mnt/image/kiwi,' in script
                  and '${AR}/vendor/firmware_mnt/image/kiwi/amss20.bin' in script
                  and 'halium_prop_vendor:s0' in script
                  and 'fw_gate_adsp_' in script
                  and '/proc/1/root/dev/.hoa_fw' in script,
                  'missing v41r2 firmware/multiprop hooks')
    if is_r3:
        b40.check('persist_gate_mnt_' in script
                  and 'skip_adsp_missing_persist' in script
                  and 'echo enabled > /sys/class/remoteproc/remoteproc1/recovery' in script
                  and 'exec /bin/exec_con u:r:hoa_androidd:s0 /bin/hoa_touch_bridge' in script
                  and 'size=96M tmpfs /root/data/vendor/halium-nv' in script,
                  'missing v41r3 persist/touch hooks')
    if is_r4:
        b40.check("grep -q '^waffle-touchscreen$' /sys/class/input/input*/name" in script
                  and "grep -q '^touchpanel$' /sys/class/input/input*/name" in script
                  and 'postboot_exec_con done_A' in script
                  and 'cat /sys/class/input/input*/name' in script,
                  'missing v41r4 sysfs input / postboot summary hooks')
    if is_r5:
        b40.check((('st_wl_' in script and 'hoa_sm8650_nosuspend' in script) if is_r6 else 'st_htp_' in script)
                  and '/proc/sys/kernel/hung_task_panic' in script
                  and 'dt_${dpid}_' in script,
                  'missing v41r5/r6 diagnostic hooks')
    if is_r6:
        b40.check('/sys/power/wake_lock' in script and 'wakelock_ok_' in script,
                  'missing v41r6 PM wakelock guard')
    if is_r7:
        b40.check('echo s2idle > /root/sys/power/mem_sleep' in script
                  and 'u:object_r:sysfs_state:s0 /root/tmp/.hoa_xattr/.hoa-ro-power-state' in script
                  and 'bind_xattr_ro /root/tmp/.hoa_xattr/.hoa-ro-power-state /root/sys/power/state' in script
                  and 'pm_guard_wl_' in script,
                  'missing v41r7 s2idle and ro /sys/power/state guard')
    if is_r10:
        b40.check('mount --bind /proc/1/root/dev/null /proc/1/root/proc/sysrq-trigger' in script,
                  'missing v41r10 proc_2 sysrq-trigger rebind')
    if is_r11:
        b40.check('mount --bind /proc/1/root/dev/null /proc/1/root/proc/sysrq-trigger' not in script,
                  'v41r11/r12 must not blindly swallow proc_2 sysrq-trigger after stopAllServices')
        b40.check('v41r11 crit11 ' in script and 'v41r11 hinit ' in script and f'{obs_ko_name}' in script,
                  'missing v41r11/r12 crit11/hinit/kwdt hooks')
    if is_r12:
        b40.check('DoRebootExt' in script and 'SCBCrash' in script and 'FreezeDetector' in script
                  and 'faultData' in script and 'hoa_boot_events_v41r12.ko' in script,
                  'missing v41r12/r13 expanded forensic hooks')
    if is_r13:
        b40.check('/proc/1/root/data/log/faultlog/faultlogger/appfreeze-*' in script
                  and 'v41r11 cmeta fzm_' in script and 'v41r11 cmeta fzs_' in script
                  and 'v41r11 cmeta sb_p' in script and ready_tag in script,
                  'missing v41r13/r14 appfreeze stack & sceneboard wchan hooks')
    if is_r14:
        b40.check('v41r11 cmeta sbp_' in script and 'v41r11 cmeta aud_vetc_' in script
                  and 'v41r11 cmeta ahl_' in script and 'v41r11 cmeta asa_' in script
                  and ready_tag in script,
                  'missing v41r14/r15 audio/binder peer forensic hooks')
    if is_r15:
        b40.check('mount -t overlay' not in script
                  and '/root/tmp/.hoa_xattr/v_etc/audio/${ax}' in script
                  and 'v41r15_aud_pol_chk' in script
                  and 'v41r15_aud_con_chk' in script
                  and ready_tag in script,
                  'missing v41r15/r16 zero-overlayfs ext4+erofs /vendor/etc audio xattr fix')
    if is_r16:
        b40.check('v41r16_vetc_stub' in script and 'v41r16_vetc_fbind' in script
                  and '"$vsz" -le 32768' in script and 'v41r16_ready' in script,
                  'missing v41r16 >32KiB EROFS bind-mount block-budget fix')
    subprocess.run(['sh', '-n'], input=script.encode(), check=True)
    return script.encode()


def compile_helpers(directory):
    for name in ('hoa_select', 'ram_data', 'stage_con', 'prop_peek', 'ram_xattr', 'exec_con'):
        inputs = [str(SRC / (name + '.c'))]
        if name == 'ram_data':
            inputs.append(str(SRC / 'ram_metadata.c'))
        subprocess.run([str(b40.NDK / 'aarch64-linux-android30-clang'), '-static', '-Os', '-Wall', '-Wextra', '-Werror',
                        '-Wl,-z,now,-z,relro,--gc-sections', '-s', *inputs, '-o', str(directory / name)], check=True)


def make_initramfs(image, directory, rev='r1'):
    r = norm_rev(rev)
    cil_key = 'hoa_v41r3_sm8650.cil' if r in ('r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16') else ('hoa_v41r2_sm8650.cil' if r == 'r2' else 'hoa_v41r1_sm8650.cil')
    cil_src = R3_CIL if r in ('r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16') else (R2_CIL if r == 'r2' else R1_CIL)
    obs_key = (
        'hoa_boot_events_v41r12.ko' if r in ('r12', 'r13', 'r14', 'r15', 'r16') else
        ('hoa_boot_events_v41r11.ko' if r == 'r11' else
         ('hoa_boot_events_v41r9.ko' if r in ('r9', 'r10') else
          ('hoa_boot_events_v41r8.ko' if r == 'r8' else 'hoa_boot_events_v41.ko')))
    )
    obs_ko, obs_sha = (
        (OBSERVER_V41R12_KO, OBSERVER_V41R12_SHA) if r in ('r12', 'r13', 'r14', 'r15', 'r16') else
        ((OBSERVER_V41R11_KO, OBSERVER_V41R11_SHA) if r == 'r11' else
         ((OBSERVER_V41R9_KO, OBSERVER_V41R9_SHA) if r in ('r9', 'r10') else
          ((OBSERVER_V41R8_KO, OBSERVER_V41R8_SHA) if r == 'r8' else (OBSERVER_V41_KO, OBSERVER_V41_SHA))))
    )
    start, end, raw, entries = b40.archive(image)
    edits = {
        'sbin/hoa_init': v41_script(rev),
        'sbin/hoa_select': b40.arm_program('hoa_select', directory),
        'bin/ram_data': b40.arm_program('ram_data', directory),
        'hoa_blank.pages': b40.sparse(),
        obs_key: b40.observer_module(obs_ko, obs_sha),
        'bin/stage_con': b40.arm_program('stage_con', directory),
        'bin/prop_peek': b40.arm_program('prop_peek', directory),
        'bin/ram_xattr': b40.arm_program('ram_xattr', directory),
        'bin/exec_con': b40.arm_program('exec_con', directory),
        'hoa_xattr.pages': b40.sparse_xattr(),
        cil_key: cil_src.read_bytes(),
    }
    keep = [e for e in entries[:-1] if e['name'] not in ('init', 'sbin/hoa_init', 'sbin/hoa_init_hmos6')]
    out = b''.join(raw[e['start']:e['end']] for e in keep)
    for i, (name, blob) in enumerate(edits.items()):
        mode = 0o400 if name.endswith(('.pages', '.ko', '.cil')) else 0o755
        out += b40.member(name, blob, 0x412000 + i, mode)
    out += raw[entries[-1]['start']:entries[-1]['end']]
    out += bytes(-len(out) % 512)
    items = b40.parse_cpio(out)
    b40.check(len(items) == 134 and dict((e['name'], e['data']) for e in items) ==
              {**{e['name']: e['data'] for e in keep}, **edits, 'TRAILER!!!': b''}, 'cpio validation')
    return start, end, out, edits


def build(rev='r1'):
    r = norm_rev(rev)
    directory, private, names = layout(r)
    private.mkdir(mode=0o700, exist_ok=True, parents=True)
    directory.mkdir(mode=0o700, exist_ok=True, parents=True)
    b40.check(not private.is_symlink() and private.stat().st_mode & 0o077 == 0, 'unsafe destination')
    outputs = [private / name for name in names.values()]
    outputs.extend(directory / name for name in ('hoa_select', 'ram_data', 'exec_con', 'v41-init.sh', 'build_report.json'))
    b40.check(all(not p.exists() and not p.is_symlink() for p in outputs), 'refusing to overwrite existing run')
    compile_helpers(directory)
    image = b40.read_source()
    start, end, payload, edits = make_initramfs(image, directory, r)
    z = subprocess.run(['zstd', '-19', '--no-check', '--zstd=wlog=23', '-c'], input=payload, capture_output=True, check=True).stdout
    b40.check(0 < len(z) <= b40.SLOT, 'compression')
    body = image[1580:start] + z.ljust(b40.SLOT, b'\0') + struct.pack('<Q', len(z)) + image[end + 8:]
    for k, cmd in b40.ARGS.items():
        b40.check(len(cmd) < 200 and 'enforcing=' not in cmd and 'selinux=' not in cmd, 'cmdline')
        b40.save(private / names[k], image[:44] + cmd.encode().ljust(1536, b'\0') + body)
    b40.save(directory / 'v41-init.sh', edits['sbin/hoa_init'])


def verify(rev='r1'):
    r = norm_rev(rev)
    directory, private, names = layout(r)
    image = b40.read_source()
    start, end, payload, edits = make_initramfs(image, directory, r)
    report = {'source': b40.V38, 'scope': 'OFFLINE_ONLY', 'images': {}, 'entries': {k: b40.digest(v) for k, v in edits.items()}}
    b40.check((directory / 'v41-init.sh').read_bytes() == edits['sbin/hoa_init'], 'boot script mismatch')
    if r in ('r12', 'r13', 'r14', 'r15', 'r16'):
        b40.check(report['entries']['hoa_boot_events_v41r12.ko'] == OBSERVER_V41R12_SHA, f'observer v41{r} sha mismatch')
    elif r == 'r11':
        b40.check(report['entries']['hoa_boot_events_v41r11.ko'] == OBSERVER_V41R11_SHA, 'observer v41r11 sha mismatch')
    elif r in ('r9', 'r10'):
        b40.check(report['entries']['hoa_boot_events_v41r9.ko'] == OBSERVER_V41R9_SHA, f'observer v41{r} sha mismatch')
    elif r == 'r8':
        b40.check(report['entries']['hoa_boot_events_v41r8.ko'] == OBSERVER_V41R8_SHA, 'observer v41r8 sha mismatch')
    else:
        b40.check(report['entries']['hoa_boot_events_v41.ko'] == OBSERVER_V41_SHA, 'observer v41 sha mismatch')
    b40.check(b'u:r:hoa_androidd:s0' in edits['bin/exec_con'] and b'/proc/self/attr/exec' in edits['bin/exec_con'],
              'missing exec_con domain allowlist')
    if r == 'r1':
        b40.check(report['entries']['hoa_v41r1_sm8650.cil'] == b40.digest(R1_CIL.read_bytes()), 'v41r1 cil sha mismatch')
        prev = json.loads((b40.R26_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['bin/exec_con', 'hoa_boot_events_r21.ko', 'hoa_boot_events_v41.ko',
                              'hoa_v40r21_sm8650.cil', 'hoa_v41r1_sm8650.cil', 'sbin/hoa_init'],
                  f'unexpected v41r1 changes: {changed}')
        report['changed_members_vs_v40r26'] = changed
    elif r == 'r2':
        b40.check(report['entries']['hoa_v41r2_sm8650.cil'] == b40.digest(R2_CIL.read_bytes()), 'v41r2 cil sha mismatch')
        prev = json.loads((R1_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['hoa_v41r1_sm8650.cil', 'hoa_v41r2_sm8650.cil', 'sbin/hoa_init'],
                  f'unexpected v41r2 changes: {changed}')
        report['changed_members_vs_v41r1'] = changed
    elif r == 'r3':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r3 cil sha mismatch')
        prev = json.loads((R2_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['hoa_v41r2_sm8650.cil', 'hoa_v41r3_sm8650.cil', 'sbin/hoa_init'],
                  f'unexpected v41r3 changes: {changed}')
        report['changed_members_vs_v41r2'] = changed
    elif r == 'r4':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r4 cil sha mismatch')
        prev = json.loads((R3_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['sbin/hoa_init'],
                  f'unexpected v41r4 changes: {changed}')
        report['changed_members_vs_v41r3'] = changed
    elif r == 'r5':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r5 cil sha mismatch')
        prev = json.loads((R4_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['sbin/hoa_init'],
                  f'unexpected v41r5 changes: {changed}')
        report['changed_members_vs_v41r4'] = changed
    elif r == 'r6':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r6 cil sha mismatch')
        prev = json.loads((R5_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['sbin/hoa_init'],
                  f'unexpected v41r6 changes: {changed}')
        report['changed_members_vs_v41r5'] = changed
    elif r == 'r7':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r7 cil sha mismatch')
        prev = json.loads((R6_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['sbin/hoa_init'],
                  f'unexpected v41r7 changes: {changed}')
        report['changed_members_vs_v41r6'] = changed
    elif r == 'r8':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r8 cil sha mismatch')
        prev = json.loads((R7_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['hoa_boot_events_v41.ko', 'hoa_boot_events_v41r8.ko', 'sbin/hoa_init'],
                  f'unexpected v41r8 changes: {changed}')
        report['changed_members_vs_v41r7'] = changed
    elif r == 'r9':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r9 cil sha mismatch')
        prev = json.loads((R8_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['hoa_boot_events_v41r8.ko', 'hoa_boot_events_v41r9.ko', 'sbin/hoa_init'],
                  f'unexpected v41r9 changes: {changed}')
        report['changed_members_vs_v41r8'] = changed
    elif r == 'r10':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r10 cil sha mismatch')
        prev = json.loads((R9_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['sbin/hoa_init'],
                  f'unexpected v41r10 changes: {changed}')
        report['changed_members_vs_v41r9'] = changed
    elif r == 'r11':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r11 cil sha mismatch')
        prev = json.loads((R10_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['hoa_boot_events_v41r11.ko', 'hoa_boot_events_v41r9.ko', 'sbin/hoa_init'],
                  f'unexpected v41r11 changes: {changed}')
        report['changed_members_vs_v41r10'] = changed
    elif r == 'r12':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r12 cil sha mismatch')
        prev = json.loads((R11_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['hoa_boot_events_v41r11.ko', 'hoa_boot_events_v41r12.ko', 'sbin/hoa_init'],
                  f'unexpected v41r12 changes: {changed}')
        report['changed_members_vs_v41r11'] = changed
    elif r == 'r13':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r13 cil sha mismatch')
        prev = json.loads((R12_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['sbin/hoa_init'],
                  f'unexpected v41r13 changes: {changed}')
        report['changed_members_vs_v41r12'] = changed
    elif r == 'r14':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r14 cil sha mismatch')
        prev = json.loads((R13_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['sbin/hoa_init'],
                  f'unexpected v41r14 changes: {changed}')
        report['changed_members_vs_v41r13'] = changed
    elif r == 'r15':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r15 cil sha mismatch')
        prev = json.loads((R14_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['sbin/hoa_init'],
                  f'unexpected v41r15 changes: {changed}')
        report['changed_members_vs_v41r14'] = changed
    elif r == 'r16':
        b40.check(report['entries']['hoa_v41r3_sm8650.cil'] == b40.digest(R3_CIL.read_bytes()), 'v41r16 cil sha mismatch')
        prev = json.loads((R15_DIR / 'build_report.json').read_text())['entries']
        changed = sorted(k for k in set(prev) | set(report['entries']) if prev.get(k) != report['entries'].get(k))
        b40.check(changed == ['sbin/hoa_init'],
                  f'unexpected v41r16 changes: {changed}')
        report['changed_members_vs_v41r15'] = changed

    previous = None
    for k, cmd in b40.ARGS.items():
        path = private / names[k]
        b40.check(not path.is_symlink() and path.is_file() and path.stat().st_mode & 0o777 == 0o600, 'not private')
        blob = path.read_bytes()
        b40.check(blob[:44] == image[:44] and blob[44:1580] == cmd.encode().ljust(1536, b'\0') and
                  blob[1580:start] == image[1580:start] and blob[end + 8:] == image[end + 8:], 'outside approved layout')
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
            b40.check(parsed['kernel_only'] and parsed['panic_s'] == 5 and parsed['sha256'] == b40.digest(blob) and
                      parsed['cmdline'] == cmd and not parsed['has_stale_avb_footer'] and
                      'enforcing=' not in cmd and 'selinux=' not in cmd, 'header')
        report['images'][k] = {'name': path.name, 'sha256': b40.digest(blob), 'command': cmd,
                               'inspection_exit': 0, 'dry_run_exit': 0}
    report['kernel_sha256'] = b40.digest(previous[4096:4096 + 39881216])
    if r in ('r11', 'r12', 'r13', 'r14', 'r15', 'r16'):
        report['raw_kernel_without_initramfs_sha256'] = b40.digest(
            previous[4096:start] + previous[end + 8:4096 + 39881216]
        )
    report['zstd_size'] = struct.unpack_from('<Q', previous, end)[0]
    return report


if __name__ == '__main__':
    allowed = ('--build-r1', '--verify-r1', '--build-r2', '--verify-r2',
               '--build-r3', '--verify-r3', '--build-r4', '--verify-r4',
               '--build-r5', '--verify-r5', '--build-r6', '--verify-r6',
               '--build-r7', '--verify-r7', '--build-r8', '--verify-r8',
               '--build-r9', '--verify-r9', '--build-r10', '--verify-r10',
               '--build-r11', '--verify-r11', '--build-r12', '--verify-r12',
               '--build-r13', '--verify-r13', '--build-r14', '--verify-r14',
               '--build-r15', '--verify-r15', '--build-r16', '--verify-r16')
    b40.check(len(sys.argv) == 2 and sys.argv[1] in allowed, 'specify --build-r1..r16|--verify-r1..r16')
    arg = sys.argv[1]
    rev = arg.split('-')[-1]
    writing = arg.startswith('--build')
    record = layout(rev)[0] / 'build_report.json'
    if writing:
        build(rev)
    report = verify(rev)
    if writing:
        b40.save(record, (json.dumps(report, indent=2) + '\n').encode())
    else:
        b40.check(json.loads(record.read_text()) == report, 'report mismatch')
    print(json.dumps(report, indent=2))
