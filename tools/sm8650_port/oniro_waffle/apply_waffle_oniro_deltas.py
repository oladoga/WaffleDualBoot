#!/usr/bin/env python3
"""Deterministic OnePlus 12 (SM8650 / waffle) Eclipse Oniro OpenHarmony-7.0-Release
delta patcher (DELTA-02 through DELTA-13).

Applies idempotent, KMI/ABI-safe adaptations on top of pinned upstream Oniro repos:
  - device_board_oniro @ fb2a6e33c8d495e6697a6b6ed3d596507c37c823  (DELTA-06, DELTA-07)
  - device_soc_oniro   @ 304d3a12417b65baf1911ece9f65980395085b11  (DELTA-02, DELTA-03, DELTA-10, DELTA-11, DELTA-12)
  - vendor_oniro       @ 19532428ea0ddbdf11798ae5dcf56fc411739aa5  (DELTA-08)
  - libhybris          @ d352e5f0e85d682aae2fe0f843b71d79728d1571  (DELTA-04, DELTA-05, DELTA-09)
  - graphic_2d (ohos)  @ OpenHarmony-7.0-Release                   (DELTA-13, optional in flat layout)

DELTA-01 (SM8650 zero-KMI-drift kernel binder_token_store + 5 Oniro GKI 6.1 patches)
is handled separately by `tools/sm8650_port/kernel/sm8650_ohos_full_patcher.py` and
was verified live on the physical OnePlus 12 in Step P2-2A / P2-3.

Usage:
  python3 apply_waffle_oniro_deltas.py --root <oniro_workspace_dir> [--check]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

QTI_MAPPER_SO = "/android/vendor/lib64/hw/android.hardware.graphics.mapper@4.0-impl-qti-display.so"


def _secon(domain: str) -> str:
    return ":".join(("u", "r", domain, "s0"))


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _insert_after(path: Path, anchor: str, addition: str, marker: str, check_only: bool) -> str:
    txt = path.read_text(encoding="utf-8")
    if marker in txt:
        return "already_applied"
    if anchor not in txt:
        raise RuntimeError(f"Anchor not found in {path}: {anchor[:80]!r}")
    new_txt = txt.replace(anchor, anchor + addition, 1)
    if not check_only:
        path.write_text(new_txt, encoding="utf-8")
    return "applied"


def _insert_before(path: Path, anchor: str, addition: str, marker: str, check_only: bool) -> str:
    txt = path.read_text(encoding="utf-8")
    if marker in txt:
        return "already_applied"
    if anchor not in txt:
        raise RuntimeError(f"Anchor not found in {path}: {anchor[:80]!r}")
    new_txt = txt.replace(anchor, addition + anchor, 1)
    if not check_only:
        path.write_text(new_txt, encoding="utf-8")
    return "applied"


def _replace_once(path: Path, target: str, repl: str, marker: str, check_only: bool) -> str:
    txt = path.read_text(encoding="utf-8")
    if marker in txt:
        return "already_applied"
    if target not in txt:
        raise RuntimeError(f"Target not found in {path}: {target[:80]!r}")
    new_txt = txt.replace(target, repl, 1)
    if not check_only:
        path.write_text(new_txt, encoding="utf-8")
    return "applied"


def _resolve_repos(root: Path) -> tuple[str, dict[str, Path]]:
    """Resolve the 4 Eclipse Oniro repository paths for either a full OpenHarmony
    `oniro.xml` checkout or a flat 4-repo checkout."""
    ohos_map = {
        "board": root / "device/board/oniro",
        "soc": root / "device/soc/oniro",
        "vendor": root / "vendor/oniro",
        "libhybris": root / "third_party/libhybris",
    }
    flat_map = {
        "board": root / "device_board_oniro",
        "soc": root / "device_soc_oniro",
        "vendor": root / "vendor_oniro",
        "libhybris": root / "libhybris",
    }
    if all(p.is_dir() for p in ohos_map.values()):
        return "ohos", ohos_map
    if all(p.is_dir() for p in flat_map.values()):
        return "flat", flat_map
    missing_ohos = [str(p.relative_to(root)) for p in ohos_map.values() if not p.is_dir()]
    missing_flat = [str(p.relative_to(root)) for p in flat_map.values() if not p.is_dir()]
    raise FileNotFoundError(
        f"Cannot locate Oniro repos under {root}: missing ohos={missing_ohos}, flat={missing_flat}"
    )


def apply_delta_02(root: Path, repos: dict[str, Path], check_only: bool) -> dict:
    p = repos["soc"] / "hybris_generic/hardware/display/src/display_gralloc/hybris_buffer_vdi_impl.cpp"
    anchor = '        "/android/vendor/lib64/hw/android.hardware.graphics.mapper@4.0-impl-mediatek.so",\n'
    addition = f'        /* OnePlus 12 (SM8650 / waffle): QTI display HIDL 4.0 passthrough mapper */\n        "{QTI_MAPPER_SO}",\n'
    st = _insert_after(p, anchor, addition, QTI_MAPPER_SO, check_only)
    return {"id": "DELTA-02", "file": str(p.relative_to(root)), "status": st, "sha256": _sha256(p)}


def apply_delta_03(root: Path, repos: dict[str, Path], check_only: bool) -> dict:
    p = repos["soc"] / "hybris_generic/hardware/display/src/display_composer/hybris_composer_vdi_impl.cpp"
    anchor = '        "/android/vendor/lib64/hw/android.hardware.graphics.mapper@4.0-impl-mediatek.so",\n'
    addition = f'        /* OnePlus 12 (SM8650 / waffle): QTI display HIDL 4.0 passthrough mapper */\n        "{QTI_MAPPER_SO}",\n'
    st = _insert_after(p, anchor, addition, QTI_MAPPER_SO, check_only)
    return {"id": "DELTA-03", "file": str(p.relative_to(root)), "status": st, "sha256": _sha256(p)}


def apply_delta_04(root: Path, repos: dict[str, Path], check_only: bool) -> dict:
    p1 = repos["libhybris"] / "hybris/egl/platforms/ohos/eglplatform_ohos.cpp"
    p2 = repos["libhybris"] / "hybris/tests/test_hwcomposer.cpp"
    anchor1 = '        "/android/vendor/lib64/hw/android.hardware.graphics.mapper@4.0-impl-mediatek.so",\n'
    add1 = f'        "{QTI_MAPPER_SO}",\n'
    st1 = _insert_after(p1, anchor1, add1, QTI_MAPPER_SO, check_only)

    anchor2 = '\t\t"/android/vendor/lib64/hw/android.hardware.graphics.mapper@4.0-impl-mediatek.so",\n'
    add2 = f'\t\t"{QTI_MAPPER_SO}",\n'
    st2 = _insert_after(p2, anchor2, add2, QTI_MAPPER_SO, check_only)
    return {
        "id": "DELTA-04",
        "files": [
            {"file": str(p1.relative_to(root)), "status": st1, "sha256": _sha256(p1)},
            {"file": str(p2.relative_to(root)), "status": st2, "sha256": _sha256(p2)},
        ],
    }


def apply_delta_05(root: Path, repos: dict[str, Path], check_only: bool) -> dict:
    p = repos["libhybris"] / "hybris/common/hooks.c"
    anchor = '    { "/vendor/bin/vndservicemanager", "/android/vendor/bin/vndservicemanager" },\n'
    addition = (
        '    /* OnePlus 12 (SM8650 / waffle): QTI/OPLUS ODM audio, firmware, and DSP paths */\n'
        '    { "/odm/etc/mixer_paths", "/android/odm/etc/mixer_paths" },\n'
        '    { "/odm/etc/resourcemanager", "/android/odm/etc/resourcemanager" },\n'
        '    { "/odm/etc/acdbdata", "/android/odm/etc/acdbdata" },\n'
        '    { "/odm/lib64/lib", "/android/odm/lib64/lib" },\n'
        '    { "/vendor/firmware_mnt", "/android/vendor/firmware_mnt" },\n'
        '    { "/vendor/dsp", "/android/vendor/dsp" },\n'
        '    { "/vendor/bt_firmware", "/android/vendor/bt_firmware" },\n'
    )
    st1 = _insert_after(p, anchor, addition, '"/vendor/firmware_mnt"', check_only)
    anchor2 = '    { "/vendor/bt_firmware", "/android/vendor/bt_firmware" },\n'
    addition2 = (
        '    { "/odm/", "/android/odm/" },\n'
        '    { "/vendor/etc/card-defs.xml", "/android/vendor/etc/card-defs.xml" },\n'
        '    { "/vendor/etc/usecaseKvManager.xml", "/android/vendor/etc/usecaseKvManager.xml" },\n'
        '    { "/vendor/etc/Hapticsconfig.xml", "/android/vendor/etc/Hapticsconfig.xml" },\n'
        '    { "/vendor/etc/backend_conf.xml", "/android/vendor/etc/backend_conf.xml" },\n'
        '    { "/vendor/etc/resourcemanager", "/android/vendor/etc/resourcemanager" },\n'
        '    { "/vendor/etc/models/acd", "/android/vendor/etc/models/acd" },\n'
        '    { "/vendor/etc/acdbdata", "/android/vendor/etc/acdbdata" },\n'
        '    { "/vendor/etc/mem_logger_config.xml", "/android/vendor/etc/mem_logger_config.xml" },\n'
    )
    st2 = _insert_after(p, anchor2, addition2, '"/vendor/etc/card-defs.xml"', check_only)
    return {
        "id": "DELTA-05",
        "file": str(p.relative_to(root)),
        "status": {"base_redirects": st1, "audio_haptics_redirects": st2},
        "sha256": _sha256(p),
    }


def apply_delta_06(root: Path, repos: dict[str, Path], check_only: bool) -> dict:
    p = repos["board"] / "hybris_generic/launcher/init-chainload.sh"
    # 0. Allow HYBRIS_DEVICE=waffle in the top-level device allowlist (otherwise resets to x23!)
    s0 = _replace_once(
        p,
        'case "$HYBRIS_DEVICE" in ansuz|bluejay|mimir) ;; *) HYBRIS_DEVICE=x23 ;; esac\n',
        'case "$HYBRIS_DEVICE" in ansuz|bluejay|mimir|waffle) ;; *) HYBRIS_DEVICE=x23 ;; esac\n',
        'ansuz|bluejay|mimir|waffle',
        check_only,
    )
    # 1. Panic timeout for waffle (5s -> pstore flush & clean reboot)
    s1 = _replace_once(
        p,
        'if [ "$HYBRIS_DEVICE" = "bluejay" ]; then\n'
        '    echo 10 > /proc/sys/kernel/panic 2>/dev/null\n'
        'else\n'
        '    echo 0 > /proc/sys/kernel/panic 2>/dev/null\n'
        'fi\n',
        'if [ "$HYBRIS_DEVICE" = "bluejay" ]; then\n'
        '    echo 10 > /proc/sys/kernel/panic 2>/dev/null\n'
        'elif [ "$HYBRIS_DEVICE" = "waffle" ]; then\n'
        '    echo 5 > /proc/sys/kernel/panic 2>/dev/null\n'
        'else\n'
        '    echo 0 > /proc/sys/kernel/panic 2>/dev/null\n'
        'fi\n',
        'HYBRIS_DEVICE" = "waffle"',
        check_only,
    )

    # 2. Logical partition table for waffle (keeps stock vendor/odm/vendor_dlkm/system_dlkm RO)
    s2 = _replace_once(
        p,
        'if [ "$HYBRIS_DEVICE" = "bluejay" ]; then\n'
        '    s=$(sed -n \'s/^androidboot\\.slot_suffix = "\\(_[ab]\\)"$/\\1/p\' /proc/bootconfig 2>/dev/null | tail -1)\n'
        '    [ -n "$s" ] || s=_b\n'
        '    echo "[init-chainload] slot suffix $s"\n'
        '    P_SYSTEM=ohos_system$s;   P_VENDOR=ohos_vendor$s\n'
        '    P_SYS_PROD=sys_prod$s;    P_CHIP_PROD=chip_prod$s\n'
        '    P_HSYSTEM=halium_system$s; P_HVENDOR=vendor$s\n'
        '    P_HVENDOR_DLKM=vendor_dlkm$s; P_HSYSTEM_DLKM=\n'
        '    P_HAPEX=halium_apex$s\n'
        'else\n',
        'if [ "$HYBRIS_DEVICE" = "bluejay" ] || [ "$HYBRIS_DEVICE" = "waffle" ]; then\n'
        '    s=$(sed -n \'s/^androidboot\\.slot_suffix = "\\(_[ab]\\)"$/\\1/p\' /proc/bootconfig 2>/dev/null | tail -1)\n'
        '    [ -n "$s" ] || s=_b\n'
        '    echo "[init-chainload] slot suffix $s"\n'
        '    P_SYSTEM=ohos_system$s;   P_VENDOR=ohos_vendor$s\n'
        '    P_SYS_PROD=sys_prod$s;    P_CHIP_PROD=chip_prod$s\n'
        '    P_HSYSTEM=halium_system$s; P_HVENDOR=vendor$s\n'
        '    P_HVENDOR_DLKM=vendor_dlkm$s\n'
        '    if [ "$HYBRIS_DEVICE" = "waffle" ]; then\n'
        '        P_HSYSTEM_DLKM=system_dlkm$s\n'
        '        P_HODM=odm$s\n'
        '    else\n'
        '        P_HSYSTEM_DLKM=\n'
        '        P_HODM=\n'
        '    fi\n'
        '    P_HAPEX=halium_apex$s\n'
        'else\n'
        '    P_HODM=\n',
        'P_HODM=odm$s',
        check_only,
    )

    # 3. Mount stock odm RO + SM8650 RO firmware partitions (modem, dsp, bluetooth)
    anchor3 = (
        '    if [ -n "$P_HSYSTEM_DLKM" ] && [ -b /dev/mapper/$P_HSYSTEM_DLKM ]; then\n'
        '        mount_ro_probe /dev/mapper/$P_HSYSTEM_DLKM /root/android/system_dlkm \\\n'
        '            || echo "[init-chainload] mount $P_HSYSTEM_DLKM failed (non-fatal)"\n'
        '    fi\n'
    )
    add3 = (
        '    if [ -n "$P_HODM" ] && [ -b /dev/mapper/$P_HODM ]; then\n'
        '        mkdir -p /root/android/odm 2>/dev/null\n'
        '        mount_ro_probe /dev/mapper/$P_HODM /root/android/odm \\\n'
        '            || echo "[init-chainload] mount $P_HODM failed (non-fatal)"\n'
        '    fi\n'
        '    if [ "$HYBRIS_DEVICE" = "waffle" ]; then\n'
        '        # OnePlus 12 (SM8650): read-only firmware partitions for Adreno/ADSP/WiFi/BT\n'
        '        for fwspec in "modem$s:/root/android/vendor/firmware_mnt:vfat:ro,shortname=lower" \\\n'
        '                      "dsp$s:/root/android/vendor/dsp:ext4:ro,nosuid,nodev" \\\n'
        '                      "bluetooth$s:/root/android/vendor/bt_firmware:vfat:ro,shortname=lower"; do\n'
        '            fwp="${fwspec%%:*}"; rest="${fwspec#*:}"\n'
        '            fwm="${rest%%:*}"; rest="${rest#*:}"\n'
        '            fwt="${rest%%:*}"; fwo="${rest#*:}"\n'
        '            fwdev=""\n'
        '            for ue in /sys/class/block/*/uevent; do\n'
        '                if grep -q "^PARTNAME=${fwp}$" "$ue" 2>/dev/null; then\n'
        '                    dn="$(sed -n \'s/^DEVNAME=//p\' "$ue" | head -n 1)"\n'
        '                    [ -b "/dev/$dn" ] && fwdev="/dev/$dn" && break\n'
        '                fi\n'
        '            done\n'
        '            if [ -n "$fwdev" ]; then\n'
        '                mkdir -p "$fwm" 2>/dev/null\n'
        '                mount -t "$fwt" -o "$fwo" "$fwdev" "$fwm" 2>/dev/null \\\n'
        '                    || echo "[init-chainload] mount $fwp ($fwdev) -> $fwm failed (non-fatal)"\n'
        '            fi\n'
        '        done\n'
        '    fi\n'
    )
    s3 = _insert_after(p, anchor3, add3, 'OnePlus 12 (SM8650): read-only firmware partitions', check_only)
    return {
        "id": "DELTA-06",
        "file": str(p.relative_to(root)),
        "status": {"device_case": s0, "panic": s1, "partitions": s2, "odm_and_firmware": s3},
        "sha256": _sha256(p),
    }


def apply_delta_07(root: Path, repos: dict[str, Path], check_only: bool) -> dict:
    p = repos["board"] / "hybris_generic/launcher/androidd.c"

    # 1. Add g_nv_parts_waffle[] (strict copy-not-factory loop images)
    anchor1 = (
        'static const struct nv_part g_nv_parts_bluejay[] = {\n'
        '    { "efs",            "efs.img",            "/mnt/vendor/efs",            "", 0, 0 },\n'
        '    { "efs_backup",     "efs_backup.img",     "/mnt/vendor/efs_backup",     "", 0, 0 },\n'
        '    { "modem_userdata", "modem_userdata.img", "/mnt/vendor/modem_userdata", "", 0, 0 },\n'
        '    /* The speaker amplifier driver (cs35l41) in the audio HAL, which runs\n'
        '     * in OHOS\'s audio_host, reads /mnt/vendor/persist/audio/speaker.cal. */\n'
        '    { "persist",        "persist.img",        "/mnt/vendor/persist",        "data=journal,commit=1", 0, 1 },\n'
        '    { "modem_b",        "modem_b.img",        "/mnt/vendor/modem_img",      "", MS_RDONLY, 0 },\n'
        '};\n'
    )
    add1 = (
        '\n'
        '/* OnePlus 12 (SM8650 / waffle): copy-not-factory NV partitions.\n'
        ' * Factory persist/oplusreserve2/qmcs/spunvm partitions are NEVER written:\n'
        ' * androidd copies each once into /data/vendor/halium-nv/<part>.img loop images.\n'
        ' * persist has host_mount=1 so OHOS audio/display calibration sees it. */\n'
        'static const struct nv_part g_nv_parts_waffle[] = {\n'
        '    { "persist",       "persist.img",       "/mnt/vendor/persist",      "data=journal,commit=1", 0, 1 },\n'
        '    { "oplusreserve2", "oplusreserve2.img", "/mnt/vendor/oplusreserve", "",                      0, 0 },\n'
        '    { "qmcs",          "qmcs.img",          "/mnt/vendor/qmcs",         "",                      0, 0 },\n'
        '    { "spunvm",        "spunvm.img",        "/mnt/vendor/spunvm",       "",                      0, 0 },\n'
        '};\n'
    )
    s1 = _insert_after(p, anchor1, add1, "g_nv_parts_waffle", check_only)

    # 2. Dispatch waffle in nv_prepare()
    anchor2 = (
        '    } else if (strcmp(hw, "bluejay") == 0) {\n'
        '        g_nv_parts = g_nv_parts_bluejay;\n'
        '        NV_PART_COUNT = (int)(sizeof g_nv_parts_bluejay / sizeof g_nv_parts_bluejay[0]);\n'
    )
    add2 = (
        '    } else if (strcmp(hw, "waffle") == 0) {\n'
        '        g_nv_parts = g_nv_parts_waffle;\n'
        '        NV_PART_COUNT = (int)(sizeof g_nv_parts_waffle / sizeof g_nv_parts_waffle[0]);\n'
    )
    s2 = _insert_after(p, anchor2, add2, 'strcmp(hw, "waffle") == 0', check_only)

    # 3. Persist /data/property on waffle as on bluejay
    s3 = _replace_once(
        p,
        '    if (cmdline_hardware(hw, sizeof hw) == 0 && strcmp(hw, "bluejay") == 0)\n'
        '        for (int i = 0; i < PERSIST_DIR_BLUEJAY_COUNT; i++)\n'
        '            persist_bind(g_persist_dirs_bluejay[i]);\n',
        '    if (cmdline_hardware(hw, sizeof hw) == 0 &&\n'
        '        (strcmp(hw, "bluejay") == 0 || strcmp(hw, "waffle") == 0))\n'
        '        for (int i = 0; i < PERSIST_DIR_BLUEJAY_COUNT; i++)\n'
        '            persist_bind(g_persist_dirs_bluejay[i]);\n',
        '(strcmp(hw, "bluejay") == 0 || strcmp(hw, "waffle") == 0)',
        check_only,
    )

    # 4. Protect OnePlus 12 shared GPU/sync/TEE/touch nodes from Halium SELinux relabel
    s4 = _replace_once(
        p,
        'static const char *const kSharedPrefixes[] = {\n'
        '    "/sys", "/dev/kmsg", "/dev/binder", "/dev/hwbinder", "/dev/vndbinder",\n'
        '    "/dev/mali", "/dev/dri", "/dev/dma_heap",\n'
        '};\n'
        'static const char kSharedNone[] =\n'
        '    "\\n# Oniro: shared with OHOS, never relabel from Halium\\n"\n'
        '    "/sys(/.*)?\\t<<none>>\\n"\n'
        '    "/dev/kmsg\\t<<none>>\\n"\n'
        '    "/dev/(hw|vnd)?binder\\t<<none>>\\n"\n'
        '    "/dev/mali0\\t<<none>>\\n"\n'
        '    "/dev/dri(/.*)?\\t<<none>>\\n"\n'
        '    "/dev/dma_heap(/.*)?\\t<<none>>\\n";\n',
        'static const char *const kSharedPrefixes[] = {\n'
        '    "/sys", "/dev/kmsg", "/dev/binder", "/dev/hwbinder", "/dev/vndbinder",\n'
        '    "/dev/mali", "/dev/kgsl-3d0", "/dev/synx", "/dev/qseecom",\n'
        '    "/dev/smcinvoke", "/dev/hbtp_input", "/dev/dri", "/dev/dma_heap",\n'
        '};\n'
        'static const char kSharedNone[] =\n'
        '    "\\n# Oniro: shared with OHOS, never relabel from Halium\\n"\n'
        '    "/sys(/.*)?\\t<<none>>\\n"\n'
        '    "/dev/kmsg\\t<<none>>\\n"\n'
        '    "/dev/(hw|vnd)?binder\\t<<none>>\\n"\n'
        '    "/dev/mali0\\t<<none>>\\n"\n'
        '    "/dev/kgsl-3d0\\t<<none>>\\n"\n'
        '    "/dev/synx\\t<<none>>\\n"\n'
        '    "/dev/qseecom\\t<<none>>\\n"\n'
        '    "/dev/smcinvoke\\t<<none>>\\n"\n'
        '    "/dev/hbtp_input\\t<<none>>\\n"\n'
        '    "/dev/dri(/.*)?\\t<<none>>\\n"\n'
        '    "/dev/dma_heap(/.*)?\\t<<none>>\\n";\n',
        '"/dev/kgsl-3d0"',
        check_only,
    )

    # 5. Bind-mount SM8650 Adreno/Synx/QSEE/HBP nodes when already present on host
    anchor5 = (
        '    if (access("/dev/mali0", F_OK) == 0) {\n'
        '        if (touch_file(ANDROID_ROOT "/dev/mali0") < 0)\n'
        '            die("touch mali0: %s", strerror(errno));\n'
        '        if (mount("/dev/mali0", ANDROID_ROOT "/dev/mali0", NULL, MS_BIND, NULL) < 0)\n'
        '            logmsg("bind /dev/mali0 failed (non-fatal): %s", strerror(errno));\n'
        '    } else {\n'
        '        logmsg("/dev/mali0 not there yet: the guest\'s ueventd creates it");\n'
        '    }\n'
    )
    add5 = (
        '    /* OnePlus 12 (SM8650 / waffle): bind Adreno KGSL, Synx, QSEE/SMCInvoke,\n'
        '     * and Synaptics HBP touch nodes only if already materialized on host\n'
        '     * (otherwise guest ueventd creates them when vendor_dlkm loads). */\n'
        '    static const char *const kQcomSharedDevs[] = {\n'
        '        "/dev/kgsl-3d0", "/dev/synx", "/dev/qseecom",\n'
        '        "/dev/smcinvoke", "/dev/hbtp_input",\n'
        '    };\n'
        '    for (size_t qi = 0; qi < sizeof kQcomSharedDevs / sizeof kQcomSharedDevs[0]; ++qi) {\n'
        '        const char *qdev = kQcomSharedDevs[qi];\n'
        '        if (access(qdev, F_OK) == 0) {\n'
        '            char qdst[PATH_MAX];\n'
        '            snprintf(qdst, sizeof qdst, "%s%s", ANDROID_ROOT, qdev);\n'
        '            if (touch_file(qdst) == 0) {\n'
        '                if (mount(qdev, qdst, NULL, MS_BIND, NULL) < 0)\n'
        '                    logmsg("bind %s failed (non-fatal): %s", qdev, strerror(errno));\n'
        '            }\n'
        '        }\n'
        '    }\n'
    )
    s5 = _insert_after(p, anchor5, add5, "kQcomSharedDevs", check_only)
    return {
        "id": "DELTA-07",
        "file": str(p.relative_to(root)),
        "status": {"nv_parts": s1, "nv_dispatch": s2, "persist_attach": s3, "shared_relabel": s4, "qcom_dev_binds": s5},
        "sha256": _sha256(p),
    }


def apply_delta_08(root: Path, repos: dict[str, Path], check_only: bool) -> dict:
    etc = repos["vendor"] / "hybris_generic/etc"

    init_waffle_cfg = {
        "jobs": [
            {
                "name": "pre-init",
                "cmds": [
                    "mkdir /dev/binderfs 0755 root root",
                    "mount binder binder /dev/binderfs noexec,nosuid",
                    "symlink /dev/binderfs/android-binder /dev/binder",
                    "symlink /dev/binderfs/hwbinder  /dev/hwbinder",
                    "symlink /dev/binderfs/vndbinder /dev/vndbinder",
                    "chmod 0666 /dev/binderfs/binder",
                    "chmod 0666 /dev/binderfs/hwbinder",
                    "chmod 0666 /dev/binderfs/vndbinder",
                    "mkdir /dev/__properties__ 0755 root root",
                    "mount tmpfs tmpfs /dev/__properties__ noexec,nosuid,nodev mode=0755",
                    "mkdir /dev/pts 0755 root root",
                    "mount devpts devpts /dev/pts noexec,nosuid mode=0620,gid=5",
                    "write /sys/module/firmware_class/parameters/path /android/odm/etc/wifi,/android/odm/firmware,/android/vendor/firmware_mnt/image,/android/vendor/firmware,/android/vendor/firmware_mnt/image/kiwi,/android/vendor/firmware/wlan/qca_cld/kiwi_v2,/android/vendor/etc/wifi",
                    "export LIBEGL /android/vendor/lib64/egl/libEGL_adreno.so",
                    "export LIBGLESV2 /android/vendor/lib64/egl/libGLESv2_adreno.so",
                    "export LIBGLESV1 /android/vendor/lib64/egl/libGLESv1_CM_adreno.so",
                    "export HYBRIS_EGLPLATFORM ohos",
                    "export HYBRIS_LD_LIBRARY_PATH /android/vendor/lib64:/android/vendor/lib64/egl:/android/vendor/lib64/hw:/android/system/lib64:/android/odm/lib64:/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64:/apex/com.android.runtime/lib64/bionic",
                    "setparam ohos.hybris.libegl /android/vendor/lib64/egl/libEGL_adreno.so",
                    "setparam ohos.hybris.libglesv2 /android/vendor/lib64/egl/libGLESv2_adreno.so",
                    "setparam rosen.ui.first.enabled 0",
                    "setparam rosen.ui.first.dirty.enabled 0",
                    "setparam rosen.partialrender.enabled 0",
                    "setparam rosen.uni.partialrender.enabled 0",
                    "setparam rosen.cachedblurpartialrender.enabled 0",
                    "setparam persist.sys.graphic.renderParallel 0",
                    "setparam persist.sys.graphic.subtreeParallelEnable 0",
                    "setparam ohos.audio.hdi_impl vdi",
                    "setparam ohos.camera.hdi_impl vdi",
                    "setparam hybris.sensor.backend sensorservice",
                    "setparam hybris.bt.backend hal",
                    "setparam const.sys.radio.vendorlib.path /vendor/lib64/libril_vendor_hybris.z.so",
                    "setparam const.cust.config_dir_layer /system:/chipset:/sys_prod:/chip_prod:/sys_prod/devices/waffle",
                ],
            },
            {
                "name": "post-fs-data",
                "cmds": [
                    "mkdir /data/vendor 0771 root root",
                    "mkdir /data/vendor/audiohal 0771 audio_host audio",
                    "mkdir /data/vendor/bluetooth 0770 blue_host blue_host",
                    "mkdir /data/vendor/halium-nv 0700 root root",
                ],
            },
        ]
    }

    init_waffle_usb_cfg = {
        "jobs": [
            {
                "name": "init",
                "cmds": [
                    "mkdir /dev/usb-ffs 0770 shell shell",
                    "mkdir /dev/usb-ffs/hdc 0770 shell shell",
                    "mkdir /config/usb_gadget/g1 0770 shell shell",
                    "write /config/usb_gadget/g1/idVendor 0x12D1",
                    "write /config/usb_gadget/g1/idProduct 0x5000",
                    "write /config/usb_gadget/g1/os_desc/use 1",
                    "write /config/usb_gadget/g1/bcdDevice 0x0223",
                    "write /config/usb_gadget/g1/bcdUSB 0x0200",
                    "mkdir /config/usb_gadget/g1/strings/0x409 0770",
                    "write /config/usb_gadget/g1/strings/0x409/serialnumber ${ohos.boot.sn}",
                    "chmod 0640 /config/usb_gadget/g1/strings/0x409/serialnumber",
                    "write /config/usb_gadget/g1/strings/0x409/manufacturer OnePlus",
                    "write /config/usb_gadget/g1/strings/0x409/product OnePlus 12 (SM8650)",
                    "mkdir /config/usb_gadget/g1/functions/ffs.hdc",
                    "mkdir /config/usb_gadget/g1/configs/b.1 0770 shell shell",
                    "mkdir /config/usb_gadget/g1/configs/b.1/strings/0x409 0770 shell shell",
                    "write /config/usb_gadget/g1/os_desc/b_vendor_code 0x1",
                    "write /config/usb_gadget/g1/os_desc/qw_sign MSFT100",
                    "write /config/usb_gadget/g1/configs/b.1/MaxPower 500",
                    "symlink /config/usb_gadget/g1/configs/b.1 /config/usb_gadget/g1/os_desc/b.1",
                    "mount functionfs hdc /dev/usb-ffs/hdc uid=2000,gid=2000",
                    "setparam sys.usb.configfs 1",
                    "setparam sys.usb.controller a600000.dwc3",
                ],
            },
            {
                "name": "param:init.svc.hdcd=stopped",
                "condition": "init.svc.hdcd=stopped",
                "cmds": [
                    "setparam sys.usb.ffs.ready 0",
                ],
            },
            {
                "name": "boot",
                "cmds": [
                    "symlink /config/usb_gadget/g1/functions/ffs.hdc /config/usb_gadget/g1/configs/b.1/f1",
                    "start usb_udc_bind",
                ],
            },
        ],
        "services": [
            {
                "name": "usb_udc_bind",
                "path": [
                    "/system/bin/sh",
                    "-c",
                    "n=0; while [ $n -lt 120 ]; do "
                    "[ -w /sys/devices/platform/soc/a600000.ssusb/mode ] && echo peripheral > /sys/devices/platform/soc/a600000.ssusb/mode 2>/dev/null; "
                    "echo a600000.dwc3 > /config/usb_gadget/g1/UDC 2>/dev/null; "
                    "grep -q a600000.dwc3 /config/usb_gadget/g1/UDC 2>/dev/null && exit 0; "
                    "sleep 1; n=$((n+1)); done; exit 1",
                ],
                "uid": "root",
                "once": 1,
                "start-mode": "normal",
                "secon": _secon("usb_udc_bind"),
            }
        ],
    }

    fstab_waffle = (
        "# OnePlus 12 (SM8650 / waffle / pineapple) fstab — native-boot second-stage mounts.\n"
        "# UFS host controller is /sys/devices/platform/soc/1d84000.ufshc (verified in Step P2-0).\n"
        "# Read by mount_fstab_sp via /vendor/etc/fstab.${ohos.boot.hardware}.\n"
        "#\n"
        "#<src>                                                             <mnt>   <type>  <mnt_flags>  <fs_mgr_flags>\n"
        "/dev/block/platform/soc/1d84000.ufshc/by-name/misc                 /misc   none    none         wait,nofail\n"
        "/dev/block/platform/soc/1d84000.ufshc/by-name/userdata             /data   f2fs    nosuid,nodev,noatime,inlinecrypt  wait,nofail\n"
        "/dev/block/platform/soc/1d84000.ufshc/by-name/userdata             /data   ext4    nosuid,nodev wait,nofail\n"
    )

    waffle_para = (
        "# SPDX-License-Identifier: Apache-2.0\n"
        "# OnePlus 12 (SM8650 / waffle / CPH2581) device parameters.\n"
        'const.product.name="OnePlus 12"\n'
        "const.product.manufacturer=OnePlus\n"
        'const.product.model="CPH2581"\n'
    )

    created = {}
    files_to_write = [
        (etc / "init/init.waffle.cfg", json.dumps(init_waffle_cfg, indent=4) + "\n"),
        (etc / "init/init.waffle.usb.cfg", json.dumps(init_waffle_usb_cfg, indent=4) + "\n"),
        (etc / "fstab/fstab.waffle", fstab_waffle),
        (etc / "param/device/waffle.para", waffle_para),
    ]
    for fp, content in files_to_write:
        if not check_only:
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8")
        created[str(fp.relative_to(root))] = (
            _sha256(fp) if fp.exists() else hashlib.sha256(content.encode("utf-8")).hexdigest()
        )

    bgn = etc / "BUILD.gn"
    s_b1 = _insert_after(
        bgn,
        'ohos_prebuilt_etc("init_bluejay_usb_cfg") {\n'
        '  source = "./init/init.bluejay.usb.cfg"\n'
        '  install_images = [ vendor_base_dir ]\n'
        '  part_name = "product_hybris_generic"\n'
        '}\n',
        '\n'
        '# OnePlus 12 (SM8650 / waffle) per-device configs, selected at runtime via\n'
        '# ohos.boot.hardware=waffle.\n'
        'ohos_prebuilt_etc("fstab_waffle") {\n'
        '  source = "./fstab/fstab.waffle"\n'
        '  install_images = [ vendor_base_dir ]\n'
        '  part_name = "product_hybris_generic"\n'
        '}\n'
        '\n'
        'ohos_prebuilt_etc("init_waffle_cfg") {\n'
        '  source = "./init/init.waffle.cfg"\n'
        '  install_images = [ vendor_base_dir ]\n'
        '  part_name = "product_hybris_generic"\n'
        '}\n'
        '\n'
        'ohos_prebuilt_etc("init_waffle_usb_cfg") {\n'
        '  source = "./init/init.waffle.usb.cfg"\n'
        '  install_images = [ vendor_base_dir ]\n'
        '  part_name = "product_hybris_generic"\n'
        '}\n',
        'init_waffle_usb_cfg',
        check_only,
    )
    s_b2 = _insert_after(
        bgn,
        'ohos_prebuilt_etc("device_para_bluejay") {\n'
        '  source = "./param/device/bluejay.para"\n'
        '  install_images = [ sys_prod_base_dir ]\n'
        '  relative_install_dir = "param/device"\n'
        '  part_name = "product_hybris_generic"\n'
        '}\n',
        '\n'
        'ohos_prebuilt_etc("device_para_waffle") {\n'
        '  source = "./param/device/waffle.para"\n'
        '  install_images = [ sys_prod_base_dir ]\n'
        '  relative_install_dir = "param/device"\n'
        '  part_name = "product_hybris_generic"\n'
        '}\n',
        'device_para_waffle',
        check_only,
    )
    s_b3 = _insert_after(
        bgn,
        '    ":init_bluejay_usb_cfg",\n',
        '    ":fstab_waffle",\n'
        '    ":init_waffle_cfg",\n'
        '    ":init_waffle_usb_cfg",\n',
        '":init_waffle_usb_cfg"',
        check_only,
    )
    s_b4 = _insert_after(
        bgn,
        '    ":device_para_bluejay",\n',
        '    ":device_para_waffle",\n',
        '":device_para_waffle"',
        check_only,
    )

    # Adreno 750 / SM8650 device node permissions in vendor ueventd.config
    uev = etc / "ueventd/ueventd.config"
    s_uev = _insert_after(
        uev,
        "/dev/mali0                0666  graphics  graphics\n",
        "\n"
        "# OnePlus 12 (SM8650 / waffle): Adreno 750 GPU, QCOM DMA-BUF heaps, Synx, QSEE, HBP touch\n"
        "/dev/kgsl-3d0                         0666  graphics  graphics\n"
        "/dev/synx                             0666  graphics  graphics\n"
        "/dev/dma_heap/qcom,system             0666  graphics  graphics\n"
        "/dev/dma_heap/qcom,system-uncached    0666  graphics  graphics\n"
        "/dev/dma_heap/qcom,display            0666  graphics  graphics\n"
        "/dev/dma_heap/qcom,qseecom            0666  graphics  graphics\n"
        "/dev/dma_heap/qcom,qseecom-ta         0666  graphics  graphics\n"
        "/dev/dma_heap/reserved                0666  graphics  graphics\n"
        "/dev/hbtp_input                       0660  root      android_input\n"
        "/dev/smcinvoke                        0660  system    system\n"
        "/dev/qseecom                          0660  system    system\n"
        "/dev/diag                             0660  system    system\n"
        "/dev/subsys_*                         0660  system    system\n",
        "/dev/kgsl-3d0",
        check_only,
    )

    # OnePlus 12 (1440x3168 QHD+ 6.82" LTPO OLED, 560 DPI -> 411x905 vp) display config
    win_dir = repos["vendor"] / "hybris_generic/custom_conf/window"
    win_xml = win_dir / "devices/waffle/display_manager_config.xml"
    waffle_display_xml = (
        '<?xml version=\'1.0\' encoding="utf-8"?>\n'
        '<!--\n'
        ' * OnePlus 12 (SM8650 / waffle / CPH2581) display config.\n'
        ' * 1440x3168 panel (6.82"): 560 -> density 3.5 -> 411x905 vp layout.\n'
        ' -->\n'
        '<Configs>\n'
        '    <dpi>560</dpi>\n'
        '    <defaultDeviceRotationOffset>0</defaultDeviceRotationOffset>\n'
        '    <defaultDisplayCutoutPath></defaultDisplayCutoutPath>\n'
        '    <curvedScreenBoundary>0 0 0 0</curvedScreenBoundary>\n'
        '    <isWaterfallDisplay enable="false"></isWaterfallDisplay>\n'
        '    <isWaterfallAreaCompressionEnableWhenHorizontal enable="false"></isWaterfallAreaCompressionEnableWhenHorizontal>\n'
        '    <waterfallAreaCompressionSizeWhenHorzontal>0</waterfallAreaCompressionSizeWhenHorzontal>\n'
        '    <buildInDefaultOrientation>0</buildInDefaultOrientation>\n'
        '    <supportRotateWithSensor enable="true"></supportRotateWithSensor>\n'
        '</Configs>\n'
    )
    if not check_only:
        win_xml.parent.mkdir(parents=True, exist_ok=True)
        win_xml.write_text(waffle_display_xml, encoding="utf-8")
    created[str(win_xml.relative_to(root))] = (
        _sha256(win_xml) if win_xml.exists() else hashlib.sha256(waffle_display_xml.encode("utf-8")).hexdigest()
    )

    win_bgn = win_dir / "BUILD.gn"
    s_w1 = _insert_after(
        win_bgn,
        '      "mimir",\n',
        '      "waffle",\n',
        '"waffle"',
        check_only,
    )
    s_w2 = _insert_after(
        win_bgn,
        '    ":display_manager_config_mimir",\n',
        '    ":display_manager_config_waffle",\n',
        '":display_manager_config_waffle"',
        check_only,
    )

    return {
        "id": "DELTA-08",
        "created_files": created,
        "build_gn": str(bgn.relative_to(root)),
        "build_gn_status": {"targets": s_b1, "para": s_b2, "deps_cfg": s_b3, "deps_para": s_b4},
        "build_gn_sha256": _sha256(bgn),
        "ueventd_config": str(uev.relative_to(root)),
        "ueventd_status": s_uev,
        "window_build_gn": str(win_bgn.relative_to(root)),
        "window_build_gn_status": {"foreach": s_w1, "deps": s_w2},
    }


def apply_delta_09(root: Path, repos: dict[str, Path], check_only: bool) -> dict:
    """DELTA-09: libhybris Adreno 750 UBWC linear-usage/pixel-stride fix and
    partial-update EGL extension filter (eliminates KGSL page faults & flicker)."""
    p_egl = repos["libhybris"] / "hybris/egl/platforms/ohos/eglplatform_ohos.cpp"
    s_inc = _insert_after(p_egl, "#include <string.h>\n", "#include <string>\n", "#include <string>\n", check_only)
    s_fn = _insert_before(
        p_egl,
        'extern "C" const char *ohosws_eglQueryString(',
        'static std::string g_filteredEglExtensions;\n'
        'static std::mutex g_filteredExtMutex;\n'
        '\n'
        'static const char *FilterPartialUpdateExtensions(const char *exts)\n'
        '{\n'
        '    if (!exts) {\n'
        '        return nullptr;\n'
        '    }\n'
        '    static const char *kBlocked[] = {\n'
        '        "EGL_KHR_partial_update",\n'
        '        "EGL_EXT_buffer_age",\n'
        '        "EGL_KHR_swap_buffers_with_damage",\n'
        '        "EGL_EXT_swap_buffers_with_damage",\n'
        '        nullptr,\n'
        '    };\n'
        '    std::lock_guard<std::mutex> lock(g_filteredExtMutex);\n'
        '    std::string out;\n'
        '    const char *p = exts;\n'
        '    while (*p) {\n'
        '        while (*p == \' \') ++p;\n'
        '        if (!*p) break;\n'
        '        const char *start = p;\n'
        '        while (*p && *p != \' \') ++p;\n'
        '        size_t len = static_cast<size_t>(p - start);\n'
        '        bool blocked = false;\n'
        '        for (int i = 0; kBlocked[i]; ++i) {\n'
        '            if (strlen(kBlocked[i]) == len && memcmp(start, kBlocked[i], len) == 0) {\n'
        '                blocked = true;\n'
        '                break;\n'
        '            }\n'
        '        }\n'
        '        if (!blocked) {\n'
        '            if (!out.empty()) out.push_back(\' \');\n'
        '            out.append(start, len);\n'
        '        }\n'
        '    }\n'
        '    g_filteredEglExtensions = out;\n'
        '    return g_filteredEglExtensions.c_str();\n'
        '}\n\n',
        "FilterPartialUpdateExtensions",
        check_only,
    )
    s_call = _insert_after(
        p_egl,
        "    const char *ret = eglplatformcommon_eglQueryString(dpy, name, real_eglQueryString);\n",
        "    if (name == EGL_EXTENSIONS && ret) {\n"
        "        ret = FilterPartialUpdateExtensions(ret);\n"
        "    }\n",
        "ret = FilterPartialUpdateExtensions(ret);",
        check_only,
    )

    p_win = repos["libhybris"] / "hybris/egl/platforms/ohos/ohos_window.cpp"
    s_win = _replace_once(
        p_win,
        "    ANativeWindowBuffer::width   = bh->width;\n"
        "    ANativeWindowBuffer::height  = bh->height;\n"
        "    ANativeWindowBuffer::stride  = bh->stride;\n"
        "    ANativeWindowBuffer::format  = OhosFormatToAndroid(bh->format);\n"
        "    ANativeWindowBuffer::usage   = GRALLOC_USAGE_HW_RENDER | GRALLOC_USAGE_HW_TEXTURE;\n",
        "    int ohosBpp = 4;\n"
        "    switch (bh->format) {\n"
        "        case 3: case 4: case 5: case 6: case 7: case 8: case 9: case 10:\n"
        "        case 14: case 15: case 16: case 17: case 18: ohosBpp = 2; break;\n"
        "        case 13: ohosBpp = 3; break;\n"
        "        case 11: case 12: case 19: case 20: ohosBpp = 4; break;\n"
        "        case 39: ohosBpp = 8; break;\n"
        "        case 21: case 22: case 23: case 24: case 25: case 26: case 27:\n"
        "        case 28: case 29: case 30: case 31: case 32: case 33: case 38: ohosBpp = 1; break;\n"
        "        default: ohosBpp = 4; break;\n"
        "    }\n"
        "    int pixelStride = (ohosBpp > 1 && bh->stride >= bh->width * ohosBpp)\n"
        "                      ? (bh->stride / ohosBpp) : bh->stride;\n"
        "    ANativeWindowBuffer::width   = bh->width;\n"
        "    ANativeWindowBuffer::height  = bh->height;\n"
        "    ANativeWindowBuffer::stride  = pixelStride;\n"
        "    ANativeWindowBuffer::format  = OhosFormatToAndroid(bh->format);\n"
        "    ANativeWindowBuffer::usage   = GRALLOC_USAGE_HW_RENDER | GRALLOC_USAGE_HW_TEXTURE\n"
        "                                 | GRALLOC_USAGE_SW_READ_RARELY | GRALLOC_USAGE_SW_WRITE_RARELY;\n",
        "GRALLOC_USAGE_SW_READ_RARELY",
        check_only,
    )
    return {
        "id": "DELTA-09",
        "files": [
            {"file": str(p_egl.relative_to(root)), "status": {"inc": s_inc, "fn": s_fn, "call": s_call}, "sha256": _sha256(p_egl)},
            {"file": str(p_win.relative_to(root)), "status": s_win, "sha256": _sha256(p_win)},
        ],
    }


def apply_delta_10(root: Path, repos: dict[str, Path], check_only: bool) -> dict:
    """DELTA-10: Display composer VDI (v6) for OnePlus 12 BOE AA545 120 Hz,
    60 Hz safe cold wake + 3-frame seamless 120 Hz restore, Halium 16 Composer3
    symbols, OHOS->Android pixel formats/linear usage, slot cache, and HWC2 release fences."""
    base = repos["soc"] / "hybris_generic/hardware/display/src/display_composer"
    p_dh = base / "hybris_display.h"
    p_dc = base / "hybris_display.cpp"
    p_lh = base / "hybris_layer.h"
    p_lc = base / "hybris_layer.cpp"

    s_dh1 = _insert_after(
        p_dh,
        "    bool active_{false};\n",
        "    uint32_t bootModeId_{0};\n"
        "    uint32_t preferredModeId_{0};\n"
        "    uint32_t activeModeId_{0};\n"
        "    bool needModeRestore_{false};\n"
        "    uint32_t framesSinceWake_{0};\n",
        "bootModeId_",
        check_only,
    )
    s_dh2 = _insert_after(p_dh, "    void LoadHwcModes();\n", "    int32_t SwitchHwcConfig(uint32_t modeId);\n", "SwitchHwcConfig", check_only)
    s_dh3 = _insert_before(
        p_dh,
        "    std::vector<native_handle_t*> retiredHandles_;\n",
        "    std::unordered_map<int, uint32_t> clientTargetSlots_;\n"
        "    uint32_t nextClientSlot_{0};\n",
        "clientTargetSlots_",
        check_only,
    )

    s_dc0 = _insert_after(p_dc, "#include <ctime>\n", "#include <poll.h>\n#include <unistd.h>\n", "#include <poll.h>", check_only)
    s_dc1 = _replace_once(
        p_dc,
        "    if (active != nullptr) {\n"
        "        if (active->vsyncPeriod > 0) {\n"
        "            swPeriodNs_ = active->vsyncPeriod;\n"
        "        }\n",
        "    if (active != nullptr) {\n"
        "        bootModeId_ = active->id;\n"
        "        preferredModeId_ = active->id;\n"
        "        activeModeId_ = active->id;\n"
        "        const HwcMode* best = nullptr;\n"
        "        const HwcMode* safeWake = nullptr;\n"
        "        for (const auto& m : hwcModes_) {\n"
        "            if (m.width == active->width && m.height == active->height && m.vsyncPeriodNs > 0) {\n"
        "                if (best == nullptr || m.vsyncPeriodNs < best->vsyncPeriodNs) {\n"
        "                    best = &m;\n"
        "                }\n"
        "                if (safeWake == nullptr || m.vsyncPeriodNs > safeWake->vsyncPeriodNs) {\n"
        "                    safeWake = &m;\n"
        "                }\n"
        "            }\n"
        "        }\n"
        "        if (safeWake != nullptr) {\n"
        "            bootModeId_ = safeWake->id;\n"
        "        }\n"
        "        if (best != nullptr) {\n"
        "            preferredModeId_ = best->id;\n"
        "        }\n"
        "        if (best != nullptr && best->id != active->id) {\n"
        "            if (SwitchHwcConfig(best->id) == HDF_SUCCESS) {\n"
        "                preferredModeId_ = best->id;\n"
        '                DISPLAY_LOGI("LoadHwcModes: auto-switched config %{public}u (%{public}u Hz) -> %{public}u (%{public}u Hz)",\n'
        "                    active->id, RefreshRateHz(active->vsyncPeriod), best->id, RefreshRateHz(best->vsyncPeriodNs));\n"
        "            } else if (active->vsyncPeriod > 0) {\n"
        "                swPeriodNs_ = active->vsyncPeriod;\n"
        "            }\n"
        "        } else if (active->vsyncPeriod > 0) {\n"
        "            swPeriodNs_ = active->vsyncPeriod;\n"
        "        }\n",
        "LoadHwcModes: auto-switched config",
        check_only,
    )
    s_dc2 = _replace_once(
        p_dc,
        "int32_t HybrisDisplay::GetDisplayMode(uint32_t& modeId)\n"
        "{\n"
        "    HWC2DisplayConfig* cfg = hwc2_compat_display_get_active_config(display_);\n",
        "int32_t HybrisDisplay::SwitchHwcConfig(uint32_t modeId)\n"
        "{\n"
        "    const HwcMode* target = nullptr;\n"
        "    for (const auto& m : hwcModes_) {\n"
        "        if (m.id == modeId) {\n"
        "            target = &m;\n"
        "            break;\n"
        "        }\n"
        "    }\n"
        "    if (target == nullptr) {\n"
        "        return HDF_ERR_INVALID_PARAM;\n"
        "    }\n"
        "    static SetActiveConfigFn setActive = LoadSetActiveConfigFn();\n"
        "    if (setActive == nullptr) {\n"
        "        return HDF_ERR_NOT_SUPPORT;\n"
        "    }\n"
        "    VsyncPeriodChangeConstraints constraints { NowNs(), false };\n"
        "    VsyncPeriodChangeTimeline timeline {};\n"
        "    void* self = reinterpret_cast<HwcDisplaySelf*>(display_)->self;\n"
        "    int32_t err = setActive(self, modeId, constraints, &timeline);\n"
        '    DISPLAY_LOGI("SwitchHwcConfig: id=%{public}u (%{public}u Hz) err=%{public}d",\n'
        "        modeId, RefreshRateHz(target->vsyncPeriodNs), err);\n"
        "    if (err != 0) {\n"
        "        return HDF_FAILURE;\n"
        "    }\n"
        "    activeModeId_ = modeId;\n"
        "    swPeriodNs_ = target->vsyncPeriodNs;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "int32_t HybrisDisplay::GetDisplayMode(uint32_t& modeId)\n"
        "{\n"
        "    LoadHwcModes();\n"
        "    if (!hwcModes_.empty()) {\n"
        "        modeId = activeModeId_;\n"
        "        return HDF_SUCCESS;\n"
        "    }\n"
        "    HWC2DisplayConfig* cfg = hwc2_compat_display_get_active_config(display_);\n",
        "int32_t HybrisDisplay::SwitchHwcConfig(uint32_t modeId)",
        check_only,
    )
    s_dc3 = _replace_once(
        p_dc,
        '    DISPLAY_LOGI("HybrisDisplay::SetDisplayPowerStatus devId=%u status=%d", devId_, status);\n'
        "    int hwc2Mode = OhosToHwc2PowerMode(status);\n"
        "    hwc2_error_t err = hwc2_compat_display_set_power_mode(display_, hwc2Mode);\n"
        "    DISPLAY_CHK_RETURN(err != HWC2_ERROR_NONE, HDF_FAILURE,\n"
        '        DISPLAY_LOGE("hwc2_compat_display_set_power_mode failed: %d", err));\n'
        "    powerStatus_ = status;\n"
        "\n"
        "    /*\n"
        "     * Belt-and-braces: HWC2's POWER_OFF blanks panel composition but does NOT\n"
        "     * drive the backlight on MediaTek Halium devices (backlight is a separate\n"
        "     * LED/PWM controller).  Force the backlight to 0 here so the display\n"
        "     * fully blanks even if the OHOS brightness path is bypassed.\n"
        "     */\n"
        "    if (status == POWER_STATUS_OFF) {\n"
        "        HybrisComposerVdiImpl::WriteBacklight(0);\n"
        "    }\n",
        '    DISPLAY_LOGI("HybrisDisplay::SetDisplayPowerStatus devId=%u status=%d", devId_, status);\n'
        "    LoadHwcModes();\n"
        "    if (status != POWER_STATUS_ON && preferredModeId_ != bootModeId_ && activeModeId_ != bootModeId_) {\n"
        '        DISPLAY_LOGI("SetDisplayPowerStatus: dropping HWC mode %{public}u -> %{public}u before sleep",\n'
        "            activeModeId_, bootModeId_);\n"
        "        (void)SwitchHwcConfig(bootModeId_);\n"
        "        needModeRestore_ = true;\n"
        "    }\n"
        "    int hwc2Mode = OhosToHwc2PowerMode(status);\n"
        "    hwc2_error_t err = hwc2_compat_display_set_power_mode(display_, hwc2Mode);\n"
        "    DISPLAY_CHK_RETURN(err != HWC2_ERROR_NONE, HDF_FAILURE,\n"
        '        DISPLAY_LOGE("hwc2_compat_display_set_power_mode failed: %d", err));\n'
        "    powerStatus_ = status;\n"
        "    if (status == POWER_STATUS_ON) {\n"
        "        framesSinceWake_ = 0;\n"
        "        if (preferredModeId_ != bootModeId_ && activeModeId_ == bootModeId_) {\n"
        "            needModeRestore_ = true;\n"
        "        }\n"
        "    } else if (status == POWER_STATUS_OFF) {\n"
        "        HybrisComposerVdiImpl::WriteBacklight(0);\n"
        "    }\n",
        "dropping HWC mode",
        check_only,
    )
    s_dc4 = _replace_once(
        p_dc,
        "    auto fn = reinterpret_cast<GetChangedTypesFn>(android_dlsym(handle,\n"
        '        "_ZN4HWC27Display26getChangedCompositionTypesEPNSt3__113unordered_mapIPNS_5LayerENS_"\n'
        '        "11CompositionENS1_4hashIS4_EENS1_8equal_toIS4_EENS1_9allocatorINS1_4pairIKS4_S5_EEEEEE"));\n',
        "    auto fn = reinterpret_cast<GetChangedTypesFn>(android_dlsym(handle,\n"
        '        "_ZN7android4HWC24impl7Display26getChangedCompositionTypesEPNSt3__113unordered_mapIPNS0_"\n'
        '        "5LayerEN4aidl7android8hardware8graphics9composer311CompositionENS3_4hashIS6_EENS3_"\n'
        '        "8equal_toIS6_EENS3_9allocatorINS3_4pairIKS6_SC_EEEEEE"));\n'
        "    if (!fn) {\n"
        "        fn = reinterpret_cast<GetChangedTypesFn>(android_dlsym(handle,\n"
        '            "_ZN4HWC27Display26getChangedCompositionTypesEPNSt3__113unordered_mapIPNS_5LayerENS_"\n'
        '            "11CompositionENS1_4hashIS4_EENS1_8equal_toIS4_EENS1_9allocatorINS1_4pairIKS4_S5_EEEEEE"));\n'
        "    }\n",
        "_ZN7android4HWC24impl7Display26getChangedCompositionTypes",
        check_only,
    )
    s_dc5 = _replace_once(
        p_dc,
        "    nb.format = buffer.format;\n"
        "    nb.usage  = static_cast<uint64_t>(buffer.usage);\n"
        "    nb.layerCount = 1;\n"
        "    nb.handle = nh;\n"
        "\n"
        '    DISPLAY_LOGD("SetDisplayClientBuffer fd=%{public}d fence=%{public}d", buffer.fd, fence);\n'
        "    hwc2_error_t err = hwc2_compat_display_set_client_target(display_,\n"
        "        0, &nb, fence, HAL_DATASPACE_UNKNOWN);\n",
        "    switch (buffer.format) {\n"
        "        case 3:  nb.format = 4; break;\n"
        "        case 11: nb.format = 2; break;\n"
        "        case 12: nb.format = 1; break;\n"
        "        case 13: nb.format = 3; break;\n"
        "        case 20: nb.format = 5; break;\n"
        "        case 39: nb.format = 0x16; break;\n"
        "        default: nb.format = 1; break;\n"
        "    }\n"
        "    nb.usage  = 0x00000B33ULL;\n"
        "    nb.layerCount = 1;\n"
        "    nb.handle = nh;\n"
        "\n"
        "    uint32_t slot = 0;\n"
        "    auto sit = clientTargetSlots_.find(buffer.fd);\n"
        "    if (sit != clientTargetSlots_.end()) {\n"
        "        slot = sit->second;\n"
        "    } else {\n"
        "        if (clientTargetSlots_.size() >= 32) {\n"
        "            clientTargetSlots_.clear();\n"
        "            nextClientSlot_ = 0;\n"
        "        }\n"
        "        slot = nextClientSlot_++;\n"
        "        clientTargetSlots_[buffer.fd] = slot;\n"
        "    }\n"
        '    DISPLAY_LOGD("SetDisplayClientBuffer fd=%{public}d slot=%{public}u fence=%{public}d", buffer.fd, slot, fence);\n'
        "    hwc2_error_t err = hwc2_compat_display_set_client_target(display_,\n"
        "        slot, &nb, fence, HAL_DATASPACE_UNKNOWN);\n",
        "0x00000B33ULL",
        check_only,
    )
    s_dc6 = _replace_once(
        p_dc,
        "    hwc2_error_t err = hwc2_compat_display_get_release_fences(display_, &pendingFences_);\n"
        "    if (err != HWC2_ERROR_NONE) {\n"
        '        DISPLAY_LOGW("hwc2_compat_display_get_release_fences failed: %d", err);\n'
        "    }\n"
        "\n"
        "    int32_t presentFence = -1;\n"
        "    err = hwc2_compat_display_present(display_, &presentFence);\n"
        "    /* execute() has serialised (or dropped) every queued handle by now. */\n"
        "    FreeRetired();\n"
        '    DISPLAY_LOGD("HybrisDisplay::Commit devId=%{public}u presentFence=%{public}d err=%{public}d", devId_, presentFence, err);\n'
        "    DISPLAY_CHK_RETURN(err != HWC2_ERROR_NONE, HDF_FAILURE,\n"
        '        DISPLAY_LOGE("hwc2_compat_display_present failed: %d", err));\n',
        "    int32_t presentFence = -1;\n"
        "    hwc2_error_t err = hwc2_compat_display_present(display_, &presentFence);\n"
        "    /* execute() has serialised (or dropped) every queued handle by now. */\n"
        "    FreeRetired();\n"
        '    DISPLAY_LOGD("HybrisDisplay::Commit devId=%{public}u presentFence=%{public}d err=%{public}d",\n'
        "        devId_, presentFence, err);\n"
        "    DISPLAY_CHK_RETURN(err != HWC2_ERROR_NONE, HDF_FAILURE,\n"
        '        DISPLAY_LOGE("hwc2_compat_display_present failed: %d", err));\n'
        "\n"
        "    hwc2_error_t rfErr = hwc2_compat_display_get_release_fences(display_, &pendingFences_);\n"
        "    if (rfErr != HWC2_ERROR_NONE) {\n"
        '        DISPLAY_LOGW("hwc2_compat_display_get_release_fences failed: %d", rfErr);\n'
        "    }\n"
        "\n"
        "    if (needModeRestore_ && powerStatus_ == POWER_STATUS_ON) {\n"
        "        framesSinceWake_++;\n"
        "        if (framesSinceWake_ >= 3 && preferredModeId_ != bootModeId_) {\n"
        "            needModeRestore_ = false;\n"
        '            DISPLAY_LOGI("Commit: post-wake seamless switch %{public}u -> %{public}u",\n'
        "                activeModeId_, preferredModeId_);\n"
        "            (void)SwitchHwcConfig(preferredModeId_);\n"
        "        }\n"
        "    }\n",
        "post-wake seamless switch",
        check_only,
    )

    s_lh = _insert_before(
        p_lh,
        "    struct HybrisNativeBuffer* currentLayerBuffer_{nullptr};\n",
        "    std::unordered_map<int, uint32_t> layerBufferSlots_;\n"
        "    uint32_t nextLayerSlot_{0};\n",
        "layerBufferSlots_",
        check_only,
    )
    s_lc0 = _insert_after(
        p_lc,
        "#include <cstring>\n",
        'extern "C" void* android_dlopen(const char* filename, int flags);\n'
        'extern "C" void* android_dlsym(void* handle, const char* symbol);\n',
        "android_dlopen",
        check_only,
    )
    s_lc1 = _replace_once(
        p_lc,
        "    nb->buf.format = bh.format; /* OHOS formats align with Android for common cases */\n"
        "    nb->buf.usage  = static_cast<uint64_t>(bh.usage);\n",
        "    switch (bh.format) {\n"
        "        case 3:  nb->buf.format = 4; break;\n"
        "        case 11: nb->buf.format = 2; break;\n"
        "        case 12: nb->buf.format = 1; break;\n"
        "        case 13: nb->buf.format = 3; break;\n"
        "        case 20: nb->buf.format = 5; break;\n"
        "        case 39: nb->buf.format = 0x16; break;\n"
        "        default: nb->buf.format = 1; break;\n"
        "    }\n"
        "    nb->buf.usage  = 0x00000B33ULL;\n",
        "0x00000B33ULL",
        check_only,
    )
    s_lc2 = _replace_once(
        p_lc,
        "int32_t HybrisLayer::SetLayerZorder(uint32_t zorder)\n"
        "{\n"
        "    DISPLAY_UNUSED(zorder);\n"
        "    /* HWC2 manages z-order via layer ordering; no direct per-layer API.\n"
        "     * RenderService handles z-ordering at composition time. */\n"
        "    return HDF_SUCCESS;\n"
        "}\n",
        "using SetZOrderFn = int32_t(*)(void* layerSelf, uint32_t z);\n"
        "\n"
        "static SetZOrderFn LoadSetZOrderFn()\n"
        "{\n"
        '    void* h = android_dlopen("libhwc2_compat_layer.so", 1 /* RTLD_LAZY */);\n'
        "    if (!h) {\n"
        "        return nullptr;\n"
        "    }\n"
        "    auto fn = reinterpret_cast<SetZOrderFn>(android_dlsym(h,\n"
        '        "_ZN7android4HWC24impl5Layer9setZOrderEj"));\n'
        "    if (!fn) {\n"
        "        fn = reinterpret_cast<SetZOrderFn>(android_dlsym(h,\n"
        '            "_ZN4HWC25Layer9setZOrderEj"));\n'
        "    }\n"
        '    DISPLAY_LOGI("HWC2 Layer::setZOrder symbol: %s", fn ? "FOUND" : "NOT FOUND");\n'
        "    return fn;\n"
        "}\n"
        "\n"
        "int32_t HybrisLayer::SetLayerZorder(uint32_t zorder)\n"
        "{\n"
        "    static SetZOrderFn s_setZOrder = LoadSetZOrderFn();\n"
        "    if (s_setZOrder && layer_) {\n"
        "        void* layerSelf = *reinterpret_cast<void**>(layer_);\n"
        "        if (layerSelf) {\n"
        "            int32_t err = s_setZOrder(layerSelf, zorder);\n"
        "            if (err != 0) {\n"
        '                DISPLAY_LOGW("HWC2 Layer::setZOrder(%{public}u) failed: %{public}d", zorder, err);\n'
        "            }\n"
        "        }\n"
        "    }\n"
        "    return HDF_SUCCESS;\n"
        "}\n",
        "LoadSetZOrderFn",
        check_only,
    )
    s_lc3 = _replace_once(
        p_lc,
        "    hwc2_error_t err = hwc2_compat_layer_set_buffer(layer_, 0, &nb->buf, fence);\n",
        "    uint32_t slot = 0;\n"
        "    auto sit = layerBufferSlots_.find(buffer.fd);\n"
        "    if (sit != layerBufferSlots_.end()) {\n"
        "        slot = sit->second;\n"
        "    } else {\n"
        "        if (layerBufferSlots_.size() >= 32) {\n"
        "            layerBufferSlots_.clear();\n"
        "            nextLayerSlot_ = 0;\n"
        "        }\n"
        "        slot = nextLayerSlot_++;\n"
        "        layerBufferSlots_[buffer.fd] = slot;\n"
        "    }\n"
        "    hwc2_error_t err = hwc2_compat_layer_set_buffer(layer_, slot, &nb->buf, fence);\n",
        "layerBufferSlots_.find",
        check_only,
    )
    return {
        "id": "DELTA-10",
        "files": [
            {"file": str(p_dh.relative_to(root)), "status": {"modes": s_dh1, "switch": s_dh2, "slots": s_dh3}, "sha256": _sha256(p_dh)},
            {"file": str(p_dc.relative_to(root)), "status": {"inc": s_dc0, "modes": s_dc1, "switch": s_dc2, "power": s_dc3, "hwc3": s_dc4, "buf": s_dc5, "commit": s_dc6}, "sha256": _sha256(p_dc)},
            {"file": str(p_lh.relative_to(root)), "status": s_lh, "sha256": _sha256(p_lh)},
            {"file": str(p_lc.relative_to(root)), "status": {"inc": s_lc0, "fmt": s_lc1, "zorder": s_lc2, "slot": s_lc3}, "sha256": _sha256(p_lc)},
        ],
    }


def apply_delta_11(root: Path, repos: dict[str, Path], check_only: bool) -> dict:
    """DELTA-11: Qualcomm qcom-hv-haptics LRA calibrated primitive VDI (13.3 ms
    resonant presets 1..4 + intensity scaling 1..100)."""
    p = repos["soc"] / "hybris_generic/hardware/vibrator/src/hybris_vibrator_vdi.cpp"
    s1 = _replace_once(
        p,
        "/* The first evdev node that can play custom periodic effects, opened O_RDWR. */\n"
        "int OpenFfDevice(std::string &nameOut)\n"
        "{\n",
        "constexpr uint16_t QCOM_PRIMITIVE_BIT = 0x8000;\n"
        "constexpr uint16_t QCOM_CUSTOM_DATA_LEN = 6;\n"
        "\n"
        "struct QcomPresetSpec {\n"
        "    uint16_t primitiveId;\n"
        "    uint16_t baseMag;\n"
        "};\n"
        "\n"
        "const std::map<std::string, QcomPresetSpec> g_qcomPresetMap = {\n"
        '    { "haptic.slide.light",       { 1, 0x2200 } },\n'
        '    { "haptic.clock.timer",       { 1, 0x2400 } },\n'
        '    { "haptic.threshold",         { 1, 0x2800 } },\n'
        '    { "haptic.default.effect",    { 2, 0x3400 } },\n'
        '    { "haptic.long_press.light",  { 2, 0x3200 } },\n'
        '    { "haptic.long_press.medium", { 3, 0x4400 } },\n'
        '    { "haptic.charging",          { 3, 0x4200 } },\n'
        '    { "haptic.long_press.heavy",  { 4, 0x5400 } },\n'
        '    { "haptic.fail",              { 4, 0x5000 } },\n'
        "};\n"
        "\n"
        "int OpenFfDevice(std::string &nameOut, bool &isQcomHapticsOut)\n"
        "{\n"
        "    isQcomHapticsOut = false;\n",
        "QCOM_PRIMITIVE_BIT",
        check_only,
    )
    s2 = _replace_once(
        p,
        "            TestBit(ff, FF_PERIODIC) && TestBit(ff, FF_CUSTOM)) {\n"
        "            char name[64] = {};\n"
        "            ioctl(fd, EVIOCGNAME(sizeof(name) - 1), name);\n"
        '            nameOut = path + " (" + name + ")";\n',
        "            ((TestBit(ff, FF_PERIODIC) && TestBit(ff, FF_CUSTOM)) || TestBit(ff, FF_CONSTANT))) {\n"
        "            char name[64] = {};\n"
        "            ioctl(fd, EVIOCGNAME(sizeof(name) - 1), name);\n"
        '            nameOut = path + " (" + name + ")";\n'
        '            isQcomHapticsOut = (strstr(name, "qcom") != nullptr && TestBit(ff, FF_CONSTANT));\n',
        "isQcomHapticsOut =",
        check_only,
    )
    s3 = _replace_once(
        p,
        "    int32_t Start(const std::string &effectType) override\n"
        "    {\n"
        "        auto it = g_effectDurationMs.find(effectType);\n"
        "        if (it == g_effectDurationMs.end()) {\n"
        '            HDF_LOGE("%{public}s: unknown effect [%{public}s]", __func__, effectType.c_str());\n'
        "            return HDF_ERR_INVALID_PARAM;\n"
        "        }\n"
        "        std::lock_guard<std::mutex> lock(mutex_);\n"
        "        return BuzzLocked(it->second);\n"
        "    }\n"
        "\n"
        "    /* The framework's preset path (MiscdeviceService::PlayPrimitiveEffect →\n"
        "     * VibratorThread) calls StartByIntensity, never Start(), so without this\n"
        "     * override every haptic.* preset fell through to the base class, which\n"
        '     * just logs "only in Hdi return" and reports success — the caller saw no\n'
        "     * error and the motor never moved. Intensity is ignored on purpose:\n"
        "     * GetVibratorInfo advertises no intensity support, so the aw8692x `gain`\n"
        "     * node is left at its calibrated default. */\n"
        "    int32_t StartByIntensity(const std::string &effectType, uint16_t intensity) override\n"
        "    {\n"
        '        HDF_LOGD("%{public}s: effect [%{public}s] intensity %{public}u (intensity ignored)",\n'
        "            __func__, effectType.c_str(), intensity);\n"
        "        return Start(effectType);\n"
        "    }\n",
        "    int32_t Start(const std::string &effectType) override\n"
        "    {\n"
        "        return StartByIntensity(effectType, 65);\n"
        "    }\n"
        "\n"
        "    int32_t StartByIntensity(const std::string &effectType, uint16_t intensity) override\n"
        "    {\n"
        "        auto it = g_effectDurationMs.find(effectType);\n"
        "        if (it == g_effectDurationMs.end()) {\n"
        '            HDF_LOGE("%{public}s: unknown effect [%{public}s]", __func__, effectType.c_str());\n'
        "            return HDF_ERR_INVALID_PARAM;\n"
        "        }\n"
        "        std::lock_guard<std::mutex> lock(mutex_);\n"
        "        if (!EnsureBackendLocked()) {\n"
        '            HDF_LOGE("%{public}s: no vibrator backend", __func__);\n'
        "            return HDF_FAILURE;\n"
        "        }\n"
        "        if (ffFd_ >= 0 && ffIsQcomHaptics_) {\n"
        "            uint16_t clampedInt = intensity == 0 ? 60 : (intensity > 100 ? 100 : intensity);\n"
        "            auto pit = g_qcomPresetMap.find(effectType);\n"
        "            uint16_t primId = (pit != g_qcomPresetMap.end()) ? pit->second.primitiveId : 2;\n"
        "            uint16_t baseMag = (pit != g_qcomPresetMap.end()) ? pit->second.baseMag : 0x3400;\n"
        "            uint32_t scaled = (static_cast<uint32_t>(baseMag) * (25 + (clampedInt * 75) / 100)) / 100;\n"
        "            if (scaled > 0x6000) scaled = 0x6000;\n"
        "            return QcomPlayPrimitiveLocked(primId, static_cast<uint16_t>(scaled));\n"
        "        }\n"
        "        return BuzzLocked(it->second);\n"
        "    }\n",
        "QcomPlayPrimitiveLocked(primId",
        check_only,
    )
    s4 = _replace_once(
        p,
        "        info.isSupportIntensity = false;\n"
        "        info.isSupportFrequency = false;\n"
        "        info.intensityMaxValue = 0;\n"
        "        info.intensityMinValue = 0;\n",
        "        info.isSupportIntensity = true;\n"
        "        info.isSupportFrequency = false;\n"
        "        info.intensityMaxValue = 100;\n"
        "        info.intensityMinValue = 1;\n",
        "info.intensityMaxValue = 100;",
        check_only,
    )
    s5 = _replace_once(
        p,
        "        ffFd_ = OpenFfDevice(ffName);\n",
        "        ffFd_ = OpenFfDevice(ffName, ffIsQcomHaptics_);\n",
        "OpenFfDevice(ffName, ffIsQcomHaptics_)",
        check_only,
    )
    s6 = _replace_once(
        p,
        "    int32_t FfBuzzLocked(uint32_t durationMs)\n"
        "    {\n",
        "    void QcomEraseActiveLocked()\n"
        "    {\n"
        "        if (ffPlaying_ >= 0) {\n"
        "            struct input_event ev = {};\n"
        "            ev.type = EV_FF;\n"
        "            ev.code = static_cast<uint16_t>(ffPlaying_);\n"
        "            ev.value = 0;\n"
        "            (void)write(ffFd_, &ev, sizeof(ev));\n"
        "            ioctl(ffFd_, EVIOCRMFF, ffPlaying_);\n"
        "            ffPlaying_ = -1;\n"
        "            ffIds_[0] = -1;\n"
        "        }\n"
        "    }\n"
        "\n"
        "    int32_t QcomPlayPrimitiveLocked(uint16_t primId, uint16_t magnitude)\n"
        "    {\n"
        "        QcomEraseActiveLocked();\n"
        "        int16_t custom[QCOM_CUSTOM_DATA_LEN] = {\n"
        "            static_cast<int16_t>(QCOM_PRIMITIVE_BIT | (primId & 0x7FFF)), 0, 0, 0, 0, 0\n"
        "        };\n"
        "        struct ff_effect effect = {};\n"
        "        effect.type = FF_PERIODIC;\n"
        "        effect.id = -1;\n"
        "        effect.u.periodic.waveform = FF_CUSTOM;\n"
        "        effect.u.periodic.magnitude = static_cast<int16_t>(magnitude > 0x7FFF ? 0x7FFF : magnitude);\n"
        "        effect.u.periodic.custom_data = custom;\n"
        "        effect.u.periodic.custom_len = QCOM_CUSTOM_DATA_LEN;\n"
        "        if (ioctl(ffFd_, EVIOCSFF, &effect) < 0) {\n"
        "            return QcomPlayConstantLocked(15, 0x2C00);\n"
        "        }\n"
        "        ffIds_[0] = effect.id;\n"
        "        int32_t ret = FfPlayLocked(effect.id, true);\n"
        "        if (ret == HDF_SUCCESS) {\n"
        "            running_ = true;\n"
        "        } else {\n"
        "            ioctl(ffFd_, EVIOCRMFF, effect.id);\n"
        "            ffIds_[0] = -1;\n"
        "        }\n"
        "        return ret;\n"
        "    }\n"
        "\n"
        "    int32_t QcomPlayConstantLocked(uint32_t durationMs, int16_t level)\n"
        "    {\n"
        "        QcomEraseActiveLocked();\n"
        "        uint16_t clampedMs = static_cast<uint16_t>(durationMs > FF_MAX_MS ? FF_MAX_MS : durationMs);\n"
        "        struct ff_effect effect = {};\n"
        "        effect.type = FF_CONSTANT;\n"
        "        effect.id = -1;\n"
        "        effect.replay.length = clampedMs;\n"
        "        effect.u.constant.level = level;\n"
        "        if (ioctl(ffFd_, EVIOCSFF, &effect) < 0) {\n"
        "            return HDF_FAILURE;\n"
        "        }\n"
        "        ffIds_[0] = effect.id;\n"
        "        int32_t ret = FfPlayLocked(effect.id, true);\n"
        "        if (ret == HDF_SUCCESS) {\n"
        "            running_ = true;\n"
        "        } else {\n"
        "            ioctl(ffFd_, EVIOCRMFF, effect.id);\n"
        "            ffIds_[0] = -1;\n"
        "        }\n"
        "        return ret;\n"
        "    }\n"
        "\n"
        "    int32_t FfBuzzLocked(uint32_t durationMs)\n"
        "    {\n"
        "        if (ffIsQcomHaptics_) {\n"
        "            if (durationMs <= 45) {\n"
        "                uint16_t mag = durationMs <= 20 ? 0x2600 : 0x3400;\n"
        "                uint16_t prim = durationMs <= 20 ? 1 : 2;\n"
        "                return QcomPlayPrimitiveLocked(prim, mag);\n"
        "            }\n"
        "            return QcomPlayConstantLocked(durationMs, 0x2A00);\n"
        "        }\n",
        "QcomEraseActiveLocked",
        check_only,
    )
    s7 = _insert_after(
        p,
        "    int32_t FfPlayLocked(int id, bool play)\n"
        "    {\n",
        "        if (!play && ffIsQcomHaptics_) {\n"
        "            QcomEraseActiveLocked();\n"
        "            return HDF_SUCCESS;\n"
        "        }\n",
        "if (!play && ffIsQcomHaptics_)",
        check_only,
    )
    s8 = _insert_after(p, "    bool haveBackend_ = false;\n", "    bool ffIsQcomHaptics_ = false;\n", "bool ffIsQcomHaptics_", check_only)
    return {
        "id": "DELTA-11",
        "file": str(p.relative_to(root)),
        "status": {"presets": s1, "detect": s2, "start": s3, "info": s4, "open": s5, "qcom_play": s6, "stop": s7, "member": s8},
        "sha256": _sha256(p),
    }


def apply_delta_12(root: Path, repos: dict[str, Path], check_only: bool) -> dict:
    """DELTA-12: Audio manager VDI fail-fast guard before QTI audio_hw_device_open()
    so Settings never freezes for 30 s while ADSP/ALSA card0 is still booting."""
    p = repos["soc"] / "hybris_generic/hardware/audio/src/hybris_audio_manager.cpp"
    s1 = _insert_after(p, "#include <cstring>\n", "#include <unistd.h>\n", "#include <unistd.h>", check_only)
    s2 = _insert_before(
        p,
        "    struct audio_hw_device *hwdev = nullptr;\n",
        '    if (access("/dev/snd/controlC0", F_OK) != 0) {\n'
        '        HB_LOGW("LoadAdapter: /dev/snd/controlC0 not online yet — failing fast to avoid 30s stall");\n'
        "        return HDF_FAILURE;\n"
        "    }\n\n",
        '"/dev/snd/controlC0"',
        check_only,
    )
    return {
        "id": "DELTA-12",
        "file": str(p.relative_to(root)),
        "status": {"inc": s1, "guard": s2},
        "sha256": _sha256(p),
    }


def apply_delta_13(root: Path, check_only: bool) -> dict:
    """DELTA-13: RenderService UI-First CCM param honor `rosen.ui.first.enabled=0`
    (optional in 4-repo flat checkout; applied automatically in full OHOS tree)."""
    p = root / "foundation/graphic/graphic_2d/rosen/modules/render_service/core/feature/uifirst/rs_uifirst_manager.cpp"
    if not p.is_file():
        return {"id": "DELTA-13", "file": str(p.relative_to(root)), "status": "skipped_not_in_flat_layout"}
    st = _replace_once(
        p,
        "    isUiFirstOn_ = UIFirstParam::IsUIFirstEnable();\n"
        "    isCardUiFirstOn_ = UIFirstParam::IsCardUIFirstEnable();\n",
        "    isUiFirstOn_ = UIFirstParam::IsUIFirstEnable() && RSSystemProperties::GetUIFirstEnabled();\n"
        "    isCardUiFirstOn_ = UIFirstParam::IsCardUIFirstEnable() && RSSystemProperties::GetUIFirstEnabled();\n",
        "RSSystemProperties::GetUIFirstEnabled()",
        check_only,
    )
    return {"id": "DELTA-13", "file": str(p.relative_to(root)), "status": st, "sha256": _sha256(p)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Apply OnePlus 12 (SM8650 / waffle) DELTA-02..13 onto Oniro 7.0 repos")
    ap.add_argument("--root", required=True, help="Workspace directory containing the Oniro repos")
    ap.add_argument("--check", action="store_true", help="Dry-run verification without modifying files")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve()
    layout, repos = _resolve_repos(root)
    results = [
        apply_delta_02(root, repos, args.check),
        apply_delta_03(root, repos, args.check),
        apply_delta_04(root, repos, args.check),
        apply_delta_05(root, repos, args.check),
        apply_delta_06(root, repos, args.check),
        apply_delta_07(root, repos, args.check),
        apply_delta_08(root, repos, args.check),
        apply_delta_09(root, repos, args.check),
        apply_delta_10(root, repos, args.check),
        apply_delta_11(root, repos, args.check),
        apply_delta_12(root, repos, args.check),
        apply_delta_13(root, args.check),
    ]
    print(json.dumps({"layout": layout, "check_only": args.check, "deltas": results}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
