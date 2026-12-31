#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Augment HMOS 7's in-RAM hw_defaults.para for OnePlus 12 (SM8650 / waffle)
# with legitimate missing HMOS 7.0.0.111 system/cust/sys_prod/chip_prod
# parameters that are dropped when:
#   1. No Kirin bootloader passes ohos.boot.minisys.mode (causing AppGallery's
#      DeviceInfo.isPenglaiMode() -> systemParameterEnhance.getSync() 1-arg
#      call to throw BusinessError 14700101 "System parameter not found").
#   2. No Kirin OEMINFO provides const.cust.{devmodel,region,vendor}, so
#      /system/etc/cust/baselayer.cfg falls back from ALN-AL00 to factory and
#      skips sys_prod/variant/{hw_oem/ALN-AL00,region_comm/china} and cust/hw/cn.
#   3. /chip_prod uses the HMOS 6 SM8650 overlay instead of HMOS 7 chip_prod.img,
#      dropping non-Hi1106 software HiGeo parameters from higeo.para.
#
# Strictly excludes Kirin-specific hardware parameters (hi1106 chiptype, Balong
# RIL tables, Kirin satellite/vsim/SensorHub Swing/NPU photo AI) and never sets
# or spoofs device serials, UDIDs, certificates, or security-level claims.
#
# Usage:
#   gen_sm8650_sys_para.sh hw_defaults <in_para> <out_para>
set -eu

MODE="${1:-}"
IN_PARA="${2:-}"
OUT_PARA="${3:-}"

if [ -z "$MODE" ] || [ -z "$IN_PARA" ] || [ -z "$OUT_PARA" ]; then
    echo "usage: $0 hw_defaults <in_para> <out_para>" >&2
    exit 2
fi
[ -f "$IN_PARA" ] || { echo "missing input para: $IN_PARA" >&2; exit 1; }

TMP_OUT="${OUT_PARA}.tmp.$$"
trap 'rm -f "$TMP_OUT"' EXIT

append_if_missing() {
    key="$1"
    val="$2"
    esc_key="$(printf '%s' "$key" | sed 's/[.[\*^$]/\\&/g')"
    if ! grep -q "^[[:space:]]*${esc_key}[[:space:]]*=" "$TMP_OUT" 2>/dev/null; then
        printf '%s=%s\n' "$key" "$val" >> "$TMP_OUT"
    fi
}

case "$MODE" in
hw_defaults)
    # Normalize CRLF -> LF and ensure trailing newline before appending.
    tr -d '\r' < "$IN_PARA" > "$TMP_OUT"
    printf '\n' >> "$TMP_OUT"

    # 1. Boot / DeviceInfo capability keys read by AppGallery essential-toolkit
    #    via 1-arg systemParameterEnhance.getSync() (throws 14700101 if absent).
    append_if_missing "ohos.boot.minisys.mode" "normal"
    append_if_missing "const.anco.enable_anco_service" "false"
    append_if_missing "const.dfx.enable_retail" "false"
    append_if_missing "const.cust.region" "cn"
    append_if_missing "const.cust.vendor" "hw"

    # 2. HMOS 7 cust.img (/etc/param/meta.para) version metadata.
    append_if_missing "const.comp.cust_version" "Cust-CHN 207.0.0.1(0001)"

    # 3. Missing non-Kirin keys from sys_prod/variant/hw_oem/ALN-AL00/etc/param/hw_defaults.para.
    append_if_missing "const.sceneboard.folder.guide_dialog_max_count" "10"
    append_if_missing "const.settings.auth_logo_show" "true"
    append_if_missing "const.settings.nal_show" "true"
    append_if_missing "persist.ouc.upgrade_high_temp_protection_threshold" "1"

    # 4. Missing non-Kirin OS/UI keys from sys_prod/variant/region_comm/china/etc/param/hw_defaults.para.
    append_if_missing "const.ai.feature_split_screen_doc_qa" "false"
    append_if_missing "const.call.intelligent_callui_enable" "true"
    append_if_missing "const.config.empty.package" "true"
    append_if_missing "const.contact.poster_guide_switch" "3"
    append_if_missing "const.contact.poster_support_type" "1"
    append_if_missing "const.dlp.hide_info_enable" "1"
    append_if_missing "const.meetime.support.d2d" "false"
    append_if_missing "const.tips.config.new_release" "false"
    append_if_missing "persist.systemui.liveSideCard" "true"
    append_if_missing "tips_os_features_usage_reporter_key_ver" "ALN-LGRP1-CHN 207.0.0.111(SP10)"

    # 5. Missing non-Hi1106 software HiGeo keys from chip_prod.img:/etc/param/higeo.para.
    append_if_missing "const.location.config.hw_higeo_map_matching" "1"
    append_if_missing "const.location.config.hw_higeo_nw_pos_db" "HUAWEI"
    append_if_missing "const.location.config.hw_higeo_pdrsupport" "true"

    [ -s "$TMP_OUT" ] || exit 3
    grep -q '^ohos\.boot\.minisys\.mode=normal$' "$TMP_OUT" || exit 3
    grep -q '^const\.cust\.region=cn$' "$TMP_OUT" || exit 3
    grep -q '^const\.comp\.cust_version=Cust-CHN 207\.0\.0\.1(0001)$' "$TMP_OUT" || exit 3
    ;;
*)
    echo "unknown mode: $MODE" >&2
    exit 2
    ;;
esac

mv -f "$TMP_OUT" "$OUT_PARA"
trap - EXIT
