#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Generate HMOS 7-native OnePlus 12 (SM8650 / waffle, 1440x3168 6.82" 120Hz OLED)
# display_manager_config.xml and hgm_policy_config.xml directly from HMOS 7's
# live /sys_prod/etc/ XMLs.
#
# Why: binding HMOS 6's chip_prod hgm_policy_config.xml onto HMOS 7 silently drops
# 9 HMOS 7 refresh-rate strategies (17, 18, 24-28), com_toutiao_kmp, oh_flutter_,
# and updated HMOS 7 animation/camera/float-window strategies. Patching HMOS 7's
# own sys_prod XMLs in-RAM preserves every HMOS 7 policy while setting:
#   - OnePlus 12 560 DPI + centered single punch-hole cutout (680 30 80 80 /
#     M680 30 L760 30 v 80 h -80 Z) instead of Mate 60 Pro's off-center 3-hole pill
#   - Kirin-specific LTPO TE-sync switch="0", default_refreshrate_mode="2" (120Hz),
#     fixed 120Hz strategies for High ("2") and Auto ("-1") with 120Hz UI/animation
#     power targets so OnePlus 12's Pixelworks Iris7 + QTI HWC3 stays silky-smooth at
#     120Hz without 60<->90<->120Hz SetActiveConfig thrashing (while keeping Setting
#     id="1" intact for explicit 60Hz Standard mode)
#
# Usage:
#   gen_sm8650_display_cfg.sh <mode: display|hgm|rcd> <in_xml> <out_xml>
set -eu

MODE="${1:-}"
IN_XML="${2:-}"
OUT_XML="${3:-}"

if [ -z "$MODE" ] || [ -z "$IN_XML" ] || [ -z "$OUT_XML" ]; then
    echo "usage: $0 <display|hgm> <in_xml> <out_xml>" >&2
    exit 2
fi
[ -f "$IN_XML" ] || { echo "missing input xml: $IN_XML" >&2; exit 1; }

TMP_OUT="${OUT_XML}.tmp.$$"
trap 'rm -f "$TMP_OUT"' EXIT

case "$MODE" in
display)
    sed \
        -e 's|<dpi>[0-9][0-9]*</dpi>|<dpi>560</dpi>|' \
        -e 's|<cutoutArea>[^<]*</cutoutArea>|<cutoutArea>680 30 80 80</cutoutArea>|' \
        -e 's|<defaultDisplayCutoutPath>[^<]*</defaultDisplayCutoutPath>|<defaultDisplayCutoutPath>M680 30 L760 30 v 80 h -80 Z</defaultDisplayCutoutPath>|' \
        "$IN_XML" > "$TMP_OUT"
    grep -q '<dpi>560</dpi>' "$TMP_OUT" || exit 3
    grep -q '<cutoutArea>680 30 80 80</cutoutArea>' "$TMP_OUT" || exit 3
    grep -q 'M680 30 L760 30 v 80 h -80 Z' "$TMP_OUT" || exit 3
    ;;
hgm)
    sed \
        -e 's|<Param name="default_refreshrate_mode" value="-1"/>|<Param name="default_refreshrate_mode" value="2"/>|g' \
        -e 's|<Ltpo name="switch" value="1"/>|<Ltpo name="switch" value="0"/>|g' \
        -e 's|<Setting id="2" strategy="8"|<Setting id="2" strategy="12"|g' \
        -e 's|<Setting id="-1" strategy="8"|<Setting id="-1" strategy="12"|g' \
        -e 's|<Setting name="animation_idle_fps" value="60"/>|<Setting name="animation_idle_fps" value="120"/>|g' \
        -e 's|<Setting name="ui_animation" value="60"/>|<Setting name="ui_animation" value="120"/>|g' \
        -e 's|<Setting name="display_sync" value="60"/>|<Setting name="display_sync" value="120"/>|g' \
        -e 's|<Setting name="ace_component" value="60"/>|<Setting name="ace_component" value="120"/>|g' \
        -e 's|<Setting name="display_soloist" value="60"/>|<Setting name="display_soloist" value="120"/>|g' \
        -e 's|preferred_fps="90"/>|preferred_fps="120"/>|g' \
        -e 's|preferred_fps="60"/>|preferred_fps="120"/>|g' \
        "$IN_XML" > "$TMP_OUT"
    grep -q '<Ltpo name="switch" value="0"/>' "$TMP_OUT" || exit 3
    ! grep -q '<Ltpo name="switch" value="1"/>' "$TMP_OUT" || exit 3
    ;;
rcd)
    # Disable Mate 60 Pro 1260x2720 RoundCornerDisplay software/HWC mask on
    # OnePlus 12 1440x3168 panel (eliminates 240/s RcdProcessInfo error spam).
    sed \
        -e 's|Support="true"|Support="false"|g' \
        "$IN_XML" > "$TMP_OUT"
    grep -q 'Support="false"' "$TMP_OUT" || exit 3
    ! grep -q 'Support="true"' "$TMP_OUT" || exit 3
    ;;
*)
    echo "unknown mode: $MODE" >&2
    exit 2
    ;;
esac

mv -f "$TMP_OUT" "$OUT_XML"
trap - EXIT
