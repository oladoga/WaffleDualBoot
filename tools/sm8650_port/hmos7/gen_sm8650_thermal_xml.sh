#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Dynamically generate OnePlus 12 (SM8650 / pineapple) HarmonyOS 7 `thermal_hdi_config.xml`
# by scanning real Linux `/sys/class/thermal/thermal_zone*/type` nodes at boot.
#
# Replaces Huawei Kirin `ALN` hardcoded zones (`system_h`, `rfboard`, `sys/class/hw_thermal/...`)
# with real SM8650 `qcom_tsens` / `horae_shell_temp` / `battery` / `pm8550b` sysfs paths while
# preserving the exact 8 sensor names expected by HMOS 7 `thermal_service` and `power_host`.
#
# Usage:
#   gen_sm8650_thermal_xml.sh [SYSFS_ROOT] [OUT_XML]
#   (defaults: SYSFS_ROOT="" -> /sys, OUT_XML=stdout)
set -eu

SYS_PREFIX="${1:-}"
OUT_XML="${2:-}"
TZ_BASE="${SYS_PREFIX}/sys/class/thermal"

# Return 0 if a thermal_zone type/temp is a real valid temperature sensor
# (excludes Qualcomm BCL/IBAT current monitors, VBAT voltage, and -273000 uninit zones).
is_valid_temp_zone() {
    t="$1"
    v="$2"
    case "$t" in
        *-bcl-*|*-ibat-*|bcl_warn|vbat|socd|epm*|sub1_*|mmw0|mmw1|sdr0_pa|pm8550b_lite_tz)
            return 1
            ;;
    esac
    case "$v" in
        ''|*[!0-9-]*) return 1 ;;
    esac
    # Reject uninitialized (-273000 mC), disabled shell_* (0 mC), or implausible (>95 C) readings
    case "$t" in
        shell_*) [ "$v" -gt 0 ] || return 1 ;;
    esac
    [ "$v" -ge -20000 ] && [ "$v" -le 95000 ] || return 1
    return 0
}

# Match the first existing valid thermal_zone whose `type` matches any pattern in priority order.
find_tz_temp() {
    for pat in "$@"; do
        for tz in "${TZ_BASE}"/thermal_zone*; do
            [ -r "${tz}/type" ] && [ -r "${tz}/temp" ] || continue
            t="$(tr -d '\r\n' < "${tz}/type" 2>/dev/null || true)"
            v="$(tr -d '\r\n ' < "${tz}/temp" 2>/dev/null || true)"
            is_valid_temp_zone "$t" "$v" || continue
            case "$t" in
                $pat)
                    # Strip optional host test SYS_PREFIX so emitted XML always uses target `/sys/...`
                    rel="${tz#${SYS_PREFIX}}"
                    printf '%s/temp' "$rel"
                    return 0
                    ;;
            esac
        done
    done
    return 1
}

# Resolve real SM8650 / OnePlus 12 thermal zones.
# CRITICAL: Huawei Kirin `system_h`, `Battery`, `charger`, `shell_*`, and `ambient` are
# PCB / skin / battery NTC sensors (~25-48 C) with emergency shutdown thresholds (~55-65 C).
# NEVER fall back those zones to hot `cpu-*` / `cpuss-*` die sensors (which spike 70-85 C
# during boot and trigger false thermal_service over-temp shutdowns!).
TZ_SOC="$(find_tz_temp 'cpu-1-0-0' 'cpu-1-0' 'cpu-0-0-0' 'cpu-0-0' 'cpuss-0' 'cpuss-*' 'soc*' || true)"
TZ_GPU="$(find_tz_temp 'gpuss-0' 'gpuss-*' 'gpu*' || printf '%s' "$TZ_SOC")"
TZ_SYSH="$(find_tz_temp 'skin-msm-therm*' 'xo-therm*' 'quiet-therm*' 'ddr' 'aoss-0' || true)"
TZ_BAT="$(find_tz_temp 'battery' 'Battery' 'batt-therm' 'batt*' 'oplus_chg*' || true)"
TZ_CHG="$(find_tz_temp 'pm8550b_tz' 'pm8550b-die*' 'chg-therm*' 'usb-therm' 'svooc_mos_btb_usr' 'smb*' 'charger*' || printf '%s' "$TZ_BAT")"
TZ_RF="$(find_tz_temp 'pa-therm*' 'wlan-therm*' 'modem*' 'mdmss-0' 'mdmss-*' 'rf*' 'conn-therm*' 'xo-therm*' || true)"
TZ_FRAME="$(find_tz_temp 'shell_frame' 'horae_shell*' 'skin-msm-therm*' 'skin-therm*' 'quiet-therm*' 'xo-therm*' || printf '%s' "$TZ_BAT")"
TZ_FRONT="$(find_tz_temp 'shell_front' 'shell_frame' 'horae_shell*' 'skin-msm-therm*' 'disp*' 'quiet-therm*' || printf '%s' "$TZ_FRAME")"
TZ_BACK="$(find_tz_temp 'shell_back' 'shell_frame' 'horae_shell*' 'skin-msm-therm*' || printf '%s' "$TZ_FRAME")"
TZ_AMB="$(find_tz_temp 'quiet-therm*' 'xo-therm*' 'ambient*' 'shell_frame' || printf '%s' "$TZ_FRAME")"

# Backlight path for thermal tracing (SM8650 BOE AA545 panel0-backlight)
BL_PATH="/sys/class/backlight/panel0-backlight/brightness"
if [ ! -e "${SYS_PREFIX}${BL_PATH}" ] && [ -e "${SYS_PREFIX}/sys/class/leds/lcd-backlight/brightness" ]; then
    BL_PATH="/sys/class/leds/lcd-backlight/brightness"
fi

emit_xml() {
    printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>'
    printf '%s\n' '<thermal version="HOS4.x-SM8650" product="waffle">'
    printf '%s\n' '    <base>'
    printf '%s\n' '        <item tag="sim_tz" value="0"/>'
    printf '%s\n' '    </base>'
    printf '%s\n' '    <polling name="thermal">'
    printf '%s\n' '        <group name="actual" interval="5000">'
    [ -n "$TZ_SYSH" ]  && printf '            <thermal_node type="system_h" path="%s"/>\n' "$TZ_SYSH"
    [ -n "$TZ_SOC" ]   && printf '            <thermal_node type="soc" path="%s"/>\n' "$TZ_SOC"
    [ -n "$TZ_GPU" ]   && printf '            <thermal_node type="gpu" path="%s"/>\n' "$TZ_GPU"
    [ -n "$TZ_CHG" ]   && printf '            <thermal_node type="charger" path="%s"/>\n' "$TZ_CHG"
    [ -n "$TZ_BAT" ]   && printf '            <thermal_node type="Battery" path="%s"/>\n' "$TZ_BAT"
    [ -n "$TZ_BAT" ]   && printf '            <thermal_node type="battery" path="%s"/>\n' "$TZ_BAT"
    [ -n "$TZ_RF" ]    && printf '            <thermal_node type="rfboard" path="%s"/>\n' "$TZ_RF"
    [ -n "$TZ_FRAME" ] && printf '            <thermal_node type="shell_frame" path="%s"/>\n' "$TZ_FRAME"
    [ -n "$TZ_FRONT" ] && printf '            <thermal_node type="shell_front" path="%s"/>\n' "$TZ_FRONT"
    [ -n "$TZ_BACK" ]  && printf '            <thermal_node type="shell_back" path="%s"/>\n' "$TZ_BACK"
    [ -n "$TZ_AMB" ]   && printf '            <thermal_node type="ambient" path="%s"/>\n' "$TZ_AMB"
    printf '%s\n' '        </group>'
    printf '%s\n' '    </polling>'
    printf '%s\n' '    <tracing outpath="/data/vendor/log/thermal/thermal-log">'
    printf '%s\n' '        <node>'
    printf '%s\n' '            <title name="brightness"/>'
    printf '            <value path="%s"/>\n' "$BL_PATH"
    printf '%s\n' '        </node>'
    cnt=0
    for tz in "${TZ_BASE}"/thermal_zone*; do
        [ -r "${tz}/type" ] && [ -r "${tz}/temp" ] || continue
        t="$(tr -d '\r\n' < "${tz}/type" 2>/dev/null || true)"
        v="$(tr -d '\r\n ' < "${tz}/temp" 2>/dev/null || true)"
        is_valid_temp_zone "$t" "$v" || continue
        rel="${tz#${SYS_PREFIX}}"
        printf '%s\n' '        <node>'
        printf '            <title path="%s/type"/>\n' "$rel"
        printf '            <value path="%s/temp"/>\n' "$rel"
        printf '%s\n' '        </node>'
        cnt=$((cnt + 1))
        [ "$cnt" -ge 16 ] && break
    done
    printf '%s\n' '    </tracing>'
    printf '%s\n' '</thermal>'
}

if [ -n "$OUT_XML" ]; then
    emit_xml > "$OUT_XML"
else
    emit_xml
fi
