#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Generate HMOS 7-native OnePlus 12 (SM8650 / waffle) CameraProfiles.json
# directly from HMOS 7's live /sys_prod/etc/camera/CameraProfiles.json.
#
# Why: ALN-AL00's CameraProfiles.json enables "isSupportHDRVividFunction": true
# and advertises 10-bit YCBCR_P010 / YCRCB_P010 in videoProfiles and
# videoPreviewProfiles. That causes Huawei Camera Video mode to request 10-bit
# format=2002 (YCRCB_P010) + AVRecorder isHdr=true even when the HAL only
# advertises 8-bit SDR color spaces, failing CaptureSession::ValidateOutputProfile
# and incompatible with our 8-bit SDR QTI OMX Venus video encoder (NV12/NV21).
# Patching HMOS 7's own sys_prod CameraProfiles.json in-RAM preserves every
# mode, resolution, zoom table, and metadata key while selecting 8-bit SDR
# YUV_420_SP video preview and recording cleanly.
#
# Usage:
#   gen_sm8650_camera_cfg.sh profiles <in_json> <out_json>
set -eu

MODE="${1:-}"
IN_JSON="${2:-}"
OUT_JSON="${3:-}"

if [ -z "$MODE" ] || [ -z "$IN_JSON" ] || [ -z "$OUT_JSON" ]; then
    echo "usage: $0 profiles <in_json> <out_json>" >&2
    exit 2
fi
[ -f "$IN_JSON" ] || { echo "missing input json: $IN_JSON" >&2; exit 1; }

TMP_OUT="${OUT_JSON}.tmp.$$"
trap 'rm -f "$TMP_OUT"' EXIT

case "$MODE" in
profiles)
    awk '
    BEGIN { has_prev = 0; prev = "" }
    {
        line = $0
        gsub(/"isSupportHDRVividFunction"[ \t]*:[ \t]*true/, "\"isSupportHDRVividFunction\": false", line)
        if (line ~ /"YCBCR_P010"/ || line ~ /"YCRCB_P010"/) {
            next
        }
        # OnePlus 12 front camera (cameraType 2, 32MP IMX615 21mm fixed lens) has 1.0x
        # native FOV (minZoom = 1.0), unlike ALN-AL00 front ultrawide [0.67, 0.8, 1].
        if (line ~ /^[ \t]*(0\.67|0\.8),[ \t]*$/) {
            next
        }
        if (has_prev) {
            if (line ~ /^[ \t]*\]/) {
                sub(/,[ \t]*$/, "", prev)
            }
            print prev
        }
        prev = line
        has_prev = 1
    }
    END {
        if (has_prev) {
            print prev
        }
    }
    ' "$IN_JSON" > "$TMP_OUT"
    [ -s "$TMP_OUT" ] || exit 3
    if grep -q '"YCBCR_P010"\|"YCRCB_P010"' "$TMP_OUT"; then
        exit 3
    fi
    if grep -q '"isSupportHDRVividFunction"[[:space:]]*:[[:space:]]*true' "$TMP_OUT"; then
        exit 3
    fi
    ;;
*)
    echo "unknown mode: $MODE" >&2
    exit 2
    ;;
esac

mv -f "$TMP_OUT" "$OUT_JSON"
trap - EXIT
