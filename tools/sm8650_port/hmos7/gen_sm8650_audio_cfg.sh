#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Generate HarmonyOS 7 SM8650 / OnePlus 12 (waffle) audio routing configs:
#   - `policy <in_xml> <out_xml>`: augments HMOS 7's live /vendor/etc/audio/audio_policy_config.xml
#     with `<pipe name="primary_input_AI" role="input">` (moduleName="Built_in_ai",
#     flag="AUDIO_INPUT_FLAG_AI") and `<pipe name="primary_input_voice_recognition" role="input">`
#     (moduleName="Built_in_voice_recognition", flag="AUDIO_INPUT_FLAG_VOICE_RECOGNITION"),
#     and appends `primary_input_voice_recognition` to input devices' `supportPipes`.
#   - `strategy <out_xml>`: emits `/vendor/etc/audio/audio_source_strategy.xml` with the exact
#     `<audio_source_strategy><audio_source_config>` hierarchy expected by HMOS 7
#     `AudioSourceStrategyParser::LoadConfig`, mapping `SOURCE_TYPE_VOICE_RECOGNITION` to
#     `primary_input_voice_recognition` (`AUDIO_INPUT_FLAG_VOICE_RECOGNITION`) so
#     `IsVoiceRecognitionIndependentRouteSupported()` returns true and XiaoYi PowerKey
#     (`com.huawei.hmos.aibase`, `useMicIn: true`, 16 kHz) opens cleanly instead of
#     "micin/ec capture denied: voice recognition independent route not supported".
#   - `concurrency <in_xml> <out_xml>`: augments `/vendor/etc/audio/audio_concurrency_config.xml`
#     with `"primary in voice recognition"` concurrency rules matching `"primary in AI"`.
#
# Usage:
#   gen_sm8650_audio_cfg.sh policy <in_xml> <out_xml>
#   gen_sm8650_audio_cfg.sh strategy <out_xml>
#   gen_sm8650_audio_cfg.sh concurrency <in_xml> <out_xml>
set -eu

MODE="${1:-}"

case "$MODE" in
policy)
    IN_XML="${2:-}"
    OUT_XML="${3:-}"
    if [ -z "$IN_XML" ] || [ -z "$OUT_XML" ]; then
        echo "usage: $0 policy <in_xml> <out_xml>" >&2
        exit 2
    fi
    [ -f "$IN_XML" ] || { echo "missing input xml: $IN_XML" >&2; exit 1; }
    TMP_OUT="${OUT_XML}.tmp.$$"
    trap 'rm -f "$TMP_OUT"' EXIT
    awk '
        BEGIN {
            have_ai = 0
            have_vr = 0
        }
        /<pipe name="primary_input_AI"/ { have_ai = 1 }
        /<pipe name="primary_input_voice_recognition"/ { have_vr = 1 }
        { lines[NR] = $0 }
        END {
            inserted = 0
            for (i = 1; i <= NR; i++) {
                line = lines[i]
                if (!inserted && line ~ /<pipe name="fast_input" role="input">/) {
                    if (!have_ai) {
                        print "                <pipe name=\"primary_input_AI\" role=\"input\">"
                        print "                    <paProp lib=\"libmodule-hdi-source.z.so\" role=\"source\" moduleName=\"Built_in_ai\"/>"
                        print "                    <streamProps>"
                        print "                        <streamProp format=\"s16le\" sampleRates=\"16000\" channelLayout=\"CH_LAYOUT_MONO\" bufferSize=\"640\" supportDevices=\"Builtin_Mic_In, Hifi_Headset_In, Wired_Headset_In, Bt_SCO_In\"/>"
                        print "                        <streamProp format=\"s16le\" sampleRates=\"16000\" channelLayout=\"CH_LAYOUT_STEREO\" bufferSize=\"1280\" supportDevices=\"Builtin_Mic_In, Hifi_Headset_In, Wired_Headset_In, Bt_SCO_In\"/>"
                        print "                        <streamProp format=\"s16le\" sampleRates=\"16000\" channelLayout=\"CH_LAYOUT_QUAD\" bufferSize=\"2560\" supportDevices=\"Builtin_Mic_In, Hifi_Headset_In, Wired_Headset_In, Bt_SCO_In\"/>"
                        print "                        <streamProp format=\"s16le\" sampleRates=\"48000\" channelLayout=\"CH_LAYOUT_STEREO\" bufferSize=\"3840\" supportDevices=\"Builtin_Mic_In, Hifi_Headset_In, Wired_Headset_In, Bt_SCO_In\"/>"
                        print "                    </streamProps>"
                        print "                    <attributes>"
                        print "                        <attribute name=\"flag\" value=\"AUDIO_INPUT_FLAG_AI\"/>"
                        print "                    </attributes>"
                        print "                </pipe>"
                    }
                    if (!have_vr) {
                        print "                <pipe name=\"primary_input_voice_recognition\" role=\"input\">"
                        print "                    <paProp lib=\"libmodule-hdi-source.z.so\" role=\"source\" moduleName=\"Built_in_voice_recognition\"/>"
                        print "                    <streamProps>"
                        print "                        <streamProp format=\"s16le\" sampleRates=\"16000\" channelLayout=\"CH_LAYOUT_MONO\" bufferSize=\"640\" supportDevices=\"Builtin_Mic_In, Hifi_Headset_In, Wired_Headset_In, Bt_SCO_In\"/>"
                        print "                        <streamProp format=\"s16le\" sampleRates=\"16000\" channelLayout=\"CH_LAYOUT_STEREO\" bufferSize=\"1280\" supportDevices=\"Builtin_Mic_In, Hifi_Headset_In, Wired_Headset_In, Bt_SCO_In\"/>"
                        print "                        <streamProp format=\"s16le\" sampleRates=\"16000\" channelLayout=\"CH_LAYOUT_QUAD\" bufferSize=\"2560\" supportDevices=\"Builtin_Mic_In, Hifi_Headset_In, Wired_Headset_In, Bt_SCO_In\"/>"
                        print "                        <streamProp format=\"s16le\" sampleRates=\"48000\" channelLayout=\"CH_LAYOUT_STEREO\" bufferSize=\"3840\" supportDevices=\"Builtin_Mic_In, Hifi_Headset_In, Wired_Headset_In, Bt_SCO_In\"/>"
                        print "                    </streamProps>"
                        print "                    <attributes>"
                        print "                        <attribute name=\"flag\" value=\"AUDIO_INPUT_FLAG_VOICE_RECOGNITION\"/>"
                        print "                    </attributes>"
                        print "                </pipe>"
                    }
                    inserted = 1
                }
                if (line ~ /supportPipes="[^"]*primary_input_AI"/ && line !~ /primary_input_voice_recognition/) {
                    sub(/primary_input_AI"/, "primary_input_AI,primary_input_voice_recognition\"", line)
                }
                print line
            }
        }
    ' "$IN_XML" > "$TMP_OUT"
    grep -q '<pipe name="primary_input_AI" role="input">' "$TMP_OUT" || exit 3
    grep -q '<pipe name="primary_input_voice_recognition" role="input">' "$TMP_OUT" || exit 3
    grep -q 'moduleName="Built_in_voice_recognition"' "$TMP_OUT" || exit 3
    grep -q 'value="AUDIO_INPUT_FLAG_VOICE_RECOGNITION"' "$TMP_OUT" || exit 3
    mv -f "$TMP_OUT" "$OUT_XML"
    trap - EXIT
    ;;
strategy)
    OUT_XML="${2:-}"
    if [ -z "$OUT_XML" ]; then
        echo "usage: $0 strategy <out_xml>" >&2
        exit 2
    fi
    TMP_OUT="${OUT_XML}.tmp.$$"
    trap 'rm -f "$TMP_OUT"' EXIT
    cat > "$TMP_OUT" <<'EOF_AUDIO_SRC_STRATEGY'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<audio_source_strategy>
    <audio_source_config>
        <sourceType source="SOURCE_TYPE_VOICE_RECOGNITION" hdiSource="SOURCE_TYPE_VOICE_RECOGNITION">
            <item adapter="primary" pipe="primary_input_voice_recognition" audioFlag="AUDIO_INPUT_FLAG_VOICE_RECOGNITION" priority="1"/>
        </sourceType>
    </audio_source_config>
</audio_source_strategy>
EOF_AUDIO_SRC_STRATEGY
    grep -q '<audio_source_config>' "$TMP_OUT" || exit 3
    grep -q 'SOURCE_TYPE_VOICE_RECOGNITION' "$TMP_OUT" || exit 3
    grep -q 'pipe="primary_input_voice_recognition"' "$TMP_OUT" || exit 3
    grep -q 'audioFlag="AUDIO_INPUT_FLAG_VOICE_RECOGNITION"' "$TMP_OUT" || exit 3
    mv -f "$TMP_OUT" "$OUT_XML"
    trap - EXIT
    ;;
concurrency)
    IN_XML="${2:-}"
    OUT_XML="${3:-}"
    if [ -z "$IN_XML" ] || [ -z "$OUT_XML" ]; then
        echo "usage: $0 concurrency <in_xml> <out_xml>" >&2
        exit 2
    fi
    [ -f "$IN_XML" ] || { echo "missing input xml: $IN_XML" >&2; exit 1; }
    TMP_OUT="${OUT_XML}.tmp.$$"
    trap 'rm -f "$TMP_OUT"' EXIT
    if grep -q 'primary in voice recognition' "$IN_XML"; then
        cp -f "$IN_XML" "$TMP_OUT"
    else
        awk '
            /<\/audioConcurrencyPolicy>/ {
                print "    <existingStream name=\"primary in voice recognition\">"
                print "        <incomingStream name=\"primary out\" action=\"play both\"/>"
                print "        <incomingStream name=\"primary in\" action=\"play both\"/>"
                print "        <incomingStream name=\"fast out normal\" action=\"play both\"/>"
                print "        <incomingStream name=\"fast in normal\" action=\"play both\"/>"
                print "        <incomingStream name=\"direct out normal\" action=\"play both\"/>"
                print "        <incomingStream name=\"voip out\" action=\"play both\"/>"
                print "        <incomingStream name=\"voip in\" action=\"play both\"/>"
                print "        <incomingStream name=\"cellular call out\" action=\"play both\"/>"
                print "        <incomingStream name=\"cellular call in\" action=\"play both\"/>"
                print "        <incomingStream name=\"offload out\" action=\"play both\"/>"
                print "        <incomingStream name=\"multichannel out\" action=\"play both\"/>"
                print "        <incomingStream name=\"primary in AI\" action=\"play both\"/>"
                print "        <incomingStream name=\"primary in voice recognition\" action=\"mix\"/>"
                print "    </existingStream>"
                print $0
                next
            }
            {
                print $0
                if ($0 ~ /<incomingStream name="primary in AI"/) {
                    print "        <incomingStream name=\"primary in voice recognition\" action=\"play both\"/>"
                }
            }
        ' "$IN_XML" > "$TMP_OUT"
    fi
    grep -q '<existingStream name="primary in voice recognition">' "$TMP_OUT" || exit 3
    grep -q '<incomingStream name="primary in voice recognition" action="mix"/>' "$TMP_OUT" || exit 3
    mv -f "$TMP_OUT" "$OUT_XML"
    trap - EXIT
    ;;
*)
    echo "usage: $0 <policy|strategy|concurrency> ..." >&2
    exit 2
    ;;
esac
