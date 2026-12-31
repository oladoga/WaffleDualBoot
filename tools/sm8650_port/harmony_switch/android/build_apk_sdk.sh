#!/usr/bin/env bash
# Build a real, signed, installable Android 16 `HarmonySwitch-debug.apk`
# directly with stock Android SDK tools (`javac` + `aapt2` + `d8` + `zipalign` + `apksigner`),
# bundling `artifacts/harmonyboot/hb_switch.arm64` inside `lib/arm64-v8a/libhb_switch.so`.
# Zero Gradle/Maven network download required.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
APP_DIR="$SCRIPT_DIR/app/src/main"
TEST_DIR="$SCRIPT_DIR/app/src/test"
OUT_DIR="$REPO_ROOT/artifacts/harmony_switch"
HB_SWITCH_ARM64="$REPO_ROOT/artifacts/harmonyboot/hb_switch.arm64"

if [ ! -f "$HB_SWITCH_ARM64" ]; then
    make -C "$REPO_ROOT/tools/sm8650_port/harmonyboot" arm64
fi
[ -f "$HB_SWITCH_ARM64" ] || { echo "Missing $HB_SWITCH_ARM64" >&2; exit 1; }

# Locate Android SDK platform jar & build-tools
ANDROID_JAR=""
for p in \
    "${ANDROID_HOME:-}/platforms/android-35/android.jar" \
    "$HOME/Library/Android/sdk/platforms/android-35/android.jar" \
    "$HOME/dev/env/android-sdk/platforms/android-35/android.jar" \
    "$HOME/Library/Android/sdk/platforms/android-34/android.jar"; do
    [ -f "$p" ] && { ANDROID_JAR="$p"; break; }
done
[ -n "$ANDROID_JAR" ] || { echo "Missing Android SDK android.jar (API 34/35)" >&2; exit 1; }

BUILD_TOOLS=""
for bt in \
    "${ANDROID_HOME:-}/build-tools/"* \
    "$HOME/dev/env/android-sdk/build-tools/"* \
    "$HOME/Library/Android/sdk/build-tools/"*; do
    if [ -x "$bt/aapt2" ] && [ -x "$bt/d8" ] && [ -x "$bt/zipalign" ] && [ -x "$bt/apksigner" ]; then
        BUILD_TOOLS="$bt"
    fi
done
[ -n "$BUILD_TOOLS" ] || { echo "Missing Android SDK build-tools (aapt2/d8/zipalign/apksigner)" >&2; exit 1; }

mkdir -p "$OUT_DIR"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/hoa-harmonyswitch-apk-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/res_flat" "$WORK/gen" "$WORK/classes" "$WORK/test_classes" "$WORK/dex" "$WORK/apk_stage/lib/arm64-v8a"

echo "[HarmonySwitch-APK] 1/6 Running JVM OneShotToken self-test..."
javac -source 17 -target 17 -Werror -Xlint:all \
    -d "$WORK/test_classes" \
    "$APP_DIR/java/dev/harmonyonandroid/harmonyswitch/OneShotToken.java" \
    "$TEST_DIR/java/dev/harmonyonandroid/harmonyswitch/OneShotTokenTest.java"
java -cp "$WORK/test_classes" dev.harmonyonandroid.harmonyswitch.OneShotTokenTest

echo "[HarmonySwitch-APK] 2/6 Compiling Android resources with aapt2..."
"$BUILD_TOOLS/aapt2" compile --dir "$APP_DIR/res" -o "$WORK/res_flat/res.zip"
"$BUILD_TOOLS/aapt2" link \
    -I "$ANDROID_JAR" \
    --manifest "$APP_DIR/AndroidManifest.xml" \
    --java "$WORK/gen" \
    --min-sdk-version 31 \
    --target-sdk-version 35 \
    --version-code 4313 \
    --version-name "43.13" \
    -o "$WORK/base.apk" \
    "$WORK/res_flat/res.zip"

echo "[HarmonySwitch-APK] 3/6 Compiling Java 17 app sources..."
javac -source 17 -target 17 -Werror -Xlint:all,-deprecation \
    -classpath "$ANDROID_JAR" \
    -d "$WORK/classes" \
    "$WORK/gen/dev/harmonyonandroid/harmonyswitch/R.java" \
    "$APP_DIR/java/dev/harmonyonandroid/harmonyswitch/"*.java

echo "[HarmonySwitch-APK] 4/6 Dexing bytecode with d8..."
find "$WORK/classes" -name '*.class' | sort > "$WORK/class_list.txt"
"$BUILD_TOOLS/d8" \
    --min-api 31 \
    --lib "$ANDROID_JAR" \
    --output "$WORK/dex" \
    $(cat "$WORK/class_list.txt")

echo "[HarmonySwitch-APK] 5/6 Bundling classes.dex + lib/arm64-v8a/libhb_switch.so & aligning..."
cp "$WORK/base.apk" "$WORK/unaligned.apk"
cp "$WORK/dex/classes.dex" "$WORK/apk_stage/classes.dex"
cp "$HB_SWITCH_ARM64" "$WORK/apk_stage/lib/arm64-v8a/libhb_switch.so"
chmod 0755 "$WORK/apk_stage/lib/arm64-v8a/libhb_switch.so"
(
    cd "$WORK/apk_stage"
    zip -q -u "$WORK/unaligned.apk" classes.dex
    zip -q -u -0 "$WORK/unaligned.apk" lib/arm64-v8a/libhb_switch.so
)
"$BUILD_TOOLS/zipalign" -f -p 4 "$WORK/unaligned.apk" "$WORK/aligned.apk"

echo "[HarmonySwitch-APK] 6/6 Signing & verifying APK with apksigner..."
KEYSTORE="$OUT_DIR/debug-dev.keystore"
if [ ! -f "$KEYSTORE" ]; then
    keytool -genkeypair -noprompt \
        -keystore "$KEYSTORE" \
        -storepass android -keypass android \
        -alias harmony_switch_debug \
        -keyalg RSA -keysize 2048 -validity 3650 \
        -dname "CN=HarmonySwitch Dev, O=HarmonyOnAndroid, C=US" >/dev/null 2>&1
    chmod 0600 "$KEYSTORE"
fi

APK_OUT="$OUT_DIR/HarmonySwitch-debug.apk"
"$BUILD_TOOLS/apksigner" sign \
    --ks "$KEYSTORE" \
    --ks-key-alias harmony_switch_debug \
    --ks-pass pass:android \
    --key-pass pass:android \
    --v1-signing-enabled true \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "$APK_OUT" \
    "$WORK/aligned.apk"
rm -f "${APK_OUT}.idsig"

"$BUILD_TOOLS/apksigner" verify --verbose "$APK_OUT" | grep -E 'Verifies|Verified using'
"$BUILD_TOOLS/aapt2" dump badging "$APK_OUT" | grep -E 'package:|sdkVersion:|targetSdkVersion:|native-code:'
shasum -a 256 "$APK_OUT"
echo "HARMONYSWITCH_ANDROID_APK_BUILD_AND_VERIFY_PASS $APK_OUT"
