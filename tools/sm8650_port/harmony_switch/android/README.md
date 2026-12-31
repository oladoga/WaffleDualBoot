# HarmonySwitch for Android 16

Lightweight OLED-black Android 16 companion app + Quick Settings tile for one-tap dual-OS switching into **HarmonyOS 7** via HarmonyBoot `v43r12+`.

## Safety Invariants
- Uses ONLY the dedicated unencrypted 80 GiB `hmos_data` (`sda15`) partition at `vendor/harmonyboot/next_boot` (`HBO1` + IEEE 802.3 CRC32).
- Strictly single-use (`consume-before-boot`): early PID-1 `hb_v42_run` validates and atomically unlinks + fsyncs `next_boot` BEFORE launching the target OS.
- NEVER writes to `misc`, `boot_b`, GPT, or Android `userdata`.
- Zero arbitrary shell execution: `SwitchController` enforces an allowlist of fixed `hb_switch` flags.

## Option A — Direct Standalone Build (Zero Gradle Download, Recommended)
Uses local JDK 17 + Android SDK (`aapt2`, `d8`, `zipalign`, `apksigner`) to run the JVM self-test, bundle `artifacts/harmonyboot/hb_switch.arm64` inside `lib/arm64-v8a/libhb_switch.so`, and sign a ready-to-install APK:

```bash
bash tools/sm8650_port/harmony_switch/android/build_apk_sdk.sh
adb install -r artifacts/harmony_switch/HarmonySwitch-debug.apk
```

## Option B — Android Studio / Gradle Build
```bash
make -C tools/sm8650_port/harmonyboot arm64
mkdir -p tools/sm8650_port/harmony_switch/android/app/src/main/jniLibs/arm64-v8a
cp artifacts/harmonyboot/hb_switch.arm64 \
   tools/sm8650_port/harmony_switch/android/app/src/main/jniLibs/arm64-v8a/libhb_switch.so
cd tools/sm8650_port/harmony_switch/android
gradle assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

After installation, add the **HarmonyOS 7** tile from Android 16's Quick Settings editor for one-tap switching from the notification shade.
