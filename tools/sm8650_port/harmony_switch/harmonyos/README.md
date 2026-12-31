# HarmonySwitch for HarmonyOS 7 (ArkTS Stage Model)

Native OLED-black ArkTS companion app for switching between **HarmonyOS 7** and **Android 16** (or rebooting straight back into HarmonyOS 7 / HarmonyBoot OLED menu) using the atomic `HBO1` token at `/data/vendor/harmonyboot/next_boot`.

## How It Works
1. Writes an atomic temp→fsync→rename `HBO1` + IEEE 802.3 CRC32 token to `/data/vendor/harmonyboot/next_boot` (which lives on the dedicated 80 GiB `hmos_data` partition mounted as `/data` in HarmonyOS 7).
2. Calls `@ohos.power.reboot(...)` if the HAP is signed with system-level `ohos.permission.REBOOT`.
3. Even with standard personal/developer signing (without privileged `REBOOT` permission), the token is still atomically armed — simply press Power → **Restart** and HarmonyBoot `v43r12+` consumes the token before boot and enters the selected OS directly!
4. CLI alternative over `hdc shell`: `/data/vendor/harmonyboot/hb_switch` is not required because early-boot `hb_v42_run` reads `/data/vendor/harmonyboot/next_boot` directly, and you can also invoke `hb_switch --set android|harmony|menu --root /data` over `hdc shell`.

## Build & Install (DevEco Studio / `hvigorw` + `hdc`)
1. Open `tools/sm8650_port/harmony_switch/harmonyos` in DevEco Studio (API 12+ / HarmonyOS 5+/6+/7+ SDK).
2. Configure automatic signing (or system profile for direct `ohos.permission.REBOOT`), then build:
   ```bash
   hvigorw assembleHap --mode module -p product=default -p buildMode=debug
   ```
3. Install onto the OnePlus 12 running HarmonyOS 7:
   ```bash
   hdc install -r entry/build/default/outputs/default/entry-default-signed.hap
   ```
