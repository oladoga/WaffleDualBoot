# 04. Haptics Pipeline: PM8550B 130 Hz X-Axis Linear Motor & `IsVibratorRunning` Fix

> **Scope**: Commercial HarmonyOS 6 `sensors` (`libmiscdevice_service.z.so`) -> `vibrator_host` (`libvibrator_interface_service_2.0.z.so`, uid `3034`) -> custom SM8650 LRA VDI (`/vendor/lib64/libhdi_vibrator_impl.z.so`) -> Qualcomm PM8550B `qcom-hv-haptics` kernel input force-feedback driver (`/dev/input/event*`).
> **Evidence Tier**: `DEVICE_RAM_ONLY_EVIDENCE` (live-verified on physical OnePlus 12 `v28`–`v30`) + `STATIC_REPO_EVIDENCE`.
> **Key Source Files**:
> - [vibrator_hmos6_qcom_lra.cpp](../tools/sm8650_port/hmos6_waffle/vibrator_hmos6_qcom_lra.cpp)
> - [init-waffle-hmos6.sh](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh)

---

## 1. No Haptics / Clunky Rotor-Like Blast on OpenHarmony & HarmonyOS 6

### Symptom
- Early bring-up either produced **zero vibration** (stock Commercial `libhdi_vibrator_impl.z.so` looked for Kirin `/sys/class/leds/vibrator` and `/dev/haptics`, which do not exist on SM8650) or **clunky, full-power ERM-style buzzing** when driven with raw maximum-level `FF_CONSTANT`.

### Root Cause
1. **Commercial VDI Hardware Mismatch**: Stock Commercial `libhdi_vibrator_impl.z.so` targets Kirin sysfs/richtap nodes (`/sys/class/leds/vibrator`, `/dev/haptics`, `/chip_prod/etc/vibrator/hdhaptic/librichtap_decoder.z.so`).
2. **Qualcomm PM8550B LRA Interface**: On OnePlus 12 (SM8650), the 130 Hz X-axis linear resonant actuator (9 ohm nominal impedance) is exposed via the Linux input force-feedback (`EV_FF`) device named `"qcom-hv-haptics"`.
   - Driving it with `FF_PERIODIC` + `waveform = FF_CUSTOM` + `custom_data[0] = 0x8000 | primId` (`QCOM_PRIMITIVE_BIT`, `primId` `1..4`) triggers hardware-calibrated `~13.3 ms` resonant LRA waveforms with automatic active braking (`wait ~7.5 ms for brake pattern to complete`).
   - `/dev/input/event*` numbering shifts across boots (e.g., `event7` vs `event8`), and defaults to `0660 root:input`, which uid `3034` (`vibrator_host`) cannot open without permission setup.

### Fix
1. **Dynamic Discovery & Permissions** ([init-waffle-hmos6.sh](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh)):
   - Scan `/sys/class/input/input*/name` at boot for `qcom-hv-haptics`, resolve its `/dev/input/event*` node dynamically, and `chmod 0666` so `vibrator_host` (uid `3034`) can open it.
   - Bind-mount our custom `libhdi_vibrator_impl.z.so` read-only onto `/vendor/lib64/libhdi_vibrator_impl.z.so`.
2. **ABI-Exact Commercial `V2_0` VDI Implementation** ([vibrator_hmos6_qcom_lra.cpp](../tools/sm8650_port/hmos6_waffle/vibrator_hmos6_qcom_lra.cpp)):
   - Export `hdfVdiDesc` (`VdiWrapperVibrator`, `moduleVersion = 1`) matching Commercial `libvibrator_interface_service_2.0.z.so`'s exact 35-slot (`0x128 B`) `OHOS::HDI::Vibrator::V1_1::IVibratorInterfaceVdi` vtable (`Init`, `StartOnce`, `Start`, `Stop`, `GetVibratorInfo` `28 B` struct, `GetDeviceVibratorInfo`, `EnableVibratorModulation`, `EnableCompositeEffect`, `GetEffectInfo`, `IsVibratorRunning`, `PlayHapticPattern`, `GetHapticCapacity`, `GetHapticStartUpTime`, `StartByIntensity`, `GetAllWaveInfo`, and `V2_0` session overloads `PlayPatternBySessionId`, `PlayPackageBySession`, `StopVibrateBySessionId`).
   - Map short taps (`<= 30 ms`), preset effects, and transient HD-haptic events to calibrated LRA resonant primitives `1..4` (`0x2200..0x5E00` -> `~650–1760 mV` Vmax) instead of harsh `FF_CONSTANT` slams.
   - Use a single interruptible background worker (`PatternWorkerLoop`) for multi-beat `PlayHapticPattern` / `PlayPackageBySession` / `EnableCompositeEffect` sequences with immediate preemption on `Stop()` or new haptic events.

---

## 2. Dialer Keypad & Long-Press Haptics Silently Failing (`error.code: 14600101`)

### Symptom
- On `v28`/`v29`, some system touch haptics worked, **but dialer keypad taps and long-press feedback completely failed to vibrate**.
- Persistent `hilog` captured `com.ohos.contacts` calling:
  ```
  VibratorServiceClient: PlayPrimitiveEffect("haptic.long_press_light")
  ContactLog: VibrationUtils: onceVibration fail, error.code: 14600101, error.message: Device operation failed.
  ```
  preceded by `sensors/MiscdeviceService: ShouldIgnoreVibrate`.

### Root Cause
Disassembling Commercial `libmiscdevice_service.z.so` (`PlayPrimitiveEffect` -> `StartVibrateThreadControl` -> `VibrationPriorityManager::ShouldIgnoreVibrate`) revealed the exact failure path:
1. Before dispatching any `PlayPrimitiveEffect` / `StartVibrator` request, `VibrationPriorityManager::ShouldIgnoreVibrate()` queries **`IsVibratorRunning()`** on the VDI.
2. If `IsVibratorRunning()` returns `false`, `ShouldIgnoreVibrate` logs *"There is no vibration at the moment, it can vibrate"* and immediately allows the vibration (`ret = 0`).
3. If `IsVibratorRunning()` returns **`true`**, `ShouldIgnoreVibrate` treats the motor as busy and compares priorities — rejecting lower-priority `TOUCH`/`UNKNOWN` or repeated effects (dialer keys, long-press) with `ret = 5` (repeat) or `ret = 7` (low priority), which makes `PlayPrimitiveEffect` return `-1` -> JS/NDK **`14600101 (Device operation failed)`**!
4. In `v28`, `Hmos6QcomLraVdi::TriggerPlayLocked()` set `running_ = true;` and **only cleared it in `StopHwLocked()`** — never when a finite `13.3 ms` LRA primitive finished! Thus after the very first vibration after boot, `IsVibratorRunning()` returned **`true` permanently**, causing `VibrationPriorityManager` to block dialer and long-press haptics!
5. In addition, Commercial HarmonyOS 6 uses underscore-named presets like `haptic.long_press_light` (not only dot-separated `haptic.long_press.light`) and benefits from a slightly firmer LRA perceptual floor (`0x2200` vs `0x1200`) on PM8550B.

### Fix (`v30`)
In [vibrator_hmos6_qcom_lra.cpp](../tools/sm8650_port/hmos6_waffle/vibrator_hmos6_qcom_lra.cpp):
1. Track `std::chrono::steady_clock::time_point runningUntil_` in `Hmos6QcomLraVdi`:
   - `PlayPrimitiveLocked()` records `runningUntil_ = now + 14 ms` (matching hardware `~13.3 ms` primitive duration).
   - `PlayConstantLocked()` records `runningUntil_ = now + durationMs`.
   - `StopHwLocked()` clears `running_ = false` and `runningUntil_ = {}`.
   - `IsVibratorRunning(bool &state)` checks `running_ && (steady_clock::now() < runningUntil_)` and automatically resets `running_ = false` once elapsed.
2. Add explicit Commercial preset entries (`haptic.long_press_light`, `haptic.long_press_medium`, `haptic.long_press_heavy`, `haptic.dialer`, `haptic.keyboard`, `haptic.drag`, `haptic.effect.{tick,click,heavy_click,double_click}`), accept any non-empty vendor scene string without rejecting with `HDF_ERR_INVALID_PARAM`, and tune `ScalePrimitiveMagnitude()` to `0x2200..0x5E00`.

### Verification (`v30` Live Hardware Test)
End-to-end HDI IPC probe against live `vibrator_host` (`libhdi_vibrator_impl.z.so.v30`, SHA-256 `545a245b...`):
```
initial IsVibratorRunning=0
GetEffectInfo(haptic.long_press_light): ret=0 sup=1 dur=18
StartByIntensity(haptic.long_press_light,65): ret=0 running_now=1 running_after_30ms=0
StartByIntensity(haptic.dialer,65): ret=0 running_now=1 running_after_30ms=0
StartOnce(15): ret=0 running_now=1 running_after_30ms=0
```
Kernel `dmesg` confirmed real PM8550B 130 Hz LRA resonant primitive playback (`upload primitive effect 1, vmax=1068`, `Set Vmax to 1022/1068 mV`, `LRA nominal impedance is 9 ohm`, active brake `7586 us`).

---

## Porting Checklist for Future Agents
1. **ALWAYS track finite hardware playback duration (`runningUntil_`) in `IsVibratorRunning()`** on every `EV_FF` / `qcom-hv-haptics` / custom vibrator VDI — leaving `running_ = true` after a one-shot tick breaks HarmonyOS `VibrationPriorityManager` for dialer and long-press haptics!
2. **Verify the exact 35-slot vtable & `28 B` `HdfVibratorInfoVdi` ABI** against target `libvibrator_interface_service_2.0.z.so`.
3. **Always discover `/dev/input/event*` dynamically via `/sys/class/input/input*/name`** — event indices shift across boots.
