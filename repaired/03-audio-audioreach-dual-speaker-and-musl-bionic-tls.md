# 03. Audio Pipeline: SM8650 AudioReach Dual Speakers & ARM64 musl-vs-Bionic TLS Canary Fix

> **Scope**: Commercial HarmonyOS 6 `audio_host` (`libaudio_primary_impl.z.so`, uid `3127`) bridged via `libhybris` to Qualcomm SM8650 AudioReach `audio.primary.pineapple.so` -> PAL / AGM / ACDB / ADSP -> dual TFA98xx smart speaker amplifiers (`I2C 4-0034` & `4-0035`) and dual WCD939x SoundWire microphones (`handset-mic` / `AMIC1` + `AMIC5` on `CODEC_DMA-LPAIF_RXTX-TX-3`).
> **Evidence Tier**: `DEVICE_RAM_ONLY_EVIDENCE` (playback live-verified on `v29`–`v33r1`, user confirmed hands-on: *"1. 是的，全部正常"*; dual-AMIC microphone capture & full-duplex acoustic loopback live-verified on `v33r1` with 6/6 VDI hardware checks passing, awaiting user hands-on app recording confirmation) + `STATIC_REPO_EVIDENCE`.
> **Key Source Files**:
> - [patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py) (`patch_hooks_hmos6_source`, `patch_audio_primary_vdi_hybris_source`, `patch_audio_primary_vdi_pacing_source`)
> - [init-waffle-hmos6.sh](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh)

---

## Overview: Why Audio Required Fixing Three Independent Layers

Bringing up dual-speaker hardware audio on Qualcomm SM8650 AudioReach under HarmonyOS 6 via `libhybris` hit **three completely distinct root causes** in sequence. Missing even one produces total silence (or a crash inside `audio_host`):

| Layer | Symptom | Root Cause | Fix |
|---|---|---|---|
| **1. Kernel / DSP / Permissions** | `audioadsprpcd` stuck looping; `audio_host` cannot open ADSP/ACDB/snd_card | `frpc-adsprpc.ko` not loaded (`/dev/adsprpc-smd` missing); `/sys/kernel/snd_card/card_state`, `/sys/kernel/aud_dev/state`, `/sys/kernel/boot_adsp/ssr_defer` mode `0660 root:root`; `/android/data/vendor/audio*` dirs absent | Load `frpc-adsprpc.ko`, create `/android/data/vendor/audio/{audio_feature_stats,memlog,acdbdata/delta}` & `audio_dsp`, `chmod 0666` on ADSP/snd_card nodes, add `libhybris` path redirects in `hooks_hmos6.c` |
| **2. ARM64 musl vs Bionic TLS (`TPIDR_EL0 + 0x28`)** | Instant `SIGABRT` (`stack corruption detected (-fstack-protector)`) inside Qualcomm `libqmi_cci.so` (`+0xc1e0`) on any Bionic-spawned pthread | Bionic `-fstack-protector` reads stack canary at `[TPIDR_EL0 + 0x28]`; OHOS musl lazily initializes its per-thread allocator/TLS slot at `TPIDR_EL0 + 0x28` (`0` -> heap pointer) on first `calloc`/`open`, changing the word mid-function! | `hoa_hybris_pthread_trampoline` in `libhybris-common.z.so` (`hooks_hmos6.c`) + `hoa_warm_musl_tls_slot()` in `audio_primary_vdi`: pre-warm musl TLS slot BEFORE entering any Bionic thread body |
| **3. PCM Sample Format (`s32le` vs `s16le`)** | System chime ("嘟") played once, then music/video stayed silent | Commercial HarmonyOS 6 `/vendor/etc/audio/audio_policy_config.xml` configures `primary_output` as **`s32le` (32-bit Q31)**, which Qualcomm SM8650 ADSP speaker topology explicitly rejects (`resourcemanager.xml`: Q31 unsupported) | Always open SM8650 PAL speaker stream in `48 kHz / STEREO / AUDIO_FORMAT_PCM_16_BIT` (`PRIMARY` -> `NONE` -> `DEEP_BUFFER`), convert `S32_LE`/`S24`/`FLOAT`/`S8`/`MONO` -> `S16_LE` stereo in-flight, respect `SetVolume`/`SetMute` & `standby()` |

---

## 1. Kernel / ADSP / Halium Audio Environment Setup

### Symptom
- `audio_host` initialized `g_hw_adev = NULL` and fell back to silent pacing; `audioadsprpcd` looped waiting for `/dev/adsprpc-smd`; PAL failed to load ACDB calibration files or read ALSA card state.

### Root Cause
1. Qualcomm FastRPC (`frpc-adsprpc.ko`) was not loaded in `init-waffle-hmos6.sh`, so `/dev/adsprpc-smd` and `/dev/adsprpc-smd-secure` did not exist.
2. `audio_host` runs unprivileged as OHOS uid `3127` (`audio`), whereas `/sys/kernel/snd_card/card_state`, `/sys/kernel/aud_dev/state`, `/sys/kernel/boot_adsp/ssr_defer`, `/dev/aud_pasthru_adsp`, `/dev/msm_audio_ion`, and `/dev/snd/*` defaulted to `0660 root:root`.
3. Qualcomm PAL/ACDB expects writable runtime directories under `/data/vendor/audio/{audio_feature_stats,memlog,acdbdata/delta}` and `/data/vendor/audio_dsp`, which did not exist under `/android/data/vendor/` and were not redirected in `libhybris` `hooks_hmos6.c`.

### Fix
1. In [init-waffle-hmos6.sh](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh):
   - Load `frpc-adsprpc.ko` alongside Qualcomm AudioReach modules (`snd-soc-*`, `tfa98xx`, `q6_pdr_dlkm`, `adsp_loader_dlkm`, `audpkt_ion`, `spf_core_dlkm`, `gpr_dlkm`, `audio_pkt_dlkm`, `machine_dlkm`).
   - Create `/android/data/vendor/audio/{audio_feature_stats,memlog,acdbdata/delta}` and `/android/data/vendor/audio_dsp` (`0777`).
   - Grant `0666` permissions on `/dev/adsprpc*`, `/dev/aud_pasthru_adsp`, `/dev/msm_audio_ion`, `/dev/snd/*`, `/sys/kernel/snd_card/card_state`, `/sys/kernel/aud_dev/state`, and `/sys/kernel/boot_adsp/ssr_defer`.
   - Bind-mount our patched `libaudio_primary_impl.z.so` RO onto both `/vendor/lib64/libaudio_primary_impl.z.so` and `/chip_prod/lib64/libaudio_primary_impl.z.so`.
2. In `patch_hooks_hmos6_source` ([patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)):
   - Add `/data/vendor/audio` and `/data/vendor/audio_dsp` open-path redirects to `/android/data/vendor/audio*` in `open_redirects[]` of `libhybris-common.z.so`.

---

## 2. The Historic ARM64 OHOS musl vs Android Bionic `TPIDR_EL0 + 0x28` Stack-Canary Bug

> **CRITICAL FOR EVERY FUTURE ARM64 `libhybris` + OHOS MUSL PORT!** This bug will hit **any** Android Bionic library spawned via `pthread_create` inside an OHOS musl process whenever the thread runs a function protected by `-fstack-protector` that calls `malloc`/`calloc`/`open` for the first time!

### Symptom
- Loading `audio.primary.pineapple.so` inside `audio_host` (or a standalone `hoa_audio_probe` test binary) crashed deterministically with:
  ```
  SIGABRT: stack corruption detected (-fstack-protector)
  backtrace: libqmi_cci.so + 0xc1e0 -> __stack_chk_fail
  ```
  inside a background worker thread spawned by Qualcomm QMI / PAL (`pthread_create`).

### Root Cause
- On ARM64, Android Bionic compiles `-fstack-protector` to load the per-thread stack guard canary from **`[TPIDR_EL0 + 0x28]`** (`TLS_SLOT_STACK_GUARD`) in every function prologue and compare it in the epilogue.
- On OpenHarmony / HarmonyOS **musl libc**, **`[TPIDR_EL0 + 0x28]`** is **NOT** a constant stack canary — it is a lazily initialized per-thread musl TLS / jemalloc/allocator slot!
- When a brand-new thread starts via `pthread_create`:
  1. At thread entry, `[TPIDR_EL0 + 0x28]` is **`0`**.
  2. The Bionic function (`libqmi_cci.so`) enters its prologue and saves `0` on the stack as the expected stack canary.
  3. Inside the function body, the thread makes its first musl `calloc()` / `open()` call, which **lazily initializes `[TPIDR_EL0 + 0x28]` from `0` to a non-zero heap pointer**!
  4. In the function epilogue, Bionic reloads `[TPIDR_EL0 + 0x28]` (now non-zero), sees `0 != heap_ptr`, and immediately aborts with a false-positive `__stack_chk_fail`!

### Fix
- In `patch_hooks_hmos6_source` ([patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)), intercept `pthread_create` in `libhybris-common.z.so` (`hooks_hmos6.c`) with **`hoa_hybris_pthread_trampoline`**:
  1. Before calling the Bionic `start_routine(arg)`, force a small `calloc(1, 64)` + `free()` (and `open("/dev/null", O_RDONLY)` + `close()`), pre-warming musl's lazy TLS slot at `TPIDR_EL0 + 0x28` to its final stable non-zero value **before** any Bionic `-fstack-protector` prologue executes!
  2. Also call `hoa_warm_musl_tls_slot()` on the calling thread inside `audio_primary_vdi` before `hybris_dlopen("audio.primary.pineapple.so")` so the main binder thread is pre-warmed too.
- When building `libhybris-common.z.so`, verify:
  - Include `legacy_properties/{properties,cache}.o`.
  - Set `LINKER_PLUGIN_DIR="/chip_prod/lib64/hybris/linker"` (NOT `/lib64/libhybris/linker`).
  - Unescape Ninja `$:` -> `:` in `DEFAULT_HYBRIS_LD_LIBRARY_PATH`.

---

## 3. HarmonyOS 6 `s32le` Primary Output vs Qualcomm ADSP `s16le` Speaker Constraint

### Symptom
- After fixing layers 1 & 2, `audio_host` loaded `audio.primary.pineapple.so` (`g_hw_adev != NULL`) and a short system beep ("嘟") played cleanly — **but music and video playback stayed completely silent**!

### Root Cause
- Inspecting Commercial HarmonyOS 6 `/vendor/etc/audio/audio_policy_config.xml` proved that `primary_output` opens streams in **`s32le` (32-bit signed little-endian Q31)** format.
- Qualcomm SM8650 AudioReach's `/odm/etc/resourcemanager.xml` explicitly documents that **Q31 / 32-bit PCM is unsupported on the speaker ADSP graph** — `open_output_stream()` either rejects `AUDIO_FORMAT_PCM_32_BIT` or produces silent zero-frames on the TFA98xx speaker path!

### Fix
- In `patch_audio_primary_vdi_hybris_source` ([patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)):
  1. **Always open the SM8650 PAL output stream** in proven `48000 Hz / AUDIO_CHANNEL_OUT_STEREO / AUDIO_FORMAT_PCM_16_BIT`, trying flags in order: `AUDIO_OUTPUT_FLAG_PRIMARY` -> `AUDIO_OUTPUT_FLAG_NONE` -> `AUDIO_OUTPUT_FLAG_DEEP_BUFFER`.
  2. **Convert incoming OHOS buffers on the fly** inside `rnd_RenderFrame()`:
     - `AUDIO_FORMAT_TYPE_PCM_32_BIT` (`S32_LE`) -> shift `>> 16` into `int16_t`
     - `AUDIO_FORMAT_TYPE_PCM_24_BIT` (`S24_LE`) -> top 16 bits into `int16_t`
     - `AUDIO_FORMAT_TYPE_PCM_FLOAT` -> clamp `[-1.0, 1.0]` * `32767.0f`
     - `AUDIO_FORMAT_TYPE_PCM_8_BIT` -> `(u8 - 128) << 8`
     - Mono -> duplicate L/R into stereo frames
  3. **Respect `SetVolume` & `SetMute`** cleanly (using `volumeExplicit` flag so default uninitialized volume never mutes playback, applying linear/cubic gain cleanly).
  4. **Proper `standby()` lifecycle**: Call `hw_stream->common.standby()` on `Stop()`, `Pause()`, and `TurnStandbyMode()` so the speaker PA powers down cleanly without popping or hanging the DSP graph.
  5. **Keep `CLOCK_MONOTONIC` pacing fallback** if hardware `write()` ever fails or is unavailable, preventing video fast-forward.

### Verification
- Live on `v29`:
  - `audio_host` (uid `3127`) reports `g_hw_adev != NULL`, `g_hw_init_done = 1`, `IPAL/default` registered in `hwservicemanager`, open FDs to `/dev/aud_pasthru_adsp`, `/android/odm/etc/acdbdata/acdb_cal.acdb`, `/dev/msm_audio_ion`, `/dev/snd/controlC0`, `/sys/kernel/snd_card/card_state`, dual TFA98xx PAs (`4-0034` & `4-0035`) active.
  - User confirmed music, video, volume slider, and pause/resume all work cleanly (*"1. 是的，全部正常"*).

---

## 4. Hardware Dual-AMIC Microphone Capture & Full-Duplex Audio (`v33` -> `v33r1`)

### Symptom
- After `v29` brought up dual-speaker playback, `IAudioCaptureVdi` (`cap_CaptureFrame` / `cap_CaptureFrameEc`) in `libaudio_primary_impl.z.so` remained on the virtual silent pacing stub (`memset(frame, 0, n)`), so audio recording and voice input received silence.

### Hardware & Format Analysis
- OnePlus 12 kernel already loads `wcd939x_dlkm`, `swr_dmic_dlkm`, `lpass_cdc_tx_macro_dlkm`, `lpass_cdc_va_macro_dlkm`, and `spf_core_dlkm`, exposing `0666` `/dev/snd/pcmC0D*c` capture nodes and `handset-mic` in `/android/odm/etc/resourcemanager.xml` (`PAL_DEVICE_IN_HANDSET_MIC`, `CODEC_DMA-LPAIF_RXTX-TX-3`, dual AMIC1 + AMIC5 on WCD939x SoundWire TX2/TX3, `48000 Hz / 24-bit / 2 ch`).
- Commercial HarmonyOS 6 `/vendor/etc/audio/audio_policy_config.xml` configures `primary_input` (`Built_in_mic`), `fast_input`, and `wakeup_input` as `s16le` at `48000 Hz` stereo (`bufferSize=3840`), `16000 Hz` stereo (`bufferSize=1280`), `16000 Hz` mono (`bufferSize=640`), and `16000 Hz` quad (`bufferSize=2560`).
- **Live PAL Probing (`hoa_mic_probe` as uid `3127`) & `v33` First-Error Discovery**:
  - `audio.primary.pineapple.so` `open_input_stream(AUDIO_DEVICE_IN_BUILTIN_MIC, AUDIO_INPUT_FLAG_NONE, AUDIO_SOURCE_MIC)` natively accepts `48000 Hz` (`stereo`: `bufSize=3840`, `mono`: `bufSize=1920`) and `16000 Hz` (`stereo`: `bufSize=1280`, `mono`: `bufSize=640`) in `AUDIO_FORMAT_PCM_16_BIT` with exact 20 ms hardware DSP pacing and real dual-AMIC audio (`rmsL=13.1, rmsR=21.1` quiet room).
  - **Subtle pitfall caught on `v33`**: Requesting `44100 Hz` directly from `open_input_stream()` succeeded at `open` time (`rc=0`), **but `in->read()` returned no audio (`nonzero=0`)** because SM8650 `handset-mic` (`CODEC_DMA-LPAIF_RXTX-TX-3`) operates on the `8 kHz` clock family (`48000 / 16000 Hz`).

### Fix (`v33r1`)
- In `patch_audio_primary_vdi_hybris_source` ([patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py), producing `libaudio_primary_impl.z.so.v33r1`, `22,424 B`, SHA-256 `5a0b3f25…`):
  1. **Zero-copy native path** for `48000 Hz` and `16000 Hz` (`1` or `2` ch, `PCM_16_BIT`): opens `audio.primary.pineapple.so` `open_input_stream(AUDIO_DEVICE_IN_BUILTIN_MIC, ..., AUDIO_SOURCE_MIC)` directly at the requested rate/channel count (with automatic fallback to `48000 Hz` stereo) and streams `hwStream->read()` directly into OHOS's buffer.
  2. **Automatic resampling & format/channel conversion** (`hoa_capture_convert_from_s16`): any non-`16000` Hz rate (such as `44100 Hz`, `32000 Hz`, `22050 Hz`, `8000 Hz`) opens PAL natively at **`48000 Hz`** and resamples via fixed-point 8-bit fractional linear interpolation (`pos256`), supporting `S16_LE`, `S32_LE`, `S24_LE`, `FLOAT`, `S8` and `1/2/4` channels (including `wakeup_input` `CH_LAYOUT_QUAD`).
  3. **Both `cap_CaptureFrame` and `cap_CaptureFrameEc`** share `hoa_capture_read_frame()`, filling real mic PCM into `frame` and zeroing `frameEc` when requested.
  4. **Full lifecycle & mute wiring**:
     - `hoa_warm_musl_tls_slot()` before every Bionic HAL call (`open_input_stream`, `read`, `standby`, `close_input_stream`, `set_mic_mute`, `close_output_stream`).
     - `cap_SetSampleAttributes()` dynamically closes and reopens PAL when rate/channel count changes, recomputing 20 ms `bufferSize` (`3840` / `1280` / `640`).
     - `cap_Stop()`, `cap_Pause()`, and `cap_TurnStandbyMode()` invoke `hwStream->common.standby()`; `adp_DestroyCapture()` calls `close_input_stream()`.
     - `adp_SetMicMute()` updates both PAL `adev->set_mic_mute(adev, mute)` and software silence masking (`g_hw_mic_mute`).

### Verification (`v33r1` Live Device Test on OnePlus 12)
- `boot_hoa_hmos6_v33r1.img` (`38,838,272 B`, `0600`, SHA-256 `e4f621e2…`) booted in `62.7 s` (`bootevent.boot.completed = true`).
- Live 6-case VDI hardware verification directly against the installed `/chip_prod/lib64/libaudio_primary_impl.z.so` (`v33r1`, uid `3127`, **6/6 PASS, `VERIFY_EXIT=0`**):
  1. `48 kHz stereo S16_LE` ambient (`bufSize=3840`): `nonzero=14,935 / 24,960`, `peak=87`, `rms=15.7`.
  2. **Simultaneous full-duplex Speaker (`S32_LE 880 Hz` chime) + Mic (`48 kHz stereo S16_LE`)**: `nonzero=30,581 / 30,720`, **`peak=29,199`**, **`rms=13,368.3` (`852.4x` / `+58.6 dB` acoustic energy jump!)**.
  3. Hardware + software mic mute/unmute (`SetMicMute`): muted `nonzero=0, peak=0, rms=0.0` -> unmuted `nonzero=11,410 / 11,520, rms=225.4`.
  4. `CaptureFrameEc`: `rc=0`, `reply=3840`, `replyEc=3840`, `pcm_nz=1918 / 1920`, `ref_nz=0`.
  5. Dynamic `SetSampleAttributes(16 kHz mono S16_LE)` (`bufSize=640`): `nonzero=2,345 / 4,160`, `peak=57`, `rms=10.0`.
  6. Resampling + format conversion (`44.1 kHz stereo S32_LE`, `bufSize=7056`): `bytes=56,448`, `nonzero=2,314`.
- `audio_server` + `audio_host` cleanly restarted with `8` hardware audio FDs, zero `SIGABRT`, zero `appfreeze`, and all `v30`–`v32` health invariants `= 0`.

---

## Porting Checklist for Future Agents
1. **ALWAYS add the `TPIDR_EL0 + 0x28` musl TLS warm-up trampoline** to `libhybris-common.z.so`'s `pthread_create` hook on any ARM64 OHOS musl + Android Bionic port — without it, Qualcomm QMI/PAL/Camera/Sensor threads will randomly `SIGABRT` in `__stack_chk_fail`.
2. **Never trust OHOS's `primary_output` sample format (`s32le`) blindly** when bridging to Qualcomm AudioReach — open the Android speaker stream in `48 kHz / stereo / PCM_16_BIT` and downconvert in the VDI.
3. **Restrict PAL `open_input_stream` to the `8 kHz` native clock family (`48000` / `16000 Hz`)** on Qualcomm `handset-mic` — PAL may accept `44100 Hz` on `open` yet yield silent reads; always open at `48000 Hz` and linearly resample for non-native rates.
4. **Verify `frpc-adsprpc.ko` + uid `3127` access** to `/dev/adsprpc*`, `/dev/aud_pasthru_adsp`, `/sys/kernel/snd_card/card_state`, and `/android/data/vendor/audio*`.
