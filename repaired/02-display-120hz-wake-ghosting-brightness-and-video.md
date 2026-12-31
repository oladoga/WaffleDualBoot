# 02. Display Pipeline: 120 Hz, Retraction Ghosting, Wake-to-Black, Brightness & Video Color

> **Scope**: Commercial HarmonyOS 6 `render_service` + `composer_host` (`liboniro_composer_vdi.z.so` + `liboniro_buffer_vdi.z.so` + `libeglplatform_ohos.z.so`) bridged via `libhybris` to Qualcomm SM8650 QTI Composer3 / SDM + Pixelworks Iris 7 (`1440x3168@120Hz` BOE AA545 OLED).
> **Evidence Tier**: `DEVICE_RAM_ONLY_EVIDENCE` (live-verified by hands-on user testing on `v26`–`v29`) + `STATIC_REPO_EVIDENCE`.
> **Key Source Files**:
> - [patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)
> - [hgm_policy_config_hmos6_waffle.xml](../tools/sm8650_port/hmos6_waffle/hgm_policy_config_hmos6_waffle.xml)

---

## 1. Four-Split / Distorted Boot Display & Fence FD Leak in `composer_host`

### Symptom
- Early Commercial HarmonyOS 6 boots displayed 4 tiled/mirrored screens across the top half with colored bars underneath, followed by black screen or frozen compositor after a few minutes.

### Root Cause
1. **Pixel Format / Stride & Gralloc Usage Mismatch**: HarmonyOS `OH_NativeBuffer` / `BufferHandle` format enums and Qualcomm Gralloc4 private handles (`UBWC` vs linear, stride in pixels vs bytes) were mis-mapped between OHOS `liboniro_buffer_vdi.z.so` and Adreno/SDM.
2. **Acquire/Release Fence FD Leak**: Unclosed sync fence FDs in the composer commit loop accumulated in `composer_host` until the per-process FD limit was exhausted, stalling frame submission.

### Fix
- Normalize QTI Gralloc4 allocation/import metadata, stride, and sync-fence lifecycle ownership (`close()` on every consumed/replaced acquire & release fence) in [patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py).
- Verified live on device: `composer_host` FD count remains flat at `CH_FDS=27` across repeated sleep/wake cycles and continuous 120 Hz playback (zero leak).

---

## 2. UI Animation Retraction Ghosting & Flickering (Partial-Update / Buffer Age Bug)

### Symptom
- Opening the Sound & Vibration panel and toggling Ring/Vibrate caused volume icons/sliders to flicker and vanish; closing the left-swipe quick-app sidebar left trailing ghost artifacts and flicker during retraction animations.

### Root Cause
- Commercial HarmonyOS 6 `render_service` uses Skia/GL partial-damage dirty-rect updates driven by `RenderContextGL::QueryEglBufferAge()` -> Adreno `eglSubDriverAndroid.so` -> `ANativeWindow_query(win, NATIVE_WINDOW_BUFFER_AGE /* 13 */, &value)`.
- Upstream `libhybris` (`hybris/egl/platforms/ohos/ohos_window.cpp`) hardcoded:
  ```cpp
  case NATIVE_WINDOW_BUFFER_AGE:
      *value = 2; // sure :)
      return 0;
  ```
- Returning a fake buffer age of `2` lied to `render_service` about swapchain buffer history (which is actually 3+ buffers or reallocated during transient overlays), causing Skia to repaint only a tiny dirty rect onto a stale frame buffer — producing instant ghosting and flickering during animated retractions!

### Fix
- In `patch_ohos_window_hmos6_source` ([patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)), override `ANativeWindow::query` (`HoaOhosWindowQuery` + side-table `HoaWindowAgeState`, zero `OhosNativeWindow` ABI change) with an **exact AOSP per-buffer frame-number age tracker**:
  - Returns `*value = 0` for newly allocated, resized, format-changed, or invalidated buffers (forcing a clean full redraw per `EGL_EXT_buffer_age` semantics).
  - Advances `st.bufferFrames[wrapper] = st.nextFrameNumber++` on `NativeWindowFlushBuffer` and computes exact `nextFrameNumber - lastFrame` (capped at `16`, else `0`) when a recycled 3- or 4-buffer swapchain slot is dequeued, preserving `RSUniRender` partial-render efficiency with zero stale-rect corruption.
  - Invalidates tracked ages on geometry/format change or `freeBuffers()`, and clears `dequeuedWrapper` on cancel/destroy.
- Rebuild `libeglplatform_ohos.z.so` (`78,696 B`) and read-only bind-mount via `/hoa_hal/libeglplatform_ohos.z.so`.

### Verification
- Hands-on user verification on `v27`–`v29`: *"残影已经消失，非常好"* — zero ghosting or flicker in Sound/Vibration toggles and quick-app sidebar retraction.

---

## 3. Wake-to-Black Screen & Power-Key Unresponsive Display After Sleep

### Symptom
- Pressing the power button to sleep and wake the phone often resulted in a completely black screen (backlight/panel ON or stuck, touch dead or invisible UI), requiring reboot.

### Root Cause
- Commercial HarmonyOS 6 `RSUniRender` composites the entire UI into a **single unified device layer** and passes an **unrendered, all-zero black buffer** as the HWC `clientTarget` (`GPU_TARGET`).
- On display wake (`SetDisplayPowerStatus(ON)`), mode/timing switches, or QTI SDM's `70 ms` idle fallback, QTI Composer3 + Iris 7 (`SDM`) sometimes marks that sole layer as `COMPOSITION_CLIENT` during `validateDisplay()`.
- Because `clientTarget` was all-zero black, SDM scanned out pure black onto the panel!

### Fix
- In `patch_hybris_display_hmos6_source` and `patch_hybris_layer_hmos6_source` ([patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)):
  1. Call `getChangedCompositionTypes()` **before** `acceptDisplayChanges()` on every `validateDisplay()`.
  2. When SDM requests `CLIENT` composition on the sole unified layer, mirror that layer's actual rendered buffer directly onto the display's `clientTarget` via `HybrisLayerCloneMirrorBuffer` (`setClientTarget`), so `GPU_TARGET` scanout displays the real UI frame instead of black.
  3. After `presentDisplay()`, explicitly reset the layer's composition type back to `COMPOSITION_DEVICE` so SDM returns to hardware `SDE` direct-scanout on the next frame instead of remaining latched in `CLIENT` mode.
  4. Wait for clean Iris 7 / SDE commit transitions across power ON/OFF.

### Verification
- Verified across repeated sleep/wake cycles (`v28`/`v29`): `Iris7 CurrentState: 2`, `SDE Pipe-1/Pipe-2` active, zero wake-to-black, `CH_FDS=27` flat.

---

## 4. Refresh Rate Dropping & Sticking Permanently at 60 Hz After Wake

### Symptom
- Even with High Refresh Rate enabled in Settings (`120 Hz`), after locking and unlocking the phone (or playing for a few minutes), the display permanently dropped to `60 Hz` and stayed stuck at `60 Hz` across further lock/unlock cycles.

### Root Cause
Two compounding bugs:
1. **Wake-Time `VSyncSampler` Phase-Lock**: During `SetDisplayPowerStatus(ON)`, the display briefly ran 3 safe `60 Hz` (`16.67 ms`) transition frames before switching back to `120 Hz` (`8.33 ms`). HarmonyOS `render_service`'s `VSyncSampler` sampled those 3 `16.67 ms` hardware VSync callbacks and permanently locked its software VSync period to `60 FPS`!
2. **Stale `preferredModeId_`**: `SetDisplayMode` did not always persist the caller's chosen `120 Hz` mode as `preferredModeId_` across sleep/wake restore, AND the locked `performance` CPU governor (see [01-boot-kernel-anti900e-and-dualboot-safety.md](01-boot-kernel-anti900e-and-dualboot-safety.md)) caused thermal throttling.

### Fix
- In `patch_hybris_display_hmos6_source` ([patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)):
  - Persist `preferredModeId_ = modeId` in `SetDisplayMode()`.
  - Keep `swPeriodNs_` anchored at the preferred `120 Hz` period during wake transitions.
  - Add a post-wake VSync transition shield (`on_vsync_shield_60hz_wake` + `commit_post_wake_skip_transition_ticks`) inside `HybrisDisplay::OnVsync()` so transient `16.67 ms` wake ticks are filtered out before `render_service`'s `VSyncSampler` can phase-lock to `60 Hz`.
- Pair with [hgm_policy_config_hmos6_waffle.xml](../tools/sm8650_port/hmos6_waffle/hgm_policy_config_hmos6_waffle.xml) configured for `120 Hz` high refresh rate policy.

### Verification
- Live telemetry post-wake on `v29`: `VSYNC_HZ=121`, smooth lock/unlock confirmed hands-on by user (*"3 目前没问题"*).

---

## 5. Brightness Slider Broken (Only Min/Max, Then Saturated at ~30%)

### Symptom
- Phase 1: Brightness slider only toggled between minimum and maximum with no intermediate states.
- Phase 2: After scaling to `kOhosBacklightMax = 10000u`, the physical screen hit 100% max brightness when the UI slider was at only ~30% (dragging from 30% to 100% had no visible change).

### Root Cause
- Commercial HarmonyOS 6 (`ALN-AL00`) `/sys_prod/etc/display/brightness_config/{hdr_brightness_config.json,brightness_optional_config.json,brightness_curve_config.json}` uses **16-bit high-precision brightness (`0..65535`)**, NOT `0..255` or `0..10000`:
  - `45` = 2 nits (min)
  - `57800` = 600 nits (`normalMax` = 223/255)
  - `65535` = 1200 nits (HBM = 255/255)
- Clamping against `10000u` caused every slider position above `10000 / 65535` (~15%–30% perceptual curve) to saturate the panel backlight to `1.0` (`4095`).

### Fix
- In `patch_hybris_composer_vdi_hmos6_source` ([patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)), set `kOhosBacklightMax = 65535u` with overflow-safe `uint64_t` integer math mapping `0..65535` linearly to the panel's backlight range (`0..4095` / `0.0f..1.0f`).

### Verification
- Hands-on user verification on `v29`: *"2 亮度正常"* — smooth continuous brightness control across the full `0%`–`100%` slider range.

---

## 6. Video Playback Blue/Cyan/Green Faces & Fast-Forward Speedup

### Symptom
- Playing video in the browser or media player rendered faces blue/cyan/green (UV chroma swap / wrong format) AND played at rapid fast-forward speed (audio clock missing).

### Root Cause
1. **Color Format**: Qualcomm linear `NV12` buffers (`HAL_PIXEL_FORMAT_YCbCr_420_SP_VENUS` / QTI `0x109` vs `NV21` `0x11` / `YCRCB_420_SP`) had swapped U/V planes or mismatched OHOS `PIXEL_FMT_YCBCR_420_SP` <-> QTI Gralloc format mapping.
2. **Fast-Forward Clock**: When audio output (`audio_host`) had no real hardware pacing (writes returned instantly in `0 ms`), the media player's A/V sync master clock raced ahead as fast as frames could decode!

### Fix
1. Fix linear `NV12` (`0x109` / `PIXEL_FMT_YCBCR_420_SP`) format mapping in `liboniro_buffer_vdi.z.so` / `patch_hmos6_hybris_display.py`.
2. Fix real-time audio hardware output + `CLOCK_MONOTONIC` pacing fallback in `libaudio_primary_impl.z.so` (see [03-audio-audioreach-dual-speaker-and-musl-bionic-tls.md](03-audio-audioreach-dual-speaker-and-musl-bionic-tls.md)).

### Verification
- Hands-on user verification on `v27`–`v29`: video colors normal (*"视频也不绿了"*) and playback speed 1.0x synced with dual-speaker audio.

---

## Porting Checklist for Future Agents
1. **Always check `NATIVE_WINDOW_BUFFER_AGE` in `libhybris`** — never leave upstream `*value = 2;` when porting HarmonyOS `RSUniRender` (implement an exact AOSP per-buffer frame-number age tracker returning `0` on new/reallocated slots, or retraction ghosting will occur).
2. **Mirror single-layer `CLIENT` fallback buffers** onto `clientTarget` and reset to `DEVICE` post-present — prevents wake-to-black on QTI SDM/Composer3.
3. **Shield `render_service` `VSyncSampler`** from transient 60 Hz wake frames, or high-refresh devices will silently latch to 60 Hz after the first screen-off.
4. **Inspect `/sys_prod/etc/display/brightness_config/*.json`** on the target HarmonyOS image before picking `kOhosBacklightMax` (`65535` on HarmonyOS 6 phones, NOT `255` or `10000`).
