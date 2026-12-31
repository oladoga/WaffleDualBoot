# SM8650 HarmonyOS 7 Porting Playbook (`v42`–`v43` Case Studies)

<p>
  <strong>English</strong> · <a href="PORTING-PLAYBOOK.zh.md">简体中文</a>
</p>

<p>
  <a href="../README.md">README</a> ·
  <a href="BUILD-SM8650-HMOS7.md">Build &amp; Offline Tests</a> ·
  <a href="AI-PORTING-GUIDE.md">AI Agent Guide</a> ·
  <a href="../repaired/README.md">Legacy HMOS 6 Archive (<code>repaired/</code>)</a> ·
  <a href="../ARCHITECTURE.md">Architecture</a> ·
  <a href="../SECURITY.md">Security</a> ·
  <a href="../SAFETY.md">Safety</a>
</p>

This playbook distills the hardest **real-device porting pitfalls from the persistent HarmonyOS 7 dual-boot bring-up (`v40r5`–`v43r28`)** on **OnePlus 12 (`CPH2581` / `waffle`, Qualcomm SM8650)** into reusable debugging patterns. Every case follows the same four-part structure: **Symptom → Root Cause → Code Location → Verification & Limitations**.

> **Scope & Evidence Discipline**
> - **Experimental measurements are board-specific.** Numbers below (`226 B` → `216 B`, `p99 = 8.49 ms`, `1,159.94 ms`, `ALIGN(1080, 32) = 1088`, CPU masks `2-4,7`) were measured on **OnePlus 12 (`CPH2581` / `waffle`)**. Reuse the diagnostic method and mechanism; re-measure every budget, offset, and cluster mask on your own hardware.
> - **Do not substitute legacy HarmonyOS 6 (`repaired/`) records for HarmonyOS 7 (`v43`).** The 9 guides in [`repaired/`](../repaired/README.md) document the earlier **HarmonyOS 6 (`6.0.0.108`) RAM-only `fastboot boot`** bring-up (`v19`–`v38`). Section 2 maps them explicitly to what changed under `v42`–`v43`.
> - **No flashing tutorial; offline verification only.** For clean-checkout offline tests, external build dependencies, rights/disclaimer boundaries, and destructive-provisioning warnings, see [BUILD-SM8650-HMOS7.md](BUILD-SM8650-HMOS7.md).

---

## 1. Core `v42`–`v43` Dual-Boot & HarmonyOS 7 Pitfall Cases

### Case 1 (`v43r28`): Boot-Header Cmdline `226 B` Slicing ABL `init=/init` → `init=/i`, `216 B` Short Key `sn=`, and `< 220 B` Budget

- **Symptom:**
  1. Bind-mounting a custom `/root/proc/cmdline` before `exec /system/bin/init` failed to set `ohos.boot.sn`.
  2. Passing the full key `ohos.boot.sn=<16-char SN>` in `boot_hb_v43_prod_menu.img` (making the boot-header cmdline **`226 B`**) caused PID-1 `hb_v42_select` to reject the boot with `conflict` and fall back to Android 16 `/init`.
- **Root Cause:**
  1. Disassembly of HarmonyOS 7 `/system/bin/init` showed `MountBasicFs()` (`0x4b6fc`) mounts a fresh `proc` (`gid=3009,hidepid=2`) *before* `LoadParamFromCmdLine()` (`0x8a43c`), burying any pre-exec procfs bind mount. `LoadParamFromCmdLine()` scans `/proc/cmdline` linearly (never `/proc/bootconfig`) and accepts both `ohos.boot.sn=` and bare **`sn=`** (`0xbcb48`/`0xbcb68` → `0x8b570`), locking `ctx.sn_already_set=1` (`0x8a7ec`) on the first match ahead of ABL's trailing `oplusboot.serialno=`.
  2. On ARM64 Linux (`COMMAND_LINE_SIZE = 2048`), a `226 B` boot-header cmdline pushed SM8650 ABL's appended parameters across the `2048 B` boundary, truncating ABL's trailing `rootwait ro init=/init` to **`init=/i`**. `hb_v42_select.c` flags any `init=` token other than exact `init=/init` as a `conflict`.
- **Code Location:**
  - Short key `sn=<HOA_HMOS_SN>` (default synthetic `HOASM8650V430001`, reducing `prod_menu` cmdline from `226 B` to **`216 B`**) and pack-time hard guard `len(cmd) < 220` in [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) (`HMOS_HW_ARGS`, `_pack_v43`).
  - Conflict guard in [hb_v42_select.c](../tools/sm8650_port/harmonyboot/hb_v42_select.c) (`choose()`).
  - Offline regression guard `len(PROD_ARGS['prod_menu']) < 220` in [tests/test_harmonyboot_v43.py](../tests/test_harmonyboot_v43.py).
- **Verification & Limitations:**
  - Verified on-device in `v43r28` persistent `boot_b` cold boot via `HBO1` (`hdc list targets -v`, `bm get -u`, `Enforcing=1`) and offline via `tests.test_harmonyboot_v43`.
  - **Limitation:** The `< 220 B` threshold is specific to how many bytes OnePlus 12 ABL appends before `2048 B`. Other Qualcomm/OEM bootloaders append different lengths — always inspect full `/proc/cmdline` length on the target board before adding kernel parameters.

---

### Case 2 (`v42r2`): AVB 2.0 Trailing Footer / Metadata Mismatch (`ERROR_INVALID_METADATA`) & Soft-Reboot Mode Guard

- **Symptom:**
  1. Writing the raw `38.04 MiB` (`39,886,848 B`) no-AVB `boot_hb_v42_prod_menu.img` to `boot_b` caused Qualcomm ABL to abort boot with **`ERROR_INVALID_METADATA`** and drop to Fastboot.
  2. After wrapping into a valid `192 MiB` AVB 2.0 image, normal cold power-on worked, but a soft reboot skipped the `HarmonyBoot` menu straight into Android 16.
- **Root Cause:**
  1. Stock OnePlus 12 `boot_b` is `192 MiB` (`201,326,592 B`) with an `AVB0` vbmeta block at offset `35,909,632` and a 64-byte `AVBf` footer at the very end of the `192 MiB` partition. Flashing a shorter image overwrote `AVB0` while leaving stale `AVBf` bytes at `192 MiB - 64`, causing `libavb` to follow a dangling pointer.
  2. OnePlus 12 soft reboot sets `androidboot.mode = "reboot"` in `/proc/bootconfig`, whereas the initial `hb_v42_select.c` allowlist accepted only `"normal"`.
- **Code Location:**
  - Full-partition `201,326,592 B` AVB 2.0 `SHA256_RSA4096` builder & verifier (`pack_flashable_avb_boot()`, `verify_avb_boot()`, `_extract_stock_boot_props()` preserving stock `AvbPropertyDescriptor` records and zeroing the gap before `AVBf`) in [build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py), reused directly by [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py).
  - Dual `"normal"` / `"reboot"` allowlist (still bypassing `recovery`/`charger`/`ffbm`, non-`_b`, locked, or `enforcing=0`) in [hb_v42_select.c](../tools/sm8650_port/harmonyboot/hb_v42_select.c) (`choose()`).
- **Verification & Limitations:**
  - Verified offline via `verify_avb_boot()` (cross-checked against stock `boot_b.img`) and [tests/test_harmonyboot_v42.py](../tests/test_harmonyboot_v42.py), and on-device across persistent `boot_b` cold boots (`v42r2`–`v43r28`).
  - **Limitation:** Requires an unlocked bootloader (`orange` verified boot state), a local out-of-tree `0600` RSA-4096 key, and stock `boot_b` backup; partition size (`0xC000000` / `192 MiB`) and `androidboot.mode` values vary across boards.

---

### Case 3 (`v40r5` → `v40r6` & `v43r15`): SELinux Policy Readiness Race (`secilc` vs. Early `androidd`) & Developer-Mode SHA-256 Trap

- **Symptom:**
  1. In `v40r4`, HarmonyOS `samgr` exited after `23.05 s` under `SELinux Enforcing=1`, triggering `init` `ExecReboot` (because stock `policy.31` had `0` `genfscon binder` rules, giving `EACCES` on `/dev/binder`).
  2. In `v40r5`, bind-mounting `vendor_common.cil` (+4 `genfscon binder` rules) triggered runtime `/system/bin/secilc` compilation, and the device immediately hit a kernel Oops → **Qualcomm `900E`** at `10.276 s`.
  3. Later in `v43r15`, adding `buildvariant=user developer_mode=1` so `hdcd` would start caused all custom SM8650 SELinux rules (`v43_hmos7_sm8650.cil`) to vanish silently.
- **Root Cause:**
  1. Runtime `secilc` compilation took **`1,159.94 ms`** (vs. `~60 ms` for prebuilt `policy.31`). `start_waffle_hmos6_androidd()` only waited `sleep 1`, calling `execve` on `androidd` while `CPU 7` was still compiling CIL and before `security_load_policy()` completed — hitting a KernelSU LSM hook (`ksu_lsm_hook_exit`) with an uninitialized policy pointer (`NULL + 0x248` Oops).
  2. Disassembly of `/system/lib64/libload_policy.z.so` showed that when `/proc/dsmm/developer` is `true`, it verifies `prebuild_sepolicy.system_developer.cil.sha256` instead of `prebuild_sepolicy.system.cil.sha256`; a match loads the unmodified stock Kirin `developer_policy` and skips `secilc`.
- **Code Location:**
  - Policy-readiness gate waiting for `/sys/fs/selinux/enforce == 1` AND `/proc/1/root/dev/__parameters__` (20 s bounded wait) introduced in `v40r6` inside [build_v40.py](../tools/sm8650_port/dualboot/build_v40.py) and inherited by [build_v41.py](../tools/sm8650_port/dualboot/build_v41.py) / [build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py) / [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py).
  - Dual SHA-256 mismatch (`prebuild_sepolicy.system.cil.sha256` + `prebuild_sepolicy.system_developer.cil.sha256`) and `v43_dev_sha_verify` check in [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) + minimal CIL overlay [v43_hmos7_sm8650.cil](../tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil).
- **Verification & Limitations:**
  - Verified on-device in `v40r6` (`enforcing_0_to_1` at `10.344 s`, `1,159.94 ms` compile, 240 s zero-crash survival) and `v43r15`–`v43r28` (`Enforcing=1` with `developer_mode=1` + `v43_hmos7_sm8650.cil` active).
  - **Limitation:** Never use fixed `sleep` delays to synchronize helper daemons with runtime CIL compilation. Exact LSM hooks and `libload_policy` hash paths depend on kernel and HarmonyOS build version.

---

### Case 4 (`v43r27`): `9.46 GB` DMA-BUF Leak, `4,601` `kauditd` Wakeups / 4 s, Compositor RT Inversion & Kirin `cpuset` Clobber

- **Symptom:** After prolonged UI usage, `IonTotalUsed` climbed to **`9.46 GB`**, fast scrolling/Control Center gestures dropped frames (`> 16.67 ms`), and `RSUniRenderThre H:Flush` spiked up to **`94.07 ms`**.
- **Root Cause (four compounding issues):**
  1. **DMA-BUF leak:** Client-side `proxy_free_mem()` (`!inner` branch) in `hmos7_buffer_vdi_hybris.c` did not `munmap()`, close `mh->fd` and `mh->reserve[0..reserveFds-1]`, or `free(mh)` as `MapperService::FreeMem` expects.
  2. **Audit storm:** Bionic `liblog` probed `/dev/socket/logdw` 40–80 times per frame inside GPU/composer bridges, triggering **`4,601` `kauditd` wakeups in 4 s**.
  3. **RT priority inversion & little-core scheduling:** Binder priority inheritance dropped `render_service` (`CompThread_*`, `PresentFence_*`), `composer_host`, and `QTI Composer3` threads to `nice=0` (12–62 ms scheduling starvation), while kernel `crtc_commit:215` ran ~80% on little cores `0-1`.
  4. **Kirin `cpuset` overwrite:** Stock Kirin `libtag_sched_plugin::SceneCust` rewrote `cpuset.cpus` back to Kirin 9000S masks (`1-3` / `0-3` / `2-3` / `0-7`), crowding background daemons onto SM8650 Gold render cores `2-3`.
- **Code Location:**
  - DMA-BUF fd cleanup + TLS warm-up + lock in [hmos7_buffer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_buffer_vdi_hybris.c) (`proxy_free_mem`).
  - `ANDROID_LOG_SILENT` via Bionic `liblog.so::__android_log_set_minimum_priority` in [hmos6_vulkan_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c), [hmos6_libhvgr_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c), and [hmos7_composer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_composer_vdi_hybris.c), plus scoped `dontaudit` on `hoa_sm8650_gpu_domain` in [v43_hmos7_sm8650.cil](../tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil).
  - Static ARM64 RT & affinity tuner [hoa_rt_tune.c](../tools/sm8650_port/hmos7/hoa_rt_tune.c) (`SCHED_FIFO 97/98` for compositor/touch chain, `2-4,7` affinity for `crtc_commit`/`crtc_event`).
  - SM8650 `cpuset.cpus` (`2-4,7` render vs. `0-1,5-6` bg) locked `0444 root:root` + `cpu.shares` tiers in [tune_sm8650_perf.sh](../tools/sm8650_port/hmos7/tune_sm8650_perf.sh).
- **Verification & Limitations:**
  - Verified on-device in `v43r27` (`Enforcing=1`, 4-second heavy-load `hitrace` with Settings scroll + Control Center + Home): `IonTotalUsed` `9.46 GB → ~170 MB` (`MemAvailable 10.65 GB`); `453` active `crtc_commit:215` frames with median `8.29 ms`, p95 `8.39 ms`, **p99 `8.49 ms`**, `0` frames `> 16.67 ms`; `RSUniRenderThre` max `94.07 → 11.57 ms`; `kauditd` `4,601 → 0`.
  - **Limitation:** Measured on a 4-second gesture trace (not long-duration thermal/battery soak). Core masks (`0-1` little, `2-4,7` Gold+Prime, `5-6` bg) are SM8650-specific and must be remapped to the target SoC's cluster topology.

---

### Case 5 (`v43`–`v43r26`): Commercial Cross-DSO CFI Locks, Struct/Vtable Shifts & `DF_1_NODELETE` Unload Crashes

- **Symptom:** Replacing only a low-level vendor adapter `.so` causes `SIGILL` (`__cfi_slowpath`); using public OpenHarmony headers causes `SIGBUS` in `audio_host`, `SIGSEGV` in `sensor_host`, `99 ms` (5× slow-motion) `ovet time` timeouts in Power-Key XiaoYi (`v43r18`), or `SEGV_MAPERR` crashes when `ohos_lume` probes and `dlclose()`s Adreno graphics libraries in Weather/OUC (`v43r26`).
- **Root Cause:**
  1. Huawei-signed commercial HDI service wrappers enable proprietary Clang Cross-DSO CFI against vendor adapters, whereas the corresponding `*_stub_*.z.so` IPC stubs are compiled **without** CFI.
  2. Commercial HarmonyOS 7 extends several structs/vtables relative to public OpenHarmony headers:
     - `IAudioRenderVdi` inserts `SetVolumeWithRamp` at `0x078` (`+8 B` shift, `v43`);
     - `AudioSampleAttributesVdi` (`0xa8 = 168 B`) carries `rawFormat`/`rawSampleRate`/`rawChannelLayout` at `0x98/0x9c/0xa0` for 5-ch interleaved `micIn` (`3200 B = 20 ms`, `v43r18`);
     - `HdfSensorEventsVdi` is `0x50` (`80 B`, inserting `sensorTypeId` at `+0x04`, `v43r14`);
     - `V1_5::IRil` inserts 5 `EmcRescue` slots (`135..139`, `v43r10`).
  3. Commercial `vulkan.hvgr_v200.so` carries `DF_1_NODELETE` (`FLAGS_1=0x9`); omitting `-Wl,-z,nodelete` let `dlclose()` unmap code pages still referenced by background threads/trampolines.
- **Code Location:**
  - Zero-CFI Apache-2.0 HDI service wrappers in [tools/sm8650_port/hmos7/](../tools/sm8650_port/hmos7/) (`gnss_hdi_service_v2.cpp`, `bt_hci_service_v1.cpp`, `camera_host_v1.cpp`, `ril_hdi_service_v15.cpp`, `nfc_hdi_service_v11.cpp`, `consumerir_hdi_service_v10.cpp`, `battery_service_v2.cpp`, `light_service_v10.cpp`, `display_engine_wrapper_service_v11.cpp`, `perfgenius_service_v10.cpp`).
  - ABI offset/vtable adapters with compile-time `static_assert`s: [audio_primary_vdi_7.c](../tools/sm8650_port/hmos7/audio_primary_vdi_7.c), [sensor_vdi_sm8650.cpp](../tools/sm8650_port/hmos7/sensor_vdi_sm8650.cpp) (22 `static_assert`s), and `generate_audio_base_v43_source()` (4 `_Static_assert`s for `0x98/0x9c/0xa0/0xa8`) + `-Wl,-z,nodelete` ELF checks in [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) / [build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py).
- **Verification & Limitations:**
  - Verified offline via vtable-size & zero-CFI audits in `hmos7/build_*.sh` and on-device across `v43`–`v43r26` (Weather 10/10 cold launch, OUC 0 crashes, Power-Key XiaoYi 20.0 ms pacing, 20 sensors, dual speakers).
  - **Limitation:** Every commercial HarmonyOS minor/major update can change private vtable slots or struct offsets. When targeting another version, prefer public ABI definitions or authorized interface documentation first, and verify version-specific differences only where authorized or permitted by applicable law.

---

### Case 6 (`v43r19`): Iris3 V4L2 HEVC Encoder `CSD` Split & `ALIGN(height, 32)` `VENUS_Y_SCANLINES` Green Bar

- **Symptom:** Video mode preview failed (`ValidateOutputProfile`), recorded HEVC MP4s played back solid green, and after fixing CSD they showed a bright **16 px green strip** along the rotated edge.
- **Root Cause:**
  1. Stock ALN-AL00 `CameraProfiles.json` enabled 10-bit `HDRVivid` (`YCBCR_P010` / `format=2002`).
  2. Qualcomm `msm_vidc` (`/dev/video33`) merged HEVC VPS/SPS/PPS with the first IDR frame without setting `OMX_BUFFERFLAG_CODECCONFIG`, causing `HevcParser` to emit an empty `23 B` `hvcC` box.
  3. Iris3 `VIDIOC_G_FMT` reported visible height `1080`, while hardware DMA read the UV plane starting at `ALIGN(1080, 32) = 1088` (8 UV rows = 16 px luma chroma shift).
- **Code Location:**
  - SDR `CameraProfiles.json` override in [gen_sm8650_camera_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_camera_cfg.sh).
  - `find_annexb_csd_len()` + `OMX_BUFFERFLAG_CODECCONFIG` split + `v4l2_in_scanlines = align_up(c->height, 32u)` with `0x80` UV padding in [hmos7_omx_vidc.c](../tools/sm8650_port/hmos7/hmos7_omx_vidc.c).
- **Verification & Limitations:**
  - Verified on-device in `v43r19` (`csd=80 B`, `avmuxer h265 extra data size:106`, `99/99` frames encoded/decoded, gallery playback of `1080p30` HEVC MP4 clean with zero green strip).
  - **Limitation:** Verified for `1080p30` SDR HEVC only; 4K HDR color-space mapping, higher framerates, and Control Center screen-recording E2E remain unverified.

---

### Case 7 (`v43r15` & `v42r2`): Early Thermal Fallback (`46.46 s` Shutdown) & F2FS `fsck` Version Corruption

- **Symptom:**
  1. (`v43r15`) Device triggered `POWER: Sync Shutdown Callback` at **`46.46 s`** on cold boot.
  2. (`v42r2`) Running HarmonyOS's bundled 2022 `fsck.f2fs 1.15.0` against the Linux `6.1.157` quota+compression F2FS `hmos_data` partition corrupted directories.
- **Root Cause:**
  1. `stage=3b` generated `thermal_hdi_config.xml` before `vendor_dlkm` created `battery`/`shell_*` thermal zones, falling back to `thermal_zone11` (`cpu-1-0-0`, `90.7 °C` boot spike) and BCL current zones (`pm8550b-ibat-lvl0`).
  2. HarmonyOS's 2022 `fsck.f2fs 1.15.0` misreads `i_extra_isize=48` (from Android 16 `make_f2fs 1.16.0` with `extra_attr,quota,project_quota,compression`) as `36`.
- **Code Location:**
  - Dynamic SM8650 thermal zone mapper rejecting CPU die / BCL / invalid (`-273000` / `0`) zones and mapping PCB/DDR zones in [gen_sm8650_thermal_xml.sh](../tools/sm8650_port/hmos7/gen_sm8650_thermal_xml.sh).
  - `make_f2fs 1.16.0` / `fsck.f2fs 1.16.0` workflow and `sda15` `/dev/block/by-name/userdata` RAM symlink redirection for `quotactl` in [build_gpt_maint.py](../tools/sm8650_port/dualboot/build_gpt_maint.py) and [build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py) / [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py).
- **Verification & Limitations:**
  - Verified on-device: `v43r15` ran `673.77 s+` with zero thermal shutdown; `v42r2` verified `USR`/`GRP`/`PRJ` quotas (`314` UIDs) and `fsck.f2fs 1.16.0` `[Ok..]` (`0.21 s`).
  - **Limitation:** Thermal zone types (`ddr`, `battery`, `shell_*`) are board-specific; never mix older `f2fs-tools` against newer kernel F2FS feature flags.

---

## 2. Relation to the 9 Legacy HarmonyOS 6 Guides (`repaired/`)

The 9 detailed guides in [`repaired/`](../repaired/README.md) document the earlier **HarmonyOS 6 (`6.0.0.108`) RAM-only `fastboot boot`** bring-up (`v19`–`v38`). **Do not treat a `repaired/` result as HarmonyOS 7 (`v43`) verification** — use the table below to see what still applies as a mechanism and what was superseded in `v42`–`v43`:

| Legacy HMOS 6 Guide (`v19`–`v38` RAM-only) | Reusable Mechanism | What Changed in `v42`–`v43` (HMOS 7 Persistent Dual-Boot) |
|---|---|---|
| [01-boot-kernel-anti900e…](../repaired/01-boot-kernel-anti900e-and-dualboot-safety.md) | GKI `6.1.157` kCFI/BTF KMI discipline, post-boot `walt` governor, anti-`900E` module hygiene | Evolved to persistent `HarmonyBoot` + `192 MiB` AVB 2.0 `boot_b` + `80 GiB` F2FS `sda15` + `SELinux Enforcing=1` (see Cases 1–3 above) |
| [02-display-120hz-wake…](../repaired/02-display-120hz-wake-ghosting-brightness-and-video.md) | Frame-number `BUFFER_AGE` tracker, single-layer `CLIENT` mirror, wake VSync shield, 16-bit backlight | Replaced by 60-symbol `hmos7_composer_vdi_hybris.c` (10-bit HW HDR, SDR dimming, `DisplayEngine` V1.1, `gen_sm8650_display_cfg.sh`, `v43r20–r27`) |
| [03-audio-audioreach-dual-speaker…](../repaired/03-audio-audioreach-dual-speaker-and-musl-bionic-tls.md) | ARM64 musl `TPIDR_EL0+0x28` pre-warm trampoline (`hoa_hybris_pthread_trampoline`), `s32le→s16le` PAL bridge | Extended for HMOS 7 Audio HDI 6.1 `+8 B` vtable (`audio_primary_vdi_7.c`), `audio_host` `allowx`/ALSA CIL (`v43r16`), and 168 B 5-ch `micIn` XiaoYi route (`v43r18`) |
| [04-haptics-pm8550b-130hz…](../repaired/04-haptics-pm8550b-130hz-linear-motor.md) | Deadline expiry in `IsVibratorRunning()` for `VibrationPriorityManager` | Retained with `v43_hmos7_sm8650.cil` `vibrator_host -> dev_input_file` Enforcing rules (`v43`) |
| [05-time-service-widgets-touch…](../repaired/05-time-service-widgets-touch-wifi7-and-sandbox.md) | Kernel `CLOCK_POWEROFF_ALARM (12)`, `TF_ONE_WAY` `sender_pid`, `swapd_*→zswapd_*` (`SA:1909` `1.21 s` stall) | Kernel patches carried unchanged in pinned `17f60ee4…` kernel; `appdata-sandbox.json` also patched for `HarmonySwitch` (`v43r12`) |
| [06-performance-qos-rtg-walt…](../repaired/06-performance-qos-rtg-walt-uclamp-and-halium-slimming.md) | Zero-KMI `hoa_qos_uclamp.c` (`sched_qos_ctrl`/`sched_rtg_ctrl`), WALT/Bus-DCVS post-boot | Extended with `perfgenius_service_v10.cpp`, `hoa_rt_tune.c` RT compositor pinning, and `0444` SM8650 `cpuset` lock (`v43r24–r27`, Case 4) |
| [07-adreno750-vulkan13-and-sm8650-hw-video…](../repaired/07-adreno750-vulkan13-and-sm8650-hw-video-decode.md) | `VK_OHOS_* ↔ VK_ANDROID_*` ICD bridge, exact `HBM_USE_*` bits, `/dev/dma_heap/qcom,system` (`V4L2_MEMORY_DMABUF`) | Video **encode** was `BUILD_ONLY` in `v38`, later device-verified for `1080p30` HEVC in `v43r19` (`hmos7_omx_vidc.c`, Case 6); Vulkan/EGL hardened with `DF_1_NODELETE` + `VkPipelineCache` (`v43r24–r27`) |
| [08-sm8650-adsp-qsh-hardware-sensors.md](../repaired/08-sm8650-adsp-qsh-hardware-sensors.md) | Wait for `sscrpcd`/ADSP remoteproc, replace empty `sensorservice` stub, map OEM ALS vendor type (`33171070`) | Rebuilt for HMOS 7 `sensor_vdi_sm8650.cpp` (`0x50` `HdfSensorEventsVdi`, `PopulateStaticCatalogLocked()` `t=0` auto-brightness fix, `v43r14`–`v43r23`) |
| [09-sm8650-wcn7850-bluetooth54-and-a2dp.md](../repaired/09-sm8650-wcn7850-bluetooth54-and-a2dp.md) | Async `BT_OP_INIT`, `-Wl,-z,nodelete`, `a2dp_offload=false` | Rebuilt as zero-CFI `bt_hci_service_v1.cpp` + Halium `[vendor]` `hoa_bt_bridge.c` + `vendor.setup_mpxx_dir_mode=success` + zero-CFI `a2dp_host` (`v43r6`, `v43r12`; live TWS audio still unverified) |

---

## 3. Starting Checklist for Porting to Another Qualcomm Android 16+ Board

1. **Audit your kernel KMI & ABI baseline first:** verify whether you can keep `CFI_CLANG=y` + `BTF=y` and zero drift against stock vendor `.ko` modules (see [build_sm8650_157_gki_cfi_image.py](../tools/sm8650_port/build_sm8650_157_gki_cfi_image.py) and [verify_sm8650_kmi.py](../tools/sm8650_port/verify_sm8650_kmi.py)).
2. **Measure bootloader cmdline headroom and AVB partition geometry:** check `/proc/cmdline` length against `COMMAND_LINE_SIZE = 2048` (Case 1) and exact `boot_a`/`boot_b` size + `AVBf` layout (Case 2).
3. **Design policy-gated Enforcing bring-up from day one:** never use fixed `sleep` around runtime `secilc`, and handle both `system.cil.sha256` and `system_developer.cil.sha256` if `developer_mode=1` is used (Case 3).
4. **Re-verify board-specific parameters:** musl/Bionic TLS offset, HDI interface/layout compatibility (Case 5 — prefer public ABI or authorized interface documentation first, and verify version-specific differences only where authorized or permitted by applicable law), display backlight scale, ALS vendor type, thermal zone names (Case 7), and SoC CPU cluster masks (Case 4).
5. **Run the clean-checkout offline tests before modifying any code:** see [BUILD-SM8650-HMOS7.md §1](BUILD-SM8650-HMOS7.md#1-reproducible-offline-verification-clean-source-checkout) for the exact commands and prerequisites.
