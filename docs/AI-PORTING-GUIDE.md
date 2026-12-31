# AI Agent Porting Guide — HarmonyOS 7 on Qualcomm SM8650 (Subsystem Knowledge Base)

<p>
  <strong>English</strong> · <a href="AI-PORTING-GUIDE.zh.md">简体中文</a>
</p>

<p>
  <a href="../README.md">README</a> ·
  <a href="BUILD-SM8650-HMOS7.md">Build &amp; Offline Tests</a> ·
  <a href="PORTING-PLAYBOOK.md">Porting Playbook</a> ·
  <a href="../ARCHITECTURE.md">Architecture</a> ·
  <a href="../ROADMAP.md">Roadmap</a> ·
  <a href="../SECURITY.md">Security</a> ·
  <a href="../SAFETY.md">Safety</a>
</p>

> **Purpose (Machine-First Reference).** This document is structured specifically for **AI coding/porting agents** working on this repository or adapting HarmonyOS 6/7 onto Qualcomm Snapdragon Android 16+ devices. It indexes verified ABI offsets, vtable layouts, ioctl/sysfs contracts, SELinux rules, symptom-to-root-cause tables, and hard **NEVER-DO** guardrails **by functional subsystem** so an agent can jump directly to the relevant module and avoid repeating solved traps.
>
> **Reference Hardware & Evidence Discipline.** All on-device measurements come from a single **OnePlus 12 (`CPH2581` / `waffle`, Qualcomm SM8650, Android 16 + HarmonyOS `7.0.0.111(SP10)` on shared patched Linux `6.1.157` GKI, `SELinux Enforcing=1`)**. Always separate **`[repo]`** (offline source/test verifiable), **`[device]`** (OnePlus 12 recorded in [TASKS.md](../TASKS.md)), **`Partial`** (probe/sub-path only), and **`Unadapted`**. **Never** extrapolate OnePlus 12 numbers, offsets, or `diag` probes as universal or end-to-end verified on other boards.

---

## Subsystem Index

- [§0. Agent Operating Protocol, Universal Pitfalls & Symptom Router](#0-agent-operating-protocol-universal-pitfalls--symptom-router)
- [§1. Kernel, KMI / kCFI / BTF & CodeSign / XPM (`kernel`)](#1-kernel-kmi--kcfi--btf--codesign--xpm-kernel)
- [§2. Dual Boot, HarmonyBoot, AVB 2.0, Partitioning & Storage (`dualboot` / `storage`)](#2-dual-boot-harmonyboot-avb-20-partitioning--storage-dualboot--storage)
- [§3. SELinux Enforcing & Runtime CIL Policy (`selinux`)](#3-selinux-enforcing--runtime-cil-policy-selinux)
- [§4. Display, 120 Hz, 10-bit HDR & DisplayEngine (`display` / `hdr`)](#4-display-120-hz-10-bit-hdr--displayengine-display--hdr)
- [§5. GPU: Adreno 750 Vulkan 1.3, OpenCL 3.0 & EGL (`gpu`)](#5-gpu-adreno-750-vulkan-13-opencl-30--egl-gpu)
- [§6. Performance: RT Compositor, Perfgenius, QoS/RTG, Cpuset & Memory (`performance`)](#6-performance-rt-compositor-perfgenius-qosrtg-cpuset--memory-performance)
- [§7. Camera (Spectra ISP) & HW Video Codec (Iris3 V4L2) (`camera` / `video`)](#7-camera-spectra-isp--hw-video-codec-iris3-v4l2-camera--video)
- [§8. Audio: AudioReach, Dual Speakers, Mic & XiaoYi (`audio`)](#8-audio-audioreach-dual-speakers-mic--xiaoyi-audio)
- [§9. MPSS / Modem / 5G QMI RIL & Hardware GNSS (`mpss` / `ril` / `gnss`)](#9-mpss--modem--5g-qmi-ril--hardware-gnss-mpss--ril--gnss)
- [§10. ADSP / QSH Sensors, Light, Haptics, Battery & Thermals (`adsp` / `sensors` / `power` / `thermal`)](#10-adsp--qsh-sensors-light-haptics-battery--thermals-adsp--sensors--power--thermal)
- [§11. Connectivity: Wi-Fi 7, Bluetooth 5.4, NFC & ConsumerIR (`connectivity`)](#11-connectivity-wi-fi-7-bluetooth-54-nfc--consumerir-connectivity)
- [§12. USB (`hdc` / MTP), Security / HUKS / UserIAM, Biometrics & App Ecosystem (`usb` / `security` / `ecosystem`)](#12-usb-hdc--mtp-security--huks--useriam-biometrics--app-ecosystem-usb--security--ecosystem)
- [§13. Agent Verification Workflow & Build Matrix (`verification`)](#13-agent-verification-workflow--build-matrix-verification)

---

## 0. Agent Operating Protocol, Universal Pitfalls & Symptom Router

### Hard Global Red-Lines (NEVER Violate)

1. **No security/attestation bypasses:** NEVER disable `SELinux Enforcing` (`enforcing=0` / `selinux=0`), NEVER disable kernel CodeSign/XPM, NEVER forge/extract/replay Huawei CBG Root CA certificates, donor keys, or `TSMS`/`PAF` cloud attestation.
2. **No secret/proprietary leaks in Git:** NEVER commit commercial `.img`/`.so`/`.ko`/`.hap`/`.pem`/`.key`, OEM backups, real device SNs/UDIDs, firmware download URLs, or personal absolute paths. Keep `HOA_HMOS_SN` defaulted to synthetic `HOASM8650V430001`.
3. **No destructive or unsafe device commands without explicit owner authorization:** NEVER touch `/dev/block/*`, GPT, `boot_b`, `fastboot`, `kexec`, or `reboot` autonomously; NEVER run `fastboot reboot fastboot` on OnePlus 12; NEVER run legacy `fsck.f2fs 1.15.0` against Linux 6.1 F2FS; NEVER write `disabled` to `remoteproc` `recovery`.
4. **Strict evidence honesty:** NEVER report compile/unit-test/static/lab results as on-device `PASS`; NEVER copy HarmonyOS 6 (`repaired/`) status onto HarmonyOS 7 (`v43`); NEVER report a `diag` probe as end-to-end user functionality.
5. **Strict `prod` vs `diag` isolation:** `prod` boot images must contain zero `hoa_debugd`, zero `diag` probes/CIL transitions, and zero observer `.ko` modules.

### Six Universal Cross-Subsystem Pitfalls (Check These First!)

| Universal Pitfall | Exact Trigger / Symptom | Mandatory Pattern / Fix |
|---|---|---|
| **ARM64 musl vs Bionic TLS (`TPIDR_EL0 + 0x28`)** | Random `SIGABRT` (`stack_chk_fail`) inside Qualcomm QMI/PAL/Camera/Sensor Bionic threads launched via `libhybris` | Wrap `pthread_create` with a trampoline that triggers one `calloc` + `free` to pre-warm `TPIDR_EL0 + 0x28` before entering Bionic code (see [repaired/03](../repaired/03-audio-audioreach-dual-speaker-and-musl-bionic-tls.md)). |
| **Commercial Cross-DSO CFI lock** | `SIGILL` inside `__cfi_slowpath` when replacing only a vendor adapter `.so` | Commercial Huawei HDI service wrappers enable proprietary Cross-DSO CFI, whereas `*_stub_*.z.so` IPC stubs are **zero-CFI**. Replace the HDI service wrapper with a zero-CFI Apache-2.0 service matching exact `_ZTV`/`_ZTC` vtable byte sizes. |
| **Missing `DF_1_NODELETE` on graphics/HAL `.so`** | `SEGV_MAPERR` crash after `ohos_lume` or HDI loader calls `dlclose()` | Link replacement `.so` libraries with `-Wl,-z,nodelete` and verify `DF_1_NODELETE` in ELF `FLAGS_1` (checked by `build_v42.py` / `build_v43.py`). |
| **Bionic `liblog` `/dev/socket/logdw` audit storm** | Thousands of `kauditd` wakeups/sec (`4,601` in 4 s) & frame drops under `Enforcing=1` | Call Bionic `liblog.so::__android_log_set_minimum_priority(ANDROID_LOG_SILENT)` inside hybris GPU/composer bridges + scoped `dontaudit` on `hoa_sm8650_gpu_domain` in [v43_hmos7_sm8650.cil](../tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil). |
| **musl `__errno_location()` vs Bionic `__errno()`** | Undefined symbol or corrupted `errno` when compiling OHOS musl `.so` with Android NDK clang | For musl-loaded libraries (e.g. [bms_oplus_chg.c](../tools/sm8650_port/hmos7/bms_oplus_chg.c)), resolve musl `__errno_location()` and link against HarmonyOS musl stubs (`L53-abi-tree` / Alpine ARM64 musl), never Bionic `libc.so`. |
| **Missing Kirin OEM/background configs** | `/dev/dubai ENOENT` CPU spin (`xpowerservice`), `BusinessError 14700101` (`ohos.boot.minisys.mode`), `TaskParser::ParseCCMFile` errors | Use [gen_sm8650_bg_fixes.sh](../tools/sm8650_port/hmos7/gen_sm8650_bg_fixes.sh) (strip `xpowerservice` from `plugin_bundle_ext.json` + disable XPower plugin + valid `media_analysis_service_runing_config.json`) and [gen_sm8650_sys_para.sh](../tools/sm8650_port/hmos7/gen_sm8650_sys_para.sh) (legitimate missing `hw_defaults.para` keys only; never spoof SN/UDID/certs). |

### Fast Symptom Router (Log / Crash → Subsystem)

| Observed Symptom / Error String | Jump To | Primary Code / Script |
|---|---|---|
| `ERROR_INVALID_METADATA` in ABL / drops to Fastboot | [§2 Dual Boot](#2-dual-boot-harmonyboot-avb-20-partitioning--storage-dualboot--storage) | [build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py) |
| `hb_v42_select` returns `conflict` / `init=/i` truncation | [§2 Dual Boot](#2-dual-boot-harmonyboot-avb-20-partitioning--storage-dualboot--storage) | [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py), [hb_v42_select.c](../tools/sm8650_port/harmonyboot/hb_v42_select.c) |
| Kernel Oops / Qualcomm `900E` around `10 s` during boot | [§3 SELinux](#3-selinux-enforcing--runtime-cil-policy-selinux) | [build_v40.py](../tools/sm8650_port/dualboot/build_v40.py) (`secilc` gate) |
| Custom CIL rules silently ignored when `developer_mode=1` | [§3 SELinux](#3-selinux-enforcing--runtime-cil-policy-selinux) | [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) (`system_developer.cil.sha256`) |
| `IonTotalUsed` grows to multi-GB / `RSUniRenderThre` stalls | [§4 Display](#4-display-120-hz-10-bit-hdr--displayengine-display--hdr) & [§6 Performance](#6-performance-rt-compositor-perfgenius-qosrtg-cpuset--memory-performance) | [hmos7_buffer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_buffer_vdi_hybris.c), [hoa_rt_tune.c](../tools/sm8650_port/hmos7/hoa_rt_tune.c), [tune_sm8650_perf.sh](../tools/sm8650_port/hmos7/tune_sm8650_perf.sh) |
| `ValidateOutputProfile` fail / solid green MP4 / 16 px green edge bar | [§7 Camera & Video](#7-camera-spectra-isp--hw-video-codec-iris3-v4l2-camera--video) | [gen_sm8650_camera_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_camera_cfg.sh), [hmos7_omx_vidc.c](../tools/sm8650_port/hmos7/hmos7_omx_vidc.c) |
| `micin/ec capture denied` / XiaoYi `99 ms` `ovet time` / `audio_host` `SIGBUS` | [§8 Audio](#8-audio-audioreach-dual-speakers-mic--xiaoyi-audio) | [audio_primary_vdi_7.c](../tools/sm8650_port/hmos7/audio_primary_vdi_7.c), [gen_sm8650_audio_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_audio_cfg.sh) |
| `900E` crashdump on reboot to bootloader | [§9 MPSS & RIL](#9-mpss--modem--5g-qmi-ril--hardware-gnss-mpss--ril--gnss) | [hoa_reboot_os.sh](../tools/sm8650_port/hmos7/hoa_reboot_os.sh) (`remoteproc3`) |
| `POWER: Sync Shutdown Callback` at `~46 s` on cold boot | [§10 Sensors & Thermal](#10-adsp--qsh-sensors-light-haptics-battery--thermals-adsp--sensors--power--thermal) | [gen_sm8650_thermal_xml.sh](../tools/sm8650_port/hmos7/gen_sm8650_thermal_xml.sh) |
| `1.21 s` UI/keyboard IPC stalls across OS (`SA:1909` unpublished) | [§1 Kernel](#1-kernel-kmi--kcfi--btf--codesign--xpm-kernel) & [§6 Performance](#6-performance-rt-compositor-perfgenius-qosrtg-cpuset--memory-performance) | `swapd_* → zswapd_*` in [sm8650_hmos6_codesign_xpm_patcher.py](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) |
| `hdcd` exits `"non developer mode"` / USB UDC unbound | [§12 USB & Security](#12-usb-hdc--mtp-security--huks--useriam-biometrics--app-ecosystem-usb--security--ecosystem) | [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py), [init.waffle.usb.cfg](../tools/sm8650_port/hmos7/init.waffle.usb.cfg) |
| AppGallery download `tsms.1020` / `HTTP 403` / `634001` | [§12 Ecosystem](#12-usb-hdc--mtp-security--huks--useriam-biometrics--app-ecosystem-usb--security--ecosystem) | External vendor gate — **DO NOT ATTEMPT BYPASS** |

---

## 1. Kernel, KMI / kCFI / BTF & CodeSign / XPM (`kernel`)

- **Status:** `Working` (`[repo]` + `[device]`, pinned raw kernel SHA-256 `17f60ee4…` shared unchanged by Android 16 & HarmonyOS 7 across `v38`–`v43r28`).
- **Primary Files:**
  - [tools/sm8650_port/build_sm8650_157_gki_cfi_image.py](../tools/sm8650_port/build_sm8650_157_gki_cfi_image.py) (`6.1.157` GKI + kCFI + BTF + full `vmlinux.symvers` comparison in `--mode build`)
  - [tools/sm8650_port/verify_sm8650_kmi.py](../tools/sm8650_port/verify_sm8650_kmi.py) (Binder + `dma_buf_*` CRC subset & 9 struct metrics only — does NOT promise full `vmlinux.symvers`)
  - [tools/sm8650_port/kernel/waffle_ohos_157_gki_cfi.fragment](../tools/sm8650_port/kernel/waffle_ohos_157_gki_cfi.fragment)
  - [tools/sm8650_port/kernel/binder_token_store.c](../tools/sm8650_port/kernel/binder_token_store.c) / [binder_token_store.h](../tools/sm8650_port/kernel/binder_token_store.h)
  - [tools/sm8650_port/kernel/sm8650_ohos_kmi_safe.py](../tools/sm8650_port/kernel/sm8650_ohos_kmi_safe.py) & [sm8650_ohos_full_patcher.py](../tools/sm8650_port/kernel/sm8650_ohos_full_patcher.py)
  - [tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) (license mix: `GPL-2.0`, `GPL-2.0-only`, `GPL-2.0-or-later`)
- **Required Kernel Extensions for Commercial HarmonyOS 6/7 on Android GKI 6.1:**
  1. **Zero-KMI side-table `access_tokenid` + `BINDER_SENDER_INFO`:** Store per-task tokens in an external hash table (`binder_token_store.c`) instead of adding fields to `struct task_struct` or `struct binder_proc`.
  2. **`TF_ONE_WAY` `sender_pid` propagation in `init_pid_ns`:** Commercial `RenderService` sends `CommitTransaction` and `RegisterApplicationAgent` as `TF_ONE_WAY` and checks `GetCallingPid()`. Stock Android leaves `sender_pid = 0`, breaking widgets, third-party rendering, and `RSAnimation` callbacks.
  3. **`CLOCK_POWEROFF_ALARM (12)` in `timerfd`:** Required by HarmonyOS `time_service`.
  4. **OPLUS `memory.swapd_*` → Huawei `memory.zswapd_*` cgroup alias:** Without it, `SA:1909` (`memmgrservice`) fails to publish to `samgr`, injecting a hidden `1.21 s` synchronous IPC stall system-wide.
  5. **WALT `uclamp` QoS/RTG bridge (`hoa_qos_uclamp.c`):** Handles `sched_qos_ctrl` / `sched_rtg_ctrl` without modifying `sched.h`.
  6. **Kernel CodeSign / XPM / `fs-verity`:** Keep `CONFIG_SECURITY_CODE_SIGN=y`, `CONFIG_SECURITY_XPM=y`, and `fs-verity` enabled; preserve `CFI_CLANG=y` + `BTF=y` so stock `vendor_boot`/`vendor_dlkm`/`system_dlkm` `.ko` modules load cleanly.
- **NEVER-DO Rules:**
  - **NEVER** add struct fields to GKI-protected headers (`mm_types.h`, `page-flags.h`, `fs.h`, `sched.h`, `lsm_hook_defs.h`, `cgroup.h`).
  - **NEVER** alter existing GPL license headers/templates inside `tools/sm8650_port/kernel/`.
  - **NEVER** force `walt` governor before vendor modules finish loading (apply post-boot only to prevent `900E`).

---

## 2. Dual Boot, HarmonyBoot, AVB 2.0, Partitioning & Storage (`dualboot` / `storage`)

- **Status:** `Working` (`[repo]` + `[device]`, `v42r2`–`v43r28`). Initial provisioning (`v42`) is **destructive**; daily switching via `HBO1` is non-destructive.
- **Primary Files:**
  - PID-1 selector & OLED bootloader: [hb_v42_select.c](../tools/sm8650_port/harmonyboot/hb_v42_select.c), [hb_main.c](../tools/sm8650_port/harmonyboot/hb_main.c), [hb_display.c](../tools/sm8650_port/harmonyboot/hb_display.c), [hb_input.c](../tools/sm8650_port/harmonyboot/hb_input.c), [hb_switch.c](../tools/sm8650_port/harmonyboot/hb_switch.c), [hb_oneshot.h](../tools/sm8650_port/harmonyboot/hb_oneshot.h)
  - Image builders & AVB 2.0 packer: [build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py), [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py)
  - Companion switchers & reboot helper: [tools/sm8650_port/harmony_switch/](../tools/sm8650_port/harmony_switch/), [hoa_reboot_os.sh](../tools/sm8650_port/hmos7/hoa_reboot_os.sh)
  - Storage / F2FS / EROFS loop helpers: [build_gpt_maint.py](../tools/sm8650_port/dualboot/build_gpt_maint.py), [hb_gpt_split.c](../tools/sm8650_port/dualboot/hb_gpt_split.c), [hmos_data_meta.c](../tools/sm8650_port/dualboot/hmos_data_meta.c), [hmos7_loop.c](../tools/sm8650_port/hmos7/hmos7_loop.c)
- **Critical Contracts & Budgets:**
  - **Cmdline `< 220 B` hard budget (OnePlus 12 ABL):** ARM64 `COMMAND_LINE_SIZE = 2048`. At `226 B`, ABL's trailing `rootwait ro init=/init` truncates to `init=/i`, tripping `hb_v42_select.c` `conflict`. Use bare `sn=<16-char>` (`216 B` total) instead of `ohos.boot.sn=` (`226 B`). HMOS 7 `/system/bin/init::LoadParamFromCmdLine()` accepts `sn=` (`0xbcb48` → `0x8b570`), locks `ctx.sn_already_set=1`, and ignores pre-exec `/proc/cmdline` bind mounts because `MountBasicFs()` mounts fresh `proc` first.
  - **AVB 2.0 `192 MiB` full-partition geometry (`201,326,592 B`):** Stock `boot_b` has `AVB0` at `35,909,632` and a 64-byte `AVBf` footer at `192 MiB - 64`. Flashing a shorter raw image leaves stale `AVBf` → ABL `ERROR_INVALID_METADATA`. Always pack full `201,326,592 B` with `pack_flashable_avb_boot()`, preserving stock `AvbPropertyDescriptor` records and zeroing the gap before `AVBf`.
  - **Soft-reboot mode allowlist:** OnePlus 12 soft reboot sets `androidboot.mode = "reboot"`; `hb_v42_select.c` allows `"normal"` and `"reboot"` only (still bypassing `recovery`/`charger`/`ffbm`, non-`_b`, locked, or `enforcing=0`/`selinux=0`).
  - **F2FS `hmos_data` (`sda15`, `80 GiB`):** Created with Android 16 `make_f2fs 1.16.0` (`extra_attr,quota,project_quota,compression`, `i_extra_isize=48`). Mount RW with `usrquota,grpquota,prjquota`, redirect RAM symlink `/dev/block/by-name/userdata → sda15` for `quotactl`, lock `hmos7_ro` (`0700 root:root` + `FS_IMMUTABLE_FL` via `hmos7_loop --protect`), attach 4 RO EROFS loops (`/dev/loop10..13`), then `mount --move /mnt/hmos_data /root/data`.
  - **Linux 6.1 EROFS inline-symlink quirk:** `build_v43.py` recovers cross-block inline symlinks (`/root/{lib,bin,etc,...}`) and patches `ld-musl-namespace-aarch64.ini` search order.
- **NEVER-DO Rules:**
  - **NEVER** describe initial provisioning as non-destructive (`sda14` Android `userdata` is shrunk & wiped and `metadata` is erased).
  - **NEVER** let HarmonyOS's legacy 2022 `fsck.f2fs 1.15.0` touch `sda15` (misreads `i_extra_isize=48` as `36` → directory corruption).
  - **NEVER** push `prod_menu` cmdline to `>= 220 B` on OnePlus 12 (enforced by `tests/test_harmonyboot_v43.py`).
  - **NEVER** leave `HBO1` token unconsumed across boot (`hb_switch` must validate CRC32 and atomically `unlink()` before handoff).

---

## 3. SELinux Enforcing & Runtime CIL Policy (`selinux`)

- **Status:** `Working` (`[repo]` guards + `[device]` `Enforcing=1` recorded separately on Android 16 and HarmonyOS 7 in `v43r15`–`v43r28`).
- **Primary Files:**
  - Minimal HMOS 7 CIL overlay: [v43_hmos7_sm8650.cil](../tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil)
  - Policy-readiness gate & dual SHA-256 trigger: [build_v40.py](../tools/sm8650_port/dualboot/build_v40.py), [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py)
  - Pack-time & PID-1 Enforcing guards: [build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py), [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py), [hb_v42_select.c](../tools/sm8650_port/harmonyboot/hb_v42_select.c)
- **Critical Mechanisms:**
  1. **Policy-readiness gate (`v40r6`):** Runtime `/system/bin/secilc` takes `~1,159.94 ms` (vs `~60 ms` prebuilt `policy.31`). Starting `androidd` after a blind `sleep 1` hits `ksu_lsm_hook_exit` before `security_load_policy()` completes (`NULL + 0x248` Oops → Qualcomm `900E`). Always gate early helpers on `/sys/fs/selinux/enforce == 1` AND `/proc/1/root/dev/__parameters__` (20 s bounded wait).
  2. **Developer-mode dual SHA-256 trap (`v43r15`):** When `/proc/dsmm/developer` is `true` (`developer_mode=1`), `libload_policy.z.so` checks `prebuild_sepolicy.system_developer.cil.sha256` instead of `prebuild_sepolicy.system.cil.sha256`. Mismatch **both** SHA-256 files so `secilc` always compiles `v43_hmos7_sm8650.cil`.
  3. **Zero `overlayfs` on `/vendor/etc` (`v41r16`):** Mounting `overlayfs` over `/vendor/etc` gave `/vendor/etc/audio/*.xml` wrong `rootfs` SELinux labels, stalling `audio_server` and triggering `com.ohos.sceneboard` `THREAD_BLOCK_6S` resets at `~134.5 s`. Copy only `<= 32 KiB` files onto labeled ext4 `ram_xattr` and RO bind-mount `> 32 KiB` files directly from EROFS.
  4. **Minimal CIL scoping:** Keep GPU/HAL domains in `hoa_sm8650_gpu_domain` with minimal `allow`/`allowx` (`dev_binder_file_40` ioctl `0x6200..0x62ff`, `audio_host`, `vibrator_host -> dev_input_file`) and targeted `dontaudit` for `/dev/socket/logdw`; never add blanket `permissive` statements.
- **NEVER-DO Rules:**
  - **NEVER** pass `enforcing=0` or `selinux=0` in `prod` or `diag` cmdlines.
  - **NEVER** synchronize helper daemons with `secilc` via fixed `sleep`.
  - **NEVER** mix `diag`-only CIL rules into `prod` images.

---

## 4. Display, 120 Hz, 10-bit HDR & DisplayEngine (`display` / `hdr`)

- **Status:** `Working` (`[device]` `v43r20`–`v43r27`: `1440×3168` 560 DPI, 10-bit HW HDR + per-layer SDR dimming, DisplayEngine color mode/temp/eye-care, `tcs3720` auto-brightness, 4 s `hitrace` `453` frames `p99 = 8.49 ms`). **Unverified:** long-duration thermal soak, outdoor HBM tuning, call-proximity screen-off.
- **Primary Files:**
  - 60-symbol Composer VDI + HDR bridge: [hmos7_composer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_composer_vdi_hybris.c)
  - Gralloc / Buffer VDI bridge: [hmos7_buffer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_buffer_vdi_hybris.c)
  - DisplayEngine V1.1 zero-CFI HDI: [display_engine_wrapper_service_v11.cpp](../tools/sm8650_port/hmos7/display_engine_wrapper_service_v11.cpp) (`build_displayengine11.sh`)
  - VSync stub: [chipset_vsync_stub.c](../tools/sm8650_port/hmos7/chipset_vsync_stub.c)
  - In-RAM HMOS 7 XML patcher: [gen_sm8650_display_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_display_cfg.sh)
- **Critical Contracts & Gotchas:**
  1. **Patch HMOS 7's own `/sys_prod/etc/` display XMLs (never reuse HMOS 6 `hgm_policy_config.xml`):** Reusing HMOS 6 XML silently drops 9 HMOS 7 refresh-rate strategies (`17, 18, 24-28`), `com_toutiao_kmp`, and `oh_flutter_`. `gen_sm8650_display_cfg.sh` preserves HMOS 7 policies while setting 560 DPI, OnePlus 12 centered punch-hole (`680 30 80 80`), Kirin LTPO TE-sync `switch="0"`, and fixed 120 Hz strategies (avoiding Pixelworks Iris7 + QTI HWC3 `60↔90↔120 Hz` `SetActiveConfig` thrashing while keeping 60 Hz Standard `id="1"`).
  2. **End-to-end 10-bit HDR + DisplayEngine composition:** `hmos7_composer_vdi_hybris.c` resolves Android Bionic `HWC2::impl::Display` via `libhybris-common` (`Display::getHdrCapabilities`, `setColorTransform`), supports dual-scale `SetDisplayBacklight` (8-bit SDR `0..255` + HMOS 7 16-bit HDR `0..65535` → `panel0-backlight`), and exports in-process hooks `HoaComposerSetXccMatrix` (`FEATURE_XCC=4`, multiplicatively composed with HDR SDR dimming scale) and `HoaComposerSetColorModeEnhance` (`FEATURE_GMP=3`) to `display_engine_wrapper_service_v11.cpp` (`FEATURE_PANEL_INFO=14` = `436 B` `DisplayEnginePanelInfo`).
  3. **Backlight sysfs gotcha (OnePlus 12):** `actual_brightness` always reads `0`; real panel brightness lives at `panel0-backlight/brightness`.
  4. **DMA-BUF leak trap (`v43r27`):** In `hmos7_buffer_vdi_hybris.c`, client-side `proxy_free_mem()` (`!inner` branch) MUST `munmap()`, close `mh->fd` and `mh->reserve[0..reserveFds-1]`, and `free(mh)` — omitting this leaked `9.46 GB` (`IonTotalUsed`) during normal UI use.
  5. **DRM probe connector gotcha (`step4r1`):** OnePlus 12 exposes `Virtual-1`/`Virtual-2` ahead of physical `DSI-1` (`DRM_MODE_CONNECTOR_DSI`, `crtc_id=215`). Always filter by `DRM_MODE_CONNECTOR_DSI`, never assume connector index 0.
- **Cross-Device Porting Checklist:** Re-measure panel DPI, punch-hole SVG cutout coordinates, backlight max scale (`panel0-backlight`), Iris/co-processor firmware paths (`odm`), and DRM physical connector type/CRTC.

---

## 5. GPU: Adreno 750 Vulkan 1.3, OpenCL 3.0 & EGL (`gpu`)

- **Status:** `Working` (`[device]` `v43r20`–`v43r27`: Vulkan 1.3, OpenCL 3.0, EGL via `libhybris`, persistent `VkPipelineCache`, Weather 3D 10/10 cold launch, OUC video check 0 crashes). **Unverified:** broad third-party 3D/game app matrix.
- **Primary Files:**
  - [tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c)
  - [tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c)
  - [tools/sm8650_port/hmos6_waffle/hmos6_hybris_env.c](../tools/sm8650_port/hmos6_waffle/hmos6_hybris_env.c)
  - [tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)
- **Critical Contracts & Gotchas:**
  1. **`VK_OHOS_* ↔ VK_ANDROID_*` ICD translation:** Translate OHOS surface/external-memory extensions and exact `HBM_USE_*` buffer usage bits onto Qualcomm Adreno `vulkan.pineapple.so` / `libEGL_adreno.so`.
  2. **Mandatory `-Wl,-z,nodelete` (`DF_1_NODELETE`):** Stock `vulkan.hvgr_v200.so` carries `FLAGS_1 = 0x9` (`DF_1_NODELETE`). Without `-Wl,-z,nodelete`, `ohos_lume` probing and `dlclose()`ing Vulkan/EGL libraries in Weather/OUC unmaps active trampoline/worker pages → `SEGV_MAPERR`.
  3. **Silence Bionic `liblog`:** Set `ANDROID_LOG_SILENT` via `__android_log_set_minimum_priority` to eliminate `40–80`/frame `/dev/socket/logdw` AVC storms.
  4. **Persistent `VkPipelineCache`:** Avoid shader-compile hitches on cold launches (verified on Weather 3D 10/10 cold starts).
- **NEVER-DO Rules:**
  - **NEVER** ship Vulkan/EGL replacement `.so` without verifying `DF_1_NODELETE` in `readelf -d`.
  - **NEVER** leave `proxy_free_mem()` skipping `reserveFds` cleanup (will starve Adreno/DMA-BUF pool).

---

## 6. Performance: RT Compositor, Perfgenius, QoS/RTG, Cpuset & Memory (`performance`)

- **Status:** `Working` (`[device]` `v43r27`: 4 s heavy-load `hitrace` `453` active `crtc_commit:215` frames, median `8.29 ms`, p95 `8.39 ms`, **p99 `8.49 ms`**, `0` frames `> 16.67 ms`; `RSUniRenderThre` max `94.07 → 11.57 ms`; `IonTotalUsed` `9.46 GB → ~170 MB`; `kauditd` `4,601 → 0`). **Unverified:** long-duration thermal/battery soak.
- **Primary Files:**
  - RT compositor & DRM kthread affinity daemon: [hoa_rt_tune.c](../tools/sm8650_port/hmos7/hoa_rt_tune.c)
  - SM8650 `cpuset` / `cpuctl` / `uclamp` lock script: [tune_sm8650_perf.sh](../tools/sm8650_port/hmos7/tune_sm8650_perf.sh)
  - Perfgenius V1.0 zero-CFI HDI (`socperf`): [perfgenius_service_v10.cpp](../tools/sm8650_port/hmos7/perfgenius_service_v10.cpp) (`build_perfgenius10.sh`)
  - Background spin-loop fixes: [gen_sm8650_bg_fixes.sh](../tools/sm8650_port/hmos7/gen_sm8650_bg_fixes.sh)
- **Critical Contracts & Gotchas:**
  1. **Binder PI RT demotion (`hoa_rt_tune.c`):** `render_service` (`CompThread_*`, `PresentFence_*`) at `nice=0` demotes `composer_host` (RT 98) and QTI Composer3 (RT 97) back to `nice=0`, causing 12–62 ms frame starvation; meanwhile kernel `crtc_commit:215` runs ~80% on Silver little cores `0-1`. `hoa_rt_tune.c` applies `SCHED_FIFO 97/98` across the compositor/touch chain and pins `crtc_commit:*` / `crtc_event:*` onto Gold+Prime `2-4,7`.
  2. **Kirin `SceneCust` `cpuset` clobber (`tune_sm8650_perf.sh`):** Stock Kirin `libtag_sched_plugin::SceneCust` rewrites `cpuset.cpus` back to Kirin 9000S masks (`1-3`, `0-3`, `2-3`, `0-7`), piling background daemons onto SM8650 Gold cores `2-3`. Lock SM8650 masks (`render = 2-4,7`, `background = 0-1,5-6`) as **`0444 root:root`** so `SceneCust` cannot overwrite them, while keeping `/dev/cpuset` and `/dev/cpuctl` group/dir semantics intact.
  3. **SM8650 `Perfgenius` `resId` → sysfs table (`perfgenius_service_v10.cpp`, `< 15 us` delta-skip persistent FDs):**
     - `1000/1001` (`lit_cpu_min/max`) → `policy0` (A520 `cpu0-1`)
     - `1002/1003` (`mid_cpu_min/max`) → `policy2` (A720 `cpu2-4`) + `policy5` (A720 `cpu5-6`)
     - `1004/1005` (`big_cpu_min/max`) → `policy7` (X4 `cpu7`)
     - `1020/1021` (`gpu_min/max`) → `kgsl-3d0/min_pwrlevel` + `kgsl-3d0/devfreq/{min,max}_freq`
     - `1022` (`ddr_min_freq`) → `bus_dcvs/DDR/boost_freq`; `1024` (`l3c`) → `bus_dcvs/L3` + `LLCC/boost_freq`; `1030` (`ipa_power`) → coupled GPU+DDR+LLCC
     - `4001..4011` (`foreground`/`top-app`/`graphic`/`boost`) → `/dev/cpuctl/.../cpu.uclamp.min`
  4. **Eliminate `/dev/dubai` XPower spin loop:** `gen_sm8650_bg_fixes.sh` strips `"xpowerservice"` from `/system/etc/hiview/bundle/plugin_bundle_ext.json` and disables `XPower` plugin config.
- **Cross-Device Porting Checklist:** SM8650 is `2+3+2+1` (`policy0/2/5/7`). Re-map CPU cluster masks (`0-1`, `2-4,7`, `5-6`) and `bus_dcvs` nodes for any other Snapdragon topology (e.g., 8 Gen 2 `1+2+2+3`, 8 Elite `2+6`).

---

## 7. Camera (Spectra ISP) & HW Video Codec (Iris3 V4L2) (`camera` / `video`)

- **Status:** `Working` (`[device]` `v43r7`, `v43r19`–`v43r26`: 4-camera Spectra ISP, rear triple-lens smooth zoom `0.6x/1x/3.5x–10x`, upright `3072×4096` rear photo, mirrored front `lcam002`, flash/torch, Iris3 `1080p30` SDR HEVC MP4 record & gallery playback, online browser video 0 crashes). **Unverified:** higher-fps modes, non-tested codecs, 4K HDR decode color mapping, Control Center screen-record E2E, low-light flash tuning.
- **Primary Files:**
  - Camera HDI + Halium AIDL bridge: [camera_host_v1.cpp](../tools/sm8650_port/hmos7/camera_host_v1.cpp) (`build_camera10.sh`), [hoa_camera_bridge.c](../tools/sm8650_port/hmos7/hoa_camera_bridge.c), [camera_bridge_proto.h](../tools/sm8650_port/hmos7/camera_bridge_proto.h), [hoa_jpeg_enc.h](../tools/sm8650_port/hmos7/hoa_jpeg_enc.h), [gen_sm8650_camera_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_camera_cfg.sh)
  - Iris3 OMX/V4L2 video codec: [hmos7_omx_vidc.c](../tools/sm8650_port/hmos7/hmos7_omx_vidc.c) (`build_omx_vidc.sh`)
- **Critical Contracts & Gotchas:**
  1. **Camera cross-OS zero-copy architecture:** `hoa_camera_bridge` runs inside Halium's `[vendor]` linker namespace, `dlopen`s `libbinder_ndk.so` + `libnativewindow.so` (zero FMQ / zero Java Cameraserver), connects to `android.hardware.camera.provider.ICameraProvider/vendor_qti/0`, implements `HIDL_DEVICE_3_5` `requestStreamBuffers`/`returnStreamBuffers`, and streams live ISP YUV → NV21 via a 4-slot `memfd` ring over `@hoa_camera_bridge` (`SCM_RIGHTS` + `SO_PEERCRED` enforcing `uid 0` / `camera_host uid 3028`).
  2. **Camera `HDRVivid` / `P010` trap (`v43r19`):** Stock ALN-AL00 `CameraProfiles.json` enables `"isSupportHDRVividFunction": true` and advertises 10-bit `YCBCR_P010` (`format=2002`), causing `ValidateOutputProfile` failure when switching to video mode. `gen_sm8650_camera_cfg.sh` patches HMOS 7's live `/sys_prod/etc/camera/CameraProfiles.json` to SDR NV21/NV12.
  3. **Iris3 V4L2 mandatory DMABUF pools:** `/dev/video32` (decode: AVC/HEVC/VP9/AV1 → NV12) and `/dev/video33` (encode: NV12 → AVC/HEVC) require `V4L2_MEMORY_DMABUF` backed by `/dev/dma_heap/qcom,system` (fallback `/dev/dma_heap/system`).
  4. **Iris3 HEVC `CSD` split (`hvcC` green screen):** Qualcomm `msm_vidc` (`/dev/video33`) merges HEVC VPS/SPS/PPS with the first IDR frame without setting `OMX_BUFFERFLAG_CODECCONFIG`, causing `HevcParser` to emit an empty `23 B` `hvcC` box. Always split Annex-B parameter sets via `find_annexb_csd_len()` and emit with `OMX_BUFFERFLAG_CODECCONFIG` (`csd=80 B`, `avmuxer h265 extra data size:106`).
  5. **Iris3 `VENUS_Y_SCANLINES` 16 px green bar:** `VIDIOC_G_FMT` reports visible height `1080`, while hardware DMA reads UV plane at `ALIGN(1080, 32) = 1088` (8 UV rows = 16 px chroma shift). Always set `v4l2_in_scanlines = align_up(c->height, 32u)` and pad the scanline gap with `0x80` UV bytes.
- **NEVER-DO Rules:**
  - **NEVER** dump or log raw camera pixels (privacy invariant: numeric telemetry summaries only).
  - **NEVER** use `V4L2_MEMORY_MMAP` / `USERPTR` on SM8650 `msm_vidc` when DMABUF is required.

---

## 8. Audio: AudioReach, Dual Speakers, Mic & XiaoYi (`audio`)

- **Status:** `Working` (`[device]` `v43r16`–`v43r18`: duplex speaker→mic loopback `+52.3 dB`, dual TFA9874 speakers, WCD939x mic `+15.6 dB` calibrated, Recorder, XiaoYi live voice & Power-Key 5-ch independent recognition route). **Unverified:** live SIM cellular voice-call audio routing, BT TWS / USB-C headset hot-switch edge cases.
- **Primary Files:**
  - HMOS 7 Audio HDI 6.1 forwarding adapter: [audio_primary_vdi_7.c](../tools/sm8650_port/hmos7/audio_primary_vdi_7.c), [audio_hal_compat.h](../tools/sm8650_port/hmos7/audio_hal_compat.h)
  - HMOS 7 routing/strategy/concurrency XML generator: [gen_sm8650_audio_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_audio_cfg.sh)
  - Base audio bridge generator (`generate_audio_base_v43_source()`): [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) & [tools/vm_lab/hal_v7b/audio_primary_vdi.c](../tools/vm_lab/hal_v7b/audio_primary_vdi.c)
- **Critical ABI Offsets (Compile-Time `_Static_assert` Enforced):**
  1. **`IAudioRenderVdi` (`41` slots, `0x000..0x140`):** HMOS 7 inserts `SetVolumeWithRamp` at **`0x078`**, shifting `GetVolume` and all subsequent render vtable slots by **`+8 B`** relative to HMOS 6 / public OHOS (`audio_primary_vdi_7.c` asserts exact v6/v7 offsets).
  2. **`AudioSampleAttributesVdi` (`0xa8 = 168 B`):** Trailing fields at **`0x98` (`rawFormat`) / `0x9c` (`rawSampleRate`) / `0xa0` (`rawChannelLayout`)** carry 5-ch interleaved `micIn` parameters (`3200 B = 20 ms` at 16 kHz). Missing these fields caused `99 ms` (5× slow-motion) `ovet time` timeouts in Power-Key XiaoYi (`v43r18`).
  3. **XiaoYi Power-Key voice recognition routing (`gen_sm8650_audio_cfg.sh`):** Must emit `/vendor/etc/audio/audio_source_strategy.xml` mapping `SOURCE_TYPE_VOICE_RECOGNITION` → `primary_input_voice_recognition` (`AUDIO_INPUT_FLAG_VOICE_RECOGNITION`) AND augment `audio_policy_config.xml` + `audio_concurrency_config.xml` so `IsVoiceRecognitionIndependentRouteSupported()` returns `true` (prevents `"micin/ec capture denied: voice recognition independent route not supported"`).
  4. **AudioReach format & TLS:** Convert `s32le → s16le` on PAL bridge and keep ARM64 musl TLS pre-warm trampoline active for every PAL/AGM worker thread; ensure `audio_host` CIL `allowx`/ALSA rules in [v43_hmos7_sm8650.cil](../tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil) (`v43r16`).

---

## 9. MPSS / Modem / 5G QMI RIL & Hardware GNSS (`mpss` / `ril` / `gnss`)

- **Status:** `Partial` (`[device]` `v43r4`–`v43r5`, `v43r15`: `riladapter_host` V1.5 + `hoa_ril_bridge` 7 QMI services `svc_mask=127` & no-SIM 5G NR signal `-94 dBm`; MPSS GNSS V2.0 indoor NMEA `$GPGSV` `max_svs=3`, `28.6 dB-Hz`, `fixes=0` + UTC injection; Wi-Fi location/`msdp` fix). **Unverified:** physical SIM calls, SMS, 5G mobile data (`rmnet_data0`), VoLTE/VoNR IMS, outdoor GNSS 3D fix/TTFF/moving navigation.
- **Primary Files:**
  - RIL V1.5 zero-CFI HDI + QMI bridge: [ril_hdi_service_v15.cpp](../tools/sm8650_port/hmos7/ril_hdi_service_v15.cpp), [ril_hdi_driver_v15.cpp](../tools/sm8650_port/hmos7/ril_hdi_driver_v15.cpp), [hoa_ril_bridge.c](../tools/sm8650_port/hmos7/hoa_ril_bridge.c), [ril_bridge_proto.h](../tools/sm8650_port/hmos7/ril_bridge_proto.h) (`build_ril15.sh`)
  - GNSS V2.0 zero-CFI HDI + Halium bridge: [gnss_hdi_service_v2.cpp](../tools/sm8650_port/hmos7/gnss_hdi_service_v2.cpp), [hoa_gnss_bridge.c](../tools/sm8650_port/hmos7/hoa_gnss_bridge.c), [gnss_bridge_proto.h](../tools/sm8650_port/hmos7/gnss_bridge_proto.h) (`build_gnss20.sh`)
  - Safe MPSS shutdown helper: [hoa_reboot_os.sh](../tools/sm8650_port/hmos7/hoa_reboot_os.sh)
- **Critical Contracts & Gotchas:**
  1. **HMOS 7 `V1_5::IRil` vtable extension:** Total vtable alignment is **`1288 B`**, inserting 5 Huawei `EmcRescue` slots (**vtable slots `135..139`**, e.g. `EnableEmcRescue`) relative to public OpenHarmony RIL V1.4/V1.5 headers.
  2. **MPSS active-modem reboot `900E` hazard (`v43r4`, `v43r15`–`v43r27`):** Rebooting directly to bootloader while Qualcomm MPSS (`remoteproc-mss` / `remoteproc3`) is still active can trigger a Qualcomm `900E` crashdump. `hoa_reboot_os.sh` performs a clean modem stop (`write /sys/class/remoteproc/remoteproc3/state stop` + `sleep 1`) + `umount /data` before rebooting.
  3. **GNSS GRS routing:** `build_v43.py` bundles out-of-tree read-only extract `grs_app_global_route_config.json` and `hoa_gnss_bridge` bridges `android.hardware.gnss.IGnss/default` over `@hoa_gnss_bridge`.
- **NEVER-DO Rules:**
  - **NEVER** write `disabled` to `/sys/class/remoteproc/remoteproc*/recovery` (`v43r4` hazard).
  - **NEVER** report no-SIM `-94 dBm` probe or indoor `fixes=0` NMEA as verified SIM calling/5G data/3D GPS navigation.

---

## 10. ADSP / QSH Sensors, Light, Haptics, Battery & Thermals (`adsp` / `sensors` / `power` / `thermal`)

- **Status:** `Working` (`[device]` `v43`–`v43r23`: 20 ADSP QSH sensors `SENSOR_PROBE_PASS`, `tcs3720` live auto-brightness, Light V1.0 3 channels, PM8550B 130 Hz LRA haptics, SuperVOOC telemetry V2.0, 11+ min zero thermal shutdown). **Unverified:** raise-to-wake / flip-to-mute / call-proximity gestures, live 100W SuperVOOC wattage curve, 8 h unplugged deep-sleep drain.
- **Primary Files:**
  - ADSP QSH Sensor VDI: [sensor_vdi_sm8650.cpp](../tools/sm8650_port/hmos7/sensor_vdi_sm8650.cpp) (`build_sensor31.sh`)
  - Light V1.0 HDI: [light_service_v10.cpp](../tools/sm8650_port/hmos7/light_service_v10.cpp) (`build_light10.sh`)
  - Battery V2.0 & OPLUS SuperVOOC BMS: [battery_service_v2.cpp](../tools/sm8650_port/hmos7/battery_service_v2.cpp) (`build_battery20.sh`), [bms_oplus_chg.c](../tools/sm8650_port/hmos7/bms_oplus_chg.c), [oplus_chg_telemetry.h](../tools/sm8650_port/hmos7/oplus_chg_telemetry.h)
  - Thermal zone mapper: [gen_sm8650_thermal_xml.sh](../tools/sm8650_port/hmos7/gen_sm8650_thermal_xml.sh)
  - Haptics reference: [vibrator_hmos6_qcom_lra.cpp](../tools/sm8650_port/hmos6_waffle/vibrator_hmos6_qcom_lra.cpp)
- **Critical Contracts & Gotchas:**
  1. **HMOS 7 Sensor ABI (`sensor_vdi_sm8650.cpp`, 22 `static_assert`s):**
     - `sizeof(HdfSensorInformationVdi) == 0xa0` (`160 B`: `sensorName @ 0x00`, `vendorName @ 0x18`, `firmwareVersion @ 0x30`)
     - `sizeof(HdfSensorEventsVdi) == 0x50` (`80 B`: inserts `sensorTypeId` at `+0x04`, `deviceSensorInfo @ +0x08`)
     - Map OEM under-display ALS (`qti.sensor.high_pwm_rgb`, vendor type **`33171070`**) to `HDF_SENSOR_TYPE_AMBIENT_LIGHT`.
     - Call `PopulateStaticCatalogLocked()` at `t=0` so `sensor_service` discovers ALS before ADSP `sscrpcd` finishes initializing (fixes auto-brightness `t=0` race).
  2. **Early thermal shutdown trap (`46.46 s`, `v43r15`):** Generating `thermal_hdi_config.xml` before `vendor_dlkm` creates `battery`/`shell_*` zones caused fallback to `thermal_zone11` (`cpu-1-0-0`, `90.7 °C` boot spike) and BCL current zones (`*-bcl-*`, `*-ibat-*`). `gen_sm8650_thermal_xml.sh` rejects CPU die, BCL/IBAT/VBAT, uninitialized `-273000 mC`, disabled `shell_*` (`0 mC`), and `> 95 °C` readings, mapping real PCB/DDR/battery zones instead.
  3. **OPLUS BMS (`bms_oplus_chg.c`):** Loaded via `dlopen("libbms_hidl_interface.so")` by unmodified zero-CFI `libbattery_extra_interface_service_1.0.z.so`; reads `/sys/class/power_supply` + `/sys/class/oplus_chg` and uses musl `__errno_location()`.
  4. **PM8550B 130 Hz LRA haptics:** Implement deadline expiry inside `IsVibratorRunning()` for `VibrationPriorityManager`, plus `vibrator_host -> dev_input_file` rules in `v43_hmos7_sm8650.cil`.
  5. **Light V1.0:** Exact `232/232/176 B` vtables and `LightInterfaceImplGetInstance` export matching `liblight_stub_1.0.z.so`.

---

## 11. Connectivity: Wi-Fi 7, Bluetooth 5.4, NFC & ConsumerIR (`connectivity`)

- **Status:**
  - **Wi-Fi 7 (`WCN7850` `wlan0`):** `Working` (`[device]` `v42r2`, `v43r2`–`r8`: scan, connect, internet, sleep/wake reconnect). **Unverified:** AP hotspot, Wi-Fi↔5G handover.
  - **Bluetooth 5.4 (`WCN7850`):** `Partial` (`[device]` `v43r6`, `v43r15`: `STATE_BLE_ON`, passive BLE scan `330`/`242` advs, zero-CFI `a2dp_host` probe without earbuds). **Unverified:** Classic BT pairing, live TWS A2DP/AVRCP/HFP audio.
  - **NFC (`NXP SN220`) & ConsumerIR:** `Partial` (`[device]` `v43r15` `diag` probes only: NCI `CORE_RESET_RSP 40:00:01` and IR `20000..60000 Hz`). **Unverified:** physical card read/HCE and real appliance control.
- **Primary Files:**
  - Bluetooth HCI & A2DP: [bt_hci_service_v1.cpp](../tools/sm8650_port/hmos7/bt_hci_service_v1.cpp), [bt_hci_driver_v1.cpp](../tools/sm8650_port/hmos7/bt_hci_driver_v1.cpp), [hoa_bt_bridge.c](../tools/sm8650_port/hmos7/hoa_bt_bridge.c), [bt_bridge_proto.h](../tools/sm8650_port/hmos7/bt_bridge_proto.h) (`build_bt10.sh`, `build_a2dp_audio.sh`)
  - NFC V1.1: [nfc_hdi_service_v11.cpp](../tools/sm8650_port/hmos7/nfc_hdi_service_v11.cpp), [nfc_hdi_driver_v11.cpp](../tools/sm8650_port/hmos7/nfc_hdi_driver_v11.cpp) (`build_nfc11.sh`)
  - ConsumerIR V1.0: [consumerir_hdi_service_v10.cpp](../tools/sm8650_port/hmos7/consumerir_hdi_service_v10.cpp) (`build_consumerir10.sh`)
- **Critical Contracts & Gotchas:**
  1. **BT `HciInitHal()` watchdog race (`bt_hci_service_v1.cpp`):** `Init(callbackObj)` MUST return `HDF_SUCCESS` immediately without blocking on WCN7850 firmware download, then fire `OnInited(BtStatus)` asynchronously on the reader thread **after at least `120 ms`** so `bluetooth_service::HciInitHal()` always arms its watchdog first. Always install an IPC `DeathRecipient`, separate `txMu_` from `mu_`, and NEVER hold locks across `IHciCallback` binder calls. Set `vendor.setup_mpxx_dir_mode=success` and `a2dp_offload=false`.
  2. **NFC SN220 `/dev/nq-nci` (`nxp-nci.ko`, I2C `8-0028`):** Power ioctl `NFC_SET_PWR = 0x4004E901` (`arg=0` OFF, `1` NCI, `4` reset pulse). Use NXP 2-step NCI read (`read(fd, hdr, 3)` then `read(fd, payload, hdr[2])`, max `258 B`) and atomic single-frame `write()`. Exact vtable match: **`296/296/264/176 B`**.
  3. **ConsumerIR `/dev/oplus_consumer_ir` (`oplus_sensor_ir_core.ko`):** `IR_IOCTL_GET_INF = 0xe501` (`int32_t`), `IR_IOCTL_SEND_PATTERN = 0xe502` (`{uint32_t carrier_freq; uint32_t count; int32_t pattern[];}`, `20000 <= freq <= 60000`, `1 <= count <= 0x40000`). Exact vtable match: **`216/216/176 B`**.

---

## 12. USB (`hdc` / MTP), Security / HUKS / UserIAM, Biometrics & App Ecosystem (`usb` / `security` / `ecosystem`)

- **Status:**
  - **USB `hdc` (`0x12D1:0x5000`):** `Working` (`[device]` `v43r15`, `v43r19`, `v43r28`). **USB MTP (`usbfn_mtp_ffs.cpp`):** `Unverified` on device (built offline `v43r9`).
  - **Software HUKS / UserAuth V4.1 / PinAuth V3.0:** `Partial` (`[device]` `v43`, `v43r15` probes). **Unverified:** cross-reboot BFU→AFU PIN lifecycle.
  - **Optical Under-Display Fingerprint (Goodix UFF) & ANCO / DroiTong:** `Unadapted` (open research in [ROADMAP.md](../ROADMAP.md), NOT permanent non-goals).
  - **AppGallery Online Downloads:** `Blocked` (external Huawei `TSMS`/`PAF` cloud hardware-attestation gate; bypassing is a permanent non-goal).
- **Primary Files:**
  - USB & MTP: [init.waffle.usb.cfg](../tools/sm8650_port/hmos7/init.waffle.usb.cfg), [usb_device_driver_sm8650.cpp](../tools/sm8650_port/hmos7/usb_device_driver_sm8650.cpp), [usb_port_driver_sm8650.cpp](../tools/sm8650_port/hmos7/usb_port_driver_sm8650.cpp), [usbfn_mtp_ffs.cpp](../tools/sm8650_port/hmos7/usbfn_mtp_ffs.cpp) (`build_usb21.sh`)
  - Software HUKS & UserIAM: [huks_ca_hdi_7.c](../tools/sm8650_port/hmos7/huks_ca_hdi_7.c), [huks12.map](../tools/sm8650_port/hmos7/huks12.map), [build_userauth41.sh](../tools/sm8650_port/hmos7/build_userauth41.sh), [build_pinauth30.sh](../tools/sm8650_port/hmos7/build_pinauth30.sh)
  - AppGallery / TEE research: [ADR-001-V11-APPGALLERY-COMPAT-RESEARCH.md](../research/vm-port/ADR-001-V11-APPGALLERY-COMPAT-RESEARCH.md)
- **Critical Contracts & Gotchas:**
  1. **USB `hdcd` developer-mode gate & `diag` UDC isolation:** `hdcd` exits unless `/proc/dsmm/developer` emits `const.security.developermode.state=true` (`buildvariant=user developer_mode=1` on HMOS cmdline). `usb_device_driver_sm8650.cpp` drives ConfigFS/FunctionFS on `a600000.dwc3` (`0x12D1:0x5000`, `serialnumber = ${ohos.boot.sn}`), and MUST stay strictly read-only if `/config/usb_gadget/hoa_dbg/UDC` is active (`diag` mode isolation).
  2. **Software HUKS 1.2 (`huks_ca_hdi_7.c`):** Exports HMOS 7 KEM symbols (`HuksHdiEncapsulate` / `HuksHdiDecapsulate`), normalizes RKC file ownership to `huks_server` (`3510:3510`), and requires recursive bind overlay (`hmos7_loop --rbind`) for `passthrough/indirect`. **Security boundary:** software-only, NOT equivalent to hardware TEE/Secure Element.
  3. **Open adaptation starting points for future agents:**
     - **Goodix UFF Fingerprint:** Halium already runs `vendor.oplus.hardware.biometrics.fingerprint@2.1-service_uff`; build a zero-CFI `fingerprint_auth_host` (`IFingerprintAuthInterface` V2.0) + `hoa_fp_bridge` + panel LHBM/Dimlayer hook in `hmos7_composer_vdi_hybris.c`.
     - **ANCO / DroiTong:** Stock `anco_spec` expects Kirin Maleoon (`libGLES_v200.so` / `/dev/hvgr`) + `/dev/ion` `gralloc.sdfnkos_rgm.so` + separate container rootfs; bridging requires Adreno 750 + `dma_heap` adaptation (do not commit proprietary container images).
- **NEVER-DO Rules:**
  - **NEVER** attempt MITM, cert spoofing, donor-key extraction, or `TSMS`/`PAF` bypasses for AppGallery.
  - **NEVER** let `usb_device_driver_sm8650.cpp` steal `a600000.dwc3` when `hoa_dbg` is bound.

---

## 13. Agent Verification Workflow & Build Matrix (`verification`)

### Step 1: Mandatory Clean-Checkout Offline Tests (Run After Every Relevant Edit)

```sh
# 1. HarmonyBoot C unit tests (7/7 suites) + hb_switch host tests (10/10 cases)
make -C tools/sm8650_port/harmonyboot test

# 2. Core HarmonyBoot & dual-boot Python unit tests (57 tests; clean-checkout safe)
python3 -B -m unittest \
  tests.test_harmonyboot_core \
  tests.test_harmonyboot_usb_e2e \
  tests.test_harmonyboot_v42 \
  tests.test_harmonyboot_v43 \
  tests.test_hoa_reboot_os

# 3. Hygiene & whitespace guard
git diff --check
```

- **Full `python3 -B -m unittest discover -s tests`:** Passes (`698` tests, `5` skipped) only in a maintainer workspace with git-ignored `artifacts/`; exits `1` (`632` tests: `11` failures, `21` errors, `3` skipped) on a clean source clone. Never claim clean-checkout full discovery passes unless those artifact-dependent tests are refactored or skipped cleanly.

### Step 2: Mandatory Binary/ELF Audits When Modifying Any HMOS 7 `.so`

Before packing any modified HAL/HDI `.z.so` in out-of-tree lab builds:
1. **Zero Huawei Cross-DSO CFI:** verify zero `__cfi_slowpath` / `__cfi_check` symbols in your replacement `.z.so`.
2. **Exact vtable byte sizes:** compare `_ZTV` / `_ZTC` symbol sizes against the target HMOS 7 `*_stub_*.z.so` (automated inside `tools/sm8650_port/hmos7/build_*.sh`).
3. **Compile-time ABI assertions:** add `_Static_assert` / `static_assert` for every reversed struct size & field offset.
4. **Unload safety (`DF_1_NODELETE`):** verify `-Wl,-z,nodelete` on graphics/HAL libraries subject to `dlclose()`.
5. **Cmdline & Enforcing guards:** keep `len(prod_menu_cmdline) < 220`, zero `enforcing=`/`selinux=`, zero `hoa_debugd` in `prod`.

### Step 3: Subsystem-to-Build-Script Quick Matrix

| Subsystem | Build Entry (Out-of-Tree Inputs Required — See [BUILD-SM8650-HMOS7.md](BUILD-SM8650-HMOS7.md)) |
|---|---|
| Kernel `6.1.157` | `tools/sm8650_port/build_sm8650_157_gki_cfi_image.py`, `kernel/sm8650_hmos6_codesign_xpm_patcher.py` |
| HarmonyBoot / `hb_switch` | `make -C tools/sm8650_port/harmonyboot clean all arm64 test` |
| DisplayEngine / Perfgenius | `hmos7/build_displayengine11.sh`, `hmos7/build_perfgenius10.sh` |
| Camera / Iris3 OMX | `hmos7/build_camera10.sh`, `hmos7/build_omx_vidc.sh` |
| Sensors / Light | `hmos7/build_sensor31.sh`, `hmos7/build_light10.sh` |
| BT / A2DP / GNSS / RIL | `hmos7/build_bt10.sh`, `hmos7/build_a2dp_audio.sh`, `hmos7/build_gnss20.sh`, `hmos7/build_ril15.sh` |
| Battery / USB / NFC / IR | `hmos7/build_battery20.sh`, `hmos7/build_usb21.sh`, `hmos7/build_nfc11.sh`, `hmos7/build_consumerir10.sh` |
| Software PinAuth / UserAuth | `hmos7/build_pinauth30.sh`, `hmos7/build_userauth41.sh` |
| `v43` Dual-Boot Pack & Verify | `python3 -B tools/sm8650_port/harmonyboot/build_v43.py --build` / `--verify` |
