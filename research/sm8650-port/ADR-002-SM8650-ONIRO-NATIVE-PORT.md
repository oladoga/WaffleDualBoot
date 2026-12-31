# ADR-002: OnePlus 12 (SM8650 / `waffle` / `pineapple`) Native HarmonyOS Port Architecture & KMI-Safe Kernel Prototype

- **Status**: Architecture Locked + Offline SM8650 GKI 6.1 KMI-Safe Prototype Verified (`LAB_ONLY_NOT_DEVICE_EVIDENCE`; ZERO physical phone flashing / ZERO ADB writes)
- **Date**: 2026-12-18
- **Target Hardware**: OnePlus 12 (`waffle` / `CPH2581` / `OP595DL1`), Qualcomm Snapdragon 8 Gen 3 (`SM8650` / `pineapple`), Adreno 750 GPU, 6.82" 1440x3168 LTPO 1–120 Hz OLED + Pixelworks Iris 7, Android 16 (`Linux 6.1.157-android14-11-o`, 4 KiB pages, 15.57 GiB RAM, 16 GiB `super`)
- **Primary Architecture**: Keep OnePlus 12 factory Android Linux 6.1 GKI kernel + Qualcomm BSP + Vendor Modules + Device Tree + Firmware; run **HarmonyOS `/system/bin/init` as sole PID 1 primary userspace** (NO Android Framework / ART / Zygote / SystemServer / Android Launcher); isolate minimal Android Vendor HAL services in a lightweight Halium/Oniro `androidd` namespace; bridge Adreno 750 GPU, QTI HWC3, Gralloc, audio, touch, and factory DVFS/thermal via HarmonyOS HDI/VDI + `libhybris` zero-copy DMA-BUF.
- **Evidence Boundary**: All compilation, struct-layout, and `CONFIG_MODVERSIONS` CRC checks in this ADR are **offline, read-only, zero-device-touch `LAB_ONLY_NOT_DEVICE_EVIDENCE`**. Physical OnePlus 12 hardware bring-up has **NOT** started yet and requires separate explicit authorization and RAM-only `fastboot boot` bring-up gating.

---

## 1. Inspected Primary Sources & Exact Pinned Commits

All findings below are audited directly against official upstream source trees (no second-hand blog speculation):

| Repository | Branch | Exact Commit SHA | Role Audited |
|---|---|---|---|
| `https://github.com/eclipse-oniro4openharmony/device_board_oniro` | `OpenHarmony-7.0-Release` | `fb2a6e33c8d495e6697a6b6ed3d596507c37c823` | `hybris_generic/` PID 1 chainload (`init-chainload.sh`), `androidd.c`, `kernel/gki-6.1/`, `ansuz`/`bluejay` KMI guards, `sepolicy/`, `system_patch/` |
| `https://github.com/eclipse-oniro4openharmony/device_soc_oniro` | `OpenHarmony-7.0-Release` | `304d3a12417b65baf1911ece9f65980395085b11` | `hybris_generic/hardware/{display,gpu,audio,camera,hybris_codec,sensor,vibrator,light,wlan,bluetooth,gnss,ril}` VDI/HDI bridges |
| `https://github.com/eclipse-oniro4openharmony/vendor_oniro` | `OpenHarmony-7.0-Release` | `19532428ea0ddbdf11798ae5dcf56fc411739aa5` | `hybris_generic/` UHDF `device_info.hcs`, `etc/init/init.{ansuz,bluejay}.cfg`, `etc/param/hybris_native.para` |
| `https://github.com/eclipse-oniro4openharmony/libhybris` | `OpenHarmony-7.0-Release` | `d352e5f0e85d682aae2fe0f843b71d79728d1571` | `hybris/egl/platforms/ohos/`, `hybris/{gralloc,hwc2,vulkan}/`, `hybris/common/{hooks.c,q/linker.cpp}` |
| `https://github.com/eclipse-oniro4openharmony/eclipse-oniro4openharmony.github.io` | `main` | `01ede3a5f337c4360ae7253c2d296c7a73911220` | `docs/device-development/developer-boards/volla-phones.md` |
| `https://github.com/OnePlusOSS/android_kernel_oneplus_sm8650` | `oneplus/sm8650_b_16.0.0_oneplus12` | `b2696d4a2bda11cb74de35f839ef0cf6ccc1b9cb` | Android 16 OnePlus 12 GKI kernel (`Linux 6.1.141`), `gki_defconfig`, `vendor/pineapple_GKI.config`, `android/abi_gki_aarch64_{qcom,oplus}`, `drivers/android/binder*`, `drivers/dma-buf/` |
| `https://github.com/OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_sm8650` | `oneplus/sm8650_b_16.0.0_oneplus12` | `c951f93ec63fbee49d468ee2f9d93ac0e807da67` | Out-of-tree QCOM/OPLUS kernel modules (`graphics-kernel`/KGSL, `display-drivers`/MSM, `audio-kernel`, `camera-kernel`, `qcacld-3.0`, `securemsm-kernel`, `synx-kernel`, `oplus/kernel/tp/hbp`) |
| `https://github.com/LineageOS/android_device_oneplus_waffle` | `lineage-24.0` | `0b070287e5cc20cef177face20fd1906ff7dae2a` | `BoardConfig.mk`, `device.mk`, `proprietary-files.txt`, display configs (`1440x3168`, Iris 7) |
| `https://github.com/LineageOS/android_device_oneplus_sm8650-common` | `lineage-24.0` | `7713646699497cc09fd32225443f2b5b95d0feba` | `BoardConfigCommon.mk`, `vintf/manifest_pineapple.xml`, `fstab.qcom`, `init.kernel.post_boot-pineapple_default_2_3_2_1.sh`, `init.{qcom,target,oplus}.rc` |
| `https://github.com/LineageOS/android_hardware_qcom_display` | `lineage-24.0-caf-sm8650` | `f6f7c323daa307675ff086048d2e5dcb4198c237` | AIDL `composer3` v3, AIDL `IAllocator` v1, HIDL `IMapper@4.0` (`android.hardware.graphics.mapper@4.0-impl-qti-display.so`) |

---

## 2. Why Eclipse Oniro (`hybris_generic`) Is the Right Reference Architecture

**VERIFIED FACT:** Eclipse Oniro (`device_board_oniro@fb2a6e33`) already boots **OpenHarmony 7.0 natively as PID 1** on three commercial phones using the exact **`android14-6.1` GKI** generation used by OnePlus 12:
- **Volla Phone Plinius (`ansuz`, MT6878)**: Halium 14, `android14-6.1` GKI (`6.1.145`), `init_boot` v4 chainload, AIDL `composer3`, 487 untouched stock vendor `.ko` modules.
- **Google Pixel 6a (`bluejay`, gs101)**: Halium 16 on stock Android 17 vendor, `android14-6.1` GKI (`6.1.145`), keeping stock `vendor`, `vendor_dlkm`, `vendor_boot`, `dtbo`, `vbmeta` untouched (318 stock modules loaded with 0 CRC mismatches).

### 2.1 Boot Chain & Sole PID 1 Architecture (`init-chainload.sh` + `androidd.c`)

```text
OnePlus 12 ABL Bootloader
  ├─ Loads OHOS-patched SM8650 GKI 6.1 kernel (boot)
  ├─ Loads stock vendor_boot (DTB + first-stage QCOM/OPLUS .ko modules)
  └─ Loads chainload ramdisk (init_boot v4) -> /init = init-chainload.sh (PID 1)
       1. Modprobe first-stage vendor modules from vendor_boot
       2. Parse 16 GiB `super` dynamic partitions via dmsetup
       3. Mount HarmonyOS partitions RO: /root, /root/vendor, /root/sys_prod, /root/chip_prod
       4. Mount minimal Halium Android HAL partitions RO:
            halium_system -> /root/android (init, servicemanager, hwservicemanager, libui/hwc2_compat_layer)
            stock vendor  -> /root/android/vendor
            stock odm     -> /root/android/odm
            vendor_dlkm   -> /root/android/vendor_dlkm
            system_dlkm   -> /root/android/system_dlkm
            halium_apex   -> /root/apex (flattened runtime + i18n)
            modem/dsp/bt  -> /root/android/vendor/{firmware_mnt,dsp,bt_firmware} (RO)
       5. Selective bind ONLY /android/vendor/lib64/{hw,egl} -> /root/vendor/lib64/{hw,egl}
          (NEVER full /vendor/lib64, preventing Bionic libs from shadowing OHOS musl libs)
       6. exec env OHOS_NATIVE_BOOT=1 chroot /root /system/bin/init --second-stage
          ==> HarmonyOS /system/bin/init IS PID 1 (sole primary userspace)
                │
                ├─ Mounts /dev/binderfs (OHOS IPC uses /dev/binderfs/binder; Android HALs use
                │  android-binder / hwbinder / vndbinder) + /dev/__properties__
                ├─ Starts `androidd` (<40 KB static C daemon, NO LXC, NO ART/Zygote/SystemServer!)
                │    ├─ Copy-not-factory NV loop images (/data/vendor/halium-nv/{persist,oplusreserve2,qmcs,spunvm}.img)
                │    ├─ clone(CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS) — SHARES IPC & NET namespaces!
                │    ├─ Runs ONLY Android Vendor HALs: servicemanager, hwservicemanager, vndservicemanager,
                │    │  vendor.qti.hardware.display.{composer,allocator}-service, iris7, touchDaemon,
                │    │  thermal-engine-v2, pm-service, msm_irqbalance, init.kernel.post_boot-pineapple.sh,
                │    │  audio@7.1, sensors-multihal, media.c2, cnss-daemon, qseecomd
                │    └─ Watchdog probes `service check android.hardware.graphics.composer3.IComposer/default`
                │       -> sets `android.composer.ready=1` -> unblocks OHOS composer_host / allocator_host / render_service
                └─ Full native HarmonyOS userspace (render_service, sceneboard, appspawn, multimodalinput, apps)
```

### 2.2 Native Zero-Copy GPU & Display Pipeline (Adreno 750 + QTI HWC3 + Gralloc)

| Pipeline Stage | HarmonyOS Component | Bridge Layer (`libhybris` + Oniro VDI) | OnePlus 12 SM8650 Target | Zero-Copy Mechanism |
|---|---|---|---|---|
| **Buffer Allocation** | `allocator_host` -> `libdisplay_buffer_vdi_impl.z.so` | `HybrisBufferVdiImpl` -> `libui_compat_layer.so` | AIDL `android.hardware.graphics.allocator.IAllocator/default` v1 (`vendor.qti.hardware.display.allocator-service`) -> `/dev/dma_heap/qcom,{system,ubwcp}` | Real QCOM DMA-BUF fd + `native_handle_t` metadata packed directly into OHOS `BufferHandle` (`kPtrSlots=4` trailing bookkeeping); OHOS Binder `dup()`s DMA-BUF fd across processes |
| **Buffer Import / Lock** | `allocator_host`, `render_service`, `composer_host`, apps | `hybris_gralloc_import_buffer()` (with `mmap` + `DMA_BUF_IOCTL_SYNC` sandbox fallback) | Passthrough HIDL 4.0 `/vendor/lib64/hw/android.hardware.graphics.mapper@4.0-impl-qti-display.so` (`libgralloccore`, `libgralloc.qti`) | **Action Required:** add QTI mapper `.so` to all 3 `PreloadGrallocMapper()` tables in Oniro display/EGL code |
| **GPU Rendering (Stage 1: GLES 3.2)** | `render_service` & ArkUI apps -> `opengl_wrapper` | `libhybris` `libEGL_impl` / `libGLESv2_impl` + `eglplatform_ohos` (`OhosNativeWindow`) | `/android/vendor/lib64/egl/libEGL_adreno.so`, `libGLESv2_adreno.so`, `eglSubDriverAndroid.so`, `libgsl.so`, `libllvm-glnext.so`, `/dev/kgsl-3d0`, `/dev/synx` | `OhosNativeWindow` wraps `OHNativeWindowBuffer` into `ANativeWindowBuffer` with imported DMA-BUF handle + GPU sync fence fd; `EGL_NATIVE_BUFFER_OHOS` -> `EGL_NATIVE_BUFFER_ANDROID` zero-copy texture import |
| **GPU Rendering (Stage 2: Vulkan 1.3)** | `render_service` Vulkan Skia/DDGR backend | **NEW:** `libhybris/hybris/vulkan/platforms/ohos` (`VK_OHOS_surface` -> `VK_KHR_android_surface`) | `/android/vendor/lib64/hw/vulkan.adreno.so` | Not yet implemented in upstream Oniro (`libhybris/hybris/vulkan/platforms/` has only `null` and `wayland`); GLES 3.2 brings up native GPU first, Vulkan WSI is Phase 2 |
| **Display Scanout & VSync** | `composer_host` -> `libdisplay_composer_vdi_impl.z.so` | `HybrisComposerVdiImpl` -> `libhwc2_compat_layer.so` | AIDL HWC3 `android.hardware.graphics.composer3.IComposer/default` v3 (`vendor.qti.hardware.display.composer-service`) + Pixelworks Iris 7 + `msm_drm.ko` | DMA-BUF client target + acquire/release fence -> HWC3 hardware scanout + hardware `OnVsync` + `setActiveConfigWithConstraints()` 60/120 Hz switching. Stage 1 uses Oniro's sticky `CLIENT` GPU composition; Stage 2 enables QTI SDE/DPU multi-layer `DEVICE` overlay |
| **Android 16 VNDK-less Linker Fix** | `libhybris-common.z.so` | `hybris/common/q/linker.cpp` + `/android/halium-overlay/hybris-system-first-deps` | Android 16 (API 36) VNDK-less stock vendor | **Mandatory on OnePlus 12:** prevents `libbinder_ndk.so` from accidentally loading `/vendor/lib64/libbinder.so` (`/dev/vndbinder` instead of `/dev/binder`), which would break all AIDL HAL discovery |

---

## 3. Critical Discovery & Verified Fix: The SM8650 Binder KMI Trap

### 3.1 Primary-Source Root Cause (Verified on `OnePlusOSS/android_kernel_oneplus_sm8650@b2696d4a`, Linux 6.1.141)

1. Eclipse Oniro's `ohos-adaptation.patch` avoids mutating `struct task_struct` (using an external RCU hash table `access_token_store.c`), **but** inserts HarmonyOS fields directly into `drivers/android/binder_internal.h`:
   - `struct binder_thread`: adds `struct access_token tokens; __u64 sender_pid_nr;` (+40 bytes)
   - `struct binder_transaction`: adds `u64 sender_tokenid; u64 first_tokenid;` (+16 bytes)
2. On Volla Plinius (MTK) and Pixel 6a (Tensor), Oniro accepted the resulting CRC shifts on `__traceiter_binder_transaction_received` and `binder_alloc_copy_from_buffer` because neither vendor's `.ko` modules imported them.
3. **HOWEVER, on OnePlus 12 (`SM8650`), stock Qualcomm & OPLUS vendor `.ko` modules DO import them:**
   - `android/abi_gki_aarch64_qcom` (4,242 symbols) explicitly lists **`__traceiter_binder_transaction_received`** + 3 binder priority/wakeup tracepoints + **16 `dma_buf_*`** symbols.
   - `android/abi_gki_aarch64_oplus` (415 symbols) explicitly lists **30 `android_vh_binder_*` tracepoints** (used by `oplus_bsp_sched_assist.ko`, `oplus_bsp_qos_sched.ko`, etc.) whose signatures reference `struct binder_transaction *` and `struct binder_thread *`.
   - **Double Hazard (Hard CRC Break + Silent OPLUS Memory Corruption):** Applying Oniro's patch verbatim shifts the `CONFIG_MODVERSIONS` CRC of `__traceiter_binder_transaction_received` (`0x2411b8a7` -> `0x3ac2b4f3`) and `binder_alloc_copy_from_buffer` (`0x8d71ba8d` -> `0xc6296e24`), causing QCOM modules importing them to fail load. Worse, because `drivers/android/vendor_hooks.c` only forward-declares `struct binder_thread;` and `struct binder_transaction;`, the 30 `android_vh_binder_*` CRCs do **not** change — meaning stock OPLUS `.ko` modules would pass `modversions` and **silently read/write 40 bytes / 16 bytes off** (`offsetof(binder_thread, task)` shifts `424 -> 464`, `offsetof(binder_transaction, android_vendor_data1)` shifts `168 -> 184`)! Our external side-table eliminates **both** failure modes completely.

### 3.2 Implemented & Offline ARM64-Compiled KMI-Safe Prototype (`tools/sm8650_port/`)

We refactored all binder token/sender metadata out of `struct binder_transaction` and `struct binder_thread` into an **external sharded-spinlock + RCU side-table** ([`binder_token_store.c`](../../tools/sm8650_port/kernel/binder_token_store.c), [`binder_token_store.h`](../../tools/sm8650_port/kernel/binder_token_store.h), [`sm8650_ohos_kmi_safe.py`](../../tools/sm8650_port/kernel/sm8650_ohos_kmi_safe.py)), keeping `drivers/android/binder_internal.h`, `include/linux/sched.h`, `include/linux/dma-buf.h`, `include/linux/mm_types.h`, and `include/linux/fs.h` **100% byte-identical**.

We compiled `stock`, `oniro-verbatim`, and `kmi-safe` directly against `OnePlusOSS/android_kernel_oneplus_sm8650@b2696d4a` (`Linux 6.1.141`, `gki_defconfig` + `vendor/pineapple_GKI.config` + [`waffle_ohos_gki.fragment`](../../tools/sm8650_port/configs/waffle_ohos_gki.fragment)) inside an isolated offline (`--network=none`, 0 commercial mounts) ARM64 Clang 14 / LLD 14 container (`ARCH=arm64 LLVM=1 KBUILD_SYMTYPES=1`) via [`verify_sm8650_kmi.py`](../../tools/sm8650_port/verify_sm8650_kmi.py) -> [`kmi_verification.json`](../../artifacts/adr002-sm8650/kmi_verification.json):

| Verification Metric (Linux 6.1.141 `b2696d4a`, ARM64 Clang 14) | Stock Baseline | Oniro Verbatim | Our `kmi-safe` Prototype | Verdict |
|---|---:|---:|---:|---|
| Protected headers changed (`binder_internal.h`, `sched.h`, `dma-buf.h`, `mm_types.h`, `fs.h`) | 0 | 1 (`binder_internal.h`) | **0** | **PASS** |
| `sizeof(struct binder_thread)` | 448 B | 488 B (**+40 B**) | **448 B (+0 B)** | **PASS** |
| `offsetof(binder_thread, task)` / `offsetof(binder_thread, prio_lock)` | 424 / 432 B | 464 / 472 B (**+40 B**) | **424 / 432 B (+0 B)** | **PASS** |
| `sizeof(struct binder_transaction)` | 176 B | 192 B (**+16 B**) | **176 B (+0 B)** | **PASS** |
| `offsetof(binder_transaction, android_vendor_data1)` | 168 B | 184 B (**+16 B**) | **168 B (+0 B)** | **PASS** |
| `sizeof(task_struct)` / `sizeof(dma_buf)` / `sizeof(mm_struct)` / `sizeof(inode)` | 4800 / 304 / 960 / 704 B | 4800 / 304 / 960 / 704 B | **4800 / 304 / 960 / 704 B (+0 B)** | **PASS** |
| CRC `__traceiter_binder_transaction_received` (`abi_gki_aarch64_qcom`) | `0x2411b8a7` | **`0x3ac2b4f3` (DRIFT)** | **`0x2411b8a7` (EXACT MATCH)** | **PASS** |
| CRC `binder_alloc_copy_from_buffer` | `0x8d71ba8d` | **`0xc6296e24` (DRIFT)** | **`0x8d71ba8d` (EXACT MATCH)** | **PASS** |
| QCOM/OPLUS binder traceiter KMI drift count (`31/31` exported) | 0 | **1 drifted** | **0 drifted** | **PASS** |
| All compiled binder exports KMI drift count (`106/106` exported) | 0 | **2 drifted** | **0 drifted** | **PASS** |
| QCOM `dma_buf_*` KMI drift count (`16/16` listed, `25/25` compiled) | 0 | 0 | **0 drifted** | **PASS** |
| New `__ksymtab_*` exports introduced | 0 | 0 | **0** | **PASS** |

---

## 4. Complete OnePlus 12 (`waffle`) Kernel & Hardware Subsystem Gap Matrix

Full structured device manifest is recorded in [`waffle_hal_manifest.json`](../../tools/sm8650_port/configs/waffle_hal_manifest.json).

### 4.1 Kernel Gap Summary (Stock OP12 `6.1.141` vs Path A Oniro 7.0 vs Path B Commercial HMOS 6)

| Subsystem | Stock OP12 `6.1.141` | Path A (Oniro / OpenHarmony 7.0) | Path B (Commercial HMOS 6 `ALN-AL00`) | Status & KMI Risk |
|---|---|---|---|---|
| 4K pages, Binderfs, Ashmem, EROFS, F2FS+quota+verity, OverlayFS, SELinux, PM wakelocks, QCOM DMA-BUF heaps | **Already `y`/`m`** | Required | Required | Ready (`waffle_ohos_gki.fragment` adds `PID_NS`, `USER_NS`, `DEVTMPFS`, `TMPFS_XATTR`, `TMPFS_POSIX_ACL`, `EROFS_FS_ZIP_LZMA`, `CRYPTO_ECDSA`; explicitly keeps `CONFIG_CGROUP_PIDS=n` because `cgroup_subsys.h` would mutate `CGROUP_SUBSYS_COUNT` in `css_set`/`task_struct`, and keeps `CONFIG_DMABUF_PROCESS_INFO=n`!) |
| `CONFIG_ACCESS_TOKENID` + `CONFIG_BINDER_SENDER_INFO` | Missing | Required | Required | **SOLVED (`0` KMI CRC drift)** via `access_token_store.c` + our `binder_token_store.c` |
| `CONFIG_HMDFS_FS`, `SHARE_FS`, `EPFS`, `SECURITY_DEC`, `HILOG`/`DFX`, `DRIVERS_HDF_USB_F_GENERIC` | Missing | Required | Required | Proven 0-KMI-drift in Oniro `kernel/gki-6.1/` (`hmdfs`, `ohos-fs-staged`, `ohos-dfx-staged`, `ohos-usb-f-generic`) |
| `CONFIG_SECURITY_CODE_SIGN` (`FS_IOC_ENABLE_CODE_SIGN` in `fs/f2fs/file.c` + V12 `fs/verity/open.c` cold-reload fix) | Missing | Optional | **Hard Required** | Medium-High KMI risk — must audit `inode`/`fsverity_info` against `ANDROID_KABI_RESERVE` or side-table |
| `CONFIG_SECURITY_XPM` + `CONFIG_DSMM_DEVELOPER_ENABLE` | Missing | Optional | **Hard Required** | High KMI risk — OHOS XPM touches `mm_struct`/`vm_area_struct`/page flags; must use `mm_struct` `ANDROID_KABI_RESERVE(1..4)` or side-table |
| `CONFIG_DRIVERS_HDF` (KHDF) | Missing | **Not needed** (100% UHDF on Plinius & Pixel 6a) | Likely not needed (lab VM uses UHDF for all 8 hosts) | Low risk if omitted |

### 4.2 SM8650-Specific Hardware & Factory Power/Thermal Retention

1. **Touch (`odm/bin/touchDaemon` HBP)**: Unlike Pixel/MTK pure-kernel evdev, OnePlus 12 uses Synaptics HBP (`oplus/kernel/tp/hbp/hbp` + `odm/bin/touchDaemon`). Running `touchDaemon` inside `androidd` activates `/dev/input/event*` natively for OHOS `multimodalinput` with zero KHDF.
2. **Factory DVFS / Thermal / WALT 2+3+2+1 / Battery Safety**: Running OnePlus 12's stock `init.kernel.post_boot-pineapple_default_2_3_2_1.sh` (WALT `core_ctl`), `vendor/bin/thermal-engine-v2`, `vendor/bin/pm-service`, `vendor/bin/msm_irqbalance`, and `android.hardware.{thermal,power}-service-qti` inside `androidd` preserves **100% factory CPU/GPU DVFS, BCL/thermal throttling, and OPLUS charging safety**, while OHOS `power_host` consumes standard `/sys/power/*` & `/sys/class/power_supply/*`.
3. **RO Firmware & Copy-Not-Factory NV Partitions**: `modem` -> `/vendor/firmware_mnt`, `dsp` -> `/vendor/dsp`, and `bluetooth` -> `/vendor/bt_firmware` must be mounted RO so `pm-service` / `cnss-daemon` / Adreno / ADSP load firmware; `persist`, `oplusreserve2`, `qmcs`, and `spunvm` must follow Oniro's copy-once loop-image policy so factory partitions remain byte-identical.
4. **USB Gadget UDC**: `a600000.dwc3` (required for OHOS `hdcd` USB FunctionFS bring-up).
5. **TEE / QTEE Honest Boundary**: OnePlus 12 QTEE (`qseecomd`, `keymint-service-qti`, NXP StrongBox) can back **local** HUKS/UserIAM keys, but as verified in `ADR-001-V9`, `QFPROM`-locked QTEE cannot run Huawei `.sec` TAs or issue `CN=Huawei CBG Root CA` production attestation for Huawei AppGallery cloud download.

---

## 5. Ranked Concrete Blockers to OnePlus 12 Native Boot

| Priority | Blocker | Scope | Root Cause (Verified) | Concrete Engineering Action |
|---|---|---|---|---|
| **P0-1** | **Ground-Truth Stock `.ko` KMI Manifest (`CPH2581_16.0.10.601`) & Full-Kernel Link** | Path A & B | Prototype verified `binder.o` + `binder_alloc.o` + `vendor_hooks.o` + `dma-buf.o` against `6.1.141` (`b2696d4a`). Device runs `6.1.157-android14-11-o`; must still compile full `Image` with all 5 Oniro GKI 6.1 patches + verify every `__versions` CRC from official OnePlus 12 `vendor_boot`/`vendor_dlkm`/`system_dlkm` `.ko` files. | Extract `__versions` table offline from official OnePlus 12 Android 16 OTA payload (`vendor_boot`/`vendor_dlkm`/`system_dlkm`), build full SM8650 `Image` with all 5 Oniro patches + `binder_token_store.c`, gate on `0` missing symbols & `0` CRC mismatches. |
| **P0-2** | **Halium 16 Minimal Android System Image (`halium_system` + `halium_apex`)** | Path A & B | No prebuilt UBports Halium 16 tarball exists for OnePlus 12 yet; `androidd` needs Halium `servicemanager`, `hwservicemanager`, `libui_compat_layer.so` (AIDL `IAllocator` v1 + HIDL `IMapper@4.0`), and `libhwc2_compat_layer.so` (AIDL `composer3` **v3**). | Build Halium 16 generic GSI (`halium-16.0` matching Pixel 6a `bluejay`), enable `hybris-system-first-deps`, and verify `composer3` v3 + `IAllocator` v1 compatibility offline (`llvm-readelf` `DT_NEEDED` audit against OP12 stock `vendor`/`odm`). |
| **P0-3** | **Adreno 750 (`libEGL_adreno.so`) + QTI `IMapper@4.0` Bring-up in `libhybris`** | Path A & B | Oniro defaults to monolithic `libGLES_mali.so` and MTK/Pixel mappers. SM8650 uses split `libEGL_adreno.so`/`libGLESv2_adreno.so`/`eglSubDriverAndroid.so`/`libgsl.so`/`libllvm-glnext.so` + `/dev/kgsl-3d0` + `/dev/synx` + `android.hardware.graphics.mapper@4.0-impl-qti-display.so`. | Add QTI mapper `.so` to all 3 `PreloadGrallocMapper()` tables; configure Adreno `LIBEGL`/`LIBGLESV2` + `androidd` SM8650 device mounts (`/dev/kgsl-3d0`, `/dev/synx`, `/odm`, `/vendor/firmware_mnt`, `/vendor/dsp`); verify `WANT_ADRENO_QUIRKS` & UBWC via `test_egl` / `test_hwcomposer` before `render_service`. |
| **P1-1** | **SELinux Single-Policy Coexistence & Commercial `L53` Clash** | Path B (Critical) / Path A (Boot enforcing) | Oniro currently boots permissive (`selinux_adapter_enforce=false`) using `halium_compat.te` + `--handle-unknown=allow`. Unmodified commercial HMOS 6 (`L53`) SELinux policy lacks Android type aliases and denies `render_service` access to `/dev/kgsl-3d0` & `/android/*`. | Bring up **Path A (Oniro OpenHarmony 7.0)** first with OP12 `halium_compat.te` generated from stock `plat/vendor/odm_sepolicy.cil`; for Path B, layer minimal additive CIL rules rather than disabling SELinux. |
| **P1-2** | **KMI-Safe `CodeSign` + `XPM` Port to GKI 6.1** | Path B only | Commercial HMOS 6 requires `CONFIG_SECURITY_CODE_SIGN` (+ V12 `fs/verity/open.c` fix) and `CONFIG_SECURITY_XPM`. | Relocate `xpm`/`code_sign` struct fields into `ANDROID_KABI_RESERVE` slots or side-tables, gate on `0` KMI CRC drift + 19/19 cold-reload cryptographic selftest in QEMU. |
| **P1-3** | **SM8650 `touchDaemon` (HBP) + `iris7` + `pm-service` Bring-up Inside `androidd`** | Path A & B | Touch, display calibration, audio DSP, and Wi-Fi require `touchDaemon`, `iris7`, `pm-service`, `cnss-daemon`, and RO `modem`/`dsp`/`bt_firmware` inside `androidd`. | Add OnePlus 12 `waffle` board profile in `androidd.c` + `init.waffle.cfg` launching exactly this minimal HAL subset (zero Zygote/SystemServer). |
| **P2-1** | **HWC3 Multi-Layer `DEVICE` Offload & `libhybris` OHOS Vulkan WSI** | Path A & B | Stage 1 uses GLES 3.2 + sticky `CLIENT` composition (still native GPU accelerated + DMA-BUF zero-copy + 120 Hz VSync). | Phase 2: validate QTI SDE/DPU `DEVICE` overlay alpha parity and implement `libhybris/hybris/vulkan/platforms/ohos` targeting `vulkan.adreno.so`. |

---

## 6. Phased Native Bring-Up Roadmap (Zero Physical Flash Until Gated)

1. **Phase 1 — Offline Full-Kernel & HAL Link Verification (Next, 100% Offline)**:
   - Port remaining 4 Oniro GKI 6.1 patches (`hmdfs`, `ohos-fs-staged`, `ohos-dfx-staged`, `ohos-usb-f-generic`) onto `OnePlusOSS/android_kernel_oneplus_sm8650@b2696d4a` alongside our KMI-safe `binder_token_store.c`; compile full `Image` + verify `0` KMI CRC drift against official OnePlus 12 `CPH2581_16.0.10.601` `.ko` `__versions`.
   - Prepare minimal `device_board_oniro` / `device_soc_oniro` / `libhybris` `waffle` board patch (`PreloadGrallocMapper` QTI mapper, Adreno 750 `LIBEGL`/`LIBGLESV2`, `androidd` SM8650 mounts & `touchDaemon`/`thermal-engine-v2`/`pm-service` service list, `hybris-system-first-deps`) and cross-compile offline.
2. **Phase 2 — Path A Hardware Bring-Up (Oniro / OpenHarmony 7.0 on OnePlus 12, Reversible RAM-Only)**:
   - Requires explicit user authorization and `fastboot boot` (RAM-only boot, zero permanent partition overwrite, `BRINGUP_TIMER=600` watchdog, stock `vendor`/`odm`/`vendor_dlkm`/`vendor_boot`/`dtbo`/`vbmeta` untouched, copy-not-factory NV images).
   - Acceptance: USB `hdcd` shell (`a600000.dwc3`) -> `androidd` QTI `composer3`/`allocator`/`touchDaemon`/`thermal-engine-v2` live -> standalone `test_egl` & `test_hwcomposer` rendering on Adreno 750 -> full OpenHarmony `render_service` + Launcher at 120 Hz with native touch & factory DVFS/thermal.
3. **Phase 3 — Path B Commercial HarmonyOS 6 Overlay & Vulkan WSI**:
   - Port KMI-safe `CodeSign` (+ V12 `fs/verity/open.c` cold-reload fix) + `XPM` to GKI 6.1 (verified with 19/19 selftest + `0` KMI drift).
   - Build `libhvgr_v200.so` -> `libhybris` Adreno 750 bridge + additive SELinux `halium_compat` policy, then add `libhybris` OHOS Vulkan WSI (`VK_OHOS_surface`) and HWC3 `DEVICE` multi-plane offload.
