# 07. Adreno 750 Hardware Vulkan 1.3 ICD & SM8650 Iris 3.3 VPU Hardware Video Decoder (`v35`)

> **Why this matters on Snapdragon 8 Gen 3 (`SM8650`)**: Prior to `v35`, Commercial HarmonyOS 6 on OnePlus 12 ran GPU rendering purely through OpenGL ES (while `/vendor/lib64/passthrough/vulkan.hvgr_v200.so` pointed to Kirin's non-functional `hvgr` stub) and decoded H.264/HEVC video purely on CPU software decoders (`av_codec_service` had no `codec_host` or OpenMAX IL hardware backend). In `v35` (`boot_hoa_hmos6_v35r3.img`), **without rebuilding the kernel (zero KMI drift, reusing `Image_hmos6_v34`)**, both major hardware accelerators are brought online end-to-end through Commercial HarmonyOS 6's official loaders and system services.

---

## 1. Adreno 750 Hardware Vulkan 1.3 ICD (`vulkan.adreno_ohos.so`)

### Architecture & Commercial Discovery Path
- Commercial HarmonyOS 6's Vulkan loader (`/system/lib64/libvulkan.so`) discovers its vendor ICD from `/vendor/etc/vulkan/icd.d/vulkan_driver_v200.json`, which points to `/vendor/lib64/passthrough/vulkan.hvgr_v200.so`, and loads the implicit swapchain layer `/system/lib64/libvulkan_swapchain.so` (`VK_LAYER_OHOS_surface`).
- In `v35`, [`tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c`](../tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c) compiles cleanly (`-Wall -Wextra -Werror`, `SONAME=vulkan.hvgr_v200.so`, `NEEDED=libc.so`, exact 4 Khronos ICD exports) into `/hoa_hal/vulkan.adreno_ohos.so` and is bind-mounted read-only onto `/vendor/lib64/passthrough/vulkan.hvgr_v200.so` by `init-waffle-hmos6.sh`.

### Key Engineering Details
1. **Halium Android `hwvulkan_device_t` Loading + ARM64 musl TLS Warm-Up**:
   - Sets `HYBRIS_*` defaults inside a `__attribute__((constructor))` so even sandboxed `appspawn` processes inherit the right `/android/vendor/lib64/hw` paths.
   - Calls `hoa_warm_musl_tls_slot()` before entering Android Bionic code (preventing ARM64 OHOS musl `TPIDR_EL0+0x28` vs Bionic `-fstack-protector` stack-canary `SIGABRT`).
   - Loads `/android/vendor/lib64/hw/vulkan.adreno.so` via `libhybris-common.z.so` (`android_dlopen`), resolves `"HMI"` (`hw_module_t`), and opens `"vk0"` (`hwvulkan_device_t`).
   - Dispatches all 400+ Vulkan 1.0–1.3 graphics, compute, and ray-tracing entrypoints directly to Adreno 750 (`vendor=0x5143`, `device=0x43051401`, `Vulkan 1.3.128`) with zero steady-state call overhead.
2. **Exact Commercial `VK_OHOS_native_buffer` <-> `VK_ANDROID_native_buffer` & `VK_OHOS_external_memory` Bridging**:
   - Synthesizes `VK_OHOS_native_buffer` and `VK_OHOS_external_memory` in `vkEnumerateDeviceExtensionProperties` (and translates them back to `VK_ANDROID_native_buffer` / `VK_ANDROID_external_memory_android_hardware_buffer` in `vkCreateDevice`, while stripping `VK_OHOS_surface`/`VK_KHR_surface`/`VK_KHR_swapchain` handled by Commercial `libvulkan_swapchain.so`).
   - Bridges exact verified Commercial `sType` values (`1000453001..1000453003` and `1000452000..1000452005`):
     - `vkGetSwapchainGrallocUsageOHOS` -> `vkGetSwapchainGrallocUsage2ANDROID` / `vkGetSwapchainGrallocUsageANDROID`
     - `vkCreateImage` (`VkNativeBufferOHOS` -> QTI Gralloc 4 `native_handle_t` imported via `libgralloc.z.so` -> `VkNativeBufferANDROID`; lifetime tracked until `vkDestroyImage`)
     - `vkAcquireImageOHOS` -> `vkAcquireImageANDROID`
     - `vkQueueSignalReleaseImageOHOS` -> `vkQueueSignalReleaseImageANDROID`
     - `vkGetNativeBufferPropertiesOHOS` & `vkAllocateMemory` (`VkImportNativeBufferInfoOHOS`) -> `AHardwareBuffer_createFromHandle` (`libnativewindow.so`).
3. **Critical `HBM_USE_*` Bitmask Pitfall (Fixed in `v35r1`)**:
   - In OHOS `DisplayComposerType.idl`, `HBM_USE_MEM_DMA = (1ULL << 3)`, `HBM_USE_HW_RENDER = (1ULL << 8)`, `HBM_USE_HW_TEXTURE = (1ULL << 9)`, `HBM_USE_HW_COMPOSER = (1ULL << 10)`.
   - Never confuse old/guessed bit numbers (`0x10 = 1<<4` is `HBM_USE_MEM_SHARE`, `0x80 = 1<<7` is `HBM_USE_ASSIGN_SIZE`), because `HybrisBufferVdiImpl::ValidateAllocInfo()` explicitly rejects `kUnsupportedUsageMask = MEM_MMZ(2) | MEM_SHARE(4) | ASSIGN_SIZE(7) | PROTECTED(11)` with `HDF_FAILURE (-1)`.
   - With exact `DisplayComposerType.idl` bits, `vkGetSwapchainGrallocUsageOHOS` returns `usage=0x308` (`MEM_DMA | HW_RENDER | HW_TEXTURE`), 100% accepted by `allocator_host`.

---

## 2. SM8650 Iris 3.3 VPU Hardware Video Decoder (`/dev/video32` -> OpenMAX IL 1.1.2 -> Commercial `av_codec_service`)

### Architecture (Zero `libhybris` Overhead!)
- Rather than wrapping Android's multi-hop Binder Codec2 (`vendor.qti.media.c2@1.0-service`), [`tools/sm8650_port/hmos6_waffle/hmos6_omx_vidc.c`](../tools/sm8650_port/hmos6_waffle/hmos6_omx_vidc.c) is a pure native ARM64 OHOS musl OpenMAX IL 1.1.2 shared library (`SONAME=libOMX_Core.z.so`, `NEEDED=libc.so`, exact 6 `OMX_*` exports) that speaks Linux V4L2 M2M directly to Qualcomm's Iris 3.3 VPU kernel driver **`/dev/video32` (`msm_vidc_v4l2`, firmware `vpu33_4v.mbn` / `video-firmware.3.4`)**.
- Full Commercial pipeline on OnePlus 12:
  `OH_VideoDecoder` (NDK / AVPlayer / Browser) -> `av_codec_service` (`HDecoder`) -> `allocator_host` (QTI Gralloc 4 DMA-BUF `SurfaceBuffer`) + `codec_host` (`uid 3031`, Commercial `libcodec_driver.z.so` + `libcodec_component_manager_service_4.0.z.so`) -> RO bind-mounted `/vendor/lib64/libOMX_Core.z.so` -> Linux V4L2 M2M `/dev/video32` -> SM8650 Iris 3.3 VPU hardware.
- UHDF registration in [`tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs`](../tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs) (`hdf_default_v35.hcb`):
  - Adds `codec :: host` (`codec_host`, `-i 11 -n codec_host`, `uid: codec_host`, `gid: [codec_host, uhdf_driver, graphics, dev_dma_heap]`, `libcodec_driver.z.so`, `codec_component_manager_service`, `deviceMatchAttr = "media_codec_capabilities"`).
  - Declares `codec_config { use_openmax = true; VideoHwDecoders { HDF_video_hw_dec_avc_qcom, HDF_video_hw_dec_hevc_qcom } }` (up to `4096x2176`, `100 Mbps`, `120 fps` @ 1080p / `60 fps` @ 4K, `PIXEL_FMT_YCBCR_420_SP (24)`).
- `init-waffle-hmos6.sh` sets `/dev/video32` & `/dev/video33` to `0666` (with `msm_video.ko` load fallback) and RO bind-mounts `/hoa_hal/libOMX_Core.z.so -> /root/vendor/lib64/libOMX_Core.z.so`.

### Four Real SM8650 & Commercial HarmonyOS 6 Traps Solved During `v35 -> v35r3`
1. **Trap #1 — SM8650 `msm_vidc` Rejects `V4L2_MEMORY_MMAP` (`v35` first error `VDEC_EXIT=7`)**:
   - In Qualcomm's SM8650 `msm_vidc_vb2.c`, `msm_vb2_alloc()` is a dummy stub returning `(void*)0xdeadbeef`; calling `VIDIOC_REQBUFS(V4L2_MEMORY_MMAP)` / `mmap` fails.
   - **Fix (`v35r1`)**: Allocate DMA-BUF FDs from `/dev/dma_heap/qcom,system` (fallback `/dev/dma_heap/system`, both `0666`) via `DMA_HEAP_IOCTL_ALLOC` and use `V4L2_MEMORY_DMABUF` on both `V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE` and `V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE`, bracketed by `DMA_BUF_IOCTL_SYNC` on CPU reads/writes.
2. **Trap #2 — `Executing -> Idle` Teardown Live-Lock (`v35r1`)**:
   - During `OMX_CommandStateSet(OMX_StateIdle)` from `Executing`, `flush_port_locked()` popped `pending_out` and invoked `FillBufferDone` while `c->state` was still `OMX_StateExecuting`; callers that re-queue buffers inside `FillBufferDone` pushed them right back into `pending_out`, looping forever.
   - **Fix (`v35r2`)**: Transition `c->state = OMX_StateIdle` *before* calling `flush_port_locked()`, snapshot `n_in`/`n_out` queue counts before draining, and return `OMX_ErrorIncorrectStateOperation` from `EmptyThisBuffer`/`FillThisBuffer` outside `Executing`/`Pause`.
3. **Trap #3 — Standard OMX IL 1.1.2 Deferred Transitions & Stride/Scanline Padding**:
   - Commercial `HCodec` sends `OMX_StateIdle` before `UseBuffer`, and `OMX_StateLoaded`/`PortDisable` before `FreeBuffer`. Deferring `OMX_EventCmdComplete` until ports populate/unpopulate keeps `HCodec`'s state machine cleanly synchronized.
   - `msm_vidc` linear NV12 capture buffers align Y stride to `128` and scanlines to `32` (`src_uv = src + src_stride * src_scl`). `copy_nv12_to_omx_output()` strips this padding and writes exact OHOS `BufferHandle` (`DynamicBuffer` / `Handle`) or `Ashmem` NV12 layouts with `DMA_BUF_IOCTL_SYNC`.
4. **Trap #4 — `allocator_host` Rejecting `AllocSurfaceBuffer` (`-1`) in Commercial `HDecoder::DynamicModeSubmitBufferToSlot` (`v35r2 -> v35r3`)**:
   - `HDecoder` queries `OMX_IndexParamGetBufferHandleUsage` and passes the returned OHOS `HBM_USE_*` bitmask straight to `allocator_host` (`HybrisBufferVdiImpl::AllocMem`).
   - Returning `0x1 | 0x2 | 0x10 | 0x40 | 0x80` accidentally set `HBM_USE_MEM_SHARE (1<<4)` and `HBM_USE_ASSIGN_SIZE (1<<7)`, both banned by `kUnsupportedUsageMask` -> `HDF_FAILURE (-1)`.
   - **Fix (`v35r3`)**: Return exact `DisplayComposerType.idl` bits `HBM_USE_CPU_READ | HBM_USE_CPU_WRITE | HBM_USE_MEM_DMA | HBM_USE_HW_TEXTURE | HBM_USE_HW_COMPOSER | HBM_USE_VIDEO_DECODER` (`0x860B`). Commercial `OH_VideoDecoder` immediately passed end-to-end with `err=0`!

---

## 3. Live Verification on Physical OnePlus 12 (`boot_hoa_hmos6_v35r3.img`, Cold RAM-Only Boot)

- **Boot image & zero KMI drift**: `boot_hoa_hmos6_v35r3.img` (`39,886,848 B`, `0600`, SHA-256 `c0d8268c118561504614717925ca3674f8dce3a351e59ae8bed9ce5c9c876395`, embedded zstd `1,287,080 / 2,325,320 B`, `124` cpio entries, reusing `Image_hmos6_v34` byte-for-byte outside the initramfs slot -> `0` KMI drift).
- **Cold RAM-only `fastboot boot`**: `1.275 s` transfer+boot -> `bootevent.boot.completed=true` at **`+63.5 s`**; zero partitions flashed.
- **Cold-boot RO bind-mounts & UHDF services verified automatically**:
  - `/vendor/lib64/passthrough/vulkan.hvgr_v200.so` (`21,704 B`, SHA-256 `50311eb977b096bc532f67d2f112f65f84bb470b41388b0cc016caadff128789`)
  - `/vendor/lib64/libOMX_Core.z.so` (`23,384 B`, SHA-256 `8147f197e0937c0496a9c906c379efa18a7ba53aa9efaa73747995ea5494036a`)
  - `/chip_prod/etc/hdfconfig/hdf_default.hcb` (`5,894 B`, SHA-256 `35d7213efb0232372435a25d2b7b67d2e3aad840d7e3dc6b5a5caf6c3896d047`)
  - `/dev/video32` & `/dev/video33` (`0666`), `/dev/dma_heap/qcom,system` (`0666`); `codec_host` (`uid 3031`), `av_codec_service` (`uid 1013`), `allocator_host`, `composer_host`, `audio_host`, and `render_service` all online.
- **Probe 1 — Adreno 750 Hardware Vulkan 1.3 via Commercial `/system/lib64/libvulkan.so` (`VK_EXIT=0`)**:
  - `VK_INST_EXTS count=13 VK_KHR_surface=1 VK_OHOS_surface=1`
  - `VK_GPU name="Adreno (TM) 750" vendor=0x5143 device=0x43051401 type=1 api=1.3.128 drv=0x802fa029`
  - `VK_DEV_EXTS count=130 VK_OHOS_native_buffer=1 VK_OHOS_external_memory=1 VK_KHR_swapchain=1`
  - `VK_GRALLOC_USAGE_OHOS rc=0 usage=0x308`
  - Real Adreno 750 GPU command submission (`vkCmdFillBuffer` 4096 B `0xCAFEBABE` + `vkQueueSubmit` + `vkWaitForFences`): **`matched=1024/1024 first=0xcafebabe last=0xcafebabe -> VK_VERIFY_PASS`**.
- **Probe 2 — Direct OpenMAX IL 1.1.2 `/dev/video32` Hardware H.264 Decode (`VDEC_EXIT=0`)**:
  - 4 components enumerated (`OMX.qcom.video.decoder.{avc,hevc,vp9,av1}`), hardware firmware `video-firmware.3.4-aca23f18a259c2cd0a8767741676efa9b090abbe` (`vpu33_4v.mbn`) booted cleanly in `dmesg`.
  - `OMX_DECODE_RESULT in_done=1 out_frames=5 eos=1 out_bytes=115200 nonzero=115200 sum=14537466 -> VDEC_VERIFY_PASS`.
- **Probe 3 — Commercial HarmonyOS 6 `OH_VideoDecoder` End-to-End Pipeline (`AVC_EXIT=0`)**:
  - Commercial `OH_AVCodec_GetCapabilityByCategory("video/avc", false, HARDWARE)` -> `OMX.qcom.video.decoder.avc (is_hw=1)`; `"video/hevc"` -> `OMX.qcom.video.decoder.hevc (is_hw=1)`.
  - `REG_CB=0`, `CONFIGURE=0`, `PREPARE=0`, `START=0`, `OHOS_AVC_DECODE frames=5 eos=1 err=0 out_sz=115200 out_nz=115200 -> AVCODEC_END_TO_END_PASS`.
- **Carried-Forward Health**:
  - `/proc/hoa_qos_stats`: `qos_apply=6,873`, `qos_policy=12`, `rtg_ops=2,409`, `rtg_frame_boost=508`, `uclamp_applied=12,559`, `active_qos_slots=822`.
  - `KGSL_ERR=0`, `IsCallingPidValid=0`, `SA1909=0`, `UPDATABLE_CRASHING / cppcrash = 0`; battery `100% / 32.7 °C / -58 mA`.
- **Honest Boundaries**:
  - `v35r3` live verification proves full Commercial Vulkan 1.3 GPU command execution and full Commercial `OH_VideoDecoder` -> `av_codec_service` -> `allocator_host` -> `codec_host` -> `/dev/video32` hardware H.264 decode (plus HEVC capability discovery) on physical OnePlus 12; hands-on 4K/60 browser/media app playback & Vulkan game rendering remain pending user field testing.
  - Hardware video encoding (`/dev/video33`) and DRM-protected (`HBM_USE_PROTECTED`) secure decode paths were not wired in `v35r3`. The `v38` hardware encoder was subsequently built (§4) and verified on the physical device (§5).

---

## 4. Step P3-12 (`v38`) Hardware Video Encoder — Offline Build Stage

> **Evidence boundary for this subsection**: `BUILD_ONLY_NOT_DEVICE_EVIDENCE`. ARM64 compilation, HCB round-trip and boot-image dry-run passed before the separately authorized physical-device verification in §5.

- [`hmos6_omx_vidc.c`](../tools/sm8650_port/hmos6_waffle/hmos6_omx_vidc.c) now preserves the four decoder components and registers `OMX.qcom.video.encoder.{avc,hevc}` with roles `video_encoder.{avc,hevc}`. The same OMX IL state machine drives `/dev/video33` with raw NV12 on `OUTPUT_MPLANE` and compressed AVC/HEVC on `CAPTURE_MPLANE`.
- Encoder input accepts OHOS `DynamicBuffer` / `BufferHandle` or Ashmem, converts the source stride/scanline layout to the driver's NV12 layout under `DMA_BUF_IOCTL_SYNC`, and queues the complete driver-returned `sizeimage`. Internal pools remain `V4L2_MEMORY_DMABUF` from `/dev/dma_heap/qcom,system`.
- Implemented CBR/VBR bitrate, output framerate, GOP, AVC Baseline/Main/High and HEVC Main profile controls, SPS/PPS joined with the first frame, dynamic bitrate/framerate, forced IDR and `V4L2_ENC_CMD_STOP` EOS. HEVC uses OpenHarmony's actual `CodecVideoParamHevc`; dynamic framerate follows `HEncoder` input-port semantics.
- Encoder Gralloc usage adds exact `HBM_USE_VIDEO_ENCODER (1ULL << 14)` and avoids all allocator-rejected usage bits. [`hdf_default_hmos6_waffle.hcs`](../tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs) adds `VideoHwEncoders` entries with `type = 1`, NV12 (`24`) and CBR/VBR modes.
- OHOS Clang 15.0.4 `aarch64-linux-ohos` build passed with `-Wall -Wextra -Werror`: `libOMX_Core.z.so.v38` is `30,144 B`, SHA-256 `e16c4832bd4862a52f6c605f6b3e4b6cc2986f5f329da63f485ef4951badb224`, `ELF64/AArch64/DYN`, `SONAME=libOMX_Core.z.so`, `NEEDED=[libc.so]`, exactly six OMX exports. `hdf_default_v38.hcb` is `8,240 B`, SHA-256 `3ff0a472287bf1ff766d28a16bf9c3944fb08457c8d4d416d74091544156beec`; decompilation confirmed both encoder entries.
- Exclusive offline candidate `boot_hoa_hmos6_v38.img` (`39,886,848 B`, `0600`, SHA-256 `bbdc9d687e7c3a773cc7ddcd62a002da0e0f2cc7b6d97b0a9a253e019c789052`) replaces exactly the OMX library and HCB in `v37r1`; embedded zstd is `1,309,007 / 2,325,320 B`, `126` cpio entries including the trailer, and all bytes outside the slot/length word plus the boot header/cmdline are unchanged. `inspect-bootimg` and `safe-boot --dry-run` both returned `0`; no `fastboot` command was executed.
- Reproducible artifacts and first-error resolutions are recorded in [`artifacts/adr002-p3-12-venc/build_report.json`](../artifacts/adr002-p3-12-venc/build_report.json). No hardware frame count or application-level encoding success is claimed.
