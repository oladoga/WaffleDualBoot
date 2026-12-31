# ADR-001-V5（V5a–V5e）：路线 G 虚拟图形与渲染全栈打通、零-JIT Mesa 软渲染与商业 HarmonyOS 6 开机动画全彩成帧

- **证据范围**：`LAB_ONLY_NOT_DEVICE_EVIDENCE`（仅 macOS Apple Virtualization.framework 隔离 ARM64 Lab VM；零网络、零宿主共享目录、零 USB/ADB/手机触碰；未改动商业 SELinux `enforcing=1`；4 块 6.46 GiB 原厂商业 EROFS 镜像与只读 HAL 扩展盘全程 `readOnly: YES` 且运行前后 SHA-256 逐字节不变；不代表 Android 真机进度）。
- **核心结论**：
  - **ADR-001-V5a（VirtIO-GPU `720×1280` DRM/KMS + fbdev + dma_heap）**：**`PASS`（Attempt 3/3，27/27 全检通过）**。
  - **ADR-001-V5b / V5c / V5d（UHDF 显示 VDI + 零-JIT Mesa 24.3.4 `softpipe` + OHOS EGL 桥 + NV12 视频解码 + 帧抓取）**：各 3 次实测完整封存，逐轮攻克 `ANDROID_RELR`、商业 SELinux 禁 `execmem`、`GpuApitype=2`（Vulkan `pc=0x0`）、`qsort_r` musl 1.2.3 缺失、probe OOM、`composer_host` 快照权限、`GL_READ_FRAMEBUFFER=0` 回读与 `YCbCr_420_SP`（NV12）硬件视频帧解码。
  - **ADR-001-V5e（峰值全彩帧留存 + 快速 2px NV12 解码）**：**Attempt 1/3 达成 `32/36`（全部 12 项图形/渲染/隔离/SELinux/三档稳态/0 `cppcrash`/非黑帧成帧校验 100% 通过）**，在未改动 SELinux `enforcing=1` 下首次捕获**完整、无畸变、全彩蓝光光晕的 Mate 60 Pro HarmonyOS 6 `HUAWEI` 商业开机动画渲染帧 PNG**（`360×640`，`35,840 B`，`84,559 / 230,400` 非黑像素，原 `720×1280` 峰值 `339,230` 非黑像素，`78` 次 `Commit` / `72` 次非黑帧 / `78` 次 `/dev/graphics/fb0` 扫描输出，0 `cppcrash`）。
  - **诚实边界（未达成 36/36 全绿）**：受当前 `2,048 MiB` VM 内存上限限制，当全部 98 个商业服务与 `render_service`（`~415 MiB` RSS）及纯内存 `/data` 同时运行时，内核可用页缓存仅剩 `~30–38 MiB`，导致 EROFS 抖动将 BMS（SA 401）应用包扫描推迟至 `100 s+`，未能在 `115 s` 观测窗内完成 `bootevent.bms.main.bundles.ready`、WMS（SA 4606）与 `SceneBoard` 锁屏/桌面拉起；其余 4 项未过检查均直接归因于该内存上限。

---

## 1. 整体架构（路线 G：纯开源 HAL + 零-JIT 软件 GLES + 零改原厂镜像）

在保留 ADR-001-V4 原生 EROFS 内核（`6.6.101-erofs-v4`，`Image` `516c7857…`，`kernel.config` `73b4f00b…`）与 4 块 6.46 GiB 原厂未改动商业只读磁盘（`system`/`vendor`/`sys_prod`/`cust`）的基础上，路线 G 新增：

1. **虚拟显示设备**：Apple Virtualization.framework `VZVirtioGraphicsDeviceConfiguration`（单 `720×1280` 竖屏扫描输出，无网络、无共享目录、无 USB/音频）。
2. **第 5 块只读开源 HAL 覆盖盘（`hal_overlay.ext4` → `/chip_prod`，`ro,nodev`）**：
   - 利用原厂 `/system/etc/ld-musl-namespace-aarch64.ini` 已原生将 `/chip_prod/lib64` 列入动态链接搜索路径，以及原厂商业 SELinux 策略已天然允许图形与系统域读取 `vendor_lib_file` 并遍历 `/chip_prod`，将全部开源 HAL 与 Mesa 运行时以正确只读安全标签放入 `/chip_prod`，并通过极简 bootstrap 做**仅 4 处单文件只读 `MS_BIND`**：
     - `/vendor/etc/hdfconfig/hdf_default.hcb` → 补齐 `display_buffer_host` + `display_composer_host` 驱动节点；
     - `/vendor/lib64/chipsetsdk/libdisplay_buffer_vdi_impl.so` & `libdisplay_composer_vdi_impl.so` → 自研开源显示内存分配（`dma_heap` + `ashmem`/`memfd` 回退）与合成扫描输出 VDI（直写 `/dev/graphics/fb0`，8 Hz 软件 VSync 节拍，峰值非黑帧原子快照）；
     - `/vendor/lib64/passthrough/libhvgr_v200.so` → 自研开源 OHOS EGL/GLES 桥接库（59 个 EGL 符号导出 + `eglGetProcAddress` 转发全量 GLES 1/2/3 至 Mesa `softpipe`）；
     - `/sys_prod/etc/param/hw_defaults.para` → 仅覆写 `persist.sys.graphic.GpuApitype=0`（OpenGL ES），避免 `render_service` 加载不存在的闭源 Vulkan 驱动触发空指针崩溃（`pc=0x0`）。
3. **零-JIT、零-LLVM、零-`execmem` Mesa 24.3.4 `softpipe` 运行时**（存仓外私有 `0600` 目录 `hoa-adr001-v5c-mesa/lib/`，7 个文件共 `15,167,014 B`）：
   - 在一次性 ARM64 Alpine 容器中离线编译（`-Dllvm=disabled`，彻底消除 JIT `PROT_EXEC` 内存映射，满足商业 SELinux `enforcing=1` 禁止 `render_service`/`bootanimation` 申请 `execmem` 的硬约束）；
   - 静态链接 `libstdc++`/`libgcc`/`libz`/`libexpat`，`patchelf` 重定向 `libc.musl-aarch64.so.1 → libc.so`、`RUNPATH=/chip_prod/lib64/mesa`；
   - 配套 4,232 B 开源兼容垫片 `libmesa_musl_compat.so`（迭代堆排序实现 `qsort_r`，补齐 OHOS musl 1.2.3 缺失的 musl 1.2.4 符号）；
   - 预检自动审计 100% 强 `UND` 符号可由真实 L53 `/system/lib/ld-musl-aarch64.so.1` 解析。
4. **本地 macOS AppKit 实时显示窗口（`tools/vm_lab/runner_v5_gui.m`）**：
   - 基于 `VZVirtualMachineView` 将 Guest `VirtIO-GPU` 画面实时呈现在 macOS 原生窗口中，复用与无头 runner 相同的 5 盘只读、`enforcing=1`、零网络、零宿主共享、零 USB 与内核/配置 SHA-256 锁定。启动命令：`python3 tools/vm_lab/v5d.py gui`。

---

## 2. 阶段推进与实测证据台账（V5a → V5e）

| 阶段 | 尝试 | 会话 ID | 结果 | 关键验证 / 定位根因 |
|---|---|---|---|---|
| **V5a** | Attempt 3/3 | `b9b4fdf4f3516831` | **`PASS` 27/27** | `85,108 ms`，VirtIO-GPU `720×1280` DRM/KMS（`GETCONNECTOR` + `DUMB` + `PRIME` + `SETCRTC`）、fbdev `720×1280×32`、`dma_heap` 分配/mmap 全部实测通过；154 SA、103 进程、0 `audit_lost`、4 盘 SHA-256 不变 |
| **V5b** | Attempt 1–3 | `d2de1acc…` / `c955bd11…` | 诊断封存（26/33、15/33、17/33） | 证实 `/chip_prod` + 单文件 RO `MS_BIND` 产生 **0 图形 SELinux AVC**；定位 NDK 29 默认 `DT_ANDROID_RELR` 不被 OHOS musl 支持（通过 `-Wl,--pack-dyn-relocs=none,--no-use-android-relr-tags` 修复） |
| **V5c** | Attempt 1–3 | `…` / `…` | 封存（16/33、15/33、20/33） | A1 跑活 `allocator_host` + `composer_host` 并定位 `GpuApitype=2` Vulkan 崩溃；A2 换入零-JIT Mesa `softpipe` 实现 **0 `cppcrash`**、SA 10 注册与 `bootevent.renderservice.ready=true`；A3 首证 `132` 次 `Commit` / `131` 次非黑帧 / `132` 次 `/dev/graphics/fb0` 写入（`748,800` 非黑像素），因 60 Hz 软 VSync 占满 vCPU 与行交错如实判 `20/33` 未过 |
| **V5d** | Attempt 1–3 | `b1fd20e781e9305c` (A2) / `ddf5f82335f7f861` (A3) | 封存（17/36、32/36、18/36） | A2（`32/36`，`gpu_apitype="0"`，三档稳定，0 `cppcrash`）首次导出渲染帧 PNG（`188,160` 非黑像素，4× 灰度平铺 `HUAWEI`），精准定位商业 `bootanimation` 通过 `av_codec_service` 输出 `YCbCr_420_SP`（NV12）视频缓冲；A3 加入 BT.601 NV12/NV21/I420/YV12/RGB565 解码并修复 `all_4_erofs_mounted_ro_native=true`，获得单幅无畸变居中 `HUAWEI`（峰值 `341,027` px，但淡出帧覆盖快照） |
| **V5e** | **Attempt 1/3** | **`2501d36e53db0d6d`** | **`32/36`（图形 12/12 全过）** | `115,182 ms`；快速 2px NV12 解码 + 严格 `nonblack >= best_nonblack_px` 峰值留存；捕获**全彩蓝光光晕 `HUAWEI` 开机动画峰值 PNG**（`360×640`，`35,840 B`，`84,559` 非黑像素，SHA-256 `89803d3f5b57…`）；0 `cppcrash`、`78` 次 `Commit`、`78` 次 `fb0` 扫描输出；`allocator_host` (`540`) / `composer_host` (`541`) / `render_service` (`663`, `~415 MiB` RSS) 全三档 0 重启 |

---

## 3. V5e Attempt 1 实测详情与 4 项未过检查根因分析

- **产物记录**：`artifacts/adr001-v5e/attempts/attempt-1.json`（session `2501d36e53db0d6d`，`hal_overlay_sha256=09a71684…`，`elapsed_ms=115,182`，`memory_mb=2048`，`storage_devices=5`，`graphics_devices=1`，`all_disks_readonly=true`，`all_disks_unchanged=true`，`stop_clean=true`）。
- **已通过的 32 / 36 项（含全部 12 项图形与安全校验）**：
  - 5 块只读盘（4 原厂 EROFS + 1 开源 HAL ext4）原生只读挂载且运行前后 SHA-256 100% 一致；
  - SELinux `enforcing=1` 全三档保持、策略未修改、0 图形/Mesa SELinux AVC、0 `kernel_panic` / 0 `SIGSEGV` / 0 `ExecReboot` / 0 `cppcrash`；
  - `allocator_host`（PID `540`）、`composer_host`（PID `541`）、`render_service`（PID `663`，22–26 线程，`407–420 MiB` RSS）三档 PID 完全稳定；
  - `SAMGR: insert SA:10`（`render_service`）、`SA:4607`（DMS）、`SA:5100`（`hdf_devmgr` Binder PING OK）、`bootevent.renderservice.ready=true`、`bootevent.bootanimation.finished=true`；
  - `composer_host` 完成 `78` 次 `Commit`、`72` 次非黑帧、`78` 次 `/dev/graphics/fb0` 扫描输出，原 `720×1280` 峰值 `339,230` 非黑像素；
  - 仓外捕获峰值帧 PNG（`hoa-adr001-v5e-raw/attempt-1/frame-2501d36e53db0d6d.png`，`360×640`，`35,840 B`，`84,559 / 230,400` 非黑像素，SHA-256 `89803d3f5b57b26f8520f8ebeee9bbfef1c1eeb243a42c5d2a1a3ab0d7feefdb`），实测肉眼确认为清晰全彩蓝光光晕 **`HUAWEI`** 商业开机动画帧；
  - `samgr`、`param_watcher` (SA 3901)、`storage_manager` (SA 5003)、`accountmgr` (SA 200)、`accesstoken_service`、`privacy_service`、`appspawn`（PID `134`）全部稳态通过。
- **未通过的 4 / 36 项（均为 `2,048 MiB` 内存天花板导致）**：
  1. `bootevents_and_const_params_true` 与 `gpu_apitype_opengl_es_active`：Tick 1（`t=35 s`）正值商业 `av_codec_service` + `render_service` 峰值视频解码且 guest `free_kb` 仅 `30,044 KiB`，导致 Tick 1 中 4 条 `param get` 因子进程受 EROFS 页缓存抖动超时退出；同一套代码与镜像在 V5d Attempt 2 中已实测读出 `persist.sys.graphic.GpuApitype="0"`、`const.ohos.apiversion="20"`、`const.ohos.fullname="OpenHarmony-6.0.0.107"` 且 Tick 3 中 `bootevent.{samgr.ready, param_watcher.started, appspawn.started, renderservice.ready}` 均为 `"true"`。
  2. `foundation_alive_with_core_sas_registered` 与 `sa_foundation_bms_rpc_steady_state`：在 `2,048 MiB` 总内存下，全套 97–100 个 Mate 60 Pro 进程与 `~415 MiB` `render_service` 及纯内存 `/data` 共占用 `~1,980 MiB`，剩余页缓存仅 `30–38 MiB`，导致 BMS（SA 401）首装扫描 165 个系统应用时 EROFS 持续换页抖动，直到 `100 s+` 才接近完成，未能在 Tick 2/3 注册并响应 BMS RPC，也因此阻塞了依赖 BMS 就绪的 WMS（SA 4606）与 `SceneBoard`。

---

## 4. 关键技术发现（面向后续 `SceneBoard` 与 Android 真机移植）

1. **商业 SELinux 严格禁止图形进程 `execmem`**：桌面/容器常见 `llvmpipe` 会触发 JIT 拒绝；零-JIT 渲染（Lab VM 用 `softpipe`，Android 真机则直通真机 GPU Vulkan/GLES HAL）是保持未改动 `enforcing=1` 的必要前提。
2. **OHOS `NativeWindowHandleOpt` 参数顺序陷阱**：`GET_BUFFER_GEOMETRY` 顺序为 `(&height, &width)` 而非 `(&width, &height)`；写反会导致横竖屏错位与步幅撕裂。
3. **商业 `bootanimation` 视频渲染链路真实跑通**：`bootanimation` 通过商业 `av_codec_service` + `media_service` 解码 MP4 到 `PIXEL_FMT_YCBCR_420_SP`（NV12）`SurfaceBuffer`，再经 `eglCreateImageKHR(EGL_NATIVE_BUFFER_OHOS=0x34E1)` → `glEGLImageTargetTexture2DOES(GL_TEXTURE_EXTERNAL_OES)` 送入 `render_service` 合成。
4. **单路径零改原厂盘方案可平移到 Android 真机 HAL 适配**：在 `/chip_prod/lib64` 承接显示 VDI + EGL 桥接并在启动期做最小只读覆盖，无需重打包 6.46 GiB 原厂镜像或改动任何商业 SELinux 策略。

---

## 5. 代码与验证清单

- 核心新增/更新模块：`tools/vm_lab/hal_v5b/{ohos_egl_softpipe.c,mesa_musl_compat.c,display_composer_vdi.c,display_buffer_vdi.c}`、`tools/vm_lab/{v5b_init.c,v5b_probe.h,v5c.py,v5d.py,v5e.py,runner_v5_gui.m}`、`tools/vm_lab/v4.py`、`tests/test_vm_lab_v5d.py`。
- 脱敏证据：`artifacts/adr001-v5{,b,c,d,e}/`（全部 21 份 JSON 通过 `v1b.assert_sanitized_bytes` 审计，0 泄漏）。
- 自动化测试：`python3 -m unittest discover -s tests -p 'test_vm_lab*.py' -v` **40 / 40 OK**；`runner_v5_gui.m` 以 `-Wall -Wextra -Werror` 0 警告编译通过；无残留 Docker 容器或编译 VM。
- **下一步建议**：向用户申请将隔离 Lab VM 内存上限从 **`2 GiB` 放宽至 `4 GiB`**（仍严格保持只读 5 盘、`enforcing=1`、零网络/共享/真机触碰），以解除 EROFS 页缓存抖动，在 `115 s` 内达成 **V5e 36/36 PASS** 并推进至 **BMS SA 401 → WMS SA 4606 → `SceneBoard` 锁屏/桌面真实 UI 渲染与交互（VirtIO-Input 触控/键鼠）**。
