# ADR-001-V7b：开源 HUKS HDI 1.1（`LAB_ONLY`）+ Audio Primary VDI + VirtIO-GPU/直触内核适配 + 商业 HarmonyOS 6 首次可交互界面 3× 冷启动复现报告

- **日期**：2026-12-17
- **状态**：**`PASS`**（独立密码学自测 **`15/15 PASS`**；3× 独立干净冷启动交互复现 Attempts 16 / 17 / 19 全部 **`65/65 PASS`**，历史首通 Attempt 12 亦 **`65/65 PASS`**；全仓单测 **`493/493 OK`**）
- **证据范围**：**`LAB_ONLY_NOT_DEVICE_EVIDENCE`**（macOS Apple `Virtualization.framework` 隔离 ARM64 Lab VM；零网络、零宿主目录共享、零 USB 直通 `usb_controllers=0`、零真机触碰、零商业镜像修改）
- **安全信任模型披露（重要）**：本阶段引入的 `libhuks_ca_hdi.z.so` 由官方 Apache-2.0 `openharmony/security_huks` + `OpenSSL 3.3.7` 离线构建，明确标记为 **`LAB_ONLY_SOFTWARE_HUKS_NON_TEE`**（纯软件密钥仓，**不等价于商业硬件 TEE**）。其中 `HuksHdiAttestKey` 严格返回 `HKS_ERROR_NOT_SUPPORTED`（**零伪造硬件证明、零关闭 CodeSign/XPM、零放宽 SELinux `enforcing=1`、零修改任何商业二进制或镜像**）。
- **已验证基线保留**：V6b（`40/40 PASS`）与 V7a（`50/50 PASS`）代码、内核（`~/harmony-firmware/hoa-adr001-v7-kernel/`）、构建脚本与证据目录全部原样保留未动。

---

## 1. 阶段目标与完整根因打通链

在 V7a 已证明同源内核真实 CodeSign + XPM + F2FS（`1,761` 次商业签名核验、192 包全装、`SceneBoard` 持续存活）后，V7b 逐层定位并彻底解决了从“开机动画驻留”到“商业 UI 实时渲染 + 虚拟键鼠交互 + 原生商业系统应用动态拉起”的 6 个硬阻塞：

| # | 阻塞现象（日志实证） | 根因定位 | V7b 分层解决方式 | 架构归属 |
|---|---|---|---|---|
| 1 | `huks_service`（SA 3510）`HksTeeModuleInit` 失败 → `bootevent.huksService.ready=false` → `bootanimation` 永久遮挡 | 商业 `libhuks_ca_hdi.z.so` 依赖麒麟 `/dev/tc_ns_client` 硬件 TEE | 官方 Apache-2.0 `openharmony/security_huks@fed59c36` 软件 HUKS HDI 1.1（`tools/vm_lab/build_v7b_huks.sh` + `hal_v7b/huks_v7b_bridge.c`，21/21 自测全过，`AttestKey` 严拒），RO `MS_BIND` | `LAB_ONLY` 通用 HDI 契约（真机换 QTEE） |
| 2 | `SceneBoard` 渲染后触发 `THREAD_BLOCK_6S` `appfreeze` 并在 ~124 s 触发 `DoRebootPanic` | `SceneBoard` `LockSound` 同步等 `audio_server` → `audio_host`（HDF 配置未启动）死锁 | 开源 `hal_v7b/audio_primary_vdi.c`（精确匹配 `IAudioManager`/`IAudioAdapter`/`IAudioRender` vtable）+ `hal_v7b/hdf_default_v7b.hcs` 启动 `audio_host` | 通用 HarmonyOS Audio VDI 契约（真机换 ADSP/TinyALSA） |
| 3 | `8,192 MiB` RAM + `4,608 MiB` 纯内存 F2FS `/data`（~3.6 GiB 已用）在 `SceneBoard` 渲染阶段触发 OOM | 纯内存 F2FS 占用 ~3.6 GiB + 110+ 商业进程/ArkUI 需 ~5.5 GiB | 放宽 Lab VM 内存至 `11,264 MiB`（`MAX_MEMORY_MB = 12288`），`oom_kills = 0`，稳态空闲 `378–736 MiB` | 纯内存 `/data` 预算参数（真机按实际 RAM 分区调优） |
| 4 | Mate 60 Pro 原厂 `1260×2720 dpi=520` + 药丸挖孔配置在 `720×1280` 屏上严重裁切 | `sys_prod:/etc/window/resources/display_manager_config.xml` 硬编码高 DPI | V7b overlay 从原厂 XML 动态替换 `<dpi>280</dpi>` 并清空挖孔，RO `MS_BIND` 覆盖（原 `sys_prod.img` 零改动） | macOS VM 专属几何适配 |
| 5 | `virtio_gpu` 报 198 次 `response 0x1205/0x1203` 且 macOS `_VZFramebufferView` 尺寸 `0×0` 黑屏 | `device_qemu@b017aee` 的 `virtio_gpu.patch` 将 `DRM_FORMAT_XRGB8888` 强改 `VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM (67)`，Apple VZ 拒绝格式 67 | `tools/vm_lab/build_v7b_kernel.sh` 构建 `6.6.101-erofs-v7b`，移除该 QEMU 补丁恢复上游 Linux `B8G8R8X8_UNORM (2)` → `virtio_gpu_errors = 0`，`VZVirtualMachineView` `360×640` 实时成帧 | macOS VM 专属驱动修正 |
| 6 | 商业 `multimodalinput` 鼠标指针卡死在屏幕中心 `(360, 640)` | 未修改的商业发布态 `MouseTransformProcessor` 忽略 `LIBINPUT_EVENT_POINTER_MOTION_ABSOLUTE`（仅仿真器宏启用） | `build_v7b_kernel.sh` 在 `drivers/hid/hid-input.c` 中仅对 Apple 虚拟 USB Digitizer (`0x05ac:0x8106`) 增加 Type-B 直触上报（`INPUT_PROP_DIRECT` + `ABS_MT_*`），完全对齐真机触摸屏事件模型 | macOS VM 专属虚拟触控适配（真机原生即 Type-B 触摸屏） |

---

## 2. 内核与独立密码学自测（零安全回归）

- **内核产物（仓外 `~/harmony-firmware/hoa-adr001-v7b-kernel/`）**：
  - `Image`：`6.6.101-erofs-v7b`（`46,078,464 B`，SHA-256 `4243382290d874ddcd70aa9a0a19c1143132d9ab0361ac75d84f224d8422ef2e`）
  - `kernel.config`：`273,299 B`（SHA-256 `ffb9866e0c24c1854129c591473ccfcdf2208fe9e45987dcaea06baf3681e930`，内嵌 `IKCONFIG` 逐字节一致）
  - `data_f2fs_4608m.sparse`：`94,320 B`（SHA-256 `7bb1f109af1e6b4a663cc63b03f7f417087e0dfea85a205873f95dde1e0b0b96`）
  - `drivers/android/binder.c` SHA-256 `e0d365c6…` 与 V4/V7a 保持逐字节一致。
- **独立正向 + 负向 CodeSign & fs-verity 密码学自测**（[`artifacts/adr001-v7b/selftest/result.json`](../../artifacts/adr001-v7b/selftest/result.json)）：
  - **状态**：**`PASS` `15/15`**（`428 ms`，0 商业盘，绑定内核 SHA-256 `42433822…`）。
  - 6 项负向用例全部真实拒绝（无签名 / 错密钥 / 篡改签名 / 篡改数据 / CodeSign 错签 / 错 Merkle 根，均非 `ENOTTY`），合法 `FS_IOC_ENABLE_VERITY` 与 `FS_IOC_ENABLE_CODE_SIGN` 全部验签通过。

---

## 3. 3× 独立干净冷启动交互复现台账

每次复现均为全新隔离 VM 实例（独立随机 `session`、全新内核 `arc4random_buf` 熵种、全新空 `4,608 MiB` 纯内存 F2FS `/data`、5 块只读盘前后 SHA-256 全验、SELinux `enforcing=1`、`buildvariant=user developer_mode=0`、无网络/无共享/无 USB 控制器）：

| 轮次 | Attempt / Session | 总通过项 | 耗时 (ms) | VZ 窗口 / VirtIO-GPU 错误 | 真实证书核验 / 192 包 | `appfreeze` / OOM / 关键崩溃 | 虚拟键鼠 Guest MMI 接收 | 虚拟触控实时拉起原生商业应用 | 实拍帧证据（仓外 `0600`） |
|---|---|---|---|---|---|---|---|---|---|
| 历史首通 | [Attempt 12](../../artifacts/adr001-v7b/attempts/attempt-12.json) / `937dbaf3d36b58ce` | **65/65 PASS** | 215,422 | `360×640` / **0** | `1,761` / `192` | `0` / `0` / `[]` | `key=4, touch=4, sb_flow=14` | `com.huawei.hmos.emergencycommunication` (`pid 9096`, `264 MiB`, `20 thr`) | 锁屏密码页 → 杂志锁屏 |
| **冷启动 #1** | [Attempt 16](../../artifacts/adr001-v7b/attempts/attempt-16.json) / `acb5d3fd3e917fc1` | **65/65 PASS** | 215,425 | `360×640` / **0** | `1,761` / `192` | `0` / `0` / `[]` | `key=6, touch=5, sb_flow=10` | `com.huawei.hmos.emergencycommunication` (`pid 8909`, `264.6 MiB`, `26 thr`) | 锁屏密码页 (`ca4483…`) → 商业 `仅限紧急呼叫` (`6b44b9…`, `37,498 px`) |
| **冷启动 #2** | [Attempt 17](../../artifacts/adr001-v7b/attempts/attempt-17.json) / `93a66e1a779b812f` | **65/65 PASS** | 215,454 | `360×640` / **0** | `1,761` / `192` | `0` / `0` / `[]` | `key=6, touch=33, sb_flow=66` | `com.huawei.hmos.emergencycommunication` (`pid 9159`, `265.3 MiB`, `25 thr`) | 锁屏密码页 (`返回`) → 键鼠输入 (`返回→删除`) → 商业 `仅限紧急呼叫` (`540ce1…`, `37,498 px`) |
| **冷启动 #3** | [Attempt 19](../../artifacts/adr001-v7b/attempts/attempt-19.json) / `2b899bbe7300d252` | **65/65 PASS** | 215,432 | `360×640` / **0** | `1,761` / `192` | `0` / `0` / `[]` | `key=6, touch=5, sb_flow=10` | `com.huawei.hmos.emergencycommunication` (`pid 9277`, `261.3 MiB`, `26 thr`) | 锁屏密码页 (`ca4483…`) → 商业 `仅限紧急呼叫` (`6b44b9…`, `37,498 px`) |

> **诚实历史记录**：开发调试过程中的 Attempts 1–11、13–15、18 的脱敏记录均完整保留在 `artifacts/adr001-v7b/attempts/` 中未删除或篡改（例如 Attempt 13 暴露了 `t=19s` `hilog -w stop` 竞态，Attempt 14 暴露了 `hoa_v6_latest.bgra` 500 ms 截帧节流，Attempt 15/18 暴露了串口单行 `DATAFS` 审计交错覆盖）。全部 3 轮通过冷启动均在 5 块只读盘 SHA-256 前后零变化、全部 8 项 `bootevent.*=true`、`bootanimation` 自然退出、`allocator_host`/`composer_host`/`render_service`/`audio_host` 全三档 0 重启下完成。非关键离线服务 `anti_fraud_service`（`uid 6668`，缺离线语音模型）的已知 `SIGABRT` 继续如实记录在 `non_critical_cppcrash_modules` 中。

### 透明现状说明：为何当前停在锁屏而非直接亮出 OOBE / 主屏桌面
通过对 Attempt 16 原始商业 `hilog` 的精确取证证实：
- 商业 OOBE（`com.huawei.hmos.hwstartupguide`）实际**已在后台完整拉起并进入 `WelcomeComp:boot completed!`**；
- 之所以前置被“重启后需要输入密码”锁屏窗口（`SCBScreenLock10`）遮挡，是因为当前 `hdf_default_v7b.hcs` 尚未挂载 `user_auth_host`（`user_auth_interface_service`）与 `pin_auth_host`，导致 `useriam` 的 `GetCredentialInfo()` 返回系统异常错误码 `12300001` 而非“空 `/data` 下 0 个已录入密码”，触发商业 `SceneBoard` 锁屏的 fail-closed 安全策略（`strongAuthState: 1`）。
- 下一步（**ADR-001-V7c**）将按完全相同的 Apache-2.0 开源分层原则补齐 `user_auth` + `pin_auth` HDI，使空 `/data` 下如实返回 0 凭据，自然放行锁屏进入商业 OOBE 与完整主屏桌面。

---

## 4. 长期架构分层（面向 OnePlus 12 / Qualcomm SM8650 Android 宿主纯内存启动）

所有 V7b 改动严格按四层解耦，不引入阻碍后续真机移植的技术债务：

| 分层 | V7b 对应组件 | 后续 OnePlus 12 (SM8650) 移植策略 |
|---|---|---|
| **1. 通用 HarmonyOS ABI 与内核能力适配** | `6.6.101-erofs-v7` 同源内核能力（CodeSign `FS_IOC_ENABLE_CODE_SIGN`、XPM、`fs-verity` 内建验签、F2FS quota/verity/security、HarmonyOS Binder 补丁、`access_tokenid`、`hmdfs`/`sharefs`）；`display_buffer_vdi`/`display_composer_vdi`/`audio_primary_vdi` 开源 VDI 导出契约与 musl 链接规范 | **直接复用**（内核补丁移植至 SM8650 Android 内核或真机 KVM/pKVM guest 内核；VDI 头文件与 ABI 胶水层 100% 复用） |
| **2. macOS VM 专属适配** | `runner_v7b.m`、`runner_v7b_interactive.m`（Apple `Virtualization.framework`）；`build_v7b_kernel.sh` 中移除 QEMU `virtio_gpu.patch` 及 `hid-input.c` 对 `0x05ac:0x8106` 的 Type-B 直触 quirk；`display_manager_config.xml` `dpi=280` 适配；`hw_defaults.para` `GpuApitype=0` + 零-JIT Mesa `softpipe` | **仅限 macOS Lab VM，真机全部剥离**（真机物理触摸屏天然即为 Linux Type-B 直触设备，且使用硬件 GPU 与原生 DPI） |
| **3. 后续 Android 容器 / 虚拟化宿主可复用组件** | 4 块未改动商业 EROFS 只读直挂 + 第 5 块只读 `/chip_prod` overlay + 最小 RO `MS_BIND` 注入模型；稀疏模板纯内存 `loop0` F2FS `/data`（零 UFS 写入、保留商业 `1000:1000 0771` 与动态读取原厂 `security.selinux`）；`v7b_init.c` 无硬编码标签 bootstrap 框架；`LAB_ONLY` 软件 HUKS HDI 测试桩 | **核心复用**（真机纯内存零写 UFS 启动的根挂载、overlay 分层与无硬编码 SELinux 标签迁移机制直接复用） |
| **4. Qualcomm SM8650（OnePlus 12）硬件专属适配** | 本阶段不涉及，预留清晰接口边界 | 后续在 SM8650 上逐项替换 VDI/HDI 后端：Adreno 750 Vulkan/GLES + KGSL/Gralloc（替换 Mesa `softpipe` 与 `display_buffer_vdi`）、SM8650 DRM/SDE 合成器（替换 `fbdev` `display_composer_vdi`）、Qualcomm ADSP/TinyALSA（替换 `audio_primary_vdi` 静音后端）、Qualcomm QTEE/TrustZone CA 桥（替换 `LAB_ONLY` 软件 HUKS）、原生触摸屏/传感器/基带/电池 HAL |

---

## 5. 本地交互式窗口运行方式

可在 macOS 桌面直接拉起实时交互窗口（严格沿用 5 盘只读、`enforcing=1`、零网络/无共享/无 USB 直通边界）：

```bash
python3 tools/vm_lab/v7b.py gui
```

自动化 65 项全量交互验收（含截帧与 `hilog` 审计）：

```bash
python3 tools/vm_lab/v7b.py run-interactive
```
