# ADR-001-V7b 决策提案：解除 `huks_service` 唯一残留启动阻塞的 HUKS / TEE 路线取舍

- **状态**：`PROPOSED`（待用户审阅批准后方可执行；本提案不改变 V6b 基线，不修改任何商业镜像或商业二进制）
- **证据范围**：`LAB_ONLY_NOT_DEVICE_EVIDENCE`
- **前置实证**：基于 ADR-001-V7a 商业 HarmonyOS 6（Mate 60 Pro `6.0.0.108 SP6`，`L53`）Attempt 4 与 Attempt 5（`50 / 50 PASS`，`artifacts/adr001-v7a/attempts/attempt-5.json`，session `b46e8e4392917299`）真实启动日志、20 MB+ 解压 `hilog` 及原厂未修改 ELF 静态只读反汇编。

---

## 1. 实证结论：HUKS/TEE 是商业 `SceneBoard` / OOBE 成帧显示的唯一残留阻塞项

在 V7a（真实 `CONFIG_SECURITY_CODE_SIGN=y` + `CONFIG_SECURITY_XPM=y` + 原生 F2FS `/data` + `enforcing=1` + 4 块 6.46 GiB 商业 EROFS 只读未修改，Attempt 5 `50 / 50 PASS`）完成 `1,761` 次商业签名核验、全部 `192` 个应用/共享 HSP 安装后，实测日志已证明核心 UI 进程**已经真正启动并创建了窗口**，但仍被开机动画层遮挡：

1. **核心 UI 与 OOBE 已在后台稳态运行**：
   - `bootevent.bms.main.bundles.ready`、`bootevent.account.ready`、`bootevent.wms.ready`、`bootevent.wms.fullscreen.ready`、`bootevent.launcher.ready`、`bootevent.lockscreen.ready` **全部变为 `true`**。
   - `com.ohos.sceneboard`（34–41 线程，~537 MiB RSS）与商业开机向导 `com.huawei.hmos.hwstartupguide`（28–29 线程，~232 MiB RSS）跨 Tick 2 / Tick 3 持续存活，已向 WMS 与 `multimodalinput` 注册完整 `720×1280` 窗口，`SceneBoard` 已将 `hwstartupguide`（`persistentId: 11`）从 `alpha 0 → 1` 缩放至前台（`SCBSCS: clearTransitionCount 1, 1`）。
2. **屏幕仍停留在静态 `"HarmonyOS / Powered by OpenHarmony"` 动画帧的完整 3 步因果链（100% 二进制与日志实证）**：
   - **步骤 1（`init` 全部 18 个 `bootfail` 计时器统计）**：控制日志证实 `17 / 18` 个 `bootevent` 计时器已全部停止（完成），**全系统唯一尚未就绪的 `bootevent` 是 `service=huks_service → bootevent.huksService.ready`**（Attempt 5 三档实测显式记录 `Tick1=false / Tick2=false / Tick3=false`）。因此 `init` 从未置位 `bootevent.boot.completed = true`（Tick 3 查询返回 `errNum: 106`）。
   - **步骤 2（原厂 `/system/bin/bootanimation` 偏移 `0x18904..0x18a38` 只读反汇编）**：动画播完并置位 `bootevent.bootanimation.finished = true` 后，进入状态 `1` 轮询 `GetBoolParameter("bootevent.boot.completed", false)`；在返回 `true` 之前不会调用 `StopBootAnimation()`，也永不卸载带有 `SetBootAnimation(true)` 标记的显示节点。
   - **步骤 3（原厂 `/system/lib64/librender_service_base.z.so` 渲染门禁）**：只要 `bootanimation` 显示节点存在，`RSRenderNode::GenerateSortedChildren` 会显式跳过所有非开机动画子节点（`skip move not bootAnimation displaynodechild into children_`），因此 `SceneBoard` 与 `hwstartupguide` 无法合成输出到屏幕。
3. **HUKS 缺失导致的次级运行期失败（20.6 MB 商业 `hilog` 实证）**：
   - `huks_service` 启动后经 `libteec_vendor.so` 重试连接华为麒麟私有 iTrustee TEE（`/dev/tc_ns_client` 与 `/vendor/bin/49fbc428-af44-11ec-b909-0242ac120002.sec`）约 50 次全部失败 → `TeecOpen` / `HksTeeModuleInit` / `HksServiceInitialize` 失败 → `SA 3510` 未发布、`bootevent.huksService.ready` 维持 `false`。
   - 下游多个系统服务反复失败：`huawei_id_svc` 重试 `HksGenerateKey` 达 `237+` 次返回 `-2`，`oaid_service`、`deviceauth_service`、`softbus_server`、`accountmgr`、`adsservice`、`hianalytics` 均报告 HUKS 密钥操作失败。

---

## 2. 原厂 `L53` HUKS 架构边界（标准 OpenHarmony HDF Passthrough HDI 1.1）

对 `system.img` 与 `vendor.img` 的只读 ELF 符号审计确认，商业 HarmonyOS 6 的 HUKS 服务严格遵循 OpenHarmony 6.0 标准 HDF Passthrough HDI 1.1 分层：

```text
/system/lib64/libhuks_service.z.so          (未修改商业 SA 3510 服务；管理用户密钥存储与访问控制)
        │  IHuksGetInstance("hdi_service") via /system/lib64/libhuks_proxy_1.1.z.so
        ▼
/vendor/lib64/passthrough/libhuks_hdi_service_1.1.z.so   (16 KiB，标准 HDI v1.1 25 槽虚表包装)
        │  调用 23 个标准 C 符号 HuksHdi*@1.0
        ▼
/vendor/lib64/passthrough/libhuks_ca_hdi.z.so            (60 KiB，华为麒麟 iTrustee CA 客户端)
        │  dlopen("libteec_vendor.so") → /dev/tc_ns_client → 麒麟私有签名 TA (.sec)
        ▼
[macOS VM 与 OnePlus 12 SM8650 均不存在华为麒麟 iTrustee 硬件 TEE]
```

**关键发现**：
- `libhuks_service.z.so`（系统侧核心 SA）和 `libhuks_hdi_service_1.1.z.so`（HDI 1.1 协议壳）**均无需修改**；
- 唯一耦合麒麟硬件 TEE 的边界是 vendor 侧 **`/vendor/lib64/passthrough/libhuks_ca_hdi.z.so`**（仅导出标准的 23 个 `HuksHdi*@1.0` 接口，且实测启动期 `libhuks_ext_hdi_service_1.1.z.so` 调用次数为 `0`）；
- 官方开源 `openharmony/security_huks@OpenHarmony-6.0-Release`（commit `fed59c3696ce5205aeaf2e5e94a60695d82cec8b`，Apache-2.0）与 `openharmony/drivers_peripheral@OpenHarmony-6.0-Release`（commit `8cd47d4bb09a4d160e8b713b2fbccf8d41e2025f`，Apache-2.0）原生提供了这 23 个 `HuksHdi*` 接口的官方开源引擎核心（`huks_engine_core_standard`，OpenSSL 密码后端）。社区项目 `harmony-contrib/ohos-qemu@81b4e759` 同样采用该官方软件 HUKS 引擎路线。

---

## 3. V7b 两条候选技术路线对比

| 维度 | 方案 A（推荐）：官方开源软件 HUKS HDI 1.1 后端（`LAB_ONLY`） | 方案 B：`QEMU ARM64 (virt,secure=on) + TF-A + OP-TEE` 虚拟 TEE |
|---|---|---|
| **信任模型与安全边界** | **软件密钥库（`LAB_ONLY`，非硬件 TEE）**：使用 OpenHarmony 官方开源 `security_huks` 核心引擎 + 真实 OpenSSL 密码算法实现真实加解密/签名验签/密钥派生/加密 keyblob 存储；明确标注 `LAB_ONLY`，**不宣称硬件 TEE 等价**；`HuksHdiAttestKey` 显式返回 `HKS_ERROR_NOT_SUPPORTED`（**绝不伪造硬件证书或设备证明**）。 | **虚拟 EL3 / S-EL1 TEE（仍为 `LAB_ONLY`）**：在 QEMU 软件模拟的 Secure World 中运行 `OP-TEE/optee_os@a1d9beb1` 与 Linux `/dev/tee0`；但华为私有 `.sec` TA 无法在 OP-TEE 运行，仍须将开源 `security_huks` 引擎移植编译为 OP-TEE TA，同样无法提供商业硬件证明。 |
| **商业镜像与安全机制改动** | **零改动**：4 块商业 EROFS SHA-256 不变；`libhuks_service.z.so`、`bootanimation`、`SceneBoard` 零改动；CodeSign（`require_signatures=1`, `developer_mode=0`）、XPM、SELinux `enforcing=1` 全部保持开启。仅通过第 5 块只读 `hal_overlay.ext4`（`/chip_prod`）只读 bind-mount `/vendor/lib64/passthrough/libhuks_ca_hdi.z.so`（与已验证的 Display VDI / Mesa EGL HAL 完全同构）。 | **零商业镜像改动**，但需引入全新虚拟化栈（安装 QEMU、构建 TF-A BL1/BL2/BL31 + OP-TEE OS + OP-TEE TA + GP TEE CA 驱动），并重写 runner 与 VirtIO-GPU/HID 采集链路。 |
| **Apple Silicon 性能与可交互性** | **原生 Apple Virtualization.framework (HVF) 硬件加速**：6 vCPU / 8 GiB RAM，冷启动约 2.5–3 分钟，macOS 原生 GUI 窗口与虚拟 HID 键鼠可直接交互，3 次独立冷启动复现约 10 分钟可完成。 | **严重性能瓶颈（已实证）**：Apple `Hypervisor.framework` (`-accel hvf`) 不暴露 ARMv8 EL3 / TrustZone，`qemu-system-aarch64` 拒绝同时启用 `-accel hvf` 与 `-machine virt,secure=on`，必须退回纯软件 **TCG 模拟**（慢 10–20 倍），叠加 Mesa softpipe 渲染后单次开机耗时预计 30–60 分钟，难以完成流畅键鼠交互与 3 次冷启动验收。 |
| **对 OnePlus 12（SM8650）真机移植的复用价值** | **极高（直接复用，零技术债）**：OnePlus 12 搭载高通 QTEE（锁定一加 OEM 密钥，无法运行华为麒麟 iTrustee `.sec` TA），真机移植同样必须在 `/vendor/lib64/passthrough/libhuks_ca_hdi.z.so` 这一标准 HDI 1.1 边界接入适配层——首阶段直接复用该开源 HDI 1.1 后端完成真机内存启动，后续可将同一 `HuksHdi*` 接口平滑桥接至 Android 宿主 KeyMint / SM8650 QTEE 守护进程。 | **低（不可直接复用）**：OnePlus 12 物理机 S-EL1 已运行高通 QTEE，在不破坏原厂固件/不写 UFS 的 Android 宿主方案下无法加载 OP-TEE OS。仅适合作为独立的纯命令行 S-EL1 安全研究分支，不适合作为桌面交付主路径。 |

---

## 4. 推荐决策与严格验收护栏（若批准方案 A）

**推荐选择方案 A（官方开源 OpenHarmony 6.0 软件 HUKS HDI 1.1 后端，明确标注 `LAB_ONLY`）**，并承诺执行以下硬性护栏：

1. **真实密码学与负向自测（绝不伪造返回值）**：
   - 使用官方 `openharmony/security_huks@fed59c36`（OpenSSL 密码后端）真实执行 AES-GCM / RSA / ECDSA / HMAC / HKDF / CSPRNG 与软件 RKC keyblob 加密存储；
   - 配套独立单测/自测验证**正向成功 + 负向拒绝**（错误密钥解密失败、篡改密文认证标签失败、篡改数据验签失败）；
   - `HuksHdiAttestKey` 严格返回 `HKS_ERROR_NOT_SUPPORTED`，**绝不伪造任何硬件证明或设备证书**；
   - 不跳过、不弱化任何 CodeSign / XPM / fs-verity / SELinux `enforcing=1` 校验。
2. **严格分层与可回滚**：
   - V6b（`40/40 PASS`）与 V7a 基线全部保留不动；V7b 作为独立分层模块（`tools/vm_lab/hal/huks_hdi_lab/` + `tools/vm_lab/v7b.py` + `artifacts/adr001-v7b/`）新增，可随时一键回退。
3. **V7b 实测与最终阶段验收目标**：
   - `huks_service`（`SA 3510`）成功完成 `HksServiceInitialize` 并自然置位 `bootevent.huksService.ready = true`；
   - `init` 自然置位 `bootevent.boot.completed = true` → `/system/bin/bootanimation` 自然调用 `StopBootAnimation()` 退出；
   - 商业 `SceneBoard` 锁屏 / `hwstartupguide` OOBE / 桌面**首次真实成帧显示**（非开机动画画面）；
   - 通过虚拟 HID 键鼠完成真实交互，并启动至少一个原生系统应用；
   - 完成 **≥ 3 次独立冷启动复现**并留存脱敏证据与原始日志摘要。

---

## 5. 长期架构分层定位（面向 OnePlus 12 SM8650 真机内存启动）

| 架构层级 | V7a + V7b 组件归属 | OnePlus 12 真机复用方式 |
|---|---|---|
| **① 通用 HarmonyOS ABI 与内核能力** | `kernel_linux_6.6` 的 `CONFIG_SECURITY_CODE_SIGN=y`、`CONFIG_SECURITY_XPM=y`、`CONFIG_DSMM_DEVELOPER_ENABLE=y`、`CONFIG_F2FS_FS_SECURITY=y`、`CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y`、`CONFIG_ACCESS_TOKENID=y`、`CONFIG_BINDER_SENDER_INFO=y`、HDF Input | 通用 OHOS 6.0 ABI 契约；真机内核适配清单直接继承 |
| **② Android 容器 / 虚拟化可复用组件** | 只读 `/chip_prod` HAL overlay 注入架构、开源 Display Buffer/Composer VDI 接口层、开源 HUKS HDI 1.1 (`libhuks_ca_hdi.z.so`) 抽象层、纯内存稀疏 F2FS `/data`（零持久化 UFS 写入） | 真机端通过同一只读 bind-mount 边界对接 Android SurfaceFlinger/Gralloc 与 Android KeyMint/HUKS 桥接，保持商业 EROFS 零修改、UFS 零写入 |
| **③ macOS VM 专属适配** | `Apple Virtualization.framework` runner (`runner_v7*.m`)、`VirtIO-GPU` DRM/fbdev 扫描输出、`VZUSBScreenCoordinatePointingDevice` / `VZUSBKeyboard`、Mesa softpipe CPU 渲染 | 仅限 macOS 开发/回归实验室，真机替换 |
| **④ Qualcomm SM8650 硬件专属适配（后续真机阶段）** | Adreno 750 GPU / DRM/KGSL 或 Android Gralloc/Vulkan 后端、Qualcomm QTEE/KeyMint 桥接、SM8650 触控/音频/电源与真机内存 cgroup 预算门禁（`T16`） | 仅在 `T16` 及真机授权通过后于独立真机分支接入 |

---

## 6. 请用户审阅决策

请确认是否批准按 **方案 A（官方开源软件 HUKS HDI 1.1 后端，`LAB_ONLY`，零商业镜像/二进制修改、零伪造证明）** 推进 ADR-001-V7b 实测与首次桌面交互验收；或者选择 **方案 B（安装 QEMU + 构建 TF-A/OP-TEE TCG 虚拟 TEE）**。
