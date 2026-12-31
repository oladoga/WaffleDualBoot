# ADR-001-V9a · HarmonyOS TEE 安全世界架构调查与技术选型决策记录

> **证据范围声明**：`LAB_ONLY_NOT_DEVICE_EVIDENCE`（仅限隔离实验环境与只读静态/源码审计，零商业镜像修改、零商业二进制执行、零真机触碰）。
>
> **状态**：`ACCEPTED_FOR_V9B_EXECUTION`（已完成上游源码、社区重托管项目、Qualcomm SM8650 原生安全世界、Apple `Virtualization.framework` 边界与商业 HarmonyOS 6 TEE 二进制只读审计，选定 **分层并行架构：保留 V8 Apple VM 主线 + 独立 QEMU ARM64 / TF-A / OP-TEE 真实安全世界实验室**，立即进入 V9b 构建与实测）。

---

## 1. 背景与待解问题

继承 ADR-001-V8b 已证实的运行态结论：商业 HarmonyOS 6（`ALN-AL00 6.0.0.108`）用户态、桌面、`eth0` NAT 联网、持久化 `/data` F2FS、稳定 `SN/UDID/ODID`、华为账号登录与华为云空间均已跑通；当前唯二未打通的安全世界阻塞链为：

1. **AppGallery 在线下载主阻塞**：`AppGallery → StoreUcsTokenManager → OUCS applyCredential → HksAnonAttestKey → HksCoreAttestKey → -4 (HKS_ERROR_NOT_SUPPORTED) → UcsError 631008 → signInWithCode error: 2`。
2. **设备证书服务并行阻塞**：`dcm_service → libteec_vendor.so → TEEC_OpenSession → 0xffff0000`（无硬件 TEE / `/dev/tc_ns_client` TA 环境）。

V9 阶段必须将“麒麟 TEE”拆解为可独立验证的 9 层工程问题，严禁把“模拟 TEE 运行成功”与“获得华为产线信任根认可的设备身份”混为一谈：

| 分层 | 技术性质 | 可复用标准能力 / 平台兼容 / 厂商授权归类 |
|---|---|---|
| 1. ARM Secure World 执行环境（EL3 / S-EL1 / S-EL0 / TZASC） | 硬件/虚拟化架构 | **标准 ARMv8-A 规范**（Apple VZ 不支持；QEMU `virt,secure=on` 原生支持；SM8650 硬件原生支持） |
| 2. TEE OS 与微内核（调度、内存隔离、安全对象） | 开源可重建 | **可复用开源实现**（OP-TEE OS / OpenTrustee） |
| 3. TEE Driver、SMC、共享内存 | 内核驱动协议 | **平台兼容层**（Linux `drivers/tee/`：`CONFIG_OPTEE` vs 华为 `tee_tzdriver /dev/tc_ns_client` vs 高通 `CONFIG_QCOMTEE` SMCInvoke） |
| 4. CA/TA 通信协议（GlobalPlatform Client API） | 国际开放标准 | **高度可复用标准接口**（商业 `libteec.so` / `libteec_vendor.so` 核心 9 个 `TEEC_*` 符号完全遵循 GP TEE Client API 1.x） |
| 5. Trusted Application 生命周期与加载格式 | 平台专有格式 | **平台/厂商耦合**（商业 `/vendor/bin/*.sec` 与 `tee_dynamic_srv/*.so.sec` 为华为签名加密格式，OP-TEE / 高通 QTEE 不可直接加载执行） |
| 6. HUKS 安全后端（普通密钥生成/加解密/签名验签） | 标准 HDI 接口 | **可由真实 TEE 后端承载**（`IHuks` HDI 1.1 → 自有 GP TA，不依赖华为专有 `.sec`） |
| 7. 安全存储与密钥持久化（HUK / FEK / 防回滚） | 标准 GP Storage API | **可由真实 TEE 后端承载**（OP-TEE `TEE_CreatePersistentObject` + `tee-supplicant` 持久化） |
| 8. 匿名密钥证明（`HksAnonAttestKey`） | 两阶段机制（TEE 证明 + Privacy CA 匿名化） | **协议可完整实验室复现，但生产根不可自签**（上游 `security_huks` 证实第 1 步由 TEE 签发设备证书链，第 2 步经 `dcm_service` 换取匿名链） |
| 9. 厂商信任根与合法设备注册 | 产线 PKI 与商务授权 | **强依赖厂商授权与产线烧录**（商业 `/system/etc/security/trusted_attest_root_ca.cer` 锁定 `CN=Huawei CBG Root CA` RSA-4096） |

---

## 2. 上游源码、社区项目与商业二进制只读审计清单

### 2.1 P0：OpenHarmony 原生 TEE 体系（OpenTrustee）与 HUKS 上游核验

全部仓库于 2026-12-17 通过实测浅克隆核验 commit 与源码目录（零商业挂载）：

| 仓库 | 链接 | 核验 Commit / 最新 Tag | 源码级实测结论 |
|---|---|---|---|
| `tee_tee_os_kernel` | https://github.com/openharmony/tee_tee_os_kernel | `f4ef1dbe90ad` (`OpenHarmony-v7.0-Release`) | 基于 ChCore 微内核（构建产物 `bl32.bin`），`kernel/arch/aarch64/plat/` **仅含 `rk3588` / `rk3568` / `rk3399`**，**无 QEMU `virt` 平台**；`trustzone/spd/` 对接 TF-A `opteed` SPD。 |
| `tee_tee_os_framework` | https://github.com/openharmony/tee_tee_os_framework | `b1d47abc92b6` (`OpenHarmony-v7.0-Release`) | 含 `gtask`、`teesmcmgr`、`tarunner`、`drvmgr` 及 `services/{huk_service,permission_service,ssa}`；**不含 HUKS TA 与 DCM TA**，亦无法加载华为商业加密 `.sec` TA。 |
| `tee_tee_dev_kit` | https://github.com/openharmony/tee_tee_dev_kit | `f5a60502f025` (`OpenHarmony-v7.0-Release`) | OpenTrustee TA 开发套件与 GP Internal API 头文件，可作接口对照参考。 |
| `tee_tee_client` | https://github.com/openharmony/tee_tee_client | `f11d5ac14308` (`OpenHarmony-v7.0-Release`) | 开源 `libteec`、`teecd` 与 `cadaemon` 参考实现；明确与商业 `libteec.so`（`OHOS::TeeClient` → `cadaemon`）及 `libteec_vendor.so`（`teecd_auth`）同源。 |
| `tee_tee_tzdriver` | https://github.com/openharmony/tee_tee_tzdriver | `7bb3013834e1` (2023-12-28) | `/dev/tc_ns_client` 驱动，`tc_ns_client.h` 定义 23 个 `TC_NS_CLIENT_IOCTL_*`（1..23）；最新 commit `!23 adapt to common_module and fix bug to adapt OPTEE` 证实曾对 OP-TEE 做过适配。 |
| `security_huks` | https://github.com/openharmony/security_huks | `334b31453086` (`OpenHarmony-v7.0-Release`) | **关键源码实证**：`hks_core_service_key_attest.c` + `dcm_attest.c` + `hks_client_service_dcm.cpp` + `hks_dcm_callback_handler.cpp` 完整公开了匿名证明两阶段链路（TEE 签发初始链 → `dlopen("libdevice_cert_mgr_sdk.z.so")` 调用 `DcmAnonymousAttestKey` / `DcmLocalApplyAnonymousAttestKey` 换匿名链）；开源仓 `dcm_certs_and_key.h` 仅内置 `CN=helloworld1` 占位测试证书。 |
| `security_device_auth` | https://github.com/openharmony/security_device_auth | `bcbec44ad977` (`OpenHarmony-v7.0-Release`) | 依赖 HUKS 密钥能力进行本地/跨设备群组认证，不直接要求华为产线匿名证明。 |
| `security_itrustee_ree_lite` | https://github.com/openharmony/security_itrustee_ree_lite | `145a483223f0` (`OpenHarmony-v3.1-Beta`, 2021-12) | 早期 LiteOS/旧版 iTrustee 轻量客户端，已停更，**不适用于 HarmonyOS 6 L2 标准系统**。 |

### 2.2 P0：成熟 ARM64 TEE 虚拟化栈（QEMU + TF-A + OP-TEE）

| 仓库 | 链接 | 核验 Commit / 最新 Tag | 适用性 |
|---|---|---|---|
| `OP-TEE/optee_os` | https://github.com/OP-TEE/optee_os | `a1d9beb179bd` (`4.9.0`) | 完整 ARMv8-A S-EL1 TEE OS，原生支持 `PLATFORM=vexpress-qemu_armv8a`，支持完整 GP Internal Core API 1.3.1、LibTomCrypt/MbedTLS 密码学、安全存储、RPMB/REE FS 持久化与硬件级 TZASC 内存隔离。 |
| `OP-TEE/optee_client` | https://github.com/OP-TEE/optee_client | `19d2f5b1a377` (`4.9.0`) | 标准 `libteec.so`（GP Client API）与 `tee-supplicant`（动态加载 `.ta`、安全存储持久化代理）。 |
| `OP-TEE/optee_test` | https://github.com/OP-TEE/optee_test | `db980cd34e76` (`4.9.0`) | 官方 `xtest` 回归测试与参考 TA。 |
| `OP-TEE/build` | https://github.com/OP-TEE/build | `a32d771c3e50` (`4.9.0`) | `qemu_v8.mk` 官方参考构建配置（参考地址布局与启动链）。 |
| `TrustedFirmware-A` | https://github.com/TrustedFirmware-A/trusted-firmware-a | `87cc23006627` (`v2.9`+ / `master`) | 真实 ARMv8-A EL3 Secure Monitor（`BL1/BL2/BL31`，`PLAT=qemu`, `SPD=opteed`, `ARM_LINUX_KERNEL_AS_BL33=1`）。 |

### 2.3 P1：TEE Rehosting 学术/安全研究与适用边界

- **PARTEMU**（USENIX Security 2020，Harrison et al.）：基于 QEMU+PANDA 实现 QSEE / Kinibi / TEEGRIS / OP-TEE 全系统重托管与模糊测试，证明了“最小化外设/安全内存建模即可运行真实 TZOS”。
- **TEEzz**（IEEE S&P 2023，Busch et al.）：针对真机/接口层有状态 TA 协议交互测试，强调严格区分 REE/TEE 边界与真实状态机验证。
- **Huawei TrustedCore / iTrustee 重托管（SyncEmu / TÄMU 等早期研究）**：主要面向早期 HiSilicon EMUI / Android 时代的旧版 TrustedCore/iTrustee；**不得直接外推为适用于当前 HarmonyOS 6（`ALN-AL00 6.0.0.108`）的 `/vendor/bin/*.sec` 与 `tee_dynamic_srv/*.so.sec`**，且本专项严格禁止执行或篡改商业闭源 TA 二进制。

### 2.4 P1：Qualcomm SM8650（OnePlus 12）原生安全世界调研

- **上游内核状态**：从 **SM8650** 及更新平台起，Qualcomm 已在 Linux 主线推进 **`CONFIG_QCOMTEE`**（`drivers/tee/qcomtee/`），接入标准 Linux **`drivers/tee/`** 子系统框架，取代旧版下游 `qseecom` / 私有 `smcinvoke` 驱动。
- **通信模型**：基于 ARM SMC 承载 **MINK IPC / SMCInvoke** 面向对象能力模型（Remote Objects / Callback Objects / Memory Objects），经标准 `TEE_IOC_OBJECT_INVOKE` 跨安全边界调用 QTEE 安全服务与 TA。
- **对 OnePlus 12 迁移的关键约束**：
  1. SM8650 硬件原生拥有完整 ARM TrustZone + Qualcomm QTEE，**但绝对不能直接加载执行麒麟 iTrustee 专有签名 `.sec` TA**；
  2. OnePlus 12 拥有 Qualcomm/OEM 烧录的 Android StrongBox/KeyMint 硬件根，**不具备华为产线烧录的 `CN=Huawei CBG Root CA` 设备证书与私钥**；
  3. 因此在软件架构上，HarmonyOS 6 的普通密钥库/安全存储/本地认证必须通过 **可插拔 TEE 抽象层**（`HDI → 兼容桥 → Linux drivers/tee/`），在实验期对接 OP-TEE，未来在 SM8650 真机上对接 `QCOMTEE` / `SMCInvoke` 或官方支持的 Android KeyMint/QTEE 服务。

### 2.5 商业 HarmonyOS 6（`ALN-AL00 6.0.0.108`）TEE 二进制只读审计结果

- **客户端双层结构**：
  - `/system/lib64/ndk/libteec.so`（54,568 B）：导出全部 9 个标准 GlobalPlatform Client API（`TEEC_InitializeContext`、`TEEC_FinalizeContext`、`TEEC_OpenSession`、`TEEC_CloseSession`、`TEEC_InvokeCommand`、`TEEC_RegisterSharedMemory`、`TEEC_AllocateSharedMemory`、`TEEC_ReleaseSharedMemory`、`TEEC_RequestCancellation`）+ 2 个华为扩展（`TEEC_SendSecfile`、`TEEC_GetTEEVersion`），内部通过 `OHOS::TeeClient` 经 Binder/Ashmem 转发至 `cadaemon`。
  - `/system/lib64/chipset-sdk-sp/libteec_vendor.so`（45,056 B）：导出同样 9 个 GP Client API + `TEEC_LoadSecfile` / `TEEC_SendSecfile` / `TEEC_EXT_*Agent` 扩展，连接 `teecd`（`teecd_auth`）与内核 `tzdriver`。
- **HUKS 与 DCM 架构**：
  - `/vendor/lib64/passthrough/libhuks_hdi_service_1.1.z.so`（16,216 B）+ `libhuks_ca_hdi.z.so`（60,304 B）：商业 HUKS HDI 1.1 通过 `libteec_vendor.so` 调用麒麟 HUKS TA。
  - `/system/lib64/libdevice_cert_mgr_service.z.so`（638,440 B）+ `libdevice_cert_mgr_sdk.z.so`（162,352 B）+ `/vendor/bin/tee_dynamic_srv/dcm_verifier_sdk.so.sec`（61,744 B）：DCM 服务通过 TEE TA 获取设备令牌与硬件证明，信任根锚定 `/system/etc/security/trusted_attest_root_ca.cer`（**`CN=Huawei CBG Root CA`**，RSA-4096，SHA-256 `3A:A8:1A:D7:B0:8F:01:58:FF:D2:AD:D7:60:2F:A1:B0:27:E4:91:D0:63:C8:42:37:2C:D3:FB:DA:9D:6B:8D:A0`，有效期 2017–2042）。
  - `/vendor/bin/*.sec`（35 个）与 `/vendor/bin/tee_dynamic_srv/*.so.sec`（8 个）：均为华为签名加密格式 TA。

---

## 3. Apple `Virtualization.framework` 能力实证与三种方案对比

### 3.1 Apple `Virtualization.framework` 核验结果

对本机 Xcode macOS SDK `Virtualization.framework/Headers/` 全量检索（`secure|trustzone|el3|el2|nested|gic|smc|tee`）证实：

- **不支持 ARM TrustZone Secure World**、**不支持 EL3 Secure Monitor**、**不支持 S-EL1 / S-EL0**、**不支持安全物理内存（TZASC）**，亦不向 guest 暴露自定义 SMC 转发接口；
- 唯一含 `Secure` 字样的 API 为 `VZEFISignatureDatabaseConfiguration`（UEFI Secure Boot），与 ARM TrustZone 安全世界无关。

### 3.2 三种研发架构多维度决策矩阵

| 评估维度 | 方案 A：Apple VZ + 独立软件/实验后端 | 方案 B：QEMU ARM64 + TF-A (EL3) + OP-TEE OS（**选定 V9b 主实验环境**） | 方案 C：QEMU ARM64 + OpenTrustee |
|---|---|---|---|
| **安全世界隔离能力** | **无真硬件/EL3 隔离**（仅 REE 进程隔离） | **真实 ARMv8-A EL3 + S-EL1 + S-EL0 + TZASC 安全内存隔离**（Normal World 访问 Secure RAM 触发真实硬件异常） | 理论上支持，但上游无 QEMU `virt` 平台实现 |
| **与商业 HarmonyOS 接口兼容性** | GP Client / HUKS HDI 均可编译适配，但缺真 TEE 边界 | **核心 9 个 GP Client API 100% 对应**，且可用真实 OP-TEE TA 承载 HUKS 密钥/密码学/安全存储与隔离证明实验 | `tzdriver` ioctl 最接近商业 iTrustee，但缺 HUKS/DCM TA 且仍不能跑商业 `.sec` |
| **社区成熟度与可复现性** | 仅自研 | **极高**（ARM 官方 TF-A + Linaro/TrustedFirmware OP-TEE 4.x + QEMU `virt,secure=on`） | 仅支持 Rockchip (`rk3588/3568/3399`)，依赖整仓 OpenHarmony `hb/gn` 构建且有 macOS 大小写文件名冲突 |
| **调试与可观测性** | 仅 REE 日志 | **极佳**（独立 Secure UART `uart1` + REE UART `uart0` + TF-A EL3 引导日志 + OP-TEE `D/TC` 实时调试输出） | 需先从零移植 QEMU `virt` BSP（串口/GIC/MMU/DDR），工程风险高 |
| **性能损耗** | 原生 HVF 加速（快，适合 HarmonyOS 6 桌面） | QEMU TCG 软件模拟（EL3/S-EL1 必选；独立启动 Linux+OP-TEE 仅需数秒，极适合安全世界专项测试） | 同样需 QEMU TCG，且需额外部署适配成本 |
| **对现有 V8 系统影响** | 零影响 | **零影响**（独立仓外构建与运行，V5b–V8b Apple VM 基线 100% 原样保留） | 零影响，但无法快速产出可运行实验环境 |
| **向 SM8650 (OnePlus 12) 迁移可行性** | 仅复用于用户态接口层 | **最高**：直通标准 Linux `drivers/tee/` 抽象，平滑对应 SM8650 上游 `CONFIG_QCOMTEE` (SMCInvoke)，不绑定麒麟 `/dev/tc_ns_client` | 绑定华为 `tc_ns_client` 私有 ioctl，反而偏离 SM8650 主线 `QCOMTEE` |

---

## 4. 最终架构决策（ADR-001-V9a）

1. **绝不推翻已成功启动的 Apple `Virtualization.framework` V7c/V8a/V8b 主线**：所有已验收基线与软件 HUKS 回归基线原样保留。
2. **选定方案 B（QEMU ARM64 `-machine virt,secure=on` + Trusted Firmware-A EL3 + OP-TEE OS S-EL1/S-EL0 + Linux REE `CONFIG_TEE`/`CONFIG_OPTEE`）作为 V9b–V9d 真实安全世界实验底座**：在隔离 ARM64 Linux Docker 构建/运行容器中（零商业固件挂载、零宿主机侵入），编译并运行真实 EL3 + S-EL1 + S-EL0 安全世界，使用自有开源 GlobalPlatform TA 完成密码学、安全存储跨重启持久化、异常与 Normal/Secure 隔离验证。
3. **以 OpenTrustee（`tee_tee_client` / `tee_tee_tzdriver`）与商业 HarmonyOS 6 只读审计结果为接口蓝图推进 V9c**：验证 GlobalPlatform Client API 与 HUKS HDI 到真实 OP-TEE TA 的跨世界桥接，精确列出已解决与未解决的商业接口清单（含华为专有 `.sec` 加载、Agent 回调与 `dcm_verifier_sdk.so.sec` 边界）。
4. **基于 `security_huks` 实测源码推进 V9d/V9e**：在完全隔离的 LAB 环境中，使用真实 OP-TEE 安全世界内部生成的密钥 + 独立测试 CA（严格标注 `LAB_ONLY_TEST_ATTESTATION_CA`，永不冒充华为根证书、永不提交生产服务）完整验证两阶段匿名密钥证明协议（TEE 硬件证明链 → 隔离 LAB Privacy CA 匿名签发 → 验证服务验签），随后基于官方规范与实证给出 AppGallery 商业生态合法认证的严格结论。
