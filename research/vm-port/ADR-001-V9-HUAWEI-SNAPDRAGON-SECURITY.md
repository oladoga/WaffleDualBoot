# ADR-001-V9 专项 · 华为历史骁龙平台安全架构与社区高通移植调研报告

> **证据范围声明**：本专项严格依据公开官方文档（含华为 2026-07 官方《HarmonyOS 6.0 安全技术白皮书》、HarmonyOS 2/4 公开安全文档、Qualcomm 上游文档）、公开开源社区仓库实测克隆/API 核验（`moke737/hmos2wly`、`gitee.com/ohos_port`、`openharmony/security_huks`）及本仓已合法审计的商业 `ALN-AL00` 只读对比事实完成；**绝不提取、破解或复用任何设备的私钥、keybox 或身份凭据**，并严格区分**已证实事实（VERIFIED FACT）**与**技术推断（TECHNICAL INFERENCE）**。

---

## 1. 目标历史华为骁龙设备清单与安全世界定位

| 设备 | 典型型号 | 高通 SoC | 发布/最终官方系统 | 硬件安全世界底座（已证实） |
|---|---|---|---|---|
| **HUAWEI MatePad 11 (2021)** | `DBY-W09` | **SM8250** (Snapdragon 865) | HarmonyOS 2 → 4.2 | Qualcomm Secure Boot + **QTEE / QSEE (`tz.mbn`)** |
| **HUAWEI P50（骁龙版）** | `ABR-AL00` | **SM8350** (Snapdragon 888 4G) | HarmonyOS 2 → 4.2 | Qualcomm Secure Boot + **QTEE / QSEE (`tz.mbn`)** |
| **HUAWEI nova 12 活力版** | `FIN-AL60` | **SM7325** (Snapdragon 778G 4G) | HarmonyOS 4 → 4.2 | Qualcomm Secure Boot + **QTEE / QSEE (`tz.mbn`)** |
| **HUAWEI Mate 50 / Mate 50 Pro** | `CET-AL00` / `DCO-AL00` | **SM8475** (Snapdragon 8+ Gen 1 4G) | HarmonyOS 3 → 4.2 | Qualcomm Secure Boot + **QTEE (`tz.mbn`)** |
| **HUAWEI P60 / P60 Pro** | `LNA-AL00` / `MNA-AL00` | **SM8475** (Snapdragon 8+ Gen 1 4G) | HarmonyOS 3.1 → 4.2 | Qualcomm Secure Boot + **QTEE (`tz.mbn`)** |

---

## 2. 核心问题一：HarmonyOS 4.x / EMUI 在历史骁龙设备上的安全世界架构

**结论：底层安全世界 OS 为 Qualcomm QTEE（非独立麒麟 iTrustee OS），上层采用「Qualcomm QTEE + 华为安全服务/适配层」的混合实现架构。**

### 2.1 已证实事实（VERIFIED FACTS）

1. **高通 SoC 的硬件信任根锁定为 Qualcomm Secure Boot + QTEE**：
   - `SM8250` / `SM7325` / `SM8350` / `SM8475` 芯片熔丝（`QFPROM`）与片上 PBL → XBL 启动链由高通签名根控制，Secure World（EL3 / S-EL1）加载运行的是高通二进制安全系统镜像 **`tz.mbn`（QTEE / QSEE）**，并通过 Qualcomm 专有内核驱动 **`qseecom`（`/dev/qseecom`）** 与 **`smcinvoke`（`/dev/smcinvoke` / MINK IPC）** 以及用户态 HAL **`libQTEEConnector`（`vendor.qti.hardware.qteeconnector`）** 向 Linux/Android REE 暴露可信应用调用能力。
   - 高通并不允许 OEM 用第三方自研微内核 TEE OS（如麒麟 iTrustee）替换 `tz.mbn`。
2. **上层运行在 AOSP / Android 兼容框架之上（HarmonyOS 4.x / EMUI）**：
   - 上述 5 款机型搭载的 HarmonyOS 2/3/4.2 与 EMUI 12/13 保留了 Android HAL 与 `android.hardware.keymaster` / KeyMint 安全密钥架构，并通过高通提供的 `libQTEEConnector` / QSEECom 对接 QTEE 内的 Keymaster/Widevine/Gatekeeper Trustlet。
3. **华为白皮书明确跨芯片平台适配原则**：
   - 华为官方《HarmonyOS 安全技术白皮书》在讨论多平台（麒麟 / 高通 / MTK）安全能力时，说明系统基于 Arm TrustZone 与平台抽象实现安全启动、安全存储与生物识别安全通道；而在 2026-07 官方《HarmonyOS 6.0 安全技术白皮书》（第 30–31、80、85–86 页）中，纯血 HarmonyOS 6.0 则全面收敛为华为自研、通过 CC EAL4+ 认证的 **iTrustee**。

### 2.2 诚实边界与待合法固件核验项（INFERENCE / UNVERIFIED）

- 本仓当前仓外仅合法存有麒麟 9000S Mate 60 Pro（`ALN-AL00` HarmonyOS 6/7）固件，**尚未获取上述 5 款历史骁龙设备的本地完整固件镜像或开源内核包**（若需进一步逐符号核验，可通过华为官方开源中心 `consumer.huawei.com/en/opensource/` 或合规渠道 `mobile@huawei.com` 申请对应机型 GPL 内核包）。
- 因此，以下细节严格标注为**工程推断**而非直接二进制观测：在 HarmonyOS 4.x 骁龙机型上，华为自研的 HUKS、华为支付/HMS 设备认证及生物特征服务，系通过在 QTEE 上部署**经华为 OEM 密钥签名的高通格式 Trustlet（`.mbn`/`.mdt`）**或经 Android Keymaster + 华为设备证书管理适配层桥接实现，而不是在骁龙芯片上运行麒麟版 `drivers/hisi/tzdriver` + 加密 `.sec` TA。

---

## 3. 核心问题二 & 三：历史骁龙 HarmonyOS 4.x vs 麒麟 HarmonyOS 6 安全架构对比

| 维度 | 华为历史骁龙平台（HarmonyOS 4.x / EMUI，`SM8250–SM8475`） | 华为当前麒麟平台（HarmonyOS 6，`ALN-AL00`，本仓已实测审计） |
|---|---|---|
| **TEE Secure OS** | Qualcomm **QTEE / QSEE**（`tz.mbn`） | Huawei **iTrustee**（自研微内核，CC EAL4+，官方白皮书 p.30） |
| **REE↔TEE 内核驱动** | Qualcomm `qseecom`（旧） / `smcinvoke`（SM8350/SM8475 起，MINK IPC） | Huawei `tzdriver`（`/dev/tc_ns_client`，23 个 `TC_NS_CLIENT_IOCTL_*`） |
| **用户态 TEE Client** | `libQTEEConnector` / `libQSEEComAPI` / `libmink*`（及华为上层适配） | 双层 GP 1.x 接口：`/system/lib64/ndk/libteec.so`（`OHOS::TeeClient` → `cadaemon`）+ `/system/lib64/chipset-sdk-sp/libteec_vendor.so`（→ `teecd`） |
| **TA 格式与签名根** | Qualcomm ELF/MBN Trustlet（由高通 + 华为 OEM 签名链签发，绑定该主板 `QFPROM` 熔丝） | 华为加密签名 `.sec`（`/vendor/bin/*.sec` 35 个 + `tee_dynamic_srv/*.so.sec` 8 个，绑定麒麟 iTrustee 加载器） |
| **密钥库（HUKS / Keymaster）** | Android `Keymaster` / `KeyMint` HAL + 华为 HUKS/HMS 兼容层 | 原生 OpenHarmony `huks_service` (SA 3510) → `libhuks_hdi_service_1.1.z.so` → `libhuks_ca_hdi.z.so` → iTrustee HUKS TA |
| **设备证书与硬件证明** | 产线在华为工厂烧录设备密钥箱（Keybox）与华为设备证书；应用市场/HMS 校验华为设备信任链（Android 生态同时具备 Google/OEM Keymaster 证明体系） | `huks_service` → `HksCoreAttestKey` (iTrustee) → `dcm_service` (SA 65866) + `dcm_verifier_sdk.so.sec` → 云端 `/v1/das/devices/anonAttestKey` → 匿名证书链锚定 **`CN=Huawei CBG Root CA`**（`/system/etc/security/trusted_attest_root_ca.cer`，RSA-4096） |
| **AppGallery 商店鉴权** | HarmonyOS 4.x Android 兼容版 AppGallery（APK 生态，可兼容历史多平台设备） | HarmonyOS NEXT/6 原生 AppGallery 强制 **`StoreUcsTokenManager → OUCS applyCredential → HksAnonAttestKey`**，缺硬件证明直接报 `UcsError 631008 → signInWithCode error: 2`（ADR-001-V8b 已实证） |

---

## 4. 核心问题四：是否存在可合法复用的高通 TEE 兼容实现与官方授权机制？

1. **内核与协议层（可合法复用开源能力）**：
   - 主线 Linux 针对 **SM8650（OnePlus 12）** 已提供开源标准 **`CONFIG_TEE` + `CONFIG_QCOMTEE`**（基于 SMCInvoke/MINK IPC，取代下游 `qseecom`），可作为非华为高通真机连接原生 QTEE 的合法开源内核通道。
   - OpenHarmony 上游 `security_huks` HDI 1.1 接口与 GlobalPlatform Client API（`TEEC_*`）均以 Apache-2.0 / BSD 开源，可在 OnePlus 12 上编写完全自有开源的 `HUKS-to-QCOMTEE` 或 `HUKS-to-KeyMint` 兼容桥，为**本地密钥库、加密存储与本地生物/锁屏认证**提供硬件级保护。
2. **华为历史骁龙设备的二进制/Trustlet 层（不可复用、不可跨厂执行）**：
   - 即使合法拿到华为 Mate 50 / P60 的固件，其高通 Trustlet（`.mbn`）是由**华为的 Qualcomm OEM 签名根**签发的，而 **OnePlus 12（SM8650）的 `QFPROM` 熔丝锁定的是 OnePlus/OPLUS OEM 签名根**——高通 QTEE 硬件验签会直接拒绝加载任何非本厂签名的第三方 OEM Trustlet。
   - 华为历史骁龙设备的产线设备证书、私钥与 keybox 属于设备唯一出厂凭证，**既不可在技术上合法迁移，亦绝对禁止提取或复用**。
3. **官方授权机制现状（截至 2026-12 公开资料核验）**：
   - 华为开发者文档（`developer.huawei.com`）与《HarmonyOS 6.0 安全技术白皮书》仅向生态伙伴提供基于华为硬件/认证模组的合作接入（如第 86 页“为生态设备提供专业 CBB、安全模组、独立芯片等形式开放”），**不存在面向个人开发者或第三方非华为高通手机（如 OnePlus 12）签发可被生产 AppGallery/OUCS 信任的 `CN=Huawei CBG Root CA` 证明证书或第三方 QTEE 授权通道**。

---

## 5. 核心问题五：社区高通移植项目实地源码调研

### 5.1 `https://github.com/moke737/hmos2wly`（OnePlus 10 Pro / SM8450）

于 2026-12-17 直接克隆 `HEAD = 523fbfab68660cae8c8ec67f55abfb762ce9b0d7`（2026-11-29），完整核验 `README.md`、`docs/FINDINGS.md`（6,446 行）、`docs/oem-kernel-config.txt`、`docs/oem-modules.load`：

- **项目目标与架构**：借鉴 `tsryzenstech/hmos2sweet`（Redmi Note 10 Pro `SM7150`），尝试将华为 Pura 70（`ADY-AL10`）商业 HarmonyOS 5 用户态移植到 **OnePlus 10 Pro（`wly` / `negroni`，SM8450）**。
- **已完成成果**：反向解析并复现 OnePlus 定制 `super` LP metadata（SHA-256 表哈希）、`vendor_boot` v4 重打包（字节一致自测通过）、`hmos-preinit` 映射 `dm-linear` 并 `exec /bin/init_early`、加载 SELinux 策略。
- **当前阻塞（Milestone A）**：OnePlusOSS `5.10.236` 内核存在 `rpmhpd` 与 `gcc_ufs_phy_gdsc` 依赖死锁导致 UFS 未挂起、GENI 串口驱动卡死、尚无显示/触摸/桌面。
- **关键 TEE / 安全架构实证**：
  - `docs/oem-kernel-config.txt` 显示 `# CONFIG_TEE is not set`、`# CONFIG_QCOM_SCM is not set`（改为 vendor 模块 `qcom-scm.ko`、`crypto-qti-hwkm.ko`、`secure_buffer.ko`）；
  - `docs/FINDINGS.md` L81 明确记载整条 `hmos2sweet` → `hmos2wly` → `pawlickerr/hmos2negroni` 移植路线均依赖**无 TEE 软件替代补丁**（`20-userauth-no-tee`、`21-huks-software`、`46-pin-lock`）且关闭/放宽 SELinux（`selinux=0` / `hmos.permissive=1`）；
  - **结论**：对 OnePlus 12（SM8650）的 `super`/`vendor_boot` 打包与高通内核踩坑（如 `iommu.passthrough=1`、RPMh/GCC 初始化顺序）有重要参考价值，但**完全没有解决高通 QTEE 接入或官方 AppGallery 硬件证明问题**。

### 5.2 `https://gitee.com/ohos_port`（OpenHarmony 高通开源移植组织）

于 2026-12-17 通过 Gitee API 核验全部 **30 个公开仓库** 及 `ohos_port/doc/README.md`、`ohos_port/device_soc_qualcomm`（914 文件）、`ohos_port/vendor_oneplus`（111 文件）：

- **项目定位**：面向**开源 OpenHarmony 5.0**（非商业 HarmonyOS NEXT/6！）的双系统移植，支持 OnePlus 6T（`SDM845`）、Xiaomi Pad 5（`SM8150`）、StarFive VisionFive 2（`RISC-V`）。
- **适配实况（源自 `doc/README.md`）**：OnePlus 6T 已跑通内核/HDC/显示/触摸/Wi-Fi/音频/电话/短信，蓝牙/相机/移动数据/NFC/GPS 为 `N`；应用分发采用开源社区 `laval-dispatch-center`，**不涉及商业华为应用市场与华为账号**。
- **关键 TEE / 安全核验**：遍历 `device_soc_qualcomm` 全部 914 条路径与 `vendor_oneplus` 全部 111 条路径，**`tee` / `qsee` / `qtee` / `smcinvoke` / `huks` / `attest` 相关硬件适配文件为 `0`**。

---

## 6. 核心问题六：华为旧款骁龙设备未升级 HarmonyOS NEXT 的技术原因分析

严格区分**已证实事实**与**合理技术推断**：

### 6.1 已证实事实（VERIFIED FACTS）

1. **官方升级名单事实**：Mate 50、P60、P50、nova 12 活力版、MatePad 11 均止步于保留安卓兼容层的 HarmonyOS 4.2，未进入官方 HarmonyOS NEXT / 6.0 升级序列。
2. **商业 HarmonyOS 6 强耦合 iTrustee 与 `.sec` TA 体系**：本仓对 `ALN-AL00 6.0.0.108` 的只读审计与华为官方《HarmonyOS 6.0 安全技术白皮书》证实，商业 HarmonyOS 6 全链路安全服务（HUKS、DCM `dcm_verifier_sdk.so.sec`、UserAuth/PinAuth、SE Base Services、TUI、OUCS 匿名证明）建立在 **iTrustee + 35+ 华为加密 `.sec` TA + 麒麟安全启动链**之上。
3. **高通平台硬件/固件生态边界**：高通骁龙平台由高通主导 Secure Boot、QTEE（`tz.mbn`）及闭源用户态/内核态驱动（GPU/ISP/DSP/Modem），高通官方仅向基于 Linux/Android 体系的 BSP 提供闭源驱动与 QTEE SDK 支持。

### 6.2 合理技术推断（TECHNICAL INFERENCE — 非华为内部未公开文件证实）

1. **安全世界双轨维护成本过高**：若在 Mate 50 / P60 等旧款骁龙机型上升级纯血 HarmonyOS NEXT，华为必须为每一代高通 QTEE 重写并维护整套与 iTrustee 等价的高通 `.mbn` Trustlet（涵盖 HUKS 匿名证明、DCM、生物认证、SE Base、CodeSign 协同），同时通过独立安全认证，工程与安全回归成本极高。
2. **非安卓内核与高通闭源驱动断层**：HarmonyOS NEXT 转向鸿蒙自研内核（及严格发布态 CodeSign/XPM/HDF 架构），在缺乏高通原厂针对非安卓内核持续提供闭源 Adreno/CamX/Modem 驱动与 QTEE 适配支持的条件下，长期维护跨代骁龙 SoC（SM8250/SM7325/SM8350/SM8475）存在不可控风险。
3. **商业与芯片授权周期约束**：上述 4G 定制骁龙芯片采购与支持协议形成于 2021–2023 年过渡期，其生命周期与合同支持范围主要覆盖 Android/EMUI/HarmonyOS 2–4 体系，随着麒麟平台回归，华为将 HarmonyOS NEXT 的内核、TEE 与全栈软硬协同资源全面集中至自有可控芯片平台。
