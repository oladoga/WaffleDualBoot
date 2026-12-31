# ADR-001-V9 · HarmonyOS TEE 安全世界重建、兼容性桥接与 AppGallery 认证可行性总报告

> **证据范围声明**：`LAB_ONLY_NOT_DEVICE_EVIDENCE`。本阶段全部真实安全世界实验运行于**完全离线、零商业固件挂载的隔离 ARM64 Linux Docker + QEMU (`-machine virt,secure=on,gic-version=3`)** 环境中；全部 V5b–V8b Apple `Virtualization.framework` 基线与软件 HUKS 回归基线 100% 原样保留未动；零商业二进制修改、零华为硬件证书伪造、零借用他机凭据、零向生产服务提交任何实验凭据、零真机触碰。

---

## 1. 四项独立验收门禁最终判定

严格按照 ADR-001-V9 规范分设四项互不替代的独立验收状态：

| 独立验收门禁 | 最终状态 | 实测依据与诚实边界 |
|---|---|---|
| **`TEE_RUNTIME_ACCEPTED`** | **`PASS`（`22/22`）** | 真实 ARM64 TrustZone 安全世界（QEMU `virt,secure=on` + TF-A `v2.10.0` EL3 + OP-TEE OS `4.4.0` S-EL1/S-EL0 + Linux `6.1` `CONFIG_OPTEE`）3 轮离线冷启动全过：CA/TA 会话、共享内存、RNG、SHA-256 FIPS、AES-256-GCM/ECC-P256/RSA-2048-PSS 及篡改拒绝、加密持久化安全存储跨冷重启、不可导出密钥跨冷重启、异常错误码、NW 读 Secure DRAM 触发硬件 `SIGBUS`（`sig=7`）以及篡改 `.ta` 被 OP-TEE `ldelf` 验签拒绝（`0xffff000f`）。 |
| **`HARMONY_TEE_COMPAT_ACCEPTED`** | **`PARTIAL`（原型 `6/6 PASS`；商业 `.sec` TA 阻塞）** | 自建 HarmonyOS GP Client API 兼容层（9 个标准 `TEEC_*`）与 `HUKS-to-OP-TEE` HDI 桥（AES-256-GCM / ECC-P256 / 跨冷重启 / 删除）在真实 ARM64 S-EL0 中 `6/6 PASS`；但商业华为加密 `.sec` TA（含 `dcm_verifier_sdk.so.sec`）与 iTrustee `/dev/tc_ns_client` Agent RPC 明确不可被 OP-TEE/高通 QTEE 直接加载，诚实返回 `TEEC_ERROR_NOT_SUPPORTED`，不伪造成功。 |
| **`AUTHORIZED_ATTESTATION_ACCEPTED`** | **`NOT_ACCEPTED`（隔离 LAB 协议 `8/8 PASS`；无官方第三方生产授权 CA）** | 使用真实 OP-TEE S-EL0 不可导出 `LAB_ONLY` 设备密钥 + 离线自建测试 CA（`CN=HOA-LAB-ONLY-TEST-ROOT-CA-NOT-HUAWEI`）完整复现并验证两阶段匿名密钥证明协议（TEE 签名 → Privacy CA 剥离 `device_id` 签发匿名链 → 依赖方验链 + PoP 验签 + 4 项负向篡改/伪造 CA 拒绝，`8/8 PASS`）；但经官方《HarmonyOS 6.0 安全技术白皮书》与开发者文档核实，**华为不向非华为高通/第三方设备提供可被生产 AppGallery/OUCS 信任的 `CN=Huawei CBG Root CA` 证明证书签发通道**。 |
| **`APPGALLERY_DOWNLOAD_ACCEPTED`** | **`NOT_ACCEPTED`** | 唯一业务验收标准（未修改官方 AppGallery 在线下载并安装官方商业鸿蒙应用）**未达成**；严禁以本地测试 TA、自建 LAB CA、自编译 HAP、第三方商店或安卓应用冒充通过。 |

---

## 2. 专项子文档索引

1. **V9a 架构决策与上游源码清单**：[`ADR-001-V9A-TEE-ARCHITECTURE-DECISION.md`](ADR-001-V9A-TEE-ARCHITECTURE-DECISION.md)（含全部 13 个 P0 仓库精确 commit、PARTEMU/TEEzz 重托管调研、Qualcomm SM8650 `QCOMTEE`/SMCInvoke 调研、Apple VZ 头文件核验与 A/B/C 三方案决策矩阵）。
2. **华为历史骁龙平台安全架构与社区移植专项**：[`ADR-001-V9-HUAWEI-SNAPDRAGON-SECURITY.md`](ADR-001-V9-HUAWEI-SNAPDRAGON-SECURITY.md)（覆盖 Mate 50/P60 `SM8475`、P50 `SM8350`、nova 12 活力版 `SM7325`、MatePad 11 `SM8250`、`moke737/hmos2wly`、`gitee.com/ohos_port` 及未升级 HarmonyOS NEXT 原因的事实/推断严格切分）。

---

## 3. V9b 实测结果：真实 ARM64 TrustZone 安全世界构建与 3 轮冷启动验收

### 3.1 真实构建来源与可复现产物（零商业固件挂载）

构建与离线执行脚本：`tools/tee_lab/build_and_run_v9.sh` + `tools/tee_lab/v9.py`（脱敏总证据：`artifacts/adr001-v9/result.json`）：

| 组件 | 开源仓库与精确 Commit | 关键编译产物与 SHA-256（仓外 `hoa-adr001-v9-tee/bin/`） |
|---|---|---|
| **EL3 Secure Monitor** | `TrustedFirmware-A/trusted-firmware-a` @ `b6c094840059` (`v2.10.0`) | `bl1.bin` (`27,653 B`, `81029266…`), `bl2.bin` (`25,641 B`, `7fb51eab…`), `bl31.bin` (`53,356 B`, `32e30f21…`), `fip.bin` (`33,589,033 B`, `86aee4e3…`) |
| **S-EL1 TEE OS** | `OP-TEE/optee_os` @ `8f645256efc0` (`4.4.0`, `vexpress-qemu_armv8a`) | `bl32.bin` + `bl32_extra1.bin` (`487,824 B`, `2c41ab2b…`) |
| **REE OP-TEE Client** | `OP-TEE/optee_client` @ `d221676a58b3` (`4.4.0`) | `libteec.so.2.0.0` + `tee-supplicant`（持久化根 `/data/tee`） |
| **REE Linux 内核** | Debian ARM64 `6.1.0-59-arm64`（`CONFIG_TEE=m`, `CONFIG_OPTEE=m`） | `Image` (`33,021,888 B`, `e6eda408…`) + 13 个真实 `.ko` 模块 |
| **自有 S-EL0 TA** | `tools/tee_lab/ta/hoa_tee_core/`（OP-TEE `ta_dev_kit` 编译签名） | `8a3f9c20-6b41-4e7a-9c52-010203040506.ta` (`117,864 B`, `8bc361df…`) |
| **QEMU 模拟底座** | `QEMU 7.2.22` (`-machine virt,acpi=off,secure=on,gic-version=3 -nic none`) | 3 轮独立 `--network=none` 冷启动，`boot1` / `boot2` / `isolate` 全程 `rc=0` |

### 3.2 实测结果总表（`22 / 22 PASS`，零 Mock）

| 测试类别 | 实测检查项 | 结果与关键日志实证 |
|---|---|---|
| **EL3 / S-EL1 / REE 启动链** | `v9b_tfa_el3_bl1_bl2_bl31_booted_all_3`, `v9b_optee_sel1_multicore_booted_all_3`, `v9b_linux_optee_driver_and_dev_tee0_all_3`, `v9b_sel0_ta_created_on_boot1_and_boot2` | 全部 3 轮冷启动均见 TF-A `BL1/BL2/BL31 v2.10.0` → OP-TEE `4.4.0` 双核切换（`Primary CPU` + `Secondary CPU 1 switching to normal world boot`）→ Linux `optee: revision 4.4 (8f645256efc0dc66)` + `/dev/tee0` & `/dev/teepriv0` → Secure UART `I/TA: HOA V9 TA created in ARM64 S-EL0`。 |
| **CA/TA 会话与共享内存** | `v9b_teec_init_context`, `v9b_ca_ta_open_session`, `v9b_cmd_invoke_and_params`, `v9b_shared_memory_comm` | `origin=4 (TEEC_ORIGIN_TRUSTED_APP)`、`tag=0x56395445`、注册与分配共享内存（`reg=0x0 alloc=0x0`）往返校验全部通过。 |
| **S-EL0 真实密码学与篡改拒绝** | `v9b_rng_generation`, `v9b_crypto_sha256_fips`, `v9b_crypto_aes256_gcm_and_tamper_reject`, `v9b_crypto_ecc_p256_sign_verify_and_reject`, `v9b_crypto_rsa2048_pss_sign_verify_and_reject` | RNG 2×32 B 互异非零；SHA-256 精确命中 FIPS `abc` 向量；AES-256-GCM 篡改 Tag 实测返回 `0xffff3071 (TEE_ERROR_MAC_INVALID)`；ECC-P256（`64 B`）与 RSA-2048-PSS（`256 B`）篡改摘要均实测返回 `0xffff3072 (TEE_ERROR_SIGNATURE_INVALID)`。 |
| **加密安全存储与跨冷重启** | `v9b_secure_storage_encrypted_write_read`, `v9b_reboot_secure_storage_persisted`, `v9b_secure_storage_delete_verified` | Boot #1 写入秘密对象并扫描 `/data/tee` 磁盘文件确认**明文 0 出现（`plaintext_scan=0`）**；彻底关机后 Boot #2 冷重启读回 47 B 明文逐字节一致；删除后再次读取返回 `0xffff0008 (TEE_ERROR_ITEM_NOT_FOUND)`。 |
| **TEE 内部不可导出密钥生命周期** | `v9b_tee_internal_nonextractable_keygen`, `v9b_reboot_ecc_key_persisted_and_signs` | S-EL0 内生成 ECDSA-P256 持久密钥（`usage=0x30 [SIGN|VERIFY]`, `extractable=0`），跨冷重启公钥一致（`pub_match=1`）并对新摘要签名验签通过。 |
| **错误码与异常处理** | `v9b_error_and_exception_handling` | 未知命令 `0xffff000a`、错误参数 `0xffff0006`、短缓冲区 `0xffff0010`、缺失对象 `0xffff0008` 全部精确返回。 |
| **普通世界 vs 安全世界硬件隔离** | `v9b_isolation_secdram_excluded_from_nw_iomem`, `v9b_isolation_nw_devmem_secdram_blocked`, `v9b_isolation_tampered_ta_signature_rejected` | 1) `/proc/iomem`（26 行）完全不含 Secure DRAM `0x0e100000..0x0effffff`；2) Normal World 子进程通过 `/dev/mem` 直接读取 `0x0e100000` **触发真实 ARMv8 硬件同步外部中止（`SIGBUS`，`sig=7`）**；3) 对已签名 `.ta` 篡改 1 字节后尝试打开会话，OP-TEE S-EL1 `ldelf` 实测拒载（`tampered_ta_open_res=0xffff000f [TEE_ERROR_SECURITY], origin=3`），Secure UART 原文记录 `E/TC:? 0 ldelf_init_with_ldelf:152 ldelf failed with res: 0xffff000f`。 |

---

## 4. V9c：HarmonyOS TEE 接口兼容性桥接实测与已解/未解清单

### 4.1 独立兼容原型实测结果（`6 / 6 PASS`，零影响 V7b/V8b 软件 HUKS 基线）

在 `tools/tee_lab/compat/{ohos_teec_compat.[ch], ohos_huks_optee.[ch]}` 中实现了对齐商业 HarmonyOS `libteec.so` 与 `HUKS HDI` 语义的独立桥接原型，在真实 QEMU ARM64 TrustZone 中跨 Boot #1 → Cold Boot #2 实测 **6/6 PASS**：

- `v9c_ohos_teec_compat_extensions_honest`：标准 9 函数 GP Client API 透传 OP-TEE，非标扩展 `OHOS_TEEC_SendSecfile` / `OHOS_TEEC_EXT_RegisterAgent` 诚实返回 `0xffff000a (TEEC_ERROR_NOT_SUPPORTED)`。
- `v9c_ohos_huks_optee_init` / `v9c_ohos_huks_optee_aes_gcm_persist` / `v9c_ohos_huks_optee_ecc_sign_verify`：通过 HarmonyOS HUKS C 接口在真实 ARM64 S-EL0 生成持久 AES-256 与 ECC-P256 密钥，加解密/签名验签及篡改拒绝（`-25 = OHOS_HKS_ERROR_VERIFICATION_FAIL`）全部通过。
- `v9c_reboot_huks_aes_decrypt_persisted` / `v9c_reboot_huks_ecc_persisted_and_deleted`：冷重启后成功解密 Boot #1 密文（`39 B`）、复验持久 ECC 公钥并签验新摘要，删除后再次签名准确返回 `-13 (OHOS_HKS_ERROR_NOT_EXIST)`。

### 4.2 HarmonyOS 6 商业 TEE 接口「已解决 vs 未解决」矩阵

| 接口 / 组件 | 商业 HarmonyOS 6（`ALN-AL00` 审计） | 本阶段兼容状态 | 技术原因与解决边界 |
|---|---|---|---|
| **GlobalPlatform Client API 9 核心函数**（`TEEC_InitializeContext` 等） | `/system/lib64/ndk/libteec.so` & `libteec_vendor.so` | **已解决（标准 1:1 对齐）** | 国际开放标准，OP-TEE `libteec.so` 原生实现；`cadaemon` / `OHOS::TeeClient` IPC 代理层亦可按开源 `tee_tee_client` 桥接。 |
| **HUKS 普通密钥生命周期**（生成/加密/解密/签名/验签/安全存储） | `huks_service` → `libhuks_hdi_service_1.1.z.so` → `libhuks_ca_hdi.z.so` | **已解决（原型在真实 S-EL0 验证）** | 可完全由开源自有 GP TA（实验态 OP-TEE；真机态 SM8650 `QCOMTEE`/KeyMint）承载，不依赖华为 `.sec` TA。 |
| **UserAuth / PinAuth 本地强认证** | `user_auth_host` / `pin_auth_host` + `se_base_client_*.so.sec` | **局部可替代（本地软件/自有 TA 可做；华为 SE 绑定未解）** | V7c 已用官方开源 UserIAM HDI 跑通本地锁屏与密码流程；未来可迁入真实 TEE TA，但不含华为麒麟 SE 支付/硬件人脸绑定。 |
| **`tee_tzdriver` 私有 ioctl（`/dev/tc_ns_client` 1..23）& `teecd` Agent RPC** | `TEEC_EXT_RegisterAgent` / `WaitEvent` / `SendEventResponse` | **未解决（平台专有协议）** | 属于华为 iTrustee 与内核 `tzdriver` 私有通信模型；在 OP-TEE 与 SM8650 `QCOMTEE` 上应于 HDI 层直接适配标准 TEE，而非模拟 `/dev/tc_ns_client` 私有 Agent。 |
| **商业加密 `.sec` TA 加载执行**（`/vendor/bin/*.sec` 35 个 + `tee_dynamic_srv/*.so.sec` 8 个） | 华为加密签名 ELF（如 `dcm_verifier_sdk.so.sec`, `se_base_services.sec`） | **不可解决（硬件/签名根硬边界）** | 绑定麒麟 iTrustee 私有加解密加载器与华为 TA 签名根，OP-TEE 与高通 QTEE 均无法且禁止破解加载。 |
| **华为生产级 `dcm_service` + `HksAnonAttestKey` 云端验签** | `dcm_service` (SA 65866) → `dcm_verifier_sdk.so.sec` → `/v1/das/devices/anonAttestKey` → `CN=Huawei CBG Root CA` | **未解决（厂商信任根授权硬边界）** | 见下方 V9d / V9e 专项分析。 |

---

## 5. V9d：匿名密钥证明（`HksAnonAttestKey`）源码机理与隔离实验室验证

### 5.1 源码级对比：`HksAttestKey` vs `HksAnonAttestKey`（基于 `openharmony/security_huks@334b31453086`）

| 维度 | 普通密钥证明（`HksAttestKey`） | 匿名密钥证明（`HksAnonAttestKey`） |
|---|---|---|
| **核心目标** | 向验证方证明密钥在硬件 TEE 内生成，可携带设备唯一标识（`SN`/`UDID`/设备证书） | 在不向业务服务端暴露可追踪设备指纹的前提下，证明密钥源自**真实合法的硬件 TEE 设备与合法应用** |
| **上游源码两阶段链路** | `hks_core_service_key_attest.c` → `CreateAttestCertChain(isAnonAttest=false)` → 由 TEE 内部设备证明私钥直接签发证书链返回 | **Stage 1（TEE 内）**：`CreateAttestCertChain(isAnonAttest=true)` 用 TEE 硬件设备密钥签发含设备声明的初始 ECC 证明链；<br>**Stage 2（Privacy CA / DCM）**：`hks_client_service_dcm.cpp` 动态加载 `libdevice_cert_mgr_sdk.z.so` 调用 `DcmAnonymousAttestKey`（或离线池 `DcmLocalApplyAnonymousAttestKey`）→ `dcm_service` 向华为云 `/v1/das/devices/anonAttestKey` 证明本机真实性 → 云端**剥离设备唯一 ID 并重签匿名 4 级 X.509 证书链**回传调用方。 |
| **上游开源仓测试证书现状** | `dcm_certs_and_key.h` 仅内置 `CN=helloworld1` 占位开发根证书，不被任何华为生产云端信任 | `libdevice_cert_mgr_service.z.so` 与 `dcm_verifier_sdk.so.sec` 闭源，商业机锚定 `/system/etc/security/trusted_attest_root_ca.cer`（**`CN=Huawei CBG Root CA`**，RSA-4096，SHA-256 `3A:A8:1A:D7…6B:8D:A0`）。 |

### 5.2 隔离实验室实测验证（`tools/tee_lab/attest/lab_privacy_ca.py`，`8 / 8 PASS`）

使用 Boot #1 真实 ARM64 OP-TEE S-EL0 签发的 368 B `std_attest` 与 `anon_stage1` 报文（由 S-EL0 不可导出 `LAB_ONLY` 设备密钥签名）及实时 S-EL0 应用密钥 PoP 签名，在 100% 离线隔离环境中运行自建 LAB PKI（`CN=HOA-LAB-ONLY-TEST-ROOT-CA-NOT-HUAWEI` → `Device CA` / `Anon Privacy CA`），**8/8 全部通过**：

- **正向 4 项 PASS**：Stage-1 设备证书链验证通过、标准证明 S-EL0 签名及非可导出标志通过、匿名 Stage-1 S-EL0 签名通过、Stage-2 Privacy CA 剥离 `device_id_claim` 后签发的匿名叶证书（`leaf_sha256=adc1fe64…`）经依赖方验证链完整、不含设备 ID（不可关联性成立）、不含任何 `Huawei CBG` 字样、带显式 `LAB_ONLY_TEST_CREDENTIAL_NOT_HUAWEI_PROD` OID 且实时 S-EL0 PoP 验签通过。
- **负向 4 项 PASS**：错误 challenge 拒绝、伪造 Rogue CA 拒绝、篡改 Stage-1 TEE TBS 1 bit 拒绝、篡改匿名叶证书 DER 1 bit 拒绝。

---

## 6. V9e：AppGallery 商业生态合法认证可行性与 SM8650（OnePlus 12）迁移评估

### 6.1 AppGallery 商业生态合法认证结论（严谨区分阻塞层级）

结合 ADR-001-V8b 真实登录后 `hilog`、华为 2026-07 官方《HarmonyOS 6.0 安全技术白皮书》（第 30–31、75、80、85–86 页）、华为开发者文档及本阶段 V9b–V9d 实证，精确拆解 AppGallery 在线下载的**双重阻断层次**：

1. **已证实且已在实验室攻克的第一层（TEE 执行环境与普通密钥/协议能力）**：
   - 在 V9b/V9c/V9d 中，我们已经证明在非华为平台上**完全可以**通过真实 ARM64 TrustZone（实验态 OP-TEE，真机态 SM8650 `QCOMTEE`）重建硬件隔离安全世界、标准 GP Client 接口、HUKS 密钥库与两阶段匿名证明协议机制。
2. **客观不可绕过的第二层（厂商产线信任根与商务授权限制 — 决定 `APPGALLERY_DOWNLOAD_ACCEPTED = NOT_ACCEPTED`）**：
   - 商业 AppGallery（`com.huawei.hmsapp.appgallery`）的 `StoreUcsTokenManager` 强制调用 `oucs.applyCredential(credentialId="appgallery") → HksAnonAttestKey`；
   - 即使我们在客户端拥有 100% 真实的硬件 TEE（OP-TEE 或 OnePlus 12 的 Qualcomm QTEE），华为云端 OUCS 鉴权服务与 DCM 匿名证明签发服务（`/v1/das/devices/anonAttestKey`、`/v1/ds/deviceActivation/cert`、`/rms/v1/getDeviceToken`）校验的是**华为产线烧录并链向 `CN=Huawei CBG Root CA` 的硬件设备根证书与私钥**；
   - 经核查官方公开文档，华为**未向个人开发者或未经商务授权的第三方高通手机（如 OnePlus 12）开放生产可用的第三方匿名证明 CA、开发者测试证书白名单或跨厂 QTEE 信任根注册渠道**（官方生态合作仅面向签署商务协议并集成华为安全模组/CBB/独立芯片的生态设备）。
   - **因此，在严格遵守“不伪造证书、不盗用他机凭据、不篡改商业 AppGallery 二进制”红线前提下，OnePlus 12（SM8650）上运行未修改原版华为 AppGallery 在线下载微信/支付宝/QQ 等商业鸿蒙应用，受限于华为厂商产线信任根授权，当前阶段客观不可达成。**

### 6.2 Qualcomm SM8650（OnePlus 12）真机迁移技术评估

| 迁移层 | OnePlus 12（SM8650）复用方案与可行性 | 风险与限制 |
|---|---|---|
| **1. 启动链与内核基础（参考 `hmos2wly` + 本仓 V4–V7b）** | 复用 OnePlus SM8650 Linux 6.1/6.6 内核 + OpenHarmony 补丁（`binder_sender_info`、`access_tokenid`、`CODE_SIGN`、`XPM`、`EROFS`、`F2FS verity`）；吸收 `hmos2wly` 对 OnePlus `vendor_boot` v4、SHA-256 `super` LP metadata 与 `iommu.passthrough=1` 的真机踩坑经验；同步修复 V8b 发现的持久 F2FS 冷启 `fs/verity/open.c` 保留位校验。 | 严禁触碰 `abl`/`xbl`/`persist` 分区；需解决高通 RPMh/GCC/UFS 与显示/GPU（Adreno 750）驱动接入。 |
| **2. 硬件 TEE 安全世界（本仓 V9 架构抽象直接复用）** | **可行（面向本地安全能力）**：启用主线 Linux `CONFIG_TEE` + `CONFIG_QCOMTEE`（SMCInvoke/MINK IPC）或 Android KeyMint/QTEE 服务，将 V9c 的 `HUKS HDI` 抽象后端由 OP-TEE 切换为 SM8650 QTEE/KeyMint，为本地密钥库、FBE/安全存储与本地锁屏提供硬件级保护。 | **不可加载任何华为麒麟 `.sec` TA，亦不可加载华为历史骁龙机型 `.mbn` Trustlet**（OnePlus 12 `QFPROM` 熔丝仅认 OnePlus OEM 签名根）。 |
| **3. HarmonyOS 用户态与基础生态** | **可行**：系统启动链、SELinux `enforcing=1`、桌面、基础原生应用、Wi-Fi/网络、华为账号基础登录与**华为云空间（`clouddrive`，不依赖 `OUCS`/`HksAnonAttestKey`）**。 | 相机（OPLUS CamX）、调制解调器、VoLTE/5G 等外设工作量极大。 |
| **4. 商业 AppGallery 在线下载与高敏金融/DRM 服务** | **受厂商产线信任根硬阻断**：OnePlus 12 无法拥有 `CN=Huawei CBG Root CA` 产线设备根，所有强绑定 `HksAnonAttestKey` / `OUCS` / `dcm_service` / 麒麟 SE 的商业服务（含原版 AppGallery 在线下载）无法合法通过华为云端硬件证明。 | 需与项目目标方诚实对齐：真机路线须明确“可运行开源/非硬件证明绑定能力”与“原版 AppGallery 商业商店下载受厂商信任根限制”的客观边界。 |

---

## 7. 自动化复现命令与交付物清单

```bash
# 1. 一键离线复现真实 ARM64 TrustZone 构建 + 3 轮冷启动 + V9d 隔离证明评估（输出脱敏 JSON）
python3 tools/tee_lab/v9.py build-and-run

# 2. 运行 V9 专项单测与全仓回归测试
python3 -m unittest tests.test_tee_lab_v9 -v
python3 -m unittest discover -s tests
git diff --check
```

- **代码与测试**：
  - `tools/tee_lab/ta/hoa_tee_core/{include/hoa_tee_ta.h,hoa_tee_ta.c,user_ta_header_defines.h,Makefile,sub.mk}`
  - `tools/tee_lab/compat/{ohos_teec_compat.h,ohos_teec_compat.c,ohos_huks_optee.h,ohos_huks_optee.c}`
  - `tools/tee_lab/host/hoa_tee_runner.c`
  - `tools/tee_lab/attest/lab_privacy_ca.py`
  - `tools/tee_lab/{build_and_run_v9.sh,v9.py}`
  - `tests/test_tee_lab_v9.py`
- **脱敏实测证据与文档**：
  - `artifacts/adr001-v9/result.json`（`v9b=22/22 PASS`、`v9c=6/6 PASS`、`v9d_lab=8/8 PASS`、脱敏 0 泄漏）
  - `research/vm-port/ADR-001-V9A-TEE-ARCHITECTURE-DECISION.md`
  - `research/vm-port/ADR-001-V9-HUAWEI-SNAPDRAGON-SECURITY.md`
  - `research/vm-port/ADR-001-V9-TEE-REBUILD-AND-ATTESTATION.md`（本报告）
- **仓外私有编译与运行日志原件（`0700` / `0600`，零商业内容，严禁入仓）**：
  - `hoa-adr001-v9-tee/{bin/,logs/,provenance.json}`
