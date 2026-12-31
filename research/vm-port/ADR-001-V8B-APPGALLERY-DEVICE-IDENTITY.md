# ADR-001-V8b · HarmonyOS 6 AppGallery 设备身份与下载鉴权专项研究报告

> **证据范围声明**：`LAB_ONLY_NOT_DEVICE_EVIDENCE`（仅限 macOS Apple Virtualization.framework 隔离 ARM64 Lab VM，4 块商业 EROFS 镜像与第 5 块开源 HAL 覆盖盘全程只读且运行前后 SHA-256 零变动、零商业二进制修改、零宿主共享目录、零宿主 USB 直通、SELinux `enforcing=1` 原样保持、真实内核 CodeSign/XPM 原样保持、零真机触碰）。
>
> **安全与诚信声明**：本专项严格遵守 **不伪造硬件证书 / 不借用他机 SN·UDID·凭据 / 不修改商业系统或应用二进制 / 不弱化 SELinux 或 CodeSign** 红线；开源软件 HUKS 后端（`LAB_ONLY_SOFTWARE_HUKS_NON_TEE`）中 `HksCoreAttestKey` 严格保持返回 `HKS_ERROR_NOT_SUPPORTED (-4)`。
>
> **唯一业务验收标准结论**：**未达成（`NOT_ACCEPTED`）** —— 未修改官方华为应用市场（`com.huawei.hmsapp.appgallery`）在真实登录华为账号后，仍无法在线下载并安装商业上架 HarmonyOS 应用；**已通过真实登录后商业 `hilog` 逐行锁死唯一直接根因**，并严格拒绝用自编译 HAP、第三方商店或安卓应用替代验收。

---

## 1. 一句话结论

通过对未修改商业 HarmonyOS 6（`ALN-AL00 6.0.0.108(SP6C00E108R4P108)`）在隔离 ARM64 Lab VM 中执行**持久化 `/data` 双次冷启动稳定性验证**与**用户真实登录华为账号后点击应用市场「安装」微信（`C5765880207854244859`）的完整 `hilog` 实时抓取（`8.4 MiB`）**，我们获得了无可辩驳的端到端运行证据：

1. **基础设备信息完整且跨冷启动 100% 稳定**：`ohos.boot.sn`、`const.product.devUdid`（精确等于 `SHA256("HUAWEI"+"ALN-AL00"+"HOALABV8A0000001")`）、36 字符 UUID `ODID`、`productModel`、`software.version` 均正常且冷重启前后逐字节一致（`failed_get_udid_hits = 0`）。
2. **本地非 TEE 密码学、用户认证与华为账号云端登录成功**：`huawei_id_svc` 成功完成真实华为云端登录（`stAuth` / `getUserInfo` / `setAsymPublicKey`），**华为云空间（`com.huawei.hmos.clouddrive`）可正常进入并同步**；点击应用市场「安装」时，`huawei_id_svc` 亦成功调用华为云 `/oauth2/v3/silent_token`（`code:0`），生成非空 `authData.serverAuthCode` 并以 `result=0` 回调交付给应用市场（`SendAuthCode finish`）。
3. **直接且唯一的阻塞根因是「云端硬件密钥证明（Hardware TEE Attestation）」**：应用市场收到合法 `serverAuthCode` 后调用 `signInWithCode`（`hmslite.loginWithAuthCode`）换取商店会话时，所有受保护的商店写/鉴权接口（`reportDevice`、`buttonClick`、`signInWithCode`）均强制经由 `StoreUcsTokenManager → oucs.applyCredential(credentialId="appgallery") → HksAnonAttestKey` 申请**硬件 TEE 匿名设备证明凭据**。因无麒麟硬件 TEE，`HksCoreAttestKey` 如实返回 `-4 (HKS_ERROR_NOT_SUPPORTED)`，引发 `OUCS` 报错 `UcsError 631008 ("get anon attestation failed: 12000001, The feature is not support.")`，导致 `StoreUcsTokenManager: credential is empty → [AuthManager]:signInWithCode error: 2 → [AccountManager]:manualLogin signInWithCode fail: false`，最终在 UI 弹出 **`"华为账号登录异常，请稍后再试"`**。同步并行运行的 `dcm_service`（设备证书管理）亦因无硬件 TEE 在 `TEEC OpenSession` 返回 `0xffff0000` 失败。

---

## 2. 交付项一：可选持久化 `/data` F2FS 实现与关键工程发现

严格在 V8a 之上做**可选增量分层**，保留 V5b / V6b / V7a / V7b / V7c 基线与 V8a 默认纯内存 `/data` 路径 100% 不受影响：

| 组件 | 改动位置 | 行为与隔离边界 |
|---|---|---|
| 可选持久化 `/data` | `tools/vm_lab/runner_v8a_net.m`, `runner_v8a_gui.m`, `v8a.py` | 新增 `--persist-data` 与 `--reset-data`；默认仍为纯内存 `/data`。开启 `--persist-data` 时仅在仓外私有目录（`0700` / 镜像 `0600`）挂载第 6 块稀疏原生 `4,608 MiB` F2FS 读写盘（`/dev/vdf`），**5 块只读盘（4 商业 EROFS + `hal_overlay`）仍 100% RO 且前后 SHA-256 不变**。 |
| 早期 `wake_lock` 防休眠 | `tools/vm_lab/v8a_init.c` | 在 `switch_and_exec` 之前写入 `/newroot/sys/power/wake_lock`（`ADR001V8B_WAKELOCK`，实测 `rc=21`），彻底消除持久冷重启（首启 ~82 s 缩短至 ~27 s）或人工交互期间触发内核 `s2idle` 锁死。 |
| V8b 独立 HUKS RKC 持久化路径 | `tools/vm_lab/build_v8b_huks.sh` | 实测发现商业 `huks_service` 首启会执行一次性 `ProcessFileUpgrade / HksTransferFileIfNeed` 清理 `/data/service/el1/public/huks_service/maindata/`，导致重启后软件 HUKS 重新生成不匹配 RKC 引发 `OpensslAesAeadDecryptFinal fail`。新建独立仓外 V8b 产物 `libhuks_ca_hdi.z.so`（`sha256: d71aa7563f341548c4d25086aff8a7a3e997948873bac97aaf6ffea1f5c6aa1c`，`21/21` 双次离线自测全过），将软件 RKC 存放于独立子目录 `/data/service/el1/public/huks_service/rkc`，**完全不动 V7b/V7c 既有 HUKS 产物**，且 `HksCoreAttestKey` 仍严格返回 `HKS_ERROR_NOT_SUPPORTED`。 |
| 实时登录后 `hilog` 采集 | `tools/vm_lab/v8a_init.c` | Tick 3 后启动 `hilog -w start -m zlib -f v8b_post -l 4M -n 12`，每 25 s 执行 `hilog -w refresh` 并流式回传 `hvc1`，完整捕获人工登录华为账号与点击应用市场「安装」全过程（总计 `8.4 MiB` 解压日志）。 |

### 工程附带发现：持久 F2FS 冷重启上的 `fs-verity` 描述符保留位冲突

在持久化冷重启（`Attempt 9`，`persisted_boot=1`）中，发现一个独立于账号鉴权、但影响持久 `/data` 二次冷启后运行商业应用的**内核层兼容问题**：

- **现象**：首次启动（`Attempt 8`，`persisted_boot=0`）安装 `192` 个应用并加载 `.so` 时 **0 报错**；但第二次冷重启（`Attempt 9`，`persisted_boot=1`）后，`musl-ldso` 重新 `dlopen()` 持久 F2FS `/data/app/el1/bundle/public/*/libs/arm64/*.so` 时，内核 `6.6.101-erofs-v7b` 打印 **`fs-verity (vdf, inode N): Reserved bits set in descriptor`**（`220` 次命中）并返回 `-EINVAL (errno=22)`，导致 `AppGallery`（`libnetwork-filedownload-service.so` 加载失败引发 `jscrash`）、`HuaweiID` 与 `medialibrarydata` 在二次冷启后闪退。
- **根因**：商业 HarmonyOS 6 `installd` 在首启通过 `FS_IOC_ENABLE_VERITY` / `FS_IOC_ENABLE_CODE_SIGN` 落盘 F2FS verity descriptor 时写入了 HarmonyOS CodeSign 扩展字段（如 `cs_version`）；首启期间内核在内存 `inode->i_verity_info` 中持有已构建结构故可直接运行，但冷重启后首次从磁盘回读 descriptor 时，固定未改动的 `6.6.101-erofs-v7b` 中 `fs/verity/open.c` 对 `struct fsverity_descriptor::__reserved` 执行 `memchr_inv` 严格清零校验并拒绝（`-EINVAL`）。
- **处理边界**：本专项严格不修改已锁定的 V7b 内核；双次冷重启设备身份稳定性验证已由 `Attempt 8` + `Attempt 9` 完整取证，而人工登录后 AppGallery `hilog` 专项采集则在干净首次持久化会话（`--persist-data --reset-data`）中执行，彻底排除 `fs-verity` 冷启加载干扰。该发现记录供后续持久 `/data` 内核专项（V8c）参考。

---

## 3. 交付项二 & 三：运行态设备基础身份只读采集与跨冷启动稳定性验证

基于只读探针（`v8a_init.c` + `v8a.py`）对连续两次持久化冷启动（**Boot #1 `Attempt 8`** `session=8accb904290088de`、`persisted_boot=0` vs **Cold Boot #2 `Attempt 9`** `session=70fd51e2225dd2c7`、`persisted_boot=1`）实测结果对照：

### 3.1 设备基础身份参数与 API 实测表

| 项 | 来源 / 接口 | Boot #1 (`Attempt 8`, `persisted_boot=0`) | Cold Boot #2 (`Attempt 9`, `persisted_boot=1`) | 一致性与说明 |
|---|---|---|---|---|
| 序列号 `SN` | `ohos.boot.sn` / `GetSerial()` | `HOALABV8A0000001` | `HOALABV8A0000001` | **100% 一致**；纯实验占位串，非任何真机 SN |
| 设备 `UDID`（派生） | `const.product.devUdid` / `GetDevUdid()` | `D527E20866341E07A533A11290FB1959F1713D340B821CBB8F83D4266324F4A0` | `D527E20866341E07A533A11290FB1959F1713D340B821CBB8F83D4266324F4A0` | **100% 一致**；精确等于 `SHA256("HUAWEI"+"ALN-AL00"+"HOALABV8A0000001")` |
| `const.product.udid` | `param get const.product.udid` | `errNum:106`（未设置） | `errNum:106`（未设置） | 符合 OpenHarmony `libbegetutil.z.so` 标准逻辑：`GetDevUdid()` 优先读 `const.product.udid`，缺省自动回落 `const.product.devUdid` |
| 开放设备标识 `ODID` | `/data/service/el1/public/device_info_service/`（36 字符 UUID） | `odid_len=36`, `odid_fnv64=0xd3507fa816321d7` | `odid_len=36`, `odid_fnv64=0xd3507fa816321d7` | **100% 一致**（仅记录脱敏长度与 FNV-64 摘要） |
| 产品型号 `productModel` | `const.product.model` / `const.software.model` | `ALN-AL00` / `ALN-AL00` | `ALN-AL00` / `ALN-AL00` | **100% 一致**（来自只读商业分区） |
| 软件版本 `software.version` | `const.product.software.version` | `ALN-AL00 6.0.0.108(SP6C00E108R4P108)` | `ALN-AL00 6.0.0.108(SP6C00E108R4P108)` | **100% 一致** |
| 厂商 / 品牌 / 机型名 / 形态 | `manufacturer` / `brand` / `name` / `characteristics` | `HUAWEI` / `HUAWEI` / `HUAWEI Mate 60 Pro` / `phone` | `HUAWEI` / `HUAWEI` / `HUAWEI Mate 60 Pro` / `phone` | **100% 一致** |
| 定制与预装版本 | `product_cust_version` / `product_preload_version` | `ALN-AL00-CUST 6.0.0.108(C00)` / `ALN-AL00-PRELOAD 6.0.0.108(C00R4)` | 同左 | **100% 一致** |

### 3.2 身份与安全相关守护进程及持久状态对照

| 观测维度 | Boot #1 (`Attempt 8`) | Cold Boot #2 (`Attempt 9`) | 说明 |
|---|---|---|---|
| 5 块只读盘（4 EROFS + `hal_overlay`） | 全程 RO，前后 SHA-256 不变 | 全程 RO，前后 SHA-256 不变 | 零商业镜像改动 |
| 持久化 `/data`（`/dev/vdf` F2FS） | `created=true`, `4,608 MiB`, `mode=0600` | `created=false`（复用原盘）, `persisted_boot=1` | Tick 1 即 `192` 包就绪，桌面图标免重装呈现 |
| `huks_service` (SA 3510) | 存活（`pid 252`），`huks_rkc_files=6`，**`huks_decrypt_fail_hits=0`** | 存活（`pid 253`），`huks_rkc_files=6`，**`huks_decrypt_fail_hits=0`** | V8b 独立 `rkc/` 彻底消除重启 RKC 失配解密失败 |
| `deviceauth_service` (SA 4701) | 存活（`pid 567`），`devauth_files=2` | 存活（`pid 562`），`devauth_files=2` | 凭据目录持久留存 |
| `huawei_id_svc` | 存活（`pid 733`），`hwid_files=2`（登录前） | 存活（`pid 739`），`hwid_files=2`（未登录自动化态） | 人工登录后增至 `hwid_files=7` |
| `dcm_service` (SA 65866) | 存活（`pid 1726`），`dcm_files=0` | 存活（`pid 2446`），`dcm_files=0` | 因无硬件 TEE，从未成功拉取设备激活证书 |
| `cloudinterfaceauth` / `deviceinfoservice` | 均存活（`pid 3508` / `7233`） | 均存活（`pid 2367` / `4086`） | 守护进程正常 |
| `failed_get_udid_hits` | **`0`** | **`0`** | 系统 `GetDevUdid()` 无读取失败 |

> **关键勘误（破除此前对登录前 `GetSerial failed User not allow` 的误判）**：
> 反汇编商业 `libhuaweiid_features.z.so`（`0x102f98` / `0x1275c8` / `0x18c440`）证实：未登录开机日志中的 `GetSerial failed User not allow(53)` 与 `udid is empty(680)` 是华为账号模块的**隐私合规门禁**（`0x56cbb: "CouldExecuteInit LOGIN_SUCCESS"`），在用户同意登录前故意阻止读取 `SN`/`UDID`。**实测登录后 `v8b_post.007` 与 `v8b_post.008` 中 `GetSerial` 失败次数为 `0`、`CouldExecuteInit` 阻塞为 `0`**；仅 `dcm_service/GetDevUdidData` 在响应 `activation_lock/AL_SA`（`GetSocIdCert`）时触发 `9` 次 `Permission denied: caller does not have access udid permission`，与 AppGallery 登录下载无直接因果关系。

---

## 4. 交付项四 & 五：正常华为真机 vs 当前 Lab VM 对比，以及华为账号设备管理与云空间差异分析

### 4.1 正常用户华为真机 vs 当前 ARM64 Lab VM 全链路对比

| 阶段 / 子系统 | 正常用户所有华为真机（如 Mate 60 Pro） | 当前隔离 ARM64 Lab VM（V8b） | 差异根源 |
|---|---|---|---|
| **1. 基础设备身份**（`SN` / `UDID` / `ODID` / 型号 / 版本） | 工厂烧录 `oeminfo` + `const.product.devUdid` + `ODID` | 合法稳定占位 `SN` → 规范 `SHA256` `devUdid` + 持久化 UUID `ODID` + 原厂型号版本 | **已齐平（非阻塞项）** |
| **2. 硬件 TEE / `teecd` / 产线根密钥** | 麒麟 TrustZone / iTrustee + 产线烧录不可导出设备根私钥 & 硬件证书链 | 无硬件 TEE，无 `/dev/tc_ns_client` TA 环境；仅开源软件 `libhuks_ca_hdi.z.so`（非 TEE，禁伪造证明） | **根本硬件差距** |
| **3. 本地密码学 & 用户认证**（HUKS 普通加解密 / UserIAM / PIN / `deviceauth_service`） | TEE 硬件隔离实现 | OpenSSL 3.3.7 真实软件密码学 + 持久化 RKC（`huks_decrypt_fail_hits=0`） | **功能已齐平（安全等级为 `LAB_ONLY` 软件态）** |
| **4. 华为账号云端登录 & OS 账号绑定**（`huawei_id_svc`） | `stAuth` / `getUserInfo` / `setAsymPublicKey` + `osAccount 100` 绑定 + 硬件非对称验签通过 | `stAuth` / `getUserInfo` / `setAsymPublicKey` / `DataSyncServiceTask` **全部成功**，`hwid_files: 2 → 7`，`IsOsAccountVerified=1`（仅 `/oauth2/v3/silent_token` 后 `Deal verify asym failed(80)` 降级记 `25010039` 但仍放行 `serverAuthCode`） | **主登录链路已通** |
| **5. 华为云空间（`com.huawei.hmos.clouddrive`）** | 登录后自动同步云盘/图库/联系人 | **实测可用**：接收 `LOGIN_COMPLETED` → 通过标准 OAuth2 + `AuthClient` + `AAID` 鉴权 → 拉起 `CLOUDSYNC_API` / `CLOUD_FILE_SYNC`；**全程 0 次调用 `OUCS` 或 `HksAnonAttestKey`** | **云空间不依赖硬件密钥证明，故可正常使用** |
| **6. 华为账号设备注册 & `dcm_service` 设备激活证书** | `dcm_service` 调 TEE TA `dcm_verifier_sdk.so.sec` 申请 `/v1/ds/deviceActivation/cert`、`/rms/v1/getDeviceToken`，AppGallery 上报 `reportDevice` 成功 | `dcm_service` 在 `OpenSession: TEEC initial failed ffff0000` 失败（`dcm_files=0`）；AppGallery `[ReportDeviceUtil]:reportDevice fail: 2`（被 `OUCS 631008` 阻断） | **无硬件 TEE 无法通过产线证书激活与商店设备上报** |
| **7. AppGallery 商店登录与商业应用在线下载** | `StoreUcsTokenManager` → `OUCS` → `HksAnonAttestKey`（TEE 匿名证明）→ 华为云验证硬件证书链签发 UCS 凭据 → `hmslite.loginWithAuthCode` 签名成功 → 获取商业包 CDN 下载授权 & 安装 | `HksAnonAttestKey` 被软件 HUKS 如实拒绝 (`-4` / `12000001`) → `OUCS 631008` → `credential is empty` → `signInWithCode error: 2` → UI 弹窗 **`"华为账号登录异常，请稍后再试"`** | **直接且不可绕过的硬件证明硬门禁** |

### 4.2 华为账号“设备管理”注册记录说明

- 在 Lab VM 登录用户真实华为账号后，华为账号服务（`huawei_id_svc`）确实与真实华为云完成了 `stAuth`、`getUserInfo`、`setAsymPublicKey`、`opLog` 与 `35` 次 `/oauth2/v3/silent_token` 交互，并成功激活了**云空间（`com.huawei.hmos.clouddrive`）**。
- 但需要明确区分**账号会话层记录**与**硬件证书层注册**：
  - 账号会话层（`huawei_id_svc`）不强依赖 `dcm_service` 即可建立云端登录态（因此用户可在自己真机的「设置 → 华为账号 → 设备」页面核对是否出现了 `HUAWEI Mate 60 Pro` 会话条目；本仓库遵循隐私红线，不访问用户账号后台，也不保留任何账号身份信息）。
  - 硬件证书层（`dcm_service` 的 `/v1/ds/deviceActivation/cert`、`/v1/das/devices/anonDeviceCerts`、`/rms/v1/getDeviceToken`）以及 AppGallery 商店设备上报（`[ReportDeviceUtil]:reportDevice`）则**明确失败**（分别败在 `TEEC initial failed ffff0000` 与 `OUCS 631008`）。

---

## 5. 交付项六：官方设备注册 / 硬件证明机制与 AppGallery 下载鉴权完整调用链

结合商业二进制静态审计（`@hw-ae-business+account.hsp`、`@hw-ae-foundation+network-framework-default.hsp`、`libdevice_cert_mgr_service.z.so`、`libhuaweiid_features.z.so`）与 **2026-12-17 实测登录后 `v8b_post.008`（`4.21 MiB`）完整运行时日志**，还原出点击微信「安装」按钮后的逐毫秒真实执行链：

```mermaid
sequenceDiagram
    participant User as 用户（真实登录华为账号）
    participant AG as AppGallery (uid 20020014)
    participant HWID as huawei_id_svc (HWID_SA)
    participant CloudID as 华为账号云 (/oauth2/v3/silent_token)
    participant OUCS as OUCS SDK (AppAuth)
    participant HUKS as huks_service (软件非TEE)
    participant DCM as dcm_service (SA 65866)

    User->>AG: 点击「微信 (C5765880207854244859)」安装
    AG->>HWID: AuthorizeTask (OnSignIn / authorize request)
    HWID->>CloudID: POST /oauth2/v3/silent_token
    CloudID-->>HWID: code:0 (SilentToken resultCode 0, serverAuthCode 非空)
    Note over HWID: Deal verify asym failed(80) -> errorCode=25010039<br/>但仍继续 SetIdsRelationship 并交付 authCode
    HWID-->>AG: CallOnResult success / result=0 / SendAuthCode finish

    AG->>AG: AuthManager.signInWithCode (hmslite.loginWithAuthCode)
    AG->>OUCS: StoreUcsTokenManager -> oucs.applyCredential(credentialId="appgallery")
    OUCS->>HUKS: HksAnonAttestKey -> HksIpcServiceAttestKey -> HksCoreAttestKey
    HUKS-->>OUCS: -4 (HKS_ERROR_NOT_SUPPORTED / 12000001 "The feature is not support.")
    OUCS-->>AG: UcsError {"code":631008, "msg":"get anon attestation failed: 12000001"}
    AG->>AG: [StoreUcsTokenManager]: credential is empty
    AG->>AG: [AuthManager]: signInWithCode error: 2
    AG->>AG: [AccountManager]: manualLogin signInWithCode fail: false
    AG-->>User: Toast: "华为账号登录异常，请稍后再试"

    Note over DCM: 并行链路：dcm_service 调用 TEE TA dcm_verifier_sdk.so.sec<br/>OpenSession -> TEEC initial failed ffff0000 -> GetDeviceToken ret=-65536
```

### 实测脱敏关键日志摘录（源自仓外 `gui-v8b-postlogin-extracted/v8b_post.008.20261217-182932.txt`）

1. **阶段 A — `huawei_id_svc` 成功向 AppGallery 交付 `serverAuthCode`（`#57807..#58143`）**：
   ```text
   huawei_id_svc/HWID_SA_CORE: begin execute hwidtask:AuthorizeTask, id:2094
   huawei_id_svc/HWID_SA_055:  InitReqParmsFromClientCfg apiPath=/oauth2/v3/silent_token
   huawei_id_svc/HWID_SA_055:  Request end apiPath=/oauth2*********t_token, code:0
   huawei_id_svc/HWID_SA_055:  SilentToken resultCode 0
   huawei_id_svc/HWID_SA_055:  Deal verify asym failed(80)  [errorCode=25010039]
   huawei_id_svc/HWID_SA_055:  authData.serverAuthCode : no****pty
   huawei_id_svc/HWID_SA_055:  CallOnResult onResult success
   huawei_id_svc/HWID_SA_055:  OperationDot, requestType: 2, apiName: auth*****tion, result: 0
   huawei_id_svc/HWID_SA_055:  exit ExecuteRequest, result= 0
   huawei_id_svc/HWID_SA_055:  SendAuthCode finish
   huawei_id_svc/HWID_SA_CORE: end execute hwidtask:SetIdsRelationship, id:2106
   ```

2. **阶段 B — AppGallery 全部商店鉴权请求被 `OUCS 631008`（`HksAnonAttestKey` 硬件证明缺失）直接截断（`#43252..#43270` & `#58152..#58200`）**：
   ```text
   huks_service/HUKS_LAB:           HksCoreAttestKey: LAB_ONLY software HUKS refuses AttestKey (no hardware TEE)
   com.huawei.hmsapp.appgallery/HUKS: HksAnonAttestKey -> 12000001
   com.huawei.hmsapp.appgallery/OUCS: [APPAUTH]--[ERROR] apply credential failed. code:631008 msg:get anon attestation failed: 12000001, The feature is not support.
   com.huawei.hmsapp.appgallery/OUCS: [APPAUTH]--[ERROR] oucs.applyCredential failed, credentialId:appgallery, serviceName:com.huawei.hmsapp.appgallery
   com.huawei.hmsapp.appgallery/OUCS: [APPAUTH]--[ERROR] UcsError: [code : 631008] [msg : get anon attestation failed: 12000001, The feature is not support.]
   com.huawei.hmsapp.appgallery/AG/AppGallery: [StoreUcsTokenManager]:updateCredential error {"code":631008,"name":"UcsError"}
   com.huawei.hmsapp.appgallery/AG/AppGallery: [StoreUcsTokenManager]:credential is empty
   com.huawei.hmsapp.appgallery/AG/AppGallery: [AuthManager]:signInWithCode error: 2
   com.huawei.hmsapp.appgallery/AG/AppGallery: [AccountManager]:manualLogin signInWithCode fail: false
   ```
   同样因 `UcsError 631008` 在客户端返回本地错误码 `2` 的关联接口：
   - `[ReportDeviceUtil]:reportDevice fail: 2`（应用市场设备上报）
   - `[OperateRepStoreRequest]:buttonClick report fail, err data:2, detailId:app|C5765880207854244859`（点击安装上报）
   - 登录后全局 `OUCS 631008` 统计（`v8b_post.007` + `v8b_post.008` 共 `49` 次）：`com.huawei.hmsapp.appgallery` (`appgallery` 15 次 / `eryService` 9 次)、`com.huawei.hms.huaweiid` (11 次)、`com.huawei.hms.accountglobalservice` (4 次)、`inputmethod` (4 次)、`asde.panel` (2 次)、`intelligent` (2 次)、`comment.ohos` (1 次)。

3. **阶段 C — 并行次级观测（明确区分主因与非主因）**：
   - **`dcm_service` / `trusted_ring_service` 硬件 TEE 拒绝**：`OpenSession: TEEC initial failed ffff0000` → `DcmServiceAttestIds: Failed to invoke ta in sa` → `DcmServiceGetIdAttestation: Get DcmServiceDeviceToken error, ret = -65536`。这证实即使假设客户端强行拼装伪造密钥证明，华为云端 `/v1/das/devices/anonAttestKey`、`/v1/ds/deviceActivation/cert`、`/rms/v1/getDeviceToken` 仍需验证**产线烧录的华为硬件根证书链**，无硬件 TEE 的第三方设备/VM 在密码学上不可通过云端验签。
   - **`BRID` 反作弊风险检测 (`com.huawei.hmos.brid`)**：`[DeviceRiskUtils]:detectCheatingRisk failed:{"code":1012500001}`（36 次），精确日志原因为 `com.huawei.hmos.brid/Security_BRID_Service: cant call BRID while OOBE not agreed`（因桌面直进模式跳过了商业 OOBE 协议勾选写入）。该项为非阻塞背景风控项，不影响进入商店、不阻断 `AuthorizeTask` 下发 `serverAuthCode`。

---

## 6. 交付项七：四类假设清晰归类判定表

| 假设分类 | 判定结论 | 实测硬证据 |
|---|---|---|
| **1. 设备基础信息缺失**（`SN` / `UDID` / `ODID` / `productModel` / `software.version`） | **已排除（`PASS`）** | 全部基础参数与 `GetDevUdid()` / `ODID` 完整有效且跨冷重启 100% 稳定（`failed_get_udid_hits=0`）；登录后 `GetSerial` 失败为 `0`；AppGallery 正常拉取国区真机商店内容与微信详情。 |
| **2. 本地非 TEE `huks_service` / `deviceauth_service` / `UserIAM` 初始化不完整** | **已排除（`PASS`）** | `huks_service`（独立 `rkc/` 持久化，`huks_decrypt_fail_hits=0`）、`user_auth_host`、`pin_auth_host`、`deviceauth_service` 跨冷启动全部稳定，可正常支撑华为账号本地加解密与云空间运行。 |
| **3. 账号会话 / `huawei_id_svc` / `osAccount` 失败** | **已排除主账号层（主登录 `PASS`，商店会话交换受阻于第 4 类）** | 用户真实华为账号成功绑定 `osAccount 100`（`IsOsAccountVerified=1`），**云空间可用**；`huawei_id_svc` 成功调用 `/oauth2/v3/silent_token`（`code:0`）并以 `result=0` 向 AppGallery 交付非空 `serverAuthCode`。 |
| **4. 云端硬件设备证明 / 硬件 TEE 证书链**（`HksAnonAttestKey` / `OUCS` / `dcm_service`） | **直接主根因（`PRIMARY_BLOCKER`）** | `StoreUcsTokenManager` 申请 `OUCS` 凭据调用 `HksAnonAttestKey` → 无硬件 TEE 返回 `12000001` → `UcsError 631008` → `credential is empty` → `signInWithCode error: 2` → UI 弹出 `"华为账号登录异常，请稍后再试"`；并行 `dcm_service` 在 `TEEC OpenSession 0xffff0000` 失败。 |

---

## 7. 交付项八：社区移植项目横向对照与 OnePlus 12 (SM8650) 工程启示

### 7.1 社区非华为硬件 HarmonyOS 6 移植现状对照

- **`RryanLyu`（OnePlus Ace 5 / SM8650 移植 HarmonyOS 6）**：公开进展实现了显示与 GPU 启动，但明确无可用 Wi-Fi / 完整 HMS / AppGallery 日用能力，同样受限于非华为硬件无麒麟 TEE 与产线密钥体系。
- **`Dev裴月笙` / `AnyHarmonyOSNext`（Xiaomi Pad 6S Pro / SM8550 移植 HarmonyOS NEXT/6）**：公开资料明确指出非华为高通平台无法对接麒麟 iTrustee TEE，华为账号深度服务与官方 AppGallery 云端鉴权/在线下载无法打通。
- **本专项独有贡献**：首次在零商业二进制修改、SELinux `enforcing=1` 条件下，用真实登录后商业 `hilog` 精确区分了**“华为账号 + 云空间（不依赖 `OUCS`/`HksAnonAttestKey`，可通）”**与**“AppGallery 商店下载鉴权（强制 `StoreUcsTokenManager → OUCS → HksAnonAttestKey`，必败于 `UcsError 631008`）”**的准确分界线。

### 7.2 验收结论与后续诚实边界

- **唯一业务验收标准判定**：**`NOT_ACCEPTED`（未达成）**。未修改商业 AppGallery 在无华为硬件 TEE / 产线设备根证书链的非华为设备（无论是 ARM64 Lab VM 还是未来的 OnePlus 12 / SM8650 真机）上，**无法通过官方 `OUCS` + `HksAnonAttestKey` 硬件证明闭环在线下载商业上架应用**。
- **严格守住底线**：绝不伪造硬件证明证书、绝不窃取/借用他机 SN/UDID/硬件密钥、绝不篡改商业系统或应用市场二进制、绝不以自编译 HAP / 第三方应用商店 / 安卓应用冒充通过验收。
- **对 OnePlus 12 (SM8650) 长期规划的直接意义**：在投入真机内核/BSP/GPU/Wi-Fi 适配前，本专项已经提前、零风险地证清了**非华为硬件日用 HarmonyOS 6 商业生态的客观密码学天花板**：
  - **可完整复用并可行的能力**：系统启动链、SELinux `enforcing=1`、内核 CodeSign/XPM、本地 HUKS/UserIAM、桌面与原生基础应用、网络、华为账号基础登录与云空间（`clouddrive`）。
  - **客观受限于华为产线硬件信任根的能力**：官方 AppGallery 在线商业应用下载鉴权（`OUCS 631008`）、`dcm_service` 设备激活证书（`TEEC 0xffff0000`）、以及所有强依赖 `HksAnonAttestKey` / 麒麟 TEE TA 的商业金融/版权/DRM/账号高敏服务。

---

## 8. 证据与复现清单

- **仓内代码与测试**：
  - `tools/vm_lab/build_v8b_huks.sh`（独立 V8b 软件 HUKS 持久化 RKC 构建脚本，不碰 V7b/V7c）
  - `tools/vm_lab/{v8a_init.c,runner_v8a_net.m,runner_v8a_gui.m,v8a.py}`（可选 `--persist-data` / `--reset-data`、早期 `ADR001V8B_WAKELOCK`、只读设备身份探针、登录后 `v8b_post` `hilog` 采集）
  - `tests/test_vm_lab_v8a.py`（V8a + V8b 解析与边界单测）
- **仓内脱敏实测 JSON**：
  - `artifacts/adr001-v8a/attempts/attempt-8.json`（Boot #1，`persisted_boot=0`，`79/80`，`192` 包，identity 完整采集，`huks_decrypt_fail_hits=0`）
  - `artifacts/adr001-v8a/attempts/attempt-9.json`（Cold Boot #2，`persisted_boot=1`，`75/80`，SN/UDID/ODID/model/version/RKC 100% 稳定，并如实记录 `fs-verity` 冷启描述符冲突）
- **仓外私有原件（`0700` / `0600`，严禁入仓）**：
  - 独立 V8b HUKS 产物：`hoa-adr001-v8b-huks/libhuks_ca_hdi.z.so`（`d71aa7563f341548c4d25086aff8a7a3e997948873bac97aaf6ffea1f5c6aa1c`）
  - 持久化 F2FS 验证原件：`hoa-adr001-v8a-raw/attempt-{8,9}/`
  - 真实登录后 AppGallery `hilog` 采集原件：`hoa-adr001-v8a-raw/gui-v8b-postlogin-extracted/`（`hilog.000..006` + `v8b_post.007..009`，含用户敏感会话日志，仅留仓外并严禁入仓或输出未脱敏内容）
