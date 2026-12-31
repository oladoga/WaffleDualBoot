<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="WaffleDualBoot">
</p>

<h1 align="center">WaffleDualBoot — SM8650 双系统移植研究</h1>

<p align="center">
  <b>独立、非官方的技术研究仓库</b>，面向 <b>OnePlus 12（<code>CPH2581</code> / <code>waffle</code>，高通 SM8650）</b>开展裸机持久化双系统移植研究：兼容目标 <b>HarmonyOS 7.0.0.111</b> 与原厂 <b>Android 16</b> 共享同一份打补丁的 Linux <code>6.1.157</code> GKI 内核、每次启动二选一，两端均有 <code>SELinux Enforcing=1</code> 实机记录，并配套开源 SM8650 HAL 桥接层。文中提及的系统与产品名称仅用于说明兼容对象。
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <a href="#重要警示与免责声明">警示与免责</a> ·
  <a href="#双系统启动路径总览">启动路径</a> ·
  <a href="#核心技术事实">核心事实</a> ·
  <a href="#硬件与子系统状态">实测状态</a> ·
  <a href="#受限项未适配项与非目标">边界与非目标</a> ·
  <a href="#离线验证">离线验证</a> ·
  <a href="docs/BUILD-SM8650-HMOS7.zh.md">构建指南</a> ·
  <a href="docs/PORTING-PLAYBOOK.zh.md">移植排坑手册</a> ·
  <a href="docs/AI-PORTING-GUIDE.zh.md">AI 适配速查库</a> ·
  <a href="ARCHITECTURE.md">架构与导航</a>
</p>

> **实测机型与代号说明（`waffle`）。** 本仓库所有真机记录均来自**同一台实体一加 12**（实测型号 **`CPH2581`**，平台 **`SM8650`**，一加内部设备代号 **`waffle`**）。保留 `waffle` 仅用于硬件检索与消歧，**与华为或任何官方项目无隶属关系**。**其他 SM8650 机型未经测试，不能直接套用。**

---

## 重要警示与免责声明

> **严重警示 —— 首次置备会破坏原厂分区与用户数据（绝非无损）**
>
> 请**切勿**将本方案误解为“无损双系统”或“不动 Android 用户数据”。如 [TASKS.md](TASKS.md)（`v42` 首次置备）所记录：建立持久化双系统存储时，**重划了 UFS `sda` GPT 分区表，缩小并清空了 Android `userdata`（`sda14` 缩至 `375.83 GiB` 且头尾超级块清零），执行了 `fastboot erase metadata`，新建了独立 `80 GiB` F2FS `hmos_data`（`sda15`）分区，并将 `boot_b`（`192 MiB`）替换为本地自签 AVB 2.0 `SHA256_RSA4096` 镜像**（仅 `sda1..sda13` 含 `super` 保持未改）。
>
> 只有在首次置备**完成之后**，日常双系统切换才通过 `hmos_data` 上的 `HBO1` 一次性令牌完成，不再触碰 `misc`、`boot_b`、GPT 或 Android `userdata`。严禁混淆“首次置备”与“日常切换”。

- **工程研究记录，非刷机教程或已发布成品。** 本仓库用于记录移植研究、开源适配代码与离线测试，**不提供傻瓜式刷机教程，也不提供刷机技术支持**。
- **独立非官方声明与商标归属。** 本仓库为独立、非官方的技术研究项目，**与华为技术有限公司（Huawei）、开放原子开源基金会（OpenAtom）、一加（OnePlus）/ OPPO、高通（Qualcomm）均无关联、背书或赞助关系**。文中提及的 `HarmonyOS`、`HUAWEI`、`AppGallery`、`Android`、`OnePlus`、`Snapdragon`、`Adreno` 等均为各自权利人的商标，仅用于说明兼容对象。研究目的**不改变**相应开源许可证的条款与义务。
- **不分发商业固件或私密凭据；权利边界。** 本仓库不包含、也不再分发任何商业固件镜像、设备镜像、闭源驱动库、原厂分区备份、设备证书或私钥。本仓库的开源许可仅适用于仓库内公开跟踪的代码与文档，**不授予**商业固件、商标或第三方服务的使用权。设备所有权、公开可下载或文件哈希一致本身均**不构成**跨设备使用、反向工程、修改或再分发的授权。请仅在相应许可或适用法律允许的范围内使用仓外商业物料，严禁放入 Git 或上传商业物料、证书及认证信息；若无法确认权限，请仅运行无需固件的[离线验证](#离线验证)测试。权利人手机/平板软件许可条款的公开入口可参考[华为终端软件许可协议（EULA）](https://consumer.huawei.com/cn/legal/software-license/eula/)，具体权利义务以相应软件版本与地区的实际协议及适用法律为准，该网页**不构成**对本项目的授权。
- **保留第三方许可。** 仓库内并非所有内容均为原创；各文件及嵌入模板原有的开源许可与版权声明（含 `Apache-2.0`、`GPL-2.0`、`GPL-2.0-only`、`GPL-2.0-or-later`）均原样保留、不变更授权。详见 [LICENSE](LICENSE)、[LICENSE-GPL-2.0](LICENSE-GPL-2.0) 与 [THIRD_PARTY.md](THIRD_PARTY.md)。
- **不绕过签名与云端证明。** 本项目**不**绕过、伪造或重放代码签名、授权校验或华为云端设备证明（`TSMS` / `PAF`）。
- **解锁、分区、数据、变砖、发热、保修与安全风险。** 解锁 Bootloader、重划分区、清空 `userdata`/`metadata`、刷写自签 `boot_b` 存在**不可逆数据丢失、变砖（含高通 `900E` crashdump）、电池与发热隐患、保修失效及安全边界变化**等真实风险。
- **禁止用于主力机、金融支付或紧急通信。** 本研究方案**不适合**作为日常主力机使用，请勿用于银行/支付凭据、高敏秘密存储或依赖可靠性的紧急呼叫/紧急通信。
- **显式安全边界披露。** 相较锁定状态的原厂手机，本方案依赖**已解锁 Bootloader（`orange` Verified Boot 状态）**、**纯软件实现的 HUKS / UserIAM**（非硬件 TEE / 安全芯片）、鸿蒙启动命令行开启 **`buildvariant=user developer_mode=1`**（用于 `/proc/dsmm/developer` 与 `hdcd`），以及加载**定制 SELinux CIL 策略覆盖**（`v43_hmos7_sm8650.cil`）。详见 [SECURITY.md](SECURITY.md) 与 [SAFETY.md](SAFETY.md)。
- **法律允许范围内无担保与免责。** 本仓库内容按**“现状（AS IS）”**提供，在适用法律允许的最大范围内不作任何明示或默示担保，作者不对任何直接或间接损失承担责任。

---

## 双系统启动路径总览

两个系统共享 `boot_b` 上**同一份打补丁的 Linux `6.1.157` GKI 内核**，每次开机在 PID 1 阶段二选一：

```text
  [ boot_b：同一份打补丁 Linux 6.1.157 GKI 内核 + 内嵌 Initramfs ]
                                   |
                                   v
                   PID 1：/sbin/hb_v42_select
      +----------------------------+----------------------------+
      |                                                         |
  prod_android（直启变体）、                          prod_menu（hoa.next=hb-v42，
  非正常模式（recovery/charger/                       已解锁 _b 槽 normal/reboot）
  ffbm）、非 _b 槽、未解锁，或                                  |
  enforcing=0 / selinux=0 冲突                                  v
      |                                               /sbin/hb_v42_run
      |                                   1) 若 hmos_data (sda15) 存在 HBO1 令牌，
      |                                      启动前校验并原子删除（一次性消费）
      |                                   2) 否则显示 5 秒 OLED 菜单（默认 Android）
      |                                      +--------+------------------+
      |                                      |                           |
      +------------------+-------------------+                           |
                         |（5 秒超时或选 Android）              （手选鸿蒙或 HBO1
                         v                                       target=harmony）
             原厂 Android 16 /init                                       |
          （加密 sda14 userdata，                                        v
            SELinux Enforcing=1）                        HarmonyOS 7 自身 /system/bin/init
                                                         作为裸机 PID 1 启动
                                                           + androidd / Halium
                                                             （复用部分 Android vendor HAL）
                                                           + sda15 80 GiB F2FS hmos_data
                                                           + SELinux Enforcing=1
                                                             （+ v43_hmos7_sm8650.cil）
```

---

## 核心技术事实

每条事实均区分证据来源：
- **`[repo]`** —— 可由本仓库源码、构建守卫或离线测试核验。
- **`[device]`** —— 记录于 [TASKS.md](TASKS.md) 中一台实体一加 12（`CPH2581` / `waffle`）的实机日志；不保证在他人设备上自动成立。

1. **同一份打补丁 Linux `6.1.157` GKI 内核（`[repo]` + `[device]`）。** Android 16 与 HarmonyOS 7 启动完全相同的打补丁 `6.1.157` 内核段（`v38`–`v43r28` 裸内核 SHA-256 `17f60ee4…` 不变），以便原厂一加 12 的 `vendor_boot` / `vendor_dlkm` / `system_dlkm` `.ko` 在 `CFI_CLANG=y` + `BTF=y` 下正常加载。
   - **准确说明 KMI 校验范围：** [verify_sm8650_kmi.py](tools/sm8650_port/verify_sm8650_kmi.py) 仅校验**编译出的 Binder（`qcom`/`oplus` traceiter 与 binder 导出）及 `dma_buf_*` CRC 子集 + 9 项结构体布局指标**（`--mode compile` 面向 `6.1.141` `b2696d4a`，`--mode static` 做静态不变量检查），**并不承诺 `vmlinux.symvers` 逐字节相同**。`6.1.157` 全量 `vmlinux.symvers` / `Module.symvers` 比对位于依赖仓外内核源码的 [build_sm8650_157_gki_cfi_image.py](tools/sm8650_port/build_sm8650_157_gki_cfi_image.py)（`--mode build`）。
2. **双系统选择路径与首次置备严格区分（`[repo]` + `[device]`）。** `prod_menu`（带 `hoa.next=hb-v42`）在 5 秒 OLED 菜单后默认进入 Android 16；`prod_android`（不含 `hoa.next`）是直启 Android 的变体。完成破坏性的 `v42` 首次置备后，日常切换通过 `hmos_data` 上的 `HBO1` 一次性令牌（`vendor/harmonyboot/next_boot`，CRC32 校验并在交接前原子删除）完成。
3. **HarmonyOS 7 作为裸机 PID 1 运行并复用部分 Android HAL（`[device]`）。** 进入鸿蒙分支后，系统直接运行 HarmonyOS 7 自己的 `/system/bin/init` 作为 PID 1（而非 Android App 沙箱），同时通过 `androidd`/Halium 复用部分一加 12 Android vendor HAL（合成器、GPU、ISP、音频 PAL/AGM、传感器、蓝牙、GNSS、RIL）。
4. **`SELinux Enforcing=1`：构建守卫与双端实机记录分开表述（`[repo]` + `[device]`）。**
   - **打包期与 PID-1 守卫（`[repo]`）：** [build_v43.py](tools/sm8650_port/harmonyboot/build_v43.py)（`_pack_v43`）与 [build_v42.py](tools/sm8650_port/harmonyboot/build_v42.py)（`_pack`）拒绝内核命令行出现 `enforcing=` 或 `selinux=`；[hb_v42_select.c](tools/sm8650_port/harmonyboot/hb_v42_select.c)（`choose()`）遇 `enforcing=0` / `selinux=0` 直接按 `conflict` 回落 Android `/init`。
   - **双端真机记录（`[device]`）：** [TASKS.md](TASKS.md) 分别记录了 Android 16（如 `v42r2`、`v43r15`、`v43r18`、`v43r19`、`v43r23`）与 HarmonyOS 7（如 `v43r15`–`v43r28`，配合最小定制策略 [v43_hmos7_sm8650.cil](tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil)）的 `Enforcing` 实测。这里维持的是强制访问控制开启状态，**不等价于“安全不降级”**（定制 CIL、`developer_mode=1`、软件 HUKS 与解锁 Bootloader 均存在真实安全折衷）。
5. **内核 CodeSign / XPM / `fs-verity` 与应用/OTA/设备云证明分开表述（`[repo]` + `[device]`）。** 内核保留 `CONFIG_SECURITY_CODE_SIGN=y`、`CONFIG_SECURITY_XPM=y` 与 `fs-verity` 属于本地可执行文件/包完整性验签边界，**与**华为应用市场、OTA 及设备云端硬件证明（`TSMS` + `PAF` DICE/RPMB DHA）完全是两回事；后者受外部厂商门禁限制且本项目绝不绕过。

---

## 证据口径

代码存在、静态分析、单元测试与 lab 预演**绝不**写成真机已验证：

| 状态口径 | 准确含义 |
|---|---|
| **已验证** | 已在实体一加 12（`CPH2581` / `waffle`）实机运行，证据记录于 [TASKS.md](TASKS.md) 对应版本条目。 |
| **部分验证** | 仅部分子路径或 `diag` 探针在真机通过，真实端到端日用路径尚未验证。 |
| **未适配 / 未测试** | 尚未针对 SM8650 适配，或仅完成离线构建/单测而未在真机端到端验证（并非永久非目标）。 |
| **受限 / 阻塞** | 受外部厂商门禁（如云端硬件证明）限制，仓库内在不做禁止绕过的前提下无法解决。 |
| **非目标** | 明确超出项目边界，绝不实现。 |

---

## 硬件与子系统状态

> **跨版本证据说明。** 下表各行绑定的是 [TASKS.md](TASKS.md) 中不同版本的实机记录（一加 12 `CPH2581` / `waffle`，HarmonyOS `7.0.0.111(SP10)` + Android 16，共享 `6.1.157` GKI 内核，`SELinux Enforcing=1`），**并非在同一版本上完成的单次全量回归**。

| 子系统 | 状态 | 已记录的真机证据（绑定 `TASKS.md` 版本） | 未验证范围与剩余缺口 |
|---|---|---|---|
| **双系统引导与切换** | **已验证** | 5 秒 `HarmonyBoot` 菜单默认冷启原厂 Android 16（`v42r2`、`v43`、`v43r15`、`v43r18`、`v43r19`、`v43r23`）；`v43r28` 经 `HBO1` 一次性令牌冷启持久化 `boot_b` 鸿蒙 7 并复核 `hdc` 与 `bm get -u`；`prod_android` 直启变体；约 20 s 优雅停 MPSS 进 Fastboot（`v43r15`–`v43r27`）；`/vendor/bin/hoa_reboot_os.sh`（`v43r24`–`v43r28`） | 首次置备具破坏性（`v42`）；未 root Android 16 下 `HarmonySwitch` 无法直写 `sda15`；不兼容 Android 大版本 OTA |
| **屏幕、120 Hz 与 HDR** | **已验证** | `1440×3168` 560 DPI、10-bit 硬件 HDR 与每图层 SDR 压暗、`tcs3720` 自动亮度、`DisplayEngine` 色彩/色温/护眼（`v43r20`–`v43r23`）；`v43r27` 4 秒重负载 `hitrace` `453` 活跃 `crtc_commit:215` 帧，`p99 = 8.49 ms`、`0` 帧 `> 16.67 ms` | `v43r27` 为 4 秒手势采样（非长时间温控/续航烤机）；户外 HBM 上限微调；通话贴耳息屏 |
| **GPU 与渲染** | **已验证** | Adreno 750 Vulkan 1.3 + OpenCL 3.0 + EGL（`libhybris`）、持久化 `VkPipelineCache`、天气 3D 10/10 冷启与系统更新（OUC）视频检查零崩溃（`v43r20`–`v43r26`）；修复 `9.46 GB` DMA-BUF 泄漏（`IonTotalUsed ~170 MB`）、三进程合成链 RT 调优（`hoa_rt_tune`）与 SM8650 `cpuset` 锁核（`v43r27`） | 更广泛三方 3D/游戏应用兼容性未全面验证 |
| **音频、麦克风与小艺** | **已验证** | 扬声器→麦克风双工声学回环 `+52.3 dB` 与 `audio_host` CIL 修复（`v43r16`）；双 TFA9874 外放、WCD939x 麦克风 `+15.6 dB` 校准、录音机、小艺实时通话及长按电源键 5ch 独立识别通路（`v43r17`–`v43r18`） | 实体卡蜂窝通话语音通路；蓝牙 TWS / Type-C 耳机热切换与边界场景 |
| **相机与硬件视频（Iris3）** | **已验证** | 四摄 Spectra ISP 出帧（`v43r7`）；后置三摄平滑 ISP 变焦（`0.6x / 1x / 3.5x–10x`）、正立后置拍照（`3072×4096`）、Iris3 V4L2（`/dev/video32` 解码 & `/dev/video33` 编码）**1080p30 HEVC MP4** 录制与图库回放（`v43r19`）；前摄镜像自拍（`lcam002`）、预闪与手电筒（`v43r24`–`v43r26`）；浏览器在线视频播放零崩溃（`v43r20`–`v43r23`） | 更高帧率模式、其他未测编解码、4K HDR 解码色彩映射、控制中心录屏端到端、暗光闪光灯微调与三方视频通话未验证 |
| **Wi-Fi 7 与网络** | **已验证** | WCN7850 `wlan0` Wi-Fi 7 扫描、连网、网页浏览与休眠唤醒重连（`v42r2`、`v43r2`、`v43r4`、`v43r6`、`v43r8`） | 个人热点（AP 模式）与 Wi-Fi/5G 切换 |
| **传感器、灯效与马达** | **已验证** | ADSP QSH 20 路传感器（`SENSOR_PROBE_PASS`，`v43r15`）及 `tcs3720` 自动亮度实测（`v43r20`–`v43r23`）；Light V1.0 3 路灯效（`v43r15`）；PM8550B 130 Hz 线性马达（`v43`） | 拿起亮屏/翻转静音/通话贴耳等手势抽检 |
| **USB（`hdc`）、电池与温控** | **已验证** | 生产态 USB `0x12D1:0x5000` 官方 `hdc`（`uid=2000`、`hdc shell`、`uitest`、`bm get -u`、`hdc target boot -bootloader`，`v43r15`、`v43r19`、`v43r28`）；SuperVOOC 遥测 V2.0（`v43r8`）；SM8650 温控热区映射（`v43r15`，11+ 分钟零误关机） | USB MTP 文件传输端到端（`usbfn_mtp_ffs` 仅 `v43r9` 离线构建，未真机验证）；100W 快充实测与 8 小时拔线深睡耗电 |
| **蓝牙 5.4** | **部分验证** | WCN7850 BT 5.4 `STATE_BLE_ON`、被动 BLE 扫描（`330`/`242` 条广播）、无配对耳机下的零 CFI `a2dp_host` 探针（`v43r6`、`v43r15`） | **经典蓝牙配对与实连 TWS 耳机 A2DP / AVRCP / HFP 音频未验证** |
| **GNSS 与定位** | **部分验证** | MPSS 硬件 GNSS V2.0 室内 NMEA（`$GPGSV`、`max_svs=3`、`28.6 dB-Hz`、`fixes=0`）及 UTC 注入（`v43r4`、`v43r5`、`v43r15`）；Wi-Fi 定位基础设施与 `msdp` 修复（`v43r2`） | **户外 3D 定位解算、冷启 TTFF 与移动导航轨迹未验证** |
| **NFC 与红外遥控** | **部分验证** | 仅 `v43r15` `diag` 探针：NXP SN220 NFC V1.1 NCI `CORE_RESET_RSP`（`40:00:01`）与红外 V1.0 载波范围查询（`20000..60000 Hz`） | **实体 NFC 读卡/模拟卡与真实家电红外控制未验证** |
| **蜂窝通信（5G / QMI）** | **部分验证** | `v43r15` `diag` 探针：`riladapter_host` V1.5 + `hoa_ril_bridge` 7 大 QMI 服务在线（`svc_mask=127`）及无卡 5G NR 信号（`-94 dBm`）；拨号/短信/QMAP `rmnet_data0` 代码已实现（`v43r10`–`v43r11`） | **插实体 SIM 卡通话、短信、5G 上网数据与 VoLTE/VoNR IMS 未验证** |
| **锁屏与生物识别** | **部分验证** | 软件 `huks_service`、`user_auth_host` V4.1（`v43`）、`pin_auth_host` V3.0 `diag` 探针（`v43r15`） | 跨重启 BFU→AFU 锁屏密码闭环未验；**屏下光学指纹尚未适配**（待办，非永久非目标） |
| **应用生态与兼容层** | **部分验证** | 系统预装应用可运行（`v43`–`v43r28`），内核 CodeSign / XPM / `fs-verity` 验签保留 | **AppGallery 在线下载受云端 `TSMS`/`PAF` 限制（受限/阻塞）**；**ANCO / 卓易通尚未适配**；不承诺任意本地 `.hap` 全通 |

---

## 受限项、未适配项与非目标

1. **外部受限 / 阻塞 —— 华为应用市场（AppGallery）在线下载。**
   - [ADR-001-V11](research/vm-port/ADR-001-V11-APPGALLERY-COMPAT-RESEARCH.md) 已实证：华为云端 `TSMS`（`tsms.1020` / `HTTP 403`）与 `PAF`（`sysIntegrity` DICE + RPMB DHA）要求出厂烧录且锚定 `CN=Huawei CBG Root CA` 的硬件设备证书。这是外部厂商门禁，而非本地代码缺陷。
2. **尚未适配（开放待办，并非永久非目标）：**
   - **屏下光学指纹（Goodix UFF）：** Halium 内已有原厂 HIDL 服务，尚未编写零 CFI `fingerprint_auth_host` 与屏幕 LHBM 桥接（见 [ROADMAP.md](ROADMAP.md)）。
   - **安卓兼容容器（ANCO / 卓易通）：** 原厂 `anco_spec` 面向麒麟 Maleoon GPU（`/dev/hvgr`）与 `/dev/ion` 且依赖独立容器镜像，尚未适配至 Adreno 750 + `dma_heap`（见 [ROADMAP.md](ROADMAP.md)）。
3. **永久非目标（绝不实现）：**
   - 绕过、伪造、提取或重放华为根证书、他机密钥、云端设备证明（`TSMS`/`PAF`）或关闭内核 CodeSign 验签。
   - 再分发商业固件、原厂备份或真实设备序列号/UDID（`build_v43.py` 默认使用合成占位序列号 `HOASM8650V430001`，本地可通过 `HOA_HMOS_SN` 覆盖）。

---

## 离线验证

> **干净源码导出的复现边界。** 商业固件、原厂备份及被 Git 忽略的历史 `artifacts/` 均**不在**本仓库中。仅凭干净源码副本，**既无法复现完整镜像打包（`--build` / `--verify`），也无法跑通全量 `unittest discover`**——完整仓外依赖清单见 [docs/BUILD-SM8650-HMOS7.zh.md](docs/BUILD-SM8650-HMOS7.zh.md)。

以下命令在**干净源码导出的仓库根目录**即可离线执行（已在 macOS arm64、Python 3.15.3、Android NDK r29 实测；零真机写入、零联网）：

```sh
# 1. HarmonyBoot C 单测（7/7 套件）+ hb_switch 宿主单测（10/10 用例）-> 退出码 0
#    依赖：C11 编译器 + make
make -C tools/sm8650_port/harmonyboot test

# 2. HarmonyBoot 与双系统 Python 单元测试（57 项通过）-> 退出码 0
#    依赖：Git 工作树、ANDROID_NDK_HOME、macOS /usr/bin/sips、建议 JDK 17、
#          以及支持稀疏文件的临时目录
python3 -B -m unittest \
  tests.test_harmonyboot_core \
  tests.test_harmonyboot_usb_e2e \
  tests.test_harmonyboot_v42 \
  tests.test_harmonyboot_v43 \
  tests.test_hoa_reboot_os
```

- **关于全量 `python3 -B -m unittest discover -s tests`：** 在不含历史 `artifacts/` 的干净副本中运行会返回 **`exit 1`**（`632` 项：`11` 失败、`21` 错误、`3` 跳过；首错为缺失 `artifacts/adr002-sm8650/device_p3_2_hmos6_live.json`，此外还依赖 `artifacts/adr002-sm8650/*`、`artifacts/adr002-p3-12-venc/build_report.json`、`artifacts/r70/cache-id` 等本地缓存）。仅在带有维护者本地缓存的工作区中全量运行为 `698` 项、`5` 跳过、`exit 0`。

---

## 文档与仓库目录导航

| 路径 | 说明 |
|---|---|
| [docs/BUILD-SM8650-HMOS7.zh.md](docs/BUILD-SM8650-HMOS7.zh.md) ([English](docs/BUILD-SM8650-HMOS7.md)) | 干净副本离线测试、仓外与固定路径依赖清单、条件式 `v43` 构建顺序及设备侧风险提示（非刷机教程） |
| [docs/PORTING-PLAYBOOK.zh.md](docs/PORTING-PLAYBOOK.zh.md) ([English](docs/PORTING-PLAYBOOK.md)) | `v42`–`v43` 实用移植与排坑手册（症状 → 根因 → 代码位置 → 验证与局限）及 `repaired/` 旧 HMOS 6 笔记关联边界 |
| [docs/AI-PORTING-GUIDE.zh.md](docs/AI-PORTING-GUIDE.zh.md) ([English](docs/AI-PORTING-GUIDE.md)) | 面向 AI Agent 的按功能子系统移植速查库（内核、双系统、SELinux、显示/HDR、GPU、性能调度、相机/硬编硬解、音频、MPSS/RIL/GNSS、ADSP 传感器/温控、无线外设、USB/安全），含 ABI 偏移、症状路由器与严禁事项 |
| [ARCHITECTURE.md](ARCHITECTURE.md) | 当代 `v42`–`v43` 双系统架构、源码导航与早期 Phase-1 RAM Runtime 历史架构（保留 `T16 = BLOCKED_MONITORING`） |
| [repaired/README.md](repaired/README.md) | 历史 HarmonyOS 6 RAM 引导排坑归档（`v19`–`v38`）与 11 条 SM8650 移植实践模式 |
| [ROADMAP.md](ROADMAP.md) | 开放待办（实体 SIM/VoLTE 实测、屏下光学指纹、TWS 蓝牙、深睡功耗、ANCO 可行性等） |
| [SECURITY.md](SECURITY.md) · [SAFETY.md](SAFETY.md) | 安全不变量、软件 HUKS / `developer_mode` / 解锁状态披露及研究红线 |
| [tools/sm8650_port/kernel/](tools/sm8650_port/kernel/) | SM8650 `6.1.157` OpenHarmony + CodeSign/XPM 内核补丁脚本与 Kconfig 片段（保留各文件与模板原 `GPL-2.0` / `GPL-2.0-only` / `GPL-2.0-or-later` 许可） |
| [tools/sm8650_port/hmos7/](tools/sm8650_port/hmos7/) · [hmos6_waffle/](tools/sm8650_port/hmos6_waffle/) | 开源 SM8650 HAL/VDI/Bridge 源码与构建脚本 |
| [tools/sm8650_port/harmonyboot/](tools/sm8650_port/harmonyboot/) | `HarmonyBoot` OLED 引导器、`hb_v42_select`、`hb_switch`（`HBO1`）、`build_v42.py` 与 `build_v43.py` |
| [tools/sm8650_port/dualboot/](tools/sm8650_port/dualboot/) | 最小 `SELinux Enforcing` CIL 策略覆盖（`v43_hmos7_sm8650.cil`）、GPT/F2FS 工具及 `v40`–`v41` 选择器演进 |
| [tools/sm8650_port/harmony_switch/](tools/sm8650_port/harmony_switch/) | Android 16（Java 17）与 HarmonyOS 7（ArkTS）`HBO1` 伴侣切换工程 |
| [research/](research/) · [TASKS.md](TASKS.md) | 架构决策记录（`ADR-001`–`ADR-005`）与按时间线记录的研发日志（`v1`–`v43r28`；其中 `artifacts/` 路径属本地不公开） |
| `launcher/` · `runtime/` · `isolation/` · `supervisor/` · `abi-analysis/` · `kernel-compat/` · `tools/vm_lab/` · `tools/tee_lab/` · [todo.md](todo.md) | 归档的早期 Phase-1 RAM Runtime（`T16 = BLOCKED_MONITORING`）与隔离 ARM64 VM / TEE 实验研究代码（当代 SM8650 双系统源码集中于 `tools/sm8650_port/`） |
| [LICENSE](LICENSE) · [LICENSE-GPL-2.0](LICENSE-GPL-2.0) · [THIRD_PARTY.md](THIRD_PARTY.md) | 多许可全文（`Apache-2.0` / `GPL-2.0`）与上游第三方开源归属表 |

---

## 许可证

- 用户态桥接、HAL/VDI、HarmonyBoot、工具与测试默认采用 **[Apache License 2.0](LICENSE)**，若单个文件另行声明了 `SPDX-License-Identifier` 或上游版权说明，以该文件声明为准。
- Linux 内核补丁脚本、嵌入内核模板、Kconfig 片段及内核观察模块均**保留各自文件与模板的原始许可**（含 `GPL-2.0`、`GPL-2.0-only` 与 `GPL-2.0-or-later`，GNU GPL v2 全文见 **[LICENSE-GPL-2.0](LICENSE-GPL-2.0)**——例如 [sm8650_hmos6_codesign_xpm_patcher.py](tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) 内部分嵌入模板为 `GPL-2.0-or-later`，其余部分为 `GPL-2.0` / `GPL-2.0-only`），本项目不变更任何既有授权。
- 上述开源许可仅适用于本仓库内公开跟踪的文件，不授予商业固件、第三方商标或第三方服务的使用权；研究目的不改变相应开源许可证的义务。
- 已记录的第三方开源组件许可、修改说明与归属见 [THIRD_PARTY.md](THIRD_PARTY.md)。
