# ADR-001-V7a：同源内核真实 CodeSign + XPM + 原生 F2FS `/data`、`1,761` 次商业签名核验与 `SceneBoard` 持续拉起

- **证据范围**：`LAB_ONLY_NOT_DEVICE_EVIDENCE`（macOS Apple Virtualization.framework 隔离 ARM64 Lab VM；4 块 6.46 GiB 原厂商业 EROFS + 第 5 块开源 HAL 盘全部 `readOnly: YES` 且运行前后 SHA-256 逐字节不变；SELinux `enforcing=1` 零弱化；生产发布模式 `buildvariant=user developer_mode=0`；零网络、零目录共享、零宿主 USB 直通 `usb_controllers=0`、零真机触碰）。
- **结论**：
  - **独立正向 + 负向真实密码学自测（零商业盘）**：**`PASS` `15 / 15`**（`artifacts/adr001-v7a/selftest/result.json`，session `f28b7ebb5c8b24c7`，`445 ms`）。
  - **商业 HarmonyOS 6（Mate 60 Pro `6.0.0.108 SP6`，`L53`）隔离实测 Attempt 5**：**`PASS` `50 / 50`**（`artifacts/adr001-v7a/attempts/attempt-5.json`，session `b46e8e4392917299`，`195,241 ms`；保留 V6b `40 / 40 PASS` 基线完全未动）。
  - **关键突破**：内核真实执行 `1,761` 次商业签名链核验（`0` 失败、`0` `ENOTTY`，较 V6b 的 `327` 次 `ENOTTY` 归零）；全部 `192` 个商业包与共享 HSP（含 `Animatronix`、`CloudCommon`、`PhotoBrowser`、`PickerSheet`、`SceneBoard`、`HwStartupGuide`）完整安装；`bootevent.{bms.main.bundles.ready, account.ready, wms.ready, wms.fullscreen.ready, launcher.ready, lockscreen.ready}` 全部变为 `true`；`com.ohos.sceneboard`（34–41 线程，~537 MiB RSS）与商业 OOBE `com.huawei.hmos.hwstartupguide`（28–29 线程，~232 MiB RSS）跨 Tick 2 / Tick 3 持续存活。
  - **遗留阻塞（进入 V7b ADR 审阅）**：全系统 18 个 `bootfail` 计时器已完成 `17 / 18`，唯一未完成的是 `service=huks_service → bootevent.huksService.ready`（全三档均为 `false`），致使 `bootevent.boot.completed` 未置位、`/system/bin/bootanimation` 未退出并遮挡已运行在后台的 `SceneBoard` / `hwstartupguide`。完整分析与路线对比见 [ADR-001-V7B-HUKS-TEE-DECISION.md](ADR-001-V7B-HUKS-TEE-DECISION.md)。

---

## 1. 社区调研结论与 ext4 vs F2FS 关键发现

研究上游 `openharmony/kernel_linux_6.6`、`openharmony/kernel_linux_common_modules`、`openharmony/security_code_signature` 与 `harmony-contrib/ohos-qemu` 后，证实以下事实（禁止未经验证假设 ext4 与 F2FS 等价）：

1. **为什么 `/data` 必须使用原生 F2FS 而非 ext4**：
   - OpenHarmony 6.6 内核仅在 `fs/f2fs/file.c` 中接入了 `FS_IOC_ENABLE_CODE_SIGN`（`0x408066c8`）及内嵌 Merkle tree (`FLAG_INSIDE_TREE`) 钩子，而 `fs/ext4/ioctl.c` 未接线该 ioctl。若 `/data` 继续用 ext4，即使打开 `CONFIG_SECURITY_CODE_SIGN=y`，`EnableCodeSignForFile` 仍会返回 `ENOTTY`。
   - 因此 V7a 将纯内存稀疏 `/data` 切换为原生 **F2FS**（`mkfs.f2fs -f -O extra_attr,verity,inode_checksum,sb_checksum,project_quota,quota -o 5`），挂载选项 `usrquota,grpquota,prjquota`，全内存循环设备、零宿主写盘。
2. **为什么必须启用 `CONFIG_DSMM_DEVELOPER_ENABLE=y` + `developer_mode=0`**：
   - 在 `kernel_linux_common_modules/xpm/developer/dsmm_developer.c` 中，若未定义 `CONFIG_DSMM_DEVELOPER_ENABLE`，`get_developer_mode_state()` 会硬编码返回 `STATE_ON`（开发者模式）。
   - V7a 显式启用 `CONFIG_DSMM_DEVELOPER_ENABLE=y`、禁用 `CONFIG_SECURITY_XPM_DEBUG`，并在内核启动参数固定 `buildvariant=user developer_mode=0`，实测 `/proc/dsmm/developer` 为 `const.security.developermode.state=false`、`/proc/sys/fs/verity/require_signatures` 为 `1`。
3. **商业镜像首次解压空间实测**：
   - 直接测算未修改商业 `system.img` + `sys_prod.img` 全部 HAP/HSP 首次提取体量为 `3,113.9 MiB`（`~3.04 GiB`），叠加 F2FS 元数据、Merkle tree、RDB 与 hilog 合计约 `3.6 GiB`。
   - V7a 采用 `4,608 MiB` 稀疏纯内存 F2FS（`ADR1SP4K` 仅含 `23` 个非零 4 KiB 块 = `94,320 B`）+ `8,192 MiB` Lab VM 纯内存，实测全部 `192` 包安装完毕后 `/data` 仍剩 `991,612 KiB`（~968 MiB），VM 空闲内存 `464,512 KiB`，`0` 次 `ENOSPC`、`0` 次 OOM。

---

## 2. 内核版本、构建来源与可复现产物清单

构建脚本：[tools/vm_lab/build_v7_kernel.sh](../../tools/vm_lab/build_v7_kernel.sh)（一次性干净 ARM64 Docker 容器内构建，零商业镜像挂载）。

- **内核版本**：`6.6.101-erofs-v7`（`46,078,464 B`，SHA-256 `6b226d178e0b9cff10fb513061079d737856f6b449d5196795709ab97156d324`）
- **内核配置**：`kernel.config`（`273,298 B`，SHA-256 `03280440d5f512ddec87877cf14c1147b62a2e420a2657627d7670da2dee79aa`，与内嵌 `IKCONFIG` 逐字节校验一致）
- **稀疏 F2FS 模板**：
  - `data_f2fs_1024m.sparse`（SHA-256 `3a0e5bc9a3e8e073cde105722c1611931c735f9df4846b9b502a8303c309dd26`，用于自测）
  - `data_f2fs_4608m.sparse`（SHA-256 `becd1d25b7ef61054567b2fd5f1e04be3da94c5f3b5dd129d62c587b6f74d8ca`，用于商业完整 192 包启动）
- **上游锁定提交（`provenance.json`）**：
  - `kernel_linux_6.6`: `14c77f1541a53e814d89ad6dea5f7f211f9895a6`
  - `kernel_linux_common_modules`: `77292565f9e5778fda5c31f34b01e771982baef3`
  - `device_qemu`: `b017aee8e2dfc97e45aeb508facc1527c3d06f4b`
  - `drivers_hdf_core`: `38afe8f4fa3d11c039173006ac2a820c127b03ba`
  - `vendor_ohemu`: `9e6f5f8e9a395b4ba4d7b749dd486e0e9085ae1d`
  - `ohos-qemu`: `81b4e7598012d78d87cdc85755f7b7d45ea4668a`
  - 验证 `drivers/android/binder.c` SHA-256 `e0d365c6c671b47f054f7d0af1162162a17e6b7d8b3a80a5d97eda8e5565a1cd` 与 V4 基线逐字节一致。
- **关键内核配置项**：`CONFIG_SECURITY_CODE_SIGN=y`、`CONFIG_SECURITY_XPM=y`、`CONFIG_DSMM_DEVELOPER_ENABLE=y`、`# CONFIG_SECURITY_XPM_DEBUG is not set`、`CONFIG_DMABUF_PROCESS_INFO=y`、`CONFIG_F2FS_FS=y`、`CONFIG_F2FS_FS_SECURITY=y`、`CONFIG_FS_VERITY=y`、`CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y`、`CONFIG_QUOTA=y`、`CONFIG_QFMT_V2=y`、`CONFIG_CRYPTO_ECDSA=y`、`CONFIG_INIT_STACK_ALL_ZERO=y`。

---

## 3. 正向 + 负向真实密码学自测（`15 / 15 PASS`）

- **产物**：`artifacts/adr001-v7a/selftest/result.json`（session `f28b7ebb5c8b24c7`，`storage_devices=0`、`network_devices=0`、`usb_controllers=0`，运行同一锁定内核 `6b226d17…` + 原生 F2FS `0xf2f52010`，`445 ms` 完成）。
- **环境校验**：`dev_code_sign=1`、`dev_xpm=1`、`dsmm_dev_false=1`、`require_signatures=1`，加载临时 ECDSA P-384 根证书至 `.fs-verity` keyring 并调用 `KEYCTL_RESTRICT_KEYRING` 锁定（`restrict_rc=0`）。
- **负向用例（必须全部拒绝且绝非 `ENOTTY`）**：
  - 未签名文件 `FS_IOC_ENABLE_VERITY`：`neg_unsigned = -1 (-EPERM)`（拒绝）
  - 非受信密钥签名：`neg_wrong_key = -126 (-ENOKEY)`（拒绝）
  - 篡改 PKCS#7 签名位：`neg_tampered_sig = -129 (-EKEYREJECTED)`（拒绝）
  - 篡改文件数据：`neg_tampered_data = -129 (-EKEYREJECTED)`（拒绝）
  - 篡改 CodeSign 签名：`neg_cs_bad_sig = -129 (-EKEYREJECTED)`（拒绝）
  - 篡改 CodeSign Merkle 根哈希：`neg_cs_bad_root = -129 (-EKEYREJECTED)`（拒绝）
- **正向用例（必须验签通过且可读度量）**：
  - 合法 fs-verity：`pos_verity=0`、`pos_measure=0`、`digest_match=1`、`read_ok=1`；
  - 合法 `FS_IOC_ENABLE_CODE_SIGN (0x408066c8)` 2 块内嵌 Merkle tree：`pos_codesign=0`、`cs_read_ok=1`。

---

## 4. 商业 HarmonyOS 6 V7a 迭代记录与 Attempt 5 全通结果（`50 / 50 PASS`）

| 尝试 | 结果 | 核心观察与根因定位 |
|---|---|---|
| Attempt 1 | `45 / 50` | 首次在商业系统上跑通真实 CodeSign（354 次核验、`0` `ENOTTY`），随后 `1,024 MiB` F2FS 写满（`ENOSPC -28`）；修复 `v7.py` 参数键解析。 |
| Attempt 2 | `35 / 50` | `2,560 MiB` F2FS 放在 `4,096 MiB` RAM 内引发 EROFS 页缓存颠簸致 BMS 超时；同时消除 `/proc/meminfo` AVC 串行交错。 |
| Attempt 3 | `30 / 50` | `6,144 MiB` RAM 下首次装出 `SceneBoard`、`bms.main.bundles.ready=true`、`account.ready=true`、`SA 4606`、`wms.fullscreen.ready`，但 `2,560 MiB` F2FS 仍在 `t=51 s` 写满致 `SceneBoard` 4 次退出触发 panic。 |
| Attempt 4 | `48 / 50` | 升级 `4,608 MiB` 稀疏 F2FS + `8,192 MiB` RAM：全量 `192` 包装齐、`1,761` 次商业签名核验、`SceneBoard`（535 MiB RSS）与 `hwstartupguide`（232 MiB RSS）持续存活、0 ENOSPC、0 OOM、0 panic；仅 2 项受非关键可选服务 `anti_fraud_service`（缺语音模型目录抛 `filesystem_error`）连带误判。 |
| **Attempt 5** | **`50 / 50 PASS`** | 增加探针按模块精确归因 `ADR001V7_PROBE_FAULTFILE` 与三档 `bootevent.huksService.ready` 采集，完整复现全部里程碑：**`50 / 50` 全通（0 失败项）**。 |

### Attempt 5 核心实证数据（`artifacts/adr001-v7a/attempts/attempt-5.json`，session `b46e8e4392917299`）
- **隔离与完整性**：`all_disks_readonly=true`、`all_disks_unchanged=true`（4 块商业 EROFS + 1 块只读 HAL 盘运行前后 SHA-256 逐字节一致）、`enforcing=1`、`stop_clean=true`、`network_devices=0`、`usb_controllers=0`。
- **真实商业签名与 XPM**：`key_enable` 正常启动并向内核写入 `9` 条受信证书路径；内核完成 **`1,761`** 次商业证书链与签名核验（`dmesg_cs_errors=0`、`dmesg_xpm_errors=0`、`enotty_codesign=0`、`require_signatures=1`、`dsmm_dev_false=1`）。
- **包安装与 `bootevent` 真实状态**：
  - `total=192`（`animatronix=1`、`cloudcommon=1`、`photobrowser=1`、`pickersheet=1`、`sceneboard=1`、`startupguide=1`；`animatronix_rollback=0`、`sceneboard_dep_fail=0`、`main_bundle_install_failed=0`）；
  - `bootevent.bms.main.bundles.ready`: `Tick1=false → Tick2=true → Tick3=true`；
  - `bootevent.account.ready`: `Tick1=false → Tick2=true → Tick3=true`；
  - `bootevent.{wms.ready, wms.fullscreen.ready, launcher.ready, lockscreen.ready}`: `Tick2=true → Tick3=true`；
  - **`bootevent.huksService.ready`**: `Tick1=false → Tick2=false → Tick3=false`；`bootevent.boot.completed` 未置位（`errNum: 106`）。
- **`SceneBoard` 与商业应用持续存活（非短暂拉起）**：
  - `com.ohos.sceneboard` 跨 Tick 2 & Tick 3 持续存活（`pid 8502`，`34–41` 线程，`536,716–537,520 KiB` RSS，`7,332` 条 hilog 命中），伴随 `com.ohos.sceneboard:EngineServiceAbility:2`（`pid 8700`，`14–15` 线程，`165 MiB` RSS）与商业 OOBE `com.huawei.hmos.hwstartupguide` 等共 `22` 个应用进程并发运行。
- **既有能力零回归与崩溃透明披露**：
  - `allocator_host (646)` / `composer_host (647)` / `render_service (816)` 全三档 0 重启；`148` 次 `Commit` 与 `/dev/graphics/fb0` 扫描输出正常；双帧 PNG 捕获完整；虚拟 HID 键鼠枚举正常；`SA 401/180/200/3101/4606/4607/5100/10` 全部注册；
  - `oom_kills=0`、`kernel_panic=0`、`sigsegv=0`、`critical_cppcrash_modules=[]`（零关键系统或 UI 服务崩溃）；
  - 透明披露：可选非关键服务 `anti_fraud_service`（`uid 6668`）因离线新盘无语音模型目录发生 `3` 次 `SIGABRT`（已如实记入 `non_critical_cppcrash_modules`），`com.ohos.sceneboard` 首次冷启动期间产生 1 次 `appfreeze` 记录后持续稳态运行至结束。

---

## 5. 长期架构分层（面向 OnePlus 12 SM8650 真机内存启动）

1. **通用 HarmonyOS ABI 与内核能力适配（可 100% 跨平台复用于 OnePlus 12）**：
   - `CONFIG_SECURITY_CODE_SIGN=y`、`CONFIG_SECURITY_XPM=y`、`CONFIG_DSMM_DEVELOPER_ENABLE=y`、`CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y`、`CONFIG_F2FS_FS_SECURITY=y`、`CONFIG_QUOTA/QFMT_V2`、`CONFIG_ACCESS_TOKENID=y`、`CONFIG_BINDER_SENDER_INFO=y`、`CONFIG_DMABUF_PROCESS_INFO=y` 及 `mm/mprotect.c` 补丁。
2. **Android 容器 / 虚拟化可复用组件**：
   - 稀疏纯内存 F2FS `/data`（零 UFS 写入）、只读 `/chip_prod` overlay + 只读 bind-mount HAL 边界（Display VDI、EGL、以及 V7b 提案中的标准 HUKS HDI 1.1 边界）、零商业镜像改动的完整签名/SELinux 保持模型。
3. **macOS VM 专属适配**：
   - `runner_v7*.m`（Apple Virtualization.framework）、VirtIO-GPU DRM/fbdev 扫描输出、`VZUSBKeyboard` / `VZUSBScreenCoordinatePointingDevice`、Mesa softpipe CPU 渲染。
4. **Qualcomm SM8650 硬件专属适配（留待 `T16` 及真机阶段）**：
   - Adreno 750 图形/Gralloc 桥接、Qualcomm QTEE/KeyMint 桥接、SM8650 触控/电源/传感器与真机内存 cgroup 预算监管。
