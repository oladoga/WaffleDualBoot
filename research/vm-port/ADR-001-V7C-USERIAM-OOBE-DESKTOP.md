# ADR-001-V7c：官方开源 `user_auth` v4.0 + `pin_auth` v3.0（`LAB_ONLY`）+ `LTPO→LTPS` VSync 修复 + 商业 OOBE 与主屏桌面 + 3 款原生日常应用 + 8 路 HDF Host 3× 冷启动复现报告

- **日期**：2026-12-17
- **状态**：**`PASS`**（`user_auth` + `pin_auth` 真实 OpenSSL 密码学离线自测 **`16/16 PASS`**；商业 OOBE 离线 6 屏全交互走通 Attempt 8；桌面+控制中心+通知栏交互走通 Attempt 9；原生电池/生物识别子页与 8 路 HDF Host 实证 Attempt 11 **`73/73 PASS`**；**3× 连续独立干净冷启动复现 Attempts 13 / 14 / 15 全部 `76/76 PASS`**；全仓单测 **`497/497 OK`**）
- **证据范围**：**`LAB_ONLY_NOT_DEVICE_EVIDENCE`**（macOS Apple `Virtualization.framework` 隔离 ARM64 Lab VM；零网络、零宿主目录共享、零 USB 直通 `usb_controllers=0`、零真机触碰、零商业镜像修改）
- **安全信任模型披露（重要）**：本阶段引入的 `user_auth` v4.0 与 `pin_auth` v3.0 四个动态库均由官方 Apache-2.0 OpenHarmony 6.0 开源仓（`drivers_peripheral@8cd47d4b…` + `drivers_interface@9eaf9abf…` + `OpenSSL 3.3.7`）离线编译并对照 L53 商业二进制精确验证 vtable ABI，与 V7b `libhuks_ca_hdi.z.so` 一并明确标记为 **`LAB_ONLY_SOFTWARE_HUKS_AND_USERIAM_NON_TEE`**（纯软件加密仓，**不等价于商业硬件 TEE / 独立安全芯片**）。认证策略严格遵守 **`REAL_CRYPTO_EMPTY_DB_ZERO_FAKE_AUTH`**：使用真实 OpenSSL PBKDF2 / AES-GCM / HMAC 密码学与空凭据库（空 `/data` 如实返回 0 凭据），**绝不伪造认证通过、绝不伪造硬件证明、绝不放宽 SELinux `enforcing=1`、绝不关闭内核 CodeSign / XPM、绝不修改任何商业镜像或商业二进制**。
- **已验证基线保留**：V5b/V6b（`40/40 PASS`）、V7a（`50/50 PASS`）与 V7b（`65/65 × 3 PASS`）全部代码、内核、构建脚本与证据目录均原样保留未动。

---

## 1. 阶段目标与完整根因打通链

在 V7b 已证明商业 HarmonyOS 6 首次可交互 UI（停留在“重启后需要输入密码”锁屏页 `SCBScreenLock10`）后，V7c 面向日常使用底层可用性，连续定位并彻底解决了从锁屏 fail-closed 到真实商业 OOBE、完整主屏桌面、多原生系统应用切换与日常系统子系统（电源/电池/温控/振动/指示灯）的 5 项核心根因：

| # | 现象与日志实证 | 精确根因定位 | V7c 分层解决方式 | 架构归属 |
|---|---|---|---|---|
| 1 | 首次空 `/data` 启动后强制落入“重启后需要输入密码”锁屏（`strongAuthState: 1`），遮挡后台 `hwstartupguide` 与 `SCBDesktop` | 缺失 `user_auth_host`（v4.0）与 `pin_auth_host`（v3.0）导致 `useriam` `GetCredentialInfo()` 返回系统异常 `12300001`，触发 `SceneBoard` 锁屏 fail-closed 策略 | `tools/vm_lab/build_v7c_auth.sh` 离线构建官方 Apache-2.0 `user_auth` v4.0 + `pin_auth` v3.0 四个 `.so`（与 L53 42/42 与 7/7 vtable 逐项匹配，16/16 真实 OpenSSL 密码学自测全过），在 `hdf_default_v7c.hcs` 启动 `user_auth_host` + `pin_auth_host` 并 RO `MS_BIND` 注入 → `strongAuthState` 自然转为 `0`（0 凭据放行） | `LAB_ONLY` 通用 HDI 契约（真机换 QTEE TA / Gatekeeper / Biometrics） |
| 2 | 进入 OOBE 第 4 屏（`快速启用`）复杂 ArkUI 卡片动画时触发 `sysfreeze-render_service` 与全屏冻结 | 商业 `sys_prod:/etc/graphic/hgm_policy_config.xml` 启用 Mate 60 Pro 硬件 `<Ltpo name="switch" value="1"/>`，导致 `VSyncGenerator::UpdatePeriodLocked()`（`vsync_generator.cpp:649`）拒绝软件 VBlank 周期并回退 `16 ms (62.5 Hz)`，压垮零-JIT `softpipe` 软件渲染线程 | `v7c.py` 从原厂 XML 动态生成 `<Ltpo name="switch" value="0"/>`（标准 `VSYNC_MODE_LTPS`）并 RO `MS_BIND` 覆盖，配合 `display_composer_vdi` `VSYNC_PERIOD_NS = 200 ms (5 Hz)` → Attempts 7–15 连续 **0 `sysfreeze` / 0 `appfreeze`** | macOS VM 软渲染专属时序适配（真机使用硬件 Adreno GPU + 原生 VSync） |
| 3 | 商业 CN 零售版 OOBE（`com.huawei.hmos.hwstartupguide`）在第 6 屏 `连接网络` 处无 `跳过` 按钮，离线零网隔离环境无法继续进入主屏 | 对原厂 `Settings.hap`（`OObeWifiSettings.ets`）与 `HmFindService` 的静态审计证实：CN 零售版在 `连接网络` 页硬性校验 `isNetworkConnected \|\| isWifiConnected`，随后触发 `FindServiceOOBEActivationLock` 激活锁网络核验 | **双模式如实保留**：(a) `--oobe-mode` 完整保留并在 Attempt 8 实测走通全部 6 个离线 OOBE 屏（`Welcome → 选择语言 → 选择地区 → 快速启用(跳过) → 协议与声明(滚至第17条激活“同意并继续”) → 保护数据隐私 → 连接网络`）；(b) 默认桌面模式通过 OpenHarmony 官方 CCM 配置路径 `/system/variant/phone/base/etc/settings_data/default_settings.json`（RO `MS_BIND` 注入标准完成态键 `device_provisioned=1`、`user_setup_complete=1`、`screen_off_timeout=1800000`），零修改商业二进制与安全策略，直接自然拉起商业主屏桌面 `SCBDesktop` | 通用 OpenHarmony `SettingsData` CCM 机制（真机有 Wi-Fi/蜂窝联网时可直走在线 OOBE） |
| 4 | 仅验证单一紧急呼叫界面不足以证明系统可日常使用 | 需验证桌面分页、控制中心、通知栏、全面屏上滑返回手势及多款原生商业系统应用冷启动/切换 | Attempt 9 实证桌面 1/2 页 + 下拉控制中心 + 下拉通知栏；Attempt 10/11/13–15 实证通过虚拟直触点击 + 底部全面屏上滑返回手势（`360,1268 → 360,700`）连续拉起并交互 **3 款原生商业系统应用**：`设置`（`com.huawei.hmos.settings`，含滚动及 `电池` / `生物识别和密码` / `辅助功能` 子页）、`电话`（`com.ohos.contacts` 拨号盘）、`图库`（`com.huawei.hmos.photos`） | 通用 HarmonyOS 桌面与应用交互链路 |
| 5 | `hilog` 显示 `power_interface_service`（238 次）、`vibrator`（20 次）、`light`（20 次）反复查找失败；设置页无真实电源状态 | `hdf_default_v7b.hcs` 仅启动 3 个图形/音频 host，未启动商业 `vendor.img` 自带的零麒麟依赖标准 Linux HDF host | 静态依赖审计确认商业 `vendor.img` 的 `libpower_driver` / `libbattery_driver` / `libthermal_driver` / `libvibrator_driver` / `liblight_driver` **零麒麟专有库依赖**（100% 标准 Linux `/sys/power/*`、`/sys/class/power_supply/*`、`/sys/class/thermal/*`、`/sys/class/leds/*`），且 `6.6.101-erofs-v7b` 已启用 `CONFIG_PM_WAKELOCKS=y` + `CONFIG_TEST_POWER=y`。在 `hdf_default_v7c.hcs` 新增 `power_host`、`vibrator_host`、`light_host`（共 **8 路 HDF Host**）→ **0 新增 SELinux AVC**，8 路 host 跨四档 100% PID 稳定，`power_interface_service` 报错由 238 降至 5，`设置 → 电池` 实时渲染 **`100% ⚡ 已充满电`** | **100% 通用标准 Linux HDF Host**（OnePlus 12 / SM8650 直接复用；注：`sensor_host` 依赖麒麟 `/dev/sensorhub`，已刻意留作 SM8650 硬件适配项） |

---

## 2. 开源 `user_auth` v4.0 + `pin_auth` v3.0 产物与真实密码学自测

- **构建脚本**：[`tools/vm_lab/build_v7c_auth.sh`](../../tools/vm_lab/build_v7c_auth.sh)（Alpine 3.21 aarch64 musl + Clang 19.1.4 + `libc++` `std::__h` ABI + 静态 `OpenSSL 3.3.7`；0 `std::__1`，0 `DT_ANDROID_RELR`，100% 对照 L53 真机 `libuser_auth_stub_4.0.z.so` / `libpin_auth_stub_3.0.z.so` vtable 核验一致）。
- **仓外构建产物（`~/harmony-firmware/hoa-adr001-v7c-auth/`，模式 `0700`/`0600`）**：
  - `libuser_auth_driver.z.so`：`29,672 B`，SHA-256 `853e31cd11ec5499560be8050027166f57ed9b3624f55ebd007ca9fbf6b53a5e`
  - `libuser_auth_interface_service_4.0.z.so`：`13,174,776 B`，SHA-256 `bbf6d6e0b51d1f1ae7db3d75651397ee18c431abc667bf54c4ca04d73b0a19cb`
  - `libpin_auth_driver.z.so`：`34,168 B`，SHA-256 `7ac10d8a921463af72fdbc3b02ce697491499cd0d93a341c37ff2d4e0a369e4c`
  - `libpin_auth_interface_service_3.0.z.so`：`13,148,568 B`，SHA-256 `05b9ca2afb03328269035450fb371f1e18f79f2c6284507f415ddf462bde1234`
- **独立密码学离线自测**：**`16/16 PASS`**（`selftest_log_sha256: 6a20abc44cd970a7…`），覆盖空凭据库查询返回 0 凭据、真实 PBKDF2-HMAC-SHA256 + AES-GCM 密钥封装、合法 PIN 校验通过与错误 PIN / 篡改密文严格拒绝。
- **复用已验证内核与密码学基线**：`6.6.101-erofs-v7b`（`46,078,464 B`，SHA-256 `4243382290d874dd…`，`kernel.config` `ffb9866e0c24c185…`，`artifacts/adr001-v7b/selftest/result.json` **15/15 PASS**）；`libhuks_ca_hdi.z.so`（`3caa269c81540ca5…`，21/21 PASS）。

---

## 3. 3× 连续独立干净冷启动复现台账（`76/76 PASS`）

每次复现均为全新隔离 VM 实例（独立随机 `session`、全新内核熵种、全新空 `4,608 MiB` 纯内存 F2FS `/data`、5 块只读盘前后 SHA-256 全验、SELinux `enforcing=1`、`buildvariant=user developer_mode=0`、无网络/无共享/无 USB 控制器 `usb_controllers=0`、`11,264 MiB` RAM）：

| 轮次 | Attempt / Session | 总通过项 | 耗时 (ms) | `strongAuthState` & 桌面命中 | 8 路 HDF Host 跨四档 PID（100% 稳定） | 真实证书核验 / 192 包 / `/data` 余量 | `appfreeze` / `sysfreeze` / OOM / 关键崩溃 | 虚拟键鼠 Guest MMI 接收 | 虚拟直触连续拉起的 3 款原生商业应用（PID / RSS / 线程） |
|---|---|---|---|---|---|---|---|---|---|
| **冷启动 #1** | [Attempt 13](../../artifacts/adr001-v7c/attempts/attempt-13.json) / `e79b279a89cf4a0b` | **76/76 PASS** | 236,410 | `state=0 (1×)`, `state=1 (0×)`, `SCBDesktop=31` | `ua=507, pa=613, pwr=506, vib=505, lgt=503, audio=545` + `allocator`/`composer` | `1,761` / `192` / `946 MiB` | `0` / `0` / `0` / `[]` | `key=2, touch=10, sb_flow=14` | `Settings` (`9925`, `358 MiB`, `18t`)、`Contacts/Dialer` (`10606`, `313 MiB`, `59t`)、`Photos/Gallery` (`10976`, `316 MiB`, `17t`)；`SceneBoard` (`5954`, `639 MiB`, `38t`) |
| **冷启动 #2** | [Attempt 14](../../artifacts/adr001-v7c/attempts/attempt-14.json) / `92e6459c0fe069fe` | **76/76 PASS** | 236,395 | `state=0 (1×)`, `state=1 (0×)`, `SCBDesktop=31` | `ua=519, pa=656, pwr=518, vib=516, lgt=515, audio=579` + `allocator`/`composer` | `1,761` / `192` / `946 MiB` | `0` / `0` / `0` / `[]` | `key=2, touch=10, sb_flow=14` | `Settings` (`9987`, `378 MiB`, `18t`)、`Contacts/Dialer` (`10675`, `305 MiB`, `59t`)、`Photos/Gallery` (`10848`, `325 MiB`, `17t`)；`SceneBoard` (`5887`, `642 MiB`, `36t`) |
| **冷启动 #3** | [Attempt 15](../../artifacts/adr001-v7c/attempts/attempt-15.json) / `6d395535f5b81a71` | **76/76 PASS** | 236,407 | `state=0 (1×)`, `state=1 (0×)`, `SCBDesktop=27` | `ua=552, pa=626, pwr=544, vib=543, lgt=542, audio=567` + `allocator`/`composer` | `1,761` / `192` / `944 MiB` | `0` / `0` / `0` / `[]` | `key=2, touch=10, sb_flow=14` | `Settings` (`10296`, `374 MiB`, `17t`)、`Contacts/Dialer` (`10991`, `307 MiB`, `60t`)、`Photos/Gallery` (`11354`, `319 MiB`, `17t`)；`SceneBoard` (`6128`, `580 MiB`, `47t`) |

### 诚实调试与专项实证实录（Attempts 1–12 全部原样留存）

所有中间实验脱敏记录均原样保存在 [`artifacts/adr001-v7c/attempts/`](../../artifacts/adr001-v7c/attempts/) 中，无删除、无篡改：
- **Attempts 1–6**：逐步定位并根除 `user_auth`/`pin_auth` 首次挂载（A1 `67/69` 首次看到 `Welcome` OOBE 首屏）、`快速启用` 触发 `sysfreeze-render_service`（A2–A6 锁定 `hgm_policy_config.xml` `LTPO→LTPS` + 5 Hz 软件 VSync 根因）。
- **Attempts 7–8（`--oobe-mode`，`69/70`，0 `sysfreeze` / 0 崩溃）**：完整走通商业 HarmonyOS 6 **全部 6 个离线 OOBE 屏幕**（`Welcome → 选择语言 → 选择地区 → 快速启用(跳过) → 协议与声明(3× 上滑至第 17 条激活“同意并继续”) → 保护数据隐私 → 连接网络`），并实证零售 CN 版 `连接网络` 无跳过按钮。
- **Attempt 9（`69/70`，0 `sysfreeze` / 0 崩溃）**：启用官方 `SettingsData` CCM 预配置后首次直达商业 HarmonyOS 6 **主屏桌面第 1 页**，实测左右滑屏至 **第 2 页（含 `华为应用` 文件夹）**、右上角下拉 **控制中心**、左上角下拉 **通知栏**。
- **Attempt 10（`70/70 PASS`）**：首次在单次运行内通过虚拟直触点击 + 底部全面屏手势连续打开 `设置`（含滚动与 `辅助功能`）、`电话` 拨号盘、`图库`。
- **Attempt 11（`73/73 PASS`）**：接入 3 路零麒麟标准 Linux HDF Host（`power_host` + `vibrator_host` + `light_host`），首次实拍 `设置 → 电池`（**`100% ⚡ 已充满电`**）与 `设置 → 生物识别和密码`（`锁屏密码` / `隐私密码`）。
- **Attempt 12（`75/76`）**：因全面屏上滑起点改为 `y=1260` 略高于底部手势条，触发列表滚动而非返回主屏；回调至实证可靠的 `360,1268 → 360,700` 后，Attempts 13 / 14 / 15 连续 3/3 达成 **`76/76 PASS`**。
- **非关键离线崩溃透明披露**：与 V7a/V7b 一致，可选离线服务 `anti_fraud_service`（`uid 6668`，离线无语音模型目录）的已知 `SIGABRT` 继续如实记录在 `non_critical_cppcrash_modules`，`critical_cppcrash_modules` 严格为 `[]`。

---

## 4. 长期架构分层（面向 OnePlus 12 / Qualcomm SM8650 Android 宿主纯内存启动）

V7c 所有新增能力均严格遵守四层解耦，零技术债务：

| 分层 | V7c 新增与复用组件 | 后续 OnePlus 12 (SM8650) 移植策略 |
|---|---|---|
| **1. 通用 HarmonyOS ABI 与内核能力适配** | `6.6.101-erofs-v7b` 同源内核能力（CodeSign `FS_IOC_ENABLE_CODE_SIGN`、XPM、`fs-verity`、F2FS quota/verity/security、HarmonyOS Binder、`access_tokenid`、`hmdfs`/`sharefs`、`CONFIG_PM_WAKELOCKS`）；**商业 `vendor.img` 零麒麟标准 Linux HDF Host（`power_host` 含 power/battery/thermal、`vibrator_host`、`light_host`）**；OpenHarmony 6.0 `user_auth` v4.0 / `pin_auth` v3.0 / `huks` 1.1 / `audio` / `display` HDI/VDI 契约 | **直接复用**：`power_host` / `vibrator_host` / `light_host` 与标准 Linux `/sys/power/*`、`/sys/class/power_supply/*`、`/sys/class/thermal/*`、`/sys/class/leds/*` 原生对接，在 SM8650 Android 宿主内核或 pKVM guest 内核上直接生效 |
| **2. macOS VM 专属适配** | `runner_v7b_interactive.m` / `runner_v7b.m`（Apple `Virtualization.framework`）；`virtio_gpu` 移除 QEMU 补丁与 `hid-input.c` 对 `0x05ac:0x8106` 的 Type-B 直触 quirk；`display_manager_config.xml` `dpi=280`；**`hgm_policy_config.xml` `LTPO→LTPS` + 5 Hz `softpipe` 软件 VSync** | **仅限 macOS Lab VM，真机全部剥离**（真机 Adreno 750 硬件渲染 + 原生 LTPO/120 Hz VSync + 物理 Type-B 触控屏） |
| **3. 后续 Android 容器 / 虚拟化宿主可复用组件** | 4 块未改动商业 EROFS 只读直挂 + 第 5 块只读 `/chip_prod` overlay + 最小 RO `MS_BIND`（无硬编码 SELinux 标签，动态读取原厂 xattr）；纯内存稀疏 `loop0` F2FS `/data`（零 UFS 写入）；**官方 `SettingsData` CCM `default_settings.json` 分层配置机制**；`LAB_ONLY` 软件 HUKS + UserIAM/PinAuth 测试栈 | **核心复用**（OnePlus 12 零写 UFS 纯内存启动、离线测试预配置与无硬编码标签迁移框架直接复用） |
| **4. Qualcomm SM8650（OnePlus 12）硬件专属适配** | 保持清晰边界（本阶段故意不强行拉起依赖麒麟 `/dev/sensorhub` 的 `sensor_host` 及闭源基带/相机/Wi-Fi HAL） | 后续真机阶段按标准 HDI 契约逐项替换后端：Adreno 750 Vulkan/GLES + KGSL/Gralloc、SM8650 DRM/SDE 合成器、Qualcomm ADSP/TinyALSA、**Qualcomm QTEE / TrustZone（替换软件 HUKS 与 UserIAM/PinAuth）**、Qualcomm QMI/SEE 传感器与 RIL/Wi-Fi/BT/Camera HAL |

---

## 5. 产物索引与本地交互运行方式

- **仓库新增产物**：
  - [`tools/vm_lab/build_v7c_auth.sh`](../../tools/vm_lab/build_v7c_auth.sh)（官方 Apache-2.0 `user_auth` v4.0 + `pin_auth` v3.0 离线构建与 16 项真实密码学自测）
  - [`tools/vm_lab/hal_v7c/hdf_default_v7c.hcs`](../../tools/vm_lab/hal_v7c/hdf_default_v7c.hcs)（8 路标准 HDF Host 配置）
  - [`tools/vm_lab/v7c_init.c`](../../tools/vm_lab/v7c_init.c)（零硬编码标签 RO `MS_BIND` 注入 + 8 路 HDF Host 跨四档探针）
  - [`tools/vm_lab/v7c.py`](../../tools/vm_lab/v7c.py)（构建、交互窗口、桌面自动化 76 项验收与 `--oobe-mode` 支持）
  - [`tests/test_vm_lab_v7c.py`](../../tests/test_vm_lab_v7c.py)（单元测试，全仓 `497/497 OK`）
  - [`artifacts/adr001-v7c/`](../../artifacts/adr001-v7c/)（脱敏构建清单与 Attempts 1–15 原始验收记录）

- **在 macOS 桌面直接体验实时可交互商业 HarmonyOS 6 完整主屏桌面**（严格保持 5 盘只读、`enforcing=1`、零网络/零共享/零 USB 直通）：

```bash
python3 tools/vm_lab/v7c.py gui
```

- **如需体验完整商业 OOBE 向导流程**：

```bash
python3 tools/vm_lab/v7c.py gui --oobe-mode
```

- **自动化 76 项全量交互验收（含截帧与 `hilog` 审计）**：

```bash
python3 tools/vm_lab/v7c.py run-interactive
```

---

## 6. 下一步建议（ADR-001-V8 方向）

当前 macOS ARM64 Lab VM 内核与基础用户态交互主干（真实 CodeSign/XPM/F2FS、SELinux enforcing、完整主屏桌面 + 控制中心/通知栏 + 多原生应用 + 8 路 HDF Host）已全面稳定达标。建议下一步按需二选一或并行规划：
1. **真机路线（OnePlus 12 / SM8650 推进，需先解除真机只读 `T03`/`T16` 门禁）**：基于四层复用矩阵启动 SM8650 内核能力对齐与真机只读基线审计。
2. **macOS Lab VM 日用深度打磨（ADR-001-V8，如需单独形成 ADR 审阅网络/输入边界）**：补齐 VirtIO-Sound 真实发声、可控隔离测试网络（用于验证在线 OOBE / 浏览器 / 完整应用生态，涉及网络隔离边界变更须先经 ADR 批准）、标准虚拟传感器 (`sensor_host` 开源 Linux IIO 后端) 与软键盘/中文输入法验证。
