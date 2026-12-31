# ADR-001-V6 / V6b：4 GiB 内存放宽、虚拟 HID 键鼠接入、完整两段式开机动画双帧实测与 `SceneBoard` 双根因定位

- **证据范围**：`LAB_ONLY_NOT_DEVICE_EVIDENCE`（仅 macOS Apple Virtualization.framework 隔离 ARM64 Lab VM；5 块只读盘运行前后 SHA-256 逐字节不变、未改动商业 SELinux `enforcing=1`、零网络、零宿主共享目录、零宿主 USB 直通 `usb_controllers=0`、零真机触碰；不代表 Android 真机进度）。
- **结论**：
  - **ADR-001-V6（3/3 尝试封存）**：从 Attempt 1（`33/40`，定位 `composer_host` `rename` SELinux AVC 与内核审计行交错）→ Attempt 2（`36/40`，首次抓齐开机动画双全彩帧）→ Attempt 3（`39/40`，仅 Tick 3 `/proc/meminfo` AVC 串行打断一条 `DATAFS` 标记）。
  - **ADR-001-V6b（Attempt 1 / 3）**：**`PASS` `40 / 40` 全检通过（0 失败项，Attempt 2–3 保留未耗）**，同时首次离线解压获得 **10.25 MB（142,353 行）真实商业 HarmonyOS 6 启动期 `hilog`**，并据此将 `SceneBoard` 尚未拉起的阻断彻底定位到精确的内核 ioctl 与 TEE 两个子系统根因。

---

## 1. 用户授权 V6/V6b 升级与严格隔离边界

在严格保持全部不可动摇红线（4 块 6.46 GiB 原厂商业 EROFS + 第 5 块只读开源 HAL 盘全部 `readOnly: YES` 且运行前后 SHA-256 逐字节验真、未改动商业 SELinux `enforcing=1`、零网络、零目录共享、零宿主 USB 直通）的基础上：

1. **授权放宽 Lab VM 内存至 `4,096 MiB`（`tools/vm_lab/runner_v6.m`）**：消除 V5e 在 `2,048 MiB` 下发生的 `Out of memory: Killed process 339 (theme_manager_s)` 与 EROFS 页缓存抖动。
2. **稀疏纯内存 `/data` ext4 扩展至 `1,024 MiB`（`tools/vm_lab/v6b.py`）**：仅按实际写入块占 guest RAM（`~180 MiB`），零宿主写盘，实测三档剩余空间稳定在 `853–911 MiB`。
3. **Apple Virtualization.framework 虚拟 HID 键鼠/绝对坐标触控接入（`runner_v6.m` & `runner_v6_gui.m`）**：
   - 挂载 1 个 `VZUSBScreenCoordinatePointingDeviceConfiguration` + 1 个 `VZUSBKeyboardConfiguration`，同时强制校验 `usbControllers.count == 0`（零宿主 USB 设备直通）；
   - 现有 `6.6.101-erofs-v4` 内核已内建 `CONFIG_USB_XHCI_PCI=y`、`CONFIG_USB_HID=y`、`CONFIG_INPUT_EVDEV=y`，实测自动识别 `event0 (13:64 gpio-keys)`、`event1 (13:65 Apple_Inc._Virtual_USB_Keyboard)`、`event2 (13:66 Apple_Inc._Virtual_USB_Digitizer)`，且被 OpenHarmony 内核 HDF Input 自动注册（`HidRegisterHdfInputDev` → `add cdev hdf_input_event2 success`），`multimodalinput`（SA 3101）稳态存活。
4. **双帧捕获（峰值帧 + 最新稳态帧）与 4 GiB 交互式 macOS GUI 窗口**：
   - `display_composer_vdi.c` 采用直接 `O_TRUNC` 写入（零 `rename`，消除 `composer_host` SELinux AVC），同时留存峰值帧 `hoa_v5b_frame.bgra` 与最新非黑帧 `hoa_v6_latest.bgra`（限速 `<= 2 Hz`）；
   - 新增 `tools/vm_lab/runner_v6_gui.m`（`-Wall -Wextra -Werror` 0 警告编译通过），通过 `python3 tools/vm_lab/v6.py gui` 可在 macOS 窗口中以 4 GiB RAM 实时观看 `720×1280` 画面并发送键鼠/指针事件。

---

## 2. ADR-001-V6b Attempt 1 实测结果（`PASS` 40 / 40）

- **记录**：`artifacts/adr001-v6b/attempts/attempt-1.json`（session `ed5c83dfd3bf26c3`，`elapsed_ms=130,325`，`passed=true`，`40/40`，`memory_mb=4096`，`storage_devices=5`，`graphics_devices=1`，`keyboards=1`，`pointing_devices=1`，`usb_controllers=0`，`all_disks_readonly=true`，`all_disks_unchanged=true`，`stop_clean=true`）。
- **核心通过指标**：
  1. **零崩溃 / 零 OOM / 三档稳态**：`oom_kills=0`、`cppcrash=0`、`kernel_panic=0`、`sigsegv=0`、`execreboot=0`；`total_kb=4,011,236 KiB`、`free_kb=78,108–132,828 KiB`（其余由 Linux 自动用作 EROFS 干净页缓存）；`/data` 剩余 `911,196 → 853,528 → 855,432 KiB`。
  2. **156 个商业 SystemAbility 注册 + 核心服务全通**：`SA 10` (`render_service`)、`SA 180` (AMS)、`SA 200` (`accountmgr`)、`SA 401` (BMS，且 BMS Binder RPC 稳态全通)、`SA 3101` (`multimodalinput`)、`SA 4607` (`ScreenSessionManager`/DMS，已创建 `Default screen id : 0` 并执行 `WMSScb SetRSUIContext`)、`SA 5100` (`hdf_devmgr` Binder PING OK)；`persist.sys.graphic.GpuApitype="0"`、`bootevent.{samgr.ready, param_watcher.started, appspawn.started, renderservice.ready, bootanimation.finished, appfwk.ready}` 全部为 `"true"`；`allocator_host` (`548`) / `composer_host` (`549`) / `render_service` (`695`) 全三档 0 重启；`appspawn` 真实派生并运行商业应用 `com.huawei.hms.adsservice`。
  3. **完整两段式商业开机动画双帧全彩成帧**：`66` 次 `Commit` / `60` 次非黑帧 / `66` 次 `/dev/graphics/fb0` 扫描输出，原 `720×1280` 峰值 `339,405` 非黑像素：
     - 峰值帧 `frame-peak-ed5c83dfd3bf26c3.png`（`seq=14`，`360×640`，`35,931 B`，`84,515` 非黑像素，SHA-256 `32bfeb0e73da…`）：蓝光光晕 **`HUAWEI`** 标志；
     - 终帧 `frame-latest-ed5c83dfd3bf26c3.png`（`seq=63`，`360×640`，`7,120 B`，`3,400` 非黑像素，SHA-256 `d70872afa4bd…`）：全彩蓝下划线 **`HarmonyOS`** + 底部 **`— Powered by — OpenHarmony`**。
  4. **商业 `hilog` 全量提取与离线解压**：自动提取并解压 `/data/log/hilog/hilog.{000,001,002}.*.gz`（压缩 `1,923,724 B` → 解压 **`10,257,392 B`**，存仓外私有 `0600` 目录）。

---

## 3. 从 10.25 MB 商业 `hilog` 证实的 `SceneBoard` 双根因（100% 证据闭环）

通过对解压后的 10.25 MB 商业 `hilog` 与原厂 `libcode_sign_utils.z.so` 静态反汇编交叉验证，`SceneBoard`（`com.ohos.sceneboard`）尚未拉起的完整因果链已 100% 明确，无任何未知黑盒：

### 根因 1（主阻断）：内核缺少 OpenHarmony `FS_IOC_ENABLE_CODE_SIGN`（`0x408066c8`）导致共享 HSP 回滚、`SceneBoard` 安装失败
1. `libcode_sign_utils.z.so::EnableCodeSignForFile`（偏移 `0x144cc`–`0x144e8`）对提取到 `/data` 的 `.hsp`/`.so` 调用 `ioctl(fd, 0x408066c8 /* _IOW('f', 200, struct code_sign_enable_arg) */, arg)`（当 `cs_version == 0` 时调用标准 `FS_IOC_ENABLE_VERITY = 0x40806685`）。
2. 当前 `6.6.101-erofs-v4` 内核未编入 OpenHarmony 开源 `kernel_linux_common_modules/{code_sign,xpm}` 模块（`CONFIG_SECURITY_CODE_SIGN` / `CONFIG_SECURITY_XPM`），且 `/data` `ext4` 未启用 `-O verity`，导致该 ioctl 直接返回 **`ENOTTY`（errno 25，"Not a tty"）**。
3. 商业 `hilog` 完整记录了连锁反应：
   - `installs/CODE_SIGN: EnableCodeSignForFile -> Not a tty`
   - `installs/BMSInstalld: VerifyCodeSignature` 失败 → `inner_shared_bundle_installer` 回滚 **`/system/app/shared_bundles/Animatronix`**（以及 `CloudCommon`、`PhotoBrowser`、`PickerSheet`、`PaymentServiceHsp`、`HwStylusFeature`）；
   - 随后安装 `/system/app/SceneBoard` 时，`shared_bundle_installer.cpp::FindDependencyInInstalledBundles` 找不到 `com.huawei.hmos.animatronix`（`versionCode: 1000001`）→ `CheckDependency` 失败 → `bms_key_event_mgr.cpp::ProcessMainBundleInstallFailed("/system/app/SceneBoard")` → 主动将 `bootevent.bms.main.bundles.ready` 置为 **`false`**。
   - 对照证实：无外部共享 HSP 依赖的 157 个原厂应用（含 `413.6 MiB` 的 `AILife`、`71.5 MiB` 的 `Settings`、`9.4 MiB` 的 `HwStartupGuide`）均成功安装。

### 根因 2（次级联锁）：无硬件 TEE 导致 `huks_service` 初始化失败、`bootevent.account.ready` 超时
- `hilog` 显示 `huks_service` 在 `HksTeeModuleInit` 调用 `libteec_vendor` 失败（VM 无硬件 TrustZone TEE、`teecd` 退出），导致 `SA 3510` 未注册；
- `accountmgr`（`SA 200`）在 `InitEncryptionKey` / `GetDigestDataFromHuks` / `GenerateAccountInfoDigestStr` 中反复重试 `HksInit` / `HksGenerateKey`，致 `bootevent.account.ready` 未置 `true`（`SystemWaitParameter ret 105`）。

---

## 4. 下一步路线（ADR-001-V7：`SceneBoard` 桌面与锁屏拉起）

1. **ADR-001-V7a（内核补齐 OpenHarmony 开源 `code_sign` + `xpm` + `/data` `-O verity`）**：
   - 基于同源开源 OpenHarmony `kernel_linux_6.6` 与 `kernel_linux_common_modules/{code_sign,xpm}` 重编 `6.6.101-erofs-v7`（开启 `CONFIG_SECURITY_CODE_SIGN=y`、`CONFIG_SECURITY_XPM=y`、`CONFIG_CRYPTO_ECDSA=y`），并在纯内存 `/data` `ext4` 上启用 `verity` 特性，零改动商业镜像与 SELinux 策略，打通 `Animatronix` 等共享 HSP 与 `com.ohos.sceneboard` 安装、`bootevent.bms.main.bundles.ready=true`。
2. **ADR-001-V7b（按需补齐开源软件 HUKS / TEE 适配）**：
   - 在 `SceneBoard` 成功安装后实测是否需要开源软件加密后端解除 `huks_service` → `bootevent.account.ready` 阻塞，最终在隔离 VM 窗口内点亮并交互操作商业 HarmonyOS 6 `SceneBoard` 锁屏/OOBE/桌面 UI。
