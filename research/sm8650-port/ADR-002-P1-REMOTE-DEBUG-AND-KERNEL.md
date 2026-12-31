# ADR-002 Phase 1：一加 12（`SM8650` / `waffle`）无人值守远程调试自恢复栈与全量 GKI 6.1 内核零漂移构建

> **状态**：`PASS`（仅离线与隔离容器构建验收，**`LAB_ONLY_NOT_DEVICE_EVIDENCE`**）  
> **日期**：2026-12-18  
> **边界声明**：本阶段 100% 在 Mac 离线环境与 `--network=none` ARM64 Docker 容器中完成，**0 物理真机触碰、0 ADB/Fastboot 设备命令执行、0 商业固件挂载、0 持久化分区改动**。V5b–V12 既有基线与 `README.md` 均未改动。

---

## 1. 背景与核心目标

在 [ADR-002](ADR-002-SM8650-ONIRO-NATIVE-PORT.md) 锁定“一加 12 原生 HarmonyOS（保留原厂 Linux 6.1 BSP + HarmonyOS `init` 为唯一 PID 1 + 轻量 `androidd` + `libhybris`/Oniro VDI）”架构之后，真机 Bring-Up 面临的最大工程瓶颈并非“能不能跑一次”，而是**真机放在家中、通过单根 USB-C 连接宿主机 Mac 时的无人值守远程调试效率**：

1. **绝不能每次卡死/黑屏/崩盘都需要人工长按电源键或音量键进 Fastboot**；
2. **绝不能在早期调试阶段改写手机任何持久化分区**（`boot`、`init_boot`、`vendor_boot`、`vendor`、`odm`、`persist`、`modem` 全部零修改）；
3. **无论 HarmonyOS `init`、`androidd`、`render_service` 是否启动失败，宿主机都必须拿得到内核日志、崩溃遗言（`pstore`）和实时远程重启能力**；
4. **SM8650 GKI 6.1 全量内核必须打入全部 5 个 Eclipse Oniro 补丁，并经全量 `vmlinux.symvers` 证明对高通/一加 KMI 零漂移**。

本阶段并行完成两项核心离线工程：
- **Workstream A**：一加 12 四层无人值守远程调试与自恢复栈（静态 ARM64 initramfs 叠加层 + 宿主机免驱动控制端 + 纯 Python Android Boot v4 打包器），在离线 ARM64 容器内通过 **`19/19`** 实时双栈 TCP / 真实 PTY 串口 / 空 `chroot` 独立自测。
- **Workstream B**：基于 `OnePlusOSS/android_kernel_oneplus_sm8650@b2696d4a`（Linux `6.1.141`）完成全部 5 个 Oniro GKI 6.1 补丁审计与全量 ARM64 `Image` + `vmlinux` + `Module.symvers` 编译，通过 **`3,958/3,958` QCOM + `399/399` OPLUS + `15,358/15,358` 全量 `vmlinux` 零漂移 KMI 门禁**，并离线封包验证了 Day-1 纯 RAM `boot-waffle-debug-only.img`。

---

## 2. Workstream A：四层无人值守远程调试与自恢复架构

针对单根 USB-C 连接 macOS 的家庭常驻一加 12（无需拆机焊 UART），设计并实现 4 层递增自恢复与不可杀调试链路：

| 层级 | 保护/调试机制 | 故障覆盖场景 | 是否依赖用户态/HarmonyOS | 源码 / 产物 |
|---|---|---|---|---|
| **Layer 0** | 纯 RAM `fastboot boot` + `panic=5` + 内置 `pstore/ramoops`（`console-ramoops-0`、`pmsg-ramoops-0`） | 内核早期 panic、模块加载崩溃、任何异常重启 | **完全不依赖**；5 s 后自动温重启回未改动的原厂 Android 16（ADB + Root 在线），宿主机直接拉取 `/sys/fs/pstore/*` | `pack_waffle_bootimg.py`、`remote_ctrl.py` |
| **Layer 1** | 预 chroot 独立看门狗 `/bin/hoa_watchdog`（`oom_score_adj=-1000`，默认 `180s`）+ `qcom-reboot-reason` PON 重启链 | 用户态死锁、USB 未枚举、HarmonyOS `init` 卡死、宿主机断联 | **不依赖 HarmonyOS**；超时自动写 `/dev/pmsg0` 遗言并执行 `reboot(RESTART)` 回原厂 Android 16 或 `reboot(RESTART2, "bootloader")` 进 Fastboot | `hoa_watchdog.c`、`hoa_rebootbl.c` |
| **Layer 2** | 预 chroot 不可杀调试守护进程 `/bin/hoa_debugd`（`oom_score_adj=-1000`）+ macOS 原生复合 USB Gadget（`ACM + ECM`） | `super` 挂载失败、OHOS `init`/`androidd`/`render_service` 崩溃或黑屏 | **位于 `/root` chroot 与 OHOS SELinux 之外**；单进程 `poll()` 同时监听双栈 TCP（`::` / `172.16.42.1:5556` + 免配 IPv6 链路本地 `fe80::48:4fff:fe41:1201%enX`）与 USB 串口 `/dev/ttyGS0`（macOS 原生 `/dev/cu.usbmodem*`，0 驱动） | `hoa_debugd.c`、`init-waffle-chainload.sh` |
| **Layer 3** | Day-1 安全探针模式 `hoa.mode=debug_only` → Day-2 完整 `hoa.mode=ohos`（叠加 `ffs.hdc`） | 分阶段渐进 Bring-Up：Day-1 先在 initramfs 远程验证 `.ko`/`/dev/kgsl-3d0`/`/dev/dri/card0`/`super`/`pstore`/远程重启，再切 Day-2 引导 OHOS PID 1 | Day-1 零依赖 HarmonyOS RootFS；overlay 内嵌静态 ARM64 `busybox`（88 工具）实现 **100% 自包含** | `build_debug_ramdisk.py` |

### 2.1 一加 12（`SM8650`）硬件与内核调试原语核验

对照一加 12 `op12_gki_defconfig`、`pineapple_GKI.config` 与 `modules.list.msm.pineapple` 核验确认：
- **内置（`=y`）原语**：`CONFIG_PSTORE=y`、`CONFIG_PSTORE_RAM=y`、`CONFIG_PSTORE_CONSOLE=y`、`CONFIG_PSTORE_PMSG=y`、`CONFIG_USB_CONFIGFS=y`、`CONFIG_USB_CONFIGFS_ACM=y`、`CONFIG_USB_CONFIGFS_ECM=y`、`CONFIG_USB_CONFIGFS_NCM=y`、`CONFIG_USB_CONFIGFS_F_FS=y`、`CONFIG_MAGIC_SYSRQ=y`、`CONFIG_DEVTMPFS=y`。
  - **macOS 关键工程改进**：摒弃 Oniro 上游默认 `rndis.usb0`（macOS 无原生 RNDIS 驱动，需老旧第三方 HoRNDIS kext），改用 **`acm.gs0`（macOS 原生 `/dev/cu.usbmodem*`）+ `ecm.usb0`（macOS 原生 USB Ethernet，且双栈支持零配置 IPv6 链路本地 `fe80::48:4fff:fe41:1201%enX`）**，Mac 端零驱动、零 `sudo` 即可双向通信。
- **Stage-1 高通/一加模块化驱动（位于 `vendor_boot` `/lib/modules/`）**：
  - 软重启路由：`reboot-mode.ko`、`qcom-pon.ko`、`qcom-reboot-reason.ko`、`pmic-pon-log.ko`（保证 `reboot(RESTART2, "bootloader")` 精确进入 ABL Fastboot，无需人工按键）。
  - USB 控制器与 Type-C：`dwc3-msm.ko`（UDC `a600000.dwc3`）、`phy-msm-snps-eusb2.ko`、`phy-msm-ssusb-qmp.ko`、`repeater-qti-pmic-eusb2.ko`、`nb7vpq904m.ko`、`qcom_glink_smem.ko`、`pmic_glink.ko`、`ucsi_glink.ko`。
  - 存储与看门狗：`ufs_qcom.ko` 及 UFS PHY；`qcom_enhance_watchdog.ko` 默认纳入可配置黑名单 `hoa.skip_mods=qcom_enhance_watchdog`（防止早期初始化期被厂商扩展看门狗误复位）。

### 2.2 `hoa_debugd` 线协议与宿主机安全闸门

- **统一帧协议（TCP 与 USB CDC-ACM 串口完全一致）**：
  - 请求：`<CMD> [args...]\n`
  - 响应：`===HOA_BEGIN cmd=<CMD>===\n<payload>\n===HOA_END cmd=<CMD> rc=<N>===\n`
  - 支持指令：`PING`、`STATUS`（内核/uptime/看门狗/UDC/设备节点/`boot.log`）、`DMESG [bytes]`、`PSTORE`、`PS`、`MOUNTS`、`KMODS`、`MEMINFO`、`HILOG_TAIL`、`EXEC <sh>`（15 s 超时保护）、`HEARTBEAT [sec]`、`DISARM`、`REBOOT_ANDROID`、`REBOOT_BOOTLOADER`、`REBOOT_RECOVERY`、`SYSRQ <m|t|w|s|u|b>`、`HELP`。
- **宿主机硬安全闸门（[remote_ctrl.py](../../tools/sm8650_port/debug/remote_ctrl.py) & [pack_waffle_bootimg.py](../../tools/sm8650_port/debug/pack_waffle_bootimg.py)）**：
  - 代码层硬禁止 `fastboot flash` / `erase` / `format` / `oem` / `flashing` / `set_active` / `update`；
  - `pack_waffle_bootimg.py` 与 `remote_ctrl.py safe-boot` 双重强制校验 `hoa.bringup_timer > 0`（默认 `180s`，允许范围 `30..1800s`）与 `panic=5`，缺省即拒绝封包/引导；
  - 所有远程重启、SysRq 及真机 `fastboot boot` 均强制要求显式传入 `--allow-device-control`。

### 2.3 离线 ARM64 实测验收（`19/19 PASS`）

执行 `python3 tools/sm8650_port/debug/build_debug_ramdisk.py`（`docker run --rm --network=none sm8650-kmi-lab:bookworm-arm64`），结果记录于 [remote_debug_selftest.json](../../artifacts/adr002-sm8650/remote_debug_selftest.json)：

| 组件 / 产物 | 类型 | 大小（字节） | SHA-256（前 16 位） | 验证状态 |
|---|---|---|---|---|
| `hoa_rebootbl` | 静态 ARM64 ELF（`-nostdlib` 纯 syscall） | `3,040` | `fb0d8b69bbf6ea7e…` | `-Wall -Wextra -Werror` 通过；`--dry-run` `bootloader`/`android` PASS |
| `hoa_watchdog` | 静态 ARM64 ELF | `704,672` | `e3f420bcb4e863c8…` | 超时退出 `42`、心跳续期、`DISARM` 干净退出 `0` 全 PASS |
| `hoa_debugd` | 静态 ARM64 ELF | `709,872` | `66a8…`（详见 JSON） | 双栈 IPv4 `127.0.0.1` + IPv6 `::1` + 真实 Linux PTY 串口全指令 PASS |
| `busybox`（内嵌救援集） | 静态 ARM64 ELF（88 符号链接） | `1,846,504` | `61781806ad3650b0…` | 独立静态 AArch64 ELF，0 `PT_INTERP` |
| `waffle_debug_overlay.cpio`（仓外） | root 属主 newc initramfs（102 条目） | `3,293,184` | 见 `remote_debug_selftest.json` | **空目录 `chroot` 独立验证 `/bin/sh -n /init` 及 `/bin/hoa_rebootbl --dry-run` PASS** |

---

## 3. Workstream B：一加 12 SM8650 GKI 6.1.141 全量内核编译与全表 KMI 零漂移门禁

### 3.1 全部 5 个 Eclipse Oniro GKI 6.1 补丁审计与落盘结果

目标源码：`OnePlusOSS/android_kernel_oneplus_sm8650@b2696d4a2bda11cb74de35f839ef0cf6ccc1b9cb`（Linux `6.1.141`）；上游补丁源：`device_board_oniro@fb2a6e33/hybris_generic/kernel/gki-6.1/patches/kernel-source`。由可复现构建器 [build_sm8650_gki_image.py](../../tools/sm8650_port/build_sm8650_gki_image.py) 与 [sm8650_ohos_full_patcher.py](../../tools/sm8650_port/kernel/sm8650_ohos_full_patcher.py) 在离线容器内自动执行，完整证据见 [full_kernel_build.json](../../artifacts/adr002-sm8650/full_kernel_build.json)：

| 顺序 | 上游补丁 | 处理方式 | KMI 受保护头文件改动 | 核心说明 |
|---|---|---|---|---|
| 1 | `ohos-adaptation.patch` | **`ADAPTED_KMI_SAFE`** | **0（已移除原 `binder_internal.h` 改动）** | 保留 `drivers/accesstokenid/*`、`hilog`/`hievent` 与 `uapi/binder.h` 增量 ioctl；以 64 分片外部侧表 `binder_token_store.{c,h}` 取代对 `binder_thread`/`binder_transaction` 的直接修改；同步修复上游 `access_tokenid_init_module()` 缺少 `__init` 导致的 `modpost` section mismatch 报错 |
| 2 | `hmdfs.patch` | **`APPLIED_VERBATIM_CLEAN`** | **0** | 58 个新文件（`fs/hmdfs/`），仅增补 `fs/{Kconfig,Makefile}` |
| 3 | `ohos-fs-staged.patch` | **`APPLIED_VERBATIM_CLEAN`** | **0** | 41 个新文件（`fs/{dec,sharefs,epfs}/`），增补 `fs/{Kconfig,Makefile}` 与 1 行 `SE_SBGENFS` |
| 4 | `ohos-dfx-staged.patch` | **`APPLIED_VERBATIM_CLEAN`** | **0** | 39 个新文件（`blackbox`/`hisysevent`/`hungtask`/`ucollection`/`zerohung`），增补 `drivers/staging/{Kconfig,Makefile}` 与 `kernel/hung_task.c` 受条件编译保护的 9 处 hunk |
| 5 | `ohos-usb-f-generic.patch` | **`APPLIED_VERBATIM_CLEAN`** | **0** | 2 个新文件（`f_generic.c`/`u_generic.h`），增补 `drivers/usb/gadget/{Kconfig,function/Makefile}` |

- **6 份高危 KMI 头文件 100% SHA-256 零变动**：`drivers/android/binder_internal.h`、`include/linux/sched.h`、`include/linux/dma-buf.h`、`include/linux/mm_types.h`、`include/linux/fs.h`、`include/trace/hooks/binder.h`。
- **9 项关键内核结构体尺寸与偏移全部 `0 B` 漂移**：`sizeof(binder_thread)=448`、`offsetof(task)=424`、`offsetof(prio_lock)=432`、`sizeof(binder_transaction)=176`、`offsetof(android_vendor_data1)=168`、`sizeof(task_struct)=4800`、`sizeof(dma_buf)=304`、`sizeof(mm_struct)=960`、`sizeof(inode)=704`。

### 3.2 ARM64 `Image` 实产与全量 `Module.symvers` KMI 零漂移门禁

在离线容器（`--network=none`，`ARCH=arm64 LLVM=1`，Debian Clang 14.0.6 + LLD 14.0.6）对 `stock_6.1.141`（335.9 s）与 `waffle_ohos_6.1.141`（341.7 s）执行双轨全量内核构建与 `vmlinux.symvers` 逐符号 CRC 比对：

| 门禁维度 | 基线符号数 | `waffle_ohos` 匹配数 | 缺失 | CRC 漂移 | 结论 |
|---|---|---|---|---|---|
| **`android/abi_gki_aarch64_qcom`**（4,242 原始行 / 4,239 唯一符号） | `3,958`（另 281 为 `=m` 内置模块导出） | **`3,958 / 3,958`** | **`0`** | **`0`** | **`PASS`** |
| **`android/abi_gki_aarch64_oplus`**（415 原始行 / 407 唯一符号） | `399`（另 8 为树外模块及 `b2696d4a` 不存在的 6 个 desc hook） | **`399 / 399`** | **`0`** | **`0`** | **`PASS`** |
| **全量 `vmlinux.symvers` 导出面** | `15,358` | **`15,358 / 15,358`** | **`0`** | **`0`** | **`PASS`**（纯增量 OHOS/Kconfig 导出 `+46`，总计 `15,404`） |

- **ARM64 `Image`（仓外 `0600`）**：`27,539,968 B`（SHA-256 `fdf1e75d1724b5c2…`），offset 56 魔数 `0x644d5241`（`ARMd` 有效），内核 Banner `Linux version 6.1.141`，从 `Image` 二进制直解内嵌 `IKCONFIG`（2,576 项）与 `.config` 100% 一致。
- **全部 14 项 OHOS 内核子系统确认链入 `vmlinux`（156,053 已定义符号）**：`binder_token_store`、`access_tokenid`、`hilog`、`hievent`、`hmdfs`、`sharefs`、`epfs`、`dec_lsm`、`hisysevent`、`zerohung`、`hungtask`、`blackbox`、`ucollection`、`usb_f_generic`；且 `CONFIG_CGROUP_PIDS`、`CONFIG_DMABUF_PROCESS_INFO`、`CONFIG_DRIVERS_HDF`、`CONFIG_HMDFS_FS_ENCRYPTION` 均按 KMI 保护要求保持 `not_set`。

### 3.3 离线打包 Day-1 纯 RAM `boot-waffle-debug-only.img`

以 `pack_waffle_bootimg.py` 将上述全量 SM8650 `Image` 与自包含 `waffle_debug_overlay.cpio`（经 `lz4 -9 -l` 压缩为 `1,866,413 B`）离线封包为 Android Boot Image v4（仓外 `0600`），并通过 `remote_ctrl.py inspect-bootimg` 与 `safe-boot --dry-run` 校验：
- 体积：**`29,413,376 B`（~28.05 MiB）**，SHA-256 `67c97b426bbbf103064e64360643231f2b17fbbdd7984d67b4af30595e9a568c`，`header_version=4`、`header_size=1584`。
- 安全启动命令行：`ohos.boot.hardware=waffle hoa.mode=debug_only hoa.bringup_timer=180 hoa.watchdog_target=android panic=5 log_buf_len=4M sysrq_always_enabled=1`。

---

## 4. 关键如实披露：真机首次 `fastboot boot` 前的三项必须核验闸门

本阶段严格标定为 **`LAB_ONLY_NOT_DEVICE_EVIDENCE`**。在向家中真机发出第一条纯 RAM `fastboot boot` 之前，存在 **3 项不可跳过的客观技术前提**：

1. **工具链与 kCFI/BTF CRC 精确对齐（最关键发现）**：
   - 离线容器内 `sm8650-kmi-lab:bookworm-arm64` 使用的是 Debian Clang 14.0.6 且无 `pahole`（`stock` 与 `waffle_ohos` 双侧均设 `CONFIG_CFI_CLANG=n`、`CONFIG_DEBUG_INFO_BTF=n`），因此**已严格证明我们的 5 份 Oniro 补丁 + `binder_token_store.c` 自身引入 0 漂移**；
   - 但与 `android/abi_gki_aarch64.stg` 比对显示：因缺少 kCFI 与 BTF，`stock` 与 `waffle_ohos` 同为 QCOM `1,250/3,944`、OPLUS `201/376`。**真机要加载一加 12 原厂预编译 `vendor_boot`/`vendor_dlkm` `.ko` 模块，最终真机 `boot.img` 必须用与原厂一致的 AOSP GKI 工具链（`clang-r487747c` + `pahole` + 启用 `CONFIG_CFI_CLANG=y`/`CONFIG_DEBUG_INFO_BTF=y`）重编本套零漂移补丁集**，并与手机实机拉取的 `6.1.157` 原厂 `.ko` `__versions` 段逐条对账！
2. **确认一加 12 真实 Bootloader 解锁状态与 ABL `fastboot boot` 能力**：
   - 此前只读复核中 KernelSU 伪装了 `ro.boot.flash.locked=1`；真机进 Fastboot 前须先做只读核验（或用户确认已解锁）并核实 ABL 允许纯 RAM `fastboot boot`（不刷写任何分区）。
3. **核实原厂 `6.1.157` 实机 `pstore`/`ramoops` 与 `.ko` 清单**：
   - 通过单次白名单只读 ADB 采样，确认原厂 Android 16 上 `/sys/fs/pstore` 是否已激活、记录原厂 `uname -r`（`6.1.157` 精确 SCM 版本串）以及 `vendor_boot`/`vendor_dlkm` 关键 `.ko`（`dwc3-msm.ko`、`qcom-reboot-reason.ko`、`ufs_qcom.ko` 等）的 `__versions` CRC 表，作为真机 GKI 工具链编译的唯一金标准。

---

## 5. 后续真机 Day-1 安全操作规程（待用户逐次授权后执行）

1. **Step P2-0（只读预检，0 写入、0 重启）**：采集一加 12 原厂 `uname -r`、`/proc/cmdline`、`/sys/fs/pstore`、`vendor_boot`/`vendor_dlkm` 模块 `__versions` CRC 金标准表。
2. **Step P2-1（离线 AOSP GKI `clang-r487747c` + `pahole` 重编真机 `Image`）**：将本阶段已证明 0 漂移的补丁集在匹配原厂 `6.1.157` + kCFI + BTF 的 AOSP GKI 工具链下编译，离线验证与 Step P2-0 拉取的原厂 `.ko` `__versions` **100% 匹配（0 拒绝加载）**，再重新打包真机版 `boot-waffle-debug-only.img`。
3. **Step P2-2（首次纯 RAM `debug_only` 无人值守闭环验证）**：
   ```bash
   # 仅纯 RAM 引导（不刷写任何分区，180s 看门狗自动回原厂 Android 16）
   python3 tools/sm8650_port/debug/remote_ctrl.py --allow-device-control safe-boot <boot-waffle-debug-only.img>
   # 自动探测 CDC-ACM / ECM-v4 / 零配置 ECM-v6，在线打印 STATUS 并续期看门狗
   python3 tools/sm8650_port/debug/remote_ctrl.py --auto wait-ready --heartbeat 300
   # 远程探查内核日志、已加载高通模块、GPU/DRM/pstore 节点
   python3 tools/sm8650_port/debug/remote_ctrl.py --auto cmd KMODS
   python3 tools/sm8650_port/debug/remote_ctrl.py --auto cmd EXEC "ls -la /dev/kgsl-3d0 /dev/dri /sys/fs/pstore /dev/block/by-name/super"
   # 验证全自动无人值守软切回原厂 Android 16 或 Fastboot
   python3 tools/sm8650_port/debug/remote_ctrl.py --auto --allow-device-control cmd REBOOT_ANDROID
   ```
4. **Step P2-3（Oniro / OpenHarmony 6.0 RootFS + 轻量 `androidd` + `libhybris` VDI 启动）**：在 Day-1 远程调试与自恢复闭环 100% 跑通后，再切入 `hoa.mode=ohos` 进行真机 Adreno 750 硬件渲染与原生触控/Wi-Fi/音频 Bring-Up。

---

## 6. Step P2-0 真机只读预检实证与 Step P2-1 kCFI+BTF 纯 GKI 100% 金标准对账

### 6.1 Step P2-0 真机只读预检（`DEVICE_READONLY_RECON`）

经用户授权，在不写手机、不碰 `/dev/block/*`、不重启、不执行 Fastboot 的严格只读约束下，完成实机一加 12（`CPH2581` / `OP595DL1` / `pineapple` / Android 16 / 槽位 `_b`）采集，脱敏结果见 [device_p2_0_recon.json](../../artifacts/adr002-sm8650/device_p2_0_recon.json)：

1. **真实解锁状态确认**：`getprop` 上报 `green`/`locked` 确系 `/data/adb/modules/susfs4ksu` 伪装；`/proc/bootconfig` 与 `/proc/cmdline` 实证 `androidboot.verifiedbootstate = "orange"`、`androidboot.vbmeta.device_state = "unlocked"`、`androidboot.bootdevice = "1d84000.ufshc"`、`sys.usb.controller = a600000.dwc3`。
2. **硬件 `pstore/ramoops` 实机生效**：`/sys/firmware/devicetree/base/reserved-memory/ramoops_region` 总容量 `2,359,296 B`（`2.25 MiB`，物理地址 `0xbffdc0000`），其中 `console_size = 256 KiB`、`pmsg_size = 2.0 MiB`，`/sys/fs/pstore` 已挂载、`/dev/pmsg0` 在线。
3. **433 个实机 `vendor_dlkm` `.ko` 模块 CRC 金标准**：只读导出全部 433 个实机 `.ko` 至仓外私有目录并离线解析 `__versions`，共提取 `2,634` 个内核导入符号，与 `OnePlusOSS/android_kernel_oneplus_sm8650@b2696d4a`（`6.1.141`）的 `android/abi_gki_aarch64.stg` 达成 **`2,634 / 2,634`（100.00%、0 失配）**，实证 Android 14 GKI 6.1 KMI 跨 `6.1.141`/`6.1.157` 完全冻结，且实机 `boot` 内核为纯 `gki_defconfig`（无 LTO、`CONFIG_CFI_CLANG=y`、`CONFIG_DEBUG_INFO_BTF=y`、`CONFIG_MODULE_ALLOW_BTF_MISMATCH=y`、`CONFIG_MODULE_SIG_PROTECT=n`、`CONFIG_USB_CONFIGFS_RNDIS=n`）。
4. **两项 Day-1 关键实机架构修正（已落盘并通过 `22/22` 自测）**：
   - `dwc3-msm.ko` 与 24 模块 USB+PON 依赖闭包位于 `super` 内 `vendor_dlkm_b`（EROFS），而非 `vendor_boot`；新增零依赖静态 ARM64 `super` 只读映射器 [hoa_dynparts.c](../../tools/sm8650_port/debug/hoa_dynparts.c)（支持 `liblp` v10.0/v10.2 与 `DM_READONLY_FLAG`）并在 Stage 1a 只读挂载 `/vendor_dlkm` 加载 24 模块闭包后再绑定 `a600000.dwc3`；同时将主启动脚本双份落盘为 `/init` 与 `/sbin/hoa_init` 并在 cmdline 指定 `rdinit=/sbin/hoa_init`，防止 Qualcomm Android 16 ABL 拼接原厂 `init_boot` 覆盖 `/init`。
   - 实机发现 `oplus_bsp_dfr_pmic_watchdog.ko`（超时可能拉入 Qualcomm RAMDUMP/900E）与 `oplus_bsp_dfr_init_watchdog.ko`，已加入默认 `HOA_SKIP_MODS` 黑名单。

### 6.2 Step P2-1 真机版 kCFI+BTF 纯 GKI 6.1 内核离线重编与全量对账（`LAB_ONLY_NOT_DEVICE_EVIDENCE`）

在离线 `--network=none` 容器 `sm8650-gki-cfi-lab:bookworm-arm64`（Debian Clang `16.0.6` + LLD `16.0.6` + `pahole v1.24`）中，由 [build_sm8650_gki_cfi_image.py](../../tools/sm8650_port/build_sm8650_gki_cfi_image.py) 与 [waffle_ohos_gki_cfi.fragment](../../tools/sm8650_port/kernel/waffle_ohos_gki_cfi.fragment) 以纯 `gki_defconfig`（不混入 `pineapple_GKI.config`）叠加全部 5 份零漂移 Oniro 补丁完成真机目标构建，脱敏证据见 [device_gki_cfi_build.json](../../artifacts/adr002-sm8650/device_gki_cfi_build.json)：

| 验证门禁 | 实测结果 | 失配 / 缺失 | 结论 |
|---|---|---|---|
| **实机一加 12 全部 433 个 `.ko` `__versions` CRC 金标准** | **`2,634 / 2,634`**（`vmlinux` `2,624` + GKI `system_dlkm` `rfkill`/`libarc4` `10`） | **`0 / 0`** | **`100.00% PASS`** |
| **全量 `android/abi_gki_aarch64.stg` 参考表** | **`8,465 / 8,465`**（QCOM **`4,215 / 4,215`**、OPLUS **`376 / 376`**） | **`0 / 0`** | **`100.00% PASS`** |
| **kCFI 运行时 32 位 Type-ID 逐位比对（Clang 16.0.6 vs 实机 `.ko` Android Clang 17.0.2 `r487747c`）** | **`8 / 8`**（`dwc3_msm_probe`/`ramoops_probe` `0x63df1691`、`reboot_mode_notify`/`dwc3_msm_vbus_notifier` `0x2a4cec24`、`devm_reboot_mode_release` `0x9023f438`、`kgsl_open`/`binder_open` `0x8f07ca55`、`kgsl_ioctl`/`binder_ioctl` `0xe01408cd`） | **`0`** | **`100.00% BIT-EXACT`** |
| **内核特性与安全完整性** | `.BTF` `5,744,111 B`、`2,067` 个 `__kcfi_typeid_*`、6 份受保护头文件 SHA-256 0 改动、14/14 OHOS 子系统链入、`CONFIG_MODULE_SIG_PROTECT=n`、`CONFIG_DEVTMPFS=y` | **`0`** | **`PASS`** |

- **真机目标 `Image`（仓外 `0600`）**：`36,125,184 B`（`34.45 MiB`），SHA-256 `f8d4bfc8e345b91fe0dafbaaa41624cda0bef76271e061af8560aca99ae4d838`（历史 `.141` 验证件，**已由 §7 的 `6.1.157` 防 900E 基线正式取代，禁止用 `.141` 上真机**）。

---

## 7. Step P2-1b：切换实机同源 `6.1.157 (7a7ae28e849b)` 防 900E 基线与全量 977 OTA 模块门禁

结合用户提供的真实一加 12（OOS `16.0.10.601`）5 项防 900E 复盘与全分区 OTA 模块只读核验，我们定位了 `.141` 触发 Qualcomm 900E RAMDUMP 的精确内核差异，并在零真机触碰下完成了 **`6.1.157`（`OnePlusOSS/android_kernel_common_oneplus_sm8650` `oneplus/sm8650_b_16.0.0_oneplus_13r` @ `7a7ae28e849b0f9b42b8b6fc26feebe1864bf7ac`）** 双轨重建与全量 977 模块对账。

### 7.1 `.141` vs `.157` 导致 900E 的精确根因与 5 项防 900E 最小配方

- **实证 `.141` → `.157` 差异**：同工具链与同 5 份 Oniro 补丁下，`6.1.157 (7a7ae28e849b)` 相对 `6.1.141 (b2696d4a)` 新增 `CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y`（导出 `vendor_data_pad`）、`CONFIG_BLK_MQ_USE_LOCAL_THREAD=y` 以及 **`+207` 个 `vmlinux` 导出（含 64 个新 `android_vh_*`/`android_rvh_*` vendor hook，共 192 个 tracepoint/traceiter/SCK 符号 + 15 个核心导出）**；首阶段 `vendor_boot` 模块在 `/vendor_dlkm` 之前运行，依赖 `.157` 基线符号与 `vendor_data_pad`，故纯 `.141` 即便二阶段 433 `.ko` 匹配仍会在 30 s 内进入 900E。
- **全部 5 项防 900E 最小配方已代码化为硬门禁**：
  1. 源码基线强制锁定 `OnePlusOSS/android_kernel_common_oneplus_sm8650@7a7ae28e849b`（`Linux 6.1.157`）；
  2. 关闭 `CONFIG_SLIM_SCHED` 与 `CONFIG_SCHED_CLASS_EXT`（`0` 个 `scx_*`/`hmbird*` 符号冲突）；
  3. 删除 `block/blk-mq.c` 中的 `EXPORT_SYMBOL_GPL(test_task_ux);`（消除与 `vendor_boot` `oplus_bsp_sched_assist.ko` 重复符号冲突）；
  4. 关闭 `CONFIG_MODULE_SIG_PROTECT` 与 `CONFIG_MODULE_SIG_FORCE`（避免拒载 `system_dlkm` 60 个原厂签名模块中导出 protected GKI 符号的 25 个模块）；
  5. 打包无陈旧 AVB footer、header v4 `os_version = 0x1c0001aa`（`14.0.0` / `2026-10`）的干净镜像（`remote_ctrl.py` 硬拒绝含 `AVBf` footer 的镜像），且不注入 KPM（`0` KPM 符号）。

### 7.2 `6.1.157 (7a7ae28e849b)` 全量 6 维门禁实测结果（`PASS`，`LAB_ONLY_NOT_DEVICE_EVIDENCE`）

由 [build_sm8650_157_gki_cfi_image.py](../../tools/sm8650_port/build_sm8650_157_gki_cfi_image.py) 与 [waffle_ohos_157_gki_cfi.fragment](../../tools/sm8650_port/kernel/waffle_ohos_157_gki_cfi.fragment) 构建，完整证据见 [device_157_gki_cfi_build.json](../../artifacts/adr002-sm8650/device_157_gki_cfi_build.json) 与 [device_157_all977_ota_gate.json](../../artifacts/adr002-sm8650/device_157_all977_ota_gate.json)：

| 验证门禁 | 实测结果 | 失配 / 缺失 / 重复 | 结论 |
|---|---|---|---|
| **Gate 1：`stock_6.1.157_clean` vs `waffle_ohos_6.1.157` 全表 `Module.symvers`** | **`15,937 / 15,937`**（`vmlinux` `15,571/15,571`、QCOM `4,289/4,289`、OPLUS `399/399`、+34 纯增量 OHOS 导出） | **`0 / 0 / 0`** | **`100.00% PASS`** |
| **Gate 2：实机 433 个 `/vendor_dlkm` `.ko` CRC 金标准** | **`2,634 / 2,634`**（`vmlinux` `2,624` + GKI `system_dlkm` `10`） | **`0 / 0`** | **`100.00% PASS`** |
| **Gate 3：`6.1.157` 全量 `android/abi_gki_aarch64.stg`** | **`8,744 / 8,744`**（QCOM `4,275/4,275`、OPLUS `384/384`） | **`0 / 0`** | **`100.00% PASS`** |
| **Gate 4：首阶段 `143/143` `vendor_boot` + 全量 `977` 原厂 OTA `.ko`（`484 vendor_boot` + `433 vendor_dlkm` + `120 system_dlkm`）** | 首阶段 **`1,476 / 1,476`**；全量 977 模块 `0` CRC 失配、`0` 内核-模块重复导出（仅 32 项未加载 13R `scx` 预期缺失）；对照已稳开机 `phase3` **`8,453 / 8,454`**（0 漂移，唯一 1 项为 977 模块均未引用的 `schedtune_task_boost`） | **`0` 失配 / `0` 重复** | **`100.00% PASS`** |
| **Gate 5：kCFI 32 位 Type-ID 逐位比对（Clang 16.0.6 vs 实机 `.ko` Clang 17.0.2 `r487747c`）** | **`8 / 8`**（`0x63df1691`/`0x2a4cec24`/`0x9023f438`/`0x8f07ca55`/`0xe01408cd`） | **`0`** | **`100.00% BIT-EXACT`** |
| **Gate 6：防 900E 5 项 + 实机 `/proc/config.gz` 38 项关键配置** | `38 / 38` 一致；6 受保护头文件 0 改动；9 结构体 0 B 漂移；14/14 OHOS 子系统链入；`.BTF` `5.57 MiB`；`0` `test_task_ux`/`scx`/`KPM` | **`0`** | **`PASS`** |

### 7.3 待用户在场授权后的双阶梯安全实测镜像（均存仓外 `0600`，`os_version=0x1c0001aa`，无 AVB footer，无 KPM）

1. **Step P2-2A（超安全第一步——纯内核入原厂 Android 16，已于 §8 真机实测 PASS）**：官方 `clang-r487747c` 版 `boot-waffle-157-r487747c-ohos-kernel-only-noavb.img`（`36,413,440 B`，SHA-256 `472c88149a93d707…`，`ramdisk_size=0`，`cmdline="panic=5 log_buf_len=4M qcom_dload_mode.download_mode=0"`）。
2. **Step P2-2B（无人值守远程调试闭环，镜像已就绪待授权）**：官方 `clang-r487747c` 版 `boot-waffle-157-r487747c-debug-only-noavb.img`（`38,678,528 B`，SHA-256 `61e3936a7a889f37…`，`ramdisk_size=2,264,564 B` LZ4-legacy，`cmdline="rdinit=/sbin/hoa_init ohos.boot.hardware=waffle hoa.mode=debug_only hoa.bringup_timer=180 hoa.watchdog_target=android panic=5 log_buf_len=4M sysrq_always_enabled=1 qcom_dload_mode.download_mode=0"`）。实证 `hoa_dynparts` 只读挂 `vendor_dlkm_b` 拉起 `a600000.dwc3` + `hoa_debugd` 双栈 TCP/CDC-ACM + `hoa_watchdog` + 远程 `REBOOT_ANDROID` 无人值守闭环。

---

## 8. Step P2-2A：一加 12（`SM8650`）真机纯内存态 `fastboot boot` 首启实证（`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

经用户明确授权（纯内存态 `fastboot boot`，**0 次 `fastboot flash`/`erase`/持久化分区写入、0 次向手机写文件**），在独立 32 核环境中使用 **官方 AOSP `clang-r487747c`（Clang 17.0.2 + LLD 17.0.2）+ Qualcomm Kleaf Bazel（`//msm-kernel:pineapple_gki_dist`）** 将全部 5 份零漂移 Eclipse Oniro GKI 6.1 补丁（`binder_token_store.c`、`access_tokenid`、`hmdfs`、`ohos-fs-staged`、`ohos-dfx-staged`、`ohos-usb-f-generic`）与 5 项防 900E 配方合入 `6.1.157 (7a7ae28e849b)` 完整构建，并在实体一加 12（`CPH2581` / `OP595DL1` / `pineapple` / 槽位 `_b`）上一次性引导成功、全量实测并干净回切原厂 UFS Android 16，脱敏证据见 [device_p2_2a_boot_result.json](../../artifacts/adr002-sm8650/device_p2_2a_boot_result.json)。

### 8.1 上机前官方 `clang-r487747c` 零漂移复核（100.00% 逐位一致）

| 预检门禁 | 实测结果 | 失配 / 缺失 / 重复 | 结论 |
|---|---|---|---|
| **对照已真机稳开机 `phase3` 全量 `vmlinux` `Module.symvers`** | **`8,454 / 8,454`**（0 缺失、0 多余、0 漂移） | **`0 / 0 / 0`** | **`100.00% BIT-EXACT`** |
| **对照 `phase3` `vmlinux` 全量 kCFI `__kcfi_typeid_*`** | **`1,995 / 1,995`**（OHOS `vmlinux` 共 `2,042` 项） | **`0 / 0`** | **`100.00% BIT-EXACT`** |
| **首阶段 `143/143` `vendor_boot` + 全量 `977` 原厂 OTA `.ko`** | 首阶段 `1,476 / 1,476`；`484 vendor_boot` + `433 vendor_dlkm` + `60 system_dlkm` 全部 0 CRC 冲突、0 重复导出 | **`0 / 0`** | **`100.00% PASS`** |
| **内嵌 `Image` `IKCFG`（6,618 行）** | `28 / 28` 必需项 `=y`，`0 / 6` 禁用项（`MODULE_SIG_PROTECT`/`SLIM_SCHED`/`SCHED_CLASS_EXT`/`CGROUP_PIDS`/`DMABUF_PROCESS_INFO`/`DEVTMPFS_MOUNT` 全关） | **`0`** | **`PASS`** |

### 8.2 真机纯内存态启动与实时验证结果

1. **启动耗时与零故障指标**：
   - `adb reboot bootloader` → `13.0 s` 进入 Fastboot（`current-slot: b`、`unlocked: yes`、`product: pineapple`）；
   - `remote_ctrl.py --allow-device-control safe-boot boot-waffle-157-r487747c-ohos-kernel-only-noavb.img`：`0.850 s` 下载 + `0.339 s` 启动；
   - **`17.9 s` ADB 在线，`24.3 s` 达成 `sys.boot_completed=1`**，全程 **0 次 Qualcomm 900E**；
   - 完整 `dmesg`（`10,214` 行 / `1,035,196 B`，存仓外 `0600`）审计：**`0` 条模块 CRC 失配（`disagrees about version`）、`0` 条 kCFI 异常、`0` 条 Kernel Oops/Panic、`0` 条 `binder_token_store` 错误**；`qcom_dload_mode` 实机生效（`qcom_dload_probe: Current dump mode: 0x0`，`/sys/module/qcom_dload_mode/parameters/download_mode = 0`）。
2. **真机 OHOS 内核接口全部存活**：
   - 字符设备与文件系统：`/dev/access_token_id`（`10, 117`）、`/dev/dec`（`10, 126`）、`/dev/bbox`（`503, 0`）、`/proc/devices` `504 hilog`、`/proc/filesystems` 含 `hmdfs` / `sharefs` / `epfs`；
   - `dmesg` 实机初始化日志实证：`binder_token_store: KMI-safe binder token side-table initialized (buckets=1024, shards=64)`、`access_token_id: access_tokenid init success`、`hmdfs_init_configfs`、`Registering sharefs`、`hilog dynamic major 504`、`bbox` 就绪；
   - `/proc/config.gz` 与 `/proc/kallsyms` 实机验证 18 项 OHOS 核心配置与 7 项核心符号在线。
3. **原厂 624 个硬件驱动模块完整共存与亮屏验证**：
   - 共加载 **`624`** 个原厂模块：`msm_kgsl`（GPU）、`msm_drm`（显示）、`dwc3_msm`（USB）、`ufs_qcom`（UFS）、`qca_cld3_kiwi_v2` + `cnss2`（`wlan0` `UP/LOWER_UP`）、`adsp_loader_dlkm`、`qcom_pon`、`qcom_dload_mode`，且 **`oplus_binder_strategy` 与 `oplus_vip_binder`（`oplus_binder_vip_sysfs_init success`）与 `binder_token_store` 零冲突共存**；
   - `SurfaceFlinger` HWC Display 0 激活，亮屏抓取实机 `1440×3168`（2K）锁屏 PNG（`2,807,416 B`，含隐私通知故严格存仓外 `0600` 不入库）并目视确认硬件渲染清晰正常。
4. **无人值守远程回切未改动原厂 UFS 验证**：
   - 执行 `adb reboot` 后 **`26.9 s` 原厂 ADB 在线、`33.2 s` 达成 `sys.boot_completed=1`**；
   - 复核原厂 UFS 零改动：`/dev/access_token_id` 消失、`hmdfs` 消失、`/sys/module/qcom_dload_mode/parameters/download_mode` 恢复 `1`、`/proc/cmdline` 无 `download_mode=0`、槽位仍为 `_b`。

> **严谨口径披露**：Step P2-2A 实证我们的零漂移 `6.1.157` OHOS 内核可在实体一加 12 上纯内存态干净点亮原厂 Android 16、加载全部 624 个硬件驱动并激活全部 OHOS 内核接口且安全回切原厂 UFS；**不宣称**已完成 Step P2-2B（`debug_only` 预 chroot USB 调试闭环）或 Step P2-3（OpenHarmony / Oniro 用户态 RootFS + `libhybris` 启动）或商业应用市场下载。

---

## 9. Step P2-2B Attempt 1 诚实复盘（`FAILED_EARLY_HALT`，零刷写）

经用户授权尝试对带 `2.26 MiB` 自定义 LZ4-legacy ramdisk 与 `rdinit=/sbin/hoa_init` 的 `boot-waffle-157-r487747c-debug-only-noavb.img`（SHA-256 `a74cd2d6…`、`120s` 看门狗、0 次刷写）执行纯内存态 `fastboot boot`，结果如实记录于 [device_p2_2b_attempt1_result.json](../../artifacts/adr002-sm8650/device_p2_2b_attempt1_result.json)：

1. **实测现象**：Fastboot 返回 `Sending 'boot.img' (37776 KB) OKAY`、`Booting OKAY`，`14:41:19.997` 断开后 macOS 内核 USB 日志未再捕获任何 USB 枚举事件（无 CDC-ACM/ECM、无 `05c6:900e`、无 ADB/Fastboot，`Port-USB-C@1 ConnectionActive=Yes`），且 `120s` 看门狗未触发重启；已立即停止未重试。
2. **离线对照原厂固件与 Oniro 参考实现（零真机触碰）**：
   - 核验原厂一加 12 OTA 镜像：`stock-ota/boot.img` 为 `header_version=4, ramdisk_size=0, os_version=0x1c0001aa`；`stock-ota/vendor_boot.img` 为 `header_version=4, ramdisk_size=18,560,324 B`（LZ4-legacy，8 块，含 `143` 项 `modules.load` 与 `201 B` `bootconfig`）。
   - 核验 Eclipse Oniro 7.0 上游参考：Android 14+ 独立 `init_boot` 机型（`ansuz`，`build_init_boot_chainload.sh`）**将链式 ramdisk 拼接至 `init_boot` 而非 `boot.img`**；而无需 `init_boot` 的 Android 12 首发机型（`bluejay`）才将 ramdisk 放进 `boot.img`。
   - **待证根因**：本次停止发生在 `/sbin/hoa_init` 启动 `hoa_watchdog` 与 `qcom-dload-mode.ko` 清除 DLOAD cookie 之前（ABL 解析 `init_boot` 机型非空 `boot.img` ramdisk 冲突或早期内核解压/启动阶段）；待用户回家长按电源+音量加 10 秒重启回未改动原厂 Android 16 后，立即采集 `/sys/fs/pstore/{console-ramoops-0,pmsg-ramoops-0}` 定位精确报错行。
3. **新增运行安全铁律**：涉及首次自定义 ramdisk 或 ABL 早期启动链实验，**仅在用户在设备旁可按实体键时执行**；远程无人值守期间仅执行零真机触碰的离线/构建机工程任务。

### 9.2 Step P2-2B Attempt 2：内嵌 `CONFIG_INITRAMFS_SOURCE`（`ramdisk_size=0`）根治方案真机全线 `PASS`（`DEVICE_RAM_ONLY_EVIDENCE`，0 刷写）

用户强制重启恢复原厂 Android 16 后，经只读核验原厂 `vendor_boot`（`/lib/modules/` 已内建 `qcom-dload-mode.ko`、`eud.ko`、`dwc3-msm.ko`、`ufs_qcom.ko`、`qcom-reboot-reason.ko` 及 `143` 项 `modules.load`）与 6.1.157 内核 `init/initramfs.c:do_populate_rootfs()`，实施了零持久刷写根治方案：

1. **核心机制**：将 `waffle_debug_overlay.cpio.gz`（`1,945,021 B`）经 `CONFIG_INITRAMFS_SOURCE="usr/waffle_debug_overlay.cpio.gz"`（保持 `CONFIG_INITRAMFS_FORCE=n`）直接编入官方 `clang-r487747c` 6.1.157 OHOS `Image`（`38,308,352 B`，SHA-256 `7bee8fdad10ce1c7…`），保持 `boot.img` v4 **`ramdisk_size = 0`**（与 Step P2-2A 完全同构，彻底规避高通 `init_boot` 机型 `fastboot boot` 外挂 ramdisk 的 ABL 限制）。上机前零漂移复核：对照 Step P2-2A `vmlinux` `Module.symvers` **`8,454 / 8,454`（0 漂移）**、kCFI Type-ID **`2,042 / 2,042`（0 失配）**。
2. **三阶段真机实测结果（[device_p2_2b_live_pass.json](../../artifacts/adr002-sm8650/device_p2_2b_live_pass.json)，全程 0 次刷写 / 0 次 900E）**：
   - **Stage 1（不带 `rdinit` 纯校验入原厂 Android 16）**：`16.8 s` ADB 在线、`21.3 s` `sys.boot_completed=1`，实机 `/proc/config.gz` 确认 `CONFIG_INITRAMFS_SOURCE="usr/waffle_debug_overlay.cpio.gz"`、`CONFIG_INITRAMFS_FORCE` 关闭，`/dev/access_token_id` 存活、`qcom_dload_mode=0`、`dmesg` 零 initramfs 解压报错。
   - **Stage 2（看门狗无人值守自恢复实证）**：纯内存态引导 `rdinit=/sbin/hoa_init hoa.mode=debug_only hoa.bringup_timer=120`，`6.3 s` 枚举出 `OnePlus12-SM8650-Debug`（`0x1d6b:0x0104`）；未发送心跳时，`120 s` 看门狗在零人工介入下自动干净重启回未改动原厂 Android 16（`141.6 s` ADB 自动在线，0 次 900E）。
   - **Stage 2b（macOS 放行配件连接后 `hoa_debugd` 全套命令与远程主动回切实证）**：
     - **`5.09 s`**：macOS 免 sudo 自动挂起原生 USB CDC-ECM 网卡 `en15`；
     - **`6.20 s`**：IPv6 链路本地直连 `fe80::48:4fff:fe41:1201%en15:5556` 秒通 **`hoa_debugd`（PID `4551`）**，`PING` 返回 `PONG uptime_ms=6202`，`HEARTBEAT` 续租至 `180 s`；
     - **`STATUS` & `DMESG`（`32,823 B`）实机证明**：`stage=1 loaded_modules=163 failed_modules=0`（精准跳过黑名单 `qcom_enhance_watchdog`）、零依赖静态 C `hoa_dynparts` 成功解析一加 12 真实 `super` LP 元数据并只读映射 `/dev/mapper/vendor_dlkm_b`（`95,232` 扇区）、`force_usb_peripheral_role()` 将 `a600000.ssusb` 从 `NONE` 切换为 `DEVICE/peripheral` 并绑定 `a600000.dwc3`、`ttyGS0=yes`、`hoa_watchdog`（PID `154`）持续武装；
     - **`7.7 s → +14.55 s`**：远程下发 `REBOOT_ANDROID`（`rc=0`）后 **`14.55 s`** 自动干净回到未改动原厂 Android 16（复核 `/dev/access_token_id` 消失、`download_mode=1`）。
3. **同步完成的一加 12 双系统无损存储勘测（只读）**：
   - 实证 `userdata`（`466 GiB`）底层使用高通硬件 `dm-default-key`（`aes-xts-plain64 wrappedkey_v0`），不可在 initramfs 阶段免解密直挂；
   - 实证 `super`（`16,384 MiB`）完全未加密，且当前 7 个 `Group: cow` 分区（`5,912.7 MiB`）未被活动槽 `_b` 任何 `linear` 映射表引用；叠加 `super` 尾部已有 `1,046 MiB` 空闲共约 **`6.80 GiB`** 可用空间，而紧缩后的 6 个 Oniro 7.0 + Halium 16 只读分区（`2.38 GiB`）+ 独立 `ohos_data_b`（`2–3 GiB`）合计仅 **`~5.4 GiB`**，可完整保留原厂 Android 16 与 466 GiB 个人数据实现无损双系统。

---

## 10. Step P2-3（零真机触碰）：Halium 16 ABI 实证、无 root 镜像制作与 Oniro 7.0 `DELTA-02`–`DELTA-08` 编译自测（`LAB_ONLY_NOT_DEVICE_EVIDENCE`，`12/12 PASS`）

在 0 次真机/ADB/Fastboot 触碰约束下，利用 32 核构建机与离线 ARM64 容器完成了原架构规划中全部剩余 7 项一加 12（`waffle` / `SM8650`）用户态与桥接层改造，脱敏证据见 [oniro_waffle_p3_build.json](../../artifacts/adr002-sm8650/oniro_waffle_p3_build.json)：

1. **UBports Halium 16 ARM64 二进制 ABI 核验与无 root 镜像生成（解决架构阻塞项 `P0-2`）**：
   - 拉取并校验官方 SHA-256 锁定 UBports Halium 16 ARM64（`halium_halium_arm64.tar.xz`，SHA-256 `d2d93e08…`，`136 MiB`），通过 `llvm-readelf` / `llvm-nm` 实证：
     - `libhwc2_compat_layer.so`（`394,912 B`）链接 **`android.hardware.graphics.composer3-V4-ndk.so`**（向下兼容 SM8650 HWC3 v3，导出全部 27 个 `hwc2_compat_*` C 接口）；
     - `libui_compat_layer.so`（`15,344 B`）配合 `android.hardware.graphics.allocator-V2-ndk.so` + `android.hardware.graphics.mapper@4.0.so`（导出全部 8 个 `graphic_buffer_*` C 接口），完整覆盖一加 12 QTI Allocator + HIDL 4.0 Mapper。
   - 无 root 构建并通过 `e2fsck -fn` 校验两份一加 12 专用分区镜像（存构建机仓外）：
     - **`halium_system_waffle.img`**（`418 MiB`，SHA-256 `fa65cbe2…`）：已注入 `/halium-overlay/hybris-system-first-deps`（Android 16 无 VNDK 链接器命名空间隔离）与 `/halium-overlay/hybris/netbpfload.rc`（`# 0 0 36 0 0 #`，修复 `libmeminfo` 静态构造 `abort()`）；
     - **`halium_apex_waffle.img`**（`192 MiB` ext4，SHA-256 `7b5e0b80…`）：扁平化提取 `com.android.runtime`（21 文件，含 Bionic `libc/libm/libdl/linker64`）、`com.android.i18n`（12 文件）与 `com.android.vndk.v34`（246 文件），共 `279` 文件。
2. **一加 12 全部剩余 7 项 Oniro 7.0 补丁落盘、跨编与离线自测（`12/12 PASS`）**：
   - 工具链：[apply_waffle_oniro_deltas.py](../../tools/sm8650_port/oniro_waffle/apply_waffle_oniro_deltas.py)（幂等落盘 `DELTA-02`–`DELTA-08` 至 4 个锁版本 Oniro 7.0 仓库：`device_board_oniro@fb2a6e3`、`device_soc_oniro@304d3a1`、`vendor_oniro@1953242`、`libhybris@d352e5f`）与 [build_and_test_waffle_oniro.py](../../tools/sm8650_port/oniro_waffle/build_and_test_waffle_oniro.py)。
   - **已落盘改造**：`DELTA-02`/`03`/`04`（4 处 `PreloadGrallocMapper` 注入 QTI `android.hardware.graphics.mapper@4.0-impl-qti-display.so`）、`DELTA-05`（`hooks.c` 新增 7 条 SM8650 `/odm` + `/vendor/{firmware_mnt,dsp,bt_firmware}` 重定向）、`DELTA-06`（`init-chainload.sh` 新增 `waffle` 槽位保护挂载、`odm` 只读、`modem`/`dsp`/`bluetooth` 只读固件与 `panic=5`）、`DELTA-07`（`androidd.c` 新增 `g_nv_parts_waffle[4]` 复制不改出厂分区 + 5 处 SM8650 共享节点 `/dev/{kgsl-3d0,synx,qseecom,smcinvoke,hbtp_input}` 防 SELinux 重标与条件绑定）、`DELTA-08`（`init.waffle.cfg`、`init.waffle.usb.cfg` 锁定 `a600000.dwc3`、`fstab.waffle` 锁定 `1d84000.ufshc`、`waffle.para` 及 `BUILD.gn` 注册）。
   - **真实 ARM64 交叉编译与运行验证（`--network=none` 容器）**：`androidd_waffle`（`1,015,496 B`，Clang `-Werror` 与静态 GCC `-Werror` 双通，SHA-256 `3bef2d1c…`）、`rebootbl_waffle`（`1,664 B` `-nostdlib` 静态 ELF，SHA-256 `49f03f6f…`）、`hooks.c` 10 组真实 ARM64 重定向实测全过、`androidd.c` 4 NV + 8 共享节点实测全过、`init-chainload-waffle.sh` `sh -n` 通过、全部 JSON/`fstab`/`para`/`BUILD.gn` 校验通过（`12/12 PASS`）。
   - **全量 OpenHarmony 7.0 `hybris_generic` RootFS 编译容量提示**：GitHub Release `v7.0.5` 仅发布 `oniro_emulator(_arm64).zip`，`hybris_generic` 需从 OpenHarmony 7.0 源码编译（约需 `160–220 GiB` 可用空间）；已于下方 §11 经用户授权挂载独立 458 GiB NVMe 分区完成全量编译。

---

## 11. Step P2-3 Part 2（零真机触碰）：全量 Eclipse Oniro 7.0 `hybris_generic` ARM64 RootFS 源码构建与 16/16 二进制校验（`LAB_ONLY_NOT_DEVICE_EVIDENCE`，`PASS`）

经用户授权在独立 32 核构建机挂载未使用的第二块 NVMe 硬盘（`458 GiB` ext4），在 **0 次真机/ADB/Fastboot 触碰** 下完成了完整 **Eclipse Oniro `OpenHarmony-7.0-Release` (`oniro.xml`)** 源码全量拉取、补丁合入、受限 cgroup 编译与镜像内无 root 二进制核验，脱敏证据见 [oniro_waffle_rootfs_build.json](../../artifacts/adr002-sm8650/oniro_waffle_rootfs_build.json)：

1. **构建链路与上游 `bluejay` 逐项对账增强**：
   - 在 458 GiB 独立分区完成 `repo init`/`repo sync -c --depth=1` + `git lfs pull`（`66 GiB`，`8m10s`），核验 4 个 Oniro 仓库精确锁定至已审计提交（`device/board/oniro@fb2a6e3`、`device/soc/oniro@304d3a1`、`vendor/oniro@1953242`、`third_party/libhybris@d352e5f`）。
   - 执行上游 `device/board/oniro/system_patch/do_patch.sh`（0 冲突注册 `hybris_generic` 及全量 Oniro 系统补丁）与 `./build/prebuilts_download.sh --disable-rich`。
   - 对照上游 `bluejay` 做全量对账后，将 [apply_waffle_oniro_deltas.py](../../tools/sm8650_port/oniro_waffle/apply_waffle_oniro_deltas.py) 升级为双布局自动识别（`ohos` / `flat`）并提前修补 3 处关键项后幂等落盘：
     - **`DELTA-06`**：在 `init-chainload.sh` 顶层 `case "$HYBRIS_DEVICE"` 白名单显式加入 `waffle`（避免运行时被静默重置为 `x23`）；
     - **`DELTA-08` (`ueventd.config`)**：补充 Adreno 750 `/dev/kgsl-3d0`、`/dev/synx`、`/dev/dma_heap/qcom,{system,system-uncached,display,qseecom,qseecom-ta}`、`/dev/dma_heap/reserved`、`/dev/hbtp_input`、`/dev/smcinvoke`、`/dev/qseecom`、`diag`/`subsys_*` 设备权限；
     - **`DELTA-08` (`display_manager_config.xml`)**：新增 `custom_conf/window/devices/waffle/display_manager_config.xml`（一加 12 `1440×3168` 2K QHD+ 屏幕，`<dpi>560</dpi>` → `411×905 vp`）并注册至 `custom_conf/window/BUILD.gn`。
   - 使用官方 `oniro-oh-standard:3.2` 容器配合硬 cgroup 限流（`--cpus=22 --memory=56g --memory-swap=56g --oom-score-adj=500` + `nice 10 / ionice` + `--ninja-args=-j20 --ninja-args=-l22`）执行 `./build.sh --product-name hybris_generic --ccache`，**一次性通过全部 `127,920` 个 Ninja 目标**（续编耗时 `1h19m45s`，退出码 `0`，剩余 NVMe 空间 `269 GiB`）。
2. **全量镜像无 root 校验（[verify_waffle_rootfs_images.py](../../tools/sm8650_port/oniro_waffle/verify_waffle_rootfs_images.py)，`16/16 PASS`）**：

| 产物 / 校验项 | 镜像内路径 / 规格 | 大小 | SHA-256（前 16 位） | 结果 |
|---|---|---|---|---|
| `system.img` | ext4，`e2fsck -fn` 洁净 | `2,147,483,648 B` (2048 MiB) | `78c665022289a6c6…` | **PASS** |
| `vendor.img` | ext4，`e2fsck -fn` 洁净 | `268,431,360 B` (256 MiB) | `3b7cc927ce9c270b…` | **PASS** |
| `sys_prod.img` | ext4，`e2fsck -fn` 洁净 | `52,428,800 B` (50 MiB) | `1b09125ce20d32ea…` | **PASS** |
| `chip_prod.img` | ext4，`e2fsck -fn` 洁净 | `52,428,800 B` (50 MiB) | `604d2eec53b75fc1…` | **PASS** |
| `DELTA-02` 显示 Buffer VDI | `vendor.img:/lib64/passthrough/libdisplay_buffer_vdi_impl.z.so`（AArch64 ELF，含 QTI Mapper） | `20,656 B` | `6dab76b78179dd41…` | **PASS** |
| `DELTA-03` 显示 Composer VDI | `vendor.img:/lib64/passthrough/libdisplay_composer_vdi_impl.z.so`（AArch64 ELF，含 QTI Mapper） | `79,336 B` | `43589e911a8b1b65…` | **PASS** |
| `DELTA-04` libhybris EGL + HWC | `system.img:/lib64/libhybris/libeglplatform_ohos.z.so` + `/bin/test_hwcomposer`（AArch64 ELF，含 QTI Mapper） | `69,568 B` / `18,968 B` | `ed118f7b153d4cd1…` / `5ed35d39dd0c2b3e…` | **PASS** |
| `DELTA-05` libhybris SM8650 钩子 | `system.img:/lib64/libhybris-common.z.so`（AArch64 ELF，含 `/vendor/{firmware_mnt,dsp,bt_firmware}` & `/odm/etc/mixer_paths`） | `99,568 B` | `8f9d0152286b7cc4…` | **PASS** |
| `DELTA-07` `androidd` | `system.img:/bin/androidd`（AArch64 ELF，含 `oplusreserve2/qmcs/spunvm.img` + `/dev/{kgsl-3d0,hbtp_input}`） | `45,288 B` | `007f09f7567f399a…` | **PASS** |
| `DELTA-08` 全部 6 份一加 12 配置 | `vendor.img:/etc/{init.waffle.cfg,init.waffle.usb.cfg,fstab.waffle,ueventd.config}` + `sys_prod.img:/etc/param/device/waffle.para` + `/devices/waffle/etc/window/resources/display_manager_config.xml` (`<dpi>560</dpi>`) | 6/6 全检 | 精确一致 | **PASS** |

3. **`super` 逻辑分区总空间核算与仓外暂存**：
   - OHOS 4 分区原始 ext4 合计 `2,520,772,608 B`（`2,404.0 MiB`）+ Halium 16 2 分区（`halium_system_waffle.img` `417.6 MiB` + `halium_apex_waffle.img` `192.0 MiB`，均 `e2fsck -fn` 洁净）= **全部 6 个新增逻辑分区合计 `3,159,969,792 B`（`3,013.58 MiB` / `2.94 GiB`）**，远低于一加 12 `16 GiB` `super` 与原厂只读分区的共存余量。
   - 全部 6 份分区镜像及 Step P2-2A 已实机点亮的零漂移 `6.1.157` OHOS 内核已汇总至构建机仓外 `waffle-release/` 目录并生成 `SHA256SUMS.txt`；`oniro-build` 容器已停止释放宿主机资源。

> **严谨口径披露**：本节仅证明全量 Eclipse Oniro `OpenHarmony-7.0-Release` (`hybris_generic` ARM64) RootFS 与一加 12 全部 `DELTA-02`–`DELTA-08` 配置及二进制已在独立构建机编译通过并经无 root 二进制抽检（`LAB_ONLY_NOT_DEVICE_EVIDENCE`，`16/16 PASS`）；真机首启与日用级全子系统适配实证见下方 §12。

---

## 12. Step P2-3 Part 3：一加 12（`SM8650` / `CPH2581`）无损双系统原生 Eclipse Oniro `OpenHarmony-7.0-Release` 零人工介入日用级实机实证（`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

经用户明确授权，在完整保留一加 12 原厂 Android 16 全部 15 个 `_b` 逻辑分区、`boot_b`/`init_boot_b`/`vendor_boot_b`/`vbmeta_b`/`dtbo_b`/`modem_b`/`dsp_b`/`bluetooth_b`/`persist`/`oplusreserve2` 及 `466 GiB` 加密 `userdata` 的前提下，回收 `super` 内未使用的 7 个 `cow` 槽位放置 7 个 Oniro 7.0 + Halium 16 逻辑分区（`ohos_{system,vendor,data}_b`、`{sys,chip}_prod_b`、`halium_{system,apex}_b`），以纯内存态 `fastboot boot boot_hoa_oniro_v15.img`（`ramdisk_size=0`、内嵌 `waffle_debug_overlay.cpio.gz`、0 次 `fastboot flash`、正常重启即回原厂 Android 16）在物理一加 12 上完成 **零人工介入日用级全子系统点亮与验证**，脱敏证据见 [device_p2_3_oniro_first_boot.json](../../artifacts/adr002-sm8650/device_p2_3_oniro_first_boot.json)。

### 12.1 零人工介入首启时序与总览（`boot_hoa_oniro_v15.img`）

- **内核与启动镜像**：`Image_waffle_v15`（`38,701,568 B`，SHA-256 `824bae531da561d5…`，`6.1.157` 0 KMI 违例）封包为无 AVB v4 `boot_hoa_oniro_v15.img`（`38,707,200 B`，SHA-256 `2b3291dd35f542f0…`，`ramdisk_size=0`，`os_version=0x1c0001aa`）。
- **零手动指令全自动就绪**：`fastboot boot` 后 **`8.89 s`** 完成 Stage 5e 全部 **`6 / 6`** 日用 `.z.so` 覆写挂载（位于 OHOS PID 1 启动前，0 次服务重启），**`31.86 s`** 完成 Stage 5f 全部子系统异步拉起（`stage=5f postboot_bringup done adsp=running card0=yes wlan0=yes dt2w=armed`），全程 **0 次 `900E`、0 次 Adreno `GPU PAGE FAULT`（`KGSL_FAULTS=0`）、562 个内核模块存活**。

### 12.2 六大日用硬件子系统根因修复与实机实测

| 子系统 | 发现的实机根因 | 落盘修复（代码 / 配置） | 物理一加 12 实机验收（`v15`） |
|---|---|---|---|
| **显示 & Adreno 750 GPU** | ① `ohos_window` 传字节 stride 且缺 `SW_READ/WRITE_RARELY` 致 Adreno UBWC `CCU write translation fault` 花屏；② `EGL_KHR_partial_update` 与 UI-First 导致应用启动/局部刷新闪烁；③ BOE AA545 `timing@wqhd_sdc_120`（122 条指令）冷唤醒缺 4 条 `FF 08 58 2D` 指令致锁屏后无法点亮 | **`DELTA-09`**（`ohos_window.cpp` 像素 stride + 线性 usage、`eglplatform_ohos.cpp` 过滤 partial_update）、**`DELTA-10`**（`hybris_display/layer` v6：自动切 120 Hz、`GetDisplayMode` 实报 120 Hz、锁屏前降 60 Hz 安全态 + 唤醒 3 帧无缝切回 120 Hz、Halium 16 Composer3 符号、HWC2 规范 `getReleaseFences`）、**`DELTA-13`**（`rs_uifirst_manager.cpp` 尊重 `rosen.ui.first.enabled=0`）、Stage 4c2 关闭 `idle_power_collapse` | `1440×3168 @ 120 Hz`（`supportedMode: 120/90/60 Hz`，`activeMode=120`）、`KGSL_FAULTS=0`、0 闪烁/0 花屏、电源键锁屏/亮屏正常，用户目视确认“都好了” |
| **触控 & 双击亮屏（DT2W）** | ① 原厂 `touchpanel` 暴露额外手势键位致 OHOS `libinput` 拒认；② 息屏时 `touchDaemon` 默认发 `HBP set gesture_type(0x0000)`；③ `oplus_hbp_core.ko` 息屏双击上报 `EV_KEY KEY_F4 (62)` 而非 OHOS 唤醒键 | [hoa_touch_bridge.c](../../tools/sm8650_port/debug/hoa_touch_bridge.c) 无限等待 `touchpanel` 并创建纯净 10 指 `waffle-touchscreen`（`deviceType:17`）+ 独立 `waffle-wakeup-keys`（`deviceType:3`，`KEY_F4 → KEY_WAKEUP (143)`）；Stage 5f 通过 Halium `IOplusTouch` AIDL 写入 `double_tap_enable=1`（node 1）与 `double_tap_enable_indep=2`（node 21） | `HBP set gesture_type(0x0001)` 生效；`SLEEP` 态注入等效 `KEY_F4` 实测唤醒至 `Current State: AWAKE Reason: 103`（`WAKEUP_DEVICE_TP_TOUCH`），背光恢复 `1429` |
| **Wi-Fi 7 & ArkWeb 浏览器** | WCN7850 `cnss2` + `qca_cld3_kiwi_v2` 需提前暂存 BDF/`WCNSS_qcom_cfg.ini` 与 `/sys/kernel/cnss/fs_ready=1`；`nwebspawn` 需 `bootevent.boot.completed=true` | Stage 5f 自动暂存 `/dev/.hoa_fw/kiwi` + `WCNSS_qcom_cfg.ini`、拉起 `cnss2`/`qca_cld3_kiwi_v2`、武装 `ohos.hybris.wifi_armed=1` 与 `bootevent.boot.completed=true` | `wlan0 UP/LOWER_UP` 开机自动连网获取 IPv4，`nwebspawn` 自动拉起，ArkWeb 浏览器公网网页实测加载 |
| **ADSP & 5400 mAh 电池** | `4080000.remoteproc-mss` 未屏蔽时加载 `qcom_q6v5_pas` 易引发调制解调器 `900E`；`/data/service/el0/battery` 缺失导致设置→电池页卡死 | Stage 5f 先锁定 `4080000.remoteproc-mss` `driver_override=hoa_disabled`，再拉起 `qcom_ramdump`+`qcom_q6v5_pas`+`adsp_loader_dlkm` 启动 `remoteproc1`，补齐 `/data/service/el0/battery`（`3025:3025`）并重启 `power_host` | `remoteproc1=running`，`BatteryService` 实时上报 `100% / 4.478 V / 31.9°C / 5400 mAh`，设置→电池页零卡死 |
| **双扬声器音频** | `machine_dlkm` 缺少 `swr_ctrl_dlkm` / `lpass_cdc_*_macro_dlkm` 闭包导致无声卡；无声卡时 QTI `audio_hw_device_open` 阻塞 30 s 致设置→声音卡死 | Stage 5f 加载完整音频驱动闭包（`swr_ctrl_dlkm`、`oplus_audio_extend`、`lpass_cdc_{rx,wsa,wsa2,va}_macro_dlkm`、`stub_dlkm`、`machine_dlkm`）；**`DELTA-05`** 补齐 `/odm/` 与 `/vendor/etc/` 音频 XML 重定向；**`DELTA-12`** 新增 `/dev/snd/controlC0` 快速失败保护 | `card 0 [pineapplemtpsnd]: pineapple-mtp-snd-card` 开机自动注册，`audio_host` 在线，设置→声音零卡死 |
| **旗舰 X 轴线性马达** | 上游 `hybris_vibrator_vdi` 将 `qcom-hv-haptics` 当长震马达驱动，震感笨重 | **`DELTA-11`**（`hybris_vibrator_vdi.cpp`）：识别 `qcom-hv-haptics`，将 9 项 `haptic.*` 预设映射至高通校准 13.3 ms LRA 原语 `1..4`（`QCOM_PRIMITIVE_BIT=0x8000`）+ `1..100` 强度分级 | 线性马达清脆跟手，强度分级生效 |

### 12.3 可复现源码落盘与诚实边界声明

- 全部 12 项 Oniro 7.0 源码改造（`DELTA-02`–`DELTA-13`）均已幂等固化至 [apply_waffle_oniro_deltas.py](../../tools/sm8650_port/oniro_waffle/apply_waffle_oniro_deltas.py)（对实机编译树执行 `--check` 全部返回 `already_applied`，exit `0`）；触控+双击亮屏桥接器固化于 [hoa_touch_bridge.c](../../tools/sm8650_port/debug/hoa_touch_bridge.c)；零人工介入链式引导固化于 [init-waffle-chainload.sh](../../tools/sm8650_port/debug/init-waffle-chainload.sh)。
- **诚实边界披露**：
  1. 本节实机运行的是 **开源 Eclipse Oniro `OpenHarmony-7.0-Release`（`OpenHarmony-7.0.0.39`）**，**不是**商业版 HarmonyOS 6（`ALN-AL00`）；
  2. 商业版 HarmonyOS 6 已在 ADR-001-V12 的隔离 ARM64 Lab VM 中实现 3 次冷启动持久化与真实商业应用（AppGallery、华为浏览器/ArkWeb、华为音乐、设置）运行，将其迁移至实体一加 12 仍需：① 将 V7a/V12 KMI-safe `CodeSign+XPM+fs-verity` 移植到 `6.1.157` 内核；② 解决 `6.46 GiB` 商业 EROFS + 可写 F2FS `/data` 存储空间方案（仍不触碰 Android `466 GiB` `userdata`）；③ 将已验证的 `libhybris` + QTI 显示/音频/马达/Wi-Fi VDI 适配至商业 HarmonyOS 6 的 HDF/VDI ABI 与 SELinux 策略；
  3. 如 ADR-001-V10/V11 实证，**AppGallery 商业一键下载与云端设备身份鉴权受华为云端 TSMS（`HTTP 403 tsms.1020 invalid rot`）与 Privacy CA（`Common.0101`）服务端硬拒绝**，在无出厂华为 CBG Root CA 硬件证明密钥的情况下无法绕过；本地商业桌面、华为浏览器、华为音乐、设置及开发者模式/开放签名 HAP 可正常运行。
  4. 调制解调器（`4080000.remoteproc-mss`，防 900E 主动屏蔽）、相机、蓝牙与生物识别属于后续独立日用适配阶段，本节不宣称已适配。

---

## 13. ADR-002 Phase 3（离线构建与零触碰门禁）：商业版 HarmonyOS 6（`ALN-AL00 6.0.0.108`）一加 12（`SM8650`）全栈离线构建与验证（`LAB_ONLY_NOT_DEVICE_EVIDENCE`，`PASS`）

在 **0 次物理真机写入 / 0 次 `fastboot` 触碰** 下，完成了将商业版 HarmonyOS 6（`ALN-AL00 6.0.0.108`）叠加一加 12 硬件加速（Adreno 750 GLES 3.2、QTI HWC3 120 Hz + 60 Hz 安全冷唤醒、QTI Gralloc 4、Audio、WCN7850 Wi-Fi 7、Synaptics S3910 触控与双击亮屏、HUKS / UserAuth / PinAuth）迁移至物理一加 12 所需的全部 4 条离线构建与验证门禁，脱敏证据见 [hmos6_waffle_phase3_build.json](../../artifacts/adr002-sm8650/hmos6_waffle_phase3_build.json)：

### 13.1 零 KMI 漂移商业 `6.1.157` 内核（`CodeSign + XPM + fs-verity V12 冷启修复`）

- **补丁固化与 9 份受保护头文件逐字节零变动**：[sm8650_hmos6_codesign_xpm_patcher.py](../../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) 在 Oniro v15 `6.1.157` 零漂移基线上合入完整 `CodeSign` + `XPM` + `HCK` + ADR-001-V12 `fs/verity/open.c` 持久 F2FS 冷启描述符校验修复；为保持 100% GKI KMI 与 kCFI 零漂移，采用三项隔离设计：① 64 分片外部旁路表 `security/xpm/core/xpm_kmi_store.{c,h}`（`0` 个 `EXPORT_SYMBOL*`）+ `security_mmap_region()` 直调，零改动 `mm_types.h`/`page-flags.h`/`lsm_hook_defs.h`；② 将 `fsverity_verify_certchain()` 收敛于内部函数保留 `__fsverity_verify_signature()` 签名不变；③ 在私有 `crypto/asymmetric_keys/pkcs7_parser.c` 中以 13 字节 DER 匹配华为 `ownerId` OID（`1.3.6.1.4.1.2011.2.376.1.4.1`），保持 `include/linux/oid_registry.h` 逐字节不变（9/9 受保护头文件 0 改动）。
- **独立构建机 Kleaf Bazel 全量与内嵌编译双门禁**：
  - 独立内核 `Image_hmos6_v1`（`38,832,640 B`，SHA-256 `05daac6fabb47796…`）与内嵌 [init-waffle-hmos6.sh](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh)（同时写入 `/init`、`/sbin/hoa_init`、`/sbin/hoa_init_hmos6`，`35,864 B`）的 `Image_hmos6_v1_embedded`（`38,832,640 B`，SHA-256 `d5e1b1630a1a363c…`）均通过 Kleaf `kmi_symbol_list_strict_mode_checked=true` 与 `kmi_symbol_list_violations_checked=true`；
  - 对照已真机点亮的 Oniro v15 `vmlinux`：**`vmlinux.symvers` `8,454 / 8,454`（`0` 缺失、`0` 漂移、`0` 新增）**；**kCFI `__kcfi_typeid_*` `2,042 / 2,042`（`0` 缺失、`0` 失配）**；内嵌 `IKCFG` 10/10 项（`CONFIG_SECURITY_CODE_SIGN=y`、`CONFIG_SECURITY_XPM=y`、`CONFIG_DSMM_DEVELOPER_ENABLE=y`、`CONFIG_HCK=y`、`CONFIG_FS_VERITY=y`、`CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y`、`CONFIG_F2FS_FS_SECURITY=y`、`CONFIG_EROFS_FS_ZIP_LZMA=y`、`CONFIG_CFI_CLANG=y`）与 5/5 二进制标志全部实证命中。
- **两份干净无 AVB Android Boot v4 纯 RAM 启动镜像（存仓外 `0600`，均通过 `inspect-bootimg` 与 `safe-boot --dry-run`）**：
  - `boot_hoa_hmos6_debug_v1.img`（`38,838,272 B`，`5382ec5556380ad9…`，`ramdisk_size=0`，`os_version=0x1c0001aa`，`hoa.mode=debug_only`，`120 s` 看门狗）：用于 Day-1 零分区改动核验 `/dev/code_sign`、`/dev/xpm` 与 624 原厂 `.ko` 加载；
  - `boot_hoa_hmos6_v1.img`（`38,838,272 B`，`91ac297d9272a682…`，`ramdisk_size=0`，`os_version=0x1c0001aa`，`hoa.mode=ohos`，`600 s` 看门狗，`enforcing=0`）：用于商业 HarmonyOS 6 全栈拉起。

### 13.2 商业 HarmonyOS 6 硬件加速 `/chip_prod` 覆写层与 24/24 离线 ELF ABI 审计

- **开源纯 C ABI 桥接层**：
  - [hmos6_libhvgr_adreno.c](../../tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c)（`libhvgr_v200.so`，59/59 商业 EGL 导出，构造函数注入 SM8650 Adreno 750 + `HYBRIS_LINKER_DIR` + `HYBRIS_EGLPLATFORM_DIR`，零 `patchelf`）；
  - [hmos6_buffer_vdi_hybris.c](../../tools/sm8650_port/hmos6_waffle/hmos6_buffer_vdi_hybris.c)（`libdisplay_buffer_vdi_impl.z.so`，将 Oniro 14 槽 QTI Gralloc 4 `HybrisBufferVdiImpl` 桥接至商业 17 槽 `IDisplayBufferVdi` C++ 虚表，补齐 `GetImageLayout`/`IsSupportAllocPassthrough`/`ReAllocMem`）；
  - [hmos6_composer_vdi_hybris.c](../../tools/sm8650_port/hmos6_waffle/hmos6_composer_vdi_hybris.c)（`libdisplay_composer_vdi_impl.z.so`，59/59 商业纯 C `LoadVdiFuncPart1/2/3` 导出，封装实机已验证的 `v6` QTI Composer3 120 Hz + 60 Hz 安全冷唤醒 + BOE 背光驱动）；
  - [hdf_default_hmos6_waffle.hcs](../../tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs) → `hdf_default.hcb`（`3,585 B`，完整编译 9 路 UHDF Host：`composer_host`、`allocator_host`、`audio_host`、`wifi_host` [`libwifi_hdi_c_device.z.so` + `libwpa_hdi_c_device.z.so`]、`user_auth_host`、`pin_auth_host`、`power_host`、`vibrator_host`、`light_host`）。
- **离线 ABI 与镜像校验**：对照 `ALN-AL00` `system` + `vendor` + `sys_prod` 达成 **0 SONAME 冲突**，并按真实运行期覆写优先级（`chip_prod_override > system > vendor > sys_prod`）完成全部 **24 份覆写 ELF `DT_NEEDED` 与强符号闭包审计：`24 / 24 PASS`（`0` 缺失依赖库、`0` 缺失强符号）**；[build_hmos6_chip_prod.py](../../tools/sm8650_port/hmos6_waffle/build_hmos6_chip_prod.py) 生成 `hmos6_chip_prod_waffle.img`（`50,331,648 B` / `48 MiB`，SHA-256 `ea37d81b8080573b…`，`40` 项商业 SELinux xattr 动态提取、`8` 条 `libhybris` 辅助链接、`e2fsck -fn` 洁净）。

### 13.3 零 Android 触碰 `super` COW 空间裁剪与原生 F2FS `/data`

- 针对商业 4 分区原始体量超出一加 12 `super` COW 约 `6.80 GiB` 空闲预算的问题，[hmos6_storage_trimmer.py](../../tools/sm8650_port/hmos6_waffle/hmos6_storage_trimmer.py) 在**保持商业 `system.img`（`3,835,265,024 B`）与 `cust.img`（`6,258,688 B`）逐字节不改**的前提下，仅剔除麒麟专属冗余目录（`vendor`: `/etc/camera`、`/anco_spec`、`/etc/models`、`/etc/audio`、`/etc/facerecognize`、`/firmware`；`sys_prod`: `/app/HwAIEngine`、预装主题包、`/resource/camera`），经 AOSP `mkfs.erofs -zlz4hc,9 --file-contexts --fs-config-file` 无损重打包并 **100% 保留全部 SELinux xattr**：

| 逻辑分区镜像（存仓外） | 原始 / 规格 | 打包后大小 | SHA-256（前 16 位） | SELinux xattr / 完整性 |
|---|---|---|---|---|
| `system.img`（未改动商业 RO EROFS） | 原版零改动 | `3,835,265,024 B` (3.572 GiB) | 原版零改动 | 原版完整保留 |
| `cust.img`（未改动商业 RO EROFS） | 原版零改动 | `6,258,688 B` (6.0 MiB) | 原版零改动 | 原版完整保留 |
| `hmos6_vendor_waffle.erofs` | 删 540 麒麟冗余项 | `203,927,552 B` (194.5 MiB) | `f58269a8da326858…` | **`4,412 / 4,412` (100%)** |
| `hmos6_sys_prod_waffle.erofs` | 删 7,998 冗余项 | `673,914,880 B` (642.7 MiB) | `de688f2fe46c1be7…` | **`2,958 / 2,958` (100%)** |
| `hmos6_chip_prod_waffle.img` | ext4 RO 覆写层 | `50,331,648 B` (48.0 MiB) | `ea37d81b8080573b…` | `40` 商业 xattr + `e2fsck` 洁净 |
| `hmos6_data_waffle.f2fs` | 原生 F2FS（`verity,quota,extra_attr`） | `1,610,612,736 B` (1.500 GiB) | `526fc8a8bb917aae…` | 适配真 CodeSign + XPM |
| Halium 16（`halium_system` + `halium_apex`） | 复用已验证镜像 | `650,117,120 B` (620.0 MiB) | 同 §11 | 共享零重复 |
| **总计 vs `6.80 GiB` `super` COW 预算** | **零触碰 Android 16 15 分区 & `466 GiB` `userdata`** | **`7,030,427,648 B` (`6.548 GiB`)** | **`<= 7,301,444,403 B`** | **`+271.0 MB` 余量 (`PASS`)** |

- 配合 [init-waffle-hmos6.sh](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) 将未改动 RO `system.img` 挂载至 `/sys_ro` 后在 4 MiB tmpfs `/root` 镜像顶层符号链接并 RO 绑定 `/system` 与 `/usr`，同时原生暴露 `/root/android` 与 `/root/apex`，并屏蔽 `fstab.kirin9000s`、麒麟 USB 配置（`init.kirin9000s.usb.cfg`/`init.product.phone.usb.cfg`）、Android `userdata` 及 `4080000.remoteproc-mss`。

> **严谨口径与云端硬边界披露**：本节证据类别严格限定为 **`LAB_ONLY_NOT_DEVICE_EVIDENCE`**，尚未在物理一加 12 上刷写 `super` 逻辑分区或执行纯内存态 `fastboot boot`；物理机上机仍须用户在场并明确授权后按 Step P3-2（先 `boot_hoa_hmos6_debug_v1.img` 核验内核与 624 模块，再挂装商业分区并 `fastboot boot boot_hoa_hmos6_v1.img`）推进。此外，如 ADR-001-V10/V11/V12 已实证，华为云端 TSMS（`HTTP 403 tsms.1020 invalid rot`）与 Privacy CA（`Common.0101`）对非原厂华为 CBG Root CA 硬件证明链的硬拒绝边界保持不变。

---

## 14. ADR-002 Step P3-2：一加 12（`SM8650` / `CPH2581`）商业版 HarmonyOS 6（`ALN-AL00 6.0.0.108`）纯内存态实机点亮、息屏唤醒、双击亮屏与零 FD 泄漏闭环（`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

经用户明确授权，在**零刷写原厂启动分区 / 零触碰原厂 Android 16 15 个 `_b` 分区及 `466 GiB` 加密 `userdata`**的前提下，通过纯内存态 `fastboot boot` 在物理一加 12 上完成商业版 HarmonyOS 6（`ALN-AL00 6.0.0.108`）从首启点亮（`v19`）→ 消除 `SceneBoard` 6 秒卡死（`v20`，**55 分钟以上连续稳定运行**）→ 根治息屏唤醒黑屏与双击亮屏（`v21`）→ 彻底消除 `composer_host` 同步围栏 FD 泄漏与 `IOplusTouch` DT2W 自动武装（`v22`）的完整日用级闭环，脱敏实机证据见 [device_p3_2_hmos6_live.json](../../artifacts/adr002-sm8650/device_p3_2_hmos6_live.json)。

### 14.1 四大实机阻塞根因与落盘修复

| 阻塞现象（实体一加 12） | 实机锁定根因 | 落盘修复（源码 / 构建） | `v22` 实体一加 12 实测结果 |
|---|---|---|---|
| **① `SceneBoard` `THREAD_BLOCK_6S` `appfreeze`** | [hmos6_storage_trimmer.py](../../tools/sm8650_port/hmos6_waffle/hmos6_storage_trimmer.py) 原裁剪列表含 `/etc/audio`，误删 `/vendor/etc/audio/{audio_policy_config.xml,audio_concurrency_config.xml}`（`20,015 B + 6,626 B`）；且启动脚本曾执行 `killall audio_host`，致 `audio_server` 报 `adapter primary is nullptr` / `GetVolumeGroupInfos timeout` | 修正 `VENDOR_KEEP_EXACT_PATHS` 保留两 XML；[init-waffle-hmos6.sh](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) 在 `/vendor/etc` 叠加只读 `overlayfs`（`lowerdir=/hoa_audio/etc:/root/vendor/etc`）、移除 `killall audio_host`、并以 `hoa.allow_data_format=1` 保护既有 `v19_zstd6_log3_trim` F2FS `/data` | `v20` 实测连续稳定运行 **`> 55 分钟 (3,280 s)`**；`v22` 实测 `GetVolumeGroupInfos` / `adapter primary is nullptr` 报错 **`0`**、新 `appfreeze/jscrash/cppcrash` **`0`**、`card 0 (pineapple-mtp-snd-card)` 在线 |
| **② 息屏后按电源键唤醒屏幕纯黑（背光 `4094` 但肉眼全黑）且每次唤醒泄漏 ~560 MiB 客户端缓冲** | 经 `pidfd_getfd` + `mmap` 直读 `composer_host` 与 QTI Composer3 活体 DMA-BUF 像素证实：息屏时一次残留 `PrepareDisplayLayers` 触发 QTI Composer3 返回 `layer 1 -> CLIENT`，`hybris_display.cpp` 将 `layerId-1` 永久锁死进 `stickyClientLayers_` 且 `SetDisplayPowerStatus(ON)` 从未清理；唤醒后 QTI Composer3 忽略持蓝白锁屏画面的 `layerId-1`（`avg RGBA = 111,159,207,255`），改扫描商业 `RSUniRender` 传入的全零缓冲 `SetDisplayClientBuffer`（`nz_rgb=0, avg=0,0,0,0`），AMOLED 上呈现全黑 | [patch_hmos6_hybris_display.py](../../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py) 生成商业专属 `liboniro_composer_vdi.z.so`（`96,312 B`，仅保留精确 6 个 `DT_NEEDED` 与原 `RPATH`），经 `/hoa_hal/liboniro_composer_vdi.z.so` 只读绑定挂载：① `SetDisplayPowerStatus(ON/OFF)` 清空 `stickyClientLayers_`/`clientTargetSlots_` 并将图层复位 `COMPOSITION_DEVICE`；② 非 `POWER_STATUS_ON` 跳过 `validate`/`present`；③ 单层 `RSUniRender`（`layers_.size() <= 1`）绝不永久锁死 `stickyClientLayers_` | 经 3 轮电源键 + `KEY_F4` 息屏/亮屏循环后，QTI Composer3 活体帧平均像素实证 **`(111, 160, 207, 255)`**（清晰蓝白 HarmonyOS 6 锁屏），SDM DRM `crtc-0` 双 LM 硬件直扫 `plane-8 + plane-9`（`1440×3168`），**`0` 全黑客户端缓冲**、`DMA=8` 恒定 |
| **③ 息屏双击亮屏（DT2W）无响应** | 实机注入证实：① 商业 HarmonyOS 6 `powermgr` 忽略 `KEY_WAKEUP (143)`，仅响应 `KEY_POWER (116)`；② initramfs 缺少独立 `nsenter` 软链导致 `init-waffle-hmos6.sh` 跳过 `IOplusTouch` AIDL 武装调用 | [hoa_touch_bridge.c](../../tools/sm8650_port/debug/hoa_touch_bridge.c) 新增 `panel_is_blanked()`（读 `/sys/class/backlight/panel0-backlight/brightness`），灭屏态收到 `KEY_F4` 发送 `KEY_POWER (116)`（编译为 `234,000 B` 静态 musl ARM64 ELF，节省 `665 KB` initramfs 空间）；[init-waffle-hmos6.sh](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) 改用 `/bin/busybox nsenter` 调用 Halium `IOplusTouch` AIDL（node `1=1`, node `21=2`） | 开机日志实证 `armed Synaptics S3910 DT2W via IOplusTouch AIDL`（双调用均返 `Parcel(00000000 00000001)`）；息屏（`BL=0`）注入 `KEY_F4` 立即唤醒至 **`BL=4094`** |
| **④ `composer_host` 每帧泄漏 `+2` 个 `sync_file` FD（`603 → 1,561 → 3,347`）并触发 `Devicecache dump` 日志风暴** | 静态核对商业 `/vendor/lib64/libdisplay_composer_service_1.3.z.so`（全文件仅 2 处 `close@plt` 且均属 ashmem）：其打包 `Commit()` 返回的 `presentFence` 与 `GetDisplayReleaseFence()` 返回的 `releaseFence` 时调用 `HdifdParcelable::Init(fd)`（内部 `dup(fd)`），但**永不关闭 VDI 返回的原始 FD**；每帧净增 2 个 `sync_file` FD，超过 `1000` 即触发商业 `DISP_CMD` `ERROR_FENCE_COUNT` 每帧转储缓存并最终逼近 `RLIMIT_NOFILE (32768)` | [patch_hmos6_hybris_display.py](../../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py) 在不改变 `HybrisDisplay` 类内存布局（零头文件 ABI 变更）的前提下，以文件级静态映射按 `devId` 追踪上帧返回围栏 FD，并在下一帧 `Commit()`、`POWER_STATUS_OFF` 及析构时精准关闭 | `v22` 实机全周期（启动 → 息屏 1 → 电源唤醒 1 → 息屏 2 → `KEY_F4` 唤醒 2 → 稳态）：`composer_host` 总 FD / `sync_file` FD 恒定 **`30/1 → 28/1 → 27/2 → 28/1 → 27/2 → 27/2`**，**`0` FD 泄漏**，**`0` 次 `Devicecache dump` 风暴** |

### 14.2 `boot_hoa_hmos6_v22.img` 实机核心遥测与诚实边界

- **启动与运行态（`boot_hoa_hmos6_v22.img`，`38,838,272 B`，SHA-256 `02bedcac80f62289…`，内嵌 zstd initramfs `1,191,018 / 2,325,314 B` 余量 `1.13 MiB`，`enforcing=0 panic=5 hoa.bringup_timer=600`）**：
  - `57.48 s` `bootevent.boot.completed = true`、`563` 原厂内核模块存活、`0` 次 KGSL `GPU PAGE FAULT`、`39` 次持久 F2FS 冷启 CodeSign PKCS#7 验签通过（`cert subject and issuer trusted`）；
  - `/data`（`v19_zstd6_log3_trim` 原生 F2FS `zstd:6 log3`）剩余 **`477 MiB`**（`69%` 已用）；
  - `com.ohos.sceneboard` 单 PID 稳定运行（`VmRSS 655 MiB`，`37` 线程）、`audio_server` / `audio_host` / `card 0`、`wifi_manager_service` / `wlan0`、ADSP `remoteproc1=running`、电池 `100% / 4.457 V / 34.6°C` 全线在线；
  - 正常重启仍直接回切**未改动原厂 Android 16（`_b` 槽）**。
- **诚实边界披露**：
  1. 本次 RAM-only 启动因未修改商业 SELinux 策略，启动参数维持 `enforcing=0`（供 `hoa_init`、只读音频 `overlayfs` 及 Halium `/android` Adreno `libhybris` 访问），不等同于商业 `enforcing=1` 策略适配完成；
  2. 华为云端 TSMS（`HTTP 403 tsms.1020 invalid rot`）与 Privacy CA（`Common.0101`）对非原厂华为 CBG Root CA 硬件证明链的硬拒绝边界保持不变；
  3. 调制解调器（`4080000.remoteproc-mss`，防 900E 主动屏蔽）、相机、蓝牙与指纹生物识别尚未适配，本节不宣称已适配。

---

## 15. ADR-002 Step P3-3：商业版 HarmonyOS 6 官方开发者模式（`hdcd:8712`）、原生 Wi-Fi 7 栈（40 AP 实扫）、动态 LTPO 120 Hz 与合规应用安装通路实机验证（`v24 → v25c`，`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

在 `v22` 基线上，经纯内存态 `fastboot boot`（0 刷写、原厂 Android 16 15 分区与 `466 GiB` `userdata` 零触碰）在一加 12（`SM8650` / WCN7850）上连续攻克三项日用核心能力并完成合规应用安装通路实证，最终候选为仓外 **`boot_hoa_hmos6_v25c.img`**（`38,838,272 B`，`0600`，SHA-256 `a1e9a02eda2c36c20797354a2b66a680a506c2515819f0fd9d261896540ab812`，内嵌 zstd `1,190,718 / 2,325,316 B`），脱敏遥测见 [device_p3_2_hmos6_live.json](../../artifacts/adr002-sm8650/device_p3_2_hmos6_live.json)。

### 15.1 三大核心能力实机攻克记录

| 日用核心能力 | 实机定位根因 | 落盘源码 / 配置修复 | `v24` / `v25c` 实体一加 12 实测结果 |
|---|---|---|---|
| **① 官方开发者模式与 USB-C 直连 `hdcd:8712`** | 内核 `dsmm_developer.c`（`CONFIG_DSMM_DEVELOPER_ENABLE=y`）查表 `g_state_table[BUILD_VARIANT_USER][CMDLINE_DEV_STATE_ON]` 要求启动参数**同时**携带 `buildvariant=user` 与 `developer_mode=1`（缺 `buildvariant=user` 时 `get_build_variant()` 返 `-EINVAL` 强制 `STATE_OFF`）；另原 `init-waffle-hmos6.sh` `usb0` 循环每 2 秒无条件 `ip addr replace` 引发 `netmanager` 刷新风暴 | 内核启动参数增加 `developer_mode=1 buildvariant=user`；[init-waffle-hmos6.sh](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) 仅在 `usb0` 缺地址时补配并将 `persist.hdc.mode.usb disable` / `persist.hdc.control true` 保持 TCP 监听 | `/proc/dsmm/developer` = `const.security.developermode.state=true`；内核 `dmesg` 实证 `code_sign_verify_certchain: developer mode on`（原生 `CodeSign`/`XPM`/`fs-verity` 开启华为内置 Debug Root CA，零绕过）；`bm get --udid` 返回确定性 64 位十六进制 UDID；商业 `hdcd` 自动监听 `0.0.0.0:8712` 并经 USB-C CDC-ECM（免 sudo）完成官方 `hdc` RSA 握手弹出系统 `USBDebugDialog`；`usb0` `netmanager` 刷新风暴降为 **`0`** |
| **② 商业 HarmonyOS 6 原生 Wi-Fi 7 栈（WCN7850 `wlan0` + `p2p0`）** | 实机点击控制中心 WLAN 开关暴露两层根因：① 商业 `wifi_manager_service` 依赖 `chip_interface_service`（`libchip_hdi_driver.z.so` → `libwifi_hal_hw.z.so`，后者实证为纯 Linux `nl80211` + `/sys/class/net/wlan0`，无麒麟私有节点依赖），原 `hdf_default.hcb` 未注册；② `wpa_interface_service` 在 `HdfWpaInterfaceDriverRelease` 会置进程级全局静态 `g_stop = 1`，与 `wifi_host` 共享常驻进程时一旦经历首启卸载即永久返回 `nullptr`，必须与 `hostapd_interface_service` 分离为独立 `"ondemand": true` + `preload = 2` 的 `wpa_host`（`-i 9`）与 `hostapd_host`（`-i 10`） | 更新 [hdf_default_hmos6_waffle.hcs](../../tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs) 注册 `chip_interface_service` 并将 `wpa_host`/`hostapd_host` 拆为 `preload = 2` 独立宿主，经 `hc-gen` 编译 `hdf_default_v25c.hcb`（SHA-256 `26b94e71…`）由 [init-waffle-hmos6.sh](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) 只读绑定至 `/chip_prod/etc/hdfconfig/hdf_default.hcb` 并在 `init.hmos6_waffle.cfg` 增加 `"ondemand": true` 的 `wpa_host`/`hostapd_host` | 商业 `wifi_host` 自动拉起 `wlan0`；`wpa_host` 按需自动启动（`uid=1010 wifi`）并创建 `/data/service/el1/public/wifi/sockets/wpa/{wlan0,p2p0}`；点击控制中心 WLAN 图标高亮蓝灯、`OnWifiStateChanged state:3`（ENABLED）、国家码 `CN` 设置成功、`HalDeviceManager: GetScanInfos success, scan info size:40`（`WifiSettings::GetScanInfoList size = 40`，实扫周边 **40 个**真实 Wi-Fi 热点，脱敏仅记数量） |
| **③ 真动态 LTPO `60/90/120 Hz` 刷新率与息屏状态追踪修复** | 实机解锁滑动并开启 `composer_host` INFO 日志实证：商业 HGM 已在硬件上按触控/静止动态切频（触控瞬切 `1440x3168x120cmd`，静止降频 `120 → 90 → 60 Hz`）；但 `HybrisDisplay::SetDisplayMode()` 未回写 `activeModeId_ = modeId`，存在从 120 Hz 直接息屏时漏降 60 Hz 的冷唤醒黑屏隐患 | [patch_hmos6_hybris_display.py](../../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py) 增补 `set_display_mode_track_active_id`（`10/10` 幂等补丁）重编 `liboniro_composer_vdi.z.so.v25`（`92,952 B`，SHA-256 `add378b6…`，保持精确 6 项 `DT_NEEDED` 与原 `RPATH`） | 实机触控滑动 DRM 实证 `mode: "1440x3168x120cmd": 120 599808`；HGM 实证 `120 ↔ 90 ↔ 60 Hz` 无缝切频；息屏唤醒实证 `SetDisplayPowerStatus(ON)` → `SwitchHwcConfig id=2 (120 Hz) err=0`、`composer_host` 恒定 `27 FDs / 2 sync_file`、`0` 新 `appfreeze/jscrash/cppcrash`；验证完毕后 `REBOOT_ANDROID` 干净回切未改动原厂 Android 16 |

### 15.2 社区骁龙机型（含 K90 Max 等）商业 HarmonyOS 6 合规应用安装通路分析与边界

针对“为何社区骁龙移植机可安装爱奇艺等常用应用、而内置 AppGallery 下载按钮报 403”的核心问题，结合 ADR-001-V11 实测与本次 `v24`/`v25c` 实机验证，结论与严格合规边界如下：

1. **为什么内置 AppGallery 商店下载被拒，但应用本身可以在本机运行**：
   - 如 ADR-001-V11 实证，华为云端 TSMS（`HTTP 403 tsms.1020 invalid rot`）与 Privacy CA（`Common.0101`）仅在**云端商店下发 / 硬件证明签发**阶段校验原厂华为 CBG 硬件根证书；
   - HarmonyOS `.hap`/`.hsp` 包体本身**无类似 iOS FairPlay 的运行期加密 DRM**，内核 `CodeSign` + `XPM` + `fs-verity` 校验的是标准 PKCS#7 签名链与签名证书信任根。
2. **合规应用安装标准通路（零窃取私钥、零伪造证明、零削弱 CodeSign/XPM）**：
   - `v24`/`v25c` 已在物理一加 12 上打通完整的官方开发者链路：**`developer_mode=1 buildvariant=user`** → 内核 `code_sign_verify_certchain: developer mode on`（合法信任华为内置 Debug Root CA）→ **`bm get --udid`** 获取本机合法 UDID → **`hdcd` TCP `:8712`**（屏幕确认 `USBDebugDialog` 后授权）；
   - 用户使用**本人华为开发者账号**在官方 AppGallery Connect（AGC）或 DevEco Studio 中为本机 UDID 签发个人 **Debug 证书（`.cer`）与 Provisioning Profile（`.p7b`）**，通过官方 `hap-sign-tool`（或社区自动化封装 `auto-installer` / `hap-installer`）对合法获取的开源/第三方 HarmonyOS NEXT `.hap` 重签后，执行 **`hdc install <signed.hap>`**（底层调用商业 `bm install` + `local_code_sign` + 内核 `fs-verity`）即可完整过检安装并运行。
3. **诚实技术限制披露**：
   - 个人 AGC Debug Profile 存在官方有效期与设备数量上限（到期续签即可）；
   - 原生 `release` 签名包不可直接 `bm install`，且个别重度绑定系统级 ACL 权限（`system_basic`/`system_core`）或强依赖华为云端硬件证明套件（`OUCS anon_cert` / `PAF sysIntegrity`）的商业功能会受限或需在重签前裁剪超限权限声明；常规视频/工具/开源 ArkUI 应用（如社区视频客户端、BiliYou、Kazumi、浏览器、音乐等）不依赖硬件 TEE 即可流畅运行；
   - 本仓库**绝不**提取/复用任何他人设备私钥、SN、UDID 或绕过内核 `CodeSign`/`XPM`/`fs-verity`。

---

## 16. ADR-002 Step P3-4：日用级五大体验问题全根因定位与实机闭环修复（`v26`，`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

用户在一加 12（`v25c`）连上 Wi-Fi 7 上手日用体验后，实测反馈了 5 项直接影响日用的体验缺陷及存储容量诉求。经对实体机 `Launcher.db`、QTI `libgrallocutils.so`、`eglSubDriverAndroid.so`、`libbrightness_wrapper.z.so`、`hgm_policy_config.xml` 与 `audio_primary_vdi.c` 逐项汇编/日志级根因锁定，全部 5 项体验缺陷已在仓外 **`boot_hoa_hmos6_v26.img`**（`38,838,272 B`，`0600`，SHA-256 `40a6fcd3ae9ef32f7d56f9b79e63eca25ca53c3cc7fffa1e25eb93edb54052d2`，内嵌 zstd `1,219,770 / 2,325,316 B`，余量 `1.05 MiB`）中一次性落盘并经纯内存态 `fastboot boot` 在物理一加 12 上验证通过，脱敏遥测见 [device_p3_2_hmos6_live.json](../../artifacts/adr002-sm8650/device_p3_2_hmos6_live.json)。

### 16.1 五大日用体验问题汇编级根因与落盘修复

| 用户实测现象 | 汇编 / 日志实证根因 | 落盘源码与配置修复 | `v26` 实体一加 12 实测结果 |
|---|---|---|---|
| **① 桌面除底栏 4 图标外空白无图标** | `bmsdb.db` 中 180 个预装应用均完好，但早期 `v19` 阶段 `SceneBoard` 多次 `appfreeze` 导致 `Launcher.db` 的 `gridlayout_info` 仅落盘 4 条底栏记录，同时偏好文件 `DesktopParam`（`isDesktopParamReady=true`）与 `DESKTOP_LAYOUT_INFO`（`shortcutCloneFlag=true`）阻止其重新解析 `/system/variant/phone/base/etc/hw_launcher_default_workspace.json` | 清理失效的 `Launcher.db*`、`DesktopParam*`、`DESKTOP_LAYOUT_INFO*` 与 `SmartDockLayoutInfophone.json` 并重启 `com.ohos.sceneboard`，让系统原生重新导入完整默认桌面布局 | `Launcher.db` `gridlayout_info` 自动重建为 **`31` 项完整图标与卡片**（天气卡片、应用市场、设置、图库、音乐、钱包、日历、备忘录、文件管理、计算器、时钟、指南针、录音机等全齐），`v26` 重启后持久保留 |
| **② 亮度滑块只有最暗/最亮两档，无中间平滑调节** | 反汇编商业 `libbrightness_wrapper.z.so`（多处 `mov w1, #0x2710` = `10000`）并结合 `brightness_optional_config.json`（`highPrecisionMinBrightness = 45`）证实：商业亮度服务向 `SetDisplayBacklight` 传入 **`45..10000`** 高精度背光值；原 Oniro `HybrisComposerVdiImpl::WriteBacklight` 将 `level > 255` 硬钳位到 `255` 再按 `level * 4094 / 255` 缩放，导致滑块 0%（`45`）直跳 `722`，滑块 ≥ 2.5%（`≥ 255`）瞬间锁死满亮度 `4094` | [patch_hmos6_hybris_display.py](../../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py) 新增 `composer_vdi` 补丁，将 `WriteBacklight` 与 `ProbeBacklightLocked` 缩放基数升级为 **`0..10000` → `0..4094`**（非零下限保底 `raw >= 1`，`level=45 → raw=18`），产出 `liboniro_composer_vdi.z.so.v26`（`92,968 B`，SHA-256 `2f68e2bc…`）只读绑定挂载 | 实机 SHA-256 核验生效，支持 `18..4094` 全量 **4,076 级连续无极调光**，彻底消除两档跳变 |
| **③ 视频播放人脸呈青蓝色（严重偏色）** | 反汇编一加 12 原厂 `/android/vendor/lib64/libgrallocutils.so` `GetImplDefinedFormat`（`0x189dc: mov w1, #0x113`）与 `GetYUVPlaneInfo`（`0x151ac: ext v0.16b, #0x8`）实证：原 `hybris_buffer_vdi_impl.cpp` 与 `ohos_window_hmos6.cpp` 将 OHOS `PIXEL_FMT_YCBCR_420_SP`（`24`，NV12 = Y+UV）映射为 `HAL_PIXEL_FORMAT_YCBCR_420_888`（`0x23`），而 QTI SM8650 将 `0x23` 解析为 **`0x113`（`HAL_PIXEL_FORMAT_NV21_ZSL`，Y+VU）** 并在 `GetYUVPlaneInfo` 中交换 Cb/Cr，致 Adreno 750 将 NV12 误采为 NV21、暖肤色变青蓝；进一步反汇编证实 QTI **`0x109`**（`HAL_PIXEL_FORMAT_YCbCr_420_SP`）在 `libgrallocutils.so` 走 `AdrenoMemInfo` 宽对齐且**零 32 行高填充**（与 `GetImageLayout` 逐字节一致）、不交换 Cb/Cr，且在 `eglSubDriverAndroid.so`（`0x92cc`）直接映射为 **`QCTPIXELFORMAT_NV12`（`0x67`）** | [patch_hmos6_hybris_display.py](../../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py) 新增 `buffer_vdi` 与 `ohos_window` 补丁，将 `case 24`（NV12）统一映射至 QTI 线性 NV12 **`0x109`**（并带 `0x102 → 0x23` 自动回退），产出 `liboniro_buffer_vdi.z.so.v26`（`20,944 B`，`75e9de4b…`）与 `libeglplatform_ohos.z.so.v26`（`71,976 B`，`1117445b…`）只读绑定挂载 | 两库均经 `readelf -d` / `nm -D` 零符号漂移核验，实机 SHA-256 挂载生效 |
| **④ 视频一直倍速快进** | 原便携音频实现 `audio_primary_vdi.c` `rnd_RenderFrame()` 仅累加 `totalFrames` 并以 `0 ms` 立即返回，零实时节拍控制；AVPlayer/ArkWeb 以音频主时钟同步视频帧，导致播放时钟暴走数十倍 | [patch_hmos6_hybris_display.py](../../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py) 新增 `audio_vdi` 补丁，在 `rnd_RenderFrame()` / `cap_CaptureFrame()` 引入基于 `CLOCK_MONOTONIC` + `TIMER_ABSTIME` 的精确实时 PCM 节拍器（兼容 `SetRenderSpeed` 倍速并在 `Start`/`Stop`/`Pause`/`Resume`/`Flush` 复位截止时间），重编 `libaudio_primary_impl.z.so.v26`（`10,848 B`，`78813a7f…`，单 `libc.so` 依赖）只读绑定至 `/vendor/lib64/libaudio_primary_impl.z.so` | 实机 `audio_server` / `audio_host` 零错误在线、`0` `appfreeze`；音频时钟锁定精确 **`1.000x`** 实时速率（注：扬声器硬件出声需后续接入 QTI PAL/ADSP，诚实列为下一里程碑） |
| **⑤ 感觉像 60 Hz 且偶发掉帧** | 锁定三层叠加根因：① [init-waffle-hmos6.sh](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) 仍残留 QEMU VirtIO-GPU 时期关闭的 5 项 Rosen GPU 加速开关（`rosen.ui.first.enabled=0`、`partialrender=0`、`uni.partialrender=0`、`cachedblurpartialrender=0`），迫使 Adreno 750 每帧全屏重绘 `1440×3168` 并重算高斯模糊；② `hgm_policy_config.xml` 默认模式 `-1` 且即便高刷模式 `<Setting id="2">` 仍将 `ui_power_config`（`ui_animation`/`display_sync`/`ace_component`/`display_soloist`/`animation_idle_fps`）硬锁 `60` 并将浏览器策略标 `RosenWeb="0"`；③ `HybrisDisplay::CreateLayer` 冷启首层未对齐唤醒后的单层 `COMPOSITION_DEVICE` 快速路径 | ① `init.hmos6_waffle.cfg` 将全部 5 项 `rosen.*` 加速参数切为 **`1`**；② 新增 [hgm_policy_config_hmos6_waffle.xml](../../tools/sm8650_port/hmos6_waffle/hgm_policy_config_hmos6_waffle.xml)（默认模式 `2`、`strategy="12"`、全部 `ui_power_config=120`、移除 `RosenWeb="0"` 限频）只读绑定至 `/sys_prod/etc/graphic/hgm_policy_config.xml`；③ `CreateLayer` 单层冷启即走 `COMPOSITION_DEVICE`；④ `usb0` 守护增加 `ip rule prio 1000/1001` 防止 Wi-Fi 7 策略路由抢占 USB-C 调试网段 | `v26` 实机 `62 s` 满配开机、`5/5` `rosen.*=1`、`persist.rosen.sethgmrefreshratemode.enabled=2`、`composer_host` 稳态 **`26 FDs / 1 sync_file`**、KGSL 缺页 **`0`**、新 `appfreeze` **`0`**、Wi-Fi 7 自动回连且 `hdcd:8712` 与 `ip rule prio 1000/1001` 同时在线 |

### 16.2 诚实边界与 UFS 存储扩容说明

1. **扬声器硬件出声（下一里程碑）**：`v26` 已通过 `CLOCK_MONOTONIC` 精确音频主时钟根治视频快进，但一加 12 原厂 Android 16 音频栈基于 QTI PAL/AGM（`libar-pal.so` + `audioadsprpcd` + `audio.primary.pineapple.so`），当前 `androidd` 尚未拉起 Android `audio.service` / PAL 路由，故扬声器物理出声将在下一阶段专项适配，本节不宣称已出声（注：已于下节 §17 `v29`/`v30` 完整攻克并经实机双扬声器出声验证）。
2. **存储扩容（`1.5 GiB ohos_data_b` vs `466.8 GiB sda14 userdata`）硬安全边界**：
   - `ohos_data_b` 位于 `super` 剩余空间（约 `1.5 GiB`，清理旧日志后余量约 `288 MiB`）；
   - 一加 12 原厂 Android 16 的 `sda14`（`userdata`，`466.8 GiB`）启用了硬件内联加密 FBE + Metadata Encryption，**无法在不破坏原厂 Android 数据的前提下在线无损缩小 `sda14` GPT 分区**；
   - 按 `SAFETY.md` 硬红线，本仓库绝不自动改动 GPT 或触碰 `sda14`。若未来决定进入双系统大容量日用阶段，需先由用户完整备份 Android 16 个人数据，再按人工受控流程重新划分 `sda14` 并重建 Android `userdata`（或短期优先测试外接 USB-C U 盘/移动固态挂载扩容）。

---

## 17. ADR-002 Step P3-5：商业版 HarmonyOS 6 日用级全链路收口——残影、唤醒黑屏、120 Hz 掉频、16 位无极调光、AudioReach 双扬声器、PM8550B 线性马达与桌面小组件（`v27 → v30`，`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

在 `v26` 基线上，围绕用户面向日用提出的全部交互、影音、触感与桌面卡片问题，通过四轮纯内存态 `fastboot boot`（`v27 → v28 → v29 → v30`，0 刷写、原厂 Android 16 15 个 `_b` 分区与 `466.8 GiB` `userdata` 零触碰）逐项反汇编锁定并完成根因级闭环修复。所有修复均已沉淀为独立知识库 [**`repaired/README.md`**](../../repaired/README.md) 供后续高通平台与 HarmonyOS 7 移植直接复用，脱敏实机证据见 [device_p3_2_hmos6_live.json](../../artifacts/adr002-sm8650/device_p3_2_hmos6_live.json)。

### 17.1 七大日用根因与落盘修复（`v27 → v30`）

| 用户反馈 / 实机缺陷 | 汇编 / 源码实证根因 | 落盘修复（源码 / 内核） | 实机验证结果（物理一加 12） |
|---|---|---|---|
| **① 动画回收残影与声音/震动栏闪烁（`v27`）** | `libhybris` 上游 `BaseNativeWindow::_query` 对 `NATIVE_WINDOW_BUFFER_AGE (13)` 硬编码返回 `*value = 2`，与商业 `RSUniRender` 3–4 缓冲交换链及新分配/几何变更缓冲冲突，导致局部脏矩形重绘在旧帧上留下残影 | `patch_ohos_window_hmos6_source`（[patch_hmos6_hybris_display.py](../../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)）以零 ABI 变更外置表 `HoaOhosWindowQuery` / `HoaWindowAgeState` 实现精确 AOSP 帧号缓冲年龄追踪（新分配/重设几何返 `0`，复用槽位返精确 `nextFrameNumber - lastFrame`），重编 `libeglplatform_ohos.z.so`（`78,696 B`，`59b490f5…`） | `v27`–`v30` 用户上手实测确认残影彻底消失 |
| **② 息屏唤醒偶发纯黑屏（`v28`）** | QTI Composer3 / SDM / Iris 7 在唤醒或 70 ms 空闲回退时偶发将商业 `RSUniRender` 唯一统一图层标记为 `COMPOSITION_CLIENT`，扫描出全零黑色 `clientTarget` | `patch_hybris_display_hmos6_source` + `patch_hybris_layer_hmos6_source` 新增 `HybrisLayerCloneMirrorBuffer`：按 HWC2 规范先 `getChangedCompositionTypes` 再 `acceptDisplayChanges`，单层被强制 `CLIENT` 时将其真实渲染缓冲镜像至 `clientTarget`，并在 `presentDisplay` 后复位 `COMPOSITION_DEVICE`（`liboniro_composer_vdi.z.so` `101,000 B`，`3353a418…`） | `v28`–`v30` 反复息屏唤醒零黑屏，`composer_host` 恒定 `27 FDs` |
| **③ 锁屏解锁或使用片刻后刷新率掉回并卡死在 60 Hz + 机身发热（`v29`）** | ① 唤醒初期 3 帧过渡 60 Hz 硬件 VSync 被 `render_service` `VSyncSampler` 采样锁相至 `16.67 ms`；② `SetDisplayMode` 未持久化 `preferredModeId_`；③ 全部 CPU policy 开机后停留在 `performance` 锁频导致电池升至 `45.6°C` 触发温控降频 | `on_vsync_shield_60hz_wake` + `commit_post_wake_skip_transition_ticks` 屏蔽唤醒过渡帧并持久化 `preferredModeId_`；[init-waffle-hmos6.sh](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) 在启动完成后切回高通原生 `walt` 调速器 | `v29` 唤醒后实测 `VSYNC_HZ=121`，用户实测确认流畅 120 Hz 不再掉频；`v30` 全 4 CPU policy=`walt`，待机电池温度降回 **`26.3°C`** |
| **④ 亮度条超过约 30% 即饱和至 100%（`v29`）** | 商业 `/sys_prod/etc/display/brightness_config/hdr_brightness_config.json` 实际采用 16 位高精度范围 **`0..65535`**（`min=45` 2 nits、`normalMax=57800` 600 nits、`HBM=65535` 1200 nits），`v26` 的 `10000` 上限导致约 30% 位置即钳满 | `patch_hybris_composer_vdi_hmos6_source` 将 `kOhosBacklightMax` 升至 **`65535u`**（`uint64_t` 无溢出线性映射） | `v29` 用户上手实测确认全段 0%–100% 亮度调节正常 |
| **⑤ 硬件扬声器无声 + `libqmi_cci.so` 随机 `SIGABRT`（`v29`）** | 三层根因：① 未加载 `frpc-adsprpc.ko` 且 FastRPC/ADSP/ALSA 节点缺少 `uid 3127` 权限；② **ARM64 OHOS musl 延迟初始化的 TLS 分配器槽位位于 `TPIDR_EL0 + 0x28`，与 Android Bionic `-fstack-protector` 栈金丝雀寄存器偏移冲突**，致 Bionic 工作线程（`libqmi_cci.so`/`libar-pal.so`）函数返回时误判栈溢出 `SIGABRT`；③ 商业 OHOS `primary_output` 输出 `s32le` PCM，而 SM8650 ADSP 扬声器图仅接受立体声 `s16le` | `patch_hooks_hmos6_source`（`libhybris-common.z.so` `133,320 B`，`5ddfb6a0…`）包裹 `pthread_create` 为 `hoa_hybris_pthread_trampoline` 在进入任何 Bionic 线程前预热一次 `calloc+free` 固定 `TPIDR_EL0+0x28`；`patch_audio_primary_vdi_hybris_source`（`libaudio_primary_impl.z.so` `19,080 B`，`92d7c3a6…`）桥接一加 12 原厂 `audio.primary.pineapple.so` 并执行 `s32le/s24le/float/mono → s16le` 立体声转换、音量/静音同步与 `standby()`；[init-waffle-hmos6.sh](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) 补齐 `frpc-adsprpc.ko` 与 ADSP/ACDB 权限及重定向 | `v29` 用户上手实测确认系统音效与音乐播放**双扬声器全部正常**；`v30` 回归核验 `audio_host` 持有 `/dev/aud_pasthru_adsp`、`acdb_cal.acdb`、`/dev/msm_audio_ion` 与 `/dev/snd/controlC0` |
| **⑥ PM8550B 线性马达适配及拨号盘/长按触感缺失（`v28 → v30`）** | ① 麒麟马达 VDI 不兼容高通 `qcom-hv-haptics`（`PM8550B 130 Hz X-axis LRA`）；② 反汇编商业 `libmiscdevice_service.z.so`（`VibrationPriorityManager::ShouldIgnoreVibrate`）证实其调用 `IsVibratorRunning()`；`v28` 在 `TriggerPlayLocked()` 置 `running_ = true` 后从未随 13.3 ms 有限原语播放结束自动归零，导致首次震动后 `IsVibratorRunning()` 永久为 `true`，使 `TOUCH`/`UNKNOWN` 拨号盘与长按触感被优先级管理器拦截返回 `14600101` | 新增并升级 [vibrator_hmos6_qcom_lra.cpp](../../tools/sm8650_port/hmos6_waffle/vibrator_hmos6_qcom_lra.cpp)（`libhdi_vibrator_impl.z.so.v30` `33,680 B`，`545a245b…`）：驱动 `qcom-hv-haptics` 130 Hz 校准原语（`FF_PERIODIC + FF_CUSTOM + QCOM_PRIMITIVE_BIT 0x8000`、`0x2200..0x5E00` 细腻振幅）、补齐 `haptic.long_press_light` / `haptic.dialer` 等商业预设，并引入 `runningUntil_` 截止期自动过期机制 | `v30` 实体机 HDI IPC 探针 + 内核 `dmesg` 实证：`initial IsVibratorRunning=0`、`haptic.long_press_light` 与 `haptic.dialer` 均 `ret=0` 且 **`running_now=1 → running_after_30ms=0`**；内核 PM8550B 真实播放原语（`vmax=1022/1068 mV`、`9 ohm`、主动刹车 `7586 us`） |
| **⑦ 桌面小组件不显示（`FormComponent errorcode: 16501000`）与 `time_service` 定时器失效（`v30`）** | 反汇编商业 `libfms.z.so`（`AddNewFormRecord → AddFormTimer`）与 `libtime_system_ability.z.so`（`TimerHandler::Create`）实证：`time_service` 初始化时依次对 7 个时钟创建 `timerfd`，其中第 7 个使用华为自定义 **`CLOCK_POWEROFF_ALARM (clockid == 12)`**；原版 GKI `6.1.157` `fs/timerfd.c` 返回 `-EINVAL`，导致 `TimerHandler::Create()` 关闭其余 6 个 `timerfd` 并返回 `nullptr`，`TimerManager` 全程失效，进而所有桌面小组件注册定时器失败报 `16501000` | [sm8650_hmos6_codesign_xpm_patcher.py](../../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) 新增 `patch_timerfd_poweroff_alarm`：在 `fs/timerfd.c` `SYSCALL_DEFINE2(timerfd_create)` 将 `clockid == 12` 映射至 `capable(CAP_WAKE_ALARM) ? CLOCK_REALTIME_ALARM : CLOCK_REALTIME`；零导出符号/零结构体改动（`diff vmlinux.symvers` 为空，`8,454/8,454` 零 KMI 漂移，kCFI 零漂移） | `v30`（`boot_hoa_hmos6_v30.img`，`38,838,272 B`，`cd024287…`）实机 `64.4 s` 启动：`time_service` 持全部 7 个 `timerfd` + 3 个 `eventpoll`、`16501000` 与 `timerfd_create failed` 报错数归 **`0`**、全部 4 张桌面小组件卡片（天气时钟实测自动跳分、日历日程、备忘录、浏览器信息流）成功注册并渲染 |

### 17.2 最终候选 `boot_hoa_hmos6_v30.img` 产物与诚实边界

- **仓外纯内存启动候选**：`hoa-adr002-sm8650-hmos6/kernel/boot_hoa_hmos6_v30.img`（`38,838,272 B`，`0600`，SHA-256 `cd0242877ee76d386ed0aaf98c97d7d49df42f6cf918d3006dc57a7e152728ee`；内嵌零 KMI 漂移 `Image` `38,832,640 B`，zstd initramfs `1,267,568 / 2,325,316 B`，余量 `1,057,748 B`，`122` 条 cpio 记录）。
- **移植知识库沉淀**：新建 [`repaired/`](../../repaired/README.md) 目录，按启动/内核、显示/刷新率/亮度/视频、双扬声器音频与 musl/Bionic TLS、PM8550B 线性马达、定时器/桌面小组件/触控/Wi-Fi 7 五大主题完整留档，供后续高通机型与 HarmonyOS 7 适配复用。
- **诚实边界**：
  1. `v27`–`v29` 全部修复（残影消除、双扬声器音乐/系统出声、0%–100% 亮度、120 Hz 锁屏解锁不掉频）均已由用户实机上手确认；`v30` 新增的拨号盘/长按马达手感与 4 张桌面小组件观感已通过实机 HDI IPC + 内核 `dmesg` + `time_service`/桌面卡片日志实证，等待用户最终上手体感确认；
  2. `enforcing=0`、华为云端 TSMS `403` 硬拒绝边界、以及蜂窝基带（`remoteproc-mss` 防 900E 屏蔽）/ 相机 / 蓝牙 / 指纹尚未适配等诚实边界继续保留，不虚报。

---

## 18. ADR-002 Step P3-6：商业版 HarmonyOS 6 桌面小组件空白与软键盘/下拉搜索 3.6–5 s 卡死双内核根治（`v31 → v32`，`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

用户在 `v30` 上手实测后反馈两项 100% 可复现交互缺陷：① 桌面小组件解锁瞬间闪现快照随后变为空白；② 主屏下拉应用搜索或任何界面呼出键盘时明显卡顿、键盘延迟数秒才弹出且期间 Home/返回手势完全无响应。通过实机 `hilog`、`SceneBoard` `THREAD_BLOCK_3S` 警告堆栈、商业 `.z.so` ARM64 反汇编与 SM8650 `6.1.157` 内核源码逐行对照，锁定两项相互独立的跨子系统内核兼容缺陷，并以零 KMI 漂移方式在 `v31` 与 `v32` 中完成闭环修复（同步写入 [`repaired/05-time-service-widgets-touch-wifi7-and-sandbox.md`](../../repaired/05-time-service-widgets-touch-wifi7-and-sandbox.md) 与 [`repaired/README.md`](../../repaired/README.md)）：

| 实机缺陷 | 汇编 / 源码实证根因 | 零 KMI 漂移内核修复 | 实机验证结果（物理一加 12） |
|---|---|---|---|
| **① 桌面小组件闪现后变空白 + `RSAnimation` 结束回调丢失（`v31`）** | 原版 Linux/Android `drivers/android/binder.c:binder_thread_read()` 在 `t->from == NULL`（全部异步 `TF_ONE_WAY` 事务）时将 `trd->sender_pid` 与 `CONFIG_BINDER_SENDER_INFO` 强清为 `0`（尽管 `t->from_pid = proc->pid` 已记录）。反汇编商业 `librender_service_base.z.so`（`0x6d6248`）与 `librender_service.z.so`（`0x470e68`）证实：`CommitTransaction` 与 `RegisterApplicationAgent`（code `17`）均采用 `MessageOption::TF_ASYNC (TF_ONE_WAY)` 且依赖 `IPCObjectStub::GetCallingPid()`；因此 `com.ohos.formrenderservice`（及所有第三方应用）绘制指令因 `IsCallingPidValid(callingPid=0)` 被全部丢弃，且全部应用的 `IApplicationAgent` 被覆写到 `pid=0` 致动画结束回调全部丢失 | [`sm8650_hmos6_codesign_xpm_patcher.py`](../../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) 新增 `patch_binder_oneway_sender_pid`：仅在根 PID 命名空间（`task_active_pid_ns(current) == &init_pid_ns`）的 `BR_TRANSACTION + TF_ONE_WAY` 回传 `t->from_pid`（同步更新 `binder_thread_sender_pid_set`），子命名空间 Halium Android 100% 保持原厂 `sender_pid = 0`；零头文件/结构体改动（`diff vmlinux.symvers` 空，`8,454/8,454` 零漂移） | `v31`（`boot_hoa_hmos6_v31.img`，`6991a473…`）与 `v32` 实机 `IsCallingPidValid`、`no application agent registered`、`Animation finish callback is not executed` 全部归 **`0`**；用户于 `v31` 实机上手明确确认**小组件已正常显示** |
| **② 软键盘/下拉搜索弹出卡顿 3.6–5 s 且 Home 手势失效（`v32`）** | 抓取 `v31` 实机 `SceneBoard` `THREAD_BLOCK_3S` 堆栈证实主线程阻塞于 `InputMethodController::Attach` / `ReleaseInput` 同步 IPC，每次耗时精确 **`1.22 s` (`1221 ms`)**；进一步重启 `memmgrservice` 并开启 `0xd002699` 日志 + 反汇编 `libmemmgrservice.z.so` 证实：一加 12 原厂 `oplus_bsp_hybridswap_zram.ko` 已实现华为同源内存回收接口（实测 `echo 60 50 50` 返回 `0`），但将 legacy memory cgroup 节点命名为 `memory.swapd_*`（少了前导 `'z'`），致商业 `memmgrservice` 在 `MemcgMgr::SetRootMemcgPara()` 访问 `/dev/memcg/memory.zswapd_single_memcg_param` 失败并提前退出 `OnStart()`，**从未发布 `SA:1909`**；系统内每次 `GetSystemAbility(1909)`（输入法服务、`SceneBoard`、`deviceauth_service`、`device_manager`）同步阻塞重试 `1.21 s`，键盘开关连撞 3–4 次即冻死主线程；同时历史警告日志把 `1.4 GiB` `ohos_data_b` 撑满引发 `ENOSPC`/`SQLITE_FULL` | [`sm8650_hmos6_codesign_xpm_patcher.py`](../../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) 新增 `patch_cgroup_memcg_zswapd_aliases`：在 `kernel/cgroup/cgroup.c:cgroup_add_legacy_cftypes()` 中自动为 `memory` 子系统下所有 `swapd_*` cftype 克隆注册复用同一回调的 `zswapd_*` 别名（清零 `ss`/`kf_ops`/`file_offset`/`__CFTYPE_ADDED`，保留原 `swapd_*` 不动；零头文件改动、`diff vmlinux.symvers` 空、`8,454/8,454` 零漂移）；同时安全清理 `/data/log/` 旧归档警告日志恢复可用空间（不触碰 `/data/log/dict` 与应用数据） | `v32`（`boot_hoa_hmos6_v32.img`，`38,838,272 B`，`0600`，`fca73625…`）实机 `62.2 s` 启动完成：`/dev/memcg/memory.zswapd_*` 全部 7 个节点就绪，`memmgrservice`（`pid 11118`）成功写入 `60 50 50` 并创建 `/dev/memcg/100/memory.zswapd_single_memcg_param` 发布 `SA:1909`；实机 `SA:1909 not start`、`MemMgrService is null`、`IsCallingPidValid`、`no application agent`、`Animation finish callback`、`16501000`、`ENOSPC`、`kgsl_faults`、新 `appfreeze`/`sysfreeze`/`SceneBoard` 警告全部为 **`0`**；`composer_host` `27 FDs / 2 sync_file`、`time_service` `8 timerfds`、全核 `walt` 保持稳态；**用户于 `v32` 实机上手明确确认下拉搜索与软键盘卡顿彻底消失** |

---

## 19. ADR-002 Step P3-7：硬件双模拟麦（WCD939x SoundWire AMIC1+AMIC5）录音与全双工音频适配（`v33 → v33r1`，`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

在用户确认 `v32` 软键盘与下拉搜索卡顿彻底解决后，围绕录音与语音输入诉求完成物理一加 12 硬件麦克风端到端适配，复用 `v32` 零 KMI 漂移内核（无需重编内核），仅升级 `libaudio_primary_impl.z.so` 并打包纯内存态启动候选 **`boot_hoa_hmos6_v33r1.img`**（`38,838,272 B`，`0600`，SHA-256 `e4f621e2c155217d09759ea0659b569364edab9636d9539b56f07d1bb5241949`，zstd `1,269,484 / 2,325,314 B`），同步更新知识库 [`repaired/03-audio-audioreach-dual-speaker-and-musl-bionic-tls.md`](../../repaired/03-audio-audioreach-dual-speaker-and-musl-bionic-tls.md) 与脱敏证据 [device_p3_2_hmos6_live.json](../../artifacts/adr002-sm8650/device_p3_2_hmos6_live.json)。

### 19.1 硬件探查、`v33` 首错发现与 `v33r1` 完整实现

1. **硬件链路实证**：一加 12 已加载 `wcd939x_dlkm`、`swr_dmic_dlkm`、`lpass_cdc_tx_macro_dlkm`、`lpass_cdc_va_macro_dlkm` 与 `spf_core_dlkm`，`/dev/snd/pcmC0D*c` 全量 `0666` 可由非特权 `audio_host`（`uid 3127`）访问；`/android/odm/etc/resourcemanager.xml` 与 `mixer_paths.xml` 配置 `PAL_DEVICE_IN_HANDSET_MIC`（`CODEC_DMA-LPAIF_RXTX-TX-3`、`handset-mic`、WCD939x SoundWire TX2/TX3 双麦 `AMIC1 + AMIC5`）。实机 `hoa_mic_probe`（`uid 3127`）直接验证 `audio.primary.pineapple.so` `open_input_stream(AUDIO_DEVICE_IN_BUILTIN_MIC, AUDIO_SOURCE_MIC)` 全部 5 种配置（`48 kHz` 立体声/单声道、`16 kHz` 单声道/立体声 `S16_LE` 与 `48 kHz` `PCM_8_24_BIT`）均 `rc=0`、精确 20 ms DSP 节拍、采集真实双通道环境音频（`rmsL=13.1 / rmsR=21.1`），`standby rc=0`。
2. **`v33` 首错与 `v33r1` 根治**：初版 `boot_hoa_hmos6_v33.img`（`d1388ac1…`，`libaudio_primary_impl.z.so.v33` `22,312 B` `86ab016c…`）在实机 6 项 VDI 回归中 5/6 通过（含全双工声学回环 `1,034.0x`），但实测暴露 **`44.1 kHz S32_LE` 转换用例 `nonzero=0`**：根因是 PAL 对 `open_input_stream(44100)` 返回 `rc=0` 但 `handset-mic` ADSP 后端仅支持 `8 kHz` 族时钟（`48000 / 16000 Hz`），导致 `in->read()` 无有效数据。`v33r1` 在 [`patch_hmos6_hybris_display.py`](../../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)（`patch_audio_primary_vdi_hybris_source`，23 步全幂等，产出 `libaudio_primary_impl.z.so.v33r1` `22,424 B` `5a0b3f25…`）中改为：仅 `48000`/`16000 Hz` 直通 PAL 零拷贝读取，其余采样率一律以 `48000 Hz` 开启 PAL 并经 8 位定点线性插值重采样（同时支持 `S16/S32/S24/FLOAT/S8` 与 `1/2/4` 声道、`cap_CaptureFrame` + `cap_CaptureFrameEc`、`cap_SetSampleAttributes` 动态重开与 20 ms 缓冲重算、`adp_SetMicMute` 软硬同步静音、`cap_Stop/Pause/TurnStandbyMode` 调 `standby()` 以及所有 Bionic 入口的 `hoa_warm_musl_tls_slot()` 预热）。

### 19.2 `v33r1` 实体一加 12 6/6 全量验证结果

- **启动与健康基线**：`boot_hoa_hmos6_v33r1.img` 单次 RAM-only `fastboot boot` `62.7 s` 启动至 `bootevent.boot.completed=true`；设备内 `/chip_prod/lib64/libaudio_primary_impl.z.so` SHA-256 精确匹配 `5a0b3f25…`；`audio_host` 持有 `8` 路硬件音频 FD、`MEMMGR` 在线、`7/7` `/dev/memcg/memory.zswapd_*`、全核 `walt`、`composer_host` `28 FDs`、`SA1909/IsCallingPidValid/no_agent/ENOSPC/KGSL` 全部为 **`0`**。
- **6/6 实机硬件 VDI 验收（`uid 3127`，`VERIFY_EXIT=0`）**：
  1. `48 kHz` 立体声环境音（`bufSize=3840`）：`nonzero=14,935 / 24,960`，`peak=87`，`rms=15.7`；
  2. **全双工双扬声器 + 双麦克风声学回环**（扬声器以商业 `S32_LE` 播放 `880 Hz` 提示音的同时录音）：`nonzero=30,581 / 30,720`，**`peak=29,199`**、**`rms=13,368.3`**，较环境底噪能量跃升 **`852.4x`（`+58.6 dB`）**，零死锁/零 `SIGABRT`；
  3. 硬件 + 软件静音/解除静音（`SetMicMute`）：静音 `nonzero=0 / peak=0 / rms=0.0`，解除静音立即恢复 `nonzero=11,410 / rms=225.4`；
  4. `CaptureFrameEc`：`rc=0`、`reply=3840`、`replyEc=3840`、`pcm_nz=1918 / 1920`、`ref_nz=0`；
  5. 动态重配 `16 kHz` 单声道（`bufSize=640`）：`nonzero=2,345 / 4,160`、`peak=57`、`rms=10.0`；
  6. 非原生采样率重采样 + 位深转换（`44.1 kHz` 立体声 `S32_LE`，`bufSize=7056`）：`bytes=56,448`、`nonzero=2,314`。
- **诚实边界**：`v33r1` 硬件采集链路与全双工声学回环已直接基于实机安装的 `libaudio_primary_impl.z.so.v33r1` 在 `uid 3127` 权限下 6/6 实证通过，录音机应用端到端录音/语音输入体感待用户现场上手确认；`enforcing=0`、华为云端 TSMS `HTTP 403` 及蜂窝基带/相机/蓝牙/指纹未适配边界不变。

---

## 20. ADR-002 Step P3-8：骁龙 8 Gen 3 调度与系统底层性能优化——零 KMI 漂移 QoS/RTG → 高通 WALT `uclamp` 桥接、原厂 WALT/Bus-DCVS 调优与 Halium 崩溃循环清零（`v34`，`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

在软硬件核心子系统全部就绪后，针对“如何充分发挥骁龙 8 Gen 3 硬件算力并压低适配层性能开销”的目标，围绕内核调度桥接、高通原厂调频/总线调优、Halium 后台瘦身与 F2FS 空间保护四项底层优化构建了 **`boot_hoa_hmos6_v34.img`**（`39,886,848 B`，`0600`，SHA-256 `4d287a3233971491a60ce698d113b452201c82afdcb71d9fe3aedef7bf5ca19e`；内嵌 ThinLTO 零 KMI 漂移内核 `Image_hmos6_v34` `39,881,216 B`，SHA-256 `11ffa1f7…`，zstd `1,269,515 / 2,325,314 B`，`122` 条 cpio 记录），并在实体一加 12 上经纯内存态 `fastboot boot` 实证通过。完整复盘见知识库 [`repaired/06-performance-qos-rtg-walt-uclamp-and-halium-slimming.md`](../../repaired/06-performance-qos-rtg-walt-uclamp-and-halium-slimming.md) 与脱敏证据 [device_p3_2_hmos6_live.json](../../artifacts/adr002-sm8650/device_p3_2_hmos6_live.json)。

### 20.1 四项底层性能优化与实机实测数据

| 优化维度 | 实测瓶颈与根因 | 落盘实现 | `v34` 实体一加 12 实证结果 |
|---|---|---|---|
| **① 零 KMI 漂移 HarmonyOS 6 QoS / RTG / AuthCtrl → 高通 WALT `uclamp` 桥接** | 原版 SM8650 GKI `6.1.157` 缺失 `/proc/thread-self/sched_qos_ctrl`（`0xCC`）、`/proc/self/sched_rtg_ctrl`（`0xAB`）与 `/dev/auth_ctrl`（`0xCD`），致商业 `ffrt`、`qos_manager`、`resource_schedule_service`、`render_service`、`SceneBoard` 与 `audio_server` 下发的全部 QoS 与帧感知 RTG 提频提示静默返回 `ENOENT`；反汇编 `libqos.z.so` 与 `librtg_interface.z.so` 实证商业 6.0 启用了 `QOS_EXT_ENABLE`（`28 B` `QosCtrlData`、`176 B` `QosPolicyDatas`）与 `40 B` `rtg_grp_data` | [`sm8650_hmos6_codesign_xpm_patcher.py`](../../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) 新增 `patch_sched_qos_rtg_uclamp`：独立新增 `kernel/sched/hoa_qos_uclamp.c`（0 `EXPORT_SYMBOL`、0 头文件/结构体修改 → **`8,454 / 8,454` `vmlinux.symvers` 零漂移**）并挂载至 `fs/proc/base.c` 与 `/dev/auth_ctrl`，通过 `sched_setattr_nocheck()`（显式填充 `sched_policy`/`sched_nice`、`SCHED_FLAG_UTIL_CLAMP_MIN\|MAX`，不触碰内核线程与 `SCHED_DEADLINE`）实时驱动高通原生 WALT `uclamp`，同时暴露 `/proc/hoa_qos_stats` 只读遥测 | `63.7 s` 启动、`564 / 564` 原厂模块全部加载；`t=130 s` `/proc/hoa_qos_stats` 实测 `qos_apply=8,128`、`qos_leave=2,582`、`qos_policy=12`（华为原生策略表实时下发生效）、`auth_ops=80`、`rtg_ops=4,396`、`rtg_frame_boost=880`、**`uclamp_applied=15,522`**、`active_qos_slots=902`；实读 `/proc/<pid>/task/<tid>/sched` 证实 **`render_service` 与 `audio_server` 线程已实时生效 `effective uclamp.min = 576`**；`hilog` QoS 打开错误归 **`0`** |
| **② 一加 12 原厂 SM8650 WALT + 触控提频 + Bus DCVS 调优** | Halium 不会执行一加 12 原厂 `init.kernel.post_boot-pineapple_default_2_3_2_1.sh`，致 `sched_boost=1`、`input_boost_freq=0`、`sched_group_upmigrate=100` 且 DDR/LLCC/UBWCP/L3/DDRQOS 均未套用原厂带宽区段 | [`init-waffle-hmos6.sh`](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) Stage 5f 在 `bootevent.boot.completed=true` 后自动应用一加 12 原厂 SM8650 WALT、100 ms `1.44 GHz` 触控提频、4 簇 `walt/pl=1` + `hispeed_freq` 及 `bus_dcvs`（严格跳过所有 swap/zram 配置） | 实测生效：`sched_boost=0`、`input_boost_freq="1440000 0 0 0 0 0 0 0"`、`input_boost_ms=100`、`sched_group_upmigrate=400`、`policy0/walt/pl=1`、`policy7/walt/hispeed_freq=1593600`、`bwmon-ddr/max_freq=2736000` |
| **③ Halium 后台崩溃循环清零（纯 RAM tmpfs）** | Anti-900E 禁用基带后，Halium 内 7 项基带/安全芯片服务（`nicmd`、`feature_enabler_client`、`qms`、`qseecomd`、`secure_element`、`vendor.per_mgr`、`vendor.per_proxy`）每 5 秒崩重启一次（`v33r1` 实测 25 分钟 `1,922` 次，约 170 forks/min） | `init-waffle-hmos6.sh` Stage 4 在纯内存 tmpfs 屏蔽上述 5 份 `.rc` 并过滤 `init.target.rc` 内 `vendor.per_mgr`/`per_proxy`（零修改任何物理分区） | `UPDATABLE_CRASHING=0`、`vendor.nicmd/qms/per_mgr/secure_element` 全部为 **`0`**；待机电池温度 **`30.3 °C`**、待机电流 **`-12 mA`** |
| **④ `/data/log` 安全空间防线与健康回归** | `1.5 GiB` `ohos_data_b` 若被旧诊断归档日志写满至 `>98%` 将触发 F2FS 重度 GC 卡顿与 `ENOSPC` | `init-waffle-hmos6.sh` Stage 5f 增加 `< 64 MiB` 安全清理（仅清理过期 `warninglog`/`eventlog`/`faultlogger`/`hilog/*.gz`，绝不碰 `dict` 或应用数据） | `audio_host` `8` 硬件 FD、`MEMMGR` 与 `7/7` `zswapd_*`、`composer_host` `28 FDs` 稳态，`SA1909`/`IsCallingPidValid`/`no_agent`/`ENOSPC`/`KGSL` 全部为 **`0`** |

- **诚实边界**：`v34` 的全部调度、调频、内存总线与 Halium 瘦身指标均已在实体一加 12 上通过内核 `/proc/hoa_qos_stats`、`/proc/<pid>/task/<tid>/sched`、`sysfs` 及进程遥测实证（`DEVICE_RAM_ONLY_EVIDENCE`），应用切换与长时间高负载手感待用户回现场后亲自体验；下一步性能专项（`v35`）聚焦硬件视频编解码（`msm_vidc` / `c2.qti.*`）与 Adreno 750 Vulkan ICD；`enforcing=0`、华为云端 TSMS `HTTP 403` 及蜂窝基带/相机/蓝牙/指纹未适配边界不变。

---

## 21. ADR-002 Step P3-9：Adreno 750 硬件 Vulkan 1.3 ICD 与 SM8650 Iris 3.3 VPU 硬件视频解码端到端落地（`v35 → v35r3`，`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

在复用 `v34` 零 KMI 漂移内核（`Image_hmos6_v34`，无需重编内核、`8,454 / 8,454` 零符号漂移）的前提下，于 **`boot_hoa_hmos6_v35r3.img`**（`39,886,848 B`，`0600`，SHA-256 `c0d8268c118561504614717925ca3674f8dce3a351e59ae8bed9ce5c9c876395`，内嵌 zstd `1,287,080 / 2,325,320 B`，`124` 条 cpio 记录）中同时补齐骁龙 8 Gen 3 两项核心图形/媒体硬件加速引擎，并在实体一加 12 上经单次冷启纯内存态 `fastboot boot` 全链路实证通过。完整复盘见知识库 [`repaired/07-adreno750-vulkan13-and-sm8650-hw-video-decode.md`](../../repaired/07-adreno750-vulkan13-and-sm8650-hw-video-decode.md) 与脱敏证据 [device_p3_2_hmos6_live.json](../../artifacts/adr002-sm8650/device_p3_2_hmos6_live.json)。

### 21.1 两项硬件加速引擎架构与冷启实机验证

| 硬件加速能力 | 落盘实现与二进制产物 | 迭代首错与根治 | `v35r3` 物理一加 12 冷启实测结果 |
|---|---|---|---|
| **① Adreno 750 硬件 Vulkan 1.3 ICD** | 新增开源 C 实现 [`hmos6_vulkan_adreno.c`](../../tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c)（`-Wall -Wextra -Werror`，`vulkan.adreno_ohos.so.v35r1` `21,704 B`，`SONAME=vulkan.hvgr_v200.so`，`NEEDED=libc.so`，精确 4 项 Khronos ICD 导出，SHA-256 `50311eb9…`），只读绑定挂载至商业 `/vendor/lib64/passthrough/vulkan.hvgr_v200.so`；经 `libhybris-common.z.so` 打开原厂 `/android/vendor/lib64/hw/vulkan.adreno.so`（`HMI -> vk0`）、预热 ARM64 musl TLS 金丝雀槽并桥接商业 `VK_OHOS_native_buffer`（`1000453001..1000453003`）与 `VK_OHOS_external_memory`（`1000452000..1000452005`） | `v35` 初版 `android_usage_to_ohos_usage` 误将 `0x10`/`0x80` 当作纹理/DMA 位（实为 `HBM_USE_MEM_SHARE`/`HBM_USE_ASSIGN_SIZE`，会被 `allocator_host` 拒收）；`v35r1` 对齐 `DisplayComposerType.idl` 精确位图（`HBM_USE_MEM_DMA(1<<3) \| HW_RENDER(1<<8) \| HW_TEXTURE(1<<9) \| HW_COMPOSER(1<<10)`） | 经商业 `/system/lib64/libvulkan.so` + `libvulkan_swapchain.so` 冷启实测：`VK_INST_EXTS count=13`（`VK_KHR_surface=1`、`VK_OHOS_surface=1`）、**`Adreno (TM) 750`**（`vendor=0x5143`、`device=0x43051401`、**`Vulkan 1.3.128`**、`130` 项设备扩展含 `VK_OHOS_native_buffer` / `VK_OHOS_external_memory` / `VK_KHR_swapchain`）、`VK_GRALLOC_USAGE_OHOS rc=0 usage=0x308`、真实 GPU `vkCmdFillBuffer`（4096 B `0xCAFEBABE`）+ `vkQueueSubmit` + `vkWaitForFences` 回读 **`1024/1024`** 校验通过（`VK_VERIFY_PASS`，`VK_EXIT=0`） |
| **② SM8650 Iris 3.3 VPU 硬件视频解码（`/dev/video32` -> OpenMAX IL 1.1.2 -> 商业 `av_codec_service`）** | 在 [`hdf_default_hmos6_waffle.hcs`](../../tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs)（`hdf_default_v35.hcb` `5,894 B` `35d7213e…`）注册 `codec_host`（`uid 3031`、`libcodec_driver.z.so`、`codec_component_manager_service`）与 `media_codec_capabilities`（AVC/HEVC 最高 `4096x2176` / `100 Mbps`）；新增纯原生 ARM64 musl（**零 `libhybris`/Binder 跨层开销**）OpenMAX IL 1.1.2 核心 [`hmos6_omx_vidc.c`](../../tools/sm8650_port/hmos6_waffle/hmos6_omx_vidc.c)（`libOMX_Core.z.so.v35r3` `23,384 B`，`SONAME=libOMX_Core.z.so`，`NEEDED=libc.so`，精确 6 项 `OMX_*` 导出，SHA-256 `8147f197…`）只读绑定至 `/vendor/lib64/libOMX_Core.z.so`，直驱 `/dev/video32`（`msm_vidc_v4l2`，固件 `video-firmware.3.4`） | 三次迭代全部根治：① SM8650 `msm_vb2_alloc()` 为 `0xdeadbeef` 空桩拒收 `V4L2_MEMORY_MMAP` → `v35r1` 改用 `/dev/dma_heap/qcom,system` + `V4L2_MEMORY_DMABUF`；② `Executing -> Idle` `flush_port_locked()` 遇回调重入死循环 → `v35r2` 先切态再按快照出队；③ `HDecoder` 调 `OMX_IndexParamGetBufferHandleUsage` 返错位掩码致 `allocator_host` 拒收（`-1`）→ `v35r3` 返回精确 `0x860B` | 冷启 `63.5 s` 后 `codec_host`（`uid 3031`）与 `/dev/video32`（`0666`）自动在线；① 直接 OMX 探针枚举 4 项组件（`avc/hevc/vp9/av1`），硬件解码 `5/5` 帧（`115,200/115,200` 非零 NV12 字节，`VDEC_VERIFY_PASS`，`VDEC_EXIT=0`）；② **商业 `OH_VideoDecoder` 全链路探针**自动发现 `OMX.qcom.video.decoder.avc` 与 `.hevc`（`is_hw=1`），`REG_CB=0 / CONFIGURE=0 / PREPARE=0 / START=0`，经 `av_codec_service -> allocator_host -> codec_host -> /dev/video32` 硬件解码 **`5/5` 帧、`115,200/115,200` 字节、`eos=1`、`err=0`**（`AVCODEC_END_TO_END_PASS`，`AVC_EXIT=0`） |

### 21.2 继承健康指标与诚实边界
- **继承稳态**：冷启实测 `/proc/hoa_qos_stats` 生效 `qos_apply=6,873`、`qos_policy=12`、`rtg_ops=2,409`、`rtg_frame_boost=508`、`uclamp_applied=12,559`、`active_qos_slots=822`；`KGSL_ERR=0`、`IsCallingPidValid=0`、`SA1909=0`、`UPDATABLE_CRASHING / cppcrash = 0`；电池 `100% / 32.7 °C / -58 mA`；临时探针目录 `/mnt/data/v35_test` 已清理确认不存在。
- **诚实边界**：`v35r3` 已在实体一加 12 上冷启实证商业 Vulkan 1.3 GPU 命令提交与商业 `OH_VideoDecoder` H.264 硬件解码全链路（含 HEVC 硬件能力注册），实际视频 App/浏览器 4K 播放与 Vulkan 游戏画面体验待用户现场上手实测；硬件视频编码（`/dev/video33`）与 DRM 安全受保护解码（`HBM_USE_PROTECTED`）尚未接入；`enforcing=0`、华为云端 TSMS `HTTP 403` 及蜂窝基带/相机/蓝牙/指纹未适配边界不变。

---

## 22. ADR-002 Step P3-10：骁龙 8 Gen 3 Hexagon ADSP QSH 硬件传感器子系统全链路打通（`v36`，`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

沿用户批准的“**传感器 → 蓝牙 → 硬件编码**”顺序推进第 1 项，继续零内核重编、零 KMI 漂移复用 `Image_hmos6_v34`，打包纯内存态启动候选 **`boot_hoa_hmos6_v36.img`**（`39,886,848 B`，`0600`，SHA-256 `127a4294ec1e56c1bb950e1f713e5a841c91ef2341e2836633bf916c5597abe9`，内嵌 zstd `1,300,663 / 2,325,320 B`，余量 `1,024,657 B`，`125` 条 cpio 记录），并在实体一加 12 上经单次冷启 `fastboot boot` 一次过关。完整排障指南见知识库 [`repaired/08-sm8650-adsp-qsh-hardware-sensors.md`](../../repaired/08-sm8650-adsp-qsh-hardware-sensors.md) 与脱敏证据 [device_p3_2_hmos6_live.json](../../artifacts/adr002-sm8650/device_p3_2_hmos6_live.json)。

### 22.1 根因定位与架构实现

1. **三层 Halium / 一加 12 硬件传感器障碍定位**：① Halium `android.hardware.sensors-service.multihal`（`QTI-SubHAL` / `sensors.qsh.so`）启动早于 `frpc-adsprpc.ko` + `sscrpcd sensorspd`，导致冷启默认只缓存 `1` 颗非动态传感器；在 ADSP 就绪后重启 `multihal` 立即暴露全部 **45** 颗一加 12 硬件传感器；② Halium `minimediaservice` 占用了空的 `"sensorservice"` Binder 桩，需在 Halium 命名空间拉起真实 `/system/bin/sensorservice`；③ 一加 12 `QTI-SubHAL` 不暴露标准 Android 类型 `5` 光感，而是通过 Oplus 屏下光感类型 `33171070`（`tcs3720 Oplus High_pwm Light Sensor`）、色温 `33171074`（`tcs3720 CCT`）与后置光感 `33171055`（`tcs3449 Rear ALS`）上报。
2. **开源 SM8650 Sensor VDI 与冷启自愈编排**：
   - 新增开源 C++17 实现 [`hmos6_sensor_qcom_vdi.cpp`](../../tools/sm8650_port/hmos6_waffle/hmos6_sensor_qcom_vdi.cpp)（`-Wall -Wextra -Werror`，`libhdi_sensor_impl.z.so.v36` `41,640 B`，`SONAME=libhdi_sensor_impl.z.so`，`NEEDED=[libutils.z.so, libhilog.so, libc++.so, libc.so]`，SHA-256 `2cae5ebc…`），精确对齐商业 `OHOS::HDI::Sensor::V1_1::ISensorInterfaceVdi` 20 项虚函数（含 `V1_1` + `V3_0` `SensorHandle` 重载与 `hdfVdiDesc` `moduleVersion=1`），并在全部 Bionic 线程入口预热 `hoa_warm_musl_tls_slot()`，支持自动重连与 `33171070 → HDF_SENSOR_TYPE_AMBIENT_LIGHT (5)` 映射。
   - 在 [`hdf_default_hmos6_waffle.hcs`](../../tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs)（`hdf_default_v36.hcb` `6,193 B` `fd354ae3…`）注册 `sensor_host`（`uid 3033`，`libsensor_driver.z.so`，`sensor_interface_service`）；[`init-waffle-hmos6.sh`](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) 绑定挂载 `/vendor/lib64/libhdi_sensor_impl.z.so`，在 `init.hmos6_waffle.cfg` 启动 `sensor_host`（`-i 12`），并于 Stage 5f 完成 ADSP 就绪后自动刷新 `multihal`、拉起 `/system/bin/sensorservice` 及按需刷新商业 `sensors` SA（`SA:3601`，`uid 6688`）。

### 22.2 `v36` 实体一加 12 冷启端到端验证结果

- **自动冷启**：`boot_hoa_hmos6_v36.img` `1.282 s` 引导、`65.9 s` 完成 `hmos6_postboot done`（0 人工干预），三项关键文件 SHA-256 逐一匹配；`sensor_host`（`uid 3033`）、`sensors` SA（`uid 6688`）、`multihal`（`45` 传感器）与 `sensorservice` 全部自动在线。
- **商业 NDK `/system/lib64/ndk/libohsensor.so` 端到端验证（`VERIFY_EXIT=0`）**：
  - `OH_Sensor_GetInfos` 返回 **`rc=0`、`count=20`**（覆盖 Bosch `bmi26x` 400 Hz 加速度/陀螺仪含未校准、AKM `ak0991x` 100 Hz 磁力计含未校准、AMS `tcs3720` 屏下前光感/色温/接近传感器、`tcs3449` 后置光感，以及 ADSP 硬件融合的重力/线性加速度/方向/旋转矢量/游戏旋转矢量/地磁旋转矢量/计步/设备方向/大幅运动）。
  - **7/7 项免权限传感器全链路实时出数**：屏下环境光 `5`（`14` 帧，**`21.43 lux`**）、磁力计 `6`（`126` 帧，`-17.48 / 74.83 / 126.17 µT`）、接近光 `12`（`2` 帧，`5.0 cm`）、方向 `256`（`123` 帧，`14.24° / -3.56° / 0.19°`）、重力 `257`（`123` 帧，`|g| = 9.807 m/s²`）、旋转矢量 `259`（`123` 帧，单位四元数 `|q| = 1.000`）、游戏旋转矢量 `262`（`123` 帧，`|q| = 1.000`）；需权限类型（加速度 `1` / 陀螺仪 `2` / 线性加速度 `258`）对无令牌 CLI 正确返回 `201`（`SENSOR_PERMISSION_DENIED`），证明商业 `AccessToken` 权限校验完好。
  - **商业系统服务自动订阅实证**：`dumpsys sensorservice` 实测冷启后商业 HarmonyOS 6 系统服务已自动经 `sensor_host`（`uid 3033`）订阅并持续消费 **`bmi26x Accelerometer`**（200 ms，`[0.03, 0.62, 9.84]` m/s²，用于自动旋转）与 **`tcs3720 Oplus High_pwm Light Sensor`**（1000 ms，`21.53 lux`，用于自动亮度）以及陀螺仪与磁力计，全部 `result=OK`。
- **继承健康指标与诚实边界**：`/proc/hoa_qos_stats`（`qos_apply=9,154`、`uclamp_applied=13,847`、`rtg_frame_boost=325`）、`codec_host`/`audio_host`/`composer_host`/`allocator_host`/`vibrator_host`/`power_host` 全在线，`KGSL_ERR=0`、`CALLING_PID_ERR=0`、`SENSOR_CRASH=0`，`/dev/video32` `0666`，`wlan0` 在线，临时测试目录已清空。自动旋转、自动亮度与口袋防误触手感待用户现场上手实测；下一步按序进入 **蓝牙（`v37`）** 与 **硬件视频编码（`/dev/video33`）**；`enforcing=0`、华为云端 TSMS `HTTP 403` 及蜂窝基带/相机/指纹未适配边界不变。

---

## 23. ADR-002 Step P3-11：骁龙 8 Gen 3 WCN7850 蓝牙 5.4 与软件 A2DP 音频宿主全链路打通（`v37 → v37r1`，`DEVICE_RAM_ONLY_EVIDENCE`，`PASS`）

沿用户批准顺序完成第 2 项 **蓝牙**，继续零内核重编、零 KMI 漂移复用 `Image_hmos6_v34`，打包纯内存态启动候选 **`boot_hoa_hmos6_v37r1.img`**（`39,886,848 B`，`0600`，SHA-256 `f92883d3d5b3c51f2ae88ebc9890ec33cf70abec87a953bc2b117b2c322c3990`，内嵌 zstd `1,305,543 / 2,325,320 B`，余量 `1,019,777 B`，`126` 条 cpio 记录），并在实体一加 12 上经单次冷启 `fastboot boot` 实证商业蓝牙开启与真实空口射频接收。完整排障文档见 [`repaired/09-sm8650-wcn7850-bluetooth54-and-a2dp.md`](../../repaired/09-sm8650-wcn7850-bluetooth54-and-a2dp.md) 与脱敏证据 [device_p3_2_hmos6_live.json](../../artifacts/adr002-sm8650/device_p3_2_hmos6_live.json)。

### 23.1 架构设计与 `v37 → v37r1` 收口

1. **零侵入直连高通 WCN7850 HIDL HCI**：一加 12 Halium 容器已运行 `/vendor/bin/hw/android.hardware.bluetooth@1.1-service-qti`（挂载 `/android/vendor/bt_firmware/image/hmtbtfw20.tlv` + `btpower.ko` + `/dev/hwbinder` `0666`），且高通原厂 `/android/vendor/lib64/libbt-hidlclient.so` 提供纯 C 封装 `hidl_client_initialize(0, &fd)` / `hidl_client_close(0)` 返回标准 H4 `socketpair` FD；商业 `/vendor/lib64/libhci_interface_service_1.0.z.so` 则原生 `dlopen("libbt_vendor.z.so")` 并运行 `H4Protocol`。
2. **开源 `hmos6_bt_vendor_qcom.cpp` 与两项关键工程防护**：新增 [`hmos6_bt_vendor_qcom.cpp`](../../tools/sm8650_port/hmos6_waffle/hmos6_bt_vendor_qcom.cpp)（`-Wall -Wextra -Werror -Wl,-z,nodelete`，`libbt_vendor.z.so.v37` `23,512 B`，`SONAME=libbt_vendor.z.so`，`NEEDED=[libhilog.so, libc++.so, libc.so]`，SHA-256 `a8817649…`，导出 `32 B` `BLUETOOTH_VENDOR_LIB_INTERFACE`），全入口预热 `hoa_warm_musl_tls_slot()`，在 `BT_OP_INIT` 中异步延迟 **`200 ms`** 回调 `initCb`（避免早于商业 `bluetooth_service` `HciInitHal` 5 秒看门狗触发自杀），并以 **`-Wl,-z,nodelete`** 防止 `VendorInterface::CleanUp()` `dlclose()` 卸载 Bionic `hwbinder` 线程页。
3. **注册 `blue_host` + `a2dp_host` 与软件 A2DP 编码（`v37r1` 首错收口）**：在 [`hdf_default_hmos6_waffle.hcs`](../../tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs)（`hdf_default_v37.hcb` `7,061 B` `276a0424…`）新增 `blue_host`（`uid 3021`）与 `a2dp_host`（`uid 3043`，`preload=0`，同时注册 `audio_bluetooth_hdi_service` 与 `bluetooth_audio_session_service`）；`v37` 首测发现 `const.bluetooth.a2dp_offload.supported` 仍为 `true`（因 `/chip_prod/etc/param/hw_defaults.para` 与 `/sys_prod/etc/param/hw_defaults.para` 双处定义），`v37r1` 在 [`init-waffle-hmos6.sh`](../../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) 同步只读绑定两处将其置为 `false`，确保商业蓝牙音频走标准软件 SBC/AAC 编码经 HCI ACL 发送。

### 23.2 `v37r1` 实体一加 12 冷启端到端验证结果

- **硬件芯片与冷启**：`hoa_bt_hidl_probe --uid3021` 实证 WCN7850 控制器 **`hci_ver=0x0d`（Bluetooth 5.4）**、**`mfr=0x001d`（Qualcomm）**、**`lmp_subver=0x694d`**、有效硬件 `BD_ADDR`（`PROBE_EXIT=0`）。`boot_hoa_hmos6_v37r1.img` `1.267 s` 引导、`68.7 s` `hmos6_postboot done`，内核 `dmesg` 实证 `t=39.6..41.5 s` 自动完成 `BT_CMD_PWR_CTRL Power OFF → Power ON → Power Retention`，三项文件 SHA-256 逐一匹配。
- **商业蓝牙栈与软件 A2DP**：`const.bluetooth.a2dp_offload.supported=false` 实证生效；商业 NDK `OH_Bluetooth_GetBluetoothSwitchState` 返回 **`rc=0, state=2`（`BLUETOOTH_STATE_ON`）**，`libbtframework.z.so` 返回 **`GetBtState()=1`（`OHOS_GAP_STATE_TURN_ON`）**、**`IsBleEnabled()=1`**（`NDK1_EXIT=0`）；商业 `fusion_connectivity_manager_ext` 上报 `STATE:BLUETOOTH_ON`；`blue_host` 在 `bluetooth_service` 重启回环中同 PID 零崩溃完成释放与重建，`a2dp_host`（`uid 3043`）零崩溃启动。
- **真实空口 BLE 射频扫描实证（脱敏仅记计数）**：以 `uid 3021` 经 WCN7850 执行 3 秒真实空口被动 BLE 扫描（`HCI 0x200B/0x200C`），实测收到 **`121` 帧真实空口 BLE 广播包（`23` 个独立附近发射源，RSSI `-99 ~ -56 dBm`、`OTA_EXIT=0`，0 MAC/名称落盘）**。
- **继承稳态与诚实边界**：`/proc/hoa_qos_stats`（`qos_apply=9,055`、`uclamp_applied=13,996`、`rtg_frame_boost=373`）、`sensor_host`/`codec_host`/`audio_host`/`composer_host` 均在线，`KGSL_ERR=0`、`CALLING_PID_ERR=0`、`BT_CRASHES=0`，临时探针目录已清空。实际蓝牙耳机 A2DP 听音、HFP 通话与 HID 外设配对体验待用户回现场实测；下一步进入第 3 项 **SM8650 硬件视频编码（`/dev/video33`）**；`enforcing=0`、华为云端 TSMS `HTTP 403` 及蜂窝基带/相机/指纹未适配边界不变。

---

## 24. ADR-002 Step P3-12：SM8650 Iris 3.3 VPU 硬件视频编码离线候选（`v38`，`BUILD_ONLY_NOT_DEVICE_EVIDENCE`，`BUILD_PASS_DEVICE_NOT_RUN`）

沿用户批准的“传感器 → 蓝牙 → 硬件编码”顺序进入第 3 项。本阶段完成开源 OMX/V4L2 编码实现、真实 OHOS ARM64 编译与 HCB 回读，未执行任何手机操作，因而**不宣称硬件编码、商业 `OH_VideoEncoder` 或解码回归已通过**。脱敏证据见 [build_report.json](../../artifacts/adr002-p3-12-venc/build_report.json)，工程说明见 [`repaired/07-adreno750-vulkan13-and-sm8650-hw-video-decode.md`](../../repaired/07-adreno750-vulkan13-and-sm8650-hw-video-decode.md) §4。

### 24.1 编码实现与 ABI 对齐

1. [`hmos6_omx_vidc.c`](../../tools/sm8650_port/hmos6_waffle/hmos6_omx_vidc.c) 保留原有 `decoder.{avc,hevc,vp9,av1}`，新增 `OMX.qcom.video.encoder.{avc,hevc}` / `video_encoder.{avc,hevc}`，复用六个 OMX 核心导出与延迟状态机。编码器直驱 `/dev/video33`：`OUTPUT_MPLANE` 接收 NV12，`CAPTURE_MPLANE` 返回 AVC/HEVC；两个端口继续使用 `/dev/dma_heap/qcom,system` + `V4L2_MEMORY_DMABUF`。
2. 输入支持商业 `HEncoder` 固定选择的 `CODEC_BUFFER_TYPE_DYNAMIC_HANDLE`，并兼容 `HANDLE` 与 Ashmem；`copy_nv12_from_omx_input()` 在 `DMA_BUF_IOCTL_SYNC` 内完成 stride/scanline 转换，清零完整驱动缓冲并按 `VIDIOC_S_FMT` 返回的完整 `sizeimage` 入队，避免只发送可见行导致硬件拒收。
3. 实现 CBR/VBR、GOP、输出帧率、AVC Baseline/Main/High、HEVC Main、SPS/PPS 随首帧、动态码率/帧率、强制 IDR 与 `V4L2_ENC_CMD_STOP` EOS。依据开源 `HEncoder` 源码，HEVC 使用 `codec_omx_ext.h` 的 `CodecVideoParamHevc`，动态帧率使用输入端口；输出映射 `OMX_BUFFERFLAG_SYNCFRAME` 与 EOS。
4. Gralloc 使用精确 `HBM_USE_VIDEO_ENCODER (1ULL << 14)` 且不带 `MEM_SHARE`/`ASSIGN_SIZE`/`PROTECTED`；[`hdf_default_hmos6_waffle.hcs`](../../tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs) 新增两个 `VideoHwEncoders` 节点（`type = 1`、NV12 `24`、CBR/VBR `[1,2]`）。

### 24.2 真实构建、首错与产物

- 在既有 Oniro `OpenHarmony-7.0-Release` 构建树中使用 OHOS Clang 15.0.4、`aarch64-linux-ohos` 和 musl sysroot，以 `-O2 -fPIC -Wall -Wextra -Werror -fvisibility=hidden -shared -fuse-ld=lld` 编译通过（exit `0`）。首轮首错为 OpenMAX 1.1.2 缺少 `OMX_VIDEO_PARAM_HEVCTYPE` 与目标 UAPI 缺少 `V4L2_BUF_FLAG_CODECCONFIG`；已分别改用真实 `CodecVideoParamHevc`、移除未证实 CodecConfig 位映射，并修正 `OMX_U32` 比较与 `HEncoder` 动态帧率端口。
- `libOMX_Core.z.so.v38`：`30,144 B`，SHA-256 `e16c4832bd4862a52f6c605f6b3e4b6cc2986f5f329da63f485ef4951badb224`；`ELF64 / little-endian / AArch64 / DYN`，`SONAME=libOMX_Core.z.so`，`NEEDED=[libc.so]`，定义导出恰为 `OMX_Init`、`OMX_Deinit`、`OMX_ComponentNameEnum`、`OMX_GetHandle`、`OMX_FreeHandle`、`OMX_GetRolesOfComponent` 六项。
- `hdf_default_v38.hcb`：`8,240 B`，SHA-256 `3ff0a472287bf1ff766d28a16bf9c3944fb08457c8d4d416d74091544156beec`；`hc-gen` 编译与反编译均 exit `0`，回读确认 AVC/HEVC 编码器、`type=1`、NV12 与双码率模式。
- 基于 `v37r1` 独占新建仓外候选 `boot_hoa_hmos6_v38.img`（`39,886,848 B`，`0600`，SHA-256 `bbdc9d687e7c3a773cc7ddcd62a002da0e0f2cc7b6d97b0a9a253e019c789052`），仅替换 `hoa_hal/libOMX_Core.z.so` 与 `hoa_hal/hdf_default.hcb`；zstd `1,309,007 / 2,325,320 B`，`126` 个 cpio 条目（含 trailer），启动头、cmdline、槽外内核字节及其余成员元数据逐项保持不变。`inspect-bootimg` 与 `safe-boot --dry-run` 均 exit `0`，实际 `fastboot` 执行数为 `0`。
- **待验首场景**：直接 OMX 对 `320×240` NV12 多帧编码并校验 Annex-B 起始码、SPS/PPS/IDR、非零码流与 EOS；随后通过商业 `OH_VideoEncoder` 验证 `CreateByMime -> Configure -> Prepare -> Start -> output callbacks -> Destroy`，最后回归 `v35r3` H.264 硬件解码。上述项目在本阶段全部 `NOT_RUN`。












