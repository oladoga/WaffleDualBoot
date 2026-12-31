# ADR-001-V4：原生 EROFS Linux 6.6 内核重建与 6.46 GiB 未改动商业 HarmonyOS 6 四分区直挂实测

- **证据范围**：`LAB_ONLY_NOT_DEVICE_EVIDENCE`（仅 macOS Apple Virtualization.framework 隔离 ARM64 Lab VM；零网络、零宿主共享、零 USB/GPU/ADB/手机触碰；不代表 Android 真机进度）。
- **结论**：**`PASS`（Attempt 2 / 3，23/23 全检通过；Attempt 1 保留原始失败取证，Attempt 3 未使用）**。
- **核心里程碑**：彻底告别 V1–V3 的“商业子集重打包为合成 ext4”阶段，在自编 OpenHarmony Linux `6.6.101-erofs-v4` ARM64 内核上**零重打包、只读直挂全部 4 块原厂未改动商业 Mate 60 Pro HarmonyOS 6 (`6.0.0.108 SP6`) EROFS 镜像（合计 6,940,815,360 B / 6.46 GiB）**，在未改动商业 SELinux `enforcing=1` 下连续稳定运行 85 s：**152 个商业 SystemAbility 注册、105 个用户态进程存活（1,094 线程）、165 个原厂系统应用完成首次安装、`appspawn` 真实派生并运行沙箱化商业应用进程 `com.huawei.hms.adsservice`（16 线程，UID 20020026，0 崩溃/0 重启）**。

---

## 1. 自编原生 EROFS 内核基线与上游 Bug 修复

### 1.1 同源源码基线
- **主内核源码**：OpenHarmony `kernel_linux_6.6` 精确提交 `14c77f1541a53e814d89ad6dea5f7f211f9895a6`（与 R70 完全一致），叠加 R70 同款两份 Binder 补丁（`drivers/android/binder.c` SHA-256 `e0d365c6c671b47f054f7d0af1162162a17e6b7d8b3a80a5d97eda8e5565a1cd` 与 R70 逐字节一致）。
- **配套开源仓库**：`device_qemu@b017aee`（沿用其 9 份虚拟化/HDF/ashmem 补丁）、`kernel_linux_common_modules`、`drivers_hdf_core`、`third_party_bounds_checking_function`、`vendor_ohemu`、`third_party_FreeBSD` (`sys/dev/evdev`)，均取自 OpenHarmony-7.0-Release。
- **新增内建内核特性**（全部 `=y`，均经内嵌 `IKCONFIG` 逐字节校验与 `kernel.config` 一致）：
  - `CONFIG_EROFS_FS=y`、`CONFIG_EROFS_FS_XATTR=y`、`CONFIG_EROFS_FS_POSIX_ACL=y`、`CONFIG_EROFS_FS_SECURITY=y`、`CONFIG_EROFS_FS_ZIP=y`、`CONFIG_EROFS_FS_ZIP_LZMA=y`、`CONFIG_EROFS_FS_ZIP_DEFLATE=y`
  - `CONFIG_OVERLAY_FS=y`、`CONFIG_HW_RANDOM=y`、`CONFIG_HW_RANDOM_VIRTIO=y`
  - 保留全部 R70 鸿蒙核心子系统：`CONFIG_ACCESS_TOKENID=y`、`CONFIG_ANDROID_BINDER_IPC=y`、`CONFIG_BINDER_SENDER_INFO=y`、`CONFIG_DRIVERS_HDF=y`、`CONFIG_ASHMEM=y`、`CONFIG_HMDFS_FS=y`、`CONFIG_SHAREFS_SUPPORT_OVERRIDE=y`、`CONFIG_SECURITY_SELINUX=y`、`CONFIG_EXT4_FS=y` + `SECURITY`/`POSIX_ACL`。
  - 编译选项：`KCFLAGS="-mno-outline-atomics"`（解决 GCC 13 `hdf_vnode_adapter.c` `__aarch64_cas4_sync` 外联原子符号）；关闭缺失字段的 `CONFIG_DMABUF_PROCESS_INFO`。

### 1.2 Attempt 1 定位并修复的上游 OpenHarmony 6.6 内核缺陷
- **Attempt 1 现象**（`artifacts/adr001-v4/attempts/attempt-1.json`，session `9fa0954f978f50fc`，`FAIL`）：
  - 4 块 6.46 GiB 商业 EROFS 镜像首次即原生只读挂载成功（`statfs == 0xe0f5e1e2`），98 个商业进程、102 个 SA 启动，`bootevent.hdf_devmgr.ready=true` 且 `hdf_devmgr`（SA 5100）通过直连 Binder RPC。
  - 但 `appspawn` 4 次启动均在 `ServiceExec` 后约 0.4 s 触发 `SIGSEGV`（`signal 11`），第 4 次触发 `critical` 重启（`t=39.04 s` `ExecReboot panic`）。
- **精确根因**：串口日志在 4 次 `appspawn` 崩溃前数毫秒**精准出现 4 次** `JITINFO: mprotect protection triggered`。核查上游 `kernel_linux_6.6` `mm/mprotect.c:696`–`711` 证实：
  - `do_mprotect_pkey()` 中局部变量 `int error;` 未初始化即传入 `CALL_HCK_LITE_HOOK(find_jit_memory_lhck, current, start, len, &error)`；
  - 当未注册该 HCK hook 时 `error` 保留内核栈残留脏值，导致用户态每次调用 `mprotect(..., PROT_EXEC)`（如 `appspawn` 预载 ArkTS/JIT 运行时）误被内核拒绝并引发 `SIGSEGV`（对比同文件组 `mm/mmap.c:2665` 已正确写为 `int errno = 0;`）。
- **修复**：在内核源码 `mm/mprotect.c:696` 显式初始化 `int error = 0;`，并开启 `CONFIG_INIT_STACK_ALL_ZERO=y`（消除内核全局未初始化栈变量隐患）。最终内核产物（存仓外私有 0600 目录）：
  - `Image`：`45,947,392 B`，SHA-256 `516c78579c00ef89374c8bbee4ea9019e8479c799ef29ed60efa55a87cc911ea`
  - `kernel.config`：`273,076 B`，SHA-256 `73b4f00b24f58c11e936885cf47120b04f6511aa1de6d73d1d4934e19dd2c1ff`
  - 临时编译 VM（`hoa-kbuild`，无宿主目录挂载）已彻底删除。

---

## 2. 四盘原生 EROFS 架构与隔离边界

- **Runner**（`tools/vm_lab/runner_v4.m`）：
  - 挂载 4 块只读 `VZVirtioBlockDeviceConfiguration`（全部强制 `readOnly:YES` 且绑定确定性 `blockDeviceIdentifier`：`hoa-system`、`hoa-vendor`、`hoa-sysprod`、`hoa-cust`），不 `chmod` 商业原件，运行前后对全部 6.46 GiB 原件计算 `CC_SHA256` 逐字节验真：
    - `system.img`：`3,835,265,024 B` (`36b8138b…`) → `/`
    - `vendor.img`：`858,972,160 B` (`9c3d3977…`) → `/vendor`（`/chipset -> /vendor` 由原厂符号链接自然解析）
    - `sys_prod.img`：`2,240,319,488 B` (`36e44f71…`) → `/sys_prod`
    - `cust.img`：`6,258,688 B` (`00dcb58f…`) → `/cust`
  - 严格维持全部红线：4 vCPU、2,048 MiB RAM、2 串口、1 virtio-rng、0 网络、0 目录共享、0 socket、0 USB/GPU/音频/balloon、`enforcing=1` 硬编码、随机宿主熵种子参数不入日志、签名副本即用即删。
- **极简 Bootstrap**（`tools/vm_lab/v4_init.c`，`63,256 B` 静态 ARM64 ELF，initramfs `248,992 B`）：
  - 按 `/sys/block/vd{a..d}/serial` 匹配并校验 `ro==1`，原生以 `erofs` (`MS_RDONLY|MS_NODEV`) 挂载 4 分区并校验 `statfs == 0xe0f5e1e2`。
  - 在有界 320 MiB guest RAM tmpfs 中展开 256 MiB 稀疏空白 `ext4` 并挂载到 `/newroot/data`（保留原厂 `1000:1000 0771` 与根安全标签，0 宿主落盘）；`switch_root` 后以真实 PID 1 `execve("/system/bin/init")`。

---

## 3. Attempt 2 实测结果（23/23 PASS）

- **记录**：`artifacts/adr001-v4/attempts/attempt-2.json`（session `589ea6cfda74f35f`，`elapsed_ms=85,114`，`passed=true`，`isolation_ok=true`，`disks_sha_verified=true`）。
- **核心验证指标**：
  1. **零内核 Bug / 零崩溃重启**：`JITINFO` 触发次数 **4 → 0**；`kernel_panic=0`、`sigsegv=0`、`kill_init=0`、`execreboot=0`、`reboot_call=0`。
  2. **4 分区原生只读 EROFS + `/data` ext4**：`/`、`vendor`、`sys_prod`、`cust` 全部 `ftype=0xe0f5e1e2`、`rdonly=1`、`sysfs_ro=1`，运行前后 4 盘 SHA-256 100% 一致；`/data`（256 MiB 纯内存 ext4）经 165 个系统应用安装后稳定剩余 `79,008 KiB`（`T1 144,952 → T2 81,428 → T3 79,008 KiB`）。
  3. **完整商业系统规模**：
     - **152 个商业 SystemAbility** 注册至 `samgr`（V3 打包子集为 21 个）。
     - **105 个用户态商业进程 / 1,094 线程**在 `t=80 s` 存活，全部 17 个重点核心与扩展守护进程（`init`、`ueventd`、`hilogd`、`samgr`、`param_watcher`、`storage_manager`、`storage_daemon`、`hdf_devmgr`、`appspawn`、`nwebspawn`、`accesstoken_service`、`accountmgr`、`privacy_service`、`foundation`、`hiview`、`memmgrservice`、`render_service`）在 `t=35/60/80 s` 三档采样 **0 PID 变动**。
  4. **真实商业应用安装与 `appspawn` 派生**：
     - 商业 `foundation`（BMS）+ `installs` + `storage_daemon` + `hmdfs` + `sharefs` 在 `42.98–58.13 s` 完成 **165 个原厂系统 Bundle 首次安装**，并触发 `bootevent.bms.main.bundles.ready`（`44.19 s`）与 `bootevent.appfwk.ready`（`46.78 s`）。
     - `bootevent.{samgr.ready, hdf_devmgr.ready, param_watcher.started, appspawn.started, netmanager.ready, netsysnative.ready, renderservice.ready, avsessionservice.ready, powermgr.ready}` 全部触发；`appspawn`（`pid 130`，`do_epoll_wait`）真实派生沙箱化商业应用进程 **`com.huawei.hms.adsservice`**（`pid 6513`、`ppid 130`、`uid=gid=20020026`、16 线程、`108,024 KiB` RSS、`binder_thread_read`）。
  5. **6 路直连 `/dev/binder` RPC 稳态通过（`t=80 s`）**：
     - `samgr` (`OHOS.ISystemAbilityManager`)、`param_watcher` (SA 3901)、`storage_manager` (SA 5003)、`accountmgr` (SA 200, `ohos.accountfwk.IAccount`)、`foundation_bms` (SA 401, `ohos.appexecfwk.BundleMgr`)、`hdf_devmgr` (SA 5100)。

---

## 4. 诚实边界与未完成项

- **Headless 图形与桌面**：本轮保持 0 GPU / 0 显示设备（`/dev/dri/card0` 不存在）；`render_service`（11 线程）与 `bootanimation`（3 线程）存活但未渲染出真实屏幕帧，`bootevent.wms.fullscreen.ready=false`、`bootevent.boot.completed` 未置位。
- **硬件依赖守护进程**：无硬件 TEE / 生物识别 / 蓝牙芯片导致非关键进程 `teecd`、`fingerprint_auth_host`、`pin_auth_host`、`bluetooth_service`、`watchdog_service` 按预期有限次重试后退出，未影响系统稳定性。
- **审计日志**：105 个商业进程在无硬件节点/无厂商定制内核补丁环境下产生 138 条 AVC 拒绝与 1 条 `audit_lost`，均如实记录，未放松任何 SELinux 策略。
- **证据范围**：仍为 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，未触碰 Android 真机。
