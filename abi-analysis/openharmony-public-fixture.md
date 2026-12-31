# T12 · OpenHarmony 6 公开源码 ABI 与系统副作用基线

**OpenHarmony 公开源码 ≠ 商业 HarmonyOS NEXT / 6 用户态，本文件不得作为商业 P2/P3 证据**。

本文件只回答三个问题：公开 OpenHarmony 6.0 的 IPC 用户态 ABI 长什么样、`startup_init`/`appspawn` 会对系统做哪些全局副作用、这些公开实现与标准 Android `binderfs` 的边界在哪里。所有源码结论来自固定 commit 的单文件/稀疏核对；所有 ELF 结论来自本机 NDK 交叉编译的 `fixture`，状态固定为 **`BUILD_ONLY`**。本文件没有运行任何 AArch64 样本，没有连接手机，没有使用商业镜像或闭源文件，也没有把公开源码结论外推为商业 HarmonyOS 行为。

## 0. 范围、数量与证据等级

- 证据等级：**`fixture` + 公开源码静态核对**。不是 `lab`，不是 `device`；三者不可互相替代。
- 固定版本：7 个 OpenHarmony 组件 + 2 个公开内核/Binder 适配仓，commit 见 §1。
- 临时下载：9 份递归树元数据（6,167,172 B）+ 46 个精确文件（763,350 B），合计 **6,930,522 B（约 6.61 MiB）**；没有 `repo sync`，没有完整源码树，低于 200 MiB 上限。
- ADB：**0 次**。本任务全部命令只在 Mac 上执行。
- 样本：`tests/openharmony_Check/openharmony_abi_fixture.c` 由本仓库编写，只使用公开 UAPI 常量/结构，经 NDK `aarch64-linux-android35-clang` 编译为 AArch64 ELF64；产物在 `artifacts/ohos-public/`（Git 忽略）。样本不执行，也不上传手机。
- 上游 GN 构建：**未尝试**。本任务没有把上游仓当 OHOS GN 树构建，因此不存在 `UPSTREAM_GN_NOT_BUILT` 的退出码记录；不以“未构建”推导上游不可构建。
- 临时 `/tmp` 稀疏目录：验收后已删除，见 §7。

## 1. 固定 commit 清单

| 组件/仓库 | 固定 commit | 本文件使用的入口 |
|---|---|---|
| `third_party_musl` | `50b8006bc29b8c14dee54dc0e11247da90820857` | `Makefile`、`arch/aarch64/reloc.h`、`arch/aarch64/syscall_arch.h`、`ldso/dynlink.c`、`crt/crt1.c` |
| `communication_ipc` | `aa4cde3ae634c4ddb030fcfd39a9e964e33a684c` | `ipc/native/src/core/framework/include/sys_binder.h`、`ipc/native/c/ipc/src/linux/include/sys_binder.h`、`binder_connector.cpp`、`binder_invoker.cpp`、`access_token_adapter.c` |
| `startup_init` | `970d25f5bda91afa7e02fce69d134b716d0b141d` | `services/etc/init.cfg`、`services/init/standard/init_firststage.c`、`services/init/init_cgroup.c`、`services/init/main.c`、`watchdog/init_watchdog.c`、`services/etc/watchdog.cfg`、`services/init/standard/init_reboot.c`、`ueventd/ueventd_main.c` |
| `systemabilitymgr_samgr` | `b664566aea14f09bdd058ad2edfffe50369cc88f` | `etc/samgr_standard.cfg`、`services/samgr/native/source/main.cpp` |
| `startup_appspawn` | `ed1d9b85201f9c7c3fb5da05ed073622af61cb85` | `appspawn.cfg`、`common/appspawn_server.c`、`standard/appspawn_service.c` |
| `security_access_token` | `53287abcc13b418c091154fdb629c37dcfa34ce6` | `interfaces/innerkits/accesstoken/include/access_token.h`、`frameworks/accesstoken/include/accesstoken_service_ipc_interface_code.h` |
| `drivers_hdf_core` | `9bb86f79c7e5b9939679cb0164e97a517800360b` | `adapter/uhdf2/manager/hdf_devmgr.cfg`、`framework/core/shared/src/hdf_io_service.c` |
| `0x535a/HarmonyMac` | `34b2b9d29811cdcc39c642c8fb90b861fe601a6d` | `ports/kernel/ohos-access-token.patch`、`ports/kernel/accesstokenid/access_tokenid.{c,h}`、`ports/tools/binder-setup.c` |
| `AnyHarmonyOSNext/anyhmos_xiaomi_sheng` | `8095782bddbb9e9a74a4b5aaf9b9aef82c743ebb` | `compat/ipc/binder.c`、`compat/ipc/binder_internal.h`、`compat/ipc/access_tokenid.{c,h}`、`compat/ipc/hmos_config.h` |

核对方法：GitHub 递归树 API 只取路径元数据，然后按上面的入口用 `raw.githubusercontent.com` 取单个文件；未 `git clone`，未 `repo sync`，未读取商业 OTA，未执行上游 ELF。`systemabilitymgr_samgr`、`security_access_token`、`drivers_hdf_core` 只用于交叉检查服务名、cfg 和设备节点，不据此推断商业启动顺序。

## 表 1 · 公开机制对照 ELF 的关键字段与 SHA-256

样本：`openharmony_abi_fixture`，由本仓库源码
[`openharmony_abi_fixture.c`](../tests/openharmony_Check/openharmony_abi_fixture.c)
编写；构建脚本
[`build_fixture.py`](../tests/openharmony_Check/build_fixture.py)。
编译命令（`$HOA_NDK_BIN` 指向本机 NDK 的 `darwin-x86_64/bin`）：

```sh
python3 tests/openharmony_Check/build_fixture.py
"$HOA_NDK_BIN/llvm-readelf" -h -l -d -r -s artifacts/ohos-public/openharmony_abi_fixture
```

| 项目 | 实测值 | 说明 |
|---|---|---|
| 文件大小 | `7,344 B` | `BUILD_ONLY`，未执行 |
| SHA-256 | `c2a468c57e78f8ea5bf8a2ce3a911c3c218fed2163bea1500e9e5ef3a0d8f6f5` | 由构建脚本和测试复算 |
| 源码 SHA-256 | `4d30f74e473cedc9275100293d7e07867f94f0bd03bc855ee1a7ebc3b946d580` | `openharmony_abi_fixture.c` |
| ELF header | `Class: ELF64`；`Data: 2's complement, little endian`；`Type: DYN`；`Machine: AArch64`；`Entry point: 0x4870`；`Number of program headers: 12` | `llvm-readelf -h` |
| `PT_INTERP` | `offset 0x2e0`，`FileSiz 0x15`，字符串 `/system/bin/linker64` | `llvm-readelf -l` |
| `PT_TLS` | `offset 0xb40`，`FileSiz 0x8`，`MemSiz 0x8`，`Align 0x40`；`.tdata` 8 B；符号 `g_thread_token` 为 `TLS`，大小 8 | 真实 TLS 段，供 `T13` 测试 |
| `DT_NEEDED` | `libm.so`、`libdl.so`、`libc.so` | 三个动态依赖，供多 `DT_NEEDED` 测试 |
| `DT_FLAGS` / `DT_FLAGS_1` | `BIND_NOW` / `NOW PIE` | 全 RELRO、立即绑定 |
| 动态重定位 | `DT_ANDROID_RELR`、`.relr.dyn` 4 项；`.rela.dyn` 0 项；`.rela.plt` 9 项 `R_AARCH64_JUMP_SLOT` | 含 `pthread_create`、`sin`、`printf` 等 |
| 符号表 | `.dynsym` 10 项；`.symtab` 45 项 | `llvm-readelf -s` |
| `GNU_STACK` | `RW`，非可执行 | 未发现 `RWE` `PT_LOAD` |
| `PT_LOAD` | 4 个：`R`、`R E`、`RW`、`RW` | 没有同时 `W`+`X` 的段 |

**musl `PT_INTERP` 常见路径对照**：上游 musl 的默认值是
`/lib/ld-musl-aarch64.so.1`。推导来自同一固定 commit 的
`Makefile:18`（`syslibdir = /lib`）、`Makefile:76`
（`LDSO_PATHNAME = $(syslibdir)/ld-musl-$(ARCH)$(SUBARCH).so.1`）和
`arch/aarch64/reloc.h:7`（`LDSO_ARCH "aarch64"`）。这只是 musl 源码默认值；
本任务没有构建 OHOS musl，也没有证据表明商业 HarmonyOS 6 使用该路径。
本样本使用 bionic 的 `/system/bin/linker64`，两者不能互证。

## 表 2 · `startup_init` / `appspawn` 的全局副作用

本表只记录源码中的显式操作及其行号。**源码里写了 `write`/`mount` 不等于运行时成功**；权限、SELinux、内核配置、只读分区、Android 已有的 cgroup 布局都可能使操作失败。本任务没有执行这些路径。

### 表 2A · 挂载、设备节点、cgroup、看门狗与重启

| # | 类别 | 精确操作 | 源文件:行 | 条件/边界 |
|---:|---|---|---|---|
| 1 | PID 1 门禁 | `getpid() != 1` 时记录错误并 `return 0` | `startup_init@970d25f5bd:services/init/main.c:45-48` | 非 PID 1 直接退出；容器化时必须由 PID 1 运行，不能靠 `LD_PRELOAD` 伪造 |
| 2 | 设备节点 | `mknod("/dev/kmsg", S_IFCHR \| S_IWUSR \| S_IRUSR, makedev(MEM_MAJOR, DEV_KMSG_MINOR))`，成功后打开日志设备 | `startup_init@970d25f5bd:services/init/standard/init_firststage.c:234-241` | 需要 `/dev` 可写及 `mknod` 权限 |
| 3 | 必需分区挂载 | `mount_fstab_sp /vendor/etc/fstab.${ohos.boot.hardware}`；`MountRequiredPartitions()` → `DoMountRequired()` | `startup_init@970d25f5bd:services/etc/init.cfg:16`；`.../init_firststage.c:123-167` | 挂载失败非测试构建时 `abort()`（`init_firststage.c:139-144`） |
| 4 | configfs | `mount configfs none /config nodev noexec nosuid` | `startup_init@970d25f5bd:services/etc/init.cfg:26` | 全局挂载；需要 configfs 支持 |
| 5 | pstore | `mount pstore pstore /sys/fs/pstore nodev noexec nosuid` | `startup_init@970d25f5bd:services/etc/init.cfg:76` | 全局挂载；无 pstore 设备时行为未验证 |
| 6 | 根文件系统 | `mount rootfs rootfs / remount bind ro nodev` | `startup_init@970d25f5bd:services/etc/init.cfg:103` | 把 `/` 重挂为只读；对宿主/容器根的影响未实测 |
| 7 | pids cgroup | `mkdir /dev/pids`、`mkdir /dev/pids/native`、`mount cgroup none /dev/pids pids`，并 `chown`/`chmod 0755` `/dev/pids`、`tasks`、`cgroup.procs` | `startup_appspawn@ed1d9b8520:appspawn.cfg:14-22` | 需要内核 `CGROUP_PIDS`；本机 Android 内核该项关闭，不能假设可用 |
| 8 | 服务 cgroup 记账 | 路径 `/dev/pids/native/<service>/pid_<pid>/`；`MakeDirRecursive(path, 0755)`；把 PID 写入 `cgroup.procs`；服务死亡时跳过 `service->pid`，对其余 PID 发 `SIGKILL`，200 ms 后 `rmdir` | `startup_init@970d25f5bd:services/init/init_cgroup.c:27-33,55-71,120-150` | 源码路径是 `/dev/pids`，不是 Android 常见 `/dev/memcg`；两套层级不得混写 |
| 9 | memcg 记账 | `appspawn` 的 `writepid` 指向 `/dev/memcg/perf_sensitive/cgroup.procs`，并设 `"cgroup": true` | `startup_appspawn@ed1d9b8520:appspawn.cfg:37,39` | `/dev/memcg` 的挂载代码不在本表四个入口中；不能据 cfg 推断挂载成功 |
| 10 | AccessToken 节点 | `load_access_token_id`；`chown access_token access_token /dev/access_token_id`；`chmod 0666 /dev/access_token_id` | `startup_init@970d25f5bd:services/etc/init.cfg:25,29-30` | 设备节点本身由内核/ueventd 提供；0666 使任意进程可打开读取 |
| 11 | 其他设备/权限 | `/dev/fuse` `chmod 0660`；`/dev/fscklogs` 目录与日志文件；`/dev/block/by-name/misc` `chown update update` | `startup_init@970d25f5bd:services/etc/init.cfg:66,177-179,195` | 涉及块设备路径和 SELinux 标签，未执行 |
| 12 | 设备别名 | `symlink /proc/self/fd/0 /dev/stdin`、`.../1 /dev/stdout`、`.../2 /dev/stderr`、`/proc/self/fd /dev/fd` | `startup_init@970d25f5bd:services/etc/init.cfg:40-42,68` | 全局 `/dev` 命名空间副作用 |
| 13 | 看门狗服务 | 服务名 `watchdog_service`，命令 `/system/bin/watchdog_service 10 20`，UID `watchdog`，SELinux `u:r:watchdog_service:s0` | `startup_init@970d25f5bd:services/etc/watchdog.cfg:2-11` | 依赖 `/dev/watchdog` 和硬件 watchdog；lab/容器通常没有 |
| 14 | 看门狗 ioctl | `open("/dev/watchdog", O_RDWR \| O_CLOEXEC)`；`WDIOC_SETTIMEOUT`、`WDIOC_GETTIMEOUT`、循环 `WDIOC_KEEPALIVE` 后 `sleep(interval)` | `startup_init@970d25f5bd:watchdog/init_watchdog.c:85-86,118-137` | 若设备不存在则退出码 1；不会在本任务执行 |
| 15 | 重启插件 | `ModuleMgrScan("init/reboot")`；`PluginExecCmdByName("reboot", value)` 或按 `value` 调用插件 | `startup_init@970d25f5bd:services/init/standard/init_reboot.c:22-34` | reboot 由插件完成；本任务不触发任何重启 |
| 16 | misc 清除 | `clearMisc()` → `UpdateMiscMessage(NULL, "reboot", NULL, NULL)` | `startup_init@970d25f5bd:services/init/standard/init_reboot.c:37-40` | 可能写 misc 分区；本任务不执行 |
| 17 | SELinux/密钥 | `restorecon /data --skip-ELX`；`init_global_key /data`；对 `/data/service/el1/public` 等路径 `restorecon` | `startup_init@970d25f5bd:services/etc/init.cfg:17,111,180-182` | 涉及 SELinux 与密钥初始化；本任务禁止改 SELinux/AVB |
| 18 | ueventd | 从 `/etc/ueventd.config`、`/vendor/etc/ueventd.config` 等解析规则，触发 uevent 创建节点；早期启动显式触发 `/dev/block/vdb`、`/dev/block/vdc` | `startup_init@970d25f5bd:ueventd/ueventd_main.c:77-78,92-126,138-143` | 会创建或等待设备节点；未在真机执行 |
| 19 | 沙箱 | `mksandbox system`、`mksandbox chipset` | `startup_init@970d25f5bd:services/etc/init.cfg:36-37` | 具体挂载/命名空间行为不在本次四个入口内，未展开 |
| 20 | proc/cmdline 写入 | `copy /proc/cmdline /dev/urandom`、`copy /system/etc/prop.default /dev/urandom` | `startup_init@970d25f5bd:services/etc/init.cfg:38-39` | 把内容写入 `/dev/urandom`；实际目的不在本任务验证范围内 |
| 21 | 网络/主机名 | `ifup lo`；`hostname localhost`；`domainname localdomain`；`export TMPDIR /data/local/tmp` | `startup_init@970d25f5bd:services/etc/init.cfg:79-82` | 全局网络/环境副作用 |
| 22 | 资源限制 | `setrlimit RLIMIT_NICE 40 40`；`setrlimit RLIMIT_NOFILE 32768 32768` | `startup_init@970d25f5bd:services/etc/init.cfg:70-71` | 只影响 init 及其继承者；未实测 |
| 23 | sysfs 电源/调试 | `chown/chmod /sys/power/state`、`/sys/power/wakeup_count`；`chmod 0755 /sys/kernel/debug/tracing`；`chown/chmod /sys/block/zram0/idle` | `startup_init@970d25f5bd:services/etc/init.cfg:72-75,158,190-191` | 需要对应 sysfs 节点；本机可能无 zram idle 节点 |

### 表 2B · `/proc/sys` 写入（逐项）

以下 31 项来自 `startup_init@970d25f5bd:services/etc/init.cfg`。表中“行”均指该文件；值按源码原样抄录，未执行、未验证内核是否接受。

| # | 路径 | 值 | 行 |
|---:|---|---|---:|
| 1 | `/proc/sys/kernel/sysrq` | `0` | 10 |
| 2 | `/proc/sys/kernel/dmesg_restrict` | `1` | 11 |
| 3 | `/proc/sys/kernel/kptr_restrict` | `1` | 12 |
| 4 | `/proc/sys/kernel/panic_on_oops` | `1` | 43 |
| 5 | `/proc/sys/kernel/hung_task_timeout_secs` | `0` | 44 |
| 6 | `/proc/cpu/alignment` | `4` | 45 |
| 7 | `/proc/sys/kernel/sched_tunable_scaling` | `0` | 46 |
| 8 | `/proc/sys/kernel/sched_latency_ns` | `10000000` | 47 |
| 9 | `/proc/sys/kernel/sched_wakeup_granularity_ns` | `2000000` | 48 |
| 10 | `/proc/sys/kernel/sched_child_runs_first` | `0` | 49 |
| 11 | `/proc/sys/kernel/randomize_va_space` | `2` | 50 |
| 12 | `/proc/sys/vm/mmap_min_addr` | `32768` | 51 |
| 13 | `/proc/sys/net/ipv4/ping_group_range` | `0 2147483647` | 52 |
| 14 | `/proc/sys/net/unix/max_dgram_qlen` | `600` | 53 |
| 15 | `/proc/sys/kernel/sched_rt_runtime_us` | `950000` | 54 |
| 16 | `/proc/sys/kernel/sched_rt_period_us` | `1000000` | 55 |
| 17 | `/proc/sys/net/core/rmem_max` | `16777216` | 56 |
| 18 | `/proc/sys/net/core/wmem_max` | `262144` | 57 |
| 19 | `/proc/sys/net/ipv4/fwmark_reflect` | `1` | 58 |
| 20 | `/proc/sys/net/ipv6/fwmark_reflect` | `1` | 59 |
| 21 | `/proc/sys/net/ipv4/tcp_fwmark_accept` | `1` | 60 |
| 22 | `/proc/sys/net/ipv4/conf/all/accept_redirects` | `0` | 61 |
| 23 | `/proc/sys/net/ipv6/conf/all/accept_redirects` | `0` | 62 |
| 24 | `/proc/sys/abi/swp` | `1` | 67 |
| 25 | `/proc/sys/net/core/xfrm_acq_expires` | `3600` | 187 |
| 26 | `/proc/sys/vm/overcommit_memory` | `1` | 188 |
| 27 | `/proc/sys/vm/min_free_order_shift` | `4` | 189 |
| 28 | `/proc/sys/vm/dirty_expire_centisecs` | `200` | 192 |
| 29 | `/proc/sys/vm/dirty_background_ratio` | `5` | 193 |
| 30 | `/proc/sys/vm/extra_free_kbytes` | `${sys.sysctl.extra_free_kbytes}` | 202 |
| 31 | `/proc/sys/net/ipv4/tcp_default_init_rwnd` | `${sys.sysctl.tcp_def_init_rwnd}` | 208 |

判读边界：

- 第 6 项 `/proc/cpu/alignment` 是 ARM 历史接口，AArch64 上通常不存在；源码有写入意图不证明成功。
- 第 27 项 `vm.min_free_order_shift` 在较新内核上可能不存在；这是公开源码与 6.1 Android 内核可能的第一批 `ENOENT` 差异之一，但本任务没有运行验证。
- cgroup 方面，公开源码同时出现 `/dev/pids`（pids 控制器）和 `/dev/memcg`（memcg）两个路径，不能把任意一个当成完整层级；本机 Android 没有 `CGROUP_PIDS`，`/dev/memcg` 也不是标准 cgroup v2 布局。

## 表 3 · `communication_ipc` / `security_access_token` 与标准 Android `binderfs` 的精确差异

对照基准：NDK 29 的 `sysroot/usr/include/linux/android/binder.h` 与 `binderfs.h`（标准 Android UAPI），以及本任务固定 commit 的 OpenHarmony 头文件和公开内核适配。ioctl 数值按 AArch64 Linux `_IOC` 编码计算，仅用于区分命令，不代表商业内核实现了它们。

| # | 面 | OpenHarmony 公开实现 | 标准 Android `binderfs` / UAPI | 精确差异与风险 |
|---:|---|---|---|---|
| 1 | 设备发现 | 用户态固定 `open("/dev/binder", O_RDWR \| O_CLOEXEC)`；`DRIVER_NAME` 为 `/dev/binder` | 通常挂载 `binder` 文件系统到 `/dev/binderfs`，打开 `/dev/binderfs/binder`；由 `binder-control` + `BINDER_CTL_ADD` 创建上下文设备 | OpenHarmony 用户态不调用 `BINDER_CTL_ADD`；把 `/dev/binder` 当成已存在节点。HarmonyMac 的 `binder-setup.c` 只是第三方适配，用 `BINDER_CTL_ADD` 后 `symlink` 到 `/dev/binder`，不能证明商业 init 也这样做 |
| 2 | 控制节点 | 本任务读到的 IPC 入口没有 `/dev/binderfs/binder-control` 路径 | `/dev/binderfs/binder-control` 是标准 binderfs 管理节点 | 只挂载 `binderfs` 而不创建 `/dev/binder` 时，公开 OHOS 用户态会打开失败；这是容器移植需要显式补齐的差异 |
| 3 | 版本协商 | `BINDER_VERSION` = `_IOWR('b',9,struct binder_version)`，数值 `0xc0046209`；要求返回 8，否则关闭 fd | 同一命令、同一协议 8 | 这一项相同；不能把版本相同当成整个 ABI 相同 |
| 4 | 特性协商 | `BINDER_FEATURE_SET` = `_IOWR('b',30,struct binder_feature_set)`，数值 `0xc008621e`；返回 `u64` 位图，用户态检查 bit0（AccessToken）和 bit2（sender-info） | 标准 Android 头文件没有 nr 30；不能假定标准 binder 接受该命令（返回码未实测） | 若内核没有该扩展，OHOS 代码把 `featureSet` 置 0 并继续，但 AccessToken/真实 PID 路径不可用；不能静默假装支持 |
| 5 | 事务后取 token | `BINDER_GET_ACCESS_TOKEN` = `_IOWR('b',31,struct access_token)`，数值 `0xc020621f`；返回 32 B：`sender_tokenid`、`first_tokenid`、`reserved[2]` | 标准 Android 无 nr 31；调用方身份由 `binder_transaction_data.sender_pid`/`sender_euid` 和 `SO_PEERCRED` 等提供 | 这是额外的 per-thread 身份通道；仅当特性 bit0 置位才应调用 |
| 6 | 事务后取真实 PID | `BINDER_GET_SENDER_INFO` = `_IOWR('b',32,struct binder_sender_info)`，数值 `0xc0286220`；返回 40 B：两个 token + `sender_pid_nr` | 标准 Android 无 nr 32；真实 PID 语义由内核对 `sender_pid` 的填充和 `SO_PEERCRED` 决定 | 公开用户态在 bit2 可用时用该 ioctl 覆盖 `callerRealPid_`；不支持时退回 `sender_pid` |
| 7 | 线程回收 | `BINDER_THREAD_RECLAIM` = `_IOW('b',33,__s32)`，数值 `0x40046221`；`BinderInvoker::TriggerSystemIPCThreadReclaim()` 调用 | 标准 Android 无 nr 33 | 本任务读到的两个公开内核补丁都没有实现 nr 33；用户态头文件存在不等于内核支持 |
| 8 | 节点引用计数 | C 适配头文件定义 `BINDER_GET_NODE_REFCOUNT` = `_IOWR('b',17,struct binder_ptr_count)`，数值 `0xc0106211` | 标准 Android nr 17 是 `BINDER_GET_EXTENDED_ERROR`，结构 `binder_extended_error`，数值 `0xc00c6211` | 同一 `nr=17` 命名空间冲突；完整 `_IOC` 数值因 size 不同而不同，但同一 Binder fd 上不能同时按两种结构解释 |
| 9 | 详细错误 | C++ 头文件定义 `HMB_GET_DETAILED_ERROR` = `_IOWR('b',161,struct hmb_detailed_err)`，数值 `0xc04462a1`；结构含 `err_code` 和 64 B `err_str` | 标准 Android 无 nr 161；标准错误通过 `BR_ERROR`/`BINDER_GET_EXTENDED_ERROR` | 两个公开内核补丁都未实现 nr 161；不能把用户态宏当成内核已支持 |
| 10 | 对象类型 | C 适配头文件额外定义 `BINDER_TYPE_REMOTE_BINDER`、`BINDER_TYPE_REMOTE_HANDLE`（`0x72622a85`、`0x72682a85`） | 标准 Android 头文件只有 `BINDER`、`WEAK_BINDER`、`HANDLE`、`WEAK_HANDLE`、`FD`、`FDA`、`PTR` | 这是公开 OHOS IPC 的扩展类型；本次只读到枚举，未验证内核分支 |
| 11 | AccessToken 设备 | 独立 misc 字符设备 `/dev/access_token_id`；`init.cfg` `chown access_token:access_token`、`chmod 0666` | 标准 Android 没有该设备；身份/权限由 Binder 事务、`SO_PEERCRED`、SELinux `secctx` 等共同表达 | 设备节点、UID/GID、0666 权限都是额外攻击面；容器内必须显式创建设备并限制访问，不能假定 SELinux 自动兜底 |
| 12 | AccessToken ioctl | `ACCESS_TOKENID_GET_TOKENID` = `_IOR('A',1,unsigned long long)`，数值 `0x80084101`；`ACCESS_TOKENID_GET_FTOKENID` = `_IOR('A',3,unsigned long long)`，数值 `0x80084103`；内核还有 set/perm 系列 nr 2/4/5/6/7/8 | 标准 Android 没有 `'A'` 类 token ioctl | 读 token 与设置 token 是两套权限：读 fToken 需要 root 或设备 gid，写 token 需要 root/设备 uid 或 `nwebspawn`+render flag（公开补丁） |
| 13 | AccessToken 数据宽度 | 用户态 `AccessTokenID` 是 32 位；`FullTokenID`/`AccessTokenIDEx` 是 64 位；节点读出的 `unsigned long long` 是 64 位 | 标准 Android 无对应 token 类型 | 32/64 位混用是权限判断的潜在错误源；不能用 `unsigned int` 截断后继续比较 |
| 14 | 特性位实现差异 | HarmonyMac 补丁：`BINDER_FEATURE_SET` 返回 `(1<<0) \| (1<<2)`；实现 nr 30/31/32 | sheng 补丁：返回 `1`（仅 AccessToken），实现 nr 30/31，不实现 32 | 两个公开适配对“真实 PID”能力报告不一致；以任一补丁推断商业内核能力都不成立 |
| 15 | `security_access_token` 的位置 | 该仓提供用户态权限数据库/SA 接口（`SAID:3503`），`AccessTokenID` 是 32 位，`AccessTokenIDEx` 是 64 位；本任务读到的文件不定义 Binder ioctl 或 `/dev/access_token_id` 节点 | 标准 Android 用 `PackageManager`/`PermissionManager`、UID/GID、SELinux 等 | `security_access_token` 不是 Binder 驱动；它消费 `communication_ipc` 暴露的 token，不能把它的用户态权限表当作内核 ABI |
| 16 | 与 Android `binderfs` 的兼容结论 | 公开 OHOS 用户态复用标准 `BINDER_WRITE_READ`/`BINDER_VERSION` 和大部分标准对象类型，但增加 30/31/32/33/161 与独立 token 设备 | 标准 binderfs 只保证标准命令和标准设备模型 | 只补齐 `/dev/binder` 不能得到 AccessToken/真实 PID；只实现 30/31/32 也不能满足 33/161。任何兼容层都必须逐项报告“已实现/返回 EINVAL”，不能伪造成功 |

补充：`systemabilitymgr_samgr` 的 `samgr_standard.cfg` 和 `main.cpp` 只用于确认 SA 注册/就绪是普通用户态服务，不改变上述 Binder UAPI 结论；`drivers_hdf_core` 的 `hdf_devmgr.cfg` 指向 vendor 进程和 memcg，`hdf_io_service.c` 把服务绑定委托给后端，也不提供 Android Binder 兼容层。

## 4. 对 P1/P2/P3 的直接含义

1. **不能从公开源码推导商业 ABI。** 本文件能证明的是“公开 OpenHarmony 6.0 用户态在源码层面期望哪些节点和 ioctl”，不能证明商业 HarmonyOS NEXT/6 的 `system`/`vendor` 使用相同命令、相同权限或相同 cgroup 布局。
2. **`/dev/binder` 不是充分条件。** 即使容器里创建了 `/dev/binder`，缺少 `/dev/access_token_id`、nr 30/31/32 或对应的 SELinux 权限，公开 IPC 的 token/真实 PID 路径仍会退化或失败。
3. **`/dev/pids` 与 `/dev/memcg` 不能混写。** 公开 `startup_init`/`appspawn` 同时引用两套路径；Android 真机没有 `CGROUP_PIDS`，而 `/dev/memcg` 的实际层级需由 `T16` 快照确认。任何 RAM Runtime 只能使用宿主实际存在的层级，不能用 lab 的 cgroup v1 结果替代真机。
4. **`fixture` 只服务 `T13` 分析器。** 这个 ELF 有 `PT_INTERP`、多 `DT_NEEDED`、TLS 和真实重定位，适合验证只读解析器；它不是商业 ELF，不是 `T06` 冒烟样本，也不是 `T11` lab 证据，更不能写成“已在真机运行”。

## 5. 复现与验收

```sh
cd <repo-root>
python3 tests/openharmony_Check/build_fixture.py
python3 -m unittest discover -s tests -p "test_ohos_public_abi.py" -v
```

验收判据：

- 测试返回 `0`；
- 报告包含本页三张表、7 个 OpenHarmony commit + 2 个公开适配 commit、非商业免责声明；
- 样本 ELF 为合法 `ELF64`/`AArch64`，含 `PT_INTERP`、`PT_TLS`、至少两个 `DT_NEEDED`，SHA-256 可由测试复算；
- `artifacts/ohos-public/` 只含本任务生成物，且被 Git 忽略；
- `/tmp/hoa-ohos-t12` 临时稀疏目录已清理。

## 6. 未做与未知

- 未执行样本；`BUILD_ONLY` 不是“已运行”。
- 未构建 OHOS musl/OpenHarmony GN 目标；没有 `UPSTREAM_GN_NOT_BUILT` 退出码，因为没有尝试。
- 未验证商业 HarmonyOS 6 的 `BINDER_FEATURE_SET` 返回值、`/dev/access_token_id` 权限或 SELinux 标签。
- 未验证任何 cgroup 写入在 Android `6.1.157-android14-11` 上成功；`CGROUP_PIDS` 仍关闭。
- 未验证 `mksandbox`、`mount_fstab_sp` 的具体挂载语义；它们不在本次四个入口的完整实现范围内。
- 未对 `systemabilitymgr_samgr`/`drivers_hdf_core` 做启动顺序或依赖图结论；这些留给 `T27` 的独立证据链。

## 7. 清理记录

临时目录 `/tmp/hoa-ohos-t12` 只包含本次 9 份树元数据和 46 个单文件，验收后在 Mac 上删除；没有删除任何用户数据、商业镜像或仓库外授权样本。仓库内新增/修改仅限本任务“允许写入”的路径：`abi-analysis/openharmony-public-fixture.md`、`tests/openharmony_Check/`、`tests/test_ohos_public_abi.py`、`artifacts/ohos-public/`（Git 忽略）和 `TASKS.md`。
