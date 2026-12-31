# ADR-001-V2 实测观察报告（`LAB_ONLY_NOT_DEVICE_EVIDENCE`）

> 范围声明：本报告全部运行证据均来自 **macOS 本地一次性隔离 ARM64 Lab VM**（Apple Virtualization.framework，单块只读 `virtio-blk` `ext4`、0 网络、0 宿主目录共享、0 USB/GPU/ADB/手机，商业 SELinux 保持未改动 `enforcing=1`），仅标注 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，不代表 Android 真机运行结果或真机门禁解除。

## 1. 目标与结论摘要

- **前置**：ADR-001-V1c Attempt 3 已实现商业 V1 100% 通过（22/22 项，含 `init`/`ueventd`/`watchdog_service`/`hilogd` 存活、纯内存 `loop0` `ext4` `/data` 0 `errno=13`、跨 UID `2000` 打开 `/dev/binder` & `/dev/access_token_id`、以及商业 `hilog` 端到端写入/落盘随机 nonce 读回）。
- **V2 目标**：在同一干净隔离 VM 与未改动 `enforcing=1` 下，拉起商业 `samgr`（`critical=[1,1,60]`）、真实 SystemAbility（`param_watcher` SA 3901、`storage_manager` SA 5003）与 `appspawn`，并验证真实跨进程 `/dev/binder` RPC 往返。
- **V2 结论**：**Attempt 3 通过（`passed=true`，20/20 项检查全绿，退出码 `0`）**；3 次实测额度已用完且全部原件不可变封存。

## 2. 统一只读根与构建校验

- 打包工具：[`tools/vm_lab/v2.py`](../../tools/vm_lab/v2.py)（复用 [`tools/vm_lab/pack.py`](../../tools/vm_lab/pack.py) 与 [`tools/vm_lab/v1b.py`](../../tools/vm_lab/v1b.py)），同时修复了 `pack.py` 对 `>= 60 B` ext4 slow symlink 的 `debugfs dump` 回读校验。
- 最终 V2 只读 `ext4`（仓外私有目录 `hoa-adr001-v2-build/root.ext4`，`0600`）：
  - 大小：`216,793,088 B`（~206.75 MiB），SHA-256 `69b1ab86bdfb0ec55729395a734a6935264532f5a1e84dcd606c2c7641b1f775`
  - 闭包：**1,301 项**（含全部 208 份 `/system/profile/*.json`、`/system/etc/{appspawn,sandbox}`、`/system/lib64/appspawn/common/*` 与 `/system/lib64/appspawn/appspawn/libappspawn_ace.z.so`）、**369 个唯一 ELF**（`197,267,630 B`）、静态依赖缺失 **`0`**、打包后视图缺失 **`0`**
  - 校验：`e2fsck -fn` 干净通过，**1,301/1,301** 项 `debugfs` 元数据/内容/xattr 全量回读一致
- 极简 initramfs（仓外 `hoa-adr001-v2-build/initramfs.cpio`）：`99,472 B`（`< 100 KiB`），内嵌 `53,136 B` 静态 ARM64 `/init`（[`v1b_init.c`](../../tools/vm_lab/v1b_init.c) + [`v2_probe.h`](../../tools/vm_lab/v2_probe.h)）与 11 块稀疏 48 MiB guest-RAM `data.ext4` 模板。

## 3. 三次受控尝试记录（不可变保留）

| Attempt | Session | 结果 | 关键事实与根因 |
|---:|---|---|---|
| 1 | `d6e09523…` | `FAIL`（未启动 VM） | 工具调用错误（误用 `runner.sign_runner` 而非 `runner.sign_runner_copy`），0 字节串口，原件完整保留。 |
| 2 | `…` (`attempt-2.json`) | `FAIL`（16/19） | 首次真实 V2 VM 启动即打通 `samgr` + `param_watcher` (SA 3901) + `storage_manager` (SA 5003) 真实跨进程 Binder RPC（`ping_val=0`）；暴露 3 项：(1) `appspawn` 因缺 `libappspawn_ace.z.so` 未调用 `RegChildLooper` 在 `0x11d68` 提前返回成 `Z`；(2) `selinux_policy_loaded` 字符串匹配未对齐 L53 真实行 `main, load_policy success.`；(3) `post-init` 的 5 s `wait /dev/block/by-name/oeminfo`（`15.91–20.91 s`）阻塞 PID 1 `paramservice`，导致 `bootevent.*` 在 20 s 截止前返回 `errNum:106`。 |
| **3** | `54b294f2051e10f7` | **`PASS`（20/20）** | 补入 `libappspawn_ace.z.so` 并修正匹配项与 `wchan`/`const.ohos.apiversion` 探针后，20/20 项全部通过；`disk_unchanged=true`（`69b1ab86…`）、`storage_devices=1`、`disk_readonly=true`、`stop_clean=true`、0 panic / 0 SIGSEGV / 0 异常 reboot、`audit_lost=0`、AVC 仅 17 行。 |

## 4. Attempt 3 真实运行时证据（`t = 18.4 s`，`1,536 MiB` VM）

### 4.1 实时 `/proc` 进程与内存快照
Guest `sysinfo(2)`：`total=1,505,128 KiB`、`free=1,195,488 KiB`（实测占用 ~302 MiB）、`procs=110`、`enforce=1`。

| PID | 进程 | UID:GID | 状态 | 线程数 | RSS (KiB) | 内核 `wchan` |
|---:|---|---:|:---:|---:|---:|---|
| 1 | `init` (`/bin/init --second-stage`) | `0:0` | `S` | 1 | 18,580 | `unix_stream_read_generic` |
| 65 | `ueventd` | `1004:1004` | `S` | 1 | 10,328 | `do_sys_poll` |
| 67 | `hilogd` | `1036:1007` | `S` | 12 | 27,352 | `do_sys_poll` |
| 90 | `watchdog_service` | `1100:1100` | `S` | 1 | 9,768 | `hrtimer_nanosleep` |
| 91 | `storage_manager` (SA 5003) | `1090:1090` | `S` | 5 | 29,164 | `binder_thread_read` |
| 92 | `samgr` | `5555:5555` | `S` | 15 | 30,684 | `futex_wait_queue` |
| 93 | `param_watcher` (SA 3901) | `1101:1101` | `S` | 9 | 21,136 | `futex_wait_queue` |
| 94 | `appspawn` | `0:0` | `S` | 1 | 96,972 | `unix_stream_read_generic` |
| 103 | `cadaemon` | `6668:6668` | `S` | 4 | 20,280 | `binder_thread_read` |

### 4.2 真实 `/dev/binder` 跨进程 RPC 实测（未改策略 `enforcing=1`）
- `/dev/binder`：`open_ok=1`、`BINDER_VERSION=8`、`mmap_ok=1`；`hilogd` 找不到目标节点的 Binder 报错从 V1c 的 50 条降至 20 条（`samgr` 启动后立即接通）。
- **Handle 0 (`samgr`)**：加载全部 208 份 SA profile 耗时 20 ms；直接 `PING_TRANSACTION (0x5f504e47)` 返回 `rc=0, val=0`；`INTERFACE_TRANSACTION (0x5f4e5446)` 返回 **`OHOS.ISystemAbilityManager`**。
- **SA 3901 (`param_watcher`)**：`SAMGR: insert SA:3901_2`；`CheckSystemAbilityTransaction(3901)` 返回真实 `BINDER_TYPE_HANDLE (0x73682a85)`；直接向该 handle 发 `PING_TRANSACTION` 返回 `rc=0, val=0`、`INTERFACE_TRANSACTION` 返回 **`OHOS.init_param.IWatcherManager`**。
- **SA 5003 (`storage_manager`)**：`SAMGR: insert SA:5003_3`；`CheckSystemAbilityTransaction(5003)` 返回真实 `BINDER_TYPE_HANDLE (0x73682a85)`；直接向该 handle 发 `PING_TRANSACTION` 返回 `rc=0, val=0`、`INTERFACE_TRANSACTION` 返回 **`OHOS.StorageManager.IStorageManager`**。
- 商业 `/system/bin/param get`：`const.ohos.apiversion=20`、`const.ohos.fullname=OpenHarmony-6.0.0.107`（均 `rc=0`）。
- `appspawn`：`CreateSocket AppSpawn success` + `restoreContentRecurse` 成功；`appspawn` 自身完成 `CreateAppSpawnServer`（socket `/dev/unix/socket/AppSpawn` 权限 `0666 0:6005`，`/dev/pids` 目录 `0755 0:6005`）并预载 `libappspawn_ace.z.so`（RSS 96,972 KiB，`state=S` 持续存活）。

## 5. 尚未证明的边界（严格口径）

1. **20 s 截止窗与 `bootevent.*`**：由于冻结的 `runner.m` 截止时限为 20 s，而 `post-init` 的 `wait /dev/block/by-name/oeminfo`（5 s）在 `15.91–20.91 s` 阻塞了 PID 1 的 `paramservice` 处理队列，因此在 `t = 18.4 s` 查询 `bootevent.{samgr.ready,param_watcher.started,appspawn.started}` 返回 `errNum:106`，且 `appspawn` 主线程在 `SetParameter("bootevent.appspawn.started", "true")` 处等待 PID 1 应答（`wchan=unix_stream_read_generic`），`accesstoken_service` (SA 3503，位于更晚的 `early-boot`) 尚未触发。
2. **`appspawn` 子进程派生回收与 `foundation`**：本轮已证明 `appspawn` 预载与常驻存活、socket 就绪；尚未执行真实客户端派生子进程并回收，也尚未拉起 `foundation`（计划在下一阶段扩展 runner 观测窗至 `60 s+` 后推进，并同步覆盖 V3 3× 干净复现与 60 s 连续稳定验证）。
3. **非真机证据**：本报告不证明 Android 真机共存、不替代 `T03`/`T16`/`T22`/`T23`。
