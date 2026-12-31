# ADR-001-V1b · 纯内存 `loop0` ext4 `/data` + 极简 bootstrap 实测报告（`LAB_ONLY_NOT_DEVICE_EVIDENCE`）

日期：2026-12-16（用户明确授权开启 ADR-001-V1b，上限 3 次实测；仅 macOS 隔离 ARM64 VZ Lab VM，不代表 Android 真机进度）。

## 1. 解决的核心根因

- **原 V1 致命阻塞根因（已从 L53 CIL + 原始日志闭环证实）**：`/data` 挂为 `tmpfs`（`fsuse trans tmpfs`），L53 原厂 SELinux CIL 中 `data_file` / `data_service_el0_file` / `accesstoken_data_file` 仅允许与 `labeledfs`（`ext4`/`f2fs`/`hmfs`）做 `filesystem:associate`（`tmpfs` 为 0 条），导致 `restorecon /data --skip-ELX` 失败（`errno=13`），`/data` 全部停留在 `tmpfs` 标签；`init` 对 `tmpfs:file` 无 `lock` 权限（对 `accesstoken_data_file:file` 有 `lock`），导致 `load_access_token_id` 对 247 个服务调用 `fcntl(F_SETLK)` 必返 `errno=13`，串行重试 ~20 分钟饿死后续 `hilogd` 与 `init` 阶段。
- **V1b 解法（零改商业 SELinux 策略、`enforcing=1`、零宿主写盘、`storage_devices=1`）**：
  - 利用 R70 内核内建 `CONFIG_BLK_DEV_LOOP=y` + `CONFIG_EXT4_FS=y` + `CONFIG_EXT4_FS_SECURITY=y`，离线生成 48 MiB 空 `ext4`（根 `1000:1000`、`0771`、从 L53 `file_contexts` 动态读取 `/data` 目标 SELinux 标签，`e2fsck -fn` clean），稀疏打包仅 **11 个非零块（45,120 B）**。
  - `tools/vm_lab/v1b_init.c` 在 guest 内部 64 MiB 有界 RAM `tmpfs` 还原稀疏模板 → `LOOP_SET_FD` + `LO_FLAGS_AUTOCLEAR` 绑定 `/dev/loop0` → `ext4` 挂载 `/newroot/data` → 解除临时 backing 后 `switch_root` 并 `execve("/system/bin/init")` 成为真实 PID 1。
  - 新商业统一只读 ext4（仓外 `hoa-adr001-v1b-build/root.ext4`，55,640,064 B，SHA-256 `bfbbee13…`，768 项 / 84 ELF / `e2fsck -fn` clean / 768 项全回读通过，0 未解析依赖，不含 `samgr`/`appspawn`/`foundation`）补齐运行期 `dlopen` 的 `/system/lib64/libparaperm_checker.z.so`、`/system/etc/{access_token,hilog}`、`/system/variant/phone/base/etc/access_token` 及顶层空挂载点目录。

## 2. 三次受控实测（3/3 已达上限，入口停止）

| Attempt | Session | 配置 | 核心结果 |
|---|---|---|---|
| 1 | `8c6e371df0940888` | 纯极简 `/init`（无探针，initrd 60,508 B） | **商业全链路首次贯通**：`restorecon /data` 0.165 ms 无错；`load_access_token_id` 218 ms 完成（0 次 `errno=13`）；`pre-init start (0.295 s) → pre-init finish (0.572 s) → init start (0.572 s) → init finish (15.784 s) → boot-service:000/001 finish → post-init start (15.788 s)`；`ueventd`/`watchdog_service`/`hilogd`（4 socket 全建并 `restorecon`）全部执行；`hilogd`（PID 66, UID 1036）发出 50 次真实 `/dev/binder` 事务；0 panic/SIGSEGV/异常 reboot。仅因首版解析正则未匹配 `finish diff <us>` 记 `passed=false`。 |
| 2 | `ec912d7632008e6b` | 极简 `/init` + 静默后置探针（initrd 93,244 B） | 商业开机 14/14 全部复现通过；但探针在切入 `init` 域前写 `/dev/console` 及读 `/proc/1/attr/current` 被 SELinux 拦截，未产出探针行（复查 raw 后已补严 `expect_probe=True` 校验）。 |
| 3 | `ec941ae287d89937` | 修正探针预载上下文与切域顺序（initrd 95,680 B） | **商业开机 14/14 第三次稳定复现 + 后置探针在 `t=16.2 s` 零 AVC 拒绝完成执行**（详下）。 |

三次均满足：`started=true`、`stop_clean=true`、`storage_devices=1`、`disk_readonly=true`、`disk_unchanged=true`（`bfbbee13…`）、签名副本已清理、0 `hoa.seed` 泄露、0 内核 panic / SIGSEGV / `ExecReboot`；原始串口均存仓外 `hoa-adr001-v1b-raw/attempt-{1,2,3}/`（0700/0600）。

## 3. Attempt 3 实测已证事实（`t = 16.2 s`，商业 `enforcing=1`）

- **SELinux 与资源**：`enforce=1`；探针按策略允许路径切换并校验 `pid1_match=1`；`sysinfo(2)` 实测 `total_kb=991,596 KiB`、`free_kb=862,752 KiB`（商业系统实际占用 ~126 MiB RAM）、`procs=78`。
- **内存 `ext4` `/data` 与原生 AccessToken**：`statfs("/data")` 为 `ext4 (0xEF53)`、`46,044 KiB` 总量 / `45,184 KiB` 空闲；`/data/service/el0/access_token/nativetoken.json` 实测 `exists=1, type=reg, mode=0640, uid=0, gid=3020, size=145,314 B`。
- **跨 UID `/dev/binder` 与 `/dev/access_token_id` 正式打通（自然解除 R84 阻塞）**：子进程调用 `setgroups(0,NULL)=0`、`setgid(2000)=0`、`setuid(2000)=0` 并实测 `uid=2000, euid=2000, gid=2000, egid=2000` 后：
  - `open("/dev/binder", O_RDWR)` 成功（`errno=0`），`BINDER_VERSION` ioctl 返回 `rc=0, ver=8`；
  - `open("/dev/access_token_id", O_RDWR)` 成功（`errno=0`）。
- **`hilogd` 4 个 Unix socket 与真实 `/system/bin/hilog -x` 执行**：
  - `hilogInput`（`sock 0222 1036:1007`）、`hilogOutput`（`sock 0666 1036:1007`）、`hilogControl`（`sock 0660 1036:1007`）全部 `statx` 精确匹配原厂配置，`hilogControlPub` 由 `init` 创建并 `restorecon` 成功；
  - 真实商业 `/system/bin/hilog -x`（经 L53 CIL 自动域转换至 `u:r:hilog:s0`）在 `logd (1036:1007)`、`shell_log (2000:1007)`、`shell (2000:2000)` 三种非 root 身份下**均返回 `rc=0`、正常读回 `94 B / 3 lines / eof=1`**。
- **`watchdog_service` 行为确认**：启动后约 10–15 s 因无 `/dev/watchdog` 设备以 `exit code 1` 退出，由商业 `init` 正常 `ServiceReap` 并自动拉起第 2 个实例（PID 87, UID 1100，此时无 AccessToken 警告）。

## 4. 诚实披露尚未闭合的 2 处探针自身小缺陷（未达 V1 100% 端到端闭环）

1. **端到端随机 nonce 写入读回尚未闭合**：`v1b_hilog_writer` 依赖切域前创建的 `kernel:fifo_file` 管道接收 `go` 信号，切入 `init` 域后跨管道写入失败（`ADR001V1B_PROBE_WRITER_DONE got=0`），导致随机 nonce 未写入 `hilogd`，`/system/bin/hilog -x` 虽然 `rc=0` 正常执行并输出 94 B，但 `core_nonce=0, app_nonce=0`。修复仅需改用 `/tmp` 文件或 `socketpair` 传递 nonce（零商业改动）。
2. **`procs` 与 `sockdir` 目录扫描为空**：`v1b_probe.h` 中 `O_DIRECTORY` 误用了 x86_64 常量 `0200000`（ARM64 Linux 上应为 `040000`，`0200000` 为 `O_DIRECT` 导致 `openat("/proc")` 报 `EINVAL`）。修复仅需改用 `#include <linux/fcntl.h>` 的 `O_DIRECTORY`。

## 5. 验收测试与当前状态

- 离线单测：`python3 -B -m unittest tests.test_vm_lab tests.test_vm_lab_v1b -v` 全部通过；`git diff --check` 退出 0。
- **当前已用完 ADR-001-V1b 的 3 次实测额度，已主动停止进一步 VM 运行。** 商业核心开机与跨 UID Binder/AccessToken/RAM `/data` 均已实证打通，下一步交用户决定：先用 1 次补充实验闭环 `hilog` nonce 写读 + `/proc` 进程快照（V1 100% 签收），或直接进入 V2（拉起 `samgr` + 真实 SA 响应 + `appspawn`）。
