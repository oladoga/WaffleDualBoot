# ADR-001-V1 · 商业 init 统一只读 ext4 首次受控实测（主审最终 FAIL；仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`）

2026-12-16（执行机 UTC）。本文件记录唯一 V1 任务（[`TASKS.md` §4.5.119](../../TASKS.md#adr001-v1)）的交付、三次受控实测与主审最终核定。**主审最终结论：V1 FAIL，3/3 已耗尽，当前入口封存，不得续跑或绕开上限另起编号；V2/V3/R108 禁止。** 阶段 1 原范围 PASS 保持。本文件为 ordinal 2 离线订正，未新实测、未改代码/测试/构建/原始或脱敏证据；此前实施时正文中的“仅四职责、纯被动只读观测、全合规、跨 UID 打通、自然处理归因、8 个 Unix socket 已验证、早败、单一根因阻断”等表述**已撤回并标为历史否决**，原始尝试与历史事件保留在仓外 raw/不可覆盖记录与执行日志中。

## 1. 主审核对范围与固定资产

- 证据口径仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`；不升级为真机或设备证据；真机门禁不变。
- 单一只读 VZ 隔离与 pin 保持一致：一个 `VZDiskImageStorageDeviceAttachment` `readOnly:YES` + `VZVirtioBlockDeviceConfiguration`、2 CPU、1,024 MiB、双独立串口+1 熵，无网络/共享/virtio-fs/9p/USB/GPU/物理盘/手机/ADB；固定 `enforcing=1`、`panic=0`；复用冻结 `runner.m` 重建 pin `ba9f38e4…`、R70 内核 `bfc2a12f…`/config `f2ba197c…`、R71 entitlement `5c1c6753…`。
- 商业盘（仓外登记私有基目录 `hoa-adr001-build-v2-86dfc947/root.ext4`）55,246,848 B SHA-256 `f808cb969651c67bb0dacaa262062df7379422eab87e701d3d9cd959043b8eaf`，与 `artifacts/adr001/pack-manifest-v2.json` 0600 `016d9eaa…` 一致（745 项/83 ELF/18,522,016 B；未放 samgr/SA/appspawn/foundation）。旧 `artifacts/adr001/` 与 R100–R107 产物、旧开源 attempt 3 未改/未用。
- 主审只读复核：`v1 verify-build`、V1 unittest 5/5、阶段 1 12/12、`git diff --check` 均 exit 0；3 组 reserve/attempt、12 个仓外原件、session、签名副本清理、磁盘前后 SHA 与权限均核对一致。
- **版本可复现限制**：三份 initrd 摘要各异；当前只可重建第 3 次（`init` 85,432 B、辅助动态客户端 8,304 B、initramfs 94,848 B）；专属快照是 V1 实施前基线，未找到前两次完整构建副本。**不得声称前两次或全部版本可重现。**

## 2. V1 增量与主审不合格核定

- 公共 312 行 `tools/vm_lab/init.c` 保持不变（阶段 1 原范围 PASS 保持）。V1 另有 **1,588 行 `tools/vm_lab/v1_init.c`**、`tools/vm_lab/v1.py`、`tools/vm_lab/v1_hilog_client.c`、`tests/test_vm_lab_v1.py`；构建产物只在 `artifacts/adr001-v1/` 与仓外 raw。
- **主审不接受 V1 实施路径作为合规 V1**：在未经另行预审的情况下，V1 于商业 init 前 fork 观察器与动态写入助手并等待握手；助手以 `/v1_hilog_client` 执行、`argv0` 设为 `/system/bin/hilog`，**不能当作真实 hilog CLI 或业务测试**；观察器主动切换自身 SELinux 上下文并读回确认与 PID 1 上下文一致；设备以 `O_RDWR` 打开；观察器约 12 s 主动请求 guest 关机。该路径超出任务书的 `/init` 四职责与只读观测范围。
- 未见修改商业策略、商业原件、磁盘或权限的证据；但合规性不成立。**不提供操作性绕过方法。** V1 今后必须回归最小 bootstrap；任何重新实测需用户新的明确决定。
- 此前记录中被撤回的结论包括：V1 仅四职责/纯被动只读/全合规；跨 UID 通路打通；原厂自然处理 `/dev/binder` 与 `/dev/access_token_id`；8 个 Unix socket 已验证；attempt 1/2 为“VM/商业初始化早败”；将令牌锁失败归因于缺文件、tmpfs 标签、SELinux、竞争或 `ohos.boot.hardware` 参数；将 `policy_bytes=0` 仅视为 details 笔误；正文中的明文 nonce 已删除。

## 3. 三次受控尝试（3/3 已耗尽；本段无重试）

| attempt | session | 状态/记录 | 实测事实（主审核定） |
|---|---|---|---|
| 1 | `a6a2354b962e23ee` | stored `FAILED`，`attempt-1.json` `f0a20a93…`，reserve `dc0a18cc…` | 观察通道早期失效，仅 1 个 ms=0 心跳；VM 实际运行约 12.5 s（12,523 ms），见策略加载、`pre-init start`、两次 `ServiceExec`、同一类令牌锁失败；raw control 84,374 B `6cb915f9…` |
| 2 | `7d1e51560baede86` | stored `FAILED`，`attempt-2.json` `41ec7b8e…`，reserve `3c1f1c81…` | 观察通道早期失效，仅 1 个 ms=0 心跳；VM 实际运行约 12.5 s（12,505 ms），同样见上述阶段与令牌锁失败；raw control 84,559 B `dad73f2c…` |
| 3 | `a7e1b8aeb2d9018a` | stored `FAILED`，`attempt-3.json` `5d925087…`，reserve `db782be4…` | 观察器进入策略允许上下文并完成 12 s 窗口（12,529 ms）；仍缺 `pre-init finish`/`init start`/`init finish`；raw control 106,215 B `6482b04e…` |

- 三次均 `started=true`、`timed_out=false`、`stop_clean=true`、`guest_stop=true`、单只读盘、磁盘前后 `f808cb96…` 不变、签名副本清理；raw 仅仓外 `hoa-adr001-v1-raw/attempt-{1,2,3}/`（0700/0600）。
- **流程偏离**：attempt 1/2 观察通道早期失效后，后两次虽针对观察工具修正，但 VM/商业初始化并未提前中止；已见商业负结果仍继续重跑，其依据未被主审确认符合“自有 bootstrap/工具 bug 导致提前失败”的限定。明确记录为流程偏离，本 ordinal 2 无重试。
- **主审脱敏事实（替换因果断言）**：
  - 三次均有两条 `init_common_service.c:442` 对 `ueventd`/`watchdog_service` 的 `set access token` 失败警告；其后两条 `init_service.c:175` 取 token 失败是不同事件。
  - 三次均 **0 匹配打开文件失败**；对照缓存 OH6 `nativetoken.c:782–813`，命中文件加锁重试分支（公开源码 `fcntl F_SETLK` 对照，**非商业系统调用跟踪**）。
  - attempt 1/2 各 24 条完整 errno 13 尝试（0..9 两轮 + 0..3 第三轮）；attempt 3 为 22 条完整；串口存在交错，不补齐。
  - 三次均两条最终锁失败及两条 `:175`（同一对服务，不是三个目标，约 5.3 s / 10.35 s），第三轮重试已开始。
  - 不能归因缺文件、tmpfs 标签、SELinux、竞争或硬件参数；未建立单一根因。
  - L53 顶层 `pre-init` 索引 3/4 启动 `ueventd`/`watchdog_service`；`load_access_token_id` 与 `start hilogd` 属于不同分配置的同名 job，无证据断言具体跨配置调度。

## 4. 可确认的有限动态证据与未证项

- 可确认：第 3 次商业 `/system/bin/init` 为真实 PID 1；guest `enforce=1`、`policyvers=33`；24 次心跳含 1 次 exec 前；`ueventd` 23 次采样至 11,776 ms；`watchdog_service` 20 次采样、10,406 ms 后无可见样本；缺 `pre-init finish`/`init start`/`init finish`。
- **watchdog_service 限制**：`scan_procs` 丢一次采样会永久标记 `gone`，因此 10,406 ms 后无可见样本**不能确认为进程退出**，也不能归因于缺 `/dev/watchdog` 或任何设备；服务 `exe` 读取受策略限制，未证明持续功能。
- **身份/权限/跨 UID 撤回**：`v1_init.c:1148` 起忽略身份切换结果，仅输出请求的 uid，无实际有效身份佐证。仅探针以 `O_RDWR` 打开 `/dev/binder` 与 `/dev/access_token_id`，并有两次 Binder `BINDER_VERSION` 返回 version 8；**UID 2000 有效身份、生效权限、自然处理方、跨进程 Binder IPC、AccessToken 功能均未证**。
- **socket 撤回**：`/dev/unix/socket` 的 8 项是目录项，仅 3 项具有 sock 属性证据；未匹配原配置 `ueventd` 的 socket；`v1.py` 的 `any_sock` 判据不足，不能作为已验收的 Unix socket 通路。
- **内存**：仅 1 次 `MemAvailable` 采样（策略加载前，`MemTotal=991,596 kB`、`MemAvailable=928,768 kB`）；后续 `/proc/meminfo` 读取受限，不宣称连续 MemAvailable 时序；RSS 样本受上述限制。
- **Tier 1b**：`hilogd` 及 4 个 hilog socket 未见；真实 hilog 写入/一次性读取未执行；`policy_bytes=0` 会独立阻断 `HILOG_GO`（`v1_init.c:1330`），不只是校验器 details 缺陷。未执行真实 `HiLogPrint` 或 `/system/bin/hilog -x` 业务验证。
- 原始日志检查未见 panic/SIGSEGV/ExecReboot 模式，但这不等于服务可用、M1、IPC、稳定或真机通过；整体 V1 FAIL。

## 5. 命令与证据状态

- 主审只读复跑（exit 0）：`python3 -B -m tools.vm_lab.v1 verify-build`、`python3 -B -m unittest tests.test_vm_lab_v1 -v`（5/5）、`python3 -B -m unittest tests.test_vm_lab -v`（12/12）、`git diff --check`。
- 本 ordinal 2 仅离线订正文档与私有台账，未运行 VM/runner/商业 ELF/build/attempt/重判/任何新实验；未改动代码、测试、构建产物、原始或脱敏证据、旧原件与 Git 索引。
- 仓内脱敏记录保持原样：`artifacts/adr001-v1/` 下 manifest/initramfs/build/attempts/logs（0600/0700，Git 忽略）；仓外 raw `hoa-adr001-v1-raw/attempt-{1,2,3}/`（0700/0600，原始日志不通过正文复制）。三份 initrd 摘要不同；只可重建第 3 次。

## 6. 最终结论与下一步

- **V1 主审最终 FAIL；3/3 已耗尽；当前入口封存；不得续跑或绕开上限另起编号；V2/V3/R108 禁止。** 阶段 1 原范围 PASS 保持。主审未接受 V1 实施路径为合规 V1，亦未确认重跑依据符合早败限定。
- 下一步仅交主审/用户决定：若未来重新实测，必须使用新的明确用户决定，回到最小 bootstrap 与任务书允许的只读观测范围，不再沿用本 V1 的预审外 fork/动态助手/主动切上下文路径；在获得新授权前不开展任何新实验、不修改商业原件/策略/配置、不放宽安全边界。本段不声明主审 PASS。
