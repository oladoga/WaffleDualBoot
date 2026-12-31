# `P1` 二次只读准入门禁判定（`T16`）

**UTC**：2026-12-13T01:53:08Z（本地 CST 2026-12-13 09:53）
**运行 ID**：`t16-20261213T015308Z`
**唯一决定：`GATE_DECISION: BLOCKED_MONITORING`**
**准入状态：不可用（`usable=false`，未生成 `READY_FOR_P1`）**

本报告只记录 `T16` 的一次只读探测与证据审查。报告存在不等于准入；本次没有创建 cgroup、没有挂载、没有执行 guest、没有修改 SELinux，也没有向手机写入任何字节。

## 1. 输入与快照

| 项目 | 值 |
|---|---|
| 探测命令 | `python3 tools/probe_host.py --out artifacts/t16-gate/` |
| 退出码 | `0`（耗时 2 s，上限 60 s） |
| 快照 | [`p0-20261213T015308Z.txt`](../artifacts/t16-gate/p0-20261213T015308Z.txt) |
| 快照 SHA-256 | `097aa9d6fbf7b141e6121481eb20d672012a1027e0a7bba65d54cb87d1fe21fc` |
| 预检 | `tools/preflight.py`：`STATIC_PASS`，`reasons=[]` |
| 预检警告 | `NO_PIDS_CONTROLLER`、`RECHECK_SWAP_PATH` |
| 结构化记录 | [`gate.json`](../artifacts/t16-gate/t16-20261213T015308Z/gate.json) |

## 2. 设备与内核身份

| 项目 | 实测值 |
|---|---|
| 设备 | `OnePlus CPH2581` / `OP595DL1`，单一在线设备，序列号已脱敏 |
| Build / 显示版本 | `BP2A.250605.015` / `CPH2581_16.0.10.601(EX01)` |
| Android / SDK / 补丁 | 16 / 36 / `2026-10-01` |
| 启动与验证状态 | `sys.boot_completed=1`、`verifiedbootstate=green`、`flash.locked=1` |
| 内核 | `6.1.157-android14-11-o-g7a7ae28e849b-dirty` |
| 内核 Build ID | `d3d61f252e1a58931404f4b397271879fc9af025` |
| 内核配置摘要 | `e59c1fd7061fe01ec3b509639681b73e5270d2a0dbbc37e7df9eae81d7f68d4b` |
| 页大小 / SELinux / Root | 4096 B / `Enforcing` / `u:r:ksu:s0` |
| `system_server` | `3596`（与 P0 复查快照一致） |

内核 Build ID、`CPH2581`、`OP595DL1` 与 [`HOST-CAPABILITIES.md`](../HOST-CAPABILITIES.md) 的 P0 复查一致，不是只凭本次单点采样。

## 3. 逐项门禁结果

| 门禁项 | 结果 | 依据 / 缺口 |
|---|---|---|
| 唯一设备、Build ID 与配置可复核 | **满足** | `adb devices -l` 仅 1 台 `device`；Build ID、内核版本、配置摘要与 P0 复查一致 |
| `T02` `STATIC_PASS` | **满足** | `preflight.py` 退出 `0`，`reasons=[]`；警告见下 |
| 宿主健康 | **满足** | `MemAvailable=9,457,668 kB`（约 9.0 GiB，高于 2 GiB 预留）、`boot_completed=1`、`system_server=3596`、Root 可用 |
| R3 指标可读 | **不满足（未知）** | 快照只读到 `MemAvailable`、swap、v1 根限额；未读到温度状态、LMKD kill 计数、cgroup 实际用量。`tools/probe_host.py` 的固定白名单未覆盖这些路径，不能凭空补写 |
| 无实验数据持久交换风险 | **未知** | swap 仅 `zram0`，`CONFIG_ZRAM_WRITEBACK` 未启用、`backing_dev` 为空、`bd_stat`/`writeback_limit` 不存在；但预检仍给 `RECHECK_SWAP_PATH`，且任务书明确“`backing_dev` 空不能单独当作排除证据”，故不判满足 |
| `T11` 实际 `PASS` | **满足** | [`lab-rehearsal.md`](lab-rehearsal.md)：6 场景与 6 份 R5 证据通过；仅 `lab`，不是真机证据 |
| `T07` 首字节前保护方案 | **部分满足** | [`ram-bootstrap.md`](ram-bootstrap.md) 有完整设计与拒绝码；但无 PTY 通道、设备端 `timeout`、`ksu` 域挂载/`mknod` 权限未在本次只读探测中确认，仍为 `REQUIRES_T16_GATE_CHECK` |
| `T10` 私有传播、最小权限、单进程禁派生、独立回收证据 | **满足（静态 + lab）** | 启动器 12 阶段、seccomp 禁用 `clone/fork`、看门狗在 guest PID 空间外；`T11` seccomp/断链回收/128 MiB OOM 场景通过。设备端未执行 |
| 不需更改 SELinux | **满足（方案层）** | 设计不修改 SELinux；`ksu` 域下挂载/`mknod` 的实际权限仍未知 |
| v1 memory + memsw 独立子树路径 | **不满足（未知）** | 只读到 `/dev/memcg` 根 `memory.limit_in_bytes`/`memory.memsw.limit_in_bytes` 为近无限值，`memory.use_hierarchy=1`；没有读取任何独立实验子树的限额与读回。任务书禁止用根限额冒充 |
| 128 MiB 上限核算 | **算术满足、设备未证明** | `T10` 冒烟上限 128 MiB、`T15` 闭包 7.33 MiB，预算余量充足；设备侧独立子树硬限尚未建立 |
| `CGROUP_PIDS` 与单进程策略 | **未知** | `CONFIG_CGROUP_PIDS` 未启用；单进程 seccomp 只在 `T11` lab 验证，未在真机验证。按 `T08` 只能接受“经验证的单进程策略”，当前不能签准入 |

## 4. 决定与全部原因

`GATE_DECISION: BLOCKED_MONITORING`

1. **`BLOCKED_MONITORING`**：R3 所需的温度、LMKD kill 计数与 cgroup 实际用量未采集；`probe_host.py` 的固定白名单没有这些只读路径，无法在 `T16` 内补证。
2. **`BLOCKED_SWAP_UNKNOWN`**：zram 回写未启用、`backing_dev` 为空，但预检仍要求 `RECHECK_SWAP_PATH`，任务书不允许仅凭 `backing_dev` 空排除持久交换。
3. **`BLOCKED_RESOURCE_CONTROL`**：只读到 v1 根限额，未确认独立实验子树的 memory/memsw 限额与读回；根限额不能替代。
4. **`BLOCKED_RESOURCE_CONTROL`（补充）**：`CGROUP_PIDS` 关闭，单进程策略仅 lab 验证，真机未验证。
5. **`BLOCKED_NO_RAM_BOOTSTRAP`**：无 PTY 通道、设备端超时工具、`ksu` 域挂载/`mknod` 权限未在只读探测中确认；不据此宣称首字节前保护已在真机成立。

## 5. 未运行项

以下全部 `NOT_RUN`，原因是 `T16` 只允许只读探测，且门禁未通过：

- 创建任何 cgroup 子树或写 `memory.limit_in_bytes`/`memory.memsw.limit_in_bytes`：`NOT_RUN`（写操作）。
- `unshare`/`clone`/挂载 `tmpfs`/`mknod`：`NOT_RUN`（会改变手机状态）。
- 运行任何测试 ELF 或商业 ELF：`NOT_RUN`（`T16` 禁止）。
- 修改 SELinux/AVB/内核/分区：`NOT_RUN`（硬边界）。
- 温度、LMKD、cgroup 用量的补采：`NOT_RUN`（当前工具白名单无可靠路径；需先修订工具与测试，不能在 `T16` 即席拼接命令）。

## 6. 审计

- 设备查询：`adb devices -l` 1 次；`adb -t 4 shell` 4 次；`adb -t 4 exec-out` 2 次，合计 7 次，全部为固定只读白名单。
- 另有 1 次本地 `adb version`，不访问设备。
- 向手机写入：0 次；挂载：0 次；guest 执行：0 次；SELinux 修改：0 次。
- 快照使用独占新建，未覆盖 `research/evidence/` 或历史记录；真实序列号已脱敏。
- `artifacts/t16-gate/` 与 `docs/P1-GATE-VERDICT.md` 是 `T16` 允许写入的路径。

## 7. 解除阻塞所需

1. 修订 `tools/probe_host.py` 与测试（另行授权）：固定并验证温度、LMKD 计数、cgroup 用量的只读路径；无可靠来源就明确输出 `unknown`。
2. 补足 swap 回写证据：读取可用的 `bd_stat`/回写配置，或由任务书明确 zram-only + `CONFIG_ZRAM_WRITEBACK=n` 的判定口径。
3. 在不写设备的前提下取得独立 v1 实验子树限额/读回证据；若任务书要求由 `T17` 创建，则须先明确 `T16` 与 `T17` 的边界，不能把根限额当子树限额。
4. 对 `ksu` 域的无 PTY 通道、设备端超时工具与挂载/`mknod` 权限做单独只读确认。
5. 以上补齐后重新执行一次 `T16`，生成新的快照与门禁记录；本次 `gate.json` 保持 `usable=false`。
