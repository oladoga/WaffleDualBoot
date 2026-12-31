# T07 · “第一字节直进 RAM”流式引导协议（Mac 设计 + 离线回环验证）

**状态：`DESIGN_ONLY` / `REQUIRES_T16_GATE_CHECK`。R03 修订（2026-12-13）：明确 `S0-G`/`S0-I` 责任、工具清单、逐步回收、四类预算口径与 16 字节状态记录；`test_ram_stream.py` 58 项通过。本轮 ADB 调用数 = 0，未向手机写入或传输任何字节。**

本文件定义未来 `T16` 门禁通过后，如何在不写任何 UFS 路径（尤其禁止 `/data/local/tmp`）的前提下，把第一段可执行字节送入设备私有 RAM，并给出失败回收与拒绝码。它不是真机成功记录；任何设备侧步骤都必须先由 `T16` 只读探测确认可用，再按 `T17` 授权执行。

协议实现与回环测试在 [`tools/ram_stream.py`](../tools/ram_stream.py)、[`tests/test_ram_stream.py`](../tests/test_ram_stream.py)；本文只定义传输与引导顺序。

---

## 1. 设备侧实体与信任边界

| 实体 | 定义 | 从哪来 | 是否已在设备上 | 信任级别 |
|---|---|---|---|---|
| `S0-G` guard | 外层守护 shell：启动超时、建 cgroup、等待并回收 | 作为 `su -c` 的命令文本经 ADB 传入，不落盘 | 工具已在，脚本本身不预置 | 最低：只做“设限、计时、等待、回收”，不读载荷 |
| `S0-I` inner | guard 的子进程：`unshare -m`、切传播、挂 tmpfs、接收 `S1`、`exec` | 同一命令文本的内层子 shell | 工具已在 | 最低：只做“隔离、接收、校验、exec” |
| `S1` 第一段 launcher | 本项目自研 Native 程序（`T10` 产物），单文件、静态、AArch64 | 经 `S0-I` 的 stdin 字节流写入私有 tmpfs | **不假设**已存在 | 中：进入后复核环境、写状态记录、自行建立更严格的 namespace/cgroup/seccomp |
| `S2` guest 载荷 | 冒烟 ELF（`T06`）或后续被审计的商业组件 | 由 `S1` 通过帧协议接收 | 否 | 最低：只有通过全部校验后才会被 exec |

关键点：**不能假设 `S1` 已经在设备上**。因此第一段字节必须由“设备已有工具 + 内联脚本”接收；`S0-G`/`S0-I` 不允许包含任何需要预先上传的二进制。`S0-G` 必须在 `unshare` 之前启动并留在原 mount namespace，否则首字节之后无人负责 cgroup 回收。

---

## 2. 为什么必须无 PTY

`adb shell` 默认分配伪终端，会做 CR/LF 转换、回显、信号与作业控制，二进制流会被破坏。
本协议要求：

- 主机侧使用 **`adb exec-out`/`adb exec-in` 这类不分配 PTY 的执行通道**（具体子命令与 adb 版本行为记 `REQUIRES_T16_GATE_CHECK`）；
- 设备侧接收端只读 `stdin` 原始字节，禁止 `stty`、禁止 `cat` 到终端、禁止 `tee /dev/...`；
- 主机侧在内存中生成字节流并直接写入 adb 的 stdin 管道，**不在主机 `/dev` 或设备 UFS 暂存**。

若 `T16` 证明当前 adb 只能提供 PTY 通道，则本协议判 `BLOCKED_NO_RAM_BOOTSTRAP`，不得用“先落 `/data/local/tmp` 再清”绕过。

---

## 3. 阶段划分

```
host                          device (original mount ns)          device (new mount ns)
  |  adb exec-* (no pty)         |
  |---- S0 script text -------->|  su -c '<S0-G + S0-I>'       |
  |                             |  S0-G: 启动超时              |
  |                             |  S0-G: 建 v1 cgroup 子树     |
  |                             |  S0-G: 写 memory+memsw 限额  |
  |                             |  S0-G: 启动 S0-I ----------->|  unshare -m
  |                             |                             |  1) 确认新 mount ns
  |                             |                             |  2) 递归切断传播并复核
  |                             |                             |  3) 在已有目录挂受限 tmpfs
  |---- S1 raw ELF bytes ------>|  (stdin 直通) ------------->|  4) dd 到 tmpfs，校验长度+SHA-256
  |                             |                             |  5) chmod 0700; exec S1
  |<--- 16B HOA-STAT READY -----|  (stdout 直通) <-----------|  S1: 复核 ns/传播/tmpfs/cgroup
  |---- S2 framed payload ----->|  (stdin 直通) ------------->|  6) ram_stream 解包到私有 tmpfs
  |                             |                             |  7) 以新 PID 空间首进程 exec S2
  |                             |  S0-G: wait/超时 ----------->|  (内层退出)
  |                             |  S0-G: kill + 清 cgroup      |
  |                             |  S0-G: 退出唯一码            |
```

`S1` 是 raw 字节，`S2` 是帧；`S0-G` 与 `S0-I` 共用同一条 stdin/stdout 连接，但 **`S0-G` 本身绝不读写这条连接**：stdin 只由 `S0-I`/`S1` 读，stdout 只由 `S1` 写状态记录和后续 `S2` 输出。`S0-G` 的退出码经 adb 传输返回，可靠性记 `REQUIRES_T16_GATE_CHECK`；状态记录不依赖 adb 退出码。

---

## 4. 首字节之前的保护、责任与回收（设备侧）

“首字节”指 `S1` 的第一个字节。所有保护必须在读取 `S1` 之前完成；未完成则**不读 stdin**，由主机超时断开并以非零码退出。

### 4.1 角色与资源所有权

| 角色 | 生命周期 | 拥有的资源 | 禁止 |
|---|---|---|---|
| `S0-G` guard | `su -c` 启动 → 内层退出并清理完毕 | 超时计时器、v1 cgroup 子树、内层 PID/PGID、唯一退出码 | 不读 stdin、不写 stdout/stderr、不进入新 mount ns |
| `S0-I` inner | `unshare -m` 后 → `exec S1` | 新 mount ns、私有传播、tmpfs、`S1` 文件 | 不建/删 cgroup、不写 UFS、不自行 umount |
| `S1` launcher | `exec` 后 → 自身退出或 `exec S2` | stdin 后续字节、S2 帧、`S2` 进程 | 不假设 `S0-I` 仍存在、不延长超时、不改宿主挂载 |

`S0-G` 必须在 `unshare` **之前**启动并留在原 mount ns；`S0-I` 是它的子进程。`S0-G` 不 `exec`，因此内层失败、超时或 `S1` 崩溃后仍能清理。若 guard 进入新 ns 或 `exec`，首字节之后就无人回收。

### 4.2 回收责任（唯一所有者）

- **cgroup**：只由 `S0-G` 回收。内层退出/超时后，先 `kill -KILL` 内层进程组，再读 `/dev/memcg/hoa-<runid>/cgroup.procs`，对仍存在的 PID 逐个 kill，等为空后 `rmdir`。v1 没有 `cgroup.kill`，不得假设存在。`S0-I`/`S1` 只退出，不删组。
- **mount ns / tmpfs**：内核回收。`S0-I`、`S1`、`S2` 全在新 ns，最后一个进程退出时 tmpfs 销毁；`S0-G` 在外层，不能也不应 `umount` 新 ns 内挂载。
- **超时**：`S0-G` 在读取 `S1` 前启动；到期 kill 整个内层进程组，再按 cgroup 清理。`S1` 不得取消或延长。
- **孤儿**：`S0-G` 自身被杀（host 断链、OOM）时 cgroup 可能残留。Host 必须在同一 T17 会话内用同一 `runid` 做一次**有界清理**：只接受名称完全匹配、且组内进程 `environ` 带 `HOA_RUNID=<runid>` 的组；先 kill 剩余 PID，再 `rmdir`。不匹配、读不到或 `rmdir` 失败 → 记 `S0_E_ORPHAN` 并停止；不猜、不删未知组、不写 UFS。
- **宿主断开**：不依赖设备端收到信号。`S0-G` 超时是最终兜底；`S1` 读到 stdin EOF 必须立即退出。
- **传输缓冲**：`S1`/`S2` 在 adb 管道中的字节由 adbd 一侧持有，**不计入实验 cgroup**。因此 cgroup 限额不能当作传输限额；host 必须另行限制 `S1` 与帧总量，并在 T17 记录传输缓冲峰值。

### 4.3 首字节前的步骤与拒绝码

| 步骤 | 所有者 | 目的 | 现有工具与参数 | 失败时回收 | 拒绝码 |
|---|---|---|---|---|---|
| S0-G.1 | guard | 建立无 PTY 通道 | 主机 `adb exec-out`/`exec-in`；设备 `su -c` | 关闭 adb 连接；不发送任何字节 | `S0_E_CHANNEL` |
| S0-G.2 | guard | 首字节前启动设备端独立超时 | `sleep <N>` + `kill -KILL` 计时子进程；`timeout` 仅作可选加速 | 计时器到期杀内层进程组；按 4.2 清 cgroup | `S0_E_TIMEOUT_TOOL` |
| S0-G.3 | guard | 建独立 v1 内存硬限 | `mkdir /dev/memcg/hoa-<runid>`；写 `memory.limit_in_bytes`、`memory.memsw.limit_in_bytes`；读回并核对 `0 < memory ≤ memsw ≤ 预算` | 空组 `rmdir`；非空则停止并报孤儿 | `S0_E_CGROUP`、`S0_E_LIMIT_WRITE`、`S0_E_LIMIT_READBACK` |
| S0-G.4 | guard | 启动内层并纳入计费 | 后台启动 `S0-I`；把 `$!` 写入 `cgroup.procs`；读回确认 PID 在组内 | kill 内层；清 cgroup | `S0_E_CGROUP_MEMBER` |
| S0-I.5 | inner | 新 mount namespace | 先把自己的 `$$` 写入 `cgroup.procs` 并读回；`unshare -m`；比较 `readlink /proc/self/ns/mnt` 前后 inode 不同 | 退出即销毁新 ns；guard 清 cgroup | `S0_E_NS` |
| S0-I.6 | inner | 递归切断传播并复核 | `mount --make-rprivate /`；解析 `/proc/self/mountinfo` 确认无 `shared:`；再做一次 `--make-rslave` 兜底 | 退出新 ns，宿主挂载表不受影响 | `S0_E_PROPAGATION` |
| S0-I.7 | inner | 受限 tmpfs | 在**已存在的空目录**（如 `/mnt`）上 `mount -t tmpfs -o size=<预算>,mode=0700,nosuid,nodev tmpfs /mnt`；**不 `mkdir` 到 UFS** | 退出 ns（内核销毁 tmpfs） | `S0_E_TMPFS` |
| S0-I.8 | inner | 宣告保护就绪 | 复核 cgroup 成员、ns inode、无 `shared:`、tmpfs 已挂载；向 stdout 写**恰好** `HOA-PROTECTED\n`，然后才开始读 stdin | 任一项不符则不写该行、退出；guard 清理 | `S0_E_PROTECTED` |
| S0-I.9 | inner | 接收 `S1` | `dd of=/mnt/stage1 bs=<块> count=<精确块数> iflag=fullblock` 或等价**定长**读取；先校验长度，再 `sha256sum` | 删除 `/mnt/stage1`；退出；guard 清 cgroup | `S0_E_RECV`、`S0_E_LEN`、`S0_E_SHA` |
| S0-I.10 | inner | 执行 `S1` | `chmod 0700 /mnt/stage1`；`exec /mnt/stage1`（继承 stdin/stdout） | exec 失败按 S0-I.9 回收 | `S0_E_EXEC` |
| S1.11 | launcher | 复核并宣告可读 S2 | 复核 mount ns、无 `shared:`、tmpfs、cgroup 限额；向 stdout 写 16 字节 `HOA-STAT READY`，然后读第一个 S2 字节 | 写 `HOA-STAT FAIL` + stage 后退出；guard 清理 | `S0_E_S1_CHECK` |
| S0-G.12 | guard | 等待与统一清理 | `wait` 内层；超时或失败后 kill 进程组、等 `cgroup.procs` 为空、`rmdir`；退出唯一码 | 清理失败记 `S0_E_CLEANUP`，不重试 | — |

顺序不可交换：**先确认新 mount ns，再在其中递归转 private 并复核，最后才挂 tmpfs，最后才打印 `HOA-PROTECTED` 并读取 `S1`**。若先挂 tmpfs 再切传播，tmpfs 可能被宿主看到或反向传播；若先读 `S1` 再设限，字节已经进入未计费内存。

`S0-G` 只允许“建组、设限、计时、等待、kill、清组”；`S0-I` 只允许“读 stdin、写 tmpfs、exec”；两者都禁止解析或执行帧内任意路径、禁止网络、禁止向 mount ns 之外写入。`S1` 在写出 `READY` 前不得读取 `S2`。

### 4.4 未传 launcher 时允许使用的现有工具

`S0-G`/`S0-I` 只能用设备上**已经存在**的 applet。每个 applet 必须在首字节前用 `command -v` 逐项确认；下表“缺失时”一栏是硬结论，不得用“再试试”绕过。

| 工具 | 需要的能力 | 缺失时 |
|---|---|---|
| `su` | 取得 root 并执行内联脚本；`su -c` 的参数传递不经 PTY | `S0_E_ROOT`；停止 |
| `sh`（mksh/toybox） | `&`、`wait`、`trap`、`kill`、`command -v`、`printf`、`read` | `S0_E_SHELL`；停止 |
| `unshare` | `-m` 建立新 mount ns；后续 PID ns 另验 | `S0_E_NS`；停止 |
| `mount` | `--make-rprivate`、`--make-rslave`、`-t tmpfs`、`-o size=,mode=,nosuid,nodev` | `S0_E_PROPAGATION` 或 `S0_E_TMPFS`；停止 |
| `dd` | `bs=`、`count=`、`iflag=fullblock`（或等价的定长读取循环） | 无法保证 `S1` 字节数 → `S0_E_RECV`；停止 |
| `sha256sum` | 对 `/mnt/stage1` 计算并与主机给出的摘要逐字符比较 | `S0_E_SHA`；停止 |
| `chmod` | `0700` | `S0_E_EXEC`；停止 |
| `sleep` + `kill` | 无 `timeout` 时的计时与进程组终止 | `S0_E_TIMEOUT_TOOL`；停止 |
| `readlink` | 读取 `/proc/self/ns/mnt` 的 inode | `S0_E_NS`；停止 |
| `grep`/`sed`/`awk` | 解析 `/proc/self/mountinfo` 的 `shared:` 与挂载点；缺失时用 shell `while read` 逐行匹配 | `S0_E_PROPAGATION`；停止 |
| `rm` | 删除 tmpfs 内的部分 `S1` | 退出 ns 由内核销毁；不阻断 |
| `rmdir` | 清理空 cgroup | `S0_E_CLEANUP`；停止 |
| `timeout` | 可选加速；不作为唯一计时手段 | 用 `sleep`+`kill` 替代 |

未列入本表的工具一律不得在首字节前使用。`toybox` 的 applet 集合因设备而异，**不能假设** `timeout`、`dd iflag=fullblock`、`mount --make-rprivate`、`printf '\ooo'` 一定存在；逐项结果记 `REQUIRES_T16_GATE_CHECK`。`memfd`/`fexecve` 不是首字节前的必需路径；若采用，必须另证接收路径、计费与 SELinux 执行许可。

### 4.5 逐步失败回收矩阵

| 失败点 | 已分配资源 | 回收动作（责任者） | 结果码 |
|---|---|---|---|
| 无法建立无 PTY 通道 | 无 | 关闭连接；不发送脚本或字节（host） | `S0_E_CHANNEL` |
| 必需工具缺失 | 无 | 不读 stdin；退出（guard） | `S0_E_TOOL` |
| cgroup 创建失败 | 可能已建空组 | 空组 `rmdir`；非空不猜，报孤儿 | `S0_E_CGROUP` |
| 限额写入/读回失败 | cgroup、内层进程 | kill 内层；清空组；`rmdir` | `S0_E_LIMIT_WRITE` / `S0_E_LIMIT_READBACK` |
| 内层未进入 cgroup | cgroup、内层进程 | kill 内层；清组 | `S0_E_CGROUP_MEMBER` |
| `unshare` 失败或 ns inode 未变 | cgroup、内层进程 | kill 内层；清 cgroup（新 ns 未建立） | `S0_E_NS` |
| 仍有 `shared:` | 新 ns、cgroup | 内层退出，内核销毁 ns；guard 清 cgroup | `S0_E_PROPAGATION` |
| tmpfs 挂载失败 | 新 ns、cgroup | 内层退出；guard 清 cgroup | `S0_E_TMPFS` |
| `HOA-PROTECTED` 前复核失败 | 新 ns、cgroup、可能已挂 tmpfs | 不打印就绪行；内层退出；guard 清 cgroup | `S0_E_PROTECTED` |
| `S1` 短读/超时 | tmpfs 部分文件、cgroup | 删除 tmpfs 文件；内层退出；guard 清 cgroup | `S0_E_RECV` / `S0_E_TIMEOUT` |
| `S1` 长度或 SHA-256 不符 | 同上 | 同上；绝不 exec | `S0_E_LEN` / `S0_E_SHA` |
| `S1` exec 失败 | 同上 | 同上 | `S0_E_EXEC` |
| `S1` 复核失败 | `S1` 已运行 | 写 `HOA-STAT FAIL` + stage；退出；guard 清 cgroup | `S0_E_S1_CHECK` |
| `S2` 帧拒绝 | `S1`/`S2` 已运行 | 写 FAIL + stage；退出；guard 清 cgroup | `S0_E_S2` |
| guard 自身死亡 | cgroup 可能残留 | host 按 4.2 孤儿流程有界清理；否则停止 | `S0_E_ORPHAN` |
| 清理后组仍非空 | cgroup、残留进程 | 不再写、不重试；记录 PID/组名；停止 | `S0_E_CLEANUP` |

所有失败路径的共同顺序是：**停止读取 → 关闭 stdin → 回收 → 以唯一码退出**。禁止边失败边继续、禁止重试传输、禁止降级写 UFS。

### 4.6 预算口径（四类字节必须分开）

| 口径 | 定义 | 上限/用途 |
|---|---|---|
| `payload_bytes` | 帧内文件内容之和 | 默认 ≤ 32 MiB（冒烟），硬顶 ≤ 512 MiB |
| `frame_bytes` | header + 每条 entry header/路径 + payload + trailer | 由 `max_frame_bytes` 单独限制；不能只用 payload 限额 |
| `tmpfs_bytes` | `4096 × (1 + 目录数) + Σ round_up(文件大小, 4096)` | 实际 tmpfs 占用；按页计，零字节文件也占一页 |
| `receive_peak_bytes` | 校验期间的常驻字节：整帧缓存 = `frame + tmpfs`；逐条缓存 = `tmpfs + 最大条目`；**分块流式 = `tmpfs + min(最大条目, 64 KiB)`** | 设备端只允许分块流式；整帧缓存只用于 Mac 参考实现 |
| `rootfs_bytes` | 对 UFS 的写入量 | **必须为 0**；任何非零即 `BLOCKED_NO_RAM_BOOTSTRAP` |
| `cgroup_peak_bytes` | `tmpfs + S1 stage + S1/S2 RSS + 分块缓冲 + 内核开销` | T17 准入必须 ≤ 128 MiB（冒烟）/ 2 GiB；`memsw` 另设且 ≥ memory；`S1 stage` 由 T10 构建时给出，未知则不准入 |

[`tools/ram_stream.py`](../tools/ram_stream.py) 的 `frame_accounting()` 计算前五项；它**不包含** `S1`/`S2` 进程 RSS 与内核开销，因此不能单独当作 cgroup 限额。`S1` 与帧在 adb 管道中的传输缓冲也不在该函数内，必须另计。

---

## 5. 帧协议（`S2` 与单文件 `S1` 传输）

### 5.1 单文件 `S1` 传输

`S1` 是单文件、无帧头的原始字节：

- 主机先读 `HOA-PROTECTED\n`，确认 `S0-I` 的 cgroup、mount ns、传播和 tmpfs 都已完成；未读到该行不得发送 `S1`；
- 主机再发 `S1` 长度（十进制或 8 字节 LE，二者择一并在 `T16` 固定），再发内容；
- `S0-I` 以定长读取写入 `/mnt/stage1`，长度或 SHA-256 不符立即拒绝；
- `S1` 的 SHA-256 由主机在发送前计算，作为 `S0-I` 的命令参数传入，不依赖设备端文件。

`HOA-PROTECTED\n` 是 ASCII 精确匹配，最长 64 字节；多一个字符、CRLF、前导日志或超时都按失败处理。`S1` 字节在这之后才进入传输，避免“先发字节、后设限”。

### 5.2 多文件 `S2` 帧

由 [`tools/ram_stream.py`](../tools/ram_stream.py) 实现，全部小端、紧密排列：

| 区段 | 字段 |
|---|---|
| header | `magic`(8B `HOA-RAM\0`)、`version`(u16=1)、`flags`(u16=0)、`entry_count`(u32)、`payload_bytes`(u64) |
| entry | `path_len`(u16)、`mode`(u32，权限位；显式类型必须是普通文件)、`size`(u64)、`sha256`(32B)、路径、载荷 |
| trailer | `end_magic`(8B `HOA-END\0`)、`package_sha256`(32B，覆盖此前全部字节) |

限额：

- 默认接受总包 `≤ 32 MiB`（冒烟）；
- 绝对硬顶 `≤ 512 MiB`；
- 条目数 `≤ 4096`，单路径 `≤ 4095` 字节，单个路径组件 `≤ 255` 字节（`NAME_MAX`）；
- 实际读取的整帧字节另由 `max_frame_bytes` 限制；默认取“条目数 × (entry header + 最大路径) + payload 上限 + 头尾”，设备端必须传入按预算算出的更小值。

`S1` 必须**在内存中**完成解包校核后再写目标目录，或按条目流式写入私有 tmpfs 并在每个条目结束时校验；任何失败都不得留下部分文件。设备端只允许分块流式（`mode="chunk"`），不得整帧缓存；Mac 参考实现的 `mode="whole"` 只用于对照峰值。

### 5.3 `S1` 状态记录（与 `S2` 同一 stdout，无 PTY）

`S1` 在复核完自己的 mount ns、传播、tmpfs 与 cgroup 限额后，读取第一个 `S2` 字节之前，向 stdout 写**恰好 16 字节**：

| 字段 | 长度 | 值 |
|---|---|---|
| `magic` | 8B | `HOA-STAT` |
| `code` | u8 | `0=READY`，`1=FAIL` |
| `stage` | u8 | `1=MOUNT_NS`、`2=PROPAGATION`、`3=TMPFS`、`4=RECEIVE_S1`、`5=VERIFY_S1`、`6=EXEC_S1`、`7=S2_FRAME`、`8=EXEC_S2` |
| `detail` | u16 | 阶段内序号，0 表示无 |
| `reserved` | u32 | 必须为 0 |

Host 在发送 `S1` 后先读满 16 字节：`READY` 才继续发 `S2`；`FAIL`、EOF、超时、magic 不符或保留字段非零都立即失败，且**不得**在后续字节里重新搜索 magic。`S1` 在写出记录前不得读取 `S2`，也不得向 stdout 写其他内容。

### 5.4 分段短读与拒绝顺序

`decode_stream(read, max_total=..., max_frame_bytes=...)` 接受任意 `read(n)` 源，循环补齐短读；`read` 返回空字节即视为截断，返回非字节或超过请求长度视为读取契约错误（`E_READ`）。校验顺序固定为：

1. 头魔数/版本/标志/条目数/声明总量；
2. 逐条：路径长度与组件、模式、重复路径、单条与累计预算、载荷、单文件 SHA-256；
3. 实际累计与声明总量一致；
4. 尾魔数、尾部多余字节、整包 SHA-256。

任何一步失败都返回稳定码，不返回部分条目，也不把异常透传成 Python traceback。

---

## 6. 拒绝条件与拒绝码

帧层（`tools/ram_stream.py` 稳定码）：

| 码 | 条件 |
|---|---|
| `E_MAGIC` / `E_END_MAGIC` | 头/尾魔数错误 |
| `E_VERSION` / `E_FLAGS` | 版本或标志不支持 |
| `E_COUNT` | 条目数超过 4096 |
| `E_TRUNCATED` / `E_TRAILING` | 截断流 / 尾部多余字节 |
| `E_PATH_LEN` / `E_PATH_COMPONENT` / `E_PATH_NUL` | 路径超长 / 单组件超 `NAME_MAX` / 含 NUL |
| `E_PATH_ABS` / `E_PATH_ESCAPE` / `E_PATH_EMPTY` | 绝对路径 / `..` 或 `.` 组件 / 空组件或尾斜杠 |
| `E_PATH_UTF8` | 路径非合法 UTF-8 |
| `E_PATH_DUP` | 重复路径 |
| `E_ENTRY_TYPE` / `E_MODE` | 非普通文件（符号链接/设备/FIFO/socket）/ 权限位越界（含 suid/sgid/sticky） |
| `E_TOO_LARGE` / `E_BUDGET` | 单条或总包超限、声明总量不符 |
| `E_HASH` / `E_PKG_HASH` | 单文件或整包 SHA-256 不匹配 |
| `E_FRAME_BUDGET` | 实际读取的整帧字节超过 `max_frame_bytes` |
| `E_READ` | 短读源返回非字节或超过请求长度（读取契约错误） |
| `E_STATUS` | 16 字节状态记录长度、magic、code 或保留字段不合法 |

引导层（本文定义）：

| 码 | 条件 |
|---|---|
| `S0_E_ROOT` / `S0_E_SHELL` / `S0_E_TOOL` | 无 root / shell 能力不足 / 必需 applet 缺失 |
| `S0_E_CHANNEL` / `S0_E_TIMEOUT_TOOL` | 无无 PTY 通道 / 无可用超时工具 |
| `S0_E_CGROUP` / `S0_E_LIMIT_WRITE` / `S0_E_LIMIT_READBACK` / `S0_E_CGROUP_MEMBER` | 建组、限额写入、读回、成员纳管失败 |
| `S0_E_NS` / `S0_E_PROPAGATION` / `S0_E_TMPFS` / `S0_E_PROTECTED` | ns 未独立 / 仍有 `shared:` / tmpfs 挂载失败 / 就绪行前复核失败 |
| `S0_E_RECV` / `S0_E_LEN` / `S0_E_SHA` / `S0_E_EXEC` | 接收、长度、摘要、exec 失败 |
| `S0_E_S1_CHECK` / `S0_E_S2` | `S1` 自检失败 / `S2` 帧被拒 |
| `S0_E_ORPHAN` / `S0_E_CLEANUP` | guard 死亡后的孤儿无法证明 / 清理后组仍非空 |

所有拒绝都必须**先停止读取、先回收**，再以唯一码退出；不允许“继续试试”或降级到 UFS。

---

## 7. SELinux Enforcing 影响面（全部 `REQUIRES_T16_GATE_CHECK`）

宿主快照：SELinux `Enforcing`，`su` 域为 `u:r:ksu:s0`，`CapEff=000001ffffffffff`，`Seccomp: 0`。以下行为在离线阶段**无法证明**，必须在 `T16` 用只读/最小探测确认：

| 行为 | 可能被拒的机制 | 若被拒的后果 |
|---|---|---|
| 在已有目录上 `mount -t tmpfs` | `mounton` / `mount` 权限 | 无 RAM 挂载点 → `BLOCKED_NO_RAM_BOOTSTRAP` |
| 从 tmpfs 执行文件 | tmpfs 文件类型缺少 `file_type:execute` / `execute_no_trans` | 无法 exec `S1` → `BLOCKED_NO_RAM_BOOTSTRAP` |
| `mknod`（若后续需要 `/dev` 节点） | `mknod` 权限 | 依赖 bind 宿主节点或降级设计 |
| `memfd_create` + `fexecve` | `execmem`/`execute` 对匿名 inode 的策略 | 只能用 tmpfs 文件路径，不能用 memfd |
| 写 `/dev/memcg/**` | cgroup 文件标签 | 无法设硬限额 → 不进入 T17 |
| `unshare -m` / `mount --make-rprivate` | `unshare`、`remount`、`mounton` | 无法隔离传播 → 停止 |

`memfd` 计费说明：`memfd` 页属于 shmem，会计入所属 memory cgroup 的 `memory.usage_in_bytes`，因此仍受 `S0-G.3` 的 `memory.limit_in_bytes`/`memsw` 约束；但“能被 `fexecve`”与“计费可观测”是两件事，必须分别验证。

**明确不宣称**：本文不声称上述任一项在真机一定成功；若 `T16` 证明其中任一“首字节前保护”无法建立，则 `T07` 结果只能是 `BLOCKED_NO_RAM_BOOTSTRAP`，交回 `T16`，不得试写手机。

---

## 8. 判定规则

| 情况 | 结果 |
|---|---|
| Mac 侧 58 项帧/状态/边界/短读/预算测试全部通过，设备侧未验证 | `T07=PASS`（仅协议层），设备步骤保持 `REQUIRES_T16_GATE_CHECK` |
| `T16` 证明无无 PTY 通道、或无法在首字节前建立 cgroup 限/独立 ns/私有传播/tmpfs | `BLOCKED_NO_RAM_BOOTSTRAP`，禁止任何真机写入 |
| 任何环节必须先把字节写到 UFS 才能继续 | 直接判 `BLOCKED_NO_RAM_BOOTSTRAP`，不得“先写后删” |

`T07=PASS` 只代表“协议可在 Mac 上确定性封包/解包并拒绝全部已知恶意输入”，不代表真机引导成功，也不授权 `T17`。若 `T16` 只能证明部分保护，按最弱环节判 `BLOCKED_NO_RAM_BOOTSTRAP`，不得把“协议测试通过”扩大成设备可用。

---

## 9. 本轮离线验证

```sh
python3 -m unittest discover -s tests -p "test_ram_stream.py" -v
```

覆盖：

1. 打包并完整还原 `T06` 的 `artifacts/smoke/smoke_init`（含 NUL 字节），逐字节与 SHA-256 一致；
2. 确定性：同一输入两次编码字节相同；
3. 空包；
4. 超限与边界：默认 32 MiB 拒绝、显式放宽后可解、payload 恰好等于限额放行、多 1 字节拒绝、硬顶常量边界；
5. 长路径：4095 字节路径放行、4096 拒绝、单组件 255 放行、256 拒绝；
6. 分段短读：按 1/2/3/7/13/64/4096 字节步长重组，短读 EOF 为截断；`max_frame_bytes` 恰好放行、少 1 字节拒绝；
7. 至少 25 种恶意/损坏输入：坏魔数、坏版本、坏标志、截断头/条目/载荷/尾、尾随字节、坏尾魔数、绝对路径、`..` 逃逸、`.` 组件、空组件、NUL、非 UTF-8、重复路径、符号链接、字符/块设备、FIFO、socket、suid 位、超单条限额、声明总量超限/不符、单文件摘要错、整包摘要错、条目数超限、路径超长、组件超长、读取契约错误、帧字节预算超限；
8. 打包侧同样拒绝绝对路径、逃逸、重复、非普通文件、超预算、超硬顶；文件恰好等于预算放行、少 1 字节预算拒绝；
9. `pack_paths` 拒绝磁盘上的符号链接与越界路径，并能完成普通文件回环；
10. 预算口径：`payload_bytes`、`frame_bytes`、`tmpfs_bytes`、`receive_peak_bytes`（whole/entry/chunk 三种）、`rootfs_bytes=0` 分开断言；
11. `S1` 状态记录：16 字节 READY/FAIL 往返，长度、magic、code、保留字段错误均拒绝；`HOA-PROTECTED\n` 精确常量。

当前 `python3 -B -m unittest discover -s tests -p "test_ram_stream.py" -v` 为 58 项通过。

---

## 10. 未验证项（不得当作已通过）

- 无 PTY 的 adb 子命令在目标 adb 版本上的确切行为；
- toybox 是否提供 `timeout`、`dd`、`sha256sum`、`mount --make-rprivate`、`iflag=fullblock` 及其参数；
- `HOA-PROTECTED\n` 与 16 字节状态记录能否在 `su -c` 的 stdout 上原样到达，且不被 adb 合并 stderr 或换行转换破坏；
- `S0-G` 在被 host 断开后能否按超时独立完成 kill/rmdir，以及 `/proc/<pid>/environ` 是否可用于孤儿归属证明；
- `u:r:ksu:s0` 下 tmpfs 挂载与 exec、memfd `fexecve`、`mknod`、cgroup 写入；
- 设备端定长读取在慢链路上的超时、背压与 adb 传输缓冲峰值；
- `S1` 实际体积、启动耗时与其自身 seccomp/namespace 建立的可行性（依赖 `T10`）。
