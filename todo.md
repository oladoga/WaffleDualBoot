# WaffleDualBoot · Phase 1 执行模型任务书 (`todo.md`)

> **给执行模型的唯一总规则（必读）：**
> 1. 每次会话启动先读 [`TASKS.md`](TASKS.md)，找到状态表中**前置条件已满足且编号最小的 `TODO` 任务**，**一次只执行 1 个任务**。首次交接从 **`T01`（仅 Mac，不连手机）** 开始。
> 2. 每个任务严格按本文件写的 **「前置条件 → 运行环境 → 允许写入 → 执行动作与禁令 → 验收命令与判据」** 执行。**未列入“允许写入”的文件和目录严禁修改**（仅允许额外更新 [`TASKS.md`](TASKS.md) 及主机侧被 Git 忽略的 `artifacts/<task-id>/` 测试输出）。
> 3. **严禁跳步、严禁脑补、严禁降低验收标准。** 遇到 `BLOCKED` 任务必须跳过该阻塞分支，继续其他前置已满足的离线任务；所有可执行任务做完后执行 `T28` 并停止，严禁死循环重试。 外部条件改变后，只把有新证据且前置已满足的 `BLOCKED` 项转回 `TODO`，不得直接改 `PASS`。T24 仅在 T23 实测失败后由 `NOT_RUN` 转 `TODO`。

---

## 0. 交接基线（2026-12-13 更新，采样时间见原始 UTC）

1. **运行内核已启用 PID 与 User Namespace。原 `NO_PID_NS` 解除；T16 未执行，禁止真机实验。**
   - 先读 [`HOST-CAPABILITIES.md`](HOST-CAPABILITIES.md) 顶部。[首次快照](research/evidence/p0-20261212.txt) 是旧内核反例；[复查快照](research/evidence/p0-20261212-recheck.txt) 是最近实测。二者 release 字符串相同，须比较运行中 GNU Build ID 和配置，不按文件名、日期或 `uname` 猜结果。
   - 当前开发主机是 **macOS 27.3 arm64（16 GiB RAM，主机页 16384 B）**，不是历史记录中的 Linux 工作站；本机已有可用交叉工具链：`~/dev/env/android-sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android35-clang`、`llvm-readelf`、`llvm-objdump`。
   - 当前 USB 连接手机自报 **`OnePlus CPH2581 / OP595DL1`**（`SM8650`，Android 16，内核 `6.1.157-android14-11-o-g7a7ae28e849b-dirty`，页大小 **4096 B**，Root `u:r:ksu:s0` 可用，`SELinux=Enforcing`）。
   - 复查 Build ID `d3d61f252e1a58931404f4b397271879fc9af025`；`CONFIG_PID_NS=y`、`CONFIG_USER_NS=y`、`/proc/1/ns/{pid,user}` 可见，不证明已创建 guest PID 1。`CONFIG_CGROUP_PIDS` 仍关，影响任务数量限制，不是 PID 隔离或内存控制开关。先设计禁止派生任务的单进程验证，不要求再次换核。
2. **有候选链接，无已登记的授权商业样本。P1 不依赖固件；P2 真实分析和 P3/P4 仍受限。**
   - 读 [`HARMONY-ABI.md`](HARMONY-ABI.md) 和[固件复核](research/FIRMWARE-REVIEW.md)。优先考虑 Mate 60 Pro 6.0.0.108 SP6 手机 Base；同机型 7.x 仅作后续对照。目录标签、HEAD 200、模拟器镜像均不等于授权、真伪或运行验证。禁止自行下载固件、扫描私人目录或从物理分区提取。
   - 无授权时 T14 仅开发登记器和合成测试，T15 暂停；T16 按实际门禁独立推进。不能拿商业文件代替开源冒烟样本。
3. **首批 17 仓已核查，新增两个解包工具及 hmos2jason 的源码对照。严禁运行上游安装、解包、刷机或启动脚本。**
   - 详见 [`research/UPSTREAM.md`](research/UPSTREAM.md)。
   - `anyhmos_xiaomi_sheng` 与 `HarmonyMac` 均为替换启动链/独立内核启动，且带内核级 Binder + `access_token_id` 补丁；`HarNOA` 走 `fastboot boot` / `recovery` 槽并用 `hnshim.so` 伪装 PID 1；`Oniro` 的 LXC 配置共享宿主网络/IPC 并直绑宿主 `/dev/binder`；`iDroid` 针对 Mach-O `svc #0x80` 做 `seccomp` 全系统调用转发。**以上均不能原样照搬到“Android 在线 + 零分区改动 + 真实独立 Namespace”场景。**

---

## 1. 状态机与硬边界（违反任意一条立即判 `FAIL`）

### 1.1 统一状态值（`todo.md` 与 `TASKS.md` 必须完全一致）

- `TODO`：尚未执行。
- `PASS`：本任务所有验收命令返回预期结果，产物与证据已保存。
- `FAIL`：已执行但未通过验收；必须先记录首个错误与根因，有明确代码/配置修复才允许重跑 **1 次**，同因再败必须停在该任务。
- `BLOCKED`：外部条件或安全门禁未满足，**禁止执行**。
- `NO_LAB`：仅用于 `T11`（无获准、可丢弃的 ARM64 Linux 实验环境时记录）。
- `NOT_RUN`：因前置未触发或上游阻塞而未运行。

### 1.2 五条绝对红线

1. **禁止修改真机持久化系统**：禁止读写任何 `/dev/block/*` 物理块设备；禁止 `fastboot`（含 `fastboot boot`、`fastboot flash`）、`kexec`、`reboot`、进 Recovery、切槽位；禁止刷分区、装 APK/Root 模块、`insmod`/`modprobe` 加载内核模块、改 `setenforce`/SELinux 策略、改 sysctl/swap/zram 配置。
2. **禁止落手机 UFS 存储**：禁止 `adb push`、禁止写 `/data/local/tmp`、`/sdcard`、`/data` 或“先写盘再删”。未通过 `T16`（`READY_FOR_P1`）前，每轮评估只允许 `T03` 和 `T16` 各一次白名单只读采集；其余任务 **ADB 调用次数必须为 0**。
3. **禁止侵占或破坏 Android 宿主**：禁止停 `system_server`/`adbd`/Root，禁止改宿主网络、挂载表、已有 cgroup，禁止把宿主 `/dev`、`/proc`、`/sys`、`/dev/binder*`、GPU、输入设备暴露给实验环境，禁止使用按进程名批量 `killall`/`pkill` 的清理方式。
4. **禁止伪造兼容与跨类冒充**：禁止用 macOS Mach-O 冒充 Linux ARM64 ELF；禁止用 `LD_PRELOAD` 伪造 `getpid()==1` 或伪造内核返回值；禁止把 OpenHarmony 开源样本（`T12`）或静态冒烟样本（`T06`）的成功宣称为商业 HarmonyOS（`P3`）成功；`fixture`（模拟）、`lab`（Linux 实验环境）、`device`（真机）三类证据严禁互相替代。
5. **禁止泄露与撑爆主机磁盘**：商业样本和闭源提取物只允许放在仓库外私有目录，Git 仓库内绝不跟踪闭源文件、设备序列号或私人绝对路径；Mac 临时拉取上游源码一律用浅克隆/稀疏检出，单任务临时下载总量 **≤ 200 MiB**，严禁 `repo sync` 拉取完整 OpenHarmony 源码树。 只清理自己本次创建的临时子目录，禁止整体清理 `/tmp`。

### 1.3 通用运行时验收指标（`R1–R5`，供 `T08–T26` 引用）

| 规则 | 精确量化标准 |
|---|---|
| `R1` 超时 | Mac 单测 `≤ 120 s`；Mac 编译 `≤ 15 min`；Mac 离线镜像静态分析 `≤ 30 min`；只读 ADB（`T03`/`T16`）单条 `≤ 10 s`、整次 `≤ 60 s`。真机实验从第一字节传输起由**设备端独立看门狗**计时（另留 `≤ 10 s` 回收）：`T17/T18/T20` 单轮 `≤ 30 s`；`T19` 单轮 `≤ 30 s`、20 轮总计 `≤ 20 min`；`T23` 单次 `≤ 60 s`；`T26` 单次 `≤ 120 s`。超时一律判失败并强制回收。 |
| `R2` 内存硬限 | 实验总内存硬上限固定 **`2 GiB`（`2147483648` B）**，覆盖设备端监督进程、launcher、传输缓冲、RAM RootFS、全部子孙进程及 swap 计费；首轮冒烟（`T17–T20`）RAM RootFS `≤ 32 MiB`、总硬限 `≤ 128 MiB`。启动前宿主 `MemAvailable ≥ 本轮限额 + 2 GiB`，不足拒绝启动。单靠 `tmpfs size=`、`ulimit` 或轮询 RSS 不算硬限额生效。 |
| `R3` 宿主监控 | 真机运行期间每秒 1 次独立 ADB 心跳（单次响应 `≤ 2 s`），每秒采集 `MemAvailable`、cgroup 用量/峰值、RootFS 已用、RSS/PSS、swap、CPU、LMKD 计数、热状态、`system_server` PID 与 Root 存活。心跳超时、`system_server` PID 变化、LMKD 杀进程、热状态达 `SEVERE` 及以上、`MemAvailable < 2 GiB` 立即终止并回收。 |
| `R4` 无残留回收 | 仅按本轮唯一句柄/cgroup/进程树终止，严禁按名字批杀。回收后核验：本轮 PID+启动时间、namespace 引用、实验挂载点、临时 cgroup 子目录、打开 FD 全部清零；Android PID 1 挂载表与传播属性、网络、Binder 节点、`SELinux=Enforcing`、`system_server`、ADB 前后一致。 |
| `R5` 证据包格式 | 每轮在 `artifacts/<run-id>/` 生成 9 个文件：`meta.json`、`audit.jsonl`、`before.json`、`events.jsonl`、`stdout.log`、`stderr.log`、`metrics.jsonl`、`after.json`、`verdict.json`。所有时间戳单调可排序；`verdict.json` 必须区分 `exec_errno`、`exit_code`、`signal`、`timed_out`、`cleanup_clean`；缺任一文件不得判 `PASS`。 |

---

## 2. 第一阶段可执行任务：Mac 离线工程、工具链与门禁（`T01–T16`）

### T01 · 建立仓库边界、防误提交与入口文档

- **前置条件**：无（首个执行任务）
- **运行环境**：仅 Mac 离线（**ADB 调用数 = 0，联网下载数 = 0**）
- **允许写入**：`.gitignore`、`AGENTS.md`、`SAFETY.md`、`ARCHITECTURE.md`、`README.md`、`TASKS.md`
- **执行动作与禁令**：
  1. 在当前 Git 仓库根目录补充 `.gitignore`，忽略 `artifacts/`、`private/`、`build/`、`*.img`、`*.bin`、`*.so`、`*.hap`、`*.app`、`*.zip`、`*.iso`、`__pycache__/`、`*.pyc`、`.DS_Store`、含商业固件或序列号的私有目录，但**不忽略** 下方列出的三份脱敏证据 与源码/测试文件。
  2. 编写 `AGENTS.md`（执行模型每次只做一项、读写边界、回填 [`TASKS.md`](TASKS.md) 规范）、`SAFETY.md`（第 1.2 节五条红线与物理分区零改动约束）、`ARCHITECTURE.md`（共享内核系统级 RAM Runtime 目标架构，明确 `launcher/ runtime/ isolation/ kernel-compat/ abi-analysis/ supervisor/ graphics/ tools/ tests/ artifacts/ research/ docs/` 12 个目录的职责；空业务目录等对应任务写文件时再建）。
  3. 保持 `README.md` 顶部的 `<img src="assets/icon.svg" ...>` 原有图标与索引一致，**严禁在文档中宣称运行时已实现或已启动**，严禁新建嵌套 `.git`。
- **验收命令与判据**：
  1. `test "$(git rev-parse --show-toplevel)" = "$(pwd)"` 返回 `0`。
  2. `(for f in artifacts/run/meta.json private/system.img private/rootfs/system/bin/init build/smoke update_full_base.zip system.iso; do git check-ignore -q --no-index -- "$f" || exit 1; done)` 返回 `0`（`-q` 每次只接受一个路径）。
  3. `(for f in research/evidence/p0-20261212.txt research/evidence/p0-20261212-recheck.txt research/evidence/cdn-head-20261212.csv; do test -f "$f" || exit 1; rc=0; git check-ignore -q --no-index -- "$f" || rc=$?; test "$rc" = 1 || exit 1; done)` 返回 `0`。
  4. `test -f AGENTS.md && test -f SAFETY.md && test -f ARCHITECTURE.md && test -f .gitignore` 返回 `0`。
  5. 全部通过后在 `TASKS.md` 将 `T01` 标为 `PASS`，记录命令输出摘要与 `git status --short`。

---

### T02 · 实现静态准入门禁解析器 `preflight.py` 与单元测试

- **前置条件**：`T01=PASS`
- **运行环境**：仅 Mac 离线（**ADB 调用数 = 0**）
- **允许写入**：`tools/preflight.py`、`tests/test_preflight.py`、`TASKS.md`
- **执行动作与禁令**：
  1. 用 Python 3 标准库实现 `tools/preflight.py`，支持 CLI：`python3 tools/preflight.py --from <snapshot.txt> [--json]`。
  2. **只做纯文本解析，严禁 `subprocess`/`os.system` 执行文本中的任何命令**。
  3. 解析并输出固定 JSON 字段：`source`、`device`（model/device/platform/android_release）、`kernel_release`、`kernel_build_id`、`page_bytes`（必须取自手机 `getconf PAGE_SIZE` / `CONFIG_ARM64_*K_PAGES`，严禁误取 Mac 主机的 `hw.pagesize: 16384`）、`selinux`、`root_available`、`features`（逐项取 `"yes" | "no" | "unknown"`：含 `pid_ns`、`mnt_ns`、`ipc_ns`、`net_ns`、`user_ns`、`uts_ns`、`time_ns`、`memcg`、`cgroup_pids`、`tmpfs`、`memfd`、`binderfs`、`seccomp_filter`、`zram_writeback`、`access_token_dev`）、`decision`（`"STATIC_PASS" | "BLOCKED" | "INVALID_INPUT"`）、`reasons`、`warnings`（分别为阻塞和非阻塞原因数组）。
  4. 退出码约定：`0` = `STATIC_PASS`（仅代表静态必要条件满足，仍不授权直接部署）、`20` = `BLOCKED`、`21` = `INVALID_INPUT`。
  5. 按以下顺序判断：
     - 兼容旧版手机 `zcat` 和新版 Mac 解压配置段。按 `bytes/hex` 解析小端、4 字节对齐的 GNU type 3 note 并核对展示值。多设备、缺关键段、畸形或不一致 note → `INVALID_INPUT`。可选节点未匹配的 `rc=1` 不等于整个输入损坏。
     - 配置与读成功的 ns 列表矛盾 → `NS_EVIDENCE_CONFLICT`；确认 PID_NS 关闭 → `NO_PID_NS`；硬条件不明 → `UNKNOWN_REQUIRED_FEATURE`。要求 AArch64、4 KiB、Root、Enforcing、PID/mnt/ipc/net/uts、ELF、tmpfs、memcg、seccomp filter 均有证据。已见持久交换或回写风险时阻塞。任一阻塞 → `BLOCKED`。
     - 其余 → `STATIC_PASS`。无 `CGROUP_PIDS` 加 `NO_PIDS_CONTROLLER` 警告；仅 zram、标准回写关且 backing_dev 为空时加 `RECHECK_SWAP_PATH`，不能当作已排除回写。**任何 T02 输出都不是 `READY_FOR_P1`**。
  6. 在 `tests/test_preflight.py` 编写不少于 8 个单测：下列两份真实快照、缺 `config.gz`、`CONFIG_PID_NS=y` 但 `/proc/1/ns` 无 `pid` 的矛盾样本、持久回写阻塞样本、多设备冲突样本、畸形 note 样本、全部满足的合成 `STATIC_PASS` 样本。
- **验收命令与判据**：
  1. `python3 -m unittest discover -s tests -p "test_preflight.py" -v` 返回 `0`。
  2. `python3 tools/preflight.py --from research/evidence/p0-20261212.txt` 退出码必须为 **`20`**，输出 JSON 中 `decision == "BLOCKED"`、`"NO_PID_NS" in reasons`、`page_bytes == 4096`、`kernel_build_id == "96eedb885ba691544c3786e3e66fc017c92a04c2"`。
  3. `python3 tools/preflight.py --from research/evidence/p0-20261212-recheck.txt` 返回 `0`；`decision=STATIC_PASS`、`reasons=[]`，含上面两条警告；`features` 中 `pid_ns=yes, user_ns=yes, cgroup_pids=no`，`page_bytes=4096`，`kernel_build_id=d3d61f252e1a58931404f4b397271879fc9af025`。两份快照改名后结果不变（除 `source`）。

---

### T03 · 实现只读宿主复采工具 `probe_host.py`（Mock 测试 + 单次只读复核）

- **前置条件**：`T02=PASS`
- **运行环境**：先 Mac 离线单测；单测全过后再对当前连接真机执行 **最多 1 次** 只读采集（单条超时 `≤ 10 s`，整次 `≤ 60 s`）
- **允许写入**：`tools/probe_host.py`、`tests/test_probe_host.py`、`artifacts/p0-reprobe/`（被 Git 忽略）、`TASKS.md`
- **执行动作与禁令**：
  1. 用 Python 3 标准库实现 `tools/probe_host.py`，仅允许内置**固定只读命令白名单**（与[复查快照](research/evidence/p0-20261212-recheck.txt) 同类的属性、`uname`、`PAGE_SIZE`、`/proc/self/ns`、`/proc/1/ns`、`/proc/meminfo`、`/proc/swaps`、`/sys/block/zram*` 只读属性、`/proc/cgroups`、自身 cgroup、v1 memory/memsw 根限额与层级、v2 根控制器与 subtree_control、pid/user/mnt namespace 上限、`/proc/filesystems`、`/proc/1/mountinfo`、`/proc/config.gz`、`/sys/kernel/notes`、`getenforce`、`pidof system_server`、`su -c id`、限定的设备节点名称/链接元数据、R3 所需的只读聚合计数与温度（先固定具体路径并测试，无可靠来源就标未知，不读整份用户日志））。**严禁提供自定义远程命令参数（如 `--cmd`）**。
  2. 先执行 `adb devices -l`：若在线授权 `device` 数量为 0、大于 1、或处于 `unauthorized`/`offline`，立即失败退出（不向任何设备发 shell 命令）；唯一在线时动态提取当次 `transport_id`（`adb -t <id>`），输出时自动脱敏真实 USB serial。
  3. 新采样输出到 `artifacts/p0-reprobe/p0-<timestamp>.txt` 并自动调用 `tools/preflight.py` 校验，**用独占新建，严禁覆盖 `research/evidence/` 或历史运行记录**。
  4. `tests/test_probe_host.py` 用假 `adb` 可执行脚本或桩函数覆盖：0 台设备、2 台设备、`unauthorized`、命令超时、`su` 被拒、正常输出脱敏 6 种场景。
- **验收命令与判据**：
  1. `python3 -m unittest discover -s tests -p "test_probe_host.py" -v` 返回 `0`（测试期间真实 ADB 调用数 = 0）。
  2. `python3 tools/probe_host.py --out artifacts/p0-reprobe/` 只运行一次。唯一设备在线时要求脱敏快照可解析、采样前后 `system_server` PID 稳定、Enforcing、Root、启动完成；记录快照 SHA-256、Build ID、实际退出码和全部原因。T02 返回 `0` 或如实返回 `20` 都可证明采集器正确，`21` 不可。不得预设结果；离线/未授权/多设备时 `T03=BLOCKED` 并附原因，保留单测证据，继续独立离线任务。

---

### T04 · 输出内核能力差异与离线兼容清单 `kernel-compat/gaps.md`

- **前置条件**：`T02=PASS`
- **运行环境**：仅 Mac 离线（**ADB 调用数 = 0**）
- **允许写入**：`kernel-compat/gaps.md`、`kernel-compat/check_gaps.py`、`tests/test_gaps.py`、`TASKS.md`
- **执行动作与禁令**：
  1. 基于 [`HOST-CAPABILITIES.md`](HOST-CAPABILITIES.md) 与 [`research/UPSTREAM.md`](research/UPSTREAM.md)，编写结构化报告 `kernel-compat/gaps.md` 及机器校验脚本 `kernel-compat/check_gaps.py`。
  2. 逐项覆盖以下 12 类内核接口：`CONFIG_PID_NS`、`CONFIG_USER_NS`、`CONFIG_NAMESPACES` + `/proc/1/ns/mnt` 及 IPC/NET/UTS 各自配置和链接（不要要求独立 MNT_NS 配置项）、`CONFIG_SECCOMP_FILTER`、`CONFIG_MEMCG`（v1 `/dev/memcg` vs v2）、`CONFIG_CGROUP_PIDS`、`CONFIG_TMPFS/CONFIG_MEMFD_CREATE`、`CONFIG_ARM64_4K_PAGES`、`CONFIG_ZRAM/WRITEBACK`、`CONFIG_ANDROID_BINDERFS`、鸿蒙 Binder 扩展 ioctl（`HMOS_BINDER_FEATURE_SET` / sender token）、`/dev/access_token_id` 与 `HDF`。
  3. 每一行必须包含 5 列：**当前真机实测值**、**上游参考源码路径+固定 commit**、**影响阶段（`STATIC_PRESENT` / `NEEDS_RUNTIME_TEST` / `P1_HARD_BLOCKER` / `P1_RESOURCE_LIMIT` / `P3_P4_SERVICE_RISK` / `UNKNOWN_UNTIL_P2`）**、**用户态能否安全替代（能/不能+原因）**、**离线内核配置建议（仅限文档设计，严禁刷机或编模块上机）**。
  4. 必须明确写出三条硬结论：(a) `CONFIG_PID_NS` 无等价用户态安全替代（`LD_PRELOAD` `getpid()=1` 不能隔离 `/proc` 与信号域）；(b) 挂载私有 `binderfs` 只能隔离 Android Binder 实例，不会自动变出鸿蒙 `access_token_id` 内核语义。 (c) PID/User 已开启与任务数控制器关闭须分别记录；v1 根限额可读不证明独立子树限额生效。
- **验收命令与判据**：
  1. `python3 kernel-compat/check_gaps.py --report kernel-compat/gaps.md --snapshot research/evidence/p0-20261212-recheck.txt` 返回 `0`（校验 12 类条目齐全、无空列、与快照配置一致）。
  2. `python3 -m unittest discover -s tests -p "test_gaps.py" -v` 返回 `0`。

---

### T05 · 完成运行时唯一选型决策（`LXC` vs `自研最小 Native Launcher`）

- **前置条件**：`T04=PASS`
- **运行环境**：仅 Mac 离线（允许浅克隆 LXC 到 `/tmp` 后清理，总下载 `≤ 50 MiB`；**ADB 调用数 = 0**）
- **允许写入**：`docs/runtime-decision.md`、`TASKS.md`
- **执行动作与禁令**：
  1. 严格遵循任务书“优先复用成熟的容器运行时能力，只有不满足需求时才自行开发 Native Launcher”的要求，对 [`lxc/lxc` @ `43dd7c03da`](https://github.com/lxc/lxc/tree/43dd7c03daf65dc3cad64c071aad6b8983f8f7b2) 进行实证评估（**严禁在 Mac 上对系统目录执行 `ninja install` 或运行任何上游安装脚本**）。
  2. 在 `docs/runtime-decision.md` 逐项核查 10 个维度并附精确源码路径/行号或 NDK 交叉配置日志：
     (1) Android NDK/Bionic 交叉编译可行性与外部依赖；
     (2) **零 UFS 落盘约束**（LXC 是否强依赖 `/var/lib/lxc`、`/usr/libexec/lxc/lxc-monitord`、配置文件落盘或持久锁目录，能否纯靠 RAM/memfd 启动）；
     (3) 强制独立 PID/Mount/IPC/Net Namespace 与 `MS_PRIVATE` 挂载传播控制；
     (4) 默认零宿主设备暴露与最小白名单 `/dev`；
     (5) 混合 cgroup（本机 v1 `/dev/memcg` + 空 v2 root）下的内存硬限额支持；
     (6) SELinux Enforcing 影响面；
     (7) ADB 断链时设备端独立超时自毁与防孤儿清理；
     (8) stdout/stderr 实时回传主机；
     (9) LGPL-2.1+ 许可证兼容性；
     (10) 代码审计体积。
  3. 明确输出唯一结论字段：`DECISION: REUSE_LXC` 或 `DECISION: NATIVE_REQUIRED`（证据不足才标 `UNDECIDED`，标 `UNDECIDED` 会阻塞 `T10`）。**注意：不得沿用旧快照否定 LXC，也不能因新内核已有 PID_NS 就跳过运行时评估；只有 LXC 自身在“零 UFS 落盘/Bionic 构建/断链独立自毁/混合 cgroup”上存在有源码或构建证据的硬障碍时，才可判定 `NATIVE_REQUIRED`。绝不允许同时维护两套实现。**
- **验收命令与判据**：
  1. `test -f docs/runtime-decision.md` 且文档中包含全部 10 项证据表及唯一 `DECISION: REUSE_LXC` 或 `DECISION: NATIVE_REQUIRED` 行。
  2. `/tmp` 下临时拉取的源码已清理，工作区无未跟踪第三方仓库残留。

---

### T06 · 构建可审计的开源静态 AArch64 Linux 冒烟 ELF（`smoke_elf`）

- **前置条件**：`T01=PASS`
- **运行环境**：仅 Mac 离线（复用本机 Android NDK；**ADB 调用数 = 0**）
- **允许写入**：`tests/smoke/smoke_init.c`（或汇编）、`tests/smoke/build_smoke.py`、`tests/smoke/LICENSE`、`tests/test_smoke_elf.py`、`artifacts/smoke/`（被 Git 忽略）、`TASKS.md`
- **执行动作与禁令**：
  1. 在 `tests/smoke/` 编写极小、零外部依赖、Apache-2.0 或 MIT 许可的开源 AArch64 Linux 测试程序（可直接用 AArch64 Linux `svc #0` 系统调用 `getpid`/`getppid`/`write`/`exit_group`，或 `-static` 链接），功能仅限：向 `stdout` 输出 `HOA_SMOKE_OK pid=<pid> ppid=<ppid>\n`，向 `stderr` 输出 `HOA_SMOKE_STDERR_OK\n`，然后以状态码 `0` 退出。不读文件、不开网络、不碰设备。
  2. `tests/smoke/build_smoke.py` 默认使用本机已验证的 NDK 工具链 `~/dev/env/android-sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android35-clang`（支持环境变量 `HOA_NDK_BIN` 覆盖）编译输出至 `artifacts/smoke/smoke_init`，并用同目录 `llvm-readelf -h -l -d` 生成元数据与 SHA-256 JSON `artifacts/smoke/smoke_init.json`。
  3. **严禁使用 `/usr/bin/clang` 编出 Apple Mach-O 文件！严禁上传到手机！** JSON 中 `execution_status` 必须固定写 `"BUILD_ONLY"`。
- **验收命令与判据**：
  1. `python3 tests/smoke/build_smoke.py` 返回 `0`。
  2. `python3 -m unittest discover -s tests -p "test_smoke_elf.py" -v` 返回 `0`，断言产物魔数为 `\x7fELF`、`Class: ELF64`、`Data: 2's complement, little endian`、`Machine: AArch64`、**不存在 `PT_INTERP` 段、不存在 `DT_NEEDED` 动态依赖**、不存在 `RWE`（同时可写可执行）段、SHA-256 长度 64 位十六进制。

---

### T07 · 设计并回环验证“第一字节直进 RAM”流式引导协议

- **前置条件**：`T04=PASS` 且 `T06=PASS`
- **运行环境**：仅 Mac 离线（**ADB 调用数 = 0**）
- **允许写入**：`docs/ram-bootstrap.md`、`tools/ram_stream.py`、`tests/test_ram_stream.py`、`TASKS.md`
- **执行动作与禁令**：
  1. 在 `docs/ram-bootstrap.md` 写清真机未来解锁门禁后，如何在**不写任何 UFS 路径（严禁 `/data/local/tmp`）**的前提下把第一段字节送入私有 RAM：
     - 区分设备已有受信工具、第一段 launcher、guest 载荷。设计无 PTY 字节流，写明谁在首字节前启动设备端超时回收、设置独立资源上限和接收端，如何校验长度和 SHA-256。不能假设正要传入的 launcher 已在设备上，不能在宿主 `/dev` 暂存。先核实已进入独立 mount namespace，再在**其中**递归切断传播并复核，之后才可挂受限 tmpfs；memfd 也须证明接收路径和计费。
     - 给出每步所需的现有工具、参数能力、失败回收与拒绝码。若首字节前的保护无法建立，只完成 Mac 协议单测，标 `BLOCKED_NO_RAM_BOOTSTRAP` 交 T16；严禁试写手机。
     - 如实分析 Android `SELinux=Enforcing`（`u:r:ksu:s0`）下 `tmpfs` `exec` 挂载选项或 `memfd` `fexecve` 的潜在策略限制，标为 `REQUIRES_T16_GATE_CHECK`，不得未经验证宣称必定成功；若任何环节只能先写 UFS，必须定义为 `BLOCKED_NO_RAM_BOOTSTRAP`。
  2. 实现 `tools/ram_stream.py`：确定性帧封装/解封装器（含 magic、协议版本、总预算上限、条目数、规范化相对路径、权限位、字节长度、逐文件 SHA-256 与整包 SHA-256），纯内存解包校核器（最大默认接受总包 `≤ 32 MiB` 用于冒烟、最大硬顶 `≤ 512 MiB`）。
  3. 解包器在落入目标内存目录前必须拒绝：绝对路径、`..` 路径逃逸、符号链接/设备节点条目、重复路径、超长/超预算、截断流、尾部多余字节、任一 SHA-256 不匹配、含 NUL 文件名。
- **验收命令与判据**：
  1. `python3 -m unittest discover -s tests -p "test_ram_stream.py" -v` 返回 `0`：包含打包并完整无损还原 `T06` 的 `artifacts/smoke/smoke_init` 二进制（含 NUL 字节比对 SHA-256 完全一致），以及上述所有（至少 8 种）恶意/损坏输入的拒绝测试。

---

### T08 · 实现 2 GiB 资源预算与宿主健康中止判定器

- **前置条件**：`T02=PASS`
- **运行环境**：仅 Mac 离线（**ADB 调用数 = 0**）
- **允许写入**：`supervisor/__init__.py`、`supervisor/budget.py`、`tests/test_budget.py`、`TASKS.md`
- **执行动作与禁令**：
  1. 按第 1.3 节 `R1–R3` 规则实现 `supervisor/budget.py`（所有内存字段统一显式使用字节 `*_bytes` 命名，禁止 KiB/MiB 混算）。
  2. 实现两类纯函数判定：
     - **启动前准入 (`check_admission`)**：校验请求的 `budget_bytes <= 2147483648`（冒烟模式 `<= 134217728`）、宿主 `mem_available_bytes >= budget_bytes + 2147483648`、内核具备已验证可委派的 cgroup 硬限机制（区分本机 v1 `/dev/memcg` 的 `memory.limit_in_bytes` + `memory.memsw.limit_in_bytes` 与 v2 `memory.max`；**若只有 `tmpfs size=` 或用户态 RSS 轮询而无 cgroup 硬限，必须返回 `REJECT_NO_HARD_LIMIT`**）、已排除实验数据持久交换风险。本机仅接受独立 v1 实验子树，memory 与 memsw 均须设置并读回，覆盖所有实验进程、临时页及传输，禁止修改已有组。`CGROUP_PIDS` 单独判：无控制器时，只接受经验证禁止派生任务的单进程策略；多进程无硬限制返回 `REJECT_NO_TASK_LIMIT`。
     - **运行期采样判定 (`evaluate_tick`)**：输入单次监控快照，检查运行耗时、ADB 心跳延迟（`> 2.0 s` 判中止）、`system_server` PID 漂移、Root 通道丢失、LMKD kill 计数增长、热状态 `>= SEVERE`、`mem_available_bytes < 2147483648`、cgroup 用量超限、采样时间戳倒退或过期。返回 `{action: "CONTINUE" | "ABORT", reasons: [...]}`。
- **验收命令与判据**：
  1. `python3 -m unittest discover -s tests -p "test_budget.py" -v` 返回 `0`，覆盖不少于 10 个边界用例（正常放行、临界值、`MemAvailable` 不足、请求超过 2 GiB、仅靠 `tmpfs size` 冒充硬限、LMKD 触发、热告警、心跳超时、`system_server` 重启、指标过期）。另须拒绝 v1 缺 memsw、根值冒充子树、未计费的引导缓冲、回写不明、多进程无限制、R3 任何关键指标缺失。

---

### T09 · 实现监管状态机与 `R5` 证据包生成器（Fake Transport 离线验证）

- **前置条件**：`T07=PASS` 且 `T08=PASS`
- **运行环境**：仅 Mac 离线（使用内存 Fake Transport，**ADB 调用数 = 0**）
- **允许写入**：`supervisor/state_machine.py`、`supervisor/evidence.py`、`tests/test_supervisor.py`、`TASKS.md`
- **执行动作与禁令**：
  1. 在 `supervisor/state_machine.py` 实现严格生命周期：`preflight -> prepare -> run -> stop -> verify_cleanup -> report`，通过抽象 `Transport` 接口运行，**本任务不实现真实 ADB 写入通道**。
  2. 强制规则：
     - 仅认可 T16 独立门禁记录，`BLOCKED`、仅 T02 的 `STATIC_PASS`、过期或错设备均在 `preflight` 停止，写出 `status="BLOCKED"`；`prepare` / `run` 调用次数必须为 0。
     - 任何阶段抛错、超时、心跳断流，必须无条件进入 `stop` 与 `verify_cleanup`；`stop` 必须幂等（重复调用不报错、只按本轮 `run_id` / 进程树句柄清理，绝不按名字批杀）。
     - 严禁把传输通道（如客户端进程）退出码当作容器内 guest 进程退出码；流中断未拿到设备端确认帧时，必须标记 `verdict="TRANSPORT_LOST"` 并在 `verify_cleanup` 未确认前锁死下一轮启动。
  3. `supervisor/evidence.py` 按 `R5` 写出完整 9 个文件并支持结构校验函数 `validate_evidence_dir(path)`。
- **验收命令与判据**：
  1. `python3 -m unittest discover -s tests -p "test_supervisor.py" -v` 返回 `0`，覆盖 8 种场景：`BLOCKED` 门禁零传输拦截、guest 正常退出 0、guest 被信号杀死、超时强杀、传输中途断流、清理发现残留触发冻结、PID 复用防误杀、重复 `stop` 幂等，且每次生成的临时 `R5` 目录均通过 `validate_evidence_dir`。

---

### T10 · 构建唯一选定的设备端隔离启动器与独立看门狗（仅编译与离线测试）

- **前置条件**：`T05=PASS`（已有唯一选型结论）、`T06=PASS`、`T09=PASS`
- **运行环境**：仅 Mac 离线（NDK 交叉编译 ARM64 二进制 + 主机侧 CLI dry-run 单测；**ADB 调用数 = 0**）
- **允许写入**：`launcher/`、`isolation/`、`runtime/`、`supervisor/cli.py`、`tests/test_runtime_build.py`、`artifacts/runtime/`（被 Git 忽略）、`TASKS.md`
- **执行动作与禁令**：
  1. 按 `T05` 的唯一结论实现（禁止两套并存）：
     - 若 `NATIVE_REQUIRED`：用 C11/C++17 编写并由本机 NDK `aarch64-linux-android35-clang` 编译 ARM64 Linux 启动器与设备端本地看门狗（无宿主持久路径依赖）。
     - 若 `REUSE_LXC`：编写 LXC 受限配置生成器、零落盘封装层与设备端独立看门狗，并用 NDK 完成 ARM64 构建验证。
  2. 启动器内部顺序必须硬编码为不可跳过的单向流水线：
     - 复核 T16 绑定及 T07 首字节保护 → 核验独立实验子树与限额读回、独立看门狗已生效 → 建立新的 PID/mount/IPC/net/UTS 空间 → 确认与宿主不同，**仅在新 mount 域**递归转 private 并复查传播 → 受限 tmpfs 与空私有 `/dev`（冒烟无需设备）→ 校验载荷 → 切根、卸载旧根、关闭非必需 FD、清空额外组、降 UID/GID 和 capabilities、设置 `no_new_privs`、安装默认拒绝的最小 seccomp 白名单。每步失败先停再回收。禁止借用宿主 `/proc`、`/sys`、网络、Binder 或传入已打开的宿主句柄。
     - 看门狗在 guest PID 空间之外、仍纳入总预算。新 PID 空间的**首个子进程**在 T17 仅自检；T18 起由该 PID 1 **直接 exec** 目标，不再 fork 出 PID 2。单进程策略禁止新进程及线程，包括 `clone/clone3/fork/vfork`，还须阻断危险挂载、重启、模块、交换及跨域调用。以独立内核观测核对 PID，不以打印文本代替。
  3. **严禁使用 `LD_PRELOAD` 伪造 `getpid()==1`！如果内核 `clone/unshare(CLONE_NEWPID)` 返回 错误，保存实际 errno、失败步骤与 flags，非零退出（`EPERM`、`EINVAL` 等不得一律归因于缺 PID_NS），绝不允许降级为普通 `chroot` 继续运行！**
  4. `supervisor/cli.py` 提供 `start / status / stop / verify` 四个子命令，**默认强制 `--dry-run`**；未传入经 `T16` 签发的 `READY_FOR_P1` 门禁结果时拒绝任何实验连接动作（已启动实验的停止和回收不得被过期门禁阻止）。 本任务实现并用假传输测试 T07 引导适配器、R3 监测、T17 自检及 T20 的有界故障用例，不在真机临时拼接脚本。`lab` 仅可走不含 ADB 的独立入口，不能签发 device 门禁。
- **验收命令与判据**：
  1. 构建脚本退出码 `0`，`llvm-readelf -h` 确认设备端产物为 `ELF64` + `AArch64`，记录二进制 SHA-256 与第三方许可证清单。
  2. `python3 -m unittest discover -s tests -p "test_runtime_build.py" -v` 返回 `0`（验证 CLI dry-run、配置白名单审计、缺失 `CLONE_NEWPID`/硬限额/看门狗时的拒绝逻辑、首字节保护顺序、单进程白名单及无效门禁零传输，且真实 ADB 调用数 = 0）。
  3. **严禁因编译通过就把 `P1` 标为完成。**

---

### T11 · 独立 ARM64 Linux 实验环境隔离预演（真机必需，缺失仅可继续离线，不连手机）

- **前置条件**：`T10=PASS`
- **运行环境**：仅在当前本机**已现成可用、可丢弃**的 ARM64 Linux 容器/虚拟机中运行（**严禁连接手机、严禁启动守护进程改系统配置、严禁安装重型虚拟化软件**）
- **允许写入**：`artifacts/lab-p1/`（被 Git 忽略）、`docs/lab-rehearsal.md`、`TASKS.md`
- **执行动作与禁令**：
  1. 先做非侵入检查（例如 `docker info` 在 5 秒内是否已有运行中的 `linux/arm64` daemon）：
     - **若本机无现成运行中的可丢弃 ARM64 Linux 环境**：不要启动/安装 Docker Desktop 或新建 VM！直接在 `docs/lab-rehearsal.md` 如实记录检测命令与输出，在 `TASKS.md` 将 `T11` 标为 **`NO_LAB`**，然后正常继续 `T12`。
     - **若有现成可丢弃的 `linux/arm64` 容器环境**：在不挂载宿主敏感目录、不直通 USB 的临时容器中用 `T06` 的 `smoke_init` 预演 `T10` 的隔离流水线（验证容器内 `getpid()==1`、内外 namespace inode 不同、无宿主设备/网络泄漏、超时回收与 `R5` 日志生成）。 用小额独立子树验证计费与限制，验证单进程策略确实拒绝创建任务、验证断链回收；不具备同类限额、隔离或可执行环境时如实阻塞，禁止扩大宿主权限或使用特权容器。
  2. 无论 `T11` 结果是 `PASS` 还是 `NO_LAB`，`docs/lab-rehearsal.md` 首行必须写明：**“`lab` 预演不是 Android 真机 `P1` 验收证据。”**
- **验收命令与判据**：
  1. `test -f docs/lab-rehearsal.md` 返回 `0`。
  2. 若执行了 `lab` 预演：`artifacts/lab-p1/` 通过 `validate_evidence_dir` 校验；若无现成环境：`TASKS.md` 状态为 `NO_LAB` 且无任何系统环境改动。

---

### T12 · OpenHarmony 6 公开源码 ABI 与系统副作用基线对照

- **前置条件**：`T04=PASS` 且 `T06=PASS`
- **运行环境**：仅 Mac 离线/浅稀疏拉取（**严禁 `repo sync` 完整源码树；临时浅克隆总下载量 ≤ 200 MiB，完成后只清理本次临时子目录；ADB 调用数 = 0**）
- **允许写入**：`abi-analysis/openharmony-public-fixture.md`、`tests/openharmony_Check/`（可选最小公开 ABI 校验源码与构建脚本）、`tests/test_ohos_public_abi.py`、`artifacts/ohos-public/`（被 Git 忽略）、`TASKS.md`
- **执行动作与禁令**：
  1. 按 [`research/UPSTREAM.md`](research/UPSTREAM.md) 已固定的 commit，只对必要的单个文件或稀疏目录核对以下 7 个公开组件：`third_party_musl` (`50b8006bc2`)、`communication_ipc` (`aa4cde3ae6`)、`startup_init` (`970d25f5bd`)、`systemabilitymgr_samgr` (`b664566aea`)、`startup_appspawn` (`ed1d9b8520`)、`security_access_token` (`53287abcc1`)、`drivers_hdf_core` (`9bb86f79c7`)，同时对照 `HarmonyMac` 与 `anyhmos_xiaomi_sheng` 的公开内核补丁头文件。
  2. 用本机 NDK 工具链编译 1 个**不含任何闭源文件**的公开机制对照 ARM64 Linux ELF 样本（例如基于公开协议常量/头文件的最小动态或静态 fixture，用于给 `T13` 分析器做真实 ELF 结构测试；若尝试编译上游原仓代码因非 OHOS GN 构建树失败，保存准确命令、退出码和首个错误并标 `UPSTREAM_GN_NOT_BUILT`，严禁篡改上游结论）。
  3. 产出 `abi-analysis/openharmony-public-fixture.md`，首段加粗声明 **`OpenHarmony 公开源码 ≠ 商业 HarmonyOS NEXT / 6 用户态，本文件不得作为商业 P2/P3 证据`**，并完整包含三张实证表：
     - 表 1：公开样本 ELF 的 `llvm-readelf -h -l -d -r -s` 关键字段与 SHA-256（及 musl `PT_INTERP` 常见路径对照）；
     - 表 2：`startup_init`（`init.cfg`、`init_firststage.c`、`init_cgroup.c`、`appspawn.cfg`）中的所有全局副作用操作表（挂载、`/proc/sys` 写入、cgroup 挂载与 `pids` 控制器、`reboot`/watchdog、设备节点）；
     - 表 3：`communication_ipc` + `security_access_token` 与标准 Android `binderfs` 的 ioctl / 设备节点（`/dev/access_token_id`、`HMOS_BINDER_FEATURE_SET` 等）精确差异表。
- **验收命令与判据**：
  1. `python3 -m unittest discover -s tests -p "test_ohos_public_abi.py" -v` 返回 `0`（校验报告包含三张表、固定 commit 引用完整、非商业免责声明存在、样本 ELF 为合法 AArch64 ELF64 且 SHA-256 可复算）。
  2. `/tmp` 临时稀疏克隆目录已清理。

---

### T13 · 实现只读 ELF / RootFS 静态分析器 `elf_manifest.py` 与 Schema

- **前置条件**：`T06=PASS` 且 `T12=PASS`
- **运行环境**：仅 Mac 离线（**ADB 调用数 = 0**）
- **允许写入**：`tools/elf_manifest.py`、`abi-analysis/ROOTFS-MANIFEST.schema.json`、`tests/test_elf_manifest.py`、`TASKS.md`
- **执行动作与禁令**：
  1. 实现只读静态分析器 `tools/elf_manifest.py`（调用本机 NDK `llvm-readelf` 或纯 Python ELF64 解析器，**绝不执行被分析文件，绝不向手机传输任何文件**）与 JSON Schema `abi-analysis/ROOTFS-MANIFEST.schema.json`。
  2. 输出 JSON 必须包含确定性排序字段：`schema_version`、`source_kind`（`"PUBLIC_FIXTURE" | "COMMERCIAL_SAMPLE"`）、`input_root_hash`、每个文件的规范化 `/` 相对路径、字节大小、权限位、SHA-256、文件类型；对 ELF 文件提取：`elf_class`、`endianness`、`machine`、`elf_type`、`entry`、`pt_interp`、`load_segments`（含对齐与是否存在 `RWX`）、`dt_needed`、`soname`、`runpath_rpath`、`symbol_versions`、`tls_segment`、`reloc_summary`、`gnu_properties`、以及静态字符串/符号命中的敏感特征（`/dev/binder*`、`/dev/access_token*`、`/dev/hdf*`、`mount`、`reboot`、`init_module`、`ptrace`、`seccomp`、`/proc/sys`）；无法静态确定的项填 `"unknown"`。
  3. 安全硬限制（打开文件前拦截并报错退出）：拒绝指向输入根目录之外的符号链接逃逸、拒绝块/字符设备节点与 FIFO/socket、拒绝含 `..` 路径、拒绝单文件 `> 64 MiB` 或单次扫描总大小 `> 256 MiB`（可通过显式只读参数记录超限清单但不读入内存）。
  4. **本任务不得在仓库根目录生成伪造的 `ROOTFS-MANIFEST.json`（真实商业清单只能由 `T15` 在获得授权镜像后生成）。**
- **验收命令与判据**：
  1. `python3 -m unittest discover -s tests -p "test_elf_manifest.py" -v` 返回 `0`：
     - 对同一输入目录（含 `T06` 静态 ELF 与 `T12` 样本、动态库/有 `PT_INTERP`/多 `DT_NEEDED`/含 TLS/损坏非 ELF 合成样本）连续运行两次，输出的 JSON **字节级 100% 相同**；
     - 对越界软链、FIFO、超大小阈值、`..` 路径全部在读取前拒绝并返回非 0 退出码。

---

### T14 · 商业样本登记器（合成测试可做，真实登记需授权）

- **前置条件**：`T13=PASS` 即可做工具和合成测试。读取真实样本之前另须用户明确指定仓库外本地路径、合法来源、版本及允许的静态分析范围。真机执行、init 执行分别登记，默认不允许。
- **运行环境**：仅 Mac 离线（**ADB 调用数 = 0，联网下载数 = 0**）
- **允许写入**：`abi-analysis/input-register.json`（仅脱敏元数据）、`tools/register_sample.py`、`tests/test_register_sample.py`、`TASKS.md`
- **执行动作与禁令**：
  1. 实现 `tools/register_sample.py`，缺少授权或缺少有效本地路径时在打开样本前返回 `20 / BLOCKED_NO_AUTHORIZED_IMAGE`，不得创建成功记录。只接受指定的普通文件或目录，不跟随逃逸链接。按[候选评估](research/FIRMWARE-REVIEW.md)登记来源、供体型号/版本、输入类型、字节数、SHA-256、授权范围、可信摘要/签名验证状态；自算 SHA-256 不得标 `VERIFIED`。
     - `OTA`：仅分块哈希（块 ≤ 4 MiB，受 R1 约束）和有界归档目录预检；不解压、不挂载、不执行、不得整包读入。拒绝穿越、特殊节点、重复路径、异常尺寸、加密、校验冲突和不支持的格式；目录可读不代表 update.bin 可解析。仅有 OTA 可登记来源，但不能交给 T13。
     - `TREE`：已合法取得的同一供体最小只读文件树。按 T13 限额做路径检查及规范化清单摘要，记录每项来源及可追溯的提取过程。提取链可使用经审查的本地有界工具（如 `tools/extract_update_bin.py`）与只读 EROFS 展开，但登记器必须独立复算摘要；提取工具不得联网、不得执行组件、不得把自算 SHA-256 标为签名已验证。不能追溯、混合供体、校验矛盾即停。`EMULATOR` 只可登记为对照，不替代零售样本。
  2. **绝对禁止**：联网搜索或下载固件（含百度网盘/GitHub Release/镜像站）、扫描用户主目录寻找镜像、绕过加密/认证、或从任何手机分区提取镜像。
  3. 缺输入时按下方验收，将 T14/T15 记为 `BLOCKED`，保留登记器测试证据，继续 T16。仅有 OTA 且登记通过时将 T15 记为 `BLOCKED`，原因 `BLOCKED_NEED_EXTRACTED_TREE`；由用户提供有授权的文件树或另行审查提取流程后重做登记，不在本任务直接运行第三方工具。
- **验收命令与判据**：
  1. `python3 -m unittest discover -s tests -p "test_register_sample.py" -v` 返回 `0`。用合成文件验证未授权零读取、恶意归档拒绝、跨根链接拒绝、分块上限、摘要冲突、不同类型分流与登记文件脱敏；不得写入真实样本登记表。
  2. `python3 tools/register_sample.py --check` 不带路径和授权时返回 `20`；没有授权输入时不得把本任务标 `PASS`。
  3. 有授权才运行 `python3 tools/register_sample.py --check --input "$HOA_INPUT" --scope "$HOA_SCOPE" --kind "$HOA_KIND"`（参数来自用户确认的本地记录，不在日志展示路径）。仅成功登记、独立复算摘要一致且范围匹配时返回 `0`，记录类型和下一步。

---

### T15 · 商业 HarmonyOS 用户态离线静态分析（当前随 `T14` `BLOCKED`）

- **前置条件**：`T13,T14=PASS`，登记为可追溯、已授权静态分析的零售商业 `TREE`，复算摘要一致。只有 OTA、模拟器、超限文件树或无法安全读取时不执行，不生成空 manifest。
- **运行环境**：仅 Mac 离线（**严禁上传或执行任何商业二进制；ADB 调用数 = 0**）
- **允许写入**：`HARMONY-ABI.md`、`ROOTFS-MANIFEST.json`、`TASKS.md`
- **执行动作与禁令**：
  1. 仅对 `T14` 已登记的本地只读商业文件树（单文件 ≤ 64 MiB，整次 ≤ 256 MiB）运行 `tools/elf_manifest.py`，从 `init` 及最小无硬件依赖命令行工具沿配置文件与 `DT_NEEDED` 分别构建依赖闭包并列明缺项（严禁将整包商业镜像全部纳入最小 RootFS）。**未登记 `TREE` 前生成的仓库外工程清单不得作为本项结果，也不得复制成仓库根目录的 `ROOTFS-MANIFEST.json`。**
  2. 更新 `HARMONY-ABI.md` 与 `ROOTFS-MANIFEST.json`：逐项标出指令集、`PT_INTERP`、libc/musl 符号与 TLS、重定位、系统调用与 Binder/AccessToken/HDF ioctl、设备节点、proc/sysfs、cgroup 等依赖；商业实测证据标 `COMMERCIAL_SAMPLE`，公开源码背景标 `PUBLIC_REFERENCE`，未见证据标 `NOT_OBSERVED`。
- **验收命令与判据**：
  1. `ROOTFS-MANIFEST.json` 通过 `abi-analysis/ROOTFS-MANIFEST.schema.json` 校验，每个纳入文件 SHA-256 可复核，总扫描量 ≤ 256 MiB，另核对 T07 传输限制和 R2 总内存预算，未解析项禁止标可运行，且未产生任何 ADB 调用。

---

### T16 · 真机 `P1` 二次只读准入门禁检查

- **前置条件**：`T03,T09,T10=PASS`，`T11=PASS` 或 `NO_LAB`。`NO_LAB` 只能输出阻塞。若前置本身已明确阻塞，T16 记 `BLOCKED` 并引用上游原因，**不调用 ADB**，不得事先假定真机配置。
- **运行环境**：Mac + 只读 ADB（调用 `T03` 的 `tools/probe_host.py` 与 `T02` 的 `tools/preflight.py`，整次 `≤ 60 s`）
- **允许写入**：`artifacts/t16-gate/`（被 Git 忽略）、`docs/P1-GATE-VERDICT.md`、`TASKS.md`
- **执行动作与禁令**：
  1. **只允许只读探测！严禁建目录、传文件、挂载 tmpfs、写 cgroup、运行测试 ELF 或改任何手机状态！**
  2. 前置满足时运行一次 `python3 tools/probe_host.py --out artifacts/t16-gate/`，审查最新快照和 T07–T11 证据，逐项记录 `满足 / 不满足 / 未知` 与来源：
     - 唯一设备、Build ID 和配置可复核、T02 `STATIC_PASS`、宿主健康、R3 指标可读、无实验数据持久交换风险。`backing_dev` 空不能单独当作排除证据。
     - T11 实际 `PASS`；T07 有首字节前受保护的 RAM 接收方案；T10 有私有传播、最小权限、单进程禁派生及独立回收预演证据；不需更改 SELinux。确认 v1 memory + memsw 独立子树路径、计费范围和失败即停顺序；不得以根限额或空 v2 控制器冒充。按 T17 的 128 MiB 上限核算，不能预先宣称已在手机实测。
     - 以上全满足才记 `GATE_DECISION: READY_FOR_P1`、`T16=PASS`，写入绑定本次设备连接、内核、快照、策略及构建摘要的 `artifacts/t16-gate/<run-id>/gate.json`，**只解锁 T17 最小自检**。每次后续真机任务单独复核门禁、任务前置和运行预算；断连、重启、Build ID、策略或构建变化均使旧准入失效。
     - 拒绝或未知必须写 `GATE_DECISION: BLOCKED_<首因>` 和全部原因，例如 `BLOCKED_NO_LAB`、`BLOCKED_DEVICE_OFFLINE`、`BLOCKED_NO_RAM_BOOTSTRAP`、`BLOCKED_RESOURCE_CONTROL`、`BLOCKED_SWAP_UNKNOWN`、`BLOCKED_MONITORING`。仅当新采样确证关闭才报 `BLOCKED_NO_PID_NS`。此时不生成可用准入文件，不允许 `--force`，跳过真机链，继续离线任务。
- **验收命令与判据**：
  1. `test -s docs/P1-GATE-VERDICT.md` 返回 `0`；报告有 UTC、唯一决定、每项依据与缺口、快照 SHA-256、内核 Build ID（未采集项明确写 `NOT_RUN` 和原因）。报告存在不等于准入。
  2. 审计仅含白名单只读查询，无写入、挂载、配置更改或 guest 执行。`GATE_DECISION != READY_FOR_P1` 时所有真机实验调用数为 0。

---

## 3. 门禁通过后才允许解锁的真机实验链（当前全部 `BLOCKED`，严禁执行）

> **硬锁**：T16 未通过，不得做 T17–T20、T23、T26 真机实验。后续任务还须逐项核对前置。T18–T20、T23、T26 每次真机任务均先执行一次 T16 只读复核并单独保存结果；T19 每轮还要检查相同连接及 R2/R3，不复用旧会话。真机只允许 T10 已审计的入口，复用 T17 限定的临时 RAM 与专属 cgroup 范围；禁止即席拼装命令。失去监控立刻停止并核验清理。已有证据可按条件离线分析。

### T17 · 真机 RAM 接收与最小 PID/Mount 隔离骨架验证（当前 `BLOCKED`）

- **前置条件**：`T16=PASS (READY_FOR_P1)` 且 `T07/T08/T09/T10=PASS` 且 `T11=PASS`
- **运行环境**：真机 RAM（单轮 `≤ 30 s` + 回收 `≤ 10 s`；RootFS `≤ 32 MiB`，总内存硬限 `≤ 128 MiB`）
- **允许写入**：Mac 侧 `artifacts/t17-<run-id>/`、`TASKS.md`（手机侧仅限私有 mount namespace 内的 RAM tmpfs/memfd 与独立实验 cgroup 子目录，退出清零）
- **执行动作与禁令**：只用 T10 自检模式，**不执行 T06 或商业 ELF**。分两道检查，任一步失败立即回收，禁止传下一段数据：
  1. 首个上传字节前，用设备已有受信能力建立限时回收、隔离内存接收路径和本轮独立小额 v1 子树；核查 memory、memsw 双限额读回及成员，运行 T08 `check_admission`。无法建立即停，不许先把 launcher 送去再补保护。
  2. 只收经审查的 T10 组件，核验哈希并自检。验证受限小额分配与释放有计费，检查传播已私有、无宿主设备/网络泄漏、禁派生策略生效；从外侧核对同一过程的宿主 PID（不为 1）、`NSpid` 末项 1、`mnt/pid/ipc/net/uts` inode 均与宿主 PID 1 不同。
- **验收命令与判据**：保存内外 PID、namespace、限额及实际计费、权限和回收记录，`R1–R5` 全部 `PASS`，前后 Android `system_server` PID、挂载表、`SELinux=Enforcing`、ADB 心跳零异常；任一失败立即冻结后续真机任务。

### T18 · 真机单次开源 ARM64 ELF 冒烟测试（当前 `BLOCKED`）

- **前置条件**：`T17=PASS`
- **运行环境**：真机 RAM（单轮 `≤ 30 s` + 回收 `≤ 10 s`）
- **允许写入**：Mac 侧 `artifacts/t18-<run-id>/`、`TASKS.md`
- **执行动作与禁令**：重新创建与 T17 相同的隔离环境，由新 PID 1 直接 exec `T06` 静态 `smoke_init`，采集容器内 `stdout`/`stderr`、精确返回码 `0`、耗时与峰值内存。
- **验收命令与判据**：`stdout` 首行精确为 `HOA_SMOKE_OK pid=1 ppid=0`，且与 T17 内外 PID 观测一致、`stderr` 含 `HOA_SMOKE_STDERR_OK`、`exit_code == 0`、`R1–R5` 全部 `PASS`，审计无实验 UFS 落盘操作、零残留，不声称 Android 后台零写入。

### T19 · `P1` 连续 20 次启动/停止稳定性与零残留测试（当前 `BLOCKED`）

- **前置条件**：`T18=PASS`
- **运行环境**：真机 RAM（每轮 `≤ 30 s` + 回收 `≤ 10 s`，20 轮总计 `≤ 20 min`）
- **允许写入**：Mac 侧 `artifacts/t19-round-01..20/`、`TASKS.md`
- **执行动作与禁令**：使用 20 个不同 `run-id` 连续执行 20 轮完整创建 → 执行 `T18` → 停止 → `R4` 回收核验。任一轮失败立即停止，严禁删日志或盲目重跑凑数。
- **验收命令与判据**：**`20/20` 全部 `PASS`**（`19/20` 判 `FAIL`）；第 20 轮结束后宿主进程、挂载、namespace、cgroup、FD 零残留，ADB 心跳全程无中断。

### T20 · `P1` 故障注入与看门狗自动回收验证（当前 `BLOCKED`）

- **前置条件**：`T19=PASS`
- **运行环境**：真机 RAM（每项注入单轮 `≤ 30 s` + 回收 `≤ 10 s`）
- **允许写入**：Mac 侧 `artifacts/t20-<case>/`、`TASKS.md`
- **执行动作与禁令**：依次测试 6 类故障：死循环超时、在更小的独立 guest 子组触发本组限额（固定分配上限、保留看门狗余量，禁止耗尽宿主）、传输流截断、SHA-256 校验错误、主动 `stop` 终止、模拟客户端断连由设备本地看门狗自毁。严禁通过杀 Android 进程或重启手机恢复。
- **验收命令与判据**：6 类注入均按预期拒绝或超时强杀并在 `≤ 10 s` 内完成 `R4` 零残留清理，宿主保持在线。

### T21 · 生成 `P1` 资源监控与宿主在线验收报告（当前 `BLOCKED`）

- **前置条件**：`T19=PASS` 且 `T20=PASS`
- **运行环境**：仅 Mac 离线汇总（**ADB 调用数 = 0**）
- **允许写入**：`docs/P1-RESULTS.md`、`TASKS.md`
- **执行动作与禁令**：汇总 `T17–T20` 全部 `R5` 证据包，核验 每轮实际 ≤ 128 MiB 的硬限额证据（2 GiB 是总预算上界，不是已测试容量）、峰值 RSS/PSS/swap、温度、LMKD 零异常、前后宿主快照无变化，如实声明共享内核边界与 zram 限制。
- **验收命令与判据**：`docs/P1-RESULTS.md` 中所有数据均可追溯到具体 `artifacts/` 文件与 SHA-256；若无法证明总内存硬限实际生效，必须判 `P1_BLOCKED_RESOURCE_CONTROL`。

### T22 · 真实商业鸿蒙最小 ELF 候选锁定（当前 `BLOCKED`）

- **前置条件**：`T15=PASS`、`T21=PASS`、`T16` 当次复核仍 `PASS`，**且 `T14` 登记中用户明确授权允许真机 RAM 执行**
- **运行环境**：仅 Mac 离线筛选（**ADB 调用数 = 0**）
- **允许写入**：`abi-analysis/commercial-candidate.json`、`TASKS.md`
- **执行动作与禁令**：只接受来源与完整性已核实、真机执行授权覆盖整个依赖闭包的零售样本。模拟器及跨版本拼库一律拒绝。从 `T15` 的 `ROOTFS-MANIFEST.json` 中挑选 1 个依赖最少、不触碰 TEE/KeyMint/支付/认证/GPU/重启/物理块设备/宿主网络的真实商业 ARM64 原生程序，锁定其自身、`PT_INTERP` 与全部 `DT_NEEDED` 库的 SHA-256 闭包。若无安全候选则输出 `NO_SAFE_CANDIDATE` 并停止。
- **验收命令与判据**：`commercial-candidate.json` 中所有文件哈希与 `ROOTFS-MANIFEST.json` 100% 匹配，总大小满足内存预算，敏感能力命中数为 0。

### T23 · `P3` 首个真实商业鸿蒙原生 ELF 单次执行（当前 `BLOCKED`）

- **前置条件**：`T22=PASS`、`T21=PASS`、`T16=PASS`，复核样本授权、SHA-256、实际预算及单进程策略；需多任务而无验证过的数量硬限时阻塞。
- **运行环境**：真机 RAM（单次 `≤ 60 s` + 回收 `≤ 10 s`；**只运行 1 次**）
- **允许写入**：Mac 侧 `artifacts/t23-<run-id>/`、`docs/P3-RESULTS.md`、`TASKS.md`
- **执行动作与禁令**：在 `T17–T20` 已验证的私有 RAM 容器中加载 `T22` 锁定的最小商业文件闭包并执行 1 次；默认不挂载任何宿主 Binder/AccessToken/HDF/GPU/网络。**严禁修改二进制签名、严禁 `LD_PRELOAD` 伪造返回值、严禁用 OpenHarmony 编译产物顶替。**
- **验收命令与判据**：
  - 若内核接受 ELF、商业动态链接器与依赖库成功装载、程序进入目标逻辑并正常退出且 `R1–R5` 全过，记 `P3_PASS_COMMERCIAL_NATIVE_ELF`；
  - 若报缺库、`SIGSYS`/`SIGSEGV`、缺 ioctl 或权限拒绝，完整保存二进制 SHA-256、退出码/信号、linker 日志与 `R4` 干净回收证据，如实记为准确的失败证据并转 `T24`。

### T24 · `P3` 失败根因归类与最小用户态适配设计（仅当 `T23=FAIL` 时执行）

- **前置条件**：`T23=FAIL`（若 `T23` 未运行或已 `PASS`，本任务保持 `NOT_RUN`）
- **运行环境**：仅 Mac 离线分析（**禁止直接在真机盲目重试**）
- **允许写入**：`docs/P3-FAILURE-ANALYSIS.md`、`TASKS.md`
- **执行动作与禁令**：按 `ELF Header / PT_INTERP / musl & TLS & Reloc / Syscall / Page Size / Binder & AccessToken / proc-sysfs / SELinux` 分桶定位首个阻塞点，区分“纯用户态最小配置可修”与“必须改内核（`KERNEL_REQUIRED`）或涉及商业认证（`AUTH_REQUIRED`）”。属于后两者立即永久停止真机重试。
- **验收命令与判据**：每个失败点附首个报错原文、对应样本 SHA-256、内核/源码证据与明确“做什么/不做什么”。

### T25 · 商业鸿蒙 `init` 全局副作用静态安全审计（当前 `BLOCKED`）

- **前置条件**：`T15=PASS` 且 `T21=PASS`
- **运行环境**：仅 Mac 离线静态审计（**严禁执行 `init`；ADB 调用数 = 0**）
- **允许写入**：`docs/INIT-AUDIT.md`、`TASKS.md`
- **执行动作与禁令**：对商业 `/system/bin/init`（或 `/init`）及其全部 `.cfg` 配置闭包做静态审计，逐条列出所有 `mount/umount`、`cgroup`、`/proc/sys`、设备节点、Binder/socket、系统属性、SELinux/restorecon、watchdog、`reboot`/power、TEE/KeyMint 操作，划分为 `NAMESPACE_SAFE`、`HOST_DANGEROUS`、`UNKNOWN` 三类。只要存在任何未被隔离机制硬拦截的 `HOST_DANGEROUS` 或 `UNKNOWN` 项，结论固定为 `INIT_UNSAFE` 并阻塞 `T26`。
- **验收命令与判据**：`docs/INIT-AUDIT.md` 每条操作均有相对路径、SHA-256 与配置行号或反汇编偏移，最终给出明确的 `INIT_SAFE_FOR_SANDBOX` 或 `INIT_UNSAFE`。

### T26 · `P4` 受限 Namespace 内尝试启动商业鸿蒙 `init`（当前默认 `BLOCKED`）

- **前置条件**：`T25=PASS (INIT_SAFE_FOR_SANDBOX)`、`T23=PASS`、`T16=PASS`、明确 init 执行授权和多任务数量硬限实证；任一缺失均 `BLOCKED`。
- **运行环境**：真机 RAM（单次 `≤ 120 s` + 回收 `≤ 10 s`；总内存硬限 `≤ 2 GiB`）
- **允许写入**：Mac 侧 `artifacts/t26-<run-id>/`、`docs/P4-INIT-RESULTS.md`、`TASKS.md`
- **执行动作与禁令**：仅在裁剪并遮蔽危险服务后的私有 RAM RootFS + 独立 PID/Mount/IPC/Net Namespace + seccomp 拦截器下启动商业 `init`；不暴露宿主 Binder、物理设备、网络、电源/重启或 TEE/KeyMint。**严禁仅凭返回码 `0`（非 PID 1 时公开 `init` 也可能返回 `0`）判定成功！**
- **验收命令与判据**：真实容器 PID 1 运行并采集完整启动阶段日志，输出 7 张清单：启动成功服务、启动失败服务、缺失内核接口、缺失设备节点、闭源依赖、权限限制、下一阶段方案，且 `R1–R5` 全部干净回收。

---

## 4. 收尾路线与 Phase 1 最终交付审计（`T27–T28`，按前置执行）

### T27 · `P5` 核心服务依赖图与下一阶段技术路线

- **前置条件**：`T04,T12=PASS`，且 T16 已有结论、当前可执行的实验链已结束或明确阻塞。
- **运行环境**：仅 Mac 离线（**ADB 调用数 = 0**）
- **允许写入**：`docs/NEXT-ROADMAP.md`、`TASKS.md`
- **执行动作与禁令**：
  1. 编写 `docs/NEXT-ROADMAP.md`，梳理 `SAMgr`、`AppSpawn`、`Foundation`、`RenderService`、`SceneBoard`、Android `Surface`/`AHardwareBuffer` 图形桥接、触摸输入桥接、Adreno 750 GPU 加速（Turnip/Vulkan vs Android 宿主桥接）、HAP 原生应用运行的前置依赖图。
  2. 每个模块必须标注证据来源级别：`PUBLIC_SOURCE` / `COMMERCIAL_OBSERVED` / `NOT_OBSERVED` / `BLOCKED`，以及所需内核接口（`CONFIG_PID_NS`、`CONFIG_CGROUP_PIDS`、独立 `binderfs` + `access_token_id` 等）、安全风险和准入门禁。
  3. 先列实际首个阻塞、缺失证据和最小解除动作。PID_NS 已在复查中开启，不默认要求换核；无 lab、RAM 引导、资源限制、样本或授权时分别列出。未过 P4 只写依赖和缺口，禁止 UI/桌面编码。需要内核改动时仅允许离线设计和编译验证。
- **验收命令与判据**：
  1. `test -f docs/NEXT-ROADMAP.md` 返回 `0`，覆盖上述全部 9 个子模块且包含明确的阶段门禁顺序与当前阻塞解除条件。

---

### T28 · Phase 1 最终交付审计与会话交接报告

- **前置条件**：`T01–T13` 各项已有结果或已注明上游阻塞、T16 已决或有明确前置阻塞、`T27=PASS`，其余可执行任务已结束。不得以本项替代缺失实验。
- **运行环境**：仅 Mac 离线（**ADB 调用数 = 0**）
- **允许写入**：`docs/PHASE1-ACCEPTANCE.md`、`TASKS.md`、`README.md`
- **执行动作与禁令**：
  1. 对照原始需求第 10 节的 **9 项最终交付物**，在 `docs/PHASE1-ACCEPTANCE.md` 逐项给出精确状态（`PASS` / `FAIL` / `BLOCKED` / `NOT_RUN`）、证据文件路径与 SHA-256：
     1) 可复现的 RAM Runtime（分别列出构建、lab 和 T17–T21 真机证据；T02 静态通过和 T16 准入均不等于真机已跑通）；
     2) 自动启停清理工具（离线单测与 T19/T20 实际回收分列）；
     3) 真机环境能力报告（[`HOST-CAPABILITIES.md`](HOST-CAPABILITIES.md) + `T02/T03/T16`）；
     4) 商业鸿蒙 ABI 分析报告或明确的镜像缺失说明（[`HARMONY-ABI.md`](HARMONY-ABI.md) + `T12/T13/T14/T15`）；
     5) 最小 ARM64 ELF 执行测试（必须有 T18 的 device 证据；T06 构建、T11 lab 仅作补充）；
     6) 商业鸿蒙 ELF 实际执行结果或准确阻塞/失败证据（`T23` 状态）；
     7) 完整实验日志及资源报告（T21 和实际运行的 R5 证据，不能拿 T08/T09 模拟数据替代）；
     8) 未修改任何物理分区的操作审计记录（核查全部采集和实验操作记录与代码库无写块设备/fastboot 调用）；
     9) 下一阶段技术路线（`docs/NEXT-ROADMAP.md`）。
  2. 运行全量离线单元测试与仓库清洁度扫描：确认无未忽略的闭源二进制、无真实设备序列号泄露、无硬编码 `transport_id:3`、无危险刷机命令。
  3. 更新 `TASKS.md` 顶部里程碑、实际阻塞和下一项；审计完成即停。仅有 `T28=PASS` 只代表报告合格，不代表 Phase 1 全部成功。
- **验收命令与判据**：
  1. `python3 -m unittest discover -s tests -v` 全部返回 `0`。
  2. `test -f docs/PHASE1-ACCEPTANCE.md` 且 9 项交付物无遗漏、无夸大（凡 `BLOCKED` 项均原样保留 `BLOCKED`）。
  3. `git status --short` 中无任何商业固件、闭源二进制或私人敏感日志。

---

## 5. 里程碑判定速查表（防止错误宣称成功）

| 里程碑 | 唯一允许判 `PASS` 的条件 | 严禁推出的错误结论 | 当前基线状态 |
|---|---|---|---|
| **P0** | 只读快照与宿主报告齐全；自动化另按 T02–T04 验收 | 不能推出隔离可用或绝对零磁盘写入 | **人工只读复查完成，PID_NS/USER_NS 已启用，工具未执行** |
| **P1** | `T16–T21` 全部 `PASS`，含真机独立 PID 1、20/20、故障回收、资源证据 | 编译、单测、lab 或 chroot 不能代替真机 | **未运行；待实现、预演和 T16** |
| **P2** | `T14–T15` 对合法授权商业镜像完成离线静态分析并产出 `ROOTFS-MANIFEST.json` | 不能把 `T12` 的 OpenHarmony 公开源码结果当成商业 HarmonyOS ABI | **`BLOCKED_NO_AUTHORIZED_IMAGE`** |
| **P3** | `T23` 在真机隔离环境真实装载并执行商业原生 ARM64 ELF 成功 | 不能用 `T06` 静态 ELF、`T12` 公开样本或伪造返回值代替 | **`BLOCKED`（依赖 P1 + P2）** |
| **P4** | `T25` 静态审计安全且 `T26` 拿到容器内真实 PID 1 的商业 `init` 阶段日志 | 不能凭进程返回 `0`、`--second-stage` 不崩或无隔离运行宣称成功 | **`BLOCKED`（依赖 P3 + T25 + 授权及硬限制）** |
| **P5** | `T27` 基于真实观测与阻塞证据完成依赖图与门禁路线 | 不能跳过 `P1–P4` 提前写桌面 UI / GPU / HAP 业务代码 | **待 `T27` 执行** |

---

## 6. 当前推荐给执行模型的精确执行队列

**从 T01 开始，一次一项。** 按下面的分支判断，不按上次报告预填本轮结果：

1. T01 → T02（新旧双快照）→ T03（只读）→ T04–T10 → T11（无可用环境记 `NO_LAB`）→ T12–T13。遇阻仍可做独立离线项。
2. T14 先做工具。无授权输入则跳过真实登记及 T15；只有 OTA 则登记后等待可追溯文件树；有授权文件树才执行 T15。
3. T16 与商业样本无关。只读准入失败则禁止真机实验；通过且 T11 已实际通过，才按 T17 → T18 → T19 → T20 → T21 顺序验证。逐项复核，失败即停该分支。
4. P1 与商业 P2 均通过并有执行授权，才选 T22/T23；T23 失败只转 T24 离线分析。商业 init 必须另过 T25、安全限制和授权，且 T23 成功后才允许 T26。
5. T27 → T28 按前置收尾。若连收尾前置都不足，只更新 TASKS 中的实际阻塞和下一步后停止。
