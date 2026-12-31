# Phase 1 最终交付审计与会话交接（`T28`）

**UTC**：2026-12-13T02:27Z（本地 CST 2026-12-13 10:27）
**运行环境**：仅 Mac 离线，**ADB 调用 0 次**
**审计结论：`T28=PASS`（仅代表本报告合格）；Phase 1 未全部成功。9 项交付物中 4 项 `PASS`、5 项 `BLOCKED`。**

本报告不替代任何缺失实验。`fixture`、`lab`、`device` 三类证据严格分列；编译通过、单测通过、lab 预演、只读门禁均不得写成真机已跑通。所有 `BLOCKED` 项保持 `BLOCKED`，不转成 `FAIL` 或 `PASS`。

> **R12 后续说明（2026-12-13）**：Phase 1 结束后，用户另行授权在 Mac 的 ARM64 Lima VM 中执行 L53 商业 `sh`/`init`（`LAB_ONLY_NOT_DEVICE_EVIDENCE`）。本报告的真机 P3/P4 `BLOCKED` 结论不变；lab-only 执行不得升级为 device 证据。

---

## 0. 九项交付物总表

| # | 交付物 | 状态 | 结论边界 |
|---:|---|---|---|
| 1 | 可复现的 RAM Runtime | **`BLOCKED`** | 构建 `PASS`、lab `PASS`；`T17–T21` 真机证据 0 条 |
| 2 | 自动启停清理工具 | **`BLOCKED`** | 离线工具与单测 `PASS`；`T19/T20` 实际回收 `BLOCKED` |
| 3 | 真机环境能力报告 | **`PASS`** | 报告与只读快照存在；`T16` 准入仍 `BLOCKED` |
| 4 | 商业鸿蒙 ABI 分析报告 | **`PASS`** | 仅 `STATIC_ANALYSIS_ONLY`；签名 `NOT_VERIFIED`，未执行 |
| 5 | 最小 ARM64 ELF 执行测试 | **`BLOCKED`** | `T06` 仅构建、`T11` 仅 lab；`T18` 无 device 证据 |
| 6 | 商业鸿蒙 ELF 实际执行结果 | **`BLOCKED`** | `T23` 未运行；无“失败证据”可报 |
| 7 | 完整实验日志及资源报告 | **`BLOCKED`** | `T21` 未运行；`T08/T09` 是纯函数/模拟，不得替代 |
| 8 | 未修改物理分区的操作审计 | **`PASS`** | 审计范围限于代码、命令记录与只读快照；不证明 Android 后台零写入 |
| 9 | 下一阶段技术路线 | **`PASS`** | `T27` 路线图合格，不代表 P5 功能已实现 |

---

## 1. 审计口径与证据等级

- **`device`**：只有真机执行的 R5 证据包才算。当前为 **0**。
- **`lab`**：`T11` 的 Lima ARM64 VM 结果，标 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，不能替代 `device`。
- **`BUILD_ONLY` / 离线静态**：`T06`、`T10`、`T12`、`T13`、`T15`、`T27` 属于此类；只证明构建、解析或设计。
- **`COMMERCIAL_SAMPLE`**：`T15` 的 `ROOTFS-MANIFEST.json` 来源为已登记 `L53` TREE；自算 SHA-256 不是签名验证。
- 本报告引用的 `artifacts/` 均被 Git 忽略；其中的 `hoa-launcher`、`smoke_init` 是开源构建产物，不是商业闭源二进制。

---

## 2. 逐项审计

### 2.1 可复现的 RAM Runtime — `BLOCKED`

| 子项 | 状态 | 证据 |
|---|---|---|
| 构建 | `PASS`（`BUILD_ONLY`） | [`artifacts/runtime/hoa-launcher`](../artifacts/runtime/hoa-launcher)，2,164,304 B，SHA-256 `42bf5f3f4da1e49e85e3ab3a9a010dc1163f74595dba8ad01d02e0d5e69aa0c8`；[`runtime/runtime.json`](../runtime/runtime.json) `4e2cac62…bbf7bb3f` |
| lab 预演 | `PASS`（`lab`） | [`docs/lab-rehearsal.md`](lab-rehearsal.md) `50e09268…deb8ceb`；[`artifacts/lab-p1/summary.json`](../artifacts/lab-p1/summary.json) `ac533b16…ee0022`；6 场景全部 `LAB_PASS`、`adb_calls=0` |
| 真机 `T17–T21` | `BLOCKED` | `T16=BLOCKED_MONITORING`，未签发 `READY_FOR_P1`；真机 R5 证据包 **0** 份 |

- 构建链：`launcher/launcher.c`（`e8ab456f…f9046a11`）、`runtime/watchdog.c`（`0c8b4d06…59ede2e8`）、`isolation/pipeline.h`（`39785abc…ae066d9`）、`launcher/build_launcher.py`（`ecac497d…11b0b82`）。
- lab 只证明 Linux 6.8 / cgroup v1 / 无 SELinux 环境中的路径；**不是** Android 宿主，也**不是** `T17` 的独立 PID 1 真机验收。
- 结论：`BLOCKED`，不得因构建或 lab 通过而改判 `PASS`。

### 2.2 自动启停清理工具 — `BLOCKED`

| 子项 | 状态 | 证据 |
|---|---|---|
| 离线工具与单测 | `PASS` | [`supervisor/state_machine.py`](../supervisor/state_machine.py) `425b576d…fe2e577`；[`supervisor/evidence.py`](../supervisor/evidence.py) `39b59543…fadf4a2`；[`supervisor/cli.py`](../supervisor/cli.py) `305bc5f3…42250e`；[`runtime/watchdog.c`](../runtime/watchdog.c) `0c8b4d06…59ede2e8`；[`tests/test_supervisor.py`](../tests/test_supervisor.py) `880452dc…a691e170`，11 项场景 |
| `T19` 连续 20 次 | `BLOCKED` | 依赖 `T18` 与真机门禁；无 20/20 记录 |
| `T20` 故障注入回收 | `BLOCKED` | 依赖 `T19`；无 6 类注入的 device R4 证据 |

- 离线部分固定 `preflight → prepare → run → stop → verify_cleanup → report`，按句柄清理、异常必进 `stop/verify`、`TRANSPORT_LOST` 不等于 guest 退出；这些是 Fake Transport 单测，不是 ADB 实机。
- `T11` 的断链回收与 128 MiB 子树 OOM 属 `lab`，不能写成 `T20` 已完成。
- 结论：工具本身可复现，但“自动启停清理”作为交付物需要真机回收证据，故整体 `BLOCKED`。

### 2.3 真机环境能力报告 — `PASS`

| 证据 | SHA-256 / 说明 |
|---|---|
| [`HOST-CAPABILITIES.md`](../HOST-CAPABILITIES.md) | `225e3191e6260cd0c13f4c7fdc8d475bba0bd6b8b215785212f545825bef332d` |
| [`research/evidence/p0-20261212.txt`](../research/evidence/p0-20261212.txt) | `058df015…fa2eab`（旧内核反例，`NO_PID_NS`） |
| [`research/evidence/p0-20261212-recheck.txt`](../research/evidence/p0-20261212-recheck.txt) | `59fa4923…7abd1f`（`PID_NS/USER_NS=y`，`CGROUP_PIDS` 仍关） |
| [`docs/P1-GATE-VERDICT.md`](P1-GATE-VERDICT.md) | `fa3e2eab…66cf3f4`（`BLOCKED_MONITORING`） |
| `T16` 快照 | [`artifacts/t16-gate/p0-20261213T015308Z.txt`](../artifacts/t16-gate/p0-20261213T015308Z.txt) `097aa9d6…d1fe21fc` |
| `T02` 工具 | [`tools/preflight.py`](../tools/preflight.py) `8b5b317f…867bd793`；11 项单测 |
| `T03` 工具 | [`tools/probe_host.py`](../tools/probe_host.py) `b64a6498…edf8f0206a`；8 项 Mock 单测 + 1 次白名单只读采集 |

- 报告覆盖 Mac、SoC、内核 Build ID、页大小、SELinux、Root、namespace、cgroup、swap、Binder、GPU/输入未观测项。
- 注意：[`HOST-CAPABILITIES.md`](../HOST-CAPABILITIES.md) 顶部“`T16` 未执行”是 T16 之前的状态行；当前事实以 [`docs/P1-GATE-VERDICT.md`](P1-GATE-VERDICT.md) 与 `T16` 快照为准。
- 报告合格不等于准入：`T16` 仍为 `BLOCKED_MONITORING`，`READY_FOR_P1` 未生成。

### 2.4 商业鸿蒙 ABI 分析报告 — `PASS`

| 证据 | SHA-256 / 说明 |
|---|---|
| [`HARMONY-ABI.md`](../HARMONY-ABI.md) | `564ace143ebad906061759e661a6fd84d895ee25bf04c8439b8d536d9623615f` |
| [`ROOTFS-MANIFEST.json`](../ROOTFS-MANIFEST.json) | `b3972f14b2f27b710bf1910a459a03a69ce6e48e823443ea70198e3d01f32070`；19 文件、7,683,896 B、`COMMERCIAL_SAMPLE` |
| [`abi-analysis/input-register.json`](../abi-analysis/input-register.json) | `040646e2…6880112b`；`STATIC_ANALYSIS_ONLY`、`NOT_VERIFIED` |
| [`abi-analysis/openharmony-public-fixture.md`](../abi-analysis/openharmony-public-fixture.md) | `aeed72c9…0e76e2e57a`；公开源码对照，**非商业证据** |

- `T14` 已登记 `L53` TREE 与 OTA；`T15` 完成清单、Schema 0 错误、19/19 SHA-256 复算一致。
- 未验证华为签名，未解析完整 SELinux/SA，未执行任何商业 ELF；`L53` 的 19 文件闭包只覆盖 `init`/`sh` 启动依赖。
- 结论：报告与清单 `PASS`（静态范围）；P3/P4 仍 `BLOCKED`。

### 2.5 最小 ARM64 ELF 执行测试 — `BLOCKED`

| 子项 | 状态 | 证据 |
|---|---|---|
| `T06` 开源静态 ELF 构建 | `PASS`（`BUILD_ONLY`） | [`artifacts/smoke/smoke_init`](../artifacts/smoke/smoke_init)，2,168 B，SHA-256 `2d3288ee995cc7258be9bbdbd886bbf664100e58f6b67f68354539b3601d81d2`；`ELF64/AArch64/EXEC`，无 `PT_INTERP`/`DT_NEEDED`/`RWE` |
| `T11` lab 执行 | `PASS`（`lab`） | `stdout=HOA_SMOKE_OK pid=1 ppid=0`、退出码 `0`、128 MiB 子树 OOM 场景通过；见 [`docs/lab-rehearsal.md`](lab-rehearsal.md) |
| `T18` 真机单次执行 | `BLOCKED` | 依赖 `T17`；无 device 的 `stdout`/`stderr`/退出码/R5 |

- 这是本项最关键的分界：`T06` 的字节与 ELF 结构可复现，`T11` 的 lab 行为可复现，但**没有一次 Android 真机执行**。
- 结论：`BLOCKED`，不得把 lab 写成 `T18=PASS`。

### 2.6 商业鸿蒙 ELF 实际执行结果 — `BLOCKED`

- `T23` 状态为 `BLOCKED`：`T22` 未运行、`T21` 未运行、`T16` 未准入、执行授权未给出。
- 因此本项既没有成功结果，也没有“真实失败证据”；不得把“未运行”写成 `FAIL`，也不得用 `T06`/`T12` 样本顶替。
- 唯一可引用的商业证据是 `T15` 的静态清单与 [`HARMONY-ABI.md`](../HARMONY-ABI.md)；它们不证明动态装载、系统调用或 ioctl 成功。

### 2.7 完整实验日志及资源报告 — `BLOCKED`

- `T21` 依赖 `T19/T20`，当前 `BLOCKED`；不存在 `docs/P1-RESULTS.md`，也没有 20 轮 R5 资源汇总。
- [`supervisor/budget.py`](../supervisor/budget.py) `8d18daca…c70cf91` 与 [`supervisor/state_machine.py`](../supervisor/state_machine.py) `425b576d…fe2e577` 是纯函数/模拟验证，**不能**替代实际运行的 R5 数据。
- `T11` 的 lab 资源数据只覆盖 lab，不作为真机资源报告。
- 结论：`BLOCKED`。

### 2.8 未修改物理分区的操作审计 — `PASS`（审计范围）

| 检查 | 结果 | 证据 |
|---|---|---|
| 代码中的块设备/刷机调用 | 未发现写入或刷写调用；仅 `preflight.py` 拒绝读取 `/dev/block/*`，测试含检测字符串 | [`artifacts/t28-acceptance/dangerous-code-scan.txt`](../artifacts/t28-acceptance/dangerous-code-scan.txt) |
| shell 脚本 | 仓库内无 `.sh`/`.bash`/`.zsh` 脚本 | `find` 结果为空 |
| `T16` 设备操作 | 7 次白名单只读查询；写入/挂载/guest 执行/SELinux 修改均为 `0` | [`docs/P1-GATE-VERDICT.md`](P1-GATE-VERDICT.md) §6 |
| 固件获取/静态分析 | 仅 Mac 离线：下载、解压、哈希、EROFS 只读检查；未接触手机分区 | [`research/FIRMWARE-ACQUISITION.md`](../research/FIRMWARE-ACQUISITION.md) |
| 历史设备操作 | 仅只读快照与 Root 只读查询；无 `fastboot`/`kexec`/`reboot`/`adb push`/块设备命令 | `research/evidence/p0-*.txt`、`TASKS.md` 日志 |

- 边界：本项只审计“仓库内代码与已记录命令没有物理分区修改”，**不证明** Android 后台、厂商日志或崩溃转储绝对零写入。
- 结论：`PASS`（审计范围），不是“零磁盘写入”的绝对保证。

### 2.9 下一阶段技术路线 — `PASS`

- [`docs/NEXT-ROADMAP.md`](NEXT-ROADMAP.md)，27,203 B，SHA-256 `aa7703c15cb513c08e5a21a7192bd8ed70a4b2f2f22e3d0c5983098ab1fca3f5`。
- 覆盖 9 个模块、`G0`–`G7` 门禁顺序、当前首个阻塞与最小解除动作；ADB 0 次、商业执行 0 次、未写 UI/桌面代码。
- `T27=PASS` 仅代表路线图合格，不代表 P5 功能完成。

---

## 3. 里程碑与任务状态

| 里程碑 | 状态 | 依据 / 缺口 |
|---|---|---|
| **P0** | `PASS`（报告） | 新旧只读快照、macOS 工具、内核差异与 `T02–T04` 验收齐全 |
| **P1** | `BLOCKED` | `T16=BLOCKED_MONITORING`；`T17–T21` 全部未运行，无真机 PID 1、20/20、故障回收或资源证据 |
| **P2** | `PASS`（仅静态分析） | `T14/T15` 完成 `L53` 登记、清单与分析；签名 `NOT_VERIFIED`，执行未授权 |
| **P3** | `BLOCKED` | 依赖 P1 + `T22` + 执行授权；`T23` 未运行 |
| **P4** | `BLOCKED` | 依赖 P3 + `T25` + init 授权 + 多任务硬限；`T25/T26` 未运行 |
| **P5** | `PASS`（仅路线图） | `T27` 完成；未写 UI/桌面/GPU/HAP 业务代码 |

任务层：`T01–T15` 已有结果；`T16=BLOCKED`；`T17–T20`、`T23`、`T26` 真机链 `BLOCKED`；`T21`、`T22`、`T25` 因上游依赖 `BLOCKED`；`T24` 仅当 `T23=FAIL` 触发，保持 `NOT_RUN`；`T27=PASS`；`T28=PASS`（仅报告）。

`T16` 的五个未满足点必须保留：R3 温度/LMKD/cgroup 用量、独立 v1 子树限额、swap 回写口径、无 PTY/设备端超时/`ksu` 挂载权限、`CGROUP_PIDS` 关闭。`PID_NS/USER_NS` 已开启，但未创建 guest PID 1。

---

## 4. 全量测试与清洁度扫描

| 检查 | 命令 | 结果 |
|---|---|---|
| 全量离线单测 | `python3 -m unittest discover -s tests -v` | `Ran 242 tests`、`OK`、退出码 `0`；原始输出 [`artifacts/t28-acceptance/unittest.txt`](../artifacts/t28-acceptance/unittest.txt) |
| Git 状态 | `git status --short --untracked-files=all` | 65 项，全部为文本/JSON/CSV/C/Python 文档；无商业固件、无闭源二进制、无私有日志；原始输出 [`artifacts/t28-acceptance/git-status.txt`](../artifacts/t28-acceptance/git-status.txt) |
| 文件类型 | `file` 逐项 | 无 ELF/Zip/Mach-O/PE 等二进制；见 [`artifacts/t28-acceptance/file-types.txt`](../artifacts/t28-acceptance/file-types.txt) |
| 硬编码 `transport_id:3` | 代码扫描 | 工具动态解析 `transport_id`，无硬编码命中；见 [`artifacts/t28-acceptance/transport-id-code-scan.txt`](../artifacts/t28-acceptance/transport-id-code-scan.txt) |
| 真实序列号 | `research/evidence`、报告扫描 | 序列号均为 `omitted` / `<redacted>`；见 [`artifacts/t28-acceptance/serial-scan.txt`](../artifacts/t28-acceptance/serial-scan.txt) |
| 危险刷机/写块设备 | 代码扫描 | 仅 `preflight.py` 的拒绝逻辑与测试字符串；无执行调用；见 [`artifacts/t28-acceptance/dangerous-code-scan.txt`](../artifacts/t28-acceptance/dangerous-code-scan.txt) |
| 大文件 | 仓库工作区（排除 `.git`/`artifacts`） | 无 >1 MiB 文件 |

说明：`artifacts/t28-acceptance/git-status.txt` 在写入本报告前采集，因此记为 65 项；审计结束时为 66 项，新增的 1 项就是本报告自身。历史只读快照 `research/evidence/p0-20261212.txt` 中保留了采集时的 `transport_id:3` 文本；它只是快照内容，工具不使用该固定值（复查快照为 `transport_id:4`，同样只作记录）。

---

## 5. 未证明与禁止外推

1. **P1 未完成**：没有真机独立 PID 1、20/20 稳定性、故障注入回收、真机资源硬限或 `T21` 报告。
2. **P3/P4 未完成**：没有商业 ELF 执行、没有商业 `init` 启动、没有 `INIT_SAFE_FOR_SANDBOX`。
3. **签名未验证**：`L53` 的自算 SHA-256 不证明华为签名、来源或授权链。
4. **图形/输入/GPU/HAP 未观测**：`T27` 仅给出依赖与门禁；没有宿主 SurfaceFlinger、gralloc、`AHardwareBuffer`、输入、kgsl/GPU 或 HAP 签名证据。
5. **宿主写入边界**：`T28` 的审计只覆盖仓库代码与已记录命令，不证明 Android 后台零写入。
6. **`T28=PASS` 的含义**：仅代表本报告满足格式与诚实性要求，不代表 Phase 1 全部成功。

---

## 6. 交接与下一步

Phase 1 内已无可继续执行的真机任务；剩余动作全部依赖外部条件或新授权：

1. **先修 `T16` 工具**：修订 `tools/probe_host.py` 与测试，补 R3 温度/LMKD/cgroup 用量只读路径；明确 swap 回写与独立子树的 `T16/T17` 边界；再执行一次只读 `T16`。
2. **只有新 `READY_FOR_P1`** 才按 `T17 → T18 → T19 → T20 → T21` 推进；`T11` lab 与 `T16` 旧快照均不能复用为真机准入。
3. **P3/P4** 需要用户另行给出商业 ELF/init 执行授权与多任务数量硬限；无授权保持 `BLOCKED`。
4. **图形/输入/GPU/HAP** 需要先改变“不借用宿主 Binder/GPU/输入”的范围并给出新授权；当前不写业务代码。
5. 不得重跑已 `BLOCKED` 的真机任务来“凑结果”，不得把本报告当作 `P1`/`P3`/`P4` 的替代证据。

---

## 7. 复现命令

```sh
cd <repo-root>
python3 -m unittest discover -s tests -v
git status --short --untracked-files=all
git ls-files
find . -path ./.git -prune -o -path './artifacts' -prune -o -type f -size +1M -print
test -f docs/PHASE1-ACCEPTANCE.md
test -f docs/NEXT-ROADMAP.md
```

判据：单测退出码 `0`；9 项交付物无遗漏；所有 `BLOCKED` 原样保留；`git status` 无商业固件、闭源二进制或敏感日志。`T28=PASS` 只代表报告合格，审计到此停止。
