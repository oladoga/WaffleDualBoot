# 执行模型规则（AGENTS.md）

本仓库是 **WaffleDualBoot Phase 1** 的研究与执行清单。执行模型必须遵守 [`todo.md`](todo.md) 的完整边界；本页只做入口摘要。

## 每次会话

1. 先读 [`TASKS.md`](TASKS.md)，再读 [`todo.md`](todo.md) 对应任务。
2. 只执行**前置条件已满足、编号最小**的一个 `TODO`；一次只做 1 项。
3. 严格按任务书的「前置条件 → 运行环境 → 允许写入 → 执行动作与禁令 → 验收命令」执行。
4. 未列入“允许写入”的文件和目录不得修改；`TASKS.md` 与本任务被 Git 忽略的 `artifacts/<task-id>/` 除外。
5. 验收全部通过才标 `PASS`；失败先记录首个错误与根因，同因只允许重跑 1 次。
6. 在 `TASKS.md` 记录时间、命令、退出码、产物路径与 `git status --short` 摘要。

## 硬边界

- 不碰真机持久化系统、物理块设备、`fastboot`、`kexec`、`reboot`、Recovery、SELinux/AVB、内核模块或 swap/zram 配置。
- 不向手机写文件；未过 `T16` 前只有 `T03`/`T16` 可做白名单只读 ADB。
- 商业固件、闭源二进制、展开树、序列号和私人绝对路径只放仓库外；Git 内只保留脱敏证据、工具、测试和文档。
- 商业 ELF 默认不执行；仅在用户逐次明确授权、一次性无网络/无宿主挂载/无手机的 ARM64 lab VM 中，可按 `TASKS.md` 的 lab-only 任务执行，证据只标 `LAB_ONLY_NOT_DEVICE_EVIDENCE`。真机执行仍须 `T16`/`T22`/`T23` 与单独授权。不用 `LD_PRELOAD` 伪造 PID 1，不把 fixture/lab/device 三类证据互相替代。
- 不把“编译成功”“文档写完”“静态分析”写成“已运行”或“已通过真机”。

## 证据口径

- 自算 SHA-256 只证明字节一致，不是签名验证。
- 静态字符串命中只证明字节存在，不证明实际调用。
- 任何 `PASS` 都必须能由仓库内命令或脱敏证据复现；未知项写 `unknown` 或 `BLOCKED`。

完整红线见 [`SAFETY.md`](SAFETY.md)，架构见 [`ARCHITECTURE.md`](ARCHITECTURE.md)；面向 AI Agent 的 SM8650 HarmonyOS 7 按功能子系统移植速查库见 [`docs/AI-PORTING-GUIDE.md`](docs/AI-PORTING-GUIDE.md)（[`简体中文`](docs/AI-PORTING-GUIDE.zh.md)）。
