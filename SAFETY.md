# 安全红线（SAFETY.md）

> **范围说明（不削弱任何安全边界、不暗示任何安全例外）。** 下列红线源自 [`todo.md`](todo.md) 第 1.2 节，作为 **Phase-1 “RAM Runtime”路线的记录继续保留、不作废**（该路线 `T16 = BLOCKED_MONITORING` 保持不变）。项目随后研究并记录的**裸机持久化双系统路线**（[`README.zh.md`](README.zh.md) / [`README.md`](README.md)）在该路线之外**额外引入**了首次置备破坏性重划 GPT、清空 Android `userdata`/`metadata` 与刷写 `boot_b` 等高危设备风险，其约束与警示见 [`docs/BUILD-SM8650-HMOS7.zh.md`](docs/BUILD-SM8650-HMOS7.zh.md) 与 [`SECURITY.md`](SECURITY.md)。**双系统路线不是这些红线的例外**：证据口径分层、禁止伪造与跨类冒充、不泄露闭源文件/序列号/私人绝对路径、不绕过签名与云端证明等**公共安全边界对两条路线一律适用**。

依据 [`todo.md`](todo.md) 第 1.2 节。违反任意一条，本任务立即判 `FAIL`。

1. **禁止修改真机持久化系统**：不读写 `/dev/block/*`；不 `fastboot`（含 `fastboot boot`/`flash`）、`kexec`、`reboot`、Recovery、切槽；不刷分区、不装 APK/Root 模块、不 `insmod`/`modprobe`、不改 `setenforce`/SELinux 策略、不改 sysctl/swap/zram。
2. **禁止落手机 UFS**：不 `adb push`，不写 `/data/local/tmp`、`/sdcard`、`/data`，不做“先写盘再删”。未过 `T16` 前，每轮只允许 `T03`/`T16` 各一次白名单只读采集，其余任务 ADB 调用数必须为 0。
3. **禁止侵占 Android 宿主**：不停 `system_server`/`adbd`/Root；不改宿主网络、挂载表、已有 cgroup；不把宿主 `/dev`、`/proc`、`/sys`、Binder、GPU、输入设备暴露给实验环境；不按名字批量 `killall`/`pkill`。
4. **禁止伪造与跨类冒充**：不用 Mach-O 冒充 Linux ARM64 ELF；不用 `LD_PRELOAD` 伪造 `getpid()==1` 或内核返回值；不把 OpenHarmony 开源样本（`T12`）或静态冒烟样本（`T06`）说成商业 HarmonyOS（`P3`）成功；`fixture`/`lab`/`device` 证据不得互相替代。
5. **禁止泄露与撑爆主机**：商业样本与闭源提取物只放仓库外私有目录；Git 不跟踪闭源文件、序列号或私人绝对路径；Mac 临时拉取上游源码只用浅克隆/稀疏检出，单任务临时下载 ≤ 200 MiB，禁止 `repo sync` 完整树；只清理自己创建的子目录。

## 本项目的额外约束

- 商业镜像默认只做用户授权的本地离线静态分析；经用户逐次明确授权，可在一次性、无网络、无宿主挂载、无手机的 ARM64 lab VM 中执行指定闭包，证据只标 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，不得升级为 device 证据。真机执行仍须 `T16`/`T22`/`T23` 与单独授权。不上传，不绕过访问控制，不重试 403。
- 实验只用 RAM-backed 文件系统；不把整包商业镜像作为最小 RootFS，单文件 ≤ 64 MiB，单次扫描 ≤ 256 MiB。
- 真机实验必须等 `T11` 预演与 `T16` 门禁；当前未满足，禁止部署。
- 任何“成功”结论都必须限定证据类型；静态分析、编译、单测和真机运行是不同层级。
