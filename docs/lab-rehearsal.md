**`lab` 预演不是 Android 真机 `P1` 验收证据。**

# `T11` 独立 ARM64 Linux 实验环境隔离预演

本文件只记录**一次性、可丢弃的 ARM64 Linux 虚拟机**内的预演结果。它证明的是
`launcher`/`watchdog` 的 syscall 顺序、namespace、v1 memory+memsw 计费、seccomp
和回收逻辑在**同架构 Linux 内核**上成立；它**不**证明 Android 真机的 SELinux、
`/dev/memcg` 布局、LMKD、`system_server` 或零 UFS 引导可用。真机仍必须过
[`T16` 门禁](../todo.md)。

- 证据类别：`lab`
- ADB 调用：`0`
- 手机连接：无
- 宿主挂载：无（`mounts: []`）
- 产物：`artifacts/lab-p1/`（被 Git 忽略）

## 1. 环境探测与选择

`T11` 要求的非侵入检查结果：

| 检查 | 结果 |
|---|---|
| `/Applications/Docker.app` | 存在 |
| `docker` 客户端 | `28.1.1`（`darwin/arm64`，context `desktop-linux`） |
| `docker info` | 失败：`Cannot connect to the Docker daemon at unix://~/.docker/run/docker.sock. Is the docker daemon running?` |
| `kern.hv_support` | `1` |
| `uname -m` | `arm64` |
| colima / lima / podman / UTM / qemu | 初始均不存在 |

Docker Desktop 的 daemon 未运行。由用户显式授权后启动过一次，但停在本机 GUI 的
管理员授权弹窗（“Docker Desktop requires privileged access to configure
privileged port mapping”），用户不在电脑前，无法点击。**没有使用用户提供的
口令，没有做 GUI 自动化点击，也没有绕过 macOS 管理员授权。**

随后按用户“直接装一个合适的 VM/容器”的明确指示，安装**用户态 Lima**，不需要
宿主 `sudo`、不需要 Apple ID：

```
brew install lima        # 2.3.1，装到用户自己的 Homebrew 前缀
limactl version          # 2.3.1
```

虚拟机定义见 `artifacts/lab-p1/lima.yaml`（本地被 Git 忽略）：

- `vmType: vz`（Apple Virtualization.framework），`arch: aarch64`
- Ubuntu 24.04 cloud image，`6.8.0-147-generic`
- `2` vCPU / `2 GiB` / `10 GiB` 稀疏磁盘
- `mounts: []`、`containerd: false`、无 USB 直通、无 Docker
- 唯一的 system provision：写 grub drop-in，把客户机切到 **cgroup v1 +
  `swapaccount=1`**，以便复现手机的 v1 `memory` + `memory.memsw` 语义

客户机实际状态：

```
/proc/cmdline: ... systemd.unified_cgroup_hierarchy=0 swapaccount=1
cgroup on /sys/fs/cgroup/memory type cgroup (rw,...,memory)
cgroup on /sys/fs/cgroup/pids   type cgroup (rw,...,pids)
/sys/fs/cgroup/memory/memory.memsw.limit_in_bytes   存在
/sys/fs/cgroup/memory/memory.limit_in_bytes = 9223372036854771712
```

## 2. 预演场景

所有场景都直接运行 `T10` 的真实产物 `artifacts/runtime/hoa-launcher`
（SHA-256 `42bf5f3f4da1e49e85e3ab3a9a010dc1163f74595dba8ad01d02e0d5e69aa0c8`，
2,164,304 B），载荷是 `T06` 的 `smoke_init`
（SHA-256 `2d3288ee995cc7258be9bbdbd886bbf664100e58f6b67f68354539b3601d81d2`）
和两个 lab-only 载荷。

| 场景 | 载荷 | 关键观测 | 结果 |
|---|---|---|---|
| `functional` | `smoke_init` | `stdout` 精确为 `HOA_SMOKE_OK pid=1 ppid=0`；`stderr` 含 `HOA_SMOKE_STDERR_OK`；退出码 `0`；峰值 cgroup 用量 `1,073,152 B`；cgroup 空 | 通过 |
| `inspect` | `payload-spin` | 内核 `NSpid` 为 `<host-pid> 1`；5 个 namespace inode 均与宿主不同；新根只有 `payload`、`dev`、`tmp`；`/dev` 为空；挂载表只有 `/ rw,nosuid,nodev`；网络只有 `lo`；`Uid/Gid=65534`、`CapEff=0`、`Seccomp=2`、`NoNewPrivs=1` | 通过 |
| `seccomp` | `payload-clone` | 载荷调用 `clone` 后被 `SIGSYS` 杀死（退出码 `159`），标记串未出现，无 PID 2 | 通过 |
| `break` | `payload-spin` | 启动 2 s 后 `SIGKILL` 掉 launcher，看门狗在 `9.97 s`（预算 `10 s`）清空本轮 `cgroup.procs`，无残留 | 通过 |
| `memlimit` | 256 MiB `bytearray` | 128 MiB 子树把分配精确卡在 `134,217,728 B`，`memory.oom_control` 记录 `oom_kill 1`，进程被杀 | 通过 |
| `pidsmax` | `fork` | `pids.max=1` 下 `fork` 返回 `EAGAIN`（errno `11`） | 通过 |

`payload-spin` 不发起任何 syscall，因此它的存活/被杀只可能来自看门狗计时器。
`payload-clone` 只尝试一次 `clone`，随后写标记；标记未出现就证明默认拒绝生效。

## 3. 首轮发现并修复的 `T10` 缺陷

第一次用仓库里的二进制跑 `functional`，在 `rootfs` 阶段直接失败：

```
HOA_LAUNCHER_FAIL stage=rootfs step=mount-tmpfs errno=22
exit=105
```

`errno 22` 是 `EINVAL`。在客户机里用 `mount(2)` 复现后确认根因：

| 编号 | 缺陷 | 根因 | 修复 |
|---|---|---|---|
| `D1` | tmpfs 挂载 `EINVAL` | `nosuid`/`nodev`/`noexec` 是 **VFS 标志**，不是 tmpfs 的数据选项；放进 `data` 字符串会被拒绝 | 改为 `mount(..., MS_NOSUID \| MS_NODEV, "size=64m,mode=0700")`；**不**设置 `noexec`，否则最终 `execve` 必然失败 |
| `D2` | 最终 `execve` 会 `EACCES` | 新根 `mkdir(..., 0700)`，降权到 `65534` 后无法穿过 `/` | 新根改为 `0755` |
| `D3` | 超时回收杀不掉 guest | 看门狗与 guest 在同一计费 cgroup，`cgroup.procs` 先列看门狗自己；循环会先 `SIGKILL` 自己 | 跳过 `getpid()`，只杀其他成员 |

诚实口径：`D1` 是首轮**实际观测**到的失败；`D2`、`D3` 是在同一条流水线/同一份
`watchdog.c` 上按已确认的 cgroup 成员关系推导出的确定性缺陷，修复后分别由
`functional`、`inspect` 和 `break` 场景**实际验证**。三者都补了回归单测。

修复触及的文件（`T10` 允许写入范围）：[`launcher/launcher.c`](../launcher/launcher.c)、
[`runtime/watchdog.c`](../runtime/watchdog.c)、`tests/test_runtime_build.py`。
修复后重建产物，`T10` 单测从 `46` 项增至 `49` 项，全部通过；全套回归 `197` 项通过。

## 4. `R5` 证据包

`artifacts/lab-p1/` 根目录是 `functional` 的 9 个 `R5` 文件；其余场景在
`artifacts/lab-p1/runs/<mode>/`。校验命令：

```
python3 -c "from pathlib import Path; from supervisor.evidence import validate_evidence_dir; print(validate_evidence_dir(Path('artifacts/lab-p1')))"
python3 artifacts/lab-p1/build_evidence.py
```

`verdict.json` 中 `status=LAB_PASS`、`verdict=LAB_ONLY_NOT_DEVICE_EVIDENCE`，
`exec_errno`/`exit_code`/`signal`/`timed_out`/`cleanup_clean` 分开记录。

原始观测在 `artifacts/lab-p1/out/<mode>.json`；汇总在
`artifacts/lab-p1/summary.json`。

## 5. 与真机的差异（为什么仍不能当 `P1`）

| 维度 | Lab（Lima/Ubuntu） | 真机（Mate 60 Pro） |
|---|---|---|
| 内核 | `6.8.0-147-generic` | `6.1.157-android14-11`，GNU Build ID `d3d61f25…` |
| cgroup 布局 | v1，`/sys/fs/cgroup/memory` | v1 在 `/dev/memcg`，根限额为 `9223372036854771712`，`use_hierarchy=1` |
| `pids` 控制器 | 有 | 无（`CGROUP_PIDS` 关） |
| 强制访问控制 | AppArmor，无 SELinux | SELinux `Enforcing`，`u:r:ksu:s0` |
| 宿主服务 | 无 Android 用户态 | `system_server`、LMKD、`adbd` |
| swap | 未启用 | `zram`，需按当次快照复核 |
| 引导方式 | 普通 `execve` | 首字节直进 RAM（`T07`），未在真机验证 |
| 证据类别 | `lab` | 必须由 `T16`/`T17` 单独产生 |

因此：`T11=PASS` 只是**解锁 `T16` 的前置之一**，不构成任何真机准入，也不替代
`T07` 的设备侧首字节证据。

## 6. 复现与清理

```
# 1) 建 VM（用户态 Lima，无宿主 sudo，无宿主目录挂载）
limactl start --name hoa-lab-v1 artifacts/lab-p1/lima.yaml

# 2) 构建 lab-only 载荷并放入客户机
python3 artifacts/lab-p1/build_payloads.py
limactl shell hoa-lab-v1 -- mkdir -p /tmp/hoa-lab
limactl copy artifacts/runtime/hoa-launcher hoa-lab-v1:/tmp/hoa-lab/hoa-launcher
limactl copy artifacts/smoke/smoke_init       hoa-lab-v1:/tmp/hoa-lab/smoke_init
limactl copy artifacts/lab-p1/payload-spin    hoa-lab-v1:/tmp/hoa-lab/payload-spin
limactl copy artifacts/lab-p1/payload-clone   hoa-lab-v1:/tmp/hoa-lab/payload-clone
limactl copy artifacts/lab-p1/lab_harness.py  hoa-lab-v1:/tmp/hoa-lab/lab_harness.py

# 3) 依次跑六个场景
for m in functional inspect seccomp break memlimit pidsmax; do
  limactl shell hoa-lab-v1 -- sudo python3 /tmp/hoa-lab/lab_harness.py "$m" "t11-$m"
done

# 4) 取回原始观测并生成/校验 R5
#    （按场景把 /tmp/hoa-lab/out/<mode>.json 复制到 artifacts/lab-p1/out/）
python3 artifacts/lab-p1/build_evidence.py

# 5) 清理（确认不再需要复演时）
limactl stop hoa-lab-v1
limactl delete hoa-lab-v1
```

客户机内所有写操作都在 `/tmp/hoa-lab` 和 `/sys/fs/cgroup` 的临时子树里，结束时
已删除本轮 cgroup；VM 本身可整体删除，不触及宿主持久化系统。

## 7. R08 复演环境检查（2026-12-13）：`NO_LAB`

按 `T11`/R08 要求，只做非侵入检查；**未启动 VM、未安装或启动 Docker Desktop、未修改任何系统配置**。

```
$ command -v docker
/usr/local/bin/docker
$ timeout 5 docker info
Client: ... (本机 Docker CLI 28.1.1)
Server:
Cannot connect to the Docker daemon at unix:///Users/<user>/.docker/run/docker.sock. Is the docker daemon running?
# 退出码 1

$ limactl list --format '{{.Name}} {{.Status}} {{.Arch}} {{.VMType}}'
hoa-lab-v1 Stopped aarch64 vz
```

判定：本机没有**现成运行中**的可丢弃 ARM64 Linux lab。`hoa-lab-v1` 已停止，
R08 明确禁止为复演自动启动它；Docker daemon 也未运行。因此本轮记 `NO_LAB`，
不产生新的 R5、不把旧 `lab` 证据冒充本轮结果。第 1–6 节的历史 `lab` 证据与
`artifacts/lab-p1/` 保持原样；重新获得现成 lab 后才可按 R08 新路径复演。

## 8. R08 复演（2026-12-13，用户授权启动现成 `hoa-lab-v1` 后）

第 7 节的 `NO_LAB` 是首次非侵入检查的历史记录。用户随后明确授权启动**已存在且
已停止**的 `hoa-lab-v1`；没有安装或启动 Docker Desktop，没有新建 VM，没有连接
手机、USB 或宿主目录。本节记录的是这次复演的 `lab` 结果，仍然**不是** Android
真机 `P1` 证据。

### 8.1 首跑缺陷与 R07b 修复

首次用 R07 launcher 跑 T06 冒烟时，真实 T06 小端 AArch64 ELF 在
`stage=payload step=payload-not-static-elf errno=8` 被拒。根因是
[`runtime/guard.c`](../runtime/guard.c) 的 `hoa_static_elf64_aarch64()` 使用
`read_be16/32/64` 按大端解析；原生 fixture 也按大端写入，因此 R07 离线测试没有
发现。原始失败输出保留在
`artifacts/lab-p1/r08/logs/manual-smoke-failure.log`，不修改、不冒充修复后结果。

R07b 只改 C 解析器、原生测试和既有测试：改为 ELF64 little-endian
(`EI_DATA == 1`) 读取，原生 fixture 改为小端，新增 `EI_DATA=2` 拒绝与真实
`artifacts/smoke/smoke_init` 解析。验证结果：

| 项目 | 结果 |
|---|---|
| 原生 guard | `NATIVE_GUARD_OK checks=157` |
| `tests/test_runtime_build.py` | 75 项通过 |
| 全套 `unittest discover` | 356 项通过，日志 `artifacts/r07b-unittest.log` |
| 重建 launcher | `2,174,976 B`，SHA-256 `f226ec0d13b17cfbc1e780a00933aeea89e09c3fe14283a194bc9d9341807aa1` |

### 8.2 复演输入与环境

| 输入 | 值 |
|---|---|
| VM | `hoa-lab-v1`，Linux `6.8.0-147-generic` aarch64，`vz` |
| cmdline | `... systemd.unified_cgroup_hierarchy=0 swapaccount=1` |
| 挂载 | `mounts: []`，无宿主目录、无 USB 直通 |
| launcher | `2,174,976 B`，SHA-256 `f226ec0d…` |
| T06 `smoke_init` | `2,168 B`，SHA-256 `2d3288ee…` |
| harness | `34,638 B`，SHA-256 `4708e2cb…` |
| `lima.yaml` | SHA-256 `ba27122b…` |
| 环境快照 | `artifacts/lab-p1/r08/lima-env.txt`，SHA-256 `697fec04…` |

脚本摘要、输入摘要和全部原始结果在
`artifacts/lab-p1/r08/inputs.sha256`、`artifacts/lab-p1/r08/out/<mode>.json`、
`artifacts/lab-p1/r08/strace/r08-<mode>.log` 与
`artifacts/lab-p1/r08/summary.json`。自算 SHA-256 只证明字节一致，**不是**
签名验证。

### 8.3 场景与实测

执行命令（客户机内 root，仅写 `/tmp/hoa-lab-r08` 与临时 v1 memory 子树）：

```
limactl copy artifacts/lab-p1/r08/lab_harness_r08.py \
  hoa-lab-v1:/tmp/hoa-lab-r08/lab_harness_r08.py
limactl shell hoa-lab-v1 -- sudo -n python3 \
  /tmp/hoa-lab-r08/lab_harness_r08.py all
# 退出码 0；8/8 场景 checks 全为 true
```

`strace -f -e trace=execve,wait4,waitid` 包裹真实 launcher；`inspect`、`timeout`、
`break` 使用 `execve:delay_enter` 在 execve 入口暂留 guest，以便在 guest 已是
PID 1、已 pivot、已降权并已安装 seccomp、但尚未 exec 载荷时观测。延迟只改变
时序，不改变 syscall 语义；它是 lab 仪器，不是真机行为。

| 场景 | 预期 | 实测（原始值） | 样本 | 证据状态 |
|---|---|---|---|---|
| `selfcheck` | 成功 | exit `0`；stdout `HOA_SELFCHECK_OK pid=1`；无 `HOA_SMOKE_OK`；看门狗收到 `SIGTERM`；峰值 `1,019,904 B` | 1 | `PASS` |
| `smoke` | 成功 | exit `0`；stdout `HOA_SMOKE_OK pid=1 ppid=0`；stderr `HOA_SMOKE_STDERR_OK`；峰值 `1,134,592 B` | 1 | `PASS`（根目录 primary） |
| `inspect` | 成功 | exit `0`；`NSpid=<host> 1`；pid/mnt/ipc/net/uts inode 均与宿主不同；`Uid/Gid=65534`；`CapEff=0`；`Seccomp=2`；`NoNewPrivs=1`；新根仅 `dev`、`payload`、`tmp`；`/dev` 为空；网络仅 `lo`；fd 仅 `0/1/2`；峰值 `1,101,824 B` | 16 | `PASS` |
| `timeout` | 看门狗超限回收 | launcher exit `92`；stderr `HOA_WATCHDOG_TIMEOUT` + `HOA_SUPERVISE_FAIL code=92 reason=6`；原始 guest wait 为 `WTERMSIG(s) == SIGKILL`；无 `HOA_SMOKE_OK`；峰值 `946,176 B` | 24 | `FAILED`（预期失败；checks 全过） |
| `break` | 断链后看门狗回收 | launcher 被外部 `SIGKILL`，`signal=9`；guest 由 subreaper 以 raw status `9` 回收；看门狗 exit `0`；cgroup 空、无残留；峰值 `901,120 B` | 24 | `FAILED`（预期失败；checks 全过） |
| `fault-hash` | 真实链哈希拒绝 | exit `107`；stderr `stage=payload step=copy-payload`；原始 child wait `WEXITSTATUS(s) == 107`；无冒烟输出；峰值 `933,888 B` | 1 | `FAILED`（预期失败；checks 全过） |
| `fault-pivot` | 真实链 pivot 拒绝 | exit `108`；stderr `stage=switch_root step=pivot_root`；原始 child wait `WEXITSTATUS(s) == 108`；无冒烟输出；峰值 `806,912 B` | 1 | `FAILED`（预期失败；checks 全过） |
| `aux-memlimit` | 独立 v1 子树 OOM | 32 MiB 子树中分配 64 MiB；进程被 `SIGKILL`；`oom_kill 1`；峰值恰为 `33,554,432 B`；未出现存活标记；**不是 launcher 链** | 1 | `FAILED`（预期失败；checks 全过） |

说明：

- `PASS`/`FAILED` 是 R5 `verdict.status` 的客观 guest 结果。`timeout`、`break`、
  两类 fault 和 `aux-memlimit` 本来就以非零退出/信号结束，所以状态为 `FAILED`；
  它们的 `checks_all_pass=true`，`lab_verdict` 明确写出“预期失败”。不能把
  `FAILED` 读成场景没有按预期执行，也不能把它当成功 guest 证据。
- `timeout` 与 `break` 的长用例分别有 24 个每秒样本；`inspect` 有 16 个。
  `selfcheck`、`smoke`、两类 fault 和 aux 都在一秒内完成，只有 1 个样本。
- 每个场景结束时都核验 cgroup `cgroup.procs` 为空、`memory` 子树删除成功、
  `leftover=[]`；所有 bundle 的 `cleanup_clean=true`。
- 全程没有读或写 `/sys/fs/cgroup/pids`；手机没有 `pids` 控制器，lab 也不依赖它。
- `break` 的 guest 不是由 launcher 的 `wait4` 回收的：launcher 已被杀，guest
  被 harness 的 subreaper 以 raw status `9` 回收。原始 wait 信息和 launcher
  状态在 `after.json` 的 `raw_guest_wait`/`orphan_waits` 与 `verdict.json` 中分列。
- `timeout` 的“超限”是看门狗截止时间，不是内存 OOM；内存 OOM 只在
  `aux-memlimit` 的独立子树上观测。T06 冒烟绑定不允许换成 64 MiB 分配器，
  因此没有把 aux 结果冒充为 launcher 链的内存超限。

### 8.4 证据打包与校验

`smoke` 作为根目录 primary；其余场景在 `artifacts/lab-p1/r08/<mode>/`。旧的
根目录 R5 九件套已原样移到 `artifacts/lab-p1/legacy/root-r5/`，旧
`artifacts/lab-p1/runs/` 与历史 `out/` 未改写。生成命令：

```
python3 -B artifacts/lab-p1/r08/build_r08_evidence.py
# 退出码 0；8 个 bundle 均通过 validate_evidence_dir
```

校验结果：根目录 `artifacts/lab-p1/` → `PASS / GUEST_EXIT_0`；
`r08/selfcheck`、`r08/inspect` → `PASS`；`r08/timeout`、`r08/break`、
`r08/fault-hash`、`r08/fault-pivot`、`r08/aux-memlimit` → `FAILED`，但
`checks_all_pass=true`、`cleanup_clean=true`。汇总见
`artifacts/lab-p1/r08/summary.json`；完整校验日志在
`artifacts/lab-p1/r08/validate.log`（SHA-256 `332c19e4…`，退出码 `0`，
末行 `ALL_BUNDLES_VALID`）。

### 8.5 仍然存在的限制

- 这是 Linux 6.8 + v1 memory/memsw 的 lab 结果；不证明 Android 6.1 内核、
  SELinux/AVB、`/dev/memcg`、LMKD、`system_server` 或零 UFS 引导可用。
- 没有真实 ADB、USB、宿主挂载、商业 ELF 执行或手机写入；ADB 调用数为 0。
- `strace` 延迟注入和 `pivot_root`/哈希故障注入是 lab-only 观测手段；真机
  故障路径仍需 `T16` 之后的独立门禁与证据。
- `aux-memlimit` 是单独 Python 分配器，不是 launcher 链；`timeout` 是看门狗
  超限，不是内存硬限。两者不能互相替代。
- 自算 SHA-256 不是签名验证；`lab` 证据不能替代 `device` 证据。


## 9. R12 lab-only 商业用户态执行（2026-12-13，用户明确授权）

**一次性、无网络、无宿主挂载、无手机的 ARM64 lab 例外；不是 device 证据，也不改变 `T16`/`T17`。**

### 9.1 边界与授权

用户于 2026-12-13 明确要求“把规矩改了、执行起来”。据此 `SAFETY.md` 与
`AGENTS.md` 的“商业 ELF 不执行”改为：默认不执行；仅在用户逐次明确授权、
一次性无网络/无宿主挂载/无手机的 ARM64 lab VM 中可执行指定闭包，证据只标
`LAB_ONLY_NOT_DEVICE_EVIDENCE`。真机执行仍须 `T16`/`T22`/`T23` 与单独授权。
本轮 0 ADB、0 网络、0 手机、0 宿主挂载、0 手机/块设备写入；VM 内 `/dev/kmsg` 与 sysctl 写入已记录并恢复；商业文件未放入 Git。

### 9.2 输入与环境

- 输入：仓库外 `L53-abi-tree`，19 文件、7,683,896 B；VM 内复算 19/19
  SHA-256 与 [`ROOTFS-MANIFEST.json`](../ROOTFS-MANIFEST.json) 一致。
- VM：现成 `hoa-lab-v1`，aarch64，Ubuntu 24.04.5，kernel
  `6.8.0-147-generic`；本轮未启动/停止 VM。
- rootfs：VM 内 64 MiB tmpfs `/tmp/hoa-p3`，只放 L53 19 文件闭包；建立
  `/lib`、`/bin`、`/etc`、`/lib64` 映射和最小 `/dev` 节点。

### 9.3 `sh` 结果

```
chroot /tmp/hoa-p3/root /system/bin/sh -c 'echo HOA_LAB_SH_OK; echo pid=$$'
```

退出码 `0`，stdout：

```
HOA_LAB_SH_OK
pid=3484
```

`strace` 记录 `execve("/system/bin/sh")`，musl loader 从
`/lib/ld-musl-aarch64.so.1` 装载，读取 `/etc/ld-musl-namespace-aarch64.ini`
与 `/dev/urandom`。商业 `sh` 在 Ubuntu 24.04 / kernel 6.8 上正常启动并执行
shell 内建命令。

### 9.4 `init` 结果

在私有 pid/mount/uts/ipc/net namespace 中运行，`cap_sys_boot` 已从 bounding
set 移除，`timeout -s KILL 10`：

```
unshare --fork --pid --mount --uts --ipc --net --propagation private -- \
  capsh --drop=cap_sys_boot --chroot=/tmp/hoa-p3/root --shell=/bin/sh -- \
  -c 'exec /system/bin/init'
```

- 退出码 `137`（10 s 后被 SIGKILL），stderr 有 3 条
  `HiLogBase: Can't connect to server`。
- `strace` 显示 `pre-init`、`init`、`post-init`、`post-fs`、`late-fs`、
  `post-fs-data`、`boot` 各 job 均 start/finish；挂载 tmpfs、devpts、proc、
  sysfs、configfs，remount root 为只读；随后进入 `LoopEvent` epoll 等待。
- `reboot`/`kexec_load`/`swapon` 系统调用均为 0 次。
- 缺少 `/data`、`/vendor`、SELinux、AccessToken、ueventd/hilogd/watchdog
  等，未完成完整 HarmonyOS 用户态；这不是“鸿蒙全部跑起来”。

### 9.5 清理与证据

- `init` 的挂载全部在私有 mount namespace；进程被杀后 VM 无残留挂载或进程。
- 恢复 VM 的 `vm.overcommit_memory=0`、`vm.dirty_expire_centisecs=3000`、
  `vm.dirty_background_ratio=10`；卸载 tmpfs，删除 VM 内临时脚本。
- 证据：`artifacts/r12/summary.json`（`LAB_ONLY_NOT_DEVICE_EVIDENCE`）、
  `all.sha256`、`sh.strace`、`init.strace`、`init.stderr`。
- 结论：商业 `sh` 与 `init` 均能在 Mac 的 ARM64 lab VM 中启动；`init` 能走到
  事件循环，但缺服务和设备/安全域，不能据此声称完整 HarmonyOS 用户态可用。

## 10. R13 lab-only 完整树选定子集：补齐服务与设备节点（2026-12-13，用户“继续”授权）

**一次性、无网络、无宿主挂载、无手机的 ARM64 lab 例外；不是 device 证据，也不改变 `T16`/`T17`。**

### 10.1 边界与输入

用户于 2026-12-13 回复“继续”，批准 R13 在现成 `hoa-lab-v1` 中继续执行商业
`init`。本轮仍 0 ADB、0 网络、0 手机、0 宿主挂载、0 手机/块设备写入；商业文件
未放入 Git。

- 从仓库外完整展开树只选最小子集：L53 19 文件闭包；`system/system/etc/init/`
  （255 文件）、`init.usb.cfg`、`ueventd.config`、`passwd`/`group`、
  `param/ohos_const/ohos.para`；`vendor/etc/init/`（50 文件）、
  `vendor/etc/ueventd.config`、`fstab`/vendor cfg；
  `sys_prod/etc/param/hw_defaults.para`；`ueventd`/`watchdog_service`/`hilogd`
  及其 musl 依赖闭包。
- 合计 366 项（355 文件 + 11 符号链接）、11,994,011 B；打包
  `r13-selected.tar` 12,687,360 B，SHA-256
  `0617d26e7909f284eeae346fd3f664154f70c0993be8fc7eedf508b31bc3158e`。
- VM 内 `find ... -type f | xargs sha256sum` 复算 355/355 与 staged 闭包一致；
  未把 9.1 GB 整树或整分区当 rootfs。

### 10.2 运行与设置重试

主运行使用私有 pid/mount/uts/ipc/net namespace、`capsh --drop=cap_sys_boot`、
chroot 与 `timeout -s KILL 30`：

```
unshare --fork --pid --mount --uts --ipc --net --propagation private -- \
  capsh --drop=cap_sys_boot --chroot=/tmp/hoa-p4/root --shell=/bin/sh -- \
  -c 'exec /system/bin/init'
```

正式结果前有两次设置失败，均不计入主运行：第一次打包漏了 L53 闭包，`init`
因缺 `libhisysevent.z.so`/`libhilog.so`/`libselinux.z.so` 退出 127；第二次
POSIX `sh` 未展开 `{a,b}`，`/mnt`、`/proc`、`/sys` 未创建，所有挂载 `ENOENT`
并触发 SIGBUS 循环（退出 137）。修正目录创建后得到主运行；失败 trace 保存在
`artifacts/r13/run-setup-brace/`。

### 10.3 `init` 结果

- 退出码 `137`（30 s 后被 SIGKILL）；`cfg count 247`。
- `ServiceStart` 记录并命中 `execve`：
  - `ueventd`：pid 2 / uid 1004，存活至超时；
  - `watchdog_service`：pid 3 / uid 1100，打开 `/dev/watchdog` 得 `ENOENT`、
    写 `/dev/kmsg` 得 `EACCES`，随后 `exit_group(1)`；
  - `hilogd`：pid 7 / uid 1036，启动并监听，但其信号处理器执行
    `/system/bin/processdump` 得 `ENOENT`。
- 首个致命链：`hilogd` 的信号处理器缺 `processdump`（完整树中 243,960 B，
  未进入 R13 子集），`init` 记录 29 次 `ExecReboot panic` 与 58 次
  `ServiceReap`；因已 drop `CAP_SYS_BOOT`，`reboot`/`kexec_load`/`swapon`/
  `swapoff` 系统调用均为 0，VM 未重启。信号编号因 `strace -e signal=none`
  未记录，标 `unknown`。
- 成功挂载 tmpfs `/mnt`、`/mnt/data`、`/storage`、proc、sysfs、configfs、
  `/dev/cpuset`、`/dev/blkio`；`selinuxfs`、tracefs、debugfs 因 VM 未提供而失败。
- `ohos.boot.hardware` 不在 VM `/proc/cmdline`，`/vendor/etc/init.${...}.cfg`、
  其 usb cfg 与 `fstab.${...}` 均报 `Failed to get param`；vendor init 目录未被
  扫描，SELinux、AccessToken、Binder、HDF 与 `/data` 加密仍缺失。
- 这不是完整 HarmonyOS 用户态；服务定义能从 R12 的 `Cannot find service`
  前进到实际 `execve`，但首个致命失败仍使 `init` 停在 panic 循环。

**R14 修正（见 §11）**：R13 记录的“首个致命失败是缺 `processdump`”不完整。同一
`ueventd` `default_boot_device` 错误在 R13 trace 中已出现；R14 补上 `processdump`
后 panic 仍发生。缺 `processdump` 是崩溃转储链的失败，不是 panic 的触发点。

### 10.4 边界、清理与证据

- 0 ADB、0 网络、0 宿主挂载、0 手机/块设备写入；VM 内 `/dev/kmsg` 有 init
  日志写入。
- `init` 将全局 `kernel.sysrq` 写为 0，任务结束后恢复为 176；
  `dmesg_restrict`/`kptr_restrict` 保持 1；`net.unix.max_dgram_qlen=600` 仅存在
  于已销毁的私有 netns。卸载并删除 `/tmp/hoa-p4`，删除 VM 内 tar/脚本，无遗留
  进程与挂载。
- 证据：`artifacts/r13/summary.json`（`LAB_ONLY_NOT_DEVICE_EVIDENCE`）、
  `run-plain/init.strace`（523,358 B、5,145 行）、`inputs.json`、
  `stage.json`、`cleanup.txt`。
- 结论：R13 `PASS`（仅 lab）。若继续 lab，候选 R14 是补
  `processdump`/`faultloggerd` 与 `/data/log/faultlog`，或在 VM 内为 `/vendor`
  制造真实挂载点并解决 `ohos.boot.hardware` 来源；未获新授权前不启动，
  也不改变 `T16=BLOCKED_MONITORING`、`T17` 与真机链。

## 11. R14 lab-only 补崩溃处理链：processdump/faultloggerd/hilog（2026-12-13，用户“继续”授权）

**一次性、无网络、无宿主挂载、无手机的 ARM64 lab 例外；不是 device 证据，也不改变 `T16`/`T17`。**

### 11.1 边界与输入

用户于 2026-12-13 回复“继续”，批准 R14 在现成 `hoa-lab-v1` 中继续执行商业
`init`。本轮仍 0 ADB、0 网络、0 手机、0 宿主挂载、0 手机/块设备写入；商业文件
未放入 Git。

- 以 R13 的 366 项为基线，增补 49 项（40 文件 + 9 符号链接）：
  `/system/bin/processdump`、`/system/bin/faultloggerd`、`/system/bin/hilog`、
  `libhitrace_meter.so` 及其 `DT_NEEDED` 闭包；`/system/etc/hilog/`、
  `/system/etc/faultlogger.conf`、`/system/etc/faultloggerd_config.json`。
- 合计 415 项（395 文件 + 20 符号链接）、26,993,073 B；tar
  `r14-selected.tar` 27,770,880 B，SHA-256
  `7f49567c6ca89bcc13491894635f243d99972f1278d8af808e566a934246de01`。
- VM 内 `all.sha256` 复算 395/395 与 staged 闭包一致；未把 9.1 GB 整树或整分区
  当 rootfs；单文件最大 3,287,000 B，满足 ≤64 MiB 预算。
- lab-only 修改仅 staged `/system/etc/group`：追加
  `faultloggerd:x:1202:`（+21 B），使 `faultloggerd` 服务注册时能解析 gid。
  源树 `group` 未改，SHA-256 仍为 `580f6cf0…`；staged `group` 为 `5927999a…`，
  staged 总量 26,993,094 B。该修改在 `stage.json` 的 `lab_overrides` 中显式记录。

### 11.2 运行

主运行使用与 R13 相同的私有 pid/mount/uts/ipc/net namespace、chroot、drop
`CAP_SYS_BOOT` 与 `timeout -s KILL 30`；本轮没有设置重试，只有一次主运行：

```
unshare --fork --pid --mount --uts --ipc --net --propagation private --   capsh --drop=cap_sys_boot --chroot=/tmp/hoa-p5/root --shell=/bin/sh --   -c 'exec /system/bin/init'
```

预建 `/data/log/faultlog/hilog`、`/data/log/faultlog/temp`、`/data/system/hiview`
与 `/log/crash`（仅目录），不预置 dump 内容。

### 11.3 `init` 结果

- 退出码 `137`（30 s 后被 SIGKILL）；`cfg count 247`；只完成
  `boot job pre-init start`，未越过 pre-init。
- `ServiceStart` 并命中 `execve`：`ueventd`（pid 2 / uid 1004）、
  `watchdog_service`（pid 3 / uid 1100）、`hilogd`（pid 5 / uid 1036）。
  `/system/bin/hmos_cust_carrier_mount -pre` 仍以 `ENOENT` 失败。
- `/system/bin/processdump` 实际 `execve` 3 次，均 `exit_group(0)`，且都打开
  `/system/etc/faultlogger.conf`；三次分别读取 `/proc/1`、`/proc/2`（`ENOENT`）
  与 `/proc/5`。`/data/log/faultlog` 下没有生成任何 dump 文件。
- `faultloggerd` 的 cfg 已解析，R13 的 `failed to get gid` 警告消失（只剩无关的
  `d-bms` 警告），但 `/system/bin/faultloggerd` 从未 `execve`，也没有
  `ServiceStart starting:faultloggerd`。其 `start faultloggerd` init job 未生效；
  具体调度原因未从本次 trace 确定。
- `hilogd` 读取 `/system/etc/hilog/hilog_core_domain.json`，对缺失的
  `/data/system/hiview/...` 记录 `ParseJson error, root is null!`，随后
  `Server started to listen !`；它出现在 processdump 的 `/proc/5` 读取中，但
  不是首个致命服务。
- 首个致命链：`ueventd` 在 `Ueventd started, trigger uevent` 后记录
  `Failed get default_boot_device value from cmdline`，随后其崩溃处理器读取
  `/proc/2/status` 得 `ENOENT`（已被 init 回收），没有生成 dump。`init` 记录
  29 次 `ExecReboot panic` 与对应的 `ServiceReap`；因 `CAP_SYS_BOOT` 已 drop，
  `reboot`/`kexec_load`/`swapon`/`swapoff` 系统调用均为 0，VM 未重启。
- `watchdog_service` 仍打开 `/dev/watchdog` 得 `ENOENT`、写 `/dev/kmsg` 得
  `EACCES` 后 `exit_group(1)`；这是 VM 设备缺口，不是真机行为证据。
- `ohos.boot.hardware` 仍不在 VM `/proc/cmdline`，`/vendor/etc/init.${...}.cfg`、
  其 usb cfg 与 `fstab.${...}` 未加载；SELinux、AccessToken、Binder、HDF 与
  `/data` 加密仍缺失。这不是完整 HarmonyOS 用户态。

### 11.4 修正、清理与证据

- **R13 修正**：同一 `ueventd` `default_boot_device` 错误在 R13 trace 中已出现，
  且 R14 补上 `processdump` 后 panic 仍发生。R13 的“首个致命失败是缺
  `processdump`”应修正为：首个可观测致命点是 `ueventd` 缺 `default_boot_device`；
  缺 `processdump` 是崩溃转储链的失败，不是 panic 的触发点。
- 0 ADB、0 网络、0 宿主挂载、0 手机/块设备写入；VM 内 `/dev/kmsg` 有 init
  日志写入。`init` 将全局 `kernel.sysrq` 写为 0，任务结束后恢复为 176；
  `dmesg_restrict`/`kptr_restrict` 保持 1；`net.unix.max_dgram_qlen=600` 仅存在
  于已销毁的私有 netns。卸载并删除 `/tmp/hoa-p5`，删除 VM 内 tar/脚本与宿主
  staging，无遗留进程与挂载；完整树源文件未改。
- 证据：`artifacts/r14/summary.json`（`LAB_ONLY_NOT_DEVICE_EVIDENCE`，SHA-256
  `a238aa2f…`）；`run-plain/init.strace` 802,241 B、7,682 行；`inputs.json`
  415 项、`missing_entries=0`；`stage.json` 395 文件/20 符号链接；`cleanup.txt`
  记录 sysctl 恢复与无残留；`unittest.log` 435 项通过。
- 结论：R14 `PASS`（仅 lab）。`processdump` 已从 ENOENT 前进到实际执行，但
  panic 未消失，首个致命点转为 `ueventd` 缺 `default_boot_device`；`T16`
  仍 `BLOCKED_MONITORING`，`T17` 与真机链不变。若继续 lab，R15 候选是在 VM
  启动参数中注入 `default_boot_device`/`ohos.boot.hardware`（不使用
  `LD_PRELOAD`），并查明 `faultloggerd` 的 init job 未生效原因；未获新授权前
  不启动。
- **R15 修正**：R15 在 VM 内核 cmdline 注入 `default_boot_device` 后该错误
  消失，但 `ueventd` 仍在 `No specific file_contexts provided` 后
  `SIGSEGV`，`init` 随后也在同一消息后自陷并进入 panic 循环。因此 R14 的
  “首个致命点=缺 `default_boot_device`”应再修正为：缺参是真实配置缺口，
  不是致命触发点；首个致命链指向 restorecon `file_contexts` 缺口
  （候选，尚未补文件验证）。详见 §12.4。

## 12. R15 lab-only 注入启动参数并复跑（2026-12-13，用户“继续”授权）

**一次性、无网络、无宿主挂载、无手机的 ARM64 lab 例外；不是 device 证据，也不改变 `T16`/`T17`。**

### 12.1 边界与输入

用户于 2026-12-13 回复“继续”，批准 R15 在现成 `hoa-lab-v1` 中通过 VM
内核启动参数复跑商业 `init`。本轮仍 0 ADB、0 网络、0 手机、0 宿主挂载、
0 手机/块设备写入；商业文件未放入 Git。

- 原样沿用 R14 的 415 项闭包（395 文件 + 20 符号链接）、26,993,073 B，
  未新增商业文件；staged `/system/etc/group` 仍只有
  `faultloggerd:x:1202:` 的 21 B 垫片，staged 总量 26,993,094 B。
  源树 `group` 未改，SHA-256 仍为 `580f6cf0…`。
- tar `r15-selected.tar` 27,770,880 B，SHA-256
  `360b28dc7bd029056e11301f9f1f732a46dd17f949415e746aaf2ac8b723bdfb`；
  VM 内 `all.sha256` 复算 395/395 与 staged 闭包一致；未把 9.1 GB 整树
  或整分区当 rootfs。
- 启动参数通过 VM 的 `/etc/default/grub` 注入，不在 chroot 内伪造
  `/proc/cmdline`，也不使用 `LD_PRELOAD` 或伪造 PID 1。

### 12.2 启动参数注入与恢复

- 修改前 `/etc/default/grub` SHA-256 `641b7d37…`，`/boot/grub/grub.cfg`
  `6e31aad1…`；备份到 `/var/tmp/grub.r15.bak`。
- 将 `GRUB_CMDLINE_LINUX` 设为
  `default_boot_device=fa500000.ufs ohos.boot.hardware=kirin9000s`，
  `update-grub` 后 `grub.cfg` 为 `b15d3f76…`；重启 VM 后
  `/proc/cmdline` 读回两参数，`vm.cmdline` 留证。
- 任务结束后用备份恢复 `/etc/default/grub`，`update-grub`，再次重启 VM；
  读回 `/proc/cmdline` 已无两参数，`/etc/default/grub` 与 `grub.cfg`
  分别回到 `641b7d37…`、`6e31aad1…`。

### 12.3 `init` 结果

主运行一次，仍使用私有 pid/mount/uts/ipc/net namespace、chroot、drop
`CAP_SYS_BOOT` 与 `timeout -s KILL 30`：

```
unshare --fork --pid --mount --uts --ipc --net --propagation private --   capsh --drop=cap_sys_boot --chroot=/tmp/hoa-p6/root --shell=/bin/sh --   -c 'exec /system/bin/init'
```

- 退出码 `137`（30 s 后 SIGKILL）；`cfg count 247`；只出现
  `boot job pre-init start`，未越过 pre-init。
- `ServiceStart` 并命中 `execve`：`ueventd`（guest pid 2 / trace pid 1536 /
  uid 1004）、`watchdog_service`（guest pid 3 / trace pid 1537 / uid 1100）、
  `hilogd`（guest pid 10 / trace pid 1549 / uid 1036）。
  `/system/bin/hmos_cust_carrier_mount` 与 `/system/bin/kdump_resize_exe`
  仍以 `ENOENT` 失败。
- 参数注入生效：`init` 和 `ueventd` 都记录
  `GetParameterFromCmdLine: ret=0,paramName=default_boot_device,value=fa500000.ufs`，
  R14 的 `Failed get default_boot_device value from cmdline` 计数为 0；
  `/vendor/etc/init.kirin9000s.cfg`、`init.kirin9000s.usb.cfg` 与
  `fstab.kirin9000s` 均已导入。
- `ueventd` 完成 coldboot 的大量 `/sys/class`、`/sys/devices` uevent 处理，
  随后写 `No specific file_contexts provided` 并两次收到
  `SIGSEGV {si_code=SEGV_MAPERR, si_addr=0x18f4d8}`，于
  `18:51:54.551647` 被 SIGSEGV 杀死。
- `init` 在 ueventd 死后继续 pre-init 约 4.7 s；`18:51:59.225578` 在创建
  `/data/service/el0/access_token/nativetoken.json.lock` 后写同一消息，
  随即 `SIGSEGV {si_code=SEGV_MAPERR, si_addr=0x47620}`。其崩溃处理器启动
  `processdump`，并从 `18:52:00.449` 起约每秒记录一次
  `ServiceReap init begin/end` 与 `ExecReboot panic`：共 24 次 panic、
  25 次 SIGSEGV 自陷，直到 30 s SIGKILL。这个自陷重试循环才是把 `init`
  钉在 pre-init 的直接原因。
- `/system/bin/processdump` 实际 `execve` 3 次（pid 1539、1551、1558），
  均 `exit_group(0)`；dmesg 记录第 3 次附着到 `hilogd` 线程组。R15 未捕获
  `/data/log/faultlog` 的 dump 文件清单，tmpfs 已删除。
- `faultloggerd` 仍未 `execve`。其 cfg 把 `start faultloggerd` 放在名为
  `init` 的 job；本次只到 `boot job pre-init start`，未见
  `boot job init start`，所以该 job 未触发。R14 的“job 未生效”可细化为：
  job 位于 pre-init 之后，而 init 从未完成 pre-init。
- `watchdog_service` 存活约 10 s 后打开 `/dev/watchdog` 得 `ENOENT`、
  写 `/dev/kmsg` 得 `EACCES`，于 `18:52:04.290905` 退出 1；R14 的立即退出
  差异来自时序/参数 `10 20`，不是设备行为证据。
- `hilogd` 创建 socket 后，线程 1552 两次收到
  `SIGSEGV {si_code=SEGV_MAPERR, si_addr=NULL}`（`59.422930`、`59.623637`）；
  `processdump` 附着后，主进程与 8 个线程在 `59.690` 被 SIGSEGV 杀死。
  它晚于 `init` 的首次自陷，不是首个致命服务。
- `mount_fstab_sp` 等待
  `/dev/block/platform/fa500000.ufs/by-name/userdata` 5026 ms，`/data`
  以 `hmfs` 挂载得 `ENODEV`，随后按 fstab 失败可忽略返回 0；`/data`、
  `/log` 等真实分区未挂载。SELinux policy、AccessToken、Binder、HDF 与
  `/data` 加密仍缺失，这不是完整 HarmonyOS 用户态。

### 12.4 归因修正、清理与证据

- **R14 修正**：R14 把“首个可观测致命点”归为 `ueventd` 缺
  `default_boot_device`。R15 注入该参数后错误确实消失，`ueventd` 也读到了
  `fa500000.ufs`，但它仍在同一 restorecon 消息后 `SIGSEGV`；`init` 随后也
  在同一消息后自陷并进入 panic 循环。因此 R14 的归因应再次修正为：
  缺 `default_boot_device` 是真实配置缺口，但不是致命触发点；当前首个
  致命链是 `ueventd`/`init` 的 restorecon 路径。
- **候选根因**：两次致命 fault 前都紧邻
  `No specific file_contexts provided`；`init`、`ueventd` 与崩溃处理器都
  加载了 `/system/lib64/chipset-pub-sdk/libselinux.z.so` 和
  `/system/lib64/platformsdk/librestorecon.z.so`，字符串本身在
  `libselinux.z.so` 中。415 项闭包不含
  `/system/etc/selinux/targeted/contexts/file_contexts`（展开树中存在），
  trace 中也没有 `load_policy success` 日志。这支持
  “file_contexts 缺失/未初始化”是候选根因，但 R15 没有补文件或加载策略，
  因此未证明。若继续 lab，R16 候选是补该 `file_contexts`（以及必要的
  `service_contexts`/策略加载）后复跑；未获新授权前不启动。
- 0 ADB、0 网络、0 宿主挂载、0 手机/块设备写入；`reboot`/`kexec_load`/
  `swapon`/`swapoff` 均为 0。`kernel.sysrq` 由 0 恢复为 176，
  `dmesg_restrict`/`kptr_restrict` 保持 1；卸载并删除 `/tmp/hoa-p6`，
  删除 VM 内 tar/脚本，无遗留进程/挂载；完整树源文件未改。
- 证据：`artifacts/r15/summary.json`
  （`LAB_ONLY_NOT_DEVICE_EVIDENCE`，SHA-256 `34a2b0d5…`）；
  `run-plain/init.strace` 1,021,046 B、8,794 行；`stage.json` 415 项、
  `tar_sha256=360b28dc…`；`unittest.log` 435 项通过；`cleanup.txt`、
  `cleanup-restore.txt`、`cleanup-final.txt` 记录 sysctl、grub 恢复与
  无残留。
- 结论：R15 `PASS`（仅 lab，负结果）。启动参数注入与 vendor cfg/fstab
  加载成功，R14 的缺参错误消失；但 `ueventd` 仍 SIGSEGV，`init` 自陷并
  进入 panic 循环，未越过 pre-init。`T16` 仍 `BLOCKED_MONITORING`，
  `T17` 与真机链不变；不把本轮 lab 结果升级为 device 证据。
