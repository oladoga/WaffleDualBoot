# P0 · Mac 与 Android 宿主能力

**复查结论：新内核已运行，原 `NO_PID_NS` 阻塞解除。P1 尚未实测，T16 未执行，禁止部署。**

## 新内核｜2026-12-12 15:57 UTC

[本次只读快照](research/evidence/p0-20261212-recheck.txt)（下表行号均指本次）与 [首次快照](research/evidence/p0-20261212.txt) 分开保存。设备仍自报 CPH2581 / OP595DL1、SM8650、Android 16、4 KiB 页；`uname` 的版本串、构建时间都一样，不能用它们判断换核。GNU Build ID 和运行配置均已变化。没有本地 `vmlinux` 对照，不能认定来自哪个源码提交或只有两项配置变更。

| 项目 | 初次 → 复查 | 解释与下一步 | 行 |
|---|---|---|---|
| GNU Build ID | `96eedb885ba691544c3786e3e66fc017c92a04c2` → `d3d61f252e1a58931404f4b397271879fc9af025` | 解析运行中 `/sys/kernel/notes`；解压后配置 SHA-256 亦已记在快照 | 23–25、148–149、193–195 |
| `PID_NS` / `USER_NS` | 均未启用 → **均为 y** | Root 进程及 Android PID 1 均有 `pid`、`pid_for_children`、`user`；pid/user/mnt 数量上限各为 58159。只看到宿主 namespace，不是已创建的 guest PID 1 | 40–61、131–139、159–165 |
| `CGROUP_PIDS` | 关 → 仍关，控制器列表无 `pids` | 影响进程/线程数量限制，**不是 PID 命名空间开关**。首个静态单进程样本可设计为拒绝再创建任务；多进程服务需另证硬限制。未验证前不启动 | 88–101、156 |
| 内存控制 | 仍是混合层级 | v1 `/dev/memcg` 可读 memory 和 memsw 上限，根值均为 `9223372036854771712`，`use_hierarchy=1`；v2 根两个控制列表为空。这不是实验限额，也不是可委派证明 | 88–101、111–130 |
| 资源 | 可用内存约 9.26 → **10.07 GiB** | 当前 `MemAvailable=10556920 KiB`，仅瞬时值。swap 只列 zram0，容量 10 GiB，`backing_dev` 输出空，标准回写项未启用，3 个统计/控制节点不存在。未见常规持久交换路径，不能保证一切写入均为零 | 62–85、173–177 |
| 挂载 / 安全 | `/`、`/dev` 分别 `shared:1`、`shared:2`；仍有 Root、Enforcing | `/dev` 虽是 tmpfs，仍属宿主，禁止暂存。必须先在独立 mount 域内隔断传播；`MEMFD_CREATE`、tmpfs、seccomp 可见不证明允许执行 | 26–39、109–110、170–190 |
| IPC | BinderFS、ashmem、memfd 可见 | `/dev/access*`、`/dev/hdf*` 未命中（该查询组末尾 rc=1）；没有打开 Binder 或发 ioctl。不能断言所有扩展都缺失，也不能把宿主 Binder 当 guest 服务 | 116、140–146、174–188 |
| 宿主健康 | 两次会话之间 `system_server` PID 已变化；本次首尾均 3596 | `sys.boot_completed=1`、`SELinux=Enforcing`、`su` uid 0，ADB 可用；不代表已完成连续在线验收 | 22–34、197–202 |

**Mac 工具复核**：`uname -sm`、`sw_vers -productVersion` 和 `sysctl hw.memsize hw.pagesize` 仍为 Darwin arm64、27.3、16 GiB、16384 B。NDK `29.0.14206865` 下的 Android 35 arm64 clang、`llvm-readelf`、`llvm-objdump` 均通过 `test -x`，未编译。`command -v docker` 有结果，但 `test -S` 检查 `/var/run/docker.sock` 和 `~/.docker/run/docker.sock` 均未命中，不能推断所有容器或 VM 都不可用；未启动服务，未做 T11。

**2026-12-13 工具补充（不是内核变化）**：安装 `erofs-utils 1.9.4`，`fsck.erofs` / `dump.erofs` 可用，用于仓库外 EROFS 只读检查；没有再次改内核、刷写、挂载手机分区或创建 namespace。当前 P0 结论仍是“有 PID/USER_NS、缺 CGROUP_PIDS、未做 T11/T16”。

**下一步不是再刷内核。** 先在 Mac 做 T01–T10；T11 需获准且可丢弃的 ARM64 Linux 环境。T16 只读判定是否允许最小试验，T17 才实测独立 PID 1、私有挂载、硬限额和回收；不能把这些写成已通过。P1 不依赖商业镜像、私有 Binder 或 HDF。参考 [PID namespace](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)、[pids 控制器](https://docs.kernel.org/6.1/admin-guide/cgroup-v1/pids.html)、[挂载传播](https://docs.kernel.org/6.1/filesystems/sharedsubtree.html)。

审计：本轮先查看属性与配置；第一次复采的 Mac 端整理在写文件前因局部变量重名失败，修正后复采一次。两次均为只读，未调 `unshare` 创建空间、未写 cgroup、未推送、挂载、装模块或重启。挂载表和交换表中的块设备名只是字符串，没有打开物理分区。本次快照 SHA-256：`59fa4923231fa3b85f36f945b9baa19d3074dc84e8a20cf201e607f9cb7abd1f`。时刻采用采集主机 UTC；`ls` 展示的手机本地时间不用于排序。

---

## 历史基线｜2026-12-12 13:51 UTC，仅用于回归

**以下数据和行号均对应旧内核，不是当前结论。** 旧快照应触发 `NO_PID_NS`，新快照不得沿用这一原因。

[原始采样](research/evidence/p0-20261212.txt) 第 169 行明确为 `# CONFIG_PID_NS is not set`。第 72–87 行中，Root 进程和 Android PID 1 的 namespace 目录均无 `pid`、`pid_for_children`。两组证据一致。**有 Root、有 unshare 命令、有 mount namespace，均不能替代内核的 PID namespace。**

上游 [Linux v6.1 的 copy_pid_ns](https://github.com/torvalds/linux/blob/v6.1/include/linux/pid_namespace.h#L36-L63) 在未编入该功能时拒绝 `CLONE_NEWPID`。这是对阻塞原因的源码解释，不是这台手机的 syscall 实测。没有尝试创建 namespace。不得改用宿主 PID、伪造 `getpid()`、换内核或把普通 chroot 算作通过。

### 首次采样：主机与设备身份

| 项目 | 观测 | 证据行 |
|---|---|---|
| 当前开发机 | macOS 27.3 / Darwin 27.3.0，arm64，8 逻辑 CPU，16 GiB，主机页 16384 B。不是历史描述的 Linux 工作站 | 1–11 |
| 现有工具 | ADB 1.0.41 / 37.0.3、Git 2.54、CMake 4.5.1、Ninja 1.13.2、Python 3.15.3、Apple Clang 21 | 12–31 |
| 交叉工具 | `~/dev/env/android-sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/darwin-x86_64/bin/` 有 `aarch64-linux-android35-clang`、`llvm-readelf`、`llvm-objdump`。目录名不是目标架构；只核对了工具，未编译 | 32–34 |
| ADB | 唯一在线 USB 设备，序列号已删。`transport_id:3` **只对当时有效**，不可写死 | 35–36 |
| 设备自报 | OnePlus **CPH2581 / OP595DL1**，pineapple / SM8650，`arm64-v8a`。不能据此认定物理 SKU、PJD110、存储容量或 GPU 型号 | 38–47 |
| Android | 16 / API 36，补丁日期 2026-10-01，`BP2A.250605.015` / `CPH2581_16.0.10.601(EX01)` | 48–52 |
| 启动属性 | `ro.boot.verifiedbootstate=green`、`ro.boot.flash.locked=1`。仅记属性，**不据此断言实际锁状态**，不进入引导模式验证 | 53–55 |
| 运行内核 | `6.1.157-android14-11-o-g7a7ae28e849b-dirty`，aarch64，页 **4096 B**。不能据版本串断言是原版 GKI 或匹配某一源码树 | 56–58、172–174 |
| Kernel GNU Build ID | `96eedb885ba691544c3786e3e66fc017c92a04c2`。在 Mac 解析 `/sys/kernel/notes` 的 GNU type 3 note；不是 Android Build ID，也不是完整源码 SHA | 191–193 |
| 权限 | ADB shell uid 2000；`su -c id` 得 uid 0、`u:r:ksu:s0`，不推断具体 Root 版本。SELinux **Enforcing**。观察到的 CapEff 不证明策略允许挂载/执行 | 59–71、195–199 |
| 在线状态 | 采样首尾 `sys.boot_completed=1`，`system_server` PID 均为 3327；不代表已做持续在线测试 | 55、61、195–199 |

### 首次采样：内存、隔离与 ABI

| 能力 | 读到的事实 | 判定与限制 |
|---|---|---|
| 内存 | `MemTotal=15568252`、`MemAvailable=9710924` KiB（约 9.26 GiB 可用），`SwapTotal=10485756`、`SwapFree=7750260` KiB（88–94） | 瞬时值，不是实验预留。初始**总预算** 2 GiB，不能把 tmpfs 上限当总限制 |
| swap / zram | `/proc/swaps` 仅 zram0，`disksize=10737418240` B；`backing_dev` 读成功但空，`bd_stat`、两个 writeback 限制节点不存在，`CONFIG_ZRAM_WRITEBACK` 未启用（93–111、178–180） | 未见标准持久化回写证据；不把空值当 `none`，未排除厂商扩展、配置变化、系统日志及崩溃转储。不能保证零 UFS 写入。每次重查，风险不明则不载入实验数据。参见 [zram 文档](https://docs.kernel.org/6.1/admin-guide/blockdev/zram.html) |
| namespace | `NAMESPACES/IPC_NS/NET_NS/UTS_NS=y`，见 mnt、ipc、net、uts 链接；`SYSVIPC` 关、`POSIX_MQUEUE` 开。`PID_NS`、`USER_NS` 均关（72–87、155–170） | PID 是硬阻塞。其余只有配置/可见性证据，未证明可创建、可隔离。无 userns 时不能假设容器 root 安全 |
| cgroup | v1/v2 混合：`memory` 在 `/dev/memcg`，CPU 在 `/dev/cpuctl`；v2 根 controllers 输出空；v1 可见 `memory.limit_in_bytes`、`memory.memsw.limit_in_bytes`，`CGROUP_PIDS` 关（113–145、158–163） | 不能默认 `memory.max` 或 `pids.max`。未验证委派、计费、总限额、进程数上限或清理。只准未来独立实验子树，不准改现有组。参见 [v1 memory](https://docs.kernel.org/6.1/admin-guide/cgroup-v1/memory.html) |
| 文件系统 | `tmpfs`、`overlay`、`binder` 可见；`SHMEM/TMPFS/MEMFD_CREATE/BINFMT_ELF/SECCOMP_FILTER=y`（128–140、171–188） | RAM 存储和过滤机制候选，不证明 SELinux 允许加载、可执行映射或启动第一段 launcher。若只能先落盘则阻塞 |
| Binder | Android 已挂载 `/dev/binderfs`，三类 Binder 链接均指向宿主实例；多个挂载带 `shared:`（134–149） | 无权借用。私有 IPC namespace 并不会自动产生独立 Binder。见 [binderfs 实例语义](https://docs.kernel.org/6.1/admin-guide/binderfs.html) |
| 鸿蒙扩展 | `ls -d /dev/access* /dev/hdf*` 均无匹配，故该组末尾 `rc=1`；筛选配置无 AccessToken/HDF 命中（150–189） | 仅代表这次可见范围内未发现；未打开设备、未发 ioctl，不能断定全部接口不存在或商业 ELF 必需它们。见 [上游对照](research/UPSTREAM.md) |

### 首次采样：操作审计与复查

- [脱敏证据](research/evidence/p0-20261212.txt) 是 **Mac 端**保存的一次完整复采，含查询、结果、返回码、UTC 和 note 字节。SHA-256：`058df015feb9d560ba6a66b869d54f583c51ca650452f1c63a0b70e8fdfa2eab`。复核：`shasum -a 256 research/evidence/p0-20261212.txt`。这是历史证据，不能授权后续部署。
- 首轮探索另查了 shell 权限、`/proc/self/ns`、`/proc/self/mountinfo`、`/proc/config.gz` 可见性与 `command -v`；普通 shell 读 swaps、zram 属性和 notes 被拒，改用已有 `su` 只读。首轮没有逐条原始归档；保留的复采没有把缺失节点改为成功。手机输出中的文件时间不是 Mac 日志时间。
- 手机端只做 ADB 枚举、属性/身份/进程及内核元数据查询。`/dev/block/zram0` 是交换表里的字符串，未打开块设备。没有下发文件、安装、挂载、修改配置、重启、刷写或运行第三方脚本。未做物理分区前后哈希比对；审计结论限于**本轮没有发出写分区操作**，不是 Android 后台无写入证明。
- 若用户另行提供满足条件的运行环境，先重做 P0，分别保留旧、新证据。仅有编译产物、配置片段、SDK、另一台 Linux 的成功或相同型号，均不得解除本机阻塞。见 [执行清单](todo.md)。
