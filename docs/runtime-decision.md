# T05 · 运行时唯一选型决策（LXC vs 自研最小 Native Launcher）

DECISION: NATIVE_REQUIRED

本结论只回答“设备端隔离运行时是否可以复用 LXC 7.0.0”：不能作为本项目的唯一运行时。它不是 Native Launcher 已实现、也不是真机可运行的证明；`T16`/`T17` 及其门禁仍然缺一不可。

---

## 1. 固定输入与判定口径

| 项目 | 固定值 | 证据 |
|---|---|---|
| 上游仓库 | `lxc/lxc` | `https://github.com/lxc/lxc` |
| 固定提交 | `43dd7c03daf65dc3cad64c071aad6b8983f8f7b2`（2026-11-29） | 浅克隆后 `git rev-parse HEAD` |
| 项目版本 | LXC `7.0.0`，库 ABI `1.9.0` | `meson.build:4-7`、`:29-35` |
| 临时克隆 | `/tmp/hoa-lxc-t05`，6.3 MiB，450 个受跟踪文件 | 浅克隆 `--depth 1`；评估后删除 |
| 代码规模 | 209 个 C/H 文件，98,720 行 | `git ls-files '*.c' '*.h' \| xargs wc -l` |
| 宿主快照 | `research/evidence/p0-20261212-recheck.txt` | 只读复查快照；本次未再调用 ADB |
| 构建工具 | Android NDK `29.0.14206865`，`aarch64-linux-android35-clang` | 仅交叉编译，未在设备执行 |
| 设备/商业二进制 | 未连接手机、未执行商业 ELF、未上传 | 本轮 ADB 调用数 = 0 |

判定只采用两类证据：**上游源码/文档的精确路径与行号**，以及**本机 NDK 交叉构建日志**。源码存在某函数不等于该路径在真机被允许；相反，源码明确拒绝或明确“不支持”的路径，可以直接否定其作为验收基础。

### 1.1 四个指定硬障碍的摘要

| 指定维度 | 结论 | 依据位置 |
|---|---|---|
| Android NDK/Bionic 交叉构建 | **可通过，非硬障碍** | 关闭可选依赖后 `liblxc.a`、`liblxc.so`、`lxc-start` 均构建成功；仅需给 Meson 探测补 `<linux/sched.h>` |
| 零 UFS 落盘 | **可通过配置满足，非硬障碍** | `-P`/`-f` 可把容器路径与配置放到 tmpfs；锁目录由 `XDG_RUNTIME_DIR`/`RUNTIME_PATH` 控制；默认日志为 `none` |
| 断链独立自毁/防孤儿 | **核心机制可用，非硬障碍** | `-F` 下 `SIGHUP` 被转发为 `SIGTERM`；init 对 monitor 设 `PR_SET_PDEATHSIG=SIGKILL`；最长寿命需外层设备端 `timeout` |
| 混合 cgroup 内存硬限额 | **硬障碍，决定性** | LXC 7 只支持 cgroup v2；`lxc.cgroup.*` v1 键被拒绝；混合布局明确告警 `Unsupported cgroup layout`；非纯 v2 时 `lxc.cgroup2.*` 限额被忽略 |

因此，结论不是“LXC 所有维度都差”，而是“**在本机唯一可用的 v1 memory/memsw 硬限额路径上，LXC 7 没有受支持的实现**”。这正好落在任务书允许判 `NATIVE_REQUIRED` 的“混合 cgroup”一类。

---

## 2. 维度 1 · Android NDK/Bionic 交叉编译可行性与外部依赖

| 核查项 | 证据 | 结论 |
|---|---|---|
| 交叉工具链 | NDK `29.0.14206865`，`aarch64-linux-android35-clang`、`llvm-ar`、`llvm-readelf` | 可用；不是 Apple Mach-O 工具 |
| 可关闭的可选组件 | `meson_options.txt:42-75`：`tools`、`commands`、`capabilities`、`seccomp`、`apparmor`、`openssl`、`selinux`、`tests` | 可用 `-D...=false` 去掉 NDK 中不存在的依赖 |
| 默认依赖探测 | 构建日志：`unsupported dependencies: AppArmor, SECCOMP, SELinux, libcap, static libcap, pam, openssl, liburing` | 默认配置不能直接构建；必须显式关闭或自行交叉编译这些库 |
| 最小构建命令 | `meson setup <build> . --cross-file <ndk.ini> -Dtools=true -Dcommands=false -Dcapabilities=false -Dseccomp=false -Dapparmor=false -Dopenssl=false -Dselinux=false -Ddbus=false -Dpam-cgroup=false -Dmemfd-rexec=false -Dspecfile=false` | 配置成功，25 个构建目标 |
| 实际产物 | `ninja -C <build> src/lxc/tools/lxc-start` → `build_rc=0` | `liblxc.a`、`liblxc.so.1.9.0`、`lxc-start` 均生成 |
| 产物架构 | `llvm-readelf -h`：`Class: ELF64`、`Data: 2's complement, little endian`、`Machine: AArch64`、`Type: DYN` | 是 AArch64 Linux ELF，不是 Mach-O |
| 动态依赖 | `llvm-readelf -d`：`NEEDED liblxc.so.1`、`libdl.so`、`libc.so` | Bionic 可解析；运行期仍需设备端库布局 |
| 构建阻塞点 | `meson.build:685-692` 的 `decl_headers` 未包含 `<linux/sched.h>`；`struct clone_args` 探测因此为假，`src/lxc/process_utils.h:167-181` 又自定义同名结构，NDK 的 `linux/sched.h:39` 已定义，编译报 `redefinition of 'clone_args'` | 给 `decl_headers` 增加 `<linux/sched.h>` 后，探测日志只剩 `unsupported types: scmp_filter_ctx, struct seccomp_notif_sizes`，构建通过 |
| 该阻塞的性质 | 一行 Meson 头文件修补；不是 ABI 或 Bionic 不可克服的差异 | **可修复，非硬障碍** |
| 代价 | 关闭 `capabilities`/`seccomp`/`selinux` 后，LXC 失去相应的安全层；要满足 T10 的 seccomp/能力下降要求，仍需自行交叉编译 libseccomp/libcap 或另写封装 | 不是“不能构建”，但显著增加依赖与审计面 |

**维度结论：构建可行，但默认依赖不满足；需要一行上游 Meson 修补，且安全组件需额外移植。**

---

## 3. 维度 2 · 零 UFS 落盘约束

| 核查项 | 证据 | 结论 |
|---|---|---|
| 编译期容器目录 | `meson.build:46-48` 把 `localstatedir` 固定到 `/`，`:73-74` 得 `LOGPATH=/var/log/lxc`、`LXCPATH=/var/lib/lxc` | 默认值会指向 UFS；不能直接使用默认路径 |
| 运行期覆盖 | `src/lxc/tools/arguments.c:131` 提供 `-P, --lxcpath=PATH`；`:146-166` 保存路径；`src/lxc/tools/lxc_start.c:189-205` 使用该路径 | 可把容器目录指到 tmpfs，不需要 `/var/lib/lxc` |
| 配置文件位置 | `src/lxc/tools/lxc_start.c:64`、`:202-215`：`-f/--rcfile=FILE` 直接加载任意路径配置 | 配置可放 tmpfs；不要求 `/etc/lxc` 或 `$lxcpath/$name/config` |
| 日志 | `src/lxc/tools/lxc_start.c:76` 默认 `.log_file = "none"`；只有显式 `-l/--logfile` 或 `lxc.console.logfile` 才写文件 | 默认不写日志；必须保持 `none` 或把日志重定向到 tmpfs |
| 锁目录 | `src/lxc/lxclock.c:79-107`：锁文件在 `get_rundir()/lxc/lock/$lxcpath/.$name`，并调用 `lxc_mkdir_p` 创建 | 启动时会写锁目录；必须让 `get_rundir()` 落在 RAM |
| `get_rundir()` | `src/lxc/utils.c:247-277`：优先 `RUNTIME_PATH`（默认 `/run`，存在且属主匹配时使用），否则 `XDG_RUNTIME_DIR`，最后 `$HOME/.cache/lxc/run/` | 若 `/run` 不存在，设 `XDG_RUNTIME_DIR` 到 tmpfs；若 `/run` 存在且属 root，必须编译期改 `runtime-path` 或避免使用 |
| `LXCPATH` 是否被创建 | `src/lxc/tools/lxc_start.c:190-193` 只 `access(lxcpath)` 检查存在；`lxc_container_new()` 在 `src/lxc/lxccontainer.c:5258-5304` 建锁、设配置名，不主动创建 `$lxcpath/$name` | 只要启动器预先在 tmpfs 建好目录即可；不会自动写 `/var/lib/lxc` |
| 默认配置 | `src/lxc/initutils.c:69-90` 仅在无 `-f` 或配置显式 `lxc.include` 时才涉及 `LXC_DEFAULT_CONFIG`；`-f` 路径可自包含 | 可控；不要把默认配置路径指向 UFS |
| 旧 `lxc-monitord` | `src/lxc/start.c:598-602` 仅“尝试连接 legacy state server”；`src/lxc/monitor.c:269-359` 是兼容性进程；启动主路径不依赖它 | 可不构建/不启动；不构成 `/usr/libexec/lxc/lxc-monitord` 的硬依赖 |
| 容器 `/dev` 的 boot-id | `src/lxc/conf.c:3899-3901` 在 `switch_root` 之后调用 `lxc_setup_boot_id()`；`src/lxc/conf.c:3432-3460` 写 `/dev/.lxc-boot-id` | 写的是容器内 autodev tmpfs，不是宿主 UFS；仍需 T16 复核 autodev 是否成功 |
| 结论 | 用 `-P <tmpfs>/lxc`、`-f <tmpfs>/config`、`XDG_RUNTIME_DIR=<tmpfs>`（或编译期 `-Druntime-path=<tmpfs>`），并把日志保持 `none`，可满足零 UFS | **可满足，非硬障碍**；前提是启动器创建 tmpfs 并显式设置这些路径，不能让 `HOME` 回退到 UFS |

**维度结论：LXC 没有强制 `/var/lib/lxc` 或 `/usr/libexec` 的落盘依赖；默认值危险，但可完全重定向到 RAM。**

---

## 4. 维度 3 · 独立 PID/Mount/IPC/Net Namespace 与 `MS_PRIVATE`

| 核查项 | 证据 | 结论 |
|---|---|---|
| 默认命名空间集合 | `src/lxc/start.c:1678-1732` 的 `resolve_clone_flags()`：未指定 `ns_keep`/`ns_clone` 时，对每个命名空间默认置位；用户命名空间仅在 idmap 非空时置位，cgroup 在不支持时跳过，time 仅在 timens 需求时置位 | 默认会建 mnt/pid/uts/ipc/net；但“默认”不够，配置应显式写死 |
| 显式强制 | `src/lxc/confile.c:250-252` 提供 `lxc.namespace.clone`/`keep`/`share`；`:2906-2930` 解析 clone 标志 | 可写 `lxc.namespace.clone = mount pid uts ipc net`，避免依赖默认分支 |
| Net 的二次 unshare | `src/lxc/start.c:1288-1297`：在 user namespace 之后单独 `unshare(CLONE_NEWNET)` | 与 LXC 的 userns 顺序兼容 |
| 根切换与私有传播 | `src/lxc/conf.c:1229-1236`：`mount(nroot, "/", MS_REC\|MS_BIND)`，随后 `mount(NULL, "/", MS_REC\|MS_PRIVATE)` | 新根在切换时被递归设为 private |
| 旧根与共享挂载 | `src/lxc/conf.c:1362` 旧根 `MS_SLAVE\|MS_REC`；`:1395` 新根 `MS_SHARED\|MS_REC`；`:3354` 把宿主所有 `shared` 挂载递归转 `MS_SLAVE` | 防止挂载/卸载传播回宿主；与 T10 的“仅在新 mount 域递归 private”一致 |
| 独立 PID 1 | `src/lxc/start.c:1798` 检查 `CLONE_NEWPID`；`src/lxc/start.c:1915` clone 参数带 `exit_signal=SIGCHLD`；LXC 让容器 init 成为新 PID 空间首进程 | 结构满足“guest PID 1 直接 exec”的前提；真机 errno 仍须 T17 实测 |
| 用户命名空间 | 默认不建 user namespace；要建需 `lxc.idmap`。`CONFIG_USER_NS=y` 只在宿主快照可见 | 不建 userns 时容器 root 仍是宿主 root；T10 必须在 Native 路径显式降权/清组/清 capability。LXC 路径可配 idmap，但会增加映射复杂度 |
| 结论 | Namespace 与 mount propagation 的核心实现齐全，且有明确源码路径 | **满足**；但需要显式配置并验证内外 inode 不同，不能只凭配置声明 |

**维度结论：这是 LXC 的强项；不是选型障碍。**

---

## 5. 维度 4 · 默认零宿主设备暴露与最小白名单 `/dev`

| 核查项 | 证据 | 结论 |
|---|---|---|
| autodev 默认开启 | `src/lxc/conf.c:3075`：`new->autodev = 1` | 默认会为容器准备独立 `/dev` |
| 独立 tmpfs | `src/lxc/conf.c:990-1055`：在 rootfs 的 `dev` 上挂 tmpfs，默认 500000 字节，`mode=0755` | 不把宿主 `/dev` 整体暴露 |
| 设备白名单 | `src/lxc/conf.c:1050-1066`：仅 `full`、`null`、`random`、`tty`、`urandom`、`zero` 六个字符设备；另有 console、ptmx、tty 由后续路径创建 | 默认没有块设备、没有磁盘、没有 `/dev/access*`、没有 HDF |
| 失败回退 | `src/lxc/conf.c:1075-1150`：`mknodat` 遇到 `EPERM` 时回退为 bind mount 宿主同名节点；仍只限上述六个字符设备 | 回退不扩大白名单；但会借用宿主设备节点，T16 需确认 SELinux 允许 mknod 或接受只读 bind |
| 设备 cgroup | 宿主 `/proc/cgroups` 没有 `devices` 控制器（快照 `:88-95`）；`src/lxc/cgroups/cgfsng.c:2953-2975` 仅在纯 v2 且 `DEVICES_CONTROLLER` 可用时挂 BPF 设备程序 | 本机没有设备 cgroup 过滤；安全性依赖“只创建白名单节点”，不是内核设备访问控制 |
| 配置面 | `lxc.mount.entry` 可额外 bind 宿主路径；本设计必须禁止任何宿主设备 bind，只保留 autodev | 可满足“默认零宿主设备暴露”；需要配置审计 |
| 结论 | 默认 `/dev` 是最小白名单，且无块设备 | **满足**；设备 cgroup 缺失是残余风险，不是 LXC 特有 |

**维度结论：LXC 的 autodev 足以支撑最小 `/dev`；禁止额外 `lxc.mount.entry` 即可。**

---

## 6. 维度 5 · 混合 cgroup 下的内存硬限额（决定性硬障碍）

| 核查项 | 证据 | 结论 |
|---|---|---|
| 本机 cgroup 布局 | 快照 `:88-101`：`memory` 在 v1 hierarchy `4`，`/proc/self/cgroup` 为 `4:memory:/apps`，另有 `0::/`；`:111-117`：`/dev/memcg` 是 cgroup v1 `rw,memory`，`/sys/fs/cgroup` 是 cgroup2 `rw,memory_recursiveprot` | 典型 hybrid：v1 承载 memory，v2 根存在但控制器为空 |
| v1 根限额可读 | 快照 `:122-130`：`/dev/memcg/memory.limit_in_bytes` 与 `memory.memsw.limit_in_bytes` 均为 `9223372036854771712`，`memory.use_hierarchy=1` | 只证明根值可读，不证明 LXC 能在子树设置并读回 |
| v2 控制器 | 快照 `:118-121`：`/sys/fs/cgroup/cgroup.controllers` 与 `cgroup.subtree_control` 均为空 | v2 没有 memory 控制器，不能靠 `memory.max` 建立限额 |
| LXC 7 的支持范围 | `doc/lxc.container.conf.sgml.in:1549-1553` 明文：“Since LXC 7.0, only the unified cgroup hierarchy (cgroup v2) is supported… The `lxc.cgroup.` key prefix… is no longer supported.” | 官方已移除 v1 配置面 |
| v1 键被拒绝 | `src/lxc/confile.c:1930-1978`：`__set_config_cgroup_controller()` 仅接受 `version == CGROUP2_SUPER_MAGIC`，否则 `EINVAL`；注册表 `:202` 只列 `lxc.cgroup2` | 不能写 `lxc.cgroup.memory.limit_in_bytes` 或 `memory.memsw.limit_in_bytes` |
| 混合布局告警 | `src/lxc/cgroups/cgroup.c:43-47`：非 `CGROUP_LAYOUT_UNIFIED` 时 `WARN("Unsupported cgroup layout (%s)")`；`src/lxc/cgroups/cgroup.h:294-297` 只有 `CGROUP_LAYOUT_UNIFIED` 才算纯 v2 | 本机 hybrid 会命中“Unsupported cgroup layout” |
| v2 限额被忽略 | `src/lxc/cgroups/cgfsng.c:2905-2950`：只遍历 `conf->cgroup2`；`:2930-2931` 若 `!pure_unified_layout(ops)` 直接 `log_warn_errno(true, EINVAL, "Ignoring cgroup2 limits on legacy cgroup system")` 并返回成功 | 即使写 `lxc.cgroup2.memory.max`，在 hybrid 上也被静默忽略，不会报错阻断 |
| 对 T08 的直接影响 | T08 要求“独立 v1 memory + memsw 双限额，均设置并读回，覆盖所有实验进程、临时页及传输”；LXC 7 没有受支持的 v1 限额配置，v2 又无控制器 | LXC 无法独立满足 T08 的硬限前提 |
| 可能的旁路 | 由启动器预建 `/dev/memcg/hoa-<run>` 并设 memory+memsw，再用 `lxc.cgroup.relative=1`（`src/lxc/confile.c:2062-2080`）让 LXC 以当前 cgroup 为基座创建子组 | 理论上可能把 LXC 子组放进预限父组；但 LXC 仍会在所有探测到的 hierarchy（含空 v2 根）创建 monitor/payload 子组，且混合布局被官方标为 unsupported；没有源码保证创建、附加、清理和 memsw 覆盖全部成功。不能作为 `PASS` 的验收基础 |
| 结论 | 在 LXC 7 的受支持配置面内，本机没有可用的内存硬限额路径；预建父组属于未支持布局上的旁路，不能证明“覆盖所有实验进程” | **硬障碍，决定 `NATIVE_REQUIRED`** |

**为什么这一条足以否定 LXC：** 任务书明确把“混合 cgroup 下的内存硬限额支持”列为可判 `NATIVE_REQUIRED` 的四类硬障碍之一。这里不是“还没测”，而是 LXC 7 的配置解析器拒绝 v1 键、限额设置函数在 hybrid 上明确忽略 v2 键、初始化函数明确把 hybrid 标为 unsupported。Native Launcher 可以直接在 `/dev/memcg` 创建独立子树、写 `memory.limit_in_bytes` 与 `memory.memsw.limit_in_bytes`、读回并把 PID 写入 `cgroup.procs`，不需要依赖 cgroup2。

---

## 7. 维度 6 · SELinux Enforcing 影响面

| 核查项 | 证据 | 结论 |
|---|---|---|
| 宿主状态 | 快照 `:27` `Enforcing`；`:34` `uid=0(root) context=u:r:ksu:s0`；`:36` `CapEff=000001ffffffffff`；`:39` `Seccomp: 0` | Root 有宽泛 capability，但 SELinux 仍为 Enforcing |
| LXC 构建选项 | 构建日志 `unsupported dependencies: … SELinux …`；`meson_options.txt:69-71` 的 `selinux` 被关闭 | 本轮构建没有 libselinux 支持 |
| LSM 选择 | `src/lxc/lsm/lsm.c:25-38`：SELinux 不可用时选择 nop；`src/lxc/lsm/nop.c:19-28` 的 `process_label_set` 直接返回 0 | 不会做 `setexeccon`/`restorecon`，容器进程继承调用者的 `u:r:ksu:s0` |
| 配置面 | `src/lxc/confile.c:268-269` 仍可解析 `lxc.selinux.context`，但无 libselinux 时只是保存字符串，nop 后端不会执行标签切换 | 写了也不生效；不能把配置文本当作策略已应用 |
| 实际风险 | 挂载 tmpfs、`mknod`、`pivot_root`、`unshare` 是否被 `su` 域允许，快照没有覆盖；`getenforce` 只说明全局模式 | `REQUIRES_T16_GATE_CHECK`；不得在 T05 宣称一定成功 |
| 结论 | LXC 可在无 SELinux 支持的情况下运行，但没有标签隔离；安全边界主要靠 namespace + capability + 单进程策略 | **残余风险，不是构建硬障碍**；T16 必须用只读探测确认关键 syscall/挂载权限 |

**维度结论：SELinux 不是选型否决项，但会削弱 LXC 的隔离叙事；Native 路径同样无法绕过宿主 `su` 域，必须如实标注。**

---

## 8. 维度 7 · ADB 断链时设备端独立超时自毁与防孤儿清理

| 核查项 | 证据 | 结论 |
|---|---|---|
| 前台绑定 | `src/lxc/tools/lxc_start.c:66`：`-F, --foreground` 前台启动并把当前 tty 接到 `/dev/console` | 用 `-F` 可让 monitor 留在 ADB shell 的会话/进程组内 |
| SIGHUP 处理 | `src/lxc/start.c:454-461`：收到 `SIGHUP` 时向 init 发 `SIGTERM`，日志 `Killing %d since terminal hung up` | ADB 断链导致终端挂断时，容器 init 会被终止 |
| monitor 死亡后的 init | `src/lxc/start.c:1260-1270`：init 在同步前设置 `PR_SET_PDEATHSIG=SIGKILL`，父为 monitor；`:1322-1327` 在 setuid 后重设 | monitor 异常死亡时 init 收到 SIGKILL；避免“monitor 死了、容器还在” |
| 可配置的 pdeath | `src/lxc/confile.c:246`、`:1528-1545`；文档 `doc/lxc.container.conf.sgml.in:2886-2898`：默认 `SIGKILL`，monitor 退出会杀死所有容器进程 | 默认行为符合“防孤儿”；不要设为 0 |
| 后台模式的差异 | `src/lxc/lxccontainer.c:930-980`：daemonize 时 double-fork 并 reparent 到 init；`src/lxc/start.c:1504-1516` 在 daemonize 且无 console 时把 stdio 重定向到 `/dev/null` | 后台模式会脱离 ADB 会话，断链不一定触发 SIGHUP；本设计必须用 `-F` |
| 最长寿命 | `src/lxc/tools/lxc_start.c:55-75` 没有“运行多久后自杀”的选项；`lxc-wait` 的 timeout 是等待状态，不是生命周期看门狗 | LXC 自身没有独立的最长运行计时器；需外层设备端 `timeout`（Android toybox 是否可用须 T16 核实） |
| 结论 | 断链→SIGHUP→SIGTERM，以及 monitor 死亡→init SIGKILL，均有源码依据；最长寿命需一个不依赖 ADB 的 `timeout` 包装 | **核心自毁可用，非硬障碍**；但“独立超时”不是 LXC 内建能力，T10 的看门狗仍需自写 |

**维度结论：用 `-F` + 默认 `lxc.monitor.signal.pdeath=SIGKILL` + 设备端 `timeout`，可满足断链回收；不要把 daemonize 模式当作断链自毁。**

---

## 9. 维度 8 · stdout/stderr 实时回传主机

| 核查项 | 证据 | 结论 |
|---|---|---|
| 控制台模型 | `src/lxc/conf.c:1849-1856`：`lxc_setup_console()` 把容器 init 的 stdin/stdout/stderr 都 `set_stdfds(console->pty)`；`src/lxc/utils.c:1348-1367` 对 0/1/2 做同一个 `dup2` | 三个标准流被合并到同一个 pty |
| 控制台日志 | `src/lxc/terminal.c:867-882` 打开 `lxc.console.logfile`；`:227-282` 把 pty 字节写入日志 | 日志是合并后的终端字节流，不保留 stdout/stderr 边界 |
| 关闭控制台 | `src/lxc/terminal.h:263-266`：`lxc.console.path = none` 时 `wants_console()` 为假；`src/lxc/start.c:1504-1516` 在 daemonize 时把 stdio 指向 `/dev/null` | 关闭控制台不会得到两条独立管道，只是没有输出 |
| `lxc-execute` | `src/lxc/tools/lxc_execute.c` 走同一套 console/init 路径；没有“分别接 stdout/stderr 两个 fd”的配置项 | 不能靠换子命令解决 |
| 若要严格分离 | 必须在容器内放一个 PID 1 shim，创建两条 pipe 后 fork/exec 目标；这会让目标不是 PID 1，违反 T10“首个子进程 PID 1 直接 exec” | LXC 配置面无法同时满足“目标为 PID 1”和“stdout/stderr 分离” |
| 结论 | 若验收只要求“实时回传合并控制台”，LXC 可做到；若要求两条独立流，LXC 不满足，且不能用 PID 1 shim 绕过 | **部分不满足**；这是次要缺口，不是本次判 `NATIVE_REQUIRED` 的唯一依据，但必须如实记录 |

**维度结论：LXC 的控制台是 pty 单流；本项目若需要分离 stderr，必须在 T10 的 Native 启动器里直接建两条 pipe。**

---

## 10. 维度 9 · LGPL-2.1+ 许可证兼容性

| 核查项 | 证据 | 结论 |
|---|---|---|
| LXC 许可 | `COPYING:1-6`：库适用 LGPL-2.1+；源文件 SPDX 头如 `src/lxc/start.c:1` 为 `LGPL-2.1+` | 是 LGPL-2.1+，不是 GPL |
| 动态链接 | 构建产物 `lxc-start` 的 `NEEDED` 为 `liblxc.so.1`、`libdl.so`、`libc.so` | 动态链接可保持 LXC 库可替换 |
| 分发义务 | 若随设备端镜像分发 LXC 二进制，需要附版权/许可声明、提供对应源码或书面要约，并允许替换库；静态链接则需提供可重链接的目标文件 | 可满足，但增加合规工作 |
| 与项目的关系 | 本项目仓库不含商业固件；若未来打包 LXC，必须把 LXC 源码/补丁与许可单独归档，不能把闭源商业 ELF 混入 | 不构成法律硬障碍 |
| 结论 | LGPL-2.1+ 与“动态链接 + 源码/许可随附”兼容 | **可接受，非硬障碍** |

**维度结论：许可证不是否决项；若选 LXC，必须按 LGPL 做动态链接与源码/许可交付。**

---

## 11. 维度 10 · 代码审计体积

| 核查项 | 数值/证据 | 结论 |
|---|---|---|
| 上游规模 | 450 个受跟踪文件；209 个 C/H；98,720 行 | 远大于一个最小 launcher；审计面大 |
| 构建目标 | 开启 `tools` 时 25 个目标、77 个 ninja 边；仅 `lxc-start` 就链接 54 个库对象 | 依赖面和控制流复杂 |
| 产物尺寸 | `liblxc.a` 12,378,734 B；`liblxc.so.1.9.0` 3,216,328 B；`lxc-start` 550,384 B（本次含探测修补的构建目录实测） | 设备端镜像与攻击面均不小 |
| 安全组件 | 为通过 Bionic 构建关闭了 `capabilities`、`seccomp`、`selinux`；要恢复需额外移植 libcap/libseccomp/libselinux | 审计与移植成本进一步上升 |
| 与 Native 的对比 | Native Launcher 只需实现 namespace、mount、cgroup v1、pipe、seccomp、watchdog 的最小闭包；不需要网络、模板、存储后端、AppArmor、DBus、PAM 等 | LXC 的成熟度带来大量本项目不需要的代码 |
| 结论 | 代码量本身不是否决理由；但在已有 cgroup 硬障碍的前提下，继续维护 LXC 配置生成器 + 旁路 cgroup 不划算 | **支持 NATIVE_REQUIRED 的工程判断** |

**维度结论：LXC 的可审计性尚可，但体积与依赖明显大于本项目所需；不是单独否决项。**

---

## 12. 决策与后续约束

### 12.1 唯一结论

文首唯一 `DECISION:` 行的取值即 `NATIVE_REQUIRED`，本节只解释边界：

- `T10` 只实现 Native Launcher 与设备端独立看门狗；**不生成 LXC 配置，不维护第二套实现**。
- 不把本结论写成“LXC 完全不可用”：LXC 在 namespace、mount propagation、最小 `/dev`、零 UFS 路径上都有可用实现；否决点仅是**本机混合 cgroup 的 v1 memory/memsw 硬限额**这一项。
- 不把本结论写成“Native 已通过”：T10 仍需构建与离线测试，T11 仍需 lab 或 `NO_LAB`，T16/T17 仍需门禁与真机验证。

### 12.2 对 T10 的直接要求

| 要求 | 落地方式 |
|---|---|
| 独立 v1 子树 | 在 `/dev/memcg` 下创建本轮唯一子树，写 `memory.limit_in_bytes` 与 `memory.memsw.limit_in_bytes`，读回；把所有实验进程（含 monitor、传输缓冲、watchdog）放入同一子树 |
| 不依赖 cgroup2 | 不写 `/sys/fs/cgroup`；不把空 v2 根当作限额来源 |
| PID/Mount 隔离 | `clone(CLONE_NEWPID\|CLONE_NEWNS\|CLONE_NEWIPC\|CLONE_NEWUTS\|CLONE_NEWNET)`；新 PID 空间首进程直接 exec 目标 |
| 传播控制 | 新 mount 域内递归 `MS_PRIVATE`，复查 `/proc/self/mountinfo` 无 `shared:` 泄漏 |
| 最小 `/dev` | 空 tmpfs + 仅必要字符设备；禁止宿主块设备、`/dev/access*`、HDF |
| 流分离 | 两条 pipe 分别接 stdout/stderr；不经过 pty 合并 |
| 自毁 | 设备端独立 `timeout`/watchdog，不依赖 ADB 心跳；断链后按 PID/cgroup 句柄回收，不按名字批杀 |
| 安全 | `no_new_privs`、默认拒绝 seccomp、清组/降 UID/GID/能力；SELinux 仍为宿主 `su` 域，T16 核实挂载/mknod 权限 |

### 12.3 仍需在 T16/T17 验证的未知项

- `u:r:ksu:s0` 在 Enforcing 下是否允许在 tmpfs 上 `mknod`、`mount`、`pivot_root`、`unshare`；
- `/dev/memcg` 子树创建、`memory.memsw` 写入与读回是否被 SELinux/cgroup 版本允许；
- Android toybox `timeout` 是否存在且能对进程组生效；
- tmpfs `exec` 或 `memfd` `fexecve` 是否被策略允许；
- `/dev` autodev 的 mknod 回退是否发生，以及回退后的设备节点是否只读；
- 商业 `init` 是否真的把 stdout/stderr 分开写；合并流是否可接受须由 T15/T16 证据决定。

这些未知项不能反向推翻 T05 的 cgroup 结论；它们只决定 Native Launcher 在真机上还需哪些门禁。

---

## 13. 本轮执行审计

| 项目 | 事实 |
|---|---|
| 网络 | 仅浅克隆 `lxc/lxc` 固定 commit，6.3 MiB，低于 50 MiB 上限；未下载其他仓库 |
| ADB | 0 次；未连接手机、未读取设备、未上传 |
| 构建 | 仅在 `/tmp/hoa-lxc-t05-build-*` 交叉编译；未执行 `ninja install`，未运行任何上游安装脚本 |
| 上游源码修改 | 仅在临时克隆的 `meson.build` 的 `decl_headers` 增加 `<linux/sched.h>`，用于修正 NDK 下 `struct clone_args` 探测；该修改不进入本仓库，也不构成运行时补丁 |
| 执行 | 未运行 `lxc-start`、未创建 namespace、未 mount、未写 cgroup、未执行任何商业 ELF |
| 清理 | 评估结束后删除 `/tmp/hoa-lxc-t05`、`/tmp/hoa-lxc-t05-build*`、`/tmp/hoa-lxc-t05-cross.ini`、`/tmp/hoa-lxc-t05-bin`、`/tmp/hoa-lxc-t05-prefix` 及日志；确认 `/tmp` 无第三方 LXC 仓库残留 |
| 仓库写入 | 仅 `docs/runtime-decision.md` 与 `TASKS.md` |

### 13.1 可复核的关键命令

```sh
# 固定提交与规模（临时克隆内）
git rev-parse HEAD
git ls-files | wc -l
git ls-files '*.c' '*.h' | xargs wc -l | tail -1

# NDK 交叉配置（NDK_BIN 指向 NDK 29.0.14206865 的 darwin-x86_64/bin）
meson setup /tmp/hoa-lxc-t05-build-patched . \
  --cross-file /tmp/hoa-lxc-t05-cross.ini \
  --prefix=/tmp/hoa-lxc-t05-prefix \
  -Dtools=true -Dcommands=false -Dexamples=false -Dman=false -Dtests=false \
  -Dcapabilities=false -Dseccomp=false -Dapparmor=false -Dopenssl=false \
  -Dselinux=false -Ddbus=false -Dpam-cgroup=false \
  -Dinstall-init-files=false -Dinstall-state-dirs=false \
  -Dmemfd-rexec=false -Dspecfile=false

ninja -C /tmp/hoa-lxc-t05-build-patched src/lxc/tools/lxc-start
llvm-readelf -h /tmp/hoa-lxc-t05-build-patched/src/lxc/tools/lxc-start
llvm-readelf -d /tmp/hoa-lxc-t05-build-patched/src/lxc/tools/lxc-start | grep NEEDED
```

复现时若 `struct clone_args` 探测仍失败，应在 `meson.build:685-692` 的 `decl_headers` 中加入 `#include <linux/sched.h>`；这是构建探测修正，不是对 LXC 运行逻辑的改写。

### 13.2 构建输出原文（删除临时目录前采集）

探测日志（`meson setup`）：

```text
unsupported dependencies:	AppArmor, SECCOMP, SELinux, libcap, static libcap, pam, openssl, liburing
unsupported types:	scmp_filter_ctx, struct seccomp_notif_sizes
```

补丁生效后 `struct clone_args` 不再出现在 `unsupported types`，`ninja` 以 `build_rc=0` / `77/77` 链接完成。

`llvm-readelf -h`：

```text
Class:                             ELF64
Data:                              2's complement, little endian
Type:                              DYN (Shared object file)
Machine:                           AArch64
```

`llvm-readelf -d | grep -E 'NEEDED|FLAGS_1'`：

```text
(NEEDED)  Shared library: [liblxc.so.1]
(NEEDED)  Shared library: [libdl.so]
(NEEDED)  Shared library: [libc.so]
(FLAGS_1) NOW PIE
```

`llvm-readelf -l` 的四个 `LOAD` 段权限为 `R`、`R E`、`RW`、`RW`，不存在 `RWE` 段。

产物 `lxc-start` SHA-256：`e7a62a40839d90422423078295142cd8ff5281b12d187e557c9449eb8f175c6e`（仅记录构建产物哈希，不进入 Git）。

---

## 14. 结论一句话

LXC 在 Bionic 交叉构建、RAM-only 路径、namespace/传播、最小 `/dev`、断链回收上都能工作，但 **LXC 7.0.0 在“v1 `/dev/memcg` + 空 v2 root”的混合布局上没有任何受支持的内存硬限额路径**；因此本项目选择自研最小 Native Launcher，只保留一套实现。
