# ADR-001 阶段 1 · 只读 virtio-blk 统一 ext4 基础设施（`LAB_ONLY_NOT_DEVICE_EVIDENCE`）

2026-12-16。用户直接下达 ADR-001，正式停止 R101–R106 多微型 ext4 + 逐文件 `MS_BIND` 路线，封存 R107；R106 结论为 `FAIL / ABORTED_BEFORE_EXEC`（`shim.c:3780` 将单文件绑定 `mountinfo root` 期望为 `/`，实际为 `/target`，`errno=22`，零商业 init 执行，exit 4/`EVIDENCE_REJECTED`），`legacy_bind_root_compat` 的 `EVIDENCE_ACCEPTED` 被用户否决，仅作历史。旧 R106/R107 产物、raw、marker、`run.json` 原样保留。R107 取消时遗留仓外专用临时目录 `hoa-r107-e8hjo24k`（0700、122 项/8,527,448 B、无 symlink/run-*/marker/run.json/control-*/runner.signed）经复核归属后仅清理该路径；其他旧目录未动。

红线不变：仅 macOS 隔离 ARM64 VZ；`LAB_ONLY_NOT_DEVICE_EVIDENCE`；商业 SELinux `enforcing=1`、禁改策略/禁 permissive/禁 `LD_PRELOAD`；禁 tmpfs 承载 `system`/`vendor` 只读根；`/data` `/tmp` `/dev` 仅有界 RAM；禁物理盘、ADB/USB/手机/GPU/网络/宿主共享/9p/virtio-fs、禁挂载商业原件到宿主；禁止改分析器/清 marker 伪造通过；真机门禁原样，不把 VM 当成真机。路线选择只读 virtio-blk 统一 ext4；旧 64 MiB 包限制取消（早期扫描器错位，非 VZ/ARM64 硬限制）；VM 内存按需 ≤2 GiB；192 MiB 压缩单 ext4 loop0 仅作必须 `storage=0` 时的备选，本轮不做。

本阶段仅完成 A/B/C 基础设施与**纯开源探针**验证；未执行任何商业 ELF、未启动商业 VM、未启动 V1/V2/V3/R108、未做 Git 索引操作。

## 主审最终复核回填（2026-12-16，仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`）

主审最终 **PASS**，严格仅限统一只读根基础设施、纯开源第 2 次探针（ordinal 2 attempt 2）与 L53 商业镜像离线构建/回读；**未执行商业 ELF，未证明商业开机/SELinux 策略授权/服务/IPC/真机**。主审核实前实施线程 ordinal 1/2 completed（`claudeAgent/deepseek-v4.1-flash`，Provider Session `UNKNOWN_DO_NOT_GUESS`；新线程 ID 未取得留空），复跑 `verify-build`、12/12 单测、`pack.py --audit`、`git diff --check` exit 0；开源 attempt 2 23/23/70 记录、70 条逐删与 4 反例全拒、五设备/null/zero/PID1/`/dev/vda` ext4 `ro,nodev`/内存 991,596/929,024 KiB/RSS 68 KiB/300 ms guest 关机、attempt 3 未消费；原 attempt 1 仅历史不重判。澄清旧快照 37 项=26 文件+11 目录；清单 `38bab9c6…` 31 条含 26 项，另有仓外 4 raw 与 1 条旧开源盘摘要（非 37 实存文件），无删除。主审只读 `debugfs` 回读商业盘 39 目录/677 普通文件/29 链接/745 xattr 与 EROFS 一致，83 ELF 共 18,522,016 B、287 条 `PT_INTERP`/`DT_NEEDED` 均解析，`e2fsck -fn` exit 0，未放 samgr。下一步已改为唯一 V1 任务 [TASKS §4.5.119](../../TASKS.md#adr001-v1)（`research/vm-port/ADR-001-V1*.md`）；不启动 V2。

## Ordinal 2 整改（2026-12-16，supersedes 下文 v1 历史记录）

主审独立复核阶段 1 原版整体未通过：原 attempt 1 未覆盖设备节点，bootstrap 将 `/dev` 五项节点建成普通文件（`mknod_char` 误用 `0100000u` = `S_IFREG`），商业闭包缺 `/proc` `/sys` `/dev` `/data` `/tmp` 五个挂载目录与 10 个递归依赖 ELF，仓内残留原始串口/含私有 home 路径的脚本，输出/尝试预留/验证器存在安全与严格性漏洞。本 ordinal 2 仅整改并执行一次修复后**纯开源探针 attempt 2**；不启动商业 VM/商业 ELF/V1。

1. **原件保全与泄漏控制**：`attempt-1` 原始 control/payload/runner stdout/stderr 与含 home 路径的 `debugfs.cmds` 从仓内迁出到仓外专属私有目录（0700/0600），逐字节 SHA-256 校验后移除仓内副本；旧版源码/旧 init/probe/runner/清单/测试/日志共 37 项保存为仓外只读快照（`0400`，目录 `0700`，清单 `38bab9c6…`）；旧商业 ext4 49,152,000 B `161367e6…` 仓外原样保留；原 `attempt-1.json` 逐字节不动（`70b34a00…`），其 raw `e29908a0…`/22,288 B 仍可自仓外按 session 取证。`artifacts/adr001/` 仅保留脱敏 JSON 日志与开源构建产物；扫描确认无 用户 home 绝对路径、无 `control-*`/`payload-*` 原始日志。以后 raw/脚本/临时/输出一律仓外。
2. **输出与 manifest 安全**：`prepare_private_dir` 只新建独占 0700 仓外目录，拒绝既有目录、仓库/home/源镜像/输入祖先、软链别名，且不对已有目录 chmod/unlink/rmtree；`ensure_private_out` 校验专属目录为空、输出为直接子项、输出/`.rebuild` 不存在、拒绝与输入同名/别名/软硬链；`build_ext4` 在新建独占临时工作区构建（自动清理自己的临时目录），发布用独占链接/校验目标为普通自有单链接，仅显式允许时替换自己的构建产物；`safe_write_bytes`/`safe_write_manifest` 拒绝软链、硬链、受保护输入别名及未识别 schema 的覆盖。负例测试覆盖既有目录保持原 mode/内容、既有输出/symlink/`.rebuild`/受保护 manifest 均不被改动。
3. **五个挂载目录**：商业闭包直接按 EROFS 纳入 `/proc` `/sys` `/dev` `/data` `/tmp` 空目录（不递归灌数据）：`/data` 1000:1000 0771、其余 0:0 0755，各保留 `security.selinux` 原字节（无 NUL）；开源合成镜像同构（`/data` 1000:1000 0771，其余 0:0 0755）。`pack`/开源预检共用必需挂载点断言（缺任一即失败）；商业 ext4 回读已验证 745 项含五目录元数据/xattr。`/init` 对 `/newroot/data` 先 statx，再把原 perm/uid/gid 动态写入 tmpfs 挂载选项（`size=67108864,mode=0<perm>,uid=...,gid=...`），探针实测 `/data` 为 040771/1000:1000；`/tmp` 为显式 guest RAM 选择 sticky 1777（已披露），`/dev` 为 0755/16 MiB；`/proc` `/sys`/`/dev`/`/tmp`/`/data` 挂载前 statx 校验目录类型。
4. **完整递归 ELF 闭包**：对全部已选 ELF（初始 73 个，含 init 插件/seccomp/策略工具）的 `PT_INTERP`+`DT_NEEDED` 确定性递归至固定点，按分区+nid 去重，保留原软链链与权限；最终 83 唯一 ELF/18,522,016 B，新增 10 唯一 ELF/6,019,384 B（`libcrypto_openssl.z.so`、`libmbedtls.z.so`、`init_module_engine.so` 目标等）与 2 个软链，共 12 条记录，闭合项 745 条/36,879,244 B；五程序梯度单列仍为 2/2,201,360、7/4,147,784、25/7,756,360、25/7,789,632、26 库/31 ELF/8,749,360 B；`unresolved=[]` 且对打包后条目视图复验 `packed_view_missing=[]`。新单 ext4 55,246,848 B/13,488 块 `f808cb96…`，`e2fsck -fn` exit 0、745 项回读（metadata/content/xattr 原始字节/symlink/hardlink）通过、双构建字节一致；输出仅在新仓外 0700 私有目录，脱敏 manifest `artifacts/adr001/pack-manifest-v2.json`（0600 `016d9eaa…`），无标签原文/私有路径。源镜像 SHA 强制匹配登记 pin：system `36b8138b…`、vendor `9c3d3977…`。
5. **EROFS 修复**：显式拒绝 extended inode（L53 全 compact；新增合成反例）；shared xattr 按头部实际 name/value 长度精确读取；删除死代码。
6. **init/probe 修复**：`init.c`（312 行，静态 11,144 B `76920d7b…`，initramfs 12,128 B `c7127164…`）起始 `umask(0)`；`mknod_char` 使用真实 `0020000u` `S_IFCHR`，五种节点创建后 `statx NOFOLLOW` 校验 chr/rdev/mode/uid/gid，不符即 abort；`mount()` 不再把 EBUSY 当成功，全部挂载/`vda ro=1`/卸载/exec 失败均以真实 errno fail closed 并输出 `ADR001_INIT_ABORT`（含 `vda_ro`、`umount_proc/dev`、`mountpoint` 等）。探针（39,888 B `2435d50d…`）独立 `statx NOFOLLOW` 五项 `/dev/{console,null,zero,random,urandom}` 的类型/rdev/模式，实测 `/dev/null` 写 4/读 0、`/dev/zero` 读 4 全零，报告并校验 `/data` `/tmp` `/dev` 挂载点身份/模式与 tmpfs 有界 statfs。
7. **runner/内核与 SELinux 配置**：R70 内核 SHA `bfc2a12f…`/config `f2ba197c…` 强制相等；核对 `SECURITY_SELINUX=y`、`SECURITY_SELINUX_DEVELOP=y`、`SECURITY_SELINUX_BOOTPARAM` 关闭、`EXT4_FS_POSIX_ACL=y`、`EXT4_FS_SECURITY=y`、`FS_POSIX_ACL=y`、`VIRTIO_BLK=y`、`DEVTMPFS=y` 等，`HW_RANDOM_VIRTIO` 缺席；公共 runner 固定 cmdline 显式加入 `enforcing=1`（含静态审计禁止 `enforcing=0` 与移除测试）；签名前重编 `runner.m` 与新二进制摘要比对（源码 `8b5588a2…`，二进制 75,304 B `ba9f38e4…` 与重建一致）。探针只报告原始挂载/xattr 与必要实测，不宣称商业 SELinux 策略已 enforcing 或已授权。
8. **尝试预留与严格验证器**：`experiment` 启动前原子独占写 `attempt-N.reserve.json`（O_EXCL），编号最多 3、不连续/冲突/越界拒绝，raw 目录独占不得复用；launch 异常、超时、退出非 0、结果解析错误、验证失败均写 `attempt-N.json`（O_EXCL 不可覆盖）并保存首错、stdout/stderr/可用 raw 绑定摘要；mock 单测覆盖上述失败分支、最大次数与冲突。`validate_open_source` 新增拒绝：内核 panic/Attempted to kill init、根 source 非 `/dev/vda`、只读写 errno≠30（含 13 拒绝）、重复或冲突键（STAT/XATTR/MOUNT/MPOINT/DEVNODE/等）、生命周期乱序、abort 标记、session 不一致、memory_mb/result/MemTotal 不一致、设备节点类型/rdev/模式错误、行为失败、`/data` 身份/模式漂移、`/tmp` 非 1777、缺失必需挂载点等；测试覆盖全部主审离线反例，并证明新验证器拒绝旧 attempt 1 串口（不做 compat 重判）。
9. **Attempt 2 实测（纯开源、唯一一次）**：固定原因“上一版 bootstrap 设备类型错误及自有工具漏检”；`artifacts/adr001/attempts/attempt-2.reserve.json` `564a0a21…`、`attempt-2.json` 6,912 B `3fae6ca8…`（0600，不可覆盖）；session `3dd5fa257f218dfa`，2026-12-16T09:32:25Z，1,024 MiB/2 CPU/1 只读盘，elapsed 300 ms，guest 主动 poweroff，`stop_clean=true`、`guest_stop=true`、`timed_out=false`、磁盘前后摘要 `6454776f…` 不变、initramfs `c7127164…` 一致、签名副本删除。串口原始日志在仓外 `hoa-adr001-raw/attempt-2/`（0700/0600）：control 23,345 B `f688b5c9…`、stdout 708 B `f7ca2455…`、payload/stderr 0 B；70 条记录、**23/23 验证项通过**：五项设备为真实 chr（`020600/020666`、rdev 5:1 与 1:3/1:5/1:8/1:9）、null/zero 行为正确；挂载点 `/data` 040771 1000:1000、`/tmp` 041777 0:0、`/dev` 040755 0:0、`/proc` `/sys` dir；根 `source=/dev/vda ext4 ro,nodev,relatime`、`/sys/block/vda/ro=1`、`254:0`；statfs 64/64/16 MiB 有界；xattr 原字节（含 20 B binary cap、无 NUL selinux、缺失 ENODATA）、硬链同 inode nlink2、软链、RO 写 EROFS(30)、RAM 20 B 写读清理、`MemTotal=991,596 kB`/`MemAvailable=929,024 kB`/探针 `VmRSS=68 kB`、PID1/uid0/无额外 fd/cwd `/`、旧根哨兵 ENOENT、新根 `/init` 软链、无 `hoa.seed` 泄露。尝试 3 未消费。
10. **验收命令**：`python3 -B -m tools.vm_lab.experiment build`（exit 0）；`verify-build`（exit 0，runner 重建摘要一致、kernel config/SHA、开源隔离、挂载点断言）；`python3 -B -m unittest tests.test_vm_lab -v`（12/12 OK，exit 0，`artifacts/adr001/logs/unittest.log` `c76f46ae…`）；`python3 -B tools/vm_lab/pack.py --audit`（exit 0）；商业 v2 闭包构建到新仓外私有目录（exit 0，`pack-manifest-v2.json`）；`attempt --reason <上述固定原因>`（唯一 attempt 2 exit 0，23/23）；`git diff --check` 空。
11. **边界与下一步**：仍为 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，未启动商业 VM/未执行商业 ELF/V1/V2/V3/R108；商业 ext4 仅离线构建并逐项回读；不宣称商业 SELinux 策略授权/域转换/服务可用/IPC/稳定/真机；等待主审独立复核 ordinal 2 整改与 attempt 2 证据后再按新任务书推进 V1。

---

以下为阶段 1 原版（ordinal 1）历史记录：主审复核整体未通过，已被上述 ordinal 2 整改取代；原 attempt 1 仅作历史，不得在新标准下重判为完整通过。

## 交付文件

| 文件 | 作用 |
|---|---|
| `tools/vm_lab/erofs.py` | 只读 EROFS 元数据解析器（superblock/inode/dirent/symlink/hardlink/inline+shared xattr）；未知/不支持特性报错 |
| `tools/vm_lab/pack.py` | L53 `system.img`/`vendor.img` 逻辑合并、递归 ELF 闭包、确定性单只读 ext4（`mke2fs`+`debugfs`）构建、`e2fsck -fn`、逐项回读、重建比对、脱敏 manifest |
| `tools/vm_lab/runner.m` / `runner.py` | 可复用 VZ runner 模板/编译/静态审计/签名、串口基础解析、不可覆盖有限尝试记录（≤3） |
| `tools/vm_lab/init.c` / `sys.h` | 252 行静态 ARM64 `/init`（仅熵注入、有限等 `/dev/vda`、只读挂载、 有界 RAM 挂载、`MS_MOVE`+`chroot`、`execve /system/bin/init`） |
| `tools/vm_lab/probe.c` | 纯自编开源 PID 1 探针（与 `/init` 同路径执行于 `/system/bin/init`） |
| `tools/vm_lab/guest.py` / `experiment.py` | 开源构建（newc initramfs <2 MiB、合成 ext4）、运行前开源隔离校验、单次实测与验证 |
| `tests/test_vm_lab.py` | 11 项单测：开源构建/限制、合成 ext4 元数据/硬链/软链/cap/确定性/负例、EROFS 不支持特性拒绝、串口解析与验证器变异拒绝、runner 静态审计负例、尝试记录不可覆盖/上限、kernel config、L53 独立审计 oracle、脱敏 manifest |
| 研究/台账 | 本文件、`research/vm-port/README.md` 索引、`TASKS.md` §4.5.118 与日志、私有状态 0700/0600 |

## A · VZ runner 与隔离

- 复用 R70 内核镜像 `bfc2a12f…`（46,330,368 B）与 config `f2ba197c…`（272,268 B）、R71 `runner.entitlements` `5c1c6753…`（仅 `com.apple.security.virtualization = true`）。
- 配置静态核对：`CONFIG_VIRTIO_BLK=y`、`EXT4_FS=y`、`EXT4_FS_SECURITY=y`、`FS_POSIX_ACL=y`、`SECURITY=y`、`SECURITY_SELINUX=y`、`DEVTMPFS=y`、`PROC_FS=y`、`SYSFS=y`、`VIRTIO_CONSOLE=y`、`BLK_DEV_INITRD=y`；`HW_RANDOM_VIRTIO` 未启用/缺席（因此 `RNDADDENTROPY` 必须实测，本轮已实测成功）；`EROFS_FS` 在该内核配置中缺席。
- 设备：2 CPU、`memory_mb` 512–2048（本轮 1024）、2 串口（control/payload）、1 熵设备；仅一个 `VZDiskImageStorageDeviceAttachment` 以 `readOnly:YES` 创建并断言 `att.isReadOnly`，以 `[[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment:att]` 加入 `storageDevices = @[blk]`。显式断言 storage=1、serial=2、entropy=1、network/directoryShare/socket/balloon/graphics/keyboard/pointing/audio/console/USB 均 0。
- 种子：宿主 `arc4random_buf` 32 字节、每轮随机；仅经命令行 `hoa.seed=` 传入 `/init`；结果 JSON 与日志不含种子/命令行；实测 control 日志 0 处 `hoa.seed`。
- 截止/回收：runner 20 s 硬截止 + 5 s 停止；本轮 guest 在 337 ms 内主动 poweroff，`guest_stop=true`、`timed_out=false`、`stop_clean=true`；签名副本创建后删除成功。
- 镜像前后摘要：runner 启动前/停止后各算一次 ext4 SHA-256 并输出 `disk_unchanged`；本轮 before=after=`5b5e4365…`，与构建 manifest 一致。initramfs 摘要 `3e0584f2…`/10,040 B 同步记录。
- 源码静态审计：16 项必需 token、16 项禁止 token 缺失、单只读 storage 赋值、种子不进入结果；`runner.m` 未引入写盘/共享/网络设备；负例变异（`readOnly:NO`、双 storage、network 检查放宽、结果泄露 seed）全部拒绝。编译产物 75,304 B `67d78c00…`；`strings` 复查无禁止构造字符串。
- 串口基础解析：`parse_serial`/`parse_kv` 解析 `ADR001_* key=value` 记录、归一化 CRLF、保留 malformed 列表供拒绝。验证器要求必需标记单例、无 abort、无 malformed。

## B · L53 EROFS 直读、闭包与统一 ext4

- 元数据全部来自原镜像 EROFS inode/xattr 结构（`system.img` 9,545 路径、`vendor.img` 4,952 路径扫描）；压缩文件载荷对 layout 3 通过官方只读 `dump.erofs --cat --nid` 取出，扁平/内联 layout 0/2 自行直读；**未挂载商业镜像到宿主，未用展开树 `stat` 或 `file_contexts` 生成元数据**。未知 incompat 特性（除 `lz4_0padding` 外）或未知 xattr 前缀索引直接报错（含负例测试）。
- Xattr：解析 inline 与 shared xattr（header 共享索引 + 共享区条目），保留原始字节（含二进制 `security.capability` 20 B 实测，原样保存，不加 NUL）。L53 抽查（脱敏，仅为长度/SHA-256 前 12 位/是否尾 NUL）：
  - `/system/bin/init` 0:2000 0755、`watchdog_service`/`ueventd`/`hilogd`/`hilog` 均 0:2000 0755；
  - `/system/etc/init.cfg` 0:0 0500，`security.selinux` 29 B `3802be6394ad…`，无尾部 NUL；抽查 5 个程序 label 均无尾部 NUL；shared xattr 样本解析正确；
  - `/system/bin` 顶层 150 普通文件，其中 2 个真实 `security.capability`（首例 basename SHA `4fe66589805f…`，xattr 20 B `a83263af2752…`）；
  - vendor `/bin` 顶层 78 普通文件、5 种 uid/gid（0:2000 73、0:1112/1113/1114 各 1、0:1115 2）。
- 闭包：链接路径配置来自原镜像 `/system/etc/ld-musl-aarch64.path` 与 `/system/etc/ld-musl-namespace-aarch64.ini` `[systemscence]` 的 `namespace.default.lib.paths` + `namespace.ndk`，按镜像+nid 去重；递归 `DT_NEEDED` + `PT_INTERP` + 路径软链。梯度独立对照完全一致：watchdog 2 库/2,201,360 B；ueventd 7/4,147,784 B；hilogd 25/7,756,360 B；hilogd+hilog 25/7,897,632 B；init+上述四程序 26 库/31 ELF/8,749,360 B；`unresolved=[]`。闭包另含配置/策略目录（`/system/etc/init`、`/system/etc/param`、`/system/etc/selinux`、`/system/lib64/init`、`/system/lib64/seccomp`、`/vendor/etc/init`、`/vendor/etc/param`、`/vendor/etc/selinux`）与关键文件及根软链；共 728 项/30,859,799 B。31 ELF 闭包本身无硬链、无 capability xattr（0），与主审对照一致；未把无关商业程序加入闭包。
- 单 ext4 构建（e2fsprogs 1.47.2，`-t ext4 -b 4096 -I 256`，无 journal、无 metadata_csum_seed/encrypt/verity/inline_data/casefold/quota/project，固定 UUID/hash_seed/E2FSPROGS_FAKE_TIME）：49,152,000 B、12,000 块、SHA-256 `161367e62cef531694c61299a8614ca48ed1a6b171f7e792ea919047af91beb9`。`e2fsck -fn` exit 0 且 clean；728 项逐项回读（metadata/content/xattr 原始字节/symlink/hardlink）全部通过；双次构建字节完全一致。构建输出仅在仓外 0700 私有目录（0600 文件），仓库内只有脱敏 manifest `artifacts/adr001/pack-manifest.json`（0600、`b481dab2ffbc…`，仅路径/类型/权限/uid/gid/大小/摘要，不含标签原文或 `u:object_r:` 文本）。本阶段只构建，未将商业闭包镜像用于任何 VM/ELF 执行。

## C · 极简 `/init`、开源探针与唯一一次实测

- `/init`：`init.c` 252 行；静态 AArch64 ELF 9,056 B `149a8a4d9cbc…`；initramfs 10,040 B（<2 MiB）`3e0584f2a145…`（含 `dev/console` 5:1、`OLDROOT_SENTINEL`）。功能仅：初始化控制台；`RNDADDENTROPY`（32 B、entropy_count=256）并有限等待 CRNG（实测 `add=1 crng=1 ms=0`）；有限等待识别 `/dev/vda`（statx 字符/块类型与 rdev，254:0）；`mount("/dev/vda","/newroot","ext4",MS_RDONLY|MS_NODEV)`；挂载 proc/sys 并读 `/sys/block/vda/ro`=1；有界 tmpfs `/data` 64 MiB、`/tmp` 64 MiB、`/dev` 16 MiB（建最小设备节点）；卸载旧 `/proc`、`/dev`；`chdir("/newroot") → mount("/newroot","/",MS_MOVE) → chroot(".") → chdir("/")`，关闭 fd 3..1023，`execve("/system/bin/init")` 保持 PID 1。
- 开源探针：30,120 B `c9a78a02bea6…`，仅 `/system/bin/init` 路径执行于同一 `/init` 流程；合成开源 ext4（17 项，`openroot.ext4` 16,842,752 B `5b5e4365b76f7d9cc4ffa5b9ca3320233698faf259611677be6d9adb4f1d8368`）含合成测试标签、20 B 二进制 `security.capability`、`user.adr001`、硬链对、软链、0:2000 程序、0500 配置；运行前重编译 init/probe 与清单逐字节一致、initramfs/ext4 摘要一致、无任何商业路径参与。
- 唯一一次实测（attempt 1，`artifacts/adr001/attempts/attempt-1.json` 不可覆盖；session `7984449ca3cbfd55`，2026-12-16T09:03:21Z，1,024 MiB/2 CPU，1 只读 storage，elapsed 337 ms，无超时，guest 主动 poweroff，`stop_clean=true`，磁盘前后摘要一致，签名副本已删）：
  - 58 条串口记录，18/18 验证项通过；无 abort/malformed。
  - 根挂载 `source=/dev/vda`、`ext4`、`opts=ro,nodev,relatime`（无 `nosuid`/`noexec`）；`/sys/block/vda/ro=1`、`dev=254:0`；`/proc`、`/sys` 正确；`/data`、`/tmp`、`/dev` 为 tmpfs 且有 `size=`；statfs 上限实测分别为 67,108,864 B、67,108,864 B、16,777,216 B（4,096 B 块）。
  - 探针确认为 PID 1、uid 0、无额外 fd（3..15 均为空）、cwd `/`；旧根哨兵 `open` 返回 `ENOENT`，新根 `/init` 为软链（旧根不可达）；模式/uid/gid/大小与源逐项一致；硬链两路径同 inode/nlink=2；软链目标正确；7 个路径的 `security.selinux`（无 NUL）/20 B 二进制 `security.capability`/`user.adr001` 的 kernel `lgetxattr` 结果与源字节 SHA-256、长度完全一致，应为缺失的属性均 `ENODATA(-61)`。
  - 只读写失败：`/system/ro_write_test` 创建与 `/system/bin/init` 写打开均失败 `errno=30`（EROFS）；RAM 写：`/tmp`、`/data`、`/dev` 各写入 20 B、回读一致、清理成功。
  - 资源实测：guest `MemTotal=991,596 kB`、`MemAvailable=929,264 kB`，探针 `VmRSS=56 kB`。
  - 无商业字节、无商业 ELF/VM；`hoa.seed` 未出现在串口日志或仓内任何记录。
- 未使用第二次/第三次尝试（上限 3，记录不可覆盖）。

## 可复现命令与结果

```sh
# 离线构建 + 静态/配置审计 + 确定性 ext4 重建（无 VM）
python3 -B -m tools.vm_lab.experiment build            # exit 0
# 运行前开源隔离/重编译一致性检查（无 VM）
python3 -B -m tools.vm_lab.experiment verify-build     # exit 0
# 新测试
python3 -B -m unittest tests.test_vm_lab -v            # 11/11 OK
# L53 直读与闭包独立审计（只读商业镜像，不生成标签原文）
python3 -B tools/vm_lab/pack.py --audit                # exit 0
# 商业闭包 ext4（输出必须为仓外 0700 私有目录，0600 文件）
python3 -B tools/vm_lab/pack.py --out <PRIVATE_OUTSIDE_REPO_0700>/root.ext4 \
  --private-dir <PRIVATE_OUTSIDE_REPO_0700> \
  --manifest artifacts/adr001/pack-manifest.json --rebuild-compare   # exit 0
# 开源 VZ 实测（已消费 attempt 1；仅自有工具/bootstrap bug 定位修正后才可续 attempt 2/3）
python3 -B -m tools.vm_lab.experiment attempt --reason "<reason>"
```

产物摘要（脱敏，0600）：`artifacts/adr001/offline-build.json`、`open-source-manifest.json`、`pack-manifest.json`、`attempts/attempt-1.json`、`attempts/attempt-1/control-7984449ca3cbfd55.log`、`logs/*`。Git 忽略 `artifacts/`；仓内无商业原始标签、无种子、无 `.cpio` 商业载荷、无商业 ext4。

## 限制与未证事项

- 仅完成 ADR-001 阶段 1 基础设施与**开源合成镜像**验证；商业统一 ext4 虽已离线构建并逐项回读，但**未启动商业 VM、未执行商业 ELF**，不宣称商业 init 成功、SELinux 策略授权、域转换、服务可用、M1/IPC/稳定/真机或因果。
- 开源探针的 `lgetxattr` 实测证明 ext4 原始 xattr 字节在 guest 可读回；与商业 SELinux 策略加载后 `security.selinux` 的 LSM 授权语义不同，须在后续 V1 单独取证。
- 压缩文件载荷由官方 `erofs-utils 1.9.4` `dump.erofs --cat` 读取，元数据/权限/属主/xattr 全部由自研 EROFS 解析器直读；未用展开树或 `file_contexts` 替代。
- 样式/策略/配置闭包目前为阶段 1 核心集合（728 项），后续 V1 若发现缺失路径必须在实测中报告，不能以静态推断补写成已通过。
- 本地内核配置 `HW_RANDOM_VIRTIO` 缺席，本轮 `RNDADDENTROPY` 实测成功；种子仅经随机命令行传递且未入任何日志/记录，但仍属宿主注入模型。
- R106/R107 历史产物与结论保持只读；本阶段不重做历史缓存审计、不启动 samgr 补丁/旧入口。

## 下一步与历史记录（2026-12-16 ordinal 2 订正；原过期文本保留为历史）

- **当前状态**：阶段 1 原范围 PASS 保持；唯一 V1 任务 [TASKS §4.5.119](../../TASKS.md#adr001-v1) 已完成 3/3 次且**主审最终 FAIL**；当前入口封存，不得续跑/绕开上限另起编号，V2/V3/R108 禁止。主审不接受 V1 实施路径（预审外 fork 观察器与动态写入助手、主动切自身 SELinux 上下文、`O_RDWR` 设备打开、约 12 s 主动 guest 关机）为合规 V1；详见 [`ADR-001-V1-OBSERVATION.md`](ADR-001-V1-OBSERVATION.md)。若未来重新实测，须用户新的明确决定并回归最小 bootstrap 与任务书只读观测范围；在此之前无新实验、不改商业原件/策略/配置、不放宽边界。

〔历史已否决：以下“现行下一步”为 V1 实施前旧表述，其中“准备并执行 V1/梯度验证”等已被主审 V1 FAIL/3-3 耗尽/入口封存结论取代；不得作为当前动作指令〕

- 旧下一步（历史）：主审最终 PASS 已回填（范围严格限基础设施/纯开源探针/商业镜像离线构建回读）；按唯一新任务 [TASKS §4.5.119](../../TASKS.md#adr001-v1)（`ADR-001-V1`）准备并执行同一干净隔离 VZ 的商业 init 首次实测（`enforcing=1`，`panic=0`，真实 PID1，原配置不改；梯度 `watchdog_service`→`ueventd`/Unix socket→`hilogd`/`hilog`，`samgr`/SA/`appspawn`/`foundation` 留 V2），证据仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`；未过或关键通路未打通禁止 V2，不启动 V2/V3/R108。

〔历史：ordinal 2 交付时原下一步，已被上述现行状态取代〕

> 交主审独立只读复核本阶段构建、静态审计、商业 ext4 构建产物（仓外私有）、11 项测试与 attempt 1 证据；主审确认开源隔离与功能通过后，再按新任务书进入商业 V1（同一干净 VM，`enforcing=1`，优先非 critical `watchdog_service`，逐步 `ueventd`/`hilogd`/`hilog`）并实测依赖闭包与 guest 资源；本阶段不得自行启动商业 VM 或 V1/V2/V3/R108。
