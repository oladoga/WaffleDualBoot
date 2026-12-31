# R106 · 目标服务单 ELF 第五只读 RAM ext4 载体、占位挂点与单文件绑定（阶段 1 离线构建 / 独立脱敏取证 / 预审交接，`LAB_ONLY_NOT_DEVICE_EVIDENCE`）

> 状态：阶段 1 离线构建、独立脱敏取证、公开来源核对与预审交接完成；本段**未启动 VM、未调用 runner、未执行商业 ELF、未创建 `once.used`/`run-*`/R106 消费目录、未启动任何新实验实例（R105 历史单次实例已结束）**。仅准备唯一后续审定入口 `python3 -B artifacts/r106/run.py --authorized-r106-once`，尚未调用。全部证据严格限定 `LAB_ONLY_NOT_DEVICE_EVIDENCE` 日志/静态/离线验收层；不声明商业开机、M1、服务可用/started/exec、SELinux 授权、域转换、IPC、稳定性、真机或因果。

## 0. R105 最终主审 PASS 回填与边界

- R105 最终主审结论（2026-12-16，仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`）：**PASS，仅限单次隔离 VZ 对顶层 `/etc/init.cfg` 绑定、导入日志顺序与 pre-init 顺序的取证/离线验收**。主审核验 ordinal 1–4 同一原执行线程 `redacted-thread`全部 completed、provider `claudeAgent`、实际模型 `deepseek-v4.1-flash`，Provider Session 保持 `UNKNOWN_DO_NOT_GUESS`。
- 严格范围/披露保持：唯一实测入口 `python3 -B artifacts/r105/run.py --authorized-r105-once` 曾 exit 4（session `f9f7aea61a62e0a6`，run `run-20261216T040647Z-f9f7aea61a62e0a6`，classification `LOG_REJECTED+STOP_UNVERIFIED+PID1_PARK_DEADLINE_STOP`，首错 `NATIVE_TOKEN_DIAG_MALFORMED`）；原 `run.json`（2,495 B `207abe3b…`）仍保留拒绝首错与 `stop.stop_complete=false`；随后仅对同一未改 raw（469,372 B `1d351ca9…`，3,902 LF，LF 断行并去行尾 CR）做限定离线兼容重算得 `EVIDENCE_ACCEPTED`，**未重跑 VM**；marker 63 B `f1068629…`、pre-run pins `96633308…` 保持。R105 归档 `401871ed7417d2076ca50269fdafac7ab896a3826842e57bd37d1c5c92574ea9` / 66,991,196 B / 587 项，第四 ext4 `96ab823f922a0f901e3056c5d0aa1bc3af08464d7ad4ee565a897e1396e4611b` / 131,072 B，`init` `62ce529c…` / 96,920 B。
- R106 不沿用 R105 单次任务额度或入口；R105 证据与基线全程只读。

## 1. 独立脱敏取证（从原件与既有 raw 计算，不预填）

取证程序 `artifacts/r106/static_audit.py` 只读仓外原始日志与已登记 L53 原件/缓存，计算并写出 [`artifacts/r106/static-audit.json`](../../artifacts/r106/static-audit.json)（15,139 B `734cae26…`）。输出只含计数、行号、域分隔/内容摘要、长度和结论；不含原始日志、服务/账号/组名、原路径、标签原文、种子或私人绝对路径；不变更 raw、不改 R105 归档/基线。

### 1.1 R105 raw 固定与全 token 交叉

| 项目 | 计算结果 |
|---|---|
| R105 raw | 469,372 B；SHA-256 `1d351ca9115fc2e7a861702ecb3c53efead555e446c72e87ec852712556c74a8`；LF=3,902；CRLF 行 3,902；LF 断行去 CR 后 3,902 行 |
| R105 run.json / marker | `207abe3b9b55bf2701dedeb460e284f95303bea0849f9a22221c4333a81c8f57` / 63 B `f106862947a500730200f7e7f633ea109fa87f650ba029a3594d4364d9359cf0` |
| 247 定义交叉 | R105 实际归档只读重建（`401871ed…`/587 项）与 L53 配置定义 247 个不同服务名、token 唯一；R105 事件 77 个唯一服务全部在定义内 |
| R93 历史非严格阳性 | raw 17,540,360 B `62fef24e73f2f43f8f7f9e08c18078e1c89a9ba4d8b0abc85b1055cca3db2429`；starting 4,611 行 / 77 唯一服务；started info 4,033 行 / 61 唯一服务 |

- R105 的 77 事件服务集合与 R93 starting 集合按完整 `R103-SERVICE-TOKEN-V1` token 精确相等；归档实际部署的 6 个目标路径所对应 61 个服务的 token 集合与 R93 started info 的 61 个唯一服务精确相等。R93 是历史非严格阳性回放，**不是可用服务证明、不是 R106 证据**。
- 97 组同名四联（前提为 `starting` 97 行；77 个唯一名）：57 个服务一次、20 个服务两次；序列仅两类：57×(start→662→678→fail)，20×(start→662→678→fail→start→652→678→fail)。`:662` 共 77 行、`:652` 共 20 行、`:678` 共 97 行、start failed 共 97 行。按服务名逐行关联、允许独立日志行交织；本次数据恰为两类完整序列，未按固定相邻行推断。
- `:662` 路径解析：77 行中 75 行路径字段与对应配置 `argv[0]` 完整相等；2 行长度均 161 B，分别在第 3158、3371 行，仅含配置路径前缀（实测前缀长度 16/19 与 44/59，均为前缀，剩余 3/15 字节被串口截断），仅按同名配置恢复候选并单列为截断，不冒充串口完整值。
- 22 个唯一配置目标路径：R105 实际归档中 6 个已部署目标匹配 61 个服务 / 79 次 starting 尝试（父目录 `/system/bin` 为 0755/0:0 普通目录，无软链；根 `bin` 软链目标为 `/system/bin` 且长度 11 字节摘要 `5a846af3…`）；其余 16 个未部署目标匹配 16 个服务 / 18 次尝试（父目录模式：14 个仅 `system`、`system/bin` 存在且无软链；1 个更深 6 级缺失；1 个 `system` 后第二级缺失）。

### 1.2 目标服务身份、配置事实与 AVC/子进程分离

- 目标服务完整 token：`cb84269fd6fee8b2e826c4580bc625c18416cf6d5f95a962007545397230b11e`（247 定义中唯一）。
- 唯一配置 `argv[0]` 原路径长度 17 B，SHA-256 `84e73dca85ab8446c155636095835ca5a55146c72092646fb465296131c31867`；属 22 个唯一目标之一，部署于 R105 归档，部署元数据 0:0 0755、普通文件，内容 651,320 B `10441cf141235bdb50e97425d48f4489cdf29f6656f8547bfd45b1e8eb244b1c`，与 L53 原件及 R105 归档条目逐字节相等（L53 提取树宿主属主与部署 0:0 不同，仅字节与部署元数据用于本包）。
- 配置事实（脱敏）：`uid` 为非数字字符串且在发行 passwd 第一字段中存在；`gid` 为 4 项非数字字符串数组且 4 项均被发行 group 覆盖；`critical = [1,1,60]`；`start-mode = "boot"`；`secon` 字段存在（12 B，摘要 `6f28364d…`）；`bootevents` 存在（21 B，摘要 `8c1f7786…`）；`permission` 20 项、`permission_acls` 2 项、`file` 1 项、`writepid` 1 项；无 `restart` 字段，由 OH6 默认策略/关键服务语义覆盖。
- R105 log 行 2587–2591（目标全 token）：2587 `:676 starting`；2588 `:662 pathArgs invalid` 且打印路径摘要与目标路径 SHA 完整匹配；2589 `pid=1 file getattr` AVC（path 为目标路径摘要，ino=83）；2590 `:678 IsServiceInvalid falied`；2591 `:1302 start failed`。目标另有 918 行 `gettok` 失败（全 token 匹配）、663 行 `bootfail` timer 记录（全 token 匹配）；目标名子串还出现在 662/663/2657/2658 等行（bootevent/路径命令文本），均非服务启动事件；分析器只按从服务名字段解析后计算的完整 token 匹配，不做子串判定。目标自身无 fork 报错、started info、ServiceExec、execv 失败、critical crash、restart、reboot/panic 行。
- 3 条 `pid=1 tclass=file perm=getattr` AVC：2580、2589、2594。2580/2594 路径摘要同为 `ed534d780b7b81ac95d1a32c96b0d04d9e911880fb09e640d4d487cb2e0c7c9d`（长度 19，ino=82），该共享程序路径在 247 定义中共被 192 个服务引用，R105 事件中 56 个服务、73 次 starting 尝试；2589 为目标唯一路径摘要 `84e73dca…`（ino=83），夹在上述两条同路径行之间。三行按路径摘要分类统计，**不因邻接关系推定因果、不宣称信号或重启原因**。全 raw `avc: denied` 共 17 行，其他 14 行为其他 pid/class/perm（`file:read` 11、`dir:setattr` 2、`dir:write` 1），与这 3 条分开保留。
- 子进程退出：raw 共 8 行 `Child process Unknown(pid N) exit with code : 127`（行 1852、2571、2573、3654、3656、3658、3660、3662；pid 65/66/67/70/74/75/76/77），目标无 started pid，8 条均与目标不关联，不与服务成功/失败混算。

### 1.3 目标 ELF 静态属性与解释器/依赖部署

- ELF：ELF64 little-endian AArch64，类型 ET_DYN（3），13 个 program header，30 sections。
- 解释器：25 B（含 NUL 26 B），摘要 `f74c535d943cf0296c3861ceea2610a5d05ad4cc5774163f84859815358f0fc8`，绝对路径位于 `/lib/`（2 级组件），通过归档根软链 `lib`（长度 11）解析到 `system/lib/` 下普通 0755 文件，大小 2,129,856 B，内容摘要 `816579c5db4ad3e76ead08972350b2275a0f587ce3afc64ab9be52b7ef557763`。
- `DT_NEEDED`：20 项、唯一 20 项，全部为裸相对名（长度集合 7–26），无 `RPATH`/`RUNPATH`；在 R105 归档/L53 树搜索 `/system/lib64`、`/lib64`、`/system/lib`、`/lib` 仅 3 项可解析，17 项缺失（归档中 system/lib64 普通文件 20 个、system/lib 1 个）。本包不打包额外依赖，不声明可执行成功。

### 1.4 标签原始规则（不修改策略/标签源）

- 从 L53 原始 `system`/`vendor` `file_contexts` 以 R101 固定语义（OH6 `label_file.c` 规则、PCRE2 严格锚定、原生 `ctxmatch.c` 独立交叉）计算目标原路径 `type=f`：命中 3 条 system 规则，行号 142、144、374，逆序/末选规则选 **374**；vendor 无命中；`cross_checked_native=true`。
- 标签文本长度 25 B，SHA-256 `187fa3ad44712e4258e96844236816f3e10d8c2767a2178c4bba41a5e8bc69ea`；按 libselinux `strlen+1` 编码含尾 NUL 为 26 B，xattr 摘要 `c787148a6cebd7a17bba62d9befd259a2a0ec8664b0a94175b02bdb8ea304776`。原始 EROFS xattr 未读取/未验证；不硬编码原标签字节；不对任何路径执行 `chcon`/动态 `setxattr`/`context=` 覆盖。

## 2. 公开来源核对（精确 commit / 行号 / SHA / 许可 / 适用与局限）

来源账本 [`r106-sources.json`](r106-sources.json)（116 条 = 75 条 R105 复用 + 35 条 R97 社区缓存 + 6 条新增公开文件；全部 116 缓存路径 SHA-256 复核通过；新取 6 文件共 300,163 B；R97 35/35、R101 35/35、R102 27/27、R103 39/39、R104 48/48、R105 75/75 复核记录在 `cache_verification`）。公开访问全部为只读 GET，不上传本地数据、不执行上游脚本/二进制；总读取远低于 200 MiB 限额。

### 2.1 OH6 `openharmony/startup_init@d6b79e48ac513d1737dd878b53311aa629bc81dc`（Apache-2.0，缓存 40,629 B `init_common_service.c` 等）

- `services/init/init_common_service.c:649–678`：`IsServiceInvalid` 在 `SERVICE_ATTR_INVALID` 已置位时 `:652` 返回失败；否则在 `:662` `stat(pathArgs->argv[0])` 失败（非 `/data/` 前缀）时置 `SERVICE_ATTR_INVALID` 并记录 `pathArgs invalid`（不是 ENOENT 证明）。`ServiceStart` 在 `:676` 先记录 `starting`，再在 `:677–680` 调用 `IsServiceInvalid`，失败时 `:678` 记录 `IsServiceInvalid falied` 并返回，**早于 `:691` fork**。
- `:691–702`：fork 成功/失败；`:695` 记录 fork 失败 errno，`:702` 记录 `started info name(pid uid)`；只有通过路径检查才到 fork/started。
- `:620–645` `RunChildProcess` 与 `:432–476` `InitServiceProperties`：子进程设置环境/文件/权限，失败以 `_exit(service->lastErrno)`；之后调用 `ServiceExec`。`services/init/standard/init_service.c:117–129`：`ServiceExec` 先记录 `ServiceExec <name>`（exec 前日志点），再 `execv`；失败返回 `[startup_failed]failed to execv isCritical errno name`。因此 `ServiceExec` 行不是 exec 成功证据，缺失败行亦不证明成功。
- `:791–817` `CalculateCrashTime`；`:884–958` `ServiceReap`；`:933–941` critical 分支在崩溃计数耗尽时调用 `ExecReboot("panic")`；`services/init/standard/init_reboot.c:26–35` 通过插件执行 panic/reboot；`services/init/standard/init.c:302` 亦见 panic 调用。目标 `critical=[1,1,60]` 表示 critical 标志 1、crashCount=1、crashTime=60；`ServiceReap` 首个崩溃计数达到 1 即可能请求 panic（实际行为依赖商业二进制与插件/配置，静态语义只给风险，不宣称发生）。
- `services/init/init_service_manager.c:696–748`（R104 缓存）解析 `critical` 数值或数组（3 元时校验 crash count/time > 0）；`:1287–1302` `StartServiceByName` 在 `ServiceStart` 失败后记录 `:1302 Service %s start failed!`。
- `services/modules/selinux/selinux_adp.c:44–84`：`LoadSelinuxPolicy` 加载策略后 `setcon`；`SetServiceContent` 读取配置 `secon` 并调用 `setexeccon(label)`，失败时 `_exit(INIT_EEXEC_CONTENT)`（`STARTUP_INIT_TEST` 外）。适用性：解释日志语义/域转换入口；局限：商业二进制可能带定制 hook，日志标签与源码行号仅作静态对照，不等同动态因果。

### 2.2 QEMU 变体 `openharmony-qemu/startup_init@41d893d0d4a57a4e8b416247cac18aafa850704f`（Apache-2.0；`init_common_service.c` 41,702 B、`standard/init_service.c` 13,104 B 新增缓存等）

- `init_common_service.c:670–686` `IsServiceInvalid`（`:683 pathArgs invalid`），`:703–750` `ServiceStart`（`:711 starting`、`:712–713 IsServiceInvalid`、`:726 fork`、`:730 failed fork` 文案差异、`:737 started info`）；`standard/init_service.c:269–297` `ServiceExec` 日志与 `execv` 失败文案；`init_service_manager.c`、`selinux_adp.c`（`setcon(label)` 位于约 105 行）等与 OH6 主线的差异表明 QEMU 分支存在定制；`harmony-contrib/ohos-qemu@81b4e759…` 脚本 4395–4421/6020–6029 的 QEMU 配置补项不采用。局限：QEMU 分支不是 L53 商业行为证明，仅用于日志模板/行号差异和风险对照。

### 2.3 R70 Linux 6.6 `openharmony/kernel_linux_6.6@14c77f1541a53e814d89ad6dea5f7f211f9895a6`（GPL-2.0，GitCode 原始文件）

- `fs/stat.c:165–177`：`vfs_getattr` 先调用 `security_inode_getattr`，失败即返回，不进入 `vfs_getattr_nosec`；`security/selinux/hooks.c:3154–3157` `selinux_inode_getattr` 以 `path_has_perm(current_cred(), path, FILE__GETATTR)` 检查；`:3415–3421` `selinux_inode_getsecurity` 在策略未初始化时返回 `EOPNOTSUPP`（read 路径）；与 R105 raw 中 pid=1 file getattr AVC 的钩子对应仅为静态语义，不推断 AVC 以外的因果。
- `fs/namespace.c:3654–3658` 将 `MS_NOSUID/MS_NODEV/MS_NOEXEC/MS_RDONLY` 映射为 `MNT_*`；`:4950–4961` `mnt_may_suid` 在 `MNT_NOSUID`、跨 namespace/非当前 userns 时返回 false；`include/linux/mount.h:25–27,47,58–63,92` 定义 `MNT_NOSUID 0x01`、`MNT_NOEXEC 0x04`、锁位与 `mnt_may_suid`。
- `fs/exec.c:111–114` `path_noexec`；`:907–951` `do_open_execat` 对普通文件 `path_noexec` 返回 `-EACCES`；`fs/namei.c:3224–3265` `may_open` 对普通文件 `MAY_EXEC` 且 `path_noexec` 返回 `-EACCES`；`fs/open.c:488–496` 同样拒绝 `MAY_EXEC`。→ 第五载体**故意不设 `MS_NOEXEC`**，保持可执行语义；`MS_RDONLY|MS_NOSUID|MS_NODEV` 保留。
- `fs/exec.c:1631–1684` `bprm_fill_uid`：`!mnt_may_suid` 直接返回，忽略 SUID/SGID；`security/commoncap.c:723–733` `get_file_caps` 在 `!mnt_may_suid` 时返回 0，忽略文件 capabilities；`:885–975` `cap_bprm_creds_from_file` 计算 secureexec。
- **`nosuid` 对真实域转换的限制（重要）**：`security/selinux/hooks.c:2238–2289` `check_nnp_nosuid` 判定 `nosuid = !mnt_may_suid(...)`；若新旧 SID 不同（域转换），除非策略启用 `nnp_nosuid_transition` 能力并允许 `PROCESS2__NOSUID_TRANSITION`，或目标 SID 是旧 SID 的 bounded SID，否则返回 `-EACCES`（nosuid 为 "Permission denied to file"）。`selinux_bprm_creds_for_exec`（`:2293–2408`）中：显式 `exec_sid`（服务配置 `secon` 经 `setexeccon`）分支在 `check_nnp_nosuid` 失败时直接返回 `-EACCES`；默认域转换分支失败则回退旧 SID 并检查 `FILE__EXECUTE_NO_TRANS`。因此第五挂载带 `nosuid` 时，目标服务的真实 SELinux 域转换可能被阻断；本包不降低标志、不改策略/规则/能力、不规避，列为明确局限；商业策略是否存在该 policycap/允许规则未验证，需实测日志确认。

### 2.4 社区缓存与新一轮公开检索

- R97 缓存 35/35 复核（[`sources.json`](sources.json)）：`0x535a/HarmonyMac@34b2b9d2…`（GPL-3.0-only 原创、initramfs 脚本 NOASSERTION；物理 ext4/内核补丁/switch_root，不可照搬）；`AnyHarmonyOSNext/anyhmos_xiaomi_sheng@8095782b…`（混合 provenance、无统一许可；内核级 Binder/access_token_id 补丁/独立内核）；`feice11/HarNOA@e102c073…`（Apache-2.0；`fastboot boot`/recovery/`hnshim.so` `LD_PRELOAD` 伪造 PID1 属红线禁止）；`harmony-contrib/ohos-qemu@81b4e759…`（MIT；QEMU 镜像/多盘拓扑，超出最小 RAM 约束）；`openharmony-qemu/startup_init@41d893d0…`（Apache-2.0；QEMU 定制日志/配置）。
- 新检索（2026-12-16，GitHub 公开 REST 只读 GET，小 JSON 保存于 `artifacts/r106/cache/meta/`）：全局 issue/PR 搜索 `"pathArgs invalid"` 命中 3 条、`"IsServiceInvalid"` 命中 1 条，均为无关仓库；`repo:openharmony/startup_init pathArgs` 与 `nosuid` 均 0 条；`repo:openharmony/third_party_selinux nosuid` 0 条；`repo:harmony-contrib/ohos-qemu selinux` 返回 4 条通用 PR（未涉及服务域转换/init nosuid 语义，不采用）；`commits?path=services/init/init_common_service.c` 元数据记录 pinned 之后的较新提交（如 `a35eddb…` 2026-07-31 文案调整、`4a68b30b…` 2026-08-25 多用户实例、`bcd47ac6…` 2026-09-22 按需 SA 修复；QEMU 分支 `ec232f9c…` 2026-08-14 等），仅记录上游演进，不采用为新行为证据。

## 3. 阶段 1 最小对照包设计（第五只读 RAM ext4 + 空占位挂点 + 单文件绑定）

### 3.1 归档与第五镜像

- 基线只读重建：从 R104 固定链重建 R104 归档后，用 R105 固定 `init`（96,920 B `62ce529c…`）与 R105 第四镜像（131,072 B `96ab823f…`，双次确定性构建复核）只读重放 R105 合成，校验 R105 归档 `401871ed…`/66,991,196 B/587 项。
- R106 仅新增/替换：
  1. 第五独立只读 ext4 镜像：**680 KiB（696,320 B）、1 KiB 块、680 块、inode 256 B×16、无 journal、UUID `17171717-2222-3333-4444-555555555555`、卷标 `R106TARGET`**；根 0755/0:0 无 xattr，仅含 1 个普通文件 `target`（中性名）0:0 0755、651,320 B，仅该文件带源规则 26 B `security.selinux` xattr；e2fsck 干净、debugfs 内容/xattr/根核对、双次构建确定；空闲 30 块/5 inode、镜像 SHA-256 `39b46853198a1cbc703c85a84d42452b3e7a2b8fb6a51926c64a6a197800c9a3`。
  2. 在 newc 归档以新条目 `r106-target-exec.ext4`（guest `/r106-target-exec.ext4`，长度 21、ino 853 唯一最大值+1、0100600/0:0/1 link、mtime 0）插入 trailer 前；仅含上述 696,320 B 镜像。
  3. 原目标路径的归档条目保持头元数据（ino 82、模式 0100755、0:0、nlink 1、mtime 0）不变，仅数据清空为 0 B 空占位挂点（raw 缩减 651,320 B）；该占位永不由 shim 执行。
  4. 替换 `/init` 为 R106 开源 shim（130,608 B `42b417d0…`），保留 R105 全部逻辑。
- 归档结果：**67,070,016 B**（<64 MiB，余量 38,848 B），588 项（585 条原有 raw 含 trailer 字节逐项不变，含 R105 第四镜像 raw 不变），SHA-256 `2ef90078321d8ed45eacc6369d8e6d46af2bef183b8af0e9f530514d453e4f8b`；由第五条目/占位/`init` 逆向重建 R105 归档字节精确（`reverse_r105_exact`）。R105 四个镜像/挂载、三个单文件绑定、全部原配置/服务/策略/内核/参数与 R70/R71 隔离完全保持。
- 清单：`contexts-manifest.json` 62,533 B `8e5b88e5…`；`config-manifest.json` 146,226 B `0444dd88…`（247 服务记录新增仅路径 SHA-256 哈希与目标元数据，无原始名/路径/值）；`archive-manifest.json` 7,871 B `8af7cb42…`；`manifest.json` 62,369 B `22e7e263…`；`runner` 76,296 B `53a03689…`（R70/R71 隔离同 R105：2 核/1 GiB/双串口+熵、无网络/盘/共享/socket/USB/图形/手机、`panic=0`、12 s+5 s、wrapper 20 s）；输出与源码 SHA 均记录在 manifest 并经 `verify106.py --check`/`audit_sources.py` 复核。

### 3.2 shim 行为与失败关闭（无回退）

- 继承 R105：种子/CRNG、旧三只读 ext4、第四只读+autoclear 1 KiB 第四 loop 挂 `/tmp`（`MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC`）、三单文件只读 `MS_BIND`（passwd→group→init.cfg）、三绑定/首导入/`/tmp` 还原等前后控制与逆序清理全部保留且未改标志。
- 新增 R106（在 R105 `pair_orig` 之后、`FDS` 之前严格顺序 12 个标记，`TR` 字段由分析器/验证器逐字段校验）：
  1. `HOA_R106_PRETARGET`：解密（header 内路径 XOR `0xA5` 混淆、运行时解码，二进制/头文件不含原路径明文）目标/共享路径；验证原路径为空占位（0 B、0100755、0:0、mnt=root）、`/bin` 别名同对象、共享程序负控（`ed534d78…`，29,176 B `4a37bb36…`，192 定义引用）完整元数据与内容摘要。
  2. `HOA_R106_TLOOP`：动态 `LOOP_CTL_GET_FREE` 取第五空闲 loop（与新号与旧 4 loop 均不同），核验节点 7:idx、backing statx dev/ino 与 `LOOP_CONFIGURE`（READ_ONLY|AUTOCLEAR、block_size=1024、中性文件名）、`LOOP_GET_STATUS64`/`BLKGETSIZE64`/`BLKSSZGET`。
  3. `HOA_R106_TMOUNT`/`TTARGET`：临时挂 `/tmp`，flags **`MS_RDONLY|MS_NOSUID|MS_NODEV`（无 `MS_NOEXEC`）**；核验 ext4 魔数/块大小、根 0755/0:0 无 xattr、目录恰 1 项中性名、mountinfo root=/、mountpoint=/tmp、ext4、opts 含 ro/nosuid/nodev 且不含 noexec、super ro、mnt_id 与 root/proc/dev/旧三/pair 三绑定均异。
  4. `HOA_R106_TFILE`/`TCROSS`：源文件路径与 fd statx 身份、模式/属主/大小、`security.selinux` 26 B 摘要、内容 651,320 B 摘要、源 mnt 属第五临时挂载、dev 等于 loop 节点、与旧 loop 区分。
  5. `HOA_R106_TBIND`/`TREADBACK`：单文件 `MS_BIND` 到原目标路径；绑后 statx（dev/ino=源、651,320 B、0100755/0:0）、新独立 mnt_id（与 root/proc/dev/旧三/pair 三绑定/第五临时挂载均异）、mountinfo root=/、mountpoint 摘要=目标路径摘要、ext4、ro/nosuid/nodev 且无 noexec、super ro、`/bin` 别名同 dev/ino/mnt、读回内容与 xattr 摘要匹配；任一失败即 `fail_stage` 精确 errno、逆序清理，**绝不执行空占位、绝不回退到未绑定文件**。
  6. `HOA_R106_TORIG`/`TCONTROL`：逐个复核 R105 三个绑定 mnt_id/dev/ino/内容/xattr/别名未变；复核共享程序前后同一 dev/ino/mnt/大小/内容；复核占位已被绑定文件替代且别名一致。
  7. `HOA_R106_TUMOUNT`/`TPOSTTMP`：正常 `umount2("/tmp",0)`，核验 `/tmp` 恢复为 root 视图空目录且快照匹配 pre-tmp；仅第五目标绑定与 R105 四挂载/三绑定持久。清理逆序：目标绑定→第五 `/tmp`→第五 loop fd→R105 三绑定→第四 `/tmp`→旧三挂载/loop→`/dev`→`/proc`；仅 stdio fd 检查保留。
- 无新增商业内容入仓；不打包额外依赖；**shim 不主动启动目标服务**（仅继续 exec `/system/bin/init`，由隔离 guest 内原商业 init 按原配置决定）；不解析 passwd/group/init.cfg/服务配置、不访问凭据、不调用 `getpwnam` 类模拟。

### 3.3 阶段 2 唯一审定入口（本段未调用）

- `python3 -B artifacts/r106/run.py --authorized-r106-once`：离线默认仅审阅/校验，不启 VM；本段未调用，无 `once.used`/`run-*`，`final_verify106.py` 输出 `UNCONSUMED_PREFLIGHT_OK`。主审预审交接后阶段 2 只能调用一次；独占原子 marker、签名副本、仓外 0700 暂存归档与 raw 日志，finally 清理归档/签名副本，失败不重试、不直接调 runner。
- `review.json`（103,958 B `99a12664…`）状态 `READY_AWAITING_MAIN_REVIEW_EXECUTION_HANDOFF`、`execution_authorized=false`、`runner_invoked_this_round=false`、`boot=NOT_RUN`、`commercial_execution=false`；由 `run.py --check` 复核。

### 3.4 分析器/验证器与历史回放

- `analyze106.py`（`r106_strict_analysis_v1`）：解析 R105+R106 严格 shim 标记、五 loop/五挂载/目标绑定+读回+共享控制+旧三绑定一致；任一缺失/重复/乱序/字段错误/无效 flags/root xattr 非 ENODATA/读回不符/清理失败拒绝证据。目标商业诊断严格按完整 token 匹配 starting、`:662`/`:652`/`:678`、fork 报错、started 及 pid、ServiceExec（仅 exec 前日志点）、execv 失败、pre-child 错误/警告、退出（仅按 token 或 started pid 关联，否则独立）、critical/restart/reboot/panic、gettok/bootfail、AVC（按路径 SHA 分开目标/共享，不因邻接推定因果）、cfg 导入诊断及对照服务统计；缺失/乱序/歧义标不确定；绝不把错误消失/静默/started 行/ServiceExec 行当作 exec 成功或服务可用。R105 raw 历史回放独立函数 `replay_r105`/`--replay-r105`（`HISTORICAL_R105_RAW_REPLAY_NOT_R106_EVIDENCE`），不改旧 raw，且同一 raw 直接作为 R106 证据被拒绝（缺 R106 标记）。
- `verify106.py` 严格校验产物、manifest、目标/占位/ELF/共享控制、归档反演、runner 绑定与证据；`final_verify106.py` 未消费预检并保留 stored/reanalyzed/recomputed 分离（消费态测试在临时目录合成夹具验证：stored 拒绝与同一 raw 离线接受、运行期 stop 重算并存，`--require-consumed` 未消费时拒绝）；`test_r106.py` 36 项单测（含目标标记全字段变异、缺失/重复/乱序/位置、五挂载/绑定/读回/负控、目标诊断正反例与不确定、R105 raw 回放、R93/OH6/QEMU 诊断、消费前后状态）。

## 4. 明确局限与风险（不得升级结论）

1. **`nosuid` 对真实域转换的可能限制**：见 §2.3。第五挂载固定 `ro,nosuid,nodev`（无 `noexec`）是任务约束；Linux 6.6 SELinux `check_nnp_nosuid` 在 `nosuid` 下可能对显式 `setexeccon` 域转换返回 `EACCES`，或默认转换回退旧 SID 后再检查 `FILE__EXECUTE_NO_TRANS`。商业策略能力/规则未验证；不削弱标志、不改策略、不绕过。
2. **依赖缺失**：目标 ELF 20 个 `DT_NEEDED` 仅 3 个在 R105 归档/L53 树解析，17 个缺失；解释器虽经根软链解析，但不保证动态链接/执行成功；本包不添加任何额外库/文件。
3. **`critical` 风险**：目标 `[1,1,60]`、`start-mode boot`；若商业 init 尝试启动且子进程崩溃，OH6 语义可能请求 `ExecReboot("panic")`（仅 guest 内）；shim 不启动服务，不推断实际崩溃/重启/因果。
4. **标签来源规则**：按 L53 `file_contexts` 原始规则计算（142/144/374 末选 374，25+1=26 B）；原始 EROFS xattr 未读取；不证明 SELinux 授权、域转换或策略允许。
5. **取证边界**：R105 raw 仅日志层、历史非严格阳性和静态钩子对应；R93 非严格历史阳性不是可用服务证明；不证明商业开机、M1、IPC、稳定性、配置恢复、服务 started/exec/可用或真机。
6. **阶段 1 未运行**：未启动 VM/runner、未执行商业 ELF、未消费唯一入口；所有运行期结论待主审预审并授权阶段 2 单次实测。

## 5. 离线验收记录（2026-12-16 UTC，`LAB_ONLY_NOT_DEVICE_EVIDENCE`）

- 首错/修复轨迹：初次构建因头文件重复定义 `g_target_ref` 修复；随后 `strings` 必需标记列表误列非字符串字段名修正；再后因 contexts-manifest 目标 `source_archive_path` 含原路径触发敏感字节检查，改为仅存路径 SHA/长度；其余为验证/测试键名对齐与 manifest contexts 字段（controls/token/path_sha）补齐；所有失败均在离线构建/测试阶段，无 VM/runner 调用。
- 验收命令（全部 exit 0，日志保存在 Git 忽略 `artifacts/r106/`）：
  - `python3 -B artifacts/r106/build.py --check` → 0（`build-check.log` 654 B `3fc206b5…`）；归档 `2ef90078…`/67,070,016 B/588 项/余 38,848 B，`init` `42b417d0…`，runner `53a03689…`，manifest `22e7e263…`。
  - `python3 -B artifacts/r106/run.py --check` → 0（`runcheck.log` 267 B `68fd960e…`，`READY_AWAITING_MAIN_REVIEW_EXECUTION_HANDOFF`、`runner_invoked=false`、signing ok）。
  - `python3 -B artifacts/r106/verify106.py --check` → 0（`verify-check.log` 219 B `3bffddba…`）。
  - `python3 -B artifacts/r106/final_verify106.py`（未消费预检）→ 0（`final-verify-106.log` 134 B `e9f59ad4…`，`UNCONSUMED_PREFLIGHT_OK`、marker/run_dirs 0、cleanup_ok true）。
  - `python3 -B -m unittest discover -s artifacts/r106 -v` → 0，**36/36**（`unittest.log` 4,596 B `6a7c1e1a…`，30.0 s）。
  - `git diff --check` → 0（空 `git-diff-check.log` 0 B）。
  - 来源/输出哈希审计 `python3 -B artifacts/r106/audit_sources.py` → 0（`source-output-audit.log` 990 B `58079d30…`：116/116 缓存文件 SHA 复核，9 个输出/源码/pin 校验，无 cpio/ext4/once/run，无私有路径）。
  - 独立静态审计 `python3 -B artifacts/r106/static_audit.py` → 0（`static-audit.json` 15,139 B `734cae26…`）。
- 阶段 1 状态：无 `once.used`、无 `run-*`、无 VM/runner/商业 ELF 执行；R105 基线/旧证据未改，未操作 Git 索引。不自行声明主审 PASS；交主审独立预审后按授权自动续接阶段 2 单次实验段。

## 6. 阶段 2 单次隔离 VZ 实测与事后离线验收（ordinal 2，2026-12-16 UTC，仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，非最终 PASS）

### 6.1 主审交接、冻结与唯一一次调用

- 主审已独立复核 R106 ordinal 1 全部阶段 1 交付（边界、build/run/verify/final-preflight/source audit/36 项测试/diff-check、目标 ELF/标签/单文件载体/归档逆向、R70/R71 VZ 配置、shim 成功与失败清理、目标 token 不确定性与 exec-success 限制），未发现阻断，阶段 1 仅限离线准备通过并正式给出 main phase-2 handoff；**不是 R106 最终 PASS**。用户既定隔离边界内自动推进授权持续有效，无需逐项确认/重新授权；每段结束只向主审交接。
- ordinal 2 先原子更新状态/TASKS 交接记录，核对同项目/工作树/单写者与全部源/清单/pin 未变，确认无 `once.used`/`run-*`/R106 staging/cpio/ext4；冻结完整 pre-run pins（`artifacts/r106/pre-run-pins.json`，16,315 B `20728ed4…`，57 文件 + 状态摘要 + 仓外 raw 路径/权限/哈希基线；无私有绝对路径/商业内容）。预跑 `build.py --check`、`run.py --check`、`verify106.py --check`、`final_verify106.py` 未消费预检、36/36 单测全部 exit 0（预跑日志不写入 artifacts/r106 保持 pin 不变）。
- 随后仅调用一次唯一入口 `python3 -B artifacts/r106/run.py --authorized-r106-once`，**exit 4**（一次，无重试/无直接 runner/无换入口/无 R107）：session `3c0f66145a775b0c`，run dir `run-20261216T071900Z-3c0f66145a775b0c`，console stdout `{"classification": "LOG_REJECTED+STOP_UNVERIFIED+PID1_PARK_DEADLINE_STOP", "runner_exit": 0, "session": "3c0f66145a775b0c", "summary_verdict": "EVIDENCE_REJECTED"}`（164 B `b716dd26…`），stderr 0 B。`once.used` 63 B `4f608fc2…`；`run.json` 2,496 B `dfa6103e…`，原样保留首错 `R106_EVIDENCE_R106_TBIND_ALIAS`、stored verdict `EVIDENCE_REJECTED`、`parse_error=null`、stored `stop.stop_complete=false`、`stop_errors=[]`。

### 6.2 实测原始日志与挂载/绑定/目标生命周期诊断（脱敏）

- 仓外唯一 staging `hoa-r106-5d0yqdd3/run-20261216T071900Z-3c0f66145a775b0c/`，父与 run 目录 0700，raw/control `control-3c0f66145a775b0c.log` 0600、53,504 B `3e9bdf97817440b76242eb42fa4a8e4265001a2ff2f01870cc562e1011c69a3c`（353 LF/CRLF）；payload 0 B；runner stdout 134 B；stderr 0 B；session 17 B 匹配；`run.json` 与元数据目录一致；staging archive 与 `runner.signed` 已清除，父目录仅 run dir；raw 仅仓外，仓内无 cpio/ext4/raw。单一 run/单一 marker。VM 结果 `started=true, timed_out=true, stop_clean=true, deadline_ms=12000, elapsed_ms=12193`，wrapper elapsed 12,296 ms，`runner_exit=0`，`wrapper_timed_out=false`：属于截止时刻干净停止（parked PID 1），**不等于开机或服务成功**。
- shim 日志结构（353 行；商业 Init 日志行数 **0**）：R88 BEGIN/MOUNT/SEED（无 RELEASE/EXEC）；R105 标记 61 条（含 abort；旧四挂载/三绑定/orig 等阶段完成，无 FDS）；R106 标记 7 条按序 `PRETARGET, TLOOP, TMOUNT, TTARGET, TFILE, TCROSS, TBIND`，随后 `HOA_R105_ABORT stage=target_bind_mountinfo errno=22 code=0 cleanup_ok=1`；无 `TREADBACK/TORIG/TCONTROL/TUMOUNT/TPOSTTMP`，无 `HOA_R88_RELEASE/EXEC`。
- 通过部分（原始日志事实）：PRETARGET 占位 0 B 同元数据/root 视图、`/bin` 别名同对象、共享程序 29,176 B `4a37bb36…` 校验；TLOOP 第五 loop index 4、backing 696,320 B、flags `0x5`、lo_device 与 backing dev/ino 交叉、logical_block=1024、ident_ok=1；TMOUNT flags `0x7`（`MS_RDONLY|MS_NOSUID|MS_NODEV`，无 `noexec`）；TTARGET 挂载在 `/tmp`、mnt_id `0x1d`（与已卸载的 pair `/tmp` 复用同一号，符合内核释放后重用）、与 root/proc/dev/旧三/pair 三绑定互异、ext4 魔数、opts `ro,nosuid,nodev,relatime`、super `ro`、无 `noexec`、根无 xattr、目录恰 1 项 `target`、target_ok=1；TFILE `target` 651,320 B 0755/0:0、dev 7:4、ino `0xc`、xattr 26 B `c787148a…`、content `10441cf1…`、file_ok=1；TCROSS cross_ok=1；TBIND `MS_BIND rc=0 errno=0 mounted=1`，目标 stat dev 7:4/ino `0xc`/651,320 B/0755/0:0、新 mnt_id `0x21` 与 root/proc/dev/旧三/pair 三绑定及第五临时挂载互异、`mi_ok=1 mi_mnt_id=0x21 mi_root=/target mi_mountpoint_ok=1 len=17 sha=84e73dca… mi_fstype=ext4 mi_opts=ro,nosuid,nodev,relatime mi_super=ro opts_exec_ok=1 noexec_absent=1`、别名 `/bin` dev/ino/mnt 一致 `alias_same=1`；但旧 shim 内置检查把单文件绑定 mountinfo root 误期望为 `/`（实际 `/target`），故 `mi_root_ok=0 bind_ok=0` 并触发 abort；`cleanup_ok=1` 表示逆序清理（目标绑定→`/tmp`→loop→R105 三绑定/四挂载→/dev→/proc）已执行。
- 目标 token 生命周期诊断（脱敏）：商业 Init 从未执行（shim 在 bind 核验阶段 abort，未到 release/exec `/system/bin/init`），目标 token 事件计数 `{}`，状态 `TARGET_NOT_MENTIONED`，attempt 0，target started/exec/exit/AVC/child/critical/reboot/panic 0，shared/control 事件 0（定义 192 保持静态）；未触发目标程序、未进入目标域转换/exec/服务生命周期；`TARGET_NOT_MENTIONED` 仅表示无记录，不确定且不推断失败/成功。正常 `/tmp` restore 阶段（TUMOUNT/TPOSTTMP）**未到达**；`/tmp` 还原只由 abort 逆序清理 `cleanup_ok=1` 体现，不声称正常路径还原完成。

### 6.3 首错、根因与最小离线修复（无 VM 重跑）

- 首错（stored `run.json`）：`R106_EVIDENCE_R106_TBIND_ALIAS`（因校验器对 TBIND 要求 `bind_ok==1`/`mi_root=='/'`/`mi_root_ok==1`，而旧 shim 输出 `mi_root=/target`、`bind_ok=0`、`mi_root_ok=0` 并 abort）。根因：单文件 `MS_BIND` 的 mountinfo root 是源文件在第五 ext4 内的路径 `/target`（与 R105 三 bind 的 `/passwd`、`/group`、`/init.cfg` 同语义），R106 旧 shim/分析器误按目录挂载 `/` 校验；另分析器误要求新 `/tmp` mnt_id 不得等于已卸载的 R105 pair `/tmp` mnt_id，实际内核在卸载后复用 `0x1d`。
- 保留首次证据：`artifacts/r106/history-phase2-prerun/`（0700，49 文件 0600，清单 4,477 B `a9f08643…`）保留原始 review/manifest/sources/engine/test/旧 analysis、`once.used`、首跑 `run.json`、console、pre-run pins、初始 post-run 失败日志（`postrun-prefix-*`）；仓外 raw 原样只读未改；完整 pre-run pins 未改。
- 最小离线修复（不重跑 VM/不调用 runner/不改包内 `init`/归档/runner/标签/策略）：仅修正 `analyze106.py`（1）TBIND 期望 mountinfo root 为 `/target`；（2）移除对已卸载 pair `/tmp` mnt_id 复用的错误互异要求；（3）加入严格限定的历史 abort 兼容：仅当 R106 前缀恰为前 7 个标记、TBIND `mi_root=/target`/`mi_root_ok=0`/`bind_ok=0`/`alias_same=1` 且其余字段全部通过、且 abort 恰为 `stage=target_bind_mountinfo errno=22 cleanup_ok=1` 时接受为 **abort 证据**（`r106_target.complete=false`、`shim_outcome=SHIM_ABORT_target_bind_mountinfo`、`negative_observation=true`、`legacy_bind_root_compat=true`），不要求后续 TREADBACK/ORIG/CONTROL/TUMOUNT/POSTTMP，不声称完整 shim 验证/绑定读回/正常 `/tmp` 还原/exec/服务/开机成功；任何别名、root、opts、cleanup、stage 或字段变异仍拒绝（新增回归测试含 6 类反例）。`shim.c` 与编译产物 `init`（130,608 B `42b417d0…`）、归档（67,070,016 B `2ef90078…`）、runner（76,296 B `53a03689…`）、contexts/config/archive manifests 保持与实测执行包一致；`build.py --update` 仅刷新 manifest 源哈希（`c892f8bb…`）并同步 `run.py` pin/review（`10c79a12…`）；旧 `review.json` 保留于预改快照。`test_r106.py` 增 legacy abort 严格正反例并适配消费后状态；`audit_sources.py` 支持单一消费态；新增 `postrun_stats106.py`/`postrun-stats106.json`（15,257 B `5cd5c0ad…`）。
- stored / reanalyzed / recomputed 明确分离：**stored `run.json` 不变**：classification `LOG_REJECTED+STOP_UNVERIFIED+PID1_PARK_DEADLINE_STOP`、verdict `EVIDENCE_REJECTED`、errors `[R106_EVIDENCE_R106_TBIND_ALIAS]`、`parse_error=null`、`stop.stop_complete=false`、`stop_errors=[]`；**reanalyzed**（同一未改 raw 离线重算）：verdict `EVIDENCE_ACCEPTED`、errors `[]`、`shim_outcome=SHIM_ABORT_target_bind_mountinfo`、`negative_observation=true`、`r106_target.complete=false`、`legacy_bind_root_compat=true`、`target_evidence_status=TARGET_NOT_MENTIONED`，仅表示 abort 取证被严格接受，**不是成功/开机/服务/域转换/exec 证据**；**recomputed runtime stop**（独立 raw/result/session 绑定）：`stop_complete=true`、errors `[]`、`started=true/timed_out=true/stop_clean=true/runner_exit=0/raw_binding_ok=true/result_valid=true/session_matches=true`，反映 VM 截止干净停止，不依赖分析 verdict，也不证明开机。

### 6.4 事后验收命令与首错

- 预跑（fix 前，全部 exit 0）：`build.py --check`、`run.py --check`、`verify106.py --check`、`final_verify106.py`、36/36 单测。
- 唯一运行后 fix 前（保留首错日志）：`final_verify106.py --require-consumed` **exit 1**（`CONSUMED_VALIDATED` 但 `reanalyzed_analysis_accepted=false`/`reanalyzed_analysis_errors=[R106_EVIDENCE_R106_TBIND_ALIAS]`，`recomputed_runtime_stop_complete=true`；`postrun-prefix-final-verify-consumed.log` 2,304 B `232c3554…`）；`build.py --check` exit 0（`postrun-prefix-build-check.log`）；`run.py --check` exit 0；`verify106.py --check` exit 0；36 项单测 **exit 1**（2 项阶段 1 未消费假设失败；`postrun-prefix-unittest-first-error.log` 5,807 B `cf74e701…`）；`audit_sources.py` **exit 1**（断言无 `once.used`/`run-*`；`postrun-prefix-source-audit.log` 439 B `c1e045fd…`）；`git diff --check` exit 0。
- 最小离线 fix 后全部 exit 0：`final_verify106.py --require-consumed`（`CONSUMED_VALIDATED`，stored rejected + reanalyzed accepted(abort) + recomputed stop true + cleanup ok，`final-verify-106-consumed.log` 2,251 B `f62ca7f7…`）；`build.py --check`（`postrun-build-check.log` 654 B `470d4453…`，manifest `c892f8bb…`，archive/init/runner 不变）；`run.py --check`（`postrun-runcheck.log` 267 B `c1864515…`，review `10c79a12…`）；`verify106.py --check`（`postrun-verify-check.log` 219 B `3bffddba…`）；**37/37** 单测（`postrun-unittest.log` 4,723 B `67ede10d…`，28.9 s）；`audit_sources.py`（`postrun-source-audit.log` 1,032 B `42b9f6ad…`，116/116 缓存，consumption_state `CONSUMED_SINGLE_PHASE2_RUN`）；`git diff --check` 空；独立 `postrun_stats106.py`（`postrun-stats106.json` 15,257 B `5cd5c0ad…`，stored/reanalyzed/recomputed 分离、单 run、权限、清理、快照与仓外基线核验全通过）。
- 首错修复补充：测试首次重跑因 `_make_consumed_fixture` 辅助在测试替换中误删失败（AttributeError），已按原夹具恢复并重跑 37/37；修复过程均在离线测试层，无 VM/runner 调用。

### 6.5 严格限制（不升级结论）

- 本次实测 raw 是 **shim 在 `target_bind_mountinfo` 阶段 abort 的证据（`cleanup_ok=1`）**，不是完整 shim mount/bind 验证或成功启动；TREADBACK/TORIG/TCONTROL/TUMOUNT/TPOSTTMP 与 exec `/system/bin/init` 均未执行；目标服务 token 无任何运行期事件（`TARGET_NOT_MENTIONED`），未启动/未 exec/未服务/未域转换/未验证 `nosuid` 域转换限制在本次实际发生（因为从未到 exec）。
- stored `run.json` 首错与拒绝态永久保留；reanalyzed 仅接受 abort 取证，不得解读为成功；recomputed stop 仅表示 VM 截止干净停止。
- 不声称商业开机、配置恢复、SELinux 授权、域转换、目标 exec 成功/服务可用、M1、IPC、稳定性或真机；不重跑、不改用旧 R105 入口/额度、不启动 R107；不自行声明最终主审 PASS，交主审最终独立复核。
