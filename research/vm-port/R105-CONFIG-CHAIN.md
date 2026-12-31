# 顶层 `/etc/init.cfg` 读取链、导入分支与第三单文件只读绑定（R105）· 来源、独立静态复现、构建与边界

2026-12-16（执行机 UTC，~02:24Z–03:45Z）。范围：R105 **阶段 1 仅离线**——R104 最终主审 PASS 回填、只读独立复现主审发现并脱敏留档、公开源码/社区检索核对、R104 终态只读重建、仅替换 `/init` 与第四 128 KiB / 1 KiB 块无 journal 只读 RAM ext4（同归档名 `r103-system-etc-passwd.ext4`）新增第三文件 L53 原始顶层 `/system/etc/init.cfg`、第三单文件只读 `MS_BIND`、分析器/验证器/测试/静态审计与交接。本阶段**未启动 VM、未调用 runner、未执行商业 ELF、未创建 `once.used`/`run-*`、未启动 R106**；旧 R104/R103/R102/R101/R100 及更旧产物、原日志、历史基线只读；未操作 Git 索引。逐文件固定 URL/commit/日期/字节/SHA-256/许可/行号/用途/局限见 [`r105-sources.json`](r105-sources.json)（75 条：25 新增 + 50 复用；R97 35/35、R101 35/35、R102 27/27、R103 39/39、R104 48/48 缓存哈希复核，新取 25 文件 773,845 B 全部 SHA 复核）。[`README.md`](README.md) 仅追加 R105 索引。

## 1. R104 最终主审 PASS 回填（严格范围与限制）

**R104 最终主审 PASS，范围严格仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE` 单次四镜像、双绑定、组名解析日志对照取证；商业开机 M1 未过、服务可用证据未建立、真实组表读取或 GID 正确、IPC、稳定、真机未证。**

- 主审核实 R104 ordinal 2 与 ordinal 1 同线程 `redacted-thread` 已 completed，实际模型 `claudeAgent/deepseek-v4.1-flash`。
- 主审独立核对 38 份旧快照、42 份预跑 pin、8 源码/9 输出、48 条来源、已编译旧结构及双对象 528 B/路径/摘要、R103 基线、持久化状态、原始串口和合成反例；原 `test_r104.py` `969a7fa0…` 与预跑副本 `88d7bb8b…` 保留，运行后首次 29/30 失败为过期未消费断言，仅修为严格兼容唯一消费态 `4d8b2f65…` 后 30/30 全过；接受该仅测试差异，保留首错、不重置 marker。
- shim 第二次 `MS_BIND` 后真实 `statx` 赋第二 `mnt_id`、`run.py` 只同步 manifest、商业分析器修复均经主审核实；`verify104.py --check`/`final_verify104.py --require-consumed`/`git diff --check` 均 0。
- 唯一实测会话 `688617aad8a24676`、marker `d3dba82d…`、`run.json` `11fa24a7…`、仓外 raw 194,766 B `cd654b0f…`/1,778 LF/单周期、空 payload、12,141 ms/12,238 ms 干净停止清理；主审重算 48 条逐删与 11 变异全拒。
- 三旧挂载 mnt 26/27/28，临时 29 卸载恢复，第四 loop 节点 7:3，两文件 inode 12/13，5 条 BINDSTATE 交叉 mnt 30/31，顶层配置对照保持。
- R103→R104 UID 失败 0、单值 GID 失败 15→0、数组警告 631 行/227 服务→2 行/2 服务，恰对应原两例外服务（token 前缀 `168b4a66…`、`c8328859…`），其他 225 个数组服务无警告；现有分析器 `WARNING_PER_SERVICE_COUNT_MISMATCH` 保守不确定不改，必须区分“警告逐服务静态数量不匹配”“全部名称集合/覆盖不等”“警告集合与发行未覆盖集合相等”和成员身份未知。
- parse error 16→1 为既有缺 path（与 R93 同名 token）；SetOwner invalid uid 4→0、invalid gid 4→0、owner 失败 4→3 为原序列前三，mkdir 14 与 mode 175 消息/顺序同 R103；access_token 目录 mkdir errno 13 于行 677，247 组 Lock/Unlock/gettok 完整三元组且 gettok 全名集等于 247 定义；顶层 `/etc/init.cfg` 错误 1（行 567）；pre-init 仅开始行 676；唯一 starting 行 1427 后 1428 `:662` path 检查失败，started/exec 0；11 组 crash_handler/reboot 请求，内核 panic/exitcode 0，具体信号未知；AVC 21 早 7 晚 14。
- **不推断信号与因果；保留 21 B 历史底层组表差异和原始 EROFS xattr 未知；不自判通过。**

## 2. 顶层 `/system/etc/init.cfg` 与导入链脱敏发现

仅用登记 L53 原件（仓外只读）与精确 commit 的 OH6 公开文件做静态对照；不记录原文、导入路径原文、服务名或内容差异字节。

- **L53 已部署顶层配置**：10288 B，SHA-256 `e7e102115c397f2d19c248dbca9c4d1b779fd5a12472c6f2e9a52645d40ca8ad`，归档条目 `system/etc/init.cfg` 模式 `0100644`、uid/gid 0/0，根视图 `/etc -> /system/etc`（`/etc` 为指向 `/system/etc` 的 11 B symlink，SHA `fa7072df…`；`/etc/init.cfg` 与 `/system/etc/init.cfg` 同对象）。底层原文件内容与新第四 ext4 第三文件字节相同，绑定只替换元数据/身份/标签，不替换配置内容。
- **OH6 `openharmony/startup_init@d6b79e48ac513d1737dd878b53311aa629bc81dc`（2026-05-22T08:11:15Z，Apache-2.0）`services/etc/init.cfg`**：10288 B，SHA-256 `ea0e7ec6b3e24599c1e9314cfbb5fd98ddfa8b52e2f08bd74c369500db9e1910`。与 L53 原件等长且**只差 1 字节**：行 167、列 46、job 索引 6（第 7 个 job）、命令索引 7（该 job 第 8 条命令）；差异内容不记录；全部 `import` 列表、pre-init job、其余 11 个 job 完全相同。
- **结构**：顶层自身 `services` 0 个、`jobs` 12 个、命令合计 160 条、`import` 3 条。pre-init job（索引 0，名称 `pre-init`）21 条命令，其中索引 3 与 4 为两条独立 `start`，服务 token 前缀（`R103-SERVICE-TOKEN-V1` 域 SHA-256 前 10 hex）分别为 `9f29989865`、`1806a2761a`；既有分目录控制服务前缀 `dd8ee8df35`。三者服务定义均在第三 ext4 的已部署分目录配置中唯一存在（路径哈希见静态审计），不是软链或未部署项。
- **域分隔哈希规则**（静态审计/配置清单只输出哈希/长度，不记录原文）：
  - 路径：`SHA-256("R105-CONFIG-PATH-V1\0" + UTF-8 path/expression bytes)`
  - 导入表达式：`SHA-256("R105-CONFIG-IMPORT-EXPR-V1\0" + UTF-8 expression bytes)`
  - 目标：`SHA-256("R105-CONFIG-IMPORT-TARGET-V1\0" + UTF-8 expression bytes)`
  - 服务 token：`SHA-256("R103-SERVICE-TOKEN-V1\0" + UTF-8 service name)`
  - 顶层路径域哈希：别名 `/etc/init.cfg` `25b9d799191677ceede401b2e537957a1c59441aed40805a1ef7b22ada30b338`；系统路径 `/system/etc/init.cfg` `53b4735f42b71268d0b9053e50a00d8fd58ccef7da27be61c9b0c0cba71a640a`。
- **三条顶层导入**：
  1. 表达式长度 17，无参数；经 `/etc` 别名映射到归档 `system/etc/...` 已部署的 L53 导入文件 884 B，SHA-256 `056097c625904fe48e81be8b1a129c567f39c92eafb641f7e065194c12bffd22`，模式 `0100644` 0:0；自身 0 服务、3 jobs（命令数 1/1/4，共 6）、1 条带参数嵌套导入（表达式长度 46、1 个 `${` 占位）。**R105 shim 不绑定、不重标、不解析该文件；它保持原根视图并作为独立前后负控。**
  2. 表达式长度 26，无参数，同经 `/etc` 别名；对应 `/system/etc` 路径未部署（`deployed=false`），归档中仅他处存在同 basename 文件（count 1，路径哈希记录），按语义**不算部署**。
  3. 表达式长度 42，含 1 个 `${...}` 参数占位，`/vendor` 字面路径未部署；R105 不硬编码展开、不补文件、不采用 QEMU 专用配置。
  - 表达式域哈希分别为 `9b80d133…`、`a46b5eb5…`、`d495ab63…`；嵌套导入 `5476f1ae…`；导入路径域哈希/目标域哈希见 `config-manifest.json` 与 `static-audit.json`。
- R105 只把登记 L53 的 passwd、发行 group、上述 L53 顶层 init.cfg 三文件放入新第四 ext4；第一导入文件不在绑定三文件内、不在 shim 源码或输出中记录路径/文件名。

## 3. R93/R104 历史日志只读回放新诊断（非 R105 实测）

使用新 `analyze105._config_chain_diagnostics` 对既有原始串口日志只读回放（CR 处理后；输出仅行号、域哈希、token 前缀与布尔，绝不冒充 R105 实测）。R104 raw 194,766 B/1,778 LF/SHA `cd654b0f…`；R93 raw 17,540,360 B/SHA `62fef24e…`。

### 3.1 R93 历史非严格阳性回放

- 行 576 `init_config.c:95` 导入尝试匹配顶层导入 0；
- 行 578 `:92` 参数展开失败匹配第一导入的嵌套参数表达式；
- 行 579 `:95` 导入尝试匹配顶层导入 1；
- 行 580 `:56` 未找到路径匹配顶层导入 1 的子配置目标（**子配置读取失败，不是顶层自身读取失败**）；
- 行 582 `:92` 参数展开失败匹配顶层导入 2。
- 轨迹 `[import top:0, param_fail nested:0, import top:1, subconfig_not_found top:1, param_fail top:2]` 在静态顺序秩 `[10,12,20,21,32]` 非降，无未知/重复/乱序；顶层自身读失败 0；满足严格 `:95 + :92` 路径/顺序匹配。
- pre-init job 起 641、完成 1065（成对）；starting 行 642/646/842 token 前缀依次 `9f29989865`/`1806a2761a`/`dd8ee8df35`（642/646 为 top-level pre-init 启动命令下游，842 为既有分目录控制服务）；两条顶层启动均在 config 读链与 pre-init 开始之后出现，故只读回放满足“顶层元数据恢复正向证据标准”（历史证据，非 R105 实测）。
- 不要求导入子文件全部可读；不以错误消失、日志静默或 cfg count 247 单独认恢复。

### 3.2 R104 历史回放

- init_config 行仅 2 条：行 563 `:108` boot mode 与行 567 `:56`；行 567 顶层别名路径域哈希匹配顶层自身，归类 `top_not_found`（不证明真实 errno=ENOENT）；`:95` 0 条、`:92` 0 条、子配置失败 0、参数失败 0；因此严格 95/92 与恢复正向均为 false。
- 唯一 starting 行 1427 token 前缀 `dd8ee8df35`，行 1428 为 `init_common_service.c:662` `ServiceStart pathArgs invalid`；pre-init 仅开始行 676、无 finish；与 R104 主审记录一致。
- **恢复判据**：必须找到按路径和顺序匹配的实际顶层 `:95` 和 `:92`、顶层具名服务 starting 与其下游，且无顶层自身读错误；不能只凭错误消失或 cfg count 247；不能要求所有导入子文件可读。

### 3.3 R104 静态 pre-init 同名 job、目录错误对应与时间线索

- R104 分目录 255 个配置中，名为 `pre-init` 的 job 共 **14** 个、静态命令合计 **391** 条。
- 单一配置路径 SHA-256 `425464f05845d6ea72e7695e825d36d4f12c77a0a7beb45b84592528538c1c54`（前缀 `425464f0`）的 pre-init job 14 条命令：前 9 条为 `mkdir`，路径 SHA-256 与 R104 连续目录错误行 1613–1621 的 9 个路径逐一**唯一同序对应**（9 个错误 errno 直方图 `{13:1, 2:8}`），紧随第 9–12 条为静态 4 条 `restorecon`，余 1 条其他命令。
- 行 1621 最后错误时间戳 0.300302 s，行 1622 首个 `ServiceReap init begin` 时间戳 1.306154 s，差 **1.005852 s**；OH6 `crash_handler.c:70–80` `SignalHandler` 在 pid 1 分支 `sleep(1)` 后 `DoCriticalInit`/`ExecReboot("panic")`。
- **静态邻接 + 开源 `sleep(1)` 仅为待证线索**：不宣称下一条命令实际执行、不宣称崩溃信号、不推断因果或所有命令均被调度；未修改这些命令、目录或处理器。

## 4. 公开源码、变体分离与社区检索（仅静态语义）

- **OH6 `startup_init@d6b79e48…`（Apache-2.0，2026-05-22）**：`services/init/init_config.c:39–50` `ParseInitCfgContents` 顺序解析 services/jobs/imports；`:52–67` `ParseInitCfg` 读取后缺失/`ReadFileToBuf` 失败与 JSON 失败分别报 `Cfg error, %s not found` / `failed to parse json`；`:69–101` `ParseAllImports` 对每条 import 调用 `GetParamValue` 展开，失败仅 `continue` 并打印 `cannot get value for %s`，成功打印 `Import %s ...` 后递归 `ParseInitCfg`；`:103–129` `ReadConfig` 常规分支调用 `ParseInitCfg(INIT_CONFIGURATION_FILE, NULL)`。源码行标签（缺失 `:57`/参数 `:93`/导入 `:96`）与部署 L53 日志标签 `:56`/`:92`/`:95` 存在 1 行编译偏移，不得把源码行号当商业日志行号。`services/utils/init_utils.c:139–174` 显示 stat/size/fopen/calloc/fread 多种失败均返回 NULL，由调用者统一打印 not found，日志无法区分实际 errno。
- **标准 init 与 trigger/service 语义**：`standard/init.c:144–160` boot job start/finish 日志，`:327–348` 读配置、打印 cfg count、按 pre-init/init/post-init 顺序 PostTrigger；`trigger_processor.c:96–118` `ExecuteQueueWork`（boot 触发 1+MAX_TRIGGER_COUNT_RUN_ONCE 队列执行），`:235–273` `ParseTrigger_` 命令上限与 `AddCommand`；`trigger_manager.c:28–63` `AddCommand` 追加到 `trigger->lastCmd`（同名 trigger 命令会串接），`:272–292` `UpdateJobTrigger` 按名称查已有 JobNode 并复用、仅在 condition 为空时复制条件；这些仅解释静态同名 job 聚合语义，**不证明 R104 哪些命令被调度**。`init_common_service.c:649–680` `IsServiceInvalid`/`ServiceStart` 的 `starting`/path 检查失败日志；`init_common_cmds.c:342–385` mkdir/chmod/SetOwner/插件 restorecon；`standard/init_cmds.c:341–377` `DoRestorecon`；`selinux_adp.c:110–151` restorecon 插件注册；`crash_handler.c:43–80` 信号表、begin/end、`sleep(1)`、`ExecReboot("panic")`。均为静态语义参考，不是商业调用、授权、错误成因或可信标签证明。
- **QEMU 变体严格分开**：`openharmony-qemu/startup_init@41d893d0d4a57a4e8b416247cac18aafa850704f`（Apache-2.0，2026-11-13）`init_config.c:40–108` 增加 `IMPORT_MAX_LEVEL`/`depth` 检查，日志行号变为 `:61`/`:100`/`:103`，与 OH6 `:57/:93/:96` 及商业 `:56/:92/:95` 全部不同，不可混作同一实测；`selinux_adp.c`、`standard/init_cmds.c`、`init_utils.c`、`standard/init.c` 等同理只作变体对照。
- **harmony-contrib/ohos-qemu@81b4e7598012d78d87cdc85755f7b7d45ea4668a（MIT，2026-12-13）**：`scripts/package_standard_qemu.sh:4395–4421` 注入 QEMU 专用 regulatory cfg job；`:6020–6029` 中 `require_image_file_contains` 要求 `init.cfg` 含 `mkdir /dev/shm` 与 `export PATH ...` 定制项；社区 issue #45 与 PR #52 正是该 QEMU 专用 `/dev/shm`/PATH 补充；**不采用 QEMU 专用配置或补命令**，不把社区项目行为当 OH6/商业行为。其他 R97 三仓启动脚本检索范围与结果保留既有索引边界。
- **R70 内核与同发行标签/构建语义**：复用已缓存 R70 `kernel_linux_6.6@14c77f15…` `fs/xattr.c:443–457`、`security/selinux/hooks.c:1429–1502,3415–3421`（`security.*` 策略前底层存储 vs 策略授权）、`fs/ext4/xattr.c`/`xattr_security.c`、loop/stat/super 等；同发行标签由构建期 L53 `file_contexts` 源规则严格计算（libselinux `label_file.c/label_file.h/regex.c/label_support.c`、`setfilecon.c`/`lsetfilecon.c` `strlen(context)+1` 含 NUL；OHOS `build` `mkextimage.py` 与 AOSP e2fsprogs `create_inode.c` 原样拷贝 xattr 值），离线用 R100 pinned e2fsprogs 1.47.2 `mke2fs/debugfs/e2fsck` 构建与回读。原始 EROFS xattr 未读取/未验证。
- 公开社区检索（GitHub REST issues/PR search）：6 个查询中 0 结果 4 个；`harmony-contrib/ohos-qemu init.cfg` 返回 issue #45 与 PR #52（QEMU 专用，不采用）；`package_standard_qemu` 0；记录于 `r105-sources.json`，仅作可用性/上下文，不是行为或因果证明。

## 5. R105 阶段 1 实现与脱敏验证

- **基线只读重建**：R104 终态归档 `4f335c72ae63f35fe5ef09d38fa702d74b6436d341f20ae2c3d7a89cba0e0ec1`/66,973,892 B/587 项、manifest `255e9583…`、review `0779c4be…`、init `ddce4d2c…` 固定；R105 build 在私有 `hoa-r105-*` 临时目录内以 pinned R104 build 只读重建链一次（R104 products_full 及内部旧临时根全部重定向到本轮私有临时子目录，不写旧目录、不调用旧 runner）。
- **归档**：`401871ed7417d2076ca50269fdafac7ab896a3826842e57bd37d1c5c92574ea9`/66,991,196 B/587 项/余量 117,668 B（<64 MiB）；585 条原始记录含 trailer 逐字节不变；仅替换 `/init`（96,920 B `62ce529c…`，原 79,616 B `ddce4d2c…`）与第四镜像条目（原 `829e2949…`/131,072 B；新 `96ab823f922a0f901e3056c5d0aa1bc3af08464d7ad4ee565a897e1396e4611b`/131,072 B）；反向重建 R104 摘要精确等于 `4f335c72…`；三旧镜像 `e2848bf3…`/`481af382…`/`ba2c31fb…` 与聚合 `f037e89c…`、`/etc` 链接、底层 passwd/group/init.cfg 原始字节全部保持。
- **第四 ext4**：128 KiB/1 KiB 块/128 块/16 inode/256 B inode，无 journal、ext_attr/extent/metadata_csum、e2fsck clean；严格仅根目录 + 3 文件，按 passwd → group → init.cfg 写入，余 83 块/3 inode；根无 xattr（`ea_get security.selinux` 负 `-ENODATA`）。文件属性：passwd 13,589 B `c2955d03…` 0:0 0644；发行 group 8,675 B `580f6cf0…`（无 21 B 历史补充）0:0 0644；L53 顶层 init.cfg 10,288 B `e7e10211…` 0:0 0644。三文件安全标签均按 L53 两份源规则 PCRE2+native 交叉计算，命中 system 行 142/145（选 145；vendor 无命中），标签长 29 B+NUL=30 B，标签文本 SHA `3802be63…`、xattr 值 SHA `7c525d50…`；不硬编码标签。双次重建字节一致、`e2fsck -fn`、debugfs 逐文件回读原字节/mode/uid/gid/ea 长度与摘要；不加任何其他元数据；第一导入/父目录/服务可执行文件/data 均未补元数据。21 B 历史 staged group 差异与挂载布局变化保留披露、不唯一归因标签。
- **shim（开放 `/init`，96,920 B `62ce529c…`）**：复用 R104 公共逻辑并泛化三文件/三绑定：旧三只读 loop/ctx 挂载不变；第四 1 KiB 块 loop（临时挂 `/tmp`、自动清理、只读）；`/tmp` 内三文件 path/fd statx dev+ino/mode/uid/gid/size/mask/内容+xattr 摘要、同第四 loop dev 三非零互异 ino 交叉；三次单文件只读 `MS_BIND` 顺序 passwd→`/system/etc/passwd`、group→`/system/etc/group`、init.cfg→`/system/etc/init.cfg`；每次绑定后用真实 `statx` 回读该绑定 `mnt_id` 再做后续交叉输出，三 `mnt_id` 互异且异于 root/proc/dev/old3/tmp/loop；阶段闭合：挂载前 NEGCTRL、PREPWD/PREGRP/PRETMP；临时挂载/MIDCTRL/IMPCTRL；每次绑定 BINDSTATE（bind1/bind2/all/final）与 MIDCTRL（tmp_mounted/bind1/bind2）、IMPCTRL（pre/tmp_mounted/bind1/bind2/bind3/final）；卸载 `/tmp` 后 POSTTMP 恢复空目录原状态；ORIG 验证顶层 init.cfg 已绑定新对象（内容不变、身份改变、最终绑定 mnt/inode/摘要）、group 绑定发行文件、`/etc` symlink/链接目标与首导入文件原根视图/内容摘要/身份不变；首导入文件由 shim 在 `/system/etc` 内以唯一 884 B+SHA 匹配发现（只输出长度/哈希、不打印或内嵌原名；不解析配置、不调用 getpwnam/getgrnam/getgrent、无凭据访问、无 chmod/chown/mknod/setxattr/context=）；旧负控 `/etc` 与首导入为独立前后负控；失败真实 stage/errno 逆序清理（第三绑定→第二绑定→第一绑定→tmp→第四 loop→旧三 ctx→dev→proc）不回退 exec；`/tmp` 已正常卸载后再 FDS/RELEASE/EXEC；stdout 仅保留 seed/stdio 协议。
- **分析器/验证器/入口**：`analyze105.py` 严格 R105 marker/字段/阶段序列解析，区分顶层 not found/JSON 失败、导入尝试、子配置错误、参数展开失败、顶层自身读错误、未知格式/行号变体/QEMU/OH6 分离、重复/乱序/字段漂移；`config_chain_diagnostics` 对 R93/R104 只读回放显式标注非 R105；保留 UID/GID（单值/数组/例外）、parse、SetOwner/mkdir/mode、token 锁/目录三元组、crash/panic/exit、AVC 早/晚与 starting/started/exec 独立计数与“不确定”判定；不因错误消失/静默/cfg 247 推导成功或恢复。`verify105.py` 对 manifest/contexts/config/archive 多层绑定、三文件镜像/三绑定字段、只读/确定性/回读/反向 R104、runner 字符串/绑定、无硬编码运行期 id 做严格校验；`run.py` 仅准备 `--authorized-r105-once`（未调用），`review.json` 决策 `READY_AWAITING_MAIN_REVIEW_EXECUTION_HANDOFF`、`execution_authorized=false`、`runner_invoked_this_round=false`、`boot=NOT_RUN`；`final_verify105.py` 未消费预检 `UNCONSUMED_PREFLIGHT_OK`。`test_r105.py` 29/29 离线通过（含实际编译 ELF ctx/pair 结构 752 B 与变异、三 bind slots/交叉/阶段闭合/负控/清理、R93/R104 合成与历史回放、UID/GID/SetOwner/token/crash/AVC、消费前后状态）。
- **独立脱敏静态审计**：`static_audit.py` 只读生成 `static-audit.json`（24,431 B `7e092bca…`）：L53/OH6 精确对照、导入域哈希、三服务路径部署、首导入未绑定、R93/R104 回放、14 pre-init/391 命令、首 9 mkdir 与 1621 错误对应、4 restorecon、时间差 1.005852 s、重复核对的 R104 观测；无原始行/名字/账号/组名值/标签/种子/私有路径/导入路径原文。
- **阶段 1 验收（全部退出 0）**：`python3 -B artifacts/r105/build.py --check`（日志 `build-check.log` `ddb2494f…`）、`python3 -B artifacts/r105/run.py --check`（`runcheck.log` `550bf985…`）、`python3 -B artifacts/r105/verify105.py --check`（`verify-check.log` `7a9ee48f…`）、`python3 -B artifacts/r105/final_verify105.py`（`final-verify-105.log` `e9f59ad4…`，`UNCONSUMED_PREFLIGHT_OK`）、`python3 -B -m unittest discover -s artifacts/r105 -v`（`unittest.log` 29/29 OK）、`git diff --check`（空）。关键 pin：`build.py` `7f266f04…`、`shim.c` `4da9fb63…`、`analyze105.py` `354f5da1…`、`verify105.py` `93e58a63…`、`run.py` `f1e54169…`、`final_verify105.py` `36170c95…`、`test_r105.py` `5abdc9dc…`、`static_audit.py` `8a51cffa…`、`init` `62ce529c…`、`runner` `0cc0a096…`、`manifest.json` `e494c640…`/42,872 B、`contexts-manifest.json` `d6095654…`、`config-manifest.json` `dc07b561…`、`archive-manifest.json` `5074bdc3…`、`review.json` `ff89c4a6…`/57,635 B。阶段 1 无 `once.used`/`run-*`/VM/runner/商业 ELF/R106；首错、修复与开发日志见 `artifacts/r105/development.log`。

## 6. 限制、风险与交接给主审

- **证据口径**：严格 `LAB_ONLY_NOT_DEVICE_EVIDENCE`；M1 未过；不证明商业开机、服务可用、配置读取恢复、真实组表读取或 GID 正确、SELinux 策略授权、IPC、稳定性或真机行为；不自判主审 PASS。
- **原始 EROFS xattr 未验证**；新镜像标签按源规则构建；根镜像不标注；第一导入不绑定/不重标；21 B 历史底层 group 差异与布局变化保留披露。
- **导入/配置静态语义不证明商业执行**：OH6/QEMU 行号差异严格分开；R93/R104 回放是历史非严格证据，不保证 R105 运行会重现；顶层顶层 :95/:92 匹配需实际 R105 日志出现才可作正向；错误消失/静默/cfg 247 永远非充分条件；不要求导入子文件全部可读。
- **时间/邻接线索**：1.005852 s 与开源 `sleep(1)` 仅待证线索，不宣称下条命令执行、信号、因果或调度；未修改命令/目录/处理器。
- **未来阶段 2 隔离与风险（仅 R70/R71 VZ）**：2 核/1 GiB、双独立输出串口+熵，无网络/存储盘/共享/socket/USB/图形/手机；guest 自身私有 RAM 只读 loop；`panic=0`、12 s+5 s、wrapper 20 s；独占原子消费再调用一次、失败不重试、不直接调 runner。**专门记录风险**：顶层原厂 guest 自带作业（含 pre-init/后续 job、导入文件）可能在 isolated guest 内对 guest 临时 `/dev`、`/proc`、`/sys`、`/data` 做系统初始化（含节点属性和 mount 请求），与人为改动区分；阶段 2 已核对/需继续核对无物理盘/共享、无外接后端、无额外内核模块或 swap/zram 动作、原配置不增删；guest 局部残留只在隔离 VM 内，不推断宿主效果。
- **未完成/交主审**：阶段 2 尚未运行；`--authorized-r105-once` 未调用；`once.used` 未创建；R106 未启动；R104/R105 自身 executor threadId 留待主审 T3 回执补录（不猜 Provider Session）。

## 7. R105 ordinal 2 阶段 2 唯一一次实测与事后只读验收（2026-12-16 UTC）

- **接手与冻结**：主审核实 ordinal 1/2 同线程 `redacted-thread` completed、provider `claudeAgent`、实际模型 `deepseek-v4.1-flash`（Provider Session 不猜）；ordinal 1 主审预审通过仅代表交接、不是最终主审 PASS。阶段 2 前只读冻结 `artifacts/r105/pre-run-pins.json` `96633308…`/7,580 B（37 文件+状态快照，未消费/无 run-*、无 `hoa-r105-*` staging、R105 无 cpio/ext4；历史旧轮忽略 cpio/ext4 只读未动）。
- **唯一一次调用**：`python3 -B artifacts/r105/run.py --authorized-r105-once` 只调用一次（UTC 04:06:19Z–04:07:00Z；run `20261216T040647Z-f9f7aea61a62e0a6`，session `f9f7aea61a62e0a6`）；**入口 exit 4**，classification `LOG_REJECTED+STOP_UNVERIFIED+PID1_PARK_DEADLINE_STOP`，runner_exit 0、result started=true/timed_out=true/stop_clean=true、wrapper 12,228 ms、result 12,129 ms、deadline 12,000 ms、result_count 1、空 payload。首错：`NATIVE_TOKEN_DIAG_MALFORMED`（原 `run.json` `207abe3b…`/2,495 B、`once.used` `f1068629…`/63 B、原始串口 `1d351ca9…`/469,372 B 3902 LF/CRLF/单周期、stdout `c27549df…`/134 B、stderr 0 B、授权 console `9307d01d…`/164 B，全部原样保留未改；仓外 staging raw 0600 保留；签名副本/归档已清理；未重试、未直接调用 runner）。
- **首错根因**：串口行长约 160 字符截断 16 条 `Create directory` 失败行与 2 条 owner 失败行（无末尾 errno/句点）。R104 原有 `_native_token_diagnostics` 只在同时含 `Create directory` 与 `failed, err=` 的 3 条截断行（2911/3524/3531）正则失败时计入 `malformed` 并触发整份日志拒绝；`_setowner_mode_diagnostics` 把 16 条截断 mkdir 与 2 条截断 owner 计为 malformed；其余 shim/配置链/诊断均已通过解析。首次事后 `final_verify105.py --require-consumed` exit 1（`CONSUMED_VALIDATED`/analysis rejected/NATIVE_TOKEN），首次 unittest 1 项失败为旧“未消费”断言（`once.used` 已存在），其余 build/run/verify/git diff 均 0。
- **限定离线兼容修复（不改 raw/marker/run.json、不重跑 VM；原件与首错保留）**：先将预跑原件/首错日志 47 项归档 `artifacts/r105/history-phase2-prerun/` 48 项（0600，`history-phase2-prerun.sha256` 记录；包含旧 `analyze105.py`、`manifest.json`、`review.json`、`run.py`、`test_r105.py`、`TASKS.md`、`development.log`、预跑/首错日志及研究文档）。仅做：`analyze105.py` 将长度 ≥160 且无末尾句点的串口截断 Create directory 行归为 `truncated_serial_createdir_lines`/行号（不判 malformed）、owner/mkdir 截断行归为 `truncated_serial_lines`（不判 malformed），完整但未知格式仍为 malformed/拒绝；`test_r105.py` 兼容唯一已消费状态并新增截断 vs 畸形回归（30 项）；离线重建仅 `analyze105.py`、`manifest.json`（源 pin）、`review.json`（pin）、`run.py`（MANIFEST pin）与测试变化，`init`/`runner`/`contexts-manifest`/`config-manifest`/`archive-manifest`/静态审计/归档字节全部与预跑一致。原 `run.json` 仍保原 `LOG_REJECTED`/`EVIDENCE_REJECTED` 首错，不重写；仅对未改原件原始串口离线重算得 `EVIDENCE_ACCEPTED`/`SHIM_MOUNTS_VERIFIED_EXEC`。
- **事后验收（兼容修复后）**：`final_verify105.py --require-consumed` exit 0（`CONSUMED_VALIDATED`/`analysis_accepted=true`/`raw_binding_ok=true`/`session_matches=true`/`result_valid=true`/`stop_complete=true`/`cleanup_ok=true`）；`build.py --check`/`run.py --check`/`verify105.py --check`/30 项单测/`git diff --check` 全 0；独立脱敏统计 `postrun_stats105.py`/`postrun-stats105.json` 复核原始串口（无原始行/名字/值/路径）。
- **实测日志层结果（仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`；采集/重算非启动成功，不推断真实配置恢复/SELinux 授权/服务可用/M1/IPC/稳定/真机/因果）**：
  - shim：无 abort、完整验证；三绑定 mnt_id passwd=30/group=31/init_cfg=32 三值互异且与 root/proc/dev/tmp/old3 独立；9 条 BINDSTATE、6 阶段 IMPCTRL、3 阶段 MIDCTRL 全部 ok；NEGCTRL/ORIG ok，顶层 init.cfg 绑定最终身份改变、group 最终绑定发行文件；首导入 884 B `056097c6…` inode 94 dev 0:2 mnt 1、六阶段 matches_pre 全真（仍原视图未绑定）；`/tmp` 卸载恢复；fds 仅 stdio；loop 4 互异/临时挂载与三绑定交叉通过。
  - 顶层配置链日志层：行 582/584 top `:95` 导入 0/1、583/585 子配置 `:56` 未找到、587 top `:92` 参数展开失败；静态顺序秩 `[10,11,20,21,32]` 非降、无顶层自身读取失败、严格 `:95+:92` 路径/顺序匹配 true；pre-init 696 起/1850 完成对（diff 107,479 us）；两个顶层具名服务 starting 697/701（之后各自 pathArgs invalid 698/699、702/703，start failed 700/704，started/exec 0）；既有分目录控制服务 starting 1476（path invalid 1477/1478）；后续 job 27 对、1 个未配对 start。上述仅说明日志匹配预定义顶层链正向条件，不单独证明真实读取/恢复/服务可用，不要求导入子文件全可读。
  - 商业观测（与 R104 不可直接等量比较）：cfg count 247 `PRESENT_POSITIVE`、顶层 cfg 错误 0、子配置错 2、读目录失败 9（errno 2）；UID 失败 0、单值 GID 错误 0、数组警告 2 行/2 服务（static mismatch 保守不确定保留）、parse error 1 缺 path（token SHA `0bfd5361…`）；gettok 247 全名集等于 247 定义、Lock/Unlock/gettok 完整 247 组；token 访问目录 mkdir errno `{2:1,13:1}` 首行 726，其他目录 485；service starting 97 唯一 77、started 0、exec 0、pathArgs invalid 77、IsServiceInvalid 97、start failed 97、child exit code 8/信号 0、critical crash 0；crash_handler begin/end/ExecReboot 0、内核 panic 0、exitcode 0；AVC 17（早 17、晚 0）；SetOwner invalid uid/gid 0；owner 失败 454（369 路径，errno `{2:439,13:15}`，截断 2）；mkdir 失败 487（errno `{2:432,13:55}`，截断 16）；mode 失败 661（dev 233/sys 382/other 46，截断 52）；malformed 均 0。
  - 结论：严格仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`；原采集 exit 4 与首错保留，兼容重算 EVIDENCE_ACCEPTED 不等于商业开机/M1/配置真实恢复/服务可用/组表读取/GID 正确/SELinux 授权/IPC/稳定/真机/因果证明；不自行声明最终主审 PASS，不启动 R106；原厂 guest 自身作业对 guest 临时 `/dev`、`/proc`、`/sys`、`/data` 的初始化/节点属性/mount 请求与人为改动区分、无物理盘/共享/外接后端/额外模块/swap-zram、原配置不增删等边界继续列给主审。

## 8. R105 ordinal 3 最终验收输出语义澄清（2026-12-16 UTC，仅离线）

主审 final review 发现唯一修正项：旧 `final_verify105.py` 输出 `parser_refusal_preserved=false` 由 `bool(run.parse_error)` 产生，但原始保存 `run.json` 的 `parse_error=None`、`summary.verdict=EVIDENCE_REJECTED`、`summary.errors=[NATIVE_TOKEN_DIAG_MALFORMED]`、`classification=LOG_REJECTED+STOP_UNVERIFIED+PID1_PARK_DEADLINE_STOP`、`stop.stop_complete=false`；改后分析器对同一未改 raw 离线重算为 `EVIDENCE_ACCEPTED`、重算 runtime stop complete 为 true。ordinal 3 仅作离线报告语义澄清（未运行 VM、未调用 runner、不改 raw/marker/run.json、不启动 R106），预改前 17 项快照 `artifacts/r105/history-ordinal3-prerun/`（0600，清单 `a13a014e…`）；既有 `history-phase2-prerun` 48 项哈希保持全通过。`final_verify105.py` 移除标记性 `parser_refusal_preserved`，独立输出 `stored_run_classification`、`stored_run_analysis_verdict`、`stored_run_analysis_errors`、`stored_run_stop_complete`（原 `run.json` 拒绝态）与 `reanalyzed_analysis_verdict`、`reanalyzed_analysis_accepted`、`recomputed_runtime_stop_complete`（改后离线重算/运行期绑定重算），并加 `semantics` 说明 `parse_error=None` 非分析接受；`postrun_stats105.py/json` 与 `test_r105.py` 同步并新增真实保存 `run.json` 拒绝态+同一 raw 改后接受态并存测试（31 项）。离线验收全 0：`final_verify105.py --require-consumed`（`CONSUMED_VALIDATED`、stored rejected 与 reanalyzed accepted 并存、`recomputed_runtime_stop_complete=true`，`final-verify-105-consumed-compat.log` `4cfbadb9…`）、`build.py --check`、`run.py --check`、`verify105.py --check`、31/31 单测、`git diff --check`；原 raw `1d351ca9…`/run.json `207abe3b…`/marker `f1068629…` 未变；仍待主审最终结论，不自行声明最终主审 PASS。
