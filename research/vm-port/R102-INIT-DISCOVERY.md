# `/system/etc/init` 目录发现与第三只读 ext4 · R102 来源、回填与边界

2026-12-16（执行机 UTC）。范围：R102 阶段 1 离线公开源码核对、R101 主审 PASS 回填、R93/R101 同口径脱敏统计、第三只读 ext4 构建与预审交接。本阶段未启动 VM、未调用 runner、未创建 `once.used`/`run-*`、未运行商业 ELF、未启动 R103，未修改 R101/R100 及更旧产物、R100/R101 旧索引或 Git 索引。逐文件固定 URL、commit、字节数、SHA-256、许可、用途、行号与局限见 [`r102-sources.json`](r102-sources.json)；[`README.md`](README.md) 仅追加 R102 索引。

## 1. R101 主审最终 PASS 回填（严格范围与限制）

**R101 主审最终 PASS，范围严格限 `LAB_ONLY_NOT_DEVICE_EVIDENCE`：单次商业环境两处只读元数据挂载与对照取证；M1 未过，商业启动未证，服务 0，非 IPC/真机/稳定性证据。**

- 主审已核实 R101 ordinal 3 实际模型 `claudeAgent/deepseek-v4.1-flash`、同一执行线程（三段同一线程）completed，并核对历史三清单、构建/校验与 pin 差异、原始会话 `eb4f6bfac76e4c58` 49,386 B `d5dd17e1…`/565 LF 单周期、marker/run.json/回收/期限干净停止 12,182 ms、`verify101.py --check` 与 `final_verify101.py --require-consumed`、`git diff --check` 均退出 0。独立复核 loop 0/1 backing dev 0:2 ino 849/850、mnt 26/27、11 对象 276,324 B 与策略前 30 B xattr、stdio，逐删 21 条和 8 项冲突全部拒绝。保留原首错及限制。
- R99→R101 日志层变化：两处 `file_contexts` read 拒绝 2→0、`No specific file_contexts provided` 1→0、`processdump` execute 拒绝 1→0、panic 1→0，**仅为日志层观察**。7 条 AVC 中 5 条 read 按 ino/basename 哈希候选对应其他 rootfs 文件，2 条 setattr dir ino 853 未知；首个旧异常 `boot_detector` 仍在。
- R101 新日志行 536 `init_config.c:56` 泛化报错 `/etc/init.cfg not found`、537 `init.c:339` `cfg count 0`、556/557、560/561、564/565 `pre-init`/`init`/`post-init` job 起止后日志止于 0.202905 s；12 s VM 截止不能证明 PID 1 仍存活。**不作 AVC 与 SIGSEGV 因果判断，不把日志消失写成 SELinux 授权证明。**
- R93 历史对照已按同一口径复核（见第 3 节）：`cfg count 247` 为旧基线缺完整插件条件，不能当作严格同条件，也不能作为 R102 预填计数。

## 2. R102 公开源码核对（固定 commit、行号、许可与适用性）

公开只读 HTTPS `GET` 精确 commit 缓存于 Git 忽略的 `artifacts/r102/cache/sources/`；旧 R100/R101 索引未改。本轮复核 R100/R101 缓存 35/35 哈希一致、R97 35 文件/492,527 B 哈希 35/35 一致。

### 2.1 OH6 `startup_init@d6b79e48ac513d1737dd878b53311aa629bc81dc`（Apache-2.0）

- `services/init/init_config.c:52–66`：`ParseInitCfg` 调 `ReadFileToBuf(configFile)`；第 57 行 `INIT_ERROR_CHECK(fileBuf != NULL, return -1, "Cfg error, %s not found", configFile)`。**"not found" 是泛化失败文案**，可能来自 stat/尺寸/fopen/分配/fread 任一步；日志标签因宏展开显示 `init_config.c:56`。第 103–129 行 `ReadConfig` 按启动模式选择 `ParseInitCfg(INIT_CONFIGURATION_FILE, NULL)`/`ParseCfgByPriority`/`ReadFileInDir("/etc", ".cfg", ...)`（第 128 行）。导入项在 `ParseAllImports`（第 69–101 行）解析。
- `services/utils/init_utils.c:139–174`：`ReadFileToBuf` 在 `stat` 失败、`st_size<=0`、超过 `MAX_JSON_FILE_LEN`、`fopen` 失败、`calloc` 失败、`fread` 失败时均返回 `NULL`。`services/utils/init_utils.c:549–589`：`ReadFileInDir` 用 `opendir/readdir`**非递归**扫描目录顶层；跳过 `DT_DIR`，按扩展名后缀过滤（`strstr` 后要求完全相等），对每项 `stat` 成功才计数并回调；不递归子目录。
- `services/init/standard/init.c:262–282`：`ParseCfgByPriority` 调 `GetCfgFiles(filePath)`，对每个策略目录调 `ReadFileInDir(..., ".cfg", ParseInitCfg, NULL)`；目录读取失败即 `break`。第 327–354 行 `SystemConfig`：第 337 行 `ReadConfig()`，第 339 行打印 `cfg count %d`，实参为 `g_serviceSpace.serviceCount`（已注册服务数）；第 344–348 行依次触发 `pre-init`、`init`、服务启动、`post-init`、normal 模式服务。**`cfg count` 是已解析服务空间计数，不证明服务可用；触发 job 不保证存在配置或服务。**
- `services/loopevent/loop/le_epoll.c:113–124`：无最小超时周期时 `timeout=-1`，随后告警并 `epoll_wait`。**`timeout:-1` 不是死锁证据；截止时日志静默也不能证明 PID 1 存活或死亡。**
- `services/init/init_common_service.c:691–702`：父进程 `fork()` 后子进程执行 `RunChildProcess`，父进程在第 702 行打印 `ServiceStart started info %s(pid %d uid %d)`。`services/init/standard/init_service.c:117–134`：第 120 行先打印 `ServiceExec %s`，第 132 行才 `execv`。**ServiceStart（父 fork 后）与 ServiceExec（execv 前）均不能当作服务已成功执行或可用。**

### 2.2 OH6 `customization_config_policy@0632ddbec85ca8538660117ca6daab9f7db80d42`（Apache-2.0）

- `frameworks/config_policy/src/config_policy_utils.c:385–406`：`GetCfgDirRealPolicyValue` 从参数读取策略层，缺省回落 `DEFAULT_LAYER`；不枚举目录。第 479–518 行 `GetCfgFilesEx`：对每个策略目录拼接 `dir/pathSuffix`（以及 followX 分支 `dir/seg/pathSuffix`），仅用 `access(buf, F_OK)` 判断存在后收集路径，最多 `MAX_CFG_POLICY_DIRS_CNT`。第 520–547 行 `GetCfgFiles`/`GetCfgDirList` 按冒号拆分策略路径。
- **目录发现分层**：config_policy 仅做候选路径存在性检查（`access(F_OK)`）；实际列举 `.cfg` 在 startup_init `ReadFileInDir`（顶层非递归）。两者与顶级 `/etc/init.cfg` 读取是不同步骤，因此“顶级配置报错”和“目录发现得到 cfg count”可独立变化。**OH6 公开源码不是商业 HarmonyOS 6 的 ABI 或二进制行为证明。**

### 2.3 R70 内核 `kernel_linux_6.6@14c77f1541a53e814d89ad6dea5f7f211f9895a6` 与 1 KiB ext4 兼容

- `drivers/block/loop.c:1078–1088`：`LOOP_CONFIGURE` 若 `config->block_size` 非零则设 loop 逻辑/物理块大小，否则按 O_DIRECT backing 或默认 512；`block/bdev.c:138–155` `set_blocksize` 要求块大小在 512..PAGE_SIZE 且不小于 `bdev_logical_block_size(bdev)`；`:125–136` `set_init_blocksize`；`:159–178` `sb_set_blocksize`/`sb_min_blocksize`。`fs/ext4/ext4.h:328–339` `EXT4_MIN_BLOCK_SIZE=1024`；`fs/ext4/super.c:5049–5145` `ext4_load_super` 先 `sb_min_blocksize(1024)`，再读超级块、校验 `s_log_block_size` 并设文件系统块大小。
- **结论/实施**：R101 两个旧 1 MiB ext4（4 KiB 块）loop 维持 `cfg.block_size=4096`；R102 第三镜像 800 KiB/1 KiB 块，第三 loop 必须单独令 `cfg.block_size=1024`，否则 `set_blocksize(1024)` 会因设备逻辑块 4096 拒绝；4 KiB 页上 `set_blocksize(1024)` 合法因为 1024>=逻辑块 1024 且 <=PAGE_SIZE。R102 shim 按 `ctx->loop_block_size` 逐上下文设置，并用 `BLKSSZGET`（`include/uapi/linux/fs.h:159`，0x12,104）核对第三设备实际逻辑块为 1024、旧两设备为 4096。

### 2.4 e2fsprogs 1.47.2 与镜像几何

- `misc/mke2fs.conf.in:1–19`：上游 ext4 默认含 `has_journal,extent,huge_file,flex_bg,metadata_csum,metadata_csum_seed,64bit,dir_nlink,extra_isize,orphan_file`，默认 4096 B 块/256 B inode；`small/floppy` 为 1024 B 块。R102 显式 `-b 1024 -I 256 -N 320 -O` 排除 journal/orphan/etc 并固定 UUID、hash_seed、FAKE_TIME，得到干净无日志 800 KiB 镜像。
- `lib/ext2fs/ext_attr.c:760–825`、`:1640–1675`：256 B inode 的 inline xattr 存储空间按 `inode_size - 128 - i_extra_isize - 8` 计算（本构型 extra_isize=32 即 92 B 可用），放不下才回落外部 EA 块；255 个文件标签值 30 B（254 个）与 42 B（1 个）均内联，e2fsck/回读确认无丢失。`debugfs/xattrs.c:301–313` 与 R101 一致：`ea_set -f` 原字节读写，`security.selinux` 含结尾 NUL。
- 只读核对同口径公开实现：R101 `fs/xattr.c:443–457`、`security/selinux/hooks.c:3415–3421` 说明策略前 `getxattr` 只读底层存储字节，不代表授权；OH6 `third_party_selinux` `label_file.c/label_file.h/regex.c/label_support.c/lsetfilecon.c` 语义不变（R101 35/35 缓存哈希复核）。R97 五仓 35 文件/492,527 B 复核 35/35，均为整盘/物理分区/QEMU/switch_root 等路线，无 macOS 轻量 VZ 单归档真实 PID 1 现成方案；本任务不照搬社区实现，不把 OH6 或社区源码当作商业 ABI 证明。

## 3. R93/R101 同口径脱敏统计与配置定义计数

[`artifacts/r102/static-audit.json`](../artifacts/r102/static-audit.json)（`2635c93a…`/10,435 B）由 `artifacts/r102/static_audit.py` 只读生成；输出仅计数、行号、tag、errno 与摘要，无原始日志行、种子、服务名、配置名或内容，原始日志只在仓库外按哈希读取。

- **配置静态定义**（R101 基线归档内，与 L53 展开树顶层一致）：`/system/etc/init` 255 个普通文件 = 252 `.cfg` + 3 `.rc`，535,102 B，无子目录；252 `.cfg` 定义 **247 个不同服务名**（247 条定义、0 重复），129 个不同 job 名，5 份 `.cfg` 含 import；22 份 `.cfg` 无 services、230 份有。`vendor/etc/init` 共 50 文件（46 顶层 `.cfg` + 4 嵌套），顶层 29 个不同服务，嵌套另 3 个、并集 32；系统顶层 247 与 vendor 顶层 29 交集 0。
- **R93 历史日志（`LAB_ONLY_NOT_DEVICE_EVIDENCE`，旧基线条件不同）**：17,540,360 B `62fef24e…`，134,024 LF 行；`cfg count` 247；`ServiceStart started info` 4,033 行、61 个不同名、4,033 个不同 name+pid；`ServiceExec` 3,987 行，其中 3,987 个不同 name+pid 全部与 Start 精确配对，另有 46 个 Start 对无 Exec；61 个启动名全部命中系统顶层 247 定义，与 vendor 顶层 29 交集 0。1 条非顶级 `Cfg error not_found`（行 580，路径哈希非 `/etc/init.cfg`）、2 条 import 行、0 目录失败。29 对 boot job，最后 finish 行 22,044（ts 9.264258），末行 134,024（ts 29.862823），其后静默 20,598.565 ms；无 panic、无 enforcing/load_policy 行。
- **R101 最终日志（同一主审 PASS 取证）**：49,386 B `d5dd17e1…`，565 LF 行；`cfg count` 存在且值 0；顶级错误签名 `not_found/init_config.c:56`（`/etc/init.cfg` 路径哈希 `09854f2b…`）1 条；目录失败 9 条 errno 2（6 Init + 3 PARAM）；import 0、open 失败 0；3 对 boot job（`pre-init`/`init`/`post-init`），最后 finish 行 565 ts 0.202905 即末行（之后 0 行、0 ms，非 12 s 静默；VM 截止不能证明 PID 1 存活）；服务 Start/Exec 均 0；`load_policy success` 1（行 448）、`enforcing=1` 1（行 434）、`No specific file_contexts provided` 0。
- **区分口径**：247 是静态服务定义数；61 是 R93 日志中观察到的不同启动名；两者都不是“可用服务”数。R102 分析器不预填 247，`cfg count` 缺失表示为 `MISSING`/`null` 与 0 的 `PRESENT_ZERO` 分开；顶级错误签名不变且 `cfg count>0` 仅输出“支持目录发现可独立恢复”的观察标签，不推断因果；Start/Exec 仅记录独立计数、去重、配对、重启/退出线索并明确不证明执行成功。

## 4. R102 阶段 1 离线构建结果（未运行 VM）

- **基线保持**：在内存只读重建 R101 归档 `173e2a5aaf7a3cfe7b2cf91d79ac7dbf22b95b4c505c5f331d1185ecf87f5765`/66,820,800 B/849 项；两个 1 MiB ext4 原字节 `e2848bf3…`/`481af382…` 与旧两目录/9 文件标签、`/etc` 链接、`/system/etc/init.cfg`、vendor、param 全部原样保留；派生 newc 仅移出 255 个顶层 init 文件记录（535,102 B 内容，573,024 B raw newc），保留其余 592 条非 init/trailer 记录原始字节/ino/顺序（含旧两镜像 raw 与 `/system/etc/init` 目录挂点 raw）。
- **第三只读 ext4**：仅包含 `/system/etc/init` 根目录 + 原 255 个普通文件（原路径名为顶层 basename、内容、0644、uid/gid 0 保留；原目录在 newc 中保留为空挂点），819,200 B（800×1 KiB）、256 B inode、`-N 320`、无 journal、clean、UUID `15151515-2222-3333-4444-555555555555`、卷标 `R102INIT`；固定工具/UUID/hash_seed/time 双次构建字节一致，`e2fsck -fn` 通过，free blocks 48 / free inodes 55。镜像 SHA-256 `ba2c31fbe4e731a90ab9d9e4b1a47b7d3fa0ac4c782b38821b9b61092f51b9be`；批处理 `debugfs -f` 回读全部 255 文件名字/stat/mode/uid/gid/size/links、全部 256 个 `security.selinux`（`ea_list` 仅此一属性、`ea_get -f` 值逐字节一致）、全部内容 `dump` 与源逐字节一致，无 `lost+found`、无额外文件；`user.hoa` 负例不存在。
- **标签严格按同两份 L53 `file_contexts` 计算**（OH6 PCRE2_DOTALL/meta→exact/逆序 last-match；Python `ctypes` 与独立 native C `ctxmatch` 交叉）：新目录命中 system 规则行 145（matched 142,145），文本 29 B + NUL = 30 B；255 文件中 254 个命中 system 行 145（29 B→30 B），1 个特殊命中 system 行 836（matched 145,142,836，文本 41 B→42 B）；vendor 无命中。旧两目录/9 文件仍为行 145/274、各 30 B。**输出只含行号、长度与 SHA-256 摘要，不含标签原文；原始 EROFS xattr 未读取/验证。**
- **摘要可逆**：由新 ext4 `dump` 回读内容与元数据 + R101 基线 newc 簿记精确重建全部 255 条原始 newc 记录（逐条 raw 相等），再由派生归档反向重建 R101 归档并核对 SHA-256 等于 `173e2a5a…`；派生归档 `f61124e805c04f791193f87053cb482616c00ce9a7af45cee8e958f0947ac13c`/67,077,252 B/595 项，距 64 MiB 余 31,612 B（第三镜像与固定移出后留给 shim 的预算约 41,756 B，R102 shim 26,216→36,360 B 增长 10,144 B）。
- **R102 open shim**（`239a3efb7927b9b6a3fe16277df0bc7605146bf31a56e0ed7524c21b53700ba1`/36,360 B，静态 AArch64）：保留 R99/R101 seed/RNDADDENTROPY/CRNG/detach `/dev` `/proc`/exec 语义与两旧挂载核验；新增第三只读 RAM loop，三个 loop/mnt_id 严格互异，第三 loop `cfg.block_size=1024`、旧两 4096，`LOOP_GET_STATUS64` 验证 `READ_ONLY|AUTOCLEAR`、backing statx dev/ino 与 `lo_device/lo_inode` 交叉、独立 mnt_id、ext4 magic、`ro,nosuid,nodev,noexec`、`BLKSSZGET` 逻辑块核对；第三目录以有界静态缓冲收集并排序名字，用固定 8 KiB 缓冲流式哈希 255 文件（含 60,000 B 级测试向量与 51,434 B 实际最大文件，单文件上限 256 KiB、总上限 4 MiB），按“前缀 + name 长度前缀字节序排序 + 元数据 + xattr 摘要 + 内容摘要”聚合 SHA-256 `f037e89c303f7ed57c18dfdcdf3be10d89b6b7f9b5856a74b21233e4eace7eb9` 与独立 Python 预期交叉；不把 255 个名字、内容或标签原文写入串口/shim/头文件。任何失败清理并输出阶段/errno、`cleanup_ok`，不回落 exec；三挂载保持 VM 寿命，不宣称已验证卸载。
- **策略前负对照**：shim 在挂载前只读检查 `/etc` 链接类型/大小 11/目标 SHA-256 `fa7072df…` 与 `/etc/init.cfg` 经链接与 `/system/etc/init.cfg` 的实际挂载 ID（root）、同 dev/ino、大小 10,288 B、内容 SHA-256 `e7e10211…` 及读回长度；不打印链接目标原文。挂载同时改变目录布局/枚举/只读视图与标签，**不能把未来变化唯一归因于标签**。
- **Runner/入口**：`R102Configuration.m`/`runner.m` 沿用 R70 Image/config、R71 entitlement、2 核/1 GiB/双串口+熵、无网络/盘/共享/socket/图形/USB、`panic=0`、12 s+5 s、wrapper 20 s、一次性 marker/签名副本/仓库外私有暂存回收；`runner` `bfae2e01…`/76,296 B。`run.py` 仅准备下一段唯一入口 `python3 -B artifacts/r102/run.py --authorized-r102-once`，**本段未调用**（`once.used`/`run-*` 不存在；`review.json` `2685b194…` 决策 `READY_AWAITING_MAIN_REVIEW_EXECUTION_HANDOFF`，`execution_authorized=false`、`runner_invoked_this_round=false`、`commercial_execution=false`、`boot=NOT_RUN`）。

## 5. 产物、首错与验证入口

| 产物 | 字节 | SHA-256 |
|---|---:|---|
| `manifest.json` | 14,430 | `33c7a365f339487a3ecfa3931665a9b5dfc75d75fd7b3857f41959389fa0e5cf` |
| `contexts-manifest.json` | 20,026 | `e09f4609102551dc513c761a78462e630bafc3b606a2140f8c457493794fb610` |
| `archive-manifest.json` | 3,925 | `b336bf17002c9cac5697347611f177064d147fab18118edf455e2517d6df8ed1` |
| `review.json` | 14,472 | `2685b194397e165a0e7d8aac5ccecb7d33eac807ad4587c09d701c07ce5efdaa` |
| `init` | 36,360 | `239a3efb7927b9b6a3fe16277df0bc7605146bf31a56e0ed7524c21b53700ba1` |
| `runner` | 76,296 | `bfae2e01c6dbe721be303f7d633d7b9e7f0125a717f804b01e8dd0e532c5ff20` |
| 归档 newc（内存） | 67,077,252 | `f61124e805c04f791193f87053cb482616c00ce9a7af45cee8e958f0947ac13c` |
| 第三 ext4（内存） | 819,200 | `ba2c31fbe4e731a90ab9d9e4b1a47b7d3fa0ac4c782b38821b9b61092f51b9be` |
| `static-audit.json` | 10,435 | `2635c93a4836022d0b9ad76ff8cc8fa86c324e038ab3cf6164bfc4333d5f69d1` |

构建首错与修复（保留记录）：① `HASH_SEED` 常量误写多一位导致 `mke2fs` 报 `Invalid hash seed`（rc 1），改回 R100/R101 固定值后通过；② `debugfs ls -l` 解析正则捕获组取错（`IndexError: no such group`），改用实际 group(6) 后通过；③ 单测发现畸形 `ServiceExec`（无参数名）未被判 malformed，收紧分析器检测并重建 manifest；测试断言与 runner 碰撞用例相应修正。旧产物从未改动；所有临时目录均在 `~/harmony-firmware/hoa-r102-*`（0700/0600）运行结束后清除并核实。

验收命令（仓库内，阶段 1 全部离线）：

```sh
python3 -B artifacts/r102/build.py --check
python3 -B artifacts/r102/run.py --check
python3 -B artifacts/r102/verify102.py --check
python3 -B -m unittest discover -s artifacts/r102 -v
git diff --check
```

## 6. 局限与未验证

- 仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE` 阶段 1 离线准备；本轮未启动 VM、未运行 runner、未执行商业 ELF、未创建 `once.used`/`run-*`，未进入 R103。阶段 2 必须在主审独立复核交接后，经 `--authorized-r102-once` 至多执行一次，失败不重试。
- 标签按 pinned L53 `file_contexts` 源规则在构建期生成；原始商业 EROFS 的 `security.selinux` xattr 未直接读取/验证；不宣称原厂整包一致性（R58 staged group 补充与无 `fstab.required` 沿用）。
- 第三挂载同时改变 `/system/etc/init` 的布局/枚举/只读视图与标签；未来日志若出现 `cfg count>0` 仅支持“目录发现可能与顶级配置独立恢复”，不证明 SELinux 授权、服务可用、商业开机、M1、IPC、真机或 SIGSEGV 因果；`cfg count` 0 与缺失必须保留不同结论，不预填 247，不把 Start/Exec 日志当执行成功。
- 不自行声明主审 PASS；阶段 1 产物与证据待主审独立复核。

## 7. 阶段 2 条件预审修正（ordinal 2，离线修正后交接实测）

主审复查 ordinal 1（`handoff.json` `9abcc5b9…`，20 产物、8 源码/8 输出、25 来源缓存、R70/R71/runner、无运行标记；独立重建 R99/原 255 项/573,024 B/535,102 B/254×145+1×836/聚合 `f037e89c…` 与二进制一致，`verify102` 0、25 项测试、28 条逐删全拒）后指出两个会在 guest 提前终止的问题和一处分析器误收，给出精确最小差异与预计算 SHA。按指令完整保存 ordinal 1 旧源码/产物/日志/清单/旧文档至 `artifacts/r102/history-ordinal1/`（33 文件 0600，`history-ordinal1.sha256` `1f73c087…`/2,697 B，无商业字节），**未覆盖原始证据**；随后仅执行指定字面差异：

- `build.py`：`17d8957d…` → `9a0624e7cddd8597a843f237bf3ae5bc8ed2e2d8edb2861f1c31723058d9c223`（三处：聚合 docstring `u32be(type|mode), u32be(uid),`；`.obj_count` 使用 `cb.get('object_count', len(files))`；third ctx_builds 同行增加 `'object_count': len(new_objects)`；不内嵌 255 名字）。修复 ordinal 1 将保密空 `objects` 的 `len(files)=0` 当成第三期望 obj_count 的错误；新编译 ELF 三元结构经主审实测对应 `(1048576,4096,4096,5,0)`、`(1048576,4096,4096,4,0)`、`(819200,1024,1024,255,535102)`。
- `shim.c`：`a9a19238…` → `2eb844f5cff87584c0b67c240dc94cafe04b75f2970f0e47083195843786eb6a`（仅 `verify_entry` 与 `verify_new_aggregate` 两处 `st.stx_mode & STATX_TYPE` → `st.stx_mask & STATX_TYPE`；保留 `S_IFMT`/`S_ISREG`/`0111`/哈希/权限校验不变）。新增来源 `include/uapi/linux/stat.h` `f5fb51f9…`（42 `S_IXOTH=00001`、101 `stx_mask`、108 `stx_mode`、134–143 `STATX_TYPE=0x1, STATX_MODE=0x2`）与 `fs/stat.c` `8d7b7ccf…`（629 `tmp.stx_mask=stat->result_mask…`、636 `tmp.stx_mode=stat->mode`）：`STATX_TYPE` 是 `stx_mask` 的请求/结果位，`stx_mode` 是文件模式，旧检查等于检查 other-exec 位（255 份 `0100644 & 1 == 0` 必拒、旧 0755 碰巧通过）。
- `analyze102.py`：`a699a61f…` → `6fbb9e079a8e708c08e18f43dd00d2f2ff5bdd410f4cc22d2bc611d53c7cdcb8`（`NEGCTRL_CFG_IDENTITY` 前插入 `NEGCTRL_CFG_INODE` 检查 `cfg_etc_ino == cfg_sys_ino and cfg_etc_ino > 0`；拒绝单独漂移与同步为 0）。
- `run.py` 仅同步 `MANIFEST`/`MANIFEST_BYTES` 为 `0bca38dc854277b30d3d0d2589ec45ec721626607312509532e37fbc953d0a61`/14,430（新 `run.py` `7b197da07107ae5b5dbd2f4c62bd979377d6cf3235bce37e25e27033263a1156`）；`verify102.py` `23c4d217…`、`runner.m` `3cdd9906…`、`R102Configuration.m` `d452293e…`、`parse88.h` `a80ffd06…`、`ctxmatch.c` `f06bafc4…`、`final_verify102.py`、`postrun_stats102.py`、`static_audit.py` 与原 R99/R101/策略/内核/配置/授权/运行参数均未改。
- 新增测试（仅 `test_r102.py`，现 `e39a5d7e…`/77,201 B，27 项通过）：解析编译 ELF64 `.symtab`/`.rodata` 动态定位三个 `r102_ctx_*` 结构（不硬编码偏移），核对 `<IIIIQ` 五元组、字符串、manifest、上下文清单、聚合摘要、旧 files 表/新无 files 表、无 255 名称明文与聚合唯一性；旧 `history-ordinal1/init` 必须拒绝；单独 obj_count/总字节/块长/逻辑块长/聚合摘要漂移全部拒绝；`stx_mask` 回归测试对照旧 `stx_mode & STATX_TYPE` 源码/模型与 0644/0755/缺 mask/错类型正负例；NEGCTRL inode 漂移与同步 0 拒绝。
- 重建后关键产物：镜像仍 `e2848bf3…`/`481af382…`/`ba2c31fb…`，`contexts-manifest.json` 仍 `e09f4609102551dc513c761a78462e630bafc3b606a2140f8c457493794fb610`/20,026 B，聚合仍 `f037e89c…`；`init` `0aeebced3d423be387969fb4a975b95d9e8f95b30f7579f18f96b34efca8abcc`/36,376 B；`archive`（内存）`d13596cd8803374f6a1ca4439bd8be8dbe82b2972b672b3cbf40f15cbf2bbc8c`/67,077,268 B/595 项/余 31,596 B（592 原始不变、反向 R101 `173e2a5a…` 等价）；`runner` `6b7f37363a36c34147ca1b8e29bfb97437057c9ab9dcd8ccb596379499e2a99d`/76,296 B；`manifest.json` `0bca38dc…`/14,430 B；`archive-manifest.json` `4985232e…`/3,925 B；`review.json` `27b53309…`/14,472 B；来源账本更新为 27 条（新增 stat.h/stat.c）`efbbdb74…`/31,976 B。验收：`build.py --check`、`run.py --check`、`verify102.py --check`、`unittest` 27/27、`git diff --check` 全 0 后再条件交接唯一阶段 2。

## 8. 单次阶段 2 实测与只读验收（2026-12-16，`LAB_ONLY_NOT_DEVICE_EVIDENCE`，候选待主审）

离线条件全部满足后按主审 ordinal 2 条件交接，先原子记录 `pre-run-pins.json` `209aed52…`/6,706 B（含 27 项测试、三源码/产物 pin、history-ordinal1 `1f73c087…`/2,697 B、无 once/run）并执行唯一一次 `python3 -B artifacts/r102/run.py --authorized-r102-once`（exit 0，未重试、未直接调用 runner、无任何其他 VM/设备）。会话 `d5f02db2f6579408`，UTC 2026-12-15T22:10:21Z–22:10:33Z；runner `started=true/timed_out=true/stop_clean=true`、`deadline_ms=12000`、`elapsed_ms=12192`、`runner_exit=0`、wrapper 12,277 ms；分类 `LOG_ACCEPTED+SHIM_MOUNTS_VERIFIED_EXEC+NEGATIVE_OBSERVATION+PID1_PARK_DEADLINE_STOP`。仓外原始日志 `control-d5f02db2f6579408.log` 232,249 B `f3a54c57bf5bd99969d01368b64047af8d969d82ccd0e58afdb6398b726513a4`（2,185 LF、2,185 行含 CR、单周期自 global265 共 1,921 行、末尾 LF；按 LF 行号统计）、payload 0 B `e3b0c442…`、runner stdout 134 B `ec61ccb0…`、stderr 0 B、`once.used` 63 B `b073a827005e7ef1f8fb0eac54d9eee3f5cd163deb6a6e32547fa5bcd111d5c6`、`run.json` 16,834 B `b9815d5a394f4a419ac416a039ee5477c77251fdad5ef07428060de556ca8331`；暂存归档/签名副本已删除且 parent 仅唯一 run 目录（0700/0600，仓外 raw 保留）；`final_verify102.py --require-consumed` exit 0：`CONSUMED_VALIDATED`、`analysis_accepted=true`、`EVIDENCE_ACCEPTED`、`cleanup_ok=true`、raw/marker/run 绑定与 session 一致、payload 空、无 `.cpio`/`.ext4` 入仓。
- **Shim 实测**：R88 事件 BEGIN/MOUNT/SEED/RELEASE/EXEC 行 266/267/269/304/305；root/proc/dev mnt_id 1/24/25；三 loop 分别 system/vendor/system_init：index 0/1/2、backing dev 0:2 ino 594/595/596、backing/size 1,048,576/1,048,576/819,200、`block_size_req` 4096/4096/1024、`ext4_block_size` 4096/4096/1024、`logical_block`（BLKSSZGET）4096/4096/1024 且 `logical_block_rc=0/logical_block_ok=1`、`flags=0x5`（READ_ONLY|AUTOCLEAR）、`lo_device=2` 与 `new_encode_dev(0,2)` 交叉、`loop_inode` 594/595/596、name/size/ident_ok 全 1；挂载 mnt_id 26/27/28 与 root/proc/dev 及彼此独立、ext4 magic `0xef53`、mount flags `0xf`、mountinfo `ro,nosuid,nodev,noexec,relatime`/super `ro`；目录项 5/4/255（system_init duplicate 0/count_ok 1/dir_ok 1）；旧 11 个对象（含 3 dir）全部 match，`xattr_len=30`、内容/xattr 摘要匹配；第三目录仅 1 个 dir 对象（0755、30 B xattr）且 `HOA_R102_CTXSUM` entries/expected 255、duplicate 0、total_bytes/expected 535102、aggregate_sha256 `f037e89c…`、aggregate_match/sum_ok 1；FDS 仅 stdio、无 abort。策略前负对照 `HOA_R102_NEGCTRL` 全通过：`/etc` symlink 11 B 摘要 `fa7072df…`、`/etc/init.cfg` 与 `/system/etc/init.cfg` 同 root mnt_id 1、同 dev/ino 93、大小 10,288 B、读回 10,288 B、摘要 `e7e10211…`、`cfg_same_dev_ino/same_mnt/size_match/digest_match/negctrl_ok` 全 1。
- **商业阶段与顺序（脱敏）**：exec 后进入商业两阶段各 1（first_stage global328/cycle64 ts0.116654；second_stage global345/cycle81 +4.051 ms；order_violations 0/missing_stages 0）；初始分支 c33 尝试 1（global329）/c38=0/c35 失败行 0/挂载成功未证；fstab 命令行缺失 1/fstab.required 缺失 1（与旧一致）；SELinux adp init 1（global409）、policy_load 1（global440）、enforcing=1 1（global443）、load_policy success 1（global457）；`No specific file_contexts provided` 0、`processdump` 名称行 0；首异常仍为 boot_detector Init ERROR（global331，+0.218 ms）。**顶层配置与目录发现：** 顶层 `Cfg error /etc/init.cfg not found` 仍 1 条（global545，`init_config.c:56`、路径哈希 `09854f2b…`，签名与 R101 相同），import 行 0，其它 Cfg 错误 0，open 失败 0；9 条读目录失败 errno 2 均为 param 类路径（6 Init + 3 PARAM、3 个路径哈希，均非 `/system/etc/init`；与 R101 同 hash 集，不误归因为 init 目录）；**`cfg count` 在 global1059 观测为 247（PRESENT_POSITIVE，非预填、非缺失）**，指示标签 `TOP_LEVEL_CFG_ERROR_UNCHANGED_CFG_COUNT_POSITIVE_SUPPORTS_DIRECTORY_DISCOVERY_INDEPENDENT_OF_TOP_CFG`——仅表示顶层配置错误与目录发现可独立恢复的日志层观察，不证明 SELinux 授权或服务可用。
- **服务/失败/重启/panic/最后日志**：严格 ServiceStart started info 0 行、ServiceExec 0 行、不同服务 0、name+pid 配对 0、start 对无 exec 0；但日志有 247 条 `init_service.c:175` ERROR（含 `failed`，唯一服务名 247，pid 1，global1082–1820，ts 0.239609–0.282837）与 init_service_manager 错误等，**不等于 Start/Exec 日志点，更不证明服务执行/可用**。无子进程退出行、无 critical crash、无 ServiceReap/restart scheduled 行；有 11 条 `init_reboot.c:24 ExecReboot panic`（global2035–2178，ts 1.330185–11.453405，间隔约 1.009–1.019 s，span 10.12322 s；**不是内核 panic**，内核 panic 首/尾/exitcode 均 0）；首异常后预 init job 仅 1 条未配对 start（global1078，`pre-init`，未观测到 finish 或其它 boot job）；末行 global2185 ts11.461649 为 AVC 行（末 ExecReboot 后 7 行），其后 0 行；AVC 共 21 条（全 pid1、init_src→rootfs_tgt、non_permissive：read file 19 + setattr dir 2；6 个 read 对象哈希出现 1/1/1/2/7/7 次，setattr dir ino599 哈希 2 次；无 file_contexts/processdump/设备节点对象）；观测到 `PID1_PARK_DEADLINE_STOP`/`stop_clean` 仅表示 12 s 截止与干净停机，exec 后并无 PID 1 停驻或存活证明。不推断 AVC/ExecReboot/服务失败与任何崩溃的因果，不宣称商业开机/M1/IPC/真机。
- **验收/哈希（ordinal 2）**：修复后构建 `init` `0aeebced…`/36,376 B、归档 `d13596cd…`/67,077,268 B/595 项/余 31,596 B、`runner` `6b7f3736…`/76,296 B、`manifest.json` `0bca38dc…`/14,430 B、`archive-manifest.json` `4985232e…`/3,925 B、`review.json` `27b53309…`/14,472 B、`run.py` `7b197da0…`、`test_r102.py` 27 项；`final-verify-102.log` `ebc9c235…`/1,324 B、`postrun-stats.json` `233aabf7…`/44,423 B、`handoff.json` `53eff5dc…`/41,201 B。运行前/后 `build.py --check`、`run.py --check`、`verify102.py --check`、27 项单测、`git diff --check` 全 0；运行后另 `final_verify102.py --require-consumed` 0、`postrun_stats102.py` 0。首错/修复：postrun 统计脚本首跑 `KeyError: 'extra'`（仅统计脚本适配 R102 CTXDIR/CTXSUM/NEGCTRL/新 LOOP 字段，原始证据与 pin 未改）；测试初版仍按未消费断言旧归档尺寸，改为兼容唯一已消费状态并同步新尺寸；**均未重跑 VM/runner、未改原始日志/run/marker**。待主审独立终审，不启动 R103。
