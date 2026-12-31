# `/system/etc/passwd` 文件系统元数据单文件绑定 · R103 来源、R102 主审回填与边界

2026-12-16（执行机 UTC）。范围：R103 **阶段 1 仅离线**——R102 最终主审 PASS 回填与新发现脱敏复现、公开源码精确 commit 复核、R102 固定基线只读重建、第四只读 RAM ext4（仅 `passwd`）构建与单文件绑定 shim/分析器/验证器准备。本阶段**未启动 VM、未调用 runner、未执行商业 ELF、未创建 `once.used`/`run-*`、未启动 R104**；旧 R102/R101/R100 及更旧产物、原日志、历史基线只读；未操作 Git 索引。逐文件固定 URL/commit/字节/SHA-256/许可/行号/用途/局限见 [`r103-sources.json`](r103-sources.json)（39 条：23 新增 + 16 复用；R97 35/35、R101 35/35、R102 27/27 缓存 SHA 复核）。[`README.md`](README.md) 仅追加 R103 索引。

## 1. R102 最终主审 PASS 回填（严格范围与限制）

**R102 最终主审 PASS，范围仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`：单次商业环境（会话 `d5f02db2f6579408`）三处只读挂载与配置发现的对照取证；M1 未过、商业开机未证、服务无可用证据、非 IPC/稳定或真机。**

- 主审已核实 ordinal 2 同一线程 `redacted-thread` completed、实际模型 `claudeAgent/deepseek-v4.1-flash`（与 ordinal 1 同线程）；核对三处 pin 修复与 `run.py` 仅 MANIFEST 改动、33 个历史文件、39 个新产物、27 条来源 hash、原归档复算 255 文件与聚合 `f037e89c…`、AArch64 编译三结构 5/4/255、三 loop 身份/`BLKSSZGET`、mnt 26/27/28、`NEGCTRL` 路径与 12 个 `OBJ`、session marker/run.json/仓外 raw 232,249 B `f3a54c57…`/2,185 LF/单周期 1,921 行/期限回收清理、27 项记录、`verify102.py --check`、`final_verify102.py --require-consumed` 与 `git diff --check` 均退出 0；真实 raw 逐删 28 条与 11 个冲突全部拒绝。保留 R102 旧失败与限制、pre/post 测试与统计脚本差异披露；未刷新旧产物。

### 1.1 主审新发现与独立脱敏复现

以仓外只读 R102 raw（232,249 B `f3a54c57…`；2,185 CRLF 行，逐行去 `\r` 后 1-based 行号；read-only）与固定基线配置先独立检索公开源码，再由 `artifacts/r103/static_audit.py` 只读复算（输出仅计数/行号/tag/errno/哈希，无原始行/服务名/账号/UID 值）；`static-audit.json` 29,507 B `18d674e6…`，22 项 `main_findings_reproduced` 全部 true：

- R101→R102 顶级 `/etc/init.cfg not found` 各 1；9 条读目录失败全为 param 类路径（errno 2）；`cfg count` 0→247（行 1059）；247 条 `init_service.c:175` token 获取失败去空白后服务名集合与既有系统顶层 252 cfg 中 247 定义完全相等。
- **PID 1 更早故障（行 546–1057）：**
  - 239 个非数字字符串 UID 服务，239/239 出现 `init_service_manager.c:1037` `Failed to get uid for service`，且**每条紧接同名** `init_service_manager.c:1218` parse config error（239/239 立即配对）；239 个 UID 名字字符串均在部署 `/system/etc/passwd` 首字段集合（353 个首字段）中。
  - 5 个十进制字符串 UID 服务无 UID 报错；3 个无 UID 服务中 1 个缺 path 单独 parse error（无 UID/GID 行）；总 parse error 240 个不同服务（239+1），**不能认定其余 7 个可用**。
  - GID 配置静态分布（仅原 239 服务）：**223 个数组**（共 613 项：612 个非数字字符串 + 1 个数字字符串）、**15 个单值名字**、**1 个无 GID**。R102 实际日志中 `:331` 数组警告 19 行/4 个服务（每服务 7/6/4/2 次），全落在 7 个未 parse 失败服务中（UID 为十进制字符串），与 239 UID 失败集合交集 0；`:322` 单值 GID 失败 0 行、`:1039` `Failed to get gid for service` 0 行。单独计数/去重/与 239 逐名配对的字段见 `uid_gid_config_diagnostics`。
  - 行 1059 `cfg count` 247；行 1078 `pre-init` 开始；行 1079 创建 access_token 数据目录失败 errno=13（路径 SHA-256 前缀 `17f8c24cd6de`）；随后 247 组（`LockNativeTokenFile` open errno=2 247 行、`UnlockNativeTokenFile` Invalid fd 247 行、`init_service.c:175` `gettotkenid failed` 247 行；完整 Lock+Unlock+token 三元组 247）。**仅为文件系统数据目录/Token 文件打开失败，不能归因/证明内核 Token ABI。**
  - 纠正“启动为 0”的歧义：唯一 starting 服务（名称不写入本库；配置 path 与 pathArgs 路径及包内条目一致，路径 SHA-256 `dd5d64e2…`）出现 1 次 `ServiceStart starting`，随后 `pathArgs invalid`、`IsServiceInvalid falied`、`start failed`；`ServiceStart started info=0`、`ServiceExec=0`。
  - 自 2029 起 `crash_handler.c:64 ServiceReap init begin`→`:66 ServiceReap init end`→`init_reboot.c:24 ExecReboot panic` 共 **11 组**（顺序成立），ExecReboot 间隔 1.008529–1.018536 s，首 1.330185 s；内核 panic 行 0、exitcode 行 0、无 SIG 名称，**具体信号未知**。AVC 共 21 条（19 file read + 2 dir setattr，全 pid1/init_src→rootfs_tgt/non_permissive）：首重启请求（2029）前 7 条、后 14 条；后期 14 条的对象名 SHA-256 前缀与两个 reboot 模块 basename 相符、ino 仅 424/425（各 7 条），**重启请求先于这些 AVC，不可反推其为首因**；截止时仍有活动不证明健康。仅日志与来源对照，不推断因果。
- **R93 同口径历史非严格对照：** raw 17,540,360 B `62fef24e…`（末尾无 LF）UID 失败 0；parse error 唯一 1 个服务，且与 R102 额外 path 类 parse error 服务 token 集合完全相同；有 started 的 61 种服务中 60 种落在 R102 239 UID 失败集合。不同基线与上下文，仅计数，不作等价或因果判断。
- 保留 R102 限制：挂载同时改变布局/枚举/只读与标签；原商业 EROFS xattr 未核；不声称 SELinux 授权、服务可用、M1、商业开机、IPC 或真机；`PID1_PARK_DEADLINE_STOP` 仅期限/干净停止。

## 2. R103 公开源码核对（固定 commit、行号、许可与适用限制）

全部公开只读 HTTPS GET 精确 commit（速率/体积有界，无上传、不执行上游脚本/二进制）；新增缓存位于 Git 忽略 `artifacts/r103/cache/sources/`，并复用/复核 R97 35/35、R101 35/35、R102 27/27 缓存哈希。

| 仓库/commit | 关键文件与行号 | 许可 | 静态语义与适用限制 |
|---|---|---|---|
| `openharmony/startup_init@d6b79e48ac513d1737dd878b53311aa629bc81dc` | `services/init/init_service_manager.c:91–118,265–337,1024–1090,1185–1224`；`services/utils/init_utils.c:86–130`；`services/init/standard/init_service.c:117–120,175`；`services/init/init_common_service.c:662,676,678,702,887,935,943`；`services/modules/crashhandler/crash_handler.c:43–102`；`services/init/standard/init_reboot.c:22–34` | Apache-2.0 | `GetUid` 字符串走 `DecodeUid`→`getpwnam`；`:1037` UID 失败返回失败；单值 GID 失败 `:322 Service error` 返回失败；数组 GID 失败 `:331 Service warning` 可按同一服务重复后继续；`:1218` parse config error；PID1 信号处理器 sleep(1)→ServiceReap init begin/end→ExecReboot panic；OH6 源不是商业二进制 ABI/调用/因果证明 |
| `openharmony/third_party_musl@50b8006bc29b8c14dee54dc0e11247da90820857` | `src/passwd/getpw_a.c:20–142`(/etc/passwd line30)、`getgr_a.c:20–169`(/etc/group line29)、`getpw_r.c`、`getpwent_a.c`、`nscd_query.c`、`musl_src.gni:987–1006`、`musl_template.gni:178–183`、`BUILD.gn`、`porting/linux/user/src/passwd/getspnam_r.c`、`porting/liteos_a/user/src/passwd/nscd_query.c`、`COPYRIGHT` | MIT | `__getpw_a` 打开 `/etc/passwd` 逐行匹配 name/uid，无匹配/ENOENT/ENOTDIR 再试 nscd；`__getgr_a` 同理 `/etc/group`。OHOS 实际 GN 源清单明确包含 `getgr_a.c`/`getpw_a.c`；`porting/linux` 的 passwd 替代仅 `getspnam_r.c`（shadow），未发现 `getpw_a/getgr_a` 分支替代实现。适用于 OH6 该 commit，不证明商业 libc 二进制同源或 nscd 存在 |
| `openharmony/security_access_token@53287abcc13b418c091154fdb629c37dcfa34ce6` | `interfaces/innerkits/nativetoken/src/nativetoken.c:782–833,856–901`；`LICENSE` | Apache-2.0 | `LockNativeTokenFile` 打开/锁定文件失败打印 errno；`UnlockNativeTokenFile` 无效 fd 打印 Invalid fd；`GetAccessTokenId` 调用二者。支持日志归类为文件/数据目录层错误，**不证明内核 Token ABI 或首因** |
| `openharmony/kernel_linux_6.6@14c77f1541a53e814d89ad6dea5f7f211f9895a6` | `fs/namespace.c:1162–1240,2585–2658,3687–3692,3702`；`fs/proc_namespace.c:135–187`；复用 R101/R102 缓存 `fs/xattr.c:443–457`、`security/selinux/hooks.c:1429–1502,3415–3421`、`drivers/block/loop.c`、`fs/ext4/super.c`、`include/uapi/linux/stat.h`/`fs/stat.c` | GPL-2.0 | `MS_BIND` 走 `do_loopback`/`__do_loopback`/`clone_mnt`，克隆源 mount flags（ro,nosuid,nodev,noexec）并共享 superblock；`show_mountinfo` 输出 root/mountpoint/mnt flags/super ro；`STATX_TYPE` 是 `stx_mask` 位；策略前 `getxattr(security.selinux)` 只代表底层存储字节。均为公开内核静态语义，R103 实测仍待阶段 2 |

- **ordinal 2 预审补充来源（固定 commit 对齐）：** R70 `kernel_linux_6.6@14c77f15…` 追加精确复核 `fs/stat.c:52,649–652`（`stat->dev=inode->i_sb->s_dev`；`stx_rdev_*` 来自 `stat->rdev`，`stx_dev_*` 来自 `stat->dev`，对 loop 上 ext4 为 loop 设备而非底层归档文件设备）、`fs/super.c:1389,1531`（`s_dev`/`s_bdev`）、`fs/ext4/inode.c:5748`（`generic_fillattr`）、`include/uapi/asm-generic/errno.h:44`（`ENODATA=61` 唯一无属性值）、`fs/ext4/xattr_security.c:16–22`（security.* get 委托 ext4_xattr_get）、`fs/ext4/xattr.c:584–585,642–643,704–710`（仅 ENODATA 表示无 ACL/inline/block 属性，其余错误原样返回）、`fs/xattr.c:443–457`（仅 EOPNOTSUPP 回落存储 xattr）、`security/selinux/hooks.c:3415–3421`（策略前返回 EOPNOTSUPP）。据此 R103 只接受 `root_xattr_rc == -61`（shim 仅 `xrc0 == -ENODATA` 判空，其他负值在 `pwd_target` 报告具体 errno）；PWDFILE path/fd `stx_dev` 必须同步等于第四 loop 节点 `7:3`，与 loop 底层归档 backing dev `0:2`/合成夹具 0:46、旧三挂载设备分开；负测同步把所有源/目标改成同一错误设备仍拒绝。另 cfg count 正数不等于实际配置总数时即使有后续 GID 信号也标不确定（`CFG_COUNT_DIFFERS_FROM_CONFIG`）；NativeToken 等覆盖按整份日志逐名 token 集合核对，计数相等不等于集合相等。
- **社区检索：** 2026-12-16 公开检索（Web 搜索与 GitHub 仓库搜索）未找到针对该 passwd/UID/GID 绑定向量的可用社区实现/提交；R97 缓存的 5 个社区项目（HarmonyMac/sheng/HarNOA/ohos-qemu/startup_init QEMU）复核无相关 passwd/getpwnam/DecodeUid 实现。仅记录检索结果与局限，不把无结果当证据；官方 OH6/musl/kernel/access_token 仅作静态语义参照，**不把 OH 或商业日志字符串当实际调用或因果证明**。

## 3. R103 阶段 1 实现与证据边界（未运行 VM）

### 3.1 归档只读重建、9 条去重与字节级可逆

- 只读复建固定 R102 最终归档 `d13596cd…`/67,077,268 B/595 项（复用 pinned R102 build 函数；不写旧目录、不调用旧 runner），旧三镜像原字节 `e2848bf3…`/`481af382…`/`ba2c31fb…` 与目录聚合 `f037e89c…` 保持不变，原 `/init`、两 old contexts 挂点目录、`/etc` 链接、`/system/etc/init.cfg`、`passwd`、`group` 等保持原 raw。
- 仅移出被前两个旧挂载完全覆盖的底层 9 份 contexts 普通文件重复记录（数据 **276,324 B**，newc raw **277,828 B**）；两挂点目录记录与旧镜像记录保留；可见视图不变；其余原 newc 头/ino/顺序/内容不变（`unchanged_raw_entries=584`）。新归档 **587 项 / 66,965,148 B < 64 MiB，余 143,716 B，SHA-256 `a6a5dccc01e2248627990d3bf157a6789a1fce12b6835fdc6e0310e88bb91d0f`**（替换开放 `/init` 70,872 B `74edfcef…` 并新增第四镜像普通记录 ino 852；ordinal 2 预审修复后重建值，phase 1 原值保留于 `history-ordinal1/`）。
- **可逆证明：** 两旧 ext4 镜像经 R100 pinned `debugfs` 逐文件 `dump/stat/ea_get -f` 读回内容/元数据/属性；用 R102 原 newc 头字段 + 读回字节重建 9 条记录，与原 raw 逐字节相等；再用 R103 归档其余原 raw + 9 条读回记录 + R102 init 重建，得到与 R102 归档 `d13596cd…` **字节级完全相同**（9 条建新记录从旧 ext4 读回恢复）。manifest 显式记录：移除底层 9 条可能改变运行时 rootfs/tmpfs inode 分配，**shim 不硬编码任何运行时 inode**，只做实时 dev/ino 身份与关系校验（`runtime_inode_hardcoded_in_shim=false`）。

### 3.2 第四镜像（128 KiB 1 KiB 块无 journal，仅 `passwd`）

- 固定 R100 非特权 e2fsprogs 1.47.2 工具链；`mke2fs -t ext4 -b 1024 -I 256 -N 16 -O ^has_journal,...`、128×1 KiB 块、固定 UUID/volume label/hash_seed/`E2FSPROGS_FAKE_TIME`；双次独立构建字节一致、`e2fsck -fn` clean、features 含 `ext_attr/extent/metadata_csum` 且无 `has_journal/orphan_file`；free blocks 103 / free inodes 5。
- 镜像仅承载根目录（0755 0:0，**无任何 xattr**）与一个原普通文件 `passwd`（0644 0:0，13,589 B `c2955d03…` 与原归档逐字节相同）。`/system/etc/passwd` 的 `security.selinux` 严格按 R101 同两份 L53 `file_contexts`（OH6 PCRE2_DOTALL/meta→exact/逆序 last-match）由 Python + native C 交叉求值：命中 system 行 142/145，最终行 **145**，标签文本 29 B、含 NUL 30 B（标签文本 SHA `3802be63…`，属性 SHA `7c525d50…`，原文/值不入库）；`debugfs ea_list/ea_get -f/dump/stat/ls` 回读逐项一致、根无 xattr、无 `lost+found`/其他文件/属性。镜像 **131,072 B SHA `c67ef003720989744851ab9e25f6679a5f1b5685d822fad2e7ed1f815b3065c0`**。
- 临时镜像根只是承载目录，不向商业环境暴露；**不给其他路径补标签**；原 `group`（含 R58 staged 补充）**不重标、不挂入**，仅作原视图前后对照；`/etc/init.cfg`、`/etc` 链接、`/tmp` 原空目录同样作为原视图对照。`config-manifest.json` 只存 247 服务域分隔 SHA-256 token 与静态分类计数（239 非数字字符串 UID / 5 十进制字符串 / 3 无 UID；239 中 GID 223 数组/15 单值/1 无，数组 613 项=612 非数字字符串+1 数字字符串；path 缺失 1；UID 名字全在 passwd 首字段），不存服务名/账号/UID 值/内容。

### 3.3 开放 shim 与单文件绑定（仅准备，未执行）

- 沿用 R88 seed/CRNG/console、detach `/dev` `/proc`、原 `/system/bin/init` 入口与显式不回退；前置只读负对照：`/etc` 链接、`/etc/init.cfg` 与 `/etc/group` 原 root 视图/同 inode/大小/摘要；`/etc/passwd` 与 `/system/etc/passwd` 同对象预检（大小/mode/uid/gid/内容摘要）；经核验 `/tmp` 原为空目录并记录前态。
- 旧三只读 loop（系统 contexts 1 MiB/4096、vendor contexts 1 MiB/4096、第三 init 800 KiB/1024）行为/校验不变（逐对象/聚合 `f037e89c…`/目录 mnt 身份/独立 mnt）；新增第四只读 loop（`READ_ONLY|AUTOCLEAR`，`BLKSSZGET=1024`、backing statx path/fd dev+ino 对 `lo_device/lo_inode`、节点块设备/长度/名称/flag），临时挂载到 `/tmp`（`ro,nosuid,nodev,noexec`），校验 ext4 magic、`f_bsize=1024`、mountinfo root=`/`/mountpoint=`/tmp`/flags/super ro、根目录无 xattr、顶层仅一个 `passwd`、源文件元数据/内容 SHA/`security.selinux` 属性 SHA/源 mnt_id。
- 单文件 `MS_BIND` `/tmp/passwd`→`/system/etc/passwd`；校验绑定 mount mnt_id 不同于 root/proc/dev、旧三挂载与 `/tmp` 临时挂载；`/etc/passwd` 与 `/system/etc/passwd` 同一 dev/ino/mnt 对象；源 dev/ino 与 `PWDFILE` 记录一致；mountinfo root=`/passwd`、mountpoint=`/system/etc/passwd`、ext4、`ro,nosuid,nodev,noexec`、super ro；statfs magic `ef53`/`f_bsize=1024`；内容/属性摘要匹配。
- 正常 `umount2("/tmp",0)` 后校验 `/tmp` 恢复前态（同 type/mode/uid/gid/dev/ino/mnt/空目录），绑定挂载保持并再次校验持久身份/摘要/mountinfo；再校验 `/etc/init.cfg` 与 `/etc/group` 仍在原 root 视图且前后值相同；仅 stdio fd；失败清理 bind/tmp/loop/旧三挂载/dev/proc 并输出阶段/errno/cleanup_ok 后停驻，不回退 exec。
- 不模拟 `getpwnam/getgrnam`、不解析 passwd、不访问 `/etc/shadow` 或受限凭据；只读校验/摘要，不打印内容/账号/标签；`new/old fd` 全部预置 -1；使用 `stx_mask & STATX_TYPE` 与 `S_IFMT` 类型判断；不硬编码运行时 inode。R70 Image/config、R71 entitlement、双串口+熵、2 核/1 GiB、无网络/存储盘/共享/socket/USB/图形/手机、`panic=0`、12 s+5 s、wrapper 20 s 与一次性签名副本/证据隔离保持不变。
- 分析器 `analyze103.py`：严格 R103 marker 顺序/字段集合/交叉校验；UID/GID/配置报错同口径分组与逐名配对（:322 单值错误与 :331 数组警告分开计数/去重/配对；后续 GID 信号量化；服务集合不同/未完成解析/早崩/截断标不确定；**不因报错消失认成功**）；starting/started/exec/exit 独立；数据目录与 NativeToken 失败组；crash_handler 请求组与内核 panic 独立；AVC 早/后期与重启模块候选哈希对照、不推断因果；输出仅计数/哈希/行号/布尔。

## 4. 离线验收与首错

| 命令 | 退出码 | 日志/摘要（`artifacts/r103/`，Git 忽略） |
|---|---:|---|
| `python3 -B artifacts/r103/build.py --check` | 0 | `build-check.log` 820 B `36a8228f…`；归档 `a6a5dccc…`/66,965,148 B/587 项/余 143,716 B；init `74edfcef…`/70,872 B；runner `358d6323…`/76,296 B；manifest 20,389 B `7eb5ec7c…` |
| `python3 -B artifacts/r103/run.py --check` | 0 | `runcheck.log` 267 B `d9991928…`；`review.json` 21,673 B `a46103cd…`；`READY_AWAITING_MAIN_REVIEW_EXECUTION_HANDOFF`/`execution_authorized=false`/`runner_invoked_this_round=false`/`commercial_execution=false`/`boot=NOT_RUN` |
| `python3 -B artifacts/r103/verify103.py --check` | 0 | `verify-check.log` 215 B `9ba52e5e…` |
| `python3 -B -m unittest discover -s artifacts/r103 -v` | 0 | `unittest.log` 4,593 B `c9851459…`；**36/36 OK**（ELF 实编译三 ctx + passwd 结构/字段/哈希/指针变异拒绝、聚合、旧三挂载与第四 loop/bind/tmp 身份/源目标/flag/清理/摘要/负对照/inode、错序截断缺失重复、UID/GID/生命周期/NativeToken/crash/AVC 诊断、只读与单次消费前后） |
| `python3 -B artifacts/r103/final_verify103.py` | 0 | `UNCONSUMED_PREFLIGHT_OK`，无 `once.used`/`run-*` |
| `python3 -B artifacts/r103/static_audit.py --json` | 0 | `static-audit.json` 29,507 B `18d674e6…`（22 项复现全 true，无原始行/名字/账号/私有路径） |
| `git diff --check` | 0 | 空（`e3b0c442…`） |

- **首错/修复（保留；全部仅离线，无 VM/once/run）：** ① shim 初次编译 `extraneous ')'`（嵌套三元括号）与未使用 `mnt_id`（`-Werror`）→改顺序 if/else、删未用变量；② 安全校验误把公开 `PATH=/system/bin:` 中的 `bin:` 当 passwd 账号前缀 →改为完整 passwd/group 行与内容前缀缺失检查；③ `verify103` 首跑缺 manifest `reverse_r102_from_ext4_readback` 键 →补键重建并同步 `run.py` pin；④ 首轮单测：缺 `aggregate_digest` 助手、`r103_passwd` 在 `--gc-sections` 被回收（加 `g_pw_ref` volatile 运行时引用保留符号）、测试合成行字段/顺序/计数笔误 →修复后 31/31；⑤ 移除源码/输出中商业服务名字面量（改为路径哈希/布尔），重建并重新同步 pin。详见 `artifacts/r103/development.log`（首段修正 `e78b8517…`，预跑记录后 `10208f9e…`）。

## 4.1 ordinal 2 主审预审整改（实测前，仅离线；保留首段 history）

- 主审已核实 ordinal 1 本线程 `redacted-thread` completed/`claudeAgent/deepseek-v4.1-flash`；状态顶部错误指向前项 R102 的 `executor_thread_id` 已更正为本线程并保留历史数组，ordinal 2 同一线程待主审回执验证、未猜 Provider Session。
- 先完整保存会变旧源码/产物/日志/清单/文档/状态至 `artifacts/r103/history-ordinal1/`（37 文件，0600，目录 0700；`history-ordinal1.sha256` 3,033 B `0e4fa2b4…`）；`development.log` 追加更正旧 `unittest.log 10d60dac…` → `bec19740…`（其后又因新增测试更新为 `c9851459…`，均保留）。
- 仅按主审逐字替换授权改 `shim.c`（`root_xattr_absent` 仅 `-ENODATA`、`PWDFILE` path/fd `stx_dev` 对第四 loop node maj/min、`pwd_target` 报告具体 xattr rc）与 `analyze103.py`（root_xattr_rc 必须 -61、PWDFILE_LOOP_DEVICE、cfg 正数与配置总数不符 `CFG_COUNT_DIFFERS_FROM_CONFIG`/集合不确定）；改后 SHA 分别精确为 `2bb88d424a38d0ec786f6faac20df71bf42cbbe2ab2a9951964decc8311cf8ef`、`0474a845576df8bd8760c20562fd82d9e30c3c3e0f330f26dbd377563729b5aa`；其余未授权文件 build.py/verify103.py/final_verify103.py/runner.m/R103Configuration.m/parse88.h/ctxmatch.c 逐字节不变（build.py `2b5c49d8…`、verify103 `13d0b928…`、final_verify103 `da9d8a8a…`）。
- 补录内核/ext4/errno 来源 8 条至 `r103-sources.json`（现 39 条：23 新增+16 复用，41,630 B `156155f6…`）；测试夹具把镜像内 passwd path/fd/绑定前后 stx_dev 与第四 loop 节点同步为 7:3、保留 loop backing 0:46/三旧挂载；新增负测：同步所有源/目标为同一错误设备仍拒、`root_xattr_rc` -13/-5/-95 拒 -61 过、cfg count 1/246/248 有 GID 信号仍不确定、NativeToken 计数相同但 token 集合不同不判一致；新增独立 `postrun_stats103.py`（16,550 B `43be26df…`）按整份日志逐名 token 集合复核覆盖与 NativeToken 集合相等。`run.py` 仅一行 MANIFEST pin 变化（`ebae833c…`）；`test_r103.py` `901e7392…`，全套 **36/36 OK**。
- 全工具重建：`init` `74edfcef…`/70,872 B、归档 `a6a5dccc…`/66,965,148 B/587 项/余 143,716 B、`runner` `358d6323…`/76,296 B、`manifest` `7eb5ec7c…`/20,389 B、`review` `a46103cd…`；**不变项**：R102 归档 `d13596cd…`、三旧镜像 `e2848bf3…`/`481af382…`/`ba2c31fb…`、第四镜像 `c67ef003…`、聚合 `f037e89c…`、`contexts-manifest.json` `7c280c0a…`、`config-manifest.json` `ff010074…`、`static-audit.json` `18d674e6…`、584 原 raw + trailer、9 条读回可逆。实测前命令全 0：`build.py --check`（`36a8228f…`）、`run.py --check`（`d9991928…`）、`verify103.py --check`（`9ba52e5e…`）、`final_verify103.py` `UNCONSUMED_PREFLIGHT_OK`、36/36 单测、`static_audit.py`、`git diff --check`；无 `once.used`/`run-*`、无 VM/runner/商业 ELF。预跑 pin 固定于 `artifacts/r103/pre-run-pins.json` 后再条件执行一次唯一入口。

## 4.2 阶段 2 唯一一次隔离实测与只读验收（2026-12-16，仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，候选待最终主审）

- 在预跑 pin 固定（`artifacts/r103/pre-run-pins.json` 7,031 B `1d892258…`、无一次性状态/VM）后，仅调用一次 `python3 -B artifacts/r103/run.py --authorized-r103-once`（exit 0，未重试/未直接调用 runner）：session `3c7479f5767a57ed`，run `run-20261216T000302Z-3c7479f5767a57ed`，UTC 00:03:02Z–00:03:15Z，wrapper 12,276 ms、runner 12,199 ms、deadline 12,000、`started=true`/`timed_out=true`/`stop_clean=true`、runner_exit 0、result_count 1、result_errors []、parse_error null，`EVIDENCE_ACCEPTED`，classification `LOG_ACCEPTED+SHIM_MOUNTS_VERIFIED_EXEC+NEGATIVE_OBSERVATION+PID1_PARK_DEADLINE_STOP`；raw control 269,338 B `55fa4941…`/2,451 LF+CRLF、payload 0 B、runner stdout 134 B `76a3911e…`、stderr 0、`once.used` 63 B `5bb11428…`、`run.json` 41,022 B `345dd72b…`；仓外 raw 保留 0700/0600，staged archive/签名副本已删；`final_verify103.py --require-consumed` exit 0（`CONSUMED_VALIDATED`/`cleanup_ok=true`/`analysis_accepted=true`，日志 1,324 B `708d14d8…`）。runner stdout/stderr/run.json/marker/raw 未再改；无重跑、无 R104。
- **shim/文件系统取证（全部成立）：** root/proc/dev mnt=1/24/25；旧三 loop index0/1/2、第四 loop index3、节点块设备 `7:0/7:1/7:2/7:3`（dev mnt25）、backing `dev 0:2` ino 585/586/587/588、size 1,048,576/1,048,576/819,200/131,072、`block_size_req`/ext4/`BLKSSZGET` 4096/4096/1024/1024、flags0x5、loop_inode=backing、lo_device=2、ident_ok1；旧三挂载 mnt26/27/28、mi_root `/`、ext4、ro,nosuid,nodev,noexec,relatime、super ro、target_ok1，第三目录 255/535,102/聚合 `f037e89c…`；前置负对照 `/etc` 链接、`init.cfg`、`group` 同 dev/ino/mnt/大小/摘要/读取 rc0、`negctrl_ok=1`；`/etc/passwd` 与 `/system/etc/passwd` 预检同对象/root 视图/13,589 B/摘要匹配；`/tmp` 预检 dir 0755 0:0 dev0:2 ino17 mnt1 空目录（entries0）。第四 loop 3 节点 `7:3` backing 0:2 ino588 131,072 B block1024/1024 只读+autoclear；临时 `/tmp` mnt29 挂载 flags15 rc0，`PWDTARGET` magic `ef53`/`f_bsize=1024`、root `/tmp` ext4 ro/super ro、根无 xattr（`root_xattr_rc=-61`/absent1）、entries1 名称匹配；`PWDFILE` 镜像内 `passwd` path/fd `stx_dev=7:3`（与第四 loop 节点一致，区别于 backing 0:2）、ino12、mode0644/uid0/gid0/size13,589、xattr rc30/30 B `7c525d50…`、content 13,589 B `c2955d03…`；单文件 `MS_BIND` rc0 flags4096；绑定 mnt30，`/etc/passwd` 与 `/system/etc/passwd` 同 dev7:3/ino12/mnt30、源 dev7:3/ino12 匹配、mnt_id 异于 root/proc/dev、旧三 mnt26/27/28、临时 mnt29；mountinfo root `/passwd`/mountpoint `/system/etc/passwd`/ext4/ro,nosuid,nodev,noexec,relatime/super ro、statfs magic `ef53`/f_bsize 1024、content/xattr 摘要匹配；`umount2("/tmp",0)` rc0 后 `/tmp` 恢复前态（dev0:2 ino17 mnt1 空，`matches_pre=1`/`restored_ok=1`），绑定 mnt30 持久（`BINDFINAL` 同 mnt30/身份/摘要），原 `init.cfg`+`group` 前后原视图一致（`matches_pre=1`/`post_orig_ok=1`），仅 stdio fd。
- **策略/顶层 cfg/解析/集合：** 两阶段各 1、dev branch c33 attempt1/c38=0/c35=0（挂载成功未证）、enforcing=1 line457、policy_load line454、load_policy success line471 共1、`No specific`/`processdump` 0、首异常 `boot_detector` line345（+0.184 ms）；顶级 `/etc/init.cfg not found` 仍 1（line559，`init_config.c:56`，签名同 R101，`r101_top_signature_matches=true`）、import 0、9 条读目录失败全 errno2 param 类（三路径哈希，非 `/system/etc/init`）、`cfg count` line1325=247 `PRESENT_POSITIVE`；解析在 cfg count 前完成（最后解析事件 line1323，无未知服务 token，`service_set_differs=false`，无早崩/截断不确定原因）。
  - **239/5/3 与逐名配对：** UID 失败 **0**（R102 239→R103 0；`UID_FAILURE_ABSENT_WITH_SUBSEQUENT_GID_SIGNALS_OBSERVED`，仍不宣称解析/启动成功）。目标 239 非数字字符串 UID 组中：223 个 GID 数组服务全部出现 `:331` 数组警告（631 行/227 唯一服务=223+4 个十进制组数组服务；每服务次数计数分布最高 8），`gid_array_warning` 集合包含全部 223 个 239 数组服务 token；15 个单值 GID 服务全部出现 `:322 Service error` + `:1039 Failed to get gid for service` + `:1218` parse config error 三信号（各 15 行/15 唯一，三集合含 239 单值集合完全相等，配对 15/15/15），单值与数组警告分开计数/去重；1 个无 GID 的 239 服务无 GID/解析错误信号（不等于可用）；十进制 5 组中 4 个数组服务有 GID 警告、1 个无信号；无 UID 的 3 组中 1 个既有缺 path 服务单独 parse error、2 个无信号；全 cfg 247 中解析阶段可观察并集 243（4 个无信号，错误日志非服务清单）。parse config error 共 16 唯一（15 个 239 单值 GID 失败 + 1 个既有缺 path），`immediate_after_same_uid_failure=0`，`parse_error_without_uid_failure=16`，单值 GID 与 parse error 配对 15；`:331` 警告与 parse error 配对 0；UID 失败与 GID 信号交集 0。
  - **服务生命周期/退出：** 唯一 starting 服务 1 次，同 token 出现 `pathArgs invalid`、`IsServiceInvalid falied`、`start failed`（配置属 239 非数字 UID、GID 数组 5 项、path 存在；pathArgs 路径 SHA `dd5d64e2…` 与 R102 既有包内路径一致）；`started info=0`、`ServiceExec=0`、`starting_without_started=1`、子进程 exit code/signal 0、SIGCHLD 0、reap info 0、critical crash 0、restart 0；不把 starting/日志点/路径报错当 started/exec/可用。
  - **NativeToken/数据目录：** access_token 目录创建失败 line1345 errno=13（路径 SHA `17f8c24c…`），其他目录失败 13 行（errno13:3/errno2:10）；LockNativeTokenFile 打开失败 247 行 errno=2（line1346–2084）、UnlockNativeTokenFile Invalid fd 247 行（1347–2085）、gettotkenid failed 247 行/247 唯一（1348–2086），Lock+Unlock+token 完整三元组 247；整份日志独立集合核对 `gettok_failed` token 集合与 config 247 定义集合**完全相等**（已知247/未知0/缺失0，非仅计数相等）；不归因内核 Token ABI。
  - **crash_handler/内核 panic：** 自 line2295 起 crash_handler.c:64→:66→init_reboot.c:24 ExecReboot panic 11 组有序（begin11/end11/reboot11），首 begin ts1.377452 line2295、首 ExecReboot ts1.379553 line2301、末 ExecReboot ts11.526013 line2444，间隔 1.009185–1.0218 s、span 10.14646 s；末日志 line2451 ts11.530405，末重启请求后 7 行；内核 panic 0、panic end 0、exitcode 0、具体信号未知（无 SIG 名称）；`ExecReboot panic` 非内核 panic。
  - **AVC/后期候选：** 共 21 条（19 file read + 2 dir setattr，全 pid1/init_src→rootfs_tgt/other_name/non_permissive）；首重启请求前 7 条（含 2 setattr dir ino591 与 5 read file 不同对象哈希/ino230/311/314/315/572）、后 14 条为 read file ino419/420（各 7）对象名哈希 `e7a3e8f82e5e`/`452627d746e0`，对应两个重启模块 basename；**重启请求先于后期 14 AVC，不可反推首因**；相对 R102 后期 ino 424/425→419/420 及 loop backing ino 594–596→585–588 显示运行时 inode 分配变化（底层去重 9 条后偏移），验证不硬编码 inode；截止时活动/11 组重启/AVC 均不证明健康或因果。
- **独立离线统计：** `postrun-stats103.py`（`c291d2fe…`）输出脱敏 `postrun-stats103.json` 44,965 B `fd4a4279…`：含独立整份日志 token 集合覆盖（同上 NativeToken 集合相等、无“计数相等但集合不同”类别、GID 单值/数组集合与 239 分组配对、目标 239 无信号 1 个、观察并集 243/247）与 shim 取证数值；无原始行/名字/账号/UID 值/种子/标签/私有路径。
- **实测后全套检查（全部 exit 0）：** `build.py --check`（`36a8228f…`）、`run.py --check`（`d9991928…`）、`verify103.py --check`（`9ba52e5e…`）、`final_verify103.py --require-consumed`（`708d14d8…`）、`unittest discover -v` **36/36**（`unittest.log` 4,593 B `43f62b05…`）、`git diff --check` 空；marker/run.json/仓外 raw 原件保留未改，无重跑。
- **结论边界：** 仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE` 单次取证；观测到 UID 报错消失且同一批 239 中 238 有后续 GID 处理信号（不是影子证明 getpwnam 授权/服务可用），单值 GID 失败 15、数组 GID 警告 223、1 个无 GID 无信号与 4 个全 cfg 无解析阶段信号存在不确定性；服务 started/exec/退出均 0，唯一 starting 为 pathArgs 失败；11 组重启请求继续循环、内核 panic 0、具体信号未知；M1 未过、商业开机未证、非 IPC/稳定/真机；不推断元数据绑定与 UID/GID/服务/重启的因果。待最终主审独立复核；不自行声明通过，不启动 R104。

## 5. 局限与未验证

- 仅阶段 1 离线构建/取证准备；**review=NOT_RUN、未消费、无 VM、无商业 ELF 执行、无 R104**。阶段 2 仅在主审复核交接后同线程经唯一入口 `python3 -B artifacts/r103/run.py --authorized-r103-once` 单次执行（未调用；失败不重试）。
- 标签按 pinned L53 源规则构建；原商业 EROFS `security.selinux` xattr 未读取/验证；不声称 SELinux 授权或原厂整包一致（保留 R58 staged group 补充与缺 `fstab.required`）。
- OH6/musl/access_token/kernel 源为静态语义参照，非商业二进制/ABI/行为证明；R102 日志字符串/标签/行号不证明调用或因果；R93 仅历史非严格计数。
- 单文件绑定/元数据假设是否改变 UID 解析、GID 处理、配置报错、服务生命周期或重启行为，须由阶段 2 单次隔离实测检验；不因报错消失/日志活动/挂载成功声称商业开机、M1、IPC、服务可用或真机。

## 6. 复核入口

```sh
python3 -B artifacts/r103/build.py --check
python3 -B artifacts/r103/run.py --check
python3 -B artifacts/r103/verify103.py --check
python3 -B -m unittest discover -s artifacts/r103 -v
git diff --check
```
