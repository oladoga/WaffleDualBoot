# 文件系统上下文语义对照 · R101 来源、R100 主审回填与边界

2026-12-16（执行机 UTC）。范围：R101 阶段 1 离线构建与来源核对。仅公开只读 `GET`、受信本地工具与既有只读链；本阶段未启动 VM、未执行商业 ELF、未调用 runner、未创建 `once.used`/`run-*`、未改 R100/旧产物或 Git 索引。逐文件字节数、SHA-256、URL、许可、用途与局限见 [`r101-sources.json`](r101-sources.json)。R100 旧索引 [`r100-sources.json`](r100-sources.json)、[`R100-FS-METADATA.md`](R100-FS-METADATA.md) 保留不变；本文件只追加 R101 来源与回填。

## 1. R100 主审 PASS 回填（准确范围与限制）

**R100 主审最终 PASS，范围仅限 `LAB_ONLY_NOT_DEVICE_EVIDENCE`：开放普通 `user.*` 的只读 ext4 正负对照；不是 SELinux、商业、M1 或 IPC 证据。**

- 主审已用 T3 read 核实 R100 ordinal 1 实际模型 `claudeAgent/deepseek-v4.1-flash`，threadId `redacted-thread`。
- 独立核对 `history/` 五文件与差异：仅 `LOOPSCAN` 成功记录必须带 `errno=0`，相应 pin/测试同步变化；运行前 review `36a37939…` 与实测后 review `6da1715b…` 不得混用。
- 首次入口 exit 3（未消费、无 VM），随后唯一实际启动的 wrapper exit 4 为即时解析拒绝；原始证据保留，用同一 raw 修正离线解析后通过，不抹掉首错。
- 主审独立解析 newc 16 项、ext4 超级块/目录/inode 及内联属性，12/13 内容逐字节相同，只有 12 号 `user.hoa` 28 B；原串口 24,408 B `64a8ea8f…`、79 条记录、挂载 1→26→1、ro、回收、单一会话、脱离 ENXIO、A/C 一致；`verify100.py --check` 退出 0（内含临时重建）；34 项测试日志核对。
- 主审 `verify_evidence` 对 79 组逐条删除全部拒绝，另 11 组错误属性/flags/挂载/解除等拒绝。
- **R100 已知限制（保留）：** 单用 `analyze100.evaluate` 时其中 20 例外层捕获 `KeyError`；probe 只记录 `rdev` 而没有独立记录 backing `st_dev`；仅改变 `lo_device` 单字段并同步改摘要不能被原实现识别，因此**不声称交叉证明此字段**。R101 采集 `stx_dev_major/minor` 与 loop `lo_device` 交叉验证，所有不完整输入明确拒绝。
- **公开来源核对：** R100 23 条缓存哈希逐项一致（23/23）；主审核对 5 个 OH6 仓共 13 条 GitHub 精确 commit 源（含重复 LICENSE）：12 条字节相符，仅 1 条 `hivewdfx`（实际仓名 `hiviewdfx_faultloggerd`）`dfx_dumprequest.c` 不同。Gitee `OpenHarmony-6.0-Release` `7a929d93…` 分支缓存行 281 vs GitHub 精确 commit `d3683b89f1474a6213b895374601d721b01e94b4` 行 291，GitHub 文件 SHA-256 `5b7dac942cd35b041c8ad6f9f584f6f7b6d837b71cf9bafc8cce2d84fc7452ca`；诊断 `execl` 语义一致，不得混写行号/摘要。本轮重复核对得到相同结论，并保留 R100 旧索引。

## 2. R101 公开来源核对与语义结论

### 2.1 OH6 `third_party_selinux@c937d70b9a56e3612aa76bd23b0ceb632416a1bd` 匹配器语义

GitHub raw 精确 commit 取回并缓存于 Git 忽略的 `artifacts/r101/cache/sources/github/`：

- `libselinux/src/label_file.c`（`b074e206…`）：
  - `:814–817` `path_nums == 0` 打印 `No specific file_contexts provided` 并失败返回；`:818–837` 以逆序收集 `SELABEL_OPT_PATH` 选项（`security_selinux_adapter` 传入 `[system, vendor]` 时实际先 `vendor` 后 `system`）。
  - `:1095–1111` 反向扫描 spec 数组（last match wins），按 stem 与 mode（`tclass`/文件类型）过滤后做正则匹配。
- `libselinux/src/label_file.h`（`9baa8b13…`）：`:149–192` `spec_hasMetaChars`；`:193–230` `sort_specs`（非元字符 exact 移到后部且保持组内原顺序）；`:380–399` `compile_regex` 生成 `^` + regex + `$`。
- `libselinux/src/regex.c`（`c59fe571…`）：`:79–80` `pcre2_compile(..., PCRE2_DOTALL, ...)`；`:220–270` `regex_match` 使用 `pcre2_match` 以 0 偏移匹配。
- `libselinux/src/label_support.c`（`5d1b5ba5…`）：`:27–55` 严格 ASCII token，`:65–112` `read_spec_entries` 去行首空白、`#` 注释、最多 3 字段；`:148–151`（label_internal.h）声明。

### 2.2 L53 两份原始 `file_contexts` 的本轮语义计算（仅行号与摘要）

两份源文件来自既有只读链重建的 R99/R94 归档条目（与 L53 展开树只读哈希一致），源字节未改，仅作输入：

| 源 | 字节 | SHA-256 | 行数 | 空行 | 非注释两字段 |
|---|---:|---|---:|---:|---:|
| `/system/etc/selinux/targeted/contexts/file_contexts` | 124,099 | `1f5f8304…` | 1487 | 9 | 1478 |
| `/vendor/etc/selinux/targeted/contexts/file_contexts` | 40,466 | `620c6a11…` | 503 | 4 | 499 |

按 OH6 语义（严格 2/3 字段 ASCII、锚定 PCRE2_DOTALL、meta→exact 排序、逆序 last match wins、mode 过滤）由 Python `ctypes` 调用 `/opt/homebrew/opt/pcre2/lib/libpcre2-8.dylib`（10.47，SHA `fc0491cc…`）计算，并由独立 C PCRE2 工具 `ctxmatch.c` 交叉验证（11/11 路径一致）：

- 两个目标目录本身及其中 5+4 文件：
  - `/system/etc/selinux/targeted/contexts` 及其 5 个直接文件均命中 **system `file_contexts` 第 142、145 行**；最终 last-match 为第 145 行。
  - `/vendor/etc/selinux/targeted/contexts` 及其 4 个直接文件均命中 **system `file_contexts` 第 270、274 行**；最终 last-match 为第 274 行。
  - **vendor `file_contexts` 对上述 11 条路径零命中**。
- 主审预查的 1478/499 两字段行与 142/145/270/274 命中仅作对照；本轮由语义自行计算得到相同结果，未硬编码标签值。
- 选中标签文本长度均为 29 B；按 libselinux/e2fsprogs 原生编码加结尾 NUL 后 `security.selinux` 值为 **30 B**。本轮只记录行号、长度与 SHA-256，不记录/不打印标签原值。

### 2.3 R70 内核 `kernel_linux_6.6@14c77f1541a53e814d89ad6dea5f7f211f9895a6` 的 getxattr / 策略前语义

通过 `raw.gitcode.com` 精确 commit 取回（缓存 `artifacts/r101/cache/sources/gitcode/`）：

- `fs/xattr.c:443–457`：`vfs_getxattr()` 对 `security.*` 先走 LSM `xattr_getsecurity()`；若 LSM 返回 `-EOPNOTSUPP` 则 `goto nolsm` 回落 `__vfs_getxattr()` 读取底层存储 xattr。
- `security/selinux/hooks.c:3415–3421`：`selinux_inode_getsecurity()` 在 `!selinux_initialized()` 或名称非 `selinux` 后缀时直接返回 `-EOPNOTSUPP`。因此**策略加载/初始化前的 `getxattr("security.selinux")` 只代表底层文件系统存储字节，不代表授权成功或 SELinux 已接受该标签**。
- `security/selinux/hooks.c:1429–1502`：`SECURITY_FS_USE_NATIVE/XATTR` 下 `inode_doinit_with_dentry()` 调用 `inode_doinit_use_xattr()` 属于策略加载后的 inode 标签初始化路径；读取/执行是否允许仍由独立 AVC 访问检查决定，不能由 xattr 存在推断权限。
- `drivers/block/loop.c`、`include/uapi/linux/loop.h:17–31`、`include/linux/kdev_t.h:57–70`：确认 `LO_FLAGS_READ_ONLY=1`、`LO_FLAGS_AUTOCLEAR=4` 可经 `LOOP_CONFIGURE` 设置；`loop_get_status` 用 `huge_encode_dev(stat.dev)`（即 `new_encode_dev`）填 `lo_device` 并用 backing inode 填 `lo_inode`；本次 R101 probe/shim 因此交叉校验 `stx_dev_major/minor` 与 `lo_device`、`stx_ino` 与 `lo_inode`。

### 2.4 e2fsprogs / AOSP 同类原生 xattr 编码与长度（含 NUL）

- OH6 `third_party_selinux` `libselinux/src/lsetfilecon.c:12`、`setfilecon.c:12`（SHA `9195f4ba…`/`d8577792…`）：`lsetxattr/setxattr(..., context, strlen(context) + 1, 0)`，**包含结尾 NUL**。
- AOSP `platform/external/selinux@6f8f496eabd35f28dfa6b4be5fc82e325e1df620` `libselinux/src/setfilecon.c:12`、`lsetfilecon.c:12`（SHA `d8577792…`/`9195f4ba…`）：同样 `strlen(context) + 1`（含 NUL）；许可为 libselinux public domain。
- AOSP `platform/external/e2fsprogs@ef148046cf58dc1009da35ed9edb7a7425e19f39` `misc/create_inode.c:196–221`：`lgetxattr` 取 `value_size` 原字节交 `ext2fs_xattr_set`，不增删 NUL；上游 e2fsprogs 1.47.2 本地缓存 `misc/create_inode.c:192–244` 相同。
- e2fsprogs 1.47.2 本地审计（`artifacts/r100/cache/e2fsprogs/src/`）：`debugfs/xattrs.c:301–313` `ea_set -f` 以 `fread` 读取值文件原始字节并传原长度（CLI 非 `-f` 才走 `parse_c_string`）；`lib/ext2fs/ext_attr.c:1590–1620` 对非 POSIX ACL 属性 `memcpy(new_value, value, value_len)` 原样存储；`:1183–1214` `ea_get` 返回精确存储长度字节。R101 的 `security.selinux` 值文件因此固定为“标签文本 + NUL”共 30 B，构建时 `debugfs ea_get -f` 回读逐字节相等验证。

## 3. R101 阶段 1 实现与证据边界（未运行 VM）

- 输入固定：R99 只读链在内存重建基线 `e61b62e4…`/64,703,152 B/848 项，重组 R99 归档 `fe2b4d84…`/64,703,032 B/847 项；R101 归档仅替换开放 `/init` 并前置追加两个 1 MiB ext4 镜像普通文件（`r101-system-contexts.ext4`/`r101-vendor-contexts.ext4`，mode 0600，ino 849/850），原 9 个上下文文件与 2 个目录原字节保留在底层供对照；845 条既有非 init 条目与 trailer raw 字节/顺序一致，反向重建回 R99 摘要。
- **新归档总量 66,820,728 B < 64 MiB（余 288,136 B），849 项含 trailer；商业字节只在内存与仓库外私有临时目录（`~/harmony-firmware/hoa-r101-*`，0700 目录/0600 文件，finally 清除并验证），仓库内无 `.cpio`/`.ext4`/商业内容。**
- 两个 ext4 镜像各 1 MiB（4096 B × 256 块、无 journal、clean、固定 UUID/hash_seed/FAKE_TIME，确定性复建字节一致）：根目录 + 直接文件严格等同对应 contexts 目录（system 5 文件/190,008 B，vendor 4 文件/86,316 B，合计 276,324 B），无 `lost+found`/额外文件；每路径 `security.selinux` 按上节规则生成 30 B（含 NUL），`debugfs` 离线 `dumpe2fs/e2fsck -fn/stat/ls/ea_list/ea_get -f/dump` 回读、正反例与确定性检查均通过。
- 开放 `/init` 基于 R99 shim（命令行、`hoa.seed` 解析/RNDADDENTROPY/等待 CRNG、detach `/dev` `/proc` 后 exec 行为保持），在 guest 临时 devtmpfs/proc 可用时用 `LOOP_CTL_GET_FREE` 取两个不同空闲内建 loop，对两个自有 RAM 镜像 `LOOP_CONFIGURE` `READ_ONLY|AUTOCLEAR` 后只读 `ro,nosuid,nodev,noexec` 挂回两目录，校验 backing regular/长度/`stx_dev_major/minor`+`stx_ino` 与 loop 节点/`lo_device`/`lo_inode`/flags/name/size、独立 mnt_id、ext4 magic、mountinfo、目录项/模式/uid/gid、内容与 `security.selinux` 摘要（不打印属性原值或种子）、仅保留 stdio fd；任何失败输出明确阶段/errno/cleanup 并 park，不回退 exec；成功路径两挂载保持至 VM 寿命，不宣称已验证卸载。
- runner 沿用 R99/R70 绑定（2 核/1 GiB/双串口/熵，无网络/存储盘/共享/socket/图形/USB，12 s 截止 + 5 s 停止，wrapper 20 s），签名副本、一次性 marker、仓库外 0700 暂存与阶段 2 显式开关准备；**本轮未启动 VM、未调用 runner、未创建 `once.used`/`run-*`、未执行商业 ELF。**

## 4. 局限与未验证

- 标签仅按 pinned L53 源规则在构建期生成；**原始商业 EROFS 镜像中的 `security.selinux` xattr 未直接读取/验证**；不声称原厂整包一致性（R58 staged group 补充与无 `fstab.required` 沿用）。未在宿主执行 `chcon`/`setxattr`，未改 SELinux 策略/服务配置/DAC/权限检查/节点/内核/模块。
- 不证明 SELinux 授权语义、商业 init 读取结果、两阶段/AVC 变化或 SIGSEGV 因果；假设“恢复 contexts 目录文件系统语义是否改变两处 PID1 读拒、`No specific file_contexts provided`、下游首错与启动阶段”须由阶段 2 主审交接后的唯一一次隔离 VM 实测检验，且不得假设其导致 SIGSEGV。
- R101 的上下文规则计算与 `user.*` 无关；不是商业开机、M1、IPC、真机或 device 证据。阶段 1 证据级别仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，待主审预审，不自行声明主审 PASS。

## 5. 复核入口（仓库内命令）

```sh
python3 -B artifacts/r101/build.py --check
python3 -B artifacts/r101/run.py --check
python3 -B artifacts/r101/verify101.py --check
python3 -B -m unittest discover -s artifacts/r101 -v
git diff --check
```

脱敏产物摘要（位于 Git 忽略的 `artifacts/r101/`）：`manifest.json` 10,087 B、`contexts-manifest.json` 14,837 B、`archive-manifest.json` 3,309 B、`review.json`；归档 `b43dd232…`/66,820,728 B/849 项，init `e3c99381…`/26,144 B，runner `46e3ce56…`/76,296 B，镜像摘要见清单；无商业字节入仓。
