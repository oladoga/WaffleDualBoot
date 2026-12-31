# 原生文件系统元数据 · R100 公开来源与可行性边界

2026-12-16（执行机 UTC 采集 2026-12-15T18:55Z）。范围：独立 ARM64 lab VM 中**保留原生文件系统 `user.*` 扩展属性**的开源可行性实验的来源核对与边界记录。仅使用公开只读 `GET` 与经审计的开源 e2fsprogs 1.47.2；**不读取/不访问任何商业 TREE、镜像或 ELF**（本轮商业输入读取 0 次）。

复用 [`research/vm-port/sources.json`](sources.json)、[`README.md`](README.md) 与 [`artifacts/r97/cache/`](../../artifacts/r97/cache/) 中已固定的 `ohos-qemu` 源码；新增固定提交的 R70 内核源码与 OpenHarmony-6.0-Release 相关文件缓存于 Git 忽略的 `artifacts/r100/cache/sources/`。逐文件 URL、字节数、SHA-256、许可、用途与局限见 [`r100-sources.json`](r100-sources.json)。

## 源库固定关键发现

1. **开源可读性检查 → 无路径报错，不等于单文件缺失，也不证明崩溃因果。**
   - `openharmony/security_selinux_adapter@61f025b138bd4b3a6b63b0d4847753a7249f1e41`（本轮经 `OpenHarmony-6.0-Release` 分支取回）`framework/policycoreutils/src/selinux_restorecon.c:29–74`：`SetFileContextsHandle()` 仅当 `access("/system/etc/selinux/targeted/contexts/file_contexts", R_OK)==0` 或 vendor 同路径可读时才加入对应 `SELABEL_OPT_PATH`；`selabel_open(SELABEL_CTX_FILE, options, index)` 失败或句柄为空时 `RestoreconCommon()` 返回 `-1`。
   - `openharmony/third_party_selinux@c937d70b9a56e3612aa76bd23b0ceb632416a1bd`（本轮经 `OpenHarmony-6.0-Release` 分支取回）`BUILD.gn:234–256,284–295` 以 `-DOHOS_FC_INIT` 编译 libselinux；`libselinux/src/label_file.c:795–817` 的 `OHOS_FC_INIT` 分支统计 `SELABEL_OPT_PATH` 数量，`path_nums == 0` 时打印 `No specific file_contexts provided` 并 `goto finish`（`status = -1`）。
   - 因此 R99 日志中的 `No specific file_contexts provided` 与“没有任何可读路径被选入”一致；它**不能**单独证明某个具体文件缺失，也不能证明后续 `SIGSEGV`/panic 的因果。补标签文件、可读性、启用策略加载是不同变量，不得混同。
2. **`processdump` 可能属于崩溃诊断路径，不能断言商业 ABI 或崩溃因果。**
   - `openharmony/hiviewdfx_faultloggerd@d3683b89f1474a6213b895374601d721b01e94b4`（本轮经 `OpenHarmony-6.0-Release` 分支取回）`interfaces/innerkits/signal_handler/dfx_signal_handler.c:269–276,298–301` 将 `SIGSEGV` 列入 crash 信号链；`DumpRequest()` 调用 `DfxDumpRequest()`。
   - 同仓 `dfx_dumprequest.c:275–285` 在 `DFX_InheritCapabilities()` 后打印 `execl processdump.` 并执行 `execl(PROCESSDUMP_PATH, "processdump", "-signalhandler", NULL)`，失败记录 `Failed to execl processdump`。R99 第 163 行 pid63 comm `init` 对 `processdump` 的 `execute` 拒绝只能说明存在诊断类 exec 尝试/拒绝；**不证明**商业 `processdump` 的真实 ABI、是否启动、或与 `SIGSEGV`/panic 的因果。
3. **OpenHarmony ext4 镜像构建会用 `e2fsdroid` 处理文件上下文/DAC 配置，但不证明商业镜像实际 xattr 内容。**
   - `openharmony/build@63f48f806337bd44565433ca2c0e56c75557f381`（本轮经 `OpenHarmony-6.0-Release` 分支取回）`ohos/images/mkimage/mkextimage.py:95–123`：`build_run_e2fsdroid()` 以 `e2fsdroid -f <src_dir> -a <mount_point>` 为基本命令，可选 `-S <file_context>` 与 `-C <dac_config>`，并在非 sparse 时加 `-e`。这只说明上游构建链如何生成 ext4 镜像，**不证明** L53 商业原始镜像中的 `security.selinux` xattr 实际存在或缺失。
4. **社区 QEMU 镜像工具会读取并保留 ext4 `security.selinux`。**
   - `harmony-contrib/ohos-qemu@81b4e7598012d78d87cdc85755f7b7d45ea4668a`（MIT，复用 R97 缓存）`scripts/package_standard_qemu.sh:4730–4760`（任务书点位 4736–4759 在同一 `replace_in_ext4()` 内）：`debugfs -R "stat ..."`, `ea_get -f <file> <path> security.selinux`, 以及替换文件后的 `rm`/`write`/`ea_set -f ... security.selinux`；`package_standard_qemu.sh` 属于隔离 QEMU 镜像包装脚本，不是 macOS VZ 实验，也不等同于本轮 `user.*` fixture；未执行任何上游脚本。
5. **R70 内核源码语义（静态对照，仅作语义说明）。**
   - `openharmony/kernel_linux_6.6@14c77f1541a53e814d89ad6dea5f7f211f9895a6`（GPL-2.0 WITH Linux-syscall-note；本轮固定 commit 取回）：
     - `drivers/block/loop.c`：`loop_configure()`（:989）在 :1049–1051 若 backing file 或 loop 设备无写模式则强制 `LO_FLAGS_READ_ONLY`；:1067 `set_disk_ro`；:1567 `LOOP_CONFIGURE` 分支；`loop_get_status()`（:1324–1356）填充 `lo_number/lo_flags/lo_file_name` 并经 `vfs_getattr` 返回 `lo_device/lo_inode`；`loop_clr_fd()`（:1215–1255）与 `loop_get_status()`（:1333–1335）在未绑定状态返回 `-ENXIO`；`loop_init()`（:2247–2292）按 `max_loop = CONFIG_BLK_DEV_LOOP_MIN_COUNT`（R70 config=8）预创建 loop 设备。R70 config 另有 `CONFIG_BLK_DEV_LOOP=y`、`CONFIG_EXT4_FS=y`、`CONFIG_EXT4_FS_SECURITY=y`、`CONFIG_TMPFS_XATTR=y`，无 EROFS（`# CONFIG_EROFS_FS is not set`）。
     - `fs/ext4/xattr_user.c:15–50`：`user.*` handler 受 `XATTR_USER` 挂载选项控制；`fs/ext4/super.c:4388–4404` 默认 `set_opt(sb, XATTR_USER)`。`fs/ext4/xattr_security.c:1–66` 为独立的 `security.*` handler 与 LSM `ext4_init_security` 路径。本轮 fixture 只使用 `user.hoa`，不创建/不读取 `security.*`。
     - `init/initramfs.c:498–558`：`unpack_to_rootfs()` 解析 cpio 并写出普通文件内容；newc 条目本身不携带 xattr。本轮把 ext4 作为普通文件封入 newc，由 guest 内建 loop 读取。
     - `security/selinux/hooks.c:1429–1502,3415–3421`：`SECURITY_FS_USE_XATTR` 走 `inode_doinit_use_xattr()`，`SECURITY_FS_USE_TRANS` 走 transition SID；`selinux_inode_getsecurity()` 仅处理 `security.selinux`，其他名称返回 `-EOPNOTSUPP`。本轮不加载策略、不做 SELinux 标签验证。
     - `drivers/base/devtmpfs.c:64–97,330–470`：devtmpfs 对外挂载复用内部 shmem superblock（因此 R98/R100 中 statfs 显示 `TMPFS_MAGIC`，且启动早期注册的 device 节点在挂载时已存在）。
6. **主审只读发现（保留，不在本轮复核商业材料）：** L53 展开树两文件无 `security.selinux`；CIL 对 ext4/erofs 为 `fsuse xattr`、tmpfs/devtmpfs 为 `trans`；原始镜像 xattr **未证**。本轮未读取任何商业输入，以上仅作为主审给定背景，不升级为本轮新的商业证据。

## 来源表（commit / 路径 / 许可 / 用途 / 局限）

| 仓库（固定/取回点） | 路径与行号 | 许可 | 用途 | 局限 |
|---|---|---|---|---|
| `openharmony/kernel_linux_6.6@14c77f15…`（固定 commit 取回）+ `COPYING` | `drivers/block/loop.c:989,1049–1051,1067,1324–1356,1567,2247–2292`；`fs/ext4/{xattr_user.c:15–50,xattr_security.c:1–66,super.c:4388–4404}`；`init/initramfs.c:498–558`；`security/selinux/hooks.c:1429–1502,3415–3421`；`drivers/base/devtmpfs.c:64–97,330–470` | GPL-2.0 WITH Linux-syscall-note（COPYING；文件 SPDX GPL-2.0） | loop 只读/状态/清除语义、ext4 `user.*` 与 `security.*` 分离、initramfs 普通文件解包、SELinux fsuse/trans、devtmpfs 复用语义 | 仅静态源码语义；不证明商业镜像行为；R70 无 EROFS；与真实 VZ 实测分开记录 |
| `harmony-contrib/ohos-qemu@81b4e759…`（R97 缓存） | `scripts/package_standard_qemu.sh:4730–4760`；`LICENSE` | MIT | 社区 QEMU 打包工具用 debugfs 读取/保留 ext4 `security.selinux` xattr | 仅 QEMU 镜像包装脚本；非 VZ/macOS；非本轮 fixture；未执行；不证明商业镜像 xattr |
| `openharmony/build@63f48f80…`（主审给定 commit；本轮取回 `OpenHarmony-6.0-Release` 分支，head `1f878a1c…`） | `ohos/images/mkimage/mkextimage.py:95–123`；`LICENSE` | Apache-2.0 | 上游 ext4 镜像构建通过 e2fsdroid 应用 file_context/dac 配置 | 分支取回；commit 未独立解析；不证明 L53 原始镜像 xattr |
| `openharmony/startup_init@d6b79e48…`（同上分支，head `879281a7…`） | `services/modules/selinux/selinux_adp.c:40–65`；`LICENSE` | Apache-2.0 | `LoadSelinuxPolicy` 日志点与 `RestoreconRecurse("/dev")` 与 R99 日志点位相合 | 分支取回；commit 未独立解析；仅静态对照 |
| `openharmony/security_selinux_adapter@61f025b1…`（同上分支，head `d83ab6a2…`） | `framework/policycoreutils/src/selinux_restorecon.c:29–74`；`LICENSE` | Apache-2.0 | `access(R_OK)` 可读性门槛与空句柄失败返回 | 分支取回；commit 未独立解析；不证明崩溃因果 |
| `openharmony/third_party_selinux@c937d70b…`（同上分支，head `eadc654b…`） | `BUILD.gn:234–256,284–295`；`libselinux/src/label_file.c:795–817`；`libselinux/LICENSE` | libselinux public domain（`libselinux/LICENSE`；`BUILD.gn` 指向 `$LIBSELINUX_ROOT_DIR/LICENSE`） | `OHOS_FC_INIT` 下零 `SELABEL_OPT_PATH` 打印 `No specific file_contexts provided` | 分支取回；commit 未独立解析；仅静态对照 |
| `openharmony/hiviewdfx_faultloggerd@d3683b89…`（同上分支，head `7a929d93…`） | `interfaces/innerkits/signal_handler/dfx_signal_handler.c:269–301,303–315`；`dfx_dumprequest.c:275–285`；`LICENSE` | Apache-2.0 | `SIGSEGV` 诊断链与 `execl processdump -signalhandler` 路径 | 分支取回；commit 未独立解析；不能断言商业 ABI 或崩溃因果 |

**取回局限（必须保留）**：主审给定的 5 个 `OpenHarmony-6.0-Release` commit（`d6b79e48…` 等）在本轮通过 Gitee commit API 查询返回 `Commit not found`，对应 SHA 的 raw 端点返回 404；本轮以 `OpenHarmony-6.0-Release` 分支原始文件核对行号，并记录取回时 API 返回的分支 head SHA。文件内容/行号与此前主审核实一致，但**精确 commit 归属未由本轮独立锁定**。R70 内核与 `ohos-qemu` 为固定 commit 取回/复用缓存，不受此局限。

## 与本轮开源实测的边界（LAB_ONLY_NOT_DEVICE_EVIDENCE）

- R100 在独立开源 VZ lab（R70 固定 Image/config，2 核/1 GiB，双串口/熵，无网络/共享/磁盘/socket/图形/USB/手机，无宿主种子）中执行唯一一次开源实测（session `ae32a923c0511243`；raw control 24,408 B `64a8ea8f…`，79 条记录，无 panic，stop_clean；详见 Git 忽略的 `artifacts/r100/final-summary.json`）。
- 实测对象仅为自有开源 4 MiB 无 journal ext4 fixture：A 视图同内容文件 `user.hoa` 为 `ENODATA`；B 经 guest 内建 loop0（`LOOP_CONFIGURE` + `LOOP_GET_STATUS64` `flags=0x1` / `LO_FLAGS_READ_ONLY`、inode 身份一致）只读挂载 ext4（magic `0xef53`、`ro,nosuid,nodev,noexec`、`mnt_id` 1→26/25→1），正例 `user.hoa` 28 字节 `value_match=1`，负例 `-61/ENODATA`；C 正常卸载、`LOOP_CLR_FD` 后 `LOOP_GET_STATUS64=-ENXIO`、detach devtmpfs，视图恢复与 A 一致。
- **口径**：仅 `user.*` 非安全元数据，**不是 SELinux 标签验证**，不代表商业开机、商业 ABI、IPC 或权限适配；不改变 SELinux/策略/权限/内核。真机/商业侧执行仍需既有门禁与单独授权。
