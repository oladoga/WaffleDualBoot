# R107 · 目标单文件绑定 mountinfo root 修正（阶段 1 离线构建 / 独立测试 / 交接，`LAB_ONLY_NOT_DEVICE_EVIDENCE`）

> 状态：阶段 1 仅离线构建、测试、来源复用与主审预审交接。本段**未启动 VM、未调用 runner、未执行商业 ELF、未创建 `once.used`/`run-*`/R107 消费目录、未调用 `run.py --authorized-r107-once`**。仅准备唯一后续入口 `python3 -B artifacts/r107/run.py --authorized-r107-once`。所有结论严格限定 `LAB_ONLY_NOT_DEVICE_EVIDENCE` 离线/取证层；不声明商业开机、M1、服务可用/started/exec、SELinux 授权、域转换、IPC、稳定性、真机或因果。

## 0. R106 主审最终结论回填（准确边界）

- 主审已完成 R106 ordinal 2 独立复核：T3 核实同原 R106 线程 `redacted-thread` ordinal 1/2 completed，实际执行模型 `deepseek-v4.1-flash`、provider `claudeAgent`；Provider Session 保持 `UNKNOWN_DO_NOT_GUESS`，不猜测。
- **主审结论：R106 实验目标 `FAIL`/未完成，但故障证据完整性已验证；不得给 R106 整体 `PASS`。** 唯一阶段 2 入口 `python3 -B artifacts/r106/run.py --authorized-r106-once` 曾 exit 4；原 `run.json` 保留 `EVIDENCE_REJECTED` / 首错 `R106_EVIDENCE_R106_TBIND_ALIAS` / `stop.stop_complete=false`。仅对同一未改 raw 离线重算时，修正后的分析器接受 abort 取证（`complete=false`、`SHIM_ABORT_target_bind_mountinfo`），运行期 stop 重算为 true；未重跑 VM。商业 Init 日志行 0、release/exec 0；未验证 `samgr` 路径检查、服务/域转换；无正常 `/tmp` restore，仅有 abort 逆序清理 `cleanup_ok=1`。
- 根因：我方 R106 shim 把单文件 bind 的 mountinfo root 错误要求为 `/`，真实值为 `/target`；主审先前阶段 1 预审漏检。**分析器修正不等于真实运行装置已修好**；R107 才是对 shim 源码的单行最小修复。
- 主审独立复核命令：`final_verify106.py --require-consumed`、`build.py --check`（最终串行）、`run.py --check`、`verify106.py --check` 均 exit 0；37/37 unittest 0；source audit 116/116 为 0；`git diff --check` 0；49 项 history 全 hash/mode 通过；同一真实 raw 逐删 7 标记及 9 变异共 16 例全拒绝。主审首次误并发启动两组重建校验，临时目录快照互相影响出现 `private base changed outside own temp`；在全部结束后单独重跑 `build.py --check` 通过。此为主审验证方式错误，不修改旧代码/证据，不假称首轮都 0。
- 旧 R106 证据固定只读不改：raw 53,504 B `3e9bdf97817440b76242eb42fa4a8e4265001a2ff2f01870cc562e1011c69a3c`；`run.json` 2,496 B `dfa6103eb8d3b430198e4e439895e31849b0945c17397b65836f0a15e8e11324`；marker 63 B `4f608fc2e52c661835eee2113ed1322e94575a6bbfdb596d230869f8203dd4fc`；session `3c0f66145a775b0c`；pre-run-pins `20728ed438d07336062e49315dea5ccb933a033e11fc6b3a9f62c30e2a9d3eb4`；`history-phase2-prerun` 清单 `a9f08643fa39235ae916f279e43e0b99a0e53b9415856b39ac55ebfbb4586105`；R106 `init` 130,608 B `42b417d000be754b7bd42ca6630dd92b2c5cf2f9b9e1a6d8a00b24abef9f00fe`；归档 67,070,016 B/588 项 `2ef90078321d8ed45eacc6369d8e6d46af2bef183b8af0e9f530514d453e4f8b`；runner 76,296 B `53a0368991c4901930f66899aac868d95dd54de61f023b38cbc3b409c2999354`；build.py `bc1cd448421efc619996332b5addd91858edb4d5850406cfca1e819d22898b3e`；shim.c 190,551 B `2235b0f1b0699cd39914b321b01505743e6506a75fa59afa9d1ce65ffe2fdc75`；current analyzer `da245a138acaf27fa151955c09f2759491c19c40d218820fd5ae649de30bde09`；current manifest `c892f8bbcd187eab3cbaed85f3d3c6f96308c69be1e2fdd1d2954da7c2a6d908`。R106 marker 永不重置，不覆写旧 R106 源/产物/历史/raw。

## 1. R107 唯一语义修正与精确源码 diff

- 以 R106 `shim.c` 字节为基础，**唯一语义差异**为单行：
  - 旧：`    int bmi_root_ok = bmi.ok && str_eq2(bmi.root, "/");`
  - 新：`    int bmi_root_ok = bmi.ok && str_eq2(bmi.root, "/target");`
- 优先保留既有 guest marker 名称（`HOA_R106_*`、`R105_*` 标记等）与 `R106Expected.h` 结构，不重写框架。R107 `shim.c` 190,557 B `c76a05be9257e2e3e66694b4cd18833e03393c72d5263c1df743e506000c6625`；与 R106 `shim.c` 仅上述一行不同（+6 B），全部其他字节相同。
- 宿主侧独立复制适配为 R107：`R107Configuration.m`、`runner.m`（task 输出 `R107`、失败前缀 `R107_FAIL`、绑定 `R107Binding.h`、`R107Configuration`），设备隔离仍为 VZ 2 CPU / 1 GiB / 双独立串口 + entropy，network/storage/shares/sockets/USB/graphics/phone 全 0，`panic=0`、12 s + 5 s、wrapper 20 s、独立 staging 前缀 `hoa-r107-` 与 `artifacts/r107/once.used`。`R106Configuration.m`/`runner.m` 为不可避免 task/binding 名称差异；镜像路径/绑定逻辑不变。

## 2. 离线构建与 R106→R107 归档仅 /init 差异

- `build.py` 只读重建 R105 基线并复用 pin 的 R106 `build.py` 在内存中重建 R106 参考归档（`bc1cd448…`；输出 manifest `c892f8bb…`/62,369 B；init `42b417d0…`/130,608 B；归档 67,070,016 B `2ef90078…`）；旧 R106 目录不写入。
- R107 结果（全为离线 `BUILD_ONLY` / `boot=NOT_RUN`）：
  - 第五 ext4 镜像完全不变：696,320 B `39b46853198a1cbc703c85a84d42452b3e7a2b8fb6a51926c64a6a197800c9a3`（680 KiB/1 KiB 块/无 journal/单文件 `target` 651,320 B `10441cf1…`，源规则标签 system 142/144/374 选 374，26 B xattr `c787148a…`）；不放宽 `nosuid`、不补 17 缺失库、不改商业字节/配置/策略/身份/权限/flags/内核/参数。
  - `init` 130,792 B `0d2380dcddc403f9316669d4fce51dea45d0595d1fcc8ce4d1ff3500f6cc0962`（源码单行修正后重新交叉编译的尺寸差 +184 B，不硬编码）。
  - 归档 67,070,200 B `144ae489008e593bb10a9da4c02afb3ca1d86342c72d86ff06a7793ae86abe39`，588 项，距 64 MiB 上限正余量 38,664 B。
  - `R106→R107` 精确比较：仅 `init` 条目 raw 字节变化；其余 **587** 条目 raw 逐字节相同；条目数/顺序/`init` header 元数据（ino/mode/uid/gid/nlink/mtime/name）保持；newc header 仅 `filesize` 字段变化（`check` 仍为 0）；归档尺寸差 +184 B 等于 init 尺寸差。R107 归档仍可逆向逐字节重建 R105 `401871ed…`。
  - 宿主 runner 76,296 B `18b258ecd24dd938c04c433d802bbb5169e77d26aa39a00215c0391bc1b844d3`；manifest 64,947 B `8bdfe2dcb70ecbb51bfdec249027c185c1b4b150c63c13f29bfd28c8a12fc7b6`；contexts `b11120ef…`；config `9245e0c7…`；archive manifest `8403a344…`。

## 3. 独立根谓词测试、mnt_id 复用与正常链判据

- 独立测试 `artifacts/r107/test_r107.py` 从实际 R107 `shim.c` 提取完整表达式 `bmi.ok && str_eq2(bmi.root, "/target")`，在独立宿主 C harness（自定义 `struct bmi_t`/独立 `str_eq2`，零副作用）中编译运行：`(ok=1,"/target")→1`；`"/"`、`"/target/x"`、`"/tmp"`、`"/passwd"`、`""`、`NULL` 与 `ok=0` 全为 0；同时断言 R106→R107 源码仅该单行差异与两个 shim SHA pin。测试不共享实现 fixture 的同名错误。
- 分析器正常新链强制：12 个 R106 标记齐全顺序、readback 内容+xattr、原三文件绑定/共享负控/正常 `/tmp` unmount+restore、stdio-only fds、R88 `RELEASE`/`EXEC`；缺失/乱序/畸形保持拒绝或不确定；生命周期与实际商业 ELF exec 成功分开，`boot_success=false`。
- mnt_id 复用内核静态依据（缓存 `artifacts/r103/cache/sources/gitcode/kernel_linux_6.6/fs/namespace.c` `925d3aab…`、`fs/proc_namespace.c` `07a81979…`）：
  - `show_mountinfo`（`fs/proc_namespace.c:135–187`）打印 mnt_id/parent/dev（`:143–144`），root 字段取 `mnt->mnt_root`（`:145–151`），即单文件 `/target` bind 的 root 是 `/target`；
  - `clone_mnt`（`fs/namespace.c:1162–1240`）在 `:1191` 将 `mnt_root` 设为源 dentry；`MS_BIND` 经 `:3691–3692` 走 `do_loopback`/`__do_loopback`（`:2585–2649`）；
  - mnt_id 由 `mnt_id_ida` 分配（`:68`、`:129`）并在 `cleanup_mnt` 的 `mnt_free_id` 释放（`:1251`、`:139`），因此已卸载 pair `/tmp` 的 mnt_id 可被后续内核重新分配。
- 分析器只在有先前成功 `HOA_R105_TMPUMOUNT rc=0` + `HOA_R105_POSTTMP restored_ok=1/matches_pre=1/empty=1` 且行序在目标记录前的证明时允许已释放 tmp140 复用；`TBIND` 的活跃冲突集合为 root/proc/dev/旧三挂载/三绑定/当前临时挂载，不再把已释放的历史 tmp140 当活跃冲突。正例：目标临时挂载或目标 bind 复用 `0x103`（pair tmp id）均接受且 `complete=true`；负例：当前活跃 root/proc/dev/旧三挂载/三绑定/当前 tmp 冲突均拒绝；无 unmount/restore 证明的复用拒绝。
- R106 legacy abort 例外已从 R107 接受路径移除：真实 R106 raw（53,504 B `3e9bdf97…`，仅只读历史回放）与合成的 `mi_root=/`、`mi_root_ok=0`/伪造 `mi_root_ok=1` 形状均 `EVIDENCE_REJECTED`；不伪造为成功运行，不把 legacy abort 作为 R107 成功条件。

## 4. 来源复用与静态审计

- [`r107-sources.json`](r107-sources.json)（146,412 B `66007a6f…`）：复用 R106 全部 116 条已 pin 来源（其索引 `r106-sources.json` `e3049114…`）并 116/116 缓存 SHA 复核通过；无新公开下载（0 B）；只对已缓存 `fs/namespace.c` 与 `fs/proc_namespace.c` 做 2 条限定聚焦行号复核。未做宽泛社区搜索、未重跑全部历史取证。
- 复用 R106 静态审计 `static-audit.json`（15,139 B `734cae26…`，原样字节相同复制到本任务目录）；旧 R106 全部源/产物 pin 只读未变（见 `audit_sources.py`）。

## 4.1 本段离线首错与修复记录

- 首次运行 `final_verify107.py` 未消费预检报 `ONE_SIDED_OR_DUPLICATE_RUN`：因本段日志文件曾命名为 `run-write.log`，被严谨的 `run-*` 入口扫描误当作未消费目录；改名为 `offline-run-write.log` 后预检 `UNCONSUMED_PREFLIGHT_OK`，未改变任何验收/消费逻辑。
- 首次运行 `audit_sources.py` 报 `r105/init` 缺失：审计脚本把旧基线 pin 路径按仓库根解析，实际应相对 `artifacts/`；修正路径解析后 116/116 缓存与全部旧 pin 通过，缓存/SHA 断言未放宽。
- 首次 unittest 出现 2 失败 2 错误：宿主 C harness 模板漏写 `int bmi_root_ok =` 声明；R107 重命名 replay key 仅在测试端一致；合成 run fixture 未含新 `commercial_execution=false`/`commercial_material` 字段。均只属离线测试/合成夹具，修正后 40/40 通过；无 VM/runner/商业 ELF 参与。

## 5. 离线验收与严格边界

- 全部串行运行（不并发共享临时 base）：`python3 -B artifacts/r107/build.py --check` exit 0；`run.py --check` exit 0（`review.json` 106,466 B `f17a8fd0…`，`READY_AWAITING_MAIN_REVIEW_EXECUTION_HANDOFF`、`execution_authorized=false`、`runner_invoked=false`、`boot=NOT_RUN`）；`verify107.py --check` exit 0；`final_verify107.py` 未消费预检 exit 0（`UNCONSUMED_PREFLIGHT_OK`，直接显示 `shim_outcome=null`、`r106_target_complete=null`、`r107_target_complete=null`、`normal_tmp_restore=null`、`target_evidence_status=NOT_RUN`、`boot_success=false`）；40/40 unittest exit 0；`audit_sources.py` exit 0（116/116 缓存、9 输出、旧 R106 pin 不变）；`git diff --check` exit 0。
- 消费前/后测试从本轮第一版即兼容严格双无未消费或唯一绑定已消费；本轮末态为严格未消费（无 `once.used`、无 `run-*`），未创建消费标记、未调用唯一入口、未运行 VM/runner/商业 ELF。
- `run.json` 元数据语义（未来唯一一次运行）：`commercial_execution=false` 并显式披露兼容字段语义（不表示实际商业 ELF 执行）；`commercial_material` 分开记录 `authorized_run`、`archive_contains_commercial_material`、`archive_started`、`commercial_elf_execution_claimed=false`、`shim_release_exec_events_observed`（仅说明 shim 在 execve 前发出事件，不证明商业 ELF 执行成功）。
- 保留限制：`ro,nosuid,nodev`（无 `noexec`）下 SELinux `check_nnp_nosuid` 可能阻断域转换；17 个 DT_NEEDED 缺失；critical `[1,1,60]` panic 风险；标签仅源规则、原 EROFS xattr 未验证；不声明商业开机、SELinux 授权、域转换、目标服务/exec 成功、M1、IPC、稳定、真机或因果。不自行声明主审 PASS；交主审预审及后续唯一一次消费交接。
