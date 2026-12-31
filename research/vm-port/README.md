# 公开启动链与文件系统研究索引 · R97

2026-12-16。范围：独立 ARM64 VM 商业启动工程的公开资料对照。复用 [`artifacts/r67/sources.md`](../../artifacts/r67/sources.md)、[`artifacts/r67/upstreams.json`](../../artifacts/r67/upstreams.json) 与 [`research/UPSTREAM.md`](../UPSTREAM.md)，并在本轮用公开 `GET` 重新读取、逐行核对以下 5 个固定提交的关键启动源码/构建脚本。

- 目标仓库：`0x535a/HarmonyMac`、`AnyHarmonyOSNext/anyhmos_xiaomi_sheng`、`feice11/HarNOA`、`harmony-contrib/ohos-qemu`，补充 `openharmony-qemu/startup_init`（QEMU 7.0 分支）。
- 取回 35 个文本文件，共 **492,527 B**，全部 HTTP 200；固定 commit、URL、字节数与 SHA-256 见 [`sources.json`](sources.json)。原始缓存只在 Git 忽略的 `artifacts/r97/cache/`（不把外部源码复制进研究库）；请求日志在 `artifacts/r97/fetch-sources.log`。
- 仅公开只读 `GET` raw.githubusercontent.com；无上传、无下载脚本执行、无镜像/二进制拉取、无构建、无运行。未执行 `git clone`/安装脚本。
- **证据口径**：以下均为公开源码、公开文档或社区自述，**不是商业 HarmonyOS 的实测**，也不证明任何项目在本机 macOS Virtualization.framework 可启动。源码静态命中不证明实际调用；作者自述不升级为本项目实测。未验证字段在各文末单列。

## 文件

| 文件 | 内容 |
|---|---|
| [`STARTUP-CHAINS.md`](STARTUP-CHAINS.md) | 五仓固定版本、许可、直接启动相关文件/行号/函数、根文件系统/镜像元数据/挂载/真实 PID 1/引导参数/内核依赖、提交与 issue/PR 线索、可迁移与不可照搬项 |
| [`COMPARISON.md`](COMPARISON.md) | A/B/C 归纳、与 R70/R88/R94/R95 差异表、`startup_init device.c:30–39` 可证伪假设线索、未验证字段与下一步边界 |
| [`sources.json`](sources.json) | 本轮 35 个公开文件的固定 URL、commit、字节数和 SHA-256 清单 |

## 关键结论（公开资料层）

1. **五个项目没有一个是「macOS 轻量 VZ 单归档 + 真实 PID 1」的现成方案。** HarmonyMac 是 Apple 硬件独立内核 + 物理 ext4 根分区/initramfs + switch_root；sheng 是小米平板 vendor_boot/bootstrap 替换与 GKI 增量模块；HarNOA 是 fastboot/recovery 槽启动 + 数据分区 ext4/f2fs + erofs 镜像 + `LD_PRELOAD` 伪装 PID 1；ohos-qemu 是 QEMU `virt` 多块磁盘镜像 + `Image`/`ramdisk.img` + F2FS userdata；startup_init 提供 OpenHarmony 7.0 init 的阶段/挂载/SELinux 顺序源码对照。
2. **公开源码直接支持 R95 日志中出现多个早期线索**：`openharmony-qemu/startup_init@41d893d0d4a5` 的 `services/init/standard/device.c:30–39` 以相对路径 `dev/null` 是否存在决定是否挂 tmpfs `/dev`，存在则打印 `dev already mounted`；`init_mount.c:34–48` 先读命令行 fstab，失败再读 `/system/etc/fstab.required`，失败打印 `LoadRequiredFstab failed`。R97 对既有 R95 绑定日志的逐轮统计显示这类日志在 124/124 轮出现，但它们与 R95 后续 SELinux AVC/panic 的因果关系**未知**，时间邻近不作因果。
3. **SELinux 根因仍是假设**：R96 的 H1 得到策略和日志强支持，但公开 `startup_init` 片段只显示 `SystemConfig` 在固定位置调用 `preLoadSelinuxPolicy`/`loadSelinuxPolicy` 插件（`services/init/standard/init.c:472–475`），`services/etc/init.cfg:17,180–182` 对 `/data` 调用 `restorecon`，未看到对 rootfs 全量 restorecon 的直接实现；商业 `init` 的 SIGSEGV 路径仍未证明。
4. **许可**：HarmonyMac 原创 GPL-3.0-only（第三方按文件）；sheng 无统一许可（混合来源，无标头新增文件许可待定）；HarNOA 与 startup_init 为 Apache-2.0；ohos-qemu 为 MIT。任何源码许可都不等于商业固件/镜像使用许可；本项目只记录接口与行为，不把源码复制进研究库或运行时。

## 复核方式

```sh
# 公开资料哈希与 URL 清单（仓库内）
python3 -B - <<'EOF'
import json, hashlib
d = json.load(open('research/vm-port/sources.json'))
print(len(d['repos']), d['files_total'], d['total_bytes'])
for r in d['repos']:
    print(r['repo'], r['commit'], len(r['files']))
EOF
# R95 日志逐轮脱敏分析（仅 python3 -B；原日志须匹配 R95 run.json 的字节与 SHA-256）
python3 -B artifacts/r97/analyze97.py --check
python3 -B -m unittest discover -s artifacts/r97 -v
```

## 仍然欠缺 / 未验证

- 五个上游项目均未在本机编译、启动或执行；所有「可启动」「桌面」「设备验收」仅属上游自述/社区信息。
- 商业 HarmonyOS 6（L53）在独立 VZ VM 中开机仍未证明；R95 只有 `LAB_ONLY_NOT_DEVICE_EVIDENCE` 的 124 轮 panic 循环日志。
- `startup_init device.c:30–39` 与 R95 每轮 `dev already mounted`/早期 fstab 失败的组合是**可证伪假设**，须由独立的 R98 实测验证，本轮不启动 VM、不越项。

## R100 追加索引 · 原生文件系统 `user.*` 元数据

| 文件 | 内容 |
|---|---|
| [`R100-FS-METADATA.md`](R100-FS-METADATA.md) | 公开源码关键发现（可读性检查→无路径报错、`processdump` 诊断路径、ext4 `e2fsdroid` 与 debugfs `security.selinux` 对照、R70 loop/ext4/initramfs/SELinux/devtmpfs 静态语义）、取回局限与 R100 开源实测边界 |
| [`r100-sources.json`](r100-sources.json) | R100 23 个公开/许可文件的 repo、commit（主审给定/取回点）、路径、URL、许可、用途、局限、字节数与 SHA-256；缓存位于 Git 忽略的 `artifacts/r100/cache/sources/` 与 R97 缓存 |

R100 仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`；`user.*` 不是 SELinux 标签验证；未访问商业 TREE/镜像/ELF。

## R101 追加索引 · 文件系统上下文语义对照

| 文件 | 内容 |
|---|---|
| [`R101-CONTEXTS.md`](R101-CONTEXTS.md) | R100 主审 PASS 准确回填与限制；OH6 libselinux 匹配语义（label_file.c/label_file.h/regex.c/label_support.c）、R70 内核 getxattr 策略前只代表底层存储（fs/xattr.c:443–457、hooks.c:1429–1502,3415–3421）、e2fsprogs/AOSP 原生 `security.selinux` 编码与 NUL 长度、L53 两文件严格语义计算（命中行 142/145、270/274；vendor 无命中）与 R101 阶段 1 边界 |
| [`r101-sources.json`](r101-sources.json) | R101 35 条公开/本地审计来源的仓库、精确 commit、路径/URL、字节数、SHA-256、缓存位置、许可、用途、行号与局限；含 R100 23 缓存 23/23 复核与 GitHub 13 条 12/13 相符、hivewdfx `dfx_dumprequest.c` 行 281 vs 291 差异记录；R100 旧索引未改 |

R101 仅阶段 1 离线构建与来源核对（`LAB_ONLY_NOT_DEVICE_EVIDENCE`，未启动 VM、未执行商业 ELF）；标签按源规则构建，原始 EROFS xattr 未直接验证，不声称 SELinux 授权或崩溃因果。

## R102 追加索引 · `/system/etc/init` 目录发现与第三只读 ext4

| 文件 | 内容 |
|---|---|
| [`R102-INIT-DISCOVERY.md`](R102-INIT-DISCOVERY.md) | R101 主审最终 PASS 准确回填与限制；OH6 `startup_init`（init_config/init_utils/init/le_epoll/ServiceStart/ServiceExec）与 `customization_config_policy`（策略目录与 `access(F_OK)`）精确 commit/行号/许可核对；R70 loop/bdev/ext4 1 KiB 块逻辑块要求与 statx stx_mask/stx_mode 语义；e2fsprogs 1.47.2 镜像几何与 inline xattr 容量；R97/R101 公开来源对照；R93/R101 同口径脱敏统计（247 定义、61 启动名、可用服务不推断）；R102 第三 800 KiB ext4、聚合 SHA-256、shim 第三 loop `block_size=1024`/`BLKSSZGET`、负对照、首错与边界 |
| [`r102-sources.json`](r102-sources.json) | R102 27 条公开/本地审计来源的 repo、精确 commit、路径/URL、字节数、SHA-256、缓存位置、许可、用途、行号与局限；R97 35/35 与 R101 35/35 缓存哈希复核；`artifacts/r102/static-audit.json` 摘要与计数（无服务名/配置名/原始日志行）；R100/R101 旧索引未改 |

R102 仅阶段 1 离线构建与预审交接（`LAB_ONLY_NOT_DEVICE_EVIDENCE`，未启动 VM、未调用 runner、未执行商业 ELF、未创建 `once.used`/`run-*`）；标签按源规则构建，原始 EROFS xattr 未验证，不声称商业开机、SELinux 授权、服务可用、目录发现因果或真机证据。

## R103 追加索引 · `/system/etc/passwd` 文件系统元数据单文件绑定

| 文件 | 内容 |
|---|---|
| [`R103-PASSWD-BIND.md`](R103-PASSWD-BIND.md) | R102 最终主审 PASS 准确回填与限制；主审新发现独立脱敏复现（239 UID 失败/239 立即同名 parse error、5 十进制 UID/3 无 UID/1 缺 path、240 parse error、GID :322 单值错误与 :331 数组警告分开计数、静态 223 数组/613 项(612 非数字+1 数字)/15 单值/1 无、7 非 parse 服务中 4 个 GID 警告 19 行、247 token 失败三元组、11 个 crash_handler 组与 0 内核 panic、21 AVC 早7/后14 与模块哈希、唯一 starting 服务 path 一致性；R93 历史非严格对照）；OH6 `startup_init`/musl/`security_access_token`/R70 kernel 精确 commit/行号/许可/适用限制与社区检索；R103 归档仅移出 9 条重复记录（276,324 B / raw 277,828 B）并可由两旧 ext4 读回逐字节逆转回 R102；第四 128 KiB 1 KiB 块无 journal `passwd`-only ext4 与源规则 `security.selinux` 元数据（行 145，30 B 含 NUL）、原 group 不重标不挂入；shim 第四 loop/临时 `/tmp`/单文件 `MS_BIND`/卸载恢复/前后原视图校验/清理不回退/不硬编码运行时 inode；分析器 UID/GID/生命周期/NativeToken/crash/AVC 诊断与不确定状态；离线验收命令退出码、首错修复与局限 |
| [`r103-sources.json`](r103-sources.json) | R103 39 条公开/本地审计来源（23 新增 + 16 复用）的 repo、精确 commit、path/URL、字节、SHA-256、缓存路径、许可、用途、行号与局限；R97 35/35、R101 35/35、R102 27/27 缓存复核；OHOS musl 构建源清单与实际分支替代核对；社区检索记录 |

R103 首段仅阶段 1 离线构建与预审交接；ordinal 2 主审预审三项阻断已按授权最小修正（第 4.1 节），随后按条件单次执行 `--authorized-r103-once` 并只读验收（第 4.2 节，session `3c7479f5767a57ed`，取证 `EVIDENCE_ACCEPTED`，非商业开机/成功证明）（`LAB_ONLY_NOT_DEVICE_EVIDENCE`，未启动 VM、未调用 runner、未执行商业 ELF、未创建 `once.used`/`run-*`）；标签按源规则构建，原始 EROFS xattr 未验证，不声称商业开机、M1、IPC、SELinux 授权、服务可用或真机证据。

## R104 追加索引 · `/system/etc/group` 原发行文件双文件绑定

| 文件 | 内容 |
|---|---|
| [`R104-GROUP-BIND.md`](R104-GROUP-BIND.md) | R103 最终主审 PASS 准确回填与限制（ordinal 2 同线程/实际模型、37 历史/8 源码/9 输出/39 来源、pre-run pins、postrun_stats103 不是入口、raw 269,338 B、40 逐删/11 变异/8 错设备、cfg 0/1/246/248 不确定、三旧挂载 26/27/28+第四 loop3 7:3/temp29/bind30）；R102→R103 只读独立脱敏复现（247 定义与 token 全集合、UID 239→0、238/239 后续 GID 信号、631 行/227 服务=223×612+4×19 且逐服务条数等于静态非数字成员数但无成员名不可推单个成员、15 单值三信号三联、parse16=15+1 缺 path、SetOwner uid4→0/gid0→4 与 4 路径同序同集合/2 组名均在发行表、mkdir14/ mode175 174 sys+1 dev 两轮相同、其余 R103 统计）；L53 发行 group 8,675 B `580f6cf0…` vs staged 8,696 B `5927999a…` +21 B/1 行、646 命名 GID 引用/197 名/644 发行覆盖/1 仅补充/1 均缺、两例外对照与 R93 非严格；R104 只给发行原件、不含补充、披露 21 B 与挂载布局变化、不预填警告 2 或 0；OH6/QEMU/musl/kernel/SELinux/e2fsprogs 公开源码精确 commit/行号/许可、QEMU `:332 failed get gid.` 与 `:1100/:1102` 差异、社区检索；R103 只读重建、仅替换 init+第四两文件 ext4（沿用归档名/先写 passwd）、587 项/585 原始字节含尾不变/反向 R103、镜像与 shim 双绑定阶段闭合/逆序清理/分析器验证器测试与离线退出码/首错/局限 |
| [`r104-sources.json`](r104-sources.json) | R104 48 条公开/本地审计来源（21 新增 + 27 复用）的 repo、精确 commit/日期/URL/路径/字节/SHA-256/缓存路径/许可/用途/行号/平台/局限；R97 35/35、R101 35/35、R102 27/27、R103 39/39 缓存复核；社区 issue/commit 公开 GET 检索记录与 R97 缓存组/passwd 字面量 0 命中与边界 |

R104 仅阶段 1 离线构建、独立脱敏复现、来源核对与交接（`LAB_ONLY_NOT_DEVICE_EVIDENCE`，未启动 VM、未调用 runner、未执行商业 ELF、未创建 `once.used`/`run-*`、未启动 R105）；标签按源规则构建，原始 EROFS xattr 未验证；仅准备唯一入口 `python3 -B artifacts/r104/run.py --authorized-r104-once` 未调用；不声称商业开机、M1、IPC、SELinux 授权、group 读取/GID 正确、服务可用或真机证据。

**R104 ordinal2 预审整改与离线回放（仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`）**：初版全部可写文件与状态已归档 `artifacts/r104/history-ordinal1/`（38 文件 0600，清单 3,115 B `dca6a71e…`）；仅修正 shim 第二次绑定后立即以 `stx_path` 回读真实 `bind2_mnt_id`（晚于首条 `both` 阻断）、分析器已知 SetOwner 归类与 247 token/单值 GID 严格证据/不确定判定及回归测试；重建归档 `4f335c72…`/66,973,892 B/587 项（R103 基线/旧三镜像/聚合/第四镜像 829e2949…/contexts/config 不变，585 含尾原始字节不变、反向 R103 精确）；init `ddce4d2c…`/79,616 B、review `0779c4be…`、static-audit 82,295 B `95cc7050…`；仓外只读 R103 raw 内存脱敏回放 `r103-replay-check.json` 3,249 B `fbc53efc…` 核对 247/631/15/16/SetOwner4/未知格式 0（非 R104 实测）；30/30 单测与全部离线预检/`git diff --check` 退出 0，仍无 VM/runner/商业 ELF/`once.used`/`run-*`/R105。

**R104 阶段 2 唯一一次条件实测（2026-12-16T02:03:30Z–02:03:43Z，session `688617aad8a24676`，仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`）**：`python3 -B artifacts/r104/run.py --authorized-r104-once` exit 0（一次，无重试）；shim 双文件/第四 loop/两次单文件绑定/5 BINDSTATE/卸载恢复/负对照/stdio 全部通过；商业日志 247 token 三联集合等于定义、UID/单值 GID 失败 0、`:331` 仅 2 行/2 服务为两例外各 1、parse error 仅 1 缺 path、SetOwner invalid 0、owner failure 3（R103 前三路径）、mkdir14/mode175 两轮同序、starting1 仍 `:662` 失败、started/exec/exit 0、11 组重启请求但内核 panic/exitcode 0、AVC 21 早7晚14；警告逐服务静态不匹配保守不确定，不证 group 读取/GID 正确/因果/开机/服务可用；`final_verify104 --require-consumed` 0，独立脱敏统计 `postrun-stats104.json` 11,915 B `1f4b9611…` 全交叉检查真；见 [`R104-GROUP-BIND.md`](R104-GROUP-BIND.md) 第 9 节。

## R105 追加索引 · 顶层 `/etc/init.cfg` 读取链与第三单文件只读绑定

| 文件 | 内容 |
|---|---|
| [`R105-CONFIG-CHAIN.md`](R105-CONFIG-CHAIN.md) | R104 最终主审 PASS 准确回填与严格范围/限制；L53 原始部署顶层 `/system/etc/init.cfg`（10,288 B `e7e10211…`，0:0 0644，根视图 `/etc -> /system/etc`）与 OH6 `startup_init@d6b79e48…` `services/etc/init.cfg`（10,288 B `ea0e7ec6…`）只差 1 字节（行 167 列 46、job 索引 6 第 7 个 job、命令索引 7 第 8 条，不记录内容），import 与 pre-init 相同；顶层 0 服务/12 jobs/160 命令/3 imports；pre-init 21 命令中索引 3/4 两条独立 start（token 前缀 `9f29989865`、`1806a2761a`），既有分目录控制 `dd8ee8df35`，三路径均部署；域分隔 SHA 规则与三条导入（第一条经 `/etc` 别名部署 884 B `056097c6…`/3 jobs/1 嵌套带参导入且 R105 不绑定保持原根视图；第二条同 `/etc` 路径未部署、同 basename 他处不算；第三条带参数未部署）；R93 历史非严格回放（行 576/579 `:95`、578/582 `:92`、580 `:56` 子配置失败，642/646/842 starting，641/1065 pre-init，非 R105 实测）与 R104 回放（行 567 `:56` 顶层 not found、无 `:95/:92`、1427 starting/1428 `:662`、pre-init 仅开始 676）；恢复判据（实际路径/顺序匹配顶层 `:95+:92`、顶层具名 starts 与下游、无顶层自身读错误；错误消失/静默/cfg 247 非证明、不要求导入子文件全可读）；R104 14 个同名 pre-init job 391 命令、单配置路径 SHA 前缀 `425464f0` 前 9 mkdir 与错误行 1613–1621 同序唯一对应+4 restorecon、0.300302→1.306154 s 差 1.005852 s 仅线索（不宣称执行/信号/因果/调度，命令目录处理器未改）；OH6/QEMU/musl/kernel/SELinux/e2fsprogs 公开精确 commit/行号/许可/平台/变体分离，QEMU 脚本 4395–4421/6020–6029 定制项不采用，社区 issue45/PR52 不采用；R105 归档 `401871ed…`/66,991,196 B/587 项余 117,668 B、反向 R104 `4f335c72…`、init `62ce529c…`、runner `0cc0a096…`、manifest `e494c640…`、第四 ext4 `96ab823f…` 严格三文件（passwd/发行 group/L53 顶层 init.cfg，标签源规则 142/145 选 145、29+1=30 B、根无 xattr、双次确定/e2fsck/debugfs 回读）、shim 三单文件只读绑定/真实 statx mnt_id/三绑定互异/首导入与 `/etc` 独立前后负控/阶段闭合/逆序清理、静态审计 `static-audit.json` `7e092bca…`；验收全 0、首错与限制 |
| [`r105-sources.json`](r105-sources.json) | R105 75 条公开/本地来源（25 新增 + 50 复用）的 repo、精确 commit/日期/URL/路径/字节/SHA-256/缓存路径/许可/行号/平台/用途/局限；R97 35/35、R101 35/35、R102 27/27、R103 39/39、R104 48/48 缓存哈希复核与新取 25 文件 773,845 B 复核；GitHub commits 元数据与 issues/PR 搜索记录及不采用/局限说明 |

R105 阶段 1 仅离线构建、独立脱敏复现、公开来源核对与交接（`LAB_ONLY_NOT_DEVICE_EVIDENCE`，未启动 VM、未调用 runner、未执行商业 ELF、未创建 `once.used`/`run-*`、未启动 R106）；仅准备唯一入口 `python3 -B artifacts/r105/run.py --authorized-r105-once` 未调用；不自行声明主审 PASS；不声称商业开机、M1、顶层配置恢复、服务可用、组表读取/GID 正确、IPC、稳定或真机证据。


**R105 ordinal 2 唯一一次阶段 2 实测与事后只读验收（2026-12-16 UTC，仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，候选待最终主审）**：同线程（`claudeAgent/deepseek-v4.1-flash`）处置；预跑冻结 `pre-run-pins.json` `96633308…`/7,580 B；唯一一次 `python3 -B artifacts/r105/run.py --authorized-r105-once` 采集 exit 4、首错 `NATIVE_TOKEN_DIAG_MALFORMED`（runner_exit 0/started/timed_out/stop_clean true/12,129 ms/12,228 ms/空 payload；session `f9f7aea61a62e0a6`，run `20261216T040647Z-f9f7aea61a62e0a6`，raw 469,372 B `1d351ca9…`，marker `f1068629…`，run.json `207abe3b…` 原样保留未重试）。根因：串口行长 ~160 截断 16 条 mkdir 与 2 条 owner 失败行（3 条同时含 `failed, err=` 被 native-token 诊断误判 malformed）。按授权仅作限定离线兼容修复（不重跑 VM、不改 raw/marker/run.json；原件与首错归档 `artifacts/r105/history-phase2-prerun/`；analyze105.py 截断行与未知 malformed 分离、test_r105.py 兼容唯一消费态+新增回归；仅 analyze105/manifest/review/run.py pin/test 变化，其余产物与预跑字节一致）。事后 `final_verify105.py --require-consumed` exit 0（CONSUMED_VALIDATED/analysis_accepted true/cleanup ok）、build/run/verify/30 单测/git diff 全 0；`postrun-stats105.json` 独立脱敏复核：shim 三绑定 mnt 30/31/32 等全通过；顶层日志行 582/584 `:95`、583/585 子配置 `:56`、587 `:92` 顺序匹配正向、pre-init 696/1850、具名顶层 starting 697/701、控制 1476；cfg 247、UID/单值 0、警告 2/2 保守不确定、parse1 缺 path、gettok/三联 247、starting97/started0/exec0/exit8/crash0/panic0/AVC17 早17晚0、owner454/mkdir487/mode661（截断 2/16/52）；原采集 exit 4 非启动成功，仅日志层证据，不推断真实配置恢复/授权/服务可用/M1/IPC/稳定/真机/因果，不自行声明最终主审 PASS，不启动 R106。

**R105 ordinal 3 最终验收输出语义澄清（2026-12-16 UTC，仅离线，候选待主审最终结论）**：仅离线修改 `final_verify105.py` `67b83e7d…` 移除 `parser_refusal_preserved`（原由 `parse_error=None` 误导推导），独立输出 stored 原始拒绝态（`stored_run_classification=LOG_REJECTED+STOP_UNVERIFIED+PID1_PARK_DEADLINE_STOP`、`stored_run_analysis_verdict=EVIDENCE_REJECTED`、`stored_run_analysis_errors=[NATIVE_TOKEN_DIAG_MALFORMED]`、`stored_run_stop_complete=false`、`stored_run_parse_error=null`）与改后离线重算态（`reanalyzed_analysis_verdict=EVIDENCE_ACCEPTED`、`reanalyzed_analysis_accepted=true`、`recomputed_runtime_stop_complete=true`）及 `semantics`；`postrun_stats105.py`/`postrun-stats105.json` 同步；`test_r105.py` 增真实 `run.json` 拒绝态+同一 raw 改后接受态并存测试（31/31）；预改前 17 项快照 `artifacts/r105/history-ordinal3-prerun/`（`a13a014e…`），既有 `history-phase2-prerun` 48 项哈希全通过；原 raw `1d351ca9…`/run.json `207abe3b…`/marker `f1068629…` 未变；`final_verify105.py --require-consumed`（`4cfbadb9…`）、build/run/verify/31 单测/git diff 全 0；不运行 VM/runner、不启动 R106、不自行声明最终主审 PASS。

## R106 追加索引 · 目标服务单 ELF 第五只读 RAM ext4 载体与空占位单文件绑定

| 文件 | 内容 |
|---|---|
| [`R106-TARGET-ELF-CARRIER.md`](R106-TARGET-ELF-CARRIER.md) | R105 最终主审 PASS 准确回填与严格范围/披露；独立脱敏取证（R105 raw 469,372 B `1d351ca9…`/3,902 LF、run.json `207abe3b…`、marker `f1068629…`，247 定义/R105 归档/R93 非严格阳性全 token 交叉，97 组同名四联 57 一次/20 两次、:662 77（75 完整 + 3158/3371 两条 161B 截断仅前缀 16/19 与 44/59）、22 唯一目标 6 部署=61 服务/79 尝试、16 未部署=16/18，3 条 pid1 file getattr AVC 2580/2589/2594（共享路径 `ed534d78…` 56 服务/73 尝试/192 定义，目标路径 `84e73dca…` ino83，不因邻接推定因果），8 条子进程 exit127 独立；目标 token `cb84269f…`/路径 SHA `84e73dca…`/ELF 651,320 B `10441cf1…`/配置 critical `[1,1,60]`/secon/bootevents/uid-gid 覆盖；标签 system 142/144/374 选 374=25B+1=26B `187fa3ad…`/`c787148a…`；解释器 25B 经 /lib 根软链解析、DT_NEEDED 20 仅 3 解析/17 缺；第五 680KiB 1KiB ext4 单文件 `target` 0755/0:0/26B xattr，镜像 `39b46853…`，占位空文件同 0100755/0:0/inode；归档 `2ef90078…`/67,070,016 B/588 项/余 38,848 B、反向 R105 `401871ed…` 精确、旧四镜像/三绑定不变；shim 五 loop/临时 `/tmp` ro,nosuid,nodev 无 noexec/单文件绑定/读回/共享负控/旧三绑定复核/逆序清理/无回退/不启动服务；nosuid 下 Linux 6.6 SELinux `check_nnp_nosuid` 限制、17 缺失依赖、critical panic 风险与标签局限；OH6/QEMU/R70 Linux 6.6 fs/stat.c/hooks.c/namespace.c/exec.c/open.c/namei.c/commoncap.c/mount.h 及社区缓存/新检索精确 commit/行号/SHA/许可/适用局限；离线验收 build/run/verify/final_verify/36 单测/git diff/来源输出审计全 exit 0，入口 `python3 -B artifacts/r106/run.py --authorized-r106-once` 仅准备未调用 |
| [`r106-sources.json`](r106-sources.json) | R106 116 条来源（75 R105 复用 + 35 R97 社区缓存 + 6 新增公开文件）的 repo、精确 commit、路径、URL、字节数、SHA-256、缓存路径、许可、行号、平台、用途、局限；全部 116 缓存路径 SHA 复核；R97 35/35、R101 35/35、R102 27/27、R103 39/39、R104 48/48、R105 75/75 复核；新取 6 文件 300,163 B（kernel_linux_6.6 `fs/exec.c`、`fs/open.c`、`fs/namei.c`、`security/commoncap.c`、`include/linux/mount.h`、QEMU `startup_init` `standard/init_service.c`）；GitHub issue/PR/commit 公共检索记录及不采用/局限说明 |

R106 仅阶段 1 离线构建、独立脱敏取证、来源核对与预审交接（`LAB_ONLY_NOT_DEVICE_EVIDENCE`；未启动 VM、未调用 runner、未执行商业 ELF、未创建 `once.used`/`run-*`、未启动 R107）；第五挂载 `ro,nosuid,nodev` 无 `noexec`，不改变旧挂载/策略/权限；不声称商业开机、M1、服务可用/started/exec、SELinux 授权、域转换、IPC、稳定性或真机证据。

**R106 ordinal 2 阶段 2 单次实测与事后离线验收（2026-12-16 UTC ~07:15Z–07:40Z，仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，非最终 PASS）**：主审阶段 1 预审通过并交接后，冻结 pre-run pins（57 文件 + 仓外基线 `20728ed4…`），唯一入口 `python3 -B artifacts/r106/run.py --authorized-r106-once` 仅调用一次 exit 4（session `3c0f66145a775b0c`，raw 53,504 B `3e9bdf97…`，payload 0，runner_exit 0，started/timed_out/stop_clean true，12,193 ms/12,296 ms，stored `LOG_REJECTED+STOP_UNVERIFIED+PID1_PARK_DEADLINE_STOP`/首错 `R106_EVIDENCE_R106_TBIND_ALIAS`/`stop_complete=false`，`once.used`/`run.json` 原样保留）。独立只读核验：旧 shim 前 7 个 R106 标记通过（占位/第五 loop/临时 `/tmp` `ro,nosuid,nodev` 无 `noexec`/镜像根/单文件 `target` 26 B 标签与内容/交叉），单文件 `MS_BIND` rc=0 且目标 stat/别名/mountinfo 实际为 root `/target`、`opts ro,nosuid,nodev,relatime`、`super ro`，但旧 shim 误期望 root `/` 致 `mi_root_ok=0 bind_ok=0` 并在 `target_bind_mountinfo` abort（errno=22、`cleanup_ok=1`），未到 TREADBACK/TORIG/TCONTROL/TUMOUNT/TPOSTTMP 与 release/exec；商业 Init 日志 0 行、目标 token `TARGET_NOT_MENTIONED`、无目标生命周期事件；正常 `/tmp` restore 阶段未到达，仅逆序清理成功；VM 截止干净停止。预改快照 `artifacts/r106/history-phase2-prerun/`（49 文件 0600，`a9f08643…`）保留首跑全部产物与首错日志（pre-fix final-verify exit1、37 项测试前身 2 项消费假设失败 exit1、audit exit1）。最小离线修复仅 analyzer：TBIND root 期望 `/target`、允许已卸载 pair `/tmp` mnt_id 复用、严格限定 legacy abort 兼容（前 7 标记、root `/target`、旧 `mi_root_ok=0/bind_ok=0`、`alias_same=1`、abort stage/errno/cleanup 及字段变异反例）；`init`/归档/runner/标签/策略未变未重跑。fix 后 `final_verify106.py --require-consumed`（`CONSUMED_VALIDATED`，stored rejected/reanalyzed abort-derived accepted complete=false/recomputed stop true/cleanup ok）、build/run/verify checks、37/37 单测、来源输出审计、`git diff --check`、独立 `postrun_stats106.py`（`postrun-stats106.json` `5cd5c0ad…`）全部 exit 0。严格限制：abort 证据非成功/非开机/非完整绑定验证/非目标 exec/服务/域转换/SELinux 授权/M1/IPC/稳定/真机；交主审最终独立复核，不自行标最终 PASS，不启动 R107。

## R107 追加索引 · 目标单文件绑定 mountinfo root 修正

| 文件 | 内容 |
|---|---|
| [`R107-ROOT-CHECK-FIX.md`](R107-ROOT-CHECK-FIX.md) | R106 主审最终结论回填（实验目标 FAIL/未完成、故障证据完整性已验证、非整体 PASS；exit4/原 run.json 拒绝保留/同未改 raw 离线重算 abort-only/未重跑 VM；根因 shim 误期望 mountinfo root `/`，真实 `/target`）；R107 唯一单行 shim 修复（190,557 B `c76a05be…`）、R106→R107 归档仅 init 条目 raw 变化（587 项不变、+184 B、余量 38,664 B）、宿主 R107 task/入口独立、独立宿主 C 根谓词测试、mnt_id 释放复用证明与活跃冲突正反例、legacy abort 非成功、来源 116 复用 + 2 聚焦内核行号复核、离线验收与未运行边界 |
| [`r107-sources.json`](r107-sources.json) | R107 复用 R106 116 条已 pin 来源（`r106-sources.json` `e3049114…`，116/116 缓存 SHA 复核）与静态审计（`734cae26…` 字节相同复用）；0 新下载，2 条对已缓存 `fs/namespace.c`/`fs/proc_namespace.c` 的 mountinfo root 与 mnt_id IDA 复用限定行号复核 |

## ADR-001 追加索引 · 只读 virtio-blk 统一 ext4 阶段 1 基础设施

2026-12-16。用户直接授权 ADR-001：停止 R101–R106 多微型 ext4 + 逐文件 `MS_BIND` 路线，封存 R107；R106 正式 `FAIL / ABORTED_BEFORE_EXEC`（`shim.c:3780` root `/` vs 实际 `/target`、`errno=22`、零商业 init、exit4/`EVIDENCE_REJECTED`，旧 raw `3e9bdf97…`/run.json `dfa6103e…`/marker `4f608fc2…` 原样保留；否决 `legacy_bind_root_compat` 接受；旧交接/入口撤销）；R107 取消封存（两 ordinal 均 `claudeAgent`/`deepseek-v4.1-flash`，Provider Session `UNKNOWN_DO_NOT_GUESS`，未调用实测入口，无 marker/`run-*`）；仓外遗留 `hoa-r107-e8hjo24k` 经归属复核后仅清理该路径。`LAB_ONLY_NOT_DEVICE_EVIDENCE`；阶段 1 只读 virtio-blk 统一 ext4 基础设施与纯开源探针实测，未执行任何商业 ELF、未启动商业 VM/V1/V2/V3/R108。

| 文件 | 内容 |
|---|---|
| [`ADR-001-INFRASTRUCTURE.md`](ADR-001-INFRASTRUCTURE.md) | A 可复用 VZ runner（单 `VZDiskImageStorageDeviceAttachment readOnly:YES` + `VZVirtioBlockDeviceConfiguration`、无写盘/共享/网络设备、2 串口/1 熵/2 CPU/1 GiB、20 s 硬截止+5 s 停止、前后镜像摘要、静态审计/负例、随机种子不入日志）；B 自研只读 EROFS 元数据解析（inline/shared xattr、binary capability、硬链/软链、原字节无补 NUL）+ L53 独立对照 + combined linker path 闭包梯度精确匹配 2/2,201,360、7/4,147,784、25/7,756,360、25/7,897,632、26 libs/31 ELF/8,749,360 B + 单只读 ext4 49,152,000 B `161367e6…` `e2fsck -fn`/728 项回读/重建一致；C 252 行静态 ARM64 `/init`（`RNDADDENTROPY`、`/dev/vda` ro,nodev ext4、有界 tmpfs 64/64/16 MiB、`MS_MOVE`+`chroot`、fd 清理、execve `/system/bin/init`）+ 开源 PID 1 探针；attempt 1（session `7984449ca3cbfd55`，337 ms，18/18 checks，guest PID 1、xattr 原字节精确、RO 写失败、RAM 写/清理、`MemTotal 991,596 kB`/`MemAvailable 929,264 kB`/RSS 56 kB、干净 poweroff、磁盘前后不变） |
| `tests/test_vm_lab.py` | 12 项新单测（开源构建/newc/限制、合成 ext4 xattr/硬链/软链/确定性/负例、EROFS 不支持特性、串口验证器变异拒绝、runner 静态审计负例、尝试记录不可覆盖/上限、kernel config、L53 审计 oracle、脱敏 manifest） |
**ADR-001 ordinal 2 整改（2026-12-16，主审复核后，`LAB_ONLY_NOT_DEVICE_EVIDENCE`）**：阶段 1 原版整体未通过（设备节点误建为普通文件、缺五个挂载点与 10 个依赖 ELF、仓内 raw/私有路径、安全边界/尝试预留/验证器漏洞）。整改：raw 与含私有路径脚本迁仓外 0700/0600 并保全 37 项 v1 只读快照（`38bab9c6…`）；`pack.py` 独占安全输出/manifest、EROFS 直读五挂载目录（`/data` 1000:1000 0771，其余 0:0 0755，原 xattr）、全已选 ELF 固定点闭包（83 唯一 ELF/18,522,016 B，新增 10 ELF/6,019,384 B+2 软链，745 项/36,879,244 B，unresolved 0、打包后视图缺 0）、源镜像 SHA 强制 pin（system `36b8138b…`/vendor `9c3d3977…`）、新商业 ext4 55,246,848 B `f808cb96…`（`e2fsck -fn`/745 项回读/重建一致，仓外私有保留，旧 `161367e6…` 保留）；`init.c` 312 行真实 `S_IFCHR`+`umask(0)`+节点 statx 验证+`/data` 原身份 tmpfs+`/tmp` 1777 披露+全部 fail closed；runner 固定 `enforcing=1` 并源码重建摘要一致；严格验证器与原子尝试预留（失败也保存首错）；**唯一修复后纯开源 attempt 2** session `3dd5fa257f218dfa`：70 记录 23/23 通过，300 ms，真实五 chr 节点与 null/zero 行为、`/data` 040771 1000:1000、只读 ext4 `/dev/vda` ro,nodev、xattr/硬链/软链/EROFS(30)/RAM 写读清理、`MemAvailable 929,024 kB`/RSS 68 kB，raw 383… 存仓外 0700/0600，`attempt-2.json` `3fae6ca8…`；原 attempt 1 仅历史且新验证器拒绝重判；12/12 测试通过；未启动商业 VM/ELF/V1。

## ADR-001 追加索引 · 阶段 1 ordinal2 主审最终 PASS 与唯一 V1 任务（2026-12-16）

- **主审最终 PASS 回填（仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`）**：严格仅限统一只读根基础设施、纯开源第 2 次探针、L53 商业镜像离线构建/回读；未执行商业 ELF，未证明商业开机/SELinux 策略授权/服务/IPC/真机。主审核实前实施线程 ordinal 1/2 completed（`claudeAgent/deepseek-v4.1-flash`、Provider Session `UNKNOWN_DO_NOT_GUESS`；新线程 ID 未取得留空）；复跑 `verify-build`/12-12 单测/`pack.py --audit`/`git diff --check` exit 0；attempt 2 `3fae6ca8…`/raw `f688b5c9…` 23/23/70 记录，70 逐删与 4 反例全拒，五设备/null/zero/PID1/`/dev/vda` ext4 `ro,nodev`/内存 991,596/929,024 KiB/RSS 68 KiB/300 ms guest 关机，attempt 3 未消费，attempt 1 仅历史不重判；旧快照 37 项=26 文件+11 目录+仓外 4 raw+1 开源盘摘要；主审只读 `debugfs` 回读商业盘 39 目录/677 文件/29 链接/745 xattr 与 EROFS 一致、83 ELF/18,522,016 B/287 依赖解析、`e2fsck -fn` exit 0、未放 samgr。
- [`ADR-001-INFRASTRUCTURE.md`](ADR-001-INFRASTRUCTURE.md) 末尾过期动作已标历史；阶段 1 原范围 PASS 保持；唯一 V1 任务 [`TASKS.md` §4.5.119](../../TASKS.md#adr001-v1) **主审最终 FAIL、3/3 已耗尽、当前入口封存**，不得续跑/绕开上限另起编号，V2/V3/R108 禁止。
- [`ADR-001-V1-OBSERVATION.md`](ADR-001-V1-OBSERVATION.md)：主审最终核定与 ordinal 2 离线订正；三次 VM 均实际运行约 12.5 s，均见策略加载、`pre-init start`、两次 `ServiceExec`、同一类真实令牌锁失败，缺 `pre-init finish`/`init start`/`init finish`；撤回“仅四职责/纯被动只读/全合规/跨 UID 打通/自然处理/8 socket 已验证/早败”等结论，V1 实施路径（预审外 fork 观察器与动态助手、主动切上下文、`O_RDWR`、约 12 s 主动关机）**不被主审接受为合规 V1**；仅 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，今后回归最小 bootstrap，重测需用户新明确决定。
