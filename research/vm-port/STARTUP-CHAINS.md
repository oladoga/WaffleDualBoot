# 五仓启动链与文件系统逐行核对 · R97

固定版本均来自 [`artifacts/r67/upstreams.json`](../../artifacts/r67/upstreams.json) 的 R67 固定树；R97 于 2026-12-16 通过 raw.githubusercontent.com 按 commit 固定路径重新取回并在本地只读核对。文件字节/SHA-256 见 [`sources.json`](sources.json)。行号为该 commit 下文件的 1-based 行号；缓存位于仓库外 Git 忽略目录 `artifacts/r97/cache/`，未复制源码进本目录。

> 证据级别：`PUBLIC_SOURCE`（仅静态阅读）。未构建、未刷写、未运行任何上游脚本/镜像。作者自述单独标 `AUTHOR_CLAIM`。

---

## 1. 0x535a/HarmonyMac

- URL：https://github.com/0x535a/HarmonyMac
- 分支 / 固定 commit：`main` / `34b2b9d29811cdcc39c642c8fb90b861fe601a6d`（2026-11-25）
- 许可：原创部分 GPL-3.0-only，第三方按文件（`docs/third-party.md` 逐项）；`ports/initramfs/*` 在 R67 抽样为 NOASSERTION。**不得把 GPL 原创代码直接并入本项目运行时。**
- 提交 / PR 线索（R67 公开元数据）：`34b2b9d298` 文档按 Mac 型号整理；`dee7ab1d01` 合并 PR #1；`c493731d75` J316c 早期 initramfs 模块加载；`3813cfc89a` J316c bringup/initramfs 修复；`5176acc63d` USB/板载音频。普通 Issue 0（首屏 1 条为 PR #1，已关闭）。

### 直接启动相关源码/脚本（已核对）

| 文件 | 行 / 函数 | 核对事实 |
|---|---|---|
| `ports/initramfs/aurora-init` | 2–3、6–12 | 注释称作为 PID 1 运行于自由启动器选择 4 KiB 用户页后；挂 `proc`、`sysfs`、`devtmpfs`、`devpts`、`tmpfs` 到 `/run`、`/tmp` |
| 同上 | 14–22 | `rescue()`：输出失败标记到 `/dev/console`，若已挂 `/newroot` 写 `last-failure.txt`，随后交出交互 shell（失败不静默） |
| 同上 | 26–32 | 解析 `/proc/cmdline` 的 `hmos.root_uuid=`、`hmos.mode=`；硬编码校验历史根 UUID |
| 同上 | 35–40、42–60 | 先加载 Apple 平台固定模块集合，再循环 modprobe modalias 并按 `blkid` UUID 在 `/dev/sd*`、`/dev/nvme*`、`/dev/mmcblk*`、`/dev/vd*` 查找根块设备 |
| 同上 | 61–65、67–76 | `mount -t ext4 -o rw,noatime` 到 `/newroot`；校验 `/newroot/system/bin/init` 可执行与 `/init`→`/system/bin/init` 符号链接；挂 `binderfs`、执行 `binder-setup`、设置 `/dev/access_token_id` owner/mode |
| 同上 | 78–92 | `hmos.mode=rescue` 不启动原 init；`boot` 模式要求 `/newroot/boot/aurora-migration/ready-for-init` 标记，移动 `/proc`/`/sys`/`/run`/`/dev` 后 `exec switch_root /newroot /init` |
| `ports/initramfs/native-stage-init` | 12–28、30–38 | rescue 默认交互；解析 `hmos.root_uuid=`/`hmos.mode=`/`hmos.selftest=`，校验固定 UUID 与模式 |
| 同上 | 41–42、43–55 | 运行内核版本必须精确匹配 `7.2.11-aurora-hmos-j514s-test7`；模块仅从本 initramfs 加载，含 Apple 显示/Type-C/NVMe/输入模块与 `apple-pmp`/`appledrm` 顺序 |
| 同上 | 57–75 | 最多 45 次 UUID 扫描；`mount -t ext4 -o ro,noload` 只读挂载；校验原 init 路径与 `/init` 链接 |
| 同上 | 85–90、92–98 | 电池就绪与 rootfs 准备标记；`remount,rw`；挂 `binderfs`、`binder-setup`、设置 AccessToken 节点、挂 `selinuxfs` |
| 同上 | 103–112 | 移动 `/sys`/`/proc`/`/run`/`/dev` 后 `exec switch_root /newroot /init --second-stage` |
| `ports/tests/local-boot-check.sh` | 2、8、35 | 自述该检查针对真实 ext4 root + switch_root 后的证据，不是 chroot fixture；读取/写入 `/data/boot/aurora/` 的启动标记（证据纪律线索，不照搬路径） |
| `docs/architecture.md` | 5、13–19、33–37 | 启动链为 Apple 引导/m1n1/UEFI/GRUB + Aurora 内核 + 独立 initramfs；强调 16 KiB 内核页/4 KiB 用户页、Binder 映射、AccessToken/ftoken、ashmem、模块与内核版本必须同版本 |
| `docs/running.md` | 15–19、25–30、34–46 | macOS 预览由仓库外预览包（含镜像、内核、initrd、manifest、`start.py` 与 qcow2 持久层）运行，依赖 QEMU/Python/lsof；原生脚本含历史 UUID/内核/日志目标约束；根为外置 USB-C ext4 或内置 NVMe 独立 ext4 分区 |
| `README.md` | 13–14、24 | 两机桌面/关机为作者自述（`AUTHOR_CLAIM`）；仓库不含 ISO/rootfs/虚拟磁盘/内核/模块/固件/镜像/日志 |

### 文件系统与启动要素归纳

- **根文件系统类型**：硬件启动时根为独立物理 `ext4` 分区（rescue 只读 `ro,noload`，boot 重挂 `rw`）；initramfs 自身为早期 shell rootfs。macOS 预览路径文档提到仓库外 qcow2 可写层 + 外部镜像/内核/initrd，但相关 `ports/release/` 启动器源码不在 R67 固定树清单中，未核对。
- **镜像/元数据**：无开源镜像；依赖外部预览包 `manifest.json`/`SHA256SUMS`/initrd/kernel；原生路径依赖 GPT/分区 + 根 UUID、initramfs 内模块树、rootfs 上的 `ready-for-init` 标记；元数据多为脚本内硬编码或外部生成。
- **挂载**：早期 `proc`/`sysfs`/`devtmpfs`/`devpts`/`tmpfs`；根 ext4 挂 `/newroot`；`binderfs` 到 `/dev/binderfs`；`selinuxfs` 到 `/sys/fs/selinux`；移动早期挂载点到 `/newroot` 后 `switch_root`。
- **真实 PID 1**：initramfs shell 作为内核 PID 1，最终 `exec switch_root` 进入原装 `/init`（链接到 `/system/bin/init`）；不伪造 `getpid()`。
- **引导参数**：`hmos.root_uuid=<uuid>`、`hmos.mode=boot|rescue`、`hmos.selftest=missing-root`（仅原生脚本自测分支）；其余 Apple 内核/引导参数未在本轮读取。
- **内核依赖**：Aurora Linux 定制内核（精确版本锁定）、16 KiB 内核页/4 KiB 用户页策略、Binder/AccessToken/ashmem/BPF ringbuf 补丁、Apple 驱动模块与设备树同版本；`binderfs` 与 `selinuxfs` 可在 initramfs 阶段挂载。

### 可迁移 / 不可照搬

- **可借鉴（接口/纪律）**：失败不静默的 rescue 流程；进入原 init 前显式校验可执行文件与 `/init` 链接；根设备/文件系统类型和准备标记校验；驱动加载顺序与就绪检查（电池等）；区分真实 switch_root 与 chroot fixture 的证据口径。
- **不可照搬**：Apple 平台驱动/模块/设备树与精确内核版本；物理 NVMe/USB-C 分区与 UUID；m1n1/UEFI/GRUB 引导；16 KiB 页补丁；GPL 原创代码；对物理盘写操作；把作者桌面自述当本项目 VZ 商业实测。
- **与独立 VZ VM 不匹配**：需要物理块设备/Apple 驱动和外部预览包；无法直接用于 macOS Virtualization.framework 的单归档 RAM 启动。

### 未验证字段

- 仓库外预览包的镜像格式、manifest 结构、内核命令行、QEMU 参数未在本轮取回/核对。
- `AUTHOR_CLAIM` 的桌面/音频/Wi-Fi 结果未复现；`ports/release/` 与第三方许可具体逐文件义务未在本轮重读 `docs/third-party.md`（仅用 R67 索引摘要）。

---

## 2. AnyHarmonyOSNext/anyhmos_xiaomi_sheng

- URL：https://github.com/AnyHarmonyOSNext/anyhmos_xiaomi_sheng
- 分支 / 固定 commit：`main` / `8095782bddbb9e9a74a4b5aaf9b9aef82c743ebb`（2026-11-06）
- 许可：**无统一新许可**（`docs/PROVENANCE.md:3–5` 明确混合来源、保留各文件版权/SPDX；无标头新增文件许可待维护者选择，不能推定可再许可）。引用上游为 YiKongk/AnyHarmonyOS、Android common GKI 5.15.178（commit `6f2f96be86b...`）、OpenHarmony、Mesa/Turnip、Qualcomm PAL 等（`PROVENANCE.md:9–16`）。**不可移植其内核模块、二进制补丁或未授权代码。**
- 提交 / PR 线索（R67）：`8095782bdd` 合并 PR #2（HMOS7 显示/外设）；`b937014449` 集成 HMOS7 显示流水线/PC 模式/外设服务；`f15234cee6` 合并 PR #1；`6331b0cc18` 适配 GEM-W00 SP12 供体与 144Hz。普通 Issue 0 / 2 条均为 PR（#1、#2，已关闭）。`RELEASE.json:2–9` 标 baseline `v146`、选摘源码快照、`contains_firmware=false`，`device_validation` 为作者自述（`AUTHOR_CLAIM`）。

### 直接启动相关源码/脚本（已核对）

| 文件 | 行 / 函数 | 核对事实 |
|---|---|---|
| `compat/bootstrap/init_entry.c` | 1–2 | 注释：最小 AArch64 PID 1 入口，实质性代码/资源位于 `vendor_boot`；此 bootstrap 不含 libc、挂载、服务或 userdata 修改 |
| 同上 | 4–22、35–50 | 直接 `svc 0` 系统调用封装（getpid=172、linkat=37、symlinkat=36、execve=221、write=64、nanosleep=101）；`entry()` 先检查 `getpid()==1`（37 行），失败即进入保留 PID1 的日志+暂停循环（47–50 行） |
| 同上 | 24–34、38–46 | 将 `/sheng-compat-v118/` 下 busybox、drm-probe、graphics、stock-gpu-firmware、`hmos-ipc.ko`、调试配置、HDF 配置、hilog、`init.android.original` 链接/符号链接到根，碰撞即 fail-closed（42 行）；成功则 `execve` `/sheng-compat-v118/hmos-probe`（44–46 行）；`_start` 52 行 |
| `docs/BUILDING.md` | 1–5、8–16 | 仅保留选定组件源码，不是完整 ROM/一键刷机；外部输入含官方 OS3.0.303.0.WNXCNXM 匹配内核配置/模块/固件、MatePad Air HarmonyOS 供体库、Harmony native SDK 6.0.0.47、AArch64 GCC、Android Bionic/C++ 环境及上游源码清单；`super` 中 `vendor_dlkm` 保持原厂 |
| 同上 | 18–30、44–54 | 构建入口为 WSL `tools/build_current.py`（含 `bootstrap init-entry` 等目标）；`compat/ipc/Makefile` 对应独立 IPC 模块，需匹配内核源码/配置与 overlaid 补丁；运行脚本按依赖阶段执行，校验和绑定的已接受二进制，不能盲目覆盖或移除 guard |
| `docs/USERDATA.md` | 3–9、17、26–30 | userdata 须 Recovery 中格式化为 ext4；启动程序按分区名/容量/设备号确认、拒绝重复挂载并校验最终为 ext4；移除固定 UUID 与布局标记要求；修复仅位于 `vendor_boot`，boot/init_boot/super 无需变；最新修复已完成编译/隔离 loop 镜像测试/打包检查，**尚未刷入平板**（作者陈述） |
| `docs/VERIFICATION.md` | 7–17、29、49 | 列出普通 ext4 挂载修复隔离 loop 用例、v145 镜像 100,663,296 B SHA-256、Binder 同步等待 1922ms vs MSDP 补丁约 7ms 的自述对照（非端到端基准）；区分离线验证与真机自述 |
| `docs/PROVENANCE.md` | 3–5、9–22 | 混合许可、无统一授权；GKI 5.15.178 基础提交、原厂 Xiaomi/HarmonyOS donor 仅本地闭源输入不再分发 |

### 文件系统与启动要素归纳

- **根文件系统类型**：userdata 整分区 ext4 挂 `/data`；系统分区来自 `super`（替换组件），`vendor_dlkm` 保持原厂；`vendor_boot` 内 ramdisk 承载 compat 运行时；bootstrap/内核位置在 `vendor_boot`/GKI。
- **镜像/元数据**：`RELEASE.json`/`SOURCE-SELECTION.json`/`SOURCE-MANIFEST.json`/`external/upstream-sources.json`/`external/licenses/` 与 runtime ramdisk 校验清单；不随仓库分发完整镜像/固件/闭源库；构建脚本与 runtime 目录在 R67 固定 29 文件清单中未全部出现（仅为选摘组件快照）。
- **挂载**：`init_entry.c` 自身不挂载；后续由 `vendor_boot` 中 runtime 脚本/组件完成（本轮未取回全部 runtime 脚本）；userdata 挂载逻辑按 ext4 校验，拒绝重复挂载。
- **真实 PID 1**：入口检查内核 `getpid()==1`；不是容器/重跑容器入口，直接替代设备启动早期入口（`vendor_boot`）。`RELEASE.json:7` 的桌面/重启结果为 `AUTHOR_CLAIM`。
- **引导参数**：本轮取回文档未给出完整 cmdline/内核参数；需外部匹配内核配置与 boot 镜像。
- **内核依赖**：官方 Xiaomi GKI 5.15.178（PROVENANCE:10）、匹配内核配置/模块/固件、GKI 导出补丁、独立 `hmos-ipc.ko`（misc 设备）与 AccessToken 节点实现；R67/`UPSTREAM.md` 记录 `compat/kernel/kernel.config` 未开 PID_NS（本轮未重读该 config 逐行核对，保留为 R67 转引）。

### 可迁移 / 不可照搬

- **可借鉴**：PID 1 启动入口 fail-closed（非 PID1 不继续、节点冲突即失败）；最小 bootstrap 只做链接/身份检查再 exec 实质入口的分层；按分区名/类型/重复挂载校验 userdata；显式记录隔离测试与真机自述的差别。
- **不可照搬**：设备 `vendor_boot`/分区/原厂 GKI/闭源供体/固件；无统一许可的源码与提取后修改的组件；5.15 GKI 二进制补丁；未在仓库完整提供的构建/runtime 脚本；任何「已真机验收」的自述。
- **与独立 VZ VM 不匹配**：依赖 Xiaomi GKI、vendor_dlkm 与平板分区布局；本机 6.1/Android 宿主与 macOS VZ 均不同，且无 PID_NS 证据（R67）。

### 未验证字段

- 完整 `vendor_boot` runtime 挂载/服务脚本、内核 cmdline、SELinux config/policy 行为未在本轮取回核对。
- `tools/build_current.py`、`runtime/`、`external/` 等在本轮固定树清单中缺失，构建可复现性未知。
- `RELEASE.json:7` `v146` 设备验收、VERIFICATION 的延迟数字均为作者自述，未独立验证。

---

## 3. feice11/HarNOA

- URL：https://github.com/feice11/HarNOA
- 分支 / 固定 commit：`main` / `e102c073839a555a074ecfbffd88d9286b525b86`（2026-11-04）
- 许可：Apache-2.0（`LICENSE`）。
- 提交 / 线索：`a2eec8d189` 初始骨架（S0/S1/S2/S3/S4）；`e95cf19459` LF 换行；`e102c07383` 重写 README/路线图/贡献指南；R67 普通 Issue 0 / 返回 0。

### 直接启动相关源码/脚本（已核对）

| 文件 | 行 / 函数 | 核对事实 |
|---|---|---|
| `core/stage1/harnoa-init.c` | 3–14 | 文件头声明为第一阶段 init（PID 1）：早期挂载、按清单加载模块、按 GPT PARTNAME 找数据分区挂载、执行一次 S2、failsafe 超时返回 Android、回收子进程 |
| 同上 | 40–52、113–132 | 默认配置 `part=harnoa`、`mnt=/hn`、`fstype=ext4`、stage2 为 `harnoa.sh`、shell `/bin/sh`、failsafe 900s；`try_mount()` 将 EBUSY 视为已挂载成功；`early_mounts()` 挂 `devtmpfs`→`/dev`、`proc`、`sysfs`、`tmpfs`→`/tmp`、`configfs`、`devpts`，打开 `/dev/kmsg` |
| 同上 | 136–145 | `load_module()` 用 `finit_module`，`EEXIST` 视为成功 |
| 同上 | 195–226 | 按 sysfs GPT 分区名匹配设备节点、创建 `/dev/block/<name>` 符号链接；`mount_data()` 以 `MS_NOATIME` 挂载数据分区，EBUSY 容忍 |
| 同上 | 230–247、249–255 | `spawn_stage2()` fork+setsid 后执行 shell 的 `harnoa.sh up`；`go_android()` 调 `reboot(RESTART2)` 返回 Android |
| 同上 | 267–289 | 主流程 early_mounts → 加载配置/模块 → 尝试挂数据分区并只启动一次 S2 → waitpid 回收全部子进程 → failsafe 超时且无 stay 标记则 `go_android` |
| `core/shim/hnshim.c` | 1–11、29–33、39–59、61–70 | `LD_PRELOAD` 垫片：`HN_FAKE_PID1=1` 时仅在 init 主进程内让 `getpid()` 返回 1、子进程失效；安装 seccomp 对 `reboot`/`init_module`/`finit_module`/`delete_module`/`kexec_load`/`swapon`/`swapoff` 返回 EPERM；构造函数 unset 环境变量并继承过滤器 |
| `core/stage2/harnoa.sh` | 1–21 | S2/S3 分发入口：`up` 宿主段、`inner` 隔离段、`down`、`status`、`exec` |
| `docs/ARCHITECTURE.md` | 7–17、19–35 | 设计原则：借 Android GKI + vendor 模块与独立 IPC 模块；`fastboot boot` RAM 优先，持久入口只写 recovery 槽；鸿蒙系统镜像以 `erofs` 只读挂载，修改走覆盖层/绑定。S1 早期挂载+模块+数据分区+拉起 S2；S2 宿主板级桥、加载 IPC 模块等 `/dev/$HN_BINDER_PREFIX*binder`、挂 erofs `system` 为根及子目录 |
| 同上 | 45–55 | S3 服务清单裁剪（去 critical、去 restorecon）、空 tmpfs 遮盖 init 目录、`/dev` tmpfs+基础/IPC/宿主字符设备、伪造 `/proc/cmdline` 追加 `ohos.boot.*`，最后 `exec chroot $ROOT /system/bin/init --second-stage` 并 `LD_PRELOAD=hnshim.so` |
| `docs/BOOT_ENTRIES.md` | 3–13、17–28、32 | 三种入口共用内核/ramdisk：`fastboot boot` RAM 镜像；recovery 槽 + 标记文件 + Android 第一阶段 init exec `harnoa-init`；boot 槽换内核保留 Android ramdisk。写入由使用者自行负责并附带检查清单 |
| `docs/PORTING.md` | 5–13、18–24 | 前置：解锁 bootloader + `fastboot boot`、专用数据分区 ext4/f2fs、合法取得的 erofs 系统镜像；内核需开如 `CONFIG_PID_NS` 等选项并编译独立命名 IPC 模块；`boot/mkimg.sh ram <board>` 生成 RAM 镜像后刷入 |

### 文件系统与启动要素归纳

- **根文件系统类型**：数据分区 ext4（文档支持 ext4/f2fs），挂 `/hn`；系统/供应商分区镜像为只读 `erofs`，S3 以 system 为根、其余挂子目录并借助覆盖/绑定；S3 `/dev` 用 tmpfs+节点；chroot 根非真实内核根（Android GKI 继续运行）。
- **镜像/元数据**：仓库无完整镜像/板级文件；依赖 `profiles/*.list` 服务名线索、`/etc/harnoa/stage1.conf`（KEY=VALUE，由 `boot/mkimg.sh` 从 board.conf 生成，`boot/`、`boards/` 不在固定树内）、erofs 镜像由用户合法取得。
- **挂载**：S1 devtmpfs/proc/sysfs/tmpfs/configfs/devpts + 数据分区；S2 挂 erofs 镜像；S3 在 chroot 内重新组装 `/dev`、`/proc`、`/sys`（伪造 cmdline）；多处标志为 `MS_NOATIME`/EBUSY 容忍。
- **真实 PID 1**：S1 `harnoa-init` 自称 PID 1 并回收子进程；但鸿蒙 init 不在真实 PID namespace 的 PID 1，而是 chroot 中通过 `LD_PRELOAD` 的 `getpid()` 伪装（`hnshim.c:29–33`）。**本项目红线明确禁止 `LD_PRELOAD` 伪造 PID 1 与返回值，此机制不可照搬。**
- **引导参数**：S3 伪造 `/proc/cmdline` 追加 `ohos.boot.*`；内核/引导参数未在固定树完整给出；`fastboot boot`/槽位由设备 bootloader 处理。
- **内核依赖**：Android GKI + vendor 模块，增量配置与独立 binder IPC 模块（节点名带 `HN_BINDER_PREFIX`）；需要 devtmpfs、erofs、overlay/bind；`CONFIG_PID_NS` 在 PORTING 路线中提出但 R67/`UPSTREAM.md` 认为未完成真实 PID 隔离；不修改宿主内核但刷入镜像/槽位。

### 可迁移 / 不可照搬

- **可借鉴**：S1–S4 阶段拆分与配置外置；EBUSY 幂等挂载判断；按 GPT PARTNAME/分区类型定位数据分区；failsafe 超时自动回 Android；只读系统镜像 + 隔离覆盖层思路；服务清单裁剪思路（只作线索，`profiles` 含敏感服务不是白名单）。
- **不可照搬**：`fastboot boot`/recovery/boot 槽写入/刷分区；`LD_PRELOAD`伪造 PID 1；chroot 与宿主 HAL/内核模块桥接；未在仓库提供的板级脚本；自定义内核模块；erofs + 覆盖层破坏 SELinux 标签（去 restorecon）违反本项目红线。
- **与独立 VZ VM 不匹配**：依赖 Android GKI/设备 bootloader/数据分区/HAL 桥；非独立 VM，不能替代 VZ 单归档商业启动。

### 未验证字段

- `core/stage2/lib/*.sh`（`up.sh`/`inner.sh`/`common.sh` 等）未在本轮逐行读取，挂载/chroot/伪造 cmdline 细节仅来自 `docs/ARCHITECTURE.md` 与 R67 `UPSTREAM.md`。
- `boot/`、`boards/`、`profiles` 对应具体板级镜像与元数据不在固定树；`AUTHOR_CLAIM` 的日用进展未复现。
- `CONFIG_PID_NS` 实际启用情况与是否真实隔离未由本轮核对。

---

## 4. harmony-contrib/ohos-qemu

- URL：https://github.com/harmony-contrib/ohos-qemu
- 分支 / 固定 commit：`main` / `81b4e7598012d78d87cdc85755f7b7d45ea4668a`（2026-12-13）
- 许可：MIT（`LICENSE`）。
- 提交 / issue/PR 线索（R67，采集时状态）：`81b4e75980` 合并 #65（启动可配置未签名 HAP 安装）；`e93eb2cca8` 修 arm64 llvmpipe `-O0` ADRP SIGSEGV；`ef09166145` arm64_virt/QEMU 内核开 `CONFIG_ANON_VMA_NAME=y`；普通 Issue 8 / PR 12：例如 Issue #64（open）「Qemu x86_64 2in1 kernel panic after launch」、Issue #57（closed）arm64_virt Mesa llvmpipe ADRP SIGSEGV、PR #52 修 init.cfg `/dev/shm` 与 PATH。**均为社区线索，未在本轮复现。**

### 直接启动相关源码/脚本（已核对）

| 文件 | 行 / 函数 | 核对事实 |
|---|---|---|
| `scripts/package_standard_qemu.sh` | 177–199、209–247 | 探测 `qemu-system-aarch64 -accel help`；按平台/可用性选择 `hvf`/`tcg`/`kvm`（macOS Apple Silicon 优先 HVF，否则 TCG） |
| 同上 | 3755–3781 | 生成 `qemu_run.sh`：默认 `QEMU_SMP=4`、`QEMU_MEMORY=1024`、`QEMU_CPU=cortex-a57`；`exec qemu-system-aarch64 -M virt -smp ... -m ... -nographic -cpu ... -kernel Image -initrd ramdisk.img`；四个 `virtio-blk-device` 分别挂 `userdata.img`、`vendor.img`、`system.img`、`updater.img` |
| 同上 | 3780 | arm64 virt 启动参数：`console=ttyAMA0 init=/init hardware=qemu.arm.linux root=/dev/ram0 rw sn=...`，并用 `ohos.required_mount.system=/dev/block/vdb@/usr@ext4@ro,...`、`ohos.required_mount.vendor=/dev/block/vdc@/vendor@ext4@ro,...` 声明必挂分区 |
| 同上 | 601–608、1364、1371–1425、1576、4207–4210 | 启动脚本规范化会改写 `init=/init`、system 挂载点 `/usr`、data 为 F2FS；`userdata.img` 最小 F2FS 2 GiB 与可选重置/扩容逻辑；ext4 镜像创建/挂载辅助 |
| 同上 | 5733–5753 | F2FS verity/quota/project_quota 特性检查与设置逻辑（脚本会写镜像元数据，不属只读分析） |
| `OHOS_QEMU_AUTOMATION.md` | 36–41、52、64、70、93–96、110–112、144–147 | 产品矩阵含 `arm64_virt`（`device/qemu/arm_virt/linux_full`）与 `qemu-arm64-linux-min`/headless 等；产物目录含 `ramdisk.img`、`Image`、分区镜像；构建命令 `./build.sh --product-name arm64_virt`；macOS Apple Silicon 加速 HVF 否则 TCG |
| `OHOS_PC_INSTALLABLE_IMAGE.md` | 12–16、33–42、53、66–68、97–99、150–162 | x86_64_virt 以 `bzImage`、`ramdisk.img` 和多分区镜像直接传 QEMU；内核启用 virtio GPU/blk/net；PC 镜像还涉及 GPT/EFI 分区与 ramdisk |
| `patches/lib/kernel_evidence.py` | 9–14 | 列出 OpenHarmony 内核源码/配置/模块输入路径作为构建证据字段（静态来源定位，不验证运行） |
| `README.md` | 118–120、135–156、163–174、205–241 | 包内启动器选项：加速、reset、共享目录 9p、USB serial、balloon、virtio-rng、RIL modem、WiFi、实例隔离、peer 网络等；这些为发行包启动器行为文档 |

### 文件系统与启动要素归纳

- **根文件系统类型**：`root=/dev/ram0` 使用 `ramdisk.img`（initrd/ramdisk 根），随后由 OpenHarmony init 按 `ohos.required_mount.*`/fstab 挂 system/vendor 等 `ext4` 只读、`userdata` 为 `F2FS`（最小 2 GiB，verity/quota）及 `updater.img` 原始镜像；每块盘由 `virtio-blk-device` 暴露。
- **镜像/元数据**：多文件镜像集合（`Image`、`ramdisk.img`、`system.img`、`vendor.img`、`userdata.img`、`updater.img` 等）由外部/发行包提供；包内 `manifest`/校验和与启动器生成脚本；仓库不保存完整镜像（R67 仅 8 个文本文件）。
- **挂载**：内核命令行 `root=/dev/ram0 rw` 与 `ohos.required_mount.*` 指定块设备、挂载点、类型、只读与 wait/required；用户态由 `startup_init` 的 fstab/required 机制消费。
- **真实 PID 1**：`init=/init` 由内核从 ramdisk 启动，是真实内核 PID 1；`startup_init/main.c:45–47` 非 PID1 直接报错返回（不进入服务阶段）。
- **引导参数**：`console=ttyAMA0 init=/init hardware=qemu.arm.linux root=/dev/ram0 rw sn=...` + `ohos.required_mount.system/vendor/...`；脚本还会注入 `oemmode=rd` 和 `ohos.boot.qemu.*` 扩展（如共享目录、WiFi、GPS 等）。
- **内核依赖**：OpenHarmony/QEMU Linux 6.6 配置（R70 静态匹配的镜像即来自本项目 v20261213 arm64_virt phone 包）；需要 virtio blk/gpu/net/serial/rng 等虚拟硬件驱动；Binder/AccessToken/SELinux/init 配置由内核/镜像具体构建决定（本轮未取镜像核对）。

### 可迁移 / 不可照搬

- **可借鉴**：显式声明 `-kernel`/`-initrd`/多块 virtio 盘拓扑；`ohos.required_mount.*` 这种把挂载元数据放进 cmdline 的格式；`image`/`ramdisk.img`/多分区命名；加速器探测（HVF/TCG）和失败回退；社区 issue 作为已知风险线索。
- **不可照搬**：QEMU 是独立模拟器而非 macOS Virtualization.framework；需要 4 个磁盘镜像与 1 GiB+ RAM，与「≤64 MiB 单文件、≤256 MiB 扫描、RAM-backed 最小 RootFS」约束不符；F2FS 2 GiB userdata 镜像及可写 qcow2/实例隔离会写宿主文件；外部镜像不可直接作为商业样本；社区/作者启动成功不等于本项目商业实测。
- **与独立 VZ VM 不匹配**：主要给通用 QEMU 虚拟硬件与完整 OpenHarmony 镜像；不是商业 L53 闭包、macOS VZ、无宿主共享约束下的方案。

### 未验证字段

- 未获取或运行任何镜像/内核；arm64_virt 在 macOS HVF 下的实际行为、SELinux 状态、PID namespace 配置、R70 内核随机源/驱动注册未在 R70/R97 验证。
- `scripts/package_standard_qemu.sh` 6818 行未逐行全审；未执行检查其语法或写盘行为；issue #64 等未复现。
- 仓库许可证为 MIT，但镜像/内核/第三方组件的实际许可不在仓库内，不能由 MIT 推定镜像授权。

---

## 5. openharmony-qemu/startup_init（补充）

- URL：https://github.com/openharmony-qemu/startup_init
- 分支 / 固定 commit：`OpenHarmony-7.0-Release-qemu` / `41d893d0d4a57a4e8b416247cac18aafa850704f`（2026-11-13）
- 许可：Apache-2.0（`LICENSE`）。
- 提交 / 线索：`41d893d0d4` 与 `022b678833`「qemu: integrate OpenHarmony 7.0 component source adaptations」；`475fcc1e48` 合并 OpenHarmony-7.0-Release；R67 普通 Issue 0 / 返回 0。注意与 `research/UPSTREAM.md` 的 `openharmony/startup_init@970d25f5bd` 上游不同分支，本索引固定 QEMU 7.0 分支。

### 直接启动相关源码（已核对）

| 文件 | 行 / 函数 | 核对事实 |
|---|---|---|
| `services/init/main.c` | 24、30–48、52–61、80 | `INIT_PROCESS_PID=1`；`main` 解析 `--second-stage` 及 uptime；`getpid()!=1` 打印错误并 return 0（不设非零退出）；第一阶段 `SystemPrepare`，第二阶段 `LogInit()` 并在 `EROFS_OVERLAY` 下可能 `RemountOverlay()`；最后 `SystemInit()` |
| `services/init/standard/device.c` | 30–76 | `MountBasicFs()`：`access("dev/null", F_OK) != 0` 时打印并 `mount("tmpfs","/dev",...)`，否则打印 **`dev already mounted`**（38 行）跳过挂 `/dev`；继续挂 tmpfs `/mnt`、`MS_SLAVE`、`/mnt/data`（MS_SHARED）、`/storage`、`devpts`→`/dev/pts`、`proc`（`gid=3009,hidepid=2`）→`/proc`、`sysfs`→`/sys`、`selinuxfs`→`/sys/fs/selinux` |
| 同上 | 78–97、99–111、113–118 | `CreateDeviceNode()` 按 access 检查创建 `/dev/null`、`/dev/random`、`/dev/urandom`；`EnableDevKmsg()` 写 `/proc/sys/kernel/printk_devkmsg` 为 `on`；`CreateFsAndDeviceNode()` 顺序为 MountBasicFs → CreateDeviceNode → EnableDevKmsg |
| `services/init/standard/init_mount.c` | 25–49 | `MountRequriedPartitions()` 调 `MountAllWithFstab(fstab, 1)`；`LoadRequiredFstab()` 先 `LoadFstabFromCommandLine()`，失败尝试 `/etc/fstab.required`（测试路径）或 `/system/etc/fstab.required`，均失败打印 `[startup_failed] LoadRequiredFstab failed` |
| `services/init/standard/init_firststage.c` | 89–100、123–167 | `StartUeventd()` 初始化 uevent socket 并 retrigger required devices；`MountRequiredPartitions()` 加载 fstab/required、启动 ueventd 后 `DoMountRequired()`；`MountRequriedPartitions` 返回 <0 时（非测试）`abort()` |
| 同上 | 206–232、234–240 | `StartSecondStageInit()` 关闭 stdio，`execv("/bin/init", ["/bin/init","--second-stage",uptime])`；`EarlyLogInit()` 必要时 mknod `/dev/kmsg` |
| `services/init/standard/init.c` | 440–510 | `SystemConfig()`：参数服务失败（456–459）调 `ExecReboot("panic")`；`PluginExecCmdByName("preLoadSelinuxPolicy")` 与 `"loadSelinuxPolicy"` 在固定位置调用（472–475，注释“Do not move position!”）；随后 `InitLoadParamFiles()`、写 kernel uptime 参数、`ReadConfig()`、启动 triggers |
| `services/etc/init.cfg` | 8–32、103、110、180–182 | `pre-init` 写 `/proc/sys/kernel/{sysrq,dmesg_restrict,kptr_restrict}`，启动 ueventd/watchdog，按 `fstab.${ohos.boot.hardware}` 挂载，`restorecon /data --skip-ELX`，`load_access_token_id`，挂 configfs，加载 persist params，chown/chmod `/dev/access_token_id` 0666；`post-fs` 执行 `mount rootfs rootfs / remount bind ro nodev` 与 chmod selinux policy；后续仅对 `/data` 子树 restorecon |
| `interfaces/innerkits/fs_manager/switch_root/switch_root.c` | 94–131、142–193 | `MountToNewTarget()` 读 `/proc/mounts`，把非基础挂载移动进新根，失败则强卸载；`SwitchRoot()` 比较 st_dev，移动挂载、chdir、`MS_MOVE newRoot→/`、chroot、释放旧根 |

### 文件系统与启动要素归纳

- **根文件系统类型**：initramfs/ramdisk 初始根（如 ohos-qemu 的 `ramdisk.img`），策略/挂载完成后可用 `switch_root` 切到系统分区；SELinux 下 `init.cfg` 对 `/` 重挂 `bind ro,nodev`。子挂载含 tmpfs `/dev`、`/mnt`、`/mnt/data`、`/storage`、devpts、proc、sysfs、selinuxfs、configfs。
- **镜像/元数据**：fstab/required 元数据既可来自内核 cmdline（`LoadFstabFromCommandLine`），也可来自 `/system/etc/fstab.required`；另有 `/vendor/etc/fstab.${ohos.boot.hardware}` 供 `mount_fstab_sp`。
- **挂载**：设备节点存在性决定是否跳过 `/dev` tmpfs 挂载（`device.c:32–39`）；`mount rootfs rootfs / remount bind ro nodev` 在 init 配置阶段执行；`switch_root` 移动 `/proc/mounts` 条目并 chroot。
- **真实 PID 1**：`main.c` 仅接受 getpid()==1 继续；非 PID1 打日志返回 0 但未进入系统初始化（不可用于非 PID1 探路）。
- **引导参数**：`ohos.boot.hardware` 决定 vendor fstab 名；fstab 可由 cmdline 提供（`ohos.required_mount.*` 由 ohos-qemu 使用）；`--second-stage <uptime>` 为内部阶段参数；其余商业/上游参数未在本轮枚举。
- **内核依赖**：devtmpfs、tmpfs、proc、sysfs、selinuxfs、devpts、configfs、Binder/AccessToken 相关节点、EROFS overlay（条件编译）、`printk_devkmsg` sysctl；具体内核版本由 ohos-qemu 7.0 构建（Linux 6.6 系列，R70 静态匹配镜像来自该发行版）。

### 可迁移 / 不可照搬

- **可借鉴**：显式 PID 1 检查与失败日志；`/dev`、`/mnt`、`/proc`、`/sys`、`selinuxfs` 挂载顺序与幂等思路；fstab 来源优先级（cmdline→fstab.required）；插件化 SELinux 策略加载位置；失败路径 `ExecReboot("panic")` 与 `abort()` 的显式信号。
- **不可照搬**：`device.c` 的相对路径 `dev/null` 存在性判断在预置 `/dev/null` 的 initramfs/未重新挂 tmpfs 时会跳过 `/dev` 挂载（正与本项目 R95 日志组合成待验证假设）；`init.cfg` 的 rootfs remount、`restorecon /data`、watchdog/电源/宿主设备命令；非 PID1 返回 0；OpenHarmony 特定插件/服务配置不能代替商业 L53 策略。
- **与独立 VZ VM 不匹配**：需 OpenHarmony 完整系统镜像/fstab/服务树；仅作商业 init 行为与日志对照的公开参照，不能证明商业 init 的 SIGSEGV 路径。

### 未验证字段

- `services/init/standard/init.c` 579 行仅核对关键函数区间；`SystemInit/SystemExecuteRcs` 及服务启动细节未全读；`EROFS_OVERLAY`/`dm_merge` 宏在商业构建是否启用未知。
- 真实商业 L53 `init` 是否与 QEMU 7.0 版本一致、商业插件 `selinux_adp` 是否调用同一路径、商业 panic/SIGSEGV 触发点均未知。
- 未取回上游 `openharmony-qemu/device_qemu` 等配套仓；不把 `startup_init` 单仓当完整可启动系统。
