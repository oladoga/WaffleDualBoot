# A/B/C 归纳、与 R70/R88/R94/R95 差异及 R97 日志复核边界 · R97

2026-12-16。公开资料部分仅 `PUBLIC_SOURCE`/`AUTHOR_CLAIM`；R97 日志部分仅 `OFFLINE_READ_ONLY_DESENSITIZED`，绑定既有 R95 控制日志的字节数与 SHA-256（`run.json` 固定绑定，分析输出仅枚举/统计/行号）。**不启动 VM、不执行商业 ELF、不访问商业 TREE/二进制、不改 SELinux/权限/模块/内核。**

---

## A. 能借什么、不能照搬什么

| 项目 | 可借鉴（接口/纪律/格式） | 不可照搬（红线/许可/环境不匹配） |
|---|---|---|
| HarmonyMac | rescue 失败显式落日志/console；进入原 init 前校验 `/system/bin/init` 与 `/init` 符号链接；根分区 UUID/fs 类型/准备标记校验；驱动加载顺序与就绪检查；真实 switch_root vs chroot fixture 的证据口径（`local-boot-check.sh:2`） | Apple 驱动/设备树/精确内核版本；物理 NVMe/USB-C ext4 根分区与 UUID；m1n1/UEFI/GRUB；16 KiB 页补丁；GPL-3.0-only 原创代码；对物理盘写；作者桌面自述不等于 VZ 商业实测 |
| anyhmos_xiaomi_sheng | 最小 PID 1 bootstrap 的 fail-closed（非 PID1 不继续、节点冲突即失败）；先链接/身份检查再 exec 实质入口；userdata 分区名/容量/设备号/ext4 校验并拒绝重复挂载；区分隔离镜像测试与真机自述 | 无统一许可的混合来源、提取后修改组件；Xiaomi GKI 5.15 / vendor_boot / vendor_dlkm / 原厂固件闭源输入；二进制内核模块/补丁；仓库未完整提供的 build/runtime 脚本；任何 `AUTHOR_CLAIM` 设备验收 |
| HarNOA | S1–S4 阶段拆分、KEY=VALUE 外置配置、EBUSY 幂等挂载、GPT PARTNAME 定位、failsafe 超时回 Android、只读系统镜像 + 覆盖层思路 | `fastboot boot`/recovery/boot 槽写入；**`LD_PRELOAD` 伪造 `getpid()==1`（本项目红线禁止）**；chroot/HAL/内核模块桥；去 critical/restorecon 的 init 配置改写；erofs 覆盖层破坏 SELinux；未提供的板级脚本 |
| ohos-qemu | `-kernel Image`/`-initrd ramdisk.img`/多块 virtio blk 拓扑；`ohos.required_mount.*` 挂载元数据格式；HVF/TCG 探测回退；社区 issue 风险线索；R70 静态匹配内核的来源发行版 | QEMU 非 macOS Virtualization.framework；4 块盘 + ≥1 GiB RAM + F2FS 2 GiB userdata，超出最小 RootFS/扫描/单文件约束；可写镜像/实例/qcow2；外部镜像不可当商业样本；社区启动自述不升级为商业实测；MIT 不覆盖镜像/内核/第三方授权 |
| startup_init（QEMU 7.0 分支） | PID 1 显式检查与失败日志；`/dev`、`/mnt`、`/proc`、`/sys`、`selinuxfs` 挂载顺序；fstab 来源 cmdline→`/etc` 或 `/system/etc/fstab.required`；插件化 `preLoadSelinuxPolicy`/`loadSelinuxPolicy` 固定位置；`ExecReboot("panic")`/`abort()` 显式失败 | `device.c:32–39` 以相对 `dev/null` 存在判定 `dev already mounted` 的预置节点陷阱；`init.cfg` rootfs remount/`restorecon /data`/watchdog/宿主设备命令；非 PID1 返回 0；OpenHarmony 服务树不能替代商业 L53 策略；不能据此证明商业 init SIGSEGV 路径 |

---

## B. 从公开源码与 R97 日志导出的验证顺序

1. **入口与根文件系统元数据先于服务/SELinux**：确认启动归档根类型（R94 CPIO/RAM initramfs）、预置节点（R58 manifest `/dev/null`）、initramfs shell/引导参数、shim 行为（R88 `shim.c` 卸载临时 `/dev`、`/proc` 后 exec）及 init 早期挂载判定（`startup_init device.c:30–39`）。公开源码显示 `/dev/null` 预置/未重新挂 tmpfs 会导致跳过 `/dev` tmpfs 挂载并在日志留 `dev already mounted`；这是机制候选，不是因果结论。
2. **PID 1 真实性与失败路径**：内核 PID 1 与 init 入口检查（`startup_init main.c:24,45–47`）、首阶段挂载（`init_firststage.c:123–167`）、fstab 必需分区加载（`init_mount.c:34–48`）须先核对；非零/失败信号必须显式，不可用伪造 `getpid()` 或 chroot 代替。
3. **策略加载 → AVC → panic 的逐轮顺序**：`init.c:456–459,472–475` 给出参数失败 `ExecReboot("panic")` 与策略插件固定位置；R95 日志按启动块逐轮统计（见下）确认 tail 顺序在 124/124 轮成立，但时间相邻/顺序一致不等于因果。
4. **数据完整性/缺失事件先判**：先验证 `run.json` 字节/SHA-256 绑定、分段长度、缺失/重复/乱序/缺字段、模态 AVC profile 偏差，再讨论「每轮是否支持 R96 叙述」；有偏差的轮次必须单列，不并入正常统计掩盖。
5. **服务与节点在 panic 之后验证**：R95 每轮 0 服务启动、0 ServiceExec、0 节点权限行；Binder/AccessToken/商业服务与真机 `P1` 仍未验证。
6. **下一项 R98（本轮不执行）**：仅可对上述可证伪假设做独立新授权实测，例如核对预置 `/dev/null`/detach `/dev` 与商业 init `dev already mounted`/早期 fstab 失败的关系；不得在 R97 启动 VM、改 SELinux/权限或重跑旧脚本。

---

## C. 复用许可边界

- HarmonyMac：原创部分 GPL-3.0-only，第三方按文件义务；initramfs 脚本在 R67 抽样为 NOASSERTION。若未来引用需逐文件核对许可与分发义务；本轮不引入代码。
- anyhmos_xiaomi_sheng：`docs/PROVENANCE.md:3–5` 明确混合来源、**无统一新许可**；未标许可的新增文件不得推定可再许可；内核/驱动/闭源输入受各自许可与本地合法取得限制。
- HarNOA：Apache-2.0；ohos-qemu：MIT；openharmony-qemu/startup_init：Apache-2.0（各自 LICENSE 文本固定 commit 可取）。许可仅覆盖仓库代码/文档，不覆盖外部镜像、固件、内核二进制或原厂闭源件；商业固件授权是独立问题。
- R97 只把公开文件缓存于 Git 忽略的 `artifacts/r97/cache/`，研究库只保留 URL/commit/行号/函数/许可/事实摘要与哈希，不复制源码；未运行任何上游构建/打包/启动脚本。

---

## D. 与 R70/R88/R94/R95 差异表

| 对象 / 证据级别 | 根文件系统与镜像/元数据 | 挂载与本轮观察 | PID 1 与引导参数 | 内核依赖与限制 | 迁移判断 / 状态 |
|---|---|---|---|---|---|
| HarmonyMac（`PUBLIC_SOURCE`，`AUTHOR_CLAIM`） | 物理 ext4 根分区（rescue `ro,noload`→boot `rw`）；initramfs shell；仓库无镜像，macOS 预览依赖外部包与 qcow2 覆盖层 | proc/sysfs/devtmpfs/devpts/tmpfs；根 ext4 挂 `/newroot`；binderfs/selinuxfs；移动挂载后 switch_root | initramfs shell 为 PID1，exec `switch_root /newroot /init`→`/system/bin/init`；参数 `hmos.root_uuid`、`hmos.mode`；固定 UUID/内核版本 7.2.11-aurora-hmos-j514s-test7 | Aurora 定制内核、4K 用户页兼容、Binder/AccessToken/ashmem/BPF 补丁、Apple 驱动模块同版本 | 只借校验/rescue 纪律；不可用于 macOS VZ 单归档 |
| anyhmos_xiaomi_sheng（`PUBLIC_SOURCE`，`AUTHOR_CLAIM`） | userdata 整分区 ext4；`super`/`vendor_dlkm` 原厂；`vendor_boot` ramdisk；选摘源码无完整镜像 | `init_entry.c` 自身不挂载；runtime 脚本按分区名/容量/设备号挂 ext4 并拒绝重复；完整挂载脚本不在固定树 | 入口检查 `getpid()==1`，链接 `/sheng-compat-v118/*` 后 exec `hmos-probe`；失败保留 PID1 等待；cmdline 未给出 | Xiaomi GKI 5.15.178、匹配内核配置/模块/固件、独立 `hmos-ipc.ko`/AccessToken；R67 记录 PID_NS 未开（本轮未逐行复核 config） | 只借 fail-closed 入口与 ext4 校验；无许可/设备耦合不可移植 |
| HarNOA（`PUBLIC_SOURCE`） | 数据分区 ext4/f2fs 挂 `/hn`；系统镜像只读 erofs；S3 `/dev` tmpfs；无镜像 | S1 devtmpfs/proc/sysfs/tmpfs/configfs/devpts + 数据分区；S2 挂 erofs；S3 chroot 内重组 `/dev`、伪造 cmdline | S1 自述 PID1 并回收子进程；鸿蒙 init 通过 `LD_PRELOAD` `hnshim.so` 伪造 getpid 1；`fastboot boot`/recovery/boot 槽 | Android GKI + vendor 模块 + 自定义 IPC 模块；erofs/overlay/bind；真实 PID namespace 未证明 | 不可照搬（红线：伪造 PID1、刷机/槽位、去 restorecon） |
| ohos-qemu（`PUBLIC_SOURCE`，社区 issue 线索） | `Image` + `ramdisk.img`（`root=/dev/ram0 rw`）+ `system/vendor` ext4 只读 + `userdata` F2FS ≥2 GiB + `updater.img`；脚本会写镜像 | QEMU `virt` 4×`virtio-blk-device`；`ohos.required_mount.system/vendor` 指定块设备/挂载点/类型；community issue #64 x86_64 2in1 kernel panic（未复现） | 内核 `init=/init` 为真实 PID1；`console=ttyAMA0 init=/init hardware=qemu.arm.linux root=/dev/ram0`；可选 HVF/TCG/KVM | OpenHarmony Linux 6.6 QEMU 配置、virtio 驱动；R70 静态匹配内核即来自其 v20261213 包；未运行 | 只借拓扑/挂载参数格式；QEMU 多盘/大镜像不合最小 RAM RootFS 约束 |
| startup_init QEMU 7.0（`PUBLIC_SOURCE`） | initramfs/ramdisk 根，`switch_root` 可切系统分区；fstab 来自 cmdline 或 `/system/etc/fstab.required` | `device.c:32–39` 以 `dev/null` 存在判 `dev already mounted` 并跳过 tmpfs `/dev`；挂 `/mnt`、`/mnt/data`、`/storage`、devpts、proc、sysfs、selinuxfs；`init.cfg` rootfs remount ro；`switch_root.c:94–193` | `main.c:24,45–47` 仅 getpid()==1 继续；非 PID1 报错 return 0；`--second-stage`；`ohos.boot.hardware` 选择 vendor fstab | devtmpfs/tmpfs/proc/sysfs/selinuxfs/devpts/configfs/EROFS overlay(条件)/printk_devkmsg；`init.c:472–475` 策略插件加载位置；`ExecReboot("panic")` | 作为行为/日志对照；不可照搬整树或预置节点陷阱 |
| R70（`STATIC_ONLY`） | 开放启动包 initramfs 42,024 B；L53 闭包不在此步 | 静态匹配 OpenHarmony 7.0 arm64_virt phone 内核；未运行 VZ | 4 KiB 页；内核 6.6.101；无内建 cmdline；传统 Binder/AccessToken/devtmpfs/virtio 控制台内建 | 25 项配置/26 符号/24 单测；来源 `harmony-contrib/ohos-qemu` 发行版 v20261213；随机源/实际驱动注册未知 | 静态匹配；不可当已启动 |
| R88（`BUILD_ONLY`） | 新 shim `/init` 5,872 B；归档 41,277,220 B/549 项/484 商业项；仅内存构建 | shim 要求 `/` 为 tmpfs/ramfs，挂 `/proc` 与 devtmpfs `/dev`，`shim.c:177` `detach("/dev")`/`detach("/proc")` 后 exec；不建节点/不改 SELinux/权限 | `rdinit=/init` shim→exec `/system/bin/init`；参数 `console=hvc0 rdinit=/init panic=-1 loglevel=7 hoa.r88=private hoa.seed=<64hex>`；RNDADDENTROPY seed | 绑定 R70 内核/配置与 L53 闭包；未启动 VM | `SEED_SHIM_READY`；devtmpfs 卸载后 init 是否重挂 `/dev` 未知 |
| R94（`BUILD_ONLY`） | 补充归档 v2 64,703,152 B/848 项（+215 普通文件 +1 符号链接，772 商业普通文件）；仅内存构建，`.cpio` 未落盘 | 补充 param 206 文件与 init 插件依赖 9 库 + 链接；Runner 76,264 B 绑定新归档/R92 manifest，未调用 | 继承 R88 shim 与相同引导参数/`rdinit=/init` | 同 R70 内核/配置；未启动 VM | `SUPPLEMENTED_ARCHIVE_V2_READY`；等待授权运行（由 R95 消费） |
| R95（`LAB_ONLY_NOT_DEVICE_EVIDENCE`） | 归档同上；唯一授权运行 30,189 ms、exit 0、timed_out=true、stop_clean=true；控制日志 4,170,339 B SHA-256 `9ce79140…`，payload 0 B；脱敏 run.json 固定绑定 | R97 逐块复核：124 启动块（123×635 行 + 1×632 行，块 25 行 15241–15872）；全部 124 轮出现早期失败/设备日志（见下表）；尾段 policy→enforcing→AVC→panic 顺序 124/124 | 124 轮 `Run /init`→shim `BEGIN/MOUNT/SEED/RELEASE/EXEC` 各 1 次；每块 `access_tokenid init success` 1 行；panic 与 `exitcode=0x0000000b` 同行 124/124；0 服务启动/0 ServiceExec | R70 6.6.101 + L53 闭包；每轮 `dev already mounted` 1 行、fstab 两处失败各 1 行、param ERROR 10 行、AVC 7/4 条；L53 SELinux enforcing rootfs AVC | `COMMERCIAL_INIT_SELINUX_ENFORCING_PANIC_REBOOT_LOOP`；仅 lab 证据，非真机/非商业成功 |
| R97（`OFFLINE_READ_ONLY_DESENSITIZED`） | 只读绑定同一 R95 日志，不新增运行；`artifacts/r97/summary.json` 脱敏逐轮记录（约 313 KiB） | 不启动 VM；确认 R96 核心顺序 124/124 支持，但 R95/R96 叙述遗漏每轮早期 fstab/mount/param/device 失败信号；块 25 少 3 条 init scontext AVC 记录（观察，原因未知） | 首个可观察异常为每块首条 ERROR（`boot_detector_c_error`，首块行 482），早于 policy/enforcing/AVC/panic；panic/exit 同行；`dev already mounted` 124/124 | 不访问商业 TREE/二进制、不执行 ELF；H1 仍强支持未证实；SIGSEGV 因果与块 25 缺记录原因 unknown | 下一步仅可独立新授权 R98 测可证伪假设；不标主审通过 |

---

## E. R97 对 R95 绑定日志的量化复核（脱敏）

绑定：`run.json` 记录控制日志 4,170,339 B、SHA-256 `9ce79140…e521b7`；按 R95 `stage_archive` 前缀 `hoa-r95-*` + 固定运行目录名定位，未扫描其他私人目录；读取前校验常规文件/属主/字节/SHA-256，全部匹配。输出只含枚举、统计、绝对行号；无原始日志行、宿主路径、会话标识或进程/路径原文。

### 逐轮核心结果

| 项 | 值 | 分类 |
|---|---|---|
| 原始行数 / 解码 | 78,737 行；末尾换行；UTF-8 替换字符 0；NUL 0；CR 78,737（CRLF） | 观察 |
| 分段 | 123 个时间戳重置边界 → 124 块；长度分布 635×123 + 632×1（块 25 行 15241–15872） | 观察 |
| 核心标记与顺序 | 124/124 块含完整 shim 序列、`policy_load`、`enforcing=1`、AVC、panic/`exitcode 0xb`；顺序无违规；panic 与 exitcode 同行 124/124；0 ServiceStart/0 ServiceExec | 观察 |
| 首个可观察异常 | 每块首条 ERROR 为 `boot_detector_c_error`（首块行 482），124/124 早于 `policy_load`（首块行 592）、`enforcing`（595）、首条 AVC（609）、panic/exitcode（616） | 观察 |
| 早期失败/设备信号（每块均出现） | `dev already mounted` 124；`fstab` 命令行查找失败 124；`fstab.required` 失败 124（ERROR 行 124）；`ueventd` ERROR 248；`init_mount`/`erofs_overlay`/`fstab`/`reboot_misc`/`boot_detector`(.c/.cpp) ERROR 各 124；`param` ERROR 1,240（10/块，其中含 Invalid 关键字 620） | 观察 |
| R95 工具摘要未覆盖项 | `module_install_fail` 0、`param_alloc_fail` 0、`node_perm_error` 0 与 R95 `summary.json` 一致（漂移对照全部匹配）；但早期 fstab/mount/param/ueventd/boot_detector 信号不在 R95 summary schema 中 | 观察 + 对照 |
| AVC 归并 | 总数 865，全部 `tcontext=rootfs`、非 permissive、pid=1、comm=init；模式 profile：123 块各 7 条 + 块 25 各 4 条 | 观察 |
| AVC 六类明细 | `read:file:init_src:file_contexts_name` 247；`write:chr_file:kernel_src:dev_kmsg_path` 124；`write:chr_file:kernel_src:dev_null_path` 124；`ioctl:chr_file:kernel_src:dev_null_path` 124；`write:chr_file:init_src:kmsg_name` 123；`write:chr_file:init_src:dev_null_path` 123 | 观察 |
| 块 25 偏差 | 相对模态 profile 少 1 条 init_src `file_contexts` 读、少 1 条 init_src `kmsg_name` 写、少 1 条 init_src `dev_null` 写（共 3 条）；核心顺序/panic/exit 仍成立；原因 unknown | 观察 + unknown |
| 数据完整性 | 无缺失核心标记/重复核心标记/缺字段/畸形 AVC/乱序；最后一块仍是 635 行且 panic 后 19 行与其它块同构；日志在 VM 30 s deadline 时结束（run.json `timed_out=true`），EOF 之后未知 | 观察 + unknown |

### 观察 / 推断 / unknown

- **观察（O）**：上述统计与行号；R95 `summary.json` 的 124 boots、124 panic、124 exitcode、124 enforcing/policy、865 AVC 分类（read file 247、write chr_file 494、ioctl chr_file 124）及 0 service 等计数与重算逐项一致；`dev already mounted`/早期 fstab/param/ueventd 等信号确实在每轮出现。
- **推断（I）**：
  1. R96 的核心尾段叙述（策略加载 → enforcing → rootfs AVC → exitcode 0xb/panic；0 服务）在 **124/124 轮**得到日志顺序支持；但 R95/R96 的叙述未纳入每轮更早出现的挂载/fstab/param/ueventd/设备日志，因此「每轮支持 R96 叙述」成立的是**核心 SELinux/panic 段落**，不是「无其他早期异常」。
  2. 124 轮中 123 轮 AVC profile 完全一致，块 25 少 3 条 init scontext AVC 记录，属需单列的数据偏差；核心标记仍全。
  3. 公开 `startup_init` 的 `device.c:30–39`/`init_mount.c:34–48` 日志语义与 R95 观测信号一致，支持「商业 init 走到类似早期设备/fstab 判定」的静态推断，但不证明二进制相同或因果。
- **unknown（U）**：
  1. AVC 拒绝与 `init` SIGSEGV 的因果关系未证明（仅时间/顺序相邻）；H1 强支持仍未证实，H2 崩溃路径未证明，H3 未测试。
  2. 块 25 少 3 条 init AVC 是审计限流/去重、日志丢失、序列化截断还是执行路径差异，unknown。
  3. 早期 fstab/mount/param 失败对后续 SELinux/rootfs 标签或崩溃的影响 unknown；`dev already mounted` 是否导致 `/dev` 未挂 tmpfs、进而影响 `/dev/null`/`/dev/kmsg` 标签或 AVC，unknown（R98 待测假设）。
  4. 商业 L53 `init` 是否与该开源 `startup_init` 版本等价、商业闭包外行为、EOF 之后是否继续重启，unknown。
  5. 未验证字段：任何网络公开/社区声明均未成为商业实测；R70 内核实际运行、随机源就绪、驱动注册、Binder/AccessToken 服务、节点权限与真机 `P1` 仍未验证。

---

## F. R98 候选可证伪假设（仅记录，不在 R97 执行）

- **线索**：`openharmony-qemu/startup_init@41d893d0d4a57a4e8b416247cac18aafa850704f` `services/init/standard/device.c:30–39`：`MountBasicFs()` 先以相对路径 `access("dev/null", F_OK)` 判断 `/dev` 是否已挂；若 `/dev/null` 存在则打印 `dev already mounted`（38 行）并跳过 `mount("tmpfs","/dev",...)`。同文件 `CreateDeviceNode()` 78–97 仅在不存在时 mknod。
- **本项目关联证据**：R58 manifest 预置 `dev/null` 条目（`artifacts/r58/manifest.json:749`）；R88 `shim.c:177` 在 exec 前 `detach("/dev")`、`detach("/proc")`（卸载临时 devtmpfs/proc）；R97 统计 R95 控制日志每轮均见 `dev already mounted` 1 行（124/124，首块行 477）。
- **假设**：shim 卸载临时 devtmpfs 后，initramfs 中预置的 `/dev/null` 重新可见，导致商业 init 跳过 `/dev` tmpfs 挂载，使 `/dev` 内节点保留在 rootfs 上并参与后续 SELinux 根因链；早期 fstab.required 失败可能与闭合环境/缺失分区元数据相关。
- **可证伪/待测（R98 单独授权）**：必须在独立的授权实验中验证（例如隔离对照有/无预置 `/dev/null` 或 detach 行为对 `dev already mounted`/挂载表/AVC 的影响），并记录新 run.json 绑定/脱敏日志。R97 不启动 VM、不改 SELinux/权限/模块/内核、不把线索写成因果或已验证结论；不改商业闭包、不绕过保护。
