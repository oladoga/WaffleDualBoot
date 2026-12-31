# 一加 12 共用内核和启动选择器（历史 `v39`–`v40r26` 记录）

> **历史范围说明：** 本文归档早期 `v39`–`v40r26` 纯 RAM 选择器与 `SELinux Enforcing` 里程碑记录。项目后续已演进至 `v42`–`v43` 持久化双系统（含本目录的 `v43_hmos7_sm8650.cil` 与 GPT/F2FS 工具），当代说明与干净副本可复现测试见 [README.zh.md](../../../README.zh.md) 与 [docs/BUILD-SM8650-HMOS7.zh.md](../../../docs/BUILD-SM8650-HMOS7.zh.md)。文末 `build_v40.py --verify` 与 `artifacts/adr002-v40-selector/*` 复核命令强依赖仓外种子与被 Git 忽略的本地 `artifacts/`，无法在干净源码导出中直接运行。

## 实测进度

| 版本 | 手机上的实际结果 | 还没有证明的部分 |
| --- | --- | --- |
| v39 | v38 鸿蒙桌面运行过的内核，换 Android 启动参数后可启动 Android 16。两份内核逐字节一致，Android 框架连续采样 96.15 秒，原厂回退已核对。 | 未验证解锁、全部应用和长期运行。 |
| v40 默认 | 选择器把 PID 1 交给 Android 的原有 `/init`。启动后 21.97 秒框架就绪，96.14 秒内四次采样均为 Enforcing，核心进程保持不变。 | 只验证了临时引导。 |
| v40 鸿蒙 | 选择器、独立的内存卷和看门狗已实测。连续采集看见商业鸿蒙 PID 1 进入策略加载，随后跟踪中断，原厂 Android 自动恢复。 | 未确认策略加载成功、重启根因或桌面就绪。 |
| v40 单次鸿蒙对照 | 保留标准引导头，只在鸿蒙分支提供独立命令行视图。末次样本仍为早期启动脚本，之后 USB 中断并回到原厂。 | 未采到实际宽容状态，不能用这次结果判断 SELinux 因果关系。一次授权已使用。 |
| v40r1 默认 | 选择器默认启动 Android 16，22.01 秒框架就绪，96.60 秒内四次采样均为 Enforcing，624 个模块，核心进程稳定，重启回原厂已核对。 | 未验证解锁或日用。 |
| v40r1 鸿蒙 | 真机已验证独立内存卷和元数据回读。4.095 秒数据就绪，5.020 秒左右进入策略加载并切到强制模式，随后采集断开，自动回到原厂。 | 未取得策略加载结果、明确重启原因或桌面样本，整体仍为 BLOCKED。 |
| v40r2 默认 | 选择器默认启动 Android 16，21.74 秒框架就绪，96.76 秒内四次采样均为 Enforcing，624 个模块，核心进程稳定，重启回原厂已核对。 | 未验证解锁或日用。 |
| v40r2 鸿蒙 | 双 ACM 观测与内存卷元数据回读通过。独立内核模块 `hoa_boot_events.ko` 在 ACM1 连续发回 102 帧，跨过 `enforcing=1`（6.988 秒）额外捕获 60.1 毫秒：7.000 秒策略能力解析，7.004 秒 `u:r:kernel:` 下调试串口工具触发强制模式 AVC 拒绝（解释 ACM0 断流），7.048 秒 `pid=1`/`init` 触发 `filesystem/dir/file` 强制模式 AVC 拒绝，随后断连并自动回到原厂。 | 未见 `u:r:init:` 域切换后事件、`load_policy success`、panic/Oops/CFI 或 `Restarting system` 帧；重启直接触发点未闭合，桌面仍为 BLOCKED。 |
| v40r3 默认 | 选择器默认启动 Android 16，22.06 秒框架就绪，96.82 秒内四次采样均为 Enforcing，624 个模块，核心进程稳定，重启回原厂已核对。 | 未验证解锁或日用。 |
| v40r3 鸿蒙 | 将 `/root/dev` 由 `devtmpfs` 改为独立 `tmpfs` 并将 `.ohos-cmdline` 迁至 `/root/mnt` 后，商业 PID 1 首次在强制模式下突破策略加载与域切换：ACM1 连续发回 352 帧（4.045→35.872 秒，跨过 `enforcing=1` 持续 27.80 秒），实证 `init_load_policy_ok`（8.132 秒）、`avc_scontext_init`（18.084 秒）和 `audit_lost_or_backlog`（28.085 秒），未见 panic/Oops/CFI；约 42 秒自动回到原厂 Android 16。 | ACM0 早期快照因组合帧超 1023 字节未采到，强制模式下 `hoa_debugd` 仍受 `u:r:kernel:` AVC 拒绝，未取到桌面样本，且 18s/28s 间隔与约 42s 重启原因待查，桌面仍为 BLOCKED。 |
| v40r4 默认 | 选择器默认启动 Android 16，22.00 秒框架就绪，97.21 秒内四次采样均为 Enforcing，624 个模块，核心进程稳定，重启回原厂已核对。 | 未验证解锁或日用。 |
| v40r4 鸿蒙 | ACM0 拆分短帧实证 `dev_path=tmpfs tmpfs`、`1000:1000:771`、`loop0` memfd、`mapper=0`、`observer_mod=1`，切换前优雅停止 `hoa_debugd` 后 `audit_lost_or_backlog` 归零。68 秒 `HOA4` 通道连续发回 454 帧（3.070→36.856 秒），完整捕获：`8.144 s` `init_load_policy_ok` → `8.236 s` 配置解析完成并拉起 `ueventd`/`param_watcher` → `13.585 s` 拉起 `samgr`、`storage_daemon` 与 `foundation`/`appspawn`/`render_service` → **`36.637 s` 精确命中 `critical_service_crashed` + `critical_samgr_reap` + `exec_reboot`**，219 ms 后自动回到原厂 Android 16。 | 首次确认直接重启触发点为 `samgr` 关键服务崩溃触发 `ExecReboot`；本轮未做桌面采样，`samgr` 在存活 23 秒后退出的具体内部根因待离线分析，桌面仍为 BLOCKED。 |
| v40r5 默认 | 选择器默认启动 Android 16，22.02 秒框架就绪，96.15 秒内四次采样均为 Enforcing，624 个模块，核心进程稳定，重启回原厂已核对。 | 未验证解锁或日用。 |
| v40r5 鸿蒙 | 离线证实 `policy.31` 缺失 `genfscon binder` 致 `samgr` 遇 `EACCES` 退出，按方案 A 通过内存态 `bind-mount` 为 `vendor_common.cil` 追加 4 条标准 `genfscon binder` 规则并改 `/dev/{binder,hwbinder,vndbinder}` 为 `bind-mount`。`HOA5` 通道发回 154 帧（4.021→10.240 秒），实证 `binder_genfs_ready`（4.984 s）与 `init_policy_enter`（9.092 s，触发 `secilc` 实时编译）；但 `10.276 s` 时 `start_waffle_hmos6_androidd()` 仅等 `1 s` 抢先拉起 `androidd`，命中共享内核 KernelSU 钩子在策略尚未加载前解引用空指针 `0x248` 致 Oops → Qualcomm 900E。已通过 `recover-900e` 保存仓外日志并干净热重启回到经核验的原厂 Android 16。 | 未完成 `secilc` 编译后 `enforcing=1` 与 `samgr` 存活验证，桌面仍为 BLOCKED。 |
| v40r6 默认 | 选择器默认启动 Android 16，22.14 秒框架就绪，96.87 秒内四次采样均为 Enforcing，624 个模块，核心进程稳定，重启回原厂已核对。 | 未验证解锁或日用。 |
| v40r6 鸿蒙 | **强制模式全周期突破**：ACM0 经 `r6_ready` 实测全部方案 A 门禁（`binder_chr=1`、`binder_mnt=binder`、`cil_genfs=1`、`sha_mismatch=1`）；`HOA5` 完整捕获 742 帧（4.117→98.940 秒，跑满 95 秒窗口）：`10.344 s`（耗时 `1,159.94 ms`）切入 `enforcing=1` → `10.396 s` `init_load_policy_ok` → `15.856 s` 拉起 `samgr`/`appspawn` → **`16.317 s` `boot_completed_send`** → `16.436 s` 拉起 `foundation`/`render_service`。全程 0 次 `samgr` 崩溃、`ExecReboot`、panic/Oops 或 `900E`，在强制模式下持续存活至 **240 秒看门狗按时干净回到原厂 Android 16**（总耗时 `267.92 s`，返回复查稳定）。 | 本轮未采集桌面样本（`desktop_samples=0`，状态 `DIAGNOSTIC_ONLY`）；`61.704 s` 出现 1 次 `service_reap_core_ui`，且 `10.396 s` 起存在 `u:r:kernel` AVC（强策略下 Halium `androidd` 与 `render_service`/`SceneBoard` 仍待核验）。 |
| v40r7–v40r25 | 渐进完成内存态最小 CIL 策略桥接、Halium 16 `androidd` / QTI Composer3 域启动、`hdf_devmgr` 注册、内存 32 MiB `ext4` xattr 覆盖卷（`ram_xattr` 动态解析 `loop` 设备号 `7:8`，根除 `storage_daemon`/`installs`/`huks_service` 崩溃），并在 `v40r24` 精确捕获 `render_service` 在 `libEGL.z.so:0x6e28` 的 `AT_SECURE=1` `SIGSEGV @ 0x0`；`v40r25` 消除 `SIGSEGV` 但因同轮改动 `libq.z.so` 引入 `sensor_host`/`render_service` 退出回归。全部 19 轮默认 Android 16 路径均 `PASS`，0 次 Panic/Oops/`900E`，均干净返回原厂 Android 16。 | `v40r7–v40r22`、`v40r24–v40r25` 均为 `DIAGNOSTIC_ONLY`，`v40r23` 为 `BLOCKED`（均尚未达成强策略完整桌面）。 |
| v40r26 默认 | 选择器默认启动 Android 16，22.24 秒框架就绪，96.84 秒内四次采样均为 `Enforcing`、624 个模块、0 错误、核心进程稳定，重启回原厂 Android 16 核验通过。 | 仅验证临时引导，未验证解锁与日用。 |
| v40r26 鸿蒙 | **标准 `Enforcing` 鸿蒙 6 完整桌面 `PASS_ENFORCING_DESKTOP`**：仅在内存 `ext4` xattr 卷以 `0755` 权限修补 `libEGL.z.so` 的 `AT_SECURE=1` 回退路径（`/chip_prod/lib64/hybris`），`libq.z.so` 保持原样。ACM0 门禁全通（`egl_fs=ext4`、`egl_mode=755`、`libq_mnt=0`）；ACM1 `HOA5` 捕获 841 帧（4.026→118.876 秒），实证 `xc_egl_vendor_lib_file`、`25.104 s` `renderservice.ready=true`、`44.272 s` `SceneBoard` 上线且 `wms.fullscreen.ready=true`、`53.984 s` `bootanimation` 正常退出、**`65.408 s` / `86.609 s` / `108.832 s` 连续 3 次全绿桌面采样（14/14 探针与 6/6 `oparam` 全为 `1`）**，核心服务 0 次 reap、0 次 Panic/Oops/`900E`，干净返回原厂 Android 16 并核验通过。 | ① 118.88 秒观测窗结束后在约 153–159 秒发生早于 240 秒看门狗的干净重启（原因待延窗查明）；② `Enforcing` 生效后 `postboot` `insmod` 遇 `kernel -> sys_module` AVC，ADSP/Wi-Fi/VPU 后期模块与 `touchDaemon` 未在强策略下加载；③ 非关键服务 `anti_fraud_service` 有 `SIGABRT`；④ 仍为临时引导与 3 GiB 内存卷。 |

## 启动路径和边界

开机选择由实验镜像的启动参数传入。v40 的两份启动头引用完全相同的内核和内嵌 initramfs。选择器只在 PID 1 运行，读取临时挂载的 proc 后卸载该挂载点。默认执行设备外部 ramdisk 中的 `/init`。只有唯一的 `hoa.next=hmos-ram`、240 秒看门狗和已核对的正常 B 槽启动环境才进入鸿蒙脚本。没有按键菜单、跨重启的选择记录或安装动作。

标准构建拒绝带有 `enforcing=` 或 `selinux=` 的启动头。选择器无法撤销内核已经解析的参数，不应为实验手工追加这些选项。单次对照是独立、已封存的诊断构建。对照的命令行视图只在进入鸿蒙分支后设置。SELinux 强制状态对当次启动的整个内核有效，无法按进程隔离。Android 使用独立启动，实测各次返回均为 Enforcing。

v38 的专用鸿蒙数据卷最后观测剩余 0 KiB。v40 的动态分区白名单排除了数据卷，使用空白 F2FS 种子、匿名 memfd 和自动释放的 loop 设备建立 3 GiB 临时卷。重启会丢失本次鸿蒙产生的数据。此路径无法验证原有数据迁移和持久化。

只读核对显示，空白卷根目录为 `501:20 0755`，没有根目录扩展属性。原厂鸿蒙 system 中的 `/data` 为 `1000:1000 0771`，带 23 字节的安全标签。v40r1 从只读 EROFS 的 `/sys_ro/data` 取元数据，检查目标设备号、文件系统、挂载标志和根 inode 后，使用已打开的目录描述符设置并回读。检查失败时留在救援路径，保留回退。真机运行的初始化程序摘要与候选一致。4.094564 秒记录到校验成功事件，4.582 秒的 USB 握手后独立读到了 `1000:1000 0771`、匹配的 memfd 和零个原数据映射。修正元数据后，提前重启仍然存在。

## v40r1 的断线和回退

首次 USB 中断发生在鸿蒙引导期间。采集器保存了 7 个完整事件，最后两个是 5.019545 秒的 PID 1 策略加载入口和 5.020035 秒的强制模式切换。时间是内核运行时间。未收到完整结束帧，最后一个事件不代表准确的重启时刻。主机未请求这次回退，原厂 Android 在 240 秒计时到期前已恢复并通过核验。

第二次 USB 中断发生在原厂回退核验完成后。Mac 后来重新识别手机。Android 启动历史及进程启动标识表明又发生了一次启动，原因字段仅为 `reboot`，发起方未知。后一次启动的 pstore 为空，未找到 SYSTEM_LAST_KMSG。该检查不能替代前一次启动的现场记录。两次原厂核验均为 B 槽、Enforcing 和原厂内核。

## 离线复核

以下命令在项目根目录运行。单元测试使用本地 C 编译器、awk 和合成样本。其余复核使用原有私有镜像、已审查的空白种子、NDK、zstd、cpio 及本次忽略目录内的记录。新建的空白种子可能包含新的 UUID 和宿主属主信息，无法直接替代已审查的输入。

```sh
python3 -B -m unittest tests.test_sm8650_dualboot -v
python3 -B artifacts/adr002-v39-shared-kernel/check_result.py
python3 -B tools/sm8650_port/dualboot/build_v40.py --verify
for r in $(seq 1 26); do
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r"${r}"
done
python3 -B artifacts/adr002-v40-selector/check_metadata.py --verify
python3 -B artifacts/adr002-v40-selector/check_result.py
for r in $(seq 1 26); do
  python3 -B "artifacts/adr002-v40-selector/r${r}/check_r${r}.py"
done
```

原 v40 的 `check_result.py` 会重新编译并比对 ARM64 程序，独立核验归档和当时的回退记录，保留 v40r1 当时仅离线的历史状态。v40r1–v40r26 的 `check_r1.py`–`check_r26.py` 各自核对双路真机报告、内核观测帧、反例门禁与原厂恢复；其中 `v40r26` 已达成 **`PASS_ENFORCING_DESKTOP`**（默认 Android 16 与标准 `Enforcing` 鸿蒙 6 完整桌面双路实机通过）。

## 下一步（进入 `v41` 阶段）

`v40r26` 已在实体一加 12 上证明：**同一套 6.1.157 共用内核 + 早期选择器可以在 0 刷写、标准 SELinux `Enforcing` 下同时稳定启动 Android 16 与完整的 HarmonyOS 6 桌面（QTI Composer3 + RenderService + Foundation + AppSpawn + SceneBoard + Launcher/BootCompleted）并安全回到原厂 Android 16**。

在正式部署持久化启动入口（`v42`）之前，`v41` 阶段应先闭环以下工程项：
1. **延长观测与外设强策略闭环**：将观测窗延至 200+ 秒定位 `v40r26` 约 153–159 秒干净重启的直接触发点；解决强策略下 `postboot` `sys_module` AVC（将 ADSP/电池/音频/Wi-Fi 7/VPU 模块迁至策略加载前安全初始化或补齐受控加载策略）及 `touchDaemon` 触控接入，并复测桌面交互体验。
2. **双向系统切换与自主健康看门狗**：开发 Android / 鸿蒙侧切换机制、单次目标选择持久化信标与基于真实桌面/渲染状态的失败自动回退看门狗（彻底移除临时调试入口和格式化逻辑）。
3. **鸿蒙大容量存储与 OTA 兼容（独立评估）**：解决原 `ohos_data_b`（1.5 GiB）空间写满问题及 Android OTA COW 空间兼容性，确认独立救援验证后再评估 `v42` 持久启动部署。
