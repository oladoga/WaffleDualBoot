# AI Agent 移植适配指南 —— 高通 SM8650 HarmonyOS 7 按功能子系统速查库

<p>
  <a href="AI-PORTING-GUIDE.md">English</a> · <strong>简体中文</strong>
</p>

<p>
  <a href="../README.zh.md">首页（README）</a> ·
  <a href="BUILD-SM8650-HMOS7.zh.md">构建与离线验证</a> ·
  <a href="PORTING-PLAYBOOK.zh.md">移植排坑手册</a> ·
  <a href="../ARCHITECTURE.md">架构与导航</a> ·
  <a href="../ROADMAP.md">路线图</a> ·
  <a href="../SECURITY.md">安全声明</a> ·
  <a href="../SAFETY.md">安全红线</a>
</p>

> **定位（面向 AI Agent 的结构化速查文档）。** 本文档专门为参与本仓库开发、或将 HarmonyOS 6/7 移植到其他高通骁龙 Android 16+ 机型的 **AI 编程/移植智能体（AI Agent）** 编写。全篇**按功能子系统组织**（内核、双系统/存储、SELinux、显示/HDR、GPU、性能调度、相机/硬编硬解、音频、MPSS 基带/RIL/GNSS、ADSP 传感器/电源/温控、连接外设、USB/安全/生态、验证矩阵），直接给出已验证的 ABI 结构体尺寸与偏移、虚表字节数、`ioctl`/sysfs 契约、症状速查表与硬性 **严禁事项（NEVER-DO）**，帮助 AI Agent 跳过重复踩坑。
>
> **参考硬件与证据纪律。** 文中所有真机数据均来自同一台 **OnePlus 12（`CPH2581` / `waffle`，高通 SM8650，Android 16 + HarmonyOS `7.0.0.111(SP10)`，共享打补丁 Linux `6.1.157` GKI 内核，`SELinux Enforcing=1`）**。AI Agent 必须严格区分 **`[repo]`**（可由本仓源码/单测离线核验）、**`[device]`**（记录于 [TASKS.md](../TASKS.md) 的一加 12 实测）、**`部分验证`**（仅探针或子路径通过）与 **`未适配`**，**绝不可**把一加 12 的具体数值、偏移或 `diag` 探针直接当成其他机型的通用结论或全功能通过。

---

## 按功能子系统快速索引

- [§0. AI Agent 执行协议、跨子系统通用深坑与症状路由器](#0-ai-agent-执行协议跨子系统通用深坑与症状路由器)
- [§1. 内核、KMI / kCFI / BTF 与 CodeSign / XPM（`kernel`）](#1-内核kmi--kcfi--btf-与-codesign--xpmkernel)
- [§2. 双系统、HarmonyBoot、AVB 2.0、分区与存储（`dualboot` / `storage`）](#2-双系统harmonybootavb-20分区与存储dualboot--storage)
- [§3. SELinux Enforcing 与运行时 CIL 策略（`selinux`）](#3-selinux-enforcing-与运行时-cil-策略selinux)
- [§4. 显示、120 Hz、10-bit HDR 与 DisplayEngine（`display` / `hdr`）](#4-显示120-hz10-bit-hdr-与-displayenginedisplay--hdr)
- [§5. GPU：Adreno 750 Vulkan 1.3、OpenCL 3.0 与 EGL（`gpu`）](#5-gpuadreno-750-vulkan-13opencl-30-与-eglgpu)
- [§6. 性能：RT 合成链、Perfgenius、QoS/RTG、Cpuset 与内存（`performance`）](#6-性能rt-合成链perfgeniusqosrtgcpuset-与内存performance)
- [§7. 相机（Spectra ISP 四摄）与硬件视频编解码（Iris3 V4L2）（`camera` / `video`）](#7-相机spectra-isp-四摄与硬件视频编解码iris3-v4l2camera--video)
- [§8. 音频：AudioReach、双扬声器、麦克风与小艺（`audio`）](#8-音频audioreach双扬声器麦克风与小艺audio)
- [§9. MPSS / 基带 / 5G QMI RIL 与硬件 GNSS（`mpss` / `ril` / `gnss`）](#9-mpss--基带--5g-qmi-ril-与硬件-gnssmpss--ril--gnss)
- [§10. ADSP / QSH 传感器、灯效、马达、电池与温控（`adsp` / `sensors` / `power` / `thermal`）](#10-adsp--qsh-传感器灯效马达电池与温控adsp--sensors--power--thermal)
- [§11. 连接与外设：Wi-Fi 7、蓝牙 5.4、NFC 与红外（`connectivity`）](#11-连接与外设wi-fi-7蓝牙-54nfc-与红外connectivity)
- [§12. USB（`hdc` / MTP）、安全 / HUKS / UserIAM、指纹与应用生态（`usb` / `security` / `ecosystem`）](#12-usbhdc--mtp安全--huks--useriam指纹与应用生态usb--security--ecosystem)
- [§13. AI Agent 验证工作流与构建矩阵（`verification`）](#13-ai-agent-验证工作流与构建矩阵verification)

---

## 0. AI Agent 执行协议、跨子系统通用深坑与症状路由器

### 全局硬红线（严禁触碰）

1. **禁止安全降级与云证明绕过：** 严禁关闭 `SELinux Enforcing`（`enforcing=0` / `selinux=0`）；严禁关闭内核 CodeSign/XPM；严禁伪造、提取或重放华为 CBG Root CA 证书、他机密钥或 `TSMS`/`PAF` 云端设备证明。
2. **禁止敏感或闭源物料入库：** 严禁将商业 `.img`/`.so`/`.ko`/`.hap`/`.pem`/`.key`、原厂备份、真实 SN/UDID、固件下载直链或私人绝对路径写入 Git。`HOA_HMOS_SN` 必须默认保持合成占位符 `HOASM8650V430001`。
3. **未经用户明确授权禁止执行高危设备操作：** 严禁自主操作 `/dev/block/*`、GPT、`boot_b`、`fastboot`、`kexec` 或 `reboot`；在一加 12 上严禁执行 `fastboot reboot fastboot`；严禁用旧版 `fsck.f2fs 1.15.0` 触碰 Linux 6.1 F2FS 分区；严禁向 `remoteproc` 的 `recovery` 写入 `disabled`。
4. **严格遵守证据分级：** 严禁把编译通过、单元测试、静态分析或 lab 预演汇报成真机 `PASS`；严禁拿旧 HarmonyOS 6（`repaired/`）状态冒充 HarmonyOS 7（`v43`）；严禁把 `diag` 探针写成用户端到端功能全通。
5. **`prod` 与 `diag` 严格隔离：** 生产镜像中必须零 `hoa_debugd`、零 `diag` 探针/CIL 迁移规则、零内核观察 `.ko`。

### 六大跨子系统通用深坑（动手前先核对）

| 跨子系统通用深坑 | 典型触发症状 | 必须遵守的适配模式 |
|---|---|---|
| **ARM64 musl vs Bionic TLS 偏移（`TPIDR_EL0 + 0x28`）** | 高通 QMI/PAL/Camera/Sensor 等 Bionic 线程经 `libhybris` 运行时随机 `SIGABRT`（`stack_chk_fail`） | 必须用跳板包裹 `pthread_create`，在进入 Bionic 代码前触发一次 `calloc` + `free` 预热 `TPIDR_EL0 + 0x28`（详见 [repaired/03](../repaired/03-audio-audioreach-dual-speaker-and-musl-bionic-tls.md)）。 |
| **商业 Cross-DSO CFI 锁** | 仅替换底层 vendor 适配器 `.so` 即触发 `__cfi_slowpath` `SIGILL` | 商业华为 HDI 服务包装库启用了专有 Cross-DSO CFI，但对应 `*_stub_*.z.so` IPC 桩库均**无 CFI**。正确做法是用纯开源零 CFI 服务完整替换 HDI 服务包装库，并对齐 `_ZTV`/`_ZTC` 虚表精确字节数。 |
| **缺少 `DF_1_NODELETE` 导致卸载崩溃** | `ohos_lume` 或 HDI 加载器调用 `dlclose()` 后触发 `SEGV_MAPERR` | 图形与 HAL 替换库链接时必须加 `-Wl,-z,nodelete`，并在 `readelf -d` 中核验 `FLAGS_1` 含 `DF_1_NODELETE`（`build_v42.py`/`build_v43.py` 已内置检查）。 |
| **Bionic `liblog` `/dev/socket/logdw` 审计风暴** | `Enforcing=1` 下每秒数千次 `kauditd` 唤醒（4 秒 `4,601` 次）与掉帧 | 在 hybris GPU/合成桥接中调用 Bionic `liblog.so::__android_log_set_minimum_priority(ANDROID_LOG_SILENT)`，并在 [v43_hmos7_sm8650.cil](../tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil) 对 `hoa_sm8650_gpu_domain` 加最小范围 `dontaudit`。 |
| **musl `__errno_location()` vs Bionic `__errno()`** | 用 Android NDK clang 编译给 OHOS musl 加载的 `.so` 时报符号未定义或 `errno` 损坏 | 给 OHOS musl 加载的库（如 [bms_oplus_chg.c](../tools/sm8650_port/hmos7/bms_oplus_chg.c)）必须对接 musl `__errno_location()` 并链接 HarmonyOS musl 桩库 / Alpine ARM64 musl，严禁链接 Bionic `libc.so`。 |
| **缺失麒麟 OEM / 后台配置引发空转或报错** | `xpowerservice` 死循环查 `/dev/dubai ENOENT`、`BusinessError 14700101`（缺 `ohos.boot.minisys.mode`）、`TaskParser::ParseCCMFile` 异常 | 使用 [gen_sm8650_bg_fixes.sh](../tools/sm8650_port/hmos7/gen_sm8650_bg_fixes.sh)（移除 `plugin_bundle_ext.json` 内 `xpowerservice`、禁用 XPower 插件、生成合法 `media_analysis_service_runing_config.json`）及 [gen_sm8650_sys_para.sh](../tools/sm8650_port/hmos7/gen_sm8650_sys_para.sh)（仅补齐合法缺失参数，绝不伪造 SN/UDID/证书）。 |

### 症状速查路由器（日志 / 崩溃签名 → 目标子系统）

| 观察到的症状 / 报错签名 | 跳转章节 | 首选检查代码 / 脚本 |
|---|---|---|
| ABL 报 `ERROR_INVALID_METADATA` 并回落 Fastboot | [§2 双系统与存储](#2-双系统harmonybootavb-20分区与存储dualboot--storage) | [build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py) |
| `hb_v42_select` 判 `conflict` / `init=/i` 被截断 | [§2 双系统与存储](#2-双系统harmonybootavb-20分区与存储dualboot--storage) | [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py)、[hb_v42_select.c](../tools/sm8650_port/harmonyboot/hb_v42_select.c) |
| 开机约 `10 s` 内核 Oops → 高通 `900E` | [§3 SELinux](#3-selinux-enforcing-与运行时-cil-策略selinux) | [build_v40.py](../tools/sm8650_port/dualboot/build_v40.py)（`secilc` 策略门控） |
| 开 `developer_mode=1` 后定制 CIL 规则静默失效 | [§3 SELinux](#3-selinux-enforcing-与运行时-cil-策略selinux) | [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py)（`system_developer.cil.sha256`） |
| `IonTotalUsed` 涨至数 GB / `RSUniRenderThre` 严重卡顿 | [§4 显示与 HDR](#4-显示120-hz10-bit-hdr-与-displayenginedisplay--hdr) & [§6 性能](#6-性能rt-合成链perfgeniusqosrtgcpuset-与内存performance) | [hmos7_buffer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_buffer_vdi_hybris.c)、[hoa_rt_tune.c](../tools/sm8650_port/hmos7/hoa_rt_tune.c)、[tune_sm8650_perf.sh](../tools/sm8650_port/hmos7/tune_sm8650_perf.sh) |
| `ValidateOutputProfile` 失败 / 录像纯绿屏 / 边缘 16 px 绿条 | [§7 相机与视频](#7-相机spectra-isp-四摄与硬件视频编解码iris3-v4l2camera--video) | [gen_sm8650_camera_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_camera_cfg.sh)、[hmos7_omx_vidc.c](../tools/sm8650_port/hmos7/hmos7_omx_vidc.c) |
| `micin/ec capture denied` / 小艺 `99 ms` `ovet time` / `audio_host` `SIGBUS` | [§8 音频](#8-音频audioreach双扬声器麦克风与小艺audio) | [audio_primary_vdi_7.c](../tools/sm8650_port/hmos7/audio_primary_vdi_7.c)、[gen_sm8650_audio_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_audio_cfg.sh) |
| 重启进 Bootloader 触发高通 `900E` crashdump | [§9 MPSS 与 RIL](#9-mpss--基带--5g-qmi-ril-与硬件-gnssmpss--ril--gnss) | [hoa_reboot_os.sh](../tools/sm8650_port/hmos7/hoa_reboot_os.sh)（`remoteproc3`） |
| 冷启约 `46 s` 触发 `POWER: Sync Shutdown Callback` | [§10 传感器与温控](#10-adsp--qsh-传感器灯效马达电池与温控adsp--sensors--power--thermal) | [gen_sm8650_thermal_xml.sh](../tools/sm8650_port/hmos7/gen_sm8650_thermal_xml.sh) |
| 全系统键盘/切窗出现 `1.21 s` 同步卡死（`SA:1909` 未发布） | [§1 内核](#1-内核kmi--kcfi--btf-与-codesign--xpmkernel) & [§6 性能](#6-性能rt-合成链perfgeniusqosrtgcpuset-与内存performance) | [sm8650_hmos6_codesign_xpm_patcher.py](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py)（`swapd_* → zswapd_*`） |
| `hdcd` 退出报 `"non developer mode"` / UDC 未绑定 | [§12 USB 与安全](#12-usbhdc--mtp安全--huks--useriam指纹与应用生态usb--security--ecosystem) | [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py)、[init.waffle.usb.cfg](../tools/sm8650_port/hmos7/init.waffle.usb.cfg) |
| AppGallery 在线下载 `tsms.1020` / `HTTP 403` / `634001` | [§12 应用生态](#12-usbhdc--mtp安全--huks--useriam指纹与应用生态usb--security--ecosystem) | 外部厂商硬件门禁 —— **严禁尝试绕过** |

---

## 1. 内核、KMI / kCFI / BTF 与 CodeSign / XPM（`kernel`）

- **状态：** `已验证`（`[repo]` + `[device]`，`v38`–`v43r28` 全程由 Android 16 与 HarmonyOS 7 共享同一裸内核 SHA-256 `17f60ee4…`）。
- **核心文件：**
  - [tools/sm8650_port/build_sm8650_157_gki_cfi_image.py](../tools/sm8650_port/build_sm8650_157_gki_cfi_image.py)（`6.1.157` GKI + kCFI + BTF，并在 `--mode build` 中做全量 `vmlinux.symvers` 比对）
  - [tools/sm8650_port/verify_sm8650_kmi.py](../tools/sm8650_port/verify_sm8650_kmi.py)（仅校验 Binder + `dma_buf_*` CRC 子集与 9 项结构体布局指标，不承诺整份 `vmlinux.symvers` 相同）
  - [tools/sm8650_port/kernel/waffle_ohos_157_gki_cfi.fragment](../tools/sm8650_port/kernel/waffle_ohos_157_gki_cfi.fragment)
  - [tools/sm8650_port/kernel/binder_token_store.c](../tools/sm8650_port/kernel/binder_token_store.c) / [binder_token_store.h](../tools/sm8650_port/kernel/binder_token_store.h)
  - [tools/sm8650_port/kernel/sm8650_ohos_kmi_safe.py](../tools/sm8650_port/kernel/sm8650_ohos_kmi_safe.py) 与 [sm8650_ohos_full_patcher.py](../tools/sm8650_port/kernel/sm8650_ohos_full_patcher.py)
  - [tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py)（混合原许可：`GPL-2.0`、`GPL-2.0-only`、`GPL-2.0-or-later`）
- **商业 HarmonyOS 6/7 在 Android GKI 6.1 上必需的 6 项内核能力：**
  1. **零 KMI 旁路表 `access_tokenid` + `BINDER_SENDER_INFO`：** 用外部哈希表（`binder_token_store.c`）存任务 token，绝不向 `struct task_struct` 或 `struct binder_proc` 加字段。
  2. **`init_pid_ns` 内 `TF_ONE_WAY` 传递 `sender_pid`：** 商业 `RenderService` 以 `TF_ONE_WAY` 发 `CommitTransaction` 与 `RegisterApplicationAgent` 并校验 `GetCallingPid()`；原厂 Android 置 `0` 会直接打断所有卡片、三方渲染与 `RSAnimation` 回调。
  3. **`timerfd` 支持 `CLOCK_POWEROFF_ALARM (12)`：** HarmonyOS `time_service` 硬依赖。
  4. **OPLUS `memory.swapd_*` → 华为 `memory.zswapd_*` cgroup 别名：** 否则 `SA:1909`（`memmgrservice`）无法向 `samgr` 注册，触发全系统 `1.21 s` 同步卡死。
  5. **WALT `uclamp` QoS/RTG 桥接（`hoa_qos_uclamp.c`）：** 在不动 `sched.h` 的前提下承接 `sched_qos_ctrl` / `sched_rtg_ctrl`。
  6. **保留内核 CodeSign / XPM / `fs-verity`：** 开启 `CONFIG_SECURITY_CODE_SIGN=y`、`CONFIG_SECURITY_XPM=y`、`fs-verity`，同时维持 `CFI_CLANG=y` + `BTF=y` 确保原厂 `vendor_boot`/`vendor_dlkm`/`system_dlkm` `.ko` 正常加载。
- **严禁事项（NEVER-DO）：**
  - **严禁**修改 GKI 受保护头文件结构体（`mm_types.h`、`page-flags.h`、`fs.h`、`sched.h`、`lsm_hook_defs.h`、`cgroup.h`）。
  - **严禁**篡改 `tools/sm8650_port/kernel/` 中既有 GPL 许可头或嵌入模板许可。
  - **严禁**在 vendor 模块加载完毕前强制切 `walt` 调速器（须开机后施加，防 `900E`）。

---

## 2. 双系统、HarmonyBoot、AVB 2.0、分区与存储（`dualboot` / `storage`）

- **状态：** `已验证`（`[repo]` + `[device]`，`v42r2`–`v43r28`）。首次置备（`v42`）**具破坏性**；置备后日常 `HBO1` 切换为非破坏性。
- **核心文件：**
  - PID-1 分发器与 OLED 引导器：[hb_v42_select.c](../tools/sm8650_port/harmonyboot/hb_v42_select.c)、[hb_main.c](../tools/sm8650_port/harmonyboot/hb_main.c)、[hb_display.c](../tools/sm8650_port/harmonyboot/hb_display.c)、[hb_input.c](../tools/sm8650_port/harmonyboot/hb_input.c)、[hb_switch.c](../tools/sm8650_port/harmonyboot/hb_switch.c)、[hb_oneshot.h](../tools/sm8650_port/harmonyboot/hb_oneshot.h)
  - 镜像打包与 AVB 2.0 封装：[build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py)、[build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py)
  - 伴侣切换与安全重启：[tools/sm8650_port/harmony_switch/](../tools/sm8650_port/harmony_switch/)、[hoa_reboot_os.sh](../tools/sm8650_port/hmos7/hoa_reboot_os.sh)
  - 分区 / F2FS / EROFS 回环：[build_gpt_maint.py](../tools/sm8650_port/dualboot/build_gpt_maint.py)、[hb_gpt_split.c](../tools/sm8650_port/dualboot/hb_gpt_split.c)、[hmos_data_meta.c](../tools/sm8650_port/dualboot/hmos_data_meta.c)、[hmos7_loop.c](../tools/sm8650_port/hmos7/hmos7_loop.c)
- **关键契约与预算：**
  - **一加 12 引导头命令行 `< 220 B` 硬预算：** ARM64 `COMMAND_LINE_SIZE = 2048`。引导头达 `226 B` 时，ABL 追加的尾部 `rootwait ro init=/init` 会被截成 `init=/i`，触发 `hb_v42_select.c` `conflict`。须用短键 `sn=<16位>`（总计 `216 B`）替代 `ohos.boot.sn=`（`226 B`）。HMOS 7 `/system/bin/init::LoadParamFromCmdLine()` 识别 `sn=`（`0xbcb48 → 0x8b570`）并锁死 `ctx.sn_already_set=1`；且因 `MountBasicFs()` 会先挂载全新 `proc`，`exec` 前 bind-mount `/proc/cmdline` 无效。
  - **AVB 2.0 完整 `192 MiB`（`201,326,592 B`）封装：** 原厂 `boot_b` 在 `35,909,632` 处放 `AVB0`、末尾 64 字节放 `AVBf`。刷写较短原始镜像会残留旧 `AVBf` 导致 ABL `ERROR_INVALID_METADATA`。必须用 `pack_flashable_avb_boot()` 打满 `201,326,592 B`，保留原厂 `AvbPropertyDescriptor` 并清零 `AVB0` 与 `AVBf` 间隙。
  - **软重启白名单：** 一加 12 软重启设置 `androidboot.mode = "reboot"`，`hb_v42_select.c` 同时放行 `"normal"` 与 `"reboot"`（仍绕过 `recovery`/`charger`/`ffbm`/非 `_b`/未解锁/`enforcing=0`）。
  - **F2FS `hmos_data`（`sda15`，`80 GiB`）：** 由 Android 16 `make_f2fs 1.16.0` 创建（`extra_attr,quota,project_quota,compression`，`i_extra_isize=48`）。以 `usrquota,grpquota,prjquota` 读写挂载，建内存态软链 `/dev/block/by-name/userdata → sda15` 满足 `quotactl`，用 `hmos7_loop --protect` 对 `hmos7_ro` 设 `0700` + `FS_IMMUTABLE_FL`，挂 4 路 RO EROFS loop（`/dev/loop10..13`）后 `mount --move /mnt/hmos_data /root/data`。
  - **Linux 6.1 EROFS 跨块内联软链恢复：** `build_v43.py` 负责恢复 `/root/{lib,bin,etc,...}` 软链并修正 `ld-musl-namespace-aarch64.ini` 搜索顺序。
- **严禁事项（NEVER-DO）：**
  - **严禁**把首次置备写成“无损”（会缩小并清空 `sda14` Android `userdata` 并执行 `fastboot erase metadata`）。
  - **严禁**对 `sda15` 运行鸿蒙旧版 2022 `fsck.f2fs 1.15.0`（误判 `i_extra_isize=48` 为 `36` → 目录损坏）。
  - **严禁**让一加 12 `prod_menu` 引导头命令行达到 `>= 220 B`（`tests/test_harmonyboot_v43.py` 已加断言）。
  - **严禁**跨启动保留未消费的 `HBO1` 令牌（`hb_switch` 必须在交接前校验 CRC32 并原子 `unlink()`）。

---

## 3. SELinux Enforcing 与运行时 CIL 策略（`selinux`）

- **状态：** `已验证`（`[repo]` 守卫 + `[device]` Android 16 与 HarmonyOS 7 两端 `Enforcing=1` 分别记录于 `v43r15`–`v43r28`）。
- **核心文件：**
  - 最小 HMOS 7 CIL 覆盖：[v43_hmos7_sm8650.cil](../tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil)
  - 策略就绪门控与双 SHA-256 触发：[build_v40.py](../tools/sm8650_port/dualboot/build_v40.py)、[build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py)
  - 打包期与 PID-1 守卫：[build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py)、[build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py)、[hb_v42_select.c](../tools/sm8650_port/harmonyboot/hb_v42_select.c)
- **关键机制：**
  1. **策略就绪门控（`v40r6`）：** 实时 `/system/bin/secilc` 耗时约 `1,159.94 ms`（远慢于预编译 `policy.31` 的 ~60 ms）。用固定 `sleep 1` 抢跑启动 `androidd` 会在 `security_load_policy()` 完成前撞上 `ksu_lsm_hook_exit`（`NULL + 0x248` Oops → 高通 `900E`）。必须门控至 `/sys/fs/selinux/enforce == 1` 且 `/proc/1/root/dev/__parameters__` 就绪（最长 20 s）。
  2. **开发者模式双 SHA-256 陷阱（`v43r15`）：** 当 `/proc/dsmm/developer` 为 `true`（`developer_mode=1`）时，`libload_policy.z.so` 改为校验 `prebuild_sepolicy.system_developer.cil.sha256`。必须令**两份** `.sha256` 同时失配，才能确保 `secilc` 加载 `v43_hmos7_sm8650.cil`。
  3. **禁止对 `/vendor/etc` 用 `overlayfs`（`v41r16`）：** `overlayfs` 会令 `/vendor/etc/audio/*.xml` 落为错误 `rootfs` 标签，导致 `audio_server` 阻塞并诱发 `com.ohos.sceneboard` 在 `~134.5 s` `THREAD_BLOCK_6S` 复位。仅把 `<= 32 KiB` 小文件拷入带正确标签的 ext4 `ram_xattr`，`> 32 KiB` 大文件直接 RO bind-mount 原 EROFS。
  4. **最小化 CIL 域：** 将 GPU/HAL 归入 `hoa_sm8650_gpu_domain`，仅授必要 `allow`/`allowx`（如 `dev_binder_file_40` `0x6200..0x62ff`、`audio_host`、`vibrator_host -> dev_input_file`）及针对 `/dev/socket/logdw` 的受限 `dontaudit`。
- **严禁事项（NEVER-DO）：**
  - **严禁**在 `prod` 或 `diag` 命令行加 `enforcing=0` / `selinux=0`。
  - **严禁**用固定 `sleep` 与 `secilc` 同步。
  - **严禁**把 `diag` 专属 CIL 规则混入 `prod` 镜像。

---

## 4. 显示、120 Hz、10-bit HDR 与 DisplayEngine（`display` / `hdr`）

- **状态：** `已验证`（`[device]` `v43r20`–`v43r27`：`1440×3168` 560 DPI、10-bit 硬件 HDR 与每图层 SDR 压暗、DisplayEngine 色彩/色温/护眼、`tcs3720` 自动亮度、4 秒 `hitrace` `453` 帧 `p99 = 8.49 ms`）。**未验证：** 长时间温控压测、户外 HBM 上限微调、通话贴耳息屏。
- **核心文件：**
  - 60 符号合成器 VDI + 硬件 HDR 桥接：[hmos7_composer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_composer_vdi_hybris.c)
  - Gralloc / Buffer VDI 桥接：[hmos7_buffer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_buffer_vdi_hybris.c)
  - DisplayEngine V1.1 零 CFI HDI：[display_engine_wrapper_service_v11.cpp](../tools/sm8650_port/hmos7/display_engine_wrapper_service_v11.cpp)（`build_displayengine11.sh`）
  - VSync 桩：[chipset_vsync_stub.c](../tools/sm8650_port/hmos7/chipset_vsync_stub.c)
  - 内存态 HMOS 7 XML 修补器：[gen_sm8650_display_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_display_cfg.sh)
- **关键契约与深坑：**
  1. **直接修补 HMOS 7 自身 `/sys_prod/etc/` XML（严禁直接套用 HMOS 6 `hgm_policy_config.xml`）：** 套用 HMOS 6 XML 会静默丢掉 9 套 HMOS 7 刷新率策略（`17, 18, 24-28`）、`com_toutiao_kmp` 与 `oh_flutter_`。`gen_sm8650_display_cfg.sh` 在保留全套 HMOS 7 策略的同时，设置一加 12 `560 DPI`、居中单挖孔（`680 30 80 80`）、关闭麒麟 LTPO TE-sync（`switch="0"`）并锁定 120 Hz 策略（防止 Pixelworks Iris7 + QTI HWC3 反复 `60↔90↔120 Hz` `SetActiveConfig` 抖动，同时保留 60 Hz 标准模式 `id="1"`）。
  2. **端到端 10-bit HDR + DisplayEngine 矩阵叠加：** `hmos7_composer_vdi_hybris.c` 经 `libhybris-common` 解析 Bionic `HWC2::impl::Display`（`getHdrCapabilities`、`setColorTransform`），支持双刻度 `SetDisplayBacklight`（8-bit SDR `0..255` 与 HMOS 7 16-bit HDR `0..65535` → `panel0-backlight`），并导出进程内钩子 `HoaComposerSetXccMatrix`（`FEATURE_XCC=4`，与 HDR 的 SDR 压暗系数相乘合成）与 `HoaComposerSetColorModeEnhance`（`FEATURE_GMP=3`）给 `display_engine_wrapper_service_v11.cpp`（`FEATURE_PANEL_INFO=14` 返回 `436 B` `DisplayEnginePanelInfo`）。
  3. **背光节点坑（一加 12）：** `actual_brightness` 恒返回 `0`，真实背光在 `panel0-backlight/brightness`。
  4. **DMA-BUF 泄漏坑（`v43r27`）：** `hmos7_buffer_vdi_hybris.c` 客户端 `proxy_free_mem()`（`!inner` 分支）必须完整 `munmap()`、关闭 `mh->fd` 及 `mh->reserve[0..reserveFds-1]` 并 `free(mh)`，否则日常滑动即泄漏至 `9.46 GB`。
  5. **DRM 物理连接器选择（`step4r1`）：** 一加 12 将 `Virtual-1`/`Virtual-2` 排在物理 `DSI-1`（`DRM_MODE_CONNECTOR_DSI`、`crtc_id=215`）之前；严禁硬编码取第 0 个 connector。
- **跨机型移植核对：** 重测目标屏 DPI、挖孔 SVG 坐标、背光最大刻度、独显芯片固件路径（`odm`）及 DRM 物理连接器与 CRTC。

---

## 5. GPU：Adreno 750 Vulkan 1.3、OpenCL 3.0 与 EGL（`gpu`）

- **状态：** `已验证`（`[device]` `v43r20`–`v43r27`：Vulkan 1.3、OpenCL 3.0、EGL 经 `libhybris`、持久化 `VkPipelineCache`、天气 3D 10/10 冷启、OUC 视频检查零崩溃）。**未验证：** 广泛三方 3D/大型游戏矩阵。
- **核心文件：**
  - [tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c)
  - [tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c)
  - [tools/sm8650_port/hmos6_waffle/hmos6_hybris_env.c](../tools/sm8650_port/hmos6_waffle/hmos6_hybris_env.c)
  - [tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py](../tools/sm8650_port/hmos6_waffle/patch_hmos6_hybris_display.py)
- **关键契约与深坑：**
  1. **`VK_OHOS_* ↔ VK_ANDROID_*` ICD 桥接：** 精确映射 OHOS Surface/外部内存扩展与 `HBM_USE_*` 标志位到高通 Adreno `vulkan.pineapple.so` / `libEGL_adreno.so`。
  2. **强制 `-Wl,-z,nodelete`（`DF_1_NODELETE`）：** 原厂 `vulkan.hvgr_v200.so` 带 `FLAGS_1 = 0x9`（`DF_1_NODELETE`）。漏加会导致天气/OUC 中 `ohos_lume` 探测后 `dlclose()` 卸载仍被引用的代码页 → `SEGV_MAPERR`。
  3. **静默 Bionic `liblog`：** 通过 `__android_log_set_minimum_priority(ANDROID_LOG_SILENT)` 根治每帧 40–80 次 `/dev/socket/logdw` 审计风暴。
  4. **持久化 `VkPipelineCache`：** 消除 3D 应用冷启着色器编译卡顿。
- **严禁事项（NEVER-DO）：**
  - **严禁**发布未在 `readelf -d` 中确认 `DF_1_NODELETE` 的 Vulkan/EGL 替换库。
  - **严禁**遗漏 `proxy_free_mem()` 的 `reserveFds` 回收。

---

## 6. 性能：RT 合成链、Perfgenius、QoS/RTG、Cpuset 与内存（`performance`）

- **状态：** `已验证`（`[device]` `v43r27`：4 秒重负载 `hitrace` `453` 活跃 `crtc_commit:215` 帧，中位 `8.29 ms`、p95 `8.39 ms`、**p99 `8.49 ms`**、`0` 帧 `> 16.67 ms`；`RSUniRenderThre` 尖峰 `94.07 → 11.57 ms`；`IonTotalUsed` `9.46 GB → ~170 MB`；`kauditd` `4,601 → 0`）。**未验证：** 长时间续航与温控烤机。
- **核心文件：**
  - RT 合成链与 DRM 内核线程绑核守护：[hoa_rt_tune.c](../tools/sm8650_port/hmos7/hoa_rt_tune.c)
  - SM8650 `cpuset` / `cpuctl` / `uclamp` 锁定脚本：[tune_sm8650_perf.sh](../tools/sm8650_port/hmos7/tune_sm8650_perf.sh)
  - Perfgenius V1.0 零 CFI HDI（`socperf`）：[perfgenius_service_v10.cpp](../tools/sm8650_port/hmos7/perfgenius_service_v10.cpp)（`build_perfgenius10.sh`）
  - 后台空转清理：[gen_sm8650_bg_fixes.sh](../tools/sm8650_port/hmos7/gen_sm8650_bg_fixes.sh)
- **关键契约与深坑：**
  1. **Binder PI 引发的 RT 优先级反转（`hoa_rt_tune.c`）：** `render_service`（`CompThread_*`、`PresentFence_*`）处于 `nice=0` 时，Binder 优先级继承会把 `composer_host`（RT 98）和 QTI Composer3（RT 97）拉回 `nice=0` 造成 12–62 ms 饥饿；同时内核 `crtc_commit:215` 约 80% 落在小核 `0-1`。`hoa_rt_tune.c` 将合成/触控链提至 `SCHED_FIFO 97/98`，并将 `crtc_commit:*`/`crtc_event:*` 绑至 Gold+Prime `2-4,7`。
  2. **麒麟 `SceneCust` 覆写 `cpuset`（`tune_sm8650_perf.sh`）：** 原厂 `libtag_sched_plugin::SceneCust` 会不断将 `cpuset.cpus` 改回麒麟 9000S 掩码（`1-3`、`0-3`、`2-3`、`0-7`），令后台进程挤占 SM8650 Gold 核 `2-3`。必须把 SM8650 掩码（渲染 `2-4,7`、后台 `0-1,5-6`）锁为 **`0444 root:root`** 防覆写。
  3. **SM8650 `Perfgenius` `resId` → sysfs 映射（`perfgenius_service_v10.cpp`，常驻 FD + 变更跳写 `< 15 us`）：**
     - `1000/1001`（小核）→ `policy0`（A520 `cpu0-1`）
     - `1002/1003`（中核）→ `policy2`（A720 `cpu2-4`）+ `policy5`（A720 `cpu5-6`）
     - `1004/1005`（超大核）→ `policy7`（X4 `cpu7`）
     - `1020/1021`（GPU）→ `kgsl-3d0/min_pwrlevel` + `kgsl-3d0/devfreq/{min,max}_freq`
     - `1022`（DDR）→ `bus_dcvs/DDR/boost_freq`；`1024`（L3C）→ `bus_dcvs/L3` + `LLCC/boost_freq`；`1030`（`ipa_power`）→ GPU+DDR+LLCC 联动
     - `4001..4011`（`foreground`/`top-app`/`graphic`/`boost`）→ `/dev/cpuctl/.../cpu.uclamp.min`
  4. **消除 `/dev/dubai` XPower 空转：** `gen_sm8650_bg_fixes.sh` 从 `plugin_bundle_ext.json` 剔除 `"xpowerservice"` 并关闭 `XPower` 插件。
- **跨机型移植核对：** SM8650 为 `2+3+2+1`（`policy0/2/5/7`）；移植其他骁龙芯片（如 8 Gen 2 `1+2+2+3`、8 Elite `2+6`）必须重配核掩码与 `bus_dcvs` 节点。

---

## 7. 相机（Spectra ISP 四摄）与硬件视频编解码（Iris3 V4L2）（`camera` / `video`）

- **状态：** `已验证`（`[device]` `v43r7`、`v43r19`–`v43r26`：四摄 Spectra ISP、后置三摄平滑变焦 `0.6x/1x/3.5x–10x`、正立 `3072×4096` 后摄拍照、镜像前摄 `lcam002`、预闪/手电筒、Iris3 `1080p30` SDR HEVC MP4 录制与图库回放、浏览器在线视频零崩溃）。**未验证：** 更高帧率、其他未测编码、4K HDR 解码色彩映射、控制中心录屏端到端、暗光闪光灯微调。
- **核心文件：**
  - 相机 HDI + Halium AIDL 桥接：[camera_host_v1.cpp](../tools/sm8650_port/hmos7/camera_host_v1.cpp)（`build_camera10.sh`）、[hoa_camera_bridge.c](../tools/sm8650_port/hmos7/hoa_camera_bridge.c)、[camera_bridge_proto.h](../tools/sm8650_port/hmos7/camera_bridge_proto.h)、[hoa_jpeg_enc.h](../tools/sm8650_port/hmos7/hoa_jpeg_enc.h)、[gen_sm8650_camera_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_camera_cfg.sh)
  - Iris3 OMX/V4L2 编解码：[hmos7_omx_vidc.c](../tools/sm8650_port/hmos7/hmos7_omx_vidc.c)（`build_omx_vidc.sh`）
- **关键契约与深坑：**
  1. **相机跨系统零拷贝架构：** `hoa_camera_bridge` 运行于 Halium `[vendor]` 链接器命名空间，动态 `dlopen` `libbinder_ndk.so` + `libnativewindow.so`（零 FMQ / 零 Java Cameraserver），连接 `android.hardware.camera.provider.ICameraProvider/vendor_qti/0`，实现 `HIDL_DEVICE_3_5` `requestStreamBuffers`/`returnStreamBuffers`，通过 `@hoa_camera_bridge`（`SCM_RIGHTS` + `SO_PEERCRED` 校验 `uid 0` / `camera_host uid 3028`）共享 4 槽 `memfd` 环形缓冲交付 NV21。
  2. **`HDRVivid` / `P010` 录像失败坑（`v43r19`）：** 原厂 ALN-AL00 `CameraProfiles.json` 开启 `"isSupportHDRVividFunction": true` 并声明 10-bit `YCBCR_P010`（`format=2002`），导致切录像报 `ValidateOutputProfile` 失败。须用 `gen_sm8650_camera_cfg.sh` 在内存态覆写为 SDR 配置。
  3. **Iris3 V4L2 强制 DMABUF：** `/dev/video32`（解码：AVC/HEVC/VP9/AV1 → NV12）与 `/dev/video33`（编码：NV12 → AVC/HEVC）必须用 `/dev/dma_heap/qcom,system`（回退 `/dev/dma_heap/system`）分配 `V4L2_MEMORY_DMABUF`。
  4. **Iris3 HEVC `CSD` 拆分（防绿屏）：** 高通 `msm_vidc`（`/dev/video33`）将 HEVC VPS/SPS/PPS 与首帧 IDR 合并且不标 `OMX_BUFFERFLAG_CODECCONFIG`，导致 `HevcParser` 写出空 `23 B` `hvcC`。必须用 `find_annexb_csd_len()` 拆出参数集并带 `OMX_BUFFERFLAG_CODECCONFIG` 送出（实测 `csd=80 B`、`avmuxer h265 extra data size:106`）。
  5. **Iris3 `VENUS_Y_SCANLINES` 16 px 绿条：** `VIDIOC_G_FMT` 返回可见高度 `1080`，而硬件 DMA 从 `ALIGN(1080, 32) = 1088` 读 UV 平面（差 8 行 UV = 16 px 色度错位）。必须设 `v4l2_in_scanlines = align_up(c->height, 32u)` 并以 `0x80` 填充 UV 间隙。
- **严禁事项（NEVER-DO）：**
  - **严禁**转储或打印原始相机像素（隐私不变量：仅打印脱敏数值统计）。
  - **严禁**在需要 DMABUF 的 SM8650 `msm_vidc` 路径上混用 `MMAP`/`USERPTR`。

---

## 8. 音频：AudioReach、双扬声器、麦克风与小艺（`audio`）

- **状态：** `已验证`（`[device]` `v43r16`–`v43r18`：双工回环 `+52.3 dB`、双 TFA9874 外放、WCD939x 麦克风 `+15.6 dB` 校准、录音机、小艺实时语音与长按电源键 5ch 独立识别通路）。**未验证：** 实体卡蜂窝通话语音通路、蓝牙 TWS / Type-C 耳机热切换边界。
- **核心文件：**
  - HMOS 7 Audio HDI 6.1 转发适配器：[audio_primary_vdi_7.c](../tools/sm8650_port/hmos7/audio_primary_vdi_7.c)、[audio_hal_compat.h](../tools/sm8650_port/hmos7/audio_hal_compat.h)
  - 路由/策略/并发 XML 生成器：[gen_sm8650_audio_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_audio_cfg.sh)
  - 基础音频桥接生成器（`generate_audio_base_v43_source()`）：[build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) 与 [tools/vm_lab/hal_v7b/audio_primary_vdi.c](../tools/vm_lab/hal_v7b/audio_primary_vdi.c)
- **关键 ABI 偏移（编译期 `_Static_assert` 锁死）：**
  1. **`IAudioRenderVdi`（`41` 槽，`0x000..0x140`）：** HMOS 7 在 **`0x078`** 插入 `SetVolumeWithRamp`，令 `GetVolume` 及之后所有虚槽整体偏移 **`+8 B`**（相对 HMOS 6 / 开源 OHOS）。
  2. **`AudioSampleAttributesVdi`（`0xa8 = 168 B`）：** 尾部 **`0x98`（`rawFormat`）/ `0x9c`（`rawSampleRate`）/ `0xa0`（`rawChannelLayout`）** 承载 5ch 交织 `micIn` 参数（16 kHz `3200 B = 20 ms`）；缺此三字段会导致长按电源键小艺出现 `99 ms`（5× 慢动作）`ovet time` 超时（`v43r18`）。
  3. **长按电源键小艺独立识别通路（`gen_sm8650_audio_cfg.sh`）：** 必须生成 `/vendor/etc/audio/audio_source_strategy.xml` 将 `SOURCE_TYPE_VOICE_RECOGNITION` 映射至 `primary_input_voice_recognition`（`AUDIO_INPUT_FLAG_VOICE_RECOGNITION`），并同步修补 `audio_policy_config.xml` 与 `audio_concurrency_config.xml`，使 `IsVoiceRecognitionIndependentRouteSupported()` 返回 `true`。
  4. **AudioReach 与 TLS：** PAL 桥接层需做 `s32le → s16le` 转换并保持 ARM64 musl TLS 预热跳板；在 [v43_hmos7_sm8650.cil](../tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil) 保留 `audio_host` `allowx`/ALSA 规则（`v43r16`）。

---

## 9. MPSS / 基带 / 5G QMI RIL 与硬件 GNSS（`mpss` / `ril` / `gnss`）

- **状态：** `部分验证`（`[device]` `v43r4`–`v43r5`、`v43r15`：`riladapter_host` V1.5 + `hoa_ril_bridge` 7 大 QMI 服务在线 `svc_mask=127`、无卡 5G NR `-94 dBm`；MPSS GNSS V2.0 室内 NMEA `$GPGSV` `max_svs=3`、`28.6 dB-Hz`、`fixes=0` 及 UTC 注入；Wi-Fi 定位/`msdp` 修复）。**未验证：** 实体 SIM 卡通话/短信/5G 数据（`rmnet_data0`）/VoLTE/VoNR IMS、户外 GNSS 3D 定位与移动导航。
- **核心文件：**
  - RIL V1.5 零 CFI HDI + QMI 桥接：[ril_hdi_service_v15.cpp](../tools/sm8650_port/hmos7/ril_hdi_service_v15.cpp)、[ril_hdi_driver_v15.cpp](../tools/sm8650_port/hmos7/ril_hdi_driver_v15.cpp)、[hoa_ril_bridge.c](../tools/sm8650_port/hmos7/hoa_ril_bridge.c)、[ril_bridge_proto.h](../tools/sm8650_port/hmos7/ril_bridge_proto.h)（`build_ril15.sh`）
  - GNSS V2.0 零 CFI HDI + Halium 桥接：[gnss_hdi_service_v2.cpp](../tools/sm8650_port/hmos7/gnss_hdi_service_v2.cpp)、[hoa_gnss_bridge.c](../tools/sm8650_port/hmos7/hoa_gnss_bridge.c)、[gnss_bridge_proto.h](../tools/sm8650_port/hmos7/gnss_bridge_proto.h)（`build_gnss20.sh`）
  - 安全停基带重启助手：[hoa_reboot_os.sh](../tools/sm8650_port/hmos7/hoa_reboot_os.sh)
- **关键契约与深坑：**
  1. **HMOS 7 `V1_5::IRil` 虚表扩展：** 总对齐 **`1288 B`**，相比开源头文件新增 5 个华为 `EmcRescue` 虚槽（**槽位 `135..139`**，如 `EnableEmcRescue`）。
  2. **MPSS 活跃态重启触发 `900E`（`v43r4`、`v43r15`–`v43r27`）：** 在高通基带 `remoteproc-mss`（`remoteproc3`）运行中直接重启进 Bootloader 易触发 `900E` crashdump。`hoa_reboot_os.sh` 在重启前先优雅停止基带（`write /sys/class/remoteproc/remoteproc3/state stop` + `sleep 1`）并 `umount /data`。
  3. **GNSS GRS 路由：** `build_v43.py` 打包仓外只读提取的 `grs_app_global_route_config.json`，`hoa_gnss_bridge` 经 `@hoa_gnss_bridge` 对接 `android.hardware.gnss.IGnss/default`。
- **严禁事项（NEVER-DO）：**
  - **严禁**向 `/sys/class/remoteproc/remoteproc*/recovery` 写入 `disabled`（`v43r4` 高危）。
  - **严禁**把无卡 `-94 dBm` 或室内 `fixes=0` NMEA 写成已验证 SIM 通话/5G 数据/3D GPS 导航。

---

## 10. ADSP / QSH 传感器、灯效、马达、电池与温控（`adsp` / `sensors` / `power` / `thermal`）

- **状态：** `已验证`（`[device]` `v43`–`v43r23`：ADSP QSH 20 路传感器 `SENSOR_PROBE_PASS`、`tcs3720` 自动亮度、Light V1.0 3 路灯效、PM8550B 130 Hz 线性马达、SuperVOOC 遥测 V2.0、11+ 分钟零温控误关机）。**未验证：** 拿起亮屏/翻转静音/通话贴耳手势、100W 快充实测功率曲线、8 小时拔线深睡耗电。
- **核心文件：**
  - ADSP QSH 传感器 VDI：[sensor_vdi_sm8650.cpp](../tools/sm8650_port/hmos7/sensor_vdi_sm8650.cpp)（`build_sensor31.sh`）
  - Light V1.0 HDI：[light_service_v10.cpp](../tools/sm8650_port/hmos7/light_service_v10.cpp)（`build_light10.sh`）
  - 电池 V2.0 与 OPLUS SuperVOOC BMS：[battery_service_v2.cpp](../tools/sm8650_port/hmos7/battery_service_v2.cpp)（`build_battery20.sh`）、[bms_oplus_chg.c](../tools/sm8650_port/hmos7/bms_oplus_chg.c)、[oplus_chg_telemetry.h](../tools/sm8650_port/hmos7/oplus_chg_telemetry.h)
  - 温控热区映射：[gen_sm8650_thermal_xml.sh](../tools/sm8650_port/hmos7/gen_sm8650_thermal_xml.sh)
  - 线性马达参考：[vibrator_hmos6_qcom_lra.cpp](../tools/sm8650_port/hmos6_waffle/vibrator_hmos6_qcom_lra.cpp)
- **关键契约与深坑：**
  1. **HMOS 7 传感器 ABI（`sensor_vdi_sm8650.cpp`，22 条 `static_assert`）：**
     - `sizeof(HdfSensorInformationVdi) == 0xa0`（`160 B`：`sensorName @ 0x00`、`vendorName @ 0x18`、`firmwareVersion @ 0x30`）
     - `sizeof(HdfSensorEventsVdi) == 0x50`（`80 B`：`+0x04` 新增 `sensorTypeId`，`deviceSensorInfo @ +0x08`）
     - 将一加屏下光感（`qti.sensor.high_pwm_rgb`，厂商类型 **`33171070`**）映射为 `HDF_SENSOR_TYPE_AMBIENT_LIGHT`。
     - 启动 `t=0` 即调用 `PopulateStaticCatalogLocked()`，解决 ADSP `sscrpcd` 尚未就绪导致的自动亮度竞态。
  2. **早启 `46.46 s` 温控急关机坑（`v43r15`）：** 在 `vendor_dlkm` 建好 `battery`/`shell_*` 热区前生成 `thermal_hdi_config.xml` 会回退到 `thermal_zone11`（`cpu-1-0-0`，开机瞬峰 `90.7 °C`）与 BCL 电流区（`*-bcl-*`/`*-ibat-*`）。`gen_sm8650_thermal_xml.sh` 过滤 CPU die、BCL/IBAT/VBAT、未初始化 `-273000 mC`、禁用 `shell_*`（`0 mC`）及 `> 95 °C` 读数，映射到真实 PCB/DDR/电池热区。
  3. **OPLUS BMS 插件（`bms_oplus_chg.c`）：** 由原版零 CFI `libbattery_extra_interface_service_1.0.z.so` 通过 `dlopen("libbms_hidl_interface.so")` 加载；读取 `/sys/class/power_supply` 与 `/sys/class/oplus_chg`，使用 musl `__errno_location()`。
  4. **PM8550B 130 Hz 线性马达：** 在 `IsVibratorRunning()` 中实现截止时间归零（适配 `VibrationPriorityManager`），并保持 `v43_hmos7_sm8650.cil` 中 `vibrator_host -> dev_input_file` 规则。
  5. **Light V1.0：** 对齐 `liblight_stub_1.0.z.so` 的 **`232/232/176 B`** 虚表并导出 `LightInterfaceImplGetInstance`。

---

## 11. 连接与外设：Wi-Fi 7、蓝牙 5.4、NFC 与红外（`connectivity`）

- **状态：**
  - **Wi-Fi 7（`WCN7850` `wlan0`）：** `已验证`（`[device]` `v42r2`、`v43r2`–`r8`：扫描、连网、休眠唤醒重连）。**未验证：** 热点 AP、Wi-Fi↔5G 切换。
  - **蓝牙 5.4（`WCN7850`）：** `部分验证`（`[device]` `v43r6`、`v43r15`：`STATE_BLE_ON`、被动 BLE 扫描 `330`/`242` 条广播、无耳机下零 CFI `a2dp_host` 探针）。**未验证：** 经典蓝牙配对、实连 TWS 耳机 A2DP/AVRCP/HFP 播放与通话。
  - **NFC（`NXP SN220`）与红外：** `部分验证`（仅 `v43r15` `diag` 探针：NCI `CORE_RESET_RSP 40:00:01` 与红外 `20000..60000 Hz`）。**未验证：** 实体 NFC 刷卡/HCE、真实家电控制。
- **核心文件：**
  - 蓝牙 HCI 与 A2DP：[bt_hci_service_v1.cpp](../tools/sm8650_port/hmos7/bt_hci_service_v1.cpp)、[bt_hci_driver_v1.cpp](../tools/sm8650_port/hmos7/bt_hci_driver_v1.cpp)、[hoa_bt_bridge.c](../tools/sm8650_port/hmos7/hoa_bt_bridge.c)、[bt_bridge_proto.h](../tools/sm8650_port/hmos7/bt_bridge_proto.h)（`build_bt10.sh`、`build_a2dp_audio.sh`）
  - NFC V1.1：[nfc_hdi_service_v11.cpp](../tools/sm8650_port/hmos7/nfc_hdi_service_v11.cpp)、[nfc_hdi_driver_v11.cpp](../tools/sm8650_port/hmos7/nfc_hdi_driver_v11.cpp)（`build_nfc11.sh`）
  - 红外 ConsumerIR V1.0：[consumerir_hdi_service_v10.cpp](../tools/sm8650_port/hmos7/consumerir_hdi_service_v10.cpp)（`build_consumerir10.sh`）
- **关键契约与深坑：**
  1. **蓝牙 `HciInitHal()` 看门狗竞态（`bt_hci_service_v1.cpp`）：** `Init(callbackObj)` 必须立即返回 `HDF_SUCCESS`（严禁阻塞在 WCN7850 固件下载上），随后在读线程**延迟至少 `120 ms`** 再回调 `OnInited(BtStatus)`，确保 `bluetooth_service::HciInitHal()` 先布防看门狗。同时注册 IPC `DeathRecipient`，分离 `txMu_` 与 `mu_`，严禁持锁调用 `IHciCallback`。设 `vendor.setup_mpxx_dir_mode=success` 与 `a2dp_offload=false`。
  2. **NFC SN220 `/dev/nq-nci`（`nxp-nci.ko`，I2C `8-0028`）：** 电源 ioctl `NFC_SET_PWR = 0x4004E901`（`arg=0` 关、`1` NCI、`4` 复位脉冲）；采用标准 NXP 两段读（先读 3 字节头 `hdr`，若 `hdr[2] > 0` 再读负载，最大 `258 B`）与单帧原子写；虚表精确对齐 **`296/296/264/176 B`**。
  3. **红外 `/dev/oplus_consumer_ir`（`oplus_sensor_ir_core.ko`）：** `IR_IOCTL_GET_INF = 0xe501`（`int32_t`），`IR_IOCTL_SEND_PATTERN = 0xe502`（`{uint32_t carrier_freq; uint32_t count; int32_t pattern[];}`，`20000 <= freq <= 60000`、`1 <= count <= 0x40000`）；虚表精确对齐 **`216/216/176 B`**。

---

## 12. USB（`hdc` / MTP）、安全 / HUKS / UserIAM、指纹与应用生态（`usb` / `security` / `ecosystem`）

- **状态：**
  - **USB `hdc`（`0x12D1:0x5000`）：** `已验证`（`[device]` `v43r15`、`v43r19`、`v43r28`）。**USB MTP（`usbfn_mtp_ffs.cpp`）：** `未验证`（仅 `v43r9` 离线构建）。
  - **软件 HUKS / UserAuth V4.1 / PinAuth V3.0：** `部分验证`（`[device]` `v43`、`v43r15` 探针）。**未验证：** 跨重启 BFU→AFU 锁屏密码闭环。
  - **屏下光学指纹（Goodix UFF）与 ANCO / 卓易通：** `未适配`（见 [ROADMAP.md](../ROADMAP.md) 开放待办，非永久非目标）。
  - **AppGallery 在线下载：** `受限 / 阻塞`（外部华为 `TSMS`/`PAF` 云端硬件证明门禁；绕过为永久非目标）。
- **核心文件：**
  - USB 与 MTP：[init.waffle.usb.cfg](../tools/sm8650_port/hmos7/init.waffle.usb.cfg)、[usb_device_driver_sm8650.cpp](../tools/sm8650_port/hmos7/usb_device_driver_sm8650.cpp)、[usb_port_driver_sm8650.cpp](../tools/sm8650_port/hmos7/usb_port_driver_sm8650.cpp)、[usbfn_mtp_ffs.cpp](../tools/sm8650_port/hmos7/usbfn_mtp_ffs.cpp)（`build_usb21.sh`）
  - 软件 HUKS 与 UserIAM：[huks_ca_hdi_7.c](../tools/sm8650_port/hmos7/huks_ca_hdi_7.c)、[huks12.map](../tools/sm8650_port/hmos7/huks12.map)、[build_userauth41.sh](../tools/sm8650_port/hmos7/build_userauth41.sh)、[build_pinauth30.sh](../tools/sm8650_port/hmos7/build_pinauth30.sh)
  - 应用商店 / TEE 调研：[ADR-001-V11-APPGALLERY-COMPAT-RESEARCH.md](../research/vm-port/ADR-001-V11-APPGALLERY-COMPAT-RESEARCH.md)
- **关键契约与深坑：**
  1. **USB `hdcd` 开发者门禁与 `diag` UDC 隔离：** `hdcd` 启动依赖 `/proc/dsmm/developer` 返回 `true`（鸿蒙命令行传 `buildvariant=user developer_mode=1`）。`usb_device_driver_sm8650.cpp` 操作 `a600000.dwc3` ConfigFS/FunctionFS（`0x12D1:0x5000`、`serialnumber = ${ohos.boot.sn}`），且若检测到 `/config/usb_gadget/hoa_dbg/UDC` 处于占用状态（`diag` 模式），必须严格只读、绝不抢占 UDC。
  2. **软件 HUKS 1.2（`huks_ca_hdi_7.c`）：** 导出 HMOS 7 KEM 符号（`HuksHdiEncapsulate`/`HuksHdiDecapsulate`），将 RKC 文件属主规范为 `huks_server`（`3510:3510`），并对 `passthrough/indirect` 做递归绑定（`hmos7_loop --rbind`）。**安全边界：** 纯软件实现，不等价于硬件 TEE / 安全芯片。
  3. **后续 AI Agent 接力开放适配的起步锚点：**
     - **Goodix UFF 屏下指纹：** Halium 内已有原厂 `vendor.oplus.hardware.biometrics.fingerprint@2.1-service_uff`，需新建零 CFI `fingerprint_auth_host`（`IFingerprintAuthInterface` V2.0）+ `hoa_fp_bridge` + 在 `hmos7_composer_vdi_hybris.c` 对接屏幕 LHBM/Dimlayer。
     - **ANCO / 卓易通：** 原厂 `anco_spec` 依赖麒麟 Maleoon（`libGLES_v200.so` / `/dev/hvgr`）+ `/dev/ion` `gralloc.sdfnkos_rgm.so` 与独立容器根文件系统，需桥接至 Adreno 750 + `dma_heap`（严禁将闭源容器镜像提交入库）。
- **严禁事项（NEVER-DO）：**
  - **严禁**为 AppGallery 编写 MITM、证书伪造、他机密钥提取或 `TSMS`/`PAF` 绕过代码。
  - **严禁**让 `usb_device_driver_sm8650.cpp` 在 `hoa_dbg` 活跃时抢占 `a600000.dwc3`。

---

## 13. AI Agent 验证工作流与构建矩阵（`verification`）

### 步骤 1：每次相关改动后必跑的干净副本离线测试

```sh
# 1. HarmonyBoot C 单测（7/7 套件）+ hb_switch 宿主单测（10/10 用例）
make -C tools/sm8650_port/harmonyboot test

# 2. HarmonyBoot 与双系统核心 Python 单测（57 项；干净副本可跑通）
python3 -B -m unittest \
  tests.test_harmonyboot_core \
  tests.test_harmonyboot_usb_e2e \
  tests.test_harmonyboot_v42 \
  tests.test_harmonyboot_v43 \
  tests.test_hoa_reboot_os

# 3. 格式与行尾空格检查
git diff --check
```

- **全量 `python3 -B -m unittest discover -s tests` 说明：** 仅在带有被 `.gitignore` 忽略的历史 `artifacts/` 的维护者工作区通过（`698` 项、`5` 跳过）；在干净源码克隆下返回 `exit 1`（`632` 项：`11` 失败、`21` 错误、`3` 跳过）。切勿在干净副本宣称全量 `discover` 通过。

### 步骤 2：改动任何 HMOS 7 `.so` 前必做的 5 项二进制/ELF 审计

1. **零华为 Cross-DSO CFI：** 确认自编 `.z.so` 不含 `__cfi_slowpath` / `__cfi_check` 符号。
2. **虚表精确对齐：** 对照目标 HMOS 7 `*_stub_*.z.so` 核验 `_ZTV` / `_ZTC` 字节尺寸（`tools/sm8650_port/hmos7/build_*.sh` 已内建检查）。
3. **编译期 ABI 锁死：** 所有逆向结构体尺寸与偏移必须写入 `_Static_assert` / `static_assert`。
4. **卸载保护（`DF_1_NODELETE`）：** 对可能被 `dlclose()` 的图形/HAL 库核验 `-Wl,-z,nodelete`。
5. **命令行与 `Enforcing` 守卫：** 维持 `len(prod_menu_cmdline) < 220`、零 `enforcing=`/`selinux=`、生产包零 `hoa_debugd`。

### 步骤 3：子系统 → 构建入口速查表

| 子系统 | 构建入口（依赖仓外物料 —— 详见 [BUILD-SM8650-HMOS7.zh.md](BUILD-SM8650-HMOS7.zh.md)） |
|---|---|
| `6.1.157` 内核 | `tools/sm8650_port/build_sm8650_157_gki_cfi_image.py`、`kernel/sm8650_hmos6_codesign_xpm_patcher.py` |
| HarmonyBoot / `hb_switch` | `make -C tools/sm8650_port/harmonyboot clean all arm64 test` |
| DisplayEngine / Perfgenius | `hmos7/build_displayengine11.sh`、`hmos7/build_perfgenius10.sh` |
| 相机 / Iris3 OMX | `hmos7/build_camera10.sh`、`hmos7/build_omx_vidc.sh` |
| 传感器 / 灯效 | `hmos7/build_sensor31.sh`、`hmos7/build_light10.sh` |
| 蓝牙 / A2DP / GNSS / RIL | `hmos7/build_bt10.sh`、`hmos7/build_a2dp_audio.sh`、`hmos7/build_gnss20.sh`、`hmos7/build_ril15.sh` |
| 电池 / USB / NFC / 红外 | `hmos7/build_battery20.sh`、`hmos7/build_usb21.sh`、`hmos7/build_nfc11.sh`、`hmos7/build_consumerir10.sh` |
| 软件 PinAuth / UserAuth | `hmos7/build_pinauth30.sh`、`hmos7/build_userauth41.sh` |
| `v43` 双系统镜像打包与核验 | `python3 -B tools/sm8650_port/harmonyboot/build_v43.py --build` / `--verify` |
