# 架构与源码导航（`ARCHITECTURE.md`）

> **双路线边界说明（互不替代、不暗示任何安全例外）。** 本仓库包含前后两条独立演进的研究路线：
> 1. **当代 SM8650 裸机持久化双系统研究路线（`v42`–`v43`，见第 1 节与 [`README.zh.md`](README.zh.md) / [`README.md`](README.md)）：** 面向 **OnePlus 12（`CPH2581` / `waffle`，高通 SM8650）**，通过 `HarmonyBoot` 在同一份打补丁 Linux `6.1.157` GKI 内核上每次开机二选一启动原厂 Android 16 或 HarmonyOS 7 裸机 PID 1。**首次置备具破坏性**（重划 `sda` GPT、缩小并清空 Android `userdata`、擦除 `metadata`、新建 `80 GiB` F2FS `hmos_data`、替换 `boot_b`），详见 [`docs/BUILD-SM8650-HMOS7.zh.md`](docs/BUILD-SM8650-HMOS7.zh.md)。
> 2. **早期 Phase-1 “RAM Runtime”研究路线（见第 2 节与 [`todo.md`](todo.md)）：** 在 Android 在线、零刷写、零分区改动前提下用受控 RAM 运行用户态。文末 **`T16 = BLOCKED_MONITORING`** 与 **`P1 未实现/未验收`** 是该路线的历史门禁记录，**原样保留、不作废**；双系统路线不是 Phase-1 红线的例外，两条路线的证据口径绝不互相替代。

---

## 1. 当代 SM8650 裸机双系统架构（`v42`–`v43`）与源码导航

### 1.1 启动链与双系统隔离模型

```text
  [ boot_b: 192 MiB AVB 2.0 SHA256_RSA4096 (共享打补丁 Linux 6.1.157 GKI 内核 + initramfs) ]
                                            |
                                            v
                             PID 1: /sbin/hb_v42_select
               +----------------------------+----------------------------+
               |                                                         |
  prod_android 直启变体 / recovery /                          prod_menu (hoa.next=hb-v42,
  charger / ffbm / 非 _b / 未解锁 /                           已解锁 _b 槽 normal|reboot)
  enforcing=0|selinux=0 冲突                                             |
               |                                                         v
               |                                              /sbin/hb_v42_run
               |                                  1) 临时挂 sda15 消费并原子删除 HBO1 令牌
               |                                  2) 否则显示 5 秒 OLED 菜单（默认 Android）
               |                                     +----------+----------------+
               +------------------+------------------+                           |
                                  |（默认 5 秒或选 Android）             （手选鸿蒙或 HBO1）
                                  v                                              v
                       原厂 Android 16 /init                   HarmonyOS 7 /system/bin/init (PID 1)
                       · 加密 sda14 (375.83 GiB)                · 4× RO EROFS loop (sda15/hmos7_ro/)
                       · SELinux Enforcing=1                    · 80 GiB F2FS sda15 -> /data (配额)
                                                                · SELinux Enforcing=1 + v43 CIL
                                                                · androidd / Halium 复用部分 Android HAL
```

### 1.2 核心组件分层

- **共享内核层（`tools/sm8650_port/kernel/`）：** 在 `OnePlusOSS/android_kernel_common_oneplus_sm8650` `6.1.157` 基线上，通过外部旁路表补齐 OpenHarmony `access_tokenid`、`BINDER_SENDER_INFO`、`TF_ONE_WAY` `sender_pid`、`CLOCK_POWEROFF_ALARM (12)`、`swapd_* -> zswapd_*`、WALT `uclamp` QoS/RTG 与 CodeSign / XPM / `fs-verity`，使一加 12 原厂 `.ko` 可在 `CFI_CLANG=y` + `BTF=y` 下加载。注意：[verify_sm8650_kmi.py](tools/sm8650_port/verify_sm8650_kmi.py) 仅校验 Binder/`dma_buf_*` CRC 子集与 9 项结构体布局；`6.1.157` 全量 `vmlinux.symvers` 比对位于 [build_sm8650_157_gki_cfi_image.py](tools/sm8650_port/build_sm8650_157_gki_cfi_image.py)。
- **引导与单次切换层（`tools/sm8650_port/harmonyboot/`、`harmony_switch/`）：**
  - `hb_v42_select.c`：PID 1 分发器，拒绝 `enforcing=0` / `selinux=0` 与非正常模式。
  - `harmonyboot`（8 模块 C11 DRM/KMS OLED 菜单与按键输入）与 `hb_switch.c` / `hb_oneshot.h`（`hmos_data` 上 `HBO1` 一次性启动前即焚令牌）。
  - `build_v43.py`（依赖 `build_v40.py` / `build_v41.py` / `build_v42.py` 复用中间件与仓外物料，详见 [`docs/BUILD-SM8650-HMOS7.zh.md`](docs/BUILD-SM8650-HMOS7.zh.md)）：生成严格隔离的 `prod_android`、`prod_menu`、`prod_menu_flash`（`192 MiB` AVB 2.0）与 `diag_hmos`。
- **SELinux Enforcing 与策略覆盖层（`tools/sm8650_port/dualboot/`）：**
  - [v43_hmos7_sm8650.cil](tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil) 提供 HarmonyOS 7 在 SM8650 上运行所需的最小强制策略规则；配合 `v40r6` 策略就绪门控与 `v43r15` 双 SHA-256 失配触发 `secilc` 实时编译。
- **HarmonyOS 7 开源 HAL / VDI / Bridge 层（`tools/sm8650_port/hmos7/`、`hmos6_waffle/`）：**
  - 图形与显示：`hmos7_buffer_vdi_hybris.c`、`hmos7_composer_vdi_hybris.c`、`hmos6_vulkan_adreno.c`、`hmos6_libhvgr_adreno.c`、`display_engine_wrapper_service_v11.cpp`、`perfgenius_service_v10.cpp`、`hoa_rt_tune.c`、`tune_sm8650_perf.sh`。
  - 音视频与相机：`audio_primary_vdi_7.c`、`hmos7_omx_vidc.c`、`camera_host_v1.cpp`、`hoa_camera_bridge.c`、`gen_sm8650_{audio,camera,display,thermal}_*.sh`。
  - 传感器、无线、蜂窝与外设：`sensor_vdi_sm8650.cpp`、`light_service_v10.cpp`、`bt_hci_service_v1.cpp`、`hoa_bt_bridge.c`、`gnss_hdi_service_v2.cpp`、`hoa_gnss_bridge.c`、`ril_hdi_service_v15.cpp`、`hoa_ril_bridge.c`、`nfc_hdi_service_v11.cpp`、`consumerir_hdi_service_v10.cpp`、`battery_service_v2.cpp`、`bms_oplus_chg.c`、`usb_{device,port}_driver_sm8650.cpp`、`usbfn_mtp_ffs.cpp`。
  - 软件认证与辅助：`huks_ca_hdi_7.c`、`build_userauth41.sh`、`build_pinauth30.sh`、`hmos7_loop.c`、`hoa_reboot_os.sh`、`hdf_default_v43.hcs`。

### 1.3 当代源码与文档快速导航

| 目录 / 文件 | 职责说明 |
|---|---|
| `tools/sm8650_port/kernel/` | `6.1.157` OpenHarmony + CodeSign/XPM 内核补丁脚本与 Kconfig 片段（保留各文件与模板原 `GPL-2.0` / `GPL-2.0-only` / `GPL-2.0-or-later` 许可） |
| `tools/sm8650_port/harmonyboot/` | `HarmonyBoot` 引导器、`hb_v42_select.c`、`hb_switch.c`、`build_v42.py`、`build_v43.py` |
| `tools/sm8650_port/dualboot/` | `v43_hmos7_sm8650.cil`、GPT/F2FS 工具（`hb_gpt_split.c`、`hmos_data_meta.c`）与 `v40`–`v41` 历史选择器与观察模块 |
| `tools/sm8650_port/hmos7/` | HarmonyOS 7 SM8650 开源 HAL/VDI/HDI/Bridge 源码与 16 个构建脚本（`build_*.sh`） |
| `tools/sm8650_port/hmos6_waffle/` | Adreno Vulkan/EGL 共享桥接与早期 HarmonyOS 6 适配源码 |
| `tools/sm8650_port/harmony_switch/` | Android 16（Java 17）与 HarmonyOS 7（ArkTS）`HBO1` 伴侣切换工程 |
| `tools/sm8650_port/debug/` | 离线引导镜像解析、防 900E 恢复辅助与远程控制脚本 |
| `docs/BUILD-SM8650-HMOS7.zh.md` / `.md` | 干净副本离线测试、仓外固定路径依赖清单与条件式构建顺序 |
| `docs/PORTING-PLAYBOOK.zh.md` / `.md` | `v42`–`v43` 排坑案例手册与 `repaired/` 旧 HMOS 6 文档边界对照 |
| `docs/AI-PORTING-GUIDE.zh.md` / `.md` | 面向 AI Agent 的按功能子系统移植速查库（ABI 偏移、症状路由器与严禁事项） |
| `repaired/` | 历史 HarmonyOS 6 纯 RAM 引导（`v19`–`v38`）9 篇排坑归档 |
| `research/` | 架构决策记录（`ADR-001`–`ADR-005`）、上游源码审计与脱敏基线证据 |

---

## 2. 早期 Phase-1 “RAM Runtime”历史目标架构（保留原记录）

**目标**：在 Android 正常在线、共享其 Linux 内核的前提下，用受控的 RAM Runtime 研究 ARM64 商业 HarmonyOS 6 用户态。不是刷机、不是替换启动链、不是把商业镜像写进分区。

### 目录职责（Phase-1 基线）

| 目录 | 职责 |
|---|---|
| `launcher/` | 设备端入口与第一段启动器；只负责把受控输入送进 RAM 并交接给 runtime |
| `runtime/` | 用户态运行时、RootFS/依赖装载、进程生命周期与协议实现 |
| `isolation/` | PID/mount/IPC/network/UTS namespace、cgroup 与权限边界 |
| `kernel-compat/` | 宿主内核能力差异、缺失接口与离线兼容清单，不修改内核 |
| `abi-analysis/` | 商业与公开样本的 ELF/ABI 清单、Schema 与静态分析结果 |
| `supervisor/` | 设备端独立看门狗、超时、资源限额、故障回收与证据包 |
| `graphics/` | 后续显示/输入接口设计；P1–P4 不接管 GPU |
| `tools/` | Mac 侧离线工具：提取、登记、预检、ELF 分析、流协议与测试辅助 |
| `tests/` | 合成 fixture 与单测；不得用商业文件替代开源冒烟样本 |
| `artifacts/` | 被 Git 忽略的本地产物与运行证据（`artifacts/<run-id>/`） |
| `research/` | 上游源码、固件来源、候选复核与脱敏证据 |
| `docs/` | 面向人的设计说明、审计记录与交接材料 |

空目录在对应任务第一次写文件时再创建，不预建空业务目录。

### 数据流（Phase-1 设计，不是已实现）

```text
Mac 离线工具
  → 有界流式协议（首字节前设限）
  → 设备端 launcher（RAM）
  → runtime（私有 mount / PID / IPC）
  → 最小 ARM64 ELF + 样本自己的解释器与依赖
  → supervisor 独立计时与回收
  → artifacts/<run-id>/ 证据包
```

### 硬性架构约束（Phase-1）

- 输入不得先落手机 UFS；实验文件系统必须 RAM-backed。
- 不借用宿主 `/dev/binder*`、AccessToken、HDF、GPU 或输入设备。
- 总内存硬上限 2 GiB；首轮冒烟 RAM RootFS ≤ 32 MiB、总硬限 ≤ 128 MiB。
- 监管与回收按本轮唯一句柄/进程树执行，禁止按名字批杀。
- 商业 ELF 默认不执行：`T15` 只做静态分析；经用户逐次明确授权的 lab-only 任务（R12）可在一次性、无网络/无宿主挂载/无手机的 ARM64 lab VM 中执行，证据只标 `LAB_ONLY_NOT_DEVICE_EVIDENCE`；真机运行时仍须 `T22/T23` 单独执行授权且 `P1` 通过。

Phase-1 RAM-Runtime 路线当前状态：P0 只读复查完成，P1 未实现/未验收，`T16` 已执行但结论为 `BLOCKED_MONITORING`，禁止该路线真机部署。详见 [`TASKS.md`](TASKS.md) 与 [`todo.md`](todo.md)。
