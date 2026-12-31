# SM8650 HarmonyOS 7 移植与排坑手册（`v42`–`v43` 实战案例）

<p>
  <a href="PORTING-PLAYBOOK.md">English</a> · <strong>简体中文</strong>
</p>

<p>
  <a href="../README.zh.md">首页（README）</a> ·
  <a href="BUILD-SM8650-HMOS7.zh.md">构建与离线验证</a> ·
  <a href="AI-PORTING-GUIDE.zh.md">AI 适配速查库</a> ·
  <a href="../repaired/README.md">旧 HMOS 6 排坑归档（<code>repaired/</code>）</a> ·
  <a href="../ARCHITECTURE.md">架构与导航</a> ·
  <a href="../SECURITY.md">安全声明</a> ·
  <a href="../SAFETY.md">安全红线</a>
</p>

本手册汇总了在 **OnePlus 12（`CPH2581` / `waffle`，高通 SM8650）** 上推进 **HarmonyOS 7 持久化双系统（`v40r5`–`v43r28`）** 时最具代表性的真机踩坑案例，供其他高通 Android 16+ 机型移植者复用排障思路。每条案例严格按四段组织：**症状 → 根因 → 代码位置 → 验证与局限**。

> **范围与证据口径说明**
> - **数值仅代表一加 12 实测结果。** 文中的具体数字（`226 B` → `216 B`、`p99 = 8.49 ms`、`1,159.94 ms`、`ALIGN(1080, 32) = 1088`、CPU 掩码 `2-4,7` 等）均来自 **OnePlus 12（`CPH2581` / `waffle`）**；可复用的是排查方法与机制，切勿假设参数无需重测即可直接套用于任意机型。
> - **严禁以旧代新（HMOS 6 ≠ HMOS 7 `v43`）。** [`repaired/`](../repaired/README.md) 下的 9 篇旧文档记录的是早期 **HarmonyOS 6（`6.0.0.108`）纯 RAM `fastboot boot`** 阶段（`v19`–`v38`）；第 2 节明确对照了哪些机制沿用、哪些已被 `v42`–`v43` 替代。
> - **本文不含刷机教程；离线验证请见构建指南。** 干净源码导出的离线测试命令、仓外依赖、权利与免责边界及首次置备破坏性警示见 [BUILD-SM8650-HMOS7.zh.md](BUILD-SM8650-HMOS7.zh.md)。

---

## 1. `v42`–`v43` 双系统与 HarmonyOS 7 核心排坑案例

### 案例 1（`v43r28`）：内核命令行 `226 B` 截断 ABL `init=/init` → `init=/i`、`216 B` 短键 `sn=` 与 `< 220 B` 预算

- **症状：**
  1. 在 `exec /system/bin/init` 之前 bind-mount 自定义 `/root/proc/cmdline` 无法覆盖 `ohos.boot.sn`。
  2. 改为在 `boot_hb_v43_prod_menu.img` 引导头写入长键 `ohos.boot.sn=<16B_SN>`（使引导头命令行达到 **`226 B`**）后，PID-1 `hb_v42_select` 触发 `conflict` 直接回落原厂 Android 16 `/init`。
- **根因：**
  1. 反汇编 HarmonyOS 7 `/system/bin/init` 证实：`MountBasicFs()`（`0x4b6fc`）在 `LoadParamFromCmdLine()`（`0x8a43c`）之前挂载全新 `proc`（`gid=3009,hidepid=2`），覆盖了 `exec` 前所有 procfs bind mount。`LoadParamFromCmdLine()` 仅顺序解析 `/proc/cmdline`（不读 `/proc/bootconfig`），同时识别 `ohos.boot.sn=` 与短键 **`sn=`**（表 `0xbcb48`/`0xbcb68` → `0x8b570`），首个命中即锁死 `ctx.sn_already_set=1`（`0x8a7ec`），早于 ABL 追加的 `oplusboot.serialno=`。
  2. Linux ARM64 命令行上限为 `COMMAND_LINE_SIZE = 2048`；当引导头命令行达 `226 B` 时，SM8650 ABL 追加的尾部 `rootwait ro init=/init` 在 `2048 B` 边界被截断为 **`init=/i`**，命中 `hb_v42_select.c` 的安全守卫（`!strncmp(t, "init=", 5) && strcmp(t, "init=/init")` → `conflict`）。
- **代码位置：**
  - 短键 `sn=<HOA_HMOS_SN>`（默认合成占位 `HOASM8650V430001`，使 `prod_menu` 命令行缩至 **`216 B`**）与打包期硬守卫 `len(cmd) < 220`：[build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py)（`HMOS_HW_ARGS`、`_pack_v43`）。
  - PID-1 冲突守卫：[hb_v42_select.c](../tools/sm8650_port/harmonyboot/hb_v42_select.c)（`choose()`）。
  - 离线回归断言 `len(PROD_ARGS['prod_menu']) < 220`：[tests/test_harmonyboot_v43.py](../tests/test_harmonyboot_v43.py)。
- **验证与局限：**
  - 已在 `v43r28` 持久化 `boot_b` 冷启经 `HBO1` 验证通过（`hdc list targets -v`、`bm get -u`、`Enforcing=1`），离线由 `tests.test_harmonyboot_v43` 覆盖。
  - **局限：** `< 220 B` 预算取决于一加 12 ABL 追加字节数；其他高通/OEM 机型的 Bootloader 追加长度不同，追加内核参数前必须在目标机实测完整 `/proc/cmdline` 字节数。

---

### 案例 2（`v42r2`）：AVB 2.0 尾元数据冲突（`ERROR_INVALID_METADATA`）与软重启 `androidboot.mode = "reboot"`

- **症状：**
  1. 将不含 AVB 尾的 `38.04 MiB`（`39,886,848 B`）`boot_hb_v42_prod_menu.img` 写入 `boot_b` 后，高通 ABL 报 **`ERROR_INVALID_METADATA`** 并回落 Fastboot。
  2. 封装为完整 `192 MiB` AVB 2.0 镜像后冷开机正常，但软重启会跳过 `HarmonyBoot` 菜单直接进入 Android 16。
- **根因：**
  1. 一加 12 原厂 `boot_b` 为 `192 MiB`（`201,326,592 B`），在偏移 `35,909,632` 存 `AVB0` 块、分区最末尾 64 字节存 `AVBf` 指针。写入较短镜像会覆写 `AVB0` 却在 `192 MiB - 64` 残留旧 `AVBf` 尾元数据，导致 `libavb` 解引用失效元数据。
  2. 一加 12 软重启在 `/proc/bootconfig` 中传递 `androidboot.mode = "reboot"`，而初版 `hb_v42_select.c` 仅放行 `"normal"`。
- **代码位置：**
  - 完整 `201,326,592 B` AVB 2.0 `SHA256_RSA4096` 封装与校验（`pack_flashable_avb_boot()`、`verify_avb_boot()`、`_extract_stock_boot_props()` 保留原厂 `AvbPropertyDescriptor` 并清零 `AVB0` 与 `AVBf` 间隙）：[build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py)（由 [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) 复用）。
  - 同时放行 `"normal"` 与 `"reboot"`（仍严格绕过 `recovery`/`charger`/`ffbm`/非 `_b`/未解锁/`enforcing=0`）：[hb_v42_select.c](../tools/sm8650_port/harmonyboot/hb_v42_select.c)（`choose()`）。
- **验证与局限：**
  - 离线通过 `verify_avb_boot()`（并与原厂 `boot_b.img` 真签名交叉校验）及 [tests/test_harmonyboot_v42.py](../tests/test_harmonyboot_v42.py)；真机通过 `v42r2`–`v43r28` 持久化 `boot_b` 冷启与软重启。
  - **局限：** 依赖已解锁 Bootloader（`orange` 状态）、本地仓外 `0600` RSA-4096 私钥与原厂 `boot_b` 备份；分区大小（`0xC000000` / `192 MiB`）与 `androidboot.mode` 取值因机型而异。

---

### 案例 3（`v40r5` → `v40r6` 及 `v43r15`）：SELinux 策略就绪竞态（`secilc` 实时编译 vs. `androidd` 抢跑）与开发者模式 SHA-256 陷阱

- **症状：**
  1. `v40r4` 中 `samgr` 在 `Enforcing=1` 下存活 `23.05 s` 后退出触发 `init` `ExecReboot`（原厂 `policy.31` 缺 `genfscon binder`，打开 `/dev/binder` 返 `EACCES`）。
  2. `v40r5` 通过内存态 bind-mount 向 `vendor_common.cil` 追加 4 条 `genfscon binder` 触发 `/system/bin/secilc` 实时编译，结果设备在 `10.276 s` 触发内核 Oops → **高通 `900E`**。
  3. 后续 `v43r15` 为拉起 `hdcd` 在命令行加入 `buildvariant=user developer_mode=1` 后，所有定制规则（`v43_hmos7_sm8650.cil`）静默失效。
- **根因：**
  1. 实时 `secilc` 编译耗时 **`1,159.94 ms`**（远长于预编译 `policy.31` 的约 `60 ms`）。`start_waffle_hmos6_androidd()` 仅 `sleep 1` 即抢先 `execve` 启动 `androidd`，在 `CPU 7` 尚未完成 `security_load_policy()` 时撞上共享内核中的 KernelSU LSM 钩子（`ksu_lsm_hook_exit` 解引用 `NULL + 0x248`）。
  2. 反汇编 `/system/lib64/libload_policy.z.so` 证实：当 `/proc/dsmm/developer` 为 `true` 时，校验目标切换为 `prebuild_sepolicy.system_developer.cil.sha256`；一旦命中即直接加载原厂麒麟 `developer_policy` 并跳过 `secilc`。
- **代码位置：**
  - `v40r6` 起将 `start_waffle_hmos6_androidd()` 与 `start_waffle_hmos6_postboot()` 严格门控至 `/sys/fs/selinux/enforce == 1` 且 `/proc/1/root/dev/__parameters__` 就绪（最长等待 `20 s`）：[build_v40.py](../tools/sm8650_port/dualboot/build_v40.py)，经 [build_v41.py](../tools/sm8650_port/dualboot/build_v41.py) / [build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py) / [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) 沿用。
  - 双份 SHA-256 失配（`prebuild_sepolicy.system.cil.sha256` 与 `prebuild_sepolicy.system_developer.cil.sha256`）及 `v43_dev_sha_verify` 校验：[build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py)；最小 CIL 覆盖：[v43_hmos7_sm8650.cil](../tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil)。
- **验证与局限：**
  - `v40r6` 真机实证 `10.344 s`（耗时 `1,159.94 ms`）切入 `enforcing=1` 且 240 s 零崩溃存活；`v43r15`–`v43r28` 在 `developer_mode=1` + `Enforcing=1` 下持续加载定制 CIL。
  - **局限：** 严禁用固定 `sleep` 等待 `secilc`；具体 LSM 钩子与 `libload_policy` 哈希文件路径随内核和鸿蒙版本变化，移植新版本时须重检。

---

### 案例 4（`v43r27`）：`9.46 GB` DMA-BUF 泄漏、4 秒 `4,601` 次 `kauditd` 唤醒、合成链 RT 优先级反转与麒麟 `cpuset` 覆写

- **症状：** 持续使用后 `IonTotalUsed` 攀升至 **`9.46 GB`**，快速滑动/控制中心手势出现 `> 16.67 ms` 掉帧，`RSUniRenderThre H:Flush` 尖峰达 **`94.07 ms`**。
- **根因（四项叠加）：**
  1. **DMA-BUF 泄漏：** `hmos7_buffer_vdi_hybris.c` 客户端路径 `proxy_free_mem()`（`!inner` 分支）未按 `MapperService::FreeMem` 语义完整 `munmap()`、关闭 `mh->fd` 及 `mh->reserve[0..reserveFds-1]` 并 `free(mh)`。
  2. **SELinux 审计风暴：** GPU/合成桥接内 Bionic `liblog` 每帧访问 `/dev/socket/logdw` 40–80 次，引发 4 秒 **`4,601` 次 `kauditd` 唤醒**。
  3. **RT 优先级反转与小核调度：** Binder PI 将 `render_service`（`CompThread_*`/`PresentFence_*`）、`composer_host` 与 `QTI Composer3` 线程拉回 `nice=0`（造成 12–62 ms 饥饿），且内核 `crtc_commit:215` 约 80% 落在慢小核 `0-1`。
  4. **麒麟 `cpuset` 覆写：** 麒麟 `libtag_sched_plugin::SceneCust` 运行时将 `cpuset.cpus` 改回麒麟 9000S 掩码（`1-3` / `0-3` / `2-3` / `0-7`），令后台进程挤占 SM8650 Gold 渲染核 `2-3`。
- **代码位置：**
  - DMA-BUF 句柄完整回收 + TLS 预热 + 互斥锁：[hmos7_buffer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_buffer_vdi_hybris.c)（`proxy_free_mem`）。
  - Bionic `liblog.so::__android_log_set_minimum_priority(ANDROID_LOG_SILENT)`：[hmos6_vulkan_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c)、[hmos6_libhvgr_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c)、[hmos7_composer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_composer_vdi_hybris.c)，配合 [v43_hmos7_sm8650.cil](../tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil) 对 `hoa_sm8650_gpu_domain` 的最小静默规则。
  - 静态 ARM64 RT 与核亲和调优器：[hoa_rt_tune.c](../tools/sm8650_port/hmos7/hoa_rt_tune.c)（合成/触控链 `SCHED_FIFO 97/98`，`crtc_commit`/`crtc_event` 绑核 `2-4,7`）。
  - SM8650 `cpuset.cpus`（渲染 `2-4,7` vs. 后台 `0-1,5-6`）锁 `0444 root:root` 与 `cpu.shares` 分级：[tune_sm8650_perf.sh](../tools/sm8650_port/hmos7/tune_sm8650_perf.sh)。
- **验证与局限：**
  - `v43r27` 真机 `Enforcing=1` 4 秒重负载 `hitrace`（设置滑动 + 控制中心 + 桌面）：`IonTotalUsed` `9.46 GB → ~170 MB`（`MemAvailable 10.65 GB`）；`453` 活跃 `crtc_commit:215` 帧中位 `8.29 ms`、p95 `8.39 ms`、**p99 `8.49 ms`**、`0` 帧 `> 16.67 ms`；`RSUniRenderThre` 最大耗时 `94.07 → 11.57 ms`；`kauditd` `4,601 → 0`。
  - **局限：** 属于 4 秒手势采样（非长时间温控/续航压测）；核掩码（小核 `0-1`、Gold+Prime `2-4,7`、后台 `5-6`）与 SM8650 拓扑强绑定，移植其他 SoC 必须按实际簇布局重配。

---

### 案例 5（`v43`–`v43r26`）：商业 Cross-DSO CFI 锁、结构体/虚表偏移漂移与 `DF_1_NODELETE` 卸载崩溃

- **症状：** 仅替换底层 vendor 适配器 `.so` 触发 `SIGILL`（`__cfi_slowpath`）；照搬开源 OpenHarmony 头文件引发 `audio_host` `SIGBUS`、`sensor_host` `SIGSEGV`、长按电源键小艺每帧 `99 ms`（5× 慢动作）`ovet time` 超时（`v43r18`），或天气/OUC 中 `ohos_lume` 探测 `dlclose()` 卸载图形库引发 `SEGV_MAPERR`（`v43r26`）。
- **根因：**
  1. 华为签名的商业 HDI 服务包装库启用了专有 Clang Cross-DSO CFI，而对应的 `*_stub_*.z.so` IPC 桩库均**无 CFI**。
  2. 商业 HarmonyOS 7 相对开源头文件新增了多项字段或虚函数槽：
     - `IAudioRenderVdi` 在 `0x078` 插入 `SetVolumeWithRamp`（后续槽整体 `+8 B`，`v43`）；
     - `AudioSampleAttributesVdi`（`0xa8 = 168 B`）尾部 `0x98/0x9c/0xa0` 携带 5ch 交织 `micIn` 参数（`3200 B = 20 ms`，`v43r18`）；
     - `HdfSensorEventsVdi` 实为 `0x50`（`80 B`，`+0x04` 多出 `sensorTypeId`，`v43r14`）；
     - `V1_5::IRil` 插入 5 个 `EmcRescue` 虚槽（`135..139`，`v43r10`）。
  3. 原厂 `vulkan.hvgr_v200.so` 带 `DF_1_NODELETE`（`FLAGS_1=0x9`）；自编库若未加 `-Wl,-z,nodelete`，`dlclose()` 会卸载仍被后台线程/跳板引用的代码页。
- **代码位置：**
  - 纯开源零 CFI HDI 服务层：[tools/sm8650_port/hmos7/](../tools/sm8650_port/hmos7/)（`gnss_hdi_service_v2.cpp`、`bt_hci_service_v1.cpp`、`camera_host_v1.cpp`、`ril_hdi_service_v15.cpp`、`nfc_hdi_service_v11.cpp`、`consumerir_hdi_service_v10.cpp`、`battery_service_v2.cpp`、`light_service_v10.cpp`、`display_engine_wrapper_service_v11.cpp`、`perfgenius_service_v10.cpp`）。
  - 带编译期 `static_assert` 的 ABI 适配：[audio_primary_vdi_7.c](../tools/sm8650_port/hmos7/audio_primary_vdi_7.c)、[sensor_vdi_sm8650.cpp](../tools/sm8650_port/hmos7/sensor_vdi_sm8650.cpp)（22 条 `static_assert`）、[build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) 中 `generate_audio_base_v43_source()`（4 条 `_Static_assert` 锁定 `0x98/0x9c/0xa0/0xa8`）及 [build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py) / [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) 的 `-Wl,-z,nodelete` 静态检查。
- **验证与局限：**
  - 离线通过 `hmos7/build_*.sh` 虚表尺寸与零 CFI 审计；真机覆盖 `v43`–`v43r26`（天气 10/10 冷启、OUC 零崩溃、长按电源键小艺 20.0 ms 实时节拍、20 路传感器与双扬声器）。
  - **局限：** 商业鸿蒙每次版本更新都可能调整私有虚槽或字段偏移；面向不同版本时应优先依据公开 ABI 定义或获准的接口资料，仅在获得相应授权或适用法律允许的前提下核对版本差异。

---

### 案例 6（`v43r19`）：高通 Iris3 V4L2 HEVC 编码 `CSD` 拆分与 `ALIGN(height, 32)` `VENUS_Y_SCANLINES` 绿条

- **症状：** 相机切录像模式失败（`ValidateOutputProfile`），录制的 HEVC MP4 播放纯绿屏，补齐 CSD 后旋转边缘仍出现 **16 px 亮绿条**。
- **根因：**
  1. ALN-AL00 原厂 `CameraProfiles.json` 默认启用 10-bit `HDRVivid`（`YCBCR_P010` / `format=2002`）。
  2. 高通 `msm_vidc`（`/dev/video33`）将 HEVC VPS/SPS/PPS 与首帧 IDR 合并且未标 `OMX_BUFFERFLAG_CODECCONFIG`，导致 `HevcParser` 写出空 `23 B` `hvcC` box。
  3. Iris3 `VIDIOC_G_FMT` 返回可见高度 `1080`，而硬件 DMA 从 `ALIGN(1080, 32) = 1088` 处读取 UV 平面（差 8 行 UV = 16 px 色度错位）。
- **代码位置：**
  - SDR `CameraProfiles.json` 覆盖脚本：[gen_sm8650_camera_cfg.sh](../tools/sm8650_port/hmos7/gen_sm8650_camera_cfg.sh)。
  - `find_annexb_csd_len()` + `OMX_BUFFERFLAG_CODECCONFIG` 拆分 + `v4l2_in_scanlines = align_up(c->height, 32u)` 与 `0x80` UV 填充：[hmos7_omx_vidc.c](../tools/sm8650_port/hmos7/hmos7_omx_vidc.c)。
- **验证与局限：**
  - `v43r19` 真机验证：`csd=80 B`、`avmuxer h265 extra data size:106`、`99/99` 帧编解码闭环，图库回放 `1080p30` HEVC MP4 清晰无绿条。
  - **局限：** 仅实测 `1080p30` SDR HEVC；4K HDR 色彩映射、更高帧率及控制中心录屏端到端均未验证。

---

### 案例 7（`v43r15` 与 `v42r2`）：早启温控误回退 CPU 核温（`46.46 s` 急关机）与旧版 `fsck.f2fs` 损坏分区

- **症状：**
  1. （`v43r15`）冷启动约 **`46.46 s`** 时触发 `POWER: Sync Shutdown Callback` 自动关机。
  2. （`v42r2`）对 Linux `6.1.157` 配额+压缩 F2FS `hmos_data` 运行鸿蒙自带 2022 版 `fsck.f2fs 1.15.0` 导致目录损坏。
- **根因：**
  1. `stage=3b` 生成 `thermal_hdi_config.xml` 时早于 `vendor_dlkm` 创建 `battery`/`shell_*` 热区，误回退至 `thermal_zone11`（`cpu-1-0-0`，开机瞬峰 `90.7 °C`）和 BCL 电流区（`pm8550b-ibat-lvl0`）。
  2. 2022 版 `fsck.f2fs 1.15.0` 将 Android 16 `make_f2fs 1.16.0` 写入的 `i_extra_isize=48`（含 `extra_attr,quota,project_quota,compression`）误判为 `36`。
- **代码位置：**
  - 拒绝 CPU die / BCL / 无效温区（`-273000`/`0`）并动态映射 PCB/DDR 热区：[gen_sm8650_thermal_xml.sh](../tools/sm8650_port/hmos7/gen_sm8650_thermal_xml.sh)。
  - `make_f2fs 1.16.0` / `fsck.f2fs 1.16.0` 及 `sda15` RAM 态 `/dev/block/by-name/userdata` 软链重定向（满足 `quotactl`）：[build_gpt_maint.py](../tools/sm8650_port/dualboot/build_gpt_maint.py)、[build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py) / [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py)。
- **验证与局限：**
  - `v43r15` 连续运行 `673.77 s+` 零温控误关机；`v42r2` 实证 `USR`/`GRP`/`PRJ` 配额（`314` 个 UID）与 `fsck.f2fs 1.16.0` 全项 `[Ok..]`（`0.21 s`）。
  - **局限：** 热区名（`ddr`/`battery`/`shell_*`）因主板而异；切勿用旧版 `f2fs-tools` 检查新版内核特性标志的 F2FS 分区。

---

## 2. 与 `repaired/` 旧 9 篇 HMOS 6 文档的关联与边界（严禁以旧代新）

[`repaired/`](../repaired/README.md) 下的 9 篇详细文档记录的是早期 **HarmonyOS 6（`6.0.0.108`）纯 RAM `fastboot boot`** 阶段（`v19`–`v38`）。**切勿把旧 HMOS 6 的结果当作 HMOS 7（`v43`）的验证状态**——下表给出可复用机制与 `v42`–`v43` 的演进差异：

| 旧 HMOS 6 文档（`v19`–`v38` 纯 RAM） | 仍具参考价值的机制 | 在 `v42`–`v43`（HMOS 7 持久化双系统）中的变化 |
|---|---|---|
| [01-boot-kernel-anti900e…](../repaired/01-boot-kernel-anti900e-and-dualboot-safety.md) | GKI `6.1.157` kCFI/BTF KMI 约束、开机后切 `walt`、防 `900E` 模块治理 | 已演进为持久化 `HarmonyBoot` + `192 MiB` AVB 2.0 `boot_b` + `80 GiB` F2FS `sda15` + `SELinux Enforcing=1`（见案例 1–3） |
| [02-display-120hz-wake…](../repaired/02-display-120hz-wake-ghosting-brightness-and-video.md) | 精确帧号 `BUFFER_AGE`、单层 `CLIENT` 镜像、亮屏 VSync 保护、16-bit 背光刻度 | 已替换为 60 符号 `hmos7_composer_vdi_hybris.c`（10-bit 硬件 HDR、SDR 压暗、`DisplayEngine` V1.1、`gen_sm8650_display_cfg.sh`，`v43r20–r27`） |
| [03-audio-audioreach-dual-speaker…](../repaired/03-audio-audioreach-dual-speaker-and-musl-bionic-tls.md) | ARM64 musl `TPIDR_EL0+0x28` 预热跳板（`hoa_hybris_pthread_trampoline`）、`s32le→s16le` PAL 桥接 | 已扩展至 HMOS 7 Audio HDI 6.1 `+8 B` 虚表（`audio_primary_vdi_7.c`）、`audio_host` `allowx`/ALSA CIL（`v43r16`）与 168 B 5ch `micIn` 小艺通路（`v43r18`） |
| [04-haptics-pm8550b-130hz…](../repaired/04-haptics-pm8550b-130hz-linear-motor.md) | `IsVibratorRunning()` 超时归零（适配 `VibrationPriorityManager`） | 沿用并补齐 `v43_hmos7_sm8650.cil` 中 `vibrator_host -> dev_input_file` 强制规则（`v43`） |
| [05-time-service-widgets-touch…](../repaired/05-time-service-widgets-touch-wifi7-and-sandbox.md) | 内核 `CLOCK_POWEROFF_ALARM (12)`、`TF_ONE_WAY` `sender_pid`、`swapd_*→zswapd_*`（`SA:1909` `1.21 s` 卡死） | 内核补丁原样保留于固定 `17f60ee4…` 内核；`v43r12` 另在内存态为 `HarmonySwitch` 修补 `appdata-sandbox.json` |
| [06-performance-qos-rtg-walt…](../repaired/06-performance-qos-rtg-walt-uclamp-and-halium-slimming.md) | 零 KMI `hoa_qos_uclamp.c`（`sched_qos_ctrl`/`sched_rtg_ctrl`）与 WALT/Bus-DCVS 调优 | 已扩展 `perfgenius_service_v10.cpp`、`hoa_rt_tune.c` 合成链 RT 绑核与 `0444` SM8650 `cpuset` 锁核（`v43r24–r27`，案例 4） |
| [07-adreno750-vulkan13-and-sm8650-hw-video…](../repaired/07-adreno750-vulkan13-and-sm8650-hw-video-decode.md) | `VK_OHOS_* ↔ VK_ANDROID_*` ICD 桥接、精确 `HBM_USE_*` 位、`/dev/dma_heap/qcom,system`（`V4L2_MEMORY_DMABUF`） | 视频**编码**在 `v38` 仅为 `BUILD_ONLY`，在 `v43r19` 才实机跑通 `1080p30` HEVC（`hmos7_omx_vidc.c`，案例 6）；Vulkan/EGL 补齐 `DF_1_NODELETE` 与 `VkPipelineCache`（`v43r24–r27`） |
| [08-sm8650-adsp-qsh-hardware-sensors.md](../repaired/08-sm8650-adsp-qsh-hardware-sensors.md) | 等 `sscrpcd`/ADSP remoteproc 就绪、替换空 `sensorservice` 桩、映射屏下 ALS 厂商类型（`33171070`） | 已重写为 HMOS 7 `sensor_vdi_sm8650.cpp`（`0x50` `HdfSensorEventsVdi`、`PopulateStaticCatalogLocked()` 解决 `t=0` 自动亮度竞态，`v43r14`–`v43r23`） |
| [09-sm8650-wcn7850-bluetooth54-and-a2dp.md](../repaired/09-sm8650-wcn7850-bluetooth54-and-a2dp.md) | 异步 `BT_OP_INIT`、`-Wl,-z,nodelete`、`a2dp_offload=false` | 已重写为零 CFI `bt_hci_service_v1.cpp` + Halium `[vendor]` `hoa_bt_bridge.c` + `vendor.setup_mpxx_dir_mode=success` + 零 CFI `a2dp_host`（`v43r6`、`v43r12`；实连 TWS 音频仍未验证） |

---

## 3. 移植到其他高通 Android 16+ 机型的起步核对清单

1. **先核对目标内核 KMI 与 ABI 基线：** 确认能否在 `CFI_CLANG=y` + `BTF=y` 下保持对原厂 `.ko` 零符号漂移（参考 [build_sm8650_157_gki_cfi_image.py](../tools/sm8650_port/build_sm8650_157_gki_cfi_image.py) 与 [verify_sm8650_kmi.py](../tools/sm8650_port/verify_sm8650_kmi.py) 的校验范围差异）。
2. **实测 Bootloader 命令行余量与 AVB 分区结构：** 对照 `COMMAND_LINE_SIZE = 2048` 核定引导头命令行上限（案例 1），核对 `boot_a`/`boot_b` 分区大小与 `AVBf` 尾结构（案例 2）。
3. **从首日就按策略就绪门控设计 `Enforcing`：** 切勿用固定 `sleep` 等待实时 `secilc`，开启 `developer_mode=1` 时须同步处理 `system.cil.sha256` 与 `system_developer.cil.sha256`（案例 3）。
4. **逐项重测板级参数：** 重新核对 musl/Bionic TLS 偏移、HDI 接口与布局差异（案例 5 —— 优先依据公开 ABI 或获准的接口资料，仅在获授权或适用法律允许前提下核对版本差异）、背光刻度、屏下 ALS 厂商类型、热区命名（案例 7）及 SoC 大小核拓扑掩码（案例 4）。
5. **改代码前先跑干净副本离线测试：** 仓库根目录下的离线验证命令与前提条件见 [BUILD-SM8650-HMOS7.zh.md 第 1 节](BUILD-SM8650-HMOS7.zh.md#1-干净源码导出的可复现离线验证)。
