# 构建、仓外依赖与离线验证指南（`SM8650` / `v43`）

<p>
  <a href="BUILD-SM8650-HMOS7.md">English</a> · <strong>简体中文</strong>
</p>

<p>
  <a href="../README.zh.md">首页（README）</a> ·
  <a href="PORTING-PLAYBOOK.zh.md">移植排坑手册</a> ·
  <a href="AI-PORTING-GUIDE.zh.md">AI 适配速查库</a> ·
  <a href="../ARCHITECTURE.md">架构与导航</a> ·
  <a href="../SECURITY.md">安全声明</a> ·
  <a href="../SAFETY.md">安全红线</a> ·
  <a href="../THIRD_PARTY.md">第三方许可</a>
</p>

> **严重警示 —— 首次置备具破坏性，本文非刷机教程**
>
> - **首次双系统置备绝非无损。** 如 [TASKS.md](../TASKS.md)（`v42`）所记录：建立持久化存储时，**重划了 UFS `sda` GPT 分区表，缩小并清空了 Android `userdata`（`sda14` 缩至 `375.83 GiB` 且清零超级块），执行了 `fastboot erase metadata`，创建了独立 `80 GiB` F2FS `hmos_data`（`sda15`）分区，并将 `boot_b`（`192 MiB`）替换为本地自签 AVB 2.0 镜像**。只有在置备**完成后**，日常通过 `hmos_data` 上 `HBO1` 一次性令牌切换系统才不再触碰 `misc`、`boot_b`、GPT 与 Android `userdata`。
> - **研究构建参考，非刷机教程或已发布成品。** 本文仅面向 **OnePlus 12（`CPH2581` / `waffle`，高通 SM8650）** 说明离线验证范围、仓外依赖与条件式构建顺序，**不提供刷机操作教程，也不提供刷机支持**。
> - **独立非官方声明与商标。** 本文为独立、非官方的技术研究文档，与华为、开放原子开源基金会、一加 / OPPO、高通均**无关联、背书或赞助关系**；所有商标归各自权利人所有，仅用于说明兼容对象。研究目的**不改变**相应开源许可条款。
> - **不分发商业固件或私密凭据；权利边界。** 本仓库不分发任何商业固件、设备备份、证书或私钥，也不提供任何签名或云端证明绕过手段。仓库的开源许可**不授予**商业固件、商标或第三方服务的使用权；设备所有权、公开可下载或哈希一致本身均**不构成**跨设备使用、反向工程、修改或再分发的授权。请仅在相应许可或适用法律允许的范围内于 Git 工作树之外使用相关物料，切勿上传商业物料或认证信息；无法确认权限时，请仅运行第 1 节无需固件的离线测试。权利人手机/平板软件许可条款公开入口可参考[华为终端软件许可协议（EULA）](https://consumer.huawei.com/cn/legal/software-license/eula/)（以具体版本与地区的实际协议及适用法律为准，该网页**不构成**对本项目的授权）。
> - **风险与无担保。** 解锁 Bootloader（`orange` 状态）、重划分区、擦除 `userdata`/`metadata`、刷写自签 `boot_b`、软件 HUKS、`developer_mode=1` 与定制 SELinux CIL 策略均伴随数据丢失、变砖（`900E`）、发热/电池、失去保修与安全边界变化风险。**请勿用于主力机、支付或紧急通信。** 按**“现状（AS IS）”**提供，在法律允许范围内不作担保、不承担责任。

---

## 1. 干净源码导出的可复现离线验证

以下命令经实测可在**干净源码导出**（含 `.git`，**不含**商业固件、原厂备份与被 Git 忽略的历史 `artifacts/`）的**仓库根目录**离线跑通（实测环境：macOS arm64、Python 3.15.3、Android NDK r29；零真机写入、零联网）：

```sh
# 1. HarmonyBoot C 单测（7/7 套件）+ hb_switch 宿主单测（10/10 用例）-> 退出码 0
#    需要：C11 编译器 + make
make -C tools/sm8650_port/harmonyboot test

# 2. HarmonyBoot 与双系统 Python 单元测试（57 项通过）-> 退出码 0
#    需要：Git 工作树、ANDROID_NDK_HOME、macOS /usr/bin/sips、建议 JDK 17、
#          以及支持稀疏文件的临时目录
python3 -B -m unittest \
  tests.test_harmonyboot_core \
  tests.test_harmonyboot_usb_e2e \
  tests.test_harmonyboot_v42 \
  tests.test_harmonyboot_v43 \
  tests.test_hoa_reboot_os
```

### 为什么干净副本不能跑通全量 `unittest discover`

请**不要**预期 `python3 -B -m unittest discover -s tests` 在干净克隆下通过：

| 命令 | 干净源码导出（无历史 `artifacts/`） | 维护者本地缓存工作区（含 `artifacts/`） |
|---|---|---|
| `make -C tools/sm8650_port/harmonyboot test` | **exit `0`**（`7/7` C + `10/10` `hb_switch`） | **exit `0`**（`7/7` C + `10/10` `hb_switch`） |
| 5 个 `harmonyboot` / `hoa_reboot_os` 单测模块 | **exit `0`**（`57` 项通过） | **exit `0`**（`57` 项通过） |
| `python3 -B -m unittest discover -s tests` | **exit `1`**（`632` 项：`11` 失败、`21` 错误、`3` 跳过） | **exit `0`**（`698` 项、`5` 跳过） |

- **干净副本首个错误：** 缺失 `artifacts/adr002-sm8650/device_p3_2_hmos6_live.json`（见 `tests/test_sm8650_hmos6_phase3.py`）。
- **干净副本其余缺失项：** `artifacts/adr002-sm8650/*`（内核/KMI/远程调试/真机记录 JSON）、`artifacts/adr002-p3-12-venc/build_report.json`、`artifacts/r70/cache-id` 等被 Git 忽略的本地历史产物。

### 57 项离线单测的前提条件
- `make` 与 C11 宿主编译器（`cc` / `clang`）。
- Python 3.10+（`python3`，实测 `3.15.3`）。
- 完整 Git 工作树（需存在 `.git`，部分用例会校验仓库边界与不变量）。
- `ANDROID_NDK_HOME` 指向本地 Android NDK（实测 r29，如 `29.0.14206865`）。
- macOS `/usr/bin/sips`（[tests/test_harmonyboot_v43.py](../tests/test_harmonyboot_v43.py) 中 `test_v43r9_camera_jpeg_encoder_and_sips_decode_host` 调用）。
- 建议安装 JDK 17（`javac`，用于运行 `HarmonySwitch` Java 17 `OneShotToken` 宿主测试）。
- 支持稀疏文件的临时目录（[tests/test_harmonyboot_v42.py](../tests/test_harmonyboot_v42.py) 会创建 `472.2 GiB` 稀疏合成 GPT 磁盘）。

---

## 2. 外部数据、复用中间件与固定路径清单

> **重要说明：** [build_v40.py](../tools/sm8650_port/dualboot/build_v40.py)、[build_v41.py](../tools/sm8650_port/dualboot/build_v41.py)、[build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py) 与 [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) 的 **`--build` 与 `--verify` 均强依赖仓外数据**（且 `--verify` 还会核对已构建镜像与被 Git 忽略的 `artifacts/` 构建报告）。**仅靠本 Git 仓库无法复现完整引导镜像。**

### 环境变量与固定路径限制

| 变量 / 路径 | 实际生效范围与限制 |
|---|---|
| `HOA_FIRMWARE_DIR`（默认 `~/harmony-firmware`） | **不是全局生效。** 仅 [build_v40.py](../tools/sm8650_port/dualboot/build_v40.py)（由 `build_v41.py` / `build_v42.py` 继承）和 [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) 读取该变量。**全部 16 个 `tools/sm8650_port/hmos7/build_*.sh` 脚本均硬编码 `$HOME/harmony-firmware/...`**（`LAB_DIR`、`CACHE_DIR="$LAB_DIR/oh7-auth-src"`、`H7_DIR`），不会读取 `HOA_FIRMWARE_DIR`。 |
| `ANDROID_NDK_HOME` | [Makefile](../tools/sm8650_port/harmonyboot/Makefile) 会通配 `prebuilt/*/bin/`，但 [build_v40.py](../tools/sm8650_port/dualboot/build_v40.py) 中的 `NDK`（被 `build_v41.py`/`build_v42.py`/`build_v43.py` 复用）**硬编码了 macOS 路径 `toolchains/llvm/prebuilt/darwin-x86_64/bin`**（Linux 宿主需自行适配）。 |
| `HOA_HMOS_SN`（默认 `HOASM8650V430001`） | 通过 `sn=` 写入内核命令行的 16 字符合成占位序列号（`prod_menu` 命令行必须保持 `< 220 B`）；仓库内不含任何真实设备 SN 或 UDID。 |

### `build_v40` / `v41` / `v42` / `v43` 与 `hmos7/build_*.sh` 外部依赖全表

由于 `build_v43.py` 会调用 `b40.read_source()` 与 `b41.make_initramfs(..., 'r16')`（继而依赖 `build_v40.py` 与 `build_v42.py` 的基础产物），执行 `--build` 或 `--verify` 前仓外必须齐备下列文件：

| 仓外固定路径（位于 `$HOA_FIRMWARE_DIR` 或 `$HOME/harmony-firmware` 下） | 依赖脚本 | 作用与来源说明 |
|---|---|---|
| `hoa-adr002-sm8650-hmos6/kernel/boot_hoa_hmos6_v38.img` | `build_v40.py`、`build_v41.py`、`build_v42.py`、`build_v43.py` | 固定 `v38` donor 引导镜像（SHA-256 `bbdc9d68…`，含打补丁 `6.1.157` 裸内核 `17f60ee4…`） |
| `hoa-adr002-sm8650-hmos6/selector-v40/data-ram-v40.f2fs` | `build_v40.py` → `build_v41.py` → `build_v42.py` / `build_v43.py` | 经审查的 3 GiB 空白 F2FS 种子（`b40`/`b41` 基础 initramfs 构建必需，打包 `v42`/`v43` 最终 CPIO 时会被移除） |
| `hoa-adr002-sm8650-hmos6/selector-v40r23/xattr-ram-v40r23.ext4` | `build_v40.py`（`r23+`）→ `build_v41.py` → `build_v42.py` / `build_v43.py` | 固定 ext4 xattr 覆盖卷种子（SHA-256 `fe50c947…`） |
| `hoa-adr002-sm8650-hmos6/selector-v41r12/hoa_boot_events_v41r12.ko`（及 `selector-v41r9/hoa_boot_events_v41r9.ko`、`selector-v40r*/hoa_boot_events*.ko`） | `build_v40.py`、`build_v41.py`、`build_v42.py`（`diag`）、`build_v43.py`（经 `b41` 基线） | 仓外编译的内核观察模块（`v41r12` SHA `749c368c…` 为 `b41.make_initramfs('r16')` 必需，在 `v42`/`v43` `prod` 中会被剥离；`v41r9` 仅用于 `v42` `diag`） |
| `L53-abi-tree/system/lib64/{libc.so,libc++.so}` | `build_v42.py`、`build_v43.py` | `compile_ohos_shared()` 链接所需的 HarmonyOS musl 桩库 |
| `hoa-adr002-sm8650-hmos6/hal_out/hybris/`（`libhmos6_hybris_env.so`；`v42` 另需 `libGLESv2.z.so`、`libGLESv1_CM.z.so`） | `build_v42.py`、`build_v43.py` | 仓外构建的 `libhybris` 桥接库 |
| `hoa-adr002-sm8650-hmos6/stock-backups-20261224/boot_b.img` | `build_v42.py`、`build_v43.py` | 一加 12 原厂 `192 MiB` `boot_b` 备份（用于 `_extract_stock_boot_props()` 提取 AVB 属性及机主恢复） |
| `hoa-adr002-sm8650-hmos6/selector-v42-persist/avb_boot_rsa4096.pem` | `build_v42.py`、`build_v43.py` | 使用者自持本地 `0600` RSA-4096 私钥（`--build` 缺失时自动生成，绝不提交入库） |
| `hoa-adr001-v11-huks/libteec_vendor_strict.so` | `build_v43.py` | 仓外纯软件 strict TEEC 桩库，打包为 `hoa_hal/libteec_vendor.so` |
| `hoa-adr002-sm8650-hmos6/hmos7-lab/hdf_default_v43.hcb` | `build_v43.py` | 使用 OpenHarmony `hc-gen` 将 [hdf_default_v43.hcs](../tools/sm8650_port/hmos7/hdf_default_v43.hcs) 编译得到的二进制配置 |
| `hoa-adr002-sm8650-hmos6/hmos7-lab/grs_app_global_route_config.json` | `build_v43.py` | 从 `mate60pro-7.0.0.111-sp10/images/chip_prod.img` 只读提取的 `/etc/gps/grs_app_global_route_config.json` |
| `$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/oh7-auth-src/` | `tools/sm8650_port/hmos7/build_*.sh` | 由 `build_*.sh` 稀疏拉取的 OpenHarmony 上游头文件与源码缓存 |
| `$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images/{system,vendor,sys_prod,chip_prod,cust}.img` | `tools/sm8650_port/hmos7/build_*.sh`、`build_v43.py` | 仓外 HarmonyOS `7.0.0.111(SP10)` 只读 EROFS 镜像（仅在相应许可或适用法律允许范围内使用；供 `dump.erofs` 提取链接桩及设备端只读回环使用） |
| `$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/*.z.so` 与 `hoa_ohos_*_probe` | `build_v43.py` | 16 个 `hmos7/build_*.sh` 在 `linux/arm64` Alpine 3.21 Docker 容器中产出的 25 个 `.z.so` 库及 10 个 `diag` 专属探针 |
| `artifacts/adr002-v43-hmos7/{hoa_init_v43_*.sh,build_report.json}`（被 Git 忽略） | `build_v43.py --verify` | 由 `--build` 生成、供 `--verify` 回读比对的本地构建产物 |

---

## 3. 条件式构建顺序（仅当第 2 节全部仓外物料齐备时）

以下顺序用于追踪源码与脚本的依赖链路：

### 步骤 1：构建打补丁的 SM8650 `6.1.157` GKI 内核
- **仓外内核源码：** `OnePlusOSS/android_kernel_common_oneplus_sm8650`，分支 `oneplus/sm8650_b_16.0.0_oneplus_13r`，提交 `7a7ae28e849b0f9b42b8b6fc26feebe1864bf7ac`（`Linux 6.1.157`）。
- **仓库内入口脚本：**
  - `6.1.157` Anti-900E + kCFI + BTF + Oniro 旁路表构建与 5 重门禁脚本：[build_sm8650_157_gki_cfi_image.py](../tools/sm8650_port/build_sm8650_157_gki_cfi_image.py)，配合 [waffle_ohos_157_gki_cfi.fragment](../tools/sm8650_port/kernel/waffle_ohos_157_gki_cfi.fragment)、[binder_token_store.c](../tools/sm8650_port/kernel/binder_token_store.c)、[sm8650_ohos_kmi_safe.py](../tools/sm8650_port/kernel/sm8650_ohos_kmi_safe.py) 与 [sm8650_ohos_full_patcher.py](../tools/sm8650_port/kernel/sm8650_ohos_full_patcher.py)。
  - HarmonyOS CodeSign / XPM / `fs-verity` / timerfd / `TF_ONE_WAY` `sender_pid` / `zswapd_*` / WALT QoS/RTG 补丁脚本：[sm8650_hmos6_codesign_xpm_patcher.py](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py)（保留各文件与嵌入模板原有的 `GPL-2.0`、`GPL-2.0-only` 与 `GPL-2.0-or-later` 许可）。
- **准确区分 KMI 校验脚本：**
  - [verify_sm8650_kmi.py](../tools/sm8650_port/verify_sm8650_kmi.py) 仅校验**编译出的 Binder（`qcom`/`oplus` traceiter 与 binder 导出）和 `dma_buf_*` CRC 子集 + 9 项结构体布局指标**（`--mode compile` 面向 `6.1.141` `b2696d4a`，`--mode static` 做静态检查），**不校验整份 `vmlinux.symvers`**。
  - `6.1.157` 实验构建中的全量 `vmlinux.symvers` / `Module.symvers` 对比位于 [build_sm8650_157_gki_cfi_image.py](../tools/sm8650_port/build_sm8650_157_gki_cfi_image.py)（`--mode build`）。

### 步骤 2：编译 `HarmonyBoot` 与 `hb_switch`
```sh
make -C tools/sm8650_port/harmonyboot clean all arm64 test
```
- 源码目录：[tools/sm8650_port/harmonyboot/](../tools/sm8650_port/harmonyboot/)（[Makefile](../tools/sm8650_port/harmonyboot/Makefile)）。
- 产物输出至被 Git 忽略的 `artifacts/harmonyboot/`（含宿主测试及静态 AArch64 二进制 `harmonyboot.arm64`、`hb_switch.arm64`、`hb_dm_remove.arm64`；`arm64` 目标需配置 `ANDROID_NDK_HOME`）。

### 步骤 3：编译 SM8650 HarmonyOS 7 HAL / HDI / 桥接库与 HCB
在 [tools/sm8650_port/hmos7/](../tools/sm8650_port/hmos7/) 运行 16 个基于 `linux/arm64` Alpine 3.21 Docker 的构建脚本（注意：脚本硬编码 `$HOME/harmony-firmware/...`，依赖 Docker `linux/arm64`、`dump.erofs` 与仓外 `oh7-auth-src` + HMOS 7 EROFS 镜像）：
- 图形与性能：`build_displayengine11.sh`、`build_perfgenius10.sh`（另有由步骤 4 直接编译的 C 桥接源码：[hmos7_buffer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_buffer_vdi_hybris.c)、[hmos7_composer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_composer_vdi_hybris.c)、[hmos6_vulkan_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c)、[hmos6_libhvgr_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c)、[hoa_rt_tune.c](../tools/sm8650_port/hmos7/hoa_rt_tune.c)）
- 视频与相机：`build_omx_vidc.sh`、`build_camera10.sh`
- 传感器、无线与蜂窝：`build_sensor31.sh`、`build_light10.sh`、`build_bt10.sh`、`build_a2dp_audio.sh`、`build_gnss20.sh`、`build_ril15.sh`
- 电源、外设与软件认证：`build_battery20.sh`、`build_usb21.sh`、`build_nfc11.sh`、`build_consumerir10.sh`、`build_pinauth30.sh`、`build_userauth41.sh`
- 使用 OpenHarmony `hc-gen` 将 [hdf_default_v43.hcs](../tools/sm8650_port/hmos7/hdf_default_v43.hcs) 编译为 `$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/hdf_default_v43.hcb`。

### 步骤 4：打包并校验 `v43` 双系统镜像
仅当第 2 节全部仓外输入与步骤 1–3 产物就绪，且本机满足 `build_v40.py` 的 NDK 预构建路径以及 `zstd`、`openssl` 后：

```sh
python3 -B tools/sm8650_port/harmonyboot/build_v43.py --build
python3 -B tools/sm8650_port/harmonyboot/build_v43.py --verify
```

产物以 `0600` 权限输出至 `$HOA_FIRMWARE_DIR/hoa-adr002-sm8650-hmos6/selector-v43-hmos7/`：
- `boot_hb_v43_prod_android.img` —— Android 16 直启变体（`BASE_CMD`，不含 `hoa.next`）
- `boot_hb_v43_prod_menu.img` —— 不含 AVB 尾的 `HarmonyBoot` 5 秒 OLED 双系统菜单镜像（命令行 `< 220 B`，拒绝 `enforcing=`/`selinux=`，零 `hoa_debugd`、零 `diag` 探针/CIL、零观察 `.ko`）
- `boot_hb_v43_prod_menu_flash.img` —— 完整 `192 MiB`（`201,326,592 B`）AVB 2.0 `SHA256_RSA4096` 镜像（匹配已审计一加 12 `boot_b` 尺寸）
- `boot_hb_v43_diag_hmos.img` —— 诊断专用镜像，含 `diag` 探针与诊断 CIL 迁移规则（与 `prod` 严格隔离）

---

## 4. 设备侧约束与风险提示（仅作警告，非刷机操作指南）

任何真机操作均**不在**本指南公开复现范围内，风险完全由设备所有者自行承担：

- **首次置备具破坏性：** 如 [TASKS.md](../TASKS.md)（`v42`）所记录，建立 `hmos_data`（`sda15`）须重划 `sda` GPT、缩小并清空 Android `userdata`（`sda14`）、擦除 `metadata` 并替换 `boot_b`。动手前必须离机保留原厂 `boot_b`、`vbmeta*`、GPT 头尾及基带 NV 分区的逐字节备份。
- **AVB 2.0 尾元数据与槽位不匹配风险：** 向 `192 MiB` `boot_b` 写入不含 AVB 尾的小镜像会残留旧 `AVBf` 指针，触发高通 ABL `ERROR_INVALID_METADATA`（`v42r2`）；内核或槽位不匹配会导致无法启动或进入高通 `900E`。
- **`fastboot reboot fastboot` 风险：** 一加 12（`SM8650`）上已知不安全，应避免使用。
- **MPSS 活跃态重启风险：** 在高通基带 MPSS（`remoteproc-mss`）仍处于运行态时直接重启进 Bootloader 可能触发 `900E` crashdump；严禁向 `remoteproc` 的 `recovery` 写入 `disabled`（`v43r4`）。
- **F2FS `fsck` 版本冲突风险：** 严禁对 Linux `6.1.157` 启用配额+压缩的 F2FS `sda15` 运行鸿蒙旧版 2022 `fsck.f2fs 1.15.0`（会将 `i_extra_isize=48` 误判为 `36` 导致目录损坏；见 `v42r2`）。
- **SELinux 与安全边界：** 生产打包拒绝 `enforcing=` / `selinux=` 覆盖（`build_v43.py`、`hb_v42_select.c`），`v43` 在 `SELinux Enforcing=1` 叠加最小定制 CIL（`v43_hmos7_sm8650.cil`）下运行；即便如此，已解锁 Bootloader（`orange`）、纯软件 HUKS 与 `developer_mode=1` 意味着该配置**不可**当作主力机或用于支付/高敏/紧急通信场景。
