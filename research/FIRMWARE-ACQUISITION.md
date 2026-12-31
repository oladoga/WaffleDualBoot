# 商业鸿蒙 OTA 样本获取记录（2026-12-13）

## 1. 本机操作指令与边界

- 操作指令依据（仅指本机用户的操作指令，**并非权利人的许可或再许可**）：本机用户在 **2026-12-13** 明确下达“开始获取固件”的本地指令，用于从既有候选目录（[SimomYung 固定提交 README](https://github.com/SimomYung/unpack_huawei_package/blob/9f1469949edea230a961b62ebb02b9b2566845ce/README.md) 中列出的 `update.dbankcdn.com` 公开地址）下载 Mate 60 Pro 的 Base 全量包，供本机离线静态分析使用。公开可下载、设备所有权或本机哈希一致本身均不构成权利人对跨设备使用、反向工程、修改或再分发的授权；实际权利义务以具体版本与地区的软件许可协议及适用法律为准。
- 本记录仅如实记录由本机用户操作指令触发的历史样本获取事件，**不是 `T14` 的执行**：`T14` 的规格明确禁止联网下载，登记器与提取流程仍未实现。
- 存储位置：仓库外 `~/harmony-firmware/`。两份原始包、解出的小元数据文件、`update.bin` 头部切片均不进 Git，不写入手机，不上传到任何位置。
- 未重试、未绕过任何返回 `403` 的条目；未使用登录态；未从手机任何分区提取。

## 2. 下载结果与完整性

| 编号 | 标签 | 实际字节 | 期望字节 | SHA-256（本机自算） | 下载耗时 |
|---|---|---:|---:|---|---|
| `L53` | Mate 60 Pro 6.0.0.108 SP6 Base | 7,005,023,837 | 7,005,023,837 | `f32e36e8fe4ffa3d364a108105ff3504d0dd08ba543f01c60c172c1b90f0e317` | 约 13 分 11 秒 |
| `L100` | Mate 60 Pro 7.0.0.111 SP10 Base | 7,153,778,561 | 7,153,778,561 | `d9aae6015d861026ac61b9db2e08da23a1611a864971d65d1d6bf08f0075a8c4` | 约 1 分 17 秒 |

机器可读记录：[firmware-acquisition-20261213.csv](evidence/firmware-acquisition-20261213.csv)。

校验结论：

1. 字节数与 2026-12-12 `HEAD` 的 `Content-Length` 完全一致，`ETag` 未变。
2. `unzip -t` 对两个包的全部 15 个成员做完整 CRC 校验，均返回 `No errors detected`（70.8 s / 68.7 s），说明压缩流完整、无截断或位翻转。
3. 本机 SHA-256 只证明“同一份字节”，**不等于**华为签名验证通过。签名、真实性、授权可用性仍未验证，不能因为哈希一致就认定包可信。

## 3. 外包内容与版本标识（包内实测）

两个包结构一致，外层 zip 均为 15 个成员：

```text
packageinfo.mbn / package_info / BOARDID_LIST.mbn / permission_hash.bin / permission_hash.json
sec_xloader_header / sec_thee_header / ptable.img / updater_firmware / firmware.zip
VERSION.mbn / update.tag / build_tools.zip / board_list / update.bin   ← update.bin 才是主体
```

包内元数据（直接解出，非文件名推断）：

| 字段 | L53（6.x） | L100（7.x） |
|---|---|---|
| `packageType` | `BASE` | `BASE` |
| `update.tag` | `OTA / BASE / FULL` | `OTA / BASE / FULL` |
| `deviceModel` | `ALN-AL00;ALN-AL80;ALN-AL10;ALN-AL10P` | 同左 |
| `versionCode` | `20600108` | `20700111` |
| `VERSION.mbn` | `ALN-LGRP1-CHN 206.0.0.108(SP6)` | `ALN-LGRP1-CHN 207.0.0.111(SP10)` |
| `update.bin` 大小 | 8,321,831,743 B | 8,557,835,580 B |

这解决了 12-12 的版本歧义：`206.0.0.108` 中的 `206` 是版本号前缀（7.x 对应 `207`），不是另一个独立 SKU。两个包覆盖 Mate 60 Pro 系列四个 `ALN-*` 型号，因此分析时必须用包内 `VERSION.mbn` / `versionCode` 标识样本，不能只看文件名。

## 4. `update.bin` 容器结构（已用头部切片核实）

`update.bin` 是华为自有容器，不是标准 sparse/OTA 包：

- 头部 `magic = "hisi"`（偏移 12），偏移 178 处为 `uint16` 组件表长度。
- 组件表每条记录固定 **87 字节**：47 B 名称 + 8 B 大小 + 其余字段。
- 组件数据紧跟在“头部 + 组件表 + 16 B + 哈希信息”之后。

自算一致性校验（强证据，说明解析正确）：

```text
L53 : 组件 53 个，组件表 4611 B，data0 = 7116，Σsize = 8,321,824,627
      data0 + Σsize = 8,321,831,743 = update.bin 实际大小（差值 0）
L100: 组件 52 个，组件表 4524 B，data0 = 7028，Σsize = 8,557,828,552
      data0 + Σsize = 8,557,835,580 = update.bin 实际大小（差值 0）
```

完整 105 行组件表（含每个组件在 `update.bin` 内的偏移）：[update-bin-components-20261213.csv](evidence/update-bin-components-20261213.csv)。

按大小排序的主要组件（L53）：

| 组件 | 大小 | 说明 |
|---|---:|---|
| `system` | 3,835,265,024 | 用户态主体，**EROFS** |
| `sys_prod` | 2,240,319,488 | 系统产品分区，**EROFS** |
| `vendor` | 858,972,160 | 硬件抽象/驱动，**EROFS** |
| `chip_prod` | 785,924,096 | 芯片相关产品分区 |
| `modem_fw` | 123,731,968 | 基带固件 |
| `boot` | 48,234,496 | **DER 签名容器**（首字节 `30 82 07 9e`），非裸 boot.img |
| `ramdisk` | 4,194,304 | init 阶段相关 |
| `cust` | 6,258,688 | 定制分区 |

`trustfirmware`、`teeos`、`tzsp`、`hhee`、`modem_*` 等属于 TEE / 基带 / 安全域，明确不在本项目本阶段范围内。

## 5. 用户态文件系统类型（已实测）

直接读取 `system`、`sys_prod`、`vendor` 组件首 4 KiB：

- 三者均在偏移 1024 处出现 **EROFS** 魔数 `0xE0F5E1E2`（字节序 `e2 e1 f5 e0`）。
- `system` 超级块：`blkszbits=12`（4 KiB 块）、`root_nid=59`、`inos=9545`、`build_time=1717632000`（2024-06-06）、`feature_compat=0x7`。
- 结论：**商业鸿蒙手机用户态是 EROFS 只读镜像**，与 Android 的 ext4 不同，需要 `erofs-utils`（`dump.erofs` / `fsck.erofs`）才能列树与提取。

macOS 侧已安装 Homebrew `erofs-utils 1.9.4`（GPL-2.0-or-later），`dump.erofs` / `fsck.erofs` 可用。`fsck.erofs --extract --no-preserve-owner` 已成功展开 `system`、`vendor`、`sys_prod`，未报告校验错误；结果见第 9 节。

## 6. 打包工具线索（`build_tools.zip`）

包内 `build_tools.zip` 含：

- `updater_binary`：**ELF 64-bit LSB PIE, ARM aarch64, musl 解释器 `/lib/ld-musl-aarch64.so.1`，stripped**（L53 为 5,449,912 B，L100 为 7,395,514 B）。
- `refrain_script.us`：`update_from_bin("update.bin");`
- `firmware_script.us`：连续 `pkg_extract(...)` 后 `run_plugin_program("/tmp/updater_firmware", "load", "/tmp/")`。
- `loadScript.us`、`hash_signed_data`（Base64 签名文本）。

这说明华为官方升级器本身就是一个 **aarch64 musl 原生程序**，且 `update.bin` 由其脚本驱动解析。它只作为 ABI 与格式线索，**禁止在手机上运行**（会写分区），也不作为 P3 可执行候选。

## 7. 尚未完成 / 明确的限制

1. **未验证华为签名**，`permission_hash.json` 中的哈希也未与任何信任根比对；自算 SHA-256 不等于签名验证。
2. **`T14` 登记器未实现**：`L53` 已切出并展开，但没有 `T14` 登记记录，`T15` 仍不能记为 PASS。
3. EROFS 已确认启用压缩，但华为私有扩展、xattr 语义与 SELinux/SA 配置尚未逐项审计。
4. `L100` 尚未切出/展开，跨版本 ABI 差异未测。
5. 未执行任何商业二进制；未从手机提取内容，未与一加 12 的 `wsl`/`ksu` 环境交互。

## 8. 下一步（按顺序）

1. 实现 `T14` 登记器，登记 `L53` 的 OTA 与已展开 `TREE`，记录提取链、每文件来源与规范化摘要；在此之前 `T15` 保持 `BLOCKED`。
2. 登记通过后执行 `T15`：补 `L100` 对照、SELinux/服务配置审计与完整依赖闭包。
3. Runtime 主线从 `todo.md` 的 `T01` 继续；两条线互不阻塞。

## 9. 2026-12-13 实际提取结果（`L53`）

有界流式提取器 `tools/extract_update_bin.py` 从 `update.bin` 切出以下组件到仓库外 `~/harmony-firmware/mate60pro-6.0.0.108-sp6/images/`：

| 组件 | 字节 | SHA-256 |
|---|---:|---|
| `system` | 3,835,265,024 | `36b8138b5cc424b5829f178188c7bba3896f7bf72d23401b737089fc56a0ba71` |
| `sys_prod` | 2,240,319,488 | `36e44f718362f2e6f00e299613ad7ef17d96b25be03cbdff91ab37f578a38315` |
| `vendor` | 858,972,160 | `9c3d3977609531f35ec3f3f0407d8ae94d338a75783db42408d755c3f9c27afd` |
| `boot`（DER） | 48,234,496 | `03829fa2b3f69fccc43a63b329974b07ccf80c6b2ef1458bdb168a636b0c176c` |
| `ramdisk` | 4,194,304 | `df439505076b6ceece9a3657360328551711886d77387f68d2992ca593f73a28` |
| `cust` | 6,258,688 | `00dcb58f85cad1e0d46884c44c7150e4b50096a9bdd1924b6813916a621e73d4` |

`fsck.erofs --extract --no-preserve-owner` 展开到 `tree/`：

| 镜像 | 压缩文件 | 未压缩文件 | `dump.erofs` compress rate | 展开后文件 | 符号链接 |
|---|---:|---:|---:|---:|---:|
| `system` | 5,866 | 3,679 | 65.55% | 7,912 | 405 |
| `vendor` | 1,425 | 3,527 | 71.04% | 3,378 | 88 |
| `sys_prod` | 1,615 | 9,341 | 78.36% | 6,912 | 0 |

`compress rate` 是 `dump.erofs` 的报告值，不等同于“压缩文件占比”。

首轮 `init`/`sh` 依赖闭包为 16 个 ELF + 3 个配置，共 7,683,896 B；清单、哈希与 ABI 结论见 [HARMONY-ABI.md](../HARMONY-ABI.md) 与 [闭包表](evidence/l53-rootfs-closure-20261213.csv)。
