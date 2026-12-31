# 商业鸿蒙候选样本复核

**建议只选一个首样本：Mate 60 Pro 6.0.0.108 SP6 手机 Base。** 它符合 Phase 1 的 6.x 手机目标，且该机型有同来源 7.x，后续可固定机型做跨版本对照。先解决来源与授权、包内结构和最小 ELF 依赖，不需要同时取得所有机型、Cust 或 Preload。没有任何条目已被认定为可部署 RootFS。

## 1. 目录与响应头，非内容验证

Mac 于 **2026-12-12 15:58:24–25 UTC** 检查。目录来自 [SimomYung 固定版 README](https://github.com/SimomYung/unpack_huawei_package/blob/9f1469949edea230a961b62ebb02b9b2566845ce/README.md#L51-L110)，作者[明确说明](https://github.com/SimomYung/unpack_huawei_package/blob/9f1469949edea230a961b62ebb02b9b2566845ce/README.md#L23)列表中的包未经过其测试。`L数字` 对应固定版原始文件行号。以仓库或论坛原始地址为准，不含聊天里的追踪参数。对 12 条 HTTP 地址同时检查同主机、同路径的 HTTPS；模拟器原始地址只查 HTTPS。仅 HEAD，超时 10 s，不跟随跳转、不使用登录态，不发 GET/Range，不绕过拒绝。

[25 条请求记录](evidence/cdn-head-20261212.csv)（SHA-256 `df66808e5fd3e71fd880574dc88f3fd707c88bf54a5d64c05f5aec539f2be9d5`）：每条响应正文 0 B。**本次抽查的 10 条 GitHub Base 中 5 条返回 200 + application/zip，5 条 403**。403 是本次请求被拒，不代表包不存在；拒绝页的 554 B 不是固件大小。200 也不保证 GET 可用、版本属实、全量、未加密、签名有效或获准使用。表中容量来自 Content-Length，不是解压后大小；ETag 不是可信固件签名。

| 记录 | 目录标签 | HTTPS / HTTP | 声明 GiB | 用途 |
|---|---|---|---:|---|
| L53 | Mate 60 Pro 6.0.0.108 SP6 | 200 / 200 | 6.52 | **首选**；标称 7,005,023,837 B |
| L100 | Mate 60 Pro 7.0.0.111 SP10 | 200 / 200 | 6.66 | 同机型跨版本，6.x 基线后另立对照，不混库 |
| L57 | Mate 80 6.0.0.125 SP7 | 200 / 200 | 12.78 | 6.x 手机备选；目录还有配套项 |
| L61 | Mate 80 Pro 6.0.0.125 SP7 | 200 / 200 | 13.72 | 备选；同版本另有 SP8，不要混用 |
| L55 | MatePad Pro 12.2 WiFi 6.0.0.328 | 200 / 200 | 6.47 | 非手机，暂缓 |
| L69、L73 | Mate 80 Pro Max 6.0.0.125、6.0.0.328 | 均 403 / 403 | — | 停止，不重试绕过 |
| L88 | MatePad Pro Max 13.2 7.0.0.111 SP12 | 403 / 403 | — | GEM-W00 版本与 [sheng PR #1](https://github.com/AnyHarmonyOSNext/anyhmos_xiaomi_sheng/pull/1) 相符，仅作源码对照 |
| L92、L108 | MateBook Pro 24GB、Mate 90 Pro Max 7.0.0.111 | 均 403 / 403 | — | 无需追逐新硬件或 PC 版 |
| EM20 | [论坛列出的 6.0.0 API 20 ARM64 手机模拟器](https://hu60.cn/q.php/bbs.topic.106781.html) | 200 / 未查 | 1.92 | 仅作 SDK 环境对照，不能验收零售手机 P3 |
| HBN6、HBN7 | Pura 70 Pro+ [6.0.0.107](https://www.hu60.cn/q.php/bbs.topic.107054.html) 和 [7.0.0.107 SP8](https://www.hu60.cn/q.php/bbs.topic.107571.html) 的 Base | 均 403 / 403 | — | 6.0.0.108 SP6 在同帖列的是 `update_base.zip`，不是此处检查的 .107 全量；[6.1.0.117](https://www.hu60.cn/q.php/bbs.topic.107330.html) 明写非全量，不作首样本 |

**版本核验要点**：L53 的目录标签为 `6.0.0.108(SP6C00E107R5P7)`，但[同仓 Issue #1 的回复](https://github.com/SimomYung/unpack_huawei_package/issues/1#issuecomment-4251484763)把同一 URL 标作 `ALN-AL80 / 206.0.0.108(SP6C00E107R5P7)`。L100 的配套 Cust 列的是 `ALN-AL00`。先按候选编号区分，不能自行解释前缀、认定两个供体 SKU 相同或据此选配套包；实际版本、产品标识和签名以授权包内可验证元数据为准。

没有检查 Cust、Preload、网盘 ISO 或所有模拟器变体。即使不同机型共享 Base 路径（如 L100 与 L104），也不能据此混搭产品资源。只在同版本的最小依赖闭包确实缺项时才评估配套包。

## 2. 工具核查及现有移植的证据边界

本轮只读抽查三仓固定提交、历史、README、实现及 GitHub Issues 列表（含关闭项，去掉 PR 后 SimomYung 见 3 条，hu60t 和 hmos2jason 各见 0 条普通 Issue）。不是构建或移植复现。

- [SimomYung Python 源码](https://github.com/SimomYung/unpack_huawei_package/blob/9f1469949edea230a961b62ebb02b9b2566845ce/unpack_huawei_package.py)：仅用标准库，按固定 87 B 记录和两类标记计算偏移，按组件写出。不能用它验证签名或证明支持任意 6/7 包；不具备本项目要求的受限选择性提取和失败判定。未看到统一 LICENSE；不引入代码或运行附带 EXE。[Issue #2](https://github.com/SimomYung/unpack_huawei_package/issues/2) 是另一个 6.1 SP8 包的解包失败报告，不能推断本表样本均加密。
- [hu60t 解析器](https://github.com/hu60t/update_unpackaging_tools/blob/38f47e1d17dab62557da620befd646b2256875da/unpack_updater_package.py#L129-L189)：[a321dfe](https://github.com/hu60t/update_unpackaging_tools/commit/a321dfeaa5dc4e0fa56a285de2fa4a42364d97b7) 修正大组件大小读取，但写出时按 `component_size` 一次读入整段。Mac 仅 16 GiB，不建议原样执行。仓库根 [LICENSE](https://github.com/hu60t/update_unpackaging_tools/blob/38f47e1d17dab62557da620befd646b2256875da/LICENSE) 为 Apache-2.0；两工具本轮仅阅读，没有实际解包。
- [华为 DevEco CLI 官方文档](https://developer.huawei.com/consumer/cn/doc/doccenter-deveco-studio/ide-deveco-cli-options/) 的 [Markdown 版](https://developer.huawei.com/consumer/cn/doc/doccenter-deveco-studio/ide-deveco-cli-options.md) `emulator image list` 小节列有 `--device-type`、`--all`、`--format`。`emulator image download` 标注首次使用需签 SDK 协议，且只支持 release 镜像。Mac 当前 PATH 未发现 `devecocli`；未安装、未代签协议、未实际枚举镜像。不能据此确认现有 7.x 手机模拟器供应或跨设备执行许可。`erofs-utils 1.9.4` 已于 2026-12-13 只读安装，`fsck.erofs` / `dump.erofs` 可用；它只用于离线检查，不改变手机或授权范围。
- **本项目的有界提取器**：[`tools/extract_update_bin.py`](../tools/extract_update_bin.py) 按 87 B 组件记录流式切出指定组件，写出前校验偏移、长度、文件名与总量，并对每个组件独立计算 SHA-256；10 项合成单测覆盖坏魔数、尺寸不符、不安全文件名、重名、预算与只读校验。它**只解容器，不验证华为签名，不展开 EROFS，不执行任何组件**；当前只切出 `L53` 的 6 个组件，不能据此声称“全部解包”。
- [hmos2jason README](https://github.com/AdminTxT0/hmos2jason/blob/d550cda08361e0dfbb8c4aa3512f0ec58fd384af/README.md) （[仓库许可 MIT](https://github.com/AdminTxT0/hmos2jason/blob/d550cda08361e0dfbb8c4aa3512f0ec58fd384af/LICENSE)）描述 5.1 供体、修改的 4.19 内核和替代 init；[生成脚本](https://github.com/AdminTxT0/hmos2jason/blob/d550cda08361e0dfbb8c4aa3512f0ec58fd384af/scripts/gen-jason-preinit.py) 依赖外部 preinit 源。借其失败判据，不引入启动脚本或 Skill。[dijun 复盘](https://andgeek.jizhiku.net/archives/3688) 是二手线索，未据此确认代码完成度。与[前次仓库调研](UPSTREAM.md)一样，这些不是一加 12 在线容器的运行证据。

### 对当前一加 12 的取舍

- **先借 sheng 的依赖检查，不借启动方式**。其 [README 启动分区说明](https://github.com/AnyHarmonyOSNext/anyhmos_xiaomi_sheng/blob/8095782bddbb9e9a74a4b5aaf9b9aef82c743ebb/README.md) 涉及 boot、init_boot、vendor_boot；[PR #1](https://github.com/AnyHarmonyOSNext/anyhmos_xiaomi_sheng/pull/1) 的供体是 GEM-W00 SP12 平板，不是表内 Mate 60 Pro 手机。可借其服务分组、依赖、Binder/AccessToken 差异清单，不能据此认定本机要改内核。
- **HarNOA 不只是 README，但也不是本项目可用的容器**。公开的 [stage2](https://github.com/feice11/HarNOA/blob/e102c073839a555a074ecfbffd88d9286b525b86/core/stage2/lib/inner.sh) 和 [shim](https://github.com/feice11/HarNOA/blob/e102c073839a555a074ecfbffd88d9286b525b86/core/shim/hnshim.c) 可供检查启动依赖；模拟 PID 1 返回值不构成 PID 隔离。参考机桌面等进展只记作者自述。
- **当前决策**：P1 只运行自己审查过的开源静态 ELF。商业包用于 P2 确认解释器和最小依赖；P3 才验证“共享 Android 内核直接运行零售版程序”。先不做 GPU、HDF、私有 Binder 或桌面，避免为了尚未实证的依赖改变宿主。

## 3. 样本进入 T15 之前

1. 只收用户合法提供并指定范围的 **Mac 仓库外本地** 文件或解包树。记录原始包来源、版本、大小、SHA-256 和可用的可信签名/摘要比对结果。自算哈希只证明同一份字节。授权、完整性、真实性分开记录；联网地址不是允许自动下载或真机执行的指令。
2. 若只有 OTA：T14 仅做分块哈希和有界归档目录检查。不能从外层目录确定的全量/增量、组件表、文件系统及解包空间记未知，留给另行审查且获授权的离线提取流程。未知/受保护格式、校验冲突、超预算即停；不运行包内程序、上游脚本、系统安装器或挂载到手机。T13 是 **ELF 文件树分析器**，不是多 GiB OTA 解包器。当前已有经审查的本仓库有界提取器与 EROFS 展开流程，但 `T14` 登记仍未完成；在登记与摘要复核通过前，`T15` 继续记 `BLOCKED_NEED_EXTRACTED_TREE`。
3. 首批只需可追溯的低依赖 ARM64 命令、实际 `PT_INTERP`、libc、解析配置、直接及递归依赖，另取 init 与其配置做静态对照。禁止跨供体补库。解包后才能确认 ELF 架构、页约束、扩展调用和能否直接运行。T15 不依赖手机；T22/T23 还需要单独真机执行授权和 P1 通过。

## 4. 2026-12-13：用户授权后已实际获取样本

用户当日明确指令“开始获取固件”，已从本节固定提交 README 中的 `dbankcdn` 地址下载两个 Mate 60 Pro Base 全量包（`L53` 6.0.0.108 SP6、`L100` 7.0.0.111 SP10），完成字节数、完整 CRC 与 SHA-256 自算，并从包内元数据核实 `packageType=BASE`、`versionCode=20600108` / `20700111`、`VERSION.mbn=ALN-LGRP1-CHN 206.0.0.108(SP6)` / `207.0.0.111(SP10)`。

`update.bin` 组件表已解出并做过 `data0 + Σsize == 文件大小` 的自洽校验；`system`、`sys_prod`、`vendor` 实测为 **EROFS**（4 KiB 块），`boot` 为 DER 签名容器。完整记录、组件表与后续提取建议见 [FIRMWARE-ACQUISITION.md](FIRMWARE-ACQUISITION.md)。

后续已用 `tools/extract_update_bin.py` 切出 `system`、`sys_prod`、`vendor`、`boot`、`ramdisk`、`cust` 六个组件，并用 `fsck.erofs` 展开前三个 EROFS 树；`boot`（DER）与 `ramdisk`（`HARMONY!` 容器）仍未解包，`cust` 已确认 EROFS 但未展开，其余 47 个组件和 `L100` 未提取。`system`/`vendor`/`sys_prod` 均启用压缩，`init`/`sh` 的 19 文件闭包已生成清单。详见 [FIRMWARE-ACQUISITION.md](FIRMWARE-ACQUISITION.md) 第 9 节与 [HARMONY-ABI.md](../HARMONY-ABI.md)。

样本仍在仓库外 `~/harmony-firmware/`，未验证华为签名、未进入 Git、未写入手机；`T14` 登记器仍未实现，`T15` 所需登记 `TREE` 仍未完成。
