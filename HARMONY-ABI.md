# 商业 HarmonyOS ABI · `L53` 已登记 TREE 的离线静态分析（2026-12-13）

**状态：`T13`/`T14`=`PASS`；`T15`=`PASS`（`COMMERCIAL_SAMPLE` 离线静态分析）。`T15` 本身未执行任何商业 ELF，未向手机传输文件，未验证华为签名，未把静态可解析写成“可运行”。2026-12-13 的 R12 在 Mac lab VM 中另行执行了 `sh`/`init`，证据级别 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，不改变本报告的静态结论。**

本页只记录 `L53`（Mate 60 Pro 6.0.0.108 SP6）已登记最小只读 TREE 的静态结果。输入来自 `T14` 脱敏登记 [`input-register.json`](abi-analysis/input-register.json)（`sample_id=L53`，范围 `STATIC_ANALYSIS_ONLY`），聚合清单为仓库根 [`ROOTFS-MANIFEST.json`](ROOTFS-MANIFEST.json)。商业二进制、完整展开树与原始包仍在仓库外；Git 内只有脱敏元数据、聚合字段与每文件哈希。

## 0. 登记与证据等级

| 项目 | 值 |
|---|---|
| 供体 / 版本 | Mate 60 Pro / 6.0.0.108 SP6 |
| 输入类型 | `TREE`（同一供体最小只读文件树） |
| 授权范围 | `STATIC_ANALYSIS_ONLY`；真机执行、`init` 执行均未授权 |
| 规范化摘要 | `d9dfb4e7045db5e50d8881559ad74fb62c0f9da869b29251ece63622f2547186` |
| 摘要一致性 | 与 `T14` 登记、先前独立清单逐字节一致 |
| 签名状态 | `NOT_VERIFIED`；自算 SHA-256 不是签名验证 |
| 文件数 / 扫描字节 | 19 / 7,683,896 B |
| 证据标签 | 本文实测字段标 `COMMERCIAL_SAMPLE`；公开源码背景标 `PUBLIC_REFERENCE`；未见证据标 `NOT_OBSERVED` |

`T15` 的清单输入只有已登记 TREE；未把整包镜像或完整展开树纳入清单，也没有把 `L100`、模拟器或公开 OpenHarmony 样本混入本树。为核对压缩/规模事实，只额外读取了同供体 EROFS 的超级块与统计元数据，未展开、未执行。

## 1. 样本与提取（只读事实）

| 组件 | 字节 | SHA-256 |
|---|---:|---|
| `system` | 3,835,265,024 | `36b8138b5cc424b5829f178188c7bba3896f7bf72d23401b737089fc56a0ba71` |
| `sys_prod` | 2,240,319,488 | `36e44f718362f2e6f00e299613ad7ef17d96b25be03cbdff91ab37f578a38315` |
| `vendor` | 858,972,160 | `9c3d3977609531f35ec3f3f0407d8ae94d338a75783db42408d755c3f9c27afd` |
| `boot`（DER 容器） | 48,234,496 | `03829fa2b3f69fccc43a63b329974b07ccf80c6b2ef1458bdb168a636b0c176c` |
| `ramdisk` | 4,194,304 | `df439505076b6ceece9a3657360328551711886d77387f68d2992ca593f73a28` |
| `cust` | 6,258,688 | `00dcb58f85cad1e0d46884c44c7150e4b50096a9bdd1924b6813916a621e73d4` |

- 由 `tools/extract_update_bin.py` 流式切出，组件边界与 `update.bin` 组件表一致；提取器只解容器，不验证华为签名。
- `erofs-utils 1.9.4` 的 `fsck.erofs --extract --no-preserve-owner` 只读展开 `system`/`vendor`/`sys_prod`，未报告校验错误。
- EROFS 超级块为 4 KiB 块，三者均启用压缩；`system` root_nid=59、inos=9545、build_time=2024-06-06。
- 展开后规模：`system` 7,912 文件 / 405 符号链接；`vendor` 3,378 / 88；`sys_prod` 6,912 / 0。**整棵树不是最小 RootFS**，本任务只分析下述 19 个已登记条目（含 1 个物化副本）。

## 2. 最小分析树与仓库内清单

按 `init`、`sh` 的 `PT_INTERP`、`DT_NEEDED`、`ld-musl-aarch64.path` 与 namespace `default` 搜索路径求闭包：

| 项目 | 值 |
|---|---|
| 文件 | 16 个 ELF + 3 个配置（含 1 个物化副本） |
| 总字节 | 7,683,896 B（7.33 MiB，含副本 2,129,856 B） |
| 单文件最大 | 2,129,856 B（`ld-musl-aarch64.so.1` / `libc.so`） |
| 清单 | [`ROOTFS-MANIFEST.json`](ROOTFS-MANIFEST.json)，`source_kind=COMMERCIAL_SAMPLE`，`sample_id=L53` |
| Schema | [`ROOTFS-MANIFEST.schema.json`](abi-analysis/ROOTFS-MANIFEST.schema.json)，离线递归校验（覆盖该 Schema 用到的全部关键字）0 错误 |
| 缺项 | 0；`libhilog_encode.so` 只在 `system/lib64/chipset-sdk-sp/`，必须把 `default` namespace 路径计入 |
| 限额 | 单文件 ≤ 64 MiB、单次 ≤ 256 MiB，均满足 |
| 未解析项 | 无“可运行”声明；仅记录静态字段 |

已登记树保留全部 19 个条目以维持 `T14` 摘要一致；其中 `/system/lib64/libc.so` 是镜像符号链接的物化副本，与 `/system/lib/ld-musl-aarch64.so.1` 字节相同。按符号链接语义去重后，唯一依赖闭包为 **18 个文件 / 5,554,040 B**；下述预算按保守的 19 条目计算，运行时可按镜像语义去重。

**T07 / R2 核对（静态预算，不是真机实测）**

| 项目 | 计算 | 结论 |
|---|---|---|
| T07 默认帧上限 | 24 B 头 + 19×46 B 条目 + 7,683,896 B + 689 B 相对路径 + 40 B 尾 = **7,685,523 B** | ≤ 32 MiB 默认冒烟上限，余量 25,868,909 B |
| T07 硬顶 | 7,685,523 B | ≤ 512 MiB 硬顶 |
| R2 首轮 RootFS | 7,683,896 B（含 1 个物化副本；去重 5,554,040 B） | ≤ 32 MiB，余量 25,870,536 B |
| R2 冒烟总硬限 | T07 帧 7,685,523 B + R07 launcher 2,175,040 B = 9,860,563 B | ≤ 128 MiB，余量 124,357,165 B |
| R2 实验硬顶 | — | 2 GiB 上限未触碰 |

这些数字只证明打包与预算核算可容纳闭包，不证明设备端 cgroup 限额、传输或执行成功。

### 2.1 R09c 路径编码、解释器映射与未解析项

- **路径编码**：19 条清单路径均为 `/system/...`；T07 帧条目使用去掉前导 `/` 的相对路径，路径字节合计 `689 B`。按 `24 + 19×46 + 7,683,896 + 689 + 40` 复算为 `7,685,523 B`，低于 32 MiB 默认上限。清单总字节仍为 `7,683,896 B`，`input_root_hash` 按 19 条 `path/bytes/sha256` 复算为 `d9dfb4e7…547186`，与登记一致；19 个 SHA-256 均为合法 64 位 hex、路径无重复、`skipped=[]`。
- **解释器映射**：`init` 与 `sh` 的 `PT_INTERP` 都是 `/lib/ld-musl-aarch64.so.1`，而清单只登记 `/system/lib/ld-musl-aarch64.so.1`；镜像根存在 `/lib → /system/lib`。因此 guest 根必须提供 `/lib` 映射（或等价地重写解释器路径）后才能装载；清单不重复登记 `/lib/...` 符号链接，避免把映射目标当成第二个普通文件。这是运行时视图要求，不是“商业文件缺失”。
- **依赖搜索**：`ld-musl-aarch64.path` 与 `ld-musl-namespace-aarch64.ini` 的 `namespace.default` 共同覆盖 `chipset-pub-sdk/`、`chipset-sdk-sp/`、`platformsdk/` 等目录；19 条目闭包含 16 个 ELF，`libhilog_encode.so` 只能从 `chipset-sdk-sp/` 找到。`/system/lib64/libc.so` 是 `/system/lib/ld-musl-aarch64.so.1` 的物化副本，按符号链接语义去重后为 18 文件 / `5,554,040 B`。
- **未解析项**：系统镜像根 `lib64` 链接、`rootfs` 内容、`vendor`/`sys_prod` 最终挂载视图、Binder/AccessToken/HDF 具体 ioctl 编号、SELinux/SA 语义与运行时 cgroup 可用性均保持 `NOT_OBSERVED`；本页不据此声明可直接运行。

## 3. 逐文件 ABI 清单

### 3.1 可执行文件

| 路径 | 字节 | 类型 | 入口 | `PT_INTERP` | 动态标志 | `DT_NEEDED` |
|---|---:|---|---|---|---|---|
| `/system/bin/init` | 661,568 | `ET_DYN` | `0x28ec0` | `/lib/ld-musl-aarch64.so.1` | `BIND_NOW` + `FLAGS_1 NOW PIE` | `libc++.so`、`libc.so`、`libhilog.so`、`libhisysevent.z.so`、`librestorecon.z.so`、`libselinux.z.so` |
| `/system/bin/sh` | 348,088 | `ET_DYN` | `0xa63c` | `/lib/ld-musl-aarch64.so.1` | `BIND_NOW` + `FLAGS_1 NOW PIE` | `libc.so` |

- 两者均为 ELF64 little-endian、AArch64、`GNU_STACK=RW`（非可执行），4 个 `PT_LOAD` 中无 `RWX`。
- `init` 重定位 669 个：`JUMP_SLOT=224`、`RELR=445`；`sh` 517 个：`JUMP_SLOT=86`、`RELR=431`。运行时必须支持 Android/LLD 的 `DT_ANDROID_RELR`（`0x6FFFE000`），只按 `.rela.dyn` 估算会漏算。
- 两者均无 `DT_VERNEED`、无 GNU property note；未声明 BTI/PAC，不能假定 ARMv8.5 分支保护可用。

### 3.2 共享库与 musl

| 路径 | 字节 | SONAME | TLS | 重定位汇总 | 敏感字符串命中 |
|---|---:|---|---|---|---|
| `/system/lib/ld-musl-aarch64.so.1` | 2,129,856 | `libc.so` | 是（`PT_TLS` FileSiz 0，MemSiz 1） | 1,863：RELATIVE 1808、GLOB_DAT 34、JUMP_SLOT 20、TLSDESC 1 | `mount`、`reboot`、`ptrace`、`init_module` |
| `/system/lib64/libc.so` | 2,129,856 | `libc.so` | 是（同上） | 1,863（同上） | 同上 |
| `/system/lib64/libc++.so` | 1,280,888 | `libc++.so` | 否 | 4,146：ABS64 1967、RELATIVE 1457、JUMP_SLOT 379、GLOB_DAT 343 | 无 |
| `/system/lib64/chipset-pub-sdk/libbegetutil.z.so` | 156,416 | `libbegetutil.z.so` | 是（FileSiz 0，MemSiz 1） | 174：JUMP_SLOT 143、RELR 31 | `mount`、`reboot` |
| `/system/lib64/chipset-pub-sdk/libcjson.z.so` | 34,032 | `libcjson.z.so` | 否 | 22：JUMP_SLOT 18、RELR 4 | 无 |
| `/system/lib64/chipset-pub-sdk/libconfigpolicy_util.z.so` | 81,488 | `libconfigpolicy_util.z.so` | 否 | 73：JUMP_SLOT 60、RELR 13 | 无（版本需求 `1.0`） |
| `/system/lib64/chipset-pub-sdk/libhilog.so` | 285,368 | `libhilog.so` | 否 | 546：JUMP_SLOT 181、RELR 365 | 无（版本需求 `1.0`） |
| `/system/lib64/chipset-pub-sdk/libhisysevent.z.so` | 100,072 | `libhisysevent.z.so` | 否 | 277：JUMP_SLOT 68、RELR 209 | 无 |
| `/system/lib64/chipset-pub-sdk/libhitracechain.so` | 38,800 | `libhitracechain.so` | 否 | 107：JUMP_SLOT 65、RELR 42 | 无（版本需求 `1.0`） |
| `/system/lib64/chipset-pub-sdk/libpcre2.z.so` | 153,096 | `libpcre2.z.so` | 否 | 56：JUMP_SLOT 25、RELR 31 | 无 |
| `/system/lib64/chipset-pub-sdk/libsec_shared.z.so` | 63,648 | `libsec_shared.z.so` | 否 | 45：JUMP_SLOT 33、RELR 12 | 无 |
| `/system/lib64/chipset-pub-sdk/libselinux.z.so` | 181,576 | `libselinux.z.so` | 是（FileSiz 0x28，MemSiz 0xe1） | 280：JUMP_SLOT 265、RELR 15 | `mount` |
| `/system/lib64/chipset-sdk-sp/libhilog_encode.so` | 11,936 | `libhilog_encode.so` | 否 | 23：JUMP_SLOT 12、RELATIVE 6、GLOB_DAT 5 | 无 |
| `/system/lib64/platformsdk/librestorecon.z.so` | 12,720 | `librestorecon.z.so` | 否 | 42：JUMP_SLOT 36、RELR 6 | 无 |

- 镜像内 `/system/lib64/libc.so -> ../lib/ld-musl-aarch64.so.1` 是符号链接（`COMMERCIAL_SAMPLE`，完整只读展开树实测）；已登记最小树把它物化为普通文件，因此清单里两个路径字节完全相同（SHA-256 均为 `816579c5…`），SONAME 都是 `libc.so`。这不改变“同一文件两种视图”的事实，也不能据文件名推断其他设备布局；唯一闭包按符号链接语义只计一次。
- `libc.so` 导出关键符号：`__libc_start_main`、`__tls_get_addr`、`capset`、`clone`、`dlopen`、`dlsym`、`execve`、`getauxval`、`ioctl`、`mmap`、`mount`、`mprotect`、`open`、`openat`、`personality`、`prctl`、`pthread_create`、`ptrace`、`reboot`、`setns`、`syscall`、`unshare`。
- 所有 16 个 ELF 均无 `GNU_PROPERTY` note；未观察到 BTI/PAC 声明。

### 3.3 配置与路径

| 路径 | 字节 | 权限 | 作用 |
|---|---:|---|---|
| `/system/etc/init.cfg` | 10,288 | `0500` | 12 个 job、160 条命令；含 30 条 `/proc/sys` 写入、1 条 `/proc/cpu/alignment`、4 条 `mount`、2 条 `mksandbox`、2 条 `setrlimit` |
| `/system/etc/ld-musl-aarch64.path` | 626 | `0644` | 默认库搜索路径首段：`/system/lib64`、`/vendor/lib64`、`/vendor/lib64/chipsetsdk`、`/system/lib64/ndk`、`/system/lib64/chipset-sdk`、`/system/lib64/chipset-pub-sdk`、`/system/lib64/platformsdk`、`/system/lib64/priv-platformsdk` 等 |
| `/system/etc/ld-musl-namespace-aarch64.ini` | 3,574 | `0644` | `namespace.default.lib.paths` 追加 `/vendor/lib64/passthrough`、`/sys_prod/lib64`、`/chip_prod/lib64`、`/lib64/llndk`、`/system/lib64/chipset-sdk-sp` 等；`namespace.default.inherits=ndk` |

**目录映射（静态配置与镜像根实测）**：`system` 镜像根内 `/bin → /system/bin`、`/etc → /system/etc`、`/lib → /system/lib`、`/init → /system/bin/init`、`/chipset → /vendor`；`lib64` 在 `system` 镜像根未见同名链接（`NOT_OBSERVED`），但 `init.cfg` 与 musl namespace 大量使用 `/lib64/*`，运行时视图需 `rootfs` 或其他镜像补齐。`vendor`、`sys_prod` 是独立镜像挂载点。依赖库分布在 `chipset-pub-sdk/`、`chipset-sdk-sp/`、`platformsdk/`，只复制 `/system/lib64/*.so` 会漏库。

### 3.4 `init.cfg` 全局副作用（`COMMERCIAL_SAMPLE`）

| 类别 | 实测内容 | 行 |
|---|---|---|
| PID 1 / 早期启动 | `start ueventd`；`start watchdog_service`；`mkdir /data`；`restorecon /data --skip-ELX` | 13–17 |
| 分区挂载 | `mount_fstab_sp /vendor/etc/fstab.${ohos.boot.hardware}` | 16 |
| configfs | `mount configfs none /config nodev noexec nosuid` | 25 |
| pstore | `mount pstore pstore /sys/fs/pstore nodev noexec nosuid` | 75 |
| 根文件系统 | `mount rootfs rootfs / remount bind ro nodev` | 102 |
| AccessToken 节点 | `chown access_token access_token /dev/access_token_id`；`chmod 0666 /dev/access_token_id` | 28–29 |
| 沙箱 | `mksandbox system`；`mksandbox chipset` | 35–36 |
| 资源限制 | `setrlimit RLIMIT_NICE 40 40`；`setrlimit RLIMIT_NOFILE 32768 32768` | 69–70 |
| 网络/环境 | `ifup lo`；`hostname localhost`；`domainname localdomain`；`export TMPDIR /data/local/tmp` | 78–81 |
| 设备路径引用 | `/dev/access_token_id`、`/dev/block/by-name/misc`、`/dev/fuse`、`/dev/fscklogs`、`/dev/urandom`、`/dev/stdin|stdout|stderr` | — |

- 30 条 `/proc/sys` 写入是**源码意图**，不证明当前内核接受；`/proc/cpu/alignment` 在本次 AArch64 宿主是否存在未测（`NOT_OBSERVED`）。
- 4 条 `mount` + `mount_fstab_sp` 会改全局挂载表；`rootfs` 重挂为只读。真机执行仍由 `T25/T26` 阻塞。

### 3.5 系统调用、ioctl 与设备依赖

| 面 | 实测（`COMMERCIAL_SAMPLE`） | 边界 |
|---|---|---|
| `init` 导入符号 | `capset`、`ioctl`、`mount`、`open`、`openat`、`prctl`、`read`、`sched_setaffinity`、`setns`、`syscall`、`unshare`、`write` | 导入不等于调用；未做指令级/运行期确认 |
| `sh` 导入符号 | `execve`、`ioctl`、`mmap`、`open`、`read`、`write` | 同上 |
| Binder | `init` 含 `/dev/binder` 字符串；`ioctl` 为导入符号 | 具体 Binder ioctl 编号未嵌入字符串，`NOT_OBSERVED`；公开源码差异见 `T12`，不能外推商业内核 |
| AccessToken | `init` 含 `/dev/access_token_id`；`init.cfg:28-29` 设 `0666` | `ACCESS_TOKENID_GET_TOKENID` 等编号 `NOT_OBSERVED`；未执行、未读设备 |
| HDF | 本 19 条目闭包与 `init` 字符串均未见 `/dev/hdf` | `NOT_OBSERVED`；不得据公开 `drivers_hdf_core` 推断商业最小闭包含 HDF |
| cgroup | `init` 含 `/dev/memcg/procs`、`/dev/pids/native/%s/pid_%d/`、`cgroup.procs` | 当前 Android 宿主 `CGROUP_PIDS` 关闭；静态字符串不证明运行时可用 |
| `/proc`、`/sys` | `init.cfg` 写入 30 条 `/proc/sys`、1 条 `/proc/cpu/alignment`；引用 `/proc/pressure/memory`、`/proc/net/fib_trie`、`/sys/power/state`、`/sys/block/zram0/idle` 等 | 节点存在性与权限未实测 |
| seccomp | `init` 含 `seccomp` 字符串与 `prctl`/`syscall` 导入 | 过滤器内容与启用状态 `NOT_OBSERVED` |
| 模块/调试 | `init` 与 `libc.so` 含 `init_module`、`ptrace`、`reboot` 字符串；`init` 导入 `capset` | 仅字符串/导入证据，不证明实际调用 |

### 3.6 用户态组件存在性

- 完整展开树（`system` 镜像内）的 `system/lib64/platformsdk/` 可见 `libipc_core.z.so`、`libipc_common.z.so`、`libipc_single.z.so`、`libsamgr_proxy.z.so`、`libsamgr_common.z.so`、`libabilityms.z.so` 等；`system/bin/` 含 `appspawn`、`ark_aot`、`begetctl`。
- 这些组件**不在本次 19 文件最小闭包内**，本清单内标 `NOT_OBSERVED`；不得据文件名推断其 ABI 或可运行性。
- 没有名为 `libbinder.so` 的 Android 风格库；IPC 走 `libipc_*` / `samgr` 体系。不能把 Android Binder ABI 直接套到这些库上。

## 4. 验收证据

| 判据 | 结果 |
|---|---|
| Schema | 离线递归校验 `ROOTFS-MANIFEST.json`（覆盖该 Schema 使用的 `$ref`/`const`/`enum`/`type`/`required`/`properties`/`items`/`pattern`/`minimum`/`maxLength` 等全部关键字）：**0 错误** |
| 每文件 SHA-256 | 19/19 从已登记树复算一致，字节数一致，**0 不匹配** |
| 扫描总量 | 7,683,896 B ≤ 256 MiB；单文件 2,129,856 B ≤ 64 MiB |
| 规范化摘要 | `d9dfb4e7…547186`，与 `T14` 登记一致 |
| T07 | 帧 7,685,523 B（含 19 条相对路径 689 B）≤ 32 MiB 默认上限；≤ 512 MiB 硬顶 |
| R2 | RootFS 7.33 MiB ≤ 32 MiB；含 launcher 后 ≤ 128 MiB；2 GiB 硬顶未触碰 |
| ADB | 0 次 |
| 执行/上传 | 0 次；未执行任何样本代码，只做静态读取（含 `llvm-readelf`） |

## 5. 未证明与限制

1. **签名未验证**：自算 SHA-256 只证明字节一致，不证明来源、授权链或华为签名。
2. **未执行**：`PT_INTERP`、符号导入、字符串命中都不能证明实际加载、系统调用或 ioctl 成功。
3. **ioctl 编号未知**：Binder/AccessToken/HDF 的具体命令号未从商业二进制中恢复；`T12` 的公开源码编号只作 `PUBLIC_REFERENCE`。
4. **HDF 不在最小闭包**：`/dev/hdf` 与 HDF 服务库均 `NOT_OBSERVED`。
5. **cgroup 依赖未满足**：宿主 `CGROUP_PIDS` 关闭，`/dev/pids` 与 `/dev/memcg` 的运行时可用性未知。
6. **SELinux/SA 未分析**：未解析 `system/etc/selinux`、服务 `.cfg`、`sa_profile` 的完整语义。
7. **仅 `L53`**：`L100` 未切出/展开，跨版本差异未测。
8. **设备布局仍不完整**：`system` 镜像内 `/system/lib64/libc.so` 已确认为指向 `../lib/ld-musl-aarch64.so.1` 的符号链接，但 `lib64` 根链接、`rootfs` 内容与 `vendor`/`sys_prod` 的最终挂载视图不在本次 19 文件树内（`NOT_OBSERVED`）。本页只明确 `/lib → /system/lib` 的解释器映射要求，尚未在 guest 根实际创建或验证该映射。

## 6. 下一步

1. `T15` 完成后进入 `T16` 真机 `P1` 二次只读门禁；`T16` 未执行前禁止部署。
2. `T25/T26` 的商业 `init` 全局副作用审计与执行继续阻塞；本页的 `init.cfg` 静态事实不能替代授权和门禁。
3. 后续 `L100` 对照必须单独登记、单独建树，不得与 `L53` 混库。

样本获取与容器格式见 [FIRMWARE-ACQUISITION.md](research/FIRMWARE-ACQUISITION.md)；宿主内核能力见 [HOST-CAPABILITIES.md](HOST-CAPABILITIES.md)。
