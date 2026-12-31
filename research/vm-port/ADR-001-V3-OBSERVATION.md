# ADR-001-V2b / V3 延长启动与三次独立 60 s+ 稳定性实测报告（`LAB_ONLY_NOT_DEVICE_EVIDENCE`）

> 范围声明：本报告全部运行证据均来自 **macOS 本地一次性隔离 ARM64 Lab VM**（Apple Virtualization.framework，单块只读 `virtio-blk` `ext4`、0 网络、0 宿主目录共享、0 USB/GPU/ADB/手机，商业 SELinux 保持未改动 `enforcing=1`），严格标注 `LAB_ONLY_NOT_DEVICE_EVIDENCE`，**不代表 Android 真机运行结果或真机安全门禁（`T03`/`T16`/`T22`/`T23`）解除**。

## 1. 目标与最终结论

- **架构升级**：新增可配置超时（硬限 `10..120 s`）的隔离 runner [`tools/vm_lab/runner_v3.m`](../../tools/vm_lab/runner_v3.m)（保持冻结 [`runner.m`](../../tools/vm_lab/runner.m) 字节不动、隔离红线 100% 等价），并将纯内存 `loop0` `ext4` `/data` 扩容至 96 MiB（128 MiB guest-RAM tmpfs 承载，稀疏模板仍仅 45,120 B）、VM 内存设为已授权上限 `2,048 MiB`。
- **统一只读根（仓外 `hoa-adr001-v3-build/root.ext4`，`0600`）**：
  - 体积：`338,558,976 B`（~322.9 MiB），SHA-256 `40a90af61ad983269d637f0f165c0b0d971b61656c9bef665059c712ef12a2f4`
  - 闭包：**1,474 项 / 518 个唯一 ELF（`259,728,120 B`）/ 0 缺失依赖**，覆盖 `samgr`、`param_watcher`、`storage_manager`、`appspawn`（含 `libappspawn_ace.z.so`）、`accesstoken_service`、`privacy_service`、`accountmgr`、`foundation`（16 个在盘 SA 库）与按需服务 `installs`（SA 511，`libinstalls.z.so`）；`e2fsck -fn` 与 **1,474/1,474** `debugfs` 回读一致（修复了 [`pack.py`](../../tools/vm_lab/pack.py) `_ext4_size` 对大闭包 4 KiB 块对齐及元数据余量的计算）。
  - 极简 initramfs（仓外 `hoa-adr001-v3-build/initramfs.cpio`）：`102,048 B`（`< 100 KiB`）。
- **结论**：
  - **ADR-001-V2b**：**PASS**（Attempt 2，21/21 项全绿，`passed=true`，exit `0`；Attempt 1 保留历史，Attempt 3 未消耗）。
  - **ADR-001-V3**：**PASS**（**3/3 次独立干净 VM × 85 秒连续运行全部 22/22 项通过**，每次新 session/seed/纯内存 `/data`，只读盘 SHA-256 运行前后逐字节不变，0 panic / 0 SIGSEGV / 0 异常 `ExecReboot`）。

## 2. ADR-001-V2b 演进与关键发现

| Attempt | Session | 结果 | 事实记录 |
|---:|---|---|---|
| 1 | `3d4f77c943b292ca` | `FAIL`（18/21） | 首次跨过 `early-fs`（`30.95 s`）完整跑通 `post-init → fs → post-fs → late-fs → post-fs-data → early-boot → boot → boot-service:service-2-015`；19 个商业 SA 注册、11 进程 80 s 零重启、`bootevent.{samgr.ready, param_watcher.started, appspawn.started}=true`、`appspawn` 进入 `do_epoll_wait`、`accountmgr` (SA 200) 通过直接 Binder RPC。定位 `foundation` BMS (SA 401) 未发布系缺按需服务 `installs` (SA 511, `libinstalls.z.so`)，且 `early-fs` 在 L53 归属 `post-init` 内联执行。 |
| **2** | `3989de996f2b540e` | **`PASS`（21/21）** | 补入 `installs.json`（+2.04 MiB / 0 缺库）后，`samgr` 按需拉起 `installs` (SA 511)，`foundation` BMS (SA 401) 在 `t = 35.1 s` 即发布并全三轮检查点通过直接 Binder RPC（`ohos.appexecfwk.BundleMgr`），实测注册商业 SA 增至 **21 个**。 |

## 3. ADR-001-V3 三次独立干净 85 秒稳定性复现

三次独立 VM 均在 `t ≈ 35.1 s`（Tick 1）、`t ≈ 60.2 s`（Tick 2）、`t ≈ 80.2 s`（Tick 3，核心服务 `samgr`/`param_watcher`/`storage_manager`/`appspawn` 连续健康运行 **> 64 s**）采样：

| V3 Run | Session | Checks | 耗时 (ms) | 只读盘不变 | 注册 SA 数 | Guest 空闲内存 (KiB, T1→T2→T3) | RAM `/data` 空闲 (KiB, T1→T3) | AVC / `audit_lost` |
|---:|---|---:|---:|:---:|---:|---|---|---|
| **1/3** | `ce63856a809fa26e` | **22/22** | 85,107 | `true` (`40a90af6…`) | 21 | `887,000 → 861,356 → 863,404` | `79,340 → 78,936` | `66` / `1` |
| **2/3** | `cddef3d1758d5b6d` | **22/22** | 85,088 | `true` (`40a90af6…`) | 21 | `880,396 → 858,368 → 858,368` | `79,344 → 78,936` | `69` / `0` |
| **3/3** | `a306364fe2d73810` | **22/22** | 85,091 | `true` (`40a90af6…`) | 21 | `873,156 → 851,632 → 851,632` | `79,328 → 78,936` | `71` / `0` |

### 3.1 每次独立运行均稳定复现的实测指标
- **完整商业开机链**：`pre-init → init → boot-service:service-1-000/001 → post-init → fs → post-fs → late-fs → post-fs-data → early-boot → boot → boot-service:service-2-000..015` 全部 `finish`。
- **商业 `bootevent.*` 与 `const.*` 参数**：`const.ohos.apiversion=20`、`const.ohos.fullname=OpenHarmony-6.0.0.107`、`bootevent.samgr.ready=true`、`bootevent.param_watcher.started=true`、`bootevent.appspawn.started=true`（全部 `rc=0`）。
- **21 个真实注册的商业 SystemAbility**：`180` (AMS), `182` (DataObs), `200` (AccountMgr), `401` (BMS), `403` (FormMgr), `501` (AppMS), `511` (Installs 按需), `1404` (DistributedAMS), `3203` (ANS), `3299` (CES), `3503` (AccessToken), `3505` (Privacy), `3704` (Screenlock), `3901` (ParamWatcher), `4005` (TelCall), `4009` (TelState), `4607` (ScreenSession), `5003` (StorageMgr), `6105` (ERMS), `6200` (AppDomainVerify), `66090` (SpsPrivacyIndicator)。
- **5/5 策略授权目标直接跨进程 `/dev/binder` RPC（未改 `enforcing=1`）**：
  - Handle 0 (`samgr`)：`PING=0` + **`OHOS.ISystemAbilityManager`**（T1/T2/T3 全通）
  - SA 3901 (`param_watcher`)：`PING=0` + **`OHOS.init_param.IWatcherManager`**（T1/T2/T3 全通）
  - SA 5003 (`storage_manager`)：`PING=0` + **`OHOS.StorageManager.IStorageManager`**（T1/T2/T3 全通）
  - SA 401 (`foundation` BMS)：`PING=0` + **`ohos.appexecfwk.BundleMgr`**（T1/T2/T3 全通）
  - SA 200 (`accountmgr`)：`PING=0` + **`ohos.accountfwk.IAccount`**（T2/T3 全通，SA 200 于 `t ≈ 40 s` 完成初始化）
- **11 个商业进程 0 重启 / 0 崩溃（T1→T2→T3 PID 严格不变）**：`init` (PID 1, `do_epoll_wait`)、`ueventd`、`hilogd`、`storage_manager`、`samgr`、`param_watcher`、`appspawn`（`do_epoll_wait`，`/dev/unix/socket/AppSpawn 0666` + `/mnt/sandbox` + `/data/service/el1/startup/appspawn`）、`accesstoken_service`、`privacy_service`、`foundation`（21 线程，~158 MiB RSS）、`accountmgr`。
- **内存与写层稳定**：3 次运行在 `t = 60 s → 80 s` 期间 guest 空闲内存漂移近乎为 0（Run 2/3 为精确 0 KiB 漂移），纯内存 `/data` ext4 终值在三次运行中均精确落于 `78,936 KiB` free（净占用 ~13 MiB）。

## 4. 诚实边界与未证明项

1. **客户端触发 `appspawn` 派生真实应用子进程 / 回收**：本轮已证明 `appspawn` 完成预载、`bootevent.appspawn.started=true`、常驻 `do_epoll_wait` 且 `/dev/unix/socket/AppSpawn` 与 `/mnt/sandbox` 就绪，但尚未在无图形栈 headless 环境中通过 `foundation`/客户端发起一次完整的应用子进程 `fork/sandbox/reap` 闭环（受 CIL 策略限制，仅 `foundation` 域有 `connectto appspawn` 权限，后续如需实测可通过 `foundation` AMS/AppMS 或安装最小 HAP 验证）。
2. **`bootevent.bms.main.bundles.ready=false` 与 `bootevent.boot.completed`**：因当前最小只读根未打包图形渲染栈（`render_service`）及预置系统 HAP 包（`/system/app`），BMS 扫描不到预置系统包，故 `bms.main.bundles.ready` 仍为 `false`、`boot.completed` 未置位。
3. **Run 1 `audit_lost=1`**：Run 1 在 `boot-service:service-2-*` 集中启动瞬间出现 1 条内核 `audit_lost`（Run 2/3 均为 `0`），按实记录不掩盖。
4. **非真机与原生 EROFS 评估**：全部结果仅限 macOS 本地隔离 Lab VM（`LAB_ONLY_NOT_DEVICE_EVIDENCE`）；离线重编开启 `CONFIG_EROFS_FS=y` 的 Linux 6.6 内核以直接只读挂载原厂 `system.img`/`vendor.img` 仍为后续可选优化方向；Android 真机主线仍受 `T03`/`T16` 安全门禁约束。
