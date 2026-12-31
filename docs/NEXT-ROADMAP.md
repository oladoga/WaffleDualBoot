# P5 · 核心服务依赖图与下一阶段技术路线（`T27`）

**状态：离线路线图，不是已实现的 P5，也不是任何真机或商业执行授权。**

本文件只做三件事：把当前真实阻塞排在前面、按证据等级画出商业 HarmonyOS 核心服务的依赖边、给出下一阶段每一道门的进入与解除条件。全部结论来自仓库内已归档的只读证据与公开源码核对；**ADB 调用 0 次，商业 ELF 执行 0 次（本路线图编写时；其后 R12 lab-only 例外另行记录），未创建 namespace、未挂载、未改内核、未写手机、未写 UI/桌面代码**。

证据等级定义与边界见 §2。`COMMERCIAL_OBSERVED` 在本文件中只表示“在已授权展开树的路径枚举中见过该文件名”，不表示 ABI、配置语义或可运行性已经确认；它不能替代 `ROOTFS-MANIFEST.json` 的逐文件分析，也不能替代任何真机证据。

---

## 1. 当前实际首个阻塞、缺失证据与最小解除动作

### 1.1 第一阻塞：`T16` 未签发 `READY_FOR_P1`

当前唯一决定是 `GATE_DECISION: BLOCKED_MONITORING`（[`P1-GATE-VERDICT.md`](P1-GATE-VERDICT.md)）。这不是“再跑一次就能过”的形式问题，而是五项证据缺口：

| 缺口 | 现状 | 影响 | 最小解除动作 | 明确禁止 |
|---|---|---|---|---|
| R3 监控指标 | 只读到 `MemAvailable`、swap、v1 根限额；温度、LMKD kill 计数、cgroup 实际用量未采集 | `T17` 起无法证明实验期间宿主健康与资源边界 | 先修订 `tools/probe_host.py` 与测试，固定并验证这些只读路径；无可靠路径就输出 `unknown` | 在 `T16` 内即席拼命令补证 |
| 独立子树限额 | 只读 `/dev/memcg` 根 `memory.limit_in_bytes`/`memory.memsw.limit_in_bytes`；未读回任何实验子树 | 根限额不能冒充子树限额；128 MiB 只是算术核算 | 由任务书明确“`T16` 只读可证到什么、`T17` 创建子树后读回什么”的边界；不得把创建动作提前 | 把根值、空 v2 控制器或 lab 结果当作真机硬限 |
| swap 回写 | 仅 `zram0`；`CONFIG_ZRAM_WRITEBACK` 未启用、`backing_dev` 空；预检仍给 `RECHECK_SWAP_PATH` | 无法据此排除持久交换风险 | 读取可用的 `bd_stat`/回写配置，或由任务书明确 zram-only + `CONFIG_ZRAM_WRITEBACK=n` 的判定口径 | 仅凭 `backing_dev` 空就宣称零回写 |
| 引导通道 | 无 PTY、设备端 `timeout`、`ksu` 域挂载/`mknod` 权限未确认 | 首字节前保护无法在真机成立 | 单独做只读确认，或将通道设计纳入下一版探测工具 | 先传 launcher 再补保护 |
| 进程数硬限 | `CONFIG_CGROUP_PIDS` 未启用；单进程策略只在 `T11` lab 验证 | 多进程服务（`AppSpawn`、`SAMgr`、`Foundation`）没有已验证的数量硬限 | 首轮保持单进程；多进程前另行离线设计/编译验证候选内核，或明确不进入多进程阶段 | 刷机、加载模块、改当前内核、用 `RLIMIT_NPROC` 冒充 pids 控制器 |

**最小解除顺序**：修订探测工具与测试 → 重新执行一次 `T16` 只读门禁 → 只有得到新的 `READY_FOR_P1` 才进入 `T17`。在新门禁签发前，`T17`–`T20`、`T23`、`T26` 的真机调用数必须保持 `0`。

### 1.2 第二层阻塞：商业执行授权与样本选择

- `T14` 的登记范围是 **`STATIC_ANALYSIS_ONLY`**。这允许 `T15` 的离线静态分析，**不允许** `T22`/`T23`/`T26` 的真机执行。执行授权必须由用户单独、明确给出，并覆盖整个依赖闭包。
- `T22` 尚未运行，因此还没有“依赖最少、不触碰 TEE/KeyMint/支付/认证/GPU/重启/块设备/宿主网络”的商业候选。`L53` 的 19 文件最小闭包只覆盖 `init`/`sh` 的启动依赖，不等于可安全运行的商业 ELF 候选。
- 签名状态保持 `NOT_VERIFIED`。自算 SHA-256 只证明字节一致，不能作为来源或授权链证明。

### 1.3 第三层阻塞：图形、输入、GPU 与 HAP 的观测空白

`T16` 的固定白名单只覆盖宿主健康与基础内核接口，**没有**采集 SurfaceFlinger、gralloc、`AHardwareBuffer`、dma-buf、input 设备、kgsl/DRM、GPU 固件或 HAP 安装/签名状态。任何“Android 图形桥接可用”“Adreno 750 可加速”“HAP 可运行”的说法目前都是 `NOT_OBSERVED`。

更重要的是：`ARCHITECTURE.md` 的硬约束明确写着“不借用宿主 `/dev/binder*`、AccessToken、HDF、GPU 或输入设备”。因此图形/输入桥接不是“补个探测就能做”，而是**当前架构边界直接禁止**；需要用户先改变范围与授权，才谈设计。

### 1.4 缺失前置一览（分别列出，不合并成“环境不足”）

| 前置 | 当前状态 | 直接影响的模块 | 最小动作 |
|---|---|---|---|
| Linux lab | `T11=PASS`（lab，仅 cgroup v1、无 Android 图形/输入） | `SAMgr`/`AppSpawn` 的多进程预演 | 可复用；图形/输入需另建 lab 或明确不预演 |
| RAM 引导 | `T07` 协议设计完成；设备侧 `REQUIRES_T16_GATE_CHECK` | 全部真机阶段 | 随 `T16` 补证后由 `T17` 验证 |
| 资源限制 | 独立 v1 子树未读回；`CGROUP_PIDS` 关闭 | `AppSpawn`、`Foundation`、多进程 `SAMgr` | 首轮单进程；多进程前单独评审 |
| 商业样本 | `L53` 已登记、19 文件闭包已分析；无执行授权 | `T22`/`T23`/`T26` | 用户另行授权 + `T22` 安全候选筛选 |
| 图形/输入/GPU 观测 | 0 条设备侧只读记录 | `RenderService`、`SceneBoard`、Surface/输入/GPU 桥接 | 新任务、新白名单、单独授权；不得在 `T16` 追加 |
| HAP 签名/安装语义 | 未观测 | HAP 原生应用 | Phase 1 不尝试；需商业签名与安装授权 |

---

## 2. 证据等级与读取口径

| 等级 | 本文件中的含义 | 可以推出 | 不能推出 |
|---|---|---|---|
| `PUBLIC_SOURCE` | 固定 commit 的公开源码单文件核对（`T12`） | 公开实现“期望”哪些节点、ioctl、配置项与服务名 | 商业 HarmonyOS 使用同一路径、同一权限或同一启动顺序 |
| `COMMERCIAL_OBSERVED` | 已授权商业展开树的路径/文件名枚举（`T15` 记录） | 该名称在镜像中出现过 | 该 ELF 的 ABI、依赖闭包、可执行性、配置语义 |
| `NOT_OBSERVED` | 本仓库没有可引用的商业路径、ABI 或设备观测 | 只能作为待验证假设 | 不能写成“存在”“可用”“已运行” |
| `BLOCKED` | 证据缺失，或当前架构/授权明确禁止 | 必须停在设计层 | 不能靠推测、名称或第三方适配绕过 |

补充口径：

- `PUBLIC_SOURCE` 的 `SAMgr`/`AppSpawn` 结论来自 [`openharmony-public-fixture.md`](../abi-analysis/openharmony-public-fixture.md)；该文件已声明“公开源码 ≠ 商业 HarmonyOS 用户态”。
- `COMMERCIAL_OBSERVED` 的服务路径来自 [`HARMONY-ABI.md`](../HARMONY-ABI.md) §3.6。它们不在 `ROOTFS-MANIFEST.json` 的 19 文件闭包内，**没有**逐文件哈希、`DT_NEEDED` 或重定位分析。
- 内核接口现状以 [`kernel-compat/gaps.md`](../kernel-compat/gaps.md) 与 `T16` 快照为准。`PID_NS`、`USER_NS` 已开启；**本路线图不默认要求换核**。
- 任何需要修改内核的结论只允许“离线设计 + 编译验证”，不得刷机、加载模块或修改当前设备。

---

## 3. 依赖图总览与阶段门禁顺序

### 3.1 证据化依赖图（实线=有证据的依赖方向；虚线=待验证假设）

```text
商业 init / PID 1
├─ SAMgr（SA 注册与发现）
│   ├─ AccessToken 服务（token 语义）
│   ├─ Foundation（Ability/Bundle/应用框架）
│   └─ RenderService ── SceneBoard
├─ AppSpawn（socket + cgroup）
│   └─ 应用进程 ── Foundation / Ark runtime / HAP
└─ HDF / ueventd（设备模型，本图不展开）

宿主侧（当前架构禁止接入，仅列设计对象）
Android SurfaceFlinger / gralloc / AHardwareBuffer  ···  RenderService / SceneBoard
Android InputManager / evdev                        ···  触摸输入
Adreno kgsl / DRM / Turnip(Vulkan)                  ···  GPU 加速
```

图中只有两条边有公开源码层面的直接证据：`init → SAMgr` 的 SA 注册/就绪语义，以及 `init/AppSpawn → cgroup/socket` 的副作用。其余边都是**待验证假设**，尤其 `Foundation`、`RenderService`、`SceneBoard` 的商业存在性与启动顺序均未观测。

**所有 `G0` 之后模块的共同内核前提**：`CONFIG_PID_NS=y`（已实测开启，不默认要求换核）、`CONFIG_USER_NS=y`（已开启）、`CONFIG_NAMESPACES` 及 mount/IPC/NET/UTS 子项、`CONFIG_SECCOMP`/`CONFIG_SECCOMP_FILTER`、`CONFIG_TMPFS`/`CONFIG_MEMFD_CREATE`、`CONFIG_MEMCG`；多进程另需 `CONFIG_CGROUP_PIDS`（当前**未启用**）。IPC 另需私有 `binderfs` 与 `/dev/access_token_id` 语义，但后者不是“挂个节点就可用”，其 ioctl 与权限必须在 `G3` 后逐项核对。任何缺失项只写“离线设计/编译验证”，不得在现有手机上补内核或加载模块。

### 3.2 阶段门禁顺序（不可跳级）

| 门 | 名称 | 进入条件 | 退出证据 | 本门允许 | 本门禁止 |
|---|---|---|---|---|---|
| **G0** | P1 RAM Runtime | 新 `T16=READY_FOR_P1` | `T17`–`T21` 全 `PASS`，20/20，R5 完整 | 私有 PID/Mount/IPC/Net/UTS、单进程、RAM tmpfs | 商业 ELF、宿主 Binder/GPU/输入、多进程 |
| **G1** | P2 静态闭包 | `T15=PASS` + 执行授权 | `T22` 安全候选与 SHA-256 闭包 | 离线筛选、依赖闭包核对 | 运行、上传、签名修改 |
| **G2** | P3 单 ELF | `G0` + `G1` + 当次 `T16` 复核 | `T23` 精确成功或失败证据 | 单次、单进程、默认无宿主设备 | 重试凑结果、跨版本拼库 |
| **G3** | P4 商业 `init` | `G2` + `T25=INIT_SAFE_FOR_SANDBOX` + init 授权 + 多任务硬限 | `T26` 真实 PID 1 与 7 张清单 | 裁剪后的私有 RootFS、遮蔽危险服务 | 返回 0 冒充成功、暴露宿主 Binder/电源/TEE |
| **G4** | 核心服务单服务验证 | `G3` + 本文件 + 单独服务授权 | 每个服务最小依赖闭包、首个失败点、零残留 | `SAMgr` → `AppSpawn` → `Foundation` 逐个验证 | 一次拉起整套服务、无数量硬限的多进程 |
| **G5** | 显示/合成桥接设计 | `G4` + 用户改变“不借用宿主 GPU/输入/Binder”范围 + 新威胁模型 | 离线设计、接口清单、失败即停方案 | 设计、静态核对、lab 预演 | 接管 Android 显示、复用宿主 SurfaceFlinger |
| **G6** | 输入与 GPU | `G5` 设计通过 + 新授权 | 隔离输入通道、GPU 故障隔离与温控证据 | 受限虚拟输入、GPU 只读/离屏实验 | 注入宿主 UI、重置宿主 GPU、加载厂商模块 |
| **G7** | HAP 原生应用 | `G6` + 合法 HAP 签名/安装授权 + 完整框架 | HAP 安装、启动、权限与回收证据 | 用户自有/已授权 HAP | 绕过签名、伪造 token、安装未授权商业 HAP |

`T27=PASS` 只表示本路线图满足验收，**不等于** `G0`–`G7` 任何一门通过。`P5` 里程碑也不等于 UI/桌面功能已实现。

---

## 4. 九个模块的证据、接口、风险与门禁

### 4.1 `SAMgr`

| 项 | 内容 |
|---|---|
| 证据级别 | `PUBLIC_SOURCE` + `COMMERCIAL_OBSERVED`（仅路径存在性） |
| 已观测 | 公开 `systemabilitymgr_samgr` 固定 commit `b664566aea…` 的 `samgr_standard.cfg` 与 `services/samgr/native/source/main.cpp`：SA 注册/就绪是普通用户态服务；注册失败后仍存在写 ready 的路径，单一 ready 标志不足以证明服务健康。商业展开树中见过 `libsamgr_proxy.z.so`、`libsamgr_common.z.so` 文件名。 |
| 未观测 | 商业 `SAMgr` 本体的 SHA-256、`DT_NEEDED`、Binder 特性位、SA 列表、启动顺序、SELinux 标签、与 `access_token_id` 的实际交互。 |
| 所需内核/宿主接口 | 私有 `binderfs` 实例与 `/dev/binder` 节点；`BINDER_VERSION`；`BINDER_FEATURE_SET`（公开源码 nr 30）及 AccessToken/真实 PID 位；`/dev/access_token_id`（misc 字符设备）；独立 mount namespace；seccomp 放行最小 IPC 系统调用；cgroup 计费。 |
| 安全风险 | SA 注册表是信任根：宿主 socket 或 Binder 泄漏会让实验进程注册/发现宿主服务；token 设备 `0666` 是额外攻击面；nr 30/31/32 在标准 Android Binder 上不存在，误报成功会造成身份伪造；线程/句柄耗尽可拖垮宿主。 |
| 准入门禁 | `G0` 已过；`G3` 之后才允许单服务验证；必须使用私有 `binderfs`，不得链接宿主 `/dev/binder*`；特性位必须逐项报告“支持/返回 `EINVAL`”，禁止伪造。 |
| 最小解除动作 | 先完成 `G0`–`G3`；再由 `T22` 式静态闭包锁定商业 `SAMgr` 本体与配置；对 `BINDER_FEATURE_SET`/token 节点做只读能力核对。当前不执行。 |

### 4.2 `AppSpawn`

| 项 | 内容 |
|---|---|
| 证据级别 | `PUBLIC_SOURCE` + `COMMERCIAL_OBSERVED`（仅二进制路径） |
| 已观测 | 公开 `startup_appspawn` 固定 commit `ed1d9b8520…`：`appspawn.cfg` 申请 pids cgroup、写 memcg；`standard/appspawn_service.c` 有 socket 事件处理。商业展开树 `system/bin/appspawn` 存在。 |
| 未观测 | 商业 `appspawn` 的配置、socket 路径、cgroup 路径、沙箱参数、UID/GID/SELinux 标签、是否依赖 `mksandbox`/`mknod`。 |
| 所需内核/宿主接口 | `CONFIG_CGROUP_PIDS` 与可委派的 pids 子树（当前宿主**未启用**）；v1 `memory` + `memsw` 独立子树；Unix domain socket；`/dev/pids` 或等价路径；`mknod`/mount 权限；AccessToken；SELinux 策略。 |
| 安全风险 | `AppSpawn` 是高权限孵化器：若写宿主 cgroup、挂载宿主路径或把 socket 暴露到宿主，可直接逃逸；缺少 pids 硬限时子进程可 fork 炸弹；memcg 写错层级会污染 Android 其他进程。 |
| 准入门禁 | 只能在 `G3` 之后；多进程必须有已验证的数量硬限，否则保持单进程策略并明确“不启动 `AppSpawn`”。`CGROUP_PIDS` 缺失时不得用 `RLIMIT_NPROC` 冒充。 |
| 最小解除动作 | 两条互斥路线：(a) 首轮不启动 `AppSpawn`，只做单进程 ELF；(b) 另立离线内核设计任务，设计 `CONFIG_CGROUP_PIDS=y` 的测试内核并只做编译验证，**不刷机**。当前无第三条路。 |

### 4.3 `Foundation`

| 项 | 内容 |
|---|---|
| 证据级别 | `NOT_OBSERVED` |
| 已观测 | 商业展开树中见过与 Ability 相关的 `libabilityms.z.so` 文件名；`T12` 的公开 `SAMgr`/`AppSpawn` 只提供相邻接口，不提供 Foundation 本体。第三方公开适配中的 `foundation-screen-only.json`/`foundation-app-core.json` 只是第三方配置，**不能**作为商业依赖边。 |
| 未观测 | Foundation 的商业二进制/配置、SA 集合、AbilityManager/BundleManager 依赖、Ark runtime 边界、数据目录、权限模型、启动顺序。 |
| 所需内核/宿主接口 | `SAMgr` + 私有 Binder；AccessToken 与权限数据库；`AppSpawn` 或等价应用进程孵化；应用数据目录与 mount 隔离；SELinux 标签；文件锁/共享内存；可能的 HDF 与图形接口。 |
| 安全风险 | 服务图不清时容易“一次拉起全部服务”，扩大攻击面；权限数据库与 token 若不可信，应用可越权；宿主数据目录或 socket 泄漏会造成跨边界读写；Ark runtime 的 JIT/可执行映射与 seccomp 冲突。 |
| 准入门禁 | 必须在 `SAMgr` 单服务验证之后；依赖边必须有商业静态证据或明确标 `NOT_OBSERVED`；不得把公开 OpenHarmony Foundation 的可运行性外推到商业版本。 |
| 最小解除动作 | 先补商业展开树的只读路径/配置清单（新授权、静态）；再按 `SAMgr → Foundation` 的单服务顺序验证。当前只写依赖，不编码。 |

### 4.4 `RenderService`

| 项 | 内容 |
|---|---|
| 证据级别 | `NOT_OBSERVED` |
| 已观测 | 无。`T12` 未固定 OpenHarmony 图形仓 commit；`T15` 的 19 文件闭包不含 RenderService；现有归档也没有其商业路径。 |
| 未观测 | 商业 `RenderService` 是否存在、依赖、IPC 接口、缓冲区格式、同步 fence、GPU/显示后端、配置与权限。 |
| 所需内核/宿主接口 | 显示输出（DRM/KMS 或 Android Surface 桥接）；`dma-buf` heaps；gralloc/mapper；`sync_file` fence；共享内存；Binder/IPC；GPU 驱动或软件光栅化；VSync/时钟。 |
| 安全风险 | 跨进程缓冲区导入/导出可造成越界映射与信息泄漏；直接接管显示会遮挡或伪造 Android UI；GPU 命令提交可影响宿主稳定性；VSync/线程模型不当会造成挂起。 |
| 准入门禁 | 只能在 `G4` 之后、`G5` 设计通过后；当前禁止任何显示接管；不得复用宿主 SurfaceFlinger/gralloc 作为“透明桥”。 |
| 最小解除动作 | 先做商业路径与配置的只读盘点（需新授权），再写离线接口/威胁模型；在此之前不创建 `graphics/` 业务代码。 |

### 4.5 `SceneBoard`

| 项 | 内容 |
|---|---|
| 证据级别 | `NOT_OBSERVED` |
| 已观测 | 无。不能因为 OpenHarmony 有同名组件就假定商业镜像存在或可启动。 |
| 未观测 | 商业 `SceneBoard` 的二进制、SA 依赖、窗口模型、与 `RenderService`/Foundation 的 IPC、输入分发、动画/合成策略。 |
| 所需内核/宿主接口 | `RenderService` 的合成/显示接口；窗口管理 IPC；输入事件通道；共享内存/fence；应用生命周期与 Ability 框架；GPU 或软件合成。 |
| 安全风险 | 窗口管理是 UI 信任边界：错误实现会造成点击劫持、焦点窃取、屏幕内容泄漏；输入分发与显示合成耦合，任一泄漏都可能影响宿主。 |
| 准入门禁 | `G5` 之后，且 `RenderService` 已有可验证的最小显示路径；不得先写桌面/窗口 UI 再补隔离。 |
| 最小解除动作 | 与 `RenderService` 同批做静态盘点；先证明最小窗口/缓冲区路径，再谈多窗口。当前只记录依赖。 |

### 4.6 Android `Surface` / `AHardwareBuffer` 图形桥接

| 项 | 内容 |
|---|---|
| 证据级别 | `NOT_OBSERVED`；桥接准入 `BLOCKED` |
| 已观测 | 只观测到宿主是 Android 16 / SM8650 / 4 KiB 页；**没有** SurfaceFlinger、gralloc、`AHardwareBuffer`、dma-buf 的设备侧只读记录。 |
| 未观测 | 宿主 `SurfaceFlinger` 版本与 Binder 接口、gralloc mapper 能力、`AHardwareBuffer` 格式/用法位、fence 语义、缓冲区所有权与生命周期。 |
| 所需内核/宿主接口 | 宿主 `SurfaceFlinger`/`gralloc`/`libgui` Binder 与 HAL；`AHardwareBuffer` 分配/导入；`dma-buf` heaps；`sync_file`；EGL/GLES 或 Vulkan；跨进程 FD 传递。 |
| 安全风险 | 这是最大的宿主攻击面：向不可信商业用户态开放宿主合成器/Binder，等于把 Android UI 与图形内存暴露给实验进程；缓冲区导入可导致 GPU 内存破坏；输入与显示联动可伪造/截取宿主界面。 |
| 准入门禁 | **当前架构硬禁止**（不借用宿主 Binder/GPU/输入）。只有用户明确改变范围、给出新授权与威胁模型后，才允许 `G5` 的离线设计；仍不得直接接管宿主显示。 |
| 最小解除动作 | 先由用户决定是否存在“离屏/无宿主 Binder”的替代路径（如软件合成到实验内缓冲区）；没有该决定就保持 `BLOCKED`，不写桥接代码。 |

### 4.7 触摸输入桥接

| 项 | 内容 |
|---|---|
| 证据级别 | `NOT_OBSERVED`；桥接准入 `BLOCKED` |
| 已观测 | 无 `/dev/input`、InputManager、uinput 或注入通道的设备侧记录；`T16` 白名单未覆盖。 |
| 未观测 | 宿主输入设备节点与权限、InputManager Binder 接口、事件格式、uinput 可用性、SELinux 约束、触摸坐标与显示映射。 |
| 所需内核/宿主接口 | evdev/`/dev/input` 或 uinput；宿主 InputManager（若走 Android 桥）；显示坐标/变换；事件时间戳与同步；隔离的虚拟输入设备。 |
| 安全风险 | 输入注入可直接操作宿主 UI、绕过锁屏或窃取按键；错误坐标映射会造成误触；共享输入设备会把实验事件泄漏到 Android。 |
| 准入门禁 | `G5` 显示路径确定之后，且只允许“实验内虚拟输入”，禁止向宿主 InputManager 注入；需单独授权与可审计的事件日志。 |
| 最小解除动作 | 先确认是否存在不触碰宿主输入服务的虚拟设备路径；否则保持 `BLOCKED`。当前不写输入代码。 |

### 4.8 Adreno 750 GPU 加速（Turnip/Vulkan vs Android 宿主桥接）

| 项 | 内容 |
|---|---|
| 证据级别 | `NOT_OBSERVED`；加速准入 `BLOCKED` |
| 已观测 | `T16` 只确认 SoC 为 SM8650；**GPU 型号、kgsl/DRM 节点、固件、驱动版本均未只读确认**。任务书中的“Adreno 750”暂按产品名记录，不作为已观测事实。 |
| 未观测 | `/dev/kgsl-3d0`、DRM render node、dma-buf heaps、GPU 固件加载、Vulkan loader/ICD、Turnip 可用性、温控/功耗与宿主 GPU 共享方式。 |
| 所需内核/宿主接口 | 方案 A：Turnip/Vulkan + 可用的 DRM/kgsl 接口 + dma-buf + 固件（公开 Mesa 路径，尚未在本仓库固定 commit）；方案 B：Android 宿主 GPU 桥接（需要宿主 gralloc/EGL/Vulkan 与 Binder/HAL）。两条路都需要独立的安全与授权评审。 |
| 安全风险 | GPU 是共享硬件：命令提交、内存映射或固件错误可导致宿主 GPU 复位、画面损坏或数据泄漏；厂商闭源驱动/固件涉及许可与不可审计代码；温控与功耗会影响手机可用性。 |
| 准入门禁 | `G6` 之后；`G0`–`G4` 全程禁止 GPU；不得加载厂商模块、不得重置宿主 GPU、不得把 Turnip 可用性写成商业 GPU 已验证。 |
| 最小解除动作 | 先做 GPU 节点/驱动的只读盘点（新任务、新白名单、单独授权）并固定 Turnip 公开 commit；再决定 A/B 路线。当前只做离线设计比较，不编译上机。 |

### 4.9 HAP 原生应用运行的前置依赖

| 项 | 内容 |
|---|---|
| 证据级别 | `NOT_OBSERVED`；商业 HAP 执行 `BLOCKED` |
| 已观测 | 无 HAP、签名、安装器、BundleManager 或 AbilityRuntime 的商业证据；现有静态闭包只覆盖 `init`/`sh`。 |
| 未观测 | HAP 包格式与签名链、BundleManager、AbilityRuntime/ArkCompiler、应用沙箱 UID、数据目录、权限/token、安装与升级流程、HAP 与 Foundation/图形/输入的接口。 |
| 所需内核/宿主接口 | 文件系统与 mount 隔离；应用数据目录；UID/GID 与 SELinux；AccessToken/权限数据库；Binder/IPC；图形与输入；Ark runtime 的可执行映射/JIT；安装器与签名验证。 |
| 安全风险 | 绕过签名或伪造 token 会破坏商业信任链；未授权 HAP 可能携带恶意代码；应用沙箱依赖 SELinux/UID/挂载多层，任一缺失都可能越权；JIT 与 seccomp 冲突会迫使放宽策略。 |
| 准入门禁 | 最后一道门 `G7`：必须 `G6` 完成、有合法签名/安装授权、完整框架与回收证据；Phase 1 不尝试。 |
| 最小解除动作 | 无 Phase 1 内动作。若要继续，先由用户提供合法 HAP 与安装授权，并另立任务评估签名链与沙箱；不得用自制包冒充商业 HAP。 |

---

## 5. 依赖边与“先做什么”排序

### 5.1 有证据的边

| 边 | 证据 | 强度 |
|---|---|---|
| `init → SAMgr` | 公开 `samgr_standard.cfg`/`main.cpp` 的 SA 注册与 ready 语义 | `PUBLIC_SOURCE`，仅公开实现 |
| `init → AppSpawn` | 公开 `startup_init` 配置引用 `appspawn`；`appspawn.cfg` 申请 pids/memcg | `PUBLIC_SOURCE`，仅公开实现 |
| `AppSpawn → cgroup/socket` | 公开 `appspawn.cfg` 与 `appspawn_service.c` | `PUBLIC_SOURCE`，仅公开实现 |
| `SAMgr → AccessToken` | 公开 IPC 头文件与 `security_access_token` 接口对照；商业 `BINDER_FEATURE_SET` 未观测 | `PUBLIC_SOURCE` + `NOT_OBSERVED` |

### 5.2 待验证假设（不得写成事实）

- `SAMgr → Foundation`、`Foundation → RenderService`、`RenderService → SceneBoard` 的具体启动顺序。
- 商业 `AppSpawn` 是否使用与公开实现相同的 `/dev/pids`、`/dev/memcg`、socket 路径。
- 商业 `RenderService`/`SceneBoard` 是否存在、是否可作为独立进程启动。
- Android Surface/`AHardwareBuffer` 能否在不暴露宿主 Binder 的前提下提供最小显示。
- Adreno 750 的 Turnip 路径是否可用、是否需要固件/内核接口。
- HAP 的签名与安装链是否可在隔离环境内完整复现。

### 5.3 推荐的下一阶段顺序

1. **先解 `T16`**：这是唯一能解锁任何真机证据的门；不做这一步，后面全是设计。
2. **`T22` 先筛选，不执行**：在获得执行授权前，只做静态闭包与安全能力筛选；无安全候选就 `NO_SAFE_CANDIDATE`。
3. **`G2` 单 ELF 成功后，才谈 `G3` 商业 `init`**：`T25` 的静态审计必须先给出 `INIT_SAFE_FOR_SANDBOX`。
4. **`G4` 按 `SAMgr → AppSpawn → Foundation` 逐个验证**：每个服务单独闭包、单独门禁、单独回收；不得整套拉起。
5. **`G5` 图形/输入最后才设计**：先解决“是否允许宿主桥接”的范围问题，再写代码；当前不写 UI/桌面。
6. **`G6`/`G7` 只在有 GPU/HAP 授权时推进**：Phase 1 不承诺。

---

## 6. 安全边界与明确不做

- 不刷机、不 `fastboot`、不 `kexec`、不重启、不改 Recovery/SELinux/AVB、不读写物理块设备、不加载内核模块。
- 不向手机写实验文件；未过新 `T16` 前，`T17`–`T20`、`T23`、`T26` 的设备调用保持 `0`。
- 不借用宿主 `/dev/binder*`、AccessToken、HDF、GPU、输入设备；私有 `binderfs` 只提供实例边界，不提供鸿蒙身份语义。
- 真机不执行商业 ELF；lab-only 仅按 `TASKS.md` R12 的逐次授权在一次性 VM 中执行；不安装商业 HAP、不修改签名、不伪造 token/返回值、不用 `LD_PRELOAD` 伪造 PID 1。
- 不在 P4 之前写桌面/窗口/UI/GPU/HAP 业务代码；内核改动只允许离线设计与编译验证。
- 不把 `PUBLIC_SOURCE`、`COMMERCIAL_OBSERVED`（路径存在）、lab 结果或静态分析写成“已运行”“已通过真机”。

---

## 7. 验收与复现

`T27` 的验收只针对本文件与 `TASKS.md`，不产生任何设备调用：

```sh
cd <repo-root>
test -f docs/NEXT-ROADMAP.md
grep -c '^### 4\.' docs/NEXT-ROADMAP.md          # 期望 9
grep -c 'PUBLIC_SOURCE\|COMMERCIAL_OBSERVED\|NOT_OBSERVED\|BLOCKED' docs/NEXT-ROADMAP.md
```

另用仓库的文档清洁度检查确认全文没有主机绝对路径；本文件只使用仓库相对链接。

判据：

1. 第 4 节包含 9 个子模块，且每个模块都有证据级别、所需接口、安全风险、准入门禁与最小解除动作。
2. 第 3.2 节给出 `G0`–`G7` 的不可跳级顺序，第 1 节先列当前首个阻塞与解除动作。
3. 全文没有把路径存在写成 ABI 已确认，没有把设计写成已实现，没有 UI/桌面编码。
4. 未执行任何 ADB 命令；未修改 `docs/NEXT-ROADMAP.md` 与 `TASKS.md` 之外的仓库文件。

后续任务入口：`T28` 最终交付审计。`T27=PASS` 只代表路线图合格，不代表 `P5` 功能完成，也不改变 `T16=BLOCKED` 与 `P1` 未准入的事实。
