# ADR-001-V8 决策提案：Mac Lab VM 宿主机 NAT 联网验证（V8a，实测华为应用市场与商用 HAP 安装）与 GPU 硬件加速路线取舍（V8b）

- **日期**：2026-12-17
- **状态**：**`PROPOSED`**（涉及放宽“零网络隔离”边界，须经用户明确批准后方可实施；V7c 零网络基线 `76/76 × 3 PASS` 保持 100% 原样不动）
- **证据范围**：**`LAB_ONLY_NOT_DEVICE_EVIDENCE`**（macOS ARM64 Lab VM，不触碰真机、不修改任何商业镜像）

---

## 1. 背景与现状定位

用户在实时体验 V7c 商业 HarmonyOS 6 主屏桌面后，提出两项核心痛点与诉求：
1. **画面卡顿（缺 GPU 硬件加速）**；
2. **无网络（核心诉求是验证能否通过华为应用市场下载、安装并运行商业鸿蒙应用）**。

经只读核查当前内核与商业镜像：
- **GPU 现状**：当前使用纯 CPU 解释型软渲染（零-JIT Mesa `softpipe`）+ `5 Hz` 软件 VSync。原因有两层：(a) Apple `Virtualization.framework` 的 `VZVirtioGraphicsDeviceConfiguration` 仅提供 2D VirtIO-GPU scanout，**官方 API 不支持向 Linux guest 透传 3D/VirGL/Venus 或 Apple Metal GPU**；(b) 商业 SELinux `enforcing=1` 禁止 `render_service` 申请 `execmem`，导致带 LLVM JIT 的 Mesa `llvmpipe` 被拦截。
- **网络现状（技术已高度就绪）**：
  - 已核实 `6.6.101-erofs-v7b` 内核**已内置 `CONFIG_VIRTIO_NET=y`、`CONFIG_INET=y`、`CONFIG_IPV6=y`、`CONFIG_PACKET=y`**（无需重编内核）；
  - 已核实商业 `system.img` 的 `/system/profile/netmanager.json` **已默认常驻 `SA 1157 (libethernet_manager.z.so)`**（`run-on-create: true`），连同 `SA 1151 (net_conn_manager)`、`SA 1156 (dns_resolver)` 与 `libdhcp_client.z.so` 一并随 `netmanager` 启动；
  - Apple `Virtualization.framework` 原生提供 `VZVirtioNetworkDeviceConfiguration` + `VZNATNetworkDeviceConfiguration`（普通用户权限即可，**无需 `sudo`，不改动 macOS 宿主机网络配置**），可向 guest 暴露标准 `eth0` VirtIO 网卡，由 macOS `vmnet` 提供 NAT 共享与 DHCP/DNS。

---

## 2. 方案拆分与技术取舍

### 2.1 V8a（推荐先做，快速验证核心诉求）：独立 NAT 联网模式 + 实测华为应用市场与商用 HAP 安装

- **实现方式**：
  - 保留 V7c 零网络基线（`v7c.py`、`runner_v7c_gui.m`、`artifacts/adr001-v7c/`）100% 原样未动；
  - 新增独立的 **V8a** 启动入口（`tools/vm_lab/v8a.py` + `tools/vm_lab/runner_v8a_net.m`），仅在用户显式启用时挂载 1 块 `VZVirtioNetworkDeviceConfiguration`（`VZNATNetworkDeviceConfiguration`）；
  - 观察商业 `SA 1157 (ethernet_manager)` 对 `eth0` 的原生识别、DHCP 获址、DNS 解析与公网连通性；若部分商业应用只认 `Wi-Fi` 不认 `Ethernet`，仅记录真实行为（绝不修改商业二进制）；
  - 可按需将纯内存稀疏 F2FS `/data` 适当扩容（如 `6,144 MiB`，仍为纯内存零落盘）以容纳应用市场下载与解压空间；
  - 实测打开 **`AppGallery`（华为应用市场）**，验证目录加载、搜索、下载商业正式签名 HAP、触发内核真实 CodeSign + XPM 验签安装并启动运行。
- **隔离边界变更与保留红线（重要披露）**：
  - **变更项**：允许该 V8a 实验实例访问宿主机 NAT 出站网络（`networkDevices.count == 1`）；闭源商业镜像内的服务（应用市场、华为云服务、遥测等）将可访问公网并共享宿主机网络出口（且需知悉 macOS `VZNATNetworkDeviceConfiguration` 可路由宿主机可达网段）。
  - **严格保留不变项**：5 块盘严格只读且前后 SHA-256 不变、**零宿主目录共享 (`directorySharingDevices=0`)**、**零 USB 控制器直通 (`usbControllers=0`)**、**零真机触碰**、**SELinux `enforcing=1` 原样未动**、**真实内核 CodeSign/XPM 原样未动**、**纯内存 `/data` 重启即清空**、`LAB_ONLY_SOFTWARE_HUKS_AND_USERIAM_NON_TEE` 不伪造任何硬件证明。
- **诚实预期（可能遇到的真实业务门禁）**：
  - 免登录浏览与下载普通官方签名 HAP 有望直接走通完整“下载 → 内核 CodeSign 验签 → BMS 安装 → `appspawn` 启动”闭环；
  - 涉及华为账号登录、风控校验或依赖硬件 TEE `HuksHdiAttestKey` / 真机 `oeminfo` SN/UDID 的接口，可能被华为云端风控拒绝——我们承诺不伪造硬件证明，按真实日志如实诊断落点。

### 2.2 V8b（GPU 流畅度路线取舍）

| 选项 | 方案 | 流畅度预期 | 工程代价与架构影响 | 与 OnePlus 12 (SM8650) 真机的关系 |
|---|---|---|---|---|
| **选项 B1（轻量，沿用 Apple VZ）** | 适度调低虚拟分辨率（如 `540×960`）并测试 `10–15 Hz` LTPS 软件 VSync（需实测不复现 `sysfreeze-render_service`） | 较当前 `5 Hz` 略有改善，仍明显逊于真机 | 极低（1 小时内可验证，不换虚拟化引擎） | 纯 macOS VM 参数，真机剥离 |
| **选项 B2（Mac 端硬件 3D，引入新虚拟化架构）** | 迁移/并行一套 **QEMU (HVF) + VirtIO-GPU 3D (VirGL / Vulkan Venus → macOS MoltenVK/Metal)** + 开源 Mesa VirGL/Venus 后端 | 接近真机 30–60 fps | **高**（引入新虚拟化引擎与 3D 渲染管线，需单独排期联调 SELinux 策略与 Mesa Venus musl 构建） | 仅服务 Mac 桌面体验；真机仍改用 Adreno 750 |
| **选项 B3（终局路线：直奔真机 GPU）** | Mac VM 专注系统能力与商店/应用功能验证，把硬件 GPU 精力投入 **OnePlus 12 / SM8650 Adreno 750** | 真机原生满帧 | 零 Mac 专属沉没成本，但需先过 `T03`/`T16` 真机只读门禁 | **最终目标直达路径** |

---

## 3. 请审阅决策

1. **是否批准实施 V8a**：放宽独立 V8a 实验实例的网络边界（接入 Apple `VZNATNetworkDeviceConfiguration` 宿主机 NAT，保留其余全部隔离与安全红线，保留 V7c 无网基线不动），立即实测商业 HarmonyOS 6 联网与 **华为应用市场（AppGallery）下载/安装/运行商业 HAP**？
2. **关于 GPU 流畅度（V8b）偏好**：
   - 在 V8a 跑通商店测试后，是否顺手先测 **B1（低成本略提速）**；
   - 是否需要投入 **B2（QEMU + Metal 硬件 3D）**，还是 Mac VM 以功能验证为主、把 GPU 硬件加速留给 **B3（OnePlus 12 / SM8650 真机）**？
