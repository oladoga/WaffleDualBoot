# ADR-001-V8a：宿主机 NAT 联网（`eth0`）+ 商业华为应用市场（AppGallery）在线商店与账号登录门禁实证报告

- **日期**：2026-12-17
- **状态**：**`PASS`（联网与在线应用商店链路贯通；下载安装需用户本人在实时窗口登录华为账号完成）**
- **证据范围**：**`LAB_ONLY_NOT_DEVICE_EVIDENCE`**（经用户明确批准 ADR-001-V8a 放宽独立 V8a 实验实例的出站 NAT 网络边界；V7c 零网络基线 `76/76 × 3 PASS` 保持 100% 原样未动）
- **保留不变的安全红线**：5 块盘严格只读且前后 SHA-256 零变动、零宿主目录共享（`directorySharingDevices=0`）、零 USB 控制器直通（`usbControllers=0`）、零真机触碰、SELinux `enforcing=1` 原样未动、真实内核 CodeSign/XPM 原样未动、纯内存 F2FS `/data`（重启即清空）、`LAB_ONLY_SOFTWARE_HUKS_AND_USERIAM_NON_TEE` 不伪造任何硬件证明。

---

## 1. 零改内核、零改商业镜像实现联网的原理

- **内核能力**：复用已验证的 `6.6.101-erofs-v7b` 内核（已内置 `CONFIG_VIRTIO_NET=y`、`CONFIG_INET=y`、`CONFIG_IPV6=y`、`CONFIG_IP_MULTIPLE_TABLES=y`、`CONFIG_BPF_SYSCALL=y`、`CONFIG_CGROUP_BPF=y`）。
- **宿主机侧**：独立 V8a 启动器（[`runner_v8a_net.m`](../../tools/vm_lab/runner_v8a_net.m) 与 [`runner_v8a_gui.m`](../../tools/vm_lab/runner_v8a_gui.m)）挂载 1 块 `VZVirtioNetworkDeviceConfiguration` + `VZNATNetworkDeviceAttachment`（macOS 用户态 `vmnet` NAT，无需 `sudo`，不修改宿主机网络配置）。
- **商业 HarmonyOS 6 侧**：商业 `/system/profile/netmanager.json` 默认常驻的 **`SA 1157 (libethernet_manager.z.so)`** 自动监听到 `eth0` (`oper=up carrier=1`)，调用 `wifi_manager_service` 内建 `libdhcp_client.z.so` 完成 DHCP 获址与 DNS 注入（`OnIpSuccess`），状态栏自动亮出 `<···>` 以太网已连接图标，`netmanager` 与 `netsysnative`（含 eBPF 程序）全通，**零新增阻塞型 SELinux AVC**。

---

## 2. 实测结果台账

| 实验轮次 | 产物 / Session | 网络与流量实证 | 商业华为应用市场（AppGallery）实测表现 |
|---|---|---|---|
| **探路实测 0a** | 仓外 `attempt-0-recon` (`fe3643c7fae99061`) | `eth0` `oper=up carrier=1`，`EthernetService` `172` 命中、`DhcpClient` `78` 命中、`OnIpSuccess` 5× | 启动 `com.huawei.hmsapp.appgallery` + `AppGalleryService`，点击 `同意` 后在线加载 **`探索` 首页**（`铁路12306`、`千问`、`交管12123`）与 **`游戏` 榜单页**（`梦幻花园`、`异人之下`、`植物大战僵尸2` 等高清封面） |
| **探路实测 0b** | 仓外 `attempt-0b-raw` (`f0ae2ec60b61015c`) | `rx = 27,715,000 B`（~26.4 MiB），`tx = 649,295 B` | 在 `探索` 首页点击特色卡片 **`[安装]`** → 商业系统原生弹出 **`登录华为账号`**（`com.huawei.hms.huaweiid:hms/account`，`pid 10911`，`289 MiB` RSS，支持手机号/邮箱密码及 **`其他方式登录`**） |
| **正式脱敏验收 Attempt 1** | [`attempt-1.json`](../../artifacts/adr001-v8a/attempts/attempt-1.json) (`fe6ac5de97a03140`) | **`80/80 PASS`**（`260,344 ms`）；`rx = 33,356,623 B`（~31.8 MiB），`tx = 747,423 B`，`1,761` 次商业签名核验，192 包全装，0 `appfreeze` / 0 OOM / 0 关键崩溃 | 在线加载 `探索` 首页并点入 **`星巴克`** 官方详情页（`3.7 · 130个评分 · 135万次安装` + 完整预览图与底部蓝色 **`[安装]`** 按钮） |

> **诚实边界说明**：HarmonyOS 6 零售版华为应用市场点击应用 `[安装]` 时，原生要求登录真实华为账号（`com.huawei.hms.huaweiid`）。自动化测试绝不持有或伪造用户账号凭据；已完成脱敏验收并交付实时交互窗口 **`HarmonyOS 6 V8a NAT.app`**，由用户本人登录华为账号后亲自验证下载、内核真实 CodeSign 安装与第三方应用运行，随后即可正式转入 **OnePlus 12 (Qualcomm SM8650)** 真机移植阶段。

---

## 3. 产物索引与实时联网窗口启动方式

- **仓库新增产物**：[`tools/vm_lab/runner_v8a_net.m`](../../tools/vm_lab/runner_v8a_net.m)、[`tools/vm_lab/runner_v8a_gui.m`](../../tools/vm_lab/runner_v8a_gui.m)、[`tools/vm_lab/v8a_init.c`](../../tools/vm_lab/v8a_init.c)、[`tools/vm_lab/v8a.py`](../../tools/vm_lab/v8a.py)、[`tests/test_vm_lab_v8a.py`](../../tests/test_vm_lab_v8a.py)、[`artifacts/adr001-v8a/`](../../artifacts/adr001-v8a/)。
- **在 Mac 桌面启动联网版 HarmonyOS 6 窗口**（原生 `.app` 独立常驻，支持键盘直输账号验证码与鼠标触控）：

```bash
python3 tools/vm_lab/v8a.py gui --detach
```
