# ADR-005: HarmonyBoot 启动链与硬件依赖只读审计及解耦架构设计

> 状态：**OFFLINE_AUDIT_AND_ARCH_ONLY（零真机操作、零 UFS 写入、零持久部署）**  
> 适用目标：OnePlus 12（`SM8650` / `waffle` / `CPH2581`，`_b` 槽），基于现有 `6.1.157` 共用内核（Android 16 + HarmonyOS 6 标准 SELinux `Enforcing` 双系统）。  
> 独立性声明：本架构与 `v41r11` 稳定性/内核软件看门狗任务严格解耦，独立开发、独立验收；不修改现有 `v39`/`v40`/`v41` 任何已封存镜像或引导基线。
> 总体优先级：**P1** 解决 HarmonyOS NEXT `134.7 s` 异常并实现稳定运行（`v41r11`） → **P2** HarmonyBoot 最小显示与实体按键（步骤 4–5） → **P3** 早期 USB 通信与目标系统接管（步骤 6）。

---

## 1. 启动链与硬件依赖只读审计

以下所有事实均来自对当前共用 `6.1.157` GKI 内核配置（`kernel.config`）、实体一加 12 历史启动 `dmesg`、以及只读提取的 `vendor_dlkm` 模块依赖表（`modules.dep` / `modules.load`，共 588 项）的离线只读核查。**任何编译配置存在均不视为运行期已验证；实机行为统一标注为待步骤 4–6 真机实证。**

### 1.1 显示子系统（SimpleDRM / FBDEV vs DRM KMS）

| 检查项 | 实际共用 `6.1.157` 内核 / 实机日志事实 | 结论与影响 |
|---|---|---|
| `CONFIG_FB` | `# CONFIG_FB is not set` | **不存在 `/dev/fb0` 与 `FBDEV` 模拟层** |
| `CONFIG_DRM_SIMPLEDRM` | `# CONFIG_DRM_SIMPLEDRM is not set` | **当前共用内核未启用 SimpleDRM** |
| `CONFIG_SYSFB_SIMPLEFB` | `# CONFIG_SYSFB_SIMPLEFB is not set` | 未启用通用 `simple-framebuffer` |
| `CONFIG_VT` | `# CONFIG_VT is not set` | 无内核虚拟终端 / `fbcon` |
| `CONFIG_DRM_KMS_HELPER` | `=y`（内置） | DRM KMS 核心与 dumb buffer 能力已内建 |
| ABL 显存保留区 | `dmesg @ 0.000s`: `reserved mem: 0xd5100000..0xd7bfffff (44032 KiB) splash_region` | 高通 ABL 传递的是供 `msm_drm` 接管的 `cont_splash` 区域，而非 `simple-framebuffer` |
| 主显示驱动 | `msm_drm.ko`（`vendor_dlkm`，`dmesg @ 2.316s`：`Initialized msm_drm 1.4.0 for ae00000.qcom,mdss_mdp on minor 0`，`cont_splash enabled in 1 of 2 display(s)`） | 依赖 `drm_display_helper`、`sync_fence`、`altmode-glink`、`hdcp_qseecom_dlkm`、`oplus_trackpoint_report`、`msm_kgsl` 等模块 |

**关键审计发现**：
1. 此前若仅凭其他内核经验假设存在 `SimpleDRM` / `/dev/fb0` 会在一加 12 上直接失败。**实际共用 `6.1.157` 内核未开启 `CONFIG_FB` 和 `CONFIG_DRM_SIMPLEDRM`**。
2. 因此 HarmonyBoot 显示后端必须抽象为可插拔接口，并同时提供：
   - **`drm_kms` 后端（SM8650 主力）**：直接通过 Linux 标准 DRM UAPI ioctl（`DRM_IOCTL_MODE_CREATE_DUMB` / `MAP_DUMB` / `SETCRTC`）绘制纯 CPU 帧缓冲，**零 `libdrm`、零 GPU/EGL 依赖**；
   - **`fbdev` 后端（可选兼容）**：仅在未来内核启用 `SimpleDRM`/`FBDEV` 或虚拟实验环境存在 `/dev/fb0` 时使用；
   - **`mem_ppm` / `null` 后端**：用于离线单测与无显示环境安全降级（显示失败绝不阻塞默认启动）。
3. **待步骤 4 真机最小验证（`UNVERIFIED_REQUIRES_DEVICE_EVIDENCE`，严格单变量）**：
   - 使用独立单文件最小探针 [hb_step4_drm_probe.c](../../tools/sm8650_port/harmonyboot/hb_step4_drm_probe.c)（交叉编译静态产物 `artifacts/harmonyboot/hb_step4_drm_probe.arm64`），**不同步引入 USB、实体按键、看门狗与完整图形菜单**；
   - 首轮动作仅限：如实探查 `/dev/fb0` 是否缺失 → 打开 `/dev/dri/card0` 渲染简单文字（`HARMONYBOOT STEP4 DRM`）与 3 组基础色块 → 销毁 dumb buffer、`DRM_IOCTL_DROP_MASTER` 并关闭 fd → 移交原厂 Android 16；
   - 首轮验收矩阵：连续启动（多次 RAM-only 引导无回归）、亮屏、息屏、唤醒、SurfaceFlinger / QTI HWC3 显示接管无异常，以及 Android 16 SELinux `Enforcing` 保持不变。

### 1.2 实体按键与三段式开关

| 输入设备 | 内核配置 | 模块来源与依赖 | 实机 `dmesg` 首次注册时刻 | 对应按键 |
|---|---|---|---|---|
| `gpio-keys` | `CONFIG_KEYBOARD_GPIO=y`、`CONFIG_INPUT_EVDEV=y` | 依赖 `pinctrl` / `spmi` 驱动先完成 probe | `1.361 s`（`/devices/platform/soc/soc:gpio_keys/input/input0`） | 音量键（依板级 DT 映射，待步骤 5 实测键码） |
| `pmic_pwrkey` | `pm8941-pwrkey.ko`（模块） | `vendor_dlkm`，依赖 `qcom-pon.ko`、`spmi-pmic-arb`、`pinctrl-spmi-gpio.ko`（`1.425 s`） | `1.942 s` | 电源键（`KEY_POWER`） |
| `pmic_resin` | `pm8941-pwrkey.ko`（模块） | 同上 | `1.946 s` | 高通 PMIC RESIN 键（通常映射 `KEY_VOLUMEDOWN`，待步骤 5 实测确认） |
| `oplus,hall_tri_state_key` | `oplus_bsp_tri_key.ko`（模块） | `vendor_dlkm`，依赖 `panel_event_notifier.ko` | `2.184 s` | 一加 12 三段式开关（第一版不强依赖，留接口后续评估） |

**关键审计发现**：
1. 尽管 `CONFIG_KEYBOARD_GPIO=y` 内建，但 **`pmic_pwrkey` 与 `pmic_resin` 属于 `vendor_dlkm` 可加载模块（`pm8941-pwrkey.ko` + `qcom-pon.ko` + `pinctrl-spmi-gpio.ko`）**。在最早期未加载模块前，`evdev` 节点尚未全部出现。
2. **开机残留电源键过滤（硬需求）**：长按电源键开机进入菜单时，电源键可能仍处于按下态或在释放瞬间产生孤立 `value=0` 事件。输入模块必须：
   - 打开 `evdev` 后立刻用 `EVIOCGKEY` 检测初始按下状态；若 `KEY_POWER` 已处于按下态，标记 `power_held_at_boot = true`，**必须先观察到一次释放（`value == 0`）后，再收到一次全新的按下（`value == 1`）才允许确认**；
   - 同时丢弃未先见过新按下的孤立释放事件，并设置启动初期防抖护栏（默认 `350 ms`），彻底避免长按开机直接误触发确认；
   - 输入设备缺失或打开失败时绝不阻塞正常倒计时启动。

### 1.3 USB Gadget / ConfigFS / CDC-ACM / DWC3 / PHY / UDC

| 组件 | 共用 `6.1.157` 状态 | 说明 |
|---|---|---|
| `CONFIG_USB_DWC3` / `DUAL_ROLE` / `QCOM` | `=y`（内置） | DWC3 核心已内建 |
| `CONFIG_USB_GADGET` / `CONFIG_USB_CONFIGFS` | `=y`（内置） | ConfigFS USB Gadget 框架已内建 |
| `CONFIG_USB_CONFIGFS_ACM` / `CONFIG_USB_F_ACM` / `CONFIG_USB_U_SERIAL` | `=y`（内置） | CDC-ACM（`/dev/ttyGS*`）已内建，无需额外内核编译 |
| `CONFIG_USB_CONFIGFS_F_FS` / `CONFIG_USB_F_FS` | `=y`（内置） | Android ADB FunctionFS 已内建 |
| `CONFIG_TYPEC` / `CONFIG_TYPEC_UCSI` | `=y`（内置） | Type-C 核心已内建 |
| SM8650 胶水与 PHY 模块 | **`.ko`（`vendor_dlkm`）** | `repeater.ko`、`redriver.ko`、`pinctrl-spmi-gpio.ko`、`qcom_glink_smem.ko`、`qcom_glink.ko`、`qcom_smd.ko`、`rproc_qcom_common.ko`、`pdr_interface.ko`、`qmi_helpers.ko`、`pmic_glink.ko`、`ucsi_glink.ko`、`phy-msm-snps-eusb2.ko`、`repeater-qti-pmic-eusb2.ko`、`phy-msm-ssusb-qmp.ko`、`nb7vpq904m.ko`、`wcd_usbss_i2c.ko`、`oplus_chg_v2.ko`、`dwc3-msm.ko` |
| UDC 节点 | `a600000.dwc3` | 依赖上述 PHY/Glink/DWC3 胶水模块按序加载并完成 `cur_role: DEVICE` 协商 |

**关键审计发现（现有 `v40`/`v41` 实测参考数据）**：
- 现有 `v40`/`v41` 启动链已复用同一套 ConfigFS + CDC-ACM 栈，在真机上完成 `vendor_dlkm` 只读挂载 + USB 闭包模块加载 + ConfigFS 绑定 `a600000.dwc3` + macOS 主机枚举 `/dev/cu.usbmodem*` 的总耗时实测为 **`3.95 s – 4.98 s`**（自内核 `t = 0` 起计）。
- **核心风险 1（5 秒倒计时 vs USB 枚举耗时）**：
  - 若 5 秒倒计时从内核 `t = 0` 就起算，等到 `4.5 s` 宿主机刚看到 CDC-ACM 串口时，窗口仅剩 `0.5 s` 甚至已超时。
  - **设计解法（零额外强制等待原则）**：
    1. 5 秒倒计时从 **菜单实际就绪进入 `COUNTDOWN` 状态** 起算（约 `t = 2.0–2.5 s`），使有效窗口自然延至 `t ≈ 7.0–7.5 s`；
    2. USB 初始化在独立异步工作线程/非阻塞状态机中运行，**绝不阻塞本地 UI 或按键**；
    3. 未连接 USB 时，倒计时严格按 5 秒结束进入 Android 16，**不增加 1 ms 强制等待**；
    4. Host CLI（`host_cli.py --wait --auto-hold`）支持在手机重启前提前启动并高速轮询（`50 ms`），一旦设备枚举立刻在 `< 150 ms` 内发出 `hello` + `hold` 暂停倒计时；
    5. 仅当 UDC 状态在倒计时最后 `1.5 s` 内刚跃迁为 `configured`（主机已物理接通正在握手）时，才可授予一次受上限保护的短握手宽限（例如 `1.5 s`，可配置关闭）；未插线永不触发。
- **核心风险 2（目标系统接管与资源释放）**：
  - 在 `exec /init`（Android 16）或进入 `hoa_init`（HarmonyOS 6）前，**必须按严格逆序彻底释放**：
    1. 向 Host 发送最终 `boot_ack` 并关闭 `/dev/ttyGS*` 文件描述符；
    2. 向 `/config/usb_gadget/<g>/UDC` 写入空行解绑 `a600000.dwc3`；
    3. 递归清理 `configs/c.1/acm.gs0` 软链、`configs/c.1`、`functions/acm.gs0`、`strings/*`、`/config/usb_gadget/<g>` 并 `umount /config`；
    4. 关闭所有 `evdev` fd；
    5. 调用 `DRM_IOCTL_DROP_MASTER` 并关闭 `/dev/dri/card0`（或 `/dev/fb0`）；
    6. 若本阶段临时只读挂载了 `/vendor_dlkm` 并通过 `dm-linear` 映射了 `vendor_dlkm_b`，必须在移交 Android `/init` 前 `umount /vendor_dlkm` 并移除对应 `dm` 设备，避免 Android `first_stage_init` 映射 `super` 逻辑分区时遇 `EBUSY`。
  - **待步骤 6 真机实证（`UNVERIFIED_REQUIRES_DEVICE_EVIDENCE`）**：Android 16 原厂 ADB（`f_fs`）、MTP 与 HarmonyOS 6 USB 在此解绑流程后能否 100% 正常接管；同时 USB 功能必须支持编译期与运行期独立开关（`--no-usb` / `hb.usb=0`）。

---

## 2. 八大解耦模块架构（面向未来运行时诊断服务复用）

遵循“轻量化、低依赖、启动与稳定性优先”以及“未来运行时诊断服务可无缝复用 USB Transport 与控制协议”的要求，HarmonyBoot 在 [tools/sm8650_port/harmonyboot/](../../tools/sm8650_port/harmonyboot/) 中拆分为 **8 个严格解耦的 C11 模块**：

```mermaid
flowchart TB
    MAIN["hb_main (Boot Coordinator / CLI Sim)"]
    STATE["1. hb_state (Boot State Machine)"]
    DISP["2. hb_display (Display Backend + Adaptive UI)"]
    INPUT["3. hb_input (Physical Key Input + Power Residue Filter)"]
    USB["4. hb_usb_transport (Async USB Transport + ConfigFS Lifecycle)"]
    PROTO["5. hb_proto (Restricted Auth Command Protocol)"]
    LOG["6. hb_log (Bounded Ring-Buffer Log Manager)"]
    HANDOFF["7. hb_handoff (Ordered Teardown & OS Handoff)"]
    RECOV["8. hb_recovery (Health Confirmation & Rollback Contract)"]

    MAIN --> STATE
    MAIN --> DISP
    MAIN --> INPUT
    MAIN --> USB
    MAIN --> HANDOFF
    MAIN --> RECOV
    USB --> PROTO
    PROTO --> STATE
    PROTO --> LOG
    HANDOFF --> USB
    HANDOFF --> INPUT
    HANDOFF --> DISP
    HANDOFF --> LOG
```

### 未来运行时诊断服务复用边界与鉴权设计
- **协议与传输解耦（暂不引入 AMP / Hypervisor / 独占核心 / 常驻诊断服务）**：
  - `hb_usb_transport`（传输层）+ `hb_proto`（帧编解码、版本协商、会话鉴权、受限命令表分发）+ `hb_log`（结构化环形日志）**完全不依赖 `hb_display`、`hb_input` 或 `hb_state` 的生命周期**，已通过编译器级独立链接测试验证。
  - 协议报文与 Host CLI 原生预留 **`stage`**（如 `boot_selector` / 未来 `runtime_diag`）、**`protocol`**（`hb-proto/1`）、**`device_id`**（无 PII 板级标识如 `sm8650-waffle`）、每会话随机 **`session_id`** 与自动重连计数（`reconnect_count`），供未来运行时诊断服务无缝复用同一协议与 Host CLI。
  - 启动器阶段仅允许 8 条白名单命令（`hello`、`status`、`list`、`hold`、`resume`、`boot android`、`boot harmony`、`logs`），**零任意 Shell 执行**。
- **HMAC-SHA256 密钥与鉴权安全边界（Fail-Closed）**：
  - **禁止硬编码共享默认密钥**：未配置有效每机密钥（`< 16 B` 或缺失）时，`auth_required=true` 且 `auth_configured=false`，所有受控命令（`hold`/`resume`/`boot`）直接拒绝并返回 `ERR_AUTH_NOT_CONFIGURED`；仅允许本地菜单/默认倒计时继续运行。
  - **每机独立 CSPRNG 密钥生成与仓外存储**：`host_cli.py keygen -o <仓外路径>` 使用操作系统 CSPRNG 生成 256-bit 密钥、强制 `0600` 权限、**拒绝写入任何 Git 工作树内**（`ERR_UNSAFE_KEY_PATH`），且绝不向 stdout/日志打印密钥明文。
  - **禁止明文密钥出现在命令行参数、日志与构建产物中**：设备端仅接受 `--auth-key-file <0600 文件>`（`O_NOFOLLOW` + 权限校验，拒绝 `0644`/符号链接）或 `--auth-key-fd <fd>`（匿名管道传递）；Host CLI 仅接受 `--auth-key-file`（同样校验 `0600`）或环境变量 `HARMONYBOOT_AUTH_KEY_FILE`；`session_nonce` 与 `session_id` 每次会话从 `/dev/urandom` 生成；交接目标系统前由 `hb_handoff_execute()` 第一步调用 `hb_proto_clear()` + `hb_secure_zero()` 彻底擦除内存中的密钥与 nonce。

---

## 3. 启动策略、状态区分与诚实回退契约

1. **默认策略**：
   - 默认目标 `android`（Android 16），默认倒计时 `5000 ms`（`5.0 s`）；
   - **默认不记忆上次选择的系统**；
   - 任何有效用户按键（音量上下键）或 USB `hold` 立即将状态从 `COUNTDOWN` 切为 `HELD`（暂停倒计时）；
   - 支持系统内写入的一次性请求（`one-shot request`），仅单次有效，消费即清空，不影响默认策略。
2. **故障语义严格区分（绝不单凭超时判崩溃）**：
   - `HB_EXIT_CONFIRMED_BOOT_OK`：目标系统通过**真实多信号健康确认**（例如 Android `sys.boot_completed=1` + `system_server`/`surfaceflinger` 存活；HarmonyOS 真实非硬编码 `bootevent.boot.completed=true` + `render_service` + `sceneboard` + `composer_host` + `adsp=running` 持续存活）；
   - `HB_EXIT_NORMAL_REBOOT`：收到目标系统显式正常重启记录；
   - `HB_EXIT_USER_POWEROFF`：收到目标系统显式主动关机记录；
   - `HB_EXIT_UNEXPECTED_POWERLOSS`：无正常关机/重启标记且存在掉电/电池欠压证据，单独归类，不直接混同为启动崩溃；
   - `HB_EXIT_BOOT_FAILURE`：未达成真实健康确认即发生内核异常/看门狗回退/启动中止，触发启动异常提示与受控回退。
3. **跨重启持久化红线**：
   - 当前离线原型默认挂载 `HB_PERSIST_NONE`（无持久化后端），明确向外报告 `persistence_available: false`、`auto_rollback_active: false`；
   - **绝不擅自写入 `misc`、`oplusreserve2`、`userdata` 或任何 UFS 分区**；只有当未来单独评估并获用户明确授权的可靠跨重启存储媒介落地并经真机实测后，才会启用自动故障回退并切换状态声明。

---

## 4. 实施阶段与当前状态对照

| 步骤 | 目标 | 当前状态 |
|---|---|---|
| 1 | 现有启动链及硬件依赖只读审计 | ✅ **已完成**（本文档） |
| 2 | HarmonyBoot 离线界面、状态机与最小步骤 4 DRM 探针单测 | ✅ **离线已完成并复核通过**（`hb_c_tests` 7/7 + `test_harmonyboot_core` 8/8） |
| 3 | USB 协议（含 `stage`/`device_id`/`session_id` 与 Fail-Closed HMAC）、macOS Host CLI 与模拟 E2E | ✅ **离线已完成并复核通过**（`test_harmonyboot_usb_e2e` 5/5） |
| 4 | 真机最小验证 SimpleDRM/FBDEV 与 `msm_drm` 显示（仅简单文字+色块，释放后进 Android 测连启/亮息唤醒/接管/Enforcing） | ✅ **真机 RAM-only 实测 `PASS`**（`step4r1` 连续 2/2 次：`fb0_present=false`、`DSI-1` `1440x3168x60cmd` 背光 `0->1433->0` 持续 2.5 s、6 份 Iris 7 固件 `6.4 ms` 直载、`RMFB/DROP_MASTER/DM_DEV_REMOVE=0`、Android 16 120 Hz 接管 + 亮/息屏唤醒 + `Enforcing` + 原厂回退全通） |
| 5 | 真机验证实体按键（含开机电源键残留过滤）与双系统交接 | ✅ **真机 RAM-only 实测 `PASS`**（`step5r1` 双向全通：实时 1440×3168 菜单 7 帧刷新、3 路实机按键 `event0:gpio-keys(D)/event1:pmic_pwrkey(P)/event2:pmic_resin(U)`、`--no-usb`；菜单→Android 16 `PASS` + 亮/息屏唤醒；菜单→鸿蒙 NEXT `PASS_ENFORCING_FULL_HW_215S` 6/6 桌面 + 7/7 全硬件 + 240 s 自动回退原厂） |
| 6 | 真机单独验证早期 USB 枚举、Host 联动与资源释放（ADB/MTP/鸿蒙 USB 接管） | ⏳ 待用户授权后推进（RAM-only） |
| 7 | 持久化双系统落地（`v42r2`）：原厂分区备份、独立 `80.0 GiB` 配额 F2FS `hmos_data`（`sda15`）、健康门控自动解除看门狗、192 MiB AVB 2.0 `boot_hb_v42_prod_menu_flash.img` 刷入 `boot_b` 与脱机冷启动双系统 | ✅ **真机实测 `PASS`（已持久化落地）**（8 分区+GPT 备份完好；3h41m 烤机 `27.4°C` 0 重启；`sda15` 配额挂载 + `/dev/block/by-name/userdata` 软链 + 实机 `quotactl` 314 UIDs `rc=0`；浏览器/Wi-Fi/设置存储容量/双系统纯 RAM 往返全部通过；192 MiB `SHA256_RSA4096` AVB 镜像刷入 `boot_b` 并兼容 `androidboot.mode=normal\|reboot`，用户确认拔线冷启动 HarmonyBoot 菜单与 Android 16 / HarmonyOS NEXT 双系统均正常） |
