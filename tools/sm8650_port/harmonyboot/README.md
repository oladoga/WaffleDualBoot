# HarmonyBoot（早期离线原型、步骤 4 探针与解耦架构）

> **历史范围说明：** 下文记录的是早期步骤 4 / 离线原型阶段的模块设计（`OFFLINE_PROTOTYPE_VERIFIED`）。本目录后续已演进出 `v42`–`v43` 持久化双系统组件（`hb_v42_select.c`、`hb_switch.c`、`hb_oneshot.h`、`build_v42.py`、`build_v43.py`），当代状态、首次置备破坏性警示与干净副本离线测试请以 [README.zh.md](../../../README.zh.md)、[docs/BUILD-SM8650-HMOS7.zh.md](../../../docs/BUILD-SM8650-HMOS7.zh.md) 及 [docs/PORTING-PLAYBOOK.zh.md](../../../docs/PORTING-PLAYBOOK.zh.md) 为准。
>
> 详细硬件/启动链只读审计、安全鉴权与优先级规划见 [ADR-005-HARMONYBOOT-AUDIT-AND-ARCH.md](../../../research/sm8650-port/ADR-005-HARMONYBOOT-AUDIT-AND-ARCH.md)。

## 模块拆分（8 个解耦 C11 模块 + 独立步骤 4 最小探针）

| # | 文件 | 职责 | 未来运行时诊断服务复用 |
|---|---|---|---|
| 1 | `hb_state.h/.c` | 启动状态机（默认 5 s 进 Android 16、操作即暂停、一次性请求、不记忆上次系统、故障非阻塞） | 否（仅启动期） |
| 2 | `hb_display.h/.c` | 显示后端（`drm_kms` / `fbdev` / `mem` / `null`）与自适应分辨率深黑 UI 渲染器 | 否（仅启动期） |
| 3 | `hb_input.h/.c` | 实体按键输入（音量上下+电源确认、开机残留电源键过滤、防抖护栏、三段式开关预留） | 否（仅启动期） |
| 4 | `hb_usb_transport.h/.c` | 异步非阻塞 USB Transport（ConfigFS CDC-ACM + PTY 模拟 + 独立关闭开关 + 严格资源释放） | **是（直接复用）** |
| 5 | `hb_proto.h/.c` | 受限认证协议 `hb-proto/1`（`stage`/`protocol`/`device_id`/`session_id`、CSPRNG nonce、Fail-Closed 每机 HMAC-SHA256、8 条白名单命令、零 Shell） | **是（直接复用）** |
| 6 | `hb_log.h/.c` | 有界结构化环形日志管理器 | **是（直接复用）** |
| 7 | `hb_handoff.h/.c` | 严格逆序资源释放（USB fd + UDC/ConfigFS + `hb_secure_zero` 密钥擦除 → evdev → DRM/FB → 临时挂载 → 目标系统移交） | 否（仅启动期） |
| 8 | `hb_recovery.h/.c` | 真实多信号启动健康确认与退出分类（区分成功/正常重启/主动关机/异常掉电/启动失败；无持久化时如实报 `auto_rollback_supported=false`） | 可共享健康判据 |
| S4 | `hb_step4_drm_probe.c` | **步骤 4 首轮独立最小 DRM 显示探针**：仅渲染简单文字与 3 色块、释放 DRM master 与 fd 并交还 Android；**零 USB、零按键、零看门狗、零完整菜单** | 否（单变量验证） |

## macOS Host CLI（`host_cli.py`）与每机密钥生命周期

零第三方依赖（仅 Python 3 标准库），支持提前监听（`--wait`）、自动重连与 `session_id` 刷新（`--retries`）、每机独立 `0600` 密钥文件鉴权与结构化 JSON 输出。**严禁共享硬编码默认密钥，严禁将明文密钥传入命令行参数或写入 Git 仓库**：

```sh
# 1. 在 Git 仓库外生成每机独立 256-bit CSPRNG 密钥（权限自动锁定 0600，绝不打印明文）
python3 -B tools/sm8650_port/harmonyboot/host_cli.py keygen -o ~/harmony-firmware/harmonyboot_waffle.key

# 2. 提前监听并自动暂停倒计时（应对 5 s 倒计时 vs USB 枚举时延）
python3 -B tools/sm8650_port/harmonyboot/host_cli.py --wait \
  --auth-key-file ~/harmony-firmware/harmonyboot_waffle.key watch --auto-hold

# 3. 查询状态 / 可启动系统 / 日志 / 认证控制启动
python3 -B tools/sm8650_port/harmonyboot/host_cli.py hello
python3 -B tools/sm8650_port/harmonyboot/host_cli.py status
python3 -B tools/sm8650_port/harmonyboot/host_cli.py list
python3 -B tools/sm8650_port/harmonyboot/host_cli.py --auth-key-file ~/harmony-firmware/harmonyboot_waffle.key hold
python3 -B tools/sm8650_port/harmonyboot/host_cli.py --auth-key-file ~/harmony-firmware/harmonyboot_waffle.key resume
python3 -B tools/sm8650_port/harmonyboot/host_cli.py --auth-key-file ~/harmony-firmware/harmonyboot_waffle.key boot harmony
python3 -B tools/sm8650_port/harmonyboot/host_cli.py logs --since-seq 1 --limit 32
```

设备端同样禁止明文 argv 密钥，仅支持 `--auth-key-file <0600 文件>`（拒绝符号链接与非 `0600` 权限）或 `--auth-key-fd <fd>`（匿名管道），未配置有效密钥时默认 fail-closed（返回 `ERR_AUTH_NOT_CONFIGURED`）。

## 独立离线验收命令

```sh
# 编译宿主程序、纯 C 单测（7/7）、步骤 4 最小 DRM 探针与静态 AArch64 ELF（输出在 Git 忽略的 artifacts/harmonyboot/）
make -C tools/sm8650_port/harmonyboot clean all arm64

# 独立运行 HarmonyBoot 核心/UI/步骤 4/ELF 单测（8 项）与 USB PTY/鉴权安全端到端模拟测试（5 项）
python3 -B -m unittest tests.test_harmonyboot_core tests.test_harmonyboot_usb_e2e -v
```
