# Third-Party Licenses & Attribution

Userspace adapters, HAL/VDI bridges, `HarmonyBoot`, tooling, and tests in this repository default to the **Apache License 2.0** ([LICENSE](LICENSE)), unless an individual file specifies another `SPDX-License-Identifier` or carries an upstream copyright/license notice (for example, `tools/sm8650_port/hmos6_waffle/hgm_policy_config_hmos6_waffle.xml` retains `Copyright (c) 2023 Huawei Device Co., Ltd.`, `Apache-2.0`, and carries an Apache-2.0 Section 4(b) modification notice documenting refresh-rate policy adjustments made by this project for OnePlus 12). Not all repository contents are original; known upstream notices and licenses are retained without altering license grants. This document summarizes third-party notices and modification records identified so far and is **not** represented as an exhaustive legal review or a guarantee that all upstream notices are complete.

Linux kernel patchers, embedded kernel templates, Kconfig fragments, and kernel modules retain each file's and each embedded template's original license (full GPL v2 text in [LICENSE-GPL-2.0](LICENSE-GPL-2.0)):
- `tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py` contains embedded kernel source/header templates carrying **`GPL-2.0-or-later`** alongside **`GPL-2.0`** and **`GPL-2.0-only`** templates.
- `tools/sm8650_port/dualboot/observer/` kernel observer sources carry **`GPL-2.0-only`**.
- `tools/sm8650_port/kernel/binder_token_store.{c,h}`, Kconfig fragments (`waffle_ohos_*.fragment`, `configs/waffle_ohos_gki.fragment`), and `build_sm8650_*gki*.py` / `verify_sm8650_kmi.py` carry **`GPL-2.0`**.

**No commercial system images, closed-source shared libraries, proprietary firmware blobs, OEM backups, device certificates, or private signing keys are hosted or distributed here.**

## Referenced & Interfaced Open-Source Upstream Projects

| Project / Component | Where Used or Referenced | Upstream License |
|---|---|---|
| **OnePlusOSS SM8650 Android GKI 6.1.157 Kernel** (`OnePlusOSS/android_kernel_common_oneplus_sm8650`) | Fetched out-of-tree and patched by `tools/sm8650_port/kernel/` | GPL-2.0-only |
| **OpenHarmony** (`drivers_interface`, `drivers_peripheral`, `security_huks`, `security_access_token`, `graphic_graphic_2d`, `kernel_linux_6.6`, etc.) | Open-source HDI/VDI interface definitions and CodeSign/XPM/hmdfs kernel patches | Apache-2.0 (userspace) / GPL-2.0 (kernel) |
| **Device-adapted HGM refresh-rate config** (`tools/sm8650_port/hmos6_waffle/hgm_policy_config_hmos6_waffle.xml`) | Retains original `Copyright (c) 2023 Huawei Device Co., Ltd.` (`Apache-2.0`) notice; modified by this project to adjust OnePlus 12 (`CPH2581` / `waffle`) refresh-rate policy (Apache-2.0 Section 4(b) modification notice added; upstream revision and provenance not verified) | Apache-2.0 (per in-file header) |
| **Eclipse Oniro / libhybris** | Open-source musl-to-Bionic bridge referenced during out-of-tree Halium/libhybris integration (`tools/sm8650_port/oniro_waffle/`, `tools/sm8650_port/hmos6_waffle/`) | Apache-2.0 / LGPL-2.1 |
| **OP-TEE OS & Trusted Firmware-A (TF-A)** | Out-of-tree isolated ARM64 TrustZone lab experiments (`tools/tee_lab/`, `tools/vm_lab/`) | BSD-2-Clause / BSD-3-Clause |
| **OpenSSL** | Linked out-of-tree for software-only HUKS crypto (`tools/vm_lab/`, `tools/sm8650_port/hmos7/`) | Apache-2.0 |
| **musl libc / LLVM / Android NDK** | Build toolchains invoked out-of-tree during local compilation | MIT / Apache-2.0 with LLVM Exception |
| **Community Research References** (`AnyHarmonyOSNext`, `erofs-utils`, `HakiOS`) | Prior-art architectural analysis documented in `research/UPSTREAM.md` and `research/vm-port/ADR-001-V11-APPGALLERY-COMPAT-RESEARCH.md` | Respective upstream licenses |

Selected pinned commit hashes and prior license notes for upstream research repositories are recorded in [research/UPSTREAM.md](research/UPSTREAM.md).
