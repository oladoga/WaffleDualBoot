# Build, External Dependencies & Offline Verification (`SM8650` / `v43`)

<p>
  <strong>English</strong> · <a href="BUILD-SM8650-HMOS7.zh.md">简体中文</a>
</p>

<p>
  <a href="../README.md">README</a> ·
  <a href="PORTING-PLAYBOOK.md">Porting Playbook</a> ·
  <a href="AI-PORTING-GUIDE.md">AI Agent Guide</a> ·
  <a href="../ARCHITECTURE.md">Architecture</a> ·
  <a href="../SECURITY.md">Security</a> ·
  <a href="../SAFETY.md">Safety</a> ·
  <a href="../THIRD_PARTY.md">Third-Party Licenses</a>
</p>

> **CRITICAL — Destructive Initial Provisioning & Scope Warning**
>
> - **Initial dual-boot provisioning is destructive (NOT non-destructive).** As logged in [TASKS.md](../TASKS.md) (`v42`), setting up persistent storage **repartitions UFS `sda` GPT**, **shrinks and wipes Android `userdata` (`sda14` → `375.83 GiB`, superblocks zeroed)**, runs **`fastboot erase metadata`**, creates a dedicated **`80 GiB` F2FS `hmos_data` (`sda15`)** partition, and **replaces `boot_b` (`192 MiB`) with a self-signed AVB 2.0 image**. Only *after* provisioning does routine OS switching (`HBO1` token on `hmos_data`) leave `misc`, `boot_b`, GPT, and Android `userdata` untouched.
> - **Research build reference, NOT a flashing tutorial or consumer product.** This document covers offline verification, external build dependencies, and conditional build order on **OnePlus 12 (`CPH2581` / `waffle`, Qualcomm SM8650)** only. It provides **no flashing procedure or support**.
> - **Independent & unofficial; trademarks.** Independent, unofficial technical research documentation with **no affiliation, endorsement, or sponsorship** from Huawei, OpenAtom Foundation, OnePlus / OPPO, or Qualcomm. All trademarks belong to their respective owners and are used solely to identify compatibility targets. Research purposes do **not** alter applicable open-source licenses.
> - **No commercial firmware or secrets; scope of rights.** No commercial firmware, device backups, certificates, or private keys are distributed here, and no signature or cloud-attestation bypass is provided. This repository's open-source licenses do **not** grant rights to commercial firmware, trademarks, or third-party services; device ownership, public downloadability, or hash matching does **not** by itself constitute authorization for cross-device use, reverse engineering, modification, or redistribution. Use commercial materials only within the scope permitted by applicable licenses or law, strictly outside Git, and never upload commercial materials or credentials; if you cannot verify your rights, run only the firmware-free offline tests in Section 1. For rightsholder phone/tablet software license terms, see [Huawei Consumer Software License (EULA)](https://consumer.huawei.com/cn/legal/software-license/eula/) (governed by the actual agreement for the specific version/region and applicable law; that webpage does **not** grant authorization for this project).
> - **Risks & no warranty.** Unlocking the bootloader (`orange` state), repartitioning, wiping `userdata`/`metadata`, flashing custom `boot_b`, software-only HUKS, `developer_mode=1`, and custom SELinux CIL overlays carry data-loss, bricking (`900E`), thermal/battery, warranty, and security risks. **Not suitable for daily-driver, banking/payment, or emergency use.** Provided **AS IS**, without warranty or liability to the fullest extent permitted by law.

---

## 1. Reproducible Offline Verification (Clean Source Checkout)

Only the commands below are verified to pass on a **clean source export** (containing `.git`, with **no** commercial firmware, **no** OEM backups, and **no** git-ignored `artifacts/`). Run them from the **repository root** (tested on macOS arm64, Python 3.15.3, Android NDK r29; zero phone writes, zero network):

```sh
# 1. HarmonyBoot C unit tests (7/7 suites) + hb_switch host tests (10/10 cases) -> exit 0
#    Requires: C11 compiler + make
make -C tools/sm8650_port/harmonyboot test

# 2. HarmonyBoot & dual-boot Python unit tests (57 tests) -> exit 0
#    Requires: Git working tree, ANDROID_NDK_HOME, macOS /usr/bin/sips,
#              JDK 17 recommended, and a temp dir supporting sparse files
python3 -B -m unittest \
  tests.test_harmonyboot_core \
  tests.test_harmonyboot_usb_e2e \
  tests.test_harmonyboot_v42 \
  tests.test_harmonyboot_v43 \
  tests.test_hoa_reboot_os
```

### Why `unittest discover` Fails on a Clean Checkout

Do **not** expect `python3 -B -m unittest discover -s tests` to pass on a clean clone:

| Command | Clean Source Export (no `artifacts/`) | Maintainer Workspace (local cached `artifacts/`) |
|---|---|---|
| `make -C tools/sm8650_port/harmonyboot test` | **exit `0`** (`7/7` C + `10/10` `hb_switch`) | **exit `0`** (`7/7` C + `10/10` `hb_switch`) |
| 5 `harmonyboot` / `hoa_reboot_os` unittest modules | **exit `0`** (`57` tests OK) | **exit `0`** (`57` tests OK) |
| `python3 -B -m unittest discover -s tests` | **exit `1`** (`632` tests: `11` failures, `21` errors, `3` skipped) | **exit `0`** (`698` tests, `5` skipped) |

- **First clean-checkout error:** missing `artifacts/adr002-sm8650/device_p3_2_hmos6_live.json` (from `tests/test_sm8650_hmos6_phase3.py`).
- **Other missing local artifacts in clean checkout:** `artifacts/adr002-sm8650/*` (kernel/KMI/remote-debug/device JSON reports), `artifacts/adr002-p3-12-venc/build_report.json`, `artifacts/r70/cache-id`, and other git-ignored historical milestone outputs.

### Prerequisites for the 57-Test Subset
- `make` and a C11 host compiler (`cc` / `clang`).
- Python 3.10+ (`python3`, tested on `3.15.3`).
- A Git working tree (`.git` present; some tests check repo boundaries/invariants).
- `ANDROID_NDK_HOME` pointing to Android NDK (tested with r29, e.g. `29.0.14206865`).
- macOS `/usr/bin/sips` (used by `test_v43r9_camera_jpeg_encoder_and_sips_decode_host` in [tests/test_harmonyboot_v43.py](../tests/test_harmonyboot_v43.py)).
- JDK 17 recommended (`javac` for `HarmonySwitch` Java 17 `OneShotToken` host test).
- A temporary directory filesystem that supports sparse files (for the synthetic `472.2 GiB` GPT disk test in [tests/test_harmonyboot_v42.py](../tests/test_harmonyboot_v42.py)).

---

## 2. External Data, Reused Middleware & Hardcoded Paths

> **Important:** **Both `--build` and `--verify`** in [build_v40.py](../tools/sm8650_port/dualboot/build_v40.py), [build_v41.py](../tools/sm8650_port/dualboot/build_v41.py), [build_v42.py](../tools/sm8650_port/harmonyboot/build_v42.py), and [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py) depend on out-of-tree binary assets and/or previously built local artifacts. **Full boot-image builds cannot be reproduced from the Git repository alone.**

### Environment Variables & Hardcoded-Path Caveats

| Variable / Path | Actual Scope & Caveat |
|---|---|
| `HOA_FIRMWARE_DIR` (default `~/harmony-firmware`) | **NOT global.** Read only by [build_v40.py](../tools/sm8650_port/dualboot/build_v40.py) (inherited by `build_v41.py` and `build_v42.py`) and [build_v43.py](../tools/sm8650_port/harmonyboot/build_v43.py). **All 16 `tools/sm8650_port/hmos7/build_*.sh` scripts hardcode `$HOME/harmony-firmware/...`** (`LAB_DIR`, `CACHE_DIR="$LAB_DIR/oh7-auth-src"`, `H7_DIR`) and ignore `HOA_FIRMWARE_DIR`. |
| `ANDROID_NDK_HOME` | [Makefile](../tools/sm8650_port/harmonyboot/Makefile) searches `prebuilt/*/bin/`, but [build_v40.py](../tools/sm8650_port/dualboot/build_v40.py) (`NDK`, reused by `build_v41.py`/`build_v42.py`/`build_v43.py`) **hardcodes `toolchains/llvm/prebuilt/darwin-x86_64/bin`** (macOS NDK layout; Linux hosts require adjusting that path). |
| `HOA_HMOS_SN` (default `HOASM8650V430001`) | Deterministic 16-char synthetic serial passed via `sn=` in `build_v43.py` (`prod_menu` cmdline must remain `< 220 B`). No real OEM serial or UDID is stored in Git. |

### Complete Reused Middleware & Out-of-Tree Asset Inventory

Because `build_v43.py` calls `b40.read_source()` and `b41.make_initramfs(..., 'r16')` (which in turn builds on `build_v40.py` and `build_v42.py`), the following external files must exist outside Git before `--build` or `--verify` will succeed:

| Asset / Fixed Path (under `$HOA_FIRMWARE_DIR` or `$HOME/harmony-firmware`) | Consumed By | Role & Provenance |
|---|---|---|
| `hoa-adr002-sm8650-hmos6/kernel/boot_hoa_hmos6_v38.img` | `build_v40.py`, `build_v41.py`, `build_v42.py`, `build_v43.py` | Pinned `v38` donor boot image (SHA-256 `bbdc9d68…`; raw patched `6.1.157` kernel `17f60ee4…`) |
| `hoa-adr002-sm8650-hmos6/selector-v40/data-ram-v40.f2fs` | `build_v40.py` → `build_v41.py` → `build_v42.py` / `build_v43.py` | Reviewed blank 3 GiB F2FS seed (required by `b40`/`b41` base initramfs builder; stripped before `v42`/`v43` final CPIO) |
| `hoa-adr002-sm8650-hmos6/selector-v40r23/xattr-ram-v40r23.ext4` | `build_v40.py` (`r23+`) → `build_v41.py` → `build_v42.py` / `build_v43.py` | Pinned ext4 xattr overlay seed (SHA-256 `fe50c947…`) |
| `hoa-adr002-sm8650-hmos6/selector-v41r12/hoa_boot_events_v41r12.ko` (and `selector-v41r9/hoa_boot_events_v41r9.ko`, `selector-v40r*/hoa_boot_events*.ko`) | `build_v40.py`, `build_v41.py`, `build_v42.py` (`diag`), `build_v43.py` (via `b41` base) | Out-of-tree compiled kernel observer modules (`v41r12` SHA `749c368c…` required by `b41.make_initramfs('r16')`, stripped from `v42`/`v43` `prod`; `v41r9` used only in `v42` `diag`) |
| `L53-abi-tree/system/lib64/{libc.so,libc++.so}` | `build_v42.py`, `build_v43.py` | HarmonyOS musl link stubs for `compile_ohos_shared()` |
| `hoa-adr002-sm8650-hmos6/hal_out/hybris/` (`libhmos6_hybris_env.so`; plus `libGLESv2.z.so`, `libGLESv1_CM.z.so` in `v42`) | `build_v42.py`, `build_v43.py` | Out-of-tree `libhybris` bridge shared libraries |
| `hoa-adr002-sm8650-hmos6/stock-backups-20261224/boot_b.img` | `build_v42.py`, `build_v43.py` | Stock OnePlus 12 `192 MiB` `boot_b` backup (source of `AvbPropertyDescriptor` records and owner recovery backup) |
| `hoa-adr002-sm8650-hmos6/selector-v42-persist/avb_boot_rsa4096.pem` | `build_v42.py`, `build_v43.py` | User's own local `0600` RSA-4096 private key for AVB 2.0 signing (auto-generated if absent during `--build`; never commit) |
| `hoa-adr001-v11-huks/libteec_vendor_strict.so` | `build_v43.py` | Out-of-tree software-only strict TEEC stub packed as `hoa_hal/libteec_vendor.so` |
| `hoa-adr002-sm8650-hmos6/hmos7-lab/hdf_default_v43.hcb` | `build_v43.py` | Compiled HDF binary config generated from [hdf_default_v43.hcs](../tools/sm8650_port/hmos7/hdf_default_v43.hcs) via `hc-gen` |
| `hoa-adr002-sm8650-hmos6/hmos7-lab/grs_app_global_route_config.json` | `build_v43.py` | Read-only extract of `/etc/gps/grs_app_global_route_config.json` from `mate60pro-7.0.0.111-sp10/images/chip_prod.img` |
| `$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/oh7-auth-src/` | `tools/sm8650_port/hmos7/build_*.sh` | Sparse-cloned OpenHarmony upstream headers/sources (`commonlibrary_c_utils`, `communication_ipc`, `drivers_hdf_core`, `drivers_interface`, `drivers_peripheral`, etc.) |
| `$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images/{system,vendor,sys_prod,chip_prod,cust}.img` | `tools/sm8650_port/hmos7/build_*.sh`, `build_v43.py` | Out-of-tree HarmonyOS `7.0.0.111(SP10)` read-only EROFS images (use only where permitted by applicable licenses or law; source of link stubs via `dump.erofs`, and on-device RO loop images) |
| `$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/*.z.so` & `hoa_ohos_*_probe` | `build_v43.py` | 25 prebuilt SM8650 HMOS 7 HAL/HDI `.z.so` libraries + 10 `diag`-only probes compiled by the 16 `hmos7/build_*.sh` scripts in `linux/arm64` Alpine 3.21 Docker containers |
| `artifacts/adr002-v43-hmos7/{hoa_init_v43_*.sh,build_report.json}` (git-ignored) | `build_v43.py --verify` | Local build outputs generated by `--build` and cross-checked by `--verify` |

---

## 3. Conditional Build Order (When All External Inputs Are Present)

The order below documents how the tracked build scripts connect when an owner has assembled the out-of-tree workspace in Section 2.

### Step 1: Patched SM8650 `6.1.157` GKI Kernel
- **Kernel source (out-of-tree):** `OnePlusOSS/android_kernel_common_oneplus_sm8650`, branch `oneplus/sm8650_b_16.0.0_oneplus_13r`, commit `7a7ae28e849b0f9b42b8b6fc26feebe1864bf7ac` (`Linux 6.1.157`).
- **Tracked entry points:**
  - Base `6.1.157` Anti-900E + kCFI + BTF + Oniro side-table builder & 5-gate verifier: [build_sm8650_157_gki_cfi_image.py](../tools/sm8650_port/build_sm8650_157_gki_cfi_image.py) using [waffle_ohos_157_gki_cfi.fragment](../tools/sm8650_port/kernel/waffle_ohos_157_gki_cfi.fragment), [binder_token_store.c](../tools/sm8650_port/kernel/binder_token_store.c), [sm8650_ohos_kmi_safe.py](../tools/sm8650_port/kernel/sm8650_ohos_kmi_safe.py), and [sm8650_ohos_full_patcher.py](../tools/sm8650_port/kernel/sm8650_ohos_full_patcher.py).
  - HarmonyOS CodeSign / XPM / `fs-verity` / timerfd / `TF_ONE_WAY` `sender_pid` / `zswapd_*` / WALT QoS/RTG patcher: [sm8650_hmos6_codesign_xpm_patcher.py](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) (retains original per-file and embedded-template licenses: `GPL-2.0`, `GPL-2.0-only`, and `GPL-2.0-or-later`).
- **Exact KMI verification distinction:**
  - [verify_sm8650_kmi.py](../tools/sm8650_port/verify_sm8650_kmi.py) checks **only the compiled Binder (`qcom`/`oplus` traceiter + binder exports) and `dma_buf_*` CRC subset plus 9 struct-layout metrics** (on `6.1.141` `b2696d4a` in `--mode compile`, and static checks in `--mode static`). It does **not** verify whole-kernel `vmlinux.symvers`.
  - Full `vmlinux.symvers` / `Module.symvers` comparison in the `6.1.157` lab build is performed inside [build_sm8650_157_gki_cfi_image.py](../tools/sm8650_port/build_sm8650_157_gki_cfi_image.py) (`--mode build`).

### Step 2: `HarmonyBoot` & `hb_switch` Binaries
```sh
make -C tools/sm8650_port/harmonyboot clean all arm64 test
```
- Source directory: [tools/sm8650_port/harmonyboot/](../tools/sm8650_port/harmonyboot/) ([Makefile](../tools/sm8650_port/harmonyboot/Makefile)).
- Outputs go to git-ignored `artifacts/harmonyboot/` (host tests + static AArch64 `harmonyboot.arm64`, `hb_switch.arm64`, `hb_dm_remove.arm64`). Requires `ANDROID_NDK_HOME` for `arm64`.

### Step 3: SM8650 HarmonyOS 7 HAL / HDI / Bridge Libraries & HCB
Run the 16 Docker-based ARM64 Alpine 3.21 build scripts in [tools/sm8650_port/hmos7/](../tools/sm8650_port/hmos7/) (note: these scripts hardcode `$HOME/harmony-firmware/...` and require Docker `linux/arm64`, `dump.erofs`, and out-of-tree `oh7-auth-src` + HMOS 7 EROFS images):
- Graphics & performance: `build_displayengine11.sh`, `build_perfgenius10.sh` (plus C bridges compiled directly during Step 4: [hmos7_buffer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_buffer_vdi_hybris.c), [hmos7_composer_vdi_hybris.c](../tools/sm8650_port/hmos7/hmos7_composer_vdi_hybris.c), [hmos6_vulkan_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c), [hmos6_libhvgr_adreno.c](../tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c), [hoa_rt_tune.c](../tools/sm8650_port/hmos7/hoa_rt_tune.c))
- Media & camera: `build_omx_vidc.sh`, `build_camera10.sh`
- Sensors, wireless & telephony: `build_sensor31.sh`, `build_light10.sh`, `build_bt10.sh`, `build_a2dp_audio.sh`, `build_gnss20.sh`, `build_ril15.sh`
- Power, peripherals & software auth: `build_battery20.sh`, `build_usb21.sh`, `build_nfc11.sh`, `build_consumerir10.sh`, `build_pinauth30.sh`, `build_userauth41.sh`
- Compile [hdf_default_v43.hcs](../tools/sm8650_port/hmos7/hdf_default_v43.hcs) to `$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/hdf_default_v43.hcb` using OpenHarmony `hc-gen`.

### Step 4: Pack & Verify `v43` Dual-Boot Images
Only after **every** external input in Section 2 and Steps 1–3 is present (on a host matching `build_v40.py`'s NDK prebuilt path, plus `zstd` and `openssl`):

```sh
python3 -B tools/sm8650_port/harmonyboot/build_v43.py --build
python3 -B tools/sm8650_port/harmonyboot/build_v43.py --verify
```

Outputs are written `0600` to `$HOA_FIRMWARE_DIR/hoa-adr002-sm8650-hmos6/selector-v43-hmos7/`:
- `boot_hb_v43_prod_android.img` — direct stock Android 16 boot variant (`BASE_CMD`, no `hoa.next`)
- `boot_hb_v43_prod_menu.img` — raw no-AVB `HarmonyBoot` 5 s OLED dual-OS menu image (cmdline `< 220 B`, zero `enforcing=`/`selinux=`, zero `hoa_debugd`, zero `diag` probes/CIL, zero observer `.ko`)
- `boot_hb_v43_prod_menu_flash.img` — full `192 MiB` (`201,326,592 B`) AVB 2.0 `SHA256_RSA4096` image matching audited OnePlus 12 `boot_b` size
- `boot_hb_v43_diag_hmos.img` — diagnostic image containing `diag`-only probes and CIL transitions (strictly separated from `prod`)

---

## 4. Device-Side Constraints & Hazards (Warnings Only — Not a Flashing Guide)

Device-side operations are **outside the public reproduction scope** of this guide and are performed solely at the device owner's risk:

- **Destructive initial provisioning:** As recorded in [TASKS.md](../TASKS.md) (`v42`), creating `hmos_data` (`sda15`) requires repartitioning `sda` GPT, shrinking and wiping Android `userdata` (`sda14`), erasing `metadata`, and replacing `boot_b`. Maintain byte-exact off-device backups of stock `boot_b`, `vbmeta*`, GPT headers, and baseband NV partitions before any experiment.
- **AVB 2.0 trailing-metadata & slot mismatch hazards:** Writing a raw `< 192 MiB` boot image over a stock `192 MiB` `boot_b` leaves stale `AVBf` footer bytes that trigger Qualcomm ABL `ERROR_INVALID_METADATA` (`v42r2`); kernel/slot mismatches can prevent boot or trigger Qualcomm `900E`.
- **`fastboot reboot fastboot` hazard:** Known to be unsafe on OnePlus 12 (`SM8650`); avoid it.
- **MPSS active-modem reboot hazard:** Rebooting directly to bootloader while Qualcomm MPSS (`remoteproc-mss`) is still active can trigger a `900E` crashdump; never write `disabled` to `remoteproc` `recovery` (`v43r4`).
- **F2FS `fsck` version hazard:** Never run HarmonyOS's legacy 2022 `fsck.f2fs 1.15.0` against Linux `6.1.157` quota+compression F2FS `sda15` (it misreads `i_extra_isize=48` as `36` and corrupts directories; `v42r2`).
- **SELinux & security posture:** Production builds reject `enforcing=` / `selinux=` overrides (`build_v43.py`, `hb_v42_select.c`), and `v43` runs with `SELinux Enforcing=1` plus custom CIL overlays (`v43_hmos7_sm8650.cil`). Even with Enforcing enabled, an unlocked bootloader (`orange`), software-only HUKS, and `developer_mode=1` mean this setup must not be used as a daily driver or for sensitive/financial/emergency tasks.
