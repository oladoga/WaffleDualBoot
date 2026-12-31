# ADR-001-V12: Persistent F2FS Cold-Reload `fs-verity`/CodeSign Fix & Real Commercial HarmonyOS 6 App Runtime Verification

- **Status**: `PASS` on Persistent F2FS Cold-Reload & Real Commercial Multi-App Runtime; AppGallery Cloud Download Explicitly Preserved as `NOT_ACCEPTED` (Unchanged from V11 TSMS 403)
- **Date**: 2026-12-18
- **Evidence Scope**: **`LAB_ONLY_NOT_DEVICE_EVIDENCE`** (disposable macOS Apple Virtualization.framework ARM64 VM, unmodified read-only commercial `ALN-AL00 6.0.0.108 SP6` EROFS images, `SELinux enforcing=1`, `buildvariant=user`, `developer_mode=0`, 100% intact CodeSign + XPM + Merkle tree + PKCS#7 enforcement; ZERO physical phone / ADB / fastboot access).
- **Primary Artifacts**:
  - Kernel build script: [`tools/vm_lab/build_v12_kernel.sh`](../../tools/vm_lab/build_v12_kernel.sh) (`6.6.101-erofs-v12`, SHA-256 `605a19fa8afd677e6e5f656914126509f7fdfa232ea411b0bb4099b4b0d49481`)
  - Cryptographic cold-reload selftest: [`tools/vm_lab/v12_cs_selftest.c`](../../tools/vm_lab/v12_cs_selftest.c) -> [`artifacts/adr001-v12/selftest.json`](../../artifacts/adr001-v12/selftest.json) (**19/19 PASS**)
  - 3-boot persistent F2FS runner & harness: [`tools/vm_lab/v12.py`](../../tools/vm_lab/v12.py), [`tools/vm_lab/v12_init.c`](../../tools/vm_lab/v12_init.c), [`tools/vm_lab/runner_v12_net.m`](../../tools/vm_lab/runner_v12_net.m) -> [`artifacts/adr001-v12/result.json`](../../artifacts/adr001-v12/result.json)
  - 18-HAP structural & signing audit: [`artifacts/adr001-v12/hap_audit.json`](../../artifacts/adr001-v12/hap_audit.json)
  - Unit tests: [`tests/test_vm_lab_v12.py`](../../tests/test_vm_lab_v12.py)

---

## 1. Verdict Summary (Strict Evidence Buckets)

| Bucket | Verdict | Key Empirical Evidence (`LAB_ONLY_NOT_DEVICE_EVIDENCE`) |
|---|---|---|
| `PERSISTENT_F2FS_FSVERITY_CODESIGN_COLD_RELOAD` | **`PASS`** | 19/19 standalone cryptographic cold-reload selftest PASS (including dirty `__reserved2` `-EINVAL` and 1-bit tampered data `-EIO`); **0** `fs-verity: Reserved bits set in descriptor` errors and **0** `fs-verity` kernel errors across **3 consecutive cold boots** (`Boot #1 -> Cold Boot #2 -> Cold Boot #3`, down from **220+ hits** in V8b Attempt 9); persistent F2FS marker survived cold reboots (`marker=1`, `persisted_boot=1`). |
| `REAL_COMMERCIAL_APPS_RUNTIME_AND_REBOOT_PERSISTENCE` | **`PASS`** | Four real commercial HarmonyOS 6 apps launched, rendered, networked over real NAT `eth0`, and persisted with **0 target crashes** across 3 cold boots: **AppGallery** (`com.huawei.hmsapp.appgallery`, 494–506 MiB RSS, 18.1 MB / 12.7 MB NAT HTTPS, Cold Boot #2 skipped first-run consent directly to live storefront!), **Huawei Browser** (`HuaweiBrowser.hap`, 60.7 MiB / 37 native `.so`s + live Chromium ArkWeb renderer `com.huawei.hmos.browser:render` 209 MiB + main process 600 MiB / 74 threads), **Huawei Music** (`Music.hap`, 69.7 MiB / 37 native `.so`s, 435 MiB RSS), and **Settings** (`Settings.hap`, 71.5 MiB, 268 MiB RSS). |
| `APPGALLERY_COMMERCIAL_DOWNLOAD` | **`NOT_ACCEPTED_UNCHANGED_FROM_V11_CLOUD_TSMS_403`** | Basic TEE/HUKS R&D frozen; V11 findings preserved unchanged (AppGallery `POST /tsms/v2/auth/accessToken` returns HTTP 403 without factory Huawei PKI attestation). Local app execution or sideload audit is **never** equated with AppGallery cloud download acceptance. |

---

## 2. Exact Root Cause & Fix of Persistent F2FS Cold-Boot `fs-verity` Failure

### 2.1 Root Cause (Upstream OpenHarmony Linux 5.10 -> 6.6 Rebase Bug)

In V8b Attempt 9, booting commercial HarmonyOS 6 (`ALN-AL00`) a second time from a persistent F2FS `/data` disk triggered **220+ kernel errors**:

```text
fs-verity (vdf, inode N): Reserved bits set in descriptor
```

followed by `-EINVAL` on every code-signed `.so` / `.abc` read, causing AppGallery and system apps to SIGSEGV on cold reboot.

Auditing upstream `openharmony/kernel_linux_6.6` (`commit 14c77f1541a53e814d89ad6dea5f7f211f9895a6`, still present in both `OpenHarmony-6.0-Release` and `OpenHarmony-7.0-Release`) revealed an exact merge omission in `fs/verity/open.c`:

1. HarmonyOS CodeSign (`struct code_sign_descriptor`, `include/linux/code_sign.h`) stores `flags`, `pgtypeinfo_size`, `tree_offset`, `pgtypeinfo_off`, `__reserved2[119]`, and `cs_version` (byte 255) **inside** `struct fsverity_descriptor.__reserved[144]`, and sets `data_size <= inode->i_size` when `FLAG_INSIDE_TREE` is enabled (because the Merkle tree lives inside the file tail).
2. During **Boot #1** (`FS_IOC_ENABLE_CODE_SIGN` -> `fsverity_enable_code_sign`), the kernel constructs `fsverity_info` directly in memory and caches it on `inode->i_verity_info`, bypassing `fsverity_get_descriptor()` -> `validate_fsverity_descriptor()`.
3. During **Cold Boot #2** (or after inode cache eviction), `fsverity_open()` invokes `ensure_verity_info()` -> `fsverity_get_descriptor()` -> `validate_fsverity_descriptor()`. In Linux 6.6, validation was factored out into `validate_fsverity_descriptor()`, whereas OpenHarmony's 5.10 -> 6.6 rebase left a dead no-op `else if (err == 1) goto skip_part_check; skip_part_check:` inside `fsverity_create_info()` and **forgot to teach `validate_fsverity_descriptor()` about `cs_version != 0`**.
4. Consequently, `validate_fsverity_descriptor()` unconditionally ran `memchr_inv(desc->__reserved, 0, sizeof(desc->__reserved))` (144 bytes) and `le64_to_cpu(desc->data_size) != inode->i_size`, rejecting **every** valid HarmonyOS CodeSign descriptor on persistent F2FS with `-EINVAL`!

### 2.2 Surgical Fix in `6.6.101-erofs-v12` (Zero Security Downgrade)

[`tools/vm_lab/build_v12_kernel.sh`](../../tools/vm_lab/build_v12_kernel.sh) builds `6.6.101-erofs-v12` as a strictly additive layer beside `6.6.101-erofs-v7b` (leaving `v7b` untouched), modifying **only** `validate_fsverity_descriptor()` in `fs/verity/open.c`:

- **Standard fs-verity (`cs_desc->cs_version == 0`)**: **100% untouched** — still enforces all 144 reserved bytes == 0 and `data_size == inode->i_size`.
- **HarmonyOS CodeSign (`cs_desc->cs_version != 0`, under `CONFIG_SECURITY_CODE_SIGN`)**:
  1. Enforces `desc_size >= sizeof(*desc)` (256 B) and `desc->version == 1`.
  2. Enforces **all 119 unused reserved bytes (`cs_desc->__reserved2`) == 0** — otherwise logs `"Reserved bits set in code sign descriptor"` and returns `-EINVAL`!
  3. Enforces `desc->salt_size <= sizeof(desc->salt)` (32 B).
  4. Calls `code_sign_check_descriptor_hook(inode, desc)` (verifies `cs_version`, `flags`, `data_size <= i_size`, `tree_offset`, and page-type metadata — must return `1`).
  5. Enforces `sig_size <= desc_size - sizeof(*desc)`.
  6. Immediately proceeds into `fsverity_create_info()` -> full Merkle tree parameter validation, **full PKCS#7 certificate-chain & signature verification against the locked `.fs-verity` keyring**, and XPM state restoration!

---

## 3. Standalone 19/19 Cryptographic Cold-Reload Self-Test Proof

Executed via `python3 tools/vm_lab/v12.py selftest` (zero commercial disks, zero network, zero USB, `508 ms`, archived in [`artifacts/adr001-v12/selftest.json`](../../artifacts/adr001-v12/selftest.json)):

| Case Group | Count | Result | Key Verified Return Codes |
|---|---:|---|---|
| V7a positive/negative baseline (`require_signatures=1`, restricted `.fs-verity` keyring, unsigned / wrong CA / tampered sig / tampered data / valid fs-verity / valid CodeSign / bad CodeSign sig / bad CodeSign root) | 15 | **15/15 PASS** | `neg_unsigned=-1`, `neg_wrong_key=-126`, `neg_tampered_sig=-129`, `neg_tampered_data=-129`, `neg_cs_bad_sig=-129`, `neg_cs_bad_root=-129`, `pos_verity=0`, `pos_codesign=0` |
| **NEW Cold-Reload Positive (valid CodeSign `cs_version=1`, `FLAG_INSIDE_TREE`, `data_size=8192 < i_size=12288`)** after `sync` + `umount2` + `LOOP_CLR_FD` + fresh `LOOP_SET_FD` + remount | 1 | **PASS** | `cold_cs_open_rc=0`, `cold_cs_measure_rc=0`, `cold_cs_digest_match=1`, `cold_cs_read_ok=1` |
| **NEW Cold-Reload Positive (standard fs-verity `cs_version=0`)** | 1 | **PASS** | `cold_verity_open_rc=0`, `cold_verity_read_ok=1` |
| **NEW Cold-Reload Negative (1-byte raw F2FS on-disk poke into `cs_desc->__reserved2`)** | 1 | **PASS** | `patched_t9=1`, **`cold_neg_dirty_res_rc=-22` (`-EINVAL`)**, dmesg: `"Reserved bits set in code sign descriptor"` |
| **NEW Cold-Reload Negative (1-bit raw F2FS on-disk flip in verified data block)** | 1 | **PASS** | `patched_t10=1`, `cold_neg_bad_data_open_rc=0`, **`cold_neg_bad_data_read_rc=-5` (`-EIO`)** (Merkle tree verification intact!) |
| Zero legacy `"Reserved bits set in descriptor"` errors | 1 | **PASS** | `0` hits |

---

## 4. Commercial HarmonyOS HAP/HSP Architecture, Signing & Install/Run Lifecycle

We directly audited **18 real HAP packages** (7 preinstalled commercial `ALN-AL00` system apps + 11 real third-party / OpenHarmony HAPs from public releases) in [`artifacts/adr001-v12/hap_audit.json`](../../artifacts/adr001-v12/hap_audit.json), alongside `ALN-AL00`'s `/system/etc/security/trusted_*.json`, `libbms.z.so`, `libload_policy.z.so`, and `/system/etc/selinux/{system.cil,system_developer.cil}`:

### 4.1 Package Format & Signature Chain

- **Container**: Standard ZIP storing `module.json` (Stage model: `bundleName`, `minAPIVersion`, `targetAPIVersion`, `requestPermissions`), `ets/modules.abc` (**Ark Bytecode** executed by ArkCompiler / ArkRuntime), `libs/arm64-v8a/*.so` (native ARM64 ELF binaries, up to 37 `.so`s in `HuaweiBrowser.hap` / `Music.hap` and 368 `.so`s in `Melotopia-1.15.3.hap`), `resources.index`, and `pack.info`.
- **HAP v3 Signing Block (`<hap sign block>`)** before ZIP Central Directory:
  - `0x20000000`: PKCS#7 signature covering ZIP chunks + certificate chain (`CN=Huawei CBG Developer Relations CA G2 -> CN=Huawei CBG Root CA G2`, or `CN=OpenHarmony Application Release -> CN=OpenHarmony Application Root CA` — both trusted in `ALN-AL00` `trusted_root_ca.json`).
  - `0x20000002`: Signed Provisioning Profile JSON (`type`: `release` vs `debug`, `app-distribution-type`: `app_gallery` / `os_integration` / `enterprise_mdm` / `enterprise_normal` / `internaltesting` / `crowdtesting`, `apl`: `normal` / `system_basic` / `system_core`, `debug-info.device-ids` UDID whitelist for `debug` profiles).
  - `0x20000003`: **CodeSign Block** containing per-`.abc` and per-`.so` Merkle tree root hashes + PKCS#7 signatures; upon installation, BMS extracts `.so`/`.abc` onto F2FS `/data/app/el1/bundle/public/<bundle>/` and enables kernel `FS_IOC_ENABLE_CODE_SIGN` (`0x408066c8`) so the kernel enforces page-by-page Merkle integrity + XPM read-only code pages on every subsequent execution.

### 4.2 Dual SELinux Policy Architecture Discovery (`policy.31` vs `developer_policy`)

Direct inspection of `ALN-AL00` `/system/lib64/libload_policy.z.so` and `/system/etc/selinux/{system.cil,system_developer.cil}` revealed a critical architectural enforcement mechanism:

- **Consumer Mode (`/proc/dsmm/developer == false`, default `enforcing=1`)**: Loads `/vendor/etc/selinux/prebuild_sepolicy/policy.31` (`system.cil`). It **physically omits** `bm_exec` execute permissions, `aa_exec` execute permissions (except `SP_daemon`), `hdcd -> sh` transitions, and `init` write/create permissions on `/data/local/tmp`. Even `uid=0` cannot invoke `/system/bin/bm install` or `/system/bin/aa start` in consumer mode — all consumer apps launch through SceneBoard UI and install through AppGallery (`ohos.permission.INSTALL_BUNDLE`).
- **Official Developer Mode (`/proc/dsmm/developer == true`, still `SELINUX=enforcing`)**: Loads `/vendor/etc/selinux/prebuild_sepolicy/developer_policy` (`system_developer.cil`), unlocking `hdcd -> sh -> bm / aa` while preserving real PKCS#7 + CodeSign + XPM verification and BMS `CheckAppDistributionType`.

### 4.3 Audited 18 Real HAP Matrix (`artifacts/adr001-v12/hap_audit.json`)

| Category | Real Sample HAP | Size | Native `.so` / `.abc` | `minAPI` | Signed / CodeSign | Profile `type` / `dist` / `apl` | Outcome on Commercial `ALN-AL00` (API 20, Consumer Mode) |
|---|---|---:|---:|---:|---|---|---|
| Commercial Preinstalled | `Browser/HuaweiBrowser.hap` (`com.huawei.hmos.browser`) | 60.7 MiB | 37 / 2 | 13 (`50001013`) | Yes / Yes | `release` / `os_integration` / `normal` | **LIVE VERIFIED** (Cold Boot #3: 600 MiB main + 209 MiB ArkWeb `:render`, 74 threads, 0 crashes) |
| Commercial Preinstalled | `Music/Music.hap` (`com.huawei.hmsapp.music`) | 69.7 MiB | 37 / 2 | 13 (`50001013`) | Yes / Yes | `release` / `os_integration` / `normal` | **LIVE VERIFIED** (Cold Boot #3: 435 MiB RSS, 27 threads, UI rendered, 0 crashes) |
| Commercial Preinstalled | `Settings/Settings.hap` (`com.huawei.hmos.settings`) | 71.5 MiB | 4 / 1 | 18 (`50100018`) | Yes / Yes | `release` / `os_integration` / `system_basic` | **LIVE VERIFIED** (Boot #1: 268 MiB RSS, 29 threads; also verified live across Boot #1+#2 in V12 pre-run) |
| Commercial Preinstalled | `AppGallery` (`com.huawei.hmsapp.appgallery`) | 3.0 MiB+ | 2+ / 1+ | 13 (`50001013`) | Yes / Yes | `release` / `os_integration` / `normal` | **LIVE VERIFIED** (Boot #1 18.1 MB + Cold Boot #2 12.7 MB live storefront, persisted consent, 0 crashes) |
| Commercial Preinstalled | `PetalMaps` / `AppNotepad` / `HwWeather` | 24.9–81.0 MiB | 8–19 / 2 | 13–20 | Yes / Yes | `release` / `os_integration` / `normal` | Preinstalled & verified in BMS bundle DB (`192` bundles) |
| 3rd-Party Release (API 17) | `soc-search-1.0.25-signed.hap` (`com.score.socmark`) | 2.9 MiB | 0 / 1 | 17 (`50005017`) | Yes / Yes (Huawei CBG G2) | `release` / `app_gallery` / `normal` | Valid Huawei release cert & API 17 <= 20, **blocked by consumer SELinux (`policy.31` omits `bm_exec`) + BMS `app_gallery` channel restriction** (requires AppGallery installer or Developer Mode + compatible profile) |
| 3rd-Party Release (API 26) | `View-v1.6.0` / `v2.2.0` (`com.wuqiangroy.weiboplus`) | 5.2–13.1 MiB | 0 / 1–2 | **26** (`260000026`) | Yes / Yes (Huawei CBG G2) | `release` / `app_gallery` / `normal` | Blocked by **Layer 2 (channel/SELinux) + Layer 3 (`minAPIVersion=26 > ROM API 20`)** |
| 3rd-Party Debug (UDID-locked) | `HX360E` (30.8 MiB, 10 `.so`), `VenHM` (7.6 MiB, 2 `.so`), `tieba-lite` (2.0 MiB) | 2.0–30.8 MiB | 0–10 / 1 | 21–24 | Yes / Yes | `debug` / `None` / `normal` (`1–5` UDIDs) | Blocked by **Layer 2 (`MSG_ERR_INSTALL_FAILED_DEVICE_UNAUTHORIZED` UDID mismatch + `debug` requires dev mode) + Layer 3 (`minAPI 21–24 > ROM API 20`)** |
| 3rd-Party Unsigned | `aloesend` (38.2 MiB, Flutter, 4 `.so`), `Melotopia` (34.9 MiB, 368 `.so`), `bilimusic` (23.5 MiB, 5 `.so`) | 23.5–38.2 MiB | 4–368 / 1–2 | 14–23 | **No / No** | None | Blocked by **Layer 2 (`MSG_ERR_INSTALL_FAILED_NO_BUNDLE_SIGNATURE` / `NO_PROFILE_BLOCK_FAIL`)** — kernel CodeSign + BMS reject unsigned HAPs by design |
| OpenHarmony Release | `ohos_Note.hap` (`com.ohos.note`), `ohos_Music_Demo.hap` | 1.7–2.5 MiB | 0 / 1 | 14 | Yes / Yes (OHOS Root CA) | `release` / `os_integration` / `system_core` | Blocked by **Layer 2 (`not allowed install os_integration bundle` in `libbms.z.so` + `system_core` APL privilege check)** |

---

## 5. Four-Layer Restriction Classification (Explicit Separation)

| Layer | Restriction Class | Exact Observed Mechanism on HarmonyOS 6 (`ALN-AL00`) | Solved in V12? |
|---|---|---|---|
| **Layer 1** | **App Acquisition Restriction** | Huawei AppGallery CN storefront download (`POST /tsms/v2/auth/accessToken`) returns HTTP 403 (`0x28510002` / `0x28510006`) without factory Huawei hardware attestation (`ADR-001-V11`). Publicly released third-party HAPs are mostly distributed via AppGallery rather than direct signed `.hap` downloads, and GitHub sideload builds are often unsigned or UDID-locked debug builds. | **Not bypassed** (honest architectural boundary; V11 preserved). |
| **Layer 2** | **Install Signature & SELinux Policy Restriction** | 1) Consumer `policy.31` disables `bm`/`aa`/`hdcd`; 2) BMS `libhapverify.z.so` + `libbms.z.so` enforce PKCS#7 chain (`trusted_root_ca.json`), profile `app-distribution-type` (`app_gallery`/`enterprise_mdm`/`os_integration`), and UDID whitelist for `debug` profiles; 3) Kernel `FS_IOC_ENABLE_CODE_SIGN` + `fs-verity` enforce `.so`/`.abc` Merkle integrity. | **Persistent F2FS CodeSign cold-reload bug FIXED (`6.6.101-erofs-v12`)** with 100% enforcement intact; consumer sideload policy documented honestly without weakening security. |
| **Layer 3** | **Runtime Dependency & API Level Restriction** | 1) SDK API compatibility (`ALN-AL00 6.0.0.108` is API 20; newer HarmonyOS 6.1 apps targeting `minAPIVersion 21–26` cannot install on API 20); 2) Native `.so` / Chromium ArkWeb (`NWebSpawn`) / graphics / audio / network runtime dependencies. | **Verified working** on API 13–20 rich native apps (`HuaweiBrowser` 37 `.so` + ArkWeb `:render`, `Music` 37 `.so`, `AppGallery`, `Settings`). |
| **Layer 4** | **App-Level Cloud Authentication Restriction** | Commercial apps with Huawei Cloud / HMS Account / DRM backends (AppGallery download, Huawei Cloud sync, DRM music streaming) enforce server-side account/device-trust tokens independently of local OS execution. | **Distinguished cleanly**: AppGallery browsing & Huawei Browser/Music/Settings UI + NAT networking work locally without Huawei Cloud download authorization. |

---

## 6. Three-Boot Persistent F2FS Verification Results (`artifacts/adr001-v12/result.json`)

All three boots ran sequentially on the **exact same persistent 4,608 MiB F2FS `/data` disk** (`data_persist_v12_4608m.f2fs`) with unmodified read-only commercial EROFS images (`all_disks_unchanged=true`) and `SELinux enforcing=1`:

| Metric | Boot #1 (`9bd739e4`) Fresh Persist | Cold Boot #2 (`759738d6`) Persist Reload | Cold Boot #3 (`e7663374`) Browser + Music |
|---|---:|---:|---:|
| `persisted_boot` / `persist_marker_existed` | `0` / `0` (created) | **`1` / `1`** (survived!) | **`1` / `1`** (survived!) |
| `fs-verity: Reserved bits set in descriptor` | **`0`** | **`0`** *(vs 220+ in V8b!)* | **`0`** |
| Total `fs-verity` kernel errors | **`0`** | **`0`** | **`0`** |
| Target app `cppcrash` count | **`0`** | **`0`** | **`0`** |
| `eth0` NAT live traffic (`RX` / `TX`) | **18.11 MB** / 614 KB | **12.66 MB** / 520 KB | **1.10 MB** / 153 KB |
| Live apps verified (RSS / threads) | `AppGallery` (494 MiB, 35T), `AppGalleryService` (345 MiB), `Settings` (268 MiB, 29T), `SceneBoard` (625 MiB) | `AppGallery` (506 MiB, 27T, **direct storefront, no consent prompt!**), `AppGalleryService` (343 MiB), `SceneBoard` (621 MiB) | **`HuaweiBrowser`** (600 MiB, **74T**), **`HuaweiBrowser:render`** (ArkWeb Chromium, **209 MiB**, 12T), **`HuaweiMusic`** (435 MiB, 27T), `SceneBoard` (624 MiB) |
| Visual PNG evidence | `artifacts/adr001-v12/frames/boot1/appgallery.png` | `artifacts/adr001-v12/frames/boot2/appgallery.png` | `artifacts/adr001-v12/frames/boot3_browser/{appgallery,huawei_browser,music}.png` |

---

## 7. Honest Boundaries

- All VM results are strictly **`LAB_ONLY_NOT_DEVICE_EVIDENCE`** running software Mesa/llvmpipe graphics (`720x1280`) inside macOS Apple Virtualization.framework — NOT OnePlus 12 physical hardware or Adreno 750 GPU acceleration.
- Hardware GPU acceleration and native OnePlus 12 (SM8650) bring-up architecture are tracked separately in [`research/sm8650-port/ADR-002-SM8650-ONIRO-NATIVE-PORT.md`](../sm8650-port/ADR-002-SM8650-ONIRO-NATIVE-PORT.md).
- AppGallery commercial app downloading remains `NOT_ACCEPTED` due to Huawei cloud TSMS 403 (`ADR-001-V11`); no credentials, keys, or attestation chains were forged or borrowed.
