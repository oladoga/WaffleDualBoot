<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="WaffleDualBoot">
</p>

<h1 align="center">WaffleDualBoot — SM8650 Dual-Boot Research</h1>

<p align="center">
  <b>Independent, unofficial technical research repository</b> on <b>OnePlus 12 (<code>CPH2581</code> / <code>waffle</code>, Qualcomm SM8650)</b>: bare-metal dual-boot research targeting <b>HarmonyOS 7.0.0.111</b> alongside stock <b>Android 16</b> on one shared, patched Linux <code>6.1.157</code> GKI kernel — selecting one OS per boot, with <code>SELinux Enforcing=1</code> recorded on both OSes and open-source SM8650 HAL bridges. OS and product names are used solely to identify compatibility targets.
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh.md">简体中文</a>
</p>

<p align="center">
  <a href="#important-warnings-and-disclaimer">Warnings &amp; Disclaimer</a> ·
  <a href="#boot-path-overview">Boot Path</a> ·
  <a href="#core-technical-facts">Core Facts</a> ·
  <a href="#hardware-and-subsystem-status">Status</a> ·
  <a href="#restricted-unadapted-and-non-goals">Boundaries</a> ·
  <a href="#offline-verification">Offline Tests</a> ·
  <a href="docs/BUILD-SM8650-HMOS7.md">Build Guide</a> ·
  <a href="docs/PORTING-PLAYBOOK.md">Porting Playbook</a> ·
  <a href="docs/AI-PORTING-GUIDE.md">AI Agent Guide</a> ·
  <a href="ARCHITECTURE.md">Architecture</a>
</p>

> **Hardware Scope & Device Alias (`waffle`).** Every real-device record in this repository comes from **one physical OnePlus 12**, model **`CPH2581`**, Qualcomm **`SM8650`**, internal OnePlus board codename **`waffle`**. `waffle` is kept solely for hardware disambiguation and carries **no Huawei or official-program affiliation**. **Other SM8650 phones are not tested or supported out of the box.**

---

## Important Warnings and Disclaimer

> **CRITICAL — Initial Provisioning Is Destructive (NOT Non-Destructive)**
>
> Do **not** assume this setup leaves Android user data or partitions untouched. As recorded in [TASKS.md](TASKS.md) (`v42`, initial provisioning), establishing persistent dual-boot storage **repartitions the UFS `sda` GPT**, **shrinks and wipes Android `userdata` (`sda14` → `375.83 GiB`, superblocks zeroed)**, runs **`fastboot erase metadata`**, creates a dedicated **`80 GiB` F2FS `hmos_data` (`sda15`)** partition, and **replaces `boot_b` (`192 MiB`) with a self-signed AVB 2.0 `SHA256_RSA4096` boot image** (`sda1..sda13` including `super` were left unmodified).
>
> Only *after* initial provisioning is finished does daily OS switching avoid touching `misc`, `boot_b`, GPT, or Android `userdata` (via the single-use `HBO1` token on `hmos_data`).

- **Engineering Research Record, Not a Consumer Product or Flashing Tutorial.** This repository documents engineering research, porting code, and offline tests. It is **not** a finished product and provides **no step-by-step flashing guide or flashing support**.
- **Independent & Unofficial; Trademarks.** This is an independent, unofficial technical research project with **no affiliation, endorsement, or sponsorship** from Huawei Technologies Co., Ltd., OpenAtom Foundation, OnePlus / OPPO, or Qualcomm Incorporated. `HarmonyOS`, `HUAWEI`, `AppGallery`, `Android`, `OnePlus`, `Snapdragon`, and `Adreno` are trademarks of their respective owners and are used solely to identify compatibility targets. Research purposes do **not** alter applicable open-source license terms or obligations.
- **No Commercial Firmware or Secrets; Scope of Rights.** No proprietary firmware, commercial OS images, closed-source libraries, OEM backups, device certificates, or private signing keys are included in or distributed by this repository. This repository's open-source licenses apply only to tracked code and documentation here and do **not** grant any rights to commercial firmware, trademarks, or third-party services. Device ownership, public downloadability, or matching file hashes does **not** by itself constitute authorization for cross-device use, reverse engineering, modification, or redistribution. Use commercial materials only within the scope permitted by applicable licenses or law, keep them strictly **outside** Git, and never upload commercial materials, certificates, or credentials; if you cannot verify your rights, run only the firmware-free [Offline Verification](#offline-verification) tests. For rightsholder phone/tablet software license terms, see Huawei's public portal at [Huawei Consumer Software License (EULA)](https://consumer.huawei.com/cn/legal/software-license/eula/) — the actual agreement for the specific version/region and applicable law govern, and that webpage does **not** grant authorization for this project.
- **Third-Party Licenses Preserved.** Not all files are original; third-party notices and per-file/embedded-template licenses (including `Apache-2.0`, `GPL-2.0`, `GPL-2.0-only`, and `GPL-2.0-or-later`) are preserved without altering grants. See [LICENSE](LICENSE), [LICENSE-GPL-2.0](LICENSE-GPL-2.0), and [THIRD_PARTY.md](THIRD_PARTY.md).
- **No Signature or Attestation Bypass.** This project does **not** bypass, forge, or replay code-signing, licensing, or Huawei cloud device-attestation checks (`TSMS` / `PAF`).
- **Real Hardware, Data, and Security Risks.** Unlocking the bootloader, repartitioning storage, erasing `userdata`/`metadata`, and flashing custom `boot_b` images carry serious risks of **irreversible data loss, soft/hard bricking (including Qualcomm `900E` crashdump), thermal or battery hazards, voided warranty, and reduced device security**.
- **Not for Daily-Driver, Financial, or Emergency Use.** Do **not** rely on this setup as a primary phone, for banking/payment credentials, for sensitive secrets, or for emergency calls/communications.
- **Security Trade-Offs Disclosed.** Compared with a locked stock phone, this setup requires an **unlocked bootloader (`orange` verified boot state)**, uses **software-only HUKS / UserIAM** (not a hardware TEE / Secure Element), passes **`buildvariant=user developer_mode=1`** on the HarmonyOS boot command line (for `/proc/dsmm/developer` and `hdcd`), and loads **custom SELinux CIL overlays** (`v43_hmos7_sm8650.cil`). See [SECURITY.md](SECURITY.md) and [SAFETY.md](SAFETY.md).
- **No Warranty or Liability.** Provided **"AS IS"**, without warranty of any kind, express or implied, and without liability for any direct or indirect loss to the fullest extent permitted by applicable law.

---

## Boot Path Overview

Both OSes share **one patched Linux `6.1.157` GKI kernel** on `boot_b` and choose **one OS per boot** inside PID 1:

```text
  [ boot_b: Shared Patched Linux 6.1.157 GKI Kernel + Embedded Initramfs ]
                                   |
                                   v
                   PID 1: /sbin/hb_v42_select
      +----------------------------+----------------------------+
      |                                                         |
  prod_android (direct variant),                     prod_menu (hoa.next=hb-v42,
  non-normal mode (recovery/charger/                 normal/reboot on unlocked _b)
  ffbm), slot != _b, locked, or                                 |
  enforcing=0 / selinux=0 conflict                              v
      |                                               /sbin/hb_v42_run
      |                                   1) Read & atomically unlink HBO1 token
      |                                      on hmos_data (sda15), if present
      |                                   2) Else 5 s OLED menu (default: Android)
      |                                      +--------+------------------+
      |                                      |                           |
      +------------------+-------------------+                           |
                         | (5 s timeout or Android)          (Manual select or
                         v                                    HBO1 target=harmony)
             Stock Android 16 /init                                      |
          (encrypted sda14 userdata,                                     v
             SELinux Enforcing=1)                        HarmonyOS 7 /system/bin/init
                                                         as bare-metal PID 1
                                                           + androidd / Halium
                                                             (reuses selected Android
                                                              vendor HALs)
                                                           + sda15 80 GiB F2FS hmos_data
                                                           + SELinux Enforcing=1
                                                             (+ v43_hmos7_sm8650.cil)
```

---

## Core Technical Facts

Evidence labels are strictly separated:
- **`[repo]`** — verifiable offline from source, build checks, or tests in this repository.
- **`[device]`** — recorded on one physical OnePlus 12 (`CPH2581` / `waffle`) in [TASKS.md](TASKS.md); not guaranteed on other units.

1. **Shared Patched Linux `6.1.157` GKI Kernel (`[repo]` + `[device]`).** Both Android 16 and HarmonyOS 7 boot the exact same patched `6.1.157` kernel image (pinned raw kernel SHA-256 `17f60ee4…` across `v38`–`v43r28`), allowing stock OnePlus 12 `vendor_boot` / `vendor_dlkm` / `system_dlkm` `.ko` modules to load under `CFI_CLANG=y` + `BTF=y`.
   - **Exact KMI verification scope:** [verify_sm8650_kmi.py](tools/sm8650_port/verify_sm8650_kmi.py) checks **only the compiled Binder (`qcom`/`oplus` traceiter + binder exports) and `dma_buf_*` CRC subset plus 9 struct-layout metrics** (targeting `6.1.141` `b2696d4a` in `--mode compile`, plus static invariants in `--mode static`); it does **not** promise byte-identical `vmlinux.symvers`. Full `vmlinux.symvers` / `Module.symvers` comparison in the `6.1.157` lab kernel workflow lives in [build_sm8650_157_gki_cfi_image.py](tools/sm8650_port/build_sm8650_157_gki_cfi_image.py) (`--mode build`, requiring out-of-tree kernel source).
2. **Dual-Boot Selection vs. Initial Provisioning (`[repo]` + `[device]`).** `prod_menu` (`hoa.next=hb-v42`) runs a 5-second OLED menu defaulting to Android 16, while `prod_android` (`BASE_CMD` without `hoa.next`) is the direct Android boot variant. After destructive initial provisioning (`v42`), routine switching uses the consume-before-boot `HBO1` token on `hmos_data` (`vendor/harmonyboot/next_boot`, CRC32-checked and unlinked before OS handoff).
3. **Bare-Metal HarmonyOS 7 PID 1 + Halium HAL Reuse (`[device]`).** On the HarmonyOS branch, HarmonyOS 7 runs its own `/system/bin/init` as PID 1 (not an Android app sandbox), while `androidd`/Halium runs alongside it to reuse selected OnePlus 12 Android vendor HALs (display composer, GPU, ISP, audio PAL/AGM, sensors, BT, GNSS, RIL).
4. **`SELinux Enforcing=1` — Build Guard vs. Device Records (`[repo]` + `[device]`).**
   - **Pack-time & PID-1 guard (`[repo]`):** [build_v43.py](tools/sm8650_port/harmonyboot/build_v43.py) (`_pack_v43`) and [build_v42.py](tools/sm8650_port/harmonyboot/build_v42.py) (`_pack`) reject `enforcing=` and `selinux=` in kernel cmdlines; [hb_v42_select.c](tools/sm8650_port/harmonyboot/hb_v42_select.c) (`choose()`) treats `enforcing=0` / `selinux=0` as a `conflict` fallback to Android `/init`.
   - **On-device records (`[device]`):** [TASKS.md](TASKS.md) records `Enforcing` separately on Android 16 (e.g. `v42r2`, `v43r15`, `v43r18`, `v43r19`, `v43r23`) and on HarmonyOS 7 (e.g. `v43r15`–`v43r28`, with custom minimal CIL overlay [v43_hmos7_sm8650.cil](tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil)). Enforcing MAC is preserved, but custom CIL rules, `developer_mode=1`, software HUKS, and an unlocked bootloader are real security trade-offs compared with locked stock firmware.
5. **Kernel CodeSign / XPM / `fs-verity` vs. App / OTA / Cloud Attestation (`[repo]` + `[device]`).** Keeping `CONFIG_SECURITY_CODE_SIGN=y`, `CONFIG_SECURITY_XPM=y`, and `fs-verity` active in the kernel preserves local executable/package signature enforcement. It is **completely separate** from application-store, OTA, and cloud hardware device attestation (Huawei `TSMS` + `PAF` DICE/RPMB DHA), which remain externally gated and unbypassed.

---

## Evidence Tiers

Code paths, static analysis, unit tests, and lab rehearsals are **never** reported as device-verified:

| Tier | Meaning |
|---|---|
| **Working** | Exercised on the physical OnePlus 12 (`CPH2581` / `waffle`) with evidence recorded in [TASKS.md](TASKS.md) at the cited revision(s). |
| **Partial** | Some sub-paths or `diag` probes passed on-device, while real-world end-to-end scenarios remain unverified. |
| **Unadapted / Untested** | Not yet implemented for SM8650 or implemented/built offline without on-device end-to-end verification (not permanent non-goals). |
| **Blocked** | Restricted by an external vendor gate (e.g. cloud hardware attestation) that cannot be resolved in-repo without prohibited bypasses. |
| **Not a goal** | Deliberately out of scope; will not be implemented. |

---

## Hardware and Subsystem Status

> **Multi-Revision Evidence Notice.** The table below cites the exact [TASKS.md](TASKS.md) revisions where each capability was observed on OnePlus 12 (`CPH2581` / `waffle`, HarmonyOS `7.0.0.111(SP10)` + Android 16, shared `6.1.157` GKI kernel, `SELinux Enforcing=1`). **These entries come from different revisions and do not represent a single full-matrix regression on one build.**

| Subsystem | Status | Evidenced Capabilities (`TASKS.md` Revision) | Unverified / Remaining Gaps |
|---|---|---|---|
| **Dual-Boot & Handoff** | **Working** | Default 5 s `HarmonyBoot` OLED menu → stock Android 16 cold boot (`v42r2`, `v43`, `v43r15`, `v43r18`, `v43r19`, `v43r23`); HarmonyOS 7 persistent `boot_b` cold boot via single-use `HBO1` token + `hdc` & `bm get -u` (`v43r28`); `prod_android` direct variant; ~20 s clean MPSS shutdown to Fastboot (`v43r15`–`v43r27`); `/vendor/bin/hoa_reboot_os.sh` (`v43r24`–`v43r28`) | Initial provisioning is destructive (`v42`); non-root Android 16 `HarmonySwitch` cannot directly write `sda15`; major Android OTA incompatible |
| **Display, 120 Hz & HDR** | **Working** | `1440×3168` 560 DPI, 10-bit HW HDR + per-layer SDR dimming, `tcs3720` auto-brightness, `DisplayEngine` color mode / temperature / eye-care (`v43r20`–`v43r23`); 4 s heavy-load `hitrace` `453` active `crtc_commit:215` frames with `p99 = 8.49 ms` and `0` frames `> 16.67 ms` (`v43r27`) | `v43r27` figure is a 4 s gesture trace (not long-duration thermal/battery soak); outdoor HBM tuning; call proximity screen-off |
| **GPU & Rendering** | **Working** | Adreno 750 Vulkan 1.3 + OpenCL 3.0 + EGL (`libhybris`), persistent `VkPipelineCache`, Weather 3D 10/10 cold launch & Software Update (OUC) video check without crash (`v43r20`–`v43r26`); `9.46 GB` DMA-BUF leak fixed (`IonTotalUsed ~170 MB`), RT compositor (`hoa_rt_tune`) & locked SM8650 `cpuset` (`v43r27`) | Broad third-party 3D/game app matrix unverified |
| **Audio, Mic & XiaoYi Voice** | **Working** | Duplex speaker→mic loopback `+52.3 dB` & `audio_host` CIL fix (`v43r16`); dual TFA9874 speakers, WCD939x mic (`+15.6 dB` calibrated), Recorder, XiaoYi live voice & Power-Key 5-ch independent recognition route (`v43r17`–`v43r18`) | Live SIM cellular voice-call audio routing; BT TWS / USB-C headset hot-switch & edge cases |
| **Camera & HW Video (Iris3)** | **Working** | 4-camera Spectra ISP capture (`v43r7`); rear triple-lens smooth ISP zoom (`0.6x / 1x / 3.5x–10x`), upright rear photo capture (`3072×4096`), Iris3 V4L2 (`/dev/video32` decode & `/dev/video33` encode) **1080p30 HEVC MP4** record & gallery playback (`v43r19`); front mirrored selfie (`lcam002`), flash pre-flash & torch (`v43r24`–`v43r26`); browser online video playback with 0 crashes (`v43r20`–`v43r23`) | Higher-fps modes, non-tested codecs, 4K HDR decode color mapping, screen-record E2E, low-light flash tuning, and third-party video calls unverified |
| **Wi-Fi 7 & Networking** | **Working** | WCN7850 `wlan0` Wi-Fi 7 scan, connect, internet browsing, sleep/wake reconnect (`v42r2`, `v43r2`, `v43r4`, `v43r6`, `v43r8`) | Wi-Fi hotspot (AP mode) & Wi-Fi/5G handover |
| **Sensors, Light & Haptics** | **Working** | 20 ADSP QSH sensors (`SENSOR_PROBE_PASS`, `v43r15`) + live `tcs3720` auto-brightness (`v43r20`–`v43r23`); Light V1.0 3 channels (`v43r15`); PM8550B 130 Hz LRA haptics (`v43`) | Raise-to-wake / flip-to-mute / call-proximity gestures |
| **USB (`hdc`), Battery & Thermals** | **Working** | Production USB `0x12D1:0x5000` official `hdc` (`uid=2000`, `hdc shell`, `uitest`, `bm get -u`, `hdc target boot -bootloader`, `v43r15`, `v43r19`, `v43r28`); SuperVOOC telemetry V2.0 (`v43r8`); SM8650 thermal zone mapping (`v43r15`, 11+ min zero thermal shutdown) | USB MTP file transfer E2E (`usbfn_mtp_ffs` built offline `v43r9`, unverified on device); 100W SuperVOOC live wattage & 8 h unplugged deep-sleep drain |
| **Bluetooth 5.4** | **Partial** | WCN7850 BT 5.4 `STATE_BLE_ON`, passive BLE scan (`330`/`242` advs), zero-CFI `a2dp_host` probe without paired earbuds (`v43r6`, `v43r15`) | **Classic BT pairing & live TWS A2DP / AVRCP / HFP audio NOT verified** |
| **GNSS & Location** | **Partial** | MPSS hardware GNSS V2.0 indoor NMEA (`$GPGSV`, `max_svs=3`, `28.6 dB-Hz`, `fixes=0`) + UTC injection (`v43r4`, `v43r5`, `v43r15`); Wi-Fi location infrastructure & `msdp` fix (`v43r2`) | **Outdoor 3D fix, TTFF, and moving navigation NOT verified** |
| **NFC & ConsumerIR** | **Partial** | `v43r15` `diag` probes only: NXP SN220 NFC V1.1 NCI `CORE_RESET_RSP` (`40:00:01`) and ConsumerIR V1.0 frequency range (`20000..60000 Hz`) | **Physical NFC card reading / HCE and real appliance IR control NOT verified** |
| **Cellular (5G / QMI)** | **Partial** | `v43r15` `diag` probe: `riladapter_host` V1.5 + `hoa_ril_bridge` 7 QMI services (`svc_mask=127`) & no-SIM 5G NR signal (`-94 dBm`); dial / SMS / QMAP `rmnet_data0` paths implemented (`v43r10`–`v43r11`) | **Physical SIM calls, SMS, 5G mobile data, and VoLTE/VoNR IMS NOT verified** |
| **Lock Screen & Biometrics** | **Partial** | Software `huks_service`, `user_auth_host` V4.1 (`v43`), `pin_auth_host` V3.0 `diag` probe (`v43r15`) | Full BFU→AFU reboot PIN cycle unverified; **under-display optical fingerprint not yet adapted** (open work) |
| **App Ecosystem & Compatibility** | **Partial** | Preinstalled system apps run on device (`v43`–`v43r28`); kernel CodeSign / XPM / `fs-verity` preserved | **AppGallery online downloads restricted/blocked** by cloud `TSMS`/`PAF`; **ANCO / DroiTong not yet adapted**; arbitrary third-party `.hap` compatibility not universally verified |

---

## Restricted, Unadapted, and Non-Goals

1. **Externally Restricted / Blocked — Huawei AppGallery Online Downloads.**
   - Proven in [ADR-001-V11](research/vm-port/ADR-001-V11-APPGALLERY-COMPAT-RESEARCH.md): production `TSMS` (`tsms.1020` / `HTTP 403`) and `PAF` (`sysIntegrity` DICE + RPMB DHA) require factory-provisioned Huawei hardware certificates anchored to `CN=Huawei CBG Root CA`. This is an external vendor gate, not a local bug.
2. **Not Yet Adapted (Open Research, NOT Permanent Non-Goals):**
   - **Optical Under-Display Fingerprint (`Goodix UFF`):** stock Halium HIDL service is present, but a zero-CFI `fingerprint_auth_host` + panel LHBM bridge has not yet been implemented (see [ROADMAP.md](ROADMAP.md)).
   - **Android Compatibility Container (`ANCO` / DroiTong):** stock `anco_spec` targets Kirin Maleoon GPU (`/dev/hvgr`) and `/dev/ion` and requires separate container images; bridging to Adreno 750 + `dma_heap` remains open research (see [ROADMAP.md](ROADMAP.md)).
3. **Permanent Non-Goals (Never Implemented):**
   - Bypassing, forging, extracting, or replaying Huawei Root CA certificates, donor keys, cloud device attestation (`TSMS`/`PAF`), or kernel CodeSign enforcement.
   - Redistributing commercial firmware, OEM backups, or real device serials/UDIDs (`build_v43.py` defaults to synthetic placeholder `HOASM8650V430001`, locally overridable via `HOA_HMOS_SN`).

---

## Offline Verification

> **Clean-Checkout Reproducibility Boundary.** Commercial firmware, OEM backups, and git-ignored historical `artifacts/` are **not** included in this repository. Neither full boot-image builds (`--build` / `--verify`) nor the full `unittest discover` suite are reproducible from a clean source checkout alone — see [docs/BUILD-SM8650-HMOS7.md](docs/BUILD-SM8650-HMOS7.md) for the complete external dependency inventory.

The following offline commands run directly from the **repository root** on a clean source checkout (verified on macOS arm64, Python 3.15.3, Android NDK r29; zero phone writes, zero network):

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

- **Note on full `python3 -B -m unittest discover -s tests`:** On a clean checkout without local `artifacts/`, full discovery exits **`1`** (`632` tests: `11` failures, `21` errors, `3` skipped — first error is missing `artifacts/adr002-sm8650/device_p3_2_hmos6_live.json`, plus missing `artifacts/adr002-sm8650/*`, `artifacts/adr002-p3-12-venc/build_report.json`, `artifacts/r70/cache-id`, etc.). It only passes (`698` tests, `5` skipped, exit `0`) in a maintainer workspace containing those git-ignored local caches.

---

## Documentation & Repository Map

| Path | Description |
|---|---|
| [docs/BUILD-SM8650-HMOS7.md](docs/BUILD-SM8650-HMOS7.md) ([中文](docs/BUILD-SM8650-HMOS7.zh.md)) | Clean-checkout offline tests, complete external/hardcoded dependency inventory, conditional `v43` build order, and device-side hazard warnings (not a flashing guide) |
| [docs/PORTING-PLAYBOOK.md](docs/PORTING-PLAYBOOK.md) ([中文](docs/PORTING-PLAYBOOK.zh.md)) | Practical `v42`–`v43` porting & debugging playbook (Symptom → Root Cause → Code Location → Verification & Limitations) + mapping to legacy `repaired/` HMOS 6 notes |
| [docs/AI-PORTING-GUIDE.md](docs/AI-PORTING-GUIDE.md) ([中文](docs/AI-PORTING-GUIDE.zh.md)) | Machine-first AI Agent porting knowledge base indexed by functional subsystem (`kernel`, `dualboot`, `selinux`, `display`/`hdr`, `gpu`, `performance`, `camera`/`video`, `audio`, `mpss`/`ril`/`gnss`, `adsp`/`sensors`/`thermal`, `connectivity`, `usb`/`security`) with ABI offsets, symptom router, and NEVER-DO guardrails |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Contemporary `v42`–`v43` dual-boot architecture, source navigation, and historical Phase-1 RAM-runtime architecture (`T16 = BLOCKED_MONITORING` preserved) |
| [repaired/README.md](repaired/README.md) | Legacy HarmonyOS 6 RAM-boot root-cause archive (`v19`–`v38`) and 11 SM8650 porting patterns |
| [ROADMAP.md](ROADMAP.md) | Open hardware validation and adaptation backlog (physical SIM/VoLTE, optical fingerprint, TWS BT, power profiling, ANCO feasibility) |
| [SECURITY.md](SECURITY.md) · [SAFETY.md](SAFETY.md) | Security invariants, software-HUKS / `developer_mode` / unlocked-bootloader disclosures, and research red-lines |
| [tools/sm8650_port/kernel/](tools/sm8650_port/kernel/) | SM8650 `6.1.157` OpenHarmony + CodeSign/XPM kernel patchers and Kconfig fragments (per-file `GPL-2.0` / `GPL-2.0-only` / `GPL-2.0-or-later`) |
| [tools/sm8650_port/hmos7/](tools/sm8650_port/hmos7/) · [hmos6_waffle/](tools/sm8650_port/hmos6_waffle/) | Open-source SM8650 HAL/VDI/Bridge sources and build scripts |
| [tools/sm8650_port/harmonyboot/](tools/sm8650_port/harmonyboot/) | `HarmonyBoot` OLED bootloader, `hb_v42_select`, `hb_switch` (`HBO1`), `build_v42.py`, and `build_v43.py` |
| [tools/sm8650_port/dualboot/](tools/sm8650_port/dualboot/) | Minimal `SELinux Enforcing` CIL overlays (`v43_hmos7_sm8650.cil`), GPT/F2FS tools, and `v40`–`v41` selector lineage |
| [tools/sm8650_port/harmony_switch/](tools/sm8650_port/harmony_switch/) | Android 16 (Java 17) & HarmonyOS 7 (ArkTS) companion switch apps using `HBO1` |
| [research/](research/) · [TASKS.md](TASKS.md) | Architecture Decision Records (`ADR-001`–`ADR-005`) and chronological engineering log (`v1`–`v43r28`; local `artifacts/` links are unpublished) |
| `launcher/` · `runtime/` · `isolation/` · `supervisor/` · `abi-analysis/` · `kernel-compat/` · `tools/vm_lab/` · `tools/tee_lab/` · [todo.md](todo.md) | Archived Phase-1 RAM-runtime (`T16 = BLOCKED_MONITORING`) and isolated ARM64 VM / TEE lab research lineage (contemporary SM8650 dual-boot code lives under `tools/sm8650_port/`) |
| [LICENSE](LICENSE) · [LICENSE-GPL-2.0](LICENSE-GPL-2.0) · [THIRD_PARTY.md](THIRD_PARTY.md) | Multi-license texts (`Apache-2.0` / `GPL-2.0`) and upstream open-source attributions |

---

## License

- Userspace adapters, HAL/VDI bridges, `HarmonyBoot`, tooling, and tests are licensed under **[Apache License 2.0](LICENSE)** unless an individual file carries a different `SPDX-License-Identifier` or upstream copyright notice.
- Linux kernel patchers, embedded kernel templates, Kconfig fragments, and kernel observer modules retain their original per-file and per-template licenses (`GPL-2.0`, `GPL-2.0-only`, and `GPL-2.0-or-later` — full GNU GPL v2 text in **[LICENSE-GPL-2.0](LICENSE-GPL-2.0)**; for example, embedded templates in [sm8650_hmos6_codesign_xpm_patcher.py](tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) carry `GPL-2.0-or-later` alongside `GPL-2.0` and `GPL-2.0-only`). No existing license grant is altered.
- These open-source licenses apply only to tracked files in this repository; they do not grant rights to commercial firmware, third-party trademarks, or third-party services, and research purposes do not alter open-source license obligations.
- See [THIRD_PARTY.md](THIRD_PARTY.md) for recorded upstream attributions and modification notices.
