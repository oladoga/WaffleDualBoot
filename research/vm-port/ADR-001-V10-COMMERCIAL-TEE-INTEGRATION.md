# ADR-001-V10: Commercial HarmonyOS 6 + Real ARM64 OP-TEE S-EL1/S-EL0 Integration (`LAB_ONLY_NOT_DEVICE_EVIDENCE`)

- **Date**: 2026-12-17
- **Evidence Scope**: `LAB_ONLY_NOT_DEVICE_EVIDENCE` (isolated macOS Apple Virtualization.framework VM + offline `--network=none` QEMU ARM64 TrustZone co-processor; zero physical phone access, zero commercial partition modifications, zero forged credentials)
- **Target Firmware**: Unmodified commercial HarmonyOS 6 (`ALN-AL00 6.0.0.108(C00E108R4P11)` — 4 read-only EROFS images `system.img`, `vendor.img`, `sys_prod.img`, `cust.img` + 1 read-only open-source `hal_overlay_v10.ext4`, all pre/post SHA-256 verified unchanged)
- **Baseline Preservation**: V5b / V6b / V7a / V7b / V7c / V8a / V8b / V9 baselines and out-of-repo artifacts remain 100% untouched.

---

## 1. Executive Summary & Strict Acceptance Verdicts

ADR-001-V10 integrates V9's real ARM64 TrustZone Secure World (`QEMU -machine virt,acpi=off,secure=on,gic-version=3` + `TF-A v2.10.0` EL3 + `OP-TEE OS 4.4.0` S-EL1 + signed S-EL0 TA `8a3f9c20-6b41-4e7a-9c52-010203040506.ta`) **directly into the live running commercial HarmonyOS 6 OS** — moving from standalone TEE lab testing to **genuine execution by unmodified commercial HarmonyOS 6 system daemons** under unmodified SELinux `enforcing=1`, CodeSign, and XPM.

| Acceptance Bucket | Verdict | Concrete Evidence (`attempt-1797511867`) |
| --- | --- | --- |
| **1. Commercial OS -> Real OP-TEE S-EL0 Backend (`COMMERCIAL_OPTEE_BACKEND_INTEGRATION`)** | **PASS (`17/17`)** | Unmodified commercial `huks_service` (SA 3510, `uid=3510`) executed `1,928` real ARM64 S-EL0 calls (`1` `ENSURE_HUK` non-extractable AES-256 Master HUK, `5` `SEAL` ops sealing UDID + 4 RKC root-key files inside S-EL0, `1,546` `RNG` calls, `374` `huks_attest` live TEE pings), `0` OP-TEE errors, `0` V10 SELinux AVCs, all 5 RO disks unchanged. |
| **2. Commercial `dcm_service` -> Real OP-TEE S-EL1 GP Client Routing (`COMMERCIAL_DCM_TEEC_OPTEE_ROUTING`)** | **PASS** | Unmodified commercial `dcm_service` (SA 65866, `uid=3562`) loaded V10 `libteec_vendor.so` (exact HarmonyOS `TEEC_*` struct ABI), succeeded `17x` `TEEC_InitializeContext` against real OP-TEE S-EL1, and invoked `17x` `TEEC_OpenSession(86310d18-5659-47c9-b212-841a3ca4f814)` directly in OP-TEE S-EL1, shifting commercial `hilog` error from `0xffff000e` (`TEEC_ERROR_COMMUNICATION`) to exact `0xffff0008` (`TEEC_ERROR_ITEM_NOT_FOUND`, `origin=3 TEEC_ORIGIN_TEE`). |
| **3. Production Huawei Attestation Authorization (`AUTHORIZED_HUAWEI_ATTESTATION`)** | **NOT_ACCEPTED (Honest Boundary)** | `HksCoreAttestKey` verifies live OP-TEE availability and strictly returns `HKS_ERROR_NOT_SUPPORTED` (`462` recorded refusals). Zero forged `CN=Huawei CBG Root CA` certificates or borrowed device credentials. |
| **4. Unmodified Commercial AppGallery Download (`APPGALLERY_COMMERCIAL_DOWNLOAD`)** | **NOT_ACCEPTED (Blocked at Huawei PKI)** | AppGallery boots, renders live storefront over NAT (`eth0 oper=up carrier=1`), and opens Search + Xiaoyi Keyboard cleanly, but download/login remains blocked at Huawei `OUCS 631008` -> `HksAnonAttestKey` (`1,125` hits) requiring factory-provisioned `CN=Huawei CBG Root CA` credentials. |

---

## 2. Live Integration Architecture (Zero Kernel Rebuild, Zero SELinux Weakening)

Apple `Virtualization.framework` on macOS does not expose ARMv8 EL3/SMC Secure World to guests. V10 bridges the unmodified commercial HarmonyOS 6 guest directly to a real offline ARM64 TrustZone OP-TEE co-processor without modifying the pinned `6.6.101-erofs-v7b` kernel, commercial partitions, or SELinux policy:

```mermaid
flowchart LR
  subgraph HOS6["Commercial HarmonyOS 6 VM (Apple VZ, enforcing=1, 5x RO disks)"]
    HUKS["huks_service SA 3510 (uid 3510)\n+ RO-bound V10 libhuks_ca_hdi.z.so"]
    DCM["dcm_service SA 65866 (uid 3562)\n+ RO-bound V10 libteec_vendor.so"]
    HUB["v10_sock_hub\n(kernel domain, abstract AF_UNIX)"]
    REL["v10_tee_relay\n(init domain, /dev/hvc2)"]
    HUKS -->|"abstract AF_UNIX connectto\n(native policy allow, 0 AVCs)"| HUB
    DCM -->|"abstract AF_UNIX connectto\n(native policy allow, 0 AVCs)"| HUB
    HUB <-->|"abstract AF_UNIX upstream"| REL
  end

  subgraph HOST["macOS Host (0600 local Unix socket)"]
    RNET["runner_v10_net / runner_v10_gui\n(3rd VirtIO serial port /dev/hvc2)"]
    SOCK["OpteeCoprocessorBridge\n(local AF_UNIX <-> stdio pipe)"]
    RNET <--> SOCK
  end

  subgraph OPTEE["Offline ARM64 TrustZone VM (QEMU virt,secure=on, --network=none)"]
    BRK["v10_optee_broker (/dev/vport0p1 -> /dev/tee0)"]
    SEL1["TF-A v2.10.0 EL3 + OP-TEE OS 4.4.0 S-EL1"]
    TA["Signed S-EL0 TA hoa_tee_core\n(8a3f9c20-6b41-4e7a-9c52-010203040506.ta)"]
    PERS["tee-supplicant -> tee_persist_v10.ext4"]
    BRK <-->|"ARMv8 SMC"| SEL1
    SEL1 <--> TA
    SEL1 <--> PERS
  end

  REL <-->|"/dev/hvc2"| RNET
  SOCK <-->|"VirtIO-serial stdio"| BRK
```

### Key Architectural Guarantees
1. **SELinux-Native Abstract `AF_UNIX` IPC (`0` V10 AVCs under unmodified `enforcing=1`)**:
   - Auditing commercial `system_common.cil` proved that commercial SELinux policy natively permits `huks_service`, `dcm_service`, and `init` to `connectto` abstract `unix_stream_socket` endpoints owned by the early-boot `kernel` domain, while `init` holds `ioctl/read/write/open` on `/dev/hvc2` (`dev_file`).
   - Therefore `v10_sock_hub` listens on abstract sockets `\0hoa_v10_optee_rpc` and `\0hoa_v10_optee_up` without touching any filesystem path, and `v10_tee_relay` transitions into the `init` domain before bridging `/dev/hvc2`.
2. **Exact Commercial ABI Parity**:
   - `libhuks_ca_hdi.z.so` (`tools/vm_lab/hal_v10/huks_v10_optee_bridge.c`, `43` versioned `@@1.0` exports, `DT_NEEDED=['libc.so']`) is compiled from pinned upstream OpenHarmony 6.0 `security_huks@fed59c3696ce5205aeaf2e5e94a60695d82cec8b` and RO bind-mounted over `/vendor/lib64/passthrough/libhuks_ca_hdi.z.so` with identical commercial SELinux xattr.
   - `libteec_vendor.so` (`tools/vm_lab/hal_v10/teec_vendor_v10.c`, `17` exports including `TEEC_EXT_*`, `DT_NEEDED=['libc.so']`) matches the exact byte layout of `openharmony/tee_tee_client/interfaces/inner_api/tee_client_type.h` (which differs from OP-TEE's `libteec.so` struct layout!) and is RO bind-mounted over `/system/lib64/chipset-sdk-sp/libteec_vendor.so` with identical commercial SELinux xattr.
3. **Real Hardware-Boundary Protection of HUKS Root Keys**:
   - In V8b, HUKS RKC root-key files were stored as software-protected files on `/data`.
   - In V10, `HuksHdiModuleInit()` creates/verifies a **non-extractable AES-256 Master HUK** (`usage=0x00000006`, `extractable=0`) inside real ARM64 OP-TEE S-EL0, persisted inside OP-TEE's encrypted `tee_persist_v10.ext4`. Every UDID and RKC root-key file (`rinfo1_v2`, `rinfo2_v2`, `minfo1_v2`, `minfo2_v2`) is AES-256-GCM sealed inside S-EL0 (`HOAV10UD` 68 B, `HOAV10RK` 294 B = 8 B magic + 12 B S-EL0 IV + 258 B ciphertext + 16 B GCM tag) and unsealed inside S-EL0; plaintext root keys never touch `/data`.

---

## 3. Live Verification Results (`attempt-1797511867`) & V8b -> V10 Observable Diff

- **Automated Verification Command**: `python3 tools/vm_lab/v10.py run --deadline 235`
- **Sanitized Result Artifact**: [`artifacts/adr001-v10/result.json`](../../artifacts/adr001-v10/result.json)
- **Live Screenshots**: [`artifacts/adr001-v10/frames/`](../../artifacts/adr001-v10/frames/) (`hoa_v7b_frame_pre_hid.png`, `hoa_v7b_frame_post_app.png`, `hoa_v7c_frame_step5.png`, `hoa_v7c_frame_step7.png`, `hoa_v8a_frame_step10.png`, `hoa_v8a_frame_step11.png`)

### 3.1 Real OP-TEE S-EL1/S-EL0 Traffic Recorded Inside Offline QEMU (`1,963` Calls, `0` Errors)

| Commercial Caller (inside HarmonyOS 6) | OP-TEE Operations Executed | Live Call Count | Verified Result Inside OP-TEE S-EL1 / S-EL0 |
| --- | --- | ---: | --- |
| `huks_service` (SA 3510, `uid 3510`) | `PING`, `ENSURE_HUK` | `2` | `created=1 usage=0x00000006 non_extract=1 res=OK` |
| `huks_udid` (SA 3510) | `RNG` (32 B), `SEAL` (32 B -> 60 B) | `2` | Sealed `v10_optee_sealed_udid.bin` (`68 B`, magic `HOAV10UD`) |
| `huks_rkc` (SA 3510) | `SEAL` (258 B -> 286 B x4) | `4` | Sealed `rinfo1_v2`, `rinfo2_v2`, `minfo1_v2`, `minfo2_v2` (`294 B` each, magic `HOAV10RK`) |
| `huks_rng` (SA 3510) | `RNG` (`TEE_GenerateRandom`) | `1,545` | Real ARM64 S-EL0 CSPRNG serving commercial OS & app crypto |
| `huks_attest` (SA 3510) | `PING` (liveness check before honest refusal) | `374` | Verified live OP-TEE, then strictly returned `HKS_ERROR_NOT_SUPPORTED` |
| `dcm_service` (SA 65866, `uid 3562`) | `PING` (17x), `OPEN_UUID` (17x `86310d18-...`) | `34` | `TEEC_InitializeContext -> 0x0`; `TEEC_OpenSession -> 0xffff0008` (`TEEC_ORIGIN_TEE`) |
| `v10_relay` (boot handshake) | `PING` | `1` | `sel0_boot_ping=OK` |
| Host shutdown stats query | `STATS` | `1` | Clean sync & `poweroff -f` of `tee_persist_v10.ext4` |
| **Total** | — | **`1,963`** | **`0` OP-TEE errors**, **Secure UART confirmed `OP-TEE version: 4.4.0` + `HOA V9 TA created in ARM64 S-EL0`** |

### 3.2 Concrete Observable Changes: V8b (Software HUKS) vs V10 (Live OP-TEE S-EL1/S-EL0)

| Subsystem | V8b Baseline (`NON_TEE`) | V10 Integrated (`REAL ARM64 OP-TEE 4.4.0`) |
| --- | --- | --- |
| `huks_service` (SA 3510) root key & RNG | Software OpenSSL RKC files on `/data`; software `RAND_bytes` | Non-extractable AES-256 Master HUK inside ARM64 S-EL0; UDID + 4 RKC blobs AES-256-GCM sealed in S-EL0 (`HOAV10UD`/`HOAV10RK`); `1,546` S-EL0 `TEE_GenerateRandom` calls |
| `dcm_service` (SA 65866) TEE calls | Failed immediately at `TEEC_InitializeContext` (`0xffff000e` `TEEC_ERROR_COMMUNICATION`) | `TEEC_InitializeContext` **succeeds (`0x00000000`)** against real OP-TEE S-EL1; `TEEC_OpenSession(86310d18-...)` reaches real OP-TEE S-EL1 and returns exact **`0xffff0008` (`TEEC_ERROR_ITEM_NOT_FOUND`)** in commercial `hilog` |
| `hiaiserver/AI_FMK` `libteec_vendor.so` load | Missing/unreachable `tc_ns_client` | Loads V10 `libteec_vendor.so`, resolves all 17 symbols including `TEEC_EXT_RegisterAgent` cleanly |
| Commercial AppGallery GUI (`hoa_v7c_frame_step5.png`) | Renders live storefront, search & keyboard work, login/download blocked at `OUCS 631008` | Renders identical live storefront (`192` bundles, `eth0 oper=up carrier=1`, Xiaoyi keyboard), still honestly blocked at `OUCS 631008` (`90` hits) -> `HksAnonAttestKey` (`1,125` hits) because Huawei CBG Root CA device credentials cannot be forged |
| SELinux & Partition Integrity | `enforcing=1`, 5 RO disks unchanged | `enforcing=1`, `0` V10 SELinux AVCs, 5 RO disks pre/post SHA-256 unchanged |

---

## 4. Commercial `.sec` TA Runtime Architecture & Open-Source Replaceability Matrix

Read-only static analysis of the unmodified `ALN-AL00 6.0.0.108` `vendor.img` identified **41 proprietary Huawei iTrustee `.sec` binaries** (`33` TAs under `/vendor/bin/*.sec` + `8` TEE dynamic services under `/vendor/bin/tee_dynamic_srv/*.sec`). All share Huawei's proprietary `.sec` container header (`5a5aa5a5 aaaa0300`), encrypted/signed for Kirin iTrustee Secure World (`tee_tee_os_kernel` / `tzdriver` `/dev/tc_ns_client`) — they **cannot** be loaded by OP-TEE `ldelf`, and attempting to bypass or re-sign them would violate platform boundaries.

### 4.1 Complete Classification of Commercial `.sec` TAs

| Category | Commercial `.sec` TA(s) & Size | Commercial Caller(s) | Open-Source OP-TEE Replaceability | Technical & Legal Boundary |
| --- | --- | --- | --- | --- |
| **A. Open-Sourceable Core Local Security Services** | `49fbc428-af44-11ec-b909-0242ac120002.sec` (365 KB — **HUKS TA**) | `libhuks_ca_hdi.z.so` (`huks_service` SA 3510) | **YES — Integrated in V10** | Standard key generation, storage sealing, crypto, CSPRNG fully implementable via open-source GP TA in OP-TEE S-EL0 (`security_huks` + `hoa_tee_core.ta`). Does **not** include Huawei CBG Root CA attestation keys. |
| **A. Open-Sourceable Local Auth / Storage / Nonce** | `a3a7796f-...sec` (268 KB — UserAuth), `ebeed547-...sec` (228 KB — PinAuth), `6c8cf255-...sec` (20 KB — DSMM RPMB), `9a8b3486-...sec` (15 KB — Nonce) | `libuserauth_daemon.z.so`, `libpinauth_daemon.z.so`, `libdsmm_rpmb.z.so`, `libNonceOperatorCA.so` | **YES (Clean-Room GP TA)** | Public OpenHarmony HDI contracts (`drivers_peripheral/user_auth`, `pin_auth`) allow full local OP-TEE S-EL0 implementation for PIN/token verification and RPMB-backed counters without proprietary keys. |
| **B. Huawei Cloud Attestation & Device Trust PKI** | `86310d18-5659-47c9-b212-841a3ca4f814.sec` (201 KB — **DCM TA**), `tee_dynamic_srv/dcm_verifier_sdk.so.sec` (60 KB), `cde58ae0-...sec` (171 KB) & `e0383315-...sec` (27 KB — **Device Health Attestation**), `9db3a5c6-...sec` (144 KB — **Trusted Ring**), `4d06a2aa-...sec` (26 KB — **Activation Lock**) | `dcm_service` (SA 65866), `device_health_attestation_service`, `trusted_ring_service`, `activation_lock` | **NO (Protocol-Compatible Interface Only; Cloud Trust Impossible Without Huawei PKI)** | Local GP TA cannot replace Huawei's factory-provisioned Device Attestation Key chaining to `CN=Huawei CBG Root CA` or Huawei Cloud Privacy CA verification. V10 honestly routes `TEEC_OpenSession(86310d18-...)` to OP-TEE S-EL1 and returns `TEEC_ERROR_ITEM_NOT_FOUND`. |
| **C. Payment / Biometric Payment Certs** | `883890ba-...sec` (195 KB — FIDO), `993e26b8-...sec` (67 KB — IFAA), `c6a6c448-...sec` (67 KB — SOTER), `4ae7ba51-...-wallet.sec` (14 KB — Wallet) | `libfido_ca.z.so`, `libifaa_ca.z.so`, `libsoter_service.z.so` | **NO** | Anchored to FIDO/IFAA/WeChat SOTER/Huawei Pay certified hardware attestation roots provisioned at factory. |
| **D. Kirin SoC / Hardware SE / Video DRM / AI IP** | `42abc5f0-...sec` (59 KB — Weaver), `5fce3ea5-...sec` (58 KB — SE), `tee_dynamic_srv/se_base_*.sec` (7 modules, 14–171 KB), `528822b7-...sec` (748 KB — Video DRM), `hisi_hdcp*.sec` (15 KB / 121 KB), `f4a8816d-...sec` (5.8 MB) & `c123c643-...sec` (343 KB — AI Model Protection), `a0f02c44-...sec` (63 KB — CodeProtect), `3c099d5c-...sec` (63 KB — CCZ), plus remaining vendor hardware TAs (`a32b3d00`, `a423e43d`, `e8014913`, `9e66010e`, `f3163967`, `95b9ad1e`, `3ec8f65f`, `c7110e94`, `f3168a96`, `c7e9a763`) | `se_weaver`, `vdec`, `hdcp`, `hiaiserver`, `code_protect`, `ccz_service`, biometrics/camera/sensor vendor daemons | **NO** | Hard-coupled to Kirin Secure Element silicon, Widevine/ChinaDRM/HDCP keys, and Huawei NPU model-encryption keys. |

### 4.2 Commercial `libteec.so` vs `libteec_vendor.so` Dispatch Split
- **Direct Vendor CAs (`22` binaries, including `dcm_service` HDI, `huks` HDI, `userauth`, `pinauth`, `hiaiserver`)** dynamically load `/system/lib64/chipset-sdk-sp/libteec_vendor.so` directly. V10 binds our open-source ABI-exact `libteec_vendor.so` here.
- **System/NDK CAs (`19` binaries, including `trusted_ring_service`, `device_health_attestation`, `fido`, `ifaa`, `code_protect`)** link `/system/lib64/ndk/libteec.so` -> Binder IPC -> `cadaemon` (`uid=6668`, `libcadaemon.z.so`) -> `/dev/tc_ns_client` (Kirin `tzdriver`). Because `cadaemon` opens `/dev/tc_ns_client` directly without linking `libteec_vendor.so`, routing `cadaemon` to OP-TEE on a Linux host/device requires an open-source kernel `/dev/tc_ns_client` compatibility driver or a clean-room `cadaemon` replacement bridging GP calls onto `/dev/tee0` (OP-TEE).

---

## 5. Deepened Mate 50 Pro / P60 Pro (`SM8475`) QTEE & HUKS Research

Building on V9's historical Snapdragon security study ([`ADR-001-V9-HUAWEI-SNAPDRAGON-SECURITY.md`](ADR-001-V9-HUAWEI-SNAPDRAGON-SECURITY.md)), we specifically audited whether Mate 50 Pro / P60 Pro (`SM8475`, Snapdragon 8+ Gen 1 4G) provides any **legally reusable public QTEE/HUKS implementation** or official cross-SoC compatibility mechanism for HarmonyOS NEXT / HarmonyOS 6:

### 5.1 Confirmed Facts (Source-Verified)
1. **Underlying TEE Architecture on `SM8475` (Mate 50 Pro / P60 Pro)**:
   - Qualcomm `SM8475` ships Qualcomm's proprietary **QTEE (TrustZone)** in EL3/S-EL1, NOT Huawei iTrustee OS. Normal-World communication uses Qualcomm's `qseecom` (`/dev/qseecom`) and `smcinvoke` (`drivers/soc/qcom/smcinvoke/smcinvoke.c`, `/dev/smcinvoke`) kernel drivers, **not** Huawei's `tzdriver` (`/dev/tc_ns_client`).
   - Huawei's HarmonyOS 4.x / EMUI on `SM8475` ran a **closed-source Huawei-signed QTEE Trusted Application layer + Qualcomm-adapted Keymaster/HUKS bridge** signed with Qualcomm/OEM Secure Boot & QTEE TA signing keys (`.mdt` + `.b00..b0N` MBN split format, completely incompatible with Kirin iTrustee `.sec` binaries and OP-TEE `.ta` binaries).
2. **Upstream OpenHarmony Repositories (`tee_tee_client`, `tee_tee_tzdriver`, `security_huks`)**:
   - Direct search across cloned OpenHarmony 6.0 `tee_tee_client`, `tee_tee_tzdriver`, and `security_huks` confirmed **zero (`0`) references** to `qseecom`, `qtee`, `smcinvoke`, `sm8475`, `taro`, `lahaina`, or `kona`.
   - Upstream OpenHarmony `tee_tee_client` targets ONLY `/dev/tc_ns_client` (`tzdriver` / iTrustee); upstream `security_huks` defines a clean **HDI 1.1 passthrough interface (`huks_hdi.h`)** allowing any vendor to plug in their own TEE or software engine (`libhuks_ca_hdi.z.so`).
3. **No Publicly Released Huawei QTEE Bridge**:
   - Huawei has **not** published open-source QTEE TAs, QTEE-to-HUKS bridges, or `smcinvoke`-to-`libteec_vendor.so` adapters for Mate 50 Pro / P60 Pro under any open-source license.
   - Extracting or reusing commercial QTEE `.mdt`/`.b*` binaries or factory-provisioned keys from a Mate 50 Pro / P60 Pro is both technically impossible on non-Huawei QTEE silicon (hardware root-of-trust/OEM ID mismatch in Qualcomm PBL/TZ) and strictly prohibited under our clean-room & non-extraction rules.

### 5.2 Architectural Takeaways for Future Real-Device Android/Qualcomm Porting (Distinguishing Fact vs Engineering Inference)
- **Confirmed Fact**: On a third-party unlocked Snapdragon Android phone (e.g. `SM8475` / `SM8550` / `SM8650`), QTEE's Secure World refuses unsigned or non-OEM-signed TAs (`QTEE` enforces Qualcomm/OEM X.509 TA verification in EL3/TZ). You **cannot** load custom HarmonyOS TAs into a stock phone's locked QTEE.
- **Confirmed Fact**: Where a device supports an open hypervisor / KVM / pKVM / virtualization or open EL3 (or an external/companion TrustZone environment like our V10 OP-TEE backend), OpenHarmony's official `huks_hdi.h` (`libhuks_ca_hdi.z.so`) and `tee_client_api.h` (`libteec_vendor.so`) provide **100% legal, Apache-2.0 / Mulan-PSL-v2 public interfaces** to back local HarmonyOS 6 security services with OP-TEE.
- **Engineering Inference**: Because HarmonyOS NEXT / 6 standardized on `iTrustee + 41 Kirin .sec TAs + Huawei CBG Root CA / DICE` across `huks_service`, `dcm_service`, `device_health_attestation`, `userauth`, `pinauth`, `code_protect`, and `hiaiserver`, porting HarmonyOS NEXT onto legacy Qualcomm Huawei phones (`SM8475`/`SM8350`/`SM8250`) would have required re-engineering, re-certifying, and re-signing an entire parallel QTEE TA suite + QTEE/iTrustee security-level parity without Kirin's dedicated SE/HSEE hardware blocks — a major technical factor alongside commercial lifecycle prioritization explaining why legacy Snapdragon Huawei models remained on HarmonyOS 4.x.

---

## 6. Official Huawei Anonymous Device Attestation & Registration Pathways

Direct read-only audit of the unmodified commercial HarmonyOS 6 firmware + upstream OpenHarmony 6.0 `security_huks` source clearly exposes **three distinct attestation / registration mechanisms** and why local TEE parity alone does not unlock Huawei cloud services:

### 6.1 Confirmed Trust Anchors: Upstream OpenHarmony vs Commercial HarmonyOS 6

| Component | Upstream OpenHarmony 6.0 (`security_huks`) | Commercial HarmonyOS 6 (`ALN-AL00 6.0.0.108`) |
| --- | --- | --- |
| Root CA Certificate | `dcm_certs_and_key.h` (`g_rootCert`): **hardcoded developer test cert `CN=helloworld1`** (`O=helloworld`, valid 2022–2032) | `/system/etc/security/trusted_attest_root_ca.cer`: **`C=CN, O=Huawei, OU=Huawei CBG, CN=Huawei CBG Root CA`** (valid 2017–2042, SHA-256 `3A:A8:1A:D7:B0:8F:01:58:FF:D2:AD:D7:60:2F:A1:B0:27:E4:91:D0:63:C8:42:37:2C:D3:FB:DA:9D:6B:8D:A0`) |
| Stage-1 Key Attestation | `dcm_attest.c`: builds X.509 cert with OID `1.3.6.1.4.1.2011.2.376.1.2` (`ID_HUKS_PKI_ATTESTATION`) | Executed inside Kirin HUKS TA (`49fbc428-...sec`) using factory-provisioned Device Attestation Key chained to `CN=Huawei CBG Root CA` |
| Stage-2 Anonymous Exchange | `hks_client_service_dcm.cpp`: `DcmGenerateCertChain()` -> `DcmAnonymousAttestKey()` | `dcm_service` (SA 65866) -> `86310d18-...sec` + `dcm_verifier_sdk.so.sec` -> Huawei Cloud Privacy CA via `hsdr` / `cloud_interface_auth` -> short-lived anonymous X.509 chain |
| Device Health / DICE | Not in stock OpenHarmony | `device_health_attestation_service` -> `cde58ae0-...sec` + `e0383315-...sec` -> DICE + `DcmApplyAnonymousAttestKey` + HSDR cloud JWT |
| OpenHarmony XTS Compatibility Attestation | `test/xts/device_attest` (`devattest_service`) + `oem_adapter` (`OEMReadToken`, `OEMWriteToken`, `OEMGetManufacturekey`, `OEMGetProductId`, `OEMGetProductKey`) | Present as `libdevattest_service.z.so` + `libdevattest_core.z.so` + `libdevice_attest_oem_adapter.z.so` (separate from AppGallery `OUCS 631008`) |

### 6.2 Clean Separation: Local TEE Compatibility vs Production Device Trust Authorization
1. **Local TEE Compatibility (Achieved in V10 via Open-Source OP-TEE)**:
   - Real ARM64 TrustZone hardware isolation (EL3/S-EL1/S-EL0), signed TA verification, non-extractable persistent HUK, S-EL0 AES-256-GCM sealing/unsealing, S-EL0 CSPRNG, and GP `TEEC_*` ABI compatibility for unmodified commercial daemons (`huks_service`, `dcm_service`).
   - Completely legal, reproducible, self-contained, and achievable on open/virtualized ARM64 platforms.
2. **Production Device Trust Authorization (Controlled Exclusively by Huawei)**:
   - Required by Huawei's cloud services (`OUCS 631008` / AppGallery token issuance, Device Health Attestation, Cloud Sync encryption keys, Huawei Pay/FIDO/IFAA).
   - **Official pathways** (none open to arbitrary self-built VMs or third-party Android hardware):
     1. **Huawei Consumer Manufacturing PKI**: Factory-burned hardware Device Attestation Keys signed under `CN=Huawei CBG Root CA` (restricted to Huawei-manufactured HarmonyOS devices).
     2. **HarmonyOS Connect / Commercial OEM Partner Certification**: Formal commercial partner onboarding with Huawei (`device_attest` `OEMGetManufacturekey`/`OEMGetProductId` + security certification + Huawei-signed device provisioning), which is a B2B hardware OEM program rather than an individual self-registration portal.
     3. **OpenHarmony XTS (`xts_device_attest`)**: OpenAtom Foundation compatibility certification for **OpenHarmony** ecosystem devices (validates `devattest_service` tokens, does **not** grant Huawei CBG Root CA or commercial Huawei AppGallery download authorization).

---

## 7. Reproducible Commands

```bash
# 1. Build V10 offline ARM64 OP-TEE vHSM co-processor broker + rootfs (layers on V9)
tools/tee_lab/build_v10_optee_broker.sh

# 2. Build V10 OP-TEE-backed libhuks_ca_hdi.z.so + libteec_vendor.so
tools/vm_lab/build_v10_huks.sh

# 3. Run automated commercial HarmonyOS 6 + live OP-TEE integration verification (17/17 PASS)
python3 tools/vm_lab/v10.py run --deadline 235

# 4. Launch interactive macOS HarmonyOS 6 GUI window wired live to ARM64 OP-TEE + NAT
python3 tools/vm_lab/v10.py gui

# 5. Run V10 unit & sanitization test suite
python3 -m unittest tests/test_vm_lab_v10.py
```
