# Security Policy & Safety Boundaries

## Security Model

This project is an independent, unofficial technical research effort studying persistent dual-OS bring-up of **HarmonyOS 7** alongside stock **Android 16** on a single tested Qualcomm SM8650 phone (**OnePlus 12 / `CPH2581` / `waffle`**). It is a research record, **not** a released consumer product or flashing tutorial, and must **not** be used as a daily driver, for banking/payment apps, or for emergency communications.

### Enforced Invariants
- **`SELinux Enforcing=1` Guards & Records**: Production dual-boot packagers (`build_v43.py`, `build_v42.py`) reject `enforcing=` and `selinux=` kernel cmdline overrides, `hb_v42_select.c` treats `enforcing=0` / `selinux=0` as a conflict fallback, and on-device `TASKS.md` runs record `Enforcing` on both Android 16 and HarmonyOS 7 (the HarmonyOS branch loads minimal custom CIL overlay `v43_hmos7_sm8650.cil`).
- **Kernel CodeSign / XPM / `fs-verity` vs. Cloud Attestation**: The patched `6.1.157` kernel retains `CONFIG_SECURITY_CODE_SIGN=y`, `CONFIG_SECURITY_XPM=y`, and `fs-verity` local execution/package verification. This is separate from application-store, OTA, and cloud hardware attestation (`TSMS` / `PAF`), which remain externally gated and unbypassed.
- **Zero Forged Device Attestation**: Software HUKS (`libhuks_ca_hdi_7.z.so`) and `libteec_vendor_strict.so` never forge Huawei CBG Root CA certificates, never embed or replay third-party device keys, and never bypass Huawei AppGallery cloud attestation (`TSMS` / `PAF`).
- **Strictly Separated `prod` vs `diag` Images**: Production boot images contain zero `hoa_debugd`, zero diagnostic shell daemons, zero `diag` probes/CIL transitions, and zero observer kernel modules.
- **Single-Use Handoff Token (Post-Provisioning Only)**: After initial provisioning, routine OS switching via `HarmonyBoot` (`HBO1` token on `hmos_data`) is strictly consume-before-boot and defaults back to Android 16 after a 5-second timeout.

### Known Security Boundaries & Trade-Offs (Read Before Use)
- **Not "Zero Security Downgrade"**: Compared with a locked stock device, this dual-boot setup introduces concrete security trade-offs: an **unlocked bootloader (`orange` verified boot state)**, **software-only HUKS / UserIAM**, **`buildvariant=user developer_mode=1`** on the HarmonyOS boot cmdline (needed for `/proc/dsmm/developer` and `hdcd`), and **custom SELinux CIL overlays** (`v43_hmos7_sm8650.cil`).
- **Software-Only HUKS / UserIAM**: Non-Huawei Snapdragon hardware lacks Kirin iTrustee silicon and Huawei-factory-provisioned TEE keyboxes. Local HUKS/PinAuth/UserAuth bridges in this port are **software-backed** (not hardware TEE-backed) and must **not** be treated as equivalent to a hardware Secure Element for sensitive secrets, banking/payment credentials, or daily-driver security.
- **Destructive Initial Provisioning & Flashing Risk**: Dual-boot persistence requires an unlocked bootloader, **destructive initial `sda` GPT repartitioning that shrinks and wipes Android `userdata` (`sda14`) and runs `fastboot erase metadata`**, creating an `80 GiB` F2FS `hmos_data` (`sda15`) partition, and replacing `boot_b` with a custom AVB 2.0–signed image (`TASKS.md` `v42`). Improper flashing or mismatching kernel/slot/AVB metadata can trigger Qualcomm `900E` crashdump, bricking, or irreversible data loss.
- **Zero Proprietary Firmware Hosted**: Users must supply only their own lawfully obtained device backups and authorized system images stored outside this repository.

## Reporting Security Issues

If you discover a security vulnerability in repository code (such as `HarmonyBoot`, `hb_proto` authentication, `hb_switch` token parsing, kernel patches, or HAL bridges):
- Please report it privately via GitHub Security Advisories (if enabled on the repository) rather than opening a public issue with an exploit.
- Vulnerabilities in HarmonyOS, Android, OnePlus firmware, or Qualcomm drivers should be reported directly to their respective vendors.
