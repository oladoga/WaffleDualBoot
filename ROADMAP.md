# HarmonyOS 7 on Qualcomm SM8650 (OnePlus 12 / `CPH2581` / `waffle`) — Research Roadmap

- **Latest Recorded Baseline**: `v43r28` (persistent `boot_b` AVB 2.0 `SHA256_RSA4096`, `80 GiB` native F2FS `hmos_data`, `SELinux Enforcing=1` recorded separately on Android 16 and HarmonyOS `7.0.0.111(SP10)`). Note: initial provisioning (`v42`) is destructive (repartitions GPT and wipes Android `userdata`/`metadata`); subsystem results span multiple [TASKS.md](TASKS.md) revisions rather than a single full-matrix regression.
- Recorded milestones through `v43r28` (4 s `hitrace` 120 Hz `p99 = 8.49 ms` in `v43r27`, 10-bit HW HDR & DisplayEngine, Adreno 750 Vulkan/OpenCL/EGL + persistent `VkPipelineCache`, Iris3 `1080p30` HEVC decode/encode in `v43r19`, rear/front camera & photo capture, AudioReach dual speakers + mic + Power-Key XiaoYi in `v43r16`–`r18`, WCN7850 Wi-Fi 7, BT 5.4 `STATE_BLE_ON`/BLE scan, indoor MPSS GNSS NMEA `fixes=0`, ADSP 20-sensor QSH, PM8550B haptics, `v43r15` `diag` NFC NCI & ConsumerIR range probes, USB `hdc`, and `/vendor/bin/hoa_reboot_os.sh`) are archived in [TASKS.md](TASKS.md).
- **Boundaries**: AppGallery online downloads remain externally restricted by cloud `TSMS`/`PAF` attestation (bypassing attestation/signing is a permanent non-goal). Optical under-display fingerprint and ANCO/DroiTong remain **unadapted open research items** below, not permanent non-goals.

Contributions and hardware-testing reports are welcome on the remaining open items below:

---

## P0 — Core Daily-Driver Gaps

### 1. Physical SIM Cellular End-to-End Verification (5G Data, SMS, VoLTE/VoNR Voice)
- **Baseline**: [ril_hdi_service_v15.cpp](tools/sm8650_port/hmos7/ril_hdi_service_v15.cpp) and [hoa_ril_bridge.c](tools/sm8650_port/hmos7/hoa_ril_bridge.c) already connect to 7 QMI services (5G NR cell search verified without a SIM) and implement dial, SMS, and `rmnet_data0` APN paths; [build_v43.py](tools/sm8650_port/harmonyboot/build_v43.py) includes initial `AUDIO_MODE_IN_CALL` routing.
- **Open work**:
  1. SIM registration, carrier name, and 5G SA/NSA signal bar verification;
  2. `rmnet_data0` IP/MTU/route/DNS handoff into HarmonyOS `netmanager` with Wi-Fi disabled;
  3. Carrier VoLTE/VoNR IMS registration (`qcrilNrd`) and SMS send/receive;
  4. Bidirectional voice-call AudioReach PCM routing across **Earpiece**, **Speakerphone**, and **Bluetooth HFP**, plus proximity-sensor screen-off during calls.

### 2. Lock-Screen PIN Cross-Reboot Lifecycle Verification (BFU → AFU)
- **Baseline**: Software `huks_service`, `pin_auth_host` V3.0, and `user_auth_host` V4.1 pass probes.
- **Open work**: Validate full Settings PIN creation → lock/unlock → cold reboot → first unlock (`el2` key unlock) with a safe backup/recovery path for `hmos_data`.

---

## P1 — Hardware Peripherals & Polish

### 3. Optical Under-Display Fingerprint (`fingerprint_auth`) & LHBM Integration
- **Hardware context**: Stock OnePlus 12 `vendor.oplus.hardware.biometrics.fingerprint@2.1-service_uff` is already online inside the Halium container.
- **Open work**:
  1. Implement an open-source zero-CFI `fingerprint_auth_host` (`IFingerprintAuthInterface` V2.0) + `hoa_fp_bridge` talking to the Halium Goodix UFF HIDL service;
  2. Wire OnePlus 12 panel Local High-Brightness Mode (LHBM / Dimlayer) via [hmos7_composer_vdi_hybris.c](tools/sm8650_port/hmos7/hmos7_composer_vdi_hybris.c) / DRM sysfs for reliable finger illumination and unlock.

### 4. Bluetooth Audio (TWS A2DP/HFP), Type-C Headsets & Earpiece Hot-Switch
- Validate live TWS earbud playback (SBC/AAC stability, absolute volume, AVRCP controls) and HFP/SCO call mic;
- Validate USB-C digital/analog headset hotplug routing and proximity-triggered earpiece playback in messaging apps.

### 5. Deep-Sleep Standby Power & 100W SuperVOOC Live Profiling
- Unplugged 8-hour screen-off deep-sleep verification (`/sys/power/system_sleep/stats`, `rpmh_stats` `aosd`/`cxsd` residency, kernel `wakeup_sources` audit; target < 4% overnight drain);
- Live 100W SuperVOOC charger handshake wattage, thermal envelope, and lock-screen charging UI checks.

---

## P2 — Nice-to-Have & Long-Term Research

### 6. Media, Peripherals & Multi-Device Polish
- 4K high-bitrate / HDR hardware decode color-space spot checks and Control Center screen recording E2E;
- Wi-Fi personal hotspot (AP mode) and seamless Wi-Fi ↔ 5G handover;
- USB MTP file transfer E2E (including >2 GB transfers), live IR appliance testing, physical NFC tag/HCE app testing, and outdoor moving GNSS 3D navigation / TTFF;
- Generalizing SM8650 bring-up scripts to additional Snapdragon 8 Gen 2 / 8 Gen 3 / 8 Elite Android 16+ devices using the case studies in [docs/PORTING-PLAYBOOK.md](docs/PORTING-PLAYBOOK.md) ([中文](docs/PORTING-PLAYBOOK.zh.md)) and [repaired/README.md](repaired/README.md).

### 7. Android Compatibility Container (ANCO) Feasibility (Independent Research)
- Stock HarmonyOS 7 `system.img` ships `isulad` and ANCO broker services, and our 6.1.157 kernel already has `binderfs`, `dm-verity`, `overlayfs`, `freezer`, and `binfmt_misc`.
- Open technical blockers for any future community exploration: Kirin Maleoon (`libGLES_v200.so` / `/dev/hvgr`) + `/dev/ion` `gralloc.sdfnkos_rgm.so` inside `anco_spec` would need bridging to Adreno 750 + `dma_heap`, plus container cgroup/device cleanup and user-supplied compatible container rootfs.
