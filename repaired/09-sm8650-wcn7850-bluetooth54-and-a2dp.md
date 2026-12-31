# 09 · SM8650 Qualcomm WCN7850 Bluetooth 5.4 & Software A2DP Host (`v37r1`)

> **Milestone**: `ADR-002 Step P3-11` (`boot_hoa_hmos6_v37r1.img`, `DEVICE_RAM_ONLY_EVIDENCE`, `PASS`)
> **Reusable across**: Any Qualcomm Snapdragon (`SM8475`/`SM8550`/`SM8650`/`SM8750`) device whose Halium Android HAL runs `android.hardware.bluetooth@1.0`/`@1.1-service-qti` and ships `/vendor/lib64/libbt-hidlclient.so`.

---

## 1. Symptoms & Root Causes

Commercial HarmonyOS 6 already ships the complete open-standard Bluetooth HCI and A2DP HDI framework (`/vendor/lib64/libbluetooth_hci_hdi_driver.z.so`, `libhci_interface_service_1.0.z.so`, `libbluetooth_hci_stub_1.0.z.so`, `libaudio_bluetooth_hdi_adapter_server.z.so`, `libbluetooth_a2dp_hdi_driver.z.so`, `libbluetooth_audio_session_service_2.0.z.so`), plus `bluetooth_service` (`SA:1130`, `uid 1002`), `blue_host` (`uid 3021`), and `a2dp_host` (`uid 3043`), but on OnePlus 12 (`SM8650` / `waffle`):

1. **Kirin `/dev/hwbt` `libbt_vendor.z.so` incompatible & `blue_host` / `a2dp_host` omitted**: Commercial `/vendor/lib64/libbt_vendor.z.so` (`7,800 B`) opens Kirin's `/dev/hwbt`, which does not exist on SM8650, and `hdf_default_hmos6_waffle.hcs` did not yet launch `blue_host` or `a2dp_host`.
2. **Qualcomm WCN7850 HCI ownership in Halium**: On OnePlus 12, Halium already loads `btpower.ko`, `bt_fm_slim.ko`, mounts `bluetooth_b` (`/android/vendor/bt_firmware/image/hmtbtfw20.tlv` + `hmtnv20.*`), and runs `/vendor/bin/hw/android.hardware.bluetooth@1.1-service-qti` over shared `/dev/hwbinder` (`0666`). Better still, Qualcomm ships `/android/vendor/lib64/libbt-hidlclient.so`, which exposes a clean C ABI (`hidl_client_initialize(0 /* MODE_BT */, &fd)` / `hidl_client_close(0)`) returning a bidirectional H4 `socketpair` FD (`0x01` CMD, `0x02` ACL, `0x03` SCO, `0x04` EVT) backed by `android.hardware.bluetooth@1.0::IBluetoothHci/default`!
3. **Synchronous `BT_OP_INIT` watchdog trap**: Commercial `bluetooth_service` (`HciInitHal`) calls the HDI's `Init()` and arms a **5-second SIGTERM watchdog** *after* `Init()` returns. Calling `vendorCallbacks->initCb(BTC_OP_RESULT_SUCCESS)` synchronously inside `BT_OP_INIT` delivers `OnInited` before the watchdog is armed, causing `bluetooth_service` to kill itself 5 s after every enable. `initCb` **must** be delivered asynchronously (`~200 ms` delay) on a cancellable worker thread.
4. **Bionic `hwbinder` unload crash on BT toggle**: `VendorInterface::CleanUp()` calls `dlclose()` on `libbt_vendor.z.so` when Bluetooth turns off; without **`-Wl,-z,nodelete`**, live Android `hwbinder` threads can jump into unmapped pages during repeated BT off/on toggles.
5. **Kirin A2DP hardware offload enabled by default in BOTH `chip_prod` and `sys_prod`**: `hw_defaults.para` in **both** `/chip_prod/etc/param/hw_defaults.para` and `/sys_prod/etc/param/hw_defaults.para` sets `const.bluetooth.a2dp_offload.supported=true`. Leaving it `true` makes `bluetooth_service` request Kirin hardware A2DP offload instead of standard software SBC/AAC encoding over HCI ACL via `a2dp_host`.

---

## 2. Verified Architecture & Zero-KMI Implementation (`v37 → v37r1`)

Zero kernel changes and zero KMI drift — `boot_hoa_hmos6_v37r1.img` reuses `Image_hmos6_v34` byte-for-byte outside the embedded zstd initramfs slot.

- **Open-source SM8650 BT Vendor Library**: [`tools/sm8650_port/hmos6_waffle/hmos6_bt_vendor_qcom.cpp`](../tools/sm8650_port/hmos6_waffle/hmos6_bt_vendor_qcom.cpp)
  - Built cleanly with `-Wall -Wextra -Werror -Wl,-z,nodelete -Wl,-soname,libbt_vendor.z.so` (`libbt_vendor.z.so.v37`, `23,512 B`, `NEEDED=[libhilog.so, libc++.so, libc.so]`, `FLAGS_1=NOW NODELETE`, exports `32 B` `BLUETOOTH_VENDOR_LIB_INTERFACE`), RO bind-mounted to `/vendor/lib64/libbt_vendor.z.so`.
  - Pre-warms ARM64 musl `TPIDR_EL0+0x28` TLS slot on every entry into Bionic (Law #2 — preventing `-fstack-protector` `SIGABRT` inside `libbt-hidlclient.so`).
  - Retries `hidl_client_initialize(0, &fd)` up to `12` attempts (`500 ms` backoff), returns `1` single H4 FD for `H4Protocol`, delivers `initCb` asynchronously after `200 ms`, returns `3000 ms` for `BT_OP_GET_LPM_TIMER`, and cleanly closes `fd` + `hidl_client_close(0)` on `BT_OP_HCI_CHANNEL_CLOSE`/`BT_OP_POWER_OFF`.
- **UHDF Host Registration**: [`tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs`](../tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs) (`hdf_default_v37.hcb`, `7,061 B`) adds:
  - `blue_host` (`uid 3021`, `libbluetooth_hci_hdi_driver.z.so`, `hci_interface_service`)
  - `a2dp_host` (`uid 3043`, `preload = 0`, registering both `libaudio_bluetooth_hdi_adapter_server.z.so` / `audio_bluetooth_hdi_service` and `libbluetooth_a2dp_hdi_driver.z.so` / `bluetooth_audio_session_service`)
- **Init & Software A2DP Override**: [`tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh`](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) RO bind-mounts `/hoa_hal/libbt_vendor.z.so`, spawns `blue_host` (`-i 13`) and `a2dp_host` (`-i 14`) in `init.hmos6_waffle.cfg`, and overrides `const.bluetooth.a2dp_offload.supported=false` in **both** `/chip_prod/etc/param/hw_defaults.para` and `/sys_prod/etc/param/hw_defaults.para` (`v37r1` fix after `v37` showed `chip_prod` re-asserting `true`).

---

## 3. Cold-Boot Live Verification (`v37r1`, Physical OnePlus 12)

Single RAM-only `fastboot boot boot_hoa_hmos6_v37r1.img` (`39,886,848 B`, SHA-256 `f92883d3…`, `1.267 s` transfer+boot, `68.7 s` to `hmos6_postboot done`, `0` manual commands):

- **Controller & Firmware Bringup (WCN7850)**:
  - Live `hoa_bt_hidl_probe --uid3021` confirmed `hci_ver=0x0d` (**Bluetooth 5.4**), `mfr=0x001d` (**Qualcomm**), `lmp_subver=0x694d` (live `hmtbtfw20.tlv`), valid hardware `BD_ADDR` (`status=0`, `nonzero=1`), `PROBE_EXIT=0`.
  - Cold-boot kernel `dmesg` confirmed automatic `BT_CMD_PWR_CTRL` `Power OFF -> Power ON -> Power Retention` at `t=39.6..41.5 s`, and `/data/service/el1/public/bluetooth/bt_config.conf` populated with controller adapter keys.
- **Commercial HarmonyOS 6 End-to-End Verification (`NDK1_EXIT=0`)**:
  - `const.bluetooth.a2dp_offload.supported = false` verified via `param get`.
  - Commercial `/system/lib64/ndk/libbluetooth_ndk.so` `OH_Bluetooth_GetBluetoothSwitchState`: **`rc=0`, `state=2` (`BLUETOOTH_STATE_ON`)**.
  - Commercial `/system/lib64/platformsdk/libbtframework.z.so`: **`GetBtState()=1` (`OHOS_GAP_STATE_TURN_ON`)**, **`IsBleEnabled()=1`**.
  - Commercial `fusion_connectivity_manager_ext` reported **`STATE:BLUETOOTH_ON`**.
  - `blue_host` (`uid 3021`) exchanged `126,833 B` read / `17,822 B` write (`1,041 / 1,162` syscalls) with `bluetooth_service` (`uid 1002`), survived `bluetooth_service` restart with zero PID change and zero crashes (`NODELETE`), and `a2dp_host` (`uid 3043`) started cleanly with `0` crashes.
- **Real Over-the-Air WCN7850 RF BLE Scan (`OTA_EXIT=0`, anonymized counts only)**:
  - 3-second passive BLE scan (`HCI LE Set Scan Parameters 0x200B` + `LE Set Scan Enable 0x200C`, `uid 3021`) received **`121` live over-the-air BLE advertising packets from `23` unique nearby transmitters** (`RSSI -99 to -56 dBm`), proving physical antenna RF RX/TX works end-to-end.
- **Carried-Forward Invariants**: `/proc/hoa_qos_stats` (`qos_apply=9,055`, `uclamp_applied=13,996`, `rtg_frame_boost=373`), `sensor_host`/`codec_host`/`audio_host`/`composer_host` alive, `KGSL_ERR=0`, `CALLING_PID_ERR=0`, `BT_CRASHES=0`, temp probe dir cleaned.
