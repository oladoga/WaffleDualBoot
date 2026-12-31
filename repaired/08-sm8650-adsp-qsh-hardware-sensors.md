# 08 · SM8650 Hexagon ADSP QSH Hardware Sensors (`v36`)

> **Milestone**: `ADR-002 Step P3-10` (`boot_hoa_hmos6_v36.img`, `DEVICE_RAM_ONLY_EVIDENCE`, `PASS`)
> **Reusable across**: Any Qualcomm Snapdragon (`SM8550`/`SM8650`/`SM8750`) device running Android 14–16 Halium (`QTI-SubHAL` + `sscrpcd` + Hexagon ADSP QSH / SEE) with Commercial HarmonyOS 6 (`6.0.0.108`) or OpenHarmony 6/7.

---

## 1. Symptoms & Root Causes

Commercial HarmonyOS 6 ships its own sensor HDI framework (`/vendor/lib64/libsensor_driver.z.so`, `libsensor_interface_service_3.0.z.so`, `libsensor_stub_3.0.z.so`) and system service (`sensors` SA `3601`, `uid 6688`), but on OnePlus 12 (`SM8650` / `waffle`):

1. **Kirin Sensor VDI incompatible & `sensor_host` omitted**: Commercial `/vendor/lib64/libhdi_sensor_impl.z.so` targets Kirin's `/sys/devices/platform/huawei_sensor` / `sensorhub` IPC, and `hdf_default_hmos6_waffle.hcs` did not yet launch `sensor_host` (`uid 3033`).
2. **Cold-boot race between Halium `multihal` and ADSP `sensorspd`**: Halium starts `/vendor/bin/hw/android.hardware.sensors-service.multihal` (`QTI-SubHAL` / `sensors.qsh.so`) before Stage 5f loads `frpc-adsprpc.ko` and boots `remoteproc1` (ADSP). As a result, `QTI-SubHAL` caches `0` hardware sensors (`# of non-dynamic sensors: 1`) until restarted after `sscrpcd sensorspd` is online.
3. **Halium `minimediaservice` registers an empty `"sensorservice"` Binder stub**: Even after restarting `multihal` exposes all **45** hardware sensors in `android.hardware.sensors.ISensors/default`, Android NDK `ASensorManager` clients still receive `0` sensors because Halium's `minimediaservice` holds the `"sensorservice"` name with an empty stub instead of launching `/system/bin/sensorservice`.
4. **OnePlus 12 under-display front Ambient Light Sensor uses an Oplus vendor type**: On OnePlus 12, `QTI-SubHAL` does **not** expose standard Android `android.sensor.light` (type `5`). Instead, the real front under-display ALS is `tcs3720 Oplus High_pwm Light Sensor` (`qti.sensor.high_pwm_rgb`, Android type **`33171070`**), accompanied by front CCT `tcs3720 Oplus High_pwm CCT Sensor` (`33171074`) and rear ALS `tcs3449 Oplus Ambient Light Sensor Rear` (`33171055`).
5. **Commercial `sensors` SA (`SA:3601`) early-boot caching**: Commercial `sensors` SA starts before Stage 5f finishes bringing up ADSP + `multihal` + `/system/bin/sensorservice`, so without a post-bringup check/respawn it can cache an empty sensor list if `GetAllSensorInfo()` returns early.

---

## 2. Verified Architecture & Zero-KMI Implementation (`v36`)

Zero kernel changes and zero KMI drift — `boot_hoa_hmos6_v36.img` reuses `Image_hmos6_v34` byte-for-byte outside the embedded zstd initramfs slot.

### 2.1 Commercial Sensor VDI ABI Confirmation
Disassembly and weak symbol inspection of Commercial `/vendor/lib64/libhdi_sensor_impl.z.so` confirmed a 100% match with OpenHarmony `OHOS::HDI::Sensor::V1_1::ISensorInterfaceVdi` (20 virtual methods covering both `V1_1` `int32_t sensorId` and `V3_0` `SensorHandle` overloads, `WrapperSensorVdi`, exported `hdfVdiDesc`, `moduleVersion = 1`).

### 2.2 Open-Source SM8650 Sensor VDI (`hmos6_sensor_qcom_vdi.cpp`)
- Source: [`tools/sm8650_port/hmos6_waffle/hmos6_sensor_qcom_vdi.cpp`](../tools/sm8650_port/hmos6_waffle/hmos6_sensor_qcom_vdi.cpp)
- Built cleanly with `-Wall -Wextra -Werror` against OpenHarmony ARM64 musl (`libhdi_sensor_impl.z.so.v36`, `41,640 B`, `SONAME=libhdi_sensor_impl.z.so`, `NEEDED=[libutils.z.so, libhilog.so, libc++.so, libc.so]`), RO bind-mounted to `/vendor/lib64/libhdi_sensor_impl.z.so`.
- Bridges Halium Android 16 `/system/bin/sensorservice` via `libhybris-common.z.so` (`libandroid.so`, `libsensor.so`, `libutils.so`):
  - Calls `hoa_warm_musl_tls_slot()` on every thread entering Bionic (`ConnectWorker`, `ReconnectLoop`, `ReaderLoop`, `Enable`, `Disable`, `SetBatch`) to prevent ARM64 musl `TPIDR_EL0+0x28` stack-canary `SIGABRT`.
  - Uses fresh `ASensorManager_getInstanceForPackage("hoa.sensor_host.<seq>")` polling until `count >= 5` so an early read against `minimediaservice`'s empty stub is never cached, plus automatic reconnect on `POLLHUP`/`POLLERR`.
  - Exposes **20** real physical + Hexagon ADSP hardware-fused sensors (zero CPU fusion overhead):
    - Physical: Bosch `bmi26x` 400 Hz Accelerometer & Gyroscope (calibrated + uncalibrated), AKM `ak0991x` 100 Hz Magnetometer (calibrated + uncalibrated), AMS `tcs3720` Wakeup Proximity (`5.0 cm`), AMS `tcs3720` Front Under-Display ALS (`33171070 -> HDF_SENSOR_TYPE_AMBIENT_LIGHT 5`), `tcs3720` Front CCT (`33171074 -> COLOR 14`), `tcs3449` Rear ALS (`33171055 -> AMBIENT_LIGHT1 16`).
    - Hexagon ADSP hardware-fused: `ORIENTATION (256)`, `GRAVITY (257)`, `LINEAR_ACCELERATION (258)`, `ROTATION_VECTOR (259)`, `GAME_ROTATION_VECTOR (262)`, `SIGNIFICANT_MOTION (264)`, `PEDOMETER_DETECTION (265)`, `PEDOMETER (266)`, `GEOMAGNETIC_ROTATION_VECTOR (277)`, `DEVICE_ORIENTATION (279)`.

### 2.3 UHDF Host Registration & Stage 5f Cold-Boot Bringup
- [`tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs`](../tools/sm8650_port/hmos6_waffle/hdf_default_hmos6_waffle.hcs): adds `sensor :: host` (`hostName = "sensor_host"`, `uid = ["sensor_host"]`, `gid = ["sensor_host", "uhdf_driver"]`, `moduleName = "libsensor_driver.z.so"`, `serviceName = "sensor_interface_service"`), compiled via `hc-gen` to `hdf_default_v36.hcb` (`6,193 B`).
- [`tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh`](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh):
  - RO bind-mounts `/hoa_hal/libhdi_sensor_impl.z.so -> /root/vendor/lib64/libhdi_sensor_impl.z.so`.
  - Adds `sensor_host` (`-i 12 -n sensor_host`, `uid: sensor_host` (`3033`), `gid: ["sensor_host", "uhdf_driver"]`) to `init.hmos6_waffle.cfg`.
  - In Stage 5f (after `frpc-adsprpc.ko` + `remoteproc1` ADSP are `running`): checks `dumpsys android.hardware.sensors.ISensors/default`; if `< 5` sensors, restarts `android.hardware.sensors-service.multihal` and waits for `>= 10` (`45` on OnePlus 12); launches real Halium `/system/bin/sensorservice`; waits briefly for `sensor_host`'s `ConnectWorker`, and refreshes Commercial `sensors` SA (`uid 6688`) once if its cached catalog is still empty.

---

## 3. Cold-Boot Live Verification (`v36`, Physical OnePlus 12)

Single RAM-only `fastboot boot boot_hoa_hmos6_v36.img` (`39,886,848 B`, SHA-256 `127a4294…`, `1.282 s` transfer+boot, `65.9 s` to `hmos6_postboot done`, `0` manual commands):

- **Cold-boot daemons & mounts**: `/vendor/lib64/libhdi_sensor_impl.z.so` (`2cae5ebc…`), `/chip_prod/etc/hdfconfig/hdf_default.hcb` (`fd354ae3…`), and `/sbin/hoa_init` (`aea23740…`) matched byte-for-byte; `sensor_host` (`uid 3033`), `sensors` SA (`uid 6688`), `android.hardware.sensors-service.multihal` (`45` sensors), and `/system/bin/sensorservice` (`45` sensors) all online automatically.
- **Commercial NDK end-to-end (`hoa_ohos_sensor_verify` via `/system/lib64/ndk/libohsensor.so`)**:
  - `OH_Sensor_GetInfos`: **`rc=0`, `count=20`** (all 20 OnePlus 12 physical + ADSP-fused sensors exposed cleanly).
  - **7/7 unprivileged sensor subscriptions streaming live hardware samples (`VERIFY_EXIT=0`)**:
    - `AMBIENT_LIGHT (5)` (`tcs3720 High_pwm Light`): `14` samples, `21.43 lux`
    - `MAGNETIC_FIELD (6)` (`ak0991x`): `126` samples (~50 Hz), `[-17.48, 74.83, 126.17]` µT
    - `PROXIMITY (12)` (`tcs3720 Proximity`): `2` samples, `5.00 cm` (far)
    - `ORIENTATION (256)`: `123` samples (~50 Hz), `[14.24°, -3.56°, 0.19°]`
    - `GRAVITY (257)`: `123` samples (~50 Hz), `[0.032, 0.609, 9.788]` m/s² (`|g| = 9.807 m/s²`)
    - `ROTATION_VECTOR (259)`: `123` samples (~50 Hz), `[0.031, -0.006, -0.124, 0.992]` (`|q| = 1.000`)
    - `GAME_ROTATION_VECTOR (262)`: `123` samples (~50 Hz), `[0.023, 0.021, 0.707, 0.707]` (`|q| = 1.000`)
  - Permissioned types (`ACCELEROMETER`, `GYROSCOPE`, `LINEAR_ACCELERATION`) returned `201` (`SENSOR_PERMISSION_DENIED`) for the untokenized CLI binary (proving Commercial `AccessToken` enforcement remains intact), while `dumpsys sensorservice` confirmed **Commercial HarmonyOS 6 system services automatically subscribed to and actively streamed `bmi26x Accelerometer` (`0xb`, 200 ms, `[0.03, 0.62, 9.84]` m/s²) and `tcs3720 Oplus High_pwm Light Sensor` (`0x6a5`, 1000 ms, `21.53 lux`)** right after cold boot (`result=OK`), plus `bmi26x Gyroscope` and `ak0991x Magnetometer`.
- **Carried-forward invariants**: `/proc/hoa_qos_stats` (`qos_apply=9,154`, `uclamp_applied=13,847`, `rtg_frame_boost=325`), `codec_host`/`audio_host`/`composer_host`/`allocator_host`/`vibrator_host`/`power_host` alive, `KGSL_ERR=0`, `CALLING_PID_ERR=0`, `SENSOR_CRASH=0`, `/dev/video32` `0666`, `wlan0` connected.
