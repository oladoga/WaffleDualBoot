# 06. Performance, Scheduling & Slimming — QoS/RTG -> Qualcomm WALT `uclamp`, Factory SM8650 Bus DCVS & Halium Crash-Loop Elimination (`v34`)

> **Why this matters on Snapdragon 8 Gen 3 (`SM8650`)**: Even after graphics (`Adreno 750` + `120 Hz` LTPO), audio, haptics, widgets, and keyboard freezes are fixed, stock Android GKI kernels lack Huawei's `sched_qos_ctrl` / `sched_rtg_ctrl` / `/dev/auth_ctrl` interfaces, Halium Android `init` skips the device's factory `post_boot-pineapple.sh` WALT/Bus-DCVS tuning, and dead modem-dependent vendor services crash-loop ~170 times/minute in the background. Fixing all four unlocks native flagship responsiveness while keeping thermal draw low (`30.3 °C` / `-12 mA` idle) and **zero KMI drift (`8,454 / 8,454`)**.

---

## 1. Zero-KMI-Drift HarmonyOS 6 QoS / RTG / AuthCtrl -> Qualcomm WALT `uclamp` Bridge

### Symptom & Proven Root Cause
- Commercial HarmonyOS 6 `ffrt`, `qos_manager` (`libqos.z.so`), `resource_schedule_service` (`SA:1901`), `render_service`, `SceneBoard`, `audio_server` (`AudioQosManager`), and `inputmethod_service` issue thousands of scheduling hints per boot through three kernel interfaces:
  - `/proc/thread-self/sched_qos_ctrl` (`ioctl` magic `0xCC`)
  - `/proc/self/sched_rtg_ctrl` (`ioctl` magic `0xAB`)
  - `/dev/auth_ctrl` (`ioctl` magic `0xCD`)
- On stock SM8650 GKI `6.1.157`, all three paths return `ENOENT`. Consequently:
  1. `libqos.z.so` spams `open /proc/thread-self/sched_qos_ctrl failed` errors;
  2. `render_service`, `SceneBoard`, and `audio_server` threads never receive priority `uclamp_min` floors or RTG per-frame boosts, leaving them vulnerable to scheduling on slow Efficiency cores (`policy0`) during touch/animation bursts.

### Verified Commercial HarmonyOS 6 Binary `ioctl` ABI
Disassembly of Commercial `libqos.z.so` and `librtg_interface.z.so` (ARM64) revealed two critical ABI details that differ from older OpenHarmony 4.x/5.x headers:
1. **`QOS_EXT_ENABLE` in `sched_qos_ctrl` (`0xCC`)**:
   - `QOS_CTRL_BASIC_OPERATION` uses `0xc01ccc01` (**`28 B`** `struct QosCtrlData`: `pid, type, level, qos, staticQos, dynamicQos, tag`), while older callers may pass the `16 B` layout; the bridge supports both via `_IOC_SIZE(cmd)`.
   - `QOS_CTRL_POLICY_OPERATION` uses `0xc0b0cc02` (**`176 B`** `struct QosPolicyDatas`: `policyType, policyFlag`, plus `7 × 24 B` `QosPolicyData` entries containing `nice, latencyNice, uclampMin, uclampMax, rtSchedPriority, policyIdx`). Commercial `resource_schedule_service` pushes real Huawei `QosPolicyDatas` tables at boot (`qos_policy = 12`, setting e.g. `uclampMin = 576` / `180` for foreground/UI/audio levels!).
2. **Oversized User Structs in `sched_rtg_ctrl` (`0xAB`)**:
   - `SET_RTG` declares `0xc010ab02` (`_IOC_SIZE == 16`), yet userspace passes a **`40 B`** (`0x28`) `struct rtg_grp_data` (`rtg_cmd, grp_id, prio_type, tid_num, tids[5], tid_flags`). Reading only `_IOC_SIZE(cmd)` would truncate `tids[]`; the handler MUST copy `sizeof(struct hoa_rtg_grp_data)` (`40 B`).
   - `BEGIN_FRAME_FREQ`, `END_FRAME_FREQ`, `END_SCENE`, `SET_MIN_UTIL`, `SET_MAX_UTIL`, and `SEARCH_RTG` pass `12 B` `struct rtg_state_data` (`grp_id, state_param, reserved`).

### Critical Linux 6.1 Kernel Pitfall: `sched_setattr_nocheck()`
- In Linux `6.1` `kernel/sched/core.c`, `SCHED_FLAG_KEEP_POLICY` and `SCHED_FLAG_KEEP_PARAMS` are expanded inside `SYSCALL_DEFINE3(sched_setattr)`, **NOT** inside `__sched_setscheduler()` / `sched_setattr_nocheck()`.
- Calling `sched_setattr_nocheck()` with `SCHED_FLAG_KEEP_POLICY` fails or resets policy!
- **Correct implementation**: populate `attr.sched_policy = task->policy`, `attr.sched_nice` (for `SCHED_NORMAL`/`BATCH`) or `attr.sched_priority = task->rt_priority` (for `SCHED_FIFO`/`RR`), and `attr.sched_flags = SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX`. Never alter `PF_KTHREAD` or `SCHED_DEADLINE` tasks, and never promote `SCHED_NORMAL` threads to `SCHED_FIFO` (avoids RT starvation).

### Exact Zero-KMI Implementation (`sm8650_hmos6_codesign_xpm_patcher.py`)
- Function: `patch_sched_qos_rtg_uclamp(kdir)` in [`tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py`](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py).
- Writes standalone `kernel/sched/hoa_qos_uclamp.c` (0 `EXPORT_SYMBOL*`, 0 header/struct changes -> **0 KMI / kCFI drift**), compiles it via `kernel/sched/Makefile`, and adds `REG("sched_qos_ctrl", 0666, hoa_proc_qos_ctrl_ops)` + `REG("sched_rtg_ctrl", 0666, hoa_proc_rtg_ctrl_ops)` to `tgid_base_stuff[]` and `tid_base_stuff[]` in `fs/proc/base.c`.
- Registers `/dev/auth_ctrl` (`miscdevice`, `0666`) and read-only telemetry at `/proc/hoa_qos_stats`.

### Live Verification on OnePlus 12 (`v34`)
- Kernel: `Image_hmos6_v34` (`39,881,216 B`, ThinLTO, `vmlinux.symvers` `8,454 / 8,454` **0 drifted**, `564 / 564` stock vendor modules loaded).
- Live `/proc/hoa_qos_stats` (at `t = 130 s`):
  - `qos_apply = 8,128`, `qos_leave = 2,582`, `qos_policy = 12`, `auth_ops = 80`, `rtg_ops = 4,396`, `rtg_frame_boost = 880`, **`uclamp_applied = 15,522`**, `active_qos_slots = 902`, `active_rtg_groups = 1`.
- Direct `/proc/<pid>/task/<tid>/sched` confirmation on live Qualcomm WALT:
  - `render_service`: threads running with **`effective uclamp.min = 576`** (and `180` from Huawei's loaded policy table).
  - `audio_server`: threads running with **`effective uclamp.min = 576`**.
- `QOS_ERR = 0` (zero `sched_qos_ctrl` / `sched_rtg_ctrl` / `auth_ctrl` open failures in `hilog`).

---

## 2. Factory OnePlus 12 SM8650 Qualcomm WALT + Input Boost + Bus DCVS Tuning

### Proven Root Cause
- Under Halium (`androidd` in a sub-namespace), OnePlus 12's stock vendor boot script `init.kernel.post_boot-pineapple_default_2_3_2_1.sh` never executes.
- As a result, even after switching CPU policies to `walt`, critical SM8650 tunables stayed at cold-boot defaults:
  - `/proc/sys/walt/sched_boost = 1` (stuck in boot boost mode)
  - `/proc/sys/walt/input_boost/input_boost_freq = "0 0 0 0 0 0 0 0"` & `input_boost_ms = 0` (kernel touch-boost completely off!)
  - `/proc/sys/walt/sched_group_upmigrate = 100` (vs factory `400`)
  - Per-policy `walt/pl = 0`, `hispeed_freq` untuned, and `bus_dcvs` (`DDR`, `LLCC`, `UBWCP`, `L3`, `DDRQOS`) untuned.

### Fix (`init-waffle-hmos6.sh` Stage 5f, Zero Swap/ZRAM Touch)
- After `bootevent.boot.completed=true`, Stage 5f in [`tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh`](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) applies OnePlus 12's exact factory SM8650 `walt` + `input_boost` + `bus_dcvs` profile (strictly omitting every swap/zram command per `SAFETY.md`):
  - `sched_boost = 0`, `input_boost_freq = "1440000 0 0 0 0 0 0 0"`, `input_boost_ms = 100`, `sched_group_upmigrate = 400`, `sched_group_downmigrate = 380`, `sched_upmigrate = "95 95 95"`, `sched_downmigrate = "85 85 85"`, `sched_pipeline_cpus = 28`, `walt_low_latency_task_threshold = 325`.
  - All 4 CPU policies (`policy0/2/5/7`): `scaling_governor = walt`, `pl = 1`, `down_rate_limit_us = 0`, `up_rate_limit_us = 0`, factory `rtg_boost_freq`, `hispeed_freq` (`1344000 / 1612800 / 1612800 / 1593600`), and `scaling_min_freq`.
  - `bus_dcvs`: factory `mbps_zones`, `sample_ms = 4`, `window_ms = 40`, `max_freq` for `DDR` (`2736000`), `LLCC` (`806000`), `UBWCP` (`710000`), plus `L3` (`gold=4000`, `prime=20000`), `latfloor` (`25000`), and `DDRQOS` (`gold=50`, `prime=100`).

---

## 3. Halium Background Crash-Loop Elimination (RAM tmpfs Only)

### Proven Root Cause
- Because `4080000.remoteproc-mss` (modem) is intentionally disabled under Anti-900E safety mode, seven stock Qualcomm modem / Secure Element daemons inside the Halium container crash-looped every 5 seconds (`nicmd`, `feature_enabler_client`, `qms`, `qseecomd`, `android.hardware.secure_element-service.qti`, `vendor.per_mgr`, `vendor.per_proxy`), generating **`1,922+` restarts in 25 minutes (~170 forks/min)** and `flags_health_check` storms in `dmesg`.

### Fix & Live Result
- Stage 4 of `init-waffle-hmos6.sh` bind-mounts a read-only RAM tmpfs comment stub over those five `.rc` files and filters out `service vendor.per_mgr` / `vendor.per_proxy` into a RAM tmpfs copy of `init.target.rc` (zero modification to any physical `/android` partition).
- Live `v34` verification: `UPDATABLE_CRASHING = 0`, `vendor.nicmd = 0`, `vendor.qms = 0`, `vendor.per_mgr = 0`, `vendor.secure_element = 0`. Idle battery telemetry settled to **`30.3 °C` / `-12 mA`**.

---

## 4. Safe `/data/log` F2FS Space Hygiene Guard

### Proven Root Cause
- Because `ohos_data_b` is a `1.5 GiB` F2FS partition inside `super` free space (preserving OnePlus 12's encrypted `466.8 GiB` stock Android `userdata` untouched), accumulated Commercial diagnostic logs (`/data/log/warninglog/*`, `/data/log/eventlog/*`, `/data/log/faultlog/faultlogger/*`, `/data/log/faultlog/temp/*`, `/data/log/hilog/*.gz`) can push usage above 98%, triggering heavy F2FS garbage collection stalls and `ENOSPC` / `SQLITE_FULL`.

### Fix
- Stage 5f of `init-waffle-hmos6.sh` checks `df -k /proc/1/root/data` at boot completion; if free space is `< 64 MiB`, it prunes only stale rotated diagnostic log archives while **never** touching `/data/log/dict`, `/data/app`, or user/app databases.

---

## Next Performance Frontiers (Future Steps)
- **Hardware Video Codec (`v35`)**: Bridge `av_codec_service` (`libhcodec.z.so`) to SM8650 `msm_vidc` (`/dev/video32`) / `vendor.qti.media.c2@1.0-service` to eliminate software H.264/HEVC decode overhead.
- **Adreno 750 Vulkan ICD (`v35`)**: Expose `/android/vendor/lib64/hw/vulkan.adreno.so` via `libhybris` so GPU-heavy apps and future ArkGraphics Vulkan paths run on hardware Vulkan instead of GLES-only fallback.
