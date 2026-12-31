# 05. Desktop Widgets (`CLOCK_POWEROFF_ALARM`), Touch/DT2W, Wi-Fi 7 & App Sandboxes

> **Scope**: Commercial HarmonyOS 6 `time_service`, `FormManagerService` / `FormRenderService` desktop widgets, Binder async (`TF_ONE_WAY`) `sender_pid` for `RenderService`, `memmgrservice` (`SA:1909`) + soft keyboard/HiSearch responsiveness, Synaptics S3910 touch + DT2W, Qualcomm WCN7850 Wi-Fi 7, and Commercial app/system sandbox mounts on OnePlus 12 (`SM8650` / `waffle`).
> **Evidence Tier**: `DEVICE_RAM_ONLY_EVIDENCE` (live-verified on `v25`–`v32`) + `STATIC_REPO_EVIDENCE`.
> **Key Source Files**:
> - [sm8650_hmos6_codesign_xpm_patcher.py](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) (`patch_timerfd_poweroff_alarm`, `patch_binder_oneway_sender_pid`, `patch_cgroup_memcg_zswapd_aliases`)
> - [hoa_touch_bridge.c](../tools/sm8650_port/debug/hoa_touch_bridge.c)
> - [init-waffle-hmos6.sh](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh)

---

## 1. Desktop Widgets Not Displaying (`FormComponent errorcode: 16501000`) & System Timer Failure

### Symptom
- Every desktop widget (Weather/Clock, Calendar Agenda, Notes, Browser Feeds) failed to appear on the home screen.
- Persistent `hilog` showed:
  - `SceneBoard / FORM`: `FormBaseComponent: FormComponent error msg: errorcode: 16501000, errorMsg: An internal functional error occurred., cardId is: `
  - `SceneBoard / FORM`: `FormHiSysEventUtil: form card id can not be zero or undefined`
  - `foundation / FormManagerService`: `AddNewFormRecord` -> `AddFormTimer` -> `AddFormTimerForMultiUpdate` -> `AddForm` failed!
  - `time_service / TimeService`: `Create` -> `Invalid argument` (`EINVAL`), followed by `foundation/TimeClient: StartTimerV9` failing.

### Root Cause
Disassembling Commercial `libfms.z.so` (`FormMgrAdapter::AddNewFormRecord`, `FormMgrAdapter::AddFormTimer`, `FormTimerMgr::AddFormTimerForMultiUpdate`) and Commercial `libtime_system_ability.z.so` (`TimerHandler::Create`) proved an exact cross-subsystem chain reaction:
1. Inside `libtime_system_ability.z.so:TimerHandler::Create()`, HarmonyOS 6 `time_service` creates **7 `timerfd`s** in a loop (`i = 0..6`):
   - `i = 0..5`: `{CLOCK_REALTIME_ALARM(8), CLOCK_REALTIME(0), CLOCK_BOOTTIME_ALARM(9), CLOCK_BOOTTIME(7), CLOCK_MONOTONIC(1), CLOCK_REALTIME(0)}`
   - **`i = 6`**: **`timerfd_create(12 /* CLOCK_POWEROFF_ALARM */, TFD_NONBLOCK)`** — Huawei/Qualcomm custom clock ID `12`!
2. On vanilla GKI `6.1.157` (`fs/timerfd.c`), `clockid == 12` is not accepted and **`timerfd_create(12, ...)` returns `-EINVAL` (`"Invalid argument"`)**!
3. When `i = 6` fails, `TimerHandler::Create()` **closes all 6 other timerfds and returns `nullptr`**, leaving `TimerManager::GetInstance() == nullptr` for the entire uptime of the phone!
4. When `SceneBoard` mounts desktop widgets, `FormMgrAdapter::AddNewFormRecord()` succeeds through `RenderForm`, `AcquireProviderFormInfoAsync`, `CreateFormJsInfo`, and `UpdateDBRecord`, and then calls **`AddFormTimer()`** -> `FormTimerMgr::UpdateLimiterAlarm()` / `UpdateAtTimerAlarm()` -> `TimeServiceClient::CreateTimer()` / `StartTimer()`.
5. Because `time_service`'s `TimerManager` is `nullptr`, `AddFormTimer()` fails, `AddNewFormRecord()` returns error, and `SceneBoard` aborts widget creation with `errorcode: 16501000` (and alarms/calendar/system timers fail across the entire OS!).

### Fix (`v30`)
- Add `patch_timerfd_poweroff_alarm()` to [sm8650_hmos6_codesign_xpm_patcher.py](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) (4 lines in `fs/timerfd.c:SYSCALL_DEFINE2(timerfd_create)`):
  ```c
  /* HarmonyOS 6 time_service creates CLOCK_POWEROFF_ALARM (12) in
   * TimerHandler::Create(); map to realtime alarm with zero KMI drift. */
  if (clockid == 12)
      clockid = capable(CAP_WAKE_ALARM) ? CLOCK_REALTIME_ALARM : CLOCK_REALTIME;
  ```
- Rebuild `kernel_aarch64` and verify `diff vmlinux.symvers` is **completely empty** (`0` missing, `0` drifted, `0` added; exact `38,832,640 B` `Image` with unchanged embedded initramfs slot offsets).

### Verification (`v30` Live Device Test)
- `time_service` (`pid 11373`) now holds all `timerfd` + `eventpoll` descriptors open cleanly.
- Persistent boot `hilog` error count for `16501000 | timerfd_create.*failed | Create Timer handle failed` dropped to **`0`**.
- All 4 desktop widgets registered valid `formId`s and rendered/ticked live:
  - Weather/Clock (`1370595813`): `WeatherCardClockCardTag` updated live (`03:30` -> `03:31`, `font=HarmonyClock_01`)
  - Calendar Agenda (`1928341916`): `AgendaCardController2x4` & `MonthCardHandler` refreshed cleanly
  - Notes (`208143907`, `CardLatelyEditAbility`) & Browser/Feeds (`373310486`): `formVisible: true` with zero errors.

---

## 1b. Desktop Widgets Flash on Unlock Then Vanish Into Blank Space & `RSAnimation` Callbacks Never Fire (`v31`)

### Symptom
- Even after `time_service` (`v30`) registered all 4 desktop widgets cleanly without `16501000`, the user reported on `v30`:
  - Every desktop widget area turned completely blank; the first-screen clock widget flashed briefly right on unlock (SceneBoard's static snapshot) and instantly vanished into blank space.
  - `render_service` continuously logged on every minute tick and widget draw:
    - `E render_service/OHOS::RS: RSTransactionData::IsCallingPidValid check failed: callingPid = 0, commandPid = 19956`
    - `E render_service/skia: RSRenderServiceConnectionStub::COMMIT_TRANSACTION IsCallingPidValid check failed`
  - Simultaneously, on every UI transition animation across `SceneBoard`, `VAssistant`, and apps, `render_service` logged:
    - `W render_service/RSMainThread: SendCommand no application agent registered as pid 18787,this will cause memory leak!`
    - `W com.ohos.sceneboard/OHOS::RS: Animation finish callback is not executed in estimated time`

### Root Cause
Disassembling Commercial `librender_service_base.z.so` (`0x6d6248`), `librender_service.z.so` (`0x470e68`), and inspecting SM8650 `6.1.157` `drivers/android/binder.c` proved a single shared kernel IPC root cause:
1. Both `RSRenderServiceConnectionProxy::CommitTransaction` and `RSRenderServiceConnectionProxy::RegisterApplicationAgent` (code `17`) set `MessageOption::SetFlags(MessageOption::TF_ASYNC)` (`TF_ONE_WAY = 1`). Crucially, `RegisterApplicationAgent` does **not** serialize `pid` into the parcel — the server stub reads `IPCObjectStub::GetCallingPid()` instead!
2. Stock Linux/Android `drivers/android/binder.c:binder_transaction()` records `t->from = NULL` for `TF_ONE_WAY` transactions while still recording `t->from_pid = proc->pid;` (line 3521). However, `binder_thread_read()` (lines 5252–5268) checked only `if (t_from)` and unconditionally zeroed `trd->sender_pid = 0` (and `binder_thread_sender_pid_set(thread, 0)`) in the `else` branch!
3. Therefore, on **every** async HarmonyOS IPC call:
   - `com.ohos.formrenderservice` (and any non-system / third-party app!) arrived at `render_service` with `callingPid = 0`, failed Commercial `RSTransactionData::IsCallingPidValid(0, nodeMap)` (which lacks OpenHarmony 7.0's `callingPid <= 0` bypass), and had **100% of its draw/node-creation commands dropped** -> blank widgets!
   - Every app's `RegisterApplicationAgent` overwrote `applicationAgentMap_[0]` instead of registering under its own PID -> `render_service` could never deliver `RSAnimation` `onFinish` callbacks back to any app!

### Fix (`v31`)
- Add `patch_binder_oneway_sender_pid()` to [sm8650_hmos6_codesign_xpm_patcher.py](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) patching `drivers/android/binder.c:binder_thread_read()` (zero header or struct changes -> **0 KMI / kCFI drift**):
  ```c
  } else if (cmd == BR_TRANSACTION && (t->flags & TF_ONE_WAY) &&
             t->from_pid > 0 &&
             task_active_pid_ns(current) == &init_pid_ns) {
      trd->sender_pid = t->from_pid;
  #ifdef CONFIG_BINDER_SENDER_INFO
      binder_thread_sender_pid_set(thread, t->from_pid);
  #endif /* CONFIG_BINDER_SENDER_INFO */
  } else {
  ```
- Restricting propagation to `task_active_pid_ns(current) == &init_pid_ns` preserves 100% stock Android `sender_pid = 0` semantics for child-pid-namespace Halium Android while delivering the real sender TGID to all HarmonyOS services.

### Verification (`v31` & `v32` Live Device Test)
- Full live `hilog` counts dropped to **`0`** across the board:
  - `RSTransactionData::IsCallingPidValid check failed`: **`0`**
  - `SendCommand no application agent registered as pid`: **`0`**
  - `Animation finish callback is not executed in estimated time`: **`0`**
- User confirmed hands-on on physical OnePlus 12 (`v31`): desktop widgets are now visibly rendered (`"小组件已经显示"`).

---

## 1c. Soft Keyboard / HiSearch Swipe-Down 3.6–5 s UI Freeze & Unresponsive Home Gesture (`SA:1909` `memmgrservice` + `memory.zswapd_*`) (`v32`)

### Symptom
- Whenever the soft keyboard appeared (home-screen swipe-down HiSearch, Notepad, or any text field), the keyboard took several seconds to appear and the entire UI froze (Home swipe-up and Back gestures completely unresponsive for 3–5 seconds).
- Live `SceneBoard` `SYS_WARNING` (`THREAD_BLOCK_3S`) traces showed `SceneBoard`'s main UI thread blocked in synchronous Binder calls to `inputmethod_service` (`InputMethodController::Attach` and `InputMethodSystemAbilityProxy::ReleaseInput`) with **exact `1.22 s` (`1221 ms`) stalls per call** (`3–4` consecutive calls = `3.66–5 s` UI freeze!).
- Simultaneously, `SceneBoard`, `device_manager`, and `deviceauth_service` logged every `1.21 s`:
  - `E SA_CLIENT: GetSaWrap SA:1909 not start`
  - `E MM: GetMemMgrService get service failed`
  - `E MM: SetCritical / OnWindowVisibilityChanged MemMgrService is null`
- Secondary symptom: continuous `SYS_WARNING` / `eventlog` / `logpack` dumps filled the `1.4 GiB` `ohos_data_b` `/data` partition to `100%` (`0 B` free), causing `HMKeyboard_FileUtils: copyRawFileByBinary failed: 13900025-No space left on device` and `SceneBoard RdbStoreHelper: SQLite: The database is full (14800029)`.

### Root Cause
Restarting `memmgrservice` with `hilog -b I -D 0xd002699` and disassembling Commercial `libmemmgrservice.z.so` (`MemMgrService::OnStart` -> `Init` -> `ReclaimStrategyManager::Init` -> `MemcgMgr::SetRootMemcgPara` -> `Memcg::SetMemcgParamToKernel`) proved an astonishing one-letter mismatch:
1. OnePlus 12's vendor `oplus_bsp_hybridswap_zram.ko` already provides the **exact** Huawei-origin memcg reclaim interface (`memcg score / ub_mem2zram_ratio / ub_zram2ufs_ratio / refault_threshold`, accepting `60 50 50` with `rc = 0`), but registers its legacy memory cgroup files as **`memory.swapd_*`** (e.g., `/dev/memcg/memory.swapd_single_memcg_param`, without the leading `'z'`).
2. Commercial `memmgrservice` writes and reads **`/dev/memcg/memory.zswapd_single_memcg_param`** inside `MemcgMgr::SetRootMemcgPara()`. Because that filename did not exist, `SetMemcgParamToKernel()` returned `false` -> `ReclaimStrategyManager::Init()` returned `false` -> `MemMgrService::OnStart()` aborted **before calling `Publish(this)`**, leaving **`SA:1909` permanently unpublished** while the process sat idle in `binder_thread_read`!
3. Every synchronous `MemMgrClient::GetMemMgrService()` call across `inputmethod_service` (`NotifyProcessStatus` / `SetCritical` on keyboard attach/release), `SceneBoard` (`OnWindowVisibilityChanged`), `deviceauth_service`, and `device_manager` then stalled inside `SystemAbilityManager::GetSystemAbility(1909)`'s **`~1.21 s` retry timeout** on every single call!

### Fix (`v32`)
- Add `patch_cgroup_memcg_zswapd_aliases()` to [sm8650_hmos6_codesign_xpm_patcher.py](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py) patching `kernel/cgroup/cgroup.c:cgroup_add_legacy_cftypes()` (zero header or exported-symbol changes -> **0 KMI / kCFI drift**, `8,454/8,454` `vmlinux.symvers` bit-exact):
  - Whenever legacy `memory` cgroup cftypes whose name starts with `"swapd_"` are registered (by `oplus_bsp_hybridswap_zram.ko`), clone those entries with `ss = NULL`, `kf_ops = NULL`, `file_offset = 0`, `__CFTYPE_ADDED` cleared, and `name = "z" + orig->name`, then register the aliases via `cgroup_add_cftypes()`.
  - This exposes real kernel-backed `/dev/memcg/memory.zswapd_{single_memcg_param,memcgs_param,pressure,max_reclaim_size,nap_jiffies,pid,shrink_parameter}` across `/dev/memcg` and all child memcgs (e.g., `/dev/memcg/100/`) while preserving stock `memory.swapd_*` untouched.
- Safely prune stale warning/eventlog/logpack archives from `/data/log/` (never touching `/data/log/dict` or app user data) to restore `/data` free space and eliminate `ENOSPC` / `SQLITE_FULL`.

### Verification (`v32` Live Device Test)
- `boot_hoa_hmos6_v32.img` (`38,838,272 B`, `0600`) booted in `62.2 s` with `bootevent.boot.completed = true` and `0` KMI drift.
- All 7 `/dev/memcg/memory.zswapd_*` aliases appeared live; `memmgrservice` (`pid 11118`) wrote `60 50 50` into `/dev/memcg/memory.zswapd_single_memcg_param`, created `/dev/memcg/100/memory.zswapd_single_memcg_param` (`memmgr:memmgr`), and published `SA:1909`.
- Full live `hilog` counts:
  - `GetSaWrap SA:1909 not start`: **`0`**
  - `MemMgrService is null`: **`0`**
  - `IsCallingPidValid`: **`0`** / `no application agent`: **`0`** / `Animation finish callback is not executed`: **`0`**
  - `16501000`: **`0`** / `timerfd_create.*failed`: **`0`** / `No space left`: **`0`** / `kgsl_faults`: **`0`**
  - `composer_host`: `27 FDs / 2 sync_file`; `time_service`: `8 timerfds`; CPU governor: `walt`; zero new `appfreeze` / `sysfreeze` / `SceneBoard` `syswarning`.
- User confirmed hands-on on physical OnePlus 12 (`v32`): swipe-down HiSearch and soft keyboard lag are completely gone (`"下拉不卡了，真棒"`).

---

## 2. Touch Input Dead & Double-Tap-to-Wake (DT2W) Missing

### Symptom
- Initial bring-up had unresponsive touch input (wrong coordinate scaling / event routing) and no double-tap-to-wake when the screen was off.

### Root Cause
- OnePlus 12 uses a Synaptics S3910 touchscreen (`oplus_bsp_tp_tcm_S3908.ko`) whose raw event coordinates and gesture/DT2W enable state are managed through OPLUS vendor HAL (`IOplusTouch` AIDL) and Linux `evdev` input routing into OHOS `multimodalinput`.

### Fix
- Bridge physical touch events and coordinate scaling cleanly via [hoa_touch_bridge.c](../tools/sm8650_port/debug/hoa_touch_bridge.c) and enable DT2W cleanly via OPLUS touch control / power key wake handling in [init-waffle-hmos6.sh](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh).

### Verification
- Responsive 120 Hz multitouch, swipe gestures, keyboard typing, and reliable power-button + wake-from-sleep confirmed live on physical OnePlus 12.

---

## 3. Wi-Fi 7 (`WCN7850` / `kiwi_v2`) Bring-Up

### Symptom
- No Wi-Fi interface (`wlan0`) or inability to scan/connect to APs under HarmonyOS 6.

### Root Cause
- Qualcomm WCN7850 Wi-Fi 7 requires loading `cnss2.ko` + `qca_cld3_kiwi_v2.ko` in sequence with `/android/vendor/firmware_mnt` & calibration data visible, plus proper OHOS `wifi_hal_service` / `wpa_supplicant` permissions and DNS/netmanager integration.

### Fix
- Mount Android vendor firmware partitions read-only (`/android/vendor/firmware_mnt`, `/android/vendor/dsp`, `/android/vendor/bt_firmware`), load `cnss2` and `qca_cld3_kiwi_v2` in [init-waffle-hmos6.sh](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh), and configure OHOS Wi-Fi HAL / `wpa_supplicant` bindings.

### Verification
- Live on device (`v25`–`v30`): `wlan0` scans, connects, acquires IPv4 address, and browses/streams media over Wi-Fi cleanly.

---

## 4. Commercial App Sandboxes & GPU/HAL Visibility

### Symptom
- System apps (`SceneBoard`, `FormRenderService`, `Settings`, `Browser`, WebView) crashed or rendered blank white screens when `appspawn` placed them in isolated mount namespaces that lacked `/android`, `/apex`, or `/chip_prod/lib64/hybris`.

### Root Cause
- Commercial HarmonyOS 6 `appspawn` constructs per-app mount sandboxes from JSON sandbox configs; without bind-mounts for `/android`, `/apex`, `/chip_prod/lib64`, and the patched `/vendor/lib64` VDI libraries, `libEGL.so` -> `libhybris` inside sandboxed apps cannot open Adreno EGL/Vulkan drivers (`libEGL_adreno.so`, `libGLESv2_adreno.so`) or `/dev/kgsl-3d0`.

### Fix
- Ensure [init-waffle-hmos6.sh](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh) and `chip_prod` overlay/sandbox configs propagate `/android`, `/apex`, `/chip_prod/lib64/hybris`, and all patched `/vendor/lib64/*.z.so` VDIs read-only into every app sandbox (verified via `/proc/<pid>/mountinfo` and `/proc/<pid>/maps` on `com.ohos.formrenderservice`, `com.ohos.sceneboard`, and WebView).

---

## Porting Checklist for Future Agents
1. **ALWAYS patch `CLOCK_POWEROFF_ALARM (12)` in `fs/timerfd.c`** on any mainline/Android GKI kernel running Commercial HarmonyOS 6+ — without this 4-line kernel patch, `time_service` fails silently on boot and breaks **all desktop widgets (`16501000`), alarms, and scheduled timers**.
2. **ALWAYS propagate `t->from_pid` for `TF_ONE_WAY` (`BR_TRANSACTION`) Binder calls in `init_pid_ns`** inside `drivers/android/binder.c:binder_thread_read()` — without this patch, Commercial `render_service` rejects `FormRenderService` & third-party `CommitTransaction` (`IsCallingPidValid: callingPid = 0` -> blank widgets!) and registers every app's `IApplicationAgent` under `pid = 0` (`SendCommand no application agent registered` -> all `RSAnimation` `onFinish` callbacks lost!).
3. **ALWAYS verify `SA:1909` (`memmgrservice`) actually publishes to `samgr`** — on OPLUS/OnePlus Qualcomm kernels, `oplus_bsp_hybridswap_zram.ko` exports `memory.swapd_*` instead of `memory.zswapd_*`, silently aborting `MemMgrService::OnStart()` and inflicting a **`1.21 s` synchronous stall on every keyboard/window/auth IPC call** (`THREAD_BLOCK_3S`!). Alias `swapd_* -> zswapd_*` cleanly in `kernel/cgroup/cgroup.c:cgroup_add_legacy_cftypes()`.
4. **Verify `appspawn` sandbox visibility** of `/android`, `/apex`, `/chip_prod/lib64/hybris`, and `/dev/kgsl-3d0` whenever any sandboxed app (WebView, FormRenderService, third-party HAP) renders a blank white screen.
5. **Keep `ohos_data_b` free space monitored** when running on a constrained `1.4 GiB` `super`-free-space volume — `0 B` free triggers `HMKeyboard` `copyRawFileByBinary` `ENOSPC` and `SceneBoard` `SQLITE_FULL`.
6. **Never touch closed-source `.z.so` binary bytes** — fix `clockid == 12`, `TF_ONE_WAY` `sender_pid`, and `memory.zswapd_*` cleanly in open-source kernel files with verified zero KMI drift.
