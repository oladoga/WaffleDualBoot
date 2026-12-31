# 01. Boot Chain, GKI 6.1.157 Anti-900E Kernel, Dual-Boot Safety & Thermal Governor

> **Scope**: OnePlus 12 (`SM8650` / `waffle`, Android 16 / OOS 16 base) running Commercial HarmonyOS 6 (`6.0.0.108`) via **RAM-only `fastboot boot`** with zero modification to physical partitions (`boot`, `vendor`, `vbmeta`, `modem`, `persist`, `userdata` GPT).
> **Evidence Tier**: `DEVICE_RAM_ONLY_EVIDENCE` (live-verified across `v19`–`v29` boots on physical OnePlus 12) + `STATIC_REPO_EVIDENCE`.

---

## 1. Early-Stage Reboot / Qualcomm 900E RAMDUMP on SM8650 GKI 6.1

### Symptom
- Booting a custom GKI `6.1.141` kernel or an unpatched `6.1.157` kernel on OOS 16 (`android14-6.1.157`) immediately rebooted on the first splash screen or dropped into Qualcomm USB `05c6:900e` (EDL/RAMDUMP).
- Even with matching `6.1.157`, loading certain vendor `.ko` modules (crashdump / dmesg dumper / watchdog triggers) or touching `/proc/sysrq-trigger` forced immediate 900E or hard panic.

### Root Cause
1. **GKI Minor-Version & kCFI/BTF/KMI Strictness**: OOS 16's 433 stock vendor `.ko` modules are compiled against `6.1.157` with **Clang kCFI**, **Shadow Call Stack (`CONFIG_SHADOW_CALL_STACK`)**, **BTF**, and **`MODVERSIONS`**. Any drift in protected kernel headers (`mm_types.h`, `page-flags.h`, `lsm_hook_defs.h`, `fs.h`, `sched.h`, `binder_internal.h`, `dma-buf.h`, `cgroup.h`) changes struct layouts or CRC hashes and panics inside Qualcomm/OPLUS modules.
2. **OHOS CodeSign / XPM / fs-verity ABI**: Upstream OpenHarmony patches add fields directly into `struct mm_struct`, `enum pageflags`, and `struct security_hook_heads`, breaking Android GKI KMI.
3. **Hostile Vendor Kernel Modules & SysRq Triggers**: Certain OEM debug/crashdump modules (e.g., `dmesg_dumper.ko`) or accidental `sysrq-trigger` writes from bring-up scripts push SM8650 into `900E`.

### Fix
1. **Strict Zero-KMI-Drift Kernel Patching** ([sm8650_hmos6_codesign_xpm_patcher.py](../tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py)):
   - Verify SHA-256 of all 9 protected GKI headers before and after patching (`0` mutated).
   - Replace upstream `mm_struct` / `pageflags` additions with a 64-sharded external spinlock side-table (`xpm_kmi_store.{c,h}`), cleaned up on `__mmdrop()` and `free_pages_prepare()`.
   - Replace `LSM_HOOK(mmap_region)` with a direct built-in callback in `security/security.c:security_mmap_region()`.
   - Port OpenHarmony `code_sign` + `xpm` + `fs/verity` including the **F2FS persistent cold-reload descriptor fix** (`fs/verity/open.c:validate_fsverity_descriptor()`), omitting unnecessary `EXPORT_SYMBOL*` exports.
   - Gate every kernel rebuild against `vmlinux.symvers` (`8,454 / 8,454` matched, `0` missing, `0` drifted, `0` added) and `kCFI` type-IDs (`2,042 / 2,042` matched).
2. **Anti-900E Boot-Time Hardening** ([init-waffle-hmos6.sh](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh)):
   - Bind-mount empty stubs over crashdump/hostile `.ko` modules (e.g., `dmesg_dumper.ko`) and over Android USB gadget init `.rc` files so Halium does not tear down the debug USB gadget.
   - Never write `/proc/sys/kernel/{panic,sysrq}`, never run `killall` from init scripts, and **never** run `fastboot reboot fastboot` on OnePlus 12 (can hang in userspace fastbootd).
   - Embed the `zstd`-compressed initramfs inside the kernel's `CONFIG_INITRAMFS_SOURCE` slot (`2,325,316 B` cap, `u64` payload length tracked directly in the image) so a single RAM-only `fastboot boot` delivers both kernel and bring-up payload atomically without touching `vendor_boot` or `init_boot`.
3. **Watchdog & Safe Auto-Return to Stock Android**:
   - Kernel cmdline carries `hoa.bringup_timer=<seconds>`; `hoa_watchdog` reboots cleanly back to untouched stock Android if the bring-up session stops sending `HEARTBEAT` pulses (zero persistent damage, automatic recovery even if unattended).
   - Keep `tools/sm8650_port/debug/qcom_900e_diag.py` on hand for non-destructive Qualcomm Sahara/900E diagnostics and reset if a new experiment ever triggers RAMDUMP.

### Verification
- `python3 tools/sm8650_port/debug/pack_waffle_bootimg.py inspect-bootimg --input <boot.img>` exits `0`.
- `python3 tools/sm8650_port/debug/pack_waffle_bootimg.py safe-boot --boot-img <boot.img> --dry-run` exits `0`.
- On-device: all Qualcomm/OPLUS vendor `.ko` modules load cleanly with zero `disagrees about version of symbol` or kCFI faults; `bootevent.boot.completed=true` reached; power-off/reboot returns cleanly to untouched stock Android 16.

---

## 2. Dual-Boot Storage & Physical `userdata` Protection

### Symptom
- Risk of corrupting Android `userdata` (`sda14` / `super` GPT) or overflowing sparse loop images during HarmonyOS 6 bring-up.

### Root Cause
- Mounting host block partitions read-write or modifying physical dynamic partition metadata risks bricking stock Android.

### Fix
- Keep all HarmonyOS 6 runtime images (`hmos6_system`, `hmos6_vendor`, `hmos6_sys_prod`, `hmos6_chip_prod`, `ohos_data`, `halium_system`, `halium_apex`) in isolated non-destructive image/mapper layouts set up at boot by `hoa_dynparts` and `init-waffle-hmos6.sh`.
- Never flash `boot`, `vendor_boot`, `init_boot`, `vbmeta`, `super`, `modem`, or `persist`. Every test boot uses RAM-only `fastboot boot`.
- Keep all Commercial firmware files, raw images, and unpacked trees strictly outside the Git repository.

---

## 3. CPU Thermal Runaway (`performance` Governor Locked Post-Boot)

### Symptom
- After ~10–15 minutes of interactive use, the phone warmed to `batt-therm = 45.6 °C` / `cpu = 60.5 °C`, triggering thermal throttling and sluggish UI frame pacing.

### Root Cause
- During early bring-up, all 4 SM8650 CPU frequency domains (`policy0`, `policy2`, `policy5`, `policy7`) were set to the `performance` governor to speed up cold boot, locking the Prime Cortex-X4 core (`policy7`) at `3.3 GHz` continuously even when the UI was idle.

### Fix
- In [init-waffle-hmos6.sh](../tools/sm8650_port/hmos6_waffle/init-waffle-hmos6.sh), keep `performance` only during the initial boot burst; as soon as `bootevent.boot.completed=true` is observed, switch every `/sys/devices/system/cpu/cpufreq/policy*/scaling_governor` to Qualcomm's native energy-aware **`walt`** scheduler governor (falling back to `schedutil` if `walt` is unavailable on another SoC).

### Verification
- Live telemetry after boot completion confirmed all 4 policies on `walt`, `policy7` idling down to `480 MHz`, and battery temperature dropping from `45.6 °C` to `36.4 °C` while maintaining steady `120 Hz` scrolling.

---

## Porting Checklist for Future Agents (Any SM8650 / GKI 6.1+ Target)
1. **Match the exact stock GKI minor version & toolchain flags** (`kCFI`, `SCS`, `BTF`, `MODVERSIONS`) before writing a single HAL line.
2. **Never add fields to GKI structs** (`mm_struct`, `task_struct`, `inode`, `pageflags`); always use external sharded hash/side-tables.
3. **Diff `vmlinux.symvers` after every kernel edit** — require `0` missing and `0` drifted symbols.
4. **Drop `performance` -> `walt`/`schedutil` immediately after `bootevent.boot.completed=true`** to prevent thermal throttling from disguising itself as a display/GPU lag bug.
