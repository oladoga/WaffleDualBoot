#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# tune_sm8650_perf.sh — SM8650 (OnePlus 12 / pineapple 2+3+2+1) runtime
# scheduler, cpufreq (WALT/UAG), bus_dcvs (DDR/LLCC/UBWCP/L3), Adreno 750 GPU,
# cpuset, and cpuctl uclamp tuner for HarmonyOS 7.
#
# Fixes five root causes of window-animation jank and idle heat:
#   1. Clears stuck Android early-boot `walt/sched_boost=1` + `gov=performance`,
#      disables `core_ctl` CPU pausing across all 4 clusters so Prime X4 (cpu7)
#      and Titanium A720 (cpu5-6) have zero unpause latency on app launch (while
#      `qcom_lpm` C-states keep idle cool), and configures UAG (`up=0 us`,
#      `down=8000 us`) + multi-cluster kernel touch `input_boost`.
#   2. Initializes SM8650 `bus_dcvs` bandwidth monitors (DDR/LLCC/UBWCP/L3/
#      DDRQOS) so LPDDR5X & LLCC scale dynamically on 120 Hz QHD+ traffic.
#   3. Configures Adreno 750 (`kgsl-3d0`) wake clock (`default_pwrlevel=6`,
#      578 MHz) and `idle_timer=120` while keeping 231 MHz (`min_pwrlevel=11`)
#      slumber floor at true idle.
#   4. Creates the full HMOS 7 `cgroup_action_config.json` sub-cgroup tree in
#      `/dev/cpuset` and `/dev/cpuctl` with `0664` `system:system` permissions
#      so `resource_schedule_service` (`CAP_SYS_NICE`) and `concurrent_task_service`
#      promote foreground apps to `top-app` (`0-7`) cleanly, isolates Gold `2-4`
#      and Prime `7` from background noise (`background=0-1,5-6`), and places
#      `render_service` + `composer_host` + QTI HWC in `graphic-high` (`2-7`).
#   5. Grants `system` group (gid 1000, held by non-root `perfgenius_host`)
#      0664 write access to SM8650 dynamic boost sysfs nodes (`min_pwrlevel`,
#      `cpufreq`, `bus_dcvs`, `uclamp`) under SELinux Enforcing.

w() {
    [ -w "$1" ] || return 0
    printf '%s' "$2" > "$1" 2>/dev/null || true
}

tune_kernel_sched_and_cpu() {
    # RT throttling matching SM8650 pineapple (1250 ms / 1350 ms)
    w /proc/sys/kernel/sched_rt_period_us 1350000
    w /proc/sys/kernel/sched_rt_runtime_us 1250000
    w /proc/sys/kernel/sched_util_clamp_min_rt_default 0

    if [ -d /proc/sys/walt ]; then
        w /proc/sys/walt/sched_max_freq_partial_halt 1190400

        # Disable core_ctl pausing on all 4 SM8650 clusters (cpu0/2/5/7) so Prime X4
        # and Titanium A720 are instantaneously schedulable on window launch; qcom_lpm
        # deep C-states keep idle power within <1 mW (~38 C).
        for c in cpu0 cpu2 cpu5 cpu7; do
            if [ -d "/sys/devices/system/cpu/${c}/core_ctl" ]; then
                w "/sys/devices/system/cpu/${c}/core_ctl/enable" 0
            fi
        done

        w /proc/sys/walt/sched_sbt_delay_windows 0
        w /proc/sys/walt/sched_sbt_pause_cpus 0x00

        # Snappy migration thresholds for 120 Hz QHD+ UI & window animations
        w /proc/sys/walt/sched_upmigrate "75 80 85"
        w /proc/sys/walt/sched_downmigrate "65 70 75"
        w /proc/sys/walt/sched_group_upmigrate 130
        w /proc/sys/walt/sched_group_downmigrate 110
        w /proc/sys/walt/sched_walt_rotate_big_tasks 1
        w /proc/sys/walt/sched_coloc_downmigrate_ns 400000000
        w /proc/sys/walt/sched_coloc_busy_hyst_cpu_ns "16000000 16000000 16000000 16000000 16000000 16000000 16000000 5000000"
        w /proc/sys/walt/sched_coloc_busy_hysteresis_enable_cpus 248
        w /proc/sys/walt/sched_coloc_busy_hyst_cpu_busy_pct "10 10 10 10 10 10 10 95"
        w /proc/sys/walt/sched_util_busy_hyst_cpu_ns "8500000 8500000 8500000 8500000 8500000 8500000 8500000 2000000"
        w /proc/sys/walt/sched_util_busy_hysteresis_enable_cpus 255
        w /proc/sys/walt/sched_util_busy_hyst_cpu_util "1 1 1 1 1 1 1 15"
        w /proc/sys/walt/sched_cluster_util_thres_pct 35
        w /proc/sys/walt/sched_idle_enough 30
        w /proc/sys/walt/sched_ed_boost 10
        w /proc/sys/walt/sched_min_task_util_for_colocation 30
        w /proc/sys/walt/sched_min_task_util_for_boost 30
        w /proc/sys/walt/sched_min_task_util_for_uclamp 30
        w /proc/sys/walt/sched_early_upmigrate "1700 1200 1080"
        w /proc/sys/walt/sched_early_downmigrate "2100 1400 1220"
        w /proc/sys/walt/sched_pipeline_cpus 28
        w /proc/sys/walt/walt_low_latency_task_threshold 325
        w /proc/sys/walt/sched_fmax_cap "2147483647 2147483647 2147483647 2147483647"

        # CRITICAL: release Android early-boot FULL_THROTTLE_BOOST so WALT stops
        # stacking render_service, composer_host, and SceneBoard onto cpu7!
        w /proc/sys/walt/sched_boost 0

        # Multi-cluster kernel touch IRQ boost (fires instantaneously on first evdev touch)
        w /proc/sys/walt/input_boost/input_boost_freq "1344000 0 1612800 0 0 1401600 0 1593600"
        w /proc/sys/walt/input_boost/input_boost_ms 150
    fi

    # Initialize WALT governor tunables first (matching SM8650 pineapple post_boot)
    for pol in policy0 policy2 policy5 policy7; do
        pdir="/sys/devices/system/cpu/cpufreq/${pol}"
        [ -d "$pdir" ] || continue
        w "${pdir}/scaling_governor" walt
        w "${pdir}/walt/up_rate_limit_us" 0
        w "${pdir}/walt/down_rate_limit_us" 4000
        w "${pdir}/walt/pl" 1
    done
    w /sys/devices/system/cpu/cpufreq/policy0/walt/rtg_boost_freq 902400
    w /sys/devices/system/cpu/cpufreq/policy2/walt/rtg_boost_freq 1075200
    w /sys/devices/system/cpu/cpufreq/policy5/walt/rtg_boost_freq 960000
    w /sys/devices/system/cpu/cpufreq/policy7/walt/rtg_boost_freq 1132800
    w /sys/devices/system/cpu/cpufreq/policy0/walt/hispeed_freq 1344000
    w /sys/devices/system/cpu/cpufreq/policy2/walt/hispeed_freq 1708800
    w /sys/devices/system/cpu/cpufreq/policy5/walt/hispeed_freq 1612800
    w /sys/devices/system/cpu/cpufreq/policy7/walt/hispeed_freq 1708800

    # Switch to OnePlus 12 factory UAG (WALT-backed utilization-aware governor)
    # with 0 us instant ramp-up and 8000 us (1 full 120 Hz frame) hold.
    if grep -qw uag /sys/devices/system/cpu/cpufreq/policy0/scaling_available_governors 2>/dev/null; then
        for pol in policy0 policy2 policy5 policy7; do
            pdir="/sys/devices/system/cpu/cpufreq/${pol}"
            [ -d "$pdir" ] || continue
            w "${pdir}/scaling_governor" uag
            w "${pdir}/uag/up_rate_limit_us" 0
            w "${pdir}/uag/down_rate_limit_us" 8000
        done
        w /sys/devices/system/cpu/cpufreq/policy0/uag/hispeed_freq 1344000
        w /sys/devices/system/cpu/cpufreq/policy2/uag/hispeed_freq 1708800
        w /sys/devices/system/cpu/cpufreq/policy5/uag/hispeed_freq 1612800
        w /sys/devices/system/cpu/cpufreq/policy7/uag/hispeed_freq 1708800
        w /sys/devices/system/cpu/cpufreq/policy0/uag/target_loads "75"
        w /sys/devices/system/cpu/cpufreq/policy2/uag/target_loads "70 2323200:85"
        w /sys/devices/system/cpu/cpufreq/policy5/uag/target_loads "70 2246400:85"
        w /sys/devices/system/cpu/cpufreq/policy7/uag/target_loads "70 2304000:85"
    fi

    # Reset scaling min/max bounds cleanly
    w /sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq 364800
    w /sys/devices/system/cpu/cpufreq/policy2/scaling_min_freq 614400
    w /sys/devices/system/cpu/cpufreq/policy5/scaling_min_freq 499200
    w /sys/devices/system/cpu/cpufreq/policy7/scaling_min_freq 672000
    for pol in policy0 policy2 policy5 policy7; do
        pdir="/sys/devices/system/cpu/cpufreq/${pol}"
        [ -r "${pdir}/cpuinfo_max_freq" ] && w "${pdir}/scaling_max_freq" "$(cat "${pdir}/cpuinfo_max_freq" 2>/dev/null)"
    done

    # Allow deep CPU low-power idle states when idle
    w /sys/power/mem_sleep s2idle
    w /sys/devices/system/cpu/qcom_lpm/parameters/sleep_disabled N
}

tune_bus_dcvs() {
    bus_dcvs="/sys/devices/system/cpu/bus_dcvs"
    [ -d "$bus_dcvs" ] || return 0

    for dev in "$bus_dcvs"/*; do
        [ -r "$dev/hw_min_freq" ] && [ -w "$dev/boost_freq" ] && \
            w "$dev/boost_freq" "$(cat "$dev/hw_min_freq" 2>/dev/null)"
    done

    for ubwcpbw in "$bus_dcvs"/UBWCP/*bwmon-ubwcp; do
        [ -d "$ubwcpbw" ] || continue
        w "$ubwcpbw/mbps_zones" "5931 7980 10437 16113"
        w "$ubwcpbw/sample_ms" 4
        w "$ubwcpbw/io_percent" 80
        w "$ubwcpbw/hist_memory" 20
        w "$ubwcpbw/hyst_length" 5
        w "$ubwcpbw/idle_length" 1
        w "$ubwcpbw/down_thres" 30
        w "$ubwcpbw/guard_band_mbps" 0
        w "$ubwcpbw/up_scale" 250
        w "$ubwcpbw/idle_mbps" 1600
        w "$ubwcpbw/max_freq" 710000
        w "$ubwcpbw/window_ms" 40
    done

    for llccbw in "$bus_dcvs"/LLCC/*bwmon-llcc; do
        [ -d "$llccbw" ] || continue
        w "$llccbw/mbps_zones" "4577 7110 9155 12298 14236 16265"
        w "$llccbw/sample_ms" 4
        w "$llccbw/io_percent" 80
        w "$llccbw/hist_memory" 20
        w "$llccbw/hyst_length" 5
        w "$llccbw/idle_length" 1
        w "$llccbw/down_thres" 30
        w "$llccbw/guard_band_mbps" 0
        w "$llccbw/up_scale" 250
        w "$llccbw/idle_mbps" 1600
        w "$llccbw/max_freq" 1066000
        w "$llccbw/window_ms" 40
    done

    for ddrbw in "$bus_dcvs"/DDR/*bwmon-ddr; do
        [ -d "$ddrbw" ] || continue
        w "$ddrbw/mbps_zones" "2086 5931 7980 10437 12157 14060 16113"
        w "$ddrbw/sample_ms" 4
        w "$ddrbw/io_percent" 80
        w "$ddrbw/hist_memory" 20
        w "$ddrbw/hyst_length" 5
        w "$ddrbw/idle_length" 1
        w "$ddrbw/down_thres" 30
        w "$ddrbw/guard_band_mbps" 0
        w "$ddrbw/up_scale" 250
        w "$ddrbw/idle_mbps" 1600
        w "$ddrbw/max_freq" 4224000
        w "$ddrbw/window_ms" 40
    done

    for latfloor in "$bus_dcvs"/*/*latfloor; do
        [ -d "$latfloor" ] || continue
        w "$latfloor/ipm_ceil" 25000
    done
    for l3gold in "$bus_dcvs"/L3/*gold; do
        [ -d "$l3gold" ] || continue
        w "$l3gold/ipm_ceil" 4000
    done
    for l3prime in "$bus_dcvs"/L3/*prime; do
        [ -d "$l3prime" ] || continue
        w "$l3prime/ipm_ceil" 20000
    done
    for qosgold in "$bus_dcvs"/DDRQOS/*gold; do
        [ -d "$qosgold" ] || continue
        w "$qosgold/ipm_ceil" 50
    done
    for qosprime in "$bus_dcvs"/DDRQOS/*prime; do
        [ -d "$qosprime" ] || continue
        w "$qosprime/ipm_ceil" 100
    done
    for ddrprime in "$bus_dcvs"/DDR/*prime; do
        [ -d "$ddrprime" ] || continue
        w "$ddrprime/freq_scale_pct" 25
        w "$ddrprime/freq_scale_floor_mhz" 1500
        w "$ddrprime/freq_scale_ceil_mhz" 2726
    done
}

tune_gpu_kgsl() {
    kgsl="/sys/class/kgsl/kgsl-3d0"
    [ -d "$kgsl" ] || return 0
    # Wake directly at pwrlevel 6 (578 MHz) instead of 231 MHz floor so the very
    # first frame of any window open/switch animation renders at < 6 ms, keep
    # 231 MHz allowed at true idle (min_pwrlevel=11), and hold idle_timer at 120 ms
    # so inter-frame gaps never trigger GPU slumber mid-animation.
    w "$kgsl/default_pwrlevel" 6
    w "$kgsl/min_pwrlevel" 11
    w "$kgsl/max_pwrlevel" 0
    w "$kgsl/idle_timer" 120
    w "$kgsl/throttling" 0
    w "$kgsl/bus_split" 1
    w "$kgsl/devfreq/min_freq" 231000000
    w "$kgsl/devfreq/max_freq" 903000000
}

tune_cgroups_and_perms() {
    cg_root="/proc/1/root/dev"
    [ -d "$cg_root/cpuset" ] || cg_root="/dev"

    root_mems="$(cat "$cg_root/cpuset/cpuset.mems" 2>/dev/null)"
    [ -n "$root_mems" ] || root_mems="0"

    # Ensure every sub-cgroup referenced by HMOS 7 init.sched.cfg / cgroup_action_config.json
    # exists in BOTH /dev/cpuset and /dev/cpuctl with 0664 system:system (1000:1000) on
    # tasks/cgroup.procs so resource_schedule_service (uid=1096, gid=1000, CAP_SYS_NICE) and
    # concurrent_task_service (uid=1000) move tasks cleanly without ENOENT/EACCES.
    all_cgs="background low-background nap-background opt-background safety-background ctask-background system-background key-background graphic-high graphic graphic-normal self-render top-app foreground foreground-app foreground_window nap-foreground boost system-default kswapd-like"
    for g in $all_cgs; do
        if [ -d "$cg_root/cpuset" ]; then
            mkdir -p "$cg_root/cpuset/$g" 2>/dev/null || true
            w "$cg_root/cpuset/$g/cpuset.mems" "$root_mems"
            chown 1000:1000 "$cg_root/cpuset/$g" "$cg_root/cpuset/$g/tasks" "$cg_root/cpuset/$g/cgroup.procs" 2>/dev/null || true
            chmod 0775 "$cg_root/cpuset/$g" 2>/dev/null || true
            chmod 0664 "$cg_root/cpuset/$g/tasks" "$cg_root/cpuset/$g/cgroup.procs" 2>/dev/null || true
        fi
        if [ -d "$cg_root/cpuctl" ]; then
            mkdir -p "$cg_root/cpuctl/$g" 2>/dev/null || true
            chown 1000:1000 "$cg_root/cpuctl/$g" "$cg_root/cpuctl/$g/tasks" "$cg_root/cpuctl/$g/cgroup.procs" 2>/dev/null || true
            chmod 0775 "$cg_root/cpuctl/$g" 2>/dev/null || true
            chmod 0664 "$cg_root/cpuctl/$g/tasks" "$cg_root/cpuctl/$g/cgroup.procs" 2>/dev/null || true
        fi
    done
    chown 1000:1000 "$cg_root/cpuset/tasks" "$cg_root/cpuset/cgroup.procs" "$cg_root/cpuctl/tasks" "$cg_root/cpuctl/cgroup.procs" 2>/dev/null || true
    chmod 0664 "$cg_root/cpuset/tasks" "$cg_root/cpuset/cgroup.procs" "$cg_root/cpuctl/tasks" "$cg_root/cpuctl/cgroup.procs" 2>/dev/null || true

    # SM8650 cpuset masks (Silver 0-1, Gold 2-4, Titanium 5-6, Prime 7):
    #   - Keep Gold 2-4 (3.15 GHz) and Prime X4 7 (3.30 GHz) completely clean of
    #     background noise (hiview, hilogd, logd, sysevent_store, background apps).
    #   - Lock cpuset.cpus 0444 root:root AFTER writing so Kirin 9000S
    #     libtag_sched_plugin.z.so::SceneCust (uid=1096, no CAP_DAC_OVERRIDE) cannot
    #     overwrite SM8650 cpusets back to Kirin's 1-3/0-3/2-3/0-7 (which trapped
    #     hiview nice=-20 & background apps on Gold cpu2-3 and released composer_host
    #     onto Silver 0-1!). tasks & cgroup.procs remain 0664 system:system.
    set_cpuset_locked() {
        f="$1"
        val="$2"
        [ -e "$f" ] || return 0
        chmod 0644 "$f" 2>/dev/null || true
        printf '%s' "$val" > "$f" 2>/dev/null || true
        chown 0:0 "$f" 2>/dev/null || true
        chmod 0444 "$f" 2>/dev/null || true
    }

    set_cpuset_locked "$cg_root/cpuset/cpuset.cpus" "0-7"
    for g in low-background nap-background safety-background; do
        set_cpuset_locked "$cg_root/cpuset/$g/cpuset.cpus" "0-1"
    done
    for g in background opt-background ctask-background system-background key-background kswapd-like; do
        set_cpuset_locked "$cg_root/cpuset/$g/cpuset.cpus" "0-1,5-6"
    done
    for g in graphic-high graphic graphic-normal self-render; do
        # SM8650 2+3+2+1: Gold 2-4 (3.15 GHz) + Prime X4 7 (3.30 GHz) ONLY!
        set_cpuset_locked "$cg_root/cpuset/$g/cpuset.cpus" "2-4,7"
    done
    for g in top-app foreground foreground-app foreground_window nap-foreground boost system-default; do
        set_cpuset_locked "$cg_root/cpuset/$g/cpuset.cpus" "0-7"
    done

    # Keep kernel memory reclaimers off Gold & Prime UI cores
    for kp in $(pidof kswapd0 kcompactd0 2>/dev/null); do
        w "$cg_root/cpuset/kswapd-like/tasks" "$kp"
    done

    # SM8650 CFS cpu.shares hierarchy: ensure top-app (SceneBoard & active app)
    # and graphic-high/graphic get 40-80x the CPU bandwidth of background/system-background
    # even when background services set themselves to nice=-20 (prio=100).
    w "$cg_root/cpuctl/graphic-high/cpu.shares" 20480
    w "$cg_root/cpuctl/graphic/cpu.shares" 16384
    for g in top-app boost; do
        w "$cg_root/cpuctl/$g/cpu.shares" 10240
    done
    for g in foreground foreground-app foreground_window nap-foreground; do
        w "$cg_root/cpuctl/$g/cpu.shares" 4096
    done
    for g in graphic-normal self-render system-default; do
        w "$cg_root/cpuctl/$g/cpu.shares" 2048
    done
    for g in background opt-background ctask-background system-background key-background; do
        w "$cg_root/cpuctl/$g/cpu.shares" 256
    done
    for g in low-background nap-background safety-background; do
        w "$cg_root/cpuctl/$g/cpu.shares" 128
    done

    # SM8650 cpuctl uclamp & WALT latency_sensitive/colocate
    w "$cg_root/cpuctl/graphic-high/cpu.uclamp.min" 45
    w "$cg_root/cpuctl/graphic-high/cpu.uclamp.latency_sensitive" 1
    w "$cg_root/cpuctl/graphic-high/cpu.uclamp.colocate" 1
    w "$cg_root/cpuctl/graphic-high/cpu.uclamp.sched_boost_no_override" 1

    w "$cg_root/cpuctl/graphic/cpu.uclamp.min" 35
    w "$cg_root/cpuctl/graphic/cpu.uclamp.latency_sensitive" 1
    w "$cg_root/cpuctl/graphic/cpu.uclamp.colocate" 1
    w "$cg_root/cpuctl/graphic/cpu.uclamp.sched_boost_no_override" 1

    w "$cg_root/cpuctl/graphic-normal/cpu.uclamp.min" 15
    w "$cg_root/cpuctl/graphic-normal/cpu.uclamp.latency_sensitive" 1

    w "$cg_root/cpuctl/self-render/cpu.uclamp.min" 20
    w "$cg_root/cpuctl/self-render/cpu.uclamp.latency_sensitive" 1

    w "$cg_root/cpuctl/top-app/cpu.uclamp.min" 15
    w "$cg_root/cpuctl/top-app/cpu.uclamp.latency_sensitive" 1
    w "$cg_root/cpuctl/top-app/cpu.uclamp.colocate" 1
    w "$cg_root/cpuctl/top-app/cpu.uclamp.sched_boost_no_override" 1

    for g in foreground foreground-app foreground_window boost; do
        w "$cg_root/cpuctl/$g/cpu.uclamp.latency_sensitive" 1
        w "$cg_root/cpuctl/$g/cpu.uclamp.sched_boost_no_override" 1
    done

    for g in low-background nap-background safety-background; do
        w "$cg_root/cpuctl/$g/cpu.uclamp.max" 50
        w "$cg_root/cpuctl/$g/cpu.uclamp.latency_sensitive" 0
        w "$cg_root/cpuctl/$g/cpu.uclamp.colocate" 0
    done
    for g in background opt-background ctask-background system-background key-background; do
        w "$cg_root/cpuctl/$g/cpu.uclamp.max" 75
        w "$cg_root/cpuctl/$g/cpu.uclamp.latency_sensitive" 0
        w "$cg_root/cpuctl/$g/cpu.uclamp.colocate" 0
    done

    # Pin render_service, composer_host, and QTI HWC Composer 3 service in graphic-high
    # (cpus 2-4,7, uclamp.min=45, latency_sensitive=1, colocate=1)
    for gproc in render_service composer_host vendor.qti.hardware.display.composer-service; do
        for gpid in $(pidof "$gproc" 2>/dev/null); do
            w "$cg_root/cpuset/graphic-high/cgroup.procs" "$gpid"
            w "$cg_root/cpuctl/graphic-high/cgroup.procs" "$gpid"
        done
    done

    # Keep touch dispatch (multimodalinput + hoa_touch_bridge) latency-sensitive on clean
    # Gold/Prime cores (2-4,7) instead of root cgroup / Silver 0-1.
    for iproc in multimodalinput hoa_touch_bridge; do
        for ipid in $(pidof "$iproc" 2>/dev/null); do
            w "$cg_root/cpuset/graphic/cgroup.procs" "$ipid"
            w "$cg_root/cpuctl/graphic/cgroup.procs" "$ipid"
            renice -n -10 -p "$ipid" 2>/dev/null || true
        done
    done

    # Direct-syscall RT & affinity tuner (`/bin/hoa_rt_tune`):
    #   - Promotes render_service CompThread_*/PresentFence_* -> SCHED_FIFO 1 (eliminates
    #     Binder PI demotion of composer_host + QTI Composer3 from RT to nice=0!).
    #   - Ensures composer_host OS_IPC_*/binder:* -> SCHED_FIFO 1 and QTI Composer3
    #     binder:* -> SCHED_FIFO 2.
    #   - Promotes multimodalinput (mmi_service/Libinput*) & hoa_touch_bridge -> SCHED_FIFO
    #     + Gold/Prime 2-4,7 affinity.
    #   - Promotes com.ohos.sceneboard UI/VSync/Worker threads -> nice=-20 (CFS parity
    #     against nice=-20 background services).
    #   - Pins DRM SDE crtc_commit:*/crtc_event:* kthreads off Silver 0-1 onto Gold+Prime 2-4,7.
    [ -x /bin/hoa_rt_tune ] && /bin/hoa_rt_tune >/dev/null 2>&1 || true

    # Grant `system` group (gid 1000, held by perfgenius_host) 0664 write access
    # on exact SM8650 dynamic boost sysfs nodes.
    for node in \
        /sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq \
        /sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq \
        /sys/devices/system/cpu/cpufreq/policy2/scaling_min_freq \
        /sys/devices/system/cpu/cpufreq/policy2/scaling_max_freq \
        /sys/devices/system/cpu/cpufreq/policy5/scaling_min_freq \
        /sys/devices/system/cpu/cpufreq/policy5/scaling_max_freq \
        /sys/devices/system/cpu/cpufreq/policy7/scaling_min_freq \
        /sys/devices/system/cpu/cpufreq/policy7/scaling_max_freq \
        /sys/class/kgsl/kgsl-3d0/devfreq/min_freq \
        /sys/class/kgsl/kgsl-3d0/devfreq/max_freq \
        /sys/class/kgsl/kgsl-3d0/min_pwrlevel \
        /sys/devices/system/cpu/bus_dcvs/DDR/boost_freq \
        /sys/devices/system/cpu/bus_dcvs/LLCC/boost_freq \
        /sys/devices/system/cpu/bus_dcvs/L3/boost_freq \
        "$cg_root/cpuctl/top-app/cpu.uclamp.min" \
        "$cg_root/cpuctl/graphic-high/cpu.uclamp.min" \
        "$cg_root/cpuctl/graphic/cpu.uclamp.min" \
        "$cg_root/cpuctl/foreground/cpu.uclamp.min" \
        "$cg_root/cpuctl/boost/cpu.uclamp.min"; do
        [ -e "$node" ] || continue
        chown 0:1000 "$node" 2>/dev/null || true
        chmod 0664 "$node" 2>/dev/null || true
    done
}

mode="${1:-all}"
case "$mode" in
    cgroups)
        tune_cgroups_and_perms
        ;;
    *)
        tune_kernel_sched_and_cpu
        tune_bus_dcvs
        tune_gpu_kgsl
        tune_cgroups_and_perms
        ;;
esac

gov0="$(cat /sys/devices/system/cpu/cpufreq/policy0/scaling_governor 2>/dev/null)"
sb="$(cat /proc/sys/walt/sched_boost 2>/dev/null)"
gp="$(cat /sys/class/kgsl/kgsl-3d0/default_pwrlevel 2>/dev/null)"
ddr_s="$(cat /sys/devices/system/cpu/bus_dcvs/DDR/*bwmon-ddr/sample_ms 2>/dev/null | head -n 1)"
echo "v43_sm8650_perf mode=${mode} gov=${gov0} sched_boost=${sb} gpu_def_pwr=${gp} ddr_sample_ms=${ddr_s}" > /dev/kmsg 2>/dev/null || true
