#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# init-waffle-chainload.sh — OnePlus 12 (SM8650 / waffle / pineapple)
# unattended remote-debug & self-recovering PID 1 chainload /init.
#
# Layered on Eclipse Oniro's hybris_generic/launcher/init-chainload.sh with
# OnePlus 12 SM8650 specifics and zero-human-intervention recovery:
#   - Stage 0: mounts proc/sys/devtmpfs/devpts/configfs/pstore, sets panic=5,
#              logs breadcrumbs to /dev/pmsg0 (pstore-ramoops), and immediately
#              arms /bin/hoa_watchdog (default 180s -> Stock Android fallback).
#   - Stage 1: loads stock vendor_boot first-stage .ko modules (qcom-pon,
#              reboot-mode, qcom-reboot-reason, ufs_qcom, dwc3-msm + USB PHYs),
#              brings up a macOS-native Composite USB Debug Gadget on
#              a600000.dwc3 (CDC-ACM /dev/ttyGS0 + CDC-ECM 172.16.42.1/24 +
#              optional FunctionFS /dev/usb-ffs/hdc), and launches pre-chroot
#              /bin/hoa_debugd BEFORE mounting super or starting OHOS init.
#   - Stage 2: honors `hoa.mode=debug_only` (safe Day-1 hardware/KMI/GPU probe
#              mode without booting OHOS PID 1) vs `hoa.mode=ohos` (full PID 1
#              chainload with OnePlus 12 RO firmware mounts + selective
#              /vendor/lib64/{hw,egl} bind).

export PATH="/bin:/sbin:/usr/bin:/usr/sbin"

HYBRIS_DEVICE="waffle"
HOA_RUN_DIR="/run/hoa_debug"
HOA_USB_IP="172.16.42.1"
HOA_USB_NETMASK="255.255.255.0"
HOA_DEBUG_PORT="5556"
HOA_UDC_PREFERRED="a600000.dwc3"
HOA_DEBUGD_PID=""

pmsg() {
    echo "[waffle-init] $1" > /dev/kmsg 2>/dev/null || true
    echo "[waffle-init] $1" > /dev/pmsg0 2>/dev/null || true
    if [ -d "$HOA_RUN_DIR" ]; then
        echo "[waffle-init] $1" >> "${HOA_RUN_DIR}/boot.log" 2>/dev/null || true
    fi
}

cmdline_param() {
    key="$1"
    def="$2"
    val=$(sed -n "s/.*[[:space:]]${key}=\([^[:space:]]*\).*/\1/p; s/^${key}=\([^[:space:]]*\).*/\1/p" /proc/cmdline 2>/dev/null | tail -n 1)
    if [ -n "$val" ]; then
        echo "$val"
    else
        echo "$def"
    fi
}

# ---------------------------------------------------------------------------
# Stage 0: Core virtual filesystems, pstore breadcrumbs, panic=5, watchdog
# ---------------------------------------------------------------------------
for d in /dev /dev/pts /proc /sys /tmp /run "$HOA_RUN_DIR" /root /mnt; do
    [ -d "$d" ] || mkdir -p "$d"
done

mount -t proc     -o nodev,noexec,nosuid proc     /proc     2>/dev/null || true
mount -t sysfs    -o nodev,noexec,nosuid sysfs    /sys      2>/dev/null || true
mount -t devtmpfs -o nosuid,mode=0755    devtmpfs /dev      2>/dev/null || true
mkdir -p /dev/pts /sys/kernel/config /sys/fs/pstore /run/hoa_debug
mount -t devpts   -o mode=0620           devpts   /dev/pts  2>/dev/null || true
mount -t configfs none                   /sys/kernel/config 2>/dev/null || true
mount -t pstore   pstore                 /sys/fs/pstore     2>/dev/null || true
mount -t tmpfs    -o mode=0755,size=16M  tmpfs    "$HOA_RUN_DIR" 2>/dev/null || true

exec > /dev/kmsg 2>&1
pmsg "stage=0 starting waffle unattended chainload"

# Auto-reboot 5s after any kernel panic so pstore flushes and RAM-booted device
# automatically returns to Stock Android 16 (ADB + Root) without human touch.
echo 5 > /proc/sys/kernel/panic 2>/dev/null || true
echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true

HOA_MODE="$(cmdline_param hoa.mode debug_only)"
HOA_TIMER="$(cmdline_param hoa.bringup_timer 180)"
HOA_WD_TARGET="$(cmdline_param hoa.watchdog_target android)"
# Default blacklist includes real OnePlus 12 OPLUS watchdogs discovered in Step P2-0/P2-2A
# (oplus_bsp_dfr_pmic_watchdog / phoenix can otherwise force RAMDUMP/900E when Android init is absent!)
HOA_SKIP_MODS="$(cmdline_param hoa.skip_mods qcom_enhance_watchdog,oplus_bsp_dfr_init_watchdog,oplus_bsp_dfr_pmic_watchdog,oplus_bsp_dfr_phoenix)"

HOA_SLOT="$(sed -n 's/^androidboot\.slot_suffix = "\(_[ab]\)"$/\1/p' /proc/bootconfig 2>/dev/null | tail -n 1)"
[ -n "$HOA_SLOT" ] || HOA_SLOT="$(cmdline_param androidboot.slot_suffix _b)"

pmsg "cmdline mode=${HOA_MODE} slot=${HOA_SLOT} timer=${HOA_TIMER}s wd_target=${HOA_WD_TARGET} skip_mods=${HOA_SKIP_MODS}"

if [ -x /bin/hoa_watchdog ] && [ "$HOA_TIMER" != "0" ]; then
    /bin/hoa_watchdog --timer "$HOA_TIMER" --target "$HOA_WD_TARGET" --run-dir "$HOA_RUN_DIR" &
    pmsg "watchdog armed pid=$!"
fi

# ---------------------------------------------------------------------------
# Stage 1: Load OnePlus 12 first-stage .ko modules (UFS, PON reboot, USB DWC3)
# ---------------------------------------------------------------------------
load_one_mod() {
    m="$1"
    m_us="$(printf '%s' "$m" | tr '-' '_')"
    m_hy="$(printf '%s' "$m" | tr '_' '-')"
    for cand in \
        "/lib/modules/${m}.ko" \
        "/lib/modules/${m_us}.ko" \
        "/lib/modules/${m_hy}.ko" \
        "/first_stage_ramdisk/lib/modules/${m}.ko" \
        "/first_stage_ramdisk/lib/modules/${m_us}.ko" \
        "/first_stage_ramdisk/lib/modules/${m_hy}.ko" \
        "/lib/modules/$(uname -r)/${m}.ko"; do
        if [ -f "$cand" ] && insmod "$cand" 2>/dev/null; then
            return 0
        fi
    done
    if modprobe "$m" 2>/dev/null; then
        return 0
    fi
    return 1
}

load_first_stage_modules() {
    kver="$(uname -r)"
    if [ -d /lib/modules ] && [ ! -e "/lib/modules/$kver" ]; then
        mkdir -p "/tmp/kmods/$kver"
        cp -a /lib/modules/*.ko "/tmp/kmods/$kver/" 2>/dev/null || true
        cp -a /lib/modules/modules.* "/tmp/kmods/$kver/" 2>/dev/null || true
        ln -sf "/tmp/kmods/$kver" "/lib/modules/$kver" 2>/dev/null || true
    fi
    if [ -x /sbin/depmod ]; then
        /sbin/depmod -a 2>/dev/null || true
    fi

    loaded=0
    failed=0
    # 1. Load vendor_boot modules.load in exact topological dependency order first
    for listf in /lib/modules/modules.load "/lib/modules/$kver/modules.load" /first_stage_ramdisk/lib/modules/modules.load; do
        [ -f "$listf" ] || continue
        while IFS= read -r line; do
            case "$line" in ""|\#*) continue ;; esac
            mod="$(basename "$line" .ko)"
            mod_norm="$(printf '%s' "$mod" | tr '-' '_')"
            skip=0
            for blk in $(echo "$HOA_SKIP_MODS" | tr ',' ' '); do
                blk_norm="$(printf '%s' "$blk" | tr '-' '_')"
                [ "$mod_norm" = "$blk_norm" ] && skip=1
            done
            if [ "$skip" = "1" ]; then
                pmsg "skipping blacklisted module: $mod"
                continue
            fi
            if load_one_mod "$mod"; then
                loaded=$((loaded + 1))
            else
                failed=$((failed + 1))
                echo "FAIL $mod" >> "${HOA_RUN_DIR}/modules.log" 2>/dev/null || true
            fi
        done < "$listf"
        break
    done

    # 2. Immediately clear Qualcomm DLOAD cookie (qcom-dload-mode.ko is in vendor_boot!)
    #    and ensure Qualcomm PON reboot-mode + EUD + USB controller + UFS modules are loaded
    #    even if modules.load was absent or partially ordered.
    priority_mods="qcom-dload-mode eud pinctrl-spmi-gpio pinctrl-spmi-mpp msm_gpi i2c-msm-geni reboot-mode qcom-pon qcom-reboot-reason qcom_glink_smem pmic_glink ucsi_glink phy-msm-snps-eusb2 phy-msm-ssusb-qmp repeater-qti-pmic-eusb2 nb7vpq904m dwc3-msm phy-qcom-ufs phy-qcom-ufs-qmp-v4 phy-qcom-ufs-qmp-v4-pineapple ufs_qcom"
    for m in $priority_mods; do
        if load_one_mod "$m"; then
            loaded=$((loaded + 1))
        fi
    done

    pmsg "stage=1 loaded_modules=${loaded} failed_modules=${failed}"
    # Explicitly clear Qualcomm DLOAD cookie via sysfs so panics reboot cleanly instead of 900E
    if [ -w /sys/module/qcom_dload_mode/parameters/download_mode ]; then
        echo 0 > /sys/module/qcom_dload_mode/parameters/download_mode 2>/dev/null || true
    fi
    command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true
    # BusyBox mdev -s creates char nodes 0660 root:root; restore world-accessible
    # standard POSIX & OHOS char nodes so non-root services (samgr/hdf_devmgr/
    # param_watcher/storage_manager) can open /dev/urandom, /dev/null, /dev/ashmem!
    chmod 0666 /dev/null /dev/zero /dev/urandom /dev/random /dev/full /dev/ptmx /dev/ashmem /dev/access_token_id 2>/dev/null || true
    [ -e /dev/tty ] && chmod 0666 /dev/tty 2>/dev/null || true
    chmod 0622 /dev/kmsg 2>/dev/null || true
}

load_first_stage_modules

find_super_dev() {
    for cand in /dev/block/bootdevice/by-name/super /dev/block/by-name/super; do
        if [ -b "$cand" ]; then
            echo "$cand"
            return 0
        fi
    done
    for ue in /sys/block/sd*/sd*/uevent; do
        [ -f "$ue" ] || continue
        if grep -q '^PARTNAME=super$' "$ue" 2>/dev/null; then
            devn="$(sed -n 's/^DEVNAME=//p' "$ue" | head -n 1)"
            if [ -b "/dev/$devn" ]; then
                echo "/dev/$devn"
                return 0
            fi
        fi
    done
    return 1
}

# ---------------------------------------------------------------------------
# Stage 1a: Mount stock vendor_dlkm_<slot> READ-ONLY from super and load the
# exact 24-module OnePlus 12 (SM8650 / CPH2581) USB + PON dependency closure.
# Step P2-0 device recon proved dwc3-msm.ko, USB PHYs, qcom-pon.ko, and
# reboot-mode.ko live in vendor_dlkm (NOT vendor_boot)!
# ---------------------------------------------------------------------------
load_vendor_dlkm_usb_closure() {
    super_dev=""
    i=0
    while [ -z "$super_dev" ] && [ "$i" -lt 40 ]; do
        super_dev="$(find_super_dev)" || super_dev=""
        [ -n "$super_dev" ] || { sleep 0.25 2>/dev/null || sleep 1; i=$((i + 1)); }
    done

    if [ -z "$super_dev" ]; then
        pmsg "WARN: super block device not found for vendor_dlkm USB closure"
        return 1
    fi

    if [ -x /bin/hoa_dynparts ]; then
        /bin/hoa_dynparts "$super_dev" --slot "$HOA_SLOT" --only vendor_dlkm || {
            pmsg "WARN: hoa_dynparts failed mapping vendor_dlkm${HOA_SLOT}"
            return 1
        }
    else
        pmsg "WARN: /bin/hoa_dynparts missing"
        return 1
    fi

    mkdir -p /vendor_dlkm
    vdlkm_dev="/dev/mapper/vendor_dlkm${HOA_SLOT}"
    if ! mount -t erofs -o ro "$vdlkm_dev" /vendor_dlkm 2>/dev/null; then
        mount -o ro "$vdlkm_dev" /vendor_dlkm 2>/dev/null || {
            pmsg "WARN: mount RO $vdlkm_dev -> /vendor_dlkm failed"
            return 1
        }
    fi

    # Exact topological OnePlus 12 (SM8650 / CPH2581) DLOAD-clear + USB + PON closure:
    #   - qcom-dload-mode: immediately applies cmdline qcom_dload_mode.download_mode=0
    #   - eud: mandatory devlink supplier (88e0000.qcom,msm-eud) for a600000.ssusb!
    #   - pinctrl-spmi-{gpio,mpp} + msm_gpi + i2c-msm-geni: SPMI/I2C parents for eUSB2/redriver
    #   - 24-module USB + PON closure (NEVER loads oplus_bsp_dfr_pmic_watchdog / init_watchdog / phoenix!)
    dlkm_usb_closure="qcom-dload-mode eud pinctrl-spmi-gpio pinctrl-spmi-mpp msm_gpi i2c-msm-geni repeater repeater-qti-pmic-eusb2 redriver ufcs_class qmi_helpers qcom_smd qcom_glink qcom_glink_smem rproc_qcom_common pdr_interface pmic_glink oplus_bsp_fw_update panel_event_notifier oplus_chg_v2 ucsi_glink oplus_mm_kevent oplus_mm_kevent_fb wcd_usbss_i2c phy-msm-ssusb-qmp phy-msm-snps-eusb2 nb7vpq904m dwc3-msm reboot-mode qcom-pon"
    ok_cnt=0
    fail_cnt=0
    for m in $dlkm_usb_closure; do
        ko="/vendor_dlkm/lib/modules/${m}.ko"
        if [ -f "$ko" ]; then
            if insmod "$ko" 2>/dev/null; then
                ok_cnt=$((ok_cnt + 1))
            else
                fail_cnt=$((fail_cnt + 1))
                echo "DLKM_FAIL $m" >> "${HOA_RUN_DIR}/modules.log" 2>/dev/null || true
            fi
        fi
    done
    if [ -w /sys/module/qcom_dload_mode/parameters/download_mode ]; then
        echo 0 > /sys/module/qcom_dload_mode/parameters/download_mode 2>/dev/null || true
    fi
    dload_now="$(cat /sys/module/qcom_dload_mode/parameters/download_mode 2>/dev/null || echo na)"
    pmsg "stage=1a vendor_dlkm=${vdlkm_dev} usb_pon_loaded=${ok_cnt} failed=${fail_cnt} dload_mode=${dload_now}"
    return 0
}

load_vendor_dlkm_usb_closure

# ---------------------------------------------------------------------------
# Stage 1b: Bring up macOS-native Composite USB Debug Gadget on a600000.dwc3
#   - Function 1: acm.gs0   -> /dev/ttyGS0  (macOS native /dev/cu.usbmodem*)
#   - Function 2: ecm.usb0  -> usb0 172.16.42.1/24 (macOS native CDC-ECM!)
#   - Function 3 (ohos mode): ffs.hdc -> /dev/usb-ffs/hdc (OHOS hdcd)
# ---------------------------------------------------------------------------
force_usb_peripheral_role() {
    # Without ADSP firmware loaded, ucsi_glink never sends a Type-C role event so
    # a600000.ssusb stays in cur_role:NONE (low-power mode) until forced to peripheral!
    if [ -w /sys/devices/platform/soc/a600000.ssusb/mode ]; then
        echo peripheral > /sys/devices/platform/soc/a600000.ssusb/mode 2>/dev/null || true
    fi
    for rsw in \
        /sys/class/usb_role/a600000.ssusb-role-switch/role \
        /sys/class/usb_role/a600000.dwc3-role-switch/role; do
        if [ -w "$rsw" ]; then
            echo device > "$rsw" 2>/dev/null || true
        fi
    done
}

setup_usb_debug_gadget() {
    G="/sys/kernel/config/usb_gadget/hoa_dbg"
    [ -d /sys/kernel/config/usb_gadget ] || { pmsg "usb_gadget configfs missing"; return 1; }

    # Kick a600000.ssusb out of low-power NONE role before polling /sys/class/udc
    force_usb_peripheral_role

    udc=""
    i=0
    while [ -z "$udc" ] && [ "$i" -lt 40 ]; do
        if [ -e "/sys/class/udc/$HOA_UDC_PREFERRED" ]; then
            udc="$HOA_UDC_PREFERRED"
        else
            udc="$(ls /sys/class/udc 2>/dev/null | head -n 1)"
        fi
        if [ -z "$udc" ]; then
            [ $((i % 4)) -eq 0 ] && force_usb_peripheral_role
            sleep 0.25 2>/dev/null || sleep 1
            i=$((i + 1))
        fi
    done
    if [ -z "$udc" ]; then
        pmsg "ERROR: no UDC found under /sys/class/udc (ssusb_mode=$(cat /sys/devices/platform/soc/a600000.ssusb/mode 2>/dev/null || echo na))"
        return 1
    fi

    # Detach any pre-existing gadget bound to this UDC
    for old in /sys/kernel/config/usb_gadget/*; do
        [ -f "$old/UDC" ] && echo "" > "$old/UDC" 2>/dev/null || true
    done

    mkdir -p "$G/strings/0x409" "$G/configs/c.1/strings/0x409"
    # Linux Foundation Multifunction Composite Gadget VID/PID (avoids host adb grabbing)
    echo 0x1d6b > "$G/idVendor"
    echo 0x0104 > "$G/idProduct"
    echo 0x0200 > "$G/bcdUSB"
    echo 0xEF   > "$G/bDeviceClass"
    echo 0x02   > "$G/bDeviceSubClass"
    echo 0x01   > "$G/bDeviceProtocol"

    serial="$(cmdline_param androidboot.serialno WAFFLEDBG001)"
    echo "$serial"                 > "$G/strings/0x409/serialnumber"
    echo "HarmonyOnAndroid"        > "$G/strings/0x409/manufacturer"
    echo "OnePlus12-SM8650-Debug"  > "$G/strings/0x409/product"
    echo "ACM+ECM Debug Composite" > "$G/configs/c.1/strings/0x409/configuration"
    echo 500                       > "$G/configs/c.1/MaxPower"

    # CDC-ACM serial (macOS native /dev/cu.usbmodem*)
    if mkdir -p "$G/functions/acm.gs0" 2>/dev/null; then
        ln -sf "$G/functions/acm.gs0" "$G/configs/c.1/acm.gs0"
    fi

    # CDC-ECM Ethernet (macOS native USB Ethernet — no HoRNDIS needed!)
    if mkdir -p "$G/functions/ecm.usb0" 2>/dev/null; then
        echo "02:48:4f:41:12:01" > "$G/functions/ecm.usb0/dev_addr"  2>/dev/null || true
        echo "02:48:4f:41:12:02" > "$G/functions/ecm.usb0/host_addr" 2>/dev/null || true
        ln -sf "$G/functions/ecm.usb0" "$G/configs/c.1/ecm.usb0"
    fi

    # Optional FunctionFS endpoint for OHOS hdcd ONLY when explicitly requested
    # via `hoa.ffs_hdc=1`. Linking ffs.hdc into the active gadget BEFORE hdcd
    # opens /dev/usb-ffs/hdc/ep0 blocks UDC bind (-ENODEV / pull-up stall) and
    # would break our pre-chroot ACM+ECM hoa_debugd link during early bring-up!
    if [ "$(cmdline_param hoa.ffs_hdc 0)" = "1" ] && mkdir -p "$G/functions/ffs.hdc" 2>/dev/null; then
        mkdir -p /dev/usb-ffs/hdc
        mount -t functionfs hdc /dev/usb-ffs/hdc 2>/dev/null || true
        ln -sf "$G/functions/ffs.hdc" "$G/configs/c.1/ffs.hdc"
    fi

    echo "$udc" > "$G/UDC" 2>/dev/null || { pmsg "ERROR: failed binding UDC=$udc"; return 1; }
    # Re-assert peripheral role AFTER UDC bind so DWC3 exits LPM and connects D+ pull-up
    force_usb_peripheral_role
    command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true
    chmod 0666 /dev/null /dev/zero /dev/urandom /dev/random /dev/full /dev/ptmx /dev/ashmem /dev/access_token_id 2>/dev/null || true
    [ -e /dev/tty ] && chmod 0666 /dev/tty 2>/dev/null || true
    chmod 0622 /dev/kmsg 2>/dev/null || true

    # Configure static IP on usb0 for deterministic Mac access (172.16.42.1/24)
    if command -v ip >/dev/null 2>&1; then
        ip link set lo up 2>/dev/null || true
        ip addr flush dev usb0 2>/dev/null || true
        ip addr add "${HOA_USB_IP}/24" dev usb0 2>/dev/null || true
        ip link set usb0 up 2>/dev/null || true
    elif command -v ifconfig >/dev/null 2>&1; then
        ifconfig lo 127.0.0.1 up 2>/dev/null || true
        ifconfig usb0 "$HOA_USB_IP" netmask "$HOA_USB_NETMASK" up 2>/dev/null || true
    fi
    ssusb_mode="$(cat /sys/devices/platform/soc/a600000.ssusb/mode 2>/dev/null || echo na)"
    tty_ok="$(test -c /dev/ttyGS0 && echo yes || echo no)"
    pmsg "stage=1b usb_gadget_bound udc=${udc} ssusb_mode=${ssusb_mode} ttyGS0=${tty_ok} ip=${HOA_USB_IP}:${HOA_DEBUG_PORT}"
    return 0
}

setup_usb_debug_gadget

start_debugd() {
    if [ -x /bin/hoa_debugd ]; then
        /bin/hoa_debugd --bind :: --port "$HOA_DEBUG_PORT" --tty /dev/ttyGS0 --run-dir "$HOA_RUN_DIR" &
        HOA_DEBUGD_PID="$!"
        pmsg "hoa_debugd started pid=${HOA_DEBUGD_PID}"
    fi
}

# Launch pre-chroot unkillable hoa_debugd BEFORE super/OHOS init
start_debugd

rescue_loop() {
    pmsg "RESCUE_HOLD reason=$1 (hoa_debugd + hoa_watchdog remain active)"
    echo "rescue:$1" > "${HOA_RUN_DIR}/stage" 2>/dev/null || true
    while true; do
        if [ -n "$HOA_DEBUGD_PID" ] && ! kill -0 "$HOA_DEBUGD_PID" 2>/dev/null; then
            pmsg "hoa_debugd exited unexpectedly; respawning"
            start_debugd
        fi
        sleep 5
    done
}

# ---------------------------------------------------------------------------
# Day-1 Safe Hardware Probe Mode (`hoa.mode=debug_only`)
# Stays in initramfs with live USB ACM/ECM hoa_debugd + watchdog so Mac host
# can inspect kmods, /dev/kgsl-3d0, /dev/dri, super, pstore, and test clean
# remote reboot_bootloader / reboot_android before booting OHOS PID 1.
# ---------------------------------------------------------------------------
if [ "$HOA_MODE" = "debug_only" ]; then
    pmsg "stage=1c entering debug_only hold mode (remote_ctrl.py ready)"
    rescue_loop "debug_only"
fi

# ---------------------------------------------------------------------------
# Stage 2-6: Full OHOS PID 1 Chainload (`hoa.mode=ohos`)
# Follows Oniro Pixel 6a / Plinius safe slot-preserving model:
#   - Stock vendor, odm, vendor_dlkm, system_dlkm, modem, dsp, bt_firmware RO
#   - Selective bind ONLY /android/vendor/lib64/{hw,egl} -> /root/vendor/lib64/
#   - Copy-not-factory NV loop images handled by androidd
#   - hoa_watchdog & hoa_debugd remain alive outside /root chroot!
# ---------------------------------------------------------------------------
slot="$HOA_SLOT"
pmsg "stage=2 ohos chainload slot=${slot}"

if [ -x /bin/hoa_dynparts ]; then
    super_dev="$(find_super_dev)" || rescue_loop "super_not_found"
    /bin/hoa_dynparts "$super_dev" --slot "$slot" --rw ohos_data || rescue_loop "dynparts_failed"
elif [ -x /sbin/parse-android-dynparts ]; then
    super_dev="$(find_super_dev)" || rescue_loop "super_not_found"
    /sbin/parse-android-dynparts "$super_dev" || rescue_loop "dynparts_failed"
    command -v dmsetup >/dev/null 2>&1 && dmsetup mknodes 2>/dev/null || true
else
    rescue_loop "dynparts_tool_missing"
fi

mount_ro_opt() {
    src="$1"; dst="$2"; opts="$3"
    [ -e "$src" ] || return 1
    mkdir -p "$dst" 2>/dev/null || true
    mount -t ext4  -o "ro${opts:+,$opts}" "$src" "$dst" 2>/dev/null && return 0
    mount -t erofs -o "ro${opts:+,$opts}" "$src" "$dst" 2>/dev/null && return 0
    mount -t vfat  -o "ro${opts:+,$opts}" "$src" "$dst" 2>/dev/null && return 0
    mount -o "ro${opts:+,$opts}" "$src" "$dst" 2>/dev/null
}

mount_ro_opt "/dev/mapper/ohos_system${slot}" /root ""                  || rescue_loop "mount_ohos_system"
mount_ro_opt "/dev/mapper/ohos_vendor${slot}" /root/vendor ""           || rescue_loop "mount_ohos_vendor"
mount_ro_opt "/dev/mapper/sys_prod${slot}"    /root/sys_prod ""         || true
mount_ro_opt "/dev/mapper/chip_prod${slot}"   /root/chip_prod ""        || true

# Dedicated dual-boot OHOS /data partition (keeps Android 16 466 GiB encrypted userdata 100% untouched!)
if [ -b "/dev/mapper/ohos_data${slot}" ]; then
    mkdir -p /root/data 2>/dev/null || true
    mount -t ext4 -o rw,nosuid,nodev,noatime "/dev/mapper/ohos_data${slot}" /root/data 2>/dev/null \
        && pmsg "stage=3 mounted dual-boot /root/data from ohos_data${slot}" \
        || pmsg "WARN: mount RW ohos_data${slot} -> /root/data failed"
fi

# Minimal Halium Android HAL container + untouched stock OnePlus 12 vendor/odm/firmware
mount_ro_opt "/dev/mapper/halium_system${slot}" /root/android ""                || rescue_loop "mount_halium_system"
mount_ro_opt "/dev/mapper/vendor${slot}"        /root/android/vendor ""         || rescue_loop "mount_stock_vendor"
mount_ro_opt "/dev/mapper/odm${slot}"           /root/android/odm ""            || true
mount_ro_opt "/dev/mapper/vendor_dlkm${slot}"   /root/android/vendor_dlkm ""    || true
mount_ro_opt "/dev/mapper/system_dlkm${slot}"   /root/android/system_dlkm ""    || true
mount_ro_opt "/dev/mapper/halium_apex${slot}"   /root/apex ""                   || true

# OnePlus 12 (SM8650): mount stock my_product RO into Halium so QTI/OPLUS
# display composer finds /my_product/vendor/etc/display_apollo_list_*.xml!
if [ -b "/dev/mapper/my_product${slot}" ]; then
    if [ ! -d /root/android/my_product ] && mount -o remount,rw /root/android 2>/dev/null; then
        mkdir -p /root/android/my_product 2>/dev/null || true
        chmod 0755 /root/android/my_product 2>/dev/null || true
        mount -o remount,ro /root/android 2>/dev/null || true
    fi
    if [ -d /root/android/my_product ]; then
        mount_ro_opt "/dev/mapper/my_product${slot}" /root/android/my_product "" \
            && pmsg "stage=3b mounted stock my_product${slot} RO -> /root/android/my_product" \
            || pmsg "WARN: mount RO my_product${slot} failed"
    fi
fi

# OnePlus 12 SM8650 mandatory read-only firmware partitions (Adreno/ADSP/Wi-Fi/BT)
for fwspec in "modem${slot}:/root/android/vendor/firmware_mnt:vfat:ro,shortname=lower" \
              "dsp${slot}:/root/android/vendor/dsp:ext4:ro,nosuid,nodev" \
              "bluetooth${slot}:/root/android/vendor/bt_firmware:vfat:ro,shortname=lower"; do
    fwp="${fwspec%%:*}"; rest="${fwspec#*:}"
    fwm="${rest%%:*}"; rest="${rest#*:}"
    fwt="${rest%%:*}"; fwo="${rest#*:}"
    fwdev=""
    for ue in /sys/class/block/*/uevent; do
        if grep -q "^PARTNAME=${fwp}$" "$ue" 2>/dev/null; then
            dn="$(sed -n 's/^DEVNAME=//p' "$ue" | head -n 1)"
            [ -b "/dev/$dn" ] && fwdev="/dev/$dn" && break
        fi
    done
    if [ -n "$fwdev" ]; then
        mkdir -p "$fwm" 2>/dev/null || true
        mount -t "$fwt" -o "$fwo" "$fwdev" "$fwm" 2>/dev/null \
            || pmsg "WARN: mount RO $fwp ($fwdev) -> $fwm failed"
    fi
done

# Selective bind ONLY hw/ and egl/ (NEVER full /vendor/lib64, preventing musl pollution)
if [ -d /root/vendor/lib64/hw ] && [ -d /root/android/vendor/lib64/hw ]; then
    mount --bind /root/android/vendor/lib64/hw  /root/vendor/lib64/hw  2>/dev/null || true
fi
if [ -d /root/vendor/lib64/egl ] && [ -d /root/android/vendor/lib64/egl ]; then
    mount --bind /root/android/vendor/lib64/egl /root/vendor/lib64/egl 2>/dev/null || true
fi

# Stage 4: Pre-populate /dev/disk/by-partlabel (deliberately OMIT userdata in dual-boot mode so
# Android's 466 GiB encrypted userdata can never be touched by OHOS!)
mkdir -p /dev/disk/by-partlabel 2>/dev/null || true
for ue in /sys/class/block/*/uevent; do
    pn="$(sed -n 's/^PARTNAME=//p' "$ue" | head -n 1)"
    dn="$(sed -n 's/^DEVNAME=//p' "$ue" | head -n 1)"
    [ -n "$pn" ] && [ -n "$dn" ] || continue
    [ "$pn" = "userdata" ] && continue
    ln -sf "/dev/$dn" "/dev/disk/by-partlabel/$pn" 2>/dev/null || true
done

# Stage 4b: Pre-mount OHOS required tmpfs (/mnt slave, /mnt/data shared, /storage) + stash kmodules
mount -t tmpfs -o nosuid,mode=0755 tmpfs /root/mnt 2>/dev/null || true
mount --make-slave /root/mnt 2>/dev/null || true
mkdir -p /root/mnt/data /root/mnt/kmodules 2>/dev/null || true
mount -t tmpfs -o nosuid,mode=0755 tmpfs /root/mnt/data 2>/dev/null || true
mount --make-shared /root/mnt/data 2>/dev/null || true
mount -t tmpfs -o nosuid,noexec,nodev,mode=0755 tmpfs /root/storage 2>/dev/null || true
cp -a /lib/modules/. /root/mnt/kmodules/ 2>/dev/null || true

# Strip built-in kernel modules from Halium vendor_dlkm modules.dep (upstream Oniro ansuz fix)
DLKM_DEP=/root/android/vendor_dlkm/lib/modules/modules.dep
DLKM_SED=/root/mnt/.halium-modules.dep.sed
if [ -f "$DLKM_DEP" ]; then
    : > "$DLKM_SED"
    for m in /sys/module/*; do
        [ -e "$m/initstate" ] && continue
        mn="${m##*/}"
        malt="$(printf '%s' "$mn" | tr '_' '-')"
        for ko in "$mn" "$malt"; do
            if [ -f "/root/android/system_dlkm/lib/modules/${ko}.ko" ] || [ -f "/root/android/vendor_dlkm/lib/modules/${ko}.ko" ]; then
                echo "s@ [^ ]*/${ko}\\.ko@@g" >> "$DLKM_SED"
            fi
        done
    done
    if [ -s "$DLKM_SED" ]; then
        sed -f "$DLKM_SED" "$DLKM_DEP" > /root/mnt/.halium-modules.dep 2>/dev/null \
            && mount --bind /root/mnt/.halium-modules.dep "$DLKM_DEP" 2>/dev/null || true
    fi
fi

# OnePlus 12 (SM8650) anti-900E Halium guard: Halium's init.qti.kernel.rc runs
# vendor.modprobe over /vendor_dlkm/lib/modules/modules.load. Mask leaf OPLUS
# DFR/watchdog/binder-hook/freezer modules AND qcom_ramdump.ko (which prevents
# unconfigured qcom_q6v5_pas modem/ADSP subsystem-restart from panicking the
# SoC into 900E at t~60s), while KEEPING oplus_chg_v2.ko unmasked because
# msm_drm.ko (SM8650 1440x3168 OLED display!) depends on it via dwc3-msm.ko!
DLKM_LOAD=/root/android/vendor_dlkm/lib/modules/modules.load
BAD_MOD_RE='(^|/)(oplus_bsp_dfr_|oplus_binder_strategy|oplus_sys_hans|oplus_network_|oplus_bsp_kswapd_opt|oplus_bsp_proactive_compact|oplus_bsp_dynamic_readahead|oplus_bsp_ist_down|oplus_freqqos_monitor|qcom_enhance_watchdog|qcom_wdt_core|gh_virt_wdt|mtk_wdt|core_hang_detect|hung_task_enh|gh_panic_notifier|qcom_ramdump|dmesg_dumper|qcom-dload-mode|qcom_dload_mode)'
if [ -f "$DLKM_LOAD" ]; then
    grep -vE "$BAD_MOD_RE" "$DLKM_LOAD" > /root/mnt/.halium-modules.load 2>/dev/null \
        && mount -o bind,ro /root/mnt/.halium-modules.load "$DLKM_LOAD" 2>/dev/null \
        && pmsg "stage=4c masked leaf oplus_bsp_dfr/watchdog/qcom_ramdump entries in Halium modules.load" \
        || true
fi
: > /root/mnt/.empty_stub
for bad_ko in \
    /root/android/vendor_dlkm/lib/modules/oplus_bsp_dfr_*.ko \
    /root/android/vendor_dlkm/lib/modules/oplus_network_*.ko \
    /root/android/vendor_dlkm/lib/modules/oplus_binder_strategy.ko \
    /root/android/vendor_dlkm/lib/modules/oplus_sys_hans.ko \
    /root/android/vendor_dlkm/lib/modules/oplus_bsp_kswapd_opt.ko \
    /root/android/vendor_dlkm/lib/modules/oplus_bsp_proactive_compact.ko \
    /root/android/vendor_dlkm/lib/modules/oplus_bsp_dynamic_readahead.ko \
    /root/android/vendor_dlkm/lib/modules/oplus_bsp_ist_down.ko \
    /root/android/vendor_dlkm/lib/modules/oplus_freqqos_monitor.ko \
    /root/android/vendor_dlkm/lib/modules/qcom_enhance_watchdog.ko \
    /root/android/vendor_dlkm/lib/modules/qcom-dload-mode.ko \
    /root/android/vendor_dlkm/lib/modules/qcom_wdt_core.ko \
    /root/android/vendor_dlkm/lib/modules/gh_virt_wdt.ko \
    /root/android/vendor_dlkm/lib/modules/mtk_wdt.ko \
    /root/android/vendor_dlkm/lib/modules/core_hang_detect.ko \
    /root/android/vendor_dlkm/lib/modules/hung_task_enh.ko \
    /root/android/vendor_dlkm/lib/modules/gh_panic_notifier.ko \
    /root/android/vendor_dlkm/lib/modules/qcom_ramdump.ko \
    /root/android/vendor_dlkm/lib/modules/dmesg_dumper.ko; do
    [ -f "$bad_ko" ] && mount -o bind,ro /root/mnt/.empty_stub "$bad_ko" 2>/dev/null || true
done

# Protect pre-chroot hoa_dbg USB gadget (a600000.dwc3) from Halium init.qcom.usb.rc
# AND (when hoa.keep_debug_usb=1, default) from OHOS init.waffle.usb.cfg / init.usb.configfs.cfg
printf '# Masked by hoa_init so Halium does not hijack a600000.dwc3 from hoa_debugd\n' > /root/mnt/.masked_usb.rc
for usb_rc in \
    /root/android/vendor/etc/init/hw/init.qcom.usb.rc \
    /root/android/vendor/etc/init/android.hardware.usb-service.qti.rc; do
    [ -f "$usb_rc" ] && mount -o bind,ro /root/mnt/.masked_usb.rc "$usb_rc" 2>/dev/null || true
done
if [ "$(cmdline_param hoa.keep_debug_usb 1)" = "1" ]; then
    printf '{"jobs":[{"name":"init","cmds":["setparam sys.usb.configfs 0","setparam persist.hdc.mode.tcp enable","setparam persist.hdc.port 8712"]}]}\n' > /root/mnt/.ohos_usb_keepdbg.cfg
    for ousb in /root/vendor/etc/init.waffle.usb.cfg /root/vendor/etc/init/init.usb.configfs.cfg; do
        [ -f "$ousb" ] && mount -o bind,ro /root/mnt/.ohos_usb_keepdbg.cfg "$ousb" 2>/dev/null || true
    done
    # Keep usb0 link UP (with both 172.16.42.1/24 and link-local 169.254.133.1/16
    # for direct macOS CDC-ECM hdcd access), graphics/backlight/input nodes
    # accessible, and MDSS idle_power_collapse disabled (prevents 54 ms GDSC stall
    # at 120 Hz on BOE AA545).
    ( while true; do
        ip link set usb0 up 2>/dev/null || true
        ip addr replace 169.254.133.1/16 dev usb0 2>/dev/null || true
        chmod 0666 /dev/dri/* /dev/kgsl-3d0 /dev/smcinvoke /dev/qseecom /dev/dma_heap/* /dev/input/event* /dev/uinput /sys/class/backlight/*/brightness 2>/dev/null || true
        for ipc in /sys/kernel/debug/dri/0/encoder*/idle_power_collapse; do
            [ -w "$ipc" ] && echo N > "$ipc" 2>/dev/null || true
        done
        sleep 2
      done ) &
    pmsg "stage=4c2 keep_debug_usb=1 active (hoa_dbg protected + hdcd TCP:8712 enabled)"
fi

# Symlink /android -> /root/android in initramfs root so WAFFLE_FW_PATH resolves
# identically BOTH pre-chroot (Stage 4e display/GPU/touch module preload) AND
# post-chroot (OHOS PID 1 + Halium vendor.modprobe).
ln -sfn /root/android /android 2>/dev/null || true

# Fix SM8650 comma-separated firmware_class.path (include /android/odm/firmware for
# Pixelworks Iris 7 display processor pxlw_i7_panel_*.fw + iris7.fw + tfa98xx.cnt!)
# AND export Adreno 750 LIBEGL / LIBGLESV2 / LIBGLESV1 / HYBRIS_LD_LIBRARY_PATH
# in init.waffle.cfg pre-init (libhybris reads getenv("LIBEGL"), NOT ohos.hybris.libegl!).
WAFFLE_FW_PATH="/android/odm/etc/wifi,/android/odm/firmware,/android/vendor/firmware_mnt/image,/android/vendor/firmware,/android/vendor/firmware_mnt/image/kiwi,/android/vendor/firmware/wlan/qca_cld/kiwi_v2,/android/vendor/etc/wifi"
WAFFLE_LIBEGL="/android/vendor/lib64/egl/libEGL_adreno.so"
WAFFLE_LIBGLESV2="/android/vendor/lib64/egl/libGLESv2_adreno.so"
WAFFLE_LIBGLESV1="/android/vendor/lib64/egl/libGLESv1_CM_adreno.so"
WAFFLE_HYBRIS_LD="/android/vendor/lib64:/android/vendor/lib64/egl:/android/vendor/lib64/hw:/android/system/lib64:/android/odm/lib64:/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64:/apex/com.android.runtime/lib64/bionic"
if [ -w /sys/module/firmware_class/parameters/path ]; then
    printf '%s' "$WAFFLE_FW_PATH" > /sys/module/firmware_class/parameters/path 2>/dev/null || true
fi
if [ -f /root/vendor/etc/init.waffle.cfg ]; then
    sed -e "s|/android/vendor/firmware_mnt/image:/android/vendor/firmware|${WAFFLE_FW_PATH}|g" \
        -e "s|\"setparam ohos.hybris.libegl /android/vendor/lib64/egl/libEGL_adreno.so\",|\"export LIBEGL ${WAFFLE_LIBEGL}\",\"export LIBGLESV2 ${WAFFLE_LIBGLESV2}\",\"export LIBGLESV1 ${WAFFLE_LIBGLESV1}\",\"export HYBRIS_EGLPLATFORM ohos\",\"export HYBRIS_LD_LIBRARY_PATH ${WAFFLE_HYBRIS_LD}\",\"setparam ohos.hybris.libegl ${WAFFLE_LIBEGL}\",\"setparam rosen.ui.first.enabled 0\",\"setparam rosen.ui.first.dirty.enabled 0\",\"setparam rosen.partialrender.enabled 0\",\"setparam rosen.uni.partialrender.enabled 0\",\"setparam rosen.cachedblurpartialrender.enabled 0\",\"setparam persist.sys.graphic.renderParallel 0\",\"setparam persist.sys.graphic.subtreeParallelEnable 0\",|g" \
        /root/vendor/etc/init.waffle.cfg > /root/mnt/.init.waffle.cfg 2>/dev/null \
        && mount -o bind,ro /root/mnt/.init.waffle.cfg /root/vendor/etc/init.waffle.cfg 2>/dev/null \
        && pmsg "stage=4d patched init.waffle.cfg (+/android/odm/etc/wifi +/android/odm/firmware +Adreno LIBEGL +RS anti-flicker)" \
        || true
fi

# Extract all kernel module parameters `<mod>.<k>=<v>` from /proc/cmdline (matching
# both '-' and '_' module name variants), matching Android libmodprobe behavior so
# BusyBox insmod forwards msm_drm.dsi_display0=... (real BOE AA545 1440x3168 OLED
# panel) and oplus_bsp_tp_custom.dsi_display0=... (Synaptics S3910 touchscreen!).
cmdline_mod_params() {
    mod_us="$(printf '%s' "$1" | tr '-' '_')"
    mod_hy="$(printf '%s' "$1" | tr '_' '-')"
    out=""
    for tok in $(cat /proc/cmdline 2>/dev/null); do
        case "$tok" in
            "${mod_us}."*=*)
                p="${tok#${mod_us}.}"
                out="${out:+$out }$p"
                ;;
            "${mod_hy}."*=*)
                p="${tok#${mod_hy}.}"
                out="${out:+$out }$p"
                ;;
        esac
    done
    printf '%s' "$out"
}

# Stage 4e: Pre-load OnePlus 12 (SM8650) Adreno 750 GPU (msm_kgsl), BOE OLED
# 1440x3168@120Hz + Iris 7 display (msm_drm), and Synaptics S3910 touch BEFORE
# OHOS PID 1 / androidd start! Forwards /proc/cmdline module params so msm_drm
# binds the real physical AA545 panel (not the dummy vtdr6130 fallback) and
# oplus_bsp_tp_custom forwards synaptics-s3910 to the touchscreen drivers.
preload_waffle_gfx_touch() {
    gfx_mods="coresight llcc-qcom msm_sysstats msm_hw_fence msm_performance msm_kgsl oplus_bsp_tp_notify msm_ext_display qseecom_proxy smcinvoke_dlkm fsa4480-i2c gh_mem_notifier msm-mmrm gh_irq_lend drm_display_helper hdcp_qseecom_dlkm altmode-glink sync_fence oplus_trackpoint_report msm_drm oplus_bsp_tp_custom oplus_bsp_tp_common oplus_bsp_tp_syna_common oplus_bsp_synaptics_tcm2 oplus_bsp_tp_tcm_S3910 oplus_hbp_core oplus_bsp_tp_hbp_syna_s3910"
    g_ok=0
    g_fail=0
    for m in $gfx_mods; do
        ko="/vendor_dlkm/lib/modules/${m}.ko"
        [ -f "$ko" ] || ko="/root/android/vendor_dlkm/lib/modules/${m}.ko"
        if [ -f "$ko" ]; then
            mparams="$(cmdline_mod_params "$m")"
            # shellcheck disable=SC2086
            if insmod "$ko" $mparams 2>/dev/null; then
                g_ok=$((g_ok + 1))
                [ -n "$mparams" ] && pmsg "stage=4e insmod ${m} with cmdline params (${mparams})"
            else
                g_fail=$((g_fail + 1))
                echo "GFX_FAIL $m" >> "${HOA_RUN_DIR}/modules.log" 2>/dev/null || true
            fi
        fi
    done
    gi=0
    while [ "$gi" -lt 20 ]; do
        [ -c /dev/dri/card0 ] && [ -c /dev/kgsl-3d0 ] && break
        sleep 0.25 2>/dev/null || sleep 1
        gi=$((gi + 1))
    done
    command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true
    chmod 0666 /dev/null /dev/zero /dev/urandom /dev/random /dev/full /dev/ptmx /dev/ashmem /dev/access_token_id 2>/dev/null || true
    [ -e /dev/tty ] && chmod 0666 /dev/tty 2>/dev/null || true
    chmod 0622 /dev/kmsg 2>/dev/null || true
    chmod 0666 /dev/dri/* /dev/kgsl-3d0 /dev/smcinvoke /dev/qseecom /dev/dma_heap/* /dev/input/event* /dev/uinput /sys/class/backlight/*/brightness 2>/dev/null || true
    # Disable MDSS idle_power_collapse on BOE AA545 120 Hz panel (eliminates 53.9 ms
    # sde_rsc_mode2_entry_v3 GDSC power-down rc=-16 stall on frame wake).
    mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true
    for ipc in /sys/kernel/debug/dri/0/encoder*/idle_power_collapse; do
        [ -w "$ipc" ] && echo N > "$ipc" 2>/dev/null || true
    done
    # Auto-launch Synaptics S3910 -> clean uinput 10-finger touch bridge before
    # OHOS multimodalinput enumerates /dev/input/event*.
    if [ -x /bin/hoa_touch_bridge ]; then
        /bin/hoa_touch_bridge </dev/null >/run/hoa_debug/touch_bridge.log 2>&1 &
        pmsg "stage=4e started /bin/hoa_touch_bridge pid=$!"
    fi
    c0="$(test -c /dev/dri/card0 && echo yes || echo no)"
    r128="$(test -c /dev/dri/renderD128 && echo yes || echo no)"
    kg="$(test -c /dev/kgsl-3d0 && echo yes || echo no)"
    bl="$(test -w /sys/class/backlight/panel0-backlight/brightness && echo yes || echo no)"
    pmsg "stage=4e preload_gfx_touch ok=${g_ok} fail=${g_fail} card0=${c0} renderD128=${r128} kgsl=${kg} bl=${bl}"
}

preload_waffle_gfx_touch

# Stage 5: Bind core virtual filesystems + selinuxfs into OHOS root (keep pre-chroot debugd alive)
mount -t selinuxfs selinuxfs /sys/fs/selinux 2>/dev/null || true
for vf in /proc /sys /dev; do
    mkdir -p "/root${vf}" 2>/dev/null || true
    mount --bind "$vf" "/root${vf}" 2>/dev/null || true
done
mkdir -p /root/sys/fs/selinux 2>/dev/null || true
mount -t selinuxfs selinuxfs /root/sys/fs/selinux 2>/dev/null || true

# Stage 5b: Shadow /root/proc/cmdline with ohos.boot.sn from bootconfig so OHOS derives UDID
if ! grep -q 'ohos.boot.sn=' /proc/cmdline 2>/dev/null; then
    oh_sn="$(sed -n 's/^androidboot\.serialno = "\(.*\)"$/\1/p' /proc/bootconfig 2>/dev/null | tail -n 1)"
    [ -n "$oh_sn" ] || oh_sn="WAFFLE0001"
    echo "ohos.boot.sn=${oh_sn} $(cat /proc/cmdline)" > /dev/.ohos-cmdline
    mount -o bind,ro /dev/.ohos-cmdline /root/proc/cmdline 2>/dev/null || true
fi

# Stage 5c: Dual-boot safety — shadow /root/vendor/etc/fstab.waffle RO without any
# userdata entry so OHOS mount_fstab_sp / fsck can NEVER touch Stock Android's
# 466 GiB dm-default-key encrypted userdata partition (/data is already mounted
# RW from /dev/mapper/ohos_data${slot} in Stage 3).
if [ -b "/dev/mapper/ohos_data${slot}" ] && [ -f /root/vendor/etc/fstab.waffle ]; then
    cat > /dev/.ohos-fstab.waffle <<'EOF'
# Runtime dual-boot fstab for OnePlus 12 (SM8650 / waffle):
# /data is pre-mounted RW from /dev/mapper/ohos_data_b; Android userdata is untouched.
/dev/block/platform/soc/1d84000.ufshc/by-name/misc                 /misc   none    none         wait,nofail
EOF
    mount -o bind,ro /dev/.ohos-fstab.waffle /root/vendor/etc/fstab.waffle 2>/dev/null \
        && pmsg "stage=5c shadowed fstab.waffle (dual-boot userdata protection active)" \
        || pmsg "WARN: failed to shadow fstab.waffle"
fi

[ -x /root/system/bin/init ] || rescue_loop "ohos_init_missing"

# Stage 5d (optional): Pre-exec hold window (`hoa.ohos_hold_s=<N>`) so macOS host
# can attach to pre-chroot hoa_debugd, stage override .z.so libraries into
# /root/data/local/tmp/hoa_overrides/, inspect Stage 0..5c mounts/dmesg, and either
# release immediately (`touch /run/hoa_debug/go_ohos`) or let the window expire.
HOA_OHOS_HOLD="$(cmdline_param hoa.ohos_hold_s 0)"
if [ "$HOA_OHOS_HOLD" != "0" ] && [ -n "$HOA_OHOS_HOLD" ]; then
    pmsg "stage=5d pre_exec_hold=${HOA_OHOS_HOLD}s (touch ${HOA_RUN_DIR}/go_ohos to exec immediately)"
    echo "pre_exec_hold" > "${HOA_RUN_DIR}/stage" 2>/dev/null || true
    hw=0
    while [ "$hw" -lt "$HOA_OHOS_HOLD" ]; do
        [ -e "${HOA_RUN_DIR}/go_ohos" ] && break
        sleep 1
        hw=$((hw + 1))
    done
    pmsg "stage=5d pre_exec_hold released after ${hw}s"
fi

# Stage 5e: Apply persistent daily-driver VDI/libhybris library overrides from
# /root/data/local/tmp/hoa_overrides/ BEFORE OHOS PID 1 spawns render_service,
# composer_host, vibrator_host, or audio_host (zero service restarts needed).
HOA_OVR="/root/data/local/tmp/hoa_overrides"
mkdir -p "$HOA_OVR" 2>/dev/null || true
if [ -f /lib/hoa/libdisplay_composer_vdi_impl.z.so ]; then
    cp -f /lib/hoa/libdisplay_composer_vdi_impl.z.so "${HOA_OVR}/libdisplay_composer_vdi_impl.z.so" 2>/dev/null || true
    chmod 0755 "${HOA_OVR}/libdisplay_composer_vdi_impl.z.so" 2>/dev/null || true
fi
if [ -d "$HOA_OVR" ]; then
    ovr_cnt=0
    for spec in \
        "libeglplatform_ohos.z.so:/root/system/lib64/libhybris/libeglplatform_ohos.z.so" \
        "libhybris-common.z.so:/root/system/lib64/libhybris-common.z.so" \
        "librender_service.z.so:/root/system/lib64/librender_service.z.so" \
        "libdisplay_composer_vdi_impl.z.so:/root/vendor/lib64/passthrough/libdisplay_composer_vdi_impl.z.so" \
        "libhdi_vibrator_impl.z.so:/root/vendor/lib64/libhdi_vibrator_impl.z.so" \
        "libaudio_primary_impl.z.so:/root/vendor/lib64/libaudio_primary_impl.z.so"; do
        sf="${HOA_OVR}/${spec%%:*}"
        dt="${spec#*:}"
        if [ -f "$sf" ] && [ -f "$dt" ]; then
            chmod 0755 "$sf" 2>/dev/null || true
            if mount -o bind,ro "$sf" "$dt" 2>/dev/null; then
                ovr_cnt=$((ovr_cnt + 1))
            fi
        fi
    done
    pmsg "stage=5e mounted ${ovr_cnt} daily-driver library overrides from ${HOA_OVR}"
fi

# Stage 5f: Asynchronous post-boot SM8650 daily-driver subsystem bringup:
#   - Stages OnePlus 12 WCN7850 BDF + WCNSS_qcom_cfg.ini under /dev/.hoa_fw
#   - Locks out 4080000.remoteproc-mss (modem) before loading qcom_ramdump/qcom_q6v5_pas
#   - Boots ADSP (remoteproc1) for 5400 mAh battery telemetry + dual stereo TFA98xx audio
#   - Brings up WCN7850 Wi-Fi 7 (cnss2 + qca_cld3_kiwi_v2) and arms ohos.hybris.wifi_armed=1
#   - Sets bootevent.boot.completed=true once render_service is up so nwebspawn WebView runs
start_waffle_postboot_bringup() {
    # Wait for OHOS render_service & Halium androidd to start (up to 45s)
    wi=0
    while [ "$wi" -lt 45 ]; do
        [ -n "$(pidof render_service 2>/dev/null)" ] && [ -n "$(pidof cnss-daemon 2>/dev/null)" ] && break
        sleep 1
        wi=$((wi + 1))
    done
    sleep 2

    # 1. Stage WCN7850 BDF + WCNSS_qcom_cfg.ini at head of firmware_class.path
    mkdir -p /dev/.hoa_fw/kiwi /dev/.hoa_fw/wlan/qca_cld/kiwi_v2 2>/dev/null || true
    cp -f /root/android/odm/etc/wifi/kiwi/* /dev/.hoa_fw/kiwi/ 2>/dev/null || true
    cp -f /root/android/vendor/etc/wifi/kiwi_v2/WCNSS_qcom_cfg.ini /dev/.hoa_fw/wlan/ 2>/dev/null || true
    cp -f /root/android/vendor/etc/wifi/kiwi_v2/WCNSS_qcom_cfg.ini /dev/.hoa_fw/wlan/qca_cld/kiwi_v2/ 2>/dev/null || true
    if [ -w /sys/module/firmware_class/parameters/path ]; then
        printf '%s' "/dev/.hoa_fw,${WAFFLE_FW_PATH}" > /sys/module/firmware_class/parameters/path 2>/dev/null || true
    fi

    # 2. Anti-900E guard: lock out modem remoteproc BEFORE loading qcom_q6v5_pas
    if [ -w /sys/bus/platform/devices/4080000.remoteproc-mss/driver_override ]; then
        echo hoa_disabled > /sys/bus/platform/devices/4080000.remoteproc-mss/driver_override 2>/dev/null || true
    fi

    # 3. Load PAS/ADSP + SM8650 audio/battery modules from unmasked /vendor_dlkm
    for m in qcom_ramdump qcom_q6v5_pas adsp_loader_dlkm swr_ctrl_dlkm oplus_audio_extend lpass_cdc_rx_macro_dlkm lpass_cdc_wsa_macro_dlkm lpass_cdc_wsa2_macro_dlkm lpass_cdc_va_macro_dlkm stub_dlkm machine_dlkm; do
        [ -f "/vendor_dlkm/lib/modules/${m}.ko" ] && insmod "/vendor_dlkm/lib/modules/${m}.ko" 2>/dev/null || true
    done
    ai=0
    while [ "$ai" -lt 10 ]; do
        [ -e /sys/class/remoteproc/remoteproc1/state ] && break
        sleep 1
        ai=$((ai + 1))
    done
    if [ -w /sys/class/remoteproc/remoteproc1/state ]; then
        st="$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null || echo unknown)"
        [ "$st" = "offline" ] && echo start > /sys/class/remoteproc/remoteproc1/state 2>/dev/null || true
    fi
    [ -w /sys/kernel/boot_adsp/boot ] && echo 1 > /sys/kernel/boot_adsp/boot 2>/dev/null || true

    # Prepare OHOS battery sysfs-mirror state dir and restart power_host/audio_host
    # once ADSP exposes real 5400 mAh battery telemetry & pineapple-mtp-snd-card.
    mkdir -p /root/data/service/el0/battery 2>/dev/null || true
    for bf in current_limit voltage_limit charger_type; do
        [ -e "/root/data/service/el0/battery/${bf}" ] || : > "/root/data/service/el0/battery/${bf}" 2>/dev/null || true
    done
    chown -R 3025:3025 /root/data/service/el0/battery 2>/dev/null || true
    bi=0
    while [ "$bi" -lt 15 ]; do
        [ -r /sys/class/power_supply/battery/capacity ] && [ -e /proc/asound/card0 ] && break
        sleep 1
        bi=$((bi + 1))
    done
    killall power_host 2>/dev/null || true
    killall audio_host 2>/dev/null || true

    # 4. Bring up SM8650 WCN7850 Wi-Fi 7 (cnss2 + qca_cld3_kiwi_v2 -> wlan0)
    for wm in cnss2 qca_cld3_kiwi_v2; do
        [ -f "/vendor_dlkm/lib/modules/${wm}.ko" ] && insmod "/vendor_dlkm/lib/modules/${wm}.ko" 2>/dev/null || true
    done
    sleep 1
    killall cnss-daemon 2>/dev/null || true
    sleep 2
    [ -w /sys/kernel/cnss/fs_ready ] && echo 1 > /sys/kernel/cnss/fs_ready 2>/dev/null || true
    fi_w=0
    while [ "$fi_w" -lt 18 ]; do
        [ -d /sys/class/net/wlan0 ] && break
        sleep 1
        fi_w=$((fi_w + 1))
    done
    if [ ! -d /sys/class/net/wlan0 ] && [ -f /vendor_dlkm/lib/modules/qca_cld3_kiwi_v2.ko ]; then
        rmmod qca_cld3_kiwi_v2 2>/dev/null || true
        insmod /vendor_dlkm/lib/modules/qca_cld3_kiwi_v2.ko 2>/dev/null || true
        sleep 2
    fi
    chroot /root /system/bin/param set ohos.hybris.wifi_armed 1 2>/dev/null || true

    # 5. Ensure nwebspawn (ArkWeb Chromium renderer) & RS anti-flicker params are active
    chroot /root /system/bin/param set bootevent.boot.completed true 2>/dev/null || true

    # 6. Enable Synaptics S3910 Double-Tap-to-Wake via Halium IOplusTouch AIDL:
    #    nodeId 1  = double_tap_enable ("1")
    #    nodeId 21 = double_tap_enable_indep ("2" -> DOU_TAP -> HBP gesture_type 0x0001)
    #    oplus_hbp_core emits EV_KEY KEY_F4 (62) on off-screen double-tap, which
    #    hoa_touch_bridge translates to EV_KEY KEY_WAKEUP (143) on waffle-wakeup-keys.
    tp_pid="$(pidof vendor-oplus-hardware-touch-V2-service 2>/dev/null | awk '{print $1}')"
    if [ -n "$tp_pid" ] && command -v nsenter >/dev/null 2>&1; then
        nsenter -t "$tp_pid" -m -p -u -i /system/bin/service call vendor.oplus.hardware.touch.IOplusTouch/default 4 i32 0 i32 1 s16 1 >/dev/null 2>&1 || true
        nsenter -t "$tp_pid" -m -p -u -i /system/bin/service call vendor.oplus.hardware.touch.IOplusTouch/default 4 i32 0 i32 21 s16 2 >/dev/null 2>&1 || true
    fi
    pmsg "stage=5f postboot_bringup done adsp=$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null || echo na) card0=$(test -e /proc/asound/card0 && echo yes || echo no) wlan0=$(test -d /sys/class/net/wlan0 && echo yes || echo no) dt2w=$(test -n "$tp_pid" && echo armed || echo na)"
}
start_waffle_postboot_bringup </dev/null >"${HOA_RUN_DIR}/postboot_bringup.log" 2>&1 &

pmsg "stage=6 exec OHOS /system/bin/init --second-stage (OHOS_NATIVE_BOOT=1, Adreno LIBEGL)"
echo "exec_ohos_init" > "${HOA_RUN_DIR}/stage" 2>/dev/null || true
exec env \
    OHOS_NATIVE_BOOT=1 \
    LIBEGL="${WAFFLE_LIBEGL}" \
    LIBGLESV2="${WAFFLE_LIBGLESV2}" \
    LIBGLESV1="${WAFFLE_LIBGLESV1}" \
    HYBRIS_EGLPLATFORM=ohos \
    HYBRIS_LD_LIBRARY_PATH="${WAFFLE_HYBRIS_LD}" \
    chroot /root /system/bin/init --second-stage
rescue_loop "exec_ohos_init_failed"
