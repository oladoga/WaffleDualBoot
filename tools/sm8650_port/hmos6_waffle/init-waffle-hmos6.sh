#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# init-waffle-hmos6.sh — ADR-002 Phase 3 unattended remote-debug & self-recovering
# PID 1 chainloader for Commercial HarmonyOS 6 (ALN-AL00 6.0.0.108) on OnePlus 12
# (SM8650 / waffle / pineapple).
#
# Dual-boot zero-Android-touch invariants:
#   - NEVER touches Stock Android 16's 15 preserved _b logical partitions,
#     boot_b/init_boot_b/vendor_boot_b/vbmeta_b/dtbo_b, persist/oplusreserve2,
#     or Android's 466 GiB dm-default-key encrypted userdata partition.
#   - Always boots RAM-only via `fastboot boot` with /bin/hoa_watchdog armed
#     (default 180s -> automatic Stock Android 16 recovery) + pre-chroot
#     unkillable /bin/hoa_debugd over macOS-native Composite USB (ACM + ECM).
#   - Mounts Commercial HarmonyOS 6 EROFS partitions (unmodified system.img +
#     unmodified cust.img + Kirin-bloat-trimmed vendor & sys_prod preserving
#     all SELinux xattrs & signed commercial services), RO /chip_prod ext4
#     (Adreno 750 EGL + QTI HWC3 120Hz + QTI Gralloc 4 + Audio + HUKS +
#     UserAuth + PinAuth + hdf_default.hcb), native F2FS /data (verity +
#     quota + extra_attr for real CodeSign + XPM), and Halium 16 /android.

export PATH="/bin:/sbin:/usr/bin:/usr/sbin"

HYBRIS_DEVICE="waffle"
HOA_RUN_DIR="/run/hoa_debug"
HOA_USB_IP="172.16.42.1"
HOA_USB_NETMASK="255.255.255.0"
HOA_DEBUG_PORT="5556"
HOA_UDC_PREFERRED="a600000.dwc3"
HOA_DEBUGD_PID=""

pmsg() {
    echo "[hmos6-init] $1" > /dev/kmsg 2>/dev/null || true
    echo "[hmos6-init] $1" > /dev/pmsg0 2>/dev/null || true
    if [ -d "$HOA_RUN_DIR" ]; then
        echo "[hmos6-init] $1" >> "${HOA_RUN_DIR}/boot.log" 2>/dev/null || true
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
for d in /dev /dev/pts /proc /sys /tmp /run "$HOA_RUN_DIR" /root /sys_ro /mnt; do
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
pmsg "stage=0 starting Commercial HarmonyOS 6 (ALN-AL00) SM8650 chainload"

echo 5 > /proc/sys/kernel/panic 2>/dev/null || true
echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true

HOA_MODE="$(cmdline_param hoa.mode debug_only)"
HOA_TIMER="$(cmdline_param hoa.bringup_timer 180)"
HOA_WD_TARGET="$(cmdline_param hoa.watchdog_target android)"
HOA_SKIP_MODS="$(cmdline_param hoa.skip_mods qcom_enhance_watchdog,oplus_bsp_dfr_init_watchdog,oplus_bsp_dfr_pmic_watchdog,oplus_bsp_dfr_phoenix)"

HOA_SLOT="$(sed -n 's/^androidboot\.slot_suffix = "\(_[ab]\)"$/\1/p' /proc/bootconfig 2>/dev/null | tail -n 1)"
[ -n "$HOA_SLOT" ] || HOA_SLOT="$(cmdline_param androidboot.slot_suffix _b)"

pmsg "cmdline mode=${HOA_MODE} slot=${HOA_SLOT} timer=${HOA_TIMER}s wd_target=${HOA_WD_TARGET}"

if [ -x /bin/hoa_watchdog ] && [ "$HOA_TIMER" != "0" ]; then
    /bin/hoa_watchdog --timer "$HOA_TIMER" --target "$HOA_WD_TARGET" --run-dir "$HOA_RUN_DIR" &
    pmsg "watchdog armed pid=$!"
fi

# ---------------------------------------------------------------------------
# Stage 1: First-stage modules + vendor_dlkm USB/PON closure + USB debug gadget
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
    modprobe "$m" 2>/dev/null && return 0
    return 1
}

restore_dev_perms() {
    chmod 0666 /dev/null /dev/zero /dev/urandom /dev/random /dev/full /dev/ptmx \
        /dev/ashmem /dev/access_token_id /dev/code_sign /dev/xpm 2>/dev/null || true
    [ -e /dev/tty ] && chmod 0666 /dev/tty 2>/dev/null || true
    chmod 0622 /dev/kmsg 2>/dev/null || true
}

load_first_stage_modules() {
    kver="$(uname -r)"
    if [ -d /lib/modules ] && [ ! -e "/lib/modules/$kver" ]; then
        mkdir -p "/tmp/kmods/$kver"
        cp -a /lib/modules/*.ko "/tmp/kmods/$kver/" 2>/dev/null || true
        cp -a /lib/modules/modules.* "/tmp/kmods/$kver/" 2>/dev/null || true
        ln -sf "/tmp/kmods/$kver" "/lib/modules/$kver" 2>/dev/null || true
    fi
    [ -x /sbin/depmod ] && /sbin/depmod -a 2>/dev/null || true

    loaded=0
    failed=0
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
            [ "$skip" = "1" ] && continue
            if load_one_mod "$mod"; then
                loaded=$((loaded + 1))
            else
                failed=$((failed + 1))
            fi
        done < "$listf"
        break
    done

    for m in qcom-dload-mode eud pinctrl-spmi-gpio pinctrl-spmi-mpp msm_gpi i2c-msm-geni \
             reboot-mode qcom-pon qcom-reboot-reason qcom_glink_smem pmic_glink ucsi_glink \
             phy-msm-snps-eusb2 phy-msm-ssusb-qmp repeater-qti-pmic-eusb2 nb7vpq904m dwc3-msm \
             phy-qcom-ufs phy-qcom-ufs-qmp-v4 phy-qcom-ufs-qmp-v4-pineapple ufs_qcom; do
        load_one_mod "$m" && loaded=$((loaded + 1))
    done

    if [ -w /sys/module/qcom_dload_mode/parameters/download_mode ]; then
        echo 0 > /sys/module/qcom_dload_mode/parameters/download_mode 2>/dev/null || true
    fi
    command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true
    restore_dev_perms
    pmsg "stage=1 loaded_modules=${loaded} failed=${failed} code_sign=$(test -c /dev/code_sign && echo yes || echo no) xpm=$(test -c /dev/xpm && echo yes || echo no)"
}

load_first_stage_modules

find_super_dev() {
    for cand in /dev/block/bootdevice/by-name/super /dev/block/by-name/super; do
        [ -b "$cand" ] && echo "$cand" && return 0
    done
    for ue in /sys/block/sd*/sd*/uevent; do
        [ -f "$ue" ] || continue
        if grep -q '^PARTNAME=super$' "$ue" 2>/dev/null; then
            devn="$(sed -n 's/^DEVNAME=//p' "$ue" | head -n 1)"
            [ -b "/dev/$devn" ] && echo "/dev/$devn" && return 0
        fi
    done
    return 1
}

load_vendor_dlkm_usb_closure() {
    super_dev=""
    i=0
    while [ -z "$super_dev" ] && [ "$i" -lt 40 ]; do
        super_dev="$(find_super_dev)" || super_dev=""
        [ -n "$super_dev" ] || { sleep 0.25 2>/dev/null || sleep 1; i=$((i + 1)); }
    done
    [ -n "$super_dev" ] || { pmsg "WARN: super not found"; return 1; }
    [ -x /bin/hoa_dynparts ] || { pmsg "WARN: /bin/hoa_dynparts missing"; return 1; }

    /bin/hoa_dynparts "$super_dev" --slot "$HOA_SLOT" --only vendor_dlkm || return 1
    mkdir -p /vendor_dlkm
    vdlkm_dev="/dev/mapper/vendor_dlkm${HOA_SLOT}"
    mount -t erofs -o ro "$vdlkm_dev" /vendor_dlkm 2>/dev/null || mount -o ro "$vdlkm_dev" /vendor_dlkm 2>/dev/null || return 1

    dlkm_usb_closure="qcom-dload-mode eud pinctrl-spmi-gpio pinctrl-spmi-mpp msm_gpi i2c-msm-geni repeater repeater-qti-pmic-eusb2 redriver ufcs_class qmi_helpers qcom_smd qcom_glink qcom_glink_smem rproc_qcom_common pdr_interface pmic_glink oplus_bsp_fw_update panel_event_notifier oplus_chg_v2 ucsi_glink oplus_mm_kevent oplus_mm_kevent_fb wcd_usbss_i2c phy-msm-ssusb-qmp phy-msm-snps-eusb2 nb7vpq904m dwc3-msm reboot-mode qcom-pon"
    ok_cnt=0
    for m in $dlkm_usb_closure; do
        ko="/vendor_dlkm/lib/modules/${m}.ko"
        [ -f "$ko" ] && insmod "$ko" 2>/dev/null && ok_cnt=$((ok_cnt + 1))
    done
    if [ -w /sys/module/qcom_dload_mode/parameters/download_mode ]; then
        echo 0 > /sys/module/qcom_dload_mode/parameters/download_mode 2>/dev/null || true
    fi
    pmsg "stage=1a vendor_dlkm=${vdlkm_dev} usb_pon_loaded=${ok_cnt}"
    return 0
}

load_vendor_dlkm_usb_closure

force_usb_peripheral_role() {
    [ -w /sys/devices/platform/soc/a600000.ssusb/mode ] && echo peripheral > /sys/devices/platform/soc/a600000.ssusb/mode 2>/dev/null || true
    for rsw in /sys/class/usb_role/a600000.ssusb-role-switch/role /sys/class/usb_role/a600000.dwc3-role-switch/role; do
        [ -w "$rsw" ] && echo device > "$rsw" 2>/dev/null || true
    done
}

setup_usb_debug_gadget() {
    G="/sys/kernel/config/usb_gadget/hoa_dbg"
    [ -d /sys/kernel/config/usb_gadget ] || return 1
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
    [ -n "$udc" ] || { pmsg "ERROR: no UDC found"; return 1; }

    for old in /sys/kernel/config/usb_gadget/*; do
        [ -f "$old/UDC" ] && echo "" > "$old/UDC" 2>/dev/null || true
    done

    mkdir -p "$G/strings/0x409" "$G/configs/c.1/strings/0x409"
    echo 0x1d6b > "$G/idVendor"
    echo 0x0104 > "$G/idProduct"
    echo 0x0200 > "$G/bcdUSB"
    echo 0xEF   > "$G/bDeviceClass"
    echo 0x02   > "$G/bDeviceSubClass"
    echo 0x01   > "$G/bDeviceProtocol"

    serial="$(cmdline_param androidboot.serialno WAFFLEHMOS6)"
    echo "$serial"                     > "$G/strings/0x409/serialnumber"
    echo "HarmonyOnAndroid"            > "$G/strings/0x409/manufacturer"
    echo "OnePlus12-SM8650-HMOS6"      > "$G/strings/0x409/product"
    echo "ACM+ECM Debug Composite"     > "$G/configs/c.1/strings/0x409/configuration"
    echo 500                           > "$G/configs/c.1/MaxPower"

    if mkdir -p "$G/functions/acm.gs0" 2>/dev/null; then
        ln -sf "$G/functions/acm.gs0" "$G/configs/c.1/acm.gs0"
    fi
    if mkdir -p "$G/functions/ecm.usb0" 2>/dev/null; then
        echo "02:48:4f:41:12:01" > "$G/functions/ecm.usb0/dev_addr"  2>/dev/null || true
        echo "02:48:4f:41:12:02" > "$G/functions/ecm.usb0/host_addr" 2>/dev/null || true
        ln -sf "$G/functions/ecm.usb0" "$G/configs/c.1/ecm.usb0"
    fi

    echo "$udc" > "$G/UDC" 2>/dev/null || return 1
    force_usb_peripheral_role
    command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true
    restore_dev_perms

    if command -v ip >/dev/null 2>&1; then
        ip link set lo up 2>/dev/null || true
        ip addr flush dev usb0 2>/dev/null || true
        ip addr add "${HOA_USB_IP}/24" dev usb0 2>/dev/null || true
        ip link set usb0 up 2>/dev/null || true
    elif command -v ifconfig >/dev/null 2>&1; then
        ifconfig lo 127.0.0.1 up 2>/dev/null || true
        ifconfig usb0 "$HOA_USB_IP" netmask "$HOA_USB_NETMASK" up 2>/dev/null || true
    fi
    pmsg "stage=1b usb_gadget_bound udc=${udc} ip=${HOA_USB_IP}:${HOA_DEBUG_PORT}"
    return 0
}

setup_usb_debug_gadget

start_debugd() {
    if [ -x /bin/hoa_debugd ]; then
        (
            trap '' HUP INT TERM
            while true; do
                /bin/hoa_debugd --bind :: --port "$HOA_DEBUG_PORT" --tty /dev/ttyGS0 --run-dir "$HOA_RUN_DIR" >/dev/null 2>&1
                rc=$?
                echo "hoa_debugd exited rc=${rc} up=$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0)" >> "${HOA_RUN_DIR}/debugd_supervisor.log" 2>/dev/null || true
                sleep 1
            done
        ) &
        HOA_DEBUGD_PID="$!"
        pmsg "hoa_debugd supervisor started pid=${HOA_DEBUGD_PID}"
    fi
}
start_debugd

rescue_loop() {
    pmsg "RESCUE_HOLD reason=$1 (hoa_debugd + hoa_watchdog remain active)"
    echo "rescue:$1" > "${HOA_RUN_DIR}/stage" 2>/dev/null || true
    while true; do
        if [ -n "$HOA_DEBUGD_PID" ] && ! kill -0 "$HOA_DEBUGD_PID" 2>/dev/null; then
            start_debugd
        fi
        sleep 5
    done
}

if [ "$HOA_MODE" = "debug_only" ]; then
    pmsg "stage=1c entering debug_only hold mode (CodeSign/XPM/KMI verification ready)"
    rescue_loop "debug_only"
fi

# ---------------------------------------------------------------------------
# Stage 2-3: Mount Commercial HarmonyOS 6 (ALN-AL00) + Halium 16 partitions
# ---------------------------------------------------------------------------
slot="$HOA_SLOT"
pmsg "stage=2 Commercial HarmonyOS 6 chainload slot=${slot}"

super_dev="$(find_super_dev)" || rescue_loop "super_not_found"
if [ -x /bin/hoa_dynparts ]; then
    /bin/hoa_dynparts "$super_dev" --slot "$slot" --rw hmos6_data,ohos_data || rescue_loop "dynparts_failed"
else
    rescue_loop "dynparts_tool_missing"
fi

mount_ro_opt() {
    src="$1"; dst="$2"; opts="$3"
    [ -e "$src" ] || return 1
    mkdir -p "$dst" 2>/dev/null || true
    mount -t erofs -o "ro${opts:+,$opts}" "$src" "$dst" 2>/dev/null && return 0
    mount -t ext4  -o "ro${opts:+,$opts}" "$src" "$dst" 2>/dev/null && return 0
    mount -t vfat  -o "ro${opts:+,$opts}" "$src" "$dst" 2>/dev/null && return 0
    mount -o "ro${opts:+,$opts}" "$src" "$dst" 2>/dev/null
}

resolve_part() {
    for cand in "/dev/mapper/${1}${slot}" "/dev/mapper/${1}" "/dev/mapper/${2}${slot}" "/dev/mapper/${2}"; do
        [ -b "$cand" ] && echo "$cand" && return 0
    done
    return 1
}

P_SYS="$(resolve_part hmos6_system ohos_system)"       || rescue_loop "missing_hmos6_system"
P_VND="$(resolve_part hmos6_vendor ohos_vendor)"       || rescue_loop "missing_hmos6_vendor"
P_SPR="$(resolve_part hmos6_sys_prod sys_prod)"        || rescue_loop "missing_hmos6_sys_prod"
P_CPR="$(resolve_part hmos6_chip_prod chip_prod)"      || rescue_loop "missing_hmos6_chip_prod"
P_CST="$(resolve_part hmos6_cust cust)"                || P_CST=""
P_DAT="$(resolve_part hmos6_data ohos_data)"           || rescue_loop "missing_hmos6_data"

mount_ro_opt "$P_SYS" /sys_ro ""              || rescue_loop "mount_hmos6_system"

# Mirror unmodified Commercial system.img RO EROFS into a tiny tmpfs /root so
# /system and /usr remain 100% unmodified RO EROFS while exposing /android and
# /apex at the exact top-level paths required by libhybris & Halium androidd.
mount -t tmpfs -o mode=0755,size=4M tmpfs /root || rescue_loop "mount_root_tmpfs"
for entry in /sys_ro/*; do
    base="$(basename "$entry")"
    if [ -L "$entry" ]; then
        ln -sf "$(readlink "$entry")" "/root/${base}" 2>/dev/null || true
    elif [ -d "$entry" ]; then
        mkdir -p "/root/${base}" 2>/dev/null || true
        if [ "$base" = "system" ] || [ "$base" = "usr" ]; then
            mount -o bind "$entry" "/root/${base}" || rescue_loop "bind_sys_${base}"
            mount -o bind,remount,ro "/root/${base}" 2>/dev/null || true
        fi
    fi
done
mkdir -p /root/android /root/apex /root/vendor /root/sys_prod /root/chip_prod /root/cust /root/data /root/mnt /root/storage /root/proc /root/sys /root/dev /root/tmp 2>/dev/null || true

mount_ro_opt "$P_VND" /root/vendor ""         || rescue_loop "mount_hmos6_vendor"

# If the staged vendor EROFS predates the P3-A1 trimmer fix (missing /etc/audio XMLs),
# layer the read-only initramfs /hoa_audio/etc overlay over /root/vendor/etc so
# audio_server parses audio_policy_config.xml (primary adapter + volumeGroups) and
# audio_concurrency_config.xml cleanly without modifying the vendor partition.
if [ ! -r /root/vendor/etc/audio/audio_policy_config.xml ] && [ -r /hoa_audio/etc/audio/audio_policy_config.xml ]; then
    if mount -t overlay overlay -o ro,lowerdir=/hoa_audio/etc:/root/vendor/etc /root/vendor/etc 2>/dev/null; then
        pmsg "stage=3 mounted RO audio overlayfs on /root/vendor/etc (direct)"
    else
        mkdir -p /run/hoa_audio_merge 2>/dev/null || true
        if mount -t overlay overlay -o ro,lowerdir=/hoa_audio/etc:/root/vendor/etc /run/hoa_audio_merge 2>/dev/null \
            && mount --bind /run/hoa_audio_merge /root/vendor/etc 2>/dev/null; then
            mount -o bind,remount,ro /root/vendor/etc 2>/dev/null || true
            pmsg "stage=3 mounted RO audio overlayfs on /root/vendor/etc (bind)"
        else
            pmsg "stage=3 warn: audio overlayfs mount failed"
        fi
    fi
fi
if [ -r /root/vendor/etc/audio/audio_policy_config.xml ] && [ -r /root/vendor/etc/audio/audio_concurrency_config.xml ]; then
    pmsg "stage=3 verified /root/vendor/etc/audio XMLs ($(wc -c < /root/vendor/etc/audio/audio_policy_config.xml 2>/dev/null)+$(wc -c < /root/vendor/etc/audio/audio_concurrency_config.xml 2>/dev/null) B)"
fi

mount_ro_opt "$P_SPR" /root/sys_prod ""       || rescue_loop "mount_hmos6_sys_prod"
mount_ro_opt "$P_CPR" /root/chip_prod ""      || rescue_loop "mount_hmos6_chip_prod"
[ -n "$P_CST" ] && mount_ro_opt "$P_CST" /root/cust "" || true

# Dedicated native F2FS /data (verity + extra_attr, native 4096-byte UFS sectors).
# Stock Android 16's 466 GiB encrypted userdata is NEVER mounted or exposed.
mkdir -p /root/data /root/tmp /root/run/hoa_debug 2>/dev/null || true
mount -t tmpfs -o nosuid,nodev,mode=1777,size=64M tmpfs /root/tmp 2>/dev/null || true
mount --bind "$HOA_RUN_DIR" /root/run/hoa_debug 2>/dev/null || true

# Unlock OPLUS F2FS compression sysfs gates (both default to 0 at kernel boot;
# without them set_compress_context() returns -EOPNOTSUPP for every new inode!).
[ -w /sys/fs/f2fs/features/may_compress ] && echo 1 > /sys/fs/f2fs/features/may_compress 2>/dev/null || true
[ -w /sys/fs/f2fs/features/may_set_compr_fl ] && echo 1 > /sys/fs/f2fs/features/may_set_compr_fl 2>/dev/null || true

mount_hmos6_data_rw() {
    # OPLUS SM8650 fs/f2fs/f2fs.h defines MAX_BLKS_PER_CLUSTER=(1<<3)=8
    # (fixed-size dic->rpages[8]), so compress_log_size MUST be <=3 (32 KiB)!
    mount -t f2fs -o rw,nosuid,nodev,noatime,lazytime,compress_layout=fixed-input,compress_mode=fs,compress_algorithm=zstd:6,compress_log_size=3,compress_chksum,compress_extension=*,nocompress_extension=jpg,nocompress_extension=jpeg,nocompress_extension=png,nocompress_extension=webp,nocompress_extension=mp4,nocompress_extension=mp3,nocompress_extension=ogg,nocompress_extension=zip "$P_DAT" /root/data 2>/dev/null \
        || mount -t f2fs -o rw,nosuid,nodev,noatime,lazytime,compress_layout=fixed-input,compress_mode=fs,compress_algorithm=zstd:3,compress_log_size=2,compress_chksum,compress_extension=* "$P_DAT" /root/data 2>/dev/null \
        || mount -t f2fs -o rw,nosuid,nodev,noatime,lazytime,compress_layout=fixed-input,compress_mode=fs,compress_algorithm=lz4,compress_log_size=2,compress_chksum,compress_extension=* "$P_DAT" /root/data 2>/dev/null \
        || mount -t f2fs -o rw,nosuid,nodev,noatime,lazytime "$P_DAT" /root/data 2>/dev/null \
        || return 1
    if mkdir /root/data/.hoa_rw_chk 2>/dev/null && rmdir /root/data/.hoa_rw_chk 2>/dev/null; then
        return 0
    fi
    umount /root/data 2>/dev/null || true
    return 1
}

format_hmos6_data_f2fs() {
    mount --bind /dev /root/dev 2>/dev/null || true
    mount --bind /proc /root/proc 2>/dev/null || true
    chroot /root /system/bin/mkfs.f2fs -f -l data -O extra_attr,inode_checksum,sb_checksum,verity,compression -w 4096 "$P_DAT" >/run/hoa_debug/mkfs_f2fs.log 2>&1 \
        || chroot /root /system/bin/mkfs.f2fs -f -l data -O extra_attr,inode_checksum,sb_checksum,verity -w 4096 "$P_DAT" >/run/hoa_debug/mkfs_f2fs.log 2>&1 \
        || true
    umount /root/proc 2>/dev/null || true
    umount /root/dev 2>/dev/null || true
}

HOA_DATA_STAMP="/root/data/.hoa_hmos6_data_v19"
if mount_hmos6_data_rw && [ -f "$HOA_DATA_STAMP" ]; then
    pmsg "stage=3 mounted persistent native F2FS /root/data RW (zstd:6 log3 compression) from ${P_DAT}"
elif [ "$(cmdline_param hoa.allow_data_format 0)" = "1" ]; then
    umount /root/data 2>/dev/null || true
    pmsg "stage=3 F2FS /root/data explicit clean format (4K UFS sectors, zstd:6 log3 compression+verity+extra_attr) on ${P_DAT}"
    format_hmos6_data_f2fs
    if mount_hmos6_data_rw; then
        echo "v19_zstd6_log3_trim" > "$HOA_DATA_STAMP" 2>/dev/null || true
        pmsg "stage=3 formatted+mounted native F2FS /root/data RW (zstd:6 log3 compression) from ${P_DAT}"
    else
        rescue_loop "mount_hmos6_data_failed"
    fi
else
    umount /root/data 2>/dev/null || true
    rescue_loop "hmos6_data_mount_or_stamp_missing"
fi

# On our 1.5 GiB super-embedded /data partition, skip extracting large optional
# removable consumer apps (~560 MiB compressed) so shared_bundles (FlexibleLayout /
# libflayout.so, Animatronix, PhotoBrowser), SceneBoard, Settings, AppGallery,
# ArkWebCore, Browser, and HMS Core extract with ~550+ MiB real free space and
# zero F2FS 99% GC stalls. Users can install optional apps from AppGallery later.
mkdir -p /root/mnt/.hoa_empty_app 2>/dev/null || true
trim_cnt=0
for opt_app in \
    /root/system/app/AILife \
    /root/system/app/HiCinema \
    /root/system/app/ArkWebCoreLegacy \
    /root/system/app/HwVmall \
    /root/system/app/Health \
    /root/system/app/GameCenter \
    /root/system/app/PetalLiteGames \
    /root/system/app/HwHmosVAssistantLauncher \
    /root/sys_prod/app/HiPreview \
    /root/sys_prod/app/PetalMaps \
    /root/sys_prod/app/HwBooks \
    /root/sys_prod/app/HiWrite \
    /root/sys_prod/app/RemoteController; do
    if [ -d "$opt_app" ]; then
        mount -o bind,ro /root/mnt/.hoa_empty_app "$opt_app" 2>/dev/null && trim_cnt=$((trim_cnt + 1)) || true
    fi
done
pmsg "stage=3 masked optional preinstalled bloat dirs=${trim_cnt} (preserving SceneBoard+shared_bundles+Settings+AppGallery+ArkWebCore)"

# Offload ephemeral per-boot Halium NV images (~38 MiB) and hilog/dict (~54 MiB)
# onto bounded tmpfs so persistent F2FS /data preserves ~400+ MiB free space for
# Commercial HarmonyOS 6 SceneBoard, HUKS, RDB, and user AppGallery apps.
mkdir -p /root/data/vendor/halium-nv /root/data/log/dict /root/data/log/hilog 2>/dev/null || true
mount -t tmpfs -o nosuid,nodev,mode=0755,size=48M tmpfs /root/data/vendor/halium-nv 2>/dev/null || true
mount -t tmpfs -o nosuid,nodev,mode=0775,size=96M tmpfs /root/data/log/dict 2>/dev/null || true
mount -t tmpfs -o nosuid,nodev,mode=0775,size=48M tmpfs /root/data/log/hilog 2>/dev/null || true
chown 1036:1007 /root/data/log/dict /root/data/log/hilog 2>/dev/null || true

# ---------------------------------------------------------------------------
# Stage 3b: Commercial HarmonyOS 6 RO /chip_prod -> /vendor & /sys_prod binds
# (Exact ADR-001-V12 layout, upgraded to SM8650 Adreno 750 + QTI HWC3 120Hz!)
# ---------------------------------------------------------------------------
bind_ro_if_present() {
    src="$1"; dst="$2"
    if [ -f "$src" ] && [ -e "$dst" ]; then
        mount -o bind "$src" "$dst" 2>/dev/null \
            && mount -o bind,remount,ro,nodev "$dst" 2>/dev/null \
            && return 0
    fi
    return 1
}

bind_ok=0
if bind_ro_if_present /hoa_hal/libhybris-common.z.so /root/chip_prod/lib64/hybris/libhybris-common.z.so; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/libhybris-common.z.so -> /root/chip_prod/lib64/hybris/libhybris-common.z.so"
fi
if bind_ro_if_present /hoa_hal/liboniro_composer_vdi.z.so /root/chip_prod/lib64/hybris/liboniro_composer_vdi.z.so; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/liboniro_composer_vdi.z.so -> /root/chip_prod/lib64/hybris/liboniro_composer_vdi.z.so"
fi
if bind_ro_if_present /hoa_hal/liboniro_buffer_vdi.z.so /root/chip_prod/lib64/hybris/liboniro_buffer_vdi.z.so; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/liboniro_buffer_vdi.z.so -> /root/chip_prod/lib64/hybris/liboniro_buffer_vdi.z.so"
fi
if bind_ro_if_present /hoa_hal/libeglplatform_ohos.z.so /root/chip_prod/lib64/hybris/libeglplatform_ohos.z.so; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/libeglplatform_ohos.z.so -> /root/chip_prod/lib64/hybris/libeglplatform_ohos.z.so"
fi
if bind_ro_if_present /hoa_hal/libaudio_primary_impl.z.so /root/chip_prod/lib64/libaudio_primary_impl.z.so; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/libaudio_primary_impl.z.so -> /root/chip_prod/lib64/libaudio_primary_impl.z.so"
fi
if bind_ro_if_present /hoa_hal/hgm_policy_config.xml /root/chip_prod/etc/graphic/hgm_policy_config.xml; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/hgm_policy_config.xml -> /root/chip_prod/etc/graphic/hgm_policy_config.xml"
fi
if bind_ro_if_present /hoa_hal/hdf_default.hcb /root/chip_prod/etc/hdfconfig/hdf_default.hcb; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/hdf_default.hcb -> /root/chip_prod/etc/hdfconfig/hdf_default.hcb"
fi
for bspec in \
    "/root/chip_prod/lib64/libdisplay_buffer_vdi_impl.z.so:/root/vendor/lib64/libdisplay_buffer_vdi_impl.z.so" \
    "/root/chip_prod/lib64/libdisplay_composer_vdi_impl.z.so:/root/vendor/lib64/libdisplay_composer_vdi_impl.z.so" \
    "/root/chip_prod/lib64/hybris/libhvgr_v200.so:/root/vendor/lib64/passthrough/libhvgr_v200.so" \
    "/root/chip_prod/lib64/libaudio_primary_impl.z.so:/root/vendor/lib64/libaudio_primary_impl.z.so" \
    "/root/chip_prod/lib64/passthrough/libhuks_ca_hdi.z.so:/root/vendor/lib64/passthrough/libhuks_ca_hdi.z.so" \
    "/root/chip_prod/lib64/libuser_auth_driver.z.so:/root/vendor/lib64/libuser_auth_driver.z.so" \
    "/root/chip_prod/lib64/libuser_auth_interface_service_4.0.z.so:/root/vendor/lib64/libuser_auth_interface_service_4.0.z.so" \
    "/root/chip_prod/lib64/libpin_auth_driver.z.so:/root/vendor/lib64/libpin_auth_driver.z.so" \
    "/root/chip_prod/lib64/libpin_auth_interface_service_3.0.z.so:/root/vendor/lib64/libpin_auth_interface_service_3.0.z.so" \
    "/root/chip_prod/lib64/libhdi_vibrator_impl.z.so:/root/vendor/lib64/libhdi_vibrator_impl.z.so" \
    "/root/chip_prod/etc/ueventd.config:/root/vendor/etc/ueventd.config" \
    "/root/chip_prod/etc/param/hw_defaults.para:/root/sys_prod/etc/param/hw_defaults.para" \
    "/root/chip_prod/etc/window/display_manager_config.xml:/root/sys_prod/etc/window/resources/display_manager_config.xml" \
    "/root/chip_prod/etc/graphic/hgm_policy_config.xml:/root/sys_prod/etc/graphic/hgm_policy_config.xml" \
    "/root/chip_prod/etc/settings_data/default_settings.json:/root/system/variant/phone/base/etc/settings_data/default_settings.json"; do
    bind_ro_if_present "${bspec%%:*}" "${bspec#*:}" && bind_ok=$((bind_ok + 1))
done
bind_ro_if_present /hoa_hal/libaudio_primary_impl.z.so /root/vendor/lib64/libaudio_primary_impl.z.so && bind_ok=$((bind_ok + 1))
if bind_ro_if_present /hoa_hal/libhdi_vibrator_impl.z.so /root/vendor/lib64/libhdi_vibrator_impl.z.so; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/libhdi_vibrator_impl.z.so -> /root/vendor/lib64/libhdi_vibrator_impl.z.so"
fi
if bind_ro_if_present /hoa_hal/vulkan.adreno_ohos.so /root/vendor/lib64/passthrough/vulkan.hvgr_v200.so; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/vulkan.adreno_ohos.so -> /root/vendor/lib64/passthrough/vulkan.hvgr_v200.so"
fi
if bind_ro_if_present /hoa_hal/libOMX_Core.z.so /root/vendor/lib64/libOMX_Core.z.so; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/libOMX_Core.z.so -> /root/vendor/lib64/libOMX_Core.z.so"
fi
if bind_ro_if_present /hoa_hal/libhdi_sensor_impl.z.so /root/vendor/lib64/libhdi_sensor_impl.z.so; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/libhdi_sensor_impl.z.so -> /root/vendor/lib64/libhdi_sensor_impl.z.so"
fi
if bind_ro_if_present /hoa_hal/libbt_vendor.z.so /root/vendor/lib64/libbt_vendor.z.so; then
    bind_ok=$((bind_ok + 1))
    pmsg "stage=3b bound RO /hoa_hal/libbt_vendor.z.so -> /root/vendor/lib64/libbt_vendor.z.so"
fi
# Disable Kirin-specific A2DP hardware offload in BOTH chip_prod and sys_prod
# hw_defaults.para so Commercial bluetooth_service uses standard software
# SBC/AAC encoding over WCN7850 HCI ACL via a2dp_host.
if [ -f /root/chip_prod/etc/param/hw_defaults.para ]; then
    sed 's/^const\.bluetooth\.a2dp_offload\.supported=true$/const.bluetooth.a2dp_offload.supported=false/' \
        /root/chip_prod/etc/param/hw_defaults.para > /run/hoa_debug/hw_defaults.para 2>/dev/null \
        && chmod 0644 /run/hoa_debug/hw_defaults.para \
        && bind_ro_if_present /run/hoa_debug/hw_defaults.para /root/chip_prod/etc/param/hw_defaults.para \
        && bind_ro_if_present /run/hoa_debug/hw_defaults.para /root/sys_prod/etc/param/hw_defaults.para \
        && bind_ok=$((bind_ok + 2))
fi
bind_ro_if_present /hoa_hal/hgm_policy_config.xml /root/sys_prod/etc/graphic/hgm_policy_config.xml && bind_ok=$((bind_ok + 1))

# Runtime-safe init.hmos6_waffle.cfg: NEVER re-mount /dev/binderfs in pre-init
# (re-mounting binderfs overwrites Stage 5's 0666 binder nodes with 0600 root:root,
# causing UID 5555 samgr to fail open("/dev/binder") with EACCES!).
# Bind onto BOTH /vendor/etc/init/init.gpu.cfg AND /chip_prod/etc/init/init.hmos6_waffle.cfg.
cat > /run/hoa_debug/init.hmos6_waffle.cfg <<'EOF_HMOS6_CFG'
{
    "jobs": [
        {
            "name": "pre-init",
            "cmds": [
                "chmod 0666 /dev/binderfs/binder",
                "chmod 0666 /dev/binderfs/hwbinder",
                "chmod 0666 /dev/binderfs/vndbinder",
                "chmod 0666 /dev/binder",
                "chmod 0666 /dev/hwbinder",
                "chmod 0666 /dev/vndbinder",
                "export LIBEGL /android/vendor/lib64/egl/libEGL_adreno.so",
                "export LIBGLESV2 /android/vendor/lib64/egl/libGLESv2_adreno.so",
                "export LIBGLESV1 /android/vendor/lib64/egl/libGLESv1_CM_adreno.so",
                "export HYBRIS_EGLPLATFORM ohos",
                "export HYBRIS_EGLPLATFORM_DIR /chip_prod/lib64/hybris",
                "export HYBRIS_LINKER_DIR /chip_prod/lib64/hybris/linker",
                "export HYBRIS_GRALLOC_VERSION 4",
                "export HYBRIS_LD_LIBRARY_PATH /android/odm/lib64:/android/vendor/lib64:/android/vendor/lib64/egl:/android/vendor/lib64/hw:/android/vendor/lib64/soundfx:/android/system/lib64:/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64:/apex/com.android.runtime/lib64/bionic",
                "setparam const.gpu.vendor adreno",
                "setparam rosen.ui.first.enabled 1",
                "setparam rosen.ui.first.dirty.enabled 1",
                "setparam rosen.partialrender.enabled 1",
                "setparam rosen.uni.partialrender.enabled 1",
                "setparam rosen.cachedblurpartialrender.enabled 1"
            ]
        },
        {
            "name": "post-fs-data",
            "cmds": [
                "mkdir /data/vendor 0770 root root",
                "mkdir /data/vendor/display 0770 composer_host graphics",
                "mkdir /data/vendor/halium-nv 0755 root root"
            ]
        }
    ],
    "services": [
        {
            "name": "composer_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "0", "-n", "composer_host", "-p", "-8", "-s", "1"],
            "uid": "composer_host",
            "gid": ["composer_host", "graphics", "dev_dma_heap"],
            "caps": ["SYS_NICE"],
            "sandbox": 0
        },
        {
            "name": "allocator_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "1", "-n", "allocator_host"],
            "uid": "allocator_host",
            "gid": ["allocator_host", "graphics", "dev_dma_heap"],
            "sandbox": 0
        },
        {
            "name": "audio_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "2", "-n", "audio_host"],
            "uid": "audio_host",
            "gid": ["audio_host", "uhdf_driver", "audio"],
            "caps": ["SYS_NICE"],
            "sandbox": 0
        },
        {
            "name": "wifi_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "3", "-n", "wifi_host"],
            "uid": "wifi_host",
            "gid": ["wifi_host", "wifi_group", "netsys_socket", "uhdf_driver"],
            "caps": ["DAC_OVERRIDE", "DAC_READ_SEARCH", "NET_ADMIN", "NET_RAW"],
            "sandbox": 0
        },
        {
            "name": "user_auth_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "4", "-n", "user_auth_host"],
            "uid": "user_auth_host",
            "gid": ["user_auth_host", "uhdf_driver"],
            "sandbox": 0
        },
        {
            "name": "pin_auth_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "5", "-n", "pin_auth_host"],
            "uid": "pin_auth_host",
            "gid": ["pin_auth_host", "uhdf_driver", "deviceprivate"],
            "sandbox": 0
        },
        {
            "name": "power_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "6", "-n", "power_host"],
            "uid": "power_host",
            "gid": ["power_host", "system", "log", "uhdf_driver"],
            "caps": ["BLOCK_SUSPEND"],
            "sandbox": 0
        },
        {
            "name": "vibrator_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "7", "-n", "vibrator_host"],
            "uid": "vibrator_host",
            "gid": ["vibrator_host", "uhdf_driver"],
            "sandbox": 0
        },
        {
            "name": "light_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "8", "-n", "light_host"],
            "uid": "light_host",
            "gid": ["light_host", "uhdf_driver"],
            "sandbox": 0
        },
        {
            "name": "wpa_host",
            "ondemand": true,
            "path": ["/vendor/bin/hdf_devhost", "-i", "9", "-n", "wpa_host"],
            "uid": "wifi",
            "gid": ["wifi", "wifi_group", "wifi_host", "netsys_socket", "uhdf_driver"],
            "caps": ["DAC_OVERRIDE", "DAC_READ_SEARCH", "NET_ADMIN", "NET_RAW"],
            "permission": ["ohos.permission.ACCESS_CERT_MANAGER"],
            "sandbox": 0
        },
        {
            "name": "hostapd_host",
            "ondemand": true,
            "path": ["/vendor/bin/hdf_devhost", "-i", "10", "-n", "hostapd_host"],
            "uid": "wifi",
            "gid": ["wifi", "wifi_group", "wifi_host", "netsys_socket", "uhdf_driver"],
            "caps": ["DAC_OVERRIDE", "DAC_READ_SEARCH", "NET_ADMIN", "NET_RAW"],
            "sandbox": 0
        },
        {
            "name": "codec_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "11", "-n", "codec_host"],
            "uid": "codec_host",
            "gid": ["codec_host", "uhdf_driver", "graphics", "dev_dma_heap"],
            "sandbox": 0
        },
        {
            "name": "sensor_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "12", "-n", "sensor_host"],
            "uid": "sensor_host",
            "gid": ["sensor_host", "uhdf_driver"],
            "sandbox": 0
        },
        {
            "name": "blue_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "13", "-n", "blue_host"],
            "uid": "blue_host",
            "gid": ["blue_host", "uhdf_driver", "radio"],
            "caps": ["NET_ADMIN", "SYS_NICE", "BLOCK_SUSPEND"],
            "sandbox": 0
        },
        {
            "name": "a2dp_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "14", "-n", "a2dp_host"],
            "uid": "a2dp_host",
            "gid": ["a2dp_host", "uhdf_driver", "audio", "bluetooth"],
            "sandbox": 0
        },
        {
            "name": "androidd",
            "path": ["/chip_prod/bin/androidd"],
            "uid": "root",
            "gid": ["root", "graphics", "audio", "system"],
            "sandbox": 0,
            "disabled": 1,
            "start-mode": "condition"
        }
    ]
}
EOF_HMOS6_CFG
chmod 0644 /run/hoa_debug/init.hmos6_waffle.cfg
for gcfg in /root/vendor/etc/init/init.gpu.cfg /root/chip_prod/etc/init/init.hmos6_waffle.cfg; do
    bind_ro_if_present /run/hoa_debug/init.hmos6_waffle.cfg "$gcfg" && bind_ok=$((bind_ok + 1))
done

# Expose /android, /apex, and /chip_prod/lib64 inside Commercial HarmonyOS 6
# system, chipset, and app sandboxes so render_service, bootanimation, SceneBoard,
# SystemUI, and all ArkUI apps can load Adreno 750 EGL via libhybris!
for sb in system-sandbox.json chipset-sandbox.json; do
    sbp="/root/system/etc/sandbox/${sb}"
    if [ -f "$sbp" ]; then
        awk '
            { print }
            /"sandbox-path"[[:space:]]*:[[:space:]]*"\/chip_prod"/ { in_cp = 1; next }
            in_cp && /sandbox-flags/ {
                print "        }, {"
                print "            \"src-path\" : \"/android\","
                print "            \"sandbox-path\" : \"/android\","
                print "            \"sandbox-flags\" : [ \"bind\", \"rec\", \"private\" ]"
                print "        }, {"
                print "            \"src-path\" : \"/apex\","
                print "            \"sandbox-path\" : \"/apex\","
                print "            \"sandbox-flags\" : [ \"bind\", \"rec\", \"private\" ]"
                in_cp = 0
            }
        ' "$sbp" > "/run/hoa_debug/${sb}" 2>/dev/null \
            && chmod 0644 "/run/hoa_debug/${sb}" \
            && bind_ro_if_present "/run/hoa_debug/${sb}" "$sbp" \
            && bind_ok=$((bind_ok + 1))
    fi
done
if [ -f /root/system/etc/sandbox/appdata-sandbox.json ]; then
    awk '
        { print }
        /"sandbox-path":[[:space:]]*"\/chip_prod\/lib64\/passthrough"/ { in_cp = 1; next }
        in_cp && /"check-action-status"/ {
            print "            },"
            print "            {"
            print "              \"src-path\": \"/chip_prod/lib64\","
            print "              \"sandbox-path\": \"/chip_prod/lib64\","
            print "              \"sandbox-flags\": [\"bind\", \"rec\"],"
            print "              \"check-action-status\": \"false\""
            print "            },"
            print "            {"
            print "              \"src-path\": \"/android\","
            print "              \"sandbox-path\": \"/android\","
            print "              \"sandbox-flags\": [\"bind\", \"rec\"],"
            print "              \"check-action-status\": \"false\""
            print "            },"
            print "            {"
            print "              \"src-path\": \"/apex\","
            print "              \"sandbox-path\": \"/apex\","
            print "              \"sandbox-flags\": [\"bind\", \"rec\"],"
            print "              \"check-action-status\": \"false\""
            in_cp = 0
        }
    ' /root/system/etc/sandbox/appdata-sandbox.json > /run/hoa_debug/appdata-sandbox.json 2>/dev/null \
        && chmod 0644 /run/hoa_debug/appdata-sandbox.json \
        && bind_ro_if_present /run/hoa_debug/appdata-sandbox.json /root/system/etc/sandbox/appdata-sandbox.json \
        && bind_ok=$((bind_ok + 1))
fi
pmsg "stage=3b commercial_chip_prod_binds_ok=${bind_ok}"

# ---------------------------------------------------------------------------
# Stage 3c: Mount Halium 16 Android HAL container + stock OnePlus 12 RO firmware
# Note: Commercial ALN-AL00 system.img is RO EROFS and lacks /android & /apex
# mountpoints, so we mount Halium under /root/mnt/android + /root/mnt/apex AND
# create a tmpfs overlay or expose /android -> /mnt/android inside /root/chip_prod
# (or mount Halium onto pre-existing empty dirs /root/log -> wait: let's check
# existing empty top-level mountpoints in system.img: /root/android or /root/mnt!).
# ---------------------------------------------------------------------------
mount -t tmpfs -o nosuid,mode=0755 tmpfs /root/mnt 2>/dev/null || true
mount --make-slave /root/mnt 2>/dev/null || true
mkdir -p /root/mnt/data /root/mnt/kmodules /root/mnt/android /root/mnt/apex 2>/dev/null || true
mount -t tmpfs -o nosuid,mode=0755 tmpfs /root/mnt/data 2>/dev/null || true
mount --make-shared /root/mnt/data 2>/dev/null || true
mount -t tmpfs -o nosuid,noexec,nodev,mode=0755 tmpfs /root/storage 2>/dev/null || true
cp -a /lib/modules/. /root/mnt/kmodules/ 2>/dev/null || true

# Use /root/android if present in rootfs, else /root/mnt/android
ANDROID_ROOT="/root/android"
APEX_ROOT="/root/apex"
[ -d "$ANDROID_ROOT" ] || ANDROID_ROOT="/root/mnt/android"
[ -d "$APEX_ROOT" ]    || APEX_ROOT="/root/mnt/apex"

mount_ro_opt "/dev/mapper/halium_system${slot}" "$ANDROID_ROOT" ""                || rescue_loop "mount_halium_system"
mount_ro_opt "/dev/mapper/vendor${slot}"        "${ANDROID_ROOT}/vendor" ""       || rescue_loop "mount_stock_vendor"
mount_ro_opt "/dev/mapper/odm${slot}"           "${ANDROID_ROOT}/odm" ""          || true
mount_ro_opt "/dev/mapper/vendor_dlkm${slot}"   "${ANDROID_ROOT}/vendor_dlkm" ""  || true
mount_ro_opt "/dev/mapper/system_dlkm${slot}"   "${ANDROID_ROOT}/system_dlkm" ""  || true
mount_ro_opt "/dev/mapper/halium_apex${slot}"   "$APEX_ROOT" ""                   || true

# Writable ephemeral /android/data/vendor/audio* & /android/data/misc/audio for
# AudioReach PAL/ACDB calibration & runtime state inside audio_host (Halium
# androidd mounts its own private /data tmpfs inside its mount namespace).
if [ -d "${ANDROID_ROOT}/data" ]; then
    mount -t tmpfs -o nosuid,nodev,mode=0755,size=16M tmpfs "${ANDROID_ROOT}/data" 2>/dev/null || true
    mkdir -p "${ANDROID_ROOT}/data/vendor/audio/audio_feature_stats" \
             "${ANDROID_ROOT}/data/vendor/audio/memlog" \
             "${ANDROID_ROOT}/data/vendor/audio/acdbdata/delta" \
             "${ANDROID_ROOT}/data/vendor/audio_dsp" \
             "${ANDROID_ROOT}/data/misc/audio" 2>/dev/null || true
    chmod -R 0777 "${ANDROID_ROOT}/data/vendor" "${ANDROID_ROOT}/data/misc" 2>/dev/null || true
fi

# CRITICAL: Expose Halium QTI Gralloc4/Mapper4 passthrough HAL dir at /vendor/lib64/hw
# (Android libui GraphicBufferMapper calls access("/vendor/lib64/hw/android.hardware.graphics.mapper@4.0-impl*.so")
# BEFORE dlopen; libhybris hooks dlopen but does not remap /vendor/lib64/hw/ in access()).
if [ -d /root/vendor/lib64/hw ] && [ -d "${ANDROID_ROOT}/vendor/lib64/hw" ]; then
    mount --bind "${ANDROID_ROOT}/vendor/lib64/hw" /root/vendor/lib64/hw 2>/dev/null \
        && mount -o bind,remount,ro /root/vendor/lib64/hw 2>/dev/null \
        && pmsg "stage=3c bound /vendor/lib64/hw -> Halium QTI mapper/gralloc" \
        || pmsg "stage=3c warn: bind /vendor/lib64/hw failed"
fi
if [ -d /root/vendor/lib64/egl ] && [ -d "${ANDROID_ROOT}/vendor/lib64/egl" ]; then
    mount --bind "${ANDROID_ROOT}/vendor/lib64/egl" /root/vendor/lib64/egl 2>/dev/null \
        && mount -o bind,remount,ro /root/vendor/lib64/egl 2>/dev/null || true
fi

if [ -b "/dev/mapper/my_product${slot}" ] && [ -d "${ANDROID_ROOT}/my_product" ]; then
    mount_ro_opt "/dev/mapper/my_product${slot}" "${ANDROID_ROOT}/my_product" "" || true
fi

for fwspec in "modem${slot}:${ANDROID_ROOT}/vendor/firmware_mnt:vfat:ro,shortname=lower" \
              "dsp${slot}:${ANDROID_ROOT}/vendor/dsp:ext4:ro,nosuid,nodev" \
              "bluetooth${slot}:${ANDROID_ROOT}/vendor/bt_firmware:vfat:ro,shortname=lower"; do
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
        mount -t "$fwt" -o "$fwo" "$fwdev" "$fwm" 2>/dev/null || true
    fi
done

# Pre-chroot /android symlink so WAFFLE_FW_PATH works before chroot
ln -sfn "$ANDROID_ROOT" /android 2>/dev/null || true

# ---------------------------------------------------------------------------
# Stage 4: Dual-boot safety + Anti-900E Halium masks + Adreno/BOE/S3910 preload
# ---------------------------------------------------------------------------
mkdir -p /dev/disk/by-partlabel 2>/dev/null || true
for ue in /sys/class/block/*/uevent; do
    pn="$(sed -n 's/^PARTNAME=//p' "$ue" | head -n 1)"
    dn="$(sed -n 's/^DEVNAME=//p' "$ue" | head -n 1)"
    [ -n "$pn" ] && [ -n "$dn" ] || continue
    [ "$pn" = "userdata" ] && continue
    ln -sf "/dev/$dn" "/dev/disk/by-partlabel/$pn" 2>/dev/null || true
done

# Mask Kirin fstab.kirin9000s so commercial init never touches Android userdata,
# and mask Kirin proprietary aptouch_daemon/touchscreen cfgs so OnePlus 12
# Synaptics S3910 (touchDaemon + hoa_touch_bridge) owns touch cleanly.
printf '# Masked by hmos6-init: /data pre-mounted on dedicated F2FS hmos6_data; Android userdata untouched\n' > /root/mnt/.hmos6-fstab
for fst in /root/vendor/etc/fstab.kirin9000s /root/vendor/etc/fstab.waffle; do
    [ -f "$fst" ] && mount -o bind,ro /root/mnt/.hmos6-fstab "$fst" 2>/dev/null || true
done
printf '{"jobs":[],"services":[]}\n' > /root/mnt/.hmos6-empty.cfg
for ktp in /root/vendor/etc/init/aptouch_daemon.cfg /root/vendor/etc/init/touchscreen.cfg; do
    [ -f "$ktp" ] && mount -o bind,ro /root/mnt/.hmos6-empty.cfg "$ktp" 2>/dev/null || true
done

# Strip built-in kernel modules from Halium vendor_dlkm modules.dep (proven Oniro v15 fix)
DLKM_DEP="${ANDROID_ROOT}/vendor_dlkm/lib/modules/modules.dep"
DLKM_SED=/root/mnt/.halium-modules.dep.sed
if [ -f "$DLKM_DEP" ]; then
    : > "$DLKM_SED"
    for m in /sys/module/*; do
        [ -e "$m/initstate" ] && continue
        mn="${m##*/}"
        malt="$(printf '%s' "$mn" | tr '_' '-')"
        for ko in "$mn" "$malt"; do
            if [ -f "${ANDROID_ROOT}/system_dlkm/lib/modules/${ko}.ko" ] || [ -f "${ANDROID_ROOT}/vendor_dlkm/lib/modules/${ko}.ko" ]; then
                echo "s@ [^ ]*/${ko}\\.ko@@g" >> "$DLKM_SED"
            fi
        done
    done
    if [ -s "$DLKM_SED" ]; then
        sed -f "$DLKM_SED" "$DLKM_DEP" > /root/mnt/.halium-modules.dep 2>/dev/null \
            && mount --bind /root/mnt/.halium-modules.dep "$DLKM_DEP" 2>/dev/null || true
    fi
fi

# Anti-900E Halium vendor_dlkm mask (100% identical to zero-900E Oniro v15!)
DLKM_LOAD="${ANDROID_ROOT}/vendor_dlkm/lib/modules/modules.load"
BAD_MOD_RE='(^|/)(oplus_bsp_dfr_|oplus_binder_strategy|oplus_sys_hans|oplus_network_|oplus_bsp_kswapd_opt|oplus_bsp_proactive_compact|oplus_bsp_dynamic_readahead|oplus_bsp_ist_down|oplus_freqqos_monitor|qcom_enhance_watchdog|qcom_wdt_core|gh_virt_wdt|mtk_wdt|core_hang_detect|hung_task_enh|gh_panic_notifier|qcom_ramdump|dmesg_dumper|qcom-dload-mode|qcom_dload_mode)'
if [ -f "$DLKM_LOAD" ]; then
    grep -vE "$BAD_MOD_RE" "$DLKM_LOAD" > /root/mnt/.halium-modules.load 2>/dev/null \
        && mount -o bind,ro /root/mnt/.halium-modules.load "$DLKM_LOAD" 2>/dev/null || true
fi
: > /root/mnt/.empty_stub
for bad_ko in \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/oplus_bsp_dfr_*.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/oplus_network_*.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/oplus_binder_strategy.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/oplus_sys_hans.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/oplus_bsp_kswapd_opt.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/oplus_bsp_proactive_compact.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/oplus_bsp_dynamic_readahead.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/oplus_bsp_ist_down.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/oplus_freqqos_monitor.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/qcom_enhance_watchdog.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/qcom-dload-mode.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/qcom_wdt_core.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/gh_virt_wdt.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/mtk_wdt.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/core_hang_detect.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/hung_task_enh.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/gh_panic_notifier.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/qcom_ramdump.ko \
    "${ANDROID_ROOT}"/vendor_dlkm/lib/modules/dmesg_dumper.ko; do
    [ -f "$bad_ko" ] && mount -o bind,ro /root/mnt/.empty_stub "$bad_ko" 2>/dev/null || true
done

# Protect hoa_dbg USB gadget from Halium & Commercial USB configfs init
printf '# Masked by hmos6-init to preserve hoa_dbg USB link\n' > /root/mnt/.masked_usb.rc
for usb_rc in \
    "${ANDROID_ROOT}/vendor/etc/init/hw/init.qcom.usb.rc" \
    "${ANDROID_ROOT}/vendor/etc/init/android.hardware.usb-service.qti.rc"; do
    [ -f "$usb_rc" ] && mount -o bind,ro /root/mnt/.masked_usb.rc "$usb_rc" 2>/dev/null || true
done

# Slim Halium container in RAM tmpfs: mask modem/SE services that crash-loop
# every 5s (~170 forks/min + flags_health_check storms) because remoteproc-mss
# is disabled for Anti-900E safety; physical /android partitions stay untouched.
printf '# Masked by hmos6-init: modem/SE service unused under Anti-900E mode\n' > /root/mnt/.masked_halium_svc.rc
for dead_rc in \
    "${ANDROID_ROOT}/vendor/etc/init/nicmd.rc" \
    "${ANDROID_ROOT}/vendor/etc/init/feature_enabler_client.rc" \
    "${ANDROID_ROOT}/vendor/etc/init/qms.rc" \
    "${ANDROID_ROOT}/vendor/etc/init/qseecomd.rc" \
    "${ANDROID_ROOT}/odm/etc/init/android.hardware.secure_element-service.qti.rc"; do
    [ -f "$dead_rc" ] && mount -o bind,ro /root/mnt/.masked_halium_svc.rc "$dead_rc" 2>/dev/null || true
done
if [ -f "${ANDROID_ROOT}/vendor/etc/init/hw/init.target.rc" ]; then
    awk '
        /^service vendor\.(per_mgr|per_proxy)[[:space:]]/ { skip=1; print "# hoa_masked: " $0; next }
        skip && (/^$/ || /^[^[:space:]#]/) { skip=0 }
        skip { print "# hoa_masked: " $0; next }
        { print }
    ' "${ANDROID_ROOT}/vendor/etc/init/hw/init.target.rc" > /root/mnt/.init.target.slim.rc 2>/dev/null \
        && chmod 0644 /root/mnt/.init.target.slim.rc \
        && mount -o bind,ro /root/mnt/.init.target.slim.rc "${ANDROID_ROOT}/vendor/etc/init/hw/init.target.rc" 2>/dev/null || true
fi
if [ "$(cmdline_param hoa.keep_debug_usb 1)" = "1" ]; then
    printf '{"jobs":[{"name":"init","cmds":["setparam sys.usb.configfs 0","setparam persist.hdc.mode.usb disable","setparam persist.hdc.mode.tcp enable","setparam persist.hdc.port 8712","setparam persist.hdc.control true"]}]}\n' > /root/mnt/.ohos_usb_keepdbg.cfg
    for ousb in \
        /root/vendor/etc/init/init.usb.configfs.cfg \
        /root/vendor/etc/init/init.hw_usb.cfg \
        /root/vendor/etc/init.kirin9000s.usb.cfg \
        /root/vendor/etc/init.product.phone.usb.cfg; do
        [ -f "$ousb" ] && mount -o bind,ro /root/mnt/.ohos_usb_keepdbg.cfg "$ousb" 2>/dev/null || true
    done
    ( first_pass=1
      while true; do
        if ! ip addr show dev usb0 2>/dev/null | grep -q '172\.16\.42\.1/'; then
            ip link set usb0 up 2>/dev/null || true
            ip addr add 172.16.42.1/24 dev usb0 2>/dev/null || true
        fi
        if ! ip addr show dev usb0 2>/dev/null | grep -q '169\.254\.133\.1/'; then
            ip link set usb0 up 2>/dev/null || true
            ip addr add 169.254.133.1/16 dev usb0 2>/dev/null || true
        fi
        if ! ip rule show 2>/dev/null | grep -q '169\.254\.0\.0/16'; then
            ip rule add to 169.254.0.0/16 lookup main prio 1000 2>/dev/null || true
            ip rule add to 172.16.42.0/24 lookup main prio 1001 2>/dev/null || true
        fi
        if [ "$first_pass" = "1" ] || [ ! -w /dev/dri/card0 ]; then
            chmod 0666 /dev/dri/* /dev/kgsl-3d0 /dev/smcinvoke /dev/qseecom /dev/dma_heap/* \
                /dev/input/event* /dev/uinput /dev/tcm_hbp0 /dev/tp_misc /dev/tp_misc1 \
                /dev/code_sign /dev/xpm /dev/auth_ctrl \
                /dev/binderfs/* /dev/binder /dev/hwbinder /dev/vndbinder \
                /sys/class/backlight/*/brightness 2>/dev/null || true
            first_pass=0
        fi
        for hdir in /sys/class/input/input*; do
            if [ "$(cat "$hdir/name" 2>/dev/null)" = "qcom-hv-haptics" ]; then
                for hev in "$hdir"/event*; do
                    [ -c "/dev/input/${hev##*/}" ] && chmod 0666 "/dev/input/${hev##*/}" 2>/dev/null || true
                done
            fi
        done
        if [ -c /dev/snd/controlC0 ] || [ -c /dev/aud_pasthru_adsp ] || [ -c /dev/adsprpc-smd ]; then
            chmod 0666 /dev/snd/* /dev/aud_pasthru_adsp /dev/msm_audio_ion /dev/msm_audio_ion_cma \
                /dev/adsprpc-smd /dev/adsprpc-smd-secure \
                /sys/kernel/snd_card/card_state /sys/kernel/aud_dev/state \
                /sys/kernel/boot_adsp/ssr_defer 2>/dev/null || true
        fi
        for ipc in /sys/kernel/debug/dri/0/encoder*/idle_power_collapse; do
            if [ -r "$ipc" ] && [ "$(cat "$ipc" 2>/dev/null)" != "N" ]; then
                echo N > "$ipc" 2>/dev/null || true
            fi
        done
        sleep 5
      done ) &
fi

# Firmware path + Adreno/Halium env
ANDROID_PREFIX="/android"
[ "$ANDROID_ROOT" = "/root/mnt/android" ] && ANDROID_PREFIX="/mnt/android"
APEX_PREFIX="/apex"
[ "$APEX_ROOT" = "/root/mnt/apex" ] && APEX_PREFIX="/mnt/apex"

WAFFLE_FW_PATH="${ANDROID_PREFIX}/odm/etc/wifi,${ANDROID_PREFIX}/odm/firmware,${ANDROID_PREFIX}/vendor/firmware_mnt/image,${ANDROID_PREFIX}/vendor/firmware,${ANDROID_PREFIX}/vendor/firmware_mnt/image/kiwi,${ANDROID_PREFIX}/vendor/firmware/wlan/qca_cld/kiwi_v2,${ANDROID_PREFIX}/vendor/etc/wifi"
WAFFLE_LIBEGL="${ANDROID_PREFIX}/vendor/lib64/egl/libEGL_adreno.so"
WAFFLE_LIBGLESV2="${ANDROID_PREFIX}/vendor/lib64/egl/libGLESv2_adreno.so"
WAFFLE_LIBGLESV1="${ANDROID_PREFIX}/vendor/lib64/egl/libGLESv1_CM_adreno.so"
WAFFLE_HYBRIS_LD="${ANDROID_PREFIX}/odm/lib64:${ANDROID_PREFIX}/vendor/lib64:${ANDROID_PREFIX}/vendor/lib64/egl:${ANDROID_PREFIX}/vendor/lib64/hw:${ANDROID_PREFIX}/vendor/lib64/soundfx:${ANDROID_PREFIX}/system/lib64:${APEX_PREFIX}/com.android.vndk.v34/lib64:${APEX_PREFIX}/com.android.i18n/lib64:${APEX_PREFIX}/com.android.runtime/lib64/bionic"

if [ -w /sys/module/firmware_class/parameters/path ]; then
    printf '%s' "/android/odm/etc/wifi,/android/odm/firmware,/android/vendor/firmware_mnt/image,/android/vendor/firmware,/android/vendor/firmware_mnt/image/kiwi,/android/vendor/firmware/wlan/qca_cld/kiwi_v2,/android/vendor/etc/wifi" > /sys/module/firmware_class/parameters/path 2>/dev/null || true
fi

cmdline_mod_params() {
    mod_us="$(printf '%s' "$1" | tr '-' '_')"
    mod_hy="$(printf '%s' "$1" | tr '_' '-')"
    out=""
    for tok in $(cat /proc/cmdline 2>/dev/null); do
        case "$tok" in
            "${mod_us}."*=*) p="${tok#${mod_us}.}"; out="${out:+$out }$p" ;;
            "${mod_hy}."*=*) p="${tok#${mod_hy}.}"; out="${out:+$out }$p" ;;
        esac
    done
    printf '%s' "$out"
}

preload_waffle_gfx_touch() {
    gfx_mods="nvmem_qfprom coresight llcc-qcom msm_sysstats msm_hw_fence msm_performance msm_kgsl oplus_bsp_tp_notify msm_ext_display qseecom_proxy smcinvoke_dlkm fsa4480-i2c gh_mem_notifier msm-mmrm gh_irq_lend drm_display_helper hdcp_qseecom_dlkm altmode-glink sync_fence oplus_trackpoint_report msm_drm spi-msm-geni oplus_bsp_tp_custom oplus_bsp_tp_common oplus_bsp_tp_syna_common oplus_bsp_synaptics_tcm2 oplus_bsp_tp_tcm_S3910 oplus_hbp_core oplus_bsp_tp_hbp_syna_s3910"
    g_ok=0
    for m in $gfx_mods; do
        ko="/vendor_dlkm/lib/modules/${m}.ko"
        [ -f "$ko" ] || ko="${ANDROID_ROOT}/vendor_dlkm/lib/modules/${m}.ko"
        if [ -f "$ko" ]; then
            mparams="$(cmdline_mod_params "$m")"
            # shellcheck disable=SC2086
            insmod "$ko" $mparams 2>/dev/null && g_ok=$((g_ok + 1))
        fi
    done
    gi=0
    while [ "$gi" -lt 20 ]; do
        [ -c /dev/dri/card0 ] && [ -c /dev/kgsl-3d0 ] && break
        sleep 0.25 2>/dev/null || sleep 1
        gi=$((gi + 1))
    done
    command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true
    restore_dev_perms
    chmod 0666 /dev/dri/* /dev/kgsl-3d0 /dev/smcinvoke /dev/qseecom /dev/dma_heap/* \
        /dev/input/event* /dev/uinput /dev/tcm_hbp0 /dev/tp_misc /dev/tp_misc1 \
        /sys/class/backlight/*/brightness 2>/dev/null || true
    mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true
    for ipc in /sys/kernel/debug/dri/0/encoder*/idle_power_collapse; do
        [ -w "$ipc" ] && echo N > "$ipc" 2>/dev/null || true
    done
    if [ -x /bin/hoa_touch_bridge ]; then
        /bin/hoa_touch_bridge </dev/null >/run/hoa_debug/touch_bridge.log 2>&1 &
        pmsg "stage=4e started /bin/hoa_touch_bridge pid=$!"
    fi
    pmsg "stage=4e preload_gfx_touch ok=${g_ok} card0=$(test -c /dev/dri/card0 && echo yes || echo no) kgsl=$(test -c /dev/kgsl-3d0 && echo yes || echo no) tcm_hbp0=$(test -c /dev/tcm_hbp0 && echo yes || echo no)"
}
preload_waffle_gfx_touch

# ---------------------------------------------------------------------------
# Stage 5: Bind /proc /sys /dev /sys/fs/selinux + binderfs + shadow cmdline
# ---------------------------------------------------------------------------
mount -t selinuxfs selinuxfs /sys/fs/selinux 2>/dev/null || true
for vf in /proc /sys /dev; do
    mkdir -p "/root${vf}" 2>/dev/null || true
    mount --bind "$vf" "/root${vf}" 2>/dev/null || true
done
mkdir -p /root/sys/fs/selinux 2>/dev/null || true
mount -t selinuxfs selinuxfs /root/sys/fs/selinux 2>/dev/null || true

# Mount binderfs DIRECTLY inside /root/dev/binderfs AFTER /dev is bound to /root/dev,
# so Commercial HarmonyOS 6 PID 1 (after mount --move /root /) sees live 0666
# /dev/binderfs/{binder,hwbinder,vndbinder} and /dev/binder BEFORE samgr starts!
# CRITICAL: NEVER pre-create /dev/binderfs/android-binder as a symlink to binder;
# androidd must provision its own isolated android-binder via BINDER_CTL_ADD so
# Halium servicemanager never collides with Commercial OHOS samgr!
mkdir -p /root/dev/binderfs /root/dev/__properties__ /root/data/vendor/display /root/data/vendor/halium-nv 2>/dev/null || true
mount -t tmpfs -o noexec,nosuid,nodev,mode=0755 tmpfs /root/dev/__properties__ 2>/dev/null || true
mount -t binder binder /root/dev/binderfs -o noexec,nosuid 2>/dev/null || true
if [ -c /root/dev/binderfs/binder ]; then
    ln -sf /dev/binderfs/binder /root/dev/binder 2>/dev/null || true
fi
ln -sf /dev/binderfs/hwbinder /root/dev/hwbinder 2>/dev/null || true
ln -sf /dev/binderfs/vndbinder /root/dev/vndbinder 2>/dev/null || true
chmod 0666 /root/dev/binderfs/* /root/dev/binder /root/dev/hwbinder /root/dev/vndbinder 2>/dev/null || true

# Prevent Commercial HarmonyOS 6 init from writing 'c' to /proc/sysrq-trigger
# (which would otherwise force a kernel panic -> Qualcomm 900E instead of clean reboot).
[ -e /root/proc/sysrq-trigger ] && mount --bind /dev/null /root/proc/sysrq-trigger 2>/dev/null || true

# Shadow /root/proc/cmdline with ohos.boot.sn & selinux permissive guard if requested
if ! grep -q 'ohos.boot.sn=' /proc/cmdline 2>/dev/null; then
    oh_sn="$(sed -n 's/^androidboot\.serialno = "\(.*\)"$/\1/p' /proc/bootconfig 2>/dev/null | tail -n 1)"
    [ -n "$oh_sn" ] || oh_sn="WAFFLEHMOS601"
    echo "ohos.boot.sn=${oh_sn} $(cat /proc/cmdline)" > /dev/.ohos-cmdline
    mount -o bind,ro /dev/.ohos-cmdline /root/proc/cmdline 2>/dev/null || true
fi

[ -x /root/system/bin/init ] || rescue_loop "hmos6_init_missing"

# Stage 5e: Launch Halium 16 androidd with FULL Linux capabilities (incl. CAP_SETPCAP)
# outside Commercial HarmonyOS 6 init's limit_domain/sandbox cap-stripping so Halium
# init's prctl(PR_SET_SECUREBITS) / boringssl_self_test64 / vold / QTI Composer3 /
# Mapper4 / Touch V2 / cnss-daemon start cleanly with 0 EPERM errors.
start_waffle_hmos6_androidd() {
    # Wait briefly for PID 1 to exec /system/bin/init (mount --move /root / complete),
    # then immediately start Halium 16 androidd with full root capabilities so
    # hwservicemanager, QTI Composer3, and QTI Allocator V2 are live BEFORE render_service!
    ai_w=0
    while [ "$ai_w" -lt 30 ]; do
        [ -f /proc/1/root/system/bin/init ] && [ -d /proc/1/root/dev/__properties__ ] && break
        sleep 0.25 2>/dev/null || sleep 1
        ai_w=$((ai_w + 1))
    done
    sleep 1
    mkdir -p /proc/1/root/data/vendor/display /proc/1/root/data/vendor/halium-nv /proc/1/root/dev/__properties__ 2>/dev/null || true
    pmsg "stage=5e launching full-caps /chip_prod/bin/androidd (isolated android-binder + shared __properties__)"
    cd /proc/1/root || return 1
    exec env PATH=/system/bin:/vendor/bin:/bin chroot /proc/1/root /chip_prod/bin/androidd </dev/null >/run/hoa_debug/androidd.log 2>&1
}
start_waffle_hmos6_androidd &

# Stage 5f: Asynchronous post-boot SM8650 ADSP/Audio/Battery/WCN7850 Wi-Fi 7/DT2W
# Anti-900E invariant: wait until BOTH renderservice.ready=true AND Halium cnss-daemon
# are running AND vendor.modprobe has settled before touching remoteproc/ADSP/Wi-Fi.
start_waffle_hmos6_postboot() {
    [ "$(cmdline_param hoa.enable_postboot 1)" = "1" ] || { pmsg "stage=5f postboot disabled by cmdline"; return 0; }
    while true; do
        rs_ok="$(chroot /proc/1/root /system/bin/param get bootevent.renderservice.ready 2>/dev/null | tr -d ' \r\n')"
        if [ "$rs_ok" = "true" ] && [ -n "$(pidof cnss-daemon 2>/dev/null)" ] && [ -z "$(pidof modprobe 2>/dev/null)" ]; then
            break
        fi
        sleep 2
    done
    sleep 3

    AR="$ANDROID_ROOT"
    [ -d "${AR}/odm" ] || AR="/proc/1/root/android"
    mkdir -p /dev/.hoa_fw/kiwi /dev/.hoa_fw/wlan/qca_cld/kiwi_v2 2>/dev/null || true
    cp -f "${AR}/odm/etc/wifi/kiwi/"* /dev/.hoa_fw/kiwi/ 2>/dev/null || true
    cp -f "${AR}/vendor/etc/wifi/kiwi_v2/WCNSS_qcom_cfg.ini" /dev/.hoa_fw/wlan/ 2>/dev/null || true
    cp -f "${AR}/vendor/etc/wifi/kiwi_v2/WCNSS_qcom_cfg.ini" /dev/.hoa_fw/wlan/qca_cld/kiwi_v2/ 2>/dev/null || true
    if [ -w /sys/module/firmware_class/parameters/path ]; then
        printf '%s' "/dev/.hoa_fw,${WAFFLE_FW_PATH}" > /sys/module/firmware_class/parameters/path 2>/dev/null || true
    fi

    # Anti-900E guard: lock out modem remoteproc before qcom_q6v5_pas
    if [ -w /sys/bus/platform/devices/4080000.remoteproc-mss/driver_override ]; then
        echo hoa_disabled > /sys/bus/platform/devices/4080000.remoteproc-mss/driver_override 2>/dev/null || true
    fi

    for m in qcom_ramdump qcom_q6v5_pas adsp_loader_dlkm frpc-adsprpc swr_ctrl_dlkm oplus_audio_extend \
             lpass_cdc_rx_macro_dlkm lpass_cdc_wsa_macro_dlkm lpass_cdc_wsa2_macro_dlkm \
             lpass_cdc_va_macro_dlkm stub_dlkm machine_dlkm; do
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

    # Wait briefly for ADSP to expose 5400 mAh battery + pineapple-mtp-snd-card,
    # then refresh power_host (do NOT kill audio_host; portable audio VDI does
    # not depend on card0 and killing audio_host breaks audio_server's HDI bind).
    bi=0
    while [ "$bi" -lt 15 ]; do
        [ -r /sys/class/power_supply/battery/capacity ] && [ -e /proc/asound/card0 ] && break
        sleep 1
        bi=$((bi + 1))
    done
    # Expose ALSA PCM/control, AudioReach ION/ADSP passthrough, FastRPC ADSP,
    # snd_card state, and PM8550B qcom-hv-haptics evdev nodes immediately after
    # ADSP/vendor_dlkm probe so audio_host (uid 3127) and vibrator_host (uid 3034)
    # open hardware cleanly.
    chmod 0666 /dev/snd/* /dev/aud_pasthru_adsp /dev/msm_audio_ion /dev/msm_audio_ion_cma \
        /dev/adsprpc-smd /dev/adsprpc-smd-secure \
        /dev/video32 /dev/video33 \
        /sys/kernel/snd_card/card_state /sys/kernel/aud_dev/state \
        /sys/kernel/boot_adsp/ssr_defer 2>/dev/null || true
    if [ ! -c /dev/video32 ] && [ -f /vendor_dlkm/lib/modules/msm_video.ko ]; then
        insmod /vendor_dlkm/lib/modules/msm_video.ko 2>/dev/null || true
        sleep 1
        chmod 0666 /dev/video32 /dev/video33 2>/dev/null || true
    fi
    for hdir in /sys/class/input/input*; do
        if [ "$(cat "$hdir/name" 2>/dev/null)" = "qcom-hv-haptics" ]; then
            for hev in "$hdir"/event*; do
                [ -c "/dev/input/${hev##*/}" ] && chmod 0666 "/dev/input/${hev##*/}" 2>/dev/null || true
            done
        fi
    done
    killall power_host 2>/dev/null || true

    # Bring up WCN7850 Wi-Fi 7 (cnss2 + qca_cld3_kiwi_v2 -> wlan0)
    for wm in cnss2 qca_cld3_kiwi_v2; do
        [ -f "/vendor_dlkm/lib/modules/${wm}.ko" ] && insmod "/vendor_dlkm/lib/modules/${wm}.ko" 2>/dev/null || true
    done
    sleep 1
    killall cnss-daemon 2>/dev/null || true
    sleep 2
    [ -w /sys/kernel/cnss/fs_ready ] && echo 1 > /sys/kernel/cnss/fs_ready 2>/dev/null || true
    fi_w=0
    while [ "$fi_w" -lt 15 ]; do
        [ -d /sys/class/net/wlan0 ] && break
        sleep 1
        fi_w=$((fi_w + 1))
    done
    if [ ! -d /sys/class/net/wlan0 ] && [ -f /vendor_dlkm/lib/modules/qca_cld3_kiwi_v2.ko ]; then
        rmmod qca_cld3_kiwi_v2 2>/dev/null || true
        insmod /vendor_dlkm/lib/modules/qca_cld3_kiwi_v2.ko 2>/dev/null || true
        sleep 2
    fi

    # Arm Synaptics S3910 Double-Tap-to-Wake via Halium IOplusTouch AIDL
    # and bring up SM8650 ADSP QSH sensors (multihal refresh after sscrpcd +
    # real Android SensorService overriding minimediaservice's empty stub).
    NSENTER_BIN=""
    if command -v nsenter >/dev/null 2>&1; then
        NSENTER_BIN="nsenter"
    elif [ -x /bin/busybox ]; then
        NSENTER_BIN="/bin/busybox nsenter"
    fi
    tp_pid="$(pidof vendor-oplus-hardware-touch-V2-service 2>/dev/null | awk '{print $1}')"
    if [ -n "$tp_pid" ] && [ -n "$NSENTER_BIN" ]; then
        # shellcheck disable=SC2086
        $NSENTER_BIN -t "$tp_pid" -m -p -u -i /system/bin/service call vendor.oplus.hardware.touch.IOplusTouch/default 4 i32 0 i32 1 s16 1 >/dev/null 2>&1 || true
        # shellcheck disable=SC2086
        $NSENTER_BIN -t "$tp_pid" -m -p -u -i /system/bin/service call vendor.oplus.hardware.touch.IOplusTouch/default 4 i32 0 i32 21 s16 2 >/dev/null 2>&1 || true
        pmsg "stage=5f armed Synaptics S3910 DT2W via IOplusTouch AIDL (pid=${tp_pid})"
    fi
    sm_pid="$(pidof servicemanager 2>/dev/null | awk '{print $1}')"
    if [ -n "$sm_pid" ] && [ -n "$NSENTER_BIN" ]; then
        # Restart android.hardware.sensors-service.multihal if it booted before
        # frpc-adsprpc.ko + sscrpcd brought ADSP sensorspd online (sees <= 1 sensor).
        # shellcheck disable=SC2086
        sns_cnt="$($NSENTER_BIN -t "$sm_pid" -m -p /system/bin/dumpsys android.hardware.sensors.ISensors/default 2>/dev/null | awk '/# of non-dynamic sensors/ {print $NF; exit}')"
        case "$sns_cnt" in
            ''|*[!0-9]*) sns_cnt=0 ;;
        esac
        if [ "$sns_cnt" -lt 5 ]; then
            mh_pid="$(pidof android.hardware.sensors-service.multihal 2>/dev/null | awk '{print $1}')"
            [ -n "$mh_pid" ] && kill -9 "$mh_pid" 2>/dev/null || true
            si_w=0
            while [ "$si_w" -lt 8 ]; do
                sleep 1
                # shellcheck disable=SC2086
                sns_cnt="$($NSENTER_BIN -t "$sm_pid" -m -p /system/bin/dumpsys android.hardware.sensors.ISensors/default 2>/dev/null | awk '/# of non-dynamic sensors/ {print $NF; exit}')"
                case "$sns_cnt" in
                    ''|*[!0-9]*) sns_cnt=0 ;;
                esac
                [ "$sns_cnt" -ge 10 ] && break
                si_w=$((si_w + 1))
            done
        fi
        # Launch real Halium /system/bin/sensorservice to replace minimediaservice's stub
        if [ -z "$(pidof sensorservice 2>/dev/null)" ]; then
            # shellcheck disable=SC2086
            $NSENTER_BIN -t "$sm_pid" -m -p /system/bin/sh -c 'nohup /system/bin/sensorservice >/dev/null 2>&1 &' 2>/dev/null || true
            sleep 3
        fi
        # Ensure Commercial sensors SA (SA:3601) re-queries sensor_host once
        # Halium SensorService + sensor_host's ConnectWorker are populated.
        sleep 2
        sens_sa_pid="$(pidof sensors 2>/dev/null | awk '{print $1}')"
        if [ -n "$sens_sa_pid" ]; then
            if ! chroot /proc/1/root /system/bin/hidumper -s 3601 -a -l 2>/dev/null | grep -qiE 'bmi26x|ak0991x|tcs3720|gravity'; then
                kill -9 "$sens_sa_pid" 2>/dev/null || true
                sleep 2
            fi
        fi
        pmsg "stage=5f sm8650 sensors multihal_cnt=${sns_cnt} sensorservice_pid=$(pidof sensorservice 2>/dev/null | awk '{print $1}') sensors_sa_pid=$(pidof sensors 2>/dev/null | awk '{print $1}')"
    fi

    # Satisfy Commercial HarmonyOS 6 init's 180s boot_detector watchdog once
    # WMS fullscreen & RenderService are live (prevents PID 1 sysrq crash at t~187s),
    # and disable /proc/sysrq-trigger crash while keeping hoa_debugd/hoa_watchdog reboot(2).
    wi_bc=0
    while [ "$wi_bc" -lt 25 ]; do
        wms_ok="$(chroot /proc/1/root /system/bin/param get bootevent.wms.fullscreen.ready 2>/dev/null | tr -d ' \r\n')"
        [ "$wms_ok" = "true" ] && break
        sleep 1
        wi_bc=$((wi_bc + 1))
    done
    chroot /proc/1/root /system/bin/param set bootevent.boot.completed true 2>/dev/null || true
    echo 0 > /proc/sys/kernel/sysrq 2>/dev/null || true

    # Apply OnePlus 12 factory SM8650 Qualcomm WALT + Input Boost + Bus DCVS
    # (DDR/LLCC/UBWCP/L3/DDRQOS) tuning (excluding any swap/zram writes), since
    # Halium Android init never triggers stock vendor post_boot-pineapple.sh.
    if [ -d /proc/sys/walt ]; then
        echo 0 > /proc/sys/walt/sched_boost 2>/dev/null || true
        echo 1190400 > /proc/sys/walt/sched_max_freq_partial_halt 2>/dev/null || true
        echo 0 > /proc/sys/walt/sched_sbt_delay_windows 2>/dev/null || true
        echo 0x60 > /proc/sys/walt/sched_sbt_pause_cpus 2>/dev/null || true
        echo "95 95 95" > /proc/sys/walt/sched_upmigrate 2>/dev/null || true
        echo "85 85 85" > /proc/sys/walt/sched_downmigrate 2>/dev/null || true
        echo 400 > /proc/sys/walt/sched_group_upmigrate 2>/dev/null || true
        echo 380 > /proc/sys/walt/sched_group_downmigrate 2>/dev/null || true
        echo 1 > /proc/sys/walt/sched_walt_rotate_big_tasks 2>/dev/null || true
        echo 400000000 > /proc/sys/walt/sched_coloc_downmigrate_ns 2>/dev/null || true
        echo "16000000 16000000 16000000 16000000 16000000 16000000 16000000 5000000" > /proc/sys/walt/sched_coloc_busy_hyst_cpu_ns 2>/dev/null || true
        echo 248 > /proc/sys/walt/sched_coloc_busy_hysteresis_enable_cpus 2>/dev/null || true
        echo "10 10 10 10 10 10 10 95" > /proc/sys/walt/sched_coloc_busy_hyst_cpu_busy_pct 2>/dev/null || true
        echo "8500000 8500000 8500000 8500000 8500000 8500000 8500000 2000000" > /proc/sys/walt/sched_util_busy_hyst_cpu_ns 2>/dev/null || true
        echo 255 > /proc/sys/walt/sched_util_busy_hysteresis_enable_cpus 2>/dev/null || true
        echo "1 1 1 1 1 1 1 15" > /proc/sys/walt/sched_util_busy_hyst_cpu_util 2>/dev/null || true
        echo 40 > /proc/sys/walt/sched_cluster_util_thres_pct 2>/dev/null || true
        echo 30 > /proc/sys/walt/sched_idle_enough 2>/dev/null || true
        echo 10 > /proc/sys/walt/sched_ed_boost 2>/dev/null || true
        echo 1000 > /proc/sys/walt/sched_min_task_util_for_colocation 2>/dev/null || true
        echo 28 > /proc/sys/walt/sched_pipeline_cpus 2>/dev/null || true
        echo 325 > /proc/sys/walt/walt_low_latency_task_threshold 2>/dev/null || true
        echo "1077 1077 1077" > /proc/sys/walt/sched_early_upmigrate 2>/dev/null || true
        echo "1204 1204 1204" > /proc/sys/walt/sched_early_downmigrate 2>/dev/null || true
        echo "1440000 0 0 0 0 0 0 0" > /proc/sys/walt/input_boost/input_boost_freq 2>/dev/null || true
        echo 100 > /proc/sys/walt/input_boost/input_boost_ms 2>/dev/null || true
    fi
    for cpup in /sys/devices/system/cpu/cpufreq/policy*; do
        [ -w "$cpup/scaling_governor" ] && echo walt > "$cpup/scaling_governor" 2>/dev/null || true
        echo 0 > "$cpup/walt/down_rate_limit_us" 2>/dev/null || true
        echo 0 > "$cpup/walt/up_rate_limit_us" 2>/dev/null || true
        echo 1 > "$cpup/walt/pl" 2>/dev/null || true
    done
    echo 787200  > /sys/devices/system/cpu/cpufreq/policy0/walt/rtg_boost_freq 2>/dev/null || true
    echo 844800  > /sys/devices/system/cpu/cpufreq/policy2/walt/rtg_boost_freq 2>/dev/null || true
    echo 844800  > /sys/devices/system/cpu/cpufreq/policy5/walt/rtg_boost_freq 2>/dev/null || true
    echo 902400  > /sys/devices/system/cpu/cpufreq/policy7/walt/rtg_boost_freq 2>/dev/null || true
    echo 1344000 > /sys/devices/system/cpu/cpufreq/policy0/walt/hispeed_freq 2>/dev/null || true
    echo 1612800 > /sys/devices/system/cpu/cpufreq/policy2/walt/hispeed_freq 2>/dev/null || true
    echo 1612800 > /sys/devices/system/cpu/cpufreq/policy5/walt/hispeed_freq 2>/dev/null || true
    echo 1593600 > /sys/devices/system/cpu/cpufreq/policy7/walt/hispeed_freq 2>/dev/null || true
    echo 556800  > /sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq 2>/dev/null || true
    echo 614400  > /sys/devices/system/cpu/cpufreq/policy2/scaling_min_freq 2>/dev/null || true
    echo 499200  > /sys/devices/system/cpu/cpufreq/policy5/scaling_min_freq 2>/dev/null || true
    echo 672000  > /sys/devices/system/cpu/cpufreq/policy7/scaling_min_freq 2>/dev/null || true
    echo 0 > /proc/sys/kernel/sched_util_clamp_min_rt_default 2>/dev/null || true

    # Tune SM8650 Bus DCVS (DDR / LLCC / UBWCP / L3 / DDRQOS) to OnePlus 12 factory zones
    bus_dcvs="/sys/devices/system/cpu/bus_dcvs"
    if [ -d "$bus_dcvs" ]; then
        for bdev in "$bus_dcvs"/*; do
            [ -r "$bdev/hw_min_freq" ] && [ -w "$bdev/boost_freq" ] && cat "$bdev/hw_min_freq" > "$bdev/boost_freq" 2>/dev/null || true
        done
        for bw in "$bus_dcvs"/UBWCP/*bwmon-ubwcp; do
            [ -d "$bw" ] || continue
            echo "5931 7980 10437 16113" > "$bw/mbps_zones" 2>/dev/null || true
            echo 4 > "$bw/sample_ms" 2>/dev/null || true
            echo 80 > "$bw/io_percent" 2>/dev/null || true
            echo 20 > "$bw/hist_memory" 2>/dev/null || true
            echo 5 > "$bw/hyst_length" 2>/dev/null || true
            echo 1 > "$bw/idle_length" 2>/dev/null || true
            echo 30 > "$bw/down_thres" 2>/dev/null || true
            echo 0 > "$bw/guard_band_mbps" 2>/dev/null || true
            echo 250 > "$bw/up_scale" 2>/dev/null || true
            echo 1600 > "$bw/idle_mbps" 2>/dev/null || true
            echo 710000 > "$bw/max_freq" 2>/dev/null || true
            echo 40 > "$bw/window_ms" 2>/dev/null || true
        done
        for bw in "$bus_dcvs"/LLCC/*bwmon-llcc; do
            [ -d "$bw" ] || continue
            echo "4577 7110 9155 12298 14236 16265" > "$bw/mbps_zones" 2>/dev/null || true
            echo 4 > "$bw/sample_ms" 2>/dev/null || true
            echo 80 > "$bw/io_percent" 2>/dev/null || true
            echo 20 > "$bw/hist_memory" 2>/dev/null || true
            echo 5 > "$bw/hyst_length" 2>/dev/null || true
            echo 1 > "$bw/idle_length" 2>/dev/null || true
            echo 30 > "$bw/down_thres" 2>/dev/null || true
            echo 0 > "$bw/guard_band_mbps" 2>/dev/null || true
            echo 250 > "$bw/up_scale" 2>/dev/null || true
            echo 1600 > "$bw/idle_mbps" 2>/dev/null || true
            echo 806000 > "$bw/max_freq" 2>/dev/null || true
            echo 40 > "$bw/window_ms" 2>/dev/null || true
        done
        for bw in "$bus_dcvs"/DDR/*bwmon-ddr; do
            [ -d "$bw" ] || continue
            echo "2086 5931 7980 10437 12157 14060 16113" > "$bw/mbps_zones" 2>/dev/null || true
            echo 4 > "$bw/sample_ms" 2>/dev/null || true
            echo 80 > "$bw/io_percent" 2>/dev/null || true
            echo 20 > "$bw/hist_memory" 2>/dev/null || true
            echo 5 > "$bw/hyst_length" 2>/dev/null || true
            echo 1 > "$bw/idle_length" 2>/dev/null || true
            echo 30 > "$bw/down_thres" 2>/dev/null || true
            echo 0 > "$bw/guard_band_mbps" 2>/dev/null || true
            echo 250 > "$bw/up_scale" 2>/dev/null || true
            echo 1600 > "$bw/idle_mbps" 2>/dev/null || true
            echo 2736000 > "$bw/max_freq" 2>/dev/null || true
            echo 40 > "$bw/window_ms" 2>/dev/null || true
        done
        for lf in "$bus_dcvs"/*/*latfloor; do [ -w "$lf/ipm_ceil" ] && echo 25000 > "$lf/ipm_ceil" 2>/dev/null || true; done
        for lg in "$bus_dcvs"/L3/*gold; do [ -w "$lg/ipm_ceil" ] && echo 4000 > "$lg/ipm_ceil" 2>/dev/null || true; done
        for lp in "$bus_dcvs"/L3/*prime; do [ -w "$lp/ipm_ceil" ] && echo 20000 > "$lp/ipm_ceil" 2>/dev/null || true; done
        for qg in "$bus_dcvs"/DDRQOS/*gold; do [ -w "$qg/ipm_ceil" ] && echo 50 > "$qg/ipm_ceil" 2>/dev/null || true; done
        for qp in "$bus_dcvs"/DDRQOS/*prime; do [ -w "$qp/ipm_ceil" ] && echo 100 > "$qp/ipm_ceil" 2>/dev/null || true; done
    fi

    # Safe /data/log space hygiene guard (protects 1.5 GiB ohos_data_b from F2FS
    # >98% GC slowdown & ENOSPC; NEVER touches /data/log/dict, /data/app, or user data).
    data_avail_kb="$(df -k /proc/1/root/data 2>/dev/null | awk 'NR==2{print $4}')"
    if [ -n "$data_avail_kb" ] && [ "$data_avail_kb" -lt 65536 ] 2>/dev/null; then
        rm -f /proc/1/root/data/log/warninglog/* \
              /proc/1/root/data/log/eventlog/* \
              /proc/1/root/data/log/hiview/sys_warning/* \
              /proc/1/root/data/log/hiview/eventlog/* \
              /proc/1/root/data/log/faultlog/faultlogger/* \
              /proc/1/root/data/log/faultlog/temp/* \
              /proc/1/root/data/log/hilog/*.gz 2>/dev/null || true
        pmsg "stage=5f pruned stale /data/log archives (was avail_kb=${data_avail_kb})"
    fi
    pmsg "stage=5f hmos6_postboot done adsp=$(cat /sys/class/remoteproc/remoteproc1/state 2>/dev/null || echo na) card0=$(test -e /proc/asound/card0 && echo yes || echo no) wlan0=$(test -d /sys/class/net/wlan0 && echo yes || echo no) touchDaemon=$(pidof touchDaemon 2>/dev/null || echo none) boot_completed=true walt_tuned=1"
}
start_waffle_hmos6_postboot </dev/null >"${HOA_RUN_DIR}/postboot_bringup.log" 2>&1 &

pmsg "stage=6 switch_root+exec Commercial HarmonyOS 6 /system/bin/init (Adreno 750 + QTI HWC3 + CodeSign/XPM)"
echo "exec_hmos6_init" > "${HOA_RUN_DIR}/stage" 2>/dev/null || true
mount --make-private / 2>/dev/null || true
cd /root || rescue_loop "chdir_root_failed"
mount --move /root / || rescue_loop "move_root_failed"
exec env \
    PATH=/system/bin:/vendor/bin:/bin \
    HOME=/ \
    TERM=linux \
    LIBEGL="${WAFFLE_LIBEGL}" \
    LIBGLESV2="${WAFFLE_LIBGLESV2}" \
    LIBGLESV1="${WAFFLE_LIBGLESV1}" \
    HYBRIS_EGLPLATFORM=ohos \
    HYBRIS_EGLPLATFORM_DIR=/chip_prod/lib64/hybris \
    HYBRIS_LINKER_DIR=/chip_prod/lib64/hybris/linker \
    HYBRIS_GRALLOC_VERSION=4 \
    HYBRIS_LD_LIBRARY_PATH="${WAFFLE_HYBRIS_LD}" \
    chroot . /system/bin/init
rescue_loop "exec_hmos6_init_failed"
