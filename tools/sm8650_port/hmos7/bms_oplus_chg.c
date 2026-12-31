/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Open-source SM8650 / OnePlus 12 (waffle) oplus_chg_v2 BMS plugin
 * (/vendor/lib64/libbms_hidl_interface.so).
 *
 * Loaded via dlopen("libbms_hidl_interface.so") by unmodified HarmonyOS 7
 * /vendor/lib64/libbattery_extra_interface_service_1.0.z.so inside
 * battery_extra_host (cfi=False).
 *
 * Serves Huawei power_ui / batterycare_service tags (icon_type,
 * display_max_power, max_power, turbo_support, turbo_charge_status,
 * direct_charge_succ, batt_cycle, batt_cur_fcc, batt_rated_fcc, batt_rm,
 * soc_decimal, usb_online, charger_online, wireless_online, etc.) directly
 * from OnePlus 12 /sys/class/power_supply + /sys/class/oplus_chg sysfs.
 *
 * Zero commercial bytes. Pure Apache-2.0 implementation.
 */
#define _GNU_SOURCE
#include "oplus_chg_telemetry.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define BMS_EXPORT __attribute__((visibility("default")))

/* OpenHarmony musl libc.so exports __errno_location(), not bionic __errno(). */
#ifndef BMS_HOST_TEST
#ifdef errno
#undef errno
#endif
extern int *__errno_location(void);
#define errno (*__errno_location())
#endif

static const char *g_sysfs_root = "";

#ifdef BMS_HOST_TEST
void hoa_bms_set_sysfs_root_for_test(const char *root)
{
    g_sysfs_root = root ? root : "";
}
#endif

BMS_EXPORT int PowerHidlGetState(const char *tag, char *out)
{
    if (!tag || !out) return -1;
    HoaBatteryTelemetry t;
    hoa_read_oplus_telemetry(g_sysfs_root, &t);

    if (strcmp(tag, "icon_type") == 0 || strcmp(tag, "charger_type") == 0) {
        snprintf(out, 1024, "%d", t.iconType);
        return 0;
    }
    if (strcmp(tag, "display_max_power") == 0 || strcmp(tag, "max_power") == 0 ||
        strcmp(tag, "inner_max_power") == 0) {
        snprintf(out, 1024, "%d", t.displayPowerW);
        return 0;
    }
    if (strcmp(tag, "turbo_support") == 0) {
        snprintf(out, 1024, "1");
        return 0;
    }
    if (strcmp(tag, "turbo_charge_status") == 0 || strcmp(tag, "turbo_status") == 0) {
        snprintf(out, 1024, "%d", t.turboActive);
        return 0;
    }
    if (strcmp(tag, "direct_charge_succ") == 0 || strcmp(tag, "wireless_succ") == 0) {
        snprintf(out, 1024, "%d", t.fastChgActive);
        return 0;
    }
    if (strcmp(tag, "usb_online") == 0) {
        snprintf(out, 1024, "%d", t.usbOnline);
        return 0;
    }
    if (strcmp(tag, "wireless_online") == 0) {
        snprintf(out, 1024, "%d", t.wirelessOnline);
        return 0;
    }
    if (strcmp(tag, "charger_online") == 0 || strcmp(tag, "adaptor_online") == 0) {
        snprintf(out, 1024, "%d", (t.usbOnline || t.wirelessOnline) ? 1 : 0);
        return 0;
    }
    if (strcmp(tag, "charge_done_status") == 0) {
        snprintf(out, 1024, "%d", (t.chargeState == HOA_CHG_STATE_FULL) ? 1 : 0);
        return 0;
    }
    if (strcmp(tag, "batt_cycle") == 0) {
        snprintf(out, 1024, "%d", t.cycleCount);
        return 0;
    }
    if (strcmp(tag, "batt_cur_fcc") == 0) {
        snprintf(out, 1024, "%d", t.totalEnergyUah / 1000);
        return 0;
    }
    if (strcmp(tag, "batt_rated_fcc") == 0) {
        snprintf(out, 1024, "%d", t.designCapMah);
        return 0;
    }
    if (strcmp(tag, "batt_rm") == 0) {
        snprintf(out, 1024, "%d", t.remainEnergyUah / 1000);
        return 0;
    }
    if (strcmp(tag, "soc_decimal") == 0) {
        snprintf(out, 1024, "%d", t.capacity * 100);
        return 0;
    }
    if (strcmp(tag, "batt_brand") == 0) {
        snprintf(out, 1024, "oplus");
        return 0;
    }
    if (strcmp(tag, "batt_cathode_type") == 0) {
        snprintf(out, 1024, "graphite");
        return 0;
    }
    if (strcmp(tag, "battery_used_degree") == 0) {
        int32_t deg = 100 - t.sohPct;
        if (deg < 0) deg = 0;
        snprintf(out, 1024, "%d", deg);
        return 0;
    }
    if (strcmp(tag, "thermal_reason") == 0) {
        snprintf(out, 1024, "none");
        return 0;
    }
    if (strcmp(tag, "adaptor_type") == 0) {
        snprintf(out, 1024, "%d", t.chargeType);
        return 0;
    }
    if (strcmp(tag, "batt_status") == 0) {
        snprintf(out, 1024, "%d", t.chargeState);
        return 0;
    }
    if (strcmp(tag, "batt_removed") == 0 || strcmp(tag, "battery_abnormal") == 0 ||
        strcmp(tag, "basp_coul_vdec") == 0 || strcmp(tag, "nondc_vterm_dec") == 0 ||
        strcmp(tag, "soc_control") == 0 || strcmp(tag, "recharge_from_charge_done") == 0) {
        snprintf(out, 1024, "0");
        return 0;
    }
    if (strcmp(tag, "battery_sn") == 0) {
        snprintf(out, 1024, "SM8650BATT0001");
        return 0;
    }
    if (strcmp(tag, "ichg_limit") == 0 || strcmp(tag, "cccv_ichg_ratio") == 0 ||
        strcmp(tag, "battery_online_sop") == 0 || strcmp(tag, "battery_offline_sop") == 0) {
        snprintf(out, 1024, "100");
        return 0;
    }
    if (strcmp(tag, "capacity") == 0) {
        snprintf(out, 1024, "%d", t.capacity);
        return 0;
    }
    if (strcmp(tag, "psy Battery status") == 0) {
        const char *st = (t.chargeState == HOA_CHG_STATE_FULL) ? "Full" :
                         (t.chargeState == HOA_CHG_STATE_ENABLE ? "Charging" : "Discharging");
        snprintf(out, 1024, "%s", st);
        return 0;
    }
    if (strcmp(tag, "adp_product_type") == 0 || strcmp(tag, "power_debug_enable") == 0) {
        snprintf(out, 1024, "0");
        return 0;
    }
    out[0] = '\0';
    return -1;
}

BMS_EXPORT int PowerHidlSetState(const char *tag, const char *val)
{
    (void)tag;
    (void)val;
    /* Read-only safe telemetry bridge: acknowledge non-destructive UI hints cleanly */
    return 0;
}

BMS_EXPORT int PowerHidlFactoryTest(const char *tag, const void *params, char *out)
{
    (void)params;
    if (!tag || !out) return -1;
    out[0] = '\0';
    return 0;
}
