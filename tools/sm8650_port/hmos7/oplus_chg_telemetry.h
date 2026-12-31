/* SPDX-License-Identifier: Apache-2.0 */
/*
 * OnePlus 12 (SM8650 / waffle) oplus_chg_v2 + Linux power_supply telemetry
 * bridge for HarmonyOS 7 (power_host Battery V2.0 + battery_extra_host BMS).
 *
 * Translates real hardware fuel gauge and SuperVOOC/VOOC/PPS/PD/AirVOOC
 * charging state from /sys/class/power_supply/{battery,usb} and
 * /sys/class/oplus_chg/{battery,usb,common,wireless} into normalized
 * HarmonyOS BatteryInfo, ChargeType, and power_ui attributes:
 *   - Fixes 1000x remainEnergy vs totalEnergy mismatch (charge_now mAh -> uAh)
 *   - Computes accurate pluggedMaxCurrent / pluggedMaxVoltage / wattage (mW)
 *   - Maps SuperVOOC / VOOC / PPS / PD / Wireless to HarmonyOS ChargeType (0..6)
 *     and Huawei power_ui icon_type (0..4) + display_max_power (W).
 *
 * Pure original open-source C/C++ header. Zero commercial bytes.
 */
#ifndef HOA_OPLUS_CHG_TELEMETRY_H
#define HOA_OPLUS_CHG_TELEMETRY_H

#include <ctype.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

/* OpenHarmony ohos.hdi.battery.v2_0 enums */
enum HoaBatteryHealth {
    HOA_HEALTH_UNKNOWN     = 0,
    HOA_HEALTH_GOOD        = 1,
    HOA_HEALTH_OVERHEAT    = 2,
    HOA_HEALTH_OVERVOLTAGE = 3,
    HOA_HEALTH_COLD        = 4,
    HOA_HEALTH_DEAD        = 5,
};

enum HoaBatteryChargeState {
    HOA_CHG_STATE_NONE    = 0,
    HOA_CHG_STATE_ENABLE  = 1,
    HOA_CHG_STATE_DISABLE = 2,
    HOA_CHG_STATE_FULL    = 3,
};

enum HoaBatteryPluggedType {
    HOA_PLUGGED_NONE     = 0,
    HOA_PLUGGED_AC       = 1,
    HOA_PLUGGED_USB      = 2,
    HOA_PLUGGED_WIRELESS = 3,
};

enum HoaChargeType {
    HOA_CTYPE_NONE                 = 0,
    HOA_CTYPE_WIRED_NORMAL         = 1,
    HOA_CTYPE_WIRED_QUICK          = 2,
    HOA_CTYPE_WIRED_SUPER_QUICK    = 3,
    HOA_CTYPE_WIRELESS_NORMAL      = 4,
    HOA_CTYPE_WIRELESS_QUICK       = 5,
    HOA_CTYPE_WIRELESS_SUPER_QUICK = 6,
};

typedef struct HoaBatteryTelemetry {
    int32_t capacity;             /* 0..100 % */
    int32_t voltageUv;            /* microvolts, e.g. 4372000 */
    int32_t temperatureDeciC;     /* 0.1 deg C, e.g. 275 = 27.5 C */
    int32_t healthState;          /* HoaBatteryHealth */
    int32_t pluggedType;          /* HoaBatteryPluggedType */
    int32_t pluggedMaxCurrentUa;  /* microamps, e.g. 2000000..10000000 */
    int32_t pluggedMaxVoltageUv;  /* microvolts, e.g. 5000000..11000000 */
    int32_t chargeState;          /* HoaBatteryChargeState */
    int32_t chargeCounterUah;     /* microamp-hours */
    int32_t totalEnergyUah;       /* microamp-hours, e.g. 5400000 */
    int32_t remainEnergyUah;      /* microamp-hours, e.g. 5193000 (normalized) */
    int32_t curNowMa;             /* milliamps */
    int32_t curAvgMa;             /* milliamps */
    int32_t cycleCount;           /* charge cycles */
    int32_t sohPct;               /* battery health % (0..100) */
    int32_t designCapMah;         /* 5400 mAh on OnePlus 12 */
    int32_t chargeType;           /* HoaChargeType (0..6) */
    int32_t iconType;             /* Huawei power_ui/icon_type (0..4) */
    int32_t displayPowerW;        /* Watts for UI display, e.g. 10, 65, 80, 100 */
    int32_t adapterPowerMw;       /* milliwatts */
    int32_t present;              /* 0 or 1 */
    int32_t usbOnline;            /* 0 or 1 */
    int32_t wirelessOnline;       /* 0 or 1 */
    int32_t fastChgActive;        /* 0 or 1 (SuperVOOC / VOOC / PPS) */
    int32_t turboActive;          /* 0 or 1 (>= 60 W SuperVOOC) */
    char technology[32];
} HoaBatteryTelemetry;

static inline bool hoa_sysfs_read_str(const char *root, const char *rel, char *buf, size_t cap)
{
    if (!rel || !buf || cap < 2) return false;
    char path[256];
    if (root && root[0] != '\0')
        snprintf(path, sizeof(path), "%s%s", root, rel);
    else
        snprintf(path, sizeof(path), "%s", rel);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) {
        buf[0] = '\0';
        return false;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '\t'))
        buf[--n] = '\0';
    return n > 0;
}

static inline bool hoa_sysfs_read_i32(const char *root, const char *rel, int32_t *out)
{
    char buf[64];
    if (!out || !hoa_sysfs_read_str(root, rel, buf, sizeof(buf))) return false;
    const char *p = buf;
    while (*p == ' ' || *p == '\t') p++;
    bool neg = false;
    if (*p == '-') { neg = true; p++; }
    else if (*p == '+') { p++; }
    if (*p < '0' || *p > '9') return false;
    int64_t acc = 0;
    while (*p >= '0' && *p <= '9') {
        acc = acc * 10 + (*p - '0');
        if (acc > 2147483648LL) return false;
        p++;
    }
    int64_t val = neg ? -acc : acc;
    if (val < -2147483648LL || val > 2147483647LL) return false;
    *out = (int32_t)val;
    return true;
}

static inline int32_t hoa_parse_health_str(const char *s)
{
    if (!s || !s[0]) return HOA_HEALTH_GOOD;
    if (strcasecmp(s, "Good") == 0) return HOA_HEALTH_GOOD;
    if (strcasecmp(s, "Overheat") == 0) return HOA_HEALTH_OVERHEAT;
    if (strcasecmp(s, "Dead") == 0) return HOA_HEALTH_DEAD;
    if (strcasecmp(s, "Over voltage") == 0) return HOA_HEALTH_OVERVOLTAGE;
    if (strcasecmp(s, "Cold") == 0) return HOA_HEALTH_COLD;
    return HOA_HEALTH_UNKNOWN;
}

static inline int32_t hoa_parse_status_str(const char *s)
{
    if (!s || !s[0]) return HOA_CHG_STATE_NONE;
    if (strcasecmp(s, "Charging") == 0) return HOA_CHG_STATE_ENABLE;
    if (strcasecmp(s, "Discharging") == 0 || strcasecmp(s, "Not charging") == 0)
        return HOA_CHG_STATE_DISABLE;
    if (strcasecmp(s, "Full") == 0) return HOA_CHG_STATE_FULL;
    return HOA_CHG_STATE_NONE;
}

static inline void hoa_read_oplus_telemetry(const char *sysfs_root, HoaBatteryTelemetry *t)
{
    if (!t) return;
    memset(t, 0, sizeof(*t));
    t->capacity = 50;
    t->voltageUv = 4000000;
    t->temperatureDeciC = 250;
    t->healthState = HOA_HEALTH_GOOD;
    t->chargeState = HOA_CHG_STATE_NONE;
    t->pluggedType = HOA_PLUGGED_NONE;
    t->present = 1;
    t->designCapMah = 5400;
    t->totalEnergyUah = 5400000;
    t->sohPct = 100;
    snprintf(t->technology, sizeof(t->technology), "Li-ion");

    char sbuf[128];
    int32_t v = 0;

    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/battery/capacity", &v)) {
        if (v < 0) v = 0;
        if (v > 100) v = 100;
        t->capacity = v;
    }
    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/battery/voltage_now", &v) && v > 0) {
        t->voltageUv = (v < 20000) ? (v * 1000) : v;
    }
    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/battery/temp", &v)) {
        t->temperatureDeciC = v;
    }
    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/battery/present", &v)) {
        t->present = v ? 1 : 0;
    }
    if (hoa_sysfs_read_str(sysfs_root, "/sys/class/power_supply/battery/health", sbuf, sizeof(sbuf))) {
        t->healthState = hoa_parse_health_str(sbuf);
    }
    if (hoa_sysfs_read_str(sysfs_root, "/sys/class/power_supply/battery/status", sbuf, sizeof(sbuf))) {
        t->chargeState = hoa_parse_status_str(sbuf);
    }
    if (hoa_sysfs_read_str(sysfs_root, "/sys/class/power_supply/battery/technology", sbuf, sizeof(sbuf))) {
        snprintf(t->technology, sizeof(t->technology), "%s", sbuf);
    }
    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/battery/charge_counter", &v)) {
        t->chargeCounterUah = v;
    }
    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/battery/cycle_count", &v) && v >= 0) {
        t->cycleCount = v;
    } else if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/battery/battery_cc", &v) && v >= 0) {
        t->cycleCount = v;
    }
    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/battery/design_capacity", &v) && v > 0) {
        t->designCapMah = v;
    }
    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/battery/battery_soh", &v) && v > 0 && v <= 100) {
        t->sohPct = v;
    }

    /* Normalize totalEnergy and remainEnergy both to uAh (fixing the 1000x mAh/uAh mismatch!) */
    int32_t fullUah = 0;
    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/battery/charge_full", &v) && v > 0) {
        fullUah = (v < 100000) ? (v * 1000) : v;
    } else if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/battery/charge_full_design", &v) && v > 0) {
        fullUah = (v < 100000) ? (v * 1000) : v;
    } else {
        fullUah = t->designCapMah * 1000;
    }
    t->totalEnergyUah = fullUah;

    int32_t remUah = 0;
    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/battery/charge_now", &v) && v > 0) {
        remUah = (v < 100000 && fullUah >= 1000000) ? (v * 1000) : v;
    } else {
        remUah = (int32_t)(((int64_t)fullUah * t->capacity) / 100);
    }
    if (remUah > fullUah && fullUah > 0) remUah = fullUah;
    t->remainEnergyUah = remUah;

    /* Real-time & average current (mA): avoid missing /sys/class/power_supply//current_avg */
    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/battery/current_now", &v)) {
        t->curNowMa = v;
    }
    if (hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/battery/current_avg", &v)) {
        t->curAvgMa = v;
    } else {
        t->curAvgMa = t->curNowMa;
    }

    /* Wired USB & oplus_chg SuperVOOC / PPS / PD / Wireless telemetry */
    int32_t usbOnline = 0;
    int32_t usbVmax = 0, usbVnow = 0, usbImax = 0;
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/usb/online", &usbOnline);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/usb/voltage_max", &usbVmax);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/usb/voltage_now", &usbVnow);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/power_supply/usb/current_max", &usbImax);

    char usbTypeStr[128] = "";
    (void)hoa_sysfs_read_str(sysfs_root, "/sys/class/power_supply/usb/usb_type", usbTypeStr, sizeof(usbTypeStr));

    int32_t voocIng = 0, fastChg = 0, ppsIng = 0, ppsPower = 0, fastChgType = 0;
    int32_t adapterPower = 0, cpaPower = 0, uiPower = 0, wlMode = 0, wlType = 0;
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/battery/voocchg_ing", &voocIng);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/battery/fast_charge", &fastChg);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/battery/ppschg_ing", &ppsIng);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/battery/ppschg_power", &ppsPower);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/usb/fast_chg_type", &fastChgType);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/common/adapter_power", &adapterPower);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/common/cpa_power", &cpaPower);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/common/ui_power", &uiPower);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/wireless/wireless_mode", &wlMode);
    (void)hoa_sysfs_read_i32(sysfs_root, "/sys/class/oplus_chg/wireless/wireless_type", &wlType);

    t->usbOnline = usbOnline ? 1 : 0;
    t->wirelessOnline = (wlMode > 0 || wlType > 0) ? 1 : 0;

    /* Normalize power readings to milliwatts (ui_power / ppschg_power may be W or mW) */
    int32_t pUiMw = (uiPower > 0 && uiPower < 500) ? (uiPower * 1000) : (uiPower > 0 ? uiPower : 0);
    int32_t pPpsMw = (ppsPower > 0 && ppsPower < 500) ? (ppsPower * 1000) : (ppsPower > 0 ? ppsPower : 0);
    int32_t pAdpMw = (adapterPower > 0 && adapterPower < 500) ? (adapterPower * 1000) : (adapterPower > 0 ? adapterPower : 0);
    int32_t pCpaMw = (cpaPower > 0 && cpaPower < 500) ? (cpaPower * 1000) : (cpaPower > 0 ? cpaPower : 0);
    int32_t bestMw = pUiMw;
    if (pPpsMw > bestMw) bestMw = pPpsMw;
    if (pAdpMw > bestMw) bestMw = pAdpMw;
    if (pCpaMw > bestMw) bestMw = pCpaMw;
    if (bestMw == 0 && usbOnline && usbVmax > 0 && usbImax > 0) {
        bestMw = (int32_t)(((int64_t)usbVmax * (int64_t)usbImax) / 1000000000LL);
    }

    bool isSdp = (strstr(usbTypeStr, "[SDP]") != NULL);
    bool isFastUsbType = (strstr(usbTypeStr, "[PD]") != NULL ||
                          strstr(usbTypeStr, "[PD_PPS]") != NULL ||
                          strstr(usbTypeStr, "[PD_DRP]") != NULL ||
                          strstr(usbTypeStr, "[DCP]") != NULL ||
                          strstr(usbTypeStr, "[BrickID]") != NULL);

    if (t->wirelessOnline) {
        t->pluggedType = HOA_PLUGGED_WIRELESS;
        t->adapterPowerMw = bestMw > 0 ? bestMw : 5000;
        t->displayPowerW = (t->adapterPowerMw + 500) / 1000;
        t->pluggedMaxVoltageUv = (t->displayPowerW >= 25) ? 20000000 : 9000000;
        t->pluggedMaxCurrentUa = (int32_t)(((int64_t)t->adapterPowerMw * 1000000LL) /
                                           (t->pluggedMaxVoltageUv / 1000));
        if (t->adapterPowerMw >= 25000) {
            t->chargeType = HOA_CTYPE_WIRELESS_SUPER_QUICK;
            t->iconType = 4;
            t->fastChgActive = 1;
            t->turboActive = (t->adapterPowerMw >= 45000) ? 1 : 0;
        } else if (t->adapterPowerMw >= 12000) {
            t->chargeType = HOA_CTYPE_WIRELESS_QUICK;
            t->iconType = 2;
            t->fastChgActive = 1;
        } else {
            t->chargeType = HOA_CTYPE_WIRELESS_NORMAL;
            t->iconType = 1;
        }
    } else if (t->usbOnline) {
        bool isSuper = (voocIng > 0 || fastChg > 0 || pPpsMw >= 25000 || pUiMw >= 25000 ||
                        (bestMw >= 25000 && !isSdp));
        bool isQuick = (!isSuper) && (ppsIng > 0 || fastChgType > 0 || bestMw >= 15000 ||
                        strstr(usbTypeStr, "[PD_PPS]") != NULL || strstr(usbTypeStr, "[PD]") != NULL);

        t->pluggedType = (isSuper || isQuick || isFastUsbType || !isSdp) ? HOA_PLUGGED_AC : HOA_PLUGGED_USB;
        if (isSdp && !isSuper && !isQuick)
            t->pluggedType = HOA_PLUGGED_USB;

        t->adapterPowerMw = bestMw > 0 ? bestMw : (isSdp ? 2500 : 10000);
        t->displayPowerW = (t->adapterPowerMw + 500) / 1000;
        if (t->displayPowerW < 1) t->displayPowerW = 5;

        int32_t vmaxUv = usbVmax > 0 ? usbVmax : (usbVnow > 0 ? usbVnow : 5000000);
        if (isSuper && vmaxUv < 10000000) vmaxUv = 10000000; /* SuperVOOC dual-cell 10V-11V */
        t->pluggedMaxVoltageUv = vmaxUv;

        int32_t imaxUa = usbImax > 0 ? usbImax : 0;
        int32_t calcUa = (vmaxUv >= 1000000)
            ? (int32_t)(((int64_t)t->adapterPowerMw * 1000000LL) / (vmaxUv / 1000))
            : 0;
        if (calcUa > imaxUa) imaxUa = calcUa;
        if (imaxUa <= 0) imaxUa = isSdp ? 500000 : 2000000;
        t->pluggedMaxCurrentUa = imaxUa;

        if (isSuper) {
            t->chargeType = HOA_CTYPE_WIRED_SUPER_QUICK;
            t->iconType = (t->adapterPowerMw >= 60000) ? 4 : 3;
            t->fastChgActive = 1;
            t->turboActive = (t->adapterPowerMw >= 60000) ? 1 : 0;
        } else if (isQuick) {
            t->chargeType = HOA_CTYPE_WIRED_QUICK;
            t->iconType = 2;
            t->fastChgActive = 1;
        } else {
            t->chargeType = HOA_CTYPE_WIRED_NORMAL;
            t->iconType = 1;
        }
    } else {
        t->pluggedType = HOA_PLUGGED_NONE;
        t->pluggedMaxCurrentUa = 0;
        t->pluggedMaxVoltageUv = t->voltageUv;
        t->chargeType = HOA_CTYPE_NONE;
        t->iconType = 0;
        t->displayPowerW = 0;
        t->adapterPowerMw = 0;
    }
}

#ifdef __cplusplus
}
#endif

#endif /* HOA_OPLUS_CHG_TELEMETRY_H */
