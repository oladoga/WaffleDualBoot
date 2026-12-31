// SPDX-License-Identifier: Apache-2.0
/*
 * Pure Apache-2.0 OpenHarmony Battery V2.0 HDI Service Implementation
 * (/vendor/lib64/libbattery_interface_service_2.0.z.so) for OnePlus 12
 * (SM8650 / waffle) running HarmonyOS 7.0.0.111.
 *
 * Loaded by unmodified /vendor/lib64/libbattery_driver.z.so +
 * /vendor/lib64/libbattery_stub_2.0.z.so (cfi=False) inside power_host.
 *
 * Fixes all four live SM8650 telemetry gaps:
 *   1. Normalizes remainEnergy (mAh -> uAh) to match totalEnergy (5400000 uAh).
 *   2. Populates real pluggedMaxCurrent / pluggedMaxVoltage from usb + oplus_chg.
 *   3. Maps OnePlus 12 SuperVOOC / VOOC / PPS / PD / AirVOOC charging state to
 *      HarmonyOS ChargeType (0..6) and GetBatteryConfig("charger_type") -> icon_type
 *      (eliminating all /sys/class/hw_power/power_ui/icon_type & current_avg -17 errors).
 *   4. Pushes real-time BatteryInfo updates via NETLINK_KOBJECT_UEVENT + periodic
 *      heartbeat to battery_service so lockscreen / statusbar / BatteryCare stay live.
 */
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <hdf_base.h>
#include <hdf_log.h>
#include "v2_0/ibattery_interface.h"
#include "oplus_chg_telemetry.h"

#undef HDF_LOG_TAG
#define HDF_LOG_TAG hoa_battery_v2

namespace OHOS {
namespace HDI {
namespace Battery {
namespace V2_0 {

namespace {

static void FillBatteryInfo(const HoaBatteryTelemetry &t, BatteryInfo &info, const char *uevent)
{
    info.capacity          = t.capacity;
    info.voltage           = t.voltageUv;
    info.temperature       = t.temperatureDeciC;
    info.healthState       = t.healthState;
    info.pluggedType       = t.pluggedType;
    info.pluggedMaxCurrent = t.pluggedMaxCurrentUa;
    info.pluggedMaxVoltage = t.pluggedMaxVoltageUv;
    info.chargeState       = t.chargeState;
    info.chargeCounter     = t.chargeCounterUah;
    info.totalEnergy       = t.totalEnergyUah;
    info.curAverage        = t.curAvgMa;
    info.curNow            = t.curNowMa;
    info.remainEnergy      = t.remainEnergyUah;
    info.present           = static_cast<int8_t>(t.present ? 1 : 0);
    info.technology        = t.technology;
    info.uevent            = uevent ? uevent : "SUBSYSTEM=power_supply";
}

} // namespace

class HoaBatteryInterfaceImpl : public IBatteryInterface {
public:
    HoaBatteryInterfaceImpl() : running_(false), pendingInitialPush_(false), nlFd_(-1) {}

    ~HoaBatteryInterfaceImpl() override
    {
        StopLoop();
    }

    int32_t Register(const sptr<IBatteryCallback> &event) override
    {
        {
            std::lock_guard<std::mutex> lk(cbMtx_);
            callback_ = event;
        }
        /* NEVER invoke callback_->Update() synchronously inside Register()!
         * powermgr holds its internal BatteryService mutex across Register(),
         * so a synchronous re-entrant Binder callback deadlocks powermgr &
         * stalls com.ohos.sceneboard. Deliver the initial snapshot from the
         * background uevent loop ~100ms after Register() returns. */
        pendingInitialPush_.store(true);
        StartLoopIfNeeded();
        HDF_LOGI("%{public}s: battery callback registered (async initial push)", __func__);
        return HDF_SUCCESS;
    }

    int32_t UnRegister() override
    {
        {
            std::lock_guard<std::mutex> lk(cbMtx_);
            callback_ = nullptr;
        }
        return HDF_SUCCESS;
    }

    int32_t ChangePath(const std::string &path) override
    {
        (void)path;
        return HDF_SUCCESS;
    }

    int32_t GetCapacity(int32_t &capacity) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        capacity = t.capacity;
        return HDF_SUCCESS;
    }

    int32_t GetVoltage(int32_t &voltage) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        voltage = t.voltageUv;
        return HDF_SUCCESS;
    }

    int32_t GetTemperature(int32_t &temperature) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        temperature = t.temperatureDeciC;
        return HDF_SUCCESS;
    }

    int32_t GetHealthState(BatteryHealthState &healthState) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        healthState = static_cast<BatteryHealthState>(t.healthState);
        return HDF_SUCCESS;
    }

    int32_t GetPluggedType(BatteryPluggedType &pluggedType) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        pluggedType = static_cast<BatteryPluggedType>(t.pluggedType);
        return HDF_SUCCESS;
    }

    int32_t GetChargeState(BatteryChargeState &chargeState) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        chargeState = static_cast<BatteryChargeState>(t.chargeState);
        return HDF_SUCCESS;
    }

    int32_t GetPresent(bool &present) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        present = (t.present != 0);
        return HDF_SUCCESS;
    }

    int32_t GetTechnology(std::string &technology) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        technology = t.technology;
        return HDF_SUCCESS;
    }

    int32_t GetTotalEnergy(int32_t &totalEnergy) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        totalEnergy = t.totalEnergyUah;
        return HDF_SUCCESS;
    }

    int32_t GetCurrentAverage(int32_t &curAverage) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        curAverage = t.curAvgMa;
        return HDF_SUCCESS;
    }

    int32_t GetCurrentNow(int32_t &curNow) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        curNow = t.curNowMa;
        return HDF_SUCCESS;
    }

    int32_t GetRemainEnergy(int32_t &remainEnergy) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        remainEnergy = t.remainEnergyUah;
        return HDF_SUCCESS;
    }

    int32_t GetBatteryInfo(BatteryInfo &info) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        FillBatteryInfo(t, info, "SUBSYSTEM=power_supply");
        return HDF_SUCCESS;
    }

    int32_t SetChargingLimit(const std::vector<ChargingLimit> &chargingLimit) override
    {
        (void)chargingLimit;
        return HDF_SUCCESS;
    }

    int32_t GetChargeType(ChargeType &type) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        type = static_cast<ChargeType>(t.chargeType);
        return HDF_SUCCESS;
    }

    int32_t SetBatteryConfig(const std::string &sceneName, const std::string &value) override
    {
        (void)sceneName;
        (void)value;
        return HDF_SUCCESS;
    }

    int32_t GetBatteryConfig(const std::string &sceneName, std::string &value) override
    {
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        char buf[64] = "";
        if (sceneName == "charger_type" || sceneName == "icon_type") {
            snprintf(buf, sizeof(buf), "%d", t.iconType);
            value = buf;
            return HDF_SUCCESS;
        }
        if (sceneName == "turbo_status") {
            snprintf(buf, sizeof(buf), "%d", t.turboActive);
            value = buf;
            return HDF_SUCCESS;
        }
        if (sceneName == "soc_decimal") {
            snprintf(buf, sizeof(buf), "%d", t.capacity * 100);
            value = buf;
            return HDF_SUCCESS;
        }
        if (sceneName == "weak_charge") {
            value = "0";
            return HDF_SUCCESS;
        }
        if (sceneName == "display_max_power" || sceneName == "max_power") {
            snprintf(buf, sizeof(buf), "%d", t.displayPowerW);
            value = buf;
            return HDF_SUCCESS;
        }
        value = "0";
        return HDF_SUCCESS;
    }

    int32_t IsBatteryConfigSupported(const std::string &sceneName, bool &value) override
    {
        value = (sceneName == "charger_type" || sceneName == "turbo_status" ||
                 sceneName == "soc_decimal" || sceneName == "weak_charge" ||
                 sceneName == "display_max_power" || sceneName == "max_power");
        return HDF_SUCCESS;
    }

private:
    void PushUpdate(const char *uevent)
    {
        sptr<IBatteryCallback> cb;
        {
            std::lock_guard<std::mutex> lk(cbMtx_);
            cb = callback_;
        }
        if (cb == nullptr) return;
        HoaBatteryTelemetry t;
        hoa_read_oplus_telemetry("", &t);
        BatteryInfo info;
        FillBatteryInfo(t, info, uevent);
        HDF_LOGI("oplus_batt c=%{public}d v=%{public}d cur=%{public}d t=%{public}d pt=%{public}d cs=%{public}d pmc=%{public}d pmv=%{public}d re=%{public}d te=%{public}d ct=%{public}d icon=%{public}d w=%{public}d",
                 t.capacity, t.voltageUv, t.curNowMa, t.temperatureDeciC,
                 t.pluggedType, t.chargeState, t.pluggedMaxCurrentUa, t.pluggedMaxVoltageUv,
                 t.remainEnergyUah, t.totalEnergyUah, t.chargeType, t.iconType, t.displayPowerW);
        (void)cb->Update(info);
    }

    void StartLoopIfNeeded()
    {
        bool expected = false;
        if (!running_.compare_exchange_strong(expected, true)) return;
        worker_ = std::thread([this]() { UeventLoop(); });
    }

    void StopLoop()
    {
        if (!running_.exchange(false)) return;
        if (nlFd_ >= 0) {
            close(nlFd_);
            nlFd_ = -1;
        }
        if (worker_.joinable()) {
            worker_.join();
        }
    }

    void UeventLoop()
    {
        int fd = socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
        if (fd >= 0) {
            int bufSz = 64 * 1024;
            setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &bufSz, sizeof(bufSz));
            struct sockaddr_nl sa;
            memset(&sa, 0, sizeof(sa));
            sa.nl_family = AF_NETLINK;
            sa.nl_pid = static_cast<uint32_t>(getpid());
            sa.nl_groups = 1;
            if (bind(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) != 0) {
                close(fd);
                fd = -1;
            }
        }
        nlFd_ = fd;

        char ubuf[4096];
        while (running_.load()) {
            if (pendingInitialPush_.exchange(false)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                if (running_.load()) {
                    PushUpdate("SUBSYSTEM=power_supply");
                }
            }
            if (fd >= 0) {
                struct pollfd pfd = { fd, POLLIN, 0 };
                /* Kernel NETLINK_KOBJECT_UEVENT wakes poll() immediately on any
                 * power_supply/oplus_chg change; use a 30s safety fallback to avoid
                 * unnecessary 2s standby CPU wakeups. */
                int rc = poll(&pfd, 1, 30000);
                if (!running_.load()) break;
                if (rc > 0 && (pfd.revents & POLLIN)) {
                    ssize_t n = recv(fd, ubuf, sizeof(ubuf) - 1, MSG_DONTWAIT);
                    if (n > 0) {
                        ubuf[n] = '\0';
                        bool relevant = false;
                        for (ssize_t i = 0; i < n; ) {
                            const char *s = ubuf + i;
                            if (strstr(s, "SUBSYSTEM=power_supply") || strstr(s, "SUBSYSTEM=oplus_chg")) {
                                relevant = true;
                                break;
                            }
                            i += static_cast<ssize_t>(strlen(s)) + 1;
                        }
                        if (relevant) {
                            PushUpdate("SUBSYSTEM=power_supply");
                        }
                    }
                } else if (rc == 0) {
                    PushUpdate("SUBSYSTEM=power_supply");
                }
            } else {
                std::this_thread::sleep_for(std::chrono::seconds(15));
                if (running_.load()) {
                    PushUpdate("SUBSYSTEM=power_supply");
                }
            }
        }
        if (fd >= 0) {
            close(fd);
            nlFd_ = -1;
        }
    }

    std::mutex cbMtx_;
    sptr<IBatteryCallback> callback_;
    std::atomic<bool> running_;
    std::atomic<bool> pendingInitialPush_;
    int nlFd_;
    std::thread worker_;
};

extern "C" __attribute__((visibility("default"), used))
IBatteryInterface *BatteryInterfaceImplGetInstance(void)
{
    return new (std::nothrow) HoaBatteryInterfaceImpl();
}

} // namespace V2_0
} // namespace Battery
} // namespace HDI
} // namespace OHOS
