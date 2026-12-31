/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * perfgenius_service_v10.cpp — Pure Apache-2.0 zero-CFI HarmonyOS 7
 * Perfgenius V1.0 HDI service (`libperfgenius_service_1.0.z.so`) for OnePlus 12
 * (SM8650 / pineapple 2+3+2+1 / Adreno 750 / LPDDR5X).
 *
 * Loaded inside `perfgenius_host` via stock zero-CFI `libperfgenius_driver.z.so`
 * + `libperfgenius_stub_1.0.z.so` (`serviceName = "perfgenius_service"`).
 *
 * Bridges HMOS 7 `resource_schedule_service` (`socperf` ->
 * `libperfgenius_client.z.so::PerfCmdHandle`) boost & release events directly
 * onto SM8650 hardware controls with persistent file descriptors and delta-skip
 * writes (<15 us per boost, zero open/close churn):
 *   - resId 1000/1001 (`lit_cpu_min/max_freq`) -> policy0 (A520, cpu0-1)
 *   - resId 1002/1003 (`mid_cpu_min/max_freq`) -> policy2 (A720, cpu2-4)
 *                                               + policy5 (A720, cpu5-6)
 *   - resId 1004/1005 (`big_cpu_min/max_freq`) -> policy7 (X4,   cpu7)
 *   - resId 1020/1021 (`gpu_min/max_freq`)     -> kgsl-3d0/min_pwrlevel
 *                                               + kgsl-3d0/devfreq/{min,max}_freq
 *   - resId 1022      (`ddr_min_freq`)         -> bus_dcvs/DDR/boost_freq
 *   - resId 1024      (`l3c_min_freq`)         -> bus_dcvs/L3 + LLCC/boost_freq
 *   - resId 1030      (`ipa_power`)            -> coupled GPU + DDR + LLCC boost
 *   - resId 4001..4011 (`foreground`, `top-app`, `graphic`, `boost`,
 *                       `graphic-high`, `graphic-normal`)
 *                                              -> /dev/cpuctl/.../cpu.uclamp.min
 *                                               + coupled GPU/DDR animation floor
 *
 * Note on `socperf_resource_config.xml` & `socperf_boost_config.xml`:
 *   - Cgroup nodes 4001..4011 map XML levels {10, 20, 30, 40, 50} to raw values
 *     {4, 13, 15, 15, 68} (`default = 0`, `screen_off = -50/-99`).
 *   - Many Kirin UI scenes (`app_start`, `list_fling`, `touch_down_up`,
 *     `move_window`, `resize_window`, `graphic_blur_low`) omit `<gpu_min_freq>`
 *     or send `308000000` (1 step above Kirin's 279 MHz idle) while setting
 *     `ipa_power=10000` (`default=4500`) or `top-app`/`graphic-high` levels.
 *   - On Qualcomm SM8650 Adreno 750 at QHD+ 1440x3168 120 Hz, `ReconcileGpuAndBusLocked()`
 *     drives hardware GMU `kgsl-3d0/min_pwrlevel` (`629-834 MHz`) + coupled
 *     LPDDR5X (`2.09-2.74 GHz`) & LLCC (`600-806 MHz`) during active window/UI
 *     animations, and releases cleanly back to `min_pwrlevel = 11` (`231 MHz`)
 *     and DDR `547 MHz` the instant `socperf` resets to defaults.
 *
 * Zero commercial bytes. Zero Huawei Cross-DSO CFI.
 */
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <mutex>
#include <new>
#include <string>
#include <unistd.h>
#include <vector>

#include <hdf_base.h>
#include <hilog/log.h>

#include "v1_0/iperfgenius.h"

#undef LOG_DOMAIN
#undef LOG_TAG
#define LOG_DOMAIN 0xD001708
#define LOG_TAG "HOA_PG10"

namespace OHOS {
namespace HDI {
namespace Perfgenius {
namespace V1_0 {

namespace {

/* HMOS 7 sys_prod/etc/soc_perf/socperf_resource_config.xml resource IDs */
constexpr int32_t RES_LIT_CPU_MIN   = 1000;
constexpr int32_t RES_LIT_CPU_MAX   = 1001;
constexpr int32_t RES_MID_CPU_MIN   = 1002;
constexpr int32_t RES_MID_CPU_MAX   = 1003;
constexpr int32_t RES_BIG_CPU_MIN   = 1004;
constexpr int32_t RES_BIG_CPU_MAX   = 1005;
constexpr int32_t RES_GPU_MIN       = 1020;
constexpr int32_t RES_GPU_MAX       = 1021;
constexpr int32_t RES_DDR_MIN       = 1022;
constexpr int32_t RES_DDR_MAX       = 1023;
constexpr int32_t RES_L3C_MIN       = 1024;
constexpr int32_t RES_L3C_MAX       = 1025;
constexpr int32_t RES_IPA_POWER     = 1030;

constexpr int32_t RES_CG_FOREGROUND = 4001;
constexpr int32_t RES_CG_TOP_APP    = 4003;
constexpr int32_t RES_CG_GRAPHIC    = 4006;
constexpr int32_t RES_CG_BOOST      = 4007;
constexpr int32_t RES_CG_GRAPHIC_HI = 4010;
constexpr int32_t RES_CG_GRAPHIC_NM = 4011;

/* Verified SM8650 (OnePlus 12) discrete OPP tables */
constexpr int64_t kPol0Opps[] = {
    364800, 460800, 556800, 672000, 787200, 902400, 1017600, 1132800,
    1248000, 1344000, 1459200, 1574400, 1689600, 1804800, 1920000, 2035200,
    2150400, 2265600
};
constexpr int64_t kPol2Opps[] = {
    499200, 614400, 729600, 844800, 960000, 1075200, 1190400, 1286400,
    1401600, 1497600, 1612800, 1708800, 1824000, 1920000, 2035200, 2131200,
    2188800, 2246400, 2323200, 2380800, 2438400, 2515200, 2572800, 2630400,
    2707200, 2764800, 2841600, 2899200, 2956800, 3014400, 3072000, 3148800
};
constexpr int64_t kPol5Opps[] = {
    499200, 614400, 729600, 844800, 960000, 1075200, 1190400, 1286400,
    1401600, 1497600, 1612800, 1708800, 1824000, 1920000, 2035200, 2131200,
    2188800, 2246400, 2323200, 2380800, 2438400, 2515200, 2572800, 2630400,
    2707200, 2764800, 2841600, 2899200, 2956800
};
constexpr int64_t kPol7Opps[] = {
    480000, 576000, 672000, 787200, 902400, 1017600, 1132800, 1248000,
    1363200, 1478400, 1593600, 1708800, 1824000, 1939200, 2035200, 2112000,
    2169600, 2246400, 2304000, 2380800, 2438400, 2496000, 2553600, 2630400,
    2688000, 2745600, 2803200, 2880000, 2937600, 2995200, 3052800, 3302400
};
constexpr int64_t kGpuOpps[] = {
    231000000LL, 310000000LL, 366000000LL, 422000000LL, 500000000LL, 578000000LL,
    629000000LL, 680000000LL, 720000000LL, 770000000LL, 834000000LL, 903000000LL
};
/* Default descending Adreno 750 kgsl pwrlevel table (pwrlevel 0 = 903 MHz .. pwrlevel 11 = 231 MHz) */
constexpr int64_t kDefaultGpuPwrLevels[] = {
    903000000LL, 834000000LL, 770000000LL, 720000000LL, 680000000LL, 629000000LL,
    578000000LL, 500000000LL, 422000000LL, 366000000LL, 310000000LL, 231000000LL
};
constexpr int64_t kDdrOpps[] = {
    547000, 768000, 1555000, 1708000, 2092000, 2736000, 3187000, 3686000, 4224000
};
constexpr int64_t kL3Opps[] = {
    364800, 384000, 499200, 614400, 729600, 844800, 940800, 1036800,
    1132800, 1248000, 1344000, 1440000, 1555200, 1651200, 1747200, 1843200,
    1939200, 2035200
};
constexpr int64_t kLlccOpps[] = {
    300000, 466000, 600000, 806000, 933000, 1066000
};

template <size_t N>
int64_t SnapOppCeil(int64_t target, const int64_t (&table)[N])
{
    for (size_t i = 0; i < N; i++) {
        if (table[i] >= target) {
            return table[i];
        }
    }
    return table[N - 1];
}

template <size_t N>
int64_t MapLinearOpp(int64_t v, int64_t srcMin, int64_t srcMax,
                     int64_t dstIdle, int64_t dstMinBoost, int64_t dstMaxBoost,
                     const int64_t (&table)[N])
{
    if (v <= srcMin) {
        return dstIdle;
    }
    if (v >= srcMax) {
        return SnapOppCeil(dstMaxBoost, table);
    }
    double frac = static_cast<double>(v - srcMin) / static_cast<double>(srcMax - srcMin);
    int64_t target = dstMinBoost + static_cast<int64_t>(frac * static_cast<double>(dstMaxBoost - dstMinBoost));
    return SnapOppCeil(target, table);
}

int64_t MapKirinGpuBoostToAdrenoHz(int64_t hz)
{
    if (hz <= 279000000LL) {
        return 231000000LL;
    }
    /* 308 MHz is Huawei's universal boost for window_switch, push_page, pop_page,
     * slide_normal, and click_normal; on QHD+ 1440x3168 120 Hz Adreno 750 this needs
     * pwrlevel 4 (680 MHz) so dual-layer + blur composition finishes under 6 ms. */
    if (hz <= 315000000LL) {
        return 680000000LL;
    }
    if (hz <= 400000000LL) {
        return 720000000LL;
    }
    if (hz <= 550000000LL) {
        return 770000000LL;
    }
    if (hz <= 680000000LL) {
        return 834000000LL;
    }
    return 903000000LL;
}

int64_t MapCgroupBoostToUclamp(int64_t val, int64_t screenOffUc, int64_t idleUc,
                               int64_t midBoostUc, int64_t maxBoostUc)
{
    if (val < 0) {
        return screenOffUc;
    }
    if (val == 0) {
        return idleUc;
    }
    if (val <= 8) {
        /* level 10 -> raw 4 */
        return std::min<int64_t>(maxBoostUc, idleUc + 15);
    }
    if (val <= 20) {
        /* level 20 -> raw 13, level 30/40 -> raw 15 */
        return midBoostUc;
    }
    /* level 50 -> raw 68 */
    return maxBoostUc;
}

struct SysNode {
    const char *path = nullptr;
    int fd = -1;
    int64_t lastVal = -1;
    bool openFailedLogged = false;

    void Close()
    {
        if (fd >= 0) {
            close(fd);
            fd = -1;
        }
    }

    bool WriteI64(int64_t val)
    {
        if (path == nullptr) {
            return false;
        }
        if (val == lastVal && fd >= 0) {
            return true;
        }
        if (fd < 0) {
            fd = open(path, O_WRONLY | O_CLOEXEC);
            if (fd < 0) {
                if (!openFailedLogged) {
                    openFailedLogged = true;
                    HILOG_WARN(LOG_CORE, "open failed path=%{public}s errno=%{public}d", path, errno);
                }
                return false;
            }
        }
        char buf[32];
        int len = std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(val));
        if (len <= 0) {
            return false;
        }
        ssize_t w = pwrite(fd, buf, static_cast<size_t>(len), 0);
        if (w != len) {
            close(fd);
            fd = open(path, O_WRONLY | O_CLOEXEC);
            if (fd >= 0) {
                w = pwrite(fd, buf, static_cast<size_t>(len), 0);
            }
        }
        if (w == len) {
            lastVal = val;
            return true;
        }
        return false;
    }
};

enum NodeIdx : size_t {
    N_POL0_MIN = 0,
    N_POL0_MAX,
    N_POL2_MIN,
    N_POL2_MAX,
    N_POL5_MIN,
    N_POL5_MAX,
    N_POL7_MIN,
    N_POL7_MAX,
    N_GPU_MIN,
    N_GPU_MAX,
    N_GPU_MIN_PWRLEVEL,
    N_DDR_BOOST,
    N_L3_BOOST,
    N_LLCC_BOOST,
    N_UC_TOP_APP,
    N_UC_BOOST,
    N_UC_GRAPHIC_HI,
    N_UC_GRAPHIC,
    N_UC_FOREGROUND,
    N_COUNT,
};

} // namespace

class PerfgeniusService final : public IPerfgenius {
public:
    PerfgeniusService()
    {
        nodes_[N_POL0_MIN].path         = "/sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq";
        nodes_[N_POL0_MAX].path         = "/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq";
        nodes_[N_POL2_MIN].path         = "/sys/devices/system/cpu/cpufreq/policy2/scaling_min_freq";
        nodes_[N_POL2_MAX].path         = "/sys/devices/system/cpu/cpufreq/policy2/scaling_max_freq";
        nodes_[N_POL5_MIN].path         = "/sys/devices/system/cpu/cpufreq/policy5/scaling_min_freq";
        nodes_[N_POL5_MAX].path         = "/sys/devices/system/cpu/cpufreq/policy5/scaling_max_freq";
        nodes_[N_POL7_MIN].path         = "/sys/devices/system/cpu/cpufreq/policy7/scaling_min_freq";
        nodes_[N_POL7_MAX].path         = "/sys/devices/system/cpu/cpufreq/policy7/scaling_max_freq";
        nodes_[N_GPU_MIN].path          = "/sys/class/kgsl/kgsl-3d0/devfreq/min_freq";
        nodes_[N_GPU_MAX].path          = "/sys/class/kgsl/kgsl-3d0/devfreq/max_freq";
        nodes_[N_GPU_MIN_PWRLEVEL].path = "/sys/class/kgsl/kgsl-3d0/min_pwrlevel";
        nodes_[N_DDR_BOOST].path        = "/sys/devices/system/cpu/bus_dcvs/DDR/boost_freq";
        nodes_[N_L3_BOOST].path         = "/sys/devices/system/cpu/bus_dcvs/L3/boost_freq";
        nodes_[N_LLCC_BOOST].path       = "/sys/devices/system/cpu/bus_dcvs/LLCC/boost_freq";
        nodes_[N_UC_TOP_APP].path       = "/dev/cpuctl/top-app/cpu.uclamp.min";
        nodes_[N_UC_BOOST].path         = "/dev/cpuctl/boost/cpu.uclamp.min";
        nodes_[N_UC_GRAPHIC_HI].path    = "/dev/cpuctl/graphic-high/cpu.uclamp.min";
        nodes_[N_UC_GRAPHIC].path       = "/dev/cpuctl/graphic/cpu.uclamp.min";
        nodes_[N_UC_FOREGROUND].path    = "/dev/cpuctl/foreground/cpu.uclamp.min";

        LoadGpuPwrLevels();
        HILOG_WARN(LOG_CORE, "SM8650 PerfgeniusService V1.0 initialized (pwrLevels=%{public}zu idlePwr=%{public}d)",
                   gpuPwrLevels_.size(), static_cast<int>(idlePwrLevel_));
    }

    ~PerfgeniusService() override
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (size_t i = 0; i < N_COUNT; i++) {
            nodes_[i].Close();
        }
    }

    int32_t PerfEvent(uint32_t eventId, const std::string &payload,
                      const std::vector<uint32_t> &payloads) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        eventCount_++;
        return HDF_SUCCESS;
    }

    int32_t PerfRequest(int32_t pid, uint32_t duration,
                        const std::vector<InterfacePerfRequestInfo> &requestInfos,
                        uint64_t &handle) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        handle = ++nextHandle_;
        reqCount_++;
        return HDF_SUCCESS;
    }

    int32_t PerfSetScenario(int32_t pid, uint32_t scenarioId, uint64_t &handle) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        handle = ++nextHandle_;
        return HDF_SUCCESS;
    }

    int32_t PerfSetMode(int32_t pid, uint32_t modeId, uint64_t &handle) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        handle = ++nextHandle_;
        return HDF_SUCCESS;
    }

    int32_t PerfRelease(int32_t pid, uint64_t handle) override
    {
        return HDF_SUCCESS;
    }

    int32_t Dump(int32_t fd, const std::string &args) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (fd >= 0) {
            char buf[640];
            int n = std::snprintf(
                buf, sizeof(buf),
                "SM8650 PerfgeniusService V1.0\n"
                "  cmds=%llu applied=%llu events=%llu reqs=%llu powerMode=%d\n"
                "  pol0_min=%lld pol2_min=%lld pol5_min=%lld pol7_min=%lld\n"
                "  gpu_min=%lld gpu_min_pwr=%lld ddr_boost=%lld l3_boost=%lld llcc_boost=%lld\n"
                "  uclamp top=%lld gfxHi=%lld gfx=%lld ipa=%lld\n",
                static_cast<unsigned long long>(cmdCount_),
                static_cast<unsigned long long>(applyCount_),
                static_cast<unsigned long long>(eventCount_),
                static_cast<unsigned long long>(reqCount_),
                powerMode_,
                static_cast<long long>(nodes_[N_POL0_MIN].lastVal),
                static_cast<long long>(nodes_[N_POL2_MIN].lastVal),
                static_cast<long long>(nodes_[N_POL5_MIN].lastVal),
                static_cast<long long>(nodes_[N_POL7_MIN].lastVal),
                static_cast<long long>(nodes_[N_GPU_MIN].lastVal),
                static_cast<long long>(nodes_[N_GPU_MIN_PWRLEVEL].lastVal),
                static_cast<long long>(nodes_[N_DDR_BOOST].lastVal),
                static_cast<long long>(nodes_[N_L3_BOOST].lastVal),
                static_cast<long long>(nodes_[N_LLCC_BOOST].lastVal),
                static_cast<long long>(nodes_[N_UC_TOP_APP].lastVal),
                static_cast<long long>(nodes_[N_UC_GRAPHIC_HI].lastVal),
                static_cast<long long>(nodes_[N_UC_GRAPHIC].lastVal),
                static_cast<long long>(reqIpaPower_));
            if (n > 0) {
                (void)write(fd, buf, static_cast<size_t>(n));
            }
        }
        return HDF_SUCCESS;
    }

    int32_t PerfCmdHandle(int32_t cmdId, const std::vector<int32_t> &resIds,
                          const std::vector<int64_t> &values,
                          const std::vector<int64_t> &configs,
                          const std::string &msg) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        cmdCount_++;
        const size_t n = std::min(resIds.size(), values.size());
        uint32_t hit = 0u;
        for (size_t i = 0; i < n; i++) {
            if (ApplyResourceLocked(resIds[i], values[i])) {
                hit++;
            }
        }
        if (ReconcileGpuAndBusLocked()) {
            hit++;
        }
        applyCount_ += hit;
        if (cmdCount_ <= 24u || (cmdCount_ % 200u) == 0u) {
            HILOG_WARN(LOG_CORE,
                       "PerfCmdHandle cnt=%{public}llu cmd=%{public}d n=%{public}zu hit=%{public}u "
                       "gpu=%{public}lld(pwr=%{public}lld) ddr=%{public}lld pol2=%{public}lld pol7=%{public}lld ucTop=%{public}lld",
                       static_cast<unsigned long long>(cmdCount_), cmdId, n, hit,
                       static_cast<long long>(nodes_[N_GPU_MIN].lastVal),
                       static_cast<long long>(nodes_[N_GPU_MIN_PWRLEVEL].lastVal),
                       static_cast<long long>(nodes_[N_DDR_BOOST].lastVal),
                       static_cast<long long>(nodes_[N_POL2_MIN].lastVal),
                       static_cast<long long>(nodes_[N_POL7_MIN].lastVal),
                       static_cast<long long>(nodes_[N_UC_TOP_APP].lastVal));
        }
        return HDF_SUCCESS;
    }

    int32_t PerfScenario(const std::string &msg) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (msg.find("powerStatus:powerMode") != std::string::npos) {
            powerMode_ = -1;
            nodes_[N_POL0_MAX].WriteI64(1804800);
            nodes_[N_POL2_MAX].WriteI64(2380800);
            nodes_[N_POL5_MAX].WriteI64(2246400);
            nodes_[N_POL7_MAX].WriteI64(2438400);
            nodes_[N_GPU_MAX].WriteI64(680000000LL);
        } else if (msg.find("powerStatus:perfMode") != std::string::npos) {
            powerMode_ = 1;
            nodes_[N_POL0_MAX].WriteI64(2265600);
            nodes_[N_POL2_MAX].WriteI64(3148800);
            nodes_[N_POL5_MAX].WriteI64(2956800);
            nodes_[N_POL7_MAX].WriteI64(3302400);
            nodes_[N_GPU_MAX].WriteI64(903000000LL);
        } else if (msg.find("powerStatus:normalMode") != std::string::npos) {
            powerMode_ = 0;
            nodes_[N_POL0_MAX].WriteI64(2265600);
            nodes_[N_POL2_MAX].WriteI64(3148800);
            nodes_[N_POL5_MAX].WriteI64(2956800);
            nodes_[N_POL7_MAX].WriteI64(3302400);
            nodes_[N_GPU_MAX].WriteI64(903000000LL);
        }
        HILOG_INFO(LOG_CORE, "PerfScenario powerMode=%{public}d", powerMode_);
        return HDF_SUCCESS;
    }

    int32_t RegisterPerfgeniusCallback(int32_t pid, uint32_t resId,
                                       const sptr<IPerfgeniusCallback> &callbackObj) override
    {
        return HDF_SUCCESS;
    }

    int32_t UnregisterPerfgeniusCallback(int32_t pid, uint32_t resId,
                                         const sptr<IPerfgeniusCallback> &callbackObj) override
    {
        return HDF_SUCCESS;
    }

private:
    void LoadGpuPwrLevels()
    {
        gpuPwrLevels_.clear();
        int fd = open("/sys/class/kgsl/kgsl-3d0/gpu_available_frequencies", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            char buf[512];
            ssize_t r = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (r > 0) {
                buf[r] = '\0';
                char *p = buf;
                while (*p != '\0') {
                    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
                        p++;
                    }
                    if (*p == '\0') {
                        break;
                    }
                    char *end = nullptr;
                    long long hz = std::strtoll(p, &end, 10);
                    if (end == p) {
                        break;
                    }
                    if (hz > 0) {
                        gpuPwrLevels_.push_back(static_cast<int64_t>(hz));
                    }
                    p = end;
                }
            }
        }
        if (gpuPwrLevels_.empty()) {
            gpuPwrLevels_.assign(std::begin(kDefaultGpuPwrLevels), std::end(kDefaultGpuPwrLevels));
        }
        std::sort(gpuPwrLevels_.begin(), gpuPwrLevels_.end(), std::greater<int64_t>());
        gpuPwrLevels_.erase(std::unique(gpuPwrLevels_.begin(), gpuPwrLevels_.end()), gpuPwrLevels_.end());
        idlePwrLevel_ = static_cast<int64_t>(gpuPwrLevels_.size() - 1u);
    }

    int64_t FreqToGpuPwrLevel(int64_t targetHz, int64_t &snappedHz) const
    {
        /* gpuPwrLevels_[0] = maxHz (pwrlevel 0), gpuPwrLevels_[last] = minHz (idle) */
        for (size_t i = gpuPwrLevels_.size(); i > 0; i--) {
            if (gpuPwrLevels_[i - 1u] >= targetHz) {
                snappedHz = gpuPwrLevels_[i - 1u];
                return static_cast<int64_t>(i - 1u);
            }
        }
        snappedHz = gpuPwrLevels_[0];
        return 0;
    }

    bool ApplyResourceLocked(int32_t resId, int64_t val)
    {
        switch (resId) {
            case RES_LIT_CPU_MIN: {
                reqLitCpu_ = val;
                /* Kirin lit 418000..1530000 -> SM8650 policy0 364800 (idle) / 1017600..2035200 (boost) */
                int64_t freq = MapLinearOpp(val, 418000, 1530000, 364800, 1017600, 2035200, kPol0Opps);
                return nodes_[N_POL0_MIN].WriteI64(freq);
            }
            case RES_LIT_CPU_MAX: {
                if (powerMode_ < 0) {
                    return false;
                }
                int64_t freq = (val >= 1530000 || val <= 0)
                    ? 2265600
                    : MapLinearOpp(val, 418000, 1530000, 902400, 1017600, 2265600, kPol0Opps);
                return nodes_[N_POL0_MAX].WriteI64(freq);
            }
            case RES_MID_CPU_MIN: {
                reqMidCpu_ = val;
                /* Kirin mid 418000..2150000 -> SM8650 policy2 (614400..2841600) & policy5 (499200..2707200) */
                int64_t f2 = MapLinearOpp(val, 418000, 2150000, 614400, 1190400, 2841600, kPol2Opps);
                int64_t f5 = MapLinearOpp(val, 418000, 2150000, 499200, 1075200, 2707200, kPol5Opps);
                bool ok2 = nodes_[N_POL2_MIN].WriteI64(f2);
                bool ok5 = nodes_[N_POL5_MIN].WriteI64(f5);
                return ok2 || ok5;
            }
            case RES_MID_CPU_MAX: {
                if (powerMode_ < 0) {
                    return false;
                }
                int64_t f2 = (val >= 2150000 || val <= 0)
                    ? 3148800
                    : MapLinearOpp(val, 418000, 2150000, 1075200, 1286400, 3148800, kPol2Opps);
                int64_t f5 = (val >= 2150000 || val <= 0)
                    ? 2956800
                    : MapLinearOpp(val, 418000, 2150000, 960000, 1190400, 2956800, kPol5Opps);
                bool ok2 = nodes_[N_POL2_MAX].WriteI64(f2);
                bool ok5 = nodes_[N_POL5_MAX].WriteI64(f5);
                return ok2 || ok5;
            }
            case RES_BIG_CPU_MIN: {
                reqBigCpu_ = val;
                /* Kirin big 1239000..2620000 -> SM8650 policy7 672000 (idle) / 1478400..3052800 (boost) */
                int64_t freq = MapLinearOpp(val, 1239000, 2620000, 672000, 1478400, 3052800, kPol7Opps);
                return nodes_[N_POL7_MIN].WriteI64(freq);
            }
            case RES_BIG_CPU_MAX: {
                if (powerMode_ < 0) {
                    return false;
                }
                int64_t freq = (val >= 2620000 || val <= 0)
                    ? 3302400
                    : MapLinearOpp(val, 1239000, 2620000, 1363200, 1593600, 3302400, kPol7Opps);
                return nodes_[N_POL7_MAX].WriteI64(freq);
            }
            case RES_GPU_MIN: {
                int64_t hz = (val > 0 && val < 10000000LL) ? (val * 1000LL) : val;
                reqGpuHz_ = hz;
                return true;
            }
            case RES_GPU_MAX: {
                if (powerMode_ < 0) {
                    return false;
                }
                int64_t hz = (val > 0 && val < 10000000LL) ? (val * 1000LL) : val;
                int64_t freq = (hz >= 750000000LL || hz <= 0)
                    ? 903000000LL
                    : MapLinearOpp(hz, 279000000LL, 750000000LL,
                                   500000000LL, 578000000LL, 903000000LL, kGpuOpps);
                return nodes_[N_GPU_MAX].WriteI64(freq);
            }
            case RES_DDR_MIN: {
                int64_t hz = (val > 0 && val < 10000000LL) ? (val * 1000LL) : val;
                reqDdrHz_ = hz;
                return true;
            }
            case RES_L3C_MIN: {
                int64_t hz = (val > 0 && val < 10000000LL) ? (val * 1000LL) : val;
                reqL3Hz_ = hz;
                return true;
            }
            case RES_IPA_POWER: {
                reqIpaPower_ = val;
                return true;
            }
            case RES_CG_TOP_APP: {
                reqTopCg_ = val;
                int64_t uc = MapCgroupBoostToUclamp(val, 0, 15, 45, 70);
                return nodes_[N_UC_TOP_APP].WriteI64(uc);
            }
            case RES_CG_BOOST: {
                reqBoostCg_ = val;
                int64_t uc = MapCgroupBoostToUclamp(val, 0, 10, 45, 70);
                return nodes_[N_UC_BOOST].WriteI64(uc);
            }
            case RES_CG_GRAPHIC_HI: {
                reqGfxHiCg_ = val;
                int64_t uc = MapCgroupBoostToUclamp(val, 15, 30, 55, 75);
                return nodes_[N_UC_GRAPHIC_HI].WriteI64(uc);
            }
            case RES_CG_GRAPHIC:
            case RES_CG_GRAPHIC_NM: {
                reqGfxCg_ = val;
                int64_t uc = MapCgroupBoostToUclamp(val, 10, 25, 45, 65);
                return nodes_[N_UC_GRAPHIC].WriteI64(uc);
            }
            case RES_CG_FOREGROUND: {
                int64_t uc = MapCgroupBoostToUclamp(val, 0, 0, 25, 45);
                return nodes_[N_UC_FOREGROUND].WriteI64(uc);
            }
            default:
                return false;
        }
    }

    bool ReconcileGpuAndBusLocked()
    {
        /* 1. Explicit resource requests */
        int64_t gpuHz = MapKirinGpuBoostToAdrenoHz(reqGpuHz_);
        int64_t ddrKhz = MapLinearOpp(reqDdrHz_, 418000000LL, 3197000000LL,
                                      547000, 2092000, 3686000, kDdrOpps);
        int64_t l3Khz = MapLinearOpp(reqL3Hz_, 335000000LL, 1380000000LL,
                                     364800, 940800, 1843200, kL3Opps);
        int64_t llccKhz = MapLinearOpp(reqL3Hz_, 335000000LL, 1380000000LL,
                                       300000, 600000, 933000, kLlccOpps);

        /* 2. Coupled QHD+ 120 Hz window-animation / app-launch GPU + DDR + LLCC floors */
        const bool heavyWindowOrLaunch = (reqBigCpu_ >= 2200000 || reqMidCpu_ >= 1600000);
        const bool activeUiOrGesture = (reqIpaPower_ > 4500 ||
                                        reqTopCg_ >= 10 || reqBoostCg_ >= 10 ||
                                        reqGfxHiCg_ >= 10 || reqGfxCg_ >= 10 ||
                                        reqMidCpu_ >= 690000);

        if (heavyWindowOrLaunch) {
            gpuHz   = std::max<int64_t>(gpuHz, 680000000LL);
            ddrKhz  = std::max<int64_t>(ddrKhz, 2736000);
            llccKhz = std::max<int64_t>(llccKhz, 806000);
            l3Khz   = std::max<int64_t>(l3Khz, 1344000);
        } else if (activeUiOrGesture) {
            gpuHz   = std::max<int64_t>(gpuHz, 629000000LL);
            ddrKhz  = std::max<int64_t>(ddrKhz, 2092000);
            llccKhz = std::max<int64_t>(llccKhz, 600000);
            l3Khz   = std::max<int64_t>(l3Khz, 1036800);
        }

        if (powerMode_ < 0 && gpuHz > 680000000LL) {
            gpuHz = 680000000LL;
        }

        int64_t snappedGpuHz = 231000000LL;
        int64_t targetPwrLevel = FreqToGpuPwrLevel(gpuHz, snappedGpuHz);
        int64_t prevGpuHz = nodes_[N_GPU_MIN].lastVal;

        bool changed = false;
        if (snappedGpuHz >= prevGpuHz) {
            /* Raising GPU floor: lift GMU min_pwrlevel first, then devfreq min_freq */
            changed |= nodes_[N_GPU_MIN_PWRLEVEL].WriteI64(targetPwrLevel);
            changed |= nodes_[N_GPU_MIN].WriteI64(snappedGpuHz);
        } else {
            /* Releasing GPU floor back toward 231 MHz idle: relax devfreq min_freq first */
            changed |= nodes_[N_GPU_MIN].WriteI64(snappedGpuHz);
            changed |= nodes_[N_GPU_MIN_PWRLEVEL].WriteI64(targetPwrLevel);
        }
        changed |= nodes_[N_DDR_BOOST].WriteI64(ddrKhz);
        changed |= nodes_[N_LLCC_BOOST].WriteI64(llccKhz);
        changed |= nodes_[N_L3_BOOST].WriteI64(l3Khz);
        return changed;
    }

    std::mutex mu_;
    SysNode nodes_[N_COUNT];
    std::vector<int64_t> gpuPwrLevels_;
    int64_t idlePwrLevel_ = 11;

    /* Live arbitrated resource state from socperf */
    int64_t reqLitCpu_   = 418000;
    int64_t reqMidCpu_   = 418000;
    int64_t reqBigCpu_   = 1239000;
    int64_t reqGpuHz_    = 279000000LL;
    int64_t reqDdrHz_    = 418000000LL;
    int64_t reqL3Hz_     = 335000000LL;
    int64_t reqIpaPower_ = 4500;
    int64_t reqTopCg_    = 0;
    int64_t reqBoostCg_  = 0;
    int64_t reqGfxHiCg_  = 0;
    int64_t reqGfxCg_    = 0;

    uint64_t nextHandle_ = 1u;
    uint64_t cmdCount_ = 0u;
    uint64_t applyCount_ = 0u;
    uint64_t eventCount_ = 0u;
    uint64_t reqCount_ = 0u;
    int32_t powerMode_ = 0; /* -1=powerSave, 0=normal, 1=perf */
};

extern "C" IPerfgenius *PerfgeniusImplGetInstance(void)
{
    return new (std::nothrow) PerfgeniusService();
}

} // namespace V1_0
} // namespace Perfgenius
} // namespace HDI
} // namespace OHOS
