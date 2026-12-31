/*
 * Copyright (c) 2026 HarmonyOnAndroid contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Commercial HarmonyOS 6 (ALN-AL00) SM8650 / OnePlus 12 (waffle) Vibrator VDI
 * (/vendor/lib64/libhdi_vibrator_impl.z.so).
 *
 * Loaded by Commercial libvibrator_interface_service_2.0.z.so via
 * HdfLoadVdi("libhdi_vibrator_impl.z.so") -> hdfVdiDesc (VdiWrapperVibrator,
 * moduleVersion = 1, vibratorModule = IVibratorInterfaceVdi*).
 *
 * Drives the OnePlus 12 PM8550B 130 Hz X-axis linear resonant actuator (LRA)
 * exposed by qcom-hv-haptics (/dev/input/event*, EVIOCGNAME "qcom-hv-haptics"):
 *   - Calibrated 13.3 ms resonant LRA primitives (FF_PERIODIC + FF_CUSTOM +
 *     QCOM_PRIMITIVE_BIT 0x8000, primitives 1..4) for UI ticks, taps, clicks,
 *     switches, long-presses, and transient HD-haptic events.
 *   - Smooth calibrated FF_CONSTANT pulses (moderate LRA voltage, never harsh
 *     max-voltage rotor slam) for timed durations, modulated envelopes, and
 *     continuous HD-haptic events.
 *   - Single interruptible background playback worker for multi-beat
 *     PlayHapticPattern / PlayPatternBySessionId / PlayPackageBySession /
 *     EnableCompositeEffect sequences with exact millisecond scheduling and
 *     immediate preemption on Stop() or new haptic events.
 */

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <map>
#include <mutex>
#include <string>
#include <sys/ioctl.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <hdf_base.h>
#include <hdf_log.h>
#include "ivibrator_interface_vdi.h"

#undef HDF_LOG_TAG
#define HDF_LOG_TAG hmos6_qcom_lra_vdi

namespace OHOS {
namespace HDI {
namespace Vibrator {
namespace V1_1 {
namespace {

constexpr uint16_t QCOM_PRIMITIVE_BIT = 0x8000;
constexpr uint16_t QCOM_CUSTOM_DATA_LEN = 6;
constexpr uint32_t FF_MAX_MS = 0xFFFF;
constexpr uint32_t kMaxPatternEvents = 256;

struct QcomPresetSpec {
    uint16_t primitiveId; /* 1..4: calibrated ~13.3 ms resonant LRA primitives */
    uint16_t baseMag;     /* scaled against vmax=2400 mV / 0x7FFF */
    int32_t durationMs;
};

/* Core HarmonyOS preset table tuned for the OnePlus 12 130 Hz X-axis LRA. */
const std::map<std::string, QcomPresetSpec> g_presetTable = {
    { "haptic.slide.light",           { 1, 0x2600, 14 } },
    { "haptic.slide.type",            { 1, 0x2800, 14 } },
    { "haptic.clock.timer",           { 1, 0x2A00, 14 } },
    { "haptic.threshold",             { 1, 0x2C00, 14 } },
    { "haptic.effect.soft",           { 1, 0x2A00, 14 } },
    { "haptic.effect.tick",           { 1, 0x2800, 14 } },
    { "haptic.effect.click",          { 2, 0x3600, 16 } },
    { "haptic.effect.heavy_click",    { 4, 0x5200, 22 } },
    { "haptic.effect.double_click",   { 3, 0x4400, 20 } },
    { "haptic.notice.success",        { 2, 0x3600, 18 } },
    { "haptic.default.effect",        { 2, 0x3800, 18 } },
    { "haptic.effect.sharp",          { 2, 0x3A00, 18 } },
    { "haptic.dialer",                { 1, 0x2E00, 14 } },
    { "haptic.keyboard",              { 1, 0x2A00, 14 } },
    { "haptic.drag",                  { 2, 0x3400, 16 } },
    { "haptic.long_press.light",      { 2, 0x3A00, 18 } },
    { "haptic.long_press_light",      { 2, 0x3A00, 18 } },
    { "haptic.long_press.medium",     { 3, 0x4600, 20 } },
    { "haptic.long_press_medium",     { 3, 0x4600, 20 } },
    { "haptic.charging",              { 3, 0x4400, 22 } },
    { "haptic.notice.warning",        { 3, 0x4800, 22 } },
    { "haptic.long_press.heavy",      { 4, 0x5400, 24 } },
    { "haptic.long_press_heavy",      { 4, 0x5400, 24 } },
    { "haptic.effect.hard",           { 4, 0x5400, 24 } },
    { "haptic.fail",                  { 4, 0x5000, 24 } },
    { "haptic.notice.fail",           { 4, 0x5000, 24 } },
};

std::string ToLowerAscii(const std::string &s)
{
    std::string out = s;
    for (char &c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool ContainsAny(const std::string &s, const std::initializer_list<const char *> &keys)
{
    for (const char *k : keys) {
        if (s.find(k) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool ResolvePresetSpec(const std::string &effectType, QcomPresetSpec &out)
{
    if (effectType.empty()) {
        return false;
    }
    auto it = g_presetTable.find(effectType);
    if (it != g_presetTable.end()) {
        out = it->second;
        return true;
    }
    /* Commercial HarmonyOS 6 defines dozens of scene-specific haptic.* names
     * (keyboard, dialer, wheel, picker, navigation, switch, camera, fingerprint,
     * lockscreen, ringtone, etc.). Classify them into clean LRA primitive tiers
     * and accept any non-empty vendor scene name rather than rejecting it. */
    std::string low = ToLowerAscii(effectType);
    if (ContainsAny(low, { "slide", "tick", "scroll", "wheel", "picker", "clock",
                           "slider", "keyboard", "dial", "key", "soft", "whisper", "micro", "drag" })) {
        out = { 1, 0x2C00, 14 };
    } else if (ContainsAny(low, { "heavy", "hard", "strong", "fail", "error", "alarm",
                                  "alert", "sos", "delete", "reject", "double" })) {
        out = { 4, 0x5400, 24 };
    } else if (ContainsAny(low, { "medium", "firm", "charge", "charging", "lock", "unlock",
                                  "snap", "camera", "shutter", "fingerprint", "warning", "ring" })) {
        out = { 3, 0x4600, 20 };
    } else {
        out = { 2, 0x3800, 18 };
    }
    return true;
}

bool TestBit(const unsigned long *bits, int bit)
{
    constexpr int BITS = 8 * sizeof(unsigned long);
    return (bits[bit / BITS] >> (bit % BITS)) & 1UL;
}

int OpenQcomHapticsDevice(std::string &nameOut)
{
    DIR *dir = opendir("/dev/input");
    if (!dir) {
        return -1;
    }
    int fallbackFd = -1;
    std::string fallbackName;
    while (struct dirent *de = readdir(dir)) {
        if (strncmp(de->d_name, "event", 5) != 0) {
            continue;
        }
        std::string path = std::string("/dev/input/") + de->d_name;
        int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        unsigned long ff[(FF_MAX + 8 * sizeof(unsigned long)) / (8 * sizeof(unsigned long))] = {};
        if (ioctl(fd, EVIOCGBIT(EV_FF, sizeof(ff)), ff) > 0 &&
            (TestBit(ff, FF_CUSTOM) || TestBit(ff, FF_CONSTANT))) {
            char name[64] = {};
            ioctl(fd, EVIOCGNAME(sizeof(name) - 1), name);
            if (strstr(name, "qcom") != nullptr || strstr(name, "haptics") != nullptr) {
                nameOut = path + " (" + name + ")";
                if (fallbackFd >= 0) {
                    close(fallbackFd);
                }
                closedir(dir);
                return fd;
            }
            if (fallbackFd < 0) {
                fallbackFd = fd;
                fallbackName = path + " (" + name + ")";
                continue;
            }
        }
        close(fd);
    }
    closedir(dir);
    if (fallbackFd >= 0) {
        nameOut = fallbackName;
    }
    return fallbackFd;
}

struct ScheduledStep {
    int32_t delayMs = 0;      /* offset from sequence start */
    bool isTransient = true;  /* true -> LRA primitive click; false -> FF_CONSTANT */
    uint16_t primId = 2;
    uint16_t magnitude = 0x3200;
    uint32_t durationMs = 18;
};

uint16_t ScalePrimitiveMagnitude(uint16_t baseMag, uint32_t intensity)
{
    uint32_t clamped = (intensity == 0) ? 65 : std::min<uint32_t>(intensity, 100);
    /* Smooth perceptual curve tuned for OnePlus 12 PM8550B 130 Hz LRA:
     * 40%..100% of baseMag, floored at 0x2200 (~650 mV crisp micro-tick)
     * and capped at 0x5E00 (~1760 mV firm click, never harsh overdrive). */
    uint32_t scaled = (static_cast<uint32_t>(baseMag) * (40 + (clamped * 60) / 100)) / 100;
    if (scaled < 0x2200) scaled = 0x2200;
    if (scaled > 0x5E00) scaled = 0x5E00;
    return static_cast<uint16_t>(scaled);
}

int16_t ScaleConstantLevel(uint32_t intensity)
{
    uint32_t clamped = (intensity == 0) ? 55 : std::min<uint32_t>(intensity, 100);
    /* Calibrated linear-motor hum: 0x1000..0x4600 (crisp, never clunky rotor blast) */
    uint32_t level = 0x1000 + ((0x3600 * clamped) / 100);
    return static_cast<int16_t>(level);
}

uint16_t PrimitiveForIntensityAndFreq(int32_t intensity, int32_t frequency)
{
    if (intensity <= 35) return 1;
    if (intensity <= 65) return (frequency >= 65) ? 1 : 2;
    if (intensity <= 85) return 3;
    return 4;
}

} // namespace

class Hmos6QcomLraVdi : public IVibratorInterfaceVdi {
public:
    Hmos6QcomLraVdi()
    {
        worker_ = std::thread(&Hmos6QcomLraVdi::PatternWorkerLoop, this);
    }

    ~Hmos6QcomLraVdi() override
    {
        {
            std::lock_guard<std::mutex> lk(patternMtx_);
            workerExit_ = true;
            ++patternGen_;
            pendingSteps_.clear();
        }
        patternCv_.notify_all();
        if (worker_.joinable()) {
            worker_.join();
        }
        std::lock_guard<std::mutex> lk(hwMtx_);
        StopHwLocked();
        if (ffFd_ >= 0) {
            close(ffFd_);
            ffFd_ = -1;
        }
    }

    int32_t Init() override
    {
        std::lock_guard<std::mutex> lk(hwMtx_);
        if (!EnsureDeviceLocked()) {
            HDF_LOGW("%{public}s: qcom-hv-haptics not open yet, will retry lazily on demand", __func__);
        }
        return HDF_SUCCESS;
    }

    /* ── V1_1 core methods ─────────────────────────────────────────────────── */

    int32_t StartOnce(uint32_t duration) override
    {
        CancelPattern();
        if (duration == 0) {
            return HDF_SUCCESS;
        }
        std::lock_guard<std::mutex> lk(hwMtx_);
        if (!EnsureDeviceLocked()) {
            return HDF_FAILURE;
        }
        /* Short UI taps (<= 30 ms) use crisp calibrated 130 Hz LRA primitives
         * so even legacy StartOnce() taps feel like a flagship linear motor. */
        if (duration <= 15) {
            return PlayPrimitiveLocked(1, 0x2600);
        }
        if (duration <= 30) {
            return PlayPrimitiveLocked(2, 0x3400);
        }
        return PlayConstantLocked(duration, ScaleConstantLevel(58));
    }

    int32_t Start(const std::string &effectType) override
    {
        return StartByIntensity(effectType, 65);
    }

    int32_t StartByIntensity(const std::string &effectType, uint16_t intensity) override
    {
        QcomPresetSpec spec {};
        if (!ResolvePresetSpec(effectType, spec)) {
            HDF_LOGW("%{public}s: unsupported effect [%{public}s]", __func__, effectType.c_str());
            return HDF_ERR_INVALID_PARAM;
        }
        CancelPattern();
        std::lock_guard<std::mutex> lk(hwMtx_);
        if (!EnsureDeviceLocked()) {
            return HDF_FAILURE;
        }
        return PlayPrimitiveLocked(spec.primitiveId, ScalePrimitiveMagnitude(spec.baseMag, intensity));
    }

    int32_t Stop(HdfVibratorModeVdi mode) override
    {
        if (mode >= VDI_VIBRATOR_MODE_BUTT) {
            return HDF_ERR_INVALID_PARAM;
        }
        CancelPattern();
        std::lock_guard<std::mutex> lk(hwMtx_);
        StopHwLocked();
        return HDF_SUCCESS;
    }

    int32_t GetVibratorInfo(std::vector<HdfVibratorInfoVdi> &vibratorInfo) override
    {
        vibratorInfo.clear();
        HdfVibratorInfoVdi info {};
        info.isSupportIntensity = true;
        info.isSupportFrequency = true;
        info.intensityMaxValue = 100;
        info.intensityMinValue = 1;
        info.frequencyMaxValue = 200;
        info.frequencyMinValue = 50;
        info.deviceId = -1;
        info.vibratorId = 1;
        info.position = 0;
        info.isLocal = 1;
        vibratorInfo.push_back(info);
        return HDF_SUCCESS;
    }

    int32_t GetDeviceVibratorInfo(std::vector<HdfVibratorInfoVdi> &vibratorInfo) override
    {
        return GetVibratorInfo(vibratorInfo);
    }

    int32_t EnableVibratorModulation(uint32_t duration, uint16_t intensity, int16_t frequency) override
    {
        (void)frequency;
        CancelPattern();
        if (duration == 0) {
            return HDF_SUCCESS;
        }
        std::lock_guard<std::mutex> lk(hwMtx_);
        if (!EnsureDeviceLocked()) {
            return HDF_FAILURE;
        }
        if (duration <= 25) {
            uint16_t prim = PrimitiveForIntensityAndFreq(intensity, frequency);
            return PlayPrimitiveLocked(prim, ScalePrimitiveMagnitude(0x3800, intensity));
        }
        return PlayConstantLocked(duration, ScaleConstantLevel(intensity));
    }

    int32_t EnableCompositeEffect(const HdfCompositeEffectVdi &effect) override
    {
        std::vector<ScheduledStep> steps;
        int32_t cursorMs = 0;
        for (const HdfEffectVdi &e : effect.effects) {
            if (steps.size() >= kMaxPatternEvents) break;
            if (effect.type == VDI_EFFECT_TYPE_TIME) {
                cursorMs += std::max<int32_t>(0, e.timeEffect.delay);
                int32_t dur = std::max<int32_t>(1, e.timeEffect.time);
                ScheduledStep st;
                st.delayMs = cursorMs;
                if (dur <= 25) {
                    st.isTransient = true;
                    st.primId = PrimitiveForIntensityAndFreq(e.timeEffect.intensity, e.timeEffect.frequency);
                    st.magnitude = ScalePrimitiveMagnitude(0x3600, e.timeEffect.intensity);
                    st.durationMs = static_cast<uint32_t>(dur);
                } else {
                    st.isTransient = false;
                    st.magnitude = static_cast<uint16_t>(ScaleConstantLevel(e.timeEffect.intensity));
                    st.durationMs = static_cast<uint32_t>(dur);
                }
                steps.push_back(st);
                cursorMs += dur;
            } else if (effect.type == VDI_EFFECT_TYPE_PRIMITIVE) {
                cursorMs += std::max<int32_t>(0, e.primitiveEffect.delay);
                ScheduledStep st;
                st.delayMs = cursorMs;
                st.isTransient = true;
                uint16_t pid = static_cast<uint16_t>((e.primitiveEffect.effectId % 4) + 1);
                st.primId = pid;
                st.magnitude = ScalePrimitiveMagnitude(0x3600, e.primitiveEffect.intensity);
                st.durationMs = 15;
                steps.push_back(st);
                cursorMs += 15;
            }
        }
        if (steps.empty()) {
            return HDF_SUCCESS;
        }
        SubmitPattern(std::move(steps));
        return HDF_SUCCESS;
    }

    int32_t GetEffectInfo(const std::string &effectType, HdfEffectInfoVdi &effectInfo) override
    {
        QcomPresetSpec spec {};
        if (ResolvePresetSpec(effectType, spec)) {
            effectInfo.duration = spec.durationMs;
            effectInfo.isSupportEffect = true;
        } else {
            effectInfo.duration = 0;
            effectInfo.isSupportEffect = false;
        }
        return HDF_SUCCESS;
    }

    int32_t IsVibratorRunning(bool &state) override
    {
        std::lock_guard<std::mutex> lk(hwMtx_);
        /* Commercial VibrationPriorityManager::ShouldIgnoreVibrate() queries
         * IsVibratorRunning() before allowing TOUCH/UNKNOWN/repeat haptics
         * (dialer keypad, long-press). Clear running_ automatically once the
         * finite hardware primitive or FF_CONSTANT duration has elapsed so
         * one-shot ticks never leave the motor stuck "busy" forever. */
        bool hwBusy = running_ && (std::chrono::steady_clock::now() < runningUntil_);
        if (!hwBusy) {
            running_ = false;
        }
        state = hwBusy || patternActive_.load(std::memory_order_acquire);
        return HDF_SUCCESS;
    }

    int32_t PlayHapticPattern(const HapticPaketVdi &pkg) override
    {
        std::vector<ScheduledStep> steps;
        AppendPacketSteps(pkg, 0, steps);
        if (steps.empty()) {
            return HDF_SUCCESS;
        }
        SubmitPattern(std::move(steps));
        return HDF_SUCCESS;
    }

    int32_t GetHapticCapacity(HapticCapacityVdi &hapticCapacity) override
    {
        hapticCapacity.isSupportHdHaptic = true;
        hapticCapacity.isSupportPresetMapping = true;
        hapticCapacity.isSupportTimeDelay = true;
        hapticCapacity.vibratorId = 1;
        hapticCapacity.reserved0 = false;
        hapticCapacity.reserved1 = 0;
        return HDF_SUCCESS;
    }

    int32_t GetHapticStartUpTime(int32_t mode, int32_t &startUpTime) override
    {
        (void)mode;
        startUpTime = 5; /* PM8550B 130 Hz LRA fast startup (~5 ms) */
        return HDF_SUCCESS;
    }

    int32_t GetAllWaveInfo(int32_t vibratorId, std::vector<OHOS::HDI::Vibrator::V2_0::HdfWaveInformation> &info) override
    {
        (void)vibratorId;
        info.clear();
        return HDF_SUCCESS;
    }

    /* ── V2_0 DeviceVibratorInfo overloads ─────────────────────────────────── */

    int32_t StartOnce(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev, uint32_t duration) override
    {
        (void)dev;
        return StartOnce(duration);
    }

    int32_t Start(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev, const std::string &effectType) override
    {
        (void)dev;
        return Start(effectType);
    }

    int32_t Stop(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev, HdfVibratorModeVdi mode) override
    {
        (void)dev;
        return Stop(mode);
    }

    int32_t EnableVibratorModulation(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                                     uint32_t duration, uint16_t intensity, int16_t frequency) override
    {
        (void)dev;
        return EnableVibratorModulation(duration, intensity, frequency);
    }

    int32_t EnableCompositeEffect(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                                  const HdfCompositeEffectVdi &effect) override
    {
        (void)dev;
        return EnableCompositeEffect(effect);
    }

    int32_t GetEffectInfo(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                          const std::string &effectType, HdfEffectInfoVdi &effectInfo) override
    {
        (void)dev;
        return GetEffectInfo(effectType, effectInfo);
    }

    int32_t IsVibratorRunning(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev, bool &state) override
    {
        (void)dev;
        return IsVibratorRunning(state);
    }

    int32_t PlayHapticPattern(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                              const HapticPaketVdi &pkg) override
    {
        (void)dev;
        return PlayHapticPattern(pkg);
    }

    int32_t GetHapticCapacity(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                              HapticCapacityVdi &hapticCapacity) override
    {
        (void)dev;
        return GetHapticCapacity(hapticCapacity);
    }

    int32_t GetHapticStartUpTime(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                                 int32_t mode, int32_t &startUpTime) override
    {
        (void)dev;
        return GetHapticStartUpTime(mode, startUpTime);
    }

    int32_t StartByIntensity(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                             const std::string &effectType, uint16_t intensity) override
    {
        (void)dev;
        return StartByIntensity(effectType, intensity);
    }

    int32_t GetAllWaveInfo(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                           std::vector<OHOS::HDI::Vibrator::V2_0::HdfWaveInformation> &info) override
    {
        (void)dev;
        info.clear();
        return HDF_SUCCESS;
    }

    int32_t GetDeviceVibratorInfo(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                                  std::vector<HdfVibratorInfoVdi> &vibratorInfo) override
    {
        (void)dev;
        return GetVibratorInfo(vibratorInfo);
    }

    int32_t RegVibratorPlugCallback(const sptr<OHOS::HDI::Vibrator::V2_0::IVibratorPlugCallback> &cb) override
    {
        (void)cb;
        return HDF_SUCCESS;
    }

    int32_t UnRegVibratorPlugCallback(const sptr<OHOS::HDI::Vibrator::V2_0::IVibratorPlugCallback> &cb) override
    {
        (void)cb;
        return HDF_SUCCESS;
    }

    int32_t PlayPatternBySessionId(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                                   uint32_t sessionId, const HapticPaketVdi &hapticPattern) override
    {
        (void)dev;
        activeSessionId_.store(sessionId, std::memory_order_release);
        return PlayHapticPattern(hapticPattern);
    }

    int32_t PlayPackageBySession(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                                 uint32_t sessionId, const VibratorPackageVdi &vibratorPackage) override
    {
        (void)dev;
        activeSessionId_.store(sessionId, std::memory_order_release);
        std::vector<ScheduledStep> steps;
        for (const HapticPaketVdi &pkt : vibratorPackage.patterns) {
            if (steps.size() >= kMaxPatternEvents) break;
            AppendPacketSteps(pkt, std::max<int32_t>(0, pkt.time), steps);
        }
        if (steps.empty()) {
            return HDF_SUCCESS;
        }
        SubmitPattern(std::move(steps));
        return HDF_SUCCESS;
    }

    int32_t StopVibrateBySessionId(const OHOS::HDI::Vibrator::V2_0::DeviceVibratorInfo &dev,
                                   uint32_t sessionId) override
    {
        (void)dev;
        if (sessionId == 0 || activeSessionId_.load(std::memory_order_acquire) == sessionId) {
            return Stop(VDI_VIBRATOR_MODE_HDHAPTIC);
        }
        return HDF_SUCCESS;
    }

private:
    static void AppendPacketSteps(const HapticPaketVdi &pkg, int32_t baseTimeMs,
                                  std::vector<ScheduledStep> &steps)
    {
        for (const HapticEventVdi &ev : pkg.events) {
            if (steps.size() >= kMaxPatternEvents) break;
            ScheduledStep st;
            st.delayMs = std::max<int32_t>(0, baseTimeMs + ev.time);
            int32_t intensity = (ev.intensity > 0) ? ev.intensity : 60;
            if (ev.type == VDI_TRANSIENT || ev.duration <= 25) {
                st.isTransient = true;
                st.primId = PrimitiveForIntensityAndFreq(intensity, ev.frequency);
                st.magnitude = ScalePrimitiveMagnitude(0x3800, static_cast<uint32_t>(intensity));
                st.durationMs = 15;
            } else {
                st.isTransient = false;
                st.magnitude = static_cast<uint16_t>(ScaleConstantLevel(static_cast<uint32_t>(intensity)));
                st.durationMs = static_cast<uint32_t>(std::min<int32_t>(std::max<int32_t>(ev.duration, 20), 10000));
            }
            steps.push_back(st);
        }
    }

    bool EnsureDeviceLocked()
    {
        if (ffFd_ >= 0) {
            return true;
        }
        std::string devName;
        ffFd_ = OpenQcomHapticsDevice(devName);
        if (ffFd_ >= 0) {
            HDF_LOGW("%{public}s: opened OnePlus 12 LRA haptics device %{public}s fd=%{public}d",
                     __func__, devName.c_str(), ffFd_);
            return true;
        }
        return false;
    }

    void StopHwLocked()
    {
        running_ = false;
        runningUntil_ = std::chrono::steady_clock::time_point {};
        if (ffFd_ >= 0 && ffPlaying_ >= 0) {
            struct input_event ev {};
            ev.type = EV_FF;
            ev.code = static_cast<uint16_t>(ffPlaying_);
            ev.value = 0;
            (void)write(ffFd_, &ev, sizeof(ev));
            ioctl(ffFd_, EVIOCRMFF, ffPlaying_);
            ffPlaying_ = -1;
        }
    }

    int32_t TriggerPlayLocked(int effectId, uint32_t expectedDurationMs)
    {
        struct input_event ev {};
        ev.type = EV_FF;
        ev.code = static_cast<uint16_t>(effectId);
        ev.value = 1;
        if (write(ffFd_, &ev, sizeof(ev)) != static_cast<ssize_t>(sizeof(ev))) {
            HDF_LOGE("%{public}s: EV_FF write failed errno=%{public}d", __func__, errno);
            return HDF_FAILURE;
        }
        ffPlaying_ = effectId;
        running_ = true;
        uint32_t boundedMs = std::min<uint32_t>(std::max<uint32_t>(expectedDurationMs, 1), FF_MAX_MS);
        runningUntil_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(boundedMs);
        return HDF_SUCCESS;
    }

    int32_t PlayPrimitiveLocked(uint16_t primId, uint16_t magnitude)
    {
        StopHwLocked();
        int16_t custom[QCOM_CUSTOM_DATA_LEN] = {
            static_cast<int16_t>(QCOM_PRIMITIVE_BIT | (primId & 0x7FFF)), 0, 0, 0, 0, 0
        };
        struct ff_effect effect {};
        effect.type = FF_PERIODIC;
        effect.id = -1;
        effect.u.periodic.waveform = FF_CUSTOM;
        effect.u.periodic.magnitude = static_cast<int16_t>(std::min<uint16_t>(magnitude, 0x7FFF));
        effect.u.periodic.custom_data = custom;
        effect.u.periodic.custom_len = QCOM_CUSTOM_DATA_LEN;
        if (ioctl(ffFd_, EVIOCSFF, &effect) < 0) {
            HDF_LOGW("%{public}s: primitive %{public}u EVIOCSFF failed errno=%{public}d, fallback constant",
                     __func__, primId, errno);
            return PlayConstantLocked(15, 0x2600);
        }
        /* Calibrated qcom-hv-haptics LRA primitives complete in ~13.3 ms. */
        int32_t ret = TriggerPlayLocked(effect.id, 14);
        if (ret != HDF_SUCCESS) {
            ioctl(ffFd_, EVIOCRMFF, effect.id);
        }
        return ret;
    }

    int32_t PlayConstantLocked(uint32_t durationMs, int16_t level)
    {
        StopHwLocked();
        struct ff_effect effect {};
        effect.type = FF_CONSTANT;
        effect.id = -1;
        effect.replay.length = static_cast<uint16_t>(std::min<uint32_t>(durationMs, FF_MAX_MS));
        effect.u.constant.level = level;
        if (ioctl(ffFd_, EVIOCSFF, &effect) < 0) {
            HDF_LOGE("%{public}s: FF_CONSTANT len=%{public}u failed errno=%{public}d",
                     __func__, durationMs, errno);
            return HDF_FAILURE;
        }
        int32_t ret = TriggerPlayLocked(effect.id, durationMs);
        if (ret != HDF_SUCCESS) {
            ioctl(ffFd_, EVIOCRMFF, effect.id);
        }
        return ret;
    }

    void CancelPattern()
    {
        {
            std::lock_guard<std::mutex> lk(patternMtx_);
            ++patternGen_;
            pendingSteps_.clear();
        }
        patternCv_.notify_all();
    }

    void SubmitPattern(std::vector<ScheduledStep> &&steps)
    {
        std::sort(steps.begin(), steps.end(),
                  [](const ScheduledStep &a, const ScheduledStep &b) { return a.delayMs < b.delayMs; });
        {
            std::lock_guard<std::mutex> lk(patternMtx_);
            ++patternGen_;
            pendingSteps_ = std::move(steps);
        }
        patternCv_.notify_all();
    }

    void PatternWorkerLoop()
    {
        std::unique_lock<std::mutex> lk(patternMtx_);
        while (!workerExit_) {
            patternCv_.wait(lk, [this] { return workerExit_ || !pendingSteps_.empty(); });
            if (workerExit_) break;

            uint64_t gen = patternGen_;
            std::vector<ScheduledStep> steps = std::move(pendingSteps_);
            pendingSteps_.clear();
            patternActive_.store(true, std::memory_order_release);

            auto startTp = std::chrono::steady_clock::now();
            for (const ScheduledStep &st : steps) {
                auto targetTp = startTp + std::chrono::milliseconds(st.delayMs);
                if (patternCv_.wait_until(lk, targetTp,
                        [this, gen] { return workerExit_ || patternGen_ != gen; })) {
                    break;
                }
                lk.unlock();
                {
                    std::lock_guard<std::mutex> hlk(hwMtx_);
                    if (EnsureDeviceLocked()) {
                        if (st.isTransient) {
                            (void)PlayPrimitiveLocked(st.primId, st.magnitude);
                        } else {
                            (void)PlayConstantLocked(st.durationMs, static_cast<int16_t>(st.magnitude));
                        }
                    }
                }
                lk.lock();
                if (workerExit_ || patternGen_ != gen) break;
            }
            patternActive_.store(false, std::memory_order_release);
        }
    }

    std::mutex hwMtx_;
    int ffFd_ = -1;
    int ffPlaying_ = -1;
    bool running_ = false;
    std::chrono::steady_clock::time_point runningUntil_ {};
    std::atomic<uint32_t> activeSessionId_{0};

    std::mutex patternMtx_;
    std::condition_variable patternCv_;
    std::vector<ScheduledStep> pendingSteps_;
    uint64_t patternGen_ = 0;
    bool workerExit_ = false;
    std::atomic<bool> patternActive_{false};
    std::thread worker_;
};

int32_t CreateVibratorVdiInstance(struct HdfVdiBase *vdiBase)
{
    if (!vdiBase) {
        return HDF_ERR_INVALID_PARAM;
    }
    auto *wrapper = reinterpret_cast<struct VdiWrapperVibrator *>(vdiBase);
    if (!wrapper->vibratorModule) {
        wrapper->vibratorModule = new Hmos6QcomLraVdi();
    }
    return HDF_SUCCESS;
}

int32_t DestoryVibratorVdiInstance(struct HdfVdiBase *vdiBase)
{
    if (!vdiBase) {
        return HDF_ERR_INVALID_PARAM;
    }
    auto *wrapper = reinterpret_cast<struct VdiWrapperVibrator *>(vdiBase);
    delete wrapper->vibratorModule;
    wrapper->vibratorModule = nullptr;
    return HDF_SUCCESS;
}

struct VdiWrapperVibrator g_vdiWrapperVibrator = {
    .base = {
        .moduleVersion = 1,
        .moduleName = "hmos6_qcom_lra_vibrator_vdi",
        .CreateVdiInstance = CreateVibratorVdiInstance,
        .DestoryVdiInstance = DestoryVibratorVdiInstance,
    },
    .vibratorModule = nullptr,
};

} // namespace V1_1
} // namespace Vibrator
} // namespace HDI
} // namespace OHOS

HDF_VDI_INIT(OHOS::HDI::Vibrator::V1_1::g_vdiWrapperVibrator);
