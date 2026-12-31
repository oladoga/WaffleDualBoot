/*
 * Copyright (c) 2026 HarmonyOnAndroid contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure Apache-2.0 zero-CFI HarmonyOS 7.0.0.111 (API 26) SM8650 / OnePlus 12 (waffle)
 * Light HDI V1.0 Service (/vendor/lib64/liblight_interface_service_1.0.z.so).
 *
 * Replaces HMOS 7's stock LightIfService wrapper (which fails HdfLoadVdi on
 * missing /vendor/lib64/libhdi_light_impl.z.so) with a self-contained zero-CFI
 * ILightInterface implementation matching HMOS 7 liblight_stub_1.0.z.so
 * (exact 232/232/176 B vtables and LightInterfaceImplGetInstance export).
 *
 * Drives real Linux /sys/class/leds/ nodes when present (RGB indicator LEDs or
 * OnePlus 12 QTI flash/torch LEDs) and cleanly tracks virtual indicator channels
 * on OLED-only hardware without front RGB LEDs.
 */

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <new>
#include <string>
#include <unistd.h>
#include <vector>

#include <hdf_base.h>
#include <hdf_log.h>
#include "v1_0/ilight_interface.h"

#undef HDF_LOG_TAG
#define HDF_LOG_TAG hoa_hmos7_light_svc

namespace OHOS {
namespace HDI {
namespace Light {
namespace V1_0 {

namespace {

bool WriteSysfsInt(const std::string &path, int32_t value)
{
    if (path.empty()) {
        return false;
    }
    int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    char buf[32];
    int len = std::snprintf(buf, sizeof(buf), "%d\n", value);
    bool ok = (len > 0 && write(fd, buf, static_cast<size_t>(len)) == len);
    close(fd);
    return ok;
}

int32_t ReadSysfsInt(const std::string &path, int32_t fallback)
{
    if (path.empty()) {
        return fallback;
    }
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return fallback;
    }
    char buf[32] = {};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return fallback;
    }
    char *end = nullptr;
    long v = std::strtol(buf, &end, 10);
    if (end == buf || v <= 0 || v > 1000000) {
        return fallback;
    }
    return static_cast<int32_t>(v);
}

std::string FindFirstWritable(const char *const *paths, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (access(paths[i], W_OK) == 0) {
            return std::string(paths[i]);
        }
    }
    return {};
}

struct LedChannel {
    std::string brightnessPath;
    std::string maxBrightnessPath;
    int32_t maxBrightness = 255;

    void Probe(const char *const *dirs, size_t count)
    {
        for (size_t i = 0; i < count; ++i) {
            std::string b = std::string(dirs[i]) + "/brightness";
            if (access(b.c_str(), W_OK) == 0) {
                brightnessPath = b;
                maxBrightnessPath = std::string(dirs[i]) + "/max_brightness";
                maxBrightness = ReadSysfsInt(maxBrightnessPath, 255);
                return;
            }
        }
        brightnessPath.clear();
        maxBrightnessPath.clear();
        maxBrightness = 255;
    }

    void SetScaled(uint8_t level) const
    {
        if (brightnessPath.empty()) {
            return;
        }
        int32_t scaled = (static_cast<int32_t>(level) * maxBrightness) / 255;
        (void)WriteSysfsInt(brightnessPath, scaled);
    }
};

} // namespace

class LightIfService : public ILightInterface {
public:
    LightIfService()
    {
        InitLocked();
    }
    ~LightIfService() override = default;

    int32_t GetLightInfo(std::vector<HdfLightInfo> &info) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!initialized_) {
            InitLocked();
        }
        info.clear();

        auto addLight = [&](const char *name, int32_t id, int32_t type) {
            HdfLightInfo item;
            item.lightName = name;
            item.lightId = id;
            item.lightNumber = 1;
            item.lightType = type;
            info.push_back(std::move(item));
        };

        addLight("battery", HDF_LIGHT_ID_BATTERY, HDF_LIGHT_TYPE_RGB_COLOR);
        addLight("notifications", HDF_LIGHT_ID_NOTIFICATIONS, HDF_LIGHT_TYPE_RGB_COLOR);
        addLight("attention", HDF_LIGHT_ID_ATTENTION, HDF_LIGHT_TYPE_SINGLE_COLOR);
        return HDF_SUCCESS;
    }

    int32_t TurnOnLight(int32_t lightId, const HdfLightEffect &effect) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (lightId <= 0 || lightId >= HDF_LIGHT_ID_BUTT) {
            return HDF_ERR_INVALID_PARAM;
        }
        if (effect.flashEffect.flashMode < HDF_LIGHT_FLASH_NONE ||
            effect.flashEffect.flashMode >= HDF_LIGHT_FLASH_BUTT) {
            return HDF_ERR_NOT_SUPPORT;
        }

        if (lightId == HDF_LIGHT_ID_BATTERY || lightId == HDF_LIGHT_ID_NOTIFICATIONS) {
            ApplyRgbLocked(effect.lightColor.colorValue.rgbColor);
        } else if (lightId == HDF_LIGHT_ID_ATTENTION) {
            ApplyTorchLocked(ExtractLuminance(effect.lightColor));
        }
        activeState_[lightId] = effect.lightColor.colorValue.singleColor;
        return HDF_SUCCESS;
    }

    int32_t TurnOnMultiLights(int32_t lightId, const std::vector<HdfLightColor> &colors) override
    {
        if (lightId <= 0 || lightId >= HDF_LIGHT_ID_BUTT || colors.empty()) {
            return HDF_ERR_INVALID_PARAM;
        }
        HdfLightEffect eff = {};
        eff.lightColor = colors[0];
        eff.flashEffect.flashMode = HDF_LIGHT_FLASH_NONE;
        return TurnOnLight(lightId, eff);
    }

    int32_t TurnOffLight(int32_t lightId) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (lightId <= 0 || lightId >= HDF_LIGHT_ID_BUTT) {
            return HDF_ERR_INVALID_PARAM;
        }
        if (lightId == HDF_LIGHT_ID_BATTERY || lightId == HDF_LIGHT_ID_NOTIFICATIONS) {
            RGBColor off = { 0, 0, 0, 0 };
            ApplyRgbLocked(off);
        } else if (lightId == HDF_LIGHT_ID_ATTENTION) {
            ApplyTorchLocked(0);
        }
        activeState_[lightId] = 0;
        return HDF_SUCCESS;
    }

private:
    void InitLocked()
    {
        static const char *const kRedDirs[] = {
            "/sys/class/leds/red",
            "/sys/class/leds/rgb:red",
        };
        static const char *const kGreenDirs[] = {
            "/sys/class/leds/green",
            "/sys/class/leds/rgb:green",
        };
        static const char *const kBlueDirs[] = {
            "/sys/class/leds/blue",
            "/sys/class/leds/rgb:blue",
        };
        static const char *const kTorchDirs[] = {
            "/sys/class/leds/led:torch_0",
            "/sys/class/leds/torch-light0",
            "/sys/class/leds/flashlight",
        };
        static const char *const kSwitchPaths[] = {
            "/sys/class/leds/led:switch_0/brightness",
            "/sys/class/leds/led:switch_2/brightness",
        };

        redLed_.Probe(kRedDirs, sizeof(kRedDirs) / sizeof(kRedDirs[0]));
        greenLed_.Probe(kGreenDirs, sizeof(kGreenDirs) / sizeof(kGreenDirs[0]));
        blueLed_.Probe(kBlueDirs, sizeof(kBlueDirs) / sizeof(kBlueDirs[0]));
        torchLed_.Probe(kTorchDirs, sizeof(kTorchDirs) / sizeof(kTorchDirs[0]));
        torchSwitchPath_ = FindFirstWritable(kSwitchPaths, sizeof(kSwitchPaths) / sizeof(kSwitchPaths[0]));

        initialized_ = true;
        HDF_LOGI("%{public}s: SM8650 LightIfService ready (rgb=%{public}d torch=%{public}d)",
                 __func__, HasRgbLocked() ? 1 : 0, torchLed_.brightnessPath.empty() ? 0 : 1);
    }

    bool HasRgbLocked() const
    {
        return !redLed_.brightnessPath.empty() ||
               !greenLed_.brightnessPath.empty() ||
               !blueLed_.brightnessPath.empty();
    }

    static uint8_t ExtractLuminance(const HdfLightColor &c)
    {
        int32_t v = c.colorValue.singleColor;
        if (v <= 0) {
            return 0;
        }
        if (v <= 255) {
            return static_cast<uint8_t>(v);
        }
        uint8_t r = c.colorValue.rgbColor.r;
        uint8_t g = c.colorValue.rgbColor.g;
        uint8_t b = c.colorValue.rgbColor.b;
        uint8_t m = std::max(r, std::max(g, b));
        return m > 0 ? m : 128;
    }

    void ApplyRgbLocked(const RGBColor &rgb) const
    {
        redLed_.SetScaled(rgb.r);
        greenLed_.SetScaled(rgb.g);
        blueLed_.SetScaled(rgb.b);
    }

    void ApplyTorchLocked(uint8_t level) const
    {
        if (torchLed_.brightnessPath.empty()) {
            return;
        }
        if (level == 0) {
            if (!torchSwitchPath_.empty()) {
                (void)WriteSysfsInt(torchSwitchPath_, 0);
            }
            torchLed_.SetScaled(0);
        } else {
            torchLed_.SetScaled(level);
            if (!torchSwitchPath_.empty()) {
                (void)WriteSysfsInt(torchSwitchPath_, 1);
            }
        }
    }

    std::mutex mu_;
    bool initialized_ = false;
    LedChannel redLed_;
    LedChannel greenLed_;
    LedChannel blueLed_;
    LedChannel torchLed_;
    std::string torchSwitchPath_;
    int32_t activeState_[HDF_LIGHT_ID_BUTT] = {};
};

extern "C" __attribute__((visibility("default")))
ILightInterface *LightInterfaceImplGetInstance(void)
{
    return new (std::nothrow) LightIfService();
}

} // namespace V1_0
} // namespace Light
} // namespace HDI
} // namespace OHOS
