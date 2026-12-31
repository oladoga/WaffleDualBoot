/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * display_engine_wrapper_service_v11.cpp — Pure Apache-2.0 zero-CFI HarmonyOS 7
 * DisplayEngine V1.1 HDI service (`libdisplay_engine_wrapper_service_1.1.z.so`)
 * for OnePlus 12 (SM8650 / waffle / BOE AA545 LTPO AMOLED).
 *
 * Loaded inside `composer_host` alongside `libdisplay_composer_vdi_impl.z.so`
 * via stock zero-CFI `libdisplayengine_driver.z.so` + `libdisplayengine_stub_1.0.z.so`
 * + `libdisplayengine_stub_1.1.z.so` (`serviceName = "display_engine_wrapper_service"`).
 *
 * Bridges HMOS 7 `display_engine_service` (SA 65962) & `powermgr` brightness
 * queries directly onto SM8650 Qualcomm Composer 3 DSPP PCC / ColorMode via
 * in-process C hooks exported by `libdisplay_composer_vdi_impl.z.so`:
 *   - `FEATURE_XCC (4)`  -> 3D Color Temperature & Eye Protection 3x3 matrix
 *                           (`HoaComposerSetXccMatrix` -> `Display::setColorTransform`,
 *                           multiplicatively composed with HDR SDR dimming scale).
 *   - `FEATURE_GMP (3)`  -> Color Mode (`标准` Standard colorimetric vs `鲜艳` Vivid
 *                           wide-gamut / saturation enhance via `HoaComposerSetColorModeEnhance`).
 *   - `FEATURE_PANEL_INFO (14)` -> 436-byte `DisplayEnginePanelInfo` metadata
 *                           matching HMOS 7 displayengine config XMLs.
 *
 * Zero commercial bytes. Zero Huawei Cross-DSO CFI.
 */
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <mutex>
#include <new>
#include <vector>

#include <hdf_base.h>
#include <hilog/log.h>

#include "v1_1/idisplay_engine_wrapper.h"

#undef LOG_DOMAIN
#undef LOG_TAG
#define LOG_DOMAIN 0xD002515
#define LOG_TAG "HOA_DE11"

namespace OHOS {
namespace HDI {
namespace Displayengine {
namespace V1_1 {

namespace {

/* DisplayEngine RealComponentID values (verified against HMOS 7 libdisplay_engine_service.z.so) */
constexpr int32_t FEATURE_GMP               = 3;
constexpr int32_t FEATURE_XCC               = 4;
constexpr int32_t FEATURE_PANEL_INFO        = 14;
constexpr int32_t FEATURE_EYE_PROTECT       = 15;
constexpr int32_t FEATURE_ALL               = 16;
constexpr int32_t FEATURE_HBM               = 17;
constexpr int32_t FEATURE_AMOLED            = 19;
constexpr int32_t FEATURE_DISPLAYSTATUS     = 30;

/* DisplayEngine TagID values */
constexpr int32_t TAG_EYESHIELD_ENABLE      = 18;
constexpr int32_t TAG_PANEL_NAME            = 27;
constexpr int32_t TAG_PANEL_VERSION         = 70;
constexpr int32_t TAG_PANEL_INFO_ARRAY      = 77;
constexpr int32_t TAG_PANEL_COUNT           = 78;
constexpr int32_t TAG_ALL_SUPPORT_INFO      = 162; /* 0xa2 */
constexpr int32_t TAG_DIMMING_WRAPPER       = 205; /* 0xcd: payload + 16B dimming footer */
constexpr int32_t TAG_MULTI_MODE_TLV        = 206; /* 0xce: { u32 count, [u32 tag, u64 len, bytes]... } */

/* Mode bits verified live from HMOS 7 DisplayEngineService ConfigureGmpGamDegam */
constexpr uint32_t MODE_BIT_COLOR_ENHANCE   = 0x00100000u; /* 鲜艳 (Vivid) vs 标准 (Standard) */
constexpr uint32_t MODE_BIT_EYE_PROTECT     = 0x00200000u; /* 护眼模式 (Eye Comfort) */

/* DisplayEnginePanelInfo exact 436-byte (0x1b4) ABI verified in libdisplay_engine_service.z.so */
constexpr size_t kPanelInfoBytes            = 436u;
constexpr size_t kPanelInfoNameOffset       = 0x80u;
constexpr size_t kPanelInfoNameCap          = 128u;
constexpr const char *kPanelXmlName         = "310_C08_ALN_6_82__CMD_TFT_1260_x_2720";
constexpr const char *kPanelVersion         = "V3";

using SetXccFn = int32_t (*)(const float m3x3[9], int32_t enable);
using SetColorModeFn = int32_t (*)(int32_t enhance);
using SetEyeProtectFn = int32_t (*)(int32_t enable, int32_t level);
using GetDisplayInfoFn = int32_t (*)(uint32_t *w, uint32_t *h, uint32_t *max_bl);

struct ComposerHooks {
    bool probed = false;
    SetXccFn setXcc = nullptr;
    SetColorModeFn setColorMode = nullptr;
    SetEyeProtectFn setEyeProtect = nullptr;
    GetDisplayInfoFn getDispInfo = nullptr;
};

ComposerHooks g_hooks;
std::mutex g_hooksMu;

static void ResolveComposerHooksLocked()
{
    if (g_hooks.probed && g_hooks.setXcc != nullptr && g_hooks.setColorMode != nullptr) {
        return;
    }
    g_hooks.probed = true;

    /* libdisplay_composer_vdi_impl.z.so may be dlopen()'d with RTLD_LOCAL by composer_host;
     * probe RTLD_NOLOAD handles first, then fall back to RTLD_DEFAULT. */
    static const char *const kPaths[] = {
        "libdisplay_composer_vdi_impl.z.so",
        "/vendor/lib64/libdisplay_composer_vdi_impl.z.so",
        "/chip_prod/lib64/libdisplay_composer_vdi_impl.z.so",
    };
    void *h = nullptr;
    for (const char *p : kPaths) {
        h = dlopen(p, RTLD_LAZY | RTLD_NOLOAD);
        if (h != nullptr) {
            break;
        }
    }
    auto lookup = [h](const char *sym) -> void * {
        void *s = (h != nullptr) ? dlsym(h, sym) : nullptr;
        return (s != nullptr) ? s : dlsym(RTLD_DEFAULT, sym);
    };
    g_hooks.setXcc        = reinterpret_cast<SetXccFn>(lookup("HoaComposerSetXccMatrix"));
    g_hooks.setColorMode  = reinterpret_cast<SetColorModeFn>(lookup("HoaComposerSetColorModeEnhance"));
    g_hooks.setEyeProtect = reinterpret_cast<SetEyeProtectFn>(lookup("HoaComposerSetEyeProtect"));
    g_hooks.getDispInfo   = reinterpret_cast<GetDisplayInfoFn>(lookup("HoaComposerGetDisplayInfo"));

    HILOG_WARN(LOG_CORE, "Composer hooks resolved handle=%{public}d xcc=%{public}d cm=%{public}d eye=%{public}d",
               h != nullptr ? 1 : 0,
               g_hooks.setXcc != nullptr ? 1 : 0,
               g_hooks.setColorMode != nullptr ? 1 : 0,
               g_hooks.setEyeProtect != nullptr ? 1 : 0);
}

static uint32_t ReadU32(const uint8_t *p)
{
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

static int32_t ReadI32(const uint8_t *p)
{
    int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

static uint64_t ReadU64(const uint8_t *p)
{
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

static float ReadF32(const uint8_t *p)
{
    float v = 0.0f;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

static float NormXccCoeff(int32_t q15, bool isDiag)
{
    /* DisplayEngineService clamps max diagonal gain to 0x7fff (32767) for 1.0 (0x8000 = 32768). */
    float f = static_cast<float>(q15) / 32768.0f;
    if (isDiag && q15 >= 32766 && q15 <= 32769) {
        return 1.0f;
    }
    return f;
}

static bool ApplyXccPayload(const uint8_t *p, size_t len)
{
    if (p == nullptr || len == 0u) {
        return false;
    }

    float m3x3[9] = {
        1.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 1.0f,
    };
    int32_t enable = 1;

    if (len == 4u) {
        uint32_t flag = ReadU32(p);
        enable = (flag != 0u) ? 1 : 0;
        if (enable != 0) {
            /* Enable flag only — keep last programmed XCC matrix. */
            return true;
        }
    } else if (len >= 48u) {
        /* Canonical HMOS XCC payload: 12 int32s (48 B) = 3 rows of [offset, cR, cG, cB]
         * (verified in libdisplay_engine_service.z.so:0xa9274 where RGB gains sit at
         * indices 1, 6, 11 with stride 20 B). Some wrappers prepend a 4B or 8B enable/mode
         * header (52 B or 56 B). */
        size_t base = 0u;
        if (len == 52u || len == 56u) {
            uint32_t hdr = ReadU32(p);
            int32_t cand1 = ReadI32(p + 4u + 4u);
            int32_t cand6 = ReadI32(p + 4u + 24u);
            int32_t cand11 = ReadI32(p + 4u + 44u);
            if (hdr <= 1u && cand1 > 2048 && cand6 > 2048 && cand11 > 2048) {
                enable = (hdr != 0u) ? 1 : 0;
                base = (len == 56u && ReadU32(p + 4u) <= 16u) ? 8u : 4u;
            }
        }
        int32_t c[12];
        for (int i = 0; i < 12; i++) {
            c[i] = ReadI32(p + base + static_cast<size_t>(i) * 4u);
        }
        /* Detect [off, R, G, B] (indices 1, 6, 11) vs [R, G, B, off] (indices 0, 5, 10) */
        bool diag_1_6_11 = (c[1] > 2048 && c[6] > 2048 && c[11] > 2048);
        bool diag_0_5_10 = (c[0] > 2048 && c[5] > 2048 && c[10] > 2048);
        if (diag_1_6_11) {
            m3x3[0] = NormXccCoeff(c[1], true);  m3x3[1] = NormXccCoeff(c[2], false); m3x3[2] = NormXccCoeff(c[3], false);
            m3x3[3] = NormXccCoeff(c[5], false); m3x3[4] = NormXccCoeff(c[6], true);  m3x3[5] = NormXccCoeff(c[7], false);
            m3x3[6] = NormXccCoeff(c[9], false); m3x3[7] = NormXccCoeff(c[10], false);m3x3[8] = NormXccCoeff(c[11], true);
        } else if (diag_0_5_10) {
            m3x3[0] = NormXccCoeff(c[0], true);  m3x3[1] = NormXccCoeff(c[1], false); m3x3[2] = NormXccCoeff(c[2], false);
            m3x3[3] = NormXccCoeff(c[4], false); m3x3[4] = NormXccCoeff(c[5], true);  m3x3[5] = NormXccCoeff(c[6], false);
            m3x3[6] = NormXccCoeff(c[8], false); m3x3[7] = NormXccCoeff(c[9], false); m3x3[8] = NormXccCoeff(c[10], true);
        } else {
            /* All-zero or disable matrix -> reset to identity */
            enable = 0;
        }
        HILOG_WARN(LOG_CORE,
                   "XCC parsed len=%{public}zu en=%{public}d c0..3=[%{public}d,%{public}d,%{public}d,%{public}d] "
                   "diag=[%{public}d,%{public}d,%{public}d]",
                   len, enable, c[0], c[1], c[2], c[3],
                   static_cast<int>(m3x3[0] * 1000.0f + 0.5f),
                   static_cast<int>(m3x3[4] * 1000.0f + 0.5f),
                   static_cast<int>(m3x3[8] * 1000.0f + 0.5f));
    } else if (len == 36u) {
        /* 9 floats 3x3 matrix */
        bool valid_f = true;
        for (int i = 0; i < 9; i++) {
            float f = ReadF32(p + static_cast<size_t>(i) * 4u);
            if (!std::isfinite(f) || f < -2.0f || f > 2.0f) {
                valid_f = false;
                break;
            }
            m3x3[i] = f;
        }
        if (!valid_f) {
            for (int i = 0; i < 9; i++) {
                m3x3[i] = NormXccCoeff(ReadI32(p + static_cast<size_t>(i) * 4u), (i % 4) == 0);
            }
        }
    } else if (len == 12u) {
        /* Compact 3x int32 RGB diagonal gains */
        m3x3[0] = NormXccCoeff(ReadI32(p + 0u), true);
        m3x3[4] = NormXccCoeff(ReadI32(p + 4u), true);
        m3x3[8] = NormXccCoeff(ReadI32(p + 8u), true);
    } else {
        return false;
    }

    SetXccFn fn = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_hooksMu);
        ResolveComposerHooksLocked();
        fn = g_hooks.setXcc;
    }
    if (fn != nullptr) {
        (void)fn(m3x3, enable);
        return true;
    }
    return false;
}

static bool ApplyGmpPayload(const uint8_t *p, size_t len)
{
    if (p == nullptr || len == 0u) {
        return false;
    }
    /* Per sys_prod/etc/display/effect/displayengine/featureprocessor/colormode.xml:
     *   - Standard (标准): DE_SCENE_ACTION_COLORMODE_ON  -> MODE_DISABLE       -> GMP off (enhance = 0)
     *   - Vivid    (鲜艳): DE_SCENE_ACTION_COLORMODE_OFF -> MODE_COLOR_ENHANCE -> GMP on  (enhance = 1) */
    int32_t enhance = -1;
    if (len == 4u) {
        uint32_t v = ReadU32(p);
        enhance = (v != 0u) ? 1 : 0;
    } else if (len == 8u) {
        uint32_t v0 = ReadU32(p);
        uint32_t v1 = ReadU32(p + 4u);
        enhance = (v0 != 0u || v1 != 0u) ? 1 : 0;
    } else if (len == 36u) {
        /* 3x3 float matrix from GmpModule::HandleMatrix: identity -> Standard, boosted -> Vivid */
        float d0 = ReadF32(p + 0u);
        float d4 = ReadF32(p + 16u);
        float d8 = ReadF32(p + 32u);
        float off = std::fabs(ReadF32(p + 4u)) + std::fabs(ReadF32(p + 8u)) +
                    std::fabs(ReadF32(p + 12u)) + std::fabs(ReadF32(p + 20u));
        enhance = (off > 0.02f || d0 > 1.02f || d4 > 1.02f || d8 > 1.02f) ? 1 : 0;
    } else if (len >= 4u) {
        /* Gmp::Data (39316 B = uint32_t enable + 17^3 3D LUT) or tagged struct */
        uint32_t v0 = ReadU32(p);
        enhance = (v0 != 0u) ? 1 : 0;
    }

    if (enhance < 0) {
        return false;
    }
    HILOG_WARN(LOG_CORE, "GMP parsed len=%{public}zu head0=0x%{public}x -> enhance=%{public}d",
               len, len >= 4u ? ReadU32(p) : 0u, enhance);

    SetColorModeFn fn = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_hooksMu);
        ResolveComposerHooksLocked();
        fn = g_hooks.setColorMode;
    }
    if (fn != nullptr) {
        (void)fn(enhance);
        return true;
    }
    return false;
}

static void DispatchFeatureBytes(int32_t feature, const uint8_t *p, size_t len)
{
    if (feature == FEATURE_XCC || feature == FEATURE_EYE_PROTECT) {
        (void)ApplyXccPayload(p, len);
    } else if (feature == FEATURE_GMP) {
        (void)ApplyGmpPayload(p, len);
    }
}

} // namespace

class DisplayEngineWrapperService : public IDisplayEngineWrapper {
public:
    DisplayEngineWrapperService() = default;
    ~DisplayEngineWrapperService() override = default;

    int32_t GetSupported(int32_t feature) override
    {
        /* Return 1 (supported) for features implemented on SM8650 Composer 3;
         * 0 (not supported) for Kirin-only hardware ISP blocks. */
        switch (feature) {
            case FEATURE_GMP:
            case FEATURE_XCC:
            case FEATURE_PANEL_INFO:
            case FEATURE_EYE_PROTECT:
            case FEATURE_ALL:
            case FEATURE_HBM:
            case FEATURE_AMOLED:
            case FEATURE_DISPLAYSTATUS:
                return 1;
            default:
                return 0;
        }
    }

    int32_t SetHardwareEffect(int32_t feature, int32_t type,
                              const std::vector<uint8_t> &data) override
    {
        uint32_t w0 = (data.size() >= 4u) ? ReadU32(data.data()) : 0u;
        uint32_t w1 = (data.size() >= 8u) ? ReadU32(data.data() + 4u) : 0u;
        uint32_t w2 = (data.size() >= 12u) ? ReadU32(data.data() + 8u) : 0u;
        if (feature == FEATURE_GMP || feature == FEATURE_XCC ||
            feature == FEATURE_EYE_PROTECT || setLogCnt_ < 24u) {
            setLogCnt_++;
            HILOG_WARN(LOG_CORE,
                       "SetHardwareEffect feat=%{public}d type=%{public}d sz=%{public}zu "
                       "w=[0x%{public}x,0x%{public}x,0x%{public}x]",
                       feature, type, data.size(), w0, w1, w2);
        }

        if (data.empty()) {
            return HDF_SUCCESS;
        }

        if (type == TAG_DIMMING_WRAPPER) {
            /* Dimming wrapper (0xcd): payload[0 .. sz-16) followed by 16-byte footer:
             *   footer[0..3] = modeMask (bit 20 = MODE_COLOR_ENHANCE, bit 21 = MODE_EYE_PROTECT)
             *   footer[4..7] = subMode / flags
             *   footer[8..11] = targetModeMask (when transitioning)
             * For FEATURE_GMP (3) with sz == 20, payload[0..3] holds eyeProtectionOffset (0 or 11)
             * while footer[0..3] (w[1]) carries the active MODE_DEFAULT | MODE_COLOR_ENHANCE |
             * MODE_EYE_PROTECT bitmask! */
            if (data.size() <= 16u) {
                return HDF_ERR_INVALID_PARAM;
            }
            const size_t payloadLen = data.size() - 16u;
            const uint8_t *footer = data.data() + payloadLen;
            if (feature == FEATURE_GMP) {
                uint32_t modeMask = ReadU32(footer + 0u);
                int32_t eyeOffset = (payloadLen >= 4u) ? static_cast<int32_t>(ReadU32(data.data())) : 0;
                int32_t enhance = ((modeMask & MODE_BIT_COLOR_ENHANCE) != 0u) ? 1 : 0;
                int32_t eyeOn   = ((modeMask & MODE_BIT_EYE_PROTECT) != 0u) ? 1 : 0;
                HILOG_WARN(LOG_CORE,
                           "GMP dimming modeMask=0x%{public}x offset=%{public}d -> enhance=%{public}d eye=%{public}d",
                           modeMask, eyeOffset, enhance, eyeOn);
                SetColorModeFn cmFn = nullptr;
                SetEyeProtectFn eyeFn = nullptr;
                {
                    std::lock_guard<std::mutex> lk(g_hooksMu);
                    ResolveComposerHooksLocked();
                    cmFn = g_hooks.setColorMode;
                    eyeFn = g_hooks.setEyeProtect;
                }
                if (cmFn != nullptr) {
                    (void)cmFn(enhance);
                }
                if (eyeFn != nullptr) {
                    (void)eyeFn(eyeOn, eyeOffset);
                }
                return HDF_SUCCESS;
            }
            DispatchFeatureBytes(feature, data.data(), payloadLen);
            return HDF_SUCCESS;
        }

        if (feature == FEATURE_XCC && type == TAG_EYESHIELD_ENABLE && data.size() == 4u) {
            /* EYESHIELD_ENABLE_KEY (type=18) notification from EyeProtectionWithGmp;
             * eye comfort tint is driven authoritatively via FEATURE_GMP MODE_EYE_PROTECT
             * without transiently resetting the user's XCC color temperature matrix. */
            return HDF_SUCCESS;
        }

        if (type == TAG_MULTI_MODE_TLV) {
            /* TLV container: { uint32_t count; repeat { uint32_t tag; uint64_t sz; uint8_t payload[sz]; } } */
            if (data.size() >= 16u) {
                uint32_t cnt = ReadU32(data.data());
                size_t off = 4u;
                bool handled = false;
                for (uint32_t i = 0u; i < cnt && i < 16u && off + 12u <= data.size(); i++) {
                    uint32_t modeTag = ReadU32(data.data() + off);
                    uint64_t itemSz = ReadU64(data.data() + off + 4u);
                    off += 12u;
                    if (itemSz > data.size() - off) {
                        break;
                    }
                    (void)modeTag;
                    DispatchFeatureBytes(feature, data.data() + off, static_cast<size_t>(itemSz));
                    off += static_cast<size_t>(itemSz);
                    handled = true;
                }
                if (handled) {
                    return HDF_SUCCESS;
                }
            }
            /* Fallback: treat raw bytes directly if TLV header not present */
            DispatchFeatureBytes(feature, data.data(), data.size());
            return HDF_SUCCESS;
        }

        DispatchFeatureBytes(feature, data.data(), data.size());
        return HDF_SUCCESS;
    }

    int32_t GetHardwareEffect(int32_t feature, int32_t type,
                              std::vector<uint8_t> &data) override
    {
        return FillHardwareEffect(feature, type, static_cast<int32_t>(data.size()), data);
    }

    int32_t RegisterCallback(const sptr<V1_0::IDisplayEngineCallback> &callback) override
    {
        std::lock_guard<std::mutex> lk(cbMu_);
        callback_ = callback;
        HILOG_INFO(LOG_CORE, "RegisterCallback cb=%{public}d", callback != nullptr ? 1 : 0);
        return HDF_SUCCESS;
    }

    int32_t GetHardwareEffectExt(int32_t feature, int32_t type, int32_t param,
                                 std::vector<uint8_t> &data) override
    {
        return FillHardwareEffect(feature, type, param, data);
    }

private:
    int32_t FillHardwareEffect(int32_t feature, int32_t type, int32_t param,
                               std::vector<uint8_t> &data)
    {
        if (getLogCnt_ < 32u) {
            getLogCnt_++;
            HILOG_WARN(LOG_CORE, "GetHardwareEffect feat=%{public}d type=%{public}d param=%{public}d sz=%{public}zu",
                       feature, type, param, data.size());
        }

        if (feature == FEATURE_PANEL_INFO) {
            if (type == TAG_PANEL_COUNT) {
                data.assign(8u, 0u);
                uint64_t cnt = 1u;
                std::memcpy(data.data(), &cnt, sizeof(cnt));
                return HDF_SUCCESS;
            }
            if (type == TAG_PANEL_INFO_ARRAY) {
                size_t want = (param >= static_cast<int32_t>(kPanelInfoBytes))
                    ? static_cast<size_t>(param)
                    : ((data.size() >= kPanelInfoBytes) ? data.size() : kPanelInfoBytes);
                data.assign(want, 0u);

                uint32_t w = 1440u;
                uint32_t h = 3168u;
                uint32_t maxBl = 4094u;
                {
                    std::lock_guard<std::mutex> lk(g_hooksMu);
                    ResolveComposerHooksLocked();
                    if (g_hooks.getDispInfo != nullptr) {
                        (void)g_hooks.getDispInfo(&w, &h, &maxBl);
                    }
                }
                uint32_t maxLum = 1400u;
                uint32_t minLum = 2u;
                uint32_t minBl = 1u;
                std::memcpy(data.data() + 0x00u, &w, sizeof(w));
                std::memcpy(data.data() + 0x04u, &h, sizeof(h));
                std::memcpy(data.data() + 0x08u, &maxLum, sizeof(maxLum));
                std::memcpy(data.data() + 0x0cu, &minLum, sizeof(minLum));
                std::memcpy(data.data() + 0x10u, &maxBl, sizeof(maxBl));
                std::memcpy(data.data() + 0x14u, &minBl, sizeof(minBl));

                size_t nameLen = std::min(std::strlen(kPanelXmlName), kPanelInfoNameCap - 1u);
                std::memcpy(data.data() + kPanelInfoNameOffset, kPanelXmlName, nameLen);
                return HDF_SUCCESS;
            }
            if (type == TAG_PANEL_VERSION) {
                size_t want = (param > 0) ? static_cast<size_t>(param) : 64u;
                data.assign(want, 0u);
                size_t vlen = std::min(std::strlen(kPanelVersion), want > 0u ? want - 1u : 0u);
                std::memcpy(data.data(), kPanelVersion, vlen);
                return HDF_SUCCESS;
            }
            if (type == TAG_PANEL_NAME) {
                size_t want = (param > 0) ? static_cast<size_t>(param) : 128u;
                data.assign(want, 0u);
                size_t nlen = std::min(std::strlen(kPanelXmlName), want > 0u ? want - 1u : 0u);
                std::memcpy(data.data(), kPanelXmlName, nlen);
                return HDF_SUCCESS;
            }
        }

        if (feature == FEATURE_ALL && type == TAG_ALL_SUPPORT_INFO) {
            static constexpr const char kSupportStr[] = "GMP:1;XCC:1;EYE_PROTECT:1;";
            size_t want = (param > static_cast<int32_t>(sizeof(kSupportStr)))
                ? static_cast<size_t>(param)
                : sizeof(kSupportStr);
            data.assign(want, 0u);
            std::memcpy(data.data(), kSupportStr, sizeof(kSupportStr));
            return HDF_SUCCESS;
        }

        if (param > 0 && data.size() < static_cast<size_t>(param) && param <= 65536) {
            data.assign(static_cast<size_t>(param), 0u);
        }
        return HDF_SUCCESS;
    }

    std::mutex cbMu_;
    sptr<V1_0::IDisplayEngineCallback> callback_;
    uint32_t setLogCnt_ = 0u;
    uint32_t getLogCnt_ = 0u;
};

extern "C" IDisplayEngineWrapper *DisplayEngineWrapperImplGetInstance(void)
{
    return new (std::nothrow) DisplayEngineWrapperService();
}

} // namespace V1_1
} // namespace Displayengine
} // namespace HDI
} // namespace OHOS
