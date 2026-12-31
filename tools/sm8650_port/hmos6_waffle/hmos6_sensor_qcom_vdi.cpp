/*
 * Copyright (c) 2026 HarmonyOnAndroid contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * ADR-002 Step P3-10 (v36) — Commercial HarmonyOS 6 (ALN-AL00) SM8650 /
 * OnePlus 12 (waffle) Hardware Sensor VDI (/vendor/lib64/libhdi_sensor_impl.z.so).
 *
 * Loaded by Commercial libsensor_interface_service_3.0.z.so inside UHDF
 * sensor_host (uid 3033) via HdfLoadVdi("libhdi_sensor_impl.z.so") ->
 * hdfVdiDesc (OHOS::HDI::Sensor::V1_1::WrapperSensorVdi, moduleVersion = 1,
 * sensorModule = ISensorInterfaceVdi*).
 *
 * Bridges OnePlus 12's real Qualcomm Hexagon ADSP QSH / SEE hardware sensors
 * (Bosch bmi26x 400 Hz Accel/Gyro, AKM ak0991x 100 Hz Mag, AMS tcs3720 Front
 * Under-Display High-PWM ALS/CCT/Proximity, AMS tcs3449 Rear ALS, and ADSP
 * hardware-fused Gravity/LinearAccel/Orientation/RotationVector/DeviceOrient/
 * Pedometer) from Halium Android 16 SensorService via libhybris-common.z.so:
 *   - Pre-warms ARM64 OHOS musl TLS slot at TPIDR_EL0+0x28 on every thread
 *     entering Android Bionic (prevents -fstack-protector canary SIGABRT).
 *   - Implements both V1_1 (int32_t sensorId) and V3_0 (SensorHandle) methods.
 *   - Returns promptly during UHDF driver Bind so sensor_interface_service
 *     publishes immediately, then settles on the SA's first GetAllSensorInfo()
 *     until Halium SensorService exposes the full hardware sensor catalog.
 *   - Maps OnePlus 12's front under-display tcs3720 High-PWM Light Sensor
 *     (qti.sensor.high_pwm_rgb, type 33171070) to HDF_SENSOR_TYPE_AMBIENT_LIGHT
 *     when standard Android type 5 is not exposed by QTI-SubHAL.
 *
 * Zero commercial bytes. Original open-source implementation.
 */

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <map>
#include <mutex>
#include <poll.h>
#include <string>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include <hdf_base.h>
#include <hdf_log.h>
#include "isensor_interface_vdi.h"

#undef HDF_LOG_TAG
#define HDF_LOG_TAG hmos6_qcom_sensor_vdi

#define HOA_HYBRIS_DIR "/chip_prod/lib64/hybris"
#define HOA_HYBRIS_COMMON HOA_HYBRIS_DIR "/libhybris-common.z.so"

namespace OHOS {
namespace HDI {
namespace Sensor {
namespace V1_1 {
namespace {

/* Android NDK ASensorEvent frozen 104-byte ABI (android/sensor.h) */
struct ASensorEventAbi {
    int32_t version;
    int32_t sensor;
    int32_t type;
    int32_t reserved0;
    int64_t timestamp;
    float data[16];
    uint32_t flags;
    int32_t reserved1[3];
};
static_assert(sizeof(ASensorEventAbi) == 104, "ASensorEvent ABI mismatch");

/* Non-trivial return wrapper so AAPCS64 returns android::sp<T> via x8 */
struct SpRet {
    void *ptr;
    ~SpRet() {}
};

struct StrObj {
    void *data;
};

constexpr int32_t ANDROID_SENSOR_TYPE_META_DATA       = 0;
constexpr int32_t ANDROID_SENSOR_TYPE_ADDITIONAL_INFO = 33;

/* OnePlus 12 (SM8650) Oplus QTI-SubHAL vendor sensor types */
constexpr int32_t OPLUS_SENSOR_TYPE_LIGHT_REAR    = 33171055; /* tcs3449 Rear ALS */
constexpr int32_t OPLUS_SENSOR_TYPE_HIGH_PWM_RGB  = 33171070; /* tcs3720 Front Under-Display ALS */
constexpr int32_t OPLUS_SENSOR_TYPE_HIGH_PWM_CCT  = 33171074; /* tcs3720 Front CCT */

constexpr int64_t DEFAULT_SAMPLING_NS   = 20000000LL; /* 50 Hz */
constexpr int64_t NS_PER_US             = 1000LL;
constexpr int32_t GROUP_TRADITIONAL     = 0;
constexpr int32_t CONNECT_MAX_ATTEMPTS  = 90;
constexpr int32_t CONNECT_RETRY_MS      = 1000;
constexpr int32_t BIND_QUICK_WAIT_MS    = 300;
constexpr int32_t SA_SETTLE_WAIT_MS     = 35000;

struct SensorMapSpec {
    int32_t primaryAndroidType;
    int32_t fallbackAndroidType; /* 0 = none */
    int32_t ohosType;
    int32_t reportFloats;        /* matches OHOS sensor_napi_utils g_sensorAttributeList */
    bool preferWakeUp;
};

/* Complete physical + Hexagon ADSP hardware-fused sensor map for SM8650 / OnePlus 12 */
constexpr SensorMapSpec kSensorMap[] = {
    { 1,  0,                         HDF_SENSOR_TYPE_ACCELEROMETER,               3, false },
    { 4,  0,                         HDF_SENSOR_TYPE_GYROSCOPE,                   3, false },
    { 5,  OPLUS_SENSOR_TYPE_HIGH_PWM_RGB, HDF_SENSOR_TYPE_AMBIENT_LIGHT,          3, false },
    { 2,  0,                         HDF_SENSOR_TYPE_MAGNETIC_FIELD,              3, false },
    { 6,  0,                         HDF_SENSOR_TYPE_BAROMETER,                   1, false },
    { 8,  0,                         HDF_SENSOR_TYPE_PROXIMITY,                   1, true  },
    { OPLUS_SENSOR_TYPE_HIGH_PWM_CCT, 0, HDF_SENSOR_TYPE_COLOR,                   2, false },
    { OPLUS_SENSOR_TYPE_LIGHT_REAR,  0, HDF_SENSOR_TYPE_AMBIENT_LIGHT1,           3, false },
    { 3,  0,                         HDF_SENSOR_TYPE_ORIENTATION,                 3, false },
    { 9,  0,                         HDF_SENSOR_TYPE_GRAVITY,                     3, false },
    { 10, 0,                         HDF_SENSOR_TYPE_LINEAR_ACCELERATION,         3, false },
    { 11, 0,                         HDF_SENSOR_TYPE_ROTATION_VECTOR,             4, false },
    { 14, 0,                         HDF_SENSOR_TYPE_MAGNETIC_FIELD_UNCALIBRATED, 6, false },
    { 15, 0,                         HDF_SENSOR_TYPE_GAME_ROTATION_VECTOR,        4, false },
    { 16, 0,                         HDF_SENSOR_TYPE_GYROSCOPE_UNCALIBRATED,      6, false },
    { 17, 0,                         HDF_SENSOR_TYPE_SIGNIFICANT_MOTION,          1, true  },
    { 18, 0,                         HDF_SENSOR_TYPE_PEDOMETER_DETECTION,         1, false },
    { 19, 0,                         HDF_SENSOR_TYPE_PEDOMETER,                   1, false },
    { 20, 0,                         HDF_SENSOR_TYPE_GEOMAGNETIC_ROTATION_VECTOR, 4, false },
    { 27, 0,                         HDF_SENSOR_TYPE_DEVICE_ORIENTATION,          1, false },
    { 35, 0,                         HDF_SENSOR_TYPE_ACCELEROMETER_UNCALIBRATED,  6, false },
};

/* Warm ARM64 OHOS musl TLS slot at TPIDR_EL0+0x28 before entering Android Bionic */
static void hoa_warm_musl_tls_slot(void)
{
    void *volatile p = calloc(1, 32);
    if (p != nullptr) {
        free(p);
    }
}

static void hmos6_ensure_hybris_env(void)
{
    setenv("HYBRIS_LINKER_DIR", HOA_HYBRIS_DIR "/linker", 0);
    setenv("HYBRIS_LD_LIBRARY_PATH",
           "/android/vendor/lib64:/android/vendor/lib64/hw:"
           "/android/system/lib64:/android/odm/lib64:"
           "/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64:"
           "/apex/com.android.runtime/lib64/bionic",
           0);
}

__attribute__((constructor))
static void hmos6_sensor_vdi_ctor(void)
{
    hmos6_ensure_hybris_env();
}

struct AndroidSensorApi {
    void *(*android_dlopen)(const char *, int) = nullptr;
    void *(*android_dlsym)(void *, const char *) = nullptr;

    void *(*getInstanceForPackage)(const char *) = nullptr;
    int (*getSensorList)(void *, const void *const **) = nullptr;
    const char *(*getName)(const void *) = nullptr;
    const char *(*getVendor)(const void *) = nullptr;
    int (*getType)(const void *) = nullptr;
    float (*getResolution)(const void *) = nullptr;
    int (*getMinDelay)(const void *) = nullptr;
    int (*getHandle)(const void *) = nullptr;
    bool (*isWakeUp)(const void *) = nullptr;
    int (*getFifoMax)(const void *) = nullptr;
    float (*getMaxValue)(const void *) = nullptr;
    float (*getPowerUsage)(const void *) = nullptr;
    int32_t (*getMaxDelay)(const void *) = nullptr;
    int32_t (*getVersion)(const void *) = nullptr;

    void (*string8)(StrObj *, const char *) = nullptr;
    void (*string16)(StrObj *) = nullptr;
    SpRet (*createEventQueue)(void *, StrObj *, int, StrObj *) = nullptr;
    int (*enableSensor)(void *, int32_t, int32_t, int64_t, int) = nullptr;
    int (*disableSensor)(void *, int32_t) = nullptr;
    int (*getFd)(void *) = nullptr;
    long (*read)(void *, ASensorEventAbi *, size_t) = nullptr;
    long (*sendAck)(void *, const ASensorEventAbi *, int) = nullptr;
};

template <typename T>
static bool ResolveAndroidSym(AndroidSensorApi &api, void *lib, const char *sym, T &out)
{
    out = reinterpret_cast<T>(api.android_dlsym(lib, sym));
    if (out == nullptr) {
        HDF_LOGE("%{public}s: missing Android symbol %{public}s", __func__, sym);
        return false;
    }
    return true;
}

static bool LoadAndroidSensorApi(AndroidSensorApi &api)
{
    if (api.read != nullptr) {
        return true;
    }
    hmos6_ensure_hybris_env();
    hoa_warm_musl_tls_slot();

    void *hc = dlopen(HOA_HYBRIS_COMMON, RTLD_NOW | RTLD_GLOBAL);
    if (hc == nullptr) {
        HDF_LOGE("%{public}s: dlopen(%{public}s) failed: %{public}s",
                 __func__, HOA_HYBRIS_COMMON, dlerror() ? dlerror() : "unknown");
        return false;
    }
    api.android_dlopen = reinterpret_cast<void *(*)(const char *, int)>(dlsym(hc, "android_dlopen"));
    api.android_dlsym  = reinterpret_cast<void *(*)(void *, const char *)>(dlsym(hc, "android_dlsym"));
    if (api.android_dlopen == nullptr || api.android_dlsym == nullptr) {
        HDF_LOGE("%{public}s: android_dlopen/dlsym missing", __func__);
        return false;
    }

    void *la = api.android_dlopen("libandroid.so", RTLD_NOW);
    void *ls = api.android_dlopen("libsensor.so", RTLD_NOW);
    void *lu = api.android_dlopen("libutils.so", RTLD_NOW);
    if (la == nullptr || ls == nullptr || lu == nullptr) {
        HDF_LOGE("%{public}s: android_dlopen failed la=%{public}d ls=%{public}d lu=%{public}d",
                 __func__, la != nullptr, ls != nullptr, lu != nullptr);
        return false;
    }

    return ResolveAndroidSym(api, la, "ASensorManager_getInstanceForPackage", api.getInstanceForPackage) &&
           ResolveAndroidSym(api, la, "ASensorManager_getSensorList", api.getSensorList) &&
           ResolveAndroidSym(api, la, "ASensor_getName", api.getName) &&
           ResolveAndroidSym(api, la, "ASensor_getVendor", api.getVendor) &&
           ResolveAndroidSym(api, la, "ASensor_getType", api.getType) &&
           ResolveAndroidSym(api, la, "ASensor_getResolution", api.getResolution) &&
           ResolveAndroidSym(api, la, "ASensor_getMinDelay", api.getMinDelay) &&
           ResolveAndroidSym(api, la, "ASensor_getHandle", api.getHandle) &&
           ResolveAndroidSym(api, la, "ASensor_isWakeUpSensor", api.isWakeUp) &&
           ResolveAndroidSym(api, la, "ASensor_getFifoMaxEventCount", api.getFifoMax) &&
           ResolveAndroidSym(api, ls, "_ZNK7android6Sensor11getMaxValueEv", api.getMaxValue) &&
           ResolveAndroidSym(api, ls, "_ZNK7android6Sensor13getPowerUsageEv", api.getPowerUsage) &&
           ResolveAndroidSym(api, ls, "_ZNK7android6Sensor11getMaxDelayEv", api.getMaxDelay) &&
           ResolveAndroidSym(api, ls, "_ZNK7android6Sensor10getVersionEv", api.getVersion) &&
           ResolveAndroidSym(api, lu, "_ZN7android7String8C1EPKc", api.string8) &&
           ResolveAndroidSym(api, lu, "_ZN7android8String16C1Ev", api.string16) &&
           ResolveAndroidSym(api, ls, "_ZN7android13SensorManager16createEventQueueENS_7String8EiNS_8String16E",
                             api.createEventQueue) &&
           ResolveAndroidSym(api, ls, "_ZNK7android16SensorEventQueue12enableSensorEiili", api.enableSensor) &&
           ResolveAndroidSym(api, ls, "_ZNK7android16SensorEventQueue13disableSensorEi", api.disableSensor) &&
           ResolveAndroidSym(api, ls, "_ZNK7android16SensorEventQueue5getFdEv", api.getFd) &&
           ResolveAndroidSym(api, ls, "_ZN7android16SensorEventQueue4readEP12ASensorEventm", api.read) &&
           ResolveAndroidSym(api, ls, "_ZN7android16SensorEventQueue7sendAckEPK12ASensorEventi", api.sendAck);
}

struct MappedSensor {
    int32_t androidHandle = -1;
    int32_t androidType = 0;
    int32_t ohosType = 0;
    int32_t reportFloats = 3;
};

struct BatchCfg {
    int64_t samplingNs = DEFAULT_SAMPLING_NS;
    int64_t reportNs = 0;
};

} // namespace

class Hmos6QcomSensorVdi : public ISensorInterfaceVdi {
public:
    Hmos6QcomSensorVdi() = default;
    ~Hmos6QcomSensorVdi() override = default;

    int32_t Init() override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!connectStarted_) {
            connectStarted_ = true;
            std::thread(&Hmos6QcomSensorVdi::ConnectWorker, this).detach();
        }
        return HDF_SUCCESS;
    }

    int32_t GetAllSensorInfo(std::vector<HdfSensorInformationVdi> &info) override
    {
        std::unique_lock<std::mutex> lock(mutex_);
        if (!connectStarted_) {
            connectStarted_ = true;
            std::thread(&Hmos6QcomSensorVdi::ConnectWorker, this).detach();
        }

        if (!bindServed_) {
            bindServed_ = true;
            connectCv_.wait_for(lock, std::chrono::milliseconds(BIND_QUICK_WAIT_MS),
                                [this] { return connected_ || connectDone_; });
        } else if (!connected_ && !connectDone_) {
            connectCv_.wait_for(lock, std::chrono::milliseconds(SA_SETTLE_WAIT_MS),
                                [this] { return connected_ || connectDone_; });
        }

        info = infoList_;
        HDF_LOGI("%{public}s: returning %{public}zu hardware sensors (connected=%{public}d)",
                 __func__, info.size(), connected_ ? 1 : 0);
        return HDF_SUCCESS;
    }

    int32_t GetDeviceSensorInfo(int32_t deviceId, std::vector<HdfSensorInformationVdi> &info) override
    {
        (void)deviceId;
        return GetAllSensorInfo(info);
    }

    int32_t GetSdcSensorInfo(std::vector<SdcSensorInfoVdi> &sdcSensorInfo) override
    {
        sdcSensorInfo.clear();
        return HDF_SUCCESS;
    }

    int32_t Enable(int32_t sensorId) override
    {
        hoa_warm_musl_tls_slot();
        std::lock_guard<std::mutex> lock(mutex_);
        return EnableLocked(sensorId);
    }

    int32_t Enable(SensorHandle sensorHandle) override
    {
        return Enable(sensorHandle.sensorType);
    }

    int32_t Disable(int32_t sensorId) override
    {
        hoa_warm_musl_tls_slot();
        std::lock_guard<std::mutex> lock(mutex_);
        return DisableLocked(sensorId);
    }

    int32_t Disable(SensorHandle sensorHandle) override
    {
        return Disable(sensorHandle.sensorType);
    }

    int32_t SetBatch(int32_t sensorId, int64_t samplingInterval, int64_t reportInterval) override
    {
        hoa_warm_musl_tls_slot();
        std::lock_guard<std::mutex> lock(mutex_);
        BatchCfg cfg;
        cfg.samplingNs = (samplingInterval > 0) ? samplingInterval : DEFAULT_SAMPLING_NS;
        cfg.reportNs   = (reportInterval >= 0) ? reportInterval : 0;
        batch_[sensorId] = cfg;
        if (enabled_[sensorId]) {
            return EnableLocked(sensorId);
        }
        return HDF_SUCCESS;
    }

    int32_t SetBatch(SensorHandle sensorHandle, int64_t samplingInterval, int64_t reportInterval) override
    {
        return SetBatch(sensorHandle.sensorType, samplingInterval, reportInterval);
    }

    int32_t SetSaBatch(int32_t sensorId, int64_t samplingInterval, int64_t reportInterval) override
    {
        return SetBatch(sensorId, samplingInterval, reportInterval);
    }

    int32_t SetSaBatch(SensorHandle sensorHandle, int64_t samplingInterval, int64_t reportInterval) override
    {
        return SetBatch(sensorHandle.sensorType, samplingInterval, reportInterval);
    }

    int32_t SetMode(int32_t sensorId, int32_t mode) override
    {
        (void)sensorId;
        (void)mode;
        return HDF_SUCCESS;
    }

    int32_t SetMode(SensorHandle sensorHandle, int32_t mode) override
    {
        return SetMode(sensorHandle.sensorType, mode);
    }

    int32_t SetOption(int32_t sensorId, uint32_t option) override
    {
        (void)sensorId;
        (void)option;
        return HDF_SUCCESS;
    }

    int32_t SetOption(SensorHandle sensorHandle, uint32_t option) override
    {
        return SetOption(sensorHandle.sensorType, option);
    }

    int32_t Register(int32_t groupId, const sptr<ISensorCallbackVdi> &callbackObj) override
    {
        if (callbackObj == nullptr) {
            return HDF_ERR_INVALID_PARAM;
        }
        std::lock_guard<std::mutex> lock(cbMutex_);
        callbacks_[groupId] = callbackObj;
        HDF_LOGI("%{public}s: registered callback for group %{public}d", __func__, groupId);
        return HDF_SUCCESS;
    }

    int32_t Unregister(int32_t groupId, const sptr<ISensorCallbackVdi> &callbackObj) override
    {
        (void)callbackObj;
        std::lock_guard<std::mutex> lock(cbMutex_);
        callbacks_.erase(groupId);
        return HDF_SUCCESS;
    }

    int32_t RegSensorPlugCallBack(const sptr<ISensorPlugCallback> &callbackObj) override
    {
        (void)callbackObj;
        return HDF_SUCCESS;
    }

    int32_t UnRegSensorPlugCallBack(const sptr<ISensorPlugCallback> &callbackObj) override
    {
        (void)callbackObj;
        return HDF_SUCCESS;
    }

private:
    bool OpenQueueLocked(void *mgr)
    {
        StrObj pkg = {};
        StrObj tag = {};
        api_.string8(&pkg, "");
        api_.string16(&tag);
        SpRet qr = api_.createEventQueue(mgr, &pkg, 0, &tag);
        if (qr.ptr == nullptr) {
            HDF_LOGE("%{public}s: createEventQueue failed", __func__);
            return false;
        }
        queue_ = qr.ptr;
        queueFd_ = api_.getFd(queue_);
        if (queueFd_ < 0) {
            HDF_LOGE("%{public}s: getFd failed", __func__);
            queue_ = nullptr;
            return false;
        }
        for (const auto &kv : enabled_) {
            if (kv.second) {
                (void)EnableLocked(kv.first);
            }
        }
        return true;
    }

    bool PopulateCatalogLocked(const void *const *list, int count)
    {
        infoList_.clear();
        ohosToMapped_.clear();
        handleToMapped_.clear();

        auto findBest = [&](int32_t androidType, bool preferWakeUp) -> const void * {
            if (androidType == 0) {
                return nullptr;
            }
            const void *pick = nullptr;
            for (int i = 0; i < count; i++) {
                const void *s = list[i];
                if (s == nullptr || api_.getType(s) != androidType) {
                    continue;
                }
                bool wu = api_.isWakeUp(s);
                if (pick == nullptr) {
                    pick = s;
                } else if (preferWakeUp && wu && !api_.isWakeUp(pick)) {
                    pick = s;
                } else if (!preferWakeUp && !wu && api_.isWakeUp(pick)) {
                    pick = s;
                }
            }
            return pick;
        };

        for (const auto &spec : kSensorMap) {
            const void *s = findBest(spec.primaryAndroidType, spec.preferWakeUp);
            int32_t matchedType = spec.primaryAndroidType;
            if (s == nullptr && spec.fallbackAndroidType != 0) {
                s = findBest(spec.fallbackAndroidType, spec.preferWakeUp);
                matchedType = spec.fallbackAndroidType;
            }
            if (s == nullptr) {
                continue;
            }

            int32_t handle = api_.getHandle(s);
            const char *name = api_.getName(s);
            const char *vendor = api_.getVendor(s);
            int32_t minDelayUs = api_.getMinDelay(s);
            int32_t maxDelayUs = api_.getMaxDelay(s);

            HdfSensorInformationVdi vi = {};
            vi.sensorName        = name ? name : "qcom_sensor";
            vi.vendorName        = vendor ? vendor : "Qualcomm";
            vi.firmwareVersion   = "1.0";
            vi.hardwareVersion   = std::to_string(api_.getVersion(s));
            vi.sensorTypeId      = spec.ohosType;
            vi.sensorId          = spec.ohosType;
            vi.sensorHandle      = { DEFAULT_DEVICE_ID, spec.ohosType, DEFAULT_SENSOR_ID, DEFAULT_LOCATION };
            vi.maxRange          = api_.getMaxValue(s);
            vi.accuracy          = api_.getResolution(s);
            vi.power             = api_.getPowerUsage(s);
            vi.minDelay          = (minDelayUs > 0) ? (static_cast<int64_t>(minDelayUs) * NS_PER_US) : 0;
            vi.maxDelay          = (maxDelayUs > 0) ? (static_cast<int64_t>(maxDelayUs) * NS_PER_US) : 1000000000LL;
            vi.fifoMaxEventCount = static_cast<uint32_t>(std::max(0, api_.getFifoMax(s)));
            vi.reserved          = 0;

            MappedSensor ms;
            ms.androidHandle = handle;
            ms.androidType   = matchedType;
            ms.ohosType      = spec.ohosType;
            ms.reportFloats  = spec.reportFloats;

            infoList_.push_back(std::move(vi));
            ohosToMapped_[spec.ohosType] = ms;
            handleToMapped_[handle] = ms;
            HDF_LOGI("%{public}s: mapped android type=%{public}d handle=0x%{public}x -> ohos=%{public}d (%{public}s)",
                     __func__, matchedType, handle, spec.ohosType, name ? name : "");
        }
        return !infoList_.empty();
    }

    void ConnectWorker()
    {
        hoa_warm_musl_tls_slot();

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!LoadAndroidSensorApi(api_)) {
                connectDone_ = true;
                connectCv_.notify_all();
                return;
            }
        }

        for (int attempt = 0; attempt < CONNECT_MAX_ATTEMPTS; attempt++) {
            std::string pkg = "hoa.sensor_host." + std::to_string(pkgSeq_++);
            void *mgr = api_.getInstanceForPackage(pkg.c_str());
            const void *const *list = nullptr;
            int count = (mgr != nullptr) ? api_.getSensorList(mgr, &list) : 0;
            if (count >= 5 && list != nullptr) {
                std::lock_guard<std::mutex> lock(mutex_);
                if (PopulateCatalogLocked(list, count) && OpenQueueLocked(mgr)) {
                    connected_ = true;
                    connectDone_ = true;
                    HDF_LOGI("%{public}s: connected to SM8650 SensorService (raw=%{public}d mapped=%{public}zu)",
                             __func__, count, infoList_.size());
                    connectCv_.notify_all();
                    break;
                }
            }
            if (attempt == 0 || attempt % 10 == 0) {
                HDF_LOGW("%{public}s: waiting for Halium SensorService (attempt=%{public}d count=%{public}d)",
                         __func__, attempt, count);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(CONNECT_RETRY_MS));
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!connected_) {
                connectDone_ = true;
                connectCv_.notify_all();
                HDF_LOGE("%{public}s: timed out waiting for Halium SensorService", __func__);
                return;
            }
        }

        ReaderLoop();
    }

    void ReconnectLoop()
    {
        hoa_warm_musl_tls_slot();
        HDF_LOGW("%{public}s: SensorService event queue lost, reconnecting", __func__);
        for (;;) {
            std::string pkg = "hoa.sensor_host." + std::to_string(pkgSeq_++);
            void *mgr = api_.getInstanceForPackage(pkg.c_str());
            const void *const *list = nullptr;
            int count = (mgr != nullptr) ? api_.getSensorList(mgr, &list) : 0;
            if (count >= 5 && list != nullptr) {
                std::lock_guard<std::mutex> lock(mutex_);
                queue_ = nullptr;
                queueFd_ = -1;
                if (PopulateCatalogLocked(list, count) && OpenQueueLocked(mgr)) {
                    HDF_LOGI("%{public}s: reconnected (mapped=%{public}zu)", __func__, infoList_.size());
                    return;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(CONNECT_RETRY_MS));
        }
    }

    void ReaderLoop()
    {
        hoa_warm_musl_tls_slot();
        constexpr size_t kBatch = 32;
        ASensorEventAbi events[kBatch];

        for (;;) {
            void *q = nullptr;
            int fd = -1;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                q = queue_;
                fd = queueFd_;
            }
            if (q == nullptr || fd < 0) {
                ReconnectLoop();
                continue;
            }

            struct pollfd pfd = { fd, POLLIN, 0 };
            int pr = poll(&pfd, 1, -1);
            if (pr < 0 && errno == EINTR) {
                continue;
            }
            if (pr < 0 || (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))) {
                ReconnectLoop();
                continue;
            }

            long n = api_.read(q, events, kBatch);
            if (n <= 0) {
                continue;
            }
            api_.sendAck(q, events, static_cast<int>(n));

            for (long i = 0; i < n; i++) {
                const ASensorEventAbi &e = events[i];
                if (e.type == ANDROID_SENSOR_TYPE_META_DATA ||
                    e.type == ANDROID_SENSOR_TYPE_ADDITIONAL_INFO) {
                    continue;
                }
                DispatchAndroidEvent(e);
            }
        }
    }

    void DispatchAndroidEvent(const ASensorEventAbi &e)
    {
        MappedSensor ms;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto it = handleToMapped_.find(e.sensor);
            if (it == handleToMapped_.end()) {
                return;
            }
            ms = it->second;
        }

        float values[16] = {};
        if (ms.ohosType == HDF_SENSOR_TYPE_AMBIENT_LIGHT || ms.ohosType == HDF_SENSOR_TYPE_AMBIENT_LIGHT1) {
            /* OHOS AMBIENT_LIGHT expects 3 floats: { intensity (lux), colorTemperature, infraredLuminance } */
            values[0] = (e.data[0] >= 0.0f) ? e.data[0] : 0.0f;
            values[1] = (ms.androidType == OPLUS_SENSOR_TYPE_HIGH_PWM_RGB && e.data[1] > 0.0f) ? e.data[1] : 0.0f;
            values[2] = (ms.androidType == OPLUS_SENSOR_TYPE_HIGH_PWM_RGB && e.data[2] > 0.0f) ? e.data[2] : 0.0f;
        } else if (ms.ohosType == HDF_SENSOR_TYPE_COLOR && ms.androidType == OPLUS_SENSOR_TYPE_HIGH_PWM_CCT) {
            /* OHOS COLOR expects 2 floats: { lightIntensity, colorTemperature } */
            values[0] = (e.data[4] >= 0.0f) ? e.data[4] : 0.0f;
            values[1] = (e.data[0] >= 0.0f) ? e.data[0] : 0.0f;
        } else if (ms.ohosType == HDF_SENSOR_TYPE_ROTATION_VECTOR ||
                   ms.ohosType == HDF_SENSOR_TYPE_GAME_ROTATION_VECTOR ||
                   ms.ohosType == HDF_SENSOR_TYPE_GEOMAGNETIC_ROTATION_VECTOR) {
            values[0] = e.data[0];
            values[1] = e.data[1];
            values[2] = e.data[2];
            float w = e.data[3];
            if (w == 0.0f) {
                float sq = 1.0f - (values[0] * values[0] + values[1] * values[1] + values[2] * values[2]);
                w = (sq > 0.0f) ? std::sqrt(sq) : 0.0f;
            }
            values[3] = w;
        } else {
            int ncopy = std::min<int>(ms.reportFloats, 16);
            for (int k = 0; k < ncopy; k++) {
                values[k] = e.data[k];
            }
        }

        sptr<ISensorCallbackVdi> cb;
        {
            std::lock_guard<std::mutex> lock(cbMutex_);
            auto it = callbacks_.find(GROUP_TRADITIONAL);
            if (it == callbacks_.end()) {
                return;
            }
            cb = it->second;
        }
        if (cb == nullptr) {
            return;
        }

        const size_t bytes = static_cast<size_t>(ms.reportFloats) * sizeof(float);
        HdfSensorEventsVdi out = {};
        out.sensorId         = ms.ohosType;
        out.deviceSensorInfo = { DEFAULT_DEVICE_ID, ms.ohosType, DEFAULT_SENSOR_ID, DEFAULT_LOCATION };
        out.version          = 1;
        out.timestamp        = e.timestamp;
        out.option           = 0;
        out.mode             = 0;
        out.data.resize(bytes);
        std::memcpy(out.data.data(), values, bytes);
        out.dataLen          = static_cast<uint32_t>(bytes);

        (void)cb->OnDataEventVdi(out);
    }

    int32_t EnableLocked(int32_t ohosType)
    {
        auto it = ohosToMapped_.find(ohosType);
        if (it == ohosToMapped_.end()) {
            return HDF_ERR_NOT_SUPPORT;
        }
        if (queue_ == nullptr) {
            return HDF_FAILURE;
        }
        int64_t samplingNs = DEFAULT_SAMPLING_NS;
        int64_t reportNs = 0;
        auto b = batch_.find(ohosType);
        if (b != batch_.end()) {
            samplingNs = b->second.samplingNs;
            reportNs   = b->second.reportNs;
        }
        int32_t periodUs = static_cast<int32_t>(std::max<int64_t>(1000LL, samplingNs / NS_PER_US));
        int64_t latencyUs = std::max<int64_t>(0LL, reportNs / NS_PER_US);
        int rc = api_.enableSensor(queue_, it->second.androidHandle, periodUs, latencyUs, 0);
        if (rc != 0) {
            HDF_LOGE("%{public}s: enableSensor ohos=%{public}d handle=0x%{public}x periodUs=%{public}d rc=%{public}d",
                     __func__, ohosType, it->second.androidHandle, periodUs, rc);
            return HDF_FAILURE;
        }
        enabled_[ohosType] = true;
        return HDF_SUCCESS;
    }

    int32_t DisableLocked(int32_t ohosType)
    {
        auto it = ohosToMapped_.find(ohosType);
        if (it == ohosToMapped_.end()) {
            return HDF_ERR_NOT_SUPPORT;
        }
        enabled_[ohosType] = false;
        if (queue_ == nullptr) {
            return HDF_SUCCESS;
        }
        int rc = api_.disableSensor(queue_, it->second.androidHandle);
        return (rc == 0) ? HDF_SUCCESS : HDF_FAILURE;
    }

    std::mutex mutex_;
    std::condition_variable connectCv_;
    bool connectStarted_ = false;
    bool bindServed_ = false;
    bool connected_ = false;
    bool connectDone_ = false;
    std::atomic<int> pkgSeq_{ 0 };

    AndroidSensorApi api_;
    void *queue_ = nullptr;
    int queueFd_ = -1;

    std::vector<HdfSensorInformationVdi> infoList_;
    std::map<int32_t, MappedSensor> ohosToMapped_;
    std::map<int32_t, MappedSensor> handleToMapped_;
    std::map<int32_t, BatchCfg> batch_;
    std::map<int32_t, bool> enabled_;

    std::mutex cbMutex_;
    std::map<int32_t, sptr<ISensorCallbackVdi>> callbacks_;
};

static int32_t CreateSensorVdiInstance(struct HdfVdiBase *vdiBase)
{
    if (vdiBase == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    auto *wrapper = reinterpret_cast<struct WrapperSensorVdi *>(vdiBase);
    if (wrapper->sensorModule == nullptr) {
        wrapper->sensorModule = new (std::nothrow) Hmos6QcomSensorVdi();
    }
    return (wrapper->sensorModule != nullptr) ? HDF_SUCCESS : HDF_ERR_MALLOC_FAIL;
}

static int32_t DestorySensorVdiInstance(struct HdfVdiBase *vdiBase)
{
    if (vdiBase == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    /* Keep singleton alive for reader thread lifetime (-Wl,-z,nodelete). */
    return HDF_SUCCESS;
}

static struct WrapperSensorVdi g_hdfSensorVdiImpl = {
    .base = {
        .moduleVersion = 1,
        .moduleName = "HdiSensorVdi",
        .CreateVdiInstance = CreateSensorVdiInstance,
        .DestoryVdiInstance = DestorySensorVdiInstance,
    },
    .sensorModule = nullptr,
};

} // namespace V1_1
} // namespace Sensor
} // namespace HDI
} // namespace OHOS

extern "C" {
HDF_VDI_INIT(OHOS::HDI::Sensor::V1_1::g_hdfSensorVdiImpl);
}
