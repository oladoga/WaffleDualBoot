/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure Apache-2.0 OpenHarmony USB Device V2.1 UHDF Driver & Service
 * (`libusb_device_driver.z.so` -> `usb_device_interface_service`) for
 * OnePlus 12 (SM8650 / waffle) running HarmonyOS 7.0.0.111 (API 26).
 *
 * Replaces Huawei's Cross-DSO CFI-locked `libusb_device_driver.z.so` +
 * `libusb_device_interface_service_2.1.z.so` with a clean SM8650 ConfigFS +
 * FunctionFS (`a600000.dwc3`) implementation.
 *
 * Diag-mode isolation invariant:
 *   If `/sys/kernel/config/usb_gadget/hoa_dbg/UDC` or `/config/usb_gadget/hoa_dbg/UDC`
 *   currently holds a UDC name (diag mode `ttyGS0` debug console), this driver
 *   operates strictly read-only and NEVER steals `a600000.dwc3` or alters
 *   `sys.usb.config`.
 */
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include <hdf_base.h>
#include <hdf_device_desc.h>
#include <hdf_log.h>
#include <hdf_sbuf_ipc.h>
#include <object_collector.h>

#include "v1_0/iusbfn_mtp_interface.h"
#include "v2_1/iusb_device_interface.h"
#include "v2_1/usb_device_interface_stub.h"

extern "C" {
int GetParameter(const char *key, const char *def, char *value, uint32_t len);
int SetParameter(const char *key, const char *value);
}

#define HDF_LOG_TAG hoa_usb_dev

namespace OHOS {
namespace HDI {
namespace Usb {
namespace V2_1 {

namespace {

// OpenHarmony USB function bitmasks (verified against HMOS 7.0.0.111 UsbdSetKernelFunction)
constexpr int32_t kFuncNone = 0;
constexpr int32_t kFuncAcm = 1 << 0;
constexpr int32_t kFuncEcm = 1 << 1;
constexpr int32_t kFuncHdc = 1 << 2;
constexpr int32_t kFuncMtp = 1 << 3;
constexpr int32_t kFuncPtp = 1 << 4;
constexpr int32_t kFuncRndis = 1 << 5;
constexpr int32_t kFuncNcm = 1 << 8;
constexpr int32_t kFuncStorage = 1 << 9;
constexpr int32_t kFuncManufacture = 1 << 10;
constexpr int32_t kFuncAccessory = 1 << 11;

// OpenHarmony UsbdDeviceAction (usbd_type.h)
constexpr int32_t kActUpDevice = 2;
constexpr int32_t kActDownDevice = 3;

constexpr const char *kUdcStatePath = "/sys/class/udc/a600000.dwc3/state";
constexpr const char *kUsbOnlinePath = "/sys/class/power_supply/usb/online";
constexpr const char *kTypecDataRolePath = "/sys/class/typec/port0/data_role";
constexpr const char *kDiagUdcPaths[] = {
    "/sys/kernel/config/usb_gadget/hoa_dbg/UDC",
    "/config/usb_gadget/hoa_dbg/UDC",
};

static bool ReadSmallText(const char *path, std::string &out)
{
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    char buf[128];
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    ::close(fd);
    if (n <= 0) {
        return false;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) {
        buf[--n] = '\0';
    }
    out.assign(buf, static_cast<size_t>(n));
    return true;
}

static bool IsDiagGadgetActive()
{
    std::string val;
    for (const char *p : kDiagUdcPaths) {
        if (ReadSmallText(p, val) && !val.empty() && val != "none") {
            return true;
        }
    }
    return false;
}

static bool IsUdcConfigured()
{
    std::string st;
    if (!ReadSmallText(kUdcStatePath, st)) {
        return false;
    }
    return (st == "configured" || st == "addressed" || st == "default");
}

/* Avoid chicken-and-egg plug blindness before a gadget is bound to a600000.dwc3:
 * when UDC is unbound its state is "not attached", even with a live USB cable.
 * Fall back to VBUS online + Type-C device data role on SM8650 UCSI. */
static bool IsUsbCableAttached()
{
    if (IsUdcConfigured()) {
        return true;
    }
    std::string online;
    if (!ReadSmallText(kUsbOnlinePath, online) || online != "1") {
        return false;
    }
    std::string dataRole;
    if (ReadSmallText(kTypecDataRolePath, dataRole)) {
        if (dataRole.find("[host]") != std::string::npos) {
            return false;
        }
        return (dataRole.find("[device]") != std::string::npos);
    }
    return true;
}

static int32_t ConfigStringToFuncs(const std::string &cfg)
{
    if (cfg.empty() || cfg == "none") return kFuncNone;
    if (cfg == "hdc" || cfg == "hdc_debug") return kFuncHdc;
    if (cfg == "mtp") return kFuncMtp;
    if (cfg == "mtp_hdc") return kFuncMtp | kFuncHdc;
    if (cfg == "ptp") return kFuncPtp;
    if (cfg == "ptp_hdc") return kFuncPtp | kFuncHdc;
    if (cfg == "rndis") return kFuncRndis;
    if (cfg == "rndis_hdc") return kFuncRndis | kFuncHdc;
    if (cfg == "ncm") return kFuncNcm;
    if (cfg == "ncm_hdc") return kFuncNcm | kFuncHdc;
    if (cfg == "storage" || cfg == "hisuite_mass_storage") return kFuncStorage;
    if (cfg == "storage_hdc" || cfg == "hisuite_mass_storage_hdc") return kFuncStorage | kFuncHdc;
    if (cfg == "manufacture") return kFuncManufacture;
    if (cfg == "manufacture_hdc") return kFuncManufacture | kFuncHdc;
    return kFuncNone;
}

static const char *FuncsToConfigString(int32_t funcs)
{
    const bool hasHdc = (funcs & kFuncHdc) != 0;
    if (funcs & kFuncMtp) return hasHdc ? "mtp_hdc" : "mtp";
    if (funcs & kFuncPtp) return hasHdc ? "ptp_hdc" : "ptp";
    if (funcs & kFuncNcm) return hasHdc ? "ncm_hdc" : "ncm";
    if (funcs & kFuncRndis) return hasHdc ? "rndis_hdc" : "rndis";
    if (funcs & kFuncStorage) return hasHdc ? "storage_hdc" : "storage";
    if (hasHdc) return "hdc";
    return "none";
}

static OHOS::HDI::Usb::Gadget::Mtp::V1_0::IUsbfnMtpInterface *GetLocalMtpService()
{
    using FnGet = OHOS::HDI::Usb::Gadget::Mtp::V1_0::IUsbfnMtpInterface *(*)();
    static void *handle = nullptr;
    static FnGet fn = nullptr;
    if (fn == nullptr) {
        const char *paths[] = {
            "/vendor/lib64/passthrough/libusbfn_mtp_interface_service_1.0.z.so",
            "/vendor/lib64/libusbfn_mtp_interface_service_1.0.z.so",
        };
        for (const char *p : paths) {
            handle = ::dlopen(p, RTLD_NOW | RTLD_GLOBAL);
            if (handle != nullptr) {
                fn = reinterpret_cast<FnGet>(::dlsym(handle, "UsbfnMtpInterfaceImplGetInstance"));
                if (fn != nullptr) {
                    break;
                }
            }
        }
    }
    return fn != nullptr ? fn() : nullptr;
}

} // namespace

class HoaUsbDeviceImpl final : public IUsbDeviceInterface {
public:
    HoaUsbDeviceImpl()
    {
        char cfg[64] = {0};
        if (GetParameter("sys.usb.config", "none", cfg, sizeof(cfg)) > 0) {
            currentFuncs_ = ConfigStringToFuncs(cfg);
        }
        diagLocked_ = IsDiagGadgetActive();
        HDF_LOGI("HoaUsbDeviceImpl init funcs=%{public}d cfg=%{public}s diagLocked=%{public}d",
                 currentFuncs_, cfg, diagLocked_ ? 1 : 0);
        monitorThread_ = std::thread(&HoaUsbDeviceImpl::MonitorLoop, this);
    }

    ~HoaUsbDeviceImpl() override
    {
        stopMonitor_.store(true);
        if (monitorThread_.joinable()) {
            monitorThread_.join();
        }
    }

    int32_t GetCurrentFunctions(int32_t &funcs) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        char cfg[64] = {0};
        if (GetParameter("sys.usb.state", "", cfg, sizeof(cfg)) > 0 && cfg[0] != '\0') {
            currentFuncs_ = ConfigStringToFuncs(cfg);
        }
        funcs = currentFuncs_;
        return HDF_SUCCESS;
    }

    int32_t SetCurrentFunctions(int32_t funcs) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (IsDiagGadgetActive()) {
            HDF_LOGI("SetCurrentFunctions(%{public}d): diag hoa_dbg active, keeping UDC untouched",
                     funcs);
            currentFuncs_ = funcs;
            return HDF_SUCCESS;
        }

        const bool oldMtp = (currentFuncs_ & (kFuncMtp | kFuncPtp)) != 0;
        const bool newMtp = (funcs & (kFuncMtp | kFuncPtp)) != 0;
        const char *targetCfg = FuncsToConfigString(funcs);
        HDF_LOGI("SetCurrentFunctions old=%{public}d new=%{public}d cfg=%{public}s",
                 currentFuncs_, funcs, targetCfg);

        // Tear down old gadget first when switching configs
        if (currentFuncs_ != funcs) {
            (void)SetParameter("sys.usb.mtp.ready", "0");
            (void)SetParameter("sys.usb.config", "none");
            ::usleep(80000);
        }

        auto *mtp = GetLocalMtpService();
        if (oldMtp && !newMtp && mtp != nullptr) {
            (void)mtp->Release();
            (void)SetParameter("sys.usb.mtp.ready", "0");
        }
        bool mtpInited = false;
        if (newMtp && mtp != nullptr) {
            int32_t mrc = mtp->Init();
            if (mrc == HDF_SUCCESS) {
                mtpInited = true;
            } else {
                HDF_LOGW("SetCurrentFunctions: mtp->Init failed rc=%{public}d", mrc);
            }
        }

        int rc = SetParameter("sys.usb.config", targetCfg);
        if (rc != 0) {
            HDF_LOGE("SetParameter(sys.usb.config, %{public}s) failed rc=%{public}d",
                     targetCfg, rc);
            return HDF_FAILURE;
        }
        if (mtpInited) {
            /* Delay briefly so init's sys.usb.config=<mtp|mtp_hdc> job clears UDC/VID/PID
             * before the sys.usb.mtp.ready=1 trigger links ffs.mtp and binds UDC. */
            ::usleep(50000);
            (void)SetParameter("sys.usb.mtp.ready", "1");
        }
        currentFuncs_ = funcs;
        return HDF_SUCCESS;
    }

    int32_t GetAccessoryInfo(std::vector<std::string> &accessoryInfo) override
    {
        accessoryInfo.clear();
        return HDF_ERR_NOT_SUPPORT;
    }

    int32_t OpenAccessory(int32_t &fd) override
    {
        fd = -1;
        return HDF_ERR_NOT_SUPPORT;
    }

    int32_t CloseAccessory(int32_t fd) override
    {
        (void)fd;
        return HDF_SUCCESS;
    }

    int32_t BindUsbdDeviceSubscriber(const sptr<V2_0::IUsbdSubscriber> &subscriber) override
    {
        if (subscriber == nullptr) {
            return HDF_ERR_INVALID_PARAM;
        }
        size_t count = 0;
        {
            std::lock_guard<std::mutex> lk(subMu_);
            bool found = false;
            for (const auto &s : subscribers_) {
                if (s == subscriber) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                subscribers_.push_back(subscriber);
            }
            count = subscribers_.size();
        }
        /* Deliver initial DeviceEvent asynchronously from MonitorLoop to avoid
         * re-entrant Binder deadlock inside usb_service's BindSubscriber lock. */
        pendingNotify_.store(true);
        HDF_LOGI("BindUsbdDeviceSubscriber count=%{public}zu (async notify)", count);
        return HDF_SUCCESS;
    }

    int32_t UnbindUsbdDeviceSubscriber(const sptr<V2_0::IUsbdSubscriber> &subscriber) override
    {
        std::lock_guard<std::mutex> lk(subMu_);
        for (auto it = subscribers_.begin(); it != subscribers_.end(); ++it) {
            if (*it == subscriber) {
                subscribers_.erase(it);
                break;
            }
        }
        return HDF_SUCCESS;
    }

    int32_t UsbDeviceAuthorize(uint8_t busNum, uint8_t devAddr, bool authorized) override
    {
        (void)busNum;
        (void)devAddr;
        (void)authorized;
        return HDF_SUCCESS;
    }

    int32_t UsbInterfaceAuthorize(const V2_0::UsbDev &dev, uint8_t configId,
                                  uint8_t interfaceId, bool authorized) override
    {
        (void)dev;
        (void)configId;
        (void)interfaceId;
        (void)authorized;
        return HDF_SUCCESS;
    }

    int32_t GetControlTransferData(int32_t eventId, std::vector<uint8_t> &data) override
    {
        (void)eventId;
        data.clear();
        return HDF_ERR_NOT_SUPPORT;
    }

private:
    void MonitorLoop()
    {
        /* If boot restored an MTP/PTP config before usb_host came up, open /dev/usb-ffs/mtp/ep0
         * asynchronously here so init's sys.usb.mtp.ready=1 trigger can bind a600000.dwc3. */
        if (!IsDiagGadgetActive() && (currentFuncs_ & (kFuncMtp | kFuncPtp)) != 0) {
            auto *mtp = GetLocalMtpService();
            if (mtp != nullptr && mtp->Init() == HDF_SUCCESS) {
                (void)SetParameter("sys.usb.mtp.ready", "1");
                HDF_LOGI("MonitorLoop: boot MTP FunctionFS ready");
            }
        }
        int lastState = IsUsbCableAttached() ? 1 : 0;
        while (!stopMonitor_.load()) {
            ::usleep(200000);
            int curState = IsUsbCableAttached() ? 1 : 0;
            bool force = pendingNotify_.exchange(false);
            if (force || curState != lastState) {
                lastState = curState;
                V2_0::USBDeviceInfo info{};
                info.status = curState ? kActUpDevice : kActDownDevice;
                info.busNum = 0;
                info.devNum = 0;
                std::vector<sptr<V2_0::IUsbdSubscriber>> copy;
                {
                    std::lock_guard<std::mutex> lk(subMu_);
                    copy = subscribers_;
                }
                for (auto &sub : copy) {
                    if (sub != nullptr) {
                        sub->DeviceEvent(info);
                    }
                }
                HDF_LOGI("USB cable state -> DeviceEvent status=%{public}d udc=%{public}d force=%{public}d",
                         info.status, IsUdcConfigured() ? 1 : 0, force ? 1 : 0);
            }
        }
    }

    std::mutex mu_;
    std::mutex subMu_;
    int32_t currentFuncs_ = kFuncNone;
    bool diagLocked_ = false;
    std::vector<sptr<V2_0::IUsbdSubscriber>> subscribers_;
    std::atomic<bool> pendingNotify_{false};
    std::atomic<bool> stopMonitor_{false};
    std::thread monitorThread_;
};

} // namespace V2_1
} // namespace Usb
} // namespace HDI
} // namespace OHOS

struct HdfUsbDeviceHost {
    struct IDeviceIoService ioService;
    OHOS::sptr<OHOS::IRemoteObject> stub;

    HdfUsbDeviceHost()
    {
        ioService.object.objectId = 0;
        ioService.Open = nullptr;
        ioService.Release = nullptr;
        ioService.Dispatch = nullptr;
    }
};

static int32_t UsbDeviceDriverDispatch(struct HdfDeviceIoClient *client, int cmdId,
                                       struct HdfSBuf *data, struct HdfSBuf *reply)
{
    auto *host = CONTAINER_OF(client->device->service, struct HdfUsbDeviceHost, ioService);
    OHOS::MessageParcel *dataParcel = nullptr;
    OHOS::MessageParcel *replyParcel = nullptr;
    OHOS::MessageOption option;

    if (SbufToParcel(data, &dataParcel) != HDF_SUCCESS ||
        SbufToParcel(reply, &replyParcel) != HDF_SUCCESS) {
        return HDF_ERR_INVALID_PARAM;
    }
    return host->stub->SendRequest(cmdId, *dataParcel, *replyParcel, option);
}

static int HdfUsbDeviceDriverInit(struct HdfDeviceObject *deviceObject)
{
    (void)deviceObject;
    HDF_LOGI("HdfUsbDeviceDriverInit enter");
    return HDF_SUCCESS;
}

static int HdfUsbDeviceDriverBind(struct HdfDeviceObject *deviceObject)
{
    HDF_LOGI("HdfUsbDeviceDriverBind enter");
    auto *host = new (std::nothrow) HdfUsbDeviceHost();
    if (host == nullptr) {
        return HDF_FAILURE;
    }
    host->ioService.Dispatch = UsbDeviceDriverDispatch;

    OHOS::sptr<OHOS::HDI::Usb::V2_1::IUsbDeviceInterface> impl =
        new (std::nothrow) OHOS::HDI::Usb::V2_1::HoaUsbDeviceImpl();
    if (impl == nullptr) {
        delete host;
        return HDF_FAILURE;
    }
    host->stub = OHOS::HDI::ObjectCollector::GetInstance().GetOrNewObject(
        impl, OHOS::HDI::Usb::V2_1::IUsbDeviceInterface::GetDescriptor());
    if (host->stub == nullptr) {
        host->stub = new (std::nothrow) OHOS::HDI::Usb::V2_1::UsbDeviceInterfaceStub(impl);
    }
    if (host->stub == nullptr) {
        delete host;
        return HDF_FAILURE;
    }
    deviceObject->service = &host->ioService;
    HDF_LOGI("HdfUsbDeviceDriverBind success");
    return HDF_SUCCESS;
}

static void HdfUsbDeviceDriverRelease(struct HdfDeviceObject *deviceObject)
{
    if (deviceObject->service == nullptr) {
        return;
    }
    auto *host = CONTAINER_OF(deviceObject->service, struct HdfUsbDeviceHost, ioService);
    delete host;
    deviceObject->service = nullptr;
}

static struct HdfDriverEntry g_usbDeviceDriverEntry = {
    .moduleVersion = 1,
    .moduleName = "usb_device_interface_driver",
    .Bind = HdfUsbDeviceDriverBind,
    .Init = HdfUsbDeviceDriverInit,
    .Release = HdfUsbDeviceDriverRelease,
};

#ifdef __cplusplus
extern "C" {
#endif
HDF_INIT(g_usbDeviceDriverEntry);
#ifdef __cplusplus
}
#endif
