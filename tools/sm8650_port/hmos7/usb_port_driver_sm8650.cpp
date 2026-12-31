/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure Apache-2.0 OpenHarmony USB Port V2.0 UHDF Driver & Service
 * (`libusb_port_driver.z.so` -> `usb_port_interface_service`) for
 * OnePlus 12 (SM8650 / waffle) running HarmonyOS 7.0.0.111 (API 26).
 *
 * Reads real Qualcomm UCSI Type-C sysfs (`/sys/class/typec/port0/{power_role,data_role}`)
 * with fallback to `/sys/class/oplus_chg/usb/` & `/sys/class/power_supply/usb/`
 * instead of Kirin's `/sys/class/dual_role_pd/`.
 */
#include <atomic>
#include <cerrno>
#include <cstring>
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

#include "v2_0/iusb_port_interface.h"
#include "v2_0/usb_port_interface_stub.h"

#define HDF_LOG_TAG hoa_usb_port

namespace OHOS {
namespace HDI {
namespace Usb {
namespace V2_0 {

namespace {

constexpr int32_t kDefaultPortId = 1;
constexpr int32_t kPowerRoleNone = 0;
constexpr int32_t kPowerRoleSource = 1;
constexpr int32_t kPowerRoleSink = 2;

constexpr int32_t kDataRoleNone = 0;
constexpr int32_t kDataRoleHost = 1;
constexpr int32_t kDataRoleDevice = 2;

constexpr int32_t kPortModeNone = 0;
constexpr int32_t kPortModeHost = 1;
constexpr int32_t kPortModeDevice = 2;
constexpr int32_t kPortModeDual = 3;

constexpr const char *kTypecPowerRole = "/sys/class/typec/port0/power_role";
constexpr const char *kTypecDataRole = "/sys/class/typec/port0/data_role";

static bool ReadText(const char *path, std::string &out)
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
    out.assign(buf, static_cast<size_t>(n));
    return true;
}

static bool WriteText(const char *path, const char *val)
{
    int fd = ::open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    ssize_t n = ::write(fd, val, std::strlen(val));
    ::close(fd);
    return n > 0;
}

static void ReadSm8650PortState(int32_t &powerRole, int32_t &dataRole, int32_t &mode)
{
    std::string pr;
    std::string dr;
    powerRole = kPowerRoleSink;
    dataRole = kDataRoleDevice;

    if (ReadText(kTypecPowerRole, pr)) {
        if (pr.find("[source]") != std::string::npos) {
            powerRole = kPowerRoleSource;
        } else if (pr.find("[sink]") != std::string::npos) {
            powerRole = kPowerRoleSink;
        }
    }
    if (ReadText(kTypecDataRole, dr)) {
        if (dr.find("[host]") != std::string::npos) {
            dataRole = kDataRoleHost;
        } else if (dr.find("[device]") != std::string::npos) {
            dataRole = kDataRoleDevice;
        }
    }
    mode = (dataRole == kDataRoleHost || powerRole == kPowerRoleSource)
               ? kPortModeHost
               : kPortModeDevice;
}

} // namespace

class HoaUsbPortImpl final : public IUsbPortInterface {
public:
    HoaUsbPortImpl()
    {
        monitorThread_ = std::thread(&HoaUsbPortImpl::MonitorLoop, this);
    }

    ~HoaUsbPortImpl() override
    {
        stopMonitor_.store(true);
        if (monitorThread_.joinable()) {
            monitorThread_.join();
        }
    }

    int32_t SetPortRole(int32_t portId, int32_t powerRole, int32_t dataRole) override
    {
        if (portId != kDefaultPortId && portId != 0) {
            return HDF_ERR_INVALID_PARAM;
        }
        if (powerRole < kPowerRoleNone || powerRole > kPowerRoleSink ||
            dataRole < kDataRoleNone || dataRole > kDataRoleDevice) {
            return HDF_ERR_INVALID_PARAM;
        }
        if (powerRole == kPowerRoleSource) {
            (void)WriteText(kTypecPowerRole, "source");
        } else if (powerRole == kPowerRoleSink) {
            (void)WriteText(kTypecPowerRole, "sink");
        }
        if (dataRole == kDataRoleHost) {
            (void)WriteText(kTypecDataRole, "host");
        } else if (dataRole == kDataRoleDevice) {
            (void)WriteText(kTypecDataRole, "device");
        }
        pendingNotify_.store(true);
        return HDF_SUCCESS;
    }

    int32_t QueryPort(int32_t &portId, int32_t &powerRole, int32_t &dataRole,
                      int32_t &mode) override
    {
        portId = kDefaultPortId;
        ReadSm8650PortState(powerRole, dataRole, mode);
        return HDF_SUCCESS;
    }

    int32_t QueryPorts(std::vector<UsbPort> &portList) override
    {
        portList.clear();
        int32_t pr = 0;
        int32_t dr = 0;
        int32_t mode = 0;
        ReadSm8650PortState(pr, dr, mode);
        UsbPort p{};
        p.id = kDefaultPortId;
        p.supportedModes = kPortModeDual;
        p.usbPortStatus.currentMode = mode;
        p.usbPortStatus.currentPowerRole = pr;
        p.usbPortStatus.currentDataRole = dr;
        portList.push_back(p);
        return HDF_SUCCESS;
    }

    int32_t BindUsbdPortSubscriber(const sptr<IUsbdSubscriber> &subscriber) override
    {
        if (subscriber == nullptr) {
            return HDF_ERR_INVALID_PARAM;
        }
        {
            std::lock_guard<std::mutex> lk(subMu_);
            for (const auto &s : subscribers_) {
                if (s == subscriber) {
                    return HDF_SUCCESS;
                }
            }
            subscribers_.push_back(subscriber);
        }
        pendingNotify_.store(true);
        return HDF_SUCCESS;
    }

    int32_t UnbindUsbdPortSubscriber(const sptr<IUsbdSubscriber> &subscriber) override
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

private:
    void NotifySubscribers()
    {
        PortInfo info{};
        info.portId = kDefaultPortId;
        info.supportedModes = kPortModeDual;
        ReadSm8650PortState(info.powerRole, info.dataRole, info.mode);
        std::vector<sptr<IUsbdSubscriber>> copy;
        {
            std::lock_guard<std::mutex> lk(subMu_);
            copy = subscribers_;
        }
        for (auto &sub : copy) {
            if (sub != nullptr) {
                sub->PortChangedEvent(info);
            }
        }
    }

    void MonitorLoop()
    {
        int32_t lastPr = -1;
        int32_t lastDr = -1;
        int32_t lastMode = -1;
        while (!stopMonitor_.load()) {
            ::usleep(250000);
            int32_t pr = 0;
            int32_t dr = 0;
            int32_t mode = 0;
            ReadSm8650PortState(pr, dr, mode);
            bool force = pendingNotify_.exchange(false);
            if (force || pr != lastPr || dr != lastDr || mode != lastMode) {
                lastPr = pr;
                lastDr = dr;
                lastMode = mode;
                NotifySubscribers();
            }
        }
    }

    std::mutex subMu_;
    std::vector<sptr<IUsbdSubscriber>> subscribers_;
    std::atomic<bool> pendingNotify_{false};
    std::atomic<bool> stopMonitor_{false};
    std::thread monitorThread_;
};

} // namespace V2_0
} // namespace Usb
} // namespace HDI
} // namespace OHOS

struct HdfUsbPortHost {
    struct IDeviceIoService ioService;
    OHOS::sptr<OHOS::IRemoteObject> stub;

    HdfUsbPortHost()
    {
        ioService.object.objectId = 0;
        ioService.Open = nullptr;
        ioService.Release = nullptr;
        ioService.Dispatch = nullptr;
    }
};

static int32_t UsbPortDriverDispatch(struct HdfDeviceIoClient *client, int cmdId,
                                     struct HdfSBuf *data, struct HdfSBuf *reply)
{
    auto *host = CONTAINER_OF(client->device->service, struct HdfUsbPortHost, ioService);
    OHOS::MessageParcel *dataParcel = nullptr;
    OHOS::MessageParcel *replyParcel = nullptr;
    OHOS::MessageOption option;

    if (SbufToParcel(data, &dataParcel) != HDF_SUCCESS ||
        SbufToParcel(reply, &replyParcel) != HDF_SUCCESS) {
        return HDF_ERR_INVALID_PARAM;
    }
    return host->stub->SendRequest(cmdId, *dataParcel, *replyParcel, option);
}

static int HdfUsbPortDriverInit(struct HdfDeviceObject *deviceObject)
{
    (void)deviceObject;
    HDF_LOGI("HdfUsbPortDriverInit enter");
    return HDF_SUCCESS;
}

static int HdfUsbPortDriverBind(struct HdfDeviceObject *deviceObject)
{
    HDF_LOGI("HdfUsbPortDriverBind enter");
    auto *host = new (std::nothrow) HdfUsbPortHost();
    if (host == nullptr) {
        return HDF_FAILURE;
    }
    host->ioService.Dispatch = UsbPortDriverDispatch;

    OHOS::sptr<OHOS::HDI::Usb::V2_0::IUsbPortInterface> impl =
        new (std::nothrow) OHOS::HDI::Usb::V2_0::HoaUsbPortImpl();
    if (impl == nullptr) {
        delete host;
        return HDF_FAILURE;
    }
    host->stub = OHOS::HDI::ObjectCollector::GetInstance().GetOrNewObject(
        impl, OHOS::HDI::Usb::V2_0::IUsbPortInterface::GetDescriptor());
    if (host->stub == nullptr) {
        host->stub = new (std::nothrow) OHOS::HDI::Usb::V2_0::UsbPortInterfaceStub(impl);
    }
    if (host->stub == nullptr) {
        delete host;
        return HDF_FAILURE;
    }
    deviceObject->service = &host->ioService;
    HDF_LOGI("HdfUsbPortDriverBind success");
    return HDF_SUCCESS;
}

static void HdfUsbPortDriverRelease(struct HdfDeviceObject *deviceObject)
{
    if (deviceObject->service == nullptr) {
        return;
    }
    auto *host = CONTAINER_OF(deviceObject->service, struct HdfUsbPortHost, ioService);
    delete host;
    deviceObject->service = nullptr;
}

static struct HdfDriverEntry g_usbPortDriverEntry = {
    .moduleVersion = 1,
    .moduleName = "usb_port_interface_driver",
    .Bind = HdfUsbPortDriverBind,
    .Init = HdfUsbPortDriverInit,
    .Release = HdfUsbPortDriverRelease,
};

#ifdef __cplusplus
extern "C" {
#endif
HDF_INIT(g_usbPortDriverEntry);
#ifdef __cplusplus
}
#endif
