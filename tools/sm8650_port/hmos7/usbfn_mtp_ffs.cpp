/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure Apache-2.0 OpenHarmony UsbfnMtp V1.0 HDI Service
 * (`libusbfn_mtp_interface_service_1.0.z.so`) over Linux FunctionFS
 * (`/dev/usb-ffs/mtp`) for OnePlus 12 (SM8650 / waffle) running
 * HarmonyOS 7.0.0.111 (API 26) on stock GKI 6.1 `a600000.dwc3`.
 *
 * Why FunctionFS instead of Huawei's Kirin `f_generic.mtp`:
 *   Stock SM8650 GKI 6.1 includes `CONFIG_USB_CONFIGFS_F_FS=y` (used by stock
 *   Android 16 MTP/ADB) and does not ship Kirin's out-of-tree `f_generic.mtp`.
 *   Exposing standard Still Imaging (06/01/01) + MS OS 1.0 "MTP" descriptors
 *   over `/dev/usb-ffs/mtp/ep0` gives native USB 2.0/3.0 MTP/PTP file transfer
 *   on macOS, Linux, and Windows without touching the kernel.
 */
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#include <endian.h>
#include <fcntl.h>
#include <linux/usb/ch9.h>
#include <linux/usb/functionfs.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <hdf_base.h>
#include <hdf_log.h>

#include "v1_0/iusbfn_mtp_interface.h"

#define HDF_LOG_TAG hoa_usbfn_mtp

namespace OHOS {
namespace HDI {
namespace Usb {
namespace Gadget {
namespace Mtp {
namespace V1_0 {

namespace {

constexpr const char *kMtpFfsDir = "/dev/usb-ffs/mtp";
constexpr uint32_t kMtpMaxReadBuf = 16384;
constexpr size_t kMtpFileChunk = 65536;
constexpr size_t kMtpHeaderLen = 12;
constexpr uint16_t kMtpContainerData = 0x0002;
constexpr uint16_t kMtpRespOk = 0x2001;

// MTP class-specific control requests (PIMA 15740 / MTP 1.1)
constexpr uint8_t kMtpReqCancel = 0x64;
constexpr uint8_t kMtpReqGetExtEvent = 0x65;
constexpr uint8_t kMtpReqReset = 0x66;
constexpr uint8_t kMtpReqGetDeviceStatus = 0x67;

struct __attribute__((packed)) MtpFfsDescriptors {
    struct usb_functionfs_descs_head_v2 header;
    uint32_t fs_count;
    uint32_t hs_count;
    uint32_t ss_count;
    uint32_t os_count;
    struct {
        struct usb_interface_descriptor intf;
        struct usb_endpoint_descriptor_no_audio source;
        struct usb_endpoint_descriptor_no_audio sink;
        struct usb_endpoint_descriptor_no_audio intr;
    } __attribute__((packed)) fs_descs, hs_descs;
    struct {
        struct usb_interface_descriptor intf;
        struct usb_endpoint_descriptor_no_audio source;
        struct usb_ss_ep_comp_descriptor source_comp;
        struct usb_endpoint_descriptor_no_audio sink;
        struct usb_ss_ep_comp_descriptor sink_comp;
        struct usb_endpoint_descriptor_no_audio intr;
        struct usb_ss_ep_comp_descriptor intr_comp;
    } __attribute__((packed)) ss_descs;
    struct {
        struct usb_os_desc_header header;
        struct usb_ext_compat_desc compat;
    } __attribute__((packed)) os_desc;
};

struct __attribute__((packed)) MtpFfsStrings {
    struct usb_functionfs_strings_head header;
    struct {
        uint16_t code;
        char str1[4]; // "MTP\0"
    } __attribute__((packed)) lang0;
};

static MtpFfsDescriptors BuildMtpDescriptors()
{
    MtpFfsDescriptors d{};
    d.header.magic = htole32(FUNCTIONFS_DESCRIPTORS_MAGIC_V2);
    d.header.length = htole32(sizeof(d));
    d.header.flags = htole32(FUNCTIONFS_HAS_FS_DESC | FUNCTIONFS_HAS_HS_DESC |
                             FUNCTIONFS_HAS_SS_DESC | FUNCTIONFS_HAS_MS_OS_DESC);
    d.fs_count = htole32(4);
    d.hs_count = htole32(4);
    d.ss_count = htole32(7);
    d.os_count = htole32(1);

    // Full-Speed
    d.fs_descs.intf.bLength = sizeof(d.fs_descs.intf);
    d.fs_descs.intf.bDescriptorType = USB_DT_INTERFACE;
    d.fs_descs.intf.bInterfaceNumber = 0;
    d.fs_descs.intf.bAlternateSetting = 0;
    d.fs_descs.intf.bNumEndpoints = 3;
    d.fs_descs.intf.bInterfaceClass = USB_CLASS_STILL_IMAGE;
    d.fs_descs.intf.bInterfaceSubClass = 0x01;
    d.fs_descs.intf.bInterfaceProtocol = 0x01;
    d.fs_descs.intf.iInterface = 1;

    d.fs_descs.source.bLength = sizeof(d.fs_descs.source);
    d.fs_descs.source.bDescriptorType = USB_DT_ENDPOINT;
    d.fs_descs.source.bEndpointAddress = 1 | USB_DIR_IN;
    d.fs_descs.source.bmAttributes = USB_ENDPOINT_XFER_BULK;
    d.fs_descs.source.wMaxPacketSize = htole16(64);

    d.fs_descs.sink.bLength = sizeof(d.fs_descs.sink);
    d.fs_descs.sink.bDescriptorType = USB_DT_ENDPOINT;
    d.fs_descs.sink.bEndpointAddress = 2 | USB_DIR_OUT;
    d.fs_descs.sink.bmAttributes = USB_ENDPOINT_XFER_BULK;
    d.fs_descs.sink.wMaxPacketSize = htole16(64);

    d.fs_descs.intr.bLength = sizeof(d.fs_descs.intr);
    d.fs_descs.intr.bDescriptorType = USB_DT_ENDPOINT;
    d.fs_descs.intr.bEndpointAddress = 3 | USB_DIR_IN;
    d.fs_descs.intr.bmAttributes = USB_ENDPOINT_XFER_INT;
    d.fs_descs.intr.wMaxPacketSize = htole16(28);
    d.fs_descs.intr.bInterval = 6;

    // High-Speed
    d.hs_descs = d.fs_descs;
    d.hs_descs.source.wMaxPacketSize = htole16(512);
    d.hs_descs.sink.wMaxPacketSize = htole16(512);

    // Super-Speed
    d.ss_descs.intf = d.fs_descs.intf;
    d.ss_descs.source = d.fs_descs.source;
    d.ss_descs.source.wMaxPacketSize = htole16(1024);
    d.ss_descs.source_comp.bLength = sizeof(d.ss_descs.source_comp);
    d.ss_descs.source_comp.bDescriptorType = USB_DT_SS_ENDPOINT_COMP;
    d.ss_descs.source_comp.bMaxBurst = 15;

    d.ss_descs.sink = d.fs_descs.sink;
    d.ss_descs.sink.wMaxPacketSize = htole16(1024);
    d.ss_descs.sink_comp.bLength = sizeof(d.ss_descs.sink_comp);
    d.ss_descs.sink_comp.bDescriptorType = USB_DT_SS_ENDPOINT_COMP;
    d.ss_descs.sink_comp.bMaxBurst = 15;

    d.ss_descs.intr = d.fs_descs.intr;
    d.ss_descs.intr_comp.bLength = sizeof(d.ss_descs.intr_comp);
    d.ss_descs.intr_comp.bDescriptorType = USB_DT_SS_ENDPOINT_COMP;
    d.ss_descs.intr_comp.wBytesPerInterval = htole16(28);

    // Microsoft OS 1.0 Extended Compatibility ID ("MTP")
    // Linux f_fs.c ffs_do_os_desc_header() requires bcdVersion == htole16(1) (NOT 0x0100).
    d.os_desc.header.interface = 0;
    d.os_desc.header.dwLength = htole32(sizeof(d.os_desc));
    d.os_desc.header.bcdVersion = htole16(1);
    d.os_desc.header.wIndex = htole16(4);
    d.os_desc.header.bCount = 1;
    d.os_desc.header.Reserved = 0;
    d.os_desc.compat.bFirstInterfaceNumber = 0;
    d.os_desc.compat.Reserved1 = 1;
    std::memcpy(d.os_desc.compat.CompatibleID, "MTP\0\0\0\0\0", 8);
    return d;
}

struct __attribute__((packed)) MtpFfsDescriptorsNoOs {
    struct usb_functionfs_descs_head_v2 header;
    uint32_t fs_count;
    uint32_t hs_count;
    uint32_t ss_count;
    decltype(MtpFfsDescriptors::fs_descs) fs_descs, hs_descs;
    decltype(MtpFfsDescriptors::ss_descs) ss_descs;
};

static MtpFfsDescriptorsNoOs BuildMtpDescriptorsNoOs(const MtpFfsDescriptors &full)
{
    MtpFfsDescriptorsNoOs d{};
    d.header.magic = htole32(FUNCTIONFS_DESCRIPTORS_MAGIC_V2);
    d.header.length = htole32(sizeof(d));
    d.header.flags = htole32(FUNCTIONFS_HAS_FS_DESC | FUNCTIONFS_HAS_HS_DESC |
                             FUNCTIONFS_HAS_SS_DESC);
    d.fs_count = full.fs_count;
    d.hs_count = full.hs_count;
    d.ss_count = full.ss_count;
    d.fs_descs = full.fs_descs;
    d.hs_descs = full.hs_descs;
    d.ss_descs = full.ss_descs;
    return d;
}

static MtpFfsStrings BuildMtpStrings()
{
    MtpFfsStrings s{};
    s.header.magic = htole32(FUNCTIONFS_STRINGS_MAGIC);
    s.header.length = htole32(sizeof(s));
    s.header.str_count = htole32(1);
    s.header.lang_count = htole32(1);
    s.lang0.code = htole16(0x0409);
    std::memcpy(s.lang0.str1, "MTP", 4);
    return s;
}

static bool WriteAllFd(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

static bool PwriteAllFd(int fd, const uint8_t *buf, size_t len, off_t pos)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::pwrite(fd, buf + off, len - off, pos + static_cast<off_t>(off));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

static void CloseSafe(int &fd)
{
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

} // namespace

class HoaUsbfnMtpImpl final : public IUsbfnMtpInterface {
public:
    HoaUsbfnMtpImpl() = default;
    ~HoaUsbfnMtpImpl() override
    {
        Release();
    }

    int32_t Init() override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (ep0_ >= 0) {
            return HDF_SUCCESS;
        }

        std::string ep0Path = std::string(kMtpFfsDir) + "/ep0";
        int fd0 = ::open(ep0Path.c_str(), O_RDWR | O_CLOEXEC);
        if (fd0 < 0) {
            HDF_LOGW("%{public}s: open %{public}s failed errno=%{public}d",
                     __func__, ep0Path.c_str(), errno);
            return HDF_FAILURE;
        }

        MtpFfsDescriptors descs = BuildMtpDescriptors();
        MtpFfsStrings strs = BuildMtpStrings();
        bool descOk = WriteAllFd(fd0, reinterpret_cast<const uint8_t *>(&descs), sizeof(descs));
        if (!descOk) {
            int firstErr = errno;
            HDF_LOGW("%{public}s: write FunctionFS descriptors+os_desc failed errno=%{public}d, retrying without os_desc",
                     __func__, firstErr);
            MtpFfsDescriptorsNoOs noOs = BuildMtpDescriptorsNoOs(descs);
            descOk = WriteAllFd(fd0, reinterpret_cast<const uint8_t *>(&noOs), sizeof(noOs));
        }
        if (!descOk ||
            !WriteAllFd(fd0, reinterpret_cast<const uint8_t *>(&strs), sizeof(strs))) {
            HDF_LOGE("%{public}s: write FunctionFS descriptors/strings failed errno=%{public}d",
                     __func__, errno);
            ::close(fd0);
            return HDF_FAILURE;
        }

        int fdIn = ::open((std::string(kMtpFfsDir) + "/ep1").c_str(), O_WRONLY | O_CLOEXEC);
        int fdOut = ::open((std::string(kMtpFfsDir) + "/ep2").c_str(), O_RDONLY | O_CLOEXEC);
        int fdIntr = ::open((std::string(kMtpFfsDir) + "/ep3").c_str(), O_WRONLY | O_CLOEXEC);
        if (fdIn < 0 || fdOut < 0 || fdIntr < 0) {
            HDF_LOGE("%{public}s: open ep1/ep2/ep3 failed errno=%{public}d", __func__, errno);
            CloseSafe(fdIn);
            CloseSafe(fdOut);
            CloseSafe(fdIntr);
            ::close(fd0);
            return HDF_FAILURE;
        }

        ep0_ = fd0;
        epIn_ = fdIn;
        epOut_ = fdOut;
        epIntr_ = fdIntr;
        stopEp0_.store(false);
        ep0Thread_ = std::thread(&HoaUsbfnMtpImpl::Ep0EventLoop, this);
        HDF_LOGI("HoaUsbfnMtpImpl::Init FunctionFS /dev/usb-ffs/mtp ready (ep0=%{public}d)", ep0_);
        return HDF_SUCCESS;
    }

    int32_t Release() override
    {
        std::thread toJoin;
        {
            std::lock_guard<std::mutex> lk(mu_);
            stopEp0_.store(true);
            started_.store(false);
            if (ep0Thread_.joinable()) {
                toJoin = std::move(ep0Thread_);
            }
            CloseSafe(epIn_);
            CloseSafe(epOut_);
            CloseSafe(epIntr_);
            CloseSafe(ep0_);
        }
        if (toJoin.joinable()) {
            toJoin.join();
        }
        HDF_LOGI("HoaUsbfnMtpImpl::Release done");
        return HDF_SUCCESS;
    }

    int32_t Start() override
    {
        if (ep0_ < 0) {
            int32_t rc = Init();
            if (rc != HDF_SUCCESS) {
                return rc;
            }
        }
        started_.store(true);
        HDF_LOGI("HoaUsbfnMtpImpl::Start ok");
        return HDF_SUCCESS;
    }

    int32_t Stop() override
    {
        started_.store(false);
        HDF_LOGI("HoaUsbfnMtpImpl::Stop ok");
        return HDF_SUCCESS;
    }

    int32_t Read(std::vector<uint8_t> &data) override
    {
        int fd = -1;
        {
            std::lock_guard<std::mutex> lk(mu_);
            fd = epOut_;
        }
        if (fd < 0 || !started_.load()) {
            return HDF_DEV_ERR_NO_DEVICE;
        }

        data.resize(kMtpMaxReadBuf);
        while (started_.load()) {
            ssize_t n = ::read(fd, data.data(), data.size());
            if (n > 0) {
                data.resize(static_cast<size_t>(n));
                return HDF_SUCCESS;
            }
            if (n == 0) {
                data.clear();
                return HDF_SUCCESS;
            }
            if (errno == EINTR) {
                continue;
            }
            HDF_LOGW("%{public}s: ep2 read failed errno=%{public}d", __func__, errno);
            data.clear();
            return (errno == ESHUTDOWN || errno == ENODEV) ? HDF_DEV_ERR_NO_DEVICE : HDF_FAILURE;
        }
        data.clear();
        return HDF_ERR_BAD_FD;
    }

    int32_t Write(const std::vector<uint8_t> &data) override
    {
        int fd = -1;
        {
            std::lock_guard<std::mutex> lk(mu_);
            fd = epIn_;
        }
        if (fd < 0 || !started_.load()) {
            return HDF_DEV_ERR_NO_DEVICE;
        }
        if (data.empty()) {
            return HDF_SUCCESS;
        }
        if (!WriteAllFd(fd, data.data(), data.size())) {
            HDF_LOGW("%{public}s: ep1 write len=%{public}zu failed errno=%{public}d",
                     __func__, data.size(), errno);
            return HDF_FAILURE;
        }
        return HDF_SUCCESS;
    }

    int32_t ReceiveFile(const UsbFnMtpFileSlice &mfs) override
    {
        int fdOut = -1;
        {
            std::lock_guard<std::mutex> lk(mu_);
            fdOut = epOut_;
        }
        if (fdOut < 0 || mfs.fd < 0 || !started_.load()) {
            return HDF_DEV_ERR_NO_DEVICE;
        }

        std::vector<uint8_t> buf(kMtpFileChunk);
        const bool unknownLen = (mfs.length < 0);
        int64_t remaining = unknownLen ? INT64_MAX : mfs.length;
        off_t filePos = static_cast<off_t>(mfs.offset);
        bool firstChunk = (mfs.command == 0 && mfs.transactionId == 0 && mfs.length == 0);
        (void)firstChunk;

        while (remaining > 0 && started_.load()) {
            size_t want = buf.size();
            if (!unknownLen && static_cast<int64_t>(want) > remaining) {
                want = static_cast<size_t>(remaining);
            }
            ssize_t n = ::read(fdOut, buf.data(), want);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                HDF_LOGW("%{public}s: ep2 read failed errno=%{public}d", __func__, errno);
                return HDF_FAILURE;
            }
            if (n == 0) {
                break;
            }
            if (!PwriteAllFd(mfs.fd, buf.data(), static_cast<size_t>(n), filePos)) {
                HDF_LOGE("%{public}s: pwrite failed errno=%{public}d", __func__, errno);
                return HDF_FAILURE;
            }
            filePos += n;
            if (!unknownLen) {
                remaining -= n;
            }
            if (unknownLen && static_cast<size_t>(n) < want) {
                break;
            }
        }
        return HDF_SUCCESS;
    }

    int32_t SendFile(const UsbFnMtpFileSlice &mfs) override
    {
        int fdIn = -1;
        {
            std::lock_guard<std::mutex> lk(mu_);
            fdIn = epIn_;
        }
        if (fdIn < 0 || mfs.fd < 0 || !started_.load()) {
            return HDF_DEV_ERR_NO_DEVICE;
        }

        const bool withHeader = (mfs.command != 0 || mfs.transactionId != 0);
        const uint64_t payloadLen = mfs.length > 0 ? static_cast<uint64_t>(mfs.length) : 0;
        const uint64_t totalLen = payloadLen + (withHeader ? kMtpHeaderLen : 0);

        std::vector<uint8_t> buf(kMtpFileChunk);
        size_t bufUsed = 0;
        if (withHeader) {
            uint32_t hdrLen = totalLen >= 0xFFFFFFFFULL
                                  ? 0xFFFFFFFFU
                                  : static_cast<uint32_t>(totalLen);
            uint32_t leLen = htole32(hdrLen);
            uint16_t leType = htole16(kMtpContainerData);
            uint16_t leCmd = htole16(mfs.command);
            uint32_t leTx = htole32(mfs.transactionId);
            std::memcpy(buf.data() + 0, &leLen, 4);
            std::memcpy(buf.data() + 4, &leType, 2);
            std::memcpy(buf.data() + 6, &leCmd, 2);
            std::memcpy(buf.data() + 8, &leTx, 4);
            bufUsed = kMtpHeaderLen;
        }

        uint64_t remaining = payloadLen;
        off_t filePos = static_cast<off_t>(mfs.offset);
        while (remaining > 0 || bufUsed > 0) {
            if (!started_.load()) {
                return HDF_DEV_ERR_NO_DEVICE;
            }
            size_t space = buf.size() - bufUsed;
            if (remaining > 0 && space > 0) {
                size_t toRead = static_cast<size_t>(
                    remaining < static_cast<uint64_t>(space) ? remaining : space);
                ssize_t n = ::pread(mfs.fd, buf.data() + bufUsed, toRead, filePos);
                if (n < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    HDF_LOGE("%{public}s: pread failed errno=%{public}d", __func__, errno);
                    return HDF_FAILURE;
                }
                if (n == 0) {
                    remaining = 0;
                } else {
                    bufUsed += static_cast<size_t>(n);
                    filePos += n;
                    remaining -= static_cast<uint64_t>(n);
                }
            }
            if (bufUsed > 0) {
                if (!WriteAllFd(fdIn, buf.data(), bufUsed)) {
                    HDF_LOGW("%{public}s: ep1 write failed errno=%{public}d", __func__, errno);
                    return HDF_FAILURE;
                }
                bufUsed = 0;
            }
        }

        // Send ZLP if exact multiple of USB HS/SS max packet size (and not 4GB+ sentinel)
        if (totalLen > 0 && totalLen < 0xFFFFFFFFULL && (totalLen % 512ULL) == 0) {
            (void)::write(fdIn, nullptr, 0);
        }
        return HDF_SUCCESS;
    }

    int32_t SendEvent(const std::vector<uint8_t> &eventData) override
    {
        int fdIntr = -1;
        {
            std::lock_guard<std::mutex> lk(mu_);
            fdIntr = epIntr_;
        }
        if (fdIntr < 0 || !started_.load()) {
            return HDF_DEV_ERR_NO_DEVICE;
        }
        if (eventData.empty()) {
            return HDF_SUCCESS;
        }
        if (!WriteAllFd(fdIntr, eventData.data(), eventData.size())) {
            HDF_LOGW("%{public}s: ep3 intr write failed errno=%{public}d", __func__, errno);
            return HDF_FAILURE;
        }
        return HDF_SUCCESS;
    }

private:
    void HandleSetupRequest(int fd0, const struct usb_ctrlrequest &req)
    {
        if ((req.bRequestType & USB_TYPE_MASK) == USB_TYPE_CLASS) {
            if (req.bRequest == kMtpReqGetDeviceStatus && (req.bRequestType & USB_DIR_IN)) {
                uint16_t status[2] = {htole16(4), htole16(kMtpRespOk)};
                (void)::write(fd0, status, sizeof(status));
                return;
            }
            if (req.bRequest == kMtpReqCancel || req.bRequest == kMtpReqReset) {
                uint16_t wLen = le16toh(req.wLength);
                if (wLen > 0 && wLen <= 64) {
                    uint8_t drain[64];
                    (void)::read(fd0, drain, wLen);
                } else {
                    (void)::read(fd0, nullptr, 0);
                }
                return;
            }
        }
        // Stall unsupported requests (FunctionFS stalls on wrong-direction I/O)
        if (req.bRequestType & USB_DIR_IN) {
            (void)::read(fd0, nullptr, 0);
        } else {
            (void)::write(fd0, nullptr, 0);
        }
    }

    void Ep0EventLoop()
    {
        while (!stopEp0_.load()) {
            int fd0 = ep0_;
            if (fd0 < 0) {
                break;
            }
            struct pollfd pfd{};
            pfd.fd = fd0;
            pfd.events = POLLIN;
            int pr = ::poll(&pfd, 1, 250);
            if (pr <= 0) {
                continue;
            }
            struct usb_functionfs_event ev{};
            ssize_t n = ::read(fd0, &ev, sizeof(ev));
            if (n != static_cast<ssize_t>(sizeof(ev))) {
                if (errno == EINTR || errno == EAGAIN) {
                    continue;
                }
                break;
            }
            switch (ev.type) {
                case FUNCTIONFS_BIND:
                case FUNCTIONFS_ENABLE:
                    HDF_LOGI("HoaUsbfnMtp ep0 event=%{public}u", ev.type);
                    break;
                case FUNCTIONFS_DISABLE:
                case FUNCTIONFS_UNBIND:
                    HDF_LOGI("HoaUsbfnMtp ep0 disconnect event=%{public}u", ev.type);
                    break;
                case FUNCTIONFS_SETUP:
                    HandleSetupRequest(fd0, ev.u.setup);
                    break;
                default:
                    break;
            }
        }
    }

    std::mutex mu_;
    int ep0_ = -1;
    int epIn_ = -1;
    int epOut_ = -1;
    int epIntr_ = -1;
    std::atomic<bool> started_{false};
    std::atomic<bool> stopEp0_{false};
    std::thread ep0Thread_;
};

static HoaUsbfnMtpImpl *g_mtpSingleton = nullptr;
static std::mutex g_mtpSingletonMu;

extern "C" __attribute__((visibility("default")))
IUsbfnMtpInterface *UsbfnMtpInterfaceImplGetInstance(void)
{
    std::lock_guard<std::mutex> lk(g_mtpSingletonMu);
    if (g_mtpSingleton == nullptr) {
        g_mtpSingleton = new (std::nothrow) HoaUsbfnMtpImpl();
        if (g_mtpSingleton != nullptr) {
            g_mtpSingleton->IncStrongRef(nullptr);
        }
    }
    return g_mtpSingleton;
}

} // namespace V1_0
} // namespace Mtp
} // namespace Gadget
} // namespace Usb
} // namespace HDI
} // namespace OHOS
