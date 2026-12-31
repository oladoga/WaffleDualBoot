/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure Apache-2.0 OpenHarmony Bluetooth HCI V1.0 HDI Service
 * (`libhci_interface_service_1.0.z.so`) for HarmonyOS 7.0.0.111 (API 26)
 * on SM8650 (OnePlus 12 / Qualcomm WCN7850).
 *
 * Replaces Huawei's Cross-DSO CFI-locked vendor library cleanly and bridges
 * `OHOS::HDI::Bluetooth::Hci::V1_0::IHciInterface` inside `blue_host`
 * (uid=3021, u:r:blue_host:s0) to Halium's `hoa_bt_bridge` over Linux abstract
 * Unix socket `@hoa_bt_bridge`.
 *
 * Key invariants:
 *   - `Init(callbackObj)` returns `HDF_SUCCESS` promptly without blocking
 *     `bluetooth_service` binder threads during WCN7850 firmware download.
 *   - Delivers `OnInited(BtStatus)` asynchronously on the reader thread after
 *     at least 120 ms so `bluetooth_service::HciInitHal()` always arms its
 *     watchdog before `OnInited` completes it.
 *   - Installs an IPC `DeathRecipient` on `callbackObj` so if
 *     `bluetooth_service` dies, the WCN7850 HIDL session closes cleanly.
 *   - Separates `txMu_` (socket writes) from `mu_` (lifecycle state) and NEVER
 *     holds locks across `IHciCallback` binder callbacks.
 */
#include <atomic>
#include <chrono>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <hdf_base.h>
#include <hdf_log.h>
#include <iproxy_broker.h>
#include <iremote_object.h>

#include "v1_0/hci_types.h"
#include "v1_0/ihci_callback.h"
#include "v1_0/ihci_interface.h"
#include "bt_bridge_proto.h"

#define HDF_LOG_TAG hoa_bt_hci_v1

namespace OHOS {
namespace HDI {
namespace Bluetooth {
namespace Hci {
namespace V1_0 {

namespace {

constexpr int CONNECT_MAX_ATTEMPTS = 10;
constexpr int CONNECT_RETRY_MS = 200;
constexpr auto MIN_INIT_CALLBACK_DELAY = std::chrono::milliseconds(120);

class HoaHciDeathRecipient : public IRemoteObject::DeathRecipient {
public:
    using OnDiedFn = void (*)(void *);
    HoaHciDeathRecipient(OnDiedFn fn, void *ctx) : fn_(fn), ctx_(ctx) {}
    void OnRemoteDied(const wptr<IRemoteObject> &object) override
    {
        (void)object;
        if (fn_ != nullptr) {
            fn_(ctx_);
        }
    }

private:
    OnDiedFn fn_;
    void *ctx_;
};

bool WriteAll(int fd, const void *buf, size_t n)
{
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = send(fd, p + sent, n - sent, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        sent += static_cast<size_t>(w);
    }
    return true;
}

bool ReadAll(int fd, void *buf, size_t n)
{
    uint8_t *p = static_cast<uint8_t *>(buf);
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, p + got, n - got, 0);
        if (r == 0) return false;
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        got += static_cast<size_t>(r);
    }
    return true;
}

int ConnectAbstractBridge()
{
    const char *name = HOA_BT_DEFAULT_SOCK + 1; /* skip '@' */
    size_t n = std::strlen(name);
    struct sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    sa.sun_path[0] = '\0';
    std::memcpy(sa.sun_path + 1, name, n);
    socklen_t salen = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + 1 + n);

    for (int attempt = 0; attempt < CONNECT_MAX_ATTEMPTS; ++attempt) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (connect(fd, reinterpret_cast<struct sockaddr *>(&sa), salen) == 0) {
            return fd;
        }
        close(fd);
        std::this_thread::sleep_for(std::chrono::milliseconds(CONNECT_RETRY_MS));
    }
    return -1;
}

} // namespace

class HoaHciInterfaceImpl : public IHciInterface {
public:
    HoaHciInterfaceImpl() = default;
    ~HoaHciInterfaceImpl() override
    {
        CloseInternal();
    }

    int32_t Init(const sptr<IHciCallback> &callbackObj) override
    {
        if (callbackObj == nullptr) {
            HDF_LOGE("Init: null callback");
            return HDF_ERR_INVALID_PARAM;
        }

        CloseInternal();

        int fd = ConnectAbstractBridge();
        if (fd < 0) {
            HDF_LOGE("Init: failed to connect %{public}s", HOA_BT_DEFAULT_SOCK);
            return HDF_FAILURE;
        }

        HoaBtMsgHdr hdr{};
        hdr.magic = HOA_BT_PROTO_MAGIC;
        hdr.version = HOA_BT_PROTO_VERSION;
        hdr.type = HOA_BT_CMD_INIT;
        hdr.len = 0;
        if (!WriteAll(fd, &hdr, sizeof(hdr))) {
            HDF_LOGE("Init: failed to send CMD_INIT");
            close(fd);
            return HDF_FAILURE;
        }

        {
            std::lock_guard<std::mutex> lk(mu_);
            sockFd_ = fd;
            callback_ = callbackObj;
            AddDeathRecipientLocked(callbackObj);
            initStart_ = std::chrono::steady_clock::now();
            closing_.store(false);
            initedDelivered_.store(false);
            running_.store(true);
            reader_ = std::thread(&HoaHciInterfaceImpl::ReaderLoop, this, fd);
        }

        HDF_LOGI("Init: connected to %{public}s and requested WCN7850 init", HOA_BT_DEFAULT_SOCK);
        return HDF_SUCCESS;
    }

    int32_t SendHciPacket(BtType type, const std::vector<uint8_t> &data) override
    {
        uint8_t h4Type = static_cast<uint8_t>(type);
        if (h4Type != HOA_BT_H4_CMD && h4Type != HOA_BT_H4_ACL &&
            h4Type != HOA_BT_H4_SCO && h4Type != HOA_BT_H4_ISO) {
            HDF_LOGW("SendHciPacket: invalid BtType %{public}u", h4Type);
            return HDF_ERR_INVALID_PARAM;
        }
        if (data.empty() || data.size() > HOA_BT_MAX_HCI_PAYLOAD) {
            return HDF_ERR_INVALID_PARAM;
        }

        HoaBtMsgHdr hdr{};
        hdr.magic = HOA_BT_PROTO_MAGIC;
        hdr.version = HOA_BT_PROTO_VERSION;
        hdr.type = HOA_BT_CMD_TX_PACKET;
        hdr.len = static_cast<uint32_t>(1u + data.size());

        std::lock_guard<std::mutex> tlk(txMu_);
        int fd = -1;
        {
            std::lock_guard<std::mutex> lk(mu_);
            fd = sockFd_;
        }
        if (fd < 0) {
            return HDF_ERR_DEVICE_BUSY;
        }
        if (!WriteAll(fd, &hdr, sizeof(hdr)) ||
            !WriteAll(fd, &h4Type, 1u) ||
            !WriteAll(fd, data.data(), data.size())) {
            HDF_LOGE("SendHciPacket: socket write failed");
            return HDF_FAILURE;
        }
        return HDF_SUCCESS;
    }

    int32_t Close() override
    {
        HDF_LOGI("Close: shutting down WCN7850 Bluetooth HCI session");
        CloseInternal();
        return HDF_SUCCESS;
    }

private:
    static void OnClientDiedTrampoline(void *ctx)
    {
        auto *self = static_cast<HoaHciInterfaceImpl *>(ctx);
        if (self != nullptr) {
            HDF_LOGW("bluetooth_service died; closing WCN7850 HCI session");
            self->CloseInternal();
        }
    }

    void AddDeathRecipientLocked(const sptr<IHciCallback> &cb)
    {
        RemoveDeathRecipientLocked();
        sptr<IRemoteObject> remote = OHOS::HDI::hdi_objcast<IHciCallback>(cb);
        if (remote != nullptr) {
            deathRec_ = new (std::nothrow) HoaHciDeathRecipient(&HoaHciInterfaceImpl::OnClientDiedTrampoline, this);
            if (deathRec_ != nullptr) {
                remote->AddDeathRecipient(deathRec_);
            }
        }
    }

    void RemoveDeathRecipientLocked()
    {
        if (callback_ != nullptr && deathRec_ != nullptr) {
            sptr<IRemoteObject> remote = OHOS::HDI::hdi_objcast<IHciCallback>(callback_);
            if (remote != nullptr) {
                remote->RemoveDeathRecipient(deathRec_);
            }
        }
        deathRec_ = nullptr;
    }

    void CloseInternal()
    {
        int fd = -1;
        std::thread readerToJoin;
        {
            std::lock_guard<std::mutex> lk(mu_);
            closing_.store(true);
            fd = sockFd_;
            sockFd_ = -1;
            RemoveDeathRecipientLocked();
            callback_ = nullptr;
            if (reader_.joinable()) {
                readerToJoin = std::move(reader_);
            }
        }

        if (fd >= 0) {
            {
                std::lock_guard<std::mutex> tlk(txMu_);
                HoaBtMsgHdr hdr{};
                hdr.magic = HOA_BT_PROTO_MAGIC;
                hdr.version = HOA_BT_PROTO_VERSION;
                hdr.type = HOA_BT_CMD_CLOSE;
                hdr.len = 0;
                (void)WriteAll(fd, &hdr, sizeof(hdr));
            }
            shutdown(fd, SHUT_RDWR);
        }

        if (readerToJoin.joinable()) {
            if (readerToJoin.get_id() == std::this_thread::get_id()) {
                readerToJoin.detach();
            } else {
                readerToJoin.join();
            }
        }

        if (fd >= 0) {
            close(fd);
        }
        running_.store(false);
    }

    void ReaderLoop(int fd)
    {
        std::vector<uint8_t> buf(HOA_BT_MAX_MSG_PAYLOAD);

        while (!closing_.load()) {
            HoaBtMsgHdr hdr{};
            if (!ReadAll(fd, &hdr, sizeof(hdr))) {
                break;
            }
            if (hdr.magic != HOA_BT_PROTO_MAGIC || hdr.version != HOA_BT_PROTO_VERSION ||
                hdr.len > HOA_BT_MAX_MSG_PAYLOAD) {
                HDF_LOGE("ReaderLoop: protocol framing error");
                break;
            }
            if (hdr.len > 0 && !ReadAll(fd, buf.data(), hdr.len)) {
                break;
            }

            if (hdr.type == HOA_BT_EVT_INITED && hdr.len == sizeof(HoaBtInitedPayload)) {
                HoaBtInitedPayload rep{};
                std::memcpy(&rep, buf.data(), sizeof(rep));

                /* Ensure bluetooth_service HciInitHal() finishes arming its timer before OnInited */
                std::chrono::steady_clock::time_point startTp;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    startTp = initStart_;
                }
                auto elapsed = std::chrono::steady_clock::now() - startTp;
                if (elapsed < MIN_INIT_CALLBACK_DELAY && !closing_.load()) {
                    std::this_thread::sleep_for(MIN_INIT_CALLBACK_DELAY - elapsed);
                }
                if (closing_.load()) {
                    break;
                }

                sptr<IHciCallback> cb;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    cb = callback_;
                }
                initedDelivered_.store(true);
                if (cb != nullptr) {
                    BtStatus st = (rep.bt_status == HOA_BT_STATUS_SUCCESS)
                        ? BtStatus::SUCCESS
                        : BtStatus::INITIAL_ERROR;
                    HDF_LOGI("ReaderLoop: delivering OnInited(status=%{public}d, errno=%{public}d)",
                             static_cast<int>(st), rep.os_errno);
                    cb->OnInited(st);
                }
            } else if (hdr.type == HOA_BT_EVT_RX_PACKET && hdr.len >= 2u) {
                uint8_t h4Type = buf[0];
                if (h4Type == HOA_BT_H4_ACL || h4Type == HOA_BT_H4_SCO ||
                    h4Type == HOA_BT_H4_EVT || h4Type == HOA_BT_H4_ISO) {
                    sptr<IHciCallback> cb;
                    {
                        std::lock_guard<std::mutex> lk(mu_);
                        cb = callback_;
                    }
                    if (cb != nullptr && !closing_.load()) {
                        std::vector<uint8_t> pkt(buf.begin() + 1, buf.begin() + hdr.len);
                        cb->OnReceivedHciPacket(static_cast<BtType>(h4Type), pkt);
                    }
                }
            } else if (hdr.type == HOA_BT_EVT_CLOSED) {
                break;
            }
        }

        if (!closing_.load() && !initedDelivered_.load()) {
            sptr<IHciCallback> cb;
            {
                std::lock_guard<std::mutex> lk(mu_);
                cb = callback_;
            }
            if (cb != nullptr) {
                HDF_LOGW("ReaderLoop: bridge disconnected before OnInited; reporting INITIAL_ERROR");
                cb->OnInited(BtStatus::INITIAL_ERROR);
            }
        }
        running_.store(false);
    }

    std::mutex mu_;
    std::mutex txMu_;
    int sockFd_ = -1;
    sptr<IHciCallback> callback_;
    sptr<IRemoteObject::DeathRecipient> deathRec_;
    std::chrono::steady_clock::time_point initStart_{};
    std::atomic<bool> closing_{false};
    std::atomic<bool> initedDelivered_{false};
    std::atomic<bool> running_{false};
    std::thread reader_;
};

extern "C" IHciInterface *HciInterfaceImplGetInstance(void)
{
    return new (std::nothrow) HoaHciInterfaceImpl();
}

} // namespace V1_0
} // namespace Hci
} // namespace Bluetooth
} // namespace HDI
} // namespace OHOS
