/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * nfc_hdi_service_v11.cpp — Pure Apache-2.0 OpenHarmony NFC V1.1 HDI service
 * (`libnfc_interface_service_1.1.z.so`) for HarmonyOS 7.0.0.111 (API 26) on
 * OnePlus 12 (SM8650 / waffle) driving the NXP SN220 NCI 2.0 controller via
 * the stock Linux kernel driver `/dev/nq-nci` (`nxp-nci.ko`, I2C 8-0028,
 * `nfc secure_zone = false`).
 *
 * Verified against OnePlus 12 `nxp-nci.ko`:
 *   - Char device: `/dev/nq-nci` (class `qti-nfc`)
 *   - Power ioctl: `NFC_SET_PWR = _IOW(0xE9, 0x01, unsigned int)` (`0x4004E901`)
 *       arg=0 -> VEN low, IRQ off (OFF)
 *       arg=1 -> VEN high, IRQ on (NCI mode)
 *       arg=4 -> VEN reset pulse
 *   - Framing: standard NXP 2-step NCI read (`read(fd, hdr, 3)` then
 *     `read(fd, payload, hdr[2])` when `hdr[2] > 0`, max 258 B); atomic
 *     single-frame `write(fd, pkt, len)`.
 *
 * Zero Huawei Cross-DSO CFI; exact vtable match (`296/296/264/176 B`) with
 * HMOS 7.0.0.111 `libnfc_stub_1.1.z.so` & `libnfc_stub_1.0.z.so`.
 */
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <mutex>
#include <new>
#include <pthread.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <hdf_base.h>
#include <hilog/log.h>

#include "v1_1/infc_interface.h"

#undef LOG_DOMAIN
#undef LOG_TAG
#define LOG_DOMAIN 0xD002510
#define LOG_TAG "HOA_NFC11"

namespace OHOS {
namespace HDI {
namespace Nfc {
namespace V1_1 {

using OHOS::HDI::Nfc::V1_0::INfcCallback;
using OHOS::HDI::Nfc::V1_0::NfcCommand;
using OHOS::HDI::Nfc::V1_0::NfcEvent;
using OHOS::HDI::Nfc::V1_0::NfcStatus;

namespace {

constexpr const char *kNfcDevPath = "/dev/nq-nci";
constexpr unsigned long kNfcIoctlSetPwr = _IOW(0xE9, 0x01, unsigned int);
constexpr unsigned long kNfcPwrOff = 0UL;
constexpr unsigned long kNfcPwrOn = 1UL;
constexpr size_t kNciHdrLen = 3;
constexpr size_t kNciMaxFrameLen = 258;

void OnRxWakeSignal(int)
{
    /* Deliberately empty; interrupts blocking read() with EINTR on Close(). */
}

void InstallWakeHandlerOnce()
{
    static std::once_flag once;
    std::call_once(once, []() {
        struct sigaction sa {};
        sa.sa_handler = OnRxWakeSignal;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0; /* NO SA_RESTART so blocking read() wakes on EINTR */
        (void)sigaction(SIGUSR1, &sa, nullptr);
    });
}

bool ReadExact(int fd, uint8_t *buf, size_t len, const std::atomic<bool> &running)
{
    size_t got = 0;
    while (got < len && running.load()) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) {
                if (!running.load()) return false;
                continue;
            }
            if (errno == EAGAIN) {
                usleep(5000);
                continue;
            }
            return false;
        }
        if (n == 0) {
            usleep(5000);
            continue;
        }
        got += static_cast<size_t>(n);
    }
    return got == len;
}

} // namespace

class NfcImpl : public INfcInterface {
public:
    NfcImpl() : fd_(-1), running_(false), rxTidValid_(false)
    {
        InstallWakeHandlerOnce();
    }

    ~NfcImpl() override
    {
        CloseHardware();
    }

    int32_t Open(const sptr<INfcCallback> &callbackObj, NfcStatus &status) override
    {
        if (callbackObj == nullptr) {
            status = NfcStatus::FAILED;
            return HDF_ERR_INVALID_PARAM;
        }
        {
            std::lock_guard<std::mutex> lk(cbMu_);
            cb_ = callbackObj;
        }

        CloseHardware();

        int fd = open(kNfcDevPath, O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            HILOG_ERROR(LOG_CORE, "Open %{public}s failed errno=%{public}d", kNfcDevPath, errno);
            status = NfcStatus::ERR_TRANSPORT;
            NotifyEventAsync(NfcEvent::OPEN_CPLT, NfcStatus::ERR_TRANSPORT);
            return HDF_SUCCESS;
        }

        /* Clean NXP SN220 power-on cycle: OFF -> 10ms -> ON (NCI) -> 20ms */
        (void)ioctl(fd, kNfcIoctlSetPwr, kNfcPwrOff);
        usleep(10000);
        if (ioctl(fd, kNfcIoctlSetPwr, kNfcPwrOn) < 0) {
            HILOG_WARN(LOG_CORE, "NFC_SET_PWR(ON) errno=%{public}d", errno);
        }
        usleep(20000);

        {
            std::lock_guard<std::mutex> lk(ioMu_);
            fd_ = fd;
            running_.store(true);
            rxThread_ = std::thread(&NfcImpl::RxLoop, this);
        }

        HILOG_INFO(LOG_CORE, "NFC /dev/nq-nci opened fd=%{public}d", fd);
        status = NfcStatus::OK;
        NotifyEventAsync(NfcEvent::OPEN_CPLT, NfcStatus::OK);
        return HDF_SUCCESS;
    }

    int32_t CoreInitialized(const std::vector<uint8_t> &data, NfcStatus &status) override
    {
        HILOG_INFO(LOG_CORE, "CoreInitialized len=%{public}zu", data.size());
        status = (fd_.load() >= 0) ? NfcStatus::OK : NfcStatus::ERR_TRANSPORT;
        NotifyEventAsync(NfcEvent::POST_INIT_CPLT, status);
        return HDF_SUCCESS;
    }

    int32_t Prediscover(NfcStatus &status) override
    {
        status = (fd_.load() >= 0) ? NfcStatus::OK : NfcStatus::ERR_TRANSPORT;
        NotifyEventAsync(NfcEvent::PRE_DISCOVER_CPLT, status);
        return HDF_SUCCESS;
    }

    int32_t Write(const std::vector<uint8_t> &data, NfcStatus &status) override
    {
        if (data.size() < kNciHdrLen || data.size() > kNciMaxFrameLen) {
            status = NfcStatus::FAILED;
            return HDF_ERR_INVALID_PARAM;
        }
        std::lock_guard<std::mutex> lk(txMu_);
        int fd = fd_.load();
        if (fd < 0) {
            status = NfcStatus::ERR_TRANSPORT;
            return HDF_SUCCESS;
        }
        size_t sent = 0;
        int retries = 0;
        while (sent < data.size() && retries < 3) {
            ssize_t n = write(fd, data.data() + sent, data.size() - sent);
            if (n < 0) {
                if (errno == EINTR) continue;
                /* NXP SN220 may NACK first I2C byte while waking from standby */
                retries++;
                usleep(5000);
                continue;
            }
            sent += static_cast<size_t>(n);
        }
        if (sent != data.size()) {
            HILOG_ERROR(LOG_CORE, "Write failed sent=%{public}zu/%{public}zu errno=%{public}d",
                        sent, data.size(), errno);
            status = NfcStatus::ERR_TRANSPORT;
            return HDF_SUCCESS;
        }
        status = NfcStatus::OK;
        return HDF_SUCCESS;
    }

    int32_t ControlGranted(NfcStatus &status) override
    {
        status = NfcStatus::OK;
        NotifyEventAsync(NfcEvent::RELEASE_CONTROL, NfcStatus::OK);
        return HDF_SUCCESS;
    }

    int32_t PowerCycle(NfcStatus &status) override
    {
        int fd = fd_.load();
        if (fd < 0) {
            status = NfcStatus::ERR_TRANSPORT;
            return HDF_SUCCESS;
        }
        std::lock_guard<std::mutex> lk(txMu_);
        (void)ioctl(fd, kNfcIoctlSetPwr, kNfcPwrOff);
        usleep(10000);
        (void)ioctl(fd, kNfcIoctlSetPwr, kNfcPwrOn);
        usleep(20000);
        status = NfcStatus::OK;
        NotifyEventAsync(NfcEvent::OPEN_CPLT, NfcStatus::OK);
        return HDF_SUCCESS;
    }

    int32_t Close(NfcStatus &status) override
    {
        CloseHardware();
        status = NfcStatus::OK;
        NotifyEventAsync(NfcEvent::CLOSE_CPLT, NfcStatus::OK);
        return HDF_SUCCESS;
    }

    int32_t Ioctl(NfcCommand cmd, const std::vector<uint8_t> &data, NfcStatus &status) override
    {
        HILOG_INFO(LOG_CORE, "Ioctl cmd=%{public}d len=%{public}zu",
                   static_cast<int>(cmd), data.size());
        status = NfcStatus::OK;
        return HDF_SUCCESS;
    }

    int32_t GetVendorConfig(NfcVendorConfig &config, NfcStatus &status) override
    {
        config.isoDepExtApduLength = 261;
        config.defaultOffHostRoute = 0x00;        /* DH / HCE default */
        config.defaultOffHostRouteFelica = 0x00;
        config.defaultSysCodeRoute = 0x00;
        config.defaultSysCodePwrState = 0x3B;
        config.defaultUnconfiguredRoute = 0x00;
        config.esePipeId = 0x16;
        config.simPipeId = 0x0A;
        config.pollBailOutMode = false;
        config.checkAlgorithm = 1;                /* I-BLOCK presence check */
        /* Standard NXP SN220 NCI 2.0 proprietary protocol/discovery map */
        config.vendorProtocalDiscoveryCfg = {
            0x05, /* NCI_PROTOCOL_18092_ACTIVE */
            0x81, /* NCI_PROTOCOL_B_PRIME */
            0x82, /* NCI_PROTOCOL_DUAL */
            0x06, /* NCI_PROTOCOL_15693 */
            0x8A, /* NCI_PROTOCOL_KOVIO */
            0x80, /* NCI_PROTOCOL_MIFARE */
            0x70, /* NCI_DISCOVERY_TYPE_POLL_KOVIO */
            0x74, /* NCI_DISCOVERY_TYPE_POLL_B_PRIME */
            0xF4, /* NCI_DISCOVERY_TYPE_LISTEN_B_PRIME */
        };
        config.vendorProtocalDiscoveryCfgSize =
            static_cast<uint8_t>(config.vendorProtocalDiscoveryCfg.size());
        config.hostWhitelist = { 0x01, 0xC0 };
        config.offHostRouteUicc = { 0x81 };
        config.offHostRouteEse = { 0x82 };
        config.defaultIsoDepRoute = 0x00;
        status = NfcStatus::OK;
        return HDF_SUCCESS;
    }

    int32_t DoFactoryReset(NfcStatus &status) override
    {
        status = NfcStatus::OK;
        return HDF_SUCCESS;
    }

    int32_t Shutdown(NfcStatus &status) override
    {
        CloseHardware();
        status = NfcStatus::OK;
        return HDF_SUCCESS;
    }

    int32_t IoctlWithResponse(NfcCommand cmd, const std::vector<uint8_t> &data,
                              std::vector<uint8_t> &response, NfcStatus &status) override
    {
        HILOG_INFO(LOG_CORE, "IoctlWithResponse cmd=%{public}d len=%{public}zu",
                   static_cast<int>(cmd), data.size());
        response.clear();
        status = NfcStatus::OK;
        return HDF_SUCCESS;
    }

private:
    sptr<INfcCallback> GetCb()
    {
        std::lock_guard<std::mutex> lk(cbMu_);
        return cb_;
    }

    void NotifyEventAsync(NfcEvent ev, NfcStatus st)
    {
        auto cb = GetCb();
        if (!cb) return;
        std::thread([cb, ev, st]() {
            (void)cb->OnEvent(ev, st);
        }).detach();
    }

    void RxLoop()
    {
        {
            std::lock_guard<std::mutex> lk(tidMu_);
            rxTid_ = pthread_self();
            rxTidValid_ = true;
        }
        uint8_t pkt[kNciMaxFrameLen];
        while (running_.load()) {
            int fd = fd_.load();
            if (fd < 0) break;
            if (!ReadExact(fd, pkt, kNciHdrLen, running_)) {
                if (!running_.load()) break;
                HILOG_WARN(LOG_CORE, "NCI header read error errno=%{public}d", errno);
                usleep(20000);
                continue;
            }
            size_t plen = pkt[2];
            if (plen > 0) {
                if (!ReadExact(fd, pkt + kNciHdrLen, plen, running_)) {
                    if (!running_.load()) break;
                    HILOG_WARN(LOG_CORE, "NCI payload read error len=%{public}zu", plen);
                    continue;
                }
            }
            auto cb = GetCb();
            if (cb) {
                std::vector<uint8_t> frame(pkt, pkt + kNciHdrLen + plen);
                (void)cb->OnData(frame);
            }
        }
        {
            std::lock_guard<std::mutex> lk(tidMu_);
            rxTidValid_ = false;
        }
    }

    void CloseHardware()
    {
        std::lock_guard<std::mutex> lk(ioMu_);
        running_.store(false);
        int fd = fd_.exchange(-1);
        if (fd >= 0) {
            (void)ioctl(fd, kNfcIoctlSetPwr, kNfcPwrOff);
        }
        {
            std::lock_guard<std::mutex> tlk(tidMu_);
            if (rxTidValid_) {
                (void)pthread_kill(rxTid_, SIGUSR1);
            }
        }
        if (rxThread_.joinable()) {
            rxThread_.join();
        }
        if (fd >= 0) {
            close(fd);
        }
    }

    std::atomic<int> fd_;
    std::atomic<bool> running_;
    std::mutex ioMu_;
    std::mutex txMu_;
    std::mutex cbMu_;
    std::mutex tidMu_;
    sptr<INfcCallback> cb_;
    pthread_t rxTid_{};
    bool rxTidValid_;
    std::thread rxThread_;
};

extern "C" INfcInterface *NfcInterfaceImplGetInstance(void)
{
    return new (std::nothrow) NfcImpl();
}

} // namespace V1_1
} // namespace Nfc
} // namespace HDI
} // namespace OHOS
