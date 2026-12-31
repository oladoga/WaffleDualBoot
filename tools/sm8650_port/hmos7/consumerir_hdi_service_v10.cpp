/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * consumerir_hdi_service_v10.cpp — Pure Apache-2.0 OpenHarmony ConsumerIR V1.0
 * HDI service (`libconsumer_ir_service_1.0.z.so`) for HarmonyOS 7.0.0.111
 * (API 26) on OnePlus 12 (SM8650 / waffle) driving the hardware IR blaster via
 * stock Linux kernel driver `/dev/oplus_consumer_ir`
 * (`oplus_sensor_ir_core.ko` + `oplus_sensor_kookong_ir_spi.ko`).
 *
 * Verified directly against OnePlus 12 `oplus_sensor_ir_core.ko`:
 *   - Misc char device: `/dev/oplus_consumer_ir`
 *   - `IR_IOCTL_GET_INF` (`0xe501`): copies 4-byte `int32_t` interface type to user
 *   - `IR_IOCTL_SEND_PATTERN` (`0xe502`): copies `{ uint32_t carrier_freq;
 *     uint32_t count; int32_t pattern[count]; }` (`8 + 4 * count` bytes,
 *     `20000 <= carrier_freq <= 60000`, `1 <= count <= 0x40000`).
 *
 * Zero Huawei Cross-DSO CFI; exact vtable match (`216/216/176 B`) with
 * HMOS 7.0.0.111 `libconsumerir_stub_1.0.z.so` & `libconsumerir_driver.z.so`.
 */
#include <cstdint>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <mutex>
#include <new>
#include <sys/ioctl.h>
#include <unistd.h>
#include <vector>

#include <hdf_base.h>
#include <hilog/log.h>

#include "v1_0/consumer_ir.h"

#undef LOG_DOMAIN
#undef LOG_TAG
#define LOG_DOMAIN 0xD002510
#define LOG_TAG "HOA_IR10"

namespace OHOS {
namespace HDI {
namespace Consumerir {
namespace V1_0 {

namespace {

constexpr const char *kOplusIrDevPath = "/dev/oplus_consumer_ir";
constexpr unsigned long kOplusIrIoctlGetInf = 0xE501UL;
constexpr unsigned long kOplusIrIoctlSendPattern = 0xE502UL;
constexpr int32_t kMinCarrierHz = 20000;
constexpr int32_t kMaxCarrierHz = 60000;
constexpr size_t kMaxPatternCount = 0x40000u;

} // namespace

class ConsumerIrService : public ConsumerIr {
public:
    ConsumerIrService();
    ~ConsumerIrService() override;

    int32_t Transmit(int32_t carrierFreq, const std::vector<int32_t> &pattern,
                     bool &result) override
    {
        result = false;
        if (carrierFreq < kMinCarrierHz || carrierFreq > kMaxCarrierHz) {
            HILOG_WARN(LOG_CORE, "Transmit rejected freq=%{public}d", carrierFreq);
            return HDF_ERR_INVALID_PARAM;
        }
        if (pattern.empty() || pattern.size() > kMaxPatternCount) {
            HILOG_WARN(LOG_CORE, "Transmit rejected pattern_size=%{public}zu", pattern.size());
            return HDF_ERR_INVALID_PARAM;
        }
        for (int32_t d : pattern) {
            if (d <= 0) {
                return HDF_ERR_INVALID_PARAM;
            }
        }

        std::vector<uint8_t> buf(8u + pattern.size() * sizeof(int32_t));
        uint32_t freq_u32 = static_cast<uint32_t>(carrierFreq);
        uint32_t cnt_u32 = static_cast<uint32_t>(pattern.size());
        std::memcpy(buf.data(), &freq_u32, sizeof(freq_u32));
        std::memcpy(buf.data() + 4, &cnt_u32, sizeof(cnt_u32));
        std::memcpy(buf.data() + 8, pattern.data(), pattern.size() * sizeof(int32_t));

        std::lock_guard<std::mutex> lk(mu_);
        int fd = open(kOplusIrDevPath, O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            HILOG_ERROR(LOG_CORE, "Open %{public}s failed errno=%{public}d",
                        kOplusIrDevPath, errno);
            return HDF_ERR_DEVICE_BUSY;
        }
        int rc = ioctl(fd, kOplusIrIoctlSendPattern, buf.data());
        int saved = errno;
        close(fd);
        if (rc != 0) {
            HILOG_ERROR(LOG_CORE, "IR_SEND_PATTERN failed rc=%{public}d errno=%{public}d",
                        rc, saved);
            return HDF_FAILURE;
        }
        result = true;
        HILOG_INFO(LOG_CORE, "IR Transmit ok freq=%{public}d count=%{public}zu",
                   carrierFreq, pattern.size());
        return HDF_SUCCESS;
    }

    int32_t GetCarrierFreqs(bool &hasIrEmitter,
                            std::vector<ConsumerIrFreqRange> &ranges) override
    {
        ranges.clear();
        hasIrEmitter = false;

        std::lock_guard<std::mutex> lk(mu_);
        int fd = open(kOplusIrDevPath, O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            HILOG_WARN(LOG_CORE, "IR device %{public}s unavailable errno=%{public}d",
                       kOplusIrDevPath, errno);
            return HDF_SUCCESS;
        }
        int32_t inf_type = -1;
        int rc = ioctl(fd, kOplusIrIoctlGetInf, &inf_type);
        close(fd);
        if (rc == 0) {
            hasIrEmitter = true;
            ConsumerIrFreqRange r{};
            r.min = kMinCarrierHz;
            r.max = kMaxCarrierHz;
            ranges.push_back(r);
            HILOG_INFO(LOG_CORE, "IR emitter ready inf=%{public}d range=%{public}d..%{public}dHz",
                       inf_type, r.min, r.max);
        }
        return HDF_SUCCESS;
    }

private:
    std::mutex mu_;
};

ConsumerIrService::ConsumerIrService() = default;
ConsumerIrService::~ConsumerIrService() = default;

extern "C" ConsumerIr *ConsumerIrImplGetInstance(void)
{
    return new (std::nothrow) ConsumerIrService();
}

} // namespace V1_0
} // namespace Consumerir
} // namespace HDI
} // namespace OHOS
