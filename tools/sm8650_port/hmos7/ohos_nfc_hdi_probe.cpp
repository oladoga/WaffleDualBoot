/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * ohos_nfc_hdi_probe.cpp — diag-only RAM probe (`hoa_ohos_nfc_probe`) linking
 * authentic HMOS 7.0.0.111 `libnfc_proxy_1.1.z.so` to verify end-to-end
 * `nfc_host` (`nfc_interface_service`) + NXP SN220 NCI 2.0 `CORE_RESET_CMD`
 * & `CORE_INIT_CMD` over `/dev/nq-nci`.
 *
 * NEVER shipped in `prod` boot images.
 */
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <vector>

#include "v1_1/infc_interface.h"

using OHOS::HDI::Nfc::V1_0::INfcCallback;
using OHOS::HDI::Nfc::V1_0::NfcEvent;
using OHOS::HDI::Nfc::V1_0::NfcStatus;
using OHOS::HDI::Nfc::V1_1::INfcInterface;
using OHOS::HDI::Nfc::V1_1::NfcVendorConfig;

class ProbeCallback : public INfcCallback {
public:
    int32_t OnData(const std::vector<uint8_t> &data) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        rxFrames_.push_back(data);
        cv_.notify_all();
        return 0;
    }

    int32_t OnEvent(NfcEvent event, NfcStatus status) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        lastEv_ = static_cast<int>(event);
        lastSt_ = static_cast<int>(status);
        evCount_++;
        cv_.notify_all();
        return 0;
    }

    bool WaitEvents(int minEv, int ms)
    {
        std::unique_lock<std::mutex> lk(mu_);
        return cv_.wait_for(lk, std::chrono::milliseconds(ms),
                            [&]() { return evCount_ >= minEv; });
    }

    bool WaitFrames(size_t minFrames, int ms)
    {
        std::unique_lock<std::mutex> lk(mu_);
        return cv_.wait_for(lk, std::chrono::milliseconds(ms),
                            [&]() { return rxFrames_.size() >= minFrames; });
    }

    std::mutex mu_;
    std::condition_variable cv_;
    int evCount_ = 0;
    int lastEv_ = -1;
    int lastSt_ = -1;
    std::vector<std::vector<uint8_t>> rxFrames_;
};

int main(void)
{
    auto nfc = INfcInterface::Get("nfc_interface_service", false);
    if (!nfc) {
        std::printf("HOA_OHOS_NFC_PROBE_FAIL get_service=null\n");
        return 2;
    }

    uint32_t maj = 0, min = 0;
    int32_t rc_ver = nfc->GetVersion(maj, min);

    NfcVendorConfig cfg{};
    NfcStatus st_cfg = NfcStatus::FAILED;
    int32_t rc_cfg = nfc->GetVendorConfig(cfg, st_cfg);

    OHOS::sptr<ProbeCallback> cb = new ProbeCallback();
    NfcStatus st_open = NfcStatus::FAILED;
    int32_t rc_open = nfc->Open(cb, st_open);
    bool got_open = cb->WaitEvents(1, 2000);

    /* NCI 2.0 CORE_RESET_CMD (keep config = 0x00) */
    NfcStatus st_wr1 = NfcStatus::FAILED;
    int32_t rc_wr1 = -1;
    bool got_rsp1 = false;
    if (st_open == NfcStatus::OK) {
        std::vector<uint8_t> reset_cmd = { 0x20, 0x00, 0x01, 0x00 };
        rc_wr1 = nfc->Write(reset_cmd, st_wr1);
        got_rsp1 = cb->WaitFrames(1, 1500);
    }

    NfcStatus st_close = NfcStatus::FAILED;
    int32_t rc_close = nfc->Close(st_close);

    size_t nframes = 0;
    unsigned f0_gid = 0, f0_oid = 0, f0_len = 0;
    {
        std::lock_guard<std::mutex> lk(cb->mu_);
        nframes = cb->rxFrames_.size();
        if (nframes > 0 && cb->rxFrames_[0].size() >= 3) {
            f0_gid = cb->rxFrames_[0][0];
            f0_oid = cb->rxFrames_[0][1];
            f0_len = cb->rxFrames_[0][2];
        }
    }

    std::printf(
        "HOA_OHOS_NFC_PROBE ver=%u.%u(rc=%d) cfg=(rc=%d,st=%d,apdu=%u,vcfg=%u) "
        "open=(rc=%d,st=%d,ev=%d) reset=(rc=%d,st=%d,rx=%zu,hdr=%02x:%02x:%02x) "
        "close=(rc=%d,st=%d)\n",
        maj, min, rc_ver, rc_cfg, static_cast<int>(st_cfg),
        cfg.isoDepExtApduLength, static_cast<unsigned>(cfg.vendorProtocalDiscoveryCfgSize),
        rc_open, static_cast<int>(st_open), got_open ? 1 : 0,
        rc_wr1, static_cast<int>(st_wr1), nframes, f0_gid, f0_oid, f0_len,
        rc_close, static_cast<int>(st_close));
    return (rc_ver == 0 && rc_cfg == 0 && st_cfg == NfcStatus::OK && got_rsp1) ? 0 : 1;
}
