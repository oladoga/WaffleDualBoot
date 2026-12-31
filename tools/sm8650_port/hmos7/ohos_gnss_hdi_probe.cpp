/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * HarmonyOS 7 GNSS HDI V2.0 end-to-end RAM probe client (`hoa_ohos_gnss_probe`).
 *
 * Links against HarmonyOS 7's `liblocation_gnss_proxy_2.0.z.so` + `libipc_single.z.so`
 * (the exact same IPC path used by `locationhub` / `liblbsservice_gnss.z.so`), calls
 * `IGnssInterface::Get("gnss_interface_service", false)` over OHOS `/dev/binder` to
 * `location_host` (uid=1022, u:r:location_host:s0), runs EnableGnss -> SetGnssConfigPara
 * -> StartGnss -> waits N seconds -> StopGnss -> DisableGnss, and prints redacted
 * hardware GNSS telemetry (ZERO raw coordinates).
 */
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>

#include <hdf_base.h>
#include <ipc_skeleton.h>

#include "v2_0/gnss_types.h"
#include "v2_0/ignss_callback.h"
#include "v2_0/ignss_interface.h"

using namespace OHOS;
using namespace OHOS::HDI::Location::Gnss::V2_0;

class ProbeGnssCallback : public IGnssCallback {
public:
    int32_t ReportLocation(const LocationInfo &location) override
    {
        (void)location; /* Never print exact coordinates */
        std::lock_guard<std::mutex> lk(mu_);
        fixes_++;
        return HDF_SUCCESS;
    }

    int32_t ReportGnssWorkingStatus(GnssWorkingStatus status) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        uint32_t st = static_cast<uint32_t>(status);
        lastStatus_ = st;
        if (st < 32u) statusMask_ |= (1u << st);
        return HDF_SUCCESS;
    }

    int32_t ReportNmea(int64_t timestamp, const std::string &nmea, int32_t length) override
    {
        (void)timestamp;
        (void)length;
        std::lock_guard<std::mutex> lk(mu_);
        nmeaCnt_++;
        if (!nmea.empty() && nmea[0] == '$') {
            size_t comma = nmea.find(',');
            std::string tag = nmea.substr(0, (comma != std::string::npos && comma <= 7) ? comma : 6);
            if (tag.size() >= 4 && nmeaTags_.find(tag) == std::string::npos && nmeaTags_.size() < 80) {
                if (!nmeaTags_.empty()) nmeaTags_ += ",";
                nmeaTags_ += tag;
            }
        }
        return HDF_SUCCESS;
    }

    int32_t ReportGnssCapabilities(uint32_t capabilities) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        caps_ = capabilities;
        capsCbCnt_++;
        return HDF_SUCCESS;
    }

    int32_t ReportSatelliteStatusInfo(const SatelliteStatusInfo &info) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        svEvents_++;
        if (info.satellitesNumber > maxSvs_) maxSvs_ = info.satellitesNumber;
        uint32_t used = 0;
        size_t n = info.satellitesNumber;
        for (size_t i = 0; i < n; ++i) {
            if (i < info.constellation.size()) {
                uint32_t c = static_cast<uint32_t>(info.constellation[i]);
                if (c < 32u) constMask_ |= (1u << c);
            }
            if (i < info.carrierToNoiseDensitys.size() && info.carrierToNoiseDensitys[i] > maxCn0_) {
                maxCn0_ = info.carrierToNoiseDensitys[i];
            }
            if (i < info.additionalInfo.size() && (info.additionalInfo[i] & 0x04u)) {
                used++;
            }
        }
        if (used > maxUsed_) maxUsed_ = used;
        return HDF_SUCCESS;
    }

    int32_t RequestGnssReferenceInfo(GnssRefInfoType type) override
    {
        (void)type;
        std::lock_guard<std::mutex> lk(mu_);
        refReqCnt_++;
        return HDF_SUCCESS;
    }

    int32_t RequestPredictGnssData() override
    {
        return HDF_SUCCESS;
    }

    int32_t ReportCachedLocation(const std::vector<LocationInfo> &gnssLocations) override
    {
        (void)gnssLocations;
        return HDF_SUCCESS;
    }

    int32_t ReportGnssNiNotification(const GnssNiNotificationRequest &notification) override
    {
        (void)notification;
        return HDF_SUCCESS;
    }

    std::mutex mu_;
    uint32_t caps_ = 0;
    uint32_t capsCbCnt_ = 0;
    uint32_t statusMask_ = 0;
    uint32_t lastStatus_ = 0;
    uint32_t svEvents_ = 0;
    uint32_t maxSvs_ = 0;
    uint32_t maxUsed_ = 0;
    uint32_t constMask_ = 0;
    float maxCn0_ = 0.0f;
    uint32_t nmeaCnt_ = 0;
    std::string nmeaTags_;
    uint32_t fixes_ = 0;
    uint32_t refReqCnt_ = 0;
};

int main(int argc, char **argv)
{
    int durSec = 10;
    if (argc >= 2) {
        durSec = std::atoi(argv[1]);
        if (durSec < 1) durSec = 1;
        if (durSec > 25) durSec = 25;
    }

    IPCSkeleton::SetMaxWorkThreadNum(4);

    sptr<IGnssInterface> gnss = IGnssInterface::Get("gnss_interface_service", false);
    if (gnss == nullptr) {
        std::printf("OHOS_GNSS_HDI_PROBE err=get_service_null\n");
        return 2;
    }

    sptr<ProbeGnssCallback> cb = new (std::nothrow) ProbeGnssCallback();
    if (cb == nullptr) {
        std::printf("OHOS_GNSS_HDI_PROBE err=oom\n");
        return 3;
    }

    GnssConfigPara cfg{};
    cfg.gnssBasic.minInterval = 1000;
    cfg.gnssBasic.gnssMode = GNSS_WORKING_MODE_STANDALONE;

    int32_t rcCfg = gnss->SetGnssConfigPara(cfg);
    int32_t rcEn = gnss->EnableGnss(cb);
    int32_t rcStart = gnss->StartGnss(GNSS_START_TYPE_NORMAL);

    std::this_thread::sleep_for(std::chrono::seconds(durSec));

    int32_t rcStop = gnss->StopGnss(GNSS_START_TYPE_NORMAL);
    int32_t rcDis = gnss->DisableGnss();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    std::lock_guard<std::mutex> lk(cb->mu_);
    std::printf(
        "OHOS_GNSS_HDI_PROBE dur=%ds cfg=%d en=%d start=%d stop=%d dis=%d "
        "ocaps=0x%x caps_cb=%u st_mask=0x%x last_st=%u sv_ev=%u max_svs=%u "
        "used_svs=%u const_mask=0x%x max_cn0=%.1f nmea=%u nmea_tags=%s fixes=%u ref_req=%u\n",
        durSec, rcCfg, rcEn, rcStart, rcStop, rcDis,
        cb->caps_, cb->capsCbCnt_, cb->statusMask_, cb->lastStatus_,
        cb->svEvents_, cb->maxSvs_, cb->maxUsed_, cb->constMask_, cb->maxCn0_,
        cb->nmeaCnt_, cb->nmeaTags_.empty() ? "none" : cb->nmeaTags_.c_str(),
        cb->fixes_, cb->refReqCnt_);
    return (rcEn == 0 && rcStart == 0 && cb->caps_ != 0 && cb->svEvents_ > 0) ? 0 : 4;
}
