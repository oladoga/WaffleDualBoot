/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure Apache-2.0 OpenHarmony GNSS HDI V2.0 Service (`libgnss_interface_service_2.0.z.so`)
 * for HarmonyOS 7.0.0.111 (API 26) on SM8650 (OnePlus 12).
 *
 * Replaces Huawei's Clang Cross-DSO CFI-locked vendor service cleanly and bridges
 * `OHOS::HDI::Location::Gnss::V2_0::IGnssInterface` to Halium's `hoa_gnss_bridge`
 * (`android.hardware.gnss.IGnss/default`) over Linux abstract socket @hoa_gnss_bridge.
 */
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <hdf_base.h>
#include <hdf_log.h>
#include <iremote_object.h>
#include <iproxy_broker.h>

#include "v2_0/ignss_interface.h"
#include "v2_0/ignss_callback.h"
#include "v2_0/ignss_measurement_callback.h"
#include "v2_0/gnss_types.h"
#include "gnss_bridge_proto.h"

#define HDF_LOG_TAG hoa_gnss_v2

namespace OHOS {
namespace HDI {
namespace Location {
namespace Gnss {
namespace V2_0 {

class HoaGnssInterfaceImpl : public IGnssInterface {
public:
    HoaGnssInterfaceImpl() = default;
    ~HoaGnssInterfaceImpl() override
    {
        DisableGnss();
    }

    int32_t SetGnssConfigPara(const GnssConfigPara &para) override
    {
        HoaGnssModeCmd cmd{};
        switch (para.gnssBasic.gnssMode) {
            case GNSS_WORKING_MODE_MS_BASED:    cmd.mode = 1; break;
            case GNSS_WORKING_MODE_MS_ASSISTED: cmd.mode = 2; break;
            default:                            cmd.mode = 0; break; /* STANDALONE */
        }
        cmd.recurrence = 0; /* PERIODIC */
        cmd.min_interval_ms = para.gnssBasic.minInterval > 0 ? para.gnssBasic.minInterval : 1000u;
        cmd.pref_accuracy_m = 0;
        cmd.pref_time_ms = 0;
        cmd.low_power_mode = 0;
        std::lock_guard<std::mutex> lk(mu_);
        cachedMode_ = cmd;
        hasCachedMode_ = true;
        if (sockFd_ >= 0) {
            (void)SendCmdLocked(HOA_GNSS_CMD_SET_MODE, &cmd, sizeof(cmd));
        }
        return HDF_SUCCESS;
    }

    int32_t EnableGnss(const sptr<IGnssCallback> &callbackObj) override
    {
        if (callbackObj == nullptr) {
            HDF_LOGE("EnableGnss: null callback");
            return HDF_ERR_INVALID_PARAM;
        }
        StopReaderThread();

        std::lock_guard<std::mutex> lk(mu_);
        RemoveDeathRecipientLocked();
        callback_ = callbackObj;
        AddDeathRecipientLocked(callbackObj);

        int crc = ConnectBridgeLocked();
        if (crc != 0) {
            HDF_LOGW("EnableGnss: Halium hoa_gnss_bridge not ready yet rc=%{public}d (non-fatal)", crc);
            callback_->ReportGnssWorkingStatus(GNSS_WORKING_STATUS_ENGINE_OFF);
            return HDF_SUCCESS;
        }
        if (hasCachedMode_) {
            (void)SendCmdLocked(HOA_GNSS_CMD_SET_MODE, &cachedMode_, sizeof(cachedMode_));
        }
        (void)SendCmdLocked(HOA_GNSS_CMD_ENABLE, nullptr, 0);
        running_.store(true);
        reader_ = std::thread(&HoaGnssInterfaceImpl::ReaderLoop, this);
        HDF_LOGI("EnableGnss: bridge connected");
        return HDF_SUCCESS;
    }

    int32_t DisableGnss() override
    {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (sockFd_ >= 0) {
                (void)SendCmdLocked(HOA_GNSS_CMD_DISABLE, nullptr, 0);
                shutdown(sockFd_, SHUT_RDWR);
            }
        }
        StopReaderThread();
        std::lock_guard<std::mutex> lk(mu_);
        CloseSockLocked();
        RemoveDeathRecipientLocked();
        callback_ = nullptr;
        return HDF_SUCCESS;
    }

    int32_t StartGnss(GnssStartType type) override
    {
        if (type == GNSS_START_TYPE_GNSS_CACHE) {
            return HDF_ERR_NOT_SUPPORT;
        }
        bool needReader = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (sockFd_ < 0 && ConnectBridgeLocked() == 0) {
                (void)SendCmdLocked(HOA_GNSS_CMD_ENABLE, nullptr, 0);
                if (!running_.load()) {
                    needReader = true;
                }
            }
            if (sockFd_ < 0) {
                HDF_LOGW("StartGnss: bridge unavailable");
                return HDF_ERR_DEVICE_BUSY;
            }
            if (hasCachedMode_) {
                (void)SendCmdLocked(HOA_GNSS_CMD_SET_MODE, &cachedMode_, sizeof(cachedMode_));
            }
            int rc = SendCmdLocked(HOA_GNSS_CMD_START, nullptr, 0);
            if (rc != 0) return HDF_FAILURE;
        }
        if (needReader) {
            StopReaderThread();
            std::lock_guard<std::mutex> lk(mu_);
            if (sockFd_ >= 0 && !running_.load()) {
                running_.store(true);
                reader_ = std::thread(&HoaGnssInterfaceImpl::ReaderLoop, this);
            }
        }
        return HDF_SUCCESS;
    }

    int32_t StopGnss(GnssStartType type) override
    {
        if (type == GNSS_START_TYPE_GNSS_CACHE) {
            return HDF_ERR_NOT_SUPPORT;
        }
        std::lock_guard<std::mutex> lk(mu_);
        if (sockFd_ < 0) return HDF_SUCCESS;
        int rc = SendCmdLocked(HOA_GNSS_CMD_STOP, nullptr, 0);
        return rc == 0 ? HDF_SUCCESS : HDF_FAILURE;
    }

    int32_t SetGnssReferenceInfo(const GnssRefInfo &refInfo) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (sockFd_ < 0) return HDF_SUCCESS;
        if (refInfo.type == GNSS_REF_INFO_TIME) {
            HoaGnssInjectTimeCmd cmd{};
            cmd.time_ms = refInfo.time.time;
            cmd.time_ref_ms = refInfo.time.elapsedRealtime;
            cmd.uncertainty_ms = static_cast<int32_t>(refInfo.time.uncertaintyOfTime);
            (void)SendCmdLocked(HOA_GNSS_CMD_INJECT_TIME, &cmd, sizeof(cmd));
        } else if (refInfo.type == GNSS_REF_INFO_LOCATION ||
                   refInfo.type == GNSS_REF_INFO_BEST_LOCATION) {
            const LocationInfo &src = (refInfo.type == GNSS_REF_INFO_BEST_LOCATION)
                ? refInfo.bestLocation : refInfo.gnssLocation;
            HoaGnssLocationMsg msg{};
            msg.ohos_validity = src.fieldValidity;
            msg.is_best_location = (refInfo.type == GNSS_REF_INFO_BEST_LOCATION) ? 1u : 0u;
            msg.latitude = src.latitude;
            msg.longitude = src.longitude;
            msg.altitude = src.altitude;
            msg.speed = src.speed;
            msg.bearing = src.bearing;
            msg.horizontal_accuracy = src.horizontalAccuracy;
            msg.vertical_accuracy = src.verticalAccuracy;
            msg.speed_accuracy = src.speedAccuracy;
            msg.bearing_accuracy = src.bearingAccuracy;
            msg.time_for_fix_ms = src.timeForFix;
            msg.time_since_boot_ns = src.timeSinceBoot;
            msg.time_uncertainty_ns = src.timeUncertainty;
            (void)SendCmdLocked(HOA_GNSS_CMD_INJECT_LOCATION, &msg, sizeof(msg));
        }
        return HDF_SUCCESS;
    }

    int32_t DeleteAuxiliaryData(uint16_t data) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (sockFd_ < 0) return HDF_SUCCESS;
        HoaGnssDeleteAidingCmd cmd{ .flags = data };
        (void)SendCmdLocked(HOA_GNSS_CMD_DELETE_AIDING, &cmd, sizeof(cmd));
        return HDF_SUCCESS;
    }

    int32_t SetPredictGnssData(const std::string &data) override
    {
        (void)data;
        return HDF_SUCCESS;
    }

    int32_t GetCachedGnssLocationsSize(int32_t &size) override
    {
        size = 0;
        return HDF_SUCCESS;
    }

    int32_t GetCachedGnssLocations() override
    {
        return HDF_SUCCESS;
    }

    int32_t SendNiUserResponse(int32_t gnssNiNotificationId, GnssNiResponseCmd userResponse) override
    {
        (void)gnssNiNotificationId;
        (void)userResponse;
        return HDF_SUCCESS;
    }

    int32_t SendNetworkInitiatedMsg(const std::string &msg, int32_t length) override
    {
        (void)msg;
        (void)length;
        return HDF_SUCCESS;
    }

    int32_t EnableGnssMeasurement(const sptr<IGnssMeasurementCallback> &callbackObj) override
    {
        (void)callbackObj;
        return HDF_ERR_NOT_SUPPORT;
    }

    int32_t DisableGnssMeasurement() override
    {
        return HDF_SUCCESS;
    }

    void OnClientDied()
    {
        HDF_LOGW("IGnssCallback client died; stopping GNSS");
        DisableGnss();
    }

private:
    class CallbackDeathRecipient : public IRemoteObject::DeathRecipient {
    public:
        explicit CallbackDeathRecipient(HoaGnssInterfaceImpl *owner) : owner_(owner) {}
        void OnRemoteDied(const wptr<IRemoteObject> &remote) override
        {
            (void)remote;
            if (owner_) owner_->OnClientDied();
        }
    private:
        HoaGnssInterfaceImpl *owner_;
    };

    int ConnectBridgeLocked()
    {
        if (sockFd_ >= 0) return 0;
        const char *path = getenv("HOA_GNSS_SOCK");
        if (!path || !path[0]) path = HOA_GNSS_SOCK_DEFAULT;
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -errno;
        struct sockaddr_un addr{};
        socklen_t addrlen = 0;
        int frc = hoa_gnss_fill_sockaddr(path, &addr, &addrlen);
        if (frc != 0) {
            close(fd);
            return frc;
        }
        if (connect(fd, reinterpret_cast<struct sockaddr *>(&addr), addrlen) != 0) {
            int e = -errno;
            close(fd);
            return e;
        }
        sockFd_ = fd;
        return 0;
    }

    void CloseSockLocked()
    {
        if (sockFd_ >= 0) {
            close(sockFd_);
            sockFd_ = -1;
        }
    }

    int SendCmdLocked(uint16_t type, const void *payload, uint32_t len)
    {
        if (sockFd_ < 0) return -ENOTCONN;
        int rc = hoa_gnss_send_msg(sockFd_, type, ++seq_, payload, len);
        if (rc != 0) {
            CloseSockLocked();
        }
        return rc;
    }

    void AddDeathRecipientLocked(const sptr<IGnssCallback> &cb)
    {
        sptr<IRemoteObject> remote = OHOS::HDI::hdi_objcast<IGnssCallback>(cb);
        if (remote != nullptr) {
            deathRec_ = new CallbackDeathRecipient(this);
            remote->AddDeathRecipient(deathRec_);
        }
    }

    void RemoveDeathRecipientLocked()
    {
        if (callback_ != nullptr && deathRec_ != nullptr) {
            sptr<IRemoteObject> remote = OHOS::HDI::hdi_objcast<IGnssCallback>(callback_);
            if (remote != nullptr) {
                remote->RemoveDeathRecipient(deathRec_);
            }
        }
        deathRec_ = nullptr;
    }

    void StopReaderThread()
    {
        running_.store(false);
        if (reader_.joinable()) {
            reader_.join();
        }
    }

    void ReaderLoop()
    {
        uint8_t buf[HOA_GNSS_MAX_PAYLOAD];
        while (running_.load()) {
            int fd = -1;
            {
                std::lock_guard<std::mutex> lk(mu_);
                fd = sockFd_;
            }
            if (fd < 0) break;
            HoaGnssHdr hdr{};
            int rc = hoa_gnss_recv_msg(fd, &hdr, buf, sizeof(buf));
            if (rc != 0) {
                std::lock_guard<std::mutex> lk(mu_);
                if (sockFd_ == fd) CloseSockLocked();
                break;
            }
            sptr<IGnssCallback> cb;
            {
                std::lock_guard<std::mutex> lk(mu_);
                cb = callback_;
            }
            if (cb == nullptr) continue;
            DispatchEvent(cb, hdr, buf);
        }
        running_.store(false);
    }

    void DispatchEvent(const sptr<IGnssCallback> &cb, const HoaGnssHdr &hdr, const uint8_t *buf)
    {
        switch (hdr.type) {
        case HOA_GNSS_EVT_CAPABILITIES:
            if (hdr.len == sizeof(HoaGnssCapsMsg)) {
                HoaGnssCapsMsg m{};
                memcpy(&m, buf, sizeof(m));
                cb->ReportGnssCapabilities(m.ohos_caps);
            }
            break;
        case HOA_GNSS_EVT_STATUS:
            if (hdr.len == sizeof(HoaGnssStatusMsg)) {
                HoaGnssStatusMsg m{};
                memcpy(&m, buf, sizeof(m));
                cb->ReportGnssWorkingStatus(static_cast<GnssWorkingStatus>(m.status));
            }
            break;
        case HOA_GNSS_EVT_LOCATION:
            if (hdr.len == sizeof(HoaGnssLocationMsg)) {
                HoaGnssLocationMsg m{};
                memcpy(&m, buf, sizeof(m));
                LocationInfo loc{};
                loc.fieldValidity = m.ohos_validity;
                loc.latitude = m.latitude;
                loc.longitude = m.longitude;
                loc.altitude = m.altitude;
                loc.speed = m.speed;
                loc.bearing = m.bearing;
                loc.horizontalAccuracy = m.horizontal_accuracy;
                loc.verticalAccuracy = m.vertical_accuracy;
                loc.speedAccuracy = m.speed_accuracy;
                loc.bearingAccuracy = m.bearing_accuracy;
                loc.timeForFix = m.time_for_fix_ms;
                loc.timeSinceBoot = m.time_since_boot_ns;
                loc.timeUncertainty = m.time_uncertainty_ns;
                cb->ReportLocation(loc);
            }
            break;
        case HOA_GNSS_EVT_SV_STATUS:
            if (hdr.len >= sizeof(uint32_t)) {
                uint32_t count = 0;
                memcpy(&count, buf, sizeof(count));
                if (count > HOA_GNSS_MAX_SVS) count = HOA_GNSS_MAX_SVS;
                size_t need = sizeof(uint32_t) + count * sizeof(HoaGnssSvItem);
                if (hdr.len >= need) {
                    SatelliteStatusInfo info{};
                    info.satellitesNumber = count;
                    info.satelliteIds.resize(count);
                    info.constellation.resize(count);
                    info.carrierToNoiseDensitys.resize(count);
                    info.elevation.resize(count);
                    info.azimuths.resize(count);
                    info.carrierFrequencies.resize(count);
                    info.additionalInfo.resize(count);
                    for (uint32_t i = 0; i < count; ++i) {
                        HoaGnssSvItem it{};
                        memcpy(&it, buf + sizeof(uint32_t) + i * sizeof(HoaGnssSvItem), sizeof(it));
                        info.satelliteIds[i] = it.svid;
                        info.constellation[i] = static_cast<ConstellationCategory>(it.constellation);
                        info.carrierToNoiseDensitys[i] = it.cn0_dbhz;
                        info.elevation[i] = it.elevation_deg;
                        info.azimuths[i] = it.azimuth_deg;
                        info.carrierFrequencies[i] = it.carrier_freq_hz;
                        info.additionalInfo[i] = it.additional_info;
                    }
                    cb->ReportSatelliteStatusInfo(info);
                }
            }
            break;
        case HOA_GNSS_EVT_NMEA:
            if (hdr.len == sizeof(HoaGnssNmeaMsg)) {
                HoaGnssNmeaMsg m{};
                memcpy(&m, buf, sizeof(m));
                uint32_t n = m.length < HOA_GNSS_MAX_NMEA ? m.length : (HOA_GNSS_MAX_NMEA - 1);
                std::string s(m.sentence, n);
                cb->ReportNmea(m.timestamp_ms, s, static_cast<int32_t>(n));
            }
            break;
        case HOA_GNSS_EVT_REQUEST_TIME:
            cb->RequestGnssReferenceInfo(GNSS_REF_INFO_TIME);
            break;
        case HOA_GNSS_EVT_REQUEST_LOC:
            cb->RequestGnssReferenceInfo(GNSS_REF_INFO_LOCATION);
            break;
        default:
            break;
        }
    }

    std::mutex mu_;
    int sockFd_ = -1;
    uint32_t seq_ = 0;
    bool hasCachedMode_ = false;
    HoaGnssModeCmd cachedMode_{};
    sptr<IGnssCallback> callback_;
    sptr<IRemoteObject::DeathRecipient> deathRec_;
    std::atomic<bool> running_{false};
    std::thread reader_;
};

extern "C" IGnssInterface *GnssInterfaceImplGetInstance(void)
{
    return new (std::nothrow) HoaGnssInterfaceImpl();
}

} // namespace V2_0
} // namespace Gnss
} // namespace Location
} // namespace HDI
} // namespace OHOS
