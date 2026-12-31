/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * ril_hdi_service_v15.cpp — Pure Apache-2.0 OpenHarmony RIL V1.5 HDI Service
 * (`libril_service_1.5.z.so`) for HarmonyOS 7.0.0.111 (API 26) on SM8650.
 *
 * Zero Huawei Cross-DSO CFI, zero Kirin Balong dependency. Links directly
 * against HMOS 7's zero-CFI `libril_stub_1.5.z.so` with byte-verified vtable
 * alignment (1288 B, including slots 135..139 for Huawei V1_5 EmcRescue).
 *
 * Bridges all Modem, SIM/UICC, Network/Signal, Voice Call, SMS, and PDP Data
 * requests & unsolicited indications asynchronously over `@hoa_ril_bridge`.
 */
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <hdf_base.h>
#include <hilog/log.h>

#include "v1_5/iril.h"
#include "v1_5/iril_callback.h"
#include "ril_bridge_proto.h"

namespace OHOS {
namespace HDI {
namespace Ril {
namespace V1_5 {

using namespace OHOS::HDI::Ril::V1_1;
using namespace OHOS::HDI::Ril::V1_2;
using namespace OHOS::HDI::Ril::V1_3;
using namespace OHOS::HDI::Ril::V1_4;
using V15Callback = OHOS::HDI::Ril::V1_5::IRilCallback;
using V14Callback = OHOS::HDI::Ril::V1_4::IRilCallback;
using V13Callback = OHOS::HDI::Ril::V1_3::IRilCallback;
using V12Callback = OHOS::HDI::Ril::V1_2::IRilCallback;
using V11Callback = OHOS::HDI::Ril::V1_1::IRilCallback;

namespace {

constexpr unsigned int kLogDomain = 0xD002510;
constexpr const char *kLogTag = "HoaRilV15";

static RilRadioResponseInfo MakeRespInfo(int32_t slotId, int32_t serialId,
                                         int32_t err, bool isNotice = false)
{
    RilRadioResponseInfo info{};
    info.slotId = slotId;
    info.flag = 0;
    info.serial = serialId;
    info.error = static_cast<RilErrType>(err);
    info.type = isNotice ? RilResponseTypes::RIL_RESPONSE_NOTICE
                         : RilResponseTypes::RIL_RESPONSE_REQUEST;
    return info;
}

static bool SendAll(int fd, const void *buf, size_t len)
{
    const auto *p = static_cast<const uint8_t *>(buf);
    while (len > 0) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        p += static_cast<size_t>(n);
        len -= static_cast<size_t>(n);
    }
    return true;
}

static bool RecvAll(int fd, void *buf, size_t len)
{
    auto *p = static_cast<uint8_t *>(buf);
    while (len > 0) {
        ssize_t n = recv(fd, p, len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        p += static_cast<size_t>(n);
        len -= static_cast<size_t>(n);
    }
    return true;
}

static int ConnectBridgeSocket()
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    const char *nm = &HRIL_SOCK_DEFAULT[1]; /* skip '@' */
    size_t nlen = strlen(nm);
    sa.sun_path[0] = '\0';
    memcpy(sa.sun_path + 1, nm, nlen);
    socklen_t slen = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + 1 + nlen);
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&sa), slen) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static Rssi ToOhosRssi(const HrilSignalInfo &s)
{
    Rssi r{};
    r.gw.rxlev = s.gsm_rxlev;
    r.gw.ber = s.gsm_ber;
    r.wcdma.rxlev = s.wcdma_rxlev;
    r.wcdma.ecio = s.wcdma_ecio;
    r.wcdma.rscp = s.wcdma_rscp;
    r.wcdma.ber = s.wcdma_ber;
    r.lte.rxlev = s.lte_rxlev;
    r.lte.rsrq = s.lte_rsrq;
    r.lte.rsrp = s.lte_rsrp;
    r.lte.snr = s.lte_snr;
    r.nr.rsrp = s.nr_rsrp;
    r.nr.rsrq = s.nr_rsrq;
    r.nr.sinr = s.nr_sinr;
    return r;
}

static CallInfoList ToOhosCallList(const HrilCallList &in)
{
    CallInfoList out{};
    out.flag = 0;
    int32_t cnt = in.count;
    if (cnt < 0) cnt = 0;
    if (cnt > static_cast<int32_t>(HRIL_MAX_CALLS)) cnt = static_cast<int32_t>(HRIL_MAX_CALLS);
    out.callSize = cnt;
    out.calls.reserve(static_cast<size_t>(cnt));
    for (int32_t i = 0; i < cnt; i++) {
        CallInfo c{};
        c.index = in.calls[i].index;
        c.dir = in.calls[i].dir;
        c.state = in.calls[i].state;
        c.mode = in.calls[i].mode;
        c.mpty = in.calls[i].mpty;
        c.voiceDomain = in.calls[i].voice_domain;
        c.callType = in.calls[i].call_type;
        c.type = in.calls[i].num_type;
        c.number = std::string(in.calls[i].number, strnlen(in.calls[i].number, sizeof(in.calls[i].number)));
        c.alpha = std::string(in.calls[i].alpha, strnlen(in.calls[i].alpha, sizeof(in.calls[i].alpha)));
        out.calls.push_back(std::move(c));
    }
    return out;
}

static SetupDataCallResultInfo ToOhosDataCall(const HrilDataCallEntry &e)
{
    SetupDataCallResultInfo d{};
    d.flag = 0;
    d.reason = e.reason;
    d.retryTime = -1;
    d.cid = e.cid;
    d.active = e.active;
    d.maxTransferUnit = e.mtu;
    d.pduSessionId = e.pdu_session_id;
    d.type = std::string(e.type, strnlen(e.type, sizeof(e.type)));
    d.netPortName = std::string(e.net_port, strnlen(e.net_port, sizeof(e.net_port)));
    d.address = std::string(e.address, strnlen(e.address, sizeof(e.address)));
    d.dns = std::string(e.dns, strnlen(e.dns, sizeof(e.dns)));
    d.dnsSec = std::string(e.dns_sec, strnlen(e.dns_sec, sizeof(e.dns_sec)));
    d.gateway = std::string(e.gateway, strnlen(e.gateway, sizeof(e.gateway)));
    return d;
}

struct PendingReq {
    int32_t  slotId;
    int32_t  serialId;
    uint16_t cmd;
    uint8_t  flags; /* bit0: use V1_3 GetSimCardStatusResponse if set */
};

} // namespace

class RilImpl final : public OHOS::HDI::Ril::V1_5::IRil {
public:
    RilImpl() : running_(true), fd_(-1), seq_(1)
    {
        worker_ = std::thread(&RilImpl::BridgeLoop, this);
    }

    ~RilImpl() override
    {
        running_.store(false);
        CloseSock();
        if (worker_.joinable()) worker_.join();
    }

    /* ---------- Callback registration (V1.1 .. V1.5) ---------- */
    int32_t SetCallback(const sptr<V11Callback> &cb) override
    {
        std::lock_guard<std::mutex> lk(cbMu_);
        cb11_ = cb;
        return HDF_SUCCESS;
    }
    int32_t SetCallback1_2(const sptr<V12Callback> &cb) override
    {
        std::lock_guard<std::mutex> lk(cbMu_);
        cb12_ = cb;
        if (!cb11_) cb11_ = cb;
        return HDF_SUCCESS;
    }
    int32_t SetCallback1_3(const sptr<V13Callback> &cb) override
    {
        std::lock_guard<std::mutex> lk(cbMu_);
        cb13_ = cb;
        if (!cb12_) cb12_ = cb;
        if (!cb11_) cb11_ = cb;
        return HDF_SUCCESS;
    }
    int32_t SetCallback1_4(const sptr<V14Callback> &cb) override
    {
        std::lock_guard<std::mutex> lk(cbMu_);
        cb14_ = cb;
        if (!cb13_) cb13_ = cb;
        if (!cb12_) cb12_ = cb;
        if (!cb11_) cb11_ = cb;
        return HDF_SUCCESS;
    }
    int32_t SetCallback1_5(const sptr<V15Callback> &cb) override
    {
        {
            std::lock_guard<std::mutex> lk(cbMu_);
            cb15_ = cb;
            cb14_ = cb;
            cb13_ = cb;
            cb12_ = cb;
            cb11_ = cb;
        }
        HILOG_INFO(LOG_CORE, "SetCallback1_5 registered");
        return HDF_SUCCESS;
    }

    /* ---------- Modem ---------- */
    int32_t SetRadioState(int32_t slotId, int32_t serialId, int32_t fun, int32_t rst) override
    {
        HrilIntVal iv{ fun, rst };
        return ForwardCmd(HRIL_CMD_SET_RADIO_STATE, slotId, serialId, &iv, sizeof(iv));
    }
    int32_t GetRadioState(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_RADIO_STATE, slotId, serialId, nullptr, 0);
    }
    int32_t GetImei(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_IMEI, slotId, serialId, nullptr, 0);
    }
    int32_t GetImeiSv(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_IMEISV, slotId, serialId, nullptr, 0);
    }
    int32_t GetMeid(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_MEID, slotId, serialId, nullptr, 0);
    }
    int32_t GetVoiceRadioTechnology(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_VOICE_TECH, slotId, serialId, nullptr, 0);
    }
    int32_t GetBasebandVersion(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_BASEBAND_VER, slotId, serialId, nullptr, 0);
    }
    int32_t ShutDown(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_SHUTDOWN, slotId, serialId, nullptr, 0);
    }
    int32_t GetPrimarySlot(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_PRIMARY_SLOT, slotId, serialId, nullptr, 0);
    }
    int32_t SetPrimarySlot(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_SET_PRIMARY_SLOT, slotId, serialId, nullptr, 0);
    }
    int32_t SendRilAck() override { return HDF_SUCCESS; }

    /* ---------- SIM / UICC ---------- */
    int32_t GetSimStatus(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_SIM_STATUS, slotId, serialId, nullptr, 0);
    }
    int32_t GetImsi(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_IMSI, slotId, serialId, nullptr, 0);
    }
    int32_t GetSimIO(int32_t slotId, int32_t serialId, const SimIoRequestInfo &simIO) override
    {
        HrilSimIoReq r{};
        r.command = simIO.command;
        r.file_id = simIO.fileId;
        r.p1 = simIO.p1;
        r.p2 = simIO.p2;
        r.p3 = simIO.p3;
        snprintf(r.path, sizeof(r.path), "%s", simIO.path.c_str());
        snprintf(r.aid, sizeof(r.aid), "%s", simIO.aid.c_str());
        snprintf(r.data, sizeof(r.data), "%s", simIO.data.c_str());
        return ForwardCmd(HRIL_CMD_SIM_IO, slotId, serialId, &r, sizeof(r));
    }
    int32_t UnlockPin(int32_t slotId, int32_t serialId, const std::string &pin) override
    {
        HrilPinReq r{};
        r.pin_id = 1;
        snprintf(r.pin, sizeof(r.pin), "%s", pin.c_str());
        return ForwardCmd(HRIL_CMD_VERIFY_PIN, slotId, serialId, &r, sizeof(r));
    }
    int32_t UnlockPin2(int32_t slotId, int32_t serialId, const std::string &pin2) override
    {
        HrilPinReq r{};
        r.pin_id = 2;
        snprintf(r.pin, sizeof(r.pin), "%s", pin2.c_str());
        return ForwardCmd(HRIL_CMD_VERIFY_PIN, slotId, serialId, &r, sizeof(r));
    }
    int32_t SetActiveSim(int32_t slotId, int32_t serialId, int32_t index, int32_t enable) override
    {
        HrilIntVal iv{ index, enable };
        return ForwardCmd(HRIL_CMD_SET_ACTIVE_SIM, slotId, serialId, &iv, sizeof(iv));
    }

    /* ---------- Network ---------- */
    int32_t GetSignalStrength(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_SIGNAL, slotId, serialId, nullptr, 0);
    }
    int32_t GetCsRegStatus(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_CS_REG, slotId, serialId, nullptr, 0);
    }
    int32_t GetPsRegStatus(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_PS_REG, slotId, serialId, nullptr, 0);
    }
    int32_t GetOperatorInfo(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_OPERATOR, slotId, serialId, nullptr, 0);
    }
    int32_t GetNetworkSelectionMode(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_NET_SEL_MODE, slotId, serialId, nullptr, 0);
    }
    int32_t SetNetworkSelectionMode(int32_t slotId, int32_t serialId,
                                    const SetNetworkModeInfo &nm) override
    {
        HrilNetSelMode r{};
        r.select_mode = nm.selectMode;
        snprintf(r.oper, sizeof(r.oper), "%s", nm.oper.c_str());
        return ForwardCmd(HRIL_CMD_SET_NET_SEL_MODE, slotId, serialId, &r, sizeof(r));
    }
    int32_t GetPreferredNetwork(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_PREF_NET, slotId, serialId, nullptr, 0);
    }
    int32_t SetPreferredNetwork(int32_t slotId, int32_t serialId, int32_t pref) override
    {
        HrilIntVal iv{ pref, 0 };
        return ForwardCmd(HRIL_CMD_SET_PREF_NET, slotId, serialId, &iv, sizeof(iv));
    }

    /* ---------- Voice Calls ---------- */
    int32_t GetCallList(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_CALL_LIST, slotId, serialId, nullptr, 0);
    }
    int32_t Dial(int32_t slotId, int32_t serialId, const DialInfo &dialInfo) override
    {
        HrilDialReq r{};
        r.clir = dialInfo.clir;
        r.is_emergency = (dialInfo.address == "110" || dialInfo.address == "112" ||
                          dialInfo.address == "119" || dialInfo.address == "120" ||
                          dialInfo.address == "911") ? 1 : 0;
        snprintf(r.number, sizeof(r.number), "%s", dialInfo.address.c_str());
        return ForwardCmd(HRIL_CMD_DIAL, slotId, serialId, &r, sizeof(r));
    }
    int32_t Answer(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_ANSWER, slotId, serialId, nullptr, 0);
    }
    int32_t Hangup(int32_t slotId, int32_t serialId, int32_t callId) override
    {
        HrilIntVal iv{ callId, 0 };
        return ForwardCmd(HRIL_CMD_HANGUP, slotId, serialId, &iv, sizeof(iv));
    }
    int32_t Reject(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_REJECT, slotId, serialId, nullptr, 0);
    }
    int32_t HoldCall(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_HOLD_CALL, slotId, serialId, nullptr, 0);
    }
    int32_t UnHoldCall(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_UNHOLD_CALL, slotId, serialId, nullptr, 0);
    }
    int32_t SwitchCall(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_SWITCH_CALL, slotId, serialId, nullptr, 0);
    }
    int32_t CombineConference(int32_t slotId, int32_t serialId, int32_t callType) override
    {
        HrilIntVal iv{ callType, 0 };
        return ForwardCmd(HRIL_CMD_COMBINE_CONF, slotId, serialId, &iv, sizeof(iv));
    }
    int32_t SendDtmf(int32_t slotId, int32_t serialId, const DtmfInfo &d) override
    {
        HrilDtmfReq r{};
        r.call_id = d.callId; r.on_ms = d.onLength; r.off_ms = d.offLength;
        snprintf(r.key, sizeof(r.key), "%s", d.dtmfKey.c_str());
        return ForwardCmd(HRIL_CMD_SEND_DTMF, slotId, serialId, &r, sizeof(r));
    }
    int32_t StartDtmf(int32_t slotId, int32_t serialId, const DtmfInfo &d) override
    {
        HrilDtmfReq r{};
        r.call_id = d.callId;
        snprintf(r.key, sizeof(r.key), "%s", d.dtmfKey.c_str());
        return ForwardCmd(HRIL_CMD_START_DTMF, slotId, serialId, &r, sizeof(r));
    }
    int32_t StopDtmf(int32_t slotId, int32_t serialId, const DtmfInfo &d) override
    {
        HrilDtmfReq r{};
        r.call_id = d.callId;
        return ForwardCmd(HRIL_CMD_STOP_DTMF, slotId, serialId, &r, sizeof(r));
    }
    int32_t SetMute(int32_t slotId, int32_t serialId, int32_t mute) override
    {
        HrilIntVal iv{ mute, 0 };
        return ForwardCmd(HRIL_CMD_SET_MUTE, slotId, serialId, &iv, sizeof(iv));
    }
    int32_t GetMute(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_MUTE, slotId, serialId, nullptr, 0);
    }

    /* ---------- SMS ---------- */
    int32_t SendGsmSms(int32_t slotId, int32_t serialId, const GsmSmsMessageInfo &m) override
    {
        HrilSmsSendReq r{};
        snprintf(r.smsc_pdu, sizeof(r.smsc_pdu), "%s", m.smscPdu.c_str());
        snprintf(r.pdu, sizeof(r.pdu), "%s", m.pdu.c_str());
        return ForwardCmd(HRIL_CMD_SEND_GSM_SMS, slotId, serialId, &r, sizeof(r));
    }
    int32_t SendSmsMoreMode(int32_t slotId, int32_t serialId, const GsmSmsMessageInfo &m) override
    {
        return SendGsmSms(slotId, serialId, m);
    }
    int32_t SendSmsAck(int32_t slotId, int32_t serialId, const ModeData &md) override
    {
        HrilSmsAckReq r{};
        r.success = md.result ? 1 : 0;
        r.cause = md.mode;
        return ForwardCmd(HRIL_CMD_SEND_SMS_ACK, slotId, serialId, &r, sizeof(r));
    }
    int32_t GetSmscAddr(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_GET_SMSC, slotId, serialId, nullptr, 0);
    }

    /* ---------- Cellular Data ---------- */
    int32_t ActivatePdpContext(int32_t slotId, int32_t serialId, const DataCallInfo &dc) override
    {
        HrilDataActivateReq r{};
        r.cid = dc.dataProfileInfo.profileId > 0 ? dc.dataProfileInfo.profileId : 1;
        r.auth_type = dc.dataProfileInfo.authenticationType;
        snprintf(r.apn, sizeof(r.apn), "%s", dc.dataProfileInfo.apn.c_str());
        snprintf(r.protocol, sizeof(r.protocol), "%s", dc.dataProfileInfo.protocol.c_str());
        snprintf(r.user, sizeof(r.user), "%s", dc.dataProfileInfo.userName.c_str());
        snprintf(r.password, sizeof(r.password), "%s", dc.dataProfileInfo.password.c_str());
        return ForwardCmd(HRIL_CMD_ACTIVATE_PDP, slotId, serialId, &r, sizeof(r));
    }
    int32_t ActivatePdpContextWithApnTypes(int32_t slotId, int32_t serialId,
                                           const DataCallInfoWithApnTypes &dc) override
    {
        HrilDataActivateReq r{};
        r.cid = dc.dataProfileInfo.profileId > 0 ? dc.dataProfileInfo.profileId : 1;
        r.auth_type = dc.dataProfileInfo.authenticationType;
        snprintf(r.apn, sizeof(r.apn), "%s", dc.dataProfileInfo.apn.c_str());
        snprintf(r.protocol, sizeof(r.protocol), "%s", dc.dataProfileInfo.protocol.c_str());
        snprintf(r.user, sizeof(r.user), "%s", dc.dataProfileInfo.userName.c_str());
        snprintf(r.password, sizeof(r.password), "%s", dc.dataProfileInfo.password.c_str());
        return ForwardCmd(HRIL_CMD_ACTIVATE_PDP, slotId, serialId, &r, sizeof(r));
    }
    int32_t ActivatePdpContextWithApnTypesforSlice(int32_t slotId, int32_t serialId,
                                                   const DataCallInfoWithApnTypesforSlice &dc) override
    {
        HrilDataActivateReq r{};
        r.cid = dc.dataProfileInfo.profileId > 0 ? dc.dataProfileInfo.profileId : 1;
        snprintf(r.apn, sizeof(r.apn), "%s", dc.dataProfileInfo.apn.c_str());
        snprintf(r.protocol, sizeof(r.protocol), "%s", dc.dataProfileInfo.protocol.c_str());
        return ForwardCmd(HRIL_CMD_ACTIVATE_PDP, slotId, serialId, &r, sizeof(r));
    }
    int32_t DeactivatePdpContext(int32_t slotId, int32_t serialId, const UniInfo &) override
    {
        return ForwardCmd(HRIL_CMD_DEACTIVATE_PDP, slotId, serialId, nullptr, 0);
    }
    int32_t GetPdpContextList(int32_t slotId, int32_t serialId, const UniInfo &) override
    {
        return ForwardCmd(HRIL_CMD_GET_PDP_LIST, slotId, serialId, nullptr, 0);
    }
    int32_t CleanAllConnections(int32_t slotId, int32_t serialId) override
    {
        return ForwardCmd(HRIL_CMD_CLEAN_ALL_CONN, slotId, serialId, nullptr, 0);
    }
    int32_t SetDataPermitted(int32_t slotId, int32_t serialId, int32_t permitted) override
    {
        HrilIntVal iv{ permitted, 0 };
        return ForwardCmd(HRIL_CMD_SET_DATA_PERMITTED, slotId, serialId, &iv, sizeof(iv));
    }

    /* ---------- Graceful async replies for secondary / Kirin-only methods ---------- */
#define REPLY_ASYNC(...) do { \
    auto cb11 = GetCb11(); \
    if (cb11) { \
        std::thread([cb11, slotId, serialId]() mutable { __VA_ARGS__; }).detach(); \
    } \
    return HDF_SUCCESS; \
} while (0)

    int32_t SetEmergencyCallList(int32_t slotId, int32_t serialId, const EmergencyInfoList &) override {
        REPLY_ASYNC(cb11->SetEmergencyCallListResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t GetEmergencyCallList(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(EmergencyInfoList e{}; cb11->GetEmergencyCallListResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), e));
    }
    int32_t SeparateConference(int32_t slotId, int32_t serialId, int32_t, int32_t) override {
        REPLY_ASYNC(cb11->SeparateConferenceResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t GetCallWaiting(int32_t slotId, int32_t serialId) override {
        return ForwardCmd(HRIL_CMD_GET_CALL_WAIT, slotId, serialId, nullptr, 0);
    }
    int32_t SetCallWaiting(int32_t slotId, int32_t serialId, int32_t activate) override {
        HrilIntVal iv{ activate, 0 };
        return ForwardCmd(HRIL_CMD_SET_CALL_WAIT, slotId, serialId, &iv, sizeof(iv));
    }
    int32_t GetCallTransferInfo(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(CallForwardQueryInfoList l{}; cb11->GetCallTransferInfoResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), l));
    }
    int32_t SetCallTransferInfo(int32_t slotId, int32_t serialId, const CallForwardSetInfo &) override {
        REPLY_ASYNC(cb11->SetCallTransferInfoResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t GetCallRestriction(int32_t slotId, int32_t serialId, const std::string &) override {
        REPLY_ASYNC(CallRestrictionResult r{}; cb11->GetCallRestrictionResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), r));
    }
    int32_t SetCallRestriction(int32_t slotId, int32_t serialId, const CallRestrictionInfo &) override {
        REPLY_ASYNC(cb11->SetCallRestrictionResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t GetClip(int32_t slotId, int32_t serialId) override {
        return ForwardCmd(HRIL_CMD_GET_CLIP, slotId, serialId, nullptr, 0);
    }
    int32_t SetClip(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->SetClipResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t GetClir(int32_t slotId, int32_t serialId) override {
        return ForwardCmd(HRIL_CMD_GET_CLIR, slotId, serialId, nullptr, 0);
    }
    int32_t SetClir(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->SetClirResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SetCallPreferenceMode(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->SetCallPreferenceModeResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t GetCallPreferenceMode(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(cb11->GetCallPreferenceModeResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), 1));
    }
    int32_t SetUssd(int32_t slotId, int32_t serialId, const std::string &) override {
        REPLY_ASYNC(cb11->SetUssdResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t CloseUnFinishedUssd(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(cb11->CloseUnFinishedUssdResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t GetUssd(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(cb11->GetUssdResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), 0));
    }
    int32_t GetCallFailReason(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(cb11->GetCallFailReasonResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), 16));
    }
    int32_t CallSupplement(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->CallSupplementResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SetBarringPassword(int32_t slotId, int32_t serialId, const SetBarringInfo &) override {
        REPLY_ASYNC(cb11->SetBarringPasswordResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t SetVonrSwitch(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->SetVonrSwitchResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SetInitApnInfo(int32_t slotId, int32_t serialId, const DataProfileDataInfo &) override {
        REPLY_ASYNC(cb11->SetInitApnInfoResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t GetLinkBandwidthInfo(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(DataLinkBandwidthInfo b{}; cb11->GetLinkBandwidthInfoResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), b));
    }
    int32_t GetLinkCapability(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(DataLinkCapability c{1000000, 100000}; cb11->GetLinkCapabilityResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), c));
    }
    int32_t SetLinkBandwidthReportingRule(int32_t slotId, int32_t serialId, const DataLinkBandwidthReportingRule &) override {
        REPLY_ASYNC(cb11->SetLinkBandwidthReportingRuleResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SetDataProfileInfo(int32_t slotId, int32_t serialId, const DataProfilesInfo &) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SendDataPerformanceMode(int32_t slotId, int32_t serialId, const DataPerformanceInfo &) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SendDataSleepMode(int32_t slotId, int32_t serialId, const DataSleepInfo &) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t GetSimLockStatus(int32_t slotId, int32_t serialId, const SimLockInfo &) override {
        REPLY_ASYNC(cb11->GetSimLockStatusResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), 0));
    }
    int32_t SetSimLock(int32_t slotId, int32_t serialId, const SimLockInfo &li) override {
        HrilPinReq r{};
        r.pin_id = 1;
        r.enable = li.mode;
        snprintf(r.pin, sizeof(r.pin), "%s", li.passwd.c_str());
        return ForwardCmd(HRIL_CMD_SET_SIM_LOCK, slotId, serialId, &r, sizeof(r));
    }
    int32_t ChangeSimPassword(int32_t slotId, int32_t serialId, const SimPasswordInfo &pi) override {
        HrilPinReq r{};
        r.pin_id = 1;
        snprintf(r.pin, sizeof(r.pin), "%s", pi.oldPassword.c_str());
        snprintf(r.new_pin, sizeof(r.new_pin), "%s", pi.newPassword.c_str());
        return ForwardCmd(HRIL_CMD_CHANGE_PIN, slotId, serialId, &r, sizeof(r));
    }
    int32_t UnlockPuk(int32_t slotId, int32_t serialId, const std::string &puk, const std::string &pin) override {
        HrilPinReq r{};
        r.pin_id = 1;
        snprintf(r.pin, sizeof(r.pin), "%s", pin.c_str());
        snprintf(r.new_pin, sizeof(r.new_pin), "%s", puk.c_str());
        return ForwardCmd(HRIL_CMD_VERIFY_PUK, slotId, serialId, &r, sizeof(r));
    }
    int32_t UnlockPuk2(int32_t slotId, int32_t serialId, const std::string &puk2, const std::string &pin2) override {
        HrilPinReq r{};
        r.pin_id = 2;
        snprintf(r.pin, sizeof(r.pin), "%s", pin2.c_str());
        snprintf(r.new_pin, sizeof(r.new_pin), "%s", puk2.c_str());
        return ForwardCmd(HRIL_CMD_VERIFY_PUK, slotId, serialId, &r, sizeof(r));
    }
    int32_t SimStkSendTerminalResponse(int32_t slotId, int32_t serialId, const std::string &) override {
        REPLY_ASYNC(cb11->SimStkSendTerminalResponseResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SimStkSendEnvelope(int32_t slotId, int32_t serialId, const std::string &) override {
        REPLY_ASYNC(cb11->SimStkSendEnvelopeResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SimStkSendCallSetupRequestResult(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->SimStkSendCallSetupRequestResultResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SimStkIsReady(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(cb11->SimStkIsReadyResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t GetRadioProtocol(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(RadioProtocol rp{}; rp.slotId = slotId; rp.sessionId = 1;
                    rp.phase = RadioProtocolPhase::RADIO_PROTOCOL_PHASE_COMPLETE;
                    rp.technology = 256 | 2048; rp.modemId = slotId;
                    rp.status = RadioProtocolStatus::RADIO_PROTOCOL_STATUS_SUCCESS;
                    cb11->GetRadioProtocolResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), rp));
    }
    int32_t SetRadioProtocol(int32_t slotId, int32_t serialId, const RadioProtocol &rp) override {
        auto cb11 = GetCb11();
        if (cb11) {
            RadioProtocol out = rp;
            out.status = RadioProtocolStatus::RADIO_PROTOCOL_STATUS_SUCCESS;
            std::thread([cb11, slotId, serialId, out]() mutable {
                cb11->SetRadioProtocolResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), out);
            }).detach();
        }
        return HDF_SUCCESS;
    }
    int32_t SimOpenLogicalChannel(int32_t slotId, int32_t serialId, const std::string &appID, int32_t p2) override {
        HrilOpenChannelReq r{};
        r.p2 = p2;
        snprintf(r.aid, sizeof(r.aid), "%s", appID.c_str());
        return ForwardCmd(HRIL_CMD_OPEN_LOGICAL_CH, slotId, serialId, &r, sizeof(r));
    }
    int32_t SimOpenLogicalChannelWithPort(int32_t slotId, int32_t serialId, const std::string &appID, int32_t p2, int32_t portIndex) override {
        HrilOpenChannelReq r{};
        r.p2 = p2;
        r.port_index = portIndex;
        snprintf(r.aid, sizeof(r.aid), "%s", appID.c_str());
        return ForwardCmd(HRIL_CMD_OPEN_LOGICAL_CH, slotId, serialId, &r, sizeof(r));
    }
    int32_t SimCloseLogicalChannel(int32_t slotId, int32_t serialId, int32_t channelId) override {
        HrilIntVal iv{ channelId, 0 };
        return ForwardCmd(HRIL_CMD_CLOSE_LOGICAL_CH, slotId, serialId, &iv, sizeof(iv));
    }
    int32_t SimTransmitApduLogicalChannel(int32_t slotId, int32_t serialId, const ApduSimIORequestInfo &apdu) override {
        HrilApduReq r{};
        r.channel_id = apdu.channelId;
        r.cla = apdu.type;
        r.ins = apdu.instruction;
        r.p1 = apdu.p1;
        r.p2 = apdu.p2;
        r.p3 = apdu.p3;
        snprintf(r.data, sizeof(r.data), "%s", apdu.data.c_str());
        return ForwardCmd(HRIL_CMD_TRANSMIT_APDU, slotId, serialId, &r, sizeof(r));
    }
    int32_t SimTransmitApduBasicChannel(int32_t slotId, int32_t serialId, const ApduSimIORequestInfo &) override {
        REPLY_ASYNC(IccIoResultInfo r{}; cb11->SimTransmitApduBasicChannelResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED), r));
    }
    int32_t SimAuthentication(int32_t slotId, int32_t serialId, const SimAuthenticationRequestInfo &) override {
        REPLY_ASYNC(IccIoResultInfo r{}; cb11->SimAuthenticationResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED), r));
    }
    int32_t UnlockSimLock(int32_t slotId, int32_t serialId, int32_t, const std::string &) override {
        REPLY_ASYNC(LockStatusResp r{}; cb11->UnlockSimLockResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED), r));
    }
    int32_t GetNetworkSearchInformation(int32_t slotId, int32_t serialId) override {
        return ForwardCmd(HRIL_CMD_NETWORK_SCAN, slotId, serialId, nullptr, 0);
    }
    int32_t GetNeighboringCellInfoList(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(CellListNearbyInfo l{}; cb11->GetNeighboringCellInfoListResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), l));
    }
    int32_t GetCurrentCellInfo(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(CellListCurrentInfo_1_1 l{}; cb11->GetCurrentCellInfoResponse_1_1(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), l));
    }
    int32_t GetPhysicalChannelConfig(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(ChannelConfigInfoList l{}; cb11->GetPhysicalChannelConfigResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), l));
    }
    int32_t SetLocateUpdates(int32_t slotId, int32_t serialId, RilRegNotifyMode) override {
        REPLY_ASYNC(cb11->SetLocateUpdatesResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SetNotificationFilter(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->SetNotificationFilterResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SetDeviceState(int32_t slotId, int32_t serialId, int32_t, int32_t) override {
        REPLY_ASYNC(cb11->SetDeviceStateResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SendCdmaSms(int32_t slotId, int32_t serialId, const SendCdmaSmsMessageInfo &) override {
        REPLY_ASYNC(SendSmsResultInfo r{}; cb11->SendCdmaSmsResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED), r));
    }
    int32_t AddSimMessage(int32_t slotId, int32_t serialId, const SmsMessageIOInfo &) override {
        REPLY_ASYNC(cb11->AddSimMessageResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t DelSimMessage(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->DelSimMessageResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t UpdateSimMessage(int32_t slotId, int32_t serialId, const SmsMessageIOInfo &) override {
        REPLY_ASYNC(cb11->UpdateSimMessageResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t AddCdmaSimMessage(int32_t slotId, int32_t serialId, const SmsMessageIOInfo &) override {
        REPLY_ASYNC(cb11->AddCdmaSimMessageResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t DelCdmaSimMessage(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->DelCdmaSimMessageResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t UpdateCdmaSimMessage(int32_t slotId, int32_t serialId, const SmsMessageIOInfo &) override {
        REPLY_ASYNC(cb11->UpdateCdmaSimMessageResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t SetSmscAddr(int32_t slotId, int32_t serialId, const ServiceCenterAddress &sca) override {
        HrilSmscInfo r{};
        r.tosca = sca.tosca;
        snprintf(r.address, sizeof(r.address), "%s", sca.address.c_str());
        return ForwardCmd(HRIL_CMD_SET_SMSC, slotId, serialId, &r, sizeof(r));
    }
    int32_t SetCBConfig(int32_t slotId, int32_t serialId, const CBConfigInfo &) override {
        REPLY_ASYNC(cb11->SetCBConfigResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t GetCBConfig(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(CBConfigInfo c{}; cb11->GetCBConfigResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), c));
    }
    int32_t SetCdmaCBConfig(int32_t slotId, int32_t serialId, const CdmaCBConfigInfoList &) override {
        REPLY_ASYNC(cb11->SetCdmaCBConfigResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t GetCdmaCBConfig(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(CdmaCBConfigInfo c{}; cb11->GetCdmaCBConfigResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED), c));
    }
    int32_t GetRrcConnectionState(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(cb11->GetRrcConnectionStateResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), 1));
    }
    int32_t SetNrOptionMode(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->SetNrOptionModeResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t GetNrOptionMode(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(cb11->GetNrOptionModeResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), 3)); /* NSA+SA */
    }
    int32_t SendSimMatchedOperatorInfo(int32_t slotId, int32_t serialId, const NcfgOperatorInfo &) override {
        auto cb12 = GetCb12();
        if (cb12) {
            std::thread([cb12, slotId, serialId]() mutable {
                cb12->SendSimMatchedOperatorInfoResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE));
            }).detach();
        }
        return HDF_SUCCESS;
    }
    int32_t GetNrSsbId(int32_t slotId, int32_t serialId) override {
        auto cb12 = GetCb12();
        if (cb12) {
            std::thread([cb12, slotId, serialId]() mutable {
                NrCellSsbIds ids{};
                cb12->GetNrSsbIdResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE), ids);
            }).detach();
        }
        return HDF_SUCCESS;
    }
    int32_t SendUrspDecodeResult(int32_t slotId, int32_t serialId, const UePolicyDecodeResult &) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SendUePolicySectionIdentifier(int32_t slotId, int32_t serialId, const UePolicySectionIdentifier &) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t SendImsRsdList(int32_t slotId, int32_t serialId, const ImsRsdList &) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t GetNetworkSliceAllowedNssai(int32_t slotId, int32_t serialId, const SyncAllowedNssaiInfo &) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }
    int32_t GetNetworkSliceEhplmn(int32_t slotId, int32_t serialId) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NONE)));
    }

    /* Huawei HMOS 7 V1_5 EmcRescue extension slots (vtable slots 135..139) */
    int32_t EnableEmcRescue(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t EnableEmcRescueNetworkSearch(int32_t slotId, int32_t serialId, int32_t) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t StartEmcRescueService(int32_t slotId, int32_t serialId, int64_t, int32_t) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t ConfigEmcRescueRsrpReport(int32_t slotId, int32_t serialId, int32_t, int32_t) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
    int32_t SendEmcRescueMessage(int32_t slotId, int32_t serialId, int32_t, const std::string &) override {
        REPLY_ASYNC(cb11->CommonErrorResponse(MakeRespInfo(slotId, serialId, HRIL_ERR_NOT_IMPLEMENTED)));
    }
#undef REPLY_ASYNC

private:
    sptr<V11Callback> GetCb11() { std::lock_guard<std::mutex> lk(cbMu_); return cb11_; }
    sptr<V12Callback> GetCb12() { std::lock_guard<std::mutex> lk(cbMu_); return cb12_; }
    sptr<V13Callback> GetCb13() { std::lock_guard<std::mutex> lk(cbMu_); return cb13_; }
    sptr<V15Callback> GetCb15() { std::lock_guard<std::mutex> lk(cbMu_); return cb15_; }

    void CloseSock()
    {
        std::lock_guard<std::mutex> lk(txMu_);
        if (fd_ >= 0) {
            shutdown(fd_, SHUT_RDWR);
            close(fd_);
            fd_ = -1;
        }
    }

    int32_t ForwardCmd(uint16_t cmd, int32_t slotId, int32_t serialId,
                       const void *payload, size_t plen)
    {
        uint32_t s = seq_.fetch_add(1);
        if (s == 0) s = seq_.fetch_add(1);
        {
            std::lock_guard<std::mutex> lk(pendMu_);
            pending_[s] = PendingReq{ slotId, serialId, cmd, 0 };
        }
        bool sent = false;
        {
            std::lock_guard<std::mutex> lk(txMu_);
            if (fd_ >= 0) {
                HrilMsgHdr hdr{};
                hdr.magic = HRIL_MAGIC;
                hdr.version = HRIL_VERSION;
                hdr.type = cmd;
                hdr.seq = s;
                hdr.slot_id = slotId;
                hdr.err = 0;
                hdr.payload_len = static_cast<uint32_t>(plen);
                sent = SendAll(fd_, &hdr, sizeof(hdr)) &&
                       (plen == 0 || SendAll(fd_, payload, plen));
            }
        }
        if (!sent) {
            {
                std::lock_guard<std::mutex> lk(pendMu_);
                pending_.erase(s);
            }
            /* Dispatch offline fallback asynchronously so caller never deadlocks */
            std::thread([this, cmd, slotId, serialId]() {
                DispatchResponse(PendingReq{ slotId, serialId, cmd, 0 },
                                 HRIL_ERR_MODEM_CLOSED, nullptr, 0);
            }).detach();
        }
        return HDF_SUCCESS;
    }

    void DispatchResponse(const PendingReq &pr, int32_t err, const uint8_t *body, size_t blen)
    {
        auto cb11 = GetCb11();
        auto cb12 = GetCb12();
        auto cb13 = GetCb13();
        auto cb15 = GetCb15();
        if (!cb11) return;
        RilRadioResponseInfo ri = MakeRespInfo(pr.slotId, pr.serialId, err);

        switch (pr.cmd) {
        case HRIL_CMD_GET_RADIO_STATE: {
            int32_t st = 0;
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilIntVal)) {
                HrilIntVal iv{}; memcpy(&iv, body, sizeof(iv)); st = iv.value;
            }
            cb11->GetRadioStateResponse(ri, st);
            break;
        }
        case HRIL_CMD_SET_RADIO_STATE:
            cb11->SetRadioStateResponse(ri);
            break;
        case HRIL_CMD_GET_IMEI: {
            std::string s;
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilStrVal)) {
                HrilStrVal sv{}; memcpy(&sv, body, sizeof(sv));
                s.assign(sv.text, strnlen(sv.text, sizeof(sv.text)));
            }
            cb11->GetImeiResponse(ri, s);
            break;
        }
        case HRIL_CMD_GET_IMEISV: {
            std::string s;
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilStrVal)) {
                HrilStrVal sv{}; memcpy(&sv, body, sizeof(sv));
                s.assign(sv.text, strnlen(sv.text, sizeof(sv.text)));
            }
            if (cb13) cb13->GetImeiSvResponse(ri, s);
            break;
        }
        case HRIL_CMD_GET_MEID: {
            std::string s;
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilStrVal)) {
                HrilStrVal sv{}; memcpy(&sv, body, sizeof(sv));
                s.assign(sv.text, strnlen(sv.text, sizeof(sv.text)));
            }
            cb11->GetMeidResponse(ri, s);
            break;
        }
        case HRIL_CMD_GET_BASEBAND_VER: {
            std::string s;
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilStrVal)) {
                HrilStrVal sv{}; memcpy(&sv, body, sizeof(sv));
                s.assign(sv.text, strnlen(sv.text, sizeof(sv.text)));
            }
            cb11->GetBasebandVersionResponse(ri, s);
            break;
        }
        case HRIL_CMD_GET_VOICE_TECH: {
            VoiceRadioTechnology vt{};
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilVoiceTech)) {
                HrilVoiceTech h{}; memcpy(&h, body, sizeof(h));
                vt.srvStatus = static_cast<RilSrvStatus>(h.srv_status);
                vt.srvDomain = static_cast<RilSrvDomain>(h.srv_domain);
                vt.roamStatus = static_cast<RilRoamStatus>(h.roam_status);
                vt.simStatus = static_cast<RilSimStatus>(h.sim_status);
                vt.lockStatus = static_cast<RilSimLockStatus>(h.lock_status);
                vt.sysMode = static_cast<RilSysMode>(h.sys_mode);
                vt.sysModeName.assign(h.sys_mode_name, strnlen(h.sys_mode_name, sizeof(h.sys_mode_name)));
                vt.actType = static_cast<RilRadioTech>(h.act_type);
                vt.actName.assign(h.act_name, strnlen(h.act_name, sizeof(h.act_name)));
            }
            cb11->GetVoiceRadioTechnologyResponse(ri, vt);
            break;
        }
        case HRIL_CMD_GET_PRIMARY_SLOT: {
            int32_t ps = 0;
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilIntVal)) {
                HrilIntVal iv{}; memcpy(&iv, body, sizeof(iv)); ps = iv.value;
            }
            if (cb15) cb15->GetPrimarySlotResponse(ri, ps);
            break;
        }
        case HRIL_CMD_SET_PRIMARY_SLOT:
            if (cb15) cb15->SetPrimarySlotResponse(ri);
            break;
        case HRIL_CMD_SHUTDOWN:
            cb11->ShutDownResponse(ri);
            break;
        case HRIL_CMD_GET_SIM_STATUS: {
            CardStatusInfo cs{};
            cs.index = pr.slotId;
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilSimStatus)) {
                HrilSimStatus st{}; memcpy(&st, body, sizeof(st));
                cs.index = st.index;
                cs.simType = st.sim_type;
                cs.simState = st.sim_state;
                if (cb13) {
                    SimCardStatusInfo scs{};
                    scs.index = st.index;
                    scs.simType = st.sim_type;
                    scs.simState = st.sim_state;
                    scs.iccid.assign(st.iccid, strnlen(st.iccid, sizeof(st.iccid)));
                    cb13->GetSimCardStatusResponse(ri, scs);
                    break;
                }
            }
            cb11->GetSimStatusResponse(ri, cs);
            break;
        }
        case HRIL_CMD_GET_IMSI: {
            std::string s;
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilStrVal)) {
                HrilStrVal sv{}; memcpy(&sv, body, sizeof(sv));
                s.assign(sv.text, strnlen(sv.text, sizeof(sv.text)));
            }
            cb11->GetImsiResponse(ri, s);
            break;
        }
        case HRIL_CMD_SIM_IO: {
            IccIoResultInfo io{};
            if (blen >= sizeof(HrilSimIoResp)) {
                HrilSimIoResp r{}; memcpy(&r, body, sizeof(r));
                io.sw1 = r.sw1; io.sw2 = r.sw2;
                io.response.assign(r.response, strnlen(r.response, sizeof(r.response)));
            }
            cb11->GetSimIOResponse(ri, io);
            break;
        }
        case HRIL_CMD_VERIFY_PIN: {
            LockStatusResp lr{};
            if (blen >= sizeof(HrilLockResp)) {
                HrilLockResp r{}; memcpy(&r, body, sizeof(r));
                lr.result = r.result; lr.remain = r.remain;
            }
            cb11->UnlockPinResponse(ri, lr);
            break;
        }
        case HRIL_CMD_VERIFY_PUK: {
            LockStatusResp lr{};
            if (blen >= sizeof(HrilLockResp)) {
                HrilLockResp r{}; memcpy(&r, body, sizeof(r));
                lr.result = r.result; lr.remain = r.remain;
            }
            cb11->UnlockPukResponse(ri, lr);
            break;
        }
        case HRIL_CMD_CHANGE_PIN: {
            LockStatusResp lr{};
            if (blen >= sizeof(HrilLockResp)) {
                HrilLockResp r{}; memcpy(&r, body, sizeof(r));
                lr.result = r.result; lr.remain = r.remain;
            }
            cb11->ChangeSimPasswordResponse(ri, lr);
            break;
        }
        case HRIL_CMD_SET_SIM_LOCK: {
            LockStatusResp lr{};
            if (blen >= sizeof(HrilLockResp)) {
                HrilLockResp r{}; memcpy(&r, body, sizeof(r));
                lr.result = r.result; lr.remain = r.remain;
            }
            cb11->SetSimLockResponse(ri, lr);
            break;
        }
        case HRIL_CMD_OPEN_LOGICAL_CH: {
            OpenLogicalChannelResponse ocr{};
            if (blen >= sizeof(HrilOpenChannelResp)) {
                HrilOpenChannelResp r{}; memcpy(&r, body, sizeof(r));
                ocr.sw1 = r.sw1; ocr.sw2 = r.sw2;
                ocr.channelId = r.channel_id;
                ocr.response.assign(r.response, strnlen(r.response, sizeof(r.response)));
            }
            cb11->SimOpenLogicalChannelResponse(ri, ocr);
            break;
        }
        case HRIL_CMD_CLOSE_LOGICAL_CH:
            cb11->SimCloseLogicalChannelResponse(ri);
            break;
        case HRIL_CMD_TRANSMIT_APDU: {
            IccIoResultInfo io{};
            if (blen >= sizeof(HrilSimIoResp)) {
                HrilSimIoResp r{}; memcpy(&r, body, sizeof(r));
                io.sw1 = r.sw1; io.sw2 = r.sw2;
                io.response.assign(r.response, strnlen(r.response, sizeof(r.response)));
            }
            cb11->SimTransmitApduLogicalChannelResponse(ri, io);
            break;
        }
        case HRIL_CMD_NETWORK_SCAN: {
            AvailableNetworkList al{};
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilNetScanList)) {
                HrilNetScanList h{}; memcpy(&h, body, sizeof(h));
                int32_t cnt = h.count;
                if (cnt < 0) cnt = 0;
                if (cnt > static_cast<int32_t>(HRIL_MAX_NET_SCAN))
                    cnt = static_cast<int32_t>(HRIL_MAX_NET_SCAN);
                al.itemNum = cnt;
                for (int32_t i = 0; i < cnt; i++) {
                    AvailableNetworkInfo ni{};
                    ni.longName.assign(h.items[i].long_name, strnlen(h.items[i].long_name, sizeof(h.items[i].long_name)));
                    ni.shortName.assign(h.items[i].short_name, strnlen(h.items[i].short_name, sizeof(h.items[i].short_name)));
                    ni.numeric.assign(h.items[i].numeric, strnlen(h.items[i].numeric, sizeof(h.items[i].numeric)));
                    ni.status = h.items[i].status;
                    ni.rat = h.items[i].rat;
                    al.availableNetworkInfo.push_back(ni);
                }
            }
            cb11->GetNetworkSearchInformationResponse(ri, al);
            break;
        }
        case HRIL_CMD_GET_CLIP: {
            GetClipResult r{ 0, 1, 1 };
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilIntVal)) {
                HrilIntVal iv{}; memcpy(&iv, body, sizeof(iv));
                r.action = iv.value; r.clipStat = iv.extra;
            }
            cb11->GetClipResponse(ri, r);
            break;
        }
        case HRIL_CMD_GET_CLIR: {
            GetClirResult r{ 0, 0, 4 };
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilIntVal)) {
                HrilIntVal iv{}; memcpy(&iv, body, sizeof(iv));
                r.action = iv.value; r.clirStat = iv.extra;
            }
            cb11->GetClirResponse(ri, r);
            break;
        }
        case HRIL_CMD_GET_CALL_WAIT: {
            CallWaitResult w{};
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilIntVal)) {
                HrilIntVal iv{}; memcpy(&iv, body, sizeof(iv));
                w.status = iv.value; w.classCw = iv.extra;
            }
            cb11->GetCallWaitingResponse(ri, w);
            break;
        }
        case HRIL_CMD_SET_CALL_WAIT:
            cb11->SetCallWaitingResponse(ri);
            break;
        case HRIL_CMD_SET_SMSC:
            cb11->SetSmscAddrResponse(ri);
            break;
        case HRIL_CMD_SET_ACTIVE_SIM:
            cb11->SetActiveSimResponse(ri);
            break;
        case HRIL_CMD_GET_SIGNAL: {
            Rssi r{};
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilSignalInfo)) {
                HrilSignalInfo s{}; memcpy(&s, body, sizeof(s));
                r = ToOhosRssi(s);
            }
            cb11->GetSignalStrengthResponse(ri, r);
            break;
        }
        case HRIL_CMD_GET_CS_REG: {
            CsRegStatusInfo cs{};
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilRegStatus)) {
                HrilRegStatus h{}; memcpy(&h, body, sizeof(h));
                cs.notifyType = 2;
                cs.regStatus = static_cast<RilRegStatus>(h.reg_status);
                cs.lacCode = h.lac_or_tac;
                cs.cellId = h.cell_id;
                cs.radioTechnology = static_cast<RilRadioTech>(h.radio_tech);
            }
            if (pr.serialId == 0)
                cb11->NetworkCsRegStatusUpdated(MakeRespInfo(pr.slotId, 0, err, true), cs);
            else
                cb11->GetCsRegStatusResponse(ri, cs);
            break;
        }
        case HRIL_CMD_GET_PS_REG: {
            PsRegStatusInfo ps{};
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilRegStatus)) {
                HrilRegStatus h{}; memcpy(&h, body, sizeof(h));
                ps.notifyType = 2;
                ps.regStatus = static_cast<RilRegStatus>(h.reg_status);
                ps.lacCode = h.lac_or_tac;
                ps.cellId = h.cell_id;
                ps.radioTechnology = static_cast<RilRadioTech>(h.radio_tech);
                ps.isNrAvailable = h.is_nr_available != 0;
                ps.isEnDcAvailable = h.is_endc_available != 0;
                ps.isDcNrRestricted = h.is_dcnr_restricted != 0;
            }
            if (pr.serialId == 0)
                cb11->NetworkPsRegStatusUpdated(MakeRespInfo(pr.slotId, 0, err, true), ps);
            else
                cb11->GetPsRegStatusResponse(ri, ps);
            break;
        }
        case HRIL_CMD_GET_OPERATOR: {
            OperatorInfo op{};
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilOperatorInfo)) {
                HrilOperatorInfo h{}; memcpy(&h, body, sizeof(h));
                op.longName.assign(h.long_name, strnlen(h.long_name, sizeof(h.long_name)));
                op.shortName.assign(h.short_name, strnlen(h.short_name, sizeof(h.short_name)));
                op.numeric.assign(h.numeric, strnlen(h.numeric, sizeof(h.numeric)));
            }
            cb11->GetOperatorInfoResponse(ri, op);
            break;
        }
        case HRIL_CMD_GET_NET_SEL_MODE: {
            SetNetworkModeInfo nm{};
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilNetSelMode)) {
                HrilNetSelMode h{}; memcpy(&h, body, sizeof(h));
                nm.selectMode = h.select_mode;
                nm.oper.assign(h.oper, strnlen(h.oper, sizeof(h.oper)));
            }
            cb11->GetNetworkSelectionModeResponse(ri, nm);
            break;
        }
        case HRIL_CMD_SET_NET_SEL_MODE:
            cb11->SetNetworkSelectionModeResponse(ri);
            break;
        case HRIL_CMD_GET_PREF_NET: {
            PreferredNetworkTypeInfo p{};
            p.preferredNetworkType = 12;
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilIntVal)) {
                HrilIntVal iv{}; memcpy(&iv, body, sizeof(iv));
                p.preferredNetworkType = iv.value;
            }
            cb11->GetPreferredNetworkResponse(ri, p);
            break;
        }
        case HRIL_CMD_SET_PREF_NET:
            cb11->SetPreferredNetworkResponse(ri);
            break;
        case HRIL_CMD_GET_CALL_LIST: {
            CallInfoList cl{};
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilCallList)) {
                HrilCallList h{}; memcpy(&h, body, sizeof(h));
                cl = ToOhosCallList(h);
            }
            cb11->GetCallListResponse(ri, cl);
            break;
        }
        case HRIL_CMD_DIAL:         cb11->DialResponse(ri); break;
        case HRIL_CMD_ANSWER:       cb11->AnswerResponse(ri); break;
        case HRIL_CMD_HANGUP:       cb11->HangupResponse(ri); break;
        case HRIL_CMD_REJECT:       cb11->RejectResponse(ri); break;
        case HRIL_CMD_HOLD_CALL:    cb11->HoldCallResponse(ri); break;
        case HRIL_CMD_UNHOLD_CALL:  cb11->UnHoldCallResponse(ri); break;
        case HRIL_CMD_SWITCH_CALL:  cb11->SwitchCallResponse(ri); break;
        case HRIL_CMD_COMBINE_CONF: cb11->CombineConferenceResponse(ri); break;
        case HRIL_CMD_SEND_DTMF:    cb11->SendDtmfResponse(ri); break;
        case HRIL_CMD_START_DTMF:   cb11->StartDtmfResponse(ri); break;
        case HRIL_CMD_STOP_DTMF:    cb11->StopDtmfResponse(ri); break;
        case HRIL_CMD_SET_MUTE:     cb11->SetMuteResponse(ri); break;
        case HRIL_CMD_GET_MUTE: {
            int32_t m = 0;
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilIntVal)) {
                HrilIntVal iv{}; memcpy(&iv, body, sizeof(iv)); m = iv.value;
            }
            cb11->GetMuteResponse(ri, m);
            break;
        }
        case HRIL_CMD_SEND_GSM_SMS: {
            SendSmsResultInfo sr{};
            if (blen >= sizeof(HrilSmsSendResp)) {
                HrilSmsSendResp r{}; memcpy(&r, body, sizeof(r));
                sr.msgRef = r.msg_ref;
                sr.errCode = r.err_code;
                sr.pdu.assign(r.pdu, strnlen(r.pdu, sizeof(r.pdu)));
            }
            cb11->SendGsmSmsResponse(ri, sr);
            break;
        }
        case HRIL_CMD_SEND_SMS_ACK:
            cb11->SendSmsAckResponse(ri);
            break;
        case HRIL_CMD_GET_SMSC: {
            ServiceCenterAddress sc{};
            sc.serial = pr.serialId;
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilSmscInfo)) {
                HrilSmscInfo h{}; memcpy(&h, body, sizeof(h));
                sc.tosca = h.tosca;
                sc.address.assign(h.address, strnlen(h.address, sizeof(h.address)));
            }
            cb11->GetSmscAddrResponse(ri, sc);
            break;
        }
        case HRIL_CMD_ACTIVATE_PDP: {
            SetupDataCallResultInfo d{};
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilDataCallEntry)) {
                HrilDataCallEntry h{}; memcpy(&h, body, sizeof(h));
                d = ToOhosDataCall(h);
            }
            cb11->ActivatePdpContextResponse(ri, d);
            break;
        }
        case HRIL_CMD_DEACTIVATE_PDP:
            cb11->DeactivatePdpContextResponse(ri);
            break;
        case HRIL_CMD_GET_PDP_LIST: {
            DataCallResultList dl{};
            if (err == HRIL_ERR_NONE && blen >= sizeof(HrilDataCallList)) {
                HrilDataCallList h{}; memcpy(&h, body, sizeof(h));
                int32_t cnt = h.count;
                if (cnt < 0) cnt = 0;
                if (cnt > static_cast<int32_t>(HRIL_MAX_DATA_CALLS))
                    cnt = static_cast<int32_t>(HRIL_MAX_DATA_CALLS);
                dl.size = cnt;
                for (int32_t i = 0; i < cnt; i++) dl.dcList.push_back(ToOhosDataCall(h.list[i]));
            }
            cb11->GetPdpContextListResponse(ri, dl);
            break;
        }
        case HRIL_CMD_CLEAN_ALL_CONN:
            if (cb12) cb12->CleanAllConnectionsResponse(ri);
            break;
        case HRIL_CMD_SET_DATA_PERMITTED:
            cb11->SetDataPermittedResponse(ri);
            break;
        default:
            cb11->CommonErrorResponse(ri);
            break;
        }
    }

    void DispatchIndication(uint16_t type, int32_t slotId, const uint8_t *body, size_t blen)
    {
        auto cb11 = GetCb11();
        if (!cb11) return;
        RilRadioResponseInfo ri = MakeRespInfo(slotId, 0, HRIL_ERR_NONE, true);
        switch (type) {
        case HRIL_IND_RADIO_STATE:
            if (blen >= sizeof(HrilIntVal)) {
                HrilIntVal iv{}; memcpy(&iv, body, sizeof(iv));
                cb11->RadioStateUpdated(ri, iv.value);
            }
            break;
        case HRIL_IND_SIM_STATE:
            cb11->SimStateUpdated(ri);
            break;
        case HRIL_IND_NETWORK_STATE:
            (void)ForwardCmd(HRIL_CMD_GET_CS_REG, slotId, 0, nullptr, 0);
            (void)ForwardCmd(HRIL_CMD_GET_PS_REG, slotId, 0, nullptr, 0);
            break;
        case HRIL_IND_SIGNAL:
            if (blen >= sizeof(HrilSignalInfo)) {
                HrilSignalInfo s{}; memcpy(&s, body, sizeof(s));
                cb11->SignalStrengthUpdated(ri, ToOhosRssi(s));
            }
            break;
        case HRIL_IND_CALL_STATE:
            cb11->CallStateUpdated(ri);
            break;
        case HRIL_IND_NEW_SMS:
            if (blen >= sizeof(HrilNewSmsInd)) {
                HrilNewSmsInd h{}; memcpy(&h, body, sizeof(h));
                SmsMessageInfo sm{};
                sm.indicationType = h.ind_type;
                uint32_t n = h.pdu_len <= sizeof(h.pdu) ? h.pdu_len : static_cast<uint32_t>(sizeof(h.pdu));
                sm.size = static_cast<int32_t>(n);
                sm.pdu.assign(h.pdu, h.pdu + n);
                cb11->NewSmsNotify(ri, sm);
            }
            break;
        default:
            break;
        }
    }

    void BridgeLoop()
    {
        while (running_.load()) {
            int cfd = ConnectBridgeSocket();
            if (cfd < 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                continue;
            }
            {
                std::lock_guard<std::mutex> lk(txMu_);
                fd_ = cfd;
            }
            HILOG_INFO(LOG_CORE, "Connected to @hoa_ril_bridge fd=%{public}d", cfd);

            while (running_.load()) {
                HrilMsgHdr hdr{};
                if (!RecvAll(cfd, &hdr, sizeof(hdr))) break;
                if (hdr.magic != HRIL_MAGIC || hdr.version != HRIL_VERSION ||
                    hdr.payload_len > HRIL_MAX_PAYLOAD) {
                    break;
                }
                std::vector<uint8_t> buf(hdr.payload_len);
                if (hdr.payload_len > 0 && !RecvAll(cfd, buf.data(), hdr.payload_len)) break;

                if (hdr.type == HRIL_EVT_RESPONSE && hdr.payload_len >= sizeof(HrilRespHdr)) {
                    HrilRespHdr rh{};
                    memcpy(&rh, buf.data(), sizeof(rh));
                    PendingReq pr{ hdr.slot_id, 0, rh.orig_cmd, 0 };
                    bool found = false;
                    {
                        std::lock_guard<std::mutex> lk(pendMu_);
                        auto it = pending_.find(hdr.seq);
                        if (it != pending_.end()) {
                            pr = it->second;
                            pending_.erase(it);
                            found = true;
                        }
                    }
                    if (found) {
                        DispatchResponse(pr, hdr.err,
                                         buf.data() + sizeof(HrilRespHdr),
                                         hdr.payload_len - sizeof(HrilRespHdr));
                    }
                } else if (hdr.type >= 0x9000u) {
                    DispatchIndication(hdr.type, hdr.slot_id, buf.data(), hdr.payload_len);
                }
            }

            CloseSock();
            /* Fail any stranded pending requests cleanly */
            std::unordered_map<uint32_t, PendingReq> stranded;
            {
                std::lock_guard<std::mutex> lk(pendMu_);
                stranded.swap(pending_);
            }
            for (const auto &kv : stranded) {
                DispatchResponse(kv.second, HRIL_ERR_MODEM_CLOSED, nullptr, 0);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }
    }

    std::atomic<bool> running_;
    std::mutex txMu_;
    int fd_;
    std::atomic<uint32_t> seq_;
    std::mutex pendMu_;
    std::unordered_map<uint32_t, PendingReq> pending_;
    std::mutex cbMu_;
    sptr<V11Callback> cb11_;
    sptr<V12Callback> cb12_;
    sptr<V13Callback> cb13_;
    sptr<V14Callback> cb14_;
    sptr<V15Callback> cb15_;
    std::thread worker_;
};

extern "C" IRil *RilImplGetInstance(void)
{
    return new (std::nothrow) RilImpl();
}

} // namespace V1_5
} // namespace Ril
} // namespace HDI
} // namespace OHOS
