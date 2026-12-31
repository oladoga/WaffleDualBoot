/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * ohos_ril_hdi_probe.cpp — diag-only RAM probe linking real HMOS 7
 * `libril_proxy_1.5.z.so` to verify `u:r:telephony_sa:s0 -> ril_service ->
 * riladapter_host -> @hoa_ril_bridge -> SM8650 MPSS` end-to-end.
 *
 * Privacy invariant: NEVER prints IMEI, IMSI, ICCID, or phone numbers —
 * outputs ONLY redacted numeric lengths, states, RATs, signal dBm, and counts.
 * NEVER shipped in prod boot images.
 */
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <string>

#include "v1_5/iril.h"
#include "v1_5/iril_callback.h"

using namespace OHOS;
using namespace OHOS::HDI::Ril::V1_1;
using namespace OHOS::HDI::Ril::V1_2;
using namespace OHOS::HDI::Ril::V1_3;
using namespace OHOS::HDI::Ril::V1_4;
using namespace OHOS::HDI::Ril::V1_5;

namespace {

struct ProbeState {
    std::mutex mu;
    std::condition_variable cv;
    int pending = 0;

    int32_t radio_err = -1, radio_state = -1;
    int32_t bb_err = -1; size_t bb_len = 0;
    int32_t imei_err = -1; size_t imei_len = 0;
    int32_t sim_err = -1, sim_state = -1, sim_type = -1; size_t icc_len = 0;
    int32_t ps_err = -1, ps_reg = -1, ps_rat = -1;
    int32_t sig_err = -1, lte_rsrp = 0, nr_rsrp = 0;
    int32_t call_err = -1, call_cnt = -1;
    int32_t pslot_err = -1, pslot = -1;

    void Done()
    {
        std::lock_guard<std::mutex> lk(mu);
        if (pending > 0) pending--;
        cv.notify_all();
    }
};

class ProbeCallback final : public OHOS::HDI::Ril::V1_5::IRilCallback {
public:
    explicit ProbeCallback(ProbeState *st) : st_(st) {}

    int32_t GetRadioStateResponse(const RilRadioResponseInfo &ri, int32_t state) override
    {
        { std::lock_guard<std::mutex> lk(st_->mu); st_->radio_err = ri.error; st_->radio_state = state; }
        st_->Done(); return 0;
    }
    int32_t GetBasebandVersionResponse(const RilRadioResponseInfo &ri, const std::string &v) override
    {
        { std::lock_guard<std::mutex> lk(st_->mu); st_->bb_err = ri.error; st_->bb_len = v.size(); }
        st_->Done(); return 0;
    }
    int32_t GetImeiResponse(const RilRadioResponseInfo &ri, const std::string &v) override
    {
        { std::lock_guard<std::mutex> lk(st_->mu); st_->imei_err = ri.error; st_->imei_len = v.size(); }
        st_->Done(); return 0;
    }
    int32_t GetSimStatusResponse(const RilRadioResponseInfo &ri, const CardStatusInfo &cs) override
    {
        { std::lock_guard<std::mutex> lk(st_->mu); st_->sim_err = ri.error; st_->sim_state = cs.simState; st_->sim_type = cs.simType; }
        st_->Done(); return 0;
    }
    int32_t GetSimCardStatusResponse(const RilRadioResponseInfo &ri, const SimCardStatusInfo &cs) override
    {
        { std::lock_guard<std::mutex> lk(st_->mu); st_->sim_err = ri.error; st_->sim_state = cs.simState; st_->sim_type = cs.simType; st_->icc_len = cs.iccid.size(); }
        st_->Done(); return 0;
    }
    int32_t GetPsRegStatusResponse(const RilRadioResponseInfo &ri, const PsRegStatusInfo &ps) override
    {
        { std::lock_guard<std::mutex> lk(st_->mu); st_->ps_err = ri.error; st_->ps_reg = ps.regStatus; st_->ps_rat = ps.radioTechnology; }
        st_->Done(); return 0;
    }
    int32_t GetSignalStrengthResponse(const RilRadioResponseInfo &ri, const Rssi &r) override
    {
        { std::lock_guard<std::mutex> lk(st_->mu); st_->sig_err = ri.error; st_->lte_rsrp = r.lte.rsrp; st_->nr_rsrp = r.nr.rsrp; }
        st_->Done(); return 0;
    }
    int32_t GetCallListResponse(const RilRadioResponseInfo &ri, const CallInfoList &cl) override
    {
        { std::lock_guard<std::mutex> lk(st_->mu); st_->call_err = ri.error; st_->call_cnt = cl.callSize; }
        st_->Done(); return 0;
    }
    int32_t GetPrimarySlotResponse(const RilRadioResponseInfo &ri, int32_t slot) override
    {
        { std::lock_guard<std::mutex> lk(st_->mu); st_->pslot_err = ri.error; st_->pslot = slot; }
        st_->Done(); return 0;
    }

    /* No-op overrides for all remaining IRilCallback methods */
    int32_t CallEmergencyNotice(const RilRadioResponseInfo &, const EmergencyInfoList &) override { return 0; }
    int32_t CallStateUpdated(const RilRadioResponseInfo &) override { return 0; }
    int32_t CallRingbackVoiceNotice(const RilRadioResponseInfo &, const RingbackVoice &) override { return 0; }
    int32_t CallSrvccStatusNotice(const RilRadioResponseInfo &, const SrvccStatus &) override { return 0; }
    int32_t CallUssdNotice(const RilRadioResponseInfo &, const UssdNoticeInfo &) override { return 0; }
    int32_t CallSsNotice(const RilRadioResponseInfo &, const SsNoticeInfo &) override { return 0; }
    int32_t CallRsrvccStatusNotify(const RilRadioResponseInfo &) override { return 0; }
    int32_t SetEmergencyCallListResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetEmergencyCallListResponse(const RilRadioResponseInfo &, const EmergencyInfoList &) override { return 0; }
    int32_t DialResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t HangupResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t RejectResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t AnswerResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t HoldCallResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t UnHoldCallResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SwitchCallResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetClipResponse(const RilRadioResponseInfo &, const GetClipResult &) override { return 0; }
    int32_t SetClipResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t CombineConferenceResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SeparateConferenceResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t CallSupplementResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetCallWaitingResponse(const RilRadioResponseInfo &, const CallWaitResult &) override { return 0; }
    int32_t SetCallWaitingResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetCallTransferInfoResponse(const RilRadioResponseInfo &, const CallForwardQueryInfoList &) override { return 0; }
    int32_t SetCallTransferInfoResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetCallRestrictionResponse(const RilRadioResponseInfo &, const CallRestrictionResult &) override { return 0; }
    int32_t SetCallRestrictionResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetClirResponse(const RilRadioResponseInfo &, const GetClirResult &) override { return 0; }
    int32_t SetClirResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t StartDtmfResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SendDtmfResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t StopDtmfResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetCallPreferenceModeResponse(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t SetCallPreferenceModeResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SetUssdResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetUssdResponse(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t SetMuteResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetMuteResponse(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t GetCallFailReasonResponse(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t SetBarringPasswordResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t CloseUnFinishedUssdResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SetVonrSwitchResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t PdpContextListUpdated(const RilRadioResponseInfo &, const DataCallResultList &) override { return 0; }
    int32_t DataLinkCapabilityUpdated(const RilRadioResponseInfo &, const DataLinkCapability &) override { return 0; }
    int32_t ActivatePdpContextResponse(const RilRadioResponseInfo &, const SetupDataCallResultInfo &) override { return 0; }
    int32_t DeactivatePdpContextResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetPdpContextListResponse(const RilRadioResponseInfo &, const DataCallResultList &) override { return 0; }
    int32_t SetInitApnInfoResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SetLinkBandwidthReportingRuleResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetLinkBandwidthInfoResponse(const RilRadioResponseInfo &, const DataLinkBandwidthInfo &) override { return 0; }
    int32_t SetDataPermittedResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetLinkCapabilityResponse(const RilRadioResponseInfo &, const DataLinkCapability &) override { return 0; }
    int32_t RadioStateUpdated(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t VoiceRadioTechUpdated(const RilRadioResponseInfo &, const VoiceRadioTechnology &) override { return 0; }
    int32_t DsdsModeUpdated(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t ShutDownResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SetRadioStateResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetMeidResponse(const RilRadioResponseInfo &, const std::string &) override { return 0; }
    int32_t GetVoiceRadioTechnologyResponse(const RilRadioResponseInfo &, const VoiceRadioTechnology &) override { return 0; }
    int32_t SimStateUpdated(const RilRadioResponseInfo &) override { return 0; }
    int32_t SimStkSessionEndNotify(const RilRadioResponseInfo &) override { return 0; }
    int32_t SimStkProactiveNotify(const RilRadioResponseInfo &, const std::string &) override { return 0; }
    int32_t SimStkAlphaNotify(const RilRadioResponseInfo &, const std::string &) override { return 0; }
    int32_t SimStkEventNotify(const RilRadioResponseInfo &, const std::string &) override { return 0; }
    int32_t SimStkCallSetupNotify(const RilRadioResponseInfo &) override { return 0; }
    int32_t SimRefreshNotify(const RilRadioResponseInfo &) override { return 0; }
    int32_t SimRadioProtocolUpdated(const RilRadioResponseInfo &, const RadioProtocol &) override { return 0; }
    int32_t GetSimIOResponse(const RilRadioResponseInfo &, const IccIoResultInfo &) override { return 0; }
    int32_t GetImsiResponse(const RilRadioResponseInfo &, const std::string &) override { return 0; }
    int32_t GetSimLockStatusResponse(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t SetSimLockResponse(const RilRadioResponseInfo &, const LockStatusResp &) override { return 0; }
    int32_t ChangeSimPasswordResponse(const RilRadioResponseInfo &, const LockStatusResp &) override { return 0; }
    int32_t UnlockPinResponse(const RilRadioResponseInfo &, const LockStatusResp &) override { return 0; }
    int32_t UnlockPukResponse(const RilRadioResponseInfo &, const LockStatusResp &) override { return 0; }
    int32_t UnlockPin2Response(const RilRadioResponseInfo &, const LockStatusResp &) override { return 0; }
    int32_t UnlockPuk2Response(const RilRadioResponseInfo &, const LockStatusResp &) override { return 0; }
    int32_t SetActiveSimResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SimStkSendTerminalResponseResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SimStkSendEnvelopeResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SimStkSendCallSetupRequestResultResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SimStkIsReadyResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetRadioProtocolResponse(const RilRadioResponseInfo &, const RadioProtocol &) override { return 0; }
    int32_t SetRadioProtocolResponse(const RilRadioResponseInfo &, const RadioProtocol &) override { return 0; }
    int32_t SimOpenLogicalChannelResponse(const RilRadioResponseInfo &, const OpenLogicalChannelResponse &) override { return 0; }
    int32_t SimCloseLogicalChannelResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SimTransmitApduLogicalChannelResponse(const RilRadioResponseInfo &, const IccIoResultInfo &) override { return 0; }
    int32_t SimTransmitApduBasicChannelResponse(const RilRadioResponseInfo &, const IccIoResultInfo &) override { return 0; }
    int32_t SimAuthenticationResponse(const RilRadioResponseInfo &, const IccIoResultInfo &) override { return 0; }
    int32_t UnlockSimLockResponse(const RilRadioResponseInfo &, const LockStatusResp &) override { return 0; }
    int32_t NetworkCsRegStatusUpdated(const RilRadioResponseInfo &, const CsRegStatusInfo &) override { return 0; }
    int32_t NetworkPsRegStatusUpdated(const RilRadioResponseInfo &, const PsRegStatusInfo &) override { return 0; }
    int32_t SignalStrengthUpdated(const RilRadioResponseInfo &, const Rssi &) override { return 0; }
    int32_t NetworkTimeZoneUpdated(const RilRadioResponseInfo &, const std::string &) override { return 0; }
    int32_t NetworkTimeUpdated(const RilRadioResponseInfo &, const std::string &) override { return 0; }
    int32_t NetworkPhyChnlCfgUpdated(const RilRadioResponseInfo &, const ChannelConfigInfoList &) override { return 0; }
    int32_t NetworkCurrentCellUpdated(const RilRadioResponseInfo &, const CellListCurrentInfo &) override { return 0; }
    int32_t NetworkCurrentCellUpdated_1_1(const RilRadioResponseInfo &, const CellListCurrentInfo_1_1 &) override { return 0; }
    int32_t GetCsRegStatusResponse(const RilRadioResponseInfo &, const CsRegStatusInfo &) override { return 0; }
    int32_t GetOperatorInfoResponse(const RilRadioResponseInfo &, const OperatorInfo &) override { return 0; }
    int32_t GetNetworkSearchInformationResponse(const RilRadioResponseInfo &, const AvailableNetworkList &) override { return 0; }
    int32_t GetNetworkSelectionModeResponse(const RilRadioResponseInfo &, const SetNetworkModeInfo &) override { return 0; }
    int32_t SetNetworkSelectionModeResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetNeighboringCellInfoListResponse(const RilRadioResponseInfo &, const CellListNearbyInfo &) override { return 0; }
    int32_t GetCurrentCellInfoResponse(const RilRadioResponseInfo &, const CellListCurrentInfo &) override { return 0; }
    int32_t GetCurrentCellInfoResponse_1_1(const RilRadioResponseInfo &, const CellListCurrentInfo_1_1 &) override { return 0; }
    int32_t SetPreferredNetworkResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetPreferredNetworkResponse(const RilRadioResponseInfo &, const PreferredNetworkTypeInfo &) override { return 0; }
    int32_t GetPhysicalChannelConfigResponse(const RilRadioResponseInfo &, const ChannelConfigInfoList &) override { return 0; }
    int32_t SetLocateUpdatesResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SetNotificationFilterResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SetDeviceStateResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t NewSmsNotify(const RilRadioResponseInfo &, const SmsMessageInfo &) override { return 0; }
    int32_t NewCdmaSmsNotify(const RilRadioResponseInfo &, const SmsMessageInfo &) override { return 0; }
    int32_t SmsStatusReportNotify(const RilRadioResponseInfo &, const SmsMessageInfo &) override { return 0; }
    int32_t NewSmsStoredOnSimNotify(const RilRadioResponseInfo &, int32_t, int32_t) override { return 0; }
    int32_t CBConfigNotify(const RilRadioResponseInfo &, const CBConfigReportInfo &) override { return 0; }
    int32_t SendGsmSmsResponse(const RilRadioResponseInfo &, const SendSmsResultInfo &) override { return 0; }
    int32_t SendCdmaSmsResponse(const RilRadioResponseInfo &, const SendSmsResultInfo &) override { return 0; }
    int32_t AddSimMessageResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t DelSimMessageResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t UpdateSimMessageResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t AddCdmaSimMessageResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t DelCdmaSimMessageResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t UpdateCdmaSimMessageResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t SetSmscAddrResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetSmscAddrResponse(const RilRadioResponseInfo &, const ServiceCenterAddress &) override { return 0; }
    int32_t SetCBConfigResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetCBConfigResponse(const RilRadioResponseInfo &, const CBConfigInfo &) override { return 0; }
    int32_t SetCdmaCBConfigResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetCdmaCBConfigResponse(const RilRadioResponseInfo &, const CdmaCBConfigInfo &) override { return 0; }
    int32_t SendSmsMoreModeResponse(const RilRadioResponseInfo &, const SendSmsResultInfo &) override { return 0; }
    int32_t SendSmsAckResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t CommonErrorResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetRrcConnectionStateResponse(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t SetNrOptionModeResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetNrOptionModeResponse(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t GetRrcConnectionStateUpdated(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t ResidentNetworkUpdated(const RilRadioResponseInfo &, const std::string &) override { return 0; }
    int32_t SendSimMatchedOperatorInfoResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t CleanAllConnectionsResponse(const RilRadioResponseInfo &) override { return 0; }
    int32_t GetNrSsbIdResponse(const RilRadioResponseInfo &, const NrCellSsbIds &) override { return 0; }
    int32_t NetworkCurrentCellUpdated_1_2(const RilRadioResponseInfo &, const CellListCurrentInfo_1_2 &) override { return 0; }
    int32_t GetCurrentCellInfoResponse_1_2(const RilRadioResponseInfo &, const CellListCurrentInfo_1_2 &) override { return 0; }
    int32_t GetNeighboringCellInfoListResponse_1_2(const RilRadioResponseInfo &, const CellListNearbyInfo_1_2 &) override { return 0; }
    int32_t GetImeiSvResponse(const RilRadioResponseInfo &, const std::string &) override { return 0; }
    int32_t NcfgFinishedResult(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t RestartRildNvMatch(const RilRadioResponseInfo &, int32_t) override { return 0; }
    int32_t GetCallListResponseExt(const RilRadioResponseInfo &, const CallInfoExtList &) override { return 0; }
    int32_t NetworkSliceUrspRpt(const RilRadioResponseInfo &, const NetworkSliceUrspInfo &) override { return 0; }
    int32_t NetworkSliceAllowedNssaiRpt(const RilRadioResponseInfo &, const NetworkSliceAllowedNssaiInfo &) override { return 0; }
    int32_t NetworkSliceEhplmnRpt(const RilRadioResponseInfo &, const NetworkSliceEhplmnInfo &) override { return 0; }
    int32_t SetPrimarySlotResponse(const RilRadioResponseInfo &) override { return 0; }

private:
    ProbeState *st_;
};

} // namespace

int main()
{
    auto ril = OHOS::HDI::Ril::V1_5::IRil::Get("ril_service", false);
    if (!ril) {
        printf("OHOS_RIL_PROBE_FAIL get_service=null\n");
        return 1;
    }
    ProbeState st;
    st.pending = 8;
    sptr<OHOS::HDI::Ril::V1_5::IRilCallback> cb = new ProbeCallback(&st);
    int32_t rc = ril->SetCallback1_5(cb);
    if (rc != 0) {
        printf("OHOS_RIL_PROBE_FAIL set_cb=%d\n", rc);
        return 2;
    }
    (void)ril->GetRadioState(0, 101);
    (void)ril->GetBasebandVersion(0, 102);
    (void)ril->GetImei(0, 103);
    (void)ril->GetSimStatus(0, 104);
    (void)ril->GetPsRegStatus(0, 105);
    (void)ril->GetSignalStrength(0, 106);
    (void)ril->GetCallList(0, 107);
    (void)ril->GetPrimarySlot(0, 108);

    std::unique_lock<std::mutex> lk(st.mu);
    st.cv.wait_for(lk, std::chrono::seconds(5), [&]() { return st.pending == 0; });

    printf("OHOS_RIL_HDI_PROBE pending=%d radio=(%d,%d) bb=(%d,len=%zu) imei=(%d,len=%zu) "
           "sim=(%d,st=%d,type=%d,icc_len=%zu) ps=(%d,reg=%d,rat=%d) "
           "sig=(%d,lte=%d,nr=%d) calls=(%d,%d) pslot=(%d,%d)\n",
           st.pending, st.radio_err, st.radio_state, st.bb_err, st.bb_len,
           st.imei_err, st.imei_len, st.sim_err, st.sim_state, st.sim_type, st.icc_len,
           st.ps_err, st.ps_reg, st.ps_rat, st.sig_err, st.lte_rsrp, st.nr_rsrp,
           st.call_err, st.call_cnt, st.pslot_err, st.pslot);
    return (st.pending == 0) ? 0 : 3;
}
