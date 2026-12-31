/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * HarmonyOS 7 Bluetooth HCI V1.0 end-to-end RAM probe client (`hoa_ohos_bt_probe`).
 * DIAG-ONLY RAM artifact (never shipped in `prod` boot images).
 *
 * Links against HarmonyOS 7's `libbluetooth_hci_proxy_1.0.z.so` + `libipc_single.z.so`
 * (exact same binder IPC path as `bluetooth_service` / `libbluetooth_hdi_adapter.z.so`),
 * binds `IHciInterface::Get("hci_interface_service", false)` over OHOS `/dev/binder`
 * to `blue_host` (uid=3021, u:r:blue_host:s0), verifies:
 *   1. Async `Init(cb)` -> `OnInited(BtStatus::SUCCESS)`
 *   2. Real WCN7850 `HCI_Reset (0x0C03)` -> `status=0x00`
 *   3. Real WCN7850 `HCI_Read_Local_Version_Information (0x1001)` -> `mfr=0x001D` (Qualcomm)
 *   4. Real WCN7850 `HCI_Read_BD_ADDR (0x1009)` -> redacted (`bd_valid=1 bd_tail=XX:XX`, ZERO raw BD_ADDR!)
 *   5. Optional passive BLE scan for N seconds (counts real nearby BLE advertising reports, ZERO raw MACs!)
 *   6. Clean `Close()` + optional second `Init -> Reset -> Close` cycle (`--reinit`)
 */
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

#include <hdf_base.h>
#include <ipc_skeleton.h>

#include "v1_0/hci_types.h"
#include "v1_0/ihci_callback.h"
#include "v1_0/ihci_interface.h"

using namespace OHOS;
using namespace OHOS::HDI::Bluetooth::Hci::V1_0;

struct RxEvt {
    BtType type;
    std::vector<uint8_t> data;
};

class ProbeHciCallback : public IHciCallback {
public:
    int32_t OnInited(BtStatus status) override
    {
        {
            std::lock_guard<std::mutex> lk(mu_);
            inited_ = true;
            initStatus_ = status;
        }
        cv_.notify_all();
        return HDF_SUCCESS;
    }

    int32_t OnReceivedHciPacket(BtType type, const std::vector<uint8_t> &data) override
    {
        {
            std::lock_guard<std::mutex> lk(mu_);
            rxTotal_++;
            if (type == BtType::HCI_EVENT && data.size() >= 3u && data[0] == 0x3Eu &&
                (data[2] == 0x02u || data[2] == 0x0Du)) {
                leAdvCount_++;
            }
            /* Only queue HCI Command Complete (0x0E) / Command Status (0x0F) so high-rate
             * BLE advertising traffic never evicts command responses. */
            if (type == BtType::HCI_EVENT && !data.empty() &&
                (data[0] == 0x0Eu || data[0] == 0x0Fu)) {
                if (queue_.size() >= 256u) {
                    queue_.pop_front();
                }
                queue_.push_back(RxEvt{ type, data });
            }
        }
        cv_.notify_all();
        return HDF_SUCCESS;
    }

    bool WaitInited(int timeoutMs, BtStatus &outStatus)
    {
        std::unique_lock<std::mutex> lk(mu_);
        bool ok = cv_.wait_for(lk, std::chrono::milliseconds(timeoutMs), [this] { return inited_; });
        if (ok) {
            outStatus = initStatus_;
        }
        return ok;
    }

    bool WaitCmdComplete(uint16_t opcode, int timeoutMs, std::vector<uint8_t> &outParams)
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        std::unique_lock<std::mutex> lk(mu_);
        while (std::chrono::steady_clock::now() < deadline) {
            for (auto it = queue_.begin(); it != queue_.end(); ++it) {
                /* HCI Command Complete: [0]=0x0E [1]=plen [2]=num_hci [3..4]=opcode [5..]=params */
                if (it->type == BtType::HCI_EVENT && it->data.size() >= 6u && it->data[0] == 0x0Eu) {
                    uint16_t op = static_cast<uint16_t>(it->data[3]) |
                                  (static_cast<uint16_t>(it->data[4]) << 8);
                    if (op == opcode) {
                        outParams.assign(it->data.begin() + 5, it->data.end());
                        queue_.erase(it);
                        return true;
                    }
                }
            }
            cv_.wait_until(lk, deadline);
        }
        return false;
    }

    void ResetState()
    {
        std::lock_guard<std::mutex> lk(mu_);
        inited_ = false;
        initStatus_ = BtStatus::UNKNOWN;
        queue_.clear();
    }

    std::mutex mu_;
    std::condition_variable cv_;
    bool inited_ = false;
    BtStatus initStatus_ = BtStatus::UNKNOWN;
    uint32_t rxTotal_ = 0;
    uint32_t leAdvCount_ = 0;
    std::deque<RxEvt> queue_;
};

static int32_t SendCmd(const sptr<IHciInterface> &hci, uint16_t opcode,
                       const std::vector<uint8_t> &params)
{
    std::vector<uint8_t> pkt;
    pkt.reserve(3u + params.size());
    pkt.push_back(static_cast<uint8_t>(opcode & 0xFFu));
    pkt.push_back(static_cast<uint8_t>((opcode >> 8) & 0xFFu));
    pkt.push_back(static_cast<uint8_t>(params.size()));
    pkt.insert(pkt.end(), params.begin(), params.end());
    return hci->SendHciPacket(BtType::HCI_CMD, pkt);
}

int main(int argc, char **argv)
{
    int scanSec = 3;
    bool doReinit = true;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--no-reinit") == 0) {
            doReinit = false;
        } else {
            int v = std::atoi(argv[i]);
            if (v >= 0 && v <= 10) scanSec = v;
        }
    }

    IPCSkeleton::SetMaxWorkThreadNum(4);

    sptr<IHciInterface> hci = IHciInterface::Get("hci_interface_service", false);
    if (hci == nullptr) {
        std::printf("OHOS_BT_HDI_PROBE err=get_service_null\n");
        return 2;
    }

    sptr<ProbeHciCallback> cb = new (std::nothrow) ProbeHciCallback();
    if (cb == nullptr) {
        std::printf("OHOS_BT_HDI_PROBE err=oom\n");
        return 3;
    }

    int32_t rcInit = hci->Init(cb);
    BtStatus initSt = BtStatus::UNKNOWN;
    bool gotInit = (rcInit == HDF_SUCCESS) && cb->WaitInited(8000, initSt);
    if (!gotInit || initSt != BtStatus::SUCCESS) {
        std::printf("OHOS_BT_HDI_PROBE err=init rc=%d got=%d status=%d\n",
                    rcInit, gotInit ? 1 : 0, static_cast<int>(initSt));
        (void)hci->Close();
        return 4;
    }

    std::vector<uint8_t> rsp;
    int resetSt = -1;
    if (SendCmd(hci, 0x0C03u, {}) == HDF_SUCCESS && cb->WaitCmdComplete(0x0C03u, 3000, rsp) && !rsp.empty()) {
        resetSt = rsp[0];
    }

    int verSt = -1;
    uint8_t hciVer = 0, lmpVer = 0;
    uint16_t hciRev = 0, mfr = 0, lmpSub = 0;
    if (SendCmd(hci, 0x1001u, {}) == HDF_SUCCESS && cb->WaitCmdComplete(0x1001u, 3000, rsp) && rsp.size() >= 9u) {
        verSt = rsp[0];
        hciVer = rsp[1];
        hciRev = static_cast<uint16_t>(rsp[2]) | (static_cast<uint16_t>(rsp[3]) << 8);
        lmpVer = rsp[4];
        mfr = static_cast<uint16_t>(rsp[5]) | (static_cast<uint16_t>(rsp[6]) << 8);
        lmpSub = static_cast<uint16_t>(rsp[7]) | (static_cast<uint16_t>(rsp[8]) << 8);
    }

    int bdSt = -1, bdValid = 0;
    uint8_t bdTail0 = 0, bdTail1 = 0;
    if (SendCmd(hci, 0x1009u, {}) == HDF_SUCCESS && cb->WaitCmdComplete(0x1009u, 3000, rsp) && rsp.size() >= 7u) {
        bdSt = rsp[0];
        for (size_t i = 1; i <= 6; ++i) {
            if (rsp[i] != 0) bdValid = 1;
        }
        bdTail0 = rsp[2];
        bdTail1 = rsp[1];
    }

    int leParamSt = -1, leEnSt = -1, leDisSt = -1;
    uint32_t leAdvs = 0;
    if (scanSec > 0 && resetSt == 0) {
        (void)SendCmd(hci, 0x0C01u, {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F});
        (void)cb->WaitCmdComplete(0x0C01u, 1500, rsp);
        (void)SendCmd(hci, 0x2001u, {0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
        (void)cb->WaitCmdComplete(0x2001u, 1500, rsp);

        if (SendCmd(hci, 0x200Bu, {0x00, 0x10, 0x00, 0x10, 0x00, 0x00, 0x00}) == HDF_SUCCESS &&
            cb->WaitCmdComplete(0x200Bu, 2000, rsp) && !rsp.empty()) {
            leParamSt = rsp[0];
        }
        if (leParamSt == 0 &&
            SendCmd(hci, 0x200Cu, {0x01, 0x00}) == HDF_SUCCESS &&
            cb->WaitCmdComplete(0x200Cu, 2000, rsp) && !rsp.empty()) {
            leEnSt = rsp[0];
        }
        if (leEnSt == 0) {
            std::this_thread::sleep_for(std::chrono::seconds(scanSec));
            if (SendCmd(hci, 0x200Cu, {0x00, 0x00}) == HDF_SUCCESS &&
                cb->WaitCmdComplete(0x200Cu, 2000, rsp) && !rsp.empty()) {
                leDisSt = rsp[0];
            }
            std::lock_guard<std::mutex> lk(cb->mu_);
            leAdvs = cb->leAdvCount_;
        }
    }

    int32_t rcClose1 = hci->Close();
    int reinitOk = 1;
    if (doReinit) {
        reinitOk = 0;
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        cb->ResetState();
        BtStatus st2 = BtStatus::UNKNOWN;
        if (hci->Init(cb) == HDF_SUCCESS && cb->WaitInited(8000, st2) && st2 == BtStatus::SUCCESS) {
            if (SendCmd(hci, 0x0C03u, {}) == HDF_SUCCESS &&
                cb->WaitCmdComplete(0x0C03u, 3000, rsp) && !rsp.empty() && rsp[0] == 0) {
                reinitOk = 1;
            }
        }
        (void)hci->Close();
    }

    uint32_t rxTotal = 0;
    {
        std::lock_guard<std::mutex> lk(cb->mu_);
        rxTotal = cb->rxTotal_;
    }

    std::printf(
        "OHOS_BT_HDI_PROBE init=%d st=%d reset=%d ver_st=%d hci_ver=%u hci_rev=0x%04x "
        "lmp_ver=%u mfr=0x%04x lmp_sub=0x%04x bd_st=%d bd_valid=%d bd_tail=%02X:%02X "
        "le_scan=%ds le_param=%d le_en=%d le_dis=%d le_adv=%u rx_total=%u close1=%d reinit=%d\n",
        rcInit, static_cast<int>(initSt), resetSt, verSt, hciVer, hciRev,
        lmpVer, mfr, lmpSub, bdSt, bdValid, bdTail0, bdTail1,
        scanSec, leParamSt, leEnSt, leDisSt, leAdvs, rxTotal, rcClose1, reinitOk);

    return (resetSt == 0 && verSt == 0 && bdSt == 0 && bdValid == 1 &&
            rcClose1 == HDF_SUCCESS && reinitOk == 1) ? 0 : 5;
}
