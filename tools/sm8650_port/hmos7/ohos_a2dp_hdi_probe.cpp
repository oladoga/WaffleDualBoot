/* SPDX-License-Identifier: Apache-2.0 */
/* Diag-only RAM probe for HarmonyOS 7 Bluetooth A2DP Audio HDI (`audio_bluetooth_hdi_service`).
 * Exercises the exact HDF IPC wire protocol (`ohos.hdi.audio_bluetooth_service`):
 *   1. Binds `audio_bluetooth_hdi_service` via HDIServiceManager (a2dp_host).
 *   2. Calls `AUDIO_HDI_MGR_GET_ALL_ADAPTER` (cmdId=1) to prove zero-CFI
 *      `libaudio_bluetooth_hdi_adapter_server.z.so` -> `libhdi_audio_bluetooth.z.so`
 *      -> `/vendor/etc/hdfconfig/a2dp_adapter_config.json` path is alive.
 *   3. Calls `AUDIO_HDI_MGR_LOAD_ADAPTER` (cmdId=2, "bt_a2dp") + `AUDIO_HDI_MGR_UNLOAD_ADAPTER`
 *      (cmdId=3, "bt_a2dp") to verify `dlopen("/vendor/lib64/libbluetooth_audio_session.z.so")`
 *      and all 33 `dlsym` symbols resolve without SIGILL/CFI crash.
 * NEVER shipped in production boot.img.
 */
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <devmgr_hdi.h>
#include <hdf_base.h>
#include <hdf_remote_service.h>
#include <hdf_sbuf.h>
#include <servmgr_hdi.h>

namespace {

constexpr const char *kServiceName = "audio_bluetooth_hdi_service";
constexpr const char *kInterfaceDesc = "ohos.hdi.audio_bluetooth_service";
constexpr int32_t kCmdGetAllAdapters = 1;
constexpr int32_t kCmdLoadAdapter = 2;
constexpr int32_t kCmdUnloadAdapter = 3;
constexpr uint32_t kPortOut = 1;

static int32_t DispatchCall(struct HdfRemoteService *remote, int32_t cmd,
                            struct HdfSBuf *data, struct HdfSBuf *reply)
{
    if (remote == nullptr || remote->dispatcher == nullptr ||
        remote->dispatcher->Dispatch == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    return remote->dispatcher->Dispatch(remote, cmd, data, reply);
}

} // namespace

int main()
{
    struct HDIServiceManager *servmgr = HDIServiceManagerGet();
    if (servmgr == nullptr) {
        std::printf("A2DP_PROBE_ERR step=servmgr_get\n");
        return 1;
    }

    struct HdfRemoteService *remote = servmgr->GetService(servmgr, kServiceName);
    bool loadedOnDemand = false;
    if (remote == nullptr) {
        struct HDIDeviceManager *dm = HDIDeviceManagerGet();
        if (dm != nullptr && dm->LoadDevice != nullptr) {
            int32_t lrc = dm->LoadDevice(dm, kServiceName);
            std::printf("A2DP_PROBE load_device_rc=%d\n", lrc);
            if (lrc == HDF_SUCCESS) {
                loadedOnDemand = true;
                for (int i = 0; i < 15 && remote == nullptr; ++i) {
                    ::usleep(100000);
                    remote = servmgr->GetService(servmgr, kServiceName);
                }
            }
        }
        if (dm != nullptr) HDIDeviceManagerRelease(dm);
    }
    HDIServiceManagerRelease(servmgr);
    if (remote == nullptr) {
        std::printf("A2DP_PROBE_ERR step=get_service name=%s\n", kServiceName);
        return 2;
    }

    if (!HdfRemoteServiceSetInterfaceDesc(remote, kInterfaceDesc)) {
        std::printf("A2DP_PROBE_ERR step=set_interface_desc\n");
        HdfRemoteServiceRecycle(remote);
        return 3;
    }

    // 1. AUDIO_HDI_MGR_GET_ALL_ADAPTER (cmdId=1)
    struct HdfSBuf *data = HdfSbufTypedObtain(SBUF_IPC);
    struct HdfSBuf *reply = HdfSbufTypedObtain(SBUF_IPC);
    if (data == nullptr || reply == nullptr) {
        std::printf("A2DP_PROBE_ERR step=sbuf_alloc\n");
        if (data) HdfSbufRecycle(data);
        if (reply) HdfSbufRecycle(reply);
        HdfRemoteServiceRecycle(remote);
        return 4;
    }
    int32_t getAllRc = HDF_FAILURE;
    if (HdfRemoteServiceWriteInterfaceToken(remote, data)) {
        getAllRc = DispatchCall(remote, kCmdGetAllAdapters, data, reply);
    }
    HdfSbufRecycle(data);
    HdfSbufRecycle(reply);
    std::printf("A2DP_PROBE get_all_adapters_rc=%d\n", getAllRc);
    if (getAllRc != HDF_SUCCESS) {
        HdfRemoteServiceRecycle(remote);
        return 5;
    }

    // 2. AUDIO_HDI_MGR_LOAD_ADAPTER("bt_a2dp") -> dlopen + 33 dlsym + SetUp()
    data = HdfSbufTypedObtain(SBUF_IPC);
    reply = HdfSbufTypedObtain(SBUF_IPC);
    int32_t loadRc = HDF_FAILURE;
    if (data != nullptr && reply != nullptr &&
        HdfRemoteServiceWriteInterfaceToken(remote, data) &&
        HdfSbufWriteString(data, "bt_a2dp") &&
        HdfSbufWriteUint32(data, kPortOut)) {
        loadRc = DispatchCall(remote, kCmdLoadAdapter, data, reply);
    }
    if (data) HdfSbufRecycle(data);
    if (reply) HdfSbufRecycle(reply);
    std::printf("A2DP_PROBE load_bt_a2dp_rc=%d\n", loadRc);

    // 3. Always unload bt_a2dp cleanly if load succeeded
    int32_t unloadRc = 0;
    if (loadRc == HDF_SUCCESS) {
        data = HdfSbufTypedObtain(SBUF_IPC);
        reply = HdfSbufTypedObtain(SBUF_IPC);
        if (data != nullptr && reply != nullptr &&
            HdfRemoteServiceWriteInterfaceToken(remote, data) &&
            HdfSbufWriteString(data, "bt_a2dp")) {
            unloadRc = DispatchCall(remote, kCmdUnloadAdapter, data, reply);
        }
        if (data) HdfSbufRecycle(data);
        if (reply) HdfSbufRecycle(reply);
        std::printf("A2DP_PROBE unload_bt_a2dp_rc=%d\n", unloadRc);
    }

    HdfRemoteServiceRecycle(remote);
    if (loadedOnDemand) {
        struct HDIDeviceManager *dm = HDIDeviceManagerGet();
        if (dm != nullptr && dm->UnloadDevice != nullptr) {
            (void)dm->UnloadDevice(dm, kServiceName);
        }
        if (dm != nullptr) HDIDeviceManagerRelease(dm);
    }
    std::printf("A2DP_PROBE_OK get_all=%d load=%d unload=%d ondemand=%d\n",
                getAllRc, loadRc, unloadRc, loadedOnDemand ? 1 : 0);
    return 0;
}
