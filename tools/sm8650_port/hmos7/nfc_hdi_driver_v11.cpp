/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * nfc_hdi_driver_v11.cpp — Pure Apache-2.0 OpenHarmony HDF UHDF driver
 * (`libnfc_hdi_driver.z.so`) hosting `nfc_interface_service` (NFC V1.1) inside
 * `nfc_host` on HarmonyOS 7.0.0.111 (API 26) without Huawei Cross-DSO CFI.
 */
#include <hdf_base.h>
#include <hdf_device_desc.h>
#include <hdf_sbuf_ipc.h>
#include <hilog/log.h>
#include <object_collector.h>

#include "v1_1/infc_interface.h"

#undef LOG_DOMAIN
#undef LOG_TAG
#define LOG_DOMAIN 0xD002510
#define LOG_TAG "HOA_NFC11_DRV"

using OHOS::HDI::ObjectCollector;
using V11Nfc = OHOS::HDI::Nfc::V1_1::INfcInterface;

struct HdfNfcHost {
    struct IDeviceIoService ioService;
    OHOS::sptr<OHOS::IRemoteObject> stub;
};

static int32_t NfcDriverDispatch(struct HdfDeviceIoClient *client, int cmdId,
                                 struct HdfSBuf *data, struct HdfSBuf *reply)
{
    if (!client || !client->device || !client->device->service || !data || !reply) {
        return HDF_ERR_INVALID_PARAM;
    }
    auto *host = CONTAINER_OF(client->device->service, struct HdfNfcHost, ioService);
    if (!host || !host->stub) {
        return HDF_ERR_INVALID_OBJECT;
    }
    OHOS::MessageParcel *dataParcel = nullptr;
    OHOS::MessageParcel *replyParcel = nullptr;
    if (SbufToParcel(data, &dataParcel) != HDF_SUCCESS || !dataParcel ||
        SbufToParcel(reply, &replyParcel) != HDF_SUCCESS || !replyParcel) {
        return HDF_ERR_INVALID_PARAM;
    }
    OHOS::MessageOption option;
    return host->stub->SendRequest(static_cast<uint32_t>(cmdId), *dataParcel, *replyParcel, option);
}

static int HdfNfcDriverInit(struct HdfDeviceObject *)
{
    HILOG_INFO(LOG_CORE, "HdfNfcDriverInit ok");
    return HDF_SUCCESS;
}

static int HdfNfcDriverBind(struct HdfDeviceObject *deviceObject)
{
    if (!deviceObject) return HDF_ERR_INVALID_PARAM;
    auto *host = new (std::nothrow) HdfNfcHost();
    if (!host) return HDF_ERR_MALLOC_FAIL;

    auto service = V11Nfc::Get(true);
    if (!service) {
        HILOG_ERROR(LOG_CORE, "HdfNfcDriverBind: V1_1::INfcInterface::Get(true) returned null");
        delete host;
        return HDF_FAILURE;
    }
    host->stub = ObjectCollector::GetInstance().GetOrNewObject(service, V11Nfc::GetDescriptor());
    if (!host->stub) {
        HILOG_ERROR(LOG_CORE, "HdfNfcDriverBind: GetOrNewObject returned null");
        delete host;
        return HDF_FAILURE;
    }
    host->ioService.Dispatch = NfcDriverDispatch;
    host->ioService.Open = nullptr;
    host->ioService.Release = nullptr;
    deviceObject->service = &host->ioService;
    HILOG_INFO(LOG_CORE, "HdfNfcDriverBind success");
    return HDF_SUCCESS;
}

static void HdfNfcDriverRelease(struct HdfDeviceObject *deviceObject)
{
    if (!deviceObject || !deviceObject->service) return;
    auto *host = CONTAINER_OF(deviceObject->service, struct HdfNfcHost, ioService);
    deviceObject->service = nullptr;
    delete host;
}

extern "C" {
struct HdfDriverEntry g_nfcInterfaceDriverEntry = {
    .moduleVersion = 1,
    .moduleName = "nfc_interface_driver",
    .Bind = HdfNfcDriverBind,
    .Init = HdfNfcDriverInit,
    .Release = HdfNfcDriverRelease,
};
HDF_INIT(g_nfcInterfaceDriverEntry);
}
