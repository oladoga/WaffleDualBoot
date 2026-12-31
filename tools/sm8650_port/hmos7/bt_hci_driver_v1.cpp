/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure Apache-2.0 OpenHarmony Bluetooth HCI V1.0 UHDF Driver
 * (`libbluetooth_hci_hdi_driver.z.so`) for HarmonyOS 7.0.0.111 (API 26).
 *
 * Replaces Huawei's Cross-DSO CFI-locked driver cleanly so `blue_host`
 * (uid=3021, u:r:blue_host:s0) publishes `hci_interface_service` backed by
 * pure Apache-2.0 `libhci_interface_service_1.0.z.so` and HarmonyOS 7's
 * CFI-free `libbluetooth_hci_stub_1.0.z.so`.
 */
#include <hdf_base.h>
#include <hdf_device_desc.h>
#include <hdf_log.h>
#include <hdf_sbuf_ipc.h>
#include <object_collector.h>

#include "v1_0/hci_interface_stub.h"

#define HDF_LOG_TAG hoa_bt_hci_drv

using namespace OHOS::HDI::Bluetooth::Hci::V1_0;

struct HdfHciInterfaceHost {
    struct IDeviceIoService ioService;
    OHOS::sptr<OHOS::IRemoteObject> stub;

    HdfHciInterfaceHost()
    {
        ioService.object.objectId = 0;
        ioService.Open = nullptr;
        ioService.Release = nullptr;
        ioService.Dispatch = nullptr;
    }
};

static int32_t HciInterfaceDriverDispatch(struct HdfDeviceIoClient *client, int cmdId,
                                          struct HdfSBuf *data, struct HdfSBuf *reply)
{
    auto *host = CONTAINER_OF(client->device->service, struct HdfHciInterfaceHost, ioService);
    OHOS::MessageParcel *dataParcel = nullptr;
    OHOS::MessageParcel *replyParcel = nullptr;
    OHOS::MessageOption option;

    if (SbufToParcel(data, &dataParcel) != HDF_SUCCESS) {
        HDF_LOGE("%{public}s: invalid data sbuf", __func__);
        return HDF_ERR_INVALID_PARAM;
    }
    if (SbufToParcel(reply, &replyParcel) != HDF_SUCCESS) {
        HDF_LOGE("%{public}s: invalid reply sbuf", __func__);
        return HDF_ERR_INVALID_PARAM;
    }

    return host->stub->SendRequest(cmdId, *dataParcel, *replyParcel, option);
}

static int HdfHciInterfaceDriverInit(struct HdfDeviceObject *deviceObject)
{
    (void)deviceObject;
    HDF_LOGI("HdfHciInterfaceDriverInit enter");
    return HDF_SUCCESS;
}

static int HdfHciInterfaceDriverBind(struct HdfDeviceObject *deviceObject)
{
    HDF_LOGI("HdfHciInterfaceDriverBind enter");

    auto *host = new (std::nothrow) HdfHciInterfaceHost();
    if (host == nullptr) {
        HDF_LOGE("%{public}s: failed to allocate HdfHciInterfaceHost", __func__);
        return HDF_FAILURE;
    }

    host->ioService.Dispatch = HciInterfaceDriverDispatch;

    auto serviceImpl = IHciInterface::Get(true);
    if (serviceImpl == nullptr) {
        HDF_LOGE("%{public}s: IHciInterface::Get(true) returned null", __func__);
        delete host;
        return HDF_FAILURE;
    }

    host->stub = OHOS::HDI::ObjectCollector::GetInstance().GetOrNewObject(
        serviceImpl, IHciInterface::GetDescriptor());
    if (host->stub == nullptr) {
        HDF_LOGE("%{public}s: failed to create stub object", __func__);
        delete host;
        return HDF_FAILURE;
    }

    deviceObject->service = &host->ioService;
    HDF_LOGI("HdfHciInterfaceDriverBind success");
    return HDF_SUCCESS;
}

static void HdfHciInterfaceDriverRelease(struct HdfDeviceObject *deviceObject)
{
    HDF_LOGI("HdfHciInterfaceDriverRelease enter");
    if (deviceObject->service == nullptr) {
        return;
    }
    auto *host = CONTAINER_OF(deviceObject->service, struct HdfHciInterfaceHost, ioService);
    delete host;
    deviceObject->service = nullptr;
}

static struct HdfDriverEntry g_hciInterfaceDriverEntry = {
    .moduleVersion = 1,
    .moduleName = "bluetooth_hci",
    .Bind = HdfHciInterfaceDriverBind,
    .Init = HdfHciInterfaceDriverInit,
    .Release = HdfHciInterfaceDriverRelease,
};

#ifdef __cplusplus
extern "C" {
#endif
HDF_INIT(g_hciInterfaceDriverEntry);
#ifdef __cplusplus
}
#endif
