/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * ril_hdi_driver_v15.cpp — Pure Apache-2.0 HDF driver (`libril_driver.z.so`)
 * for HarmonyOS 7 `riladapter_host` (`ril_service`), zero Huawei CFI.
 */
#include <cstdint>
#include <new>

#include <hdf_base.h>
#include <hdf_device_desc.h>
#include <hdf_sbuf_ipc.h>
#include <hilog/log.h>
#include <object_collector.h>

#include "v1_5/iril.h"

using V15Ril = OHOS::HDI::Ril::V1_5::IRil;

struct HdfRilHost {
    struct IDeviceIoService ioService;
    OHOS::sptr<OHOS::IRemoteObject> stub;
};

static int32_t RilDriverDispatch(struct HdfDeviceIoClient *client, int cmdId,
                                 struct HdfSBuf *data, struct HdfSBuf *reply)
{
    auto *host = CONTAINER_OF(client->device->service, struct HdfRilHost, ioService);
    if (!host || !host->stub) return HDF_ERR_INVALID_PARAM;

    OHOS::MessageParcel *dataParcel = nullptr;
    OHOS::MessageParcel *replyParcel = nullptr;
    if (SbufToParcel(data, &dataParcel) != HDF_SUCCESS ||
        SbufToParcel(reply, &replyParcel) != HDF_SUCCESS ||
        !dataParcel || !replyParcel) {
        return HDF_ERR_INVALID_PARAM;
    }

    OHOS::MessageOption option;
    return host->stub->SendRequest(static_cast<uint32_t>(cmdId), *dataParcel, *replyParcel, option);
}

static int HdfRilDriverInit(struct HdfDeviceObject *deviceObject)
{
    (void)deviceObject;
    return HDF_SUCCESS;
}

static int HdfRilDriverBind(struct HdfDeviceObject *deviceObject)
{
    auto *host = new (std::nothrow) HdfRilHost();
    if (!host) return HDF_ERR_MALLOC_FAIL;

    host->ioService.Dispatch = RilDriverDispatch;
    host->ioService.Open = nullptr;
    host->ioService.Release = nullptr;

    auto serviceImpl = V15Ril::Get(true);
    if (!serviceImpl) {
        delete host;
        return HDF_FAILURE;
    }

    host->stub = OHOS::HDI::ObjectCollector::GetInstance().GetOrNewObject(
        serviceImpl, V15Ril::GetDescriptor());
    if (!host->stub) {
        delete host;
        return HDF_FAILURE;
    }

    deviceObject->service = &host->ioService;
    return HDF_SUCCESS;
}

static void HdfRilDriverRelease(struct HdfDeviceObject *deviceObject)
{
    if (!deviceObject || !deviceObject->service) return;
    auto *host = CONTAINER_OF(deviceObject->service, struct HdfRilHost, ioService);
    delete host;
    deviceObject->service = nullptr;
}

static struct HdfDriverEntry g_rilDriverEntry = {
    .moduleVersion = 1,
    .moduleName = "ril_service",
    .Bind = HdfRilDriverBind,
    .Init = HdfRilDriverInit,
    .Release = HdfRilDriverRelease,
};

extern "C" {
HDF_INIT(g_rilDriverEntry);
}
