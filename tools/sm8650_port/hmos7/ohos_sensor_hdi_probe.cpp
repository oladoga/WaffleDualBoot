/*
 * Copyright (c) 2026 HarmonyOnAndroid contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Diag-only HarmonyOS 7 Sensor HDI V3.0 RAM probe (hoa_ohos_sensor_probe).
 * Links authentic HMOS 7 libsensor_proxy_3.0.z.so, queries sensor_interface_service
 * for all mapped SM8650 hardware sensors, and reports Accel/Gyro/Mag/ALS/Proximity
 * coverage. NEVER shipped in prod boot images.
 */

#include <cstdio>
#include <vector>
#include "v3_0/isensor_interface.h"

int main()
{
    using namespace OHOS::HDI::Sensor::V3_0;
    auto svc = ISensorInterface::Get(false);
    if (svc == nullptr) {
        std::printf("SENSOR_PROBE_ERR get_service=null\n");
        return 2;
    }

    std::vector<HdfSensorInformation> infos;
    int32_t rc = svc->GetAllSensorInfo(infos);
    std::printf("SENSOR_PROBE get_all_rc=%d count=%zu\n", rc, infos.size());
    if (rc != 0) {
        return 3;
    }

    bool hasAccel = false, hasGyro = false, hasMag = false, hasAls = false, hasProx = false;
    for (const auto &s : infos) {
        int32_t tid = s.deviceSensorInfo.sensorType;
        if (tid == HDF_SENSOR_TYPE_ACCELEROMETER) hasAccel = true;
        if (tid == HDF_SENSOR_TYPE_GYROSCOPE) hasGyro = true;
        if (tid == HDF_SENSOR_TYPE_MAGNETIC_FIELD) hasMag = true;
        if (tid == HDF_SENSOR_TYPE_AMBIENT_LIGHT) hasAls = true;
        if (tid == HDF_SENSOR_TYPE_PROXIMITY) hasProx = true;
        std::printf("  sensor type=%d name=%s vendor=%s maxRange=%.2f minDelay=%lld\n",
                    tid, s.sensorName.c_str(), s.vendorName.c_str(),
                    static_cast<double>(s.maxRange),
                    static_cast<long long>(s.minDelay));
    }

    std::printf("SENSOR_PROBE_SUMMARY count=%zu accel=%d gyro=%d mag=%d als=%d prox=%d\n",
                infos.size(), hasAccel ? 1 : 0, hasGyro ? 1 : 0, hasMag ? 1 : 0,
                hasAls ? 1 : 0, hasProx ? 1 : 0);
    if (infos.size() >= 3 && hasAccel && hasAls && hasProx) {
        std::printf("SENSOR_PROBE_PASS\n");
        return 0;
    }
    return 4;
}
