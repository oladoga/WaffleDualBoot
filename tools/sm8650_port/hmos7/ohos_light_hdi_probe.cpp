/*
 * Copyright (c) 2026 HarmonyOnAndroid contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Diag-only HarmonyOS 7 Light HDI V1.0 RAM probe (hoa_ohos_light_probe).
 * Links authentic HMOS 7 liblight_proxy_1.0.z.so, queries light_interface_service
 * for available lights, and verifies TurnOffLight(HDF_LIGHT_ID_BATTERY) succeeds.
 * NEVER shipped in prod boot images.
 */

#include <cstdio>
#include <vector>
#include "v1_0/ilight_interface.h"

int main()
{
    using namespace OHOS::HDI::Light::V1_0;
    auto svc = ILightInterface::Get(false);
    if (svc == nullptr) {
        std::printf("LIGHT_PROBE_ERR get_service=null\n");
        return 2;
    }

    std::vector<HdfLightInfo> infos;
    int32_t rc = svc->GetLightInfo(infos);
    std::printf("LIGHT_PROBE get_info_rc=%d count=%zu\n", rc, infos.size());
    if (rc != 0 || infos.empty()) {
        return 3;
    }
    for (const auto &l : infos) {
        std::printf("  light id=%d name=%s num=%d type=%d\n",
                    l.lightId, l.lightName.c_str(), l.lightNumber, l.lightType);
    }

    int32_t offRc = svc->TurnOffLight(HDF_LIGHT_ID_BATTERY);
    std::printf("LIGHT_PROBE turn_off_battery_rc=%d\n", offRc);
    if (offRc != 0) {
        return 4;
    }
    std::printf("LIGHT_PROBE_PASS\n");
    return 0;
}
