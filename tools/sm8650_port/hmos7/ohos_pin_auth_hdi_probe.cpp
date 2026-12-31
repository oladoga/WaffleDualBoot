/* SPDX-License-Identifier: Apache-2.0 */
/* Diag-only RAM probe for HarmonyOS 7 PinAuth V3.0 HDI (`pin_auth_interface_service`).
 * Links the authentic HMOS 7 `libpin_auth_proxy_3.0.z.so` and calls `GetExecutorList`
 * to prove our pure-software Apache-2.0 zero-CFI `libpin_auth_interface_service_3.0.z.so`
 * and `libpin_auth_driver.z.so` register cleanly in `pin_auth_host` without SIGILL/CFI crash.
 * NEVER shipped in production boot.img.
 */
#include <cstdio>
#include <vector>
#include "v3_0/ipin_auth_interface.h"

int main()
{
    using namespace OHOS::HDI::PinAuth::V3_0;
    auto proxy = IPinAuthInterface::Get(false);
    if (proxy == nullptr) {
        std::printf("PIN_AUTH_PROBE_ERR step=get_proxy\n");
        return 1;
    }

    std::vector<OHOS::sptr<IAllInOneExecutor>> allInOne;
    std::vector<OHOS::sptr<IVerifier>> verifiers;
    std::vector<OHOS::sptr<ICollector>> collectors;
    int32_t rc = proxy->GetExecutorList(allInOne, verifiers, collectors);
    std::printf("PIN_AUTH_PROBE get_executor_list_rc=%d all_in_one=%zu verifiers=%zu collectors=%zu\n",
                rc, allInOne.size(), verifiers.size(), collectors.size());
    if (rc != 0 || allInOne.empty()) {
        return 2;
    }

    ExecutorInfo info = {};
    int32_t infoRc = allInOne[0]->GetExecutorInfo(info);
    std::printf("PIN_AUTH_PROBE_OK info_rc=%d sensor_id=%u auth_type=%d esl=%d pubkey_len=%zu\n",
                infoRc, info.sensorId, static_cast<int>(info.authType),
                static_cast<int>(info.esl), info.publicKey.size());
    return (infoRc == 0 && !info.publicKey.empty()) ? 0 : 3;
}
