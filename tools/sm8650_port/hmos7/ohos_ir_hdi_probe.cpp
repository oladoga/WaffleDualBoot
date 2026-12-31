/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * ohos_ir_hdi_probe.cpp — diag-only RAM probe (`hoa_ohos_ir_probe`) linking
 * authentic HMOS 7.0.0.111 `libconsumerir_proxy_1.0.z.so` to verify end-to-end
 * `consumerir_host` (`consumerir_service`) + `/dev/oplus_consumer_ir`.
 *
 * NEVER shipped in `prod` boot images.
 */
#include <cstdio>
#include <vector>

#include "v1_0/consumer_ir.h"

using OHOS::HDI::Consumerir::V1_0::ConsumerIr;
using OHOS::HDI::Consumerir::V1_0::ConsumerIrFreqRange;

int main(void)
{
    auto ir = ConsumerIr::Get("consumerir_service", false);
    if (!ir) {
        ir = ConsumerIr::Get(false);
    }
    if (!ir) {
        std::printf("HOA_OHOS_IR_PROBE_FAIL get_service=null\n");
        return 2;
    }
    uint32_t maj = 0, min = 0;
    int32_t rc_ver = ir->GetVersion(maj, min);

    bool has_ir = false;
    std::vector<ConsumerIrFreqRange> ranges;
    int32_t rc_freq = ir->GetCarrierFreqs(has_ir, ranges);

    int32_t rmin = ranges.empty() ? 0 : ranges[0].min;
    int32_t rmax = ranges.empty() ? 0 : ranges[0].max;
    std::printf(
        "HOA_OHOS_IR_PROBE ver=%u.%u(rc=%d) has_ir=%d ranges=%zu(%d..%dHz) rc_freq=%d\n",
        maj, min, rc_ver, has_ir ? 1 : 0, ranges.size(), rmin, rmax, rc_freq);
    return (rc_ver == 0 && rc_freq == 0 && has_ir) ? 0 : 1;
}
