#ifndef USER_TA_HEADER_DEFINES_H
#define USER_TA_HEADER_DEFINES_H

#include "hoa_tee_ta.h"

#define TA_UUID HOA_TEE_TA_UUID

#define TA_FLAGS            (TA_FLAG_EXEC_DDR)
#define TA_STACK_SIZE       (32 * 1024)
#define TA_DATA_SIZE        (256 * 1024)
#define TA_VERSION          "1.0"
#define TA_DESCRIPTION      "HarmonyOnAndroid V9 Real OP-TEE S-EL0 Test and HUKS TA"

#endif /* USER_TA_HEADER_DEFINES_H */
