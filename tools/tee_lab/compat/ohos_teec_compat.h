/*
 * ADR-001-V9c: HarmonyOS GlobalPlatform TEE Client API compatibility shim
 * backed by real OP-TEE libteec.so (/dev/tee0 -> EL3 SMC -> S-EL1 OP-TEE OS).
 *
 * Maps all 9 standard GP Client API functions exported by commercial
 * HarmonyOS libteec.so / libteec_vendor.so, and explicitly classifies
 * Huawei-proprietary extensions (.sec loader, Agent RPC) without faking them.
 */
#ifndef OHOS_TEEC_COMPAT_H
#define OHOS_TEEC_COMPAT_H

#include <stdint.h>
#include <stddef.h>
#include <tee_client_api.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Standard GP 9-function surface (1:1 ABI match with OP-TEE libteec.so) */
TEEC_Result OHOS_TEEC_InitializeContext(const char *name, TEEC_Context *context);
void        OHOS_TEEC_FinalizeContext(TEEC_Context *context);
TEEC_Result OHOS_TEEC_RegisterSharedMemory(TEEC_Context *context, TEEC_SharedMemory *sharedMem);
TEEC_Result OHOS_TEEC_AllocateSharedMemory(TEEC_Context *context, TEEC_SharedMemory *sharedMem);
void        OHOS_TEEC_ReleaseSharedMemory(TEEC_SharedMemory *sharedMem);
TEEC_Result OHOS_TEEC_OpenSession(TEEC_Context *context, TEEC_Session *session,
                                  const TEEC_UUID *destination, uint32_t connectionMethod,
                                  const void *connectionData, TEEC_Operation *operation,
                                  uint32_t *returnOrigin);
void        OHOS_TEEC_CloseSession(TEEC_Session *session);
TEEC_Result OHOS_TEEC_InvokeCommand(TEEC_Session *session, uint32_t commandID,
                                    TEEC_Operation *operation, uint32_t *returnOrigin);
void        OHOS_TEEC_RequestCancellation(TEEC_Operation *operation);

/* Huawei HarmonyOS extensions (explicitly classified, never faked) */
uint32_t    OHOS_TEEC_GetTEEVersion(void);
TEEC_Result OHOS_TEEC_SendSecfile(const char *path, TEEC_Session *session);
TEEC_Result OHOS_TEEC_EXT_RegisterAgent(uint32_t agentId, int *devFd, void **buffer);

#ifdef __cplusplus
}
#endif

#endif /* OHOS_TEEC_COMPAT_H */
