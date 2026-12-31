/*
 * ADR-001-V9c: HarmonyOS GlobalPlatform TEE Client API -> OP-TEE bridge.
 * LAB_ONLY_NOT_DEVICE_EVIDENCE.
 */
#include "ohos_teec_compat.h"
#include <string.h>

TEEC_Result OHOS_TEEC_InitializeContext(const char *name, TEEC_Context *context)
{
    return TEEC_InitializeContext(name, context);
}

void OHOS_TEEC_FinalizeContext(TEEC_Context *context)
{
    TEEC_FinalizeContext(context);
}

TEEC_Result OHOS_TEEC_RegisterSharedMemory(TEEC_Context *context, TEEC_SharedMemory *sharedMem)
{
    return TEEC_RegisterSharedMemory(context, sharedMem);
}

TEEC_Result OHOS_TEEC_AllocateSharedMemory(TEEC_Context *context, TEEC_SharedMemory *sharedMem)
{
    return TEEC_AllocateSharedMemory(context, sharedMem);
}

void OHOS_TEEC_ReleaseSharedMemory(TEEC_SharedMemory *sharedMem)
{
    TEEC_ReleaseSharedMemory(sharedMem);
}

TEEC_Result OHOS_TEEC_OpenSession(TEEC_Context *context, TEEC_Session *session,
                                  const TEEC_UUID *destination, uint32_t connectionMethod,
                                  const void *connectionData, TEEC_Operation *operation,
                                  uint32_t *returnOrigin)
{
    return TEEC_OpenSession(context, session, destination, connectionMethod,
                            connectionData, operation, returnOrigin);
}

void OHOS_TEEC_CloseSession(TEEC_Session *session)
{
    TEEC_CloseSession(session);
}

TEEC_Result OHOS_TEEC_InvokeCommand(TEEC_Session *session, uint32_t commandID,
                                    TEEC_Operation *operation, uint32_t *returnOrigin)
{
    return TEEC_InvokeCommand(session, commandID, operation, returnOrigin);
}

void OHOS_TEEC_RequestCancellation(TEEC_Operation *operation)
{
    TEEC_RequestCancellation(operation);
}

uint32_t OHOS_TEEC_GetTEEVersion(void)
{
    /* OP-TEE GP TEE Client API v1.1 backend identifier (non-iTrustee) */
    return 0x00010100u;
}

TEEC_Result OHOS_TEEC_SendSecfile(const char *path, TEEC_Session *session)
{
    /*
     * Commercial Huawei .sec TAs are encrypted/signed for Kirin iTrustee and
     * MUST NOT be spoofed or silently accepted by an OP-TEE backend.
     */
    (void)path;
    (void)session;
    return TEEC_ERROR_NOT_SUPPORTED;
}

TEEC_Result OHOS_TEEC_EXT_RegisterAgent(uint32_t agentId, int *devFd, void **buffer)
{
    /*
     * iTrustee /dev/tc_ns_client Agent RPC (TC_NS_CLIENT_IOCTL_REGISTER_AGENT)
     * has no 1:1 equivalent in standard OP-TEE (OP-TEE uses tee-supplicant RPC).
     */
    (void)agentId;
    (void)devFd;
    (void)buffer;
    return TEEC_ERROR_NOT_SUPPORTED;
}
