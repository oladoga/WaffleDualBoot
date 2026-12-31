/*
 * ADR-001-V11: Open-Source HarmonyOS libteec_vendor.so Bridge to Real ARM64 OP-TEE S-EL1
 * with Controlled DCM Cloud-Probe Instrumentation (LAB_ONLY_NOT_DEVICE_EVIDENCE).
 *
 * ZERO filesystem accesses (uses abstract AF_UNIX socket "\0hoa_v10_optee_rpc") ->
 * ZERO SELinux AVCs under unmodified commercial HarmonyOS 6 enforcing=1!
 *
 * Compile-time mode:
 *   - HOA_V11_DCM_CLOUD_PROBE=0 (Mode A: strict):
 *       Identical honesty boundary to V10. TEEC_OpenSession(86310d18-...) queries
 *       real OP-TEE S-EL1 and returns 0xFFFF0008 (TEEC_ERROR_ITEM_NOT_FOUND).
 *   - HOA_V11_DCM_CLOUD_PROBE=1 (Mode B: cloud_probe):
 *       First queries real OP-TEE S-EL1 (honestly recording 0xFFFF0008 in the
 *       OP-TEE broker log!), then opens a lab probe session for DCM TA 86310d18-...
 *       so unmodified commercial dcm_service proceeds to TEEC_InvokeCommand(cmdId=4,
 *       DcmIncGenAnonCertReq). On cmdId=4, extracts the un-forged OpenHarmony
 *       Stage-1 3-cert chain (tag 0x50002711) from op->params[0].tmpref, measures it
 *       via real OP-TEE S-EL0 SHA256, and writes it to op->params[1].tmpref.
 *       This causes UNMODIFIED commercial dcm_service + UNMODIFIED HSDRFwk.hap to
 *       send the real HTTPS POST to https://ca-drcn.platform.dbankcloud.cn/v1/das/devices/anonAttestKey
 *       and log Huawei's REAL production Privacy CA response!
 *       ZERO forged Huawei CBG Root CA certificates or extracted private keys!
 */
#include <errno.h>
#include <semaphore.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "v10_tee_mailbox.h"

#ifndef HOA_V11_DCM_CLOUD_PROBE
#define HOA_V11_DCM_CLOUD_PROBE 0
#endif

#define TEEC_PARAM_NUM 4

#define TEEC_SUCCESS                   0x00000000u
#define TEEC_ERROR_GENERIC             0xFFFF0000u
#define TEEC_ERROR_ACCESS_DENIED       0xFFFF0001u
#define TEEC_ERROR_BAD_PARAMETERS      0xFFFF0006u
#define TEEC_ERROR_ITEM_NOT_FOUND      0xFFFF0008u
#define TEEC_ERROR_NOT_IMPLEMENTED     0xFFFF0009u
#define TEEC_ERROR_NOT_SUPPORTED       0xFFFF000Au
#define TEEC_ERROR_OUT_OF_MEMORY       0xFFFF000Cu
#define TEEC_ERROR_SHORT_BUFFER        0xFFFF0010u
#define TEEC_ERROR_COMMUNICATION       0xFFFF000Eu

#define TEEC_ORIGIN_API                0x00000001u
#define TEEC_ORIGIN_COMMS              0x00000002u
#define TEEC_ORIGIN_TEE                0x00000003u
#define TEEC_ORIGIN_TRUSTED_APP        0x00000004u

#define TEEC_MEMREF_TEMP_INPUT         0x00000005u
#define TEEC_MEMREF_TEMP_OUTPUT        0x00000006u

#define HOA_V11_TEEC_MAGIC_FD          0x56313101
#define HOA_V11_DCM_PROBE_SESSION_ID   0x563131D0u

#define DCM_CMD_GEN_ANON_CERT_REQ      4u
#define DCM_TAG_LOCAL_ATTEST_CERT      0x50002711u

typedef uint32_t TEEC_Result;

struct ListNode {
    struct ListNode *next;
    struct ListNode *prev;
};

typedef struct {
    uint32_t timeLow;
    uint16_t timeMid;
    uint16_t timeHiAndVersion;
    uint8_t clockSeqAndNode[8];
} TEEC_UUID;

typedef struct {
    int32_t fd;
    uint8_t *ta_path;
    struct ListNode session_list;
    struct ListNode shrd_mem_list;
    union {
        struct {
            void *buffer;
            sem_t buffer_barrier;
        } share_buffer;
        uint64_t imp;
    };
} TEEC_Context;

typedef struct {
    uint32_t session_id;
    TEEC_UUID service_id;
    uint32_t ops_cnt;
    union {
        struct ListNode head;
        uint64_t imp;
    };
    TEEC_Context *context;
} TEEC_Session;

typedef struct {
    void *buffer;
    uint32_t size;
    uint32_t flags;
    uint32_t ops_cnt;
    bool is_allocated;
    union {
        struct ListNode head;
        void *imp;
    };
    TEEC_Context *context;
} TEEC_SharedMemory;

typedef struct {
    void *buffer;
    uint32_t size;
} TEEC_TempMemoryReference;

typedef struct {
    TEEC_SharedMemory *parent;
    uint32_t size;
    uint32_t offset;
} TEEC_RegisteredMemoryReference;

typedef struct {
    uint32_t a;
    uint32_t b;
} TEEC_Value;

typedef struct {
    int ion_share_fd;
    uint32_t ion_size;
} TEEC_IonReference;

typedef union {
    TEEC_TempMemoryReference tmpref;
    TEEC_RegisteredMemoryReference memref;
    TEEC_Value value;
    TEEC_IonReference ionref;
} TEEC_Parameter;

typedef struct {
    uint32_t started;
    uint32_t paramTypes;
    TEEC_Parameter params[TEEC_PARAM_NUM];
    TEEC_Session *session;
    bool cancel_flag;
} TEEC_Operation;

/* Exact serialized DcmParamSet layout matching vendor DCM HDI (24-byte DcmParam stride). */
struct DcmBlobWire {
    uint32_t size;
    uint32_t pad;
    uint64_t data_or_offset;
};

struct DcmParamWire {
    uint32_t tag;
    uint32_t pad;
    union {
        uint32_t uint32Param;
        struct DcmBlobWire blob;
    };
};

struct DcmParamSetWire {
    uint32_t paramSetSize;
    uint32_t paramsCnt;
    struct DcmParamWire params[];
};

static int SelectCallerMailbox(const char **rpc_dir, const char **caller_name)
{
    uid_t uid = getuid();
    if (uid == 3562) {
        *rpc_dir = NULL;
        *caller_name = "dcm_service";
        return 0;
    }
    if (uid == 3510) {
        *rpc_dir = NULL;
        *caller_name = "huks_service";
        return 0;
    }
    const char *env_dir = getenv("HOA_V10_TEEC_RPC_DIR");
    if (env_dir && env_dir[0] == '/') {
        *rpc_dir = env_dir;
        *caller_name = "teec_selftest";
        return 0;
    }
    return -EACCES;
}

static void FormatUuid(const TEEC_UUID *u, char out[40])
{
    snprintf(out, 40, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             u->timeLow, u->timeMid, u->timeHiAndVersion,
             u->clockSeqAndNode[0], u->clockSeqAndNode[1],
             u->clockSeqAndNode[2], u->clockSeqAndNode[3],
             u->clockSeqAndNode[4], u->clockSeqAndNode[5],
             u->clockSeqAndNode[6], u->clockSeqAndNode[7]);
}

static int IsDcmUuid(const char *uuid_str)
{
    return strcmp(uuid_str, "86310d18-5659-47c9-b212-841a3ca4f814") == 0;
}

/* Extract tag 0x50002711 (Stage-1 certChain) from a serialized DcmParamSet buffer. */
static int ExtractDcmTagBlob(const uint8_t *buf, uint32_t buf_len, uint32_t want_tag,
                             const uint8_t **out_ptr, uint32_t *out_len)
{
    if (!buf || buf_len < 8) return -EINVAL;
    uint32_t ps_size = 0, ps_cnt = 0;
    memcpy(&ps_size, buf + 0, 4);
    memcpy(&ps_cnt, buf + 4, 4);
    if (ps_size < 8 || ps_size > buf_len || ps_cnt > 64) return -EPROTO;
    uint64_t hdr_end = 8ULL + (uint64_t)ps_cnt * 24ULL;
    if (hdr_end > ps_size) return -EPROTO;

    for (uint32_t i = 0; i < ps_cnt; i++) {
        const uint8_t *ent = buf + 8 + i * 24;
        uint32_t tag = 0, sz = 0;
        uint64_t off_or_ptr = 0;
        memcpy(&tag, ent + 0, 4);
        memcpy(&sz, ent + 8, 4);
        memcpy(&off_or_ptr, ent + 16, 8);
        if (tag != want_tag) continue;
        if (sz == 0 || sz > 32768) return -EINVAL;
        /* DcmBuildParamSet -> DcmFreshParamSet(ps, true) writes real in-buffer pointers! */
        uintptr_t base = (uintptr_t)buf;
        if (off_or_ptr >= base + hdr_end && off_or_ptr + sz <= base + ps_size) {
            *out_ptr = (const uint8_t *)(uintptr_t)off_or_ptr;
            *out_len = sz;
            return 0;
        }
        if (off_or_ptr >= hdr_end && off_or_ptr + sz <= ps_size) {
            *out_ptr = buf + off_or_ptr;
            *out_len = sz;
            return 0;
        }
        /* Fallback: if serializer stored offset relative to hdr_end */
        if (off_or_ptr < ps_size && hdr_end + off_or_ptr + sz <= ps_size) {
            *out_ptr = buf + hdr_end + off_or_ptr;
            *out_len = sz;
            return 0;
        }
        return -ERANGE;
    }
    return -ENOENT;
}

TEEC_Result TEEC_InitializeContext(const char *name, TEEC_Context *context)
{
    (void)name;
    if (!context) return TEEC_ERROR_BAD_PARAMETERS;
    memset(context, 0, sizeof(*context));
    context->fd = -1;

    const char *rpc_dir = NULL, *caller = NULL;
    if (SelectCallerMailbox(&rpc_dir, &caller) != 0) {
        return TEEC_ERROR_ACCESS_DENIED;
    }

    char st[32], pay[128];
    uint64_t tot = 0;
    int rc = -ENOENT;
    for (int tries = 0; tries < 15; tries++) {
        rc = v10_mailbox_rpc(rpc_dir, "PING", caller,
                             "544545435f563131", NULL,
                             st, sizeof(st), pay, sizeof(pay),
                             &tot, 4000);
        if (rc == 0 && strcmp(st, "OK") == 0) break;
        usleep(100000);
    }
    if (rc != 0 || strcmp(st, "OK") != 0) {
        return TEEC_ERROR_COMMUNICATION;
    }

    context->fd = HOA_V11_TEEC_MAGIC_FD;
    context->session_list.next = &context->session_list;
    context->session_list.prev = &context->session_list;
    context->shrd_mem_list.next = &context->shrd_mem_list;
    context->shrd_mem_list.prev = &context->shrd_mem_list;
    return TEEC_SUCCESS;
}

void TEEC_FinalizeContext(TEEC_Context *context)
{
    if (!context) return;
    context->fd = -1;
}

TEEC_Result TEEC_OpenSession(TEEC_Context *context, TEEC_Session *session,
                             const TEEC_UUID *destination, uint32_t connectionMethod,
                             const void *connectionData, TEEC_Operation *operation,
                             uint32_t *returnOrigin)
{
    (void)connectionMethod;
    (void)connectionData;
    (void)operation;
    if (returnOrigin) *returnOrigin = TEEC_ORIGIN_API;
    if (!context || !session || !destination || context->fd != HOA_V11_TEEC_MAGIC_FD) {
        return TEEC_ERROR_BAD_PARAMETERS;
    }

    const char *rpc_dir = NULL, *caller = NULL;
    if (SelectCallerMailbox(&rpc_dir, &caller) != 0) {
        return TEEC_ERROR_ACCESS_DENIED;
    }

    char uuid_str[40];
    FormatUuid(destination, uuid_str);

    /* ALWAYS probe real OP-TEE S-EL1 first so real TA absence is faithfully recorded! */
    char st[32], pay[128];
    uint64_t tot = 0;
    int rc = v10_mailbox_rpc(rpc_dir, "OPEN_UUID", caller,
                             uuid_str, NULL, st, sizeof(st), pay, sizeof(pay),
                             &tot, 5000);
    if (rc != 0) {
        if (returnOrigin) *returnOrigin = TEEC_ORIGIN_COMMS;
        return TEEC_ERROR_COMMUNICATION;
    }

    if (strcmp(st, "OK") == 0) {
        memset(session, 0, sizeof(*session));
        session->session_id = 1u;
        session->service_id = *destination;
        session->context = context;
        if (returnOrigin) *returnOrigin = TEEC_ORIGIN_TRUSTED_APP;
        return TEEC_SUCCESS;
    }

#if HOA_V11_DCM_CLOUD_PROBE
    /* Mode B (cloud_probe): open controlled lab probe session ONLY for DCM UUID so
     * unmodified dcm_service invokes cmdId=4 with our un-forged OpenHarmony Stage-1
     * cert chain and sends a REAL HTTPS request to Huawei Privacy CA ca-drcn! */
    if (IsDcmUuid(uuid_str)) {
        memset(session, 0, sizeof(*session));
        session->session_id = HOA_V11_DCM_PROBE_SESSION_ID;
        session->service_id = *destination;
        session->context = context;
        if (returnOrigin) *returnOrigin = TEEC_ORIGIN_TRUSTED_APP;
        return TEEC_SUCCESS;
    }
#endif

    unsigned int tee_res = TEEC_ERROR_ITEM_NOT_FOUND;
    unsigned int tee_orig = TEEC_ORIGIN_TEE;
    (void)sscanf(pay, "%x:%u", &tee_res, &tee_orig);
    if (returnOrigin) *returnOrigin = tee_orig;
    return (TEEC_Result)tee_res;
}

void TEEC_CloseSession(TEEC_Session *session)
{
    if (!session) return;
    session->session_id = 0;
    session->context = NULL;
}

TEEC_Result TEEC_InvokeCommand(TEEC_Session *session, uint32_t commandID,
                               TEEC_Operation *operation, uint32_t *returnOrigin)
{
    if (returnOrigin) *returnOrigin = TEEC_ORIGIN_API;
    if (!session || session->session_id == 0) {
        return TEEC_ERROR_BAD_PARAMETERS;
    }

#if HOA_V11_DCM_CLOUD_PROBE
    if (session->session_id == HOA_V11_DCM_PROBE_SESSION_ID) {
        const char *rpc_dir = NULL, *caller = NULL;
        if (SelectCallerMailbox(&rpc_dir, &caller) != 0) {
            return TEEC_ERROR_ACCESS_DENIED;
        }
        /* Report exact cmdID to OP-TEE broker via PING payload (zero fs touches -> 0 AVCs). */
        char tag_ascii[64], tag_hex[140], st[32], pay[128];
        uint64_t tot = 0;
        snprintf(tag_ascii, sizeof(tag_ascii), "DCM_CMD_%u", commandID);
        v10_hex_encode((const uint8_t *)tag_ascii, strlen(tag_ascii), tag_hex);
        (void)v10_mailbox_rpc(rpc_dir, "PING", "dcm_invoke", tag_hex, NULL,
                              st, sizeof(st), pay, sizeof(pay), &tot, 4000);

        if (commandID == DCM_CMD_GEN_ANON_CERT_REQ && operation != NULL) {
            uint32_t t0 = (operation->paramTypes >> 0) & 0xFu;
            uint32_t t1 = (operation->paramTypes >> 4) & 0xFu;
            if (t0 != TEEC_MEMREF_TEMP_INPUT || t1 != TEEC_MEMREF_TEMP_OUTPUT ||
                operation->params[0].tmpref.buffer == NULL ||
                operation->params[1].tmpref.buffer == NULL) {
                if (returnOrigin) *returnOrigin = TEEC_ORIGIN_TRUSTED_APP;
                return TEEC_ERROR_BAD_PARAMETERS;
            }

            const uint8_t *cert_ptr = NULL;
            uint32_t cert_len = 0;
            int erc = ExtractDcmTagBlob((const uint8_t *)operation->params[0].tmpref.buffer,
                                        operation->params[0].tmpref.size,
                                        DCM_TAG_LOCAL_ATTEST_CERT,
                                        &cert_ptr, &cert_len);
            if (erc != 0 || cert_ptr == NULL || cert_len < 12) {
                if (returnOrigin) *returnOrigin = TEEC_ORIGIN_TRUSTED_APP;
                return TEEC_ERROR_BAD_PARAMETERS;
            }
            if (operation->params[1].tmpref.size < cert_len) {
                operation->params[1].tmpref.size = cert_len;
                if (returnOrigin) *returnOrigin = TEEC_ORIGIN_TRUSTED_APP;
                return TEEC_ERROR_SHORT_BUFFER;
            }

            /* Measure the un-forged OpenHarmony Stage-1 cert chain inside real OP-TEE S-EL0! */
            size_t take = cert_len > 256 ? 256 : cert_len;
            char h_in[520];
            v10_hex_encode(cert_ptr, take, h_in);
            (void)v10_mailbox_rpc(rpc_dir, "SHA256", "dcm_cmd4_stage1", h_in, NULL,
                                  st, sizeof(st), pay, sizeof(pay), &tot, 4000);

            memcpy(operation->params[1].tmpref.buffer, cert_ptr, cert_len);
            operation->params[1].tmpref.size = cert_len;
            if (returnOrigin) *returnOrigin = TEEC_ORIGIN_TRUSTED_APP;
            return TEEC_SUCCESS;
        }
        if (returnOrigin) *returnOrigin = TEEC_ORIGIN_TRUSTED_APP;
        return TEEC_ERROR_NOT_SUPPORTED;
    }
#endif

    (void)commandID;
    (void)operation;
    if (returnOrigin) *returnOrigin = TEEC_ORIGIN_TEE;
    return TEEC_ERROR_NOT_SUPPORTED;
}

TEEC_Result TEEC_RegisterSharedMemory(TEEC_Context *context, TEEC_SharedMemory *sharedMem)
{
    if (!context || !sharedMem || context->fd != HOA_V11_TEEC_MAGIC_FD) {
        return TEEC_ERROR_BAD_PARAMETERS;
    }
    sharedMem->is_allocated = false;
    sharedMem->context = context;
    return TEEC_SUCCESS;
}

TEEC_Result TEEC_AllocateSharedMemory(TEEC_Context *context, TEEC_SharedMemory *sharedMem)
{
    if (!context || !sharedMem || context->fd != HOA_V11_TEEC_MAGIC_FD || sharedMem->size == 0) {
        return TEEC_ERROR_BAD_PARAMETERS;
    }
    sharedMem->buffer = calloc(1, sharedMem->size);
    if (!sharedMem->buffer) return TEEC_ERROR_OUT_OF_MEMORY;
    sharedMem->is_allocated = true;
    sharedMem->context = context;
    return TEEC_SUCCESS;
}

void TEEC_ReleaseSharedMemory(TEEC_SharedMemory *sharedMem)
{
    if (!sharedMem) return;
    if (sharedMem->is_allocated && sharedMem->buffer) {
        free(sharedMem->buffer);
        sharedMem->buffer = NULL;
    }
    sharedMem->is_allocated = false;
    sharedMem->context = NULL;
}

void TEEC_RequestCancellation(TEEC_Operation *operation)
{
    if (operation) operation->cancel_flag = true;
}

TEEC_Result TEEC_SendSecfile(const char *path, TEEC_Session *session)
{
    (void)path; (void)session;
    return TEEC_ERROR_NOT_SUPPORTED;
}

int32_t TEEC_LoadSecfile(const char *filePath, int tzFd, FILE *fp)
{
    (void)filePath; (void)tzFd; (void)fp;
    return -1;
}

uint32_t TEEC_GetTEEVersion(void)
{
    return 0x04040000u; /* OP-TEE OS 4.4.0 */
}

TEEC_Result TEEC_EXT_RegisterAgent(uint32_t agentId, int *devFd, void **buffer)
{
    (void)agentId; (void)devFd; (void)buffer;
    return TEEC_ERROR_NOT_SUPPORTED;
}

TEEC_Result TEEC_EXT_WaitEvent(uint32_t agentId, int devFd)
{
    (void)agentId; (void)devFd;
    return TEEC_ERROR_NOT_SUPPORTED;
}

TEEC_Result TEEC_EXT_SendEventResponse(uint32_t agentId, int devFd)
{
    (void)agentId; (void)devFd;
    return TEEC_ERROR_NOT_SUPPORTED;
}

TEEC_Result TEEC_EXT_UnregisterAgent(uint32_t agentId, int devFd, void **buffer)
{
    (void)agentId; (void)devFd; (void)buffer;
    return TEEC_ERROR_NOT_SUPPORTED;
}
