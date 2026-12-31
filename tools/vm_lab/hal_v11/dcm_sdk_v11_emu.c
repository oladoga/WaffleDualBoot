/*
 * ADR-001-V11 Mode C (emulator_tsms_probe): DevEco-Emulator-Parity DCM SDK Shim
 * (LAB_ONLY_NOT_DEVICE_EVIDENCE).
 *
 * Used ONLY in Experiment C (emulator_tsms_probe) — NEVER in strict or cloud_probe
 * modes — to test Huawei's official DevEco Studio emulator behavior (returning an
 * un-forged OpenHarmony O=OpenHarmony Stage-1 attestation certificate chain directly
 * from HksAnonAttestKey to unmodified commercial AppGallery / oucs_sa) so that
 * unmodified AppGallery actually completes HksAnonAttestKey, builds the JWS, and
 * sends a REAL HTTPS POST to Huawei's production TSMS server:
 *     https://tsms-drcn.security.dbankcloud.cn/tsms/v2/credentials
 *
 * Strictly zero forged Huawei CBG Root CA certs! Zero filesystem touches -> 0 AVCs!
 */
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "v10_tee_mailbox.h"

struct DcmBlob {
    uint32_t size;
    uint8_t *data;
};

struct DcmCertChain {
    struct DcmBlob *certs;
    uint32_t certsCount;
};

typedef struct {
    struct DcmBlob blob;
    uint64_t requestId;
} DcmAnonymousRequest;

typedef struct {
    uint64_t requestId;
    uint32_t errCode;
    struct DcmBlob errInfo;
    struct DcmCertChain *certChain;
} DcmAnonymousResponse;

typedef void (*DcmCallback)(DcmAnonymousResponse *response);

struct AsyncWork {
    uint64_t requestId;
    DcmCallback callback;
    uint8_t *packedCopy;
    uint32_t packedSize;
};

static atomic_uint_fast64_t g_next_req_id = 1000;

static uint32_t Align4(uint32_t sz)
{
    return (sz + 3u) & ~3u;
}

static int UnpackCertChain(const uint8_t *buf, uint32_t bufSize,
                           struct DcmCertChain *outChain)
{
    if (!buf || bufSize < 8 || !outChain) return -EINVAL;

    /* Unwrap commercial HarmonyOS 6 ParseAppIdAndCert envelope if present:
     * [uint32_t appIdSize][appIdBytes (4-byte aligned)][uint32_t certSize][certChain] */
    uint32_t first = 0;
    memcpy(&first, buf, 4);
    if (first > 0 && first <= 512) {
        uint32_t off2 = 4u + Align4(first);
        if (off2 + 8u <= bufSize) {
            uint32_t innerLen = 0, innerCnt = 0;
            memcpy(&innerLen, buf + off2, 4);
            memcpy(&innerCnt, buf + off2 + 4, 4);
            if (innerLen >= 12u && off2 + 4u + innerLen <= bufSize &&
                innerCnt >= 1u && innerCnt <= 4u) {
                buf = buf + off2 + 4u;
                bufSize = innerLen;
            }
        }
    }

    uint32_t count = 0;
    memcpy(&count, buf, 4);
    if (count == 0 || count > 4) return -EPROTO;

    struct DcmBlob *certs = (struct DcmBlob *)calloc(count, sizeof(struct DcmBlob));
    if (!certs) return -ENOMEM;

    uint32_t off = 4;
    for (uint32_t i = 0; i < count; i++) {
        if (off + 4 > bufSize) {
            free(certs);
            return -EPROTO;
        }
        uint32_t clen = 0;
        memcpy(&clen, buf + off, 4);
        off += 4;
        uint32_t aligned = Align4(clen);
        if (clen == 0 || clen > 8192 || off + aligned > bufSize) {
            free(certs);
            return -EPROTO;
        }
        certs[i].size = clen;
        certs[i].data = (uint8_t *)(buf + off);
        off += aligned;
    }

    outChain->certs = certs;
    outChain->certsCount = count;
    return 0;
}

static void *AsyncCallbackWorker(void *arg)
{
    struct AsyncWork *w = (struct AsyncWork *)arg;
    /* Wait 3 ms so huks_service finishes HksDcmCallbackHandlerSetRequestIdWithoutLock
     * and releases HksDcmCallbackHandlerGetMapMutex() before HksDcmCallback runs. */
    usleep(3000);

    const char *rpc_dir = getenv("HOA_V10_TEEC_RPC_DIR");
    char st[32], pay[128];
    uint64_t tot = 0;
    (void)v10_mailbox_rpc(rpc_dir, "PING", "v11_dcm_emu",
                          "454d555f54534d535f50524f4245", NULL,
                          st, sizeof(st), pay, sizeof(pay), &tot, 3000);

    struct DcmCertChain chain = { NULL, 0 };
    DcmAnonymousResponse resp;
    memset(&resp, 0, sizeof(resp));
    resp.requestId = w->requestId;

    if (UnpackCertChain(w->packedCopy, w->packedSize, &chain) == 0) {
        resp.errCode = 0; /* DCM_SUCCESS */
        resp.certChain = &chain;
    } else {
        resp.errCode = 20024;
        resp.certChain = NULL;
    }

    w->callback(&resp);

    free(chain.certs);
    free(w->packedCopy);
    free(w);
    return NULL;
}

int32_t DcmAnonymousAttestKey(DcmAnonymousRequest *request, DcmCallback callback)
{
    if (!request || !callback || !request->blob.data || request->blob.size < 8 ||
        request->blob.size > 32768) {
        return -1;
    }

    struct AsyncWork *w = (struct AsyncWork *)calloc(1, sizeof(*w));
    if (!w) return -1;
    w->packedCopy = (uint8_t *)malloc(request->blob.size);
    if (!w->packedCopy) {
        free(w);
        return -1;
    }
    memcpy(w->packedCopy, request->blob.data, request->blob.size);
    w->packedSize = request->blob.size;
    w->requestId = (uint64_t)atomic_fetch_add(&g_next_req_id, 1);
    w->callback = callback;
    request->requestId = w->requestId;

    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int prc = pthread_create(&th, &attr, AsyncCallbackWorker, w);
    pthread_attr_destroy(&attr);
    if (prc != 0) {
        free(w->packedCopy);
        free(w);
        return -1;
    }
    return 0; /* DCM_SUCCESS */
}

int32_t DcmLocalAnonymousAttestKey(void *request, struct DcmBlob *localKeyAttest,
                                   DcmCallback callback)
{
    if (!request || !localKeyAttest || !callback) return -1;
    /* Extract requestId slot and forward identical un-forged OpenHarmony Stage-1 chain */
    DcmAnonymousRequest req;
    req.blob = *localKeyAttest;
    req.requestId = 0;
    int32_t rc = DcmAnonymousAttestKey(&req, callback);
    if (rc == 0) {
        /* DcmApplyAnonymousRequest.requestId is at offset 16 (4 x uint32_t before uint64_t) */
        uint64_t *rid_slot = (uint64_t *)((uint8_t *)request + 16);
        *rid_slot = req.requestId;
    }
    return rc;
}

/* Safe non-forging stubs for secondary symbols in libdevice_cert_mgr_sdk.z.so */
int32_t DcmApplyAnonymousAttestKey(void *a, void *b) { (void)a; (void)b; return -1; }
int32_t DcmAttestIds(void *a, void *b) { (void)a; (void)b; return -1; }
int32_t DcmAttestIdsCompat(void *a, void *b) { (void)a; (void)b; return -1; }
int32_t DcmAttestIdsEx(void *a, void *b, void *c) { (void)a; (void)b; (void)c; return -1; }
int32_t DcmAttestSecInfo(void *a, void *b) { (void)a; (void)b; return -1; }
int32_t DcmCertUpdate(void *a) { (void)a; return -1; }
int32_t DcmEnrollDevCert(void *a) { (void)a; return -1; }
int32_t DcmGetCertAvailableState(void *a) { (void)a; return -1; }
int32_t DcmGetDeviceToken(void *a, void *b) { (void)a; (void)b; return -1; }
int32_t DcmGetProvisionedInfoStatus(void *a) { (void)a; return -1; }
int32_t DcmInitCertChain(void *a) { (void)a; return -1; }
int32_t DcmInitCertChainByCertCount(void *a, uint32_t b) { (void)a; (void)b; return -1; }
void DcmFreeCertChain(void *a) { (void)a; }
void DcmFreeBlob(void *a) { (void)a; }
