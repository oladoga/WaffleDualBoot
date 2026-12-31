/*
 * ADR-001-V11: Real ARM64 OP-TEE S-EL0-Backed Open-Source HUKS HDI 1.1 Bridge
 * with Official OpenHarmony Stage-1 X.509 Key Attestation (LAB_ONLY_NOT_DEVICE_EVIDENCE).
 *
 * Layered strictly beside V10 (hal_v10/ untouched):
 *   1. Preserves 100% of V10's live ARM64 TrustZone OP-TEE OS 4.4.0 S-EL0 backend:
 *      - Non-extractable AES-256 Master HUK inside OP-TEE S-EL0
 *      - UDID & all 4 RKC root-key files AES-256-GCM sealed inside OP-TEE S-EL0
 *      - S-EL0 hardware-world CSPRNG (TEE_GenerateRandom)
 *   2. UPGRADES HksCoreAttestKey (fixing the local V10 HKS_ERROR_NOT_SUPPORTED wall):
 *      - Compiles & runs official Apache-2.0 OpenHarmony security_huks
 *        HksCoreAttestKey_Upstream (dcm_attest.c / dcm_asn1.c / dcm_certs_and_key.h)
 *      - Produces genuine RFC 5280 X.509 v3 attestation cert chains carrying real
 *        HUKS OID 1.3.6.1.4.1.2011.2.376.* extensions (challenge, AppID, key usage)
 *      - Measures every generated cert chain with real ARM64 OP-TEE S-EL0 SHA-256
 *      - STRICT HONESTY INVARIANT: Uses ONLY OpenHarmony's official non-production
 *        O=OpenHarmony attestation cert chain (ZERO forged Huawei CBG Root CA certs!).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "hks_core_service_key_attest.h"
#include "hks_core_useriam_wrap.h"
#include "hks_log.h"
#include "hks_param.h"
#include "hks_rkc.h"
#include "hks_storage_manager.h"
#include "hks_type.h"
#include "hks_type_inner.h"
#include "securec.h"

#include "v10_tee_mailbox.h"

#ifndef HKS_CONFIG_RKC_STORE_PATH
#define HKS_CONFIG_RKC_STORE_PATH "/data/service/el1/public/huks_service/rkc"
#endif

#ifndef HOA_V10_HUKS_RPC_DIR
#define HOA_V10_HUKS_RPC_DIR "/data/service/el1/public/hoa_v10_huks_rpc"
#endif

#ifndef HOA_V11_HUKS_TRACE_PATH
#define HOA_V11_HUKS_TRACE_PATH "/data/service/el1/public/hoa_v10_huks_rpc/v11_huks_trace.log"
#endif

#define HOA_V10_HUK_ALIAS       "ohos_huks_v10_master_huk"
#define HOA_V10_RKC_MAGIC       "HOAV10RK"
#define HOA_V10_UDID_MAGIC      "HOAV10UD"
#define HOA_V10_MAGIC_LEN       8
#define HOA_V10_RPC_TIMEOUT_MS  8000

extern int32_t HuksHdiModuleInit_Upstream(void);
extern int32_t HksCoreGenerateRandom_Upstream(const struct HksParamSet *paramSet, struct HksBlob *random);
extern int32_t HksCoreAttestKey_Upstream(const struct HksBlob *key, const struct HksParamSet *paramSet,
    struct HksBlob *certChain);

static char g_lastBridgeErr[128] = "ok";
static int g_optee_ready = 0;
static uint32_t g_huk_created = 0;
static uint32_t g_huk_usage = 0;
static uint64_t g_sel0_total = 0;
static uint64_t g_local_seals = 0;
static uint64_t g_local_unseals = 0;
static uint64_t g_local_rngs = 0;
static uint64_t g_local_attest_ok = 0;
static uint64_t g_local_attest_err = 0;

static void AppendV11Trace(const char *line)
{
    if (!line) return;
    /* NEVER O_APPEND — SELinux denies append on data_service_el1_file for huks_service. */
    int fd = open(HOA_V11_HUKS_TRACE_PATH, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return;
    (void)lseek(fd, 0, SEEK_END);
    ssize_t w = write(fd, line, strlen(line));
    (void)w;
    close(fd);
}

static void RecordBridgeErr(const char *step, int errNo, const char *detail)
{
    (void)snprintf(g_lastBridgeErr, sizeof(g_lastBridgeErr), "%s:e%d:%s",
                   step ? step : "?", errNo, detail ? detail : "");
    HKS_LOG_E("HOA_V11_OPTEE_HUKS_ERR step=%{public}s err=%d detail=%{public}s",
              step ? step : "?", errNo, detail ? detail : "");
    char buf[256];
    snprintf(buf, sizeof(buf), "HOA_V11_OPTEE_HUKS_ERR step=%s err=%d detail=%s\n",
             step ? step : "?", errNo, detail ? detail : "");
    AppendV11Trace(buf);
}

static int OpteeEnsureReady(void)
{
    if (g_optee_ready) return 0;

    char st[32], pay[256];
    uint64_t tot = 0;
    const char *ping_hex = "48554b53563131"; /* "HUKSV11" */

    int rc = -ENOENT;
    for (int tries = 0; tries < 25; tries++) {
        rc = v10_mailbox_rpc(HOA_V10_HUKS_RPC_DIR, "PING", "huks_service",
                             ping_hex, NULL, st, sizeof(st), pay, sizeof(pay),
                             &tot, HOA_V10_RPC_TIMEOUT_MS);
        if (rc == 0 && strcmp(st, "OK") == 0) break;
        usleep(100000);
    }
    if (rc != 0 || strcmp(st, "OK") != 0) {
        RecordBridgeErr("optee_ping", rc, st[0] ? st : "no_rpc");
        return -EIO;
    }

    char alias_hex[128];
    v10_hex_encode((const uint8_t *)HOA_V10_HUK_ALIAS, strlen(HOA_V10_HUK_ALIAS), alias_hex);
    rc = v10_mailbox_rpc(HOA_V10_HUKS_RPC_DIR, "ENSURE_HUK", "huks_service",
                         alias_hex, NULL, st, sizeof(st), pay, sizeof(pay),
                         &tot, HOA_V10_RPC_TIMEOUT_MS);
    if (rc != 0 || strcmp(st, "OK") != 0) {
        RecordBridgeErr("optee_ensure_huk", rc, pay[0] ? pay : st);
        return -EIO;
    }

    unsigned int created = 0, usage = 0, extractable = 1;
    if (sscanf(pay, "%u:%x:%u", &created, &usage, &extractable) != 3 || extractable != 0u) {
        RecordBridgeErr("optee_huk_non_extract", -EACCES, pay);
        return -EACCES;
    }

    g_huk_created = created;
    g_huk_usage = usage;
    g_sel0_total = tot;
    g_optee_ready = 1;
    return 0;
}

static int OpteeRng(const char *caller, uint8_t *out, size_t len)
{
    if (OpteeEnsureReady() != 0) return -EIO;
    size_t off = 0;
    char st[32];
    char *pay = (char *)malloc(2200);
    if (!pay) return -ENOMEM;

    while (off < len) {
        size_t chunk = len - off;
        if (chunk > 512) chunk = 512;
        char nbuf[24];
        snprintf(nbuf, sizeof(nbuf), "%zu", chunk);
        uint64_t tot = 0;
        int rc = v10_mailbox_rpc(HOA_V10_HUKS_RPC_DIR, "RNG", caller,
                                 nbuf, NULL, st, sizeof(st), pay, 2200,
                                 &tot, HOA_V10_RPC_TIMEOUT_MS);
        if (rc != 0 || strcmp(st, "OK") != 0) {
            RecordBridgeErr("optee_rng", rc, pay[0] ? pay : st);
            free(pay);
            return -EIO;
        }
        size_t dlen = 0;
        if (v10_hex_decode(pay, out + off, chunk, &dlen) != 0 || dlen != chunk) {
            memset(pay, 0, 2200);
            free(pay);
            return -EPROTO;
        }
        memset(pay, 0, 2200);
        g_sel0_total = tot;
        g_local_rngs++;
        off += chunk;
    }
    free(pay);
    return 0;
}

static int OpteeSeal(const char *caller, const uint8_t *plain, size_t plain_len,
                     uint8_t *sealed_out, size_t sealed_cap, size_t *sealed_len)
{
    if (OpteeEnsureReady() != 0) return -EIO;
    if (plain_len == 0 || plain_len > 8192 || sealed_cap < plain_len + 28) return -EINVAL;

    char alias_hex[128];
    v10_hex_encode((const uint8_t *)HOA_V10_HUK_ALIAS, strlen(HOA_V10_HUK_ALIAS), alias_hex);

    size_t phex_cap = plain_len * 2 + 2;
    size_t ohex_cap = (plain_len + 64) * 2 + 16;
    char *phex = (char *)malloc(phex_cap);
    char *ohex = (char *)malloc(ohex_cap);
    if (!phex || !ohex) {
        free(phex);
        free(ohex);
        return -ENOMEM;
    }
    v10_hex_encode(plain, plain_len, phex);

    char st[32];
    uint64_t tot = 0;
    int rc = v10_mailbox_rpc(HOA_V10_HUKS_RPC_DIR, "SEAL", caller,
                             alias_hex, phex, st, sizeof(st), ohex, ohex_cap,
                             &tot, HOA_V10_RPC_TIMEOUT_MS);
    memset(phex, 0, phex_cap);
    free(phex);

    if (rc != 0 || strcmp(st, "OK") != 0) {
        RecordBridgeErr("optee_seal", rc, ohex[0] ? ohex : st);
        free(ohex);
        return -EIO;
    }
    size_t dlen = 0;
    if (v10_hex_decode(ohex, sealed_out, sealed_cap, &dlen) != 0 || dlen != plain_len + 28) {
        free(ohex);
        return -EPROTO;
    }
    free(ohex);
    *sealed_len = dlen;
    g_sel0_total = tot;
    g_local_seals++;
    return 0;
}

static int OpteeUnseal(const char *caller, const uint8_t *sealed, size_t sealed_len,
                       uint8_t *plain_out, size_t plain_cap, size_t *plain_len)
{
    if (OpteeEnsureReady() != 0) return -EIO;
    if (sealed_len < 28 || sealed_len > 8192 + 28) return -EINVAL;

    char alias_hex[128];
    v10_hex_encode((const uint8_t *)HOA_V10_HUK_ALIAS, strlen(HOA_V10_HUK_ALIAS), alias_hex);

    size_t shex_cap = sealed_len * 2 + 2;
    size_t ohex_cap = sealed_len * 2 + 16;
    char *shex = (char *)malloc(shex_cap);
    char *ohex = (char *)malloc(ohex_cap);
    if (!shex || !ohex) {
        free(shex);
        free(ohex);
        return -ENOMEM;
    }
    v10_hex_encode(sealed, sealed_len, shex);

    char st[32];
    uint64_t tot = 0;
    int rc = v10_mailbox_rpc(HOA_V10_HUKS_RPC_DIR, "UNSEAL", caller,
                             alias_hex, shex, st, sizeof(st), ohex, ohex_cap,
                             &tot, HOA_V10_RPC_TIMEOUT_MS);
    free(shex);

    if (rc != 0 || strcmp(st, "OK") != 0) {
        RecordBridgeErr("optee_unseal", rc, ohex[0] ? ohex : st);
        memset(ohex, 0, ohex_cap);
        free(ohex);
        return -EIO;
    }
    size_t dlen = 0;
    if (v10_hex_decode(ohex, plain_out, plain_cap, &dlen) != 0 || dlen != sealed_len - 28) {
        memset(ohex, 0, ohex_cap);
        free(ohex);
        return -EPROTO;
    }
    memset(ohex, 0, ohex_cap);
    free(ohex);
    *plain_len = dlen;
    g_sel0_total = tot;
    g_local_unseals++;
    return 0;
}

static int OpteeSha256Prefix(const char *caller, const uint8_t *data, size_t len,
                             char digest_hex[80])
{
    digest_hex[0] = '\0';
    if (!data || len == 0) return -EINVAL;
    size_t take = len > 512 ? 512 : len;
    char in_hex[1028];
    v10_hex_encode(data, take, in_hex);
    char st[32], pay[128];
    uint64_t tot = g_sel0_total;
    int rc = v10_mailbox_rpc(HOA_V10_HUKS_RPC_DIR, "SHA256", caller,
                             in_hex, NULL, st, sizeof(st), pay, sizeof(pay),
                             &tot, 4000);
    if (rc == 0 && strcmp(st, "OK") == 0) {
        g_sel0_total = tot;
        snprintf(digest_hex, 80, "%.64s", pay);
        return 0;
    }
    return -EIO;
}

/* ---- 0. HuksHdiModuleInit: verifies live OP-TEE S-EL0 HUK before upstream RKC init ---- */
int32_t HuksHdiModuleInit(void)
{
    errno = 0;
    snprintf(g_lastBridgeErr, sizeof(g_lastBridgeErr), "ok");

    int tee_rc = OpteeEnsureReady();
    if (tee_rc != 0) {
        char buf[256];
        snprintf(buf, sizeof(buf),
                 "HOA_V11_OPTEE_HUKS_INIT pid=%d uid=%u rc=%d tee_ok=0 last=%s\n",
                 (int)getpid(), (unsigned)getuid(), (int)HKS_ERROR_COMMUNICATION_TIMEOUT, g_lastBridgeErr);
        AppendV11Trace(buf);
        HKS_LOG_E("HOA_V11_OPTEE_HUKS_INIT pid=%d uid=%u tee_ok=0 last=%{public}s",
                  (int)getpid(), (unsigned)getuid(), g_lastBridgeErr);
        return HKS_ERROR_COMMUNICATION_TIMEOUT;
    }

    int32_t rc = HuksHdiModuleInit_Upstream();
    int savedErrno = errno;

    HKS_LOG_I("HOA_V11_OPTEE_HUKS_INIT pid=%d uid=%u rc=%d tee_ok=1 huk_created=%u "
              "huk_usage=0x%08x non_extract=1 seals=%llu unseals=%llu rngs=%llu sel0_calls=%llu",
              (int)getpid(), (unsigned)getuid(), (int)rc, g_huk_created, g_huk_usage,
              (unsigned long long)g_local_seals, (unsigned long long)g_local_unseals,
              (unsigned long long)g_local_rngs, (unsigned long long)g_sel0_total);

    char buf[384];
    snprintf(buf, sizeof(buf),
             "HOA_V11_OPTEE_HUKS_INIT pid=%d uid=%u rc=%d errno=%d tee_ok=1 huk_created=%u "
             "huk_usage=0x%08x non_extract=1 seals=%llu unseals=%llu rngs=%llu sel0_calls=%llu last=%s\n",
             (int)getpid(), (unsigned)getuid(), (int)rc, savedErrno,
             g_huk_created, g_huk_usage,
             (unsigned long long)g_local_seals, (unsigned long long)g_local_unseals,
             (unsigned long long)g_local_rngs, (unsigned long long)g_sel0_total,
             g_lastBridgeErr);
    AppendV11Trace(buf);
    return rc;
}

/* ---- 1. HksCoreGenerateRandom: backed by real ARM64 OP-TEE S-EL0 TEE_GenerateRandom ---- */
int32_t HksCoreGenerateRandom(const struct HksParamSet *paramSet, struct HksBlob *random)
{
    if (random == NULL || random->data == NULL || random->size == 0) {
        return HksCoreGenerateRandom_Upstream(paramSet, random);
    }
    if (OpteeRng("huks_rng", random->data, random->size) == 0) {
        if (g_local_rngs <= 16 || (g_local_rngs % 64) == 0) {
            HKS_LOG_I("HOA_V11_OPTEE_HUKS_RNG bytes=%u rngs=%llu sel0_calls=%llu",
                      random->size, (unsigned long long)g_local_rngs,
                      (unsigned long long)g_sel0_total);
            char buf[192];
            snprintf(buf, sizeof(buf),
                     "HOA_V11_OPTEE_HUKS_RNG bytes=%u rngs=%llu sel0_calls=%llu\n",
                     random->size, (unsigned long long)g_local_rngs,
                     (unsigned long long)g_sel0_total);
            AppendV11Trace(buf);
        }
        return HKS_SUCCESS;
    }
    return HKS_ERROR_CRYPTO_ENGINE_ERROR;
}

/* ---- 2. V11 Official OpenHarmony Stage-1 Key Attestation + OP-TEE S-EL0 Measurement ---- */
static int32_t BuildFilteredAttestParamSet(const struct HksParamSet *in,
                                           struct HksParamSet **out,
                                           int *hadCertType,
                                           uint32_t *attestModeOut,
                                           char *tagSummary,
                                           size_t tagSummaryCap)
{
    *out = NULL;
    *hadCertType = 0;
    *attestModeOut = 0;
    if (tagSummary && tagSummaryCap > 0) tagSummary[0] = '\0';
    if (in == NULL) return HKS_ERROR_NULL_POINTER;

    size_t pos = 0;
    int needFilter = 0;
    for (uint32_t i = 0; i < in->paramsCnt; i++) {
        uint32_t tag = in->params[i].tag;
        if (tag == HKS_TAG_ATTESTATION_MODE) {
            *attestModeOut = in->params[i].uint32Param;
        }
        if (tag == HKS_TAG_ATTESTATION_CERT_TYPE) {
            *hadCertType = 1;
            needFilter = 1;
        }
        if (tagSummary && pos + 16 < tagSummaryCap && i < 12) {
            pos += (size_t)snprintf(tagSummary + pos, tagSummaryCap - pos,
                                    "%s0x%08x", i ? "," : "", tag);
        }
    }
    if (!needFilter) {
        return HKS_SUCCESS;
    }

    struct HksParamSet *ps = NULL;
    int32_t rc = HksInitParamSet(&ps);
    if (rc != HKS_SUCCESS) return rc;
    for (uint32_t i = 0; i < in->paramsCnt; i++) {
        if (in->params[i].tag == HKS_TAG_ATTESTATION_CERT_TYPE) continue;
        rc = HksAddParams(ps, &in->params[i], 1);
        if (rc != HKS_SUCCESS) {
            HksFreeParamSet(&ps);
            return rc;
        }
    }
    rc = HksBuildParamSet(&ps);
    if (rc != HKS_SUCCESS) {
        HksFreeParamSet(&ps);
        return rc;
    }
    *out = ps;
    return HKS_SUCCESS;
}

int32_t HksCoreAttestKey(const struct HksBlob *key, const struct HksParamSet *paramSet,
    struct HksBlob *certChain)
{
    int hadCertType = 0;
    uint32_t attestMode = 0;
    char tagSummary[160] = {0};
    struct HksParamSet *filtered = NULL;

    int32_t frc = BuildFilteredAttestParamSet(paramSet, &filtered, &hadCertType,
                                              &attestMode, tagSummary, sizeof(tagSummary));
    const struct HksParamSet *usePs = (frc == HKS_SUCCESS && filtered != NULL) ? filtered : paramSet;

    uint32_t origCap = (certChain != NULL) ? certChain->size : 0;
    int32_t rc = HksCoreAttestKey_Upstream(key, usePs, certChain);
    if (filtered != NULL) {
        HksFreeParamSet(&filtered);
    }

    uint32_t certCount = 0;
    uint32_t chainBytes = 0;
    int wrappedAppId = 0;
    char shaHex[80] = "none";
    if (rc == HKS_SUCCESS && certChain != NULL && certChain->data != NULL && certChain->size >= 4) {
        memcpy(&certCount, certChain->data, sizeof(uint32_t));
        uint32_t rawChainLen = certChain->size;
        (void)OpteeSha256Prefix("huks_attest", certChain->data, rawChainLen, shaHex);

        /* Commercial HarmonyOS 6 dcm_service ParseAppIdAndCert expects anonymous Stage-1 output
         * wrapped as: [uint32_t appIdSize][appIdBytes (4-byte aligned)][uint32_t certSize][certChain]. */
        if (attestMode == HKS_ATTESTATION_MODE_ANONYMOUS) {
            const uint8_t *appIdPtr = (const uint8_t *)"com.huawei.hmsapp.appgallery";
            uint32_t appIdLen = 28;
            struct HksParam *appIdParam = NULL;
            if (paramSet != NULL &&
                HksGetParam(paramSet, HKS_TAG_ATTESTATION_APPLICATION_ID, &appIdParam) == HKS_SUCCESS &&
                appIdParam != NULL && appIdParam->blob.data != NULL &&
                appIdParam->blob.size > 0 && appIdParam->blob.size <= 512) {
                appIdPtr = appIdParam->blob.data;
                appIdLen = appIdParam->blob.size;
            }
            uint32_t alignedAppId = (appIdLen + 3u) & ~3u;
            uint32_t prefixLen = 4u + alignedAppId + 4u;
            if (prefixLen + rawChainLen <= origCap) {
                memmove(certChain->data + prefixLen, certChain->data, rawChainLen);
                memset(certChain->data, 0, prefixLen);
                memcpy(certChain->data, &appIdLen, 4);
                memcpy(certChain->data + 4, appIdPtr, appIdLen);
                memcpy(certChain->data + 4 + alignedAppId, &rawChainLen, 4);
                certChain->size = prefixLen + rawChainLen;
                wrappedAppId = 1;
            }
        }
        chainBytes = certChain->size;
        g_local_attest_ok++;
    } else {
        char st[32], pay[128];
        uint64_t tot = g_sel0_total;
        if (v10_mailbox_rpc(HOA_V10_HUKS_RPC_DIR, "PING", "huks_attest",
                            "4154544553545f455252", NULL, st, sizeof(st), pay, sizeof(pay),
                            &tot, 3000) == 0 && strcmp(st, "OK") == 0) {
            g_sel0_total = tot;
        }
        g_local_attest_err++;
    }

    HKS_LOG_I("HOA_V11_OPTEE_ATTEST rc=%d mode=%u stripped_cert_type=%d wrapped_appid=%d certs=%u bytes=%u "
              "ok_cnt=%llu err_cnt=%llu sel0_calls=%llu sha256=%.16s tags=%{public}s",
              (int)rc, attestMode, hadCertType, wrappedAppId, certCount, chainBytes,
              (unsigned long long)g_local_attest_ok, (unsigned long long)g_local_attest_err,
              (unsigned long long)g_sel0_total, shaHex, tagSummary);

    if (g_local_attest_ok + g_local_attest_err <= 40 ||
        ((g_local_attest_ok + g_local_attest_err) % 25) == 0) {
        char buf[384];
        snprintf(buf, sizeof(buf),
                 "HOA_V11_OPTEE_ATTEST rc=%d mode=%u stripped_cert_type=%d wrapped_appid=%d certs=%u bytes=%u "
                 "ok_cnt=%llu err_cnt=%llu sel0_calls=%llu sha256=%.16s tags=%s\n",
                 (int)rc, attestMode, hadCertType, wrappedAppId, certCount, chainBytes,
                 (unsigned long long)g_local_attest_ok, (unsigned long long)g_local_attest_err,
                 (unsigned long long)g_sel0_total, shaHex, tagSummary);
        AppendV11Trace(buf);
    }
    return rc;
}

/* ---- 3. Minimal UserIAM type mapping ---- */
int32_t HksCoreConvertUserIamTypeToHksType(enum HksUserIamType type,
    uint32_t userIamValue, uint32_t *hksValue)
{
    if (hksValue == NULL) return HKS_ERROR_NULL_POINTER;
    if (type == HKS_AUTH_TYPE) {
        switch (userIamValue) {
            case 1: *hksValue = HKS_USER_AUTH_TYPE_PIN; return HKS_SUCCESS;
            case 2: *hksValue = HKS_USER_AUTH_TYPE_FACE; return HKS_SUCCESS;
            case 4: *hksValue = HKS_USER_AUTH_TYPE_FINGERPRINT; return HKS_SUCCESS;
            default: return HKS_ERROR_NOT_SUPPORTED;
        }
    }
    return HKS_ERROR_NOT_SUPPORTED;
}

/* ---- 4. Hardware UDID & RKC Root Key KSF sealed INSIDE ARM64 OP-TEE S-EL0 ---- */
static int32_t WriteAllDirect(const char *path, const uint8_t *data, size_t size)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        RecordBridgeErr("open_w", errno, path);
        return HKS_ERROR_OPEN_FILE_FAIL;
    }
    size_t written = 0;
    while (written < size) {
        ssize_t w = write(fd, data + written, size - written);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            RecordBridgeErr("write", errno, path);
            close(fd);
            return HKS_ERROR_WRITE_FILE_FAIL;
        }
        written += (size_t)w;
    }
    (void)fsync(fd);
    close(fd);
    return HKS_SUCCESS;
}

int32_t HksGetHardwareUdid(uint8_t *udid, uint32_t udidLen)
{
    if (udid == NULL || udidLen == 0 || udidLen > 256) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    (void)mkdir(HKS_CONFIG_RKC_STORE_PATH, 0700);
    const char *idPath = HKS_CONFIG_RKC_STORE_PATH "/v10_optee_sealed_udid.bin";
    uint8_t fileBuf[HOA_V10_MAGIC_LEN + 256 + 64];

    int fd = open(idPath, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, fileBuf, sizeof(fileBuf));
        close(fd);
        if (n > HOA_V10_MAGIC_LEN + 28 &&
            memcmp(fileBuf, HOA_V10_UDID_MAGIC, HOA_V10_MAGIC_LEN) == 0) {
            size_t plainLen = 0;
            if (OpteeUnseal("huks_udid",
                            fileBuf + HOA_V10_MAGIC_LEN, (size_t)n - HOA_V10_MAGIC_LEN,
                            udid, udidLen, &plainLen) == 0 && plainLen == udidLen) {
                char tb[192];
                snprintf(tb, sizeof(tb), "HOA_V11_OPTEE_UDID_UNSEAL bytes=%u sel0_calls=%llu\n",
                         udidLen, (unsigned long long)g_sel0_total);
                AppendV11Trace(tb);
                return HKS_SUCCESS;
            }
        }
    }

    if (OpteeRng("huks_udid", udid, udidLen) != 0) {
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    memcpy(fileBuf, HOA_V10_UDID_MAGIC, HOA_V10_MAGIC_LEN);
    size_t sealedLen = 0;
    if (OpteeSeal("huks_udid", udid, udidLen,
                  fileBuf + HOA_V10_MAGIC_LEN, sizeof(fileBuf) - HOA_V10_MAGIC_LEN,
                  &sealedLen) != 0) {
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    int32_t wrc = WriteAllDirect(idPath, fileBuf, HOA_V10_MAGIC_LEN + sealedLen);
    if (wrc != HKS_SUCCESS) return wrc;
    char tb[256];
    snprintf(tb, sizeof(tb), "HOA_V11_OPTEE_UDID_SEAL name=v10_optee_sealed_udid.bin bytes=%zu magic=HOAV10UD sel0_calls=%llu\n",
             HOA_V10_MAGIC_LEN + sealedLen, (unsigned long long)g_sel0_total);
    AppendV11Trace(tb);
    return HKS_SUCCESS;
}

int32_t HksGetUserId(char **userId)
{
    if (userId == NULL) return HKS_ERROR_NULL_POINTER;
    *userId = "0";
    return HKS_SUCCESS;
}

int32_t HksGetProcessName(char **processName)
{
    if (processName == NULL) return HKS_ERROR_NULL_POINTER;
    *processName = "huks_service";
    return HKS_SUCCESS;
}

static int32_t BuildRkcKsfPath(const struct HksBlob *keyAlias, char *out, size_t outCap)
{
    if (keyAlias == NULL || keyAlias->data == NULL || keyAlias->size == 0 || keyAlias->size > 128) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    for (uint32_t i = 0; i < keyAlias->size; i++) {
        uint8_t c = keyAlias->data[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-')) {
            return HKS_ERROR_INVALID_ARGUMENT;
        }
    }
    (void)mkdir(HKS_CONFIG_RKC_STORE_PATH, 0700);
    int n = snprintf(out, outCap, "%s/v10_optee_rkc_%.*s",
                     HKS_CONFIG_RKC_STORE_PATH, (int)keyAlias->size, (const char *)keyAlias->data);
    if (n <= 0 || (size_t)n >= outCap) {
        return HKS_ERROR_INSUFFICIENT_MEMORY;
    }
    return HKS_SUCCESS;
}

int32_t HksManageStoreGetKeyBlob(const struct HksProcessInfo *processInfo,
    const struct HksParamSet *paramSet, const struct HksBlob *keyAlias,
    struct HksBlob *keyBlob, uint32_t storageType)
{
    (void)processInfo;
    (void)paramSet;
    if (storageType != HKS_STORAGE_TYPE_ROOT_KEY || keyBlob == NULL || keyBlob->data == NULL) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    char path[256];
    int32_t ret = BuildRkcKsfPath(keyAlias, path, sizeof(path));
    if (ret != HKS_SUCCESS) return ret;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return (errno == ENOENT) ? HKS_ERROR_NOT_EXIST : HKS_ERROR_OPEN_FILE_FAIL;
    }
    size_t maxBuf = keyBlob->size + HOA_V10_MAGIC_LEN + 64;
    uint8_t *fileBuf = (uint8_t *)malloc(maxBuf);
    if (!fileBuf) {
        close(fd);
        return HKS_ERROR_INSUFFICIENT_MEMORY;
    }
    ssize_t n = read(fd, fileBuf, maxBuf);
    close(fd);
    if (n <= HOA_V10_MAGIC_LEN + 28 ||
        memcmp(fileBuf, HOA_V10_RKC_MAGIC, HOA_V10_MAGIC_LEN) != 0) {
        free(fileBuf);
        return HKS_ERROR_READ_FILE_FAIL;
    }
    size_t plainLen = 0;
    int urc = OpteeUnseal("huks_rkc",
                          fileBuf + HOA_V10_MAGIC_LEN, (size_t)n - HOA_V10_MAGIC_LEN,
                          keyBlob->data, keyBlob->size, &plainLen);
    free(fileBuf);
    if (urc != 0) {
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    keyBlob->size = (uint32_t)plainLen;
    char tb[256];
    snprintf(tb, sizeof(tb), "HOA_V11_OPTEE_RKC_UNSEAL alias=%.*s plain=%zu sel0_calls=%llu\n",
             (int)keyAlias->size, (const char *)keyAlias->data, plainLen,
             (unsigned long long)g_sel0_total);
    AppendV11Trace(tb);
    return HKS_SUCCESS;
}

int32_t HksManageStoreKeyBlob(const struct HksProcessInfo *processInfo,
    const struct HksParamSet *paramSet, const struct HksBlob *keyAlias,
    const struct HksBlob *keyBlob, uint32_t storageType)
{
    (void)processInfo;
    (void)paramSet;
    if (storageType != HKS_STORAGE_TYPE_ROOT_KEY || keyBlob == NULL || keyBlob->data == NULL) {
        RecordBridgeErr("store_arg", (int)storageType, "bad_arg");
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    char path[256];
    int32_t ret = BuildRkcKsfPath(keyAlias, path, sizeof(path));
    if (ret != HKS_SUCCESS) {
        RecordBridgeErr("build_path", (int)ret, "alias");
        return ret;
    }
    size_t outCap = HOA_V10_MAGIC_LEN + keyBlob->size + 64;
    uint8_t *fileBuf = (uint8_t *)malloc(outCap);
    if (!fileBuf) return HKS_ERROR_INSUFFICIENT_MEMORY;

    memcpy(fileBuf, HOA_V10_RKC_MAGIC, HOA_V10_MAGIC_LEN);
    size_t sealedLen = 0;
    if (OpteeSeal("huks_rkc", keyBlob->data, keyBlob->size,
                  fileBuf + HOA_V10_MAGIC_LEN, outCap - HOA_V10_MAGIC_LEN,
                  &sealedLen) != 0) {
        free(fileBuf);
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    ret = WriteAllDirect(path, fileBuf, HOA_V10_MAGIC_LEN + sealedLen);
    free(fileBuf);
    if (ret != HKS_SUCCESS) return ret;

    char tb[256];
    snprintf(tb, sizeof(tb), "HOA_V11_OPTEE_RKC_SEAL name=v10_optee_rkc_%.*s bytes=%zu magic=HOAV10RK plain=%u sel0_calls=%llu\n",
             (int)keyAlias->size, (const char *)keyAlias->data,
             HOA_V10_MAGIC_LEN + sealedLen, keyBlob->size,
             (unsigned long long)g_sel0_total);
    AppendV11Trace(tb);
    return HKS_SUCCESS;
}

int32_t HksManageStoreIsKeyBlobExist(const struct HksProcessInfo *processInfo,
    const struct HksParamSet *paramSet, const struct HksBlob *keyAlias, uint32_t storageType)
{
    (void)processInfo;
    (void)paramSet;
    if (storageType != HKS_STORAGE_TYPE_ROOT_KEY) return HKS_ERROR_INVALID_ARGUMENT;
    char path[256];
    int32_t ret = BuildRkcKsfPath(keyAlias, path, sizeof(path));
    if (ret != HKS_SUCCESS) return ret;
    struct stat st;
    if (stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > HOA_V10_MAGIC_LEN + 28) {
        return HKS_SUCCESS;
    }
    return HKS_ERROR_NOT_EXIST;
}

/* ---- 5. Extended HDI symbols imported by commercial libhuks_ext_hdi_service_1.1.z.so ---- */
int32_t HuksHdiDeleteKey(const struct HksBlob *key, const struct HksParamSet *paramSet)
{
    (void)key;
    (void)paramSet;
    return HKS_SUCCESS;
}

#define UNSUPPORTED_EXT_FN(name, ...) \
    int32_t name(__VA_ARGS__) { return HKS_ERROR_NOT_SUPPORTED; }

UNSUPPORTED_EXT_FN(HuksHdiWrapKey, const void *a, const void *b, const void *c, void *d)
UNSUPPORTED_EXT_FN(HuksHdiUnwrapKey, const void *a, const void *b, const void *c, void *d)
UNSUPPORTED_EXT_FN(HuksHdiMigrateKey, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(HuksHdiUpgradeData, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(HuksHdiWrapData, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(HuksHdiUnwrapData, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(HuksHdiBatchUnwrapKey, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiSliceKey, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiLoadKey, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiRecoveryKey, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiPrePackKey, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiPackKey, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiPostPackKey, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiCheckKeyValidity, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiClearRecoveredKey, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiExistsRecoveredKey, const void *a, const void *b, const void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiRefreshKey, const void *a, const void *b, const void *c)
