/* ADR-001-V7b LAB_ONLY Open-Source HUKS HDI 1.1 Bridge (Apache-2.0).
 *
 * Bridges unmodified commercial /vendor/lib64/passthrough/libhuks_hdi_service_1.1.z.so
 * (and libhuks_ext_hdi_service_1.1.z.so) directly into upstream OpenHarmony 6.0
 * security_huks@fed59c3696ce5205aeaf2e5e94a60695d82cec8b (huks_engine_core_standard
 * with OpenSSL 3.x crypto + official software RKC).
 *
 * Strict security & honesty invariants:
 *  - LAB_ONLY software keystore (NOT hardware TEE; NEVER claims hardware TEE parity).
 *  - HksCoreAttestKey / HuksHdiAttestKey STRICTLY returns HKS_ERROR_NOT_SUPPORTED:
 *    NEVER fabricates hardware attestation certificates or device identity chains.
 *  - All cryptographic operations (AES-GCM/CBC/CTR/ECB, RSA, ECC/ECDSA/ECDH,
 *    Ed25519, X25519, SM2/SM3/SM4, HMAC, HKDF, PBKDF2, SHA-256/384/512, CSPRNG)
 *    and RKC keyblob wrapping run genuinely through OpenHarmony security_huks + OpenSSL.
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

#include <openssl/rand.h>

#include "hks_core_service_key_attest.h"
#include "hks_core_useriam_wrap.h"
#include "hks_log.h"
#include "hks_rkc.h"
#include "hks_storage_manager.h"
#include "hks_type.h"
#include "hks_type_inner.h"
#include "securec.h"

#ifndef HKS_CONFIG_RKC_STORE_PATH
#define HKS_CONFIG_RKC_STORE_PATH "/data/service/el1/public/huks_service/maindata"
#endif

/* ---- 0. Transparent wrapper for HuksHdiModuleInit (logs LAB_ONLY init status) ---- */
extern int32_t HuksHdiModuleInit_Upstream(void);

static char g_lastBridgeErr[128] = "none";

static void RecordBridgeErr(const char *step, int errNo, const char *path)
{
    (void)snprintf(g_lastBridgeErr, sizeof(g_lastBridgeErr), "%s:e%d:%s",
                   step ? step : "?", errNo, path ? path : "");
    HKS_LOG_E("LAB_ONLY HUKS bridge %s failed errno=%d path=%{public}s",
              step ? step : "?", errNo, path ? path : "");
}

static void WriteLabInitTrace(int32_t rc, int savedErrno)
{
    HKS_LOG_I("HOA_V7B_HUKS_MODULE_INIT pid=%d uid=%u rc=%d errno=%d last=%{public}s",
              (int)getpid(), (unsigned)getuid(), (int)rc, savedErrno, g_lastBridgeErr);
    int fd = open(HKS_CONFIG_RKC_STORE_PATH "/lab_huks_trace.log",
                  O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) {
        return;
    }
    char buf[256];
    int n = snprintf(buf, sizeof(buf),
                     "HOA_V7B_HUKS_MODULE_INIT pid=%d uid=%u rc=%d errno=%d last=%s\n",
                     (int)getpid(), (unsigned)getuid(), (int)rc, savedErrno, g_lastBridgeErr);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    close(fd);
}

int32_t HuksHdiModuleInit(void)
{
    errno = 0;
    g_lastBridgeErr[0] = 'o'; g_lastBridgeErr[1] = 'k'; g_lastBridgeErr[2] = '\0';
    int32_t rc = HuksHdiModuleInit_Upstream();
    int savedErrno = errno;
    WriteLabInitTrace(rc, savedErrno);
    return rc;
}

/* ---- 1. Hardware attestation STRICTLY disabled (zero fake attestation) ---- */
int32_t HksCoreAttestKey(const struct HksBlob *key, const struct HksParamSet *paramSet,
    struct HksBlob *certChain)
{
    (void)key;
    (void)paramSet;
    if (certChain != NULL) {
        certChain->size = 0;
    }
    HKS_LOG_W("LAB_ONLY software HUKS refuses AttestKey (no hardware TEE)");
    return HKS_ERROR_NOT_SUPPORTED;
}

/* ---- 2. Minimal UserIAM type mapping (no C++ / no fake biometric auth) ---- */
int32_t HksCoreConvertUserIamTypeToHksType(enum HksUserIamType type,
    uint32_t userIamValue, uint32_t *hksValue)
{
    if (hksValue == NULL) {
        return HKS_ERROR_NULL_POINTER;
    }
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

/* ---- 3. Clean POSIX KSF storage & LAB_ONLY software instance ID for RKC ---- */
int32_t HksGetHardwareUdid(uint8_t *udid, uint32_t udidLen)
{
    if (udid == NULL || udidLen == 0) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    (void)mkdir(HKS_CONFIG_RKC_STORE_PATH, 0700);
    const char *idPath = HKS_CONFIG_RKC_STORE_PATH "/lab_sw_udid.bin";
    int fd = open(idPath, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, udid, udidLen);
        close(fd);
        if (n == (ssize_t)udidLen) {
            return HKS_SUCCESS;
        }
    }
    if (RAND_bytes(udid, (int)udidLen) != 1) {
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    fd = open(idPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
        ssize_t w = write(fd, udid, udidLen);
        (void)w;
        (void)fsync(fd);
        close(fd);
    }
    return HKS_SUCCESS;
}

int32_t HksGetUserId(char **userId)
{
    if (userId == NULL) {
        return HKS_ERROR_NULL_POINTER;
    }
    *userId = "0";
    return HKS_SUCCESS;
}

int32_t HksGetProcessName(char **processName)
{
    if (processName == NULL) {
        return HKS_ERROR_NULL_POINTER;
    }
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
    int n = snprintf(out, outCap, "%s/lab_rkc_%.*s",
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
    if (ret != HKS_SUCCESS) {
        return ret;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return (errno == ENOENT) ? HKS_ERROR_NOT_EXIST : HKS_ERROR_OPEN_FILE_FAIL;
    }
    ssize_t n = read(fd, keyBlob->data, keyBlob->size);
    close(fd);
    if (n <= 0) {
        return HKS_ERROR_READ_FILE_FAIL;
    }
    keyBlob->size = (uint32_t)n;
    return HKS_SUCCESS;
}

static int32_t WriteAllToPath(const char *path, const uint8_t *data, uint32_t size)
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
    char tmpPath[280];
    int tn = snprintf(tmpPath, sizeof(tmpPath), "%s.tmp.%d", path, (int)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof(tmpPath)) {
        return HKS_ERROR_INSUFFICIENT_MEMORY;
    }
    ret = WriteAllToPath(tmpPath, keyBlob->data, keyBlob->size);
    if (ret != HKS_SUCCESS) {
        return ret;
    }
    if (rename(tmpPath, path) != 0) {
        RecordBridgeErr("rename", errno, path);
        (void)unlink(tmpPath);
        /* Fallback to direct write if SELinux restricts rename in this domain */
        return WriteAllToPath(path, keyBlob->data, keyBlob->size);
    }
    return HKS_SUCCESS;
}

int32_t HksManageStoreIsKeyBlobExist(const struct HksProcessInfo *processInfo,
    const struct HksParamSet *paramSet, const struct HksBlob *keyAlias, uint32_t storageType)
{
    (void)processInfo;
    (void)paramSet;
    if (storageType != HKS_STORAGE_TYPE_ROOT_KEY) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    char path[256];
    int32_t ret = BuildRkcKsfPath(keyAlias, path, sizeof(path));
    if (ret != HKS_SUCCESS) {
        return ret;
    }
    struct stat st;
    if (stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
        return HKS_SUCCESS;
    }
    return HKS_ERROR_NOT_EXIST;
}

/* ---- 4. L53 extended HDI symbols imported by libhuks_ext_hdi_service_1.1.z.so ----
 * (Note: HuksHdiGetErrorInfo and HuksHdiGetStatInfo are already defined upstream
 *  in openharmony/security_huks hks_core_interfaces.c!) */
int32_t HuksHdiDeleteKey(const struct HksBlob *key, const struct HksParamSet *paramSet)
{
    (void)key;
    (void)paramSet;
    /* Software keyblobs are stateless (stored by huks_service); no hardware slot to clear. */
    return HKS_SUCCESS;
}

#define UNSUPPORTED_EXT_FN(name, ...) \
    int32_t name(__VA_ARGS__) { return HKS_ERROR_NOT_SUPPORTED; }

UNSUPPORTED_EXT_FN(HuksHdiWrapKey, const void *a, const void *b, const void *c, void *d)
UNSUPPORTED_EXT_FN(HuksHdiUnwrapKey, const void *a, const void *b, const void *c, void *d)
UNSUPPORTED_EXT_FN(HuksHdiMigrateKey, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(HuksHdiUpgradeData, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(HuksHdiWrapData, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(HuksHdiUnwrapData, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(HuksHdiBatchUnwrapKey, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiSliceKey, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiLoadKey, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiRecoveryKey, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiPrePackKey, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiPackKey, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiPostPackKey, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiCheckKeyValidity, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiClearRecoveredKey, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiExistsRecoveredKey, const void *a, const void *b, void *c)
UNSUPPORTED_EXT_FN(DistributeKeyHdiRefreshKey, const void *a, const void *b, void *c)
