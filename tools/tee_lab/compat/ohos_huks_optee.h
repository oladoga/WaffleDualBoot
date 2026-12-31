/*
 * ADR-001-V9c: HarmonyOS HUKS HDI-style backend backed by REAL ARM64 S-EL0
 * OP-TEE Trusted Application (hoa_tee_core).
 *
 * Strictly preserves the existing V7b/V8b software HUKS regression baseline
 * untouched; this module lives independently in tools/tee_lab/.
 */
#ifndef OHOS_HUKS_OPTEE_H
#define OHOS_HUKS_OPTEE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* OpenHarmony HksErrorCode compatible status codes */
#define OHOS_HKS_SUCCESS                  0
#define OHOS_HKS_ERROR_INVALID_ARGUMENT  (-2)
#define OHOS_HKS_ERROR_NOT_SUPPORTED     (-4)
#define OHOS_HKS_ERROR_NOT_EXIST         (-13)
#define OHOS_HKS_ERROR_CRYPTO_ENGINE_ERR (-24)
#define OHOS_HKS_ERROR_VERIFICATION_FAIL (-25)

struct OhosHuksOpTeeCtx {
    void *teec_ctx;
    void *teec_sess;
    int   initialized;
};

int32_t OhosHuksOpTeeInit(struct OhosHuksOpTeeCtx *ctx);
void    OhosHuksOpTeeFinalize(struct OhosHuksOpTeeCtx *ctx);

int32_t OhosHuksOpTeeGenerateAes256Key(struct OhosHuksOpTeeCtx *ctx, const char *alias);
int32_t OhosHuksOpTeeEncryptAesGcm(struct OhosHuksOpTeeCtx *ctx, const char *alias,
                                   const uint8_t iv[12], const uint8_t *pt, size_t pt_len,
                                   uint8_t *ct_and_tag, size_t *out_len);
int32_t OhosHuksOpTeeDecryptAesGcm(struct OhosHuksOpTeeCtx *ctx, const char *alias,
                                   const uint8_t iv[12], const uint8_t *ct_and_tag, size_t in_len,
                                   uint8_t *pt, size_t *pt_len);

int32_t OhosHuksOpTeeGenerateEcc256Key(struct OhosHuksOpTeeCtx *ctx, const char *alias);
int32_t OhosHuksOpTeeExportEcc256Pub(struct OhosHuksOpTeeCtx *ctx, const char *alias,
                                     uint8_t pub_xy[64]);
int32_t OhosHuksOpTeeSignEcc256Digest(struct OhosHuksOpTeeCtx *ctx, const char *alias,
                                      const uint8_t digest[32], uint8_t sig_rs[64]);
int32_t OhosHuksOpTeeVerifyEcc256Digest(struct OhosHuksOpTeeCtx *ctx, const char *alias,
                                        const uint8_t digest[32], const uint8_t sig_rs[64]);
int32_t OhosHuksOpTeeDeleteKey(struct OhosHuksOpTeeCtx *ctx, const char *alias);

/*
 * LAB_ONLY isolated attestation helper (NEVER submits to Huawei prod,
 * NEVER claims Huawei hardware trust root).
 */
int32_t OhosHuksOpTeeProvisionLabDevKey(struct OhosHuksOpTeeCtx *ctx,
                                        uint8_t dev_pub_xy[64],
                                        uint32_t *newly_created,
                                        uint32_t *extractable);
int32_t OhosHuksOpTeeAttestKeyLabOnly(struct OhosHuksOpTeeCtx *ctx,
                                      const char *alias,
                                      const uint8_t challenge[32],
                                      const char *app_id,
                                      const char *device_id_claim,
                                      uint32_t mode,
                                      uint8_t *out_buf, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* OHOS_HUKS_OPTEE_H */
