/*
 * ADR-001-V9c: HarmonyOS HUKS HDI-style backend routing through
 * OHOS_TEEC_* -> real OP-TEE libteec.so -> /dev/tee0 -> ARM64 EL3 SMC -> S-EL0 TA.
 */
#include "ohos_huks_optee.h"
#include "ohos_teec_compat.h"
#include "hoa_tee_ta.h"
#include <stdlib.h>
#include <string.h>

/* GP TEE Internal verification error codes returned across TEEC_InvokeCommand */
#define HOA_TEE_ERROR_MAC_INVALID        0xFFFF3071u
#define HOA_TEE_ERROR_SIGNATURE_INVALID  0xFFFF3072u

static int32_t map_teec_err(TEEC_Result res)
{
    switch (res) {
    case TEEC_SUCCESS:                   return OHOS_HKS_SUCCESS;
    case TEEC_ERROR_BAD_PARAMETERS:      return OHOS_HKS_ERROR_INVALID_ARGUMENT;
    case TEEC_ERROR_NOT_SUPPORTED:       return OHOS_HKS_ERROR_NOT_SUPPORTED;
    case TEEC_ERROR_ITEM_NOT_FOUND:      return OHOS_HKS_ERROR_NOT_EXIST;
    case HOA_TEE_ERROR_MAC_INVALID:
    case HOA_TEE_ERROR_SIGNATURE_INVALID:return OHOS_HKS_ERROR_VERIFICATION_FAIL;
    default:                             return OHOS_HKS_ERROR_CRYPTO_ENGINE_ERR;
    }
}

int32_t OhosHuksOpTeeInit(struct OhosHuksOpTeeCtx *ctx)
{
    if (!ctx) return OHOS_HKS_ERROR_INVALID_ARGUMENT;
    memset(ctx, 0, sizeof(*ctx));

    TEEC_Context *tc = calloc(1, sizeof(*tc));
    TEEC_Session *ts = calloc(1, sizeof(*ts));
    if (!tc || !ts) {
        free(tc);
        free(ts);
        return OHOS_HKS_ERROR_CRYPTO_ENGINE_ERR;
    }

    TEEC_Result res = OHOS_TEEC_InitializeContext(NULL, tc);
    if (res != TEEC_SUCCESS) {
        free(tc);
        free(ts);
        return map_teec_err(res);
    }

    TEEC_UUID uuid = HOA_TEE_TA_UUID;
    uint32_t origin = 0;
    res = OHOS_TEEC_OpenSession(tc, ts, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
    if (res != TEEC_SUCCESS) {
        OHOS_TEEC_FinalizeContext(tc);
        free(tc);
        free(ts);
        return map_teec_err(res);
    }

    ctx->teec_ctx = tc;
    ctx->teec_sess = ts;
    ctx->initialized = 1;
    return OHOS_HKS_SUCCESS;
}

void OhosHuksOpTeeFinalize(struct OhosHuksOpTeeCtx *ctx)
{
    if (!ctx || !ctx->initialized) return;
    OHOS_TEEC_CloseSession((TEEC_Session *)ctx->teec_sess);
    OHOS_TEEC_FinalizeContext((TEEC_Context *)ctx->teec_ctx);
    free(ctx->teec_sess);
    free(ctx->teec_ctx);
    memset(ctx, 0, sizeof(*ctx));
}

static int32_t invoke_alias_only(struct OhosHuksOpTeeCtx *ctx, uint32_t cmd, const char *alias)
{
    if (!ctx || !ctx->initialized || !alias || !alias[0])
        return OHOS_HKS_ERROR_INVALID_ARGUMENT;
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = strlen(alias);
    uint32_t origin = 0;
    return map_teec_err(OHOS_TEEC_InvokeCommand((TEEC_Session *)ctx->teec_sess, cmd, &op, &origin));
}

int32_t OhosHuksOpTeeGenerateAes256Key(struct OhosHuksOpTeeCtx *ctx, const char *alias)
{
    return invoke_alias_only(ctx, HOA_CMD_KEY_GEN_AES_PERSIST, alias);
}

int32_t OhosHuksOpTeeGenerateEcc256Key(struct OhosHuksOpTeeCtx *ctx, const char *alias)
{
    return invoke_alias_only(ctx, HOA_CMD_KEY_GEN_ECC_PERSIST, alias);
}

int32_t OhosHuksOpTeeDeleteKey(struct OhosHuksOpTeeCtx *ctx, const char *alias)
{
    return invoke_alias_only(ctx, HOA_CMD_KEY_DELETE, alias);
}

int32_t OhosHuksOpTeeEncryptAesGcm(struct OhosHuksOpTeeCtx *ctx, const char *alias,
                                   const uint8_t iv[12], const uint8_t *pt, size_t pt_len,
                                   uint8_t *ct_and_tag, size_t *out_len)
{
    if (!ctx || !ctx->initialized || !alias || !iv || !pt || !ct_and_tag || !out_len)
        return OHOS_HKS_ERROR_INVALID_ARGUMENT;
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = strlen(alias);
    op.params[1].tmpref.buffer = (void *)iv;
    op.params[1].tmpref.size = 12;
    op.params[2].tmpref.buffer = (void *)pt;
    op.params[2].tmpref.size = pt_len;
    op.params[3].tmpref.buffer = ct_and_tag;
    op.params[3].tmpref.size = *out_len;
    uint32_t origin = 0;
    TEEC_Result res = OHOS_TEEC_InvokeCommand((TEEC_Session *)ctx->teec_sess,
                                              HOA_CMD_KEY_AES_GCM_ENCRYPT, &op, &origin);
    if (res == TEEC_SUCCESS)
        *out_len = op.params[3].tmpref.size;
    return map_teec_err(res);
}

int32_t OhosHuksOpTeeDecryptAesGcm(struct OhosHuksOpTeeCtx *ctx, const char *alias,
                                   const uint8_t iv[12], const uint8_t *ct_and_tag, size_t in_len,
                                   uint8_t *pt, size_t *pt_len)
{
    if (!ctx || !ctx->initialized || !alias || !iv || !ct_and_tag || !pt || !pt_len)
        return OHOS_HKS_ERROR_INVALID_ARGUMENT;
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = strlen(alias);
    op.params[1].tmpref.buffer = (void *)iv;
    op.params[1].tmpref.size = 12;
    op.params[2].tmpref.buffer = (void *)ct_and_tag;
    op.params[2].tmpref.size = in_len;
    op.params[3].tmpref.buffer = pt;
    op.params[3].tmpref.size = *pt_len;
    uint32_t origin = 0;
    TEEC_Result res = OHOS_TEEC_InvokeCommand((TEEC_Session *)ctx->teec_sess,
                                              HOA_CMD_KEY_AES_GCM_DECRYPT, &op, &origin);
    if (res == TEEC_SUCCESS)
        *pt_len = op.params[3].tmpref.size;
    return map_teec_err(res);
}

int32_t OhosHuksOpTeeExportEcc256Pub(struct OhosHuksOpTeeCtx *ctx, const char *alias,
                                     uint8_t pub_xy[64])
{
    if (!ctx || !ctx->initialized || !alias || !pub_xy)
        return OHOS_HKS_ERROR_INVALID_ARGUMENT;
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                     TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = strlen(alias);
    op.params[1].tmpref.buffer = pub_xy;
    op.params[1].tmpref.size = 64;
    uint32_t origin = 0;
    return map_teec_err(OHOS_TEEC_InvokeCommand((TEEC_Session *)ctx->teec_sess,
                                                HOA_CMD_KEY_EXPORT_ECC_PUB, &op, &origin));
}

int32_t OhosHuksOpTeeSignEcc256Digest(struct OhosHuksOpTeeCtx *ctx, const char *alias,
                                      const uint8_t digest[32], uint8_t sig_rs[64])
{
    if (!ctx || !ctx->initialized || !alias || !digest || !sig_rs)
        return OHOS_HKS_ERROR_INVALID_ARGUMENT;
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = strlen(alias);
    op.params[1].tmpref.buffer = (void *)digest;
    op.params[1].tmpref.size = 32;
    op.params[2].tmpref.buffer = sig_rs;
    op.params[2].tmpref.size = 64;
    uint32_t origin = 0;
    TEEC_Result res = OHOS_TEEC_InvokeCommand((TEEC_Session *)ctx->teec_sess,
                                              HOA_CMD_KEY_SIGN_ECC_DIGEST, &op, &origin);
    if (res == TEEC_SUCCESS && op.params[2].tmpref.size != 64)
        return OHOS_HKS_ERROR_CRYPTO_ENGINE_ERR;
    return map_teec_err(res);
}

int32_t OhosHuksOpTeeVerifyEcc256Digest(struct OhosHuksOpTeeCtx *ctx, const char *alias,
                                        const uint8_t digest[32], const uint8_t sig_rs[64])
{
    if (!ctx || !ctx->initialized || !alias || !digest || !sig_rs)
        return OHOS_HKS_ERROR_INVALID_ARGUMENT;
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_INPUT, TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = strlen(alias);
    op.params[1].tmpref.buffer = (void *)digest;
    op.params[1].tmpref.size = 32;
    op.params[2].tmpref.buffer = (void *)sig_rs;
    op.params[2].tmpref.size = 64;
    uint32_t origin = 0;
    return map_teec_err(OHOS_TEEC_InvokeCommand((TEEC_Session *)ctx->teec_sess,
                                                HOA_CMD_KEY_VERIFY_ECC_DIGEST, &op, &origin));
}

int32_t OhosHuksOpTeeProvisionLabDevKey(struct OhosHuksOpTeeCtx *ctx,
                                        uint8_t dev_pub_xy[64],
                                        uint32_t *newly_created,
                                        uint32_t *extractable)
{
    if (!ctx || !ctx->initialized || !dev_pub_xy)
        return OHOS_HKS_ERROR_INVALID_ARGUMENT;
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_VALUE_OUTPUT,
                                     TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = dev_pub_xy;
    op.params[0].tmpref.size = 64;
    uint32_t origin = 0;
    TEEC_Result res = OHOS_TEEC_InvokeCommand((TEEC_Session *)ctx->teec_sess,
                                              HOA_CMD_ATTEST_PROVISION_DEVKEY, &op, &origin);
    if (res == TEEC_SUCCESS) {
        if (newly_created) *newly_created = op.params[1].value.a;
        if (extractable)   *extractable = op.params[1].value.b;
    }
    return map_teec_err(res);
}

int32_t OhosHuksOpTeeAttestKeyLabOnly(struct OhosHuksOpTeeCtx *ctx,
                                      const char *alias,
                                      const uint8_t challenge[32],
                                      const char *app_id,
                                      const char *device_id_claim,
                                      uint32_t mode,
                                      uint8_t *out_buf, size_t *out_len)
{
    if (!ctx || !ctx->initialized || !alias || !challenge || !app_id || !device_id_claim ||
        !out_buf || !out_len)
        return OHOS_HKS_ERROR_INVALID_ARGUMENT;

    uint8_t meta[160];
    memset(meta, 0, sizeof(meta));
    memcpy(meta, challenge, 32);
    strncpy((char *)(meta + 32), app_id, 63);
    strncpy((char *)(meta + 96), device_id_claim, 63);

    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_VALUE_INPUT, TEEC_MEMREF_TEMP_OUTPUT);
    op.params[0].tmpref.buffer = (void *)alias;
    op.params[0].tmpref.size = strlen(alias);
    op.params[1].tmpref.buffer = meta;
    op.params[1].tmpref.size = sizeof(meta);
    op.params[2].value.a = mode;
    op.params[3].tmpref.buffer = out_buf;
    op.params[3].tmpref.size = *out_len;

    uint32_t origin = 0;
    TEEC_Result res = OHOS_TEEC_InvokeCommand((TEEC_Session *)ctx->teec_sess,
                                              HOA_CMD_ATTEST_KEY_LAB_ONLY, &op, &origin);
    if (res == TEEC_SUCCESS)
        *out_len = op.params[3].tmpref.size;
    return map_teec_err(res);
}
