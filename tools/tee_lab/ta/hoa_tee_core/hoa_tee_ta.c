/*
 * ADR-001-V9: GlobalPlatform Trusted Application executing in ARM64 S-EL0
 * inside real OP-TEE OS.
 *
 * Security & Honesty Boundary:
 *   - LAB_ONLY_NOT_DEVICE_EVIDENCE
 *   - All keys generated inside S-EL0 via TEE_GenerateKey without TEE_USAGE_EXTRACTABLE
 *   - Attestation tokens carry explicit LAB_ONLY marker and are never Huawei certs
 */
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>
#include "hoa_tee_ta.h"

#define HOA_LAB_DEVKEY_OBJ_ID "hoa_v9_lab_dev_attest_ecc256"

static TEE_Result sha256_buf(const void *in, size_t in_len, uint8_t out[32])
{
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    size_t out_len = 32;
    TEE_Result res = TEE_AllocateOperation(&op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
    if (res != TEE_SUCCESS)
        return res;
    res = TEE_DigestDoFinal(op, in, in_len, out, &out_len);
    TEE_FreeOperation(op);
    if (res == TEE_SUCCESS && out_len != 32)
        return TEE_ERROR_GENERIC;
    return res;
}

static TEE_Result derive_obj_id(const void *alias, size_t alias_len, uint8_t id[32])
{
    if (!alias || alias_len == 0 || alias_len > 128)
        return TEE_ERROR_BAD_PARAMETERS;
    return sha256_buf(alias, alias_len, id);
}

static TEE_Result cmd_ping_echo(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INOUT,
                                   TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp)
        return TEE_ERROR_BAD_PARAMETERS;

    params[0].value.a ^= 0xA5A55A5Au;
    params[0].value.b = 0x56395445u; /* 'V9TE' */

    size_t in_sz = params[1].memref.size;
    if (params[2].memref.size < in_sz) {
        params[2].memref.size = in_sz;
        return TEE_ERROR_SHORT_BUFFER;
    }
    const uint8_t *src = params[1].memref.buffer;
    uint8_t *dst = params[2].memref.buffer;
    for (size_t i = 0; i < in_sz; i++)
        dst[i] = src[i] ^ 0x5Au;
    params[2].memref.size = in_sz;
    return TEE_SUCCESS;
}

static TEE_Result cmd_gen_random(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp || !params[0].memref.buffer || params[0].memref.size == 0 ||
        params[0].memref.size > 4096)
        return TEE_ERROR_BAD_PARAMETERS;

    TEE_GenerateRandom(params[0].memref.buffer, params[0].memref.size);
    return TEE_SUCCESS;
}

static TEE_Result cmd_sha256(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp)
        return TEE_ERROR_BAD_PARAMETERS;
    if (params[1].memref.size < 32) {
        params[1].memref.size = 32;
        return TEE_ERROR_SHORT_BUFFER;
    }
    TEE_Result res = sha256_buf(params[0].memref.buffer, params[0].memref.size,
                                params[1].memref.buffer);
    if (res == TEE_SUCCESS)
        params[1].memref.size = 32;
    return res;
}

static TEE_Result cmd_aes_gcm_ephemeral_test(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                   TEE_PARAM_TYPE_VALUE_OUTPUT,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp || params[0].memref.size == 0 || params[0].memref.size > 1024)
        return TEE_ERROR_BAD_PARAMETERS;

    size_t plen = params[0].memref.size;
    if (params[1].memref.size < plen) {
        params[1].memref.size = plen;
        return TEE_ERROR_SHORT_BUFFER;
    }

    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_OperationHandle enc = TEE_HANDLE_NULL;
    TEE_OperationHandle dec = TEE_HANDLE_NULL;
    uint8_t iv[12];
    uint8_t aad[8] = { 'H','O','A','V','9','A','A','D' };
    uint8_t ct[1024];
    uint8_t pt_out[1024];
    uint8_t tag[16];
    size_t ct_len = sizeof(ct);
    size_t tag_len = sizeof(tag);
    size_t pt_len = sizeof(pt_out);
    TEE_Result res;

    TEE_GenerateRandom(iv, sizeof(iv));

    res = TEE_AllocateTransientObject(TEE_TYPE_AES, 256, &key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_GenerateKey(key, 256, NULL, 0);
    if (res != TEE_SUCCESS) goto out;

    /* Encrypt */
    res = TEE_AllocateOperation(&enc, TEE_ALG_AES_GCM, TEE_MODE_ENCRYPT, 256);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_SetOperationKey(enc, key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_AEInit(enc, iv, sizeof(iv), 128, sizeof(aad), plen);
    if (res != TEE_SUCCESS) goto out;
    TEE_AEUpdateAAD(enc, aad, sizeof(aad));
    res = TEE_AEEncryptFinal(enc, params[0].memref.buffer, plen, ct, &ct_len, tag, &tag_len);
    if (res != TEE_SUCCESS) goto out;

    /* Valid Decrypt */
    res = TEE_AllocateOperation(&dec, TEE_ALG_AES_GCM, TEE_MODE_DECRYPT, 256);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_SetOperationKey(dec, key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_AEInit(dec, iv, sizeof(iv), 128, sizeof(aad), ct_len);
    if (res != TEE_SUCCESS) goto out;
    TEE_AEUpdateAAD(dec, aad, sizeof(aad));
    res = TEE_AEDecryptFinal(dec, ct, ct_len, pt_out, &pt_len, tag, tag_len);
    if (res != TEE_SUCCESS) goto out;

    /* Negative test: flip 1 bit in tag -> MUST return TEE_ERROR_MAC_INVALID */
    tag[0] ^= 0x01;
    TEE_ResetOperation(dec);
    res = TEE_AEInit(dec, iv, sizeof(iv), 128, sizeof(aad), ct_len);
    if (res != TEE_SUCCESS) goto out;
    TEE_AEUpdateAAD(dec, aad, sizeof(aad));
    uint8_t bad_out[1024];
    size_t bad_len = sizeof(bad_out);
    TEE_Result neg_res = TEE_AEDecryptFinal(dec, ct, ct_len, bad_out, &bad_len, tag, tag_len);
    params[2].value.a = neg_res;
    params[2].value.b = (neg_res == TEE_ERROR_MAC_INVALID) ? 1u : 0u;

    TEE_MemMove(params[1].memref.buffer, pt_out, pt_len);
    params[1].memref.size = pt_len;
    res = TEE_SUCCESS;
out:
    if (enc != TEE_HANDLE_NULL) TEE_FreeOperation(enc);
    if (dec != TEE_HANDLE_NULL) TEE_FreeOperation(dec);
    if (key != TEE_HANDLE_NULL) TEE_FreeTransientObject(key);
    return res;
}

static TEE_Result cmd_ecc_ephemeral_test(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_VALUE_OUTPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp || params[0].memref.size != 32)
        return TEE_ERROR_BAD_PARAMETERS;

    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_OperationHandle sign_op = TEE_HANDLE_NULL;
    TEE_OperationHandle ver_op = TEE_HANDLE_NULL;
    TEE_Attribute attr;
    uint8_t sig[128];
    size_t sig_len = sizeof(sig);
    uint8_t bad_digest[32];
    TEE_Result res;

    TEE_InitValueAttribute(&attr, TEE_ATTR_ECC_CURVE, TEE_ECC_CURVE_NIST_P256, 0);
    res = TEE_AllocateTransientObject(TEE_TYPE_ECDSA_KEYPAIR, 256, &key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_GenerateKey(key, 256, &attr, 1);
    if (res != TEE_SUCCESS) goto out;

    res = TEE_AllocateOperation(&sign_op, TEE_ALG_ECDSA_P256, TEE_MODE_SIGN, 256);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_SetOperationKey(sign_op, key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_AsymmetricSignDigest(sign_op, NULL, 0, params[0].memref.buffer, 32, sig, &sig_len);
    if (res != TEE_SUCCESS) goto out;

    res = TEE_AllocateOperation(&ver_op, TEE_ALG_ECDSA_P256, TEE_MODE_VERIFY, 256);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_SetOperationKey(ver_op, key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_AsymmetricVerifyDigest(ver_op, NULL, 0, params[0].memref.buffer, 32, sig, sig_len);
    if (res != TEE_SUCCESS) goto out;

    /* Negative test: flip 1 bit in digest -> MUST fail */
    TEE_MemMove(bad_digest, params[0].memref.buffer, 32);
    bad_digest[0] ^= 0x80;
    TEE_Result neg_res = TEE_AsymmetricVerifyDigest(ver_op, NULL, 0, bad_digest, 32, sig, sig_len);
    params[1].value.a = sig_len;
    params[1].value.b = neg_res;
    res = TEE_SUCCESS;
out:
    if (sign_op != TEE_HANDLE_NULL) TEE_FreeOperation(sign_op);
    if (ver_op != TEE_HANDLE_NULL) TEE_FreeOperation(ver_op);
    if (key != TEE_HANDLE_NULL) TEE_FreeTransientObject(key);
    return res;
}

static TEE_Result cmd_rsa_ephemeral_test(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_VALUE_OUTPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp || params[0].memref.size != 32)
        return TEE_ERROR_BAD_PARAMETERS;

    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_OperationHandle sign_op = TEE_HANDLE_NULL;
    TEE_OperationHandle ver_op = TEE_HANDLE_NULL;
    uint8_t sig[256];
    size_t sig_len = sizeof(sig);
    uint8_t bad_digest[32];
    TEE_Result res;

    res = TEE_AllocateTransientObject(TEE_TYPE_RSA_KEYPAIR, 2048, &key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_GenerateKey(key, 2048, NULL, 0);
    if (res != TEE_SUCCESS) goto out;

    res = TEE_AllocateOperation(&sign_op, TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256, TEE_MODE_SIGN, 2048);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_SetOperationKey(sign_op, key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_AsymmetricSignDigest(sign_op, NULL, 0, params[0].memref.buffer, 32, sig, &sig_len);
    if (res != TEE_SUCCESS) goto out;

    res = TEE_AllocateOperation(&ver_op, TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256, TEE_MODE_VERIFY, 2048);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_SetOperationKey(ver_op, key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_AsymmetricVerifyDigest(ver_op, NULL, 0, params[0].memref.buffer, 32, sig, sig_len);
    if (res != TEE_SUCCESS) goto out;

    TEE_MemMove(bad_digest, params[0].memref.buffer, 32);
    bad_digest[31] ^= 0x01;
    TEE_Result neg_res = TEE_AsymmetricVerifyDigest(ver_op, NULL, 0, bad_digest, 32, sig, sig_len);
    params[1].value.a = sig_len;
    params[1].value.b = neg_res;
    res = TEE_SUCCESS;
out:
    if (sign_op != TEE_HANDLE_NULL) TEE_FreeOperation(sign_op);
    if (ver_op != TEE_HANDLE_NULL) TEE_FreeOperation(ver_op);
    if (key != TEE_HANDLE_NULL) TEE_FreeTransientObject(key);
    return res;
}

static TEE_Result cmd_storage_write(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp)
        return TEE_ERROR_BAD_PARAMETERS;

    uint8_t oid[32];
    TEE_Result res = derive_obj_id(params[0].memref.buffer, params[0].memref.size, oid);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle obj = TEE_HANDLE_NULL;
    uint32_t flags = TEE_DATA_FLAG_ACCESS_READ | TEE_DATA_FLAG_ACCESS_WRITE |
                     TEE_DATA_FLAG_ACCESS_WRITE_META | TEE_DATA_FLAG_OVERWRITE;
    res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE, oid, sizeof(oid),
                                     flags, TEE_HANDLE_NULL,
                                     params[1].memref.buffer, params[1].memref.size,
                                     &obj);
    if (res == TEE_SUCCESS)
        TEE_CloseObject(obj);
    return res;
}

static TEE_Result cmd_storage_read(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp)
        return TEE_ERROR_BAD_PARAMETERS;

    uint8_t oid[32];
    TEE_Result res = derive_obj_id(params[0].memref.buffer, params[0].memref.size, oid);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle obj = TEE_HANDLE_NULL;
    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, oid, sizeof(oid),
                                   TEE_DATA_FLAG_ACCESS_READ, &obj);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectInfo info;
    res = TEE_GetObjectInfo1(obj, &info);
    if (res != TEE_SUCCESS) {
        TEE_CloseObject(obj);
        return res;
    }
    if (params[1].memref.size < info.dataSize) {
        params[1].memref.size = info.dataSize;
        TEE_CloseObject(obj);
        return TEE_ERROR_SHORT_BUFFER;
    }
    size_t read_bytes = 0;
    res = TEE_ReadObjectData(obj, params[1].memref.buffer, info.dataSize, &read_bytes);
    if (res == TEE_SUCCESS)
        params[1].memref.size = read_bytes;
    TEE_CloseObject(obj);
    return res;
}

static TEE_Result cmd_storage_delete(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp)
        return TEE_ERROR_BAD_PARAMETERS;

    uint8_t oid[32];
    TEE_Result res = derive_obj_id(params[0].memref.buffer, params[0].memref.size, oid);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle obj = TEE_HANDLE_NULL;
    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, oid, sizeof(oid),
                                   TEE_DATA_FLAG_ACCESS_WRITE_META, &obj);
    if (res != TEE_SUCCESS) return res;
    return TEE_CloseAndDeletePersistentObject1(obj);
}

static TEE_Result generate_persist_ecc_by_oid(const uint8_t oid[32])
{
    TEE_ObjectHandle tkey = TEE_HANDLE_NULL;
    TEE_ObjectHandle pkey = TEE_HANDLE_NULL;
    TEE_Attribute attr;
    TEE_Result res;

    TEE_InitValueAttribute(&attr, TEE_ATTR_ECC_CURVE, TEE_ECC_CURVE_NIST_P256, 0);
    res = TEE_AllocateTransientObject(TEE_TYPE_ECDSA_KEYPAIR, 256, &tkey);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_GenerateKey(tkey, 256, &attr, 1);
    if (res != TEE_SUCCESS) goto out;

    /* Strictly NON-EXTRACTABLE: SIGN + VERIFY only, NO TEE_USAGE_EXTRACTABLE */
    res = TEE_RestrictObjectUsage1(tkey, TEE_USAGE_SIGN | TEE_USAGE_VERIFY);
    if (res != TEE_SUCCESS) goto out;

    uint32_t flags = TEE_DATA_FLAG_ACCESS_READ | TEE_DATA_FLAG_ACCESS_WRITE_META |
                     TEE_DATA_FLAG_OVERWRITE;
    res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE, oid, 32, flags, tkey,
                                     NULL, 0, &pkey);
out:
    if (pkey != TEE_HANDLE_NULL) TEE_CloseObject(pkey);
    if (tkey != TEE_HANDLE_NULL) TEE_FreeTransientObject(tkey);
    return res;
}

static TEE_Result export_ecc_pub_xy(TEE_ObjectHandle key, uint8_t pub_x[32], uint8_t pub_y[32])
{
    uint8_t bx[32], by[32];
    size_t xl = sizeof(bx), yl = sizeof(by);
    TEE_MemFill(pub_x, 0, 32);
    TEE_MemFill(pub_y, 0, 32);
    TEE_Result res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_ECC_PUBLIC_VALUE_X, bx, &xl);
    if (res != TEE_SUCCESS || xl > 32) return (res == TEE_SUCCESS) ? TEE_ERROR_GENERIC : res;
    res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_ECC_PUBLIC_VALUE_Y, by, &yl);
    if (res != TEE_SUCCESS || yl > 32) return (res == TEE_SUCCESS) ? TEE_ERROR_GENERIC : res;
    /* Right-align big-endian coordinates to 32 bytes */
    TEE_MemMove(pub_x + (32 - xl), bx, xl);
    TEE_MemMove(pub_y + (32 - yl), by, yl);
    return TEE_SUCCESS;
}

static TEE_Result cmd_key_gen_ecc_persist(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp) return TEE_ERROR_BAD_PARAMETERS;
    uint8_t oid[32];
    TEE_Result res = derive_obj_id(params[0].memref.buffer, params[0].memref.size, oid);
    if (res != TEE_SUCCESS) return res;
    return generate_persist_ecc_by_oid(oid);
}

static TEE_Result cmd_key_export_ecc_pub(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp) return TEE_ERROR_BAD_PARAMETERS;
    if (params[1].memref.size < 64) {
        params[1].memref.size = 64;
        return TEE_ERROR_SHORT_BUFFER;
    }
    uint8_t oid[32];
    TEE_Result res = derive_obj_id(params[0].memref.buffer, params[0].memref.size, oid);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, oid, 32,
                                   TEE_DATA_FLAG_ACCESS_READ, &key);
    if (res != TEE_SUCCESS) return res;

    uint8_t *out = params[1].memref.buffer;
    res = export_ecc_pub_xy(key, out, out + 32);
    TEE_CloseObject(key);
    if (res == TEE_SUCCESS)
        params[1].memref.size = 64;
    return res;
}

static TEE_Result cmd_key_sign_ecc_digest(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp || params[1].memref.size != 32)
        return TEE_ERROR_BAD_PARAMETERS;

    uint8_t oid[32];
    TEE_Result res = derive_obj_id(params[0].memref.buffer, params[0].memref.size, oid);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, oid, 32,
                                   TEE_DATA_FLAG_ACCESS_READ, &key);
    if (res != TEE_SUCCESS) return res;

    res = TEE_AllocateOperation(&op, TEE_ALG_ECDSA_P256, TEE_MODE_SIGN, 256);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_SetOperationKey(op, key);
    if (res != TEE_SUCCESS) goto out;

    size_t sig_len = params[2].memref.size;
    res = TEE_AsymmetricSignDigest(op, NULL, 0, params[1].memref.buffer, 32,
                                   params[2].memref.buffer, &sig_len);
    if (res == TEE_SUCCESS)
        params[2].memref.size = sig_len;
out:
    if (op != TEE_HANDLE_NULL) TEE_FreeOperation(op);
    TEE_CloseObject(key);
    return res;
}

static TEE_Result cmd_key_verify_ecc_digest(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp || params[1].memref.size != 32)
        return TEE_ERROR_BAD_PARAMETERS;

    uint8_t oid[32];
    TEE_Result res = derive_obj_id(params[0].memref.buffer, params[0].memref.size, oid);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, oid, 32,
                                   TEE_DATA_FLAG_ACCESS_READ, &key);
    if (res != TEE_SUCCESS) return res;

    res = TEE_AllocateOperation(&op, TEE_ALG_ECDSA_P256, TEE_MODE_VERIFY, 256);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_SetOperationKey(op, key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_AsymmetricVerifyDigest(op, NULL, 0, params[1].memref.buffer, 32,
                                     params[2].memref.buffer, params[2].memref.size);
out:
    if (op != TEE_HANDLE_NULL) TEE_FreeOperation(op);
    TEE_CloseObject(key);
    return res;
}

static TEE_Result cmd_key_check_non_extract(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_VALUE_OUTPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp) return TEE_ERROR_BAD_PARAMETERS;

    uint8_t oid[32];
    TEE_Result res = derive_obj_id(params[0].memref.buffer, params[0].memref.size, oid);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, oid, 32,
                                   TEE_DATA_FLAG_ACCESS_READ, &key);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectInfo info;
    res = TEE_GetObjectInfo1(key, &info);
    TEE_CloseObject(key);
    if (res != TEE_SUCCESS) return res;

    params[1].value.a = info.objectUsage;
    params[1].value.b = (info.objectUsage & TEE_USAGE_EXTRACTABLE) ? 1u : 0u;
    return TEE_SUCCESS;
}

static TEE_Result cmd_key_gen_aes_persist(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp) return TEE_ERROR_BAD_PARAMETERS;

    uint8_t oid[32];
    TEE_Result res = derive_obj_id(params[0].memref.buffer, params[0].memref.size, oid);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle tkey = TEE_HANDLE_NULL;
    TEE_ObjectHandle pkey = TEE_HANDLE_NULL;
    res = TEE_AllocateTransientObject(TEE_TYPE_AES, 256, &tkey);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_GenerateKey(tkey, 256, NULL, 0);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_RestrictObjectUsage1(tkey, TEE_USAGE_ENCRYPT | TEE_USAGE_DECRYPT);
    if (res != TEE_SUCCESS) goto out;

    uint32_t flags = TEE_DATA_FLAG_ACCESS_READ | TEE_DATA_FLAG_ACCESS_WRITE_META |
                     TEE_DATA_FLAG_OVERWRITE;
    res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE, oid, 32, flags, tkey,
                                     NULL, 0, &pkey);
out:
    if (pkey != TEE_HANDLE_NULL) TEE_CloseObject(pkey);
    if (tkey != TEE_HANDLE_NULL) TEE_FreeTransientObject(tkey);
    return res;
}

static TEE_Result cmd_key_aes_gcm(uint32_t pt, TEE_Param params[4], bool is_encrypt)
{
    /* p0=alias, p1=iv(12B), p2=in_buf, p3=out_buf (enc: ct||tag16; dec: pt) */
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_OUTPUT);
    if (pt != exp || params[1].memref.size != 12)
        return TEE_ERROR_BAD_PARAMETERS;

    uint8_t oid[32];
    TEE_Result res = derive_obj_id(params[0].memref.buffer, params[0].memref.size, oid);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, oid, 32,
                                   TEE_DATA_FLAG_ACCESS_READ, &key);
    if (res != TEE_SUCCESS) return res;

    res = TEE_AllocateOperation(&op, TEE_ALG_AES_GCM,
                                is_encrypt ? TEE_MODE_ENCRYPT : TEE_MODE_DECRYPT, 256);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_SetOperationKey(op, key);
    if (res != TEE_SUCCESS) goto out;

    if (is_encrypt) {
        size_t plen = params[2].memref.size;
        if (params[3].memref.size < plen + 16) {
            params[3].memref.size = plen + 16;
            res = TEE_ERROR_SHORT_BUFFER;
            goto out;
        }
        res = TEE_AEInit(op, params[1].memref.buffer, 12, 128, 0, plen);
        if (res != TEE_SUCCESS) goto out;
        size_t ct_len = plen;
        size_t tag_len = 16;
        uint8_t *out = params[3].memref.buffer;
        res = TEE_AEEncryptFinal(op, params[2].memref.buffer, plen,
                                 out, &ct_len, out + plen, &tag_len);
        if (res == TEE_SUCCESS)
            params[3].memref.size = ct_len + tag_len;
    } else {
        if (params[2].memref.size < 16) {
            res = TEE_ERROR_BAD_PARAMETERS;
            goto out;
        }
        size_t ct_len = params[2].memref.size - 16;
        if (params[3].memref.size < ct_len) {
            params[3].memref.size = ct_len;
            res = TEE_ERROR_SHORT_BUFFER;
            goto out;
        }
        res = TEE_AEInit(op, params[1].memref.buffer, 12, 128, 0, ct_len);
        if (res != TEE_SUCCESS) goto out;
        size_t pt_len = params[3].memref.size;
        uint8_t *in = params[2].memref.buffer;
        res = TEE_AEDecryptFinal(op, in, ct_len,
                                 params[3].memref.buffer, &pt_len,
                                 in + ct_len, 16);
        if (res == TEE_SUCCESS)
            params[3].memref.size = pt_len;
    }
out:
    if (op != TEE_HANDLE_NULL) TEE_FreeOperation(op);
    TEE_CloseObject(key);
    return res;
}

static TEE_Result cmd_attest_provision_devkey(uint32_t pt, TEE_Param params[4])
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                   TEE_PARAM_TYPE_VALUE_OUTPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (pt != exp) return TEE_ERROR_BAD_PARAMETERS;
    if (params[0].memref.size < 64) {
        params[0].memref.size = 64;
        return TEE_ERROR_SHORT_BUFFER;
    }
    uint8_t dev_oid[32];
    TEE_Result res = derive_obj_id(HOA_LAB_DEVKEY_OBJ_ID, sizeof(HOA_LAB_DEVKEY_OBJ_ID) - 1, dev_oid);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, dev_oid, 32,
                                   TEE_DATA_FLAG_ACCESS_READ, &key);
    uint32_t newly_created = 0;
    if (res == TEE_ERROR_ITEM_NOT_FOUND) {
        res = generate_persist_ecc_by_oid(dev_oid);
        if (res != TEE_SUCCESS) return res;
        newly_created = 1;
        res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, dev_oid, 32,
                                       TEE_DATA_FLAG_ACCESS_READ, &key);
    }
    if (res != TEE_SUCCESS) return res;

    uint8_t *out = params[0].memref.buffer;
    res = export_ecc_pub_xy(key, out, out + 32);
    TEE_ObjectInfo info;
    if (res == TEE_SUCCESS)
        res = TEE_GetObjectInfo1(key, &info);
    TEE_CloseObject(key);
    if (res == TEE_SUCCESS) {
        params[0].memref.size = 64;
        params[1].value.a = newly_created;
        params[1].value.b = (info.objectUsage & TEE_USAGE_EXTRACTABLE) ? 1u : 0u;
    }
    return res;
}

static TEE_Result cmd_attest_key_lab_only(uint32_t pt, TEE_Param params[4])
{
    /*
     * p0: memref IN  = app_key_alias
     * p1: memref IN  = [challenge(32B) | app_id(64B) | device_id_claim(64B)] (160B)
     * p2: value  IN  = a: mode (0=STANDARD, 1=ANON_STAGE1)
     * p3: memref OUT = [struct hoa_lab_attest_tbs | sig(64B raw r||s)]
     */
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_VALUE_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_OUTPUT);
    if (pt != exp || params[1].memref.size != 160)
        return TEE_ERROR_BAD_PARAMETERS;

    size_t need = sizeof(struct hoa_lab_attest_tbs) + 64;
    if (params[3].memref.size < need) {
        params[3].memref.size = need;
        return TEE_ERROR_SHORT_BUFFER;
    }

    uint8_t app_oid[32], dev_oid[32];
    TEE_Result res = derive_obj_id(params[0].memref.buffer, params[0].memref.size, app_oid);
    if (res != TEE_SUCCESS) return res;
    res = derive_obj_id(HOA_LAB_DEVKEY_OBJ_ID, sizeof(HOA_LAB_DEVKEY_OBJ_ID) - 1, dev_oid);
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle app_key = TEE_HANDLE_NULL;
    TEE_ObjectHandle dev_key = TEE_HANDLE_NULL;
    TEE_OperationHandle op = TEE_HANDLE_NULL;

    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, app_oid, 32,
                                   TEE_DATA_FLAG_ACCESS_READ, &app_key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, dev_oid, 32,
                                   TEE_DATA_FLAG_ACCESS_READ, &dev_key);
    if (res != TEE_SUCCESS) goto out;

    TEE_ObjectInfo app_info;
    res = TEE_GetObjectInfo1(app_key, &app_info);
    if (res != TEE_SUCCESS) goto out;

    struct hoa_lab_attest_tbs tbs;
    TEE_MemFill(&tbs, 0, sizeof(tbs));
    TEE_MemMove(tbs.magic, HOA_ATTEST_TBS_MAGIC, 8);
    tbs.version = 1u;
    tbs.mode = params[2].value.a;
    tbs.sec_level = 2u; /* TEE_ARM64_SEL0_OPTEE */
    tbs.key_usage = app_info.objectUsage;
    tbs.key_extractable = (app_info.objectUsage & TEE_USAGE_EXTRACTABLE) ? 1u : 0u;

    const uint8_t *meta = params[1].memref.buffer;
    TEE_MemMove(tbs.challenge, meta, 32);
    TEE_MemMove(tbs.app_id, meta + 32, 63);
    TEE_MemMove(tbs.device_id_claim, meta + 96, 63);
    TEE_MemMove(tbs.lab_marker, HOA_ATTEST_LAB_MARKER, sizeof(HOA_ATTEST_LAB_MARKER) - 1);

    res = export_ecc_pub_xy(app_key, tbs.app_pub_x, tbs.app_pub_y);
    if (res != TEE_SUCCESS) goto out;

    uint8_t digest[32];
    res = sha256_buf(&tbs, sizeof(tbs), digest);
    if (res != TEE_SUCCESS) goto out;

    uint8_t sig[64];
    size_t sig_len = sizeof(sig);
    res = TEE_AllocateOperation(&op, TEE_ALG_ECDSA_P256, TEE_MODE_SIGN, 256);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_SetOperationKey(op, dev_key);
    if (res != TEE_SUCCESS) goto out;
    res = TEE_AsymmetricSignDigest(op, NULL, 0, digest, 32, sig, &sig_len);
    if (res != TEE_SUCCESS || sig_len != 64) {
        if (res == TEE_SUCCESS) res = TEE_ERROR_GENERIC;
        goto out;
    }

    uint8_t *out = params[3].memref.buffer;
    TEE_MemMove(out, &tbs, sizeof(tbs));
    TEE_MemMove(out + sizeof(tbs), sig, 64);
    params[3].memref.size = need;
out:
    if (op != TEE_HANDLE_NULL) TEE_FreeOperation(op);
    if (dev_key != TEE_HANDLE_NULL) TEE_CloseObject(dev_key);
    if (app_key != TEE_HANDLE_NULL) TEE_CloseObject(app_key);
    return res;
}

TEE_Result TA_CreateEntryPoint(void)
{
    IMSG("HOA V9 TA created in ARM64 S-EL0");
    return TEE_SUCCESS;
}

void TA_DestroyEntryPoint(void)
{
    IMSG("HOA V9 TA destroyed");
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t pt, TEE_Param __maybe_unused params[4],
                                    void **sess_ctx)
{
    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE);
    if (pt != exp)
        return TEE_ERROR_BAD_PARAMETERS;
    *sess_ctx = (void *)(uintptr_t)0x5639u;
    return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void __maybe_unused *sess_ctx)
{
}

TEE_Result TA_InvokeCommandEntryPoint(void __maybe_unused *sess_ctx,
                                      uint32_t cmd_id, uint32_t pt,
                                      TEE_Param params[4])
{
    switch (cmd_id) {
    case HOA_CMD_PING_ECHO:               return cmd_ping_echo(pt, params);
    case HOA_CMD_GEN_RANDOM:              return cmd_gen_random(pt, params);
    case HOA_CMD_SHA256:                  return cmd_sha256(pt, params);
    case HOA_CMD_AES_GCM_EPHEMERAL_TEST:  return cmd_aes_gcm_ephemeral_test(pt, params);
    case HOA_CMD_ECC_EPHEMERAL_SIGN_TEST: return cmd_ecc_ephemeral_test(pt, params);
    case HOA_CMD_RSA_EPHEMERAL_SIGN_TEST: return cmd_rsa_ephemeral_test(pt, params);
    case HOA_CMD_STORAGE_WRITE:           return cmd_storage_write(pt, params);
    case HOA_CMD_STORAGE_READ:            return cmd_storage_read(pt, params);
    case HOA_CMD_STORAGE_DELETE:          return cmd_storage_delete(pt, params);
    case HOA_CMD_KEY_GEN_ECC_PERSIST:     return cmd_key_gen_ecc_persist(pt, params);
    case HOA_CMD_KEY_EXPORT_ECC_PUB:      return cmd_key_export_ecc_pub(pt, params);
    case HOA_CMD_KEY_SIGN_ECC_DIGEST:     return cmd_key_sign_ecc_digest(pt, params);
    case HOA_CMD_KEY_VERIFY_ECC_DIGEST:   return cmd_key_verify_ecc_digest(pt, params);
    case HOA_CMD_KEY_DELETE:              return cmd_storage_delete(pt, params);
    case HOA_CMD_KEY_CHECK_NON_EXTRACT:   return cmd_key_check_non_extract(pt, params);
    case HOA_CMD_KEY_GEN_AES_PERSIST:     return cmd_key_gen_aes_persist(pt, params);
    case HOA_CMD_KEY_AES_GCM_ENCRYPT:     return cmd_key_aes_gcm(pt, params, true);
    case HOA_CMD_KEY_AES_GCM_DECRYPT:     return cmd_key_aes_gcm(pt, params, false);
    case HOA_CMD_ATTEST_PROVISION_DEVKEY: return cmd_attest_provision_devkey(pt, params);
    case HOA_CMD_ATTEST_KEY_LAB_ONLY:     return cmd_attest_key_lab_only(pt, params);
    default:                              return TEE_ERROR_NOT_SUPPORTED;
    }
}
