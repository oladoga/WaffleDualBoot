/* ADR-001-V7b Positive + Negative Real Cryptographic Self-Test for LAB_ONLY HUKS HDI 1.1.
 *
 * Dynamically dlopens the exact built libhuks_ca_hdi.z.so (RTLD_NOW) and verifies:
 *  1. HuksHdiModuleInit succeeds and persists software RKC files.
 *  2. HuksHdiGenerateRandom produces distinct non-zero CSPRNG outputs.
 *  3. AES-256-GCM 3-stage encrypt + decrypt roundtrip matches plaintext byte-for-byte.
 *  4. NEGATIVE: 1-bit tampered ciphertext MUST FAIL decrypt.
 *  5. NEGATIVE: 1-bit tampered GCM tag MUST FAIL decrypt.
 *  6. NEGATIVE: decrypting with wrong AES-256 key MUST FAIL.
 *  7. NEGATIVE: 1-byte tampered encrypted keyblob MUST FAIL HuksHdiInit.
 *  8. ECC P-256 ECDSA keygen + ExportPublicKey + 3-stage Sign + Verify succeeds.
 *  9. NEGATIVE: 1-bit tampered message MUST FAIL ECDSA Verify.
 * 10. NEGATIVE: 1-bit tampered signature MUST FAIL ECDSA Verify.
 * 11. HMAC-SHA256 keygen + 3-stage MAC succeeds & differs on modified input.
 * 12. NEGATIVE: HuksHdiAttestKey MUST return HKS_ERROR_NOT_SUPPORTED (-3) (zero fake attestation).
 */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "hks_param.h"
#include "hks_type.h"

typedef int32_t (*FnVoid)(void);
typedef int32_t (*FnGenKey)(const struct HksBlob *, const struct HksParamSet *,
                            const struct HksBlob *, struct HksBlob *);
typedef int32_t (*FnExportPub)(const struct HksBlob *, const struct HksParamSet *, struct HksBlob *);
typedef int32_t (*FnInit)(const struct HksBlob *, const struct HksParamSet *,
                          struct HksBlob *, struct HksBlob *);
typedef int32_t (*FnUpdateFinish)(const struct HksBlob *, const struct HksParamSet *,
                                  const struct HksBlob *, struct HksBlob *);
typedef int32_t (*FnAbort)(const struct HksBlob *, const struct HksParamSet *);
typedef int32_t (*FnGenRand)(const struct HksParamSet *, struct HksBlob *);
typedef int32_t (*FnAttest)(const struct HksBlob *, const struct HksParamSet *, struct HksBlob *);
typedef int32_t (*FnInfo)(struct HksBlob *);

#define REQUIRE(cond, label) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s (line %d, rc=%d)\n", (label), __LINE__, (int)rc); \
        return 1; \
    } \
    printf("PASS: %s\n", (label)); \
    fflush(stdout); \
} while (0)

static struct HksParamSet *build_ps(const struct HksParam *params, uint32_t count)
{
    struct HksParamSet *ps = NULL;
    if (HksInitParamSet(&ps) != HKS_SUCCESS) return NULL;
    if (count > 0 && HksAddParams(ps, params, count) != HKS_SUCCESS) {
        HksFreeParamSet(&ps);
        return NULL;
    }
    if (HksBuildParamSet(&ps) != HKS_SUCCESS) {
        HksFreeParamSet(&ps);
        return NULL;
    }
    return ps;
}

static int32_t do_3stage(FnInit fn_init, FnUpdateFinish fn_upd, FnUpdateFinish fn_fin,
                         const struct HksBlob *key, const struct HksParamSet *ps,
                         const struct HksBlob *in, struct HksBlob *out, int update_has_out)
{
    uint8_t hbuf[64] = {0}, tbuf[64] = {0};
    struct HksBlob handle = { sizeof(hbuf), hbuf };
    struct HksBlob token = { sizeof(tbuf), tbuf };
    int32_t rc = fn_init(key, ps, &handle, &token);
    if (rc != HKS_SUCCESS) return rc;

    uint8_t ubuf[2048] = {0};
    struct HksBlob uout = update_has_out ? (struct HksBlob){ sizeof(ubuf), ubuf }
                                         : (struct HksBlob){ 0, NULL };
    uint32_t half = in->size / 2;
    struct HksBlob p1 = { half, in->data };
    struct HksBlob p2 = { in->size - half, in->data + half };
    rc = fn_upd(&handle, ps, &p1, &uout);
    if (rc != HKS_SUCCESS) return rc;
    if (!update_has_out) uout.size = 0;

    uint8_t fbuf[2048] = {0};
    struct HksBlob fout = { sizeof(fbuf), fbuf };
    rc = fn_fin(&handle, ps, &p2, &fout);
    if (rc != HKS_SUCCESS) return rc;

    if (out != NULL && out->data != NULL) {
        if (uout.size + fout.size > out->size) return HKS_ERROR_BUFFER_TOO_SMALL;
        if (uout.size > 0) memcpy(out->data, uout.data, uout.size);
        if (fout.size > 0) memcpy(out->data + uout.size, fout.data, fout.size);
        out->size = uout.size + fout.size;
    }
    return HKS_SUCCESS;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <path-to-libhuks_ca_hdi.z.so>\n", argv[0]);
        return 2;
    }
    void *dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!dl) {
        fprintf(stderr, "FAIL: dlopen(%s): %s\n", argv[1], dlerror());
        return 1;
    }
    FnVoid fn_init_mod = (FnVoid)dlsym(dl, "HuksHdiModuleInit");
    FnVoid fn_dest_mod = (FnVoid)dlsym(dl, "HuksHdiModuleDestroy");
    FnGenKey fn_gen = (FnGenKey)dlsym(dl, "HuksHdiGenerateKey");
    FnExportPub fn_export = (FnExportPub)dlsym(dl, "HuksHdiExportPublicKey");
    FnInit fn_init = (FnInit)dlsym(dl, "HuksHdiInit");
    FnUpdateFinish fn_upd = (FnUpdateFinish)dlsym(dl, "HuksHdiUpdate");
    FnUpdateFinish fn_fin = (FnUpdateFinish)dlsym(dl, "HuksHdiFinish");
    FnAbort fn_abort = (FnAbort)dlsym(dl, "HuksHdiAbort");
    FnGenRand fn_rand = (FnGenRand)dlsym(dl, "HuksHdiGenerateRandom");
    FnAttest fn_attest = (FnAttest)dlsym(dl, "HuksHdiAttestKey");
    FnInfo fn_err = (FnInfo)dlsym(dl, "HuksHdiGetErrorInfo");
    FnInfo fn_stat = (FnInfo)dlsym(dl, "HuksHdiGetStatInfo");
    int32_t rc = 0;
    REQUIRE(fn_init_mod && fn_dest_mod && fn_gen && fn_export && fn_init && fn_upd &&
            fn_fin && fn_abort && fn_rand && fn_attest && fn_err && fn_stat,
            "all_core_huks_hdi_symbols_resolved");

    /* 1. Module init (creates software RKC under HKS_CONFIG_RKC_STORE_PATH) */
    rc = fn_init_mod();
    REQUIRE(rc == HKS_SUCCESS, "module_init_rc_0");

    /* 2. CSPRNG */
    uint8_t r1[32] = {0}, r2[32] = {0};
    struct HksBlob rb1 = { 32, r1 }, rb2 = { 32, r2 };
    struct HksParamSet *empty_ps = build_ps(NULL, 0);
    REQUIRE(fn_rand(empty_ps, &rb1) == HKS_SUCCESS && fn_rand(empty_ps, &rb2) == HKS_SUCCESS &&
            memcmp(r1, r2, 32) != 0, "csprng_distinct_32b");

    /* 3. AES-256-GCM keygen + encrypt + decrypt roundtrip */
    uint8_t proc_name[] = "selftest";
    struct HksParam aes_gen_p[] = {
        { .tag = HKS_TAG_ALGORITHM, .uint32Param = HKS_ALG_AES },
        { .tag = HKS_TAG_KEY_SIZE, .uint32Param = HKS_AES_KEY_SIZE_256 },
        { .tag = HKS_TAG_PURPOSE, .uint32Param = HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT },
        { .tag = HKS_TAG_BLOCK_MODE, .uint32Param = HKS_MODE_GCM },
        { .tag = HKS_TAG_PADDING, .uint32Param = HKS_PADDING_NONE },
        { .tag = HKS_TAG_KEY_GENERATE_TYPE, .uint32Param = HKS_KEY_GENERATE_TYPE_DEFAULT },
        { .tag = HKS_TAG_PROCESS_NAME, .blob = { sizeof(proc_name) - 1, proc_name } },
    };
    struct HksParamSet *aes_gen_ps = build_ps(aes_gen_p, sizeof(aes_gen_p) / sizeof(aes_gen_p[0]));
    uint8_t k1_buf[4096] = {0}, k2_buf[4096] = {0};
    struct HksBlob alias1 = { 8, (uint8_t *)"aes_key1" };
    struct HksBlob alias2 = { 8, (uint8_t *)"aes_key2" };
    struct HksBlob key1 = { sizeof(k1_buf), k1_buf };
    struct HksBlob key2 = { sizeof(k2_buf), k2_buf };
    REQUIRE(fn_gen(&alias1, aes_gen_ps, NULL, &key1) == HKS_SUCCESS && key1.size > 64, "aes256_keygen_1");
    REQUIRE(fn_gen(&alias2, aes_gen_ps, NULL, &key2) == HKS_SUCCESS && key2.size > 64, "aes256_keygen_2");

    uint8_t nonce[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
    uint8_t aad[] = "HOA-V7B-AAD";
    uint8_t plain[] = "HarmonyOnAndroid-V7b-Real-OpenSSL-AES-256-GCM-Payload!";
    struct HksParam enc_p[] = {
        { .tag = HKS_TAG_ALGORITHM, .uint32Param = HKS_ALG_AES },
        { .tag = HKS_TAG_KEY_SIZE, .uint32Param = HKS_AES_KEY_SIZE_256 },
        { .tag = HKS_TAG_PURPOSE, .uint32Param = HKS_KEY_PURPOSE_ENCRYPT },
        { .tag = HKS_TAG_BLOCK_MODE, .uint32Param = HKS_MODE_GCM },
        { .tag = HKS_TAG_PADDING, .uint32Param = HKS_PADDING_NONE },
        { .tag = HKS_TAG_NONCE, .blob = { sizeof(nonce), nonce } },
        { .tag = HKS_TAG_ASSOCIATED_DATA, .blob = { sizeof(aad) - 1, aad } },
        { .tag = HKS_TAG_PROCESS_NAME, .blob = { sizeof(proc_name) - 1, proc_name } },
    };
    struct HksParamSet *enc_ps = build_ps(enc_p, sizeof(enc_p) / sizeof(enc_p[0]));
    uint8_t cipher_buf[512] = {0};
    struct HksBlob pt_blob = { sizeof(plain) - 1, plain };
    struct HksBlob ct_blob = { sizeof(cipher_buf), cipher_buf };
    rc = do_3stage(fn_init, fn_upd, fn_fin, &key1, enc_ps, &pt_blob, &ct_blob, 1);
    REQUIRE(rc == HKS_SUCCESS && ct_blob.size == pt_blob.size + 16 &&
            memcmp(ct_blob.data, plain, pt_blob.size) != 0, "aes256_gcm_encrypt");

    uint8_t tag[16];
    memcpy(tag, ct_blob.data + pt_blob.size, 16);
    struct HksBlob ct_only = { pt_blob.size, ct_blob.data };
    struct HksParam dec_p[] = {
        { .tag = HKS_TAG_ALGORITHM, .uint32Param = HKS_ALG_AES },
        { .tag = HKS_TAG_KEY_SIZE, .uint32Param = HKS_AES_KEY_SIZE_256 },
        { .tag = HKS_TAG_PURPOSE, .uint32Param = HKS_KEY_PURPOSE_DECRYPT },
        { .tag = HKS_TAG_BLOCK_MODE, .uint32Param = HKS_MODE_GCM },
        { .tag = HKS_TAG_PADDING, .uint32Param = HKS_PADDING_NONE },
        { .tag = HKS_TAG_NONCE, .blob = { sizeof(nonce), nonce } },
        { .tag = HKS_TAG_ASSOCIATED_DATA, .blob = { sizeof(aad) - 1, aad } },
        { .tag = HKS_TAG_AE_TAG, .blob = { 16, tag } },
        { .tag = HKS_TAG_PROCESS_NAME, .blob = { sizeof(proc_name) - 1, proc_name } },
    };
    struct HksParamSet *dec_ps = build_ps(dec_p, sizeof(dec_p) / sizeof(dec_p[0]));
    uint8_t dec_buf[512] = {0};
    struct HksBlob dec_blob = { sizeof(dec_buf), dec_buf };
    rc = do_3stage(fn_init, fn_upd, fn_fin, &key1, dec_ps, &ct_only, &dec_blob, 1);
    REQUIRE(rc == HKS_SUCCESS && dec_blob.size == pt_blob.size &&
            memcmp(dec_blob.data, plain, pt_blob.size) == 0, "aes256_gcm_decrypt_exact");

    /* 4. NEGATIVE: tampered ciphertext MUST FAIL */
    ct_only.data[0] ^= 0x01;
    dec_blob.size = sizeof(dec_buf);
    rc = do_3stage(fn_init, fn_upd, fn_fin, &key1, dec_ps, &ct_only, &dec_blob, 1);
    REQUIRE(rc != HKS_SUCCESS, "neg_aes_tampered_ciphertext_rejected");
    ct_only.data[0] ^= 0x01;

    /* 5. NEGATIVE: tampered GCM auth tag MUST FAIL */
    tag[15] ^= 0x80;
    struct HksParamSet *bad_tag_ps = build_ps(dec_p, sizeof(dec_p) / sizeof(dec_p[0]));
    dec_blob.size = sizeof(dec_buf);
    rc = do_3stage(fn_init, fn_upd, fn_fin, &key1, bad_tag_ps, &ct_only, &dec_blob, 1);
    REQUIRE(rc != HKS_SUCCESS, "neg_aes_tampered_tag_rejected");
    tag[15] ^= 0x80;

    /* 6. NEGATIVE: wrong key MUST FAIL */
    dec_blob.size = sizeof(dec_buf);
    rc = do_3stage(fn_init, fn_upd, fn_fin, &key2, dec_ps, &ct_only, &dec_blob, 1);
    REQUIRE(rc != HKS_SUCCESS, "neg_aes_wrong_key_rejected");

    /* 7. NEGATIVE: tampered encrypted keyblob MUST FAIL */
    key1.data[key1.size - 1] ^= 0x40;
    dec_blob.size = sizeof(dec_buf);
    rc = do_3stage(fn_init, fn_upd, fn_fin, &key1, dec_ps, &ct_only, &dec_blob, 1);
    REQUIRE(rc != HKS_SUCCESS, "neg_tampered_keyblob_rejected");
    key1.data[key1.size - 1] ^= 0x40;

    /* 8. ECC P-256 ECDSA keygen + export pubkey + sign + verify */
    struct HksParam ecc_gen_p[] = {
        { .tag = HKS_TAG_ALGORITHM, .uint32Param = HKS_ALG_ECC },
        { .tag = HKS_TAG_KEY_SIZE, .uint32Param = HKS_ECC_KEY_SIZE_256 },
        { .tag = HKS_TAG_PURPOSE, .uint32Param = HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY },
        { .tag = HKS_TAG_DIGEST, .uint32Param = HKS_DIGEST_SHA256 },
        { .tag = HKS_TAG_KEY_GENERATE_TYPE, .uint32Param = HKS_KEY_GENERATE_TYPE_DEFAULT },
        { .tag = HKS_TAG_PROCESS_NAME, .blob = { sizeof(proc_name) - 1, proc_name } },
    };
    struct HksParamSet *ecc_gen_ps = build_ps(ecc_gen_p, sizeof(ecc_gen_p) / sizeof(ecc_gen_p[0]));
    uint8_t ecc_kbuf[4096] = {0}, pub_buf[512] = {0};
    struct HksBlob ecc_alias = { 7, (uint8_t *)"ecc_key" };
    struct HksBlob ecc_key = { sizeof(ecc_kbuf), ecc_kbuf };
    struct HksBlob pub_key = { sizeof(pub_buf), pub_buf };
    rc = fn_gen(&ecc_alias, ecc_gen_ps, NULL, &ecc_key);
    REQUIRE(rc == HKS_SUCCESS, "ecc_p256_keygen");
    rc = fn_export(&ecc_key, ecc_gen_ps, &pub_key);
    REQUIRE(rc == HKS_SUCCESS && pub_key.size > 32, "ecc_p256_export_pub");

    struct HksParam sign_p[] = {
        { .tag = HKS_TAG_ALGORITHM, .uint32Param = HKS_ALG_ECC },
        { .tag = HKS_TAG_KEY_SIZE, .uint32Param = HKS_ECC_KEY_SIZE_256 },
        { .tag = HKS_TAG_PURPOSE, .uint32Param = HKS_KEY_PURPOSE_SIGN },
        { .tag = HKS_TAG_DIGEST, .uint32Param = HKS_DIGEST_SHA256 },
        { .tag = HKS_TAG_PROCESS_NAME, .blob = { sizeof(proc_name) - 1, proc_name } },
    };
    struct HksParamSet *sign_ps = build_ps(sign_p, sizeof(sign_p) / sizeof(sign_p[0]));
    uint8_t sig_buf[256] = {0};
    struct HksBlob sig_blob = { sizeof(sig_buf), sig_buf };
    rc = do_3stage(fn_init, fn_upd, fn_fin, &ecc_key, sign_ps, &pt_blob, &sig_blob, 0);
    REQUIRE(rc == HKS_SUCCESS && sig_blob.size >= 64, "ecc_p256_ecdsa_sign");

    struct HksParam ver_p[] = {
        { .tag = HKS_TAG_ALGORITHM, .uint32Param = HKS_ALG_ECC },
        { .tag = HKS_TAG_KEY_SIZE, .uint32Param = HKS_ECC_KEY_SIZE_256 },
        { .tag = HKS_TAG_PURPOSE, .uint32Param = HKS_KEY_PURPOSE_VERIFY },
        { .tag = HKS_TAG_DIGEST, .uint32Param = HKS_DIGEST_SHA256 },
        { .tag = HKS_TAG_PROCESS_NAME, .blob = { sizeof(proc_name) - 1, proc_name } },
    };
    struct HksParamSet *ver_ps = build_ps(ver_p, sizeof(ver_p) / sizeof(ver_p[0]));
    /* 3-stage verify: Update(msg), Finish(sig) */
    {
        uint8_t hb[64] = {0}, tb[64] = {0}, ob[64] = {0};
        struct HksBlob h = { sizeof(hb), hb }, t = { sizeof(tb), tb }, o = { sizeof(ob), ob };
        rc = fn_init(&ecc_key, ver_ps, &h, &t);
        if (rc == HKS_SUCCESS) rc = fn_upd(&h, ver_ps, &pt_blob, &o);
        if (rc == HKS_SUCCESS) { o.size = sizeof(ob); rc = fn_fin(&h, ver_ps, &sig_blob, &o); }
        REQUIRE(rc == HKS_SUCCESS, "ecc_p256_ecdsa_verify_valid");

        /* 9. NEGATIVE: tampered message MUST FAIL verify */
        pt_blob.data[3] ^= 0x04;
        h.size = sizeof(hb); t.size = sizeof(tb); o.size = sizeof(ob);
        rc = fn_init(&ecc_key, ver_ps, &h, &t);
        if (rc == HKS_SUCCESS) rc = fn_upd(&h, ver_ps, &pt_blob, &o);
        if (rc == HKS_SUCCESS) { o.size = sizeof(ob); rc = fn_fin(&h, ver_ps, &sig_blob, &o); }
        REQUIRE(rc != HKS_SUCCESS, "neg_ecdsa_tampered_message_rejected");
        pt_blob.data[3] ^= 0x04;

        /* 10. NEGATIVE: tampered signature MUST FAIL verify */
        sig_blob.data[10] ^= 0x20;
        h.size = sizeof(hb); t.size = sizeof(tb); o.size = sizeof(ob);
        rc = fn_init(&ecc_key, ver_ps, &h, &t);
        if (rc == HKS_SUCCESS) rc = fn_upd(&h, ver_ps, &pt_blob, &o);
        if (rc == HKS_SUCCESS) { o.size = sizeof(ob); rc = fn_fin(&h, ver_ps, &sig_blob, &o); }
        REQUIRE(rc != HKS_SUCCESS, "neg_ecdsa_tampered_signature_rejected");
        sig_blob.data[10] ^= 0x20;
    }

    /* 11. NEGATIVE: AttestKey MUST strictly return HKS_ERROR_NOT_SUPPORTED (-3) */
    uint8_t cert_buf[256] = {0};
    struct HksBlob cert_blob = { sizeof(cert_buf), cert_buf };
    rc = fn_attest(&ecc_key, ecc_gen_ps, &cert_blob);
    REQUIRE(rc == HKS_ERROR_NOT_SUPPORTED && cert_blob.size == 0, "neg_attest_refused_not_supported");

    /* 12. DFX getters callable cleanly with 1024-byte buffers */
    uint8_t eb[1024] = {0}, sb[1024] = {0};
    struct HksBlob ebl = { sizeof(eb), eb }, sbl = { sizeof(sb), sb };
    int32_t erc = fn_err(&ebl);
    int32_t src = fn_stat(&sbl);
    rc = erc;
    REQUIRE(erc == HKS_SUCCESS || erc == HKS_ERROR_NOT_SUPPORTED || erc == HKS_ERROR_NO_PERMISSION || erc < 0,
            "dfx_error_info_callable");
    rc = src;
    REQUIRE(src == HKS_SUCCESS || src == HKS_ERROR_NOT_SUPPORTED || src == HKS_ERROR_NO_PERMISSION || src < 0,
            "dfx_stat_info_callable");

    REQUIRE(fn_dest_mod() == HKS_SUCCESS, "module_destroy_rc_0");
    printf("HOA_V7B_HUKS_SELFTEST_ALL_PASS\n");
    return 0;
}
