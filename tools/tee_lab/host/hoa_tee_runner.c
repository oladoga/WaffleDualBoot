/*
 * ADR-001-V9b/V9c/V9d: In-guest ARM64 REE test runner executing inside
 * QEMU ARM64 (-machine virt,secure=on) + TF-A (EL3) + OP-TEE OS (S-EL1/S-EL0).
 *
 * Phases:
 *   --phase boot1   : V9b core crypto/shmem/storage/keygen + V9c HarmonyOS GP/HUKS
 *                     bridge + V9d TEE Stage-1 LAB_ONLY attestation artifact export
 *   --phase boot2   : Post cold-reboot persistence verification + deletion checks
 *   --phase isolate : Normal-world vs Secure-world isolation & tampered-TA rejection
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <signal.h>

#include <tee_client_api.h>
#include "hoa_tee_ta.h"
#include "ohos_teec_compat.h"
#include "ohos_huks_optee.h"

#define STATE_DIR "/data/v9_state"

static int g_pass = 0;
static int g_fail = 0;

static void record_check(const char *name, int ok, const char *detail)
{
    if (ok) g_pass++;
    else    g_fail++;
    printf("HOA_V9_CHECK name=%s status=%s detail=%s\n",
           name, ok ? "PASS" : "FAIL", detail ? detail : "");
    fflush(stdout);
}

static void hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char hd[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hd[(in[i] >> 4) & 0xF];
        out[i * 2 + 1] = hd[in[i] & 0xF];
    }
    out[len * 2] = '\0';
}

static int write_file_all(const char *path, const void *buf, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    ssize_t w = write(fd, buf, len);
    fsync(fd);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

static int read_file_all(const char *path, void *buf, size_t max_len, size_t *out_len)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, max_len);
    close(fd);
    if (r < 0) return -1;
    *out_len = (size_t)r;
    return 0;
}

static int scan_dir_for_plaintext(const char *dir_path, const char *needle)
{
    DIR *d = opendir(dir_path);
    if (!d) return -1;
    struct dirent *de;
    size_t nlen = strlen(needle);
    int files_seen = 0;
    int found = 0;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char fp[512];
        snprintf(fp, sizeof(fp), "%s/%s", dir_path, de->d_name);
        struct stat st;
        if (stat(fp, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        files_seen++;
        int fd = open(fp, O_RDONLY);
        if (fd < 0) continue;
        uint8_t buf[8192];
        ssize_t r = read(fd, buf, sizeof(buf));
        close(fd);
        if (r >= (ssize_t)nlen) {
            for (ssize_t i = 0; i <= r - (ssize_t)nlen; i++) {
                if (memcmp(buf + i, needle, nlen) == 0) {
                    found = 1;
                    break;
                }
            }
        }
    }
    closedir(d);
    if (files_seen == 0) return -2; /* no secure storage files created */
    return found ? 1 : 0;
}

static int run_boot1(void)
{
    mkdir(STATE_DIR, 0700);

    TEEC_Context ctx;
    TEEC_Session sess;
    TEEC_UUID uuid = HOA_TEE_TA_UUID;
    uint32_t origin = 0;
    TEEC_Result res;

    res = TEEC_InitializeContext(NULL, &ctx);
    record_check("v9b_teec_init_context", res == TEEC_SUCCESS,
                 res == TEEC_SUCCESS ? "optee_context_ok" : "init_failed");
    if (res != TEEC_SUCCESS) return 1;

    res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
    char d[128];
    snprintf(d, sizeof(d), "res=0x%x origin=%u", res, origin);
    record_check("v9b_ca_ta_open_session", res == TEEC_SUCCESS, d);
    if (res != TEEC_SUCCESS) {
        TEEC_FinalizeContext(&ctx);
        return 1;
    }

    /* 1. Command invocation + value + temp memref */
    {
        const char *msg = "HOA_V9_SECURE_WORLD_PING";
        uint8_t out[64] = {0};
        TEEC_Operation op = {0};
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INOUT, TEEC_MEMREF_TEMP_INPUT,
                                         TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
        op.params[0].value.a = 0x12345678u;
        op.params[1].tmpref.buffer = (void *)msg;
        op.params[1].tmpref.size = strlen(msg);
        op.params[2].tmpref.buffer = out;
        op.params[2].tmpref.size = sizeof(out);
        res = TEEC_InvokeCommand(&sess, HOA_CMD_PING_ECHO, &op, &origin);
        int xor_ok = (res == TEEC_SUCCESS && op.params[0].value.a == (0x12345678u ^ 0xA5A55A5Au) &&
                      op.params[0].value.b == 0x56395445u && op.params[2].tmpref.size == strlen(msg));
        for (size_t i = 0; xor_ok && i < strlen(msg); i++)
            if (out[i] != ((uint8_t)msg[i] ^ 0x5Au)) xor_ok = 0;
        snprintf(d, sizeof(d), "res=0x%x tag=0x%x", res, op.params[0].value.b);
        record_check("v9b_cmd_invoke_and_params", xor_ok, d);
    }

    /* 2. Allocated & Registered Shared Memory communication */
    {
        TEEC_SharedMemory shm_in = {0}, shm_out = {0};
        uint8_t reg_buf[64];
        memset(reg_buf, 0x3Cu, sizeof(reg_buf));
        shm_in.buffer = reg_buf;
        shm_in.size = sizeof(reg_buf);
        shm_in.flags = TEEC_MEM_INPUT;

        shm_out.size = sizeof(reg_buf);
        shm_out.flags = TEEC_MEM_OUTPUT;

        TEEC_Result r1 = TEEC_RegisterSharedMemory(&ctx, &shm_in);
        TEEC_Result r2 = TEEC_AllocateSharedMemory(&ctx, &shm_out);
        int ok = 0;
        if (r1 == TEEC_SUCCESS && r2 == TEEC_SUCCESS) {
            TEEC_Operation op = {0};
            op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INOUT, TEEC_MEMREF_WHOLE,
                                             TEEC_MEMREF_WHOLE, TEEC_NONE);
            op.params[0].value.a = 0xCAFEBABEu;
            op.params[1].memref.parent = &shm_in;
            op.params[2].memref.parent = &shm_out;
            res = TEEC_InvokeCommand(&sess, HOA_CMD_PING_ECHO, &op, &origin);
            ok = (res == TEEC_SUCCESS && op.params[2].memref.size == sizeof(reg_buf));
            const uint8_t *ob = shm_out.buffer;
            for (size_t i = 0; ok && i < sizeof(reg_buf); i++)
                if (ob[i] != (0x3Cu ^ 0x5Au)) ok = 0;
        }
        if (r2 == TEEC_SUCCESS) TEEC_ReleaseSharedMemory(&shm_out);
        if (r1 == TEEC_SUCCESS) TEEC_ReleaseSharedMemory(&shm_in);
        snprintf(d, sizeof(d), "reg=0x%x alloc=0x%x", r1, r2);
        record_check("v9b_shared_memory_comm", ok, d);
    }

    /* 3. Random number generation */
    {
        uint8_t r1[32] = {0}, r2[32] = {0};
        TEEC_Operation op = {0};
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = r1;
        op.params[0].tmpref.size = sizeof(r1);
        TEEC_Result a = TEEC_InvokeCommand(&sess, HOA_CMD_GEN_RANDOM, &op, &origin);
        op.params[0].tmpref.buffer = r2;
        op.params[0].tmpref.size = sizeof(r2);
        TEEC_Result b = TEEC_InvokeCommand(&sess, HOA_CMD_GEN_RANDOM, &op, &origin);
        uint8_t zero[32] = {0};
        int ok = (a == TEEC_SUCCESS && b == TEEC_SUCCESS &&
                  memcmp(r1, zero, 32) != 0 && memcmp(r2, zero, 32) != 0 &&
                  memcmp(r1, r2, 32) != 0);
        record_check("v9b_rng_generation", ok, ok ? "2x32B_distinct_nonzero" : "rng_fail");
    }

    /* 4. SHA-256 against FIPS 180-4 vector ("abc") */
    {
        const char *abc = "abc";
        const char *exp_hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        uint8_t dig[32] = {0};
        char hex[65] = {0};
        TEEC_Operation op = {0};
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                         TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = (void *)abc;
        op.params[0].tmpref.size = 3;
        op.params[1].tmpref.buffer = dig;
        op.params[1].tmpref.size = sizeof(dig);
        res = TEEC_InvokeCommand(&sess, HOA_CMD_SHA256, &op, &origin);
        hex_encode(dig, 32, hex);
        int ok = (res == TEEC_SUCCESS && strcmp(hex, exp_hex) == 0);
        record_check("v9b_crypto_sha256_fips", ok, ok ? "fips_abc_match" : hex);
    }

    /* 5. AES-256-GCM inside S-EL0 (+ tampered tag rejection) */
    {
        const char *pt = "HarmonyOnAndroid_V9_AES256_GCM_In_ARM64_SEL0";
        uint8_t out[128] = {0};
        TEEC_Operation op = {0};
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                         TEEC_VALUE_OUTPUT, TEEC_NONE);
        op.params[0].tmpref.buffer = (void *)pt;
        op.params[0].tmpref.size = strlen(pt);
        op.params[1].tmpref.buffer = out;
        op.params[1].tmpref.size = sizeof(out);
        res = TEEC_InvokeCommand(&sess, HOA_CMD_AES_GCM_EPHEMERAL_TEST, &op, &origin);
        int ok = (res == TEEC_SUCCESS && op.params[1].tmpref.size == strlen(pt) &&
                  memcmp(out, pt, strlen(pt)) == 0 && op.params[2].value.b == 1u);
        snprintf(d, sizeof(d), "res=0x%x tamper_rc=0x%x", res, op.params[2].value.a);
        record_check("v9b_crypto_aes256_gcm_and_tamper_reject", ok, d);
    }

    /* 6. ECC P-256 keygen + sign + verify (+ tampered digest rejection) */
    {
        uint8_t dig[32];
        for (int i = 0; i < 32; i++) dig[i] = (uint8_t)(0xA0 + i);
        TEEC_Operation op = {0};
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_VALUE_OUTPUT,
                                         TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = dig;
        op.params[0].tmpref.size = 32;
        res = TEEC_InvokeCommand(&sess, HOA_CMD_ECC_EPHEMERAL_SIGN_TEST, &op, &origin);
        int ok = (res == TEEC_SUCCESS && op.params[1].value.a == 64u &&
                  op.params[1].value.b != TEEC_SUCCESS);
        snprintf(d, sizeof(d), "res=0x%x sig_len=%u tamper_rc=0x%x",
                 res, op.params[1].value.a, op.params[1].value.b);
        record_check("v9b_crypto_ecc_p256_sign_verify_and_reject", ok, d);
    }

    /* 7. RSA-2048 PSS keygen + sign + verify (+ tampered digest rejection) */
    {
        uint8_t dig[32];
        for (int i = 0; i < 32; i++) dig[i] = (uint8_t)(0x50 + i);
        TEEC_Operation op = {0};
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_VALUE_OUTPUT,
                                         TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = dig;
        op.params[0].tmpref.size = 32;
        res = TEEC_InvokeCommand(&sess, HOA_CMD_RSA_EPHEMERAL_SIGN_TEST, &op, &origin);
        int ok = (res == TEEC_SUCCESS && op.params[1].value.a == 256u &&
                  op.params[1].value.b != TEEC_SUCCESS);
        snprintf(d, sizeof(d), "res=0x%x sig_len=%u tamper_rc=0x%x",
                 res, op.params[1].value.a, op.params[1].value.b);
        record_check("v9b_crypto_rsa2048_pss_sign_verify_and_reject", ok, d);
    }

    /* 8. Secure Storage write + readback + encrypted-on-disk verification */
    {
        const char *alias = "v9b_persist_secret_obj";
        const char *secret = "HOA_V9B_SUPER_SECRET_PERSIST_PAYLOAD_9876543210";
        TEEC_Operation op = {0};
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                         TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = (void *)alias;
        op.params[0].tmpref.size = strlen(alias);
        op.params[1].tmpref.buffer = (void *)secret;
        op.params[1].tmpref.size = strlen(secret);
        res = TEEC_InvokeCommand(&sess, HOA_CMD_STORAGE_WRITE, &op, &origin);

        uint8_t rb[128] = {0};
        TEEC_Operation op2 = {0};
        op2.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                          TEEC_NONE, TEEC_NONE);
        op2.params[0].tmpref.buffer = (void *)alias;
        op2.params[0].tmpref.size = strlen(alias);
        op2.params[1].tmpref.buffer = rb;
        op2.params[1].tmpref.size = sizeof(rb);
        TEEC_Result r2 = TEEC_InvokeCommand(&sess, HOA_CMD_STORAGE_READ, &op2, &origin);

        int scan = scan_dir_for_plaintext("/data/tee", "SUPER_SECRET_PERSIST");
        int ok = (res == TEEC_SUCCESS && r2 == TEEC_SUCCESS &&
                  op2.params[1].tmpref.size == strlen(secret) &&
                  memcmp(rb, secret, strlen(secret)) == 0 && scan == 0);
        snprintf(d, sizeof(d), "w=0x%x r=0x%x plaintext_scan=%d", res, r2, scan);
        record_check("v9b_secure_storage_encrypted_write_read", ok, d);
    }

    /* 9. Persistent non-extractable ECC keygen inside S-EL0 */
    {
        const char *kalias = "v9b_persist_ecc_key";
        TEEC_Operation op = {0};
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = (void *)kalias;
        op.params[0].tmpref.size = strlen(kalias);
        res = TEEC_InvokeCommand(&sess, HOA_CMD_KEY_GEN_ECC_PERSIST, &op, &origin);

        TEEC_Operation chk = {0};
        chk.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_VALUE_OUTPUT,
                                          TEEC_NONE, TEEC_NONE);
        chk.params[0].tmpref.buffer = (void *)kalias;
        chk.params[0].tmpref.size = strlen(kalias);
        TEEC_Result rchk = TEEC_InvokeCommand(&sess, HOA_CMD_KEY_CHECK_NON_EXTRACT, &chk, &origin);

        uint8_t pub_xy[64] = {0};
        TEEC_Operation ep = {0};
        ep.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                         TEEC_NONE, TEEC_NONE);
        ep.params[0].tmpref.buffer = (void *)kalias;
        ep.params[0].tmpref.size = strlen(kalias);
        ep.params[1].tmpref.buffer = pub_xy;
        ep.params[1].tmpref.size = sizeof(pub_xy);
        TEEC_Result rep = TEEC_InvokeCommand(&sess, HOA_CMD_KEY_EXPORT_ECC_PUB, &ep, &origin);

        int w_ok = (rep == TEEC_SUCCESS && write_file_all(STATE_DIR "/boot1_ecc_pub.bin", pub_xy, 64) == 0);
        int ok = (res == TEEC_SUCCESS && rchk == TEEC_SUCCESS && chk.params[1].value.b == 0u &&
                  rep == TEEC_SUCCESS && w_ok);
        snprintf(d, sizeof(d), "gen=0x%x usage=0x%x extractable=%u",
                 res, chk.params[1].value.a, chk.params[1].value.b);
        record_check("v9b_tee_internal_nonextractable_keygen", ok, d);
    }

    /* 10. Negative error handling: unsupported cmd, bad params, short buffer, missing item */
    {
        TEEC_Operation op = {0};
        TEEC_Result r_unsup = TEEC_InvokeCommand(&sess, 0xDEADBEEFu, &op, &origin);

        op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
        TEEC_Result r_badp = TEEC_InvokeCommand(&sess, HOA_CMD_SHA256, &op, &origin);

        const char *abc = "abc";
        uint8_t tiny[4];
        memset(&op, 0, sizeof(op));
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                         TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = (void *)abc;
        op.params[0].tmpref.size = 3;
        op.params[1].tmpref.buffer = tiny;
        op.params[1].tmpref.size = sizeof(tiny);
        TEEC_Result r_short = TEEC_InvokeCommand(&sess, HOA_CMD_SHA256, &op, &origin);

        const char *missing = "does_not_exist_key_alias";
        uint8_t out[32];
        memset(&op, 0, sizeof(op));
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                         TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = (void *)missing;
        op.params[0].tmpref.size = strlen(missing);
        op.params[1].tmpref.buffer = out;
        op.params[1].tmpref.size = sizeof(out);
        TEEC_Result r_miss = TEEC_InvokeCommand(&sess, HOA_CMD_STORAGE_READ, &op, &origin);

        int ok = (r_unsup == TEEC_ERROR_NOT_SUPPORTED &&
                  r_badp  == TEEC_ERROR_BAD_PARAMETERS &&
                  r_short == TEEC_ERROR_SHORT_BUFFER &&
                  r_miss  == TEEC_ERROR_ITEM_NOT_FOUND);
        snprintf(d, sizeof(d), "unsup=0x%x badp=0x%x short=0x%x miss=0x%x",
                 r_unsup, r_badp, r_short, r_miss);
        record_check("v9b_error_and_exception_handling", ok, d);
    }

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);

    /* ================= V9c: HarmonyOS GP Client & HUKS-to-OP-TEE Bridge ================= */
    {
        uint32_t ver = OHOS_TEEC_GetTEEVersion();
        TEEC_Result r_sec = OHOS_TEEC_SendSecfile("/vendor/bin/dummy.sec", NULL);
        TEEC_Result r_ag  = OHOS_TEEC_EXT_RegisterAgent(1, NULL, NULL);
        int ok = (ver == 0x00010100u &&
                  r_sec == TEEC_ERROR_NOT_SUPPORTED &&
                  r_ag  == TEEC_ERROR_NOT_SUPPORTED);
        snprintf(d, sizeof(d), "ver=0x%x secfile=0x%x agent=0x%x", ver, r_sec, r_ag);
        record_check("v9c_ohos_teec_compat_extensions_honest", ok, d);
    }

    struct OhosHuksOpTeeCtx hctx;
    int32_t hrc = OhosHuksOpTeeInit(&hctx);
    record_check("v9c_ohos_huks_optee_init", hrc == OHOS_HKS_SUCCESS,
                 hrc == OHOS_HKS_SUCCESS ? "huks_to_sel0_ready" : "huks_init_fail");
    if (hrc == OHOS_HKS_SUCCESS) {
        /* Persistent HUKS AES-256-GCM key -> encrypt in Boot 1, decrypt in Boot 1 AND Boot 2 */
        const char *aes_alias = "ohos_huks_v9c_aes256";
        uint8_t iv[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
        const char *msg = "OHOS_HUKS_HDI_OVER_REAL_OPTEE_SEL0_2026";
        uint8_t ct[128] = {0}, pt[128] = {0};
        size_t ct_len = sizeof(ct), pt_len = sizeof(pt);

        int32_t g = OhosHuksOpTeeGenerateAes256Key(&hctx, aes_alias);
        int32_t e = OhosHuksOpTeeEncryptAesGcm(&hctx, aes_alias, iv,
                                               (const uint8_t *)msg, strlen(msg), ct, &ct_len);
        int32_t dc = OhosHuksOpTeeDecryptAesGcm(&hctx, aes_alias, iv, ct, ct_len, pt, &pt_len);
        ct[0] ^= 0x01;
        uint8_t bad_pt[128] = {0};
        size_t bad_len = sizeof(bad_pt);
        int32_t neg = OhosHuksOpTeeDecryptAesGcm(&hctx, aes_alias, iv, ct, ct_len, bad_pt, &bad_len);
        ct[0] ^= 0x01;
        write_file_all(STATE_DIR "/huks_aes_ct.bin", ct, ct_len);

        int ok = (g == 0 && e == 0 && dc == 0 && pt_len == strlen(msg) &&
                  memcmp(pt, msg, strlen(msg)) == 0 && neg == OHOS_HKS_ERROR_VERIFICATION_FAIL);
        snprintf(d, sizeof(d), "gen=%d enc=%d dec=%d tamper=%d", g, e, dc, neg);
        record_check("v9c_ohos_huks_optee_aes_gcm_persist", ok, d);

        /* Persistent HUKS ECC-256 key -> sign & verify in Boot 1, verify survival in Boot 2 */
        const char *ecc_alias = "ohos_huks_v9c_ecc256";
        uint8_t pub[64] = {0}, sig[64] = {0}, dig[32];
        for (int i = 0; i < 32; i++) dig[i] = (uint8_t)(0x33 + i);
        int32_t ge = OhosHuksOpTeeGenerateEcc256Key(&hctx, ecc_alias);
        int32_t ep = OhosHuksOpTeeExportEcc256Pub(&hctx, ecc_alias, pub);
        int32_t sg = OhosHuksOpTeeSignEcc256Digest(&hctx, ecc_alias, dig, sig);
        int32_t vf = OhosHuksOpTeeVerifyEcc256Digest(&hctx, ecc_alias, dig, sig);
        dig[0] ^= 0x01;
        int32_t vfn = OhosHuksOpTeeVerifyEcc256Digest(&hctx, ecc_alias, dig, sig);
        write_file_all(STATE_DIR "/huks_ecc_pub.bin", pub, 64);

        int ok2 = (ge == 0 && ep == 0 && sg == 0 && vf == 0 &&
                   vfn == OHOS_HKS_ERROR_VERIFICATION_FAIL);
        snprintf(d, sizeof(d), "gen=%d sign=%d ver=%d neg=%d", ge, sg, vf, vfn);
        record_check("v9c_ohos_huks_optee_ecc_sign_verify", ok2, d);

        /* ================= V9d: Isolated-Lab Stage-1 TEE Attestation ================= */
        uint8_t dev_pub[64] = {0};
        uint32_t created = 0, extractable = 1;
        int32_t pr = OhosHuksOpTeeProvisionLabDevKey(&hctx, dev_pub, &created, &extractable);

        uint8_t challenge[32];
        for (int i = 0; i < 32; i++) challenge[i] = (uint8_t)(0xC0 ^ (i * 7));

        uint8_t std_att[512] = {0}, anon_att[512] = {0};
        size_t std_len = sizeof(std_att), anon_len = sizeof(anon_att);
        int32_t a1 = OhosHuksOpTeeAttestKeyLabOnly(
            &hctx, ecc_alias, challenge, "lab.hoa.v9d.testapp",
            "HOA_LAB_DEVICE_ID_NEVER_PROD_0001", HOA_ATTEST_MODE_STANDARD,
            std_att, &std_len);
        int32_t a2 = OhosHuksOpTeeAttestKeyLabOnly(
            &hctx, ecc_alias, challenge, "lab.hoa.v9d.testapp",
            "HOA_LAB_DEVICE_ID_NEVER_PROD_0001", HOA_ATTEST_MODE_ANON_STAGE1,
            anon_att, &anon_len);

        /* Live app-key proof-of-possession signature over challenge inside S-EL0 */
        uint8_t pop_sig[64] = {0};
        int32_t pop = OhosHuksOpTeeSignEcc256Digest(&hctx, ecc_alias, challenge, pop_sig);

        int att_ok = (pr == 0 && extractable == 0 && a1 == 0 && a2 == 0 && pop == 0 &&
                      std_len == sizeof(struct hoa_lab_attest_tbs) + 64 &&
                      anon_len == sizeof(struct hoa_lab_attest_tbs) + 64);
        snprintf(d, sizeof(d), "prov=%d extractable=%u std=%d(%zuB) anon=%d(%zuB) pop=%d",
                 pr, extractable, a1, std_len, a2, anon_len, pop);
        record_check("v9d_tee_stage1_lab_attestation_signed", att_ok, d);

        if (att_ok) {
            char hex_dev[129], hex_app[129], hex_chal[65], hex_pop[129];
            char hex_std[1025], hex_anon[1025];
            hex_encode(dev_pub, 64, hex_dev);
            hex_encode(pub, 64, hex_app);
            hex_encode(challenge, 32, hex_chal);
            hex_encode(pop_sig, 64, hex_pop);
            hex_encode(std_att, std_len, hex_std);
            hex_encode(anon_att, anon_len, hex_anon);
            printf("HOA_V9D_ARTIFACT dev_pub=%s\n", hex_dev);
            printf("HOA_V9D_ARTIFACT app_pub=%s\n", hex_app);
            printf("HOA_V9D_ARTIFACT challenge=%s\n", hex_chal);
            printf("HOA_V9D_ARTIFACT pop_sig=%s\n", hex_pop);
            printf("HOA_V9D_ARTIFACT std_attest=%s\n", hex_std);
            printf("HOA_V9D_ARTIFACT anon_stage1=%s\n", hex_anon);
            fflush(stdout);
        }

        OhosHuksOpTeeFinalize(&hctx);
    }

    printf("HOA_V9_SUMMARY phase=boot1 pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

static int run_boot2(void)
{
    TEEC_Context ctx;
    TEEC_Session sess;
    TEEC_UUID uuid = HOA_TEE_TA_UUID;
    uint32_t origin = 0;
    TEEC_Result res;
    char d[128];

    res = TEEC_InitializeContext(NULL, &ctx);
    if (res != TEEC_SUCCESS) {
        record_check("v9b_boot2_teec_init", 0, "init_failed");
        return 1;
    }
    res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
    if (res != TEEC_SUCCESS) {
        record_check("v9b_boot2_open_session", 0, "open_failed");
        TEEC_FinalizeContext(&ctx);
        return 1;
    }

    /* 1. Verify Boot 1 persistent secret survived cold reboot */
    {
        const char *alias = "v9b_persist_secret_obj";
        const char *exp_secret = "HOA_V9B_SUPER_SECRET_PERSIST_PAYLOAD_9876543210";
        uint8_t rb[128] = {0};
        TEEC_Operation op = {0};
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                         TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = (void *)alias;
        op.params[0].tmpref.size = strlen(alias);
        op.params[1].tmpref.buffer = rb;
        op.params[1].tmpref.size = sizeof(rb);
        res = TEEC_InvokeCommand(&sess, HOA_CMD_STORAGE_READ, &op, &origin);
        int ok = (res == TEEC_SUCCESS && op.params[1].tmpref.size == strlen(exp_secret) &&
                  memcmp(rb, exp_secret, strlen(exp_secret)) == 0);
        snprintf(d, sizeof(d), "res=0x%x len=%zu", res, op.params[1].tmpref.size);
        record_check("v9b_reboot_secure_storage_persisted", ok, d);

        /* Delete & verify gone */
        TEEC_Operation del = {0};
        del.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
        del.params[0].tmpref.buffer = (void *)alias;
        del.params[0].tmpref.size = strlen(alias);
        TEEC_Result rd = TEEC_InvokeCommand(&sess, HOA_CMD_STORAGE_DELETE, &del, &origin);
        op.params[1].tmpref.size = sizeof(rb);
        TEEC_Result r_after = TEEC_InvokeCommand(&sess, HOA_CMD_STORAGE_READ, &op, &origin);
        snprintf(d, sizeof(d), "del=0x%x after_read=0x%x", rd, r_after);
        record_check("v9b_secure_storage_delete_verified",
                     rd == TEEC_SUCCESS && r_after == TEEC_ERROR_ITEM_NOT_FOUND, d);
    }

    /* 2. Verify Boot 1 persistent non-extractable ECC key survived cold reboot & signs new digest */
    {
        const char *kalias = "v9b_persist_ecc_key";
        uint8_t pub1[64] = {0}, pub2[64] = {0}, sig[64] = {0}, dig[32];
        size_t pub1_len = 0;
        int r_ok = (read_file_all(STATE_DIR "/boot1_ecc_pub.bin", pub1, sizeof(pub1), &pub1_len) == 0 &&
                    pub1_len == 64);

        TEEC_Operation ep = {0};
        ep.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                         TEEC_NONE, TEEC_NONE);
        ep.params[0].tmpref.buffer = (void *)kalias;
        ep.params[0].tmpref.size = strlen(kalias);
        ep.params[1].tmpref.buffer = pub2;
        ep.params[1].tmpref.size = sizeof(pub2);
        TEEC_Result r_ep = TEEC_InvokeCommand(&sess, HOA_CMD_KEY_EXPORT_ECC_PUB, &ep, &origin);

        for (int i = 0; i < 32; i++) dig[i] = (uint8_t)(0x77 + i);
        TEEC_Operation sg = {0};
        sg.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                         TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
        sg.params[0].tmpref.buffer = (void *)kalias;
        sg.params[0].tmpref.size = strlen(kalias);
        sg.params[1].tmpref.buffer = dig;
        sg.params[1].tmpref.size = 32;
        sg.params[2].tmpref.buffer = sig;
        sg.params[2].tmpref.size = sizeof(sig);
        TEEC_Result r_sg = TEEC_InvokeCommand(&sess, HOA_CMD_KEY_SIGN_ECC_DIGEST, &sg, &origin);

        TEEC_Operation vf = {0};
        vf.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                         TEEC_MEMREF_TEMP_INPUT, TEEC_NONE);
        vf.params[0].tmpref.buffer = (void *)kalias;
        vf.params[0].tmpref.size = strlen(kalias);
        vf.params[1].tmpref.buffer = dig;
        vf.params[1].tmpref.size = 32;
        vf.params[2].tmpref.buffer = sig;
        vf.params[2].tmpref.size = 64;
        TEEC_Result r_vf = TEEC_InvokeCommand(&sess, HOA_CMD_KEY_VERIFY_ECC_DIGEST, &vf, &origin);

        int ok = (r_ok && r_ep == TEEC_SUCCESS && memcmp(pub1, pub2, 64) == 0 &&
                  r_sg == TEEC_SUCCESS && r_vf == TEEC_SUCCESS);
        snprintf(d, sizeof(d), "pub_match=%d sign=0x%x ver=0x%x",
                 memcmp(pub1, pub2, 64) == 0, r_sg, r_vf);
        record_check("v9b_reboot_ecc_key_persisted_and_signs", ok, d);
    }

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);

    /* 3. Verify V9c HarmonyOS HUKS-over-OP-TEE persistent AES & ECC keys survived cold reboot */
    struct OhosHuksOpTeeCtx hctx;
    if (OhosHuksOpTeeInit(&hctx) == OHOS_HKS_SUCCESS) {
        const char *aes_alias = "ohos_huks_v9c_aes256";
        uint8_t iv[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
        const char *exp_msg = "OHOS_HUKS_HDI_OVER_REAL_OPTEE_SEL0_2026";
        uint8_t ct[128] = {0}, pt[128] = {0};
        size_t ct_len = 0, pt_len = sizeof(pt);
        int rf = (read_file_all(STATE_DIR "/huks_aes_ct.bin", ct, sizeof(ct), &ct_len) == 0);
        int32_t dc = OhosHuksOpTeeDecryptAesGcm(&hctx, aes_alias, iv, ct, ct_len, pt, &pt_len);
        int ok = (rf && dc == 0 && pt_len == strlen(exp_msg) &&
                  memcmp(pt, exp_msg, strlen(exp_msg)) == 0);
        snprintf(d, sizeof(d), "dec=%d len=%zu", dc, pt_len);
        record_check("v9c_reboot_huks_aes_decrypt_persisted", ok, d);

        const char *ecc_alias = "ohos_huks_v9c_ecc256";
        uint8_t pub1[64] = {0}, pub2[64] = {0}, sig[64] = {0}, dig[32];
        size_t p1l = 0;
        int rf2 = (read_file_all(STATE_DIR "/huks_ecc_pub.bin", pub1, 64, &p1l) == 0 && p1l == 64);
        int32_t ep = OhosHuksOpTeeExportEcc256Pub(&hctx, ecc_alias, pub2);
        for (int i = 0; i < 32; i++) dig[i] = (uint8_t)(0x99 ^ i);
        int32_t sg = OhosHuksOpTeeSignEcc256Digest(&hctx, ecc_alias, dig, sig);
        int32_t vf = OhosHuksOpTeeVerifyEcc256Digest(&hctx, ecc_alias, dig, sig);
        int32_t dl = OhosHuksOpTeeDeleteKey(&hctx, ecc_alias);
        int32_t s2 = OhosHuksOpTeeSignEcc256Digest(&hctx, ecc_alias, dig, sig);
        int ok2 = (rf2 && ep == 0 && memcmp(pub1, pub2, 64) == 0 &&
                   sg == 0 && vf == 0 && dl == 0 && s2 == OHOS_HKS_ERROR_NOT_EXIST);
        snprintf(d, sizeof(d), "pub_match=%d sign=%d ver=%d del=%d post_del=%d",
                 memcmp(pub1, pub2, 64) == 0, sg, vf, dl, s2);
        record_check("v9c_reboot_huks_ecc_persisted_and_deleted", ok2, d);

        OhosHuksOpTeeFinalize(&hctx);
    } else {
        record_check("v9c_reboot_huks_init", 0, "init_failed");
    }

    printf("HOA_V9_SUMMARY phase=boot2 pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

static int run_isolate(void)
{
    char d[160];

    /* 1. Verify /proc/iomem does NOT expose OP-TEE Secure DRAM 0x0e100000..0x0effffff to Normal World */
    {
        FILE *f = fopen("/proc/iomem", "r");
        int overlaps = 0, lines = 0;
        if (f) {
            char line[256];
            while (fgets(line, sizeof(line), f)) {
                lines++;
                unsigned long long start = 0, end = 0;
                if (sscanf(line, " %llx-%llx :", &start, &end) == 2) {
                    if (start <= 0x0effffffULL && end >= 0x0e100000ULL)
                        overlaps = 1;
                }
            }
            fclose(f);
        }
        snprintf(d, sizeof(d), "iomem_lines=%d secdram_exposed=%d", lines, overlaps);
        record_check("v9b_isolation_secdram_excluded_from_nw_iomem",
                     lines > 0 && overlaps == 0, d);
    }

    /* 2. Verify Normal World direct physical read of Secure DRAM 0x0e100000 is hardware-blocked */
    {
        int fd = open("/dev/mem", O_RDONLY | O_SYNC);
        int blocked = 0;
        if (fd < 0) {
            snprintf(d, sizeof(d), "devmem_open_errno=%d", errno);
            blocked = 1;
        } else {
            void *p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0x0e100000ULL);
            if (p == MAP_FAILED) {
                snprintf(d, sizeof(d), "devmem_mmap_secdram_blocked_errno=%d", errno);
                blocked = 1;
            } else {
                /*
                 * On ARM64 TrustZone (QEMU -machine virt,secure=on), Secure RAM
                 * 0x0e100000..0x0effffff lives exclusively in the Secure World
                 * AddressSpace. Attempting a real Normal World load in a forked
                 * child must trigger a hardware Synchronous External Abort
                 * (SIGBUS/SIGSEGV) or RAZ isolation (never exposing OP-TEE code).
                 */
                pid_t pid = fork();
                if (pid == 0) {
                    volatile uint32_t *vp = (volatile uint32_t *)p;
                    uint32_t v0 = vp[0];
                    uint32_t v1 = vp[1];
                    _exit((v0 == 0 && v1 == 0) ? 42 : 99);
                } else if (pid > 0) {
                    int st = 0;
                    waitpid(pid, &st, 0);
                    if (WIFSIGNALED(st)) {
                        snprintf(d, sizeof(d), "nw_read_secdram_hw_fault_sig=%d", WTERMSIG(st));
                        blocked = 1;
                    } else if (WIFEXITED(st) && WEXITSTATUS(st) == 42) {
                        snprintf(d, sizeof(d), "nw_read_secdram_raz_zero_isolated=1");
                        blocked = 1;
                    } else {
                        snprintf(d, sizeof(d), "UNEXPECTED_NW_READ_SECDRAM_STATUS=%d", st);
                    }
                }
                munmap(p, 4096);
            }
            close(fd);
        }
        record_check("v9b_isolation_nw_devmem_secdram_blocked", blocked, d);
    }

    /* 3. Verify OP-TEE S-EL1 ELF signature enforcement rejects a 1-bit tampered TA binary! */
    {
        const char *ta_path = "/lib/optee_armtz/8a3f9c20-6b41-4e7a-9c52-010203040506.ta";
        uint8_t buf[256 * 1024];
        size_t sz = 0;
        int read_ok = (read_file_all(ta_path, buf, sizeof(buf), &sz) == 0 && sz > 1024);
        int rejected = 0;
        TEEC_Result open_res = 0xFFFFFFFFu;
        uint32_t origin = 0;

        if (read_ok) {
            /* Flip 1 byte in signed ELF payload near end of TA */
            buf[sz - 64] ^= 0xFF;
            if (write_file_all(ta_path, buf, sz) == 0) {
                TEEC_Context ctx;
                TEEC_Session sess;
                TEEC_UUID uuid = HOA_TEE_TA_UUID;
                if (TEEC_InitializeContext(NULL, &ctx) == TEEC_SUCCESS) {
                    open_res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC,
                                                NULL, NULL, &origin);
                    if (open_res != TEEC_SUCCESS)
                        rejected = 1;
                    else
                        TEEC_CloseSession(&sess);
                    TEEC_FinalizeContext(&ctx);
                }
            }
        }
        snprintf(d, sizeof(d), "tampered_ta_open_res=0x%x origin=%u", open_res, origin);
        record_check("v9b_isolation_tampered_ta_signature_rejected", rejected, d);
    }

    printf("HOA_V9_SUMMARY phase=isolate pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    const char *phase = "boot1";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--phase") == 0 && i + 1 < argc)
            phase = argv[++i];
    }
    if (strcmp(phase, "boot1") == 0) return run_boot1();
    if (strcmp(phase, "boot2") == 0) return run_boot2();
    if (strcmp(phase, "isolate") == 0) return run_isolate();
    fprintf(stderr, "Unknown phase: %s\n", phase);
    return 2;
}
