/*
 * ADR-001-V9: Real ARM64 OP-TEE S-EL0 Trusted Application interface header.
 * LAB_ONLY_NOT_DEVICE_EVIDENCE — uses only open-source GlobalPlatform TEE APIs.
 */
#ifndef HOA_TEE_TA_H
#define HOA_TEE_TA_H

#include <stdint.h>

/* UUID: 8a3f9c20-6b41-4e7a-9c52-010203040506 */
#define HOA_TEE_TA_UUID \
    { 0x8a3f9c20, 0x6b41, 0x4e7a, \
        { 0x9c, 0x52, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 } }

/* V9b: Core TEE Runtime & Crypto Commands */
#define HOA_CMD_PING_ECHO                0x00000001u
#define HOA_CMD_GEN_RANDOM               0x00000002u
#define HOA_CMD_SHA256                   0x00000003u
#define HOA_CMD_AES_GCM_EPHEMERAL_TEST   0x00000004u
#define HOA_CMD_ECC_EPHEMERAL_SIGN_TEST  0x00000005u
#define HOA_CMD_RSA_EPHEMERAL_SIGN_TEST  0x00000006u

/* V9b: Persistent Secure Storage Commands */
#define HOA_CMD_STORAGE_WRITE            0x00000008u
#define HOA_CMD_STORAGE_READ             0x00000009u
#define HOA_CMD_STORAGE_DELETE           0x0000000Au

/* V9b/V9c: Persistent Non-Extractable TEE Key Lifecycle & HUKS Backend */
#define HOA_CMD_KEY_GEN_ECC_PERSIST      0x00000010u
#define HOA_CMD_KEY_EXPORT_ECC_PUB       0x00000011u
#define HOA_CMD_KEY_SIGN_ECC_DIGEST      0x00000012u
#define HOA_CMD_KEY_VERIFY_ECC_DIGEST    0x00000013u
#define HOA_CMD_KEY_DELETE               0x00000014u
#define HOA_CMD_KEY_CHECK_NON_EXTRACT    0x00000015u
#define HOA_CMD_KEY_GEN_AES_PERSIST      0x00000016u
#define HOA_CMD_KEY_AES_GCM_ENCRYPT      0x00000017u
#define HOA_CMD_KEY_AES_GCM_DECRYPT      0x00000018u

/* V9d: Isolated-Lab Attestation Commands (STRICTLY LAB_ONLY_NOT_HUAWEI_PROD) */
#define HOA_CMD_ATTEST_PROVISION_DEVKEY  0x00000020u
#define HOA_CMD_ATTEST_KEY_LAB_ONLY      0x00000021u

#define HOA_ATTEST_MODE_STANDARD         0u
#define HOA_ATTEST_MODE_ANON_STAGE1      1u

#define HOA_ATTEST_TBS_MAGIC             "HOALABAT"
#define HOA_ATTEST_LAB_MARKER            "LAB_ONLY_TEST_CREDENTIAL_NOT_HUAWEI_PROD"

/*
 * Fixed-layout attestation TBS structure signed inside ARM64 S-EL0 by the
 * non-extractable LAB_ONLY Device Attestation Key (ECDSA P-256 over SHA-256).
 */
struct hoa_lab_attest_tbs {
    char     magic[8];          /* "HOALABAT" */
    uint32_t version;           /* 1 */
    uint32_t mode;              /* 0=STANDARD, 1=ANON_STAGE1 */
    uint32_t sec_level;         /* 2=TEE_ARM64_SEL0_OPTEE */
    uint32_t key_usage;         /* GP objectUsage bitmask */
    uint32_t key_extractable;   /* 0 (proven non-extractable in S-EL0) */
    uint32_t reserved;          /* 0 */
    uint8_t  challenge[32];     /* Server nonce */
    uint8_t  app_pub_x[32];     /* Attested key ECDSA P-256 X */
    uint8_t  app_pub_y[32];     /* Attested key ECDSA P-256 Y */
    char     app_id[64];        /* Calling app identifier */
    char     device_id_claim[64]; /* Populated in TEE; stripped by Privacy CA in Stage 2 */
    char     lab_marker[48];    /* "LAB_ONLY_TEST_CREDENTIAL_NOT_HUAWEI_PROD" */
};

#endif /* HOA_TEE_TA_H */
