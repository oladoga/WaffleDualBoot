// SPDX-License-Identifier: Apache-2.0
/* Thin OHOS musl-ABI HUKS HDI 1.2 forwarding shim for HarmonyOS 7 (SM8650).
 * Forwards all 42 HUKS 1.1 symbols@@1.0 to libhuks_ca_hdi_base.z.so inside
 * /vendor/lib64/passthrough/indirect/ (compatible with musl's passthrough
 * namespace) and returns HKS_ERROR_NOT_SUPPORTED (-1013) for the 2 new HUKS 1.2
 * KEM symbols (HuksHdiEncapsulate / HuksHdiDecapsulate).
 * Also normalizes lab_* RKC file ownership to huks_server (3510:3510) when
 * invoked by root (e.g., hks_compatibility_bin) so huks_service is never locked out.
 */
#include <stddef.h>
#include <stdint.h>

extern void *dlopen(const char *filename, int flags);
extern void *dlsym(void *handle, const char *symbol);
extern unsigned int geteuid(void);
extern int chown(const char *pathname, unsigned int owner, unsigned int group);

#define RTLD_NOW_VAL   2
#define RTLD_LOCAL_VAL 0
#define HKS_ERR_NOT_SUPPORTED (-1013)
#define BASE_SO_VND "/vendor/lib64/passthrough/indirect/libhuks_ca_hdi_base.z.so"
#define BASE_SO_CP  "/chip_prod/lib64/passthrough/libhuks_ca_hdi_base.z.so"

typedef int32_t (*huks_fn8_t)(
    uintptr_t, uintptr_t, uintptr_t, uintptr_t,
    uintptr_t, uintptr_t, uintptr_t, uintptr_t);

static void *g_base_handle = NULL;

static void *get_base_handle(void) {
    void *h = __atomic_load_n(&g_base_handle, __ATOMIC_ACQUIRE);
    if (h != NULL) {
        return h;
    }
    h = dlopen(BASE_SO_VND, RTLD_NOW_VAL | RTLD_LOCAL_VAL);
    if (h == NULL) {
        h = dlopen(BASE_SO_CP, RTLD_NOW_VAL | RTLD_LOCAL_VAL);
    }
    if (h == NULL) {
        return NULL;
    }
    void *expected = NULL;
    if (!__atomic_compare_exchange_n(&g_base_handle, &expected, h, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return expected;
    }
    return h;
}

static void fix_huks_owner_if_root(void) {
    if (geteuid() != 0) {
        return;
    }
    static const char *const files[] = {
        "/data/service/el1/public/huks_service/maindata/lab_rkc_minfo1_v2.data",
        "/data/service/el1/public/huks_service/maindata/lab_rkc_minfo2_v2.data",
        "/data/service/el1/public/huks_service/maindata/lab_rkc_rinfo1_v2.data",
        "/data/service/el1/public/huks_service/maindata/lab_rkc_rinfo2_v2.data",
        "/data/service/el1/public/huks_service/maindata/lab_sw_udid.bin",
        "/data/service/el1/public/huks_service/maindata/lab_huks_trace.log",
    };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        (void)chown(files[i], 3510u, 3510u);
    }
}

static huks_fn8_t resolve_fn(huks_fn8_t *slot, const char *name) {
    huks_fn8_t fn = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        return fn;
    }
    void *h = get_base_handle();
    if (h == NULL) {
        return NULL;
    }
    void *sym = dlsym(h, name);
    if (sym == NULL) {
        return NULL;
    }
    fn = (huks_fn8_t)sym;
    __atomic_store_n(slot, fn, __ATOMIC_RELEASE);
    return fn;
}

#define FWD_SYM(NAME) \
    __attribute__((visibility("default"))) \
    int32_t NAME(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, \
                 uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7) { \
        static huks_fn8_t s_fn = NULL; \
        huks_fn8_t fn = resolve_fn(&s_fn, #NAME); \
        if (fn == NULL) return HKS_ERR_NOT_SUPPORTED; \
        return fn(a0, a1, a2, a3, a4, a5, a6, a7); \
    }

__attribute__((visibility("default")))
int32_t HuksHdiModuleInit(void) {
    static huks_fn8_t s_fn = NULL;
    huks_fn8_t fn = resolve_fn(&s_fn, "HuksHdiModuleInit");
    if (fn == NULL) {
        return HKS_ERR_NOT_SUPPORTED;
    }
    int32_t rc = fn(0, 0, 0, 0, 0, 0, 0, 0);
    fix_huks_owner_if_root();
    return rc;
}

FWD_SYM(HuksHdiModuleDestroy)
FWD_SYM(HuksHdiRefresh)
FWD_SYM(HuksHdiGenerateKey)
FWD_SYM(HuksHdiImportKey)
FWD_SYM(HuksHdiImportWrappedKey)
FWD_SYM(HuksHdiExportPublicKey)
FWD_SYM(HuksHdiInit)
FWD_SYM(HuksHdiUpdate)
FWD_SYM(HuksHdiFinish)
FWD_SYM(HuksHdiAbort)
FWD_SYM(HuksHdiGetKeyProperties)
FWD_SYM(HuksHdiAttestKey)
FWD_SYM(HuksHdiGenerateRandom)
FWD_SYM(HuksHdiSign)
FWD_SYM(HuksHdiVerify)
FWD_SYM(HuksHdiEncrypt)
FWD_SYM(HuksHdiDecrypt)
FWD_SYM(HuksHdiAgreeKey)
FWD_SYM(HuksHdiDeriveKey)
FWD_SYM(HuksHdiMac)
FWD_SYM(HuksHdiUpgradeKey)
FWD_SYM(HuksHdiGetErrorInfo)
FWD_SYM(HuksHdiGetStatInfo)
FWD_SYM(HuksHdiWrapKey)
FWD_SYM(HuksHdiUnwrapKey)
FWD_SYM(HuksHdiMigrateKey)
FWD_SYM(HuksHdiDeleteKey)
FWD_SYM(HuksHdiUpgradeData)
FWD_SYM(HuksHdiWrapData)
FWD_SYM(HuksHdiUnwrapData)
FWD_SYM(HuksHdiBatchUnwrapKey)
FWD_SYM(DistributeKeyHdiSliceKey)
FWD_SYM(DistributeKeyHdiLoadKey)
FWD_SYM(DistributeKeyHdiRecoveryKey)
FWD_SYM(DistributeKeyHdiPrePackKey)
FWD_SYM(DistributeKeyHdiPackKey)
FWD_SYM(DistributeKeyHdiPostPackKey)
FWD_SYM(DistributeKeyHdiCheckKeyValidity)
FWD_SYM(DistributeKeyHdiClearRecoveredKey)
FWD_SYM(DistributeKeyHdiExistsRecoveredKey)
FWD_SYM(DistributeKeyHdiRefreshKey)

__attribute__((visibility("default")))
int32_t HuksHdiEncapsulate(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    (void)a0; (void)a1; (void)a2; (void)a3;
    return HKS_ERR_NOT_SUPPORTED;
}

__attribute__((visibility("default")))
int32_t HuksHdiDecapsulate(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    (void)a0; (void)a1; (void)a2; (void)a3;
    return HKS_ERR_NOT_SUPPORTED;
}
