#!/usr/bin/env bash
# ADR-001-V11 Reproducible Open-Source OP-TEE HUKS (with Stage-1 Attestation)
# + TEEC Vendor (strict & cloud_probe) + DevEco-Emulator-Parity DCM SDK Probe Build
# (LAB_ONLY_NOT_DEVICE_EVIDENCE; leaves V7b/V7c/V8b/V10 builds strictly untouched).
#
# Outputs (out-of-repo, 0600):
#   ~/harmony-firmware/hoa-adr001-v11-huks/libhuks_ca_hdi.z.so
#   ~/harmony-firmware/hoa-adr001-v11-huks/libteec_vendor_strict.so
#   ~/harmony-firmware/hoa-adr001-v11-huks/libteec_vendor_cloud_probe.so
#   ~/harmony-firmware/hoa-adr001-v11-huks/libdcm_sdk_v11_emu.z.so
#   ~/harmony-firmware/hoa-adr001-v11-huks/provenance.json
#   ~/harmony-firmware/hoa-adr001-v11-huks/selftest.log
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HAL_V7B="$REPO_ROOT/tools/vm_lab/hal_v7b"
HAL_V10="$REPO_ROOT/tools/vm_lab/hal_v10"
HAL_V11="$REPO_ROOT/tools/vm_lab/hal_v11"
OUT_DIR="${1:-$HOME/harmony-firmware/hoa-adr001-v11-huks}"

HUKS_COMMIT="fed59c3696ce5205aeaf2e5e94a60695d82cec8b"
SEC_COMMIT="2ae82839ecaaa7d031e66ccbd2076d671acfd615"

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

docker run -i --rm --platform linux/arm64 \
  -v "$HAL_V7B:/hal_v7b:ro" \
  -v "$HAL_V10:/hal_v10:ro" \
  -v "$HAL_V11:/hal_v11:ro" \
  -v "$OUT_DIR:/out:rw" \
  -e HUKS_COMMIT="$HUKS_COMMIT" \
  -e SEC_COMMIT="$SEC_COMMIT" \
  alpine:3.21 /bin/sh -eux <<'INNER'
apk add --no-cache clang lld musl-dev openssl openssl-dev openssl-libs-static patchelf git python3 binutils

WORK=/tmp/v11_huks_build
rm -rf "$WORK" && mkdir -p "$WORK"
cd "$WORK"

git clone --depth=1 --branch OpenHarmony-6.0-Release https://github.com/openharmony/security_huks.git security_huks
test "$(git -C security_huks rev-parse HEAD)" = "$HUKS_COMMIT"

git clone --depth=1 https://github.com/openharmony/third_party_bounds_checking_function.git sec
git -C sec fetch --depth=1 origin "$SEC_COMMIT" || true
git -C sec checkout "$SEC_COMMIT"
test "$(git -C sec rev-parse HEAD)" = "$SEC_COMMIT"

SH="$WORK/security_huks"
SEC="$WORK/sec"

INC="
-I/hal_v11
-I/hal_v10
-I/hal_v7b
-I$SEC/include
-I$SH/interfaces/inner_api/huks_standard/main/include
-I$SH/frameworks/huks_standard/main/common/include
-I$SH/frameworks/huks_standard/main/crypto_engine/crypto_common/include
-I$SH/frameworks/huks_standard/main/crypto_engine/openssl/include
-I$SH/frameworks/huks_standard/main/crypto_engine/rkc/include
-I$SH/frameworks/huks_standard/main/os_dependency/include
-I$SH/frameworks/huks_standard/main/os_dependency/sysinfo/include
-I$SH/services/huks_standard/huks_engine/main/core/include
-I$SH/services/huks_standard/huks_engine/main/core_dependency/include
-I$SH/services/huks_standard/huks_engine/main/device_cert_manager/include
-I$SH/services/huks_standard/huks_service/main/hks_storage/include
-I$SH/services/huks_standard/huks_service/main/core/include
-I$SH/utils/crypto_adapter
-I$SH/utils/file_operator
-I$SH/utils/list
-I$SH/utils/mutex
"

DEFS="
-DL2_STANDARD
-DHKS_KEY_VERSION=3
-DHKS_USE_RKC_IN_STANDARD
-DHKS_CONFIG_RKC_STORE_PATH=\"/data/service/el1/public/huks_service/rkc\"
-DHKS_CONFIG_KEY_STORE_PATH=\"/data/service/el1/public/huks_service\"
-DHKS_ENABLE_UPGRADE_KEY
-DHKS_CHANGE_DERIVE_KEY_ALG_TO_HKDF
-DHKS_ENABLE_CLEAN_FILE
-D_HUKS_LOG_ENABLE_
-DHKS_SUPPORT_USER_AUTH_ACCESS_CONTROL
-DHKS_SUPPORT_API_ATTEST_KEY
-DOPENSSL_SUPPRESS_DEPRECATED
"

CFLAGS="-O2 -fPIC -ffunction-sections -fdata-sections -fvisibility=default -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -Wall -Wno-unused-parameter -Wno-unused-function -Wno-sign-compare -Wno-deprecated-declarations"

SRCS="
$SH/services/huks_standard/huks_engine/main/core/src/hks_auth.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_core_interfaces.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_core_service_key_attest.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_core_service_key_generate.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_core_service_key_operate_one_stage.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_core_service_key_operate_three_stage.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_core_service_key_other.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_core_service_three_stage.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_keyblob.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_keynode.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_secure_access.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_sm_import_wrap_key.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_upgrade_key.c
$SH/services/huks_standard/huks_engine/main/device_cert_manager/src/dcm_asn1.c
$SH/services/huks_standard/huks_engine/main/device_cert_manager/src/dcm_attest.c
$SH/services/huks_standard/huks_engine/main/device_cert_manager/src/dcm_attest_utils.c
$SH/frameworks/huks_standard/main/crypto_engine/crypto_common/src/hks_core_ability.c
$SH/frameworks/huks_standard/main/crypto_engine/crypto_common/src/hks_core_get_main_key.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_3des.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_ability.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_aes.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_bn.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_common.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_curve25519.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_des.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_dh.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_dsa.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_ecc.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_ed25519tox25519.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_engine.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_hash.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_hmac.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_kdf.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_rsa.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_sm2.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_sm3.c
$SH/frameworks/huks_standard/main/crypto_engine/openssl/src/hks_openssl_sm4.c
$SH/frameworks/huks_standard/main/crypto_engine/rkc/src/hks_rkc.c
$SH/frameworks/huks_standard/main/crypto_engine/rkc/src/hks_rkc_rw.c
$SH/frameworks/huks_standard/main/common/src/hks_ability.c
$SH/frameworks/huks_standard/main/common/src/hks_base_check.c
$SH/frameworks/huks_standard/main/common/src/hks_check_paramset.c
$SH/frameworks/huks_standard/main/common/src/hks_common_check.c
$SH/frameworks/huks_standard/main/common/src/hks_crypto_adapter.c
$SH/frameworks/huks_standard/main/common/src/hks_errcode_adapter.c
$SH/frameworks/huks_standard/main/common/src/hks_error_msg.c
$SH/frameworks/huks_standard/main/common/src/hks_param.c
$SH/frameworks/huks_standard/main/common/src/hks_tags_type_manager.c
$SH/frameworks/huks_standard/main/os_dependency/posix/hks_mem.c
$SH/frameworks/huks_standard/main/os_dependency/posix/hks_util.c
$SH/utils/crypto_adapter/hks_client_service_adapter_common.c
$SH/utils/crypto_adapter/hks_client_service_adapter.c
$SH/utils/file_operator/hks_file_operator.c
$SH/utils/list/hks_double_list.c
$SH/utils/mutex/hks_mutex.c
/hal_v11/huks_v11_optee_bridge.c
"

mkdir -p "$WORK/obj"
OBJS=""
for s in $SRCS $SEC/src/*.c; do
    base="$(basename "$s" .c)_$(echo "$s" | sha256sum | cut -c1-8).o"
    extra=""
    case "$s" in
        */hks_core_interfaces.c) extra="-DHuksHdiModuleInit=HuksHdiModuleInit_Upstream" ;;
        */hks_core_service_key_generate.c) extra="-DHksCoreGenerateRandom=HksCoreGenerateRandom_Upstream" ;;
        */hks_core_service_key_attest.c) extra="-DHksCoreAttestKey=HksCoreAttestKey_Upstream" ;;
    esac
    clang $CFLAGS $DEFS $INC $extra -c "$s" -o "$WORK/obj/$base"
    OBJS="$OBJS $WORK/obj/$base"
done

mkdir -p "$WORK/libc_stub"
cp /lib/libc.musl-aarch64.so.1 "$WORK/libc_stub/libc.so"
patchelf --set-soname libc.so "$WORK/libc_stub/libc.so"
LIBGCC="$($(command -v clang) -print-libgcc-file-name)"

# 1. Link V11 OP-TEE + Stage-1 Attestation libhuks_ca_hdi.z.so
clang -shared -fuse-ld=lld -nodefaultlibs \
    -Wl,-z,max-page-size=4096 \
    -Wl,-z,common-page-size=4096 \
    -Wl,-z,now \
    -Wl,-soname,libhuks_ca_hdi.z.so \
    -Wl,--version-script=/hal_v7b/libhuks_ca_hdi.map \
    -Wl,--gc-sections \
    -Wl,--exclude-libs,ALL \
    -Wl,--no-undefined \
    $OBJS \
    /usr/lib/libcrypto.a \
    "$LIBGCC" \
    "$WORK/libc_stub/libc.so" \
    -o "$WORK/libhuks_ca_hdi.z.so"
strip --strip-unneeded "$WORK/libhuks_ca_hdi.z.so"

# 2. Link V11 libteec_vendor_strict.so (Mode A) & libteec_vendor_cloud_probe.so (Mode B)
for variant in strict cloud_probe; do
    flag="-DHOA_V11_DCM_CLOUD_PROBE=0"
    if [ "$variant" = "cloud_probe" ]; then
        flag="-DHOA_V11_DCM_CLOUD_PROBE=1"
    fi
    clang $CFLAGS $flag -I/hal_v10 -I/hal_v11 -c /hal_v11/teec_vendor_v11.c -o "$WORK/obj/teec_${variant}.o"
    clang -shared -fuse-ld=lld -nodefaultlibs \
        -Wl,-z,max-page-size=4096 \
        -Wl,-z,common-page-size=4096 \
        -Wl,-z,now \
        -Wl,-soname,libteec_vendor.so \
        -Wl,--version-script=/hal_v10/libteec_vendor.map \
        -Wl,--gc-sections \
        -Wl,--no-undefined \
        "$WORK/obj/teec_${variant}.o" \
        "$LIBGCC" \
        "$WORK/libc_stub/libc.so" \
        -o "$WORK/libteec_vendor_${variant}.so"
    strip --strip-unneeded "$WORK/libteec_vendor_${variant}.so"
done

# 3. Link V11 libdcm_sdk_v11_emu.z.so (Mode C: DevEco emulator parity TSMS probe)
clang $CFLAGS -I/hal_v10 -I/hal_v11 -c /hal_v11/dcm_sdk_v11_emu.c -o "$WORK/obj/dcm_sdk_v11_emu.o"
clang -shared -fuse-ld=lld -nodefaultlibs \
    -Wl,-z,max-page-size=4096 \
    -Wl,-z,common-page-size=4096 \
    -Wl,-z,now \
    -Wl,-soname,libdevice_cert_mgr_sdk.z.so \
    -Wl,--version-script=/hal_v11/libdcm_sdk_v11.map \
    -Wl,--gc-sections \
    -Wl,--no-undefined \
    "$WORK/obj/dcm_sdk_v11_emu.o" \
    "$LIBGCC" \
    "$WORK/libc_stub/libc.so" \
    -o "$WORK/libdcm_sdk_v11_emu.z.so"
strip --strip-unneeded "$WORK/libdcm_sdk_v11_emu.z.so"

# 4. Build & run offline container Stage-1 Attestation + TEEC cloud_probe + DCM emu self-test
mkdir -p /data/service/el1/public/huks_service/rkc /data/service/el1/public/hoa_v10_huks_rpc

cat > "$WORK/v11_attest_selftest.c" <<'EOF'
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hks_param.h"
#include "hks_type.h"

typedef int32_t (*fn_init)(void);
typedef int32_t (*fn_gen)(const struct HksBlob *, const struct HksParamSet *, const struct HksBlob *, struct HksBlob *);
typedef int32_t (*fn_att)(const struct HksBlob *, const struct HksParamSet *, struct HksBlob *);

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen fail: %s\n", dlerror()); return 3; }
    fn_init p_init = (fn_init)dlsym(h, "HuksHdiModuleInit");
    fn_gen p_gen = (fn_gen)dlsym(h, "HuksHdiGenerateKey");
    fn_att p_att = (fn_att)dlsym(h, "HuksHdiAttestKey");
    if (!p_init || !p_gen || !p_att) { fprintf(stderr, "dlsym fail\n"); return 4; }

    int32_t rc = p_init();
    if (rc != 0) { fprintf(stderr, "ModuleInit rc=%d\n", rc); return 5; }

    struct HksParamSet *gps = NULL;
    HksInitParamSet(&gps);
    struct HksParam gparams[] = {
        { .tag = HKS_TAG_ALGORITHM, .uint32Param = HKS_ALG_ECC },
        { .tag = HKS_TAG_KEY_SIZE, .uint32Param = HKS_ECC_KEY_SIZE_256 },
        { .tag = HKS_TAG_PURPOSE, .uint32Param = HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY },
        { .tag = HKS_TAG_DIGEST, .uint32Param = HKS_DIGEST_SHA256 },
        { .tag = HKS_TAG_USER_ID, .uint32Param = 100 },
        { .tag = HKS_TAG_PROCESS_NAME, .blob = { 12, (uint8_t *)"v11_selftest" } },
    };
    HksAddParams(gps, gparams, sizeof(gparams) / sizeof(gparams[0]));
    HksBuildParamSet(&gps);

    uint8_t alias_b[] = "v11_att_key";
    struct HksBlob alias = { sizeof(alias_b) - 1, alias_b };
    uint8_t kb_buf[4096];
    struct HksBlob keyOut = { sizeof(kb_buf), kb_buf };
    rc = p_gen(&alias, gps, NULL, &keyOut);
    HksFreeParamSet(&gps);
    if (rc != 0) { fprintf(stderr, "GenerateKey rc=%d\n", rc); return 6; }

    struct HksParamSet *aps = NULL;
    HksInitParamSet(&aps);
    uint8_t chal[] = "hoa_v11_challenge_2026";
    uint8_t appid[] = "com.huawei.hmsapp.appgallery";
    uint8_t model[] = "ALN-AL00";
    struct HksParam aparams[] = {
        { .tag = HKS_TAG_ATTESTATION_MODE, .uint32Param = HKS_ATTESTATION_MODE_ANONYMOUS },
        { .tag = HKS_TAG_ATTESTATION_CERT_TYPE, .uint32Param = 1 },
        { .tag = HKS_TAG_ATTESTATION_CHALLENGE, .blob = { sizeof(chal) - 1, chal } },
        { .tag = HKS_TAG_ATTESTATION_ID_ALIAS, .blob = { sizeof(alias_b) - 1, alias_b } },
        { .tag = HKS_TAG_ATTESTATION_APPLICATION_ID, .blob = { sizeof(appid) - 1, appid } },
        { .tag = HKS_TAG_ATTESTATION_ID_MODEL, .blob = { sizeof(model) - 1, model } },
        { .tag = HKS_TAG_USER_ID, .uint32Param = 100 },
        { .tag = HKS_TAG_PROCESS_NAME, .blob = { 12, (uint8_t *)"v11_selftest" } },
    };
    HksAddParams(aps, aparams, sizeof(aparams) / sizeof(aparams[0]));
    HksBuildParamSet(&aps);

    uint8_t chain_buf[16384];
    memset(chain_buf, 0, sizeof(chain_buf));
    struct HksBlob chain = { sizeof(chain_buf), chain_buf };
    rc = p_att(&keyOut, aps, &chain);
    HksFreeParamSet(&aps);
    if (rc != 0) { fprintf(stderr, "AttestKey rc=%d\n", rc); return 7; }

    FILE *fp = fopen(argv[2], "wb");
    if (!fp) return 8;
    fwrite(chain.data, 1, chain.size, fp);
    fclose(fp);
    uint32_t cnt = 0;
    memcpy(&cnt, chain.data, 4);
    printf("V11_ATTEST_SELFTEST_OK certs=%u bytes=%u\n", cnt, chain.size);
    return 0;
}
EOF

clang -O2 $DEFS $INC \
    "$WORK/v11_attest_selftest.c" \
    "$SH/frameworks/huks_standard/main/common/src/hks_param.c" \
    "$SH/frameworks/huks_standard/main/common/src/hks_common_check.c" \
    "$SH/frameworks/huks_standard/main/common/src/hks_tags_type_manager.c" \
    "$SH/frameworks/huks_standard/main/common/src/hks_error_msg.c" \
    "$SH/frameworks/huks_standard/main/os_dependency/posix/hks_mem.c" \
    $SEC/src/*.c \
    -ldl -o "$WORK/v11_attest_selftest"

set -o pipefail
python3 - <<'PY' 2>&1 | tee "$WORK/selftest.log"
import ctypes, hashlib, os, struct, subprocess, threading, time

rpc_dir = "/data/service/el1/public/hoa_v10_huks_rpc"
stop = threading.Event()
counts = {"PING": 0, "ENSURE_HUK": 0, "SEAL": 0, "UNSEAL": 0, "RNG": 0, "SHA256": 0, "OPEN_UUID": 0}
total = [0]

def xor_stream(key_seed: bytes, iv: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    off = 0
    ctr = 0
    while off < len(data):
        blk = hashlib.sha256(key_seed + iv + ctr.to_bytes(4, "big")).digest()
        n = min(len(blk), len(data) - off)
        for i in range(n):
            out[off + i] = data[off + i] ^ blk[i]
        off += n
        ctr += 1
    return bytes(out)

def responder():
    key_seed = b"CONTAINER_ABI_SELFTEST_MOCK_KEY_ONLY"
    while not stop.is_set():
        for fn in os.listdir(rpc_dir):
            if not fn.endswith(".go") or not fn.startswith("req_"):
                continue
            seq = fn[len("req_"):-len(".go")]
            dat_p = os.path.join(rpc_dir, f"req_{seq}.dat")
            go_p = os.path.join(rpc_dir, fn)
            try:
                req = open(dat_p, "r").read().strip()
            except OSError:
                continue
            for p in (go_p, dat_p):
                try: os.unlink(p)
                except OSError: pass
            toks = req.split()
            if len(toks) < 4 or toks[0] != "V10REQ":
                continue
            op = toks[2]
            total[0] += 1
            counts[op] = counts.get(op, 0) + 1
            if op == "PING":
                raw = bytes.fromhex(toks[4])
                pay = bytes(b ^ 0x5A for b in raw).hex()
                st = "OK"
            elif op == "ENSURE_HUK":
                st, pay = "OK", "1:00000006:0"
            elif op == "RNG":
                n = int(toks[4])
                st, pay = "OK", os.urandom(n).hex()
            elif op == "SHA256":
                raw = bytes.fromhex(toks[4])
                st, pay = "OK", hashlib.sha256(raw).hexdigest()
            elif op == "SEAL":
                plain = bytes.fromhex(toks[5])
                iv = os.urandom(12)
                ct = xor_stream(key_seed, iv, plain)
                tag = hashlib.sha256(key_seed + iv + ct).digest()[:16]
                st, pay = "OK", (iv + tag + ct).hex()
            elif op == "UNSEAL":
                blob = bytes.fromhex(toks[5])
                iv, tag, ct = blob[:12], blob[12:28], blob[28:]
                if hashlib.sha256(key_seed + iv + ct).digest()[:16] == tag:
                    st, pay = "OK", xor_stream(key_seed, iv, ct).hex()
                else:
                    st, pay = "ERR", "bad_tag"
            elif op == "OPEN_UUID":
                if toks[4] == "8a3f9c20-6b41-4e7a-9c52-010203040506":
                    st, pay = "OK", "00000000:4"
                else:
                    st, pay = "ERR", "ffff0008:3"
            else:
                st, pay = "ERR", "unknown"
            rsp_dat = os.path.join(rpc_dir, f"rsp_{seq}.dat")
            rsp_ok = os.path.join(rpc_dir, f"rsp_{seq}.ok")
            with open(rsp_dat, "w") as fp:
                fp.write(f"V10RSP {seq} {st} {pay} total={total[0]}\n")
            open(rsp_ok, "w").close()
        time.sleep(0.002)

t = threading.Thread(target=responder, daemon=True)
t.start()
os.environ["HOA_V10_TEEC_RPC_DIR"] = rpc_dir

try:
    # 1. Run V11 HUKS Stage-1 Attestation self-test & verify DER certs with openssl x509
    chain_path = "/tmp/v11_huks_build/stage1_chain.bin"
    r = subprocess.run(["/tmp/v11_huks_build/v11_attest_selftest",
                        "/tmp/v11_huks_build/libhuks_ca_hdi.z.so", chain_path],
                       capture_output=True, text=True, check=False)
    print(r.stdout.strip())
    if r.returncode != 0:
        print("STDERR:", r.stderr)
        raise SystemExit(1)

    raw_wrapped = open(chain_path, "rb").read()
    appid_len = struct.unpack_from("<I", raw_wrapped, 0)[0]
    assert appid_len == len(b"com.huawei.hmsapp.appgallery"), f"unexpected appid_len {appid_len}"
    appid_val = raw_wrapped[4:4+appid_len]
    assert appid_val == b"com.huawei.hmsapp.appgallery", f"unexpected appid {appid_val!r}"
    off2 = 4 + ((appid_len + 3) & ~3)
    inner_len = struct.unpack_from("<I", raw_wrapped, off2)[0]
    raw_chain = raw_wrapped[off2+4:off2+4+inner_len]
    assert len(raw_chain) == inner_len and off2 + 4 + inner_len == len(raw_wrapped)
    cnt = struct.unpack_from("<I", raw_chain, 0)[0]
    assert cnt == 3, f"expected 3 certs for anonymous attestation, got {cnt}"
    off = 4
    subjects = []
    for i in range(cnt):
        clen = struct.unpack_from("<I", raw_chain, off)[0]
        off += 4
        der = raw_chain[off:off+clen]
        off += (clen + 3) & ~3
        xo = subprocess.check_output(["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer"], input=der).decode("utf-8", errors="replace")
        subjects.append(xo.strip().replace("\n", " | "))
        print(f"  CERT[{i}] ({clen} B): {subjects[-1]}")
    assert off == len(raw_chain), f"offset mismatch {off} != {len(raw_chain)}"
    assert "Huawei CBG Root CA" not in " ".join(subjects), "FORBIDDEN HUAWEI CA!"
    print("V11_X509_VERIFY_OK=1")

    # 2a. Verify libteec_vendor_strict.so returns honest 0xffff0008 on commercial DCM UUID
    teec_s = ctypes.CDLL("/tmp/v11_huks_build/libteec_vendor_strict.so")
    teec_s.TEEC_InitializeContext.restype = ctypes.c_uint32
    teec_s.TEEC_OpenSession.restype = ctypes.c_uint32
    ctx_s = ctypes.create_string_buffer(128)
    sess_s = ctypes.create_string_buffer(128)
    orig_s = ctypes.c_uint32(0)
    assert teec_s.TEEC_InitializeContext(None, ctx_s) == 0
    dcm_uuid = struct.pack("<IHH8B", 0x86310d18, 0x5659, 0x47c9, 0xb2, 0x12, 0x84, 0x1a, 0x3c, 0xa4, 0xf8, 0x14)
    rc_s = teec_s.TEEC_OpenSession(ctx_s, sess_s, dcm_uuid, 0, None, None, ctypes.byref(orig_s))
    assert rc_s == 0xffff0008, f"strict TEEC_OpenSession expected 0xffff0008, got {hex(rc_s)}"
    print("V11_TEEC_STRICT_MISS_OK=1")

    # 2b. Verify libteec_vendor_cloud_probe.so extracts tag 0x50002711 on cmdId=4
    teec = ctypes.CDLL("/tmp/v11_huks_build/libteec_vendor_cloud_probe.so")
    teec.TEEC_InitializeContext.restype = ctypes.c_uint32
    teec.TEEC_OpenSession.restype = ctypes.c_uint32
    teec.TEEC_InvokeCommand.restype = ctypes.c_uint32
    ctx = ctypes.create_string_buffer(128)
    sess = ctypes.create_string_buffer(128)
    orig = ctypes.c_uint32(0)
    assert teec.TEEC_InitializeContext(None, ctx) == 0
    assert teec.TEEC_OpenSession(ctx, sess, dcm_uuid, 0, None, None, ctypes.byref(orig)) == 0

    # Build serialized DcmParamSet containing tag 0x50002711 = raw_chain
    hdr_end = 8 + 2 * 24
    ps_size = hdr_end + len(raw_chain)
    ps = bytearray(ps_size)
    struct.pack_into("<II", ps, 0, ps_size, 2)
    struct.pack_into("<IIIIQ", ps, 8, 0x50002711, 0, len(raw_chain), 0, hdr_end)
    struct.pack_into("<IIIIQ", ps, 8 + 24, 0x20002717, 0, 1, 0, 0)
    ps[hdr_end:] = raw_chain

    in_buf = ctypes.create_string_buffer(bytes(ps), len(ps))
    out_buf = ctypes.create_string_buffer(16384)
    op = bytearray(160)
    struct.pack_into("<II", op, 0, 1, 0x00000065)
    struct.pack_into("<QI", op, 8, ctypes.addressof(in_buf), len(ps))
    struct.pack_into("<QI", op, 8 + 16, ctypes.addressof(out_buf), 16384)
    op_buf = ctypes.create_string_buffer(bytes(op), len(op))
    res = teec.TEEC_InvokeCommand(sess, 4, op_buf, ctypes.byref(orig))
    assert res == 0, f"TEEC_InvokeCommand cmd4 failed: {hex(res)}"
    got_len = struct.unpack_from("<I", op_buf.raw, 8 + 16 + 8)[0]
    assert got_len == len(raw_chain) and out_buf.raw[:got_len] == raw_chain
    print(f"V11_TEEC_CLOUD_PROBE_CMD4_OK=1 out_bytes={got_len}")

    # 3. Verify libdcm_sdk_v11_emu.z.so async callback delivers all 3 certs cleanly
    dcm_sdk = ctypes.CDLL("/tmp/v11_huks_build/libdcm_sdk_v11_emu.z.so")
    dcm_sdk.DcmAnonymousAttestKey.restype = ctypes.c_int32
    got_cb = threading.Event()
    cb_info = {}
    class DcmBlob(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]
    class DcmCertChain(ctypes.Structure):
        _fields_ = [("certs", ctypes.POINTER(DcmBlob)), ("certsCount", ctypes.c_uint32)]
    class DcmAnonReq(ctypes.Structure):
        _fields_ = [("blob", DcmBlob), ("requestId", ctypes.c_uint64)]
    class DcmAnonResp(ctypes.Structure):
        _fields_ = [("requestId", ctypes.c_uint64), ("errCode", ctypes.c_uint32),
                    ("errInfo", DcmBlob), ("certChain", ctypes.POINTER(DcmCertChain))]
    CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.POINTER(DcmAnonResp))
    @CB_TYPE
    def on_cb(resp_p):
        r0 = resp_p.contents
        cb_info["req_id"] = r0.requestId
        cb_info["err"] = r0.errCode
        cb_info["certs"] = r0.certChain.contents.certsCount if r0.certChain else 0
        got_cb.set()

    c_chain = ctypes.create_string_buffer(raw_wrapped, len(raw_wrapped))
    req = DcmAnonReq(DcmBlob(len(raw_wrapped), ctypes.addressof(c_chain)), 0)
    assert dcm_sdk.DcmAnonymousAttestKey(ctypes.byref(req), on_cb) == 0
    assert got_cb.wait(5.0), "DCM emu callback timed out"
    assert cb_info["err"] == 0 and cb_info["certs"] == 3 and cb_info["req_id"] == req.requestId
    print(f"V11_DCM_EMU_SDK_CALLBACK_OK=1 req_id={cb_info['req_id']} certs={cb_info['certs']}")
    print("SELFTEST_RPC_COUNTS", counts)
finally:
    stop.set()
PY

cat "$WORK/selftest.log"

# Verify DT_NEEDED == ['libc.so'] ONLY on all 4 libraries
python3 - <<'PY'
import json, hashlib, os, subprocess

outs = {}
for name in [
    "libhuks_ca_hdi.z.so",
    "libteec_vendor_strict.so",
    "libteec_vendor_cloud_probe.so",
    "libdcm_sdk_v11_emu.z.so",
]:
    p = f"/tmp/v11_huks_build/{name}"
    dyn = subprocess.check_output(["readelf", "-d", p], text=True)
    needed = [l.split("[")[1].split("]")[0] for l in dyn.splitlines() if "(NEEDED)" in l]
    assert needed == ["libc.so"], f"{name} unexpected DT_NEEDED: {needed}"
    data = open(p, "rb").read()
    outs[name] = {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "dt_needed": needed,
    }
    print(f"VERIFIED {name}: {len(data)} B sha256={outs[name]['sha256'][:16]} needed={needed}")

st_txt = open("/tmp/v11_huks_build/selftest.log").read()
prov = {
    "schema": "hoa.adr001.v11.huks_dcm_build.v1",
    "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
    "upstream_security_huks_commit": os.environ["HUKS_COMMIT"],
    "upstream_bounds_checking_commit": os.environ["SEC_COMMIT"],
    "outputs": outs,
    "container_selftest_passed": True,
    "container_selftest": {
        "huks_attest_x509_passed": "V11_X509_VERIFY_OK=1" in st_txt,
        "teec_strict_passed": "V11_TEEC_STRICT_MISS_OK=1" in st_txt,
        "teec_cloud_probe_passed": "V11_TEEC_CLOUD_PROBE_CMD4_OK=1" in st_txt,
        "dcm_sdk_emu_passed": "V11_DCM_EMU_SDK_CALLBACK_OK=1" in st_txt,
    },
}
open("/out/provenance.json", "w").write(json.dumps(prov, indent=2) + "\n")
PY

cp "$WORK/libhuks_ca_hdi.z.so" /out/libhuks_ca_hdi.z.so
cp "$WORK/libteec_vendor_strict.so" /out/libteec_vendor_strict.so
cp "$WORK/libteec_vendor_cloud_probe.so" /out/libteec_vendor_cloud_probe.so
cp "$WORK/libdcm_sdk_v11_emu.z.so" /out/libdcm_sdk_v11_emu.z.so
cp "$WORK/selftest.log" /out/selftest.log
chmod 600 /out/libhuks_ca_hdi.z.so /out/libteec_vendor_strict.so /out/libteec_vendor_cloud_probe.so /out/libdcm_sdk_v11_emu.z.so /out/provenance.json /out/selftest.log
INNER

ls -la "$OUT_DIR"
