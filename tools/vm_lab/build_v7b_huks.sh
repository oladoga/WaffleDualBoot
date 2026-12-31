#!/usr/bin/env bash
# ADR-001-V7b Reproducible Open-Source HUKS HDI 1.1 Build (LAB_ONLY_NOT_DEVICE_EVIDENCE).
#
# Builds official OpenHarmony 6.0 security_huks (huks_engine_core_standard + OpenSSL 3.x
# + official software RKC) into a standalone ARM64 musl libhuks_ca_hdi.z.so inside a
# clean disposable ARM64 Alpine Docker container (ZERO commercial files mounted!),
# runs the positive + negative cryptographic self-test against the exact built .so,
# and exports outputs + provenance.json to ~/harmony-firmware/hoa-adr001-v7b-huks/.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HAL_V7B="$REPO_ROOT/tools/vm_lab/hal_v7b"
OUT_DIR="$HOME/harmony-firmware/hoa-adr001-v7b-huks"

HUKS_COMMIT="fed59c3696ce5205aeaf2e5e94a60695d82cec8b"
SEC_COMMIT="2ae82839ecaaa7d031e66ccbd2076d671acfd615"

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

docker run -i --rm --platform linux/arm64 \
  -v "$HAL_V7B:/hal_v7b:ro" \
  -v "$OUT_DIR:/out:rw" \
  -e HUKS_COMMIT="$HUKS_COMMIT" \
  -e SEC_COMMIT="$SEC_COMMIT" \
  alpine:3.21 /bin/sh -eux <<'INNER'
apk add --no-cache clang lld musl-dev openssl openssl-dev openssl-libs-static patchelf git python3 binutils

WORK=/tmp/huks_build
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
-DHKS_CONFIG_RKC_STORE_PATH=\"/data/service/el1/public/huks_service/maindata\"
-DHKS_CONFIG_KEY_STORE_PATH=\"/data/service/el1/public/huks_service\"
-DHKS_ENABLE_UPGRADE_KEY
-DHKS_CHANGE_DERIVE_KEY_ALG_TO_HKDF
-DHKS_ENABLE_CLEAN_FILE
-D_HUKS_LOG_ENABLE_
-DHKS_SUPPORT_USER_AUTH_ACCESS_CONTROL
-DOPENSSL_SUPPRESS_DEPRECATED
"

CFLAGS="-O2 -fPIC -ffunction-sections -fdata-sections -fvisibility=default -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -Wall -Wno-unused-parameter -Wno-unused-function -Wno-sign-compare -Wno-deprecated-declarations"

SRCS="
$SH/services/huks_standard/huks_engine/main/core/src/hks_auth.c
$SH/services/huks_standard/huks_engine/main/core/src/hks_core_interfaces.c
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
/hal_v7b/huks_v7b_bridge.c
"

mkdir -p "$WORK/obj"
OBJS=""
for s in $SRCS $SEC/src/*.c; do
    base="$(basename "$s" .c)_$(echo "$s" | sha256sum | cut -c1-8).o"
    extra=""
    case "$s" in
        */hks_core_interfaces.c) extra="-DHuksHdiModuleInit=HuksHdiModuleInit_Upstream" ;;
    esac
    clang $CFLAGS $DEFS $INC $extra -c "$s" -o "$WORK/obj/$base"
    OBJS="$OBJS $WORK/obj/$base"
done

# Create a clean libc.so alias (SONAME=libc.so) so lld natively emits DT_NEEDED=libc.so
# with 4 KiB PT_LOAD alignment and ZERO post-link patchelf mutation on libhuks_ca_hdi.z.so!
mkdir -p "$WORK/libc_stub"
cp /lib/libc.musl-aarch64.so.1 "$WORK/libc_stub/libc.so"
patchelf --set-soname libc.so "$WORK/libc_stub/libc.so"
LIBGCC="$($(command -v clang) -print-libgcc-file-name)"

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

echo "=== ELF DT_NEEDED, PHDR & EXPORT AUDIT (ZERO POST-LINK PATCHELF) ==="
readelf -d "$WORK/libhuks_ca_hdi.z.so" | grep -E "NEEDED|SONAME|RELR|SYMTAB|STRTAB|GNU_HASH" || true
readelf -l "$WORK/libhuks_ca_hdi.z.so" | grep -E "LOAD|TLS|RELRO" || true
readelf --dyn-syms --wide "$WORK/libhuks_ca_hdi.z.so" | grep -E "@@1.0" | wc -l

# Compile & run standalone positive + negative cryptographic self-test against the EXACT final .so!
mkdir -p /data/service/el1/public/huks_service/maindata
clang -O2 $DEFS $INC \
    /hal_v7b/v7b_huks_selftest.c \
    "$SH/frameworks/huks_standard/main/common/src/hks_param.c" \
    "$SH/frameworks/huks_standard/main/common/src/hks_common_check.c" \
    "$SH/frameworks/huks_standard/main/common/src/hks_tags_type_manager.c" \
    "$SH/frameworks/huks_standard/main/common/src/hks_error_msg.c" \
    "$SH/frameworks/huks_standard/main/os_dependency/posix/hks_mem.c" \
    $SEC/src/*.c \
    -ldl -o "$WORK/v7b_huks_selftest"

LD_LIBRARY_PATH="$WORK/libc_stub" "$WORK/v7b_huks_selftest" "$WORK/libhuks_ca_hdi.z.so" > "$WORK/selftest.log"
cat "$WORK/selftest.log"
grep -q "HOA_V7B_HUKS_SELFTEST_ALL_PASS" "$WORK/selftest.log"
ls -la /data/service/el1/public/huks_service/maindata
cat /data/service/el1/public/huks_service/maindata/lab_huks_trace.log || true

cp "$WORK/libhuks_ca_hdi.z.so" /out/libhuks_ca_hdi.z.so
cp "$WORK/selftest.log" /out/selftest.log
chmod 600 /out/libhuks_ca_hdi.z.so /out/selftest.log

python3 - <<'PY'
import hashlib, json, os, subprocess
so = "/out/libhuks_ca_hdi.z.so"
log = "/out/selftest.log"
def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()
d = subprocess.check_output(["readelf", "-d", so], text=True)
import re
needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", d)
syms = subprocess.check_output(["readelf", "--dyn-syms", "--wide", so], text=True)
exps = sorted(ln.split()[7] for ln in syms.splitlines() if len(ln.split()) >= 8 and ln.split()[0].endswith(":") and ln.split()[6] != "UND" and "@@1.0" in ln.split()[7])
unds = sorted(ln.split()[7] for ln in syms.splitlines() if len(ln.split()) >= 8 and ln.split()[0].endswith(":") and ln.split()[6] == "UND")
openssl_ver = subprocess.check_output(["openssl", "version"], text=True).strip()
prov = {
    "schema": "hoa.adr001.v7b.huks_hdi_build.v1",
    "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
    "trust_model": "LAB_ONLY_SOFTWARE_HUKS_NON_TEE",
    "attest_key_policy": "STRICT_HKS_ERROR_NOT_SUPPORTED_ZERO_FAKE_ATTESTATION",
    "upstream_commits": {
        "security_huks": os.environ["HUKS_COMMIT"],
        "third_party_bounds_checking_function": os.environ["SEC_COMMIT"],
    },
    "toolchain": {
        "base": "alpine:3.21 (aarch64 musl)",
        "openssl_static": openssl_ver,
    },
    "output": {
        "soname": "libhuks_ca_hdi.z.so",
        "bytes": os.path.getsize(so),
        "sha256": sha(so),
        "dt_needed": needed,
        "versioned_exports_count": len(exps),
        "versioned_exports": exps,
        "undefined_symbols_count": len(unds),
        "undefined_symbols": unds,
    },
    "container_selftest": {
        "passed": "HOA_V7B_HUKS_SELFTEST_ALL_PASS" in open(log).read(),
        "log_sha256": sha(log),
        "pass_lines": [ln for ln in open(log).read().splitlines() if ln.startswith("PASS:")],
    },
}
open("/out/provenance.json", "w").write(json.dumps(prov, indent=2, sort_keys=True) + "\n")
os.chmod("/out/provenance.json", 0o600)
print(json.dumps(prov, indent=2, sort_keys=True))
PY
INNER

chmod 600 "$OUT_DIR/libhuks_ca_hdi.z.so" "$OUT_DIR/provenance.json" "$OUT_DIR/selftest.log"
echo "V7B_HUKS_BUILD_COMPLETE: $OUT_DIR/libhuks_ca_hdi.z.so"
