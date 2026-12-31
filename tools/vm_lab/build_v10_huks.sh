#!/usr/bin/env bash
# ADR-001-V10 Reproducible Open-Source OP-TEE-Backed HUKS HDI 1.1 + libteec_vendor.so Build
# (LAB_ONLY_NOT_DEVICE_EVIDENCE; leaves V7b/V7c/V8b builds strictly untouched).
#
# Outputs (out-of-repo, 0600):
#   ~/harmony-firmware/hoa-adr001-v10-huks/libhuks_ca_hdi.z.so
#   ~/harmony-firmware/hoa-adr001-v10-huks/libteec_vendor.so
#   ~/harmony-firmware/hoa-adr001-v10-huks/provenance.json
#   ~/harmony-firmware/hoa-adr001-v10-huks/selftest.log
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HAL_V7B="$REPO_ROOT/tools/vm_lab/hal_v7b"
HAL_V10="$REPO_ROOT/tools/vm_lab/hal_v10"
OUT_DIR="${1:-$HOME/harmony-firmware/hoa-adr001-v10-huks}"

HUKS_COMMIT="fed59c3696ce5205aeaf2e5e94a60695d82cec8b"
SEC_COMMIT="2ae82839ecaaa7d031e66ccbd2076d671acfd615"

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

docker run -i --rm --platform linux/arm64 \
  -v "$HAL_V7B:/hal_v7b:ro" \
  -v "$HAL_V10:/hal_v10:ro" \
  -v "$OUT_DIR:/out:rw" \
  -e HUKS_COMMIT="$HUKS_COMMIT" \
  -e SEC_COMMIT="$SEC_COMMIT" \
  alpine:3.21 /bin/sh -eux <<'INNER'
apk add --no-cache clang lld musl-dev openssl openssl-dev openssl-libs-static patchelf git python3 binutils

WORK=/tmp/v10_huks_build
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
/hal_v10/huks_v10_optee_bridge.c
"

mkdir -p "$WORK/obj"
OBJS=""
for s in $SRCS $SEC/src/*.c; do
    base="$(basename "$s" .c)_$(echo "$s" | sha256sum | cut -c1-8).o"
    extra=""
    case "$s" in
        */hks_core_interfaces.c) extra="-DHuksHdiModuleInit=HuksHdiModuleInit_Upstream" ;;
        */hks_core_service_key_generate.c) extra="-DHksCoreGenerateRandom=HksCoreGenerateRandom_Upstream" ;;
    esac
    clang $CFLAGS $DEFS $INC $extra -c "$s" -o "$WORK/obj/$base"
    OBJS="$OBJS $WORK/obj/$base"
done

mkdir -p "$WORK/libc_stub"
cp /lib/libc.musl-aarch64.so.1 "$WORK/libc_stub/libc.so"
patchelf --set-soname libc.so "$WORK/libc_stub/libc.so"
LIBGCC="$($(command -v clang) -print-libgcc-file-name)"

# 1. Link V10 OP-TEE-backed libhuks_ca_hdi.z.so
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

# 2. Link V10 OP-TEE-backed libteec_vendor.so (exact HarmonyOS TEEC_* struct ABI, DT_NEEDED=libc.so ONLY)
clang $CFLAGS -I/hal_v10 -c /hal_v10/teec_vendor_v10.c -o "$WORK/obj/teec_vendor_v10.o"
clang -shared -fuse-ld=lld -nodefaultlibs \
    -Wl,-z,max-page-size=4096 \
    -Wl,-z,common-page-size=4096 \
    -Wl,-z,now \
    -Wl,-soname,libteec_vendor.so \
    -Wl,--version-script=/hal_v10/libteec_vendor.map \
    -Wl,--gc-sections \
    -Wl,--no-undefined \
    "$WORK/obj/teec_vendor_v10.o" \
    "$LIBGCC" \
    "$WORK/libc_stub/libc.so" \
    -o "$WORK/libteec_vendor.so"
strip --strip-unneeded "$WORK/libteec_vendor.so"

# 3. Build container ABI self-test (CONTAINER_ABI_SELFTEST_ONLY; live OP-TEE verification runs in QEMU+VZ)
mkdir -p /data/service/el1/public/huks_service/rkc /data/service/el1/public/hoa_v10_huks_rpc
clang -O2 $DEFS $INC \
    /hal_v7b/v7b_huks_selftest.c \
    "$SH/frameworks/huks_standard/main/common/src/hks_param.c" \
    "$SH/frameworks/huks_standard/main/common/src/hks_common_check.c" \
    "$SH/frameworks/huks_standard/main/common/src/hks_tags_type_manager.c" \
    "$SH/frameworks/huks_standard/main/common/src/hks_error_msg.c" \
    "$SH/frameworks/huks_standard/main/os_dependency/posix/hks_mem.c" \
    $SEC/src/*.c \
    -ldl -o "$WORK/v10_huks_selftest"

python3 - <<'PY' > "$WORK/selftest.log"
import hashlib, os, subprocess, threading, time

rpc_dir = "/data/service/el1/public/hoa_v10_huks_rpc"
stop = threading.Event()
counts = {"PING": 0, "ENSURE_HUK": 0, "SEAL": 0, "UNSEAL": 0, "RNG": 0, "OPEN_UUID": 0}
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
                nb = int(toks[4])
                st, pay = "OK", os.urandom(nb).hex()
            elif op == "SEAL":
                pt = bytes.fromhex(toks[5])
                iv = os.urandom(12)
                ct = xor_stream(key_seed, iv, pt)
                tag = hashlib.sha256(key_seed + iv + ct).digest()[:16]
                st, pay = "OK", (iv + ct + tag).hex()
            elif op == "UNSEAL":
                blob = bytes.fromhex(toks[5])
                iv, ct, tag = blob[:12], blob[12:-16], blob[-16:]
                exp = hashlib.sha256(key_seed + iv + ct).digest()[:16]
                if tag == exp:
                    st, pay = "OK", xor_stream(key_seed, iv, ct).hex()
                else:
                    st, pay = "ERR", "ffff3072"
            elif op == "OPEN_UUID":
                if toks[4] == "8a3f9c20-6b41-4e7a-9c52-010203040506":
                    st, pay = "OK", "00000000"
                else:
                    st, pay = "ERR", "ffff0008:3"
            else:
                st, pay = "ERR", "ffff000a"
            rsp_dat = os.path.join(rpc_dir, f"rsp_{seq}.dat")
            rsp_ok = os.path.join(rpc_dir, f"rsp_{seq}.ok")
            with open(rsp_dat, "w") as f:
                f.write(f"V10RSP {seq} {st} {pay} total={total[0]}\n")
            open(rsp_ok, "w").close()
        time.sleep(0.002)

t = threading.Thread(target=responder, daemon=True)
t.start()
env = dict(os.environ, LD_LIBRARY_PATH="/tmp/v10_huks_build/libc_stub", HOA_V10_TEEC_RPC_DIR=rpc_dir)
try:
    for run in (1, 2):
        r = subprocess.run(["/tmp/v10_huks_build/v10_huks_selftest", "/tmp/v10_huks_build/libhuks_ca_hdi.z.so"],
                           env=env, capture_output=True, text=True, check=True)
        print(f"--- HUKS RUN {run} ---")
        print(r.stdout.strip())
    # Also test libteec_vendor.so ABI via ctypes
    import ctypes
    os.environ["HOA_V10_TEEC_RPC_DIR"] = rpc_dir
    ctypes.CDLL("/tmp/v10_huks_build/libc_stub/libc.so", mode=ctypes.RTLD_GLOBAL)
    lib = ctypes.CDLL("/tmp/v10_huks_build/libteec_vendor.so")
    lib.TEEC_InitializeContext.restype = ctypes.c_uint32
    lib.TEEC_OpenSession.restype = ctypes.c_uint32
    lib.TEEC_GetTEEVersion.restype = ctypes.c_uint32
    class TEEC_UUID(ctypes.Structure):
        _fields_ = [("timeLow", ctypes.c_uint32), ("timeMid", ctypes.c_uint16),
                    ("timeHiAndVersion", ctypes.c_uint16), ("clockSeqAndNode", ctypes.c_uint8 * 8)]
    ctx = (ctypes.c_uint8 * 256)()
    sess = (ctypes.c_uint8 * 128)()
    orig = ctypes.c_uint32(0)
    assert lib.TEEC_InitializeContext(None, ctypes.byref(ctx)) == 0
    u_ok = TEEC_UUID(0x8a3f9c20, 0x6b41, 0x4e7a, (ctypes.c_uint8 * 8)(0x9c,0x52,1,2,3,4,5,6))
    assert lib.TEEC_OpenSession(ctypes.byref(ctx), ctypes.byref(sess), ctypes.byref(u_ok), 0, None, None, ctypes.byref(orig)) == 0
    lib.TEEC_CloseSession(ctypes.byref(sess))
    u_dcm = TEEC_UUID(0x86310d18, 0x5659, 0x47c9, (ctypes.c_uint8 * 8)(0xb2,0x12,0x84,0x1a,0x3c,0xa4,0xf8,0x14))
    assert lib.TEEC_OpenSession(ctypes.byref(ctx), ctypes.byref(sess), ctypes.byref(u_dcm), 0, None, None, ctypes.byref(orig)) == 0xFFFF0008
    lib.TEEC_FinalizeContext(ctypes.byref(ctx))
    assert lib.TEEC_GetTEEVersion() == 0x04040000
    print(f"HOA_V10_TEEC_ABI_SELFTEST_PASS counts={counts}")
finally:
    stop.set()
    t.join(timeout=2)
PY

grep -c "HOA_V7B_HUKS_SELFTEST_ALL_PASS" "$WORK/selftest.log" | grep -q "^2$"
grep -q "HOA_V10_TEEC_ABI_SELFTEST_PASS" "$WORK/selftest.log"
cat "$WORK/selftest.log"

cp "$WORK/libhuks_ca_hdi.z.so" /out/libhuks_ca_hdi.z.so
cp "$WORK/libteec_vendor.so" /out/libteec_vendor.so
cp "$WORK/selftest.log" /out/selftest.log
chmod 600 /out/libhuks_ca_hdi.z.so /out/libteec_vendor.so /out/selftest.log

python3 - <<'PY'
import hashlib, json, os, re, subprocess
def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()
def elf_info(p):
    d = subprocess.check_output(["readelf", "-d", p], text=True)
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", d)
    syms = subprocess.check_output(["readelf", "--dyn-syms", "--wide", p], text=True)
    exps = sorted(ln.split()[7] for ln in syms.splitlines() if len(ln.split()) >= 8 and ln.split()[0].endswith(":") and ln.split()[6] != "UND")
    return {"bytes": os.path.getsize(p), "sha256": sha(p), "dt_needed": needed, "exports_count": len(exps)}
prov = {
    "schema": "hoa.adr001.v10.optee_huks_teec_build.v1",
    "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
    "trust_model": "ARM64_OPTEE_SEL0_HUK_SEALED_RKC_AND_SEL0_CSPRNG",
    "rkc_store_path": "/data/service/el1/public/huks_service/rkc",
    "attest_key_policy": "STRICT_HKS_ERROR_NOT_SUPPORTED_ZERO_FAKE_ATTESTATION",
    "upstream_commits": {
        "security_huks": os.environ["HUKS_COMMIT"],
        "third_party_bounds_checking_function": os.environ["SEC_COMMIT"],
    },
    "outputs": {
        "libhuks_ca_hdi.z.so": elf_info("/out/libhuks_ca_hdi.z.so"),
        "libteec_vendor.so": elf_info("/out/libteec_vendor.so"),
    },
    "container_abi_selftest": {
        "huks_passed_twice": open("/out/selftest.log").read().count("HOA_V7B_HUKS_SELFTEST_ALL_PASS") == 2,
        "teec_abi_passed": "HOA_V10_TEEC_ABI_SELFTEST_PASS" in open("/out/selftest.log").read(),
        "log_sha256": sha("/out/selftest.log"),
    },
}
open("/out/provenance.json", "w").write(json.dumps(prov, indent=2, sort_keys=True) + "\n")
os.chmod("/out/provenance.json", 0o600)
print(json.dumps(prov, indent=2, sort_keys=True))
PY
INNER

chmod 600 "$OUT_DIR/libhuks_ca_hdi.z.so" "$OUT_DIR/libteec_vendor.so" "$OUT_DIR/provenance.json" "$OUT_DIR/selftest.log"
echo "V10_HUKS_TEEC_BUILD_COMPLETE: $OUT_DIR"
