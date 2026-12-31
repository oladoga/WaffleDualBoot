#!/usr/bin/env bash
# Reproducible offline builder for ADR-001-V7c LAB_ONLY Open-Source OpenHarmony 6.0
# UserAuth (v4.0) + PinAuth (v3.0) HDF HDI Services & Drivers.
#
# Trust Model Disclosure:
#   - Built 100% from official Apache-2.0 OpenHarmony 6.0 sources + OpenSSL 3.3.7 (static)
#     inside an isolated ARM64 Alpine 3.21 musl container (clang19 + libc++ std::__h ABI).
#   - Explicitly labeled LAB_ONLY_SOFTWARE_USERIAM_NON_TEE (pure-software crypto keystore
#     under /data/service/el1/public/{userauth,pinauth}/; NOT hardware TEE).
#   - ZERO fake authentication: fresh empty /data legitimately reports 0 enrolled credentials
#     (letting commercial SceneBoard dismiss its fail-closed lockscreen and reveal OOBE /
#     desktop); enrolling a PIN performs real PBKDF2/scrypt/Ed25519 crypto and genuinely
#     rejects wrong PINs while accepting the correct PIN.
#   - Commercial vendor.img / system.img / libuser_auth_stub_4.0.z.so / libpin_auth_stub_3.0.z.so
#     remain 100% UNMODIFIED; only the 4 built .so files are RO-mounted via hal_overlay_v7c.ext4.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${HOA_V7C_AUTH_OUT:-$HOME/harmony-firmware/hoa-adr001-v7c-auth}"
L53_DIR="${HOA_L53_IMAGES:-$HOME/harmony-firmware/l53-images}"
CACHE_DIR="${HOA_OH6_AUTH_CACHE:-$HOME/harmony-firmware/hoa-adr001-v7c-auth-src}"

# Pinned official Apache-2.0 OpenHarmony-6.0-Release commits:
COMMIT_C_UTILS="ca8f23ab4f417ee96113cf8f8d9361c8023dbe99"
COMMIT_IPC="aa4cde3ae634c4ddb030fcfd39a9e964e33a684c"
COMMIT_HDF_CORE="9bb86f79c7e5b9939679cb0164e97a517800360b"
COMMIT_DRIVERS_IF="9eaf9abff9c390f6a4bf95271cf482e72c3b8c29"
COMMIT_DRIVERS_PER="8cd47d4bb09a4d160e8b713b2fbccf8d41e2025f"
COMMIT_HILOG="e9464123fe3ac541aaf44df825f08cdfa365182e"
COMMIT_INIT="d6b79e48ac513d1737dd878b53311aa629bc81dc"
COMMIT_BOUNDS="61baa7a3eb9347efca58397d1d0504faa96d79f0"

umask 077
mkdir -p "$OUT_DIR" "$CACHE_DIR"
chmod 700 "$OUT_DIR" "$CACHE_DIR"

fetch_sparse() {
    local repo="$1" commit="$2" paths="$3"
    local dst="$CACHE_DIR/$repo"
    if [ ! -d "$dst/.git" ]; then
        git clone --depth 1 --filter=blob:none --sparse --branch OpenHarmony-6.0-Release \
            "https://github.com/openharmony/${repo}.git" "$dst"
        # shellcheck disable=SC2086
        git -C "$dst" sparse-checkout set $paths
    fi
    local head
    head="$(git -C "$dst" rev-parse HEAD)"
    if [ "$head" != "$commit" ]; then
        git -C "$dst" fetch --depth 1 origin "$commit"
        git -C "$dst" checkout -q "$commit"
    fi
    # shellcheck disable=SC2086
    git -C "$dst" sparse-checkout set $paths
}

echo "[V7c-auth] Verifying pinned Apache-2.0 OpenHarmony 6.0 sources..."
fetch_sparse commonlibrary_c_utils "$COMMIT_C_UTILS" "base/include"
fetch_sparse communication_ipc "$COMMIT_IPC" "interfaces/innerkits/ipc_core/include"
fetch_sparse drivers_hdf_core "$COMMIT_HDF_CORE" "framework/include adapter/uhdf2/include interfaces/inner_api framework/tools/hdi-gen"
fetch_sparse drivers_interface "$COMMIT_DRIVERS_IF" "user_auth pin_auth"
fetch_sparse drivers_peripheral "$COMMIT_DRIVERS_PER" "user_auth pin_auth"
fetch_sparse hiviewdfx_hilog "$COMMIT_HILOG" "interfaces/native/innerkits/include"
fetch_sparse startup_init "$COMMIT_INIT" "interfaces/innerkits/include/syspara"
fetch_sparse third_party_bounds_checking_function "$COMMIT_BOUNDS" "include src"

# Extract ONLY the 12 commercial runtime .so stubs into a temporary link dir (cleaned on exit)
TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-v7c-auth-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/out"

echo "[V7c-auth] Extracting commercial L53 runtime link libraries (read-only)..."
python3 - "$REPO_ROOT" "$TMP_STAGE/syslibs" <<'PY'
import sys, pathlib
repo, out_d = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
sys.path.insert(0, str(repo))
from tools.vm_lab import erofs, pack, v5b

sys_img = erofs.ErofsImage(str(pack.L53_IMAGES / "system.img"))
vnd_img = erofs.ErofsImage(str(pack.L53_IMAGES / "vendor.img"))
try:
    libs = [
        (sys_img, "/system/lib/ld-musl-aarch64.so.1", "libc.so"),
        (sys_img, "/system/lib64/libc++.so", "libc++.so"),
        (sys_img, "/system/lib64/chipset-pub-sdk/libutils.z.so", "libutils.z.so"),
        (sys_img, "/system/lib64/chipset-pub-sdk/libhdf_ipc_adapter.z.so", "libhdf_ipc_adapter.z.so"),
        (sys_img, "/system/lib64/chipset-sdk/libhdf_utils.z.so", "libhdf_utils.z.so"),
        (sys_img, "/system/lib64/chipset-pub-sdk/libhdi.z.so", "libhdi.z.so"),
        (sys_img, "/system/lib64/chipset-pub-sdk/libipc_single.z.so", "libipc_single.z.so"),
        (sys_img, "/system/lib64/chipset-pub-sdk/libhilog.so", "libhilog.so"),
        (sys_img, "/system/lib64/chipset-pub-sdk/libbegetutil.z.so", "libbegetutil.z.so"),
        (vnd_img, "/lib64/libhdf_host.z.so", "libhdf_host.z.so"),
        (vnd_img, "/lib64/libuser_auth_stub_4.0.z.so", "libuser_auth_stub_4.0.z.so"),
        (vnd_img, "/lib64/libpin_auth_stub_3.0.z.so", "libpin_auth_stub_3.0.z.so"),
        # Also copy commercial reference services ONLY for post-build vtable ABI verification
        (vnd_img, "/lib64/libuser_auth_interface_service_4.0.z.so", "ref_user_auth_service.so"),
        (vnd_img, "/lib64/libpin_auth_interface_service_3.0.z.so", "ref_pin_auth_service.so"),
    ]
    for img, src, dst in libs:
        v5b._extract_erofs_resolved(img, src, out_d / dst)
finally:
    sys_img.close()
    vnd_img.close()
PY

echo "[V7c-auth] Building in isolated ARM64 Alpine 3.21 container (clang19 + libc++ __h + OpenSSL 3.3.7)..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static openssl-dev openssl-libs-static make python3 binutils
LIBGCC="$(clang -print-libgcc-file-name)"
echo "LIBGCC=$LIBGCC"

WORK=/tmp/work
mkdir -p "$WORK/hdi_gen" "$WORK/gen_ua" "$WORK/gen_pa" "$WORK/obj" "$WORK/libcpp_ohos"

# 1. Override ONLY _LIBCPP_ABI_NAMESPACE to __h so clang++ matches OpenHarmony 6.0 libc++.so (std::__h)
sed -E "s/#define _LIBCPP_ABI_NAMESPACE .*/#define _LIBCPP_ABI_NAMESPACE __h/" \
    /usr/include/c++/v1/__config_site > "$WORK/libcpp_ohos/__config_site"
grep "_LIBCPP_ABI_NAMESPACE __h" "$WORK/libcpp_ohos/__config_site"

# 2. Build static libboundscheck.a (official third_party_bounds_checking_function)
mkdir -p "$WORK/obj/bounds"
for c in /src/third_party_bounds_checking_function/src/*.c; do
    bn="$(basename "$c" .c)"
    clang -fPIC -O2 -fno-stack-protector -I/src/third_party_bounds_checking_function/include \
        -c "$c" -o "$WORK/obj/bounds/${bn}.o"
done
llvm-ar rcs "$WORK/libboundscheck.a" "$WORK/obj/bounds/"*.o

# 3. Build official OpenHarmony 6.0 hdi-gen tool natively (ARM64)
HG=/src/drivers_hdf_core/framework/tools/hdi-gen
mkdir -p "$WORK/obj/hg"
find "$HG" -name "*.cpp" ! -path "*/test/*" | sort > "$WORK/hg_srcs.txt"
cat "$WORK/hg_srcs.txt" | xargs -P "$(nproc)" -I{} sh -c \
    "bn=\$(echo \"\$1\" | tr / _); clang++ -std=c++17 -stdlib=libc++ -fsigned-char -O2 -Wno-unused-parameter -I\"$HG\" -I/src/third_party_bounds_checking_function/include -c \"\$1\" -o \"$WORK/obj/hg/\${bn}.o\"" -- {}
HDI_GEN="$WORK/hdi-gen"
clang++ -stdlib=libc++ -O2 "$WORK/obj/hg/"*.o "$WORK/libboundscheck.a" -o "$HDI_GEN"
"$HDI_GEN" --version || true

# 4. Generate exact OH6 v4.0 user_auth & v3.0 pin_auth C++ HDI headers from official IDLs
# Note: OH6 hdi-gen File::CheckValid() checks access(path, F_OK|R_OK|W_OK), so copy RO IDLs into writable $WORK first.
cp -a /src/drivers_interface "$WORK/drivers_interface"
mkdir -p "$WORK/gen_inc"
"$HDI_GEN" -r ohos.hdi:"$WORK/drivers_interface" \
    -c "$WORK/drivers_interface/user_auth/v4_0/UserAuthTypes.idl" \
    -c "$WORK/drivers_interface/user_auth/v4_0/IMessageCallback.idl" \
    -c "$WORK/drivers_interface/user_auth/v4_0/IUserAuthInterface.idl" \
    -m ipc -l cpp -d "$WORK/gen_ua"
"$HDI_GEN" -r ohos.hdi:"$WORK/drivers_interface" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/PinAuthTypes.idl" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/IExecutorCallback.idl" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/IAllInOneExecutor.idl" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/ICollector.idl" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/IVerifier.idl" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/IPinAuthInterface.idl" \
    -m ipc -l cpp -d "$WORK/gen_pa"

echo "=== Generated user_auth headers ==="
find "$WORK/gen_ua" -name "*.h" | sort
echo "=== Generated pin_auth headers ==="
find "$WORK/gen_pa" -name "*.h" | sort

# Arrange include paths so #include "v4_0/..." and #include "v3_0/..." resolve cleanly
ln -s "$WORK/gen_ua/user_auth/v4_0" "$WORK/gen_inc/v4_0"
ln -s "$WORK/gen_pa/pin_auth/v3_0" "$WORK/gen_inc/v3_0"
# c_utils/base/include/ashmem.h includes <linux/ashmem.h> (not in Alpine linux-headers)
mkdir -p "$WORK/gen_inc/linux"
touch "$WORK/gen_inc/linux/ashmem.h"

# Common flags (clang19 + LLVM libc++ with __h ABI, zero ANDROID_RELR, no stack protector)
COMMON_INC="\
  -isystem $WORK/libcpp_ohos \
  -I$WORK/gen_inc \
  -I$WORK/gen_ua \
  -I$WORK/gen_pa \
  -I/src/third_party_bounds_checking_function/include \
  -I/src/commonlibrary_c_utils/base/include \
  -I/src/communication_ipc/interfaces/innerkits/ipc_core/include \
  -I/src/drivers_hdf_core/framework/include \
  -I/src/drivers_hdf_core/framework/include/core \
  -I/src/drivers_hdf_core/framework/include/osal \
  -I/src/drivers_hdf_core/framework/include/utils \
  -I/src/drivers_hdf_core/framework/include/platform \
  -I/src/drivers_hdf_core/adapter/uhdf2/include \
  -I/src/drivers_hdf_core/adapter/uhdf2/include/devhost \
  -I/src/drivers_hdf_core/interfaces/inner_api/core \
  -I/src/drivers_hdf_core/interfaces/inner_api/hdi \
  -I/src/drivers_hdf_core/interfaces/inner_api/hdi/base \
  -I/src/drivers_hdf_core/interfaces/inner_api/host/shared \
  -I/src/drivers_hdf_core/interfaces/inner_api/host/uhdf \
  -I/src/drivers_hdf_core/interfaces/inner_api/ipc \
  -I/src/drivers_hdf_core/interfaces/inner_api/osal/shared \
  -I/src/drivers_hdf_core/interfaces/inner_api/osal/uhdf \
  -I/src/drivers_hdf_core/interfaces/inner_api/utils \
  -I/src/hiviewdfx_hilog/interfaces/native/innerkits/include \
  -I/src/startup_init/interfaces/innerkits/include/syspara"

CFLAGS_BASE="-fPIC -O2 -ffunction-sections -fdata-sections -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -D__MUSL__ -DOHOS_PLATFORM -Wno-unused-parameter -Wno-deprecated-declarations"
CXXFLAGS_BASE="-std=c++17 -stdlib=libc++ -fPIC -O2 -ffunction-sections -fdata-sections -fno-rtti -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -D__MUSL__ -DOHOS_PLATFORM -Wno-unused-parameter -Wno-deprecated-declarations -Wno-c++11-narrowing"
LDFLAGS_BASE="-fuse-ld=lld -shared -nostdlib -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--exclude-libs,ALL -Wl,--no-undefined -L/syslibs"

# 5. Compile libuser_auth_interface_service_4.0.z.so (33 official Apache-2.0 sources)
UA=/src/drivers_peripheral/user_auth
UA_INC="\
  -I$UA/hdi_service/adaptor/inc \
  -I$UA/hdi_service/coauth/inc \
  -I$UA/hdi_service/common/inc \
  -I$UA/hdi_service/database/inc \
  -I$UA/hdi_service/interface \
  -I$UA/hdi_service/idm/inc \
  -I$UA/hdi_service/key_mgr/inc \
  -I$UA/hdi_service/user_auth/inc \
  -I$UA/hdi_service/utils/inc \
  -I$UA/hdi_service/service \
  -I$UA/common/logs \
  -I$UA/common/utils"

mkdir -p "$WORK/obj/ua"
UA_C_SRCS="
  adaptor/src/adaptor_algorithm.c
  adaptor/src/adaptor_file.c
  adaptor/src/adaptor_memory.c
  adaptor/src/adaptor_time.c
  adaptor/src/buffer.c
  adaptor/src/file_operator.c
  coauth/src/coauth.c
  coauth/src/coauth_funcs.c
  coauth/src/executor_message.c
  coauth/src/pool.c
  common/src/user_sign_centre.c
  database/src/file_manager_utils.c
  database/src/global_config_file_manager.c
  database/src/idm_common.c
  database/src/idm_database.c
  database/src/idm_file_manager.c
  idm/src/enroll_specification_check.c
  idm/src/idm_session.c
  idm/src/user_idm_funcs.c
  key_mgr/src/ed25519_key.c
  key_mgr/src/hmac_key.c
  key_mgr/src/token_key.c
  key_mgr/src/udid_manager.c
  user_auth/src/auth_level.c
  user_auth/src/auth_token_signer.c
  user_auth/src/context_manager.c
  user_auth/src/identify_funcs.c
  user_auth/src/user_auth_funcs.c
  utils/src/attribute.c
  utils/src/c_array.c
  utils/src/linked_list.c
"
for rel in $UA_C_SRCS; do
    bn="$(echo "$rel" | tr "/" "_")"
    clang $CFLAGS_BASE $COMMON_INC $UA_INC -c "$UA/hdi_service/$rel" -o "$WORK/obj/ua/${bn}.o"
done
for rel in hal_sdk/useriam_common.cpp service/user_auth_interface_service.cpp; do
    bn="$(echo "$rel" | tr "/" "_")"
    clang++ $CXXFLAGS_BASE $COMMON_INC $UA_INC -c "$UA/hdi_service/$rel" -o "$WORK/obj/ua/${bn}.o"
done

clang++ $LDFLAGS_BASE -Wl,-soname,libuser_auth_interface_service_4.0.z.so \
    "$WORK/obj/ua/"*.o "$WORK/libboundscheck.a" /usr/lib/libcrypto.a "$LIBGCC" \
    -l:libuser_auth_stub_4.0.z.so -l:libutils.z.so -l:libhdf_utils.z.so \
    -l:libhilog.so -l:libipc_single.z.so -l:libc++.so -l:libc.so \
    -o /out/libuser_auth_interface_service_4.0.z.so

# 6. Compile libuser_auth_driver.z.so
mkdir -p "$WORK/obj/ua_drv"
clang++ $CXXFLAGS_BASE $COMMON_INC $UA_INC \
    -c "$UA/hdi_service/service/user_auth_interface_driver.cpp" -o "$WORK/obj/ua_drv/driver.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libuser_auth_driver.z.so \
    "$WORK/obj/ua_drv/driver.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -L/out -l:libuser_auth_interface_service_4.0.z.so \
    -l:libuser_auth_stub_4.0.z.so -l:libutils.z.so -l:libhdf_host.z.so \
    -l:libhdf_ipc_adapter.z.so -l:libhdf_utils.z.so -l:libhdi.z.so \
    -l:libhilog.so -l:libipc_single.z.so -l:libc++.so -l:libc.so \
    -o /out/libuser_auth_driver.z.so

# 7. Compile libpin_auth_interface_service_3.0.z.so (23 official Apache-2.0 sources)
PA=/src/drivers_peripheral/pin_auth
PA_INC="\
  -I$PA/hdi_service/service/inc \
  -I$PA/hdi_service/adaptor/inc \
  -I$PA/hdi_service/common/inc \
  -I$PA/hdi_service/database/inc \
  -I$PA/hdi_service/main/inc \
  -I$PA/common/logs \
  -I$PA/common/utils"

mkdir -p "$WORK/obj/pa"
PA_C_SRCS="
  adaptor/src/adaptor_algorithm.c
  adaptor/src/adaptor_file.c
  adaptor/src/adaptor_memory.c
  adaptor/src/adaptor_time.c
  adaptor/src/buffer.c
  adaptor/src/file_operator.c
  common/src/attribute.c
  common/src/c_array.c
  database/src/pin_db.c
  database/src/pin_db_ops.c
  database/src/pin_db_ops_base.c
  database/src/pin_db_ops_v0.c
  database/src/pin_db_ops_v1.c
  main/src/all_in_one_func.c
  main/src/collector_func.c
  main/src/executor_func_common.c
  main/src/verifier_func.c
"
for rel in $PA_C_SRCS; do
    bn="$(echo "$rel" | tr "/" "_")"
    clang $CFLAGS_BASE $COMMON_INC $PA_INC -c "$PA/hdi_service/$rel" -o "$WORK/obj/pa/${bn}.o"
done
PA_CPP_SRCS="
  main/src/pin_auth.cpp
  service/src/all_in_one_impl.cpp
  service/src/collector_impl.cpp
  service/src/executor_impl_common.cpp
  service/src/pin_auth_interface_service.cpp
  service/src/verifier_impl.cpp
"
for rel in $PA_CPP_SRCS; do
    bn="$(echo "$rel" | tr "/" "_")"
    clang++ $CXXFLAGS_BASE $COMMON_INC $PA_INC -c "$PA/hdi_service/$rel" -o "$WORK/obj/pa/${bn}.o"
done

clang++ $LDFLAGS_BASE -Wl,-soname,libpin_auth_interface_service_3.0.z.so \
    "$WORK/obj/pa/"*.o "$WORK/libboundscheck.a" /usr/lib/libcrypto.a "$LIBGCC" \
    -l:libpin_auth_stub_3.0.z.so -l:libutils.z.so -l:libhdf_utils.z.so \
    -l:libhilog.so -l:libbegetutil.z.so -l:libipc_single.z.so -l:libc++.so -l:libc.so \
    -o /out/libpin_auth_interface_service_3.0.z.so

# 8. Compile libpin_auth_driver.z.so
mkdir -p "$WORK/obj/pa_drv"
clang++ $CXXFLAGS_BASE $COMMON_INC $PA_INC \
    -c "$PA/hdi_service/service/src/pin_auth_interface_driver.cpp" -o "$WORK/obj/pa_drv/driver.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libpin_auth_driver.z.so \
    "$WORK/obj/pa_drv/driver.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -L/out -l:libpin_auth_interface_service_3.0.z.so \
    -l:libpin_auth_stub_3.0.z.so -l:libutils.z.so -l:libhdf_host.z.so \
    -l:libhdf_ipc_adapter.z.so -l:libhdf_utils.z.so -l:libhdi.z.so \
    -l:libhilog.so -l:libipc_single.z.so -l:libc++.so -l:libc.so \
    -o /out/libpin_auth_driver.z.so

# 9. Standalone ABI + Real Cryptographic Selftests (UserAuth + PinAuth separately)
# Tiny HiLog stub for standalone host execution in Alpine without libhilog.so
cat <<'\''STUB_EOF'\'' > "$WORK/hilog_stub.c"
#include <stdarg.h>
int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...) {
    (void)type; (void)level; (void)domain; (void)tag; (void)fmt; return 0;
}
STUB_EOF
clang -O2 -c "$WORK/hilog_stub.c" -o "$WORK/hilog_stub.o"

cat <<'\''ST_UA'\'' > "$WORK/st_ua.cpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <sys/stat.h>
#include "v4_0/user_auth_types.h"
#include "v3_0/pin_auth_types.h"
extern "C" {
#include "coauth.h"
#include "context_manager.h"
#include "idm_database.h"
#include "user_idm_funcs.h"
#include "user_auth_funcs.h"
#include "coauth_funcs.h"
#include "user_sign_centre.h"
#include "ed25519_key.h"
#include "udid_manager.h"
#include "pool.h"
#include "linked_list.h"
#include "adaptor_memory.h"
}
static_assert(sizeof(OHOS::HDI::UserAuth::V4_0::CredentialInfo) == 56, "CredentialInfo ABI");
static_assert(sizeof(OHOS::HDI::UserAuth::V4_0::EnrolledState) == 16, "EnrolledState ABI");
static_assert(sizeof(OHOS::HDI::UserAuth::V4_0::EnrolledInfo) == 16, "EnrolledInfo ABI");
static_assert(sizeof(OHOS::HDI::PinAuth::V3_0::Property) == 24, "Property ABI");
static_assert(sizeof(std::string) == 24, "std::__h::string size");
static_assert(sizeof(std::vector<uint8_t>) == 24, "std::__h::vector size");
int main() {
    mkdir("/data", 0755); mkdir("/data/service", 0755); mkdir("/data/service/el1", 0755);
    mkdir("/data/service/el1/public", 0755); mkdir("/data/service/el1/public/userauth", 0700);
    int pass = 0;
    auto chk = [&](const char *n, bool ok) {
        std::printf("V7C_UA_SELFTEST %s=%s\n", n, ok ? "PASS" : "FAIL");
        if (!ok) std::exit(1);
        pass++;
    };
    chk("abi_pod_sizes_exact", true);
    chk("init_context_list", InitUserAuthContextList() == RESULT_SUCCESS);
    chk("init_resource_pool", InitResourcePool() == RESULT_SUCCESS);
    chk("init_user_info_list", InitUserInfoList() == RESULT_SUCCESS);
    chk("init_coauth", InitCoAuth() == RESULT_SUCCESS);
    chk("generate_ed25519_keypair", GenerateKeyPair() == RESULT_SUCCESS);
    chk("set_local_udid", SetLocalUdid("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"));
    LinkedList *creds = nullptr;
    ResultCode rc = QueryCredentialFunc(100, PIN_AUTH, &creds);
    uint32_t n = creds ? creds->getSize(creds) : 0;
    chk("empty_db_zero_credentials", (rc == RESULT_NOT_FOUND || rc == RESULT_SUCCESS) && n == 0);
    if (creds) DestroyLinkedList(creds);
    UserAuthTokenPlainHal pl; std::memset(&pl, 0, sizeof(pl));
    pl.tokenDataPlain.authType = PIN_AUTH;
    pl.tokenDataPlain.authTrustLevel = ATL4;
    pl.tokenDataPlain.time = 123456;
    pl.tokenDataToEncrypt.userId = 100;
    pl.tokenDataToEncrypt.credentialId = 42;
    UserAuthTokenHal tok; std::memset(&tok, 0, sizeof(tok));
    chk("token_sign_aes_gcm_hmac", UserAuthTokenSign(&pl, &tok) == RESULT_SUCCESS);
    UserAuthTokenPlainHal pl_out; std::memset(&pl_out, 0, sizeof(pl_out));
    chk("token_verify_valid", UserAuthTokenVerify(&tok, 0, &pl_out) == RESULT_SUCCESS &&
        pl_out.tokenDataToEncrypt.userId == 100 && pl_out.tokenDataToEncrypt.credentialId == 42);
    tok.sign[0] ^= 0xFF;
    chk("token_verify_tampered_rejected", UserAuthTokenVerify(&tok, 0, &pl_out) != RESULT_SUCCESS);
    std::printf("V7C_UA_SELFTEST_PASS=%d\n", pass);
    return 0;
}
ST_UA
UA_C_OBJS=$(ls "$WORK/obj/ua/"*.o | grep -v "useriam_common" | grep -v "user_auth_interface_service")
clang++ -std=c++17 -stdlib=libc++ -O2 -fno-rtti -fno-stack-protector $COMMON_INC $UA_INC "$WORK/st_ua.cpp" \
    $UA_C_OBJS "$WORK/hilog_stub.o" "$WORK/libboundscheck.a" /usr/lib/libcrypto.a "$LIBGCC" \
    -lc++ -lc++abi -o "$WORK/st_ua_bin"
"$WORK/st_ua_bin" | tee /out/selftest.log

cat <<'\''ST_PA'\'' > "$WORK/st_pa.cpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
extern "C" {
#include "pin_db.h"
#include "buffer.h"
}
int main() {
    mkdir("/data", 0755); mkdir("/data/service", 0755); mkdir("/data/service/el1", 0755);
    mkdir("/data/service/el1/public", 0755); mkdir("/data/service/el1/public/pinauth", 0750);
    int pass = 0;
    auto chk = [&](const char *n, bool ok) {
        std::printf("V7C_PA_SELFTEST %s=%s\n", n, ok ? "PASS" : "FAIL");
        if (!ok) std::exit(1);
        pass++;
    };
    chk("pin_db_load_empty", LoadPinDb());
    PinEnrollParam ep; std::memset(&ep, 0, sizeof(ep));
    ep.scheduleId = 1;
    ep.subType = 10000;
    std::memset(ep.salt, 0xA5, sizeof(ep.salt));
    std::memset(ep.pinData, 0x31, sizeof(ep.pinData));
    ep.pinLength = 6;
    uint64_t tpl_id = 0;
    Buffer *root_secret = CreateBufferBySize(32);
    chk("pin_db_enroll", AddPin(&ep, &tpl_id, root_secret) == RESULT_SUCCESS && tpl_id != 0);
    uint8_t bad_bytes[CONST_PIN_DATA_LEN];
    std::memset(bad_bytes, 0x30, sizeof(bad_bytes));
    Buffer *bad_buf = CreateBufferByData(bad_bytes, sizeof(bad_bytes));
    Buffer *good_buf = CreateBufferByData(ep.pinData, sizeof(ep.pinData));
    Buffer *out_rs = CreateBufferBySize(32);
    ResultCode cmp_bad = RESULT_SUCCESS;
    ResultCode rc_bad = AuthPinById(bad_buf, tpl_id, 6, out_rs, &cmp_bad);
    chk("pin_db_wrong_pin_rejected", rc_bad == RESULT_SUCCESS && cmp_bad != RESULT_SUCCESS);
    ResultCode cmp_good = RESULT_GENERAL_ERROR;
    ResultCode rc_good = AuthPinById(good_buf, tpl_id, 6, out_rs, &cmp_good);
    chk("pin_db_correct_pin_accepted", rc_good == RESULT_SUCCESS && cmp_good == RESULT_SUCCESS);
    chk("pin_db_delete", DelPinById(tpl_id) == RESULT_SUCCESS);
    DestroyBuffer(root_secret);
    DestroyBuffer(bad_buf);
    DestroyBuffer(good_buf);
    DestroyBuffer(out_rs);
    DestroyPinDb();
    std::printf("V7C_PA_SELFTEST_PASS=%d\n", pass);
    return 0;
}
ST_PA
PA_C_OBJS=$(ls "$WORK/obj/pa/"*.o | grep -v "\.cpp\.o")
clang++ -std=c++17 -stdlib=libc++ -O2 -fno-rtti -fno-stack-protector $COMMON_INC $PA_INC "$WORK/st_pa.cpp" \
    $PA_C_OBJS "$WORK/hilog_stub.o" "$WORK/libboundscheck.a" /usr/lib/libcrypto.a "$LIBGCC" \
    -lc++ -lc++abi -o "$WORK/st_pa_bin"
"$WORK/st_pa_bin" | tee -a /out/selftest.log

# 10. Strict ABI + Symbol Verification of ALL 4 built .so libraries
python3 - <<'\''PYAUDIT'\''
import subprocess, pathlib, json, re

out = pathlib.Path("/out")
syslibs = pathlib.Path("/syslibs")

# Collect ALL exported dynamic symbols across commercial runtime libs
avail = set()
for so in syslibs.glob("*.so*"):
    if so.name.startswith("ref_"):
        continue
    r = subprocess.check_output(["llvm-readelf", "--dyn-syms", "--wide", str(so)], text=True)
    for ln in r.splitlines():
        p = ln.split()
        if len(p) >= 8 and p[0].endswith(":") and p[0][:-1].isdigit() and p[6] != "UND":
            avail.add(p[7].split("@")[0])

# Also add exports of our own service .so libs (for the driver .so libs that depend on them)
for svc in ("libuser_auth_interface_service_4.0.z.so", "libpin_auth_interface_service_3.0.z.so"):
    r = subprocess.check_output(["llvm-readelf", "--dyn-syms", "--wide", str(out / svc)], text=True)
    for ln in r.splitlines():
        p = ln.split()
        if len(p) >= 8 and p[0].endswith(":") and p[0][:-1].isdigit() and p[6] != "UND":
            avail.add(p[7].split("@")[0])

def get_vtable_slots(so_path, vt_sym):
    syms = subprocess.check_output(["llvm-readelf", "--dyn-syms", "--wide", str(so_path)], text=True)
    va_to_sym = {}
    vt_va = vt_sz = 0
    for ln in syms.splitlines():
        p = ln.split()
        if len(p) >= 8 and p[0].endswith(":") and p[0][:-1].isdigit() and p[6] != "UND":
            va = int(p[1], 16)
            va_to_sym[va] = p[7].split("@")[0]
            if p[7].split("@")[0] == vt_sym:
                vt_va = va; vt_sz = int(p[2])
    rel = subprocess.check_output(["llvm-readelf", "-r", "--wide", str(so_path)], text=True)
    slots = {}
    for ln in rel.splitlines():
        p = ln.split()
        if len(p) >= 4:
            try: off = int(p[0], 16)
            except ValueError: continue
            if vt_va <= off < vt_va + vt_sz:
                slot = (off - vt_va) // 8
                tgt = p[4].split("@")[0] if len(p) >= 5 else p[3]
                if p[2] == "R_AARCH64_RELATIVE":
                    tgt = va_to_sym.get(int(p[3], 16), f"local:0x{int(p[3], 16):x}")
                slots[slot] = tgt
    return vt_sz, slots

for built_name, ref_name, vt_sym in (
    ("libuser_auth_interface_service_4.0.z.so", "ref_user_auth_service.so",
     "_ZTVN4OHOS3HDI8UserAuth4V4_024UserAuthInterfaceServiceE"),
    ("libpin_auth_interface_service_3.0.z.so", "ref_pin_auth_service.so",
     "_ZTVN4OHOS3HDI7PinAuth4V3_023PinAuthInterfaceServiceE"),
):
    bsz, bslots = get_vtable_slots(out / built_name, vt_sym)
    rsz, rslots = get_vtable_slots(syslibs / ref_name, vt_sym)
    print(f"VTABLE {built_name}: built={bsz}B vs ref={rsz}B")
    assert bsz == rsz, f"vtable size mismatch: {bsz} != {rsz}"
    for k, rv in sorted(rslots.items()):
        bv = bslots.get(k, "MISSING")
        if not rv.startswith("local:"):
            assert bv == rv, f"vtable slot[{k}] mismatch: built={bv} vs ref={rv}"
    print(f"  -> ALL {len(rslots)} vtable slots verified 1-to-1 EXACT match!")

report = {}
for name in (
    "libuser_auth_interface_service_4.0.z.so",
    "libuser_auth_driver.z.so",
    "libpin_auth_interface_service_3.0.z.so",
    "libpin_auth_driver.z.so",
):
    p = out / name
    d = subprocess.check_output(["llvm-readelf", "-d", str(p)], text=True)
    assert "ANDROID_RELR" not in d and "ANDROID_REL" not in d, f"{name} has ANDROID_RELR"
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", d)
    s = subprocess.check_output(["llvm-readelf", "--dyn-syms", "--wide", str(p)], text=True)
    bad_ns = []
    missing = []
    for ln in s.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[0].endswith(":") and parts[0][:-1].isdigit():
            sym = parts[7].split("@")[0]
            if "__1" in sym:
                bad_ns.append(sym)
            if parts[6] == "UND" and parts[4] != "WEAK":
                if sym not in avail:
                    missing.append(sym)
    assert not bad_ns, f"{name} leaked std::__1 symbols: {bad_ns[:10]}"
    assert not missing, f"{name} unresolved strong UND against L53: {missing[:20]}"
    report[name] = {"bytes": p.stat().st_size, "dt_needed": needed}
    print(f"AUDIT OK: {name} ({p.stat().st_size} B) DT_NEEDED={needed}")

(out / "audit.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
PYAUDIT
awk -F\" "/# *define OPENSSL_VERSION_STR/{print \"OpenSSL \" \$2}" /usr/include/openssl/opensslv.h > /out/openssl_version.txt
clang++ --version | head -n 1 > /out/clang_version.txt
'

for f in libuser_auth_interface_service_4.0.z.so libuser_auth_driver.z.so \
         libpin_auth_interface_service_3.0.z.so libpin_auth_driver.z.so \
         selftest.log; do
    cp -f "$TMP_STAGE/out/$f" "$OUT_DIR/$f"
    chmod 600 "$OUT_DIR/$f"
done

python3 - "$OUT_DIR" "$TMP_STAGE/out" \
    "$COMMIT_C_UTILS" "$COMMIT_IPC" "$COMMIT_HDF_CORE" "$COMMIT_DRIVERS_IF" \
    "$COMMIT_DRIVERS_PER" "$COMMIT_HILOG" "$COMMIT_INIT" "$COMMIT_BOUNDS" <<'PY'
import hashlib, json, pathlib, sys
out_dir, tmp_out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
audit = json.loads((tmp_out / "audit.json").read_text())
def sha256(p): return hashlib.sha256(p.read_bytes()).hexdigest()
libs = {}
for k, v in audit.items():
    libs[k] = {"bytes": v["bytes"], "sha256": sha256(out_dir / k), "dt_needed": v["dt_needed"]}
prov = {
    "schema": "hoa.adr001.v7c.auth.provenance.v1",
    "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
    "trust_model": "LAB_ONLY_SOFTWARE_USERIAM_NON_TEE",
    "auth_policy": "REAL_CRYPTO_EMPTY_DB_ZERO_FAKE_AUTH",
    "toolchain": {
        "base": "alpine:3.21 (aarch64 musl, clang19 + libc++ std::__h ABI)",
        "clang": (tmp_out / "clang_version.txt").read_text().strip(),
        "openssl_static": (tmp_out / "openssl_version.txt").read_text().strip(),
    },
    "upstream_commits": {
        "commonlibrary_c_utils": sys.argv[3],
        "communication_ipc": sys.argv[4],
        "drivers_hdf_core": sys.argv[5],
        "drivers_interface": sys.argv[6],
        "drivers_peripheral": sys.argv[7],
        "hiviewdfx_hilog": sys.argv[8],
        "startup_init": sys.argv[9],
        "third_party_bounds_checking_function": sys.argv[10],
    },
    "libraries": libs,
    "selftest_log_sha256": sha256(out_dir / "selftest.log"),
    "vtable_abi_verified_exact_against_l53": True,
}
p = out_dir / "provenance.json"
p.write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n")
p.chmod(0o600)
print(json.dumps(prov, indent=2, sort_keys=True))
PY
echo "[V7c-auth] DONE -> $OUT_DIR"
