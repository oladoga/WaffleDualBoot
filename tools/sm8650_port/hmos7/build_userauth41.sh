#!/usr/bin/env bash
# Build pure-software Apache-2.0 OpenHarmony UserAuth V4.1 HDI Service + Driver
# for HarmonyOS 7.0.0.111 (API 26) in an isolated ARM64 Alpine 3.21 container.
# Outputs to ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - libuser_auth_interface_service_4.1.z.so
#   - libuser_auth_driver.z.so
set -euo pipefail

LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

COMMIT_C_UTILS="ca8f23ab4f417ee96113cf8f8d9361c8023dbe99"
COMMIT_IPC="aa4cde3ae634c4ddb030fcfd39a9e964e33a684c"
COMMIT_HDF_CORE="9bb86f79c7e5b9939679cb0164e97a517800360b"
COMMIT_HILOG="e9464123fe3ac541aaf44df825f08cdfa365182e"
COMMIT_INIT="d6b79e48ac1313d1737dd878b53311aa629bc81dc"
COMMIT_BOUNDS="61baa7a3eb9347efca58397d1d0504faa96d79f0"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

fetch_sparse() {
    local repo="$1" branch="$2" commit="$3" paths="$4"
    local dst="$CACHE_DIR/$repo"
    if [ ! -d "$dst/.git" ]; then
        git clone --depth 1 --filter=blob:none --sparse --branch "$branch" \
            "https://github.com/openharmony/${repo}.git" "$dst"
        # shellcheck disable=SC2086
        git -C "$dst" sparse-checkout set $paths
    fi
    if [ -n "$commit" ] && [ "$(git -C "$dst" rev-parse HEAD)" != "$commit" ]; then
        git -C "$dst" fetch --depth 1 origin "$commit" || true
        git -C "$dst" checkout -q "$commit" || true
    fi
    # shellcheck disable=SC2086
    git -C "$dst" sparse-checkout set $paths
}

echo "[HMOS7-auth41] Fetching OpenHarmony headers..."
fetch_sparse commonlibrary_c_utils OpenHarmony-6.0-Release "$COMMIT_C_UTILS" "base/include"
fetch_sparse communication_ipc OpenHarmony-6.0-Release "$COMMIT_IPC" "interfaces/innerkits/ipc_core/include"
fetch_sparse drivers_hdf_core OpenHarmony-6.0-Release "$COMMIT_HDF_CORE" "framework/include adapter/uhdf2/include interfaces/inner_api framework/tools/hdi-gen"
fetch_sparse hiviewdfx_hilog OpenHarmony-6.0-Release "$COMMIT_HILOG" "interfaces/native/innerkits/include"
fetch_sparse startup_init OpenHarmony-6.0-Release "" "interfaces/innerkits/include/syspara"
fetch_sparse third_party_bounds_checking_function OpenHarmony-6.0-Release "$COMMIT_BOUNDS" "include src"

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-ua41-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/out"

echo "[HMOS7-auth41] Extracting HMOS7 runtime link stubs (RO)..."
python3 - "$H7_DIR" "$TMP_STAGE/syslibs" <<'PY'
import subprocess, sys
from pathlib import Path
h7, out_d = Path(sys.argv[1]), Path(sys.argv[2])
sys_img = str(h7 / 'system.img')
vnd_img = str(h7 / 'vendor.img')

def dump_follow(img, path, dst):
    cur = path
    for _ in range(5):
        info = subprocess.check_output(['dump.erofs', '--path=' + cur, img], text=True)
        if 'symlink file' in info:
            tgt = subprocess.check_output(['dump.erofs', '--cat', '--path=' + cur, img], text=True).strip()
            if tgt.startswith('/'):
                cur = tgt
            else:
                cur = str((Path(cur).parent / tgt).resolve())
                # PurePosixPath normalization without local fs
                import posixpath
                cur = posixpath.normpath(posixpath.join(posixpath.dirname(path), tgt))
        else:
            break
    data = subprocess.check_output(['dump.erofs', '--cat', '--path=' + cur, img])
    assert data[:4] == b'\x7fELF', f'not ELF: {path} -> {cur}'
    (out_d / dst).write_bytes(data)

libs = [
    (sys_img, '/system/lib/ld-musl-aarch64.so.1', 'libc.so'),
    (sys_img, '/system/lib64/libc++.so', 'libc++.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libutils.z.so', 'libutils.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_ipc_adapter.z.so', 'libhdf_ipc_adapter.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_utils.z.so', 'libhdf_utils.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdi.z.so', 'libhdi.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libipc_single.z.so', 'libipc_single.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhilog.so', 'libhilog.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libbegetutil.z.so', 'libbegetutil.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_host.z.so', 'libhdf_host.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libcrypto_openssl.z.so', 'libcrypto_openssl.z.so'),
    (vnd_img, '/lib64/libuser_auth_stub_4.0.z.so', 'libuser_auth_stub_4.0.z.so'),
    (vnd_img, '/lib64/libuser_auth_stub_4.1.z.so', 'libuser_auth_stub_4.1.z.so'),
]
for img, src, dst in libs:
    try:
        dump_follow(img, src, dst)
    except Exception:
        for alt_img, alt_dir in (
            (sys_img, '/system/lib64/chipset-pub-sdk/'),
            (sys_img, '/system/lib64/chipset-sdk/'),
            (sys_img, '/system/lib64/chipset-sdk-sp/'),
            (sys_img, '/system/lib64/'),
            (vnd_img, '/lib64/chipsetsdk/'),
            (vnd_img, '/lib64/'),
        ):
            try:
                dump_follow(alt_img, alt_dir + dst, dst)
                break
            except Exception:
                pass
        else:
            raise
    print(f'  extracted {dst} ({(out_d / dst).stat().st_size} B)')
PY

echo "[HMOS7-auth41] Compiling UserAuth V4.1 service + driver in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static openssl-dev openssl-libs-static make python3 binutils
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/hdi_gen" "$WORK/gen_ua" "$WORK/obj" "$WORK/libcpp_ohos"

sed -E "s/#define _LIBCPP_ABI_NAMESPACE .*/#define _LIBCPP_ABI_NAMESPACE __h/" \
    /usr/include/c++/v1/__config_site > "$WORK/libcpp_ohos/__config_site"

# Build libboundscheck.a
mkdir -p "$WORK/obj/bounds"
for c in /src/third_party_bounds_checking_function/src/*.c; do
    bn="$(basename "$c" .c)"
    clang -fPIC -O2 -fno-stack-protector -I/src/third_party_bounds_checking_function/include \
        -c "$c" -o "$WORK/obj/bounds/${bn}.o"
done
llvm-ar rcs "$WORK/libboundscheck.a" "$WORK/obj/bounds/"*.o

# Build hdi-gen
HG=/src/drivers_hdf_core/framework/tools/hdi-gen
mkdir -p "$WORK/obj/hg"
find "$HG" -name "*.cpp" ! -path "*/test/*" | sort > "$WORK/hg_srcs.txt"
cat "$WORK/hg_srcs.txt" | xargs -P "$(nproc)" -I{} sh -c \
    "bn=\$(echo \"\$1\" | tr / _); clang++ -std=c++17 -stdlib=libc++ -fsigned-char -O2 -Wno-unused-parameter -I\"$HG\" -I/src/third_party_bounds_checking_function/include -c \"\$1\" -o \"$WORK/obj/hg/\${bn}.o\"" -- {}
HDI_GEN="$WORK/hdi-gen"
clang++ -stdlib=libc++ -O2 "$WORK/obj/hg/"*.o "$WORK/libboundscheck.a" -o "$HDI_GEN"

# Generate V4.0 + V4.1 user_auth C++ HDI headers from official IDLs
cp -a /src/drivers_interface "$WORK/drivers_interface"
mkdir -p "$WORK/gen_inc/linux"
touch "$WORK/gen_inc/linux/ashmem.h"
"$HDI_GEN" -r ohos.hdi:"$WORK/drivers_interface" \
    -c "$WORK/drivers_interface/user_auth/v4_0/UserAuthTypes.idl" \
    -c "$WORK/drivers_interface/user_auth/v4_0/IMessageCallback.idl" \
    -c "$WORK/drivers_interface/user_auth/v4_0/IUserAuthInterface.idl" \
    -c "$WORK/drivers_interface/user_auth/v4_1/UserAuthTypes.idl" \
    -c "$WORK/drivers_interface/user_auth/v4_1/IUserAuthInterface.idl" \
    -m ipc -l cpp -d "$WORK/gen_ua"

ln -s "$WORK/gen_ua/user_auth/v4_0" "$WORK/gen_inc/v4_0"
ln -s "$WORK/gen_ua/user_auth/v4_1" "$WORK/gen_inc/v4_1"

COMMON_INC="\
  -isystem $WORK/libcpp_ohos \
  -I$WORK/gen_inc \
  -I$WORK/gen_ua \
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
LDFLAGS_BASE="-fuse-ld=lld -shared -nostdlib -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--hash-style=both -Wl,-z,max-page-size=4096 -Wl,--exclude-libs,ALL -Wl,--no-undefined -L/syslibs"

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
for c in $(find "$UA/hdi_service" -name "*.c" | sort); do
    bn="$(echo "$c" | tr "/" "_")"
    clang $CFLAGS_BASE $COMMON_INC $UA_INC -c "$c" -o "$WORK/obj/ua/${bn}.o"
done
for rel in hal_sdk/useriam_common.cpp service/user_auth_interface_service.cpp; do
    bn="$(echo "$rel" | tr "/" "_")"
    clang++ $CXXFLAGS_BASE $COMMON_INC $UA_INC -c "$UA/hdi_service/$rel" -o "$WORK/obj/ua/${bn}.o"
done

clang++ $LDFLAGS_BASE -Wl,-soname,libuser_auth_interface_service_4.1.z.so \
    "$WORK/obj/ua/"*.o "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libcrypto_openssl.z.so \
    -l:libuser_auth_stub_4.0.z.so -l:libuser_auth_stub_4.1.z.so \
    -l:libutils.z.so -l:libhdf_utils.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libuser_auth_interface_service_4.1.z.so
llvm-strip --strip-unneeded /out/libuser_auth_interface_service_4.1.z.so

mkdir -p "$WORK/obj/ua_drv"
clang++ $CXXFLAGS_BASE $COMMON_INC $UA_INC \
    -c "$UA/hdi_service/service/user_auth_interface_driver.cpp" -o "$WORK/obj/ua_drv/driver.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libuser_auth_driver.z.so \
    "$WORK/obj/ua_drv/driver.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -L/out -l:libuser_auth_interface_service_4.1.z.so \
    -l:libuser_auth_stub_4.0.z.so -l:libuser_auth_stub_4.1.z.so \
    -l:libutils.z.so -l:libhdf_host.z.so -l:libhdf_ipc_adapter.z.so \
    -l:libhdf_utils.z.so -l:libhdi.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libuser_auth_driver.z.so
llvm-strip --strip-unneeded /out/libuser_auth_driver.z.so

ls -lh /out/
readelf -d /out/libuser_auth_interface_service_4.1.z.so | grep -E "NEEDED|SONAME|RELR|VERNEED" || true
readelf -d /out/libuser_auth_driver.z.so | grep -E "NEEDED|SONAME|RELR|VERNEED" || true
'

cp -f "$TMP_STAGE/out/libuser_auth_interface_service_4.1.z.so" "$LAB_DIR/libuser_auth_interface_service_4.1.z.so"
cp -f "$TMP_STAGE/out/libuser_auth_driver.z.so" "$LAB_DIR/libuser_auth_driver.z.so"
chmod 644 "$LAB_DIR/libuser_auth_interface_service_4.1.z.so" "$LAB_DIR/libuser_auth_driver.z.so"
ls -lh "$LAB_DIR/libuser_auth_interface_service_4.1.z.so" "$LAB_DIR/libuser_auth_driver.z.so"
