#!/usr/bin/env bash
# Build pure-software Apache-2.0 OpenHarmony PinAuth V3.0 HDI Service + HDF Driver
# (`libpin_auth_interface_service_3.0.z.so`, `libpin_auth_driver.z.so`) and diag-only
# RAM probe (`hoa_ohos_pin_auth_probe`) for HarmonyOS 7.0.0.111 (API 26) in an
# isolated ARM64 Alpine 3.21 container.
#
# Replaces legacy HMOS 6 chip_prod pin_auth binaries with native HMOS 7 zero-CFI
# implementations matching HMOS 7 `libpin_auth_stub_3.0.z.so` and `UserAuth V4.1`
# (exact 208/208/176 B vtable sizes verified against HMOS 7 donor).
#
# Outputs to ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - libpin_auth_interface_service_3.0.z.so
#   - libpin_auth_driver.z.so
#   - hoa_ohos_pin_auth_probe (diag-only RAM probe; NEVER shipped in prod boot.img)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

for req in \
    "$CACHE_DIR/drivers_hdf_core/framework/tools/hdi-gen" \
    "$CACHE_DIR/drivers_interface/pin_auth/v3_0/IPinAuthInterface.idl" \
    "$CACHE_DIR/drivers_peripheral/pin_auth/hdi_service/service/src/pin_auth_interface_service.cpp" \
    "$CACHE_DIR/third_party_bounds_checking_function/include" \
    "$SCRIPT_DIR/ohos_pin_auth_hdi_probe.cpp"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-pinauth30-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SCRIPT_DIR/ohos_pin_auth_hdi_probe.cpp" "$TMP_STAGE/hoa_src/"

echo "[HMOS7-pinauth30] Extracting HMOS7 runtime link stubs (RO)..."
python3 -B - "$H7_DIR" "$TMP_STAGE/syslibs" <<'PY'
import pathlib, posixpath, stat, sys
sys.path.insert(0, str(pathlib.Path.cwd() / 'tools'))
from vm_lab.erofs import ErofsImage

h7, out_d = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
sys_img = ErofsImage(h7 / 'system.img')
vnd_img = ErofsImage(h7 / 'vendor.img')

def read_follow(img, path):
    cur = path
    for _ in range(6):
        ino = img.lookup(cur)
        if stat.S_ISLNK(ino.mode):
            tgt = img.read_file(cur).decode('utf-8').strip()
            cur = tgt if tgt.startswith('/') else posixpath.normpath(posixpath.join(posixpath.dirname(cur), tgt))
        else:
            break
    data = img.read_file(cur)
    assert data[:4] == b'\x7fELF', f'not ELF: {path} -> {cur}'
    return data

libs = [
    (sys_img, '/system/lib/ld-musl-aarch64.so.1', 'libc.so'),
    (sys_img, '/system/lib64/libc++.so', 'libc++.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libutils.z.so', 'libutils.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_ipc_adapter.z.so', 'libhdf_ipc_adapter.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_utils.z.so', 'libhdf_utils.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdi.z.so', 'libhdi.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdi_base.z.so', 'libhdi_base.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libipc_single.z.so', 'libipc_single.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhilog.so', 'libhilog.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libbegetutil.z.so', 'libbegetutil.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_host.z.so', 'libhdf_host.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libcrypto_openssl.z.so', 'libcrypto_openssl.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libsec_shared.z.so', 'libsec_shared.z.so'),
    (vnd_img, '/lib64/libpin_auth_stub_3.0.z.so', 'libpin_auth_stub_3.0.z.so'),
    (sys_img, '/system/lib64/libpin_auth_proxy_3.0.z.so', 'libpin_auth_proxy_3.0.z.so'),
]
for img, src, dst in libs:
    try:
        blob = read_follow(img, src)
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
                blob = read_follow(alt_img, alt_dir + dst)
                break
            except Exception:
                pass
        else:
            raise
    (out_d / dst).write_bytes(blob)
    print(f'  extracted {dst} ({len(blob)} B)')
PY

echo "[HMOS7-pinauth30] Compiling zero-CFI PinAuth V3.0 service, driver, and diag probe in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static openssl-dev binutils python3
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/gen_pa" "$WORK/gen_inc/linux" "$WORK/obj/bounds" "$WORK/obj/hg" "$WORK/obj/pa" "$WORK/obj/drv" "$WORK/obj/probe" "$WORK/libcpp_ohos"
touch "$WORK/gen_inc/linux/ashmem.h"

sed -E "s/#define _LIBCPP_ABI_NAMESPACE .*/#define _LIBCPP_ABI_NAMESPACE __h/" \
    /usr/include/c++/v1/__config_site > "$WORK/libcpp_ohos/__config_site"

# 1. Build libboundscheck.a
for c in /src/third_party_bounds_checking_function/src/*.c; do
    bn="$(basename "$c" .c)"
    clang -fPIC -O2 -fno-stack-protector -ffile-prefix-map=/src=ohos \
        -I/src/third_party_bounds_checking_function/include \
        -c "$c" -o "$WORK/obj/bounds/${bn}.o"
done
llvm-ar rcs "$WORK/libboundscheck.a" "$WORK/obj/bounds/"*.o

# 2. Build hdi-gen
HG=/src/drivers_hdf_core/framework/tools/hdi-gen
find "$HG" -name "*.cpp" ! -path "*/test/*" | sort > "$WORK/hg_srcs.txt"
cat "$WORK/hg_srcs.txt" | xargs -P "$(nproc)" -I{} sh -c \
    "bn=\$(echo \"\$1\" | tr / _); clang++ -std=c++17 -stdlib=libc++ -fsigned-char -O2 -Wno-unused-parameter -I\"$HG\" -I/src/third_party_bounds_checking_function/include -c \"\$1\" -o \"$WORK/obj/hg/\${bn}.o\"" -- {}
HDI_GEN="$WORK/hdi-gen"
clang++ -stdlib=libc++ -O2 "$WORK/obj/hg/"*.o "$WORK/libboundscheck.a" -o "$HDI_GEN"

# 3. Copy drivers_interface/pin_auth into writable $WORK and run hdi-gen for V3.0
mkdir -p "$WORK/drivers_interface"
cp -a /src/drivers_interface/pin_auth "$WORK/drivers_interface/pin_auth"
"$HDI_GEN" -r ohos.hdi:"$WORK/drivers_interface" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/PinAuthTypes.idl" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/IExecutorCallback.idl" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/IAllInOneExecutor.idl" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/ICollector.idl" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/IVerifier.idl" \
    -c "$WORK/drivers_interface/pin_auth/v3_0/IPinAuthInterface.idl" \
    -m ipc -l cpp -d "$WORK/gen_pa"

ln -s "$WORK/gen_pa/pin_auth/v3_0" "$WORK/gen_inc/v3_0"

PA=/src/drivers_peripheral/pin_auth
COMMON_INC="\
  -isystem $WORK/libcpp_ohos \
  -I$WORK/gen_inc \
  -I$WORK/gen_pa \
  -I$PA/hdi_service/service/inc \
  -I$PA/hdi_service/adaptor/inc \
  -I$PA/hdi_service/common/inc \
  -I$PA/hdi_service/database/inc \
  -I$PA/hdi_service/main/inc \
  -I$PA/common/logs \
  -I$PA/common/utils \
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

CFLAGS_BASE="-fPIC -O2 -ffunction-sections -fdata-sections -fno-stack-protector -ffile-prefix-map=/src=ohos -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -D__MUSL__ -DOHOS_PLATFORM -Wno-unused-parameter -Wno-deprecated-declarations"
CXXFLAGS_BASE="-std=c++17 -stdlib=libc++ -fPIC -O2 -ffunction-sections -fdata-sections -fno-rtti -fno-stack-protector -ffile-prefix-map=/src=ohos -ffile-prefix-map=/hoa_src=hoa -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -D__MUSL__ -DOHOS_PLATFORM -Wno-unused-parameter -Wno-deprecated-declarations -Wno-c++11-narrowing"
LDFLAGS_BASE="-fuse-ld=lld -shared -nostdlib -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--hash-style=both -Wl,-z,max-page-size=4096 -Wl,--exclude-libs,ALL -Wl,--no-undefined -L/syslibs"

# 4. Compile & link libpin_auth_interface_service_3.0.z.so (zero CFI)
for c in \
    adaptor/src/adaptor_algorithm.c \
    adaptor/src/adaptor_file.c \
    adaptor/src/adaptor_memory.c \
    adaptor/src/adaptor_time.c \
    adaptor/src/buffer.c \
    adaptor/src/file_operator.c \
    common/src/attribute.c \
    common/src/c_array.c \
    database/src/pin_db.c \
    database/src/pin_db_ops.c \
    database/src/pin_db_ops_base.c \
    database/src/pin_db_ops_v0.c \
    database/src/pin_db_ops_v1.c \
    main/src/all_in_one_func.c \
    main/src/collector_func.c \
    main/src/executor_func_common.c \
    main/src/verifier_func.c; do
    bn="$(echo "$c" | tr "/" "_")"
    clang $CFLAGS_BASE $COMMON_INC -c "$PA/hdi_service/$c" -o "$WORK/obj/pa/${bn}.o"
done

for cpp in \
    main/src/pin_auth.cpp \
    service/src/all_in_one_impl.cpp \
    service/src/collector_impl.cpp \
    service/src/executor_impl_common.cpp \
    service/src/pin_auth_interface_service.cpp \
    service/src/verifier_impl.cpp; do
    bn="$(echo "$cpp" | tr "/" "_")"
    clang++ $CXXFLAGS_BASE $COMMON_INC -c "$PA/hdi_service/$cpp" -o "$WORK/obj/pa/${bn}.o"
done

clang++ $LDFLAGS_BASE -Wl,-soname,libpin_auth_interface_service_3.0.z.so \
    "$WORK/obj/pa/"*.o "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libcrypto_openssl.z.so -l:libpin_auth_stub_3.0.z.so \
    -l:libutils.z.so -l:libhdf_utils.z.so -l:libhilog.so -l:libbegetutil.z.so -l:libipc_single.z.so \
    -l:libsec_shared.z.so -l:libc++.so -l:libc.so \
    -o /out/libpin_auth_interface_service_3.0.z.so
llvm-strip --strip-unneeded /out/libpin_auth_interface_service_3.0.z.so

# 5. Compile & link libpin_auth_driver.z.so (zero CFI)
clang++ $CXXFLAGS_BASE $COMMON_INC \
    -c "$PA/hdi_service/service/src/pin_auth_interface_driver.cpp" -o "$WORK/obj/drv/driver.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libpin_auth_driver.z.so \
    "$WORK/obj/drv/driver.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -L/out -l:libpin_auth_interface_service_3.0.z.so \
    -l:libpin_auth_stub_3.0.z.so \
    -l:libhdf_host.z.so -l:libhdf_ipc_adapter.z.so -l:libhdf_utils.z.so -l:libhdi.z.so \
    -l:libutils.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libpin_auth_driver.z.so
llvm-strip --strip-unneeded /out/libpin_auth_driver.z.so

# 6. Compile & link diag-only hoa_ohos_pin_auth_probe (links real HMOS7 libpin_auth_proxy_3.0.z.so)
clang++ $CXXFLAGS_BASE -fPIE $COMMON_INC -c /hoa_src/ohos_pin_auth_hdi_probe.cpp -o "$WORK/obj/probe/probe.o"
clang++ -fuse-ld=lld -pie -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--hash-style=both \
    -Wl,-z,max-page-size=4096 -Wl,--no-undefined \
    -Wl,--dynamic-linker=/system/lib/ld-musl-aarch64.so.1 \
    -L/syslibs -nostdlib /usr/lib/Scrt1.o /usr/lib/crti.o \
    "$WORK/obj/probe/probe.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libpin_auth_proxy_3.0.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    /usr/lib/crtn.o \
    -o /out/hoa_ohos_pin_auth_probe
llvm-strip --strip-unneeded /out/hoa_ohos_pin_auth_probe

# 7. Automated ABI vtable & zero-CFI audit against donor HMOS 7 sizes (208/208/176 B)
python3 - <<'\''PY'\''
import pathlib, subprocess

for p in ("/out/libpin_auth_interface_service_3.0.z.so", "/out/libpin_auth_driver.z.so", "/out/hoa_ohos_pin_auth_probe"):
    blob = pathlib.Path(p).read_bytes()
    assert blob[:4] == b"\x7fELF" and blob[4] == 2 and blob[18] == 183, f"not aarch64 ELF: {p}"
    assert not any(w in blob for w in (b"/Users/", b"/home/", b"/tmp/")), f"path leak in {p}"
    dyn = subprocess.check_output(["readelf", "-dW", p], text=True)
    assert "RELR" not in dyn, f"musl-incompatible RELR in {p}:\n{dyn}"
    if "VERNEED" in dyn:
        allowed_ver = set(p2.name for p2 in pathlib.Path("/syslibs").iterdir())
        ver = subprocess.check_output(["readelf", "-VW", p], text=True)
        for ln in ver.splitlines():
            if "File:" in ln:
                fname = ln.split("File:", 1)[1].split()[0]
                assert fname in allowed_ver, f"unexpected VERNEED file in {p}: {ln}"
    syms = subprocess.check_output(["readelf", "--dyn-syms", "-W", p], text=True)
    for bad in ("__cfi_slowpath", "__cfi_check", "__cfi_fail_report", "__ubsan_handle"):
        assert bad not in syms, f"CFI/UBSan leak ({bad}) in {p}"

svc = subprocess.check_output(["readelf", "-sW", "/out/libpin_auth_interface_service_3.0.z.so"], text=True)
expected = {
    "_ZTVN4OHOS3HDI7PinAuth4V3_023PinAuthInterfaceServiceE": 208,
    "_ZTCN4OHOS3HDI7PinAuth4V3_023PinAuthInterfaceServiceE0_NS2_17IPinAuthInterfaceE": 208,
    "_ZTCN4OHOS3HDI7PinAuth4V3_023PinAuthInterfaceServiceE0_NS0_7HdiBaseE": 176,
}
found = {}
for ln in svc.splitlines():
    parts = ln.split()
    if len(parts) >= 8 and parts[0].endswith(":") and parts[0][:-1].isdigit():
        if parts[7] in expected:
            found[parts[7]] = int(parts[2], 0)
assert found == expected, f"PinAuth V3.0 vtable ABI mismatch!\n  got:      {found}\n  expected: {expected}"
assert "PinAuthInterfaceImplGetInstance" in svc, "Missing PinAuthInterfaceImplGetInstance"
drv = subprocess.check_output(["readelf", "--dyn-syms", "-W", "/out/libpin_auth_driver.z.so"], text=True)
assert "driverDesc" in drv, "Missing driverDesc in libpin_auth_driver.z.so"
print("HMOS7_PINAUTH30_ABI_AND_ZERO_CFI_AUDIT_PASS", found)
PY
'

cp -f "$TMP_STAGE/out/libpin_auth_interface_service_3.0.z.so" "$LAB_DIR/libpin_auth_interface_service_3.0.z.so"
cp -f "$TMP_STAGE/out/libpin_auth_driver.z.so" "$LAB_DIR/libpin_auth_driver.z.so"
cp -f "$TMP_STAGE/out/hoa_ohos_pin_auth_probe" "$LAB_DIR/hoa_ohos_pin_auth_probe"
chmod 0644 "$LAB_DIR/libpin_auth_interface_service_3.0.z.so" "$LAB_DIR/libpin_auth_driver.z.so"
chmod 0755 "$LAB_DIR/hoa_ohos_pin_auth_probe"
shasum -a 256 "$LAB_DIR/libpin_auth_interface_service_3.0.z.so" "$LAB_DIR/libpin_auth_driver.z.so" "$LAB_DIR/hoa_ohos_pin_auth_probe"
