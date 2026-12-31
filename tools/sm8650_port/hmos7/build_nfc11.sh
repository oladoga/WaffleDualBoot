#!/usr/bin/env bash
# Build pure Apache-2.0 OpenHarmony NFC V1.1 HDI Service + HDF Driver
# (`libnfc_interface_service_1.1.z.so`, `libnfc_hdi_driver.z.so`) and diag-only
# RAM probe (`hoa_ohos_nfc_probe`) for HarmonyOS 7.0.0.111 (API 26) in an
# isolated ARM64 Alpine 3.21 container (zero Huawei Cross-DSO CFI, exact
# 296/296/264/176 B vtable match verified against donor HMOS 7).
#
# Outputs to ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - libnfc_interface_service_1.1.z.so
#   - libnfc_hdi_driver.z.so
#   - hoa_ohos_nfc_probe (diag-only RAM probe; NEVER shipped in prod boot.img)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

for req in \
    "$CACHE_DIR/drivers_hdf_core/framework/tools/hdi-gen" \
    "$CACHE_DIR/drivers_interface/nfc/v1_0/INfcInterface.idl" \
    "$CACHE_DIR/drivers_interface/nfc/v1_1/INfcInterface.idl" \
    "$CACHE_DIR/third_party_bounds_checking_function/include" \
    "$SCRIPT_DIR/nfc_hdi_service_v11.cpp" \
    "$SCRIPT_DIR/nfc_hdi_driver_v11.cpp" \
    "$SCRIPT_DIR/ohos_nfc_hdi_probe.cpp"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-nfc11-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SCRIPT_DIR/nfc_hdi_service_v11.cpp" \
      "$SCRIPT_DIR/nfc_hdi_driver_v11.cpp" \
      "$SCRIPT_DIR/ohos_nfc_hdi_probe.cpp" \
      "$TMP_STAGE/hoa_src/"

echo "[HMOS7-nfc11] Extracting HMOS7 runtime link stubs (RO)..."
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
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_host.z.so', 'libhdf_host.z.so'),
    (vnd_img, '/lib64/libnfc_stub_1.0.z.so', 'libnfc_stub_1.0.z.so'),
    (vnd_img, '/lib64/libnfc_stub_1.1.z.so', 'libnfc_stub_1.1.z.so'),
    (sys_img, '/system/lib64/libnfc_proxy_1.0.z.so', 'libnfc_proxy_1.0.z.so'),
    (sys_img, '/system/lib64/libnfc_proxy_1.1.z.so', 'libnfc_proxy_1.1.z.so'),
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

echo "[HMOS7-nfc11] Compiling NFC V1.1 service, driver, and diag probe in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static binutils python3
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/gen_nfc" "$WORK/gen_inc/linux" "$WORK/obj/bounds" "$WORK/obj/hg" "$WORK/obj/nfc" "$WORK/libcpp_ohos"
touch "$WORK/gen_inc/linux/ashmem.h"

sed -E "s/#define _LIBCPP_ABI_NAMESPACE .*/#define _LIBCPP_ABI_NAMESPACE __h/" \
    /usr/include/c++/v1/__config_site > "$WORK/libcpp_ohos/__config_site"

# 1. Build libboundscheck.a
for c in /src/third_party_bounds_checking_function/src/*.c; do
    bn="$(basename "$c" .c)"
    clang -fPIC -O2 -fno-stack-protector -I/src/third_party_bounds_checking_function/include \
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

# 3. Copy drivers_interface/nfc into writable $WORK and run hdi-gen
mkdir -p "$WORK/drivers_interface"
cp -a /src/drivers_interface/nfc "$WORK/drivers_interface/nfc"
"$HDI_GEN" -r ohos.hdi:"$WORK/drivers_interface" \
    -c "$WORK/drivers_interface/nfc/v1_0/NfcTypes.idl" \
    -c "$WORK/drivers_interface/nfc/v1_0/INfcCallback.idl" \
    -c "$WORK/drivers_interface/nfc/v1_0/INfcInterface.idl" \
    -m ipc -l cpp -d "$WORK/gen_nfc"
"$HDI_GEN" -r ohos.hdi:"$WORK/drivers_interface" \
    -c "$WORK/drivers_interface/nfc/v1_1/NfcTypes.idl" \
    -c "$WORK/drivers_interface/nfc/v1_1/INfcInterface.idl" \
    -m ipc -l cpp -d "$WORK/gen_nfc"

ln -s "$WORK/gen_nfc/nfc/v1_0" "$WORK/gen_inc/v1_0"
ln -s "$WORK/gen_nfc/nfc/v1_1" "$WORK/gen_inc/v1_1"

COMMON_INC="\
  -isystem $WORK/libcpp_ohos \
  -I$WORK/gen_inc \
  -I$WORK/gen_nfc \
  -I/hoa_src \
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
  -I/src/hiviewdfx_hilog/interfaces/native/innerkits/include"

CXXFLAGS_BASE="-std=c++17 -stdlib=libc++ -fPIC -O2 -ffunction-sections -fdata-sections -fno-rtti -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -D__MUSL__ -DOHOS_PLATFORM -Wno-unused-parameter -Wno-deprecated-declarations"
LDFLAGS_BASE="-fuse-ld=lld -shared -nostdlib -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--hash-style=both -Wl,-z,max-page-size=4096 -Wl,--exclude-libs,ALL -Wl,--no-undefined -L/syslibs"

# 4. Compile & link libnfc_interface_service_1.1.z.so (zero CFI)
clang++ $CXXFLAGS_BASE $COMMON_INC -c /hoa_src/nfc_hdi_service_v11.cpp -o "$WORK/obj/nfc/service.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libnfc_interface_service_1.1.z.so \
    "$WORK/obj/nfc/service.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libnfc_stub_1.1.z.so -l:libnfc_stub_1.0.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libnfc_interface_service_1.1.z.so
llvm-strip --strip-unneeded /out/libnfc_interface_service_1.1.z.so

# 5. Compile & link libnfc_hdi_driver.z.so (zero CFI)
clang++ $CXXFLAGS_BASE $COMMON_INC -c /hoa_src/nfc_hdi_driver_v11.cpp -o "$WORK/obj/nfc/driver.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libnfc_hdi_driver.z.so \
    "$WORK/obj/nfc/driver.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -L/out -l:libnfc_interface_service_1.1.z.so \
    -l:libnfc_stub_1.1.z.so -l:libnfc_stub_1.0.z.so \
    -l:libhdf_ipc_adapter.z.so -l:libhdf_utils.z.so -l:libhdf_host.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libnfc_hdi_driver.z.so
llvm-strip --strip-unneeded /out/libnfc_hdi_driver.z.so

# 6. Compile & link diag-only hoa_ohos_nfc_probe (links real HMOS7 libnfc_proxy_1.1.z.so)
clang++ $CXXFLAGS_BASE -fPIE $COMMON_INC -c /hoa_src/ohos_nfc_hdi_probe.cpp -o "$WORK/obj/nfc/probe.o"
clang++ -fuse-ld=lld -pie -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--hash-style=both \
    -Wl,-z,max-page-size=4096 -Wl,--no-undefined \
    -Wl,--dynamic-linker=/system/lib/ld-musl-aarch64.so.1 \
    -L/syslibs -nostdlib /usr/lib/Scrt1.o /usr/lib/crti.o \
    "$WORK/obj/nfc/probe.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libnfc_proxy_1.1.z.so -l:libnfc_proxy_1.0.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    /usr/lib/crtn.o \
    -o /out/hoa_ohos_nfc_probe
llvm-strip --strip-unneeded /out/hoa_ohos_nfc_probe

# 7. Automated ABI vtable & zero-CFI audit against donor HMOS 7 sizes
python3 - <<'\''PY'\''
import subprocess

for path in ("/out/libnfc_interface_service_1.1.z.so", "/out/libnfc_hdi_driver.z.so", "/out/hoa_ohos_nfc_probe"):
    syms = subprocess.check_output(["readelf", "-sW", path], text=True)
    assert "__cfi_slowpath" not in syms and "__cfi_check" not in syms, f"CFI leak in {path}"

svc = subprocess.check_output(["readelf", "-sW", "/out/libnfc_interface_service_1.1.z.so"], text=True)
expected = {
    "_ZTVN4OHOS3HDI3Nfc4V1_17NfcImplE": 296,
    "_ZTCN4OHOS3HDI3Nfc4V1_17NfcImplE0_NS2_13INfcInterfaceE": 296,
    "_ZTCN4OHOS3HDI3Nfc4V1_17NfcImplE0_NS1_4V1_013INfcInterfaceE": 264,
    "_ZTCN4OHOS3HDI3Nfc4V1_17NfcImplE0_NS0_7HdiBaseE": 176,
}
found = {}
for line in svc.splitlines():
    p = line.split()
    if len(p) >= 8 and p[0].endswith(":") and p[0][:-1].isdigit():
        if p[7] in expected:
            found[p[7]] = int(p[2], 0)
assert found == expected, f"Vtable ABI mismatch!\n  got:      {found}\n  expected: {expected}"
assert "NfcInterfaceImplGetInstance" in svc, "Missing NfcInterfaceImplGetInstance"
drv = subprocess.check_output(["readelf", "-sW", "/out/libnfc_hdi_driver.z.so"], text=True)
assert "driverDesc" in drv, "Missing driverDesc"
print("HMOS7_NFC11_ABI_AND_ZERO_CFI_AUDIT_PASS", found)
PY
'

cp -f "$TMP_STAGE/out/libnfc_interface_service_1.1.z.so" "$LAB_DIR/libnfc_interface_service_1.1.z.so"
cp -f "$TMP_STAGE/out/libnfc_hdi_driver.z.so" "$LAB_DIR/libnfc_hdi_driver.z.so"
cp -f "$TMP_STAGE/out/hoa_ohos_nfc_probe" "$LAB_DIR/hoa_ohos_nfc_probe"
chmod 0644 "$LAB_DIR/libnfc_interface_service_1.1.z.so" "$LAB_DIR/libnfc_hdi_driver.z.so"
chmod 0755 "$LAB_DIR/hoa_ohos_nfc_probe"
shasum -a 256 "$LAB_DIR/libnfc_interface_service_1.1.z.so" "$LAB_DIR/libnfc_hdi_driver.z.so" "$LAB_DIR/hoa_ohos_nfc_probe"
