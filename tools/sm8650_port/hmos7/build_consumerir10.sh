#!/usr/bin/env bash
# Build pure Apache-2.0 OpenHarmony ConsumerIR V1.0 HDI Service
# (`libconsumer_ir_service_1.0.z.so`) and diag-only RAM probe (`hoa_ohos_ir_probe`)
# for HarmonyOS 7.0.0.111 (API 26) on OnePlus 12 (`/dev/oplus_consumer_ir`) in
# an isolated ARM64 Alpine 3.21 container.
#
# Note: HMOS 7 stock `libconsumerir_stub_1.0.z.so` and `libconsumerir_driver.z.so`
# are BOTH verified zero-CFI (`cfi=0`), so replacing `libconsumer_ir_service_1.0.z.so`
# cleanly wires OnePlus 12's hardware IR blaster into `consumerir_host`!
#
# Outputs to ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - libconsumer_ir_service_1.0.z.so
#   - hoa_ohos_ir_probe (diag-only RAM probe; NEVER shipped in prod boot.img)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

for req in \
    "$CACHE_DIR/drivers_hdf_core/framework/tools/hdi-gen" \
    "$CACHE_DIR/third_party_bounds_checking_function/include" \
    "$SCRIPT_DIR/consumerir_hdi_service_v10.cpp" \
    "$SCRIPT_DIR/ohos_ir_hdi_probe.cpp"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-ir10-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SCRIPT_DIR/consumerir_hdi_service_v10.cpp" \
      "$SCRIPT_DIR/ohos_ir_hdi_probe.cpp" \
      "$TMP_STAGE/hoa_src/"

echo "[HMOS7-ir10] Extracting HMOS7 runtime link stubs (RO)..."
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
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdi.z.so', 'libhdi.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdi_base.z.so', 'libhdi_base.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libipc_single.z.so', 'libipc_single.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhilog.so', 'libhilog.so'),
    (vnd_img, '/lib64/libconsumerir_stub_1.0.z.so', 'libconsumerir_stub_1.0.z.so'),
    (sys_img, '/system/lib64/libconsumerir_proxy_1.0.z.so', 'libconsumerir_proxy_1.0.z.so'),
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

echo "[HMOS7-ir10] Compiling ConsumerIR V1.0 service and diag probe in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static binutils python3
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/idl/consumerir/v1_0" "$WORK/gen_ir" "$WORK/gen_inc/linux" \
         "$WORK/obj/bounds" "$WORK/obj/hg" "$WORK/obj/ir" "$WORK/libcpp_ohos"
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

# 3. Synthesize exact ConsumerIr V1.0 IDLs (verified against libconsumerir_stub_1.0.z.so)
cat > "$WORK/idl/consumerir/v1_0/ConsumerIrTypes.idl" <<'\''EOF'\''
package ohos.hdi.consumerir.v1_0;
struct ConsumerIrFreqRange {
    int min;
    int max;
};
EOF
cat > "$WORK/idl/consumerir/v1_0/ConsumerIr.idl" <<'\''EOF'\''
package ohos.hdi.consumerir.v1_0;
import ohos.hdi.consumerir.v1_0.ConsumerIrTypes;
interface ConsumerIr {
    Transmit([in] int carrierFreq, [in] int[] pattern, [out] boolean result);
    GetCarrierFreqs([out] boolean hasIrEmitter, [out] struct ConsumerIrFreqRange[] ranges);
}
EOF

"$HDI_GEN" -r ohos.hdi:"$WORK/idl" \
    -c "$WORK/idl/consumerir/v1_0/ConsumerIrTypes.idl" \
    -c "$WORK/idl/consumerir/v1_0/ConsumerIr.idl" \
    -m ipc -l cpp -d "$WORK/gen_ir"
ln -s "$WORK/gen_ir/consumerir/v1_0" "$WORK/gen_inc/v1_0"

COMMON_INC="\
  -isystem $WORK/libcpp_ohos \
  -I$WORK/gen_inc \
  -I$WORK/gen_ir \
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

# 4. Compile & link libconsumer_ir_service_1.0.z.so (zero CFI)
clang++ $CXXFLAGS_BASE $COMMON_INC -c /hoa_src/consumerir_hdi_service_v10.cpp -o "$WORK/obj/ir/service.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libconsumer_ir_service_1.0.z.so \
    "$WORK/obj/ir/service.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libconsumerir_stub_1.0.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libconsumer_ir_service_1.0.z.so
llvm-strip --strip-unneeded /out/libconsumer_ir_service_1.0.z.so

# 5. Compile & link diag-only hoa_ohos_ir_probe (links real HMOS7 libconsumerir_proxy_1.0.z.so)
clang++ $CXXFLAGS_BASE -fPIE $COMMON_INC -c /hoa_src/ohos_ir_hdi_probe.cpp -o "$WORK/obj/ir/probe.o"
clang++ -fuse-ld=lld -pie -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--hash-style=both \
    -Wl,-z,max-page-size=4096 -Wl,--no-undefined \
    -Wl,--dynamic-linker=/system/lib/ld-musl-aarch64.so.1 \
    -L/syslibs -nostdlib /usr/lib/Scrt1.o /usr/lib/crti.o \
    "$WORK/obj/ir/probe.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libconsumerir_proxy_1.0.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    /usr/lib/crtn.o \
    -o /out/hoa_ohos_ir_probe
llvm-strip --strip-unneeded /out/hoa_ohos_ir_probe

# 6. Automated ABI vtable & zero-CFI audit against donor HMOS 7 sizes
python3 - <<'\''PY'\''
import subprocess
for path in ("/out/libconsumer_ir_service_1.0.z.so", "/out/hoa_ohos_ir_probe"):
    syms = subprocess.check_output(["readelf", "-sW", path], text=True)
    assert "__cfi_slowpath" not in syms and "__cfi_check" not in syms, f"CFI leak in {path}"

svc = subprocess.check_output(["readelf", "-sW", "/out/libconsumer_ir_service_1.0.z.so"], text=True)
expected = {
    "_ZTVN4OHOS3HDI10Consumerir4V1_017ConsumerIrServiceE": 216,
    "_ZTCN4OHOS3HDI10Consumerir4V1_017ConsumerIrServiceE0_NS2_10ConsumerIrE": 216,
    "_ZTCN4OHOS3HDI10Consumerir4V1_017ConsumerIrServiceE0_NS0_7HdiBaseE": 176,
}
found = {}
for line in svc.splitlines():
    p = line.split()
    if len(p) >= 8 and p[0].endswith(":") and p[0][:-1].isdigit():
        if p[7] in expected:
            found[p[7]] = int(p[2], 0)
assert found == expected, f"Vtable ABI mismatch!\n  got:      {found}\n  expected: {expected}"
assert "ConsumerIrImplGetInstance" in svc, "Missing ConsumerIrImplGetInstance"
print("HMOS7_CONSUMERIR10_ABI_AND_ZERO_CFI_AUDIT_PASS", found)
PY
'

cp -f "$TMP_STAGE/out/libconsumer_ir_service_1.0.z.so" "$LAB_DIR/libconsumer_ir_service_1.0.z.so"
cp -f "$TMP_STAGE/out/hoa_ohos_ir_probe" "$LAB_DIR/hoa_ohos_ir_probe"
chmod 0644 "$LAB_DIR/libconsumer_ir_service_1.0.z.so"
chmod 0755 "$LAB_DIR/hoa_ohos_ir_probe"
shasum -a 256 "$LAB_DIR/libconsumer_ir_service_1.0.z.so" "$LAB_DIR/hoa_ohos_ir_probe" | sed "s|$LAB_DIR/||"
