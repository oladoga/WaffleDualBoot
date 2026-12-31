#!/usr/bin/env bash
# Build pure Apache-2.0 OpenHarmony RIL V1.5 HDI Service + HDF Driver
# (`libril_service_1.5.z.so`, `libril_driver.z.so`) and diag-only RAM probe
# (`hoa_ohos_ril_probe`) for HarmonyOS 7.0.0.111 (API 26) in an isolated
# ARM64 Alpine 3.21 container (zero Huawei Cross-DSO CFI, exact 1288 B vtable
# match verified against donor HMOS 7 libril_stub_1.5.z.so).
#
# Outputs to ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - libril_service_1.5.z.so
#   - libril_driver.z.so
#   - hoa_ohos_ril_probe (diag-only RAM probe; NEVER shipped in prod boot.img)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

for req in \
    "$CACHE_DIR/drivers_hdf_core/framework/tools/hdi-gen" \
    "$CACHE_DIR/drivers_interface/ril/v1_1/IRil.idl" \
    "$CACHE_DIR/drivers_interface/ril/v1_5/IRil.idl" \
    "$CACHE_DIR/third_party_bounds_checking_function/include" \
    "$SCRIPT_DIR/ril_bridge_proto.h" \
    "$SCRIPT_DIR/ril_hdi_service_v15.cpp" \
    "$SCRIPT_DIR/ril_hdi_driver_v15.cpp" \
    "$SCRIPT_DIR/ohos_ril_hdi_probe.cpp"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-ril15-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SCRIPT_DIR/ril_bridge_proto.h" \
      "$SCRIPT_DIR/ril_hdi_service_v15.cpp" \
      "$SCRIPT_DIR/ril_hdi_driver_v15.cpp" \
      "$SCRIPT_DIR/ohos_ril_hdi_probe.cpp" \
      "$TMP_STAGE/hoa_src/"

echo "[HMOS7-ril15] Extracting HMOS7 runtime link stubs (RO)..."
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
    (vnd_img, '/lib64/libril_stub_1.1.z.so', 'libril_stub_1.1.z.so'),
    (vnd_img, '/lib64/libril_stub_1.2.z.so', 'libril_stub_1.2.z.so'),
    (vnd_img, '/lib64/libril_stub_1.3.z.so', 'libril_stub_1.3.z.so'),
    (vnd_img, '/lib64/libril_stub_1.4.z.so', 'libril_stub_1.4.z.so'),
    (vnd_img, '/lib64/libril_stub_1.5.z.so', 'libril_stub_1.5.z.so'),
    (sys_img, '/system/lib64/libril_proxy_1.1.z.so', 'libril_proxy_1.1.z.so'),
    (sys_img, '/system/lib64/libril_proxy_1.2.z.so', 'libril_proxy_1.2.z.so'),
    (sys_img, '/system/lib64/libril_proxy_1.3.z.so', 'libril_proxy_1.3.z.so'),
    (sys_img, '/system/lib64/libril_proxy_1.4.z.so', 'libril_proxy_1.4.z.so'),
    (sys_img, '/system/lib64/libril_proxy_1.5.z.so', 'libril_proxy_1.5.z.so'),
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

echo "[HMOS7-ril15] Compiling RIL V1.5 service, driver, and diag probe in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static binutils python3
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/gen_ril" "$WORK/gen_inc/linux" "$WORK/obj/bounds" "$WORK/obj/hg" "$WORK/obj/ril" "$WORK/libcpp_ohos"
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

# 3. Copy drivers_interface and align temporary v1_5/IRil.idl with HMOS 7.0.0.111
#    libril_stub_1.5.z.so vtable slots 135..139 (Huawei EmcRescue methods).
cp -a /src/drivers_interface "$WORK/drivers_interface"
python3 - "$WORK/drivers_interface/ril/v1_5/IRil.idl" <<'\''PY'\''
import pathlib, sys
p = pathlib.Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")
anchor = "[oneway] SimOpenLogicalChannelWithPort("
assert anchor in txt, "anchor missing in ril/v1_5/IRil.idl"
ext = (
    "    [oneway] EnableEmcRescue([in] int slotId, [in] int serialId, [in] int enable);\n"
    "    [oneway] EnableEmcRescueNetworkSearch([in] int slotId, [in] int serialId, [in] int enable);\n"
    "    [oneway] StartEmcRescueService([in] int slotId, [in] int serialId, [in] long serviceId, [in] int action);\n"
    "    [oneway] ConfigEmcRescueRsrpReport([in] int slotId, [in] int serialId, [in] int enable, [in] int interval);\n"
    "    [oneway] SendEmcRescueMessage([in] int slotId, [in] int serialId, [in] int type, [in] String msg);\n"
    "    "
)
p.write_text(txt.replace(anchor, ext + anchor, 1), encoding="utf-8")
PY

for ver in v1_1 v1_2 v1_3 v1_4 v1_5; do
    "$HDI_GEN" -r ohos.hdi:"$WORK/drivers_interface" \
        -c "$WORK/drivers_interface/ril/${ver}/Types.idl" \
        -c "$WORK/drivers_interface/ril/${ver}/IRilCallback.idl" \
        -c "$WORK/drivers_interface/ril/${ver}/IRil.idl" \
        -m ipc -l cpp -d "$WORK/gen_ril"
done

for ver in v1_1 v1_2 v1_3 v1_4 v1_5; do
    ln -s "$WORK/gen_ril/ril/${ver}" "$WORK/gen_inc/${ver}"
done

COMMON_INC="\
  -isystem $WORK/libcpp_ohos \
  -I$WORK/gen_inc \
  -I$WORK/gen_ril \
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

# 4. Compile libril_service_1.5.z.so
clang++ $CXXFLAGS_BASE $COMMON_INC -c /hoa_src/ril_hdi_service_v15.cpp -o "$WORK/obj/ril/service.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libril_service_1.5.z.so \
    "$WORK/obj/ril/service.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libril_stub_1.5.z.so -l:libril_stub_1.4.z.so -l:libril_stub_1.3.z.so \
    -l:libril_stub_1.2.z.so -l:libril_stub_1.1.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libril_service_1.5.z.so
llvm-strip --strip-unneeded /out/libril_service_1.5.z.so

# 5. Compile libril_driver.z.so
clang++ $CXXFLAGS_BASE $COMMON_INC -c /hoa_src/ril_hdi_driver_v15.cpp -o "$WORK/obj/ril/driver.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libril_driver.z.so \
    "$WORK/obj/ril/driver.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -L/out -l:libril_service_1.5.z.so \
    -l:libril_stub_1.5.z.so -l:libril_stub_1.4.z.so -l:libril_stub_1.3.z.so \
    -l:libril_stub_1.2.z.so -l:libril_stub_1.1.z.so \
    -l:libhdf_ipc_adapter.z.so -l:libhdf_utils.z.so -l:libhdf_host.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libril_driver.z.so
llvm-strip --strip-unneeded /out/libril_driver.z.so

# 6. Compile diag-only RAM probe hoa_ohos_ril_probe (NEVER shipped in prod)
clang++ $CXXFLAGS_BASE -fPIE $COMMON_INC -c /hoa_src/ohos_ril_hdi_probe.cpp -o "$WORK/obj/ril/probe.o"
clang++ -fuse-ld=lld -pie -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--hash-style=both \
    -Wl,-z,max-page-size=4096 -Wl,--no-undefined \
    -Wl,--dynamic-linker=/system/lib/ld-musl-aarch64.so.1 \
    -L/syslibs -nostdlib /usr/lib/Scrt1.o /usr/lib/crti.o \
    "$WORK/obj/ril/probe.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libril_proxy_1.5.z.so -l:libril_proxy_1.4.z.so -l:libril_proxy_1.3.z.so \
    -l:libril_proxy_1.2.z.so -l:libril_proxy_1.1.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    /usr/lib/crtn.o \
    -o /out/hoa_ohos_ril_probe
llvm-strip --strip-unneeded /out/hoa_ohos_ril_probe

# 7. Automated ABI + Zero-CFI audit!
python3 - <<'\''PY'\''
import subprocess
for path in ("/out/libril_service_1.5.z.so", "/out/libril_driver.z.so", "/out/hoa_ohos_ril_probe"):
    syms = subprocess.check_output(["readelf", "-sW", path], text=True)
    assert "__cfi_slowpath" not in syms, f"CFI leak in {path}"

svc = subprocess.check_output(["readelf", "-sW", "/out/libril_service_1.5.z.so"], text=True)
expected = {
    "_ZTVN4OHOS3HDI3Ril4V1_57RilImplE": 1288,
    "_ZTCN4OHOS3HDI3Ril4V1_57RilImplE0_NS2_4IRilE": 1288,
    "_ZTCN4OHOS3HDI3Ril4V1_57RilImplE0_NS1_4V1_44IRilE": 1216,
    "_ZTCN4OHOS3HDI3Ril4V1_57RilImplE0_NS1_4V1_34IRilE": 1160,
    "_ZTCN4OHOS3HDI3Ril4V1_57RilImplE0_NS1_4V1_24IRilE": 1136,
    "_ZTCN4OHOS3HDI3Ril4V1_57RilImplE0_NS1_4V1_14IRilE": 1104,
    "_ZTCN4OHOS3HDI3Ril4V1_57RilImplE0_NS0_7HdiBaseE": 176,
}
found = {}
for line in svc.splitlines():
    p = line.split()
    if len(p) >= 8 and p[0].endswith(":") and p[0][:-1].isdigit():
        if p[7] in expected:
            found[p[7]] = int(p[2], 0)
assert found == expected, f"Vtable ABI mismatch!\n  got:      {found}\n  expected: {expected}"
assert "RilImplGetInstance" in svc, "Missing RilImplGetInstance"
drv = subprocess.check_output(["readelf", "-sW", "/out/libril_driver.z.so"], text=True)
assert "driverDesc" in drv, "Missing driverDesc"
print("HMOS7_RIL15_ABI_AND_ZERO_CFI_AUDIT_PASS", found)
PY
'

for f in libril_service_1.5.z.so libril_driver.z.so hoa_ohos_ril_probe; do
    cp -f "$TMP_STAGE/out/$f" "$LAB_DIR/$f"
    chmod 0644 "$LAB_DIR/$f"
done
chmod 0755 "$LAB_DIR/hoa_ohos_ril_probe"
ls -la "$LAB_DIR/libril_service_1.5.z.so" "$LAB_DIR/libril_driver.z.so" "$LAB_DIR/hoa_ohos_ril_probe"
shasum -a 256 "$LAB_DIR/libril_service_1.5.z.so" "$LAB_DIR/libril_driver.z.so" "$LAB_DIR/hoa_ohos_ril_probe" | sed "s|$LAB_DIR/||"
