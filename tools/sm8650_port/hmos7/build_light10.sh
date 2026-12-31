#!/usr/bin/env bash
# Build pure Apache-2.0 zero-CFI HarmonyOS 7 SM8650 Light HDI V1.0 Service
# (`liblight_interface_service_1.0.z.so`) and diag-only RAM probe
# (`hoa_ohos_light_probe`) in an isolated ARM64 Alpine 3.21 container.
#
# Replaces HMOS 7's stock LightIfService wrapper (which fails HdfLoadVdi on
# missing /vendor/lib64/libhdi_light_impl.z.so) with a self-contained zero-CFI
# service matching HMOS 7 donor vtables (232/232/176 B) and RO-bindable directly
# onto existing /vendor/lib64/liblight_interface_service_1.0.z.so.
#
# Outputs to ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - liblight_interface_service_1.0.z.so
#   - hoa_ohos_light_probe (diag-only RAM probe; NEVER shipped in prod boot.img)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

for req in \
    "$CACHE_DIR/drivers_hdf_core/framework/tools/hdi-gen" \
    "$CACHE_DIR/drivers_interface/light/v1_0/ILightInterface.idl" \
    "$CACHE_DIR/drivers_interface/light/v1_0/LightTypes.idl" \
    "$CACHE_DIR/third_party_bounds_checking_function/include" \
    "$SCRIPT_DIR/light_service_v10.cpp" \
    "$SCRIPT_DIR/ohos_light_hdi_probe.cpp"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-light10-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SCRIPT_DIR/light_service_v10.cpp" "$SCRIPT_DIR/ohos_light_hdi_probe.cpp" "$TMP_STAGE/hoa_src/"

echo "[HMOS7-light10] Extracting HMOS7 runtime link stubs (RO)..."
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
    (vnd_img, '/lib64/liblight_stub_1.0.z.so', 'liblight_stub_1.0.z.so'),
    (sys_img, '/system/lib64/liblight_proxy_1.0.z.so', 'liblight_proxy_1.0.z.so'),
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

echo "[HMOS7-light10] Compiling zero-CFI Light V1.0 service and diag probe in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static binutils python3
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/gen_lt" "$WORK/gen_inc/linux" "$WORK/obj/bounds" "$WORK/obj/hg" "$WORK/obj/svc" "$WORK/obj/probe" "$WORK/libcpp_ohos"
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

# 3. Generate Light V1.0 C++ headers via hdi-gen
mkdir -p "$WORK/drivers_interface"
cp -a /src/drivers_interface/light "$WORK/drivers_interface/light"
"$HDI_GEN" -r ohos.hdi:"$WORK/drivers_interface" \
    -c "$WORK/drivers_interface/light/v1_0/LightTypes.idl" \
    -c "$WORK/drivers_interface/light/v1_0/ILightInterface.idl" \
    -m ipc -l cpp -d "$WORK/gen_lt"

ln -s "$WORK/gen_lt/light/v1_0" "$WORK/gen_inc/v1_0"

COMMON_INC="\
 -I$WORK/libcpp_ohos \
 -I$WORK/gen_inc \
 -I$WORK/gen_lt \
 -I$WORK/gen_lt/light \
 -I/src/drivers_hdf_core/interfaces/inner_api/hdi \
 -I/src/drivers_hdf_core/interfaces/inner_api/ipc \
 -I/src/drivers_hdf_core/interfaces/inner_api/osal/uhdf \
 -I/src/drivers_hdf_core/interfaces/inner_api/osal/shared \
 -I/src/drivers_hdf_core/interfaces/inner_api/utils \
 -I/src/drivers_hdf_core/interfaces/inner_api/core \
 -I/src/drivers_hdf_core/interfaces/inner_api/host/uhdf \
 -I/src/drivers_hdf_core/interfaces/inner_api/host/shared \
 -I/src/drivers_hdf_core/framework/include/osal \
 -I/src/drivers_hdf_core/framework/include/utils \
 -I/src/drivers_hdf_core/framework/include/core \
 -I/src/drivers_hdf_core/adapter/uhdf2/include/hdi \
 -I/src/drivers_hdf_core/adapter/uhdf2/osal/include \
 -I/src/drivers_hdf_core/adapter/uhdf2/ipc/include \
 -I/src/drivers_hdf_core/adapter/uhdf2/hdi/include \
 -I/src/drivers_hdf_core/adapter/uhdf2/include/osal \
 -I/src/communication_ipc/interfaces/innerkits/ipc_core/include \
 -I/src/communication_ipc/ipc/native/src/core/framework/include \
 -I/src/commonlibrary_c_utils/base/include \
 -I/src/hiviewdfx_hilog/interfaces/native/innerkits/include \
 -I/src/third_party_bounds_checking_function/include"

CXXFLAGS="-std=c++17 -stdlib=libc++ -fsigned-char -fPIC -O2 -fno-rtti -fno-stack-protector \
 -fno-sanitize=cfi -fno-sanitize=undefined -ffunction-sections -fdata-sections \
 -ffile-prefix-map=/src=ohos -ffile-prefix-map=/hoa_src=hoa -ffile-prefix-map=$WORK=work \
 -Wno-unused-parameter -Wno-deprecated-declarations \
 -D__OHOS__ -D__MUSL__ -DOHOS_PLATFORM -DCONFIG_OHOS_OS -DLOG_DOMAIN=0xD002516 $COMMON_INC"

# 4. Compile & link zero-CFI liblight_interface_service_1.0.z.so
clang++ $CXXFLAGS -c /hoa_src/light_service_v10.cpp -o "$WORK/obj/svc/light_service_v10.o"
clang++ -shared -fuse-ld=lld -nostdlib -nodefaultlibs \
    -Wl,--pack-dyn-relocs=none -Wl,--gc-sections \
    -Wl,-soname,liblight_interface_service_1.0.z.so \
    -Wl,-rpath,/vendor/lib64:/system/lib64/chipset-sdk-sp:/system/lib64 \
    "$WORK/obj/svc/light_service_v10.o" \
    "$WORK/libboundscheck.a" \
    -L/syslibs -Wl,--no-as-needed \
    -lhdi_base.z -lhdf_utils.z -lhilog -lutils.z -lc++ -lc \
    "$LIBGCC" \
    -o /out/liblight_interface_service_1.0.z.so

# 5. Compile & link diag-only hoa_ohos_light_probe (links real HMOS7 liblight_proxy_1.0.z.so)
clang++ $CXXFLAGS -fPIE -c /hoa_src/ohos_light_hdi_probe.cpp -o "$WORK/obj/probe/probe.o"
clang++ -pie -fuse-ld=lld -nostdlib -nodefaultlibs \
    -Wl,--dynamic-linker,/system/lib/ld-musl-aarch64.so.1 \
    -Wl,--pack-dyn-relocs=none -Wl,--gc-sections \
    -Wl,-rpath,/system/lib64/chipset-sdk:/system/lib64/chipset-sdk-sp:/system/lib64 \
    /usr/lib/Scrt1.o /usr/lib/crti.o \
    "$WORK/obj/probe/probe.o" \
    "$WORK/libboundscheck.a" \
    -L/syslibs -Wl,--no-as-needed \
    -llight_proxy_1.0.z -lhdi.z -lhdi_base.z -lipc_single.z \
    -lhdf_ipc_adapter.z -lhdf_utils.z -lutils.z -lhilog -lc++ -lc \
    "$LIBGCC" \
    /usr/lib/crtn.o \
    -o /out/hoa_ohos_light_probe

llvm-strip --strip-unneeded /out/liblight_interface_service_1.0.z.so
llvm-strip --strip-unneeded /out/hoa_ohos_light_probe

# 6. Strict zero-CFI, zero-RELR, VERNEED-allowlist, and exact 232/232/176 B vtable ABI audit
python3 - <<'\''PYEOF'\''
import pathlib, subprocess

allowed_verneed = {p.name for p in pathlib.Path("/syslibs").iterdir()}

def audit(path, required_syms, expected_vtables=None):
    raw = pathlib.Path(path).read_bytes()
    assert b"/tmp/work" not in raw and b"/Users/" not in raw, f"Host path leak in {path}"
    dyn = subprocess.check_output(["llvm-readelf", "-d", path], text=True)
    assert "RELR" not in dyn, f"Forbidden RELR relocation in {path}"
    ver = subprocess.check_output(["llvm-readelf", "-V", path], text=True)
    for line in ver.splitlines():
        if "File:" in line:
            fn = line.split("File:", 1)[1].strip()
            assert fn in allowed_verneed, f"Unexpected VERNEED {fn} in {path}"
    nm = subprocess.check_output(["nm", "-D", path], text=True)
    for bad in ("__cfi_check", "__cfi_slowpath", "__ubsan_"):
        assert bad not in nm, f"Forbidden symbol {bad} in {path}"
    for req in required_syms:
        assert req in nm, f"Missing required export {req} in {path}"
    if expected_vtables:
        syms = subprocess.check_output(["llvm-readelf", "-Ws", "--dyn-syms", path], text=True)
        found = {}
        for line in syms.splitlines():
            parts = line.split()
            if len(parts) >= 8 and parts[7] in expected_vtables:
                sz = int(parts[2], 0)
                found[parts[7]] = sz
        assert found == expected_vtables, f"Vtable mismatch in {path}: got {found}, want {expected_vtables}"
        return found
    return {}

vt = audit(
    "/out/liblight_interface_service_1.0.z.so",
    required_syms=["LightInterfaceImplGetInstance"],
    expected_vtables={
        "_ZTVN4OHOS3HDI5Light4V1_014LightIfServiceE": 232,
        "_ZTCN4OHOS3HDI5Light4V1_014LightIfServiceE0_NS2_15ILightInterfaceE": 232,
        "_ZTCN4OHOS3HDI5Light4V1_014LightIfServiceE0_NS0_7HdiBaseE": 176,
    },
)
audit(
    "/out/hoa_ohos_light_probe",
    required_syms=["_ZN4OHOS3HDI5Light4V1_015ILightInterface3GetEb"],
)
print("HMOS7_LIGHT10_ABI_AND_ZERO_CFI_AUDIT_PASS", vt)
PYEOF
'

for f in liblight_interface_service_1.0.z.so hoa_ohos_light_probe; do
    cp -f "$TMP_STAGE/out/$f" "$LAB_DIR/$f"
    ls -lh "$LAB_DIR/$f"
    shasum -a 256 "$LAB_DIR/$f"
done
