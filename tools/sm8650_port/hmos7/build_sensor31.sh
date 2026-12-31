#!/usr/bin/env bash
# Build pure Apache-2.0 zero-CFI HarmonyOS 7 SM8650 Hardware Sensor VDI
# (`libhdi_sensor_impl.z.so`) and diag-only RAM probe (`hoa_ohos_sensor_probe`)
# in an isolated ARM64 Alpine 3.21 container.
#
# Verified byte-for-byte against HMOS 7 `libsensor_interface_service_3.1.z.so`:
#   - ISensorInterfaceVdi vtable == 192 B (0xc0, 24 slots)
#   - HdfSensorInformationVdi    == 160 B (0xa0)
#   - HdfSensorEventsVdi         ==  80 B (0x50; deviceSensorInfo @ +0x08)
#
# Outputs to ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - libhdi_sensor_impl.z.so
#   - hoa_ohos_sensor_probe (diag-only RAM probe; NEVER shipped in prod boot.img)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

for req in \
    "$CACHE_DIR/drivers_hdf_core/framework/tools/hdi-gen" \
    "$CACHE_DIR/drivers_interface/sensor/v3_0/ISensorInterface.idl" \
    "$CACHE_DIR/drivers_peripheral/sensor/interfaces/v1_0/isensor_interface_vdi.h" \
    "$CACHE_DIR/drivers_peripheral/sensor/interfaces/v1_0/isensor_callback_vdi.h" \
    "$CACHE_DIR/third_party_bounds_checking_function/include" \
    "$SCRIPT_DIR/sensor_vdi_sm8650.cpp" \
    "$SCRIPT_DIR/ohos_sensor_hdi_probe.cpp"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-sensor31-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SCRIPT_DIR/sensor_vdi_sm8650.cpp" "$SCRIPT_DIR/ohos_sensor_hdi_probe.cpp" "$TMP_STAGE/hoa_src/"

echo "[HMOS7-sensor31] Extracting HMOS7 runtime link stubs (RO)..."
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
    (sys_img, '/system/lib64/chipset-sdk/libsensor_proxy_3.0.z.so', 'libsensor_proxy_3.0.z.so'),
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

echo "[HMOS7-sensor31] Compiling zero-CFI Sensor VDI and diag probe in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static binutils python3
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/gen_sns" "$WORK/gen_inc/linux" "$WORK/vdi_inc" "$WORK/obj/bounds" "$WORK/obj/hg" "$WORK/obj/vdi" "$WORK/obj/probe" "$WORK/libcpp_ohos"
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

# 3. Generate Sensor V3.0 C++ headers via hdi-gen
mkdir -p "$WORK/drivers_interface"
cp -a /src/drivers_interface/sensor "$WORK/drivers_interface/sensor"
"$HDI_GEN" -r ohos.hdi:"$WORK/drivers_interface" \
    -c "$WORK/drivers_interface/sensor/v3_0/SensorTypes.idl" \
    -c "$WORK/drivers_interface/sensor/v3_0/ISensorCallback.idl" \
    -c "$WORK/drivers_interface/sensor/v3_0/ISensorPlugCallback.idl" \
    -c "$WORK/drivers_interface/sensor/v3_0/ISensorInterface.idl" \
    -m ipc -l cpp -d "$WORK/gen_sns"

ln -s "$WORK/gen_sns/sensor/v3_0" "$WORK/gen_inc/v3_0"

# 4. Copy VDI headers and patch HdfSensorEventsVdi with verified HMOS7 +0x04 sensorTypeId field
cp -f /src/drivers_peripheral/sensor/interfaces/v1_0/isensor_interface_vdi.h "$WORK/vdi_inc/"
cp -f /src/drivers_peripheral/sensor/interfaces/v1_0/isensor_callback_vdi.h "$WORK/vdi_inc/"
python3 - "$WORK/vdi_inc/isensor_callback_vdi.h" <<'\''PYEOF'\''
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text(encoding="utf-8")
old = "struct HdfSensorEventsVdi {\n    int32_t sensorId;\n    struct DeviceSensorInfo deviceSensorInfo;"
new = "struct HdfSensorEventsVdi {\n    int32_t sensorId;\n    int32_t sensorTypeId;\n    struct DeviceSensorInfo deviceSensorInfo;"
assert old in s, "HdfSensorEventsVdi anchor not found"
p.write_text(s.replace(old, new, 1), encoding="utf-8")
PYEOF

COMMON_INC="\
 -I$WORK/libcpp_ohos \
 -I$WORK/vdi_inc \
 -I$WORK/gen_inc \
 -I$WORK/gen_sns \
 -I$WORK/gen_sns/sensor \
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

# 5. Compile & link zero-CFI libhdi_sensor_impl.z.so
clang++ $CXXFLAGS -c /hoa_src/sensor_vdi_sm8650.cpp -o "$WORK/obj/vdi/sensor_vdi_sm8650.o"
clang++ -shared -fuse-ld=lld -nostdlib -nodefaultlibs \
    -Wl,--pack-dyn-relocs=none -Wl,-z,nodelete -Wl,--gc-sections \
    -Wl,-soname,libhdi_sensor_impl.z.so \
    -Wl,-rpath,/chip_prod/lib64/hybris:/vendor/lib64:/system/lib64/chipset-sdk-sp:/system/lib64 \
    "$WORK/obj/vdi/sensor_vdi_sm8650.o" \
    "$WORK/libboundscheck.a" \
    -L/syslibs -Wl,--no-as-needed \
    -lhdf_utils.z -lhilog -lutils.z -lc++ -lc \
    "$LIBGCC" \
    -o /out/libhdi_sensor_impl.z.so

# 6. Compile & link diag-only hoa_ohos_sensor_probe (links real HMOS7 libsensor_proxy_3.0.z.so)
clang++ $CXXFLAGS -fPIE -c /hoa_src/ohos_sensor_hdi_probe.cpp -o "$WORK/obj/probe/probe.o"
clang++ -pie -fuse-ld=lld -nostdlib -nodefaultlibs \
    -Wl,--dynamic-linker,/system/lib/ld-musl-aarch64.so.1 \
    -Wl,--pack-dyn-relocs=none -Wl,--gc-sections \
    -Wl,-rpath,/system/lib64/chipset-sdk:/system/lib64/chipset-sdk-sp:/system/lib64 \
    /usr/lib/Scrt1.o /usr/lib/crti.o \
    "$WORK/obj/probe/probe.o" \
    "$WORK/libboundscheck.a" \
    -L/syslibs -Wl,--no-as-needed \
    -lsensor_proxy_3.0.z -lhdi.z -lhdi_base.z -lipc_single.z \
    -lhdf_ipc_adapter.z -lhdf_utils.z -lutils.z -lhilog -lc++ -lc \
    "$LIBGCC" \
    /usr/lib/crtn.o \
    -o /out/hoa_ohos_sensor_probe

llvm-strip --strip-unneeded /out/libhdi_sensor_impl.z.so
llvm-strip --strip-unneeded /out/hoa_ohos_sensor_probe

# 7. Strict zero-CFI, zero-RELR, VERNEED-allowlist, and exact 192 B vtable ABI audit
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
    "/out/libhdi_sensor_impl.z.so",
    required_syms=["hdfVdiDesc"],
    expected_vtables={
        "_ZTVN4OHOS3HDI6Sensor4V1_115Sm8650SensorVdiE": 192,
    },
)
audit(
    "/out/hoa_ohos_sensor_probe",
    required_syms=["_ZN4OHOS3HDI6Sensor4V3_016ISensorInterface3GetEb"],
)
print("HMOS7_SENSOR31_ABI_AND_ZERO_CFI_AUDIT_PASS", vt)
PYEOF
'

for f in libhdi_sensor_impl.z.so hoa_ohos_sensor_probe; do
    cp -f "$TMP_STAGE/out/$f" "$LAB_DIR/$f"
    ls -lh "$LAB_DIR/$f"
    shasum -a 256 "$LAB_DIR/$f"
done
