#!/usr/bin/env bash
# Build pure Apache-2.0 OpenHarmony Bluetooth HCI V1.0 HDI Service + Driver
# (+ diag-only RAM probe client) for HarmonyOS 7.0.0.111 (API 26) in an isolated
# ARM64 Alpine 3.21 container (zero Huawei Cross-DSO CFI, zero Kirin dependency).
#
# Outputs to ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - libhci_interface_service_1.0.z.so
#   - libbluetooth_hci_hdi_driver.z.so
#   - hoa_ohos_bt_probe (diag-only RAM probe; never shipped in prod boot.img)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

for req in \
    "$CACHE_DIR/drivers_hdf_core/framework/tools/hdi-gen" \
    "$CACHE_DIR/third_party_bounds_checking_function/include" \
    "$SCRIPT_DIR/bt_bridge_proto.h" \
    "$SCRIPT_DIR/bt_hci_service_v1.cpp" \
    "$SCRIPT_DIR/bt_hci_driver_v1.cpp" \
    "$SCRIPT_DIR/ohos_bt_hdi_probe.cpp"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-bt10-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SCRIPT_DIR/bt_bridge_proto.h" \
      "$SCRIPT_DIR/bt_hci_service_v1.cpp" \
      "$SCRIPT_DIR/bt_hci_driver_v1.cpp" \
      "$SCRIPT_DIR/ohos_bt_hdi_probe.cpp" \
      "$TMP_STAGE/hoa_src/"

echo "[HMOS7-bt10] Extracting HMOS7 runtime link stubs (RO)..."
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
    (vnd_img, '/lib64/libbluetooth_hci_stub_1.0.z.so', 'libbluetooth_hci_stub_1.0.z.so'),
    (sys_img, '/system/lib64/libbluetooth_hci_proxy_1.0.z.so', 'libbluetooth_hci_proxy_1.0.z.so'),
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

echo "[HMOS7-bt10] Compiling Bluetooth HCI V1.0 service + driver + diag probe in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static binutils
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/gen_bt" "$WORK/gen_inc/linux" "$WORK/obj/bounds" "$WORK/obj/hg" "$WORK/obj/bt" \
         "$WORK/libcpp_ohos" "$WORK/idl/bluetooth/hci/v1_0"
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

# 3. Write pure Apache-2.0 OpenHarmony bluetooth/hci/v1_0 IDL matching HMOS7 stub ABI
cat > "$WORK/idl/bluetooth/hci/v1_0/HciTypes.idl" <<'\''IDL'\''
package ohos.hdi.bluetooth.hci.v1_0;

enum BtStatus {
    SUCCESS = 0,
    INITIAL_ERROR = 1,
    UNKNOWN = 2,
};

enum BtType {
    HCI_CMD = 1,
    ACL_DATA = 2,
    SCO_DATA = 3,
    HCI_EVENT = 4,
    ISO_DATA = 5,
};
IDL

cat > "$WORK/idl/bluetooth/hci/v1_0/IHciCallback.idl" <<'\''IDL'\''
package ohos.hdi.bluetooth.hci.v1_0;

import ohos.hdi.bluetooth.hci.v1_0.HciTypes;

[callback] interface IHciCallback {
    OnInited([in] enum BtStatus status);
    OnReceivedHciPacket([in] enum BtType type, [in] unsigned char[] data);
}
IDL

cat > "$WORK/idl/bluetooth/hci/v1_0/IHciInterface.idl" <<'\''IDL'\''
package ohos.hdi.bluetooth.hci.v1_0;

import ohos.hdi.bluetooth.hci.v1_0.HciTypes;
import ohos.hdi.bluetooth.hci.v1_0.IHciCallback;

interface IHciInterface {
    Init([in] IHciCallback callbackObj);
    SendHciPacket([in] enum BtType type, [in] unsigned char[] data);
    Close();
}
IDL

"$HDI_GEN" -r ohos.hdi:"$WORK/idl" \
    -c "$WORK/idl/bluetooth/hci/v1_0/HciTypes.idl" \
    -c "$WORK/idl/bluetooth/hci/v1_0/IHciCallback.idl" \
    -c "$WORK/idl/bluetooth/hci/v1_0/IHciInterface.idl" \
    -m ipc -l cpp -d "$WORK/gen_bt"

ln -s "$WORK/gen_bt/bluetooth/hci/v1_0" "$WORK/gen_inc/v1_0"

COMMON_INC="\
  -isystem $WORK/libcpp_ohos \
  -I$WORK/gen_inc \
  -I$WORK/gen_bt \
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

# 4. Compile libhci_interface_service_1.0.z.so
clang++ $CXXFLAGS_BASE $COMMON_INC -c /hoa_src/bt_hci_service_v1.cpp -o "$WORK/obj/bt/service.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libhci_interface_service_1.0.z.so \
    "$WORK/obj/bt/service.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libbluetooth_hci_stub_1.0.z.so \
    -l:libutils.z.so -l:libhdf_utils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libhci_interface_service_1.0.z.so
llvm-strip --strip-unneeded /out/libhci_interface_service_1.0.z.so

# 5. Compile libbluetooth_hci_hdi_driver.z.so
clang++ $CXXFLAGS_BASE $COMMON_INC -c /hoa_src/bt_hci_driver_v1.cpp -o "$WORK/obj/bt/driver.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libbluetooth_hci_hdi_driver.z.so \
    "$WORK/obj/bt/driver.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -L/out -l:libhci_interface_service_1.0.z.so \
    -l:libbluetooth_hci_stub_1.0.z.so \
    -l:libutils.z.so -l:libhdf_host.z.so -l:libhdf_ipc_adapter.z.so \
    -l:libhdf_utils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libbluetooth_hci_hdi_driver.z.so
llvm-strip --strip-unneeded /out/libbluetooth_hci_hdi_driver.z.so

# 6. Compile RAM-only HarmonyOS 7 Bluetooth HCI V1.0 end-to-end probe client (never shipped in prod)
clang++ $CXXFLAGS_BASE -fPIE $COMMON_INC -c /hoa_src/ohos_bt_hdi_probe.cpp -o "$WORK/obj/bt/probe.o"
clang++ -fuse-ld=lld -pie -nostdlib -Wl,--gc-sections -Wl,--pack-dyn-relocs=none \
    -Wl,--hash-style=both -Wl,-z,max-page-size=4096 -Wl,--no-undefined \
    -Wl,--dynamic-linker,/system/lib/ld-musl-aarch64.so.1 \
    -L/syslibs \
    /usr/lib/Scrt1.o /usr/lib/crti.o "$WORK/obj/bt/probe.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libbluetooth_hci_proxy_1.0.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so /usr/lib/crtn.o \
    -o /out/hoa_ohos_bt_probe
llvm-strip --strip-unneeded /out/hoa_ohos_bt_probe

ls -lh /out/
readelf -d /out/libhci_interface_service_1.0.z.so | grep -E "NEEDED|SONAME|RELR|VERNEED" || true
readelf -d /out/libbluetooth_hci_hdi_driver.z.so | grep -E "NEEDED|SONAME|RELR|VERNEED" || true
readelf -d /out/hoa_ohos_bt_probe | grep -E "NEEDED|INTERP|RELR|VERNEED" || true
readelf --dyn-syms /out/libhci_interface_service_1.0.z.so | grep -E "HciInterfaceImplGetInstance|_ZTV.*HoaHciInterfaceImpl|_ZTC.*HoaHciInterfaceImpl|cfi_slowpath" || true
readelf --dyn-syms /out/libbluetooth_hci_hdi_driver.z.so | grep -E "driverDesc|cfi_slowpath" || true
'

cp -f "$TMP_STAGE/out/libhci_interface_service_1.0.z.so" "$LAB_DIR/libhci_interface_service_1.0.z.so"
cp -f "$TMP_STAGE/out/libbluetooth_hci_hdi_driver.z.so" "$LAB_DIR/libbluetooth_hci_hdi_driver.z.so"
cp -f "$TMP_STAGE/out/hoa_ohos_bt_probe" "$LAB_DIR/hoa_ohos_bt_probe"
chmod 644 "$LAB_DIR/libhci_interface_service_1.0.z.so" "$LAB_DIR/libbluetooth_hci_hdi_driver.z.so"
chmod 755 "$LAB_DIR/hoa_ohos_bt_probe"
ls -lh "$LAB_DIR/libhci_interface_service_1.0.z.so" "$LAB_DIR/libbluetooth_hci_hdi_driver.z.so" "$LAB_DIR/hoa_ohos_bt_probe"
