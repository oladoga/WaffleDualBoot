#!/usr/bin/env bash
# Build pure Apache-2.0 OpenHarmony USB Device V2.1, USB Port V2.0, and
# FunctionFS MTP V1.0 HDI libraries for OnePlus 12 (SM8650 / waffle) running
# HarmonyOS 7.0.0.111 (API 26) in an isolated ARM64 Alpine 3.21 container.
#
# Outputs in ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - libusb_device_driver.z.so
#   - libusb_port_driver.z.so
#   - libusbfn_mtp_interface_service_1.0.z.so
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

for req in \
    "$CACHE_DIR/drivers_hdf_core/framework/tools/hdi-gen" \
    "$CACHE_DIR/drivers_interface/usb/v2_0/UsbTypes.idl" \
    "$CACHE_DIR/drivers_interface/usb/v2_0/IUsbdSubscriber.idl" \
    "$CACHE_DIR/drivers_interface/usb/v2_0/IUsbDeviceInterface.idl" \
    "$CACHE_DIR/drivers_interface/usb/v2_0/IUsbPortInterface.idl" \
    "$CACHE_DIR/drivers_interface/usb/v2_1/IUsbDeviceInterface.idl" \
    "$CACHE_DIR/drivers_interface/usb/gadget/mtp/v1_0/UsbfnMtpTypes.idl" \
    "$CACHE_DIR/drivers_interface/usb/gadget/mtp/v1_0/IUsbfnMtpInterface.idl" \
    "$CACHE_DIR/third_party_bounds_checking_function/include" \
    "$SCRIPT_DIR/usbfn_mtp_ffs.cpp" \
    "$SCRIPT_DIR/usb_device_driver_sm8650.cpp" \
    "$SCRIPT_DIR/usb_port_driver_sm8650.cpp"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-usb21-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SCRIPT_DIR/usbfn_mtp_ffs.cpp" \
      "$SCRIPT_DIR/usb_device_driver_sm8650.cpp" \
      "$SCRIPT_DIR/usb_port_driver_sm8650.cpp" \
      "$TMP_STAGE/hoa_src/"

echo "[HMOS7-usb21] Extracting HMOS7 runtime link stubs (RO)..."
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
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_host.z.so', 'libhdf_host.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_ipc_adapter.z.so', 'libhdf_ipc_adapter.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_utils.z.so', 'libhdf_utils.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libbegetutil.z.so', 'libbegetutil.z.so'),
    (vnd_img, '/lib64/libusb_stub_2.0.z.so', 'libusb_stub_2.0.z.so'),
    (vnd_img, '/lib64/libusb_stub_2.1.z.so', 'libusb_stub_2.1.z.so'),
    (vnd_img, '/lib64/libusbfn_mtp_stub_1.0.z.so', 'libusbfn_mtp_stub_1.0.z.so'),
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

echo "[HMOS7-usb21] Compiling USB V2.1 / Port V2.0 / MTP FunctionFS V1.0 in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static binutils
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/gen_usb" "$WORK/gen_inc/linux" "$WORK/gen_inc/v1_0" "$WORK/gen_inc/v2_0" "$WORK/gen_inc/v2_1" \
         "$WORK/obj/bounds" "$WORK/obj/hg" "$WORK/obj/usb" "$WORK/libcpp_ohos"
touch "$WORK/gen_inc/linux/ashmem.h"
sed -E "s/#define _LIBCPP_ABI_NAMESPACE .*/#define _LIBCPP_ABI_NAMESPACE __h/" \
    /usr/include/c++/v1/__config_site > "$WORK/libcpp_ohos/__config_site"

for c in /src/third_party_bounds_checking_function/src/*.c; do
    bn="$(basename "$c" .c)"
    clang -fPIC -O2 -fno-stack-protector -I/src/third_party_bounds_checking_function/include \
        -c "$c" -o "$WORK/obj/bounds/${bn}.o"
done
llvm-ar rcs "$WORK/libboundscheck.a" "$WORK/obj/bounds/"*.o

HG=/src/drivers_hdf_core/framework/tools/hdi-gen
find "$HG" -name "*.cpp" ! -path "*/test/*" | sort > "$WORK/hg_srcs.txt"
cat "$WORK/hg_srcs.txt" | xargs -P "$(nproc)" -I{} sh -c \
    "bn=\$(echo \"\$1\" | tr / _); clang++ -std=c++17 -stdlib=libc++ -fsigned-char -O2 -Wno-unused-parameter -I\"$HG\" -I/src/third_party_bounds_checking_function/include -c \"\$1\" -o \"$WORK/obj/hg/\${bn}.o\"" -- {}
HDI_GEN="$WORK/hdi-gen"
clang++ -stdlib=libc++ -O2 "$WORK/obj/hg/"*.o "$WORK/libboundscheck.a" -o "$HDI_GEN"

mkdir -p "$WORK/idl/usb/gadget/mtp"
cp -a /src/drivers_interface/usb/v2_0 "$WORK/idl/usb/v2_0"
cp -a /src/drivers_interface/usb/v2_1 "$WORK/idl/usb/v2_1"
cp -a /src/drivers_interface/usb/gadget/mtp/v1_0 "$WORK/idl/usb/gadget/mtp/v1_0"

"$HDI_GEN" -r ohos.hdi:"$WORK/idl" \
    -c "$WORK/idl/usb/v2_0/UsbTypes.idl" \
    -c "$WORK/idl/usb/v2_0/IUsbdSubscriber.idl" \
    -c "$WORK/idl/usb/v2_0/IUsbDeviceInterface.idl" \
    -c "$WORK/idl/usb/v2_0/IUsbPortInterface.idl" \
    -c "$WORK/idl/usb/v2_1/IUsbDeviceInterface.idl" \
    -c "$WORK/idl/usb/gadget/mtp/v1_0/UsbfnMtpTypes.idl" \
    -c "$WORK/idl/usb/gadget/mtp/v1_0/IUsbfnMtpInterface.idl" \
    -m ipc -l cpp -d "$WORK/gen_usb"

cp -a "$WORK/gen_usb/usb/v2_0/"*.h "$WORK/gen_inc/v2_0/"
cp -a "$WORK/gen_usb/usb/v2_1/"*.h "$WORK/gen_inc/v2_1/"
cp -a "$WORK/gen_usb/usb/gadget/mtp/v1_0/"*.h "$WORK/gen_inc/v1_0/"

COMMON_INC="\
  -isystem $WORK/libcpp_ohos \
  -I$WORK/gen_inc \
  -I$WORK/gen_usb \
  -I$WORK/gen_usb/usb \
  -I$WORK/gen_usb/usb/gadget/mtp \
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

CXXFLAGS="-std=c++17 -stdlib=libc++ -fPIC -O2 -ffunction-sections -fdata-sections -fno-rtti -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -D__MUSL__ -DOHOS_PLATFORM -Wno-unused-parameter -Wno-deprecated-declarations"
LDFLAGS="-fuse-ld=lld -shared -nostdlib -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--hash-style=both -Wl,-z,max-page-size=4096 -Wl,--exclude-libs,ALL -Wl,--no-undefined -L/syslibs"

# 1. libusbfn_mtp_interface_service_1.0.z.so
clang++ $CXXFLAGS $COMMON_INC -c /hoa_src/usbfn_mtp_ffs.cpp -o "$WORK/obj/usb/mtp.o"
clang++ $LDFLAGS -Wl,-soname,libusbfn_mtp_interface_service_1.0.z.so \
    "$WORK/obj/usb/mtp.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libusbfn_mtp_stub_1.0.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libusbfn_mtp_interface_service_1.0.z.so
llvm-strip --strip-unneeded /out/libusbfn_mtp_interface_service_1.0.z.so

# 2. libusb_device_driver.z.so
clang++ $CXXFLAGS $COMMON_INC -c /hoa_src/usb_device_driver_sm8650.cpp -o "$WORK/obj/usb/dev.o"
clang++ $LDFLAGS -Wl,-soname,libusb_device_driver.z.so \
    "$WORK/obj/usb/dev.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libusb_stub_2.1.z.so -l:libusb_stub_2.0.z.so \
    -l:libhdf_host.z.so -l:libhdf_ipc_adapter.z.so -l:libhdf_utils.z.so \
    -l:libbegetutil.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libusb_device_driver.z.so
llvm-strip --strip-unneeded /out/libusb_device_driver.z.so

# 3. libusb_port_driver.z.so
clang++ $CXXFLAGS $COMMON_INC -c /hoa_src/usb_port_driver_sm8650.cpp -o "$WORK/obj/usb/port.o"
clang++ $LDFLAGS -Wl,-soname,libusb_port_driver.z.so \
    "$WORK/obj/usb/port.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libusb_stub_2.0.z.so \
    -l:libhdf_host.z.so -l:libhdf_ipc_adapter.z.so -l:libhdf_utils.z.so \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libusb_port_driver.z.so
llvm-strip --strip-unneeded /out/libusb_port_driver.z.so

ls -lh /out/
for f in /out/*.z.so; do
    echo "=== $f ==="
    readelf -d "$f" | grep -E "NEEDED|SONAME|RELR|VERNEED" || true
    readelf -W --dyn-syms "$f" | grep -E "GetInstance|driverEntry|HdfDriverEntry|cfi_slowpath" || true
done
'

for f in libusbfn_mtp_interface_service_1.0.z.so libusb_device_driver.z.so libusb_port_driver.z.so; do
    cp -f "$TMP_STAGE/out/$f" "$LAB_DIR/$f"
    chmod 644 "$LAB_DIR/$f"
done
ls -lh "$LAB_DIR"/libusb*.z.so