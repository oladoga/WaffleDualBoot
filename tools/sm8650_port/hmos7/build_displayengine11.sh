#!/usr/bin/env bash
# Build pure Apache-2.0 zero-CFI HarmonyOS 7 DisplayEngine V1.1 HDI Service
# (`libdisplay_engine_wrapper_service_1.1.z.so`) in an isolated ARM64 Alpine 3.21 container.
#
# Verified zero-CFI against HMOS 7 stock `libdisplayengine_driver.z.so`,
# `libdisplayengine_stub_1.0.z.so`, and `libdisplayengine_stub_1.1.z.so` (`cfi=0`),
# matching the exact 240-byte (`0xf0`) `V1_1::IDisplayEngineWrapper` vtable layout.
#
# Outputs to ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - libdisplay_engine_wrapper_service_1.1.z.so
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

for req in \
    "$CACHE_DIR/drivers_hdf_core/framework/tools/hdi-gen" \
    "$CACHE_DIR/third_party_bounds_checking_function/include" \
    "$SCRIPT_DIR/display_engine_wrapper_service_v11.cpp"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-de11-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SCRIPT_DIR/display_engine_wrapper_service_v11.cpp" "$TMP_STAGE/hoa_src/"

echo "[HMOS7-de11] Extracting HMOS7 runtime link stubs (RO)..."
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
    (vnd_img, '/lib64/libdisplayengine_stub_1.0.z.so', 'libdisplayengine_stub_1.0.z.so'),
    (vnd_img, '/lib64/libdisplayengine_stub_1.1.z.so', 'libdisplayengine_stub_1.1.z.so'),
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

echo "[HMOS7-de11] Compiling DisplayEngine V1.1 service in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static binutils python3
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/idl/displayengine/v1_0" "$WORK/idl/displayengine/v1_1" \
         "$WORK/gen_de" "$WORK/gen_inc/linux" \
         "$WORK/obj/bounds" "$WORK/obj/hg" "$WORK/obj/de" "$WORK/libcpp_ohos"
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

# 3. Synthesize exact DisplayEngine V1.0 & V1.1 IDLs (verified against libdisplayengine_stub_1.{0,1}.z.so)
cat > "$WORK/idl/displayengine/v1_0/IDisplayEngineCallback.idl" <<'\''EOF'\''
package ohos.hdi.displayengine.v1_0;
[callback] interface IDisplayEngineCallback {
    OnEvent([in] int event, [in] int value);
    OnEventWithData([in] int event, [in] unsigned char[] data);
}
EOF
cat > "$WORK/idl/displayengine/v1_0/IDisplayEngineWrapper.idl" <<'\''EOF'\''
package ohos.hdi.displayengine.v1_0;
import ohos.hdi.displayengine.v1_0.IDisplayEngineCallback;
interface IDisplayEngineWrapper {
    GetSupported([in] int feature);
    SetHardwareEffect([in] int feature, [in] int type, [in] unsigned char[] data);
    GetHardwareEffect([in] int feature, [in] int type, [out] unsigned char[] data);
    RegisterCallback([in] IDisplayEngineCallback cb);
}
EOF
cat > "$WORK/idl/displayengine/v1_1/IDisplayEngineWrapper.idl" <<'\''EOF'\''
package ohos.hdi.displayengine.v1_1;
import ohos.hdi.displayengine.v1_0.IDisplayEngineWrapper;
interface IDisplayEngineWrapper extends ohos.hdi.displayengine.v1_0.IDisplayEngineWrapper {
    GetHardwareEffectExt([in] int feature, [in] int type, [in] int param, [out] unsigned char[] data);
}
EOF

"$HDI_GEN" -r ohos.hdi:"$WORK/idl" \
    -c "$WORK/idl/displayengine/v1_0/IDisplayEngineCallback.idl" \
    -c "$WORK/idl/displayengine/v1_0/IDisplayEngineWrapper.idl" \
    -c "$WORK/idl/displayengine/v1_1/IDisplayEngineWrapper.idl" \
    -m ipc -l cpp -d "$WORK/gen_de"
ln -s "$WORK/gen_de/displayengine/v1_0" "$WORK/gen_inc/v1_0"
ln -s "$WORK/gen_de/displayengine/v1_1" "$WORK/gen_inc/v1_1"

COMMON_INC="\
  -isystem $WORK/libcpp_ohos \
  -I$WORK/gen_inc \
  -I$WORK/gen_de \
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

CXXFLAGS_BASE="-std=c++17 -stdlib=libc++ -fPIC -O2 -ffunction-sections -fdata-sections -fno-rtti -fno-stack-protector -ffile-prefix-map=/hoa_src=hoa -ffile-prefix-map=/src=ohos -ffile-prefix-map=/tmp/work=work -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -D__MUSL__ -DOHOS_PLATFORM -Wno-unused-parameter -Wno-deprecated-declarations"
LDFLAGS_BASE="-fuse-ld=lld -shared -nostdlib -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--hash-style=both -Wl,-z,max-page-size=4096 -Wl,--exclude-libs,ALL -Wl,--no-undefined -L/syslibs"

# 4. Compile & link libdisplay_engine_wrapper_service_1.1.z.so (zero CFI)
clang++ $CXXFLAGS_BASE $COMMON_INC -c /hoa_src/display_engine_wrapper_service_v11.cpp -o "$WORK/obj/de/service.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libdisplay_engine_wrapper_service_1.1.z.so \
    "$WORK/obj/de/service.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libdisplay_engine_wrapper_service_1.1.z.so
llvm-strip --strip-unneeded /out/libdisplay_engine_wrapper_service_1.1.z.so

# 5. Verify ELF, ABI vtable size (0xf0 == 240 B), zero-CFI, zero path leaks
python3 - <<'\''PY'\''
import subprocess
out = "/out/libdisplay_engine_wrapper_service_1.1.z.so"
dyn = subprocess.check_output(["llvm-readelf", "-d", out], text=True)
syms = subprocess.check_output(["llvm-readelf", "--dyn-syms", "-W", out], text=True)
blob = open(out, "rb").read()
assert "RELR" not in dyn and "VERNEED" not in dyn, f"bad tags:\n{dyn}"
assert "__cfi" not in syms, f"unexpected CFI:\n{syms}"
assert "DisplayEngineWrapperImplGetInstance" in syms, f"missing factory:\n{syms}"
assert not any(w in blob for w in (b"/Users/", b"/home/", b"/tmp/")), "path leak"
vt_lines = [l for l in syms.splitlines() if "ZTVN4OHOS3HDI13Displayengine4V1_127DisplayEngineWrapperServiceE" in l]
print("VTABLE:", vt_lines)
assert vt_lines and " 240 " in vt_lines[0], f"vtable size mismatch (expected 240 B):\n{vt_lines}"
print("VERIFY OK:", out, len(blob), "B")
PY
'

install -m 0644 "$TMP_STAGE/out/libdisplay_engine_wrapper_service_1.1.z.so" \
    "$LAB_DIR/libdisplay_engine_wrapper_service_1.1.z.so"
echo "[HMOS7-de11] Installed $LAB_DIR/libdisplay_engine_wrapper_service_1.1.z.so"
