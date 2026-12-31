#!/usr/bin/env bash
# Build pure Apache-2.0 zero-CFI HarmonyOS 7 Perfgenius V1.0 HDI Service
# (`libperfgenius_service_1.0.z.so`) in an isolated ARM64 Alpine 3.21 container.
#
# Verified zero-CFI against HMOS 7 stock `libperfgenius_driver.z.so` and
# `libperfgenius_stub_1.0.z.so` (`cfi=0`), matching the exact 280-byte (`0x118`)
# `V1_0::IPerfgenius` vtable layout and `PerfgeniusImplGetInstance` factory ABI.
#
# Outputs to ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - libperfgenius_service_1.0.z.so
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

for req in \
    "$CACHE_DIR/drivers_hdf_core/framework/tools/hdi-gen" \
    "$CACHE_DIR/third_party_bounds_checking_function/include" \
    "$SCRIPT_DIR/perfgenius_service_v10.cpp"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-pg10-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SCRIPT_DIR/perfgenius_service_v10.cpp" "$TMP_STAGE/hoa_src/"

echo "[HMOS7-pg10] Extracting HMOS7 runtime link stubs (RO)..."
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
    (vnd_img, '/lib64/libperfgenius_stub_1.0.z.so', 'libperfgenius_stub_1.0.z.so'),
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

echo "[HMOS7-pg10] Compiling Perfgenius V1.0 service in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static binutils python3
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/idl/perfgenius/v1_0" \
         "$WORK/gen_pg" "$WORK/gen_inc/linux" \
         "$WORK/obj/bounds" "$WORK/obj/hg" "$WORK/obj/pg" "$WORK/libcpp_ohos"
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

# 3. Synthesize exact Perfgenius V1.0 IDLs (verified against libperfgenius_stub_1.0.z.so & libperfgenius_service_1.0.z.so)
cat > "$WORK/idl/perfgenius/v1_0/PerfgeniusTypes.idl" <<'\''EOF'\''
package ohos.hdi.perfgenius.v1_0;
struct InterfaceOperationInfo {
    unsigned int type;
    int value;
};
struct InterfaceGroupInfo {
    unsigned int groupId;
    struct InterfaceOperationInfo[] operationInfo;
};
struct InterfacePerfRequestInfo {
    unsigned int qosId;
    struct InterfaceGroupInfo[] groupInfo;
};
EOF
cat > "$WORK/idl/perfgenius/v1_0/IPerfgeniusCallback.idl" <<'\''EOF'\''
package ohos.hdi.perfgenius.v1_0;
[callback] interface IPerfgeniusCallback {
    OnPerfgeniusCb([in] unsigned int resId, [in] byte[] data, [in] unsigned long len);
}
EOF
cat > "$WORK/idl/perfgenius/v1_0/IPerfgenius.idl" <<'\''EOF'\''
package ohos.hdi.perfgenius.v1_0;
import ohos.hdi.perfgenius.v1_0.PerfgeniusTypes;
import ohos.hdi.perfgenius.v1_0.IPerfgeniusCallback;
interface IPerfgenius {
    PerfEvent([in] unsigned int eventId, [in] String payload, [in] unsigned int[] payloads);
    PerfRequest([in] int pid, [in] unsigned int duration, [in] struct InterfacePerfRequestInfo[] requestInfos, [out] unsigned long handle);
    PerfSetScenario([in] int pid, [in] unsigned int scenarioId, [out] unsigned long handle);
    PerfSetMode([in] int pid, [in] unsigned int modeId, [out] unsigned long handle);
    PerfRelease([in] int pid, [in] unsigned long handle);
    Dump([in] int fd, [in] String args);
    PerfCmdHandle([in] int cmdId, [in] int[] resIds, [in] long[] values, [in] long[] configs, [in] String msg);
    PerfScenario([in] String msg);
    RegisterPerfgeniusCallback([in] int pid, [in] unsigned int resId, [in] IPerfgeniusCallback callbackObj);
    UnregisterPerfgeniusCallback([in] int pid, [in] unsigned int resId, [in] IPerfgeniusCallback callbackObj);
}
EOF

"$HDI_GEN" -r ohos.hdi:"$WORK/idl" \
    -c "$WORK/idl/perfgenius/v1_0/PerfgeniusTypes.idl" \
    -c "$WORK/idl/perfgenius/v1_0/IPerfgeniusCallback.idl" \
    -c "$WORK/idl/perfgenius/v1_0/IPerfgenius.idl" \
    -m ipc -l cpp -d "$WORK/gen_pg"
ln -s "$WORK/gen_pg/perfgenius/v1_0" "$WORK/gen_inc/v1_0"

COMMON_INC="\
  -isystem $WORK/libcpp_ohos \
  -I$WORK/gen_inc \
  -I$WORK/gen_pg \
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

# 4. Compile & link libperfgenius_service_1.0.z.so (zero CFI)
clang++ $CXXFLAGS_BASE $COMMON_INC -c /hoa_src/perfgenius_service_v10.cpp -o "$WORK/obj/pg/service.o"
clang++ $LDFLAGS_BASE -Wl,-soname,libperfgenius_service_1.0.z.so \
    "$WORK/obj/pg/service.o" "$WORK/libboundscheck.a" "$LIBGCC" \
    -l:libutils.z.so -l:libhdi.z.so -l:libhdi_base.z.so -l:libhilog.so -l:libipc_single.z.so \
    -l:libc++.so -l:libc.so \
    -o /out/libperfgenius_service_1.0.z.so
llvm-strip --strip-unneeded /out/libperfgenius_service_1.0.z.so

# 5. Verify ELF, exact 280-byte (0x118) vtable matching stock PerfGeniusServer, zero-CFI, zero path leaks
python3 - <<'\''PY'\''
import subprocess
out = "/out/libperfgenius_service_1.0.z.so"
dyn = subprocess.check_output(["llvm-readelf", "-d", out], text=True)
syms = subprocess.check_output(["llvm-readelf", "--dyn-syms", "-W", out], text=True)
blob = open(out, "rb").read()
assert "RELR" not in dyn and "VERNEED" not in dyn, f"bad tags:\n{dyn}"
assert "__cfi" not in syms, f"unexpected CFI:\n{syms}"
assert "PerfgeniusImplGetInstance" in syms, f"missing factory:\n{syms}"
assert not any(w in blob for w in (b"/Users/", b"/home/", b"/tmp/")), "path leak"
vt_lines = [l for l in syms.splitlines() if "ZTVN4OHOS3HDI10Perfgenius4V1_017PerfgeniusServiceE" in l]
print("VTABLE:", vt_lines)
assert vt_lines and " 280 " in vt_lines[0], f"vtable size mismatch (expected 280 B):\n{vt_lines}"
print("VERIFY OK:", out, len(blob), "B")
PY
'

install -m 0644 "$TMP_STAGE/out/libperfgenius_service_1.0.z.so" \
    "$LAB_DIR/libperfgenius_service_1.0.z.so"
echo "[HMOS7-pg10] Installed $LAB_DIR/libperfgenius_service_1.0.z.so"
