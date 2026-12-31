#!/usr/bin/env bash
# Build pure open-source OpenMAX IL 1.1.2 SM8650 V4L2 M2M hardware codec core
# (`libOMX_Core.z.so`) for HarmonyOS 7.0.0.111 (API 26) in an isolated ARM64
# Alpine 3.21 musl container (zero Huawei Cross-DSO CFI, zero RELR/VERNEED,
# exact musl ABI matching HMOS 7 `ld-musl-aarch64.so.1`).
#
# Output: ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/libOMX_Core.z.so
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_C="$SCRIPT_DIR/hmos7_omx_vidc.c"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR"

for req in \
    "$SRC_C" \
    "$CACHE_DIR/third_party_openmax/api/1.1.2/OMX_Core.h" \
    "$CACHE_DIR/third_party_openmax/api/1.1.2/codec_omx_ext.h" \
    "$H7_DIR/system.img"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-omx-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SRC_C" "$TMP_STAGE/hoa_src/hmos6_omx_vidc.c"

echo "[HMOS7-omx] Extracting HMOS7 libc.so (ld-musl-aarch64.so.1) RO..."
python3 -B - "$H7_DIR" "$TMP_STAGE/syslibs" <<'PY'
import pathlib, posixpath, stat, sys
sys.path.insert(0, str(pathlib.Path.cwd() / 'tools'))
from vm_lab.erofs import ErofsImage

h7, out_d = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
sys_img = ErofsImage(h7 / 'system.img')

cur = '/system/lib/ld-musl-aarch64.so.1'
for _ in range(6):
    ino = sys_img.lookup(cur)
    if stat.S_ISLNK(ino.mode):
        tgt = sys_img.read_file(cur).decode('utf-8').strip()
        cur = tgt if tgt.startswith('/') else posixpath.normpath(posixpath.join(posixpath.dirname(cur), tgt))
    else:
        break
data = sys_img.read_file(cur)
assert data[:4] == b'\x7fELF', f'not ELF: {cur}'
(out_d / 'libc.so').write_bytes(data)
print(f'  extracted libc.so ({len(data)} B)')
PY

echo "[HMOS7-omx] Compiling libOMX_Core.z.so in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld linux-headers binutils

clang -std=c11 -O2 -fPIC -fvisibility=hidden \
    -fno-stack-protector -mno-outline-atomics \
    -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -D__MUSL__ \
    -Wall -Wextra -Werror \
    -I/src/third_party_openmax/api/1.1.2 \
    -I/src/drivers_peripheral/codec/interfaces/include \
    -shared -nostdlib -fuse-ld=lld \
    -Wl,-z,now -Wl,--no-undefined -Wl,--pack-dyn-relocs=none \
    -Wl,--hash-style=both -Wl,-z,max-page-size=4096 \
    -Wl,--enable-new-dtags -Wl,-soname,libOMX_Core.z.so \
    /hoa_src/hmos6_omx_vidc.c \
    -L/syslibs -l:libc.so \
    -o /out/libOMX_Core.z.so

llvm-strip --strip-unneeded /out/libOMX_Core.z.so
ls -lh /out/libOMX_Core.z.so
readelf -d -W /out/libOMX_Core.z.so | grep -E "NEEDED|SONAME|RELR|VERNEED" || true
readelf --dyn-syms -W /out/libOMX_Core.z.so | grep -E "OMX_|cfi_slowpath|__errno" || true
'

cp -f "$TMP_STAGE/out/libOMX_Core.z.so" "$LAB_DIR/libOMX_Core.z.so"
chmod 644 "$LAB_DIR/libOMX_Core.z.so"
ls -lh "$LAB_DIR/libOMX_Core.z.so"
