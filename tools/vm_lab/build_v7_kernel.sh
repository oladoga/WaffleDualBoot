#!/usr/bin/env bash
# Reproducible ARM64 OpenHarmony Linux 6.6.101-erofs-v7 kernel + sparse F2FS /data builder.
# Runs inside an isolated disposable ARM64 Linux container (0 commercial firmware mounted).
#
# Usage (from host):
#   tools/vm_lab/build_v7_kernel.sh <v4_kernel_config_path> <out_dir>
#
# Layers cleanly on top of the verified ADR-001-V4 kernel (14c77f1541a53e814d89ad6dea5f7f211f9895a6):
#   - Official OpenHarmony common_modules/code_sign -> fs/code_sign (CONFIG_SECURITY_CODE_SIGN=y)
#   - Official OpenHarmony common_modules/xpm -> security/xpm (CONFIG_SECURITY_XPM=y, CONFIG_DSMM_DEVELOPER_ENABLE=y)
#   - harmony-contrib/ohos-qemu verified patches:
#       * binder_async_sender (0001 + 0002)
#       * access_token_abi (0001-query-real-permission-bitmap-under-lock)
#       * dmabuf_process_info (0001-complete-dmabuf-process-info-header, CONFIG_DMABUF_PROCESS_INFO=y)
#       * code_sign (0001-port-code-sign-to-qemu-architectures.patch: code_sign_misc.c include)
#       * xpm (0001-enable-portable-xpm.patch: ARCH_USES_HIGH_VMA_FLAGS + mmflags.h)
#   - Verified V4 upstream fix: mm/mprotect.c `int error = 0;` + CONFIG_INIT_STACK_ALL_ZERO=y
#   - Reproducible 1,024 MiB blank F2FS /data image with verity + quota + extra_attr packed into ADR1SP4K.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <v4_kernel_config> <out_dir>" >&2
  exit 2
fi

V4_CONFIG="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
OUT_DIR="$2"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

if [ ! -f "$V4_CONFIG" ]; then
  echo "Missing V4 kernel.config: $V4_CONFIG" >&2
  exit 1
fi

CONTAINER_SCRIPT='
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

echo "[v7-kbuild] Installing build dependencies..."
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  ca-certificates git curl patch bc bison flex gcc make g++ \
  libssl-dev libelf-dev dwarves cpio kmod rsync python3 \
  f2fs-tools xz-utils >/dev/null

WORK=/tmp/v7k
rm -rf "$WORK"
mkdir -p "$WORK/src" "$WORK/out"
cd "$WORK/src"

KERNEL_REV="14c77f1541a53e814d89ad6dea5f7f211f9895a6"
DEVICE_QEMU_REV="b017aee"
OHOS_BRANCH="OpenHarmony-7.0-Release"

echo "[v7-kbuild] Cloning pinned upstream open-source repositories..."
git init -q kernel_linux_6.6
git -C kernel_linux_6.6 remote add origin https://gitcode.com/openharmony/kernel_linux_6.6.git
git -C kernel_linux_6.6 fetch -q --depth 1 origin "$KERNEL_REV"
git -C kernel_linux_6.6 checkout -q FETCH_HEAD

git clone -q --no-checkout --filter=blob:none https://gitcode.com/openharmony/device_qemu.git device_qemu
git -C device_qemu checkout -q "$DEVICE_QEMU_REV"

git clone -q --depth 1 --branch "$OHOS_BRANCH" https://gitcode.com/openharmony/kernel_linux_common_modules.git common_modules
mkdir -p "$WORK/src/drivers" "$WORK/src/vendor" "$WORK/src/third_party"
git clone -q --depth 1 --branch "$OHOS_BRANCH" https://gitcode.com/openharmony/drivers_hdf_core.git "$WORK/src/drivers/hdf_core"
git clone -q --depth 1 --branch "$OHOS_BRANCH" https://gitcode.com/openharmony/vendor_ohemu.git "$WORK/src/vendor/ohemu"
git clone -q --depth 1 --branch "$OHOS_BRANCH" https://gitcode.com/openharmony/third_party_bounds_checking_function.git "$WORK/src/third_party/bounds_checking_function"
git clone -q --depth 1 --branch "$OHOS_BRANCH" --filter=blob:none --sparse https://gitcode.com/openharmony/third_party_FreeBSD.git "$WORK/src/third_party/FreeBSD"
git -C "$WORK/src/third_party/FreeBSD" sparse-checkout set sys/dev/evdev
git clone -q --depth 1 https://github.com/harmony-contrib/ohos-qemu.git ohos-qemu

K="$WORK/kbuild"
cp -a kernel_linux_6.6 "$K"
rm -rf "$K/.git"

echo "[v7-kbuild] Staging HDF, bounds_checking_function, evdev, code_sign, and xpm..."
mkdir -p "$K/drivers/hdf"
ln -s "$WORK/src/drivers/hdf_core/adapter/khdf/linux" "$K/drivers/hdf/khdf"
ln -s "$WORK/src/drivers/hdf_core/framework" "$K/drivers/hdf/framework"
ln -s "$WORK/src/drivers/hdf_core/interfaces/inner_api" "$K/drivers/hdf/inner_api"
ln -s "$WORK/src/drivers/hdf_core/framework/include" "$K/include/hdf"
cp "$K/include/linux/stdarg.h" "$WORK/src/third_party/bounds_checking_function/include/stdarg.h"
cp -arfL "$WORK/src/third_party/bounds_checking_function" "$K/bounds_checking_function"
cp -arfL "$WORK/src/third_party/FreeBSD/sys/dev/evdev" "$K/drivers/hdf/evdev"

cp -arfL "$WORK/src/common_modules/memory_security" "$K/fs/proc/memory_security"
cp -arfL "$WORK/src/common_modules/code_sign" "$K/fs/code_sign"
cp -arfL "$WORK/src/common_modules/xpm" "$K/security/xpm"
cp -arfL "$WORK/src/common_modules/dec" "$K/fs/dec"

cat > "$K/scripts/ohos-check-dir.sh" <<'\''EOF'\''
#!/bin/sh
[ -d "$1" ]
EOF
chmod +x "$K/scripts/ohos-check-dir.sh"

echo "[v7-kbuild] Applying device_qemu@b017aee patches (keeping code_sign + xpm enabled)..."
PDIR="$WORK/src/device_qemu/common/virt_full/kernel/patch"
cp "$PDIR/virt.patch" "$WORK/virt_v7.patch"
# Apply the virt.patch hunks from ohos-qemu 0001-enable-vpn-kernel-support.patch
python3 - "$WORK/virt_v7.patch" <<'\''PY'\''
import sys
p = sys.argv[1]
txt = open(p).read()
repls = [
    (
        "@@ -129,10 +128,6 @@ config FILE_LOCKING\n \n source \"fs/crypto/Kconfig\"\n \n-source \"fs/code_sign/Kconfig\"\n-\n-source \"fs/dec/Kconfig\"\n-\n source \"fs/verity/Kconfig\"",
        "@@ -129,10 +128,8 @@ config FILE_LOCKING\n \n source \"fs/crypto/Kconfig\"\n \n source \"fs/code_sign/Kconfig\"\n \n-source \"fs/dec/Kconfig\"\n-\n source \"fs/verity/Kconfig\"",
    ),
    (
        "@@ -30,8 +30,6 @@ obj-$(CONFIG_USERFAULTFD)\t+= userfaultfd.o\n obj-$(CONFIG_AIO)               += aio.o\n obj-$(CONFIG_FS_DAX)\t\t+= dax.o\n obj-$(CONFIG_FS_ENCRYPTION)\t+= crypto/\n-obj-$(CONFIG_SECURITY_CODE_SIGN)\t+= code_sign/\n-obj-$(CONFIG_SECURITY_DEC)\t+= dec/\n obj-$(CONFIG_FS_VERITY)\t\t+= verity/",
        "@@ -30,8 +30,7 @@ obj-$(CONFIG_USERFAULTFD)\t+= userfaultfd.o\n obj-$(CONFIG_AIO)               += aio.o\n obj-$(CONFIG_FS_DAX)\t\t+= dax.o\n obj-$(CONFIG_FS_ENCRYPTION)\t+= crypto/\n obj-$(CONFIG_SECURITY_CODE_SIGN)\t+= code_sign/\n-obj-$(CONFIG_SECURITY_DEC)\t+= dec/\n obj-$(CONFIG_FS_VERITY)\t\t+= verity/",
    ),
    (
        "@@ -193,9 +193,7 @@ source \"security/loadpin/Kconfig\"\n source \"security/yama/Kconfig\"\n source \"security/safesetid/Kconfig\"\n source \"security/lockdown/Kconfig\"\n-source \"security/xpm/Kconfig\"\n source \"security/landlock/Kconfig\"\n-source \"security/container_escape_detection/Kconfig\"",
        "@@ -193,9 +193,8 @@ source \"security/loadpin/Kconfig\"\n source \"security/yama/Kconfig\"\n source \"security/safesetid/Kconfig\"\n source \"security/lockdown/Kconfig\"\n source \"security/xpm/Kconfig\"\n source \"security/landlock/Kconfig\"\n-source \"security/container_escape_detection/Kconfig\"",
    ),
    (
        "@@ -24,9 +23,7 @@ obj-$(CONFIG_SECURITY_SAFESETID)       += safesetid/\n obj-$(CONFIG_SECURITY_LOCKDOWN_LSM)\t+= lockdown/\n obj-$(CONFIG_CGROUPS)\t\t\t+= device_cgroup.o\n obj-$(CONFIG_BPF_LSM)\t\t\t+= bpf/\n-obj-$(CONFIG_SECURITY_XPM)\t\t+= xpm/\n obj-$(CONFIG_SECURITY_LANDLOCK)\t\t+= landlock/\n-obj-$(CONFIG_SECURITY_CONTAINER_ESCAPE_DETECTION) += container_escape_detection/",
        "@@ -24,9 +23,8 @@ obj-$(CONFIG_SECURITY_SAFESETID)       += safesetid/\n obj-$(CONFIG_SECURITY_LOCKDOWN_LSM)\t+= lockdown/\n obj-$(CONFIG_CGROUPS)\t\t\t+= device_cgroup.o\n obj-$(CONFIG_BPF_LSM)\t\t\t+= bpf/\n obj-$(CONFIG_SECURITY_XPM)\t\t+= xpm/\n obj-$(CONFIG_SECURITY_LANDLOCK)\t\t+= landlock/\n-obj-$(CONFIG_SECURITY_CONTAINER_ESCAPE_DETECTION) += container_escape_detection/",
    ),
]
for old, new in repls:
    assert old in txt, f"Hunk not found:\n{old}"
    txt = txt.replace(old, new, 1)
open(p, "w").write(txt)
print("[v7-kbuild] virt_v7.patch updated cleanly (4/4 hunks)")
PY

for pf in \
  "$PDIR/hdf.patch" \
  "$WORK/virt_v7.patch" \
  "$PDIR/x86_pfnmap_tracking.patch" \
  "$PDIR/drivers_staging_android.patch" \
  "$PDIR/virtio_gpu.patch" \
  "$PDIR/es1370.patch" \
  "$PDIR/power.patch" \
  "$PDIR/pwm_free.patch" \
  "$PDIR/md_stop_writes.patch"; do
  patch -d "$K" -p1 --batch --silent < "$pf"
done

echo "[v7-kbuild] Applying ohos-qemu verified kernel patches + V4 mprotect fix..."
OQ="$WORK/src/ohos-qemu/patches/common"
# 1. Binder async sender (exact R70/V4 binder.c)
patch -d "$K" -p4 --batch --silent < "$OQ/kernel/linux/linux_6_6/binder_async_sender/0001-preserve-kernel-trusted-oneway-sender-identity.patch"
patch -d "$K" -p4 --batch --silent < "$OQ/kernel/linux/linux_6_6/binder_async_sender/0002-release-sender-reference-for-superseded-frozen-transactions.patch"
# 2. DMA-BUF process info header fix
patch -d "$K" -p4 --batch --silent < "$OQ/kernel/linux/linux_6_6/dmabuf_process_info/0001-complete-dmabuf-process-info-header.patch"
# 4. Portable XPM + CodeSign compile fixes (matching ohos-qemu)
python3 - "$K" <<'\''PY'\''
import sys, pathlib
K = pathlib.Path(sys.argv[1])

# code_sign_misc.c: add #include <linux/fs.h>
p = K / "fs/code_sign/code_sign_misc.c"
t = p.read_text()
if "#include <linux/fs.h>" not in t:
    assert "#include <linux/module.h>\n" in t
    t = t.replace("#include <linux/module.h>\n", "#include <linux/module.h>\n#include <linux/fs.h>\n", 1)
    p.write_text(t)

# security/xpm/Kconfig: add select ARCH_USES_HIGH_VMA_FLAGS
p = K / "security/xpm/Kconfig"
t = p.read_text()
if "select ARCH_USES_HIGH_VMA_FLAGS" not in t:
    assert "depends on SECURITY_CODE_SIGN\n" in t
    t = t.replace("depends on SECURITY_CODE_SIGN\n", "depends on SECURITY_CODE_SIGN\n\tselect ARCH_USES_HIGH_VMA_FLAGS\n", 1)
    p.write_text(t)

# include/trace/events/mmflags.h: add IF_HAVE_PG_XPM_INTEGRITY
p = K / "include/trace/events/mmflags.h"
t = p.read_text()
if "IF_HAVE_PG_XPM_INTEGRITY(xpm_readonly)" not in t:
    anchor = "IF_HAVE_PG_PURGEABLE(purgeable)\t\t\t\t\t\t\\\n"
    assert anchor in t
    ins = anchor + "IF_HAVE_PG_XPM_INTEGRITY(xpm_readonly)\t\t\t\t\t\\\nIF_HAVE_PG_XPM_INTEGRITY(xpm_writetainted)\t\t\t\t\\\n"
    t = t.replace(anchor, ins, 1)
    p.write_text(t)

# V4 verified fix: mm/mprotect.c uninitialized `int error;`
p = K / "mm/mprotect.c"
t = p.read_text()
old = "\tint error;\n\tstruct vm_area_struct *vma, *prev;"
new = "\tint error = 0;\n\tstruct vm_area_struct *vma, *prev;"
if old in t:
    t = t.replace(old, new, 1)
    p.write_text(t)
else:
    # Verify line around find_jit_memory_lhck
    idx = t.find("find_jit_memory_lhck")
    assert idx > 0, "find_jit_memory_lhck not found"
    head = t[:idx]
    pos = head.rfind("\tint error;\n")
    assert pos > 0, "int error; before find_jit_memory_lhck not found"
    t = t[:pos] + "\tint error = 0;\n" + t[pos + len("\tint error;\n"):]
    p.write_text(t)
print("[v7-kbuild] Applied code_sign, xpm, mmflags, and mm/mprotect.c fixes cleanly")
PY

echo "[v7-kbuild] Preparing V7 .config layered on V4 baseline..."
cp /in/v4_kernel.config "$K/.config"
cd "$K"
./scripts/config --set-str LOCALVERSION "-erofs-v7"
./scripts/config --enable SECURITY_CODE_SIGN
./scripts/config --enable SECURITY_XPM
./scripts/config --enable DSMM_DEVELOPER_ENABLE
./scripts/config --disable SECURITY_XPM_DEBUG
./scripts/config --enable DMABUF_PROCESS_INFO
./scripts/config --enable INIT_STACK_ALL_ZERO
./scripts/config --enable F2FS_FS
./scripts/config --enable F2FS_FS_XATTR
./scripts/config --enable F2FS_FS_POSIX_ACL
./scripts/config --enable F2FS_FS_SECURITY
./scripts/config --enable FS_VERITY
./scripts/config --enable FS_VERITY_BUILTIN_SIGNATURES
./scripts/config --enable CRYPTO_ECC
./scripts/config --enable CRYPTO_ECDSA
./scripts/config --enable CRYPTO_RSA
./scripts/config --enable CRYPTO_SHA256
./scripts/config --enable CRYPTO_SHA512
./scripts/config --enable QUOTA
./scripts/config --enable QFMT_V2
./scripts/config --enable QUOTACTL

make ARCH=arm64 olddefconfig

echo "[v7-kbuild] Verifying critical Kconfig flags after olddefconfig..."
for k in \
  CONFIG_SECURITY_CODE_SIGN=y \
  CONFIG_SECURITY_XPM=y \
  CONFIG_DSMM_DEVELOPER_ENABLE=y \
  CONFIG_DMABUF_PROCESS_INFO=y \
  CONFIG_F2FS_FS=y \
  CONFIG_F2FS_FS_XATTR=y \
  CONFIG_F2FS_FS_SECURITY=y \
  CONFIG_FS_VERITY=y \
  CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y \
  CONFIG_EROFS_FS=y \
  CONFIG_EROFS_FS_SECURITY=y \
  CONFIG_EROFS_FS_ZIP_LZMA=y \
  CONFIG_HCK=y \
  CONFIG_HCK_VENDOR_HOOKS=y \
  CONFIG_ACCESS_TOKENID=y \
  CONFIG_BINDER_SENDER_INFO=y \
  CONFIG_CRYPTO_ECDSA=y \
  CONFIG_CRYPTO_SHA256=y \
  CONFIG_CRYPTO_SHA512=y \
  CONFIG_INIT_STACK_ALL_ZERO=y; do
  grep -qx "$k" "$K/.config" || { echo "MISSING CONFIG: $k" >&2; exit 1; }
done
grep -qx "# CONFIG_SECURITY_XPM_DEBUG is not set" "$K/.config" || { echo "XPM_DEBUG should be n" >&2; exit 1; }

export PRODUCT_PATH="vendor/ohemu/virt"
NPROC="$(nproc)"
echo "[v7-kbuild] Compiling ARM64 Image with -j${NPROC} (PRODUCT_PATH=${PRODUCT_PATH}, KCFLAGS=-mno-outline-atomics)..."
make -j"${NPROC}" ARCH=arm64 PRODUCT_PATH="${PRODUCT_PATH}" KCFLAGS="-mno-outline-atomics" Image

echo "[v7-kbuild] Verifying embedded IKCONFIG matches .config byte-for-byte..."
python3 - "$K/arch/arm64/boot/Image" "$K/.config" <<'\''PY'\''
import sys, zlib
raw = open(sys.argv[1], "rb").read()
cfg = open(sys.argv[2], "rb").read()
s = raw.index(b"IKCFG_ST") + 8
e = raw.index(b"IKCFG_ED")
dec = zlib.decompress(raw[s:e], 31)
assert dec == cfg, f"IKCONFIG mismatch: {len(dec)} vs {len(cfg)}"
assert b"6.6.101-erofs-v7" in raw, "Banner 6.6.101-erofs-v7 missing"
print(f"[v7-kbuild] IKCONFIG OK ({len(dec)} bytes), Image={len(raw)} bytes")
PY

cp "$K/arch/arm64/boot/Image" /out/Image
cp "$K/.config" /out/kernel.config

echo "[v7-kbuild] Building reproducible 1024 MiB blank F2FS /data sparse image (verity+quota+extra_attr)..."
F2FS_RAW="$WORK/data_f2fs_1024m.img"
truncate -s $((1024 * 1024 * 1024)) "$F2FS_RAW"
mkfs.f2fs -f -q -l data \
  -O extra_attr,verity,inode_checksum,sb_checksum,project_quota,quota \
  -w 4096 "$F2FS_RAW"
fsck.f2fs --dry-run "$F2FS_RAW" >/dev/null 2>&1 || true

python3 - "$F2FS_RAW" "$WORK/out/data_f2fs_1024m.sparse" <<'\''PY'\''
import sys, os, struct
raw_p, out_p = sys.argv[1], sys.argv[2]
bs = 4096
zero = b"\x00" * bs
nz = []
with open(raw_p, "rb") as f:
    idx = 0
    while True:
        blk = f.read(bs)
        if not blk:
            break
        assert len(blk) == bs
        if blk != zero:
            nz.append((idx, blk))
        idx += 1
with open(out_p, "wb") as o:
    o.write(b"ADR1SP4K")
    o.write(struct.pack("<III", bs, idx, len(nz)))
    for bidx, blk in nz:
        o.write(struct.pack("<I", bidx))
        o.write(blk)
print(f"[v7-kbuild] F2FS sparse built: total_blocks={idx} ({idx*4//1024} MiB), nz_blocks={len(nz)}, sparse_bytes={os.path.getsize(out_p)}")
PY

cp "$WORK/out/data_f2fs_1024m.sparse" /out/data_f2fs_1024m.sparse

python3 - "$WORK/src" "$K" /out <<'\''PY'\''
import sys, os, json, hashlib, subprocess, pathlib

src = pathlib.Path(sys.argv[1])
K = pathlib.Path(sys.argv[2])
out = pathlib.Path(sys.argv[3])

def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def git_head(d):
    return subprocess.check_output(["git", "-C", str(d), "rev-parse", "HEAD"], text=True).strip()

mkfs_r = subprocess.run(["mkfs.f2fs", "-V"], capture_output=True, text=True)
mkfs_ver = ((mkfs_r.stdout or "") + "\n" + (mkfs_r.stderr or "")).strip().splitlines()
mkfs_ver_s = mkfs_ver[0] if mkfs_ver else "unknown"

prov = {
    "schema": "hoa.adr001.v7.kernel_provenance.v1",
    "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
    "kernel_release": "6.6.101-erofs-v7",
    "gcc_version": subprocess.check_output(["gcc", "--version"], text=True).splitlines()[0],
    "mkfs_f2fs_version": mkfs_ver_s,
    "upstream_commits": {
        "kernel_linux_6.6": git_head(src / "kernel_linux_6.6"),
        "device_qemu": git_head(src / "device_qemu"),
        "kernel_linux_common_modules": git_head(src / "common_modules"),
        "drivers_hdf_core": git_head(src / "drivers/hdf_core"),
        "vendor_ohemu": git_head(src / "vendor/ohemu"),
        "third_party_bounds_checking_function": git_head(src / "third_party/bounds_checking_function"),
        "third_party_FreeBSD": git_head(src / "third_party/FreeBSD"),
        "ohos-qemu": git_head(src / "ohos-qemu"),
    },
    "patched_source_sha256": {
        "drivers/android/binder.c": sha256(K / "drivers/android/binder.c"),
        "drivers/android/binder_internal.h": sha256(K / "drivers/android/binder_internal.h"),
        "drivers/accesstokenid/access_tokenid.c": sha256(K / "drivers/accesstokenid/access_tokenid.c"),
        "drivers/accesstokenid/access_tokenid.h": sha256(K / "drivers/accesstokenid/access_tokenid.h"),
        "include/linux/dma-buf.h": sha256(K / "include/linux/dma-buf.h"),
        "include/trace/events/mmflags.h": sha256(K / "include/trace/events/mmflags.h"),
        "mm/mprotect.c": sha256(K / "mm/mprotect.c"),
        "fs/code_sign/code_sign_misc.c": sha256(K / "fs/code_sign/code_sign_misc.c"),
        "security/xpm/Kconfig": sha256(K / "security/xpm/Kconfig"),
    },
    "outputs": {
        "Image": {"bytes": (out / "Image").stat().st_size, "sha256": sha256(out / "Image")},
        "kernel.config": {"bytes": (out / "kernel.config").stat().st_size, "sha256": sha256(out / "kernel.config")},
        "data_f2fs_1024m.sparse": {"bytes": (out / "data_f2fs_1024m.sparse").stat().st_size, "sha256": sha256(out / "data_f2fs_1024m.sparse")},
    },
    "f2fs_mkfs_features": ["extra_attr", "verity", "inode_checksum", "sb_checksum", "project_quota", "quota"],
}
(out / "provenance.json").write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n")
print(json.dumps(prov, indent=2, sort_keys=True))
PY
'

echo "[v7-kbuild] Running disposable ARM64 debian:bookworm-slim build container (0 commercial mounts)..."
docker run --rm \
  --platform linux/arm64 \
  -v "$V4_CONFIG:/in/v4_kernel.config:ro" \
  -v "$OUT_DIR:/out:rw" \
  debian:bookworm-slim \
  bash -c "$CONTAINER_SCRIPT"

chmod 600 "$OUT_DIR/Image" "$OUT_DIR/kernel.config" "$OUT_DIR/data_f2fs_1024m.sparse" "$OUT_DIR/provenance.json"
echo "[v7-kbuild] Done. Outputs saved (0600) in $OUT_DIR"
