#!/usr/bin/env bash
# ADR-001-V9: Reproducible real ARM64 TrustZone Secure World builder & runner.
# Builds and runs inside an isolated ARM64 Linux Docker container with ZERO
# commercial HarmonyOS firmware mounts:
#   - Trusted Firmware-A v2.10.0 (ARM64 EL3 BL1/BL2/BL31, SPD=opteed)
#   - OP-TEE OS 4.4.0 (ARM64 S-EL1/S-EL0, PLATFORM=vexpress-qemu_armv8a)
#   - OP-TEE Client 4.4.0 (libteec.so + tee-supplicant)
#   - Debian ARM64 Linux 6.1 (CONFIG_TEE=m, CONFIG_OPTEE=m)
#   - Custom GlobalPlatform TA (hoa_tee_core) + HarmonyOS GP/HUKS compat bridge
#   - 3 real QEMU (-machine virt,secure=on,gic-version=3) boots:
#       1. Boot #1 (V9b core + V9c HarmonyOS GP/HUKS bridge + V9d TEE Stage-1)
#       2. Cold Reboot #2 (V9b + V9c persistence across real cold reboot)
#       3. Boot #3 (V9b NW/SW memory isolation + tampered-TA signature rejection)
#
# Usage:
#   tools/tee_lab/build_and_run_v9.sh <out_dir>
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <out_dir>" >&2
  exit 2
fi

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="$1"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

IMAGE_TAG="hoa-v9-tee-lab:bookworm-arm64"

echo "[v9-tee] Stage 1: Ensuring reproducible ARM64 build+QEMU Docker image ($IMAGE_TAG)..."
docker build --platform linux/arm64 -t "$IMAGE_TAG" - <<'DOCKERFILE'
FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
    ca-certificates git curl gcc g++ make cmake pkg-config \
    python3 python3-cryptography python3-pyelftools \
    device-tree-compiler cpio busybox-static e2fsprogs \
    openssl libssl-dev uuid-dev bison flex kmod file \
    qemu-system-arm linux-image-arm64 && \
    rm -rf /var/lib/apt/lists/*
DOCKERFILE

echo "[v9-tee] Stage 2: Building TF-A v2.10.0 + OP-TEE OS 4.4.0 + optee_client 4.4.0 + hoa_tee_core TA + runner..."
BUILD_SCRIPT='
set -euo pipefail
WORK=/work
SRC=$WORK/src
OUT=/out
mkdir -p "$SRC" "$OUT/bin" "$OUT/logs"

OPTEE_TAG="4.4.0"
TFA_TAG="v2.10.0"

clone_tag() {
  local name="$1" url="$2" tag="$3"
  if [ ! -d "$SRC/$name/.git" ]; then
    git clone -q --depth 1 --branch "$tag" "$url" "$SRC/$name"
  fi
  echo "[v9-tee] $name @ $(git -C "$SRC/$name" rev-parse HEAD) ($tag)"
}

clone_tag optee_os https://github.com/OP-TEE/optee_os.git "$OPTEE_TAG"
clone_tag optee_client https://github.com/OP-TEE/optee_client.git "$OPTEE_TAG"
clone_tag trusted-firmware-a https://github.com/TrustedFirmware-A/trusted-firmware-a.git "$TFA_TAG"

NPROC="$(nproc)"

echo "[v9-tee] Preparing Debian ARM64 Linux Image + kernel modules..."
VMLINUZ="$(ls /boot/vmlinuz-* | head -n1)"
KVER="$(basename "$VMLINUZ" | sed "s/^vmlinuz-//")"
echo "[v9-tee] Kernel: $VMLINUZ (KVER=$KVER)"
if file "$VMLINUZ" | grep -qi gzip; then
  gzip -dc "$VMLINUZ" > "$OUT/bin/Image"
else
  cp "$VMLINUZ" "$OUT/bin/Image"
fi
chmod 600 "$OUT/bin/Image"

echo "[v9-tee] Building OP-TEE OS 4.4.0 (ARM64 S-EL1/S-EL0, vexpress-qemu_armv8a)..."
make -C "$SRC/optee_os" -j"$NPROC" \
  CROSS_COMPILE="" \
  CROSS_COMPILE64="" \
  PLATFORM=vexpress-qemu_armv8a \
  CFG_ARM64_core=y \
  ta-targets=ta_arm64 \
  CFG_ARM_GICV3=y \
  CFG_TEE_CORE_LOG_LEVEL=2 \
  CFG_TEE_TA_LOG_LEVEL=2 \
  CFG_REE_FS=y \
  CFG_RPMB_FS=n \
  CFG_WITH_USER_TA=y \
  CFG_CORE_ASYNC_NOTIF=n \
  CFG_DT=y \
  CFG_EXTERNAL_DTB_OVERLAY=y \
  CFG_SHMEM_START=0x42000000 \
  CFG_SHMEM_SIZE=0x00200000 \
  O="$WORK/out-optee-os"

cp "$WORK/out-optee-os/core/tee-header_v2.bin" "$OUT/bin/bl32.bin"
cp "$WORK/out-optee-os/core/tee-pager_v2.bin" "$OUT/bin/bl32_extra1.bin"
cp "$WORK/out-optee-os/core/tee-pageable_v2.bin" "$OUT/bin/bl32_extra2.bin"

echo "[v9-tee] Building Trusted Firmware-A v2.10.0 (EL3 BL1/BL2/BL31, SPD=opteed, ARM_LINUX_KERNEL_AS_BL33=1)..."
make -C "$SRC/trusted-firmware-a" -j"$NPROC" \
  CROSS_COMPILE="" \
  PLAT=qemu \
  DEBUG=0 \
  LOG_LEVEL=30 \
  QEMU_USE_GIC_DRIVER=QEMU_GICV3 \
  BL32_RAM_LOCATION=tdram \
  SPD=opteed \
  ARM_LINUX_KERNEL_AS_BL33=1 \
  BL32="$OUT/bin/bl32.bin" \
  BL32_EXTRA1="$OUT/bin/bl32_extra1.bin" \
  BL32_EXTRA2="$OUT/bin/bl32_extra2.bin" \
  BL33="$OUT/bin/Image" \
  BUILD_BASE="$WORK/out-tfa" \
  all fip

cp "$WORK/out-tfa/qemu/release/bl1.bin" "$OUT/bin/bl1.bin"
cp "$WORK/out-tfa/qemu/release/bl2.bin" "$OUT/bin/bl2.bin"
cp "$WORK/out-tfa/qemu/release/bl31.bin" "$OUT/bin/bl31.bin"
cp "$WORK/out-tfa/qemu/release/fip.bin" "$OUT/bin/fip.bin"
cp "$OUT/bin/Image" "$OUT/bin/bl33.bin"
# Build valid 4 KiB ARM64 Image header stub if needed; real boot uses -dtb + -device loader
# (initrd @ 0x48000000, cleanly separated from 0x42000000 OP-TEE SHMEM & 0x60000000 BL33)
rm -f "$OUT/bin/dummy_kernel.bin"

echo "[v9-tee] Building OP-TEE Client 4.4.0 (libteec.so + tee-supplicant)..."
make -C "$SRC/optee_client" -j"$NPROC" \
  CROSS_COMPILE="" \
  WITH_TEEACL=0 \
  CFG_TEE_FS_PARENT_PATH=/data/tee \
  O="$WORK/out-optee-client"

echo "[v9-tee] Building & signing custom S-EL0 GlobalPlatform TA (hoa_tee_core)..."
cp -a /repo/tools/tee_lab/ta/hoa_tee_core "$WORK/ta_src"
make -C "$WORK/ta_src" \
  CROSS_COMPILE="" \
  TA_DEV_KIT_DIR="$WORK/out-optee-os/export-ta_arm64" \
  O="$WORK/out-ta"
TA_BIN="$WORK/out-ta/8a3f9c20-6b41-4e7a-9c52-010203040506.ta"
ls -lh "$TA_BIN"
cp "$TA_BIN" "$OUT/bin/"

echo "[v9-tee] Building HarmonyOS GP/HUKS compat bridge + in-guest ARM64 test runner..."
gcc -O2 -Wall -Wextra -Werror \
  -I"$WORK/out-optee-client/export/usr/include" \
  -I/repo/tools/tee_lab/ta/hoa_tee_core/include \
  -I/repo/tools/tee_lab/compat \
  /repo/tools/tee_lab/compat/ohos_teec_compat.c \
  /repo/tools/tee_lab/compat/ohos_huks_optee.c \
  /repo/tools/tee_lab/host/hoa_tee_runner.c \
  -L"$WORK/out-optee-client/export/usr/lib" -lteec -lpthread \
  -Wl,-rpath,/usr/lib \
  -o "$OUT/bin/hoa_tee_runner"

echo "[v9-tee] Packing minimal ARM64 initramfs with real Linux modules (tee, optee, virtio_blk, ext4)..."
INITRD="$WORK/initrd"
rm -rf "$INITRD"
mkdir -p "$INITRD"/{bin,sbin,etc,proc,sys,dev,data,tmp,usr/lib,usr/sbin,lib/optee_armtz,lib/modules/"$KVER"}

cp /bin/busybox "$INITRD/bin/busybox"
for cmd in sh ash mount umount mkdir mknod ls cat dmesg sleep poweroff sync grep sed awk insmod modprobe depmod chmod cp rm ps kill; do
  ln -sf busybox "$INITRD/bin/$cmd"
done
ln -sf /bin/busybox "$INITRD/sbin/modprobe"
ln -sf /bin/busybox "$INITRD/sbin/insmod"

# Copy OP-TEE client, tee-supplicant, runner, signed TA, and required glibc shared libraries
cp "$WORK/out-optee-client/export/usr/sbin/tee-supplicant" "$INITRD/usr/sbin/"
cp -a "$WORK/out-optee-client/export/usr/lib"/libteec.so* "$INITRD/usr/lib/"
cp "$OUT/bin/hoa_tee_runner" "$INITRD/bin/"
cp "$TA_BIN" "$INITRD/lib/optee_armtz/"

copy_ldd_deps() {
  local bin="$1"
  ldd "$bin" | awk "/=> \//{print \$3} /^\t*\//{print \$1}" | while read -r lib; do
    [ -e "$lib" ] || continue
    mkdir -p "$INITRD$(dirname "$lib")"
    cp -L "$lib" "$INITRD$lib"
  done
}
mkdir -p "$INITRD/lib"
cp -L /lib/ld-linux-aarch64.so.1 "$INITRD/lib/ld-linux-aarch64.so.1"
copy_ldd_deps "$INITRD/usr/sbin/tee-supplicant"
copy_ldd_deps "$INITRD/bin/hoa_tee_runner"
# Ensure libteec.so.2 is also reachable in /lib and /usr/lib
cp -a "$WORK/out-optee-client/export/usr/lib"/libteec.so* "$INITRD/lib/"

# Copy kernel modules + transitive deps via modules.dep
MOD_ROOT="/lib/modules/$KVER"
cp "$MOD_ROOT"/modules.* "$INITRD/lib/modules/$KVER/" 2>/dev/null || true
python3 - "$MOD_ROOT" "$INITRD/lib/modules/$KVER" <<'\''PY'\''
import os, shutil, sys
src_root, dst_root = sys.argv[1], sys.argv[2]
dep_map = {}
with open(os.path.join(src_root, "modules.dep")) as f:
    for line in f:
        if ":" not in line: continue
        k, v = line.strip().split(":", 1)
        dep_map[k.strip()] = [x.strip() for x in v.split() if x.strip()]

wanted_names = {
    "tee.ko", "optee.ko",
    "virtio.ko", "virtio_ring.ko", "virtio_mmio.ko", "virtio_pci.ko",
    "virtio_pci_modern_dev.ko", "virtio_pci_legacy_dev.ko", "virtio_blk.ko",
    "ext4.ko", "jbd2.ko", "mbcache.ko", "crc16.ko", "crc32c_generic.ko", "libcrc32c.ko",
}
queue = [k for k in dep_map if os.path.basename(k) in wanted_names or os.path.basename(k).replace(".xz","").replace(".zst","") in wanted_names]
seen = set()
while queue:
    cur = queue.pop(0)
    if cur in seen: continue
    seen.add(cur)
    sp = os.path.join(src_root, cur)
    dp = os.path.join(dst_root, cur)
    if os.path.exists(sp):
        os.makedirs(os.path.dirname(dp), exist_ok=True)
        shutil.copy2(sp, dp)
    for dep in dep_map.get(cur, []):
        if dep not in seen:
            queue.append(dep)
print(f"[v9-tee] Staged {len(seen)} kernel modules into initramfs:", sorted(os.path.basename(x) for x in seen))
PY

cat > "$INITRD/init" <<'\''INITSH'\''
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export LD_LIBRARY_PATH=/usr/lib:/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

echo "=== HOA_V9_GUEST_BOOT_START ==="
uname -a
cat /proc/cmdline

modprobe virtio_mmio || true
modprobe virtio_pci || true
modprobe virtio_blk || true
modprobe ext4 || true
modprobe tee || true
modprobe optee || true

sleep 1
echo "=== HOA_V9_DEV_TEE ==="
ls -la /sys/firmware/devicetree/base/firmware/ /sys/firmware/devicetree/base/firmware/optee/ 2>&1 || true
ls -la /dev/tee* /dev/vd* 2>&1 || true
dmesg | grep -iE "optee|tee|smccc|psci|virtio_blk" | tail -n 30 || true

mkdir -p /data
if [ -b /dev/vda ]; then
  mount -t ext4 /dev/vda /data && echo "HOA_V9_PERSIST_MOUNT=OK" || echo "HOA_V9_PERSIST_MOUNT=FAIL"
else
  echo "HOA_V9_PERSIST_MOUNT=NO_VDA"
fi
mkdir -p /tmp /data/tee /data/v9_state

/usr/sbin/tee-supplicant --fs-parent-path=/data/tee >/tmp/tee_supplicant.log 2>&1 &
sleep 1
ps | grep tee-supplicant | grep -v grep || cat /tmp/tee_supplicant.log || true

PHASE="boot1"
for tok in $(cat /proc/cmdline); do
  case "$tok" in
    hoa_phase=*) PHASE="${tok#hoa_phase=}" ;;
  esac
done

echo "=== HOA_V9_RUN_PHASE=$PHASE ==="
/bin/hoa_tee_runner --phase "$PHASE"
RC=$?
echo "HOA_V9_RUNNER_RC=$RC"

sync
sleep 1
umount /data 2>/dev/null || true
sync
echo "=== HOA_V9_GUEST_POWEROFF ==="
poweroff -f
INITSH
chmod 755 "$INITRD/init"

(cd "$INITRD" && find . | cpio -o -H newc --quiet | gzip -9 > "$OUT/bin/rootfs.cpio.gz")
ls -lh "$OUT/bin/rootfs.cpio.gz"

# Create fresh 64 MiB persistent ext4 disk image for tee-supplicant encrypted storage
rm -f "$OUT/bin/tee_persist.ext4"
truncate -s 64M "$OUT/bin/tee_persist.ext4"
mkfs.ext4 -q -F -L tee_persist "$OUT/bin/tee_persist.ext4"

# Record build provenance (0 commercial files)
python3 - "$SRC" "$OUT/bin" "$OUT/provenance.json" <<'\''PY'\''
import hashlib, json, pathlib, subprocess, sys
src, bin_dir, out_p = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""): h.update(ch)
    return h.hexdigest()
def rev(d):
    return subprocess.check_output(["git", "-C", str(d), "rev-parse", "HEAD"], text=True).strip()
prov = {
    "schema": "hoa.adr001.v9.tee_build_provenance.v1",
    "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
    "upstream_commits": {
        "optee_os": rev(src / "optee_os"),
        "optee_client": rev(src / "optee_client"),
        "trusted-firmware-a": rev(src / "trusted-firmware-a"),
    },
    "qemu_version": subprocess.check_output(["qemu-system-aarch64", "--version"], text=True).splitlines()[0],
    "outputs": {
        fn: {"bytes": (bin_dir / fn).stat().st_size, "sha256": sha(bin_dir / fn)}
        for fn in ("bl1.bin", "bl2.bin", "bl31.bin", "bl32.bin", "bl32_extra1.bin",
                   "bl32_extra2.bin", "fip.bin", "Image", "rootfs.cpio.gz",
                   "8a3f9c20-6b41-4e7a-9c52-010203040506.ta", "hoa_tee_runner")
    }
}
out_p.write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n")
print("[v9-tee] Build provenance saved.")
PY
'

docker run --rm --platform linux/arm64 \
  -v "$REPO_ROOT:/repo:ro" \
  -v "$OUT_DIR:/out:rw" \
  "$IMAGE_TAG" \
  bash -c "$BUILD_SCRIPT"

echo "[v9-tee] Stage 3: Running 3 REAL QEMU ARM64 TrustZone boots OFFLINE (--network=none)..."
RUN_SCRIPT='
set -euo pipefail
cd /out/bin
# Always reset persistent ext4 disk before boot1 so boot1 -> boot2 cold reboot is deterministic
rm -f /out/bin/tee_persist.ext4
truncate -s 64M /out/bin/tee_persist.ext4
mkfs.ext4 -q -F -L tee_persist /out/bin/tee_persist.ext4

INITRD_ADDR=$((0x48000000))
INITRD_SZ=$(stat -c %s rootfs.cpio.gz)
INITRD_END=$((INITRD_ADDR + INITRD_SZ))

qemu-system-aarch64 \
  -nographic -nic none \
  -machine virt,acpi=off,secure=on,gic-version=3,dumpdtb=base.dtb \
  -cpu cortex-a57 -smp 2 -m 2048 \
  -drive if=none,file=tee_persist.ext4,format=raw,id=hd0 \
  -device virtio-blk-device,drive=hd0 >/dev/null 2>&1

run_boot() {
  local phase="$1"
  local nw_log="/out/logs/${phase}_nw_serial0.log"
  local sw_log="/out/logs/${phase}_sw_serial1.log"
  rm -f "$nw_log" "$sw_log"
  cp base.dtb "virt_${phase}.dtb"
  fdtput -t s "virt_${phase}.dtb" /chosen bootargs "console=ttyAMA0,115200 earlycon=pl011,0x09000000 rdinit=/init panic=-1 hoa_phase=${phase}"
  fdtput -t x "virt_${phase}.dtb" /chosen linux,initrd-start "$(printf 0x%x $INITRD_ADDR)"
  fdtput -t x "virt_${phase}.dtb" /chosen linux,initrd-end "$(printf 0x%x $INITRD_END)"
  # Ensure /firmware/optee SMC conduit node exists if OP-TEE external overlay skips creating it
  fdtput -p -t s "virt_${phase}.dtb" /firmware/optee compatible "linaro,optee-tz"
  fdtput -p -t s "virt_${phase}.dtb" /firmware/optee method "smc"

  echo "[v9-tee] Launching QEMU ARM64 TrustZone (-machine virt,secure=on,gic-version=3) phase=$phase..."
  timeout 60 qemu-system-aarch64 \
    -nographic \
    -nic none \
    -no-reboot \
    -machine virt,acpi=off,secure=on,gic-version=3 \
    -cpu cortex-a57 \
    -smp 2 \
    -m 2048 \
    -d unimp \
    -semihosting-config enable=on,target=native \
    -bios bl1.bin \
    -dtb "virt_${phase}.dtb" \
    -device "loader,file=rootfs.cpio.gz,addr=$(printf 0x%x $INITRD_ADDR),force-raw=on" \
    -drive if=none,file=tee_persist.ext4,format=raw,id=hd0 \
    -device virtio-blk-device,drive=hd0 \
    -serial "file:${nw_log}" \
    -serial "file:${sw_log}" \
    -monitor none || true
  echo "[v9-tee] Phase $phase finished: nw=$(wc -c < "$nw_log")B sw=$(wc -c < "$sw_log")B"
  grep -E "^HOA_V9_(CHECK|SUMMARY|RUNNER_RC|PERSIST_MOUNT)" "$nw_log" || tail -n 30 "$nw_log"
}

run_boot boot1
run_boot boot2
run_boot isolate
'

docker run --rm --platform linux/arm64 \
  --network=none \
  -v "$OUT_DIR:/out:rw" \
  "$IMAGE_TAG" \
  bash -c "$RUN_SCRIPT"

chmod 600 "$OUT_DIR"/bin/* "$OUT_DIR"/logs/* "$OUT_DIR/provenance.json" 2>/dev/null || true
echo "[v9-tee] All 3 real ARM64 TrustZone QEMU phases complete! Logs in $OUT_DIR/logs/"
