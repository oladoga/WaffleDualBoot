#!/usr/bin/env bash
# ADR-001-V10: Build live ARM64 TrustZone OP-TEE Co-Processor rootfs & broker
# layered cleanly on top of V9's verified TF-A v2.10.0 + OP-TEE OS 4.4.0 +
# signed hoa_tee_core.ta (NEVER modifies ~/harmony-firmware/hoa-adr001-v9-tee/).
#
# Runs offline (--network=none) inside hoa-v9-tee-lab:bookworm-arm64!
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
V9_DIR="${1:-$HOME/harmony-firmware/hoa-adr001-v9-tee}"
V10_DIR="${2:-$HOME/harmony-firmware/hoa-adr001-v10-tee}"

for req in bl1.bin bl2.bin bl31.bin bl32.bin bl32_extra1.bin bl32_extra2.bin bl33.bin fip.bin Image 8a3f9c20-6b41-4e7a-9c52-010203040506.ta rootfs.cpio.gz; do
  if [ ! -f "$V9_DIR/bin/$req" ]; then
    echo "ERROR: missing V9 artifact $V9_DIR/bin/$req (run V9 first)" >&2
    exit 1
  fi
done

mkdir -p "$V10_DIR/bin" "$V10_DIR/logs"
chmod 700 "$V10_DIR" "$V10_DIR/bin" "$V10_DIR/logs"

for f in bl1.bin bl2.bin bl31.bin bl32.bin bl32_extra1.bin bl32_extra2.bin bl33.bin fip.bin Image 8a3f9c20-6b41-4e7a-9c52-010203040506.ta; do
  cp "$V9_DIR/bin/$f" "$V10_DIR/bin/$f"
  chmod 600 "$V10_DIR/bin/$f"
done

IMAGE_TAG="hoa-v9-tee-lab:bookworm-arm64"

echo "[v10-tee] Building v10_optee_broker + rootfs_v10.cpio.gz (with virtio_console.ko) offline..."
docker run --rm --platform linux/arm64 --network=none \
  -v "$REPO_ROOT:/repo:ro" \
  -v "$V9_DIR:/v9:ro" \
  -v "$V10_DIR:/out:rw" \
  "$IMAGE_TAG" \
  bash -euo pipefail -c '
WORK=/tmp/v10_build
rm -rf "$WORK" && mkdir -p "$WORK/initrd" "$WORK/inc"

# Unpack V9 initramfs to reuse exact optee_client 4.4.0 libteec.so + tee-supplicant + TA + modules
(cd "$WORK/initrd" && gzip -dc /v9/bin/rootfs.cpio.gz | cpio -idmu --quiet)

KVER="$(basename "$(ls /boot/vmlinuz-* | head -n1)" | sed "s/^vmlinuz-//")"
MOD_ROOT="/lib/modules/$KVER"

# Add virtio_console.ko (+ deps if any) into V10 initramfs
python3 - "$MOD_ROOT" "$WORK/initrd/lib/modules/$KVER" <<'\''PY'\''
import os, shutil, sys
src_root, dst_root = sys.argv[1], sys.argv[2]
dep_map = {}
with open(os.path.join(src_root, "modules.dep")) as f:
    for line in f:
        if ":" not in line: continue
        k, v = line.strip().split(":", 1)
        dep_map[k.strip()] = [x.strip() for x in v.split() if x.strip()]
queue = [k for k in dep_map if os.path.basename(k).startswith("virtio_console.ko")]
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
        if dep not in seen: queue.append(dep)
print("[v10-tee] Added modules:", sorted(os.path.basename(x) for x in seen))
PY

# Provide minimal GP tee_client_api.h matching OP-TEE Client 4.4.0 ABI (exact binary layout)
cat > "$WORK/inc/tee_client_api.h" <<'\''HDR'\''
#ifndef TEE_CLIENT_API_H
#define TEE_CLIENT_API_H
#include <stddef.h>
#include <stdint.h>
#define TEEC_CONFIG_PAYLOAD_REF_COUNT 4
#define TEEC_SUCCESS                  0x00000000u
#define TEEC_ERROR_GENERIC            0xFFFF0000u
#define TEEC_ERROR_BAD_PARAMETERS     0xFFFF0006u
#define TEEC_ERROR_ITEM_NOT_FOUND     0xFFFF0008u
#define TEEC_ERROR_NOT_SUPPORTED      0xFFFF000Au
#define TEEC_ERROR_SHORT_BUFFER       0xFFFF0010u
#define TEEC_ERROR_SECURITY           0xFFFF000Fu
#define TEEC_LOGIN_PUBLIC             0x00000000u
#define TEEC_NONE                     0x00000000u
#define TEEC_VALUE_INPUT              0x00000001u
#define TEEC_VALUE_OUTPUT             0x00000002u
#define TEEC_VALUE_INOUT              0x00000003u
#define TEEC_MEMREF_TEMP_INPUT        0x00000005u
#define TEEC_MEMREF_TEMP_OUTPUT       0x00000006u
#define TEEC_PARAM_TYPES(t0,t1,t2,t3) ((t0) | ((t1) << 4) | ((t2) << 8) | ((t3) << 12))
typedef uint32_t TEEC_Result;
typedef struct { uint32_t timeLow; uint16_t timeMid; uint16_t timeHiAndVersion; uint8_t clockSeqAndNode[8]; } TEEC_UUID;
typedef struct { int fd; int reg_mem; int memref_null; } TEEC_Context;
typedef struct { TEEC_Context *ctx; uint32_t session_id; } TEEC_Session;
typedef struct { void *buffer; size_t size; } TEEC_TempMemoryReference;
typedef struct { void *buffer; size_t size; uint32_t flags; int id; size_t alloced_size; void *shadow_buffer; int registered_fd; uint32_t flags_internal; } TEEC_SharedMemory;
typedef struct { TEEC_SharedMemory *parent; size_t size; size_t offset; } TEEC_RegisteredMemoryReference;
typedef struct { uint32_t a; uint32_t b; } TEEC_Value;
typedef union { TEEC_TempMemoryReference tmpref; TEEC_RegisteredMemoryReference memref; TEEC_Value value; } TEEC_Parameter;
typedef struct { uint32_t started; uint32_t paramTypes; TEEC_Parameter params[TEEC_CONFIG_PAYLOAD_REF_COUNT]; TEEC_Session *session; } TEEC_Operation;
TEEC_Result TEEC_InitializeContext(const char *name, TEEC_Context *context);
void TEEC_FinalizeContext(TEEC_Context *context);
TEEC_Result TEEC_OpenSession(TEEC_Context *context, TEEC_Session *session, const TEEC_UUID *destination, uint32_t connectionMethod, const void *connectionData, TEEC_Operation *operation, uint32_t *returnOrigin);
void TEEC_CloseSession(TEEC_Session *session);
TEEC_Result TEEC_InvokeCommand(TEEC_Session *session, uint32_t commandID, TEEC_Operation *operation, uint32_t *returnOrigin);
#endif
HDR

gcc -O2 -Wall -Wextra -Werror \
  -I"$WORK/inc" \
  -I/repo/tools/tee_lab/ta/hoa_tee_core/include \
  /repo/tools/tee_lab/host/v10_optee_broker.c \
  -L"$WORK/initrd/usr/lib" -lteec -lpthread \
  -Wl,-rpath,/usr/lib \
  -o "$WORK/initrd/bin/v10_optee_broker"
cp "$WORK/initrd/bin/v10_optee_broker" /out/bin/v10_optee_broker

cat > "$WORK/initrd/init" <<'\''INITSH'\''
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export LD_LIBRARY_PATH=/usr/lib:/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

echo "=== HOA_V10_OPTEE_CO_PROCESSOR_BOOT ==="
uname -a

modprobe virtio_mmio || true
modprobe virtio_pci || true
modprobe virtio_blk || true
modprobe virtio_console || true
modprobe ext4 || true
modprobe tee || true
modprobe optee || true

sleep 1
ls -la /dev/tee* /dev/vd* /dev/vport* /dev/hvc* 2>&1 || true

mkdir -p /data
if [ -b /dev/vda ]; then
  mount -t ext4 /dev/vda /data && echo "HOA_V10_PERSIST_MOUNT=OK" || echo "HOA_V10_PERSIST_MOUNT=FAIL"
fi
mkdir -p /tmp /data/tee

/usr/sbin/tee-supplicant --fs-parent-path=/data/tee >/tmp/tee_supplicant.log 2>&1 &
sleep 1
ps | grep tee-supplicant | grep -v grep || cat /tmp/tee_supplicant.log || true

RPC_DEV="/dev/vport0p1"
for cand in /dev/vport0p1 /dev/vport0p0 /dev/hvc0; do
  if [ -c "$cand" ]; then
    RPC_DEV="$cand"
    break
  fi
done
echo "HOA_V10_RPC_DEV=$RPC_DEV"

/bin/v10_optee_broker --dev "$RPC_DEV"
RC=$?
echo "HOA_V10_BROKER_RC=$RC"

sync
sleep 1
umount /data 2>/dev/null || true
sync
echo "=== HOA_V10_OPTEE_CO_PROCESSOR_POWEROFF ==="
poweroff -f
INITSH
chmod 755 "$WORK/initrd/init"

(cd "$WORK/initrd" && find . | cpio -o -H newc --quiet | gzip -9 > /out/bin/rootfs_v10.cpio.gz)
ls -lh /out/bin/rootfs_v10.cpio.gz

# Prepare clean 64 MiB persistent ext4 for V10 OP-TEE encrypted storage if not already present
if [ ! -f /out/bin/tee_persist_v10.ext4 ]; then
  truncate -s 64M /out/bin/tee_persist_v10.ext4
  mkfs.ext4 -q -F -L tee_persist_v10 /out/bin/tee_persist_v10.ext4
fi

# Generate V10 DTB with virtio-serial-device + virtserialport + initrd addresses
cd /out/bin
INITRD_ADDR=$((0x48000000))
INITRD_SZ=$(stat -c %s rootfs_v10.cpio.gz)
INITRD_END=$((INITRD_ADDR + INITRD_SZ))

qemu-system-aarch64 \
  -nographic -nic none \
  -machine virt,acpi=off,secure=on,gic-version=3,dumpdtb=virt_v10.dtb \
  -cpu cortex-a57 -smp 2 -m 2048 \
  -drive if=none,file=tee_persist_v10.ext4,format=raw,id=hd0 \
  -device virtio-blk-device,drive=hd0 \
  -device virtio-serial-device \
  -chardev null,id=tee_rpc \
  -device virtserialport,chardev=tee_rpc,name=hoa.tee.rpc >/dev/null 2>&1

fdtput -t s virt_v10.dtb /chosen bootargs "console=ttyAMA0,115200 earlycon=pl011,0x09000000 rdinit=/init panic=-1"
fdtput -t x virt_v10.dtb /chosen linux,initrd-start "$(printf 0x%x $INITRD_ADDR)"
fdtput -t x virt_v10.dtb /chosen linux,initrd-end "$(printf 0x%x $INITRD_END)"
fdtput -p -t s virt_v10.dtb /firmware/optee compatible "linaro,optee-tz"
fdtput -p -t s virt_v10.dtb /firmware/optee method "smc"
ls -lh /out/bin/virt_v10.dtb /out/bin/v10_optee_broker /out/bin/rootfs_v10.cpio.gz
'

chmod 600 "$V10_DIR"/bin/*
echo "V10_OPTEE_BROKER_BUILD_OK: $V10_DIR/bin/rootfs_v10.cpio.gz"
