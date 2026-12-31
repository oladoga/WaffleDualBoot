#!/usr/bin/env bash
# Reproducible ARM64 OpenHarmony Linux 6.6.101-erofs-v12 kernel + sparse F2FS /data builder.
# Runs inside an isolated disposable ARM64 Linux container (0 commercial firmware mounted).
#
# Usage (from host):
#   tools/vm_lab/build_v12_kernel.sh <v4_kernel_config_path> <out_dir>
#
# Exact surgical delta over verified ADR-001-V7b kernel (6.6.101-erofs-v7b):
#   - Preserves 100% of V7b's upstream commits, CodeSign, XPM, fs-verity builtin signatures,
#     F2FS, binder, access_tokenid, dmabuf_process_info, mm/mprotect.c, standard upstream
#     VirtIO-GPU B8G8R8X8_UNORM, and Apple Virtual USB Digitizer Type-B direct touch quirk.
#   - Fixes upstream OpenHarmony Linux 5.10 -> 6.6 rebase bug in fs/verity/open.c
#     validate_fsverity_descriptor():
#       * Previously, validate_fsverity_descriptor() checked memchr_inv(desc->__reserved, 0, 144)
#         and desc->data_size != inode->i_size unconditionally even for CodeSign descriptors
#         (where struct code_sign_descriptor overlays flags/pgtypeinfo/tree_offset/cs_version
#         inside __reserved[144] and allows data_size <= inode->i_size when FLAG_INSIDE_TREE).
#       * Because Boot #1 bypassed validate_fsverity_descriptor() during FS_IOC_ENABLE_CODE_SIGN,
#         every code-signed file on persistent F2FS failed with -EINVAL ("Reserved bits set in
#         descriptor") on Cold Boot #2 (or after inode eviction).
#       * The V12 fix keeps 100% of standard fs-verity checks unchanged for cs_version == 0,
#         and for CONFIG_SECURITY_CODE_SIGN descriptors (cs_version != 0) strictly enforces:
#           1) desc_size >= sizeof(*desc) and desc->version == 1
#           2) ALL 119 unused reserved bytes (cs_desc->__reserved2[119]) MUST be zero
#           3) desc->salt_size <= sizeof(desc->salt)
#           4) code_sign_check_descriptor_hook(inode, desc) == 1 (bounds/alignment of
#              data_size <= inode->i_size, pgtypeinfo_off, tree_offset)
#           5) le32_to_cpu(desc->sig_size) <= desc_size - sizeof(*desc)
#         followed immediately by fsverity_create_info() full PKCS#7 cert-chain + signature
#         verification against the locked .fs-verity keyring and XPM metadata restoration.
#   - Zero weakening of CodeSign, XPM, Merkle tree verification, or signature enforcement.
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

echo "[v12-kbuild] Installing build dependencies..."
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  ca-certificates git curl patch bc bison flex gcc make g++ \
  libssl-dev libelf-dev dwarves cpio kmod rsync python3 \
  f2fs-tools xz-utils >/dev/null

WORK=/tmp/v12k
rm -rf "$WORK"
mkdir -p "$WORK/src" "$WORK/out"
cd "$WORK/src"

KERNEL_REV="14c77f1541a53e814d89ad6dea5f7f211f9895a6"
DEVICE_QEMU_REV="b017aee"
OHOS_BRANCH="OpenHarmony-7.0-Release"

echo "[v12-kbuild] Cloning pinned upstream open-source repositories..."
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

echo "[v12-kbuild] Staging HDF, bounds_checking_function, evdev, code_sign, and xpm..."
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

echo "[v12-kbuild] Applying device_qemu@b017aee patches (keeping code_sign + xpm + standard upstream VirtIO-GPU B8G8R8X8)..."
PDIR="$WORK/src/device_qemu/common/virt_full/kernel/patch"
cp "$PDIR/virt.patch" "$WORK/virt_v12.patch"
python3 - "$WORK/virt_v12.patch" <<'\''PY'\''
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
print("[v12-kbuild] virt_v12.patch updated cleanly (4/4 hunks)")
PY

for pf in \
  "$PDIR/hdf.patch" \
  "$WORK/virt_v12.patch" \
  "$PDIR/x86_pfnmap_tracking.patch" \
  "$PDIR/drivers_staging_android.patch" \
  "$PDIR/es1370.patch" \
  "$PDIR/power.patch" \
  "$PDIR/pwm_free.patch" \
  "$PDIR/md_stop_writes.patch"; do
  patch -d "$K" -p1 --batch --silent < "$pf"
done

python3 - "$K/drivers/gpu/drm/virtio/virtgpu_plane.c" "$K/drivers/hid/hid-input.c" <<'\''PY'\''
import sys
t = open(sys.argv[1]).read()
assert "case DRM_FORMAT_XRGB8888:\n\t\tformat = VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM;" in t, \
    "virtgpu_plane.c does not preserve upstream VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM"
print("[v12-kbuild] Verified virtgpu_plane.c preserves standard VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM")

hp = sys.argv[2]
ht = open(hp).read()
a1 = "#include <linux/hid-debug.h>\n"
r1 = a1 + """#include <linux/input/mt.h>

static struct {
\tint x;
\tint y;
\tbool down;
\tbool was_down;
\tbool dirty;
} hoa_vz_touch;

static inline bool hoa_is_vz_digitizer(const struct hid_device *hid)
{
\treturn hid && hid->vendor == 0x05ac && hid->product == 0x8106;
}
"""
assert a1 in ht, "hid-input.c anchor 1 missing"
ht = ht.replace(a1, r1, 1)

a2 = "\tinput = field->hidinput->input;\n"
r2 = a2 + """
\tif (hoa_is_vz_digitizer(hid)) {
\t\tif (usage->type == EV_ABS && usage->code == ABS_X) {
\t\t\thoa_vz_touch.x = value;
\t\t\thoa_vz_touch.dirty = true;
\t\t} else if (usage->type == EV_ABS && usage->code == ABS_Y) {
\t\t\thoa_vz_touch.y = value;
\t\t\thoa_vz_touch.dirty = true;
\t\t} else if (usage->type == EV_KEY && usage->code == BTN_LEFT) {
\t\t\thoa_vz_touch.down = (value != 0);
\t\t\thoa_vz_touch.dirty = true;
\t\t}
\t\treturn;
\t}
"""
assert a2 in ht, "hid-input.c anchor 2 missing"
ht = ht.replace(a2, r2, 1)

a3 = "\tif (hid->quirks & HID_QUIRK_NO_INPUT_SYNC)\n\t\treturn;\n"
r3 = a3 + """
\tif (hoa_is_vz_digitizer(hid)) {
\t\tif (!hoa_vz_touch.dirty)
\t\t\treturn;
\t\thoa_vz_touch.dirty = false;
\t\tlist_for_each_entry(hidinput, &hid->inputs, list) {
\t\t\tstruct input_dev *in = hidinput->input;
\t\t\tif (hoa_vz_touch.down) {
\t\t\t\tinput_mt_slot(in, 0);
\t\t\t\tinput_mt_report_slot_state(in, MT_TOOL_FINGER, true);
\t\t\t\tinput_report_abs(in, ABS_MT_POSITION_X, hoa_vz_touch.x);
\t\t\t\tinput_report_abs(in, ABS_MT_POSITION_Y, hoa_vz_touch.y);
\t\t\t\tinput_report_abs(in, ABS_MT_PRESSURE, 128);
\t\t\t\tinput_report_abs(in, ABS_MT_TOUCH_MAJOR, 10);
\t\t\t\tinput_mt_report_pointer_emulation(in, true);
\t\t\t\tinput_sync(in);
\t\t\t} else if (hoa_vz_touch.was_down) {
\t\t\t\tinput_mt_slot(in, 0);
\t\t\t\tinput_mt_report_slot_state(in, MT_TOOL_FINGER, false);
\t\t\t\tinput_mt_report_pointer_emulation(in, true);
\t\t\t\tinput_sync(in);
\t\t\t}
\t\t}
\t\thoa_vz_touch.was_down = hoa_vz_touch.down;
\t\treturn;
\t}
"""
assert a3 in ht, "hid-input.c anchor 3 missing"
ht = ht.replace(a3, r3, 1)

a4 = "#if defined(CONFIG_DRIVERS_HDF_INPUT)\n\t\ttransfer_info(hidinput->input);\n"
r4 = """\t\tif (hoa_is_vz_digitizer(hid)) {
\t\t\tstruct input_dev *in = hidinput->input;
\t\t\tint min_x = input_abs_get_min(in, ABS_X);
\t\t\tint max_x = input_abs_get_max(in, ABS_X);
\t\t\tint min_y = input_abs_get_min(in, ABS_Y);
\t\t\tint max_y = input_abs_get_max(in, ABS_Y);
\t\t\tif (max_x <= min_x) { min_x = 0; max_x = 32767; }
\t\t\tif (max_y <= min_y) { min_y = 0; max_y = 32767; }
\t\t\t__clear_bit(BTN_LEFT, in->keybit);
\t\t\t__clear_bit(BTN_RIGHT, in->keybit);
\t\t\t__clear_bit(BTN_MIDDLE, in->keybit);
\t\t\t__clear_bit(BTN_SIDE, in->keybit);
\t\t\t__clear_bit(BTN_EXTRA, in->keybit);
\t\t\t__clear_bit(EV_REL, in->evbit);
\t\t\t__clear_bit(EV_MSC, in->evbit);
\t\t\t__set_bit(EV_KEY, in->evbit);
\t\t\t__set_bit(EV_ABS, in->evbit);
\t\t\t__set_bit(BTN_TOUCH, in->keybit);
\t\t\t__set_bit(INPUT_PROP_DIRECT, in->propbit);
\t\t\tinput_set_abs_params(in, ABS_X, min_x, max_x, 0, 0);
\t\t\tinput_set_abs_params(in, ABS_Y, min_y, max_y, 0, 0);
\t\t\tinput_set_abs_params(in, ABS_MT_POSITION_X, min_x, max_x, 0, 0);
\t\t\tinput_set_abs_params(in, ABS_MT_POSITION_Y, min_y, max_y, 0, 0);
\t\t\tinput_set_abs_params(in, ABS_MT_PRESSURE, 0, 255, 0, 0);
\t\t\tinput_set_abs_params(in, ABS_MT_TOUCH_MAJOR, 0, 100, 0, 0);
\t\t\tinput_mt_init_slots(in, 2, INPUT_MT_DIRECT);
\t\t\tmemset(&hoa_vz_touch, 0, sizeof(hoa_vz_touch));
\t\t}
""" + a4
assert a4 in ht, "hid-input.c anchor 4 missing"
ht = ht.replace(a4, r4, 1)
open(hp, "w").write(ht)
print("[v12-kbuild] Applied Apple Virtual USB Digitizer (0x05ac:0x8106) Type-B direct touch quirk cleanly")
PY

echo "[v12-kbuild] Applying ohos-qemu verified kernel patches + V4 mprotect fix + V12 fs/verity/open.c CodeSign cold-reload fix..."
OQ="$WORK/src/ohos-qemu/patches/common"
patch -d "$K" -p4 --batch --silent < "$OQ/kernel/linux/linux_6_6/binder_async_sender/0001-preserve-kernel-trusted-oneway-sender-identity.patch"
patch -d "$K" -p4 --batch --silent < "$OQ/kernel/linux/linux_6_6/binder_async_sender/0002-release-sender-reference-for-superseded-frozen-transactions.patch"
patch -d "$K" -p4 --batch --silent < "$OQ/kernel/linux/linux_6_6/dmabuf_process_info/0001-complete-dmabuf-process-info-header.patch"

python3 - "$K" <<'\''PY'\''
import sys, pathlib
K = pathlib.Path(sys.argv[1])

p = K / "fs/code_sign/code_sign_misc.c"
t = p.read_text()
if "#include <linux/fs.h>" not in t:
    assert "#include <linux/module.h>\n" in t
    t = t.replace("#include <linux/module.h>\n", "#include <linux/module.h>\n#include <linux/fs.h>\n", 1)
    p.write_text(t)

p = K / "security/xpm/Kconfig"
t = p.read_text()
if "select ARCH_USES_HIGH_VMA_FLAGS" not in t:
    assert "depends on SECURITY_CODE_SIGN\n" in t
    t = t.replace("depends on SECURITY_CODE_SIGN\n", "depends on SECURITY_CODE_SIGN\n\tselect ARCH_USES_HIGH_VMA_FLAGS\n", 1)
    p.write_text(t)

p = K / "include/trace/events/mmflags.h"
t = p.read_text()
if "IF_HAVE_PG_XPM_INTEGRITY(xpm_readonly)" not in t:
    anchor = "IF_HAVE_PG_PURGEABLE(purgeable)\t\t\t\t\t\t\\\n"
    assert anchor in t
    ins = anchor + "IF_HAVE_PG_XPM_INTEGRITY(xpm_readonly)\t\t\t\t\t\\\nIF_HAVE_PG_XPM_INTEGRITY(xpm_writetainted)\t\t\t\t\\\n"
    t = t.replace(anchor, ins, 1)
    p.write_text(t)

p = K / "mm/mprotect.c"
t = p.read_text()
old = "\tint error;\n\tstruct vm_area_struct *vma, *prev;"
new = "\tint error = 0;\n\tstruct vm_area_struct *vma, *prev;"
if old in t:
    t = t.replace(old, new, 1)
    p.write_text(t)
else:
    idx = t.find("find_jit_memory_lhck")
    assert idx > 0, "find_jit_memory_lhck not found"
    head = t[:idx]
    pos = head.rfind("\tint error;\n")
    assert pos > 0, "int error; before find_jit_memory_lhck not found"
    t = t[:pos] + "\tint error = 0;\n" + t[pos + len("\tint error;\n"):]
    p.write_text(t)

# V12 SURGICAL FIX: fs/verity/open.c validate_fsverity_descriptor() CodeSign cold-reload support.
# Preserves 100% of upstream validation for cs_version == 0, and strictly validates all unused
# reserved bytes (__reserved2[119]) + code_sign_check_descriptor_hook() == 1 + sig_size bounds
# for CONFIG_SECURITY_CODE_SIGN descriptors (cs_version != 0), followed by full PKCS#7 verification.
vo = K / "fs/verity/open.c"
vt = vo.read_text()
old_val = """\tif (desc->version != 1) {
\t\tfsverity_err(inode, "Unrecognized descriptor version: %u",
\t\t\t     desc->version);
\t\treturn false;
\t}

\tif (memchr_inv(desc->__reserved, 0, sizeof(desc->__reserved))) {
\t\tfsverity_err(inode, "Reserved bits set in descriptor");
\t\treturn false;
\t}

\tif (desc->salt_size > sizeof(desc->salt)) {
\t\tfsverity_err(inode, "Invalid salt_size: %u", desc->salt_size);
\t\treturn false;
\t}

\tif (le64_to_cpu(desc->data_size) != inode->i_size) {
\t\tfsverity_err(inode,
\t\t\t     "Wrong data_size: %llu (desc) != %lld (inode)",
\t\t\t     le64_to_cpu(desc->data_size), inode->i_size);
\t\treturn false;
\t}"""

new_val = """\tif (desc->version != 1) {
\t\tfsverity_err(inode, "Unrecognized descriptor version: %u",
\t\t\t     desc->version);
\t\treturn false;
\t}

#ifdef CONFIG_SECURITY_CODE_SIGN
\t{
\t\tconst struct code_sign_descriptor *cs_desc =
\t\t\tCONST_CAST_CODE_SIGN_DESC(desc);

\t\tif (cs_desc->cs_version != 0) {
\t\t\tint cs_err;

\t\t\tif (memchr_inv(cs_desc->__reserved2, 0,
\t\t\t\t       sizeof(cs_desc->__reserved2))) {
\t\t\t\tfsverity_err(inode,
\t\t\t\t\t     "Reserved bits set in code sign descriptor");
\t\t\t\treturn false;
\t\t\t}

\t\t\tif (desc->salt_size > sizeof(desc->salt)) {
\t\t\t\tfsverity_err(inode, "Invalid salt_size: %u",
\t\t\t\t\t     desc->salt_size);
\t\t\t\treturn false;
\t\t\t}

\t\t\tcs_err = code_sign_check_descriptor_hook(inode, desc);
\t\t\tif (cs_err != 1) {
\t\t\t\tfsverity_err(inode,
\t\t\t\t\t     "Invalid code sign descriptor on reload: %d",
\t\t\t\t\t     cs_err);
\t\t\t\treturn false;
\t\t\t}

\t\t\tif (le32_to_cpu(desc->sig_size) > desc_size - sizeof(*desc)) {
\t\t\t\tfsverity_err(inode,
\t\t\t\t\t     "Signature overflows verity descriptor");
\t\t\t\treturn false;
\t\t\t}

\t\t\treturn true;
\t\t}
\t}
#endif

\tif (memchr_inv(desc->__reserved, 0, sizeof(desc->__reserved))) {
\t\tfsverity_err(inode, "Reserved bits set in descriptor");
\t\treturn false;
\t}

\tif (desc->salt_size > sizeof(desc->salt)) {
\t\tfsverity_err(inode, "Invalid salt_size: %u", desc->salt_size);
\t\treturn false;
\t}

\tif (le64_to_cpu(desc->data_size) != inode->i_size) {
\t\tfsverity_err(inode,
\t\t\t     "Wrong data_size: %llu (desc) != %lld (inode)",
\t\t\t     le64_to_cpu(desc->data_size), inode->i_size);
\t\treturn false;
\t}"""

assert old_val in vt, "validate_fsverity_descriptor anchor not found in fs/verity/open.c"
vt = vt.replace(old_val, new_val, 1)
vo.write_text(vt)
print("[v12-kbuild] Applied code_sign, xpm, mmflags, mm/mprotect.c, and V12 fs/verity/open.c fix cleanly")
PY

echo "[v12-kbuild] Preparing V12 .config layered on V4 baseline..."
cp /in/v4_kernel.config "$K/.config"
cd "$K"
./scripts/config --set-str LOCALVERSION "-erofs-v12"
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

echo "[v12-kbuild] Verifying critical Kconfig flags after olddefconfig..."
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
echo "[v12-kbuild] Compiling ARM64 Image with -j${NPROC} (PRODUCT_PATH=${PRODUCT_PATH}, KCFLAGS=-mno-outline-atomics)..."
make -j"${NPROC}" ARCH=arm64 PRODUCT_PATH="${PRODUCT_PATH}" KCFLAGS="-mno-outline-atomics" Image

echo "[v12-kbuild] Verifying embedded IKCONFIG matches .config byte-for-byte..."
python3 - "$K/arch/arm64/boot/Image" "$K/.config" <<'\''PY'\''
import sys, zlib
raw = open(sys.argv[1], "rb").read()
cfg = open(sys.argv[2], "rb").read()
s = raw.index(b"IKCFG_ST") + 8
e = raw.index(b"IKCFG_ED")
dec = zlib.decompress(raw[s:e], 31)
assert dec == cfg, f"IKCONFIG mismatch: {len(dec)} vs {len(cfg)}"
assert b"6.6.101-erofs-v12" in raw, "Banner 6.6.101-erofs-v12 missing"
assert b"Reserved bits set in code sign descriptor" in raw, "V12 fs/verity/open.c fix missing in Image"
print(f"[v12-kbuild] IKCONFIG OK ({len(dec)} bytes), Image={len(raw)} bytes")
PY

cp "$K/arch/arm64/boot/Image" /out/Image
cp "$K/.config" /out/kernel.config

for MB in 1024 4608; do
  echo "[v12-kbuild] Building reproducible ${MB} MiB blank F2FS /data sparse image..."
  F2FS_RAW="$WORK/data_f2fs_${MB}m.img"
  truncate -s $((MB * 1024 * 1024)) "$F2FS_RAW"
  mkfs.f2fs -f -q -l data \
    -O extra_attr,verity,inode_checksum,sb_checksum,project_quota,quota \
    -w 4096 "$F2FS_RAW"
  fsck.f2fs --dry-run "$F2FS_RAW" >/dev/null 2>&1 || true

  python3 - "$F2FS_RAW" "$WORK/out/data_f2fs_${MB}m.sparse" <<'\''PY'\''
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
print(f"[v12-kbuild] F2FS sparse built: total_blocks={idx} ({idx*4//1024} MiB), nz_blocks={len(nz)}, sparse_bytes={os.path.getsize(out_p)}")
PY
  rm -f "$F2FS_RAW"
  cp "$WORK/out/data_f2fs_${MB}m.sparse" "/out/data_f2fs_${MB}m.sparse"
done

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
    "schema": "hoa.adr001.v12.kernel_provenance.v1",
    "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
    "kernel_release": "6.6.101-erofs-v12",
    "delta_over_v7b": "fixes upstream OpenHarmony Linux 5.10->6.6 rebase omission in fs/verity/open.c validate_fsverity_descriptor() so CONFIG_SECURITY_CODE_SIGN descriptors (cs_version!=0) validate __reserved2[119]==0 + code_sign_check_descriptor_hook()==1 + sig_size bounds on persistent F2FS cold reload while preserving 100% of PKCS#7 cert-chain, Merkle tree, and XPM enforcement",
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
        "drivers/gpu/drm/virtio/virtgpu_plane.c": sha256(K / "drivers/gpu/drm/virtio/virtgpu_plane.c"),
        "drivers/hid/hid-input.c": sha256(K / "drivers/hid/hid-input.c"),
        "fs/verity/open.c": sha256(K / "fs/verity/open.c"),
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
        "data_f2fs_4608m.sparse": {"bytes": (out / "data_f2fs_4608m.sparse").stat().st_size, "sha256": sha256(out / "data_f2fs_4608m.sparse")},
    },
    "f2fs_mkfs_features": ["extra_attr", "verity", "inode_checksum", "sb_checksum", "project_quota", "quota"],
}
(out / "provenance.json").write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n")
print(json.dumps(prov, indent=2, sort_keys=True))
PY
'

echo "[v12-kbuild] Running disposable ARM64 debian:bookworm-slim build container (0 commercial mounts)..."
docker run --rm \
  --platform linux/arm64 \
  -v "$V4_CONFIG:/in/v4_kernel.config:ro" \
  -v "$OUT_DIR:/out:rw" \
  debian:bookworm-slim \
  bash -c "$CONTAINER_SCRIPT"

chmod 600 "$OUT_DIR/Image" "$OUT_DIR/kernel.config" "$OUT_DIR/data_f2fs_1024m.sparse" "$OUT_DIR/data_f2fs_4608m.sparse" "$OUT_DIR/provenance.json"
echo "[v12-kbuild] Done. Outputs saved (0600) in $OUT_DIR"
