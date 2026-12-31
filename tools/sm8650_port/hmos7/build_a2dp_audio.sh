#!/usr/bin/env bash
# Build pure Apache-2.0 OpenHarmony Bluetooth A2DP Audio HDI Server & Passthrough
# (`libhdi_audio_bluetooth.z.so`, `libaudio_bluetooth_hdi_adapter_server.z.so`) and
# diag-only RAM probe (`hoa_ohos_a2dp_probe`) for HarmonyOS 7.0.0.111 (API 26) in an
# isolated ARM64 Alpine 3.21 container.
#
# Eliminates Huawei Cross-DSO CFI (`__cfi_slowpath`/`__cfi_check`/`__cfi_fail_report`)
# from `a2dp_host`'s two CFI-instrumented libraries while preserving 100% ABI parity with:
#   - HMOS 7 zero-CFI `libbluetooth_audio_session.z.so` (all 33 dlopen/dlsym symbols)
#   - HMOS 7 `audio_bluetooth_hdi_service` IPC wire protocol (cmdId 0..53,
#     descriptor `ohos.hdi.audio_bluetooth_service`)
#   - HMOS 7 `/vendor/etc/hdfconfig/a2dp_adapter_config.json` (7 adapters incl.
#     `bt_a2dp`, `bt_a2dp_fast`, `bt_hdap`, `bt_hearing_aid`).
#
# Outputs to ~/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab/:
#   - libhdi_audio_bluetooth.z.so
#   - libaudio_bluetooth_hdi_adapter_server.z.so
#   - hoa_ohos_a2dp_probe (diag-only RAM probe; NEVER shipped in prod boot.img)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="$HOME/harmony-firmware/hoa-adr002-sm8650-hmos6/hmos7-lab"
CACHE_DIR="$LAB_DIR/oh7-auth-src"
H7_DIR="$HOME/harmony-firmware/mate60pro-7.0.0.111-sp10/images"

mkdir -p "$LAB_DIR" "$CACHE_DIR"

for req in \
    "$CACHE_DIR/drivers_peripheral/bluetooth/audio/hal/hdi_passthrough/src/audio_bluetooth_manager.cpp" \
    "$CACHE_DIR/drivers_peripheral/bluetooth/audio/hal/hdi_binder/server/src/hdf_audio_server.cpp" \
    "$CACHE_DIR/drivers_interface/bluetooth/a2dp/include/audio_manager.h" \
    "$CACHE_DIR/third_party_cJSON/cJSON.c" \
    "$CACHE_DIR/third_party_bounds_checking_function/include" \
    "$SCRIPT_DIR/ohos_a2dp_hdi_probe.cpp"; do
    [ -e "$req" ] || { echo "Missing required input: $req" >&2; exit 1; }
done

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hoa-hmos7-a2dp-XXXXXX")"
trap 'rm -rf "$TMP_STAGE"' EXIT
mkdir -p "$TMP_STAGE/syslibs" "$TMP_STAGE/hoa_src" "$TMP_STAGE/out"
cp -f "$SCRIPT_DIR/ohos_a2dp_hdi_probe.cpp" "$TMP_STAGE/hoa_src/"

echo "[HMOS7-a2dp] Extracting HMOS7 runtime link stubs & session symbol manifest (RO)..."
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
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_utils.z.so', 'libhdf_utils.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_host.z.so', 'libhdf_host.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdf_ipc_adapter.z.so', 'libhdf_ipc_adapter.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhdi.z.so', 'libhdi.z.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libhilog.so', 'libhilog.so'),
    (sys_img, '/system/lib64/chipset-sdk-sp/libsec_shared.z.so', 'libsec_shared.z.so'),
    (vnd_img, '/lib64/libbluetooth_audio_session.z.so', 'libbluetooth_audio_session.z.so'),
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

echo "[HMOS7-a2dp] Compiling zero-CFI A2DP audio passthrough, HDF server, and diag probe in Alpine 3.21 ARM64..."
docker run --rm --platform linux/arm64 \
    -v "$CACHE_DIR:/src:ro" \
    -v "$TMP_STAGE/hoa_src:/hoa_src:ro" \
    -v "$TMP_STAGE/syslibs:/syslibs:ro" \
    -v "$TMP_STAGE/out:/out:rw" \
    alpine:3.21 sh -eux -c '
apk add -q --no-cache clang19 llvm19 lld gcc linux-headers llvm-libunwind-dev libc++-dev libc++-static binutils python3
LIBGCC="$(clang -print-libgcc-file-name)"

WORK=/tmp/work
mkdir -p "$WORK/obj/pt" "$WORK/obj/srv" "$WORK/obj/probe" "$WORK/libcpp_ohos" "$WORK/stub_inc" "$WORK/bt_audio"

clang -fPIC -O2 -fno-stack-protector -ffunction-sections -fdata-sections \
    -ffile-prefix-map=/src=ohos \
    -I/src/third_party_cJSON -c /src/third_party_cJSON/cJSON.c -o "$WORK/obj/cJSON.o"
llvm-ar rcs "$WORK/libcjson.a" "$WORK/obj/cJSON.o"

sed -E "s/#define _LIBCPP_ABI_NAMESPACE .*/#define _LIBCPP_ABI_NAMESPACE __h/" \
    /usr/include/c++/v1/__config_site > "$WORK/libcpp_ohos/__config_site"

# Copy Apache-2.0 bluetooth/audio sources to writable $WORK
cp -a /src/drivers_peripheral/bluetooth/audio/. "$WORK/bt_audio/"

# Minimal no-op hitrace_meter.h + bluetooth_def.h stubs for A2DP_HDI_SERVICE mode
# (In A2DP_HDI_SERVICE mode, all transport calls route through dlopen("libbluetooth_audio_session.z.so")
#  so legacy btframework observer headers are unused.)
cat > "$WORK/stub_inc/hitrace_meter.h" <<'\''EOF'\''
#ifndef HOA_STUB_HITRACE_METER_H
#define HOA_STUB_HITRACE_METER_H
#include <cstdint>
constexpr uint64_t HITRACE_TAG_BLUETOOTH = (1ULL << 10);
#define HITRACE_METER_NAME(tag, name) do { (void)(tag); (void)(name); } while (0)
#define HITRACE_METER_FMT(tag, fmt, ...) do { (void)(tag); (void)(fmt); } while (0)
#endif
EOF

# In A2DP_HDI_SERVICE mode, wrap legacy non-HDI Bluetooth framework includes/helpers in #ifndef A2DP_HDI_SERVICE
python3 - "$WORK/bt_audio" <<'\''PY'\''
import pathlib, sys
base = pathlib.Path(sys.argv[1]) / "hal/hdi_passthrough"

# 1. audio_bluetooth_manager.h: guard btframework includes + legacy callback struct/fns
h = base / "include/audio_bluetooth_manager.h"
ht = h.read_text().replace("\r\n", "\n")
old_inc = (
    "#include \"bluetooth_a2dp_codec.h\"\n"
    "#include \"bluetooth_a2dp_a2dpCodecInfo.h\"\n"
    "#include \"bluetooth_a2dp_a2dpCodecStatus.h\"\n"
    "#include \"raw_address.h\"\n"
)
assert old_inc in ht, "audio_bluetooth_manager.h anchor 1"
ht = ht.replace(old_inc, "#ifndef A2DP_HDI_SERVICE\n" + old_inc + "#endif\n", 1)
old_ns = "using namespace OHOS::bluetooth;\n"
assert old_ns in ht, "audio_bluetooth_manager.h anchor 2"
ht = ht.replace(old_ns, "#ifndef A2DP_HDI_SERVICE\n" + old_ns, 1)
old_ifdef = "#ifdef A2DP_HDI_SERVICE\n"
assert old_ifdef in ht, "audio_bluetooth_manager.h anchor 3"
ht = ht.replace(old_ifdef, "#endif // !A2DP_HDI_SERVICE\n" + old_ifdef, 1)
h.write_text(ht)

# 2. audio_bluetooth_manager.cpp: guard legacy btframework includes + proxy/observer definitions
c = base / "src/audio_bluetooth_manager.cpp"
ct = c.read_text().replace("\r\n", "\n")
old_c_inc = (
    "#include \"i_bluetooth_a2dp_src.h\"\n"
    "#include \"i_bluetooth_host.h\"\n"
    "#include \"bluetooth_host_proxy.h\"\n"
    "#include \"bluetooth_a2dp_src_observer.h\"\n"
    "#include \"bluetooth_def.h\"\n"
    "#include \"iservice_registry.h\"\n"
    "#include \"system_ability_definition.h\"\n"
)
assert old_c_inc in ct, "audio_bluetooth_manager.cpp anchor 1"
ct = ct.replace(old_c_inc, "#ifndef A2DP_HDI_SERVICE\n" + old_c_inc + "#endif\n", 1)
old_c_ns = "using namespace OHOS::bluetooth;\n\n#ifdef A2DP_HDI_SERVICE\n"
assert old_c_ns in ct, "audio_bluetooth_manager.cpp anchor 2"
ct = ct.replace(old_c_ns, "#ifndef A2DP_HDI_SERVICE\nusing namespace OHOS::bluetooth;\n#endif\n\n#ifdef A2DP_HDI_SERVICE\n", 1)
marker_legacy = "sptr<IBluetoothA2dpSrc> g_proxy_ = nullptr;\n"
idx_leg = ct.index(marker_legacy)
idx_hdi2 = ct.index("#ifdef A2DP_HDI_SERVICE\n#define GET_SYM_ERRPR_RET", idx_leg)
ct = ct[:idx_leg] + "#ifndef A2DP_HDI_SERVICE\n" + ct[idx_leg:idx_hdi2] + "#endif // !A2DP_HDI_SERVICE\n" + ct[idx_hdi2:]
c.write_text(ct)

# 3. audio_manager.cpp: guard unused bluetooth_def.h / bluetooth_host.h in A2DP_HDI_SERVICE mode
m = base / "src/audio_manager.cpp"
mt = m.read_text().replace("\r\n", "\n")
old_m_inc = "#include \"bluetooth_def.h\"\n#include \"bluetooth_host.h\"\n"
assert old_m_inc in mt, "audio_manager.cpp anchor"
mt = mt.replace(old_m_inc, "#ifndef A2DP_HDI_SERVICE\n" + old_m_inc + "#endif\n", 1)
m.write_text(mt)

# 4. fast_audio_render.cpp: fix upstream A2DP_HDI_SERVICE typos in FastRenderStart/FastRenderResume
f = base / "src/fast_audio_render.cpp"
ft = f.read_text().replace("\r\n", "\n")
ft = ft.replace(
    "reinterpret_cast<struct AudioHwRender>(handle)",
    "reinterpret_cast<struct AudioHwRender *>(handle)",
)
ft = ft.replace(
    "AudioSampleAttributes *attr = &hwRender->RenderParam.frameRenderMode.attrs;",
    "AudioSampleAttributes *attrs = &hwRender->renderParam.frameRenderMode.attrs;",
)
f.write_text(ft)
PY

COMMON_INC="\
  -isystem $WORK/libcpp_ohos \
  -I$WORK/stub_inc \
  -I$WORK/bt_audio/hal/hdi_passthrough/include \
  -I$WORK/bt_audio/hal/hdi_binder/server/include \
  -I/src/drivers_interface/bluetooth/a2dp/include \
  -I/src/third_party_cJSON \
  -I/src/third_party_bounds_checking_function/include \
  -I/src/commonlibrary_c_utils/base/include \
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

CXXFLAGS_BASE="-std=c++17 -stdlib=libc++ -fPIC -O2 -ffunction-sections -fdata-sections -fno-rtti -fno-exceptions -fno-stack-protector -fno-strict-aliasing -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -D__MUSL__ -DOHOS_PLATFORM -DA2DP_HDI_SERVICE -ffile-prefix-map=$WORK/bt_audio=bluetooth_audio -ffile-prefix-map=/src=ohos -ffile-prefix-map=/hoa_src=hoa -Wno-unused-parameter -Wno-deprecated-declarations -Wno-inconsistent-missing-override -Wno-format"
LDFLAGS_BASE="-fuse-ld=lld -shared -nostdlib -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--hash-style=both -Wl,-z,max-page-size=4096 -Wl,--exclude-libs,ALL -Wl,--no-undefined -L/syslibs"

# 1. Compile & link libhdi_audio_bluetooth.z.so (zero CFI, exact version script)
PT_DIR="$WORK/bt_audio/hal/hdi_passthrough/src"
for f in \
    audio_adapter.cpp \
    audio_adapter_info_common.cpp \
    audio_bluetooth_manager.cpp \
    audio_common.cpp \
    audio_manager.cpp \
    audio_render.cpp \
    fast_audio_render.cpp \
    audio_capture.cpp \
    audio_hearing_aid.cpp; do
    bn="$(basename "$f" .cpp)"
    clang++ $CXXFLAGS_BASE $COMMON_INC -c "$PT_DIR/$f" -o "$WORK/obj/pt/${bn}.o"
done

clang++ $LDFLAGS_BASE \
    -Wl,-soname,libhdi_audio_bluetooth.z.so \
    -Wl,--version-script="$WORK/bt_audio/hal/hdi_passthrough/libhdi_audio_bluetooth_version_script.txt" \
    "$WORK/obj/pt/"*.o "$WORK/libcjson.a" "$LIBGCC" \
    -l:libhilog.so -l:libsec_shared.z.so -l:libc++.so -l:libc.so \
    -o /out/libhdi_audio_bluetooth.z.so
llvm-strip --strip-unneeded /out/libhdi_audio_bluetooth.z.so

# 2. Compile & link libaudio_bluetooth_hdi_adapter_server.z.so (zero CFI)
SRV_DIR="$WORK/bt_audio/hal/hdi_binder/server/src"
for f in \
    hdf_audio_server.cpp \
    hdf_audio_server_common.cpp \
    hdf_audio_server_render.cpp \
    hdf_audio_server_capture.cpp; do
    bn="$(basename "$f" .cpp)"
    clang++ $CXXFLAGS_BASE $COMMON_INC -c "$SRV_DIR/$f" -o "$WORK/obj/srv/${bn}.o"
done

clang++ $LDFLAGS_BASE \
    -Wl,-soname,libaudio_bluetooth_hdi_adapter_server.z.so \
    -Wl,-rpath,/vendor/lib64:/system/lib64/chipset-sdk-sp:/system/lib64 \
    "$WORK/obj/srv/"*.o "$LIBGCC" \
    -L/out -l:libhdi_audio_bluetooth.z.so \
    -l:libhdf_host.z.so -l:libhdf_utils.z.so -l:libhilog.so -l:libsec_shared.z.so \
    -l:libc.so \
    -o /out/libaudio_bluetooth_hdi_adapter_server.z.so
llvm-strip --strip-unneeded /out/libaudio_bluetooth_hdi_adapter_server.z.so

# 3. Compile & link diag-only hoa_ohos_a2dp_probe
clang++ $CXXFLAGS_BASE -fPIE $COMMON_INC -c /hoa_src/ohos_a2dp_hdi_probe.cpp -o "$WORK/obj/probe/probe.o"
clang++ -fuse-ld=lld -pie -Wl,--gc-sections -Wl,--pack-dyn-relocs=none -Wl,--hash-style=both \
    -Wl,-z,max-page-size=4096 -Wl,--no-undefined \
    -Wl,--dynamic-linker=/system/lib/ld-musl-aarch64.so.1 \
    -L/syslibs -nostdlib /usr/lib/Scrt1.o /usr/lib/crti.o \
    "$WORK/obj/probe/probe.o" "$LIBGCC" \
    -l:libhdi.z.so -l:libhdf_ipc_adapter.z.so -l:libhdf_utils.z.so -l:libhilog.so \
    -l:libc++.so -l:libc.so \
    /usr/lib/crtn.o \
    -o /out/hoa_ohos_a2dp_probe
llvm-strip --strip-unneeded /out/hoa_ohos_a2dp_probe

# 4. Automated ABI, symbol cross-check against real HMOS7 libbluetooth_audio_session.z.so, & zero-CFI audit
python3 - <<'\''PY'\''
import pathlib, subprocess

outs = [
    "/out/libhdi_audio_bluetooth.z.so",
    "/out/libaudio_bluetooth_hdi_adapter_server.z.so",
    "/out/hoa_ohos_a2dp_probe",
]
for p in outs:
    blob = pathlib.Path(p).read_bytes()
    assert blob[:4] == b"\x7fELF" and blob[4] == 2 and blob[18] == 183, f"not aarch64 ELF: {p}"
    assert not any(w in blob for w in (b"/Users/", b"/home/", b"/tmp/")), f"path leak in {p}"
    dyn = subprocess.check_output(["readelf", "-dW", p], text=True)
    assert "RELR" not in dyn and "VERNEED" not in dyn, f"musl-incompatible tags in {p}:\n{dyn}"
    syms = subprocess.check_output(["readelf", "--dyn-syms", "-W", p], text=True)
    for bad in ("__cfi_slowpath", "__cfi_check", "__cfi_fail_report", "__ubsan_handle"):
        assert bad not in syms, f"CFI/UBSan leak ({bad}) in {p}"

# Check exact exports of libhdi_audio_bluetooth.z.so
pt_syms = subprocess.check_output(["readelf", "--dyn-syms", "-W", "/out/libhdi_audio_bluetooth.z.so"], text=True)
pt_exports = {
    ln.split()[7] for ln in pt_syms.splitlines()
    if len(ln.split()) >= 8 and ln.split()[0].endswith(":") and ln.split()[6] != "UND" and ln.split()[4] in ("GLOBAL", "WEAK")
}
req_pt = {
    "_ZN4OHOS3HDI15Audio_Bluetooth20GetAudioManagerFuncsEv",
    "_ZN4OHOS3HDI15Audio_Bluetooth12AudioMemFreeEPPv",
}
assert pt_exports == req_pt, f"libhdi_audio_bluetooth exports mismatch: {pt_exports} != {req_pt}"

# Cross-check all 33 dlsym targets against real HMOS 7 libbluetooth_audio_session.z.so
sess_syms = subprocess.check_output(["readelf", "--dyn-syms", "-W", "/syslibs/libbluetooth_audio_session.z.so"], text=True)
sess_exports = {
    ln.split()[7] for ln in sess_syms.splitlines()
    if len(ln.split()) >= 8 and ln.split()[0].endswith(":") and ln.split()[6] != "UND"
}
pt_blob = pathlib.Path("/out/libhdi_audio_bluetooth.z.so").read_bytes()
expected_33 = [
    "SetUp", "TearDown", "GetState", "StartPlaying", "SuspendPlaying", "StopPlaying",
    "WriteFrame", "GetLatency",
    "FastSetUp", "FastTearDown", "FastGetState", "FastStartPlaying", "FastSuspendPlaying",
    "FastStopPlaying", "FastReqMmapBuffer", "FastReadMmapPosition", "FastGetLatency",
    "GetRealState", "GetRenderMixerState",
    "SetUpCapture", "TearDownCapture", "GetCaptureState", "StartCapture",
    "SuspendCapture", "StopCapture", "ReadFrame",
    "SetUpHearingAid", "TearDownHearingAid", "GetHearingAidState", "StartHearingAid",
    "SuspendHearingAid", "StopHearingAid", "WriteFrameHearingAid",
]
for sym in expected_33:
    assert sym.encode() in pt_blob, f"missing dlsym string {sym} in libhdi_audio_bluetooth"
    assert sym in sess_exports, f"HMOS7 libbluetooth_audio_session missing symbol {sym}"
assert b"/vendor/lib64/libbluetooth_audio_session.z.so" in pt_blob, "missing session path"
assert b"/vendor/etc/hdfconfig/a2dp_adapter_config.json" in pt_blob, "missing adapter config path"

# Check libaudio_bluetooth_hdi_adapter_server.z.so exports, DT_NEEDED, descriptor
srv_syms = subprocess.check_output(["readelf", "--dyn-syms", "-W", "/out/libaudio_bluetooth_hdi_adapter_server.z.so"], text=True)
assert "driverDesc" in srv_syms, "missing driverDesc in server"
srv_dyn = subprocess.check_output(["readelf", "-dW", "/out/libaudio_bluetooth_hdi_adapter_server.z.so"], text=True)
assert "Shared library: [libhdi_audio_bluetooth.z.so]" in srv_dyn, "missing DT_NEEDED libhdi_audio_bluetooth.z.so"
srv_blob = pathlib.Path("/out/libaudio_bluetooth_hdi_adapter_server.z.so").read_bytes()
assert b"ohos.hdi.audio_bluetooth_service" in srv_blob, "missing interface desc"
assert b"audio_bluetooth_hdi_adapter_server" in srv_blob, "missing moduleName"

print(f"HMOS7_A2DP_AUDIO_ABI_AND_ZERO_CFI_AUDIT_PASS exports={sorted(pt_exports)} session_syms={len(expected_33)}/33")
PY
'

cp -f "$TMP_STAGE/out/libhdi_audio_bluetooth.z.so" "$LAB_DIR/libhdi_audio_bluetooth.z.so"
cp -f "$TMP_STAGE/out/libaudio_bluetooth_hdi_adapter_server.z.so" "$LAB_DIR/libaudio_bluetooth_hdi_adapter_server.z.so"
cp -f "$TMP_STAGE/out/hoa_ohos_a2dp_probe" "$LAB_DIR/hoa_ohos_a2dp_probe"
chmod 0644 "$LAB_DIR/libhdi_audio_bluetooth.z.so" "$LAB_DIR/libaudio_bluetooth_hdi_adapter_server.z.so"
chmod 0755 "$LAB_DIR/hoa_ohos_a2dp_probe"
shasum -a 256 "$LAB_DIR/libhdi_audio_bluetooth.z.so" "$LAB_DIR/libaudio_bluetooth_hdi_adapter_server.z.so" "$LAB_DIR/hoa_ohos_a2dp_probe"
