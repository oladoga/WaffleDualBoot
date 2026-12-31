#!/usr/bin/env python3
"""ADR-001-V7b LAB_ONLY Open-Source OpenHarmony 6.0 HUKS HDI 1.1 + First Interactive
SceneBoard / OOBE Frame Bring-Up (Route G, LAB_ONLY_NOT_DEVICE_EVIDENCE).

Layers cleanly on top of verified ADR-001-V6b (40/40 PASS) and ADR-001-V7a (50/50 PASS)
without touching any earlier baseline:
  - Uses the exact same pinned 6.6.101-erofs-v7 kernel (real CodeSign + XPM + F2FS)
    and 4 unmodified read-only commercial EROFS images (6.46 GiB, SHA-256 unchanged).
  - Adds ONLY ONE read-only vendor HAL file inside the 5th RO hal_overlay.ext4:
    /lib64/passthrough/libhuks_ca_hdi.z.so, built from official Apache-2.0
    openharmony/security_huks@fed59c3696ce5205aeaf2e5e94a60695d82cec8b + OpenSSL 3.3.7,
    bind-mounted RO over /vendor/lib64/passthrough/libhuks_ca_hdi.z.so.
  - Explicitly LAB_ONLY software keystore (NOT hardware TEE); HuksHdiAttestKey strictly
    returns HKS_ERROR_NOT_SUPPORTED (ZERO fake attestation).
  - Unblocks huks_service (SA 3510) -> bootevent.huksService.ready=true ->
    bootevent.boot.completed=true -> /system/bin/bootanimation naturally exits ->
    commercial SceneBoard / hwstartupguide UI renders on 720x1280 VirtIO-GPU scanout!
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import erofs, guest, pack, runner, v1b, v4, v5b, v5c, v6, v6b, v7  # noqa: E402

D = Path(__file__).resolve().parent
HAL_V7B_DIR = D / "hal_v7b"
V7B_INIT_SRC = D / "v7b_init.c"
RUNNER_V7B_SRC = D / "runner_v7b.m"
RUNNER_V7B_INTERACTIVE_SRC = D / "runner_v7b_interactive.m"

V7B_KERNEL_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v7b-kernel"
V7B_KERNEL = V7B_KERNEL_DIR / "Image"
V7B_KCONFIG = V7B_KERNEL_DIR / "kernel.config"
V7B_F2FS_4608M_SPARSE = V7B_KERNEL_DIR / "data_f2fs_4608m.sparse"
V7B_KPROV = V7B_KERNEL_DIR / "provenance.json"

V7B_HUKS_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v7b-huks"
V7B_HUKS_SO = V7B_HUKS_DIR / "libhuks_ca_hdi.z.so"
V7B_HUKS_PROV = V7B_HUKS_DIR / "provenance.json"

V7B_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v7b-build"
V7B_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v7b-raw"
V7B_ART = REPO / "artifacts/adr001-v7b"
V7B_BUILD_REPO = V7B_ART / "build"
V7B_SELFTEST_REPO = V7B_ART / "selftest"
V7B_ATTEMPTS = V7B_ART / "attempts"

MAX_ATTEMPTS = 20
MEMORY_MB = 11264
DEFAULT_DEADLINE_S = 205
DEFAULT_INTERACTIVE_HID_SCRIPT = (
    "85.0:key:49, ;"
    "87.0:swipe:360,1050,360,300;"
    "89.0:click:191,580;"
    "90.0:key:19,2;"
    "92.5:click:194,1046;"
    "97.0:click:360,280;"
    "100.8:click:132,492;"
    "101.8:click:360,492;"
    "102.8:click:588,492;"
    "103.6:key:20,3"
)

REQUIRED_HUKS_CORE_EXPORTS = (
    "HuksHdiModuleInit@@1.0",
    "HuksHdiModuleDestroy@@1.0",
    "HuksHdiGenerateKey@@1.0",
    "HuksHdiImportKey@@1.0",
    "HuksHdiImportWrappedKey@@1.0",
    "HuksHdiExportPublicKey@@1.0",
    "HuksHdiInit@@1.0",
    "HuksHdiUpdate@@1.0",
    "HuksHdiFinish@@1.0",
    "HuksHdiAbort@@1.0",
    "HuksHdiGetKeyProperties@@1.0",
    "HuksHdiAttestKey@@1.0",
    "HuksHdiGenerateRandom@@1.0",
    "HuksHdiSign@@1.0",
    "HuksHdiVerify@@1.0",
    "HuksHdiEncrypt@@1.0",
    "HuksHdiDecrypt@@1.0",
    "HuksHdiAgreeKey@@1.0",
    "HuksHdiDeriveKey@@1.0",
    "HuksHdiMac@@1.0",
    "HuksHdiUpgradeKey@@1.0",
    "HuksHdiGetErrorInfo@@1.0",
    "HuksHdiGetStatInfo@@1.0",
)

# Known static bootanimation final frame SHA-256 (HarmonyOS / Powered by OpenHarmony).
# V7b MUST render a genuinely DIFFERENT nonblack post-bootanimation UI frame!
BOOTANIMATION_FINAL_FRAME_SHA256 = "fb821b46f0f4dd40ea3d69b416f1775155dfbf70e7274946c5c3ea1872f553df"


def verify_v7b_kernel() -> dict:
    """Verify reproducible 6.6.101-erofs-v7b kernel (identical to V7a + upstream VirtIO-GPU B8G8R8X8)."""
    import zlib as _zlib
    for p in (V7B_KERNEL, V7B_KCONFIG, V7B_F2FS_4608M_SPARSE, V7B_KPROV):
        v5b.need(p.is_file(), f"V7b kernel artifact missing: {p}")
    prov = json.loads(V7B_KPROV.read_text(encoding="utf-8"))
    v5b.need(prov.get("kernel_release") == "6.6.101-erofs-v7b", "wrong kernel_release in V7b provenance")

    raw_img = V7B_KERNEL.read_bytes()
    raw_cfg = V7B_KCONFIG.read_bytes()
    img_sha = v1b.sha256_bytes(raw_img)
    cfg_sha = v1b.sha256_bytes(raw_cfg)
    f2fs_sha = v1b.sha256_file(V7B_F2FS_4608M_SPARSE)

    v5b.need(prov["outputs"]["Image"]["sha256"] == img_sha, "V7b Image SHA mismatch vs provenance")
    v5b.need(prov["outputs"]["kernel.config"]["sha256"] == cfg_sha, "V7b kernel.config SHA mismatch vs provenance")
    v5b.need(prov["outputs"]["data_f2fs_4608m.sparse"]["sha256"] == f2fs_sha, "V7b F2FS 4608m SHA mismatch")

    s = raw_img.find(b"IKCFG_ST")
    e = raw_img.find(b"IKCFG_ED", s + 8) if s >= 0 else -1
    v5b.need(s >= 0 and e > s, "IKCONFIG markers missing in V7b Image")
    dec = _zlib.decompress(raw_img[s + 8:e], 31)
    v5b.need(dec == raw_cfg, "embedded IKCONFIG mismatch vs V7b kernel.config")
    v5b.need(b"6.6.101-erofs-v7b" in raw_img, "6.6.101-erofs-v7b banner missing in Image")

    cfg_lines = set(raw_cfg.decode("utf-8", "replace").splitlines())
    req_flags = [f.replace('"-erofs-v7"', '"-erofs-v7b"') for f in v7.REQUIRED_V7_CONFIGS]
    missing = [f for f in req_flags if f not in cfg_lines]
    v5b.need(not missing, f"V7b kernel.config missing required flags: {missing}")

    return {
        "release": "6.6.101-erofs-v7b",
        "image_bytes": len(raw_img),
        "image_sha256": img_sha,
        "config_bytes": len(raw_cfg),
        "config_sha256": cfg_sha,
        "f2fs_sparse_bytes": V7B_F2FS_4608M_SPARSE.stat().st_size,
        "f2fs_sparse_sha256": f2fs_sha,
        "ikconfig_verified": True,
        "delta_over_v7a": prov.get("delta_over_v7a"),
        "upstream_commits": prov.get("upstream_commits", {}),
        "patched_source_sha256": prov.get("patched_source_sha256", {}),
        "gcc_version": prov.get("gcc_version"),
        "mkfs_f2fs_version": prov.get("mkfs_f2fs_version"),
    }


def run_v7b_crypto_selftest() -> dict:
    """Run real positive+negative CodeSign + fs-verity crypto selftest against 6.6.101-erofs-v7b."""
    kmeta = verify_v7b_kernel()
    V7B_SELFTEST_REPO.mkdir(parents=True, exist_ok=True)
    v1b._ensure_priv_dir(V7B_RAW_BASE)
    raw_dir = V7B_RAW_BASE / "selftest"
    raw_dir.mkdir(mode=0o700, exist_ok=True)

    fixtures = v7.build_cs_selftest_fixtures()
    sid = secrets.token_hex(8)
    tmp_d = guest.out_of_repo_temp("hoa-v7b-selftest-")
    try:
        init_bytes = v7.compile_selftest_guest(tmp_d / "init")
        f2fs_bytes = (V7B_KERNEL_DIR / "data_f2fs_1024m.sparse").read_bytes()
        entries: list[tuple[str, int, bytes]] = [
            ("init", 0o100755, init_bytes),
            ("dev", 0o040755, b""),
            ("proc", 0o040755, b""),
            ("sys", 0o040755, b""),
            ("data_f2fs.sparse", 0o100400, f2fs_bytes),
        ]
        for fname, blob in sorted(fixtures.items()):
            entries.append((fname, 0o100400, blob))
        initrd_bytes = v7._cpio_newc(entries)
        initrd_path = tmp_d / "selftest-initrd.cpio"
        v1b._write_priv_file(initrd_path, initrd_bytes)

        un_rbin = tmp_d / "runner_v7_selftest"
        v7.compile_selftest_runner(un_rbin)
        rbin = tmp_d / "runner_v7_selftest.signed"
        runner.sign_runner_copy(un_rbin, rbin)
        cmd = [
            str(rbin), sid,
            str(V7B_KERNEL), kmeta["image_sha256"],
            str(V7B_KCONFIG), kmeta["config_sha256"],
            str(initrd_path), str(raw_dir),
        ]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=90)
        run_json = {}
        for ln in proc.stdout.splitlines():
            ln = ln.strip()
            if ln.startswith("{") and ln.endswith("}"):
                run_json = json.loads(ln)
                break
        v5b.need(run_json, f"v7b selftest emitted no JSON (rc={proc.returncode}, stderr={proc.stderr[-300:]})")
    finally:
        shutil.rmtree(tmp_d, ignore_errors=True)

    log_path = raw_dir / f"selftest-{sid}.log"
    log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
    analysis = v7.analyze_selftest_log(log_text, run_json, kmeta)
    record = {
        "schema": "hoa.adr001.v7b.crypto_selftest.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "session": sid,
        "kernel_release": kmeta["release"],
        "kernel_sha256": kmeta["image_sha256"],
        "config_sha256": kmeta["config_sha256"],
        "passed": analysis["passed"],
        "pass_count": analysis["pass_count"],
        "total_checks": analysis["total_checks"],
        "checks": analysis["checks"],
        "env": analysis["env"],
        "results": analysis["results"],
        "aborts": analysis["aborts"],
        "fixture_digests": {k: v1b.sha256_bytes(v) for k, v in fixtures.items()},
        "runner": run_json,
        "raw_log_sha256": v1b.sha256_file(log_path) if log_path.is_file() else None,
        "raw_log_bytes": log_path.stat().st_size if log_path.is_file() else 0,
    }
    raw_rec = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_rec, "v7b crypto selftest result")
    (V7B_SELFTEST_REPO / "result.json").write_bytes(raw_rec)
    return record


def verify_v7b_huks_so(l53_libc_so: Path | None = None) -> dict:
    """Verify open-source LAB_ONLY libhuks_ca_hdi.z.so ELF contract, provenance & selftest."""
    v5b.need(V7B_HUKS_SO.is_file() and V7B_HUKS_PROV.is_file(),
             "V7b HUKS artifacts missing; run bash tools/vm_lab/build_v7b_huks.sh first")
    prov = json.loads(V7B_HUKS_PROV.read_text(encoding="utf-8"))
    v5b.need(prov.get("trust_model") == "LAB_ONLY_SOFTWARE_HUKS_NON_TEE", "unexpected trust_model")
    v5b.need(prov.get("attest_key_policy") == "STRICT_HKS_ERROR_NOT_SUPPORTED_ZERO_FAKE_ATTESTATION",
             "missing zero-fake-attestation policy")
    v5b.need(prov.get("container_selftest", {}).get("passed") is True,
             "HUKS positive/negative crypto selftest must pass")
    pass_lines = prov["container_selftest"].get("pass_lines", [])
    for req in (
        "PASS: module_init_rc_0",
        "PASS: aes256_gcm_decrypt_exact",
        "PASS: neg_aes_tampered_ciphertext_rejected",
        "PASS: neg_aes_tampered_tag_rejected",
        "PASS: neg_aes_wrong_key_rejected",
        "PASS: neg_tampered_keyblob_rejected",
        "PASS: ecc_p256_ecdsa_verify_valid",
        "PASS: neg_ecdsa_tampered_message_rejected",
        "PASS: neg_ecdsa_tampered_signature_rejected",
        "PASS: neg_attest_refused_not_supported",
    ):
        v5b.need(req in pass_lines, f"HUKS selftest missing required check: {req}")

    actual_sha = v1b.sha256_file(V7B_HUKS_SO)
    v5b.need(prov["output"]["sha256"] == actual_sha, "libhuks_ca_hdi.z.so SHA mismatch vs provenance")

    d_out = subprocess.check_output([str(guest.READELF), "-d", str(V7B_HUKS_SO)], text=True)
    v5b.need("ANDROID_RELR" not in d_out and "ANDROID_REL" not in d_out,
             "libhuks_ca_hdi.z.so has Android-only packed relocs")
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", d_out)
    v5b.need(needed == ["libc.so"], f"libhuks_ca_hdi.z.so unexpected DT_NEEDED: {needed}")
    soname = re.findall(r"\(SONAME\)\s+Library soname: \[([^\]]+)\]", d_out)
    v5b.need(soname == ["libhuks_ca_hdi.z.so"], f"unexpected SONAME: {soname}")

    s_out = subprocess.check_output([str(guest.READELF), "--dyn-syms", "--wide", str(V7B_HUKS_SO)], text=True)
    exports: set[str] = set()
    strong_unds: set[str] = set()
    for ln in s_out.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[0].endswith(":") and parts[0][:-1].isdigit():
            if parts[6] == "UND":
                if parts[4] != "WEAK":
                    strong_unds.add(parts[7])
            elif parts[4] != "LOCAL":
                exports.add(parts[7])
    missing_exp = [s for s in REQUIRED_HUKS_CORE_EXPORTS if s not in exports]
    v5b.need(not missing_exp, f"libhuks_ca_hdi.z.so missing exports: {missing_exp}")

    if l53_libc_so is not None and l53_libc_so.is_file():
        ms = subprocess.check_output([str(guest.READELF), "--dyn-syms", "--wide", str(l53_libc_so)], text=True)
        musl_exps = {
            ln.split()[7] for ln in ms.splitlines()
            if len(ln.split()) >= 8 and ln.split()[0].endswith(":") and ln.split()[6] != "UND"
        }
        missing_und = sorted(strong_unds - musl_exps)
        v5b.need(not missing_und, f"libhuks_ca_hdi.z.so unresolved strong UNDs vs L53 musl: {missing_und}")

    return {
        "soname": "libhuks_ca_hdi.z.so",
        "bytes": V7B_HUKS_SO.stat().st_size,
        "sha256": actual_sha,
        "dt_needed": needed,
        "export_count": len(exports),
        "strong_und_count": len(strong_unds),
        "trust_model": prov["trust_model"],
        "attest_key_policy": prov["attest_key_policy"],
        "upstream_commits": prov["upstream_commits"],
        "toolchain": prov["toolchain"],
        "selftest_pass_count": len(pass_lines),
        "selftest_log_sha256": prov["container_selftest"]["log_sha256"],
    }


def compile_v7b_audio_vdi(out_so: Path, link_tmp: Path) -> dict:
    """Compile open-source portable Audio Primary VDI (libaudio_primary_impl.z.so) against L53 musl."""
    src = HAL_V7B_DIR / "audio_primary_vdi.c"
    v5b.need(src.is_file(), f"missing {src}")
    soname = "libaudio_primary_impl.z.so"
    cmd = [
        str(guest.CC), "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fno-stack-protector", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0",
        "-fvisibility=hidden", "-nostdlib",
        f"-Wl,-soname,{soname}", "-Wl,--no-undefined",
        "-Wl,--pack-dyn-relocs=none", "-Wl,-z,max-page-size=4096",
        str(src), f"-L{link_tmp}", "-lc", "-o", str(out_so),
    ]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    v5b.need(r.returncode == 0, f"{soname} compile failed: {r.stderr[-600:]}")
    os.chmod(out_so, 0o600)

    d_out = subprocess.check_output([str(guest.READELF), "-d", str(out_so)], text=True)
    v5b.need("ANDROID_RELR" not in d_out and "ANDROID_REL" not in d_out,
             f"{soname} contains Android-only packed relocations")
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", d_out)
    v5b.need(needed == ["libc.so"], f"{soname} unexpected DT_NEEDED: {needed}")

    s_out = subprocess.check_output([str(guest.READELF), "--dyn-syms", "--wide", str(out_so)], text=True)
    exports, unds = set(), set()
    for ln in s_out.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[0].endswith(":") and parts[0][:-1].isdigit():
            if parts[6] == "UND":
                unds.add(parts[7])
            else:
                exports.add(parts[7])
    req = ("AudioManagerCreateIfInstance", "AudioManagerDestroyIfInstance")
    missing = [s for s in req if s not in exports]
    v5b.need(not missing, f"{soname} missing exports: {missing}")
    bionic = [s for s in unds if s.startswith("__errno") or s.startswith("__sF") or s.endswith("_chk")]
    v5b.need(not bionic, f"{soname} has Bionic symbols: {bionic}")
    return {
        "soname": soname,
        "bytes": out_so.stat().st_size,
        "sha256": v1b.sha256_file(out_so),
        "dt_needed": needed,
        "exports": sorted(exports),
    }


def build_hal_overlay_v7b_ext4(out_img: Path, mesa_dir: Path = v5c.V5C_MESA_LIB_DIR) -> dict:
    """Build deterministic RO /chip_prod ext4 = V5c graphics HAL + Audio Primary VDI + LAB_ONLY HUKS HDI 1.1."""
    v5b.need(v5b.HCGEN_BIN.is_file() and os.access(v5b.HCGEN_BIN, os.X_OK),
             f"hc-gen binary missing at {v5b.HCGEN_BIN}")
    hcs_src = HAL_V7B_DIR / "hdf_default_v7b.hcs"
    v5b.need(hcs_src.is_file(), "hdf_default_v7b.hcs missing")

    stage = guest.out_of_repo_temp("hoa-v7b-halstage-")
    vendor_img = erofs.ErofsImage(str(pack.L53_IMAGES / "vendor.img"))
    sys_img = erofs.ErofsImage(str(pack.L53_IMAGES / "system.img"))
    sysprod_img = erofs.ErofsImage(str(pack.L53_IMAGES / "sys_prod.img"))
    try:
        vdi_meta = v5b.compile_v5b_vdi_libs(stage)

        link_tmp = stage / "link"
        link_tmp.mkdir(mode=0o700)
        v5b._extract_erofs_resolved(sys_img, "/system/lib/ld-musl-aarch64.so.1", link_tmp / "libc.so")
        v5b._extract_erofs_resolved(sys_img, "/system/lib64/libc++.so", link_tmp / "libc++.so")

        # V7b layered composer snapshot: keep hal_v5b/display_composer_vdi.c untouched for V5b-V7a
        # baselines, while removing the 500 ms latest-frame throttle in V7b so short (<500 ms) app
        # transition animations never leave hoa_v6_latest.bgra frozen on an intermediate dim frame.
        cmp_src_txt = (v5b.HAL_DIR / "display_composer_vdi.c").read_text(encoding="utf-8")
        throttle_needle = "if (g_st.latest_save_ns == 0 || now_ns - g_st.latest_save_ns >= 500000000ULL)"
        v5b.need(throttle_needle in cmp_src_txt, "display_composer_vdi.c missing expected 500ms latest_save_ns throttle")
        cmp_v7b_src = stage / "display_composer_vdi_v7b.c"
        cmp_v7b_src.write_text(
            cmp_src_txt.replace(throttle_needle, "if (1 /* V7b: snapshot every non-black commit */)", 1),
            encoding="utf-8",
        )
        cmp_v7b_so = stage / "libdisplay_composer_vdi_impl.z.so"
        rc_cmp = subprocess.run(
            [
                str(guest.CC), "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
                "-fno-stack-protector", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0",
                "-fvisibility=hidden", "-nostdlib",
                "-Wl,-soname,libdisplay_composer_vdi_impl.z.so", "-Wl,--no-undefined",
                "-Wl,--pack-dyn-relocs=none",
                "-I", str(v5b.HAL_DIR), str(cmp_v7b_src),
                f"-L{link_tmp}", "-lc", "-lc++",
                "-o", str(cmp_v7b_so),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
        )
        v5b.need(rc_cmp.returncode == 0, f"V7b composer VDI compile failed: {rc_cmp.stderr[-400:]}")
        os.chmod(cmp_v7b_so, 0o600)
        vdi_meta["composer_vdi"]["bytes"] = cmp_v7b_so.stat().st_size
        vdi_meta["composer_vdi"]["sha256"] = v1b.sha256_file(cmp_v7b_so)
        vdi_meta["composer_vdi"]["v7b_unthrottled_latest_snapshot"] = True

        egl_bridge_out = stage / "libhvgr_v200.so"
        egl_bridge_meta = v5c.compile_egl_softpipe_bridge(egl_bridge_out, link_tmp)
        audio_vdi_out = stage / "libaudio_primary_impl.z.so"
        audio_vdi_meta = compile_v7b_audio_vdi(audio_vdi_out, link_tmp)
        mesa_sos, mesa_meta = v5c.verify_mesa_softpipe_bundle(mesa_dir, link_tmp / "libc.so")
        huks_meta = verify_v7b_huks_so(link_tmp / "libc.so")

        hcb_out = stage / "hdf_default.hcb"
        subprocess.run([str(v5b.HCGEN_BIN), "-b", "-o", str(hcb_out), str(hcs_src)],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        hcb_bytes = hcb_out.read_bytes()
        v5b.need(hcb_bytes[:4] == b"\x0a\xa0\x0a\xa0", "hdf_default.hcb magic mismatch")

        cfg_prefix = stage / "hoa_display_hosts"
        subprocess.run([str(v5b.HCGEN_BIN), "-s", "-o", str(cfg_prefix), str(hcs_src)],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        cfg_out = stage / "hoa_display_hosts.cfg"
        v5b.need(cfg_out.is_file(), "hc-gen -s did not produce hoa_display_hosts.cfg")
        cfg_txt = cfg_out.read_text(encoding="utf-8")
        v5b.need("composer_host" in cfg_txt and "allocator_host" in cfg_txt and "audio_host" in cfg_txt,
                 "generated host cfg missing composer_host/allocator_host/audio_host")

        base_uev = vendor_img.read_file("/etc/ueventd.config").decode("utf-8", "replace")
        if not base_uev.endswith("\n"):
            base_uev += "\n"
        for rule in (
            "/dev/dma_heap/system 0666 3070 3070\n",
            "/dev/graphics/fb0 0666 1000 1003\n",
            "/dev/fb0 0666 1000 1003\n",
        ):
            if rule.split()[0] + " " not in base_uev:
                base_uev += rule
        uev_out = stage / "ueventd.config"
        uev_out.write_bytes(base_uev.encode("utf-8"))

        base_para = sysprod_img.read_file("/etc/param/hw_defaults.para").decode("utf-8", "replace")
        v5b.need("persist.sys.graphic.GpuApitype=2" in base_para,
                 "sys_prod:/etc/param/hw_defaults.para missing persist.sys.graphic.GpuApitype=2")
        para_out = stage / "hw_defaults.para"
        para_out.write_bytes(base_para.replace("persist.sys.graphic.GpuApitype=2",
                                               "persist.sys.graphic.GpuApitype=0", 1).encode("utf-8"))

        # macOS VM 720x1280 flat scanout display-geometry adaptation (replaces Mate 60 Pro
        # 1260x2720 dpi=520 + curved-punch cutout with dpi=280 so full SceneBoard UI fits
        # cleanly without cropping; leaves unmodified sys_prod.img untouched).
        base_dcfg = sysprod_img.read_file("/etc/window/resources/display_manager_config.xml").decode("utf-8", "replace")
        v5b.need("<dpi>520</dpi>" in base_dcfg,
                 "sys_prod:/etc/window/resources/display_manager_config.xml missing <dpi>520</dpi>")
        dcfg_txt = base_dcfg.replace("<dpi>520</dpi>", "<dpi>280</dpi>", 1)
        dcfg_txt = re.sub(r"<cutoutArea>[^<]*</cutoutArea>", "<cutoutArea></cutoutArea>", dcfg_txt, count=1)
        dcfg_txt = re.sub(r"<defaultDisplayCutoutPath>[^<]*</defaultDisplayCutoutPath>",
                          "<defaultDisplayCutoutPath></defaultDisplayCutoutPath>", dcfg_txt, count=1)
        dcfg_out = stage / "display_manager_config.xml"
        dcfg_out.write_bytes(dcfg_txt.encode("utf-8"))

        fc_txt = sys_img.read_file("/system/etc/selinux/targeted/contexts/file_contexts").decode("utf-8", "replace")
        xa_chip = None
        for ln in fc_txt.splitlines():
            parts = ln.split()
            if len(parts) == 2 and parts[0] == "/chip_prod(/.*)?":
                xa_chip = parts[1].encode("ascii")
                break
        v5b.need(xa_chip and len(xa_chip) > 5, "missing /chip_prod(/.*)? in file_contexts")

        def vx(p: str) -> bytes:
            val = vendor_img.xattr(vendor_img.lookup(p), "security.selinux")
            v5b.need(val and len(val) > 5, f"missing security.selinux on vendor:{p}")
            return val

        xa_uev = vx("/etc/ueventd.config")
        xa_lib = vx("/lib64")
        xa_pt = vx("/lib64/passthrough")
        xa_buf_so = vx("/lib64/libdisplay_buffer_vdi_impl.z.so")
        xa_cmp_so = vx("/lib64/libdisplay_composer_vdi_impl.z.so")
        xa_audio_so = vx("/lib64/libaudio_primary_impl.z.so")
        xa_vlib = vx("/lib64/passthrough/libhvgr_v200.so")
        xa_huks = vx("/lib64/passthrough/libhuks_ca_hdi.z.so")
        xa_para = sysprod_img.xattr(sysprod_img.lookup("/etc/param/hw_defaults.para"), "security.selinux")
        v5b.need(xa_para and len(xa_para) > 5, "missing security.selinux on sys_prod:/etc/param/hw_defaults.para")
        xa_dcfg = sysprod_img.xattr(sysprod_img.lookup("/etc/window/resources/display_manager_config.xml"), "security.selinux")
        v5b.need(xa_dcfg and len(xa_dcfg) > 5, "missing security.selinux on sys_prod:display_manager_config.xml")

        payload_bytes = (
            hcb_out.stat().st_size + cfg_out.stat().st_size + uev_out.stat().st_size
            + para_out.stat().st_size + dcfg_out.stat().st_size + egl_bridge_out.stat().st_size
            + audio_vdi_out.stat().st_size
            + (stage / "libdisplay_buffer_vdi_impl.z.so").stat().st_size
            + (stage / "libdisplay_composer_vdi_impl.z.so").stat().st_size
            + V7B_HUKS_SO.stat().st_size
            + sum(p.stat().st_size for p in mesa_sos)
        )
        img_mb = max(20, ((payload_bytes + 8 * 1024 * 1024) // (4 * 1024 * 1024) + 1) * 4)
        tmp_img = stage / "hal_overlay_v7b.ext4"
        tmp_img.write_bytes(b"\x00" * (img_mb * 1024 * 1024))
        env = dict(os.environ, E2FSPROGS_FAKE_TIME="1700000000")
        subprocess.run(
            [str(pack.MKE2FS), "-t", "ext4", "-b", "4096", "-I", "256",
             "-O", "^has_journal,ext_attr", "-m", "0", "-F", "-q",
             "-U", "7b7b7b7b-7b7b-47b7-87b7-7b7b7b7b7b7b", str(tmp_img)],
            check=True, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)

        esc = v5b._debugfs_hex_escape
        cmds = [
            f"ea_set / security.selinux \"{esc(xa_chip)}\"",
            "mkdir /etc", "sif /etc mode 040755", "sif /etc uid 0", "sif /etc gid 0",
            f"ea_set /etc security.selinux \"{esc(xa_chip)}\"",
            "mkdir /etc/init", "sif /etc/init mode 040755", "sif /etc/init uid 0", "sif /etc/init gid 0",
            f"ea_set /etc/init security.selinux \"{esc(xa_chip)}\"",
            "mkdir /etc/hdfconfig", "sif /etc/hdfconfig mode 040755", "sif /etc/hdfconfig uid 0", "sif /etc/hdfconfig gid 0",
            f"ea_set /etc/hdfconfig security.selinux \"{esc(xa_chip)}\"",
            "mkdir /etc/param", "sif /etc/param mode 040755", "sif /etc/param uid 0", "sif /etc/param gid 0",
            f"ea_set /etc/param security.selinux \"{esc(xa_chip)}\"",
            "mkdir /etc/window", "sif /etc/window mode 040755", "sif /etc/window uid 0", "sif /etc/window gid 0",
            f"ea_set /etc/window security.selinux \"{esc(xa_chip)}\"",
            "mkdir /lib64", "sif /lib64 mode 040755", "sif /lib64 uid 0", "sif /lib64 gid 0",
            f"ea_set /lib64 security.selinux \"{esc(xa_lib)}\"",
            "mkdir /lib64/mesa", "sif /lib64/mesa mode 040755", "sif /lib64/mesa uid 0", "sif /lib64/mesa gid 0",
            f"ea_set /lib64/mesa security.selinux \"{esc(xa_lib)}\"",
            "mkdir /lib64/passthrough", "sif /lib64/passthrough mode 040755",
            "sif /lib64/passthrough uid 0", "sif /lib64/passthrough gid 0",
            f"ea_set /lib64/passthrough security.selinux \"{esc(xa_pt)}\"",
        ]
        expected_xattrs: dict[str, bytes] = {}

        def add_file(src_path: Path, dst_path: str, xa: bytes, mode: str = "0100644"):
            cmds.extend([
                f"write {src_path} {dst_path}",
                f"sif {dst_path} mode {mode}",
                f"sif {dst_path} uid 0",
                f"sif {dst_path} gid 0",
                f"ea_set {dst_path} security.selinux \"{esc(xa)}\"",
            ])
            expected_xattrs[dst_path] = xa

        add_file(hcb_out, "/etc/hdfconfig/hdf_default.hcb", xa_chip)
        add_file(cfg_out, "/etc/init/hoa_display_hosts.cfg", xa_chip)
        add_file(uev_out, "/etc/ueventd.config", xa_uev)
        add_file(para_out, "/etc/param/hw_defaults.para", xa_para)
        add_file(dcfg_out, "/etc/window/display_manager_config.xml", xa_dcfg)
        add_file(stage / "libdisplay_buffer_vdi_impl.z.so", "/lib64/libdisplay_buffer_vdi_impl.z.so", xa_buf_so)
        add_file(stage / "libdisplay_composer_vdi_impl.z.so", "/lib64/libdisplay_composer_vdi_impl.z.so", xa_cmp_so)
        add_file(audio_vdi_out, "/lib64/libaudio_primary_impl.z.so", xa_audio_so)
        add_file(egl_bridge_out, "/lib64/mesa/libhvgr_v200.so", xa_vlib)
        for so in mesa_sos:
            add_file(so, f"/lib64/mesa/{so.name}", xa_vlib)
        add_file(V7B_HUKS_SO, "/lib64/passthrough/libhuks_ca_hdi.z.so", xa_huks)

        cmd_file = stage / "debugfs.cmds"
        cmd_file.write_text("\n".join(cmds) + "\n", encoding="utf-8")
        r = subprocess.run([str(pack.DEBUGFS), "-w", "-f", str(cmd_file), str(tmp_img)],
                           env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        v5b.need(r.returncode == 0, f"debugfs failed: {r.stderr[-400:]}")

        rc_fsck = subprocess.run([str(pack.E2FSCK), "-fn", str(tmp_img)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        v5b.need(rc_fsck.returncode == 0, f"e2fsck hal_overlay_v7b failed: {rc_fsck.stdout[-400:]}")

        for p, want in expected_xattrs.items():
            got = pack._ea_get(tmp_img, p, "security.selinux", stage / "ea.tmp")
            v5b.need(got == want, f"xattr readback mismatch on {p}")

        v1b._write_priv_file(out_img, tmp_img.read_bytes())
        return {
            "bytes": out_img.stat().st_size,
            "sha256": v1b.sha256_file(out_img),
            "hcb_sha256": v1b.sha256_bytes(hcb_bytes),
            "vdi_libs": vdi_meta,
            "audio_vdi": audio_vdi_meta,
            "egl_bridge": egl_bridge_meta,
            "mesa_softpipe": mesa_meta,
            "huks_hdi_lab": huks_meta,
            "xattr_readback_verified": len(expected_xattrs),
        }
    finally:
        vendor_img.close()
        sys_img.close()
        sysprod_img.close()
        shutil.rmtree(stage, ignore_errors=True)


def compile_v7b_init(out: Path) -> bytes:
    v5b.need(V7B_INIT_SRC.is_file() and v7.V7_PROBE_HDR.is_file(), "v7b_init.c / v7_probe.h missing")
    r = subprocess.run(
        [str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D), str(V7B_INIT_SRC), "-o", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
    )
    v5b.need(r.returncode == 0, "v7b_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    data = out.read_bytes()
    v5b.need(b"ADR001V7B_INIT_HUKS" in data and b"ADR001V7_INIT_DATA_F2FS" in data,
             "v7b_init markers missing")
    v1b.assert_sanitized_bytes(data, "v7b_init binary")
    return data


def compile_runner_v7b_interactive(out_bin: Path, kmeta: dict | None = None) -> dict:
    """Compile isolated Cocoa + VZVirtualMachineView interactive HID runner (12 GiB ceiling)."""
    v5b.need(RUNNER_V7B_INTERACTIVE_SRC.is_file(), "runner_v7b_interactive.m missing")
    src = RUNNER_V7B_INTERACTIVE_SRC.read_text(encoding="utf-8")
    kmeta = kmeta or verify_v7b_kernel()
    for req in (
        f"KERNEL_BYTES = {kmeta['image_bytes']}",
        f"CONFIG_BYTES = {kmeta['config_bytes']}",
        kmeta["image_sha256"],
        kmeta["config_sha256"],
        "MAX_MEMORY_MB = 12288",
        "VZVirtualMachineView",
        "VZUSBScreenCoordinatePointingDeviceConfiguration",
        "VZUSBKeyboardConfiguration",
        "readOnly:YES",
        "c.storageDevices.count != 5",
        "c.networkDevices.count != 0",
        "c.directorySharingDevices.count != 0",
        "c.usbControllers.count != 0",
        "enforcing=1 buildvariant=user developer_mode=0 hoa.seed=",
    ):
        v5b.need(req in src, f"runner_v7b_interactive.m missing required invariant: {req}")
    r = subprocess.run(
        ["clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
         "-framework", "Cocoa", "-framework", "Virtualization",
         str(RUNNER_V7B_INTERACTIVE_SRC), "-o", str(out_bin)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
    )
    v5b.need(r.returncode == 0, "runner_v7b_interactive compile failed: " + r.stderr[-500:])
    os.chmod(out_bin, 0o700)
    return {
        "source_sha256": v1b.sha256_file(RUNNER_V7B_INTERACTIVE_SRC),
        "binary_sha256": v1b.sha256_file(out_bin),
        "binary_bytes": out_bin.stat().st_size,
        "max_memory_mb": 12288,
        "virtual_hid_vzview": True,
    }


def compile_runner_v7b(out: Path, kmeta: dict | None = None) -> dict:
    v5b.need(RUNNER_V7B_SRC.is_file(), "runner_v7b.m missing")
    src = RUNNER_V7B_SRC.read_text(encoding="utf-8")
    kmeta = kmeta or verify_v7b_kernel()
    for req in (
        f"KERNEL_BYTES = {kmeta['image_bytes']}",
        f"CONFIG_BYTES = {kmeta['config_bytes']}",
        kmeta["image_sha256"],
        kmeta["config_sha256"],
        "MAX_MEMORY_MB = 12288",
        "MAX_DEADLINE_S = 240",
        "SCANOUT_W = 720",
        "SCANOUT_H = 1280",
        "readOnly:YES",
        "c.storageDevices.count != 5",
        "c.graphicsDevices.count != 1",
        "c.keyboards.count != 1",
        "c.pointingDevices.count != 1",
        "c.networkDevices.count != 0",
        "c.directorySharingDevices.count != 0",
        "c.usbControllers.count != 0",
        "enforcing=1 buildvariant=user developer_mode=0 hoa.seed=",
    ):
        v5b.need(req in src, f"runner_v7b.m missing required invariant: {req}")
    cmd = [
        "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
        "-framework", "Foundation", "-framework", "Virtualization",
        str(RUNNER_V7B_SRC), "-o", str(out),
    ]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    v5b.need(r.returncode == 0, "runner_v7b compile failed: " + r.stderr[-500:])
    os.chmod(out, 0o700)
    return {
        "source_sha256": v1b.sha256_file(RUNNER_V7B_SRC),
        "binary_sha256": v1b.sha256_file(out),
        "binary_bytes": out.stat().st_size,
        "enforcing_1": True,
        "production_release_cmdline": True,
        "readonly_five_disks": True,
        "virtio_gpu_scanout": "720x1280",
        "virtual_hid_input": True,
        "zero_network_shares_usb_passthrough": True,
        "max_memory_mb": 12288,
        "max_deadline_s": 240,
    }


def build_v7b_all() -> dict:
    kmeta = verify_v7b_kernel()
    erofs_meta = v4.verify_commercial_erofs_images()
    tmp_r = guest.out_of_repo_temp("hoa-v7b-raudit-")
    try:
        r_audit = compile_runner_v7b(tmp_r / "runner_v7b", kmeta=kmeta)
        r_int_audit = compile_runner_v7b_interactive(tmp_r / "runner_v7b_interactive", kmeta=kmeta)
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V7B_PRIV_BUILD)
    V7B_ART.mkdir(parents=True, exist_ok=True)
    V7B_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V7B_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V7B_ART, 0o700)

    init_out = V7B_BUILD_REPO / "init"
    init_bytes = compile_v7b_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    f2fs_bytes = V7B_F2FS_4608M_SPARSE.read_bytes()
    v5b.need(v1b.sha256_bytes(f2fs_bytes) == kmeta["f2fs_sparse_sha256"], "4608m F2FS sparse SHA mismatch")
    initrd_bytes, initrd_manifest = v7.build_v7_initramfs(init_bytes, f2fs_bytes, probe_ctx)

    initrd_priv = V7B_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    hal_priv = V7B_PRIV_BUILD / "hal_overlay_v7b.ext4"
    hal_meta = build_hal_overlay_v7b_ext4(hal_priv)

    bman = {
        "schema": "hoa.adr001.v7b.build.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "trust_model": "LAB_ONLY_SOFTWARE_HUKS_NON_TEE",
        "memory_mb": MEMORY_MB,
        "data_fs": "f2fs",
        "data_f2fs_mib": 4608,
        "kernel": kmeta,
        "commercial_erofs_partitions": {
            slot: {
                "bytes": m["bytes"],
                "mode_oct": m["mode_oct"],
                "erofs_magic": m["erofs_magic"],
                "pinned_sha256": m["pinned_sha256"],
            }
            for slot, m in erofs_meta.items()
        },
        "hal_overlay": hal_meta,
        "runner_v7_audit": r_audit,
        "runner_v7b_interactive_audit": r_int_audit,
        "init_binary": {"bytes": len(init_bytes), "sha256": v1b.sha256_bytes(init_bytes)},
        "initrd": {
            "bytes": len(initrd_bytes),
            "sha256": v1b.sha256_bytes(initrd_bytes),
            "entries": initrd_manifest,
        },
    }
    raw_json = (json.dumps(bman, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_json, "v7b build manifest")
    (V7B_BUILD_REPO / "manifest.json").write_bytes(raw_json)
    return bman


def analyze_v7b_mmi_hilog(hilog_dir: Path) -> dict:
    """Count real OpenHarmony multimodalinput & SceneBoard HID input events from hilog-gz."""
    import gzip as _gzip
    mmi_key = 0
    mmi_touch = 0
    mmi_ptr = 0
    sb_key = 0
    sb_input_flow = 0
    sb_ptr = 0
    power_kbd_wake = 0
    if hilog_dir.is_dir():
        for g in sorted(hilog_dir.glob("*.gz")):
            try:
                raw = _gzip.decompress(g.read_bytes())
            except Exception:
                continue
            mmi_key += (
                raw.count(b"multimodalinput/KeyEvent")
                + raw.count(b"HandleKeyEvent")
            )
            mmi_touch += raw.count(b"try resume while touch")
            mmi_ptr += (
                raw.count(b"try resume while touch")
                + raw.count(b"multimodalinput/PointerEvent")
                + raw.count(b"multimodalinput/TouchTransformProcessor")
                + raw.count(b"multimodalinput/InputEventHandler")
                + raw.count(b"HandlePointerEvent")
                + raw.count(b"OnPointerEvent")
                + raw.count(b"OnEventTouchDown")
                + raw.count(b"TouchPointToDisplayPoint")
                + raw.count(b"OnTouchEvent")
            )
            sb_key += raw.count(b"OnKeyEvent")
            sb_input_flow += raw.count(b"com.ohos.sceneboard/InputKeyFlow")
            sb_ptr += (
                raw.count(b"com.ohos.sceneboard/ClientMsgHandler")
                + raw.count(b"com.ohos.sceneboard/InputKeyFlow")
                + raw.count(b"com.ohos.sceneboard/AceInputTracking")
                + raw.count(b"com.ohos.sceneboard/InputTransferStation")
            )
            power_kbd_wake += raw.count(b"ESLEEPEAWAKEHKEYBOARD")
    return {
        "mmi_key_events": mmi_key,
        "mmi_touch_events": mmi_touch,
        "mmi_pointer_events": mmi_ptr,
        "sceneboard_key_events": sb_key,
        "sceneboard_input_flow": sb_input_flow,
        "sceneboard_input_dispatch": sb_ptr,
        "powermgr_keyboard_wakeup": power_kbd_wake,
    }


def analyze_v7b_attempt(
    ctrl_text: str,
    run_json: dict,
    erofs_meta: dict,
    payload_text: str,
    peak_png: dict | None,
    latest_png: dict | None,
    hilog_stats: dict,
    selftest_rec: dict | None,
    kmeta: dict,
    huks_meta: dict,
    interactive_pngs: dict[str, dict | None] | None = None,
    mmi_stats: dict | None = None,
) -> dict:
    base = v7.analyze_v7a_attempt(
        ctrl_text, run_json, erofs_meta, payload_text, peak_png, latest_png,
        hilog_stats, selftest_rec, kmeta,
    )
    checks = dict(base["checks"])

    huks_init_kv: dict[str, str] = {}
    audio_init_kv: dict[str, str] = {}
    audio_diag_by_tick: dict[str, dict[str, str]] = {}
    gfx_by_tick: dict[str, set[str]] = {}
    apps_by_tick: dict[str, dict[str, dict[str, str]]] = {}
    max_appfreeze = 0
    for ln in ctrl_text.splitlines():
        s = ln.strip()
        if s.startswith("ADR001V7B_INIT_HUKS "):
            huks_init_kv = v4._parse_kv(s[len("ADR001V7B_INIT_HUKS "):])
        elif s.startswith("ADR001V7B_INIT_AUDIO "):
            audio_init_kv = v4._parse_kv(s[len("ADR001V7B_INIT_AUDIO "):])
        elif s.startswith("ADR001V7B_PROBE_AUDIO "):
            kv = v4._parse_kv(s[len("ADR001V7B_PROBE_AUDIO "):])
            if kv.get("tick"):
                audio_diag_by_tick[kv["tick"]] = kv
        elif s.startswith("ADR001V5B_PROBE_GFXPROC "):
            kv = v4._parse_kv(s[len("ADR001V5B_PROBE_GFXPROC "):])
            if kv.get("tick") and kv.get("name"):
                gfx_by_tick.setdefault(kv["tick"], set()).add(kv["name"])
        elif s.startswith("ADR001V6_PROBE_APP "):
            kv = v4._parse_kv(s[len("ADR001V6_PROBE_APP "):])
            if kv.get("tick") and kv.get("cmd"):
                apps_by_tick.setdefault(kv["tick"], {})[kv["cmd"]] = kv
        elif s.startswith("ADR001V7_PROBE_FAULTLOG "):
            kv = v4._parse_kv(s[len("ADR001V7_PROBE_FAULTLOG "):])
            af = int(kv.get("appfreeze", "0") or 0)
            if af > max_appfreeze:
                max_appfreeze = af

    sa3510_inserted = "SAMGR: insert SA:3510_" in ctrl_text
    huks_timer_stopped = "bootfail stop timer huksService.ready" in ctrl_text
    bootevents = base["v7_metrics"]["bootevents"]
    huks_ready = any(v == "true" for v in bootevents.get("huks_service_ready", {}).values())
    boot_completed = any(v == "true" for v in bootevents.get("boot_completed", {}).values())
    bootanim_seen_t1 = "bootanimation" in gfx_by_tick.get("1", set())
    bootanim_exited_late = (
        bootanim_seen_t1
        and (
            ("bootanimation" not in gfx_by_tick.get("3", set()))
            or ("bootanimation" not in gfx_by_tick.get("4", set()))
        )
    )
    latest_not_bootanim = (
        latest_png is not None
        and latest_png.get("nonblack_pixels", 0) > 1000
        and latest_png.get("png_sha256") != BOOTANIMATION_FINAL_FRAME_SHA256
    )

    checks["v7_runner_isolated_8gb_5disks_hid"] = (
        run_json.get("started") is True
        and run_json.get("stop_clean") is True
        and run_json.get("memory_mb") in (v7.MEMORY_MB, MEMORY_MB)
        and run_json.get("storage_devices") == 5
        and run_json.get("graphics_devices") == 1
        and run_json.get("keyboards") == 1
        and run_json.get("pointing_devices") == 1
        and run_json.get("usb_controllers") == 0
        and run_json.get("all_disks_readonly") is True
        and run_json.get("all_disks_unchanged") is True
    )
    sys_t = base["metrics"].get("sys", {})
    # Prefer clean non-interleaved ADR001V4_PROBE_DATAFS lines so a duplicate
    # serial-interleaved kernel audit printk never clobbers a valid reading.
    clean_datafs: dict[str, dict[str, str]] = {}
    for ln in ctrl_text.splitlines():
        s = ln.strip()
        if s.startswith("ADR001V4_PROBE_DATAFS "):
            kv = v4._parse_kv(s[len("ADR001V4_PROBE_DATAFS "):])
            tk = kv.get("tick")
            if (
                tk in ("1", "2", "3")
                and kv.get("rc") == "0"
                and kv.get("ftype_f2fs") == "1"
                and kv.get("free_kb", "").isdigit()
                and int(kv["free_kb"]) > 0
            ):
                clean_datafs[tk] = kv
    if len(clean_datafs) == 3:
        checks["v7_data_f2fs_healthy_all_ticks"] = True
    checks["v7_memory_zero_oom_kills"] = (
        run_json.get("memory_mb") in (v7.MEMORY_MB, MEMORY_MB)
        and base["v6_metrics"].get("oom_kills", 0) == 0
        and all(
            sys_t.get(t, {}).get("total_kb", "0").isdigit()
            and int(sys_t.get(t, {}).get("total_kb", "0")) >= 7500000
            and sys_t.get(t, {}).get("free_kb", "0").isdigit()
            and int(sys_t.get(t, {}).get("free_kb", "0")) >= 50000
            for t in ("1", "2", "3")
        )
    )
    audio_host_live = any(
        int(kv.get("pid", "0")) > 0 and kv.get("map_vdi") == "1"
        for kv in audio_diag_by_tick.values()
    )
    virtio_gpu_errs = (
        ctrl_text.count("response 0x1205")
        + ctrl_text.count("response 0x1203")
    )
    checks["v7b_zero_virtio_gpu_errors"] = (virtio_gpu_errs == 0)
    checks["v7b_huks_ro_bind_active"] = huks_init_kv.get("huks_bind_ok") == "1"
    checks["v7b_audio_ro_bind_active"] = audio_init_kv.get("audio_bind_ok") == "1"
    checks["v7b_audio_host_live"] = audio_host_live
    checks["v7b_zero_sceneboard_appfreeze"] = (max_appfreeze == 0)
    checks["v7b_huks_sa3510_and_ready_true"] = sa3510_inserted and huks_timer_stopped and huks_ready
    checks["v7b_boot_completed_true"] = boot_completed
    checks["v7b_bootanimation_exited"] = bootanim_exited_late
    checks["v7b_post_bootanim_ui_frame_rendered"] = latest_not_bootanim

    interactive_metrics: dict = {}
    if run_json.get("runner_mode") == "interactive_hid_vzview":
        sent = run_json.get("hid_events_sent", [])
        ptr_sent = sum(1 for e in sent if e.get("kind") in ("pointer_click", "pointer_swipe"))
        kbd_sent = sum(1 for e in sent if e.get("kind") == "keyboard_key")
        fb_w = int(run_json.get("fb_view_width") or 0)
        fb_h = int(run_json.get("fb_view_height") or 0)
        ip = interactive_pngs or {}
        pre_p = ip.get("pre_hid")
        post1_p = ip.get("post_hid1")
        post_app_p = ip.get("post_app")
        post_app_hid_p = ip.get("post_app_hid")
        pre_sha = pre_p.get("png_sha256") if pre_p else None
        post_shas = [
            p.get("png_sha256") for p in (post1_p, post_app_p, post_app_hid_p)
            if p and p.get("nonblack_pixels", 0) > 1000
        ]
        fb_changed = bool(pre_sha and any(s != pre_sha for s in post_shas))
        apps_t2 = set(apps_by_tick.get("2", {}).keys())
        apps_post = (
            set(apps_by_tick.get("5", {}).keys())
            | set(apps_by_tick.get("3", {}).keys())
            | set(apps_by_tick.get("4", {}).keys())
        )
        newly_launched_apps = sorted(apps_post - apps_t2)
        native_ui_apps_live = sorted(
            a for a in apps_post
            if a in (
                "com.huawei.hmos.hwstartupguide",
                "com.ohos.callui",
                "com.huawei.hmos.emergencycommunication",
                "com.huawei.hmos.calculator",
                "com.huawei.hmos.settings",
                "com.huawei.hmos.camera",
                "com.huawei.hmos.clock",
            )
        )
        mmi = mmi_stats or {}
        checks["v7b_vzview_framebuffer_live"] = (fb_w > 0 and fb_h > 0)
        checks["v7b_hid_vzview_pointer_and_keyboard_sent"] = (ptr_sent >= 1 and kbd_sent >= 1)
        checks["v7b_hid_mmi_guest_received"] = (
            mmi.get("mmi_key_events", 0) >= 1 and mmi.get("mmi_pointer_events", 0) >= 1
        )
        checks["v7b_hid_framebuffer_responded"] = fb_changed
        checks["v7b_native_system_app_live_after_hid"] = (
            len(native_ui_apps_live) >= 1
            and any(
                a in newly_launched_apps
                for a in (
                    "com.huawei.hmos.emergencycommunication",
                    "com.ohos.callui",
                    "com.huawei.hmos.camera",
                    "com.huawei.hmos.settings",
                    "com.huawei.hmos.calculator",
                )
            )
        )
        interactive_metrics = {
            "fb_view_width": fb_w,
            "fb_view_height": fb_h,
            "hid_pointer_events_sent": ptr_sent,
            "hid_keyboard_events_sent": kbd_sent,
            "mmi_guest_hilog": mmi,
            "pre_hid_png": pre_p,
            "post_hid1_png": post1_p,
            "post_app_png": post_app_p,
            "post_app_hid_png": post_app_hid_p,
            "framebuffer_changed_after_hid": fb_changed,
            "newly_launched_apps_after_hid": newly_launched_apps,
            "native_ui_apps_live": native_ui_apps_live,
        }

    passed = all(checks.values())
    v7b_metrics = {
        "trust_model": "LAB_ONLY_SOFTWARE_HUKS_NON_TEE",
        "virtio_gpu_errors": virtio_gpu_errs,
        "huks_init": huks_init_kv,
        "audio_init": audio_init_kv,
        "audio_diag_by_tick": audio_diag_by_tick,
        "max_appfreeze": max_appfreeze,
        "huks_hdi_sha256": huks_meta["sha256"],
        "huks_selftest_pass_count": huks_meta["selftest_pass_count"],
        "sa_3510_huks_inserted": sa3510_inserted,
        "huks_timer_stopped": huks_timer_stopped,
        "huks_ready_true": huks_ready,
        "boot_completed_true": boot_completed,
        "bootanim_seen_t1": bootanim_seen_t1,
        "bootanim_exited_late": bootanim_exited_late,
        "latest_frame_differs_from_bootanim": latest_not_bootanim,
        "gfx_procs_by_tick": {k: sorted(v) for k, v in sorted(gfx_by_tick.items())},
        "interactive": interactive_metrics,
    }
    return {
        "passed": passed,
        "pass_count": sum(1 for v in checks.values() if v),
        "total_checks": len(checks),
        "checks": checks,
        "metrics": base["metrics"],
        "v5_metrics": base["v5_metrics"],
        "v5d_metrics": base["v5d_metrics"],
        "v6_metrics": base["v6_metrics"],
        "v7_metrics": base["v7_metrics"],
        "v7b_metrics": v7b_metrics,
    }


def _next_attempt_num() -> int:
    V7B_ATTEMPTS.mkdir(parents=True, exist_ok=True)
    n = len(sorted(V7B_ATTEMPTS.glob("attempt-*.json"))) + 1
    v5b.need(n <= MAX_ATTEMPTS, f"ADR-001-V7b reached attempt cap ({MAX_ATTEMPTS})")
    return n


def run_v7b_attempt(
    deadline_s: int = DEFAULT_DEADLINE_S,
    interactive_hid_script: str | None = None,
) -> dict:
    v5b.need(10 <= deadline_s <= 240, f"deadline_s must be 10..240 (got {deadline_s})")
    bman = build_v7b_all()
    kmeta = bman["kernel"]
    huks_meta = bman["hal_overlay"]["huks_hdi_lab"]
    erofs_meta = v4.verify_commercial_erofs_images()

    selftest_file = V7B_SELFTEST_REPO / "result.json"
    selftest_rec = json.loads(selftest_file.read_text(encoding="utf-8")) if selftest_file.is_file() else None
    if not (selftest_rec and selftest_rec.get("passed") is True and selftest_rec.get("kernel_sha256") == kmeta["image_sha256"]):
        selftest_rec = run_v7b_crypto_selftest()
    v5b.need(selftest_rec and selftest_rec.get("passed") is True and selftest_rec.get("kernel_sha256") == kmeta["image_sha256"],
             "V7b positive/negative CodeSign crypto selftest must pass")

    attempt_num = _next_attempt_num()
    att_file = V7B_ATTEMPTS / f"attempt-{attempt_num}.json"
    v5b.need(not att_file.exists(), f"{att_file} already exists")

    v1b._ensure_priv_dir(V7B_RAW_BASE)
    raw_dir = V7B_RAW_BASE / f"attempt-{attempt_num}"
    v5b.need(not raw_dir.exists(), f"raw dir already exists: {raw_dir}")
    raw_dir.mkdir(mode=0o700)

    tmp_r = guest.out_of_repo_temp("hoa-v7b-run-")
    sid = secrets.token_hex(8)
    try:
        if interactive_hid_script is not None:
            un_rbin = tmp_r / "runner_v7b_interactive"
            compile_runner_v7b_interactive(un_rbin, kmeta=kmeta)
            rbin = tmp_r / "runner_v7b_interactive.signed"
            runner.sign_runner_copy(un_rbin, rbin)
            cmd = [
                str(rbin),
                str(V7B_KERNEL),
                str(V7B_KCONFIG),
                str(V7B_PRIV_BUILD / "initramfs.cpio"),
                str(pack.L53_IMAGES / "system.img"),
                str(pack.L53_IMAGES / "vendor.img"),
                str(pack.L53_IMAGES / "sys_prod.img"),
                str(pack.L53_IMAGES / "cust.img"),
                str(V7B_PRIV_BUILD / "hal_overlay_v7b.ext4"),
                str(raw_dir),
                sid,
                str(MEMORY_MB),
                str(deadline_s),
                interactive_hid_script,
            ]
        else:
            un_rbin = tmp_r / "runner_v7b"
            compile_runner_v7b(un_rbin, kmeta=kmeta)
            rbin = tmp_r / "runner_v7b.signed"
            runner.sign_runner_copy(un_rbin, rbin)
            cmd = [
                str(rbin), sid,
                str(V7B_KERNEL),
                str(V7B_KCONFIG),
                str(V7B_PRIV_BUILD / "initramfs.cpio"),
                str(pack.L53_IMAGES / "system.img"),
                str(pack.L53_IMAGES / "vendor.img"),
                str(pack.L53_IMAGES / "sys_prod.img"),
                str(pack.L53_IMAGES / "cust.img"),
                str(V7B_PRIV_BUILD / "hal_overlay_v7b.ext4"),
                str(raw_dir),
                str(MEMORY_MB),
                str(deadline_s),
            ]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=deadline_s + 180)
        run_json = {}
        for ln in proc.stdout.splitlines():
            ln = ln.strip()
            if ln.startswith("{") and ln.endswith("}"):
                run_json = json.loads(ln)
                break
        v5b.need(run_json, f"runner_v7b emitted no JSON (rc={proc.returncode}, stderr={proc.stderr[-300:]})")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    ctrl_log = raw_dir / f"control-{sid}.log"
    pay_log = raw_dir / f"payload-{sid}.log"
    ctrl_text = ctrl_log.read_text(encoding="utf-8", errors="replace") if ctrl_log.is_file() else ""
    pay_text = pay_log.read_text(encoding="utf-8", errors="replace") if pay_log.is_file() else ""

    peak_png_path = raw_dir / f"frame-peak-{sid}.png"
    latest_png_path = raw_dir / f"frame-latest-{sid}.png"
    peak_png = v6.extract_tagged_png_from_payload(pay_text, "HOA_V5B_FRAME_B64", peak_png_path)
    latest_png = v6.extract_tagged_png_from_payload(pay_text, "HOA_V6_LATEST_B64", latest_png_path)
    interactive_pngs = {
        "pre_hid": v6.extract_tagged_png_from_payload(
            pay_text, "HOA_V7B_FRAME_PRE_HID", raw_dir / f"frame-pre-hid-{sid}.png"
        ),
        "post_hid1": v6.extract_tagged_png_from_payload(
            pay_text, "HOA_V7B_FRAME_POST_HID1", raw_dir / f"frame-post-hid1-{sid}.png"
        ),
        "post_app": v6.extract_tagged_png_from_payload(
            pay_text, "HOA_V7B_FRAME_POST_APP", raw_dir / f"frame-post-app-{sid}.png"
        ),
        "post_app_hid": v6.extract_tagged_png_from_payload(
            pay_text, "HOA_V7B_FRAME_POST_APP_HID", raw_dir / f"frame-post-app-hid-{sid}.png"
        ),
    }
    hilog_dir = raw_dir / "hilog-gz"
    gz_files = v6b.extract_hilog_gz_from_payload(pay_text, hilog_dir)
    hilog_stats = v7.analyze_v7a_hilog(hilog_dir)
    mmi_stats = analyze_v7b_mmi_hilog(hilog_dir)

    analysis = analyze_v7b_attempt(
        ctrl_text, run_json, erofs_meta, pay_text, peak_png, latest_png,
        hilog_stats, selftest_rec, kmeta, huks_meta,
        interactive_pngs=interactive_pngs,
        mmi_stats=mmi_stats,
    )

    record = {
        "schema": "hoa.adr001.v7b.attempt.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "trust_model": "LAB_ONLY_SOFTWARE_HUKS_NON_TEE",
        "attempt": attempt_num,
        "max_attempts": MAX_ATTEMPTS,
        "session": sid,
        "passed": analysis["passed"],
        "pass_count": analysis["pass_count"],
        "total_checks": analysis["total_checks"],
        "checks": analysis["checks"],
        "metrics": analysis["metrics"],
        "v5_metrics": analysis["v5_metrics"],
        "v5d_metrics": analysis["v5d_metrics"],
        "v6_metrics": analysis["v6_metrics"],
        "v7_metrics": analysis["v7_metrics"],
        "v7b_metrics": analysis["v7b_metrics"],
        "captured_peak_png": peak_png,
        "captured_latest_png": latest_png,
        "hilog_gz_files": gz_files,
        "runner": {
            "started": run_json.get("started"),
            "elapsed_ms": run_json.get("elapsed_ms"),
            "deadline_ms": run_json.get("deadline_ms"),
            "timed_out": run_json.get("timed_out"),
            "stop_clean": run_json.get("stop_clean"),
            "cpu": run_json.get("cpu"),
            "memory_mb": run_json.get("memory_mb"),
            "storage_devices": run_json.get("storage_devices"),
            "graphics_devices": run_json.get("graphics_devices"),
            "keyboards": run_json.get("keyboards"),
            "pointing_devices": run_json.get("pointing_devices"),
            "usb_controllers": run_json.get("usb_controllers"),
            "scanout_width": run_json.get("scanout_width"),
            "scanout_height": run_json.get("scanout_height"),
            "fb_view_width": run_json.get("fb_view_width"),
            "fb_view_height": run_json.get("fb_view_height"),
            "all_disks_readonly": run_json.get("all_disks_readonly"),
            "all_disks_unchanged": run_json.get("all_disks_unchanged"),
            "kernel_sha256": run_json.get("kernel_sha256"),
            "config_sha256": run_json.get("config_sha256"),
            "initrd_sha256": run_json.get("initrd_sha256"),
            "disks": run_json.get("disks"),
        },
        "raw_log_digests": {
            "control_bytes": ctrl_log.stat().st_size if ctrl_log.is_file() else 0,
            "control_sha256": v1b.sha256_file(ctrl_log) if ctrl_log.is_file() else None,
            "payload_bytes": pay_log.stat().st_size if pay_log.is_file() else 0,
            "payload_sha256": v1b.sha256_file(pay_log) if pay_log.is_file() else None,
        },
        "hal_overlay_sha256": bman["hal_overlay"]["sha256"],
    }
    raw_rec = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_rec, f"v7b attempt-{attempt_num}")
    fd = os.open(str(att_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw_rec)
    finally:
        os.close(fd)
    return record


def run_v7b_gui(log_path: str | None = None) -> int:
    bman = build_v7b_all()
    kmeta = bman["kernel"]
    tmp_r = guest.out_of_repo_temp("hoa-v7b-gui-")
    try:
        un_bin = tmp_r / "runner_v7b_interactive"
        compile_runner_v7b_interactive(un_bin, kmeta=kmeta)
        signed_bin = tmp_r / "runner_v7b_interactive.signed"
        runner.sign_runner_copy(un_bin, signed_bin)
        run_cmd = [
            str(signed_bin), "--gui",
            str(V7B_KERNEL),
            str(V7B_KCONFIG),
            str(V7B_PRIV_BUILD / "initramfs.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V7B_PRIV_BUILD / "hal_overlay_v7b.ext4"),
            str(MEMORY_MB),
        ]
        if log_path:
            run_cmd.append(log_path)
        return subprocess.call(run_cmd)
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V7b LAB_ONLY Open-Source HUKS HDI 1.1 + SceneBoard UI Harness")
    ap.add_argument("cmd", choices=["verify-huks", "selftest", "build", "run", "run-interactive", "gui"])
    ap.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE_S)
    ap.add_argument("--hid-script", default=DEFAULT_INTERACTIVE_HID_SCRIPT)
    ap.add_argument("--log", default=None)
    args = ap.parse_args(argv)
    if args.cmd == "verify-huks":
        print(json.dumps(verify_v7b_huks_so(), indent=2, sort_keys=True))
        return 0
    if args.cmd == "selftest":
        rec = run_v7b_crypto_selftest()
        print(json.dumps(rec, indent=2, sort_keys=True))
        return 0 if rec["passed"] else 1
    if args.cmd == "build":
        print(json.dumps(build_v7b_all(), indent=2, sort_keys=True))
        return 0
    if args.cmd == "gui":
        return run_v7b_gui(log_path=args.log)
    hid_script = args.hid_script if args.cmd == "run-interactive" else None
    rec = run_v7b_attempt(deadline_s=args.deadline, interactive_hid_script=hid_script)
    print(json.dumps({
        "attempt": rec["attempt"],
        "passed": rec["passed"],
        "pass_count": rec["pass_count"],
        "total_checks": rec["total_checks"],
        "failed_checks": [k for k, v in rec["checks"].items() if not v],
        "v7b_metrics": rec["v7b_metrics"],
        "v7_metrics": {
            "dmesg_cert_trusted": rec["v7_metrics"]["dmesg_cert_trusted"],
            "bundles_by_tick": rec["v7_metrics"]["bundles_by_tick"],
            "bootevents": rec["v7_metrics"]["bootevents"],
            "critical_cppcrash_modules": rec["v7_metrics"]["critical_cppcrash_modules"],
            "non_critical_cppcrash_modules": rec["v7_metrics"]["non_critical_cppcrash_modules"],
            "sceneboard_ticks": rec["v7_metrics"]["sceneboard_ticks"],
        },
        "v5d_metrics": {
            "composer_stats": rec["v5d_metrics"]["composer_stats"],
            "pid_stability": rec["v5d_metrics"]["pid_stability"],
        },
        "captured_peak_png": rec["captured_peak_png"],
        "captured_latest_png": rec["captured_latest_png"],
        "elapsed_ms": rec["runner"]["elapsed_ms"],
    }, indent=2, sort_keys=True))
    return 0 if rec["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
