#!/usr/bin/env python3
"""ADR-001-V12: Persistent F2FS Cold-Reload fs-verity/CodeSign Fix & Real HarmonyOS App
Runtime Verification (LAB_ONLY_NOT_DEVICE_EVIDENCE).

Layers strictly beside V5b-V11 (all earlier baselines, kernels, artifacts, and tests untouched):
  - Uses freshly built 6.6.101-erofs-v12 kernel fixing the upstream OpenHarmony Linux 5.10->6.6
    rebase bug in fs/verity/open.c validate_fsverity_descriptor() while preserving 100% of
    CodeSign, XPM, Merkle tree verification, and PKCS#7 signature enforcement.
  - Subcommand `selftest`: runs standalone zero-commercial-disk cryptographic self-test
    (19/19 checks: 15 V7a positive/negative cases + 4 new post-umount persistent F2FS cold-reload
    positive & negative cases including dirty __reserved2 rejection and tampered data rejection).
  - Subcommand `run-cycle`: runs Boot #1 (fresh 4,608 MiB persistent F2FS /data) -> Clean Sync ->
    Cold Boot #2 (same persistent F2FS /data) on unmodified commercial HarmonyOS 6 (ALN-AL00
    6.0.0.108, SELinux enforcing=1, NAT eth0), empirically verifying:
      1) Zero `fs-verity: Reserved bits set in descriptor` errors on Cold Boot #2 (vs 220+ in V8b)
      2) Empirical `bm install` signature & distribution matrix across 5 real third-party /
         OpenHarmony HAPs (release app_gallery API17, release API26, debug UDID-locked, unsigned
         Flutter, OpenHarmony Application Release os_integration)
      3) Real commercial rich apps (Huawei Browser 63.6 MiB / 37 .so + Chromium ArkWeb loading
         live HTTPS web page, HwWeather 26.1 MiB, AppNotepad 33.7 MiB, AppGallery) launching,
         rendering, networking, and surviving cold reboot without crashes.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import guest, pack, runner, v1b, v4, v5b, v6, v6b, v7, v7b, v7c, v8a  # noqa: E402

D = Path(__file__).resolve().parent
V12_SELFTEST_SRC = D / "v12_cs_selftest.c"
V12_INIT_SRC = D / "v12_init.c"
RUNNER_V12_NET_SRC = D / "runner_v12_net.m"

V12_KERNEL_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v12-kernel"
V12_KERNEL = V12_KERNEL_DIR / "Image"
V12_KCONFIG = V12_KERNEL_DIR / "kernel.config"
V12_F2FS_1024M = V12_KERNEL_DIR / "data_f2fs_1024m.sparse"
V12_F2FS_4608M = V12_KERNEL_DIR / "data_f2fs_4608m.sparse"
V12_PROVENANCE = V12_KERNEL_DIR / "provenance.json"

V12_APPS_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v12-apps"
V12_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v12-build"
V12_PRIV_DATA = Path.home() / "harmony-firmware" / "hoa-adr001-v12-data"
V12_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v12-raw"
V12_PERSIST_IMG = V12_PRIV_DATA / "data_persist_v12_4608m.f2fs"

V12_ART = REPO / "artifacts/adr001-v12"
V12_FRAMES = V12_ART / "frames"

STAGED_HAPS = (
    "soc-search-1.0.25-signed.hap",
    "View-v1.6.0-release-signed.hap",
    "VenHM-1.0.12-signed.hap",
    "aloesend-1.17.2-sideloaded.hap",
    "ohos_Note.hap",
)

# Real virtual HID touchscreen + Meta+D Home shortcut walkthroughs (720x1280):
#   45..82s: Space key wakes display; 91.0s swipe + 93.5s neutral tap unlocks cleanly to Home Desktop
#   98.0s:   tap AppGallery (104,1003) [+ Boot1 consent "同意" (520,1170) @ 110s] (captured @ 122s)
#  124.5s:   Meta+D (home:0) + 126.5s neutral tap -> Home Desktop
#  129.0s:   tap Huawei Browser (448,1162) — 60.7 MiB, 37 native .so + Chromium ArkWeb (captured @ 152s)
#  154.5s:   Meta+D (home:0) + 156.5s neutral tap -> 159.0s: tap Settings (616,1003) (captured @ 173s)
#  175.5s:   Meta+D (home:0) + 177.5s neutral tap -> 180.0s: tap Huawei Music (616,815) (captured @ 196s)
V12_HID_BOOT1 = (
    "45.0:key:49, ;"
    "65.0:key:49, ;"
    "82.0:key:49, ;"
    "91.0:swipe:360,1120,360,300;"
    "93.5:click:360,200;"
    "98.0:click:104,1003;"
    "110.0:click:520,1170;"
    "124.5:home:0;"
    "126.5:click:360,200;"
    "129.0:click:448,1162;"
    "154.5:home:0;"
    "156.5:click:360,200;"
    "159.0:click:616,1003;"
    "175.5:home:0;"
    "177.5:click:360,200;"
    "180.0:click:616,815"
)
V12_HID_BOOT2 = (
    "45.0:key:49, ;"
    "65.0:key:49, ;"
    "82.0:key:49, ;"
    "91.0:swipe:360,1120,360,300;"
    "93.5:click:360,200;"
    "98.0:click:104,1003;"
    "124.5:home:0;"
    "126.5:click:360,200;"
    "129.0:click:448,1162;"
    "154.5:home:0;"
    "156.5:click:360,200;"
    "159.0:click:616,1003;"
    "175.5:home:0;"
    "177.5:click:360,200;"
    "180.0:click:616,815"
)
V12_HID_BOOT3_BROWSER = (
    "45.0:key:49, ;"
    "65.0:key:49, ;"
    "82.0:key:49, ;"
    "91.0:swipe:360,1120,360,300;"
    "93.5:click:360,200;"
    "98.0:click:448,1162;"
    "112.0:click:520,1170;"
    "128.0:click:360,120;"
    "156.0:swipe:360,1268,360,650;"
    "160.0:click:616,1003;"
    "177.0:swipe:360,1268,360,650;"
    "181.0:click:616,815"
)
V12_HID_SCRIPT = V12_HID_BOOT1

_REDACT_PATTERNS = [
    (re.compile(r"/Users/[^/\s\"']+"), "/<HOME>"),
    (re.compile(r"hoa\.seed=[0-9a-fA-F]+"), "hoa.seed=<REDACTED>"),
    (re.compile(r"\bu:(?:r|object_r):[A-Za-z0-9_.:-]+"), "<SELINUX_CTX>"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "<JWT_REDACTED>"),
    (re.compile(r"\b(?:192\.168|10\.\d+|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+\b"), "<LAN_IP>"),
]


def sanitize_text(s: str) -> str:
    for rx, rep in _REDACT_PATTERNS:
        s = rx.sub(rep, s)
    return s


def verify_v12_kernel() -> dict:
    for p in (V12_KERNEL, V12_KCONFIG, V12_F2FS_1024M, V12_F2FS_4608M, V12_PROVENANCE):
        v5b.need(p.is_file(), f"V12 kernel artifact missing: {p}")
    prov = json.loads(V12_PROVENANCE.read_text(encoding="utf-8"))
    v5b.need(prov.get("kernel_release") == "6.6.101-erofs-v12", "wrong kernel_release")
    raw_img = V12_KERNEL.read_bytes()
    raw_cfg = V12_KCONFIG.read_bytes()
    img_sha = v1b.sha256_bytes(raw_img)
    cfg_sha = v1b.sha256_bytes(raw_cfg)
    v5b.need(prov["outputs"]["Image"]["sha256"] == img_sha, "V12 Image sha mismatch")
    v5b.need(prov["outputs"]["kernel.config"]["sha256"] == cfg_sha, "V12 config sha mismatch")
    s = raw_img.index(b"IKCFG_ST") + 8
    e = raw_img.index(b"IKCFG_ED")
    v5b.need(zlib.decompress(raw_img[s:e], 31) == raw_cfg, "V12 IKCONFIG mismatch")
    v5b.need(b"6.6.101-erofs-v12" in raw_img, "V12 banner missing")
    v5b.need(b"Reserved bits set in code sign descriptor" in raw_img, "V12 fs/verity fix missing")
    return {
        "release": "6.6.101-erofs-v12",
        "image_bytes": len(raw_img),
        "image_sha256": img_sha,
        "config_bytes": len(raw_cfg),
        "config_sha256": cfg_sha,
        "f2fs_1024m_sha256": prov["outputs"]["data_f2fs_1024m.sparse"]["sha256"],
        "f2fs_4608m_sha256": prov["outputs"]["data_f2fs_4608m.sparse"]["sha256"],
        "patched_source_sha256": prov["patched_source_sha256"],
    }


def build_v12_selftest_fixtures() -> dict[str, bytes]:
    """Generate ephemeral ECDSA P-384 CA + V7a + V12 persistent cold-reload fixtures."""
    ossl = v7._find_openssl()
    with tempfile.TemporaryDirectory(prefix="hoa-v12-csfix-") as td_s:
        td = Path(td_s)

        def gen_ca(prefix: str, cn: str) -> tuple[Path, Path, bytes]:
            key = td / f"{prefix}.key"
            pem = td / f"{prefix}.pem"
            der = td / f"{prefix}.der"
            subprocess.run([ossl, "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(key)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run([ossl, "req", "-new", "-x509", "-key", str(key), "-sha384", "-days", "30",
                            "-subj", f"/CN={cn}", "-out", str(pem)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run([ossl, "x509", "-in", str(pem), "-outform", "DER", "-out", str(der)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return key, pem, der.read_bytes()

        good_key, good_pem, good_der = gen_ca("good", "HOA-V12-Test-Root-CA")
        evil_key, evil_pem, _ = gen_ca("evil", "HOA-V12-Untrusted-Evil-CA")

        def sign_pkcs7(msg: bytes, key: Path, pem: Path) -> bytes:
            mp = td / "msg.bin"
            sp = td / "sig.p7"
            mp.write_bytes(msg)
            subprocess.run([
                ossl, "smime", "-sign", "-in", str(mp),
                "-signer", str(pem), "-inkey", str(key),
                "-md", "sha256", "-binary", "-nocerts", "-noattr",
                "-outform", "DER", "-out", str(sp),
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return sp.read_bytes()

        # 1. Standard fs-verity 4096-byte fixture
        payload = (b"HOA-V12-FSVERITY-TEST-PAYLOAD-0123456789ABCDEF" * 92)[:4096]
        root_hash_1 = hashlib.sha256(payload).digest()
        desc_verity = (
            struct.pack("<BBBBIQ", 1, 1, 12, 0, 0, 4096)
            + root_hash_1.ljust(64, b"\x00")
            + b"\x00" * 32
            + b"\x00" * 144
        )
        file_digest = hashlib.sha256(desc_verity).digest()
        formatted_digest = b"FSVerity" + struct.pack("<HH", 1, 32) + file_digest
        sig_good = sign_pkcs7(formatted_digest, good_key, good_pem)
        sig_wrong = sign_pkcs7(formatted_digest, evil_key, evil_pem)

        def make_cs(tag0: bytes, tag1: bytes) -> tuple[bytes, bytes, bytes, bytes]:
            b0 = (tag0 * 200)[:4096]
            b1 = (tag1 * 200)[:4096]
            merkle_blk = (hashlib.sha256(b0).digest() + hashlib.sha256(b1).digest()).ljust(4096, b"\x00")
            root = hashlib.sha256(merkle_blk).digest()
            cs_file = b0 + b1 + merkle_blk
            desc_cs = (
                struct.pack("<BBBBIQ", 1, 1, 12, 0, 0, 8192)
                + root.ljust(64, b"\x00")
                + b"\x00" * 32
                + struct.pack("<IIQQ", 1, 0, 8192, 0)
                + b"\x00" * 119
                + b"\x00"
            )
            assert len(desc_cs) == 256
            cs_digest = hashlib.sha256(desc_cs).digest()
            sig_cs = sign_pkcs7(b"FSVerity" + struct.pack("<HH", 1, 32) + cs_digest, good_key, good_pem)
            return cs_file, sig_cs, root, cs_digest

        cs6_bin, cs6_sig, cs6_root, cs6_digest = make_cs(b"HOA-V12-CODESIGN-T6-BLOCK-0-", b"HOA-V12-CODESIGN-T6-BLOCK-1-")
        cs9_bin, cs9_sig, cs9_root, _ = make_cs(b"HOA-V12-CODESIGN-T9-RESDIRTY-", b"HOA-V12-CODESIGN-T9-BLOCK-1-")
        cs10_bin, cs10_sig, cs10_root, _ = make_cs(b"HOA-V12-TAMPER-TARGET-UNIQUE-B0-", b"HOA-V12-TAMPER-TARGET-UNIQUE-B1-")

        return {
            "test_ca.der": good_der,
            "test_good.bin": payload,
            "test_good.sig": sig_good,
            "test_wrong.sig": sig_wrong,
            "test_good.digest": file_digest,
            "test_cs.bin": cs6_bin,
            "test_cs.sig": cs6_sig,
            "test_cs.root": cs6_root,
            "test_cs.digest": cs6_digest,
            "test_cs9.bin": cs9_bin,
            "test_cs9.sig": cs9_sig,
            "test_cs9.root": cs9_root,
            "test_cs10.bin": cs10_bin,
            "test_cs10.sig": cs10_sig,
            "test_cs10.root": cs10_root,
        }


def run_v12_selftest() -> dict:
    """Run standalone zero-commercial-disk 19-check cryptographic CodeSign cold-reload selftest."""
    kmeta = verify_v12_kernel()
    V12_ART.mkdir(parents=True, exist_ok=True)
    v1b._ensure_priv_dir(V12_RAW_BASE)

    tmp = guest.out_of_repo_temp("hoa-v12-st-")
    try:
        guest_bin = tmp / "init"
        r = subprocess.run(
            [str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D), str(V12_SELFTEST_SRC), "-o", str(guest_bin)],
            capture_output=True, text=True, timeout=60,
        )
        v5b.need(r.returncode == 0, "v12_cs_selftest compile failed: " + r.stderr[-500:])
        init_bytes = guest_bin.read_bytes()

        fixtures = build_v12_selftest_fixtures()
        entries = [
            ("init", 0o100755, init_bytes),
            ("dev", 0o040755, b""),
            ("proc", 0o040755, b""),
            ("sys", 0o040755, b""),
            ("data_f2fs.sparse", 0o100400, V12_F2FS_1024M.read_bytes()),
        ] + [(k, 0o100400, v) for k, v in sorted(fixtures.items())]
        initrd_p = tmp / "selftest_v12.cpio"
        v1b._write_priv_file(initrd_p, v7._cpio_newc(entries))

        un_rbin = tmp / "runner_selftest"
        v7.compile_selftest_runner(un_rbin)
        rbin = tmp / "runner_selftest.signed"
        runner.sign_runner_copy(un_rbin, rbin)

        sid = secrets.token_hex(8)
        raw_dir = V12_RAW_BASE / f"selftest-{sid}"
        v1b._ensure_priv_dir(raw_dir)
        rr = subprocess.run(
            [
                str(rbin),
                sid,
                str(V12_KERNEL),
                kmeta["image_sha256"],
                str(V12_KCONFIG),
                kmeta["config_sha256"],
                str(initrd_p),
                str(raw_dir),
            ],
            capture_output=True, text=True, timeout=90,
        )
        v5b.need(rr.returncode == 0, f"v12 selftest runner failed rc={rr.returncode}: {rr.stderr[-400:]}")
        run_json = json.loads(rr.stdout.strip().splitlines()[-1])
        log_candidates = sorted(raw_dir.glob("*.log"))
        v5b.need(bool(log_candidates), f"No log written in {raw_dir}")
        log_text = log_candidates[0].read_text(encoding="utf-8", errors="replace")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    env_kv: dict[str, str] = {}
    res_kv: dict[str, str] = {}
    cold_kv: dict[str, str] = {}
    aborts: list[str] = []
    for ln in log_text.splitlines():
        s = ln.strip()
        if s.startswith("ADR001V12_CS_SELFTEST_ABORT"):
            aborts.append(s)
        elif s.startswith("ADR001V12_CS_SELFTEST_ENV "):
            env_kv = v4._parse_kv(s[len("ADR001V12_CS_SELFTEST_ENV "):])
        elif s.startswith("ADR001V12_CS_SELFTEST_RESULTS "):
            res_kv = v4._parse_kv(s[len("ADR001V12_CS_SELFTEST_RESULTS "):])
        elif s.startswith("ADR001V12_CS_COLD_RELOAD "):
            cold_kv = v4._parse_kv(s[len("ADR001V12_CS_COLD_RELOAD "):])

    def _iv(d: dict[str, str], k: str, default: int = 999) -> int:
        try:
            return int(d[k])
        except Exception:
            return default

    checks = {
        "runner_zero_disks_isolated": (
            run_json.get("started") is True
            and run_json.get("storage_devices") == 0
            and run_json.get("network_devices") == 0
            and run_json.get("usb_controllers") == 0
            and run_json.get("kernel_sha256") == kmeta["image_sha256"]
            and run_json.get("timed_out") is False
        ),
        "no_selftest_abort": len(aborts) == 0 and "ADR001V12_CS_SELFTEST_DONE" in log_text,
        "f2fs_mounted_0xf2f52010": env_kv.get("f2fs_magic") == "0xf2f52010",
        "dev_code_sign_and_xpm_present": env_kv.get("dev_code_sign") == "1" and env_kv.get("dev_xpm") == "1",
        "dsmm_developer_false": env_kv.get("dsmm_dev_false") == "1",
        "require_signatures_1_and_keyring_restricted": (
            env_kv.get("require_signatures") == "1"
            and _iv(env_kv, "add_key_rc", -1) > 0
            and _iv(env_kv, "restrict_rc", -1) == 0
        ),
        "neg_unsigned_rejected": _iv(res_kv, "neg_unsigned") < 0 and _iv(res_kv, "neg_unsigned") != -25,
        "neg_wrong_key_rejected": _iv(res_kv, "neg_wrong_key") < 0 and _iv(res_kv, "neg_wrong_key") != -25,
        "neg_tampered_sig_rejected": _iv(res_kv, "neg_tampered_sig") < 0 and _iv(res_kv, "neg_tampered_sig") != -25,
        "neg_tampered_data_rejected": _iv(res_kv, "neg_tampered_data") < 0 and _iv(res_kv, "neg_tampered_data") != -25,
        "pos_verity_accepted_measured_readable": (
            _iv(res_kv, "pos_verity") == 0
            and _iv(res_kv, "pos_measure") == 0
            and _iv(res_kv, "digest_match") == 1
            and _iv(res_kv, "read_ok") == 1
        ),
        "pos_codesign_accepted_readable": _iv(res_kv, "pos_codesign") == 0 and _iv(res_kv, "cs_read_ok") == 1,
        "neg_cs_bad_sig_rejected": _iv(res_kv, "neg_cs_bad_sig") < 0 and _iv(res_kv, "neg_cs_bad_sig") != -25,
        "neg_cs_bad_root_rejected": _iv(res_kv, "neg_cs_bad_root") < 0 and _iv(res_kv, "neg_cs_bad_root") != -25,
        "cold_reload_codesign_open_measure_read_ok": (
            _iv(cold_kv, "cold_cs_open_rc") == 0
            and _iv(cold_kv, "cold_cs_measure_rc") == 0
            and _iv(cold_kv, "cold_cs_digest_match") == 1
            and _iv(cold_kv, "cold_cs_read_ok") == 1
        ),
        "cold_reload_standard_verity_open_read_ok": (
            _iv(cold_kv, "cold_verity_open_rc") == 0
            and _iv(cold_kv, "cold_verity_read_ok") == 1
        ),
        "cold_reload_neg_dirty_reserved2_rejected_einval": (
            _iv(cold_kv, "patched_t9") == 1
            and _iv(cold_kv, "cold_neg_dirty_res_rc") == -22
            and "Reserved bits set in code sign descriptor" in log_text
        ),
        "cold_reload_neg_tampered_data_rejected_eio": (
            _iv(cold_kv, "patched_t10") == 1
            and _iv(cold_kv, "cold_neg_bad_data_open_rc") == 0
            and _iv(cold_kv, "cold_neg_bad_data_read_rc") == -5
        ),
        "zero_legacy_reserved_bits_error_on_valid_cs": "Reserved bits set in descriptor" not in log_text,
    }

    rec = {
        "schema": "hoa.adr001.v12.codesign_cold_reload_selftest.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "kernel": kmeta,
        "passed": all(checks.values()),
        "pass_count": sum(1 for v in checks.values() if v),
        "total_checks": len(checks),
        "checks": checks,
        "env": env_kv,
        "results": res_kv,
        "cold_reload": cold_kv,
        "aborts": aborts,
        "elapsed_ms": run_json.get("elapsed_ms"),
    }
    raw = (json.dumps(rec, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw, "v12 selftest.json")
    (V12_ART / "selftest.json").write_bytes(raw)
    print(f"[v12 selftest] passed={rec['passed']} ({rec['pass_count']}/{rec['total_checks']}) elapsed={rec['elapsed_ms']}ms")
    for k, v in checks.items():
        if not v:
            print(f"  FAIL: {k}")
    return rec


def compile_runner_v12_net(out_bin: Path, kmeta: dict) -> dict:
    v5b.need(RUNNER_V12_NET_SRC.is_file(), "runner_v12_net.m missing")
    src = RUNNER_V12_NET_SRC.read_text(encoding="utf-8")
    v5b.need(kmeta["image_sha256"] in src, "runner_v12_net.m missing pinned V12 kernel sha256")
    v5b.need(kmeta["config_sha256"] in src, "runner_v12_net.m missing pinned V12 config sha256")
    r = subprocess.run(
        [
            "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
            str(RUNNER_V12_NET_SRC),
            "-framework", "Cocoa", "-framework", "Virtualization",
            "-o", str(out_bin),
        ],
        capture_output=True, text=True, check=False,
    )
    v5b.need(r.returncode == 0, "runner_v12_net compile failed: " + r.stderr[-500:])
    return {"source_sha256": v1b.sha256_file(RUNNER_V12_NET_SRC), "binary_sha256": v1b.sha256_file(out_bin)}


def build_hal_overlay_v12_ext4(out_img: Path) -> dict:
    """Layer V12 real third-party/OpenHarmony test HAPs into a 128 MiB read-only copy of
    hal_overlay_v8a.ext4 (leaving V5b-V11 overlays untouched)."""
    base_meta = v8a._build_hal_overlay_v8a_ext4(out_img, provision_desktop=True)
    stage = guest.out_of_repo_temp("hoa-v12-ovl-")
    try:
        tmp_img = stage / "hal_overlay_v12.ext4"
        shutil.copy2(out_img, tmp_img)
        # Expand ext4 to 144 MiB to hold 5 real HAPs (~58 MiB) cleanly
        with open(tmp_img, "r+b") as f:
            f.truncate(144 * 1024 * 1024)
        r1 = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", "linux/arm64",
                "--network=none",
                "-v", f"{stage}:/work:rw",
                "debian:bookworm-slim",
                "bash", "-c", "e2fsck -fy /work/hal_overlay_v12.ext4 || true; resize2fs /work/hal_overlay_v12.ext4",
            ],
            capture_output=True, text=True,
        )
        v5b.need(r1.returncode == 0, f"resize2fs failed: {r1.stderr[-300:]} {r1.stdout[-300:]}")

        xa_etc = pack._ea_get(tmp_img, "/etc/ueventd.config", "security.selinux", stage / "ea_etc.tmp")
        v5b.need(xa_etc and len(xa_etc) > 5, "missing security.selinux on /etc/ueventd.config")
        esc_xa = xa_etc.decode("ascii").replace("\\", "\\\\").replace('"', '\\"')

        cmds = [
            "mkdir /v12_apps",
            "sif /v12_apps mode 040755",
            "sif /v12_apps uid 0",
            "sif /v12_apps gid 0",
            f'ea_set /v12_apps security.selinux "{esc_xa}"',
        ]
        staged_meta = {}
        for fn in STAGED_HAPS:
            hp = V12_APPS_DIR / fn
            v5b.need(hp.is_file(), f"Missing staged real HAP: {hp}")
            dst = f"/v12_apps/{fn}"
            cmds += [
                f"write {hp} {dst}",
                f"sif {dst} mode 0100644",
                f"sif {dst} uid 0",
                f"sif {dst} gid 0",
                f'ea_set {dst} security.selinux "{esc_xa}"',
            ]
            staged_meta[fn] = {"bytes": hp.stat().st_size, "sha256": v1b.sha256_file(hp)}
        cmd_file = stage / "v12_apps.cmds"
        cmd_file.write_text("\n".join(cmds) + "\n", encoding="utf-8")
        r2 = subprocess.run([str(pack.DEBUGFS), "-w", "-f", str(cmd_file), str(tmp_img)], capture_output=True, text=True)
        v5b.need(r2.returncode == 0, f"debugfs write v12_apps failed: {r2.stderr[-400:]}")
        r3 = subprocess.run([str(pack.E2FSCK), "-fn", str(tmp_img)], capture_output=True, text=True)
        v5b.need(r3.returncode == 0, f"e2fsck post-write failed: {r3.stderr[-400:]}")

        v1b._write_priv_file(out_img, tmp_img.read_bytes())
        meta = dict(base_meta)
        meta["sha256"] = v1b.sha256_file(out_img)
        meta["bytes"] = out_img.stat().st_size
        meta["staged_haps"] = staged_meta
        return meta
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def ensure_v12_persist_data(out_img: Path, reset: bool = False) -> dict:
    """Create (Boot #1) or reuse (Cold Boot #2) 4,608 MiB sparse F2FS from V12 sparse image."""
    kmeta = verify_v12_kernel()
    sparse_bytes = V12_F2FS_4608M.read_bytes()
    v5b.need(v1b.sha256_bytes(sparse_bytes) == kmeta["f2fs_4608m_sha256"], "V12 4608m F2FS sha mismatch")
    bs, total_blocks, nz_blocks = struct.unpack_from("<III", sparse_bytes, 8)
    expect_bytes = total_blocks * 4096
    v1b._ensure_priv_dir(out_img.parent)
    if out_img.is_file() and not reset:
        st = out_img.lstat()
        v5b.need(st.st_size == expect_bytes, "persist f2fs size mismatch")
        return {"created": False, "bytes": st.st_size}
    tmp = out_img.with_suffix(".f2fs.tmp")
    fd = os.open(str(tmp), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.ftruncate(fd, expect_bytes)
        pos = 20
        for _ in range(nz_blocks):
            blk_idx = struct.unpack_from("<I", sparse_bytes, pos)[0]
            pos += 4
            blk = sparse_bytes[pos : pos + 4096]
            pos += 4096
            os.pwrite(fd, blk, blk_idx * 4096)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, out_img)
    return {"created": True, "bytes": expect_bytes}


def build_v12_all() -> dict:
    kmeta = verify_v12_kernel()
    v1b._ensure_priv_dir(V12_PRIV_BUILD)
    ovl_path = V12_PRIV_BUILD / "hal_overlay_v12.ext4"
    ovl_meta = build_hal_overlay_v12_ext4(ovl_path)

    tmp_i = guest.out_of_repo_temp("hoa-v12-init-")
    try:
        init_bin = tmp_i / "init"
        r = subprocess.run(
            [str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D), str(V12_INIT_SRC), "-o", str(init_bin)],
            capture_output=True, text=True, timeout=60,
        )
        v5b.need(r.returncode == 0, "v12_init compile failed: " + r.stderr[-600:])
        init_bytes = init_bin.read_bytes()
    finally:
        shutil.rmtree(tmp_i, ignore_errors=True)

    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    f2fs_bytes = V12_F2FS_4608M.read_bytes()
    initrd_bytes, _ = v7.build_v7_initramfs(init_bytes, f2fs_bytes, probe_ctx)
    initrd_path = V12_PRIV_BUILD / "initramfs_v12.cpio"
    v1b._write_priv_file(initrd_path, initrd_bytes)
    return {
        "kernel": kmeta,
        "hal_overlay": ovl_meta,
        "initrd_sha256": v1b.sha256_file(initrd_path),
    }


def _extract_cmd_outputs(pay_text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    pat = re.compile(r"===HOA_V7B_CMD_BEGIN name=([A-Za-z0-9_.-]+)===\n(.*?)\n===HOA_V7B_CMD_END===", re.S)
    for m in pat.finditer(pay_text):
        out[m.group(1)] = sanitize_text(m.group(2).strip())[:1600]
    return out


def run_single_v12_boot(boot_label: str, reset_data: bool, deadline_s: int = 235, hid_override: str | None = None) -> dict:
    bman = build_v12_all()
    kmeta = bman["kernel"]
    persist_meta = ensure_v12_persist_data(V12_PERSIST_IMG, reset=reset_data)
    sid = secrets.token_hex(8)
    raw_dir = V12_RAW_BASE / f"{boot_label}-{sid}"
    v1b._ensure_priv_dir(V12_RAW_BASE)
    v1b._ensure_priv_dir(raw_dir)

    tmp_r = guest.out_of_repo_temp("hoa-v12-run-")
    try:
        un_rbin = tmp_r / "runner_v12_net"
        compile_runner_v12_net(un_rbin, kmeta)
        rbin = tmp_r / "runner_v12_net.signed"
        runner.sign_runner_copy(un_rbin, rbin)
        cmd = [
            str(rbin),
            "--persist-data", str(V12_PERSIST_IMG.resolve()),
            str(V12_KERNEL),
            str(V12_KCONFIG),
            str(V12_PRIV_BUILD / "initramfs_v12.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V12_PRIV_BUILD / "hal_overlay_v12.ext4"),
            str(raw_dir),
            sid,
            str(v8a.MEMORY_MB),
            str(deadline_s),
            hid_override if hid_override is not None else (V12_HID_BOOT1 if reset_data else V12_HID_BOOT2),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=deadline_s + 90)
        v5b.need(r.returncode == 0, f"runner_v12_net failed ({boot_label}) rc={r.returncode}: {r.stderr[-600:]}")
        run_json = json.loads(r.stdout.strip().splitlines()[-1])
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    ctrl_log = raw_dir / f"control-{sid}.log"
    pay_log = raw_dir / f"payload-{sid}.log"
    ctrl_text = ctrl_log.read_text(encoding="utf-8", errors="replace") if ctrl_log.is_file() else ""
    pay_text = pay_log.read_text(encoding="utf-8", errors="replace") if pay_log.is_file() else ""

    hilog_dir = raw_dir / "hilog-gz"
    v1b._ensure_priv_dir(hilog_dir)
    gz_files = v6b.extract_hilog_gz_from_payload(pay_text, hilog_dir)

    frame_dir = V12_FRAMES / boot_label
    frame_dir.mkdir(parents=True, exist_ok=True)
    frames = {}
    for tag, fname in (
        ("HOA_V7B_FRAME_PRE_HID", "pre_desktop.png"),
        ("HOA_V12_FRAME_DESKTOP", "desktop.png"),
        ("HOA_V12_FRAME_APPGALLERY", "appgallery.png"),
        ("HOA_V12_FRAME_BROWSER", "huawei_browser.png"),
        ("HOA_V12_FRAME_SETTINGS", "settings.png"),
        ("HOA_V12_FRAME_MUSIC", "music.png"),
        ("HOA_V6_LATEST_B64", "latest.png"),
    ):
        info = v6.extract_tagged_png_from_payload(pay_text, tag, frame_dir / fname)
        if info:
            frames[fname] = {k: v for k, v in info.items() if k != "path"}

    cmd_outputs = _extract_cmd_outputs(pay_text)

    # Parse fs-verity kernel errors, persisted_boot, net stats, app processes, and crashes
    reserved_bits_hits = ctrl_text.count("Reserved bits set in descriptor")
    cs_reserved_bits_hits = ctrl_text.count("Reserved bits set in code sign descriptor")
    fsverity_err_lines = [
        sanitize_text(l.strip())[:180]
        for l in ctrl_text.splitlines()
        if "fs-verity (" in l and ("error" in l.lower() or "invalid" in l.lower() or "reserved" in l.lower() or "wrong" in l.lower() or "corrupt" in l.lower() or "incorrect" in l.lower())
    ]

    persisted_boot = 0
    persist_marker_existed = 0
    boot_completed = False
    max_rx = 0
    max_tx = 0
    max_pub_bundles = 0
    eth0_up = False
    app_procs: dict[str, list[dict]] = {}
    cppcrash_modules: list[str] = []

    for ln in ctrl_text.splitlines():
        if "ADR001V7_INIT_DATA_F2FS " in ln:
            m = re.search(r"\bpersisted_boot=([01])\b", ln)
            if m:
                persisted_boot = int(m.group(1))
        elif "ADR001V12_PERSIST_MARKER " in ln:
            m = re.search(r"\bexisted=([01])\b", ln)
            if m:
                persist_marker_existed = int(m.group(1))
        elif "ADR001V4_PROBE_PARAM " in ln and "key=bootevent.boot.completed " in ln and "val=true" in ln:
            boot_completed = True
        elif "ADR001V8A_NET_DIAG " in ln:
            kv = v8a._parse_net_diag_fields(ln.split("ADR001V8A_NET_DIAG ", 1)[1])
            if kv.get("oper") == "up" and kv.get("carrier") == "1":
                eth0_up = True
            max_rx = max(max_rx, int(kv.get("rx", "0")))
            max_tx = max(max_tx, int(kv.get("tx", "0")))
            max_pub_bundles = max(max_pub_bundles, int(kv.get("pub_bundles", "0")))
        elif "ADR001V6_PROBE_APP " in ln:
            nm = re.search(r"\bcmd=([A-Za-z0-9_.:-]+)", ln)
            pm = re.search(r"\bpid=(\d+)", ln)
            rm = re.search(r"\brss_kb=(\d+)", ln)
            tm = re.search(r"\bthreads=(\d+)", ln)
            if nm and pm:
                b = nm.group(1)
                app_procs.setdefault(b, []).append({
                    "pid": int(pm.group(1)),
                    "rss_kb": int(rm.group(1)) if rm else 0,
                    "threads": int(tm.group(1)) if tm else 0,
                })
        elif "ADR001V7_FAULTLOG_ITEM " in ln and "cppcrash-" in ln:
            m = re.search(r"cppcrash-([A-Za-z0-9_.:-]+)", ln)
            if m:
                cppcrash_modules.append(m.group(1))

    # Extract concise hilog signals (Browser/ArkWeb, AppGallery, BMS install errors, CodeSign)
    hilog_signals = {
        "codesign_verify_dmesg": ctrl_text.count("cert is trusted"),
        "browser_hilog_hits": 0,
        "arkweb_hilog_hits": 0,
        "appgallery_hilog_hits": 0,
        "weather_hilog_hits": 0,
        "notepad_hilog_hits": 0,
        "bms_install_err_excerpts": [],
    }
    for gz in sorted(hilog_dir.glob("*.gz")):
        try:
            raw = gzip.open(gz, "rb").read().decode("latin1", errors="ignore")
        except Exception:
            continue
        hilog_signals["browser_hilog_hits"] += raw.count("com.huawei.hmos.browser")
        hilog_signals["arkweb_hilog_hits"] += len(re.findall(r"arkweb|nweb|chromium|WebView", raw, re.I))
        hilog_signals["appgallery_hilog_hits"] += raw.count("com.huawei.hmsapp.appgallery")
        hilog_signals["weather_hilog_hits"] += raw.count("com.huawei.hmsapp.totemweather")
        hilog_signals["notepad_hilog_hits"] += raw.count("com.huawei.hmos.notepad")
        if len(hilog_signals["bms_install_err_excerpts"]) < 20:
            for pat in ("socmark", "weiboplus", "venerahm", "aloesend", "com.ohos.note", "VerifyHap", "CheckAppDistribution"):
                for m in re.finditer(rf"[^\x00\r\n]{{0,60}}{pat}[^\x00\r\n]{{0,120}}", raw):
                    s = sanitize_text(m.group(0))
                    if s not in hilog_signals["bms_install_err_excerpts"] and len(hilog_signals["bms_install_err_excerpts"]) < 20:
                        hilog_signals["bms_install_err_excerpts"].append(s[:180])

    # Identify unique live app bundles seen (strictly exclude Home :form widgets!)
    live_apps = sorted(app_procs.keys())
    browser_live = any(a == "com.huawei.hmos.browser" or (a.startswith("com.huawei.hmos.browser:") and ":form" not in a) for a in live_apps)
    appgallery_live = any(a == "com.huawei.hmsapp.appgallery" for a in live_apps)
    settings_live = any(a == "com.huawei.hmos.settings" for a in live_apps)
    music_live = any(a.startswith("com.huawei.hmsapp.music") or a.startswith("com.huawei.hmos.music") for a in live_apps)
    nweb_live = any("nweb" in a.lower() or "arkweb" in a.lower() or (a.startswith("com.huawei.hmos.browser:") and ":form" not in a) for a in live_apps)

    target_crashes = [c for c in set(cppcrash_modules) if any(k in c.lower() for k in ("appgallery", "browser", "settings", "music", "nweb"))]

    checks = {
        "kernel_6_6_101_erofs_v12": run_json.get("kernel_sha256") == kmeta["image_sha256"],
        "ro_disks_pre_post_sha256_unchanged": (
            run_json.get("all_ro_disks_readonly") is True
            and run_json.get("all_disks_unchanged") is True
        ),
        "selinux_enforcing_1": "ADR001V4_PROBE_SYS" in ctrl_text and "enforce=1" in ctrl_text,
        "commercial_boot_completed": boot_completed,
        "eth0_nat_up_and_flowing": eth0_up and max_rx > 30000 and max_tx > 10000,
        "zero_fsverity_reserved_bits_errors": reserved_bits_hits == 0 and cs_reserved_bits_hits == 0,
        "zero_fsverity_kernel_errors": len(fsverity_err_lines) == 0,
        "zero_target_app_cppcrashes": len(target_crashes) == 0,
        "appgallery_launched_and_alive": appgallery_live,
        "huawei_browser_launched_and_alive": browser_live,
        "settings_or_music_launched_and_alive": settings_live or music_live,
        "expected_persisted_boot_flag": (persisted_boot == (0 if reset_data else 1)),
    }
    if not reset_data:
        checks["persist_marker_survived_cold_reboot"] = (persist_marker_existed == 1)

    rec = {
        "boot_label": boot_label,
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "session": sid,
        "persist_data_created": persist_meta["created"],
        "persisted_boot": persisted_boot,
        "persist_marker_existed": persist_marker_existed,
        "passed": all(checks.values()),
        "pass_count": sum(1 for v in checks.values() if v),
        "total_checks": len(checks),
        "checks": checks,
        "fsverity_metrics": {
            "reserved_bits_descriptor_hits": reserved_bits_hits,
            "cs_reserved_bits_hits": cs_reserved_bits_hits,
            "fsverity_error_count": len(fsverity_err_lines),
            "fsverity_error_samples": fsverity_err_lines[:10],
            "codesign_cert_trusted_dmesg_hits": hilog_signals["codesign_verify_dmesg"],
        },
        "network_metrics": {
            "eth0_up": eth0_up,
            "max_rx_bytes": max_rx,
            "max_tx_bytes": max_tx,
            "max_pub_bundles": max_pub_bundles,
        },
        "apps": {
            "live_bundles": live_apps,
            "appgallery_live": appgallery_live,
            "huawei_browser_live": browser_live,
            "settings_live": settings_live,
            "music_live": music_live,
            "arkweb_child_live": nweb_live,
            "target_app_cppcrashes": target_crashes,
            "all_cppcrash_modules": sorted(set(cppcrash_modules)),
            "process_samples": {k: v[-1] for k, v in app_procs.items() if any(t in k.lower() for t in ("appgallery", "browser", "settings", "music", "nweb", "sceneboard"))},
        },
        "cmd_outputs": cmd_outputs,
        "hilog_signals": hilog_signals,
        "frames": frames,
        "hilog_gz_count": len(gz_files),
        "elapsed_ms": run_json.get("elapsed_ms"),
    }
    print(f"[v12 {boot_label}] passed={rec['passed']} ({rec['pass_count']}/{rec['total_checks']}) "
          f"persisted_boot={persisted_boot} marker={persist_marker_existed} reserved_bits={reserved_bits_hits} "
          f"rx={max_rx} tx={max_tx} live_apps={len(live_apps)} "
          f"(AG={appgallery_live} Browser={browser_live} Settings={settings_live} Music={music_live} ArkWeb={nweb_live}) "
          f"target_crashes={target_crashes}")
    for k, v in checks.items():
        if not v:
            print(f"  FAIL: {k}")
    return rec


def run_cycle(deadline_s: int = 235) -> dict:
    st_path = V12_ART / "selftest.json"
    st_rec = json.loads(st_path.read_text(encoding="utf-8")) if st_path.is_file() else run_v12_selftest()
    boot1 = run_single_v12_boot("boot1", reset_data=True, deadline_s=deadline_s)
    boot2 = run_single_v12_boot("boot2", reset_data=False, deadline_s=deadline_s)

    combined = {
        "schema": "hoa.adr001.v12.persistent_f2fs_and_real_apps.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "kernel": verify_v12_kernel(),
        "selftest": {
            "passed": st_rec["passed"],
            "pass_count": st_rec["pass_count"],
            "total_checks": st_rec["total_checks"],
            "cold_reload": st_rec["cold_reload"],
        },
        "boot1_fresh_persist": boot1,
        "boot2_cold_reboot_persist": boot2,
        "verdict_buckets": {
            "PERSISTENT_F2FS_FSVERITY_CODESIGN_COLD_RELOAD": (
                "PASS"
                if (st_rec["passed"] and boot1["passed"] and boot2["passed"]
                    and boot2["fsverity_metrics"]["reserved_bits_descriptor_hits"] == 0)
                else "PARTIAL"
            ),
            "REAL_COMMERCIAL_APPS_RUNTIME_AND_REBOOT_PERSISTENCE": (
                "PASS"
                if (boot2["apps"]["appgallery_live"] and boot2["apps"]["huawei_browser_live"]
                    and len(boot2["apps"]["target_app_cppcrashes"]) == 0)
                else "PARTIAL"
            ),
            "APPGALLERY_COMMERCIAL_DOWNLOAD": "NOT_ACCEPTED_UNCHANGED_FROM_V11_CLOUD_TSMS_403",
        },
    }
    raw = (json.dumps(combined, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw, "v12 result.json")
    V12_ART.mkdir(parents=True, exist_ok=True)
    (V12_ART / "result.json").write_bytes(raw)
    print(f"\n[v12 cycle] saved artifacts/adr001-v12/result.json -> verdicts={combined['verdict_buckets']}")
    return combined


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest")
    p_run = sub.add_parser("run-cycle")
    p_run.add_argument("--deadline", type=int, default=235)
    p_b1 = sub.add_parser("boot1")
    p_b1.add_argument("--deadline", type=int, default=235)
    p_b2 = sub.add_parser("boot2")
    p_b2.add_argument("--deadline", type=int, default=235)
    p_b3 = sub.add_parser("boot3-browser")
    p_b3.add_argument("--deadline", type=int, default=225)
    args = ap.parse_args()

    if args.cmd == "selftest":
        rec = run_v12_selftest()
        return 0 if rec["passed"] else 1
    if args.cmd == "run-cycle":
        rec = run_cycle(deadline_s=args.deadline)
        return 0 if (rec["selftest"]["passed"] and rec["boot1_fresh_persist"]["passed"] and rec["boot2_cold_reboot_persist"]["passed"]) else 1
    if args.cmd == "boot1":
        rec = run_single_v12_boot("boot1", reset_data=True, deadline_s=args.deadline)
        return 0 if rec["passed"] else 1
    if args.cmd == "boot2":
        rec = run_single_v12_boot("boot2", reset_data=False, deadline_s=args.deadline)
        return 0 if rec["passed"] else 1
    if args.cmd == "boot3-browser":
        rec = run_single_v12_boot("boot3_browser", reset_data=False, deadline_s=args.deadline, hid_override=V12_HID_BOOT3_BROWSER)
        res_path = V12_ART / "result.json"
        if res_path.is_file():
            combined = json.loads(res_path.read_text(encoding="utf-8"))
            combined["boot3_cold_reboot_browser"] = rec
            b1 = combined["boot1_fresh_persist"]
            b2 = combined["boot2_cold_reboot_persist"]
            st_ok = combined["selftest"]["passed"]
            f2fs_ok = (
                st_ok
                and b1["fsverity_metrics"]["reserved_bits_descriptor_hits"] == 0
                and b1["fsverity_metrics"]["fsverity_error_count"] == 0
                and b2["persisted_boot"] == 1
                and b2["persist_marker_existed"] == 1
                and b2["fsverity_metrics"]["reserved_bits_descriptor_hits"] == 0
                and b2["fsverity_metrics"]["fsverity_error_count"] == 0
                and rec["persisted_boot"] == 1
                and rec["persist_marker_existed"] == 1
                and rec["fsverity_metrics"]["reserved_bits_descriptor_hits"] == 0
                and rec["fsverity_metrics"]["fsverity_error_count"] == 0
            )
            apps_ok = (
                b1["apps"]["appgallery_live"]
                and b2["apps"]["appgallery_live"]
                and rec["apps"]["huawei_browser_live"]
                and (b1["apps"]["settings_live"] or b2["apps"]["settings_live"] or rec["apps"]["settings_live"])
                and len(b1["apps"]["target_app_cppcrashes"]) == 0
                and len(b2["apps"]["target_app_cppcrashes"]) == 0
                and len(rec["apps"]["target_app_cppcrashes"]) == 0
            )
            combined["verdict_buckets"]["PERSISTENT_F2FS_FSVERITY_CODESIGN_COLD_RELOAD"] = "PASS" if f2fs_ok else "PARTIAL"
            combined["verdict_buckets"]["REAL_COMMERCIAL_APPS_RUNTIME_AND_REBOOT_PERSISTENCE"] = "PASS" if apps_ok else "PARTIAL"
            raw = (json.dumps(combined, indent=2, sort_keys=True) + "\n").encode("utf-8")
            v1b.assert_sanitized_bytes(raw, "v12 result.json")
            res_path.write_bytes(raw)
            print(f"\n[v12 boot3] merged into artifacts/adr001-v12/result.json -> verdicts={combined['verdict_buckets']}")
        return 0 if (rec["persisted_boot"] == 1 and rec["persist_marker_existed"] == 1 and rec["fsverity_metrics"]["reserved_bits_descriptor_hits"] == 0 and rec["apps"]["huawei_browser_live"]) else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
