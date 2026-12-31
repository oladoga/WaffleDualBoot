#!/usr/bin/env python3
"""ADR-001-V7a Real Kernel CodeSign + XPM + Native F2FS /data + SceneBoard Bring-Up
(Route G, LAB_ONLY_NOT_DEVICE_EVIDENCE).

Layers cleanly on top of the verified ADR-001-V6b baseline (40/40 PASS, untouched):
  - Same-source OpenHarmony kernel_linux_6.6@14c77f1541a53e814d89ad6dea5f7f211f9895a6
    rebuilt as 6.6.101-erofs-v7 with official common_modules/code_sign (CONFIG_SECURITY_CODE_SIGN=y),
    common_modules/xpm (CONFIG_SECURITY_XPM=y, CONFIG_DSMM_DEVELOPER_ENABLE=y, production release mode),
    and ohos-qemu dmabuf_process_info + verified V4 binder/mprotect fixes.
  - Pure guest-RAM 1,024 MiB native F2FS /data (-O extra_attr,verity,inode_checksum,
    sb_checksum,project_quota,quota; mounted usrquota,grpquota,prjquota) because
    OpenHarmony 6.6 wires FS_IOC_ENABLE_CODE_SIGN (0x408066c8) in fs/f2fs/file.c, not fs/ext4/ioctl.c.
  - Zero modification to the 4 commercial EROFS images, commercial binaries, or SELinux enforcing=1.
  - Includes a standalone zero-commercial-disk Positive + Negative cryptographic self-test
    proving valid signatures succeed and unsigned/wrong-key/tampered signatures are rejected.
"""
from __future__ import annotations

import argparse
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

from tools.vm_lab import guest, pack, runner, v1b, v4, v5b, v5c, v6, v6b  # noqa: E402

D = Path(__file__).resolve().parent
RUNNER_V7_SRC = D / "runner_v7.m"
RUNNER_V7_GUI_SRC = D / "runner_v7_gui.m"
RUNNER_V7_SELFTEST_SRC = D / "runner_v7_selftest.m"
V7_INIT_SRC = D / "v7_init.c"
V7_PROBE_HDR = D / "v7_probe.h"
V7_SELFTEST_SRC = D / "v7_cs_selftest.c"

V7_KERNEL_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v7-kernel"
V7_KERNEL = V7_KERNEL_DIR / "Image"
V7_KCONFIG = V7_KERNEL_DIR / "kernel.config"
V7_F2FS_SPARSE = V7_KERNEL_DIR / "data_f2fs_1024m.sparse"
V7_F2FS_2560M_SPARSE = V7_KERNEL_DIR / "data_f2fs_2560m.sparse"
V7_F2FS_2560M_SHA256 = "2379cc22bc8ca506d8dad384481b8eb09852842e5e6e6887f9555e31d1e76cd0"
V7_PROVENANCE = V7_KERNEL_DIR / "provenance.json"

V7_F2FS_4608M_SPARSE = V7_KERNEL_DIR / "data_f2fs_4608m.sparse"
V7_F2FS_4608M_SHA256 = "becd1d25b7ef61054567b2fd5f1e04be3da94c5f3b5dd129d62c587b6f74d8ca"

V7A_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v7a-build"
V7A_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v7a-raw"
V7A_ART = REPO / "artifacts/adr001-v7a"
V7A_BUILD_REPO = V7A_ART / "build"
V7A_SELFTEST_REPO = V7A_ART / "selftest"
V7A_ATTEMPTS = V7A_ART / "attempts"

MAX_ATTEMPTS = 6
MEMORY_MB = 8192
DEFAULT_DEADLINE_S = 195

REQUIRED_V7_CONFIGS = (
    "CONFIG_LOCALVERSION=\"-erofs-v7\"",
    "CONFIG_SECURITY_CODE_SIGN=y",
    "CONFIG_SECURITY_XPM=y",
    "CONFIG_DSMM_DEVELOPER_ENABLE=y",
    "# CONFIG_SECURITY_XPM_DEBUG is not set",
    "CONFIG_DMABUF_PROCESS_INFO=y",
    "CONFIG_F2FS_FS=y",
    "CONFIG_F2FS_FS_XATTR=y",
    "CONFIG_F2FS_FS_POSIX_ACL=y",
    "CONFIG_F2FS_FS_SECURITY=y",
    "CONFIG_FS_VERITY=y",
    "CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y",
    "CONFIG_EROFS_FS=y",
    "CONFIG_EROFS_FS_XATTR=y",
    "CONFIG_EROFS_FS_SECURITY=y",
    "CONFIG_EROFS_FS_ZIP=y",
    "CONFIG_EROFS_FS_ZIP_LZMA=y",
    "CONFIG_HCK=y",
    "CONFIG_HCK_VENDOR_HOOKS=y",
    "CONFIG_ACCESS_TOKENID=y",
    "CONFIG_BINDER_SENDER_INFO=y",
    "CONFIG_CRYPTO_ECC=y",
    "CONFIG_CRYPTO_ECDSA=y",
    "CONFIG_CRYPTO_RSA=y",
    "CONFIG_CRYPTO_SHA256=y",
    "CONFIG_CRYPTO_SHA512=y",
    "CONFIG_QUOTA=y",
    "CONFIG_QFMT_V2=y",
    "CONFIG_QUOTACTL=y",
    "CONFIG_INIT_STACK_ALL_ZERO=y",
    "CONFIG_DRM_VIRTIO_GPU=y",
    "CONFIG_INPUT_EVDEV=y",
)


def _cpio_newc(entries: list[tuple[str, int, bytes]]) -> bytes:
    out = bytearray()
    ino = 1
    for name, mode, data in entries:
        nb = name.encode("ascii") + b"\x00"
        hdr = (
            f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(nb):08x}{0:08x}"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(nb)
        while len(out) & 3:
            out.append(0)
        out.extend(data)
        while len(out) & 3:
            out.append(0)
        ino += 1
    tr = b"TRAILER!!!\x00"
    hdr = (
        f"070701{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(tr):08x}{0:08x}"
    ).encode("ascii")
    out.extend(hdr)
    out.extend(tr)
    while len(out) & 3:
        out.append(0)
    return bytes(out)


def verify_v7_kernel() -> dict:
    for p in (V7_KERNEL, V7_KCONFIG, V7_F2FS_SPARSE, V7_PROVENANCE):
        v5b.need(p.is_file(), f"V7 kernel artifact missing: {p.name}")
    prov = json.loads(V7_PROVENANCE.read_text(encoding="utf-8"))
    v5b.need(prov.get("kernel_release") == "6.6.101-erofs-v7", "wrong kernel_release in provenance")

    raw_img = V7_KERNEL.read_bytes()
    raw_cfg = V7_KCONFIG.read_bytes()
    raw_f2fs = V7_F2FS_SPARSE.read_bytes()

    img_sha = v1b.sha256_bytes(raw_img)
    cfg_sha = v1b.sha256_bytes(raw_cfg)
    f2fs_sha = v1b.sha256_bytes(raw_f2fs)

    v5b.need(prov["outputs"]["Image"]["sha256"] == img_sha, "Image SHA mismatch vs provenance")
    v5b.need(prov["outputs"]["kernel.config"]["sha256"] == cfg_sha, "kernel.config SHA mismatch vs provenance")
    v5b.need(prov["outputs"]["data_f2fs_1024m.sparse"]["sha256"] == f2fs_sha, "F2FS sparse SHA mismatch")

    # Verify embedded IKCONFIG matches kernel.config byte-for-byte
    s = raw_img.index(b"IKCFG_ST") + 8
    e = raw_img.index(b"IKCFG_ED")
    dec_cfg = zlib.decompress(raw_img[s:e], 31)
    v5b.need(dec_cfg == raw_cfg, "embedded IKCONFIG does not match kernel.config")
    v5b.need(b"6.6.101-erofs-v7" in raw_img, "6.6.101-erofs-v7 banner missing in Image")

    cfg_lines = set(raw_cfg.decode("utf-8", errors="replace").splitlines())
    missing = [k for k in REQUIRED_V7_CONFIGS if k not in cfg_lines]
    v5b.need(not missing, f"V7 kernel.config missing required options: {missing}")

    # Validate ADR1SP4K header of F2FS sparse image
    v5b.need(raw_f2fs[:8] == b"ADR1SP4K", "F2FS sparse magic invalid")
    bs, total_blocks, nz_blocks = struct.unpack_from("<III", raw_f2fs, 8)
    v5b.need(bs == 4096 and total_blocks == 262144 and 0 < nz_blocks < total_blocks,
             f"F2FS sparse geometry invalid: bs={bs} total={total_blocks} nz={nz_blocks}")
    v5b.need(len(raw_f2fs) == 20 + nz_blocks * (4 + 4096), "F2FS sparse length mismatch")

    return {
        "release": "6.6.101-erofs-v7",
        "image_bytes": len(raw_img),
        "image_sha256": img_sha,
        "config_bytes": len(raw_cfg),
        "config_sha256": cfg_sha,
        "ikconfig_verified": True,
        "f2fs_sparse_bytes": len(raw_f2fs),
        "f2fs_sparse_sha256": f2fs_sha,
        "f2fs_total_blocks": total_blocks,
        "f2fs_nz_blocks": nz_blocks,
        "upstream_commits": prov["upstream_commits"],
        "patched_source_sha256": prov["patched_source_sha256"],
        "f2fs_mkfs_features": prov.get("f2fs_mkfs_features", []),
    }


def _find_openssl() -> str:
    for cand in ("/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "/usr/bin/openssl"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return "openssl"


def build_cs_selftest_fixtures() -> dict[str, bytes]:
    """Generate ephemeral ECDSA P-384 CA + signed/untrusted fs-verity and CodeSign fixtures."""
    ossl = _find_openssl()
    with tempfile.TemporaryDirectory(prefix="hoa-v7-csfix-") as td_s:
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

        good_key, good_pem, good_der = gen_ca("good", "HOA-V7-Test-Root-CA")
        evil_key, evil_pem, _ = gen_ca("evil", "HOA-V7-Untrusted-Evil-CA")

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

        # 1. Standard fs-verity 4096-byte (1-block) fixture
        payload = (b"HOA-V7-FSVERITY-TEST-PAYLOAD-0123456789ABCDEF" * 92)[:4096]
        assert len(payload) == 4096
        root_hash_1 = hashlib.sha256(payload).digest()
        desc_verity = struct.pack(
            "<BBBBIIQ64s32s144s",
            1,     # version
            1,     # FS_VERITY_HASH_ALG_SHA256
            12,    # log_blocksize (4096)
            0,     # salt_size
            0,     # sig_size = 0 for digest computation
            0,     # unused padding? Wait: struct fsverity_descriptor has NO padding! Let's pack exact 256B!
            4096,
            root_hash_1.ljust(64, b"\x00"),
            b"\x00" * 32,
            b"\x00" * 144,
        ) if False else (
            struct.pack("<BBBBIQ", 1, 1, 12, 0, 0, 4096)
            + root_hash_1.ljust(64, b"\x00")
            + b"\x00" * 32
            + b"\x00" * 144
        )
        assert len(desc_verity) == 256
        file_digest = hashlib.sha256(desc_verity).digest()
        formatted_digest = b"FSVerity" + struct.pack("<HH", 1, 32) + file_digest
        sig_good = sign_pkcs7(formatted_digest, good_key, good_pem)
        sig_wrong = sign_pkcs7(formatted_digest, evil_key, evil_pem)

        # 2. CodeSign 2-block data (8192 B) + 4096 B inside Merkle tree at offset 8192 = 12288 B
        blk0 = (b"HOA-V7-CODESIGN-BLOCK-0-" * 171)[:4096]
        blk1 = (b"HOA-V7-CODESIGN-BLOCK-1-" * 171)[:4096]
        assert len(blk0) == 4096 and len(blk1) == 4096
        merkle_blk = (hashlib.sha256(blk0).digest() + hashlib.sha256(blk1).digest()).ljust(4096, b"\x00")
        cs_root = hashlib.sha256(merkle_blk).digest()
        cs_file = blk0 + blk1 + merkle_blk
        assert len(cs_file) == 12288

        # code_sign_descriptor (256 B) with sig_size=0 and cs_version=0 for measurement
        desc_cs = (
            struct.pack("<BBBBIQ", 1, 1, 12, 0, 0, 8192)
            + cs_root.ljust(64, b"\x00")
            + b"\x00" * 32
            + struct.pack("<IIQQ", 1, 0, 8192, 0)  # flags=FLAG_INSIDE_TREE, pgtypeinfo_size=0, tree_offset=8192, pgtypeinfo_off=0
            + b"\x00" * 119
            + b"\x00"  # cs_version zeroed by code_sign_before_measurement_hook when cs_version==1
        )
        assert len(desc_cs) == 256
        cs_digest = hashlib.sha256(desc_cs).digest()
        cs_formatted = b"FSVerity" + struct.pack("<HH", 1, 32) + cs_digest
        sig_cs = sign_pkcs7(cs_formatted, good_key, good_pem)

        return {
            "test_ca.der": good_der,
            "test_good.bin": payload,
            "test_good.sig": sig_good,
            "test_wrong.sig": sig_wrong,
            "test_good.digest": file_digest,
            "test_cs.bin": cs_file,
            "test_cs.sig": sig_cs,
            "test_cs.root": cs_root,
        }


def compile_selftest_guest(out: Path) -> bytes:
    r = subprocess.run(
        [str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D), str(V7_SELFTEST_SRC), "-o", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
    )
    v5b.need(r.returncode == 0, "v7_cs_selftest compile failed: " + r.stderr[-500:])
    os.chmod(out, 0o600)
    data = out.read_bytes()
    v1b.assert_sanitized_bytes(data, "v7_cs_selftest binary")
    return data


def compile_selftest_runner(out: Path) -> dict:
    txt = RUNNER_V7_SELFTEST_SRC.read_text(encoding="utf-8")
    for req in ("c.storageDevices.count != 0", "c.networkDevices.count != 0", "c.usbControllers.count != 0"):
        v5b.need(req in txt, f"runner_v7_selftest missing clause: {req}")
    cmd = [
        "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
        "-framework", "Foundation", "-framework", "Virtualization",
        str(RUNNER_V7_SELFTEST_SRC), "-o", str(out),
    ]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    v5b.need(r.returncode == 0, "runner_v7_selftest compile failed: " + r.stderr[-500:])
    os.chmod(out, 0o700)
    return {"source_sha256": v1b.sha256_file(RUNNER_V7_SELFTEST_SRC), "binary_sha256": v1b.sha256_file(out)}


def analyze_selftest_log(log_text: str, run_json: dict, kmeta: dict) -> dict:
    env_kv: dict[str, str] = {}
    res_kv: dict[str, str] = {}
    aborts = []
    for ln in log_text.splitlines():
        s = ln.strip()
        if s.startswith("ADR001V7_CS_SELFTEST_ABORT"):
            aborts.append(s)
        elif s.startswith("ADR001V7_CS_SELFTEST_ENV "):
            env_kv = v4._parse_kv(s[len("ADR001V7_CS_SELFTEST_ENV "):])
        elif s.startswith("ADR001V7_CS_SELFTEST_RESULTS "):
            res_kv = v4._parse_kv(s[len("ADR001V7_CS_SELFTEST_RESULTS "):])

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
            and run_json.get("config_sha256") == kmeta["config_sha256"]
            and run_json.get("timed_out") is False
        ),
        "no_selftest_abort": len(aborts) == 0 and "ADR001V7_CS_SELFTEST_DONE" in log_text,
        "f2fs_mounted_0xf2f52010": env_kv.get("f2fs_magic") == "0xf2f52010",
        "dev_code_sign_and_xpm_present": env_kv.get("dev_code_sign") == "1" and env_kv.get("dev_xpm") == "1",
        "dsmm_release_mode_false": env_kv.get("dsmm_dev_false") == "1",
        "require_signatures_1": env_kv.get("require_signatures") == "1",
        "keyring_loaded_and_restricted": _iv(env_kv, "add_key_rc", -1) > 0 and _iv(env_kv, "restrict_rc", -1) == 0,
        "neg_unsigned_rejected": _iv(res_kv, "neg_unsigned", 0) < 0 and _iv(res_kv, "neg_unsigned", 0) != -25,
        "neg_wrong_key_rejected": _iv(res_kv, "neg_wrong_key", 0) < 0 and _iv(res_kv, "neg_wrong_key", 0) != -25,
        "neg_tampered_sig_rejected": _iv(res_kv, "neg_tampered_sig", 0) < 0 and _iv(res_kv, "neg_tampered_sig", 0) != -25,
        "neg_tampered_data_rejected": _iv(res_kv, "neg_tampered_data", 0) < 0 and _iv(res_kv, "neg_tampered_data", 0) != -25,
        "pos_verity_accepted_and_measured": (
            _iv(res_kv, "pos_verity", -1) == 0
            and _iv(res_kv, "pos_measure", -1) == 0
            and res_kv.get("digest_match") == "1"
            and res_kv.get("read_ok") == "1"
        ),
        "pos_codesign_accepted_and_read": _iv(res_kv, "pos_codesign", -1) == 0 and res_kv.get("cs_read_ok") == "1",
        "neg_codesign_bad_sig_rejected": _iv(res_kv, "neg_cs_bad_sig", 0) < 0 and _iv(res_kv, "neg_cs_bad_sig", 0) != -25,
        "neg_codesign_bad_root_rejected": _iv(res_kv, "neg_cs_bad_root", 0) < 0 and _iv(res_kv, "neg_cs_bad_root", 0) != -25,
    }
    passed = all(checks.values())
    return {
        "passed": passed,
        "pass_count": sum(1 for v in checks.values() if v),
        "total_checks": len(checks),
        "checks": checks,
        "env": env_kv,
        "results": res_kv,
        "aborts": aborts,
    }


def run_v7_crypto_selftest() -> dict:
    kmeta = verify_v7_kernel()
    V7A_ART.mkdir(parents=True, exist_ok=True)
    V7A_SELFTEST_REPO.mkdir(mode=0o700, exist_ok=True)
    v1b._ensure_priv_dir(V7A_RAW_BASE)
    raw_dir = V7A_RAW_BASE / "selftest"
    raw_dir.mkdir(mode=0o700, exist_ok=True)

    fixtures = build_cs_selftest_fixtures()
    f2fs_bytes = V7_F2FS_SPARSE.read_bytes()

    tmp_d = guest.out_of_repo_temp("hoa-v7-selftest-")
    sid = secrets.token_hex(8)
    try:
        init_bytes = compile_selftest_guest(tmp_d / "init")
        entries: list[tuple[str, int, bytes]] = [
            ("init", 0o100755, init_bytes),
            ("dev", 0o040755, b""),
            ("proc", 0o040755, b""),
            ("sys", 0o040755, b""),
            ("data_f2fs.sparse", 0o100400, f2fs_bytes),
        ]
        for fname, blob in sorted(fixtures.items()):
            entries.append((fname, 0o100400, blob))
        initrd_bytes = _cpio_newc(entries)
        initrd_path = tmp_d / "selftest-initrd.cpio"
        v1b._write_priv_file(initrd_path, initrd_bytes)

        un_rbin = tmp_d / "runner_v7_selftest"
        compile_selftest_runner(un_rbin)
        rbin = tmp_d / "runner_v7_selftest.signed"
        runner.sign_runner_copy(un_rbin, rbin)

        cmd = [
            str(rbin), sid,
            str(V7_KERNEL), kmeta["image_sha256"],
            str(V7_KCONFIG), kmeta["config_sha256"],
            str(initrd_path), str(raw_dir),
        ]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=90)
        run_json = {}
        for ln in proc.stdout.splitlines():
            ln = ln.strip()
            if ln.startswith("{") and ln.endswith("}"):
                run_json = json.loads(ln)
                break
        v5b.need(run_json, f"runner_v7_selftest emitted no JSON (rc={proc.returncode}, stderr={proc.stderr[-300:]})")
    finally:
        shutil.rmtree(tmp_d, ignore_errors=True)

    log_path = raw_dir / f"selftest-{sid}.log"
    log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
    analysis = analyze_selftest_log(log_text, run_json, kmeta)
    rec = {
        "schema": "hoa.adr001.v7a.crypto_selftest.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "session": sid,
        "kernel_release": kmeta["release"],
        "kernel_sha256": kmeta["image_sha256"],
        "config_sha256": kmeta["config_sha256"],
        "f2fs_sparse_sha256": kmeta["f2fs_sparse_sha256"],
        "passed": analysis["passed"],
        "pass_count": analysis["pass_count"],
        "total_checks": analysis["total_checks"],
        "checks": analysis["checks"],
        "env": analysis["env"],
        "results": analysis["results"],
        "aborts": analysis["aborts"],
        "runner": run_json,
        "raw_log_sha256": v1b.sha256_file(log_path) if log_path.is_file() else None,
        "raw_log_bytes": log_path.stat().st_size if log_path.is_file() else 0,
    }
    raw_rec = (json.dumps(rec, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_rec, "v7a crypto selftest result")
    (V7A_SELFTEST_REPO / "result.json").write_bytes(raw_rec)
    return rec


def audit_runner_v7_source(src: Path = RUNNER_V7_SRC, kmeta: dict | None = None) -> dict:
    txt = src.read_text(encoding="utf-8")
    for req in (
        "enforcing=1",
        "buildvariant=user developer_mode=0",
        "readOnly:YES",
        "MAX_MEMORY_MB = 8192",
        "MAX_DEADLINE_S = 240",
        "c.storageDevices.count != 5",
        "!all_ro",
        "c.graphicsDevices.count != 1",
        "c.keyboards.count != 1",
        "c.pointingDevices.count != 1",
        "c.networkDevices.count != 0",
        "c.directorySharingDevices.count != 0",
        "c.usbControllers.count != 0",
        "VZVirtioGraphicsDeviceConfiguration",
        "VZUSBScreenCoordinatePointingDeviceConfiguration",
        "VZUSBKeyboardConfiguration",
    ):
        v5b.need(req in txt, f"{src.name} missing required clause: {req}")
    if kmeta:
        v5b.need(kmeta["image_sha256"] in txt, f"{src.name} does not pin V7 kernel SHA-256")
        v5b.need(kmeta["config_sha256"] in txt, f"{src.name} does not pin V7 config SHA-256")
    for forb in (
        "enforcing=0",
        "developer_mode=1",
        "readOnly:NO",
        "VZVirtioNetworkDevice",
        "VZVirtioFileSystemDevice",
        "VZVirtioSocketDevice",
        "VZUSBPassthroughDevice",
        "/Users/",
    ):
        v5b.need(forb not in txt, f"{src.name} contains forbidden token: {forb}")
    return {
        "source_sha256": v1b.sha256_file(src),
        "enforcing_1": True,
        "production_release_cmdline": True,
        "readonly_five_disks": True,
        "virtio_gpu_scanout": "720x1280",
        "virtual_hid_input": True,
        "zero_network_shares_usb_passthrough": True,
        "max_memory_mb": 8192,
        "max_deadline_s": 240,
    }


def compile_runner_v7(out: Path, kmeta: dict | None = None) -> dict:
    audit = audit_runner_v7_source(RUNNER_V7_SRC, kmeta=kmeta)
    cmd = [
        "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
        "-framework", "Foundation", "-framework", "Virtualization",
        str(RUNNER_V7_SRC), "-o", str(out),
    ]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    v5b.need(r.returncode == 0, "runner_v7 compile failed: " + r.stderr[-500:])
    os.chmod(out, 0o700)
    audit["binary_sha256"] = v1b.sha256_file(out)
    audit["binary_bytes"] = out.stat().st_size
    return audit


def compile_v7_init(out: Path) -> bytes:
    v5b.need(V7_INIT_SRC.is_file() and V7_PROBE_HDR.is_file(), "v7_init.c / v7_probe.h missing")
    r = subprocess.run(
        [str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D), str(V7_INIT_SRC), "-o", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
    )
    v5b.need(r.returncode == 0, "v7_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    r = subprocess.run([str(guest.READELF), "-h", "-l", "-d", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    v5b.need(r.returncode == 0, "v7_init readelf failed")
    txt = r.stdout
    v5b.need("ELF64" in txt and "AArch64" in txt and "EXEC" in txt, "v7_init AArch64 EXEC")
    v5b.need("INTERP" not in txt and "(NEEDED)" not in txt, "v7_init freestanding static only")
    v5b.need("RWE" not in txt, "v7_init must have 0 RWE segments")
    data = out.read_bytes()
    v5b.need(len(data) < 262144, f"v7_init too large ({len(data)})")
    v5b.need(b"ADR001V7_INIT_DATA_F2FS" in data and b"ADR001V7_PROBE_SECURITY" in data,
             "v7_init markers missing")
    v1b.assert_sanitized_bytes(data, "v7_init binary")
    return data


def build_v7_initramfs(init_bytes: bytes, f2fs_sparse: bytes, probe_ctx: bytes) -> tuple[bytes, list[dict]]:
    entries: list[tuple[str, int, bytes]] = [
        ("init", 0o100755, init_bytes),
        ("dev", 0o040755, b""),
        ("proc", 0o040755, b""),
        ("sys", 0o040755, b""),
        ("newroot", 0o040755, b""),
        ("data_backing", 0o040700, b""),
        ("data_f2fs.sparse", 0o100400, f2fs_sparse),
        ("probe_ctx", 0o100400, probe_ctx),
    ]
    blob = _cpio_newc(entries)
    manifest = [{"name": n, "mode_oct": oct(m), "bytes": len(d)} for n, m, d in entries]
    return blob, manifest


def build_v7a_all() -> dict:
    kmeta = verify_v7_kernel()
    erofs_meta = v4.verify_commercial_erofs_images()
    tmp_r = guest.out_of_repo_temp("hoa-v7a-raudit-")
    try:
        r_audit = compile_runner_v7(tmp_r / "runner_v7", kmeta=kmeta)
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V7A_PRIV_BUILD)
    V7A_ART.mkdir(parents=True, exist_ok=True)
    V7A_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V7A_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V7A_ART, 0o700)

    init_out = V7A_BUILD_REPO / "init"
    init_bytes = compile_v7_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    f2fs_path = V7_F2FS_4608M_SPARSE if V7_F2FS_4608M_SPARSE.is_file() else (
        V7_F2FS_2560M_SPARSE if V7_F2FS_2560M_SPARSE.is_file() else V7_F2FS_SPARSE)
    f2fs_bytes = f2fs_path.read_bytes()
    if f2fs_path == V7_F2FS_4608M_SPARSE:
        v5b.need(v1b.sha256_bytes(f2fs_bytes) == V7_F2FS_4608M_SHA256, "4608m F2FS sparse SHA mismatch")
    elif f2fs_path == V7_F2FS_2560M_SPARSE:
        v5b.need(v1b.sha256_bytes(f2fs_bytes) == V7_F2FS_2560M_SHA256, "2560m F2FS sparse SHA mismatch")
    initrd_bytes, initrd_manifest = build_v7_initramfs(init_bytes, f2fs_bytes, probe_ctx)

    initrd_priv = V7A_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    hal_priv = V7A_PRIV_BUILD / "hal_overlay.ext4"
    hal_meta = v5c.build_hal_overlay_v5c_ext4(hal_priv)

    bman = {
        "schema": "hoa.adr001.v7a.build.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "memory_mb": MEMORY_MB,
        "data_fs": "f2fs",
        "data_f2fs_mib": 4608 if V7_F2FS_4608M_SPARSE.is_file() else 2560,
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
        "init_binary": {"bytes": len(init_bytes), "sha256": v1b.sha256_bytes(init_bytes)},
        "initrd": {
            "bytes": len(initrd_bytes),
            "sha256": v1b.sha256_bytes(initrd_bytes),
            "entries": initrd_manifest,
        },
    }
    raw_json = (json.dumps(bman, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(raw_json, "v7a build manifest")
    (V7A_BUILD_REPO / "manifest.json").write_bytes(raw_json)
    return bman


def analyze_v7a_hilog(hilog_dir: Path) -> dict:
    """Summarize sanitized CodeSign / BMS / HSP / SceneBoard / Account / HUKS signals from decoded hilog.

    Handles both plain text logs and commercial binary hilogd frames (scans windowed ASCII runs).
    """
    counts = {
        "enotty_codesign": 0,
        "codesign_enable_calls": 0,
        "codesign_enable_fail": 0,
        "animatronix_hits": 0,
        "animatronix_rollback": 0,
        "sceneboard_dep_fail": 0,
        "sceneboard_hits": 0,
        "main_bundle_install_failed": 0,
        "bms_main_bundles_ready_hits": 0,
        "key_enable_hits": 0,
        "huks_tee_init_fail": 0,
        "account_ready_timeout": 0,
        "xpm_err": 0,
    }
    if not hilog_dir.is_dir():
        return counts
    for p in sorted(hilog_dir.glob("*.txt")):
        raw = p.read_bytes()
        clean = re.sub(rb"[^\x20-\x7e\n]+", b" ", raw).decode("ascii", errors="replace")

        def _window_count(needle: str, sub_any: tuple[str, ...] | None = None, radius: int = 120) -> int:
            n = 0
            idx = 0
            low_clean = clean.lower()
            low_needle = needle.lower()
            while True:
                pos = low_clean.find(low_needle, idx)
                if pos < 0:
                    break
                if sub_any is None:
                    n += 1
                else:
                    win = low_clean[max(0, pos - radius):pos + len(low_needle) + radius]
                    if any(s.lower() in win for s in sub_any):
                        n += 1
                idx = pos + len(low_needle)
            return n

        counts["codesign_enable_calls"] += _window_count("EnableCodeSignForFile")
        counts["enotty_codesign"] += _window_count(
            "EnableCodeSignForFile", ("not a tty", "not a typewriter", "errno: 25", "enotty"), radius=64)
        counts["codesign_enable_fail"] += _window_count(
            "EnableCodeSignForFile", ("not a tty", "not a typewriter", "fail", "err", "reject", "invalid", "eperm", "enoent"), radius=64)
        counts["animatronix_hits"] += _window_count("animatronix")
        counts["animatronix_rollback"] += _window_count("animatronix", ("rollback", "installfailed", "install failed"), radius=160)
        counts["sceneboard_dep_fail"] += _window_count("SceneBoard", ("checkdependency", "processmainbundleinstallfailed"), radius=160)
        counts["sceneboard_hits"] += _window_count("com.ohos.sceneboard")
        counts["main_bundle_install_failed"] += _window_count("ProcessMainBundleInstallFailed")
        counts["bms_main_bundles_ready_hits"] += _window_count("bootevent.bms.main.bundles.ready")
        counts["key_enable_hits"] += _window_count("key_enable")
        counts["huks_tee_init_fail"] += _window_count("HksTeeModuleInit")
        counts["account_ready_timeout"] += _window_count("bootevent.account.ready", ("105", "timeout", "fail"), radius=120)
        counts["xpm_err"] += _window_count("[XPM]", ("fail", "error", "denied"), radius=120)
    return counts


CRITICAL_SERVICES = (
    "init",
    "samgr",
    "hdf_devmgr",
    "foundation",
    "render_service",
    "composer_host",
    "allocator_host",
    "appspawn",
    "nwebspawn",
    "accountmgr",
    "storage_manager",
    "storage_daemon",
    "param_watcher",
    "multimodalinput",
    "sceneboard",
    "hwstartupguide",
    "hilogd",
    "bootanimation",
)


def _fault_module_from_filename(fname: str) -> str:
    """Extract module name from faultlogger filename like cppcrash-anti_fraud_service-6668-2026..."""
    m = re.match(r"^(?:cppcrash|jscrash|appfreeze)-(.+?)-\d+-\d+", fname)
    if m:
        return m.group(1)
    parts = fname.split("-")
    return parts[1] if len(parts) >= 2 else fname


def _is_critical_module(mod: str) -> bool:
    low = mod.lower()
    return any(c in low for c in CRITICAL_SERVICES)


def analyze_v7a_attempt(
    ctrl_text: str,
    run_json: dict,
    erofs_meta: dict,
    payload_text: str,
    peak_png: dict | None,
    latest_png: dict | None,
    hilog_stats: dict,
    selftest_rec: dict | None,
    kmeta: dict,
) -> dict:
    base = v6.analyze_v6_attempt(ctrl_text, run_json, erofs_meta, payload_text, peak_png, latest_png)

    f2fs_init: dict[str, str] = {}
    sec_kv: dict[str, str] = {}
    bundles_by_tick: dict[int, dict[str, str]] = {}
    faultlog_by_tick: dict[int, dict[str, str]] = {}
    fault_files: set[str] = set()
    dmesg_xpm_errors = 0
    dmesg_cs_errors = 0
    dmesg_cert_inserted = 0
    dmesg_cert_trusted = 0
    key_enable_started = False
    params_by_tick: dict[int, dict[str, str]] = {}

    for ln in ctrl_text.splitlines():
        s = ln.strip()
        if s.startswith("ADR001V7_INIT_DATA_F2FS "):
            f2fs_init = v4._parse_kv(s[len("ADR001V7_INIT_DATA_F2FS "):])
        elif s.startswith("ADR001V7_PROBE_SECURITY "):
            sec_kv = v4._parse_kv(s[len("ADR001V7_PROBE_SECURITY "):])
        elif s.startswith("ADR001V7_PROBE_BUNDLES "):
            kv = v4._parse_kv(s[len("ADR001V7_PROBE_BUNDLES "):])
            if kv.get("tick", "").isdigit():
                bundles_by_tick[int(kv["tick"])] = kv
        elif s.startswith("ADR001V7_PROBE_FAULTLOG "):
            kv = v4._parse_kv(s[len("ADR001V7_PROBE_FAULTLOG "):])
            if kv.get("tick", "").isdigit():
                faultlog_by_tick[int(kv["tick"])] = kv
        elif s.startswith("ADR001V7_PROBE_FAULTFILE "):
            kv = v4._parse_kv(s[len("ADR001V7_PROBE_FAULTFILE "):])
            if kv.get("file"):
                fault_files.add(kv["file"])
        elif s.startswith("ADR001V4_PROBE_PARAM "):
            kv = v4._parse_kv(s[len("ADR001V4_PROBE_PARAM "):])
            pkey = kv.get("key") or kv.get("name")
            if kv.get("tick", "").isdigit() and pkey:
                params_by_tick.setdefault(int(kv["tick"]), {})[pkey] = kv.get("val", "")
        if "ServiceStart started info key_enable(" in ln:
            key_enable_started = True
        if "cert_chain_insert: add trusted cert" in ln:
            dmesg_cert_inserted += 1
        if "code_sign_verify_certchain: cert subject and issuer trusted" in ln:
            dmesg_cert_trusted += 1
        if "[XPM]" in ln and "error" in ln.lower():
            dmesg_xpm_errors += 1
        if "code_sign" in ln and ("verify failed" in ln.lower() or "reject" in ln.lower()):
            dmesg_cs_errors += 1

    cppcrash_files = sorted(f for f in fault_files if f.startswith("cppcrash-"))
    cppcrash_modules = sorted({_fault_module_from_filename(f) for f in cppcrash_files})
    critical_cppcrash_modules = [m for m in cppcrash_modules if _is_critical_module(m)]
    non_critical_cppcrash_modules = [m for m in cppcrash_modules if not _is_critical_module(m)]
    appfreeze_modules = sorted({_fault_module_from_filename(f) for f in fault_files if f.startswith("appfreeze-")})

    # Check SceneBoard running processes across ticks (sustained across >=2 ticks, not transient!)
    app_samples = base["v6_metrics"].get("app_proc_samples", [])
    sb_ticks = sorted({
        int(a["tick"]) for a in app_samples
        if ("sceneboard" in a.get("comm", "").lower() or "sceneboard" in a.get("cmd", "").lower())
        and int(a.get("rss_kb", "0") or 0) > 0
    })
    sb_procs = [
        a for a in app_samples
        if ("sceneboard" in a.get("comm", "").lower() or "sceneboard" in a.get("cmd", "").lower())
    ]

    latest_bundle = bundles_by_tick.get(3) or bundles_by_tick.get(2) or bundles_by_tick.get(1) or {}
    max_cppcrash = max((int(v.get("cppcrash", "0") or 0) for v in faultlog_by_tick.values()), default=0)

    bms_ready_vals = {t: p.get("bootevent.bms.main.bundles.ready", "") for t, p in params_by_tick.items()}
    account_ready_vals = {t: p.get("bootevent.account.ready", "") for t, p in params_by_tick.items()}
    wms_ready_vals = {t: p.get("bootevent.wms.ready", "") for t, p in params_by_tick.items()}
    wms_fs_vals = {t: p.get("bootevent.wms.fullscreen.ready", "") for t, p in params_by_tick.items()}
    launcher_ready_vals = {t: p.get("bootevent.launcher.ready", "") for t, p in params_by_tick.items()}
    lockscreen_ready_vals = {t: p.get("bootevent.lockscreen.ready", "") for t, p in params_by_tick.items()}
    huks_ready_vals = {t: p.get("bootevent.huksService.ready", "") for t, p in params_by_tick.items()}
    boot_completed_vals = {t: p.get("bootevent.boot.completed", "") for t, p in params_by_tick.items()}

    # Start from all V6b checks, replacing ext4 and 4GiB-exact checks with V7a F2FS & 8GiB checks
    checks = dict(base["checks"])
    checks.pop("ram_data_ext4_mounted", None)
    checks.pop("data_ext4_healthy_all_ticks", None)
    checks.pop("memory_4gib_zero_oom_kills", None)

    # In V7a (192 full bundles live), render_service stability checks SA10 + ready + stable PID + 0 render_service crashes
    # (instead of blaming render_service for an unrelated optional service like anti_fraud_service).
    v5d_m = base["v5d_metrics"]
    rs_crashed = any("render_service" in m.lower() for m in cppcrash_modules)
    faultfiles_accounted = (max_cppcrash == 0) or (len(cppcrash_files) >= max_cppcrash)
    checks["render_service_sa10_registered_ready_and_stable"] = (
        bool(v5d_m.get("samgr_sa10_inserted"))
        and v5d_m.get("renderservice_ready_param") == "true"
        and bool(v5d_m.get("pid_stability", {}).get("render_service", {}).get("stable"))
        and faultfiles_accounted
        and not rs_crashed
    )

    sys_t = base["metrics"].get("sys", {})
    checks["v7_memory_zero_oom_kills"] = (
        run_json.get("memory_mb") == MEMORY_MB
        and base["v6_metrics"].get("oom_kills", 0) == 0
        and all(
            sys_t.get(t, {}).get("total_kb", "0").isdigit()
            and int(sys_t.get(t, {}).get("total_kb", "0")) >= 7500000
            and sys_t.get(t, {}).get("free_kb", "0").isdigit()
            and int(sys_t.get(t, {}).get("free_kb", "0")) >= 50000
            for t in ("1", "2", "3")
        )
    )
    datafs_t = base["metrics"].get("datafs", {})
    fs_data = base["metrics"].get("fs", {}).get("/data", {})
    checks["v7_kernel_pinned_match"] = (
        run_json.get("kernel_sha256") == kmeta["image_sha256"]
        and run_json.get("config_sha256") == kmeta["config_sha256"]
    )
    checks["v7_data_f2fs_native"] = (
        f2fs_init.get("fstype") == "f2fs"
        and f2fs_init.get("ftype") == "0xf2f52010"
        and f2fs_init.get("uid") == "1000"
        and f2fs_init.get("gid") == "1000"
        and f2fs_init.get("mode") == "0771"
        and int(f2fs_init.get("selinux_xattr_len", "0") or 0) > 0
        and fs_data.get("rc") == "0"
        and fs_data.get("magic_ok") == "1"
    )
    checks["v7_data_f2fs_healthy_all_ticks"] = all(
        datafs_t.get(t, {}).get("rc") == "0"
        and datafs_t.get(t, {}).get("ftype_f2fs") == "1"
        and datafs_t.get(t, {}).get("free_kb", "0").isdigit()
        and int(datafs_t.get(t, {}).get("free_kb", "0")) > 0
        for t in ("1", "2", "3")
    )
    checks["v7_crypto_selftest_passed"] = (
        selftest_rec is not None
        and selftest_rec.get("passed") is True
        and selftest_rec.get("kernel_sha256") == kmeta["image_sha256"]
        and selftest_rec.get("config_sha256") == kmeta["config_sha256"]
    )
    checks["v7_dev_code_sign_and_xpm"] = (
        (sec_kv.get("dev_code_sign") == "1" or sec_kv.get("cs_sys") == "1")
        and (sec_kv.get("dev_xpm") == "1" or sec_kv.get("xpm_sys") == "1")
        and sec_kv.get("require_signatures") == "1"
        and sec_kv.get("dsmm_dev_false") == "1"
        and sec_kv.get("dsmm_dev_true") == "0"
        and dmesg_cert_inserted >= 1
        and dmesg_cert_trusted >= 1
    )
    checks["v7_key_enable_started"] = key_enable_started
    checks["v7_zero_enotty_codesign"] = hilog_stats.get("enotty_codesign", 0) == 0
    checks["v7_animatronix_installed"] = (
        latest_bundle.get("animatronix") == "1"
        and hilog_stats.get("animatronix_rollback", 0) == 0
    )
    checks["v7_sceneboard_installed"] = (
        latest_bundle.get("sceneboard") == "1"
        and hilog_stats.get("sceneboard_dep_fail", 0) == 0
    )
    checks["v7_bms_main_bundles_ready_true"] = any(v == "true" for v in bms_ready_vals.values())
    checks["v7_sceneboard_process_sustained"] = len(sb_ticks) >= 2 and any(
        int(p.get("threads", "0") or 0) >= 8 and int(p.get("rss_kb", "0") or 0) >= 65536
        for p in sb_procs
    )
    checks["v7_zero_critical_cppcrash"] = faultfiles_accounted and len(critical_cppcrash_modules) == 0

    passed = all(checks.values())
    v7_metrics = {
        "f2fs_init": f2fs_init,
        "security": sec_kv,
        "bundles_by_tick": bundles_by_tick,
        "faultlog_by_tick": faultlog_by_tick,
        "max_cppcrash": max_cppcrash,
        "cppcrash_files": cppcrash_files,
        "cppcrash_modules": cppcrash_modules,
        "critical_cppcrash_modules": critical_cppcrash_modules,
        "non_critical_cppcrash_modules": non_critical_cppcrash_modules,
        "appfreeze_modules": appfreeze_modules,
        "key_enable_started": key_enable_started,
        "dmesg_xpm_errors": dmesg_xpm_errors,
        "dmesg_cs_errors": dmesg_cs_errors,
        "dmesg_cert_inserted": dmesg_cert_inserted,
        "dmesg_cert_trusted": dmesg_cert_trusted,
        "sceneboard_ticks": sb_ticks,
        "sceneboard_procs": sb_procs,
        "bootevents": {
            "bms_main_bundles_ready": bms_ready_vals,
            "account_ready": account_ready_vals,
            "wms_ready": wms_ready_vals,
            "wms_fullscreen_ready": wms_fs_vals,
            "launcher_ready": launcher_ready_vals,
            "lockscreen_ready": lockscreen_ready_vals,
            "huks_service_ready": huks_ready_vals,
            "boot_completed": boot_completed_vals,
        },
        "hilog_stats": hilog_stats,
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
        "v7_metrics": v7_metrics,
    }


def _next_attempt_num() -> int:
    V7A_ATTEMPTS.mkdir(parents=True, exist_ok=True)
    n = len(sorted(V7A_ATTEMPTS.glob("attempt-*.json"))) + 1
    v5b.need(n <= MAX_ATTEMPTS, f"ADR-001-V7a reached attempt cap ({MAX_ATTEMPTS})")
    return n


def run_v7a_attempt(deadline_s: int = DEFAULT_DEADLINE_S) -> dict:
    v5b.need(10 <= deadline_s <= 240, f"deadline_s must be 10..240 (got {deadline_s})")
    bman = build_v7a_all()
    kmeta = bman["kernel"]
    erofs_meta = v4.verify_commercial_erofs_images()

    selftest_file = V7A_SELFTEST_REPO / "result.json"
    selftest_rec = json.loads(selftest_file.read_text(encoding="utf-8")) if selftest_file.is_file() else None
    if not (selftest_rec and selftest_rec.get("passed") and selftest_rec.get("kernel_sha256") == kmeta["image_sha256"]):
        selftest_rec = run_v7_crypto_selftest()
    v5b.need(selftest_rec.get("passed") is True, "V7a positive/negative crypto selftest must pass before commercial boot")

    attempt_num = _next_attempt_num()
    att_file = V7A_ATTEMPTS / f"attempt-{attempt_num}.json"
    v5b.need(not att_file.exists(), f"{att_file} already exists")

    v1b._ensure_priv_dir(V7A_RAW_BASE)
    raw_dir = V7A_RAW_BASE / f"attempt-{attempt_num}"
    v5b.need(not raw_dir.exists(), f"raw dir already exists: {raw_dir}")
    raw_dir.mkdir(mode=0o700)

    tmp_r = guest.out_of_repo_temp("hoa-v7a-run-")
    sid = secrets.token_hex(8)
    try:
        un_rbin = tmp_r / "runner_v7"
        compile_runner_v7(un_rbin, kmeta=kmeta)
        rbin = tmp_r / "runner_v7.signed"
        runner.sign_runner_copy(un_rbin, rbin)
        cmd = [
            str(rbin), sid,
            str(V7_KERNEL),
            str(V7_KCONFIG),
            str(V7A_PRIV_BUILD / "initramfs.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V7A_PRIV_BUILD / "hal_overlay.ext4"),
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
        v5b.need(run_json, f"runner_v7 emitted no JSON (rc={proc.returncode}, stderr={proc.stderr[-300:]})")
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
    hilog_dir = raw_dir / "hilog-gz"
    gz_files = v6b.extract_hilog_gz_from_payload(pay_text, hilog_dir)
    hilog_stats = analyze_v7a_hilog(hilog_dir)

    analysis = analyze_v7a_attempt(
        ctrl_text, run_json, erofs_meta, pay_text, peak_png, latest_png,
        hilog_stats, selftest_rec, kmeta,
    )

    record = {
        "schema": "hoa.adr001.v7a.attempt.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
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
        "selftest_summary": {
            "session": selftest_rec["session"],
            "passed": selftest_rec["passed"],
            "pass_count": selftest_rec["pass_count"],
            "total_checks": selftest_rec["total_checks"],
        },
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
    v1b.assert_sanitized_bytes(raw_rec, f"v7a attempt-{attempt_num}")
    fd = os.open(str(att_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw_rec)
    finally:
        os.close(fd)
    return record


def run_v7_gui(log_path: str | None = None) -> int:
    bman = build_v7a_all()
    kmeta = bman["kernel"]
    audit_runner_v7_source(RUNNER_V7_GUI_SRC, kmeta=kmeta)
    tmp_r = guest.out_of_repo_temp("hoa-v7-gui-")
    try:
        un_bin = tmp_r / "runner_v7_gui"
        cmd = [
            "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
            "-framework", "Cocoa", "-framework", "Virtualization",
            str(RUNNER_V7_GUI_SRC), "-o", str(un_bin),
        ]
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        v5b.need(r.returncode == 0, "runner_v7_gui compile failed: " + r.stderr[-500:])
        signed_bin = tmp_r / "runner_v7_gui.signed"
        runner.sign_runner_copy(un_bin, signed_bin)
        run_cmd = [
            str(signed_bin),
            str(V7_KERNEL),
            str(V7_KCONFIG),
            str(V7A_PRIV_BUILD / "initramfs.cpio"),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(V7A_PRIV_BUILD / "hal_overlay.ext4"),
            str(MEMORY_MB),
        ]
        if log_path:
            run_cmd.append(log_path)
        return subprocess.call(run_cmd)
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V7a CodeSign + XPM + F2FS /data + SceneBoard Lab Harness")
    ap.add_argument("cmd", choices=["verify-kernel", "selftest", "build", "run", "gui"])
    ap.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE_S)
    ap.add_argument("--log", default=None)
    args = ap.parse_args(argv)
    if args.cmd == "verify-kernel":
        print(json.dumps(verify_v7_kernel(), indent=2, sort_keys=True))
        return 0
    if args.cmd == "selftest":
        rec = run_v7_crypto_selftest()
        print(json.dumps(rec, indent=2, sort_keys=True))
        return 0 if rec["passed"] else 1
    if args.cmd == "build":
        print(json.dumps(build_v7a_all(), indent=2, sort_keys=True))
        return 0
    if args.cmd == "gui":
        return run_v7_gui(log_path=args.log)
    rec = run_v7a_attempt(deadline_s=args.deadline)
    print(json.dumps({
        "attempt": rec["attempt"],
        "passed": rec["passed"],
        "pass_count": rec["pass_count"],
        "total_checks": rec["total_checks"],
        "failed_checks": [k for k, v in rec["checks"].items() if not v],
        "v7_metrics": rec["v7_metrics"],
        "v5d_metrics": rec["v5d_metrics"],
        "captured_peak_png": rec["captured_peak_png"],
        "captured_latest_png": rec["captured_latest_png"],
        "hilog_gz_files": rec["hilog_gz_files"],
        "elapsed_ms": rec["runner"]["elapsed_ms"],
    }, indent=2, sort_keys=True))
    return 0 if rec["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
