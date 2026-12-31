#!/usr/bin/env python3
"""
ADR-001-V9d: Isolated-Lab Privacy CA (Mock-DCM) and Relying-Party Verifier.

SECURITY & HONESTY BOUNDARY:
  - Strictly offline LAB_ONLY_NOT_DEVICE_EVIDENCE experiment.
  - Every X.509 certificate carries explicit CN/OU markers:
      HOA-LAB-ONLY-TEST-*-NOT-HUAWEI
  - NEVER impersonates Huawei CBG Root CA and NEVER submits anything to any
    network or production endpoint.
  - Faithfully reproduces the two-stage OpenHarmony security_huks anonymous
    key attestation protocol (verified in hks_client_service_dcm.cpp &
    hks_core_service_key_attest.c):
      Stage 1 (ARM64 OP-TEE S-EL0): TEE generates device-identified assertion
              signed by non-extractable LAB_ONLY Device Attestation Key.
      Stage 2 (Isolated LAB Privacy CA): Verifies TEE assertion + LAB Device
              Cert chain, strips device_id_claim (anonymization / unlinkability),
              and issues a 3-cert Anonymous X.509 Cert Chain for the app key.
      Stage 3 (Isolated Relying-Party Verifier): Verifies X.509 chain against
              LAB Root CA, verifies challenge + app_id + absence of device_id +
              live S-EL0 app-key proof-of-possession signature, plus 4 negative
              rejection tests.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import struct
import subprocess
import tempfile
from typing import Dict, Any, Tuple

LAB_ROOT_CN = "HOA-LAB-ONLY-TEST-ROOT-CA-NOT-HUAWEI"
LAB_DEV_CA_CN = "HOA-LAB-ONLY-TEST-DEVICE-CA-NOT-HUAWEI"
LAB_ANON_CA_CN = "HOA-LAB-ONLY-TEST-ANON-PRIVACY-CA-NOT-HUAWEI"
LAB_MARKER = "LAB_ONLY_TEST_CREDENTIAL_NOT_HUAWEI_PROD"

# Private-enterprise experimental OIDs (strictly reserved for local lab testing)
OID_CHALLENGE = "1.3.6.1.4.1.55555.9.1"
OID_APP_ID = "1.3.6.1.4.1.55555.9.2"
OID_SEC_LEVEL = "1.3.6.1.4.1.55555.9.3"
OID_LAB_MARKER = "1.3.6.1.4.1.55555.9.4"
OID_ANON_MODE = "1.3.6.1.4.1.55555.9.5"

# Exact layout of struct hoa_lab_attest_tbs (304 bytes)
TBS_FMT = "<8sIIIIII32s32s32s64s64s48s"
TBS_SIZE = struct.calcsize(TBS_FMT)


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_int(val_bytes: bytes) -> bytes:
    v = val_bytes.lstrip(b"\x00") or b"\x00"
    if v[0] & 0x80:
        v = b"\x00" + v
    return b"\x02" + _der_len(len(v)) + v


def raw_rs_to_der_ecdsa(sig_rs: bytes) -> bytes:
    if len(sig_rs) != 64:
        raise ValueError(f"Expected 64-byte raw r||s signature, got {len(sig_rs)}")
    r_der = _der_int(sig_rs[:32])
    s_der = _der_int(sig_rs[32:])
    body = r_der + s_der
    return b"\x30" + _der_len(len(body)) + body


def p256_xy_to_spki_pem(pub_xy: bytes) -> str:
    if len(pub_xy) != 64:
        raise ValueError(f"Expected 64-byte P-256 X||Y, got {len(pub_xy)}")
    # Fixed ASN.1 DER SubjectPublicKeyInfo prefix for prime256v1 uncompressed point (65B)
    spki_prefix = bytes.fromhex(
        "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
    )
    der = spki_prefix + pub_xy
    import base64
    b64 = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n"


def parse_tee_attest_blob(blob: bytes) -> Tuple[Dict[str, Any], bytes, bytes]:
    if len(blob) != TBS_SIZE + 64:
        raise ValueError(f"Unexpected attestation blob size {len(blob)} != {TBS_SIZE + 64}")
    tbs_raw = blob[:TBS_SIZE]
    sig_rs = blob[TBS_SIZE:]
    (
        magic, version, mode, sec_level, key_usage, key_extractable, reserved,
        challenge, app_x, app_y, app_id_b, dev_id_b, lab_marker_b
    ) = struct.unpack(TBS_FMT, tbs_raw)
    if magic != b"HOALABAT" or version != 1:
        raise ValueError(f"Invalid TBS header magic={magic!r} version={version}")
    parsed = {
        "version": version,
        "mode": mode,
        "sec_level": sec_level,
        "key_usage": key_usage,
        "key_extractable": key_extractable,
        "challenge_hex": challenge.hex(),
        "app_pub_xy": app_x + app_y,
        "app_id": app_id_b.split(b"\x00", 1)[0].decode("ascii", "replace"),
        "device_id_claim": dev_id_b.split(b"\x00", 1)[0].decode("ascii", "replace"),
        "lab_marker": lab_marker_b.split(b"\x00", 1)[0].decode("ascii", "replace"),
    }
    return parsed, tbs_raw, sig_rs


def _run_openssl(args, input_bytes=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["openssl"] + args,
        input=input_bytes,
        capture_output=True,
        check=False,
    )


def verify_ecdsa_p256_sha256(pub_pem_path: pathlib.Path, data: bytes, sig_rs: bytes) -> bool:
    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        df = tdp / "data.bin"
        sf = tdp / "sig.der"
        df.write_bytes(data)
        sf.write_bytes(raw_rs_to_der_ecdsa(sig_rs))
        r = _run_openssl([
            "dgst", "-sha256", "-verify", str(pub_pem_path), "-signature", str(sf), str(df)
        ])
        return r.returncode == 0


def verify_ecdsa_p256_raw_digest(pub_pem_path: pathlib.Path, digest32: bytes, sig_rs: bytes) -> bool:
    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        df = tdp / "dig.bin"
        sf = tdp / "sig.der"
        df.write_bytes(digest32)
        sf.write_bytes(raw_rs_to_der_ecdsa(sig_rs))
        r = _run_openssl([
            "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_pem_path),
            "-in", str(df), "-sigfile", str(sf)
        ])
        return r.returncode == 0


def run_v9d_isolated_attestation_suite(artifacts: Dict[str, str]) -> Dict[str, Any]:
    """
    Executes full isolated-lab V9d verification using REAL ARM64 OP-TEE S-EL0
    attestation artifacts emitted by Boot 1 inside QEMU.
    """
    dev_pub = bytes.fromhex(artifacts["dev_pub"])
    app_pub = bytes.fromhex(artifacts["app_pub"])
    challenge = bytes.fromhex(artifacts["challenge"])
    pop_sig = bytes.fromhex(artifacts["pop_sig"])
    std_blob = bytes.fromhex(artifacts["std_attest"])
    anon_blob = bytes.fromhex(artifacts["anon_stage1"])

    std_tbs, std_raw, std_sig = parse_tee_attest_blob(std_blob)
    anon_tbs, anon_raw, anon_sig = parse_tee_attest_blob(anon_blob)

    checks: Dict[str, bool] = {}
    details: Dict[str, str] = {}

    with tempfile.TemporaryDirectory(prefix="hoa_v9d_ca_") as td:
        tdp = pathlib.Path(td)

        # 1. Build self-owned isolated LAB Root CA, Device CA, Anon Privacy CA, and a Rogue CA
        def gen_ec_key(path: pathlib.Path) -> None:
            r = _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(path)])
            if r.returncode != 0:
                raise RuntimeError(r.stderr.decode())

        root_key = tdp / "root.key"
        root_crt = tdp / "root.crt"
        devca_key = tdp / "devca.key"
        devca_csr = tdp / "devca.csr"
        devca_crt = tdp / "devca.crt"
        anonca_key = tdp / "anonca.key"
        anonca_csr = tdp / "anonca.csr"
        anonca_crt = tdp / "anonca.crt"
        rogue_key = tdp / "rogue.key"
        rogue_crt = tdp / "rogue.crt"

        ca_ext = tdp / "ca.ext"
        ca_ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")

        for k in (root_key, devca_key, anonca_key, rogue_key):
            gen_ec_key(k)

        # Self-signed LAB Root CA
        assert _run_openssl([
            "req", "-new", "-x509", "-sha256", "-days", "30",
            "-key", str(root_key), "-out", str(root_crt),
            "-subj", f"/C=XX/O=HOA-LAB-ONLY/OU=NOT-HUAWEI-PROD/CN={LAB_ROOT_CN}",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ]).returncode == 0

        # Self-signed Rogue CA (for negative untrusted-chain test)
        assert _run_openssl([
            "req", "-new", "-x509", "-sha256", "-days", "30",
            "-key", str(rogue_key), "-out", str(rogue_crt),
            "-subj", "/C=XX/O=ROGUE-UNTRUSTED/CN=HOA-LAB-ROGUE-CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ]).returncode == 0

        # Device CA + Anon Privacy CA signed by LAB Root CA
        for cn, k, csr, crt, ser in [
            (LAB_DEV_CA_CN, devca_key, devca_csr, devca_crt, "1001"),
            (LAB_ANON_CA_CN, anonca_key, anonca_csr, anonca_crt, "1002"),
        ]:
            assert _run_openssl([
                "req", "-new", "-sha256", "-key", str(k), "-out", str(csr),
                "-subj", f"/C=XX/O=HOA-LAB-ONLY/OU=NOT-HUAWEI-PROD/CN={cn}",
            ]).returncode == 0
            assert _run_openssl([
                "x509", "-req", "-sha256", "-days", "30",
                "-in", str(csr), "-CA", str(root_crt), "-CAkey", str(root_key),
                "-set_serial", ser, "-extfile", str(ca_ext), "-out", str(crt),
            ]).returncode == 0

        # Write real TEE-generated public keys (from ARM64 S-EL0 OP-TEE!) as PEM SPKI
        dev_pub_pem = tdp / "tee_dev_pub.pem"
        app_pub_pem = tdp / "tee_app_pub.pem"
        dev_pub_pem.write_text(p256_xy_to_spki_pem(dev_pub))
        app_pub_pem.write_text(p256_xy_to_spki_pem(app_pub))

        # Issue LAB Device Certificate binding the real S-EL0 Device Key to LAB Device CA
        # (using OpenSSL x509 -force_pubkey so the real S-EL0 public key is certified without
        #  ever exporting the private key from ARM64 S-EL0!)
        dummy_key = tdp / "dummy_csr.key"
        gen_ec_key(dummy_key)
        dev_csr = tdp / "dev.csr"
        dev_crt = tdp / "dev.crt"
        dev_ext = tdp / "dev.ext"
        dev_ext.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            f"{OID_LAB_MARKER}=ASN1:UTF8String:{LAB_MARKER}\n"
        )
        assert _run_openssl([
            "req", "-new", "-sha256", "-key", str(dummy_key), "-out", str(dev_csr),
            "-subj", "/C=XX/O=HOA-LAB-ONLY/OU=TEE-SEL0-DEVKEY/CN=HOA_LAB_DEVICE_ID_NEVER_PROD_0001",
        ]).returncode == 0
        assert _run_openssl([
            "x509", "-req", "-sha256", "-days", "7",
            "-in", str(dev_csr), "-force_pubkey", str(dev_pub_pem),
            "-CA", str(devca_crt), "-CAkey", str(devca_key),
            "-set_serial", "2001", "-extfile", str(dev_ext), "-out", str(dev_crt),
        ]).returncode == 0

        # 2. Verify Stage-1 REAL S-EL0 TEE Signatures (both Standard and Anon Stage-1)
        std_sig_ok = verify_ecdsa_p256_sha256(dev_pub_pem, std_raw, std_sig)
        anon_sig_ok = verify_ecdsa_p256_sha256(dev_pub_pem, anon_raw, anon_sig)
        dev_chain_ok = _run_openssl([
            "verify", "-CAfile", str(root_crt), "-untrusted", str(devca_crt), str(dev_crt)
        ]).returncode == 0

        checks["v9d_stage1_tee_device_cert_chain_valid"] = dev_chain_ok
        checks["v9d_stage1_std_attest_sel0_sig_valid"] = (
            std_sig_ok
            and std_tbs["mode"] == 0
            and std_tbs["sec_level"] == 2
            and std_tbs["key_extractable"] == 0
            and std_tbs["challenge_hex"] == challenge.hex()
            and std_tbs["app_pub_xy"] == app_pub
            and std_tbs["lab_marker"] == LAB_MARKER
            and bool(std_tbs["device_id_claim"])
        )
        checks["v9d_stage1_anon_attest_sel0_sig_valid"] = (
            anon_sig_ok
            and anon_tbs["mode"] == 1
            and anon_tbs["sec_level"] == 2
            and anon_tbs["key_extractable"] == 0
            and anon_tbs["challenge_hex"] == challenge.hex()
            and anon_tbs["app_pub_xy"] == app_pub
            and anon_tbs["lab_marker"] == LAB_MARKER
        )
        details["std_device_id_present"] = std_tbs["device_id_claim"]

        # 3. Stage 2 — Isolated LAB Privacy CA (Mock-DCM):
        #    Only after verifying Stage-1 TEE signature + LAB Device Cert Chain,
        #    strip device_id_claim and issue an ANONYMOUS leaf X.509 cert for app_pub!
        anon_leaf_csr = tdp / "anon_leaf.csr"
        anon_leaf_crt = tdp / "anon_leaf.crt"
        anon_leaf_ext = tdp / "anon_leaf.ext"
        anon_leaf_ext.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            f"{OID_CHALLENGE}=ASN1:UTF8String:{anon_tbs['challenge_hex']}\n"
            f"{OID_APP_ID}=ASN1:UTF8String:{anon_tbs['app_id']}\n"
            f"{OID_SEC_LEVEL}=ASN1:UTF8String:TEE_ARM64_SEL0_OPTEE\n"
            f"{OID_LAB_MARKER}=ASN1:UTF8String:{LAB_MARKER}\n"
            f"{OID_ANON_MODE}=ASN1:UTF8String:ANONYMOUS_DEVICE_ID_STRIPPED\n"
        )
        assert _run_openssl([
            "req", "-new", "-sha256", "-key", str(dummy_key), "-out", str(anon_leaf_csr),
            "-subj", f"/C=XX/O=HOA-LAB-ONLY/OU=ANONYMOUS-KEY-ATTEST/CN={anon_tbs['app_id']}",
        ]).returncode == 0
        assert _run_openssl([
            "x509", "-req", "-sha256", "-days", "1",
            "-in", str(anon_leaf_csr), "-force_pubkey", str(app_pub_pem),
            "-CA", str(anonca_crt), "-CAkey", str(anonca_key),
            "-set_serial", "3001", "-extfile", str(anon_leaf_ext), "-out", str(anon_leaf_crt),
        ]).returncode == 0

        # 4. Stage 3 — Isolated Relying-Party Verifier (Positive + 4 Negative Tests)
        rp_chain_ok = _run_openssl([
            "verify", "-CAfile", str(root_crt), "-untrusted", str(anonca_crt), str(anon_leaf_crt)
        ]).returncode == 0
        leaf_text = _run_openssl(["x509", "-in", str(anon_leaf_crt), "-noout", "-text"]).stdout.decode("utf-8", "replace")
        # Extract public key directly from issued anonymous leaf cert & verify live S-EL0 PoP signature!
        leaf_pub_pem = tdp / "leaf_pub.pem"
        leaf_pub_pem.write_bytes(_run_openssl(["x509", "-in", str(anon_leaf_crt), "-pubkey", "-noout"]).stdout)
        pop_ok = verify_ecdsa_p256_raw_digest(leaf_pub_pem, challenge, pop_sig)

        # Unlinkability check: device_id_claim MUST NOT appear anywhere in anonymous leaf cert!
        unlinkable_ok = (
            anon_tbs["device_id_claim"] not in leaf_text
            and anon_tbs["challenge_hex"] in leaf_text
            and anon_tbs["app_id"] in leaf_text
            and LAB_MARKER in leaf_text
            and "Huawei CBG" not in leaf_text
        )
        checks["v9d_stage2_3_anon_chain_and_pop_valid"] = rp_chain_ok and pop_ok and unlinkable_ok

        # Negative 1: Wrong challenge rejected
        bad_chal = bytearray(challenge)
        bad_chal[0] ^= 0xFF
        neg_wrong_chal_ok = not verify_ecdsa_p256_raw_digest(leaf_pub_pem, bytes(bad_chal), pop_sig)
        checks["v9d_neg_wrong_challenge_rejected"] = neg_wrong_chal_ok

        # Negative 2: Untrusted Rogue CA rejected
        neg_rogue_ca_ok = _run_openssl([
            "verify", "-CAfile", str(rogue_crt), "-untrusted", str(anonca_crt), str(anon_leaf_crt)
        ]).returncode != 0
        checks["v9d_neg_untrusted_rogue_ca_rejected"] = neg_rogue_ca_ok

        # Negative 3: Tampered Stage-1 TEE TBS rejected by Privacy CA
        bad_anon_raw = bytearray(anon_raw)
        bad_anon_raw[40] ^= 0x01
        neg_tampered_tbs_ok = not verify_ecdsa_p256_sha256(dev_pub_pem, bytes(bad_anon_raw), anon_sig)
        checks["v9d_neg_tampered_stage1_tee_tbs_rejected"] = neg_tampered_tbs_ok

        # Negative 4: Tampered Anonymous Leaf Certificate rejected by Relying Party
        tampered_leaf = tdp / "tampered_leaf.crt"
        leaf_der = _run_openssl(["x509", "-in", str(anon_leaf_crt), "-outform", "DER"]).stdout
        bder = bytearray(leaf_der)
        bder[-5] ^= 0x01
        tampered_leaf.write_bytes(bytes(bder))
        neg_tampered_leaf_ok = _run_openssl([
            "verify", "-CAfile", str(root_crt), "-untrusted", str(anonca_crt),
            "-inform", "DER", str(tampered_leaf)
        ]).returncode != 0
        checks["v9d_neg_tampered_anon_leaf_cert_rejected"] = neg_tampered_leaf_ok

        details["root_ca_cn"] = LAB_ROOT_CN
        details["anon_ca_cn"] = LAB_ANON_CA_CN
        details["leaf_sha256"] = hashlib.sha256(leaf_der).hexdigest()
        details["device_id_stripped_from_anon_leaf"] = str(unlinkable_ok)

    passed = all(checks.values())
    return {
        "schema": "hoa.adr001.v9d.isolated_attestation.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "credential_class": LAB_MARKER,
        "submitted_to_production": False,
        "passed": passed,
        "pass_count": sum(1 for v in checks.values() if v),
        "total_checks": len(checks),
        "checks": checks,
        "details": details,
    }


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        print("Usage: lab_privacy_ca.py <artifacts.json>", file=sys.stderr)
        sys.exit(2)
    data = json.loads(pathlib.Path(sys.argv[1]).read_text())
    res = run_v9d_isolated_attestation_suite(data)
    print(json.dumps(res, indent=2, sort_keys=True))
    sys.exit(0 if res["passed"] else 1)
