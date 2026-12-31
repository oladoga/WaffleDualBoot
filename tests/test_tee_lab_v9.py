"""Unit tests for ADR-001-V9 ARM64 TrustZone TEE lab parser, V9d Privacy CA, and gate honesty."""
from __future__ import annotations

import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools" / "tee_lab"))
sys.path.insert(0, str(REPO_ROOT / "tools" / "tee_lab" / "attest"))

import lab_privacy_ca  # noqa: E402
import v9  # noqa: E402


class TestTeeLabV9(unittest.TestCase):
    def test_parse_nw_and_sw_logs(self):
        nw = "\n".join([
            "NOTICE:  BL1: v2.10.0",
            "NOTICE:  BL2: v2.10.0",
            "NOTICE:  BL31: v2.10.0",
            "[ 0.000000] psci: SMC Calling Convention v1.4",
            "[ 2.410000] optee: initialized driver",
            "crw-rw---- 1 0 0 247, 0 /dev/tee0",
            "HOA_V9_PERSIST_MOUNT=OK",
            "HOA_V9_CHECK name=v9b_teec_init_context status=PASS detail=optee_context_ok",
            "HOA_V9_CHECK name=v9c_ohos_huks_optee_init status=PASS detail=huks_to_sel0_ready",
            "HOA_V9D_ARTIFACT challenge=" + "aa" * 32,
            "HOA_V9_SUMMARY phase=boot1 pass=2 fail=0",
            "HOA_V9_RUNNER_RC=0",
        ])
        p = v9.parse_nw_log(nw)
        self.assertTrue(p["tfa_bl1"] and p["tfa_bl2"] and p["tfa_bl31"])
        self.assertTrue(p["optee_driver_bound"] and p["dev_tee0_present"])
        self.assertEqual(p["runner_rc"], 0)
        self.assertEqual(p["persist_mount"], "OK")
        self.assertTrue(p["checks"]["v9b_teec_init_context"])
        self.assertEqual(p["v9d_artifacts"]["challenge"], "aa" * 32)

        sw = "\n".join([
            "I/TC: OP-TEE version: 4.4.0 #1 aarch64",
            "I/TC: Primary CPU switching to normal world boot",
            "I/TC: Secondary CPU 1 switching to normal world boot",
            "I/TA: HOA V9 TA created in ARM64 S-EL0",
            "E/TC:? 0 shdr_verify_signature:123 signature failed",
        ])
        s = v9.parse_sw_log(sw)
        self.assertIn("4.4.0", s["optee_version"])
        self.assertTrue(s["primary_cpu_handoff"] and s["secondary_cpu_handoff"])
        self.assertEqual(s["ta_created_hits"], 1)
        self.assertEqual(s["ta_sig_verify_fail_hits"], 1)

    def test_v9d_isolated_privacy_ca_roundtrip_and_negatives(self):
        """Synthesize valid ECDSA P-256 TEE-format assertions with OpenSSL to unit-test V9d CA."""
        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            dev_k = tdp / "dev.key"
            app_k = tdp / "app.key"
            for kp in (dev_k, app_k):
                subprocess.run(
                    ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(kp)],
                    check=True, capture_output=True,
                )

            def extract_xy(kp: pathlib.Path) -> bytes:
                der = subprocess.check_output(
                    ["openssl", "ec", "-in", str(kp), "-pubout", "-outform", "DER"],
                    stderr=subprocess.DEVNULL,
                )
                # SPKI for prime256v1 uncompressed point ends with 0x04 || X(32B) || Y(32B)
                self.assertEqual(der[-65], 0x04)
                return der[-64:]

            def der_to_raw_rs(der: bytes) -> bytes:
                self.assertEqual(der[0], 0x30)
                idx = 2
                if der[1] & 0x80:
                    idx += der[1] & 0x7F
                self.assertEqual(der[idx], 0x02)
                rl = der[idx + 1]
                r = der[idx + 2 : idx + 2 + rl].lstrip(b"\x00").rjust(32, b"\x00")
                idx += 2 + rl
                self.assertEqual(der[idx], 0x02)
                sl = der[idx + 1]
                s = der[idx + 2 : idx + 2 + sl].lstrip(b"\x00").rjust(32, b"\x00")
                return r + s

            def sign_sha256(kp: pathlib.Path, data: bytes) -> bytes:
                df = tdp / "m.bin"
                sf = tdp / "s.der"
                df.write_bytes(data)
                subprocess.run(
                    ["openssl", "dgst", "-sha256", "-sign", str(kp), "-out", str(sf), str(df)],
                    check=True, capture_output=True,
                )
                return der_to_raw_rs(sf.read_bytes())

            def sign_raw_dig(kp: pathlib.Path, dig32: bytes) -> bytes:
                df = tdp / "d.bin"
                sf = tdp / "sd.der"
                df.write_bytes(dig32)
                subprocess.run(
                    ["openssl", "pkeyutl", "-sign", "-inkey", str(kp), "-in", str(df), "-out", str(sf)],
                    check=True, capture_output=True,
                )
                return der_to_raw_rs(sf.read_bytes())

            dev_xy = extract_xy(dev_k)
            app_xy = extract_xy(app_k)
            challenge = bytes(range(32))

            def make_tbs(mode: int) -> bytes:
                return struct.pack(
                    lab_privacy_ca.TBS_FMT,
                    b"HOALABAT", 1, mode, 2, 0x00000018, 0, 0,
                    challenge, app_xy[:32], app_xy[32:],
                    b"lab.hoa.unit.app".ljust(64, b"\x00"),
                    b"HOA_UNIT_DEV_ID_001".ljust(64, b"\x00"),
                    lab_privacy_ca.LAB_MARKER.encode("ascii").ljust(48, b"\x00"),
                )

            std_tbs = make_tbs(0)
            anon_tbs = make_tbs(1)
            artifacts = {
                "dev_pub": dev_xy.hex(),
                "app_pub": app_xy.hex(),
                "challenge": challenge.hex(),
                "pop_sig": sign_raw_dig(app_k, challenge).hex(),
                "std_attest": (std_tbs + sign_sha256(dev_k, std_tbs)).hex(),
                "anon_stage1": (anon_tbs + sign_sha256(dev_k, anon_tbs)).hex(),
            }
            res = lab_privacy_ca.run_v9d_isolated_attestation_suite(artifacts)
            self.assertTrue(res["passed"], res)
            self.assertEqual(res["pass_count"], 8)
            self.assertEqual(res["total_checks"], 8)
            self.assertFalse(res["submitted_to_production"])
            self.assertEqual(res["evidence_scope"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")

    def test_v9_acceptance_gate_honesty(self):
        """AppGallery download gate MUST stay NOT_ACCEPTED even when V9b/V9c/V9d lab pass."""
        res_path = REPO_ROOT / "artifacts" / "adr001-v9" / "result.json"
        if res_path.exists():
            import json
            d = json.loads(res_path.read_text())
            self.assertEqual(d["evidence_scope"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
            self.assertEqual(d["acceptance_gates"]["APPGALLERY_DOWNLOAD_ACCEPTED"], "NOT_ACCEPTED")
            self.assertFalse(d["commercial_firmware_mounted"])
            self.assertFalse(d["production_attestation_submitted"])


if __name__ == "__main__":
    unittest.main()
