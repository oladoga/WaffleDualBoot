#!/usr/bin/env python3
"""
ADR-001-V9: Orchestrator, log parser, isolated-lab V9d attestation verifier,
and sanitized evidence writer for the real ARM64 TrustZone (QEMU + TF-A + OP-TEE)
TEE lab.

Acceptance Gate Integrity:
  - TEE_RUNTIME_ACCEPTED: PASS only if ALL real QEMU ARM64 TrustZone V9b checks
    (EL3+S-EL1 boot, CA/TA session, shmem, RNG, SHA-256 FIPS, AES-256-GCM + tamper,
    ECC-P256 + tamper, RSA-2048-PSS + tamper, encrypted persistent storage across
    real cold reboot, non-extractable key across cold reboot, negative error codes,
    NW/SW Secure DRAM isolation, and tampered TA ELF signature rejection) PASS.
  - HARMONY_TEE_COMPAT_ACCEPTED: PARTIAL_COMPAT_PROTOTYPE (PASS for standard 9-func
    GP Client API & custom HUKS-to-OP-TEE S-EL0 backend; NOT_ACCEPTED for commercial
    Huawei encrypted .sec TAs, iTrustee Agent RPC, and dcm_verifier_sdk.so.sec).
  - AUTHORIZED_ATTESTATION_ACCEPTED: LAB_PROTOCOL_VERIFIED_ONLY / NOT_ACCEPTED for
    production Huawei CBG Root CA authorization (no public third-party/developer
    attestation CA accepted by production AppGallery/OUCS exists).
  - APPGALLERY_DOWNLOAD_ACCEPTED: NOT_ACCEPTED (sole acceptance criterion requires
    unmodified official AppGallery downloading & installing a commercial HarmonyOS
    app online; never substituted with mock/local/sideloaded results).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools" / "tee_lab" / "attest"))
from lab_privacy_ca import run_v9d_isolated_attestation_suite  # noqa: E402

CHECK_RE = re.compile(r"^HOA_V9_CHECK name=([A-Za-z0-9_]+) status=(PASS|FAIL) detail=(.*)$")
SUMMARY_RE = re.compile(r"^HOA_V9_SUMMARY phase=([a-z0-9_]+) pass=(\d+) fail=(\d+)$")
ARTIFACT_RE = re.compile(r"^HOA_V9D_ARTIFACT ([a-z0-9_]+)=([0-9a-fA-F]+)$")
RUNNER_RC_RE = re.compile(r"^HOA_V9_RUNNER_RC=(\d+)$")
PERSIST_RE = re.compile(r"^HOA_V9_PERSIST_MOUNT=([A-Z0-9_]+)$")


def parse_nw_log(text: str) -> Dict[str, Any]:
    checks: Dict[str, bool] = {}
    details: Dict[str, str] = {}
    artifacts: Dict[str, str] = {}
    summary: Dict[str, Any] = {}
    runner_rc = None
    persist_mount = None
    tfa_bl1 = False
    tfa_bl2 = False
    tfa_bl31 = False
    optee_driver_bound = False
    dev_tee0_present = False
    psci_smccc = False

    for raw_line in text.splitlines():
        line = raw_line.strip("\r\n")
        if "BL1: v2." in line:
            tfa_bl1 = True
        if "BL2: v2." in line:
            tfa_bl2 = True
        if "BL31: v2." in line:
            tfa_bl31 = True
        if "SMC Calling Convention" in line:
            psci_smccc = True
        if "optee: initialized driver" in line or "optee: revision" in line:
            optee_driver_bound = True
        if "/dev/tee0" in line and "No such file" not in line:
            dev_tee0_present = True

        m = CHECK_RE.match(line)
        if m:
            name, status, det = m.group(1), m.group(2), m.group(3)
            checks[name] = (status == "PASS")
            details[name] = det
            continue
        ms = SUMMARY_RE.match(line)
        if ms:
            summary = {
                "phase": ms.group(1),
                "pass": int(ms.group(2)),
                "fail": int(ms.group(3)),
            }
            continue
        ma = ARTIFACT_RE.match(line)
        if ma:
            artifacts[ma.group(1)] = ma.group(2).lower()
            continue
        mr = RUNNER_RC_RE.match(line)
        if mr:
            runner_rc = int(mr.group(1))
            continue
        mp = PERSIST_RE.match(line)
        if mp:
            persist_mount = mp.group(1)

    return {
        "tfa_bl1": tfa_bl1,
        "tfa_bl2": tfa_bl2,
        "tfa_bl31": tfa_bl31,
        "psci_smccc": psci_smccc,
        "optee_driver_bound": optee_driver_bound,
        "dev_tee0_present": dev_tee0_present,
        "persist_mount": persist_mount,
        "runner_rc": runner_rc,
        "checks": checks,
        "details": details,
        "summary": summary,
        "v9d_artifacts": artifacts,
    }


def parse_sw_log(text: str) -> Dict[str, Any]:
    optee_ver = None
    primary_ok = False
    secondary_ok = False
    ta_created_hits = 0
    ta_sig_verify_fail_hits = 0
    for raw_line in text.splitlines():
        line = raw_line.strip("\r\n")
        if "OP-TEE version:" in line:
            optee_ver = line.split("OP-TEE version:", 1)[1].strip()
        if "Primary CPU switching to normal world boot" in line:
            primary_ok = True
        if "Secondary CPU 1 switching to normal world boot" in line:
            secondary_ok = True
        if "HOA V9 TA created in ARM64 S-EL0" in line:
            ta_created_hits += 1
        if any(k in line for k in (
            "verify_digest", "TEE_ERROR_SECURITY", "signature", "hash",
            "0xffff000f", "shdr_verify", "load_elf", "Bad TA"
        )) and ("E/TC:" in line or "E/LD:" in line):
            ta_sig_verify_fail_hits += 1
    return {
        "optee_version": optee_ver,
        "primary_cpu_handoff": primary_ok,
        "secondary_cpu_handoff": secondary_ok,
        "ta_created_hits": ta_created_hits,
        "ta_sig_verify_fail_hits": ta_sig_verify_fail_hits,
        "bytes": len(text.encode("utf-8", "replace")),
    }


def sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest()


def evaluate_v9_run(out_dir: pathlib.Path) -> Dict[str, Any]:
    logs_dir = out_dir / "logs"
    phases = ("boot1", "boot2", "isolate")
    parsed_nw: Dict[str, Any] = {}
    parsed_sw: Dict[str, Any] = {}
    log_digests: Dict[str, Dict[str, Any]] = {}

    for ph in phases:
        nw_p = logs_dir / f"{ph}_nw_serial0.log"
        sw_p = logs_dir / f"{ph}_sw_serial1.log"
        nw_txt = nw_p.read_text(errors="replace")
        sw_txt = sw_p.read_text(errors="replace")
        parsed_nw[ph] = parse_nw_log(nw_txt)
        parsed_sw[ph] = parse_sw_log(sw_txt)
        log_digests[f"{ph}_nw_serial0.log"] = {"bytes": nw_p.stat().st_size, "sha256": sha256_file(nw_p)}
        log_digests[f"{ph}_sw_serial1.log"] = {"bytes": sw_p.stat().st_size, "sha256": sha256_file(sw_p)}

    # Combine all in-guest V9b / V9c checks
    v9b_checks: Dict[str, bool] = {}
    v9c_checks: Dict[str, bool] = {}
    v9d_guest_checks: Dict[str, bool] = {}

    # Boot chain & Secure World structural checks
    v9b_checks["v9b_tfa_el3_bl1_bl2_bl31_booted_all_3"] = all(
        parsed_nw[p]["tfa_bl1"] and parsed_nw[p]["tfa_bl2"] and parsed_nw[p]["tfa_bl31"]
        for p in phases
    )
    v9b_checks["v9b_optee_sel1_multicore_booted_all_3"] = all(
        bool(parsed_sw[p]["optee_version"]) and parsed_sw[p]["primary_cpu_handoff"]
        and parsed_sw[p]["secondary_cpu_handoff"]
        for p in phases
    )
    v9b_checks["v9b_linux_optee_driver_and_dev_tee0_all_3"] = all(
        parsed_nw[p]["optee_driver_bound"] and parsed_nw[p]["dev_tee0_present"]
        for p in phases
    )
    v9b_checks["v9b_sel0_ta_created_on_boot1_and_boot2"] = (
        parsed_sw["boot1"]["ta_created_hits"] >= 1 and parsed_sw["boot2"]["ta_created_hits"] >= 1
    )

    for ph in phases:
        for k, v in parsed_nw[ph]["checks"].items():
            if k.startswith("v9b_"):
                v9b_checks[k] = v
            elif k.startswith("v9c_"):
                v9c_checks[k] = v
            elif k.startswith("v9d_"):
                v9d_guest_checks[k] = v

    # Run isolated-lab V9d Privacy CA + Relying-Party verification on REAL S-EL0 artifacts
    v9d_artifacts = parsed_nw["boot1"]["v9d_artifacts"]
    required_art_keys = {"dev_pub", "app_pub", "challenge", "pop_sig", "std_attest", "anon_stage1"}
    if required_art_keys.issubset(v9d_artifacts.keys()):
        v9d_ca_result = run_v9d_isolated_attestation_suite(v9d_artifacts)
    else:
        v9d_ca_result = {
            "passed": False,
            "error": f"missing_v9d_artifacts: {sorted(required_art_keys - set(v9d_artifacts.keys()))}",
            "checks": {},
        }

    v9b_passed = (
        len(v9b_checks) >= 18
        and all(v9b_checks.values())
        and all(parsed_nw[p]["runner_rc"] == 0 for p in phases)
    )
    v9c_proto_passed = len(v9c_checks) >= 6 and all(v9c_checks.values())
    v9d_lab_passed = (
        bool(v9d_guest_checks)
        and all(v9d_guest_checks.values())
        and bool(v9d_ca_result.get("passed"))
    )

    prov_path = out_dir / "provenance.json"
    provenance = json.loads(prov_path.read_text()) if prov_path.exists() else {}

    # Four strictly independent acceptance gates per ADR-001-V9 specification
    acceptance_gates = {
        "TEE_RUNTIME_ACCEPTED": "PASS" if v9b_passed else "FAIL",
        "HARMONY_TEE_COMPAT_ACCEPTED": (
            "PARTIAL_GP_AND_HUKS_PROTOTYPE_PASS_COMMERCIAL_SEC_TA_BLOCKED"
            if v9c_proto_passed else "FAIL"
        ),
        "AUTHORIZED_ATTESTATION_ACCEPTED": (
            "NOT_ACCEPTED_NO_OFFICIAL_THIRD_PARTY_HUAWEI_PROD_CA_LAB_PROTOCOL_VERIFIED"
            if v9d_lab_passed else "FAIL"
        ),
        "APPGALLERY_DOWNLOAD_ACCEPTED": "NOT_ACCEPTED",
    }

    return {
        "schema": "hoa.adr001.v9.result.v1",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "architecture": "QEMU_ARM64_VIRT_SECURE_ON + TF-A_v2.10.0_EL3 + OP-TEE_4.4.0_SEL1_SEL0 + Linux_6.1_CONFIG_OPTEE",
        "commercial_firmware_mounted": False,
        "production_attestation_submitted": False,
        "acceptance_gates": acceptance_gates,
        "provenance": provenance,
        "log_digests": log_digests,
        "v9b_runtime": {
            "passed": v9b_passed,
            "pass_count": sum(1 for v in v9b_checks.values() if v),
            "total_checks": len(v9b_checks),
            "checks": v9b_checks,
            "sw_uart": parsed_sw,
            "phase_runner_rc": {p: parsed_nw[p]["runner_rc"] for p in phases},
        },
        "v9c_harmony_compat": {
            "prototype_passed": v9c_proto_passed,
            "pass_count": sum(1 for v in v9c_checks.values() if v),
            "total_checks": len(v9c_checks),
            "checks": v9c_checks,
            "commercial_sec_ta_loadable": False,
            "itrustee_agent_rpc_compatible": False,
            "dcm_verifier_ta_loadable": False,
        },
        "v9d_isolated_attestation": {
            "lab_protocol_passed": v9d_lab_passed,
            "guest_checks": v9d_guest_checks,
            "privacy_ca_result": v9d_ca_result,
        },
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V9 real ARM64 TrustZone TEE lab runner & evaluator")
    ap.add_argument("cmd", choices=("build-and-run", "evaluate"))
    ap.add_argument("--out-dir", default=str(pathlib.Path.home() / "harmony-firmware" / "hoa-adr001-v9-tee"))
    ap.add_argument("--artifact-out", default=str(REPO_ROOT / "artifacts" / "adr001-v9" / "result.json"))
    args = ap.parse_args(argv)

    out_dir = pathlib.Path(args.out_dir).expanduser().resolve()
    if args.cmd == "build-and-run":
        script = REPO_ROOT / "tools" / "tee_lab" / "build_and_run_v9.sh"
        subprocess.run([str(script), str(out_dir)], check=True)

    res = evaluate_v9_run(out_dir)
    art_p = pathlib.Path(args.artifact_out)
    art_p.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(res, indent=2, sort_keys=True) + "\n"
    # Sanitization guard before writing into repo artifacts
    for forbidden in ("/Users/", "u:r:", "u:object_r:", "hoa.seed="):
        if forbidden in rendered:
            raise RuntimeError(f"Sanitization violation detected in V9 artifact: {forbidden}")
    art_p.write_text(rendered)
    print(f"[v9] Wrote sanitized evidence: {art_p}")
    print(json.dumps({
        "acceptance_gates": res["acceptance_gates"],
        "v9b": f"{res['v9b_runtime']['pass_count']}/{res['v9b_runtime']['total_checks']}",
        "v9c": f"{res['v9c_harmony_compat']['pass_count']}/{res['v9c_harmony_compat']['total_checks']}",
        "v9d_lab": f"{res['v9d_isolated_attestation']['privacy_ca_result'].get('pass_count')}/"
                   f"{res['v9d_isolated_attestation']['privacy_ca_result'].get('total_checks')}",
    }, indent=2))
    return 0 if (
        res["v9b_runtime"]["passed"]
        and res["v9c_harmony_compat"]["prototype_passed"]
        and res["v9d_isolated_attestation"]["lab_protocol_passed"]
    ) else 1


if __name__ == "__main__":
    raise SystemExit(main())
