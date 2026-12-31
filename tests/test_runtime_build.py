#!/usr/bin/env python3
"""T10 acceptance tests: launcher build, policy audit, offline CLI (0 ADB)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from runtime import payload as payload_mod  # noqa: E402
from runtime import policy  # noqa: E402
from supervisor import cli, evidence  # noqa: E402
from supervisor.state_machine import (  # noqa: E402
    CleanupReport,
    RunOptions,
    Supervisor,
    build_gate,
)

LAUNCHER = ROOT / "launcher" / "launcher.c"
WATCHDOG = ROOT / "runtime" / "watchdog.c"
GUARD = ROOT / "runtime" / "guard.c"
GUARD_HEADER = ROOT / "runtime" / "guard.h"
GUARD_TEST = ROOT / "runtime" / "guard_native_test.c"
PIPELINE = ROOT / "isolation" / "pipeline.h"
CONFIG = ROOT / "runtime" / "runtime.json"
SMOKE = ROOT / "artifacts" / "smoke" / "smoke_init"
BUILD = ROOT / "launcher" / "build_launcher.py"
ARTIFACT = ROOT / "artifacts" / "runtime" / "hoa-launcher"
MANIFEST = ROOT / "artifacts" / "runtime" / "hoa-launcher.json"
LICENSES = ROOT / "artifacts" / "runtime" / "licenses.json"

DEVICE = "dev-A"
NOW = 1000.0


def invoke(argv: list[str]) -> tuple[int, dict]:
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        code = cli.main(argv)
    return code, json.loads(stream.getvalue())


def valid_gate(
    run_id: str,
    *,
    decision: str = "READY_FOR_P1",
    admission: dict | None = None,
    issued_at_s: float = 900.0,
    expires_at_s: float = 2000.0,
    **over,
) -> dict:
    config = cli.load_config(CONFIG)
    binding = cli.simulated_binding(config, run_id, DEVICE)
    binding.pop("policy_sha256")
    if decision == "READY_FOR_P1" and admission is None:
        admission = {"scope": "offline-dry-run"}
    gate = build_gate(
        **binding,
        policy=config,
        issued_at_s=issued_at_s,
        expires_at_s=expires_at_s,
        decision=decision,
        admission=admission,
    )
    gate.update(over)
    return gate


class BuildTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proc = subprocess.run(
            [sys.executable, str(BUILD)],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        cls.manifest = (
            json.loads(MANIFEST.read_text()) if MANIFEST.is_file() else {}
        )

    def test_build_script_exits_zero(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)
        self.assertIn("built", self.proc.stdout)

    def test_binary_is_static_elf64_aarch64(self):
        import hashlib

        self.assertTrue(ARTIFACT.is_file())
        elf = self.manifest["elf"]
        self.assertEqual(elf["class"], "ELF64")
        self.assertEqual(elf["machine"], "AArch64")
        self.assertEqual(elf["type"], "EXEC")
        self.assertFalse(elf["has_pt_interp"])
        self.assertEqual(elf["needed"], [])
        self.assertEqual(elf["rwe_load_segments"], 0)
        digest = hashlib.sha256(ARTIFACT.read_bytes()).hexdigest()
        self.assertEqual(digest, self.manifest["binary"]["sha256"])
        self.assertEqual(ARTIFACT.read_bytes()[:4], b"\x7fELF")
        self.assertEqual(self.manifest["execution_status"], "BUILD_ONLY")
        self.assertEqual(self.manifest["adb_calls"], 0)

    def test_license_inventory_recorded(self):
        payload = json.loads(LICENSES.read_text())
        names = {item["name"] for item in payload["components"]}
        self.assertIn("HarmonyOnAndroid launcher and watchdog", names)
        licenses = {item["license"] for item in payload["components"]}
        self.assertIn("Apache-2.0", licenses)
        self.assertTrue(all(item["license"] for item in payload["components"]))

    def test_pipeline_header_order(self):
        header = PIPELINE.read_text()
        self.assertEqual(policy._parse_pipeline_stages(header), policy.STAGE_ORDER)

    def test_manifest_records_guard_sources(self):
        paths = {item["path"] for item in self.manifest["sources"]}
        self.assertEqual(
            paths,
            {
                "launcher/launcher.c",
                "runtime/guard.c",
                "runtime/sha256.c",
                "runtime/watchdog.c",
            },
        )
        digests = {item["path"]: item["sha256"] for item in self.manifest["sources"]}
        self.assertEqual(
            digests["runtime/guard.c"],
            hashlib.sha256(GUARD.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            digests["runtime/sha256.c"],
            hashlib.sha256((ROOT / "runtime" / "sha256.c").read_bytes()).hexdigest(),
        )
        header_paths = {item["path"] for item in self.manifest["headers"]}
        self.assertIn("runtime/sha256.h", header_paths)


class NativeGuardTest(unittest.TestCase):
    """Compile and run the pure guard logic with the host compiler.

    This is an executable behaviour test, not a source-string audit: the same
    guard.c is compiled into the ARM64 launcher by the NDK build.
    """

    @classmethod
    def setUpClass(cls):
        import os
        import shutil

        cls.out_dir = ROOT / "artifacts" / "runtime"
        cls.out_dir.mkdir(parents=True, exist_ok=True)
        cls.binary = cls.out_dir / "guard-native-test"
        cc = shutil.which(os.environ.get("CC", "cc"))
        if cc is None:
            raise unittest.SkipTest("host C compiler not available")
        cls.compile_proc = subprocess.run(
            [
                cc,
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                str(ROOT / "runtime"),
                str(ROOT / "runtime" / "guard.c"),
                str(ROOT / "runtime" / "sha256.c"),
                str(ROOT / "runtime" / "guard_native_test.c"),
                "-o",
                str(cls.binary),
            ],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )

    def test_native_guard_compiles_clean(self):
        self.assertEqual(
            self.compile_proc.returncode, 0, self.compile_proc.stderr
        )
        self.assertTrue(self.binary.is_file())

    def test_native_guard_behaviour(self):
        self.assertEqual(
            self.compile_proc.returncode, 0, self.compile_proc.stderr
        )
        proc = subprocess.run(
            [str(self.binary)],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("NATIVE_GUARD_OK", proc.stdout)
        self.assertNotIn("NATIVE_GUARD_FAIL", proc.stderr)

        if SMOKE.is_file():
            real = subprocess.run(
                [str(self.binary), str(SMOKE)],
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(real.returncode, 0, real.stderr)
            self.assertIn("NATIVE_GUARD_OK", real.stdout)
            self.assertNotIn("NATIVE_GUARD_FAIL", real.stderr)


class SourceAuditTest(unittest.TestCase):
    def texts(self):
        return {
            "launcher": LAUNCHER.read_text(),
            "watchdog": WATCHDOG.read_text(),
            "pipeline_header": PIPELINE.read_text(),
        }

    def test_shipped_sources_pass_audit(self):
        self.assertEqual(policy.audit_launcher(**self.texts()), [])

    def test_no_ld_preload_and_no_chroot_fallback(self):
        code = policy._strip_comments(self.texts()["launcher"])
        self.assertNotIn("LD_PRELOAD", code)
        self.assertNotIn("chroot(", code)

    def test_all_namespaces_are_requested(self):
        code = policy._strip_comments(self.texts()["launcher"])
        for flag in (
            "CLONE_NEWPID",
            "CLONE_NEWNS",
            "CLONE_NEWIPC",
            "CLONE_NEWNET",
            "CLONE_NEWUTS",
        ):
            self.assertIn(flag, code)

    def test_first_byte_protections_precede_clone(self):
        code = policy._strip_comments(self.texts()["launcher"])
        gate = code.index("HOA_STAGE_gate")
        limits = code.index("verify_cgroup(cgroup, run_id, getpid(), &limits)")
        watchdog = code.index("hoa_watchdog_main(cgroup, run_id, timeout")
        armed = code.index("HOA_WATCHDOG_READY_TOKEN")
        clone = code.index("syscall(SYS_clone")
        self.assertLess(gate, limits)
        self.assertLess(limits, watchdog)
        self.assertLess(watchdog, armed)
        self.assertLess(armed, clone)

    def test_watchdog_kills_by_cgroup_member_pid(self):
        code = policy._strip_comments(self.texts()["watchdog"])
        self.assertIn("cgroup.procs", code)
        for banned in ("pkill", "killall", "pgrep", "pidof", "system("):
            self.assertNotIn(banned, code)

    def test_watchdog_reclaims_only_recorded_identities(self):
        # R06: the watchdog lives in the same accounting cgroup, so a flat
        # "kill every PID in cgroup.procs" loop would kill itself.  It records
        # pid+starttime, spares itself and the launcher, and only signals
        # targets whose starttime still matches (PID reuse is never killed).
        code = policy._strip_comments(self.texts()["watchdog"])
        self.assertIn("hoa_kill_role", code)
        self.assertIn("start_time_ticks", code)
        self.assertIn("HOA_KILL_SPARED", code)
        self.assertIn("is_target", code)

    def test_tmpfs_flags_are_vfs_flags_not_data_options(self):
        # Lab finding: nosuid/nodev/noexec inside the data string make
        # mount(2) fail with EINVAL; noexec would also block the payload exec.
        code = policy._strip_comments(self.texts()["launcher"])
        self.assertIn("MS_NOSUID | MS_NODEV", code)
        self.assertNotIn("nosuid", code)
        self.assertNotIn("nodev,", code)
        self.assertNotIn("noexec", code)

    def test_new_root_is_traversable_by_the_dropped_uid(self):
        # Lab finding: a 0700 root cannot be traversed after setuid(65534),
        # which turns the final execve into EACCES.
        code = policy._strip_comments(self.texts()["launcher"])
        self.assertIn('mkdir("/mnt/hoa", 0755)', code)

    def test_single_process_seccomp_allowlist(self):
        header = self.texts()["pipeline_header"]
        allowed = policy._parse_allowed(header)
        self.assertIn("execve", allowed)
        for forbidden in ("clone", "clone3", "fork", "vfork", "mount", "reboot"):
            self.assertNotIn(forbidden, allowed)

    def test_launcher_installs_default_deny_and_no_new_privs(self):
        code = policy._strip_comments(self.texts()["launcher"])
        self.assertIn("SECCOMP_RET_KILL_PROCESS", code)
        self.assertIn("PR_SET_NO_NEW_PRIVS", code)
        self.assertLess(code.index("install_seccomp()"), code.index('execve("/payload"'))

    def test_missing_pid_namespace_source_is_rejected(self):
        texts = self.texts()
        texts["launcher"] = texts["launcher"].replace("CLONE_NEWPID", "0")
        self.assertIn(policy.R_NO_PID_NS, policy.audit_launcher(**texts))

    def test_missing_watchdog_source_is_rejected(self):
        texts = self.texts()
        texts["watchdog"] = "int x;\n"
        self.assertIn(policy.R_NO_WATCHDOG, policy.audit_launcher(**texts))

    def test_name_based_kill_source_is_rejected(self):
        texts = self.texts()
        texts["watchdog"] = texts["watchdog"] + "\nint pkill(int);\n"
        self.assertIn(
            policy.R_WATCHDOG_NAME_KILL, policy.audit_launcher(**texts)
        )

    def test_selfcheck_must_exit_before_the_only_execve(self):
        texts = self.texts()
        texts["launcher"] = texts["launcher"].replace(
            "HOA_SELFCHECK_OK", "HOA_SELFCHECK_MARKER_REMOVED"
        )
        self.assertIn(policy.R_SELFCHECK_EXEC, policy.audit_launcher(**texts))

    def test_payload_copy_before_payload_stage_is_rejected(self):
        texts = self.texts()
        texts["launcher"] = texts["launcher"].replace(
            "stage_advance(&cursor, HOA_STAGE_payload)",
            "copy_payload(payload, HOA_PAYLOAD_COPY, payload_size, payload_sha256);\n"
            "\tif (stage_advance(&cursor, HOA_STAGE_payload)",
            1,
        )
        self.assertIn(policy.R_PAYLOAD_ORDER, policy.audit_launcher(**texts))

    def test_payload_hash_binding_is_required(self):
        texts = self.texts()
        texts["launcher"] = texts["launcher"].replace(
            "hoa_sha256_final(&hash, actual);", ""
        )
        self.assertIn(
            policy.R_PAYLOAD_BINDING, policy.audit_launcher(**texts)
        )


class ConfigAuditTest(unittest.TestCase):
    def config(self) -> dict:
        return json.loads(CONFIG.read_text())

    def test_shipped_config_passes(self):
        self.assertEqual(policy.audit_config(self.config()), [])

    def test_missing_pid_namespace_rejected(self):
        cfg = self.config()
        cfg["namespaces"]["pid"] = False
        self.assertIn(policy.R_NO_PID_NS, policy.audit_config(cfg))

    def test_missing_hard_limit_rejected(self):
        cfg = self.config()
        cfg["limits"]["scheme"] = "tmpfs_size"
        self.assertIn(policy.R_NO_HARD_LIMIT, policy.audit_config(cfg))

    def test_v1_without_memsw_rejected(self):
        cfg = self.config()
        cfg["limits"].pop("memsw_bytes")
        self.assertIn(policy.R_NO_HARD_LIMIT, policy.audit_config(cfg))

    def test_unverified_readback_rejected(self):
        cfg = self.config()
        cfg["limits"]["readback_verified"] = False
        self.assertIn(policy.R_LIMIT_READBACK, policy.audit_config(cfg))

    def test_missing_watchdog_rejected(self):
        cfg = self.config()
        cfg["watchdog"]["independent_process"] = False
        self.assertIn(policy.R_NO_WATCHDOG, policy.audit_config(cfg))
        cfg = self.config()
        cfg["watchdog"]["timeout_seconds"] = 0
        self.assertIn(policy.R_NO_WATCHDOG, policy.audit_config(cfg))

    def test_watchdog_must_arm_before_clone(self):
        cfg = self.config()
        cfg["watchdog"]["armed_before_clone"] = False
        self.assertIn(policy.R_NO_WATCHDOG, policy.audit_config(cfg))

    def test_reordered_first_byte_rejected(self):
        cfg = self.config()
        cfg["first_byte_order"] = ["limits", "gate"] + list(
            policy.FIRST_BYTE_ORDER[2:]
        )
        self.assertIn(policy.R_FIRST_BYTE_ORDER, policy.audit_config(cfg))

    def test_process_creation_rejected(self):
        cfg = self.config()
        cfg["single_process"]["forbids_process_creation"] = False
        self.assertIn(policy.R_MULTI_PROCESS, policy.audit_config(cfg))
        cfg = self.config()
        cfg["single_process"]["allowlist"].append("clone")
        self.assertIn(policy.R_FORBIDDEN_SYSCALL, policy.audit_config(cfg))

    def test_no_new_privs_required(self):
        cfg = self.config()
        cfg["single_process"]["no_new_privs"] = False
        self.assertIn(policy.R_NO_NEW_PRIVS, policy.audit_config(cfg))

    def test_payload_limit_enforced(self):
        cfg = self.config()
        cfg["payload"]["max_bytes"] = policy.MAX_PAYLOAD_BYTES + 1
        self.assertIn(policy.R_PAYLOAD, policy.audit_config(cfg))
        cfg = self.config()
        cfg["payload"]["max_bytes"] = cfg["rootfs"]["bytes"]
        self.assertIn(policy.R_PAYLOAD, policy.audit_config(cfg))

    def test_rootfs_limit_enforced(self):
        cfg = self.config()
        cfg["rootfs"]["bytes"] = policy.ROOTFS_MAX_BYTES + 1
        self.assertIn(policy.R_ROOTFS, policy.audit_config(cfg))

    def test_watchdog_deadline_is_capped_at_30s(self):
        cfg = self.config()
        cfg["watchdog"]["timeout_seconds"] = policy.WATCHDOG_MAX_SECONDS + 1
        self.assertIn(policy.R_WATCHDOG_TIMEOUT, policy.audit_config(cfg))

    def test_two_gib_budget_enforced(self):
        cfg = self.config()
        cfg["budget"]["hard_limit_bytes"] = policy.HARD_BUDGET_BYTES + 1
        self.assertIn(policy.R_BUDGET, policy.audit_config(cfg))

    def test_payload_binding_must_match_t06(self):
        cfg = self.config()
        cfg["payload"]["sha256"] = "0" * 64
        self.assertIn(policy.R_PAYLOAD_BINDING, policy.audit_config(cfg))

        cfg = self.config()
        cfg["payload"]["bytes"] = 1
        self.assertIn(policy.R_PAYLOAD_BINDING, policy.audit_config(cfg))

        cfg = self.config()
        cfg["payload"]["binding"] = "T05"
        self.assertIn(policy.R_PAYLOAD_BINDING, policy.audit_config(cfg))


class PayloadBindingTest(unittest.TestCase):
    """R07: the T06 smoke ELF is pinned and every variant is refused."""

    def setUp(self):
        self.data = bytearray(SMOKE.read_bytes())

    def phdr(self, p_type: int) -> int:
        phoff = struct.unpack_from("<Q", self.data, 32)[0]
        phnum = struct.unpack_from("<H", self.data, 56)[0]
        entsize = struct.unpack_from("<H", self.data, 54)[0]
        for index in range(phnum):
            offset = phoff + index * entsize
            if struct.unpack_from("<I", self.data, offset)[0] == p_type:
                return offset
        self.fail(f"program header {p_type} not found")

    def assert_payload_code(self, code: str) -> None:
        with self.assertRaises(payload_mod.PayloadError) as caught:
            payload_mod.inspect_static_elf64_aarch64(bytes(self.data))
        self.assertEqual(caught.exception.code, code)

    def test_t06_payload_is_the_pinned_static_aarch64_elf(self):
        self.assertEqual(len(self.data), payload_mod.T06_BYTES)
        self.assertEqual(
            hashlib.sha256(self.data).hexdigest(), payload_mod.T06_SHA256
        )
        info = payload_mod.inspect_static_elf64_aarch64(bytes(self.data))
        self.assertEqual(info["machine"], "AArch64")
        self.assertEqual(info["type"], "EXEC")
        self.assertEqual(info["elf_class"], "ELF64")
        self.assertGreaterEqual(info["load_segments"], 1)

    def test_wrong_machine_is_rejected(self):
        struct.pack_into("<H", self.data, 18, 62)  # EM_X86_64
        self.assert_payload_code("PAYLOAD_WRONG_MACHINE")

    def test_et_dyn_is_rejected(self):
        struct.pack_into("<H", self.data, 16, 3)
        self.assert_payload_code("PAYLOAD_NOT_STATIC_ELF")

    def test_dynamic_segment_and_interpreter_are_rejected(self):
        offset = self.phdr(0x6474E551)  # GNU_STACK
        struct.pack_into("<I", self.data, offset, 2)  # PT_DYNAMIC
        self.assert_payload_code("PAYLOAD_DYNAMIC")

        self.data = bytearray(SMOKE.read_bytes())
        offset = self.phdr(0x6474E551)
        struct.pack_into("<I", self.data, offset, 3)  # PT_INTERP
        self.assert_payload_code("PAYLOAD_DYNAMIC")

    def test_writable_executable_load_is_rejected(self):
        struct.pack_into("<I", self.data, self.phdr(payload_mod.PT_LOAD) + 4, 7)
        self.assert_payload_code("PAYLOAD_UNSAFE_SEGMENT")

    def test_unknown_expected_hash_is_rejected_before_the_file(self):
        with self.assertRaises(payload_mod.PayloadError) as caught:
            payload_mod.verify_smoke_payload(
                Path("/definitely/not/a/payload"),
                expected_sha256="0" * 64,
                expected_bytes=payload_mod.T06_BYTES,
                max_bytes=policy.MAX_PAYLOAD_BYTES,
            )
        self.assertEqual(caught.exception.code, "PAYLOAD_UNKNOWN_HASH")

    def test_same_length_one_byte_tamper_is_a_hash_mismatch(self):
        self.data[1234] ^= 0xFF
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "smoke_init"
            path.write_bytes(self.data)
            self.assertEqual(path.stat().st_size, payload_mod.T06_BYTES)
            with self.assertRaises(payload_mod.PayloadError) as caught:
                payload_mod.verify_smoke_payload(
                    path,
                    expected_sha256=payload_mod.T06_SHA256,
                    expected_bytes=payload_mod.T06_BYTES,
                    max_bytes=policy.MAX_PAYLOAD_BYTES,
                )
        self.assertEqual(caught.exception.code, "PAYLOAD_HASH_MISMATCH")


class CliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.evidence = self.tmp / "evidence"

    def tearDown(self):
        self._tmp.cleanup()

    def write_gate(self, gate: dict | None, name: str = "gate.json") -> str:
        path = self.tmp / name
        path.write_text(json.dumps(gate) if gate is not None else "{bad json")
        return str(path)

    def start(self, run_id: str, gate_path: str | None = None, *extra: str):
        argv = [
            "start",
            "--device-id",
            DEVICE,
            "--run-id",
            run_id,
            "--evidence-dir",
            str(self.evidence),
            "--now-s",
            str(NOW),
            *extra,
        ]
        if gate_path:
            argv.extend(["--gate-file", gate_path])
        return invoke(argv)

    def assert_evidence(self, run_id: str):
        summary = evidence.validate_evidence_dir(self.evidence / run_id)
        self.assertTrue(summary["ok"])
        return summary

    def test_default_is_dry_run_and_real_transport_refused(self):
        gate = self.write_gate(valid_gate("dry"))
        code, out = self.start("dry", gate)
        self.assertEqual(code, 0)
        self.assertTrue(out["dry_run"])
        self.assertEqual(out["adb_calls"], 0)

        real_gate = self.write_gate(valid_gate("real"), "real.json")
        code, out = self.start("real", real_gate, "--no-dry-run")
        self.assertEqual(code, cli.EXIT_REFUSED_TRANSPORT)
        self.assertEqual(out["verdict"], cli.R_REAL_TRANSPORT)
        self.assertFalse(self.evidence.joinpath("real").exists())

    def test_invalid_gates_block_with_zero_transport(self):
        cases = [
            ("missing", None, "GATE_MALFORMED"),
            (
                "t02",
                self.write_gate(
                    {
                        "source": "T02",
                        "decision": "STATIC_PASS",
                        "device_id": DEVICE,
                        "expires_at_s": 2000.0,
                    },
                    "t02.json",
                ),
                "GATE_SCHEMA_MISMATCH",
            ),
            (
                "wrong-device",
                self.write_gate(valid_gate("wrong-device", device_id="other"), "dev.json"),
                "GATE_DEVICE_MISMATCH",
            ),
            (
                "expired",
                self.write_gate(valid_gate("expired", expires_at_s=NOW), "exp.json"),
                "GATE_EXPIRED",
            ),
            (
                "blocked",
                self.write_gate(valid_gate("blocked", decision="BLOCKED"), "blocked.json"),
                "GATE_NOT_READY",
            ),
        ]
        for run_id, gate_path, expected in cases:
            code, out = self.start(run_id, gate_path)
            self.assertEqual(code, cli.EXIT_BLOCKED, run_id)
            self.assertEqual(out["status"], "BLOCKED", run_id)
            self.assertIn(expected, out["reasons"], run_id)
            self.assertEqual(out["transport_calls"], [], run_id)
            self.assert_evidence(run_id)

    def test_valid_gate_passes_with_nine_file_evidence(self):
        gate = self.write_gate(valid_gate("pass"))
        code, out = self.start("pass", gate)
        self.assertEqual(code, 0, out)
        self.assertEqual(out["status"], "PASS")
        self.assertEqual(out["verdict"], "GUEST_EXIT_0")
        self.assertEqual(
            out["transport_calls"],
            ["prepare", "run", "stop", "verify_cleanup"],
        )
        self.assertEqual(
            sorted(p.name for p in (self.evidence / "pass").iterdir()),
            sorted(evidence.EVIDENCE_FILES),
        )
        summary = self.assert_evidence("pass")
        self.assertTrue(summary["cleanup_clean"])

    def test_timeout_fault_still_stops_and_cleans(self):
        gate = self.write_gate(valid_gate("timeout"))
        code, out = self.start("timeout", gate, "--fault", "timeout")
        self.assertEqual(code, cli.EXIT_FAILED)
        self.assertEqual(out["verdict"], "TIMED_OUT")
        self.assertEqual(out["transport_calls"][-2:], ["stop", "verify_cleanup"])
        self.assert_evidence("timeout")

    def test_stream_lost_is_never_a_pass(self):
        gate = self.write_gate(valid_gate("lost"))
        code, out = self.start("lost", gate, "--fault", "stream-lost")
        self.assertEqual(code, cli.EXIT_FAILED)
        self.assertEqual(out["verdict"], "TRANSPORT_LOST")
        self.assertEqual(out["status"], "FAILED")
        self.assert_evidence("lost")

    def test_prepare_error_skips_run(self):
        gate = self.write_gate(valid_gate("prep-err"))
        code, out = self.start("prep-err", gate, "--fault", "prepare-error")
        self.assertEqual(code, cli.EXIT_FAILED)
        self.assertEqual(out["verdict"], "STAGE_EXCEPTION")
        self.assertNotIn("run", out["transport_calls"])
        self.assert_evidence("prep-err")

    def test_r3_abort_kills_and_records_reason(self):
        gate = self.write_gate(valid_gate("r3"))
        code, out = self.start("r3", gate, "--fault", "r3-abort")
        self.assertEqual(code, cli.EXIT_FAILED)
        self.assertEqual(out["r3_action"], "ABORT")
        self.assertIn("REJECT_MEM_AVAILABLE_LOW", out["r3_reasons"])
        self.assertEqual(out["verdict"], "SIGNALED")
        self.assert_evidence("r3")

    def test_t17_selfcheck_marker_is_recorded(self):
        gate = self.write_gate(valid_gate("selfcheck"))
        code, out = self.start("selfcheck", gate, "--mode", "selfcheck")
        self.assertEqual(code, 0)
        self.assertEqual(out["run_mode"], "selfcheck")
        self.assertNotIn("t07_bootstrap", out)
        self.assertNotIn("payload_binding", out)
        stdout = (self.evidence / "selfcheck" / "stdout.log").read_text()
        stderr = (self.evidence / "selfcheck" / "stderr.log").read_text()
        self.assertIn("HOA_SELFCHECK_OK pid=1", stdout)
        self.assertEqual(stderr, "")

    def test_t18_smoke_marker_is_recorded(self):
        gate = self.write_gate(valid_gate("smoke"))
        code, out = self.start("smoke", gate, "--mode", "smoke")
        self.assertEqual(code, 0, out)
        stdout = (self.evidence / "smoke" / "stdout.log").read_text()
        stderr = (self.evidence / "smoke" / "stderr.log").read_text()
        self.assertIn("HOA_SMOKE_OK pid=1 ppid=0", stdout)
        self.assertIn("HOA_SMOKE_STDERR_OK", stderr)

    def test_exit_nonzero_and_signal_faults(self):
        gate = self.write_gate(valid_gate("exit2"))
        code, out = self.start("exit2", gate, "--fault", "exit-nonzero")
        self.assertEqual(code, cli.EXIT_FAILED)
        self.assertEqual(out["verdict"], "GUEST_EXIT_NONZERO")
        signal_gate = self.write_gate(valid_gate("signal"), "signal.json")
        code, out = self.start("signal", signal_gate, "--fault", "signal")
        self.assertEqual(code, cli.EXIT_FAILED)
        self.assertEqual(out["verdict"], "SIGNALED")
        self.assertEqual(out["transport_calls"].count("stop"), 1)

    def test_cleanup_residue_fault_freezes_round(self):
        gate = self.write_gate(valid_gate("residue"))
        code, out = self.start("residue", gate, "--fault", "cleanup-residue")
        self.assertEqual(code, cli.EXIT_FAILED)
        self.assertIn("CLEANUP_RESIDUE", out["reasons"])
        self.assertTrue(out["locked"])
        verdict = json.loads(
            (self.evidence / "residue" / "verdict.json").read_text()
        )
        self.assertFalse(verdict["cleanup_clean"])

    def test_t07_frame_roundtrip_is_recorded(self):
        gate = self.write_gate(valid_gate("frame"))
        _, out = self.start("frame", gate, "--mode", "smoke")
        frame = out["t07_bootstrap"]
        self.assertTrue(frame["roundtrip"])
        self.assertGreater(frame["frame_bytes"], frame["payload_bytes"])
        self.assertEqual(frame["entries"], 1)
        self.assertEqual(len(frame["package_sha256"]), 64)
        self.assertEqual(out["run_mode"], "smoke")
        self.assertEqual(out["payload_binding"]["binding"], "T06")

    def test_selfcheck_never_reads_payload_or_builds_a_frame(self):
        gate = self.write_gate(valid_gate("selfcheck-clean"))
        with mock.patch.object(
            cli, "verify_smoke_payload", side_effect=AssertionError("payload read")
        ), mock.patch.object(
            cli, "build_bootstrap_frame", side_effect=AssertionError("frame built")
        ):
            code, out = self.start("selfcheck-clean", gate)
        self.assertEqual(code, 0, out)
        self.assertEqual(out["run_mode"], "selfcheck")
        self.assertNotIn("t07_bootstrap", out)
        self.assertNotIn("payload_binding", out)
        self.assertEqual(out["guest_exec_path"], "none")
        self.assertNotIn("--payload", out["launcher_argv"])
        self.assertNotIn("--payload-size", out["launcher_argv"])
        self.assertNotIn("--payload-sha256", out["launcher_argv"])
        before = json.loads(
            (self.evidence / "selfcheck-clean" / "before.json").read_text()
        )
        self.assertFalse([key for key in before if "payload" in key.lower()])

    def test_selfcheck_refuses_an_explicit_payload(self):
        gate = self.write_gate(valid_gate("selfcheck-payload"))
        code, out = self.start(
            "selfcheck-payload", gate, "--payload", str(SMOKE)
        )
        self.assertEqual(code, cli.EXIT_REFUSED_CONFIG)
        self.assertEqual(out["verdict"], cli.R_SELFCHECK_PAYLOAD)
        self.assertEqual(out["transport_calls"], [])
        self.assertFalse((self.evidence / "selfcheck-payload").exists())

    def test_smoke_binds_the_t06_hash_and_size(self):
        gate = self.write_gate(valid_gate("smoke-bound"))
        code, out = self.start("smoke-bound", gate, "--mode", "smoke")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["payload_binding"]["sha256"], payload_mod.T06_SHA256)
        self.assertEqual(out["payload_binding"]["bytes"], payload_mod.T06_BYTES)
        argv = out["launcher_argv"]
        self.assertEqual(
            argv[argv.index("--payload-sha256") + 1], payload_mod.T06_SHA256
        )
        self.assertEqual(
            argv[argv.index("--payload-size") + 1], str(payload_mod.T06_BYTES)
        )

    def test_smoke_same_length_tamper_is_refused_with_zero_transport(self):
        tampered = bytearray(SMOKE.read_bytes())
        tampered[1234] ^= 0xFF
        path = self.tmp / "tampered-smoke"
        path.write_bytes(tampered)
        self.assertEqual(path.stat().st_size, payload_mod.T06_BYTES)
        gate = self.write_gate(valid_gate("tampered"))
        code, out = self.start(
            "tampered", gate, "--mode", "smoke", "--payload", str(path)
        )
        self.assertEqual(code, cli.EXIT_REFUSED_CONFIG)
        self.assertEqual(out["verdict"], cli.R_PAYLOAD)
        self.assertEqual(out["code"], "PAYLOAD_HASH_MISMATCH")
        self.assertEqual(out["transport_calls"], [])
        self.assertFalse((self.evidence / "tampered").exists())

    def test_smoke_missing_payload_has_no_fallback(self):
        gate = self.write_gate(valid_gate("missing-payload"))
        code, out = self.start(
            "missing-payload",
            gate,
            "--mode",
            "smoke",
            "--payload",
            str(self.tmp / "does-not-exist"),
        )
        self.assertEqual(code, cli.EXIT_REFUSED_CONFIG)
        self.assertEqual(out["verdict"], cli.R_PAYLOAD)
        self.assertEqual(out["code"], "PAYLOAD_MISSING")
        self.assertEqual(out["transport_calls"], [])
        self.assertFalse((self.evidence / "missing-payload").exists())

    def test_smoke_wrong_machine_or_dynamic_is_refused(self):
        cases = {
            "wrong-machine": (18, struct.pack("<H", 62)),
            "pt-dynamic": (64 + 3 * 56, struct.pack("<I", 2)),
        }
        for name, (offset, replacement) in cases.items():
            tampered = bytearray(SMOKE.read_bytes())
            tampered[offset : offset + len(replacement)] = replacement
            path = self.tmp / f"{name}.elf"
            path.write_bytes(tampered)
            gate = self.write_gate(valid_gate(name), f"{name}.json")
            code, out = self.start(
                name, gate, "--mode", "smoke", "--payload", str(path)
            )
            self.assertEqual(code, cli.EXIT_REFUSED_CONFIG, name)
            self.assertEqual(out["verdict"], cli.R_PAYLOAD, name)
            self.assertEqual(out["transport_calls"], [], name)
            self.assertFalse((self.evidence / name).exists(), name)

    def test_smoke_unknown_config_hash_is_refused(self):
        config = json.loads(CONFIG.read_text())
        config["payload"]["sha256"] = "0" * 64
        path = self.tmp / "unknown-hash.json"
        path.write_text(json.dumps(config))
        code, out = self.start(
            "unknown-hash", None, "--config", str(path), "--mode", "smoke"
        )
        self.assertEqual(code, cli.EXIT_REFUSED_CONFIG)
        self.assertEqual(out["verdict"], cli.R_BAD_CONFIG)
        self.assertIn(policy.R_PAYLOAD_BINDING, out["reasons"])
        self.assertFalse((self.evidence / "unknown-hash").exists())

    def test_unauthorized_mode_is_refused(self):
        gate = self.write_gate(valid_gate("bad-mode"))
        code, out = self.start("bad-mode", gate, "--mode", "execute")
        self.assertEqual(code, cli.EXIT_REFUSED_CONFIG)
        self.assertEqual(out["verdict"], cli.R_RUN_MODE)
        self.assertEqual(out["transport_calls"], [])
        self.assertFalse((self.evidence / "bad-mode").exists())

    def test_smoke_without_a_ready_gate_is_blocked_before_transport(self):
        code, out = self.start("smoke-no-gate", None, "--mode", "smoke")
        self.assertEqual(code, cli.EXIT_BLOCKED)
        self.assertEqual(out["status"], "BLOCKED")
        self.assertEqual(out["transport_calls"], [])
        self.assert_evidence("smoke-no-gate")

    def test_stop_and_verify_work_after_expired_gate(self):
        expired = self.write_gate(
            valid_gate("expired-run", expires_at_s=NOW), "old.json"
        )
        code, out = self.start("expired-run", expired)
        self.assertEqual(code, cli.EXIT_BLOCKED)
        self.assertEqual(out["transport_calls"], [])

        stop_code, stop_out = invoke(
            [
                "stop",
                "--run-id",
                "expired-run",
                "--evidence-dir",
                str(self.evidence),
            ]
        )
        self.assertEqual(stop_code, 0)
        self.assertFalse(stop_out["gate_checked"])
        self.assertTrue(stop_out["idempotent"])

        repeat_code, _ = invoke(
            [
                "stop",
                "--run-id",
                "expired-run",
                "--evidence-dir",
                str(self.evidence),
            ]
        )
        self.assertEqual(repeat_code, 0)

        verify_code, verify_out = invoke(
            [
                "verify",
                "--run-id",
                "expired-run",
                "--evidence-dir",
                str(self.evidence),
            ]
        )
        self.assertEqual(verify_code, 0)
        self.assertEqual(verify_out["status"], "VALID")

    def test_status_reports_completed_round(self):
        gate = self.write_gate(valid_gate("status-run"))
        self.start("status-run", gate)
        code, out = invoke(
            [
                "status",
                "--run-id",
                "status-run",
                "--evidence-dir",
                str(self.evidence),
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(out["status"], "PASS")
        listed_code, listed = invoke(
            ["status", "--evidence-dir", str(self.evidence)]
        )
        self.assertEqual(listed_code, 0)
        self.assertIn("status-run", listed["runs"])

    def test_lab_profile_refuses_device_gate(self):
        gate = self.write_gate(valid_gate("lab"))
        code, out = self.start("lab", gate, "--profile", "lab")
        self.assertEqual(code, cli.EXIT_REFUSED_CONFIG)
        self.assertEqual(out["verdict"], cli.R_LAB_GATE)
        self.assertFalse(self.evidence.joinpath("lab").exists())

    def test_lab_profile_without_gate_blocks_cleanly(self):
        code, out = self.start("lab-free", None, "--profile", "lab")
        self.assertEqual(code, cli.EXIT_BLOCKED)
        self.assertEqual(out["status"], "BLOCKED")
        self.assert_evidence("lab-free")

    def test_cleanup_residue_locks_next_round(self):
        config = cli.load_config(CONFIG)
        transport = cli.DryRunTransport(
            fault="cleanup-residue", clock=cli._Clock(NOW)
        )
        supervisor = Supervisor(
            transport,
            self.evidence,
            clock=cli._Clock(NOW),
        )
        first = supervisor.run(
            valid_gate("residue-1"),
            RunOptions(
                max_runtime_s=30.0,
                **cli.simulated_binding(config, "residue-1", DEVICE),
            ),
        )
        self.assertEqual(first["status"], "FAILED")
        self.assertIn("CLEANUP_RESIDUE", first["reasons"])
        self.assertTrue(first["locked"])

        calls_before = list(transport.calls)
        second = supervisor.run(
            valid_gate("residue-2"),
            RunOptions(
                max_runtime_s=30.0,
                **cli.simulated_binding(config, "residue-2", DEVICE),
            ),
        )
        self.assertEqual(second["status"], "BLOCKED")
        self.assertEqual(second["verdict"], "LOCKED_UNVERIFIED_CLEANUP")
        self.assertEqual(transport.calls, calls_before)

    def test_cli_and_policy_never_import_subprocess_or_adb(self):
        for path in (ROOT / "supervisor" / "cli.py", ROOT / "runtime" / "policy.py"):
            text = path.read_text()
            self.assertNotIn("import subprocess", text, path.name)
            code = policy._strip_comments(text)
            self.assertNotIn("adb shell", code.lower(), path.name)
            self.assertNotIn("adb push", code.lower(), path.name)

    def test_evidence_meta_records_zero_adb_calls(self):
        gate = self.write_gate(valid_gate("meta"))
        self.start("meta", gate)
        meta = json.loads((self.evidence / "meta" / "meta.json").read_text())
        self.assertEqual(meta["adb_calls"], 0)
        self.assertEqual(meta["device_id"], DEVICE)


class RepositoryHygieneTest(unittest.TestCase):
    def test_no_personal_absolute_paths_in_t10_files(self):
        for path in (
            LAUNCHER,
            WATCHDOG,
            GUARD,
            GUARD_HEADER,
            GUARD_TEST,
            PIPELINE,
            CONFIG,
            BUILD,
            ROOT / "runtime" / "payload.py",
            ROOT / "runtime" / "sha256.c",
            ROOT / "runtime" / "sha256.h",
            ROOT / "supervisor" / "cli.py",
            ROOT / "runtime" / "policy.py",
        ):
            text = path.read_text()
            self.assertNotIn("/Users/", text, path.name)
            self.assertNotIn("/home/", text, path.name)
            cur_user = os.environ.get("USER", "")
            if cur_user and len(cur_user) >= 3:
                self.assertNotIn(f"/Users/{cur_user}", text, path.name)
                self.assertNotIn(f"/home/{cur_user}", text, path.name)

    def test_artifact_paths_are_git_ignored(self):
        proc = subprocess.run(
            ["git", "check-ignore", "artifacts/runtime/hoa-launcher"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
