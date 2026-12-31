import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import v1, runner  # noqa: E402

NONCE = "0123456789abcdef0123456789abcdef"


def fixture_manifest():
    return {"initramfs": {"sha256": "b" * 64, "bytes": 90904}}


def fixture_result(session="a" * 16, memory_mb=1024, initrd_sha="b" * 64,
                   initrd_bytes=90904):
    return {
        "task": "ADR001", "session": session, "started": True,
        "elapsed_ms": 12200, "deadline_ms": 20000, "timed_out": False,
        "stop_clean": True, "guest_stop": True, "cpu": 2, "memory_mb": memory_mb,
        "storage_devices": 1, "disk_readonly": True,
        "kernel_sha256": runner.KERNEL_SHA, "config_sha256": runner.CONFIG_SHA,
        "initrd_sha256": initrd_sha, "initrd_bytes": initrd_bytes,
        "disk_sha256_before": v1.COMM_SHA, "disk_sha256_after": v1.COMM_SHA,
        "disk_bytes": v1.COMM_BYTES, "disk_unchanged": True,
    }


def fixture_records():
    L = []
    L += [
        "boot job pre-init start.",
        "boot job pre-init finish diff 100 us.",
        "boot job init start.",
        "boot job init finish diff 200 us.",
        "ADR001V1_INIT_BEGIN",
        "ADR001V1_INIT_SEED add=1 crng=1 ms=0",
        "ADR001V1_INIT_DEV vda=1 major=254 minor=0",
        "ADR001V1_INIT_MOUNT dev=/dev/vda root=/newroot fstype=ext4 opts=ro,nodev sysfs_ro=1",
        "ADR001V1_INIT_RAM_MOUNTS data=64MiB tmp=64MiB dev=16MiB tmp_mode=1777_choice",
        "ADR001V1_INIT_DEVNODES count=5 ok=1",
        "ADR001V1_INIT_SWITCHROOT",
        "ADR001V1_INIT_FORK writer=3 observer=2",
        "ADR001V1_INIT_EXEC path=/system/bin/init",
        "ADR001V1_OBS_BEGIN pid=2 ppid=1 uid=0 gid=0 ms=0",
        "ADR001V1_NONCE value=" + NONCE,
        "ADR001V1_ROOTCHECK oldroot_sentinel_errno=2 init_rc=0 init_type=sym",
        "ADR001V1_MOUNT ms=1 point=/ source=/dev/vda fstype=ext4 opts=ro,nodev,relatime",
        "ADR001V1_MOUNT ms=1 point=/data source=tmpfs fstype=tmpfs opts=rw,nosuid,nodev,size=65536k,uid=1000,gid=1000,mode=771",
        "ADR001V1_MOUNT ms=1 point=/tmp source=tmpfs fstype=tmpfs opts=rw,nosuid,nodev,size=65536k,mode=1777",
        "ADR001V1_MOUNT ms=1 point=/dev source=tmpfs fstype=tmpfs opts=rw,nosuid,noexec,size=16384k,mode=755",
        "ADR001V1_MOUNT ms=1 point=/proc source=proc fstype=proc opts=rw,nosuid,nodev,noexec",
        "ADR001V1_MOUNT ms=1 point=/sys source=sysfs fstype=sysfs opts=rw,nosuid,nodev,noexec",
        "ADR001V1_MOUNT ms=1 point=/sys/fs/selinux source=selinuxfs fstype=selinuxfs opts=rw,relatime",
        "ADR001V1_PID1_FDS ms=5 count=3 names=0,1,2",
    ]
    L += [
        "ADR001V1_PROC ms=1 pid=1 ppid=0 state=S uid=0 gid=0 rss_kb=400 start_ticks=1 comm=init arg0=/system/bin/init exe=/system/bin/init",
        "ADR001V1_PROC ms=10 pid=3 ppid=1 state=S uid=1004 gid=1004 rss_kb=300 start_ticks=2 comm=ueventd arg0=/system/bin/ueventd exe=/system/bin/ueventd",
        "ADR001V1_PROC ms=11 pid=4 ppid=1 state=S uid=1100 gid=1100 rss_kb=200 start_ticks=3 comm=watchdog_servic arg0=/system/bin/watchdog_service exe=/system/bin/watchdog_service",
        "ADR001V1_PROC ms=12 pid=5 ppid=1 state=S uid=1036 gid=1007 rss_kb=500 start_ticks=4 comm=hilogd arg0=/system/bin/hilogd exe=/system/bin/hilogd",
    ]
    for ms in range(0, 12001, 500):
        L.append(
            "ADR001V1_HEARTBEAT ms=%d pid1=1 state=S ppid=0 procs=5 pid1_rss=400 "
            "ueventd_pid=3 ueventd_rss=300 watchdog_pid=4 watchdog_rss=200 "
            "hilogd_pid=5 hilogd_rss=500" % ms)
        if ms % 500 == 0 and ms < 6000:
            L.append("ADR001V1_MEM ms=%d total_kb=991596 avail_kb=%d free_kb=500000" %
                     (ms, 929024 - (ms // 500) * 10))
    L += [
        "ADR001V1_SELINUX ms=150 enforce=1 policy_bytes=2498623 policyvers=31",
        "ADR001V1_CTX ms=160 pid1=1234567890abcdef self=fedcba0987654321 same=0",
        "ADR001V1_CTX_TRANSITION ms=170 ok=1 match=1 errno=0",
        "ADR001V1_NODE ms=1 path=/dev/binder exists=0 errno=2",
        "ADR001V1_NODE ms=100 path=/dev/binder exists=1 type=chr mode=020666 uid=0 gid=0 major=10 minor=123 size=0",
        "ADR001V1_NODE ms=100 path=/dev/access_token_id exists=1 type=chr mode=020666 uid=3020 gid=3020 major=10 minor=124 size=0",
        "ADR001V1_NODE ms=100 path=/dev/unix/socket/hilogInput exists=1 type=sock mode=0140222 uid=1036 gid=1007 major=0 minor=0 size=0",
        "ADR001V1_NODE ms=100 path=/dev/unix/socket/hilogOutput exists=1 type=sock mode=0140666 uid=1036 gid=1007 major=0 minor=0 size=0",
        "ADR001V1_NODE ms=100 path=/dev/unix/socket/hilogControl exists=1 type=sock mode=0140660 uid=1036 gid=1007 major=0 minor=0 size=0",
        "ADR001V1_NODE ms=100 path=/dev/unix/socket/hilogControlPub exists=1 type=sock mode=0140666 uid=1036 gid=1007 major=0 minor=0 size=0",
        "ADR001V1_SOCKDIR ms=100 count=4 names=hilogControl,hilogControlPub,hilogInput,hilogOutput",
        "ADR001V1_UNIXPROC ms=100 path=/dev/unix/socket/hilogInput state=01 type=0002 ino=123",
        "ADR001V1_HILOG_GO ms=500 sockets=4 policy_ok=1",
        "ADR001V1_CLIENT_CTX ok=1 match=1 len=25",
        "ADR001V1_CLIENT_DROP uid=2000 setuid_rc=0 setgid_rc=0",
        "ADR001V1_CLIENT_ERR ctx_errno=0 setgroups_rc=0 unused=0",
        "ADR001V1_CLIENT_DONE rc=0 uid=2000 ctx_ok=1",
        "ADR001V1_HILOG_DONE ms=600 got=1",
        "ADR001V1_HILOGCLI ms=700 client=root uid=0 rc=0 bytes=100 lines=4 nonce_found=1 eof=1",
        "ADR001V1_HILOGCLI ms=800 client=system uid=1000 rc=0 bytes=100 lines=4 nonce_found=1 eof=1",
        "ADR001V1_HILOGCLI ms=900 client=shell uid=2000 rc=0 bytes=100 lines=4 nonce_found=1 eof=1",
        "ADR001V1_NODEACCESS ms=1000 path=/dev/binder uid=0 opened=1 errno=0 binder_ioctl_rc=0 binder_version=8",
        "ADR001V1_NODEACCESS ms=1001 path=/dev/binder uid=2000 opened=1 errno=0 binder_ioctl_rc=0 binder_version=8",
        "ADR001V1_NODEACCESS ms=1002 path=/dev/access_token_id uid=0 opened=1 errno=0",
        "ADR001V1_NODEACCESS ms=1003 path=/dev/access_token_id uid=2000 opened=1 errno=0",
        "ADR001V1_OBS_END ms=12010 window_ms=12000 pid1_alive_samples=60 pid1_last_state=S ctx_ok=1 ctx_match=1 ctx_errno=0 procs_seen=5 access_done=1",
        "ADR001V1_POWEROFF rc=0",
    ]
    return "\n".join(L) + "\n"


def fixture_control():
    return fixture_records()


class TestV1OfflineAndValidator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (v1.V1_ART / "manifest.json").is_file():
            v1.build_offline()

    def test_build_manifest_and_source_contracts(self):
        man = json.loads((v1.V1_ART / "manifest.json").read_text())
        self.assertEqual(man["schema"], "adr001-v1-build")
        self.assertEqual(man["evidence_scope"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertFalse(man["commercial_execution"])
        self.assertEqual(man["commercial_closure"]["disk_sha256"], v1.COMM_SHA)
        self.assertEqual(man["commercial_closure"]["pack_manifest_v2_sha256"],
                         v1.MANIFEST_V2_SHA)
        self.assertEqual(man["initramfs"]["limit_bytes"], 2 << 20)
        names = {e["name"] for e in man["initramfs"]["entries"]}
        self.assertEqual(names, {"dev", "dev/console", "proc", "sys", "newroot",
                                 "OLDROOT_SENTINEL", "init", "v1_hilog_client"})
        self.assertEqual(man["hilog_client"]["interp"], "/lib/ld-musl-aarch64.so.1")
        self.assertEqual(man["hilog_client"]["needed"], ["libhilog.so", "libc.so"])
        self.assertLess(man["hilog_client"]["bytes"], 65536)
        init_src = (v1.D / "v1_init.c").read_text()
        for tok in ("RNDADDENTROPY", "MS_RDONLY | MS_NODEV", "mode=1777",
                    "ADR001V1_INIT_", "execve", "v1_observer_main",
                    "do_self_transition", "v1_run_cli"):
            self.assertIn(tok, init_src)
        for bad in ("LD_PRELOAD", "u:object_r:", "u:r:", "mate60pro",
                    "setenforce", "system.img"):
            self.assertNotIn(bad, init_src)
        client_src = (v1.D / "v1_hilog_client.c").read_text()
        self.assertIn("HiLogPrint", client_src)
        self.assertIn("__libc_start_main", client_src)
        for bad in ("LD_PRELOAD", "u:object_r:", "u:r:", "/Users/"):
            self.assertNotIn(bad, client_src)
        # no commercial absolute private path text in new code/docs strings
        v1_src = (v1.D / "v1.py").read_text()
        self.assertNotIn("/Users/", v1_src)
        if (v1.pack.L53_IMAGES / "system.img").is_file():
            vb = v1.verify_build()
            self.assertEqual(vb["runner_sha256"], v1.RUNNER_PIN)

    def test_validator_positive_fixture(self):
        man = fixture_manifest()
        res = v1.validate_v1(fixture_control(), fixture_result(), man,
                             expected_session="a" * 16, memory_mb=1024)
        self.assertTrue(res["passed"], res["failed_checks"])
        self.assertEqual(res["details"]["services"]["ueventd"]["alive_heartbeats"], 25)
        self.assertEqual(res["details"]["hilog"]["nonce"], NONCE)

    def test_validator_rejects_mutations(self):
        base = fixture_control()
        man = fixture_manifest()
        res = fixture_result()
        cases = [
            ("panic", lambda t: t + "Kernel panic - not syncing\n", "zero_panic_sigsegv_abnormal_execreboot"),
            ("sigsegv", lambda t: t + "SIGSEGV\n", "zero_panic_sigsegv_abnormal_execreboot"),
            ("execreboot", lambda t: t + "init_reboot.c:24 ExecReboot panic\n", "zero_panic_sigsegv_abnormal_execreboot"),
            ("no_preinit_finish", lambda t: t.replace("boot job pre-init finish diff 100 us.\n", ""), "preinit_finish_then_init_start_finish"),
            ("no_init_finish", lambda t: t.replace("boot job init finish diff 200 us.\n", ""), "preinit_finish_then_init_start_finish"),
            ("no_enforce1", lambda t: t.replace("enforce=1 policy_bytes=2498623",
                                                "enforce=0 policy_bytes=2498623"),
             "selinux_policy_loaded_actual_enforcing"),
            ("no_policy", lambda t: t.replace("policy_bytes=2498623", "policy_bytes=0"),
             "selinux_policy_loaded_actual_enforcing"),
            ("pid1_wrong_exe", lambda t: t.replace("arg0=/system/bin/init exe=/system/bin/init",
                                                   "arg0=/init exe=/init"),
             "commercial_init_real_pid1_sustained"),
            ("pid1_fd_extra", lambda t: t.replace("names=0,1,2", "names=0,1,2,9"),
             "commercial_init_real_pid1_sustained"),
            ("no_watchdog", lambda t: t.replace("watchdog_pid=4", "watchdog_pid=0"),
             "tier0_watchdog_service_real_process_sustained"),
            ("no_ueventd", lambda t: t.replace("ueventd_pid=3", "ueventd_pid=0"),
             "tier1_ueventd_real_process_sustained"),
            ("hilog_sock_perm", lambda t: t.replace("mode=0140222", "mode=0140666"),
             "tier1b_hilogd_4_unix_sockets_perm_owner"),
            ("binder_node_missing", lambda t: t.replace(
                "path=/dev/binder uid=0 opened=1 errno=0 binder_ioctl_rc=0 binder_version=8",
                "path=/dev/binder uid=0 opened=0 errno=2 binder_ioctl_rc=-9999 binder_version=0").replace(
                "path=/dev/binder uid=2000 opened=1 errno=0 binder_ioctl_rc=0 binder_version=8",
                "path=/dev/binder uid=2000 opened=0 errno=2 binder_ioctl_rc=0 binder_version=8"),
             "tier1_dev_binder_natural_and_cross_uid"),
            ("access_token_missing", lambda t: t.replace(
                "path=/dev/access_token_id uid=2000 opened=1 errno=0",
                "path=/dev/access_token_id uid=2000 opened=0 errno=13"),
             "tier1_dev_access_token_id_natural_and_cross_uid"),
            ("hilog_not_found", lambda t: t.replace("nonce_found=1", "nonce_found=0"),
             "tier1b_hilog_real_write_and_one_shot_read_cross_uid"),
            ("no_mem", lambda t: "\n".join(l for l in t.splitlines()
                                           if not l.startswith("ADR001V1_MEM ")) + "\n",
             "memory_and_rss_timing_recorded"),
            ("seed_leak", lambda t: t + "hoa.seed=deadbeef\n", "no_seed_leak_in_serial"),
            ("missing_rootcheck", lambda t: t.replace(
                "ADR001V1_ROOTCHECK oldroot_sentinel_errno=2 init_rc=0 init_type=sym\n", ""),
             "observer_identity_and_root_bounds"),
        ]
        for name, mut, expected in cases:
            r = v1.validate_v1(mut(base), res, man, expected_session="a" * 16,
                               memory_mb=1024)
            self.assertFalse(r["passed"], name)
            self.assertIn(expected, r["failed_checks"], name)
        # runner result mutations
        badres = dict(res)
        badres["timed_out"] = True
        r = v1.validate_v1(base, badres, man, expected_session="a" * 16, memory_mb=1024)
        self.assertFalse(r["passed"])
        self.assertIn("runner_result_and_disk_unchanged", r["failed_checks"])
        badres = dict(res)
        badres["disk_unchanged"] = False
        badres["disk_sha256_after"] = "0" * 64
        r = v1.validate_v1(base, badres, man, expected_session="a" * 16, memory_mb=1024)
        self.assertFalse(r["passed"])
        self.assertIn("runner_result_and_disk_unchanged", r["failed_checks"])
        badres = dict(res)
        badres["memory_mb"] = 2048
        r = v1.validate_v1(base, badres, man, expected_session="a" * 16, memory_mb=1024)
        self.assertFalse(r["passed"])
        self.assertIn("runner_result_and_disk_unchanged", r["failed_checks"])
        r = v1.validate_v1(base, res, man, expected_session="c" * 16, memory_mb=1024)
        self.assertFalse(r["passed"])

    def test_attempt_reservation_immutability_and_failure_retention(self):
        man = json.loads((v1.V1_ART / "manifest.json").read_text())
        control = fixture_control()

        def good_launcher(session, raw_dir, memory_mb):
            (raw_dir / ("control-%s.log" % session)).write_text(control)
            (raw_dir / ("payload-%s.log" % session)).write_text("")
            res = fixture_result(session=session, memory_mb=memory_mb,
                                 initrd_sha=man["initramfs"]["sha256"],
                                 initrd_bytes=man["initramfs"]["bytes"])
            return {"rc": 0, "stdout": json.dumps(res) + "\n", "stderr": "",
                    "timed_out": False, "signing": {"ok": True},
                    "signed_copy_removed": True}

        with tempfile.TemporaryDirectory() as td:
            t = Path(td).resolve()
            attempts = t / "attempts"
            raw = t / "rawbase"
            out = v1.execute_attempt("unit test good attempt", 1024,
                                     attempts_dir=attempts, raw_base=raw,
                                     launcher=good_launcher, precheck=False)
            self.assertTrue(out["all_checks_passed"], out["first_error"])
            self.assertEqual(out["attempt"], 1)
            rec = json.loads((attempts / "attempt-1.json").read_text())
            self.assertEqual(rec["status"], "PASSED_V1_CHECKS")
            self.assertTrue(rec["commercial_execution"])
            self.assertFalse(rec["open_source_only"])
            self.assertEqual(stat.S_IMODE((attempts / "attempt-1.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((attempts / "attempt-1.reserve.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((raw / "attempt-1").stat().st_mode), 0o700)
            data = (attempts / "attempt-1.json").read_bytes()
            self.assertNotIn(b"/Users/", data)
            self.assertNotIn(b"/private/", data)
            self.assertNotIn(b"u:object_r:", data)
            # cannot overwrite immutable attempt or reserve
            with self.assertRaises(v1.V1Error):
                v1._write_json_exclusive(attempts / "attempt-1.json", {"x": 1})
            with self.assertRaises(v1.V1Error):
                v1._write_json_exclusive(attempts / "attempt-1.reserve.json", {"x": 1})
            # non-private path in payload rejected and nothing created
            with self.assertRaises(v1.V1Error):
                v1._write_json_exclusive(attempts / "attempt-9.json",
                                         {"path": "/" + "Users/secret"})
            self.assertFalse((attempts / "attempt-9.json").exists())
            # failure retains first error and immutable raw refs
            def bad_launcher(session, raw_dir, memory_mb):
                raise RuntimeError("boom /" + "Users/alice/secret")
            out2 = v1.execute_attempt("unit test failure", 1024,
                                      attempts_dir=attempts, raw_base=raw,
                                      launcher=bad_launcher, precheck=False)
            self.assertFalse(out2["all_checks_passed"])
            self.assertEqual(out2["attempt"], 2)
            rec2 = json.loads((attempts / "attempt-2.json").read_text())
            self.assertEqual(rec2["status"], "FAILED")
            self.assertEqual(rec2["first_error"]["stage"], "launch_exception")
            self.assertNotIn("/Users/", rec2["first_error"]["message"])
            # contiguity and max 3 enforcement
            (attempts / "attempt-4.json").write_text("{}")
            with self.assertRaises(v1.V1Error):
                v1.next_attempt_number(attempts)
            (attempts / "attempt-4.json").unlink()
            (attempts / "attempt-3.json").write_text("{}")
            with self.assertRaises(v1.V1Error):
                v1.next_attempt_number(attempts)
            with self.assertRaises(v1.V1Error):
                v1.next_attempt_number(attempts)
            # raw base inside repo rejected
            with self.assertRaises(v1.V1Error):
                v1.ensure_raw_base(v1.REPO / "artifacts/adr001-v1/raw-bad")
            self.assertFalse((v1.REPO / "artifacts/adr001-v1/raw-bad").exists())

    def test_verify_assets_pins(self):
        if not v1.COMM_DIR.exists():
            self.skipTest("optional out-of-tree commercial lab assets not present")
        out = v1.verify_assets()
        self.assertTrue(all(out["checks"].values()))
        self.assertEqual(out["details"]["commercial_disk"]["sha256"], v1.COMM_SHA)
        self.assertEqual(out["details"]["manifest_v2"]["elfs"], 83)


if __name__ == "__main__":
    unittest.main()
