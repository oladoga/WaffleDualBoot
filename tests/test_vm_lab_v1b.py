#!/usr/bin/env python3
"""Offline unit tests for ADR-001-V1b (zero VM launches)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tools.vm_lab import runner, v1b


class TestV1bOffline(unittest.TestCase):
    def test_sparse_ext4_roundtrip_and_fsck(self):
        label = b"u:object_r:test_data_file:s0"
        sparse, meta = v1b.build_ram_data_ext4_sparse(label, blocks=4096)
        self.assertLess(len(sparse), 512 * 1024)
        self.assertEqual(meta["block_size"], 4096)
        self.assertEqual(meta["total_blocks"], 4096)
        self.assertEqual(meta["root_uid"], 1000)
        self.assertEqual(meta["root_gid"], 1000)
        self.assertEqual(meta["root_mode"], "0771")
        self.assertTrue(meta["e2fsck"]["clean"])
        self.assertEqual(meta["root_selinux"]["bytes"], len(label))
        self.assertFalse(meta["root_selinux"]["trailing_nul"])
        rebuilt = v1b.unpack_sparse_ext4(sparse)
        self.assertEqual(len(rebuilt), 4096 * 4096)
        self.assertEqual(v1b.sha256_bytes(rebuilt), meta["raw_sha256"])

    def test_v1b_init_compiles_clean_static_aarch64(self):
        with tempfile.TemporaryDirectory(prefix="hoa-v1b-test-") as td:
            out = Path(td) / "init"
            b = v1b.compile_v1b_init(out, with_probe=False)
            self.assertGreater(len(b), 4096)
            self.assertLess(len(b), 32768)
            outp = Path(td) / "init_probe"
            bp = v1b.compile_v1b_init(outp, with_probe=True)
            self.assertGreater(len(bp), len(b))
            self.assertLess(len(bp), 65536)
            if (v1b.pack.L53_IMAGES / "system.img").is_file():
                wout = Path(td) / "writer"
                wb = v1b.compile_v1b_hilog_writer(wout)
                self.assertGreater(len(wb), 2048)
                self.assertLess(len(wb), 32768)
                cpio, entries = v1b.build_v1b_initramfs(bp, b"ADR1SP4K" + b"\x00" * 32, writer_bytes=wb)
                self.assertLess(len(cpio), 2 << 20)
                names = [e["name"] for e in entries]
                self.assertIn("data_backing", names)
                self.assertIn("data_ext4.sparse", names)
                self.assertIn("init", names)
                self.assertIn("v1b_hilog_writer", names)
            else:
                cpio, entries = v1b.build_v1b_initramfs(bp, b"ADR1SP4K" + b"\x00" * 32)
                self.assertLess(len(cpio), 2 << 20)
                names = [e["name"] for e in entries]
                self.assertIn("data_backing", names)
                self.assertIn("data_ext4.sparse", names)
                self.assertIn("init", names)

    def test_kernel_config_and_runner_audit(self):
        cfg = runner.verify_kernel_config()
        self.assertEqual(cfg["enforcing_cmdline"], "enforcing=1")
        audit = runner.static_audit_source()
        self.assertTrue(audit["single_readonly_storage_assignment"])
        self.assertTrue(audit["seed_not_emitted"])

    def test_serial_analyzer_positive_and_negative(self):
        good = "\n".join([
            "ADR001V1B_INIT_BEGIN",
            "ADR001V1B_INIT_DATA_EXT4 loop=/dev/loop0 blocks=12288 sparse_blocks=11 ram_cap_mib=64 fstype=ext4 uid=1000 gid=1000 mode=0771",
            "ADR001V1B_INIT_EXEC path=/system/bin/init",
            "[ 0.18] audit: type=1403 audit(1.0:2): auid=4294967295 ses=4294967295 lsm=selinux res=1",
            "[ 0.19] [pid=1][PLUGIN][INFO][selinux_adp.c:54]main, load_policy success.",
            "[ 0.25] [pid=1][Init][INFO][init_service_socket.c:144]CreateSocket hilogInput success",
            "[ 0.25] [pid=1][Init][INFO][init_service_socket.c:144]CreateSocket hilogOutput success",
            "[ 0.25] [pid=1][Init][INFO][init_service_socket.c:144]CreateSocket hilogControl success",
            "[ 0.25] [pid=1][Init][INFO][init_service_socket.c:144]CreateSocket hilogControlPub success",
            "[ 0.26] [pid=1][Init][INFO][init.c:149]boot job pre-init start.",
            "[ 0.27] [pid=1][Init][INFO][init_common_service.c:702]ServiceStart started info ueventd(pid 64 uid 1004)",
            "[ 0.27] [pid=64][Init][INFO][init_service.c:120]ServiceExec ueventd",
            "[ 0.27] [pid=1][Init][INFO][init_common_service.c:702]ServiceStart started info watchdog_service(pid 65 uid 1100)",
            "[ 0.27] [pid=65][Init][INFO][init_service.c:120]ServiceExec watchdog_service",
            "[ 0.29] [pid=1][Init][INFO][init_common_service.c:702]ServiceStart started info hilogd(pid 66 uid 1036)",
            "[ 0.29] [pid=66][Init][INFO][init_service.c:120]ServiceExec hilogd",
            "[ 0.57] [pid=1][Init][INFO][init.c:154]boot job pre-init finish diff 276379 us.",
            "[ 0.57] [pid=1][Init][INFO][init.c:149]boot job init start.",
            "[ 15.78] [pid=1][Init][INFO][init.c:154]boot job init finish diff 15211553 us.",
        ])
        res = v1b.analyze_v1b_serial(good)
        self.assertTrue(res["all_boot_checks_passed"], res["checks"])

        bad = good + "\n[ 1.0] [pid=1][access_token][ERROR] [LockNativeTokenFile:802]Failed to lock the file, try 0 time, errno is 13."
        res_bad = v1b.analyze_v1b_serial(bad)
        self.assertFalse(res_bad["all_boot_checks_passed"])
        self.assertFalse(res_bad["checks"]["access_token_lock_zero_errno13"])

        bad_xuid = good + "\nADR001V1B_PROBE_BEGIN t_ms=16200\nADR001V1B_PROBE_XUID setgroups_rc=0 setgid_rc=0 setuid_rc=-1 uid=0 euid=0 gid=0 egid=0 binder_open=1 binder_ioctl_rc=0 binder_ver=8 at_open=1\n"
        res_x = v1b.analyze_v1b_serial(bad_xuid, expect_probe=True)
        self.assertFalse(res_x["checks"]["probe_verified_cross_uid_binder_and_at"])
        self.assertFalse(v1b.analyze_v1b_serial(good, expect_probe=True)["all_boot_checks_passed"])


if __name__ == "__main__":
    unittest.main()
