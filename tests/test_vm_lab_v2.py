"""Offline unit tests for ADR-001-V2 harness (samgr + SA Binder + appspawn)."""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from tools.vm_lab import v1b, v2


SAMPLE_V2_PASS = "\n".join([
    "ADR001V1B_INIT_BEGIN",
    "ADR001V1B_INIT_SEED add=1 crng=1 ms=0",
    "ADR001V1B_INIT_DEV vda=1 major=254 minor=0",
    "ADR001V1B_INIT_MOUNT dev=/dev/vda root=/newroot fstype=ext4 opts=ro,nodev sysfs_ro=1",
    "ADR001V1B_INIT_DATA_EXT4 loop=/dev/loop0 blocks=12288 sparse_blocks=11 ram_cap_mib=64 fstype=ext4 uid=1000 gid=1000 mode=0771",
    "ADR001V1B_INIT_SWITCHROOT",
    "ADR001V1B_INIT_EXEC path=/system/bin/init",
    "[    0.21] audit: type=1403 audit(1797422486.636:2): auid=4294967295 ses=4294967295 lsm=selinux res=1",
    "[    0.21] [pid=1][PLUGIN][INFO][selinux_adp.c:54]main, load_policy success.",
    "[    0.29] boot job pre-init start.",
    "[    0.57] boot job pre-init finish diff 276000 us.",
    "[    0.57] boot job init start.",
    "[   15.85] boot job init finish diff 15280000 us.",
    "[   15.85] boot job boot-service:service-1-000 start.",
    "[   15.85] boot job boot-service:service-1-000 finish diff 1200 us.",
    "[   15.85] boot job boot-service:service-1-001 start.",
    "[   15.85] boot job boot-service:service-1-001 finish diff 1400 us.",
    "[   15.91] SAMGR: InitProfile spend 20ms",
    "[   15.91] SAMGR: System Ability Manager enter init",
    "[   16.09] SAMGR: insert SA:3901_2",
    "[   16.10] SAMGR: insert SA:5003_3",
    "ADR001V2_PROBE_BEGIN t_ms=18400",
    "ADR001V2_PROBE_SYS enforce=1 sysinfo_rc=0 total_kb=1515520 free_kb=1280000 procs=92",
    "ADR001V2_PROBE_CTX ok=1 pid1_match=1 len_or_err=11",
    "ADR001V2_PROBE_PROC pid=1 ppid=0 uid=0 gid=0 state=S threads=1 rss_kb=18400 wchan=do_epoll_wait comm=init cmd=/system/bin/init",
    "ADR001V2_PROBE_PROC pid=66 ppid=1 uid=1004 gid=1004 state=S threads=1 rss_kb=9800 comm=ueventd cmd=/system/bin/ueventd",
    "ADR001V2_PROBE_PROC pid=68 ppid=1 uid=1036 gid=1007 state=S threads=3 rss_kb=26800 comm=hilogd cmd=/system/bin/hilogd",
    "ADR001V2_PROBE_PROC pid=101 ppid=1 uid=5555 gid=5555 state=S threads=4 rss_kb=32768 wchan=binder_thread_read comm=samgr cmd=/system/bin/samgr",
    "ADR001V2_PROBE_PROC pid=102 ppid=1 uid=1101 gid=1101 state=S threads=4 rss_kb=21144 wchan=binder_thread_read comm=param_watcher cmd=param_watcher",
    "ADR001V2_PROBE_PROC pid=103 ppid=1 uid=1090 gid=1090 state=S threads=4 rss_kb=29160 wchan=binder_thread_read comm=storage_manager cmd=storage_manager",
    "ADR001V2_PROBE_PROC pid=104 ppid=1 uid=0 gid=0 state=S threads=2 rss_kb=45000 wchan=do_epoll_wait comm=appspawn cmd=appspawn",
    "ADR001V2_PROBE_SOCK path=/dev/unix/socket/AppSpawn exists=1 type=sock mode=0666 uid=0 gid=6005 size=0",
    "ADR001V2_PROBE_PARAM key=const.ohos.apiversion rc=0 val=20",
    "ADR001V2_PROBE_PARAM key=const.ohos.fullname rc=0 val=OpenHarmony-6.0.0.107",
    "ADR001V2_PROBE_BINDER open_ok=1 ver_rc=0 proto=8 maxt_rc=0 mmap_ok=1",
    "ADR001V2_PROBE_SAMGR ping_rc=0 ping_ok=1 ping_val=0 iface_rc=0 iface_ok=1 iface=OHOS.ISystemAbilityManager",
    "ADR001V2_PROBE_SA name=param_watcher sa=3901 lookup_rc=0 data_sz=24 off_sz=8 obj_type=0x73682a85 has_handle=1 handle=1 ping_rc=0 ping_ok=1 ping_val=0 iface_rc=0 iface_ok=1 iface=OHOS.init_param.IWatcherManager",
    "ADR001V2_PROBE_SA name=storage_manager sa=5003 lookup_rc=0 data_sz=24 off_sz=8 obj_type=0x73682a85 has_handle=1 handle=1 ping_rc=0 ping_ok=1 ping_val=0 iface_rc=0 iface_ok=1 iface=OHOS.StorageManager.IStorageManager",
    "ADR001V2_PROBE_SAMGR_LIST rc=0 data_sz=4 err=1 count=-1",
    "ADR001V2_PROBE_DONE",
]) + "\n"


class TestVmLabV2(unittest.TestCase):
    def test_v2_init_compiles_clean_freestanding_arm64(self):
        td = Path(tempfile.mkdtemp(prefix="hoa-test-v2-init-"))
        try:
            data = v2.compile_v2_init(td / "init")
            self.assertGreater(len(data), 4096)
            self.assertLess(len(data), 65536)
            self.assertIn(b"ADR001V2_PROBE_SAMGR", data)
            self.assertIn(b"ADR001V2_PROBE_SA", data)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_analyzer_passes_complete_v2_log(self):
        a = v2.analyze_serial(SAMPLE_V2_PASS.encode("utf-8"), "deadbeef" * 8)
        self.assertTrue(a["all_checks_passed"], a["checks"])
        self.assertEqual(len(a["checks"]), 20)

    def test_analyzer_rejects_missing_sa_rpc_or_appspawn_or_reboot(self):
        # 1) Failed param_watcher Binder ping
        bad_sa = SAMPLE_V2_PASS.replace("name=param_watcher sa=3901 lookup_rc=0 data_sz=24 off_sz=8 obj_type=0x73682a85 has_handle=1 handle=1 ping_rc=0 ping_ok=1",
                                        "name=param_watcher sa=3901 lookup_rc=0 data_sz=24 off_sz=8 obj_type=0x73682a85 has_handle=1 handle=1 ping_rc=-101 ping_ok=0")
        a1 = v2.analyze_serial(bad_sa.encode("utf-8"), "deadbeef" * 8)
        self.assertFalse(a1["all_checks_passed"])
        self.assertFalse(a1["checks"]["sa_param_watcher_live_and_binder_rpc_ok"])

        # 2) Missing AppSpawn socket
        bad_as = SAMPLE_V2_PASS.replace("path=/dev/unix/socket/AppSpawn exists=1",
                                        "path=/dev/unix/socket/AppSpawn exists=0")
        a2 = v2.analyze_serial(bad_as.encode("utf-8"), "deadbeef" * 8)
        self.assertFalse(a2["all_checks_passed"])
        self.assertFalse(a2["checks"]["appspawn_alive_and_socket_ready"])

        # 3) ExecReboot must fail closed
        bad_rb = SAMPLE_V2_PASS + "[ 18.1] ExecReboot panic\n"
        a3 = v2.analyze_serial(bad_rb.encode("utf-8"), "deadbeef" * 8)
        self.assertFalse(a3["all_checks_passed"])
        self.assertFalse(a3["checks"]["zero_panic_sigsegv_reboot"])

        # 4) Seed leak must fail closed
        seed = "a1b2c3d4" * 8
        a4 = v2.analyze_serial((SAMPLE_V2_PASS + seed + "\n").encode("utf-8"), seed)
        self.assertFalse(a4["all_checks_passed"])
        self.assertFalse(a4["checks"]["no_seed_leak"])

        # 5) Missing probe must fail closed
        no_probe = "\n".join(l for l in SAMPLE_V2_PASS.splitlines() if "ADR001V2_PROBE_" not in l)
        a5 = v2.analyze_serial(no_probe.encode("utf-8"), "deadbeef" * 8)
        self.assertFalse(a5["all_checks_passed"])
        self.assertFalse(a5["checks"]["probe_completed"])


if __name__ == "__main__":
    unittest.main()
