"""Offline unit tests for ADR-001-V2b / V3 extended boot & 60s stability harness."""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from tools.vm_lab import v3


def _make_sample_v3_log() -> str:
    lines = [
        "ADR001V1B_INIT_BEGIN",
        "ADR001V1B_INIT_SEED add=1 crng=1 ms=0",
        "ADR001V1B_INIT_DEV vda=1 major=254 minor=0",
        "ADR001V1B_INIT_MOUNT dev=/dev/vda root=/newroot fstype=ext4 opts=ro,nodev sysfs_ro=1",
        "ADR001V1B_INIT_DATA_EXT4 loop=/dev/loop0 blocks=24576 sparse_blocks=15 ram_cap_mib=128 fstype=ext4 uid=1000 gid=1000 mode=0771",
        "ADR001V1B_INIT_SWITCHROOT",
        "ADR001V1B_INIT_EXEC path=/system/bin/init",
        "[    0.21] audit: type=1403 audit(1797422486.636:2): auid=4294967295 ses=4294967295 lsm=selinux res=1",
        "[    0.21] [pid=1][PLUGIN][INFO][selinux_adp.c:54]main, load_policy success.",
        "[    0.29] boot job pre-init start.",
        "[    0.57] boot job pre-init finish diff 276000 us.",
        "[    0.57] boot job init start.",
        "[   15.85] boot job init finish diff 15280000 us.",
        "[   15.85] boot job boot-service:service-1-000 finish diff 1200 us.",
        "[   15.85] boot job boot-service:service-1-001 finish diff 1400 us.",
        "[   30.95] boot job post-init finish diff 15000000 us.",
        "[   30.96] boot job fs finish diff 500 us.",
        "[   30.97] boot job post-fs finish diff 500 us.",
        "[   30.98] boot job late-fs finish diff 500 us.",
        "[   31.05] boot job post-fs-data finish diff 100000 us.",
        "[   31.15] boot job early-boot finish diff 100000 us.",
        "[   31.40] boot job boot finish diff 250000 us.",
        "[   31.45] boot job boot-service:service-2-000 finish diff 5000 us.",
        "[   16.09] SAMGR: insert SA:3901_2",
        "[   16.10] SAMGR: insert SA:5003_3",
        "[   31.25] SAMGR: insert SA:3503_4",
        "[   31.30] SAMGR: insert SA:3505_5",
        "[   31.32] SAMGR: insert SA:66090_6",
        "[   32.00] SAMGR: insert SA:511_7",
        "[   32.10] SAMGR: insert SA:401_8",
        "[   40.23] SAMGR: insert SA:200_9",
        "[   41.53] SAMGR: insert SA:4607_10",
        "[   47.57] SAMGR: insert SA:3299_11",
        "[   49.70] SAMGR: insert SA:3203_12",
        "[   49.71] SAMGR: insert SA:4009_13",
        "[   49.71] SAMGR: insert SA:3704_14",
        "[   49.72] SAMGR: insert SA:180_15",
        "[   50.95] SAMGR: insert SA:182_16",
        "[   50.95] SAMGR: insert SA:501_17",
        "[   50.95] SAMGR: insert SA:1404_18",
        "[   50.96] SAMGR: insert SA:403_19",
        "[   51.29] SAMGR: insert SA:4005_20",
        "[   51.30] SAMGR: insert SA:6105_21",
        "[   51.31] SAMGR: insert SA:6200_22",
        "ADR001V3_PROBE_BEGIN t_ms=35000",
        "ADR001V3_PROBE_CTX ok=1 pid1_match=1 len_or_err=11",
        "ADR001V3_PROBE_BINDER open_ok=1 ver_rc=0 proto=8 maxt_rc=0 mmap_ok=1",
        "ADR001V3_PROBE_FILE path=/data/service/el0/access_token/nativetoken.json exists=1 type=reg mode=0640 uid=0 gid=3020 size=145314",
        "ADR001V3_PROBE_SOCK path=/dev/unix/socket/AppSpawn exists=1 type=sock mode=0666 uid=0 gid=6005 size=0",
        "ADR001V3_PROBE_DIR path=/dev/pids exists=1 type=dir mode=0755 uid=0 gid=6005 size=0",
        "ADR001V3_PROBE_DIR path=/mnt/sandbox exists=1 type=dir mode=0755 uid=0 gid=0 size=0",
        "ADR001V3_PROBE_DIR path=/data/service/el1/startup/appspawn exists=1 type=dir mode=0700 uid=0 gid=0 size=0",
        "ADR001V3_PROBE_PARAM tick=1 key=const.ohos.apiversion rc=0 val=20",
        "ADR001V3_PROBE_PARAM tick=1 key=bootevent.samgr.ready rc=0 val=true",
        "ADR001V3_PROBE_PARAM tick=1 key=bootevent.param_watcher.started rc=0 val=true",
        "ADR001V3_PROBE_PARAM tick=1 key=bootevent.appspawn.started rc=0 val=true",
    ]
    for tick, tms in (("1", 35000), ("2", 60000), ("3", 80000)):
        lines += [
            f"ADR001V3_PROBE_TICK tick={tick} t_ms={tms}",
            f"ADR001V3_PROBE_SYS tick={tick} enforce=1 sysinfo_rc=0 total_kb=2020000 free_kb=1500000 procs=140",
            f"ADR001V3_PROBE_DATAFS tick={tick} rc=0 ftype_ext4=1 total_kb=94000 free_kb=90000",
            f"ADR001V3_PROBE_PROC tick={tick} pid=1 ppid=0 uid=0 gid=0 state=S threads=1 rss_kb=18600 wchan=do_epoll_wait comm=init cmd=/bin/init",
            f"ADR001V3_PROBE_PROC tick={tick} pid=65 ppid=1 uid=1004 gid=1004 state=S threads=1 rss_kb=10300 wchan=do_sys_poll comm=ueventd cmd=/system/bin/ueventd",
            f"ADR001V3_PROBE_PROC tick={tick} pid=67 ppid=1 uid=1036 gid=1007 state=S threads=12 rss_kb=27000 wchan=do_sys_poll comm=hilogd cmd=/system/bin/hilogd",
            f"ADR001V3_PROBE_PROC tick={tick} pid=91 ppid=1 uid=1090 gid=1090 state=S threads=5 rss_kb=29000 wchan=binder_thread_read comm=storage_manager cmd=storage_manager",
            f"ADR001V3_PROBE_PROC tick={tick} pid=92 ppid=1 uid=5555 gid=5555 state=S threads=15 rss_kb=30000 wchan=futex_wait_queue comm=samgr cmd=/system/bin/samgr",
            f"ADR001V3_PROBE_PROC tick={tick} pid=93 ppid=1 uid=1101 gid=1101 state=S threads=9 rss_kb=21000 wchan=futex_wait_queue comm=param_watcher cmd=param_watcher",
            f"ADR001V3_PROBE_PROC tick={tick} pid=94 ppid=1 uid=0 gid=0 state=S threads=2 rss_kb=96000 wchan=do_epoll_wait comm=appspawn cmd=appspawn",
            f"ADR001V3_PROBE_PROC tick={tick} pid=110 ppid=1 uid=3020 gid=3020 state=S threads=6 rss_kb=28000 wchan=binder_thread_read comm=accesstoken_ser cmd=accesstoken_service",
            f"ADR001V3_PROBE_PROC tick={tick} pid=112 ppid=1 uid=3020 gid=3020 state=S threads=7 rss_kb=27000 wchan=binder_thread_read comm=privacy_service cmd=privacy_service",
            f"ADR001V3_PROBE_PROC tick={tick} pid=115 ppid=1 uid=3058 gid=3058 state=S threads=6 rss_kb=26000 wchan=binder_thread_read comm=accountmgr cmd=accountmgr",
            f"ADR001V3_PROBE_PROC tick={tick} pid=120 ppid=1 uid=5523 gid=5523 state=S threads=20 rss_kb=85000 wchan=binder_thread_read comm=foundation cmd=foundation",
            f"ADR001V3_PROBE_SAMGR tick={tick} ping_rc=0 ping_ok=1 ping_val=0 iface_rc=0 iface_ok=1 iface=OHOS.ISystemAbilityManager",
            f"ADR001V3_PROBE_SA tick={tick} name=param_watcher sa=3901 lookup_rc=0 obj_type=0x73682a85 has_handle=1 ping_rc=0 ping_ok=1 ping_val=0 iface_rc=0 iface_ok=1 iface=OHOS.init_param.IWatcherManager",
            f"ADR001V3_PROBE_SA tick={tick} name=storage_manager sa=5003 lookup_rc=0 obj_type=0x73682a85 has_handle=1 ping_rc=0 ping_ok=1 ping_val=0 iface_rc=0 iface_ok=1 iface=OHOS.StorageManager.IStorageManager",
            f"ADR001V3_PROBE_SA tick={tick} name=accountmgr sa=200 lookup_rc=0 obj_type=0x73682a85 has_handle=1 ping_rc=0 ping_ok=1 ping_val=0 iface_rc=0 iface_ok=1 iface=OHOS.AccountSA.IAccount",
            f"ADR001V3_PROBE_SA tick={tick} name=foundation_bms sa=401 lookup_rc=0 obj_type=0x73682a85 has_handle=1 ping_rc=0 ping_ok=1 ping_val=0 iface_rc=0 iface_ok=1 iface=OHOS.AppExecFwk.IBundleMgr",
        ]
    lines.append("ADR001V3_PROBE_DONE t_ms=80200")
    return "\n".join(lines) + "\n"


class TestVmLabV3(unittest.TestCase):
    def test_runner_v3_audit_and_compile(self):
        td = Path(tempfile.mkdtemp(prefix="hoa-test-v3-r-"))
        try:
            audit = v3.compile_runner_v3(td / "runner_v3")
            self.assertTrue(audit["enforcing_1"])
            self.assertTrue(audit["readonly_single_disk"])
            self.assertTrue(audit["zero_network_shares_usb"])
            self.assertEqual(audit["max_deadline_s"], 120)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_v3_init_compiles_clean_freestanding_arm64(self):
        td = Path(tempfile.mkdtemp(prefix="hoa-test-v3-init-"))
        try:
            data = v3.compile_v3_init(td / "init")
            self.assertGreater(len(data), 4096)
            self.assertLess(len(data), 65536)
            self.assertIn(b"ADR001V3_PROBE_TICK", data)
            self.assertIn(b"ADR001V3_PROBE_SA", data)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_v3_analyzer_pass_and_pid_churn_rejection(self):
        good = _make_sample_v3_log()
        a = v3.analyze_serial(good.encode("utf-8"))
        self.assertTrue(a["all_checks_passed"], a["checks"])
        self.assertEqual(len(a["checks"]), 22)

        # Simulate samgr restarting (PID 92 -> 292 at tick 3) -> MUST FAIL
        churn = good.replace("tick=3 pid=92 ppid=1 uid=5555", "tick=3 pid=292 ppid=1 uid=5555")
        a2 = v3.analyze_serial(churn.encode("utf-8"))
        self.assertFalse(a2["all_checks_passed"])
        self.assertFalse(a2["checks"]["core_services_pid_stable_across_60s"])

        # Missing bootevent.samgr.ready=true -> MUST FAIL
        nobe = good.replace("key=bootevent.samgr.ready rc=0 val=true",
                            "key=bootevent.samgr.ready rc=0 val=errNum|106")
        a3 = v3.analyze_serial(nobe.encode("utf-8"))
        self.assertFalse(a3["all_checks_passed"])
        self.assertFalse(a3["checks"]["bootevents_and_const_params_true"])

        # ExecReboot -> MUST FAIL
        rb = good + "[ 45.0] ExecReboot panic\n"
        a4 = v3.analyze_serial(rb.encode("utf-8"))
        self.assertFalse(a4["all_checks_passed"])
        self.assertFalse(a4["checks"]["zero_panic_sigsegv_reboot"])


if __name__ == "__main__":
    unittest.main()
