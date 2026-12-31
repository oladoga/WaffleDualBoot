#!/usr/bin/env python3
"""Offline unit tests for ADR-001-V4 native multi-disk EROFS harness."""
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import v4  # noqa: E402


def _good_v4_serial() -> str:
    lines = [
        "ADR001V4_INIT_BEGIN",
        "ADR001V4_INIT_SEED add=1 crng=1 ms=0",
        "ADR001V4_INIT_EROFS_MOUNT slot=system serial=hoa-system dev=/dev/vda target=/newroot fstype=erofs ftype_ok=1 sysfs_ro=1",
        "ADR001V4_INIT_EROFS_MOUNT slot=vendor serial=hoa-vendor dev=/dev/vdb target=/newroot/vendor fstype=erofs ftype_ok=1 sysfs_ro=1",
        "ADR001V4_INIT_EROFS_MOUNT slot=sys_prod serial=hoa-sysprod dev=/dev/vdc target=/newroot/sys_prod fstype=erofs ftype_ok=1 sysfs_ro=1",
        "ADR001V4_INIT_EROFS_MOUNT slot=cust serial=hoa-cust dev=/dev/vdd target=/newroot/cust fstype=erofs ftype_ok=1 sysfs_ro=1",
        "ADR001V4_INIT_DATA_EXT4 loop=/dev/loop0 blocks=49152 sparse_blocks=17 ram_cap_mib=256 fstype=ext4 uid=1000 gid=1000 mode=0771",
        "ADR001V4_INIT_DEVNODES count=5 ok=1",
        "ADR001V4_INIT_SWITCHROOT",
        "ADR001V4_INIT_EXEC path=/system/bin/init",
        "audit: type=1403 lsm=selinux res=1",
        "[pid=1][Init][INFO]main, load_policy success.",
        "[pid=1][Init][INFO]boot job pre-init finish.",
        "[pid=1][Init][INFO]boot job init finish.",
        "[pid=1][Init][INFO]boot job boot-service:service-1-000 finish.",
        "[pid=1][Init][INFO]boot job boot-service:service-1-001 finish.",
        "[pid=1][Init][INFO]boot job post-init finish.",
        "[pid=1][Init][INFO]boot job fs finish.",
        "[pid=1][Init][INFO]boot job post-fs finish.",
        "[pid=1][Init][INFO]boot job late-fs finish.",
        "[pid=1][Init][INFO]boot job post-fs-data finish.",
        "[pid=1][Init][INFO]boot job early-boot finish.",
        "[pid=1][Init][INFO]boot job boot finish.",
        "[pid=1][Init][INFO]boot job boot-service:service-2-000 finish.",
    ]
    for sa in (180, 182, 200, 401, 403, 501, 511, 1201, 1901, 1909,
               3203, 3299, 3503, 3505, 3901, 4607, 5003, 5100, 5101, 5102):
        lines.append(f"SAMGR: insert SA:{sa}")
    lines += [
        "ADR001V4_PROBE_BEGIN t_ms=35100",
        "ADR001V4_PROBE_CTX ok=1 pid1_match=1 len_or_err=11",
        "ADR001V4_PROBE_BINDER open_ok=1 ver_rc=0 proto=8 maxt_rc=0 mmap_ok=1",
        "ADR001V4_PROBE_FS path=/ rc=0 ftype=0xe0f5e1e2 magic_ok=1 rdonly=1 total_kb=3745376",
        "ADR001V4_PROBE_FS path=/vendor rc=0 ftype=0xe0f5e1e2 magic_ok=1 rdonly=1 total_kb=838840",
        "ADR001V4_PROBE_FS path=/sys_prod rc=0 ftype=0xe0f5e1e2 magic_ok=1 rdonly=1 total_kb=2187812",
        "ADR001V4_PROBE_FS path=/cust rc=0 ftype=0xe0f5e1e2 magic_ok=1 rdonly=1 total_kb=6112",
        "ADR001V4_PROBE_FS path=/data rc=0 ftype=0x0000ef53 magic_ok=1 rdonly=0 total_kb=192000",
        "ADR001V4_PROBE_SOCK path=/dev/unix/socket/AppSpawn exists=1 type=sock mode=0666 uid=0 gid=0 size=0",
        "ADR001V4_PROBE_DIR path=/dev/pids exists=1 type=dir mode=0755 uid=0 gid=0 size=0",
        "ADR001V4_PROBE_DIR path=/mnt/sandbox exists=1 type=dir mode=0755 uid=0 gid=0 size=0",
        "ADR001V4_PROBE_DIR path=/data/service/el1/startup/appspawn exists=1 type=dir mode=0750 uid=0 gid=0 size=0",
        "ADR001V4_PROBE_PARAM tick=1 key=const.ohos.apiversion rc=0 val=20",
        "ADR001V4_PROBE_PARAM tick=1 key=bootevent.samgr.ready rc=0 val=true",
        "ADR001V4_PROBE_PARAM tick=1 key=bootevent.param_watcher.started rc=0 val=true",
        "ADR001V4_PROBE_PARAM tick=1 key=bootevent.appspawn.started rc=0 val=true",
    ]
    procs = [
        (1, "init", "do_epoll_wait"),
        (60, "ueventd", "do_epoll_wait"),
        (61, "hilogd", "do_epoll_wait"),
        (70, "samgr", "binder_thread_read"),
        (71, "param_watcher", "binder_thread_read"),
        (72, "storage_manager", "binder_thread_read"),
        (73, "appspawn", "do_epoll_wait"),
        (80, "accesstoken_ser", "binder_thread_read"),
        (81, "accountmgr", "binder_thread_read"),
        (82, "privacy_service", "binder_thread_read"),
        (83, "foundation", "binder_thread_read"),
        (84, "hdf_devmgr", "binder_thread_read"),
    ]
    for tick, t_ms in ((1, 35200), (2, 60200), (3, 80200)):
        lines.append(f"ADR001V4_PROBE_TICK tick={tick} t_ms={t_ms}")
        lines.append(f"ADR001V4_PROBE_SYS tick={tick} enforce=1 sysinfo_rc=0 total_kb=2011000 free_kb=1500000 procs=95")
        lines.append(f"ADR001V4_PROBE_DATAFS tick={tick} rc=0 ftype_ext4=1 total_kb=186000 free_kb=160000")
        for pid, comm, wc in procs:
            lines.append(f"ADR001V4_PROBE_PROC tick={tick} pid={pid} ppid=1 uid=0 gid=0 state=S threads=4 rss_kb=8000 wchan={wc} comm={comm}")
        lines.append(f"ADR001V4_PROBE_SAMGR tick={tick} ping_rc=0 ping_ok=1 ping_val=0 iface_rc=0 iface_ok=1 iface=OHOS.ISystemAbilityManager")
        for name, sa, iface in (
            ("param_watcher", 3901, "OHOS.init_param.IWatcherManager"),
            ("storage_manager", 5003, "OHOS.StorageManager.IStorageManager"),
            ("accountmgr", 200, "ohos.accountfwk.IAccount"),
            ("foundation_bms", 401, "ohos.appexecfwk.BundleMgr"),
        ):
            lines.append(
                f"ADR001V4_PROBE_SA tick={tick} name={name} sa={sa} lookup_rc=0 "
                f"obj_type=0x73682a85 has_handle=1 ping_rc=0 ping_ok=1 ping_val=0 "
                f"iface_rc=0 iface_ok=1 iface={iface}"
            )
    lines.append("ADR001V4_PROBE_DONE t_ms=80500")
    return "\n".join(lines) + "\n"


class TestVmLabV4(unittest.TestCase):
    def test_runner_v4_audit_and_compile(self):
        with tempfile.TemporaryDirectory() as td:
            audit = v4.compile_runner_v4(Path(td) / "runner_v4")
        self.assertTrue(audit["enforcing_1"])
        self.assertTrue(audit["readonly_quad_erofs_disks"])
        self.assertTrue(audit["zero_network_shares_usb_gpu"])
        self.assertEqual(audit["max_deadline_s"], 120)

    def test_v4_init_compiles_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            data = v4.compile_v4_init(Path(td) / "v4_init")
        self.assertGreater(len(data), 4096)
        self.assertLess(len(data), 98304)

    def test_analyze_serial_positive_and_negative(self):
        good = _good_v4_serial()
        res = v4.analyze_serial(good.encode("utf-8"))
        self.assertTrue(res["all_checks_passed"], f"failed: {res['checks']}")
        self.assertEqual(res["inserted_sa_count"], 20)

        # Mutate EROFS magic -> must fail
        bad_erofs = good.replace("path=/sys_prod rc=0 ftype=0xe0f5e1e2 magic_ok=1",
                                 "path=/sys_prod rc=0 ftype=0x0000ef53 magic_ok=0")
        r_erofs = v4.analyze_serial(bad_erofs.encode("utf-8"))
        self.assertFalse(r_erofs["checks"]["all_4_erofs_mounted_ro_native"])
        self.assertFalse(r_erofs["all_checks_passed"])

        # Mutate enforcing -> 0 -> must fail
        bad_enf = good.replace("tick=2 enforce=1", "tick=2 enforce=0")
        r_enf = v4.analyze_serial(bad_enf.encode("utf-8"))
        self.assertFalse(r_enf["checks"]["enforcing_and_sysinfo_all_ticks"])

        # Inject ExecReboot -> must fail
        bad_reb = good + "[pid=1][Init][INFO]ExecReboot reboot\n"
        r_reb = v4.analyze_serial(bad_reb.encode("utf-8"))
        self.assertFalse(r_reb["checks"]["zero_panic_sigsegv_reboot"])

        # Mutate PID churn on appspawn -> must fail
        bad_pid = good.replace("tick=3 pid=73 ", "tick=3 pid=999 ")
        r_pid = v4.analyze_serial(bad_pid.encode("utf-8"))
        self.assertFalse(r_pid["checks"]["core_services_pid_stable_across_60s"])

        # Inject seed leak -> must fail
        bad_seed = good + "hoa.seed=0123456789abcdef0123456789abcdef\n"
        r_seed = v4.analyze_serial(bad_seed.encode("utf-8"))
        self.assertFalse(r_seed["checks"]["no_seed_leak"])


if __name__ == "__main__":
    unittest.main()
