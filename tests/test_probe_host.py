#!/usr/bin/env python3
"""Tests for tools/probe_host.py using a stubbed `adb` (no real device)."""

from __future__ import annotations

import gzip
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import probe_host  # noqa: E402

SERIAL = "ABC123DEF"
TRANSPORT = "4"
BUILD_ID = "d3d61f252e1a58931404f4b397271879fc9af025"

PROPS = """\
ro.product.brand=OnePlus
ro.product.model=CPH2581
ro.product.name=CPH2581
ro.product.device=OP595DL1
ro.product.board=pineapple
ro.product.vendor.device=OP595DL1
ro.board.platform=pineapple
ro.soc.model=SM8650
ro.product.cpu.abilist=arm64-v8a
ro.build.version.release=16
ro.build.version.sdk=36
ro.build.version.security_patch=2026-10-01
ro.build.id=BP2A.250605.015
ro.build.display.id=CPH2581_16.0.10.601(EX01
ro.boot.verifiedbootstate=green
ro.boot.flash.locked=1
sys.boot_completed=1
[proc_version]
Linux version 6.1.75-android14-11-g0f9a0c7a3d5b (build@host) #1 SMP PREEMPT
read_rc=0
[page_size]
4096
read_rc=0
[id]
uid=0(root) gid=0(root) groups=0(root) context=u:r:su:s0
[selinux]
Enforcing
read_rc=0
[system_server]
3327
read_rc=0
[su]
/system/bin/su
read_rc=0
[unshare]
/system/bin/unshare
read_rc=0
"""

NAMESPACES = """\
[status]
uid=0(root) gid=0(root) groups=0(root) context=u:r:su:s0
CapEff:\t000001ffffffffff
NoNewPrivs:\t0
Seccomp:\t2
NSpid:\t1
[self_ns]
total 0
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 cgroup -> cgroup:[4026531835]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 ipc -> ipc:[4026531839]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 mnt -> mnt:[4026532853]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 net -> net:[4026531840]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 pid -> pid:[4026531836]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 pid_for_children -> pid:[4026531836]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 time -> time:[4026531834]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 time_for_children -> time:[4026531834]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 user -> user:[4026531837]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 uts -> uts:[4026531838]
[pid1_ns]
total 0
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 cgroup -> cgroup:[4026531835]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 ipc -> ipc:[4026531839]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 mnt -> mnt:[4026532853]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 net -> net:[4026531840]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 pid -> pid:[4026531836]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 pid_for_children -> pid:[4026531836]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 time -> time:[4026531834]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 time_for_children -> time:[4026531834]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 user -> user:[4026531837]
lrwxrwxrwx 1 root root 0 2026-12-12 23:57 uts -> uts:[4026531838]
[meminfo]
MemTotal:\t16000000 kB
MemAvailable:\t10556920 kB
SwapTotal:\t10485756 kB
SwapFree:\t9372412 kB
Shmem:\t19768 kB
[swaps]
Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/dev/block/zram0                        partition\t10485756\t1113344\t\t32758
[/sys/block/zram0]
[disksize]
10485756
read_rc=0
[backing_dev]

read_rc=0
[bd_stat]
cat: /sys/block/zram0/bd_stat: No such file or directory
read_rc=1
[writeback_limit_enable]
cat: /sys/block/zram0/writeback_limit_enable: No such file or directory
read_rc=1
[writeback_limit]
cat: /sys/block/zram0/writeback_limit: No such file or directory
read_rc=1
[zram_count]
1
"""

CGROUP = """\
[proc_cgroups]
#subsys_name\thierarchy\tnum_cgroups\tenabled
cpuset\t3\t16\t1
memory\t4\t42\t1
[self_cgroup]
5:freezer:/
4:memory:/apps
0::/
[filesystems]
nodev\tsysfs
nodev\ttmpfs
nodev\tcgroup
nodev\tcgroup2
nodev\toverlay
nodev\tbinder
[mount_root]
53 52 254:22 / / ro,relatime shared:1 - erofs /dev/block/dm-22 ro
[mount_dev]
54 53 0:18 / /dev rw,nosuid,relatime shared:2 - tmpfs tmpfs rw
[mount_memcg]
91 54 0:38 / /dev/memcg rw,relatime shared:31 - cgroup none rw,memory
[mount_cgroup]
85 57 0:35 / /sys/fs/cgroup rw,relatime shared:28 - cgroup2 none rw
[mount_binder]
130 54 0:40 / /dev/binderfs rw,relatime shared:40 - binder binder rw
[mount_shared_count]
40
[mount_master_count]
0
[/sys/fs/cgroup/cgroup.controllers]

[/sys/fs/cgroup/cgroup.subtree_control]

[/dev/memcg/memory.limit_in_bytes]
9223372036854771712
read_rc=0
[/dev/memcg/memory.memsw.limit_in_bytes]
9223372036854771712
read_rc=0
[/dev/memcg/memory.use_hierarchy]
1
read_rc=0
[/dev/memcg/memory.usage_in_bytes]
2048576
read_rc=0
[/dev/memcg/memory.max_usage_in_bytes]
3048576
read_rc=0
[/dev/memcg/memory.memsw.usage_in_bytes]
2048576
read_rc=0
[/dev/memcg/memory.memsw.max_usage_in_bytes]
3048576
read_rc=0
[/proc/sys/user/max_pid_namespaces]
58159
read_rc=0
[/proc/sys/user/max_user_namespaces]
58159
read_rc=0
[/proc/sys/user/max_mnt_namespaces]
58159
read_rc=0
[/dev/memcg/apps/memory.usage_in_bytes]
1048576
read_rc=0
[/dev/memcg/apps/memory.max_usage_in_bytes]
2097152
read_rc=0
[/dev/memcg/apps/memory.limit_in_bytes]
9223372036854771712
read_rc=0
[/dev/memcg/apps/memory.memsw.usage_in_bytes]
1048576
read_rc=0
[/dev/memcg/apps/memory.memsw.max_usage_in_bytes]
2097152
read_rc=0
[/dev/memcg/apps/memory.memsw.limit_in_bytes]
9223372036854771712
read_rc=0
[memory_stat_root]
cache 123
rss 456
swap 0
shmem 10
[memory_stat_self]
cache 100
rss 200
swap 0
shmem 5
lrwxrwxrwx 1 root root 20 1970-01-12 09:59 /dev/binder -> /dev/binderfs/binder
drwxr-xr-x 4 root root  0 1970-01-12 09:59 /dev/binderfs
lrwxrwxrwx 1 root root 22 1970-01-12 09:59 /dev/hwbinder -> /dev/binderfs/hwbinder
lrwxrwxrwx 1 root root 23 1970-01-12 09:59 /dev/vndbinder -> /dev/binderfs/vndbinder
ls: /dev/access*: No such file or directory
ls: /dev/hdf*: No such file or directory
"""

HEALTH = """\
[id]
uid=0(root) gid=0(root) groups=0(root) context=u:r:su:s0
[boot]
1
[pid]
3327
[selinux]
Enforcing
[uptime]
12345.67 1000.00
[vmstat]
pgscan_kswapd: 100
pgscan_direct: 200
pgsteal_kswapd: 90
pgsteal_direct: 180
allocstall: 1
oom_kill: 0
compact_stall: 2
compact_fail: 1
[pressure]
some avg10=0.00 avg60=0.00 avg300=0.00 total=1000
full avg10=0.00 avg60=0.00 avg300=0.00 total=500
[thermal]
Thermal Status: 0
[thermal_zones]
thermal_zone=/sys/class/thermal/thermal_zone0 type=cpu temp=42000
[lmkd]
-rw-r--r-- 1 root root 4096 2026-01-01 00:00 minfree
12345
"""

VMSTAT = {
    "pgscan_kswapd": 100, "pgscan_direct": 200, "pgsteal_kswapd": 90,
    "pgsteal_direct": 180, "allocstall": 1, "oom_kill": 0,
    "compact_stall": 2, "compact_fail": 1,
}


def health_text(*, pid=3327, root=True, boot="1", selinux="Enforcing",
                vmstat=None, thermal="Thermal Status: 0", zones=None) -> str:
    ident = ("uid=0(root) gid=0(root) groups=0(root) context=u:r:su:s0"
             if root else "uid=2000(shell) gid=2000(shell) context=u:r:shell:s0")
    vmstat = VMSTAT if vmstat is None else vmstat
    vm_lines = "\n".join(f"{key}: {value}" for key, value in vmstat.items())
    if zones is None:
        zones = "thermal_zone=/sys/class/thermal/thermal_zone0 type=cpu temp=42000"
    return (
        f"[id]\n{ident}\n[boot]\n{boot}\n[pid]\n{pid}\n[selinux]\n{selinux}\n"
        f"[uptime]\n12345.67 1000.00\n[vmstat]\n{vm_lines}\n"
        f"[pressure]\nsome avg10=0.00 avg60=0.00 avg300=0.00 total=1000\n"
        f"full avg10=0.00 avg60=0.00 avg300=0.00 total=500\n"
        f"[thermal]\n{thermal}\n[thermal_zones]\n{zones}\n"
        f"[lmkd]\n-rw-r--r-- 1 root root 4096 2026-01-01 00:00 minfree\n12345\n"
    )


def _notes_blob(build_id: str) -> bytes:
    desc = bytes.fromhex(build_id)
    name = b"GNU\0"
    header = len(name).to_bytes(4, "little") + len(desc).to_bytes(4, "little") + (3).to_bytes(4, "little")
    name_pad = name + b"\0" * ((-len(name)) % 4)
    desc_pad = desc + b"\0" * ((-len(desc)) % 4)
    return header + name_pad + desc_pad


class FakeAdb:
    def __init__(self, mode: str):
        self.mode = mode
        self.calls = []
        self.device_calls = 0
        self.health_calls = 0

    def out(self, value, rc=0):
        if isinstance(value, str):
            value = value.encode()
        return SimpleNamespace(stdout=value, stderr=b"", returncode=rc)

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        args = list(argv[1:])
        if args and args[0] == "devices":
            self.device_calls += 1
            if self.mode == "zero":
                return self.out("List of devices attached\n\n")
            if self.mode == "two":
                return self.out(
                    "List of devices attached\n"
                    f"{SERIAL}\tdevice usb:1 product:CPH2581 model:CPH2581 transport_id:{TRANSPORT}\n"
                    "XYZ789\tdevice usb:2 product:CPH2581 model:CPH2581 transport_id:5\n"
                )
            if self.mode == "unauthorized":
                return self.out(
                    "List of devices attached\n"
                    f"{SERIAL}\tunauthorized usb:1 transport_id:{TRANSPORT}\n"
                )
            if self.mode == "disconnect" and self.device_calls > 1:
                return self.out("List of devices attached\n\n")
            return self.out(
                "List of devices attached\n"
                f"{SERIAL}\tdevice usb:1 product:CPH2581 model:CPH2581 transport_id:{TRANSPORT}\n"
            )
        if args[:1] == ["-t"]:
            if args[2] == "get-state":
                return self.out("device\n")
            if args[2] == "shell":
                block = args[3]
                if block is probe_host.SHELL_HEALTH:
                    self.health_calls += 1
                    if self.mode == "su_denied":
                        return self.out(health_text(root=False))
                    if self.mode == "pid_change" and self.health_calls > 1:
                        return self.out(health_text(pid=4000))
                    if self.mode == "counter_reset" and self.health_calls > 1:
                        return self.out(health_text(vmstat={**VMSTAT, "pgscan_direct": 50}))
                    if self.mode == "missing_optional":
                        return self.out(health_text(thermal="", zones=""))
                    return self.out(health_text())
                if self.mode == "timeout":
                    raise subprocess.TimeoutExpired(argv, 10)
                if block is probe_host.SHELL_PROPS:
                    return self.out(PROPS)
                if block is probe_host.SHELL_UNAME:
                    return self.out(
                        "Linux 6.1.75-android14-11-g0f9a0c7a3d5b #1 SMP PREEMPT "
                        "Fri Dec 12 23:00:00 UTC 2025 aarch64\n"
                    )
                if block is probe_host.SHELL_NS:
                    if self.mode == "partial":
                        return self.out(NAMESPACES.split("[pid1_ns]")[0] + "[zram_count]\n1\n")
                    if self.mode == "missing_optional":
                        return self.out(NAMESPACES.split("[/sys/block/zram0]")[0] + "[zram_count]\n0\n")
                    return self.out(NAMESPACES)
                if block is probe_host.SHELL_CGROUP:
                    if self.mode == "block_rc":
                        return self.out(CGROUP, rc=1)
                    if self.mode == "missing_memcg":
                        return self.out(
                            "\n".join(
                                line for line in CGROUP.splitlines()
                                if "/dev/memcg" not in line
                            ) + "\n"
                        )
                    return self.out(CGROUP)
                raise AssertionError(f"unexpected shell block: {block!r}")
            if args[2] == "exec-out":
                if self.mode == "timeout":
                    raise subprocess.TimeoutExpired(argv, 10)
                remote = args[-1]
                if remote == "cat /proc/config.gz":
                    return self.out(gzip.compress(CONFIG_LINES.encode()))
                if remote == "cat /sys/kernel/notes":
                    return self.out(_notes_blob(BUILD_ID))
                raise AssertionError(f"unexpected exec-out: {remote!r}")
        raise AssertionError(f"unexpected argv: {args!r}")


CONFIG_LINES = """\
CONFIG_NAMESPACES=y
CONFIG_PID_NS=y
CONFIG_UTS_NS=y
CONFIG_TIME_NS=y
CONFIG_IPC_NS=y
CONFIG_USER_NS=y
CONFIG_NET_NS=y
CONFIG_MEMCG=y
CONFIG_TMPFS=y
CONFIG_TMPFS_XATTR=y
CONFIG_SECCOMP=y
CONFIG_SECCOMP_FILTER=y
CONFIG_BINFMT_ELF=y
CONFIG_ANDROID_BINDERFS=y
CONFIG_MEMFD_CREATE=y
CONFIG_OVERLAY_FS=y
CONFIG_EROFS_FS=y
CONFIG_ZRAM=y
# CONFIG_ZRAM_WRITEBACK is not set
# CONFIG_CGROUP_PIDS is not set
CONFIG_UNRELATED=y
"""


class ProbeTests(unittest.TestCase):
    def _run(self, mode: str):
        fake = FakeAdb(mode)
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        out_dir = tmp / "p0-reprobe"
        with mock.patch.object(probe_host.subprocess, "run", fake):
            try:
                result = probe_host.probe(out_dir)
            except probe_host.ProbeError as exc:
                return exc, out_dir, fake
        return result, out_dir, fake

    def test_zero_devices(self):
        exc, _, fake = self._run("zero")
        self.assertIsInstance(exc, probe_host.ProbeError)
        self.assertEqual(exc.code, "NO_DEVICE")
        self.assertEqual(len(fake.calls), 1)

    def test_two_devices(self):
        exc, _, fake = self._run("two")
        self.assertEqual(exc.code, "MULTIPLE_DEVICES")
        self.assertEqual(len(fake.calls), 1)

    def test_unauthorized(self):
        exc, _, fake = self._run("unauthorized")
        self.assertEqual(exc.code, "DEVICE_NOT_READY")
        self.assertEqual(len(fake.calls), 1)

    def test_timeout(self):
        exc, _, _ = self._run("timeout")
        self.assertEqual(exc.code, "ADB_TIMEOUT")

    def test_su_denied(self):
        exc, _, _ = self._run("su_denied")
        self.assertEqual(exc.code, "SU_DENIED")

    def test_connection_change(self):
        exc, _, _ = self._run("disconnect")
        self.assertEqual(exc.code, "CONNECTION_CHANGED")

    def test_partial_output_is_not_preflight_21(self):
        exc, _, _ = self._run("partial")
        self.assertEqual(exc.code, "PARTIAL_EVIDENCE")
        self.assertIn("/proc/1/ns", exc.detail)

    def test_block_rc_is_not_swallowed(self):
        exc, _, _ = self._run("block_rc")
        self.assertEqual(exc.code, "BLOCK_READ_FAILED")
        self.assertIn("cgroup rc=1", exc.detail)

    def test_missing_memcg_blocks_but_is_parsable(self):
        result, _, _ = self._run("missing_memcg")
        self.assertEqual(result["preflight_exit"], 20)
        self.assertEqual(result["decision"], "BLOCKED")
        self.assertTrue(any("memcg" in reason for reason in result["reasons"]))

    def test_missing_optional_nodes_do_not_block_whole_machine(self):
        result, _, _ = self._run("missing_optional")
        self.assertEqual(result["preflight_exit"], 0)
        self.assertEqual(result["decision"], "STATIC_PASS")
        self.assertIn("RECHECK_SWAP_PATH", result["warnings"])
        self.assertIn("THERMAL_STATUS_SOURCE_UNKNOWN", result["unknowns"])
        self.assertIn("LMKD_COUNTER_SOURCE_UNKNOWN", result["unknowns"])
        self.assertIsNone(result["r3"]["lmkd_kill_count"])

    def test_counter_reset_is_recorded_as_unknown(self):
        result, _, _ = self._run("counter_reset")
        self.assertEqual(result["preflight_exit"], 0)
        self.assertIn("pgscan_direct", result["health"]["counter_reset"])
        self.assertIn("COUNTER_RESET", result["unknowns"])

    def test_health_pid_change_blocks(self):
        exc, _, _ = self._run("pid_change")
        self.assertEqual(exc.code, "HEALTH_CHANGED")

    def test_normal_redacts_and_parses(self):
        result, out_dir, fake = self._run("normal")
        self.assertEqual(result["preflight_exit"], 0)
        self.assertEqual(result["decision"], "STATIC_PASS")
        self.assertEqual(result["kernel_build_id"], BUILD_ID)
        self.assertEqual(result["health"]["start"]["pid"], 3327)
        self.assertTrue(result["health"]["system_server_pid_stable"])
        self.assertEqual(result["r3"]["thermal_status"], "NONE")
        self.assertEqual(result["r3"]["cgroup"]["self"]["usage_bytes"], 1048576)
        self.assertEqual(result["r3"]["meminfo"]["MemTotal"], 16000000 * 1024)
        self.assertEqual(result["r3"]["mounts"]["mount_root"][0]["shared"], 1)
        self.assertIn("LMKD_COUNTER_SOURCE_UNKNOWN", result["unknowns"])

        path = Path(result["path"])
        text = path.read_text(encoding="utf-8")
        self.assertNotIn(SERIAL, text)
        self.assertIn("<redacted>", text)
        self.assertIn(f"GNU Build ID: {BUILD_ID}", text)
        self.assertNotIn("CONFIG_UNRELATED", text)
        self.assertIn("[probe:ns:rc=0]", text)
        self.assertIn("[probe:health_start:rc=0]", text)

        digest = result["sha256"]
        sidecar = path.with_suffix(path.suffix + ".sha256")
        self.assertEqual(sidecar.read_text(encoding="utf-8"), f"{digest}  {path.name}\n")
        status = path.with_suffix(path.suffix + ".status.json")
        self.assertTrue(status.exists())

        self.assertIn(
            [probe_host.ADB, "-t", TRANSPORT, "shell", probe_host.SHELL_PROPS],
            fake.calls,
        )
        second = Path(_unique_second(out_dir))
        self.assertNotEqual(second, path)


def _unique_second(out_dir: Path) -> Path:
    path = probe_host._unique_path(out_dir)
    path.write_text("sentinel\n", encoding="utf-8")
    return path


class CliTests(unittest.TestCase):
    def test_blocked_exit_code_without_device(self):
        fake = FakeAdb("zero")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            probe_host.subprocess, "run", fake
        ), mock.patch("sys.stderr"):
            rc = probe_host.main(["--out", str(Path(tmp) / "out")])
        self.assertEqual(rc, 20)

    def test_no_custom_command_option(self):
        with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
            probe_host.main(["--cmd", "id"])


if __name__ == "__main__":
    unittest.main()
