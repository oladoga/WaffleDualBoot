"""No device, proprietary files or cross-toolchain required."""
import json
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.sm8650_port.dualboot import build_v40 as build
from tools.sm8650_port.dualboot import early_trace
from tools.sm8650_port.dualboot import observer_trace

CONFIG = '''androidboot.mode = "normal"
androidboot.slot_suffix = "_b"
androidboot.vbmeta.device_state = "unlocked"
androidboot.verifiedbootstate = "orange"
'''
ORDER = 'init=/init '+build.ARGS['hmos']


class SelectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sandbox = tempfile.TemporaryDirectory()
        cls.addClassCleanup(sandbox.cleanup)
        cls.test = str(Path(sandbox.name)/'select')
        subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-DHOST_TEST',
                        str(build.SRC/'hoa_select.c'),'-o',cls.test],check=True)

    def route(self, line, cfg=CONFIG):
        return subprocess.check_output([self.test,line,cfg],text=True,timeout=2).strip()

    def test_default(self):
        self.assertEqual(self.route('init=/init '+build.ARGS['android']), 'default')
        self.assertEqual(self.route('', ''), 'default')

    def test_volatile_explicit_only(self):
        self.assertEqual(self.route(ORDER),'hmos-ram')
        self.assertEqual(self.route(ORDER.replace('hoa.next','xhoa.next')),'default')
        self.assertNotEqual(self.route(ORDER.replace('hmos-ram','hmos-ramX')), 'hmos-ram')

    def test_conflict(self):
        for extra in ['hoa.next=hmos-ram','hoa.next=android','hoa.mode=ohos','hoa.allow_data_format=1',
                      'boot','enforcing=0','selinux=0','init=/fake','--','hoa.bringup_timer=240',
                      'androidboot.mode=recovery','androidboot.slot_suffix=_a']:
            if extra=='boot':
                self.assertNotEqual(self.route(ORDER.replace('hoa.next=hmos-ram','boot')), 'hmos-ram')
            else:
                self.assertNotEqual(self.route(ORDER+' '+extra),'hmos-ram',extra)

    def test_config_required(self):
        for line in CONFIG.splitlines(keepends=True):
            self.assertNotEqual(self.route(ORDER,CONFIG+line),'hmos-ram')
            self.assertNotEqual(self.route(ORDER,CONFIG.replace(line,'')),'hmos-ram')
        for bad in ('recovery','charger','fastboot','reboot','normalX'):
            self.assertNotEqual(self.route(ORDER,CONFIG.replace('normal',bad)),'hmos-ram')
        for bad in ('_a','_b2',''):
            self.assertNotEqual(self.route(ORDER,CONFIG.replace('_b',bad)),'hmos-ram')

    def test_watchdog_required(self):
        for bad in ('','hoa.bringup_timer=0','hoa.bringup_timer=2400'):
            self.assertNotEqual(self.route(ORDER.replace('hoa.bringup_timer=240',bad)), 'hmos-ram')

    def test_script(self):
        raw=build.SHELL.read_bytes()
        script=build.lab_script(raw)
        self.assertIn(b'--port 0 --tty /dev/ttyGS0',script)
        self.assertIn(b'/bin/ram_data || rescue_loop',script)
        for term in (b'--rw ',b'mkfs',b'--bind ::',b'allow_data_format',b'ohos_data_b',
                     b'bootevent.boot.completed true',b'enforcing=0',b'killall ',b'usb0'):
            self.assertNotIn(term,script)
        with self.assertRaises(ValueError):
            build.lab_script(raw+b'\n')

    def test_newc_integrity(self):
        a=build.member('bin/test',b'payload',1,0o755)
        b=build.member('TRAILER!!!',b'',2,0)
        self.assertEqual(build.parse_cpio(a+b)[0]['data'],b'payload')
        for bad in [a+a+b, a+b+b'!', a, b[:-1], build.member('../foo',b'',1,0)+b]:
            with self.assertRaises(ValueError):
                build.parse_cpio(bad)

    def test_build_outputs_are_separate(self):
        base,private,names=build.layout(False)
        revision,private_r1,names_r1=build.layout(True)
        rev2,private_r2,names_r2=build.layout('r2')
        rev3,private_r3,names_r3=build.layout('r3')
        rev4,private_r4,names_r4=build.layout('r4')
        self.assertEqual(len({base,revision,rev2,rev3,rev4}),5)
        self.assertEqual(len({private,private_r1,private_r2,private_r3,private_r4}),5)
        all_names=[set(n.values()) for n in (names,names_r1,names_r2,names_r3,names_r4)]
        self.assertEqual(len(set().union(*all_names)), sum(len(s) for s in all_names))
        for cmd in build.ARGS.values():
            self.assertNotRegex(cmd,r'enforcing=|selinux=|developer_mode=')

    def test_r2_script_invariants(self):
        raw=build.SHELL.read_bytes()
        script=build.lab_script(raw,r2=True)
        self.assertIn(b'acm.gs1',script)
        self.assertIn(b'insmod /hoa_boot_events.ko',script)
        self.assertIn(b'r2 observer=ready',script)
        self.assertIn(b'r2 window=begin',script)
        self.assertIn(b'--port 0 --tty /dev/ttyGS0',script)
        self.assertIn(b'/bin/ram_data || rescue_loop',script)
        for term in (b'--rw ',b'mkfs',b'--bind ::',b'allow_data_format',b'ohos_data_b',
                     b'bootevent.boot.completed true',b'enforcing=0',b'killall ',b'usb0'):
            self.assertNotIn(term,script)

    def test_r3_script_tmpfs_dev_invariants(self):
        raw=build.SHELL.read_bytes()
        script=build.lab_script(raw,r3=True)
        self.assertIn(b'mount -t tmpfs -o nosuid,mode=0755 tmpfs /root/dev',script)
        self.assertIn(b'v40r3 dev=tmpfs nodes=ready',script)
        self.assertIn(b'/root/mnt/.ohos-cmdline',script)
        self.assertNotIn(b'/dev/.ohos-cmdline',script)
        self.assertNotIn(b'for vf in /proc /sys /dev;',script)
        self.assertIn(b'mount --bind /root/dev/null /root/proc/sysrq-trigger',script)
        self.assertIn(b'acm.gs1',script)
        self.assertIn(b'insmod /hoa_boot_events.ko',script)
        for term in (b'--rw ',b'mkfs',b'--bind ::',b'allow_data_format',b'ohos_data_b',
                     b'bootevent.boot.completed true',b'enforcing=0',b'killall ',b'usb0'):
            self.assertNotIn(term,script)

    def test_r4_script_invariants(self):
        raw=build.SHELL.read_bytes()
        script=build.lab_script(raw,r4=True)
        self.assertIn(b'mount -t tmpfs -o nosuid,mode=0755 tmpfs /root/dev',script)
        self.assertIn(b'insmod /hoa_boot_events_r4.ko',script)
        self.assertIn(b'r4 observer=ready',script)
        self.assertIn(b'r4 window=begin',script)
        self.assertIn(b'stop_debugd',script)
        self.assertIn(b'r4 debugd=stopped',script)
        for term in (b'--rw ',b'mkfs',b'--bind ::',b'allow_data_format',b'ohos_data_b',
                     b'bootevent.boot.completed true',b'enforcing=0',b'killall ',b'usb0'):
            self.assertNotIn(term,script)


# Exercise the production C function against synthetic file descriptors only.
# Do not open /sys_ro, /root or a loop, or require a Linux target on the host.
FAKE_FS = r"""
#include <sys/types.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define HOA_TEST_METADATA
#define EROFS_SUPER_MAGIC_V1 1
#define F2FS_SUPER_MAGIC 2
#define ST_RDONLY 1
#define ST_NOSUID 2
#define ST_NODEV 4
#undef major
#define major(v) ((v) >> 8)
struct mock_fs { unsigned f_type, f_flags; };
#define statfs mock_fs
static const dev_t loop_id = (7 << 8) + 1;
static const char sample[] = "01234567890123456789012";
static const char *fault;
static int writes, closed;
static struct stat target;
static char stored[sizeof(sample)];
#define BAD(name) (!strcmp(fault, name))
static int open_mock(const char *p, int flags) {
    assert(flags == (O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY));
    if (!strcmp(p, "/sys_ro/data")) return BAD("missing-source") ? -1 : 10;
    assert(!strcmp(p, "/root/data"));
    return BAD("missing-target") ? -1 : 11;
}
static int close_mock(int fd) {
    assert(fd == 10 || fd == 11);
    closed++;
    return 0;
}
static int fs_mock(int fd, struct mock_fs *out) {
    out->f_type = fd == 10 ? EROFS_SUPER_MAGIC_V1 : F2FS_SUPER_MAGIC;
    out->f_flags = fd == 10 ? ST_RDONLY : ST_NODEV | ST_NOSUID;
    if (BAD("rw-source") && fd == 10) out->f_flags=0;
    if (BAD("ro-target") && fd == 11) out->f_flags |= ST_RDONLY;
    if (BAD("wrong-fs") && fd == 11) out->f_type=0;
    if (BAD("devices") && fd == 11) out->f_flags &= ~ST_NODEV;
    return 0;
}
static int stat_mock(int fd, struct stat *s) {
    *s = target;
    if (fd == 10) {
        s->st_dev=2;
        s->st_mode=S_IFDIR | (BAD("mode") ? 0777 : 0771);
        s->st_uid=BAD("owner") ? 0 : 1000;
        s->st_gid=1000;
    } else if (writes && BAD("owner-readback")) {
        s->st_uid=0;
    }
    return 0;
}
static ssize_t get_mock(int fd, const char *key, void *buf, size_t cap) {
    assert(!strcmp(key, "security.selinux") && cap >= 23);
    if (BAD("no-xattr")) return -1;
    memcpy(buf, fd == 10 ? sample : stored, 23);
    if (BAD("nul")) ((char *)buf)[2]=0;
    if (fd == 11 && BAD("readback")) ((char *)buf)[0]='Z';
    return BAD("short") ? 22 : 23;
}
static int set_mock(int fd, const char *key, const void *buf, size_t len, int flags) {
    assert(fd == 11 && !strcmp(key, "security.selinux") && len == 23 && flags == 0);
    assert(writes == 2 && !memcmp(buf, sample, len));
    memcpy(stored, buf, len);
    writes++;
    return BAD("set-error") ? -1 : 0;
}
static int owner_mock(int fd, uid_t uid, gid_t gid) {
    assert(fd == 11 && !writes && uid == 1000 && gid == 1000);
    writes++;
    target.st_uid=uid; target.st_gid=gid;
    return BAD("owner-error") ? -1 : 0;
}
static int mode_mock(int fd, mode_t bits) {
    assert(fd == 11 && writes == 1 && bits == 0771);
    writes++;
    target.st_mode=S_IFDIR | bits;
    return BAD("mode-error") ? -1 : 0;
}
#define open open_mock
#define close close_mock
#define fstatfs fs_mock
#define fstat stat_mock
#define fgetxattr get_mock
#define fsetxattr set_mock
#define fchown owner_mock
#define fchmod mode_mock
#include "ram_metadata.c"
int main(int argc, char **argv) {
    assert(argc == 2);
    fault=argv[1];
    target.st_dev=BAD("wrong-loop") ? loop_id+1 : loop_id;
    target.st_ino=BAD("subdir") ? 4 : 3;
    target.st_mode=S_IFDIR | 0755;
    int rc=restore_ram_metadata(loop_id);
    assert(closed == (BAD("missing-source") ? 0 : BAD("missing-target") ? 1 : 2));
    assert((rc == 0) == BAD("ok"));
    return writes;
}
"""


class RamMetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sandbox=tempfile.TemporaryDirectory()
        cls.addClassCleanup(sandbox.cleanup)
        cls.binary=Path(sandbox.name)/'metadata'
        subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-I',str(build.SRC),
                        '-o',str(cls.binary),'-x','c','-'],input=FAKE_FS,text=True,check=True)

    def check_steps(self, fault, expected):
        rc=subprocess.run([str(self.binary),fault],timeout=2).returncode
        self.assertEqual(rc,expected,fault)

    def test_exact_copy(self):
        self.check_steps('ok',3)

    def test_fail_before_any_writes(self):
        for fault in ('missing-source','missing-target','rw-source','ro-target','wrong-fs',
                      'devices','mode','owner','wrong-loop','subdir','no-xattr','short','nul'):
            with self.subTest(fault=fault):
                self.check_steps(fault,0)

    def test_errors_and_readback(self):
        for fault,steps in [('owner-error',1),('mode-error',2),('set-error',3),
                            ('owner-readback',3),('readback',3)]:
            with self.subTest(fault=fault):
                self.check_steps(fault,steps)


class EarlyTraceTests(unittest.TestCase):
    def capture(self, reply, expected):
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/'observations.jsonl'
            client,peer=socket.socketpair()
            with client,peer:
                peer.settimeout(2)
                peer.sendall(reply)
                peer.shutdown(socket.SHUT_WR)
                status=early_trace.collect(client.fileno(),dest)
                self.assertEqual(status,expected)
                self.assertEqual(peer.recv(1024),early_trace.REQUEST)
                self.assertEqual(dest.stat().st_mode & 0o777,0o600)
                with self.assertRaises(FileExistsError):
                    early_trace.collect(client.fileno(),dest)
            return [json.loads(line) for line in dest.read_text().splitlines()]

    def test_event_filter(self):
        log = b'''6,1,4000000,-;reboot_notifier fake_fatal panic_handler
6,2,4700000,-;hoa_ram_data metadata=verified source=system target=memfd
6,3,4800000,-;[pid=1][PLUGIN]LoadSelinuxPolicy
6,4,4985000,-;audit: type=1404 enforcing=1 old_enforcing=0
6,5,4986000,-;avc: denied { read } name=private scontext=u:r:init:s0
6,6,4989000,-;avc: denied { read } name=second scontext=u:r:init:s0
'''
        output=subprocess.check_output(['awk','-F[,;]',early_trace.AWK],input=log,timeout=2)
        self.assertNotIn(b'private',output)
        self.assertLess(len(early_trace.REQUEST),1023)
        rows=self.capture(b'===HOA_BEGIN cmd=EXEC===\r\n'+output+
                          b'===HOA_END cmd=EXEC rc=0===\n','framed')
        self.assertEqual([r['event'] for r in rows[:-1]],
                         ['metadata','init_policy_enter','enforcing','avc','avc_init'])
        self.assertEqual(rows[2]['uptime_us'],4985000)

    def test_disconnect_keeps_only_complete_events(self):
        rows=self.capture(b'EV 0 0 0\n===HOA_BEGIN cmd=EXEC===\nEV 9 4500000 3\n'
                          b'private\nEV 10 4500000 99\nEV 11 4600000 6','disconnect')
        self.assertEqual(rows,[dict(event='data_ready',sequence=9,uptime_us=4500000),
                               dict(status='disconnect')])


MARKER_HARNESS = r"""
#include <stdio.h>
#include <string.h>
#include "observer/markers.h"
int main(void) {
    char buf[1024];
    while (fgets(buf, sizeof(buf), stdin)) {
        printf("%012llx\n", hoa_classify(buf));
    }
    return 0;
}
"""


class ObserverTraceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sandbox = tempfile.TemporaryDirectory()
        cls.addClassCleanup(sandbox.cleanup)
        cls.binary = Path(sandbox.name)/'markers_test'
        subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-I',str(build.SRC),
                        '-o',str(cls.binary),'-x','c','-'],input=MARKER_HARNESS,text=True,check=True)

    def test_markers_mapping_and_isolation(self):
        lines = [
            'benign startup line with no marker',
            'hoa_ram_data metadata=verified',
            'r2 observer=ready',
            'r2 window=begin',
            '[pid=1][PLUGIN]LoadSelinuxPolicy',
            'audit: type=1404 enforcing=1 old_enforcing=0',
            'audit: type=1400 avc: denied { read } comm="hoa_debugd" dev="tmpfs" scontext=u:r:kernel:s0 tcontext=u:object_r:unlabeled:s0 tclass=file permissive=0',
            '[pid=1][FATAL] reboot triggered',
            'Kernel panic - not syncing: Attempted to kill init!',
            'Restarting system with command',
        ]
        out = subprocess.check_output([str(self.binary)], input='\n'.join(lines)+'\n', text=True, timeout=2)
        masks = [int(x, 16) for x in out.splitlines()]
        self.assertEqual(observer_trace.decode_bits(masks[0]), [])
        self.assertEqual(observer_trace.decode_bits(masks[1]), ['metadata_verified'])
        self.assertEqual(observer_trace.decode_bits(masks[2]), ['observer_ready'])
        self.assertEqual(observer_trace.decode_bits(masks[3]), ['window_begin'])
        self.assertEqual(observer_trace.decode_bits(masks[4]), ['init_policy_enter'])
        self.assertEqual(observer_trace.decode_bits(masks[5]), ['enforcing_0_to_1'])
        self.assertEqual(set(observer_trace.decode_bits(masks[6])), {
            'avc_denied', 'avc_scontext_kernel', 'avc_tcontext_unlabeled',
            'avc_comm_debugd_tools', 'avc_dev_loop_or_tmpfs', 'avc_tclass_file',
            'avc_permissive_0',
        })
        self.assertEqual(set(observer_trace.decode_bits(masks[7])), {
            'init_fatal_or_error', 'init_reboot_or_panic',
        })
        self.assertEqual(set(observer_trace.decode_bits(masks[8])), {
            'attempted_kill_init', 'kernel_panic',
        })
        self.assertEqual(observer_trace.decode_bits(masks[9]), ['restarting_system'])
        self.assertEqual(len(observer_trace.MARKERS), 48)

    def test_probe_and_collect_with_disconnect(self):
        stream = (
            b'noise before frame\n'
            b'HOA2 0 4100000 1 000000000007 END\n'
            b'HOA2 1 4950000 1 00000800000f END\n'
            b'HOA2 2 5020000 2 00000800003f END\n'
            b'HOA2 3 5025000 2 00000800103f END\n'
            b'HOA2 4 5030000 2 00004800103f'  # truncated frame before disconnect
        )
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d)/'observer.jsonl'
            client, peer = socket.socketpair()
            with client, peer:
                client.setblocking(False)
                peer.sendall(stream)
                peer.shutdown(socket.SHUT_WR)
                ok, initial = observer_trace.probe_observer(client.fileno(), wait_s=0.5)
                self.assertTrue(ok)
                summary = observer_trace.collect(client.fileno(), dest, initial=initial, duration_s=1.0)
                self.assertEqual(summary['status'], 'disconnect')
                self.assertEqual(summary['frames'], 4)
                self.assertEqual(summary['first_seq'], 0)
                self.assertEqual(summary['last_seq'], 3)
                self.assertEqual([s['stage'] for s in summary['stages']], ['hoa_init', 'init'])
                self.assertIn('avc_denied', summary['markers'])
                self.assertNotIn('restarting_system', summary['markers'])
                self.assertEqual(summary['markers_first_us']['enforcing_0_to_1'], 5020000)
                self.assertEqual(summary['markers_first_us']['avc_denied'], 5025000)
                self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
                rows = [json.loads(line) for line in dest.read_text().splitlines()]
                self.assertEqual(rows[-1]['status'], 'disconnect')
                self.assertEqual(rows[-1]['frames'], 4)
                with self.assertRaises(FileExistsError):
                    observer_trace.collect(client.fileno(), dest)

    def test_probe_silent_port_is_false(self):
        client, peer = socket.socketpair()
        with client, peer:
            client.setblocking(False)
            ok, initial = observer_trace.probe_observer(client.fileno(), wait_s=0.08)
            self.assertFalse(ok)
            self.assertEqual(initial, b'')

    def test_r4_markers_and_hoa4_protocol(self):
        harness = r"""
#include <stdio.h>
#include <string.h>
#include "observer/markers_r4.h"
int main(void) {
    char buf[1024];
    while (fgets(buf, sizeof(buf), stdin)) {
        printf("%012llx\n", hoa_classify_r4(buf));
    }
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as d:
            binary = Path(d)/'markers_r4_test'
            subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-I',str(build.SRC),
                            '-o',str(binary),'-x','c','-'],input=harness,text=True,check=True)
            lines = [
                'v40r3 dev=tmpfs nodes=ready',
                '[pid=1]boot stage: parse config file finish.cfg count 40',
                '[pid=1]DoTrigger :pre-init',
                '[pid=1]ServiceStart starting:samgr',
                '[pid=1]ServiceReap error critical service crashed samgr 1',
                '[pid=1]ExecReboot panic',
                'audit: type=1400 avc: denied { open } name="binder" dev="binder" scontext=u:r:samgr:s0 tcontext=u:object_r:unlabeled:s0 tclass=chr_file permissive=0',
            ]
            out = subprocess.check_output([str(binary)], input='\n'.join(lines)+'\n', text=True, timeout=2)
            masks = [int(x, 16) for x in out.splitlines()]
            self.assertEqual(observer_trace.decode_bits(masks[0], 'HOA4'), ['dev_tmpfs_ready'])
            self.assertEqual(observer_trace.decode_bits(masks[1], 'HOA4'), ['init_parse_cfg_finish'])
            self.assertEqual(observer_trace.decode_bits(masks[2], 'HOA4'), ['trigger_early_or_pre_init'])
            self.assertEqual(set(observer_trace.decode_bits(masks[3], 'HOA4')), {'service_start_any', 'service_start_samgr'})
            self.assertEqual(set(observer_trace.decode_bits(masks[4], 'HOA4')), {'critical_service_crashed', 'critical_samgr_reap'})
            self.assertEqual(observer_trace.decode_bits(masks[5], 'HOA4'), ['exec_reboot'])
            self.assertEqual(set(observer_trace.decode_bits(masks[6], 'HOA4')), {
                'avc_denied', 'avc_permissive_0', 'avc_scontext_samgr',
                'avc_tcontext_unlabeled', 'avc_binder', 'avc_tclass_chr_file',
            })
            self.assertEqual(len(observer_trace.MARKERS_R4), 48)
            dest = Path(d)/'obs_r4.jsonl'
            client, peer = socket.socketpair()
            with client, peer:
                client.setblocking(False)
                peer.sendall(b'HOA4 0 4000000 1 00000000001f END\nHOA4 1 12000000 2 000001c00000 END\n')
                peer.shutdown(socket.SHUT_WR)
                ok, initial = observer_trace.probe_observer(client.fileno(), wait_s=0.3, protocol='HOA4')
                self.assertTrue(ok)
                summary = observer_trace.collect(client.fileno(), dest, initial=initial, duration_s=1.0, protocol='HOA4')
                self.assertEqual(summary['protocol'], 'HOA4')
                self.assertEqual(summary['frames'], 2)
                self.assertIn('exec_reboot', summary['markers'])
                self.assertIn('critical_samgr_reap', summary['markers'])

    def test_r5_markers_and_hoa5_protocol(self):
        harness = r"""
#include <stdio.h>
#include <string.h>
#include "observer/markers_r5.h"
int main(void) {
    char buf[1024];
    while (fgets(buf, sizeof(buf), stdin)) {
        printf("%016llx\n", hoa_classify_r5(buf));
    }
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as d:
            binary = Path(d)/'markers_r5_test'
            subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-I',str(build.SRC),
                            '-o',str(binary),'-x','c','-'],input=harness,text=True,check=True)
            lines = [
                'v40r5 binder=genfscon_bind_ready',
                '[pid=1][SELINUX][INFO] No precompiled policy found, compile it',
                '[pid=1][SELINUX][INFO] Found precompiled policy, load /vendor/etc/selinux/prebuild_sepolicy/policy.31',
                '[pid=1][SELINUX][INFO] Child exit with status 0',
                '[pid=1][SELINUX][ERROR] Child exit with status 255',
                'kauditd_printk_skb: 14 callbacks suppressed',
                '[pid=1]begin to send boot.completed to param_watcher',
                '[pid=1]ServiceStart starting:render_service',
                '[pid=1]ServiceReap info samgr pid 123.',
            ]
            out = subprocess.check_output([str(binary)], input='\n'.join(lines)+'\n', text=True, timeout=2)
            masks = [int(x, 16) for x in out.splitlines()]
            self.assertEqual(observer_trace.decode_bits(masks[0], 'HOA5'), ['binder_genfs_ready'])
            self.assertEqual(observer_trace.decode_bits(masks[1], 'HOA5'), ['secilc_compile_enter'])
            self.assertEqual(observer_trace.decode_bits(masks[2], 'HOA5'), ['precompiled_policy_loaded'])
            self.assertEqual(observer_trace.decode_bits(masks[3], 'HOA5'), [])
            self.assertEqual(observer_trace.decode_bits(masks[4], 'HOA5'), ['secilc_or_policy_err'])
            self.assertEqual(observer_trace.decode_bits(masks[5], 'HOA5'), ['kauditd_suppressed'])
            self.assertEqual(observer_trace.decode_bits(masks[6], 'HOA5'), ['boot_completed_send'])
            self.assertEqual(set(observer_trace.decode_bits(masks[7], 'HOA5')), {
                'service_start_any', 'service_start_core_ui', 'service_start_render_service',
            })
            self.assertEqual(set(observer_trace.decode_bits(masks[8], 'HOA5')), {
                'service_reap_any', 'critical_samgr_reap', 'service_reap_samgr_info',
            })
            self.assertEqual(len(observer_trace.MARKERS_R5), 60)
            dest = Path(d)/'obs_r5.jsonl'
            client, peer = socket.socketpair()
            with client, peer:
                client.setblocking(False)
                peer.sendall(b'HOA5 0 4000000 1 000100000000001f END\nHOA5 1 11000000 2 0102000000000200 END\n')
                peer.shutdown(socket.SHUT_WR)
                ok, initial = observer_trace.probe_observer(client.fileno(), wait_s=0.3, protocol='HOA5')
                self.assertTrue(ok)
                summary = observer_trace.collect(client.fileno(), dest, initial=initial, duration_s=1.0, protocol='HOA5')
                self.assertEqual(summary['protocol'], 'HOA5')
                self.assertEqual(summary['frames'], 2)
                self.assertEqual(len(summary['final_mask']), 16)
                self.assertIn('binder_genfs_ready', summary['markers'])
                self.assertIn('secilc_compile_enter', summary['markers'])
                self.assertIn('service_start_render_service', summary['markers'])

    def test_r5_lab_script_genfscon_and_bind_mount(self):
        script = build.lab_script(build.SHELL.read_bytes(), r5=True).decode()
        self.assertIn('(genfscon binder "/" (u object_r tmpfs ((s0) (s0))))', script)
        self.assertIn('(genfscon binder "/binder" (u object_r dev_binder_file ((s0) (s0))))', script)
        self.assertIn('(genfscon binder "/hwbinder" (u object_r dev_hwbinder_file ((s0) (s0))))', script)
        self.assertIn('(genfscon binder "/vndbinder" (u object_r dev_vndbinder_file ((s0) (s0))))', script)
        self.assertIn('mount --bind "/root/dev/binderfs/${bnode}" "/root/dev/${bnode}"', script)
        self.assertNotIn('ln -sf /dev/binderfs/binder', script)
        self.assertNotIn('first_pass=1', script)
        self.assertIn('v40r5 binder=genfscon_bind_ready', script)

    def test_r6_lab_script_gates_androidd_on_selinux_enforcing(self):
        script = build.lab_script(build.SHELL.read_bytes(), r6=True).decode()
        self.assertIn('v40r5 binder=genfscon_bind_ready', script)
        self.assertIn('r6_ready', script)
        self.assertIn('cat /sys/fs/selinux/enforce', script)
        self.assertIn('/proc/1/root/dev/__parameters__', script)
        self.assertIn('skip androidd: selinux not loaded', script)
        gate_pos = script.index('skip androidd: selinux not loaded')
        fn_start = script.index('start_waffle_hmos6_androidd()')
        fn_exec = script.index('/chip_prod/bin/androidd', fn_start)
        self.assertLess(fn_start, gate_pos)
        self.assertLess(gate_pos, fn_exec)

    def test_r7_avc7_svc7_parsing_and_policy_invariants(self):
        avc = observer_trace.parse_avc7(
            b'AVC7 12345678 composer_host gpu_device chr_file ioctl,open composer_host 0x0902 END'
        )
        self.assertEqual(avc, {
            'type': 'avc7',
            'uptime_us': 12345678,
            'scontext': 'composer_host',
            'tcontext': 'gpu_device',
            'tclass': 'chr_file',
            'perm': 'ioctl,open',
            'comm': 'composer_host',
            'ioctlcmd': '0x0902',
        })
        svc = observer_trace.parse_svc7(b'SVC7 15000000 bootevent bootevent.renderservice.ready END')
        self.assertEqual(svc, {
            'type': 'svc7',
            'uptime_us': 15000000,
            'kind': 'bootevent',
            'token': 'bootevent.renderservice.ready',
        })
        # Reject unsafe characters (paths/spaces/quotes)
        self.assertIsNone(observer_trace.parse_avc7(b'AVC7 1 a /etc/passwd f r c - END'))
        self.assertIsNone(observer_trace.parse_svc7(b'SVC7 1 start /tmp/evil END'))
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d)/'obs_r7.jsonl'
            client, peer = socket.socketpair()
            with client, peer:
                client.setblocking(False)
                peer.sendall(
                    b'HOA5 0 4000000 1 000100000000001f END\n'
                    b'AVC7 10400000 kernel chip_prod_file file execute sh - END\n'
                    b'SVC7 15800000 start composer_host END\n'
                    b'HOA5 1 16000000 2 010000000000001f END\n'
                )
                peer.shutdown(socket.SHUT_WR)
                ok, initial = observer_trace.probe_observer(client.fileno(), wait_s=0.3, protocol='HOA5')
                self.assertTrue(ok)
                summary = observer_trace.collect(
                    client.fileno(), dest, initial=initial, duration_s=1.0,
                    protocol='HOA5', capture_events=True,
                )
                self.assertEqual(summary['frames'], 2)
                self.assertEqual(len(summary['avc_events']), 1)
                self.assertEqual(summary['avc_events'][0]['tcontext'], 'chip_prod_file')
                self.assertEqual(len(summary['svc_events']), 1)
                self.assertEqual(summary['svc_events'][0]['token'], 'composer_host')

        cil = build.R7_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(genfscon binder "/binder" (u object_r dev_binder_file ((s0) (s0))))', cil_rules)
        self.assertIn('(typealias same_process_hal_file)', cil_rules)
        self.assertIn('(range 0x0900 0x09ff)', cil_rules)
        self.assertIn('(type hoa_androidd)', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)

        script = build.lab_script(build.SHELL.read_bytes(), r7=True).decode()
        self.assertIn('/bin/stage_con --copycon', script)
        self.assertIn('/bin/stage_con --setcon u:object_r:gpu_device:s0 /root/dev/kgsl-3d0', script)
        self.assertIn('"secon": "u:r:composer_host:s0"', script)
        self.assertIn('"secon": "u:r:allocator_host:s0"', script)
        self.assertIn('/hoa_v40r7_sm8650.cil', script)
        self.assertIn('r7_ready', script)
        self.assertIn('insmod /hoa_boot_events_r7.ko', script)
        # Parse embedded init.hmos6_waffle.cfg JSON and verify all 15 HDF hosts have secon
        cfg_start = script.index("cat > /run/hoa_debug/init.hmos6_waffle.cfg <<'EOF_HMOS6_CFG'\n")
        cfg_body = script[cfg_start:].split("<<'EOF_HMOS6_CFG'\n", 1)[1].split("\nEOF_HMOS6_CFG", 1)[0]
        cfg = json.loads(cfg_body)
        by_name = {s['name']: s for s in cfg['services']}
        self.assertEqual(len(by_name), 16)
        for host in ('composer_host', 'allocator_host', 'audio_host', 'wifi_host',
                     'user_auth_host', 'pin_auth_host', 'power_host', 'vibrator_host',
                     'light_host', 'codec_host', 'sensor_host', 'blue_host', 'a2dp_host'):
            self.assertEqual(by_name[host]['secon'], f'u:r:{host}:s0')
        self.assertEqual(by_name['wpa_host']['secon'], 'u:r:wifi_host:s0')
        self.assertEqual(by_name['hostapd_host']['secon'], 'u:r:wifi_host:s0')

    def test_r8_kernel_ptrace_tmpfs_and_desktop_probe_invariants(self):
        cil = build.R8_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow kernel_40 init_40 (process (ptrace)))', cil_rules)
        self.assertIn('(allow kernel_40 tmpfs (file (create read write getattr setattr append unlink open)))', cil_rules)
        self.assertIn('(allow hoa_androidd kernel_40 (fd (use)))', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r8=True).decode()
        self.assertIn('start_v40r8_desktop_probe', script)
        self.assertIn('v40r8 stage_con=ok cil=r8_ready', script)
        self.assertIn('insmod /hoa_boot_events_r8.ko', script)
        self.assertIn('u:object_r:data_log:s0 /root/data/log/hilog', script)
        self.assertIn('r8_ready', script)
        ev = observer_trace.parse_svc7(b'SVC7 32000000 probe e1_s1_a1_q1_c1_l1_r1_f1_p1_b1_R1_B1_L1 END')
        self.assertEqual(ev['kind'], 'probe')
        self.assertEqual(ev['token'], 'e1_s1_a1_q1_c1_l1_r1_f1_p1_b1_R1_B1_L1')

    def test_r9_two_tier_halium_domain_invariants(self):
        cil = build.R9_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(type halium_domain)', cil_rules)
        self.assertIn('(typetransition hoa_androidd unlabeled process halium_domain)', cil_rules)
        self.assertIn('(allow kernel_40 init_exec (file (getattr read open)))', cil_rules)
        self.assertIn('(allow kernel_40 param_exec (file (read getattr map execute execute_no_trans open)))', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r9=True).decode()
        self.assertIn('start_v40r9_desktop_probe', script)
        self.assertIn('v40r9 stage_con=ok cil=r9_ready', script)
        self.assertIn('insmod /hoa_boot_events_r9.ko', script)
        self.assertIn('display.composer', script)
        self.assertIn('hwservicemanager', script)

    def test_r10_halium_selinux_contexts_and_enforcing_invariants(self):
        cil = build.R10_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(type vendor_init)', cil_rules)
        self.assertIn('(type halium_service)', cil_rules)
        self.assertIn('(type halium_hwservice)', cil_rules)
        self.assertIn('(type halium_prop)', cil_rules)
        self.assertIn('(type halium_file)', cil_rules)
        self.assertIn('(allow hoa_halium_all kernel_40 (security (compute_av check_context compute_create)))', cil_rules)
        self.assertIn('(allow hoa_halium_all halium_service (service_manager (add find list)))', cil_rules)
        self.assertIn('(allow hoa_halium_all halium_hwservice (hwservice_manager (add find list)))', cil_rules)
        self.assertIn('(allow hoa_halium_all halium_prop (property_service (set)))', cil_rules)
        self.assertIn('(allow hoa_sm8650_gpu_domain halium_service (service_manager (find list)))', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r10=True).decode()
        self.assertIn('start_v40r10_desktop_probe', script)
        self.assertIn('v40r10 stage_con=ok cil=r10_ready', script)
        self.assertIn('v40r10 halium_ctx=ok', script)
        self.assertIn('insmod /hoa_boot_events_r10.ko', script)
        self.assertIn('u:object_r:halium_service:s0', script)
        self.assertIn('u:object_r:data_hilogd_file:s0 /root/data/log/hilog', script)

    def test_r11_default_prop_and_halium_xray_invariants(self):
        cil = build.R11_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow hoa_halium_all default_prop (property_service (set)))', cil_rules)
        self.assertIn('(allow default_prop tmpfs (filesystem (associate)))', cil_rules)
        self.assertIn('(allow hoa_sm8650_gpu_domain default_prop (file (read getattr map open)))', cil_rules)
        self.assertIn('(typetransition hoa_androidd vendor_bin_file process halium_domain)', cil_rules)
        self.assertIn('(typealias ota_metadata_file)', cil_rules)
        self.assertIn('(typealias blkid)', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r11=True).decode()
        self.assertIn('start_v40r11_desktop_probe', script)
        self.assertIn('v40r11 stage_con=ok cil=r11_ready', script)
        self.assertIn('v40r11 halium_ctx=ok', script)
        self.assertIn('v40r11 hstat ', script)
        self.assertIn('insmod /hoa_boot_events_r11.ko', script)
        self.assertIn("printf '* u:object_r:default_prop:s0\\n' > /root/mnt/.halium_plat_pc", script)
        self.assertIn('u:object_r:data_hilogd_file:s0 /root/data/log/hilog', script)
        ev = observer_trace.parse_svc7(b'SVC7 11650000 hinit init_second_stage_started END')
        self.assertEqual(ev['kind'], 'hinit')
        self.assertEqual(ev['token'], 'init_second_stage_started')
        hs = observer_trace.parse_svc7(b'SVC7 31200000 hstat P1_D1_A1_I1_Z0_HS END')
        self.assertEqual(hs['kind'], 'hstat')
        self.assertEqual(hs['token'], 'P1_D1_A1_I1_Z0_HS')

    def test_r12_security40_and_enforcing_halium_ipc_invariants(self):
        cil = build.R12_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow hoa_halium_all security_40 (security (compute_av check_context compute_create)))', cil_rules)
        self.assertIn('(allow hoa_halium_all tmpfs (dir (ioctl read write create getattr setattr lock relabelfrom relabelto', cil_rules)
        self.assertIn('(allow hoa_halium_all hoa_halium_all (dir (search read getattr open)))', cil_rules)
        self.assertIn('(allow kernel_40 halium_file (dir (search read getattr open)))', cil_rules)
        self.assertIn('(allow hoa_androidd bootevent_param_40 (parameter_service (set)))', cil_rules)
        self.assertIn('(allow hoa_sm8650_gpu_domain system_lib_file (file (read getattr map execute open)))', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r12=True).decode()
        self.assertIn('start_v40r12_desktop_probe', script)
        self.assertIn('v40r12 stage_con=ok cil=r12_ready', script)
        self.assertIn('v40r12 halium_ctx=ok', script)
        self.assertIn('v40r12 hstat ', script)
        self.assertIn('android.composer.ready u:object_r:bootevent_param:s0', script)
        self.assertIn('insmod /hoa_boot_events_r12.ko', script)

    def test_r13_vendor_exec_domains_and_noise_filtered_hinit_invariants(self):
        cil = build.R13_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(typealias vendor_qti_init_shell)', cil_rules)
        self.assertIn('(typealias vendor_qti_init_shell_bg)', cil_rules)
        self.assertIn('(typealias vendor-qti-testscripts)', cil_rules)
        self.assertIn('(typealias hal_power_stats_default)', cil_rules)
        self.assertIn('(allow kernel_40 dev_file (file (read getattr open)))', cil_rules)
        self.assertIn('(allow hoa_halium_all security_40 (security (compute_av check_context compute_create)))', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r13=True).decode()
        self.assertIn('start_v40r13_desktop_probe', script)
        self.assertIn('v40r13 stage_con=ok cil=r13_ready', script)
        self.assertIn('v40r13 halium_ctx=ok', script)
        self.assertIn('v40r13 hstat ', script)
        self.assertIn('android.composer.ready u:object_r:bootevent_param:s0', script)
        self.assertIn('insmod /hoa_boot_events_r13.ko', script)
        ev = observer_trace.parse_svc7(b'SVC7 12345678 hdisp display.composer_started END')
        self.assertEqual(ev['kind'], 'hdisp')
        self.assertEqual(ev['token'], 'display.composer_started')

    def test_r14_full_halium_classes_and_prop_peek_invariants(self):
        cil = build.R14_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow hoa_halium_all file_attr (system (module_load)))', cil_rules)
        self.assertIn('(allow hoa_halium_all self (qipcrtr_socket (', cil_rules)
        self.assertIn('(allow hoa_halium_all self (netlink_audit_socket (', cil_rules)
        self.assertIn('(allow hoa_halium_all hoa_halium_all (process2 (nnp_transition nosuid_transition)))', cil_rules)
        self.assertIn('(typealias ashmem_compat_memfd)', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r14=True).decode()
        self.assertIn('start_v40r14_desktop_probe', script)
        self.assertIn('v40r14 stage_con=ok cil=r14_ready', script)
        self.assertIn('v40r14 hprop ', script)
        self.assertIn('v40r14 hproc ', script)
        self.assertIn('/bin/prop_peek ', script)
        self.assertIn('insmod /hoa_boot_events_r14.ko', script)
        hp = observer_trace.parse_svc7(b'SVC7 31500000 hprop M1_Htrue_Aacti_Vrunn_X-_P-_Crunn_B1 END')
        self.assertEqual(hp['kind'], 'hprop')
        self.assertEqual(hp['token'], 'M1_Htrue_Aacti_Vrunn_X-_P-_Crunn_B1')
        hc = observer_trace.parse_svc7(b'SVC7 31500000 hproc init_S_ep_poll END')
        self.assertEqual(hc['kind'], 'hproc')
        self.assertEqual(hc['token'], 'init_S_ep_poll')

    def test_r15_system_parameter_contexts_and_param_watcher_invariants(self):
        cil = build.R15_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow hoa_halium_all bootevent_param_40 (parameter_service (set)))', cil_rules)
        self.assertIn('(allow hoa_sm8650_gpu_domain param_watcher_40 (binder (call transfer)))', cil_rules)
        self.assertIn('(allow param_watcher_40 hoa_sm8650_gpu_domain (binder (call transfer)))', cil_rules)
        self.assertIn('(allow hoa_sm8650_gpu_domain sa_param_watcher_40 (samgr_class (get)))', cil_rules)
        self.assertIn('(allow hoa_sm8650_gpu_domain bootevent_param_40 (file (read getattr map open)))', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r15=True).decode()
        self.assertIn('start_v40r15_desktop_probe', script)
        self.assertIn('v40r15 stage_con=ok cil=r15_ready', script)
        self.assertIn('v40r15 oparam ', script)
        self.assertIn('/root/system/etc/selinux/targeted/contexts/parameter_contexts', script)
        self.assertIn('android.composer.ready=root:root:0777', script)
        self.assertIn('insmod /hoa_boot_events_r15.ko', script)
        op = observer_trace.parse_svc7(b'SVC7 31500000 oparam A1_C1_R1_W1_L1_B1 END')
        self.assertEqual(op['kind'], 'oparam')
        self.assertEqual(op['token'], 'A1_C1_R1_W1_L1_B1')

    def test_r16_prefix_param_contexts_rawip_and_diag_invariants(self):
        cil = build.R16_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow hoa_halium_all self (rawip_socket (', cil_rules)
        self.assertIn('(allow hoa_halium_all init_40 (unix_stream_socket (connectto read write getattr getopt setopt shutdown)))', cil_rules)
        self.assertIn('(allow init_40 hoa_halium_all (unix_stream_socket (read write getattr getopt setopt shutdown)))', cil_rules)
        self.assertIn('(allow hoa_halium_all bootevent_param_40 (parameter_service (set)))', cil_rules)
        self.assertIn('(allow hoa_sm8650_gpu_domain param_watcher_40 (binder (call transfer)))', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r16=True).decode()
        self.assertIn('start_v40r16_desktop_probe', script)
        self.assertIn('v40r16 stage_con=ok cil=r16_ready', script)
        self.assertIn('v40r16 oparam ', script)
        self.assertIn('v40r16 adout ', script)
        self.assertIn('v40r16 opctx ', script)
        self.assertIn('android.composer. u:object_r:bootevent_param:s0', script)
        self.assertIn('android.composer.ready u:object_r:bootevent_param:s0', script)
        self.assertIn('android.composer.=root:root:0775', script)
        self.assertIn('android.composer.ready=root:root:0775', script)
        self.assertIn('insmod /hoa_boot_events_r16.ko', script)
        ao = observer_trace.parse_svc7(b'SVC7 31500000 adout Set_parameter_android.composer.ready_1_success END')
        self.assertEqual(ao['kind'], 'adout')
        oc = observer_trace.parse_svc7(b'SVC7 31500000 opctx ctx_composer_host_composer_host END')
        self.assertEqual(oc['kind'], 'opctx')

    def test_r17_paramservice_kernel_socket_and_gpu_ipc_invariants(self):
        cil = build.R17_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow hoa_halium_all kernel_40 (unix_stream_socket (connectto read write getattr getopt setopt shutdown)))', cil_rules)
        self.assertIn('(allow kernel_40 hoa_halium_all (unix_stream_socket (read write getattr getopt setopt shutdown)))', cil_rules)
        self.assertIn('(allow composer_host_40 kernel_40 (unix_stream_socket (connectto read write getattr)))', cil_rules)
        self.assertIn('(allow allocator_host_40 kernel_40 (unix_stream_socket (connectto read write getattr)))', cil_rules)
        self.assertIn('(allow render_service_40 kernel_40 (unix_stream_socket (connectto read write getattr)))', cil_rules)
        self.assertIn('(allow hoa_sm8650_gpu_domain dev_file (dir (search read getattr open)))', cil_rules)
        self.assertIn('(allow hoa_sm8650_gpu_domain hoa_halium_all (anon_inode (ioctl read write getattr map open)))', cil_rules)
        self.assertIn('(allow hoa_halium_all hoa_sm8650_gpu_domain (anon_inode (ioctl read write getattr map open)))', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r17=True).decode()
        self.assertIn('start_v40r17_desktop_probe', script)
        self.assertIn('v40r17 stage_con=ok cil=r17_ready', script)
        self.assertIn('v40r17 oparam ', script)
        self.assertIn('v40r17 adout ', script)
        self.assertIn('v40r17 opctx ', script)
        self.assertIn('android.composer. u:object_r:bootevent_param:s0', script)
        self.assertIn('android.composer.ready u:object_r:bootevent_param:s0', script)
        self.assertIn('android.composer.=root:root:0775', script)
        self.assertIn('android.composer.ready=root:root:0775', script)
        self.assertIn('insmod /hoa_boot_events_r17.ko', script)

    def test_r18_hdf_devmgr_unlabeled_shm_and_execmem_invariants(self):
        cil = build.R18_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow hdf_devmgr_40 unlabeled (dir (read getattr open search)))', cil_rules)
        self.assertIn('(allow hdfdomain unlabeled (dir (read getattr open search)))', cil_rules)
        self.assertIn('(allow sadomain unlabeled (dir (read getattr open search)))', cil_rules)
        self.assertIn('(allow hoa_sm8650_gpu_domain tmpfs (file (create read write getattr setattr append map unlink open)))', cil_rules)
        self.assertIn('(allow hoa_sm8650_gpu_domain self (process (execmem)))', cil_rules)
        self.assertIn('(allow kernel_40 domain (process (getattr)))', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r18=True).decode()
        self.assertIn('start_v40r18_desktop_probe', script)
        self.assertIn('v40r18 stage_con=ok cil=r18_ready', script)
        self.assertIn('chmod 1777 /root/dev/shm', script)
        self.assertIn('v40r18 hdag ', script)
        self.assertIn('insmod /hoa_boot_events_r18.ko', script)
        hd = observer_trace.parse_svc7(b'SVC7 31500000 hdag p_composer_host_S_futex_wait_composer_host END')
        self.assertEqual(hd['kind'], 'hdag')

    def test_r19_chip_prod_hdf_devmgr_and_bootevent_dac_invariants(self):
        script = build.lab_script(build.SHELL.read_bytes(), r19=True).decode()
        self.assertIn('"name": "hdf_devmgr"', script)
        self.assertIn('"secon": "u:r:hdf_devmgr:s0"', script)
        self.assertIn('bootevent.hdf_devmgr.ready=hdf_devmgr:hdf_devmgr:0775', script)
        self.assertIn('bootevent.composer_host.ready=composer_host:composer_host:0775', script)
        self.assertIn('r19_ready', script)

    def test_r20_hdf_binder_chipset_init_and_live_hilog_invariants(self):
        cil = build.R20_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow hdf_devmgr_40 hdfdomain (binder (call transfer)))', cil_rules)
        self.assertIn('(allow hdfdomain hdf_devmgr_40 (binder (call transfer)))', cil_rules)
        self.assertIn('(allow chipset_init unlabeled (dir (read getattr open search)))', cil_rules)
        self.assertIn('(allow hoa_halium_all self (netlink_netfilter_socket (', cil_rules)
        self.assertIn('(typeattributeset hilog_sock_file_violator (kernel_40))', cil_rules)
        self.assertIn('(allow kernel_40 hilog_control_socket (sock_file (read write getattr open)))', cil_rules)
        self.assertIn('(allow kernel_40 hilog_output_socket (sock_file (read write getattr open)))', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r20=True).decode()
        self.assertIn('start_v40r20_desktop_probe', script)
        self.assertIn('v40r20 stage_con=ok cil=r20_ready', script)
        self.assertIn('insmod /hoa_boot_events_r20.ko', script)
        self.assertIn('/run/hoa_debug/hl_r20.txt', script)
        self.assertIn('r20_ready', script)
        cfg_start = script.index("cat > /run/hoa_debug/init.hmos6_waffle.cfg <<'EOF_HMOS6_CFG'\n")
        cfg_body = script[cfg_start:].split("<<'EOF_HMOS6_CFG'\n", 1)[1].split("\nEOF_HMOS6_CFG", 1)[0]
        cfg = json.loads(cfg_body)
        by_name = {s['name']: s for s in cfg['services']}
        self.assertEqual(len(by_name), 17)
        self.assertEqual(by_name['hdf_devmgr']['secon'], 'u:r:hdf_devmgr:s0')
        self.assertEqual(by_name['hdf_devmgr']['start-mode'], 'boot')

    def test_r21_storage_huks_rkc_and_cppcrash_hilog_invariants(self):
        cil = build.R21_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow storage_daemon_40 data_service_el1_public_huksService_file (dir (', cil_rules)
        self.assertIn('(allow storage_daemon_40 data_service_el1_public_huksService_file (file (', cil_rules)
        self.assertIn('(allow storage_daemon_40 vendor_lib_file_40 (file (read getattr map execute open)))', cil_rules)
        self.assertIn('(allow storage_daemon_40 chip_prod_file_40 (file (read getattr map execute open)))', cil_rules)
        self.assertIn('(typeattributeset vendor_etc_file_violator_dir_search (storage_daemon_40))', cil_rules)
        self.assertIn('(allow huks_service_40 vendor_lib_file_40 (file (read getattr map execute open)))', cil_rules)
        self.assertIn('(allow processdump data_service_file (dir (read getattr open search)))', cil_rules)
        self.assertIn('(allow kernel_40 faultloggerd_temp_file (file (read getattr map open)))', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build.lab_script(build.SHELL.read_bytes(), r21=True).decode()
        self.assertIn('start_v40r21_desktop_probe', script)
        self.assertIn('v40r21 stage_con=ok cil=r21_ready', script)
        self.assertIn('insmod /hoa_boot_events_r21.ko', script)
        self.assertIn('/run/hoa_debug/hl_r21.txt', script)
        self.assertIn('grep -iE', script)
        self.assertIn('faultlog/temp/cppcrash-*', script)
        self.assertIn('lab_huks_trace.log', script)
        self.assertIn('r21_ready', script)

    def test_r22_early_storage_daemon_watcher_invariants(self):
        script = build.lab_script(build.SHELL.read_bytes(), r22=True).decode()
        self.assertIn('watch_v40r22_sd', script)
        self.assertIn('hl_r22_${w_tick}.txt', script)
        self.assertIn('faultlog/temp/cppcrash-*', script)
        self.assertIn('lab_huks_trace.log', script)
        self.assertIn('r22_ready', script)

    def test_r23_ext4_xattr_staging_and_f2fs_log_invariants(self):
        script = build.lab_script(build.SHELL.read_bytes(), r23=True).decode()
        self.assertIn('/bin/ram_xattr ||', script)
        self.assertIn('/bin/ram_xattr --finalize ||', script)
        self.assertIn('/root/tmp/.hoa_xattr/.file_contexts_r7', script)
        self.assertIn('/root/tmp/.hoa_xattr/.ohos-cmdline', script)
        self.assertIn('u:object_r:proc_cmdline_file:s0', script)
        self.assertNotIn('/root/mnt/.file_contexts_r7', script)
        self.assertNotIn('tmpfs /root/data/log/hilog', script)
        self.assertNotIn('tmpfs /root/data/log/dict', script)
        self.assertIn('watch_v40r23_sd', script)
        self.assertIn('hl_r23_${w_tick}.txt', script)
        self.assertIn('r23_ready', script)

    def test_r24_ext4_xattr_loop_minor_and_fstab_invariants(self):
        script = build.lab_script(build.SHELL.read_bytes(), r24=True).decode()
        self.assertIn('/bin/ram_xattr 2>&1', script)
        self.assertIn('/bin/ram_xattr --finalize 2>&1', script)
        self.assertIn('/root/tmp/.hoa_xattr/.file_contexts_r7', script)
        self.assertIn('/root/tmp/.hoa_xattr/.hmos6-fstab', script)
        self.assertIn('/root/tmp/.hoa_xattr/.ohos-cmdline', script)
        self.assertIn('u:object_r:proc_cmdline_file:s0', script)
        self.assertNotIn('/root/mnt/.file_contexts_r7', script)
        self.assertNotIn('/root/mnt/.hmos6-fstab', script)
        self.assertNotIn('tmpfs /root/data/log/hilog', script)
        self.assertNotIn('tmpfs /root/data/log/dict', script)
        self.assertIn('watch_v40r24_sd', script)
        self.assertIn('hl_r24_${w_tick}.txt', script)
        self.assertIn('r24_ready', script)

    def test_r25_at_secure_hybris_libegl_and_libq_invariants(self):
        script = build.lab_script(build.SHELL.read_bytes(), r25=True).decode()
        self.assertIn('/bin/ram_xattr --patch-egl ', script)
        self.assertIn('/bin/ram_xattr --patch-libq ', script)
        self.assertIn('/root/tmp/.hoa_xattr/libEGL.z.so', script)
        self.assertIn('/root/tmp/.hoa_xattr/libq.z.so', script)
        self.assertIn('r25_ready', script)

    def test_r26_at_secure_libegl_only_and_egl_hilog_invariants(self):
        script = build.lab_script(build.SHELL.read_bytes(), r26=True).decode()
        self.assertIn('/bin/ram_xattr --patch-egl ', script)
        self.assertNotIn('/bin/ram_xattr --patch-libq ', script)
        self.assertIn('/root/tmp/.hoa_xattr/libEGL.z.so', script)
        self.assertIn('watch_v40r26_sd', script)
        self.assertIn('hl_r26_${w_tick}.txt', script)
        self.assertIn('r26_ready', script)

    def test_v41r1_enforcing_postboot_exec_con_and_215s_hw_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        cil = build_v41.R1_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow kernel_40 self (process (setexec)))', cil_rules)
        self.assertIn('(allow hoa_halium_all power_host_40 (process (getattr signal sigkill)))', cil_rules)
        self.assertIn('(allow sensor_host_40 dev_socket_file_40 (dir (search read getattr open)))', cil_rules)
        self.assertIn('(allow codec_host_40 dev_video_file_40 (chr_file (ioctl read write getattr map open)))', cil_rules)
        self.assertIn('(allow audio_host_40 dev_snd_file_40 (chr_file (ioctl read write getattr map open)))', cil_rules)
        self.assertIn('(allow power_host_40 sysfs_attr (file (read getattr open)))', cil_rules)
        self.assertNotIn('(allow kernel_40 kernel_40 (capability (sys_module', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build_v41.v41_script('r1').decode()
        self.assertIn('/bin/exec_con u:r:hoa_androidd:s0 /bin/sh /run/hoa_debug/postboot_v41.sh', script)
        self.assertIn('insmod /hoa_boot_events_v41.ko', script)
        self.assertIn('/hoa_v41r1_sm8650.cil', script)
        self.assertIn('start_v41r1_desktop_probe', script)
        self.assertIn('watch_v41r1_sd', script)
        self.assertIn('v41r1_ready', script)
        self.assertIn('for p_delay in 12 18 20 20 20 25 25 25 25; do', script)
        self.assertIn('/bin/ram_xattr --patch-egl ', script)
        self.assertNotIn('/bin/ram_xattr --patch-libq ', script)
        self.assertNotIn('killall ', script)
        self.assertNotIn('set bootevent.boot.completed', script)
        hw = observer_trace.parse_svc7(b'SVC7 85000000 hw Ar_B100_C1_W1_V1_T1_H1_R1_S1_N1_P1 END')
        self.assertEqual(hw['kind'], 'hw')
        self.assertEqual(hw['token'], 'Ar_B100_C1_W1_V1_T1_H1_R1_S1_N1_P1')

    def test_v41r2_firmware_vfat_and_multiprop_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        cil = build_v41.R2_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow kernel_40 vfat (dir (search read getattr open)))', cil_rules)
        self.assertIn('(allow kernel_40 vfat (file (read getattr open)))', cil_rules)
        self.assertIn('(typeattribute hoa_halium_prop_attr)', cil_rules)
        self.assertIn('(type halium_prop_vendor)', cil_rules)
        self.assertIn('(type halium_prop_init)', cil_rules)
        self.assertNotIn('(allow kernel_40 kernel_40 (capability (sys_module', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build_v41.v41_script('r2').decode()
        self.assertIn('/hoa_v41r2_sm8650.cil', script)
        self.assertIn('v41r2_ready', script)
        self.assertIn('/android/vendor/firmware_mnt/image/kiwi,', script)
        self.assertIn('${AR}/vendor/firmware_mnt/image/kiwi/amss20.bin', script)
        self.assertIn('/proc/1/root/dev/.hoa_fw', script)
        self.assertIn('halium_prop_vendor:s0', script)
        self.assertIn('fw_gate_adsp_', script)
        self.assertIn('skip_cnss_missing_fw', script)

    def test_v41r3_persist_loop_fd_use_and_adsp_gate_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        cil = build_v41.R3_CIL.read_text()
        cil_rules = '\n'.join(ln for ln in cil.splitlines() if not ln.lstrip().startswith(';'))
        self.assertIn('(allow kernel_40 hoa_androidd (fd (use)))', cil_rules)
        self.assertIn('(allow kernel_40 halium_domain (fd (use)))', cil_rules)
        self.assertIn('(allow kernel_40 vfat (file (read getattr open)))', cil_rules)
        self.assertNotIn('(allow kernel_40 kernel_40 (capability (sys_module', cil_rules)
        self.assertNotIn('(allow kernel_40 vendor_etc_file_40', cil_rules)
        self.assertNotIn('load_policy', cil_rules)
        self.assertNotIn('setenforce', cil_rules)
        self.assertNotIn('isolated_render', cil_rules)
        script = build_v41.v41_script('r3').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('v41r3_ready', script)
        self.assertIn('persist_gate_mnt_', script)
        self.assertIn('skip_adsp_missing_persist', script)
        self.assertIn('echo enabled > /sys/class/remoteproc/remoteproc1/recovery', script)
        self.assertIn('exec /bin/exec_con u:r:hoa_androidd:s0 /bin/hoa_touch_bridge', script)
        self.assertIn('size=96M tmpfs /root/data/vendor/halium-nv', script)

    def test_v41r4_sysfs_input_and_postboot_summary_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r4').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('v41r4_ready', script)
        self.assertIn("grep -q '^waffle-touchscreen$' /sys/class/input/input*/name", script)
        self.assertIn("grep -q '^touchpanel$' /sys/class/input/input*/name", script)
        self.assertIn('cat /sys/class/input/input*/name', script)
        self.assertIn('postboot_exec_con done_A', script)
        self.assertNotIn('/proc/bus/input/devices', script)

    def test_v41r5_135s_diag_telemetry_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r5').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('v41r5_ready', script)
        self.assertIn('st_htp_', script)
        self.assertIn('/proc/sys/kernel/hung_task_panic', script)
        self.assertIn('dt_${dpid}_', script)

    def test_v41r6_pm_wakelock_215s_stability_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r6').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('v41r6_ready', script)
        self.assertIn('hoa_sm8650_nosuspend', script)
        self.assertIn('/sys/power/wake_lock', script)
        self.assertIn('wakelock_ok_', script)
        self.assertIn('st_wl_', script)

    def test_v41r7_s2idle_and_ro_power_state_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r7').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('v41r7_ready', script)
        self.assertIn('echo s2idle > /root/sys/power/mem_sleep', script)
        self.assertIn('u:object_r:sysfs_state:s0 /root/tmp/.hoa_xattr/.hoa-ro-power-state', script)
        self.assertIn('bind_xattr_ro /root/tmp/.hoa_xattr/.hoa-ro-power-state /root/sys/power/state', script)
        self.assertIn('pm_guard_wl_', script)
        self.assertIn('hoa_sm8650_nosuspend', script)
        self.assertIn('st_wl_', script)

    def test_v41r8_sync_reboot_notifier_observer_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r8').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('insmod /hoa_boot_events_v41r8.ko', script)
        self.assertNotIn('insmod /hoa_boot_events_v41.ko', script)
        self.assertIn('v41r8_ready', script)
        src = (build_v41.SRC / 'observer/hoa_boot_events_v41r8.c').read_text()
        self.assertIn('register_reboot_notifier', src)
        self.assertIn('register_restart_handler', src)
        self.assertIn('register_pm_notifier', src)
        self.assertIn('panic_notifier_list', src)

    def test_v41r9_restart_handler_kmsg_ring_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r9').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('insmod /hoa_boot_events_v41r9.ko', script)
        self.assertIn('v41r9_ready', script)
        self.assertIn('sysrq_b_', script)
        src = (build_v41.SRC / 'observer/hoa_boot_events_v41r9.c').read_text()
        self.assertIn('RK_%s END', src)
        self.assertIn('RR_%s END', src)
        self.assertIn('kmsg_ring', src)

    def test_v41r10_proc2_sysrq_rebind_215s_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r10').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('insmod /hoa_boot_events_v41r9.ko', script)
        self.assertIn('v41r10_ready', script)
        self.assertIn('mount --bind /proc/1/root/dev/null /proc/1/root/proc/sysrq-trigger', script)
        self.assertIn('sysrq_b_', script)

    def test_v41r11_kernel_sw_watchdog_escalation_crit11_and_hilog_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r11').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('insmod /hoa_boot_events_v41r11.ko', script)
        self.assertIn('v41r11_ready', script)
        self.assertIn('v41r11 crit11 ', script)
        self.assertIn('v41r11 cmeta ', script)
        self.assertIn('v41r11 bstat ', script)
        self.assertIn('v41r11 hinit ', script)
        self.assertIn('hilog -t init,core,app', script)
        self.assertIn('*hoa-init*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*', script)
        self.assertIn('[ "$hcnt" -ge 96 ] && break', script)
        self.assertIn('init.sceneboard.finish', script)
        self.assertIn('hiviewdfx.bootfail.notify_state', script)
        self.assertIn('*ExecReboot*|*DoReboot*|*ServiceReap*', script)
        self.assertNotIn('--line-buffered', script)
        self.assertNotIn('mount --bind /proc/1/root/dev/null /proc/1/root/proc/sysrq-trigger', script)
        src = (build_v41.SRC / 'observer/hoa_boot_events_v41r11.c').read_text()
        self.assertIn('kernel-space software watchdog', src)
        self.assertIn('KERNEL_SW_WDT_MS      250000U', src)
        self.assertIn('KERNEL_SW_WDT_EMERG_MS 260000U', src)
        self.assertIn('static atomic_t wdt_stopping = ATOMIC_INIT(0);', src)
        # Stage 2 must be independently armed in module_init BEFORE Stage 1 workqueue
        init_fn = src[src.index('static int __init hoa_events_v41r11_init(void)'):src.index('static void __exit hoa_events_v41r11_exit(void)')]
        self.assertLess(init_fn.index('mod_timer(&emerg_wdt_timer'), init_fn.index('schedule_delayed_work(&sw_wdt_work'))
        # Module unload MUST set wdt_stopping and cancel sw_wdt_work BEFORE del_timer_sync(&emerg_wdt_timer)
        exit_fn = src[src.index('static void __exit hoa_events_v41r11_exit(void)'):]
        self.assertLess(exit_fn.index('atomic_set(&wdt_stopping, 1)'), exit_fn.index('cancel_delayed_work_sync(&sw_wdt_work)'))
        self.assertLess(exit_fn.index('cancel_delayed_work_sync(&sw_wdt_work)'), exit_fn.index('del_timer_sync(&emerg_wdt_timer)'))
        self.assertIn('kernel_restart(NULL)', src)
        self.assertIn('emergency_restart()', src)
        self.assertIn('swwdt_armed_250s_e260s', src)
        self.assertIn('SWWDT_250S_KERNEL_RESTART', src)
        self.assertIn('emit_svc(now, "reapa", tok, 0)', src)
        self.assertIn('emit_svc(now, "bstat", tok, 0)', src)
        for svc in ('accesstoken_service', 'accountmgr', 'param_watcher', 'privacy_service', 'storage_manager', 'bootdetector'):
            self.assertIn(svc, src)
        ev_ca = observer_trace.parse_svc7(b'SVC7 125000000 crit11 a_12345_12346_12347_12348_12349_12350 END')
        ev_cb = observer_trace.parse_svc7(b'SVC7 125000000 crit11 b_12351_12352_12353_12354_12355 END')
        ev_cm = observer_trace.parse_svc7(b'SVC7 126000000 cmeta accountmgr_p18821_s4512_r2 END')
        ev_bs = observer_trace.parse_svc7(b'SVC7 126500000 bstat ev_11111111110111101_bd0_ns0_bf0 END')
        ev_rp = observer_trace.parse_svc7(b'SVC7 127000000 reapa ServiceReap_accountmgr_pid_18821_sig_6 END')
        ev_h = observer_trace.parse_svc7(b'SVC7 130000000 hinitlog Init_INFO_ServiceReap_accountmgr END')
        for ev, kind in ((ev_ca, 'crit11'), (ev_cb, 'crit11'), (ev_cm, 'cmeta'), (ev_bs, 'bstat'), (ev_rp, 'reapa'), (ev_h, 'hinitlog')):
            self.assertIsNotNone(ev)
            self.assertEqual(ev['kind'], kind)

    def test_v41r12_lateinit_blindspot_and_first_packet_ring_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r12').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('insmod /hoa_boot_events_v41r12.ko', script)
        self.assertIn('v41r12_ready', script)
        self.assertIn('hilog -t init,core,app', script)
        self.assertIn('*hoa-init*|*v41r12*|*v41r11*|*v41r1*|*SVC7*|*AVC7*|*HOA5*|*kmsg*', script)
        self.assertIn('*DoRebootExt*', script)
        self.assertIn('*SCBCrash*', script)
        self.assertIn('*FreezeDetector*', script)
        self.assertIn('*faultData*', script)
        self.assertIn('[ "$hcnt" -ge 96 ] && break', script)
        self.assertNotIn('mount --bind /proc/1/root/dev/null /proc/1/root/proc/sysrq-trigger', script)
        src = (build_v41.SRC / 'observer/hoa_boot_events_v41r12.c').read_text()
        self.assertIn('LATE_REBOOT_START_US   30000000ULL', src)
        self.assertIn('LATE_INIT_START_US     120000000ULL', src)
        self.assertIn('reboot_late_count < 120', src)
        self.assertIn('emit_svc(now, "lateinit", tok, 2)', src)
        self.assertIn('copy_init_slug(', src)
        # First-packet RR_* must precede RK_* inside hoa_restart_cb
        rcb = src[src.index('static int hoa_restart_cb'):src.index('static int hoa_pm_cb')]
        self.assertLess(rcb.index('RR_%s END'), rcb.index('RK_%s END'))
        # Race-free Stage 2 init & exit order preserved
        init_fn = src[src.index('static int __init hoa_events_v41r12_init(void)'):src.index('static void __exit hoa_events_v41r12_exit(void)')]
        self.assertLess(init_fn.index('mod_timer(&emerg_wdt_timer'), init_fn.index('schedule_delayed_work(&sw_wdt_work'))
        exit_fn = src[src.index('static void __exit hoa_events_v41r12_exit(void)'):]
        self.assertLess(exit_fn.index('cancel_delayed_work_sync(&sw_wdt_work)'), exit_fn.index('del_timer_sync(&emerg_wdt_timer)'))
        ev_li = observer_trace.parse_svc7(b'SVC7 134900000 lateinit init_reboot.c_112_DoRebootPanic_panic END')
        self.assertIsNotNone(ev_li)
        self.assertEqual(ev_li['kind'], 'lateinit')

    def test_v41r13_appfreeze_faultlogger_and_sceneboard_wchan_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r13').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('insmod /hoa_boot_events_v41r12.ko', script)
        self.assertIn('v41r13_ready', script)
        self.assertIn('/proc/1/root/data/log/faultlog/faultlogger/appfreeze-*', script)
        self.assertIn('v41r11 cmeta fzm_', script)
        self.assertIn('v41r11 cmeta fzs_', script)
        self.assertIn('v41r11 cmeta sb_p', script)
        self.assertIn('*THREAD_BLOCK*', script)
        self.assertNotIn('mount --bind /proc/1/root/dev/null /proc/1/root/proc/sysrq-trigger', script)
        for sample in (
            b'SVC7 62100000 cmeta sb_p12345_w_binder_thread_read END',
            b'SVC7 77200000 cmeta fzm_Reason_THREAD_BLOCK_6S END',
            b'SVC7 77200000 cmeta fzs_00_1cc238_s_libipc_core.z.so_SendRequest END',
        ):
            ev = observer_trace.parse_svc7(sample)
            self.assertIsNotNone(ev)
            self.assertEqual(ev['kind'], 'cmeta')

    def test_v41r14_audio_peer_binder_and_overlayfs_forensic_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r14').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('insmod /hoa_boot_events_v41r12.ko', script)
        self.assertIn('v41r14_ready', script)
        self.assertIn('v41r11 cmeta sbp_', script)
        self.assertIn('v41r11 cmeta aud_vetc_', script)
        self.assertIn('v41r11 cmeta ahl_', script)
        self.assertIn('v41r11 cmeta asa_', script)
        self.assertNotIn('mount --bind /proc/1/root/dev/null /proc/1/root/proc/sysrq-trigger', script)
        for sample in (
            b'SVC7 62100000 cmeta sbb_out_218041_f17493_18003_t9412_0_c45 END',
            b'SVC7 62100000 cmeta sbp_9412_audio_server_futex_wait_queue END',
            b'SVC7 62100000 cmeta aud_apol_e1_s20015_unlabeled END',
            b'SVC7 62100000 cmeta ahl_AudioPolicy_adapter_primary_is_nullptr END',
        ):
            ev = observer_trace.parse_svc7(sample)
            self.assertIsNotNone(ev)
            self.assertEqual(ev['kind'], 'cmeta')

    def test_v41r15_zero_overlayfs_vendor_etc_audio_xattr_fix_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r15').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('insmod /hoa_boot_events_v41r12.ko', script)
        self.assertIn('v41r15_ready', script)
        self.assertNotIn('mount -t overlay', script)
        self.assertIn('/root/tmp/.hoa_xattr/v_etc/audio/${ax}', script)
        self.assertIn('v41r15_aud_dir_chk', script)
        self.assertIn('v41r15_aud_pol_chk', script)
        self.assertIn('v41r15_aud_con_chk', script)
        self.assertIn('v41r15_vetc_selinux_chk', script)
        # stage_con --copycon must only receive /root/... paths
        self.assertNotIn('stage_con --copycon /run/', script)
        self.assertIn('stage_con --copycon "$ve" "/root/tmp/.hoa_xattr/v_etc/${vb}"', script)
        self.assertNotIn('mount --bind /proc/1/root/dev/null /proc/1/root/proc/sysrq-trigger', script)

    def test_v41r16_zero_copy_large_vendor_etc_files_invariants(self):
        from tools.sm8650_port.dualboot import build_v41
        script = build_v41.v41_script('r16').decode()
        self.assertIn('/hoa_v41r3_sm8650.cil', script)
        self.assertIn('insmod /hoa_boot_events_v41r12.ko', script)
        self.assertIn('v41r16_ready', script)
        self.assertNotIn('mount -t overlay', script)
        self.assertIn('v41r16_vetc_stub', script)
        self.assertIn('v41r16_vetc_fbind', script)
        self.assertIn('"$vsz" -le 32768', script)
        self.assertIn('v41r15_aud_pol_chk', script)
        self.assertIn('v41r15_aud_con_chk', script)


if __name__=='__main__':
    unittest.main()
