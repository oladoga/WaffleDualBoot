"""Independent offline unit tests for HarmonyBoot C core, adaptive UI, and ARM64 ELF."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
HB_DIR = REPO / 'tools/sm8650_port/harmonyboot'
OUT_DIR = REPO / 'artifacts/harmonyboot'
HOST_BIN = OUT_DIR / 'harmonyboot'
TEST_BIN = OUT_DIR / 'hb_c_tests'
ARM64_BIN = OUT_DIR / 'harmonyboot.arm64'
STEP4_HOST_BIN = OUT_DIR / 'hb_step4_drm_probe'
STEP4_ARM64_BIN = OUT_DIR / 'hb_step4_drm_probe.arm64'
STEP4_SELECT_TEST = OUT_DIR / 'hb_step4_select_test'
STEP4_SELECT_ARM64 = OUT_DIR / 'hb_step4_select.arm64'
STEP4_DM_RM_ARM64 = OUT_DIR / 'hb_dm_remove.arm64'
STEP5_SELECT_TEST = OUT_DIR / 'hb_step5_select_test'
STEP5_SELECT_ARM64 = OUT_DIR / 'hb_step5_select.arm64'


class HarmonyBootCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(['make', '-C', str(HB_DIR), 'all', 'arm64'], check=True, capture_output=True)

    def test_step5_select_and_target_out_gates(self):
        """Step 5 dual-OS dispatcher must default to Android, support oneshot, and reject unsafe args."""
        self.assertTrue(STEP5_SELECT_TEST.is_file())
        elf = STEP5_SELECT_ARM64.read_bytes()
        self.assertEqual(elf[:4], b'\x7fELF')
        self.assertEqual(elf[4], 2)
        self.assertEqual(elf[18], 183)
        self.assertFalse(any(w in elf for w in (b'/Users/', b'/home/', b'/system/bin/linker64')))

        good_cfg = (
            'androidboot.mode = "normal"\n'
            'androidboot.slot_suffix = "_b"\n'
            'androidboot.vbmeta.device_state = "unlocked"\n'
            'androidboot.verifiedbootstate = "orange"\n'
        )
        cases = [
            ('rdinit=/sbin/hb_step5_select panic=5', good_cfg, 'default'),
            ('rdinit=/sbin/hb_step5_select hoa.next=hb-step5 panic=5', good_cfg, 'hb-step5'),
            ('rdinit=/sbin/hb_step5_select hoa.next=hb-step5 hoa.oneshot=harmony', good_cfg, 'hb-step5:harmony'),
            ('rdinit=/sbin/hb_step5_select hoa.next=hb-step5 hoa.oneshot=android', good_cfg, 'hb-step5:android'),
            ('rdinit=/sbin/hb_step5_select hoa.oneshot=harmony', good_cfg, 'orphan-oneshot'),
            ('rdinit=/sbin/hb_step5_select hoa.next=hb-step5 hoa.oneshot=linux', good_cfg, 'invalid-oneshot'),
            ('rdinit=/sbin/hb_step5_select hoa.next=hb-step5 enforcing=0', good_cfg, 'conflict'),
            ('rdinit=/sbin/hb_step5_select hoa.next=hb-step5 selinux=0', good_cfg, 'conflict'),
            ('rdinit=/sbin/hb_step5_select hoa.next=hb-step5',
             good_cfg.replace('"_b"', '"_a"'), 'bootconfig'),
        ]
        for cmd, cfg, expected in cases:
            r = subprocess.run([str(STEP5_SELECT_TEST), cmd, cfg], capture_output=True, text=True, check=True)
            self.assertEqual(r.stdout.strip(), expected, f'case {cmd!r}')

        with tempfile.TemporaryDirectory() as td:
            tout = Path(td) / 'target'
            r = subprocess.run(
                [str(HOST_BIN), '--no-usb', '--countdown-ms', '80', '--oneshot', 'harmony',
                 '--target-out', str(tout)],
                capture_output=True, text=True, check=True, timeout=5,
            )
            j = json.loads(r.stdout)
            self.assertTrue(j['ok'])
            self.assertEqual(j['target'], 'harmony')
            self.assertEqual(tout.read_text().strip(), 'harmony')

    def test_step4_select_and_dm_remove_gates(self):
        """Step 4 PID-1 dispatcher must default to Android and reject unsafe cmdlines/bootconfigs."""
        self.assertTrue(STEP4_SELECT_TEST.is_file())
        for b in (STEP4_SELECT_ARM64, STEP4_DM_RM_ARM64):
            elf = b.read_bytes()
            self.assertEqual(elf[:4], b'\x7fELF')
            self.assertEqual(elf[4], 2)
            self.assertEqual(elf[18], 183)
            self.assertFalse(any(w in elf for w in (b'/Users/', b'/home/', b'/system/bin/linker64')))

        good_cfg = (
            'androidboot.mode = "normal"\n'
            'androidboot.slot_suffix = "_b"\n'
            'androidboot.vbmeta.device_state = "unlocked"\n'
            'androidboot.verifiedbootstate = "orange"\n'
        )
        cases = [
            ('rdinit=/sbin/hb_step4_select panic=5', good_cfg, 'default'),
            ('rdinit=/sbin/hb_step4_select hoa.next=hb-step4 panic=5', good_cfg, 'hb-step4'),
            ('rdinit=/sbin/hb_step4_select hoa.next=hmos-ram', good_cfg, 'invalid-request'),
            ('rdinit=/sbin/hb_step4_select hoa.next=hb-step4 hoa.next=hb-step4', good_cfg, 'invalid-request'),
            ('rdinit=/sbin/hb_step4_select hoa.next=hb-step4 enforcing=0', good_cfg, 'conflict'),
            ('rdinit=/sbin/hb_step4_select hoa.next=hb-step4 selinux=0', good_cfg, 'conflict'),
            ('rdinit=/sbin/hb_step4_select hoa.next=hb-step4 hoa.usb=1', good_cfg, 'conflict'),
            ('rdinit=/sbin/hb_step4_select hoa.next=hb-step4',
             good_cfg.replace('"_b"', '"_a"'), 'bootconfig'),
            ('rdinit=/sbin/hb_step4_select hoa.next=hb-step4',
             good_cfg.replace('"normal"', '"charger"'), 'bootconfig'),
        ]
        for cmd, cfg, expected in cases:
            r = subprocess.run([str(STEP4_SELECT_TEST), cmd, cfg], capture_output=True, text=True, check=True)
            self.assertEqual(r.stdout.strip(), expected, f'case {cmd!r}')

    def test_c_unit_test_suite_passes(self):
        r = subprocess.run([str(TEST_BIN)], capture_output=True, text=True, check=True)
        self.assertIn('HB_C_TESTS_ALL_PASS', r.stdout)

    def test_arm64_static_elf_clean_and_no_private_paths(self):
        self.assertTrue(ARM64_BIN.is_file())
        data = ARM64_BIN.read_bytes()
        self.assertEqual(data[:4], b'\x7fELF')
        self.assertEqual(data[4], 2)       # ELF64
        self.assertEqual(data[18], 183)    # EM_AARCH64
        self.assertFalse(any(w in data for w in (b'/Users/', b'/home/')))
        # Ensure zero dynamic linker / INTERP dependency (pure static binary)
        self.assertNotIn(b'/system/bin/linker64', data)
        self.assertNotIn(b'libdrm.so', data)
        # Ensure zero hardcoded shared auth key string in build artifact
        self.assertNotIn(b'hb-default-key', data)
        self.assertNotIn(b'--auth-key ', data)

    def test_step4_minimal_drm_probe_host_and_arm64_elf(self):
        """Step 4 probe MUST stay minimal: simple text + color blocks ONLY, zero USB/keys/watchdog/menu."""
        self.assertTrue(STEP4_HOST_BIN.is_file())
        self.assertTrue(STEP4_ARM64_BIN.is_file())

        elf = STEP4_ARM64_BIN.read_bytes()
        self.assertEqual(elf[:4], b'\x7fELF')
        self.assertEqual(elf[4], 2)        # ELF64
        self.assertEqual(elf[18], 183)     # EM_AARCH64
        self.assertFalse(any(w in elf for w in (b'/Users/', b'/home/')))
        self.assertNotIn(b'/system/bin/linker64', elf)
        self.assertNotIn(b'libdrm.so', elf)
        # Strictly single-variable: zero USB gadget, zero evdev/keys, zero menu/watchdog
        for forbidden in (b'usb_gadget', b'ttyGS', b'hb-proto/1', b'/dev/input', b'HARMONYOS NEXT', b'watchdog'):
            self.assertNotIn(forbidden, elf)

        with tempfile.TemporaryDirectory() as td:
            ppm = Path(td) / 'step4.ppm'
            r = subprocess.run(
                [str(STEP4_HOST_BIN), '--sim-mem', '--width', '720', '--height', '1280',
                 '--hold-ms', '0', '--ppm', str(ppm)],
                capture_output=True, text=True, check=True, timeout=5,
            )
            out = json.loads(r.stdout)
            self.assertEqual(out['probe'], 'step4_minimal_drm')
            self.assertTrue(out['sim'])
            self.assertTrue(out['drm_ok'])
            self.assertEqual((out['width'], out['height']), (720, 1280))
            self.assertTrue(out['dropped_master'])
            self.assertTrue(out['fd_closed'])
            self.assertEqual(out['next_handoff'], 'android')

            raw = ppm.read_bytes()
            hdr = b'P6\n720 1280\n255\n'
            self.assertTrue(raw.startswith(hdr))
            pix = raw[len(hdr):]
            self.assertEqual(len(pix), 720 * 1280 * 3)
            # Background pixel #08090C, white text #F1F5F9, and all 3 color blocks present
            self.assertEqual(pix[:3], bytes((0x08, 0x09, 0x0C)))
            self.assertIn(bytes((0xF1, 0xF5, 0xF9)), pix)  # simple text rendered
            self.assertIn(bytes((0x25, 0x63, 0xEB)), pix)  # blue block
            self.assertIn(bytes((0x10, 0xB9, 0x81)), pix)  # emerald block
            self.assertIn(bytes((0x33, 0x41, 0x55)), pix)  # slate block

    def test_adaptive_multi_resolution_ppm_rendering_and_visual_diff(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            for w, h, expect_landscape in (
                (1440, 3168, False),
                (1080, 2400, False),
                (720, 1280, False),
                (1920, 1080, True),
            ):
                p_and = tdp / f'and_{w}x{h}.ppm'
                p_har = tdp / f'har_{w}x{h}.ppm'
                r1 = subprocess.run(
                    [str(HOST_BIN), '--render-ppm', str(p_and), '--width', str(w), '--height', str(h)],
                    capture_output=True, text=True, check=True,
                )
                j1 = json.loads(r1.stdout)
                self.assertTrue(j1['ok'])
                self.assertEqual(j1['oob_attempts'], 0)
                self.assertEqual(j1['landscape'], expect_landscape)

                r2 = subprocess.run(
                    [str(HOST_BIN), '--render-ppm', str(p_har), '--width', str(w), '--height', str(h),
                     '--select-harmony', '--hold', '--anomaly', 'Notice: Test banner'],
                    capture_output=True, text=True, check=True,
                )
                j2 = json.loads(r2.stdout)
                self.assertTrue(j2['ok'])
                self.assertEqual(j2['oob_attempts'], 0)

                raw1 = p_and.read_bytes()
                raw2 = p_har.read_bytes()
                hdr = f'P6\n{w} {h}\n255\n'.encode()
                self.assertTrue(raw1.startswith(hdr))
                self.assertEqual(len(raw1) - len(hdr), w * h * 3)
                # Corner pixel must be deep-black background #08090C
                self.assertEqual(raw1[len(hdr):len(hdr) + 3], bytes((0x08, 0x09, 0x0C)))
                # Selection + hold + anomaly must visually differ
                self.assertNotEqual(raw1, raw2)

    def test_faults_never_block_default_android_boot(self):
        r = subprocess.run(
            [str(HOST_BIN), '--countdown-ms', '150',
             '--fault-display', '--fault-input', '--fault-usb'],
            capture_output=True, text=True, check=True, timeout=5,
        )
        out = json.loads(r.stdout)
        self.assertTrue(out['ok'])
        self.assertEqual(out['target'], 'android')
        self.assertEqual(out['source'], 'timeout')
        self.assertFalse(out['display_ok'])
        self.assertFalse(out['input_ok'])
        self.assertLess(out['elapsed_ms'], 1200)
        self.assertEqual(out['steps'], [
            'usb_release', 'input_release', 'display_release', 'mount_cleanup', 'target_launch'
        ])

    def test_usb_independent_disable_switch(self):
        r = subprocess.run(
            [str(HOST_BIN), '--countdown-ms', '120', '--no-usb'],
            capture_output=True, text=True, check=True, timeout=5,
        )
        out = json.loads(r.stdout)
        self.assertTrue(out['ok'])
        self.assertFalse(out['usb_enabled'])
        self.assertEqual(out['target'], 'android')
        self.assertEqual(out['source'], 'timeout')

    def test_oneshot_harmony_skip_menu(self):
        r = subprocess.run(
            [str(HOST_BIN), '--no-usb', '--oneshot', 'harmony', '--oneshot-skip'],
            capture_output=True, text=True, check=True, timeout=5,
        )
        out = json.loads(r.stdout)
        self.assertTrue(out['ok'])
        self.assertEqual(out['target'], 'harmony')
        self.assertEqual(out['source'], 'oneshot')

    def test_usb_proto_reusable_without_boot_ui_or_state_modules(self):
        """Compiler-enforced decoupling: link ONLY hb_log+hb_proto+hb_usb_transport+hb_recovery."""
        stub = r'''
#include "hb_log.h"
#include "hb_proto.h"
#include "hb_usb_transport.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    hb_log_ring_t log;
    hb_log_init(&log);
    hb_proto_ctx_t p;
    hb_proto_handlers_t h = {0};
    hb_proto_init(&p, "RuntimeDiagSvc", "runtime_diag", "sm8650-waffle", "0.1.0",
                  NULL, NULL, &h, &log);
    char resp[512];
    assert(hb_proto_handle_line(&p, "{\"cmd\":\"hello\",\"protocol\":\"hb-proto/1\"}", 10, resp, sizeof(resp)));
    assert(strstr(resp, "\"service\":\"RuntimeDiagSvc\"") != NULL);
    assert(strstr(resp, "\"stage\":\"runtime_diag\"") != NULL);
    assert(strstr(resp, "\"device_id\":\"sm8650-waffle\"") != NULL);
    assert(strstr(resp, "\"session_id\":\"") != NULL);
    assert(strstr(resp, "\"auth_configured\":false") != NULL);
    hb_usb_transport_t u;
    hb_usb_init_disabled(&u);
    assert(u.state == HB_USB_STATE_DISABLED);
    hb_proto_clear(&p);
    puts("DECOUPLED_REUSE_OK");
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'diag_stub.c'
            exe = Path(td) / 'diag_stub'
            src.write_text(stub)
            subprocess.run(
                ['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                 '-I', str(HB_DIR),
                 str(HB_DIR / 'hb_log.c'), str(HB_DIR / 'hb_recovery.c'),
                 str(HB_DIR / 'hb_proto.c'), str(HB_DIR / 'hb_usb_transport.c'),
                 str(src), '-o', str(exe)],
                check=True, capture_output=True, text=True,
            )
            r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
            self.assertIn('DECOUPLED_REUSE_OK', r.stdout)


if __name__ == '__main__':
    unittest.main()
