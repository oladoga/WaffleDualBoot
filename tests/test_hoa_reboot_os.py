"""Unit tests for `tools/sm8650_port/hmos7/hoa_reboot_os.sh` (`TASK-10`).

Verifies byte-for-byte `HBO1` token generation, validation, clearing, and
single-use consumption interoperability with `tools/sm8650_port/harmonyboot/hb_oneshot.h`
and `tools/sm8650_port/harmonyboot/hb_switch.c`, plus safety guards and zero
private path leaks.
"""
import json
import os
import re
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools/sm8650_port/hmos7/hoa_reboot_os.sh'
HB_DIR = ROOT / 'tools/sm8650_port/harmonyboot'
HB_ONESHOT_H = HB_DIR / 'hb_oneshot.h'
HB_SWITCH_C = HB_DIR / 'hb_switch.c'


class TestHoaRebootOs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix='test_hoa_reboot_os_')
        td_p = Path(cls._td.name)
        cls.hb_switch_bin = td_p / 'hb_switch'
        cls.c_probe_bin = td_p / 'hb_oneshot_probe'

        subprocess.run(
            ['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
             str(HB_SWITCH_C), '-o', str(cls.hb_switch_bin)],
            check=True,
        )

        probe_c = td_p / 'hb_oneshot_probe.c'
        probe_c.write_text(
            '#include <assert.h>\n'
            '#include <stdio.h>\n'
            '#include <string.h>\n'
            '#include "hb_oneshot.h"\n'
            'int main(int argc, char **argv) {\n'
            '    if (argc < 3) return 2;\n'
            '    const char *mode = argv[1];\n'
            '    const char *root = argv[2];\n'
            '    hb_oneshot_record_t rec;\n'
            '    memset(&rec, 0, sizeof(rec));\n'
            '    if (strcmp(mode, "read") == 0) {\n'
            '        int rc = hb_oneshot_read_file(root, &rec);\n'
            '        printf("rc=%d target=%s origin=%s crc32=%08x\\n",\n'
            '               rc, hb_target_to_str(rec.target), rec.origin, rec.crc32);\n'
            '        return (rc == 1) ? 0 : 1;\n'
            '    }\n'
            '    if (strcmp(mode, "consume") == 0) {\n'
            '        int rc = hb_oneshot_consume_file(root, &rec);\n'
            '        printf("rc=%d target=%s origin=%s crc32=%08x\\n",\n'
            '               rc, hb_target_to_str(rec.target), rec.origin, rec.crc32);\n'
            '        return 0;\n'
            '    }\n'
            '    if (strcmp(mode, "write") == 0 && argc == 5) {\n'
            '        hb_oneshot_target_t t = hb_target_from_str(argv[3]);\n'
            '        int rc = hb_oneshot_write_file(root, t, argv[4]);\n'
            '        return (rc == 0) ? 0 : 1;\n'
            '    }\n'
            '    return 2;\n'
            '}\n',
            encoding='utf-8',
        )
        subprocess.run(
            ['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
             '-I', str(HB_DIR), str(probe_c), '-o', str(cls.c_probe_bin)],
            check=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def _run_sh(self, *args, env_extra=None, check=True):
        env = os.environ.copy()
        env['HOA_DETECT_OS_OVERRIDE'] = 'harmony'
        env['HOA_FORCE_PURE_SH_CRC32'] = '1'
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            ['/bin/sh', str(SCRIPT), *args],
            capture_output=True,
            text=True,
            env=env,
            check=check,
        )

    def test_script_syntax_permissions_and_zero_private_paths(self):
        self.assertTrue(SCRIPT.is_file())
        subprocess.run(['/bin/sh', '-n', str(SCRIPT)], check=True)
        priv_prefixes = ('/' + 'Users/', '/' + 'home/')
        for path in (SCRIPT, Path(__file__)):
            text = path.read_text(encoding='utf-8')
            for pref in priv_prefixes:
                self.assertNotIn(pref, text)
            self.assertIsNone(re.search(r'\b[0-9a-fA-F]{16}\b', text))
        script_text = SCRIPT.read_text(encoding='utf-8')
        for forbidden in ('/by-name/misc', '/by-name/boot_b', '/by-name/userdata'):
            self.assertNotIn(forbidden, script_text)

    def test_crc32_fastpath_and_pure_sh_fallback_parity(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            root_pure = td_p / 'root_pure'
            root_fast = td_p / 'root_fast'
            fake_bin = td_p / 'bin'
            root_pure.mkdir()
            root_fast.mkdir()
            fake_bin.mkdir()

            # Mock a toybox-compatible `crc32` binary in PATH + a broken `crc32` binary
            good_crc = fake_bin / 'crc32'
            good_crc.write_text(
                '#!/bin/sh\n'
                'exec python3 -c "import sys,zlib; '
                'sys.stdout.write(f\\"{zlib.crc32(sys.stdin.buffer.read())&0xffffffff:08x}\\\\n\\")"\n',
                encoding='utf-8',
            )
            good_crc.chmod(0o755)

            r_pure = self._run_sh('--set', 'harmony', '--root', str(root_pure), '--json',
                                  env_extra={'HOA_FORCE_PURE_SH_CRC32': '1'})
            r_fast = self._run_sh('--set', 'harmony', '--root', str(root_fast), '--json',
                                  env_extra={'HOA_FORCE_PURE_SH_CRC32': '0',
                                             'PATH': f"{fake_bin}:{os.environ.get('PATH', '')}"})
            self.assertEqual(
                (root_pure / 'vendor/harmonyboot/next_boot').read_bytes(),
                (root_fast / 'vendor/harmonyboot/next_boot').read_bytes(),
            )
            self.assertEqual(json.loads(r_pure.stdout)['crc32'], json.loads(r_fast.stdout)['crc32'])

            # Broken `crc32` binary that fails the "123456789" -> "cbf43926" self-test must
            # automatically fall back to pure-POSIX-sh IEEE 802.3 CRC32 without corruption!
            good_crc.write_text('#!/bin/sh\necho 00000000\n', encoding='utf-8')
            good_crc.chmod(0o755)
            root_fb = td_p / 'root_fb'
            root_fb.mkdir()
            self._run_sh('--set', 'harmony', '--root', str(root_fb), '--json',
                         env_extra={'HOA_FORCE_PURE_SH_CRC32': '0',
                                    'PATH': f"{fake_bin}:{os.environ.get('PATH', '')}"})
            self.assertEqual(
                (root_pure / 'vendor/harmonyboot/next_boot').read_bytes(),
                (root_fb / 'vendor/harmonyboot/next_boot').read_bytes(),
            )

    def test_bidirectional_wire_parity_with_hb_oneshot_h_and_hb_switch(self):
        vectors = [
            ('harmony', 'harmony'),
            ('android', 'harmony'),
            ('menu', 'hdc_cli-01'),
            ('harmony', 'a'),
            ('android', 'a1234567890_bcdefghijklm'),  # max 24-char origin
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'hmos_data'
            root.mkdir()

            # 1. Script writes -> Python zlib + C hb_oneshot.h + C hb_switch verify & consume
            for target, origin in vectors:
                r = self._run_sh('--set', target, '--origin', origin, '--root', str(root), '--json')
                res = json.loads(r.stdout)
                self.assertTrue(res['ok'])
                self.assertEqual(res['target'], target)
                self.assertEqual(res['origin'], origin)
                self.assertFalse(res['reboot'])

                token_file = root / 'vendor/harmonyboot/next_boot'
                self.assertTrue(token_file.is_file())
                self.assertFalse(token_file.is_symlink())
                raw = token_file.read_bytes()
                exp_body = f'magic=HBO1\ntarget={target}\norigin={origin}\n'.encode('ascii')
                exp_crc = f'{zlib.crc32(exp_body) & 0xFFFFFFFF:08x}'
                self.assertEqual(raw, exp_body + f'crc32={exp_crc}\n'.encode('ascii'))
                self.assertEqual(res['crc32'], exp_crc)

                # C hb_oneshot_read_file directly validates
                c_read = subprocess.check_output(
                    [str(self.c_probe_bin), 'read', str(root)], text=True
                ).strip()
                self.assertEqual(c_read, f'rc=1 target={target} origin={origin} crc32={exp_crc}')

                # C hb_switch --status --json validates
                c_st = json.loads(subprocess.check_output(
                    [str(self.hb_switch_bin), '--status', '--root', str(root), '--json'],
                    text=True,
                ))
                self.assertEqual(c_st['state'], 'pending')
                self.assertEqual(c_st['pending_target'], target)
                self.assertEqual(c_st['origin'], origin)
                self.assertEqual(c_st['crc32'], exp_crc)

                # Early-boot PID-1 equivalent: C `hb_switch --consume --root <root>`
                c_cons1 = subprocess.check_output(
                    [str(self.hb_switch_bin), '--consume', '--root', str(root)],
                    text=True,
                ).strip()
                c_cons2 = subprocess.check_output(
                    [str(self.hb_switch_bin), '--consume', '--root', str(root)],
                    text=True,
                ).strip()
                self.assertEqual(c_cons1, target)
                self.assertEqual(c_cons2, 'none')
                self.assertFalse(token_file.exists())

            # 2. Reverse direction: C hb_switch writes -> hoa_reboot_os.sh --status & --consume
            for target, origin in vectors:
                subprocess.run(
                    [str(self.hb_switch_bin), '--set', target, '--origin', origin, '--root', str(root)],
                    check=True, capture_output=True, text=True,
                )
                st = json.loads(self._run_sh('status', '--root', str(root), '--json').stdout)
                self.assertEqual(st['state'], 'pending')
                self.assertEqual(st['pending_target'], target)
                self.assertEqual(st['origin'], origin)

                cons1 = self._run_sh('consume', '--root', str(root)).stdout.strip()
                cons2 = self._run_sh('consume', '--root', str(root)).stdout.strip()
                self.assertEqual(cons1, target)
                self.assertEqual(cons2, 'none')
                self.assertFalse((root / 'vendor/harmonyboot/next_boot').exists())

    def test_shorthand_clear_and_default_origin(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'hmos_data'
            root.mkdir()

            # Idle status initially
            st0 = json.loads(self._run_sh('--status', '--root', str(root), '--json').stdout)
            self.assertEqual(st0['state'], 'idle')
            self.assertEqual(st0['pending_target'], 'none')
            self.assertEqual(st0['os'], 'harmony')

            # Positional shorthand `hoa_reboot_os.sh harmony --root ...` defaults origin to `harmony`
            r = self._run_sh('harmony', '--root', str(root), '--json')
            res = json.loads(r.stdout)
            self.assertEqual(res['target'], 'harmony')
            self.assertEqual(res['origin'], 'harmony')

            # Clear is idempotent
            clr1 = json.loads(self._run_sh('clear', '--root', str(root), '--json').stdout)
            clr2 = json.loads(self._run_sh('--clear', '--root', str(root), '--json').stdout)
            self.assertTrue(clr1['ok'])
            self.assertTrue(clr2['ok'])
            self.assertFalse((root / 'vendor/harmonyboot/next_boot').exists())

    def test_rejects_invalid_inputs_corrupt_tokens_and_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'hmos_data'
            root.mkdir()

            # 1. Invalid targets & origins must exit 2 and never create a token
            for bad_args in (
                ('--set', 'bootloader', '--root', str(root)),
                ('--set', 'fastboot', '--root', str(root)),
                ('--set', 'harmony', '--origin', 'UPPER', '--root', str(root)),
                ('--set', 'harmony', '--origin', 'bad/slash', '--root', str(root)),
                ('--set', 'harmony', '--origin', 'a' * 25, '--root', str(root)),
                ('--set', 'harmony', '--origin', '', '--root', str(root)),
            ):
                p = self._run_sh(*bad_args, check=False)
                self.assertEqual(p.returncode, 2, msg=f'args={bad_args} stderr={p.stderr}')
                self.assertFalse((root / 'vendor/harmonyboot/next_boot').exists())

            hb_dir = root / 'vendor/harmonyboot'
            hb_dir.mkdir(parents=True)
            tok = hb_dir / 'next_boot'

            # 2. Corrupt tokens: bad CRC, uppercase CRC, extra trailing LF, extra line, NUL byte, >256B
            valid_body = b'magic=HBO1\ntarget=harmony\norigin=harmony\n'
            valid_crc = f'{zlib.crc32(valid_body) & 0xFFFFFFFF:08x}'.encode('ascii')
            bad_payloads = [
                valid_body + b'crc32=deadbeef\n',
                valid_body + b'crc32=' + valid_crc.upper() + b'\n',
                valid_body + b'crc32=' + valid_crc + b'\n\n',
                valid_body + b'extra=1\ncrc32=' + valid_crc + b'\n',
                b'magic=HBO1\x00\ntarget=harmony\norigin=harmony\ncrc32=' + valid_crc + b'\n',
                b'A' * 300,
            ]
            for payload in bad_payloads:
                tok.write_bytes(payload)
                st = json.loads(self._run_sh('--status', '--root', str(root), '--json').stdout)
                self.assertEqual(st['state'], 'corrupt')
                self.assertEqual(st['pending_target'], 'none')
                # Consume must return `none` AND unconditionally unlink the bad token
                cons = self._run_sh('--consume', '--root', str(root)).stdout.strip()
                self.assertEqual(cons, 'none')
                self.assertFalse(tok.exists())

            # 3. Symlink at next_boot is rejected as corrupt and unlinked by consume
            decoy = Path(td) / 'decoy.txt'
            decoy.write_text('keep_me', encoding='utf-8')
            tok.symlink_to(decoy)
            st = json.loads(self._run_sh('--status', '--root', str(root), '--json').stdout)
            self.assertEqual(st['state'], 'corrupt')
            cons = self._run_sh('--consume', '--root', str(root)).stdout.strip()
            self.assertEqual(cons, 'none')
            self.assertFalse(tok.is_symlink())
            self.assertTrue(decoy.is_file())

            # 4. Symlink at <root>/vendor/harmonyboot is rejected on write
            hb_dir.rmdir()
            hb_dir.symlink_to(Path(td))
            p = self._run_sh('--set', 'harmony', '--root', str(root), check=False)
            self.assertNotEqual(p.returncode, 0)

    def test_reboot_safety_guard_and_mock_reboot_hook(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'hmos_data'
            root.mkdir()
            marker = Path(td) / 'reboot_called.txt'

            # 1. Custom `--root` with `--reboot` and no HOA_REBOOT_CMD refuses live host reboot (rc=3)
            #    while still leaving the verified HBO1 token armed on disk!
            p = self._run_sh('--set', 'harmony', '--root', str(root), '--reboot', check=False)
            self.assertEqual(p.returncode, 3)
            c_read = subprocess.check_output(
                [str(self.c_probe_bin), 'read', str(root)], text=True
            ).strip()
            self.assertIn('rc=1 target=harmony origin=harmony', c_read)

            # 2. With HOA_REBOOT_CMD hook, `--reboot` arms token AND invokes hook cleanly (rc=0)
            p2 = self._run_sh(
                '--set', 'android', '--root', str(root), '--reboot', '--json',
                env_extra={'HOA_REBOOT_CMD': f'printf reboot_ok > "{marker}"'},
            )
            res2 = json.loads(p2.stdout)
            self.assertTrue(res2['ok'])
            self.assertEqual(res2['target'], 'android')
            self.assertTrue(res2['reboot'])
            self.assertEqual(marker.read_text(encoding='utf-8'), 'reboot_ok')


if __name__ == '__main__':
    unittest.main()
