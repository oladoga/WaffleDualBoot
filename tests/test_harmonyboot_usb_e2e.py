"""Independent E2E simulated-device tests for HarmonyBoot USB protocol, HMAC key hygiene & macOS Host CLI.

Exercises the REAL compiled C harmonyboot binary over real POSIX PTYs against
tools/sm8650_port/harmonyboot/host_cli.py (zero physical phone operations).
"""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO = Path(__file__).resolve().parents[1]
HB_DIR = REPO / 'tools/sm8650_port/harmonyboot'
HOST_BIN = REPO / 'artifacts/harmonyboot/harmonyboot'
CLI_SCRIPT = HB_DIR / 'host_cli.py'

sys.path.insert(0, str(HB_DIR))
import host_cli  # noqa: E402


def gen_key_via_cli(dest: Path) -> tuple[dict, str]:
    r = subprocess.run(
        [sys.executable, '-B', str(CLI_SCRIPT), 'keygen', '-o', str(dest)],
        capture_output=True, text=True, check=True, timeout=5,
    )
    meta = json.loads(r.stdout)
    raw_key = dest.read_text(encoding='utf-8').strip()
    # Keygen MUST NEVER print secret material to stdout/stderr
    assert raw_key not in r.stdout and raw_key not in r.stderr
    return meta, raw_key


class HarmonyBootUsbE2ETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(['make', '-C', str(HB_DIR), 'host'], check=True, capture_output=True)

    def test_keygen_security_boundaries_and_bad_perm_rejection(self):
        # 1. Refuses to generate key inside Git worktree
        inside_git = REPO / 'artifacts/harmonyboot/should_never_exist.key'
        r_bad = subprocess.run(
            [sys.executable, '-B', str(CLI_SCRIPT), 'keygen', '-o', str(inside_git)],
            capture_output=True, text=True, timeout=5,
        )
        self.assertNotEqual(r_bad.returncode, 0)
        self.assertEqual(json.loads(r_bad.stdout)['error'], 'ERR_UNSAFE_KEY_PATH')
        self.assertFalse(inside_git.exists())

        with tempfile.TemporaryDirectory() as td:
            kp = Path(td) / 'device_waffle.key'
            meta, raw_key = gen_key_via_cli(kp)
            self.assertTrue(meta['ok'])
            self.assertEqual(meta['key_bits'], 256)
            self.assertEqual(meta['mode'], '0600')
            self.assertEqual(len(raw_key), 64)
            self.assertEqual(stat.S_IMODE(os.stat(kp).st_mode), 0o600)

            # 2. Host CLI refuses 0644 world-readable key file
            os.chmod(kp, 0o644)
            with self.assertRaises(host_cli.HarmonyBootError) as cm:
                host_cli.load_key_file(str(kp))
            self.assertEqual(cm.exception.code, 'ERR_INSECURE_KEY_PERM')

            # 3. Device binary refuses 0644 key file and fails closed (ERR_AUTH_NOT_CONFIGURED)
            pty_link = str(Path(td) / 'hb_badperm_acm0')
            proc = subprocess.Popen(
                [str(HOST_BIN), '--countdown-ms', '800',
                 '--sim-pty-link', pty_link,
                 '--auth-key-file', str(kp)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                with host_cli.HarmonyBootClient(
                    glob_pattern=pty_link, auth_key=raw_key, io_timeout_s=2.0, poll_ms=20
                ) as cli:
                    hello = cli.connect(wait=True, wait_timeout_s=4.0)
                    self.assertTrue(hello['auth_required'])
                    self.assertFalse(hello['auth_configured'])
                    with self.assertRaises(host_cli.HarmonyBootError) as cm2:
                        cli.hold(retries=0)
                    self.assertEqual(cm2.exception.code, 'ERR_AUTH_NOT_CONFIGURED')
                stdout, stderr = proc.communicate(timeout=5.0)
                self.assertEqual(proc.returncode, 0, stderr)
                summary = json.loads(stdout)
                self.assertEqual(summary['target'], 'android')
                self.assertEqual(summary['source'], 'timeout')
                self.assertNotIn(raw_key, stdout)
                self.assertNotIn(raw_key, stderr)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2)

    def test_full_8_commands_authenticated_e2e_and_clean_handoff_no_secret_leak(self):
        with tempfile.TemporaryDirectory() as td:
            kp = Path(td) / 'waffle_per_device.key'
            _, raw_key = gen_key_via_cli(kp)
            pty_link = str(Path(td) / 'hb_acm0')
            proc = subprocess.Popen(
                [str(HOST_BIN), '--countdown-ms', '4000',
                 '--sim-pty-link', pty_link,
                 '--auth-key-file', str(kp),
                 '--anomaly', 'Notice: Simulated previous power loss'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                with host_cli.HarmonyBootClient(
                    glob_pattern=pty_link, auth_key_file=str(kp), io_timeout_s=2.0, poll_ms=25
                ) as cli:
                    hello = cli.connect(wait=True, wait_timeout_s=5.0)
                    self.assertTrue(hello['ok'])
                    self.assertEqual(hello['protocol'], 'hb-proto/1')
                    self.assertEqual(hello['service'], 'HarmonyBoot')
                    self.assertEqual(hello['stage'], 'boot_selector')
                    self.assertEqual(hello['device_id'], 'sm8650-waffle')
                    self.assertEqual(len(hello['session_id']), 16)
                    self.assertEqual(len(hello['session_nonce']), 32)
                    self.assertTrue(hello['auth_required'])
                    self.assertTrue(hello['auth_configured'])
                    self.assertIn('boot_control', hello['capabilities'])

                    st1 = cli.status()
                    self.assertEqual(st1['stage'], 'boot_selector')
                    self.assertEqual(st1['device_id'], 'sm8650-waffle')
                    self.assertEqual(st1['session_id'], hello['session_id'])
                    self.assertEqual(st1['phase'], 'countdown')
                    self.assertEqual(st1['default_os'], 'android')
                    self.assertFalse(st1['persistence_available'])
                    self.assertFalse(st1['auto_rollback_supported'])
                    self.assertIn('Simulated previous power loss', st1['anomaly'])

                    ls = cli.list_systems()
                    ids = [s['id'] for s in ls['systems']]
                    self.assertEqual(ids, ['android', 'harmony'])

                    h = cli.hold()
                    self.assertEqual(h['phase'], 'held')
                    st_h1 = cli.status()
                    time.sleep(0.25)
                    st_h2 = cli.status()
                    self.assertEqual(st_h2['phase'], 'held')
                    self.assertEqual(st_h1['remaining_ms'], st_h2['remaining_ms'])

                    logs = cli.logs(since_seq=1, limit=32)
                    self.assertTrue(logs['ok'])
                    self.assertGreaterEqual(len(logs['entries']), 3)
                    # Secret key MUST NEVER leak into selector ring-buffer logs
                    self.assertNotIn(raw_key, json.dumps(logs))

                    res = cli.resume()
                    self.assertEqual(res['phase'], 'countdown')

                    # Unauthorized shell attempt MUST be rejected
                    with self.assertRaises(host_cli.HarmonyBootError) as cm:
                        cli.send_command('sh', retries=0)
                    self.assertEqual(cm.exception.code, 'ERR_UNKNOWN_CMD')

                    # Boot HarmonyOS NEXT
                    bt = cli.boot('harmony')
                    self.assertTrue(bt['ok'])
                    self.assertEqual(bt['target'], 'harmony')
                    self.assertEqual(bt['phase'], 'booting')

                stdout, stderr = proc.communicate(timeout=5.0)
                self.assertEqual(proc.returncode, 0, stderr)
                self.assertNotIn(raw_key, stdout)
                self.assertNotIn(raw_key, stderr)
                summary = json.loads(stdout)
                self.assertTrue(summary['ok'])
                self.assertEqual(summary['target'], 'harmony')
                self.assertEqual(summary['source'], 'usb_cmd')
                self.assertTrue(summary['usb_fd_closed'])
                self.assertTrue(summary['usb_gadget_unbound'])
                self.assertTrue(summary['auth_secret_scrubbed'])
                self.assertTrue(summary['input_released'])
                self.assertTrue(summary['display_released'])
                self.assertTrue(summary['temp_mounts_cleaned'])
                self.assertEqual(summary['oob_attempts'], 0)
                self.assertEqual(summary['steps'], [
                    'usb_release', 'input_release', 'display_release', 'mount_cleanup', 'target_launch'
                ])
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2)

    def test_auth_key_fd_pipe_delivery_and_pre_listening_delayed_usb(self):
        """Pass key over anonymous pipe fd (zero secret on argv/disk) while Host CLI pre-listens."""
        with tempfile.TemporaryDirectory() as td:
            kp = Path(td) / 'pipe_device.key'
            _, raw_key = gen_key_via_cli(kp)
            pty_link = str(Path(td) / 'hb_delayed_acm0')
            cli_holder: dict[str, object] = {}

            def run_prelistener():
                r = subprocess.run(
                    [sys.executable, '-B', str(CLI_SCRIPT),
                     '--glob', pty_link, '--wait', '--timeout', '6.0',
                     '--poll-ms', '20', '--auth-key-file', str(kp),
                     'watch', '--auto-hold'],
                    capture_output=True, text=True, timeout=10,
                )
                cli_holder['rc'] = r.returncode
                cli_holder['stdout'] = r.stdout
                cli_holder['stderr'] = r.stderr

            t = threading.Thread(target=run_prelistener)
            t.start()
            time.sleep(0.15)  # Host CLI is already waiting before phone boots!

            r_fd, w_fd = os.pipe()
            os.write(w_fd, (raw_key + '\n').encode('ascii'))
            os.close(w_fd)
            proc = subprocess.Popen(
                [str(HOST_BIN), '--countdown-ms', '1500', '--usb-delay-ms', '450',
                 '--sim-pty-link', pty_link, '--auth-key-fd', str(r_fd)],
                pass_fds=(r_fd,),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            os.close(r_fd)
            try:
                t.join(timeout=8.0)
                self.assertFalse(t.is_alive())
                self.assertEqual(cli_holder['rc'], 0, cli_holder.get('stderr'))
                watch_out = json.loads(str(cli_holder['stdout']))
                self.assertTrue(watch_out['ok'])
                self.assertEqual(watch_out['stage'], 'boot_selector')
                self.assertEqual(watch_out['device_id'], 'sm8650-waffle')
                self.assertEqual(len(watch_out['session_id']), 16)
                self.assertEqual(watch_out['status']['phase'], 'held')
                self.assertNotIn(raw_key, str(cli_holder['stdout']))

                r_boot = subprocess.run(
                    [sys.executable, '-B', str(CLI_SCRIPT),
                     '--port', pty_link, '--auth-key-file', str(kp), 'boot', 'android'],
                    capture_output=True, text=True, check=True, timeout=5,
                )
                boot_out = json.loads(r_boot.stdout)
                self.assertTrue(boot_out['ok'])
                self.assertEqual(boot_out['target'], 'android')

                stdout, stderr = proc.communicate(timeout=5.0)
                self.assertEqual(proc.returncode, 0, stderr)
                summary = json.loads(stdout)
                self.assertEqual(summary['target'], 'android')
                self.assertEqual(summary['source'], 'usb_cmd')
                self.assertTrue(summary['auth_secret_scrubbed'])
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2)

    def test_wrong_auth_key_rejected_via_cli(self):
        with tempfile.TemporaryDirectory() as td:
            real_kp = Path(td) / 'real.key'
            wrong_kp = Path(td) / 'wrong.key'
            gen_key_via_cli(real_kp)
            gen_key_via_cli(wrong_kp)
            pty_link = str(Path(td) / 'hb_auth_acm0')
            proc = subprocess.Popen(
                [str(HOST_BIN), '--countdown-ms', '3000',
                 '--sim-pty-link', pty_link, '--auth-key-file', str(real_kp)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                r = subprocess.run(
                    [sys.executable, '-B', str(CLI_SCRIPT),
                     '--glob', pty_link, '--wait', '--timeout', '4.0',
                     '--auth-key-file', str(wrong_kp), 'hold'],
                    capture_output=True, text=True, timeout=6,
                )
                self.assertNotEqual(r.returncode, 0)
                err = json.loads(r.stdout)
                self.assertFalse(err['ok'])
                self.assertEqual(err['error'], 'ERR_UNAUTHORIZED')

                r2 = subprocess.run(
                    [sys.executable, '-B', str(CLI_SCRIPT),
                     '--port', pty_link, '--auth-key-file', str(real_kp), 'boot', 'android'],
                    capture_output=True, text=True, check=True, timeout=5,
                )
                self.assertTrue(json.loads(r2.stdout)['ok'])
                proc.communicate(timeout=5.0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2)

    def test_auto_reconnect_across_simulated_restart_updates_session_id(self):
        """Simulate transient PTY drop and verify auto-reconnect obtains fresh session_id & nonce."""
        with tempfile.TemporaryDirectory() as td:
            kp = Path(td) / 'reconn.key'
            gen_key_via_cli(kp)
            pty_link = str(Path(td) / 'hb_reconn_acm0')
            p1 = subprocess.Popen(
                [str(HOST_BIN), '--countdown-ms', '4000',
                 '--sim-pty-link', pty_link, '--auth-key-file', str(kp)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            p2 = None
            try:
                cli = host_cli.HarmonyBootClient(
                    glob_pattern=pty_link, auth_key_file=str(kp), io_timeout_s=1.0, poll_ms=20
                )
                with cli:
                    h1 = cli.connect(wait=True, wait_timeout_s=4.0)
                    self.assertTrue(h1['ok'])
                    sess1 = cli.session_id
                    nonce1 = cli.session_nonce

                    p1.kill()
                    p1.wait(timeout=2)
                    if os.path.lexists(pty_link):
                        os.unlink(pty_link)
                    p2 = subprocess.Popen(
                        [str(HOST_BIN), '--countdown-ms', '4000', '--usb-delay-ms', '200',
                         '--sim-pty-link', pty_link, '--auth-key-file', str(kp)],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    )
                    st = cli.status(retries=2)
                    self.assertTrue(st['ok'])
                    self.assertEqual(st['phase'], 'countdown')
                    self.assertGreaterEqual(cli.reconnect_count, 1)
                    self.assertNotEqual(cli.session_id, sess1)
                    self.assertNotEqual(cli.session_nonce, nonce1)
                    self.assertEqual(st['session_id'], cli.session_id)
                    cli.boot('android')
                p2.communicate(timeout=5.0)
            finally:
                for p in (p1, p2):
                    if p is not None and p.poll() is None:
                        p.kill()
                        p.wait(timeout=2)


if __name__ == '__main__':
    unittest.main()
