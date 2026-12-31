"""Unit tests for ADR-002 Phase 3 (Commercial HarmonyOS 6 ALN-AL00 on OnePlus 12 SM8650).

Covers:
  - Zero-KMI-drift 6.1.157 CodeSign + XPM + fs-verity (V12 fix) kernel patcher invariants
  - Commercial Adreno 750 EGL (59 exports), 17-slot QTI Gralloc 4 Buffer VDI, and
    59-symbol QTI Composer3 Display Composer VDI C bridges
  - Zero-Android-touch EROFS storage trimmer & 6.80 GiB super budget evaluator
  - Commercial /chip_prod ext4 overlay config generator & UHDF HCS hosts
  - init-waffle-hmos6.sh syntax & dual-boot / anti-900E safety guards
  - Strict sanitization check across all Phase 3 repo files
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import stat
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from tools.sm8650_port.hmos6_waffle import build_hmos6_chip_prod as chip_prod
from tools.sm8650_port.hmos6_waffle import hmos6_storage_trimmer as trimmer
from tools.sm8650_port.hmos6_waffle import patch_hmos6_hybris_display as hmos6_disp
from tools.sm8650_port.kernel import sm8650_hmos6_codesign_xpm_patcher as kpatch

REPO_ROOT = Path(__file__).resolve().parents[1]
HMOS6_DIR = REPO_ROOT / "tools/sm8650_port/hmos6_waffle"


class TestHmos6KernelPatcher(unittest.TestCase):
    def test_protected_headers_complete(self):
        required = {
            "include/linux/mm_types.h",
            "include/linux/page-flags.h",
            "include/linux/lsm_hook_defs.h",
            "include/linux/fs.h",
            "include/linux/sched.h",
            "drivers/android/binder_internal.h",
            "include/linux/dma-buf.h",
            "include/linux/cgroup.h",
            "include/linux/oid_registry.h",
        }
        self.assertTrue(required.issubset(set(kpatch.PROTECTED_HEADERS)))

    def test_xpm_kmi_store_has_zero_ksymtab_exports(self):
        self.assertNotIn("EXPORT_SYMBOL", kpatch.XPM_KMI_STORE_C)
        self.assertNotIn("EXPORT_SYMBOL", kpatch.LITE_VENDOR_HOOKS_H)
        for sym in (
            "xpm_kmi_get_region",
            "xpm_kmi_set_region",
            "xpm_kmi_get_pcs",
            "xpm_kmi_set_pcs",
            "xpm_kmi_clear_mm",
            "xpm_kmi_clear_page",
            "xpm_kmi_call_mmap_region_fn",
        ):
            self.assertIn(sym, kpatch.XPM_KMI_STORE_H)
            self.assertIn(sym, kpatch.XPM_KMI_STORE_C)

    def test_v12_cold_reload_and_private_ownerid_der_present(self):
        src = (REPO_ROOT / "tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py").read_text(encoding="utf-8")
        self.assertIn("Reserved bits set in code sign descriptor", src)
        self.assertIn("0x2b, 0x06, 0x01, 0x04, 0x01, 0x8f, 0x5b", src)
        self.assertIn("0x02, 0x82, 0x78, 0x01, 0x04, 0x01", src)
        self.assertIn("void __init xpm_register_security_hooks(void)", src)


class TestHmos6VdiAndEglBridges(unittest.TestCase):
    def test_libhvgr_adreno_59_egl_exports_and_env(self):
        txt = (HMOS6_DIR / "hmos6_libhvgr_adreno.c").read_text(encoding="utf-8")
        exports = re.findall(r"EXPORT\s+[^\n{(]+\b(egl[A-Za-z0-9_]+)\s*\(", txt)
        self.assertEqual(len(exports), 59)
        for env_key in ("LIBEGL", "LIBGLESV2", "HYBRIS_EGLPLATFORM", "HYBRIS_EGLPLATFORM_DIR", "HYBRIS_LINKER_DIR", "HYBRIS_LD_LIBRARY_PATH"):
            self.assertIn(f'"{env_key}"', txt)

    def test_buffer_vdi_17_slot_vtable(self):
        txt = (HMOS6_DIR / "hmos6_buffer_vdi_hybris.c").read_text(encoding="utf-8")
        self.assertIn("g_hmos6_buffer_vtable[17]", txt)
        self.assertIn("EXPORT void *CreateDisplayBufferVdi(void)", txt)
        self.assertIn("EXPORT void DestroyDisplayBufferVdi(void *vdi)", txt)
        self.assertIn("proxy_get_image_layout", txt)
        self.assertIn("proxy_is_support_alloc_passthrough", txt)
        self.assertIn("proxy_realloc_mem", txt)

    def test_composer_vdi_59_plain_c_exports(self):
        txt = (HMOS6_DIR / "hmos6_composer_vdi_hybris.c").read_text(encoding="utf-8")
        exports = re.findall(r"EXPORT\s+int32_t\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", txt)
        self.assertEqual(len(exports), 59)
        for must_have in (
            "RegHotPlugCallback",
            "GetDisplayCapability",
            "GetDisplaySupportedModes",
            "GetDisplaySupportedModesExt",
            "SetDisplayModeAsync",
            "GetDisplayVBlankPeriod",
            "Commit",
            "RegHwcEventCallback",
        ):
            self.assertIn(must_have, exports)


class TestHmos6StorageAndConfig(unittest.TestCase):
    def test_audio_policy_exact_paths_preserved_and_models_still_trimmed(self):
        keep = trimmer.VENDOR_KEEP_EXACT_PATHS
        self.assertEqual(
            keep,
            (
                "/etc/audio",
                "/etc/audio/audio_policy_config.xml",
                "/etc/audio/audio_concurrency_config.xml",
            ),
        )
        for path in keep:
            self.assertFalse(trimmer._is_trimmed(path, trimmer.VENDOR_TRIM_PREFIXES, keep))
        # The Kirin AI codec/model payloads in the same directory stay trimmed.
        for path in (
            "/etc/audio/aicodec",
            "/etc/audio/aicodec/QuantizerCodebook.bin",
            "/etc/audio/aicodec/decoder_jm.om",
            "/etc/audio/aicodec/encoder_jm.om",
            "/etc/audio/aipnr.omc",
            "/etc/audio/encoder.om",
            "/etc/audio/reg.omc",
            "/etc/audio/audio_policy_config.xml.bak",
            "/etc/audio/sub/audio_policy_config.xml",
        ):
            self.assertTrue(trimmer._is_trimmed(path, trimmer.VENDOR_TRIM_PREFIXES, keep), path)
        # Exact keep paths never leak into sibling dirs or other trim prefixes.
        self.assertFalse(trimmer._is_trimmed("/etc/audio_extra/audio_policy_config.xml", trimmer.VENDOR_TRIM_PREFIXES, keep))
        self.assertTrue(trimmer._is_trimmed("/etc/camera/sensor.bin", trimmer.VENDOR_TRIM_PREFIXES, keep))
        self.assertTrue(trimmer._is_trimmed("/etc/models/foo.bin", trimmer.VENDOR_TRIM_PREFIXES, keep))
        # Default calls preserve the audio XMLs; explicit empty keep_paths keeps legacy behavior.
        self.assertFalse(trimmer._is_trimmed("/etc/audio", trimmer.VENDOR_TRIM_PREFIXES))
        self.assertFalse(trimmer._is_trimmed("/etc/audio/audio_policy_config.xml", trimmer.VENDOR_TRIM_PREFIXES))
        self.assertTrue(trimmer._is_trimmed("/etc/audio/aipnr.omc", trimmer.VENDOR_TRIM_PREFIXES))
        self.assertTrue(trimmer._is_trimmed("/etc/audio", trimmer.VENDOR_TRIM_PREFIXES, ()))
        self.assertEqual(trimmer.SYS_PROD_KEEP_EXACT_PATHS, ())
        self.assertTrue(trimmer._is_trimmed("/app/HwAIEngine/model.om", trimmer.SYS_PROD_TRIM_PREFIXES, trimmer.SYS_PROD_KEEP_EXACT_PATHS))
        self.assertTrue(trimmer._is_trimmed("/app/HwAIEngine/model.om", trimmer.SYS_PROD_TRIM_PREFIXES))
        self.assertFalse(trimmer._is_trimmed("/etc/audio/audio_policy_config.xml", trimmer.SYS_PROD_TRIM_PREFIXES, trimmer.SYS_PROD_KEEP_EXACT_PATHS))

    def _synthetic_audio_payloads(self):
        policy = (
            b'<audioPolicyConfiguration version="2.0"><adapters><adapter name="primary"/>'
            b'</adapters><volumeGroups><groups><group/></groups></volumeGroups>'
            b'</audioPolicyConfiguration>'
        )
        policy += b" " * (20015 - len(policy))
        concurrency = (
            b'<audioConcurrencyPolicy version="1.0"><existingStream name="primary out">'
            b'<incomingStream name="primary in"/></existingStream></audioConcurrencyPolicy>'
        )
        concurrency += b" " * (6626 - len(concurrency))
        return {
            "/etc/audio/audio_policy_config.xml": policy,
            "/etc/audio/audio_concurrency_config.xml": concurrency,
        }

    def _fake_image(self, entries, payloads=None):
        payloads = payloads if payloads is not None else self._synthetic_audio_payloads()
        by_path = {}
        for path, (mode, uid, gid, size) in entries.items():
            ino = types.SimpleNamespace(
                mode=mode, uid=uid, gid=gid, size=size,
                xattrs={"security.selinux": b"label"},
            )
            by_path[path] = ino

        class _Img:
            def __init__(self):
                self.by_path = by_path

            def xattr(self, ino, name):
                return ino.xattrs.get(name)

            def read_file(self, path):
                return payloads[path]

        return _Img()

    def _patched_spec(self, payloads):
        spec = copy.deepcopy(trimmer.VENDOR_KEEP_EXACT_SPEC)
        for p, data in payloads.items():
            if p in spec:
                spec[p]["sha256"] = hashlib.sha256(data).hexdigest()
        return spec

    def _base_audio_entries(self):
        d, r = stat.S_IFDIR | 0o755, stat.S_IFREG | 0o644
        return {
            "/": (d, 0, 0, 64),
            "/etc": (d, 0, 0, 128),
            "/etc/audio": (d, 0, 0, 183),
            "/etc/audio/audio_policy_config.xml": (r, 0, 0, 20015),
            "/etc/audio/audio_concurrency_config.xml": (r, 0, 0, 6626),
            "/etc/audio/aicodec": (d, 0, 0, 110),
            "/etc/audio/aicodec/encoder_jm.om": (r, 0, 0, 1680112),
            "/etc/audio/aipnr.omc": (r, 0, 0, 14626652),
            "/etc/audio/encoder.om": (r, 0, 0, 14047174),
            "/etc/audio/reg.omc": (r, 0, 0, 4765744),
            "/etc/other.xml": (r, 0, 0, 5),
        }

    def test_analyze_audio_keep_paths_match_pack_semantics(self):
        payloads = self._synthetic_audio_payloads()
        fake = self._fake_image(self._base_audio_entries(), payloads)
        ctx = mock.MagicMock()
        ctx.__enter__.return_value = fake
        ctx.__exit__.return_value = False
        with tempfile.TemporaryDirectory() as td:
            img_path = Path(td) / "vendor.img"
            img_path.write_bytes(b"x")
            with mock.patch.object(trimmer, "ErofsImage", return_value=ctx):
                with mock.patch.object(trimmer, "VENDOR_KEEP_EXACT_SPEC", self._patched_spec(payloads)):
                    # Default call (no explicit keep_paths) must already preserve the two XMLs.
                    plan = trimmer.analyze_erofs_trim(img_path, trimmer.VENDOR_TRIM_PREFIXES)
        self.assertEqual(plan["kept_entries"], 6)
        self.assertEqual(plan["trimmed_entries"], 5)
        self.assertEqual(plan["kept_payload_bytes"], 20015 + 6626 + 5)
        self.assertEqual(
            plan["trimmed_payload_bytes"],
            1680112 + 14626652 + 14047174 + 4765744,
        )
        self.assertEqual(plan["kept_selinux_xattr_entries"], 6)
        self.assertEqual(plan["keep_exact_paths"], list(trimmer.VENDOR_KEEP_EXACT_PATHS))
        req = plan["required_keep_paths"]
        self.assertEqual(set(req), set(trimmer.VENDOR_KEEP_EXACT_PATHS))
        self.assertEqual(req["/etc/audio"]["type"], "dir")
        self.assertEqual(req["/etc/audio/audio_policy_config.xml"]["type"], "file")
        self.assertEqual(req["/etc/audio/audio_policy_config.xml"]["size"], 20015)
        self.assertEqual(req["/etc/audio/audio_concurrency_config.xml"]["size"], 6626)

    def test_analyze_audio_counterexamples_fail_closed(self):
        ctx = mock.MagicMock()
        ctx.__exit__.return_value = False
        payloads = self._synthetic_audio_payloads()
        spec = self._patched_spec(payloads)
        with tempfile.TemporaryDirectory() as td:
            img_path = Path(td) / "vendor.img"
            img_path.write_bytes(b"x")

            def run_with(entries, payloads_override=None, keep_paths=trimmer.VENDOR_KEEP_EXACT_PATHS, spec_override=None):
                ctx.__enter__.return_value = self._fake_image(entries, payloads_override)
                with mock.patch.object(trimmer, "ErofsImage", return_value=ctx):
                    with mock.patch.object(trimmer, "VENDOR_KEEP_EXACT_SPEC", spec_override or spec):
                        return trimmer.analyze_erofs_trim(img_path, trimmer.VENDOR_TRIM_PREFIXES, keep_paths)

            # Missing required kept XML.
            entries = self._base_audio_entries()
            del entries["/etc/audio/audio_policy_config.xml"]
            with self.assertRaisesRegex(RuntimeError, "missing"):
                run_with(entries)
            # Empty required kept XML.
            entries = self._base_audio_entries()
            entries["/etc/audio/audio_policy_config.xml"] = (stat.S_IFREG | 0o644, 0, 0, 0)
            with self.assertRaisesRegex(RuntimeError, "empty"):
                run_with(entries)
            # Required XML replaced by a directory, symlink, or same-size wrong content.
            entries = self._base_audio_entries()
            entries["/etc/audio/audio_policy_config.xml"] = (stat.S_IFDIR | 0o755, 0, 0, 20015)
            with self.assertRaisesRegex(RuntimeError, "regular file"):
                run_with(entries)
            entries = self._base_audio_entries()
            entries["/etc/audio/audio_policy_config.xml"] = (stat.S_IFLNK | 0o777, 0, 0, 20015)
            with self.assertRaisesRegex(RuntimeError, "regular file"):
                run_with(entries)
            wrong = dict(payloads)
            wrong["/etc/audio/audio_policy_config.xml"] = b"X" * 20015
            with self.assertRaisesRegex(RuntimeError, "content hash mismatch"):
                run_with(self._base_audio_entries(), wrong)
            # Same-size content hash matching a structurally wrong XML is still rejected by XML checks.
            bad_xml = b'<audioPolicyConfiguration version="2.0"><adapters/></audioPolicyConfiguration>'
            bad_xml += b" " * (20015 - len(bad_xml))
            wrong2 = dict(payloads)
            wrong2["/etc/audio/audio_policy_config.xml"] = bad_xml
            with self.assertRaisesRegex(RuntimeError, "missing primary adapter"):
                run_with(self._base_audio_entries(), wrong2, spec_override=self._patched_spec(wrong2))
            # Keep path under a trimmed ancestor that is not itself kept.
            entries = self._base_audio_entries()
            entries["/etc/camera"] = (stat.S_IFDIR | 0o755, 0, 0, 32)
            entries["/etc/camera/sensor.bin"] = (stat.S_IFREG | 0o644, 0, 0, 10)
            with self.assertRaisesRegex(RuntimeError, "trimmed ancestor"):
                run_with(entries, keep_paths=("/etc/camera/sensor.bin",))
        fake = self._fake_image(self._base_audio_entries(), payloads)
        with self.assertRaises(ValueError):
            trimmer._validate_required_keep_paths(fake, trimmer.VENDOR_TRIM_PREFIXES, ("etc/audio",))
        with self.assertRaises(ValueError):
            trimmer._validate_required_keep_paths(fake, trimmer.VENDOR_TRIM_PREFIXES, ("/etc/audio/../etc/audio",))
        with self.assertRaises(ValueError):
            trimmer._validate_required_keep_paths(
                fake, trimmer.VENDOR_TRIM_PREFIXES, ("/etc/audio", "/etc/audio")
            )

    def test_emit_audio_keep_paths_fail_closed_on_missing_or_empty_input(self):
        ctx = mock.MagicMock()
        ctx.__exit__.return_value = False
        payloads = self._synthetic_audio_payloads()
        spec = self._patched_spec(payloads)
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            out = td / "out.erofs"
            work = td / "work"
            tree = td / "tree"
            (tree / "etc/audio").mkdir(parents=True)
            # Missing required keep path in source image fails before staging.
            entries = self._base_audio_entries()
            del entries["/etc/audio/audio_policy_config.xml"]
            ctx.__enter__.return_value = self._fake_image(entries, payloads)
            with mock.patch.object(trimmer, "ErofsImage", return_value=ctx):
                with mock.patch.object(trimmer, "VENDOR_KEEP_EXACT_SPEC", spec):
                    with self.assertRaisesRegex(RuntimeError, "missing"):
                        trimmer.emit_trimmed_erofs(
                            td / "vendor.img", tree, trimmer.VENDOR_TRIM_PREFIXES, "/vendor",
                            out, work, mkfs_erofs_bin="/bin/echo",
                        )
            # Missing extracted payload fails closed.
            ctx.__enter__.return_value = self._fake_image(self._base_audio_entries(), payloads)
            (tree / "etc/audio/audio_concurrency_config.xml").write_bytes(
                payloads["/etc/audio/audio_concurrency_config.xml"]
            )
            with mock.patch.object(trimmer, "ErofsImage", return_value=ctx):
                with mock.patch.object(trimmer, "VENDOR_KEEP_EXACT_SPEC", spec):
                    with self.assertRaises(FileNotFoundError):
                        trimmer.emit_trimmed_erofs(
                            td / "vendor.img", tree, trimmer.VENDOR_TRIM_PREFIXES, "/vendor",
                            out, work, mkfs_erofs_bin="/bin/echo",
                        )
            # Empty extracted XML (size mismatch) fails closed.
            (tree / "etc/audio/audio_policy_config.xml").write_bytes(b"")
            with mock.patch.object(trimmer, "ErofsImage", return_value=ctx):
                with mock.patch.object(trimmer, "VENDOR_KEEP_EXACT_SPEC", spec):
                    with self.assertRaisesRegex(RuntimeError, "Payload size mismatch"):
                        trimmer.emit_trimmed_erofs(
                            td / "vendor.img", tree, trimmer.VENDOR_TRIM_PREFIXES, "/vendor",
                            out, work, mkfs_erofs_bin="/bin/echo",
                        )
            # Same-size wrong content in the extracted tree differs from source EROFS and fails closed.
            (tree / "etc/audio/audio_policy_config.xml").write_bytes(b"X" * 20015)
            with mock.patch.object(trimmer, "ErofsImage", return_value=ctx):
                with mock.patch.object(trimmer, "VENDOR_KEEP_EXACT_SPEC", spec):
                    with self.assertRaisesRegex(RuntimeError, "differs from source EROFS"):
                        trimmer.emit_trimmed_erofs(
                            td / "vendor.img", tree, trimmer.VENDOR_TRIM_PREFIXES, "/vendor",
                            out, work, mkfs_erofs_bin="/bin/echo",
                        )

    def test_trim_prefixes_preserve_commercial_core(self):
        self.assertTrue(trimmer._is_trimmed("/etc/camera/sensor.bin", trimmer.VENDOR_TRIM_PREFIXES))
        self.assertTrue(trimmer._is_trimmed("/anco_spec/vendor/foo", trimmer.VENDOR_TRIM_PREFIXES))
        self.assertFalse(trimmer._is_trimmed("/lib64/libdisplay_composer_service_1.3.z.so", trimmer.VENDOR_TRIM_PREFIXES))
        self.assertFalse(trimmer._is_trimmed("/etc/init/hdf_devmgr.cfg", trimmer.VENDOR_TRIM_PREFIXES))

        self.assertTrue(trimmer._is_trimmed("/app/HwAIEngine/model.om", trimmer.SYS_PROD_TRIM_PREFIXES))
        self.assertFalse(trimmer._is_trimmed("/etc/param/hw_defaults.para", trimmer.SYS_PROD_TRIM_PREFIXES))
        self.assertFalse(trimmer._is_trimmed("/app/SystemUI/SystemUI.hap", trimmer.SYS_PROD_TRIM_PREFIXES))

    def test_super_budget_evaluator(self):
        ok = trimmer.evaluate_super_budget(
            system_bytes=3_835_265_024,
            cust_bytes=6_258_688,
            vendor_bytes=220_000_000,
            sys_prod_bytes=600_000_000,
        )
        self.assertTrue(ok["fits_super_free_space"])
        self.assertGreater(ok["headroom_bytes"], 0)

        overflow = trimmer.evaluate_super_budget(
            system_bytes=3_835_265_024,
            cust_bytes=6_258_688,
            vendor_bytes=858_972_160,
            sys_prod_bytes=2_240_319_488,
        )
        self.assertFalse(overflow["fits_super_free_space"])
        self.assertLess(overflow["headroom_bytes"], 0)

    def test_init_hmos6_waffle_cfg_valid_json(self):
        raw = chip_prod.generate_init_hmos6_waffle_cfg()
        data = json.loads(raw)
        self.assertIn("jobs", data)
        self.assertIn("services", data)
        svc_names = [s["name"] for s in data["services"]]
        self.assertIn("androidd", svc_names)
        all_cmds = "\n".join(c for j in data["jobs"] for c in j.get("cmds", []))
        self.assertIn("HYBRIS_LINKER_DIR", all_cmds)
        self.assertIn("LIBEGL", all_cmds)
        self.assertIn("/dev/binderfs", all_cmds)

    def test_hdf_default_hcs_has_all_11_hosts_and_wifi7_split(self):
        txt = (HMOS6_DIR / "hdf_default_hmos6_waffle.hcs").read_text(encoding="utf-8")
        for host in (
            "composer_host",
            "allocator_host",
            "audio_host",
            "wifi_host",
            "user_auth_host",
            "pin_auth_host",
            "power_host",
            "vibrator_host",
            "light_host",
            "wpa_host",
            "hostapd_host",
            "codec_host",
            "sensor_host",
            "blue_host",
            "a2dp_host",
        ):
            self.assertIn(f'hostName = "{host}"', txt)
        for token in (
            "libwifi_hdi_c_device.z.so",
            "libchip_hdi_driver.z.so",
            "chip_interface_service",
            "libwpa_hdi_c_device.z.so",
            "wpa_interface_service",
            "libhostapd_hdi_c_device.z.so",
            "hostapd_interface_service",
            "libcodec_driver.z.so",
            "codec_component_manager_service",
            "libsensor_driver.z.so",
            "sensor_interface_service",
            "libbluetooth_hci_hdi_driver.z.so",
            "hci_interface_service",
            "libaudio_bluetooth_hdi_adapter_server.z.so",
            "audio_bluetooth_hdi_service",
            "libbluetooth_a2dp_hdi_driver.z.so",
            "bluetooth_audio_session_service",
            "preload = 2;",
        ):
            self.assertIn(token, txt)

    def test_init_waffle_hmos6_shell_syntax_and_safety(self):
        sh = HMOS6_DIR / "init-waffle-hmos6.sh"
        res = subprocess.run(["sh", "-n", str(sh)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        txt = sh.read_text(encoding="utf-8")
        for guard in (
            '/bin/hoa_watchdog',
            '[ "$pn" = "userdata" ] && continue',
            'fstab.kirin9000s',
            'init.kirin9000s.usb.cfg',
            '172.16.42.1/24',
            'HYBRIS_LINKER_DIR=/chip_prod/lib64/hybris/linker',
            'HYBRIS_EGLPLATFORM_DIR=/chip_prod/lib64/hybris',
            '4080000.remoteproc-mss/driver_override',
            'qcom_dload_mode/parameters/download_mode',
            'mount -t f2fs',
            '/root/android',
            '/root/apex',
            'compress_algorithm=zstd:6',
            'compress_log_size=3',
            '/root/data/vendor/halium-nv',
            '/root/data/log/dict',
            '/root/data/log/hilog',
            'hoa_debugd supervisor started',
            'lowerdir=/hoa_audio/etc:/root/vendor/etc',
            'hoa.allow_data_format',
            '/hoa_hal/liboniro_composer_vdi.z.so',
            '/hoa_hal/liboniro_buffer_vdi.z.so',
            '/hoa_hal/libeglplatform_ohos.z.so',
            '/hoa_hal/libaudio_primary_impl.z.so',
            '/hoa_hal/libhybris-common.z.so',
            '/hoa_hal/libhdi_vibrator_impl.z.so',
            '/hoa_hal/libhdi_sensor_impl.z.so',
            '/hoa_hal/libbt_vendor.z.so',
            '/hoa_hal/hgm_policy_config.xml',
            '/hoa_hal/hdf_default.hcb',
            '"name": "sensor_host"',
            '"name": "blue_host"',
            '"name": "a2dp_host"',
            'const.bluetooth.a2dp_offload.supported=false',
            'android.hardware.sensors-service.multihal',
            '/system/bin/sensorservice',
            'frpc-adsprpc',
            'qcom-hv-haptics',
            'walt',
            'setparam rosen.ui.first.enabled 1',
            'setparam rosen.partialrender.enabled 1',
            'setparam rosen.uni.partialrender.enabled 1',
            'setparam rosen.cachedblurpartialrender.enabled 1',
            'ip rule add to 169.254.0.0/16 lookup main prio 1000',
            '"name": "wpa_host"',
            '"name": "hostapd_host"',
            '"ondemand": true',
            '/bin/busybox nsenter',
            'armed Synaptics S3910 DT2W via IOplusTouch AIDL',
            'persist.hdc.control true',
        ):
            self.assertIn(guard, txt)
        self.assertNotIn("compress_log_size=4", txt)
        self.assertNotIn("killall audio_host", txt)

    def test_hmos6_hybris_display_wake_and_fence_leak_patcher(self):
        sample = (
            '#include "hybris_display.h"\n'
            'HybrisDisplay::~HybrisDisplay() {\n'
            '    if (pendingFences_) {\n'
            '        hwc2_compat_out_fences_destroy(pendingFences_);\n'
            '        pendingFences_ = nullptr;\n'
            '    }\n'
            '    FreeRetired();\n'
            '}\n'
            'int32_t HybrisDisplay::SetDisplayMode(uint32_t modeId) {\n'
            '    DISPLAY_CHK_RETURN(err != 0, HDF_FAILURE, DISPLAY_LOGE("setActiveConfigWithConstraints failed"));\n'
            '    swPeriodNs_ = target->vsyncPeriodNs;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            'int32_t HybrisDisplay::SetDisplayPowerStatus(DispPowerStatus status) {\n'
            '    if (status == POWER_STATUS_ON) {\n'
            '        framesSinceWake_ = 0;\n'
            '        if (preferredModeId_ != bootModeId_ && activeModeId_ == bootModeId_) {\n'
            '            needModeRestore_ = true;\n'
            '        }\n'
            '    } else if (status == POWER_STATUS_OFF) {\n'
            '        HybrisComposerVdiImpl::WriteBacklight(0);\n'
            '    }\n'
            '}\n'
            'void HybrisDisplay::OnVsync(int64_t timestampNs)\n'
            '{\n'
            '    lastHwVsyncNs_ = NowNs();\n'
            '    if (vblankCb_) {\n'
            '        vblankCb_(vsyncSeq_++, static_cast<uint64_t>(timestampNs), vblankData_);\n'
            '    }\n'
            '}\n'
            'int32_t HybrisDisplay::PrepareDisplayLayers(bool& needFlushFb) {\n'
            '    for (const auto& kv : stickyClientLayers_) {\n'
            '    }\n'
            '    /*\n'
            '     * Accept HAL composition changes immediately after validate, before\n'
            '     * returning to render_service.  This keeps the accept call spec-compliant:\n'
            '     * render_service\'s SetLayerCompositionType calls happen after accept (allowed),\n'
            '     * not between validate and accept (forbidden by HWC2 spec).\n'
            '     */\n'
            '    hwc2_compat_display_accept_changes(display_);\n'
            '\n'
            '    if (numTypes == 0) {\n'
            '        if (stickyClientLayers_.empty()) {\n'
            '            return HDF_SUCCESS;\n'
            '        }\n'
            '    }\n'
            '                        bool isNew = (stickyClientLayers_.find(layerId) == stickyClientLayers_.end());\n'
            '                        stickyClientLayers_[layerId] = compInt;\n'
            '                        DISPLAY_LOGW("PrepareDisplayLayers devId=%u: layer %u → "\n'
            '                            "composition %d (%s sticky CLIENT)",\n'
            '                            devId_, layerId, compInt, isNew ? "NEW" : "already");\n'
            '    /* Report all sticky CLIENT layers (new ones trigger one-time transition) */\n'
            '    pendingClientLayers_ = stickyClientLayers_;\n'
            '    needsClientComposition_ = !pendingClientLayers_.empty();\n'
            '    needFlushFb = true;  /* always provide client target when numTypes > 0 */\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            'int32_t HybrisDisplay::SetDisplayClientBuffer(const BufferHandle& buffer, int32_t fence)\n'
            '{\n'
            '    /* stub */\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            'int32_t HybrisDisplay::GetDisplayReleaseFence(std::vector<uint32_t>& layerIds, std::vector<int32_t>& fences) {\n'
            '        if (fd >= 0) {\n'
            '            layerIds.push_back(kv.first);\n'
            '            fences.push_back(fd);\n'
            '        }\n'
            '}\n'
            'int32_t HybrisDisplay::CreateLayer(const LayerInfo& info, uint32_t& layerId) {\n'
            '    CompositionType compType = COMPOSITION_CLIENT;\n'
            '    if (info.type == LAYER_TYPE_CURSOR) {\n'
            '        compType = COMPOSITION_CURSOR;\n'
            '    }\n'
            '    layer->SetLayerCompositionType(compType);\n'
            '\n'
            '    /* Initial display frame covering the whole display */\n'
            '    HWC2DisplayConfig* cfg = hwc2_compat_display_get_active_config(display_);\n'
            '    if (cfg) {\n'
            '        IRect region = {0, 0, cfg->width, cfg->height};\n'
            '        layer->SetLayerRegion(region);\n'
            '        layer->SetLayerCrop(region);\n'
            '        free(cfg);\n'
            '    }\n'
            '\n'
            '    layers_[layerId] = std::move(layer);\n'
            '\n'
            '    /* Add to sticky set so PrepareDisplayLayers forces CLIENT before every\n'
            '     * validateDisplay call.  See Bug 8.16 comment above. */\n'
            '    stickyClientLayers_[layerId] = static_cast<int32_t>(HWC2::Composition::Client);\n'
            '    DISPLAY_LOGI("Created layer %u on display %u (sticky CLIENT, %zu total)",\n'
            '        layerId, devId_, stickyClientLayers_.size());\n'
            '}\n'
            'int32_t HybrisDisplay::Commit(int32_t& fence)\n'
            '{\n'
            '    /* acceptDisplayChanges was already called in PrepareDisplayLayers */\n'
            '        if (framesSinceWake_ >= 3 && preferredModeId_ != bootModeId_) {\n'
            '            needModeRestore_ = false;\n'
            '            DISPLAY_LOGI("Commit: post-wake seamless switch %{public}u -> %{public}u",\n'
            '                activeModeId_, preferredModeId_);\n'
            '            (void)SwitchHwcConfig(preferredModeId_);\n'
            '        }\n'
            '    int32_t presentFence = -1;\n'
            '    hwc2_error_t err = hwc2_compat_display_present(display_, &presentFence);\n'
            '    /* execute() has serialised (or dropped) every queued handle by now. */\n'
            '    FreeRetired();\n'
            '    fence = presentFence;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
        )
        patched, st1 = hmos6_disp.patch_hybris_display_hmos6_source(sample)
        self.assertEqual(len(st1), 17)
        self.assertTrue(all(s.endswith(":applied") for s in st1), st1)
        for token in (
            "ClosePrevReturnedFences(devId_);",
            "TrackReturnedFence(devId_, fd);",
            "TrackReturnedFence(devId_, presentFence);",
            "activeModeId_ = modeId;\n    preferredModeId_ = modeId;\n    swPeriodNs_ = target->vsyncPeriodNs;",
            "SetDisplayPowerStatus(ON): cleared stickyClientLayers",
            "Shield render_service VSyncSampler from transient 60 Hz wake-up frames",
            "g_postRestoreHwSkip.store(2);",
            "display off (%d), skipping validate",
            "mirroring to client target",
            "HybrisLayerCloneMirrorBuffer",
            "Never let Commercial RSUniRender overwrite client_target",
            "CloseRetiredMirrorFences(devId_);",
            "bool singleUnified = layers_.empty()",
        ):
            self.assertIn(token, patched)
        patched2, st2 = hmos6_disp.patch_hybris_display_hmos6_source(patched)
        self.assertEqual(patched2, patched)
        self.assertTrue(all(s.endswith(":already_applied") for s in st2), st2)

    def test_v26_to_v30_hal_patchers_and_hgm_xml(self):
        comp_sample = (
            '        uint32_t curRaw = 0;\n'
            '        if (ReadSysfsUint(g_backlightPath.c_str(), curRaw)) {\n'
            '            uint32_t curOhos = (curRaw * 255u + g_backlightMax / 2u) / g_backlightMax;\n'
            '            if (curOhos > 255u) curOhos = 255u;\n'
            '            g_backlightLast = curOhos;\n'
            '        }\n'
            'int32_t HybrisComposerVdiImpl::WriteBacklight(uint32_t level)\n'
            '{\n'
            '    if (level > 255u) {\n'
            '        level = 255u;\n'
            '    }\n'
            '    /* Scale 0..255 OHOS level to 0..max_brightness kernel range. */\n'
            '    uint32_t raw = (level * g_backlightMax + 127u) / 255u;\n'
            '    if (raw > g_backlightMax) {\n'
            '        raw = g_backlightMax;\n'
            '    }\n'
            '}\n'
        )
        cp, st = hmos6_disp.patch_hybris_composer_vdi_hmos6_source(comp_sample)
        self.assertEqual(len(st), 3)
        self.assertTrue(all(s.endswith(":applied") for s in st), st)
        self.assertIn("kOhosBacklightMax = 65535u", cp)
        cp2, st2 = hmos6_disp.patch_hybris_composer_vdi_hmos6_source(cp)
        self.assertEqual(cp2, cp)
        self.assertTrue(all(s.endswith(":already_applied") for s in st2), st2)

        buf_sample = (
            '        case 24: return HAL_PIXEL_FORMAT_YCBCR_420_888;  /* PIXEL_FMT_YCBCR_420_SP */\n'
            '    int ret = hybris_gralloc_allocate(\n'
            '        static_cast<int>(info.width),\n'
            '        static_cast<int>(info.height),\n'
            '        androidFormat,\n'
            '        androidUsage,\n'
            '        &nativeHandle,\n'
            '        &stride);\n'
        )
        bp, bst = hmos6_disp.patch_hybris_buffer_vdi_hmos6_source(buf_sample)
        self.assertEqual(len(bst), 2)
        self.assertIn("case 24: return 0x109;", bp)
        self.assertIn("androidFormat = 0x102;", bp)
        bp2, bst2 = hmos6_disp.patch_hybris_buffer_vdi_hmos6_source(bp)
        self.assertEqual(bp2, bp)
        self.assertTrue(all(s.endswith(":already_applied") for s in bst2), bst2)

        win_sample = (
            '#include <algorithm>\n'
            '        case 24: return 0x23;       /* PIXEL_FMT_YCBCR_420_SP -> HAL_PIXEL_FORMAT_YCBCR_420_888 */\n'
            '/* ─── OhosNativeWindow ───────────────────────────────────────────────────── */\n'
            'OhosNativeWindow::OhosNativeWindow() {\n'
            '    initializeDefaults();\n'
            '}\n\n'
            'OhosNativeWindow::~OhosNativeWindow() {\n'
            '    freeBuffers("dtor");\n\n'
            '    if (m_nativeWindow) {\n'
            '    }\n'
            '}\n'
            'int OhosNativeWindow::dequeueBuffer() {\n'
            '    } else {\n'
            '        wrapper = it->second;\n'
            '    }\n\n'
            '    *buffer = wrapper;\n'
            '    *fenceFd = fence;\n'
            '}\n'
            'int OhosNativeWindow::queueBuffer() {\n'
            '    int result = NativeWindowFlushBuffer(m_nativeWindow, ohBuffer, fenceFd, dirty);\n'
            '    if (result != 0) {\n'
            '        HYBRIS_ERROR("NativeWindowFlushBuffer failed: %d", result);\n'
            '    }\n'
            '    return result;\n'
            '}\n'
            'int OhosNativeWindow::cancelBuffer() {\n'
            '    int result = NativeWindowCancelBuffer(m_nativeWindow, ohBuffer);\n'
            '    if (result != 0) {\n'
            '        HYBRIS_ERROR("NativeWindowCancelBuffer failed: %d", result);\n'
            '    }\n'
            '}\n'
            'int OhosNativeWindow::setGeometry() {\n'
            '    std::lock_guard<std::mutex> lock(m_mutex);\n'
            '    m_width = width;\n'
            '    m_height = height;\n'
            '    m_format = format;\n'
            '    m_crop = {0, 0, width, height};\n'
            '    return 0;\n'
            '}\n'
            'void OhosNativeWindow::freeBuffers(const char* caller) {\n'
            '    m_bufferMap.clear();\n'
            '    HiLogPrint(LOG_CORE, LOG_DEBUG, LOG_DOMAIN, LOG_TAG,\n'
            '               "freeBuffers[%s]: done win=%p", caller ? caller : "?", this);\n'
            '}\n'
        )
        wp, wst = hmos6_disp.patch_ohos_window_hmos6_source(win_sample)
        self.assertEqual(len(wst), 10)
        self.assertTrue(all(s.endswith(":applied") for s in wst), wst)
        self.assertIn("case 24: return 0x109;", wp)
        self.assertIn("HoaOhosWindowQuery", wp)
        self.assertIn("st.bufferFrames[wrapper] = st.nextFrameNumber++;", wp)
        wp2, wst2 = hmos6_disp.patch_ohos_window_hmos6_source(wp)
        self.assertEqual(wp2, wp)
        self.assertTrue(all(s.endswith(":already_applied") for s in wst2), wst2)

        layer_sample = (
            '#include <cstdlib>\n'
            '        case 24: nb->buf.format = 0x23; break;       /* YCBCR_420_SP -> YCBCR_420_888 (NV12) */\n'
            'void HybrisLayer::FreeNativeBuffer(HybrisNativeBuffer* buffer)\n'
            '{\n'
            '    delete buffer;\n'
            '}\n'
            'HybrisLayer::~HybrisLayer()\n'
            '{\n'
            '    delete currentLayerBuffer_;\n'
            '    currentLayerBuffer_ = nullptr;\n'
            '}\n'
            'void HybrisLayer::SetBuffer() {\n'
            '    delete currentLayerBuffer_;\n'
            '    currentLayerBuffer_ = nb;\n'
            '}\n'
            'HybrisNativeBuffer* HybrisLayer::TakeCurrentBuffer()\n'
            '{\n'
            '    HybrisNativeBuffer* nb = currentLayerBuffer_;\n'
            '    currentLayerBuffer_ = nullptr;\n'
            '    return nb;\n'
            '}\n'
        )
        lp, lst = hmos6_disp.patch_hybris_layer_hmos6_source(layer_sample)
        self.assertEqual(len(lst), 6)
        self.assertTrue(all(s.endswith(":applied") for s in lst), lst)
        self.assertIn("HybrisLayerCloneMirrorBuffer", lp)
        self.assertIn("case 24: nb->buf.format = 0x109;", lp)
        lp2, lst2 = hmos6_disp.patch_hybris_layer_hmos6_source(lp)
        self.assertEqual(lp2, lp)
        self.assertTrue(all(s.endswith(":already_applied") for s in lst2), lst2)

        hooks_sample = (
            'static int _hybris_hook_pthread_create(pthread_t *thread, const pthread_attr_t *__attr,\n'
            '                             void *(*start_routine)(void*), void *arg)\n'
            '{\n'
            '    pthread_attr_t *realattr = NULL;\n'
            '\n'
            '    TRACE_HOOK("thread %p attr %p", thread, __attr);\n'
            '\n'
            '    if (__attr != NULL)\n'
            '        realattr = (pthread_attr_t *) *(uintptr_t *) __attr;\n'
            '\n'
            '    return pthread_create(thread, realattr, start_routine, arg);\n'
            '}\n'
            'static const char *paths[][2] = {\n'
            '    { "/vendor/etc/mem_logger_config.xml", "/android/vendor/etc/mem_logger_config.xml" },\n'
            '    { NULL, NULL }\n'
            '};\n'
        )
        hp, hst = hmos6_disp.patch_hooks_hmos6_source(hooks_sample)
        self.assertEqual(len(hst), 2)
        self.assertTrue(all(s.endswith(":applied") for s in hst), hst)
        self.assertIn("hoa_hybris_pthread_trampoline", hp)
        self.assertIn('"/data/vendor/audio_dsp"', hp)
        hp2, hst2 = hmos6_disp.patch_hooks_hmos6_source(hp)
        self.assertEqual(hp2, hp)
        self.assertTrue(all(s.endswith(":already_applied") for s in hst2), hst2)

        aud_sample = (
            '#include <time.h>\n'
            'struct HoaRenderVdi {\n'
            '    uint32_t bufferSize;\n'
            '    uint64_t totalFrames;\n'
            '};\n'
            '\n'
            'static int32_t rnd_GetLatency(void) { return 0; }\n'
            'static int32_t rnd_RenderFrame(struct IAudioRenderVdi *self, const int8_t *frame,\n'
            '                               uint32_t frameLen, uint64_t *replyBytes)\n'
            '{\n'
            '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n'
            '    if (!r || !frame || !replyBytes) return HDF_ERR_INVALID_PARAM;\n'
            '    uint64_t fsz = calc_frame_size(&r->attrs);\n'
            '    r->totalFrames += (fsz > 0) ? (frameLen / fsz) : 0;\n'
            '    *replyBytes = frameLen;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            'static int32_t rnd_Start(struct IAudioRenderVdi *self)\n'
            '{\n'
            '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n'
            '    if (!r) return HDF_ERR_INVALID_PARAM;\n'
            '    r->started = true;\n'
            '    r->paused = false;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            '\n'
            'static int32_t rnd_Stop(struct IAudioRenderVdi *self)\n'
            '{\n'
            '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n'
            '    if (!r) return HDF_ERR_INVALID_PARAM;\n'
            '    r->started = false;\n'
            '    r->paused = false;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            '\n'
            'static int32_t rnd_Pause(struct IAudioRenderVdi *self)\n'
            '{\n'
            '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n'
            '    if (!r) return HDF_ERR_INVALID_PARAM;\n'
            '    r->paused = true;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            '\n'
            'static int32_t rnd_Resume(struct IAudioRenderVdi *self)\n'
            '{\n'
            '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n'
            '    if (!r) return HDF_ERR_INVALID_PARAM;\n'
            '    r->paused = false;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            '\n'
            'static int32_t rnd_Flush(struct IAudioRenderVdi *self)\n'
            '{\n'
            '    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;\n'
            '}\n'
            'static int32_t rnd_SetMute(struct IAudioRenderVdi *self, bool mute)\n'
            '{\n'
            '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n'
            '    if (!r) return HDF_ERR_INVALID_PARAM;\n'
            '    r->mute = mute;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            '\n'
            'static int32_t rnd_GetMute(struct IAudioRenderVdi *self, bool *mute) { return 0; }\n'
            'static int32_t rnd_SetVolume(struct IAudioRenderVdi *self, float volume)\n'
            '{\n'
            '    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n'
            '    if (!r) return HDF_ERR_INVALID_PARAM;\n'
            '    r->volume = volume;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            'static int32_t rnd_TurnStandbyMode(struct IAudioRenderVdi *self)\n'
            '{\n'
            '    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;\n'
            '}\n'
            'static int32_t adp_DestroyRender(struct IAudioAdapterVdi *self, struct IAudioRenderVdi *render)\n'
            '{\n'
            '    if (!self || !render) return HDF_ERR_INVALID_PARAM;\n'
            '    free(render);\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            'static int32_t mgr_LoadAdapter(void) {\n'
            '    a->nextRouteHandle = 1;\n'
            '    *adapter = &a->vtable;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            'struct HoaCaptureVdi {\n'
            '    uint32_t bufferSize;\n'
            '    uint64_t totalFrames;\n'
            '};\n'
            '\n'
            'static int32_t cap_CaptureFrame(struct IAudioCaptureVdi *self, int8_t *frame,\n'
            '                                uint32_t *frameLen, uint64_t *replyBytes)\n'
            '{\n'
            '    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n'
            '    if (!c || !frame || !frameLen || !replyBytes) return HDF_ERR_INVALID_PARAM;\n'
            '    uint32_t n = *frameLen;\n'
            '    if (n > 0) memset(frame, 0, n);\n'
            '    uint64_t fsz = calc_frame_size(&c->attrs);\n'
            '    c->totalFrames += (fsz > 0) ? (n / fsz) : 0;\n'
            '    *replyBytes = n;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            'static int32_t cap_CaptureFrameEc(struct IAudioCaptureVdi *self,\n'
            '                                  struct AudioCaptureFrameInfoVdi *info)\n'
            '{\n'
            '    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n'
            '    if (!c || !info) return HDF_ERR_INVALID_PARAM;\n'
            '    if (info->frame && info->frameLen > 0) memset(info->frame, 0, info->frameLen);\n'
            '    if (info->frameEc && info->frameEcLen > 0) memset(info->frameEc, 0, info->frameEcLen);\n'
            '    info->replyBytes = info->frameLen;\n'
            '    info->replyBytesEc = info->frameEcLen;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            'static int32_t cap_SetSampleAttributes(struct IAudioCaptureVdi *self,\n'
            '                                       const struct AudioSampleAttributesVdi *attrs)\n'
            '{\n'
            '    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n'
            '    if (!c || !attrs) return HDF_ERR_INVALID_PARAM;\n'
            '    c->attrs = *attrs;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            'static int32_t cap_Start(struct IAudioCaptureVdi *self)\n'
            '{\n'
            '    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n'
            '    if (!c) return HDF_ERR_INVALID_PARAM;\n'
            '    c->started = true;\n'
            '    c->paused = false;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            '\n'
            'static int32_t cap_Stop(struct IAudioCaptureVdi *self)\n'
            '{\n'
            '    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n'
            '    if (!c) return HDF_ERR_INVALID_PARAM;\n'
            '    c->started = false;\n'
            '    c->paused = false;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            '\n'
            'static int32_t cap_Pause(struct IAudioCaptureVdi *self)\n'
            '{\n'
            '    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n'
            '    if (!c) return HDF_ERR_INVALID_PARAM;\n'
            '    c->paused = true;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            '\n'
            'static int32_t cap_Resume(struct IAudioCaptureVdi *self)\n'
            '{\n'
            '    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n'
            '    if (!c) return HDF_ERR_INVALID_PARAM;\n'
            '    c->paused = false;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            '\n'
            'static int32_t cap_Flush(struct IAudioCaptureVdi *self)\n'
            '{\n'
            '    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;\n'
            '}\n'
            '\n'
            'static int32_t cap_TurnStandbyMode(struct IAudioCaptureVdi *self)\n'
            '{\n'
            '    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;\n'
            '}\n'
            'static int32_t adp_CreateCapture(void) {\n'
            '    c->volume = 0.5f;\n'
            '    c->gain = 1.0f;\n'
            '    c->bufferSize = 7680;\n'
            '    *capture = &c->vtable;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            '\n'
            'static int32_t adp_DestroyCapture(struct IAudioAdapterVdi *self, struct IAudioCaptureVdi *capture)\n'
            '{\n'
            '    if (!self || !capture) return HDF_ERR_INVALID_PARAM;\n'
            '    free(capture);\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
            'static int32_t adp_SetMicMute(struct IAudioAdapterVdi *self, bool mute)\n'
            '{\n'
            '    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;\n'
            '    if (!a) return HDF_ERR_INVALID_PARAM;\n'
            '    a->micMute = mute;\n'
            '    return HDF_SUCCESS;\n'
            '}\n'
        )
        ap_src, ast = hmos6_disp.patch_audio_primary_vdi_pacing_source(aud_sample)
        self.assertEqual(len(ast), 6)
        self.assertTrue(all(s.endswith(":applied") for s in ast), ast)
        self.assertIn("clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME", ap_src)
        ap_src2, ast2 = hmos6_disp.patch_audio_primary_vdi_pacing_source(ap_src)
        self.assertEqual(ap_src2, ap_src)
        self.assertTrue(all(s.endswith(":already_applied") for s in ast2), ast2)

        ah_src, ahst = hmos6_disp.patch_audio_primary_vdi_hybris_source(aud_sample)
        self.assertEqual(len(ahst), 23)
        self.assertTrue(all(s.endswith(":applied") for s in ahst), ahst)
        for token in (
            "hoa_warm_musl_tls_slot",
            "audio.primary.pineapple.so",
            "hoa_convert_to_s16_stereo",
            "open_output_stream(SPEAKER S16_LE)",
            "r->hwStream->common.standby",
            "open_input_stream(BUILTIN_MIC S16_LE)",
            "hoa_capture_convert_from_s16",
            "hoa_capture_read_frame(c, info->frame",
            "c->hwStream->common.standby",
            "adev->set_mic_mute(adev, mute)",
            "hoa_start_hw_audio_init_once();",
        ):
            self.assertIn(token, ah_src)
        ah_src2, ahst2 = hmos6_disp.patch_audio_primary_vdi_hybris_source(ah_src)
        self.assertEqual(ah_src2, ah_src)
        self.assertTrue(all(s.endswith(":already_applied") for s in ahst2), ahst2)

        hgm_xml = (HMOS6_DIR / "hgm_policy_config_hmos6_waffle.xml").read_text(encoding="utf-8")
        self.assertIn('<Param name="default_refreshrate_mode" value="2"/>', hgm_xml)
        self.assertIn('<Setting id="2" strategy="12">', hgm_xml)
        self.assertIn('<Setting name="ui_animation" value="120"/>', hgm_xml)
        self.assertNotIn('RosenWeb="0"', hgm_xml)

    def test_v30_vibrator_qcom_lra_and_timerfd_poweroff_alarm(self):
        vib_cpp = (HMOS6_DIR / "vibrator_hmos6_qcom_lra.cpp").read_text(encoding="utf-8")
        for token in (
            "QCOM_PRIMITIVE_BIT = 0x8000",
            "qcom-hv-haptics",
            "haptic.long_press_light",
            "haptic.dialer",
            "runningUntil_",
            "IsVibratorRunning",
            "VdiWrapperVibrator",
        ):
            self.assertIn(token, vib_cpp)

        with tempfile.TemporaryDirectory() as td:
            kdir = Path(td)
            tfd = kdir / "fs/timerfd.c"
            tfd.parent.mkdir(parents=True, exist_ok=True)
            tfd.write_text(
                "SYSCALL_DEFINE2(timerfd_create, int, clockid, int, flags)\n"
                "{\n"
                "\tif ((flags & ~TFD_CREATE_FLAGS) ||\n"
                "\t    (clockid != CLOCK_MONOTONIC &&\n"
                "\t     clockid != CLOCK_REALTIME &&\n"
                "\t     clockid != CLOCK_REALTIME_ALARM &&\n"
                "\t     clockid != CLOCK_BOOTTIME &&\n"
                "\t     clockid != CLOCK_BOOTTIME_ALARM))\n"
                "\t\treturn -EINVAL;\n"
                "\treturn 0;\n"
                "}\n",
                encoding="utf-8",
            )
            r1 = kpatch.patch_timerfd_poweroff_alarm(kdir)
            self.assertEqual(r1["timerfd_poweroff_alarm"], "applied")
            patched_txt = tfd.read_text(encoding="utf-8")
            self.assertIn("if (clockid == 12)", patched_txt)
            self.assertIn("CLOCK_REALTIME_ALARM : CLOCK_REALTIME", patched_txt)
            r2 = kpatch.patch_timerfd_poweroff_alarm(kdir)
            self.assertEqual(r2["timerfd_poweroff_alarm"], "already_applied")
            self.assertEqual(tfd.read_text(encoding="utf-8"), patched_txt)

    def test_v31_v32_binder_oneway_sender_pid_and_cgroup_zswapd_aliases(self):
        with tempfile.TemporaryDirectory() as td:
            kdir = Path(td)
            binder_c = kdir / "drivers/android/binder.c"
            binder_c.parent.mkdir(parents=True, exist_ok=True)
            binder_c.write_text(
                "\t\t\ttrace_android_vh_sync_txn_recvd(thread->task, t_from->task);\n"
                "\t\t} else {\n"
                "\t\t\ttrd->sender_pid = 0;\n"
                "#ifdef CONFIG_BINDER_SENDER_INFO\n"
                "\t\t\tbinder_thread_sender_pid_set(thread, 0);\n"
                "#endif /* CONFIG_BINDER_SENDER_INFO */\n"
                "\t\t}\n",
                encoding="utf-8",
            )
            r1 = kpatch.patch_binder_oneway_sender_pid(kdir)
            self.assertEqual(r1["binder_oneway_sender_pid"], "applied")
            b_txt = binder_c.read_text(encoding="utf-8")
            self.assertIn("cmd == BR_TRANSACTION && (t->flags & TF_ONE_WAY)", b_txt)
            self.assertIn("task_active_pid_ns(current) == &init_pid_ns", b_txt)
            self.assertIn("trd->sender_pid = t->from_pid;", b_txt)
            self.assertIn("binder_thread_sender_pid_set(thread, t->from_pid);", b_txt)
            r2 = kpatch.patch_binder_oneway_sender_pid(kdir)
            self.assertEqual(r2["binder_oneway_sender_pid"], "already_applied")
            self.assertEqual(binder_c.read_text(encoding="utf-8"), b_txt)

            cgroup_c = kdir / "kernel/cgroup/cgroup.c"
            cgroup_c.parent.mkdir(parents=True, exist_ok=True)
            cgroup_c.write_text(
                "int cgroup_add_legacy_cftypes(struct cgroup_subsys *ss, struct cftype *cfts)\n"
                "{\n"
                "\tstruct cftype *cft;\n"
                "\n"
                "\tfor (cft = cfts; cft && cft->name[0] != '\\0'; cft++)\n"
                "\t\tcft->flags |= __CFTYPE_NOT_ON_DFL;\n"
                "\treturn cgroup_add_cftypes(ss, cfts);\n"
                "}\n",
                encoding="utf-8",
            )
            c1 = kpatch.patch_cgroup_memcg_zswapd_aliases(kdir)
            self.assertEqual(c1["cgroup_memcg_zswapd_aliases"], "applied")
            c_txt = cgroup_c.read_text(encoding="utf-8")
            self.assertIn('strncmp(cft->name, "swapd_", 6)', c_txt)
            self.assertIn("aliases[i].kf_ops = NULL;", c_txt)
            self.assertIn("aliases[i].name[0] = 'z';", c_txt)
            c2 = kpatch.patch_cgroup_memcg_zswapd_aliases(kdir)
            self.assertEqual(c2["cgroup_memcg_zswapd_aliases"], "already_applied")
            self.assertEqual(cgroup_c.read_text(encoding="utf-8"), c_txt)

    def test_v34_sched_qos_rtg_uclamp_patcher_and_halium_walt_tuning(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "sm8650_hmos6_codesign_xpm_patcher_v34",
            REPO_ROOT / "tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py",
        )
        kpatch = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(kpatch)

        with tempfile.TemporaryDirectory() as td:
            kdir = Path(td)
            sched_mk = kdir / "kernel/sched/Makefile"
            sched_mk.parent.mkdir(parents=True, exist_ok=True)
            sched_mk.write_text("obj-y += build_utility.o\n", encoding="utf-8")

            base_c = kdir / "fs/proc/base.c"
            base_c.parent.mkdir(parents=True, exist_ok=True)
            base_c.write_text(
                "static const struct file_operations proc_task_operations;\n"
                "static const struct pid_entry tgid_base_stuff[] = {\n"
                "#ifdef CONFIG_DMA_SHARED_BUFFER\n"
                '\tONE("dmabuf_rss", 0444, proc_dmabuf_rss_show),\n'
                '\tREG("dmabuf_rss_hwm", 0644, proc_dmabuf_rss_hwm_operations),\n'
                '\tONE("dmabuf_pss", 0444, proc_dmabuf_pss_show),\n'
                "#endif\n"
                "};\n\n"
                "static int proc_tgid_base_readdir(void) { return 0; }\n"
                "static const struct pid_entry tid_base_stuff[] = {\n"
                "#ifdef CONFIG_CPU_FREQ_TIMES\n"
                '\tONE("time_in_state", 0444, proc_time_in_state_show),\n'
                "#endif\n"
                "};\n\n"
                "static int proc_tid_base_readdir(void) { return 0; }\n",
                encoding="utf-8",
            )

            r1 = kpatch.patch_sched_qos_rtg_uclamp(kdir)
            self.assertEqual(r1["hoa_qos_uclamp_c"], "applied")
            self.assertEqual(r1["sched_makefile"], "applied")
            self.assertEqual(r1["proc_base_extern"], "applied")
            self.assertEqual(r1["proc_base_tgid"], "applied")
            self.assertEqual(r1["proc_base_tid"], "applied")

            qos_c = (kdir / "kernel/sched/hoa_qos_uclamp.c").read_text(encoding="utf-8")
            for token in (
                "HOA_QOS_IPC_MAGIC",
                "HOA_RTG_IPC_MAGIC",
                "HOA_AUTH_IPC_MAGIC",
                "sched_setattr_nocheck",
                "SCHED_FLAG_UTIL_CLAMP_MIN",
                "hoa_proc_qos_ctrl_ops",
                "hoa_proc_rtg_ctrl_ops",
                '"auth_ctrl"',
                '"hoa_qos_stats"',
            ):
                self.assertIn(token, qos_c)
            self.assertIsNone(re.search(r"EXPORT_SYMBOL(?:_GPL|_NS|_NS_GPL)?\s*\(", qos_c))

            b_txt = base_c.read_text(encoding="utf-8")
            self.assertEqual(b_txt.count('REG("sched_qos_ctrl", 0666, hoa_proc_qos_ctrl_ops)'), 2)
            self.assertEqual(b_txt.count('REG("sched_rtg_ctrl", 0666, hoa_proc_rtg_ctrl_ops)'), 2)

            r2 = kpatch.patch_sched_qos_rtg_uclamp(kdir)
            for k, v in r2.items():
                self.assertEqual(v, "already_applied", f"not idempotent: {k}={v}")

        init_sh = (HMOS6_DIR / "init-waffle-hmos6.sh").read_text(encoding="utf-8")
        for token in (
            "nicmd.rc",
            "feature_enabler_client.rc",
            "qms.rc",
            "qseecomd.rc",
            "android.hardware.secure_element-service.qti.rc",
            "vendor\\.(per_mgr|per_proxy)",
            "/proc/sys/walt/input_boost/input_boost_freq",
            "1440000 0 0 0 0 0 0 0",
            "/sys/devices/system/cpu/bus_dcvs",
            "2736000",
            "/proc/1/root/data/log/warninglog/*",
        ):
            self.assertIn(token, init_sh)

    def test_v35_adreno_vulkan_icd_and_msm_vidc_omx_decoder(self):
        vk_c = (HMOS6_DIR / "hmos6_vulkan_adreno.c").read_text(encoding="utf-8")
        for token in (
            "vk_icdNegotiateLoaderICDInterfaceVersion",
            "vk_icdGetInstanceProcAddr",
            "vkGetInstanceProcAddr",
            "vkGetDeviceProcAddr",
            "hoa_warm_musl_tls_slot",
            "/android/vendor/lib64/hw/vulkan.adreno.so",
            "VK_OHOS_native_buffer",
            "VK_OHOS_external_memory",
            "vkGetSwapchainGrallocUsageOHOS",
            "vkAcquireImageOHOS",
            "vkQueueSignalReleaseImageOHOS",
            "HOA_HBM_USE_MEM_DMA",
            "HOA_HBM_USE_HW_RENDER",
            "HOA_HBM_USE_HW_TEXTURE",
            "HOA_HBM_USE_HW_COMPOSER",
        ):
            self.assertIn(token, vk_c)

        omx_c = (HMOS6_DIR / "hmos6_omx_vidc.c").read_text(encoding="utf-8")
        for token in (
            "OMX_Init",
            "OMX_Deinit",
            "OMX_ComponentNameEnum",
            "OMX_GetRolesOfComponent",
            "OMX_GetHandle",
            "OMX_FreeHandle",
            "/dev/video32",
            "/dev/dma_heap/qcom,system",
            "V4L2_MEMORY_DMABUF",
            "DMA_HEAP_IOCTL_ALLOC",
            "DMA_BUF_IOCTL_SYNC",
            "OMX.qcom.video.decoder.avc",
            "OMX.qcom.video.decoder.hevc",
            "HOA_HBM_USE_VIDEO_DECODER",
            "OMX_IndexParamGetBufferHandleUsage",
            "CODEC_BUFFER_TYPE_DYNAMIC_HANDLE",
        ):
            self.assertIn(token, omx_c)

        hcs = (HMOS6_DIR / "hdf_default_hmos6_waffle.hcs").read_text(encoding="utf-8")
        for token in (
            'hostName = "codec_host"',
            'moduleName = "libcodec_driver.z.so"',
            'serviceName = "codec_component_manager_service"',
            'deviceMatchAttr = "media_codec_capabilities"',
            "use_openmax = true",
            "HDF_video_hw_dec_avc_qcom",
            "HDF_video_hw_dec_hevc_qcom",
            'name = "OMX.qcom.video.decoder.avc"',
            'name = "OMX.qcom.video.decoder.hevc"',
        ):
            self.assertIn(token, hcs)

        init_sh = (HMOS6_DIR / "init-waffle-hmos6.sh").read_text(encoding="utf-8")
        for token in (
            "/hoa_hal/vulkan.adreno_ohos.so /root/vendor/lib64/passthrough/vulkan.hvgr_v200.so",
            "/hoa_hal/libOMX_Core.z.so /root/vendor/lib64/libOMX_Core.z.so",
            '"name": "codec_host"',
            "/dev/video32 /dev/video33",
        ):
            self.assertIn(token, init_sh)

    def test_v38_sm8650_hardware_video_encoder_build_and_device_evidence(self):
        omx_c = (HMOS6_DIR / "hmos6_omx_vidc.c").read_text(encoding="utf-8")
        for token in (
            "OMX.qcom.video.encoder.avc",
            "OMX.qcom.video.encoder.hevc",
            "video_encoder.avc",
            "video_encoder.hevc",
            "/dev/video33",
            "V4L2_ENC_CMD_STOP",
            "VIDIOC_ENCODER_CMD",
            "V4L2_CID_MPEG_VIDEO_BITRATE",
            "V4L2_CID_MPEG_VIDEO_GOP_SIZE",
            "V4L2_CID_MPEG_VIDEO_H264_PROFILE",
            "V4L2_CID_MPEG_VIDEO_HEVC_PROFILE",
            "V4L2_MPEG_VIDEO_HEADER_MODE_JOINED_WITH_1ST_FRAME",
            "V4L2_CID_MPEG_VIDEO_FORCE_KEY_FRAME",
            "CodecVideoParamHevc",
            "copy_nv12_from_omx_input",
            "v4l2_in_sizeimage",
            "HOA_HBM_USE_VIDEO_ENCODER",
            "OMX_BUFFERFLAG_SYNCFRAME",
        ):
            self.assertIn(token, omx_c)

        direct_probe = (HMOS6_DIR / "hoa_venc_verify.c").read_text(encoding="utf-8")
        for token in (
            "OMX.qcom.video.encoder.avc",
            "OMX.qcom.video.encoder.hevc",
            "OMX_IndexParamVideoBitrate",
            "CodecVideoParamHevc",
            "VENC_NALS",
            "VENC_VERIFY_PASS",
        ):
            self.assertIn(token, direct_probe)
        ndk_probe = (HMOS6_DIR / "hoa_avcodec_venc_verify.c").read_text(encoding="utf-8")
        for token in (
            "OH_VideoEncoder_CreateByMime",
            "OH_VideoEncoder_Configure",
            "OH_VideoEncoder_Prepare",
            "OH_VideoEncoder_Start",
            "OH_VideoEncoder_PushInputBuffer",
            "OH_VideoEncoder_Destroy",
            "VENC_AVCODEC_END_TO_END_PASS",
        ):
            self.assertIn(token, ndk_probe)

        hcs = (HMOS6_DIR / "hdf_default_hmos6_waffle.hcs").read_text(encoding="utf-8")
        for token in (
            "VideoHwEncoders",
            "HDF_video_hw_enc_avc_qcom",
            "HDF_video_hw_enc_hevc_qcom",
            'name = "OMX.qcom.video.encoder.avc"',
            'name = "OMX.qcom.video.encoder.hevc"',
            "bitRateMode = [1, 2]",
            "canSwapWidthHeight = true",
        ):
            self.assertIn(token, hcs)

        artifact_dir = REPO_ROOT / "artifacts/adr002-p3-12-venc"
        report = json.loads((artifact_dir / "build_report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["evidence_class"], "BUILD_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertEqual(report["status"], "BUILD_PASS_DEVICE_NOT_RUN")
        self.assertEqual(report["build"]["exit_code"], 0)
        self.assertEqual(report["elf_verification"]["defined_omx_export_count"], 6)
        self.assertEqual(report["elf_verification"]["machine"], "AArch64")
        self.assertEqual(report["elf_verification"]["needed"], ["libc.so"])
        self.assertEqual(report["device_verification"]["status"], "NOT_RUN")
        self.assertEqual(report["device_verification"]["encoded_frames_verified"], 0)
        self.assertEqual(report["scope"]["device_operations"], 0)
        self.assertFalse(report["boot_image"]["fastboot_executed"])
        self.assertEqual(report["boot_image"]["inspect_bootimg_exit_code"], 0)
        self.assertEqual(report["boot_image"]["safe_boot_dry_run_exit_code"], 0)
        pack = json.loads((artifact_dir / "pack_report.json").read_text(encoding="utf-8"))
        self.assertEqual(pack["evidence_class"], "BUILD_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertEqual(pack["status"], "PACK_PASS_DEVICE_NOT_RUN")
        self.assertEqual(pack["output"]["sha256"], report["boot_image"]["sha256"])
        self.assertEqual(pack["output"]["bytes"], 39886848)
        self.assertEqual(pack["initramfs"]["cpio_entries_including_trailer"], 126)
        self.assertTrue(pack["initramfs"]["round_trip_verified"])
        self.assertTrue(pack["checks"]["bytes_outside_initramfs_slot_and_length_word_unchanged"])
        self.assertTrue(pack["checks"]["boot_header_unchanged"])
        self.assertEqual(pack["checks"]["device_operations"], 0)
        self.assertEqual({item["name"] for item in pack["replacements"]}, {
            "hoa_hal/libOMX_Core.z.so", "hoa_hal/hdf_default.hcb",
        })
        for name, item in report["outputs"].items():
            payload = (artifact_dir / name).read_bytes()
            self.assertEqual(hashlib.sha256(payload).hexdigest(), item["sha256"])
            if "bytes" in item:
                self.assertEqual(len(payload), item["bytes"])
        for name, item in report["sources"].items():
            payload = (REPO_ROOT / name).read_bytes()
            self.assertEqual(hashlib.sha256(payload).hexdigest(), item["sha256"])
        decompiled = (artifact_dir / "hdf_default_v38.decompiled.hcs").read_text(encoding="utf-8")
        self.assertIn("VideoHwEncoders", decompiled)
        self.assertIn('name = "OMX.qcom.video.encoder.avc"', decompiled)
        self.assertIn('name = "OMX.qcom.video.encoder.hevc"', decompiled)

        device = json.loads((artifact_dir / "device_report.json").read_text(encoding="utf-8"))
        self.assertEqual(device["evidence_class"], "DEVICE_RAM_ONLY_EVIDENCE")
        self.assertEqual(device["status"], "PASS")
        self.assertEqual(device["boot"]["fastboot_boot_count"], 1)
        self.assertEqual(device["boot"]["fastboot_flash_or_erase_count"], 0)
        self.assertEqual(
            device["cold_boot_bind_verification"]["libomx_bind_target_sha256"],
            "e16c4832bd4862a52f6c605f6b3e4b6cc2986f5f329da63f485ef4951badb224",
        )
        for codec in ("avc", "hevc"):
            direct = device["direct_omx_encoding"][codec]
            self.assertEqual(direct["input_frames"], 12)
            self.assertEqual(direct["output_frames"], 12)
            self.assertTrue(direct["eos"])
            self.assertGreater(direct["idr_count"], 0)
            self.assertEqual(direct["verify_exit_code"], 0)
            commercial = device["commercial_oh_videoencoder"][codec]
            self.assertEqual(commercial["input_frames"], 12)
            self.assertEqual(commercial["output_frames"], 12)
            self.assertEqual(commercial["configure_rc"], 0)
            self.assertEqual(commercial["prepare_rc"], 0)
            self.assertEqual(commercial["start_rc"], 0)
            self.assertEqual(commercial["stop_rc"], 0)
            self.assertEqual(commercial["destroy_rc"], 0)
            self.assertTrue(commercial["eos"])
            self.assertEqual(commercial["verify_exit_code"], 0)
        regression = device["decoder_regression"]
        self.assertEqual(regression["direct_omx_baseline_h264"]["decoded_frames"], 5)
        self.assertEqual(regression["direct_omx_new_direct_avc"]["decoded_frames"], 12)
        self.assertEqual(regression["direct_omx_new_commercial_avc"]["decoded_frames"], 12)
        self.assertEqual(regression["commercial_oh_videodecoder_baseline_h264"]["decoded_frames"], 5)
        self.assertEqual(regression["commercial_oh_videodecoder_new_commercial_avc"]["decoded_frames"], 12)
        for name, item in device["retrieved_synthetic_streams"].items():
            if not isinstance(item, dict):
                continue
            payload = (artifact_dir / name).read_bytes()
            self.assertEqual(len(payload), item["bytes"])
            self.assertEqual(hashlib.sha256(payload).hexdigest(), item["sha256"])
            self.assertEqual(item["ffprobe_frames"], 12)
        self.assertEqual(device["final_health"]["kernel_hard_errors"], 0)
        self.assertEqual(device["final_health"]["kgsl_gpu_page_faults"], 0)
        self.assertEqual(device["final_health"]["codec_or_av_codec_crash_count"], 0)
        self.assertTrue(device["cleanup"]["ram_cleaned_verified"])

    def test_hoa_touch_bridge_key_f4_wakes_with_key_power_when_blanked(self):
        tb_c = (REPO_ROOT / "tools/sm8650_port/debug/hoa_touch_bridge.c").read_text(encoding="utf-8")
        self.assertIn("/sys/class/backlight/panel0-backlight/brightness", tb_c)
        self.assertIn("panel_is_blanked", tb_c)
        self.assertIn("KEY_POWER", tb_c)

    def test_device_p3_2_hmos6_live_evidence_honesty(self):
        live_path = REPO_ROOT / "artifacts/adr002-sm8650/device_p3_2_hmos6_live.json"
        data = json.loads(live_path.read_text(encoding="utf-8"))
        self.assertEqual(data["evidence_class"], "DEVICE_RAM_ONLY_EVIDENCE")
        self.assertEqual(data["status"], "PASS")
        self.assertEqual(data["device"]["stock_android_preserved"]["boot_partitions_flashed"], 0)
        self.assertFalse(data["device"]["stock_android_preserved"]["stock_userdata_466gib_touched"])
        self.assertTrue(data["device"]["stock_android_preserved"]["fastboot_boot_ram_only"])
        v22 = data["live_verification_v22"]
        self.assertEqual(v22["kgsl_gpu_page_faults"], 0)
        self.assertEqual(v22["audio_fix"]["get_volume_group_infos_or_primary_nullptr_errors"], 0)
        self.assertEqual(v22["display_and_wake_fix"]["devicecache_dump_hilog_storms"], 0)
        self.assertLessEqual(v22["display_and_wake_fix"]["post_test_steady_state"]["sync_file_fds"], 4)
        self.assertTrue(v22["touch_and_dt2w_fix"]["ioplustouch_aidl_armed_via_busybox_nsenter"])
        self.assertEqual(v22["subsystems_online"]["new_appfreeze_count"], 0)
        v25c = data["live_verification_v25c"]
        self.assertEqual(v25c["official_developer_mode"]["hdcd_listening_tcp_port"], 8712)
        self.assertEqual(v25c["official_developer_mode"]["usb0_netmanager_update_spam_count"], 0)
        self.assertTrue(v25c["commercial_wifi7_stack"]["wpa_host_ondemand_started"])
        self.assertGreaterEqual(v25c["commercial_wifi7_stack"]["commercial_wifi_manager_scan_ap_count"], 20)
        self.assertEqual(v25c["dynamic_ltpo_120hz_and_wake"]["drm_active_120hz_mode"], "1440x3168x120cmd")
        self.assertLessEqual(v25c["dynamic_ltpo_120hz_and_wake"]["composer_host_sync_file_fds_steady"], 4)
        self.assertEqual(v25c["dynamic_ltpo_120hz_and_wake"]["new_appfreeze_count"], 0)
        self.assertTrue(v25c["stock_android_clean_return_verified"])
        v26 = data["live_verification_v26"]
        self.assertTrue(v26["all_five_v26_hal_and_hgm_ro_bind_mounts_sha256_verified"])
        self.assertEqual(v26["desktop_icons_fix"]["launcher_db_gridlayout_info_rows"], 31)
        self.assertEqual(v26["brightness_slider_fix"]["ohos_backlight_scale_max"], 10000)
        self.assertEqual(v26["video_nv12_chroma_fix"]["qti_linear_nv12_format_hex"], "0x109")
        self.assertTrue(v26["video_clock_audio_pacing_fix"]["clock_monotonic_abstime_pacing_enabled"])
        self.assertFalse(v26["video_clock_audio_pacing_fix"]["hardware_speaker_audio_enabled_yet"])
        self.assertEqual(v26["smooth_120hz_and_rosen_gpu_fix"]["rosen_ui_first_enabled"], 1)
        self.assertEqual(v26["smooth_120hz_and_rosen_gpu_fix"]["hgm_ui_power_config_fps"], 120)
        self.assertLessEqual(v26["smooth_120hz_and_rosen_gpu_fix"]["composer_host_sync_file_fds_steady"], 4)
        self.assertEqual(v26["smooth_120hz_and_rosen_gpu_fix"]["kgsl_gpu_page_faults"], 0)
        self.assertEqual(v26["smooth_120hz_and_rosen_gpu_fix"]["new_appfreeze_count"], 0)
        v30 = data["live_verification_v30"]
        self.assertTrue(v30["boot_completed_verified"])
        tfd = v30["kernel_timerfd_poweroff_alarm_fix"]
        self.assertEqual(tfd["vmlinux_symvers_drifted"], 0)
        self.assertEqual(tfd["time_service_open_timerfd_count"], 7)
        self.assertEqual(tfd["form_error_16501000_count"], 0)
        self.assertEqual(tfd["timerfd_create_failed_error_count"], 0)
        self.assertGreaterEqual(tfd["desktop_widgets_registered_and_rendered"], 4)
        hap = v30["pm8550b_130hz_lra_haptics_fix"]
        self.assertEqual(hap["hdi_probe_initial_is_vibrator_running"], 0)
        self.assertEqual(hap["hdi_probe_start_by_intensity_long_press_light_ret"], 0)
        self.assertEqual(hap["hdi_probe_start_by_intensity_long_press_light_running_after_30ms"], 0)
        self.assertEqual(hap["hdi_probe_start_by_intensity_dialer_ret"], 0)
        self.assertEqual(hap["hdi_probe_start_by_intensity_dialer_running_after_30ms"], 0)
        self.assertEqual(hap["dmesg_lra_impedance_ohm"], 9)
        cf = v30["carried_forward_v27_v28_v29_daily_driver_fixes"]
        self.assertTrue(cf["dual_speaker_audioreach_pal_adsp_active"])
        self.assertEqual(cf["brightness_16bit_scale_max"], 65535)
        self.assertEqual(cf["cpu_governor_all_policies"], "walt")
        v32 = data["live_verification_v32"]
        self.assertTrue(v32["boot_completed_verified"])
        bfix = v32["binder_oneway_sender_pid_fix"]
        self.assertEqual(bfix["vmlinux_symvers_drifted"], 0)
        self.assertEqual(bfix["is_calling_pid_valid_fail_count"], 0)
        self.assertEqual(bfix["no_application_agent_registered_count"], 0)
        self.assertEqual(bfix["animation_finish_callback_timeout_count"], 0)
        self.assertTrue(bfix["user_hands_on_confirmed_on_v31_widgets_visible"])
        mfix = v32["memcg_zswapd_alias_and_sa1909_fix"]
        self.assertEqual(mfix["vmlinux_symvers_drifted"], 0)
        self.assertEqual(mfix["zswapd_alias_files_present"], 7)
        self.assertTrue(mfix["user100_memcg_zswapd_single_param_created_by_memmgr"])
        self.assertEqual(mfix["sa1909_not_start_error_count"], 0)
        self.assertEqual(mfix["memmgr_service_null_error_count"], 0)
        self.assertEqual(mfix["enospc_error_count"], 0)
        self.assertTrue(mfix["user_hands_on_confirmed_on_v32_keyboard_unfreeze"])
        st32 = v32["steady_state_health"]
        self.assertEqual(st32["composer_host_fds"], 27)
        self.assertEqual(st32["kgsl_gpu_page_faults"], 0)
        self.assertEqual(st32["cpu_governor_all_policies"], "walt")
        v33 = data["live_verification_v33r1"]
        self.assertTrue(v33["boot_completed_verified"])
        mic = v33["hardware_dual_mic_capture_fix"]
        self.assertTrue(mic["vdi_live_verification_passed_6_of_6"])
        self.assertEqual(mic["vdi_48k_stereo_ambient_bufsize"], 3840)
        self.assertGreater(mic["vdi_48k_fullduplex_acoustic_gain_ratio"], 100.0)
        self.assertEqual(mic["vdi_mic_muted_nonzero_samples"], 0)
        self.assertGreater(mic["vdi_mic_unmuted_nonzero_samples"], 1000)
        self.assertEqual(mic["vdi_capture_frame_ec_rc"], 0)
        self.assertEqual(mic["vdi_capture_frame_ec_ref_nonzero"], 0)
        self.assertEqual(mic["vdi_16k_mono_reconfig_bufsize"], 640)
        self.assertGreater(mic["vdi_44100_stereo_s32_resampled_nonzero_samples"], 500)
        self.assertEqual(mic["sigabrt_or_stack_chk_fail_count"], 0)
        cf33 = v33["carried_forward_health_invariants"]
        self.assertEqual(cf33["sa1909_not_start_error_count"], 0)
        self.assertEqual(cf33["is_calling_pid_valid_fail_count"], 0)
        self.assertEqual(cf33["kgsl_gpu_page_faults"], 0)
        self.assertEqual(cf33["cpu_governor_all_policies"], "walt")
        v34 = data["live_verification_v34"]
        self.assertTrue(v34["boot_completed_verified"])
        self.assertGreaterEqual(v34["loaded_kernel_modules"], 560)
        q34 = v34["qos_rtg_walt_uclamp_bridge"]
        self.assertEqual(q34["vmlinux_symvers_drifted"], 0)
        self.assertGreater(q34["stats_t130s_uclamp_applied"], 10000)
        self.assertGreater(q34["stats_t130s_qos_apply"], 5000)
        self.assertGreaterEqual(q34["stats_t130s_qos_policy"], 1)
        self.assertIn(576, q34["render_service_effective_uclamp_min_observed"])
        self.assertIn(576, q34["audio_server_effective_uclamp_min_observed"])
        self.assertEqual(q34["qos_open_errors"], 0)
        w34 = v34["factory_sm8650_walt_and_bus_dcvs"]
        self.assertEqual(w34["sched_boost"], 0)
        self.assertEqual(w34["input_boost_ms"], 100)
        self.assertEqual(w34["bwmon_ddr_max_freq"], 2736000)
        self.assertFalse(w34["swap_or_zram_modified"])
        h34 = v34["halium_crash_loop_slimming"]
        self.assertEqual(h34["updatable_crashing_count"], 0)
        self.assertEqual(h34["vendor_nicmd_count"], 0)
        self.assertEqual(h34["vendor_per_mgr_count"], 0)
        st34 = v34["steady_state_health"]
        self.assertEqual(st34["sa1909_not_start_error_count"], 0)
        self.assertEqual(st34["is_calling_pid_valid_fail_count"], 0)
        self.assertEqual(st34["enospc_error_count"], 0)
        self.assertEqual(st34["kgsl_gpu_page_faults"], 0)
        self.assertEqual(st34["cpu_governor_all_policies"], "walt")
        v35 = data["live_verification_v35r3"]
        self.assertTrue(v35["boot_completed_verified"])
        self.assertTrue(v35["cold_boot_ro_bind_mounts_sha256_verified"])
        vk35 = v35["adreno750_vulkan13_icd"]
        self.assertEqual(vk35["physical_device_name"], "Adreno (TM) 750")
        self.assertEqual(vk35["api_version"], "1.3.128")
        self.assertGreaterEqual(vk35["device_extension_count"], 120)
        self.assertTrue(vk35["vk_ohos_native_buffer_supported"])
        self.assertTrue(vk35["vk_ohos_external_memory_supported"])
        self.assertTrue(vk35["vk_khr_swapchain_supported"])
        self.assertEqual(vk35["vk_gralloc_usage_ohos_rc"], 0)
        self.assertEqual(vk35["vk_gralloc_usage_ohos_hex"], "0x308")
        self.assertEqual(vk35["gpu_cmd_fill_buffer_dwords_matched"], 1024)
        self.assertEqual(vk35["verify_exit_code"], 0)
        vd35 = v35["sm8650_iris33_vpu_hw_video_decoder"]
        self.assertEqual(vd35["v4l2_device"], "/dev/video32")
        self.assertEqual(vd35["v4l2_memory_mode"], "V4L2_MEMORY_DMABUF")
        self.assertTrue(vd35["codec_host_alive_from_cold_boot"])
        self.assertEqual(vd35["direct_omx_h264_320x240_frames_decoded"], 5)
        self.assertEqual(vd35["direct_omx_verify_exit_code"], 0)
        self.assertEqual(vd35["commercial_oh_videodecoder_hw_avc_discovered"], "OMX.qcom.video.decoder.avc")
        self.assertEqual(vd35["commercial_oh_videodecoder_hw_hevc_discovered"], "OMX.qcom.video.decoder.hevc")
        self.assertTrue(vd35["commercial_oh_videodecoder_is_hw"])
        self.assertEqual(vd35["commercial_oh_videodecoder_frames_decoded"], 5)
        self.assertEqual(vd35["commercial_oh_videodecoder_err_count"], 0)
        self.assertEqual(vd35["commercial_oh_videodecoder_nonzero_bytes"], 115200)
        self.assertEqual(vd35["commercial_oh_videodecoder_verify_exit_code"], 0)
        cf35 = v35["carried_forward_health"]
        self.assertEqual(cf35["kgsl_gpu_page_faults"], 0)
        self.assertEqual(cf35["is_calling_pid_valid_fail_count"], 0)
        self.assertEqual(cf35["sa1909_not_start_error_count"], 0)
        self.assertEqual(cf35["updatable_crashing_or_cppcrash_count"], 0)
        self.assertTrue(cf35["ephemeral_probe_dir_cleaned"])
        v36 = data["live_verification_v36"]
        self.assertTrue(v36["boot_completed_verified"])
        self.assertTrue(v36["cold_boot_ro_bind_mounts_sha256_verified"])
        s36 = v36["sm8650_adsp_qsh_sensors"]
        self.assertEqual(s36["ro_bind_target"], "/vendor/lib64/libhdi_sensor_impl.z.so")
        self.assertTrue(s36["sensor_host_alive_from_cold_boot"])
        self.assertEqual(s36["sensor_host_uid"], 3033)
        self.assertTrue(s36["sensors_sa_3601_alive_from_cold_boot"])
        self.assertEqual(s36["sensors_sa_3601_uid"], 6688)
        self.assertEqual(s36["halium_multihal_hardware_sensors_count"], 45)
        self.assertTrue(s36["halium_sensorservice_alive_from_cold_boot"])
        self.assertEqual(s36["commercial_ndk_oh_sensor_get_infos_rc"], 0)
        self.assertEqual(s36["commercial_ndk_oh_sensor_count"], 20)
        self.assertEqual(s36["front_under_display_als_mapped_from_oplus_type"], 33171070)
        self.assertGreaterEqual(s36["commercial_ndk_live_streaming_sensor_types"], 7)
        self.assertEqual(s36["commercial_ndk_verify_exit_code"], 0)
        self.assertGreater(s36["live_samples_verified"]["ambient_light_5_samples"], 0)
        self.assertGreater(s36["live_samples_verified"]["gravity_257_z_mps2"], 9.0)
        self.assertIn("bmi26x Accelerometer Non-wakeup", s36["commercial_system_services_auto_subscribed_sensors"])
        self.assertIn("tcs3720 Oplus High_pwm Light Sensor Non-wakeup", s36["commercial_system_services_auto_subscribed_sensors"])
        cf36 = v36["carried_forward_health"]
        self.assertEqual(cf36["kgsl_gpu_page_faults"], 0)
        self.assertEqual(cf36["is_calling_pid_valid_fail_count"], 0)
        self.assertEqual(cf36["sensor_host_or_sa_crash_count"], 0)
        self.assertTrue(cf36["ephemeral_probe_dir_cleaned"])
        v37 = data["live_verification_v37r1"]
        self.assertTrue(v37["boot_completed_verified"])
        self.assertTrue(v37["cold_boot_ro_bind_mounts_sha256_verified"])
        bt37 = v37["wcn7850_bluetooth54_and_a2dp"]
        self.assertEqual(bt37["ro_bind_target"], "/vendor/lib64/libbt_vendor.z.so")
        self.assertEqual(bt37["controller_hci_version_hex"], "0x0d")
        self.assertEqual(bt37["controller_manufacturer_hex"], "0x001d")
        self.assertTrue(bt37["blue_host_alive_from_cold_boot"])
        self.assertEqual(bt37["blue_host_uid"], 3021)
        self.assertTrue(bt37["bluetooth_service_alive_from_cold_boot"])
        self.assertTrue(bt37["a2dp_host_startable_uid_3043_zero_crashes"])
        self.assertFalse(bt37["a2dp_offload_supported_param"])
        self.assertEqual(bt37["commercial_ndk_switch_state_rc"], 0)
        self.assertEqual(bt37["commercial_ndk_switch_state"], 2)
        self.assertEqual(bt37["commercial_bt_gap_state"], 1)
        self.assertTrue(bt37["commercial_ble_enabled"])
        self.assertEqual(bt37["commercial_ndk_verify_exit_code"], 0)
        self.assertEqual(bt37["ota_ble_rf_scan_exit_code"], 0)
        self.assertGreater(bt37["ota_ble_rf_scan_total_adv_packets"], 0)
        self.assertGreater(bt37["ota_ble_rf_scan_unique_transmitters"], 0)
        self.assertFalse(bt37["ota_ble_rf_scan_macs_or_names_logged"])
        cf37 = v37["carried_forward_health"]
        self.assertEqual(cf37["kgsl_gpu_page_faults"], 0)
        self.assertEqual(cf37["is_calling_pid_valid_fail_count"], 0)
        self.assertEqual(cf37["bt_host_or_service_crash_count"], 0)
        self.assertTrue(cf37["ephemeral_probe_dir_cleaned"])
        v38 = data["live_verification_v38"]
        self.assertTrue(v38["boot_completed_verified"])
        self.assertTrue(v38["cold_boot_ro_bind_mounts_sha256_verified"])
        self.assertEqual(v38["fastboot_boot_count"], 1)
        self.assertEqual(v38["physical_partitions_flashed"], 0)
        enc38 = v38["sm8650_iris33_vpu_hw_video_encoder"]
        self.assertEqual(enc38["v4l2_device"], "/dev/video33")
        self.assertTrue(enc38["commercial_oh_videoencoder_is_hw"])
        for key in (
            "direct_omx_avc_320x240",
            "direct_omx_hevc_320x240",
            "commercial_ndk_avc_320x240",
            "commercial_ndk_hevc_320x240",
        ):
            self.assertEqual(enc38[key]["input_frames"], 12)
            self.assertEqual(enc38[key]["output_frames"], 12)
            self.assertTrue(enc38[key]["eos"])
            self.assertGreater(enc38[key]["idr"], 0)
            self.assertEqual(enc38[key]["verify_exit_code"], 0)
        dec38 = v38["h264_decoder_regression"]
        self.assertEqual(dec38["direct_omx_baseline_frames"], 5)
        self.assertEqual(dec38["direct_omx_new_direct_avc_frames"], 12)
        self.assertEqual(dec38["direct_omx_new_commercial_avc_frames"], 12)
        self.assertEqual(dec38["commercial_oh_videodecoder_baseline_frames"], 5)
        self.assertEqual(dec38["commercial_oh_videodecoder_new_commercial_avc_frames"], 12)
        self.assertEqual(dec38["all_verify_exit_codes"], 0)
        cf38 = v38["carried_forward_health"]
        self.assertEqual(cf38["kernel_hard_errors"], 0)
        self.assertEqual(cf38["kgsl_gpu_page_faults"], 0)
        self.assertEqual(cf38["codec_or_av_codec_crash_count"], 0)
        self.assertTrue(cf38["ephemeral_ram_files_cleaned"])
        self.assertNotIn("hardware_video_encoder_video33", data["honest_boundaries"]["not_yet_adapted_subsystems"])
        self.assertNotIn("bluetooth", data["honest_boundaries"]["not_yet_adapted_subsystems"])
        self.assertNotIn("hardware_speaker_audio_output_pal_adsp", data["honest_boundaries"]["not_yet_adapted_subsystems"])
        self.assertFalse(data["honest_boundaries"]["appgallery_cloud_download_accepted"])
        self.assertIn("403", data["honest_boundaries"]["appgallery_cloud_hard_boundary"])

    def test_kernel_patcher_f2fs_compression_and_sysrq_guard(self):
        patcher = (REPO_ROOT / "tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py").read_text(encoding="utf-8")
        for token in (
            "F2FS_FEATURE_COMPRESSION",
            "f2fs_release_verity_compress_blocks",
            "converting userspace sysrq-c crash",
            "drivers/tty/sysrq.c",
        ):
            self.assertIn(token, patcher)

        diag = (REPO_ROOT / "tools/sm8650_port/debug/qcom_900e_diag.py").read_text(encoding="utf-8")
        self.assertIn("*KCONSOLE*", diag)

    def test_phase3_artifact_honesty_and_gates(self):
        art_path = REPO_ROOT / "artifacts/adr002-sm8650/hmos6_waffle_phase3_build.json"
        data = json.loads(art_path.read_text(encoding="utf-8"))
        self.assertEqual(data["evidence_class"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertFalse(data["device_touched"])
        self.assertFalse(data["honest_boundaries"]["commercial_on_physical_device_booted"])
        kern = data["kernel_codesign_xpm_zero_kmi"]
        self.assertEqual(kern["vmlinux_symvers_matched"], 8454)
        self.assertEqual(kern["vmlinux_symvers_drifted"], 0)
        self.assertEqual(kern["kcfi_typeid_matched"], 2042)
        self.assertEqual(kern["kcfi_typeid_drifted"], 0)
        elf = data["commercial_hal_overlay_and_abi_audit"]["elf_abi_audit"]
        self.assertEqual(elf["passed_binaries"], 24)
        self.assertEqual(elf["total_missing_libs"], 0)
        self.assertEqual(elf["total_missing_strong_syms"], 0)
        st = data["zero_android_touch_storage_layout"]
        self.assertTrue(st["fits_super_free_space"])
        self.assertGreater(st["headroom_bytes"], 0)

    def test_repaired_knowledge_base_complete_and_sanitized(self):
        repaired_dir = REPO_ROOT / "repaired"
        expected = {
            "README.md",
            "01-boot-kernel-anti900e-and-dualboot-safety.md",
            "02-display-120hz-wake-ghosting-brightness-and-video.md",
            "03-audio-audioreach-dual-speaker-and-musl-bionic-tls.md",
            "04-haptics-pm8550b-130hz-linear-motor.md",
            "05-time-service-widgets-touch-wifi7-and-sandbox.md",
            "06-performance-qos-rtg-walt-uclamp-and-halium-slimming.md",
            "07-adreno750-vulkan13-and-sm8650-hw-video-decode.md",
            "08-sm8650-adsp-qsh-hardware-sensors.md",
            "09-sm8650-wcn7850-bluetooth54-and-a2dp.md",
        }
        actual = {p.name for p in repaired_dir.glob("*.md")}
        self.assertTrue(expected.issubset(actual), f"Missing repaired docs: {expected - actual}")
        readme_txt = (repaired_dir / "README.md").read_text(encoding="utf-8")
        for doc in expected - {"README.md"}:
            self.assertIn(doc, readme_txt)

    def test_hmos6_sensor_qcom_vdi_source_invariants(self):
        src = (HMOS6_DIR / "hmos6_sensor_qcom_vdi.cpp").read_text(encoding="utf-8")
        for token in (
            "ISensorInterfaceVdi",
            "WrapperSensorVdi",
            "hdfVdiDesc",
            "hoa_warm_musl_tls_slot",
            "OPLUS_SENSOR_TYPE_HIGH_PWM_RGB",
            "33171070",
            "HDF_SENSOR_TYPE_AMBIENT_LIGHT",
            "GetAllSensorInfo",
            "ASensorManager_getInstanceForPackage",
        ):
            self.assertIn(token, src)

    def test_hmos6_bt_vendor_qcom_source_invariants(self):
        src = (HMOS6_DIR / "hmos6_bt_vendor_qcom.cpp").read_text(encoding="utf-8")
        for token in (
            "BLUETOOTH_VENDOR_LIB_INTERFACE",
            "BtVendorInterfaceT",
            "hoa_warm_musl_tls_slot",
            "libbt-hidlclient.so",
            "hidl_client_initialize",
            "hidl_client_close",
            "BT_OP_HCI_CHANNEL_OPEN",
            "BT_OP_INIT",
            "INIT_REPORT_DELAY",
        ):
            self.assertIn(token, src)

    def test_phase3_files_strictly_sanitized(self):
        files = list(HMOS6_DIR.glob("*")) + list((REPO_ROOT / "repaired").glob("*.md")) + [
            REPO_ROOT / "tools/sm8650_port/kernel/sm8650_hmos6_codesign_xpm_patcher.py",
            REPO_ROOT / "tools/sm8650_port/debug/hoa_touch_bridge.c",
            REPO_ROOT / "artifacts/adr002-sm8650/hmos6_waffle_phase3_build.json",
            REPO_ROOT / "artifacts/adr002-sm8650/device_p3_2_hmos6_live.json",
            REPO_ROOT / "artifacts/adr002-p3-12-venc/build_report.json",
            REPO_ROOT / "artifacts/adr002-p3-12-venc/device_report.json",
            REPO_ROOT / "artifacts/adr002-p3-12-venc/pack_report.json",
            REPO_ROOT / "artifacts/adr002-p3-12-venc/pack_v38.py",
            REPO_ROOT / "artifacts/adr002-p3-12-venc/hdf_default_v38.decompiled.hcs",
            REPO_ROOT / "research/sm8650-port/ADR-002-P1-REMOTE-DEBUG-AND-KERNEL.md",
        ]
        bad_patterns = (
            re.compile(r"/Users/"),
            re.compile(r"u:(?:r|object_r):"),
            re.compile(r"\b192\.168\.0\.\d+\b"),
        )
        for p in files:
            if not p.is_file():
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore")
            for pat in bad_patterns:
                self.assertIsNone(pat.search(txt), f"Sanitization leak {pat.pattern!r} in {p.name}")


if __name__ == "__main__":
    unittest.main()
