"""Unit tests for ADR-001-V7c LAB_ONLY OpenHarmony 6.0 UserAuth v4.0 + PinAuth v3.0
+ Daily-Use HDF Hosts + Commercial HarmonyOS 6 OOBE/Home Desktop harness (pure offline, 0 VM runs)."""
from __future__ import annotations

import unittest
from unittest import mock

from tools.vm_lab import v5b, v7b, v7c


def _fake_v7b_base(newly_launched: list[str] | None = None) -> dict:
    return {
        "passed": True,
        "checks": {"v7b_stub": True},
        "metrics": {},
        "v5_metrics": {},
        "v5d_metrics": {},
        "v6_metrics": {},
        "v7_metrics": {},
        "v7b_metrics": {
            "interactive": {
                "newly_launched_apps_after_hid": newly_launched
                if newly_launched is not None
                else ["com.huawei.hmos.settings", "com.ohos.contacts", "com.huawei.hmos.photos"],
            }
        },
    }


def _sample_ctrl(pwr_t3: int = 546) -> str:
    return "\n".join([
        "ADR001V7C_INIT_AUTH ua_drv_ok=1 ua_svc_ok=1 pa_drv_ok=1 pa_svc_ok=1",
        "ADR001V7C_PROBE_AUTH tick=1 ua_pid=547 pa_pid=645 uiam_pid=597 ua_map_drv=1 ua_map_svc=1 pa_map_drv=1 pa_map_svc=1 ua_files=0 pa_files=0 pwr_pid=546 vib_pid=540 lgt_pid=539",
        "ADR001V7C_PROBE_AUTH tick=2 ua_pid=547 pa_pid=645 uiam_pid=597 ua_map_drv=1 ua_map_svc=1 pa_map_drv=1 pa_map_svc=1 ua_files=0 pa_files=0 pwr_pid=546 vib_pid=540 lgt_pid=539",
        f"ADR001V7C_PROBE_AUTH tick=3 ua_pid=547 pa_pid=645 uiam_pid=597 ua_map_drv=1 ua_map_svc=1 pa_map_drv=1 pa_map_svc=1 ua_files=0 pa_files=0 pwr_pid={pwr_t3} vib_pid=540 lgt_pid=539",
        f"ADR001V7C_PROBE_AUTH tick=4 ua_pid=547 pa_pid=645 uiam_pid=597 ua_map_drv=1 ua_map_svc=1 pa_map_drv=1 pa_map_svc=1 ua_files=0 pa_files=0 pwr_pid={pwr_t3} vib_pid=540 lgt_pid=539",
    ])


def _sample_auth_meta() -> dict:
    return {
        "selftest_pass_count": 16,
        "libraries": {name: {"sha256": "0" * 64} for name in v7c.V7C_AUTH_LIBS},
    }


def _sample_auth_hilog(**overrides) -> dict:
    d = {
        "err_12300001": 11,
        "account_auth_err_12300001": 0,
        "err_12500002": 0,
        "register_inputer_fail": 0,
        "user_auth_hdi_logs": 6,
        "pin_auth_hdi_logs": 0,
        "strong_auth_state_1": 0,
        "strong_auth_state_0": 1,
        "welcome_comp_hits": 0,
        "scb_screenlock_hits": 5,
        "launcher_desktop_hits": 20,
    }
    d.update(overrides)
    return d


class TestV7cHarness(unittest.TestCase):
    def test_v7c_auth_sos_verification_and_zero_fake_auth(self) -> None:
        if not (v7c.V7C_AUTH_PROV.is_file() and v7c.V7C_AUTH_SELFTEST.is_file()):
            self.skipTest("V7c UserAuth/PinAuth .so artifacts not built yet")
        meta = v7c.verify_v7c_auth_sos()
        self.assertEqual(meta["trust_model"], "LAB_ONLY_SOFTWARE_USERIAM_NON_TEE")
        self.assertEqual(meta["auth_policy"], "REAL_CRYPTO_EMPTY_DB_ZERO_FAKE_AUTH")
        self.assertTrue(meta["vtable_abi_verified_exact_against_l53"])
        self.assertGreaterEqual(meta["selftest_pass_count"], 16)
        self.assertEqual(set(meta["libraries"].keys()), set(v7c.V7C_AUTH_LIBS))

    def test_v7c_hcs_layers_8_hosts_without_touching_baselines(self) -> None:
        hcs_v7c = (v7c.HAL_V7C_DIR / "hdf_default_v7c.hcs").read_text(encoding="utf-8")
        for host in (
            "composer_host",
            "allocator_host",
            "audio_host",
            "user_auth_host",
            "pin_auth_host",
            "power_host",
            "vibrator_host",
            "light_host",
            "user_auth_interface_service",
            "pin_auth_interface_service",
            "power_interface_service",
            "battery_interface_service",
            "thermal_interface_service",
            "vibrator_interface_service",
            "light_interface_service",
        ):
            self.assertIn(host, hcs_v7c)
        self.assertNotIn("/Users/", hcs_v7c)

        # V5b and V7b baselines must remain completely untouched
        hcs_v5b = (v5b.HAL_DIR / "hdf_default.hcs").read_text(encoding="utf-8")
        hcs_v7b = (v7b.HAL_V7B_DIR / "hdf_default_v7b.hcs").read_text(encoding="utf-8")
        self.assertNotIn("user_auth_host", hcs_v5b)
        self.assertNotIn("user_auth_host", hcs_v7b)
        self.assertNotIn("power_host", hcs_v7b)

    def test_v7c_init_and_builder_sources_sanitized_and_ro_bound(self) -> None:
        init_txt = v7c.V7C_INIT_SRC.read_text(encoding="utf-8")
        for marker in (
            "ADR001V7C_INIT_AUTH",
            "ADR001V7C_PROBE_AUTH",
            "/newroot/vendor/lib64/libuser_auth_driver.z.so",
            "/newroot/vendor/lib64/libuser_auth_interface_service_4.0.z.so",
            "/newroot/vendor/lib64/libpin_auth_driver.z.so",
            "/newroot/vendor/lib64/libpin_auth_interface_service_3.0.z.so",
            "/newroot/sys_prod/etc/graphic/hgm_policy_config.xml",
            "/newroot/system/variant/phone/base/etc/settings_data/default_settings.json",
            "MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV",
        ):
            self.assertIn(marker, init_txt)
        for p in (v7c.V7C_INIT_SRC, v7c.D / "v7c.py", v7c.D / "build_v7c_auth.sh"):
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("/Users/", txt, f"private path leaked in {p.name}")
            self.assertNotIn("u:r:", txt, f"raw SELinux label in {p.name}")
            self.assertNotIn("u:object_r:", txt, f"raw SELinux label in {p.name}")

    def test_analyze_v7c_attempt_positive_and_negative_gates(self) -> None:
        with mock.patch.object(v7b, "analyze_v7b_attempt", return_value=_fake_v7b_base()):
            ok = v7c.analyze_v7c_attempt(
                _sample_ctrl(), {}, {}, "", None, None, {}, None, {}, {},
                _sample_auth_meta(), auth_hilog=_sample_auth_hilog(),
            )
            self.assertTrue(ok["passed"])
            self.assertEqual(ok["v7c_metrics"]["daily_apps_launched"], [
                "com.huawei.hmos.photos",
                "com.huawei.hmos.settings",
                "com.ohos.contacts",
            ])

            # Negative 1: fail-closed strongAuthState=1 must fail
            bad_sa = v7c.analyze_v7c_attempt(
                _sample_ctrl(), {}, {}, "", None, None, {}, None, {}, {},
                _sample_auth_meta(), auth_hilog=_sample_auth_hilog(strong_auth_state_1=1),
            )
            self.assertFalse(bad_sa["passed"])
            self.assertFalse(bad_sa["checks"]["v7c_strong_auth_unlocked"])

            # Negative 2: AccountHelper 12300001 error must fail
            bad_iam = v7c.analyze_v7c_attempt(
                _sample_ctrl(), {}, {}, "", None, None, {}, None, {}, {},
                _sample_auth_meta(), auth_hilog=_sample_auth_hilog(account_auth_err_12300001=1),
            )
            self.assertFalse(bad_iam["passed"])
            self.assertFalse(bad_iam["checks"]["v7c_zero_useriam_auth_err"])

            # Negative 3: power_host restart between ticks must fail PID stability
            bad_pid = v7c.analyze_v7c_attempt(
                _sample_ctrl(pwr_t3=9999), {}, {}, "", None, None, {}, None, {}, {},
                _sample_auth_meta(), auth_hilog=_sample_auth_hilog(),
            )
            self.assertFalse(bad_pid["passed"])
            self.assertFalse(bad_pid["checks"]["v7c_daily_hosts_pid_stable"])

        # Negative 4: fewer than 2 native apps launched must fail
        with mock.patch.object(v7b, "analyze_v7b_attempt", return_value=_fake_v7b_base(["com.huawei.hmos.settings"])):
            bad_apps = v7c.analyze_v7c_attempt(
                _sample_ctrl(), {}, {}, "", None, None, {}, None, {}, {},
                _sample_auth_meta(), auth_hilog=_sample_auth_hilog(),
            )
            self.assertFalse(bad_apps["passed"])
            self.assertFalse(bad_apps["checks"]["v7c_multi_native_apps_launched"])


if __name__ == "__main__":
    unittest.main()
