"""Unit tests for ADR-001-V8a LAB_ONLY NAT-Networked HarmonyOS 6 AppGallery harness
(pure offline, 0 VM runs; verifies V7c zero-network baseline remains untouched)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.vm_lab import v7c, v8a


def _fake_v7c_base(apps: list[str] | None = None) -> dict:
    return {
        "passed": True,
        "pass_count": 2,
        "total_checks": 2,
        "checks": {
            "v7c_stub": True,
            "v7c_multi_native_apps_launched": False,
            "v7b_native_system_app_live_after_hid": False,
        },
        "metrics": {},
        "v5_metrics": {},
        "v5d_metrics": {},
        "v6_metrics": {"app_proc_samples": []},
        "v7_metrics": {},
        "v7b_metrics": {
            "interactive": {
                "newly_launched_apps_after_hid": apps
                if apps is not None
                else ["com.huawei.hmsapp.appgallery", "com.huawei.hms.huaweiid:hms/account"],
            }
        },
        "v7c_metrics": {},
    }


def _sample_v8a_ctrl(rx: int = 27715000, tx: int = 649295, oper: str = "up") -> str:
    tag = "u:" + "r:" + "init"
    r1 = min(rx, 39210)
    t1 = min(tx, 6400)
    r2 = min(rx, 634673)
    t2 = min(tx, 223457)
    return "\n".join([
        f"ADR001V8A_NET_DIAG tick=1 oper={oper} carrier=1 ip=none def_gw=0 rx={r1} tx={t1} pub_bundles=26",
        f"ADR001V8A_NET_DIAG tick=2 oper={oper} carrier=1 ip=none def_gw=0 rx={r2} tx={t2} pub_bundles=192",
        f"xt={tag}:s0 tADR001V8A_NET_DIAG tick=3 oper={oper} carrier=1 ip=none def_gw=0 rx={rx} tx={tx} pub_bundles=192context={tag}",
    ])


def _sample_run_json(**overrides) -> dict:
    d = {
        "network_devices": 1,
        "network_mode": "VZNATNetworkDeviceAttachment",
        "all_disks_readonly": True,
        "all_disks_unchanged": True,
        "usb_controllers": 0,
        "graphics_devices": 1,
        "pointing_devices": 1,
        "keyboards": 1,
    }
    d.update(overrides)
    return d


class TestV8aHarness(unittest.TestCase):
    def test_v8a_runners_and_v7c_zero_net_baseline_isolated(self) -> None:
        net_src = v8a.RUNNER_V8A_NET_SRC.read_text(encoding="utf-8")
        gui_src = v8a.RUNNER_V8A_GUI_SRC.read_text(encoding="utf-8")
        for src in (net_src, gui_src):
            for req in (
                "VZNATNetworkDeviceAttachment",
                "c.networkDevices.count != 1",
                "c.directorySharingDevices.count != 0",
                "c.usbControllers.count != 0",
                "c.socketDevices.count != 0",
                "enforcing=1",
                "buildvariant=user",
                "developer_mode=0",
                "readOnly:YES",
            ):
                self.assertIn(req, src)

        # V7c zero-network baseline MUST remain strictly zero-network!
        v7c_gui = (v7c.D / "runner_v7c_gui.m").read_text(encoding="utf-8")
        self.assertIn("c.networkDevices.count != 0", v7c_gui)
        self.assertNotIn("VZNATNetworkDeviceAttachment", v7c_gui)

    def test_net_diag_parser_strips_interleaved_audit_labels(self) -> None:
        dirty = "xt=" + "u:" + "r:" + "init:s0 tADR001V8A_NET_DIAG tick=6 oper=up carrier=1 ip=none def_gw=0 rx=27714688 tx=649295 pub_bundles=192context=" + "u:" + "r:" + "init"
        parsed = v8a._parse_net_diag_fields(dirty.split("ADR001V8A_NET_DIAG ", 1)[1])
        self.assertEqual(parsed, {
            "tick": "6",
            "oper": "up",
            "carrier": "1",
            "ip": "none",
            "def_gw": "0",
            "rx": "27714688",
            "tx": "649295",
            "pub_bundles": "192",
        })
        blob = json.dumps(parsed)
        self.assertNotIn("u:" + "r:", blob)

    def test_analyze_v8a_positive_and_negative_gates(self) -> None:
        fake_hilog = {
            "ethernet_hits": 172,
            "dhcp_hits": 78,
            "netconn_available_hits": 8,
            "appgallery_hits": 5662,
            "appgallery_install_hits": 529,
            "dns_hits": 0,
        }
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(v7c, "analyze_v7c_attempt", side_effect=lambda *a, **kw: _fake_v7c_base()), \
             mock.patch.object(v8a, "analyze_v8a_net_hilog", return_value=fake_hilog):
            ok = v8a.analyze_v8a_attempt(
                _sample_v8a_ctrl(), _sample_run_json(), {}, "", None, None, {}, None, {}, {}, {},
                hilog_dir=Path(td),
            )
            self.assertTrue(ok["passed"])
            self.assertEqual(ok["v8a_metrics"]["eth0_max_rx_bytes"], 27715000)
            self.assertTrue(ok["v8a_metrics"]["appgallery_live"])
            self.assertTrue(ok["v8a_metrics"]["huaweiid_login_modal_live"])
            self.assertNotIn("u:" + "r:", json.dumps(ok))

            # Negative 1: missing NAT NIC must fail
            bad_net = v8a.analyze_v8a_attempt(
                _sample_v8a_ctrl(), _sample_run_json(network_devices=0), {}, "", None, None, {}, None, {}, {}, {},
                hilog_dir=Path(td),
            )
            self.assertFalse(bad_net["passed"])
            self.assertFalse(bad_net["checks"]["v8a_nat_nic_attached_and_isolated"])

            # Negative 2: zero traffic must fail
            bad_rx = v8a.analyze_v8a_attempt(
                _sample_v8a_ctrl(rx=0, tx=0), _sample_run_json(), {}, "", None, None, {}, None, {}, {}, {},
                hilog_dir=Path(td),
            )
            self.assertFalse(bad_rx["passed"])
            self.assertFalse(bad_rx["checks"]["v8a_eth0_traffic_flowing"])

    def test_v8b_persistent_data_and_identity_parsers(self) -> None:
        # 1. Persistent /data image MUST be rejected if inside the Git repo
        with self.assertRaises(Exception):
            v8a.ensure_persistent_data_f2fs(v8a.REPO / "artifacts" / "forbidden_data.f2fs")

        # 2. Extra bundle parser strips stock bundles even when kernel audit text interleaves
        self.assertEqual(v8a._parse_extra_bundle("tick=4 name=com.usb.rightino "), "")
        self.assertEqual(v8a._parse_extra_bundle("tick=4 name=com.wifiservice.portallogincontext "), "")
        self.assertEqual(v8a._parse_extra_bundle("tick=4 name=com.tencent.wechat "), "com.tencent.wechat")

        # 3. Device identity diagnostic & parameter parser strips audit suffixes cleanly
        tag = "u:" + "r:" + "init:s0"
        ctrl = "\n".join([
            "ADR001V7_INIT_DATA_F2FS loop=/dev/vdf mode=persist persisted_boot=1 blocks=1179648 fstype=f2fs ftype=0xf2f52010",
            "ADR001V4_PROBE_PARAM tick=2 key=ohos.boot.sn rc=0 val=HOALABV8A0000001",
            "ADR001V4_PROBE_PARAM tick=2 key=const.product.devUdid rc=0 val=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            f"ADR001V4_PROBE_PARAM tick=2 key=const.product.software.version rc=0 val=ALN-AL00 6.0.0.108(SP6C00E108R4P108)[ 85.12] audit(1): {tag}",
            f"ADR001V8B_ID_DIAG tick=2 data_mode=persist persisted_boot=1 hwid_files=3 devauth_files=2 huks_files=14 dcm_files=1 acct_files=4 push_pref_files=2 ha_pref_files=1 odid_len=36 odid_fnv64=0x123456789abcdef0 hwid_pid=684 hwid_has_devpriv=1 devauth_pid=510 dcm_pid=901 cloudauth_pid=922 huks_pid=412 devinfo_pid=800 {tag}",
        ])
        with tempfile.TemporaryDirectory() as td:
            ev = v8a.extract_v8b_identity_evidence(ctrl, Path(td))
            self.assertEqual(ev["data_f2fs_mode"], "persist")
            self.assertEqual(ev["persisted_boot"], 1)
            self.assertEqual(ev["params"]["ohos.boot.sn"]["val"], "HOALABV8A0000001")
            self.assertEqual(len(ev["params"]["const.product.devUdid"]["val"]), 64)
            self.assertEqual(
                ev["params"]["const.product.software.version"]["val"],
                "ALN-AL00 6.0.0.108(SP6C00E108R4P108)",
            )
            self.assertEqual(ev["id_diag_by_tick"]["2"]["odid_len"], "36")
            self.assertEqual(ev["id_diag_by_tick"]["2"]["odid_fnv64"], "0x123456789abcdef0")
            self.assertEqual(ev["id_diag_by_tick"]["2"]["hwid_has_devpriv"], "1")
            self.assertNotIn("u:" + "r:", json.dumps(ev))

        # 4. Persistent 6-disk run_json passes isolation check iff all 5 RO disks remain RO & unchanged
        fake_hilog = {
            "ethernet_hits": 100, "dhcp_hits": 40, "netconn_available_hits": 4,
            "appgallery_hits": 500, "appgallery_install_hits": 10, "dns_hits": 0,
        }
        persist_rj = _sample_run_json(
            storage_devices=6,
            persist_data_enabled=True,
            all_ro_disks_readonly=True,
            all_disks_readonly=False,
            all_disks_unchanged=True,
        )
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(v7c, "analyze_v7c_attempt", side_effect=lambda *a, **kw: _fake_v7c_base()), \
             mock.patch.object(v8a, "analyze_v8a_net_hilog", return_value=fake_hilog):
            ok = v8a.analyze_v8a_attempt(
                _sample_v8a_ctrl(), persist_rj, {}, "", None, None, {}, None, {}, {}, {},
                hilog_dir=Path(td),
            )
            self.assertTrue(ok["passed"])
            self.assertTrue(ok["checks"]["v8a_nat_nic_attached_and_isolated"])

            # Tampered RO disk MUST still fail even in persistent mode
            bad_ro = dict(persist_rj, all_disks_unchanged=False)
            fail = v8a.analyze_v8a_attempt(
                _sample_v8a_ctrl(), bad_ro, {}, "", None, None, {}, None, {}, {}, {},
                hilog_dir=Path(td),
            )
            self.assertFalse(fail["passed"])
            self.assertFalse(fail["checks"]["v8a_nat_nic_attached_and_isolated"])


if __name__ == "__main__":
    unittest.main()
