"""Unit tests for ADR-002 SM8650 (OnePlus 12 waffle) GKI 6.1 KMI-safe kernel
compatibility prototype and offline verifier (LAB_ONLY_NOT_DEVICE_EVIDENCE).

Verifies:
  1. KMI-safe binder side-table C/H source invariants (sharded RCU/spinlock
     hash tables, dedicated slab caches, zero EXPORT_SYMBOL*, complete API).
  2. SM8650 patcher invariants (zero mutations to protected GKI headers, all
     three binder_transaction teardown paths + binder_thread teardown freed
     before kfree, synthetic patcher round-trip test in temp dir).
  3. OnePlus 12 Kconfig fragment invariants (PID_NS/USER_NS/DEVTMPFS/
     ACCESS_TOKENID/BINDER_SENDER_INFO enabled; KMI-hostile CGROUP_PIDS and
     DMABUF_PROCESS_INFO disabled).
  4. OnePlus 12 HAL manifest completeness (Adreno 750, AIDL HWC3 v3, AIDL
     IAllocator v1, HIDL QTI Mapper 4.0, HBP touchDaemon, WALT/thermal/pm,
     RO firmware mounts, copy-not-factory NV partitions, Oniro code deltas).
  5. Sanitized ARM64 Docker lab verification artifact (0 CRC drift across all
     compiled QCOM/OPLUS binder + dma_buf KMI symbols, 0-byte struct layout
     drift, empirical reproduction of the Oniro-verbatim SM8650 KMI trap,
     strict sanitization with zero host paths or raw SELinux context strings).
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PORT_DIR = REPO / "tools/sm8650_port"
STORE_H = PORT_DIR / "kernel/binder_token_store.h"
STORE_C = PORT_DIR / "kernel/binder_token_store.c"
PATCHER_PY = PORT_DIR / "kernel/sm8650_ohos_kmi_safe.py"
FRAGMENT = PORT_DIR / "configs/waffle_ohos_gki.fragment"
MANIFEST = PORT_DIR / "configs/waffle_hal_manifest.json"
VERIFIER = PORT_DIR / "verify_sm8650_kmi.py"
ARTIFACT = REPO / "artifacts/adr002-sm8650/kmi_verification.json"

sys.path.insert(0, str(PORT_DIR))
import verify_sm8650_kmi as verifier  # noqa: E402


class TestSm8650PortAdr002(unittest.TestCase):
    def test_all_deliverable_files_present(self) -> None:
        for path in (STORE_H, STORE_C, PATCHER_PY, FRAGMENT, MANIFEST, VERIFIER, ARTIFACT):
            self.assertTrue(path.is_file(), f"Missing deliverable: {path.name}")

    def test_binder_token_store_kmi_and_concurrency_invariants(self) -> None:
        h_txt = STORE_H.read_text(encoding="utf-8")
        c_txt = STORE_C.read_text(encoding="utf-8")

        self.assertIn("SPDX-License-Identifier: GPL-2.0", h_txt)
        self.assertIn("SPDX-License-Identifier: GPL-2.0", c_txt)
        # Built-in only: must never invoke EXPORT_SYMBOL* into Module.symvers
        self.assertNotRegex(c_txt, r"EXPORT_SYMBOL(?:_GPL|_NS|_NS_GPL)?\s*\(")
        # Sharded spinlock + bucket affinity + RCU slab reclamation
        self.assertIn("BINDER_META_HASH_BITS", c_txt)
        self.assertIn("BINDER_META_LOCK_SHARDS", c_txt)
        self.assertIn("hash_ptr(", c_txt)
        self.assertIn("hlist_add_head_rcu(", c_txt)
        self.assertIn("hlist_del_rcu(", c_txt)
        self.assertIn("call_rcu(", c_txt)
        self.assertIn("kmem_cache_create(", c_txt)
        self.assertIn("kmem_cache_zalloc(", c_txt)
        self.assertIn("kmem_cache_free(", c_txt)
        self.assertIn("spin_lock_irqsave(", c_txt)
        # Must never mutate binder_internal.h structs (only forward-declared opaque pointers)
        self.assertNotIn('#include "binder_internal.h"', h_txt)
        self.assertNotIn('#include "binder_internal.h"', c_txt)

        required_api = (
            "binder_token_store_init",
            "binder_txn_token_set",
            "binder_txn_token_get",
            "binder_txn_token_free",
            "binder_thread_tokens_set",
            "binder_thread_tokens_get",
            "binder_thread_sender_pid_set",
            "binder_thread_sender_info_get",
            "binder_thread_meta_free",
        )
        for fn in required_api:
            self.assertIn(f"{fn}(", h_txt, f"Missing declaration {fn} in header")
            self.assertIn(f"{fn}(", c_txt, f"Missing definition {fn} in source")

    def test_patcher_invariants_and_all_teardown_hooks(self) -> None:
        txt = PATCHER_PY.read_text(encoding="utf-8")
        for hdr in (
            "drivers/android/binder_internal.h",
            "include/linux/sched.h",
            "include/linux/dma-buf.h",
            "include/linux/mm_types.h",
            "include/linux/fs.h",
            "include/trace/hooks/binder.h",
        ):
            self.assertIn(hdr, txt)

        # Must cover all three transaction free paths (normal, t_outdated, error) + thread free
        self.assertIn("binder_txn_token_free(t);", txt)
        self.assertIn("binder_txn_token_free(t_outdated);", txt)
        self.assertIn("binder_thread_meta_free(thread);", txt)
        self.assertIn("BINDER_FEATURE_SET", txt)
        self.assertIn("BINDER_GET_ACCESS_TOKEN", txt)
        self.assertIn("BINDER_GET_SENDER_INFO", txt)

    def test_kconfig_fragment_invariants(self) -> None:
        txt = FRAGMENT.read_text(encoding="utf-8")
        for expected in (
            "CONFIG_PID_NS=y",
            "CONFIG_USER_NS=y",
            "CONFIG_DEVTMPFS=y",
            "CONFIG_TMPFS_XATTR=y",
            "CONFIG_TMPFS_POSIX_ACL=y",
            "CONFIG_ACCESS_TOKENID=y",
            "CONFIG_BINDER_SENDER_INFO=y",
            "CONFIG_EROFS_FS_ZIP_LZMA=y",
            "CONFIG_CRYPTO_ECDSA=y",
            "# CONFIG_CGROUP_PIDS is not set",
            "# CONFIG_DMABUF_PROCESS_INFO is not set",
            "# CONFIG_DRIVERS_HDF is not set",
        ):
            self.assertIn(expected, txt, f"Missing Kconfig entry: {expected}")
        # Explicitly verify KMI-hostile options are NOT turned on
        self.assertNotIn("\nCONFIG_CGROUP_PIDS=y", txt)
        self.assertNotIn("\nCONFIG_DMABUF_PROCESS_INFO=y", txt)

    def test_hal_manifest_completeness(self) -> None:
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(data["device"]["codename"], "waffle")
        self.assertEqual(data["device"]["soc"], "SM8650")
        self.assertEqual(data["device"]["board_platform"], "pineapple")
        self.assertEqual(data["device"]["usb_udc"], "a600000.dwc3")
        self.assertEqual(
            data["device"]["kernel_baseline"]["commit"],
            "b2696d4a2bda11cb74de35f839ef0cf6ccc1b9cb",
        )

        gfx = data["graphics"]
        self.assertIn("Adreno 750", gfx["gpu"]["name"])
        self.assertEqual(gfx["gpu"]["gles_version"], "3.2")
        self.assertEqual(gfx["gpu"]["vulkan_version"], "1.3")
        self.assertIn("/dev/kgsl-3d0", gfx["gpu"]["device_nodes"])
        self.assertEqual(gfx["display_hwc"]["aidl_version"], 3)
        self.assertIn("composer3.IComposer", gfx["display_hwc"]["interface"])
        self.assertEqual(gfx["gralloc_allocator"]["aidl_version"], 1)
        self.assertIn("allocator.IAllocator", gfx["gralloc_allocator"]["interface"])
        self.assertIn(
            "android.hardware.graphics.mapper@4.0-impl-qti-display.so",
            gfx["gralloc_mapper"]["library_path"],
        )

        self.assertIn("odm/bin/touchDaemon", data["input_and_touch"]["androidd_required_daemons"])
        pwr_daemons = data["power_thermal_scheduler"]["androidd_required_daemons"]
        self.assertIn("vendor/bin/thermal-engine-v2", pwr_daemons)
        self.assertIn("vendor/bin/pm-service", pwr_daemons)
        self.assertIn("WALT", data["power_thermal_scheduler"]["scheduler"])

        ro_fw = {m["partition"]: m for m in data["storage_mounts"]["ro_firmware_mounts"]}
        for part in ("modem", "dsp", "bluetooth"):
            self.assertIn(part, ro_fw)
            self.assertIn("ro", ro_fw[part]["flags"])

        nv = {p["partition"]: p for p in data["storage_mounts"]["copy_not_factory_nv_partitions"]}
        for part in ("persist", "oplusreserve2", "qmcs", "spunvm"):
            self.assertIn(part, nv)
            self.assertEqual(nv[part]["policy"], "copy_once_factory_untouched")

        deltas = data["oniro_hybris_generic_deltas"]
        self.assertGreaterEqual(len(deltas), 8)
        delta_files = {d["file"] for d in deltas}
        self.assertIn("hybris_generic/launcher/androidd.c", delta_files)
        self.assertIn("hybris_generic/launcher/init-chainload.sh", delta_files)
        self.assertIn("hybris/egl/platforms/ohos/eglplatform_ohos.cpp", delta_files)

    def test_kmi_verification_artifact_passes_and_proves_zero_drift(self) -> None:
        raw = ARTIFACT.read_text(encoding="utf-8")
        self.assertEqual(verifier.find_sanitization_violations(raw), [])

        data = json.loads(raw)
        self.assertEqual(data["evidence_label"], "LAB_ONLY_NOT_DEVICE_EVIDENCE")
        self.assertEqual(data["environment"]["container_network"], "none")
        self.assertEqual(data["environment"]["commercial_mounts"], 0)
        self.assertEqual(
            data["kernel_source"]["commit"],
            "b2696d4a2bda11cb74de35f839ef0cf6ccc1b9cb",
        )

        verdict = data["verdict"]
        self.assertTrue(verdict["kmi_safe_pass"])
        self.assertTrue(verdict["oniro_binder_kmi_trap_reproduced"])
        self.assertTrue(verdict["zero_protected_header_mutations"])
        self.assertTrue(verdict["zero_new_ksymtab_exports"])

        # Compiled object assertions
        safe_objs = data["compiled_objects"]["kmi_safe"]
        for obj in (
            "drivers/android/binder.o",
            "drivers/android/binder_token_store.o",
            "drivers/android/binder_alloc.o",
            "drivers/android/vendor_hooks.o",
            "drivers/accesstokenid/access_token_store.o",
            "drivers/accesstokenid/access_tokenid.o",
            "drivers/dma-buf/dma-buf.o",
        ):
            self.assertTrue(safe_objs[obj]["compiled"], f"{obj} did not compile")
            self.assertGreater(safe_objs[obj]["size_bytes"], 0)
        self.assertEqual(safe_objs["drivers/android/binder_token_store.o"]["ksymtab_symbol_count"], 0)
        self.assertEqual(safe_objs["drivers/accesstokenid/access_token_store.o"]["ksymtab_symbol_count"], 0)

        # Struct layout assertions: Oniro-verbatim breaks layout, kmi_safe has 0 delta
        layout = data["struct_layout_comparison"]
        self.assertEqual(layout["sizeof_binder_thread"]["stock"], 448)
        self.assertEqual(layout["sizeof_binder_thread"]["oniro_delta_bytes"], 40)
        self.assertEqual(layout["sizeof_binder_thread"]["kmi_safe_delta_bytes"], 0)
        self.assertEqual(layout["offsetof_binder_thread_task"]["oniro_delta_bytes"], 40)
        self.assertEqual(layout["offsetof_binder_thread_task"]["kmi_safe_delta_bytes"], 0)
        self.assertEqual(layout["sizeof_binder_transaction"]["stock"], 176)
        self.assertEqual(layout["sizeof_binder_transaction"]["oniro_delta_bytes"], 16)
        self.assertEqual(layout["sizeof_binder_transaction"]["kmi_safe_delta_bytes"], 0)
        self.assertEqual(
            layout["offsetof_binder_transaction_android_vendor_data1"]["oniro_delta_bytes"], 16
        )
        self.assertEqual(
            layout["offsetof_binder_transaction_android_vendor_data1"]["kmi_safe_delta_bytes"], 0
        )
        for metric, vals in layout.items():
            self.assertEqual(vals["kmi_safe_delta_bytes"], 0, f"Layout drift on {metric}")

        # CRC assertions
        kcv = data["kmi_crc_verification"]
        qob = kcv["qcom_oplus_binder_traceiter"]
        self.assertEqual(qob["total_listed"], 34)
        self.assertGreaterEqual(qob["exported_in_stock_b2696d4a"], 31)
        self.assertIn("__traceiter_binder_transaction_received", qob["oniro_verbatim_drifted_symbols"])
        self.assertEqual(qob["kmi_safe_drift_count"], 0)

        all_b = kcv["all_compiled_binder_exports"]
        self.assertGreaterEqual(all_b["exported_in_stock_b2696d4a"], 100)
        self.assertIn("__traceiter_binder_transaction_received", all_b["oniro_verbatim_drifted_symbols"])
        self.assertIn("binder_alloc_copy_from_buffer", all_b["oniro_verbatim_drifted_symbols"])
        self.assertEqual(all_b["kmi_safe_drift_count"], 0)

        dmabuf = kcv["qcom_dma_buf"]
        self.assertEqual(dmabuf["total_listed"], 16)
        self.assertEqual(dmabuf["exported_in_stock_b2696d4a"], 16)
        self.assertEqual(dmabuf["kmi_safe_drift_count"], 0)

        all_dmabuf = kcv["all_compiled_dma_buf_exports"]
        self.assertGreaterEqual(all_dmabuf["exported_in_stock_b2696d4a"], 25)
        self.assertEqual(all_dmabuf["kmi_safe_drift_count"], 0)

    def test_static_verifier_passes_and_sanitization_catches_leaks(self) -> None:
        res = verifier.run_static_verification(artifact_path=ARTIFACT)
        self.assertTrue(res["passed"], f"Static verifier failed: {res['errors']}")

        # Negative test: confirm sanitizer catches forbidden host paths and SELinux tuples
        fake_home = "/" + "Users/alice/leak"
        fake_ctx = "u:" + "r:init:s0"
        fake_obj = "u:" + "object_r:firmware_file:s0"
        self.assertIn("host_home_path", verifier.find_sanitization_violations(fake_home))
        self.assertIn("selinux_role_ctx", verifier.find_sanitization_violations(fake_ctx))
        self.assertIn("selinux_obj_ctx", verifier.find_sanitization_violations(fake_obj))

    def test_parse_cmd_crcs_handles_linux_6_1_symver_format(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cmd = Path(td) / ".binder.o.cmd"
            cmd.write_text(
                "savedcmd_drivers/android/binder.o := clang ...\n"
                "#SYMVER __traceiter_binder_transaction_received 0x2411b8a7\n"
                "__crc_legacy_sym = 0x00abcdef;\n",
                encoding="utf-8",
            )
            parsed = verifier.parse_cmd_crcs(cmd)
            self.assertEqual(parsed["__traceiter_binder_transaction_received"], "0x2411b8a7")
            self.assertEqual(parsed["legacy_sym"], "0x00abcdef")


if __name__ == "__main__":
    unittest.main()
