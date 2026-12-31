#!/usr/bin/env python3
"""ADR-001-V4 native multi-disk EROFS commercial HarmonyOS 6 boot harness.

Boots unmodified commercial L53 EROFS partitions directly read-only via
4x VZVirtioBlockDeviceConfiguration (readOnly:YES, deterministic serials):
  - system.img   -> /
  - vendor.img   -> /vendor (/chipset -> /vendor)
  - sys_prod.img -> /sys_prod
  - cust.img     -> /cust
using our rebuilt OpenHarmony Linux 6.6.101-erofs-v4 ARM64 kernel (native
CONFIG_EROFS_FS=y + xattr/acl/security/zip/lzma/deflate + OVERLAY_FS +
HW_RANDOM_VIRTIO + R70 Binder patches + ACCESS_TOKENID + HDF + SELinux)
and pure guest-RAM 192 MiB ext4 /data (0 host writes, LAB_ONLY_NOT_DEVICE_EVIDENCE).
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO / "tools"))

from tools.vm_lab import guest, pack, runner, v1b  # noqa: E402

D = REPO / "tools/vm_lab"
RUNNER_V4_SRC = D / "runner_v4.m"
V4_KERNEL_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-v4-kernel"
V4_KERNEL = V4_KERNEL_DIR / "Image"
V4_KCONFIG = V4_KERNEL_DIR / "kernel.config"
V4_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v4-build"
V4_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v4-raw"
V4_ART = REPO / "artifacts/adr001-v4"
V4_BUILD_REPO = V4_ART / "build"
V4_ATTEMPTS = V4_ART / "attempts"

MAX_ATTEMPTS = 3
MEMORY_MB = 2048
DEFAULT_DEADLINE_S = 85
V4_DATA_EXT4_BLOCKS = 65536  # 256 MiB @ 4096 B/block (inside 320 MiB guest-RAM tmpfs)

# Pinned immediately after kernel build completes
V4_KERNEL_PINS = {
    "image_bytes": 45947392,
    "image_sha256": "516c78579c00ef89374c8bbee4ea9019e8479c799ef29ed60efa55a87cc911ea",
    "config_bytes": 273076,
    "config_sha256": "73b4f00b24f58c11e936885cf47120b04f6511aa1de6d73d1d4934e19dd2c1ff",
    "release": "6.6.101-erofs-v4",
}

V4_SOURCE_PINS = {
    "system": {
        "file": "system.img",
        "bytes": 3835265024,
        "sha256": "36b8138b5cc424b5829f178188c7bba3896f7bf72d23401b737089fc56a0ba71",
    },
    "vendor": {
        "file": "vendor.img",
        "bytes": 858972160,
        "sha256": "9c3d3977609531f35ec3f3f0407d8ae94d338a75783db42408d755c3f9c27afd",
    },
    "sys_prod": {
        "file": "sys_prod.img",
        "bytes": 2240319488,
        "sha256": "36e44f718362f2e6f00e299613ad7ef17d96b25be03cbdff91ab37f578a38315",
    },
    "cust": {
        "file": "cust.img",
        "bytes": 6258688,
        "sha256": "00dcb58f85cad1e0d46884c44c7150e4b50096a9bdd1924b6813916a621e73d4",
    },
}

REQUIRED_V4_KCONFIG = (
    "CONFIG_EROFS_FS=y",
    "CONFIG_EROFS_FS_XATTR=y",
    "CONFIG_EROFS_FS_POSIX_ACL=y",
    "CONFIG_EROFS_FS_SECURITY=y",
    "CONFIG_EROFS_FS_ZIP=y",
    "CONFIG_EROFS_FS_ZIP_LZMA=y",
    "CONFIG_EROFS_FS_ZIP_DEFLATE=y",
    "CONFIG_OVERLAY_FS=y",
    "CONFIG_HW_RANDOM=y",
    "CONFIG_HW_RANDOM_VIRTIO=y",
    "CONFIG_ACCESS_TOKENID=y",
    "CONFIG_ANDROID_BINDER_IPC=y",
    "CONFIG_BINDER_SENDER_INFO=y",
    "CONFIG_DRIVERS_HDF=y",
    "CONFIG_ASHMEM=y",
    "CONFIG_SECURITY_SELINUX=y",
    "CONFIG_VIRTIO_BLK=y",
    "CONFIG_EXT4_FS=y",
    "CONFIG_EXT4_FS_SECURITY=y",
    "CONFIG_EXT4_FS_POSIX_ACL=y",
    "CONFIG_CGROUP_PIDS=y",
    "CONFIG_SECCOMP_FILTER=y",
    "CONFIG_IKCONFIG=y",
    "CONFIG_INIT_STACK_ALL_ZERO=y",
    'CONFIG_LOCALVERSION="-erofs-v4"',
)


class V4Error(Exception):
    pass


def need(cond, msg: str):
    if not cond:
        raise V4Error(msg)


def verify_v4_kernel(kernel_path: Path = V4_KERNEL,
                     config_path: Path = V4_KCONFIG) -> dict:
    need(kernel_path.is_file() and config_path.is_file(),
         "V4 native-EROFS kernel or config missing")
    kst = kernel_path.stat()
    cst = config_path.stat()
    need((kst.st_mode & 0o7777) == 0o600 and (cst.st_mode & 0o7777) == 0o600,
         "V4 kernel/config must be 0600")
    img_bytes = kernel_path.read_bytes()
    cfg_bytes = config_path.read_bytes()
    img_sha = v1b.sha256_bytes(img_bytes)
    cfg_sha = v1b.sha256_bytes(cfg_bytes)

    if V4_KERNEL_PINS["image_bytes"] > 0:
        need(len(img_bytes) == V4_KERNEL_PINS["image_bytes"], "V4 kernel byte size mismatch")
        need(img_sha == V4_KERNEL_PINS["image_sha256"], "V4 kernel sha256 mismatch")
        need(len(cfg_bytes) == V4_KERNEL_PINS["config_bytes"], "V4 config byte size mismatch")
        need(cfg_sha == V4_KERNEL_PINS["config_sha256"], "V4 config sha256 mismatch")

    # Verify ARM64 Linux Image header magic ("ARMd" at offset 56) and 4 KiB pages
    need(len(img_bytes) >= 64 and img_bytes[56:60] == b"ARMd",
         "V4 Image missing ARM64 ARMd magic")
    flags = struct.unpack_from("<Q", img_bytes, 24)[0]
    page_code = (flags >> 1) & 0x3
    need((flags & 1) == 0 and page_code == 1, f"unexpected ARM64 Image flags: {flags:#x}")

    # Verify embedded IKCONFIG matches kernel.config byte-for-byte
    s_idx = img_bytes.find(b"IKCFG_ST")
    e_idx = img_bytes.find(b"IKCFG_ED", s_idx + 8) if s_idx >= 0 else -1
    need(s_idx >= 0 and e_idx > s_idx + 8, "IKCONFIG not embedded in V4 Image")
    embedded = gzip.decompress(img_bytes[s_idx + 8:e_idx])
    need(embedded == cfg_bytes, "V4 Image embedded IKCONFIG differs from kernel.config")

    cfg_lines = set(cfg_bytes.decode("utf-8", errors="replace").splitlines())
    missing = [opt for opt in REQUIRED_V4_KCONFIG if opt not in cfg_lines]
    need(not missing, f"V4 kernel.config missing required options: {missing}")

    rel_marker = V4_KERNEL_PINS["release"].encode("ascii")
    need(rel_marker in img_bytes, f"release string {V4_KERNEL_PINS['release']} not found in Image")

    return {
        "image_bytes": len(img_bytes),
        "image_sha256": img_sha,
        "config_bytes": len(cfg_bytes),
        "config_sha256": cfg_sha,
        "ikconfig_exact_match": True,
        "arm64_4k_le": True,
        "release": V4_KERNEL_PINS["release"],
        "required_options_verified": len(REQUIRED_V4_KCONFIG),
    }


def verify_commercial_erofs_images(img_root: Path = pack.L53_IMAGES) -> dict:
    """Stat + EROFS superblock check all 4 unmodified commercial images without touching/chmodding."""
    out = {}
    for slot, pin in V4_SOURCE_PINS.items():
        p = img_root / pin["file"]
        need(p.is_file() and not p.is_symlink(), f"commercial EROFS missing: {pin['file']}")
        st = p.stat()
        need(st.st_size == pin["bytes"], f"{pin['file']} size mismatch: {st.st_size}")
        need((st.st_mode & 0o022) == 0, f"{pin['file']} is group/world writable")
        with p.open("rb") as f:
            f.seek(1024)
            sb = f.read(16)
        (magic,) = struct.unpack_from("<I", sb, 0)
        need(magic == 0xE0F5E1E2, f"{pin['file']} not EROFS (magic={magic:#x})")
        out[slot] = {
            "bytes": st.st_size,
            "mode_oct": f"0{st.st_mode & 0o7777:o}",
            "ino": st.st_ino,
            "mtime_ns": st.st_mtime_ns,
            "erofs_magic": "0xe0f5e1e2",
            "pinned_sha256": pin["sha256"],
        }
    return out


def audit_runner_v4_source(src: Path = RUNNER_V4_SRC) -> dict:
    txt = src.read_text(encoding="utf-8")
    need("enforcing=1" in txt, "runner_v4.m missing enforcing=1")
    need("enforcing=0" not in txt, "runner_v4.m must not contain enforcing=0")
    need("readOnly:YES" in txt, "runner_v4.m missing readOnly:YES")
    need("c.storageDevices.count != 4" in txt, "runner_v4.m missing storageDevices==4 check")
    need("!all_ro" in txt, "runner_v4.m missing all_ro check")
    need("c.networkDevices.count != 0" in txt, "runner_v4.m missing networkDevices==0 check")
    need("c.directorySharingDevices.count != 0" in txt, "runner_v4.m missing directorySharingDevices==0 check")
    need("c.usbControllers.count != 0" in txt, "runner_v4.m missing usbControllers==0 check")
    need("c.graphicsDevices.count != 0" in txt, "runner_v4.m missing graphicsDevices==0 check")
    need("MAX_DEADLINE_S = 120" in txt, "runner_v4.m missing bounded MAX_DEADLINE_S")
    need("0000000000000000000000000000000000000000000000000000000000000000" not in txt,
         "runner_v4.m still has placeholder kernel/config hashes")
    for forb in ("VZVirtioNetworkDevice", "VZVirtioFileSystemDevice", "VZVirtioSocketDevice",
                 "VZVirtioGraphicsDevice", "readOnly:NO", "/Users/"):
        need(forb not in txt, f"runner_v4.m contains forbidden token: {forb}")
    return {
        "source_sha256": v1b.sha256_file(src),
        "enforcing_1": True,
        "readonly_quad_erofs_disks": True,
        "zero_network_shares_usb_gpu": True,
        "max_deadline_s": 120,
    }


def compile_runner_v4(out: Path) -> dict:
    audit = audit_runner_v4_source(RUNNER_V4_SRC)
    cmd = [
        "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-O2",
        "-framework", "Foundation", "-framework", "Virtualization",
        str(RUNNER_V4_SRC), "-o", str(out),
    ]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    need(r.returncode == 0, "runner_v4 compile failed: " + r.stderr[-500:])
    os.chmod(out, 0o700)
    audit["binary_sha256"] = v1b.sha256_file(out)
    audit["binary_bytes"] = out.stat().st_size
    return audit


def compile_v4_init(out: Path) -> bytes:
    src = D / "v4_init.c"
    need(src.is_file() and (D / "v4_probe.h").is_file(), "v4_init.c or v4_probe.h missing")
    r = subprocess.run(
        [str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D), str(src), "-o", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    need(r.returncode == 0, "v4_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    r = subprocess.run([str(guest.READELF), "-h", "-l", "-d", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    need(r.returncode == 0, "v4_init readelf failed")
    txt = r.stdout
    need("ELF64" in txt and "AArch64" in txt and "EXEC" in txt, "v4_init AArch64 EXEC")
    need("INTERP" not in txt and "(NEEDED)" not in txt, "v4_init freestanding static only")
    need("RWE" not in txt, "v4_init must have 0 RWE segments")
    data = out.read_bytes()
    need(len(data) < 98304, f"v4_init too large ({len(data)})")
    need(b"ADR001V4_INIT_" in data and b"ADR001V4_PROBE_" in data, "v4_init markers missing")
    v1b.assert_sanitized_bytes(data, "v4_init binary")
    return data


def build_all() -> dict:
    kmeta = verify_v4_kernel()
    erofs_meta = verify_commercial_erofs_images()
    tmp_r = guest.out_of_repo_temp("hoa-v4-raudit-")
    try:
        r_audit = compile_runner_v4(tmp_r / "runner_v4")
    finally:
        shutil.rmtree(tmp_r, ignore_errors=True)

    v1b._ensure_priv_dir(V4_PRIV_BUILD)
    V4_ART.mkdir(parents=True, exist_ok=True)
    V4_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V4_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V4_ART, 0o700)

    init_out = V4_BUILD_REPO / "init"
    init_bytes = compile_v4_init(init_out)
    probe_ctx = v1b.read_init_domain_from_l53(pack.L53_IMAGES)
    data_sel = v1b.read_data_root_selinux_from_l53(pack.L53_IMAGES)
    sparse_bytes, sparse_meta = v1b.build_ram_data_ext4_sparse(
        data_sel, blocks=V4_DATA_EXT4_BLOCKS)
    initrd_bytes, initrd_manifest = v1b.build_v1b_initramfs(
        init_bytes, sparse_bytes, writer_bytes=None, probe_ctx=probe_ctx)

    initrd_priv = V4_PRIV_BUILD / "initramfs.cpio"
    v1b._write_priv_file(initrd_priv, initrd_bytes)

    bman = {
        "schema": "hoa.adr001.v4.build.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "kernel": kmeta,
        "commercial_erofs_partitions": {
            slot: {
                "bytes": m["bytes"],
                "mode_oct": m["mode_oct"],
                "erofs_magic": m["erofs_magic"],
                "pinned_sha256": m["pinned_sha256"],
            }
            for slot, m in erofs_meta.items()
        },
        "total_commercial_erofs_bytes": sum(m["bytes"] for m in erofs_meta.values()),
        "runner_v4_audit": r_audit,
        "init_binary": {"bytes": len(init_bytes), "sha256": v1b.sha256_bytes(init_bytes)},
        "data_ext4_sparse": sparse_meta,
        "initramfs": {
            "bytes": len(initrd_bytes),
            "sha256": v1b.sha256_bytes(initrd_bytes),
            "entries": initrd_manifest,
            "stored_out_of_repo": True,
        },
    }
    bman_bytes = (json.dumps(bman, indent=1, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(bman_bytes, "v4 build-manifest")
    v1b._write_priv_file(V4_BUILD_REPO / "build-manifest.json", bman_bytes)
    return bman


_AUDIT_INTERLEAVE_KEYS = frozenset({
    "scontext", "tcontext", "tclass", "permissive", "ioctlcmd", "ino",
})


def _parse_kv(rest: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in rest.split():
        if tok.startswith("audit:") or "u:r:" in tok or "u:object_r:" in tok:
            break
        if "=" in tok:
            k, v = tok.split("=", 1)
            if k in _AUDIT_INTERLEAVE_KEYS or "u:r:" in v or "u:object_r:" in v:
                break
            out[k] = v
    return out


def analyze_serial(control_bytes: bytes, seed_hex: str = "") -> dict:
    text = control_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()

    init_markers = [l for l in lines if "ADR001V4_INIT_" in l]
    init_aborts = [l for l in lines if "ADR001V4_INIT_ABORT" in l]
    erofs_mounts: dict[str, dict] = {}
    for l in init_markers:
        if "ADR001V4_INIT_EROFS_MOUNT " in l:
            kv = _parse_kv(l.split("ADR001V4_INIT_EROFS_MOUNT ", 1)[1])
            if "slot" in kv:
                erofs_mounts[kv["slot"]] = kv

    boot_jobs = []
    for l in lines:
        m = re.search(
            r"boot job ([A-Za-z0-9_.:-]+) (start|finish)(?:\s+diff\s+\d+\s+us)?\.", l)
        if m:
            boot_jobs.append({"job": m.group(1), "event": m.group(2)})

    inserted_sas: list[str] = []
    for l in lines:
        ms = re.search(r"SAMGR:\s+insert SA:(\d+)", l)
        if ms:
            inserted_sas.append(ms.group(1))

    service_exits: dict[str, int] = {}
    for l in lines:
        me = re.search(r"ServiceReap.*service\s+([A-Za-z0-9_.-]+).*status", l)
        if not me:
            me = re.search(r"Service warning\s+([A-Za-z0-9_.-]+),", l)
        if me:
            svc = me.group(1)
            service_exits[svc] = service_exits.get(svc, 0) + 1

    probe: dict = {
        "begin_ms": None, "done_ms": None, "ctx": {}, "binder": {},
        "fs": {}, "ticks": {}, "sys": {}, "datafs": {}, "procs": {},
        "procsum": {}, "statx": {}, "params": {}, "samgr": {}, "sas": {},
    }
    for l in lines:
        if "ADR001V4_PROBE_BEGIN " in l:
            kv = _parse_kv(l.split("ADR001V4_PROBE_BEGIN ", 1)[1])
            probe["begin_ms"] = int(kv.get("t_ms", "-1"))
        elif "ADR001V4_PROBE_DONE " in l:
            kv = _parse_kv(l.split("ADR001V4_PROBE_DONE ", 1)[1])
            probe["done_ms"] = int(kv.get("t_ms", "-1"))
        elif "ADR001V4_PROBE_CTX " in l:
            probe["ctx"] = _parse_kv(l.split("ADR001V4_PROBE_CTX ", 1)[1])
        elif "ADR001V4_PROBE_BINDER " in l:
            probe["binder"] = _parse_kv(l.split("ADR001V4_PROBE_BINDER ", 1)[1])
        elif "ADR001V4_PROBE_FS " in l:
            kv = _parse_kv(l.split("ADR001V4_PROBE_FS ", 1)[1])
            if "path" in kv:
                probe["fs"][kv["path"]] = kv
        elif "ADR001V4_PROBE_TICK " in l:
            kv = _parse_kv(l.split("ADR001V4_PROBE_TICK ", 1)[1])
            if "tick" in kv:
                probe["ticks"][kv["tick"]] = int(kv.get("t_ms", "-1"))
        elif "ADR001V4_PROBE_SYS " in l:
            kv = _parse_kv(l.split("ADR001V4_PROBE_SYS ", 1)[1])
            if "tick" in kv:
                probe["sys"][kv["tick"]] = kv
        elif "ADR001V4_PROBE_DATAFS " in l:
            kv = _parse_kv(l.split("ADR001V4_PROBE_DATAFS ", 1)[1])
            if "tick" in kv:
                probe["datafs"][kv["tick"]] = kv
        elif "ADR001V4_PROBE_PROCSUM " in l:
            kv = _parse_kv(l.split("ADR001V4_PROBE_PROCSUM ", 1)[1])
            if "tick" in kv:
                probe["procsum"][kv["tick"]] = kv
        elif "ADR001V4_PROBE_PROC " in l:
            kv = _parse_kv(l.split("ADR001V4_PROBE_PROC ", 1)[1])
            t = kv.get("tick", "0")
            probe["procs"].setdefault(t, []).append(kv)
        elif "ADR001V4_PROBE_PARAM " in l:
            kv = _parse_kv(l.split("ADR001V4_PROBE_PARAM ", 1)[1])
            t = kv.get("tick", "0")
            if "key" in kv:
                probe["params"].setdefault(t, {})[kv["key"]] = kv
        elif "ADR001V4_PROBE_SAMGR " in l:
            kv = _parse_kv(l.split("ADR001V4_PROBE_SAMGR ", 1)[1])
            if "tick" in kv:
                probe["samgr"][kv["tick"]] = kv
        elif "ADR001V4_PROBE_SA " in l:
            kv = _parse_kv(l.split("ADR001V4_PROBE_SA ", 1)[1])
            t = kv.get("tick", "0")
            if "name" in kv:
                probe["sas"].setdefault(t, {})[kv["name"]] = kv
        else:
            for tag in ("FILE", "CHR", "SOCK", "DIR"):
                marker = f"ADR001V4_PROBE_{tag} "
                if marker in l:
                    kv = _parse_kv(l.split(marker, 1)[1])
                    if "path" in kv:
                        probe["statx"][kv["path"]] = kv

    bad = {
        "kernel_panic": sum(1 for l in lines if "Kernel panic" in l),
        "not_syncing": sum(1 for l in lines if "not syncing:" in l),
        "sigsegv": sum(1 for l in lines if "SIGSEGV" in l or "Process 1 (init) has crashed" in l),
        "kill_init": sum(1 for l in lines if "Attempted to kill init" in l),
        "execreboot": sum(1 for l in lines if "ExecReboot" in l),
        "reboot_call": sum(1 for l in lines if "DoReboot" in l),
    }

    lock_errno13 = sum(1 for l in lines if "LockNativeTokenFile" in l and "errno=13" in l)
    restorecon_data_fail = sum(
        1 for l in lines if "Restorecon" in l and "/data" in l and "fail" in l.lower())
    avc_denied = sum(1 for l in lines if "avc:  denied" in l or "avc: denied" in l)
    audit_lost = sum(1 for l in lines if "audit: audit_lost=" in l)
    kauditd_supp = sum(1 for l in lines if "kauditd_printk_skb:" in l)
    seed_leaked = (
        bool(re.search(r"hoa\.seed=[0-9a-f]{16,}", text)) or
        (bool(seed_hex) and (seed_hex in text))
    )

    def has_job(name: str, ev: str) -> bool:
        return any(j["job"] == name and j["event"] == ev for j in boot_jobs)

    def find_live_pid(tick: str, comm_match: str, cmd_substr: str = "") -> str | None:
        for p in probe["procs"].get(tick, []):
            if p.get("state") in ("Z", "X", "?"):
                continue
            try:
                if int(p.get("rss_kb", "0")) <= 0:
                    continue
            except ValueError:
                continue
            c = p.get("comm", "")
            cmd = p.get("cmd", "")
            if comm_match == "init" and p.get("pid") != "1":
                continue
            if c == comm_match or c.startswith(comm_match[:15]) or (cmd_substr and cmd_substr in cmd):
                return p.get("pid")
        return None

    def pid_stable(comm_match: str, cmd_substr: str = "") -> tuple[bool, list[str | None]]:
        pids = [find_live_pid(t, comm_match, cmd_substr) for t in ("1", "2", "3")]
        ok = all(x is not None for x in pids) and len(set(pids)) == 1
        return ok, pids

    def sa_rpc_tick(tick: str, name: str) -> bool:
        sa = probe["sas"].get(tick, {}).get(name, {})
        return (sa.get("lookup_rc") == "0" and
                sa.get("has_handle") == "1" and
                sa.get("ping_ok") == "1" and
                sa.get("ping_val") == "0" and
                sa.get("iface_ok") == "1" and
                bool(sa.get("iface")))

    def param_val(key: str) -> str:
        for t in ("3", "1"):
            kv = probe["params"].get(t, {}).get(key)
            if kv and kv.get("rc") == "0" and kv.get("val") == "true":
                return "true"
        return probe["params"].get("1", {}).get(key, {}).get("val", "")

    core_stability = {}
    for svc in ("init", "ueventd", "hilogd", "samgr", "param_watcher",
                "storage_manager", "appspawn"):
        ok, pids = pid_stable(svc)
        core_stability[svc] = {"stable": ok, "pids": pids}

    ext_stability = {}
    for svc in ("accesstoken_service", "accountmgr", "privacy_service",
                "foundation", "hdf_devmgr", "storage_daemon", "hiview",
                "nwebspawn", "render_service", "memmgrservice",
                "resource_sched_"):
        ok, pids = pid_stable(svc)
        ext_stability[svc] = {"stable": ok, "pids": pids}

    t1 = probe["ticks"].get("1", -1)
    t2 = probe["ticks"].get("2", -1)
    t3 = probe["ticks"].get("3", -1)

    st_appspawn_sock = probe["statx"].get("/dev/unix/socket/AppSpawn", {})
    st_pids = probe["statx"].get("/dev/pids", {})
    st_sandbox = probe["statx"].get("/mnt/sandbox", {})
    st_as_dir = probe["statx"].get("/data/service/el1/startup/appspawn", {})

    appspawn_t3_wchan = ""
    for p in probe["procs"].get("3", []):
        if p.get("comm") == "appspawn":
            appspawn_t3_wchan = p.get("wchan", "")

    inserted_sa_set = set(inserted_sas)
    foundation_core_sas = {"180", "182", "401", "403", "501", "3203", "3299", "4607"}
    live_comms_t3 = sorted({
        p.get("comm", "") for p in probe["procs"].get("3", [])
        if p.get("state") not in ("Z", "X", "?") and int(p.get("rss_kb", "0") or 0) > 0
    })

    checks = {
        "no_init_abort": len(init_aborts) == 0,
        "no_seed_leak": not seed_leaked,
        "all_4_erofs_mounted_ro_native": (
            all(
                erofs_mounts.get(slot, {}).get("fstype") == "erofs" and
                erofs_mounts.get(slot, {}).get("ftype_ok") == "1" and
                erofs_mounts.get(slot, {}).get("sysfs_ro") == "1"
                for slot in ("system", "vendor", "sys_prod", "cust")
            ) and
            all(
                probe["fs"].get(mp, {}).get("rc") == "0" and
                probe["fs"].get(mp, {}).get("magic_ok") == "1" and
                probe["fs"].get(mp, {}).get("rdonly") == "1"
                for mp in ("/", "/vendor", "/sys_prod", "/cust")
            )
        ),
        "ram_data_ext4_mounted": any("ADR001V4_INIT_DATA_EXT4" in l for l in init_markers),
        "exec_commercial_init": any("ADR001V4_INIT_EXEC path=/system/bin/init" in l for l in init_markers),
        "selinux_policy_loaded": (
            any("main, load_policy success." in l for l in lines) and
            any("lsm=selinux res=1" in l for l in lines)
        ),
        "restorecon_data_zero_failures": restorecon_data_fail == 0,
        "access_token_lock_zero_errno13": lock_errno13 == 0,
        "boot_chain_through_early_boot_and_boot": (
            has_job("pre-init", "finish") and
            has_job("init", "finish") and
            has_job("boot-service:service-1-000", "finish") and
            has_job("boot-service:service-1-001", "finish") and
            has_job("post-init", "finish") and
            has_job("fs", "finish") and
            has_job("post-fs", "finish") and
            has_job("late-fs", "finish") and
            has_job("post-fs-data", "finish") and
            has_job("early-boot", "finish") and
            has_job("boot", "finish") and
            has_job("boot-service:service-2-000", "finish")
        ),
        "zero_panic_sigsegv_reboot": all(v == 0 for v in bad.values()),
        "probe_3_ticks_over_60s": (
            probe["begin_ms"] is not None and probe["done_ms"] is not None and
            probe["ctx"].get("ok") == "1" and probe["ctx"].get("pid1_match") == "1" and
            t1 >= 30000 and t2 > t1 and t3 >= 75000 and (t3 - t1) >= 40000
        ),
        "enforcing_and_sysinfo_all_ticks": all(
            probe["sys"].get(t, {}).get("enforce") == "1" and
            probe["sys"].get(t, {}).get("sysinfo_rc") == "0" and
            (probe["sys"].get(t, {}).get("total_kb", "0").isdigit() and int(probe["sys"].get(t, {}).get("total_kb", "0")) >= 1800000) and
            (probe["sys"].get(t, {}).get("free_kb", "0").isdigit() and int(probe["sys"].get(t, {}).get("free_kb", "0")) > 0)
            for t in ("1", "2", "3")
        ),
        "data_ext4_healthy_all_ticks": all(
            probe["datafs"].get(t, {}).get("rc") == "0" and
            probe["datafs"].get(t, {}).get("ftype_ext4") == "1" and
            (probe["datafs"].get(t, {}).get("free_kb", "0").isdigit() and int(probe["datafs"].get(t, {}).get("free_kb", "0")) > 0)
            for t in ("1", "2", "3")
        ),
        "bootevents_and_const_params_true": (
            probe["params"].get("1", {}).get("const.ohos.apiversion", {}).get("val") == "20" and
            param_val("bootevent.samgr.ready") == "true" and
            param_val("bootevent.param_watcher.started") == "true" and
            param_val("bootevent.appspawn.started") == "true"
        ),
        "core_services_pid_stable_across_60s": all(
            v["stable"] for v in core_stability.values()
        ),
        "appspawn_eventloop_socket_and_sandbox_ready": (
            appspawn_t3_wchan == "do_epoll_wait" and
            st_appspawn_sock.get("exists") == "1" and
            st_appspawn_sock.get("type") == "sock" and
            st_appspawn_sock.get("mode") == "0666" and
            st_pids.get("exists") == "1" and st_pids.get("type") == "dir" and
            st_sandbox.get("exists") == "1" and st_sandbox.get("type") == "dir" and
            st_as_dir.get("exists") == "1" and st_as_dir.get("type") == "dir"
        ),
        "samgr_binder_rpc_all_ticks": (
            probe["binder"].get("open_ok") == "1" and
            probe["binder"].get("proto") == "8" and
            probe["binder"].get("mmap_ok") == "1" and
            all(
                probe["samgr"].get(t, {}).get("ping_ok") == "1" and
                probe["samgr"].get(t, {}).get("ping_val") == "0" and
                probe["samgr"].get(t, {}).get("iface") == "OHOS.ISystemAbilityManager"
                for t in ("1", "2", "3")
            )
        ),
        "sa_param_watcher_rpc_all_ticks": all(sa_rpc_tick(t, "param_watcher") for t in ("1", "2", "3")),
        "sa_storage_manager_rpc_all_ticks": all(sa_rpc_tick(t, "storage_manager") for t in ("1", "2", "3")),
        "accesstoken_and_privacy_alive_and_registered": (
            ext_stability["accesstoken_service"]["stable"] and
            ext_stability["privacy_service"]["stable"] and
            "3503" in inserted_sa_set and "3505" in inserted_sa_set
        ),
        "sa_accountmgr_rpc_steady_state": (
            ext_stability["accountmgr"]["stable"] and
            "200" in inserted_sa_set and
            all(sa_rpc_tick(t, "accountmgr") for t in ("2", "3"))
        ),
        "foundation_alive_with_core_sas_registered": (
            ext_stability["foundation"]["stable"] and
            foundation_core_sas.issubset(inserted_sa_set) and
            len(inserted_sa_set) >= 20
        ),
        "sa_foundation_bms_rpc_steady_state": (
            "401" in inserted_sa_set and
            all(sa_rpc_tick(t, "foundation_bms") for t in ("2", "3"))
        ),
    }

    return {
        "line_count": len(lines),
        "bytes": len(control_bytes),
        "init_markers": init_markers,
        "init_aborts": init_aborts,
        "erofs_mounts": erofs_mounts,
        "boot_jobs": boot_jobs,
        "inserted_sas": sorted(set(inserted_sas), key=lambda x: int(x)),
        "inserted_sa_count": len(set(inserted_sas)),
        "service_exits": service_exits,
        "live_user_comms_t3": live_comms_t3,
        "live_user_comm_count_t3": len(live_comms_t3),
        "bad": bad,
        "audit": {
            "avc_denied_lines": avc_denied,
            "audit_lost_lines": audit_lost,
            "kauditd_suppressed_lines": kauditd_supp,
        },
        "core_stability": core_stability,
        "ext_stability": ext_stability,
        "probe": probe,
        "checks": checks,
        "all_checks_passed": all(checks.values()),
    }


def _next_attempt_number(attempts_dir: Path) -> int:
    attempts_dir.mkdir(parents=True, exist_ok=True)
    nums = sorted(
        int(m.group(1))
        for p in attempts_dir.iterdir()
        if (m := re.fullmatch(r"attempt-(\d+)\.json", p.name))
    )
    if nums != list(range(1, len(nums) + 1)):
        raise V4Error(f"non-contiguous attempts in {attempts_dir.name}: {nums}")
    nxt = len(nums) + 1
    need(nxt <= MAX_ATTEMPTS, f"3-attempt cap reached ({len(nums)}/{MAX_ATTEMPTS})")
    return nxt


def run_attempt(reason: str, deadline_s: int = DEFAULT_DEADLINE_S) -> dict:
    need(10 <= deadline_s <= 120, f"deadline_s out of 10..120: {deadline_s}")
    need(reason and len(reason.strip()) >= 8, "attempt reason required")
    bman_path = V4_BUILD_REPO / "build-manifest.json"
    need(bman_path.is_file(), "V4 build-manifest.json missing; run build first")
    bman = json.loads(bman_path.read_text())

    verify_v4_kernel()
    pre_erofs = verify_commercial_erofs_images()
    initrd_priv = V4_PRIV_BUILD / "initramfs.cpio"
    need(initrd_priv.is_file(), "out-of-repo V4 initramfs missing")
    initrd_sha = v1b.sha256_file(initrd_priv)
    need(initrd_sha == bman["initramfs"]["sha256"], "initramfs sha mismatch vs build manifest")

    V4_ART.mkdir(parents=True, exist_ok=True)
    V4_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V4_ART, 0o700)

    num = _next_attempt_number(V4_ATTEMPTS)
    reserve_path = V4_ATTEMPTS / f"attempt-{num}.reserve.json"
    out_path = V4_ATTEMPTS / f"attempt-{num}.json"
    raw_dir = V4_RAW_BASE / f"attempt-{num}"
    need(not raw_dir.exists(), f"raw dir already exists: v4/attempt-{num}")
    v1b._ensure_priv_dir(V4_RAW_BASE)
    os.mkdir(raw_dir, 0o700)

    session = secrets.token_hex(8)
    rsv = {
        "schema": "hoa.adr001.v4.reserve.v1",
        "attempt": num,
        "max_attempts": MAX_ATTEMPTS,
        "session": session,
        "reason": v1b.sanitize_text(reason),
        "memory_mb": MEMORY_MB,
        "deadline_s": deadline_s,
        "kernel_sha256": bman["kernel"]["image_sha256"],
        "initrd_sha256": initrd_sha,
        "pinned_erofs_sha256": {k: v["sha256"] for k, v in V4_SOURCE_PINS.items()},
    }
    rsv_bytes = (json.dumps(rsv, indent=1, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(rsv_bytes, "v4 reserve")
    fd = os.open(reserve_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, rsv_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)

    sign_dir = guest.out_of_repo_temp(f"hoa-v4-run-{num}-")
    runner_meta = None
    runner_audit = None
    signed_info = None
    run_err = None
    control_bytes = b""
    try:
        un_runner = sign_dir / "runner_v4"
        runner_audit = compile_runner_v4(un_runner)
        signed_runner = sign_dir / "runner_v4.signed"
        signed_info = runner.sign_runner_copy(un_runner, signed_runner)
        cmd = [
            str(signed_runner), session,
            str(V4_KERNEL), str(V4_KCONFIG), str(initrd_priv),
            str(pack.L53_IMAGES / "system.img"),
            str(pack.L53_IMAGES / "vendor.img"),
            str(pack.L53_IMAGES / "sys_prod.img"),
            str(pack.L53_IMAGES / "cust.img"),
            str(raw_dir), str(MEMORY_MB), str(deadline_s),
        ]
        # Allow headroom for pre+post CC_SHA256 of 6.46 GiB commercial images (~10-15s)
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=deadline_s + 90)
        v1b._write_priv_file(raw_dir / "runner-stdout.txt", r.stdout)
        v1b._write_priv_file(raw_dir / "runner-stderr.txt", r.stderr)
        stdout_txt = r.stdout.decode("utf-8", errors="replace")
        for ln in stdout_txt.splitlines():
            if ln.strip().startswith("{"):
                runner_meta = json.loads(ln)
                break
        ctrl = raw_dir / f"control-{session}.log"
        if ctrl.is_file():
            os.chmod(ctrl, 0o600)
            control_bytes = ctrl.read_bytes()
        for f in raw_dir.iterdir():
            if f.is_file():
                os.chmod(f, 0o600)
        if r.returncode != 0:
            run_err = f"runner_v4 exited {r.returncode}: {v1b.sanitize_text(r.stderr.decode('utf-8', 'replace')[-200:])}"
    except Exception as ex:
        run_err = v1b.sanitize_text(str(ex))
    finally:
        shutil.rmtree(sign_dir, ignore_errors=True)
    signed_cleaned = not sign_dir.exists()

    post_erofs = verify_commercial_erofs_images()
    stat_unchanged = all(
        pre_erofs[s]["bytes"] == post_erofs[s]["bytes"] and
        pre_erofs[s]["mtime_ns"] == post_erofs[s]["mtime_ns"] and
        pre_erofs[s]["ino"] == post_erofs[s]["ino"] and
        pre_erofs[s]["mode_oct"] == post_erofs[s]["mode_oct"]
        for s in V4_SOURCE_PINS
    )
    disks_sha_verified = (
        runner_meta is not None and
        runner_meta.get("all_disks_unchanged") is True and
        all(
            runner_meta.get("disks", {}).get(s, {}).get("before_sha256") == V4_SOURCE_PINS[s]["sha256"] and
            runner_meta.get("disks", {}).get(s, {}).get("after_sha256") == V4_SOURCE_PINS[s]["sha256"] and
            runner_meta.get("disks", {}).get(s, {}).get("unchanged") is True
            for s in V4_SOURCE_PINS
        )
    )

    analysis = analyze_serial(control_bytes)
    iso_ok = (
        runner_meta is not None and
        runner_meta.get("started") is True and
        runner_meta.get("stop_clean") is True and
        runner_meta.get("storage_devices") == 4 and
        runner_meta.get("all_disks_readonly") is True and
        disks_sha_verified and stat_unchanged and
        runner_meta.get("memory_mb") == MEMORY_MB and
        runner_meta.get("deadline_ms") == deadline_s * 1000 and
        signed_cleaned
    )

    record = {
        "schema": "hoa.adr001.v4.attempt.v1",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "attempt": num,
        "max_attempts": MAX_ATTEMPTS,
        "session": session,
        "reason": v1b.sanitize_text(reason),
        "memory_mb": MEMORY_MB,
        "deadline_s": deadline_s,
        "stat_unchanged": stat_unchanged,
        "disks_sha_verified": disks_sha_verified,
        "initrd_sha256": initrd_sha,
        "signed_runner_cleaned": signed_cleaned,
        "runner_v4_audit": runner_audit,
        "runner_signing": signed_info,
        "run_error": run_err,
        "runner_meta": runner_meta,
        "raw_control_bytes": len(control_bytes),
        "raw_control_sha256": v1b.sha256_bytes(control_bytes),
        "raw_stored_out_of_repo": True,
        "isolation_ok": iso_ok,
        "analysis": analysis,
        "passed": bool(iso_ok and run_err is None and analysis["all_checks_passed"]),
    }
    rec_bytes = (json.dumps(record, indent=1, sort_keys=True) + "\n").encode("utf-8")
    v1b.assert_sanitized_bytes(rec_bytes, f"v4 attempt-{num}")
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, rec_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)
    return record


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADR-001-V4 native multi-disk EROFS HarmonyOS 6 harness")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    pr = sub.add_parser("run")
    pr.add_argument("--deadline-s", type=int, default=DEFAULT_DEADLINE_S)
    pr.add_argument("--reason", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        res = build_all()
        print(json.dumps({
            "ok": True,
            "kernel_release": res["kernel"]["release"],
            "kernel_bytes": res["kernel"]["image_bytes"],
            "kernel_sha256": res["kernel"]["image_sha256"],
            "init_bytes": res["init_binary"]["bytes"],
            "initrd_bytes": res["initramfs"]["bytes"],
            "data_ext4_blocks": res["data_ext4_sparse"]["total_blocks"],
            "total_commercial_erofs_bytes": res["total_commercial_erofs_bytes"],
        }, indent=2))
        return 0
    if args.cmd == "run":
        rec = run_attempt(args.reason, deadline_s=args.deadline_s)
        a = rec["analysis"]
        print(json.dumps({
            "attempt": rec["attempt"],
            "session": rec["session"],
            "passed": rec["passed"],
            "isolation_ok": rec["isolation_ok"],
            "disks_sha_verified": rec["disks_sha_verified"],
            "run_error": rec["run_error"],
            "elapsed_ms": (rec["runner_meta"] or {}).get("elapsed_ms"),
            "inserted_sa_count": a["inserted_sa_count"],
            "live_user_comm_count_t3": a["live_user_comm_count_t3"],
            "live_user_comms_t3": a["live_user_comms_t3"],
            "service_exits": a["service_exits"],
            "bad": a["bad"],
            "checks": a["checks"],
            "audit": a["audit"],
            "core_stability": a["core_stability"],
            "ext_stability": a["ext_stability"],
            "params_t1": a["probe"]["params"].get("1", {}),
            "params_t3": a["probe"]["params"].get("3", {}),
            "sas_t3": a["probe"]["sas"].get("3", {}),
        }, indent=2))
        return 0 if rec["passed"] else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
