#!/usr/bin/env python3
"""ADR-001-V1 controlled commercial validation harness (lab only).

Unique V1 entry: build/verify offline, then one bounded isolated VZ attempt
with the pinned commercial unified read-only ext4. Reuses tools/vm_lab shared
modules and the frozen R70/R71 runner; separate independent attempt numbering
artifacts/adr001-v1, out-of-repo raw 0700/0600, immutable attempts, sanitized
JSON only in repository. Commercial=false open_source_only is never emitted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import guest, pack, runner  # noqa: E402
from vm_lab.erofs import ErofsImage  # noqa: E402

D = REPO / "tools/vm_lab"
V1_ART = REPO / "artifacts/adr001-v1"
V1_BUILD = V1_ART / "build"
V1_ATTEMPTS = V1_ART / "attempts"
V1_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v1-raw"
COMM_DIR = Path.home() / "harmony-firmware" / "hoa-adr001-build-v2-86dfc947"
COMM_DISK = COMM_DIR / "root.ext4"
COMM_SHA = "f808cb969651c67bb0dacaa262062df7379422eab87e701d3d9cd959043b8eaf"
COMM_BYTES = 55246848
MANIFEST_V2 = REPO / "artifacts/adr001/pack-manifest-v2.json"
MANIFEST_V2_SHA = "016d9eaa6fe2c84ff17c0bd2b9203a72d0a11f02fcb01a5549ca05fb3b95062a"
INIT_PIN = "76920d7b7a8a5bd6879aed9d40df7a142f8307144425ef91754aaec98d01f334"
INITRAMFS_PIN = "c7127164bccfcb572433a455ade5013623c8fa338984c7d09470e3d7debc6735"
RUNNER_PIN = "ba9f38e4b83b321e7fb2e1b83eabe9c2e4d4a2340bc5d9293f4652389d25f379"
ENTITLEMENT_PIN_PREFIX = "5c1c6753"
OLD_ART_PINS = {
    "attack-none": None,
}
STAGE1_PINS = {
    REPO / "artifacts/adr001/pack-manifest-v2.json": MANIFEST_V2_SHA,
    REPO / "artifacts/adr001/attempts/attempt-2.json":
        "3fae6ca87f06a82b54665ed6290beff5ef7009991d54563f26c1a7a899211a86",
    REPO / "artifacts/adr001/attempts/attempt-1.json":
        "70b34a00892301787ba6a746e67f503d16f5a1d182926b50711c9e5da769e094",
}
NDK_BIN = guest.NDK / "bin"
LLD = NDK_BIN / "ld.lld"
CLANG = NDK_BIN / "clang"
HILOG_EXPECTED = {
    "/dev/unix/socket/hilogInput": {"mode": "0140222", "uid": 1036, "gid": 1007},
    "/dev/unix/socket/hilogOutput": {"mode": "0140666", "uid": 1036, "gid": 1007},
    "/dev/unix/socket/hilogControl": {"mode": "0140660", "uid": 1036, "gid": 1007},
    "/dev/unix/socket/hilogControlPub": {"mode": "0140666", "uid": 1036, "gid": 1007},
}
OBS_WINDOW_MS = 12000
MAX_ATTEMPTS = 3


class V1Error(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise V1Error(msg)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sanitize_text(s: str) -> str:
    s = re.sub(r"/" r"Users/[^\s:'\"]+", "<private-path>", s)
    s = re.sub(r"/" r"private/[^\s:'\"]+", "<private-path>", s)
    return s.replace("hoa.seed=", "hoa.seed=<redacted>")


def _is_inside(p: Path, parent: Path) -> bool:
    try:
        p.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _assert_sanitized_bytes(data: bytes, what: str):
    for mark in (b"/" + b"Users/", b"/" + b"private/", b"hoa.seed=", b"u:object_r:", b"u:r:"):
        need(mark not in data, "%s contains forbidden marker %r" % (what, mark.decode()))


# ---------- build ----------
def _compile_init(out: Path):
    src = D / "v1_init.c"
    need(src.is_file(), "v1_init.c missing")
    r = subprocess.run([str(guest.CC), *guest.GUEST_FLAGS, "-I", str(D),
                        str(src), "-o", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=90)
    need(r.returncode == 0, "v1 init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    r = subprocess.run([str(guest.READELF), "-h", "-l", "-d", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=30)
    need(r.returncode == 0, "v1 init readelf failed")
    txt = r.stdout
    need("ELF64" in txt and "AArch64" in txt and "EXEC" in txt, "v1 init AArch64 EXEC")
    need("INTERP" not in txt and "(NEEDED)" not in txt, "v1 init freestanding static only")
    data = out.read_bytes()
    need(len(data) < (2 << 20), "v1 init too large")
    need(b"ADR001V1_INIT_" in data and b"ADR001V1_OBS_BEGIN" in data, "v1 init markers")
    _assert_sanitized_bytes(data, "v1 init binary")
    return data


def _extract_erofs_file(path: str) -> bytes:
    with ErofsImage(str(pack.L53_IMAGES / "system.img")) as S, \
         ErofsImage(str(pack.L53_IMAGES / "vendor.img")) as V:
        root = pack.LogicalRoot(S, V)
        img, ino = root.resolve(path)
        return img.data(ino)


def _compile_client(out: Path):
    src = D / "v1_hilog_client.c"
    need(src.is_file(), "v1_hilog_client.c missing")
    tmp = guest.out_of_repo_temp("hoa-v1-link-")
    try:
        libc = tmp / "libc.so"
        libhilog = tmp / "libhilog.so"
        for p, dest in (("/system/lib/ld-musl-aarch64.so.1", libc),
                        ("/system/lib64/chipset-sdk-sp/libhilog.so", libhilog)):
            b = _extract_erofs_file(p)
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, b)
            finally:
                os.close(fd)
        obj = tmp / "client.o"
        cflags = ["-target", "aarch64-linux-musl", "-c", "-O2", "-std=c11",
                  "-Wall", "-Wextra", "-Werror", "-fno-builtin",
                  "-fno-stack-protector", "-fno-unwind-tables",
                  "-fno-asynchronous-unwind-tables", "-fno-ident", "-fPIC"]
        r = subprocess.run([str(CLANG), *cflags, str(src), "-o", str(obj)],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=60)
        need(r.returncode == 0, "hilog client compile failed: " + r.stderr[-600:])
        r = subprocess.run([str(LLD), "-m", "aarch64linux", "-pie", "-e", "_start",
                            "--dynamic-linker", "/lib/ld-musl-aarch64.so.1",
                            "-z", "now", "--build-id=none", str(obj),
                            str(libhilog), str(libc), "-o", str(out)],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=60)
        need(r.returncode == 0, "hilog client link failed: " + r.stderr[-600:])
        os.chmod(out, 0o600)
        r = subprocess.run([str(guest.READELF), "-h", "-l", "-d", "--dyn-syms", "-W",
                            str(out)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=30)
        need(r.returncode == 0, "hilog client readelf failed")
        txt = r.stdout
        for token in ("AArch64", "DYN", "/lib/ld-musl-aarch64.so.1",
                      "libhilog.so", "libc.so", "HiLogPrint",
                      "__libc_start_main"):
            need(token in txt, "hilog client ELF missing " + token)
        data = out.read_bytes()
        need(len(data) < 65536, "hilog client too large")
        need(b"HiLogPrint" in data and b"ADR001V1_CLIENT_DONE" in data,
             "hilog client markers")
        _assert_sanitized_bytes(data, "hilog client binary")
        return data
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def build_v1_initramfs(init_bytes: bytes, client_bytes: bytes):
    E = []
    def add(name, data, mode, ino, nlink, maj=0, minr=0, uid=0, gid=0):
        E.append((name, data, mode, ino, nlink, maj, minr, uid, gid))
    add("dev", b"", 0o040755, 10, 2)
    add("dev/console", b"", 0o020600, 11, 1, 5, 1)
    add("proc", b"", 0o040555, 12, 2)
    add("sys", b"", 0o040555, 13, 2)
    add("newroot", b"", 0o040755, 14, 2)
    add("OLDROOT_SENTINEL", b"ADR001-OLDROOT-SENTINEL\n", 0o100644, 15, 1)
    add("init", init_bytes, 0o100755, 16, 1)
    add("v1_hilog_client", client_bytes, 0o100755, 17, 1)
    blob = bytearray()
    manifest = []
    for name, data, mode, ino, nlink, maj, minr, uid, gid in E:
        blob += guest.newc_entry(name, data, mode, ino, uid=uid, gid=gid,
                                 nlink=nlink, rdevmajor=maj, rdevminor=minr)
        manifest.append({"name": name, "mode": "0%o" % mode, "bytes": len(data),
                         "sha256": sha256_bytes(data), "rdevmajor": maj,
                         "rdevminor": minr})
    blob += guest.newc_entry("TRAILER!!!", b"", 0, 0, nlink=1)
    need(len(blob) < (2 << 20), "V1 initramfs >= 2 MiB")
    return bytes(blob), manifest


def _compile_runner_parity():
    tmp = guest.out_of_repo_temp("hoa-v1-runner-")
    try:
        out = tmp / "runner"
        audit = runner.compile_runner(out)
        h = sha256_file(out)
        need(h == RUNNER_PIN, "runner source rebuild mismatch pinned ba9f38e4...")
        return {"binary_sha256": h, "binary_bytes": out.stat().st_size,
                "static_audit": audit}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _verify_source_pins():
    return pack.verify_source_images(pack.L53_IMAGES)


def build_offline():
    src_pins = _verify_source_pins()
    V1_ART.mkdir(parents=True, exist_ok=True)
    V1_BUILD.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V1_ART, 0o700)
    os.chmod(V1_BUILD, 0o700)
    V1_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V1_ATTEMPTS, 0o700)
    init_out = V1_BUILD / "init"
    init_b = _compile_init(init_out)
    client_out = V1_BUILD / "hilog_client"
    client_b = _compile_client(client_out)
    cpio, icpio = build_v1_initramfs(init_b, client_b)
    pack.safe_write_bytes(V1_ART / "initramfs.cpio", cpio, allow_replace=True,
                          existing_ok=lambda p: p.stat().st_size < (2 << 20))
    parity = _compile_runner_parity()
    # materialize pinned runner in V1 build dir (source rebuild parity verified)
    rbin = V1_BUILD / "runner"
    ra = runner.compile_runner(rbin)
    need(ra["binary_sha256"] == RUNNER_PIN, "V1 built runner pin mismatch")
    os.chmod(rbin, 0o600)
    kaudit = runner.verify_kernel_config()
    audit = runner.static_audit_source()
    ent = runner.ENTITLEMENTS
    ent_sha = sha256_file(ent)
    need(ent_sha.startswith(ENTITLEMENT_PIN_PREFIX), "R71 entitlement pin mismatch")
    manifest = {
        "schema": "adr001-v1-build",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "commercial_execution": False,
        "v1_task_anchor": "adr001-v1",
        "allowed_attempts": MAX_ATTEMPTS,
        "sources": {
            "v1_init.c": {"sha256": sha256_file(D / "v1_init.c")},
            "v1_hilog_client.c": {"sha256": sha256_file(D / "v1_hilog_client.c")},
            "v1.py": {"sha256": sha256_file(Path(__file__))},
            "runner.m": {"sha256": sha256_file(D / "runner.m")},
            "sys.h": {"sha256": sha256_file(D / "sys.h")},
        },
        "init": {"bytes": len(init_b), "sha256": sha256_bytes(init_b)},
        "hilog_client": {"bytes": len(client_b), "sha256": sha256_bytes(client_b),
                         "interp": "/lib/ld-musl-aarch64.so.1",
                         "needed": ["libhilog.so", "libc.so"],
                         "calls": ["HiLogPrint"]},
        "initramfs": {"bytes": len(cpio), "sha256": sha256_bytes(cpio),
                      "entries": icpio, "limit_bytes": 2 << 20},
        "runner": {"source_audit": audit, "rebuild": parity,
                   "pinned_sha256": RUNNER_PIN},
        "kernel": {**kaudit, "pinned_kernel_sha256": runner.KERNEL_SHA,
                   "pinned_config_sha256": runner.CONFIG_SHA},
        "entitlements": {"sha256": ent_sha, "pin_prefix": ENTITLEMENT_PIN_PREFIX},
        "commercial_closure": {
            "disk_file_base": "hoa-adr001-build-v2-86dfc947/root.ext4",
            "disk_bytes": COMM_BYTES, "disk_sha256": COMM_SHA,
            "pack_manifest_v2_sha256": MANIFEST_V2_SHA,
            "source_images": src_pins,
        },
        "stage1_frozen_pins": {str(k.relative_to(REPO)): v for k, v in STAGE1_PINS.items()},
    }
    txt = json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    _assert_sanitized_bytes(txt.encode(), "v1 build manifest")
    pack.safe_write_manifest(V1_ART / "manifest.json", txt, allow_replace=True,
                             existing_schema_prefix="adr001-v1-build")
    return manifest


def verify_build():
    man_path = V1_ART / "manifest.json"
    need(man_path.is_file(), "V1 build manifest missing; run build")
    man = json.loads(man_path.read_text())
    need(man.get("schema") == "adr001-v1-build", "V1 manifest schema")
    need(man.get("evidence_scope") == "LAB_ONLY_NOT_DEVICE_EVIDENCE", "V1 scope")
    need(man.get("commercial_execution") is False, "V1 build commercial_execution flag")
    need(man.get("v1_task_anchor") == "adr001-v1", "V1 anchor")
    for rel, h in man["sources"].items():
        p = Path(__file__) if rel == "v1.py" else D / rel
        need(sha256_file(p) == h["sha256"], "V1 source changed: " + rel)
    # static init recompile parity
    tmp = guest.out_of_repo_temp("hoa-v1-verify-")
    try:
        ib = _compile_init(tmp / "init")
        need(len(ib) == man["init"]["bytes"] and
             sha256_bytes(ib) == man["init"]["sha256"], "V1 init recompile mismatch")
        cb = _compile_client(tmp / "hilog_client")
        need(len(cb) == man["hilog_client"]["bytes"] and
             sha256_bytes(cb) == man["hilog_client"]["sha256"],
             "V1 hilog client recompile mismatch")
        cpio, icpio = build_v1_initramfs(ib, cb)
        need(len(cpio) == man["initramfs"]["bytes"] and
             sha256_bytes(cpio) == man["initramfs"]["sha256"],
             "V1 initramfs rebuild mismatch")
        need(icpio == man["initramfs"]["entries"], "V1 initramfs entries mismatch")
        stored = V1_ART / "initramfs.cpio"
        need(stored.is_file() and not stored.is_symlink(), "V1 initramfs file missing")
        need(sha256_file(stored) == man["initramfs"]["sha256"], "V1 initramfs file hash")
        rbin = V1_BUILD / "runner"
        st = os.lstat(rbin)
        need(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
             st.st_uid == os.getuid() and st.st_nlink == 1 and
             stat.S_IMODE(st.st_mode) == 0o600, "V1 build runner unsafe")
        need(sha256_file(rbin) == RUNNER_PIN, "V1 build runner pin mismatch")
        for name, key in (("init", "init"), ("hilog_client", "hilog_client")):
            fp = V1_BUILD / name
            st = os.lstat(fp)
            need(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
                 st.st_uid == os.getuid() and st.st_nlink == 1 and
                 stat.S_IMODE(st.st_mode) == 0o600, "V1 build file unsafe " + name)
            need(sha256_file(fp) == man[key]["sha256"], "V1 build file hash " + name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    parity = _compile_runner_parity()
    need(parity["binary_sha256"] == man["runner"]["rebuild"]["binary_sha256"],
         "runner parity drifted")
    kaudit = runner.verify_kernel_config()
    need(kaudit["kernel_sha256"] == runner.KERNEL_SHA and
         kaudit["config_sha256"] == runner.CONFIG_SHA, "kernel/config pins")
    ent_sha = sha256_file(runner.ENTITLEMENTS)
    need(ent_sha.startswith(ENTITLEMENT_PIN_PREFIX), "entitlement pin")
    # commercial closure pins (file validity checked in verify_assets)
    need(COMM_BYTES == man["commercial_closure"]["disk_bytes"] and
         COMM_SHA == man["commercial_closure"]["disk_sha256"], "commercial pin mismatch")
    return {"manifest_sha256": sha256_file(man_path),
            "init_sha256": man["init"]["sha256"],
            "hilog_client_sha256": man["hilog_client"]["sha256"],
            "initramfs_sha256": man["initramfs"]["sha256"],
            "runner_sha256": parity["binary_sha256"],
            "kernel_sha256": kaudit["kernel_sha256"],
            "config_sha256": kaudit["config_sha256"],
            "entitlements_sha256": ent_sha}


def _verify_regular_private(path: Path, expected_mode: int, what: str):
    need(path.exists(), what + " missing")
    st = os.lstat(path)
    need(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode),
         what + " not regular")
    need(st.st_uid == os.getuid() and st.st_nlink == 1, what + " ownership/nlink")
    need(stat.S_IMODE(st.st_mode) == expected_mode, what + " mode != 0%o" % expected_mode)
    need(path.resolve() == path, what + " path not canonical")


def verify_assets():
    checks = {}
    details = {}
    # private commercial disk and base
    base_st = os.lstat(COMM_DIR)
    need(stat.S_ISDIR(base_st.st_mode) and not stat.S_ISLNK(base_st.st_mode) and
         base_st.st_uid == os.getuid() and stat.S_IMODE(base_st.st_mode) == 0o700,
         "commercial private base unsafe")
    need(not _is_inside(COMM_DIR, REPO), "commercial disk inside repo")
    _verify_regular_private(COMM_DISK, 0o600, "commercial disk")
    need(COMM_DISK.stat().st_size == COMM_BYTES, "commercial disk bytes mismatch")
    dsha = sha256_file(COMM_DISK)
    need(dsha == COMM_SHA, "commercial disk SHA mismatch")
    checks["commercial_disk_pin"] = True
    details["commercial_disk"] = {"bytes": COMM_BYTES, "sha256": dsha,
                                  "private_base_id": "hoa-adr001-build-v2-86dfc947"}
    # manifest v2 pin & structure
    _verify_regular_private(MANIFEST_V2, 0o600, "pack manifest v2")
    msha = sha256_file(MANIFEST_V2)
    need(msha == MANIFEST_V2_SHA, "pack-manifest-v2 sha mismatch")
    man2 = json.loads(MANIFEST_V2.read_text())
    need(man2.get("schema") == "adr001-pack-v2", "manifest v2 schema")
    need(man2.get("elf_count") == 83 and man2.get("elf_total_bytes") == 18522016,
         "manifest v2 ELF totals")
    need(len(man2.get("entries", [])) == 745, "manifest v2 entries count")
    need(list(man2.get("required_mount_dirs", [])) == list(pack.REQUIRED_MOUNT_DIRS),
         "manifest v2 mount dirs")
    need(man2.get("unresolved") == [] and man2.get("packed_view_missing") == [],
         "manifest v2 closure unresolved/missing")
    need(man2.get("ext4", {}).get("sha256") == COMM_SHA and
         man2.get("ext4", {}).get("path_bytes") == COMM_BYTES,
         "manifest v2 ext4 pin mismatch")
    need(man2.get("ext4", {}).get("e2fsck", {}).get("exit") == 0,
         "manifest v2 e2fsck")
    entries = man2["entries"]
    for p in pack.REQUIRED_MOUNT_DIRS:
        need(any(e["path"] == p and e["kind"] == "dir" for e in entries),
             "manifest v2 missing mount dir " + p)
    sysbins = sorted(e["path"] for e in entries
                     if e["path"].startswith("/system/bin/") and e["kind"] != "dir")
    need(sysbins == ["/system/bin/hilog", "/system/bin/hilogd", "/system/bin/init",
                     "/system/bin/ueventd", "/system/bin/watchdog_service"],
         "manifest v2 /system/bin set mismatch")
    for forbidden in ("/system/bin/samgr", "/system/bin/sa_main",
                      "/system/bin/foundation", "/system/bin/appspawn"):
        need(all(e["path"] != forbidden for e in entries),
             "commercial closure unexpectedly expanded: " + forbidden)
    caps = sum(1 for e in entries for x in e.get("xattrs", [])
               if x["name"] == "security.capability")
    need(caps == 0, "capability xattr unexpectedly introduced")
    checks["pack_manifest_v2_pin_and_closure"] = True
    details["manifest_v2"] = {"sha256": msha, "entries": 745, "elfs": 83,
                              "elf_bytes": 18522016, "system_bins": len(sysbins),
                              "capability_xattrs": caps}
    # stage1 frozen old artifacts unchanged
    for p, pin in STAGE1_PINS.items():
        need(p.is_file() and sha256_file(p) == pin, "stage1 artifact changed: " + p.name)
    checks["stage1_artifacts_unchanged"] = True
    # build pins
    vb = verify_build()
    checks["v1_build_pin_and_rebuild_parity"] = True
    details["v1_build"] = vb
    # raw base path safety (created later if missing)
    need(V1_RAW_BASE.is_absolute() and V1_RAW_BASE.resolve() == V1_RAW_BASE,
         "V1 raw base not canonical")
    need(not _is_inside(V1_RAW_BASE, REPO), "V1 raw base inside repository")
    need(not _is_inside(REPO, V1_RAW_BASE), "V1 raw base contains repository")
    checks["raw_base_outside_repo"] = True
    return {"checks": checks, "details": details}


def ensure_raw_base(root: Path = V1_RAW_BASE) -> Path:
    root = Path(root)
    need(root.is_absolute() and root.resolve() == root, "raw base canonical")
    need(not _is_inside(root, REPO), "raw base inside repo")
    if not root.exists():
        os.mkdir(root, 0o700)
    st = os.lstat(root)
    need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
         st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
         "raw base must be private 0700 dir")
    return root


def ensure_attempts_dir(path: Path = V1_ATTEMPTS) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    st = os.lstat(path)
    need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
         st.st_uid == os.getuid(), "attempts dir unsafe")
    if stat.S_IMODE(st.st_mode) != 0o700:
        os.chmod(path, 0o700)
    return path


def next_attempt_number(attempts_dir: Path = V1_ATTEMPTS) -> int:
    ensure_attempts_dir(attempts_dir)
    consumed = set()
    for p in attempts_dir.iterdir():
        m = re.fullmatch(r"attempt-(\d+)\.json", p.name) or \
            re.fullmatch(r"attempt-(\d+)\.reserve\.json", p.name)
        if m:
            consumed.add(int(m.group(1)))
    if not consumed:
        return 1
    top = max(consumed)
    need(consumed == set(range(1, top + 1)), "non-contiguous V1 attempt numbers")
    need(top < MAX_ATTEMPTS, "maximum 3 V1 measured attempts reached")
    return top + 1


def _write_json_exclusive(path: Path, payload: dict):
    data = (json.dumps(payload, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode()
    _assert_sanitized_bytes(data, path.name)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise V1Error("refusing to overwrite " + path.name) from None
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    return path, sha256_bytes(data)


def _write_raw_file(path: Path, data: bytes, exclusive=True):
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if exclusive else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(path, 0o600)


def _raw_file_info(p: Path):
    if not p.is_file() or p.is_symlink():
        return None
    b = p.read_bytes()
    return {"name": p.name, "bytes": len(b), "sha256": sha256_bytes(b)}


# ---------- parse / validate ----------
def parse_v1_records(text: str):
    records = []
    malformed = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        idx = raw.find("ADR001V1_")
        if idx < 0:
            continue
        line = raw[idx:].strip()
        m = re.match(r"^(ADR001V1_[A-Z0-9_]+)(?:\s+(.*))?$", line)
        if not m:
            malformed.append(line[:120])
            continue
        rec = {"marker": m.group(1), "raw": line}
        rest = m.group(2) or ""
        for tok in re.findall(r"([A-Za-z0-9_]+)=([^\s]*)", rest):
            rec[tok[0]] = tok[1]
        records.append(rec)
    return {"records": records, "malformed": malformed}


def _int(v, name):
    try:
        return int(v)
    except Exception:
        raise V1Error("bad int field %s=%r" % (name, v))


def validate_v1(control_text: str, result: dict, manifest: dict,
                expected_session: str | None, memory_mb: int):
    checks = {}
    details = {}
    parsed = parse_v1_records(control_text)
    recs = parsed["records"]
    malformed = parsed["malformed"]

    def by(marker):
        return [r for r in recs if r["marker"] == marker]

    def one(marker):
        rs = by(marker)
        need(len(rs) == 1, "expected exactly one %s record, got %d" % (marker, len(rs)))
        return rs[0]

    def keyed(marker, keys):
        out = {}
        for r in by(marker):
            key = tuple(r.get(k) for k in keys)
            need(all(v is not None for v in key), "missing key in %s: %r" % (marker, key))
            need(key not in out, "duplicate/conflicting key %s: %r" % (marker, key))
            out[key] = r
        return out

    checks["no_malformed_v1_records"] = not malformed
    if malformed:
        details["malformed_count"] = len(malformed)
        details["malformed_prefixes"] = [sanitize_text(x[:40]) for x in malformed[:3]]

    # ---- init markers ----
    required_init = ["ADR001V1_INIT_BEGIN", "ADR001V1_INIT_SEED",
                     "ADR001V1_INIT_DEV", "ADR001V1_INIT_MOUNT",
                     "ADR001V1_INIT_RAM_MOUNTS", "ADR001V1_INIT_DEVNODES",
                     "ADR001V1_INIT_SWITCHROOT", "ADR001V1_INIT_FORK",
                     "ADR001V1_INIT_EXEC"]
    init_ok = not by("ADR001V1_INIT_ABORT") and not by("ADR001V1_INIT_WRITER_EXEC_FAIL")
    positions = []
    for mk in required_init:
        rs = by(mk)
        if len(rs) != 1:
            init_ok = False
        else:
            positions.append(max(i for i, r in enumerate(recs) if r is rs[0]))
    if positions != sorted(positions):
        init_ok = False
    try:
        seed = one("ADR001V1_INIT_SEED")
        dev = one("ADR001V1_INIT_DEV")
        im = one("ADR001V1_INIT_MOUNT")
        rm = one("ADR001V1_INIT_RAM_MOUNTS")
        dn = one("ADR001V1_INIT_DEVNODES")
        ex = one("ADR001V1_INIT_EXEC")
        fk = one("ADR001V1_INIT_FORK")
        if not (seed.get("add") == "1" and seed.get("crng") == "1" and
                0 <= _int(seed.get("ms"), "seed_ms") < 3000):
            init_ok = False
        if not (dev.get("vda") == "1" and _int(dev.get("major"), "maj") >= 0 and
                _int(dev.get("minor"), "min") >= 0):
            init_ok = False
        if not (im.get("dev") == "/dev/vda" and im.get("root") == "/newroot" and
                im.get("fstype") == "ext4" and im.get("opts") == "ro,nodev" and
                im.get("sysfs_ro") == "1"):
            init_ok = False
        if not (rm.get("data") == "64MiB" and rm.get("tmp") == "64MiB" and
                rm.get("dev") == "16MiB" and rm.get("tmp_mode") == "1777_choice"):
            init_ok = False
        if not (dn.get("count") == "5" and dn.get("ok") == "1"):
            init_ok = False
        if ex.get("path") != "/system/bin/init":
            init_ok = False
        wpid, opid = _int(fk.get("writer"), "writer"), _int(fk.get("observer"), "observer")
        if wpid <= 1 or opid <= 1 or wpid == opid:
            init_ok = False
        details["init"] = {"seed_ms": _int(seed.get("ms"), "seed_ms"),
                           "vda_major_minor": [_int(dev.get("major"), "m"),
                                               _int(dev.get("minor"), "n")],
                           "writer_pid": wpid, "observer_pid": opid}
    except Exception as exc:
        init_ok = False
        details["init_error"] = sanitize_text(str(exc))
    checks["init_duties_markers_order"] = bool(init_ok)

    # ---- observer identity/root ----
    root_ok = False
    try:
        ob = one("ADR001V1_OBS_BEGIN")
        rc = one("ADR001V1_ROOTCHECK")
        ob_end = one("ADR001V1_OBS_END")
        nonce = one("ADR001V1_NONCE").get("value", "")
        root_ok = (ob.get("pid") != "1" and ob.get("ppid") == "1" and
                   ob.get("uid") == "0" and rc.get("oldroot_sentinel_errno") == "2" and
                   rc.get("init_type") == "sym" and
                   re.fullmatch(r"[0-9a-f]{32}", nonce or "") is not None and
                   11500 <= _int(ob_end.get("ms"), "obs_ms") <= 13000)
        details["observer"] = {"pid": _int(ob.get("pid"), "obs_pid"),
                               "ppid": _int(ob.get("ppid"), "obs_ppid"),
                               "uid": _int(ob.get("uid"), "obs_uid"),
                               "nonce": nonce, "obs_end_ms": _int(ob_end.get("ms"), "end_ms"),
                               "oldroot_sentinel_errno": _int(rc.get("oldroot_sentinel_errno"), "err"),
                               "init_type": rc.get("init_type")}
    except Exception as exc:
        details["observer_error"] = sanitize_text(str(exc))
    checks["observer_identity_and_root_bounds"] = bool(root_ok)

    # ---- mounts (latest state per point; updates allowed) ----
    mounts = {}
    for r in by("ADR001V1_MOUNT"):
        need(r.get("point") is not None, "mount record missing point")
        mounts[(r["point"],)] = r
    details["mounts"] = {k[0]: {kk: v.get(kk) for kk in ("source", "fstype", "opts")}
                         for k, v in mounts.items()}
    mount_ok = False
    try:
        root = mounts[("/",)]
        opts = root.get("opts", "").split(",")
        root_ok = (root.get("source") == "/dev/vda" and root.get("fstype") == "ext4" and
                   "ro" in opts and "nodev" in opts and
                   "nosuid" not in opts and "noexec" not in opts)
        for pt in ("/data", "/tmp", "/dev"):
            r = mounts[(pt,)]
            o = r.get("opts", "").split(",")
            joined = ",".join(o)
            if r.get("fstype") != "tmpfs" or "size=" not in joined or "nosuid" not in o:
                root_ok = False
            if pt in ("/data", "/tmp") and "nodev" not in o:
                root_ok = False
            if pt == "/dev" and "noexec" not in o:
                root_ok = False
        mount_ok = root_ok
    except Exception as exc:
        details["mount_error"] = sanitize_text(str(exc))
    checks["root_ext4_ro_nodev_and_bounded_ram"] = bool(mount_ok)

    # ---- PID1 identity/lifecycle/fds ----
    procs = by("ADR001V1_PROC")
    proc_gones = by("ADR001V1_PROC_GONE")
    hbs = by("ADR001V1_HEARTBEAT")
    fds = by("ADR001V1_PID1_FDS")
    details["pid1"] = {}
    pid1_ok = False
    try:
        p1 = [r for r in procs if r.get("pid") == "1"]
        exact = [r for r in p1 if r.get("ppid") == "0" and
                 r.get("arg0") == "/system/bin/init" and
                 r.get("exe") == "/system/bin/init"]
        gone1 = [r for r in proc_gones if r.get("pid") == "1"]
        hb_alive = [h for h in hbs if h.get("pid1") == "1"]
        last_hb = hbs[-1] if hbs else {}
        fd_ok = bool(fds) and fds[-1].get("names") == "0,1,2"
        obs_end_ms = details.get("observer", {}).get("obs_end_ms", 0)
        alive_samples = _int(one("ADR001V1_OBS_END").get("pid1_alive_samples"), "p1s")
        pid1_ok = (len(exact) >= 1 and not gone1 and fd_ok and
                   len(hb_alive) >= 3 and last_hb.get("pid1") == "1" and
                   alive_samples >= 10 and
                   len(hbs) >= 3 and _int(hbs[-1].get("ms"), "hb_ms") >= obs_end_ms - 1500)
        details["pid1"] = {
            "proc_records": len(p1), "exact_init_exec_records": len(exact),
            "gone_records": len(gone1), "fds_last": fds[-1].get("names") if fds else None,
            "heartbeat_samples": len(hbs), "pid1_alive_heartbeats": len(hb_alive),
            "alive_samples": alive_samples,
            "last_hb_pid1": last_hb.get("pid1"),
            "arg0": exact[0].get("arg0") if exact else None,
            "exe": exact[0].get("exe") if exact else None,
            "comm": exact[0].get("comm") if exact else None,
            "rss_kb_first": _int(exact[0].get("rss_kb"), "rss") if exact else None,
        }
    except Exception as exc:
        details["pid1_error"] = sanitize_text(str(exc))
    checks["commercial_init_real_pid1_sustained"] = bool(pid1_ok)

    # ---- commercial init pre-init/init job order and forbidden errors ----
    job_events = [(m.group(1), "start") for m in re.finditer(
        r"boot job ([A-Za-z0-9_-]+) start\.", control_text)]
    # keep chronological rough list by scanning combined positions
    ev = []
    for m in re.finditer(r"boot job ([A-Za-z0-9_-]+) (start\.|finish diff )", control_text):
        ev.append((m.group(1), "start" if m.group(2).startswith("start") else "finish"))
    def find_ev(name, kind, after=-1):
        for i, (n, k) in enumerate(ev):
            if n == name and k == kind and i > after:
                return i
        return -1
    jobs_ok = False
    try:
        i_pf_start = find_ev("pre-init", "start")
        i_pf_finish = find_ev("pre-init", "finish", i_pf_start)
        i_init_start = find_ev("init", "start", i_pf_finish)
        i_init_finish = find_ev("init", "finish", i_init_start)
        jobs_ok = (i_pf_start >= 0 and i_pf_finish > i_pf_start and
                   i_init_start > i_pf_finish and i_init_finish > i_init_start)
        details["boot_jobs"] = {
            "events_count": len(ev),
            "pre_init_start": i_pf_start, "pre_init_finish": i_pf_finish,
            "init_start": i_init_start, "init_finish": i_init_finish,
            "unique_names": sorted({n for n, _ in ev}),
        }
    except Exception as exc:
        details["boot_jobs_error"] = sanitize_text(str(exc))
    checks["preinit_finish_then_init_start_finish"] = bool(jobs_ok)

    low = control_text.lower()
    bad_counts = {}
    for label, pat in (
            ("kernel_panic", "kernel panic"), ("kill_init", "attempted to kill init"),
            ("not_syncing", "not syncing"), ("sigsegv", "sigsegv"),
            ("signal_11", "signal 11"), ("execreboot", "execreboot"),
            ("exitcode_0xb", "exitcode=0x0000000b")):
        bad_counts[label] = low.count(pat)
    log_counts = {}
    for label, pat in (
            ("service_starting", "servicestart starting:"),
            ("service_started", "servicestart started info"),
            ("service_exec", "serviceexec"),
            ("load_policy", "load_policy"),
            ("enforcing", "enforcing=1"),
            ("avc", "avc:  denied"),
            ("reboot", "reboot: restarting")):
        log_counts[label] = low.count(pat)
    details["raw_log_counts"] = {"bad": bad_counts, "commercial": log_counts}
    checks["zero_panic_sigsegv_abnormal_execreboot"] = all(v == 0 for v in bad_counts.values())

    # ---- SELinux enforcing positive evidence ----
    sel = by("ADR001V1_SELINUX")
    ctxs = by("ADR001V1_CTX")
    trans = by("ADR001V1_CTX_TRANSITION")
    sel_ok = False
    try:
        enforce1 = [s for s in sel if s.get("enforce") == "1"]
        pol_ok = [s for s in sel if _int(s.get("policy_bytes"), "pb") > 0]
        pv = [s for s in sel if s.get("policyvers") not in (None, "absent")]
        ctx_ok = [c for c in ctxs if c.get("pid1") not in (None, "none", "")]
        tr_ok = [t for t in trans if t.get("ok") == "1" and t.get("match") == "1"]
        sel_ok = (len(enforce1) >= 1 and sel and sel[-1].get("enforce") == "1" and
                  len(pol_ok) >= 1 and len(pv) >= 1 and len(ctx_ok) >= 1 and
                  len(tr_ok) >= 1)
        details["selinux"] = {
            "enforce_records": len(enforce1), "last_enforce": sel[-1].get("enforce") if sel else None,
            "policy_bytes_max": max([_int(s.get("policy_bytes"), "pb") for s in sel], default=0),
            "policyvers": sorted({s.get("policyvers") for s in sel}),
            "ctx_records": len(ctxs),
            "ctx_pid1_hash": ctx_ok[-1].get("pid1") if ctx_ok else None,
            "ctx_self_hash": ctx_ok[-1].get("self") if ctx_ok else None,
            "ctx_transition_ok": [t for t in tr if t.get("ok") == "1"][-1].get("ok") if tr else None,
            "ctx_transition_match": [t for t in tr if t.get("ok") == "1"][-1].get("match") if tr else None,
            "ctx_transition_errno": trans[-1].get("errno") if trans else None,
        }
    except Exception as exc:
        details["selinux_error"] = sanitize_text(str(exc))
    checks["selinux_policy_loaded_actual_enforcing"] = bool(sel_ok)

    # ---- target processes, sockets, nodes, hilog ----
    def proc_targets(base):
        p = [r for r in procs if (r.get("arg0", "").endswith("/" + base) or
                                  r.get("arg0") == base or
                                  r.get("exe", "").endswith("/" + base))
             and r.get("pid") != "1"]
        gone = [r for r in proc_gones if (r.get("arg0", "").endswith("/" + base) or
                                          r.get("exe", "").endswith("/" + base))
                and r.get("pid") != "1"]
        hb_field = {"watchdog_service": "watchdog_pid", "ueventd": "ueventd_pid",
                    "hilogd": "hilogd_pid"}.get(base, base + "_pid")
        alive_hbs = [h for h in hbs if _int(h.get(hb_field, "0"), hb_field) > 0]
        pids = {h.get(hb_field) for h in alive_hbs}
        sustained = False
        if p and not gone and len(alive_hbs) >= 3 and len(pids) == 1:
            first = _int(p[0].get("ms"), "ms")
            last = _int(alive_hbs[-1].get("ms"), "ms")
            sustained = last - first >= 800
        return {"proc_records": len(p), "gone_records": len(gone),
                "alive_heartbeats": len(alive_hbs), "pids": sorted(x for x in pids if x),
                "sustained": sustained,
                "ppid": p[0].get("ppid") if p else None,
                "uid": _int(p[0].get("uid"), "uid") if p else None,
                "rss_kb_first": _int(p[0].get("rss_kb"), "rss") if p else None,
                "rss_kb_last": _int(alive_hbs[-1].get(hb_field.replace("_pid", "_rss"), "-1"), "rss")
                if alive_hbs else None,
                "first_ms": _int(p[0].get("ms"), "ms") if p else None}
    wt = proc_targets("watchdog_service")
    ue = proc_targets("ueventd")
    hl = proc_targets("hilogd")
    details["services"] = {"watchdog_service": wt, "ueventd": ue, "hilogd": hl}
    checks["tier0_watchdog_service_real_process_sustained"] = bool(
        wt["proc_records"] >= 1 and wt["sustained"] and wt["ppid"] == "1")
    checks["tier1_ueventd_real_process_sustained"] = bool(
        ue["proc_records"] >= 1 and ue["sustained"] and ue["ppid"] == "1")

    nodes = {}
    node_event_counts = {}
    for r in by("ADR001V1_NODE"):
        need(r.get("path") is not None, "node record missing path")
        nodes[(r["path"],)] = r
        node_event_counts[r["path"]] = node_event_counts.get(r["path"], 0) + 1
    node_summary = {}
    for (p,), r in nodes.items():
        node_summary[p] = {k: r.get(k) for k in
                           ("exists", "type", "mode", "uid", "gid", "major", "minor",
                            "size", "errno", "ms")}
        node_summary[p]["event_count"] = node_event_counts[p]
    details["nodes"] = node_summary
    sockdirs = by("ADR001V1_SOCKDIR")
    unixproc = by("ADR001V1_UNIXPROC")
    details["sockets"] = {
        "sockdir_last": sockdirs[-1].get("names") if sockdirs else None,
        "sockdir_count": _int(sockdirs[-1].get("count"), "sc") if sockdirs else None,
        "unixproc_paths": sorted({r.get("path") for r in unixproc if r.get("path")}),
    }
    any_sock = bool((sockdirs and sockdirs[-1].get("names") not in (None, "-", "")) or
                    len(unixproc) >= 1)
    hilog_nodes_ok = True
    for p, exp in HILOG_EXPECTED.items():
        r = node_summary.get(p)
        if not r or r.get("exists") != "1" or r.get("type") != "sock" or \
           r.get("mode") != exp["mode"] or r.get("uid") != str(exp["uid"]) or \
           r.get("gid") != str(exp["gid"]):
            hilog_nodes_ok = False
    checks["tier1_unix_socket_observed"] = any_sock
    checks["tier1b_hilogd_4_unix_sockets_perm_owner"] = bool(
        hilog_nodes_ok and hl["proc_records"] >= 1 and hl["sustained"] and hl["ppid"] == "1")

    # node access cross-UID
    access = by("ADR001V1_NODEACCESS")
    access_map = {}
    for r in access:
        key = "%s@uid%s" % (r.get("path"), r.get("uid"))
        access_map[key] = {kk: r.get(kk) for kk in
                           ("opened", "errno", "binder_ioctl_rc", "binder_version", "ms")}
    details["node_access"] = access_map
    def opened(path, uid):
        r = access_map.get("%s@uid%s" % (path, uid))
        return bool(r and r.get("opened") == "1")
    binder_n = node_summary.get("/dev/binder", {})
    at_n = node_summary.get("/dev/access_token_id", {})
    # statx/getattr on dev_binder_file/dev_at_file may itself be denied by policy;
    # real open/ioctl across UIDs is the authoritative natural-handling evidence.
    _ = (binder_n, at_n)
    binder_ok = (opened("/dev/binder", 0) and opened("/dev/binder", 2000) and
                 (access_map.get("/dev/binder@uid0", {}).get("binder_ioctl_rc") == "0" or
                  access_map.get("/dev/binder@uid2000", {}).get("binder_ioctl_rc") == "0"))
    at_ok = (opened("/dev/access_token_id", 0) and opened("/dev/access_token_id", 2000))
    checks["tier1_dev_binder_natural_and_cross_uid"] = bool(binder_ok)
    checks["tier1_dev_access_token_id_natural_and_cross_uid"] = bool(at_ok)

    # hilog client/writer/CLI end-to-end
    client_ctx = by("ADR001V1_CLIENT_CTX")
    client_drop = by("ADR001V1_CLIENT_DROP")
    client_done = by("ADR001V1_CLIENT_DONE")
    hilog_go = by("ADR001V1_HILOG_GO")
    hilog_done = by("ADR001V1_HILOG_DONE")
    hilog_skip = by("ADR001V1_HILOG_SKIP")
    clis = by("ADR001V1_HILOGCLI")
    cli_summary = [{k: r.get(k) for k in ("client", "uid", "rc", "bytes", "lines",
                                          "nonce_found", "eof", "ms")} for r in clis]
    details["hilog"] = {
        "client_ctx": client_ctx[0] if client_ctx else None,
        "client_drop": client_drop[0] if client_drop else None,
        "client_done": client_done[0] if client_done else None,
        "hilog_go": hilog_go[0].get("ms") if hilog_go else None,
        "hilog_done": hilog_done[0].get("got") if hilog_done else None,
        "hilog_skip": bool(hilog_skip),
        "cli": cli_summary,
    }
    # remove redundant 'raw' strings from nested copies
    for k in ("client_ctx", "client_drop", "client_done"):
        if details["hilog"].get(k):
            details["hilog"][k] = {kk: vv for kk, vv in details["hilog"][k].items()
                                   if kk not in ("raw", "marker")}
    nonce_val = details.get("observer", {}).get("nonce", "")
    hl_ok = False
    try:
        cc = client_ctx[0] if client_ctx else {}
        cd = client_drop[0] if client_drop else {}
        ce = client_done[0] if client_done else {}
        found_nonwriter = [c for c in clis if c.get("uid") != "2000" and
                           c.get("nonce_found") == "1"]
        found_any = [c for c in clis if c.get("nonce_found") == "1"]
        hl_ok = (cc.get("ok") == "1" and cc.get("match") == "1" and
                 cd.get("setuid_rc") == "0" and cd.get("uid") == "2000" and
                 ce.get("rc") == "0" and ce.get("ctx_ok") == "1" and
                 len(hilog_go) == 1 and len(hilog_done) == 1 and
                 hilog_done[0].get("got") == "1" and not hilog_skip and
                 len(found_any) >= 1 and len(found_nonwriter) >= 1 and
                 all(c.get("nonce_found") in ("0", "1") for c in clis))
        details["hilog"]["nonce"] = nonce_val
        details["hilog"]["found_any"] = len(found_any)
        details["hilog"]["found_nonwriter"] = len(found_nonwriter)
    except Exception as exc:
        details["hilog_error"] = sanitize_text(str(exc))
    checks["tier1b_hilog_real_write_and_one_shot_read_cross_uid"] = bool(hl_ok)

    # ---- memory timing ----
    mems = by("ADR001V1_MEM")
    mem_ok = False
    try:
        total = _int(mems[0].get("total_kb"), "mt") if mems else 0
        avail_vals = [_int(m.get("avail_kb"), "av") for m in mems if m.get("avail_kb") is not None]
        rss_vals = [_int(h.get("pid1_rss"), "pr") for h in hbs if (h.get("pid1_rss") or "-1") != "-1"]
        mem_ok = (len(mems) >= 5 and total >= int(memory_mb * 1024 * 0.5) and
                  total <= int(memory_mb * 1024 * 1.02) and
                  len(avail_vals) >= 5 and all(0 < a <= total for a in avail_vals) and
                  rss_vals and all(0 < r < 131072 for r in rss_vals))
        details["memory"] = {
            "samples": len(mems), "total_kb": total,
            "avail_kb_min": min(avail_vals) if avail_vals else None,
            "avail_kb_max": max(avail_vals) if avail_vals else None,
            "avail_kb_first": avail_vals[0] if avail_vals else None,
            "avail_kb_last": avail_vals[-1] if avail_vals else None,
            "pid1_rss_min": min(rss_vals) if rss_vals else None,
            "pid1_rss_max": max(rss_vals) if rss_vals else None,
        }
    except Exception as exc:
        details["memory_error"] = sanitize_text(str(exc))
    checks["memory_and_rss_timing_recorded"] = bool(mem_ok)

    # ---- runner result strict ----
    res_ok = False
    try:
        need(isinstance(result, dict), "runner result not object")
        res_ok = (result.get("task") == "ADR001" and result.get("started") is True and
                  result.get("stop_clean") is True and result.get("guest_stop") is True and
                  result.get("timed_out") is False and
                  result.get("storage_devices") == 1 and result.get("disk_readonly") is True and
                  result.get("disk_unchanged") is True and
                  result.get("disk_sha256_before") == COMM_SHA and
                  result.get("disk_sha256_after") == COMM_SHA and
                  result.get("initrd_sha256") == manifest["initramfs"]["sha256"] and
                  result.get("initrd_bytes") == manifest["initramfs"]["bytes"] and
                  result.get("kernel_sha256") == runner.KERNEL_SHA and
                  result.get("config_sha256") == runner.CONFIG_SHA and
                  result.get("cpu") == 2 and result.get("memory_mb") == memory_mb)
        if expected_session is not None:
            need(re.fullmatch(r"[0-9a-f]{16}", expected_session) is not None, "session format")
            res_ok = res_ok and result.get("session") == expected_session
        details["runner"] = {k: result.get(k) for k in
                             ("session", "elapsed_ms", "deadline_ms", "timed_out",
                              "stop_clean", "guest_stop", "cpu", "memory_mb",
                              "storage_devices", "disk_readonly", "disk_unchanged",
                              "disk_sha256_before", "disk_sha256_after",
                              "initrd_sha256", "initrd_bytes")}
    except Exception as exc:
        details["runner_error"] = sanitize_text(str(exc))
    checks["runner_result_and_disk_unchanged"] = bool(res_ok)

    # seed leak check
    checks["no_seed_leak_in_serial"] = "hoa.seed=" not in control_text

    failed = [k for k, v in checks.items() if not v]
    return {"checks": checks, "details": details,
            "passed": len(failed) == 0, "failed_checks": failed,
            "records_total": len(recs)}


# ---------- attempt ----------
def _launch_real(session: str, raw_dir: Path, memory_mb: int, manifest: dict):
    runner_bin = V1_BUILD / "runner"
    st = os.lstat(runner_bin)
    need(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
         st.st_uid == os.getuid() and st.st_nlink == 1, "V1 runner file unsafe")
    need(sha256_file(runner_bin) == RUNNER_PIN, "V1 built runner pin mismatch")
    signed = raw_dir / "runner.signed"
    need(not signed.exists(), "signed copy collision")
    sign = runner.sign_runner_copy(runner_bin, signed)
    argv = [str(signed), session, str(runner.KERNEL), str(runner.KCONFIG),
            str(V1_ART / "initramfs.cpio"), str(COMM_DISK), str(raw_dir),
            str(memory_mb)]
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TMPDIR": str(raw_dir)}
    rc = -1
    timed_out = False
    stdout = stderr = ""
    try:
        try:
            p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, timeout=35, env=env, cwd=str(raw_dir))
            rc, stdout, stderr = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = 124
            if isinstance(exc.stdout, str):
                stdout = exc.stdout
            else:
                stdout = (exc.stdout or b"").decode(errors="replace")
            if isinstance(exc.stderr, str):
                stderr = exc.stderr
            else:
                stderr = (exc.stderr or b"").decode(errors="replace")
    finally:
        if signed.exists():
            signed.unlink()
    need(not signed.exists(), "signed copy cleanup failed")
    return {"rc": rc, "stdout": stdout, "stderr": stderr,
            "timed_out": timed_out, "signing": sign,
            "signed_copy_removed": True}


def execute_attempt(reason: str, memory_mb: int = 1024,
                    attempts_dir: Path = V1_ATTEMPTS,
                    raw_base: Path = V1_RAW_BASE,
                    launcher=None, precheck: bool = True):
    need(isinstance(memory_mb, int) and 1024 <= memory_mb <= 2048,
         "V1 memory_mb must be 1024..2048")
    need(reason and isinstance(reason, str), "reason required")
    if precheck:
        assets = verify_assets()
        need(all(assets["checks"].values()), "V1 asset prechecks failed")
        manifest = json.loads((V1_ART / "manifest.json").read_text())
    else:
        assets = {"checks": {}, "details": {}}
        manifest = json.loads((V1_ART / "manifest.json").read_text())
    raw_base = ensure_raw_base(raw_base)
    ensure_attempts_dir(attempts_dir)
    n = next_attempt_number(attempts_dir)
    session = secrets.token_hex(8)
    raw_dir = raw_base / ("attempt-%d" % n)
    need(not raw_dir.exists() and not raw_dir.is_symlink(), "raw attempt dir exists")
    started = runner.utcnow()
    _, reserve_sha = _write_json_exclusive(
        attempts_dir / ("attempt-%d.reserve.json" % n),
        {"schema": "adr001-v1-reserve", "attempt": n, "reason": reason,
         "session": session, "memory_mb": memory_mb, "started_utc": started,
         "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
         "commercial_execution": True, "open_source_only": False,
         "closure": {"commercial_disk_sha256": COMM_SHA,
                     "commercial_disk_bytes": COMM_BYTES,
                     "pack_manifest_v2_sha256": MANIFEST_V2_SHA,
                     "initramfs_sha256": manifest["initramfs"]["sha256"],
                     "runner_sha256": RUNNER_PIN}})
    first_error = None
    launch = None
    result = None
    validation = None
    timed_out = False
    rc = -1
    parity = None
    signing = None
    signed_removed = False
    try:
        os.mkdir(raw_dir, 0o700)
    except FileExistsError:
        first_error = {"stage": "raw_dir_collision", "message": "raw attempt dir existed"}
    if first_error is None:
        try:
            if launcher is not None:
                launch = launcher(session, raw_dir, memory_mb)
            else:
                launch = _launch_real(session, raw_dir, memory_mb, manifest)
            rc = int(launch.get("rc", -1))
            timed_out = bool(launch.get("timed_out", False))
            signing = launch.get("signing")
            signed_removed = bool(launch.get("signed_copy_removed",
                                            not (raw_dir / "runner.signed").exists()))
        except Exception as exc:
            first_error = {"stage": "launch_exception", "message": sanitize_text(str(exc))}
            signed_removed = not (raw_dir / "runner.signed").exists()
    if launch is not None:
        for name, key in (("runner.stdout", "stdout"), ("runner.stderr", "stderr")):
            p = raw_dir / name
            if not p.exists():
                try:
                    _write_raw_file(p, str(launch.get(key, "")).encode())
                except Exception as exc:
                    if first_error is None:
                        first_error = {"stage": "stdout_store",
                                       "message": sanitize_text(str(exc))}
        if first_error is None:
            if timed_out:
                first_error = {"stage": "runner_timeout", "message": "runner timeout"}
            else:
                lines = [l for l in str(launch.get("stdout", "")).strip().splitlines()
                         if l.startswith("{")]
                if len(lines) != 1:
                    first_error = {"stage": "result_parse",
                                   "message": "runner result lines %d" % len(lines)}
                else:
                    try:
                        result = json.loads(lines[0])
                    except Exception as exc:
                        first_error = {"stage": "result_parse",
                                       "message": sanitize_text(str(exc))}
    cpath = raw_dir / ("control-%s.log" % session)
    ppath = raw_dir / ("payload-%s.log" % session)
    if first_error is None:
        if not cpath.is_file() or not ppath.is_file():
            first_error = {"stage": "raw_logs_missing",
                           "message": "control/payload serial logs missing"}
        else:
            try:
                control = cpath.read_text(encoding="utf-8", errors="replace")
                validation = validate_v1(control, result, manifest,
                                         expected_session=session,
                                         memory_mb=memory_mb)
                if not validation["passed"]:
                    first_error = {"stage": "validation",
                                   "check": validation["failed_checks"][0],
                                   "message": "failed checks: %s" %
                                              ",".join(validation["failed_checks"][:6])}
            except Exception as exc:
                first_error = {"stage": "validation",
                               "message": sanitize_text(str(exc))}
    raw_refs = {
        "dir_ref": "attempt-%d" % n,
        "raw_base_id": Path(raw_base).name,
        "control_log": _raw_file_info(cpath),
        "payload_log": _raw_file_info(ppath),
        "runner_stdout": _raw_file_info(raw_dir / "runner.stdout"),
        "runner_stderr": _raw_file_info(raw_dir / "runner.stderr"),
    }
    passed = (first_error is None and validation is not None and validation["passed"])
    payload = {
        "schema": "adr001-v1-attempt",
        "attempt": n,
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "commercial_execution": True,
        "open_source_only": False,
        "status": "PASSED_V1_CHECKS" if passed else "FAILED",
        "all_checks_passed": passed,
        "reason_for_attempt": reason,
        "started_utc": started,
        "finished_utc": runner.utcnow(),
        "reserve_sha256": reserve_sha,
        "session": session,
        "memory_mb": memory_mb,
        "return_code": rc,
        "timed_out": timed_out,
        "signed_copy_removed": signed_removed,
        "runner_signing": signing,
        "pre_run": assets,
        "result": result,
        "validation": validation,
        "first_error": first_error,
        "raw": raw_refs,
        "raw_logs_out_of_repo": True,
    }
    apath, asha = _write_json_exclusive(attempts_dir / ("attempt-%d.json" % n), payload)
    return {"attempt": n, "attempt_file": str(apath), "attempt_sha256": asha,
            "reserve_sha256": reserve_sha, "status": payload["status"],
            "all_checks_passed": passed, "session": session, "memory_mb": memory_mb,
            "first_error": first_error, "result": result, "validation": validation,
            "raw": raw_refs, "finished_utc": payload["finished_utc"]}


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    sub.add_parser("verify-build")
    pa = sub.add_parser("attempt")
    pa.add_argument("--reason", required=True)
    pa.add_argument("--memory-mb", type=int, default=1024)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "build":
            out = build_offline()
            print(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True))
        elif args.cmd == "verify-build":
            out = verify_assets()
            print(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True))
        else:
            out = execute_attempt(args.reason, args.memory_mb)
            print(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True))
            if not out["all_checks_passed"]:
                return 2
        return 0
    except (V1Error, guest.GuestError, pack.PackError, runner.RunnerError, OSError) as exc:
        print("ADR001V1_ERROR: %s" % sanitize_text(str(exc)), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
