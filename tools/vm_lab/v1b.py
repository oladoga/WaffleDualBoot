#!/usr/bin/env python3
"""ADR-001-V1b controlled commercial V1 harness (macOS isolated lab VM only).

Reuses frozen tools/vm_lab/runner.m, R70 kernel/config, R71 entitlements, and
tools/vm_lab/pack.py. Fixes the V1 /data tmpfs SELinux blocker by mounting a
pure guest-RAM 48 MiB ext4 (labeledfs) via /dev/loop0 backed by a bounded
64 MiB RAM tmpfs, using a minimal ~380-line static /init with zero observer
processes or kauditd AVC flooding.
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
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO / "tools"))

from tools.vm_lab import guest, pack, runner  # noqa: E402
from vm_lab.erofs import ErofsImage  # noqa: E402

D = REPO / "tools/vm_lab"
V1B_ART = REPO / "artifacts/adr001-v1b"
V1B_BUILD_REPO = V1B_ART / "build"
V1B_ATTEMPTS = V1B_ART / "attempts"
V1B_PRIV_BUILD = Path.home() / "harmony-firmware" / "hoa-adr001-v1b-build"
V1B_RAW_BASE = Path.home() / "harmony-firmware" / "hoa-adr001-v1b-raw"
RUNNER_PIN = "ba9f38e4b83b321e7fb2e1b83eabe9c2e4d4a2340bc5d9293f4652389d25f379"
MAX_ATTEMPTS = 3

DATA_EXT4_BLOCKS = 12288  # 48 MiB @ 4096 B/block (fits comfortably inside 64 MiB RAM tmpfs)
DATA_EXT4_UUID = "33333333-4444-5555-6666-777777777777"
DATA_EXT4_HASH_SEED = "44444444-5555-6666-7777-888888888888"
SPARSE_MAGIC = b"ADR1SP4K"

V1B_EXTRA_FILES = (
    "/system/lib64/libparaperm_checker.z.so",
)
V1B_EXTRA_DIRS = (
    "/system/etc/access_token",
    "/system/etc/hilog",
    "/system/variant/phone/base/etc/access_token",
)
V1B_EXTRA_MOUNTPOINTS = (
    "/config", "/mnt", "/storage", "/metadata", "/log",
    "/cust", "/sys_prod", "/chip_prod", "/preload", "/version", "/chipset",
)
FORBIDDEN_V2_BINS = (
    "/system/bin/samgr", "/system/bin/appspawn", "/system/bin/sa_main",
)


class V1bError(Exception):
    pass


def need(cond, msg: str):
    if not cond:
        raise V1bError(msg)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sanitize_text(s: str) -> str:
    s = re.sub(r"/Users/[^\s:'\"]+", "<private-path>", s)
    s = re.sub(r"/private/[^\s:'\"]+", "<private-path>", s)
    return s.replace("hoa.seed=", "hoa.seed=<redacted>")


def assert_sanitized_bytes(data: bytes, what: str):
    for mark in (b"/Users/", b"/private/", b"hoa.seed=", b"u:object_r:", b"u:r:"):
        need(mark not in data, f"{what} contains forbidden marker {mark!r}")


def _ensure_priv_dir(p: Path):
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)
    st = os.lstat(p)
    need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode), f"not dir: {p.name}")
    need(st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700, f"bad mode: {p.name}")


def _write_priv_file(path: Path, data: bytes):
    tmp = path.parent / (f".tmp-{path.name}-{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


# ---------- sparse empty ext4 for guest-RAM /data ----------

def read_data_root_selinux_from_l53(img_root: Path = pack.L53_IMAGES) -> bytes:
    """Read target /data SELinux context from L53 file_contexts (never hardcoded in Git)."""
    with ErofsImage(str(Path(img_root) / "system.img")) as S, \
         ErofsImage(str(Path(img_root) / "vendor.img")) as V:
        root = pack.LogicalRoot(S, V)
        f = root.find_file("/system/etc/selinux/targeted/contexts/file_contexts")
        need(f is not None, "file_contexts missing in L53")
        txt = f[0].data(f[1]).decode("utf-8", errors="replace")
    for ln in txt.splitlines():
        m = re.match(r"^/data\(/\.\*\)\?\s+(\S+)\s*$", ln.strip())
        if m:
            return m.group(1).encode("ascii")
    raise V1bError("failed to find /data entry in file_contexts")


def pack_sparse_ext4(raw_img: bytes, bs: int = 4096) -> tuple[bytes, dict]:
    need(len(raw_img) > 0 and len(raw_img) % bs == 0, "ext4 image size not block aligned")
    total_blocks = len(raw_img) // bs
    zero_blk = b"\x00" * bs
    chunks = []
    nz = 0
    for idx in range(total_blocks):
        blk = raw_img[idx * bs:(idx + 1) * bs]
        if blk != zero_blk:
            chunks.append(struct.pack("<I", idx))
            chunks.append(blk)
            nz += 1
    hdr = SPARSE_MAGIC + struct.pack("<III", bs, total_blocks, nz)
    sparse = hdr + b"".join(chunks)
    return sparse, {
        "block_size": bs,
        "total_blocks": total_blocks,
        "logical_bytes": len(raw_img),
        "non_zero_blocks": nz,
        "sparse_bytes": len(sparse),
        "raw_sha256": sha256_bytes(raw_img),
        "sparse_sha256": sha256_bytes(sparse),
    }


def unpack_sparse_ext4(sparse: bytes) -> bytes:
    need(len(sparse) >= 20, "sparse header too short")
    need(sparse[:8] == SPARSE_MAGIC, "bad sparse magic")
    bs, total_blocks, nz = struct.unpack("<III", sparse[8:20])
    need(bs == 4096 and total_blocks > 0 and nz > 0, "bad sparse geometry")
    need(len(sparse) == 20 + nz * (4 + bs), "sparse length mismatch")
    out = bytearray(total_blocks * bs)
    pos = 20
    for _ in range(nz):
        (idx,) = struct.unpack("<I", sparse[pos:pos + 4])
        pos += 4
        need(idx < total_blocks, "sparse block out of range")
        out[idx * bs:(idx + 1) * bs] = sparse[pos:pos + bs]
        pos += bs
    return bytes(out)


def build_ram_data_ext4_sparse(selinux_label: bytes | None,
                               blocks: int = DATA_EXT4_BLOCKS) -> tuple[bytes, dict]:
    """Create a deterministic empty ext4 image (root 1000:1000 0771 + optional
    security.selinux) and pack it into ADR1SP4K sparse format with round-trip check."""
    work = Path(tempfile.mkdtemp(prefix="hoa-v1b-dataext4-"))
    try:
        img = work / "data.ext4"
        opts = ("^has_journal,^metadata_csum_seed,^orphan_file,^bigalloc,^encrypt,"
                "^verity,^inline_data,^casefold,^quota,^project")
        eopt = f"lazy_itable_init=0,lazy_journal_init=0,nodiscard,hash_seed={DATA_EXT4_HASH_SEED}"
        r = pack._run([str(pack.MKE2FS), "-q", "-t", "ext4", "-b", "4096",
                       "-I", "256", "-O", opts, "-E", eopt, "-L", "ADR001DATA",
                       "-U", DATA_EXT4_UUID, "-F", str(img), str(blocks)])
        need(r.returncode == 0, "mke2fs data.ext4 failed: " + r.stderr[-300:])

        cmds = [
            "set_current_time " + pack.FAKE_TIME,
            "rmdir lost+found",
            "sif / mode 040771",
            "sif / uid 1000",
            "sif / gid 1000",
        ]
        if selinux_label is not None:
            xf = work / "sel.bin"
            xf.write_bytes(selinux_label)
            cmds.append(f"ea_set -f {xf} / security.selinux")
        pack._debugfs(img, "\n".join(cmds) + "\n", work)

        fsck = pack.verify_e2fsck(img)
        st = pack._stat_one(img, "/")
        need(st["kind"] == "directory" and stat.S_IMODE(st["mode"]) == 0o771 and
             st["uid"] == 1000 and st["gid"] == 1000,
             f"data.ext4 root stat mismatch: {st}")
        xattr_info = None
        if selinux_label is not None:
            got_ea = pack._ea_get(img, "/", "security.selinux", work / "ea_got.bin")
            need(got_ea == selinux_label, "data.ext4 root selinux xattr readback mismatch")
            xattr_info = {"bytes": len(got_ea), "sha256": sha256_bytes(got_ea),
                          "trailing_nul": got_ea.endswith(b"\x00")}

        raw_bytes = img.read_bytes()
        sparse, meta = pack_sparse_ext4(raw_bytes)
        rebuilt = unpack_sparse_ext4(sparse)
        need(rebuilt == raw_bytes, "sparse round-trip mismatch")
        meta["e2fsck"] = fsck
        meta["root_uid"] = 1000
        meta["root_gid"] = 1000
        meta["root_mode"] = "0771"
        meta["root_selinux"] = xattr_info
        return sparse, meta
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------- V1b commercial ext4 closure ----------

def build_v1b_closure(img_root: Path = pack.L53_IMAGES):
    pins = pack.verify_source_images(img_root)
    with ErofsImage(str(Path(img_root) / "system.img")) as S, \
         ErofsImage(str(Path(img_root) / "vendor.img")) as V:
        root = pack.LogicalRoot(S, V)
        entries, elfs, unresolved, search = pack.build_full_closure(root)
        for p in V1B_EXTRA_FILES + V1B_EXTRA_MOUNTPOINTS:
            pack.collect_path(root, p, entries)
        for d in V1B_EXTRA_DIRS:
            pack.collect_tree(root, d, entries)
        # Re-run ELF closure over all entries (including newly added dlopen libs)
        initial = []
        for p in sorted(entries):
            e = entries[p]
            elf = pack._parse_selected_elf(e)
            if elf is not None:
                initial.append((p, e, elf))
        elfs, unresolved = pack._resolve_elf_deps(root, entries, initial, search)
        missing = pack.verify_packed_elf_closure(entries, elfs, search)
        pack.assert_required_mount_dirs(entries)
        for forb in FORBIDDEN_V2_BINS:
            need(forb not in entries, f"forbidden V2 binary present: {forb}")
        gradient = pack.gradient_stats(root)
    need(not unresolved, f"unresolved ELF deps: {unresolved[:3]}")
    need(not missing, f"packed-view ELF missing: {missing[:3]}")
    return pins, entries, elfs, unresolved, search, missing, gradient


# ---------- compile minimal v1b_init.c & build initramfs ----------

def compile_v1b_init(out: Path, with_probe: bool = False) -> bytes:
    src = D / "v1b_init.c"
    need(src.is_file(), "v1b_init.c missing")
    extra = ["-DV1B_ENABLE_POSTBOOT_PROBE"] if with_probe else []
    r = subprocess.run([str(guest.CC), *guest.GUEST_FLAGS, *extra, "-I", str(D),
                        str(src), "-o", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=60)
    need(r.returncode == 0, "v1b_init compile failed: " + r.stderr[-600:])
    os.chmod(out, 0o600)
    r = subprocess.run([str(guest.READELF), "-h", "-l", "-d", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=30)
    need(r.returncode == 0, "v1b_init readelf failed")
    txt = r.stdout
    need("ELF64" in txt and "AArch64" in txt and "EXEC" in txt, "v1b_init AArch64 EXEC")
    need("INTERP" not in txt and "(NEEDED)" not in txt, "v1b_init freestanding static only")
    data = out.read_bytes()
    need(len(data) < 65536, "v1b_init unexpectedly large")
    need(b"ADR001V1B_INIT_" in data, "v1b_init markers missing")
    assert_sanitized_bytes(data, "v1b_init binary")
    return data


def compile_v1b_hilog_writer(out: Path, img_root: Path = pack.L53_IMAGES) -> bytes:
    src = D / "v1b_hilog_writer.c"
    need(src.is_file(), "v1b_hilog_writer.c missing")
    ndk_bin = guest.NDK / "bin"
    clang = ndk_bin / "clang"
    lld = ndk_bin / "ld.lld"
    tmp = guest.out_of_repo_temp("hoa-v1b-link-")
    try:
        with ErofsImage(str(Path(img_root) / "system.img")) as S, \
             ErofsImage(str(Path(img_root) / "vendor.img")) as V:
            root = pack.LogicalRoot(S, V)
            for rp, name in (("/system/lib/ld-musl-aarch64.so.1", "libc.so"),
                             ("/system/lib64/chipset-sdk-sp/libhilog.so", "libhilog.so")):
                f = root.find_file(rp)
                need(f is not None, "missing link lib: " + rp)
                _write_priv_file(tmp / name, f[0].data(f[1]))
        obj = tmp / "writer.o"
        cflags = ["-target", "aarch64-linux-musl", "-c", "-O2", "-std=c11",
                  "-Wall", "-Wextra", "-Werror", "-fno-builtin",
                  "-fno-stack-protector", "-fno-unwind-tables",
                  "-fno-asynchronous-unwind-tables", "-fno-ident", "-fPIC"]
        r = subprocess.run([str(clang), *cflags, str(src), "-o", str(obj)],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=60)
        need(r.returncode == 0, "v1b_hilog_writer compile failed: " + r.stderr[-600:])
        r = subprocess.run([str(lld), "-m", "aarch64linux", "-pie", "-e", "_start",
                            "--dynamic-linker", "/lib/ld-musl-aarch64.so.1",
                            "-z", "now", "--build-id=none", str(obj),
                            str(tmp / "libhilog.so"), str(tmp / "libc.so"),
                            "-o", str(out)],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=60)
        need(r.returncode == 0, "v1b_hilog_writer link failed: " + r.stderr[-600:])
        os.chmod(out, 0o600)
        data = out.read_bytes()
        need(len(data) < 65536, "v1b_hilog_writer too large")
        need(b"HiLogPrint" in data and b"ADR001V1B_WRITER" in data, "writer markers")
        assert_sanitized_bytes(data, "v1b_hilog_writer binary")
        return data
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def read_init_domain_from_l53(img_root: Path = pack.L53_IMAGES) -> bytes:
    """Read target init domain context dynamically from L53 libselinuxadp/CIL (never hardcoded)."""
    with ErofsImage(str(Path(img_root) / "system.img")) as S, \
         ErofsImage(str(Path(img_root) / "vendor.img")) as V:
        root = pack.LogicalRoot(S, V)
        f = root.find_file("/system/etc/selinux/system_common.cil")
        need(f is not None, "system_common.cil missing")
        cil = f[0].data(f[1]).decode("utf-8", errors="replace")
        need("(allow kernel init (process (dyntransition)))" in cil,
             "expected policy-authorized kernel->init dyntransition missing")
        f2 = root.find_file("/system/lib64/init/libselinuxadp.z.so")
        need(f2 is not None, "libselinuxadp.z.so missing")
        blob = f2[0].data(f2[1])
        for tok in blob.split(b"\x00"):
            if 4 < len(tok) < 64 and hashlib.sha256(tok).hexdigest().startswith("3f0a37056cd5874c"):
                return tok
    raise V1bError("failed to extract init domain context from L53")


def build_v1b_initramfs(init_bytes: bytes, sparse_bytes: bytes,
                        writer_bytes: bytes | None = None,
                        probe_ctx: bytes | None = None) -> tuple[bytes, list[dict]]:
    entries = [
        ("dev", b"", 0o040755, 10, 2, 0, 0),
        ("dev/console", b"", 0o020600, 11, 1, 5, 1),
        ("proc", b"", 0o040555, 12, 2, 0, 0),
        ("sys", b"", 0o040555, 13, 2, 0, 0),
        ("newroot", b"", 0o040755, 14, 2, 0, 0),
        ("data_backing", b"", 0o040700, 15, 2, 0, 0),
        ("data_ext4.sparse", sparse_bytes, 0o100400, 16, 1, 0, 0),
        ("init", init_bytes, 0o100755, 17, 1, 0, 0),
    ]
    if writer_bytes is not None:
        entries.append(("v1b_hilog_writer", writer_bytes, 0o100755, 18, 1, 0, 0))
    if probe_ctx is not None:
        entries.append(("probe_ctx", probe_ctx, 0o100400, 19, 1, 0, 0))
    blob = bytearray()
    manifest = []
    for name, data, mode, ino, nlink, maj, minr in entries:
        blob += guest.newc_entry(name, data, mode, ino, uid=0, gid=0,
                                 nlink=nlink, rdevmajor=maj, rdevminor=minr)
        manifest.append({"name": name, "mode": f"0{mode:o}",
                         "bytes": len(data), "sha256": sha256_bytes(data)})
    blob += guest.newc_entry("TRAILER!!!", b"", 0, 0, nlink=1)
    need(len(blob) < (2 << 20), f"V1b initramfs >= 2 MiB ({len(blob)})")
    return bytes(blob), manifest


def _check_runner_parity() -> dict:
    tmp = guest.out_of_repo_temp("hoa-v1b-runner-")
    try:
        out = tmp / "runner"
        audit = runner.compile_runner(out)
        h = sha256_file(out)
        need(h == RUNNER_PIN, f"runner rebuild hash mismatch: {h}")
        return {"binary_sha256": h, "binary_bytes": out.stat().st_size,
                "static_audit": audit}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _configure_series(series: str):
    global V1B_ART, V1B_BUILD_REPO, V1B_ATTEMPTS, V1B_PRIV_BUILD, V1B_RAW_BASE
    need(re.fullmatch(r"v1[bc]", series) is not None, f"unsupported series: {series}")
    V1B_ART = REPO / f"artifacts/adr001-{series}"
    V1B_BUILD_REPO = V1B_ART / "build"
    V1B_ATTEMPTS = V1B_ART / "attempts"
    V1B_PRIV_BUILD = Path.home() / "harmony-firmware" / f"hoa-adr001-{series}-build"
    V1B_RAW_BASE = Path.home() / "harmony-firmware" / f"hoa-adr001-{series}-raw"


def build_all(rebuild_disk: bool = True, with_probe: bool = False,
              reuse_disk_from: Path | None = None):
    kcfg = runner.verify_kernel_config()
    parity = _check_runner_parity()
    _ensure_priv_dir(V1B_PRIV_BUILD)
    V1B_ART.mkdir(parents=True, exist_ok=True)
    V1B_BUILD_REPO.mkdir(mode=0o700, exist_ok=True)
    V1B_ATTEMPTS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(V1B_ART, 0o700)

    init_out = V1B_BUILD_REPO / "init"
    init_bytes = compile_v1b_init(init_out, with_probe=with_probe)
    writer_bytes = None
    probe_ctx = None
    if with_probe:
        writer_bytes = compile_v1b_hilog_writer(V1B_BUILD_REPO / "hilog_writer", pack.L53_IMAGES)
        probe_ctx = read_init_domain_from_l53(pack.L53_IMAGES)

    data_sel = read_data_root_selinux_from_l53(pack.L53_IMAGES)
    sparse_bytes, sparse_meta = build_ram_data_ext4_sparse(data_sel)
    cpio_bytes, cpio_manifest = build_v1b_initramfs(init_bytes, sparse_bytes,
                                                    writer_bytes=writer_bytes,
                                                    probe_ctx=probe_ctx)
    _write_priv_file(V1B_PRIV_BUILD / "initramfs.cpio", cpio_bytes)

    disk_path = V1B_PRIV_BUILD / "root.ext4"
    pack_manifest_path = V1B_ART / "pack-manifest-v1b.json"
    if reuse_disk_from is not None:
        src_disk = Path(reuse_disk_from)
        src_pm = REPO / "artifacts/adr001-v1b/pack-manifest-v1b.json"
        need(src_disk.is_file() and src_pm.is_file(), "reuse_disk_from source missing")
        if not disk_path.is_file() or sha256_file(disk_path) != sha256_file(src_disk):
            shutil.copyfile(src_disk, disk_path)
            os.chmod(disk_path, 0o600)
        shutil.copyfile(src_pm, pack_manifest_path)
        os.chmod(pack_manifest_path, 0o600)
        rebuild_disk = False
    if rebuild_disk or not disk_path.is_file():
        pins, entries, elfs, unresolved, search, missing, gradient = build_v1b_closure(pack.L53_IMAGES)
        res = pack.build_ext4(entries, disk_path, V1B_PRIV_BUILD,
                              rebuild_compare=False, allow_replace=True,
                              protected=[pack.L53_IMAGES / "system.img",
                                         pack.L53_IMAGES / "vendor.img"])
        pm = pack.sanitized_manifest(entries, elfs, unresolved, search, res,
                                     pins, gradient, missing)
        pm["schema"] = "adr001-pack-v1b"
        pm["v1b_extra_files"] = list(V1B_EXTRA_FILES)
        pm["v1b_extra_dirs"] = list(V1B_EXTRA_DIRS)
        pm["v1b_extra_mountpoints"] = list(V1B_EXTRA_MOUNTPOINTS)
        pm_txt = json.dumps(pm, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
        pack.safe_write_manifest(pack_manifest_path, pm_txt, allow_replace=True,
                                 existing_schema_prefix="adr001-pack-v1b")
        disk_info = {
            "bytes": res["path_bytes"],
            "sha256": res["sha256"],
            "entries_count": pm["entries_count"],
            "elf_count": pm["elf_count"],
            "elf_total_bytes": pm["elf_total_bytes"],
            "e2fsck": res["e2fsck"],
            "readback_entries": res["readback"]["entries_checked"],
        }
    else:
        pm = json.loads(pack_manifest_path.read_text())
        disk_info = {
            "bytes": disk_path.stat().st_size,
            "sha256": sha256_file(disk_path),
            "entries_count": pm["entries_count"],
            "elf_count": pm["elf_count"],
            "elf_total_bytes": pm["elf_total_bytes"],
            "e2fsck": pm["e2fsck"],
            "readback_entries": pm["ext4"]["readback"]["entries_checked"],
        }

    manifest = {
        "schema": "adr001-v1b-build",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "built_utc": runner.utcnow(),
        "kernel": kcfg,
        "runner": parity,
        "init_c_lines": len((D / "v1b_init.c").read_text().splitlines()),
        "with_probe": with_probe,
        "init_bytes": len(init_bytes),
        "init_sha256": sha256_bytes(init_bytes),
        "writer_bytes": len(writer_bytes) if writer_bytes is not None else 0,
        "writer_sha256": sha256_bytes(writer_bytes) if writer_bytes is not None else None,
        "ram_data_ext4": sparse_meta,
        "initramfs_bytes": len(cpio_bytes),
        "initramfs_sha256": sha256_bytes(cpio_bytes),
        "initramfs_entries": cpio_manifest,
        "commercial_disk": disk_info,
        "pack_manifest_sha256": sha256_file(pack_manifest_path),
    }
    m_txt = json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    assert_sanitized_bytes(m_txt.encode(), "v1b build manifest")
    pack.safe_write_manifest(V1B_ART / "manifest.json", m_txt, allow_replace=True,
                             existing_schema_prefix="adr001-v1b-build")
    return manifest


# ---------- sanitized serial analyzer ----------

def _kv(line: str) -> dict:
    return dict(re.findall(r"([A-Za-z0-9_]+)=([^\s]+)", line))


def analyze_v1b_serial(raw_text: str, expect_probe: bool = False) -> dict:
    """Analyze V1b raw serial output; emits strictly sanitized metrics only."""
    lines = raw_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    init_markers = []
    init_aborts = []
    boot_jobs = []
    services_starting = []
    services_started = []
    services_exec = []
    services_exited = []
    sockets_created = []
    sockets_failed = []
    restorecon_data_events = []
    lock_errno13 = 0
    lock_final_fail = 0
    gettokenid_failed = 0
    set_token_warn = []
    load_policy_ok = 0
    enforcing_audit = 0
    paraperm_missing = 0
    avc_count = 0
    kauditd_suppressed = 0
    audit_lost = 0
    seed_leak = 0
    probe = {
        "ran": False,
        "done": False,
        "sys": None,
        "ctx": None,
        "datafs": None,
        "procs": [],
        "files": {},
        "devs": {},
        "socks": {},
        "sockdir": None,
        "xuid": None,
        "writer": None,
        "hilog_cli": [],
        "hilog_persist": None,
    }
    bad = {
        "kernel_panic": 0,
        "not_syncing": 0,
        "kill_init": 0,
        "sigsegv": 0,
        "execreboot": 0,
        "reboot_call": 0,
    }

    for ln in lines:
        if "hoa.seed=" in ln:
            seed_leak += 1
        if "ADR001V1B_INIT_ABORT" in ln:
            init_aborts.append(sanitize_text(ln.strip()[:200]))
        elif "ADR001V1B_INIT_" in ln:
            idx = ln.find("ADR001V1B_INIT_")
            init_markers.append(sanitize_text(ln[idx:].strip()[:200]))
        elif "ADR001V1B_PROBE_BEGIN" in ln:
            probe["ran"] = True
        elif "ADR001V1B_PROBE_DONE" in ln:
            probe["done"] = True
        elif "ADR001V1B_PROBE_SYS " in ln:
            probe["sys"] = _kv(ln)
        elif "ADR001V1B_PROBE_CTX " in ln:
            probe["ctx"] = _kv(ln)
        elif "ADR001V1B_PROBE_DATAFS " in ln:
            probe["datafs"] = _kv(ln)
        elif "ADR001V1B_PROBE_PROC " in ln:
            probe["procs"].append(_kv(ln))
        elif "ADR001V1B_PROBE_FILE " in ln:
            kv = _kv(ln)
            if "path" in kv:
                probe["files"][kv["path"]] = kv
        elif "ADR001V1B_PROBE_DEV " in ln:
            kv = _kv(ln)
            if "path" in kv:
                probe["devs"][kv["path"]] = kv
        elif "ADR001V1B_PROBE_SOCK " in ln:
            kv = _kv(ln)
            if "path" in kv:
                probe["socks"][kv["path"]] = kv
        elif "ADR001V1B_PROBE_SOCKDIR " in ln:
            probe["sockdir"] = _kv(ln)
        elif "ADR001V1B_PROBE_XUID " in ln:
            probe["xuid"] = _kv(ln)
        elif "ADR001V1B_WRITER " in ln:
            probe["writer"] = _kv(ln)
        elif "ADR001V1B_PROBE_HILOGCLI " in ln:
            probe["hilog_cli"].append(_kv(ln))
        elif "ADR001V1B_PROBE_HILOGPERSIST " in ln:
            probe["hilog_persist"] = _kv(ln)

        if "main, load_policy success" in ln:
            load_policy_ok += 1
        if "audit: type=1403" in ln and "lsm=selinux res=1" in ln:
            enforcing_audit += 1
        if "libparaperm_checker.z.so" in ln and "No such file" in ln:
            paraperm_missing += 1

        if "Restorecon /data" in ln or "restorecon /data" in ln:
            restorecon_data_events.append(sanitize_text(ln.strip()[:180]))
        if "LockNativeTokenFile" in ln and "errno is 13" in ln:
            lock_errno13 += 1
        if "LockNativeTokenFile" in ln and "errno=13" in ln:
            lock_final_fail += 1
        if "gettotkenid failed" in ln:
            gettokenid_failed += 1
        m = re.search(r"Service warning\s+(-?\d+)\s+(\S+),\s+failed to set access token", ln)
        if m:
            set_token_warn.append({"rc": int(m.group(1)), "service": m.group(2)})

        m = re.search(r"boot job\s+(.+?)\s+(start|finish)(?:\s+diff\s+\d+\s+us)?\.", ln)
        if m:
            boot_jobs.append({"job": m.group(1).strip(), "event": m.group(2)})

        m = re.search(r"ServiceStart starting:(\S+)", ln)
        if m:
            services_starting.append(m.group(1))
        m = re.search(r"ServiceStart started info\s+(\S+)\(pid\s+(\d+)\s+uid\s+(\d+)\)", ln)
        if m:
            services_started.append({"service": m.group(1), "pid": int(m.group(2)),
                                     "uid": int(m.group(3))})
        m = re.search(r"ServiceExec\s+(\S+)", ln)
        if m:
            services_exec.append(m.group(1))
        m = re.search(r"ServiceReap info\s+(\S+)\s+pid\s+(\d+)", ln)
        if m:
            services_exited.append({"service": m.group(1), "pid": int(m.group(2))})

        m = re.search(r"CreateSocket\s+(\S+)\s+success", ln)
        if m:
            sockets_created.append(m.group(1))
        m = re.search(r"CreateSocket\s+(\S+)\s+failed", ln)
        if m:
            sockets_failed.append(m.group(1))

        if "avc:" in ln and "denied" in ln:
            avc_count += 1
        if "kauditd_printk_skb:" in ln and "suppressed" in ln:
            kauditd_suppressed += 1
        if "audit_lost=" in ln:
            audit_lost += 1

        if "Kernel panic" in ln:
            bad["kernel_panic"] += 1
        if "not syncing" in ln:
            bad["not_syncing"] += 1
        if "Attempted to kill init" in ln:
            bad["kill_init"] += 1
        if "SIGSEGV" in ln or "signal 11" in ln or "exitcode=0x0000000b" in ln:
            bad["sigsegv"] += 1
        if "ExecReboot" in ln:
            bad["execreboot"] += 1
        if "DoReboot" in ln:
            bad["reboot_call"] += 1

    job_events = [(j["job"], j["event"]) for j in boot_jobs]
    started_names = sorted({s["service"] for s in services_started})
    exec_names = sorted(set(services_exec))
    hilog_socks = sorted(s for s in set(sockets_created) if s.startswith("hilog"))
    restorecon_data_failed = sum(1 for e in restorecon_data_events if "failed" in e.lower())

    checks = {
        "no_init_abort": len(init_aborts) == 0,
        "ram_data_ext4_mounted": any("ADR001V1B_INIT_DATA_EXT4" in m for m in init_markers),
        "exec_commercial_init": any("ADR001V1B_INIT_EXEC path=/system/bin/init" in m for m in init_markers),
        "no_seed_leak": seed_leak == 0,
        "selinux_policy_loaded": load_policy_ok >= 1 and enforcing_audit >= 1,
        "restorecon_data_zero_failures": restorecon_data_failed == 0,
        "access_token_lock_zero_errno13": lock_errno13 == 0 and lock_final_fail == 0 and gettokenid_failed == 0,
        "pre_init_start_and_finish": ("pre-init", "start") in job_events and ("pre-init", "finish") in job_events,
        "init_start_and_finish": ("init", "start") in job_events and ("init", "finish") in job_events,
        "ueventd_started_and_exec": "ueventd" in started_names and "ueventd" in exec_names,
        "watchdog_started_and_exec": "watchdog_service" in started_names and "watchdog_service" in exec_names,
        "hilogd_started_and_exec": "hilogd" in started_names and "hilogd" in exec_names,
        "hilogd_4_sockets_created": hilog_socks == ["hilogControl", "hilogControlPub", "hilogInput", "hilogOutput"],
        "zero_panic_sigsegv_reboot": all(v == 0 for v in bad.values()),
    }
    if probe["ran"] or expect_probe:
        xuid = probe["xuid"] or {}
        writer = probe["writer"] or {}
        nt = probe["files"].get("/data/service/el0/access_token/nativetoken.json", {})
        live_comms = {p.get("comm", "") for p in probe["procs"]}
        sockdir = probe["sockdir"] or {}
        checks["probe_completed"] = bool(probe["ran"] and probe["done"])
        checks["probe_enforcing_and_sysinfo"] = (
            (probe["sys"] or {}).get("enforce") == "1" and
            (probe["sys"] or {}).get("sysinfo_rc") == "0"
        )
        checks["probe_nativetoken_json_written"] = (
            nt.get("exists") == "1" and int(nt.get("size", "0")) > 0
        )
        checks["probe_live_ueventd_and_hilogd"] = (
            "ueventd" in live_comms and "hilogd" in live_comms
        )
        checks["probe_4_hilog_sockets_statx"] = (
            all(probe["socks"].get(f"/dev/unix/socket/{s}", {}).get("type") == "sock"
                for s in ("hilogInput", "hilogOutput", "hilogControl")) and
            sockdir.get("has_hilogControlPub") == "1"
        )
        checks["probe_verified_cross_uid_binder_and_at"] = (
            xuid.get("setgroups_rc") == "0" and xuid.get("setgid_rc") == "0" and
            xuid.get("setuid_rc") == "0" and xuid.get("uid") == "2000" and
            xuid.get("euid") == "2000" and xuid.get("gid") == "2000" and
            xuid.get("egid") == "2000" and xuid.get("binder_open") == "1" and
            xuid.get("binder_ioctl_rc") == "0" and xuid.get("binder_ver") == "8" and
            xuid.get("at_open") == "1"
        )
        checks["probe_hilog_writer_uid2000_ok"] = (
            writer.get("ctx_rc") == "0" and writer.get("uid") == "2000" and
            writer.get("euid") == "2000" and
            int(writer.get("core_rc", "-1")) > 0
        )
        hp = probe["hilog_persist"] or {}
        checks["probe_hilog_cli_control_and_persist_nonce"] = (
            any(c.get("tag") == "buf_size_logd" and c.get("rc") == "0" and
                "buffer|size" in c.get("preview", "").lower()
                for c in probe["hilog_cli"]) and
            hp.get("core_nonce") == "1" and int(hp.get("total_bytes", "0")) > 0
        )
    return {
        "checks": checks,
        "all_boot_checks_passed": all(checks.values()),
        "init_markers": init_markers,
        "init_aborts": init_aborts,
        "boot_jobs": boot_jobs,
        "restorecon_data_events": restorecon_data_events,
        "access_token": {
            "lock_errno13_retries": lock_errno13,
            "lock_final_fail": lock_final_fail,
            "gettokenid_failed": gettokenid_failed,
            "set_token_warnings": set_token_warn[:20],
        },
        "services": {
            "starting_count": len(services_starting),
            "started": services_started,
            "exec": exec_names,
            "exited": services_exited,
        },
        "sockets_created": sorted(set(sockets_created)),
        "sockets_failed": sorted(set(sockets_failed)),
        "hilog_sockets_created": hilog_socks,
        "paraperm_checker_missing_errors": paraperm_missing,
        "audit": {
            "avc_denied_lines": avc_count,
            "kauditd_suppressed_lines": kauditd_suppressed,
            "audit_lost_lines": audit_lost,
        },
        "probe": probe if probe["ran"] else None,
        "bad": bad,
    }


def _next_v1b_attempt_number(attempts_dir: Path) -> int:
    attempts_dir.mkdir(parents=True, exist_ok=True)
    nums = sorted(
        int(m.group(1))
        for p in attempts_dir.iterdir()
        if (m := re.fullmatch(r"attempt-(\d+)\.json", p.name))
    )
    need(len(nums) < MAX_ATTEMPTS, "maximum 3 measured attempts reached")
    need(nums == list(range(1, len(nums) + 1)), "non-contiguous attempts")
    return len(nums) + 1


def _reserve_attempt(reason: str, memory_mb: int) -> tuple[int, str, Path, str]:
    V1B_ATTEMPTS.mkdir(parents=True, exist_ok=True)
    os.chmod(V1B_ATTEMPTS, 0o700)
    n = _next_v1b_attempt_number(V1B_ATTEMPTS)
    res_path = V1B_ATTEMPTS / f"attempt-{n}.reserve.json"
    need(not res_path.exists(), f"reserve already exists for attempt-{n}")
    session = secrets.token_hex(8)
    _ensure_priv_dir(V1B_RAW_BASE)
    raw_dir = V1B_RAW_BASE / f"attempt-{n}"
    need(not raw_dir.exists(), f"raw dir already exists: attempt-{n}")
    os.mkdir(raw_dir, 0o700)
    payload = {
        "schema": "adr001-v1b-reserve",
        "attempt": n,
        "session": session,
        "reserved_utc": runner.utcnow(),
        "memory_mb": memory_mb,
        "reason": sanitize_text(reason),
        "raw_dir_ref": f"attempt-{n}",
    }
    data = (json.dumps(payload, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode()
    assert_sanitized_bytes(data, "reserve")
    fd = os.open(res_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    return n, session, raw_dir, sha256_bytes(data)


def run_attempt(reason: str, memory_mb: int = 1024) -> dict:
    need(512 <= memory_mb <= 2048, "memory_mb out of 512..2048 range")
    mpath = V1B_ART / "manifest.json"
    need(mpath.is_file(), "run build first")
    build_m = json.loads(mpath.read_text())
    initrd = V1B_PRIV_BUILD / "initramfs.cpio"
    disk = V1B_PRIV_BUILD / "root.ext4"
    need(initrd.is_file() and sha256_file(initrd) == build_m["initramfs_sha256"],
         "initramfs pin mismatch")
    need(disk.is_file() and sha256_file(disk) == build_m["commercial_disk"]["sha256"],
         "commercial disk pin mismatch")
    runner.verify_kernel_config()

    attempt_n, session, raw_dir, reserve_sha = _reserve_attempt(reason, memory_mb)
    started_utc = runner.utcnow()
    tmp_run = guest.out_of_repo_temp(f"hoa-v1b-run-{attempt_n}-")
    signed_info = None
    signed_removed = False
    proc_rc = None
    res_obj = None
    analysis = None
    error_note = None
    try:
        un_runner = tmp_run / "runner"
        runner.compile_runner(un_runner)
        need(sha256_file(un_runner) == RUNNER_PIN, "runner pin mismatch")
        signed = tmp_run / "runner.signed"
        signed_info = runner.sign_runner_copy(un_runner, signed)
        cmd = [str(signed), session, str(runner.KERNEL), str(runner.KCONFIG),
               str(initrd), str(disk), str(raw_dir), str(memory_mb)]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=40)
        proc_rc = p.returncode
        _write_priv_file(raw_dir / "runner.stdout", p.stdout)
        _write_priv_file(raw_dir / "runner.stderr", p.stderr)
        res_obj = json.loads(p.stdout.decode("utf-8", errors="replace").strip())
        ctrl = raw_dir / f"control-{session}.log"
        need(ctrl.is_file(), "control log missing")
        raw_text = ctrl.read_text(encoding="utf-8", errors="replace")
        analysis = analyze_v1b_serial(raw_text, expect_probe=bool(build_m.get("with_probe")))
    except Exception as exc:
        error_note = sanitize_text(str(exc))
    finally:
        shutil.rmtree(tmp_run, ignore_errors=True)
        signed_removed = not tmp_run.exists()

    raw_meta = {}
    for fname in (f"control-{session}.log", f"payload-{session}.log",
                  "runner.stdout", "runner.stderr"):
        fp = raw_dir / fname
        if fp.is_file():
            raw_meta[fname] = {"bytes": fp.stat().st_size, "sha256": sha256_file(fp)}

    passed = (
        error_note is None and proc_rc == 0 and res_obj is not None and
        res_obj.get("started") is True and res_obj.get("stop_clean") is True and
        res_obj.get("disk_unchanged") is True and
        res_obj.get("disk_readonly") is True and res_obj.get("storage_devices") == 1 and
        analysis is not None and analysis.get("all_boot_checks_passed") is True
    )
    record = {
        "schema": "adr001-v1b-attempt",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "commercial_execution": True,
        "attempt": attempt_n,
        "session": session,
        "started_utc": started_utc,
        "finished_utc": runner.utcnow(),
        "reason": sanitize_text(reason),
        "reserve_sha256": reserve_sha,
        "memory_mb": memory_mb,
        "signed_copy_removed": signed_removed,
        "runner_signing": signed_info,
        "return_code": proc_rc,
        "runner_result": res_obj,
        "raw_dir_ref": f"{V1B_RAW_BASE.name}/attempt-{attempt_n}",
        "raw_files": raw_meta,
        "analysis": analysis,
        "error": error_note,
        "passed": passed,
    }
    p, h = runner.write_attempt_immutable(V1B_ATTEMPTS, attempt_n, record)
    record["attempt_record_sha256"] = h
    return record


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--series", default="v1b", choices=("v1b", "v1c"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--reuse-disk", action="store_true")
    b.add_argument("--reuse-v1b-disk", action="store_true")
    b.add_argument("--with-probe", action="store_true")
    a = sub.add_parser("attempt")
    a.add_argument("--reason", required=True)
    a.add_argument("--memory-mb", type=int, default=1024)
    args = ap.parse_args(argv)
    _configure_series(args.series)
    if args.cmd == "build":
        reuse_from = (Path.home() / "harmony-firmware/hoa-adr001-v1b-build/root.ext4") if args.reuse_v1b_disk else None
        m = build_all(rebuild_disk=not args.reuse_disk, with_probe=args.with_probe,
                      reuse_disk_from=reuse_from)
        print(json.dumps({
            "init_c_lines": m["init_c_lines"],
            "with_probe": m["with_probe"],
            "init_bytes": m["init_bytes"],
            "writer_bytes": m["writer_bytes"],
            "initramfs_bytes": m["initramfs_bytes"],
            "ram_data_ext4": m["ram_data_ext4"],
            "commercial_disk": m["commercial_disk"],
        }, indent=2, sort_keys=True))
        return 0
    if args.cmd == "attempt":
        rec = run_attempt(args.reason, memory_mb=args.memory_mb)
        print(json.dumps({
            "attempt": rec["attempt"],
            "session": rec["session"],
            "passed": rec["passed"],
            "error": rec["error"],
            "runner_result": rec["runner_result"],
            "checks": (rec["analysis"] or {}).get("checks"),
            "access_token": (rec["analysis"] or {}).get("access_token"),
            "boot_jobs": (rec["analysis"] or {}).get("boot_jobs"),
            "services": (rec["analysis"] or {}).get("services"),
            "hilog_sockets_created": (rec["analysis"] or {}).get("hilog_sockets_created"),
            "audit": (rec["analysis"] or {}).get("audit"),
            "probe": (rec["analysis"] or {}).get("probe"),
        }, indent=2, sort_keys=True))
        return 0 if rec["passed"] else 1
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (V1bError, pack.PackError, runner.RunnerError) as exc:
        print("ADR001_V1B_ERROR:", exc, file=sys.stderr)
        sys.exit(2)
