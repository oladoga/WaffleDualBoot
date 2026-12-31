#!/usr/bin/env python3
"""ADR-001 open-source guest build (v2 remediation): freestanding init/probe,
newc initramfs (<2 MiB), synthetic open-source ext4 using the same packer path
and required mount directories, strict isolation precheck. All temp/work dirs
live out-of-repo under private 0700 directories."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from . import pack

REPO = pack.REPO
D = REPO / "tools/vm_lab"
ART = REPO / "artifacts/adr001"
OUT_BASE = Path.home() / "harmony-firmware"
NDK = Path.home() / "dev/env/android-sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/darwin-x86_64"
CC = NDK / "bin/aarch64-linux-android35-clang"
READELF = NDK / "bin/llvm-readelf"
GUEST_FLAGS = ("-std=c11 -O2 -Wall -Wextra -Werror -fno-modules -ffreestanding "
               "-nostdlib -fno-pie -static -fno-stack-protector -fno-builtin "
               "-fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident "
               "-Wl,-e,_start,--build-id=none,-z,noexecstack").split()
CPIO_MTIME = 1700000000


class GuestError(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise GuestError(msg)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def out_of_repo_temp(prefix="hoa-adr001-work-"):
    need(OUT_BASE.is_dir() and not OUT_BASE.is_symlink(), "out-of-repo base missing")
    d = Path(tempfile.mkdtemp(prefix=prefix, dir=str(OUT_BASE)))
    st = os.lstat(d)
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and
         stat.S_IMODE(st.st_mode) == 0o700, "temp dir private mode")
    return d


def compile_guest(name: str, out: Path):
    src = D / (name + ".c")
    need(src.is_file(), "missing source " + name)
    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    r = subprocess.run([str(CC), *GUEST_FLAGS, "-I", str(D), str(src), "-o", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=60)
    need(r.returncode == 0, "compile %s failed: %s" % (name, r.stderr[-400:]))
    os.chmod(out, 0o600)
    r = subprocess.run([str(READELF), "-h", "-l", "-d", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=30)
    need(r.returncode == 0, "readelf failed")
    text = r.stdout
    need("ELF64" in text and "AArch64" in text and "EXEC" in text, "AArch64 static EXEC")
    need("INTERP" not in text and "(NEEDED)" not in text, "freestanding static only")
    return out.read_bytes()


def _hex8(v: int) -> str:
    return "%08x" % (v & 0xFFFFFFFF)


def newc_entry(name: str, data: bytes, mode: int, ino: int, uid=0, gid=0,
               nlink=1, rdevmajor=0, rdevminor=0, mtime=CPIO_MTIME):
    nm = name.encode() + b"\0"
    fields = [ino, mode, uid, gid, nlink, mtime, len(data),
              0, 0, rdevmajor, rdevminor, len(nm), 0]
    hdr = b"070701" + "".join(_hex8(x) for x in fields).encode()
    out = bytearray(hdr)
    out += nm
    while len(out) % 4:
        out.append(0)
    out += data
    while len(out) % 4:
        out.append(0)
    return bytes(out)


def build_initramfs(init_bytes: bytes, sentinel: bytes = b"ADR001-OLDROOT-SENTINEL\n"):
    entries = [
        ("dev", b"", 0o040755, 10, 2, 0, 0),
        ("dev/console", b"", 0o020600, 11, 1, 5, 1),
        ("proc", b"", 0o040555, 12, 2, 0, 0),
        ("sys", b"", 0o040555, 13, 2, 0, 0),
        ("newroot", b"", 0o040755, 14, 2, 0, 0),
        ("OLDROOT_SENTINEL", sentinel, 0o100644, 15, 1, 0, 0),
        ("init", init_bytes, 0o100755, 16, 1, 0, 0),
    ]
    blob = bytearray()
    manifest = []
    for name, data, mode, ino, nlink, rmaj, rmin in entries:
        blob += newc_entry(name, data, mode, ino, nlink=nlink,
                           rdevmajor=rmaj, rdevminor=rmin)
        manifest.append({"name": name, "mode": "0%o" % mode, "bytes": len(data),
                         "sha256": sha256_bytes(data),
                         "rdevmajor": rmaj, "rdevminor": rmin})
    blob += newc_entry("TRAILER!!!", b"", 0, 0, nlink=1)
    need(len(blob) < (2 << 20), "initramfs >= 2 MiB")
    return bytes(blob), manifest


def open_source_entries(probe_bytes: bytes):
    E = pack.Entry

    def mk(path, kind, mode, uid, gid, nid, **kw):
        return E(path=path, kind=kind, mode=mode, uid=uid, gid=gid, nid=nid,
                 src="open", **kw)
    entries = {}

    def add(e):
        need(e.path not in entries, "duplicate entry " + e.path)
        entries[e.path] = e
    add(mk("/", "dir", 0o040755, 0, 0, 8000,
           xattrs={"security.selinux": b"u:object_r:adr001_root:s0"}))
    add(mk("/system", "dir", 0o040755, 0, 0, 8001,
           xattrs={"security.selinux": b"u:object_r:adr001_system:s0"}))
    add(mk("/system/bin", "dir", 0o040755, 0, 2000, 8002,
           xattrs={"security.selinux": b"u:object_r:adr001_system_bin:s0"}))
    add(mk("/system/etc", "dir", 0o040755, 0, 0, 8003,
           xattrs={"security.selinux": b"u:object_r:adr001_system_etc:s0"}))
    # Mirror L53 mount directories: /data 1000:1000 0771, others 0:0 0755,
    # each with its own raw xattr; /tmp guest tmpfs sticky 1777 is explicit.
    add(mk("/data", "dir", 0o040771, 1000, 1000, 8004,
           xattrs={"security.selinux": b"u:object_r:adr001_data:s0"}))
    add(mk("/tmp", "dir", 0o040755, 0, 0, 8005,
           xattrs={"security.selinux": b"u:object_r:adr001_tmp:s0"}))
    add(mk("/dev", "dir", 0o040755, 0, 0, 8006,
           xattrs={"security.selinux": b"u:object_r:adr001_dev:s0"}))
    add(mk("/proc", "dir", 0o040755, 0, 0, 8007,
           xattrs={"security.selinux": b"u:object_r:adr001_proc:s0"}))
    add(mk("/sys", "dir", 0o040755, 0, 0, 8008,
           xattrs={"security.selinux": b"u:object_r:adr001_sys:s0"}))

    def file(path, content, mode, uid, gid, nid, xattrs=None, nlink=1):
        add(E(path=path, kind="file", mode=mode, uid=uid, gid=gid, nlink=nlink,
              nid=nid, src="open", size=len(content), data=content,
              xattrs=xattrs or {}))

    file("/system/bin/init", probe_bytes, 0o100755, 0, 2000, 7001,
         {"security.selinux": b"u:object_r:adr001_probe_exec:s0"})
    file("/system/etc/init.cfg", b"adr001 open-source synthetic init config\n",
         0o100500, 0, 0, 7002,
         {"security.selinux": b"u:object_r:adr001_etc_cfg:s0"})
    file("/system/etc/adr001_target", b"ADR001 target content\n",
         0o100644, 0, 2000, 7003,
         {"security.selinux": b"u:object_r:adr001_target:s0",
          "user.adr001": b"adr001-user-value"})
    file("/system/etc/adr001_cap", b"ADR001 capability carrier\n",
         0o100755, 0, 2000, 7004,
         {"security.selinux": b"u:object_r:adr001_cap_exec:s0",
          "security.capability": bytes([1, 0, 0, 2, 0xff, 0xfe, 0, 0, 0, 0,
                                        0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x7f])})
    hard_content = b"ADR001 hardlink shared payload\n"
    hard_x = {"security.selinux": b"u:object_r:adr001_hard:s0"}
    for p in ("/system/etc/adr001_hard_a", "/system/etc/adr001_hard_b"):
        file(p, hard_content, 0o100640, 0, 2000, 7010, hard_x, nlink=2)
    add(E(path="/system/etc/adr001_link", kind="symlink", mode=0o120644,
          uid=0, gid=2000, nlink=1, nid=7011, src="open",
          size=len(b"adr001_target"), data=b"adr001_target",
          xattrs={"security.selinux": b"u:object_r:adr001_link:s0"}))
    add(E(path="/init", kind="symlink", mode=0o120644, uid=0, gid=0, nlink=1,
          nid=7012, src="open", size=len(b"/system/bin/init"),
          data=b"/system/bin/init", xattrs={}))
    return entries


def build_open_source_disk(out: Path, work_parent: Path, probe_bytes: bytes,
                           rebuild_compare=True, allow_replace=True):
    entries = open_source_entries(probe_bytes)
    res = pack.build_ext4(entries, out, work_parent, rebuild_compare=rebuild_compare,
                          allow_replace=allow_replace)
    os.chmod(out, 0o600)
    return entries, res


def build_all(art: Path = ART, rebuild_compare=True):
    art.mkdir(parents=True, exist_ok=True)
    build = art / "build"
    build.mkdir(mode=0o700, exist_ok=True)
    init_b = compile_guest("init", build / "init")
    probe_b = compile_guest("probe", build / "probe")
    cpio, incpio = build_initramfs(init_b)
    pack.safe_write_bytes(art / "initramfs.cpio", cpio, allow_replace=True,
                          existing_ok=lambda p: p.stat().st_size < (2 << 20))
    tmp = out_of_repo_temp()
    try:
        entries, disk_res = build_open_source_disk(
            art / "openroot.ext4", tmp, probe_b, rebuild_compare=rebuild_compare)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    manifest = {
        "schema": "adr001-open-source-build-v2",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "open_source_only": True,
        "commercial_bytes": False,
        "init": {"source": "tools/vm_lab/init.c", "bytes": len(init_b),
                 "sha256": sha256_bytes(init_b)},
        "probe": {"source": "tools/vm_lab/probe.c", "bytes": len(probe_b),
                  "sha256": sha256_bytes(probe_b)},
        "initramfs": {"bytes": len(cpio), "sha256": sha256_bytes(cpio),
                      "entries": incpio, "limit_bytes": 2 << 20},
        "disk": {"bytes": disk_res["path_bytes"], "sha256": disk_res["sha256"],
                 "e2fsck": disk_res["e2fsck"], "readback": disk_res["readback"],
                 "rebuild_identical": disk_res.get("rebuild_identical"),
                 "rebuild_sha256": disk_res.get("rebuild_sha256")},
        "required_mount_dirs": list(pack.REQUIRED_MOUNT_DIRS),
        "entries": [
            {"path": p, "kind": e.kind, "mode": "0%o" % e.mode,
             "uid": e.uid, "gid": e.gid, "nlink": e.nlink, "source": e.src,
             "size": len(e.content()) if e.kind in ("file", "symlink") else 0,
             "sha256": sha256_bytes(e.content()) if e.kind in ("file", "symlink") else None,
             "xattrs": [{"name": k, "bytes": len(v), "sha256": sha256_bytes(v)}
                        for k, v in sorted(e.xattrs.items())],
             "hardlink_key": ("%s:%s" % (e.src, e.nid))
             if e.kind == "file" and e.nlink > 1 else None}
            for p, e in sorted(entries.items())],
    }
    text = json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    pack.safe_write_manifest(
        art / "open-source-manifest.json", text, allow_replace=True,
        existing_schema_prefix="adr001-open-source-build")
    return manifest, entries


def verify_open_source_build(art: Path = ART, rebuild_compare=False):
    man = json.loads((art / "open-source-manifest.json").read_text())
    need(man.get("open_source_only") is True and man.get("commercial_bytes") is False,
         "manifest not open-source")
    init_src = (D / "init.c").read_bytes()
    probe_src = (D / "probe.c").read_bytes()
    need(b"#include" in init_src and b"ADR001_INIT" in init_src, "init source")
    need(b"ADR001_PROBE" in probe_src, "probe source")
    build = art / "build"
    for name, key in (("init", "init"), ("probe", "probe")):
        p = build / name
        b = p.read_bytes()
        need(sha256_bytes(b) == man[key]["sha256"] and len(b) == man[key]["bytes"],
             "%s binary matches manifest" % name)
        need(stat.S_IMODE(p.stat().st_mode) == 0o600, "%s mode" % name)
    tmp = out_of_repo_temp("hoa-adr001-verify-")
    try:
        for name in ("init", "probe"):
            b = compile_guest(name, tmp / name)
            need(sha256_bytes(b) == man[name]["sha256"], "%s recompile mismatch" % name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    cpio = (art / "initramfs.cpio").read_bytes()
    need(sha256_bytes(cpio) == man["initramfs"]["sha256"] and
         len(cpio) == man["initramfs"]["bytes"] and len(cpio) < (2 << 20),
         "initramfs manifest")
    disk = art / "openroot.ext4"
    need(pack.sha256_file(disk) == man["disk"]["sha256"], "disk hash")
    ent = {e["path"]: e for e in man["entries"]}
    for p in pack.REQUIRED_MOUNT_DIRS:
        need(p in ent and ent[p]["kind"] == "dir", "required mount dir missing " + p)
        need(ent[p]["xattrs"], "mount dir xattr missing " + p)
    need(ent["/data"]["uid"] == 1000 and ent["/data"]["gid"] == 1000 and
         ent["/data"]["mode"] == "040771", "synthetic /data original identity")
    for p in ("/proc", "/sys", "/dev", "/tmp"):
        need(ent[p]["uid"] == 0 and ent[p]["gid"] == 0 and
             ent[p]["mode"] == "040755", "synthetic mount dir baseline " + p)
    need(all(e["source"] == "open" for e in man["entries"]),
         "all entries must be open-source synthetic")
    need(not any(e["path"].startswith("/vendor") for e in man["entries"]),
         "open-source image has no vendor")
    text = (art / "open-source-manifest.json").read_text()
    priv = "/" + "Users/"
    need(priv not in text and "hoa.seed" not in text and
         "harmony-firmware" not in text and "mate60pro" not in text,
         "manifest private/commercial reference")
    return {"open_source_only": True, "init_sha256": man["init"]["sha256"],
            "probe_sha256": man["probe"]["sha256"],
            "initramfs_sha256": man["initramfs"]["sha256"],
            "disk_sha256": man["disk"]["sha256"],
            "initramfs_bytes": len(cpio), "recompiled_identical": True,
            "required_mount_dirs_present": True}
