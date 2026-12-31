#!/usr/bin/env python3
"""ADR-001 L53 EROFS -> deterministic single ext4 packer (v2 remediation).

Direct EROFS metadata reads; full recursive ELF fixed point over all selected
ELFs; explicit required mount directories; safe private out-of-repo outputs;
sanitized manifests only (no label text or private paths).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO / "tools"))

from vm_lab.erofs import ErofsImage, ErofsError  # noqa: E402
from elf_manifest import parse_elf  # noqa: E402

L53_IMAGES = Path.home() / "harmony-firmware/mate60pro-6.0.0.108-sp6/images"
SOURCE_IMAGE_PINS = {
    "system.img": "36b8138b5cc424b5829f178188c7bba3896f7bf72d23401b737089fc56a0ba71",
    "vendor.img": "9c3d3977609531f35ec3f3f0407d8ae94d338a75783db42408d755c3f9c27afd",
}
E2FS = REPO / "artifacts/r100/tools/e2fsprogs"
MKE2FS = E2FS / "mke2fs"
DEBUGFS = E2FS / "debugfs"
E2FSCK = E2FS / "e2fsck"
DUMPE2FS = E2FS / "dumpe2fs"
FAKE_TIME = "1700000000"
FS_UUID = "11111111-2222-3333-4444-555555555555"
HASH_SEED = "22222222-3333-4444-5555-666666666666"
FS_LABEL = "ADR001ROOT"
BS = 4096
CORE_PROGRAMS = ("/system/bin/init", "/system/bin/watchdog_service",
                 "/system/bin/ueventd", "/system/bin/hilogd", "/system/bin/hilog")
CORE_FILES = (
    "/system/etc/init.cfg", "/system/etc/init.usb.cfg",
    "/system/etc/init_trace.cfg", "/system/etc/initHosts",
    "/system/etc/passwd", "/system/etc/group",
    "/system/etc/ueventd.config", "/system/etc/device.boot.group.cfg",
    "/system/etc/ld-musl-aarch64.path",
    "/system/etc/ld-musl-namespace-aarch64.ini",
    "/vendor/etc/ueventd.config", "/vendor/etc/init.kirin9000s.cfg",
    "/vendor/etc/init.kirin9000s.usb.cfg",
    "/vendor/etc/init.product.phone.usb.cfg",
)
CORE_DIRS = (
    "/system/etc/init", "/system/etc/param", "/system/etc/selinux",
    "/system/lib64/init", "/system/lib64/seccomp",
    "/vendor/etc/init", "/vendor/etc/param", "/vendor/etc/selinux",
)
CORE_SYMLINKS = ("/bin", "/etc", "/lib", "/init", "/sbin")
REQUIRED_MOUNT_DIRS = ("/proc", "/sys", "/dev", "/data", "/tmp")


PRIVATE_PATH_MARKS = (b"/" + b"Users/", b"/" + b"private/", b"/" + b"home/")


class PackError(Exception):
    pass


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def need(cond, msg):
    if not cond:
        raise PackError(msg)


def _inside(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def verify_source_images(img_root: Path = L53_IMAGES):
    out = {}
    for name, pin in SOURCE_IMAGE_PINS.items():
        p = Path(img_root) / name
        need(p.is_file() and not p.is_symlink(), "source image missing: " + name)
        got = sha256_file(p)
        need(got == pin, "source image pin mismatch: " + name)
        out[name] = {"bytes": p.stat().st_size, "sha256": got, "pin_match": True}
    return out


def _lstat_nonexistent_or_reject(p: Path, what: str):
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return
    raise PackError("%s already exists or is a link: %s" % (what, p.name))


def prepare_private_dir(private_dir: Path, inputs=()) -> Path:
    """Create a brand-new dedicated 0700 out-of-repo private directory.
    Never chmods an existing directory and refuses any existing/symlink path."""
    raw = Path(private_dir)
    need(raw.is_absolute(), "private dir must be absolute")
    need(raw == raw.resolve(), "private dir path must be canonical/no symlinks")
    need(not _inside(raw, REPO), "private dir inside repository")
    need(not _inside(REPO, raw), "private dir must not contain repository")
    need(not _inside(Path.home(), raw), "private dir must not be home or ancestor")
    need(not _inside(L53_IMAGES, raw), "private dir must not contain source images")
    need(not _inside(raw, L53_IMAGES), "private dir must not be inside source images")
    for inp in inputs:
        ip = Path(inp)
        need(not _inside(ip, raw), "private dir must not contain input")
    try:
        os.mkdir(raw, 0o700)
    except FileExistsError:
        raise PackError("private dir already exists (refused)") from None
    st = os.lstat(raw)
    need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode),
         "private dir not a real directory")
    need(st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
         "private dir ownership/mode mismatch")
    return raw


def ensure_private_out(private_dir: Path, out: Path, inputs=()):
    """Validate an output path within a newly created private dir."""
    raw = Path(private_dir)
    if not raw.exists():
        raw = prepare_private_dir(raw, inputs)
    st = os.lstat(raw)
    need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
         st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
         "private dir validation failed")
    need(not _inside(raw, REPO), "private dir inside repository")
    need(not _inside(REPO, raw) and not _inside(Path.home(), raw),
         "private dir boundary")
    need(not any(raw.iterdir()), "private dir must be new/empty")
    outp = Path(out)
    need(outp.is_absolute(), "output must be absolute")
    need(outp.parent.resolve() == raw.resolve(), "output must be direct child of private dir")
    need(outp.name not in ("", ".", "..") and "/" not in outp.name, "bad output name")
    _lstat_nonexistent_or_reject(outp, "output")
    _lstat_nonexistent_or_reject(Path(str(outp) + ".rebuild"), "rebuild output")
    for inp in inputs:
        ip = Path(inp)
        if ip.exists():
            need(not (outp.exists() and os.path.samefile(outp, ip)),
                 "output aliases input")
            need(outp.resolve() != ip.resolve(), "output equals input")
        need(str(outp) != str(ip) and str(outp) + ".rebuild" != str(ip),
             "output collides with input name")
    return outp


def _atomic_publish(src: Path, out: Path, allow_replace: bool = False,
                    protected=()):
    out = Path(out)
    parent = out.parent
    pst = os.lstat(parent)
    need(stat.S_ISDIR(pst.st_mode) and not stat.S_ISLNK(pst.st_mode),
         "output parent not a real directory")
    for p in protected:
        pp = Path(p)
        if pp.exists() and out.resolve() == pp.resolve():
            raise PackError("output collides with protected input")
        need(out.resolve() != pp.resolve(), "output alias of protected path")
    try:
        ost = os.lstat(out)
        exists = True
    except FileNotFoundError:
        exists = False
        ost = None
    if exists:
        need(allow_replace, "output already exists")
        need(stat.S_ISREG(ost.st_mode) and not stat.S_ISLNK(ost.st_mode),
             "existing output not regular file")
        need(ost.st_uid == os.getuid() and ost.st_nlink == 1,
             "existing output owned/hardlinked elsewhere")
    if not allow_replace:
        try:
            os.link(src, out)
        except FileExistsError:
            raise PackError("output appeared concurrently") from None
        except OSError:
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with open(src, "rb") as f:
                    while True:
                        b = f.read(1 << 20)
                        if not b:
                            break
                        os.write(fd, b)
            finally:
                os.close(fd)
    else:
        fd, tmp = tempfile.mkstemp(prefix=".adr001-publish-", dir=str(parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f, open(src, "rb") as s:
                shutil.copyfileobj(s, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, out)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    os.chmod(out, 0o600)


def safe_write_bytes(path: Path, data: bytes, protected=(),
                     allow_replace: bool = False, existing_ok=None):
    """Atomically write a file without following links, aliasing protected
    inputs, or clobbering arbitrary existing regular files."""
    p = Path(path)
    parent = p.parent
    need(parent.is_dir() and not parent.is_symlink(), "output parent invalid")
    need(not _inside(p, L53_IMAGES), "output inside source image dir")
    for prot in protected:
        pp = Path(prot)
        if pp.exists() and p.exists() and os.path.samefile(p, pp):
            raise PackError("output aliases protected path")
    try:
        st = os.lstat(p)
        exists = True
    except FileNotFoundError:
        exists = False
        st = None
    if exists:
        need(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode),
             "output target not regular")
        need(st.st_uid == os.getuid() and st.st_nlink == 1,
             "output target owned/hardlinked")
        need(allow_replace, "output already exists")
        if existing_ok is not None:
            need(existing_ok(p), "existing output not recognized")
    need(not any(m in data for m in PRIVATE_PATH_MARKS),
         "output contains private path")
    fd, tmp = tempfile.mkstemp(prefix=".adr001-write-", dir=str(parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if exists:
            os.replace(tmp, p)
        else:
            try:
                os.link(tmp, p)
            except FileExistsError:
                raise PackError("output appeared concurrently") from None
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    os.chmod(p, 0o600)


def safe_write_manifest(path: Path, text: str, protected=(),
                        allow_replace: bool = False,
                        existing_schema_prefix: str | None = None):
    """Atomically write a sanitized manifest without following links or
    clobbering arbitrary existing files."""
    def existing_ok(p):
        if not existing_schema_prefix:
            return False
        try:
            old = json.loads(p.read_text())
        except Exception:
            return False
        return (isinstance(old, dict) and isinstance(old.get("schema"), str) and
                old["schema"].startswith(existing_schema_prefix))
    safe_write_bytes(path, text.encode("utf-8"), protected=protected,
                     allow_replace=allow_replace, existing_ok=existing_ok)


@dataclass
class Entry:
    path: str
    kind: str
    mode: int
    uid: int
    gid: int
    nlink: int = 1
    xattrs: dict = field(default_factory=dict)
    src: str = "synthetic"
    nid: int | None = None
    size: int = 0
    data: bytes | None = None

    def content(self) -> bytes:
        if self.data is None:
            raise PackError("missing content for " + self.path)
        if len(self.data) != self.size:
            raise PackError("content size mismatch for " + self.path)
        return self.data


class LogicalRoot:
    """Merged L53 view: system.img at / (system-as-root), vendor.img at /vendor."""
    def __init__(self, system: ErofsImage, vendor: ErofsImage):
        self.S = system
        self.V = vendor

    def raw(self, path: str):
        if path == "/vendor" or path.startswith("/vendor/"):
            return self.V, self.V.lookup(path[7:] or "/")
        return self.S, self.S.lookup(path)

    def resolve(self, path: str, depth: int = 0):
        if depth > 20:
            raise PackError("symlink loop " + path)
        parts = [p for p in path.split("/") if p]
        cur = ""
        for idx, part in enumerate(parts):
            cur += "/" + part
            img, ino = self.raw(cur)
            if stat.S_ISLNK(ino.mode):
                tgt = img.data(ino).decode("utf-8")
                rest = "/".join(parts[idx + 1:])
                newp = tgt if tgt.startswith("/") else os.path.dirname(cur) + "/" + tgt
                newp = os.path.normpath(newp)
                if rest:
                    newp = os.path.normpath(newp + "/" + rest)
                return self.resolve(newp, depth + 1)
        img, ino = self.raw(cur or "/")
        return img, ino

    def find_file(self, path: str):
        try:
            img, ino = self.resolve(path)
        except Exception:
            return None
        if stat.S_ISREG(ino.mode):
            return img, ino
        return None

    def dir_entries_for(self, path: str):
        if path == "/vendor" or path.startswith("/vendor/"):
            img = self.V
            p = path[7:] or "/"
        else:
            img = self.S
            p = path
        ino = img.lookup(p)
        return sorted(img.dir_entries(ino).items())


def _image_name(img, root: LogicalRoot):
    return "system" if img is root.S else "vendor"


def _make_entry(root: LogicalRoot, lpath: str):
    img, ino = root.raw(lpath)
    mode = ino.mode
    if stat.S_ISDIR(mode):
        kind = "dir"
    elif stat.S_ISREG(mode):
        kind = "file"
    elif stat.S_ISLNK(mode):
        kind = "symlink"
    else:
        raise PackError("unsupported inode type %o at %s" % (mode, lpath))
    e = Entry(path=lpath, kind=kind, mode=mode, uid=ino.uid, gid=ino.gid,
              nlink=ino.nlink, xattrs=dict(ino.xattrs),
              src=_image_name(img, root), nid=ino.nid, size=ino.size)
    if kind in ("file", "symlink"):
        e.size = ino.size
        e.data = img.data(ino)
    return e


def collect_path(root: LogicalRoot, path: str, out: dict, depth: int = 0):
    path = "/" + path.strip("/") if path != "/" else "/"
    if path == "/":
        out.setdefault("/", _make_entry(root, "/"))
        return
    parts = [p for p in path.split("/") if p]
    cur = ""
    for idx, part in enumerate(parts):
        cur += "/" + part
        if cur not in out:
            out[cur] = _make_entry(root, cur)
        img, ino = root.raw(cur)
        if stat.S_ISLNK(ino.mode):
            tgt = img.data(ino).decode("utf-8")
            rest = "/".join(parts[idx + 1:])
            base = tgt if tgt.startswith("/") else os.path.dirname(cur) + "/" + tgt
            full = os.path.normpath(base + ("/" + rest if rest else ""))
            if depth > 20:
                raise PackError("symlink loop " + path)
            collect_path(root, full, out, depth + 1)
            return


def collect_tree(root: LogicalRoot, path: str, out: dict):
    collect_path(root, path, out)
    img, ino = root.raw(path)
    if not stat.S_ISDIR(ino.mode):
        return
    for name, (nid, _ft) in root.dir_entries_for(path):
        collect_tree(root, path.rstrip("/") + "/" + name, out)


def read_search_paths(root: LogicalRoot):
    img, ino = root.resolve("/system/etc/ld-musl-aarch64.path")
    musl = [x for x in img.data(ino).decode().split(":") if x]
    img, ino = root.resolve("/system/etc/ld-musl-namespace-aarch64.ini")
    txt = img.data(ino).decode()
    if "[systemscence]" not in txt:
        raise PackError("missing [systemscence] linker namespace section")
    sec = txt.split("[systemscence]", 1)[1].split("[", 1)[0]

    def nsval(key):
        m = re.search(r"^\s*" + re.escape(key) + r"\s*=\s*(.+)$", sec, re.M)
        return [x for x in m.group(1).strip().split(":") if x] if m else []
    default = nsval("namespace.default.lib.paths")
    ndk = nsval("namespace.ndk.lib.paths")
    return default + ndk + musl


def _elf_info(path, entry, elf):
    return {"path": path, "image": entry.src, "nid": entry.nid,
            "size": len(entry.data), "sha256": sha256_bytes(entry.data),
            "dt_needed": elf.get("dt_needed", []),
            "interp": elf.get("pt_interp"), "soname": elf.get("soname")}


def _parse_selected_elf(entry):
    if entry.kind != "file" or not entry.content().startswith(b"\x7fELF"):
        return None
    try:
        elf = parse_elf(entry.content())
    except Exception as exc:
        raise PackError("ELF parse failed %s: %s" % (entry.path, exc)) from None
    if elf.get("machine") != "AArch64":
        raise PackError("non-AArch64 ELF " + entry.path)
    return elf


def _resolve_elf_deps(root, entries, initial, search):
    resolved = {}
    unresolved = []
    work = list(initial)
    while work:
        path, entry, elf = work.pop(0)
        key = (entry.src, entry.nid)
        if key in resolved:
            continue
        info = _elf_info(path, entry, elf)
        resolved[key] = info
        deps = []
        if info["interp"]:
            deps.append(info["interp"])
        deps.extend(info["dt_needed"])
        for dep in deps:
            if "/" in dep:
                cand = dep
                r = root.find_file(cand)
            else:
                cand, r = None, None
                for d in search:
                    c = d.rstrip("/") + "/" + dep
                    rr = root.find_file(c)
                    if rr:
                        cand, r = c, rr
                        break
            if not r:
                unresolved.append({"elf": path, "missing": dep})
                continue
            before = set(entries)
            collect_path(root, cand, entries)
            for np in sorted(set(entries) - before):
                ne = entries[np]
                nel = _parse_selected_elf(ne)
                if nel is not None:
                    nk = (ne.src, ne.nid)
                    if nk not in resolved:
                        work.append((np, ne, nel))
    return resolved, unresolved


def resolve_program_closure(root: LogicalRoot, programs):
    search = read_search_paths(root)
    entries = {}
    initial = []
    for p in programs:
        r = root.find_file(p)
        if not r:
            raise PackError("program missing: " + p)
        collect_path(root, p, entries)
        img, ino = r
        e = entries[p]
        elf = _parse_selected_elf(e)
        if elf is None:
            raise PackError("program not ELF: " + p)
        initial.append((p, e, elf))
    resolved, unresolved = _resolve_elf_deps(root, entries, initial, search)
    return entries, resolved, unresolved, search


def build_full_closure(root: LogicalRoot):
    search = read_search_paths(root)
    entries = {}
    collect_path(root, "/", entries)
    for p in CORE_PROGRAMS + CORE_FILES + CORE_SYMLINKS:
        collect_path(root, p, entries)
    for d in CORE_DIRS:
        collect_tree(root, d, entries)
    for d in REQUIRED_MOUNT_DIRS:
        collect_path(root, d, entries)
    collect_path(root, "/system", entries)
    collect_path(root, "/vendor", entries)
    initial = []
    for p in sorted(entries):
        e = entries[p]
        elf = _parse_selected_elf(e)
        if elf is not None:
            initial.append((p, e, elf))
    resolved, unresolved = _resolve_elf_deps(root, entries, initial, search)
    return entries, resolved, unresolved, search


def resolve_packed_path(entries, path, depth=0):
    if depth > 20:
        return None
    path = "/" + path.strip("/") if path != "/" else "/"
    if path == "/":
        return entries.get("/")
    parts = [p for p in path.split("/") if p]
    cur = ""
    for idx, part in enumerate(parts):
        cur += "/" + part
        e = entries.get(cur)
        if e is None:
            return None
        if e.kind == "symlink":
            tgt = e.content().decode("utf-8")
            rest = "/".join(parts[idx + 1:])
            base = tgt if tgt.startswith("/") else os.path.dirname(cur) + "/" + tgt
            full = os.path.normpath(base + ("/" + rest if rest else ""))
            return resolve_packed_path(entries, full, depth + 1)
    return entries.get(cur)


def verify_packed_elf_closure(entries, elfs, search):
    missing = []
    for key, info in sorted(elfs.items()):
        e = resolve_packed_path(entries, info["path"])
        if e is None or e.kind != "file":
            missing.append({"elf": info["path"], "missing": "<self>"})
            continue
        deps = ([info["interp"]] if info["interp"] else []) + info["dt_needed"]
        for dep in deps:
            found = None
            if "/" in dep:
                found = resolve_packed_path(entries, dep)
            else:
                for d in search:
                    cand = d.rstrip("/") + "/" + dep
                    r = resolve_packed_path(entries, cand)
                    if r is not None and r.kind == "file":
                        found = r
                        break
            if found is None or found.kind != "file":
                missing.append({"elf": info["path"], "missing": dep})
    return missing


def assert_required_mount_dirs(entries):
    for p in REQUIRED_MOUNT_DIRS:
        e = entries.get(p)
        need(e is not None, "required mount directory missing: " + p)
        need(e.kind == "dir", "required mount point not directory: " + p)


def build_closure(img_root: Path = L53_IMAGES, verify_pins: bool = True):
    if verify_pins:
        verify_source_images(img_root)
    with ErofsImage(str(Path(img_root) / "system.img")) as S, \
         ErofsImage(str(Path(img_root) / "vendor.img")) as V:
        root = LogicalRoot(S, V)
        entries, elfs, unresolved, search = build_full_closure(root)
        missing = verify_packed_elf_closure(entries, elfs, search)
        assert_required_mount_dirs(entries)
        gradient = gradient_stats(root)
    need(not unresolved, "unresolved ELF dependencies: %r" % unresolved[:3])
    need(not missing, "packed-view ELF closure missing: %r" % missing[:3])
    return entries, elfs, unresolved, search, missing, gradient


def _check_hardlink_integrity(entries):
    groups = {}
    for p, e in entries.items():
        if e.kind == "file":
            groups.setdefault((e.src, e.nid), []).append(p)
    for key, paths in groups.items():
        if len(paths) != entries[paths[0]].nlink:
            raise PackError("hardlink count mismatch %s: %d vs %d" %
                            (key, len(paths), entries[paths[0]].nlink))


def _validate_entries(entries):
    need("/" in entries, "missing root entry")
    need(entries["/"].kind == "dir", "root not dir")
    assert_required_mount_dirs(entries)
    for p, e in entries.items():
        need(p == "/" or (p.startswith("/") and ".." not in p.split("/")),
             "bad path " + p)
        if e.kind == "symlink":
            tgt = e.content().decode("utf-8")
            need(tgt and not any(c.isspace() or ord(c) < 32 for c in tgt),
                 "unsupported symlink target at %s" % p)
            need(not tgt.startswith("/") or ".." not in tgt.split("/"),
                 "bad symlink target at %s" % p)
        for name, val in e.xattrs.items():
            need(isinstance(name, str) and isinstance(val, bytes),
                 "bad xattr at %s" % p)
            need(name and not any(ord(c) < 32 or c == " " for c in name),
                 "bad xattr name at %s" % p)
    _check_hardlink_integrity(entries)


def _ext4_size(entries):
    # Account for 4 KiB per-file block rounding, ext4 inode/extent/xattr overhead,
    # and default 5% reserved blocks so large (>200 MiB) closures never hit ENOSPC.
    data = sum(((e.size + BS - 1) // BS) * BS for e in entries.values() if e.kind == "file")
    xa = sum(len(v) for e in entries.values() for v in e.xattrs.values())
    n = len(entries)
    need_bytes = data + (data // 6) + xa + n * 4096 + (24 << 20)
    blocks = (need_bytes + BS - 1) // BS
    return (blocks + 15) // 16 * 16


def _run(cmd, env=None):
    e = dict(os.environ)
    e["E2FSPROGS_FAKE_TIME"] = FAKE_TIME
    if env:
        e.update(env)
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=e, check=False, text=True)


def _debugfs(image, script, workdir):
    sp = workdir / (Path(image).stem + "-debugfs.cmds")
    fd = os.open(sp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(script)
    r = _run([str(DEBUGFS), "-w", "-f", str(sp), str(image)])
    if r.returncode != 0:
        raise PackError("debugfs failed rc=%d: %s" % (r.returncode, r.stderr[-400:]))
    return r.stdout + r.stderr


def build_ext4(entries, out_path: Path, work_parent: Path, rebuild_compare=False,
               allow_replace=False, protected=()):
    _validate_entries(entries)
    out_path = Path(out_path)
    work_parent = Path(work_parent)
    need(work_parent.is_dir() and not work_parent.is_symlink(), "work parent invalid")
    _lstat_nonexistent_or_reject(Path(str(out_path) + ".rebuild"), "rebuild output")
    try:
        ost = os.lstat(out_path)
        exists = True
    except FileNotFoundError:
        exists = False
        ost = None
    if exists:
        need(allow_replace, "ext4 output already exists")
        need(stat.S_ISREG(ost.st_mode) and not stat.S_ISLNK(ost.st_mode) and
             ost.st_uid == os.getuid() and ost.st_nlink == 1,
             "ext4 output existing not safe regular")
    blocks = _ext4_size(entries)
    opts = ("^has_journal,^metadata_csum_seed,^orphan_file,^bigalloc,^encrypt,"
            "^verity,^inline_data,^casefold,^quota,^project")
    eopt = ("lazy_itable_init=0,lazy_journal_init=0,nodiscard,hash_seed=" + HASH_SEED)
    work = Path(tempfile.mkdtemp(prefix="adr001-ext4-", dir=str(work_parent)))
    try:
        def make_once(name):
            target = work / name
            need(not target.exists(), "internal work target exists")
            r = _run([str(MKE2FS), "-q", "-t", "ext4", "-b", str(BS),
                      "-I", "256", "-O", opts, "-E", eopt, "-L", FS_LABEL,
                      "-U", FS_UUID, "-F", str(target), str(blocks)])
            if r.returncode != 0:
                raise PackError("mke2fs failed: " + r.stderr[-400:])
            assets = work / ("assets-" + name)
            assets.mkdir(mode=0o700)
            cmds = ["set_current_time " + FAKE_TIME]
            xc = [0]

            def asset(aname, data):
                p = assets / aname
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                return p

            def meta_cmds(path, e, links=1, include_links=True):
                mode = stat.S_IMODE(e.mode)
                fmt = stat.S_IFMT(e.mode)
                typebits = {stat.S_IFDIR: 0o040000, stat.S_IFREG: 0o100000,
                            stat.S_IFLNK: 0o120000}[fmt]
                out = ["sif %s mode 0%o" % (path, typebits | mode),
                       "sif %s uid %d" % (path, e.uid),
                       "sif %s gid %d" % (path, e.gid)]
                if include_links and links > 1:
                    out.append("sif %s links_count %d" % (path, links))
                return out

            def xattr_cmds(path, e):
                out = []
                for name, val in sorted(e.xattrs.items()):
                    ap = asset("x%06d.bin" % xc[0], val)
                    xc[0] += 1
                    out.append("ea_set -f %s %s %s" % (ap, path, name))
                return out

            dirs = sorted([p for p, e in entries.items()
                           if e.kind == "dir" and p != "/"],
                          key=lambda x: (x.count("/"), x))
            for p in dirs:
                e = entries[p]
                cmds.append("mkdir " + p)
                cmds += meta_cmds(p, e, include_links=False)
                cmds += xattr_cmds(p, e)
            groups = {}
            for p, e in sorted(entries.items()):
                if e.kind not in ("file", "symlink"):
                    continue
                key = ("real", e.src, e.nid) if e.kind == "file" else ("uniq", p)
                groups.setdefault(key, []).append(p)
            ai = 0
            for key, paths in sorted(groups.items(), key=lambda kv: kv[1][0]):
                paths = sorted(paths)
                e = entries[paths[0]]
                if e.kind == "symlink":
                    cmds.append("symlink %s %s" % (paths[0], e.content().decode()))
                    for extra in paths[1:]:
                        cmds.append("ln %s %s" % (paths[0], extra))
                    cmds += meta_cmds(paths[0], e, links=len(paths))
                else:
                    ap = asset("f%05d.bin" % ai, e.content())
                    ai += 1
                    cmds.append("write %s %s" % (ap, paths[0]))
                    for extra in paths[1:]:
                        cmds.append("ln %s %s" % (paths[0], extra))
                    cmds += meta_cmds(paths[0], e, links=len(paths))
                cmds += xattr_cmds(paths[0], e)
            cmds += meta_cmds("/", entries["/"], include_links=False)
            cmds += xattr_cmds("/", entries["/"])
            _debugfs(target, "\n".join(cmds) + "\n", work)
            return target

        target = make_once("out.ext4")
        os.chmod(target, 0o600)
        result = {"path_bytes": target.stat().st_size,
                  "sha256": sha256_file(target), "blocks": blocks,
                  "e2fsck": verify_e2fsck(target)}
        readback = verify_readback(entries, target, work)
        result["readback"] = readback
        if rebuild_compare:
            alt = make_once("rebuild.ext4")
            os.chmod(alt, 0o600)
            alt_sha = sha256_file(alt)
            result["rebuild_sha256"] = alt_sha
            result["rebuild_identical"] = (alt_sha == result["sha256"])
            need(result["rebuild_identical"], "rebuild not byte-identical")
        _atomic_publish(target, out_path, allow_replace=allow_replace,
                        protected=protected)
        need(sha256_file(out_path) == result["sha256"], "published output digest")
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def verify_e2fsck(image: Path):
    r = _run([str(E2FSCK), "-fn", str(image)])
    if r.returncode != 0:
        raise PackError("e2fsck -fn failed rc=%d: %s %s" %
                        (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    return {"exit": 0, "clean": "clean" in r.stdout.lower() or
            "WARNING" not in r.stdout}


def _stat_one(image, path):
    r = _run([str(DEBUGFS), "-R", "stat " + path, str(image)])
    text = r.stdout + r.stderr
    m = re.search(r"Type:\s+(\w+)", text)
    need(m is not None, "no stat for " + path)
    kind = m.group(1)
    m = re.search(r"Mode:\s+0?(\d+)", text)
    need(m is not None, "no mode for " + path)
    mode_val = int(m.group(1), 8)
    m = re.search(r"User:\s+(\d+)\s+Group:\s+(\d+)", text)
    need(m is not None, "no uid/gid for " + path)
    uid, gid = int(m.group(1)), int(m.group(2))
    m = re.search(r"Links:\s+(\d+)", text)
    links = int(m.group(1)) if m else 1
    m = re.search(r"Inode:\s+(\d+)", text)
    ino = int(m.group(1))
    m = re.search(r"Size:\s+(\d+)", text)
    size = int(m.group(1)) if m else 0
    m = re.search(r'Fast link dest:\s+"(.*)"', text)
    link = m.group(1) if m else None
    return {"kind": kind, "mode": mode_val, "uid": uid, "gid": gid,
            "links": links, "ino": ino, "size": size, "fast_link": link}


def _ea_list(image, path):
    r = _run([str(DEBUGFS), "-R", "ea_list " + path, str(image)])
    text = r.stdout + r.stderr
    names = {}
    for line in text.splitlines():
        m = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*\((\d+)\)(?:\s*=\s*.*)?$", line)
        if m:
            names[m.group(1)] = int(m.group(2))
    return names


def _ea_get(image, path, name, tmpfile):
    if tmpfile.exists():
        tmpfile.unlink()
    r = _run([str(DEBUGFS), "-R",
              "ea_get -f %s %s %s" % (tmpfile, path, name), str(image)])
    if r.returncode != 0 or not tmpfile.exists():
        raise PackError("ea_get failed %s %s" % (path, name))
    return tmpfile.read_bytes()


def verify_readback(entries, image: Path, workdir: Path):
    workdir = Path(workdir)
    readback_dir = workdir / "readback"
    need(not readback_dir.exists(), "readback temp exists")
    readback_dir.mkdir(mode=0o700)
    kind_map = {"dir": "directory", "file": "regular", "symlink": "symlink"}
    groups = {}
    for p, e in entries.items():
        if e.kind == "file":
            key = ("real", e.src, e.nid)
        else:
            key = ("uniq", p)
        groups.setdefault(key, []).append(p)
    checked = 0
    for p, e in sorted(entries.items()):
        st = _stat_one(image, p)
        need(st["kind"] == kind_map[e.kind], "readback kind mismatch " + p)
        need(stat.S_IMODE(e.mode) == stat.S_IMODE(st["mode"]),
             "readback mode mismatch %s got %o want %o" %
             (p, st["mode"], stat.S_IMODE(e.mode)))
        need((e.uid, e.gid) == (st["uid"], st["gid"]),
             "readback uid/gid mismatch " + p)
        if e.kind == "symlink":
            want = e.content().decode("utf-8")
            got_link = st["fast_link"]
            if got_link is None:
                dump = readback_dir / ("l%06d.bin" % checked)
                r = _run([str(DEBUGFS), "-R", "dump %s %s" % (p, dump), str(image)])
                need(r.returncode == 0 and dump.exists(), "readback slow-symlink dump failed " + p)
                got_link = dump.read_bytes().decode("utf-8")
                dump.unlink()
            need(got_link == want,
                 "readback symlink target mismatch " + p)
        if e.kind == "file":
            key = ("real", e.src, e.nid)
            first = sorted(groups[key])[0]
            if p == first:
                need(st["links"] == len(groups[key]),
                     "readback link count mismatch %s got %d want %d" %
                     (p, st["links"], len(groups[key])))
            else:
                need(st["ino"] == _stat_one(image, first)["ino"],
                     "readback hardlink inode mismatch " + p)
            dump = readback_dir / ("d%06d.bin" % checked)
            r = _run([str(DEBUGFS), "-R", "dump %s %s" % (p, dump), str(image)])
            need(r.returncode == 0 and dump.exists(), "readback dump failed " + p)
            got = dump.read_bytes()
            need(got == e.content(), "readback content mismatch " + p)
            dump.unlink()
        ea_names = _ea_list(image, p)
        need(set(ea_names) == set(e.xattrs),
             "readback xattr name set mismatch " + p)
        for name, val in sorted(e.xattrs.items()):
            tmp = readback_dir / "x.bin"
            got = _ea_get(image, p, name, tmp)
            need(got == val, "readback xattr value mismatch %s %s" % (p, name))
            tmp.unlink()
        checked += 1
    shutil.rmtree(readback_dir, ignore_errors=True)
    return {"entries_checked": checked, "metadata_ok": True,
            "content_ok": True, "xattr_raw_ok": True, "symlink_ok": True,
            "hardlink_ok": True}


def sanitized_manifest(entries, elfs, unresolved, search, build_result,
                       source_images, gradient, packed_missing=()):
    rows = []
    for p in sorted(entries):
        e = entries[p]
        row = {"path": p, "kind": e.kind, "mode": "0%o" % e.mode,
               "perm": "0%03o" % stat.S_IMODE(e.mode),
               "uid": e.uid, "gid": e.gid, "nlink": e.nlink,
               "source": e.src, "nid": e.nid,
               "xattrs": [{"name": k, "bytes": len(v), "sha256": sha256_bytes(v)}
                          for k, v in sorted(e.xattrs.items())]}
        if e.kind in ("file", "symlink"):
            data = e.content()
            row["bytes"] = len(data)
            row["sha256"] = sha256_bytes(data)
        rows.append(row)
    return {
        "schema": "adr001-pack-v2",
        "evidence_scope": "LAB_ONLY_NOT_DEVICE_EVIDENCE",
        "source_images": source_images,
        "search_paths": search,
        "required_mount_dirs": list(REQUIRED_MOUNT_DIRS),
        "unresolved": unresolved,
        "packed_view_missing": list(packed_missing),
        "elfs": sorted(elfs.values(), key=lambda x: x["path"]),
        "elf_count": len(elfs),
        "elf_total_bytes": sum(x["size"] for x in elfs.values()),
        "gradient_five_program": gradient,
        "root_symlinks": {p: entries[p].content().decode()
                          for p in sorted(entries)
                          if entries[p].kind == "symlink" and p.count("/") == 1},
        "entries_count": len(rows),
        "entries_bytes": sum(r.get("bytes", 0) for r in rows),
        "hardlink_groups": len({(e.src, e.nid) for e in entries.values()
                                if e.kind == "file" and e.nlink > 1}),
        "capability_xattr_count": sum(1 for e in entries.values()
                                      if "security.capability" in e.xattrs),
        "entries": rows,
        "ext4": build_result,
        "e2fsck": build_result["e2fsck"],
    }


def gradient_stats(root: LogicalRoot):
    groups = {
        "watchdog_service": ["/system/bin/watchdog_service"],
        "ueventd": ["/system/bin/ueventd"],
        "hilogd": ["/system/bin/hilogd"],
        "hilogd+hilog": ["/system/bin/hilogd", "/system/bin/hilog"],
        "init+4": list(CORE_PROGRAMS),
    }
    out = {}
    for label, progs in groups.items():
        _entries, elfs, unres, _ = resolve_program_closure(root, progs)
        out[label] = {"elfs": len(elfs), "libs": len(elfs) - len(progs),
                      "bytes": sum(x["size"] for x in elfs.values()),
                      "unresolved": unres}
    return out


def audit_l53(img_root: Path = L53_IMAGES):
    pins = verify_source_images(img_root)
    with ErofsImage(str(Path(img_root) / "system.img")) as S, \
         ErofsImage(str(Path(img_root) / "vendor.img")) as V:
        root = LogicalRoot(S, V)
        probes = {}
        for p in CORE_PROGRAMS + ("/system/etc/init.cfg",):
            ino = S.lookup(p)
            probes[p] = {
                "perm": "0%03o" % stat.S_IMODE(ino.mode),
                "uid": ino.uid, "gid": ino.gid, "bytes": ino.size,
                "nlink": ino.nlink,
                "xattrs": [{"name": k, "bytes": len(v),
                            "sha256": sha256_bytes(v),
                            "trailing_nul": v.endswith(b"\x00")}
                           for k, v in sorted(ino.xattrs.items())],
            }
        mount_dirs = {}
        for p in REQUIRED_MOUNT_DIRS:
            ino = S.lookup(p)
            mount_dirs[p] = {
                "kind": "dir" if stat.S_ISDIR(ino.mode) else "other",
                "perm": "0%03o" % stat.S_IMODE(ino.mode),
                "uid": ino.uid, "gid": ino.gid,
                "xattrs": [{"name": k, "bytes": len(v),
                            "sha256": sha256_bytes(v),
                            "trailing_nul": v.endswith(b"\x00")}
                           for k, v in sorted(ino.xattrs.items())],
            }
        bins = S.dir_entries(S.lookup("/system/bin"))
        reg = 0
        caps = []
        for name, (nid, _ft) in sorted(bins.items()):
            ino = S.inode(nid)
            if stat.S_ISREG(ino.mode):
                reg += 1
                if "security.capability" in ino.xattrs:
                    v = ino.xattrs["security.capability"]
                    caps.append({"basename_sha256": sha256_bytes(name.encode()),
                                 "bytes": len(v), "sha256": sha256_bytes(v)})
        vbins = V.dir_entries(V.lookup("/bin"))
        vreg = 0
        pairs = {}
        for name, (nid, _ft) in sorted(vbins.items()):
            ino = V.inode(nid)
            if stat.S_ISREG(ino.mode):
                vreg += 1
                k = "%d:%d" % (ino.uid, ino.gid)
                pairs[k] = pairs.get(k, 0) + 1
        grad = gradient_stats(root)
        return {
            "schema": "adr001-l53-audit-v2",
            "source_images": pins,
            "system_paths": len(S.by_path), "vendor_paths": len(V.by_path),
            "probes": probes,
            "mount_dirs": mount_dirs,
            "system_bin_top_regular": reg,
            "system_bin_caps": caps,
            "vendor_bin_top_regular": vreg,
            "vendor_bin_uid_gid": pairs,
            "gradient_five_program": grad,
        }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--audit", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--private-dir")
    ap.add_argument("--manifest")
    ap.add_argument("--rebuild-compare", action="store_true")
    ap.add_argument("--images-dir", default=str(L53_IMAGES))
    args = ap.parse_args(argv)
    if args.audit:
        print(json.dumps(audit_l53(Path(args.images_dir)),
                         ensure_ascii=False, indent=1, sort_keys=True))
        return 0
    need(args.out and args.private_dir and args.manifest,
         "build requires --out --private-dir --manifest")
    imgdir = Path(args.images_dir)
    pins = verify_source_images(imgdir)
    inputs = [imgdir / "system.img", imgdir / "vendor.img"]
    private_dir = prepare_private_dir(Path(args.private_dir), inputs)
    out = ensure_private_out(private_dir, Path(args.out), inputs)
    entries, elfs, unresolved, search, missing, gradient = build_closure(imgdir)
    need(not unresolved and not missing, "closure not closed")
    res = build_ext4(entries, out, private_dir,
                     rebuild_compare=args.rebuild_compare,
                     allow_replace=False, protected=inputs)
    m = sanitized_manifest(entries, elfs, unresolved, search, res, pins,
                           gradient, missing)
    txt = json.dumps(m, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    safe_write_manifest(Path(args.manifest), txt,
                        protected=inputs + [out],
                        allow_replace=False)
    print(json.dumps({k: m[k] for k in (
        "elf_count", "elf_total_bytes", "entries_count", "entries_bytes",
        "capability_xattr_count", "e2fsck", "ext4")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (PackError, ErofsError) as exc:
        print("ADR001_PACK_ERROR: %s" % exc, file=sys.stderr)
        sys.exit(2)
