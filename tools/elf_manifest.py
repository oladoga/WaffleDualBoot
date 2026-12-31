#!/usr/bin/env python3
"""Read-only ELF / RootFS static analyser (todo.md T13).

Never executes the analysed files, never writes outside `--out`, never touches
ADB.  Output is deterministic: the same tree produces byte-identical JSON.

Hard limits are enforced before reading a file:
  * single file > 64 MiB
  * cumulative scan > 256 MiB
  * symlink escaping the input root, device nodes, FIFOs, sockets
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import struct
import sys
from pathlib import Path

MAX_FILE = 64 << 20
MAX_TOTAL = 256 << 20
SCHEMA_VERSION = "1.0"

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_TLS = 7
PT_GNU_PROPERTY = 0x6474E553

DT_NULL = 0
DT_NEEDED = 1
DT_PLTRELSZ = 2
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_REL = 17
DT_RELSZ = 18
DT_RELENT = 19
DT_PLTREL = 20
DT_JMPREL = 23
DT_RUNPATH = 29
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_VERNEED = 0x6FFFFFFE
DT_VERNEEDNUM = 0x6FFFFFFF
DT_RELR = 0x24
DT_RELRSZ = 0x23
DT_RELRENT = 0x25
DT_ANDROID_RELA = 0x60000011
DT_ANDROID_RELASZ = 0x60000012
# bionic/LLD emits RELR with Android-specific tag numbers, not the generic 0x24.
DT_ANDROID_RELR = 0x6FFFE000
DT_ANDROID_RELRSZ = 0x6FFFE001
DT_ANDROID_RELRENT = 0x6FFFE003

RELOC_NAMES = {
    0: "R_AARCH64_NONE",
    257: "R_AARCH64_ABS64",
    258: "R_AARCH64_ABS32",
    1024: "R_AARCH64_COPY",
    1025: "R_AARCH64_GLOB_DAT",
    1026: "R_AARCH64_JUMP_SLOT",
    1027: "R_AARCH64_RELATIVE",
    1028: "R_AARCH64_TLS_DTPMOD64",
    1029: "R_AARCH64_TLS_DTPREL64",
    1030: "R_AARCH64_TLS_TPREL64",
    1031: "R_AARCH64_TLSDESC",
    1032: "R_AARCH64_IRELATIVE",
}

FEATURES = {
    "binder": b"/dev/binder",
    "access_token": b"/dev/access_token",
    "hdf": b"/dev/hdf",
    "mount": b"mount",
    "reboot": b"reboot",
    "init_module": b"init_module",
    "ptrace": b"ptrace",
    "seccomp": b"seccomp",
    "proc_sys": b"/proc/sys",
}

ELF_TYPES = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
MACHINES = {0x03: "x86", 0x28: "ARM", 0x3E: "x86-64", 0xB7: "AArch64", 0xF3: "RISC-V"}


class Blocked(Exception):
    pass


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def _cstr(blob: bytes, start: int, limit: int) -> str:
    end = blob.find(b"\x00", start, start + limit)
    if end < 0:
        end = start + limit
    return blob[start:end].decode("utf-8", "replace")


def _map_vaddr(loads, addr):
    for seg in loads:
        if seg["vaddr"] <= addr < seg["vaddr"] + seg["filesz"]:
            return seg["offset"] + (addr - seg["vaddr"])
    return None


def parse_elf(data: bytes) -> dict:
    if data[:4] != b"\x7fELF":
        raise ValueError("not ELF")
    if len(data) < 64:
        raise ValueError("truncated ELF header")
    ei_class, ei_data = data[4], data[5]
    if ei_class != 2 or ei_data != 1:
        return {
            "elf_class": "ELF64" if ei_class == 2 else "ELF32",
            "endianness": "little" if ei_data == 1 else "big",
            "machine": "unknown",
            "elf_type": "OTHER",
            "entry": "unknown",
            "pt_interp": None,
            "load_segments": [],
            "dt_needed": [],
            "soname": None,
            "runpath_rpath": [],
            "symbol_versions": [],
            "tls_segment": False,
            "reloc_summary": {"total": 0, "types": []},
            "gnu_properties": [],
            "features": {k: False for k in FEATURES},
        }

    e_type = _u16(data, 16)
    e_machine = _u16(data, 18)
    e_entry = _u64(data, 24)
    e_phoff = _u64(data, 32)
    e_phentsize = _u16(data, 54)
    e_phnum = _u16(data, 56)

    loads, interp_off, dyn_off, dyn_size, tls = [], None, None, 0, False
    note_ranges = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(data):
            break
        p_type = _u32(data, off)
        p_offset = _u64(data, off + 8)
        p_vaddr = _u64(data, off + 16)
        p_filesz = _u64(data, off + 32)
        p_align = _u64(data, off + 48)
        if p_type == PT_LOAD:
            flags = _u32(data, off + 4)
            text = "".join(
                c for bit, c in ((4, "R"), (2, "W"), (1, "E")) if flags & bit
            )
            loads.append(
                {
                    "offset": p_offset,
                    "vaddr": p_vaddr,
                    "filesz": p_filesz,
                    "flags": text.ljust(3, "-"),
                    "align": p_align,
                    "rwx": (flags & 7) == 7,
                }
            )
        elif p_type == PT_INTERP:
            interp_off = (p_offset, p_filesz)
        elif p_type == PT_DYNAMIC:
            dyn_off, dyn_size = p_offset, p_filesz
        elif p_type == PT_TLS:
            tls = True
        elif p_type in (PT_NOTE, PT_GNU_PROPERTY):
            note_ranges.append((p_offset, p_filesz))

    pt_interp = None
    if interp_off and interp_off[0] + interp_off[1] <= len(data):
        pt_interp = data[interp_off[0]: interp_off[0] + interp_off[1]].split(b"\x00")[0].decode("utf-8", "replace")

    needed, soname, paths = [], None, []
    strtab = strsz = None
    relocs = []
    verneed = []
    dyns = []
    if dyn_off and dyn_off + dyn_size <= len(data):
        for j in range(dyn_size // 16):
            tag = struct.unpack_from("<q", data, dyn_off + j * 16)[0]
            val = _u64(data, dyn_off + j * 16 + 8)
            if tag == DT_NULL:
                break
            dyns.append((tag, val))
    by_tag = {}
    for tag, val in dyns:
        by_tag.setdefault(tag, val)
    strtab = by_tag.get(DT_STRTAB)
    strsz = by_tag.get(DT_STRSZ)
    if strtab is not None:
        strtab_off = _map_vaddr(loads, strtab)
        if strtab_off is not None:
            for tag, val in dyns:
                if tag == DT_NEEDED:
                    needed.append(_cstr(data, strtab_off + val, strsz or len(data)))
                elif tag == DT_SONAME:
                    soname = _cstr(data, strtab_off + val, strsz or len(data))
                elif tag in (DT_RPATH, DT_RUNPATH):
                    paths.extend(p for p in _cstr(data, strtab_off + val, strsz or len(data)).split(":") if p)
            if DT_VERNEED in by_tag:
                vn = _map_vaddr(loads, by_tag[DT_VERNEED])
                count = by_tag.get(DT_VERNEEDNUM, 0)
                for _ in range(count):
                    if vn is None or vn + 16 > len(data):
                        break
                    vn_cnt = _u16(data, vn + 2)
                    vn_aux = _u32(data, vn + 8)
                    vn_next = _u32(data, vn + 12)
                    aux = vn + vn_aux
                    for _ in range(vn_cnt):
                        if aux + 16 > len(data):
                            break
                        verneed.append(_cstr(data, strtab_off + _u32(data, aux + 8), strsz or len(data)))
                        nxt = _u32(data, aux + 12)
                        if not nxt:
                            break
                        aux += nxt
                    if not vn_next:
                        break
                    vn += vn_next

    for tag, size_tag, ent_tag in ((DT_RELA, DT_RELASZ, DT_RELAENT), (DT_REL, DT_RELSZ, DT_RELENT)):
        base = _map_vaddr(loads, by_tag.get(tag, 0)) if tag in by_tag else None
        size = by_tag.get(size_tag, 0)
        ent = by_tag.get(ent_tag, 24)
        if base is not None and ent:
            for k in range(min(size // ent, 200000)):
                info = _u64(data, base + k * ent + 8)
                relocs.append(info & 0xFFFFFFFF)
    jmprel = by_tag.get(DT_JMPREL)
    if jmprel is not None:
        base = _map_vaddr(loads, jmprel)
        size = by_tag.get(DT_PLTRELSZ, 0)
        ent = 24 if by_tag.get(DT_PLTREL) == DT_RELA else 16
        if base is not None:
            for k in range(min(size // ent, 200000)):
                info = _u64(data, base + k * ent + 8)
                relocs.append(info & 0xFFFFFFFF)

    counts = {}
    for t in relocs:
        counts[t] = counts.get(t, 0) + 1
    relr_count = 0
    relr_pairs = (
        (DT_RELR, DT_RELRSZ),
        (DT_ANDROID_RELR, DT_ANDROID_RELRSZ),
    )
    for base_tag, size_tag in relr_pairs:
        if base_tag not in by_tag:
            continue
        base = _map_vaddr(loads, by_tag[base_tag])
        size = by_tag.get(size_tag, 0)
        if base is None:
            continue
        for k in range(min(size // 8, 200000)):
            if base + 8 * k + 8 > len(data):
                break
            word = _u64(data, base + 8 * k)
            # A bitmap word's LSB is the marker, not a relocation.
            relr_count += (word >> 1).bit_count() if (word & 1) else 1
    reloc_types = [
        {"type": RELOC_NAMES.get(t, f"type_{t}"), "count": n}
        for t, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    if relr_count:
        reloc_types.append({"type": "R_AARCH64_RELR", "count": relr_count})

    props = []
    for off, size in note_ranges:
        if off + size > len(data) or size == 0:
            continue
        pos = off
        while pos + 12 <= off + size:
            namesz = _u32(data, pos)
            descsz = _u32(data, pos + 4)
            ntype = _u32(data, pos + 8)
            name = data[pos + 12: pos + 12 + namesz].rstrip(b"\x00")
            dstart = pos + 12 + ((namesz + 3) & ~3)
            if name == b"GNU" and ntype == 5:
                q = dstart
                while q + 8 <= dstart + descsz:
                    ptype = _u32(data, q)
                    psz = _u32(data, q + 4)
                    if ptype == 0xC0000000 and psz >= 4 and q + 8 + 4 <= len(data):
                        bits = _u32(data, q + 8)
                        props.append(f"AARCH64_FEATURE_1={bits:#x}")
                    elif ptype == 0xC0000001:
                        props.append("AARCH64_PAUTH")
                    else:
                        props.append(f"GNU_PROPERTY_{ptype:#x}")
                    q += 8 + ((psz + 7) & ~7)
            pos = dstart + ((descsz + 3) & ~3)

    features = {k: (pat in data) for k, pat in FEATURES.items()}

    return {
        "elf_class": "ELF64",
        "endianness": "little",
        "machine": MACHINES.get(e_machine, f"machine_{e_machine}"),
        "elf_type": ELF_TYPES.get(e_type, "OTHER"),
        "entry": f"0x{e_entry:x}",
        "pt_interp": pt_interp,
        "load_segments": loads,
        "dt_needed": sorted(set(needed)),
        "soname": soname,
        "runpath_rpath": sorted(set(paths)),
        "symbol_versions": sorted(set(verneed)),
        "tls_segment": tls,
        "reloc_summary": {"total": len(relocs) + relr_count, "types": reloc_types},
        "gnu_properties": sorted(set(props)),
        "features": features,
    }


def check_relative(rel: str) -> None:
    """Reject `..` before any filesystem access; a scan root must stay closed."""
    if ".." in Path(rel).parts:
        raise Blocked(f"dot-dot path: {rel}")


def _kind(data: bytes) -> str:
    if data[:4] == b"\x7fELF":
        return "elf"
    if not data:
        return "other"
    printable = sum(1 for b in data[:4096] if 9 <= b <= 13 or 32 <= b < 127)
    if printable / min(len(data), 4096) > 0.95:
        return "text"
    return "data"


def _relative(root: Path, full: Path) -> str:
    return "/" + str(full.relative_to(root)).replace(os.sep, "/")


def _within(root: Path, target: Path) -> bool:
    try:
        target.relative_to(root)
        return True
    except ValueError:
        return False


def scan(root: Path, max_file: int, max_total: int, strict: bool) -> dict:
    root = root.resolve()
    if not root.is_dir():
        raise Blocked(f"input root is not a directory: {root}")
    files, skipped = [], []
    total = 0

    def onerror(exc: OSError) -> None:
        if strict:
            raise Blocked(f"unreadable path: {exc.filename}")
        try:
            rel = _relative(root, Path(exc.filename).resolve())
        except (TypeError, ValueError):
            rel = "/?"
        skipped.append({"path": rel, "reason": "UNREADABLE"})

    for dirpath, dirnames, filenames in os.walk(
        root, followlinks=False, onerror=onerror
    ):
        dirnames.sort()
        # os.walk does not descend into symlinked directories, but it still
        # lists them.  Record them (and reject escapes in strict mode); never
        # follow them, because a hostile tree can point outside the root.
        for name in list(dirnames):
            full = Path(dirpath) / name
            rel = _relative(root, full)
            check_relative(rel)
            try:
                st = full.lstat()
            except OSError:
                skipped.append({"path": rel, "reason": "UNREADABLE"})
                if strict:
                    raise Blocked(f"unreadable path: {rel}")
                dirnames.remove(name)
                continue
            if stat.S_ISLNK(st.st_mode):
                escaped = not _within(root, full.resolve())
                skipped.append(
                    {
                        "path": rel,
                        "reason": "SYMLINK_ESCAPE" if escaped else "NOT_REGULAR",
                    }
                )
                if escaped and strict:
                    raise Blocked(f"symlink escape at {rel}")
                dirnames.remove(name)
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = _relative(root, full)
            check_relative(rel)
            try:
                st = full.lstat()
            except OSError:
                skipped.append({"path": rel, "reason": "UNREADABLE"})
                if strict:
                    raise Blocked(f"unreadable path: {rel}")
                continue
            if stat.S_ISLNK(st.st_mode):
                target = full.resolve()
                escaped = not _within(root, target)
                skipped.append(
                    {
                        "path": rel,
                        "reason": "SYMLINK_ESCAPE" if escaped else "NOT_REGULAR",
                    }
                )
                if escaped and strict:
                    raise Blocked(f"symlink escape at {rel}")
                # In-tree symlinks are recorded, never followed: a real
                # /system tree contains many and they must not abort a scan.
                continue
            if not stat.S_ISREG(st.st_mode):
                skipped.append({"path": rel, "reason": "NOT_REGULAR"})
                if strict:
                    raise Blocked(f"non-regular file at {rel}")
                continue
            if st.st_size > max_file:
                skipped.append({"path": rel, "reason": "TOO_LARGE"})
                if strict:
                    raise Blocked(f"file too large: {rel}")
                continue
            if total + st.st_size > max_total:
                skipped.append({"path": rel, "reason": "TOO_LARGE"})
                if strict:
                    raise Blocked(f"scan budget exceeded at {rel}")
                continue
            fd = None
            try:
                fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                fst = os.fstat(fd)
                changed = (
                    not stat.S_ISREG(fst.st_mode)
                    or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino)
                )
                if not changed:
                    with os.fdopen(fd, "rb") as fh:
                        fd = None
                        data = fh.read()
                    changed = len(data) != fst.st_size
                if changed:
                    skipped.append({"path": rel, "reason": "CHANGED_DURING_SCAN"})
                    if strict:
                        raise Blocked(f"file changed during scan: {rel}")
                    continue
            except Blocked:
                raise
            except OSError:
                skipped.append({"path": rel, "reason": "UNREADABLE"})
                if strict:
                    raise Blocked(f"unreadable file: {rel}")
                continue
            finally:
                if fd is not None:
                    os.close(fd)
            total += len(data)
            kind = _kind(data)
            entry = {
                "path": rel,
                "bytes": len(data),
                "mode": f"{stat.S_IMODE(st.st_mode):04o}",
                "sha256": hashlib.sha256(data).hexdigest(),
                "kind": kind,
            }
            if kind == "elf":
                try:
                    entry["elf"] = parse_elf(data)
                except (ValueError, struct.error, IndexError):
                    # ELF magic but unusable headers: record the bytes only.
                    entry["kind"] = "other"
            files.append(entry)

    files.sort(key=lambda e: e["path"])
    root_hash = hashlib.sha256(
        "".join(f"{e['path']}\0{e['bytes']}\0{e['sha256']}\n" for e in files).encode()
    ).hexdigest()
    return {
        "schema_version": SCHEMA_VERSION,
        "input_root_hash": root_hash,
        "limits": {
            "max_file_bytes": max_file,
            "max_total_bytes": max_total,
            "scanned_files": len(files),
            "scanned_bytes": total,
            "skipped": sorted(skipped, key=lambda s: (s["path"], s["reason"])),
        },
        "files": files,
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--out", type=Path)
    p.add_argument("--source-kind", default="COMMERCIAL_SAMPLE", choices=["PUBLIC_FIXTURE", "COMMERCIAL_SAMPLE"])
    p.add_argument("--sample-id", default=None)
    p.add_argument("--max-file-bytes", type=int, default=MAX_FILE)
    p.add_argument("--max-total-bytes", type=int, default=MAX_TOTAL)
    p.add_argument("--allow-skip", action="store_true", help="record oversize/non-regular entries instead of failing")
    p.add_argument("--pretty", action="store_true", default=True)
    args = p.parse_args(argv)

    try:
        manifest = scan(args.root, args.max_file_bytes, args.max_total_bytes, strict=not args.allow_skip)
    except Blocked as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 20
    except OSError as exc:
        print(f"IO_ERROR: {exc}", file=sys.stderr)
        return 30

    manifest["source_kind"] = args.source_kind
    if args.sample_id:
        manifest["sample_id"] = args.sample_id
    ordered = {k: manifest[k] for k in ("schema_version", "sample_id", "source_kind", "input_root_hash", "limits", "files") if k in manifest}
    text = json.dumps(ordered, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        args.out.write_text(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
