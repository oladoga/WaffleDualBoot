#!/usr/bin/env python3
"""Bounded, read-only extractor for Huawei `update.bin` OTA containers.

Safety properties (see todo.md T14/T15):
  * never writes outside `--out`;
  * refuses to write into a git work tree;
  * streams in <= 1 MiB chunks, never loads a component into memory;
  * validates magic, record count, `data0 + sum(size) == member size`
    before writing a single byte;
  * hashes every extracted component while streaming;
  * supports `--list` and `--verify` without writing anything.

Container layout (reverse-engineered from the public packages, validated by
`data0 + sum(component sizes) == update.bin size`):

    0x00  header
    0x0c  b"hisi"
    0xb2  uint16 little-endian component-table length (must be % 87 == 0)
    0xb4  component records, 87 bytes each:
            47 B  NUL-terminated name
             8 B  uint64 little-endian size
    then  16 B + 2 B type + hash blob, then the payload at `data0`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

MAGIC_OFFSET = 12
TABLE_LEN_OFFSET = 178
TABLE_OFFSET = 180
RECORD_LEN = 87
NAME_LEN = 47
CHUNK = 1 << 20
MAX_COMPONENTS = 512
NAME_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_BLOCKED = 20
EXIT_IO = 30


class Blocked(Exception):
    """Container or target rejected by a validation gate."""


@dataclass(frozen=True)
class Component:
    index: int
    name: str
    size: int
    offset: int


@dataclass(frozen=True)
class Layout:
    data0: int
    payload_end: int
    components: tuple[Component, ...]


def _read_exact(stream, n: int) -> bytes:
    buf = stream.read(n)
    if len(buf) != n:
        raise Blocked(f"short read: wanted {n}, got {len(buf)}")
    return buf


def parse_layout(head: bytes, member_size: int) -> Layout:
    if len(head) < TABLE_OFFSET:
        raise Blocked("header shorter than 180 bytes")
    if head[MAGIC_OFFSET:MAGIC_OFFSET + 4] != b"hisi":
        raise Blocked("magic is not b'hisi'")

    table_len = int.from_bytes(head[TABLE_LEN_OFFSET:TABLE_LEN_OFFSET + 2], "little")
    if table_len == 0 or table_len % RECORD_LEN:
        raise Blocked(f"component table length {table_len} is not a multiple of 87")
    base = TABLE_OFFSET + table_len
    if base + 40 > len(head):
        raise Blocked("header too short for the declared component table")
    if base + 40 > member_size:
        raise Blocked("component table runs past end of file")

    type2 = int.from_bytes(head[base + 16:base + 18], "little")
    if type2 == 8:
        hash_len = int.from_bytes(head[base + 18:base + 22], "little")
        data0 = base + 16 + 2 + 4 + hash_len
    elif type2 == 6:
        hash_len = int.from_bytes(head[base + 32:base + 36], "little")
        data0 = base + 16 + 18 + 4 + hash_len
    else:
        raise Blocked(f"unsupported hash record type {type2}")

    count = table_len // RECORD_LEN
    if count > MAX_COMPONENTS:
        raise Blocked(f"implausible component count {count}")

    components: list[Component] = []
    offset = data0
    seen: set[str] = set()
    for index in range(count):
        start = TABLE_OFFSET + index * RECORD_LEN
        record = head[start:start + RECORD_LEN]
        if len(record) != RECORD_LEN:
            raise Blocked(f"component record {index} truncated")
        raw_name = record[:NAME_LEN].split(b"\x00", 1)[0]
        try:
            name = raw_name.decode("ascii")
        except UnicodeDecodeError:
            raise Blocked(f"component record {index} has a non-ASCII name")
        name = name.lstrip("/")
        if not NAME_RE.fullmatch(name):
            raise Blocked(f"component record {index} has an unsafe name {name!r}")
        if name in seen:
            raise Blocked(f"duplicate component name {name!r}")
        seen.add(name)
        size = int.from_bytes(record[NAME_LEN:NAME_LEN + 8], "little")
        components.append(Component(index, name, size, offset))
        offset += size

    payload_end = offset
    if payload_end != member_size:
        raise Blocked(
            f"layout mismatch: data0+sum(size)={payload_end}, file={member_size}"
        )
    if data0 < TABLE_OFFSET or data0 > member_size:
        raise Blocked(f"payload start {data0} outside file")
    return Layout(data0, payload_end, tuple(components))


def _read_layout(zf: zipfile.ZipFile, member: zipfile.ZipInfo) -> Layout:
    with zf.open(member) as stream:
        head = _read_exact(stream, min(member.file_size, TABLE_OFFSET + 64 * 1024))
    return parse_layout(head, member.file_size)


def _open_member(zf: zipfile.ZipFile, member: zipfile.ZipInfo):
    return zf.open(member)


def list_components(zip_path: Path) -> tuple[Layout, str]:
    with zipfile.ZipFile(zip_path) as zf:
        member = _member(zf)
        layout = _read_layout(zf, member)
        return layout, member.filename


def _member(zf: zipfile.ZipFile) -> zipfile.ZipInfo:
    names = [i for i in zf.infolist() if PurePosixPath(i.filename).name == "update.bin"]
    if len(names) != 1:
        raise Blocked(f"expected exactly one update.bin, found {len(names)}")
    member = names[0]
    if member.is_dir():
        raise Blocked("update.bin is a directory entry")
    return member


def extract(
    zip_path: Path,
    out_dir: Path,
    wanted: list[str],
    verify_only: bool = False,
) -> dict:
    if not verify_only:
        _assert_not_in_git(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(zip_path) as zf:
        member = _member(zf)
        layout = _read_layout(zf, member)
        by_name = {c.name: c for c in layout.components}
        missing = [n for n in wanted if n not in by_name]
        if missing:
            raise Blocked(f"unknown components: {', '.join(missing)}")
        selected = sorted((by_name[n] for n in wanted), key=lambda c: c.offset)

        results = []
        with zf.open(member) as stream:
            pos = 0
            for comp in selected:
                if comp.offset < pos:
                    raise Blocked(f"component {comp.name} overlaps previous data")
                _skip(stream, comp.offset - pos)
                pos = comp.offset
                digest = hashlib.sha256()
                written = 0
                target = out_dir / f"{comp.name}.img"
                handle = None if verify_only else target.open("wb")
                try:
                    while written < comp.size:
                        chunk = stream.read(min(CHUNK, comp.size - written))
                        if not chunk:
                            raise Blocked(f"unexpected EOF inside {comp.name}")
                        digest.update(chunk)
                        if handle is not None:
                            handle.write(chunk)
                        written += len(chunk)
                finally:
                    if handle is not None:
                        handle.close()
                if written != comp.size:
                    raise Blocked(f"size mismatch for {comp.name}")
                pos += written
                results.append(
                    {
                        "name": comp.name,
                        "bytes": comp.size,
                        "offset": comp.offset,
                        "sha256": digest.hexdigest(),
                        "written": None if verify_only else str(target.name),
                    }
                )
    return {
        "zip": zip_path.name,
        "update_bin_bytes": member.file_size,
        "data0": layout.data0,
        "components": results,
    }


def _skip(stream, n: int) -> int:
    while n > 0:
        chunk = stream.read(min(CHUNK, n))
        if not chunk:
            raise Blocked("unexpected EOF while seeking")
        n -= len(chunk)
    return 0


def _assert_not_in_git(out_dir: Path) -> None:
    probe = out_dir.resolve()
    for parent in (probe, *probe.parents):
        if (parent / ".git").exists():
            raise Blocked(f"refusing to write inside git work tree: {parent}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--zip", required=True, type=Path, help="outer update_full_base.zip")
    parser.add_argument("--list", action="store_true", help="print the component table")
    parser.add_argument("--verify", action="store_true", help="stream and hash without writing")
    parser.add_argument("--out", type=Path, help="output directory (outside any git work tree)")
    parser.add_argument("--component", action="append", default=[], help="component name, repeatable")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    if not args.list and not args.verify and not args.out:
        parser.error("one of --list, --verify or --out is required")
    if (args.verify or args.out) and not args.component:
        parser.error("--component is required for --verify/--out")

    try:
        if args.list:
            layout, member = list_components(args.zip)
            rows = [
                {"index": c.index, "name": c.name, "bytes": c.size, "offset": c.offset}
                for c in layout.components
            ]
            if args.json:
                print(json.dumps({"member": member, "data0": layout.data0, "components": rows}, indent=2))
            else:
                print(f"{member}: data0={layout.data0} components={len(rows)}")
                for r in rows:
                    print(f"{r['index']:>3} {r['name']:<24} {r['bytes']:>13,} @ {r['offset']:,}")
            return EXIT_OK

        result = extract(args.zip, args.out or Path("."), args.component, verify_only=args.verify)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            for c in result["components"]:
                print(f"{c['name']:<24} {c['bytes']:>13,}  {c['sha256']}")
        return EXIT_OK
    except Blocked as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return EXIT_BLOCKED
    except (OSError, zipfile.BadZipFile) as exc:
        print(f"IO_ERROR: {exc}", file=sys.stderr)
        return EXIT_IO


if __name__ == "__main__":
    sys.exit(main())
