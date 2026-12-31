#!/usr/bin/env python3
"""Deterministic RAM stream frame packer / in-memory verifier (todo.md T07).

The frame is the transport format for the "first byte straight into RAM"
protocol.  It is deliberately boring and fully deterministic:

    header  : magic(8) version(u16) flags(u16) entry_count(u32) payload_bytes(u64)
    entry*  : path_len(u16) mode(u32) size(u64) sha256(32) path(bytes) payload(bytes)
    trailer : end_magic(8) package_sha256(32)

All integers are little-endian and tightly packed.  ``package_sha256`` covers
every byte before the trailer, so the whole package is authenticated end to
end in addition to the per-file digests.

The verifier is pure in-memory: it never writes to disk, never opens the
network, and never touches ADB.  It refuses absolute paths, ``..`` escapes,
empty path components, NUL bytes, duplicate paths, symlinks/devices/FIFOs,
oversized entries, over-budget packages, truncated streams, trailing bytes and
any digest mismatch.  ``decode_stream`` additionally tolerates short reads and
bounds the bytes actually consumed, so a pipe/frame source cannot force an
unbounded allocation.  ``frame_accounting`` keeps payload, whole frame, tmpfs
footprint and receive peak separate; ``encode_status``/``decode_status`` define
the 16-byte launcher handshake.

Limits:
  * default accepted package: 32 MiB (smoke)
  * absolute hard cap: 512 MiB
  * path <= 4095 bytes, one component <= 255 bytes (NAME_MAX)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import stat
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"HOA-RAM\x00"
END_MAGIC = b"HOA-END\x00"
VERSION = 1
FLAGS = 0

HEADER = struct.Struct("<8sHHIQ")
ENTRY = struct.Struct("<HIQ32s")
TRAILER = struct.Struct("<8s32s")
STATUS = struct.Struct("<8sBBHI")

STATUS_MAGIC = b"HOA-STAT"
ST_READY = 0
ST_FAIL = 1
# S0-I prints this exact line after protections are established and before it
# reads the first S1 byte.  It is ASCII on purpose: the shell must not depend on
# binary printf escapes for the pre-launcher handshake.
PROTECTED_LINE = b"HOA-PROTECTED\n"
STAGES = {
    1: "MOUNT_NS",
    2: "PROPAGATION",
    3: "TMPFS",
    4: "RECEIVE_S1",
    5: "VERIFY_S1",
    6: "EXEC_S1",
    7: "S2_FRAME",
    8: "EXEC_S2",
}

DEFAULT_MAX_TOTAL = 32 << 20
HARD_MAX_TOTAL = 512 << 20
MAX_ENTRIES = 4096
MAX_PATH = 4095
MAX_COMPONENT = 255
MAX_MODE = 0o777
PAGE = 4096
CHUNK = 64 << 10

# Stable machine-readable rejection codes.
E_MAGIC = "E_MAGIC"
E_END_MAGIC = "E_END_MAGIC"
E_VERSION = "E_VERSION"
E_FLAGS = "E_FLAGS"
E_COUNT = "E_COUNT"
E_TRUNCATED = "E_TRUNCATED"
E_TRAILING = "E_TRAILING"
E_PATH_LEN = "E_PATH_LEN"
E_PATH_COMPONENT = "E_PATH_COMPONENT"
E_PATH_NUL = "E_PATH_NUL"
E_PATH_ABS = "E_PATH_ABS"
E_PATH_ESCAPE = "E_PATH_ESCAPE"
E_PATH_EMPTY = "E_PATH_EMPTY"
E_PATH_UTF8 = "E_PATH_UTF8"
E_PATH_DUP = "E_PATH_DUP"
E_ENTRY_TYPE = "E_ENTRY_TYPE"
E_MODE = "E_MODE"
E_TOO_LARGE = "E_TOO_LARGE"
E_BUDGET = "E_BUDGET"
E_HASH = "E_HASH"
E_PKG_HASH = "E_PKG_HASH"
E_FRAME_BUDGET = "E_FRAME_BUDGET"
E_READ = "E_READ"
E_STATUS = "E_STATUS"
E_IO = "E_IO"


class StreamError(ValueError):
    """Rejection with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _check_path(path: str) -> None:
    if "\x00" in path:
        raise StreamError(E_PATH_NUL, "NUL byte in entry name")
    if path.startswith("/") or path.startswith("\\"):
        raise StreamError(E_PATH_ABS, path)
    if any(ch in path for ch in ("\\",)):
        raise StreamError(E_PATH_ESCAPE, f"backslash separator: {path}")
    if path == "" or path.endswith("/"):
        raise StreamError(E_PATH_EMPTY, path)
    try:
        raw = path.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise StreamError(E_PATH_UTF8, str(exc)) from exc
    if len(raw) > MAX_PATH:
        raise StreamError(E_PATH_LEN, f"{len(raw)} bytes")
    for part in path.split("/"):
        if part == "":
            raise StreamError(E_PATH_EMPTY, f"empty component: {path}")
        if part in (".", ".."):
            raise StreamError(E_PATH_ESCAPE, f"dot component: {path}")
        if len(part.encode("utf-8")) > MAX_COMPONENT:
            raise StreamError(E_PATH_COMPONENT, f"{part!r} exceeds NAME_MAX")


def _check_mode(mode: int) -> None:
    # The frame stores POSIX permission bits.  A bare 0o644 (no type nibble)
    # means "regular file"; an explicit type must be S_IFREG.  Symlinks,
    # devices, FIFOs and sockets are rejected even if they appear in the frame.
    fmt = stat.S_IFMT(mode)
    if fmt not in (0, stat.S_IFREG):
        raise StreamError(E_ENTRY_TYPE, f"mode 0o{mode:o} is not a regular file")
    if mode & ~(stat.S_IFREG | MAX_MODE):
        raise StreamError(E_MODE, f"mode 0o{mode:o} has bits outside 0o777")


def package_sha256(body: bytes) -> bytes:
    return hashlib.sha256(body).digest()


def encode_status(code: int = ST_READY, stage: int = 0, detail: int = 0) -> bytes:
    """16-byte status record S1 writes on the binary stdout stream.

    The record is emitted only after S1 has re-verified the mount namespace,
    propagation and tmpfs, and before it reads the first S2 byte.  A failure
    record identifies the stage so the host can map it to ``S0_E_*``.
    """
    if code not in (ST_READY, ST_FAIL):
        raise StreamError(E_STATUS, f"unknown code {code}")
    if not 0 <= stage <= 0xFF:
        raise StreamError(E_STATUS, f"stage {stage}")
    if not 0 <= detail <= 0xFFFF:
        raise StreamError(E_STATUS, f"detail {detail}")
    return STATUS.pack(STATUS_MAGIC, code, stage, detail, 0)


def decode_status(blob: bytes) -> dict:
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise StreamError(E_STATUS, "status must be bytes")
    blob = bytes(blob)
    if len(blob) != STATUS.size:
        raise StreamError(E_STATUS, f"{len(blob)} bytes, need {STATUS.size}")
    magic, code, stage, detail, reserved = STATUS.unpack(blob)
    if magic != STATUS_MAGIC:
        raise StreamError(E_STATUS, magic.hex())
    if code not in (ST_READY, ST_FAIL):
        raise StreamError(E_STATUS, f"unknown code {code}")
    if reserved != 0:
        raise StreamError(E_STATUS, "reserved field is not zero")
    return {
        "code": "READY" if code == ST_READY else "FAIL",
        "stage": STAGES.get(stage, f"UNKNOWN_{stage}"),
        "detail": detail,
    }


def encode_frame(entries, max_total: int = HARD_MAX_TOTAL) -> bytes:
    """Encode ``(path, data, mode)`` triples into a deterministic frame."""
    if not isinstance(max_total, int) or max_total <= 0:
        raise StreamError(E_BUDGET, "max_total must be positive")
    if max_total > HARD_MAX_TOTAL:
        raise StreamError(E_BUDGET, "max_total above hard cap")

    items: list[tuple[str, bytes, int]] = []
    seen: set[str] = set()
    total = 0

    for path, data, mode in entries:
        if not isinstance(path, str):
            raise StreamError(E_PATH_UTF8, "path must be str")
        _check_path(path)
        _check_mode(mode)
        if path in seen:
            raise StreamError(E_PATH_DUP, path)
        seen.add(path)
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise StreamError(E_TOO_LARGE, f"{path}: data must be bytes")
        blob = bytes(data)
        if len(blob) > max_total:
            raise StreamError(E_TOO_LARGE, f"{path}: {len(blob)} bytes")
        total += len(blob)
        if total > max_total:
            raise StreamError(E_BUDGET, f"{total} > {max_total}")
        items.append((path, blob, mode))

    if len(items) > MAX_ENTRIES:
        raise StreamError(E_COUNT, f"{len(items)} > {MAX_ENTRIES}")

    parts = [HEADER.pack(MAGIC, VERSION, FLAGS, len(items), total)]
    for path, blob, mode in items:
        raw = path.encode("utf-8")
        parts.append(
            ENTRY.pack(len(raw), mode, len(blob), hashlib.sha256(blob).digest())
        )
        parts.append(raw)
        parts.append(blob)

    body = b"".join(parts)
    return body + TRAILER.pack(END_MAGIC, package_sha256(body))


def _round_up(value: int, page: int = PAGE) -> int:
    return (value + page - 1) // page * page


def frame_accounting(entries, *, page: int = PAGE, mode: str = "chunk") -> dict:
    """Separate the four budget classes the protocol must never conflate.

    ``payload_bytes``   sum of file contents only.
    ``frame_bytes``     header + entry headers + paths + payloads + trailer.
    ``tmpfs_bytes``     page-rounded on-device storage (root, directories, files).
    ``receive_peak_bytes`` worst-case resident bytes while verifying:
        ``mode="whole"``  whole frame buffered, then written (old verifier);
        ``mode="entry"``  one whole entry buffered at a time;
        ``mode="chunk"``  fixed-size chunk (the only mode allowed on device).
    ``rootfs_bytes``    always 0: no UFS path is written by design.
    """
    if mode not in ("whole", "entry", "chunk"):
        raise StreamError(E_BUDGET, f"unknown mode {mode!r}")
    if not isinstance(page, int) or page <= 0:
        raise StreamError(E_BUDGET, "page must be positive")

    payload = sum(len(data) for _, data, _ in entries)
    path_bytes = sum(len(path.encode("utf-8")) for path, _, _ in entries)
    frame = HEADER.size + TRAILER.size
    frame += sum(ENTRY.size + len(p.encode("utf-8")) + len(d) for p, d, _ in entries)
    dirs = set()
    for path, _, _ in entries:
        parent = posixpath.dirname(path)
        while parent:
            dirs.add(parent)
            parent = posixpath.dirname(parent)
    tmpfs = page * (1 + len(dirs))
    tmpfs += sum(_round_up(len(data), page) for _, data, _ in entries)
    max_entry = max((len(data) for _, data, _ in entries), default=0)

    if mode == "whole":
        peak = frame + tmpfs
    elif mode == "entry":
        peak = tmpfs + max_entry
    else:
        peak = tmpfs + min(max_entry, CHUNK)

    return {
        "entry_count": len(entries),
        "payload_bytes": payload,
        "path_bytes": path_bytes,
        "frame_bytes": frame,
        "tmpfs_bytes": tmpfs,
        "receive_peak_bytes": peak,
        "rootfs_bytes": 0,
        "mode": mode,
    }


@dataclass(frozen=True)
class DecodedFrame:
    entries: list
    payload_bytes: int
    path_bytes: int
    frame_bytes: int


class _Source:
    """Byte source that tolerates short reads and bounds total consumption."""

    def __init__(self, read):
        if not callable(read):
            raise StreamError(E_READ, "read must be callable")
        self._read = read
        self.max_frame_bytes = None
        self.consumed = 0
        self.hasher = hashlib.sha256()

    def _take(self, amount: int, what: str) -> bytes:
        chunk = self._read(amount)
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise StreamError(E_READ, f"{what}: reader returned {type(chunk).__name__}")
        chunk = bytes(chunk)
        if not chunk:
            raise StreamError(E_TRUNCATED, f"{what} at offset {self.consumed}")
        if len(chunk) > amount:
            raise StreamError(E_READ, f"{what}: over-read of {len(chunk)} bytes")
        return chunk

    def exact(self, amount: int, what: str, *, hashed: bool = True) -> bytes:
        buf = bytearray()
        while len(buf) < amount:
            chunk = self._take(amount - len(buf), what)
            buf += chunk
            self.consumed += len(chunk)
            if (
                self.max_frame_bytes is not None
                and self.consumed > self.max_frame_bytes
            ):
                raise StreamError(
                    E_FRAME_BUDGET, f"{self.consumed} > {self.max_frame_bytes}"
                )
        data = bytes(buf)
        if hashed:
            self.hasher.update(data)
        return data

    def probe_extra(self) -> bool:
        chunk = self._read(1)
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise StreamError(E_READ, f"trailing probe: {type(chunk).__name__}")
        return bool(bytes(chunk))


def _validate_limits(max_total: int, max_frame_bytes) -> None:
    if not isinstance(max_total, int) or max_total <= 0:
        raise StreamError(E_BUDGET, "max_total must be positive")
    if max_total > HARD_MAX_TOTAL:
        raise StreamError(E_BUDGET, "max_total above hard cap")
    if max_frame_bytes is not None and (
        not isinstance(max_frame_bytes, int) or max_frame_bytes <= 0
    ):
        raise StreamError(E_FRAME_BUDGET, "max_frame_bytes must be positive")


def decode_stream(
    read, *, max_total: int = DEFAULT_MAX_TOTAL, max_frame_bytes=None
) -> DecodedFrame:
    """Validate a frame read through ``read(n)`` that may return short reads.

    ``max_frame_bytes`` bounds the bytes actually consumed, including path and
    header overhead.  When omitted, the worst-case legal frame for the declared
    entry count is used.  Device receivers must pass a value derived from their
    measured receive budget instead of relying on the default.
    """
    _validate_limits(max_total, max_frame_bytes)
    src = _Source(read)

    magic, version, flags, count, declared_total = HEADER.unpack(
        src.exact(HEADER.size, "header")
    )
    if magic != MAGIC:
        raise StreamError(E_MAGIC, magic.hex())
    if version != VERSION:
        raise StreamError(E_VERSION, str(version))
    if flags != FLAGS:
        raise StreamError(E_FLAGS, str(flags))
    if count > MAX_ENTRIES:
        raise StreamError(E_COUNT, str(count))
    if declared_total > max_total:
        raise StreamError(E_BUDGET, f"{declared_total} > {max_total}")

    if max_frame_bytes is None:
        max_frame_bytes = (
            HEADER.size
            + count * (ENTRY.size + MAX_PATH)
            + max_total
            + TRAILER.size
        )
    src.max_frame_bytes = max_frame_bytes
    if src.consumed > max_frame_bytes:
        raise StreamError(E_FRAME_BUDGET, f"{src.consumed} > {max_frame_bytes}")

    total = 0
    path_bytes = 0
    seen: set[str] = set()
    out: list[tuple[str, bytes, int]] = []

    for _ in range(count):
        path_len, mode, size, digest = ENTRY.unpack(
            src.exact(ENTRY.size, "entry header")
        )
        if path_len == 0:
            raise StreamError(E_PATH_LEN, "empty path length")
        if path_len > MAX_PATH:
            raise StreamError(E_PATH_LEN, str(path_len))

        raw_path = src.exact(path_len, "entry path")
        try:
            path = raw_path.decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            raise StreamError(E_PATH_UTF8, str(exc)) from exc

        _check_path(path)
        _check_mode(mode)
        if path in seen:
            raise StreamError(E_PATH_DUP, path)
        seen.add(path)
        path_bytes += path_len

        if size > max_total:
            raise StreamError(E_TOO_LARGE, f"{path}: {size} bytes")
        total += size
        if total > declared_total or total > max_total:
            raise StreamError(E_BUDGET, f"{path}: over budget")

        payload = src.exact(size, f"{path}: payload")
        if hashlib.sha256(payload).digest() != digest:
            raise StreamError(E_HASH, path)
        out.append((path, payload, mode))

    if total != declared_total:
        raise StreamError(E_BUDGET, f"declared {declared_total}, actual {total}")

    body_digest = src.hasher.copy().digest()
    end_magic, pkg_digest = TRAILER.unpack(
        src.exact(TRAILER.size, "trailer", hashed=False)
    )
    if src.probe_extra():
        raise StreamError(E_TRAILING, "bytes after trailer")
    if end_magic != END_MAGIC:
        raise StreamError(E_END_MAGIC, end_magic.hex())
    if body_digest != pkg_digest:
        raise StreamError(E_PKG_HASH, "package digest mismatch")

    return DecodedFrame(
        entries=out,
        payload_bytes=total,
        path_bytes=path_bytes,
        frame_bytes=src.consumed,
    )


def decode_frame(blob: bytes, max_total: int = DEFAULT_MAX_TOTAL):
    """Validate an in-memory frame and return ``[(path, bytes, mode), ...]``."""
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise StreamError(E_TRUNCATED, "frame must be bytes")
    blob = bytes(blob)
    _validate_limits(max_total, None)
    if len(blob) < HEADER.size + TRAILER.size:
        raise StreamError(E_TRUNCATED, f"{len(blob)} bytes")

    pos = 0

    def read(amount: int) -> bytes:
        nonlocal pos
        chunk = blob[pos : pos + amount]
        pos += len(chunk)
        return chunk

    return decode_stream(
        read, max_total=max_total, max_frame_bytes=len(blob)
    ).entries


def pack_paths(root: Path, rel_paths, max_total: int = DEFAULT_MAX_TOTAL) -> bytes:
    """Pack real files below ``root``; rejects symlinks and non-regular files."""
    _validate_limits(max_total, None)
    root = root.resolve()
    entries = []
    total = 0
    for rel in rel_paths:
        _check_path(rel)
        candidate = root / rel
        # lstat first: a symlink (or device/FIFO) is rejected even when it
        # points at a regular file inside the root.
        st = os.lstat(candidate)
        if not stat.S_ISREG(st.st_mode):
            raise StreamError(E_ENTRY_TYPE, rel)
        target = candidate.resolve()
        try:
            target.relative_to(root)
        except ValueError as exc:
            raise StreamError(E_PATH_ESCAPE, rel) from exc
        # Bound the read before allocating, then re-check after: the file can
        # grow between stat and read.
        if st.st_size > max_total:
            raise StreamError(E_TOO_LARGE, f"{rel}: {st.st_size} bytes")
        total += st.st_size
        if total > max_total:
            raise StreamError(E_BUDGET, f"{total} > {max_total}")
        data = target.read_bytes()
        if len(data) > max_total or total - st.st_size + len(data) > max_total:
            raise StreamError(E_BUDGET, f"{rel}: grew past budget")
        entries.append((rel, data, stat.S_IMODE(st.st_mode)))
    return encode_frame(entries, max_total=max_total)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="HOA RAM stream frame tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    verify = sub.add_parser("verify", help="verify a frame without writing anything")
    verify.add_argument("frame")
    verify.add_argument("--max-total", type=int, default=DEFAULT_MAX_TOTAL)

    pack = sub.add_parser("pack", help="pack regular files below a root directory")
    pack.add_argument("out")
    pack.add_argument("--root", required=True)
    pack.add_argument("paths", nargs="+")
    pack.add_argument("--max-total", type=int, default=DEFAULT_MAX_TOTAL)

    args = parser.parse_args(argv)

    try:
        if args.cmd == "verify":
            path = Path(args.frame)
            size = path.stat().st_size
            limit = (
                HEADER.size
                + MAX_ENTRIES * (ENTRY.size + MAX_PATH)
                + args.max_total
                + TRAILER.size
            )
            if size > limit:
                raise StreamError(E_FRAME_BUDGET, f"{size} > {limit}")
            blob = path.read_bytes()
            entries = decode_frame(blob, max_total=args.max_total)
            summary = {
                "ok": True,
                "entries": len(entries),
                "payload_bytes": sum(len(d) for _, d, _ in entries),
                "package_sha256": hashlib.sha256(blob).hexdigest(),
                "accounting": frame_accounting(entries),
                "files": [
                    {"path": p, "size": len(d), "mode": f"0{m:o}"}
                    for p, d, m in entries
                ],
            }
            print(json.dumps(summary, indent=2, sort_keys=True))
            return 0

        blob = pack_paths(
            Path(args.root), args.paths, max_total=args.max_total
        )
        Path(args.out).write_bytes(blob)
        print(
            json.dumps(
                {
                    "ok": True,
                    "frame": args.out,
                    "size": len(blob),
                    "sha256": hashlib.sha256(blob).hexdigest(),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0
    except StreamError as exc:
        print(json.dumps({"ok": False, "code": exc.code, "detail": exc.detail}))
        return 2
    except OSError as exc:
        print(json.dumps({"ok": False, "code": E_IO, "detail": str(exc)}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
