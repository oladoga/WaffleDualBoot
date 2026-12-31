#!/usr/bin/env python3
"""Offline T06 smoke-payload binding for the T10/R07 smoke mode.

The T17 self-check never calls into this module: it has no payload path, no
hash and no guest exec.  T18 smoke accepts exactly the T06 static AArch64 ELF
whose SHA-256 and length are pinned here and in ``runtime/runtime.json``.

The parser mirrors ``hoa_static_elf64_aarch64`` in ``runtime/guard.c``.  It is
a second, independent offline check; the device launcher re-verifies the same
properties after the bytes are copied into RAM.

Offline only: no ADB, no subprocess, no network, no execution.
"""

from __future__ import annotations

import hashlib
import stat
import struct
from pathlib import Path
from typing import Any

T06_SHA256 = "2d3288ee995cc7258be9bbdbd886bbf664100e58f6b67f68354539b3601d81d2"
T06_BYTES = 2168
T06_BINDING = "T06"

MAX_PHDRS = 32
ELF_HEADER_BYTES = 64
ELF_PHDR_BYTES = 56
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PF_X = 0x1
PF_W = 0x2
EM_AARCH64 = 183
ET_EXEC = 2


class PayloadError(ValueError):
    """A payload was refused before any transport or evidence action."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def inspect_static_elf64_aarch64(data: bytes) -> dict[str, Any]:
    """Reject everything that is not a T18-style static AArch64 executable."""

    if len(data) < ELF_HEADER_BYTES or data[:4] != b"\x7fELF":
        raise PayloadError("PAYLOAD_NOT_STATIC_ELF", "missing ELF magic")
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise PayloadError("PAYLOAD_NOT_STATIC_ELF", "not ELF64 little-endian")
    e_type = _u16(data, 16)
    e_machine = _u16(data, 18)
    if e_type != ET_EXEC:
        raise PayloadError("PAYLOAD_NOT_STATIC_ELF", f"e_type={e_type}")
    if e_machine != EM_AARCH64:
        raise PayloadError("PAYLOAD_WRONG_MACHINE", f"e_machine={e_machine}")
    if _u32(data, 20) != 1:
        raise PayloadError("PAYLOAD_NOT_STATIC_ELF", "e_version")
    e_entry = _u64(data, 24)
    e_phoff = _u64(data, 32)
    e_ehsize = _u16(data, 52)
    e_phentsize = _u16(data, 54)
    e_phnum = _u16(data, 56)
    if e_ehsize != ELF_HEADER_BYTES or e_phentsize != ELF_PHDR_BYTES:
        raise PayloadError("PAYLOAD_NOT_STATIC_ELF", "unexpected header sizes")
    if e_phnum == 0 or e_phnum > MAX_PHDRS:
        raise PayloadError("PAYLOAD_NOT_STATIC_ELF", f"phnum={e_phnum}")
    if e_phoff < ELF_HEADER_BYTES or e_phoff > len(data):
        raise PayloadError("PAYLOAD_NOT_STATIC_ELF", "phoff out of range")
    if e_phnum > (len(data) - e_phoff) // e_phentsize:
        raise PayloadError("PAYLOAD_NOT_STATIC_ELF", "program headers truncated")

    loads = 0
    exec_loads = 0
    entry_covered = False
    for index in range(e_phnum):
        base = e_phoff + index * e_phentsize
        p_type = _u32(data, base)
        p_flags = _u32(data, base + 4)
        if p_type in (PT_DYNAMIC, PT_INTERP):
            raise PayloadError(
                "PAYLOAD_DYNAMIC",
                "PT_INTERP" if p_type == PT_INTERP else "PT_DYNAMIC",
            )
        if p_type != PT_LOAD:
            continue
        p_vaddr = _u64(data, base + 16)
        p_memsz = _u64(data, base + 40)
        loads += 1
        if (p_flags & (PF_W | PF_X)) == (PF_W | PF_X):
            raise PayloadError("PAYLOAD_UNSAFE_SEGMENT", "writable executable LOAD")
        if p_flags & PF_X:
            exec_loads += 1
            if p_vaddr <= e_entry < p_vaddr + p_memsz:
                entry_covered = True

    if loads == 0 or exec_loads == 0 or not entry_covered:
        raise PayloadError(
            "PAYLOAD_NOT_STATIC_ELF", "entry not inside an executable LOAD"
        )
    return {
        "elf_class": "ELF64",
        "endianness": "little",
        "machine": "AArch64",
        "type": "EXEC",
        "entry": e_entry,
        "phnum": e_phnum,
        "load_segments": loads,
    }


def verify_smoke_payload(
    path: Path,
    *,
    expected_sha256: str,
    expected_bytes: int,
    max_bytes: int,
) -> dict[str, Any]:
    """Bind a local file to the pinned T06 smoke ELF.

    Refusal order: binding first (so an unknown expected hash is rejected even
    if no file exists), then regular-file/size, then the byte hash, then ELF
    structure.  A same-length one-byte mutation therefore always fails the
    hash before the ELF parser can be reached.
    """

    if expected_sha256 != T06_SHA256 or expected_bytes != T06_BYTES:
        raise PayloadError(
            "PAYLOAD_UNKNOWN_HASH",
            f"expected={expected_sha256[:12]} bytes={expected_bytes}",
        )
    try:
        info = path.stat()
    except OSError as exc:
        raise PayloadError("PAYLOAD_MISSING", str(exc)) from exc
    if not stat.S_ISREG(info.st_mode):
        raise PayloadError("PAYLOAD_NOT_REGULAR", path.name)
    if info.st_size > max_bytes:
        raise PayloadError(
            "PAYLOAD_TOO_LARGE", f"{info.st_size} > {max_bytes}"
        )
    if info.st_size != expected_bytes:
        raise PayloadError(
            "PAYLOAD_SIZE_MISMATCH", f"{info.st_size} != {expected_bytes}"
        )
    data = path.read_bytes()
    if len(data) != expected_bytes:
        raise PayloadError(
            "PAYLOAD_SIZE_MISMATCH", f"{len(data)} != {expected_bytes}"
        )
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        raise PayloadError(
            "PAYLOAD_HASH_MISMATCH", f"{digest[:12]} != {expected_sha256[:12]}"
        )
    elf = inspect_static_elf64_aarch64(data)
    return {
        "binding": T06_BINDING,
        "path": str(path),
        "bytes": len(data),
        "sha256": digest,
        "elf": elf,
    }


__all__ = [
    "T06_SHA256",
    "T06_BYTES",
    "T06_BINDING",
    "PayloadError",
    "inspect_static_elf64_aarch64",
    "verify_smoke_payload",
]
