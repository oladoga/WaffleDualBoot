#!/usr/bin/env python3
"""T14 authorised sample registrar (Mac offline; no ADB, no download).

The registrar only reads a local path that the user explicitly supplied together
with a scope.  Without both it exits ``20 / BLOCKED_NO_AUTHORIZED_IMAGE`` before
touching the input.  It never extracts, mounts or executes sample content, never
uses the network and never writes the input path into the register.

Registration metadata is intentionally desensitised: the register stores sizes,
digests, donor/version labels and a provenance string, never a local path.

Exit codes
----------
0   registered (or verified idempotently)
20  BLOCKED_NO_AUTHORIZED_IMAGE
21  SCOPE_NOT_ALLOWED
22  KIND_MISMATCH / PATH_REJECTED
23  LIMIT_EXCEEDED
24  ARCHIVE_REJECTED
25  DIGEST_CONFLICT
26  UNTRACEABLE / UNSAFE_METADATA
27  PATH_REJECTED (symlink escape, special node, dot-dot)
28  INCOMPLETE_METADATA
29  REGISTER_CONFLICT (same id, different digest, no --replace)
30  IO_ERROR
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import zipfile
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.elf_manifest import MAX_FILE, MAX_TOTAL, Blocked, scan as scan_tree  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_VERSION = "1.0"
REGISTER_SCHEMA = "hoa-input-register/1"
ALLOWED_SCOPES = {"STATIC_ANALYSIS_ONLY"}
KINDS = {"OTA", "TREE", "EMULATOR"}
CHUNK = 4 << 20
MAX_ARCHIVE_ENTRIES = 20000
MAX_ARCHIVE_MEMBER = 8 << 30
MAX_ARCHIVE_TOTAL = 512 << 30
SAMPLE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
HEX64 = re.compile(r"^[a-f0-9]{64}$")
SENSITIVE_TOKENS = ("/Users/", "/home/", "/private/", "\\Users\\", "\\home\\")


class Rejected(Exception):
    def __init__(self, code: int, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


def _fail(code: int, reason: str) -> int:
    print(f"{reason}", file=sys.stderr)
    return code


def _safe_text(value: str, field: str, required: bool = True) -> str:
    value = (value or "").strip()
    if not value:
        if required:
            raise Rejected(28, f"INCOMPLETE_METADATA: {field}")
        return ""
    if any(token in value for token in SENSITIVE_TOKENS):
        raise Rejected(26, f"UNSAFE_METADATA: {field} contains a private path")
    if any(ord(ch) < 0x20 for ch in value):
        raise Rejected(26, f"UNSAFE_METADATA: control character in {field}")
    if len(value) > 400:
        raise Rejected(26, f"UNSAFE_METADATA: {field} too long")
    return value


def _sha256_file_chunked(path: Path) -> tuple[list[str], str, int]:
    """Hash an OTA in bounded chunks; never read the whole file at once."""
    whole = hashlib.sha256()
    chunks: list[str] = []
    size = 0
    with path.open("rb") as handle:
        while True:
            block = handle.read(CHUNK)
            if not block:
                break
            size += len(block)
            whole.update(block)
            chunks.append(hashlib.sha256(block).hexdigest())
    return chunks, whole.hexdigest(), size


def _precheck_zip(path: Path) -> dict:
    """Inspect the central directory only; never extract or decompress."""
    if not zipfile.is_zipfile(path):
        return {"container": "OPAQUE", "parsed": False}
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
    except (zipfile.BadZipFile, OSError) as exc:
        raise Rejected(24, f"ARCHIVE_REJECTED: unreadable zip ({type(exc).__name__})")
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        raise Rejected(24, "ARCHIVE_REJECTED: too many entries")
    seen: set[str] = set()
    total = 0
    for info in infos:
        name = info.filename.replace("\\", "/")
        parts = PurePosixPath(name).parts
        if not name or name.startswith("/") or ".." in parts:
            raise Rejected(24, "ARCHIVE_REJECTED: path traversal")
        if name in seen:
            raise Rejected(24, "ARCHIVE_REJECTED: duplicate member")
        seen.add(name)
        if info.flag_bits & 0x1:
            raise Rejected(24, "ARCHIVE_REJECTED: encrypted member")
        mode = (info.external_attr >> 16) & 0xFFFF
        if mode and (
            stat.S_ISLNK(mode)
            or stat.S_ISCHR(mode)
            or stat.S_ISBLK(mode)
            or stat.S_ISFIFO(mode)
            or stat.S_ISSOCK(mode)
        ):
            raise Rejected(24, "ARCHIVE_REJECTED: special member")
        if info.file_size < 0 or info.file_size > MAX_ARCHIVE_MEMBER:
            raise Rejected(24, "ARCHIVE_REJECTED: abnormal member size")
        total += info.file_size
        if total > MAX_ARCHIVE_TOTAL:
            raise Rejected(24, "ARCHIVE_REJECTED: abnormal archive size")
    return {
        "container": "ZIP",
        "parsed": True,
        "entries": len(infos),
        "uncompressed_bytes": total,
        # CRC verification would require decompression, which T14 forbids.
        "crc_verification": "NOT_RUN_NO_EXTRACTION",
    }


def _scan_tree(path: Path, max_file: int, max_total: int) -> dict:
    try:
        manifest = scan_tree(path, max_file, max_total, strict=True)
    except Blocked as exc:
        text = str(exc)
        if "too large" in text or "budget" in text:
            raise Rejected(23, f"LIMIT_EXCEEDED: {text}")
        if "symlink escape" in text:
            raise Rejected(27, "PATH_REJECTED: symlink escape")
        raise Rejected(27, f"PATH_REJECTED: {text}")
    except OSError as exc:
        raise Rejected(30, f"IO_ERROR: {exc}")
    recomputed = hashlib.sha256(
        "".join(
            f"{entry['path']}\0{entry['bytes']}\0{entry['sha256']}\n"
            for entry in manifest["files"]
        ).encode()
    ).hexdigest()
    if recomputed != manifest["input_root_hash"]:
        raise Rejected(25, "DIGEST_CONFLICT: internal manifest digest mismatch")
    if not manifest["files"]:
        raise Rejected(28, "INCOMPLETE_METADATA: empty tree has no regular files")
    if manifest["limits"]["skipped"]:
        raise Rejected(27, "PATH_REJECTED: incomplete tree has skipped entries")
    return manifest


def _load_register(path: Path) -> dict:
    if not path.exists():
        return {"schema_version": REGISTER_SCHEMA, "samples": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise Rejected(30, f"IO_ERROR: unreadable register ({type(exc).__name__})")
    if data.get("schema_version") != REGISTER_SCHEMA or not isinstance(
        data.get("samples"), list
    ):
        raise Rejected(30, "IO_ERROR: register schema mismatch")
    return data


def _write_register(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(
        json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp, path)


def register(args: argparse.Namespace) -> int:
    # Authorisation gate: nothing below may touch the filesystem before this.
    if not args.input or not args.scope:
        raise Rejected(20, "BLOCKED_NO_AUTHORIZED_IMAGE")
    if args.scope not in ALLOWED_SCOPES:
        raise Rejected(21, f"SCOPE_NOT_ALLOWED: {args.scope}")
    if args.kind not in KINDS:
        raise Rejected(22, f"KIND_MISMATCH: {args.kind}")

    sample_id = _safe_text(args.sample_id, "sample_id")
    if not SAMPLE_ID.match(sample_id):
        raise Rejected(26, "UNSAFE_METADATA: invalid sample_id")
    donor = _safe_text(args.donor, "donor")
    version = _safe_text(args.version, "version")
    source = _safe_text(args.source, "source")
    trace = _safe_text(args.trace, "trace", required=args.kind == "TREE")
    trusted_source = _safe_text(
        args.trusted_digest_source, "trusted_digest_source", required=False
    )
    registered_at = _safe_text(
        args.registered_at or "unknown", "registered_at", required=False
    ) or "unknown"

    path = Path(args.input).expanduser()
    if path.is_symlink():
        raise Rejected(27, "PATH_REJECTED: top-level symlink")
    if not path.exists():
        raise Rejected(27, "PATH_REJECTED: input does not exist")
    if args.kind in ("TREE", "EMULATOR"):
        if not path.is_dir():
            raise Rejected(22, "KIND_MISMATCH: TREE/EMULATOR expects a directory")
    else:
        if not path.is_file():
            raise Rejected(22, "KIND_MISMATCH: OTA expects a regular file")

    sample: dict = {
        "sample_id": sample_id,
        "donor": donor,
        "version": version,
        "input_type": args.kind,
        "source": source,
        "scope": args.scope,
        "input_path_recorded": False,
        "authorization": "USER_PROVIDED_LOCAL_PATH",
        "signature_verification": "NOT_VERIFIED",
        "self_hash_is_signature": False,
        "registered_at": registered_at,
    }

    if args.kind == "OTA":
        chunks, digest, size = _sha256_file_chunked(path)
        archive = _precheck_zip(path)
        sample.update(
            {
                "bytes": size,
                "sha256": digest,
                "hash_scope": "WHOLE_FILE_CHUNKED",
                "chunk_size_bytes": CHUNK,
                "chunk_hashes": chunks,
                "archive": archive,
                "file_count": None,
                "total_bytes": size,
                "extraction_chain": trace or None,
                "t15_eligible": False,
                "comparison_only": False,
                "next_step": "BLOCKED_NEED_EXTRACTED_TREE",
            }
        )
    else:
        manifest = _scan_tree(path, args.max_file_bytes, args.max_total_bytes)
        digest = manifest["input_root_hash"]
        sample.update(
            {
                "bytes": manifest["limits"]["scanned_bytes"],
                "sha256": digest,
                "hash_scope": "NORMALIZED_TREE_MANIFEST",
                "chunk_size_bytes": None,
                "chunk_hashes": None,
                "archive": None,
                "file_count": len(manifest["files"]),
                "skipped_count": len(manifest["limits"]["skipped"]),
                "total_bytes": manifest["limits"]["scanned_bytes"],
                "extraction_chain": trace,
                "t15_eligible": args.kind == "TREE",
                "comparison_only": args.kind == "EMULATOR",
                "next_step": "T15" if args.kind == "TREE" else "CONTROL_ONLY",
            }
        )

    trusted = (args.trusted_digest or "").strip().lower()
    if trusted:
        if not HEX64.match(trusted):
            raise Rejected(26, "UNSAFE_METADATA: trusted digest is not sha256")
        if trusted != digest:
            raise Rejected(25, "DIGEST_CONFLICT: recomputed digest differs")
        sample["trusted_digest"] = {
            "sha256": trusted,
            "source": trusted_source or "USER_PROVIDED",
            "match": True,
        }
        sample["digest_verification"] = "MATCHED_PROVIDED_DIGEST"
    else:
        sample["trusted_digest"] = None
        sample["digest_verification"] = "SELF_COMPUTED_ONLY"

    out_path = Path(args.out).expanduser()
    register_data = _load_register(out_path)
    existing = {entry["sample_id"]: entry for entry in register_data["samples"]}
    previous = existing.get(sample_id)
    if previous is not None:
        same = (
            previous.get("sha256") == sample["sha256"]
            and previous.get("input_type") == sample["input_type"]
        )
        if not same and not args.replace:
            raise Rejected(29, "REGISTER_CONFLICT: sample id already registered")
    register_data["samples"] = sorted(
        [entry for entry in register_data["samples"] if entry["sample_id"] != sample_id]
        + [sample],
        key=lambda entry: entry["sample_id"],
    )
    _write_register(out_path, register_data)
    print(
        f"REGISTERED {sample_id} {sample['input_type']} "
        f"bytes={sample['bytes']} sha256={digest} t15_eligible={sample['t15_eligible']}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--check", action="store_true", help="run checks (no separate mode)")
    parser.add_argument("--input", default=None)
    parser.add_argument("--scope", default=None)
    parser.add_argument("--kind", default=None, choices=sorted(KINDS))
    parser.add_argument("--sample-id", default=None)
    parser.add_argument("--donor", default=None)
    parser.add_argument("--version", default=None)
    parser.add_argument("--source", default=None)
    parser.add_argument("--trace", default=None)
    parser.add_argument("--trusted-digest", default=None)
    parser.add_argument("--trusted-digest-source", default=None)
    parser.add_argument("--registered-at", default=None)
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "abi-analysis/input-register.json",
    )
    parser.add_argument("--max-file-bytes", type=int, default=MAX_FILE)
    parser.add_argument("--max-total-bytes", type=int, default=MAX_TOTAL)
    parser.add_argument("--replace", action="store_true")
    args = parser.parse_args(argv)

    try:
        return register(args)
    except Rejected as exc:
        return _fail(exc.code, exc.reason)


if __name__ == "__main__":
    sys.exit(main())
