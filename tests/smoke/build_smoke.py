#!/usr/bin/env python3
"""Build the T06 smoke ELF with the local Android NDK (BUILD_ONLY).

The output is a freestanding static AArch64 Linux ELF with no interpreter and
no dynamic dependencies.  This script never calls ADB, never touches a device,
and never executes the produced binary.  It writes only under
``artifacts/smoke/`` (git-ignored).

Default toolchain::

    ~/dev/env/android-sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/
        darwin-x86_64/bin/aarch64-linux-android35-clang

Override the *bin* directory with ``HOA_NDK_BIN``.  Override the whole
compiler with ``HOA_CC``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "tests" / "smoke" / "smoke_init.c"
OUT_DIR = ROOT / "artifacts" / "smoke"
OUT_BIN = OUT_DIR / "smoke_init"
OUT_JSON = OUT_DIR / "smoke_init.json"

DEFAULT_NDK_BIN = (
    Path.home()
    / "dev"
    / "env"
    / "android-sdk"
    / "ndk"
    / "29.0.14206865"
    / "toolchains"
    / "llvm"
    / "prebuilt"
    / "darwin-x86_64"
    / "bin"
)
DEFAULT_CC = DEFAULT_NDK_BIN / "aarch64-linux-android35-clang"
DEFAULT_READELF = DEFAULT_NDK_BIN / "llvm-readelf"

CFLAGS = [
    "--target=aarch64-linux-android35",
    "-nostdlib",
    "-static",
    "-ffreestanding",
    "-fno-builtin",
    "-fno-stack-protector",
    "-fno-asynchronous-unwind-tables",
    "-fno-unwind-tables",
    "-O2",
    "-Wl,-e,_start",
    "-Wl,--build-id=none",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str]) -> str:
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise SystemExit(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr}"
        )
    return proc.stdout


def display_path(path: Path) -> str:
    """Home-relative display path so no personal absolute path is recorded."""
    try:
        return "~/" + str(path.relative_to(Path.home()))
    except ValueError:
        return str(path)


def parse_header(text: str) -> dict:
    fields = {
        "class": r"Class:\s+(\S+)",
        "data": r"Data:\s+(.+)$",
        "type": r"Type:\s+(\S+)",
        "machine": r"Machine:\s+(\S+)",
        "entry": r"Entry point address:\s+(\S+)",
    }
    out = {}
    for key, pattern in fields.items():
        m = re.search(pattern, text, re.MULTILINE)
        out[key] = m.group(1).strip() if m else None
    return out


def parse_segments(text: str) -> tuple[bool, int]:
    has_interp = bool(re.search(r"^\s*INTERP\s", text, re.MULTILINE))
    rwe = 0
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0] != "LOAD":
            continue
        # Trailing columns: flags then alignment, e.g. "R E 0x10000" or "RW 0x10000".
        m = re.search(r"\s([RWE]{1,3})\s+0x[0-9a-fA-F]+\s*$", line)
        if not m:
            continue
        flags = m.group(1)
        if "W" in flags and "E" in flags:
            rwe += 1
    return has_interp, rwe


def parse_needed(text: str) -> list[str]:
    return re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", text)


def main() -> int:
    cc = Path(os.environ.get("HOA_CC", str(DEFAULT_CC)))
    if "HOA_NDK_BIN" in os.environ:
        ndk_bin = Path(os.environ["HOA_NDK_BIN"]).expanduser()
        readelf = Path(
            os.environ.get("HOA_READELF", str(ndk_bin / "llvm-readelf"))
        ).expanduser()
        if "HOA_CC" not in os.environ:
            cc = ndk_bin / "aarch64-linux-android35-clang"
    else:
        readelf = Path(os.environ.get("HOA_READELF", str(DEFAULT_READELF))).expanduser()

    for tool in (cc, readelf):
        if not tool.exists():
            print(f"missing tool: {tool}", file=sys.stderr)
            return 2

    if not SRC.exists():
        print(f"missing source: {SRC}", file=sys.stderr)
        return 2

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if OUT_BIN.exists():
        OUT_BIN.unlink()

    run([str(cc), *CFLAGS, "-o", str(OUT_BIN), str(SRC)])

    header = run([str(readelf), "-h", str(OUT_BIN)])
    segments = run([str(readelf), "-l", str(OUT_BIN)])
    dynamic = run([str(readelf), "-d", str(OUT_BIN)])

    has_interp, rwe = parse_segments(segments)
    needed = parse_needed(dynamic)
    hdr = parse_header(header)

    magic = OUT_BIN.read_bytes()[:4]
    digest = sha256_file(OUT_BIN)
    src_digest = sha256_file(SRC)

    result = {
        "schema_version": "1.0",
        "artifact": "smoke_init",
        "source": {
            "path": "tests/smoke/smoke_init.c",
            "sha256": src_digest,
        },
        "compiler": display_path(cc),
        "readelf": display_path(readelf),
        "binary": {
            "path": "artifacts/smoke/smoke_init",
            "size": OUT_BIN.stat().st_size,
            "sha256": digest,
            "magic_hex": magic.hex(),
        },
        "elf": {
            "class": hdr["class"],
            "data": hdr["data"],
            "machine": hdr["machine"],
            "type": hdr["type"],
            "entry": hdr["entry"],
            "has_pt_interp": has_interp,
            "needed": needed,
            "rwe_load_segments": rwe,
        },
        "execution_status": "BUILD_ONLY",
        "adb_calls": 0,
    }

    OUT_JSON.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")

    print(f"built {display_path(OUT_BIN)} ({result['binary']['size']} bytes)")
    print(f"sha256 {digest}")
    print(f"wrote {display_path(OUT_JSON)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
