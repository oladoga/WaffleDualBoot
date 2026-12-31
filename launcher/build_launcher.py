#!/usr/bin/env python3
"""Build the T10 device-side launcher with the local Android NDK (BUILD_ONLY).

The output is a static AArch64 Linux ELF with no interpreter and no dynamic
dependencies.  It is never executed here, never copied to a device, and this
script never calls ADB.  Artifacts land under ``artifacts/runtime/`` which is
git-ignored.

Default toolchain::

    ~/dev/env/android-sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/
        darwin-x86_64/bin/aarch64-linux-android35-clang

Override the *bin* directory with ``HOA_NDK_BIN``, the compiler with
``HOA_CC`` and ``llvm-readelf`` with ``HOA_READELF``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = (
    ROOT / "launcher" / "launcher.c",
    ROOT / "runtime" / "guard.c",
    ROOT / "runtime" / "sha256.c",
    ROOT / "runtime" / "watchdog.c",
)
HEADERS = (
    ROOT / "isolation" / "pipeline.h",
    ROOT / "runtime" / "guard.h",
    ROOT / "runtime" / "sha256.h",
    ROOT / "runtime" / "watchdog.h",
)
OUT_DIR = ROOT / "artifacts" / "runtime"
OUT_BIN = OUT_DIR / "hoa-launcher"
OUT_JSON = OUT_DIR / "hoa-launcher.json"
OUT_LICENSES = OUT_DIR / "licenses.json"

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
    "-std=c11",
    "-static",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-fno-omit-frame-pointer",
    "-Wl,--build-id=none",
]

LICENSES = [
    {
        "name": "HarmonyOnAndroid launcher and watchdog",
        "version": "T10",
        "license": "Apache-2.0",
        "origin": "this repository",
    },
    {
        "name": "bionic libc (static)",
        "version": "Android NDK r29 sysroot, aarch64-linux-android35",
        "license": "BSD-2-Clause",
        "origin": "Android Open Source Project",
    },
    {
        "name": "Linux kernel UAPI headers",
        "version": "Android NDK r29 sysroot",
        "license": "GPL-2.0 WITH Linux-syscall-note",
        "origin": "Linux kernel",
    },
]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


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
        match = re.search(pattern, text, re.MULTILINE)
        out[key] = match.group(1).strip() if match else None
    return out


def parse_segments(text: str) -> tuple[bool, int]:
    has_interp = bool(re.search(r"^\s*INTERP\s", text, re.MULTILINE))
    rwe = 0
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0] != "LOAD":
            continue
        match = re.search(r"\s([RWE]{1,3})\s+0x[0-9a-fA-F]+\s*$", line)
        if match and "W" in match.group(1) and "E" in match.group(1):
            rwe += 1
    return has_interp, rwe


def parse_needed(text: str) -> list[str]:
    return re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", text)


def main() -> int:
    if "HOA_NDK_BIN" in os.environ:
        ndk_bin = Path(os.environ["HOA_NDK_BIN"]).expanduser()
    else:
        ndk_bin = DEFAULT_NDK_BIN
    cc = Path(os.environ.get("HOA_CC", str(ndk_bin / "aarch64-linux-android35-clang")))
    readelf = Path(os.environ.get("HOA_READELF", str(ndk_bin / "llvm-readelf")))

    for tool in (cc, readelf):
        if not tool.exists():
            print(f"missing tool: {tool}", file=sys.stderr)
            return 2
    for source in (*SOURCES, *HEADERS):
        if not source.exists():
            print(f"missing source: {source}", file=sys.stderr)
            return 2

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for stale in (OUT_BIN, OUT_JSON, OUT_LICENSES):
        if stale.exists():
            stale.unlink()

    run([str(cc), *CFLAGS, "-o", str(OUT_BIN), *(str(s) for s in SOURCES)])

    header = run([str(readelf), "-h", str(OUT_BIN)])
    segments = run([str(readelf), "-l", str(OUT_BIN)])
    dynamic = run([str(readelf), "-d", str(OUT_BIN)])

    has_interp, rwe = parse_segments(segments)
    needed = parse_needed(dynamic)
    hdr = parse_header(header)
    digest = sha256_file(OUT_BIN)

    result = {
        "schema_version": "1.0",
        "artifact": "hoa-launcher",
        "sources": [
            {
                "path": str(source.relative_to(ROOT)),
                "sha256": sha256_file(source),
            }
            for source in SOURCES
        ],
        "headers": [
            {
                "path": str(header_path.relative_to(ROOT)),
                "sha256": sha256_file(header_path),
            }
            for header_path in HEADERS
        ],
        "compiler": display_path(cc),
        "readelf": display_path(readelf),
        "binary": {
            "path": "artifacts/runtime/hoa-launcher",
            "size": OUT_BIN.stat().st_size,
            "sha256": digest,
            "magic_hex": OUT_BIN.read_bytes()[:4].hex(),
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
    OUT_LICENSES.write_text(
        json.dumps(
            {"schema_version": "1.0", "components": LICENSES},
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )

    print(f"built {display_path(OUT_BIN)} ({result['binary']['size']} bytes)")
    print(f"sha256 {digest}")
    print(f"wrote {display_path(OUT_JSON)}")
    print(f"wrote {display_path(OUT_LICENSES)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
