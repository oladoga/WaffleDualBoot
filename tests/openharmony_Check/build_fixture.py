#!/usr/bin/env python3
"""Build the T12 public-mechanism AArch64 ELF fixture (BUILD_ONLY).

The fixture is authored from public OpenHarmony/Android UAPI constants.  It
contains no commercial HarmonyOS file and is never executed by this script.

Usage:
    python3 tests/openharmony_Check/build_fixture.py
    HOA_NDK_BIN=/path/to/ndk/bin python3 tests/openharmony_Check/build_fixture.py

Outputs (default, ignored by Git):
    artifacts/ohos-public/openharmony_abi_fixture
    artifacts/ohos-public/openharmony_abi_fixture.json
    artifacts/ohos-public/openharmony_abi_fixture.readelf.txt
    artifacts/ohos-public/openharmony_abi_fixture.build.txt
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_NDK_BIN = (
    Path.home()
    / "dev/env/android-sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/darwin-x86_64/bin"
)
TARGET = "aarch64-linux-android35"
SOURCE = Path("tests/openharmony_Check/openharmony_abi_fixture.c")
CFLAGS = [
    f"--target={TARGET}",
    "-O2",
    "-fPIE",
    "-pie",
    "-fstack-protector-strong",
    "-D_FORTIFY_SOURCE=2",
    "-Wl,--build-id=sha1",
    "-Wl,-z,relro,-z,now",
]
READELF_FLAGS = ["-h", "-l", "-d", "-r", "-s"]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(command: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def build(out_dir: Path, ndk_bin: Path, cc: Path, readelf: Path) -> dict:
    source = ROOT / SOURCE
    if not source.is_file():
        raise SystemExit(f"missing source: {SOURCE}")
    for tool in (cc, readelf):
        if not tool.is_file() or not os.access(tool, os.X_OK):
            raise SystemExit(f"missing executable NDK tool: {tool}")

    out_dir.mkdir(parents=True, exist_ok=True)
    binary = out_dir / "openharmony_abi_fixture"
    compile_cmd = [str(cc), *CFLAGS, "-o", str(binary), str(source), "-lm"]
    compiled = run(compile_cmd, ROOT)
    build_log = (
        "COMMAND: "
        + " ".join([cc.name, *CFLAGS, "-o", binary.name, str(SOURCE), "-lm"])
        + f"\nEXIT: {compiled.returncode}\nSTDOUT:\n{compiled.stdout}STDERR:\n{compiled.stderr}"
    )
    (out_dir / "openharmony_abi_fixture.build.txt").write_text(
        build_log, encoding="utf-8"
    )
    if compiled.returncode != 0:
        raise SystemExit(
            f"compile failed with exit {compiled.returncode}; see "
            f"{out_dir / 'openharmony_abi_fixture.build.txt'}"
        )

    readelf_cmd = [str(readelf), *READELF_FLAGS, str(binary)]
    readelf_result = run(readelf_cmd, ROOT)
    readelf_text = readelf_result.stdout
    (out_dir / "openharmony_abi_fixture.readelf.txt").write_text(
        readelf_text, encoding="utf-8"
    )
    if readelf_result.returncode != 0:
        raise SystemExit(f"llvm-readelf failed with exit {readelf_result.returncode}")

    metadata = {
        "fixture": "openharmony_abi_fixture",
        "evidence_class": "fixture",
        "execution_status": "BUILD_ONLY",
        "not_commercial": True,
        "architecture": "AArch64",
        "target": TARGET,
        "source": str(SOURCE),
        "source_sha256": sha256_file(source),
        "binary_size": binary.stat().st_size,
        "binary_sha256": sha256_file(binary),
        "readelf_sha256": sha256_file(out_dir / "openharmony_abi_fixture.readelf.txt"),
        "compile_flags": CFLAGS,
        "compile_exit": compiled.returncode,
        "readelf_exit": readelf_result.returncode,
        "readelf_flags": READELF_FLAGS,
        "readelf": readelf_text,
    }
    (out_dir / "openharmony_abi_fixture.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return metadata


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "artifacts/ohos-public",
        help="output directory (default: artifacts/ohos-public)",
    )
    parser.add_argument(
        "--ndk-bin",
        type=Path,
        default=Path(os.environ.get("HOA_NDK_BIN", str(DEFAULT_NDK_BIN))),
    )
    parser.add_argument("--cc", type=Path, default=None)
    parser.add_argument("--readelf", type=Path, default=None)
    args = parser.parse_args(argv)

    ndk_bin = args.ndk_bin.expanduser()
    cc = args.cc or Path(os.environ.get("HOA_CC", ndk_bin / f"{TARGET}-clang"))
    readelf = args.readelf or ndk_bin / "llvm-readelf"
    metadata = build(args.out.expanduser(), ndk_bin, cc, readelf)
    print(
        f"BUILD_ONLY {metadata['fixture']} "
        f"{metadata['binary_size']} B sha256={metadata['binary_sha256']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
