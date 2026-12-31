#!/usr/bin/env python3
"""ADR-001 reusable VZ runner helpers: build/static audit, serial parser,
signing, immutable bounded attempt records (max 3)."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
D = REPO / "tools/vm_lab"
ART = REPO / "artifacts/adr001"
R70D = REPO / "artifacts/r70"
R71D = REPO / "artifacts/r71"
KERNEL_CACHE_TAG = (R70D / "cache-id").read_text(encoding="ascii").strip()
KERNEL = Path.home() / ".cache" / KERNEL_CACHE_TAG / "Image"
KCONFIG = Path.home() / ".cache" / KERNEL_CACHE_TAG / "kernel.config"
KERNEL_SHA = "bfc2a12fa16d4e1e326707d7ddf6aa348fc72f685a350f91527642e8d1780925"
KERNEL_BYTES = 46330368
CONFIG_SHA = "f2ba197c109104b526c1debb3a137c9d9301779204a4b9a7bf1ee15b1f01dc11"
CONFIG_BYTES = 272268
ENTITLEMENTS = R71D / "runner.entitlements"
RUNNER_FLAGS = ("-arch arm64 -mmacosx-version-min=15.0 -fobjc-arc "
                "-fno-modules -Wall -Wextra -Werror").split()
RUNNER_LINK = ["-framework", "Virtualization", "-framework", "Foundation"]
MAX_ATTEMPTS = 3
REQUIRED_SRC = (
    "VZDiskImageStorageDeviceAttachment", "initWithURL:durl readOnly:YES", "VZVirtioBlockDeviceConfiguration",
    "initWithAttachment:att", "storageDevices = @[blk]", "c.storageDevices.count != 1",
    "c.networkDevices.count != 0", "c.directorySharingDevices.count != 0",
    "c.socketDevices.count != 0", "c.usbControllers.count != 0",
    "c.consoleDevices.count != 0", "arc4random_buf", "disk_readonly",
    "disk_unchanged", "hoa.seed=", "console=hvc0 rdinit=/init panic=0 loglevel=7 enforcing=1 hoa.seed=",
)
FORBIDDEN_SRC = (
    "readOnly:NO", "enforcing=0", "VZNetworkDeviceConfiguration", "VZSharedDirectory",
    "VZVirtioFileSystemDeviceConfiguration", "VZFileSystemDeviceConfiguration",
    "VZUSBMassStorageDeviceConfiguration", "VZNVMExpressControllerDeviceConfiguration",
    "NSTask", "posix_spawn", "popen", "NSURLSession", "VZSocketDeviceConfiguration",
    "VZVirtioSocketDeviceConfiguration", "fprintf(stdout", "printf(\"hoa.seed",
    "seedhex\")",
)


KCONFIG_REQUIRED = {
    "VIRTIO_BLK": "y", "EXT4_FS": "y", "EXT4_FS_SECURITY": "y",
    "FS_POSIX_ACL": "y", "SECURITY": "y", "SECURITY_SELINUX": "y",
    "DEVTMPFS": "y", "PROC_FS": "y", "SYSFS": "y", "VIRTIO_CONSOLE": "y",
    "BLK_DEV_INITRD": "y", "EXT4_FS_POSIX_ACL": "y",
    "SECURITY_SELINUX_DEVELOP": "y",
}


class RunnerError(Exception):
    pass


def verify_kernel_config():
    need(KCONFIG.is_file(), "kernel config missing")
    kv = {}
    for line in KCONFIG.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            k, v = line.split("=", 1)
            kv[k[len("CONFIG_"):]] = v.strip()
    for key, want in KCONFIG_REQUIRED.items():
        need(kv.get(key) == want, "kernel config %s != %s" % (key, want))
    need(kv.get("HW_RANDOM_VIRTIO", "absent") in ("n", "absent"),
         "HW_RANDOM_VIRTIO must stay disabled; RNDADDENTROPY is tested")
    need(kv.get("EROFS_FS", "absent") in ("n", "absent"),
         "EROFS_FS absent in R70 match")
    need(kv.get("SECURITY_SELINUX_BOOTPARAM", "absent") in ("n", "absent"),
         "SECURITY_SELINUX_BOOTPARAM must stay disabled")
    need(KERNEL.is_file() and KERNEL.stat().st_size == KERNEL_BYTES,
         "kernel size pin")
    need(KCONFIG.stat().st_size == CONFIG_BYTES, "config size pin")
    ksha = sha256_file(KERNEL)
    csha = sha256_file(KCONFIG)
    need(ksha == KERNEL_SHA, "kernel SHA256 pin mismatch")
    need(csha == CONFIG_SHA, "config SHA256 pin mismatch")
    return {"required_present": sorted(KCONFIG_REQUIRED),
            "HW_RANDOM_VIRTIO": kv.get("HW_RANDOM_VIRTIO", "absent"),
            "SECURITY_SELINUX_DEVELOP": kv.get("SECURITY_SELINUX_DEVELOP"),
            "EXT4_FS_POSIX_ACL": kv.get("EXT4_FS_POSIX_ACL"),
            "enforcing_cmdline": "enforcing=1",
            "kernel_sha256": ksha,
            "config_sha256": csha,
            "static_only": True}


def need(cond, msg):
    if not cond:
        raise RunnerError(msg)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def static_audit_source(src: bytes | None = None):
    src = src if src is not None else (D / "runner.m").read_bytes()
    text = src.decode("utf-8")
    for token in REQUIRED_SRC:
        need(token in text, "runner source missing " + token)
    for token in FORBIDDEN_SRC:
        need(token not in text, "runner source forbidden " + token)
    need(text.count("storageDevices = @[") == 1, "exactly one storage assignment")
    need(text.count("initWithURL:durl readOnly:YES") == 1, "single read-only disk")
    need("readOnly:NO" not in text and "readOnly:YES" in text, "read-only disk only")
    need("enforcing=0" not in text, "SELinux enforcing must not be lowered")
    need(text.count("enforcing=1") == 1, "single explicit enforcing=1 cmdline token")
    # Seed must never be included in emitted result format.
    emit_start = text.find("static void emit_result")
    emit_end = text.find("int main(", emit_start)
    need(emit_start >= 0 and emit_end > emit_start, "emit_result present")
    emit = text[emit_start:emit_end]
    need("seed" not in emit.lower(), "seed never emitted")
    need("cmd" not in emit, "cmdline never emitted")
    return {"required_tokens": len(REQUIRED_SRC),
            "forbidden_tokens_absent": len(FORBIDDEN_SRC),
            "single_readonly_storage_assignment": True,
            "seed_not_emitted": True}


def compile_runner(out: Path):
    out.parent.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["/usr/bin/clang", *RUNNER_FLAGS, *RUNNER_LINK,
                        str(D / "runner.m"), "-o", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=60)
    need(r.returncode == 0, "runner compile failed: " + r.stderr[-400:])
    os.chmod(out, 0o700)
    audit = static_audit_source()
    r = subprocess.run(["/usr/bin/strings", "-n", "3", str(out)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=30)
    need(r.returncode == 0, "strings failed")
    text = r.stdout
    for bad in ("readOnly:NO", "VZSharedDirectory", "VZNetworkDeviceConfiguration",
                "VZVirtioFileSystemDeviceConfiguration", "hoa.seed=%s"):
        need(bad not in text, "runner binary forbidden string " + bad)
    audit["binary_bytes"] = out.stat().st_size
    audit["binary_sha256"] = sha256_file(out)
    return audit


def sign_runner_copy(runner: Path, dest: Path, entitlements: Path = ENTITLEMENTS):
    ent = entitlements.read_bytes()
    need(b"com.apple.security.virtualization" in ent and b"<true/>" in ent,
         "entitlements pin")
    shutil.copyfile(runner, dest)
    os.chmod(dest, 0o700)
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TMPDIR": str(dest.parent)}
    r = subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-",
                        "--entitlements", str(entitlements), str(dest)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                       timeout=20)
    need(r.returncode == 0, "codesign failed")
    r = subprocess.run(["/usr/bin/codesign", "-d", "--entitlements", ":-", str(dest)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                       timeout=20)
    text = r.stdout.decode(errors="replace")
    start = text.find("<?xml")
    need(start >= 0, "signed copy lacks entitlements plist")
    plist = plistlib.loads(text[start:].encode())
    need(plist == {"com.apple.security.virtualization": True},
         "signed entitlement mismatch")
    return {"ok": True, "entitlements_sha256": hashlib.sha256(ent).hexdigest(),
            "signed_copy_bytes": dest.stat().st_size,
            "signed_copy_sha256": sha256_file(dest)}


def parse_kv(line: str):
    """Parse ADR001 key=value tokens; values are whitespace-free."""
    rec = {"raw": line}
    m = re.match(r"^(ADR001_[A-Z0-9_]+)(?:\s+(.*))?$", line)
    need(m is not None, "bad marker line")
    rec["marker"] = m.group(1)
    rest = m.group(2) or ""
    rest = rest.replace("=", "= ") if rest.startswith("=") else rest
    # Tokens look like key=value or key=(single token) or bare flags.
    for tok in re.findall(r"([A-Za-z0-9_.]+)=([^\s]*)", rest):
        rec[tok[0]] = tok[1]
    return rec


def parse_serial(text: str):
    """Basic parser for ADR001 serial capture; tolerates CRLF and noise."""
    records = []
    malformed = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.strip()
        if not line.startswith("ADR001_"):
            continue
        try:
            records.append(parse_kv(line))
        except RunnerError:
            malformed.append(line[:200])
    return {"records": records, "malformed": malformed}


def next_attempt_number(attempts_dir: Path) -> int:
    attempts_dir.mkdir(parents=True, exist_ok=True)
    existing = sorted(p.name for p in attempts_dir.glob("attempt-*.json"))
    n = len(existing)
    need(n < MAX_ATTEMPTS, "maximum 3 measured attempts reached")
    for i in range(1, n + 1):
        need(("attempt-%d.json" % i) in existing, "non-contiguous attempts")
    return n + 1


def write_attempt_immutable(attempts_dir: Path, number: int, payload: dict):
    need(1 <= number <= MAX_ATTEMPTS, "attempt number")
    p = attempts_dir / ("attempt-%d.json" % number)
    data = (json.dumps(payload, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode()
    need(not any(m in data for m in (b"/" + b"Users/", b"/" + b"private/")),
         "attempt private path leak")
    need(b"hoa.seed=" not in data, "attempt seed leak")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    return p, hashlib.sha256(data).hexdigest()


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
