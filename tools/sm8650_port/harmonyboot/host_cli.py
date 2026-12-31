#!/usr/bin/env python3
"""Lightweight macOS Host CLI for HarmonyBoot USB control protocol (hb-proto/1).

Zero third-party dependencies (stdlib termios/select/hmac/hashlib/secrets/json only).
Security & protocol reuse invariants:
  - NO hardcoded shared default HMAC key anywhere
  - NO literal secret on CLI argv (uses --auth-key-file 0600 or HARMONYBOOT_AUTH_KEY_FILE/ENV)
  - `keygen -o <path>` generates per-device 256-bit CSPRNG key with 0600 permissions and
    refuses to write inside any Git worktree; never prints secret to stdout/logs
  - Tracks protocol, stage ("boot_selector" / future "runtime_diag"), device_id,
    and session_id cleanly across auto-reconnects

Supported v1 commands:
  keygen, hello, status, list, hold, resume, boot android, boot harmony, logs, watch
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import select
import stat
import sys
import termios
import time
from typing import Any

PROTOCOL_VERSION = "hb-proto/1"
DEFAULT_GLOB = "/dev/cu.usbmodem*"
AUTH_KEY_MIN_LEN = 16


class HarmonyBootError(RuntimeError):
    """Structured client error for HarmonyBoot transport/protocol failures."""

    def __init__(self, code: str, message: str, response: dict[str, Any] | None = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.response = response or {}


def compute_auth_hmac(auth_key: str, session_nonce: str, canonical_cmd: str) -> str:
    msg = f"{session_nonce}:{canonical_cmd}".encode("utf-8")
    return hmac.new(auth_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def is_inside_git_worktree(path: Path) -> bool:
    cur = path.resolve()
    if cur.is_file() or not cur.exists():
        cur = cur.parent
    for parent in (cur, *cur.parents):
        if (parent / ".git").exists():
            return True
    return False


def generate_key_file(dest: str) -> dict[str, Any]:
    """Generate a per-device 256-bit CSPRNG key outside Git with 0600 mode."""
    p = Path(dest).expanduser()
    if is_inside_git_worktree(p):
        raise HarmonyBootError("ERR_UNSAFE_KEY_PATH", "refusing to write per-device key inside a Git worktree")
    if p.exists() or p.is_symlink():
        raise HarmonyBootError("ERR_KEY_EXISTS", "refusing to overwrite existing key file")
    p.parent.mkdir(parents=True, exist_ok=True)
    key_hex = secrets.token_hex(32)
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (key_hex + "\n").encode("ascii"))
    finally:
        os.close(fd)
    return {
        "ok": True,
        "cmd": "keygen",
        "key_bits": 256,
        "mode": "0600",
        "path_name": p.name,
    }


def load_key_file(path: str) -> str:
    """Load per-device HMAC key from an owner-only (0600) regular file."""
    p = Path(path).expanduser()
    if p.is_symlink() or not p.is_file():
        raise HarmonyBootError("ERR_BAD_KEY_FILE", "key file must be a regular non-symlink file")
    st = os.stat(p)
    if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        raise HarmonyBootError("ERR_INSECURE_KEY_PERM", "key file permissions must be 0600 (no group/other access)")
    key = p.read_text(encoding="utf-8").strip()
    if len(key) < AUTH_KEY_MIN_LEN:
        raise HarmonyBootError("ERR_WEAK_KEY", f"key must be at least {AUTH_KEY_MIN_LEN} characters")
    return key


def resolve_auth_key(auth_key_file: str | None = None, auth_key: str | None = None) -> str | None:
    if auth_key is not None:
        return auth_key
    kf = auth_key_file or os.environ.get("HARMONYBOOT_AUTH_KEY_FILE")
    if kf:
        return load_key_file(kf)
    env_key = os.environ.get("HARMONYBOOT_AUTH_KEY")
    if env_key:
        if len(env_key.strip()) < AUTH_KEY_MIN_LEN:
            raise HarmonyBootError("ERR_WEAK_KEY", f"env key must be at least {AUTH_KEY_MIN_LEN} characters")
        return env_key.strip()
    return None


def discover_ports(port: str | None = None, pattern: str = DEFAULT_GLOB) -> list[str]:
    if port:
        return [port] if os.path.exists(port) else []
    return sorted(p for p in glob.glob(pattern) if os.path.exists(p))


def open_serial_raw(path: str) -> int:
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        attrs = termios.tcgetattr(fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        termios.tcflush(fd, termios.TCIOFLUSH)
        return fd
    except Exception:
        os.close(fd)
        raise


class HarmonyBootClient:
    """Reusable USB/PTY client for both boot_selector and future runtime_diag stages."""

    def __init__(
        self,
        port: str | None = None,
        glob_pattern: str = DEFAULT_GLOB,
        auth_key_file: str | None = None,
        auth_key: str | None = None,
        io_timeout_s: float = 2.0,
        poll_ms: int = 50,
    ):
        self.port = port
        self.glob_pattern = glob_pattern
        self.auth_key = resolve_auth_key(auth_key_file=auth_key_file, auth_key=auth_key)
        self.io_timeout_s = io_timeout_s
        self.poll_ms = max(10, poll_ms)
        self.fd: int = -1
        self.active_port: str | None = None
        self.session_nonce: str | None = None
        self.session_id: str | None = None
        self.stage: str | None = None
        self.device_id: str | None = None
        self.auth_required: bool = True
        self.auth_configured: bool = False
        self.hello_info: dict[str, Any] | None = None
        self.reconnect_count: int = 0

    def close(self) -> None:
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1
        self.session_nonce = None
        self.hello_info = None

    def __enter__(self) -> "HarmonyBootClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def connect(self, wait: bool = False, wait_timeout_s: float = 15.0) -> dict[str, Any]:
        deadline = time.monotonic() + (wait_timeout_s if wait else 0.0)
        last_err: str = "no matching device found"
        while True:
            candidates = discover_ports(self.port, self.glob_pattern)
            for cand in candidates:
                self.close()
                try:
                    self.fd = open_serial_raw(cand)
                    self.active_port = cand
                    return self.hello()
                except Exception as exc:
                    last_err = f"{cand}: {exc}"
                    self.close()
            if not wait or time.monotonic() >= deadline:
                raise HarmonyBootError("ERR_CONNECT", last_err)
            time.sleep(self.poll_ms / 1000.0)

    def _raw_exchange(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.fd < 0:
            raise HarmonyBootError("ERR_NOT_CONNECTED", "serial transport not open")
        wire = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            written = 0
            while written < len(wire):
                _, w, _ = select.select([], [self.fd], [], self.io_timeout_s)
                if not w:
                    raise HarmonyBootError("ERR_WRITE_TIMEOUT", "serial write timed out")
                n = os.write(self.fd, wire[written:])
                if n <= 0:
                    raise HarmonyBootError("ERR_DISCONNECTED", "serial write returned 0")
                written += n
        except OSError as exc:
            raise HarmonyBootError("ERR_IO", str(exc)) from exc

        buf = bytearray()
        deadline = time.monotonic() + self.io_timeout_s
        while time.monotonic() < deadline:
            rem = max(0.01, deadline - time.monotonic())
            r, _, _ = select.select([self.fd], [], [], min(0.1, rem))
            if not r:
                continue
            try:
                chunk = os.read(self.fd, 4096)
            except BlockingIOError:
                continue
            except OSError as exc:
                raise HarmonyBootError("ERR_DISCONNECTED", str(exc)) from exc
            if not chunk:
                raise HarmonyBootError("ERR_DISCONNECTED", "peer closed serial port")
            buf.extend(chunk)
            nl = buf.find(b"\n")
            if nl >= 0:
                line = bytes(buf[:nl]).decode("utf-8", errors="replace").strip()
                try:
                    return json.loads(line)
                except json.JSONDecodeError as exc:
                    raise HarmonyBootError("ERR_BAD_JSON", f"invalid json: {line!r}") from exc
        raise HarmonyBootError("ERR_READ_TIMEOUT", "timed out waiting for device response")

    def send_command(
        self,
        cmd: str,
        extra: dict[str, Any] | None = None,
        needs_auth: bool = False,
        retries: int = 1,
        reconnect_wait_s: float = 3.0,
    ) -> dict[str, Any]:
        last_exc: Exception | None = None
        for attempt in range(max(1, retries + 1)):
            try:
                if self.fd < 0:
                    self.connect(wait=(attempt > 0), wait_timeout_s=reconnect_wait_s)
                    if attempt > 0:
                        self.reconnect_count += 1
                payload: dict[str, Any] = {"cmd": cmd}
                if extra:
                    payload.update(extra)
                if needs_auth and self.auth_required:
                    if not self.auth_key:
                        raise HarmonyBootError("ERR_AUTH_KEY_MISSING", "provide --auth-key-file (0600) or HARMONYBOOT_AUTH_KEY_FILE")
                    if not self.session_nonce:
                        self.hello()
                    assert self.session_nonce is not None
                    payload["auth"] = compute_auth_hmac(self.auth_key, self.session_nonce, cmd)
                resp = self._raw_exchange(payload)
                if not resp.get("ok"):
                    raise HarmonyBootError(
                        str(resp.get("error", "ERR_REMOTE")),
                        str(resp.get("detail", "command rejected")),
                        response=resp,
                    )
                return resp
            except HarmonyBootError as exc:
                last_exc = exc
                if exc.code in ("ERR_DISCONNECTED", "ERR_IO", "ERR_READ_TIMEOUT") and attempt < retries:
                    self.close()
                    time.sleep(self.poll_ms / 1000.0)
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def hello(self) -> dict[str, Any]:
        resp = self._raw_exchange({"cmd": "hello", "protocol": PROTOCOL_VERSION})
        if not resp.get("ok"):
            raise HarmonyBootError(
                str(resp.get("error", "ERR_HELLO")),
                str(resp.get("detail", "hello failed")),
                response=resp,
            )
        self.session_nonce = str(resp.get("session_nonce", ""))
        self.session_id = str(resp.get("session_id", ""))
        self.stage = str(resp.get("stage", ""))
        self.device_id = str(resp.get("device_id", ""))
        self.auth_required = bool(resp.get("auth_required", True))
        self.auth_configured = bool(resp.get("auth_configured", False))
        self.hello_info = resp
        return resp

    def status(self, retries: int = 1) -> dict[str, Any]:
        return self.send_command("status", retries=retries)

    def list_systems(self, retries: int = 1) -> dict[str, Any]:
        return self.send_command("list", retries=retries)

    def hold(self, retries: int = 1) -> dict[str, Any]:
        return self.send_command("hold", needs_auth=True, retries=retries)

    def resume(self, retries: int = 1) -> dict[str, Any]:
        return self.send_command("resume", needs_auth=True, retries=retries)

    def boot(self, target: str, retries: int = 0) -> dict[str, Any]:
        if target not in ("android", "harmony"):
            raise HarmonyBootError("ERR_INVALID_TARGET", f"unsupported target: {target}")
        return self.send_command(f"boot {target}", needs_auth=True, retries=retries)

    def logs(self, since_seq: int = 0, limit: int = 32, retries: int = 1) -> dict[str, Any]:
        return self.send_command(
            "logs",
            extra={"since_seq": int(since_seq), "limit": int(limit)},
            retries=retries,
        )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="harmonyboot-cli",
        description="Lightweight macOS Host CLI for HarmonyBoot USB control (hb-proto/1)",
    )
    p.add_argument("--port", default=None, help="Explicit serial/PTY path")
    p.add_argument("--glob", dest="glob_pattern", default=DEFAULT_GLOB,
                   help="Glob pattern for USB CDC-ACM discovery (default: /dev/cu.usbmodem*)")
    p.add_argument("--wait", action="store_true",
                   help="Pre-listen and wait until device enumerates")
    p.add_argument("--timeout", type=float, default=15.0,
                   help="Maximum wait timeout in seconds when --wait is enabled")
    p.add_argument("--io-timeout", type=float, default=2.0,
                   help="Per-command I/O timeout in seconds")
    p.add_argument("--poll-ms", type=int, default=50,
                   help="Discovery polling interval in milliseconds")
    p.add_argument("--retries", type=int, default=1,
                   help="Auto-reconnect retries on transient serial disconnect")
    p.add_argument("--auth-key-file", default=None,
                   help="Path to 0600 per-device HMAC key file (or set HARMONYBOOT_AUTH_KEY_FILE)")
    p.add_argument("--json", action="store_true", default=True,
                   help="Emit structured JSON output (default)")

    sub = p.add_subparsers(dest="command", required=True)
    pk = sub.add_parser("keygen", help="Generate a 256-bit per-device key file (0600, outside Git)")
    pk.add_argument("-o", "--output", required=True, help="Output key path outside Git")

    sub.add_parser("hello", help="Identify device, stage, session and negotiate protocol")
    sub.add_parser("status", help="Query current boot manager state")
    sub.add_parser("list", help="List bootable operating systems")
    sub.add_parser("hold", help="Pause boot countdown")
    sub.add_parser("resume", help="Resume boot countdown")

    pb = sub.add_parser("boot", help="Boot target operating system for this session")
    pb.add_argument("target", choices=("android", "harmony"), help="Target OS")

    pl = sub.add_parser("logs", help="Fetch selector stage ring-buffer logs")
    pl.add_argument("--since-seq", type=int, default=0, help="Start from log sequence number")
    pl.add_argument("--limit", type=int, default=32, help="Maximum entries to return (1..32)")

    pw = sub.add_parser("watch", help="Wait for device, negotiate hello, optionally hold & query status")
    pw.add_argument("--auto-hold", action="store_true",
                    help="Immediately pause countdown on attach")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "keygen":
            print(json.dumps(generate_key_file(args.output), ensure_ascii=False))
            return 0
        client = HarmonyBootClient(
            port=args.port,
            glob_pattern=args.glob_pattern,
            auth_key_file=args.auth_key_file,
            io_timeout_s=args.io_timeout,
            poll_ms=args.poll_ms,
        )
        with client:
            hello_resp = client.connect(wait=args.wait, wait_timeout_s=args.timeout)
            cmd = args.command
            if cmd == "hello":
                out: dict[str, Any] = hello_resp
            elif cmd == "status":
                out = client.status(retries=args.retries)
            elif cmd == "list":
                out = client.list_systems(retries=args.retries)
            elif cmd == "hold":
                out = client.hold(retries=args.retries)
            elif cmd == "resume":
                out = client.resume(retries=args.retries)
            elif cmd == "boot":
                out = client.boot(args.target, retries=0)
            elif cmd == "logs":
                out = client.logs(since_seq=args.since_seq, limit=args.limit, retries=args.retries)
            elif cmd == "watch":
                hold_resp = client.hold(retries=args.retries) if args.auto_hold else None
                status_resp = client.status(retries=args.retries)
                out = {
                    "ok": True,
                    "cmd": "watch",
                    "port": client.active_port,
                    "stage": client.stage,
                    "device_id": client.device_id,
                    "session_id": client.session_id,
                    "hello": hello_resp,
                    "hold": hold_resp,
                    "status": status_resp,
                }
            else:
                raise HarmonyBootError("ERR_UNKNOWN_CLI_CMD", cmd)
            print(json.dumps(out, ensure_ascii=False))
            return 0
    except HarmonyBootError as exc:
        err_out = {"ok": False, "error": exc.code, "detail": exc.message}
        if exc.response:
            err_out["remote"] = exc.response
        print(json.dumps(err_out, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
