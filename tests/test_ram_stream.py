"""T07 acceptance tests: deterministic RAM stream frames (Mac only, 0 ADB)."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "tools" / "ram_stream.py"
SMOKE_BUILD = ROOT / "tests" / "smoke" / "build_smoke.py"
SMOKE_BIN = ROOT / "artifacts" / "smoke" / "smoke_init"


def load_module():
    spec = importlib.util.spec_from_file_location("hoa_ram_stream", MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RS = load_module()


def craft_frame(
    entries,
    *,
    magic=None,
    end_magic=None,
    version=None,
    flags=0,
    count=None,
    total=None,
    pkg_digest=None,
    trailing=b"",
):
    """Build a frame from raw entry dicts, bypassing validation on purpose."""
    magic = RS.MAGIC if magic is None else magic
    end_magic = RS.END_MAGIC if end_magic is None else end_magic
    version = RS.VERSION if version is None else version
    count = len(entries) if count is None else count
    total = sum(len(e["payload"]) for e in entries) if total is None else total

    body = RS.HEADER.pack(magic, version, flags, count, total)
    for e in entries:
        raw_path = e["path"]
        digest = hashlib.sha256(e["payload"]).digest()
        if "digest" in e:
            digest = e["digest"]
        body += RS.ENTRY.pack(len(raw_path), e["mode"], len(e["payload"]), digest)
        body += raw_path + e["payload"]

    if pkg_digest is None:
        pkg_digest = hashlib.sha256(body).digest()
    return body + RS.TRAILER.pack(end_magic, pkg_digest) + trailing


def entry(path: bytes, payload: bytes = b"x", mode: int = 0o644, **kw):
    out = {"path": path, "payload": payload, "mode": mode}
    out.update(kw)
    return out


class RoundTripTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SMOKE_BIN.exists():
            subprocess.run([sys.executable, str(SMOKE_BUILD)], check=True)

    def test_smoke_binary_roundtrip_is_byte_identical(self):
        data = SMOKE_BIN.read_bytes()
        self.assertIn(b"\x00", data)  # NUL bytes inside a real ELF
        frame = RS.encode_frame([("bin/smoke_init", data, 0o755)])
        decoded = RS.decode_frame(frame)
        self.assertEqual(len(decoded), 1)
        path, payload, mode = decoded[0]
        self.assertEqual(path, "bin/smoke_init")
        self.assertEqual(payload, data)
        self.assertEqual(len(payload), len(data))
        self.assertEqual(hashlib.sha256(payload).digest(), hashlib.sha256(data).digest())
        self.assertEqual(mode, 0o755)

    def test_encoding_is_deterministic(self):
        items = [("a.txt", b"alpha", 0o644), ("dir/b.bin", b"\x00\x01\x02", 0o600)]
        first = RS.encode_frame(items)
        second = RS.encode_frame(items)
        self.assertEqual(first, second)
        self.assertEqual(RS.decode_frame(first), RS.decode_frame(second))

    def test_empty_frame(self):
        frame = RS.encode_frame([])
        self.assertEqual(RS.decode_frame(frame), [])

    def test_max_total_override_allows_larger_frame(self):
        payload = b"z" * (40 << 10)
        frame = RS.encode_frame([("big.bin", payload, 0o644)], max_total=64 << 10)
        with self.assertRaises(RS.StreamError) as ctx:
            RS.decode_frame(frame, max_total=32 << 10)
        self.assertEqual(ctx.exception.code, RS.E_BUDGET)
        self.assertEqual(
            RS.decode_frame(frame, max_total=64 << 10)[0][1], payload
        )


class RejectTest(unittest.TestCase):
    def assert_reject(self, blob, code, max_total=RS.DEFAULT_MAX_TOTAL):
        with self.assertRaises(RS.StreamError) as ctx:
            RS.decode_frame(blob, max_total=max_total)
        self.assertEqual(ctx.exception.code, code, str(ctx.exception))

    def test_bad_magic(self):
        self.assert_reject(craft_frame([], magic=b"BADMAGIC"), RS.E_MAGIC)

    def test_bad_version(self):
        self.assert_reject(craft_frame([], version=99), RS.E_VERSION)

    def test_bad_flags(self):
        self.assert_reject(craft_frame([], flags=1), RS.E_FLAGS)

    def test_truncated_header(self):
        self.assert_reject(b"HOA-RAM", RS.E_TRUNCATED)

    def test_truncated_entry_header(self):
        frame = craft_frame([entry(b"a")])
        self.assert_reject(frame[: RS.HEADER.size + 10], RS.E_TRUNCATED)

    def test_truncated_payload(self):
        frame = craft_frame([entry(b"a", b"0123456789")])
        self.assert_reject(frame[:-45], RS.E_TRUNCATED)

    def test_missing_trailer(self):
        frame = craft_frame([entry(b"a")])
        self.assert_reject(frame[: -RS.TRAILER.size], RS.E_TRUNCATED)

    def test_trailing_bytes(self):
        frame = craft_frame([entry(b"a")], trailing=b"EXTRA")
        self.assert_reject(frame, RS.E_TRAILING)

    def test_bad_end_magic(self):
        self.assert_reject(craft_frame([], end_magic=b"WRONGEND"), RS.E_END_MAGIC)

    def test_absolute_path(self):
        self.assert_reject(craft_frame([entry(b"/etc/passwd")]), RS.E_PATH_ABS)

    def test_dotdot_escape(self):
        self.assert_reject(craft_frame([entry(b"../escape")]), RS.E_PATH_ESCAPE)
        self.assert_reject(craft_frame([entry(b"a/../../b")]), RS.E_PATH_ESCAPE)

    def test_dot_component(self):
        self.assert_reject(craft_frame([entry(b"./a")]), RS.E_PATH_ESCAPE)

    def test_empty_component(self):
        self.assert_reject(craft_frame([entry(b"a//b")]), RS.E_PATH_EMPTY)
        self.assert_reject(craft_frame([entry(b"a/")]), RS.E_PATH_EMPTY)

    def test_nul_in_name(self):
        self.assert_reject(craft_frame([entry(b"a\x00b")]), RS.E_PATH_NUL)

    def test_invalid_utf8_name(self):
        self.assert_reject(craft_frame([entry(b"a\xffb")]), RS.E_PATH_UTF8)

    def test_duplicate_path(self):
        self.assert_reject(
            craft_frame([entry(b"same"), entry(b"same")]), RS.E_PATH_DUP
        )

    def test_symlink_entry_rejected(self):
        self.assert_reject(
            craft_frame([entry(b"link", mode=0o120777)]), RS.E_ENTRY_TYPE
        )

    def test_device_entries_rejected(self):
        for mode in (0o020644, 0o060644, 0o010644, 0o140644):
            self.assert_reject(
                craft_frame([entry(b"dev", mode=mode)]), RS.E_ENTRY_TYPE
            )

    def test_unsafe_mode_bits(self):
        self.assert_reject(
            craft_frame([entry(b"suid", mode=0o104755)]), RS.E_MODE
        )

    def test_entry_too_large_for_limit(self):
        # declared_total stays within the limit so the per-entry check fires.
        frame = craft_frame([entry(b"big", b"0123456789")], total=0)
        self.assert_reject(frame, RS.E_TOO_LARGE, max_total=4)

    def test_declared_total_over_budget(self):
        frame = craft_frame([entry(b"a", b"xx")], total=10)
        self.assert_reject(frame, RS.E_BUDGET, max_total=8)

    def test_declared_total_mismatch(self):
        frame = craft_frame([entry(b"a", b"xx")], total=1)
        self.assert_reject(frame, RS.E_BUDGET)

    def test_file_digest_mismatch(self):
        frame = craft_frame(
            [entry(b"a", b"payload", digest=b"\x00" * 32)]
        )
        self.assert_reject(frame, RS.E_HASH)

    def test_package_digest_mismatch(self):
        frame = craft_frame([entry(b"a", b"payload")], pkg_digest=b"\x11" * 32)
        self.assert_reject(frame, RS.E_PKG_HASH)

    def test_too_many_entries(self):
        self.assert_reject(
            craft_frame([], count=RS.MAX_ENTRIES + 1), RS.E_COUNT
        )

    def test_path_too_long(self):
        long_path = b"a" * (RS.MAX_PATH + 1)
        self.assert_reject(craft_frame([entry(long_path)]), RS.E_PATH_LEN)


class PackerValidationTest(unittest.TestCase):
    def assert_pack_reject(self, entries, code, max_total=RS.HARD_MAX_TOTAL):
        with self.assertRaises(RS.StreamError) as ctx:
            RS.encode_frame(entries, max_total=max_total)
        self.assertEqual(ctx.exception.code, code)

    def test_pack_rejects_absolute(self):
        self.assert_pack_reject([("/abs", b"x", 0o644)], RS.E_PATH_ABS)

    def test_pack_rejects_escape(self):
        self.assert_pack_reject([("../up", b"x", 0o644)], RS.E_PATH_ESCAPE)

    def test_pack_rejects_duplicates(self):
        self.assert_pack_reject(
            [("a", b"1", 0o644), ("a", b"2", 0o644)], RS.E_PATH_DUP
        )

    def test_pack_rejects_non_regular_mode(self):
        self.assert_pack_reject([("l", b"x", 0o120777)], RS.E_ENTRY_TYPE)

    def test_pack_rejects_budget(self):
        self.assert_pack_reject(
            [("a", b"x" * 6, 0o644), ("b", b"y" * 6, 0o644)],
            RS.E_BUDGET,
            max_total=10,
        )

    def test_pack_rejects_hard_cap(self):
        self.assert_pack_reject(
            [], RS.E_BUDGET, max_total=RS.HARD_MAX_TOTAL + 1
        )

    def test_pack_paths_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "real").write_bytes(b"data")
            (root / "link").symlink_to(root / "real")
            with self.assertRaises(RS.StreamError) as ctx:
                RS.pack_paths(root, ["link"])
            self.assertEqual(ctx.exception.code, RS.E_ENTRY_TYPE)

    def test_pack_paths_refuses_escape(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(RS.StreamError) as ctx:
                RS.pack_paths(Path(td), ["../outside"])
            self.assertIn(ctx.exception.code, (RS.E_PATH_ESCAPE, RS.E_PATH_EMPTY))

    def test_pack_paths_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sub").mkdir()
            (root / "sub" / "f.bin").write_bytes(b"\x00\x01")
            (root / "sub" / "f.bin").chmod(0o644)
            frame = RS.pack_paths(root, ["sub/f.bin"])
            self.assertEqual(
                RS.decode_frame(frame),
                [("sub/f.bin", b"\x00\x01", 0o644)],
            )


class StreamDecodeTest(unittest.TestCase):
    @staticmethod
    def reader(blob, step):
        pos = 0

        def read(amount):
            nonlocal pos
            take = min(amount, step, len(blob) - pos)
            chunk = blob[pos : pos + take]
            pos += len(chunk)
            return chunk

        return read

    def test_short_reads_reassemble(self):
        items = [("a.txt", b"alpha", 0o644), ("dir/b.bin", b"\x00\x01\x02", 0o600)]
        frame = RS.encode_frame(items)
        for step in (1, 2, 3, 7, 13, 64, 4096):
            with self.subTest(step=step):
                got = RS.decode_stream(self.reader(frame, step))
                self.assertEqual(got.entries, items)
                self.assertEqual(got.payload_bytes, 8)
                self.assertEqual(got.frame_bytes, len(frame))

    def test_short_read_eof_is_truncated(self):
        frame = RS.encode_frame([("a", b"x" * 10, 0o644)])
        half = frame[: len(frame) // 2]
        with self.assertRaises(RS.StreamError) as ctx:
            RS.decode_stream(self.reader(half, 1))
        self.assertEqual(ctx.exception.code, RS.E_TRUNCATED)

    def test_frame_budget_is_enforced_exactly(self):
        frame = RS.encode_frame([("a", b"x" * 10, 0o644)])
        got = RS.decode_stream(
            self.reader(frame, 3), max_total=32, max_frame_bytes=len(frame)
        )
        self.assertEqual(got.entries, [("a", b"x" * 10, 0o644)])
        with self.assertRaises(RS.StreamError) as ctx:
            RS.decode_stream(
                self.reader(frame, 3), max_total=32, max_frame_bytes=len(frame) - 1
            )
        self.assertEqual(ctx.exception.code, RS.E_FRAME_BUDGET)

    def test_stream_rejections_keep_codes(self):
        cases = [
            (craft_frame([entry(b"a")], trailing=b"X"), RS.E_TRAILING),
            (
                craft_frame([entry(b"a", b"payload", digest=b"\x00" * 32)]),
                RS.E_HASH,
            ),
            (
                craft_frame([entry(b"a", b"payload")], pkg_digest=b"\x11" * 32),
                RS.E_PKG_HASH,
            ),
            (craft_frame([], magic=b"BADMAGIC"), RS.E_MAGIC),
            (craft_frame([entry(b"a" * (RS.MAX_COMPONENT + 1))]), RS.E_PATH_COMPONENT),
        ]
        for blob, code in cases:
            with self.subTest(code=code):
                with self.assertRaises(RS.StreamError) as ctx:
                    RS.decode_stream(self.reader(blob, 1))
                self.assertEqual(ctx.exception.code, code)

    def test_reader_contract_is_checked(self):
        frame = RS.encode_frame([])
        with self.assertRaises(RS.StreamError) as ctx:
            RS.decode_stream(lambda n: "not bytes")
        self.assertEqual(ctx.exception.code, RS.E_READ)

        def overread(amount):
            return frame[: amount + 1]

        with self.assertRaises(RS.StreamError) as ctx:
            RS.decode_stream(overread)
        self.assertEqual(ctx.exception.code, RS.E_READ)


class BoundaryTest(unittest.TestCase):
    def test_path_at_exact_limit_roundtrips(self):
        path = "/".join(["a" * RS.MAX_COMPONENT] * 16)
        self.assertEqual(len(path), RS.MAX_PATH)
        frame = RS.encode_frame([(path, b"x", 0o644)])
        self.assertEqual(RS.decode_frame(frame), [(path, b"x", 0o644)])

    def test_path_one_byte_over_limit(self):
        path = "a" * (RS.MAX_PATH + 1)
        with self.assertRaises(RS.StreamError) as ctx:
            RS.encode_frame([(path, b"x", 0o644)])
        self.assertEqual(ctx.exception.code, RS.E_PATH_LEN)

    def test_component_at_and_over_name_max(self):
        ok = "a" * RS.MAX_COMPONENT
        self.assertEqual(
            RS.decode_frame(RS.encode_frame([(ok, b"x", 0o644)])),
            [(ok, b"x", 0o644)],
        )
        with self.assertRaises(RS.StreamError) as ctx:
            RS.encode_frame([("a" * (RS.MAX_COMPONENT + 1), b"x", 0o644)])
        self.assertEqual(ctx.exception.code, RS.E_PATH_COMPONENT)

    def test_total_equal_to_limit_is_accepted(self):
        items = [("a", b"x" * 3, 0o644), ("b", b"y" * 5, 0o644)]
        frame = RS.encode_frame(items, max_total=8)
        self.assertEqual(RS.decode_frame(frame, max_total=8), items)
        with self.assertRaises(RS.StreamError) as ctx:
            RS.decode_frame(frame, max_total=7)
        self.assertEqual(ctx.exception.code, RS.E_BUDGET)

    def test_one_byte_over_total_is_rejected(self):
        frame = craft_frame([entry(b"a", b"x" * 9)], total=9)
        with self.assertRaises(RS.StreamError) as ctx:
            RS.decode_frame(frame, max_total=8)
        self.assertEqual(ctx.exception.code, RS.E_BUDGET)

    def test_hard_cap_constant_is_the_decode_ceiling(self):
        frame = RS.encode_frame([("a", b"x", 0o644)], max_total=RS.HARD_MAX_TOTAL)
        self.assertEqual(
            RS.decode_frame(frame, max_total=RS.HARD_MAX_TOTAL),
            [("a", b"x", 0o644)],
        )
        with self.assertRaises(RS.StreamError) as ctx:
            RS.decode_frame(frame, max_total=RS.HARD_MAX_TOTAL + 1)
        self.assertEqual(ctx.exception.code, RS.E_BUDGET)


class AccountingTest(unittest.TestCase):
    def test_payload_frame_peak_and_rootfs_are_distinct(self):
        small = [("a", b"x" * 10, 0o644), ("dir/b", b"y" * 5000, 0o600)]
        acc = RS.frame_accounting(small)
        self.assertEqual(acc["payload_bytes"], 5010)
        self.assertEqual(acc["path_bytes"], 6)
        self.assertEqual(
            acc["frame_bytes"],
            RS.HEADER.size
            + RS.TRAILER.size
            + (RS.ENTRY.size + 1 + 10)
            + (RS.ENTRY.size + 5 + 5000),
        )
        self.assertEqual(acc["frame_bytes"], len(RS.encode_frame(small)))
        # root + "dir" + "a" + "dir/b" pages, then the two file payloads.
        self.assertEqual(acc["tmpfs_bytes"], RS.PAGE * 2 + RS.PAGE + 2 * RS.PAGE)
        self.assertEqual(acc["rootfs_bytes"], 0)
        self.assertGreater(acc["receive_peak_bytes"], acc["payload_bytes"])

    def test_chunk_mode_bounds_the_largest_entry(self):
        big = b"z" * (RS.CHUNK + 10)
        entries = [("big", big, 0o644)]
        chunk = RS.frame_accounting(entries, mode="chunk")
        entry = RS.frame_accounting(entries, mode="entry")
        whole = RS.frame_accounting(entries, mode="whole")
        self.assertEqual(chunk["receive_peak_bytes"], chunk["tmpfs_bytes"] + RS.CHUNK)
        self.assertEqual(entry["receive_peak_bytes"], entry["tmpfs_bytes"] + len(big))
        self.assertGreater(whole["receive_peak_bytes"], entry["receive_peak_bytes"])
        self.assertEqual(chunk["rootfs_bytes"], 0)

    def test_nested_directories_are_counted(self):
        acc = RS.frame_accounting([("a/b/c", b"x", 0o644)])
        # root + "a" + "a/b" + one data page
        self.assertEqual(acc["tmpfs_bytes"], RS.PAGE * 4)

    def test_unknown_accounting_mode_is_rejected(self):
        with self.assertRaises(RS.StreamError) as ctx:
            RS.frame_accounting([], mode="guess")
        self.assertEqual(ctx.exception.code, RS.E_BUDGET)


class PackerBoundaryTest(unittest.TestCase):
    def test_pack_paths_exact_budget_and_one_byte_over(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "f").write_bytes(b"0123456789abcdef")
            frame = RS.pack_paths(root, ["f"], max_total=16)
            self.assertEqual(RS.decode_frame(frame, max_total=16), [("f", b"0123456789abcdef", 0o644)])
            with self.assertRaises(RS.StreamError) as ctx:
                RS.pack_paths(root, ["f"], max_total=15)
            self.assertEqual(ctx.exception.code, RS.E_TOO_LARGE)


class StatusTest(unittest.TestCase):
    def test_ready_and_fail_roundtrip(self):
        ready = RS.encode_status()
        self.assertEqual(len(ready), 16)
        self.assertEqual(
            RS.decode_status(ready),
            {"code": "READY", "stage": "UNKNOWN_0", "detail": 0},
        )
        fail = RS.encode_status(RS.ST_FAIL, stage=4, detail=17)
        self.assertEqual(
            RS.decode_status(fail),
            {"code": "FAIL", "stage": "RECEIVE_S1", "detail": 17},
        )

    def test_bad_status_is_rejected(self):
        good = RS.encode_status()
        cases = [
            good[:15],
            good + b"\x00",
            b"BAD-STAT" + good[8:],
            RS.STATUS.pack(RS.STATUS_MAGIC, 9, 0, 0, 0),
            RS.STATUS.pack(RS.STATUS_MAGIC, RS.ST_READY, 0, 0, 1),
        ]
        for blob in cases:
            with self.subTest(blob=blob):
                with self.assertRaises(RS.StreamError) as ctx:
                    RS.decode_status(blob)
                self.assertEqual(ctx.exception.code, RS.E_STATUS)

    def test_invalid_status_fields_are_rejected(self):
        with self.assertRaises(RS.StreamError):
            RS.encode_status(9)
        with self.assertRaises(RS.StreamError):
            RS.encode_status(stage=256)
        with self.assertRaises(RS.StreamError):
            RS.encode_status(detail=65536)


if __name__ == "__main__":
    unittest.main()
