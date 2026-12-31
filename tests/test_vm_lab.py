import hashlib
import json
import os
import shutil
import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.vm_lab import erofs, guest, pack, runner, experiment  # noqa: E402

L53 = Path.home() / "harmony-firmware/mate60pro-6.0.0.108-sp6/images"
RAW1 = Path.home() / "harmony-firmware/hoa-adr001-raw/attempt-1"
PRIV = "/" + "Users/"
PRIVB = PRIV.encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def _manifest_from_entries(entries, probe_entries=None):
    rows = []
    for p, e in sorted(entries.items()):
        rows.append({
            "path": p, "kind": e.kind, "mode": "0%o" % e.mode,
            "uid": e.uid, "gid": e.gid, "nlink": e.nlink, "source": e.src,
            "size": len(e.content()) if e.kind in ("file", "symlink") else 0,
            "xattrs": [{"name": k, "bytes": len(v), "sha256": sha(v)}
                       for k, v in sorted(e.xattrs.items())],
        })
    return {
        "schema": "adr001-open-source-build-v2",
        "open_source_only": True, "commercial_bytes": False,
        "required_mount_dirs": list(pack.REQUIRED_MOUNT_DIRS),
        "entries": rows,
        "disk": {"sha256": "a" * 64, "bytes": 123456},
        "initramfs": {"sha256": "b" * 64, "bytes": 1234},
    }


def _valid_case(session="a" * 16, memory_mb=1024):
    entries = guest.open_source_entries(b"PROBE")
    manifest = _manifest_from_entries(entries)
    result = {
        "task": "ADR001", "session": session, "started": True,
        "stop_clean": True, "guest_stop": True, "timed_out": False,
        "storage_devices": 1, "disk_readonly": True, "disk_unchanged": True,
        "disk_sha256_before": manifest["disk"]["sha256"],
        "disk_sha256_after": manifest["disk"]["sha256"],
        "initrd_sha256": manifest["initramfs"]["sha256"],
        "initrd_bytes": manifest["initramfs"]["bytes"],
        "kernel_sha256": runner.KERNEL_SHA, "config_sha256": runner.CONFIG_SHA,
        "memory_mb": memory_mb, "cpu": 2, "elapsed_ms": 322,
        "deadline_ms": 20000,
    }
    lines = [
        "ADR001_INIT_BEGIN",
        "ADR001_INIT_SEED add=1 crng=1 ms=0",
        "ADR001_INIT_DEV vda=1 major=254 minor=0",
        "ADR001_INIT_MOUNT dev=/dev/vda root=/newroot fstype=ext4 opts=ro,nodev sysfs_ro=1",
        "ADR001_INIT_RAM_MOUNTS data=64MiB tmp=64MiB dev=16MiB tmp_mode=1777_choice",
        "ADR001_INIT_DEVNODES count=5 ok=1",
        "ADR001_INIT_SWITCHROOT",
        "ADR001_INIT_EXEC path=/system/bin/init",
        "ADR001_PROBE_BEGIN pid=1 uid=0",
        "ADR001_FDS extra=0 cwd=/ pid=1 ppid=0 uid=0",
        "ADR001_OLDROOT_ESCAPE opened=0 errno=2",
        "ADR001_OLDROOT_INIT exists=1 type=symlink",
        "ADR001_MOUNT point=/ source=/dev/vda fstype=ext4 opts=ro,nodev,relatime",
        "ADR001_MOUNT point=/data source=tmpfs fstype=tmpfs opts=rw,nosuid,nodev,size=65536k,uid=1000,gid=1000,mode=771",
        "ADR001_MOUNT point=/tmp source=tmpfs fstype=tmpfs opts=rw,nosuid,nodev,size=65536k,mode=1777",
        "ADR001_MOUNT point=/dev source=tmpfs fstype=tmpfs opts=rw,nosuid,noexec,size=16384k,mode=755",
        "ADR001_MOUNT point=/proc source=proc fstype=proc opts=rw,nosuid,nodev,noexec",
        "ADR001_MOUNT point=/sys source=sysfs fstype=sysfs opts=rw,nosuid,nodev,noexec",
        "ADR001_MPOINT path=/data type=dir mode=040771 uid=1000 gid=1000",
        "ADR001_MPOINT path=/tmp type=dir mode=041777 uid=0 gid=0",
        "ADR001_MPOINT path=/dev type=dir mode=040755 uid=0 gid=0",
        "ADR001_MPOINT path=/proc type=dir mode=040555 uid=0 gid=0",
        "ADR001_MPOINT path=/sys type=dir mode=040555 uid=0 gid=0",
        "ADR001_DEVNODE path=/dev/console exists=1 type=chr mode=020600 uid=0 gid=0 major=5 minor=1 expect_major=5 expect_minor=1",
        "ADR001_DEVNODE path=/dev/null exists=1 type=chr mode=020666 uid=0 gid=0 major=1 minor=3 expect_major=1 expect_minor=3",
        "ADR001_DEVNODE path=/dev/zero exists=1 type=chr mode=020666 uid=0 gid=0 major=1 minor=5 expect_major=1 expect_minor=5",
        "ADR001_DEVNODE path=/dev/random exists=1 type=chr mode=020666 uid=0 gid=0 major=1 minor=8 expect_major=1 expect_minor=8",
        "ADR001_DEVNODE path=/dev/urandom exists=1 type=chr mode=020666 uid=0 gid=0 major=1 minor=9 expect_major=1 expect_minor=9",
        "ADR001_DEVBEHAVIOR null_write_rc=4 null_read_rc=0 zero_read_rc=4 zero_all_zero=1",
        "ADR001_BLOCK ro=1 dev=254:0",
    ]
    paths = ["/system/bin/init", "/system/etc/init.cfg",
             "/system/etc/adr001_cap", "/system/etc/adr001_hard_a",
             "/system/etc/adr001_hard_b", "/system/etc/adr001_link",
             "/system/etc/adr001_target"]
    tmap = {"file": "reg", "dir": "dir", "symlink": "sym"}
    ent = {r["path"]: r for r in manifest["entries"]}
    for p in paths:
        e = ent[p]
        ino = 700 if p.endswith("hard_a") or p.endswith("hard_b") else 100 + paths.index(p)
        lines.append("ADR001_STAT path=%s mode=%s uid=%d gid=%d size=%d ino=%d nlink=%d type=%s" % (
            p, e["mode"], e["uid"], e["gid"], e["size"], ino, e["nlink"], tmap[e["kind"]]))
    for p in paths:
        e = ent[p]
        xm = {x["name"]: x for x in e["xattrs"]}
        for name in ("security.selinux", "security.capability", "user.adr001"):
            if name in xm:
                lines.append("ADR001_XATTR path=%s name=%s len=%d sha256=%s" % (
                    p, name, xm[name]["bytes"], xm[name]["sha256"]))
            else:
                lines.append("ADR001_XATTR path=%s name=%s len=-1 errno=61" % (p, name))
    lines += [
        "ADR001_READLINK path=/system/etc/adr001_link target=adr001_target",
        "ADR001_WRITE_RO path=/system/ro_write_test opened=0 errno=30 fail_as_expected=1",
        "ADR001_WRITE_RO path=/system/bin/init opened=0 errno=30 fail_as_expected=1",
        "ADR001_RAM_WRITE path=/tmp/adr001_probe write_rc=20 readback_ok=1 cleanup_ok=1",
        "ADR001_RAM_WRITE path=/data/adr001_probe write_rc=20 readback_ok=1 cleanup_ok=1",
        "ADR001_RAM_WRITE path=/dev/adr001_probe write_rc=20 readback_ok=1 cleanup_ok=1",
        "ADR001_STATFS point=/tmp ftype=0x1021994 bsize=4096 blocks=16384 bfree=16384",
        "ADR001_STATFS point=/data ftype=0x1021994 bsize=4096 blocks=16384 bfree=16384",
        "ADR001_STATFS point=/dev ftype=0x1021994 bsize=4096 blocks=4096 bfree=4096",
        "ADR001_MEM total_kb=%d avail_kb=%d" % (memory_mb * 968, memory_mb * 907),
        "ADR001_RSS kb=64",
        "ADR001_PROBE_END rc=0",
    ]
    return manifest, result, lines


class TestOpenSourceGuest(unittest.TestCase):
    def test_freestanding_compile_newc_limits_and_init_source_contract(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            init_b = guest.compile_guest("init", t / "init")
            probe_b = guest.compile_guest("probe", t / "probe")
            self.assertLess(len(init_b), 64 * 1024)
            self.assertLess(len(probe_b), 128 * 1024)
            init_src = (REPO / "tools/vm_lab/init.c").read_text()
            self.assertLessEqual(len(init_src.splitlines()), 340)
            self.assertIn("0020000u", init_src)
            self.assertNotIn("0100000u", init_src)
            self.assertIn("dev_verify", init_src)
            self.assertIn("dev_mknod", init_src)
            self.assertIn("umask", init_src)
            self.assertIn("vda_ro", init_src)
            self.assertIn("MS_MOVE", init_src)
            self.assertNotIn("EBUSY", init_src)
            self.assertIn("mode=1777", init_src)
            self.assertIn("uid=", init_src)
            self.assertIn("RNDADDENTROPY", init_src)
            cpio1, m1 = guest.build_initramfs(init_b)
            cpio2, m2 = guest.build_initramfs(init_b)
            self.assertEqual(cpio1, cpio2)
            self.assertLess(len(cpio1), 2 << 20)
            names = {e["name"]: e for e in m1}
            self.assertEqual(names["dev/console"]["mode"], "020600")
            self.assertEqual((names["dev/console"]["rdevmajor"],
                              names["dev/console"]["rdevminor"]), (5, 1))
            self.assertEqual(m1, m2)
            probe_src = (REPO / "tools/vm_lab/probe.c").read_text()
            self.assertNotIn("u:object_r:", probe_src)
            self.assertNotIn("mate60pro", probe_src)
            self.assertIn("ADR001_DEVNODE", probe_src)
            self.assertIn("ADR001_MPOINT", probe_src)
        entries = guest.open_source_entries(b"PROBE")
        for p in pack.REQUIRED_MOUNT_DIRS:
            self.assertEqual(entries[p].kind, "dir")
        self.assertEqual((entries["/data"].uid, entries["/data"].gid,
                          stat.S_IMODE(entries["/data"].mode)), (1000, 1000, 0o771))
        for p in ("/proc", "/sys", "/dev", "/tmp"):
            self.assertEqual((entries[p].uid, entries[p].gid,
                              stat.S_IMODE(entries[p].mode)), (0, 0, 0o755))


class TestSyntheticExt4AndSafety(unittest.TestCase):
    def test_synthetic_roundtrip_mount_dirs_and_safety_negative(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td).resolve()
            entries = guest.open_source_entries(b"PROBE-ELF-CARRIER\n")
            out = t / "openroot.ext4"
            res = pack.build_ext4(entries, out, t, rebuild_compare=True)
            self.assertEqual(res["e2fsck"]["exit"], 0)
            self.assertTrue(res["rebuild_identical"])
            self.assertTrue(all(res["readback"][k] for k in (
                "metadata_ok", "content_ok", "xattr_raw_ok", "symlink_ok",
                "hardlink_ok")))
            self.assertEqual(res["readback"]["entries_checked"], len(entries))
            cap = entries["/system/etc/adr001_cap"].xattrs["security.capability"]
            self.assertEqual(len(cap), 20)
            self.assertIn(b"\xff\xfe", cap)
            self.assertFalse(entries["/system/etc/init.cfg"].xattrs["security.selinux"].endswith(b"\x00"))
            out2 = t / "again.ext4"
            pack.build_ext4(entries, out2, t, rebuild_compare=False)
            self.assertEqual(sha(out.read_bytes()), sha(out2.read_bytes()))
            # missing required mount dir must fail before build
            bad = dict(entries)
            del bad["/proc"]
            with self.assertRaises(pack.PackError):
                pack.build_ext4(bad, t / "bad.ext4", t, rebuild_compare=False)
            # symlink/xattr/hardlink validation negative
            bad2 = dict(entries)
            bad2["/system/etc/badlink"] = pack.Entry(
                path="/system/etc/badlink", kind="symlink", mode=0o120644,
                uid=0, gid=0, size=4, data=b"a b\n", src="open", nid=9999)
            with self.assertRaises(pack.PackError):
                pack.build_ext4(bad2, t / "bad2.ext4", t, rebuild_compare=False)
            bad3 = dict(entries)
            bad3["/system/etc/badx"] = pack.Entry(
                path="/system/etc/badx", kind="file", mode=0o100644, uid=0,
                gid=0, size=1, data=b"x", src="open", nid=9998,
                xattrs={"bad name": b"v"})
            with self.assertRaises(pack.PackError):
                pack.build_ext4(bad3, t / "bad3.ext4", t, rebuild_compare=False)
            e3 = entries["/system/etc/adr001_hard_a"]
            bad4 = dict(entries)
            bad4["/system/etc/adr001_hard_a"] = pack.Entry(
                path=e3.path, kind=e3.kind, mode=e3.mode, uid=e3.uid,
                gid=e3.gid, nlink=3, nid=e3.nid, src=e3.src, size=e3.size,
                data=e3.data, xattrs=dict(e3.xattrs))
            with self.assertRaises(pack.PackError):
                pack.build_ext4(bad4, t / "bad4.ext4", t, rebuild_compare=False)
            # existing output refused without overwrite; symlink and .rebuild collision
            sentinel = b"DO-NOT-TOUCH"
            existing = t / "existing.ext4"
            existing.write_bytes(sentinel)
            with self.assertRaises(pack.PackError):
                pack.build_ext4(entries, existing, t, rebuild_compare=False)
            self.assertEqual(existing.read_bytes(), sentinel)
            target = t / "target.bin"
            target.write_bytes(sentinel)
            link = t / "link.ext4"
            os.symlink(target, link)
            with self.assertRaises(pack.PackError):
                pack.build_ext4(entries, link, t, rebuild_compare=False)
            self.assertEqual(target.read_bytes(), sentinel)
            rb = t / "withrb.ext4"
            (t / "withrb.ext4.rebuild").write_bytes(sentinel)
            with self.assertRaises(pack.PackError):
                pack.build_ext4(entries, rb, t, rebuild_compare=False)
            self.assertEqual((t / "withrb.ext4.rebuild").read_bytes(), sentinel)
            self.assertFalse(rb.exists())

    def test_private_dir_and_manifest_safety(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td).resolve()
            # existing dirs are refused without chmod/unlink/rmtree
            for mode in (0o700, 0o755):
                d = t / ("existing-%o" % mode)
                d.mkdir(mode=mode)
                os.chmod(d, mode)
                sentinel = d / "keep.txt"
                sentinel.write_text("keep")
                before = (d.stat().st_mode & 0o777, sentinel.read_text())
                with self.assertRaises(pack.PackError):
                    pack.prepare_private_dir(d)
                self.assertEqual((d.stat().st_mode & 0o777, sentinel.read_text()), before)
            # inside repo / home / ancestors rejected (no creation)
            for bad in (REPO / "artifacts/adr001/should-not-exist-private",
                        Path.home(), pack.L53_IMAGES,
                        Path.home() / "harmony-firmware"):
                with self.assertRaises(pack.PackError):
                    pack.prepare_private_dir(bad)
            self.assertFalse((REPO / "artifacts/adr001/should-not-exist-private").exists())
            # new exclusive private dir + output checks
            priv = t / "new-private"
            inp = t / "input.img"
            inp.write_bytes(b"input")
            out = pack.ensure_private_out(priv, priv / "root.ext4", [inp])
            self.assertTrue(priv.is_dir())
            self.assertEqual(stat.S_IMODE(priv.stat().st_mode), 0o700)
            self.assertEqual(out.name, "root.ext4")
            # existing non-empty private dir rejected by ensure_private_out
            loc2 = t / "existing-full"
            loc2.mkdir(mode=0o700)
            (loc2 / "keep").write_text("x")
            with self.assertRaises(pack.PackError):
                pack.ensure_private_out(loc2, loc2 / "root.ext4", [inp])
            self.assertTrue((loc2 / "keep").is_file())
            # out must be direct child; equal/hardlink input; existing output for build_ext4
            with self.assertRaises(pack.PackError):
                pack.ensure_private_out(t / "new-private2", t / "outside.ext4", [inp])
            # manifest protections: protected alias, symlink target, non-schema overwrite
            prot = t / "protected.json"
            prot.write_text("protected")
            good = json.dumps({"schema": "adr001-pack-v2"}) + "\n"
            with self.assertRaises(pack.PackError):
                pack.safe_write_manifest(prot, good, protected=[prot],
                                         allow_replace=True,
                                         existing_schema_prefix="adr001-pack")
            self.assertEqual(prot.read_text(), "protected")
            sym = t / "manifest-link.json"
            sym.symlink_to(prot)
            with self.assertRaises(pack.PackError):
                pack.safe_write_manifest(sym, good, allow_replace=True,
                                         existing_schema_prefix="adr001-pack")
            self.assertEqual(prot.read_text(), "protected")
            h = t / "hard.json"
            h.write_text("abc")
            h2 = t / "hard2.json"
            os.link(h, h2)
            with self.assertRaises(pack.PackError):
                pack.safe_write_manifest(h, good, allow_replace=True,
                                         existing_schema_prefix="adr001-pack")
            self.assertEqual(h.read_text(), "abc")
            newm = t / "new-manifest.json"
            pack.safe_write_manifest(newm, good)
            self.assertEqual(stat.S_IMODE(newm.stat().st_mode), 0o600)
            with self.assertRaises(pack.PackError):
                pack.safe_write_manifest(newm, good)
            with self.assertRaises(pack.PackError):
                pack.safe_write_manifest(newm, good, allow_replace=True,
                                         existing_schema_prefix="other-schema")

    def test_erofs_rejects_unsupported_features_and_extended_inode(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "badfeature.img"
            sb = bytearray(1024 + 128 + 4096)
            struct.pack_into("<I", sb, 1024, erofs.EROFS_MAGIC)
            sb[1024 + 12] = 12
            struct.pack_into("<H", sb, 1024 + 14, 1)
            struct.pack_into("<Q", sb, 1024 + 16, 2)
            struct.pack_into("<III", sb, 1024 + 36, 1, 0, 0)
            struct.pack_into("<I", sb, 1024 + 80, 0x8)
            p.write_bytes(bytes(sb))
            with self.assertRaises(erofs.ErofsError):
                erofs.ErofsImage(str(p))
            # extended root inode (version=1) explicitly rejected
            p2 = Path(td) / "extended.img"
            b = bytearray(8192)
            struct.pack_into("<I", b, 1024, erofs.EROFS_MAGIC)
            b[1024 + 12] = 12
            struct.pack_into("<H", b, 1024 + 14, 1)
            struct.pack_into("<Q", b, 1024 + 16, 2)
            struct.pack_into("<III", b, 1024 + 36, 1, 0, 0)
            struct.pack_into("<HHH", b, 32, 1, 0, 0o040755)
            p2.write_bytes(bytes(b))
            with self.assertRaises(erofs.ErofsError):
                erofs.ErofsImage(str(p2))


class TestSerialValidation(unittest.TestCase):
    def test_valid_log_passes_and_strict_mutations_fail(self):
        manifest, result, lines = _valid_case()
        text = "\r\n".join(lines) + "\r\nnoise line\r\n"
        p, by = experiment.parse_records(text)
        self.assertEqual(p["malformed"], [])
        out = experiment.validate_open_source(text, manifest, result,
                                              expected_session="a" * 16,
                                              expected_memory_mb=1024)
        self.assertTrue(all(out["checks"].values()))

        def fails(lines2=None, res2=None, man2=None, sess="a" * 16, mem=1024):
            t = "\n".join(lines2 if lines2 is not None else lines)
            r = dict(result)
            if res2:
                r.update(res2)
            with self.assertRaises(experiment.ExpError):
                experiment.validate_open_source(
                    t, manifest if man2 is None else man2, r,
                    expected_session=sess, expected_memory_mb=mem)

        # root source mutation
        fails([l.replace("source=/dev/vda", "source=/dev/vdz")
               if "point=/" in l else l for l in lines])
        # errno 30 -> 13 must be rejected
        fails([l.replace("errno=30", "errno=13") for l in lines])
        # kernel panic appended
        fails(lines + ["[   12.3] Kernel panic - not syncing: mock panic"])
        # duplicate identical STAT and conflicting STAT
        stat_line = next(l for l in lines if l.startswith("ADR001_STAT path=/system/bin/init"))
        fails(lines + [stat_line])
        fails(lines + [stat_line.replace("uid=0 gid=2000", "uid=123 gid=2000")])
        # duplicate XATTR / MOUNT / MPOINT / DEVNODE
        for prefix in ("ADR001_XATTR ", "ADR001_MOUNT ", "ADR001_MPOINT ",
                       "ADR001_DEVNODE "):
            line = next(l for l in lines if l.startswith(prefix))
            fails(lines + [line])
        # lifecycle reorder: INIT_EXEC after PROBE_BEGIN; PROBE_END before FDS
        l2 = list(lines)
        i = l2.index("ADR001_INIT_EXEC path=/system/bin/init")
        e = l2.pop(i)
        l2.insert(l2.index("ADR001_PROBE_BEGIN pid=1 uid=0") + 1, e)
        fails(l2)
        l2 = list(lines)
        pe = l2.pop(l2.index("ADR001_PROBE_END rc=0"))
        l2.insert(l2.index(next(x for x in l2 if x.startswith("ADR001_FDS "))), pe)
        fails(l2)
        # abort marker
        fails(lines + ["ADR001_PROBE_ABORT stage=x errno=0"])
        # session / memory mismatch
        fails(res2={"session": "c" * 16})
        fails(res2={"memory_mb": 2048})
        # MemTotal inconsistent with expected memory
        fails(["ADR001_MEM total_kb=400 avail_kb=200" if l.startswith("ADR001_MEM ") else l
               for l in lines])
        # wrong devnode type/rdev
        fails([l.replace("type=chr", "type=reg")
               if "path=/dev/null " in l else l for l in lines])
        fails([l.replace("major=1 minor=3", "major=1 minor=4")
               if "path=/dev/null " in l else l for l in lines])
        # device behavior failure
        fails([l.replace("zero_all_zero=1", "zero_all_zero=0") if "DEVBEHAVIOR" in l
               else l for l in lines])
        # /data identity/mode not preserved on tmpfs
        fails([l.replace("path=/data type=dir mode=040771 uid=1000 gid=1000",
                         "path=/data type=dir mode=040755 uid=0 gid=0")
               if l.startswith("ADR001_MPOINT path=/data") else l for l in lines])
        # /tmp guest choice mismatch
        fails([l.replace("path=/tmp type=dir mode=041777",
                         "path=/tmp type=dir mode=040755")
               if l.startswith("ADR001_MPOINT path=/tmp") else l for l in lines])
        # missing required mount dir in manifest
        man2 = json.loads(json.dumps(manifest))
        man2["entries"] = [e for e in man2["entries"] if e["path"] != "/sys"]
        fails(man2=man2)
        # result read-only / timeout mutations
        fails(res2={"disk_unchanged": False})
        fails(res2={"disk_readonly": False})
        fails(res2={"timed_out": True, "guest_stop": False})
        # tmpfs over bound
        fails([l.replace("blocks=16384", "blocks=20000") if "point=/tmp" in l else l
               for l in lines])

    def test_parse_serial_basic(self):
        res = runner.parse_serial("junk\r\nADR001_TAG a=1 b=two\r\nADR001_lower x=1\r\n")
        self.assertEqual(len(res["records"]), 1)
        self.assertEqual(res["records"][0]["a"], "1")
        self.assertEqual(res["records"][0]["b"], "two")
        self.assertEqual(len(res["malformed"]), 1)
        with self.assertRaises(runner.RunnerError):
            runner.parse_kv("not a marker")


class TestRunnerAndAttempts(unittest.TestCase):
    def test_runner_static_audit_enforcing_and_negative_mutations(self):
        audit = runner.static_audit_source()
        self.assertTrue(audit["seed_not_emitted"])
        src = (REPO / "tools/vm_lab/runner.m").read_text()
        self.assertIn("enforcing=1", src)
        for bad in (
            src.replace("initWithURL:durl readOnly:YES", "initWithURL:durl readOnly:NO"),
            src.replace("enforcing=1 hoa.seed=", "hoa.seed="),
            src.replace("enforcing=1 hoa.seed=", "enforcing=0 hoa.seed="),
            src.replace("storageDevices = @[blk]", "storageDevices = @[blk, blk]"),
            src.replace("    fflush(stdout);\n}", "    printf(\"seed=%s\", seedhex);\n    fflush(stdout);\n}", 1),
            src.replace("c.networkDevices.count != 0", "c.networkDevices.count >= 0"),
        ):
            self.assertNotEqual(bad, src)
            with self.assertRaises(runner.RunnerError):
                runner.static_audit_source(bad.encode())

    def test_kernel_config_and_runner_parity(self):
        if not runner.KCONFIG.is_file():
            self.skipTest("R70 kernel cache not present")
        a = runner.verify_kernel_config()
        self.assertEqual(a["HW_RANDOM_VIRTIO"], "absent")
        self.assertEqual(a["kernel_sha256"], runner.KERNEL_SHA)
        self.assertEqual(a["config_sha256"], runner.CONFIG_SHA)
        self.assertIn("EXT4_FS_POSIX_ACL", a["required_present"])
        self.assertIn("SECURITY_SELINUX_DEVELOP", a["required_present"])
        self.assertEqual(a["enforcing_cmdline"], "enforcing=1")
        if not (REPO / "artifacts/adr001/build/runner").is_file():
            self.skipTest("offline build artifact not present")
        p = experiment.verify_runner_artifact()
        self.assertTrue(p["rebuilt_matches_artifact"])
        with tempfile.TemporaryDirectory() as td:
            art = Path(td)
            (art / "build").mkdir()
            bad = art / "build/runner"
            bad.write_bytes((REPO / "artifacts/adr001/build/runner").read_bytes() + b"x")
            os.chmod(bad, 0o700)
            with self.assertRaises(experiment.ExpError):
                experiment.verify_runner_artifact(art)

    def test_attempt_reservation_and_failure_evidence_mock(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td).resolve()
            attempts = t / "attempts"
            attempts.mkdir(mode=0o700)
            raw = t / "raw"
            # 1) launch exception still reserves and stores first error/record
            def boom(session, raw_dir, memory_mb):
                raise RuntimeError("boom " + PRIV + "private/leak")
            out = experiment.execute_attempt(
                "mock launch exception", memory_mb=512, attempts_dir=attempts,
                raw_base=raw, pre_run_override={"mock": True}, launcher=boom)
            self.assertEqual(out["attempt"], 1)
            self.assertEqual(out["status"], "FAILED")
            self.assertFalse(out["all_checks_passed"])
            self.assertEqual(out["first_error"]["stage"], "launch_exception")
            self.assertNotIn(PRIV, out["first_error"]["message"])
            self.assertTrue((attempts / "attempt-1.reserve.json").is_file())
            self.assertTrue((attempts / "attempt-1.json").is_file())
            self.assertTrue((raw / "attempt-1").is_dir())
            with self.assertRaises(experiment.ExpError):
                experiment.write_attempt_immutable(attempts, 1, {"x": 1})
            # 2) timeout with stdout/stderr stored raw out-of-repo
            def timeout_launcher(session, raw_dir, memory_mb):
                return {"rc": 124, "timed_out": True, "stdout": "partial",
                        "stderr": "timeout err", "signing": None,
                        "runner_parity": None, "signed_copy_removed": True}
            out2 = experiment.execute_attempt(
                "mock timeout", memory_mb=512, attempts_dir=attempts,
                raw_base=raw, pre_run_override={"mock": True},
                launcher=timeout_launcher)
            self.assertEqual(out2["attempt"], 2)
            self.assertEqual(out2["first_error"]["stage"], "runner_timeout")
            self.assertEqual(out2["raw"]["runner_stdout"]["bytes"], 7)
            self.assertEqual(out2["raw"]["runner_stderr"]["bytes"], 11)
            rec2 = json.loads((attempts / "attempt-2.json").read_text())
            self.assertEqual(rec2["status"], "FAILED")
            self.assertNotIn(PRIV, (attempts / "attempt-2.json").read_text())
            # 3) validation failure with fake serial/result still records evidence
            man, result, lines = _valid_case(session="b" * 16, memory_mb=512)
            bad_log = "\n".join(l.replace("source=/dev/vda", "source=/dev/vdz")
                                if "point=/" in l else l for l in lines) + "\n"

            def bad_launcher(session, raw_dir, memory_mb):
                (raw_dir / ("control-%s.log" % session)).write_text(bad_log)
                (raw_dir / ("payload-%s.log" % session)).write_text("")
                import io
                res = dict(result)
                res["session"] = session
                buf = io.StringIO()
                buf.write(json.dumps(res) + "\n")
                return {"rc": 0, "timed_out": False, "stdout": buf.getvalue(),
                        "stderr": "", "signing": None, "runner_parity": None,
                        "signed_copy_removed": True}
            out3 = experiment.execute_attempt(
                "mock validation failure", memory_mb=512,
                attempts_dir=attempts, raw_base=raw,
                pre_run_override={"mock": True}, launcher=bad_launcher,
                manifest_override=man)
            self.assertEqual(out3["attempt"], 3)
            self.assertEqual(out3["status"], "FAILED")
            self.assertEqual(out3["first_error"]["stage"], "validation")
            self.assertIsNotNone(out3["raw"]["control_log"])
            # max 3 exhausted; no attempt 4
            with self.assertRaises(experiment.ExpError):
                experiment.next_attempt_number(attempts)
            # 4) invalid json and out-of-bounds conflict in separate dirs
            a2 = t / "attempts2"
            a2.mkdir(mode=0o700)
            def badjson(session, raw_dir, memory_mb):
                return {"rc": 0, "timed_out": False, "stdout": "not json",
                        "stderr": "", "signing": None, "runner_parity": None,
                        "signed_copy_removed": True}
            o = experiment.execute_attempt(
                "mock bad json", memory_mb=512, attempts_dir=a2,
                raw_base=t / "raw2", pre_run_override={"mock": True},
                launcher=badjson)
            self.assertEqual(o["first_error"]["stage"], "result_parse")
            # existing raw dir collision refuses to reuse/overwrite
            a3 = t / "attempts3"
            a3.mkdir(mode=0o700)
            experiment._write_json_exclusive(a3 / "attempt-1.json", {"schema": "x"})
            collision = t / "raw3/attempt-2"
            collision.mkdir(parents=True)
            os.chmod(t / "raw3", 0o700)
            sentinel = collision / "keep"
            sentinel.write_text("keep")
            with self.assertRaises(experiment.ExpError):
                experiment.execute_attempt(
                    "mock raw collision", memory_mb=512, attempts_dir=a3,
                    raw_base=t / "raw3", pre_run_override={"mock": True},
                    launcher=badjson)
            self.assertEqual(sentinel.read_text(), "keep")
            self.assertFalse((a3 / "attempt-2.reserve.json").exists())
            # out-of-bounds raw base inside repo rejected without creation
            a4 = t / "attempts4"
            a4.mkdir(mode=0o700)
            with self.assertRaises(experiment.ExpError):
                experiment.execute_attempt(
                    "bad raw", memory_mb=512, attempts_dir=a4,
                    raw_base=REPO / "artifacts/adr001/bad-raw",
                    pre_run_override={"mock": True}, launcher=badjson)


@unittest.skipUnless((L53 / "system.img").is_file() and
                     (L53 / "vendor.img").is_file(),
                     "L53 images not present on this host")
class TestL53ErofsAudit(unittest.TestCase):
    def test_erofs_metadata_mount_dirs_and_gradient_oracle(self):
        a = pack.audit_l53(L53)
        self.assertEqual(a["source_images"]["system.img"]["sha256"],
                         pack.SOURCE_IMAGE_PINS["system.img"])
        self.assertEqual(a["source_images"]["vendor.img"]["sha256"],
                         pack.SOURCE_IMAGE_PINS["vendor.img"])
        self.assertEqual(a["system_paths"], 9545)
        self.assertEqual(a["vendor_paths"], 4952)
        for p in ("/system/bin/init", "/system/bin/watchdog_service",
                  "/system/bin/ueventd", "/system/bin/hilogd",
                  "/system/bin/hilog"):
            pr = a["probes"][p]
            self.assertEqual((pr["perm"], pr["uid"], pr["gid"]), ("0755", 0, 2000))
            for x in pr["xattrs"]:
                self.assertFalse(x["trailing_nul"])
        ic = a["probes"]["/system/etc/init.cfg"]
        self.assertEqual((ic["perm"], ic["uid"], ic["gid"]), ("0500", 0, 0))
        self.assertEqual(ic["xattrs"][0]["bytes"], 29)
        self.assertEqual(ic["xattrs"][0]["sha256"][:8], "3802be63")
        md = a["mount_dirs"]
        self.assertEqual(set(md), set(pack.REQUIRED_MOUNT_DIRS))
        self.assertEqual((md["/data"]["perm"], md["/data"]["uid"], md["/data"]["gid"]),
                         ("0771", 1000, 1000))
        for p in ("/proc", "/sys", "/dev", "/tmp"):
            self.assertEqual((md[p]["perm"], md[p]["uid"], md[p]["gid"]),
                             ("0755", 0, 0))
            self.assertTrue(md[p]["xattrs"])
        self.assertEqual(a["system_bin_top_regular"], 150)
        self.assertEqual(len(a["system_bin_caps"]), 2)
        self.assertEqual(a["system_bin_caps"][0]["basename_sha256"][:12],
                         "4fe66589805f")
        self.assertEqual(a["system_bin_caps"][0]["bytes"], 20)
        self.assertEqual(a["system_bin_caps"][0]["sha256"][:12], "a83263af2752")
        self.assertEqual(a["vendor_bin_top_regular"], 78)
        self.assertEqual(len(a["vendor_bin_uid_gid"]), 5)
        self.assertEqual(a["vendor_bin_uid_gid"]["0:2000"], 73)
        g = a["gradient_five_program"]
        self.assertEqual((g["watchdog_service"]["libs"], g["watchdog_service"]["bytes"]),
                         (2, 2201360))
        self.assertEqual((g["ueventd"]["libs"], g["ueventd"]["bytes"]), (7, 4147784))
        self.assertEqual((g["hilogd"]["libs"], g["hilogd"]["bytes"]), (25, 7756360))
        self.assertEqual((g["hilogd+hilog"]["libs"], g["hilogd+hilog"]["bytes"]),
                         (25, 7897632))
        self.assertEqual((g["init+4"]["elfs"], g["init+4"]["libs"],
                          g["init+4"]["bytes"]), (31, 26, 8749360))

    def test_full_closure_fixed_point_and_sanitized_manifest(self):
        entries, elfs, unresolved, search, missing, grad = pack.build_closure(L53)
        self.assertEqual(unresolved, [])
        self.assertEqual(missing, [])
        self.assertEqual(len(entries), 745)
        self.assertEqual(len(elfs), 83)
        self.assertEqual(sum(v["size"] for v in elfs.values()), 18522016)
        self.assertEqual(sum(1 for e in entries.values()
                             if "security.capability" in e.xattrs), 0)
        for e in entries.values():
            for name, val in e.xattrs.items():
                if name == "security.selinux":
                    self.assertFalse(val.endswith(b"\x00"))
        for p in pack.REQUIRED_MOUNT_DIRS:
            self.assertEqual(entries[p].kind, "dir")
        self.assertEqual((entries["/data"].uid, entries["/data"].gid,
                          stat.S_IMODE(entries["/data"].mode)), (1000, 1000, 0o771))
        man = REPO / "artifacts/adr001/pack-manifest-v2.json"
        if man.is_file():
            m = json.loads(man.read_text())
            self.assertEqual(m["schema"], "adr001-pack-v2")
            self.assertEqual(m["elf_count"], 83)
            self.assertEqual(m["entries_count"], 745)
            self.assertEqual(m["unresolved"], [])
            self.assertEqual(m["packed_view_missing"], [])
            self.assertTrue(m["ext4"]["rebuild_identical"])
            self.assertEqual(m["e2fsck"]["exit"], 0)
            txt = man.read_text()
            self.assertNotIn("u:object_r:", txt)
            self.assertNotIn(PRIV, txt)
            self.assertNotIn("hoa.seed", txt)


class TestArtifactVerification(unittest.TestCase):
    def test_open_source_artifact_precheck_if_built(self):
        if not (REPO / "artifacts/adr001/open-source-manifest.json").is_file():
            self.skipTest("artifacts/adr001 not built yet")
        v = experiment.verify_pre_run()
        self.assertTrue(v["guest"]["open_source_only"])
        self.assertTrue(v["runner_parity"]["rebuilt_matches_artifact"])
        self.assertEqual(v["kernel_config_audit"]["kernel_sha256"], runner.KERNEL_SHA)
        # No user raw logs or private absolute paths remain in repo artifacts.
        art = REPO / "artifacts/adr001"
        for p in art.rglob("*"):
            if p.is_file():
                data = p.read_bytes()
                self.assertNotIn(PRIVB, data, str(p))
                if p.suffix in (".json", ".log", ".err", ".txt"):
                    self.assertNotIn(b"hoa.seed=", data, str(p))
                self.assertFalse(p.name.startswith("control-"), str(p))
                self.assertFalse(p.name.startswith("payload-"), str(p))
        # Historical attempt 1 stays immutable and is not reclassified complete.
        a1 = art / "attempts/attempt-1.json"
        if a1.is_file():
            self.assertEqual(sha(a1.read_bytes()),
                             "70b34a00892301787ba6a746e67f503d16f5a1d182926b50711c9e5da769e094")
            self.assertFalse((art / "attempts/attempt-1").exists())
            if (RAW1 / "control-7984449ca3cbfd55.log").is_file():
                raw = (RAW1 / "control-7984449ca3cbfd55.log").read_bytes()
                self.assertEqual(len(raw), 22288)
                self.assertEqual(sha(raw),
                                 "e29908a0d709274b950a552d0f089f34f0cb86df126cdce9eafa2fd96254b832")
                # new strict validator rejects historical v1 log
                with self.assertRaises(experiment.ExpError):
                    experiment.validate_open_source(
                        raw.decode(errors="replace"), {}, {"task": "ADR001"},
                        expected_session="7984449ca3cbfd55", expected_memory_mb=1024)
        a2 = art / "attempts/attempt-2.json"
        if a2.is_file():
            j2 = json.loads(a2.read_text())
            self.assertEqual(j2["schema"], "adr001-open-source-attempt-v2")
            self.assertEqual(j2["status"], "PASSED_OPEN_SOURCE_CHECKS")
            self.assertTrue(j2["all_checks_passed"])
            self.assertIsNone(j2["first_error"])
            self.assertEqual(j2["session"], j2["result"]["session"])
            self.assertEqual(len(j2["validation"]["checks"]), 23)
            self.assertTrue(all(j2["validation"]["checks"].values()))
            self.assertTrue(j2["signed_copy_removed"])
            self.assertTrue((art / "attempts/attempt-2.reserve.json").is_file())
            self.assertFalse((art / "attempts/attempt-2").exists())
            self.assertNotIn(PRIV, a2.read_text())
            raw2 = Path.home() / "harmony-firmware/hoa-adr001-raw/attempt-2"
            if raw2.is_dir():
                for key in ("control_log", "payload_log", "runner_stdout", "runner_stderr"):
                    info = j2["raw"][key]
                    fp = raw2 / info["name"]
                    self.assertTrue(fp.is_file())
                    data = fp.read_bytes()
                    self.assertEqual(len(data), info["bytes"])
                    self.assertEqual(sha(data), info["sha256"])
                    self.assertEqual(stat.S_IMODE(fp.stat().st_mode), 0o600)
                self.assertNotIn(b"hoa.seed", (raw2 / j2["raw"]["control_log"]["name"]).read_bytes())
            # historical v1 snapshot out-of-repo remains read-only
            snap = Path.home() / "harmony-firmware/hoa-adr001-v1-snapshot/v1-snapshot.sha256"
            if snap.is_file():
                self.assertEqual(stat.S_IMODE(snap.stat().st_mode), 0o400)


if __name__ == "__main__":
    unittest.main()
