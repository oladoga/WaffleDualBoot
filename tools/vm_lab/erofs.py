"""Read-only L53 EROFS metadata reader for the ADR-001 packer.

Every uid/gid/mode/symlink/hardlink/xattr value comes from the original EROFS
inode/xattr structures. File payloads are read either directly from flat
layouts or through the pinned erofs-utils `dump.erofs --cat` reader for
compressed layouts. Unknown or unsupported on-disk features raise ErofsError;
nothing is ever mounted or written.
"""
from __future__ import annotations

import os
import stat
import struct
import subprocess

EROFS_MAGIC = 0xE0F5E1E2
SUPER_OFF = 1024
SUPER_SIZE = 128
XATTR_PREFIXES = ("", "user.", "system.posix_acl_access",
                  "system.posix_acl_default", "trusted.", "lustre.",
                  "security.")
INCOMPAT_KNOWN = 0x1  # lz4_0padding only; no big pcluster/chunk/device/frag
FTYPE = {0: None, 1: stat.S_IFREG, 2: stat.S_IFDIR, 3: stat.S_IFCHR,
         4: stat.S_IFBLK, 5: stat.S_IFIFO, 6: stat.S_IFSOCK, 7: stat.S_IFLNK}


class ErofsError(Exception):
    pass


class Inode:
    __slots__ = ("nid", "off", "fmt", "version", "layout", "xic", "mode",
                 "nlink", "size", "union", "ino", "uid", "gid",
                 "inode_size", "xattr_size", "xattrs", "image")

    def __repr__(self):
        return "<Inode nid=%d mode=%o uid=%d gid=%d size=%d>" % (
            self.nid, self.mode, self.uid, self.gid, self.size)


class ErofsImage:
    def __init__(self, path: str, dump_erofs: str | None = None):
        self.path = os.path.abspath(path)
        self.dump_erofs = dump_erofs or "dump.erofs"
        st = os.stat(self.path)
        if not stat.S_ISREG(st.st_mode):
            raise ErofsError("not a regular image")
        self.fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        self.file_size = st.st_size
        try:
            self._read_super()
            self.root = self.inode(self.root_nid)
            if not stat.S_ISDIR(self.root.mode):
                raise ErofsError("root is not a directory")
            self._scan()
        except Exception:
            os.close(self.fd)
            raise

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _pread(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self.file_size:
            raise ErofsError("read outside image")
        out = bytearray()
        while len(out) < n:
            b = os.pread(self.fd, n - len(out), off + len(out))
            if not b:
                raise ErofsError("short image read")
            out += b
        return bytes(out)

    def _read_super(self):
        sb = self._pread(SUPER_OFF, SUPER_SIZE)
        (self.magic, _csum, self.compat, self.blkszbits, self.sb_extslots,
         self.root_nid, self.inos, _btime, _btimens, self.blocks,
         self.meta_blkaddr, self.xattr_blkaddr) = struct.unpack_from(
             "<IIIBBHQQIIII", sb, 0)
        self.incompat = struct.unpack_from("<I", sb, 80)[0]
        if self.magic != EROFS_MAGIC:
            raise ErofsError("bad EROFS magic")
        if self.sb_extslots != 0:
            raise ErofsError("unsupported sb_extslots")
        if self.blkszbits != 12:
            raise ErofsError("unsupported block size bits")
        if self.incompat & ~INCOMPAT_KNOWN:
            raise ErofsError("unsupported incompat features %#x" % self.incompat)
        self.bs = 1 << self.blkszbits
        if self.blocks * self.bs > self.file_size + self.bs:
            raise ErofsError("blocks exceed image size")

    def inode(self, nid: int) -> Inode:
        off = self.meta_blkaddr * self.bs + (nid << 5)
        b = self._pread(off, 48)
        fmt, xic = struct.unpack_from("<HH", b, 0)
        version = fmt & 1
        layout = (fmt >> 1) & 7
        if version == 0:
            isize = 32
            mode, nlink, size, _res, union, ino, uid, gid = struct.unpack_from(
                "<HHIIIIHH", b, 4)
            uid &= 0xFFFF
            gid &= 0xFFFF
        elif version == 1:
            raise ErofsError("unsupported extended inode version")
        else:
            raise ErofsError("bad inode version")
        if layout not in (0, 2, 3):
            raise ErofsError("unsupported inode layout %d" % layout)
        xsize = 0 if xic == 0 else 12 + (xic - 1) * 4
        if xsize:
            if xsize < 12 or xsize + isize > self.bs:
                raise ErofsError("bad xattr icount")
        ino_obj = Inode()
        ino_obj.nid, ino_obj.off = nid, off
        ino_obj.fmt, ino_obj.version, ino_obj.layout = fmt, version, layout
        ino_obj.xic, ino_obj.mode, ino_obj.nlink, ino_obj.size = xic, mode, nlink, size
        ino_obj.union, ino_obj.ino, ino_obj.uid, ino_obj.gid = union, ino, uid, gid
        ino_obj.inode_size, ino_obj.xattr_size = isize, xsize
        ino_obj.image = self
        if xsize:
            xb = self._pread(off + isize, xsize)
            ino_obj.xattrs = self._parse_xattrs(xb)
        else:
            ino_obj.xattrs = {}
        return ino_obj

    def _parse_xattr_entry(self, buf: bytes, pos: int):
        if pos + 4 > len(buf):
            raise ErofsError("xattr entry truncated")
        name_len, name_idx, val_size = struct.unpack_from("<BBH", buf, pos)
        end = pos + 4 + name_len + val_size
        if end > len(buf):
            raise ErofsError("xattr value truncated")
        if name_idx >= len(XATTR_PREFIXES):
            raise ErofsError("unknown xattr name index %d" % name_idx)
        name = XATTR_PREFIXES[name_idx].encode() + buf[pos + 4:pos + 4 + name_len]
        val = buf[pos + 4 + name_len:end]
        aligned = (end + 3) & ~3
        return name.decode("ascii"), val, min(aligned, len(buf))

    def _parse_shared(self, xid: int):
        if xid < 0 or xid > (1 << 26):
            raise ErofsError("bad shared xattr id")
        off = self.xattr_blkaddr * self.bs + xid * 4
        hdr = self._pread(off, 4)
        name_len, name_idx, val_size = struct.unpack_from("<BBH", hdr, 0)
        if name_idx >= len(XATTR_PREFIXES):
            raise ErofsError("unknown shared xattr name index %d" % name_idx)
        if 4 + name_len + val_size > (64 << 10):
            raise ErofsError("shared xattr too large")
        body = self._pread(off + 4, name_len + val_size)
        name = XATTR_PREFIXES[name_idx].encode() + body[:name_len]
        return name.decode("ascii"), body[name_len:]

    def _parse_xattrs(self, xb: bytes) -> dict:
        if len(xb) < 12:
            raise ErofsError("xattr header truncated")
        _reserved, shared_count, _res2 = struct.unpack_from("<III", xb, 0)
        shared_ids_off = 12
        if shared_ids_off + shared_count * 4 > len(xb):
            raise ErofsError("shared xattr ids exceed ibody")
        out = {}
        for i in range(shared_count):
            xid = struct.unpack_from("<I", xb, shared_ids_off + 4 * i)[0]
            name, val = self._parse_shared(xid)
            out[name] = val
        pos = shared_ids_off + shared_count * 4
        while pos + 4 <= len(xb):
            if xb[pos:pos + 4] == b"\x00\x00\x00\x00":
                break
            name, val, pos = self._parse_xattr_entry(xb, pos)
            out[name] = val
        return out

    def data(self, ino: Inode) -> bytes:
        if ino.layout in (0, 2):
            return self._data_flat(ino)
        if ino.layout == 3:
            return self._data_dump(ino.nid, ino.size)
        raise ErofsError("unsupported layout")

    def _data_flat(self, ino: Inode) -> bytes:
        size = ino.size
        if ino.layout == 0:
            if ino.union == 0xFFFFFFFF and size:
                raise ErofsError("flat inode without data blocks")
            return self._pread(ino.union * self.bs, size)
        meta_end = ino.off + ino.inode_size + ino.xattr_size
        room = self.bs - (meta_end % self.bs)
        if size <= room:
            return self._pread(meta_end, size)
        if size < self.bs:
            raise ErofsError("inline tail exceeds metadata block room")
        tail = size % self.bs
        prefix = size - tail
        if tail > room:
            raise ErofsError("inline tail exceeds metadata block room")
        if ino.union == 0xFFFFFFFF:
            raise ErofsError("tail-packed inode without prefix blocks")
        head = self._pread(ino.union * self.bs, prefix)
        return head + self._pread(meta_end, tail)

    def _data_dump(self, nid: int, size: int) -> bytes:
        if size > 256 << 20:
            raise ErofsError("file too large to read via dump.erofs")
        p = subprocess.run([self.dump_erofs, "--cat", "--nid=%d" % nid,
                            self.path], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, check=False)
        if p.returncode != 0 or len(p.stdout) != size:
            raise ErofsError("dump.erofs --cat failed nid=%d rc=%d got=%d want=%d" %
                             (nid, p.returncode, len(p.stdout), size))
        return p.stdout

    def dir_entries(self, ino: Inode):
        if not stat.S_ISDIR(ino.mode):
            raise ErofsError("not a directory")
        data = self.data(ino)
        out = {}
        nblocks = (len(data) + self.bs - 1) // self.bs
        for bi in range(nblocks):
            start = bi * self.bs
            end = min(len(data), start + self.bs)
            blk = data[start:end]
            if len(blk) < 12:
                continue
            first_off = struct.unpack_from("<H", blk, 8)[0]
            if first_off < 12 or first_off % 12:
                raise ErofsError("bad dirent nameoff")
            count = first_off // 12
            if count * 12 > len(blk):
                raise ErofsError("dirent count exceeds block")
            for i in range(count):
                nid, nameoff, ftype, _res = struct.unpack_from("<QHBB", blk, i * 12)
                next_off = (struct.unpack_from("<H", blk, (i + 1) * 12 + 8)[0]
                            if i + 1 < count else len(blk))
                if not (first_off <= nameoff <= next_off <= len(blk)):
                    raise ErofsError("bad dirent name range")
                name = blk[nameoff:next_off].rstrip(b"\x00")
                if not name or b"\x00" in name or b"/" in name:
                    raise ErofsError("bad dirent name")
                nm = name.decode("utf-8")
                if nm in (".", ".."):
                    continue
                if nm in out:
                    raise ErofsError("duplicate dirent %s" % nm)
                out[nm] = (nid, ftype)
        return out

    def _scan(self):
        # Index every reachable path -> Inode lazily validated by directory walk.
        self.by_path = {}
        self.by_nid = {}
        stack = [( "/", self.root)]
        seen_dirs = set()
        while stack:
            path, ino = stack.pop()
            if path in self.by_path:
                raise ErofsError("duplicate path during scan")
            self.by_path[path] = ino
            self.by_nid.setdefault(ino.nid, ino)
            if stat.S_ISDIR(ino.mode):
                if ino.nid in seen_dirs:
                    raise ErofsError("directory cycle")
                seen_dirs.add(ino.nid)
                entries = self.dir_entries(ino)
                for name in sorted(entries, reverse=True):
                    nid, ftype = entries[name]
                    child = self.inode(nid)
                    expect = FTYPE[ftype]
                    if expect is not None and not stat.S_ISLNK(ino.mode):
                        if stat.S_IFMT(child.mode) != expect:
                            raise ErofsError("dirent type mismatch %s" % name)
                    cpath = ("/" + name) if path == "/" else (path + "/" + name)
                    stack.append((cpath, child))
        # Verify hardlink identity: nlink counts directory entries.
        counts = {}
        for path, ino in self.by_path.items():
            if path != "/" and not stat.S_ISDIR(ino.mode):
                counts[ino.nid] = counts.get(ino.nid, 0) + 1
        for nid, cnt in counts.items():
            ino = self.inode(nid)
            if ino.nlink != cnt:
                # symlinks in EROFS are not hardlinked; nlink should match.
                raise ErofsError("nlink mismatch nid=%d nlink=%d paths=%d" %
                                 (nid, ino.nlink, cnt))

    def lookup(self, path: str) -> Inode:
        if not path.startswith("/"):
            raise ErofsError("path must be absolute")
        if path == "/":
            return self.root
        try:
            return self.by_path[path.rstrip("/") or "/"]
        except KeyError:
            raise ErofsError("path not found: %s" % path) from None

    def xattr(self, ino: Inode, name: str):
        return ino.xattrs.get(name)

    def read_file(self, path: str) -> bytes:
        ino = self.lookup(path)
        if not stat.S_ISREG(ino.mode) and not stat.S_ISLNK(ino.mode):
            raise ErofsError("not a file")
        return self.data(ino)

    def symlink_target(self, ino: Inode) -> bytes:
        if not stat.S_ISLNK(ino.mode):
            raise ErofsError("not a symlink")
        return self.data(ino)
