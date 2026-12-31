#!/usr/bin/env python3
"""Deterministic, overlap-checked Android liblp v10.0 dual-boot metadata builder
for OnePlus 12 (SM8650 / waffle).

Takes a backed-up 2 MiB `super` LP header (`super_lp_header_2m_backup.bin`) and a
partition manifest (`<name> <raw_bytes> <simg_file> <raw_sha256>`), removes ONLY
strictly allowlisted unused `*-cow` OTA placeholders, preserves EVERY active
Android partition/extent/group/block-device untouched, allocates contiguous
1 MiB-aligned linear extents strictly inside the dead `*-cow` sector hole,
mathematically asserts 0 sector overlap with every preserved Android extent, and
recomputes all liblp v10.0 SHA-256 table and header checksums (primary + backup,
Slot 0 + Slot 1).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

LP_GEOMETRY_MAGIC = 0x616C4467
LP_HEADER_MAGIC = 0x414C5030
LP_PARTITION_ATTR_READONLY = 0x1

ALLOWED_REMOVE_COW = {
    "odm_b-cow",
    "product_b-cow",
    "system_b-cow",
    "system_dlkm_b-cow",
    "system_ext_b-cow",
    "vendor_b-cow",
    "vendor_dlkm_b-cow",
}
ALLOWED_ADD_PARTS = {
    "ohos_system_b",
    "ohos_vendor_b",
    "sys_prod_b",
    "chip_prod_b",
    "halium_system_b",
    "halium_apex_b",
    "ohos_data_b",
    "hmos6_system_b",
    "hmos6_vendor_b",
    "hmos6_sys_prod_b",
    "hmos6_chip_prod_b",
    "hmos6_cust_b",
    "hmos6_data_b",
}


def build_dualboot_header(backup_2m: bytes, manifest_entries: list[dict]) -> tuple[bytes, dict]:
    if len(backup_2m) < 2 * 1024 * 1024:
        raise ValueError("backup_2m must be at least 2 MiB")

    out = bytearray(backup_2m)

    # 1. Verify primary & backup geometry
    geo_raw = backup_2m[0x1000:0x2000]
    magic, gsize, gchk, mmax, mslots, lblk = struct.unpack_from("<II32sIII", geo_raw, 0)
    if magic != LP_GEOMETRY_MAGIC:
        raise ValueError(f"Bad LP geometry magic: 0x{magic:08x}")
    gcheck = bytearray(geo_raw[:gsize])
    gcheck[8:40] = b"\x00" * 32
    if hashlib.sha256(gcheck).digest() != gchk:
        raise ValueError("LP geometry SHA-256 checksum mismatch")

    meta_base = 0x3000
    slot_reports = {}
    allocated_layout: list[dict] | None = None

    for slot in range(mslots):
        off = meta_base + slot * mmax
        h_magic, maj, min_, hsz, hchk, tsz, tchk = struct.unpack_from("<IHHI32sI32s", backup_2m, off)
        if h_magic != LP_HEADER_MAGIC or maj != 10:
            raise ValueError(f"Slot {slot}: unsupported LP header magic=0x{h_magic:x} v{maj}.{min_}")
        tables = backup_2m[off + hsz : off + hsz + tsz]
        if hashlib.sha256(tables).digest() != tchk:
            raise ValueError(f"Slot {slot}: tables checksum mismatch")
        hcopy = bytearray(backup_2m[off : off + hsz])
        hcopy[12:44] = b"\x00" * 32
        if hashlib.sha256(hcopy).digest() != hchk:
            raise ValueError(f"Slot {slot}: header checksum mismatch")

        descs = [struct.unpack_from("<III", backup_2m, off + 80 + i * 12) for i in range(4)]
        (p_off, p_num, p_esz), (e_off, e_num, e_esz), (g_off, g_num, g_esz), (b_off, b_num, b_esz) = descs
        if p_esz != 52 or e_esz != 24:
            raise ValueError(f"Unexpected entry sizes p={p_esz} e={e_esz}")

        preserved_parts = []
        preserved_extents_raw = []
        preserved_spans = []
        cow_spans = []
        removed_cows = []

        for pi in range(p_num):
            raw_p = tables[p_off + pi * p_esz : p_off + (pi + 1) * p_esz]
            pname_b, pattr, fe, ne, gi = struct.unpack("<36sIIII", raw_p)
            pname = pname_b.split(b"\x00", 1)[0].decode("utf-8")
            p_exts = []
            for ei in range(fe, fe + ne):
                raw_e = tables[e_off + ei * e_esz : e_off + (ei + 1) * e_esz]
                nsec, ttype, tdata, tsrc = struct.unpack("<QIQI", raw_e)
                p_exts.append((nsec, ttype, tdata, tsrc, raw_e))

            if pname in ALLOWED_REMOVE_COW:
                removed_cows.append(pname)
                for nsec, ttype, tdata, _tsrc, _re in p_exts:
                    if ttype == 0:
                        cow_spans.append((tdata, tdata + nsec, pname))
            elif pname in ALLOWED_ADD_PARTS:
                # Re-running idempotently on an already-updated header is not expected here
                raise ValueError(f"Partition {pname} already exists in backup header")
            else:
                new_fe = len(preserved_extents_raw)
                for nsec, ttype, tdata, _tsrc, raw_e in p_exts:
                    preserved_extents_raw.append(raw_e)
                    if ttype == 0:
                        preserved_spans.append((tdata, tdata + nsec, pname))
                preserved_parts.append(struct.pack("<36sIIII", pname_b, pattr, new_fe, len(p_exts), gi))

        if not cow_spans:
            raise ValueError(f"Slot {slot}: no unused *-cow hole found")
        cow_spans.sort()
        hole_start = cow_spans[0][0]
        hole_end = cow_spans[-1][1]

        # Read super total sectors from block_devices[0] for optional tail hole
        bdev0_raw = tables[b_off : b_off + b_esz]
        bdev_first_sec, _b_al, _b_aloff, bdev_size_bytes = struct.unpack_from("<QIIQ", bdev0_raw, 0)
        super_total_sectors = bdev_size_bytes // 512
        max_preserved_end = max((pe for _, pe, _ in preserved_spans), default=bdev_first_sec)

        # Build list of strictly free 1 MiB-aligned holes (Hole 1: dead *-cow; Hole 2: unused super tail)
        free_holes = []
        h1_s = ((hole_start + 2047) // 2048) * 2048
        h1_e = (hole_end // 2048) * 2048
        if h1_e > h1_s:
            free_holes.append([h1_s, h1_e, h1_s])  # [start, end, cursor]
        h2_s = ((max_preserved_end + 2047) // 2048) * 2048
        h2_e = (super_total_sectors // 2048) * 2048
        if h2_e > h2_s:
            free_holes.append([h2_s, h2_e, h2_s])

        new_parts = list(preserved_parts)
        new_extents = list(preserved_extents_raw)
        slot_layout = []

        for ent in manifest_entries:
            name = ent["name"]
            if name not in ALLOWED_ADD_PARTS:
                raise ValueError(f"SAFETY REFUSAL: {name} not in ALLOWED_ADD_PARTS")
            raw_bytes = int(ent["raw_bytes"])
            if raw_bytes <= 0 or raw_bytes % (1024 * 1024) != 0:
                raise ValueError(f"{name}: raw_bytes={raw_bytes} must be positive 1 MiB multiple")
            nsec = raw_bytes // 512
            chosen_hole = None
            for hole in free_holes:
                if hole[2] + nsec <= hole[1]:
                    chosen_hole = hole
                    break
            if chosen_hole is None:
                raise ValueError(
                    f"{name}: allocation ({nsec} sectors / {raw_bytes // 1048576} MiB) does not fit in remaining free holes {free_holes}"
                )
            cur_sec = chosen_hole[2]
            end_sec = cur_sec + nsec
            # Mathematical zero-overlap check against EVERY preserved Android extent
            for ps, pe, pnm in preserved_spans:
                if cur_sec < pe and end_sec > ps:
                    raise RuntimeError(f"OVERLAP DETECTED: {name} [{cur_sec},{end_sec}) vs {pnm} [{ps},{pe})")

            fe_idx = len(new_extents)
            new_extents.append(struct.pack("<QIQI", nsec, 0, cur_sec, 0))
            pattr = 0 if name.startswith(("ohos_data", "hmos6_data")) else LP_PARTITION_ATTR_READONLY
            pname_padded = name.encode("ascii").ljust(36, b"\x00")
            # group_index=0 is 'default' (max_size=0 unlimited inside super)
            new_parts.append(struct.pack("<36sIIII", pname_padded, pattr, fe_idx, 1, 0))
            slot_layout.append({
                "name": name,
                "start_sector": cur_sec,
                "num_sectors": nsec,
                "byte_offset": cur_sec * 512,
                "raw_bytes": raw_bytes,
                "image_bytes": int(ent.get("image_bytes", raw_bytes)),
                "mib_offset": cur_sec // 2048,
                "mib_size": raw_bytes // (1024 * 1024),
                "readonly": pattr == LP_PARTITION_ATTR_READONLY,
                "simg_file": ent["simg_file"],
                "raw_sha256": ent["raw_sha256"],
            })
            chosen_hole[2] = end_sec

        # Rebuild tables blob: partitions | extents | groups (verbatim) | block_devices (verbatim)
        groups_blob = tables[g_off : g_off + g_num * g_esz]
        bdevs_blob = tables[b_off : b_off + b_num * b_esz]
        p_blob = b"".join(new_parts)
        e_blob = b"".join(new_extents)

        new_p_off = 0
        new_e_off = len(p_blob)
        new_g_off = new_e_off + len(e_blob)
        new_b_off = new_g_off + len(groups_blob)
        new_tables = p_blob + e_blob + groups_blob + bdevs_blob
        if hsz + len(new_tables) > mmax:
            raise ValueError(f"New metadata exceeds metadata_max_size ({mmax})")

        new_tchk = hashlib.sha256(new_tables).digest()
        new_hdr = bytearray(backup_2m[off : off + hsz])
        struct.pack_into("<I32s", new_hdr, 44, len(new_tables), new_tchk)
        struct.pack_into("<III", new_hdr, 80, new_p_off, len(new_parts), p_esz)
        struct.pack_into("<III", new_hdr, 92, new_e_off, len(new_extents), e_esz)
        struct.pack_into("<III", new_hdr, 104, new_g_off, g_num, g_esz)
        struct.pack_into("<III", new_hdr, 116, new_b_off, b_num, b_esz)
        new_hdr[12:44] = b"\x00" * 32
        new_hchk = hashlib.sha256(new_hdr).digest()
        new_hdr[12:44] = new_hchk

        slot_blob = bytes(new_hdr) + new_tables
        slot_padded = slot_blob.ljust(mmax, b"\x00")
        bak_off = meta_base + (mslots + slot) * mmax
        out[off : off + mmax] = slot_padded
        out[bak_off : bak_off + mmax] = slot_padded

        slot_reports[f"slot_{slot}"] = {
            "preserved_partitions": len(preserved_parts),
            "removed_unused_cows": sorted(removed_cows),
            "added_partitions": len(slot_layout),
            "holes": [
                {
                    "start_sector": h[0],
                    "end_sector": h[1],
                    "used_end_sector": h[2],
                    "remaining_mib": round((h[1] - h[2]) / 2048.0, 2),
                }
                for h in free_holes
            ],
            "new_tables_size": len(new_tables),
            "overlaps_with_preserved": 0,
        }
        if allocated_layout is None:
            allocated_layout = slot_layout

    report = {
        "backup_2m_sha256": hashlib.sha256(backup_2m).hexdigest(),
        "dualboot_2m_sha256": hashlib.sha256(bytes(out)).hexdigest(),
        "slots": slot_reports,
        "layout": allocated_layout,
    }
    return bytes(out), report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build verified OnePlus 12 dual-boot super 2 MiB LP metadata header")
    ap.add_argument("--backup-2m", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--out-2m", required=True)
    ap.add_argument("--out-json", required=True)
    args = ap.parse_args(argv)

    entries = []
    for line in Path(args.manifest).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        name, sz_s, simg, sha = line.split()
        entries.append({"name": name, "raw_bytes": int(sz_s), "simg_file": simg, "raw_sha256": sha})

    new_2m, report = build_dualboot_header(Path(args.backup_2m).read_bytes(), entries)
    Path(args.out_2m).write_bytes(new_2m)
    Path(args.out_json).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
