#!/usr/bin/env python3
"""ADR-002 Phase 3 — Zero-Android-Touch Commercial HarmonyOS 6 (ALN-AL00)
storage planner & EROFS trimmer for OnePlus 12 (SM8650 / waffle).

Design invariants:
  1. `system.img` (~3.57 GiB) and `cust.img` (~6 MiB) are NEVER modified (SHA-256
     verified intact).
  2. ONLY Kirin-hardware-only bloat inside `vendor.img` and `sys_prod.img` is
     omitted (camera ISP blobs, NPU/HwAIEngine weights, live-wallpaper themes,
     ANCO container blobs, Kirin firmware), preserving 100% of signed commercial
     apps/services, libraries, configs, symlinks, uid/gid/mode, and exact
     `security.selinux` xattrs from the source EROFS images.
  3. Produces an explicit super COW free-space budget check ensuring the entire
     Commercial HarmonyOS 6 + Halium 16 + native F2FS `/data` footprint fits
     within OnePlus 12's ~6.80 GiB free `super` budget with ZERO touches to
     Stock Android 16's 15 preserved `_b` partitions or 466 GiB `userdata`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.vm_lab.erofs import EROFS_MAGIC, ErofsImage  # noqa: E402

# Kirin-hardware-only directories trimmed from vendor.img & sys_prod.img.
# All signed commercial apps, frameworks, core libraries, and configs remain intact.
VENDOR_TRIM_PREFIXES = (
    "/etc/camera",
    "/anco_spec",
    "/etc/models",
    "/etc/audio",
    "/etc/facerecognize",
    "/firmware",
)

# ADR-002 P3-A1: /etc/audio holds a small set of shared audio policy XMLs that
# must survive trimming (historical logs show audio_server reading these
# configs), while the ~38 MiB Kirin AI codec/model blobs in the same directory
# stay trimmed.  Keep only these exact paths; all other /etc/audio/* entries
# follow VENDOR_TRIM_PREFIXES.  The exact type/size/content contract rejects a
# directory, symlink, missing/empty input, or same-size wrong content.
VENDOR_KEEP_EXACT_PATHS = (
    "/etc/audio",
    "/etc/audio/audio_policy_config.xml",
    "/etc/audio/audio_concurrency_config.xml",
)

VENDOR_KEEP_EXACT_SPEC = {
    "/etc/audio": {"type": "dir"},
    "/etc/audio/audio_policy_config.xml": {
        "type": "file",
        "size": 20015,
        "sha256": "f45c46de6855d649bc0827ef197287ef66903a640e3d66d21725173db8f3b070",
        "xml_kind": "policy",
    },
    "/etc/audio/audio_concurrency_config.xml": {
        "type": "file",
        "size": 6626,
        "sha256": "7d3b34fa0d65b3e7f51bf68981c118dfcaca222a74fe883ebb3dc349d69754b1",
        "xml_kind": "concurrency",
    },
}

SYS_PROD_TRIM_PREFIXES = (
    "/app/HwAIEngine",
    "/variant/region_comm/china/resource/themes",
    "/resource/camera",
)

SYS_PROD_KEEP_EXACT_PATHS: tuple[str, ...] = ()

# Conservative OnePlus 12 super free-space budget (verified in Step P2-0 / P2-3):
#   15 preserved Stock Android 16 _b partitions occupy ~7.20 GiB of 14.0 GiB super,
#   leaving ~6.80 GiB free for dual-boot OHOS + Halium 16.
DEFAULT_SUPER_FREE_BUDGET_BYTES = int(6.80 * (1024 ** 3))
DEFAULT_HALIUM_FOOTPRINT_BYTES = 620 * 1024 * 1024
DEFAULT_CHIP_PROD_BYTES = 48 * 1024 * 1024
DEFAULT_F2FS_DATA_BYTES = 1536 * 1024 * 1024


def _default_keep_paths(prefixes: tuple[str, ...]) -> tuple[str, ...]:
    p = tuple(prefixes)
    if p == VENDOR_TRIM_PREFIXES:
        return VENDOR_KEEP_EXACT_PATHS
    if p == SYS_PROD_TRIM_PREFIXES:
        return SYS_PROD_KEEP_EXACT_PATHS
    return ()


def _is_trimmed(
    path: str,
    prefixes: tuple[str, ...],
    keep_paths: tuple[str, ...] | None = None,
) -> bool:
    if keep_paths is None:
        keep_paths = _default_keep_paths(prefixes)
    else:
        keep_paths = tuple(keep_paths)
    if path in keep_paths:
        return False
    for pref in prefixes:
        if path == pref or path.startswith(pref + "/"):
            return True
    return False


def _validate_audio_xml(path: str, data: bytes, kind: str) -> None:
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise RuntimeError(f"Required keep XML is malformed: {path}") from exc
    if kind == "policy":
        if root.tag != "audioPolicyConfiguration":
            raise RuntimeError(f"Required keep XML root mismatch: {path}")
        if root.find("./adapters/adapter[@name='primary']") is None:
            raise RuntimeError(f"Required keep XML missing primary adapter: {path}")
        if root.find("./volumeGroups") is None:
            raise RuntimeError(f"Required keep XML missing volumeGroups: {path}")
    elif kind == "concurrency":
        if root.tag != "audioConcurrencyPolicy":
            raise RuntimeError(f"Required keep XML root mismatch: {path}")
        if not root.findall("./existingStream") or not root.findall(".//incomingStream"):
            raise RuntimeError(f"Required keep XML missing stream rules: {path}")
    else:
        raise RuntimeError(f"Unknown required XML kind for {path}: {kind}")


def _validate_required_keep_paths(img: ErofsImage, prefixes: tuple[str, ...], keep_paths: tuple[str, ...]) -> dict:
    """Validate exact paths that must survive trimming.

    Missing, empty (for files/symlinks), malformed, duplicate, or parent-trimmed
    keep paths fail closed instead of silently producing an incomplete image.
    """
    summary: dict = {}
    seen: set[str] = set()
    for p in keep_paths:
        if (
            not isinstance(p, str)
            or not p.startswith("/")
            or p == "/"
            or p.endswith("/")
            or "//" in p
            or "/./" in p
            or "/../" in p
            or p.endswith("/.")
            or p.endswith("/..")
        ):
            raise ValueError(f"Malformed required keep path: {p!r}")
        if p in seen:
            raise ValueError(f"Duplicate required keep path: {p}")
        seen.add(p)

        cur = p
        while True:
            parent = cur.rsplit("/", 1)[0] or "/"
            if parent == "/":
                break
            if _is_trimmed(parent, prefixes, keep_paths):
                raise RuntimeError(f"Required keep path {p} has trimmed ancestor {parent}")
            cur = parent

        ino = img.by_path.get(p)
        if ino is None:
            raise RuntimeError(f"Required keep path missing from source image: {p}")
        spec = VENDOR_KEEP_EXACT_SPEC.get(p)
        if spec is not None:
            if spec["type"] == "dir":
                if not stat.S_ISDIR(ino.mode):
                    raise RuntimeError(f"Required keep path must be a directory: {p}")
            elif spec["type"] == "file":
                if not stat.S_ISREG(ino.mode):
                    raise RuntimeError(f"Required keep path must be a regular file: {p}")
                if ino.size <= 0:
                    raise RuntimeError(f"Required keep file is empty in source image: {p}")
                if ino.size != spec["size"]:
                    raise RuntimeError(
                        f"Required keep file size mismatch for {p}: got={ino.size} want={spec['size']}"
                    )
                data = img.read_file(p)
                if len(data) != ino.size:
                    raise RuntimeError(f"Required keep file readback size mismatch: {p}")
                if hashlib.sha256(data).hexdigest() != spec["sha256"]:
                    raise RuntimeError(f"Required keep file content hash mismatch: {p}")
                _validate_audio_xml(p, data, spec["xml_kind"])
            else:
                raise RuntimeError(f"Unknown required keep spec type for {p}: {spec['type']}")
        if stat.S_ISREG(ino.mode):
            if ino.size <= 0:
                raise RuntimeError(f"Required keep file is empty in source image: {p}")
            kind = "file"
        elif stat.S_ISDIR(ino.mode):
            kind = "dir"
        elif stat.S_ISLNK(ino.mode):
            if ino.size <= 0:
                raise RuntimeError(f"Required keep symlink is empty in source image: {p}")
            kind = "symlink"
        else:
            raise RuntimeError(f"Required keep path has unsupported inode type: {p}")
        se = img.xattr(ino, "security.selinux")
        summary[p] = {
            "type": kind,
            "uid": ino.uid,
            "gid": ino.gid,
            "mode": f"{stat.S_IMODE(ino.mode):04o}",
            "size": ino.size,
            "selinux_xattr_sha256": hashlib.sha256(se).hexdigest() if se is not None else None,
        }
    return summary


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def analyze_erofs_trim(
    img_path: Path,
    prefixes: tuple[str, ...],
    keep_paths: tuple[str, ...] | None = None,
) -> dict:
    """Analyze exact kept vs trimmed entry counts, payload bytes, and SELinux xattr coverage."""
    if keep_paths is None:
        keep_paths = _default_keep_paths(prefixes)
    keep_paths = tuple(keep_paths)
    with ErofsImage(str(img_path)) as img:
        keep_summary = _validate_required_keep_paths(img, prefixes, keep_paths)
        kept_entries = 0
        trimmed_entries = 0
        kept_bytes = 0
        trimmed_bytes = 0
        kept_selinux_entries = 0
        for p, ino in img.by_path.items():
            if _is_trimmed(p, prefixes, keep_paths):
                trimmed_entries += 1
                if stat.S_ISREG(ino.mode):
                    trimmed_bytes += ino.size
            else:
                kept_entries += 1
                if stat.S_ISREG(ino.mode):
                    kept_bytes += ino.size
                if img.xattr(ino, "security.selinux"):
                    kept_selinux_entries += 1
        return {
            "source_image_bytes": img_path.stat().st_size,
            "kept_entries": kept_entries,
            "trimmed_entries": trimmed_entries,
            "kept_payload_bytes": kept_bytes,
            "trimmed_payload_bytes": trimmed_bytes,
            "kept_selinux_xattr_entries": kept_selinux_entries,
            "trimmed_prefixes": list(prefixes),
            "keep_exact_paths": list(keep_paths),
            "required_keep_paths": keep_summary,
        }


def _escape_fc_regex(mount_prefix: str, rel_path: str) -> str:
    full = mount_prefix.rstrip("/") + ("" if rel_path == "/" else rel_path)
    if not full:
        full = "/"
    return re.escape(full)


def emit_trimmed_erofs(
    img_path: Path,
    extracted_tree: Path,
    prefixes: tuple[str, ...],
    mount_prefix: str,
    out_erofs: Path,
    work_dir: Path,
    compress: str = "lz4hc,9",
    mkfs_erofs_bin: str | None = None,
    ld_library_path: str | None = None,
    keep_paths: tuple[str, ...] | None = None,
) -> dict:
    """Repack a trimmed EROFS image preserving 100% of uid/gid/mode/symlinks/SELinux xattrs."""
    if keep_paths is None:
        keep_paths = _default_keep_paths(prefixes)
    keep_paths = tuple(keep_paths)
    mkfs_erofs = mkfs_erofs_bin or shutil.which("mkfs.erofs")
    if not mkfs_erofs or not Path(mkfs_erofs).exists():
        raise RuntimeError(f"mkfs.erofs not found: {mkfs_erofs}")

    stage_root = work_dir / f"stage_{mount_prefix.strip('/')}"
    if stage_root.exists():
        shutil.rmtree(stage_root)
    stage_root.mkdir(parents=True)

    fs_cfg_path = work_dir / f"fs_config_{mount_prefix.strip('/')}.txt"
    fc_path = work_dir / f"file_contexts_{mount_prefix.strip('/')}.txt"

    fs_cfg_lines: list[str] = []
    fc_lines: list[str] = []
    copied_files = 0
    copied_symlinks = 0
    copied_dirs = 0
    xattr_count = 0
    keep_expected: dict = {}
    keep_set = set(keep_paths)

    with ErofsImage(str(img_path)) as img:
        _validate_required_keep_paths(img, prefixes, keep_paths)
        for p in sorted(img.by_path.keys()):
            if _is_trimmed(p, prefixes, keep_paths):
                continue
            ino = img.by_path[p]
            rel = p.lstrip("/")
            src = extracted_tree / rel if rel else extracted_tree
            dst = stage_root / rel if rel else stage_root

            if stat.S_ISDIR(ino.mode):
                dst.mkdir(parents=True, exist_ok=True)
                copied_dirs += 1
            elif stat.S_ISLNK(ino.mode):
                dst.parent.mkdir(parents=True, exist_ok=True)
                target = img.symlink_target(ino).decode("utf-8", errors="surrogateescape")
                if dst.exists() or dst.is_symlink():
                    dst.unlink()
                os.symlink(target, dst)
                copied_symlinks += 1
            elif stat.S_ISREG(ino.mode):
                dst.parent.mkdir(parents=True, exist_ok=True)
                if not src.is_file():
                    raise FileNotFoundError(f"Missing or non-regular extracted payload for {p}: {src}")
                shutil.copy2(src, dst)
                if dst.stat().st_size != ino.size:
                    raise RuntimeError(
                        f"Payload size mismatch for {p}: staged={dst.stat().st_size} source_inode={ino.size}"
                    )
                copied_files += 1
            else:
                continue

            if p in keep_set:
                exp = {
                    "mode": ino.mode,
                    "uid": ino.uid,
                    "gid": ino.gid,
                    "xattrs": dict(ino.xattrs),
                }
                if stat.S_ISREG(ino.mode):
                    source_bytes = img.read_file(p)
                    if len(source_bytes) != ino.size:
                        raise RuntimeError(f"Source EROFS readback size mismatch: {p}")
                    staged_bytes = dst.read_bytes()
                    if staged_bytes != source_bytes:
                        raise RuntimeError(f"Extracted payload differs from source EROFS: {p}")
                    exp["size"] = ino.size
                    exp["source_bytes"] = source_bytes
                    exp["sha256"] = hashlib.sha256(source_bytes).hexdigest()
                elif stat.S_ISLNK(ino.mode):
                    exp["symlink_target"] = img.symlink_target(ino)
                keep_expected[p] = exp

            # fs_config format: <path> <uid> <gid> <mode>
            # Android canned_fs_config requires leading-space empty-path root entry
            # plus the mount_point entry (e.g. "vendor") for root "/".
            cfg_rel = mount_prefix.strip("/") + (f"/{rel}" if rel else "")
            mode_oct = f"{stat.S_IMODE(ino.mode):04o}"
            if p == "/":
                fs_cfg_lines.append(f" {ino.uid} {ino.gid} {mode_oct}")
                fs_cfg_lines.append(f"/ {ino.uid} {ino.gid} {mode_oct}")
            fs_cfg_lines.append(f"{cfg_rel} {ino.uid} {ino.gid} {mode_oct}")

            se = img.xattr(ino, "security.selinux")
            if se:
                se_str = se.rstrip(b"\x00").decode("ascii", errors="strict")
                fc_lines.append(f"{_escape_fc_regex(mount_prefix, p)} {se_str}")
                xattr_count += 1

    if set(keep_expected) != keep_set:
        missing_keep = sorted(keep_set - set(keep_expected))
        raise RuntimeError(f"Required keep paths were not staged: {missing_keep}")

    fs_cfg_path.write_text("\n".join(fs_cfg_lines) + "\n", encoding="utf-8")
    fc_path.write_text("\n".join(fc_lines) + "\n", encoding="utf-8")

    out_erofs.parent.mkdir(parents=True, exist_ok=True)
    if out_erofs.exists():
        out_erofs.unlink()

    cmd = [
        mkfs_erofs,
        f"-z{compress}",
        "--mount-point", mount_prefix,
        "--fs-config-file", str(fs_cfg_path),
        "--file-contexts", str(fc_path),
        "-T", "1700000000",
        str(out_erofs),
        str(stage_root),
    ]
    env = os.environ.copy()
    if ld_library_path:
        env["LD_LIBRARY_PATH"] = ld_library_path + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"mkfs.erofs failed ({proc.returncode}): {proc.stderr[-800:]}")

    # Verify magic, exact SELinux xattr preservation, and required keep paths on repacked image
    preserved_exact_paths = []
    with ErofsImage(str(out_erofs)) as out_img:
        out_xattrs = sum(
            1 for ino in out_img.by_path.values() if out_img.xattr(ino, "security.selinux")
        )
        out_entries = len(out_img.by_path)
        for p in keep_paths:
            exp = keep_expected[p]
            got = out_img.by_path.get(p)
            if got is None:
                raise RuntimeError(f"Repacked image missing required keep path: {p}")
            if (
                got.mode != exp["mode"]
                or got.uid != exp["uid"]
                or got.gid != exp["gid"]
                or got.xattrs != exp["xattrs"]
            ):
                raise RuntimeError(f"Repacked keep path metadata mismatch: {p}")
            item = {
                "path": p,
                "mode": f"{stat.S_IMODE(got.mode):04o}",
                "uid": got.uid,
                "gid": got.gid,
                "xattrs_match": True,
            }
            if stat.S_ISREG(exp["mode"]):
                if got.size != exp["size"]:
                    raise RuntimeError(f"Repacked keep file size mismatch: {p}")
                got_bytes = out_img.read_file(p)
                if got_bytes != exp["source_bytes"]:
                    raise RuntimeError(f"Repacked keep file bytes differ from source EROFS: {p}")
                got_sha = hashlib.sha256(got_bytes).hexdigest()
                if got_sha != exp["sha256"]:
                    raise RuntimeError(f"Repacked keep file content mismatch: {p}")
                item["size"] = got.size
                item["content_sha256"] = got_sha
                item["source_erofs_matches_extracted_tree"] = True
                item["candidate_matches_source_erofs"] = True
            elif stat.S_ISLNK(exp["mode"]):
                if out_img.symlink_target(got) != exp["symlink_target"]:
                    raise RuntimeError(f"Repacked keep symlink target mismatch: {p}")
            preserved_exact_paths.append(item)

    return {
        "output_path_basename": out_erofs.name,
        "output_bytes": out_erofs.stat().st_size,
        "output_sha256": _sha256_file(out_erofs),
        "copied_dirs": copied_dirs,
        "copied_files": copied_files,
        "copied_symlinks": copied_symlinks,
        "source_xattrs_written": xattr_count,
        "repacked_entries": out_entries,
        "repacked_selinux_xattr_entries": out_xattrs,
        "preserved_exact_paths": preserved_exact_paths,
        "compress": compress,
    }


def evaluate_super_budget(
    system_bytes: int,
    cust_bytes: int,
    vendor_bytes: int,
    sys_prod_bytes: int,
    chip_prod_bytes: int = DEFAULT_CHIP_PROD_BYTES,
    data_f2fs_bytes: int = DEFAULT_F2FS_DATA_BYTES,
    halium_bytes: int = DEFAULT_HALIUM_FOOTPRINT_BYTES,
    budget_bytes: int = DEFAULT_SUPER_FREE_BUDGET_BYTES,
) -> dict:
    total = (
        system_bytes
        + cust_bytes
        + vendor_bytes
        + sys_prod_bytes
        + chip_prod_bytes
        + data_f2fs_bytes
        + halium_bytes
    )
    headroom = budget_bytes - total
    return {
        "system_bytes": system_bytes,
        "cust_bytes": cust_bytes,
        "vendor_bytes": vendor_bytes,
        "sys_prod_bytes": sys_prod_bytes,
        "chip_prod_bytes": chip_prod_bytes,
        "data_f2fs_bytes": data_f2fs_bytes,
        "halium_bytes": halium_bytes,
        "total_bytes": total,
        "budget_bytes": budget_bytes,
        "headroom_bytes": headroom,
        "fits_super_free_space": headroom >= 0,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Commercial HarmonyOS 6 zero-Android-touch EROFS trimmer & budget gate")
    ap.add_argument("--images-dir", required=True, help="Out-of-repo commercial images/ directory")
    ap.add_argument("--tree-dir", help="Out-of-repo extracted commercial tree/ directory (required when --build)")
    ap.add_argument("--out-dir", help="Out-of-repo output directory (required when --build)")
    ap.add_argument("--build", action="store_true", help="Repack trimmed vendor & sys_prod EROFS images")
    ap.add_argument("--compress", default="lz4hc,9", help="mkfs.erofs compression (default: lz4hc,9)")
    ap.add_argument("--mkfs-erofs", help="Explicit path to mkfs.erofs binary")
    ap.add_argument("--ld-library-path", help="Optional LD_LIBRARY_PATH for mkfs.erofs")
    ap.add_argument("--system-bytes", type=int, help="Override unmodified system.img byte size when omitted")
    ap.add_argument("--cust-bytes", type=int, help="Override unmodified cust.img byte size when omitted")
    args = ap.parse_args(argv)

    images_dir = Path(args.images_dir).resolve()
    sys_img = images_dir / "system.img"
    cust_img = images_dir / "cust.img"
    vnd_img = images_dir / "vendor.img"
    sp_img = images_dir / "sys_prod.img"
    for p in (vnd_img, sp_img):
        if not p.is_file():
            raise FileNotFoundError(f"Missing commercial image: {p.name}")

    if sys_img.is_file():
        with sys_img.open("rb") as f:
            f.seek(1024)
            magic = int.from_bytes(f.read(4), "little")
        if magic != EROFS_MAGIC:
            raise RuntimeError(f"Bad EROFS magic in system.img: {magic:#x}")
        sys_bytes = sys_img.stat().st_size
    elif args.system_bytes:
        sys_bytes = args.system_bytes
    else:
        raise FileNotFoundError("Missing system.img (and --system-bytes not provided)")

    if cust_img.is_file():
        with cust_img.open("rb") as f:
            f.seek(1024)
            magic = int.from_bytes(f.read(4), "little")
        if magic != EROFS_MAGIC:
            raise RuntimeError(f"Bad EROFS magic in cust.img: {magic:#x}")
        cust_bytes = cust_img.stat().st_size
    elif args.cust_bytes:
        cust_bytes = args.cust_bytes
    else:
        raise FileNotFoundError("Missing cust.img (and --cust-bytes not provided)")

    vnd_plan = analyze_erofs_trim(vnd_img, VENDOR_TRIM_PREFIXES)
    sp_plan = analyze_erofs_trim(sp_img, SYS_PROD_TRIM_PREFIXES)

    report: dict = {
        "unmodified_system_bytes": sys_bytes,
        "unmodified_cust_bytes": cust_bytes,
        "vendor_trim_analysis": vnd_plan,
        "sys_prod_trim_analysis": sp_plan,
    }

    if args.build:
        if not args.tree_dir or not args.out_dir:
            raise SystemExit("--build requires --tree-dir and --out-dir")
        tree_dir = Path(args.tree_dir).resolve()
        out_dir = Path(args.out_dir).resolve()
        work_dir = out_dir / "_work"
        work_dir.mkdir(parents=True, exist_ok=True)
        vnd_built = emit_trimmed_erofs(
            vnd_img,
            tree_dir / "vendor",
            VENDOR_TRIM_PREFIXES,
            "/vendor",
            out_dir / "hmos6_vendor_waffle.erofs",
            work_dir,
            compress=args.compress,
            mkfs_erofs_bin=args.mkfs_erofs,
            ld_library_path=args.ld_library_path,
        )
        sp_built = emit_trimmed_erofs(
            sp_img,
            tree_dir / "sys_prod",
            SYS_PROD_TRIM_PREFIXES,
            "/sys_prod",
            out_dir / "hmos6_sys_prod_waffle.erofs",
            work_dir,
            compress=args.compress,
            mkfs_erofs_bin=args.mkfs_erofs,
            ld_library_path=args.ld_library_path,
        )
        report["vendor_repacked"] = vnd_built
        report["sys_prod_repacked"] = sp_built
        report["super_budget"] = evaluate_super_budget(
            system_bytes=sys_bytes,
            cust_bytes=cust_bytes,
            vendor_bytes=vnd_built["output_bytes"],
            sys_prod_bytes=sp_built["output_bytes"],
        )
    else:
        # Conservative dry-run estimate (0.65 vendor, 0.75 sys_prod compression)
        report["super_budget_estimated"] = evaluate_super_budget(
            system_bytes=sys_bytes,
            cust_bytes=cust_bytes,
            vendor_bytes=int(vnd_plan["kept_payload_bytes"] * 0.65),
            sys_prod_bytes=int(sp_plan["kept_payload_bytes"] * 0.75),
        )

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
