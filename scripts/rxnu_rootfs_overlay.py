#!/usr/bin/env python3
"""
`rxnu_rootfs_overlay.py` — Declarative `RXNUOVL1` Partition Builder & GPT Constants
for `build_rxnu_rootfs_img.py`.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import datetime
import json
import os
from pathlib import Path
import shutil
import stat
import struct
from typing import Dict, List, Tuple
import zlib

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_ROOTFS_DIR = REPO_ROOT / "rootfs_26"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import rxnu_sysmond_builder  # noqa: E402

SECTOR_SIZE = 512
RXNU_MAX_SATA_SECTORS = 8_388_608  # 4096 MiB SATA root probe window in production_boot.rs

# Mixed-endian GPT partition type GUIDs (matching kernel/rxnu-storage/src/lib.rs)
APPLE_HFSPLUS_TYPE_GUID = bytes([
    0x00, 0x53, 0x46, 0x48, 0x00, 0x00, 0xAA, 0x11,
    0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
])
APPLE_APFS_TYPE_GUID = bytes([
    0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11,
    0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
])
RXNU_OVERLAY_TYPE_GUID = bytes([
    0x55, 0x4E, 0x58, 0x52, 0x56, 0x4F, 0x59, 0x4C,
    0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
])
RXNU_OVERLAY_UNIQUE_GUID = bytes([
    0x52, 0x58, 0x4E, 0x55, 0x15, 0x20, 0x4F, 0x56,
    0x90, 0x01, 0x52, 0x58, 0x4E, 0x55, 0x00, 0x02,
])

RXNU_OVERLAY_MAGIC = b"RXNUOVL1"
RXNU_OVERLAY_VERSION_V1 = 1

ENTRY_KIND_FILE = 1
ENTRY_KIND_DIR = 2
ENTRY_KIND_SYMLINK = 3
ENTRY_KIND_WHITEOUT = 4
ENTRY_KIND_PRUNE_DIR_EXCEPT = 5
ENTRY_KIND_EXIT0_STUB = 6

PROFILE_COMMON = 0
PROFILE_CLI = 1
PROFILE_GUI = 2

PROFILE_MAP = {"common": PROFILE_COMMON, "cli": PROFILE_CLI, "gui": PROFILE_GUI}

FLAG_EAGER = 0x0001
SKIP_NAMES = {".DS_Store", ".gitkeep"}


def fnv1a64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x00000100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def align_up(val: int, align: int) -> int:
    return ((val + align - 1) // align) * align


def clone_or_copy_file(src: Path, dst: Path) -> None:
    """Fast copy (APFS clone on macOS when possible, regular copy on Linux)."""
    if sys.platform == "darwin":
        import subprocess
        res = subprocess.run(["cp", "-c", str(src), str(dst)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if res.returncode == 0:
            return
    shutil.copyfile(src, dst)


def collect_tree_entries(
    src_dir: Path,
    profile: int,
    modes_map: Dict[str, int],
    eager_prefixes: List[str],
    force_lazy: bool = False,
) -> List[Tuple[int, int, int, int, str, bytes]]:
    """Walks `src_dir` and returns `(kind, profile, mode, flags, abs_path, payload)` tuples."""
    entries: List[Tuple[int, int, int, int, str, bytes]] = []
    if not src_dir.is_dir():
        return entries

    for root, dirs, files in os.walk(src_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_NAMES)
        files = sorted(f for f in files if f not in SKIP_NAMES)
        rel_root = Path(root).relative_to(src_dir)

        kept_dirs = []
        for d in dirs:
            src_sub = Path(root) / d
            abs_p = "/" + (rel_root / d).as_posix().lstrip("/")
            if src_sub.is_symlink():
                target = os.readlink(src_sub).encode("utf-8")
                entries.append((ENTRY_KIND_SYMLINK, profile, 0o0777, 0, abs_p, target))
            else:
                kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fname in files:
            src_file = Path(root) / fname
            abs_p = "/" + (rel_root / fname).as_posix().lstrip("/")
            if src_file.is_symlink():
                target = os.readlink(src_file).encode("utf-8")
                entries.append((ENTRY_KIND_SYMLINK, profile, 0o0777, 0, abs_p, target))
                continue

            data = src_file.read_bytes()
            if abs_p in modes_map:
                mode = modes_map[abs_p]
            else:
                st_mode = stat.S_IMODE(src_file.stat().st_mode)
                mode = 0o0755 if (st_mode & 0o111) else 0o0644

            is_eager = (not force_lazy) and (
                len(data) == 0 or any(abs_p.startswith(pfx) for pfx in eager_prefixes)
            )
            flags = FLAG_EAGER if is_eager else 0
            entries.append((ENTRY_KIND_FILE, profile, mode, flags, abs_p, data))

    return entries


def build_rxnuovl1_partition(
    rootfs_dir: Path,
    extra_overlays: List[Path],
    use_host_vim: bool,
    base_label: str,
) -> Tuple[bytes, Dict[str, int]]:
    """Packs `rootfs_26/` + optional host Vim runtime + extra overlays into an `RXNUOVL1` binary partition."""
    spec_path = rootfs_dir / "overlay.json"
    if not spec_path.is_file():
        raise FileNotFoundError(f"Missing overlay manifest: {spec_path}")
    spec = json.loads(spec_path.read_text(encoding="utf-8"))

    modes_map: Dict[str, int] = {
        k: int(v, 8) if isinstance(v, str) else int(v)
        for k, v in spec.get("modes", {}).items()
    }
    eager_prefixes: List[str] = spec.get(
        "eager_prefixes", ["/private/", "/System/Library/LaunchDaemons/", "/Library/RXNU/"]
    )

    records: List[Tuple[int, int, int, int, str, bytes]] = []
    counts = {
        "whiteouts": 0,
        "prune_dirs": 0,
        "dirs": 0,
        "exit0_stubs": 0,
        "host_vim_files": 0,
        "eager_files": 0,
        "lazy_files": 0,
        "symlinks": 0,
    }

    for prof_name, paths in spec.get("whiteouts", {}).items():
        prof = PROFILE_MAP[prof_name]
        for p in paths:
            records.append((ENTRY_KIND_WHITEOUT, prof, 0, 0, p, b""))
            counts["whiteouts"] += 1

    for prof_name, dir_map in spec.get("prune_dirs", {}).items():
        prof = PROFILE_MAP[prof_name]
        for dir_path, keep_list in dir_map.items():
            payload = ("\n".join(keep_list) + ("\n" if keep_list else "")).encode("utf-8")
            records.append((ENTRY_KIND_PRUNE_DIR_EXCEPT, prof, 0, 0, dir_path, payload))
            counts["prune_dirs"] += 1

    for prof_name, dirs in spec.get("dirs", {}).items():
        prof = PROFILE_MAP[prof_name]
        for d in dirs:
            mode = modes_map.get(d, 0o0755)
            records.append((ENTRY_KIND_DIR, prof, mode, 0, d, b""))
            counts["dirs"] += 1

    for prof_name, stubs in spec.get("exit0_stubs", {}).items():
        prof = PROFILE_MAP[prof_name]
        for s in stubs:
            mode = modes_map.get(s, 0o0755)
            records.append((ENTRY_KIND_EXIT0_STUB, prof, mode, 0, s, b""))
            counts["exit0_stubs"] += 1

    repo_file_entries: List[Tuple[int, int, int, int, str, bytes]] = []
    repo_file_entries.extend(
        collect_tree_entries(rootfs_dir / "common", PROFILE_COMMON, modes_map, eager_prefixes)
    )
    repo_file_entries.extend(
        collect_tree_entries(rootfs_dir / "profiles" / "cli", PROFILE_CLI, modes_map, eager_prefixes)
    )
    repo_file_entries.extend(
        collect_tree_entries(rootfs_dir / "profiles" / "gui", PROFILE_GUI, modes_map, eager_prefixes)
    )
    for ov in extra_overlays:
        repo_file_entries.extend(
            collect_tree_entries(ov, PROFILE_COMMON, modes_map, eager_prefixes)
        )

    overridden_common_paths = {e[4] for e in repo_file_entries if e[1] == PROFILE_COMMON}

    host_vim_dir = Path("/usr/share/vim/vim91")
    if use_host_vim and host_vim_dir.is_dir():
        raw_vim = collect_tree_entries(
            host_vim_dir, PROFILE_COMMON, modes_map, eager_prefixes, force_lazy=True
        )
        for kind, prof, mode, flags, rel_p, data in raw_vim:
            abs_p = "/usr/share/vim/vim91" + rel_p
            if abs_p in overridden_common_paths:
                continue
            records.append((kind, prof, mode, flags, abs_p, data))
            counts["host_vim_files"] += 1
            if kind == ENTRY_KIND_SYMLINK:
                counts["symlinks"] += 1
            else:
                counts["lazy_files"] += 1

    for entry in repo_file_entries:
        records.append(entry)
        if entry[0] == ENTRY_KIND_SYMLINK:
            counts["symlinks"] += 1
        elif entry[3] & FLAG_EAGER:
            counts["eager_files"] += 1
        else:
            counts["lazy_files"] += 1

    if "/usr/libexec/sysmond" not in overridden_common_paths:
        sysmond_bytes = rxnu_sysmond_builder.build_sysmond_macho()
        sysmond_mode = modes_map.get("/usr/libexec/sysmond", 0o0755)
        records.append(
            (ENTRY_KIND_FILE, PROFILE_COMMON, sysmond_mode, FLAG_EAGER, "/usr/libexec/sysmond", sysmond_bytes)
        )
        counts["eager_files"] += 1

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest_body = (
        f"format=RXNUOVL1\n"
        f"base={base_label}\n"
        f"built_utc={now_utc}\n"
        f"host_os={sys.platform}\n"
        f"host_vim_runtime={'yes' if counts['host_vim_files'] > 0 else 'no'}\n"
        f"host_vim_files={counts['host_vim_files']}\n"
        f"eager_files={counts['eager_files'] + 1}\n"
        f"lazy_files={counts['lazy_files']}\n"
        f"dirs={counts['dirs']}\n"
        f"whiteouts={counts['whiteouts']}\n"
        f"prune_dirs={counts['prune_dirs']}\n"
        f"exit0_stubs={counts['exit0_stubs']}\n"
    ).encode("utf-8")
    records.append(
        (ENTRY_KIND_FILE, PROFILE_COMMON, 0o0644, FLAG_EAGER, "/private/etc/rxnu-rootfs-manifest.txt", manifest_body)
    )
    counts["eager_files"] += 1

    table = bytearray()
    payload_slots: List[Tuple[int, bytes]] = []
    for kind, prof, mode, flags, path, data in records:
        path_b = path.encode("utf-8")
        if len(path_b) > 0xFFFF:
            raise ValueError(f"Path too long: {path}")
        rec_off = len(table)
        table.extend(
            struct.pack("<BBHHHQQQ", kind, prof, mode & 0x7FFF, flags, len(path_b), 0, len(data), fnv1a64(data))
        )
        table.extend(path_b)
        pad = (-len(table)) & 3
        if pad:
            table.extend(b"\x00" * pad)
        payload_slots.append((rec_off, data))

    table_sectors = max(1, align_up(len(table), SECTOR_SIZE) // SECTOR_SIZE)
    cur_lba = 1 + table_sectors
    payload_chunks: List[bytes] = []

    for rec_off, data in payload_slots:
        if data:
            struct.pack_into("<Q", table, rec_off + 8, cur_lba)
            payload_chunks.append(data)
            rem = len(data) % SECTOR_SIZE
            if rem:
                payload_chunks.append(b"\x00" * (SECTOR_SIZE - rem))
            cur_lba += align_up(len(data), SECTOR_SIZE) // SECTOR_SIZE

    total_sectors = max(cur_lba, 4)
    sb = bytearray(SECTOR_SIZE)
    sb[0:8] = RXNU_OVERLAY_MAGIC
    struct.pack_into(
        "<IIIIQQ", sb, 8, RXNU_OVERLAY_VERSION_V1, len(records), 1, len(table), fnv1a64(bytes(table)), total_sectors
    )

    table_pad = b"\x00" * (table_sectors * SECTOR_SIZE - len(table))
    part_bytes = b"".join([bytes(sb), bytes(table), table_pad, *payload_chunks])
    if len(part_bytes) < total_sectors * SECTOR_SIZE:
        part_bytes += b"\x00" * (total_sectors * SECTOR_SIZE - len(part_bytes))
    return part_bytes, counts
