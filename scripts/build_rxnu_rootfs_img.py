#!/usr/bin/env python3
"""
`build_rxnu_rootfs_img.py` — Cross-Platform (Linux & macOS) Pure-Python
Dual-Partition UEFI GPT (`Apple_APFS` / `Apple_HFS` + `RXNUOVL1`) RootFS Image Builder.

Zero `hdiutil`, zero `mount`, zero `sudo`, zero third-party packages — runs
identically inside unprivileged Linux CI/agent sandboxes and on macOS:

  - GPT Partition 1 (`Apple_APFS` `7C3457EF-0000-11AA-AA11-00306543ECAC` or
    `Apple_HFS` `48465300-0000-11AA-AA11-00306543ECAC`):
    Byte-for-byte intact official Apple `BaseSystem_26.7.3` APFS root volume
    (all `com.apple.decmpfs` compressed Mach-O binaries untouched).
  - GPT Partition 2 (`RXNU_OVERLAY`, `52584E55-4F56-4C59-8000-000000000001`,
    magic `RXNUOVL1`): Declarative overlay partition packed from `rootfs_26/`
    (`overlay.json`, `common/`, `profiles/cli/`, `profiles/gui/`) into the
    free tail space of Apple's GPT (auto-expanding up to 4 GiB if needed).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import datetime
import json
import os
from pathlib import Path
import shutil
import stat
import struct
from typing import Dict, List, Optional, Tuple
import zlib

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_ROOTFS_DIR = REPO_ROOT / "rootfs_26"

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

sys.path.insert(0, str(SCRIPT_DIR))
import rxnu_sysmond_builder  # noqa: E402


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

    # 1. Whiteouts first (mask unwanted BaseSystem files/dirs)
    for prof_name, paths in spec.get("whiteouts", {}).items():
        prof = PROFILE_MAP[prof_name]
        for p in paths:
            records.append((ENTRY_KIND_WHITEOUT, prof, 0, 0, p, b""))
            counts["whiteouts"] += 1

    # 2. Directory pruning allowlists (LaunchDaemons / LaunchAgents)
    for prof_name, dir_map in spec.get("prune_dirs", {}).items():
        prof = PROFILE_MAP[prof_name]
        for dir_path, keep_list in dir_map.items():
            payload = ("\n".join(keep_list) + ("\n" if keep_list else "")).encode("utf-8")
            records.append((ENTRY_KIND_PRUNE_DIR_EXCEPT, prof, 0, 0, dir_path, payload))
            counts["prune_dirs"] += 1

    # 3. Declarative directory skeleton + explicit permissions
    for prof_name, dirs in spec.get("dirs", {}).items():
        prof = PROFILE_MAP[prof_name]
        for d in dirs:
            mode = modes_map.get(d, 0o0755)
            records.append((ENTRY_KIND_DIR, prof, mode, 0, d, b""))
            counts["dirs"] += 1

    # 4. Ad-hoc signed exit(0) Mach-O boot stubs
    for prof_name, stubs in spec.get("exit0_stubs", {}).items():
        prof = PROFILE_MAP[prof_name]
        for s in stubs:
            mode = modes_map.get(s, 0o0755)
            records.append((ENTRY_KIND_EXIT0_STUB, prof, mode, 0, s, b""))
            counts["exit0_stubs"] += 1

    # 5. Collect file/symlink layers (deduplicating host Vim files overridden by repo overlays)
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

    # 5b. On-the-fly cross-compiled `/usr/libexec/sysmond` (`com.apple.sysmond` + `com.apple.InstallerProgress`)
    if "/usr/libexec/sysmond" not in overridden_common_paths:
        sysmond_bytes = rxnu_sysmond_builder.build_sysmond_macho()
        sysmond_mode = modes_map.get("/usr/libexec/sysmond", 0o0755)
        records.append(
            (ENTRY_KIND_FILE, PROFILE_COMMON, sysmond_mode, FLAG_EAGER, "/usr/libexec/sysmond", sysmond_bytes)
        )
        counts["eager_files"] += 1

    # 6. Auto-generated build manifest inside `/private/etc/rxnu-rootfs-manifest.txt`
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

    # Serialize entry table + sector-aligned payloads
    table = bytearray()
    payload_slots: List[Tuple[int, bytes]] = []
    for kind, prof, mode, flags, path, data in records:
        path_b = path.encode("utf-8")
        if len(path_b) > 0xFFFF:
            raise ValueError(f"Path too long: {path}")
        rec_off = len(table)
        table.extend(
            struct.pack(
                "<BBHHHQQQ",
                kind,
                prof,
                mode & 0x7FFF,
                flags,
                len(path_b),
                0,
                len(data),
                fnv1a64(data),
            )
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
        "<IIIIQQ",
        sb,
        8,
        RXNU_OVERLAY_VERSION_V1,
        len(records),
        1,
        len(table),
        fnv1a64(bytes(table)),
        total_sectors,
    )

    table_pad = b"\x00" * (table_sectors * SECTOR_SIZE - len(table))
    part_bytes = b"".join([bytes(sb), bytes(table), table_pad, *payload_chunks])
    if len(part_bytes) < total_sectors * SECTOR_SIZE:
        part_bytes += b"\x00" * (total_sectors * SECTOR_SIZE - len(part_bytes))
    return part_bytes, counts


def inject_rxnuovl1_into_gpt_image(
    img_path: Path,
    ovl_bytes: bytes,
    force_size: bool = False,
) -> Tuple[int, int, int]:
    """Writes `RXNUOVL1` as GPT Partition 2 and updates Protective MBR + Primary/Backup GPT CRCs in pure Python."""
    if len(ovl_bytes) % SECTOR_SIZE != 0:
        raise ValueError("Overlay partition length must be sector-aligned")
    ovl_sectors = len(ovl_bytes) // SECTOR_SIZE

    with open(img_path, "r+b") as f:
        f.seek(0, os.SEEK_END)
        orig_bytes = f.tell()
        orig_sectors = align_up(orig_bytes, SECTOR_SIZE) // SECTOR_SIZE

        f.seek(0)
        mbr = bytearray(f.read(SECTOR_SIZE))
        if mbr[510] != 0x55 or mbr[511] != 0xAA or mbr[446 + 4] != 0xEE:
            raise RuntimeError(f"{img_path}: missing Protective MBR (0xEE / 0x55AA)")

        f.seek(SECTOR_SIZE)
        pri_hdr = bytearray(f.read(SECTOR_SIZE))
        if pri_hdr[0:8] != b"EFI PART":
            raise RuntimeError(f"{img_path}: missing Primary GPT 'EFI PART'")
        hdr_size = struct.unpack_from("<I", pri_hdr, 12)[0]
        first_usable, _last_usable = struct.unpack_from("<QQ", pri_hdr, 40)
        entries_lba, num_entries, entry_size = struct.unpack_from("<QII", pri_hdr, 72)

        array_bytes_len = num_entries * entry_size
        array_sectors = align_up(array_bytes_len, SECTOR_SIZE) // SECTOR_SIZE
        f.seek(entries_lba * SECTOR_SIZE)
        raw_entries = bytearray(f.read(array_bytes_len))

        root_found = False
        max_used_lba = first_usable - 1
        free_slot_idx: Optional[int] = None

        for idx in range(num_entries):
            base = idx * entry_size
            tguid = bytes(raw_entries[base : base + 16])
            if not any(tguid):
                if free_slot_idx is None:
                    free_slot_idx = idx
                continue
            if tguid == RXNU_OVERLAY_TYPE_GUID:
                raw_entries[base : base + entry_size] = b"\x00" * entry_size
                if free_slot_idx is None:
                    free_slot_idx = idx
                continue
            if tguid in (APPLE_HFSPLUS_TYPE_GUID, APPLE_APFS_TYPE_GUID):
                root_found = True
            _, part_last_lba = struct.unpack_from("<QQ", raw_entries, base + 32)
            if part_last_lba > max_used_lba:
                max_used_lba = part_last_lba

        if not root_found:
            raise RuntimeError(f"{img_path}: no Apple HFS+ or Apple APFS partition found in GPT")
        if free_slot_idx is None:
            raise RuntimeError(f"{img_path}: no free GPT partition entry slot")

        ovl_first_lba = align_up(max_used_lba + 1, 8)
        ovl_last_lba = ovl_first_lba + ovl_sectors - 1

        min_needed_sectors = ovl_last_lba + 1 + array_sectors + 1
        total_sectors = max(orig_sectors, align_up(min_needed_sectors, 8))
        if total_sectors > RXNU_MAX_SATA_SECTORS and not force_size:
            raise RuntimeError(
                f"Resulting image requires {total_sectors} sectors (> RXNU 4 GiB SATA window {RXNU_MAX_SATA_SECTORS}). "
                f"Pass --no-host-vim or --force-size."
            )

        backup_hdr_lba = total_sectors - 1
        backup_entries_lba = backup_hdr_lba - array_sectors
        new_last_usable = backup_entries_lba - 1
        if ovl_last_lba > new_last_usable:
            raise RuntimeError("Internal GPT sizing calculation error")

        ent = bytearray(entry_size)
        ent[0:16] = RXNU_OVERLAY_TYPE_GUID
        ent[16:32] = RXNU_OVERLAY_UNIQUE_GUID
        struct.pack_into("<QQQ", ent, 32, ovl_first_lba, ovl_last_lba, 0)
        name_u16 = "RXNU_OVERLAY".encode("utf-16le")
        ent[56 : 56 + len(name_u16)] = name_u16
        raw_entries[free_slot_idx * entry_size : (free_slot_idx + 1) * entry_size] = ent

        entries_crc = crc32_ieee(bytes(raw_entries))

        if total_sectors != orig_sectors:
            mbr_sectors = min(total_sectors - 1, 0xFFFFFFFF)
            struct.pack_into("<I", mbr, 446 + 12, mbr_sectors)
            f.seek(0)
            f.write(mbr)

        f.truncate(total_sectors * SECTOR_SIZE)

        f.seek(ovl_first_lba * SECTOR_SIZE)
        f.write(ovl_bytes)

        struct.pack_into("<QQ", pri_hdr, 24, 1, backup_hdr_lba)
        struct.pack_into("<QQ", pri_hdr, 40, first_usable, new_last_usable)
        struct.pack_into("<QIII", pri_hdr, 72, entries_lba, num_entries, entry_size, entries_crc)
        struct.pack_into("<I", pri_hdr, 16, 0)
        pri_crc = crc32_ieee(bytes(pri_hdr[:hdr_size]))
        struct.pack_into("<I", pri_hdr, 16, pri_crc)

        f.seek(SECTOR_SIZE)
        f.write(pri_hdr)
        f.seek(entries_lba * SECTOR_SIZE)
        f.write(raw_entries)

        bak_hdr = bytearray(pri_hdr)
        struct.pack_into("<QQ", bak_hdr, 24, backup_hdr_lba, 1)
        struct.pack_into("<Q", bak_hdr, 72, backup_entries_lba)
        struct.pack_into("<I", bak_hdr, 16, 0)
        bak_crc = crc32_ieee(bytes(bak_hdr[:hdr_size]))
        struct.pack_into("<I", bak_hdr, 16, bak_crc)

        f.seek(backup_entries_lba * SECTOR_SIZE)
        f.write(raw_entries)
        f.seek(backup_hdr_lba * SECTOR_SIZE)
        f.write(bak_hdr)
        f.flush()
        os.fsync(f.fileno())

    return total_sectors, ovl_first_lba, ovl_sectors


def verify_rxnu_rootfs_image(img_path: Path) -> Dict[str, object]:
    """Validates Protective MBR, Primary & Backup GPT CRCs, APFS/HFS+ Partition 1, and RXNUOVL1 Partition 2."""
    size_bytes = img_path.stat().st_size
    total_sectors = size_bytes // SECTOR_SIZE
    with open(img_path, "rb") as f:
        mbr = f.read(SECTOR_SIZE)
        if mbr[510] != 0x55 or mbr[511] != 0xAA or mbr[446 + 4] != 0xEE:
            raise RuntimeError("Invalid Protective MBR")

        pri_hdr = bytearray(f.read(SECTOR_SIZE))
        if pri_hdr[0:8] != b"EFI PART":
            raise RuntimeError("Missing Primary GPT signature")
        hdr_size = struct.unpack_from("<I", pri_hdr, 12)[0]
        stored_crc = struct.unpack_from("<I", pri_hdr, 16)[0]
        check_hdr = bytearray(pri_hdr)
        struct.pack_into("<I", check_hdr, 16, 0)
        if crc32_ieee(bytes(check_hdr[:hdr_size])) != stored_crc:
            raise RuntimeError("Primary GPT Header CRC32 mismatch")

        _, bak_lba = struct.unpack_from("<QQ", pri_hdr, 24)
        entries_lba, num_entries, entry_size, stored_ent_crc = struct.unpack_from("<QIII", pri_hdr, 72)
        f.seek(entries_lba * SECTOR_SIZE)
        raw_entries = f.read(num_entries * entry_size)
        if crc32_ieee(raw_entries) != stored_ent_crc:
            raise RuntimeError("Primary GPT Entries CRC32 mismatch")

        f.seek(bak_lba * SECTOR_SIZE)
        bak_hdr = bytearray(f.read(SECTOR_SIZE))
        if bak_hdr[0:8] != b"EFI PART":
            raise RuntimeError("Missing Backup GPT signature")
        bak_stored_crc = struct.unpack_from("<I", bak_hdr, 16)[0]
        bak_check = bytearray(bak_hdr)
        struct.pack_into("<I", bak_check, 16, 0)
        if crc32_ieee(bytes(bak_check[:hdr_size])) != bak_stored_crc:
            raise RuntimeError("Backup GPT Header CRC32 mismatch")

        hfs_span = None
        apfs_span = None
        ovl_span = None
        for idx in range(num_entries):
            base = idx * entry_size
            tguid = raw_entries[base : base + 16]
            fl, ll = struct.unpack_from("<QQ", raw_entries, base + 32)
            if tguid == APPLE_HFSPLUS_TYPE_GUID:
                hfs_span = (fl, ll)
            elif tguid == APPLE_APFS_TYPE_GUID:
                apfs_span = (fl, ll)
            elif tguid == RXNU_OVERLAY_TYPE_GUID:
                ovl_span = (fl, ll)

        if hfs_span is None and apfs_span is None:
            raise RuntimeError("Missing Apple HFS+ or Apple APFS partition")
        if ovl_span is None:
            raise RuntimeError("Missing RXNUOVL1 overlay partition")

        fs_type = "HFS+"
        root_sectors = 0
        hfs_files = 0
        hfs_folders = 0
        apfs_blocks = 0
        apfs_volumes = 0
        if hfs_span is not None:
            root_sectors = hfs_span[1] - hfs_span[0] + 1
            f.seek(hfs_span[0] * SECTOR_SIZE + 1024)
            vh = f.read(512)
            sig, ver = struct.unpack_from(">HH", vh, 0)
            if not ((sig == 0x482B and ver == 4) or (sig == 0x4858 and ver == 5)):
                raise RuntimeError(f"Invalid HFS+ volume header sig=0x{sig:04x} ver={ver}")
            hfs_files, hfs_folders = struct.unpack_from(">II", vh, 32)
        else:
            assert apfs_span is not None
            fs_type = "APFS"
            root_sectors = apfs_span[1] - apfs_span[0] + 1
            f.seek(apfs_span[0] * SECTOR_SIZE)
            nxsb = f.read(4096)
            if len(nxsb) < 4096 or nxsb[32:36] != b"NXSB":
                raise RuntimeError(f"Invalid APFS container superblock magic={nxsb[32:36]!r}")
            blk_sz, blk_cnt = struct.unpack_from("<IQ", nxsb, 36)
            if blk_sz != 4096 or blk_cnt == 0:
                raise RuntimeError(f"Invalid APFS NXSB block_size={blk_sz} block_count={blk_cnt}")
            apfs_blocks = blk_cnt
            max_fs = min(struct.unpack_from("<I", nxsb, 180)[0], 100)
            apfs_volumes = sum(
                1 for x in struct.unpack_from(f"<{max_fs}Q", nxsb, 184) if x != 0
            )

        f.seek(ovl_span[0] * SECTOR_SIZE)
        sb = f.read(SECTOR_SIZE)
        if sb[0:8] != RXNU_OVERLAY_MAGIC:
            raise RuntimeError("Invalid RXNUOVL1 superblock magic")
        ovl_ver, entry_cnt, tbl_lba, tbl_bytes, tbl_hash, ovl_total_sec = struct.unpack_from("<IIIIQQ", sb, 8)
        if ovl_ver != RXNU_OVERLAY_VERSION_V1:
            raise RuntimeError(f"Unsupported RXNUOVL1 version {ovl_ver}")
        f.seek((ovl_span[0] + tbl_lba) * SECTOR_SIZE)
        tbl = f.read(tbl_bytes)
        if fnv1a64(tbl) != tbl_hash:
            raise RuntimeError("RXNUOVL1 entry table FNV-1a64 mismatch")

    return {
        "fs_type": fs_type,
        "total_sectors": total_sectors,
        "root_sectors": root_sectors,
        "hfs_sectors": root_sectors if fs_type == "HFS+" else 0,
        "hfs_files": hfs_files,
        "hfs_folders": hfs_folders,
        "apfs_blocks": apfs_blocks,
        "apfs_volumes": apfs_volumes,
        "ovl_first_lba": ovl_span[0],
        "ovl_sectors": ovl_total_sec,
        "ovl_entries": entry_cnt,
    }


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Cross-platform (Linux & macOS) pure-Python RXNU GPT (APFS/HFS+ + RXNUOVL1) RootFS builder."
    )
    src_grp = ap.add_mutually_exclusive_group(required=True)
    src_grp.add_argument(
        "--base-dmg",
        type=Path,
        help="Path to official Apple BaseSystem_26.7.3_25G342.dmg",
    )
    src_grp.add_argument(
        "--base-img",
        type=Path,
        help="Path to an already-extracted BaseSystem_26.7.3 GPT + APFS .img",
    )
    src_grp.add_argument(
        "--update-in-place",
        type=Path,
        help="Fast in-place update of Partition 2 (RXNUOVL1) on an existing .img (< 0.2s)",
    )
    src_grp.add_argument(
        "--verify-only",
        nargs="?",
        const=True,
        default=None,
        help="Verify GPT CRCs, APFS/HFS+ Partition 1, and RXNUOVL1 Partition 2 on an existing .img (or --output path)",
    )
    ap.add_argument(
        "--output", "-o",
        type=Path,
        default=None,
        help="Output path for rebuilt BaseSystem_26.7.3_rxnu.img (required for --base-dmg / --base-img)",
    )
    ap.add_argument(
        "--rootfs-dir",
        type=Path,
        default=DEFAULT_ROOTFS_DIR,
        help=f"Declarative rootfs directory containing overlay.json (default: {DEFAULT_ROOTFS_DIR})",
    )
    ap.add_argument(
        "--overlay",
        type=Path,
        action="append",
        default=[],
        help="Additional common overlay directory to merge onto '/' (repeatable)",
    )
    vim_grp = ap.add_mutually_exclusive_group()
    vim_grp.add_argument(
        "--with-host-vim",
        action="store_true",
        default=None,
        help="Bundle host /usr/share/vim/vim91 runtime demand-paged (default: auto if present)",
    )
    vim_grp.add_argument(
        "--no-host-vim",
        action="store_true",
        help="Skip host /usr/share/vim/vim91 (use repo minimal vimrc + defaults.vim only)",
    )
    ap.add_argument(
        "--force-size",
        action="store_true",
        help="Allow total image size above RXNU's default 4 GiB SATA window",
    )
    return ap.parse_args()


def format_fs_summary(info: Dict[str, object]) -> str:
    if info["fs_type"] == "APFS":
        return f"APFS={info['apfs_blocks']} blocks/{info['apfs_volumes']} vols"
    return f"HFS+={info['hfs_files']} files/{info['hfs_folders']} folders"


def extract_dmg_to_raw(dmg_path: Path, dst_path: Path) -> None:
    """Extracts either a raw UDRO UDIF DMG (e.g. BaseSystem_26.7.3) or a compressed UDIF DMG."""
    sz = dmg_path.stat().st_size
    with open(dmg_path, "rb") as f:
        head = f.read(1024)
        is_raw_gpt = (
            len(head) >= 1024
            and head[510] == 0x55
            and head[511] == 0xAA
            and head[446 + 4] == 0xEE
            and head[512:520] == b"EFI PART"
        )
        if is_raw_gpt and sz > 1024:
            _, bak_lba = struct.unpack_from("<QQ", head, 512 + 24)
            raw_bytes = min(sz, (bak_lba + 1) * SECTOR_SIZE)
            f.seek(0)
            with open(dst_path, "wb") as out:
                rem = raw_bytes
                while rem > 0:
                    chunk = f.read(min(rem, 8 * 1024 * 1024))
                    if not chunk:
                        break
                    out.write(chunk)
                    rem -= len(chunk)
            return

    try:
        import extract_basesystem_hfs  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            f"Compressed UDIF DMG '{dmg_path}' requires extract_basesystem_hfs.py; "
            "pass a raw GPT/UDRO DMG (BaseSystem_26.7.3) or an extracted --base-img instead."
        ) from exc
    extract_basesystem_hfs.extract_udif_to_sparse_raw(str(dmg_path), str(dst_path))


def main() -> None:
    args = parse_args()

    if args.verify_only is not None:
        verify_target = Path(args.verify_only) if isinstance(args.verify_only, str) else args.output
        if verify_target is None:
            print("Error: --verify-only requires an image path argument or --output <IMG>", file=sys.stderr)
            sys.exit(1)
        info = verify_rxnu_rootfs_image(verify_target)
        total_sectors = int(info["total_sectors"])
        ovl_sectors = int(info["ovl_sectors"])
        print(
            f"[build_rxnu_rootfs_img] VALID '{verify_target}': "
            f"{(total_sectors * SECTOR_SIZE) / (1024 ** 3):.2f} GiB, "
            f"{format_fs_summary(info)}, "
            f"RXNUOVL1={info['ovl_entries']} entries ({(ovl_sectors * SECTOR_SIZE) / (1024 ** 2):.2f} MiB @ LBA {info['ovl_first_lba']})"
        )
        return

    extra_overlays: List[Path] = []
    for ov in args.overlay:
        if not ov.is_dir():
            print(f"Error: overlay directory not found: {ov}", file=sys.stderr)
            sys.exit(1)
        extra_overlays.append(ov.resolve())

    host_vim_dir = Path("/usr/share/vim/vim91")
    if args.no_host_vim:
        use_host_vim = False
    elif args.with_host_vim:
        if not host_vim_dir.is_dir():
            print(f"Error: --with-host-vim requested but {host_vim_dir} does not exist", file=sys.stderr)
            sys.exit(1)
        use_host_vim = True
    else:
        use_host_vim = host_vim_dir.is_dir()

    if args.update_in_place is not None:
        target = args.update_in_place.resolve()
        if not target.is_file():
            raise FileNotFoundError(f"Image not found: {target}")
        ovl_bytes, counts = build_rxnuovl1_partition(
            args.rootfs_dir.resolve(), extra_overlays, use_host_vim, target.name
        )
        inject_rxnuovl1_into_gpt_image(target, ovl_bytes, force_size=args.force_size)
        info = verify_rxnu_rootfs_image(target)
        total_sectors = int(info["total_sectors"])
        ovl_sectors = int(info["ovl_sectors"])
        print(
            f"[build_rxnu_rootfs_img] UPDATED '{target}' in-place: "
            f"{(total_sectors * SECTOR_SIZE) / (1024 ** 3):.2f} GiB, "
            f"RXNUOVL1={info['ovl_entries']} entries ({(ovl_sectors * SECTOR_SIZE) / (1024 ** 2):.2f} MiB @ LBA {info['ovl_first_lba']}, "
            f"eager={counts['eager_files']}, lazy={counts['lazy_files']}, dirs={counts['dirs']}, whiteouts={counts['whiteouts']})"
        )
        return

    if args.output is None:
        print("Error: --output is required with --base-dmg or --base-img", file=sys.stderr)
        sys.exit(1)

    out_path = args.output.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_img = out_path.parent / f".{out_path.name}.tmp.{os.getpid()}"

    try:
        if args.base_dmg is not None:
            if not args.base_dmg.is_file():
                raise FileNotFoundError(f"Base DMG not found: {args.base_dmg}")
            base_label = args.base_dmg.name
            print(f"[build_rxnu_rootfs_img] Extracting '{args.base_dmg}' -> '{tmp_img.name}'...")
            extract_dmg_to_raw(args.base_dmg, tmp_img)
        else:
            if not args.base_img.is_file():
                raise FileNotFoundError(f"Base image not found: {args.base_img}")
            base_label = args.base_img.name
            print(f"[build_rxnu_rootfs_img] Cloning '{args.base_img}' -> '{tmp_img.name}'...")
            clone_or_copy_file(args.base_img, tmp_img)

        ovl_bytes, counts = build_rxnuovl1_partition(
            args.rootfs_dir.resolve(), extra_overlays, use_host_vim, base_label
        )
        inject_rxnuovl1_into_gpt_image(tmp_img, ovl_bytes, force_size=args.force_size)
        info = verify_rxnu_rootfs_image(tmp_img)
        os.replace(tmp_img, out_path)
        total_sectors = int(info["total_sectors"])
        ovl_sectors = int(info["ovl_sectors"])
        print(
            f"[build_rxnu_rootfs_img] READY '{out_path}': "
            f"{(total_sectors * SECTOR_SIZE) / (1024 ** 3):.2f} GiB "
            f"({format_fs_summary(info)}, "
            f"RXNUOVL1={info['ovl_entries']} entries / {(ovl_sectors * SECTOR_SIZE) / (1024 ** 2):.2f} MiB @ LBA {info['ovl_first_lba']}, "
            f"eager={counts['eager_files']}, lazy={counts['lazy_files']}, dirs={counts['dirs']}, whiteouts={counts['whiteouts']})"
        )
        print(f"[build_rxnu_rootfs_img] Verify with: python3 scripts/verify_macos26_gui.py --stages 20 --basesystem {out_path}")
    finally:
        if tmp_img.exists():
            try:
                tmp_img.unlink()
            except OSError:
                pass


if __name__ == "__main__":
    main()
