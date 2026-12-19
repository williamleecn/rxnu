#!/usr/bin/env python3
"""GPT Partition 2 (`RXNUOVL1`) Injector, Verifier & UDIF/Raw DMG Extractor for `build_rxnu_rootfs_img.py`."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
from pathlib import Path
import struct
from typing import Dict, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from rxnu_rootfs_overlay import (  # noqa: E402
    APPLE_APFS_TYPE_GUID,
    APPLE_HFSPLUS_TYPE_GUID,
    RXNU_MAX_SATA_SECTORS,
    RXNU_OVERLAY_MAGIC,
    RXNU_OVERLAY_TYPE_GUID,
    RXNU_OVERLAY_UNIQUE_GUID,
    RXNU_OVERLAY_VERSION_V1,
    SECTOR_SIZE,
    align_up,
    crc32_ieee,
    fnv1a64,
)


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
        struct.pack_into("<I", pri_hdr, 16, crc32_ieee(bytes(pri_hdr[:hdr_size])))

        f.seek(SECTOR_SIZE)
        f.write(pri_hdr)
        f.seek(entries_lba * SECTOR_SIZE)
        f.write(raw_entries)

        bak_hdr = bytearray(pri_hdr)
        struct.pack_into("<QQ", bak_hdr, 24, backup_hdr_lba, 1)
        struct.pack_into("<Q", bak_hdr, 72, backup_entries_lba)
        struct.pack_into("<I", bak_hdr, 16, 0)
        struct.pack_into("<I", bak_hdr, 16, crc32_ieee(bytes(bak_hdr[:hdr_size])))

        f.seek(backup_entries_lba * SECTOR_SIZE)
        f.write(raw_entries)
        f.seek(backup_hdr_lba * SECTOR_SIZE)
        f.write(bak_hdr)
        f.flush()
        os.fsync(f.fileno())

    return total_sectors, ovl_first_lba, ovl_sectors


def verify_rxnu_rootfs_image(img_path: Path) -> Dict[str, object]:
    """Validates Protective MBR, Primary & Backup GPT CRCs, APFS/HFS+ Partition 1, and RXNUOVL1 Partition 2."""
    total_sectors = img_path.stat().st_size // SECTOR_SIZE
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

        hfs_span = apfs_span = ovl_span = None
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

        fs_type, root_sectors = "HFS+", 0
        hfs_files = hfs_folders = apfs_blocks = apfs_volumes = 0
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
            fs_type, root_sectors = "APFS", apfs_span[1] - apfs_span[0] + 1
            f.seek(apfs_span[0] * SECTOR_SIZE)
            nxsb = f.read(4096)
            if len(nxsb) < 4096 or nxsb[32:36] != b"NXSB":
                raise RuntimeError(f"Invalid APFS container superblock magic={nxsb[32:36]!r}")
            blk_sz, blk_cnt = struct.unpack_from("<IQ", nxsb, 36)
            if blk_sz != 4096 or blk_cnt == 0:
                raise RuntimeError(f"Invalid APFS NXSB block_size={blk_sz} block_count={blk_cnt}")
            apfs_blocks = blk_cnt
            max_fs = min(struct.unpack_from("<I", nxsb, 180)[0], 100)
            apfs_volumes = sum(1 for x in struct.unpack_from(f"<{max_fs}Q", nxsb, 184) if x != 0)

        f.seek(ovl_span[0] * SECTOR_SIZE)
        sb = f.read(SECTOR_SIZE)
        if sb[0:8] != RXNU_OVERLAY_MAGIC:
            raise RuntimeError("Invalid RXNUOVL1 superblock magic")
        ovl_ver, entry_cnt, tbl_lba, tbl_bytes, tbl_hash, ovl_total_sec = struct.unpack_from("<IIIIQQ", sb, 8)
        if ovl_ver != RXNU_OVERLAY_VERSION_V1:
            raise RuntimeError(f"Unsupported RXNUOVL1 version {ovl_ver}")
        f.seek((ovl_span[0] + tbl_lba) * SECTOR_SIZE)
        if fnv1a64(f.read(tbl_bytes)) != tbl_hash:
            raise RuntimeError("RXNUOVL1 entry table FNV-1a64 mismatch")

    return {
        "fs_type": fs_type, "total_sectors": total_sectors, "root_sectors": root_sectors,
        "hfs_sectors": root_sectors if fs_type == "HFS+" else 0, "hfs_files": hfs_files,
        "hfs_folders": hfs_folders, "apfs_blocks": apfs_blocks, "apfs_volumes": apfs_volumes,
        "ovl_first_lba": ovl_span[0], "ovl_sectors": ovl_total_sec, "ovl_entries": entry_cnt,
    }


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
            len(head) >= 1024 and head[510] == 0x55 and head[511] == 0xAA
            and head[446 + 4] == 0xEE and head[512:520] == b"EFI PART"
        )
        if is_raw_gpt and sz > 1024:
            _, bak_lba = struct.unpack_from("<QQ", head, 512 + 24)
            rem = min(sz, (bak_lba + 1) * SECTOR_SIZE)
            f.seek(0)
            with open(dst_path, "wb") as out:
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


__all__ = [
    "extract_dmg_to_raw",
    "format_fs_summary",
    "inject_rxnuovl1_into_gpt_image",
    "verify_rxnu_rootfs_image",
]
