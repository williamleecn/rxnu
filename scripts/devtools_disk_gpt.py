#!/usr/bin/env python3
"""GPT Protective MBR & Header Writer for `build_macos_devtools_disk.py` (`Phase LXV` / `M325`)."""

from __future__ import annotations
import sys
sys.dont_write_bytecode = True
import struct, uuid, zlib
from pathlib import Path

SECTOR_SIZE = 512
GPT_BASIC_DATA_GUID = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
MSFT_BASIC_DATA_PART_TYPE_GUID = GPT_BASIC_DATA_GUID
DISK_GUID_RXNUDEV1 = bytes([0x52, 0x58, 0x4E, 0x55, 0x44, 0x45, 0x56, 0x31, 0x86, 0x64, 0x00, 0x15, 0x02, 0x24, 0xC1, 0x01])
PART_GUID_RXNUDEV1 = bytes([0x52, 0x58, 0x4E, 0x55, 0x55, 0x53, 0x52, 0x4C, 0x4F, 0x43, 0x41, 0x4C, 0x00, 0x00, 0x00, 0x01])

def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def write_gpt_headers_around_partition(
    img_path: Path,
    total_sectors: int,
    part_first_lba: int,
    part_last_lba: int,
    part_name: str,
) -> None:
    """Writes Protective MBR, Primary GPT (LBA 1..33), and Backup GPT around Partition 1."""
    entries = bytearray(128 * 128)
    name_utf16 = part_name.encode("utf-16le")[:72]
    name_padded = name_utf16 + b"\x00" * (72 - len(name_utf16))
    struct.pack_into(
        "<16s16sQQQ72s",
        entries,
        0,
        MSFT_BASIC_DATA_PART_TYPE_GUID,
        PART_GUID_RXNUDEV1,
        part_first_lba,
        part_last_lba,
        0,
        name_padded,
    )
    entries_crc = crc32_ieee(entries)

    first_usable_lba = 34
    last_usable_lba = total_sectors - 34
    backup_entries_lba = total_sectors - 33
    backup_hdr_lba = total_sectors - 1

    def build_gpt_hdr(my_lba: int, alt_lba: int, part_arr_lba: int) -> bytes:
        hdr = bytearray(SECTOR_SIZE)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            hdr,
            0,
            b"EFI PART",
            0x00010000,
            92,
            0,
            0,
            my_lba,
            alt_lba,
            first_usable_lba,
            last_usable_lba,
            DISK_GUID_RXNUDEV1,
            part_arr_lba,
            128,
            128,
            entries_crc,
        )
        hdr_crc = crc32_ieee(hdr[:92])
        struct.pack_into("<I", hdr, 16, hdr_crc)
        return bytes(hdr)

    pmbr = bytearray(SECTOR_SIZE)
    pmbr_secs = min(0xFFFFFFFF, total_sectors - 1)
    struct.pack_into("<BBBBBBBBII", pmbr, 446, 0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF, 1, pmbr_secs)
    struct.pack_into("<H", pmbr, 510, 0xAA55)

    with open(img_path, "r+b") as f:
        f.seek(0)
        f.write(pmbr)
        f.seek(1 * SECTOR_SIZE)
        f.write(build_gpt_hdr(1, backup_hdr_lba, 2))
        f.seek(2 * SECTOR_SIZE)
        f.write(entries)
        f.seek(backup_entries_lba * SECTOR_SIZE)
        f.write(entries)
        f.seek(backup_hdr_lba * SECTOR_SIZE)
        f.write(build_gpt_hdr(backup_hdr_lba, 1, backup_entries_lba))


__all__ = ["GPT_BASIC_DATA_GUID", "SECTOR_SIZE", "crc32_ieee", "write_gpt_headers_around_partition"]
