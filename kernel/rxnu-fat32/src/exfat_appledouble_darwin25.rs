#![forbid(unsafe_code)]

//! Microsoft/UEFI ExFAT On-Disk Boot/UpCase/DirSet Checksums & Darwin 25 (`xnu-12377.121.6`)
//! AppleDouble v2 (`._<filename>`) Resource-Fork / FinderInfo / Extended-Attribute Codec.
//!
//! Pure `#![no_std]` + `alloc` implementation with zero unsafe code and strict bounds/overflow
//! checks across all on-disk parsers and encoders.

use alloc::vec::Vec;

pub use crate::consts::{
    ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_HIDDEN, ATTR_READ_ONLY, ATTR_SYSTEM,
};

// ---------------------------------------------------------------------------
// Microsoft / UEFI ExFAT On-Disk Specification Constants
// ---------------------------------------------------------------------------

/// ExFAT OEM filesystem name at boot sector offset `3..11`.
pub const EXFAT_OEM_NAME: [u8; 8] = *b"EXFAT   ";

/// ExFAT boot sector trailing signature at offset `510..512` (little-endian).
pub const EXFAT_BOOT_SIGNATURE: u16 = 0xAA55;

/// ExFAT FileSystemRevision for version 1.00 (`0x0100`).
pub const EXFAT_VERSION_1_00: u16 = 0x0100;

/// ExFAT minimum valid boot sector size for parsing (`512` bytes).
pub const EXFAT_MIN_BOOT_SECTOR_SIZE: usize = 512;

/// ExFAT directory entry size in bytes.
pub const EXFAT_DIR_ENTRY_SIZE: usize = 32;

/// ExFAT primary directory entry type codes.
pub const EXFAT_ENTRY_BITMAP: u8 = 0x81;
pub const EXFAT_ENTRY_UPCASE: u8 = 0x82;
pub const EXFAT_ENTRY_VOLUME_LABEL: u8 = 0x83;
pub const EXFAT_ENTRY_FILE: u8 = 0x85;

/// ExFAT secondary directory entry type codes.
pub const EXFAT_ENTRY_STREAM_EXT: u8 = 0xC0;
pub const EXFAT_ENTRY_FILE_NAME: u8 = 0xC1;

/// ExFAT Stream Extension `GeneralSecondaryFlags`.
pub const EXFAT_FLAG_ALLOC_POSSIBLE: u8 = 0x01;
pub const EXFAT_FLAG_NO_FAT_CHAIN: u8 = 0x02;

/// Byte offset of `VolumeFlags` (u16 LE) skipped in the boot checksum.
const EXFAT_BOOT_VOL_FLAGS_OFF_0: usize = 106;
const EXFAT_BOOT_VOL_FLAGS_OFF_1: usize = 107;
/// Byte offset of `PercentInUse` (u8) skipped in the boot checksum.
const EXFAT_BOOT_PERCENT_IN_USE_OFF: usize = 112;

// ---------------------------------------------------------------------------
// Darwin `msdosfs` / `exfat` AppleDouble v2 (`._`) Specification Constants
// ---------------------------------------------------------------------------

/// AppleDouble magic number (big-endian).
pub const APPLEDOUBLE_MAGIC: u32 = 0x0005_1607;

/// AppleDouble version 2 (big-endian).
pub const APPLEDOUBLE_VERSION_2: u32 = 0x0002_0000;

/// macOS/Darwin filler string in the 16-byte AppleDouble header filler field.
pub const APPLEDOUBLE_FILLER_MACOSX: [u8; 16] = *b"Mac OS X        ";

/// Fixed size of the AppleDouble v2 header (`magic:4 + version:4 + filler:16 + count:2`).
pub const APPLEDOUBLE_HEADER_SIZE: usize = 26;

/// Fixed size of each AppleDouble entry descriptor (`entry_id:4 + offset:4 + length:4`).
pub const APPLEDOUBLE_DESC_SIZE: usize = 12;

/// AppleDouble entry IDs (RFC 1740 / Darwin `appledouble.h`).
pub const AD_ID_DATA_FORK: u32 = 1;
pub const AD_ID_RESOURCE_FORK: u32 = 2;
pub const AD_ID_REAL_NAME: u32 = 3;
pub const AD_ID_COMMENT: u32 = 4;
pub const AD_ID_FINDER_INFO: u32 = 9;
pub const AD_ID_MAC_FILE_INFO: u32 = 10;

/// Darwin Extended Attribute header magic (`"ATTR"` big-endian) stored inside `AD_ID_FINDER_INFO`.
pub const ATTR_HDR_MAGIC: u32 = 0x4154_5452;

// ---------------------------------------------------------------------------
// ExFAT Boot Sector Parser & Checksums
// ---------------------------------------------------------------------------

/// Validated metadata parsed from a Microsoft/UEFI ExFAT Main Boot Sector (sector 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExfatBootSectorInfo {
    pub partition_offset: u64,
    pub volume_length: u64,
    pub fat_offset: u32,
    pub fat_length: u32,
    pub cluster_heap_offset: u32,
    pub cluster_count: u32,
    pub first_cluster_of_root_dir: u32,
    pub volume_serial_number: u32,
    pub fs_revision: u16,
    pub volume_flags: u16,
    pub bytes_per_sector_shift: u8,
    pub sectors_per_cluster_shift: u8,
    pub number_of_fats: u8,
    pub drive_select: u8,
    pub percent_in_use: u8,
}

impl ExfatBootSectorInfo {
    /// Sector size in bytes (`1 << bytes_per_sector_shift`).
    #[inline]
    pub const fn bytes_per_sector(&self) -> u32 {
        1u32 << (self.bytes_per_sector_shift as u32)
    }

    /// Sectors per cluster (`1 << sectors_per_cluster_shift`).
    #[inline]
    pub const fn sectors_per_cluster(&self) -> u32 {
        1u32 << (self.sectors_per_cluster_shift as u32)
    }

    /// Cluster size in bytes (`1 << (bps_shift + spc_shift)`).
    #[inline]
    pub const fn bytes_per_cluster(&self) -> u32 {
        1u32 << ((self.bytes_per_sector_shift as u32) + (self.sectors_per_cluster_shift as u32))
    }
}

#[inline]
fn read_le_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
fn read_be_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_be_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Parses and validates an ExFAT Main Boot Sector from `sector512` (at least 512 bytes).
///
/// Validates:
/// - OEM name `"EXFAT   "` at `[3..11]`
/// - Zeroed 53-byte `MustBeZero` region at `[11..64]`
/// - Trailing boot signature `0xAA55` at `[510..512]`
/// - `bytes_per_sector_shift` in `9..=12` (512..=4096 bytes/sector)
/// - `sectors_per_cluster_shift` in `0..=(25 - bps_shift)` (at most 32 MiB/cluster)
/// - `number_of_fats` in `{1, 2}`
/// - Consistent non-overlapping `fat_offset`, `fat_length`, `cluster_heap_offset`, `cluster_count`,
///   and `first_cluster_of_root_dir`.
pub fn parse_exfat_boot_sector(sector512: &[u8]) -> Option<ExfatBootSectorInfo> {
    if sector512.len() < EXFAT_MIN_BOOT_SECTOR_SIZE {
        return None;
    }
    if sector512[3..11] != EXFAT_OEM_NAME {
        return None;
    }
    if !sector512[11..64].iter().all(|&b| b == 0) {
        return None;
    }
    if read_le_u16(sector512, 510) != EXFAT_BOOT_SIGNATURE {
        return None;
    }

    let bps_shift = sector512[108];
    if !(9..=12).contains(&bps_shift) {
        return None;
    }
    let spc_shift = sector512[109];
    if spc_shift > 25u8 - bps_shift {
        return None;
    }
    let number_of_fats = sector512[110];
    if number_of_fats != 1 && number_of_fats != 2 {
        return None;
    }

    let partition_offset = read_le_u64(sector512, 64);
    let volume_length = read_le_u64(sector512, 72);
    let fat_offset = read_le_u32(sector512, 80);
    let fat_length = read_le_u32(sector512, 84);
    let cluster_heap_offset = read_le_u32(sector512, 88);
    let cluster_count = read_le_u32(sector512, 92);
    let first_cluster_of_root_dir = read_le_u32(sector512, 96);
    let volume_serial_number = read_le_u32(sector512, 100);
    let fs_revision = read_le_u16(sector512, 104);
    let volume_flags = read_le_u16(sector512, 106);
    let drive_select = sector512[111];
    let percent_in_use = sector512[112];

    if fat_offset < 24 || fat_length == 0 || cluster_count == 0 {
        return None;
    }
    let total_fat_sectors = fat_length.checked_mul(number_of_fats as u32)?;
    let min_heap_offset = fat_offset.checked_add(total_fat_sectors)?;
    if cluster_heap_offset < min_heap_offset {
        return None;
    }
    let max_valid_cluster = cluster_count.checked_add(1)?;
    if first_cluster_of_root_dir < 2 || first_cluster_of_root_dir > max_valid_cluster {
        return None;
    }

    Some(ExfatBootSectorInfo {
        partition_offset,
        volume_length,
        fat_offset,
        fat_length,
        cluster_heap_offset,
        cluster_count,
        first_cluster_of_root_dir,
        volume_serial_number,
        fs_revision,
        volume_flags,
        bytes_per_sector_shift: bps_shift,
        sectors_per_cluster_shift: spc_shift,
        number_of_fats,
        drive_select,
        percent_in_use,
    })
}

/// Computes the exact Microsoft/UEFI ExFAT 32-bit Boot Checksum over sectors `0..=10`.
///
/// Skips byte offsets `106`, `107` (`VolumeFlags`) and `112` (`PercentInUse`).
/// Returns `None` if `bytes_per_sector` is not a valid ExFAT power-of-two (`512..=4096`)
/// or `sectors_0_to_10` is shorter than `11 * bytes_per_sector`.
pub fn compute_exfat_boot_checksum(
    sectors_0_to_10: &[u8],
    bytes_per_sector: usize,
) -> Option<u32> {
    if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    let num_bytes = bytes_per_sector.checked_mul(11)?;
    if sectors_0_to_10.len() < num_bytes {
        return None;
    }
    let mut checksum = 0u32;
    for (index, &byte) in sectors_0_to_10[..num_bytes].iter().enumerate() {
        if index == EXFAT_BOOT_VOL_FLAGS_OFF_0
            || index == EXFAT_BOOT_VOL_FLAGS_OFF_1
            || index == EXFAT_BOOT_PERCENT_IN_USE_OFF
        {
            continue;
        }
        checksum = checksum.rotate_right(1).wrapping_add(byte as u32);
    }
    Some(checksum)
}

/// Computes the exact ExFAT 32-bit Up-Case Table checksum over `data`.
pub fn compute_exfat_upcase_checksum(data: &[u8]) -> u32 {
    let mut checksum = 0u32;
    for &byte in data {
        checksum = checksum.rotate_right(1).wrapping_add(byte as u32);
    }
    checksum
}

/// Computes the exact ExFAT 16-bit Directory Entry Set checksum over concatenated 32-byte entries.
///
/// Skips byte offsets `2` and `3` (`SetChecksum` field inside entry 0).
/// Returns `None` if `entries_32b_concat` is empty or not a multiple of 32 bytes.
pub fn compute_exfat_dirset_checksum(entries_32b_concat: &[u8]) -> Option<u16> {
    if entries_32b_concat.is_empty() || entries_32b_concat.len() % EXFAT_DIR_ENTRY_SIZE != 0 {
        return None;
    }
    let mut checksum = 0u16;
    for (index, &byte) in entries_32b_concat.iter().enumerate() {
        if index == 2 || index == 3 {
            continue;
        }
        checksum = checksum.rotate_right(1).wrapping_add(byte as u16);
    }
    Some(checksum)
}

/// Computes the exact ExFAT 16-bit Name Hash over an already up-cased UTF-16 code unit sequence.
///
/// Per Microsoft ExFAT specification §7.6.4, hashes the little-endian byte representation of each
/// UTF-16 code unit using 16-bit rotate-right-by-1 and wrapping addition.
pub fn compute_exfat_name_hash_utf16le(upper_utf16: &[u16]) -> u16 {
    let mut hash = 0u16;
    for &unit in upper_utf16 {
        let [lo, hi] = unit.to_le_bytes();
        hash = hash.rotate_right(1).wrapping_add(lo as u16);
        hash = hash.rotate_right(1).wrapping_add(hi as u16);
    }
    hash
}

// ---------------------------------------------------------------------------
// Darwin AppleDouble v2 (`._<filename>`) Codec
// ---------------------------------------------------------------------------

/// A single 12-byte big-endian AppleDouble entry descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleDoubleEntryDesc {
    pub entry_id: u32,
    pub offset: u32,
    pub length: u32,
}

/// Parsed AppleDouble v2 header and validated entry descriptor table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleDoubleHeader {
    pub magic: u32,
    pub version: u32,
    pub filler: [u8; 16],
    pub entries: Vec<AppleDoubleEntryDesc>,
}

/// Parses and validates a big-endian AppleDouble v2 (`._`) buffer.
///
/// Rejects buffers that:
/// - Are shorter than the 26-byte header or truncated descriptor table
/// - Have invalid magic (`!= 0x0005_1607`) or version (`!= 0x0002_0000`)
/// - Contain entry descriptors that overflow `usize`, point before the end of the header/table,
///   extend beyond `buf.len()`, or overlap another non-empty entry.
pub fn parse_appledouble_v2(buf: &[u8]) -> Option<AppleDoubleHeader> {
    if buf.len() < APPLEDOUBLE_HEADER_SIZE {
        return None;
    }
    let magic = read_be_u32(buf, 0);
    let version = read_be_u32(buf, 4);
    if magic != APPLEDOUBLE_MAGIC || version != APPLEDOUBLE_VERSION_2 {
        return None;
    }

    let mut filler = [0u8; 16];
    filler.copy_from_slice(&buf[8..24]);

    let entry_count = read_be_u16(buf, 24) as usize;
    let table_bytes = entry_count.checked_mul(APPLEDOUBLE_DESC_SIZE)?;
    let table_end = APPLEDOUBLE_HEADER_SIZE.checked_add(table_bytes)?;
    if table_end > buf.len() {
        return None;
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(entry_count);

    for i in 0..entry_count {
        let base = APPLEDOUBLE_HEADER_SIZE + i * APPLEDOUBLE_DESC_SIZE;
        let desc = AppleDoubleEntryDesc {
            entry_id: read_be_u32(buf, base),
            offset: read_be_u32(buf, base + 4),
            length: read_be_u32(buf, base + 8),
        };
        if desc.length > 0 {
            let start = usize::try_from(desc.offset).ok()?;
            let len = usize::try_from(desc.length).ok()?;
            let end = start.checked_add(len)?;
            if start < table_end || end > buf.len() {
                return None;
            }
            ranges.push((start, end));
        }
        entries.push(desc);
    }

    ranges.sort_unstable_by_key(|&(start, end)| (start, end));
    for pair in ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return None;
        }
    }

    Some(AppleDoubleHeader {
        magic,
        version,
        filler,
        entries,
    })
}

/// Safely extracts the payload slice for `entry_id` from a previously validated buffer/header.
pub fn extract_appledouble_entry<'a>(
    buf: &'a [u8],
    header: &AppleDoubleHeader,
    entry_id: u32,
) -> Option<&'a [u8]> {
    let desc = header.entries.iter().find(|d| d.entry_id == entry_id)?;
    let start = usize::try_from(desc.offset).ok()?;
    let len = usize::try_from(desc.length).ok()?;
    let end = start.checked_add(len)?;
    buf.get(start..end)
}

/// Encodes a Darwin-compatible AppleDouble v2 (`._`) file containing `AD_ID_FINDER_INFO` (32 bytes)
/// and `AD_ID_RESOURCE_FORK` (`resource_fork`).
pub fn encode_appledouble_v2_finder_rsrc(
    finder_info: &[u8; 32],
    resource_fork: &[u8],
) -> Vec<u8> {
    let entry_count: u16 = 2;
    let table_end = APPLEDOUBLE_HEADER_SIZE + (entry_count as usize) * APPLEDOUBLE_DESC_SIZE;
    let finder_off = table_end as u32;
    let finder_len = finder_info.len() as u32;
    let rsrc_off = finder_off + finder_len;
    let rsrc_len = resource_fork.len() as u32;

    let total_len = table_end + finder_info.len() + resource_fork.len();
    let mut out = Vec::with_capacity(total_len);

    // Header (26 bytes)
    out.extend_from_slice(&APPLEDOUBLE_MAGIC.to_be_bytes());
    out.extend_from_slice(&APPLEDOUBLE_VERSION_2.to_be_bytes());
    out.extend_from_slice(&APPLEDOUBLE_FILLER_MACOSX);
    out.extend_from_slice(&entry_count.to_be_bytes());

    // Descriptor 0: FinderInfo (12 bytes)
    out.extend_from_slice(&AD_ID_FINDER_INFO.to_be_bytes());
    out.extend_from_slice(&finder_off.to_be_bytes());
    out.extend_from_slice(&finder_len.to_be_bytes());

    // Descriptor 1: Resource Fork (12 bytes)
    out.extend_from_slice(&AD_ID_RESOURCE_FORK.to_be_bytes());
    out.extend_from_slice(&rsrc_off.to_be_bytes());
    out.extend_from_slice(&rsrc_len.to_be_bytes());

    // Payloads
    out.extend_from_slice(finder_info);
    out.extend_from_slice(resource_fork);

    out
}
