#![forbid(unsafe_code)]

//! Classic Apple Partition Map (`APM` `0x504D` / legacy `0x5453`) and Driver
//! Descriptor Map (`DDM` `0x4552`) wire format parser, builder, and block
//! device scanner for legacy/hybrid `.dmg` disk images (`bsd/dev/ppc/drvApple_partition_scheme`).
//!
//! All multi-byte integer fields in both `DDM` (Block 0) and `dpme` partition
//! map entries (Blocks `1..=pmMapBlkCnt`) are stored in **big-endian** byte order.

use alloc::vec::Vec;
use crate::{BlockDevice, StorageError, SECTOR_SIZE};

/// Block 0 Driver Descriptor Map (`DDM`) signature: `"ER"` (`0x4552`, big-endian).
pub const APM_DDM_SIGNATURE_BE: u16 = 0x4552;
/// Partition Map Entry (`dpme`) canonical signature: `"PM"` (`0x504D`, big-endian).
pub const APM_PART_SIGNATURE_BE: u16 = 0x504D;
/// Partition Map Entry (`dpme`) legacy signature: `"TS"` (`0x5453`, big-endian).
pub const APM_PART_OLD_SIG_BE: u16 = 0x5453;

/// `pmPartStatus` bit: entry is valid.
pub const PM_STAT_VALID: u32 = 0x01;
/// `pmPartStatus` bit: partition is allocated.
pub const PM_STAT_ALLOCATED: u32 = 0x02;
/// `pmPartStatus` bit: partition is currently in use.
pub const PM_STAT_IN_USE: u32 = 0x04;
/// `pmPartStatus` bit: partition contains boot information.
pub const PM_STAT_BOOTABLE: u32 = 0x08;
/// `pmPartStatus` bit: partition is readable.
pub const PM_STAT_READABLE: u32 = 0x10;
/// `pmPartStatus` bit: partition is writable.
pub const PM_STAT_WRITABLE: u32 = 0x20;

/// Canonical `pmParType` ASCII identifiers for Apple Partition Map entries.
pub const APM_TYPE_PARTITION_MAP: &str = "Apple_partition_map";
pub const APM_TYPE_HFS: &str = "Apple_HFS";
pub const APM_TYPE_HFSX: &str = "Apple_HFSX";
pub const APM_TYPE_APFS: &str = "Apple_APFS";
pub const APM_TYPE_FREE: &str = "Apple_Free";
pub const APM_TYPE_BOOT: &str = "Apple_Boot";
pub const APM_TYPE_DRIVER_ATA: &str = "Apple_Driver_ATA";

/// Minimum byte length required to decode the core `DDM` header fields.
const DDM_MIN_LEN: usize = 18;
/// Minimum byte length required to decode the core `dpme` fields through `pmPartStatus`.
const DPME_MIN_LEN: usize = 92;
/// Defensive upper bound on partition map entries read from untrusted media.
pub const APM_MAX_MAP_ENTRIES: u32 = 1024;

/// Parsed Block 0 Driver Descriptor Map (`Block0` / `DDM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApmDriverDescMap {
    /// Device signature (`sbSig`), expected to equal [`APM_DDM_SIGNATURE_BE`].
    pub signature: u16,
    /// Logical block size in bytes (`sbBlkSize`), commonly `512` or `2048`.
    pub blk_size: u16,
    /// Total number of blocks on the device (`sbBlkCount`).
    pub blk_count: u32,
    /// Device type (`sbDevType`).
    pub dev_type: u16,
    /// Device ID (`sbDevId`).
    pub dev_id: u16,
    /// Number of driver descriptor records following the header (`sbDrvrCount`).
    pub driver_count: u16,
}

/// Parsed 512-byte Apple Partition Map Entry (`dpme`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApmPartitionEntry {
    /// Partition signature (`pmSig`): [`APM_PART_SIGNATURE_BE`] or [`APM_PART_OLD_SIG_BE`].
    pub signature: u16,
    /// Total number of blocks in the partition map (`pmMapBlkCnt`).
    pub map_blk_cnt: u32,
    /// First physical block of the partition (`pmPyPartStart`).
    pub py_part_start: u32,
    /// Total number of blocks in the partition (`pmPartBlkCnt`).
    pub part_blk_cnt: u32,
    /// NUL-terminated ASCII partition name (`pmPartName`).
    pub part_name: [u8; 32],
    /// NUL-terminated ASCII partition type (`pmParType`).
    pub part_type: [u8; 32],
    /// First logical block of the data area within the partition (`pmLgDataStart`).
    pub lg_data_start: u32,
    /// Number of blocks in the data area (`pmDataCnt`).
    pub data_cnt: u32,
    /// Status bitmask (`pmPartStatus`, see `PM_STAT_*`).
    pub part_status: u32,
}

impl ApmPartitionEntry {
    /// Returns the partition name as a UTF-8 slice up to the first NUL byte.
    pub fn part_name_str(&self) -> &str {
        c_ascii_slice(&self.part_name)
    }

    /// Returns the partition type as a UTF-8 slice up to the first NUL byte.
    pub fn part_type_str(&self) -> &str {
        c_ascii_slice(&self.part_type)
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        (self.part_status & PM_STAT_VALID) != 0
    }

    #[inline]
    pub const fn is_allocated(&self) -> bool {
        (self.part_status & PM_STAT_ALLOCATED) != 0
    }

    #[inline]
    pub const fn is_in_use(&self) -> bool {
        (self.part_status & PM_STAT_IN_USE) != 0
    }

    #[inline]
    pub const fn is_bootable(&self) -> bool {
        (self.part_status & PM_STAT_BOOTABLE) != 0
    }

    #[inline]
    pub const fn is_readable(&self) -> bool {
        (self.part_status & PM_STAT_READABLE) != 0
    }

    #[inline]
    pub const fn is_writable(&self) -> bool {
        (self.part_status & PM_STAT_WRITABLE) != 0
    }
}

/// Decodes a NUL-terminated 32-byte ASCII field.
fn c_ascii_slice(buf: &[u8; 32]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

/// Copies an ASCII string into a zero-padded 32-byte fixed buffer.
pub fn encode_fixed_32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    let n = bytes.len().min(32);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

#[inline]
fn read_be_u16(bytes: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([bytes[off], bytes[off + 1]])
}

#[inline]
fn read_be_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

/// Parses a Block 0 Driver Descriptor Map (`DDM`) from a raw big-endian slice.
///
/// Returns `None` if `block0` is shorter than 18 bytes, lacks the `"ER"` (`0x4552`)
/// signature, or specifies an invalid block size (`< 512` or non-power-of-two).
pub fn parse_apm_ddm(block0: &[u8]) -> Option<ApmDriverDescMap> {
    if block0.len() < DDM_MIN_LEN {
        return None;
    }
    let signature = read_be_u16(block0, 0);
    if signature != APM_DDM_SIGNATURE_BE {
        return None;
    }
    let blk_size = read_be_u16(block0, 2);
    if blk_size < 512 || !blk_size.is_power_of_two() {
        return None;
    }
    Some(ApmDriverDescMap {
        signature,
        blk_size,
        blk_count: read_be_u32(block0, 4),
        dev_type: read_be_u16(block0, 8),
        dev_id: read_be_u16(block0, 10),
        driver_count: read_be_u16(block0, 16),
    })
}

/// Encodes an [`ApmDriverDescMap`] into a 512-byte big-endian Block 0 sector.
pub fn encode_apm_ddm_512(ddm: &ApmDriverDescMap) -> [u8; SECTOR_SIZE] {
    let mut out = [0u8; SECTOR_SIZE];
    out[0..2].copy_from_slice(&ddm.signature.to_be_bytes());
    out[2..4].copy_from_slice(&ddm.blk_size.to_be_bytes());
    out[4..8].copy_from_slice(&ddm.blk_count.to_be_bytes());
    out[8..10].copy_from_slice(&ddm.dev_type.to_be_bytes());
    out[10..12].copy_from_slice(&ddm.dev_id.to_be_bytes());
    out[16..18].copy_from_slice(&ddm.driver_count.to_be_bytes());
    out
}

/// Parses a single Apple Partition Map Entry (`dpme`) from a big-endian block slice.
///
/// Accepts both [`APM_PART_SIGNATURE_BE`] (`"PM"`) and legacy [`APM_PART_OLD_SIG_BE`] (`"TS"`).
pub fn parse_apm_entry(block: &[u8]) -> Option<ApmPartitionEntry> {
    if block.len() < DPME_MIN_LEN {
        return None;
    }
    let signature = read_be_u16(block, 0);
    if signature != APM_PART_SIGNATURE_BE && signature != APM_PART_OLD_SIG_BE {
        return None;
    }
    let mut part_name = [0u8; 32];
    part_name.copy_from_slice(&block[16..48]);
    let mut part_type = [0u8; 32];
    part_type.copy_from_slice(&block[48..80]);

    Some(ApmPartitionEntry {
        signature,
        map_blk_cnt: read_be_u32(block, 4),
        py_part_start: read_be_u32(block, 8),
        part_blk_cnt: read_be_u32(block, 12),
        part_name,
        part_type,
        lg_data_start: read_be_u32(block, 80),
        data_cnt: read_be_u32(block, 84),
        part_status: read_be_u32(block, 88),
    })
}

/// Encodes an [`ApmPartitionEntry`] into a 512-byte big-endian `dpme` sector.
pub fn encode_apm_entry_512(entry: &ApmPartitionEntry) -> [u8; SECTOR_SIZE] {
    let mut out = [0u8; SECTOR_SIZE];
    out[0..2].copy_from_slice(&entry.signature.to_be_bytes());
    out[4..8].copy_from_slice(&entry.map_blk_cnt.to_be_bytes());
    out[8..12].copy_from_slice(&entry.py_part_start.to_be_bytes());
    out[12..16].copy_from_slice(&entry.part_blk_cnt.to_be_bytes());
    out[16..48].copy_from_slice(&entry.part_name);
    out[48..80].copy_from_slice(&entry.part_type);
    out[80..84].copy_from_slice(&entry.lg_data_start.to_be_bytes());
    out[84..88].copy_from_slice(&entry.data_cnt.to_be_bytes());
    out[88..92].copy_from_slice(&entry.part_status.to_be_bytes());
    out
}

/// Scans a 512-byte sector-addressable [`BlockDevice`] for a valid DDM and APM entries.
///
/// Validates Block 0 (`DDM` `"ER"`), reads Block 1 to determine `pmMapBlkCnt`, enforces
/// bounds against [`APM_MAX_MAP_ENTRIES`] and `dev.total_sectors()`, and returns all
/// parsed [`ApmPartitionEntry`] records in map order.
pub fn scan_apm_partitions_from_device(
    dev: &dyn BlockDevice,
) -> Result<Vec<ApmPartitionEntry>, StorageError> {
    let total = dev.total_sectors();
    if total < 2 {
        return Err(StorageError::OutOfBounds);
    }

    let mut blk = [0u8; SECTOR_SIZE];
    dev.read_sectors(0, &mut blk)?;
    let _ddm = parse_apm_ddm(&blk).ok_or(StorageError::UnsupportedFormat)?;

    dev.read_sectors(1, &mut blk)?;
    let first = parse_apm_entry(&blk).ok_or(StorageError::UnsupportedFormat)?;

    let count = first.map_blk_cnt;
    if count == 0 || count > APM_MAX_MAP_ENTRIES {
        return Err(StorageError::InvalidArgument);
    }
    let last_lba_exclusive = 1u64
        .checked_add(count as u64)
        .ok_or(StorageError::OutOfBounds)?;
    if last_lba_exclusive > total {
        return Err(StorageError::OutOfBounds);
    }

    let mut entries = Vec::with_capacity(count as usize);
    entries.push(first);

    for lba in 2..last_lba_exclusive {
        dev.read_sectors(lba, &mut blk)?;
        let entry = parse_apm_entry(&blk).ok_or(StorageError::UnsupportedFormat)?;
        entries.push(entry);
    }

    Ok(entries)
}
