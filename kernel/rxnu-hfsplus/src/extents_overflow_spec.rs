#![forbid(unsafe_code)]

//! Apple TN1150 HFS+ `ExtentsOverflowFile` (`kHFSExtentsFileID = 3`)
//! 12-byte big-endian `HFSPlusExtentKeyWire`, 64-byte `HFSPlusExtentRecordWire`,
//! canonical `(fileID, forkType, startBlock)` key ordering, and logical-to-physical
//! block resolution across inline and overflow extent records.

use core::cmp::Ordering;

pub use crate::consts::{HFS_EXTENTS_FILE_ID, HFS_EXTENT_DATA_FORK, HFS_EXTENT_RESOURCE_FORK};

/// Reserved CNID for the HFS+ `ExtentsOverflowFile` (`kHFSExtentsFileID = 3`).
pub const K_HFS_EXTENTS_FILE_ID: u32 = HFS_EXTENTS_FILE_ID;

/// Required `keyLength` field value for `HFSPlusExtentKey` (`10` bytes after `keyLength`).
pub const HFS_PLUS_EXTENT_KEY_LENGTH: u16 = 10;

/// Serialized size of `HFSPlusExtentKeyWire` including leading 2-byte `keyLength` (`12` bytes BE).
pub const HFS_PLUS_EXTENT_KEY_WIRE_SIZE: usize = 12;

/// Number of `HFSPlusExtentDescriptor` entries in an `HFSPlusExtentRecord` (`8`).
pub const HFS_PLUS_EXTENT_DESCRIPTORS: usize = 8;

/// Serialized size of `HFSPlusExtentDescriptor` (`startBlock: u32, blockCount: u32` = `8` bytes BE).
pub const HFS_PLUS_EXTENT_DESC_WIRE_SIZE: usize = 8;

/// Serialized size of `HFSPlusExtentRecordWire` (`8 * 8` = `64` bytes BE).
pub const HFS_PLUS_EXTENT_RECORD_WIRE_SIZE: usize =
    HFS_PLUS_EXTENT_DESCRIPTORS * HFS_PLUS_EXTENT_DESC_WIRE_SIZE;

/// Errors returned by HFS+ `ExtentsOverflowFile` wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentsOverflowSpecError {
    /// Input buffer is shorter than the fixed wire size.
    Truncated,
    /// `key_length` field did not equal `HFS_PLUS_EXTENT_KEY_LENGTH` (`10`).
    InvalidKeyLength,
}

/// Big-endian on-disk `HFSPlusExtentKey` (`12` bytes total including `keyLength`).
///
/// Wire layout:
/// - `+0x00`: `keyLength: u16` (`10`)
/// - `+0x02`: `forkType: u8` (`0x00` = data fork, `0xFF` = resource fork)
/// - `+0x03`: `pad: u8` (`0`)
/// - `+0x04`: `fileID: u32`
/// - `+0x08`: `startBlock: u32`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HFSPlusExtentKeyWire {
    pub fork_type: u8,
    pub file_id: u32,
    pub start_block: u32,
}

impl HFSPlusExtentKeyWire {
    /// Encodes this `HFSPlusExtentKey` into a 12-byte big-endian buffer.
    pub fn encode_be(&self) -> [u8; HFS_PLUS_EXTENT_KEY_WIRE_SIZE] {
        let mut out = [0u8; HFS_PLUS_EXTENT_KEY_WIRE_SIZE];
        out[0..2].copy_from_slice(&HFS_PLUS_EXTENT_KEY_LENGTH.to_be_bytes());
        out[2] = self.fork_type;
        out[3] = 0; // pad
        out[4..8].copy_from_slice(&self.file_id.to_be_bytes());
        out[8..12].copy_from_slice(&self.start_block.to_be_bytes());
        out
    }

    /// Decodes an `HFSPlusExtentKey` from a 12-byte big-endian buffer.
    pub fn decode_be(buf: &[u8]) -> Result<Self, ExtentsOverflowSpecError> {
        if buf.len() < HFS_PLUS_EXTENT_KEY_WIRE_SIZE {
            return Err(ExtentsOverflowSpecError::Truncated);
        }
        let key_len = u16::from_be_bytes([buf[0], buf[1]]);
        if key_len != HFS_PLUS_EXTENT_KEY_LENGTH {
            return Err(ExtentsOverflowSpecError::InvalidKeyLength);
        }
        Ok(Self {
            fork_type: buf[2],
            file_id: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            start_block: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
        })
    }

    /// Compares two extent keys using exact TN1150 ordering: `(fileID, forkType, startBlock)`.
    #[inline]
    pub fn cmp_tn1150(&self, other: &Self) -> Ordering {
        self.file_id
            .cmp(&other.file_id)
            .then_with(|| self.fork_type.cmp(&other.fork_type))
            .then_with(|| self.start_block.cmp(&other.start_block))
    }
}

impl Ord for HFSPlusExtentKeyWire {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_tn1150(other)
    }
}

impl PartialOrd for HFSPlusExtentKeyWire {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Big-endian on-disk `HFSPlusExtentRecord` (`8` `(startBlock, blockCount)` pairs = `64` bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HFSPlusExtentRecordWire {
    pub extents: [(u32, u32); HFS_PLUS_EXTENT_DESCRIPTORS],
}

impl HFSPlusExtentRecordWire {
    /// Encodes all 8 extent descriptors into a 64-byte big-endian buffer.
    pub fn encode_be(&self) -> [u8; HFS_PLUS_EXTENT_RECORD_WIRE_SIZE] {
        let mut out = [0u8; HFS_PLUS_EXTENT_RECORD_WIRE_SIZE];
        for (i, &(start, count)) in self.extents.iter().enumerate() {
            let off = i * HFS_PLUS_EXTENT_DESC_WIRE_SIZE;
            out[off..off + 4].copy_from_slice(&start.to_be_bytes());
            out[off + 4..off + 8].copy_from_slice(&count.to_be_bytes());
        }
        out
    }

    /// Decodes 8 extent descriptors from a 64-byte big-endian buffer.
    pub fn decode_be(buf: &[u8]) -> Result<Self, ExtentsOverflowSpecError> {
        if buf.len() < HFS_PLUS_EXTENT_RECORD_WIRE_SIZE {
            return Err(ExtentsOverflowSpecError::Truncated);
        }
        let mut extents = [(0u32, 0u32); HFS_PLUS_EXTENT_DESCRIPTORS];
        for (i, slot) in extents.iter_mut().enumerate() {
            let off = i * HFS_PLUS_EXTENT_DESC_WIRE_SIZE;
            let start = u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            let count =
                u32::from_be_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
            *slot = (start, count);
        }
        Ok(Self { extents })
    }

    /// Returns the total allocation blocks covered by this extent record (saturating).
    #[inline]
    pub fn total_blocks(&self) -> u32 {
        self.extents
            .iter()
            .fold(0u32, |acc, &(_, count)| acc.saturating_add(count))
    }
}

/// Resolves a fork-relative `logical_block` to its volume-relative physical allocation block
/// by scanning `inline_extents` first, then `overflow_records` (`(start_block, record)` pairs
/// in ascending order).
///
/// Zero-length descriptors (`block_count == 0`) terminate the current extent record per TN1150.
pub fn resolve_fork_logical_block(
    inline_extents: &HFSPlusExtentRecordWire,
    overflow_records: &[(u32, HFSPlusExtentRecordWire)],
    logical_block: u32,
) -> Option<u32> {
    let mut cursor = 0u64;
    let target = logical_block as u64;

    for &(phys_start, block_count) in &inline_extents.extents {
        if block_count == 0 {
            return None;
        }
        let end = cursor + block_count as u64;
        if target < end {
            let off = (target - cursor) as u32;
            return phys_start.checked_add(off);
        }
        cursor = end;
    }

    // Find the overflow record whose starting logical block covers `target`.
    let mut matched: Option<(u32, &HFSPlusExtentRecordWire)> = None;
    for &(rec_start, ref rec) in overflow_records {
        if (rec_start as u64) <= target {
            match matched {
                None => matched = Some((rec_start, rec)),
                Some((best_start, _)) if rec_start >= best_start => {
                    matched = Some((rec_start, rec));
                }
                _ => {}
            }
        }
    }

    let (rec_start, rec) = matched?;
    let mut rec_cursor = rec_start as u64;
    for &(phys_start, block_count) in &rec.extents {
        if block_count == 0 {
            return None;
        }
        let end = rec_cursor + block_count as u64;
        if target < end {
            let off = (target - rec_cursor) as u32;
            return phys_start.checked_add(off);
        }
        rec_cursor = end;
    }
    None
}
