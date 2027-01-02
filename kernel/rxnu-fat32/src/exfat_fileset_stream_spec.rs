#![forbid(unsafe_code)]

//! Microsoft ExFAT full directory-entry-set (`0x85` + `0xC0` + `1..=17` `0xC1`)
//! encoder/decoder, UTC-offset timestamp codec, Allocation Bitmap (`0x81`, bit `0` = cluster `2`)
//! allocator/freer, and `NoFatChain` vs FAT-chain cluster resolver.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::exfat_appledouble_darwin25::{
    compute_exfat_dirset_checksum, compute_exfat_name_hash_utf16le, EXFAT_DIR_ENTRY_SIZE,
    EXFAT_ENTRY_FILE, EXFAT_ENTRY_FILE_NAME, EXFAT_ENTRY_STREAM_EXT, EXFAT_FLAG_ALLOC_POSSIBLE,
    EXFAT_FLAG_NO_FAT_CHAIN,
};

/// Maximum UTF-16 code units permitted in an ExFAT filename.
pub const EXFAT_MAX_NAME_UNITS: usize = 255;
/// UTF-16 code units carried per `0xC1` File Name Directory Entry.
pub const EXFAT_NAME_CHARS_PER_ENTRY: usize = 15;
/// First valid data cluster index in ExFAT (`AllocationBitmap` bit `0`).
pub const EXFAT_FIRST_DATA_CLUSTER: u32 = 2;
/// High bit in ExFAT UTC-offset byte indicating the offset is valid (`0x80 | signed_15min_steps`).
pub const EXFAT_UTC_OFFSET_VALID: u8 = 0x80;

#[inline]
fn read_le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn read_le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

/// Encodes a signed UTC offset in 15-minute steps (`-48..=+56`) into an ExFAT UTC-offset byte.
#[inline]
pub const fn encode_exfat_utc_offset(quarter_hours: i8) -> Option<u8> {
    if quarter_hours < -48 || quarter_hours > 56 {
        return None;
    }
    Some(EXFAT_UTC_OFFSET_VALID | ((quarter_hours as u8) & 0x7F))
}

/// Decodes an ExFAT UTC-offset byte into signed 15-minute steps (`None` if validity bit unset).
#[inline]
pub const fn decode_exfat_utc_offset(raw: u8) -> Option<i8> {
    if (raw & EXFAT_UTC_OFFSET_VALID) == 0 {
        return None;
    }
    let val = raw & 0x7F;
    if val & 0x40 != 0 {
        Some((val | 0x80) as i8)
    } else {
        Some(val as i8)
    }
}

/// Logical metadata for a complete ExFAT File Directory Entry Set (`0x85` + `0xC0` + `0xC1`...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExfatFileSet {
    pub file_attributes: u16,
    pub create_timestamp: u32,
    pub last_modified_timestamp: u32,
    pub last_accessed_timestamp: u32,
    pub create_10ms_increment: u8,
    pub last_modified_10ms_increment: u8,
    pub create_utc_offset: u8,
    pub last_modified_utc_offset: u8,
    pub last_accessed_utc_offset: u8,
    pub stream_flags: u8,
    pub name: String,
    pub valid_data_length: u64,
    pub first_cluster: u32,
    pub data_length: u64,
}

impl ExfatFileSet {
    #[inline]
    pub const fn is_no_fat_chain(&self) -> bool {
        (self.stream_flags & EXFAT_FLAG_NO_FAT_CHAIN) != 0
    }

    #[inline]
    pub const fn is_alloc_possible(&self) -> bool {
        (self.stream_flags & EXFAT_FLAG_ALLOC_POSSIBLE) != 0
    }
}

/// Encodes an [`ExfatFileSet`] into `[32 * (2 + name_entries)]` bytes with verified checksum and name hash.
pub fn encode_exfat_file_set(fs: &ExfatFileSet) -> Option<Vec<u8>> {
    let utf16: Vec<u16> = fs.name.encode_utf16().collect();
    if utf16.is_empty() || utf16.len() > EXFAT_MAX_NAME_UNITS {
        return None;
    }
    let upper_utf16: Vec<u16> = fs
        .name
        .chars()
        .flat_map(|c| c.to_uppercase())
        .flat_map(|c| {
            let mut buf = [0u16; 2];
            c.encode_utf16(&mut buf).to_vec()
        })
        .collect();
    let name_hash = compute_exfat_name_hash_utf16le(&upper_utf16);
    let name_entries = utf16.len().div_ceil(EXFAT_NAME_CHARS_PER_ENTRY);
    let secondary_count = 1usize + name_entries;
    if secondary_count > 18 {
        return None;
    }

    let mut out = vec![0u8; (1 + secondary_count) * EXFAT_DIR_ENTRY_SIZE];

    // Entry 0: File Directory Entry (0x85)
    out[0] = EXFAT_ENTRY_FILE;
    out[1] = secondary_count as u8;
    out[4..6].copy_from_slice(&fs.file_attributes.to_le_bytes());
    out[8..12].copy_from_slice(&fs.create_timestamp.to_le_bytes());
    out[12..16].copy_from_slice(&fs.last_modified_timestamp.to_le_bytes());
    out[16..20].copy_from_slice(&fs.last_accessed_timestamp.to_le_bytes());
    out[20] = fs.create_10ms_increment;
    out[21] = fs.last_modified_10ms_increment;
    out[22] = fs.create_utc_offset;
    out[23] = fs.last_modified_utc_offset;
    out[24] = fs.last_accessed_utc_offset;

    // Entry 1: Stream Extension Entry (0xC0)
    let e1 = EXFAT_DIR_ENTRY_SIZE;
    out[e1] = EXFAT_ENTRY_STREAM_EXT;
    out[e1 + 1] = fs.stream_flags;
    out[e1 + 3] = utf16.len() as u8;
    out[e1 + 4..e1 + 6].copy_from_slice(&name_hash.to_le_bytes());
    out[e1 + 8..e1 + 16].copy_from_slice(&fs.valid_data_length.to_le_bytes());
    out[e1 + 20..e1 + 24].copy_from_slice(&fs.first_cluster.to_le_bytes());
    out[e1 + 24..e1 + 32].copy_from_slice(&fs.data_length.to_le_bytes());

    // Entries 2..: File Name Directory Entries (0xC1)
    for (idx, chunk) in utf16.chunks(EXFAT_NAME_CHARS_PER_ENTRY).enumerate() {
        let off = (2 + idx) * EXFAT_DIR_ENTRY_SIZE;
        out[off] = EXFAT_ENTRY_FILE_NAME;
        for (ci, unit) in chunk.iter().enumerate() {
            let p = off + 2 + ci * 2;
            out[p..p + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }

    let csum = compute_exfat_dirset_checksum(&out)?;
    out[2..4].copy_from_slice(&csum.to_le_bytes());
    Some(out)
}

/// Decodes and verifies a complete ExFAT File Directory Entry Set (`0x85` + `0xC0` + `0xC1`...).
pub fn decode_exfat_file_set(bytes: &[u8]) -> Option<ExfatFileSet> {
    if bytes.len() < 3 * EXFAT_DIR_ENTRY_SIZE || bytes[0] != EXFAT_ENTRY_FILE {
        return None;
    }
    let secondary_count = bytes[1] as usize;
    if !(2..=18).contains(&secondary_count) {
        return None;
    }
    let total_len = (1 + secondary_count) * EXFAT_DIR_ENTRY_SIZE;
    if bytes.len() < total_len {
        return None;
    }
    let slice = &bytes[..total_len];
    let stored_csum = read_le_u16(slice, 2);
    if stored_csum != compute_exfat_dirset_checksum(slice)? {
        return None;
    }

    let e1 = EXFAT_DIR_ENTRY_SIZE;
    if slice[e1] != EXFAT_ENTRY_STREAM_EXT {
        return None;
    }
    let name_len = slice[e1 + 3] as usize;
    if name_len == 0 || name_len > EXFAT_MAX_NAME_UNITS {
        return None;
    }
    let expected_name_entries = name_len.div_ceil(EXFAT_NAME_CHARS_PER_ENTRY);
    if secondary_count != 1 + expected_name_entries {
        return None;
    }

    let mut utf16 = Vec::with_capacity(name_len);
    for idx in 0..expected_name_entries {
        let off = (2 + idx) * EXFAT_DIR_ENTRY_SIZE;
        if slice[off] != EXFAT_ENTRY_FILE_NAME {
            return None;
        }
        for ci in 0..EXFAT_NAME_CHARS_PER_ENTRY {
            if utf16.len() == name_len {
                break;
            }
            utf16.push(read_le_u16(slice, off + 2 + ci * 2));
        }
    }
    let name = String::from_utf16(&utf16).ok()?;
    let upper_utf16: Vec<u16> = name
        .chars()
        .flat_map(|c| c.to_uppercase())
        .flat_map(|c| {
            let mut buf = [0u16; 2];
            c.encode_utf16(&mut buf).to_vec()
        })
        .collect();
    if read_le_u16(slice, e1 + 4) != compute_exfat_name_hash_utf16le(&upper_utf16) {
        return None;
    }

    Some(ExfatFileSet {
        file_attributes: read_le_u16(slice, 4),
        create_timestamp: read_le_u32(slice, 8),
        last_modified_timestamp: read_le_u32(slice, 12),
        last_accessed_timestamp: read_le_u32(slice, 16),
        create_10ms_increment: slice[20],
        last_modified_10ms_increment: slice[21],
        create_utc_offset: slice[22],
        last_modified_utc_offset: slice[23],
        last_accessed_utc_offset: slice[24],
        stream_flags: slice[e1 + 1],
        name,
        valid_data_length: read_le_u64(slice, e1 + 8),
        first_cluster: read_le_u32(slice, e1 + 20),
        data_length: read_le_u64(slice, e1 + 24),
    })
}

/// Counts free clusters (zero bits) in an ExFAT `AllocationBitmap` (`bit 0` = cluster `2`).
pub fn count_free_clusters(bitmap: &[u8], cluster_count: u32) -> u32 {
    let mut free = 0u32;
    for i in 0..cluster_count {
        let byte_idx = (i / 8) as usize;
        let Some(&b) = bitmap.get(byte_idx) else {
            break;
        };
        if (b & (1u8 << (i % 8))) == 0 {
            free += 1;
        }
    }
    free
}

/// Allocates a contiguous run of `count` clusters from `bitmap`, returning the starting cluster (`>= 2`).
pub fn alloc_contiguous_clusters(bitmap: &mut [u8], cluster_count: u32, count: u32) -> Option<u32> {
    if count == 0 || count > cluster_count {
        return None;
    }
    let mut run_start = 0u32;
    let mut run_len = 0u32;
    for i in 0..cluster_count {
        let byte_idx = (i / 8) as usize;
        let b = *bitmap.get(byte_idx)?;
        if (b & (1u8 << (i % 8))) == 0 {
            if run_len == 0 {
                run_start = i;
            }
            run_len += 1;
            if run_len == count {
                for j in run_start..run_start + count {
                    bitmap[(j / 8) as usize] |= 1u8 << (j % 8);
                }
                return Some(run_start + EXFAT_FIRST_DATA_CLUSTER);
            }
        } else {
            run_len = 0;
        }
    }
    None
}

/// Frees a contiguous run starting at `first_cluster` (`>= 2`) of length `count`.
pub fn free_cluster_run(bitmap: &mut [u8], cluster_count: u32, first_cluster: u32, count: u32) -> bool {
    let Some(start_idx) = first_cluster.checked_sub(EXFAT_FIRST_DATA_CLUSTER) else {
        return false;
    };
    let Some(end_idx) = start_idx.checked_add(count) else {
        return false;
    };
    if end_idx > cluster_count {
        return false;
    }
    for j in start_idx..end_idx {
        let Some(b) = bitmap.get_mut((j / 8) as usize) else {
            return false;
        };
        *b &= !(1u8 << (j % 8));
    }
    true
}

/// Resolves the `cluster_index`-th logical cluster of an ExFAT stream (`NoFatChain` or FAT-chain).
pub fn resolve_exfat_stream_cluster<F>(
    stream_flags: u8,
    first_cluster: u32,
    cluster_index: u32,
    mut read_fat_entry: F,
) -> Option<u32>
where
    F: FnMut(u32) -> Option<u32>,
{
    if first_cluster < EXFAT_FIRST_DATA_CLUSTER {
        return None;
    }
    if (stream_flags & EXFAT_FLAG_NO_FAT_CHAIN) != 0 {
        return first_cluster.checked_add(cluster_index);
    }
    let mut cur = first_cluster;
    for _ in 0..cluster_index {
        let next = read_fat_entry(cur)?;
        if next < EXFAT_FIRST_DATA_CLUSTER || next >= 0xFFFF_FFF7 {
            return None;
        }
        cur = next;
    }
    Some(cur)
}
