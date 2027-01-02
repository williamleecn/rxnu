#![forbid(unsafe_code)]

//! Microsoft ExFAT compressed `Up-Case Table` (`0x82`, `0xFFFF` RLE) expander/compressor
//! (ExFAT Spec §7.2) and 32-byte directory-entry-set slot allocator & tombstone deleter.

use alloc::vec::Vec;

use crate::exfat_appledouble_darwin25::{
    compute_exfat_name_hash_utf16le, compute_exfat_upcase_checksum, EXFAT_DIR_ENTRY_SIZE,
    EXFAT_ENTRY_FILE,
};

/// ExFAT Up-Case Table RLE escape code unit skipping `count` identity mappings.
pub const EXFAT_UPCASE_ESCAPE: u16 = 0xFFFF;

/// Compact sparse representation of an ExFAT `Up-Case Table` (`cp -> upper`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExfatUpcaseTable {
    /// Sorted list of non-identity `(code_unit, upper_code_unit)` mappings.
    overrides: Vec<(u16, u16)>,
}

impl ExfatUpcaseTable {
    /// Maps a UTF-16 code unit using the decompressed ExFAT Up-Case rules.
    #[inline]
    pub fn map_char(&self, cp: u16) -> u16 {
        match self.overrides.binary_search_by_key(&cp, |&(k, _)| k) {
            Ok(idx) => self.overrides[idx].1,
            Err(_) => cp,
        }
    }

    /// Computes the ExFAT 16-bit name hash for `name` using this table.
    pub fn name_hash_str(&self, name: &str) -> Option<u16> {
        let upper: Vec<u16> = name.encode_utf16().map(|u| self.map_char(u)).collect();
        if upper.is_empty() {
            return None;
        }
        Some(compute_exfat_name_hash_utf16le(&upper))
    }

    /// Compares two UTF-8 strings case-insensitively under this Up-Case table.
    pub fn equals_ignore_case(&self, a: &str, b: &str) -> bool {
        let mut ia = a.encode_utf16().map(|u| self.map_char(u));
        let mut ib = b.encode_utf16().map(|u| self.map_char(u));
        loop {
            match (ia.next(), ib.next()) {
                (Some(x), Some(y)) if x == y => continue,
                (None, None) => return true,
                _ => return false,
            }
        }
    }

    /// Returns the number of non-identity mappings stored in this table.
    #[inline]
    pub fn override_count(&self) -> usize {
        self.overrides.len()
    }
}

/// Verifies a raw ExFAT `Up-Case Table` byte stream against its expected 32-bit checksum.
#[inline]
pub fn verify_upcase_table_checksum(raw_le: &[u8], expected_checksum: u32) -> bool {
    compute_exfat_upcase_checksum(raw_le) == expected_checksum
}

/// Decompresses an ExFAT Spec §7.2 `Up-Case Table` (`0xFFFF`, `count_le16` skip runs).
pub fn decompress_exfat_upcase_rle(raw_le: &[u8]) -> Option<ExfatUpcaseTable> {
    if raw_le.len() % 2 != 0 {
        return None;
    }
    let mut overrides = Vec::new();
    let mut cp: u32 = 0;
    let mut off = 0usize;

    while off < raw_le.len() {
        let unit = u16::from_le_bytes([raw_le[off], raw_le[off + 1]]);
        off += 2;
        if unit == EXFAT_UPCASE_ESCAPE {
            if off + 2 > raw_le.len() {
                return None;
            }
            let skip = u16::from_le_bytes([raw_le[off], raw_le[off + 1]]) as u32;
            off += 2;
            if skip == 0 {
                return None;
            }
            cp = cp.checked_add(skip)?;
            if cp > 0x1_0000 {
                return None;
            }
        } else {
            if cp >= 0x1_0000 {
                return None;
            }
            let cur = cp as u16;
            if unit != cur {
                overrides.push((cur, unit));
            }
            cp += 1;
        }
    }
    Some(ExfatUpcaseTable { overrides })
}

/// Compresses sorted non-identity `(cp, upper)` pairs into an ExFAT §7.2 RLE UTF-16LE stream.
pub fn compress_exfat_upcase_rle(pairs: &[(u16, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cur: u32 = 0;
    for &(cp, upper) in pairs {
        let target = cp as u32;
        if target < cur {
            continue;
        }
        let mut gap = target - cur;
        while gap > 0 {
            let chunk = gap.min(u16::MAX as u32) as u16;
            out.extend_from_slice(&EXFAT_UPCASE_ESCAPE.to_le_bytes());
            out.extend_from_slice(&chunk.to_le_bytes());
            gap -= chunk as u32;
        }
        out.extend_from_slice(&upper.to_le_bytes());
        cur = target + 1;
    }
    out
}

/// Builds a minimal canonical compressed ExFAT Up-Case table mapping `'a'..='z'` to `'A'..='Z'`.
pub fn build_minimal_ascii_upcase_rle() -> Vec<u8> {
    let mut pairs = Vec::with_capacity(26);
    for ch in b'a'..=b'z' {
        pairs.push((ch as u16, (ch - 32) as u16));
    }
    compress_exfat_upcase_rle(&pairs)
}

/// Scans a 32-byte-aligned ExFAT directory buffer for `needed_slots` contiguous free slots
/// (`0x00` end-of-directory OR `entry_type & 0x80 == 0` deleted tombstones).
pub fn find_or_alloc_exfat_dir_slots(dir_buf: &[u8], needed_slots: usize) -> Option<usize> {
    if needed_slots == 0 || dir_buf.len() < needed_slots * EXFAT_DIR_ENTRY_SIZE {
        return None;
    }
    let total_slots = dir_buf.len() / EXFAT_DIR_ENTRY_SIZE;
    let mut run_start = 0usize;
    let mut run_len = 0usize;

    for slot in 0..total_slots {
        let entry_type = dir_buf[slot * EXFAT_DIR_ENTRY_SIZE];
        let is_free = entry_type == 0x00 || (entry_type & 0x80) == 0;
        if is_free {
            if run_len == 0 {
                run_start = slot;
            }
            run_len += 1;
            if run_len == needed_slots {
                return Some(run_start);
            }
        } else {
            run_len = 0;
        }
    }
    None
}

/// Marks an existing ExFAT File Directory Entry Set (`0x85` + `secondary_count`) as deleted
/// by clearing bit 7 (`0x85 -> 0x05`, `0xC0 -> 0x40`, `0xC1 -> 0x41`).
///
/// Returns the total number of slots cleared (`1 + secondary_count`).
pub fn delete_exfat_entry_set(dir_buf: &mut [u8], start_slot: usize) -> Option<usize> {
    let base = start_slot.checked_mul(EXFAT_DIR_ENTRY_SIZE)?;
    if base + EXFAT_DIR_ENTRY_SIZE > dir_buf.len() {
        return None;
    }
    if dir_buf[base] != EXFAT_ENTRY_FILE {
        return None;
    }
    let secondary_count = dir_buf[base + 1] as usize;
    let total_slots = 1usize.checked_add(secondary_count)?;
    let end = base.checked_add(total_slots.checked_mul(EXFAT_DIR_ENTRY_SIZE)?)?;
    if end > dir_buf.len() {
        return None;
    }
    for i in 0..total_slots {
        let off = base + i * EXFAT_DIR_ENTRY_SIZE;
        dir_buf[off] &= 0x7F;
    }
    Some(total_slots)
}
