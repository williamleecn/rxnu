#![forbid(unsafe_code)]

//! Microsoft / Darwin `msdosfs` VFAT Long Filename (`ATTR_LONG_NAME = 0x0F`)
//! multi-slot UCS-2LE wire codec, 8-bit short-name checksum, and `8.3` basis-name
//! generator with collision-free `~1`..`~9999` numeric tails.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub const VFAT_ATTR_LONG_NAME: u8 = 0x0F;
pub const VFAT_LFN_LAST_ENTRY_MASK: u8 = 0x40;
pub const VFAT_LFN_ORDINAL_MASK: u8 = 0x1F;
pub const VFAT_LFN_CHARS_PER_SLOT: usize = 13;
pub const VFAT_LFN_ENTRY_BYTES: usize = 32;
pub const VFAT_LFN_MAX_SLOTS: usize = 20;
pub const VFAT_LFN_MAX_CHARS: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfatLfnError {
    EmptyName,
    NameTooLong,
    InvalidAttribute,
    InvalidSequence,
    ChecksumMismatch { expected: u8, actual: u8 },
    OrphanSlots,
    InvalidUtf16,
    TruncatedSlot,
}

/// Computes the standard 8-bit VFAT short-name checksum (`((sum & 1) << 7) + (sum >> 1) + byte`).
pub fn vfat_shortname_checksum(short_11: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in short_11 {
        sum = ((sum & 1) << 7)
            .wrapping_add(sum >> 1)
            .wrapping_add(b);
    }
    sum
}

/// Parsed single 32-byte VFAT LFN directory entry slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VfatLfnSlot {
    pub ordinal: u8,
    pub is_last: bool,
    pub attr: u8,
    pub lfn_type: u8,
    pub checksum: u8,
    pub first_cluster_lo: u16,
    pub chars_utf16: [u16; VFAT_LFN_CHARS_PER_SLOT],
}

impl VfatLfnSlot {
    pub fn to_bytes(&self) -> [u8; VFAT_LFN_ENTRY_BYTES] {
        let mut b = [0u8; VFAT_LFN_ENTRY_BYTES];
        b[0] = (self.ordinal & VFAT_LFN_ORDINAL_MASK)
            | if self.is_last { VFAT_LFN_LAST_ENTRY_MASK } else { 0 };
        b[11] = self.attr;
        b[12] = self.lfn_type;
        b[13] = self.checksum;
        b[26..28].copy_from_slice(&self.first_cluster_lo.to_le_bytes());

        for i in 0..5 {
            let off = 1 + i * 2;
            b[off..off + 2].copy_from_slice(&self.chars_utf16[i].to_le_bytes());
        }
        for i in 0..6 {
            let off = 14 + i * 2;
            b[off..off + 2].copy_from_slice(&self.chars_utf16[5 + i].to_le_bytes());
        }
        for i in 0..2 {
            let off = 28 + i * 2;
            b[off..off + 2].copy_from_slice(&self.chars_utf16[11 + i].to_le_bytes());
        }
        b
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, VfatLfnError> {
        if b.len() < VFAT_LFN_ENTRY_BYTES {
            return Err(VfatLfnError::TruncatedSlot);
        }
        if b[11] != VFAT_ATTR_LONG_NAME {
            return Err(VfatLfnError::InvalidAttribute);
        }
        let seq = b[0];
        let is_last = (seq & VFAT_LFN_LAST_ENTRY_MASK) != 0;
        let ordinal = seq & VFAT_LFN_ORDINAL_MASK;
        if ordinal == 0 || ordinal as usize > VFAT_LFN_MAX_SLOTS {
            return Err(VfatLfnError::InvalidSequence);
        }
        let mut chars_utf16 = [0u16; VFAT_LFN_CHARS_PER_SLOT];
        for i in 0..5 {
            let off = 1 + i * 2;
            chars_utf16[i] = u16::from_le_bytes([b[off], b[off + 1]]);
        }
        for i in 0..6 {
            let off = 14 + i * 2;
            chars_utf16[5 + i] = u16::from_le_bytes([b[off], b[off + 1]]);
        }
        for i in 0..2 {
            let off = 28 + i * 2;
            chars_utf16[11 + i] = u16::from_le_bytes([b[off], b[off + 1]]);
        }
        Ok(Self {
            ordinal,
            is_last,
            attr: b[11],
            lfn_type: b[12],
            checksum: b[13],
            first_cluster_lo: u16::from_le_bytes([b[26], b[27]]),
            chars_utf16,
        })
    }
}

/// Encodes `long_name` into reverse-ordered (`0x40 | N` down to `1`) 32-byte VFAT LFN slots
/// checksummed against `short_11`.
pub fn encode_lfn_slots(
    long_name: &str,
    short_11: &[u8; 11],
) -> Result<Vec<[u8; VFAT_LFN_ENTRY_BYTES]>, VfatLfnError> {
    if long_name.is_empty() {
        return Err(VfatLfnError::EmptyName);
    }
    let units: Vec<u16> = long_name.encode_utf16().collect();
    if units.len() > VFAT_LFN_MAX_CHARS {
        return Err(VfatLfnError::NameTooLong);
    }
    let slot_count = units.len().div_ceil(VFAT_LFN_CHARS_PER_SLOT);
    if slot_count > VFAT_LFN_MAX_SLOTS {
        return Err(VfatLfnError::NameTooLong);
    }
    let checksum = vfat_shortname_checksum(short_11);
    let mut out = Vec::with_capacity(slot_count);

    for ord in (1..=slot_count).rev() {
        let start = (ord - 1) * VFAT_LFN_CHARS_PER_SLOT;
        let mut chars_utf16 = [0xFFFFu16; VFAT_LFN_CHARS_PER_SLOT];
        let mut terminated = false;
        for (i, slot_ch) in chars_utf16.iter_mut().enumerate() {
            let idx = start + i;
            if idx < units.len() {
                *slot_ch = units[idx];
            } else if !terminated {
                *slot_ch = 0x0000;
                terminated = true;
            }
        }
        let slot = VfatLfnSlot {
            ordinal: ord as u8,
            is_last: ord == slot_count,
            attr: VFAT_ATTR_LONG_NAME,
            lfn_type: 0,
            checksum,
            first_cluster_lo: 0,
            chars_utf16,
        };
        out.push(slot.to_bytes());
    }
    Ok(out)
}

/// Validates and reassembles reverse-ordered 32-byte LFN slots into a UTF-8 `String`,
/// rejecting checksum mismatches, sequence gaps, and orphan fragments.
pub fn decode_lfn_slots(
    raw_slots: &[[u8; VFAT_LFN_ENTRY_BYTES]],
    expected_short_11: &[u8; 11],
) -> Result<String, VfatLfnError> {
    if raw_slots.is_empty() {
        return Err(VfatLfnError::OrphanSlots);
    }
    let expected_sum = vfat_shortname_checksum(expected_short_11);
    let total = raw_slots.len();
    let mut parsed = Vec::with_capacity(total);

    for (idx, raw) in raw_slots.iter().enumerate() {
        let slot = VfatLfnSlot::from_bytes(raw)?;
        if slot.checksum != expected_sum {
            return Err(VfatLfnError::ChecksumMismatch {
                expected: expected_sum,
                actual: slot.checksum,
            });
        }
        let expected_ord = (total - idx) as u8;
        if slot.ordinal != expected_ord {
            return Err(VfatLfnError::InvalidSequence);
        }
        if idx == 0 && !slot.is_last {
            return Err(VfatLfnError::OrphanSlots);
        }
        if idx > 0 && slot.is_last {
            return Err(VfatLfnError::InvalidSequence);
        }
        parsed.push(slot);
    }

    let mut units = Vec::with_capacity(total * VFAT_LFN_CHARS_PER_SLOT);
    for slot in parsed.iter().rev() {
        for &u in &slot.chars_utf16 {
            if u == 0x0000 {
                return String::from_utf16(&units).map_err(|_| VfatLfnError::InvalidUtf16);
            }
            if u == 0xFFFF {
                continue;
            }
            units.push(u);
        }
    }
    String::from_utf16(&units).map_err(|_| VfatLfnError::InvalidUtf16)
}

#[inline]
fn is_short_legal(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'$' | b'%' | b'\'' | b'-' | b'_' | b'@' | b'~' | b'`' | b'!' | b'(' | b')'
                | b'{' | b'}' | b'^' | b'#' | b'&'
        )
}

fn sanitize_short_bytes(src: &str, max_len: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut lossy = false;
    for ch in src.chars() {
        if ch == ' ' || ch == '.' {
            lossy = true;
            continue;
        }
        let mapped = if ch.is_ascii() {
            let up = (ch as u8).to_ascii_uppercase();
            if up != ch as u8 {
                lossy = true;
            }
            if is_short_legal(up) {
                up
            } else {
                lossy = true;
                b'_'
            }
        } else {
            lossy = true;
            b'_'
        };
        if out.len() < max_len {
            out.push(mapped);
        } else {
            lossy = true;
        }
    }
    (out, lossy)
}

/// Generates a FAT `8.3` basis short name (`[u8; 11]`) and returns `(short_11, needs_lfn)`.
/// Strips leading dots/spaces, upper-cases ASCII, replaces illegal characters with `_`, and
/// appends a collision-free `~1`..`~9999` numeric tail when lossy or colliding with `existing`.
pub fn generate_basis_short_name(long_name: &str, existing: &[[u8; 11]]) -> ([u8; 11], bool) {
    let stripped = long_name.trim_start_matches(['.', ' ']).trim_end_matches(' ');
    let (base_raw, ext_raw) = match stripped.rfind('.') {
        Some(idx) if idx > 0 => (&stripped[..idx], &stripped[idx + 1..]),
        _ => (stripped, ""),
    };
    let (mut base, base_lossy) = sanitize_short_bytes(base_raw, 8);
    let (ext, ext_lossy) = sanitize_short_bytes(ext_raw, 3);
    if base.is_empty() {
        base.push(b'_');
    }

    let leading_changed = stripped != long_name;
    let mut needs_lfn = leading_changed || base_lossy || ext_lossy || base_raw.len() > 8 || ext_raw.len() > 3;

    let mut candidate = [b' '; 11];
    for (i, &b) in base.iter().take(8).enumerate() {
        candidate[i] = b;
    }
    for (i, &b) in ext.iter().take(3).enumerate() {
        candidate[8 + i] = b;
    }

    if !needs_lfn && !existing.contains(&candidate) {
        return (candidate, false);
    }

    needs_lfn = true;
    for n in 1u32..=9999 {
        let mut tail_buf = [0u8; 5];
        let mut val = n;
        let mut digits = 0usize;
        while val > 0 {
            tail_buf[digits] = b'0' + (val % 10) as u8;
            val /= 10;
            digits += 1;
        }
        let tail_len = 1 + digits; // '~' + digits
        let prefix_len = 8 - tail_len;
        let mut name = [b' '; 11];
        for (i, &b) in base.iter().take(prefix_len).enumerate() {
            name[i] = b;
        }
        let p = base.len().min(prefix_len);
        name[p] = b'~';
        for d in 0..digits {
            name[p + 1 + d] = tail_buf[digits - 1 - d];
        }
        for (i, &b) in ext.iter().take(3).enumerate() {
            name[8 + i] = b;
        }
        if !existing.contains(&name) {
            return (name, true);
        }
    }
    (candidate, needs_lfn)
}
