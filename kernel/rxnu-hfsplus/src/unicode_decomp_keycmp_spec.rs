#![forbid(unsafe_code)]

//! Wave 38 Track 5 (Phase 263): Apple TN1150 HFS+/HFSX UTF-16BE canonical decomposition
//! (excluding `U+2000..=U+2FFF`, `U+F900..=U+FAFF`, and `U+2F800..=U+2FAFF`), Hangul
//! syllable Jamo decomposition (`U+AC00..=U+D7A3`), canonical combining class ordering,
//! and exact `kHFSCaseFolding` (`0xCF`) vs `kHFSBinaryCompare` (`0xBC`) Catalog B-Tree
//! key comparator (`(parent_cnid, HFSUniStr255)`).

use alloc::vec::Vec;
use core::cmp::Ordering;

pub use crate::consts::{HFSX_BINARY_COMPARE, HFSX_CASE_FOLDING};

pub const K_HFS_CASE_FOLDING: u8 = HFSX_CASE_FOLDING; // 0xCF
pub const K_HFS_BINARY_COMPARE: u8 = HFSX_BINARY_COMPARE; // 0xBC
pub const HFS_UNI_STR_255_MAX_LEN: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnicodeKeyError {
    NameTooLong(usize),
    InvalidByteLength(usize),
    BufferTooShort,
    InvalidCompareType(u8),
}

/// Returns `true` when `scalar` lies in an Apple TN1150 HFS+ non-decomposing range:
/// `U+2000..=U+2FFF`, `U+F900..=U+FAFF`, or `U+2F800..=U+2FAFF`.
#[inline]
pub const fn is_apple_excluded_decomp_range(scalar: u32) -> bool {
    (scalar >= 0x2000 && scalar <= 0x2FFF)
        || (scalar >= 0xF900 && scalar <= 0xFAFF)
        || (scalar >= 0x2F800 && scalar <= 0x2FAFF)
}

/// Returns the Unicode Canonical Combining Class (`ccc`) for common marks used in HFS+ filenames.
#[inline]
pub const fn combining_class(code_unit: u16) -> u8 {
    match code_unit {
        0x0323 | 0x0324 | 0x0325 => 220, // dot/diaeresis/ring below
        0x0327 | 0x0328 => 202,          // cedilla / ogonek
        0x0300 | 0x0301 | 0x0302 | 0x0303 | 0x0304 | 0x0306 | 0x0307 | 0x0308 | 0x0309
        | 0x030A | 0x030B | 0x030C | 0x030F | 0x0311 | 0x0313 | 0x0314 => 230, // marks above
        0x0345 => 240,                   // iota subscript
        _ => 0,
    }
}

/// Decomposes a single Unicode scalar value according to TN1150 HFS+ rules into UTF-16 code units.
fn push_tn1150_decomp_scalar(scalar: u32, out: &mut Vec<u16>) {
    if is_apple_excluded_decomp_range(scalar) {
        if let Some(ch) = char::from_u32(scalar) {
            let mut buf = [0u16; 2];
            out.extend_from_slice(ch.encode_utf16(&mut buf));
        }
        return;
    }

    // Algorithmic Hangul syllable canonical decomposition (U+AC00..=U+D7A3 -> L + V [+ T]).
    if (0xAC00..=0xD7A3).contains(&scalar) {
        let s_idx = scalar - 0xAC00;
        let l = 0x1100 + s_idx / 588;
        let v = 0x1161 + (s_idx % 588) / 28;
        let t = s_idx % 28;
        out.push(l as u16);
        out.push(v as u16);
        if t != 0 {
            out.push((0x11A7 + t) as u16);
        }
        return;
    }

    // Common Latin-1 & Latin Extended-A/B precomposed decompositions.
    let decomp: Option<&[u16]> = match scalar {
        0x00C0 => Some(&[0x0041, 0x0300]),
        0x00C1 => Some(&[0x0041, 0x0301]),
        0x00C2 => Some(&[0x0041, 0x0302]),
        0x00C3 => Some(&[0x0041, 0x0303]),
        0x00C4 => Some(&[0x0041, 0x0308]),
        0x00C5 => Some(&[0x0041, 0x030A]),
        0x00C7 => Some(&[0x0043, 0x0327]),
        0x00C8 => Some(&[0x0045, 0x0300]),
        0x00C9 => Some(&[0x0045, 0x0301]),
        0x00CA => Some(&[0x0045, 0x0302]),
        0x00CB => Some(&[0x0045, 0x0308]),
        0x00CC => Some(&[0x0049, 0x0300]),
        0x00CD => Some(&[0x0049, 0x0301]),
        0x00CE => Some(&[0x0049, 0x0302]),
        0x00CF => Some(&[0x0049, 0x0308]),
        0x00D1 => Some(&[0x004E, 0x0303]),
        0x00D2 => Some(&[0x004F, 0x0300]),
        0x00D3 => Some(&[0x004F, 0x0301]),
        0x00D4 => Some(&[0x004F, 0x0302]),
        0x00D5 => Some(&[0x004F, 0x0303]),
        0x00D6 => Some(&[0x004F, 0x0308]),
        0x00D9 => Some(&[0x0055, 0x0300]),
        0x00DA => Some(&[0x0055, 0x0301]),
        0x00DB => Some(&[0x0055, 0x0302]),
        0x00DC => Some(&[0x0055, 0x0308]),
        0x00DD => Some(&[0x0059, 0x0301]),
        0x00E0 => Some(&[0x0061, 0x0300]),
        0x00E1 => Some(&[0x0061, 0x0301]),
        0x00E2 => Some(&[0x0061, 0x0302]),
        0x00E3 => Some(&[0x0061, 0x0303]),
        0x00E4 => Some(&[0x0061, 0x0308]),
        0x00E5 => Some(&[0x0061, 0x030A]),
        0x00E7 => Some(&[0x0063, 0x0327]),
        0x00E8 => Some(&[0x0065, 0x0300]),
        0x00E9 => Some(&[0x0065, 0x0301]),
        0x00EA => Some(&[0x0065, 0x0302]),
        0x00EB => Some(&[0x0065, 0x0308]),
        0x00EC => Some(&[0x0069, 0x0300]),
        0x00ED => Some(&[0x0069, 0x0301]),
        0x00EE => Some(&[0x0069, 0x0302]),
        0x00EF => Some(&[0x0069, 0x0308]),
        0x00F1 => Some(&[0x006E, 0x0303]),
        0x00F2 => Some(&[0x006F, 0x0300]),
        0x00F3 => Some(&[0x006F, 0x0301]),
        0x00F4 => Some(&[0x006F, 0x0302]),
        0x00F5 => Some(&[0x006F, 0x0303]),
        0x00F6 => Some(&[0x006F, 0x0308]),
        0x00F9 => Some(&[0x0075, 0x0300]),
        0x00FA => Some(&[0x0075, 0x0301]),
        0x00FB => Some(&[0x0075, 0x0302]),
        0x00FC => Some(&[0x0075, 0x0308]),
        0x00FD => Some(&[0x0079, 0x0301]),
        0x00FF => Some(&[0x0079, 0x0308]),
        // Latin Extended-A examples
        0x0100 => Some(&[0x0041, 0x0304]),
        0x0101 => Some(&[0x0061, 0x0304]),
        0x010C => Some(&[0x0043, 0x030C]),
        0x010D => Some(&[0x0063, 0x030C]),
        0x014C => Some(&[0x004F, 0x0304]),
        0x014D => Some(&[0x006F, 0x0304]),
        0x015A => Some(&[0x0053, 0x0301]),
        0x015B => Some(&[0x0073, 0x0301]),
        0x0160 => Some(&[0x0053, 0x030C]),
        0x0161 => Some(&[0x0073, 0x030C]),
        0x0178 => Some(&[0x0059, 0x0308]),
        // Multi-mark Latin Extended Additional example: ệ (U+1EC7) -> e + 0302 + 0323
        0x1EC6 => Some(&[0x0045, 0x0323, 0x0302]),
        0x1EC7 => Some(&[0x0065, 0x0323, 0x0302]),
        _ => None,
    };

    if let Some(seq) = decomp {
        out.extend_from_slice(seq);
        return;
    }

    if let Some(ch) = char::from_u32(scalar) {
        let mut buf = [0u16; 2];
        out.extend_from_slice(ch.encode_utf16(&mut buf));
    }
}

/// Orders contiguous non-zero combining marks into ascending Canonical Combining Class order.
pub fn reorder_combining_marks(units: &mut [u16]) {
    let mut i = 1usize;
    while i < units.len() {
        let c = combining_class(units[i]);
        if c == 0 {
            i += 1;
            continue;
        }
        let mut j = i;
        while j > 0 {
            let prev_c = combining_class(units[j - 1]);
            if prev_c > c {
                units.swap(j - 1, j);
                j -= 1;
            } else {
                break;
            }
        }
        i += 1;
    }
}

/// Decomposes a UTF-8 string into Apple TN1150 HFS+ NFD UTF-16 code units with CCC reordering.
pub fn decompose_utf8_to_hfs_nfd(s: &str) -> Vec<u16> {
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        push_tn1150_decomp_scalar(ch as u32, &mut out);
    }
    reorder_combining_marks(&mut out);
    out
}

/// Decomposes a UTF-16 slice (handling surrogate pairs) into Apple TN1150 HFS+ NFD UTF-16 units.
pub fn decompose_utf16_to_hfs_nfd(units: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(units.len());
    let mut i = 0usize;
    while i < units.len() {
        let u = units[i];
        if (0xD800..=0xDBFF).contains(&u) && i + 1 < units.len() {
            let low = units[i + 1];
            if (0xDC00..=0xDFFF).contains(&low) {
                let scalar =
                    0x10000 + (((u as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                push_tn1150_decomp_scalar(scalar, &mut out);
                i += 2;
                continue;
            }
        }
        push_tn1150_decomp_scalar(u as u32, &mut out);
        i += 1;
    }
    reorder_combining_marks(&mut out);
    out
}

/// TN1150 `HFSUniStr255` container (length prefix `u16` BE + up to 255 UTF-16BE code units).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HfsUniStr255Wire {
    pub units: Vec<u16>,
}

impl HfsUniStr255Wire {
    pub fn from_units(units: Vec<u16>) -> Result<Self, UnicodeKeyError> {
        if units.len() > HFS_UNI_STR_255_MAX_LEN {
            return Err(UnicodeKeyError::NameTooLong(units.len()));
        }
        Ok(Self { units })
    }

    pub fn from_utf8_hfs_nfd(s: &str) -> Result<Self, UnicodeKeyError> {
        Self::from_units(decompose_utf8_to_hfs_nfd(s))
    }

    pub fn encode_be(&self) -> Result<Vec<u8>, UnicodeKeyError> {
        if self.units.len() > HFS_UNI_STR_255_MAX_LEN {
            return Err(UnicodeKeyError::NameTooLong(self.units.len()));
        }
        let mut out = Vec::with_capacity(2 + self.units.len() * 2);
        out.extend_from_slice(&(self.units.len() as u16).to_be_bytes());
        for &u in &self.units {
            out.extend_from_slice(&u.to_be_bytes());
        }
        Ok(out)
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, UnicodeKeyError> {
        if buf.len() < 2 {
            return Err(UnicodeKeyError::BufferTooShort);
        }
        let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if len > HFS_UNI_STR_255_MAX_LEN {
            return Err(UnicodeKeyError::NameTooLong(len));
        }
        let byte_len = len * 2;
        let payload = buf.get(2..2 + byte_len).ok_or(UnicodeKeyError::InvalidByteLength(buf.len()))?;
        let mut units = Vec::with_capacity(len);
        for chunk in payload.chunks_exact(2) {
            units.push(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        Ok(Self { units })
    }
}

/// TN1150 `FastUnicodeCompare` case-folding map for BMP characters used in HFS+ keys.
#[inline]
pub const fn fast_unicode_case_fold(u: u16) -> u16 {
    if u >= 0x0041 && u <= 0x005A {
        u + 0x0020
    } else if u >= 0x00C0 && u <= 0x00D6 {
        u + 0x0020
    } else if u >= 0x00D8 && u <= 0x00DE {
        u + 0x0020
    } else if u >= 0x0391 && u <= 0x03A1 {
        u + 0x0020
    } else if u >= 0x03A3 && u <= 0x03AB {
        u + 0x0020
    } else if u >= 0x0410 && u <= 0x042F {
        u + 0x0020
    } else if u >= 0xFF21 && u <= 0xFF3A {
        u + 0x0020
    } else {
        u
    }
}

/// Compares two HFS+ UTF-16 names using `kHFSCaseFolding` (`0xCF`) with zero-width ignorable
/// handling per Apple TN1150 `FastUnicodeCompare`.
pub fn fast_unicode_compare_ci(a: &[u16], b: &[u16]) -> Ordering {
    let mut i = 0usize;
    let mut j = 0usize;
    loop {
        while i < a.len() && is_ignorable_code_unit(a[i]) {
            i += 1;
        }
        while j < b.len() && is_ignorable_code_unit(b[j]) {
            j += 1;
        }
        match (i < a.len(), j < b.len()) {
            (false, false) => return Ordering::Equal,
            (false, true) => return Ordering::Less,
            (true, false) => return Ordering::Greater,
            (true, true) => {
                let fa = fast_unicode_case_fold(a[i]);
                let fb = fast_unicode_case_fold(b[j]);
                if fa != fb {
                    return fa.cmp(&fb);
                }
                i += 1;
                j += 1;
            }
        }
    }
}

/// Returns `true` for TN1150 default-ignorable format characters skipped by `FastUnicodeCompare`.
#[inline]
const fn is_ignorable_code_unit(u: u16) -> bool {
    matches!(u, 0x200C | 0x200D | 0x200E | 0x200F | 0xFEFF)
}

/// Compares two HFSX UTF-16 names using strict `kHFSBinaryCompare` (`0xBC`).
pub fn binary_unicode_compare(a: &[u16], b: &[u16]) -> Ordering {
    a.cmp(b)
}

/// Compares two HFS+/HFSX Catalog B-Tree keys `(parent_cnid, name_utf16)` under `key_compare_type`.
pub fn compare_catalog_keys(
    parent_a: u32,
    name_a: &[u16],
    parent_b: u32,
    name_b: &[u16],
    key_compare_type: u8,
) -> Result<Ordering, UnicodeKeyError> {
    let ord = match parent_a.cmp(&parent_b) {
        Ordering::Equal => match key_compare_type {
            K_HFS_CASE_FOLDING => fast_unicode_compare_ci(name_a, name_b),
            K_HFS_BINARY_COMPARE => binary_unicode_compare(name_a, name_b),
            other => return Err(UnicodeKeyError::InvalidCompareType(other)),
        },
        non_eq => non_eq,
    };
    Ok(ord)
}
