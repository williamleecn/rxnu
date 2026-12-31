//! Apple TN1150 Unicode (`UTF-16BE`) Key Encoding, POSIX `/` <-> HFS+ `:` Translation,
//! and `FastUnicodeCompare` Case-Folding Ordering.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

/// Encodes a single POSIX path component (`UTF-8`) into HFS+ `HFSUniStr255` (`UTF-16BE` units),
/// translating any literal `:` in POSIX user space to `/` on HFS+ disk per Darwin `hfs_vfsutils.c`.
fn push_hfs_nfd_char(ch: char, out: &mut Vec<u16>) {
    let code = ch as u32;
    // Hangul syllable canonical decomposition (`U+AC00..=U+D7A3`, TN1150 allowed range).
    if (0xAC00..=0xD7A3).contains(&code) {
        let s_idx = code - 0xAC00;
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
    // Common Latin-1 precomposed NFD pairs per Apple TN1150 decomposition table.
    let decomp: Option<(u16, u16)> = match code {
        0x00C0 => Some((0x0041, 0x0300)), 0x00C1 => Some((0x0041, 0x0301)),
        0x00C2 => Some((0x0041, 0x0302)), 0x00C3 => Some((0x0041, 0x0303)),
        0x00C4 => Some((0x0041, 0x0308)), 0x00C5 => Some((0x0041, 0x030A)),
        0x00C7 => Some((0x0043, 0x0327)), 0x00C8 => Some((0x0045, 0x0300)),
        0x00C9 => Some((0x0045, 0x0301)), 0x00CA => Some((0x0045, 0x0302)),
        0x00CB => Some((0x0045, 0x0308)), 0x00CC => Some((0x0049, 0x0300)),
        0x00CD => Some((0x0049, 0x0301)), 0x00CE => Some((0x0049, 0x0302)),
        0x00CF => Some((0x0049, 0x0308)), 0x00D1 => Some((0x004E, 0x0303)),
        0x00D2 => Some((0x004F, 0x0300)), 0x00D3 => Some((0x004F, 0x0301)),
        0x00D4 => Some((0x004F, 0x0302)), 0x00D5 => Some((0x004F, 0x0303)),
        0x00D6 => Some((0x004F, 0x0308)), 0x00D9 => Some((0x0055, 0x0300)),
        0x00DA => Some((0x0055, 0x0301)), 0x00DB => Some((0x0055, 0x0302)),
        0x00DC => Some((0x0055, 0x0308)), 0x00DD => Some((0x0059, 0x0301)),
        0x00E0 => Some((0x0061, 0x0300)), 0x00E1 => Some((0x0061, 0x0301)),
        0x00E2 => Some((0x0061, 0x0302)), 0x00E3 => Some((0x0061, 0x0303)),
        0x00E4 => Some((0x0061, 0x0308)), 0x00E5 => Some((0x0061, 0x030A)),
        0x00E7 => Some((0x0063, 0x0327)), 0x00E8 => Some((0x0065, 0x0300)),
        0x00E9 => Some((0x0065, 0x0301)), 0x00EA => Some((0x0065, 0x0302)),
        0x00EB => Some((0x0065, 0x0308)), 0x00EC => Some((0x0069, 0x0300)),
        0x00ED => Some((0x0069, 0x0301)), 0x00EE => Some((0x0069, 0x0302)),
        0x00EF => Some((0x0069, 0x0308)), 0x00F1 => Some((0x006E, 0x0303)),
        0x00F2 => Some((0x006F, 0x0300)), 0x00F3 => Some((0x006F, 0x0301)),
        0x00F4 => Some((0x006F, 0x0302)), 0x00F5 => Some((0x006F, 0x0303)),
        0x00F6 => Some((0x006F, 0x0308)), 0x00F9 => Some((0x0075, 0x0300)),
        0x00FA => Some((0x0075, 0x0301)), 0x00FB => Some((0x0075, 0x0302)),
        0x00FC => Some((0x0075, 0x0308)), 0x00FD => Some((0x0079, 0x0301)),
        0x00FF => Some((0x0079, 0x0308)),
        _ => None,
    };
    if let Some((base, comb)) = decomp {
        out.push(base);
        out.push(comb);
        return;
    }
    let mut buf = [0u16; 2];
    out.extend_from_slice(ch.encode_utf16(&mut buf));
}

pub fn utf8_component_to_hfs_utf16(component: &str) -> Vec<u16> {
    let mut out = Vec::with_capacity(component.len());
    for ch in component.chars() {
        let mapped = if ch == ':' { '/' } else { ch };
        push_hfs_nfd_char(mapped, &mut out);
    }
    out
}

/// Decodes raw Big-Endian `UTF-16BE` bytes from an on-disk `HFSUniStr255` into a POSIX `UTF-8`
/// filename, translating on-disk HFS+ `/` into POSIX `:`.
pub fn decode_hfs_utf16be_to_posix(raw_be: &[u8]) -> (Vec<u16>, String) {
    let count = raw_be.len() / 2;
    let mut units = Vec::with_capacity(count);
    for pair in raw_be.chunks_exact(2) {
        units.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    let mut s = String::from_utf16_lossy(&units);
    if s.contains('/') {
        s = s.replace('/', ":");
    }
    (units, s)
}

/// Computes the Apple TN1150 `FastUnicodeCompare` primary collation weight for a UTF-16 code unit:
/// - Ignorable Unicode format controls (`U+200C..U+200F`, `U+202A..U+202E`, `U+206A..U+206F`, `U+FEFF`) -> `0` (skipped).
/// - Unmapped C0/C1 controls (`0x0000..=0x001F`, `0x007F..=0x009F`) -> `0x8000 | c` (sorts after printable BMP,
///   matching `\0\0\0\0HFS+ Private Data` sorting after `'Volumes'` in official macOS images!).
/// - ASCII & Latin-1 uppercase letters fold to lowercase (`'A'..='Z'` -> `'a'..='z'`).
#[inline]
pub const fn hfs_case_fold_weight(c: u16) -> u16 {
    match c {
        0x200C..=0x200F | 0x202A..=0x202E | 0x206A..=0x206F | 0xFEFF => 0,
        0x0000..=0x001F | 0x007F..=0x009F => 0x8000 | c,
        0x0041..=0x005A => c + 32,
        0x00C0..=0x00D6 | 0x00D8..=0x00DE => c + 32,
        _ => c,
    }
}

/// Compares two HFS+ UTF-16 code-unit slices using either HFSX binary (`0xBC`) or TN1150 case-folding (`0xCF`).
pub fn cmp_hfs_unistr(a: &[u16], b: &[u16], case_sensitive: bool) -> Ordering {
    if case_sensitive {
        return a.cmp(b);
    }
    let mut ia = 0usize;
    let mut ib = 0usize;
    loop {
        while ia < a.len() && hfs_case_fold_weight(a[ia]) == 0 {
            ia += 1;
        }
        while ib < b.len() && hfs_case_fold_weight(b[ib]) == 0 {
            ib += 1;
        }
        match (ia < a.len(), ib < b.len()) {
            (false, false) => return Ordering::Equal,
            (false, true) => return Ordering::Less,
            (true, false) => return Ordering::Greater,
            (true, true) => {
                let wa = hfs_case_fold_weight(a[ia]);
                let wb = hfs_case_fold_weight(b[ib]);
                if wa != wb {
                    return wa.cmp(&wb);
                }
                ia += 1;
                ib += 1;
            }
        }
    }
}

/// Compares two `HFSPlusCatalogKey` tuples `(parentID, nodeName)` per TN1150 B-Tree ordering.
#[inline]
pub fn cmp_catalog_key(
    parent_a: u32,
    name_a: &[u16],
    parent_b: u32,
    name_b: &[u16],
    case_sensitive: bool,
) -> Ordering {
    match parent_a.cmp(&parent_b) {
        Ordering::Equal => cmp_hfs_unistr(name_a, name_b, case_sensitive),
        other => other,
    }
}
