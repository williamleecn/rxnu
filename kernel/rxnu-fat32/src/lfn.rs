//! VFAT UTF-16LE Long File Name (`LFN`) Checksum, 8.3 Basis Generator & Slot Codec.

use crate::consts::*;
use alloc::string::String;
use alloc::vec::Vec;

/// Computes the standard Microsoft VFAT 8.3 short-name checksum stored in byte `+13` of every LFN slot.
pub fn vfat_short_name_checksum(short_name: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in short_name {
        sum = (sum >> 1).wrapping_add((sum & 1) << 7).wrapping_add(b);
    }
    sum
}

fn is_valid_short_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'$' | b'%' | b'\'' | b'-' | b'_' | b'@' | b'~' | b'`' | b'!' | b'(' | b')'
                | b'{' | b'}' | b'^' | b'#' | b'&'
        )
}

/// Returns `(short_name_11, needs_lfn)` for `name`, generating a collision-free `~N` numeric tail when needed.
pub fn generate_short_name_8_3(
    name: &str,
    existing_short_names: &[[u8; 11]],
) -> ([u8; 11], bool) {
    let trimmed = name.trim_matches(' ');
    let (base_raw, ext_raw, has_dot) = match trimmed.rfind('.') {
        Some(idx) if idx > 0 => (&trimmed[..idx], &trimmed[idx + 1..], true),
        _ => (trimmed, "", false),
    };

    let mut clean_base = Vec::new();
    let mut lossy = trimmed != name || trimmed.starts_with('.');
    for ch in base_raw.chars() {
        if ch == ' ' || ch == '.' {
            lossy = true;
            continue;
        }
        if !ch.is_ascii() {
            clean_base.push(b'_');
            lossy = true;
        } else {
            let up = (ch as u8).to_ascii_uppercase();
            if up != (ch as u8) {
                lossy = true;
            }
            if is_valid_short_char(up) {
                clean_base.push(up);
            } else {
                clean_base.push(b'_');
                lossy = true;
            }
        }
    }
    if clean_base.is_empty() {
        clean_base.push(b'_');
        lossy = true;
    }

    let mut clean_ext = Vec::new();
    for ch in ext_raw.chars() {
        if ch == ' ' || ch == '.' {
            lossy = true;
            continue;
        }
        if !ch.is_ascii() {
            clean_ext.push(b'_');
            lossy = true;
        } else {
            let up = (ch as u8).to_ascii_uppercase();
            if up != (ch as u8) {
                lossy = true;
            }
            if is_valid_short_char(up) {
                clean_ext.push(up);
            } else {
                clean_ext.push(b'_');
                lossy = true;
            }
        }
    }

    if clean_base.len() > 8 || clean_ext.len() > 3 || (has_dot && ext_raw.is_empty()) {
        lossy = true;
    }

    let mut candidate = [b' '; 11];
    for (i, &b) in clean_base.iter().take(8).enumerate() {
        candidate[i] = b;
    }
    for (i, &b) in clean_ext.iter().take(3).enumerate() {
        candidate[8 + i] = b;
    }

    if !lossy && !existing_short_names.contains(&candidate) {
        return (candidate, false);
    }

    for seq in 1..=9999u32 {
        let mut tail_buf = [0u8; 8];
        let tail_len = format_tilde_tail(seq, &mut tail_buf);
        let prefix_take = (8 - tail_len).min(clean_base.len());
        let mut cand = [b' '; 11];
        cand[..prefix_take].copy_from_slice(&clean_base[..prefix_take]);
        cand[prefix_take..prefix_take + tail_len].copy_from_slice(&tail_buf[..tail_len]);
        for (i, &b) in clean_ext.iter().take(3).enumerate() {
            cand[8 + i] = b;
        }
        if !existing_short_names.contains(&cand) {
            return (cand, true);
        }
    }
    (candidate, true)
}

fn format_tilde_tail(mut n: u32, out: &mut [u8; 8]) -> usize {
    let mut digits = [0u8; 7];
    let mut dlen = 0usize;
    while n > 0 || dlen == 0 {
        digits[dlen] = b'0' + ((n % 10) as u8);
        n /= 10;
        dlen += 1;
    }
    out[0] = b'~';
    for i in 0..dlen {
        out[1 + i] = digits[dlen - 1 - i];
    }
    1 + dlen
}

/// Decodes an 8.3 short directory name into an uppercase (or NTCase-adjusted) filename string.
pub fn decode_short_name_8_3(raw11: &[u8; 11], nt_case: u8) -> String {
    let mut base_end = 8;
    while base_end > 0 && raw11[base_end - 1] == b' ' {
        base_end -= 1;
    }
    let mut ext_end = 11;
    while ext_end > 8 && raw11[ext_end - 1] == b' ' {
        ext_end -= 1;
    }
    let lower_base = (nt_case & 0x08) != 0;
    let lower_ext = (nt_case & 0x10) != 0;

    let mut out = String::with_capacity(12);
    for (i, &b) in raw11[..base_end].iter().enumerate() {
        let actual = if i == 0 && b == 0x05 { 0xE5 } else { b };
        let ch = if lower_base {
            actual.to_ascii_lowercase() as char
        } else {
            actual as char
        };
        out.push(ch);
    }
    if ext_end > 8 {
        out.push('.');
        for &b in &raw11[8..ext_end] {
            let ch = if lower_ext {
                b.to_ascii_lowercase() as char
            } else {
                b as char
            };
            out.push(ch);
        }
    }
    out
}

const LFN_BYTE_OFFSETS: [usize; LFN_CHARS_PER_ENTRY] = [
    1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30,
];

/// Extracts up to 13 UTF-16LE code units from a 32-byte LFN entry.
pub fn decode_lfn_entry_utf16(entry: &[u8; 32]) -> Vec<u16> {
    let mut out = Vec::with_capacity(LFN_CHARS_PER_ENTRY);
    for &off in &LFN_BYTE_OFFSETS {
        let unit = u16::from_le_bytes([entry[off], entry[off + 1]]);
        if unit == 0x0000 || unit == 0xFFFF {
            break;
        }
        out.push(unit);
    }
    out
}

/// Encodes `name` into physical disk order LFN 32-byte entries (`[N | 0x40, N-1, ..., 1]`).
pub fn encode_lfn_entries(name: &str, checksum: u8) -> Vec<[u8; 32]> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    if utf16.is_empty() {
        return Vec::new();
    }
    let slot_count = utf16.len().div_ceil(LFN_CHARS_PER_ENTRY);
    let mut entries = Vec::with_capacity(slot_count);

    for seq in (1..=slot_count).rev() {
        let mut raw = [0xFFu8; 32];
        let ord = (seq as u8) | if seq == slot_count { LFN_LAST_LONG_ENTRY } else { 0 };
        raw[0] = ord;
        raw[11] = ATTR_LONG_NAME;
        raw[12] = 0;
        raw[13] = checksum;
        raw[26] = 0;
        raw[27] = 0;

        let base_idx = (seq - 1) * LFN_CHARS_PER_ENTRY;
        for (char_i, &off) in LFN_BYTE_OFFSETS.iter().enumerate() {
            let idx = base_idx + char_i;
            let val = if idx < utf16.len() {
                utf16[idx]
            } else if idx == utf16.len() {
                0x0000
            } else {
                0xFFFF
            };
            let le = val.to_le_bytes();
            raw[off] = le[0];
            raw[off + 1] = le[1];
        }
        entries.push(raw);
    }
    entries
}
