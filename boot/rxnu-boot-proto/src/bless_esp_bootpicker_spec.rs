#![forbid(unsafe_code)]

//! Zero-allocation `#![no_std]` Apple UEFI `Preboot` / `ESP` Bless & `.disk_label`
//! boot-picker discovery specification.

pub const PREBOOT_UUID_BOOT_EFI_TEMPLATE: &str = "\\<UUID>\\System\\Library\\CoreServices\\boot.efi";
pub const CORE_SERVICES_BOOT_EFI: &str = "\\System\\Library\\CoreServices\\boot.efi";
pub const EFI_BOOT_BOOTX64: &str = "\\EFI\\BOOT\\BOOTX64.EFI";
pub const EFI_OPENCORE_EFI: &str = "\\EFI\\OC\\OpenCore.efi";
pub const EFI_RXNU_BOOTX64: &str = "\\EFI\\RXNU\\BOOTX64.EFI";

pub const CANONICAL_BOOT_PATHS: &[&str] = &[
    CORE_SERVICES_BOOT_EFI,
    EFI_BOOT_BOOTX64,
    EFI_OPENCORE_EFI,
    EFI_RXNU_BOOTX64,
];

pub const APPLE_DISK_LABEL_VERSION: u8 = 1;
pub const APPLE_DISK_LABEL_HEADER_LEN: usize = 5;

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Validates and parses a 36-byte `8-4-4-4-12` Preboot UUID directory segment
/// (uppercase or lowercase hex) into 16 raw bytes.
pub fn parse_preboot_uuid_dir(seg: &[u8]) -> Option<[u8; 16]> {
    if seg.len() != 36 {
        return None;
    }
    if seg[8] != b'-' || seg[13] != b'-' || seg[18] != b'-' || seg[23] != b'-' {
        return None;
    }
    let mut out = [0u8; 16];
    let mut out_idx = 0usize;
    let mut i = 0usize;
    while i < 36 {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            i += 1;
            continue;
        }
        let hi = hex_nibble(seg[i])?;
        let lo = hex_nibble(seg[i + 1])?;
        out[out_idx] = (hi << 4) | lo;
        out_idx += 1;
        i += 2;
    }
    Some(out)
}

/// Formats a 16-byte UUID into canonical 36-char `8-4-4-4-12` ASCII inside `out`.
pub fn format_uuid_canonical<'a>(
    uuid: &[u8; 16],
    uppercase: bool,
    out: &'a mut [u8; 36],
) -> &'a str {
    let digits: &[u8; 16] = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut pos = 0usize;
    for (idx, &b) in uuid.iter().enumerate() {
        if idx == 4 || idx == 6 || idx == 8 || idx == 10 {
            out[pos] = b'-';
            pos += 1;
        }
        out[pos] = digits[(b >> 4) as usize];
        out[pos + 1] = digits[(b & 0x0F) as usize];
        pos += 2;
    }
    core::str::from_utf8(out).unwrap_or("")
}

/// Parsed Apple `.disk_label` bitmap header (`version = 1`, BE `width`, BE `height`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleDiskLabelHeader {
    pub version: u8,
    pub width: u16,
    pub height: u16,
    pub pixel_bytes: usize,
}

/// Validates an Apple `.disk_label` 8-bit grayscale bitmap header and payload size.
pub fn parse_apple_disk_label_header(bytes: &[u8]) -> Option<AppleDiskLabelHeader> {
    if bytes.len() < APPLE_DISK_LABEL_HEADER_LEN {
        return None;
    }
    let version = bytes[0];
    if version != APPLE_DISK_LABEL_VERSION {
        return None;
    }
    let width = u16::from_be_bytes([bytes[1], bytes[2]]);
    let height = u16::from_be_bytes([bytes[3], bytes[4]]);
    if width == 0 || height == 0 {
        return None;
    }
    let pixel_bytes = (width as usize).checked_mul(height as usize)?;
    if bytes.len() < APPLE_DISK_LABEL_HEADER_LEN.checked_add(pixel_bytes)? {
        return None;
    }
    Some(AppleDiskLabelHeader {
        version,
        width,
        height,
        pixel_bytes,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

/// Zero-allocation `SystemVersion.plist` / `.contentDetails` string value extractor.
/// Matches `<key>{key}</key>` followed by `<string>VALUE</string>`.
pub fn extract_plist_string_value<'a>(xml: &'a [u8], key: &[u8]) -> Option<&'a str> {
    const KEY_OPEN: &[u8] = b"<key>";
    const KEY_CLOSE: &[u8] = b"</key>";
    const STR_OPEN: &[u8] = b"<string>";
    const STR_CLOSE: &[u8] = b"</string>";

    let mut pos = 0usize;
    while pos < xml.len() {
        let rel_open = find_subslice(&xml[pos..], KEY_OPEN)?;
        let k_start = pos + rel_open + KEY_OPEN.len();
        let rel_close = find_subslice(&xml[k_start..], KEY_CLOSE)?;
        let k_end = k_start + rel_close;
        let cur_key = trim_ascii_ws(&xml[k_start..k_end]);
        pos = k_end + KEY_CLOSE.len();
        if cur_key == key {
            let after_key = trim_ascii_ws(&xml[pos..]);
            if !after_key.starts_with(STR_OPEN) {
                return None;
            }
            let v_start_buf = &after_key[STR_OPEN.len()..];
            let v_end = find_subslice(v_start_buf, STR_CLOSE)?;
            return core::str::from_utf8(trim_ascii_ws(&v_start_buf[..v_end])).ok();
        }
    }
    None
}
