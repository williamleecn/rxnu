#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `pexpert/pexpert/{device_tree,Clut}.h` and
//! `libkern/libkern/{OSByteOrder,OSDebug,stack_protector,zlib}.h` pure-Rust specification module.

use alloc::string::String;
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// 1. pexpert/pexpert/device_tree.h
// ---------------------------------------------------------------------------

pub const K_DT_PATH_NAME_SEPARATOR: u8 = b'/';
pub const K_DT_MAX_PROPERTY_NAME_LENGTH: usize = 31;
pub const K_DT_MAX_ENTRY_NAME_LENGTH: usize = 63;
pub const K_PROP_NAME_LENGTH: usize = 32;

pub const DT_NODE_HEADER_SIZE: usize = 8;
pub const DT_PROP_HEADER_SIZE: usize = K_PROP_NAME_LENGTH + 4;

pub const K_DT_ERROR: i32 = -1;
pub const K_DT_ITERATION_DONE: i32 = 0;
pub const K_DT_SUCCESS: i32 = 1;

/// Errors returned while walking a flattened Apple DeviceTree buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtError {
    Truncated,
    InvalidUtf8,
    NotFound,
    Overflow,
}

/// Reference to a node header within a flattened Apple DeviceTree blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtEntryRef {
    pub offset: usize,
    pub n_properties: u32,
    pub n_children: u32,
}

/// Borrowed view of a single `DeviceTreeNodeProperty`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtPropertyRef<'a> {
    pub name: &'a str,
    pub value: &'a [u8],
}

/// `DTMemoryMapRange` used under `chosen/memory-map`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtMemoryMapRange {
    pub paddr: u64,
    pub length: u64,
}

/// Aligns a DeviceTree property value length up to a 4-byte boundary.
#[inline]
pub fn dt_prop_padded_len(len: usize) -> Option<usize> {
    len.checked_add(3).map(|v| v & !3)
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, DtError> {
    let end = off.checked_add(4).ok_or(DtError::Overflow)?;
    let s = buf.get(off..end).ok_or(DtError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, DtError> {
    let end = off.checked_add(8).ok_or(DtError::Overflow)?;
    let s = buf.get(off..end).ok_or(DtError::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn trim_nul_str(raw: &[u8]) -> Result<&str, DtError> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    core::str::from_utf8(&raw[..end]).map_err(|_| DtError::InvalidUtf8)
}

/// Parses a `DeviceTreeNode` header (`nProperties`, `nChildren`) at `offset`.
pub fn dt_parse_node_header(blob: &[u8], offset: usize) -> Result<DtEntryRef, DtError> {
    let n_properties = read_u32_le(blob, offset)?;
    let n_children = read_u32_le(blob, offset.checked_add(4).ok_or(DtError::Overflow)?)?;
    Ok(DtEntryRef {
        offset,
        n_properties,
        n_children,
    })
}

/// Iterates all properties on `entry`, returning `(properties, offset_of_first_child)`.
fn dt_walk_properties<'a>(
    blob: &'a [u8],
    entry: DtEntryRef,
) -> Result<(Vec<DtPropertyRef<'a>>, usize), DtError> {
    let mut cur = entry.offset.checked_add(DT_NODE_HEADER_SIZE).ok_or(DtError::Overflow)?;
    let count = entry.n_properties as usize;
    let mut props = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let name_end = cur.checked_add(K_PROP_NAME_LENGTH).ok_or(DtError::Overflow)?;
        let raw_name = blob.get(cur..name_end).ok_or(DtError::Truncated)?;
        let name = trim_nul_str(raw_name)?;
        let value_len = read_u32_le(blob, name_end)? as usize;
        let val_start = cur.checked_add(DT_PROP_HEADER_SIZE).ok_or(DtError::Overflow)?;
        let val_end = val_start.checked_add(value_len).ok_or(DtError::Overflow)?;
        let value = blob.get(val_start..val_end).ok_or(DtError::Truncated)?;
        let padded = dt_prop_padded_len(value_len).ok_or(DtError::Overflow)?;
        cur = val_start.checked_add(padded).ok_or(DtError::Overflow)?;
        if cur > blob.len() {
            return Err(DtError::Truncated);
        }
        props.push(DtPropertyRef { name, value });
    }
    Ok((props, cur))
}

/// Returns all properties of `entry`.
pub fn dt_list_properties<'a>(
    blob: &'a [u8],
    entry: DtEntryRef,
) -> Result<Vec<DtPropertyRef<'a>>, DtError> {
    dt_walk_properties(blob, entry).map(|(props, _)| props)
}

/// Equivalent to `DTGetProperty` / `SecureDTGetProperty`.
pub fn dt_get_property<'a>(
    blob: &'a [u8],
    entry: DtEntryRef,
    prop_name: &str,
) -> Result<DtPropertyRef<'a>, DtError> {
    let (props, _) = dt_walk_properties(blob, entry)?;
    props
        .into_iter()
        .find(|p| p.name == prop_name)
        .ok_or(DtError::NotFound)
}

/// Iteratively skips an entire DeviceTree subtree starting at `offset`.
pub fn dt_skip_node(blob: &[u8], offset: usize) -> Result<usize, DtError> {
    let mut stack: Vec<u32> = alloc::vec![1];
    let mut cur = offset;
    while let Some(rem) = stack.last_mut() {
        if *rem == 0 {
            stack.pop();
            continue;
        }
        *rem -= 1;
        let hdr = dt_parse_node_header(blob, cur)?;
        let (_, children_off) = dt_walk_properties(blob, hdr)?;
        cur = children_off;
        if hdr.n_children > 0 {
            stack.push(hdr.n_children);
        }
    }
    Ok(cur)
}

/// Lists direct child nodes of `entry`.
pub fn dt_child_entries(blob: &[u8], entry: DtEntryRef) -> Result<Vec<DtEntryRef>, DtError> {
    let (_, mut cur) = dt_walk_properties(blob, entry)?;
    let count = entry.n_children as usize;
    let mut children = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let child = dt_parse_node_header(blob, cur)?;
        children.push(child);
        cur = dt_skip_node(blob, cur)?;
    }
    Ok(children)
}

/// Equivalent to `DTLookupEntry` / `SecureDTLookupEntry` for paths such as
/// `/chosen`, `chosen/memory-map`, `/efi/runtime-services`, and `/platform`.
pub fn dt_lookup_entry(
    blob: &[u8],
    search_point: Option<DtEntryRef>,
    path: &str,
) -> Result<DtEntryRef, DtError> {
    let mut current = match search_point {
        Some(entry) => entry,
        None => dt_parse_node_header(blob, 0)?,
    };
    for component in path.split('/').filter(|seg| !seg.is_empty()) {
        let children = dt_child_entries(blob, current)?;
        let mut matched = None;
        for child in children {
            if let Ok(name_prop) = dt_get_property(blob, child, "name") {
                if trim_nul_str(name_prop.value).ok() == Some(component) {
                    matched = Some(child);
                    break;
                }
            }
        }
        current = matched.ok_or(DtError::NotFound)?;
    }
    Ok(current)
}

/// Parses an array of 64-bit `(paddr, length)` pairs from a `DTMemoryMapRange` property value.
pub fn dt_parse_memory_map_ranges(raw_value: &[u8]) -> Result<Vec<DtMemoryMapRange>, DtError> {
    if raw_value.len() % 16 != 0 {
        return Err(DtError::Truncated);
    }
    let count = raw_value.len() / 16;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let base = i * 16;
        out.push(DtMemoryMapRange {
            paddr: read_u64_le(raw_value, base)?,
            length: read_u64_le(raw_value, base + 8)?,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 2. pexpert/pexpert/Clut.h (`appleClut8` 256-entry RGB palette)
// ---------------------------------------------------------------------------

pub const APPLE_CLUT8_ENTRIES: usize = 256;

/// Exact 256-entry RGB triplet table (`gClut[]`) from XNU `pexpert/pexpert/Clut.h`.
pub const APPLE_CLUT8_RGB: [u8; APPLE_CLUT8_ENTRIES * 3] = [
    0xff,0xff,0xff,0xbf,0xbf,0xbf,0xbe,0xbe,0xbe,0xbd,0xbd,0xbd,0xbc,0xbc,0xbc,0xff,0xff,0x00,0xba,0xba,0xba,0xb9,0xb9,0xb9,0xb8,0xb8,0xb8,0xb7,0xb7,0xb7,0xb6,0xb6,
    0xb6,0xb5,0xb5,0xb5,0xb4,0xb4,0xb4,0xb3,0xb3,0xb3,0xb2,0xb2,0xb2,0x00,0x00,0x00,0xb1,0xb1,0xb1,0xb0,0xb0,0xb0,0xaf,0xaf,0xaf,0xae,0xae,0xae,0xad,0xad,0xad,0xac,
    0xac,0xac,0xab,0xab,0xab,0xaa,0xaa,0xaa,0xff,0x00,0xff,0xa9,0xa9,0xa9,0xa8,0xa8,0xa8,0xa7,0xa7,0xa7,0xa6,0xa6,0xa6,0xa5,0xa5,0xa5,0xa4,0xa4,0xa4,0xa3,0xa3,0xa3,
    0xa2,0xa2,0xa2,0xa1,0xa1,0xa1,0xa0,0xa0,0xa0,0xff,0x00,0x00,0x9f,0x9f,0x9f,0x9e,0x9e,0x9e,0x9d,0x9d,0x9d,0x9c,0x9c,0x9c,0x9b,0x9b,0x9b,0x9a,0x9a,0x9a,0xcc,0xcc,
    0xff,0xcc,0xcc,0xcc,0x99,0x99,0x99,0x98,0x98,0x98,0x97,0x97,0x97,0x96,0x96,0x96,0x95,0x95,0x95,0x94,0x94,0x94,0x93,0x93,0x93,0x92,0x92,0x92,0x91,0x91,0x91,0x90,
    0x90,0x90,0x8f,0x8f,0x8f,0x8e,0x8e,0x8e,0x8d,0x8d,0x8d,0x8c,0x8c,0x8c,0x8b,0x8b,0x8b,0x8a,0x8a,0x8a,0x89,0x89,0x89,0x87,0x87,0x87,0x86,0x86,0x86,0x85,0x85,0x85,
    0x84,0x84,0x84,0x83,0x83,0x83,0x82,0x82,0x82,0x81,0x81,0x81,0x80,0x80,0x80,0x7f,0x7f,0x7f,0x7e,0x7e,0x7e,0x7d,0x7d,0x7d,0x7c,0x7c,0x7c,0x7b,0x7b,0x7b,0x7a,0x7a,
    0x7a,0x79,0x79,0x79,0x78,0x78,0x78,0x76,0x76,0x76,0x75,0x75,0x75,0x74,0x74,0x74,0x73,0x73,0x73,0x72,0x72,0x72,0x71,0x71,0x71,0x70,0x70,0x70,0x6f,0x6f,0x6f,0x6e,
    0x6e,0x6e,0x6d,0x6d,0x6d,0x6c,0x6c,0x6c,0x6b,0x6b,0x6b,0x6a,0x6a,0x6a,0x69,0x69,0x69,0x68,0x68,0x68,0x67,0x67,0x67,0x66,0x66,0x66,0x64,0x64,0x64,0x63,0x63,0x63,
    0x62,0x62,0x62,0x61,0x61,0x61,0x60,0x60,0x60,0x5f,0x5f,0x5f,0x5e,0x5e,0x5e,0x5d,0x5d,0x5d,0x5c,0x5c,0x5c,0x5b,0x5b,0x5b,0x5a,0x5a,0x5a,0x59,0x59,0x59,0x58,0x58,
    0x58,0x57,0x57,0x57,0x56,0x56,0x56,0x54,0x54,0x54,0x53,0x53,0x53,0x52,0x52,0x52,0x51,0x51,0x51,0x50,0x50,0x50,0x4f,0x4f,0x4f,0x4e,0x4e,0x4e,0x4d,0x4d,0x4d,0x4c,
    0x4c,0x4c,0x4b,0x4b,0x4b,0x4a,0x4a,0x4a,0x49,0x49,0x49,0x48,0x48,0x48,0x47,0x47,0x47,0x46,0x46,0x46,0x45,0x45,0x45,0x43,0x43,0x43,0x42,0x42,0x42,0x41,0x41,0x41,
    0x40,0x40,0x40,0x3f,0x3f,0x3f,0x3e,0x3e,0x3e,0x3d,0x3d,0x3d,0x3c,0x3c,0x3c,0x3b,0x3b,0x3b,0x3a,0x3a,0x3a,0x39,0x39,0x39,0x38,0x38,0x38,0x37,0x37,0x37,0x36,0x36,
    0x36,0x35,0x35,0x35,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,
    0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,
    0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,
    0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x00,0xff,0xff,0x65,
    0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x00,0xff,0x00,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,
    0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,
    0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x00,0x00,0xff,0x65,0x65,0x65,0x65,0x65,0x65,0x65,
    0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0xdd,0x00,0x00,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,
    0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x00,0xbb,0x00,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,
    0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,0x65,
    0x65,0x65,0x65,0x65,0x65,0xbb,0xbb,0xbb,0x65,0x65,0x65,0x88,0x88,0x88,0x77,0x77,0x77,0x55,0x55,0x55,0x44,0x44,0x44,0x22,0x22,0x22,0x65,0x65,0x65,0x00,0x00,0x00,
];

/// Converts an `appleClut8` palette index into an opaque little-endian BGRA8888 pixel
/// (`0xFFRRGGBB` as `u32`, i.e., `[B, G, R, 0xFF]` in memory on little-endian hosts).
#[inline]
pub fn clut8_to_bgra8888(index: u8) -> u32 {
    let base = (index as usize) * 3;
    let r = APPLE_CLUT8_RGB[base] as u32;
    let g = APPLE_CLUT8_RGB[base + 1] as u32;
    let b = APPLE_CLUT8_RGB[base + 2] as u32;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

/// Finds the nearest `appleClut8` palette index for an `(r, g, b)` color by squared
/// Euclidean distance in RGB space.
pub fn clut8_nearest_index(r: u8, g: u8, b: u8) -> u8 {
    let mut best_idx = 0u8;
    let mut best_dist = u32::MAX;
    for idx in 0..APPLE_CLUT8_ENTRIES {
        let base = idx * 3;
        let dr = (APPLE_CLUT8_RGB[base] as i32) - (r as i32);
        let dg = (APPLE_CLUT8_RGB[base + 1] as i32) - (g as i32);
        let db = (APPLE_CLUT8_RGB[base + 2] as i32) - (b as i32);
        let dist = (dr * dr + dg * dg + db * db) as u32;
        if dist < best_dist {
            best_dist = dist;
            best_idx = idx as u8;
            if dist == 0 {
                break;
            }
        }
    }
    best_idx
}

// ---------------------------------------------------------------------------
// 3. libkern/libkern/OSByteOrder.h
// ---------------------------------------------------------------------------

pub const OS_UNKNOWN_BYTE_ORDER: i32 = 0;
pub const OS_LITTLE_ENDIAN: i32 = 1;
pub const OS_BIG_ENDIAN: i32 = 2;

#[inline]
pub const fn os_host_byte_order() -> i32 {
    if cfg!(target_endian = "little") {
        OS_LITTLE_ENDIAN
    } else if cfg!(target_endian = "big") {
        OS_BIG_ENDIAN
    } else {
        OS_UNKNOWN_BYTE_ORDER
    }
}

#[inline]
pub fn os_read_swap_int16(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_ne_bytes([s[0], s[1]]).swap_bytes())
}
#[inline]
pub fn os_read_swap_int32(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_ne_bytes([s[0], s[1], s[2], s[3]]).swap_bytes())
}
#[inline]
pub fn os_read_swap_int64(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_ne_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]).swap_bytes())
}

#[inline]
fn os_write_bytes(buf: &mut [u8], off: usize, bytes: &[u8]) -> bool {
    let Some(end) = off.checked_add(bytes.len()) else { return false; };
    let Some(s) = buf.get_mut(off..end) else { return false; };
    s.copy_from_slice(bytes);
    true
}
#[inline] pub fn os_write_swap_int16(b: &mut [u8], off: usize, d: u16) -> bool { os_write_bytes(b, off, &d.swap_bytes().to_ne_bytes()) }
#[inline] pub fn os_write_swap_int32(b: &mut [u8], off: usize, d: u32) -> bool { os_write_bytes(b, off, &d.swap_bytes().to_ne_bytes()) }
#[inline] pub fn os_write_swap_int64(b: &mut [u8], off: usize, d: u64) -> bool { os_write_bytes(b, off, &d.swap_bytes().to_ne_bytes()) }
#[inline] pub fn os_read_big_int32(b: &[u8], off: usize) -> Option<u32> { let s = b.get(off..off.checked_add(4)?)?; Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]])) }
#[inline] pub fn os_read_little_int32(b: &[u8], off: usize) -> Option<u32> { let s = b.get(off..off.checked_add(4)?)?; Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]])) }
#[inline] pub fn os_write_big_int32(b: &mut [u8], off: usize, d: u32) -> bool { os_write_bytes(b, off, &d.to_be_bytes()) }
#[inline] pub fn os_write_little_int32(b: &mut [u8], off: usize, d: u32) -> bool { os_write_bytes(b, off, &d.to_le_bytes()) }

// ---------------------------------------------------------------------------
// 4. libkern/libkern/OSDebug.h
// ---------------------------------------------------------------------------

pub const OS_REPORT_BACKTRACE_FRAMES: usize = 4;
pub const OS_PRINT_BACKTRACE_FRAMES: usize = 20;

/// Captured `OSReportWithBacktrace` diagnostic entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsReportRecord {
    pub timestamp_ns: u64,
    pub message: String,
    pub frames: Vec<u64>,
}

/// Rate-limited `OSReportWithBacktrace` diagnostic accumulator.
#[derive(Debug, Clone)]
pub struct OsDebugAccumulator {
    min_interval_ns: u64,
    max_records: usize,
    last_accepted_ns: Option<u64>,
    suppressed_count: u64,
    total_reports: u64,
    records: Vec<OsReportRecord>,
}

impl OsDebugAccumulator {
    pub fn new(min_interval_ns: u64, max_records: usize) -> Self {
        Self {
            min_interval_ns,
            max_records,
            last_accepted_ns: None,
            suppressed_count: 0,
            total_reports: 0,
            records: Vec::new(),
        }
    }

    /// Records a diagnostic message with up to 4 backtrace frames unless rate-limited.
    /// Returns `true` if the report was accepted, `false` if suppressed.
    pub fn report_with_backtrace(
        &mut self,
        timestamp_ns: u64,
        message: &str,
        frames: &[u64],
    ) -> bool {
        self.total_reports = self.total_reports.saturating_add(1);
        if let Some(last) = self.last_accepted_ns {
            if timestamp_ns.saturating_sub(last) < self.min_interval_ns {
                self.suppressed_count = self.suppressed_count.saturating_add(1);
                return false;
            }
        }
        self.last_accepted_ns = Some(timestamp_ns);
        let take = frames.len().min(OS_REPORT_BACKTRACE_FRAMES);
        if self.max_records > 0 {
            if self.records.len() >= self.max_records {
                self.records.remove(0);
            }
            self.records.push(OsReportRecord {
                timestamp_ns,
                message: String::from(message),
                frames: frames[..take].to_vec(),
            });
        }
        true
    }

    #[inline] pub fn records(&self) -> &[OsReportRecord] { &self.records }
    #[inline] pub fn suppressed_count(&self) -> u64 { self.suppressed_count }
    #[inline] pub fn total_reports(&self) -> u64 { self.total_reports }
}

// ---------------------------------------------------------------------------
// 5. libkern/libkern/stack_protector.h
// ---------------------------------------------------------------------------

const DEFAULT_FALLBACK_GUARD: u64 = 0x5A3C_96E1_7B2D_4F00;

/// Failure mode returned by `verify_stack_chk_guard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackChkFailure {
    ExpectedZero,
    Mismatch { expected: u64, observed: u64 },
}

/// Sanitizes a raw `__stack_chk_guard` seed so it always contains a NUL byte in the
/// least-significant byte (mitigating `strcpy`-style overflow bypasses) and is never zero.
#[inline]
pub const fn sanitize_stack_chk_guard(raw: u64) -> u64 {
    let masked = raw & !0xFF;
    if masked == 0 {
        DEFAULT_FALLBACK_GUARD
    } else {
        masked
    }
}

/// Verifies an observed stack canary against the expected `__stack_chk_guard`.
#[inline]
pub const fn verify_stack_chk_guard(expected: u64, observed: u64) -> Result<(), StackChkFailure> {
    if expected == 0 {
        return Err(StackChkFailure::ExpectedZero);
    }
    if expected != observed {
        return Err(StackChkFailure::Mismatch { expected, observed });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. libkern/libkern/zlib.h
// ---------------------------------------------------------------------------

pub const ZLIB_VERSION: &str = "1.2.3";
pub const ZLIB_VERNUM: u32 = 0x1230;

pub const Z_NO_FLUSH: i32 = 0;
pub const Z_PARTIAL_FLUSH: i32 = 1;
pub const Z_SYNC_FLUSH: i32 = 3;
pub const Z_FULL_FLUSH: i32 = 4;
pub const Z_FINISH: i32 = 5;
pub const Z_BLOCK: i32 = 6;

pub const Z_OK: i32 = 0;
pub const Z_STREAM_END: i32 = 1;
pub const Z_NEED_DICT: i32 = 2;
pub const Z_ERRNO: i32 = -1;
pub const Z_STREAM_ERROR: i32 = -2;
pub const Z_DATA_ERROR: i32 = -3;
pub const Z_MEM_ERROR: i32 = -4;
pub const Z_BUF_ERROR: i32 = -5;
pub const Z_VERSION_ERROR: i32 = -6;

pub const Z_NO_COMPRESSION: i32 = 0;
pub const Z_BEST_SPEED: i32 = 1;
pub const Z_BEST_COMPRESSION: i32 = 9;
pub const Z_DEFAULT_COMPRESSION: i32 = -1;

pub const Z_DEFAULT_STRATEGY: i32 = 0;
pub const Z_FILTERED: i32 = 1;
pub const Z_HUFFMAN_ONLY: i32 = 2;
pub const Z_RLE: i32 = 3;
pub const Z_FIXED: i32 = 4;

pub const Z_BINARY: i32 = 0;
pub const Z_TEXT: i32 = 1;
pub const Z_ASCII: i32 = Z_TEXT;
pub const Z_UNKNOWN: i32 = 2;
pub const Z_DEFLATED: i32 = 8;

/// Typed `z_stream` flush mode corresponding to `zlib.h` constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZFlushMode { NoFlush, PartialFlush, SyncFlush, FullFlush, Finish, Block }

impl ZFlushMode {
    pub const fn from_code(code: i32) -> Option<Self> {
        match code {
            Z_NO_FLUSH => Some(Self::NoFlush), Z_PARTIAL_FLUSH => Some(Self::PartialFlush),
            Z_SYNC_FLUSH => Some(Self::SyncFlush), Z_FULL_FLUSH => Some(Self::FullFlush),
            Z_FINISH => Some(Self::Finish), Z_BLOCK => Some(Self::Block), _ => None,
        }
    }
    pub const fn code(self) -> i32 {
        match self {
            Self::NoFlush => Z_NO_FLUSH, Self::PartialFlush => Z_PARTIAL_FLUSH,
            Self::SyncFlush => Z_SYNC_FLUSH, Self::FullFlush => Z_FULL_FLUSH,
            Self::Finish => Z_FINISH, Self::Block => Z_BLOCK,
        }
    }
}

/// Typed `z_stream` return code corresponding to `zlib.h` constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZStreamStatus { Ok, StreamEnd, NeedDict, Errno, StreamError, DataError, MemError, BufError, VersionError }

impl ZStreamStatus {
    pub const fn from_code(code: i32) -> Option<Self> {
        match code {
            Z_OK => Some(Self::Ok), Z_STREAM_END => Some(Self::StreamEnd), Z_NEED_DICT => Some(Self::NeedDict),
            Z_ERRNO => Some(Self::Errno), Z_STREAM_ERROR => Some(Self::StreamError), Z_DATA_ERROR => Some(Self::DataError),
            Z_MEM_ERROR => Some(Self::MemError), Z_BUF_ERROR => Some(Self::BufError), Z_VERSION_ERROR => Some(Self::VersionError),
            _ => None,
        }
    }
    pub const fn code(self) -> i32 {
        match self {
            Self::Ok => Z_OK, Self::StreamEnd => Z_STREAM_END, Self::NeedDict => Z_NEED_DICT,
            Self::Errno => Z_ERRNO, Self::StreamError => Z_STREAM_ERROR, Self::DataError => Z_DATA_ERROR,
            Self::MemError => Z_MEM_ERROR, Self::BufError => Z_BUF_ERROR, Self::VersionError => Z_VERSION_ERROR,
        }
    }
    pub const fn is_error(self) -> bool { self.code() < 0 }
}

/// Minimal safe mirror of `struct z_stream_s` counters and status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZStreamState {
    pub avail_in: u32,
    pub total_in: u64,
    pub avail_out: u32,
    pub total_out: u64,
    pub data_type: i32,
    pub adler: u32,
    pub last_status: ZStreamStatus,
}

impl Default for ZStreamState {
    fn default() -> Self {
        Self { avail_in: 0, total_in: 0, avail_out: 0, total_out: 0, data_type: Z_UNKNOWN, adler: 1, last_status: ZStreamStatus::Ok }
    }
}
