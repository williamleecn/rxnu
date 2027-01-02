#![forbid(unsafe_code)]

//! VMware `VMDK` Hosted Sparse Extent (`KDMV`, 512-byte little-endian header),
//! 2-level Grain Directory (`GD`) -> Grain Table (`GT`) block-translation spec,
//! and VMDK text descriptor parser.

use alloc::string::String;
use alloc::vec::Vec;

/// VMware hosted sparse extent magic (`"KDMV"` LE = `0x564D_444B`).
pub const VMDK_SPARSE_MAGIC: u32 = 0x564D_444B;
/// Supported sparse extent format versions.
pub const VMDK_VERSION_MIN: u32 = 1;
pub const VMDK_VERSION_MAX: u32 = 3;
/// Fixed byte size of the `SparseExtentHeader`.
pub const VMDK_HEADER_SIZE: usize = 512;

/// Sparse extent header flags.
pub const VMDK_FLAG_VALID_NEWLINE_TEST: u32 = 1 << 0;
pub const VMDK_FLAG_REDUNDANT_GD: u32 = 1 << 1;
pub const VMDK_FLAG_COMPRESSED_GRAINS: u32 = 1 << 16;
pub const VMDK_FLAG_HAS_MARKERS: u32 = 1 << 17;

/// Compression algorithms (`compress_algorithm`).
pub const VMDK_COMPRESS_NONE: u16 = 0;
pub const VMDK_COMPRESS_DEFLATE: u16 = 1;

/// Newline corruption detection marker bytes.
pub const VMDK_SINGLE_END_LINE_CHAR: u8 = 0x0A;
pub const VMDK_NON_END_LINE_CHAR: u8 = 0x20;
pub const VMDK_DOUBLE_END_LINE_CHAR1: u8 = 0x0D;
pub const VMDK_DOUBLE_END_LINE_CHAR2: u8 = 0x0A;

/// Sentinel `gd_offset` indicating the Grain Directory is stored at the end (`streamOptimized`).
pub const VMDK_GD_AT_END: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Grain Table Entry (`GTE`) value indicating an unallocated zero grain.
pub const VMDK_GTE_UNALLOCATED: u32 = 0;
/// `streamOptimized` (v3+) GTE value indicating an explicitly zeroed grain.
pub const VMDK_GTE_ZERO: u32 = 1;
/// Default number of 32-bit entries per Grain Table.
pub const VMDK_DEFAULT_NUM_GTES_PER_GT: u32 = 512;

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

/// Decoded 512-byte little-endian VMware `SparseExtentHeader` (`KDMV`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmdkSparseHeaderWire {
    pub magic: u32,
    pub version: u32,
    pub flags: u32,
    pub capacity_sectors: u64,
    pub grain_size_sectors: u64,
    pub descriptor_offset: u64,
    pub descriptor_size: u64,
    pub num_gtes_per_gt: u32,
    pub rgd_offset: u64,
    pub gd_offset: u64,
    pub over_head: u64,
    pub unclean_shutdown: bool,
    pub single_end_line_char: u8,
    pub non_end_line_char: u8,
    pub double_end_line_char1: u8,
    pub double_end_line_char2: u8,
    pub compress_algorithm: u16,
}

impl VmdkSparseHeaderWire {
    /// Validates magic, version (`1..=3`), newline markers, and geometry invariants.
    pub const fn is_valid(&self) -> bool {
        self.magic == VMDK_SPARSE_MAGIC
            && self.version >= VMDK_VERSION_MIN
            && self.version <= VMDK_VERSION_MAX
            && self.grain_size_sectors > 0
            && self.grain_size_sectors.is_power_of_two()
            && self.num_gtes_per_gt > 0
            && self.single_end_line_char == VMDK_SINGLE_END_LINE_CHAR
            && self.non_end_line_char == VMDK_NON_END_LINE_CHAR
            && self.double_end_line_char1 == VMDK_DOUBLE_END_LINE_CHAR1
            && self.double_end_line_char2 == VMDK_DOUBLE_END_LINE_CHAR2
            && (self.compress_algorithm == VMDK_COMPRESS_NONE
                || self.compress_algorithm == VMDK_COMPRESS_DEFLATE)
    }

    #[inline]
    pub const fn has_gd_at_end(&self) -> bool {
        self.gd_offset == VMDK_GD_AT_END
    }

    #[inline]
    pub const fn has_compressed_grains(&self) -> bool {
        (self.flags & VMDK_FLAG_COMPRESSED_GRAINS) != 0
    }
}

/// Parses and validates a 512-byte little-endian `VMDK` `SparseExtentHeader`.
pub fn parse_vmdk_sparse_header(bytes: &[u8]) -> Option<VmdkSparseHeaderWire> {
    if bytes.len() < VMDK_HEADER_SIZE {
        return None;
    }
    let hdr = VmdkSparseHeaderWire {
        magic: read_le_u32(bytes, 0),
        version: read_le_u32(bytes, 4),
        flags: read_le_u32(bytes, 8),
        capacity_sectors: read_le_u64(bytes, 12),
        grain_size_sectors: read_le_u64(bytes, 20),
        descriptor_offset: read_le_u64(bytes, 28),
        descriptor_size: read_le_u64(bytes, 36),
        num_gtes_per_gt: read_le_u32(bytes, 44),
        rgd_offset: read_le_u64(bytes, 48),
        gd_offset: read_le_u64(bytes, 56),
        over_head: read_le_u64(bytes, 64),
        unclean_shutdown: bytes[72] != 0,
        single_end_line_char: bytes[73],
        non_end_line_char: bytes[74],
        double_end_line_char1: bytes[75],
        double_end_line_char2: bytes[76],
        compress_algorithm: read_le_u16(bytes, 77),
    };
    hdr.is_valid().then_some(hdr)
}

/// Encodes a [`VmdkSparseHeaderWire`] into a 512-byte little-endian buffer.
pub fn encode_vmdk_sparse_header_512(h: &VmdkSparseHeaderWire) -> Option<[u8; VMDK_HEADER_SIZE]> {
    if !h.is_valid() {
        return None;
    }
    let mut out = [0u8; VMDK_HEADER_SIZE];
    out[0..4].copy_from_slice(&h.magic.to_le_bytes());
    out[4..8].copy_from_slice(&h.version.to_le_bytes());
    out[8..12].copy_from_slice(&h.flags.to_le_bytes());
    out[12..20].copy_from_slice(&h.capacity_sectors.to_le_bytes());
    out[20..28].copy_from_slice(&h.grain_size_sectors.to_le_bytes());
    out[28..36].copy_from_slice(&h.descriptor_offset.to_le_bytes());
    out[36..44].copy_from_slice(&h.descriptor_size.to_le_bytes());
    out[44..48].copy_from_slice(&h.num_gtes_per_gt.to_le_bytes());
    out[48..56].copy_from_slice(&h.rgd_offset.to_le_bytes());
    out[56..64].copy_from_slice(&h.gd_offset.to_le_bytes());
    out[64..72].copy_from_slice(&h.over_head.to_le_bytes());
    out[72] = h.unclean_shutdown as u8;
    out[73] = h.single_end_line_char;
    out[74] = h.non_end_line_char;
    out[75] = h.double_end_line_char1;
    out[76] = h.double_end_line_char2;
    out[77..79].copy_from_slice(&h.compress_algorithm.to_le_bytes());
    Some(out)
}

/// Result of resolving a guest 512-byte sector LBA through `GD -> GT -> Grain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmdkSectorMapping {
    UnallocatedZero,
    StreamOptimizedZero,
    HostSector { lba: u64 },
}

/// Resolves a guest 512-byte sector LBA via the 2-level Grain Directory (`gd`) and a GT reader.
pub fn resolve_vmdk_sector<F>(
    hdr: &VmdkSparseHeaderWire,
    gd: &[u32],
    guest_lba: u64,
    read_gte: F,
) -> Option<VmdkSectorMapping>
where
    F: FnOnce(u32, usize) -> Option<u32>,
{
    if !hdr.is_valid() || guest_lba >= hdr.capacity_sectors {
        return None;
    }
    let grain_idx = guest_lba / hdr.grain_size_sectors;
    let sec_in_grain = guest_lba % hdr.grain_size_sectors;
    let gtes = hdr.num_gtes_per_gt as u64;
    let gd_idx = usize::try_from(grain_idx / gtes).ok()?;
    let gt_idx = usize::try_from(grain_idx % gtes).ok()?;
    let gt_sector = *gd.get(gd_idx)?;
    if gt_sector == 0 {
        return Some(VmdkSectorMapping::UnallocatedZero);
    }
    let gte = read_gte(gt_sector, gt_idx)?;
    if gte == VMDK_GTE_UNALLOCATED {
        Some(VmdkSectorMapping::UnallocatedZero)
    } else if gte == VMDK_GTE_ZERO && hdr.version >= 3 {
        Some(VmdkSectorMapping::StreamOptimizedZero)
    } else {
        Some(VmdkSectorMapping::HostSector {
            lba: (gte as u64).checked_add(sec_in_grain)?,
        })
    }
}

/// Parsed extent line from a VMDK text descriptor (`RW 4194304 SPARSE "disk.vmdk"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmdkExtentDesc {
    pub access: String,
    pub sectors: u64,
    pub extent_type: String,
    pub filename: String,
}

/// Parsed subset of a VMDK plain-text descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VmdkDescriptor {
    pub version: Option<u32>,
    pub cid: Option<u32>,
    pub parent_cid: Option<u32>,
    pub create_type: Option<String>,
    pub extents: Vec<VmdkExtentDesc>,
}

fn unquote(s: &str) -> &str {
    s.trim()
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .unwrap_or_else(|| s.trim())
}

fn parse_u32_hex_or_dec(s: &str) -> Option<u32> {
    let t = s.trim();
    u32::from_str_radix(t, 16).ok().or_else(|| t.parse::<u32>().ok())
}

/// Parses key-value metadata and `RW`/`RDONLY` extent lines from a VMDK text descriptor.
pub fn parse_vmdk_descriptor_text(text: &str) -> VmdkDescriptor {
    let mut desc = VmdkDescriptor::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "version" => desc.version = val.parse::<u32>().ok(),
                "CID" => desc.cid = parse_u32_hex_or_dec(val),
                "parentCID" => desc.parent_cid = parse_u32_hex_or_dec(val),
                "createType" => desc.create_type = Some(String::from(unquote(val))),
                _ => {}
            }
            continue;
        }
        let mut parts = line.splitn(4, |c: char| c.is_ascii_whitespace());
        if let (Some(access), Some(secs_str), Some(ext_type), Some(fname)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            if (access == "RW" || access == "RDONLY")
                && matches!(ext_type, "SPARSE" | "FLAT" | "VMFS" | "VMFSSPARSE")
            {
                if let Ok(sectors) = secs_str.parse::<u64>() {
                    desc.extents.push(VmdkExtentDesc {
                        access: String::from(access),
                        sectors,
                        extent_type: String::from(ext_type),
                        filename: String::from(unquote(fname)),
                    });
                }
            }
        }
    }
    desc
}
