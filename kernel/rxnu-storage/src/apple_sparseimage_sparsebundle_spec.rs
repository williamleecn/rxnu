#![forbid(unsafe_code)]

//! Apple `DiskImages2` `.sparseimage` (`sprs` v3, 4096-byte big-endian header)
//! and `.sparsebundle` (`Info.plist` + `bands/<hex>`) band-translation specs.

use alloc::format;
use alloc::string::String;

/// Apple `.sparseimage` magic (`b"sprs"` BE = `0x7370_7273`).
pub const APPLE_SPARSEIMAGE_MAGIC: u32 = 0x7370_7273;
/// Apple `.sparseimage` format version 3.
pub const APPLE_SPARSEIMAGE_VERSION_3: u32 = 3;
/// Fixed header size of a `.sparseimage` v3 header.
pub const APPLE_SPARSEIMAGE_HEADER_SIZE: usize = 4096;
/// Byte offset where the inline big-endian `u32` band map starts.
pub const APPLE_SPARSEIMAGE_BAND_MAP_OFFSET: usize = 64;
/// Maximum number of `u32` band indices stored inline inside the 4096-byte header.
pub const APPLE_SPARSEIMAGE_MAX_INLINE_BANDS: usize =
    (APPLE_SPARSEIMAGE_HEADER_SIZE - APPLE_SPARSEIMAGE_BAND_MAP_OFFSET) / 4;

/// Canonical `.sparsebundle` `Info.plist` identifiers and defaults.
pub const SPARSEBUNDLE_PACKAGE_TYPE: &str = "BNDL";
pub const SPARSEBUNDLE_BUNDLE_TYPE: &str = "com.apple.diskimage.sparsebundle";
pub const SPARSEBUNDLE_DEFAULT_BAND_SIZE: u64 = 8 * 1024 * 1024;

#[inline]
fn read_be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_be_u64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

/// Decoded Apple `.sparseimage` v3 (`sprs`) 4096-byte header metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparseImageHeaderWire {
    pub magic: u32,
    pub version: u32,
    pub sectors_per_band: u32,
    pub flags: u32,
    pub total_sectors_low32: u32,
    pub next_header_offset: u64,
    pub total_sectors_64: u64,
}

impl SparseImageHeaderWire {
    /// Returns the effective total virtual 512-byte sector count.
    #[inline]
    pub const fn effective_total_sectors(&self) -> u64 {
        if self.total_sectors_64 != 0 {
            self.total_sectors_64
        } else {
            self.total_sectors_low32 as u64
        }
    }

    /// Returns the band size in bytes (`sectors_per_band * 512`).
    #[inline]
    pub const fn band_size_bytes(&self) -> Option<u64> {
        (self.sectors_per_band as u64).checked_mul(512)
    }

    /// Validates magic, version 3, and non-zero power-of-two band geometry.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.magic == APPLE_SPARSEIMAGE_MAGIC
            && self.version == APPLE_SPARSEIMAGE_VERSION_3
            && self.sectors_per_band > 0
            && self.sectors_per_band.is_power_of_two()
    }
}

/// Parses and validates a 4096-byte big-endian `.sparseimage` v3 header.
pub fn parse_sparseimage_header_4k(bytes: &[u8]) -> Option<SparseImageHeaderWire> {
    if bytes.len() < APPLE_SPARSEIMAGE_HEADER_SIZE {
        return None;
    }
    let hdr = SparseImageHeaderWire {
        magic: read_be_u32(bytes, 0),
        version: read_be_u32(bytes, 4),
        sectors_per_band: read_be_u32(bytes, 8),
        flags: read_be_u32(bytes, 12),
        total_sectors_low32: read_be_u32(bytes, 16),
        next_header_offset: read_be_u64(bytes, 20),
        total_sectors_64: read_be_u64(bytes, 28),
    };
    hdr.is_valid().then_some(hdr)
}

/// Extracts a slice of inline `u32` band-map entries (`[64..4096]`) from a 4096-byte header.
pub fn parse_sparseimage_inline_band_map(bytes: &[u8], count: usize) -> Option<alloc::vec::Vec<u32>> {
    if bytes.len() < APPLE_SPARSEIMAGE_HEADER_SIZE || count > APPLE_SPARSEIMAGE_MAX_INLINE_BANDS {
        return None;
    }
    let mut out = alloc::vec::Vec::with_capacity(count);
    for i in 0..count {
        let off = APPLE_SPARSEIMAGE_BAND_MAP_OFFSET + i * 4;
        out.push(read_be_u32(bytes, off));
    }
    Some(out)
}

/// Encodes a [`SparseImageHeaderWire`] and inline `band_map` into a 4096-byte BE buffer.
pub fn encode_sparseimage_header_4k(
    hdr: &SparseImageHeaderWire,
    band_map: &[u32],
) -> Option<[u8; APPLE_SPARSEIMAGE_HEADER_SIZE]> {
    if !hdr.is_valid() || band_map.len() > APPLE_SPARSEIMAGE_MAX_INLINE_BANDS {
        return None;
    }
    let mut out = [0u8; APPLE_SPARSEIMAGE_HEADER_SIZE];
    out[0..4].copy_from_slice(&hdr.magic.to_be_bytes());
    out[4..8].copy_from_slice(&hdr.version.to_be_bytes());
    out[8..12].copy_from_slice(&hdr.sectors_per_band.to_be_bytes());
    out[12..16].copy_from_slice(&hdr.flags.to_be_bytes());
    out[16..20].copy_from_slice(&hdr.total_sectors_low32.to_be_bytes());
    out[20..28].copy_from_slice(&hdr.next_header_offset.to_be_bytes());
    out[28..36].copy_from_slice(&hdr.total_sectors_64.to_be_bytes());
    for (i, &phys_band) in band_map.iter().enumerate() {
        let off = APPLE_SPARSEIMAGE_BAND_MAP_OFFSET + i * 4;
        out[off..off + 4].copy_from_slice(&phys_band.to_be_bytes());
    }
    Some(out)
}

/// Result of resolving a guest 512-byte LBA through a `.sparseimage` band map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SparseBandMapping {
    UnallocatedZero,
    Allocated { host_byte_offset: u64 },
}

/// Resolves `guest_lba` using the `.sparseimage` v3 formula:
/// `host_byte_offset = 4096 + (k - 1) * (sectors_per_band * 512) + (in_band_sector * 512)`.
pub fn resolve_sparseimage_lba(
    hdr: &SparseImageHeaderWire,
    band_map: &[u32],
    guest_lba: u64,
) -> Option<SparseBandMapping> {
    if !hdr.is_valid() || guest_lba >= hdr.effective_total_sectors() {
        return None;
    }
    let spb = hdr.sectors_per_band as u64;
    let band_idx = usize::try_from(guest_lba / spb).ok()?;
    let in_band_sector = guest_lba % spb;
    let k = *band_map.get(band_idx)?;
    if k == 0 {
        return Some(SparseBandMapping::UnallocatedZero);
    }
    let band_bytes = hdr.band_size_bytes()?;
    let phys_off = (k as u64 - 1).checked_mul(band_bytes)?;
    let in_band_off = in_band_sector.checked_mul(512)?;
    let host_byte_offset = (APPLE_SPARSEIMAGE_HEADER_SIZE as u64)
        .checked_add(phys_off)?
        .checked_add(in_band_off)?;
    Some(SparseBandMapping::Allocated { host_byte_offset })
}

/// Parsed geometry from an Apple `.sparsebundle` `Info.plist`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparseBundleInfoSpec {
    pub band_size_bytes: u64,
    pub total_size_bytes: u64,
}

impl SparseBundleInfoSpec {
    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.band_size_bytes >= 512 && self.band_size_bytes.is_power_of_two()
    }
}

fn extract_plist_integer(xml: &str, key: &str) -> Option<u64> {
    let needle = format!("<key>{key}</key>");
    let start = xml.find(&needle)? + needle.len();
    let rest = &xml[start..];
    let int_start = rest.find("<integer>")? + "<integer>".len();
    let int_rest = &rest[int_start..];
    let int_end = int_rest.find("</integer>")?;
    int_rest[..int_end].trim().parse::<u64>().ok()
}

/// Lightweight parser for `.sparsebundle` XML `Info.plist`.
pub fn parse_sparsebundle_info_xml(xml: &str) -> Option<SparseBundleInfoSpec> {
    if !xml.contains(SPARSEBUNDLE_BUNDLE_TYPE) && !xml.contains(SPARSEBUNDLE_PACKAGE_TYPE) {
        return None;
    }
    let band_size_bytes = extract_plist_integer(xml, "band-size")?;
    let total_size_bytes = extract_plist_integer(xml, "size")?;
    let spec = SparseBundleInfoSpec {
        band_size_bytes,
        total_size_bytes,
    };
    spec.is_valid().then_some(spec)
}

/// Resolved `.sparsebundle` band path and intra-band byte geometry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparseBundleLbaMapping {
    pub band_index: u64,
    pub band_rel_path: String,
    pub byte_offset_in_band: u64,
    pub max_contiguous_bytes_in_band: u64,
}

/// Resolves a 512-byte guest LBA to a `.sparsebundle` band file (`bands/<lowercase_hex>`).
pub fn resolve_sparsebundle_lba(
    spec: &SparseBundleInfoSpec,
    lba_512: u64,
) -> Option<SparseBundleLbaMapping> {
    if !spec.is_valid() {
        return None;
    }
    let byte_off = lba_512.checked_mul(512)?;
    if byte_off >= spec.total_size_bytes {
        return None;
    }
    let band_index = byte_off / spec.band_size_bytes;
    let byte_offset_in_band = byte_off % spec.band_size_bytes;
    let remaining_in_band = spec.band_size_bytes - byte_offset_in_band;
    let remaining_in_disk = spec.total_size_bytes - byte_off;
    Some(SparseBundleLbaMapping {
        band_index,
        band_rel_path: format!("bands/{band_index:x}"),
        byte_offset_in_band,
        max_contiguous_bytes_in_band: remaining_in_band.min(remaining_in_disk),
    })
}
