#![forbid(unsafe_code)]

//! Parallels Expanding Disk v2 (`.hds` / `.hdd`: `"WithoutFreeSpace"` / `"WithouFreSpacExt"`)
//! and Classic Apple Disk Copy 4.2 `.img` (84-byte BE header + cyclical ROR-1 checksum) codecs.

/// Parallels v2 disk header magic strings (16 bytes).
pub const PARALLELS_MAGIC_V2: [u8; 16] = *b"WithoutFreeSpace";
pub const PARALLELS_MAGIC_EXT: [u8; 16] = *b"WithouFreSpacExt";
/// Fixed header size of a Parallels v2 image header.
pub const PARALLELS_HEADER_SIZE: usize = 64;
/// Parallels format version 2.
pub const PARALLELS_VERSION_2: u32 = 2;
/// Marker written to `in_use` while an image is actively opened for writes.
pub const PARALLELS_IN_USE_MAGIC: u32 = 0x746F_6E59;

/// Classic Apple Disk Copy 4.2 header size and `private_word` magic.
pub const DC42_HEADER_SIZE: usize = 84;
pub const DC42_PRIVATE_WORD: u16 = 0x0100;
/// Common Disk Copy 4.2 `format_byte` encodings.
pub const DC42_FORMAT_MFM_720K: u8 = 0x12;
pub const DC42_FORMAT_GCR_800K: u8 = 0x22;
pub const DC42_FORMAT_MFM_1440K: u8 = 0x24;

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

#[inline]
fn read_be_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

#[inline]
fn read_be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Decoded 64-byte little-endian Parallels Expanding Disk v2 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParallelsHeader {
    pub magic: [u8; 16],
    pub version: u32,
    pub heads: u32,
    pub cylinders: u32,
    /// Cluster size in 512-byte sectors.
    pub tracks: u32,
    pub bat_entries: u32,
    pub nb_sectors: u64,
    pub in_use: u32,
    pub data_off: u32,
}

impl ParallelsHeader {
    #[inline]
    pub const fn is_extended_magic(&self) -> bool {
        let mut i = 0;
        while i < 16 {
            if self.magic[i] != PARALLELS_MAGIC_EXT[i] {
                return false;
            }
            i += 1;
        }
        true
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        let mut v2 = true;
        let mut ext = true;
        let mut i = 0;
        while i < 16 {
            if self.magic[i] != PARALLELS_MAGIC_V2[i] {
                v2 = false;
            }
            if self.magic[i] != PARALLELS_MAGIC_EXT[i] {
                ext = false;
            }
            i += 1;
        }
        (v2 || ext) && self.version == PARALLELS_VERSION_2 && self.tracks > 0
    }
}

/// Parses and validates a 64-byte little-endian Parallels v2 header.
pub fn parse_parallels_header_64(bytes: &[u8]) -> Option<ParallelsHeader> {
    if bytes.len() < PARALLELS_HEADER_SIZE {
        return None;
    }
    let mut magic = [0u8; 16];
    magic.copy_from_slice(&bytes[0..16]);
    let hdr = ParallelsHeader {
        magic,
        version: read_le_u32(bytes, 16),
        heads: read_le_u32(bytes, 20),
        cylinders: read_le_u32(bytes, 24),
        tracks: read_le_u32(bytes, 28),
        bat_entries: read_le_u32(bytes, 32),
        nb_sectors: read_le_u64(bytes, 36),
        in_use: read_le_u32(bytes, 44),
        data_off: read_le_u32(bytes, 48),
    };
    hdr.is_valid().then_some(hdr)
}

/// Encodes a [`ParallelsHeader`] into a 64-byte little-endian buffer.
pub fn encode_parallels_header_64(h: &ParallelsHeader) -> Option<[u8; PARALLELS_HEADER_SIZE]> {
    if !h.is_valid() {
        return None;
    }
    let mut out = [0u8; PARALLELS_HEADER_SIZE];
    out[0..16].copy_from_slice(&h.magic);
    out[16..20].copy_from_slice(&h.version.to_le_bytes());
    out[20..24].copy_from_slice(&h.heads.to_le_bytes());
    out[24..28].copy_from_slice(&h.cylinders.to_le_bytes());
    out[28..32].copy_from_slice(&h.tracks.to_le_bytes());
    out[32..36].copy_from_slice(&h.bat_entries.to_le_bytes());
    out[36..44].copy_from_slice(&h.nb_sectors.to_le_bytes());
    out[44..48].copy_from_slice(&h.in_use.to_le_bytes());
    out[48..52].copy_from_slice(&h.data_off.to_le_bytes());
    Some(out)
}

/// Resolved host mapping for a Parallels virtual 512-byte LBA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParallelsSectorMapping {
    SparseZero,
    Allocated { host_byte_offset: u64 },
}

/// Resolves a virtual 512-byte LBA through a Parallels v2 BAT (`0` = unallocated sparse cluster).
pub fn resolve_parallels_lba(
    hdr: &ParallelsHeader,
    bat: &[u32],
    guest_lba: u64,
) -> Option<ParallelsSectorMapping> {
    if !hdr.is_valid() || guest_lba >= hdr.nb_sectors {
        return None;
    }
    let cluster_secs = hdr.tracks as u64;
    let cluster_idx = usize::try_from(guest_lba / cluster_secs).ok()?;
    let sec_in_cluster = guest_lba % cluster_secs;
    if cluster_idx >= hdr.bat_entries as usize {
        return None;
    }
    let bat_val = *bat.get(cluster_idx)?;
    if bat_val == 0 {
        return Some(ParallelsSectorMapping::SparseZero);
    }
    let base_lba = if hdr.is_extended_magic() {
        (hdr.data_off as u64).checked_add((bat_val as u64).checked_mul(cluster_secs)?)?
    } else {
        bat_val as u64
    };
    let host_lba = base_lba.checked_add(sec_in_cluster)?;
    Some(ParallelsSectorMapping::Allocated {
        host_byte_offset: host_lba.checked_mul(512)?,
    })
}

/// Decoded Classic Apple Disk Copy 4.2 `.img` 84-byte big-endian header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskCopy42Header {
    pub name_len: u8,
    pub name_bytes: [u8; 63],
    pub data_size: u32,
    pub tag_size: u32,
    pub data_checksum: u32,
    pub tag_checksum: u32,
    pub disk_format: u8,
    pub format_byte: u8,
    pub private_word: u16,
}

impl DiskCopy42Header {
    pub fn volume_name_str(&self) -> &str {
        let len = (self.name_len as usize).min(63);
        core::str::from_utf8(&self.name_bytes[..len]).unwrap_or("")
    }
}

/// Computes the Classic Apple Disk Copy 4.2 cyclical ROR-1 `u32` checksum over big-endian `u16` words.
pub fn dc42_checksum(bytes: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    for chunk in bytes.chunks_exact(2) {
        let w = u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        sum = sum.wrapping_add(w).rotate_right(1);
    }
    sum
}

/// Parses an 84-byte big-endian Apple Disk Copy 4.2 header.
pub fn parse_dc42_header_84(bytes: &[u8]) -> Option<DiskCopy42Header> {
    if bytes.len() < DC42_HEADER_SIZE {
        return None;
    }
    let name_len = bytes[0];
    let private_word = read_be_u16(bytes, 82);
    if name_len > 63 || private_word != DC42_PRIVATE_WORD {
        return None;
    }
    let mut name_bytes = [0u8; 63];
    name_bytes.copy_from_slice(&bytes[1..64]);
    Some(DiskCopy42Header {
        name_len,
        name_bytes,
        data_size: read_be_u32(bytes, 64),
        tag_size: read_be_u32(bytes, 68),
        data_checksum: read_be_u32(bytes, 72),
        tag_checksum: read_be_u32(bytes, 76),
        disk_format: bytes[80],
        format_byte: bytes[81],
        private_word,
    })
}

/// Encodes a [`DiskCopy42Header`] into an 84-byte big-endian buffer.
pub fn encode_dc42_header_84(h: &DiskCopy42Header) -> Option<[u8; DC42_HEADER_SIZE]> {
    if h.name_len > 63 || h.private_word != DC42_PRIVATE_WORD {
        return None;
    }
    let mut out = [0u8; DC42_HEADER_SIZE];
    out[0] = h.name_len;
    out[1..64].copy_from_slice(&h.name_bytes);
    out[64..68].copy_from_slice(&h.data_size.to_be_bytes());
    out[68..72].copy_from_slice(&h.tag_size.to_be_bytes());
    out[72..76].copy_from_slice(&h.data_checksum.to_be_bytes());
    out[76..80].copy_from_slice(&h.tag_checksum.to_be_bytes());
    out[80] = h.disk_format;
    out[81] = h.format_byte;
    out[82..84].copy_from_slice(&h.private_word.to_be_bytes());
    Some(out)
}

/// Builds a complete checksum-verified Disk Copy 4.2 `.img` buffer from metadata, data, and optional tags.
pub fn build_dc42_image(
    volume_name: &str,
    disk_format: u8,
    format_byte: u8,
    data: &[u8],
    tags: &[u8],
) -> Option<alloc::vec::Vec<u8>> {
    let name_b = volume_name.as_bytes();
    if name_b.len() > 63 {
        return None;
    }
    let mut name_bytes = [0u8; 63];
    name_bytes[..name_b.len()].copy_from_slice(name_b);
    let hdr = DiskCopy42Header {
        name_len: name_b.len() as u8,
        name_bytes,
        data_size: u32::try_from(data.len()).ok()?,
        tag_size: u32::try_from(tags.len()).ok()?,
        data_checksum: dc42_checksum(data),
        tag_checksum: dc42_checksum(tags),
        disk_format,
        format_byte,
        private_word: DC42_PRIVATE_WORD,
    };
    let mut out = alloc::vec::Vec::with_capacity(DC42_HEADER_SIZE + data.len() + tags.len());
    out.extend_from_slice(&encode_dc42_header_84(&hdr)?);
    out.extend_from_slice(data);
    out.extend_from_slice(tags);
    Some(out)
}

/// Parses and verifies both `data_checksum` and `tag_checksum` of a Disk Copy 4.2 `.img`.
pub fn verify_dc42_image(img: &[u8]) -> Option<DiskCopy42Header> {
    let hdr = parse_dc42_header_84(img)?;
    let data_end = DC42_HEADER_SIZE.checked_add(hdr.data_size as usize)?;
    let tag_end = data_end.checked_add(hdr.tag_size as usize)?;
    if img.len() < tag_end {
        return None;
    }
    let data = &img[DC42_HEADER_SIZE..data_end];
    let tags = &img[data_end..tag_end];
    if dc42_checksum(data) != hdr.data_checksum {
        return None;
    }
    if hdr.tag_size > 0 && dc42_checksum(tags) != hdr.tag_checksum {
        return None;
    }
    Some(hdr)
}
