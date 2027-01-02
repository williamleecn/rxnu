#![forbid(unsafe_code)]

//! Microsoft Virtual Hard Disk `VHD` (`conectix` / `cxsparse`, big-endian) and
//! `VHDX` v1 (`[MS-VHDX]`, little-endian + CRC-32C) block-translation wire specs.

/// Legacy `VHD` footer cookie (`b"conectix"`).
pub const VHD_COOKIE: [u8; 8] = *b"conectix";
/// Legacy `VHD` dynamic disk header cookie (`b"cxsparse"`).
pub const VHD_DYN_COOKIE: [u8; 8] = *b"cxsparse";
/// Fixed byte sizes for legacy `VHD` footer and dynamic header.
pub const VHD_FOOTER_SIZE: usize = 512;
pub const VHD_DYN_HEADER_SIZE: usize = 1024;
/// Legacy `VHD` disk types.
pub const VHD_DISK_FIXED: u32 = 2;
pub const VHD_DISK_DYNAMIC: u32 = 3;
pub const VHD_DISK_DIFFERENCING: u32 = 4;
/// Sparse sentinel in a legacy `VHD` Block Allocation Table (`BAT`).
pub const VHD_BAT_SPARSE: u32 = 0xFFFF_FFFF;

/// Modern `VHDX` file identifier signature (`b"vhdxfile"`).
pub const VHDX_FILE_ID_SIG: [u8; 8] = *b"vhdxfile";
/// Modern `VHDX` header signature (`b"head"` LE = `0x6461_6568`).
pub const VHDX_HEADER_SIG: u32 = 0x6461_6568;
/// Modern `VHDX` region table signature (`b"regi"` LE = `0x6967_6572`).
pub const VHDX_REGION_SIG: u32 = 0x6967_6572;
/// Fixed byte size of a `VHDX` header structure.
pub const VHDX_HEADER_SIZE: usize = 4096;

/// Mixed-endian `[MS-VHDX]` BAT Region GUID `2DC27766-F623-4200-9D64-115E9BFD4A08`.
pub const VHDX_REGION_BAT_GUID: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];
/// Mixed-endian `[MS-VHDX]` Metadata Region GUID `8B7CA206-4790-4B9A-B8FE-575F050F886E`.
pub const VHDX_REGION_METADATA_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];

/// `[MS-VHDX]` 64-bit BAT payload block states (bits `0..3`).
pub const VHDX_BAT_STATE_NOT_PRESENT: u8 = 0;
pub const VHDX_BAT_STATE_UNDEFINED: u8 = 1;
pub const VHDX_BAT_STATE_ZERO: u8 = 2;
pub const VHDX_BAT_STATE_UNMAPPED: u8 = 3;
pub const VHDX_BAT_STATE_FULLY_PRESENT: u8 = 6;
pub const VHDX_BAT_STATE_PARTIALLY_PRESENT: u8 = 7;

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

/// Computes the legacy `VHD` one's-complement checksum skipping `[skip_start..skip_start + 4]`.
pub fn vhd_ones_complement_checksum(bytes: &[u8], skip_start: usize) -> u32 {
    let mut sum: u32 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if i >= skip_start && i < skip_start + 4 {
            continue;
        }
        sum = sum.wrapping_add(b as u32);
    }
    !sum
}

/// Legacy `VHD` 512-byte big-endian Footer (`conectix`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhdFooterWire {
    pub cookie: [u8; 8],
    pub features: u32,
    pub file_format_version: u32,
    pub data_offset: u64,
    pub timestamp: u32,
    pub original_size: u64,
    pub current_size: u64,
    pub disk_type: u32,
    pub checksum: u32,
    pub unique_id: [u8; 16],
    pub saved_state: u8,
}

/// Parses and checksum-verifies a 512-byte big-endian `VHD` footer.
pub fn parse_vhd_footer(bytes: &[u8]) -> Option<VhdFooterWire> {
    if bytes.len() < VHD_FOOTER_SIZE || bytes[0..8] != VHD_COOKIE {
        return None;
    }
    let stored_csum = read_be_u32(bytes, 64);
    if stored_csum != vhd_ones_complement_checksum(&bytes[..VHD_FOOTER_SIZE], 64) {
        return None;
    }
    let mut unique_id = [0u8; 16];
    unique_id.copy_from_slice(&bytes[68..84]);
    Some(VhdFooterWire {
        cookie: VHD_COOKIE,
        features: read_be_u32(bytes, 8),
        file_format_version: read_be_u32(bytes, 12),
        data_offset: read_be_u64(bytes, 16),
        timestamp: read_be_u32(bytes, 24),
        original_size: read_be_u64(bytes, 40),
        current_size: read_be_u64(bytes, 48),
        disk_type: read_be_u32(bytes, 60),
        checksum: stored_csum,
        unique_id,
        saved_state: bytes[84],
    })
}

/// Encodes a [`VhdFooterWire`] into a 512-byte big-endian buffer with computed checksum.
pub fn encode_vhd_footer_512(f: &VhdFooterWire) -> [u8; VHD_FOOTER_SIZE] {
    let mut out = [0u8; VHD_FOOTER_SIZE];
    out[0..8].copy_from_slice(&VHD_COOKIE);
    out[8..12].copy_from_slice(&f.features.to_be_bytes());
    out[12..16].copy_from_slice(&f.file_format_version.to_be_bytes());
    out[16..24].copy_from_slice(&f.data_offset.to_be_bytes());
    out[24..28].copy_from_slice(&f.timestamp.to_be_bytes());
    out[40..48].copy_from_slice(&f.original_size.to_be_bytes());
    out[48..56].copy_from_slice(&f.current_size.to_be_bytes());
    out[60..64].copy_from_slice(&f.disk_type.to_be_bytes());
    out[68..84].copy_from_slice(&f.unique_id);
    out[84] = f.saved_state;
    let csum = vhd_ones_complement_checksum(&out, 64);
    out[64..68].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Legacy `VHD` 1024-byte big-endian Dynamic Disk Header (`cxsparse`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhdDynamicHeaderWire {
    pub cookie: [u8; 8],
    pub data_offset: u64,
    pub table_offset: u64,
    pub header_version: u32,
    pub max_table_entries: u32,
    pub block_size: u32,
    pub checksum: u32,
}

/// Parses and checksum-verifies a 1024-byte big-endian `VHD` dynamic header.
pub fn parse_vhd_dynamic_header(bytes: &[u8]) -> Option<VhdDynamicHeaderWire> {
    if bytes.len() < VHD_DYN_HEADER_SIZE || bytes[0..8] != VHD_DYN_COOKIE {
        return None;
    }
    let stored_csum = read_be_u32(bytes, 36);
    if stored_csum != vhd_ones_complement_checksum(&bytes[..VHD_DYN_HEADER_SIZE], 36) {
        return None;
    }
    let block_size = read_be_u32(bytes, 32);
    if block_size == 0 || (block_size % 512) != 0 || !block_size.is_power_of_two() {
        return None;
    }
    Some(VhdDynamicHeaderWire {
        cookie: VHD_DYN_COOKIE,
        data_offset: read_be_u64(bytes, 8),
        table_offset: read_be_u64(bytes, 16),
        header_version: read_be_u32(bytes, 24),
        max_table_entries: read_be_u32(bytes, 28),
        block_size,
        checksum: stored_csum,
    })
}

/// Encodes a [`VhdDynamicHeaderWire`] into a 1024-byte big-endian buffer with computed checksum.
pub fn encode_vhd_dynamic_header_1024(h: &VhdDynamicHeaderWire) -> [u8; VHD_DYN_HEADER_SIZE] {
    let mut out = [0u8; VHD_DYN_HEADER_SIZE];
    out[0..8].copy_from_slice(&VHD_DYN_COOKIE);
    out[8..16].copy_from_slice(&h.data_offset.to_be_bytes());
    out[16..24].copy_from_slice(&h.table_offset.to_be_bytes());
    out[24..28].copy_from_slice(&h.header_version.to_be_bytes());
    out[28..32].copy_from_slice(&h.max_table_entries.to_be_bytes());
    out[32..36].copy_from_slice(&h.block_size.to_be_bytes());
    let csum = vhd_ones_complement_checksum(&out, 36);
    out[36..40].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Result of resolving a guest 512-byte LBA through a dynamic `VHD` BAT + sector bitmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhdSectorMapping {
    Sparse,
    Present { host_byte_offset: u64 },
}

/// Resolves a guest 512-byte LBA through a dynamic `VHD` BAT and MSB-first sector bitmap.
pub fn resolve_vhd_dynamic_lba<F>(
    dyn_hdr: &VhdDynamicHeaderWire,
    bat: &[u32],
    guest_lba: u64,
    read_bitmap_byte: F,
) -> Option<VhdSectorMapping>
where
    F: FnOnce(u64, usize) -> Option<u8>,
{
    let sectors_per_block = (dyn_hdr.block_size / 512) as u64;
    if sectors_per_block == 0 {
        return None;
    }
    let block_idx = usize::try_from(guest_lba / sectors_per_block).ok()?;
    let sector_in_block = guest_lba % sectors_per_block;
    if block_idx >= dyn_hdr.max_table_entries as usize {
        return None;
    }
    let bat_entry = *bat.get(block_idx)?;
    if bat_entry == VHD_BAT_SPARSE {
        return Some(VhdSectorMapping::Sparse);
    }
    let block_start_byte = (bat_entry as u64).checked_mul(512)?;
    let bitmap_bytes = sectors_per_block.div_ceil(8);
    let bitmap_sectors = bitmap_bytes.div_ceil(512);
    let bm_byte_idx = usize::try_from(sector_in_block / 8).ok()?;
    let bm_bit_mask = 0x80u8 >> (sector_in_block % 8);
    let bm_byte = read_bitmap_byte(block_start_byte, bm_byte_idx)?;
    if (bm_byte & bm_bit_mask) == 0 {
        return Some(VhdSectorMapping::Sparse);
    }
    let data_lba = (bat_entry as u64)
        .checked_add(bitmap_sectors)?
        .checked_add(sector_in_block)?;
    Some(VhdSectorMapping::Present {
        host_byte_offset: data_lba.checked_mul(512)?,
    })
}

/// Computes the Castagnoli CRC-32C (`0x82F6_3B78` reflected) used by `[MS-VHDX]`.
pub fn vhdx_crc32c(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Computes CRC-32C over a 4 KiB `VHDX` header with its checksum field (`4..8`) treated as zero.
pub fn vhdx_header_checksum(header_4k: &[u8; VHDX_HEADER_SIZE]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for (i, &orig) in header_4k.iter().enumerate() {
        let b = if (4..8).contains(&i) { 0 } else { orig };
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Decoded 4 KiB `[MS-VHDX]` Header (`head`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhdxHeaderWire {
    pub signature: u32,
    pub checksum: u32,
    pub sequence_number: u64,
    pub file_write_guid: [u8; 16],
    pub data_write_guid: [u8; 16],
    pub log_guid: [u8; 16],
    pub log_version: u16,
    pub version: u16,
    pub log_length: u32,
    pub log_offset: u64,
}

/// Parses and CRC-32C-verifies a 4 KiB `[MS-VHDX]` header.
pub fn parse_vhdx_header(bytes: &[u8]) -> Option<VhdxHeaderWire> {
    if bytes.len() < VHDX_HEADER_SIZE {
        return None;
    }
    let raw: &[u8; VHDX_HEADER_SIZE] = bytes[..VHDX_HEADER_SIZE].try_into().ok()?;
    let signature = read_le_u32(raw, 0);
    if signature != VHDX_HEADER_SIG {
        return None;
    }
    let stored_crc = read_le_u32(raw, 4);
    if stored_crc != vhdx_header_checksum(raw) {
        return None;
    }
    let mut file_write_guid = [0u8; 16];
    file_write_guid.copy_from_slice(&raw[16..32]);
    let mut data_write_guid = [0u8; 16];
    data_write_guid.copy_from_slice(&raw[32..48]);
    let mut log_guid = [0u8; 16];
    log_guid.copy_from_slice(&raw[48..64]);
    Some(VhdxHeaderWire {
        signature,
        checksum: stored_crc,
        sequence_number: read_le_u64(raw, 8),
        file_write_guid,
        data_write_guid,
        log_guid,
        log_version: read_le_u16(raw, 64),
        version: read_le_u16(raw, 66),
        log_length: read_le_u32(raw, 68),
        log_offset: read_le_u64(raw, 72),
    })
}

/// Encodes a [`VhdxHeaderWire`] into a 4 KiB buffer with computed CRC-32C checksum.
pub fn encode_vhdx_header_4k(h: &VhdxHeaderWire) -> [u8; VHDX_HEADER_SIZE] {
    let mut out = [0u8; VHDX_HEADER_SIZE];
    out[0..4].copy_from_slice(&VHDX_HEADER_SIG.to_le_bytes());
    out[8..16].copy_from_slice(&h.sequence_number.to_le_bytes());
    out[16..32].copy_from_slice(&h.file_write_guid);
    out[32..48].copy_from_slice(&h.data_write_guid);
    out[48..64].copy_from_slice(&h.log_guid);
    out[64..66].copy_from_slice(&h.log_version.to_le_bytes());
    out[66..68].copy_from_slice(&h.version.to_le_bytes());
    out[68..72].copy_from_slice(&h.log_length.to_le_bytes());
    out[72..80].copy_from_slice(&h.log_offset.to_le_bytes());
    let crc = vhdx_header_checksum(&out);
    out[4..8].copy_from_slice(&crc.to_le_bytes());
    out
}

/// Decoded 64-bit `[MS-VHDX]` BAT entry (`state` in bits `0..3`, `file_offset_mb` in bits `20..63`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhdxBatEntry {
    pub state: u8,
    pub file_offset_mb: u64,
}

impl VhdxBatEntry {
    #[inline]
    pub const fn decode(raw: u64) -> Self {
        Self {
            state: (raw & 0x7) as u8,
            file_offset_mb: raw >> 20,
        }
    }

    #[inline]
    pub const fn encode(self) -> u64 {
        ((self.state & 0x7) as u64) | (self.file_offset_mb << 20)
    }

    #[inline]
    pub const fn file_offset_bytes(&self) -> u64 {
        self.file_offset_mb << 20
    }
}
