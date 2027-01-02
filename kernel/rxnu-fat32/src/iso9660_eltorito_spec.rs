#![forbid(unsafe_code)]

//! ECMA-119 / ISO 9660 (`CD001`, 2048-byte logical blocks starting at sector 16)
//! volume descriptors, both-endian integer codecs, directory record parser, and
//! El Torito Boot Catalog parser/builder.

use alloc::vec::Vec;

/// ISO 9660 logical block size in bytes.
pub const ISO9660_BLOCK_SIZE: usize = 2048;
/// Logical block index where the Volume Descriptor Set begins.
pub const ISO9660_VD_START_SECTOR: u32 = 16;
/// Standard identifier in bytes `[1..6]` of every ECMA-119 volume descriptor.
pub const ISO9660_STANDARD_ID: &[u8; 5] = b"CD001";

pub const ISO9660_VD_TYPE_BOOT_RECORD: u8 = 0;
pub const ISO9660_VD_TYPE_PRIMARY: u8 = 1;
pub const ISO9660_VD_TYPE_TERMINATOR: u8 = 255;

pub const EL_TORITO_BOOT_SYSTEM_ID: &[u8] = b"EL TORITO SPECIFICATION";
pub const EL_TORITO_VALIDATION_HEADER_ID: u8 = 0x01;
pub const EL_TORITO_VALIDATION_KEY: [u8; 2] = [0x55, 0xAA];
pub const EL_TORITO_BOOTABLE: u8 = 0x88;
pub const EL_TORITO_NON_BOOTABLE: u8 = 0x00;

pub const EL_TORITO_PLATFORM_X86: u8 = 0x00;
pub const EL_TORITO_PLATFORM_PPC: u8 = 0x01;
pub const EL_TORITO_PLATFORM_MAC: u8 = 0x02;
pub const EL_TORITO_PLATFORM_EFI: u8 = 0xEF;

pub const EL_TORITO_SECTION_MORE: u8 = 0x90;
pub const EL_TORITO_SECTION_FINAL: u8 = 0x91;

pub const ISO_DIR_FLAG_HIDDEN: u8 = 0x01;
pub const ISO_DIR_FLAG_DIRECTORY: u8 = 0x02;

/// Parses an ECMA-119 both-endian 16-bit integer (4 bytes: LE followed by BE).
#[inline]
pub fn parse_both_endian_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let le = u16::from_le_bytes([bytes[0], bytes[1]]);
    let be = u16::from_be_bytes([bytes[2], bytes[3]]);
    (le == be).then_some(le)
}

/// Encodes a 16-bit integer into ECMA-119 both-endian 4-byte format (LE || BE).
#[inline]
pub fn encode_both_endian_u16(val: u16) -> [u8; 4] {
    let le = val.to_le_bytes();
    let be = val.to_be_bytes();
    [le[0], le[1], be[0], be[1]]
}

/// Parses an ECMA-119 both-endian 32-bit integer (8 bytes: LE followed by BE).
#[inline]
pub fn parse_both_endian_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 8 {
        return None;
    }
    let le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let be = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    (le == be).then_some(le)
}

/// Encodes a 32-bit integer into ECMA-119 both-endian 8-byte format (LE || BE).
#[inline]
pub fn encode_both_endian_u32(val: u32) -> [u8; 8] {
    let le = val.to_le_bytes();
    let be = val.to_be_bytes();
    [le[0], le[1], le[2], le[3], be[0], be[1], be[2], be[3]]
}

fn copy_padded_ascii<const N: usize>(src: &[u8], pad: u8) -> [u8; N] {
    let mut out = [pad; N];
    let n = src.len().min(N);
    out[..n].copy_from_slice(&src[..n]);
    out
}

fn trim_ascii_right(buf: &[u8]) -> &str {
    let end = buf.iter().rposition(|&b| b != b' ' && b != 0).map_or(0, |i| i + 1);
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

/// Common 7-byte header of an ECMA-119 Volume Descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsoVolumeDescriptorHeader {
    pub vd_type: u8,
    pub id: [u8; 5],
    pub version: u8,
}

/// Parses and validates the 7-byte header (`CD001`, version `1`) of a volume descriptor.
pub fn parse_vd_header(block: &[u8]) -> Option<IsoVolumeDescriptorHeader> {
    if block.len() < 7 || &block[1..6] != ISO9660_STANDARD_ID || block[6] != 1 {
        return None;
    }
    Some(IsoVolumeDescriptorHeader { vd_type: block[0], id: *ISO9660_STANDARD_ID, version: block[6] })
}

/// Returns `true` if `block` is a valid ECMA-119 Volume Descriptor Set Terminator (`type=255`).
pub fn is_vd_terminator(block: &[u8]) -> bool {
    parse_vd_header(block).is_some_and(|h| h.vd_type == ISO9660_VD_TYPE_TERMINATOR)
}

/// Encodes a 2048-byte Volume Descriptor Set Terminator (`type=255`, `CD001`, version `1`).
pub fn encode_vd_terminator_2048() -> [u8; ISO9660_BLOCK_SIZE] {
    let mut out = [0u8; ISO9660_BLOCK_SIZE];
    out[0] = ISO9660_VD_TYPE_TERMINATOR;
    out[1..6].copy_from_slice(ISO9660_STANDARD_ID);
    out[6] = 1;
    out
}

/// Parsed ECMA-119 Primary Volume Descriptor (`type=1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsoPrimaryVolumeDescriptor {
    pub system_id: [u8; 32],
    pub volume_id: [u8; 32],
    pub volume_space_size: u32,
    pub volume_set_size: u16,
    pub volume_sequence_number: u16,
    pub logical_block_size: u16,
    pub path_table_size: u32,
    pub root_dir_record: [u8; 34],
}

impl IsoPrimaryVolumeDescriptor {
    pub fn system_id_str(&self) -> &str {
        trim_ascii_right(&self.system_id)
    }

    pub fn volume_id_str(&self) -> &str {
        trim_ascii_right(&self.volume_id)
    }
}

/// Parses an ECMA-119 Primary Volume Descriptor from a 2048-byte block.
pub fn parse_pvd(block: &[u8]) -> Option<IsoPrimaryVolumeDescriptor> {
    if block.len() < ISO9660_BLOCK_SIZE {
        return None;
    }
    let hdr = parse_vd_header(block)?;
    if hdr.vd_type != ISO9660_VD_TYPE_PRIMARY {
        return None;
    }
    let mut system_id = [0u8; 32];
    system_id.copy_from_slice(&block[8..40]);
    let mut volume_id = [0u8; 32];
    volume_id.copy_from_slice(&block[40..72]);
    let mut root_dir_record = [0u8; 34];
    root_dir_record.copy_from_slice(&block[156..190]);

    Some(IsoPrimaryVolumeDescriptor {
        system_id,
        volume_id,
        volume_space_size: parse_both_endian_u32(&block[80..88])?,
        volume_set_size: parse_both_endian_u16(&block[120..124])?,
        volume_sequence_number: parse_both_endian_u16(&block[124..128])?,
        logical_block_size: parse_both_endian_u16(&block[128..132])?,
        path_table_size: parse_both_endian_u32(&block[132..140])?,
        root_dir_record,
    })
}

/// Encodes an [`IsoPrimaryVolumeDescriptor`] into a 2048-byte block.
pub fn encode_pvd_2048(pvd: &IsoPrimaryVolumeDescriptor) -> [u8; ISO9660_BLOCK_SIZE] {
    let mut out = [0u8; ISO9660_BLOCK_SIZE];
    out[0] = ISO9660_VD_TYPE_PRIMARY;
    out[1..6].copy_from_slice(ISO9660_STANDARD_ID);
    out[6] = 1;
    out[8..40].copy_from_slice(&pvd.system_id);
    out[40..72].copy_from_slice(&pvd.volume_id);
    out[80..88].copy_from_slice(&encode_both_endian_u32(pvd.volume_space_size));
    out[120..124].copy_from_slice(&encode_both_endian_u16(pvd.volume_set_size));
    out[124..128].copy_from_slice(&encode_both_endian_u16(pvd.volume_sequence_number));
    out[128..132].copy_from_slice(&encode_both_endian_u16(pvd.logical_block_size));
    out[132..140].copy_from_slice(&encode_both_endian_u32(pvd.path_table_size));
    out[156..190].copy_from_slice(&pvd.root_dir_record);
    out
}

/// Parsed El Torito Boot Record Volume Descriptor (`type=0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsoBootRecordVolume {
    pub boot_system_id: [u8; 32],
    pub boot_id: [u8; 32],
    pub boot_catalog_lba: u32,
}

impl IsoBootRecordVolume {
    pub fn is_el_torito(&self) -> bool {
        self.boot_system_id.starts_with(EL_TORITO_BOOT_SYSTEM_ID)
    }
}

/// Parses an El Torito Boot Record Volume Descriptor (`type=0`) from a 2048-byte block.
pub fn parse_boot_record(block: &[u8]) -> Option<IsoBootRecordVolume> {
    if block.len() < ISO9660_BLOCK_SIZE {
        return None;
    }
    let hdr = parse_vd_header(block)?;
    if hdr.vd_type != ISO9660_VD_TYPE_BOOT_RECORD {
        return None;
    }
    let mut boot_system_id = [0u8; 32];
    boot_system_id.copy_from_slice(&block[7..39]);
    let mut boot_id = [0u8; 32];
    boot_id.copy_from_slice(&block[39..71]);
    let boot_catalog_lba = u32::from_le_bytes([block[71], block[72], block[73], block[74]]);
    Some(IsoBootRecordVolume {
        boot_system_id,
        boot_id,
        boot_catalog_lba,
    })
}

/// Encodes an El Torito Boot Record Volume Descriptor into a 2048-byte block.
pub fn encode_boot_record_2048(boot_catalog_lba: u32) -> [u8; ISO9660_BLOCK_SIZE] {
    let mut out = [0u8; ISO9660_BLOCK_SIZE];
    out[0] = ISO9660_VD_TYPE_BOOT_RECORD;
    out[1..6].copy_from_slice(ISO9660_STANDARD_ID);
    out[6] = 1;
    out[7..39].copy_from_slice(&copy_padded_ascii::<32>(EL_TORITO_BOOT_SYSTEM_ID, 0));
    out[71..75].copy_from_slice(&boot_catalog_lba.to_le_bytes());
    out
}

/// Parsed ISO 9660 Directory Record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsoDirRecord {
    pub record_len: u8,
    pub ext_attr_len: u8,
    pub extent_lba: u32,
    pub data_len: u32,
    pub file_flags: u8,
    pub file_unit_size: u8,
    pub interleave_gap_size: u8,
    pub vol_seq_number: u16,
    pub name_bytes: Vec<u8>,
}

impl IsoDirRecord {
    #[inline]
    pub const fn is_dir(&self) -> bool {
        (self.file_flags & ISO_DIR_FLAG_DIRECTORY) != 0
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name_bytes).unwrap_or("")
    }
}

/// Parses one ISO 9660 Directory Record from the front of `bytes`, returning `(record, record_len)`.
pub fn parse_iso_dir_record(bytes: &[u8]) -> Option<(IsoDirRecord, usize)> {
    if bytes.is_empty() {
        return None;
    }
    let len = bytes[0] as usize;
    if len < 34 || len > bytes.len() {
        return None;
    }
    let name_len = bytes[32] as usize;
    let name_end = 33usize.checked_add(name_len)?;
    if name_end > len {
        return None;
    }
    let rec = IsoDirRecord {
        record_len: bytes[0],
        ext_attr_len: bytes[1],
        extent_lba: parse_both_endian_u32(&bytes[2..10])?,
        data_len: parse_both_endian_u32(&bytes[10..18])?,
        file_flags: bytes[25],
        file_unit_size: bytes[26],
        interleave_gap_size: bytes[27],
        vol_seq_number: parse_both_endian_u16(&bytes[28..32])?,
        name_bytes: bytes[33..name_end].to_vec(),
    };
    Some((rec, len))
}

/// Encodes an [`IsoDirRecord`] into its even-length ECMA-119 wire bytes.
pub fn encode_iso_dir_record(rec: &IsoDirRecord) -> Vec<u8> {
    let name_len = rec.name_bytes.len().min(u8::MAX as usize);
    let mut total = 33 + name_len;
    if total % 2 != 0 {
        total += 1;
    }
    let mut out = alloc::vec![0u8; total];
    out[0] = total as u8;
    out[1] = rec.ext_attr_len;
    out[2..10].copy_from_slice(&encode_both_endian_u32(rec.extent_lba));
    out[10..18].copy_from_slice(&encode_both_endian_u32(rec.data_len));
    out[25] = rec.file_flags;
    out[26] = rec.file_unit_size;
    out[27] = rec.interleave_gap_size;
    out[28..32].copy_from_slice(&encode_both_endian_u16(rec.vol_seq_number));
    out[32] = name_len as u8;
    out[33..33 + name_len].copy_from_slice(&rec.name_bytes[..name_len]);
    out
}

/// El Torito Boot Catalog Validation Entry (32 bytes, `header_id = 0x01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElToritoValidationEntry {
    pub header_id: u8,
    pub platform_id: u8,
    pub id_string: [u8; 24],
    pub checksum: u16,
    pub key_bytes: [u8; 2],
}

/// Computes the 16-bit wrapping sum over all 16 little-endian words of a 32-byte entry.
/// A valid El Torito Validation Entry sums to `0`.
pub fn el_torito_word_sum(entry: &[u8; 32]) -> u16 {
    let mut sum: u16 = 0;
    for i in 0..16 {
        let w = u16::from_le_bytes([entry[i * 2], entry[i * 2 + 1]]);
        sum = sum.wrapping_add(w);
    }
    sum
}

/// Parses and checksum-verifies an El Torito Validation Entry (32 bytes).
pub fn parse_el_torito_validation_entry(bytes: &[u8]) -> Option<ElToritoValidationEntry> {
    if bytes.len() < 32 {
        return None;
    }
    let raw: [u8; 32] = bytes[..32].try_into().ok()?;
    if raw[0] != EL_TORITO_VALIDATION_HEADER_ID || raw[30..32] != EL_TORITO_VALIDATION_KEY {
        return None;
    }
    if el_torito_word_sum(&raw) != 0 {
        return None;
    }
    let mut id_string = [0u8; 24];
    id_string.copy_from_slice(&raw[4..28]);
    Some(ElToritoValidationEntry {
        header_id: raw[0],
        platform_id: raw[1],
        id_string,
        checksum: u16::from_le_bytes([raw[28], raw[29]]),
        key_bytes: [raw[30], raw[31]],
    })
}

/// Builds a checksum-valid 32-byte El Torito Validation Entry.
pub fn encode_el_torito_validation_entry(platform_id: u8, id_str: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = EL_TORITO_VALIDATION_HEADER_ID;
    out[1] = platform_id;
    out[4..28].copy_from_slice(&copy_padded_ascii::<24>(id_str.as_bytes(), 0));
    out[30..32].copy_from_slice(&EL_TORITO_VALIDATION_KEY);
    let partial = el_torito_word_sum(&out);
    let checksum = (0u16).wrapping_sub(partial);
    out[28..30].copy_from_slice(&checksum.to_le_bytes());
    out
}

/// El Torito Initial/Default or Section Boot Entry (32 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElToritoBootEntry {
    pub boot_indicator: u8,
    pub boot_media_type: u8,
    pub load_segment: u16,
    pub system_type: u8,
    pub sector_count: u16,
    pub load_rba: u32,
}

impl ElToritoBootEntry {
    #[inline]
    pub const fn is_bootable(&self) -> bool {
        self.boot_indicator == EL_TORITO_BOOTABLE
    }
}

/// Parses a 32-byte El Torito Initial/Default or Section Boot Entry.
pub fn parse_el_torito_boot_entry(bytes: &[u8]) -> Option<ElToritoBootEntry> {
    if bytes.len() < 32 {
        return None;
    }
    let ind = bytes[0];
    if ind != EL_TORITO_BOOTABLE && ind != EL_TORITO_NON_BOOTABLE {
        return None;
    }
    Some(ElToritoBootEntry {
        boot_indicator: ind,
        boot_media_type: bytes[1],
        load_segment: u16::from_le_bytes([bytes[2], bytes[3]]),
        system_type: bytes[4],
        sector_count: u16::from_le_bytes([bytes[6], bytes[7]]),
        load_rba: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
    })
}

/// Encodes a 32-byte El Torito Boot Entry.
pub fn encode_el_torito_boot_entry(entry: &ElToritoBootEntry) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = entry.boot_indicator;
    out[1] = entry.boot_media_type;
    out[2..4].copy_from_slice(&entry.load_segment.to_le_bytes());
    out[4] = entry.system_type;
    out[6..8].copy_from_slice(&entry.sector_count.to_le_bytes());
    out[8..12].copy_from_slice(&entry.load_rba.to_le_bytes());
    out
}

/// El Torito Section Header Entry (32 bytes, indicator `0x90` or `0x91`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElToritoSectionHeader {
    pub header_indicator: u8,
    pub platform_id: u8,
    pub num_entries: u16,
    pub id_string: [u8; 28],
}

/// Parses a 32-byte El Torito Section Header (`0x90` more / `0x91` final).
pub fn parse_el_torito_section_header(bytes: &[u8]) -> Option<ElToritoSectionHeader> {
    if bytes.len() < 32 {
        return None;
    }
    let ind = bytes[0];
    if ind != EL_TORITO_SECTION_MORE && ind != EL_TORITO_SECTION_FINAL {
        return None;
    }
    let mut id_string = [0u8; 28];
    id_string.copy_from_slice(&bytes[4..32]);
    Some(ElToritoSectionHeader {
        header_indicator: ind,
        platform_id: bytes[1],
        num_entries: u16::from_le_bytes([bytes[2], bytes[3]]),
        id_string,
    })
}

/// Encodes a 32-byte El Torito Section Header.
pub fn encode_el_torito_section_header(hdr: &ElToritoSectionHeader) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = hdr.header_indicator;
    out[1] = hdr.platform_id;
    out[2..4].copy_from_slice(&hdr.num_entries.to_le_bytes());
    out[4..32].copy_from_slice(&hdr.id_string);
    out
}
