#![forbid(unsafe_code)]

//! ECMA-167 / OSTA `UDF 2.01` (`udf.kext`) optical/hybrid disk descriptor parser.
//!
//! Covers Volume Recognition Sequence (`BEA01` / `NSR02` / `NSR03` / `TEA01`),
//! 16-byte Descriptor Tag checksum + ITU-T CRC-16 (`0x1021`), `ExtentAd`,
//! Anchor Volume Descriptor Pointer (`AVDP`, sector `256`), Primary Volume
//! Descriptor (`PVD`) summary, and OSTA Compressed Unicode `dstring` codec.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// Standard UDF optical logical sector size in bytes.
pub const UDF_SECTOR_SIZE: usize = 2048;
/// Byte offset where the Volume Recognition Sequence begins (sector `16`).
pub const UDF_VRS_START_BYTE: usize = 32_768;
/// Default sector location of the Anchor Volume Descriptor Pointer (`AVDP`).
pub const UDF_AVDP_SECTOR: u32 = 256;

/// VRS standard identifiers at bytes `[1..6]` of each 2048-byte descriptor.
pub const UDF_ID_BEA01: &[u8; 5] = b"BEA01";
pub const UDF_ID_NSR02: &[u8; 5] = b"NSR02";
pub const UDF_ID_NSR03: &[u8; 5] = b"NSR03";
pub const UDF_ID_TEA01: &[u8; 5] = b"TEA01";

/// ECMA-167 descriptor tag identifiers (`TagIdentifier`).
pub const TAG_PVD: u16 = 1;
pub const TAG_AVDP: u16 = 2;
pub const TAG_IUVD: u16 = 4;
pub const TAG_PD: u16 = 5;
pub const TAG_LVD: u16 = 6;
pub const TAG_USD: u16 = 7;
pub const TAG_TD: u16 = 8;
pub const TAG_FSD: u16 = 256;
pub const TAG_FID: u16 = 257;
pub const TAG_FE: u16 = 261;
pub const TAG_EFE: u16 = 266;

/// Result of scanning an image's Volume Recognition Sequence starting at byte `32768`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UdfVrsScan {
    pub has_bea01: bool,
    pub has_nsr02: bool,
    pub has_nsr03: bool,
    pub has_tea01: bool,
    pub nsr_sector: Option<u32>,
}

impl UdfVrsScan {
    /// Returns `true` when `BEA01` plus either `NSR02` (UDF 1.02–1.50) or `NSR03` (UDF 2.00+) was seen.
    #[inline]
    pub const fn is_valid_udf(&self) -> bool {
        self.has_bea01 && (self.has_nsr02 || self.has_nsr03)
    }
}

/// Scans 2048-byte sectors starting at [`UDF_VRS_START_BYTE`] for ECMA-167 VRS descriptors.
pub fn scan_udf_vrs(image: &[u8]) -> UdfVrsScan {
    let mut scan = UdfVrsScan::default();
    let mut off = UDF_VRS_START_BYTE;
    while off + 6 <= image.len() {
        let sector = (off / UDF_SECTOR_SIZE) as u32;
        let id = &image[off + 1..off + 6];
        if id == UDF_ID_BEA01 {
            scan.has_bea01 = true;
        } else if id == UDF_ID_NSR02 {
            scan.has_nsr02 = true;
            scan.nsr_sector = Some(sector);
        } else if id == UDF_ID_NSR03 {
            scan.has_nsr03 = true;
            scan.nsr_sector = Some(sector);
        } else if id == UDF_ID_TEA01 {
            scan.has_tea01 = true;
            break;
        } else {
            break;
        }
        off += UDF_SECTOR_SIZE;
    }
    scan
}

/// Computes ECMA-167 §7.2.12 ITU-T CRC-16 (polynomial `0x1021`, initial value `0`).
pub fn udf_crc16_itu(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in bytes {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Computes the ECMA-167 modulo-256 checksum over bytes `0..4` and `5..16` of a tag.
#[inline]
pub fn udf_tag_checksum(tag: &[u8; 16]) -> u8 {
    let mut sum: u8 = 0;
    for (i, &b) in tag.iter().enumerate() {
        if i != 4 {
            sum = sum.wrapping_add(b);
        }
    }
    sum
}

#[inline]
fn read_le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn read_le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// ECMA-167 16-byte Descriptor Tag (`struct tag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdfDescriptorTag {
    pub tag_id: u16,
    pub desc_version: u16,
    pub tag_checksum: u8,
    pub tag_serial: u16,
    pub desc_crc: u16,
    pub desc_crc_len: u16,
    pub tag_location: u32,
}

impl UdfDescriptorTag {
    /// Encodes a 16-byte descriptor tag, computing `desc_crc`, `desc_crc_len`, and `tag_checksum`.
    pub fn encode_with_payload(&self, payload: &[u8]) -> [u8; 16] {
        let crc = udf_crc16_itu(payload);
        let crc_len = payload.len().min(u16::MAX as usize) as u16;
        let mut out = [0u8; 16];
        out[0..2].copy_from_slice(&self.tag_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.desc_version.to_le_bytes());
        out[6..8].copy_from_slice(&self.tag_serial.to_le_bytes());
        out[8..10].copy_from_slice(&crc.to_le_bytes());
        out[10..12].copy_from_slice(&crc_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.tag_location.to_le_bytes());
        out[4] = udf_tag_checksum(&out);
        out
    }
}

/// Parses and checksum-verifies a 16-byte ECMA-167 Descriptor Tag.
pub fn parse_udf_tag(bytes: &[u8]) -> Option<UdfDescriptorTag> {
    if bytes.len() < 16 {
        return None;
    }
    let raw: [u8; 16] = bytes[..16].try_into().ok()?;
    let expected = udf_tag_checksum(&raw);
    if raw[4] != expected {
        return None;
    }
    Some(UdfDescriptorTag {
        tag_id: read_le_u16(&raw, 0),
        desc_version: read_le_u16(&raw, 2),
        tag_checksum: raw[4],
        tag_serial: read_le_u16(&raw, 6),
        desc_crc: read_le_u16(&raw, 8),
        desc_crc_len: read_le_u16(&raw, 10),
        tag_location: read_le_u32(&raw, 12),
    })
}

/// Parses a descriptor tag and verifies the ITU-T CRC-16 over `desc[16..16 + desc_crc_len]`.
pub fn verify_udf_descriptor(desc: &[u8]) -> Option<UdfDescriptorTag> {
    let tag = parse_udf_tag(desc)?;
    let end = 16usize.checked_add(tag.desc_crc_len as usize)?;
    if desc.len() < end {
        return None;
    }
    let computed = udf_crc16_itu(&desc[16..end]);
    (computed == tag.desc_crc).then_some(tag)
}

/// ECMA-167 8-byte Extent Descriptor (`extent_ad`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdfExtentAd {
    pub length: u32,
    pub location: u32,
}

impl UdfExtentAd {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        Some(Self {
            length: read_le_u32(bytes, 0),
            location: read_le_u32(bytes, 4),
        })
    }

    pub fn encode(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&self.length.to_le_bytes());
        out[4..8].copy_from_slice(&self.location.to_le_bytes());
        out
    }
}

/// Parsed Anchor Volume Descriptor Pointer (`AVDP`, tag `2`, 512 bytes @ sector `256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdfAvdpWire {
    pub tag: UdfDescriptorTag,
    pub main_vds_extent: UdfExtentAd,
    pub reserve_vds_extent: UdfExtentAd,
}

/// Parses and verifies a 512-byte ECMA-167 `AVDP`.
pub fn parse_udf_avdp(bytes: &[u8]) -> Option<UdfAvdpWire> {
    if bytes.len() < 512 {
        return None;
    }
    let tag = verify_udf_descriptor(bytes)?;
    if tag.tag_id != TAG_AVDP {
        return None;
    }
    Some(UdfAvdpWire {
        tag,
        main_vds_extent: UdfExtentAd::parse(&bytes[16..24])?,
        reserve_vds_extent: UdfExtentAd::parse(&bytes[24..32])?,
    })
}

/// Encodes a 512-byte CRC/checksum-valid `AVDP`.
pub fn encode_udf_avdp_512(
    main_vds_extent: UdfExtentAd,
    reserve_vds_extent: UdfExtentAd,
    tag_location: u32,
    tag_serial: u16,
) -> [u8; 512] {
    let mut out = [0u8; 512];
    out[16..24].copy_from_slice(&main_vds_extent.encode());
    out[24..32].copy_from_slice(&reserve_vds_extent.encode());
    let hdr = UdfDescriptorTag {
        tag_id: TAG_AVDP,
        desc_version: 2,
        tag_checksum: 0,
        tag_serial,
        desc_crc: 0,
        desc_crc_len: 0,
        tag_location,
    };
    let tag_bytes = hdr.encode_with_payload(&out[16..512]);
    out[0..16].copy_from_slice(&tag_bytes);
    out
}

/// Decodes an OSTA Compressed Unicode `dstring` field (`comp_id = 8` Latin-1, `16` UTF-16BE).
pub fn decode_osta_dstring(field: &[u8]) -> Option<String> {
    if field.is_empty() {
        return None;
    }
    let len = *field.last()? as usize;
    if len == 0 {
        return Some(String::new());
    }
    if len > field.len() - 1 {
        return None;
    }
    let comp_id = field[0];
    let payload = &field[1..len];
    match comp_id {
        8 => {
            let mut s = String::with_capacity(payload.len());
            for &b in payload {
                s.push(b as char);
            }
            Some(s)
        }
        16 => {
            if payload.len() % 2 != 0 {
                return None;
            }
            let iter = payload
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]));
            let mut s = String::new();
            for decoded in char::decode_utf16(iter) {
                s.push(decoded.ok()?);
            }
            Some(s)
        }
        _ => None,
    }
}

/// Encodes `text` as an OSTA Compressed Unicode `dstring` of exact length `field_len`.
pub fn encode_osta_dstring(text: &str, field_len: usize) -> Option<Vec<u8>> {
    if field_len == 0 || field_len > 256 {
        return None;
    }
    let mut out = vec![0u8; field_len];
    if text.is_empty() {
        return Some(out);
    }
    let is_latin1 = text.chars().all(|c| (c as u32) <= 0xFF);
    if is_latin1 {
        let len = 1 + text.chars().count();
        if len > field_len - 1 {
            return None;
        }
        out[0] = 8;
        for (i, ch) in text.chars().enumerate() {
            out[1 + i] = ch as u8;
        }
        out[field_len - 1] = len as u8;
    } else {
        let units: Vec<u16> = text.encode_utf16().collect();
        let len = 1 + units.len() * 2;
        if len > field_len - 1 {
            return None;
        }
        out[0] = 16;
        for (i, u) in units.iter().enumerate() {
            out[1 + i * 2..1 + i * 2 + 2].copy_from_slice(&u.to_be_bytes());
        }
        out[field_len - 1] = len as u8;
    }
    Some(out)
}

/// Summary of an ECMA-167 Primary Volume Descriptor (`TAG_PVD = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdfPvdSummary {
    pub tag: UdfDescriptorTag,
    pub volume_id: String,
    pub volume_set_id: String,
}

/// Parses and verifies a 512-byte ECMA-167 Primary Volume Descriptor summary.
pub fn parse_udf_pvd_summary(bytes: &[u8]) -> Option<UdfPvdSummary> {
    if bytes.len() < 512 {
        return None;
    }
    let tag = verify_udf_descriptor(bytes)?;
    if tag.tag_id != TAG_PVD {
        return None;
    }
    Some(UdfPvdSummary {
        tag,
        volume_id: decode_osta_dstring(&bytes[24..56])?,
        volume_set_id: decode_osta_dstring(&bytes[72..200])?,
    })
}

/// Encodes a 512-byte CRC/checksum-valid ECMA-167 `PVD`.
pub fn encode_udf_pvd_512(
    volume_id: &str,
    volume_set_id: &str,
    tag_location: u32,
    tag_serial: u16,
) -> Option<[u8; 512]> {
    let mut out = [0u8; 512];
    let vid = encode_osta_dstring(volume_id, 32)?;
    let vsid = encode_osta_dstring(volume_set_id, 128)?;
    out[24..56].copy_from_slice(&vid);
    out[72..200].copy_from_slice(&vsid);
    let hdr = UdfDescriptorTag {
        tag_id: TAG_PVD,
        desc_version: 2,
        tag_checksum: 0,
        tag_serial,
        desc_crc: 0,
        desc_crc_len: 0,
        tag_location,
    };
    let tag_bytes = hdr.encode_with_payload(&out[16..512]);
    out[0..16].copy_from_slice(&tag_bytes);
    Some(out)
}
