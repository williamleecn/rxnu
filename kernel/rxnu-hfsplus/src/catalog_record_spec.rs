#![forbid(unsafe_code)]

//! Apple TN1150 / `bsd/hfs/hfs_format.h` HFS+/HFSX `CatalogFile` Complete Record
//! Big-Endian Wire Builder & Validator (`BSDInfo`, `FinderInfo`, `Folder`, `File`,
//! `Thread`, and `CatalogKey` with binary vs case-folding comparator).

use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::btree::{HfsExtent, HfsForkData};
pub use crate::consts::{
    HFSX_BINARY_COMPARE, HFSX_CASE_FOLDING, HFS_PLUS_FILE_RECORD, HFS_PLUS_FILE_THREAD_RECORD,
    HFS_PLUS_FOLDER_RECORD, HFS_PLUS_FOLDER_THREAD_RECORD,
};
use crate::unicode::cmp_hfs_unistr;

/// Serialized size of `HFSPlusBSDInfo` (`16` bytes BE).
pub const HFS_PLUS_BSD_INFO_WIRE_SIZE: usize = 16;

/// Serialized size of `FndrFileInfo` (`16` bytes BE).
pub const HFS_FINDER_INFO_16_WIRE_SIZE: usize = 16;

/// Serialized size of `HFSPlusCatalogFolder` (`88` bytes BE).
pub const HFS_PLUS_CATALOG_FOLDER_WIRE_SIZE: usize = 88;

/// Serialized size of `HFSPlusCatalogFile` (`248` bytes BE).
pub const HFS_PLUS_CATALOG_FILE_WIRE_SIZE: usize = 248;

/// Fixed header size of `HFSPlusCatalogThread` before the UTF-16BE `nodeName` (`10` bytes BE).
pub const HFS_PLUS_CATALOG_THREAD_HDR_SIZE: usize = 10;

/// Fixed header size of `HFSPlusCatalogKey` including leading `keyLength` (`8` bytes BE).
pub const HFS_PLUS_CATALOG_KEY_HDR_SIZE: usize = 8;

/// Maximum UTF-16 code units in an HFS+ `HFSUniStr255` name.
pub const HFS_UNI_STR_255_MAX_LEN: usize = 255;

/// Errors returned by HFS+ `CatalogFile` record wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogRecordSpecError {
    /// Input buffer is shorter than the fixed record size or declared UTF-16 length.
    Truncated,
    /// `record_type` does not match the expected catalog record kind.
    InvalidRecordType,
    /// `key_length` field does not equal `6 + name_len * 2`.
    InvalidKeyLength,
    /// Name exceeds `255` UTF-16 code units.
    NameTooLong,
}

#[inline]
fn rd_u16_be(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn rd_i16_be(buf: &[u8], off: usize) -> i16 {
    i16::from_be_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn rd_u32_be(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn rd_u64_be(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn encode_fork_be(fork: &HfsForkData, out: &mut [u8]) {
    out[0..8].copy_from_slice(&fork.logical_size.to_be_bytes());
    out[8..12].copy_from_slice(&fork.clump_size.to_be_bytes());
    out[12..16].copy_from_slice(&fork.total_blocks.to_be_bytes());
    for (i, ext) in fork.extents.iter().enumerate() {
        let off = 16 + i * 8;
        out[off..off + 4].copy_from_slice(&ext.start_block.to_be_bytes());
        out[off + 4..off + 8].copy_from_slice(&ext.block_count.to_be_bytes());
    }
}

fn decode_fork_be(buf: &[u8]) -> HfsForkData {
    let mut extents = [HfsExtent::default(); 8];
    for (i, ext) in extents.iter_mut().enumerate() {
        let off = 16 + i * 8;
        ext.start_block = rd_u32_be(buf, off);
        ext.block_count = rd_u32_be(buf, off + 4);
    }
    HfsForkData {
        logical_size: rd_u64_be(buf, 0),
        clump_size: rd_u32_be(buf, 8),
        total_blocks: rd_u32_be(buf, 12),
        extents,
    }
}

/// Big-endian on-disk `HFSPlusBSDInfo` (`16` bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HfsPlusBsdInfoWire {
    pub owner_id: u32,
    pub group_id: u32,
    pub admin_flags: u8,
    pub owner_flags: u8,
    pub file_mode: u16,
    pub special: u32,
}

impl HfsPlusBsdInfoWire {
    pub fn encode_be(&self) -> [u8; HFS_PLUS_BSD_INFO_WIRE_SIZE] {
        let mut out = [0u8; HFS_PLUS_BSD_INFO_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.owner_id.to_be_bytes());
        out[4..8].copy_from_slice(&self.group_id.to_be_bytes());
        out[8] = self.admin_flags;
        out[9] = self.owner_flags;
        out[10..12].copy_from_slice(&self.file_mode.to_be_bytes());
        out[12..16].copy_from_slice(&self.special.to_be_bytes());
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, CatalogRecordSpecError> {
        if buf.len() < HFS_PLUS_BSD_INFO_WIRE_SIZE {
            return Err(CatalogRecordSpecError::Truncated);
        }
        Ok(Self {
            owner_id: rd_u32_be(buf, 0),
            group_id: rd_u32_be(buf, 4),
            admin_flags: buf[8],
            owner_flags: buf[9],
            file_mode: rd_u16_be(buf, 10),
            special: rd_u32_be(buf, 12),
        })
    }
}

/// Big-endian on-disk `FndrFileInfo` (`16` bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HfsFinderInfo16Wire {
    pub file_type: u32,
    pub file_creator: u32,
    pub finder_flags: u16,
    pub location_v: i16,
    pub location_h: i16,
    pub reserved: u16,
}

impl HfsFinderInfo16Wire {
    pub fn encode_be(&self) -> [u8; HFS_FINDER_INFO_16_WIRE_SIZE] {
        let mut out = [0u8; HFS_FINDER_INFO_16_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.file_type.to_be_bytes());
        out[4..8].copy_from_slice(&self.file_creator.to_be_bytes());
        out[8..10].copy_from_slice(&self.finder_flags.to_be_bytes());
        out[10..12].copy_from_slice(&self.location_v.to_be_bytes());
        out[12..14].copy_from_slice(&self.location_h.to_be_bytes());
        out[14..16].copy_from_slice(&self.reserved.to_be_bytes());
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, CatalogRecordSpecError> {
        if buf.len() < HFS_FINDER_INFO_16_WIRE_SIZE {
            return Err(CatalogRecordSpecError::Truncated);
        }
        Ok(Self {
            file_type: rd_u32_be(buf, 0),
            file_creator: rd_u32_be(buf, 4),
            finder_flags: rd_u16_be(buf, 8),
            location_v: rd_i16_be(buf, 10),
            location_h: rd_i16_be(buf, 12),
            reserved: rd_u16_be(buf, 14),
        })
    }
}

/// Big-endian on-disk `HFSPlusCatalogFolder` (`88` bytes, `record_type = 0x0001`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HfsPlusCatalogFolderWire {
    pub flags: u16,
    pub valence: u32,
    pub folder_id: u32,
    pub create_date: u32,
    pub content_mod_date: u32,
    pub attribute_mod_date: u32,
    pub access_date: u32,
    pub backup_date: u32,
    pub permissions: HfsPlusBsdInfoWire,
    pub user_info: [u8; 16],
    pub finder_info: [u8; 16],
    pub text_encoding: u32,
    pub folder_count: u32,
}

impl HfsPlusCatalogFolderWire {
    pub fn encode_be(&self) -> [u8; HFS_PLUS_CATALOG_FOLDER_WIRE_SIZE] {
        let mut out = [0u8; HFS_PLUS_CATALOG_FOLDER_WIRE_SIZE];
        out[0..2].copy_from_slice(&HFS_PLUS_FOLDER_RECORD.to_be_bytes());
        out[2..4].copy_from_slice(&self.flags.to_be_bytes());
        out[4..8].copy_from_slice(&self.valence.to_be_bytes());
        out[8..12].copy_from_slice(&self.folder_id.to_be_bytes());
        out[12..16].copy_from_slice(&self.create_date.to_be_bytes());
        out[16..20].copy_from_slice(&self.content_mod_date.to_be_bytes());
        out[20..24].copy_from_slice(&self.attribute_mod_date.to_be_bytes());
        out[24..28].copy_from_slice(&self.access_date.to_be_bytes());
        out[28..32].copy_from_slice(&self.backup_date.to_be_bytes());
        out[32..48].copy_from_slice(&self.permissions.encode_be());
        out[48..64].copy_from_slice(&self.user_info);
        out[64..80].copy_from_slice(&self.finder_info);
        out[80..84].copy_from_slice(&self.text_encoding.to_be_bytes());
        out[84..88].copy_from_slice(&self.folder_count.to_be_bytes());
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, CatalogRecordSpecError> {
        if buf.len() < HFS_PLUS_CATALOG_FOLDER_WIRE_SIZE {
            return Err(CatalogRecordSpecError::Truncated);
        }
        if rd_i16_be(buf, 0) != HFS_PLUS_FOLDER_RECORD {
            return Err(CatalogRecordSpecError::InvalidRecordType);
        }
        let mut user_info = [0u8; 16];
        let mut finder_info = [0u8; 16];
        user_info.copy_from_slice(&buf[48..64]);
        finder_info.copy_from_slice(&buf[64..80]);
        Ok(Self {
            flags: rd_u16_be(buf, 2),
            valence: rd_u32_be(buf, 4),
            folder_id: rd_u32_be(buf, 8),
            create_date: rd_u32_be(buf, 12),
            content_mod_date: rd_u32_be(buf, 16),
            attribute_mod_date: rd_u32_be(buf, 20),
            access_date: rd_u32_be(buf, 24),
            backup_date: rd_u32_be(buf, 28),
            permissions: HfsPlusBsdInfoWire::decode_be(&buf[32..48])?,
            user_info,
            finder_info,
            text_encoding: rd_u32_be(buf, 80),
            folder_count: rd_u32_be(buf, 84),
        })
    }
}

/// Big-endian on-disk `HFSPlusCatalogFile` (`248` bytes, `record_type = 0x0002`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HfsPlusCatalogFileWire {
    pub flags: u16,
    pub reserved1: u32,
    pub file_id: u32,
    pub create_date: u32,
    pub content_mod_date: u32,
    pub attribute_mod_date: u32,
    pub access_date: u32,
    pub backup_date: u32,
    pub permissions: HfsPlusBsdInfoWire,
    pub user_info: HfsFinderInfo16Wire,
    pub finder_info: [u8; 16],
    pub text_encoding: u32,
    pub reserved2: u32,
    pub data_fork: HfsForkData,
    pub resource_fork: HfsForkData,
}

impl HfsPlusCatalogFileWire {
    pub fn encode_be(&self) -> [u8; HFS_PLUS_CATALOG_FILE_WIRE_SIZE] {
        let mut out = [0u8; HFS_PLUS_CATALOG_FILE_WIRE_SIZE];
        out[0..2].copy_from_slice(&HFS_PLUS_FILE_RECORD.to_be_bytes());
        out[2..4].copy_from_slice(&self.flags.to_be_bytes());
        out[4..8].copy_from_slice(&self.reserved1.to_be_bytes());
        out[8..12].copy_from_slice(&self.file_id.to_be_bytes());
        out[12..16].copy_from_slice(&self.create_date.to_be_bytes());
        out[16..20].copy_from_slice(&self.content_mod_date.to_be_bytes());
        out[20..24].copy_from_slice(&self.attribute_mod_date.to_be_bytes());
        out[24..28].copy_from_slice(&self.access_date.to_be_bytes());
        out[28..32].copy_from_slice(&self.backup_date.to_be_bytes());
        out[32..48].copy_from_slice(&self.permissions.encode_be());
        out[48..64].copy_from_slice(&self.user_info.encode_be());
        out[64..80].copy_from_slice(&self.finder_info);
        out[80..84].copy_from_slice(&self.text_encoding.to_be_bytes());
        out[84..88].copy_from_slice(&self.reserved2.to_be_bytes());
        encode_fork_be(&self.data_fork, &mut out[88..168]);
        encode_fork_be(&self.resource_fork, &mut out[168..248]);
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, CatalogRecordSpecError> {
        if buf.len() < HFS_PLUS_CATALOG_FILE_WIRE_SIZE {
            return Err(CatalogRecordSpecError::Truncated);
        }
        if rd_i16_be(buf, 0) != HFS_PLUS_FILE_RECORD {
            return Err(CatalogRecordSpecError::InvalidRecordType);
        }
        let mut finder_info = [0u8; 16];
        finder_info.copy_from_slice(&buf[64..80]);
        Ok(Self {
            flags: rd_u16_be(buf, 2),
            reserved1: rd_u32_be(buf, 4),
            file_id: rd_u32_be(buf, 8),
            create_date: rd_u32_be(buf, 12),
            content_mod_date: rd_u32_be(buf, 16),
            attribute_mod_date: rd_u32_be(buf, 20),
            access_date: rd_u32_be(buf, 24),
            backup_date: rd_u32_be(buf, 28),
            permissions: HfsPlusBsdInfoWire::decode_be(&buf[32..48])?,
            user_info: HfsFinderInfo16Wire::decode_be(&buf[48..64])?,
            finder_info,
            text_encoding: rd_u32_be(buf, 80),
            reserved2: rd_u32_be(buf, 84),
            data_fork: decode_fork_be(&buf[88..168]),
            resource_fork: decode_fork_be(&buf[168..248]),
        })
    }
}

/// Big-endian on-disk `HFSPlusCatalogThread` (`0x0003` folder thread / `0x0004` file thread).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HfsPlusCatalogThreadWire {
    pub record_type: i16,
    pub reserved: i16,
    pub parent_id: u32,
    pub node_name_utf16: Vec<u16>,
}

impl HfsPlusCatalogThreadWire {
    pub fn encode_be(&self) -> Result<Vec<u8>, CatalogRecordSpecError> {
        if self.record_type != HFS_PLUS_FOLDER_THREAD_RECORD
            && self.record_type != HFS_PLUS_FILE_THREAD_RECORD
        {
            return Err(CatalogRecordSpecError::InvalidRecordType);
        }
        if self.node_name_utf16.len() > HFS_UNI_STR_255_MAX_LEN {
            return Err(CatalogRecordSpecError::NameTooLong);
        }
        let mut out = Vec::with_capacity(HFS_PLUS_CATALOG_THREAD_HDR_SIZE + self.node_name_utf16.len() * 2);
        out.extend_from_slice(&self.record_type.to_be_bytes());
        out.extend_from_slice(&self.reserved.to_be_bytes());
        out.extend_from_slice(&self.parent_id.to_be_bytes());
        out.extend_from_slice(&(self.node_name_utf16.len() as u16).to_be_bytes());
        for &cu in &self.node_name_utf16 {
            out.extend_from_slice(&cu.to_be_bytes());
        }
        Ok(out)
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, CatalogRecordSpecError> {
        if buf.len() < HFS_PLUS_CATALOG_THREAD_HDR_SIZE {
            return Err(CatalogRecordSpecError::Truncated);
        }
        let record_type = rd_i16_be(buf, 0);
        if record_type != HFS_PLUS_FOLDER_THREAD_RECORD
            && record_type != HFS_PLUS_FILE_THREAD_RECORD
        {
            return Err(CatalogRecordSpecError::InvalidRecordType);
        }
        let name_len = rd_u16_be(buf, 8) as usize;
        if name_len > HFS_UNI_STR_255_MAX_LEN {
            return Err(CatalogRecordSpecError::NameTooLong);
        }
        let end = HFS_PLUS_CATALOG_THREAD_HDR_SIZE + name_len * 2;
        if buf.len() < end {
            return Err(CatalogRecordSpecError::Truncated);
        }
        let mut node_name_utf16 = Vec::with_capacity(name_len);
        for pair in buf[HFS_PLUS_CATALOG_THREAD_HDR_SIZE..end].chunks_exact(2) {
            node_name_utf16.push(u16::from_be_bytes([pair[0], pair[1]]));
        }
        Ok(Self {
            record_type,
            reserved: rd_i16_be(buf, 2),
            parent_id: rd_u32_be(buf, 4),
            node_name_utf16,
        })
    }
}

/// Big-endian on-disk `HFSPlusCatalogKey` (`keyLength + parentID + HFSUniStr255`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HfsPlusCatalogKeyWire {
    pub parent_id: u32,
    pub name_utf16: Vec<u16>,
}

impl HfsPlusCatalogKeyWire {
    #[inline]
    pub fn key_length(&self) -> u16 {
        (6 + self.name_utf16.len() * 2) as u16
    }

    pub fn encode_be(&self) -> Result<Vec<u8>, CatalogRecordSpecError> {
        if self.name_utf16.len() > HFS_UNI_STR_255_MAX_LEN {
            return Err(CatalogRecordSpecError::NameTooLong);
        }
        let key_len = self.key_length();
        let mut out = Vec::with_capacity(2 + key_len as usize);
        out.extend_from_slice(&key_len.to_be_bytes());
        out.extend_from_slice(&self.parent_id.to_be_bytes());
        out.extend_from_slice(&(self.name_utf16.len() as u16).to_be_bytes());
        for &cu in &self.name_utf16 {
            out.extend_from_slice(&cu.to_be_bytes());
        }
        Ok(out)
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, CatalogRecordSpecError> {
        if buf.len() < HFS_PLUS_CATALOG_KEY_HDR_SIZE {
            return Err(CatalogRecordSpecError::Truncated);
        }
        let key_len = rd_u16_be(buf, 0) as usize;
        let name_len = rd_u16_be(buf, 6) as usize;
        if name_len > HFS_UNI_STR_255_MAX_LEN {
            return Err(CatalogRecordSpecError::NameTooLong);
        }
        if key_len != 6 + name_len * 2 {
            return Err(CatalogRecordSpecError::InvalidKeyLength);
        }
        let end = 2 + key_len;
        if buf.len() < end {
            return Err(CatalogRecordSpecError::Truncated);
        }
        let mut name_utf16 = Vec::with_capacity(name_len);
        for pair in buf[HFS_PLUS_CATALOG_KEY_HDR_SIZE..end].chunks_exact(2) {
            name_utf16.push(u16::from_be_bytes([pair[0], pair[1]]));
        }
        Ok(Self {
            parent_id: rd_u32_be(buf, 2),
            name_utf16,
        })
    }

    /// Compares two catalog keys using `HFSX_BINARY_COMPARE` (`0xBC`) or `HFSX_CASE_FOLDING` (`0xCF`).
    #[inline]
    pub fn cmp_with_mode(&self, other: &Self, key_compare_type: u8) -> Ordering {
        let case_sensitive = key_compare_type == HFSX_BINARY_COMPARE;
        self.parent_id
            .cmp(&other.parent_id)
            .then_with(|| cmp_hfs_unistr(&self.name_utf16, &other.name_utf16, case_sensitive))
    }
}
