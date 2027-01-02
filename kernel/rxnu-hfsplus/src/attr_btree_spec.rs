#![forbid(unsafe_code)]

//! HFS+ `AttributesFile` B-Tree Key & Inline/Fork/Extent Record Specification
//! matching Apple TN1150 / XNU `bsd/hfs/hfs_format.h` (big-endian wire format).

use alloc::vec::Vec;
use core::cmp::Ordering;

/// Minimum B-Tree node size for the HFS+ `AttributesFile` (`kHFSPlusAttrMinNodeSize`).
pub const HFS_PLUS_ATTR_MIN_NODE_SIZE: u16 = 4096;

/// Inline attribute data record type (`kHFSPlusAttrInlineData`).
pub const K_HFS_PLUS_ATTR_INLINE_DATA: u32 = 0x10;

/// Fork-based attribute record type (`kHFSPlusAttrForkData`).
pub const K_HFS_PLUS_ATTR_FORK_DATA: u32 = 0x20;

/// Overflow extent attribute record type (`kHFSPlusAttrExtents`).
pub const K_HFS_PLUS_ATTR_EXTENTS: u32 = 0x30;

/// Maximum UTF-16 code units in an HFS+ extended attribute name.
pub const HFS_ATTR_MAX_NAME_CHARS: usize = 127;

/// Fixed prefix size of a serialized `HFSPlusAttrKey` including the 2-byte `keyLength`.
pub const HFS_PLUS_ATTR_KEY_HEADER_LEN: usize = 14;

/// Fixed header size of a serialized `HFSPlusAttrData` (inline record).
pub const HFS_PLUS_ATTR_INLINE_HEADER_LEN: usize = 16;

/// Errors returned by HFS+ `AttributesFile` wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrBTreeSpecError {
    /// Input buffer is shorter than the fixed header or declared length.
    Truncated,
    /// Attribute name exceeds `HFS_ATTR_MAX_NAME_CHARS` UTF-16 code units.
    NameTooLong,
    /// `key_length` field does not match `12 + attr_name_len * 2`.
    InvalidKeyLength,
    /// Record type tag does not match `K_HFS_PLUS_ATTR_INLINE_DATA` (`0x10`).
    InvalidRecordType,
}

/// Big-endian on-disk `HFSPlusAttrKey` representation.
///
/// Wire layout:
/// - `+0x00`: `key_length: u16` (bytes after this field: `12 + attr_name_len * 2`)
/// - `+0x02`: `pad: u16` (`0`)
/// - `+0x04`: `file_id: u32`
/// - `+0x08`: `start_block: u32`
/// - `+0x0C`: `attr_name_len: u16` (UTF-16 code unit count)
/// - `+0x0E`: `attr_name_utf16be: [u8; attr_name_len * 2]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HfsPlusAttrKey {
    pub file_id: u32,
    pub start_block: u32,
    pub attr_name_utf16: Vec<u16>,
}

impl HfsPlusAttrKey {
    /// Creates an `HfsPlusAttrKey` from a UTF-8 attribute name, encoding to UTF-16 code units.
    pub fn from_utf8_name(
        file_id: u32,
        start_block: u32,
        name: &str,
    ) -> Result<Self, AttrBTreeSpecError> {
        let attr_name_utf16: Vec<u16> = name.encode_utf16().collect();
        if attr_name_utf16.len() > HFS_ATTR_MAX_NAME_CHARS {
            return Err(AttrBTreeSpecError::NameTooLong);
        }
        Ok(Self {
            file_id,
            start_block,
            attr_name_utf16,
        })
    }

    /// Returns the HFS+ `keyLength` field value (`12 + attr_name_len * 2`).
    #[inline]
    pub fn key_length(&self) -> u16 {
        (12 + self.attr_name_utf16.len() * 2) as u16
    }

    /// Encodes the full `HFSPlusAttrKey` (including leading `key_length`) in big-endian.
    pub fn encode_be(&self) -> Result<Vec<u8>, AttrBTreeSpecError> {
        if self.attr_name_utf16.len() > HFS_ATTR_MAX_NAME_CHARS {
            return Err(AttrBTreeSpecError::NameTooLong);
        }
        let key_len = self.key_length();
        let mut out = Vec::with_capacity(2 + key_len as usize);
        out.extend_from_slice(&key_len.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // pad
        out.extend_from_slice(&self.file_id.to_be_bytes());
        out.extend_from_slice(&self.start_block.to_be_bytes());
        out.extend_from_slice(&(self.attr_name_utf16.len() as u16).to_be_bytes());
        for &cu in &self.attr_name_utf16 {
            out.extend_from_slice(&cu.to_be_bytes());
        }
        Ok(out)
    }

    /// Decodes a full big-endian `HFSPlusAttrKey`, returning `(key, total_bytes_consumed)`.
    pub fn decode_be(buf: &[u8]) -> Result<(Self, usize), AttrBTreeSpecError> {
        if buf.len() < HFS_PLUS_ATTR_KEY_HEADER_LEN {
            return Err(AttrBTreeSpecError::Truncated);
        }
        let key_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        let file_id = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let start_block = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let name_len = u16::from_be_bytes([buf[12], buf[13]]) as usize;
        if name_len > HFS_ATTR_MAX_NAME_CHARS {
            return Err(AttrBTreeSpecError::NameTooLong);
        }
        let expected_key_len = 12 + name_len * 2;
        if key_len != expected_key_len {
            return Err(AttrBTreeSpecError::InvalidKeyLength);
        }
        let total = 2 + key_len;
        if buf.len() < total {
            return Err(AttrBTreeSpecError::Truncated);
        }
        let mut attr_name_utf16 = Vec::with_capacity(name_len);
        for i in 0..name_len {
            let off = HFS_PLUS_ATTR_KEY_HEADER_LEN + i * 2;
            attr_name_utf16.push(u16::from_be_bytes([buf[off], buf[off + 1]]));
        }
        Ok((
            Self {
                file_id,
                start_block,
                attr_name_utf16,
            },
            total,
        ))
    }

    /// Compares two `HFSPlusAttrKey` values using HFS+ `AttributesFile` B-Tree ordering:
    /// `(file_id, attr_name_utf16_code_units, start_block)`.
    pub fn cmp_hfs_attr_key(&self, other: &Self) -> Ordering {
        self.file_id
            .cmp(&other.file_id)
            .then_with(|| self.attr_name_utf16.cmp(&other.attr_name_utf16))
            .then_with(|| self.start_block.cmp(&other.start_block))
    }
}

/// Big-endian on-disk `HFSPlusAttrData` inline attribute record (`record_type == 0x10`).
///
/// Wire layout:
/// - `+0x00`: `record_type: u32` (`K_HFS_PLUS_ATTR_INLINE_DATA = 0x10`)
/// - `+0x04`: `reserved0: u32`
/// - `+0x08`: `reserved1: u32`
/// - `+0x0C`: `attr_size: u32`
/// - `+0x10`: `attr_bytes: [u8; attr_size]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HfsPlusAttrInlineRecord {
    pub record_type: u32,
    pub reserved0: u32,
    pub reserved1: u32,
    pub attr_size: u32,
    pub attr_bytes: Vec<u8>,
}

impl HfsPlusAttrInlineRecord {
    pub fn new(attr_bytes: Vec<u8>) -> Self {
        Self {
            record_type: K_HFS_PLUS_ATTR_INLINE_DATA,
            reserved0: 0,
            reserved1: 0,
            attr_size: attr_bytes.len() as u32,
            attr_bytes,
        }
    }

    pub fn encode_be(&self) -> Result<Vec<u8>, AttrBTreeSpecError> {
        if self.record_type != K_HFS_PLUS_ATTR_INLINE_DATA {
            return Err(AttrBTreeSpecError::InvalidRecordType);
        }
        if self.attr_bytes.len() != self.attr_size as usize {
            return Err(AttrBTreeSpecError::Truncated);
        }
        let mut out = Vec::with_capacity(HFS_PLUS_ATTR_INLINE_HEADER_LEN + self.attr_bytes.len());
        out.extend_from_slice(&self.record_type.to_be_bytes());
        out.extend_from_slice(&self.reserved0.to_be_bytes());
        out.extend_from_slice(&self.reserved1.to_be_bytes());
        out.extend_from_slice(&self.attr_size.to_be_bytes());
        out.extend_from_slice(&self.attr_bytes);
        Ok(out)
    }

    pub fn decode_be(buf: &[u8]) -> Result<(Self, usize), AttrBTreeSpecError> {
        if buf.len() < HFS_PLUS_ATTR_INLINE_HEADER_LEN {
            return Err(AttrBTreeSpecError::Truncated);
        }
        let record_type = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if record_type != K_HFS_PLUS_ATTR_INLINE_DATA {
            return Err(AttrBTreeSpecError::InvalidRecordType);
        }
        let reserved0 = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let reserved1 = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let attr_size = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let total = HFS_PLUS_ATTR_INLINE_HEADER_LEN
            .checked_add(attr_size as usize)
            .ok_or(AttrBTreeSpecError::Truncated)?;
        if buf.len() < total {
            return Err(AttrBTreeSpecError::Truncated);
        }
        Ok((
            Self {
                record_type,
                reserved0,
                reserved1,
                attr_size,
                attr_bytes: buf[HFS_PLUS_ATTR_INLINE_HEADER_LEN..total].to_vec(),
            },
            total,
        ))
    }
}
