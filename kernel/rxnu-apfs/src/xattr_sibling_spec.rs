#![forbid(unsafe_code)]

//! Apple File System Reference Extended-Attribute (`j_xattr_*`) and
//! Hard-Link Sibling (`j_sibling_link_*`, `j_sibling_map_*`) wire codecs
//! and B-Tree key comparators.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

pub use crate::consts::{
    APFS_TYPE_SIBLING_LINK, APFS_TYPE_SIBLING_MAP, APFS_TYPE_XATTR, OBJ_ID_MASK, OBJ_TYPE_SHIFT,
    XATTR_DATA_EMBEDDED, XATTR_DATA_STREAM, XATTR_FILE_SYSTEM_OWNED, XATTR_MAX_EMBEDDED_SIZE,
    XATTR_RESERVED_8,
};
use crate::xf_blob_ext_spec::{ApfsDstreamWire, APFS_DSTREAM_WIRE_SIZE};

/// Serialized size of `j_xattr_dstream_t` (`xattr_obj_id(8) + dstream(40)` = `48` bytes LE).
pub const XATTR_DSTREAM_WIRE_SIZE: usize = 8 + APFS_DSTREAM_WIRE_SIZE;

/// Fixed header size of `j_xattr_key_t` (`obj_id_and_type(8) + name_len(2)` = `10` bytes LE).
pub const XATTR_KEY_HEADER_SIZE: usize = 10;

/// Fixed header size of `j_xattr_val_t` (`flags(2) + xdata_len(2)` = `4` bytes LE).
pub const XATTR_VAL_HEADER_SIZE: usize = 4;

/// Serialized size of `j_sibling_key_t` (`obj_id_and_type(8) + sibling_id(8)` = `16` bytes LE).
pub const SIBLING_LINK_KEY_WIRE_SIZE: usize = 16;

/// Fixed header size of `j_sibling_val_t` (`parent_id(8) + name_len(2)` = `10` bytes LE).
pub const SIBLING_LINK_VAL_HEADER_SIZE: usize = 10;

/// Serialized size of `j_sibling_map_key_t` (`obj_id_and_type(8)` = `8` bytes LE).
pub const SIBLING_MAP_KEY_WIRE_SIZE: usize = 8;

/// Serialized size of `j_sibling_map_val_t` (`file_id(8)` = `8` bytes LE).
pub const SIBLING_MAP_VAL_WIRE_SIZE: usize = 8;

/// Errors returned by APFS extended-attribute and sibling wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XattrSiblingSpecError {
    /// Input buffer is shorter than the fixed header or declared length.
    Truncated,
    /// `obj_id_and_type` upper nibble does not match the expected record type.
    InvalidKeyType,
    /// `j_xattr_val_t.flags` contains mutually-exclusive `DATA_STREAM | DATA_EMBEDDED`.
    InvalidFlags,
    /// Embedded xattr payload exceeds `XATTR_MAX_EMBEDDED_SIZE` (`3804` bytes).
    EmbeddedTooLarge,
    /// UTF-8 name length (including trailing NUL) overflows `u16`.
    NameTooLong,
    /// Name bytes are not valid UTF-8.
    InvalidUtf8,
}

#[inline]
fn rd_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn rd_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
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

#[inline]
fn pack_key_hdr(obj_id: u64, rec_type: u8) -> u64 {
    (obj_id & OBJ_ID_MASK) | ((rec_type as u64) << OBJ_TYPE_SHIFT)
}

#[inline]
fn unpack_key_hdr(hdr: u64) -> (u64, u8) {
    (hdr & OBJ_ID_MASK, (hdr >> OBJ_TYPE_SHIFT) as u8)
}

/// On-disk `j_xattr_key_t` (`APFS_TYPE_XATTR = 4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsXattrKeyWire {
    pub obj_id: u64,
    pub name: String,
}

impl ApfsXattrKeyWire {
    pub fn encode_le(&self) -> Result<Vec<u8>, XattrSiblingSpecError> {
        let name_bytes = self.name.as_bytes();
        let name_len = name_bytes
            .len()
            .checked_add(1)
            .ok_or(XattrSiblingSpecError::NameTooLong)?;
        let name_len_u16 =
            u16::try_from(name_len).map_err(|_| XattrSiblingSpecError::NameTooLong)?;
        let mut out = Vec::with_capacity(XATTR_KEY_HEADER_SIZE + name_len);
        out.extend_from_slice(&pack_key_hdr(self.obj_id, APFS_TYPE_XATTR).to_le_bytes());
        out.extend_from_slice(&name_len_u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.push(0);
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, XattrSiblingSpecError> {
        if buf.len() < XATTR_KEY_HEADER_SIZE {
            return Err(XattrSiblingSpecError::Truncated);
        }
        let (obj_id, rec_type) = unpack_key_hdr(rd_u64_le(buf, 0));
        if rec_type != APFS_TYPE_XATTR {
            return Err(XattrSiblingSpecError::InvalidKeyType);
        }
        let name_len = rd_u16_le(buf, 8) as usize;
        let end = XATTR_KEY_HEADER_SIZE
            .checked_add(name_len)
            .ok_or(XattrSiblingSpecError::Truncated)?;
        if buf.len() < end {
            return Err(XattrSiblingSpecError::Truncated);
        }
        let raw = &buf[XATTR_KEY_HEADER_SIZE..end];
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
        let name = core::str::from_utf8(trimmed).map_err(|_| XattrSiblingSpecError::InvalidUtf8)?;
        Ok(Self {
            obj_id,
            name: String::from(name),
        })
    }

    #[inline]
    pub fn cmp_key(&self, other: &Self) -> Ordering {
        self.obj_id
            .cmp(&other.obj_id)
            .then_with(|| self.name.as_bytes().cmp(other.name.as_bytes()))
    }
}

/// On-disk `j_xattr_dstream_t` (`48` bytes LE: `xattr_obj_id(8) + ApfsDstreamWire(40)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsXattrDstreamWire {
    pub xattr_obj_id: u64,
    pub dstream: ApfsDstreamWire,
}

impl ApfsXattrDstreamWire {
    pub fn encode_le(&self) -> [u8; XATTR_DSTREAM_WIRE_SIZE] {
        let mut out = [0u8; XATTR_DSTREAM_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.xattr_obj_id.to_le_bytes());
        out[8..XATTR_DSTREAM_WIRE_SIZE].copy_from_slice(&self.dstream.encode_le());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, XattrSiblingSpecError> {
        if buf.len() < XATTR_DSTREAM_WIRE_SIZE {
            return Err(XattrSiblingSpecError::Truncated);
        }
        let dstream =
            ApfsDstreamWire::decode_le(&buf[8..XATTR_DSTREAM_WIRE_SIZE]).map_err(|_| {
                XattrSiblingSpecError::Truncated
            })?;
        Ok(Self {
            xattr_obj_id: rd_u64_le(buf, 0),
            dstream,
        })
    }
}

/// On-disk `j_xattr_val_t` (`flags(2) + xdata_len(2) + xdata`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsXattrValWire {
    pub flags: u16,
    pub xdata: Vec<u8>,
}

impl ApfsXattrValWire {
    /// Validates flags and payload size constraints per Apple APFS Reference.
    pub fn validate(&self) -> Result<(), XattrSiblingSpecError> {
        let is_stream = (self.flags & XATTR_DATA_STREAM) != 0;
        let is_embedded = (self.flags & XATTR_DATA_EMBEDDED) != 0;
        if is_stream && is_embedded {
            return Err(XattrSiblingSpecError::InvalidFlags);
        }
        if is_embedded && self.xdata.len() > XATTR_MAX_EMBEDDED_SIZE {
            return Err(XattrSiblingSpecError::EmbeddedTooLarge);
        }
        if is_stream && self.xdata.len() != XATTR_DSTREAM_WIRE_SIZE {
            return Err(XattrSiblingSpecError::Truncated);
        }
        Ok(())
    }

    pub fn encode_le(&self) -> Result<Vec<u8>, XattrSiblingSpecError> {
        self.validate()?;
        let xdata_len_u16 =
            u16::try_from(self.xdata.len()).map_err(|_| XattrSiblingSpecError::EmbeddedTooLarge)?;
        let mut out = Vec::with_capacity(XATTR_VAL_HEADER_SIZE + self.xdata.len());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&xdata_len_u16.to_le_bytes());
        out.extend_from_slice(&self.xdata);
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, XattrSiblingSpecError> {
        if buf.len() < XATTR_VAL_HEADER_SIZE {
            return Err(XattrSiblingSpecError::Truncated);
        }
        let flags = rd_u16_le(buf, 0);
        let xdata_len = rd_u16_le(buf, 2) as usize;
        let end = XATTR_VAL_HEADER_SIZE
            .checked_add(xdata_len)
            .ok_or(XattrSiblingSpecError::Truncated)?;
        if buf.len() < end {
            return Err(XattrSiblingSpecError::Truncated);
        }
        let val = Self {
            flags,
            xdata: buf[XATTR_VAL_HEADER_SIZE..end].to_vec(),
        };
        val.validate()?;
        Ok(val)
    }
}

/// On-disk `j_sibling_key_t` (`16` bytes LE, `APFS_TYPE_SIBLING_LINK = 5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsSiblingLinkKeyWire {
    pub obj_id: u64,
    pub sibling_id: u64,
}

impl ApfsSiblingLinkKeyWire {
    pub fn encode_le(&self) -> [u8; SIBLING_LINK_KEY_WIRE_SIZE] {
        let mut out = [0u8; SIBLING_LINK_KEY_WIRE_SIZE];
        out[0..8].copy_from_slice(&pack_key_hdr(self.obj_id, APFS_TYPE_SIBLING_LINK).to_le_bytes());
        out[8..16].copy_from_slice(&self.sibling_id.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, XattrSiblingSpecError> {
        if buf.len() < SIBLING_LINK_KEY_WIRE_SIZE {
            return Err(XattrSiblingSpecError::Truncated);
        }
        let (obj_id, rec_type) = unpack_key_hdr(rd_u64_le(buf, 0));
        if rec_type != APFS_TYPE_SIBLING_LINK {
            return Err(XattrSiblingSpecError::InvalidKeyType);
        }
        Ok(Self {
            obj_id,
            sibling_id: rd_u64_le(buf, 8),
        })
    }

    #[inline]
    pub fn cmp_key(&self, other: &Self) -> Ordering {
        self.obj_id
            .cmp(&other.obj_id)
            .then_with(|| self.sibling_id.cmp(&other.sibling_id))
    }
}

/// On-disk `j_sibling_val_t` (`parent_id(8) + name_len(2) + NUL-terminated UTF-8 name`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsSiblingLinkValWire {
    pub parent_id: u64,
    pub name: String,
}

impl ApfsSiblingLinkValWire {
    pub fn encode_le(&self) -> Result<Vec<u8>, XattrSiblingSpecError> {
        let name_bytes = self.name.as_bytes();
        let name_len = name_bytes
            .len()
            .checked_add(1)
            .ok_or(XattrSiblingSpecError::NameTooLong)?;
        let name_len_u16 =
            u16::try_from(name_len).map_err(|_| XattrSiblingSpecError::NameTooLong)?;
        let mut out = Vec::with_capacity(SIBLING_LINK_VAL_HEADER_SIZE + name_len);
        out.extend_from_slice(&self.parent_id.to_le_bytes());
        out.extend_from_slice(&name_len_u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.push(0);
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, XattrSiblingSpecError> {
        if buf.len() < SIBLING_LINK_VAL_HEADER_SIZE {
            return Err(XattrSiblingSpecError::Truncated);
        }
        let parent_id = rd_u64_le(buf, 0);
        let name_len = rd_u16_le(buf, 8) as usize;
        let end = SIBLING_LINK_VAL_HEADER_SIZE
            .checked_add(name_len)
            .ok_or(XattrSiblingSpecError::Truncated)?;
        if buf.len() < end {
            return Err(XattrSiblingSpecError::Truncated);
        }
        let raw = &buf[SIBLING_LINK_VAL_HEADER_SIZE..end];
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
        let name = core::str::from_utf8(trimmed).map_err(|_| XattrSiblingSpecError::InvalidUtf8)?;
        Ok(Self {
            parent_id,
            name: String::from(name),
        })
    }
}

/// On-disk `j_sibling_map_key_t` (`8` bytes LE, `APFS_TYPE_SIBLING_MAP = 12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsSiblingMapKeyWire {
    pub sibling_id: u64,
}

impl ApfsSiblingMapKeyWire {
    pub fn encode_le(&self) -> [u8; SIBLING_MAP_KEY_WIRE_SIZE] {
        pack_key_hdr(self.sibling_id, APFS_TYPE_SIBLING_MAP).to_le_bytes()
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, XattrSiblingSpecError> {
        if buf.len() < SIBLING_MAP_KEY_WIRE_SIZE {
            return Err(XattrSiblingSpecError::Truncated);
        }
        let (sibling_id, rec_type) = unpack_key_hdr(rd_u64_le(buf, 0));
        if rec_type != APFS_TYPE_SIBLING_MAP {
            return Err(XattrSiblingSpecError::InvalidKeyType);
        }
        Ok(Self { sibling_id })
    }

    #[inline]
    pub fn cmp_key(&self, other: &Self) -> Ordering {
        self.sibling_id.cmp(&other.sibling_id)
    }
}

/// On-disk `j_sibling_map_val_t` (`8` bytes LE: `file_id: u64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsSiblingMapValWire {
    pub file_id: u64,
}

impl ApfsSiblingMapValWire {
    pub fn encode_le(&self) -> [u8; SIBLING_MAP_VAL_WIRE_SIZE] {
        self.file_id.to_le_bytes()
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, XattrSiblingSpecError> {
        if buf.len() < SIBLING_MAP_VAL_WIRE_SIZE {
            return Err(XattrSiblingSpecError::Truncated);
        }
        Ok(Self {
            file_id: rd_u64_le(buf, 0),
        })
    }
}
