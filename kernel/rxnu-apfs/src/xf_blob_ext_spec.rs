#![forbid(unsafe_code)]

//! Apple File System Reference Extended-Fields Blob (`xf_blob_t` + `x_field_t`)
//! zero-copy parser, 8-byte-aligned builder, `ApfsDstreamWire` (40B LE), and
//! typed inode/dir-rec extended-field lookup helpers.

use alloc::vec::Vec;

pub use crate::consts::{
    DREC_EXT_TYPE_SIBLING_ID, INO_EXT_TYPE_DIR_STATS_KEY, INO_EXT_TYPE_DOCUMENT_ID,
    INO_EXT_TYPE_DELTA_TREE_OID, INO_EXT_TYPE_FINDER_INFO, INO_EXT_TYPE_FS_UUID, INO_EXT_TYPE_NAME,
    INO_EXT_TYPE_ORIG_SYNC_ROOT_ID, INO_EXT_TYPE_PREV_FSIZE, INO_EXT_TYPE_PURGEABLE_FLAGS,
    INO_EXT_TYPE_RDEV, INO_EXT_TYPE_RESERVED_12, INO_EXT_TYPE_RESERVED_6, INO_EXT_TYPE_RESERVED_9,
    INO_EXT_TYPE_SNAP_XID, INO_EXT_TYPE_SPARSE_BYTES, XF_CHILDREN_INHERIT, XF_DATA_DEPENDENT,
    XF_DO_NOT_COPY, XF_RESERVED_4, XF_RESERVED_40, XF_RESERVED_80, XF_SYSTEM_FIELD, XF_USER_FIELD,
};
pub use crate::consts::INO_EXT_TYPE_DSTREAM;

/// Attribution tag extended field type (`INO_EXT_TYPE_ATTRIBUTION_TAG = 17`).
pub const INO_EXT_TYPE_ATTRIBUTION_TAG: u8 = 17;

/// Size of `xf_blob_t` header (`xf_num_exts: u16` + `xf_used_data: u16`).
pub const XF_BLOB_HEADER_SIZE: usize = 4;

/// Size of a single `x_field_t` entry header (`x_type: u8`, `x_flags: u8`, `x_size: u16`).
pub const X_FIELD_HEADER_SIZE: usize = 4;

/// Alignment required for each extended field payload inside `xf_blob_t`.
pub const XF_PAYLOAD_ALIGN: usize = 8;

/// Wire size of `j_dstream_t` (`ApfsDstreamWire`, 40 bytes LE).
pub const APFS_DSTREAM_WIRE_SIZE: usize = 40;

/// Fixed byte size of `INO_EXT_TYPE_FINDER_INFO` payload.
pub const APFS_FINDER_INFO_SIZE: usize = 32;

/// Errors returned by APFS `xf_blob_t` and `ApfsDstreamWire` codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XfBlobError {
    /// Input buffer is shorter than the declared header or payload bytes.
    Truncated,
    /// `xf_used_data` or field count overflows `u16` or buffer bounds.
    SizeOverflow,
}

/// Rounds `len` up to the next 8-byte boundary.
#[inline]
pub const fn align_up_8(len: usize) -> usize {
    (len + (XF_PAYLOAD_ALIGN - 1)) & !(XF_PAYLOAD_ALIGN - 1)
}

/// Zero-copy view of one extended field inside a parsed `xf_blob_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsXFieldView<'a> {
    pub x_type: u8,
    pub x_flags: u8,
    pub data: &'a [u8],
}

/// On-disk `j_dstream_t` data stream descriptor (40 bytes LE).
///
/// Layout:
/// - `+0x00`: `size: u64`
/// - `+0x08`: `alloced_size: u64`
/// - `+0x10`: `default_crypto_id: u64`
/// - `+0x18`: `total_bytes_written: u64`
/// - `+0x20`: `total_bytes_read: u64`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApfsDstreamWire {
    pub size: u64,
    pub alloced_size: u64,
    pub default_crypto_id: u64,
    pub total_bytes_written: u64,
    pub total_bytes_read: u64,
}

impl ApfsDstreamWire {
    /// Encodes this `j_dstream_t` into a 40-byte little-endian array.
    pub fn encode_le(&self) -> [u8; APFS_DSTREAM_WIRE_SIZE] {
        let mut out = [0u8; APFS_DSTREAM_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.size.to_le_bytes());
        out[8..16].copy_from_slice(&self.alloced_size.to_le_bytes());
        out[16..24].copy_from_slice(&self.default_crypto_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.total_bytes_written.to_le_bytes());
        out[32..40].copy_from_slice(&self.total_bytes_read.to_le_bytes());
        out
    }

    /// Decodes a `j_dstream_t` from the start of a little-endian buffer.
    pub fn decode_le(buf: &[u8]) -> Result<Self, XfBlobError> {
        if buf.len() < APFS_DSTREAM_WIRE_SIZE {
            return Err(XfBlobError::Truncated);
        }
        Ok(Self {
            size: u64::from_le_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            alloced_size: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            default_crypto_id: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
            total_bytes_written: u64::from_le_bytes([
                buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
            ]),
            total_bytes_read: u64::from_le_bytes([
                buf[32], buf[33], buf[34], buf[35], buf[36], buf[37], buf[38], buf[39],
            ]),
        })
    }
}

/// Builder for Apple APFS `xf_blob_t` extended-field containers with 8-byte payload alignment.
#[derive(Debug, Default, Clone)]
pub struct ApfsXfBlobBuilder {
    fields: Vec<(u8, u8, Vec<u8>)>,
}

impl ApfsXfBlobBuilder {
    /// Creates an empty `xf_blob_t` builder.
    #[inline]
    pub const fn new() -> Self {
        Self { fields: Vec::new() }
    }

    /// Appends a raw extended field entry.
    pub fn push_raw(&mut self, x_type: u8, x_flags: u8, data: &[u8]) -> &mut Self {
        self.fields.push((x_type, x_flags, data.to_vec()));
        self
    }

    /// Appends a NUL-terminated UTF-8 `INO_EXT_TYPE_NAME` field.
    pub fn push_name(&mut self, name: &str) -> &mut Self {
        let mut payload = Vec::with_capacity(name.len() + 1);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        self.push_raw(INO_EXT_TYPE_NAME, XF_DO_NOT_COPY, &payload)
    }

    /// Appends a 40-byte `INO_EXT_TYPE_DSTREAM` field.
    pub fn push_dstream(&mut self, dstream: &ApfsDstreamWire) -> &mut Self {
        let bytes = dstream.encode_le();
        self.push_raw(INO_EXT_TYPE_DSTREAM, XF_SYSTEM_FIELD, &bytes)
    }

    /// Appends a 4-byte `INO_EXT_TYPE_DOCUMENT_ID` field.
    pub fn push_document_id(&mut self, doc_id: u32) -> &mut Self {
        self.push_raw(INO_EXT_TYPE_DOCUMENT_ID, XF_SYSTEM_FIELD, &doc_id.to_le_bytes())
    }

    /// Appends an 8-byte `INO_EXT_TYPE_SPARSE_BYTES` field.
    pub fn push_sparse_bytes(&mut self, sparse_bytes: u64) -> &mut Self {
        self.push_raw(INO_EXT_TYPE_SPARSE_BYTES, XF_SYSTEM_FIELD, &sparse_bytes.to_le_bytes())
    }

    /// Appends a 32-byte `INO_EXT_TYPE_FINDER_INFO` field.
    pub fn push_finder_info(&mut self, info: &[u8; APFS_FINDER_INFO_SIZE]) -> &mut Self {
        self.push_raw(INO_EXT_TYPE_FINDER_INFO, XF_USER_FIELD, info)
    }

    /// Appends a 4-byte `INO_EXT_TYPE_RDEV` device-number field.
    pub fn push_rdev(&mut self, rdev: u32) -> &mut Self {
        self.push_raw(INO_EXT_TYPE_RDEV, XF_SYSTEM_FIELD, &rdev.to_le_bytes())
    }

    /// Encodes the accumulated entries into an 8-byte-aligned `xf_blob_t` byte buffer.
    pub fn build(&self) -> Result<Vec<u8>, XfBlobError> {
        let num_exts = u16::try_from(self.fields.len()).map_err(|_| XfBlobError::SizeOverflow)?;
        let mut used_data = 0usize;
        for (_, _, data) in &self.fields {
            let aligned = align_up_8(data.len());
            used_data = used_data
                .checked_add(aligned)
                .ok_or(XfBlobError::SizeOverflow)?;
        }
        let used_u16 = u16::try_from(used_data).map_err(|_| XfBlobError::SizeOverflow)?;
        let headers_len = XF_BLOB_HEADER_SIZE + self.fields.len() * X_FIELD_HEADER_SIZE;
        let mut out = Vec::with_capacity(headers_len + used_data);
        out.extend_from_slice(&num_exts.to_le_bytes());
        out.extend_from_slice(&used_u16.to_le_bytes());
        for (x_type, x_flags, data) in &self.fields {
            let x_size = u16::try_from(data.len()).map_err(|_| XfBlobError::SizeOverflow)?;
            out.push(*x_type);
            out.push(*x_flags);
            out.extend_from_slice(&x_size.to_le_bytes());
        }
        for (_, _, data) in &self.fields {
            out.extend_from_slice(data);
            let pad = align_up_8(data.len()) - data.len();
            out.resize(out.len() + pad, 0);
        }
        Ok(out)
    }
}

/// Zero-copy parser for an APFS `xf_blob_t` buffer returning borrowed `ApfsXFieldView` slices.
pub fn parse_xf_blob<'a>(buf: &'a [u8]) -> Result<Vec<ApfsXFieldView<'a>>, XfBlobError> {
    if buf.len() < XF_BLOB_HEADER_SIZE {
        return Err(XfBlobError::Truncated);
    }
    let num_exts = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    let used_data = u16::from_le_bytes([buf[2], buf[3]]) as usize;
    let headers_end = num_exts
        .checked_mul(X_FIELD_HEADER_SIZE)
        .and_then(|n| n.checked_add(XF_BLOB_HEADER_SIZE))
        .ok_or(XfBlobError::SizeOverflow)?;
    let blob_end = headers_end
        .checked_add(used_data)
        .ok_or(XfBlobError::SizeOverflow)?;
    if headers_end > buf.len() || blob_end > buf.len() {
        return Err(XfBlobError::Truncated);
    }

    let mut out = Vec::with_capacity(num_exts);
    let mut pos = headers_end;
    for i in 0..num_exts {
        let off = XF_BLOB_HEADER_SIZE + i * X_FIELD_HEADER_SIZE;
        let x_type = buf[off];
        let x_flags = buf[off + 1];
        let x_size = u16::from_le_bytes([buf[off + 2], buf[off + 3]]) as usize;
        let data_end = pos.checked_add(x_size).ok_or(XfBlobError::SizeOverflow)?;
        let next_pos = pos
            .checked_add(align_up_8(x_size))
            .ok_or(XfBlobError::SizeOverflow)?;
        if data_end > blob_end || next_pos > blob_end {
            return Err(XfBlobError::Truncated);
        }
        out.push(ApfsXFieldView {
            x_type,
            x_flags,
            data: &buf[pos..data_end],
        });
        pos = next_pos;
    }
    Ok(out)
}

/// Finds the first `INO_EXT_TYPE_NAME` extended field and decodes it as UTF-8 (trimming trailing NUL).
pub fn find_name<'a>(fields: &[ApfsXFieldView<'a>]) -> Option<&'a str> {
    let raw = fields
        .iter()
        .find(|f| f.x_type == INO_EXT_TYPE_NAME)?
        .data;
    let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
    core::str::from_utf8(trimmed).ok()
}

/// Finds and decodes the first 40-byte `INO_EXT_TYPE_DSTREAM` field.
pub fn find_dstream(fields: &[ApfsXFieldView<'_>]) -> Option<ApfsDstreamWire> {
    let raw = fields
        .iter()
        .find(|f| f.x_type == INO_EXT_TYPE_DSTREAM)?
        .data;
    ApfsDstreamWire::decode_le(raw).ok()
}

/// Finds and decodes the first 4-byte `INO_EXT_TYPE_DOCUMENT_ID` field.
pub fn find_document_id(fields: &[ApfsXFieldView<'_>]) -> Option<u32> {
    let raw = fields
        .iter()
        .find(|f| f.x_type == INO_EXT_TYPE_DOCUMENT_ID)?
        .data;
    if raw.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// Finds and decodes the first 8-byte `INO_EXT_TYPE_SPARSE_BYTES` field.
pub fn find_sparse_bytes(fields: &[ApfsXFieldView<'_>]) -> Option<u64> {
    let raw = fields
        .iter()
        .find(|f| f.x_type == INO_EXT_TYPE_SPARSE_BYTES)?
        .data;
    if raw.len() < 8 {
        return None;
    }
    Some(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

/// Finds the first 32-byte `INO_EXT_TYPE_FINDER_INFO` payload slice.
pub fn find_finder_info<'a>(fields: &[ApfsXFieldView<'a>]) -> Option<&'a [u8; APFS_FINDER_INFO_SIZE]> {
    let raw = fields
        .iter()
        .find(|f| f.x_type == INO_EXT_TYPE_FINDER_INFO)?
        .data;
    if raw.len() < APFS_FINDER_INFO_SIZE {
        return None;
    }
    raw[..APFS_FINDER_INFO_SIZE].try_into().ok()
}

/// Finds and decodes the first 4-byte `INO_EXT_TYPE_RDEV` device number field.
pub fn find_rdev(fields: &[ApfsXFieldView<'_>]) -> Option<u32> {
    let raw = fields
        .iter()
        .find(|f| f.x_type == INO_EXT_TYPE_RDEV)?
        .data;
    if raw.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}
