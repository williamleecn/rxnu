#![forbid(unsafe_code)]

//! Apple HFS+/HFSX `com.apple.decmpfs` (`AttributesFile` inline `kHFSPlusAttrInlineData`)
//! and Big-Endian Resource-Fork (`'cmpf'`) Chunk Offset Table Specification.
//!
//! Pure `#![no_std]` + `alloc`, zero `unsafe`, zero lock primitives.

use alloc::vec::Vec;

/// `DECMPFS_MAGIC` (`"cmpf"`, little-endian inside `decmpfs_disk_header`).
pub const HFS_DECMPFS_MAGIC: u32 = 0x636D_7066;

/// Extended attribute name used in HFS+ Attributes B-Tree.
pub const HFS_DECMPFS_XATTR_NAME: &str = "com.apple.decmpfs";

/// Fixed size of `decmpfs_disk_header`.
pub const HFS_DECMPFS_DISK_HEADER_SIZE: usize = 16;

/// `UF_COMPRESSED` BSD flag bit (`0x20`).
pub const HFS_UF_COMPRESSED: u32 = 0x0000_0020;

/// HFS+ `kHFSPlusAttrInlineData` record type (`0x10`).
pub const HFS_PLUS_ATTR_INLINE_DATA_TAG: u32 = 0x10;

/// Classic Apple Resource Fork Header size (`256` bytes, big-endian).
pub const HFS_RSRC_HEADER_SIZE: usize = 256;

/// Minimum size of a Resource Fork Map header + type list count.
pub const HFS_RSRC_MAP_MIN_SIZE: usize = 30;

/// FourCC `'cmpf'` resource type tag in big-endian Resource Map.
pub const HFS_CMPF_RES_TYPE: [u8; 4] = *b"cmpf";

/// Standard `64 KiB` chunk size.
pub const HFS_DECMPFS_CHUNK_SIZE: usize = 65_536;

/// Supported compression types for `decmpfs_disk_header`.
pub const HFS_CMP_TYPE_UNCOMPRESSED_INLINE: u32 = 1;
pub const HFS_CMP_TYPE_ZLIB_INLINE: u32 = 3;
pub const HFS_CMP_TYPE_ZLIB_RSRC: u32 = 4;
pub const HFS_CMP_TYPE_LZVN_INLINE: u32 = 7;
pub const HFS_CMP_TYPE_LZVN_RSRC: u32 = 8;
pub const HFS_CMP_TYPE_LZFSE_INLINE: u32 = 11;
pub const HFS_CMP_TYPE_LZFSE_RSRC: u32 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HfsDecmpfsError {
    Truncated,
    BadMagic,
    InvalidAttrRecord,
    InvalidRsrcHeader,
    InvalidRsrcMap,
    MissingCmpfResource,
    UnsupportedCompressionType,
    InvalidChunkTable,
    NonMonotonicOffset,
    ChunkOutOfBounds,
}

/// On-disk little-endian `decmpfs_disk_header` (`16` bytes) stored inside HFS+ `AttributesFile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfsDecmpfsDiskHeader {
    pub compression_magic: u32,
    pub compression_type: u32,
    pub uncompressed_size: u64,
}

impl HfsDecmpfsDiskHeader {
    pub const fn new(compression_type: u32, uncompressed_size: u64) -> Self {
        Self {
            compression_magic: HFS_DECMPFS_MAGIC,
            compression_type,
            uncompressed_size,
        }
    }

    pub fn parse(buf: &[u8]) -> Result<Self, HfsDecmpfsError> {
        if buf.len() < HFS_DECMPFS_DISK_HEADER_SIZE {
            return Err(HfsDecmpfsError::Truncated);
        }
        let compression_magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if compression_magic != HFS_DECMPFS_MAGIC {
            return Err(HfsDecmpfsError::BadMagic);
        }
        let compression_type = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let uncompressed_size = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        Ok(Self {
            compression_magic,
            compression_type,
            uncompressed_size,
        })
    }

    pub fn encode(&self) -> [u8; HFS_DECMPFS_DISK_HEADER_SIZE] {
        let mut out = [0u8; HFS_DECMPFS_DISK_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.compression_magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.compression_type.to_le_bytes());
        out[8..16].copy_from_slice(&self.uncompressed_size.to_le_bytes());
        out
    }

    pub const fn is_supported_type(&self) -> bool {
        matches!(
            self.compression_type,
            HFS_CMP_TYPE_UNCOMPRESSED_INLINE
                | HFS_CMP_TYPE_ZLIB_INLINE
                | HFS_CMP_TYPE_ZLIB_RSRC
                | HFS_CMP_TYPE_LZVN_INLINE
                | HFS_CMP_TYPE_LZVN_RSRC
                | HFS_CMP_TYPE_LZFSE_INLINE
                | HFS_CMP_TYPE_LZFSE_RSRC
        )
    }

    pub const fn is_rsrc_compressed(&self) -> bool {
        matches!(
            self.compression_type,
            HFS_CMP_TYPE_ZLIB_RSRC | HFS_CMP_TYPE_LZVN_RSRC | HFS_CMP_TYPE_LZFSE_RSRC
        )
    }
}

/// Encodes an HFS+ `kHFSPlusAttrInlineData` record carrying a `decmpfs_disk_header`.
/// Format (big-endian header fields per TN1150):
/// `[record_type: u32 BE (0x10), reserved: u64 BE (0), attr_size: u32 BE, attr_data...]`.
pub fn encode_hfs_attr_inline_decmpfs(header: &HfsDecmpfsDiskHeader, extra: &[u8]) -> Vec<u8> {
    let payload_len = HFS_DECMPFS_DISK_HEADER_SIZE + extra.len();
    let mut out = Vec::with_capacity(16 + payload_len);
    out.extend_from_slice(&HFS_PLUS_ATTR_INLINE_DATA_TAG.to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&(payload_len as u32).to_be_bytes());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(extra);
    out
}

/// Parses an HFS+ `kHFSPlusAttrInlineData` record and extracts its `HfsDecmpfsDiskHeader`.
pub fn parse_hfs_attr_inline_decmpfs(buf: &[u8]) -> Result<HfsDecmpfsDiskHeader, HfsDecmpfsError> {
    if buf.len() < 16 {
        return Err(HfsDecmpfsError::Truncated);
    }
    let record_type = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if record_type != HFS_PLUS_ATTR_INLINE_DATA_TAG {
        return Err(HfsDecmpfsError::InvalidAttrRecord);
    }
    let attr_size = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    let end = 16usize
        .checked_add(attr_size)
        .ok_or(HfsDecmpfsError::InvalidAttrRecord)?;
    if end > buf.len() {
        return Err(HfsDecmpfsError::Truncated);
    }
    HfsDecmpfsDiskHeader::parse(&buf[16..end])
}

/// Big-Endian HFS+ Resource Fork Header (`256` bytes total, first `16` bytes are offsets/lengths).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfsRsrcForkHeader {
    pub data_offset: u32,
    pub map_offset: u32,
    pub data_len: u32,
    pub map_len: u32,
}

impl HfsRsrcForkHeader {
    pub fn parse(rsrc: &[u8]) -> Result<Self, HfsDecmpfsError> {
        if rsrc.len() < HFS_RSRC_HEADER_SIZE {
            return Err(HfsDecmpfsError::Truncated);
        }
        let data_offset = u32::from_be_bytes([rsrc[0], rsrc[1], rsrc[2], rsrc[3]]);
        let map_offset = u32::from_be_bytes([rsrc[4], rsrc[5], rsrc[6], rsrc[7]]);
        let data_len = u32::from_be_bytes([rsrc[8], rsrc[9], rsrc[10], rsrc[11]]);
        let map_len = u32::from_be_bytes([rsrc[12], rsrc[13], rsrc[14], rsrc[15]]);

        let data_end = (data_offset as usize)
            .checked_add(data_len as usize)
            .ok_or(HfsDecmpfsError::InvalidRsrcHeader)?;
        let map_end = (map_offset as usize)
            .checked_add(map_len as usize)
            .ok_or(HfsDecmpfsError::InvalidRsrcHeader)?;

        if (data_offset as usize) < HFS_RSRC_HEADER_SIZE
            || data_end > map_offset as usize
            || map_end > rsrc.len()
        {
            return Err(HfsDecmpfsError::InvalidRsrcHeader);
        }
        Ok(Self {
            data_offset,
            map_offset,
            data_len,
            map_len,
        })
    }
}

/// Verified location of a single chunk inside an encoded HFS+ `'cmpf'` resource fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfsCmpfChunkLocation {
    pub chunk_index: u32,
    pub data_fork_offset: usize,
    pub chunk_len: u32,
    pub logical_start: u64,
    pub logical_len: u32,
}

fn expected_chunks(uncompressed_size: u64) -> usize {
    if uncompressed_size == 0 {
        0
    } else {
        let cs = HFS_DECMPFS_CHUNK_SIZE as u64;
        ((uncompressed_size - 1) / cs + 1) as usize
    }
}

/// Encodes a complete HFS+ Big-Endian Resource Fork containing a single `'cmpf'` resource
/// whose payload is `<u32 num_chunks LE, [(u32 off LE, u32 len LE); num_chunks], chunk_bytes...>`.
pub fn encode_hfs_decmpfs_rsrc_fork(
    header: &HfsDecmpfsDiskHeader,
    chunks: &[&[u8]],
) -> Result<Vec<u8>, HfsDecmpfsError> {
    if header.compression_magic != HFS_DECMPFS_MAGIC {
        return Err(HfsDecmpfsError::BadMagic);
    }
    if !header.is_rsrc_compressed() {
        return Err(HfsDecmpfsError::UnsupportedCompressionType);
    }
    let expected = expected_chunks(header.uncompressed_size);
    if chunks.len() != expected {
        return Err(HfsDecmpfsError::InvalidChunkTable);
    }

    let table_len = 4usize
        .checked_add(chunks.len().checked_mul(8).ok_or(HfsDecmpfsError::InvalidChunkTable)?)
        .ok_or(HfsDecmpfsError::InvalidChunkTable)?;
    let mut payload_len = 0usize;
    for c in chunks {
        payload_len = payload_len
            .checked_add(c.len())
            .ok_or(HfsDecmpfsError::ChunkOutOfBounds)?;
    }
    let res_data_len = table_len
        .checked_add(payload_len)
        .ok_or(HfsDecmpfsError::ChunkOutOfBounds)?;
    let data_section_len = 4usize
        .checked_add(res_data_len)
        .ok_or(HfsDecmpfsError::ChunkOutOfBounds)?;

    // Resource map: 16B header copy + 4B next + 2B refnum + 2B attrs + 2B type_list_off + 2B name_list_off
    //             + 2B num_types_minus_1 + 8B type entry ('cmpf') + 12B ref entry = 50 bytes.
    let type_list_off: u16 = 28;
    let map_len: usize = 50;
    let name_list_off: u16 = map_len as u16;

    let data_offset: u32 = HFS_RSRC_HEADER_SIZE as u32;
    let map_offset: u32 = data_offset
        .checked_add(data_section_len as u32)
        .ok_or(HfsDecmpfsError::InvalidRsrcHeader)?;

    let total_len = (map_offset as usize) + map_len;
    let mut out = Vec::with_capacity(total_len);

    // 1. 256-byte BE Resource Fork Header
    let mut hdr_16 = [0u8; 16];
    hdr_16[0..4].copy_from_slice(&data_offset.to_be_bytes());
    hdr_16[4..8].copy_from_slice(&map_offset.to_be_bytes());
    hdr_16[8..12].copy_from_slice(&(data_section_len as u32).to_be_bytes());
    hdr_16[12..16].copy_from_slice(&(map_len as u32).to_be_bytes());
    out.extend_from_slice(&hdr_16);
    out.resize(HFS_RSRC_HEADER_SIZE, 0);

    // 2. Resource Data Section: 4-byte BE length + LE chunk table + chunk bytes
    out.extend_from_slice(&(res_data_len as u32).to_be_bytes());
    out.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
    let mut cur_off = table_len;
    for c in chunks {
        let off_u32 = u32::try_from(cur_off).map_err(|_| HfsDecmpfsError::ChunkOutOfBounds)?;
        let len_u32 = u32::try_from(c.len()).map_err(|_| HfsDecmpfsError::ChunkOutOfBounds)?;
        out.extend_from_slice(&off_u32.to_le_bytes());
        out.extend_from_slice(&len_u32.to_le_bytes());
        cur_off = cur_off.checked_add(c.len()).ok_or(HfsDecmpfsError::ChunkOutOfBounds)?;
    }
    for c in chunks {
        out.extend_from_slice(c);
    }

    // 3. Big-Endian Resource Map with single 'cmpf' type entry & resource id 1 at data offset 0
    out.extend_from_slice(&hdr_16);
    out.extend_from_slice(&0u32.to_be_bytes()); // next resource map handle
    out.extend_from_slice(&0u16.to_be_bytes()); // file ref number
    out.extend_from_slice(&0u16.to_be_bytes()); // resource fork attributes
    out.extend_from_slice(&type_list_off.to_be_bytes());
    out.extend_from_slice(&name_list_off.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // num_types - 1 = 0 (1 type)
    out.extend_from_slice(&HFS_CMPF_RES_TYPE);
    out.extend_from_slice(&0u16.to_be_bytes()); // num_resources - 1 = 0 (1 resource)
    out.extend_from_slice(&10u16.to_be_bytes()); // offset from type list start to ref list
    out.extend_from_slice(&1u16.to_be_bytes()); // resource ID
    out.extend_from_slice(&0xFFFFu16.to_be_bytes()); // no name
    out.extend_from_slice(&0u32.to_be_bytes()); // attrs (0) + 24-bit data offset (0)
    out.extend_from_slice(&0u32.to_be_bytes()); // reserved resource handle

    Ok(out)
}

fn find_cmpf_resource_payload(rsrc: &[u8]) -> Result<(usize, &[u8]), HfsDecmpfsError> {
    let hdr = HfsRsrcForkHeader::parse(rsrc)?;
    let map = &rsrc[hdr.map_offset as usize..(hdr.map_offset + hdr.map_len) as usize];
    if map.len() < HFS_RSRC_MAP_MIN_SIZE {
        return Err(HfsDecmpfsError::InvalidRsrcMap);
    }
    let type_list_off = u16::from_be_bytes([map[24], map[25]]) as usize;
    if type_list_off + 2 > map.len() {
        return Err(HfsDecmpfsError::InvalidRsrcMap);
    }
    let num_types = u16::from_be_bytes([map[type_list_off], map[type_list_off + 1]]) as usize + 1;
    let mut found_ref_off: Option<usize> = None;
    for i in 0..num_types {
        let ent = type_list_off + 2 + i * 8;
        if ent + 8 > map.len() {
            return Err(HfsDecmpfsError::InvalidRsrcMap);
        }
        if map[ent..ent + 4] == HFS_CMPF_RES_TYPE {
            let ref_rel = u16::from_be_bytes([map[ent + 6], map[ent + 7]]) as usize;
            found_ref_off = Some(type_list_off + ref_rel);
            break;
        }
    }
    let ref_off = found_ref_off.ok_or(HfsDecmpfsError::MissingCmpfResource)?;
    if ref_off + 12 > map.len() {
        return Err(HfsDecmpfsError::InvalidRsrcMap);
    }
    let attrs_and_off = u32::from_be_bytes([map[ref_off + 4], map[ref_off + 5], map[ref_off + 6], map[ref_off + 7]]);
    let rel_data_off = (attrs_and_off & 0x00FF_FFFF) as usize;
    let abs_len_off = (hdr.data_offset as usize)
        .checked_add(rel_data_off)
        .ok_or(HfsDecmpfsError::InvalidRsrcMap)?;
    let data_end = (hdr.data_offset as usize) + (hdr.data_len as usize);
    if abs_len_off + 4 > data_end {
        return Err(HfsDecmpfsError::Truncated);
    }
    let res_len = u32::from_be_bytes([
        rsrc[abs_len_off],
        rsrc[abs_len_off + 1],
        rsrc[abs_len_off + 2],
        rsrc[abs_len_off + 3],
    ]) as usize;
    let payload_start = abs_len_off + 4;
    let payload_end = payload_start
        .checked_add(res_len)
        .ok_or(HfsDecmpfsError::ChunkOutOfBounds)?;
    if payload_end > data_end {
        return Err(HfsDecmpfsError::Truncated);
    }
    Ok((payload_start, &rsrc[payload_start..payload_end]))
}

/// Locates and strictly validates a single `64 KiB` compressed chunk inside an HFS+ `'cmpf'` resource fork.
pub fn locate_hfs_decmpfs_rsrc_chunk(
    rsrc: &[u8],
    uncompressed_size: u64,
    chunk_index: u32,
) -> Result<HfsCmpfChunkLocation, HfsDecmpfsError> {
    let (payload_abs_start, payload) = find_cmpf_resource_payload(rsrc)?;
    if payload.len() < 4 {
        return Err(HfsDecmpfsError::Truncated);
    }
    let num_chunks = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    if num_chunks != expected_chunks(uncompressed_size) {
        return Err(HfsDecmpfsError::InvalidChunkTable);
    }
    let table_end = 4usize
        .checked_add(num_chunks.checked_mul(8).ok_or(HfsDecmpfsError::InvalidChunkTable)?)
        .ok_or(HfsDecmpfsError::InvalidChunkTable)?;
    if payload.len() < table_end {
        return Err(HfsDecmpfsError::Truncated);
    }
    let mut prev_end = table_end;
    let mut target: Option<(u32, u32)> = None;
    for i in 0..num_chunks {
        let base = 4 + i * 8;
        let off = u32::from_le_bytes([
            payload[base],
            payload[base + 1],
            payload[base + 2],
            payload[base + 3],
        ]);
        let len = u32::from_le_bytes([
            payload[base + 4],
            payload[base + 5],
            payload[base + 6],
            payload[base + 7],
        ]);
        if (off as usize) < prev_end {
            return Err(HfsDecmpfsError::NonMonotonicOffset);
        }
        let end = (off as usize)
            .checked_add(len as usize)
            .ok_or(HfsDecmpfsError::ChunkOutOfBounds)?;
        if end > payload.len() {
            return Err(HfsDecmpfsError::ChunkOutOfBounds);
        }
        prev_end = end;
        if i as u32 == chunk_index {
            target = Some((off, len));
        }
    }
    let (rel_off, chunk_len) = target.ok_or(HfsDecmpfsError::ChunkOutOfBounds)?;
    let logical_start = (chunk_index as u64) * (HFS_DECMPFS_CHUNK_SIZE as u64);
    let logical_len = uncompressed_size
        .saturating_sub(logical_start)
        .min(HFS_DECMPFS_CHUNK_SIZE as u64) as u32;
    Ok(HfsCmpfChunkLocation {
        chunk_index,
        data_fork_offset: payload_abs_start + rel_off as usize,
        chunk_len,
        logical_start,
        logical_len,
    })
}

/// Resolves the reported POSIX `st_size` for a file under `UF_COMPRESSED` semantics.
///
/// Returns `header.uncompressed_size` when `UF_COMPRESSED` is set and the `com.apple.decmpfs`
/// header is valid with a supported compression type; otherwise falls back to `raw_data_fork_size`.
pub fn resolve_hfs_uf_compressed_stat_size(
    bsd_flags: u32,
    raw_data_fork_size: u64,
    decmpfs_xattr: Option<&[u8]>,
) -> u64 {
    if (bsd_flags & HFS_UF_COMPRESSED) == 0 {
        return raw_data_fork_size;
    }
    if let Some(xattr) = decmpfs_xattr {
        if let Ok(hdr) = HfsDecmpfsDiskHeader::parse(xattr) {
            if hdr.is_supported_type() {
                return hdr.uncompressed_size;
            }
        }
    }
    raw_data_fork_size
}
