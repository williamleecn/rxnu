#![forbid(unsafe_code)]

//! Darwin 25 `bsd/sys/decmpfs.h` APFS `com.apple.decmpfs` (`"cmpf"`) Inline &
//! Resource-Fork `64 KiB` Chunk Offset Table Specification.
//!
//! Pure `#![no_std]` + `alloc`, zero `unsafe`, zero lock primitives.
//! Complements `crate::decmpfs` without duplicating its cache/decoder types.

use alloc::vec::Vec;

/// `DECMPFS_MAGIC` (`'cmpf'`, little-endian on disk in `decmpfs_disk_header`).
pub const DECMPFS_SPEC_MAGIC: u32 = 0x636D_7066;

/// `DECMPFS_XATTR_NAME` from `bsd/sys/decmpfs.h`.
pub const DECMPFS_SPEC_XATTR_NAME: &str = "com.apple.decmpfs";

/// `MAX_DECMPFS_XATTR_SIZE` from `bsd/sys/decmpfs.h`.
pub const MAX_DECMPFS_XATTR_SIZE: usize = 3802;

/// Fixed size of `decmpfs_disk_header` (`magic + type + uncompressed_size`).
pub const DECMPFS_DISK_HEADER_SIZE: usize = 16;

/// BSD file flag `UF_COMPRESSED` (`sys/stat.h`).
pub const DECMPFS_UF_COMPRESSED: u32 = 0x0000_0020;

/// Standard AppleFSCompression chunk size (`64 KiB`).
pub const DECMPFS_SPEC_CHUNK_SIZE: usize = 65_536;

/// `bsd/sys/decmpfs.h` compression type identifiers.
pub const CMP_TYPE_UNCOMPRESSED_INLINE: u32 = 1;
pub const CMP_TYPE_ZLIB_INLINE: u32 = 3;
pub const CMP_TYPE_ZLIB_RSRC: u32 = 4;
pub const CMP_TYPE_LZVN_INLINE: u32 = 7;
pub const CMP_TYPE_LZVN_RSRC: u32 = 8;
pub const CMP_TYPE_LZFSE_INLINE: u32 = 11;
pub const CMP_TYPE_LZFSE_RSRC: u32 = 12;

/// `bsd/sys/decmpfs.h` dataless item type tags.
pub const DATALESS_CMPFS_TYPE: u32 = 0x8000_0001;
pub const DATALESS_PKG_CMPFS_TYPE: u32 = 0x8000_0002;
pub const DECMPFS_PKG_SIZE_MASK: u64 = 0x0000_00FF_FFFF_FFFF;
pub const DECMPFS_PKG_COUNT_MASK: u64 = 0x00FF_FFFF;
pub const DECMPFS_PKG_CHLD_COUNT_SHIFT: u32 = 40;

/// Type 3 Zlib inline uncompressed fallback marker (low nibble `0xF`, e.g. `0xFF` or `0x0F`).
pub const ZLIB_INLINE_RAW_PREFIX_NIBBLE: u8 = 0x0F;
/// Type 7 LZVN inline uncompressed fallback marker (`0x06`).
pub const LZVN_INLINE_RAW_PREFIX: u8 = 0x06;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecmpfsSpecError {
    Truncated,
    BadMagic,
    XattrTooLarge,
    UnsupportedType,
    InvalidOffsetTable,
    NonMonotonicOffset,
    ChunkOutOfBounds,
    RangeOutOfBounds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecmpfsCompressionKind {
    UncompressedInline,
    ZlibInline,
    ZlibRsrc,
    LzvnInline,
    LzvnRsrc,
    LzfseInline,
    LzfseRsrc,
}

impl DecmpfsCompressionKind {
    pub const fn from_type_id(type_id: u32) -> Result<Self, DecmpfsSpecError> {
        match type_id {
            CMP_TYPE_UNCOMPRESSED_INLINE => Ok(Self::UncompressedInline),
            CMP_TYPE_ZLIB_INLINE => Ok(Self::ZlibInline),
            CMP_TYPE_ZLIB_RSRC => Ok(Self::ZlibRsrc),
            CMP_TYPE_LZVN_INLINE => Ok(Self::LzvnInline),
            CMP_TYPE_LZVN_RSRC => Ok(Self::LzvnRsrc),
            CMP_TYPE_LZFSE_INLINE => Ok(Self::LzfseInline),
            CMP_TYPE_LZFSE_RSRC => Ok(Self::LzfseRsrc),
            _ => Err(DecmpfsSpecError::UnsupportedType),
        }
    }

    pub const fn type_id(self) -> u32 {
        match self {
            Self::UncompressedInline => CMP_TYPE_UNCOMPRESSED_INLINE,
            Self::ZlibInline => CMP_TYPE_ZLIB_INLINE,
            Self::ZlibRsrc => CMP_TYPE_ZLIB_RSRC,
            Self::LzvnInline => CMP_TYPE_LZVN_INLINE,
            Self::LzvnRsrc => CMP_TYPE_LZVN_RSRC,
            Self::LzfseInline => CMP_TYPE_LZFSE_INLINE,
            Self::LzfseRsrc => CMP_TYPE_LZFSE_RSRC,
        }
    }

    pub const fn is_inline(self) -> bool {
        matches!(self, Self::UncompressedInline | Self::ZlibInline | Self::LzvnInline | Self::LzfseInline)
    }

    pub const fn is_rsrc(self) -> bool {
        matches!(self, Self::ZlibRsrc | Self::LzvnRsrc | Self::LzfseRsrc)
    }
}

/// On-disk little-endian `decmpfs_disk_header` (`16` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecmpfsDiskHeader {
    pub compression_magic: u32,
    pub compression_type: u32,
    pub uncompressed_size: u64,
}

impl DecmpfsDiskHeader {
    pub const fn new(compression_type: u32, uncompressed_size: u64) -> Self {
        Self { compression_magic: DECMPFS_SPEC_MAGIC, compression_type, uncompressed_size }
    }

    pub fn parse(buf: &[u8]) -> Result<Self, DecmpfsSpecError> {
        if buf.len() < DECMPFS_DISK_HEADER_SIZE { return Err(DecmpfsSpecError::Truncated); }
        let compression_magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if compression_magic != DECMPFS_SPEC_MAGIC { return Err(DecmpfsSpecError::BadMagic); }
        let compression_type = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let uncompressed_size = u64::from_le_bytes([buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15]]);
        Ok(Self { compression_magic, compression_type, uncompressed_size })
    }

    pub fn encode(&self) -> [u8; DECMPFS_DISK_HEADER_SIZE] {
        let mut out = [0u8; DECMPFS_DISK_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.compression_magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.compression_type.to_le_bytes());
        out[8..16].copy_from_slice(&self.uncompressed_size.to_le_bytes());
        out
    }

    pub const fn kind(&self) -> Result<DecmpfsCompressionKind, DecmpfsSpecError> {
        DecmpfsCompressionKind::from_type_id(self.compression_type)
    }

    pub const fn is_dataless(&self) -> bool {
        self.compression_type == DATALESS_CMPFS_TYPE || self.compression_type == DATALESS_PKG_CMPFS_TYPE
    }

    pub const fn pkg_size(&self) -> u64 { self.uncompressed_size & DECMPFS_PKG_SIZE_MASK }

    pub const fn pkg_child_count(&self) -> u32 {
        ((self.uncompressed_size >> DECMPFS_PKG_CHLD_COUNT_SHIFT) & DECMPFS_PKG_COUNT_MASK) as u32
    }
}

/// Decoded view of an inline `com.apple.decmpfs` xattr payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InlineDecmpfsView<'a> {
    pub header: DecmpfsDiskHeader,
    pub kind: DecmpfsCompressionKind,
    pub is_raw_uncompressed: bool,
    pub payload: &'a [u8],
}

/// Parses and validates an inline `com.apple.decmpfs` xattr (`<= MAX_DECMPFS_XATTR_SIZE`).
pub fn parse_decmpfs_inline_xattr(xattr: &[u8]) -> Result<InlineDecmpfsView<'_>, DecmpfsSpecError> {
    if xattr.len() > MAX_DECMPFS_XATTR_SIZE {
        return Err(DecmpfsSpecError::XattrTooLarge);
    }
    let header = DecmpfsDiskHeader::parse(xattr)?;
    let kind = header.kind()?;
    if !kind.is_inline() {
        return Err(DecmpfsSpecError::UnsupportedType);
    }
    let attr_bytes = &xattr[DECMPFS_DISK_HEADER_SIZE..];
    match kind {
        DecmpfsCompressionKind::UncompressedInline => Ok(InlineDecmpfsView {
            header,
            kind,
            is_raw_uncompressed: true,
            payload: attr_bytes,
        }),
        DecmpfsCompressionKind::ZlibInline => {
            if let Some(&first) = attr_bytes.first() {
                if (first & ZLIB_INLINE_RAW_PREFIX_NIBBLE) == ZLIB_INLINE_RAW_PREFIX_NIBBLE {
                    return Ok(InlineDecmpfsView {
                        header,
                        kind,
                        is_raw_uncompressed: true,
                        payload: &attr_bytes[1..],
                    });
                }
            }
            Ok(InlineDecmpfsView {
                header,
                kind,
                is_raw_uncompressed: false,
                payload: attr_bytes,
            })
        }
        DecmpfsCompressionKind::LzvnInline => {
            if let Some(&first) = attr_bytes.first() {
                if first == LZVN_INLINE_RAW_PREFIX {
                    return Ok(InlineDecmpfsView {
                        header,
                        kind,
                        is_raw_uncompressed: true,
                        payload: &attr_bytes[1..],
                    });
                }
            }
            Ok(InlineDecmpfsView {
                header,
                kind,
                is_raw_uncompressed: false,
                payload: attr_bytes,
            })
        }
        DecmpfsCompressionKind::LzfseInline => Ok(InlineDecmpfsView {
            header,
            kind,
            is_raw_uncompressed: false,
            payload: attr_bytes,
        }),
        _ => Err(DecmpfsSpecError::UnsupportedType),
    }
}

/// Verified entry describing a single `64 KiB` compressed chunk in a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkTableSpan {
    pub chunk_index: u32,
    pub offset: u32,
    pub length: u32,
    pub logical_start: u64,
    pub logical_len: u32,
}

/// Random-access slice request mapped onto one `ChunkTableSpan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowChunkSlice {
    pub chunk_index: u32,
    pub chunk_offset: u32,
    pub chunk_len: u32,
    pub in_chunk_offset: u32,
    pub take_len: u32,
    pub logical_offset: u64,
}

/// Validated `64 KiB` chunk offset table for APFS resource-fork compression (Types `4`/`8`/`12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkOffsetTable {
    pub kind: DecmpfsCompressionKind,
    pub uncompressed_size: u64,
    pub chunk_size: usize,
    pub spans: Vec<ChunkTableSpan>,
}

fn expected_chunk_count(uncompressed_size: u64, chunk_size: usize) -> usize {
    if uncompressed_size == 0 {
        0
    } else {
        let cs = chunk_size as u64;
        ((uncompressed_size - 1) / cs + 1) as usize
    }
}

fn logical_bounds_for_chunk(uncompressed_size: u64, chunk_size: usize, idx: usize) -> (u64, u32) {
    let cs = chunk_size as u64;
    let start = (idx as u64).saturating_mul(cs);
    let rem = uncompressed_size.saturating_sub(start);
    (start, rem.min(cs) as u32)
}

/// Builds a Type `4` (Zlib) chunk-table stream:
/// `<u32 num_chunks LE, [(u32 rel_off LE, u32 len LE); num_chunks], payload_bytes...>`.
pub fn build_zlib_rsrc_table(
    uncompressed_size: u64,
    chunk_payloads: &[&[u8]],
) -> Result<(Vec<u8>, ChunkOffsetTable), DecmpfsSpecError> {
    let expected = expected_chunk_count(uncompressed_size, DECMPFS_SPEC_CHUNK_SIZE);
    if chunk_payloads.len() != expected {
        return Err(DecmpfsSpecError::InvalidOffsetTable);
    }
    let header_len = 4usize
        .checked_add(chunk_payloads.len().checked_mul(8).ok_or(DecmpfsSpecError::InvalidOffsetTable)?)
        .ok_or(DecmpfsSpecError::InvalidOffsetTable)?;
    let mut payload_total = 0usize;
    for p in chunk_payloads {
        payload_total = payload_total
            .checked_add(p.len())
            .ok_or(DecmpfsSpecError::ChunkOutOfBounds)?;
    }
    let mut buf = Vec::with_capacity(header_len + payload_total);
    buf.extend_from_slice(&(chunk_payloads.len() as u32).to_le_bytes());
    let mut spans = Vec::with_capacity(chunk_payloads.len());
    let mut cur = header_len;
    for (idx, p) in chunk_payloads.iter().enumerate() {
        let off_u32 = u32::try_from(cur).map_err(|_| DecmpfsSpecError::ChunkOutOfBounds)?;
        let len_u32 = u32::try_from(p.len()).map_err(|_| DecmpfsSpecError::ChunkOutOfBounds)?;
        buf.extend_from_slice(&off_u32.to_le_bytes());
        buf.extend_from_slice(&len_u32.to_le_bytes());
        let (logical_start, logical_len) =
            logical_bounds_for_chunk(uncompressed_size, DECMPFS_SPEC_CHUNK_SIZE, idx);
        spans.push(ChunkTableSpan {
            chunk_index: idx as u32,
            offset: off_u32,
            length: len_u32,
            logical_start,
            logical_len,
        });
        cur = cur.checked_add(p.len()).ok_or(DecmpfsSpecError::ChunkOutOfBounds)?;
    }
    for p in chunk_payloads {
        buf.extend_from_slice(p);
    }
    Ok((
        buf,
        ChunkOffsetTable {
            kind: DecmpfsCompressionKind::ZlibRsrc,
            uncompressed_size,
            chunk_size: DECMPFS_SPEC_CHUNK_SIZE,
            spans,
        },
    ))
}

/// Parses and validates a Type `4` (Zlib) chunk-table stream with strict monotonicity & bounds checks.
pub fn parse_zlib_rsrc_table(
    data: &[u8],
    uncompressed_size: u64,
) -> Result<ChunkOffsetTable, DecmpfsSpecError> {
    if data.len() < 4 {
        return Err(DecmpfsSpecError::Truncated);
    }
    let num_chunks = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let expected = expected_chunk_count(uncompressed_size, DECMPFS_SPEC_CHUNK_SIZE);
    if num_chunks != expected {
        return Err(DecmpfsSpecError::InvalidOffsetTable);
    }
    let table_end = 4usize
        .checked_add(num_chunks.checked_mul(8).ok_or(DecmpfsSpecError::InvalidOffsetTable)?)
        .ok_or(DecmpfsSpecError::InvalidOffsetTable)?;
    if data.len() < table_end {
        return Err(DecmpfsSpecError::Truncated);
    }
    let mut spans = Vec::with_capacity(num_chunks);
    let mut prev_end = table_end;
    for idx in 0..num_chunks {
        let base = 4 + idx * 8;
        let off = u32::from_le_bytes([data[base], data[base + 1], data[base + 2], data[base + 3]]);
        let len =
            u32::from_le_bytes([data[base + 4], data[base + 5], data[base + 6], data[base + 7]]);
        let off_usize = off as usize;
        let len_usize = len as usize;
        if off_usize < prev_end {
            return Err(DecmpfsSpecError::NonMonotonicOffset);
        }
        let end = off_usize
            .checked_add(len_usize)
            .ok_or(DecmpfsSpecError::ChunkOutOfBounds)?;
        if end > data.len() {
            return Err(DecmpfsSpecError::ChunkOutOfBounds);
        }
        prev_end = end;
        let (logical_start, logical_len) =
            logical_bounds_for_chunk(uncompressed_size, DECMPFS_SPEC_CHUNK_SIZE, idx);
        spans.push(ChunkTableSpan {
            chunk_index: idx as u32,
            offset: off,
            length: len,
            logical_start,
            logical_len,
        });
    }
    Ok(ChunkOffsetTable {
        kind: DecmpfsCompressionKind::ZlibRsrc,
        uncompressed_size,
        chunk_size: DECMPFS_SPEC_CHUNK_SIZE,
        spans,
    })
}

/// Builds a Type `8` (LZVN) or Type `12` (LZFSE) LE offset-table stream:
/// `<[u32 offset LE; num_chunks + 1], payload_bytes...>`.
pub fn build_le_offset_rsrc_table(
    kind: DecmpfsCompressionKind,
    uncompressed_size: u64,
    chunk_payloads: &[&[u8]],
) -> Result<(Vec<u8>, ChunkOffsetTable), DecmpfsSpecError> {
    if !matches!(
        kind,
        DecmpfsCompressionKind::LzvnRsrc | DecmpfsCompressionKind::LzfseRsrc
    ) {
        return Err(DecmpfsSpecError::UnsupportedType);
    }
    let expected = expected_chunk_count(uncompressed_size, DECMPFS_SPEC_CHUNK_SIZE);
    if chunk_payloads.len() != expected {
        return Err(DecmpfsSpecError::InvalidOffsetTable);
    }
    let header_entries = chunk_payloads.len() + 1;
    let header_len = header_entries
        .checked_mul(4)
        .ok_or(DecmpfsSpecError::InvalidOffsetTable)?;
    let mut payload_total = 0usize;
    for p in chunk_payloads {
        payload_total = payload_total
            .checked_add(p.len())
            .ok_or(DecmpfsSpecError::ChunkOutOfBounds)?;
    }
    let mut buf = Vec::with_capacity(header_len + payload_total);
    let mut spans = Vec::with_capacity(chunk_payloads.len());
    let mut cur = header_len;
    for (idx, p) in chunk_payloads.iter().enumerate() {
        let off_u32 = u32::try_from(cur).map_err(|_| DecmpfsSpecError::ChunkOutOfBounds)?;
        let len_u32 = u32::try_from(p.len()).map_err(|_| DecmpfsSpecError::ChunkOutOfBounds)?;
        buf.extend_from_slice(&off_u32.to_le_bytes());
        let (logical_start, logical_len) =
            logical_bounds_for_chunk(uncompressed_size, DECMPFS_SPEC_CHUNK_SIZE, idx);
        spans.push(ChunkTableSpan {
            chunk_index: idx as u32,
            offset: off_u32,
            length: len_u32,
            logical_start,
            logical_len,
        });
        cur = cur.checked_add(p.len()).ok_or(DecmpfsSpecError::ChunkOutOfBounds)?;
    }
    let end_u32 = u32::try_from(cur).map_err(|_| DecmpfsSpecError::ChunkOutOfBounds)?;
    buf.extend_from_slice(&end_u32.to_le_bytes());
    for p in chunk_payloads {
        buf.extend_from_slice(p);
    }
    Ok((
        buf,
        ChunkOffsetTable {
            kind,
            uncompressed_size,
            chunk_size: DECMPFS_SPEC_CHUNK_SIZE,
            spans,
        },
    ))
}

/// Parses and validates a Type `8` (LZVN) or Type `12` (LZFSE) LE offset-table stream.
pub fn parse_le_offset_rsrc_table(
    kind: DecmpfsCompressionKind,
    data: &[u8],
    uncompressed_size: u64,
) -> Result<ChunkOffsetTable, DecmpfsSpecError> {
    if !matches!(
        kind,
        DecmpfsCompressionKind::LzvnRsrc | DecmpfsCompressionKind::LzfseRsrc
    ) {
        return Err(DecmpfsSpecError::UnsupportedType);
    }
    let num_chunks = expected_chunk_count(uncompressed_size, DECMPFS_SPEC_CHUNK_SIZE);
    let table_end = (num_chunks + 1)
        .checked_mul(4)
        .ok_or(DecmpfsSpecError::InvalidOffsetTable)?;
    if data.len() < table_end {
        return Err(DecmpfsSpecError::Truncated);
    }
    let read_off = |i: usize| -> u32 {
        let b = i * 4;
        u32::from_le_bytes([data[b], data[b + 1], data[b + 2], data[b + 3]])
    };
    let mut prev = read_off(0);
    if (prev as usize) < table_end || (prev as usize) > data.len() {
        return Err(DecmpfsSpecError::ChunkOutOfBounds);
    }
    let mut spans = Vec::with_capacity(num_chunks);
    for idx in 0..num_chunks {
        let next = read_off(idx + 1);
        if next < prev {
            return Err(DecmpfsSpecError::NonMonotonicOffset);
        }
        if (next as usize) > data.len() {
            return Err(DecmpfsSpecError::ChunkOutOfBounds);
        }
        let len = next - prev;
        let (logical_start, logical_len) =
            logical_bounds_for_chunk(uncompressed_size, DECMPFS_SPEC_CHUNK_SIZE, idx);
        spans.push(ChunkTableSpan {
            chunk_index: idx as u32,
            offset: prev,
            length: len,
            logical_start,
            logical_len,
        });
        prev = next;
    }
    Ok(ChunkOffsetTable {
        kind,
        uncompressed_size,
        chunk_size: DECMPFS_SPEC_CHUNK_SIZE,
        spans,
    })
}

impl ChunkOffsetTable {
    /// Slices an arbitrary logical byte range `[logical_offset, logical_offset + len)`
    /// into ordered per-chunk read descriptors.
    pub fn slice_window(
        &self,
        logical_offset: u64,
        len: u64,
    ) -> Result<Vec<WindowChunkSlice>, DecmpfsSpecError> {
        let end = logical_offset
            .checked_add(len)
            .ok_or(DecmpfsSpecError::RangeOutOfBounds)?;
        if end > self.uncompressed_size {
            return Err(DecmpfsSpecError::RangeOutOfBounds);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let cs = self.chunk_size as u64;
        let first_idx = (logical_offset / cs) as usize;
        let last_idx = ((end - 1) / cs) as usize;
        let mut out = Vec::with_capacity(last_idx - first_idx + 1);
        let mut cursor = logical_offset;
        let mut remaining = len;
        for idx in first_idx..=last_idx {
            let span = self
                .spans
                .get(idx)
                .ok_or(DecmpfsSpecError::InvalidOffsetTable)?;
            let in_chunk = (cursor - span.logical_start) as u32;
            let avail = span.logical_len.saturating_sub(in_chunk) as u64;
            let take = remaining.min(avail) as u32;
            out.push(WindowChunkSlice {
                chunk_index: span.chunk_index,
                chunk_offset: span.offset,
                chunk_len: span.length,
                in_chunk_offset: in_chunk,
                take_len: take,
                logical_offset: cursor,
            });
            cursor += take as u64;
            remaining -= take as u64;
        }
        Ok(out)
    }
}
