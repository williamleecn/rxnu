#![forbid(unsafe_code)]

//! Apple UDIF (`.dmg`) 512-byte big-endian `koly` trailer (`0x6B6F6C79`) and
//! `mish` (`0x6D697368`) `BLKX` chunk-run map wire codec, validator, and
//! binary-search sector resolver.
//!
//! All multi-byte fields in `koly`, `mish`, and `BLKX` run entries are big-endian.

use alloc::vec::Vec;

/// `koly` trailer signature (`b"koly"` = `0x6B6F_6C79`, big-endian).
pub const UDIF_KOLY_SIGNATURE_BE: u32 = 0x6B6F_6C79;
/// Expected `koly` format version.
pub const UDIF_KOLY_VERSION: u32 = 4;
/// Fixed byte size of a `koly` trailer.
pub const UDIF_KOLY_SIZE: usize = 512;

/// `mish` BLKX header signature (`b"mish"` = `0x6D69_7368`, big-endian).
pub const UDIF_MISH_SIGNATURE_BE: u32 = 0x6D69_7368;
/// Expected `mish` format version.
pub const UDIF_MISH_VERSION: u32 = 1;
/// Fixed byte size of the `mish` header preceding chunk-run entries.
pub const UDIF_MISH_HEADER_SIZE: usize = 204;
/// Fixed byte size of a single `BLKX` chunk-run descriptor (`UdifChunkRunWire`).
pub const UDIF_CHUNK_RUN_SIZE: usize = 40;

/// UDIF `BLKX` chunk run entry types (`entry_type`).
pub const UDIF_CHUNK_ZERO_FILL: u32 = 0x0000_0000;
pub const UDIF_CHUNK_RAW: u32 = 0x0000_0001;
pub const UDIF_CHUNK_IGNORE: u32 = 0x0000_0002;
pub const UDIF_CHUNK_COMMENT: u32 = 0x7FFF_FFFE;
pub const UDIF_CHUNK_ADC: u32 = 0x8000_0004;
pub const UDIF_CHUNK_UDZO_ZLIB: u32 = 0x8000_0005;
pub const UDIF_CHUNK_UDBZ_BZIP2: u32 = 0x8000_0006;
pub const UDIF_CHUNK_ULFO_LZFSE: u32 = 0x8000_0007;
pub const UDIF_CHUNK_ULMO_LZMA: u32 = 0x8000_0008;
pub const UDIF_CHUNK_TERM: u32 = 0xFFFF_FFFF;

/// Defensive cap on chunk entries parsed from untrusted media.
pub const UDIF_MAX_CHUNKS: usize = 65_536;

/// `koly` flag bit: flattened image.
pub const UDIF_FLAG_FLATTENED: u32 = 0x0000_0001;
/// `koly` flag bit: internet-enabled image.
pub const UDIF_FLAG_INTERNET_ENABLED: u32 = 0x0000_0004;

/// Parsed Apple UDIF 512-byte `koly` trailer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdifKolyTrailer {
    pub signature: u32,
    pub version: u32,
    pub header_size: u32,
    pub flags: u32,
    pub running_data_fork_offset: u64,
    pub data_fork_offset: u64,
    pub data_fork_length: u64,
    pub rsrc_fork_offset: u64,
    pub rsrc_fork_length: u64,
    pub segment_number: u32,
    pub segment_count: u32,
    pub segment_id: [u8; 16],
    pub xml_offset: u64,
    pub xml_length: u64,
    pub sector_count: u64,
}

/// Parsed Apple UDIF 204-byte `mish` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdifMishHeader {
    pub signature: u32,
    pub version: u32,
    pub sector_number: u64,
    pub sector_count: u64,
    pub data_offset: u64,
    pub buffers_needed: u32,
    pub block_descriptors: u32,
    pub num_block_chunks: u32,
}

/// Parsed 40-byte big-endian `BLKX` chunk-run entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdifChunkRunWire {
    pub entry_type: u32,
    pub comment: u32,
    pub sector_number: u64,
    pub sector_count: u64,
    pub compressed_offset: u64,
    pub compressed_length: u64,
}

impl UdifChunkRunWire {
    /// Returns `true` if this entry maps logical disk sectors (excludes `COMMENT` and `TERM`).
    #[inline]
    pub const fn is_data_run(&self) -> bool {
        self.entry_type != UDIF_CHUNK_COMMENT
            && self.entry_type != UDIF_CHUNK_TERM
            && self.sector_count > 0
    }

    /// Exclusive ending logical sector number (`sector_number + sector_count`).
    #[inline]
    pub const fn sector_end(&self) -> Option<u64> {
        self.sector_number.checked_add(self.sector_count)
    }

    /// Returns a human-readable static label for `self.entry_type`.
    #[inline]
    pub const fn type_name(&self) -> &'static str {
        udif_chunk_type_name(self.entry_type)
    }
}

/// Returns a static name for a UDIF `BLKX` chunk entry type.
pub const fn udif_chunk_type_name(entry_type: u32) -> &'static str {
    match entry_type {
        UDIF_CHUNK_ZERO_FILL => "ZERO_FILL",
        UDIF_CHUNK_RAW => "RAW",
        UDIF_CHUNK_IGNORE => "IGNORE",
        UDIF_CHUNK_COMMENT => "COMMENT",
        UDIF_CHUNK_ADC => "ADC",
        UDIF_CHUNK_UDZO_ZLIB => "UDZO_ZLIB",
        UDIF_CHUNK_UDBZ_BZIP2 => "UDBZ_BZIP2",
        UDIF_CHUNK_ULFO_LZFSE => "ULFO_LZFSE",
        UDIF_CHUNK_ULMO_LZMA => "ULMO_LZMA",
        UDIF_CHUNK_TERM => "TERM",
        _ => "UNKNOWN",
    }
}

#[inline]
fn read_be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_be_u64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Validates core structural invariants of a [`UdifKolyTrailer`].
#[inline]
pub const fn validate_koly_trailer(t: &UdifKolyTrailer) -> bool {
    t.signature == UDIF_KOLY_SIGNATURE_BE
        && t.version == UDIF_KOLY_VERSION
        && t.header_size == UDIF_KOLY_SIZE as u32
}

/// Parses a 512-byte big-endian UDIF `koly` trailer.
pub fn parse_koly_trailer(bytes: &[u8]) -> Option<UdifKolyTrailer> {
    if bytes.len() < UDIF_KOLY_SIZE {
        return None;
    }
    let mut segment_id = [0u8; 16];
    segment_id.copy_from_slice(&bytes[64..80]);

    let trailer = UdifKolyTrailer {
        signature: read_be_u32(bytes, 0),
        version: read_be_u32(bytes, 4),
        header_size: read_be_u32(bytes, 8),
        flags: read_be_u32(bytes, 12),
        running_data_fork_offset: read_be_u64(bytes, 16),
        data_fork_offset: read_be_u64(bytes, 24),
        data_fork_length: read_be_u64(bytes, 32),
        rsrc_fork_offset: read_be_u64(bytes, 40),
        rsrc_fork_length: read_be_u64(bytes, 48),
        segment_number: read_be_u32(bytes, 56),
        segment_count: read_be_u32(bytes, 60),
        segment_id,
        xml_offset: read_be_u64(bytes, 216),
        xml_length: read_be_u64(bytes, 224),
        sector_count: read_be_u64(bytes, 492),
    };
    if !validate_koly_trailer(&trailer) {
        return None;
    }
    Some(trailer)
}

/// Encodes a [`UdifKolyTrailer`] into its 512-byte big-endian wire representation.
pub fn encode_koly_trailer_512(t: &UdifKolyTrailer) -> [u8; UDIF_KOLY_SIZE] {
    let mut out = [0u8; UDIF_KOLY_SIZE];
    out[0..4].copy_from_slice(&t.signature.to_be_bytes());
    out[4..8].copy_from_slice(&t.version.to_be_bytes());
    out[8..12].copy_from_slice(&t.header_size.to_be_bytes());
    out[12..16].copy_from_slice(&t.flags.to_be_bytes());
    out[16..24].copy_from_slice(&t.running_data_fork_offset.to_be_bytes());
    out[24..32].copy_from_slice(&t.data_fork_offset.to_be_bytes());
    out[32..40].copy_from_slice(&t.data_fork_length.to_be_bytes());
    out[40..48].copy_from_slice(&t.rsrc_fork_offset.to_be_bytes());
    out[48..56].copy_from_slice(&t.rsrc_fork_length.to_be_bytes());
    out[56..60].copy_from_slice(&t.segment_number.to_be_bytes());
    out[60..64].copy_from_slice(&t.segment_count.to_be_bytes());
    out[64..80].copy_from_slice(&t.segment_id);
    out[216..224].copy_from_slice(&t.xml_offset.to_be_bytes());
    out[224..232].copy_from_slice(&t.xml_length.to_be_bytes());
    out[492..500].copy_from_slice(&t.sector_count.to_be_bytes());
    out
}

/// Parses a 204-byte big-endian UDIF `mish` header.
pub fn parse_mish_header(bytes: &[u8]) -> Option<UdifMishHeader> {
    if bytes.len() < UDIF_MISH_HEADER_SIZE {
        return None;
    }
    let signature = read_be_u32(bytes, 0);
    let version = read_be_u32(bytes, 4);
    if signature != UDIF_MISH_SIGNATURE_BE || version != UDIF_MISH_VERSION {
        return None;
    }
    Some(UdifMishHeader {
        signature,
        version,
        sector_number: read_be_u64(bytes, 8),
        sector_count: read_be_u64(bytes, 16),
        data_offset: read_be_u64(bytes, 24),
        buffers_needed: read_be_u32(bytes, 32),
        block_descriptors: read_be_u32(bytes, 36),
        num_block_chunks: read_be_u32(bytes, 200),
    })
}

/// Parses a single 40-byte big-endian `BLKX` chunk-run entry.
pub fn parse_chunk_run(bytes: &[u8]) -> Option<UdifChunkRunWire> {
    if bytes.len() < UDIF_CHUNK_RUN_SIZE {
        return None;
    }
    Some(UdifChunkRunWire {
        entry_type: read_be_u32(bytes, 0),
        comment: read_be_u32(bytes, 4),
        sector_number: read_be_u64(bytes, 8),
        sector_count: read_be_u64(bytes, 16),
        compressed_offset: read_be_u64(bytes, 24),
        compressed_length: read_be_u64(bytes, 32),
    })
}

/// Parses a full `mish` header followed by `num_block_chunks` 40-byte `BLKX` run entries.
pub fn parse_mish_table(bytes: &[u8]) -> Option<(UdifMishHeader, Vec<UdifChunkRunWire>)> {
    let hdr = parse_mish_header(bytes)?;
    let count = usize::try_from(hdr.num_block_chunks).ok()?;
    if count > UDIF_MAX_CHUNKS {
        return None;
    }
    let table_len = count.checked_mul(UDIF_CHUNK_RUN_SIZE)?;
    let total_len = UDIF_MISH_HEADER_SIZE.checked_add(table_len)?;
    if bytes.len() < total_len {
        return None;
    }
    let mut chunks = Vec::with_capacity(count);
    for i in 0..count {
        let off = UDIF_MISH_HEADER_SIZE + i * UDIF_CHUNK_RUN_SIZE;
        chunks.push(parse_chunk_run(&bytes[off..off + UDIF_CHUNK_RUN_SIZE])?);
    }
    Some((hdr, chunks))
}

/// Encodes a `mish` header and its `BLKX` chunk-run slice into big-endian wire bytes.
pub fn encode_mish_table(header: &UdifMishHeader, chunks: &[UdifChunkRunWire]) -> Vec<u8> {
    let total = UDIF_MISH_HEADER_SIZE + chunks.len() * UDIF_CHUNK_RUN_SIZE;
    let mut out = alloc::vec![0u8; total];
    out[0..4].copy_from_slice(&header.signature.to_be_bytes());
    out[4..8].copy_from_slice(&header.version.to_be_bytes());
    out[8..16].copy_from_slice(&header.sector_number.to_be_bytes());
    out[16..24].copy_from_slice(&header.sector_count.to_be_bytes());
    out[24..32].copy_from_slice(&header.data_offset.to_be_bytes());
    out[32..36].copy_from_slice(&header.buffers_needed.to_be_bytes());
    out[36..40].copy_from_slice(&header.block_descriptors.to_be_bytes());
    out[200..204].copy_from_slice(&(chunks.len() as u32).to_be_bytes());

    for (i, c) in chunks.iter().enumerate() {
        let off = UDIF_MISH_HEADER_SIZE + i * UDIF_CHUNK_RUN_SIZE;
        out[off..off + 4].copy_from_slice(&c.entry_type.to_be_bytes());
        out[off + 4..off + 8].copy_from_slice(&c.comment.to_be_bytes());
        out[off + 8..off + 16].copy_from_slice(&c.sector_number.to_be_bytes());
        out[off + 16..off + 24].copy_from_slice(&c.sector_count.to_be_bytes());
        out[off + 24..off + 32].copy_from_slice(&c.compressed_offset.to_be_bytes());
        out[off + 32..off + 40].copy_from_slice(&c.compressed_length.to_be_bytes());
    }
    out
}

/// Binary-searches a sorted `BLKX` chunk-run slice for the data run covering `sector`.
///
/// Trailing `TERM` (`0xFFFFFFFF`) and `COMMENT` (`0x7FFFFFFE`) entries are excluded from
/// the searchable range.
pub fn find_chunk_for_sector(chunks: &[UdifChunkRunWire], sector: u64) -> Option<&UdifChunkRunWire> {
    let mut hi = chunks.len();
    while hi > 0 && !chunks[hi - 1].is_data_run() {
        hi -= 1;
    }
    let searchable = &chunks[..hi];
    let mut lo = 0usize;
    let mut right = searchable.len();
    while lo < right {
        let mid = lo + (right - lo) / 2;
        let run = &searchable[mid];
        if !run.is_data_run() {
            // Fall back to linear scan when non-data metadata entries are interleaved.
            return searchable.iter().find(|c| {
                c.is_data_run()
                    && sector >= c.sector_number
                    && c.sector_end().is_some_and(|end| sector < end)
            });
        }
        let Some(end) = run.sector_end() else {
            return None;
        };
        if sector < run.sector_number {
            right = mid;
        } else if sector >= end {
            lo = mid + 1;
        } else {
            return Some(run);
        }
    }
    None
}
