#![forbid(unsafe_code)]

//! Pure Safe Apple Data Compression (`ADC`, UDIF `BLKX` entry type `0x8000_0004`)
//! lossless decompressor/compressor and multi-codec `BLKX` chunk sector materializer.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use crate::udif_koly_mish_spec::{
    UDIF_CHUNK_ADC, UDIF_CHUNK_COMMENT, UDIF_CHUNK_IGNORE, UDIF_CHUNK_RAW, UDIF_CHUNK_TERM,
    UDIF_CHUNK_UDBZ_BZIP2, UDIF_CHUNK_UDZO_ZLIB, UDIF_CHUNK_ULFO_LZFSE, UDIF_CHUNK_ULMO_LZMA,
    UDIF_CHUNK_ZERO_FILL,
};

pub const UDIF_SECTOR_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdifBlkxChunkType {
    ZeroFill,
    Raw,
    Ignore,
    Comment,
    Adc,
    Zlib,
    Bz2,
    Lzfse,
    Lzma,
    Term,
    Unknown(u32),
}

impl UdifBlkxChunkType {
    pub const fn from_u32(val: u32) -> Self {
        match val {
            UDIF_CHUNK_ZERO_FILL => Self::ZeroFill,
            UDIF_CHUNK_RAW => Self::Raw,
            UDIF_CHUNK_IGNORE => Self::Ignore,
            UDIF_CHUNK_COMMENT => Self::Comment,
            UDIF_CHUNK_ADC => Self::Adc,
            UDIF_CHUNK_UDZO_ZLIB => Self::Zlib,
            UDIF_CHUNK_UDBZ_BZIP2 => Self::Bz2,
            UDIF_CHUNK_ULFO_LZFSE => Self::Lzfse,
            UDIF_CHUNK_ULMO_LZMA => Self::Lzma,
            UDIF_CHUNK_TERM => Self::Term,
            other => Self::Unknown(other),
        }
    }

    pub const fn as_u32(self) -> u32 {
        match self {
            Self::ZeroFill => UDIF_CHUNK_ZERO_FILL,
            Self::Raw => UDIF_CHUNK_RAW,
            Self::Ignore => UDIF_CHUNK_IGNORE,
            Self::Comment => UDIF_CHUNK_COMMENT,
            Self::Adc => UDIF_CHUNK_ADC,
            Self::Zlib => UDIF_CHUNK_UDZO_ZLIB,
            Self::Bz2 => UDIF_CHUNK_UDBZ_BZIP2,
            Self::Lzfse => UDIF_CHUNK_ULFO_LZFSE,
            Self::Lzma => UDIF_CHUNK_ULMO_LZMA,
            Self::Term => UDIF_CHUNK_TERM,
            Self::Unknown(v) => v,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdcError {
    TruncatedInput,
    InvalidBackReferenceOffset,
    OutputLimitExceeded,
    InvalidRawLength,
    InvalidCodecFraming,
    UnsupportedCodec(u32),
    ExternalDecoderRequired(UdifBlkxChunkType),
    NonDataChunk(UdifBlkxChunkType),
}

/// Pure Safe Apple Data Compression (`ADC`) lossless decompressor.
///
/// Opcode layout:
/// - `0x80..=0xFF`: literal run of `(b & 0x7F) + 1` bytes (`1..=128`).
/// - `0x00..=0x3F`: 2-byte short LZ77 match: `len = ((b0 & 0x3C) >> 2) + 3` (`3..=18`),
///   `off = (((b0 & 0x03) as usize) << 8) + b1 + 1` (`1..=1024`).
/// - `0x40..=0x7F`: 3-byte long LZ77 match: `len = (b0 & 0x3F) + 4` (`4..=67`),
///   `off = ((b1 as usize) << 8) + b2 + 1` (`1..=65536`).
pub fn decode_apple_adc(input: &[u8], max_output: usize) -> Result<Vec<u8>, AdcError> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < input.len() {
        let b0 = input[pos];
        pos += 1;

        if (b0 & 0x80) != 0 {
            let count = ((b0 & 0x7F) as usize) + 1;
            if input.len() - pos < count {
                return Err(AdcError::TruncatedInput);
            }
            if out.len().saturating_add(count) > max_output {
                return Err(AdcError::OutputLimitExceeded);
            }
            out.extend_from_slice(&input[pos..pos + count]);
            pos += count;
        } else if (b0 & 0x40) == 0 {
            if pos >= input.len() {
                return Err(AdcError::TruncatedInput);
            }
            let b1 = input[pos];
            pos += 1;
            let length = (((b0 & 0x3C) >> 2) as usize) + 3;
            let offset = (((b0 & 0x03) as usize) << 8) + (b1 as usize) + 1;
            if offset == 0 || offset > out.len() {
                return Err(AdcError::InvalidBackReferenceOffset);
            }
            if out.len().saturating_add(length) > max_output {
                return Err(AdcError::OutputLimitExceeded);
            }
            for _ in 0..length {
                let src = out.len() - offset;
                let byte = out[src];
                out.push(byte);
            }
        } else {
            if input.len() - pos < 2 {
                return Err(AdcError::TruncatedInput);
            }
            let b1 = input[pos];
            let b2 = input[pos + 1];
            pos += 2;
            let length = ((b0 & 0x3F) as usize) + 4;
            let offset = ((b1 as usize) << 8) + (b2 as usize) + 1;
            if offset == 0 || offset > out.len() {
                return Err(AdcError::InvalidBackReferenceOffset);
            }
            if out.len().saturating_add(length) > max_output {
                return Err(AdcError::OutputLimitExceeded);
            }
            for _ in 0..length {
                let src = out.len() - offset;
                let byte = out[src];
                out.push(byte);
            }
        }
    }
    Ok(out)
}

fn find_longest_adc_match(data: &[u8], pos: usize) -> Option<(usize, usize)> {
    let win_start = pos.saturating_sub(65_536);
    let max_len = (data.len() - pos).min(67);
    if max_len < 3 {
        return None;
    }
    let mut best_len = 0usize;
    let mut best_off = 0usize;

    // Limit scan window lightly for predictable O(n) worst-case runtime while still
    // finding both short (<= 1024) and long (<= 65536) matches cleanly.
    let mut cand = pos;
    let mut checked = 0usize;
    while cand > win_start && checked < 4096 {
        cand -= 1;
        checked += 1;
        if data[cand] != data[pos] {
            continue;
        }
        let off = pos - cand;
        if off > 1024 && max_len < 4 {
            continue;
        }
        let mut l = 1usize;
        while l < max_len && data[cand + l] == data[pos + l] {
            l += 1;
        }
        let min_req = if off <= 1024 { 3 } else { 4 };
        if l >= min_req && l > best_len {
            best_len = l;
            best_off = off;
            if best_len == 67 {
                break;
            }
        }
    }
    if best_len >= 3 {
        Some((best_off, best_len))
    } else {
        None
    }
}

fn flush_literals(out: &mut Vec<u8>, lits: &mut Vec<u8>) {
    for chunk in lits.chunks(128) {
        out.push(0x80 | ((chunk.len() - 1) as u8));
        out.extend_from_slice(chunk);
    }
    lits.clear();
}

/// Pure Safe greedy Apple `ADC` compressor emitting literal, 2-byte short, and
/// 3-byte long LZ77 opcodes (including RLE-style overlapping matches).
pub fn encode_apple_adc(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut lits = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        if let Some((offset, length)) = find_longest_adc_match(data, pos) {
            if !lits.is_empty() {
                flush_literals(&mut out, &mut lits);
            }
            if offset <= 1024 && length <= 18 {
                let off_m1 = offset - 1;
                let b0 = (((length - 3) as u8) << 2) | ((off_m1 >> 8) as u8 & 0x03);
                let b1 = (off_m1 & 0xFF) as u8;
                out.push(b0);
                out.push(b1);
            } else {
                let use_len = length.max(4).min(67);
                let off_m1 = offset - 1;
                let b0 = 0x40 | ((use_len - 4) as u8 & 0x3F);
                let b1 = ((off_m1 >> 8) & 0xFF) as u8;
                let b2 = (off_m1 & 0xFF) as u8;
                out.push(b0);
                out.push(b1);
                out.push(b2);
                pos += use_len;
                continue;
            }
            pos += length;
        } else {
            lits.push(data[pos]);
            if lits.len() == 128 {
                flush_literals(&mut out, &mut lits);
            }
            pos += 1;
        }
    }
    if !lits.is_empty() {
        flush_literals(&mut out, &mut lits);
    }
    out
}

/// Validates container framing magic for external UDIF codecs (`Zlib`, `Bz2`, `Lzfse`, `Lzma`).
pub fn validate_external_codec_framing(kind: UdifBlkxChunkType, payload: &[u8]) -> Result<(), AdcError> {
    match kind {
        UdifBlkxChunkType::Zlib => {
            if payload.len() < 2 {
                return Err(AdcError::InvalidCodecFraming);
            }
            let cmf = payload[0];
            let flg = payload[1];
            let check = ((cmf as u16) << 8) | (flg as u16);
            if (cmf & 0x0F) != 8 || (cmf >> 4) > 7 || (check % 31) != 0 {
                return Err(AdcError::InvalidCodecFraming);
            }
            Ok(())
        }
        UdifBlkxChunkType::Bz2 => {
            if payload.len() < 4 || &payload[0..3] != b"BZh" || !(b'1'..=b'9').contains(&payload[3]) {
                return Err(AdcError::InvalidCodecFraming);
            }
            Ok(())
        }
        UdifBlkxChunkType::Lzfse => {
            if payload.len() < 4 || &payload[0..3] != b"bvx" {
                return Err(AdcError::InvalidCodecFraming);
            }
            Ok(())
        }
        UdifBlkxChunkType::Lzma => {
            if payload.len() < 6 || &payload[0..5] != b"\xFD7zXZ" {
                return Err(AdcError::InvalidCodecFraming);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Materializes `sector_count` 512-byte sectors for a `BLKX` chunk run.
///
/// - `ZeroFill` / `Ignore`: returns zeroed buffer of `sector_count * 512` bytes.
/// - `Raw`: validates exact byte length and copies bytes directly.
/// - `Adc`: runs pure-safe `decode_apple_adc` and validates exact expected byte length.
/// - `Zlib` / `Bz2` / `Lzfse` / `Lzma`: validates framing header, then returns
///   `Err(AdcError::ExternalDecoderRequired(kind))`.
pub fn materialize_blkx_chunk(
    chunk_type: u32,
    sector_count: u64,
    payload: &[u8],
) -> Result<Vec<u8>, AdcError> {
    let expected_len = usize::try_from(sector_count.saturating_mul(UDIF_SECTOR_BYTES as u64))
        .map_err(|_| AdcError::OutputLimitExceeded)?;
    let kind = UdifBlkxChunkType::from_u32(chunk_type);
    match kind {
        UdifBlkxChunkType::ZeroFill | UdifBlkxChunkType::Ignore => Ok(vec![0u8; expected_len]),
        UdifBlkxChunkType::Raw => {
            if payload.len() != expected_len {
                return Err(AdcError::InvalidRawLength);
            }
            Ok(payload.to_vec())
        }
        UdifBlkxChunkType::Adc => {
            let decoded = decode_apple_adc(payload, expected_len)?;
            if decoded.len() != expected_len {
                return Err(AdcError::InvalidRawLength);
            }
            Ok(decoded)
        }
        UdifBlkxChunkType::Zlib
        | UdifBlkxChunkType::Bz2
        | UdifBlkxChunkType::Lzfse
        | UdifBlkxChunkType::Lzma => {
            validate_external_codec_framing(kind, payload)?;
            Err(AdcError::ExternalDecoderRequired(kind))
        }
        UdifBlkxChunkType::Comment | UdifBlkxChunkType::Term => {
            Err(AdcError::NonDataChunk(kind))
        }
        UdifBlkxChunkType::Unknown(code) => Err(AdcError::UnsupportedCodec(code)),
    }
}
