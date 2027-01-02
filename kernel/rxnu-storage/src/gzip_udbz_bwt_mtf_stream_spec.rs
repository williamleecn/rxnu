#![forbid(unsafe_code)]

//! Pure safe `#![no_std]` + `alloc` RFC 1952 `GZIP` codec (reusing `inflate_deflate_raw` and
//! `compress_deflate_fixed`) and Apple UDIF `.dmg` `UDBZ` (`0x80000006`) BZip2 transform pipeline
//! (`RLE1 -> BWT -> MTF -> RUNA/RUNB Zero-RLE2` + MSB-first CRC-32).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::crc32_ieee;
use crate::deflate_zlib_udzo_stream_spec::{
    compress_deflate_fixed, inflate_deflate_raw, ZlibDeflateError,
};

pub const GZIP_MAGIC: [u8; 2] = [0x1F, 0x8B];
pub const GZIP_METHOD_DEFLATE: u8 = 8;
pub const GZIP_FLAG_FTEXT: u8 = 0x01;
pub const GZIP_FLAG_FHCRC: u8 = 0x02;
pub const GZIP_FLAG_FEXTRA: u8 = 0x04;
pub const GZIP_FLAG_FNAME: u8 = 0x08;
pub const GZIP_FLAG_FCOMMENT: u8 = 0x10;
pub const GZIP_FLAG_RESERVED_MASK: u8 = 0xE0;

pub const UDIF_BLOCK_TYPE_BZIP2_UDBZ: u32 = 0x8000_0006;
pub const BZIP2_STREAM_MAGIC: [u8; 3] = *b"BZh";
pub const BZIP2_BLOCK_MAGIC: u64 = 0x3141_5926_5359; // pi digits
pub const BZIP2_EOS_MAGIC: u64 = 0x1772_4538_5090; // sqrt(pi) digits
pub const BZIP2_SYM_RUNA: u16 = 0;
pub const BZIP2_SYM_RUNB: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GzipUdbzError {
    TruncatedInput,
    InvalidGzipMagic,
    UnsupportedCompressionMethod(u8),
    ReservedFlagsSet(u8),
    InvalidHeaderCrc,
    InvalidUtf8Field,
    DeflateError(ZlibDeflateError),
    Crc32Mismatch { expected: u32, actual: u32 },
    IsizeMismatch { expected: u32, actual: u32 },
    TrailingData,
    InvalidUdbzChunkType(u32),
    InvalidBzip2Magic,
    UnsupportedBzip2Level(u8),
    InvalidBzip2BlockMagic(u64),
    InvalidPrimaryIndex { index: usize, len: usize },
    InvalidRle1Stream,
    InvalidMtfSymbol(u16),
    OutputLimitExceeded,
}

impl From<ZlibDeflateError> for GzipUdbzError {
    fn from(e: ZlibDeflateError) -> Self {
        Self::DeflateError(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GzipHeader {
    pub method: u8,
    pub flags: u8,
    pub mtime: u32,
    pub xfl: u8,
    pub os: u8,
    pub extra: Vec<u8>,
    pub fname: Option<String>,
    pub fcomment: Option<String>,
    pub hcrc16: Option<u16>,
}

fn read_c_string(data: &[u8], pos: &mut usize) -> Result<String, GzipUdbzError> {
    let start = *pos;
    let rel = data[start..]
        .iter()
        .position(|&b| b == 0)
        .ok_or(GzipUdbzError::TruncatedInput)?;
    let s = core::str::from_utf8(&data[start..start + rel])
        .map_err(|_| GzipUdbzError::InvalidUtf8Field)?;
    *pos = start + rel + 1;
    Ok(String::from(s))
}

/// Parses and validates an RFC 1952 `GZIP` header including optional `FEXTRA`, `FNAME`, `FCOMMENT`, and `FHCRC`.
pub fn parse_gzip_header(data: &[u8]) -> Result<(GzipHeader, usize), GzipUdbzError> {
    if data.len() < 10 {
        return Err(GzipUdbzError::TruncatedInput);
    }
    if data[0..2] != GZIP_MAGIC {
        return Err(GzipUdbzError::InvalidGzipMagic);
    }
    let method = data[2];
    if method != GZIP_METHOD_DEFLATE {
        return Err(GzipUdbzError::UnsupportedCompressionMethod(method));
    }
    let flags = data[3];
    if (flags & GZIP_FLAG_RESERVED_MASK) != 0 {
        return Err(GzipUdbzError::ReservedFlagsSet(flags));
    }
    let mtime = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let xfl = data[8];
    let os = data[9];
    let mut pos = 10usize;

    let extra = if (flags & GZIP_FLAG_FEXTRA) != 0 {
        if pos + 2 > data.len() { return Err(GzipUdbzError::TruncatedInput); }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + xlen > data.len() { return Err(GzipUdbzError::TruncatedInput); }
        let v = data[pos..pos + xlen].to_vec();
        pos += xlen;
        v
    } else { Vec::new() };
    let fname = if (flags & GZIP_FLAG_FNAME) != 0 { Some(read_c_string(data, &mut pos)?) } else { None };
    let fcomment = if (flags & GZIP_FLAG_FCOMMENT) != 0 { Some(read_c_string(data, &mut pos)?) } else { None };
    let hcrc16 = if (flags & GZIP_FLAG_FHCRC) != 0 {
        if pos + 2 > data.len() { return Err(GzipUdbzError::TruncatedInput); }
        let expected = u16::from_le_bytes([data[pos], data[pos + 1]]);
        if expected != (crc32_ieee(&data[..pos]) & 0xFFFF) as u16 { return Err(GzipUdbzError::InvalidHeaderCrc); }
        pos += 2;
        Some(expected)
    } else { None };
    Ok((GzipHeader { method, flags, mtime, xfl, os, extra, fname, fcomment, hcrc16 }, pos))
}

/// Decompresses an RFC 1952 `GZIP` member using `inflate_deflate_raw`, verifying IEEE `CRC-32` and `ISIZE`.
pub fn decompress_gzip(src: &[u8], max_out: usize) -> Result<(GzipHeader, Vec<u8>), GzipUdbzError> {
    let (hdr, body_off) = parse_gzip_header(src)?;
    let (out, consumed) = inflate_deflate_raw(&src[body_off..], max_out)?;
    let trailer_off = body_off + consumed;
    if src.len() < trailer_off + 8 { return Err(GzipUdbzError::TruncatedInput); }
    if src.len() > trailer_off + 8 { return Err(GzipUdbzError::TrailingData); }
    let t = &src[trailer_off..trailer_off + 8];
    let expected_crc = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
    let expected_isize = u32::from_le_bytes([t[4], t[5], t[6], t[7]]);
    let actual_crc = crc32_ieee(&out);
    if actual_crc != expected_crc { return Err(GzipUdbzError::Crc32Mismatch { expected: expected_crc, actual: actual_crc }); }
    let actual_isize = out.len() as u32;
    if actual_isize != expected_isize { return Err(GzipUdbzError::IsizeMismatch { expected: expected_isize, actual: actual_isize }); }
    Ok((hdr, out))
}

/// Compresses `data` into an RFC 1952 `GZIP` stream with optional metadata fields, reusing `compress_deflate_fixed`.
pub fn compress_gzip_with_header(
    data: &[u8],
    fname: Option<&str>,
    fcomment: Option<&str>,
    mtime: u32,
    include_hcrc: bool,
) -> Vec<u8> {
    let mut flags = 0u8;
    if fname.is_some() {
        flags |= GZIP_FLAG_FNAME;
    }
    if fcomment.is_some() {
        flags |= GZIP_FLAG_FCOMMENT;
    }
    if include_hcrc {
        flags |= GZIP_FLAG_FHCRC;
    }
    let body = compress_deflate_fixed(data);
    let mut out = Vec::with_capacity(18 + body.len());
    out.extend_from_slice(&GZIP_MAGIC);
    out.push(GZIP_METHOD_DEFLATE);
    out.push(flags);
    out.extend_from_slice(&mtime.to_le_bytes());
    out.push(0); // XFL
    out.push(0xFF); // OS unknown
    if let Some(name) = fname {
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    if let Some(comment) = fcomment {
        out.extend_from_slice(comment.as_bytes());
        out.push(0);
    }
    if include_hcrc {
        let hcrc = (crc32_ieee(&out) & 0xFFFF) as u16;
        out.extend_from_slice(&hcrc.to_le_bytes());
    }
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32_ieee(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// Compresses `data` into a minimal RFC 1952 `GZIP` stream using `compress_deflate_fixed`.
pub fn compress_gzip(data: &[u8]) -> Vec<u8> {
    compress_gzip_with_header(data, None, None, 0, false)
}

/// BZip2 MSB-first CRC-32 (`0x04C11DB7`), distinct from IEEE 802.3 LSB-first reflected CRC-32.
pub fn bzip2_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= (b as u32) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    !crc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzip2StreamHeader {
    pub level: u8,
    pub block_size_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bzip2BlockMarker {
    BlockStart {
        crc32: u32,
        randomised: bool,
        orig_ptr: u32,
    },
    EndOfStream {
        combined_crc32: u32,
    },
}

/// Parses a 4-byte `BZh1`..`BZh9` BZip2 stream header.
pub fn parse_bzip2_stream_header(data: &[u8]) -> Result<Bzip2StreamHeader, GzipUdbzError> {
    if data.len() < 4 {
        return Err(GzipUdbzError::TruncatedInput);
    }
    if data[0..3] != BZIP2_STREAM_MAGIC {
        return Err(GzipUdbzError::InvalidBzip2Magic);
    }
    let lvl_byte = data[3];
    if !(b'1'..=b'9').contains(&lvl_byte) {
        return Err(GzipUdbzError::UnsupportedBzip2Level(lvl_byte));
    }
    let level = lvl_byte - b'0';
    Ok(Bzip2StreamHeader {
        level,
        block_size_bytes: (level as usize) * 100_000,
    })
}

/// Validates an Apple UDIF `UDBZ` (`0x80000006`) chunk tag and its `BZh1`..`BZh9` header.
pub fn validate_udbz_chunk_header(
    chunk_type: u32,
    payload: &[u8],
) -> Result<Bzip2StreamHeader, GzipUdbzError> {
    if chunk_type != UDIF_BLOCK_TYPE_BZIP2_UDBZ {
        return Err(GzipUdbzError::InvalidUdbzChunkType(chunk_type));
    }
    parse_bzip2_stream_header(payload)
}

/// Parses a byte-aligned BZip2 48-bit block start (`pi`) or end-of-stream (`sqrt(pi)`) marker.
pub fn parse_bzip2_block_marker(data: &[u8]) -> Result<Bzip2BlockMarker, GzipUdbzError> {
    if data.len() < 10 {
        return Err(GzipUdbzError::TruncatedInput);
    }
    let magic = ((data[0] as u64) << 40)
        | ((data[1] as u64) << 32)
        | ((data[2] as u64) << 24)
        | ((data[3] as u64) << 16)
        | ((data[4] as u64) << 8)
        | (data[5] as u64);
    let crc32 = u32::from_be_bytes([data[6], data[7], data[8], data[9]]);
    if magic == BZIP2_BLOCK_MAGIC {
        if data.len() < 14 {
            return Err(GzipUdbzError::TruncatedInput);
        }
        let randomised = (data[10] & 0x80) != 0;
        let orig_ptr = (((data[10] & 0x7F) as u32) << 17)
            | ((data[11] as u32) << 9)
            | ((data[12] as u32) << 1)
            | ((data[13] >> 7) as u32);
        Ok(Bzip2BlockMarker::BlockStart {
            crc32,
            randomised,
            orig_ptr,
        })
    } else if magic == BZIP2_EOS_MAGIC {
        Ok(Bzip2BlockMarker::EndOfStream {
            combined_crc32: crc32,
        })
    } else {
        Err(GzipUdbzError::InvalidBzip2BlockMagic(magic))
    }
}

/// BZip2 Stage 1 forward initial byte run-length encoding (`RLE1`).
pub fn bzip2_rle1_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let b = input[i];
        let mut run = 1usize;
        while i + run < input.len() && input[i + run] == b && run < 255 {
            run += 1;
        }
        if run >= 4 {
            out.extend_from_slice(&[b, b, b, b, (run - 4) as u8]);
        } else {
            for _ in 0..run {
                out.push(b);
            }
        }
        i += run;
    }
    out
}

/// BZip2 Stage 1 inverse initial byte run-length decoding (`RLE1`).
pub fn bzip2_rle1_decode(input: &[u8], max_out: usize) -> Result<Vec<u8>, GzipUdbzError> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    let mut run = 0usize;
    let mut prev = 0u8;
    while i < input.len() {
        let b = input[i];
        i += 1;
        if out.len() >= max_out {
            return Err(GzipUdbzError::OutputLimitExceeded);
        }
        out.push(b);
        if out.len() == 1 || b != prev {
            prev = b;
            run = 1;
        } else {
            run += 1;
            if run == 4 {
                if i >= input.len() {
                    return Err(GzipUdbzError::InvalidRle1Stream);
                }
                let extra = input[i] as usize;
                i += 1;
                if out.len().saturating_add(extra) > max_out {
                    return Err(GzipUdbzError::OutputLimitExceeded);
                }
                out.resize(out.len() + extra, b);
                run = 0;
            }
        }
    }
    Ok(out)
}

/// Forward Burrows-Wheeler Transform (`BWT`), returning `(last_column, primary_index)`.
pub fn bwt_forward(input: &[u8]) -> (Vec<u8>, usize) {
    let n = input.len();
    if n == 0 {
        return (Vec::new(), 0);
    }
    let mut idxs: Vec<usize> = (0..n).collect();
    idxs.sort_by(|&a, &b| {
        for off in 0..n {
            let ca = input[(a + off) % n];
            let cb = input[(b + off) % n];
            if ca != cb {
                return ca.cmp(&cb);
            }
        }
        a.cmp(&b)
    });
    let mut last_col = Vec::with_capacity(n);
    let mut primary_index = 0usize;
    for (row, &start) in idxs.iter().enumerate() {
        if start == 0 {
            primary_index = row;
        }
        last_col.push(input[(start + n - 1) % n]);
    }
    (last_col, primary_index)
}

/// `O(N)` LF-mapping inverse Burrows-Wheeler Transform (`BWT`).
pub fn bwt_inverse(last_col: &[u8], primary_index: usize) -> Result<Vec<u8>, GzipUdbzError> {
    let n = last_col.len();
    if n == 0 {
        return if primary_index == 0 { Ok(Vec::new()) } else { Err(GzipUdbzError::InvalidPrimaryIndex { index: primary_index, len: 0 }) };
    }
    if primary_index >= n { return Err(GzipUdbzError::InvalidPrimaryIndex { index: primary_index, len: n }); }
    let mut counts = [0usize; 256];
    for &b in last_col {
        counts[b as usize] += 1;
    }
    let mut cum = [0usize; 256];
    let mut sum = 0usize;
    for c in 0..256 {
        cum[c] = sum;
        sum += counts[c];
    }
    // LF-mapping: lf[i] = first_col_offset(last_col[i]) + rank(last_col[i], i).
    let mut lf = vec![0usize; n];
    for (i, &b) in last_col.iter().enumerate() {
        let bi = b as usize;
        lf[i] = cum[bi];
        cum[bi] += 1;
    }
    let mut out = vec![0u8; n];
    let mut row = primary_index;
    for pos in (0..n).rev() {
        out[pos] = last_col[row];
        row = lf[row];
    }
    Ok(out)
}

/// Move-To-Front (`MTF`) forward transform over an initialized `0..=255` alphabet.
pub fn mtf_encode(input: &[u8]) -> Vec<u8> {
    let mut dict = [0u8; 256];
    for (i, slot) in dict.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        let pos = dict.iter().position(|&x| x == b).unwrap_or(0);
        out.push(pos as u8);
        if pos > 0 {
            dict.copy_within(0..pos, 1);
            dict[0] = b;
        }
    }
    out
}

/// Move-To-Front (`MTF`) inverse transform over an initialized `0..=255` alphabet.
pub fn mtf_decode(indices: &[u8]) -> Vec<u8> {
    let mut dict = [0u8; 256];
    for (i, slot) in dict.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut out = Vec::with_capacity(indices.len());
    for &idx in indices {
        let pos = idx as usize;
        let b = dict[pos];
        out.push(b);
        if pos > 0 {
            dict.copy_within(0..pos, 1);
            dict[0] = b;
        }
    }
    out
}

/// BZip2 bijective base-2 Zero-Run encoding (`RUNA=0`, `RUNB=1`, non-zero `v` -> `v + 1`).
pub fn zero_rle2_encode(mtf: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity(mtf.len());
    let mut zero_run = 0usize;
    let flush_zeros = |run: &mut usize, dst: &mut Vec<u16>| {
        let mut n = *run;
        while n > 0 {
            n -= 1;
            dst.push((n & 1) as u16); // RUNA (0) or RUNB (1)
            n >>= 1;
        }
        *run = 0;
    };
    for &v in mtf {
        if v == 0 {
            zero_run += 1;
        } else {
            flush_zeros(&mut zero_run, &mut out);
            out.push((v as u16) + 1);
        }
    }
    flush_zeros(&mut zero_run, &mut out);
    out
}

/// BZip2 bijective base-2 Zero-Run decoding (`RUNA=0`, `RUNB=1`, `2..=256` -> `sym - 1`).
pub fn zero_rle2_decode(symbols: &[u16], max_out: usize) -> Result<Vec<u8>, GzipUdbzError> {
    let mut out = Vec::with_capacity(symbols.len());
    let mut run_len = 0usize;
    let mut pow = 0u32;
    let flush_zeros = |run: &mut usize, p: &mut u32, dst: &mut Vec<u8>| -> Result<(), GzipUdbzError> {
        if *run > 0 {
            if dst.len().saturating_add(*run) > max_out {
                return Err(GzipUdbzError::OutputLimitExceeded);
            }
            dst.resize(dst.len() + *run, 0);
            *run = 0;
            *p = 0;
        }
        Ok(())
    };
    for &sym in symbols {
        if sym == BZIP2_SYM_RUNA || sym == BZIP2_SYM_RUNB {
            if pow >= (usize::BITS - 2) {
                return Err(GzipUdbzError::OutputLimitExceeded);
            }
            let inc = ((sym as usize) + 1) << pow;
            run_len = run_len
                .checked_add(inc)
                .ok_or(GzipUdbzError::OutputLimitExceeded)?;
            pow += 1;
        } else if (2..=256).contains(&sym) {
            flush_zeros(&mut run_len, &mut pow, &mut out)?;
            if out.len() >= max_out {
                return Err(GzipUdbzError::OutputLimitExceeded);
            }
            out.push((sym - 1) as u8);
        } else {
            return Err(GzipUdbzError::InvalidMtfSymbol(sym));
        }
    }
    flush_zeros(&mut run_len, &mut pow, &mut out)?;
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bzip2TransformBlock {
    pub orig_len: usize,
    pub crc32: u32,
    pub primary_index: usize,
    pub rle2_symbols: Vec<u16>,
}

/// Runs the full reversible BZip2 transform pipeline: `RLE1 -> BWT -> MTF -> Zero-RLE2`.
pub fn bzip2_transform_encode_block(input: &[u8]) -> Bzip2TransformBlock {
    let crc32 = bzip2_crc32(input);
    let rle1 = bzip2_rle1_encode(input);
    let (bwt, primary_index) = bwt_forward(&rle1);
    let mtf = mtf_encode(&bwt);
    let rle2_symbols = zero_rle2_encode(&mtf);
    Bzip2TransformBlock {
        orig_len: input.len(),
        crc32,
        primary_index,
        rle2_symbols,
    }
}

/// Reverses the BZip2 transform pipeline: `Zero-RLE2 -> MTF -> BWT^-1 -> RLE1^-1` and verifies CRC-32.
pub fn bzip2_transform_decode_block(
    block: &Bzip2TransformBlock,
    max_out: usize,
) -> Result<Vec<u8>, GzipUdbzError> {
    let rle1_limit = max_out.saturating_mul(2).saturating_add(16);
    let mtf = zero_rle2_decode(&block.rle2_symbols, rle1_limit)?;
    let bwt = mtf_decode(&mtf);
    let rle1 = bwt_inverse(&bwt, block.primary_index)?;
    let out = bzip2_rle1_decode(&rle1, max_out)?;
    let actual_crc = bzip2_crc32(&out);
    if actual_crc != block.crc32 {
        return Err(GzipUdbzError::Crc32Mismatch {
            expected: block.crc32,
            actual: actual_crc,
        });
    }
    Ok(out)
}
