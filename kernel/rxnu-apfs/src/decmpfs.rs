//! Apple APFS `com.apple.decmpfs` (`cmpf` `0x636D7066`) Transparent Decompression Engine.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.
//!
//! Supports all non-LZFSE Apple `decmpfs` compression types found across macOS APFS system volumes:
//! - Type `1`: raw uncompressed inline in `com.apple.decmpfs`
//! - Type `3`: RFC 1950/1951 `zlib`/DEFLATE inline in `com.apple.decmpfs` (`0xFF` raw escape)
//! - Type `4`: `64 KiB`-chunked `zlib` in `com.apple.ResourceFork` (Apple rsrc header + `(rel, clen)` table)
//! - Type `7`: Apple `LZVN` inline in `com.apple.decmpfs` (`0xFF` / `0x06` raw escapes)
//! - Type `8`: `64 KiB`-chunked Apple `LZVN` in `com.apple.ResourceFork` (LE `[u32; nchunks + 1]` offset table)
//! - Type `9`: inline `0xCC` / `0xFF` uncompressed (or LZVN fallback) in `com.apple.decmpfs`
//!
//! Uses hybrid caching matching `rxnu-hfsplus`:
//! - Files `<= DECMPFS_EAGER_FILE_MAX_BYTES` (`4 MiB`) or inline types decompress in 1 batched read
//!   into a byte-budgeted true-LRU `full_files` cache (`64 MiB`).
//! - Larger Type `4` / `8` files (e.g. `947 MiB` `dyld_shared_cache_x86_64`) parse ONLY the compact
//!   chunk-offset table once and stream-decompress individual `64 KiB` chunks on demand through a
//!   byte-budgeted true-LRU `chunks` cache (`64 MiB`) — zero full-file allocation!

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::consts::*;
use crate::native_fs_records::{FsInodeVal, FsXattrPayload};
use crate::native_volume::NativeApfsVolume;
use crate::ApfsError;

// ---------------------------------------------------------------------------
// RFC 1950/1951 `zlib`/DEFLATE & Apple `LZVN` Zero-Alloc Chunk Decoders
// ---------------------------------------------------------------------------

const MAX_HUFFMAN_SYMBOLS: usize = 288;
const MAX_DYNAMIC_CODE_LENGTHS: usize = 320;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct BitReader<'a> {
    src: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn refill(&mut self, min_bits: u8) {
        while self.bit_cnt < min_bits && self.byte_pos < self.src.len() {
            self.bit_buf |= (self.src[self.byte_pos] as u64) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u8) -> Result<u32, ApfsError> {
        if n == 0 {
            return Ok(0);
        }
        self.refill(n);
        if self.bit_cnt < n {
            return Err(ApfsError::CorruptBTree);
        }
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    #[inline]
    fn align_to_byte(&mut self) {
        let drop_bits = self.bit_cnt & 7;
        self.bit_buf >>= drop_bits;
        self.bit_cnt -= drop_bits;
    }

    fn read_aligned_u16_le(&mut self) -> Result<u16, ApfsError> {
        self.align_to_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_aligned_bytes(&mut self, dst: &mut [u8]) -> Result<(), ApfsError> {
        self.align_to_byte();
        let mut pos = 0usize;
        while pos < dst.len() && self.bit_cnt >= 8 {
            dst[pos] = (self.bit_buf & 0xFF) as u8;
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            pos += 1;
        }
        let rem = dst.len() - pos;
        if rem > 0 {
            if self.byte_pos.saturating_add(rem) > self.src.len() {
                return Err(ApfsError::CorruptBTree);
            }
            dst[pos..].copy_from_slice(&self.src[self.byte_pos..self.byte_pos + rem]);
            self.byte_pos += rem;
        }
        Ok(())
    }
}

struct HuffmanDecoder {
    counts: [u16; 16],
    symbols: [u16; MAX_HUFFMAN_SYMBOLS],
    num_symbols: u16,
}

impl HuffmanDecoder {
    fn build(lengths: &[u8]) -> Result<Self, ApfsError> {
        if lengths.len() > MAX_HUFFMAN_SYMBOLS {
            return Err(ApfsError::CorruptBTree);
        }
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l as usize >= 16 {
                return Err(ApfsError::CorruptBTree);
            }
            if l > 0 {
                counts[l as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..16 {
            offsets[bits] = total;
            total = total.saturating_add(counts[bits]);
        }
        if (total as usize) > MAX_HUFFMAN_SYMBOLS {
            return Err(ApfsError::CorruptBTree);
        }
        let mut symbols = [0u16; MAX_HUFFMAN_SYMBOLS];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let pos = offsets[l as usize] as usize;
                offsets[l as usize] += 1;
                symbols[pos] = sym as u16;
            }
        }
        Ok(Self {
            counts,
            symbols,
            num_symbols: total,
        })
    }

    fn fixed_lit_len() -> Result<Self, ApfsError> {
        let mut lens = [0u8; 288];
        lens[0..144].fill(8);
        lens[144..256].fill(9);
        lens[256..280].fill(7);
        lens[280..288].fill(8);
        Self::build(&lens)
    }

    fn fixed_dist() -> Result<Self, ApfsError> {
        let lens = [5u8; 32];
        Self::build(&lens)
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, ApfsError> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for bits in 1..=15usize {
            let bit = br.read_bits(1)? as i32;
            code = (code << 1) | bit;
            let count = self.counts[bits] as i32;
            if code - count < first {
                let pos = index + ((code - first) as usize);
                if pos >= (self.num_symbols as usize) {
                    return Err(ApfsError::CorruptBTree);
                }
                return Ok(self.symbols[pos]);
            }
            index += count as usize;
            first = (first + count) << 1;
        }
        Err(ApfsError::CorruptBTree)
    }
}

fn decode_dynamic_trees(br: &mut BitReader<'_>) -> Result<(HuffmanDecoder, HuffmanDecoder), ApfsError> {
    let hlit = (br.read_bits(5)? as usize) + 257;
    let hdist = (br.read_bits(5)? as usize) + 1;
    let hclen = (br.read_bits(4)? as usize) + 4;
    if hlit > 286 || hdist > 32 {
        return Err(ApfsError::CorruptBTree);
    }
    let mut clen_lens = [0u8; 19];
    for i in 0..hclen {
        clen_lens[CLEN_ORDER[i]] = br.read_bits(3)? as u8;
    }
    let clen_dec = HuffmanDecoder::build(&clen_lens)?;
    let total = hlit + hdist;
    let mut lens = [0u8; MAX_DYNAMIC_CODE_LENGTHS];
    let mut idx = 0usize;
    while idx < total {
        let sym = clen_dec.decode(br)?;
        match sym {
            0..=15 => {
                lens[idx] = sym as u8;
                idx += 1;
            }
            16 => {
                if idx == 0 {
                    return Err(ApfsError::CorruptBTree);
                }
                let prev = lens[idx - 1];
                let rep = (br.read_bits(2)? as usize) + 3;
                if idx + rep > total {
                    return Err(ApfsError::CorruptBTree);
                }
                lens[idx..idx + rep].fill(prev);
                idx += rep;
            }
            17 => {
                let rep = (br.read_bits(3)? as usize) + 3;
                if idx + rep > total {
                    return Err(ApfsError::CorruptBTree);
                }
                idx += rep;
            }
            18 => {
                let rep = (br.read_bits(7)? as usize) + 11;
                if idx + rep > total {
                    return Err(ApfsError::CorruptBTree);
                }
                idx += rep;
            }
            _ => return Err(ApfsError::CorruptBTree),
        }
    }
    let lit_dec = HuffmanDecoder::build(&lens[..hlit])?;
    let dist_dec = HuffmanDecoder::build(&lens[hlit..total])?;
    Ok((lit_dec, dist_dec))
}

#[inline]
fn strip_zlib_header(src: &[u8]) -> Result<&[u8], ApfsError> {
    if src.len() >= 2
        && (src[0] & 0x0F) == 8
        && ((src[0] >> 4) <= 7)
        && (((src[0] as u16) << 8 | (src[1] as u16)) % 31 == 0)
    {
        let fdict = (src[1] & 0x20) != 0;
        let hdr_len = if fdict { 6 } else { 2 };
        if src.len() < hdr_len {
            return Err(ApfsError::CorruptBTree);
        }
        Ok(&src[hdr_len..])
    } else {
        Ok(src)
    }
}

#[inline]
fn copy_lz_match_slice(
    dst: &mut [u8],
    out_pos: &mut usize,
    distance: usize,
    length: usize,
) -> Result<(), ApfsError> {
    let pos = *out_pos;
    if distance == 0 || distance > pos || pos.saturating_add(length) > dst.len() {
        return Err(ApfsError::CorruptBTree);
    }
    if length == 0 {
        return Ok(());
    }
    let src_start = pos - distance;
    if distance >= length {
        dst.copy_within(src_start..src_start + length, pos);
        *out_pos = pos + length;
    } else if distance == 1 {
        let b = dst[src_start];
        dst[pos..pos + length].fill(b);
        *out_pos = pos + length;
    } else {
        for i in 0..length {
            dst[pos + i] = dst[src_start + i];
        }
        *out_pos = pos + length;
    }
    Ok(())
}

/// Decompresses an RFC 1950 `zlib` (or raw RFC 1951 DEFLATE) stream directly into `dst`.
pub fn decompress_zlib_or_raw_deflate_into(src: &[u8], dst: &mut [u8]) -> Result<usize, ApfsError> {
    if src.is_empty() {
        return Ok(0);
    }
    let payload = strip_zlib_header(src)?;
    let mut br = BitReader::new(payload);
    let mut out_pos = 0usize;

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                let len = br.read_aligned_u16_le()? as usize;
                let nlen = br.read_aligned_u16_le()?;
                if (len as u16) != !nlen || out_pos.saturating_add(len) > dst.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                br.read_aligned_bytes(&mut dst[out_pos..out_pos + len])?;
                out_pos += len;
            }
            1 | 2 => {
                let (lit_dec, dist_dec) = if btype == 1 {
                    (HuffmanDecoder::fixed_lit_len()?, HuffmanDecoder::fixed_dist()?)
                } else {
                    decode_dynamic_trees(&mut br)?
                };
                loop {
                    let sym = lit_dec.decode(&mut br)? as usize;
                    if sym < 256 {
                        if out_pos >= dst.len() {
                            return Err(ApfsError::CorruptBTree);
                        }
                        dst[out_pos] = sym as u8;
                        out_pos += 1;
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let l_idx = sym - 257;
                        let length = (LENGTH_BASE[l_idx] as usize)
                            + (br.read_bits(LENGTH_EXTRA[l_idx])? as usize);
                        let d_sym = dist_dec.decode(&mut br)? as usize;
                        if d_sym >= 30 {
                            return Err(ApfsError::CorruptBTree);
                        }
                        let dist = (DIST_BASE[d_sym] as usize)
                            + (br.read_bits(DIST_EXTRA[d_sym])? as usize);
                        copy_lz_match_slice(dst, &mut out_pos, dist, length)?;
                    } else {
                        return Err(ApfsError::CorruptBTree);
                    }
                }
            }
            _ => return Err(ApfsError::CorruptBTree),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out_pos)
}

/// Decompresses an Apple `LZVN` stream (`libFastCompression` `lzvn_decode_base.c`) directly into `dst`.
pub fn decompress_lzvn_into(src: &[u8], dst: &mut [u8]) -> Result<usize, ApfsError> {
    let mut out_pos = 0usize;
    let mut ip = 0usize;
    let mut prev_d = 0usize;

    while ip < src.len() {
        let opc = src[ip];
        match opc {
            0x06 => break,
            0x0E | 0x16 => {
                ip += 1;
            }
            0x1E | 0x26 | 0x2E | 0x36 | 0x3E | 0x70..=0x7F | 0xD0..=0xDF => {
                return Err(ApfsError::CorruptBTree);
            }
            0xE0 => {
                if ip + 2 > src.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                let l_len = (src[ip + 1] as usize) + 16;
                ip += 2;
                if ip + l_len > src.len() || out_pos.saturating_add(l_len) > dst.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                dst[out_pos..out_pos + l_len].copy_from_slice(&src[ip..ip + l_len]);
                out_pos += l_len;
                ip += l_len;
            }
            0xE1..=0xEF => {
                let l_len = (opc & 0x0F) as usize;
                ip += 1;
                if ip + l_len > src.len() || out_pos.saturating_add(l_len) > dst.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                dst[out_pos..out_pos + l_len].copy_from_slice(&src[ip..ip + l_len]);
                out_pos += l_len;
                ip += l_len;
            }
            0xF0 => {
                if ip + 2 > src.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                let m_len = (src[ip + 1] as usize) + 16;
                ip += 2;
                copy_lz_match_slice(dst, &mut out_pos, prev_d, m_len)?;
            }
            0xF1..=0xFF => {
                let m_len = (opc & 0x0F) as usize;
                ip += 1;
                copy_lz_match_slice(dst, &mut out_pos, prev_d, m_len)?;
            }
            _ => {
                let (l_len, m_len, dist, hdr_sz);
                if (opc & 0xE0) == 0xA0 {
                    if ip + 3 > src.len() {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let b1 = src[ip + 1];
                    let b2 = src[ip + 2];
                    l_len = ((opc >> 3) & 0x03) as usize;
                    m_len = ((((opc & 0x07) << 2) | (b1 & 0x03)) as usize) + 3;
                    dist = ((b1 as usize) >> 2) | ((b2 as usize) << 6);
                    hdr_sz = 3;
                } else if (opc & 0x07) == 0x07 {
                    if ip + 3 > src.len() {
                        return Err(ApfsError::CorruptBTree);
                    }
                    l_len = (opc >> 6) as usize;
                    m_len = (((opc >> 3) & 0x07) as usize) + 3;
                    dist = u16::from_le_bytes([src[ip + 1], src[ip + 2]]) as usize;
                    hdr_sz = 3;
                } else if (opc & 0x07) == 0x06 {
                    l_len = (opc >> 6) as usize;
                    m_len = (((opc >> 3) & 0x07) as usize) + 3;
                    dist = prev_d;
                    hdr_sz = 1;
                } else {
                    if ip + 2 > src.len() {
                        return Err(ApfsError::CorruptBTree);
                    }
                    l_len = (opc >> 6) as usize;
                    m_len = (((opc >> 3) & 0x07) as usize) + 3;
                    dist = (((opc & 0x07) as usize) << 8) | (src[ip + 1] as usize);
                    hdr_sz = 2;
                }
                ip += hdr_sz;
                if ip + l_len > src.len() || out_pos.saturating_add(l_len) > dst.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                if l_len > 0 {
                    dst[out_pos..out_pos + l_len].copy_from_slice(&src[ip..ip + l_len]);
                    out_pos += l_len;
                    ip += l_len;
                }
                prev_d = dist;
                copy_lz_match_slice(dst, &mut out_pos, dist, m_len)?;
            }
        }
    }
    Ok(out_pos)
}

/// Decodes a `com.apple.decmpfs` `zlib` chunk (or `0xFF`-escaped raw chunk) directly into `dst`.
pub fn decode_decmpfs_chunk_zlib_into(chunk: &[u8], dst: &mut [u8]) -> Result<usize, ApfsError> {
    if chunk.is_empty() {
        return Ok(0);
    }
    if chunk[0] == 0xFF {
        let take = (chunk.len() - 1).min(dst.len());
        dst[..take].copy_from_slice(&chunk[1..1 + take]);
        return Ok(take);
    }
    decompress_zlib_or_raw_deflate_into(chunk, dst)
}

/// Decodes a `com.apple.decmpfs` `LZVN` chunk (or `0xFF` / `0x06`-escaped raw chunk) directly into `dst`.
pub fn decode_decmpfs_chunk_lzvn_into(chunk: &[u8], dst: &mut [u8]) -> Result<usize, ApfsError> {
    if chunk.is_empty() {
        return Ok(0);
    }
    if chunk[0] == 0xFF {
        let take = (chunk.len() - 1).min(dst.len());
        dst[..take].copy_from_slice(&chunk[1..1 + take]);
        return Ok(take);
    }
    if chunk[0] == 0x06 && chunk.len() > 1 && chunk.len() - 1 == dst.len() {
        dst.copy_from_slice(&chunk[1..]);
        return Ok(dst.len());
    }
    decompress_lzvn_into(chunk, dst)
}

/// Decodes a `com.apple.decmpfs` Type `9` inline payload (`0xCC` / `0xFF` / `0x06` raw uncompressed, or LZVN fallback).
pub fn decode_decmpfs_type9_inline(payload: &[u8], uncomp_sz: usize) -> Result<Vec<u8>, ApfsError> {
    if uncomp_sz == 0 || payload.is_empty() {
        return Ok(Vec::new());
    }
    if payload[0] == 0xCC || payload[0] == 0xFF {
        let take = (payload.len() - 1).min(uncomp_sz);
        return Ok(payload[1..1 + take].to_vec());
    }
    let mut out = vec![0u8; uncomp_sz];
    let n = decode_decmpfs_chunk_lzvn_into(payload, &mut out)?;
    out.truncate(n);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Header Parsing, Chunk Tables & True-LRU Decompression Caches
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecmpfsHeader {
    pub comp_type: u32,
    pub uncompressed_size: u64,
}

pub fn parse_decmpfs_header(xattr: &[u8]) -> Result<DecmpfsHeader, ApfsError> {
    if xattr.len() < 16 {
        return Err(ApfsError::CorruptBTree);
    }
    let magic = u32::from_le_bytes([xattr[0], xattr[1], xattr[2], xattr[3]]);
    if magic != DECMPFS_MAGIC {
        return Err(ApfsError::CorruptBTree);
    }
    let comp_type = u32::from_le_bytes([xattr[4], xattr[5], xattr[6], xattr[7]]);
    let uncompressed_size = u64::from_le_bytes([
        xattr[8], xattr[9], xattr[10], xattr[11], xattr[12], xattr[13], xattr[14], xattr[15],
    ]);
    if uncompressed_size > DECMPFS_MAX_UNCOMPRESSED {
        return Err(ApfsError::InvalidImageSize);
    }
    Ok(DecmpfsHeader {
        comp_type,
        uncompressed_size,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecmpfsCodec {
    Zlib,
    Lzvn,
}

#[derive(Debug, Clone)]
pub(crate) struct DecmpfsChunkTable {
    pub(crate) codec: DecmpfsCodec,
    pub(crate) rsrc: FsXattrPayload,
    pub(crate) uncompressed_size: u64,
    pub(crate) spans: Arc<[(u64, u32)]>,
}

/// Byte-budgeted `O(log N)` true-LRU cache storing full small compressed files (`<= 4 MiB`),
/// individual `64 KiB` decompressed chunks for huge compressed files, and parsed chunk offset tables.
pub(crate) struct ApfsDecmpfsCache {
    full_files: BTreeMap<u64, (u64, Arc<[u8]>)>,
    full_lru: BTreeMap<u64, u64>,
    full_bytes: usize,
    full_max_bytes: usize,
    full_hits: u64,
    full_misses: u64,

    chunks: BTreeMap<(u64, u32), (u64, Arc<[u8]>)>,
    chunk_lru: BTreeMap<u64, (u64, u32)>,
    chunk_bytes: usize,
    chunk_max_bytes: usize,
    chunk_hits: u64,
    chunk_misses: u64,

    tables: BTreeMap<u64, (u64, Arc<DecmpfsChunkTable>)>,
    table_lru: BTreeMap<u64, u64>,
    table_max_entries: usize,

    next_stamp: u64,
}

impl ApfsDecmpfsCache {
    pub(crate) fn new() -> Self {
        Self {
            full_files: BTreeMap::new(),
            full_lru: BTreeMap::new(),
            full_bytes: 0,
            full_max_bytes: DECMPFS_FULL_CACHE_MAX_BYTES,
            full_hits: 0,
            full_misses: 0,
            chunks: BTreeMap::new(),
            chunk_lru: BTreeMap::new(),
            chunk_bytes: 0,
            chunk_max_bytes: DECMPFS_CHUNK_CACHE_MAX_BYTES,
            chunk_hits: 0,
            chunk_misses: 0,
            tables: BTreeMap::new(),
            table_lru: BTreeMap::new(),
            table_max_entries: DECMPFS_TABLE_CACHE_CAPACITY,
            next_stamp: 0,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.full_files.clear();
        self.full_lru.clear();
        self.full_bytes = 0;
        self.chunks.clear();
        self.chunk_lru.clear();
        self.chunk_bytes = 0;
        self.tables.clear();
        self.table_lru.clear();
    }

    pub(crate) fn full_stats(&self) -> (usize, usize, u64, u64) {
        (
            self.full_files.len(),
            self.full_bytes,
            self.full_hits,
            self.full_misses,
        )
    }

    pub(crate) fn chunk_stats(&self) -> (usize, usize, u64, u64) {
        (
            self.chunks.len(),
            self.chunk_bytes,
            self.chunk_hits,
            self.chunk_misses,
        )
    }

    #[inline]
    fn alloc_stamp(&mut self) -> u64 {
        self.next_stamp = self.next_stamp.wrapping_add(1);
        self.next_stamp
    }

    pub(crate) fn get_full(&mut self, oid: u64) -> Option<Arc<[u8]>> {
        if let Some(&(old_stamp, _)) = self.full_files.get(&oid) {
            let fresh = self.alloc_stamp();
            self.full_lru.remove(&old_stamp);
            self.full_lru.insert(fresh, oid);
            if let Some((st, data)) = self.full_files.get_mut(&oid) {
                *st = fresh;
                self.full_hits += 1;
                return Some(Arc::clone(data));
            }
        }
        None
    }

    pub(crate) fn record_full_miss(&mut self) {
        self.full_misses += 1;
    }

    pub(crate) fn insert_full(&mut self, oid: u64, data: Arc<[u8]>) {
        let len = data.len();
        if len > self.full_max_bytes {
            return;
        }
        if let Some((old_stamp, old_data)) = self.full_files.remove(&oid) {
            self.full_lru.remove(&old_stamp);
            self.full_bytes = self.full_bytes.saturating_sub(old_data.len());
        }
        while self.full_bytes.saturating_add(len) > self.full_max_bytes {
            let Some((&oldest_st, &oldest_oid)) = self.full_lru.iter().next() else {
                break;
            };
            self.full_lru.remove(&oldest_st);
            if let Some((_, evicted)) = self.full_files.remove(&oldest_oid) {
                self.full_bytes = self.full_bytes.saturating_sub(evicted.len());
            }
        }
        let fresh = self.alloc_stamp();
        self.full_lru.insert(fresh, oid);
        self.full_files.insert(oid, (fresh, data));
        self.full_bytes = self.full_bytes.saturating_add(len);
    }

    pub(crate) fn get_chunk(&mut self, oid: u64, chunk_idx: u32) -> Option<Arc<[u8]>> {
        let key = (oid, chunk_idx);
        if let Some(&(old_stamp, _)) = self.chunks.get(&key) {
            let fresh = self.alloc_stamp();
            self.chunk_lru.remove(&old_stamp);
            self.chunk_lru.insert(fresh, key);
            if let Some((st, data)) = self.chunks.get_mut(&key) {
                *st = fresh;
                self.chunk_hits += 1;
                return Some(Arc::clone(data));
            }
        }
        self.chunk_misses += 1;
        None
    }

    pub(crate) fn insert_chunk(&mut self, oid: u64, chunk_idx: u32, data: Arc<[u8]>) {
        let len = data.len();
        if len > self.chunk_max_bytes {
            return;
        }
        let key = (oid, chunk_idx);
        if let Some((old_stamp, old_data)) = self.chunks.remove(&key) {
            self.chunk_lru.remove(&old_stamp);
            self.chunk_bytes = self.chunk_bytes.saturating_sub(old_data.len());
        }
        while self.chunk_bytes.saturating_add(len) > self.chunk_max_bytes {
            let Some((&oldest_st, &oldest_key)) = self.chunk_lru.iter().next() else {
                break;
            };
            self.chunk_lru.remove(&oldest_st);
            if let Some((_, evicted)) = self.chunks.remove(&oldest_key) {
                self.chunk_bytes = self.chunk_bytes.saturating_sub(evicted.len());
            }
        }
        let fresh = self.alloc_stamp();
        self.chunk_lru.insert(fresh, key);
        self.chunks.insert(key, (fresh, data));
        self.chunk_bytes = self.chunk_bytes.saturating_add(len);
    }

    pub(crate) fn get_table(&mut self, oid: u64) -> Option<Arc<DecmpfsChunkTable>> {
        if let Some(&(old_stamp, _)) = self.tables.get(&oid) {
            let fresh = self.alloc_stamp();
            self.table_lru.remove(&old_stamp);
            self.table_lru.insert(fresh, oid);
            if let Some((st, tbl)) = self.tables.get_mut(&oid) {
                *st = fresh;
                return Some(Arc::clone(tbl));
            }
        }
        None
    }

    pub(crate) fn insert_table(&mut self, oid: u64, tbl: Arc<DecmpfsChunkTable>) {
        if let Some((old_stamp, _)) = self.tables.remove(&oid) {
            self.table_lru.remove(&old_stamp);
        }
        while self.tables.len() >= self.table_max_entries {
            let Some((&oldest_st, &oldest_oid)) = self.table_lru.iter().next() else {
                break;
            };
            self.table_lru.remove(&oldest_st);
            self.tables.remove(&oldest_oid);
        }
        let fresh = self.alloc_stamp();
        self.table_lru.insert(fresh, oid);
        self.tables.insert(oid, (fresh, tbl));
    }
}

// ---------------------------------------------------------------------------
// `NativeApfsVolume` Transparent `decmpfs` Methods
// ---------------------------------------------------------------------------

impl FsXattrPayload {
    #[inline]
    pub fn byte_len(&self) -> u64 {
        match self {
            FsXattrPayload::Inline(v) => v.len() as u64,
            FsXattrPayload::Dstream { dstream, .. } => dstream.size,
        }
    }
}

impl NativeApfsVolume {
    /// Returns `(cached_files, total_bytes, hits, misses)` of the eager `decmpfs` file LRU cache.
    pub fn decmpfs_cache_stats(&self) -> (usize, usize, u64, u64) {
        self.decmpfs_cache.full_stats()
    }

    /// Returns `(cached_chunks, total_bytes, hits, misses)` of the lazy `64 KiB`-chunk LRU cache.
    pub fn decmpfs_chunk_cache_stats(&self) -> (usize, usize, u64, u64) {
        self.decmpfs_cache.chunk_stats()
    }

    /// Returns the true logical file size of `oid`, transparently resolving `UF_COMPRESSED`
    /// (`com.apple.decmpfs`) uncompressed sizes when `j_inode_val_t.uncompressed_size` is set or via xattr.
    pub fn effective_file_size(&mut self, oid: u64, ino: &FsInodeVal) -> u64 {
        if !ino.is_compressed() {
            return ino.dstream.map(|d| d.size).unwrap_or(0);
        }
        if ino.uncompressed_size > 0 {
            return ino.uncompressed_size;
        }
        if let Ok(raw) = self.get_xattr_by_oid(oid, APFS_DECMPFS_XATTR_NAME) {
            if let Ok(hdr) = parse_decmpfs_header(&raw) {
                return hdr.uncompressed_size;
            }
        }
        ino.dstream.map(|d| d.size).unwrap_or(0)
    }

    /// Parses ONLY the compact `com.apple.ResourceFork` chunk-offset table for Type `4` (`zlib`)
    /// or Type `8` (`LZVN`) without reading the compressed payload blocks!
    pub(crate) fn parse_decmpfs_rsrc_chunk_table(
        &mut self,
        rsrc: &FsXattrPayload,
        comp_type: u32,
        uncomp_sz: u64,
    ) -> Result<DecmpfsChunkTable, ApfsError> {
        let rlen = rsrc.byte_len();
        let max_chunks = ((DECMPFS_MAX_UNCOMPRESSED as usize) / DECMPFS_CHUNK_SIZE) + 2;
        let max_chunk_comp = (DECMPFS_CHUNK_SIZE * 2 + 64) as u64;

        match comp_type {
            4 => {
                if rlen < 12 {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut hdr4 = [0u8; 4];
                if self.read_xattr_payload_range(rsrc, 0, &mut hdr4)? != 4 {
                    return Err(ApfsError::CorruptBTree);
                }
                let data_off = u32::from_be_bytes(hdr4) as u64;
                let base = data_off.checked_add(4).ok_or(ApfsError::CorruptBTree)?;
                if base.checked_add(4).map_or(true, |end| end > rlen) {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut nbuf = [0u8; 4];
                if self.read_xattr_payload_range(rsrc, base, &mut nbuf)? != 4 {
                    return Err(ApfsError::CorruptBTree);
                }
                let nchunks = u32::from_le_bytes(nbuf) as usize;
                if nchunks == 0
                    || nchunks > max_chunks
                    || (nchunks as u64).saturating_mul(DECMPFS_CHUNK_SIZE as u64) < uncomp_sz
                {
                    return Err(ApfsError::CorruptBTree);
                }
                let tbl_len = nchunks * 8;
                let tbl_off = base + 4;
                if tbl_off
                    .checked_add(tbl_len as u64)
                    .map_or(true, |end| end > rlen)
                {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut tbl = vec![0u8; tbl_len];
                if self.read_xattr_payload_range(rsrc, tbl_off, &mut tbl)? != tbl_len {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut spans = Vec::with_capacity(nchunks);
                for i in 0..nchunks {
                    let eoff = i * 8;
                    let rel = u32::from_le_bytes([
                        tbl[eoff],
                        tbl[eoff + 1],
                        tbl[eoff + 2],
                        tbl[eoff + 3],
                    ]) as u64;
                    let clen = u32::from_le_bytes([
                        tbl[eoff + 4],
                        tbl[eoff + 5],
                        tbl[eoff + 6],
                        tbl[eoff + 7],
                    ]);
                    let cstart = base.checked_add(rel).ok_or(ApfsError::CorruptBTree)?;
                    let cend = cstart
                        .checked_add(clen as u64)
                        .ok_or(ApfsError::CorruptBTree)?;
                    if cend > rlen || (clen as u64) > max_chunk_comp {
                        return Err(ApfsError::CorruptBTree);
                    }
                    spans.push((cstart, clen));
                }
                Ok(DecmpfsChunkTable {
                    codec: DecmpfsCodec::Zlib,
                    rsrc: rsrc.clone(),
                    uncompressed_size: uncomp_sz,
                    spans: Arc::from(spans),
                })
            }
            8 => {
                if rlen < 8 {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut hdr4 = [0u8; 4];
                if self.read_xattr_payload_range(rsrc, 0, &mut hdr4)? != 4 {
                    return Err(ApfsError::CorruptBTree);
                }
                let first_off = u32::from_le_bytes(hdr4) as usize;
                if first_off < 8 || (first_off & 3) != 0 || (first_off as u64) > rlen {
                    return Err(ApfsError::CorruptBTree);
                }
                let nchunks = (first_off / 4) - 1;
                if nchunks == 0
                    || nchunks > max_chunks
                    || (nchunks as u64).saturating_mul(DECMPFS_CHUNK_SIZE as u64) < uncomp_sz
                {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut tbl = vec![0u8; first_off];
                if self.read_xattr_payload_range(rsrc, 0, &mut tbl)? != first_off {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut spans = Vec::with_capacity(nchunks);
                for i in 0..nchunks {
                    let s_off = u32::from_le_bytes([
                        tbl[i * 4],
                        tbl[i * 4 + 1],
                        tbl[i * 4 + 2],
                        tbl[i * 4 + 3],
                    ]) as u64;
                    let e_off = u32::from_le_bytes([
                        tbl[(i + 1) * 4],
                        tbl[(i + 1) * 4 + 1],
                        tbl[(i + 1) * 4 + 2],
                        tbl[(i + 1) * 4 + 3],
                    ]) as u64;
                    if e_off < s_off || e_off > rlen || (e_off - s_off) > max_chunk_comp {
                        return Err(ApfsError::CorruptBTree);
                    }
                    spans.push((s_off, (e_off - s_off) as u32));
                }
                Ok(DecmpfsChunkTable {
                    codec: DecmpfsCodec::Lzvn,
                    rsrc: rsrc.clone(),
                    uncompressed_size: uncomp_sz,
                    spans: Arc::from(spans),
                })
            }
            _ => Err(ApfsError::CorruptBTree),
        }
    }

    fn decompress_decmpfs_eager(
        &mut self,
        oid: u64,
        hdr: DecmpfsHeader,
        xattr: &[u8],
    ) -> Result<Vec<u8>, ApfsError> {
        let uncomp_sz = hdr.uncompressed_size as usize;
        if uncomp_sz == 0 {
            return Ok(Vec::new());
        }
        let payload = &xattr[16..];
        let mut out = match hdr.comp_type {
            1 => {
                let take = payload.len().min(uncomp_sz);
                payload[..take].to_vec()
            }
            3 => {
                let mut dst = vec![0u8; uncomp_sz];
                let n = decode_decmpfs_chunk_zlib_into(payload, &mut dst)?;
                dst.truncate(n);
                dst
            }
            7 => {
                let mut dst = vec![0u8; uncomp_sz];
                let n = decode_decmpfs_chunk_lzvn_into(payload, &mut dst)?;
                dst.truncate(n);
                dst
            }
            9 => decode_decmpfs_type9_inline(payload, uncomp_sz)?,
            4 => {
                let rsrc_xa = self.lookup_xattr_raw_by_oid(oid, APFS_RSRC_FORK_XATTR_NAME)?;
                let rlen = rsrc_xa.payload.byte_len() as usize;
                if rlen < 12 || rlen > (DECMPFS_EAGER_FILE_MAX_BYTES as usize).saturating_mul(2) {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut rbuf = vec![0u8; rlen];
                if self.read_xattr_payload_range(&rsrc_xa.payload, 0, &mut rbuf)? != rlen {
                    return Err(ApfsError::IoError);
                }
                let data_off = u32::from_be_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) as usize;
                let base = data_off.saturating_add(4);
                if base.saturating_add(4) > rbuf.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                let nchunks = u32::from_le_bytes([
                    rbuf[base],
                    rbuf[base + 1],
                    rbuf[base + 2],
                    rbuf[base + 3],
                ]) as usize;
                if base
                    .saturating_add(4)
                    .saturating_add(nchunks.saturating_mul(8))
                    > rbuf.len()
                {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut full = vec![0u8; uncomp_sz];
                let mut pos = 0usize;
                for i in 0..nchunks {
                    if pos >= uncomp_sz {
                        break;
                    }
                    let eoff = base + 4 + i * 8;
                    let rel = u32::from_le_bytes([
                        rbuf[eoff],
                        rbuf[eoff + 1],
                        rbuf[eoff + 2],
                        rbuf[eoff + 3],
                    ]) as usize;
                    let clen = u32::from_le_bytes([
                        rbuf[eoff + 4],
                        rbuf[eoff + 5],
                        rbuf[eoff + 6],
                        rbuf[eoff + 7],
                    ]) as usize;
                    let cstart = base.saturating_add(rel);
                    if cstart.saturating_add(clen) > rbuf.len() {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let want = (uncomp_sz - pos).min(DECMPFS_CHUNK_SIZE);
                    let dec_len = decode_decmpfs_chunk_zlib_into(
                        &rbuf[cstart..cstart + clen],
                        &mut full[pos..pos + want],
                    )?;
                    pos += dec_len;
                }
                full.truncate(pos);
                full
            }
            8 => {
                let rsrc_xa = self.lookup_xattr_raw_by_oid(oid, APFS_RSRC_FORK_XATTR_NAME)?;
                let rlen = rsrc_xa.payload.byte_len() as usize;
                if rlen < 8 || rlen > (DECMPFS_EAGER_FILE_MAX_BYTES as usize).saturating_mul(2) {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut rbuf = vec![0u8; rlen];
                if self.read_xattr_payload_range(&rsrc_xa.payload, 0, &mut rbuf)? != rlen {
                    return Err(ApfsError::IoError);
                }
                let first_off = u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) as usize;
                if first_off < 8 || (first_off & 3) != 0 || first_off > rbuf.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                let nchunks = (first_off / 4) - 1;
                let mut full = vec![0u8; uncomp_sz];
                let mut pos = 0usize;
                for i in 0..nchunks {
                    if pos >= uncomp_sz {
                        break;
                    }
                    let s_off = u32::from_le_bytes([
                        rbuf[i * 4],
                        rbuf[i * 4 + 1],
                        rbuf[i * 4 + 2],
                        rbuf[i * 4 + 3],
                    ]) as usize;
                    let e_off = u32::from_le_bytes([
                        rbuf[(i + 1) * 4],
                        rbuf[(i + 1) * 4 + 1],
                        rbuf[(i + 1) * 4 + 2],
                        rbuf[(i + 1) * 4 + 3],
                    ]) as usize;
                    if e_off < s_off || e_off > rbuf.len() {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let want = (uncomp_sz - pos).min(DECMPFS_CHUNK_SIZE);
                    let dec_len = decode_decmpfs_chunk_lzvn_into(
                        &rbuf[s_off..e_off],
                        &mut full[pos..pos + want],
                    )?;
                    pos += dec_len;
                }
                full.truncate(pos);
                full
            }
            _ => return Err(ApfsError::CorruptBTree),
        };
        out.truncate(uncomp_sz);
        Ok(out)
    }

    fn read_lazy_chunked(
        &mut self,
        oid: u64,
        table: &DecmpfsChunkTable,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if offset >= table.uncompressed_size || dst.is_empty() {
            return Ok(0);
        }
        let total_want = ((table.uncompressed_size - offset) as usize).min(dst.len());
        let mut copied = 0usize;
        while copied < total_want {
            let cur_off = offset + copied as u64;
            let chunk_idx = (cur_off / (DECMPFS_CHUNK_SIZE as u64)) as usize;
            let in_chunk_off = (cur_off % (DECMPFS_CHUNK_SIZE as u64)) as usize;
            let chunk_bytes = if let Some(hit) = self.decmpfs_cache.get_chunk(oid, chunk_idx as u32)
            {
                hit
            } else {
                let &(c_off, c_len) = table.spans.get(chunk_idx).ok_or(ApfsError::CorruptBTree)?;
                let chunk_start = (chunk_idx as u64) * (DECMPFS_CHUNK_SIZE as u64);
                let expected = (table.uncompressed_size.saturating_sub(chunk_start) as usize)
                    .min(DECMPFS_CHUNK_SIZE);
                let mut comp_buf = vec![0u8; c_len as usize];
                if c_len > 0 {
                    let got = self.read_xattr_payload_range(&table.rsrc, c_off, &mut comp_buf)?;
                    if got != c_len as usize {
                        return Err(ApfsError::IoError);
                    }
                }
                let mut plain = vec![0u8; expected];
                let decoded = match table.codec {
                    DecmpfsCodec::Zlib => decode_decmpfs_chunk_zlib_into(&comp_buf, &mut plain)?,
                    DecmpfsCodec::Lzvn => decode_decmpfs_chunk_lzvn_into(&comp_buf, &mut plain)?,
                };
                plain.truncate(decoded);
                let arc_chunk: Arc<[u8]> = Arc::from(plain);
                self.decmpfs_cache
                    .insert_chunk(oid, chunk_idx as u32, Arc::clone(&arc_chunk));
                arc_chunk
            };
            if in_chunk_off >= chunk_bytes.len() {
                break;
            }
            let take = (chunk_bytes.len() - in_chunk_off).min(total_want - copied);
            dst[copied..copied + take]
                .copy_from_slice(&chunk_bytes[in_chunk_off..in_chunk_off + take]);
            copied += take;
        }
        Ok(copied)
    }

    pub(crate) fn read_compressed_file_range_with_table(
        &mut self,
        oid: u64,
        table: &DecmpfsChunkTable,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, ApfsError> {
        self.read_lazy_chunked(oid, table, offset, dst)
    }

    /// Transparently reads bytes `[offset .. offset + out.len())` from a `UF_COMPRESSED` inode (`oid`).
    pub(crate) fn read_compressed_file_range(
        &mut self,
        oid: u64,
        ino: &FsInodeVal,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if out.is_empty() {
            return Ok(0);
        }
        // 1. Fast path: eager full-file cache hit (zero B-Tree lookups!)
        if let Some(full) = self.decmpfs_cache.get_full(oid) {
            let off = offset as usize;
            if off >= full.len() {
                return Ok(0);
            }
            let take = (full.len() - off).min(out.len());
            out[..take].copy_from_slice(&full[off..off + take]);
            return Ok(take);
        }

        // 2. Fast path: lazy chunk-table cache hit for large (> 4 MiB) Type 4/8 files!
        if let Some(table) = self.decmpfs_cache.get_table(oid) {
            return self.read_lazy_chunked(oid, &table, offset, out);
        }

        // 3. Cold miss: inspect `com.apple.decmpfs` xattr header.
        let xattr = match self.get_xattr_by_oid(oid, APFS_DECMPFS_XATTR_NAME) {
            Ok(x) => x,
            Err(ApfsError::NotFound) => {
                // Rare fallback if UF_COMPRESSED flag is set without decmpfs xattr: read regular dstream.
                let sz = ino.dstream.map(|d| d.size).unwrap_or(0);
                return self.read_dstream_range(ino.private_id, sz, offset, out);
            }
            Err(e) => return Err(e),
        };
        let hdr = parse_decmpfs_header(&xattr)?;
        if hdr.uncompressed_size == 0 || offset >= hdr.uncompressed_size {
            return Ok(0);
        }

        match hdr.comp_type {
            4 | 8 if hdr.uncompressed_size > DECMPFS_EAGER_FILE_MAX_BYTES => {
                let rsrc_xa = self.lookup_xattr_raw_by_oid(oid, APFS_RSRC_FORK_XATTR_NAME)?;
                let table = Arc::new(self.parse_decmpfs_rsrc_chunk_table(
                    &rsrc_xa.payload,
                    hdr.comp_type,
                    hdr.uncompressed_size,
                )?);
                self.decmpfs_cache.insert_table(oid, Arc::clone(&table));
                self.read_lazy_chunked(oid, &table, offset, out)
            }
            1 | 3 | 4 | 7 | 8 | 9 => {
                self.decmpfs_cache.record_full_miss();
                let raw = self.decompress_decmpfs_eager(oid, hdr, &xattr)?;
                let arc_full: Arc<[u8]> = Arc::from(raw);
                self.decmpfs_cache.insert_full(oid, Arc::clone(&arc_full));
                let off = offset as usize;
                if off >= arc_full.len() {
                    return Ok(0);
                }
                let take = (arc_full.len() - off).min(out.len());
                out[..take].copy_from_slice(&arc_full[off..off + take]);
                Ok(take)
            }
            _ => Err(ApfsError::CorruptBTree),
        }
    }
}
