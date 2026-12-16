//! Stage M38 (`v6.3.0`), Wave 12 & Wave 15 — 100% `#![forbid(unsafe_code)]` Pure-Rust `zlib`/DEFLATE
//! (RFC 1950 & 1951) with `9`-Bit Primary Huffman Lookup Table (`fast_lut: [u16; 512]`) and Apple `LZVN`
//! Decompressors backing HFS+/APFS `com.apple.decmpfs` Transparent Decompression (Types `3` & `4` `zlib`,
//! Types `7` & `8` `LZVN`) with Zero-Alloc Pre-Sized Buffer Decode.

use crate::consts::DECMPFS_CHUNK_SIZE;
use crate::{HfsError, HfsResult};
use alloc::vec;
use alloc::vec::Vec;

const MAX_HUFFMAN_SYMBOLS: usize = 288;
const MAX_DYNAMIC_CODE_LENGTHS: usize = 320;
const FAST_LUT_BITS: usize = 9;
const FAST_LUT_SIZE: usize = 1 << FAST_LUT_BITS;
const FAST_LUT_MASK: u64 = (FAST_LUT_SIZE as u64) - 1;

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
        if self.bit_cnt < min_bits {
            while self.bit_cnt <= 56 && self.byte_pos < self.src.len() {
                self.bit_buf |= (self.src[self.byte_pos] as u64) << self.bit_cnt;
                self.byte_pos += 1;
                self.bit_cnt += 8;
            }
        }
    }

    #[inline(always)]
    fn peek_bits(&mut self, min_bits: u8) -> u64 {
        if self.bit_cnt < min_bits {
            self.refill(min_bits);
        }
        self.bit_buf
    }

    #[inline(always)]
    fn consume_bits(&mut self, n: u8) {
        self.bit_buf >>= n;
        self.bit_cnt -= n;
    }

    #[inline]
    fn read_bits(&mut self, n: u8) -> HfsResult<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.refill(n);
        if self.bit_cnt < n {
            return Err(HfsError::CorruptBTree);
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

    fn read_aligned_u16_le(&mut self) -> HfsResult<u16> {
        self.align_to_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_aligned_bytes(&mut self, dst: &mut [u8]) -> HfsResult<()> {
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
                return Err(HfsError::CorruptBTree);
            }
            dst[pos..].copy_from_slice(&self.src[self.byte_pos..self.byte_pos + rem]);
            self.byte_pos += rem;
        }
        Ok(())
    }
}

struct HuffmanDecoder {
    fast_lut: [u16; FAST_LUT_SIZE],
    counts: [u16; 16],
    symbols: [u16; MAX_HUFFMAN_SYMBOLS],
    num_symbols: u16,
}

impl HuffmanDecoder {
    fn build(lengths: &[u8]) -> HfsResult<Self> {
        if lengths.len() > MAX_HUFFMAN_SYMBOLS {
            return Err(HfsError::CorruptBTree);
        }
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l as usize >= 16 {
                return Err(HfsError::CorruptBTree);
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
            return Err(HfsError::CorruptBTree);
        }
        let mut symbols = [0u16; MAX_HUFFMAN_SYMBOLS];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let pos = offsets[l as usize] as usize;
                offsets[l as usize] += 1;
                symbols[pos] = sym as u16;
            }
        }

        let mut fast_lut = [0u16; FAST_LUT_SIZE];
        let mut first = 0u32;
        let mut index = 0usize;
        for bits in 1..=15usize {
            let count = counts[bits] as u32;
            if first + count > (1u32 << bits) {
                return Err(HfsError::CorruptBTree);
            }
            if bits <= FAST_LUT_BITS {
                let shift = 16 - bits;
                let step = 1usize << bits;
                let len_tag = (bits as u16) << 9;
                for j in 0..(count as usize) {
                    let code = (first + (j as u32)) as u16;
                    let rev = (code.reverse_bits() >> shift) as usize;
                    let entry = len_tag | symbols[index + j];
                    let mut slot = rev;
                    while slot < FAST_LUT_SIZE {
                        fast_lut[slot] = entry;
                        slot += step;
                    }
                }
            }
            index += count as usize;
            first = (first + count) << 1;
        }

        Ok(Self {
            fast_lut,
            counts,
            symbols,
            num_symbols: total,
        })
    }

    fn fixed_lit_len() -> HfsResult<Self> {
        let mut lens = [0u8; 288];
        lens[0..144].fill(8);
        lens[144..256].fill(9);
        lens[256..280].fill(7);
        lens[280..288].fill(8);
        Self::build(&lens)
    }

    fn fixed_dist() -> HfsResult<Self> {
        let lens = [5u8; 32];
        Self::build(&lens)
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> HfsResult<u16> {
        let buf = br.peek_bits(15);
        let entry = self.fast_lut[(buf & FAST_LUT_MASK) as usize];
        let len = (entry >> 9) as u8;
        if len != 0 && br.bit_cnt >= len {
            br.consume_bits(len);
            return Ok(entry & 0x1FF);
        }
        self.decode_slow(br)
    }

    #[cold]
    fn decode_slow(&self, br: &mut BitReader<'_>) -> HfsResult<u16> {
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
                    return Err(HfsError::CorruptBTree);
                }
                return Ok(self.symbols[pos]);
            }
            index += count as usize;
            first = (first + count) << 1;
        }
        Err(HfsError::CorruptBTree)
    }
}

fn decode_dynamic_trees(br: &mut BitReader<'_>) -> HfsResult<(HuffmanDecoder, HuffmanDecoder)> {
    let hlit = (br.read_bits(5)? as usize) + 257;
    let hdist = (br.read_bits(5)? as usize) + 1;
    let hclen = (br.read_bits(4)? as usize) + 4;
    if hlit > 286 || hdist > 32 {
        return Err(HfsError::CorruptBTree);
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
                    return Err(HfsError::CorruptBTree);
                }
                let prev = lens[idx - 1];
                let rep = (br.read_bits(2)? as usize) + 3;
                if idx + rep > total {
                    return Err(HfsError::CorruptBTree);
                }
                lens[idx..idx + rep].fill(prev);
                idx += rep;
            }
            17 => {
                let rep = (br.read_bits(3)? as usize) + 3;
                if idx + rep > total {
                    return Err(HfsError::CorruptBTree);
                }
                idx += rep;
            }
            18 => {
                let rep = (br.read_bits(7)? as usize) + 11;
                if idx + rep > total {
                    return Err(HfsError::CorruptBTree);
                }
                idx += rep;
            }
            _ => return Err(HfsError::CorruptBTree),
        }
    }
    let lit_dec = HuffmanDecoder::build(&lens[..hlit])?;
    let dist_dec = HuffmanDecoder::build(&lens[hlit..total])?;
    Ok((lit_dec, dist_dec))
}

#[inline]
fn strip_zlib_header(src: &[u8]) -> HfsResult<&[u8]> {
    if src.len() >= 2
        && (src[0] & 0x0F) == 8
        && ((src[0] >> 4) <= 7)
        && (((src[0] as u16) << 8 | (src[1] as u16)) % 31 == 0)
    {
        let fdict = (src[1] & 0x20) != 0;
        let hdr_len = if fdict { 6 } else { 2 };
        if src.len() < hdr_len {
            return Err(HfsError::CorruptBTree);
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
) -> HfsResult<()> {
    let pos = *out_pos;
    if distance == 0 || distance > pos || pos.saturating_add(length) > dst.len() {
        return Err(HfsError::CorruptBTree);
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

fn copy_lz_match_vec(
    out: &mut Vec<u8>,
    distance: usize,
    length: usize,
    max_out: usize,
) -> HfsResult<()> {
    if distance == 0 || distance > out.len() || out.len().saturating_add(length) > max_out {
        return Err(HfsError::CorruptBTree);
    }
    for _ in 0..length {
        let b = out[out.len() - distance];
        out.push(b);
    }
    Ok(())
}

/// Decompresses an RFC 1950 `zlib` (or raw RFC 1951 `DEFLATE`) stream directly into `dst` with zero heap allocations.
pub fn decompress_zlib_or_raw_deflate_into(src: &[u8], dst: &mut [u8]) -> HfsResult<usize> {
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
                    return Err(HfsError::CorruptBTree);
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
                            return Err(HfsError::CorruptBTree);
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
                            return Err(HfsError::CorruptBTree);
                        }
                        let dist = (DIST_BASE[d_sym] as usize)
                            + (br.read_bits(DIST_EXTRA[d_sym])? as usize);
                        copy_lz_match_slice(dst, &mut out_pos, dist, length)?;
                    } else {
                        return Err(HfsError::CorruptBTree);
                    }
                }
            }
            _ => return Err(HfsError::CorruptBTree),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out_pos)
}

/// Decompresses an RFC 1950 `zlib` stream (or raw RFC 1951 `DEFLATE` stream) up to `max_out` bytes.
pub fn decompress_zlib_or_raw_deflate(src: &[u8], max_out: usize) -> HfsResult<Vec<u8>> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    if max_out <= DECMPFS_CHUNK_SIZE {
        let mut out = vec![0u8; max_out];
        let written = decompress_zlib_or_raw_deflate_into(src, &mut out)?;
        out.truncate(written);
        return Ok(out);
    }

    let payload = strip_zlib_header(src)?;
    let mut br = BitReader::new(payload);
    let mut out = Vec::with_capacity(DECMPFS_CHUNK_SIZE);

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                let len = br.read_aligned_u16_le()? as usize;
                let nlen = br.read_aligned_u16_le()?;
                if (len as u16) != !nlen || out.len().saturating_add(len) > max_out {
                    return Err(HfsError::CorruptBTree);
                }
                let start = out.len();
                out.resize(start + len, 0);
                br.read_aligned_bytes(&mut out[start..start + len])?;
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
                        if out.len() >= max_out {
                            return Err(HfsError::CorruptBTree);
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let l_idx = sym - 257;
                        let length = (LENGTH_BASE[l_idx] as usize)
                            + (br.read_bits(LENGTH_EXTRA[l_idx])? as usize);
                        let d_sym = dist_dec.decode(&mut br)? as usize;
                        if d_sym >= 30 {
                            return Err(HfsError::CorruptBTree);
                        }
                        let dist = (DIST_BASE[d_sym] as usize)
                            + (br.read_bits(DIST_EXTRA[d_sym])? as usize);
                        copy_lz_match_vec(&mut out, dist, length, max_out)?;
                    } else {
                        return Err(HfsError::CorruptBTree);
                    }
                }
            }
            _ => return Err(HfsError::CorruptBTree),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

/// Decompresses an Apple `LZVN` stream directly into `dst` with zero heap allocations.
pub fn decompress_lzvn_into(src: &[u8], dst: &mut [u8]) -> HfsResult<usize> {
    let mut out_pos = 0usize;
    let mut ip = 0usize;
    let mut prev_d = 0usize;

    while ip < src.len() {
        let opc = src[ip];
        match opc {
            0x06 => break,
            0x0E | 0x16 | 0x1E | 0x26 => {
                ip += 1;
            }
            0xE0 => {
                if ip + 2 > src.len() {
                    return Err(HfsError::CorruptBTree);
                }
                let l_len = (src[ip + 1] as usize) + 16;
                ip += 2;
                if ip + l_len > src.len() || out_pos.saturating_add(l_len) > dst.len() {
                    return Err(HfsError::CorruptBTree);
                }
                dst[out_pos..out_pos + l_len].copy_from_slice(&src[ip..ip + l_len]);
                out_pos += l_len;
                ip += l_len;
            }
            0xE1..=0xEF => {
                let l_len = (opc & 0x0F) as usize;
                ip += 1;
                if ip + l_len > src.len() || out_pos.saturating_add(l_len) > dst.len() {
                    return Err(HfsError::CorruptBTree);
                }
                dst[out_pos..out_pos + l_len].copy_from_slice(&src[ip..ip + l_len]);
                out_pos += l_len;
                ip += l_len;
            }
            0xF0 => {
                if ip + 2 > src.len() {
                    return Err(HfsError::CorruptBTree);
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
            0x70..=0x7F | 0xD0..=0xDF => return Err(HfsError::CorruptBTree),
            _ => {
                let (l_len, m_len, dist, hdr_sz);
                if (opc & 0xE0) == 0xA0 {
                    if ip + 3 > src.len() {
                        return Err(HfsError::CorruptBTree);
                    }
                    let b1 = src[ip + 1];
                    let b2 = src[ip + 2];
                    l_len = ((opc >> 3) & 0x03) as usize;
                    m_len = ((((opc & 0x07) << 2) | (b1 & 0x03)) as usize) + 3;
                    dist = ((b1 as usize) >> 2) | ((b2 as usize) << 6);
                    hdr_sz = 3;
                } else if (opc & 0x07) == 0x07 && opc < 0xA0 {
                    if ip + 3 > src.len() {
                        return Err(HfsError::CorruptBTree);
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
                        return Err(HfsError::CorruptBTree);
                    }
                    l_len = (opc >> 6) as usize;
                    m_len = (((opc >> 3) & 0x07) as usize) + 3;
                    dist = (((opc & 0x07) as usize) << 8) | (src[ip + 1] as usize);
                    hdr_sz = 2;
                }
                ip += hdr_sz;
                if ip + l_len > src.len() || out_pos.saturating_add(l_len) > dst.len() {
                    return Err(HfsError::CorruptBTree);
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

/// Decompresses an Apple `LZVN` compressed byte stream (`libFastCompression` `lzvn_decode_base.c`)!
pub fn decompress_lzvn(src: &[u8], max_out: usize) -> HfsResult<Vec<u8>> {
    if max_out <= DECMPFS_CHUNK_SIZE {
        let mut out = vec![0u8; max_out];
        let written = decompress_lzvn_into(src, &mut out)?;
        out.truncate(written);
        return Ok(out);
    }

    let mut out = Vec::with_capacity(DECMPFS_CHUNK_SIZE);
    let mut ip = 0usize;
    let mut prev_d = 0usize;

    while ip < src.len() {
        let opc = src[ip];
        match opc {
            0x06 => break,
            0x0E | 0x16 | 0x1E | 0x26 => {
                ip += 1;
            }
            0xE0 => {
                if ip + 2 > src.len() {
                    return Err(HfsError::CorruptBTree);
                }
                let l_len = (src[ip + 1] as usize) + 16;
                ip += 2;
                if ip + l_len > src.len() || out.len() + l_len > max_out {
                    return Err(HfsError::CorruptBTree);
                }
                out.extend_from_slice(&src[ip..ip + l_len]);
                ip += l_len;
            }
            0xE1..=0xEF => {
                let l_len = (opc & 0x0F) as usize;
                ip += 1;
                if ip + l_len > src.len() || out.len() + l_len > max_out {
                    return Err(HfsError::CorruptBTree);
                }
                out.extend_from_slice(&src[ip..ip + l_len]);
                ip += l_len;
            }
            0xF0 => {
                if ip + 2 > src.len() {
                    return Err(HfsError::CorruptBTree);
                }
                let m_len = (src[ip + 1] as usize) + 16;
                ip += 2;
                copy_lz_match_vec(&mut out, prev_d, m_len, max_out)?;
            }
            0xF1..=0xFF => {
                let m_len = (opc & 0x0F) as usize;
                ip += 1;
                copy_lz_match_vec(&mut out, prev_d, m_len, max_out)?;
            }
            0x70..=0x7F | 0xD0..=0xDF => return Err(HfsError::CorruptBTree),
            _ => {
                let (l_len, m_len, dist, hdr_sz);
                if (opc & 0xE0) == 0xA0 {
                    if ip + 3 > src.len() {
                        return Err(HfsError::CorruptBTree);
                    }
                    let b1 = src[ip + 1];
                    let b2 = src[ip + 2];
                    l_len = ((opc >> 3) & 0x03) as usize;
                    m_len = ((((opc & 0x07) << 2) | (b1 & 0x03)) as usize) + 3;
                    dist = ((b1 as usize) >> 2) | ((b2 as usize) << 6);
                    hdr_sz = 3;
                } else if (opc & 0x07) == 0x07 && opc < 0xA0 {
                    if ip + 3 > src.len() {
                        return Err(HfsError::CorruptBTree);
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
                        return Err(HfsError::CorruptBTree);
                    }
                    l_len = (opc >> 6) as usize;
                    m_len = (((opc >> 3) & 0x07) as usize) + 3;
                    dist = (((opc & 0x07) as usize) << 8) | (src[ip + 1] as usize);
                    hdr_sz = 2;
                }
                ip += hdr_sz;
                if ip + l_len > src.len() || out.len() + l_len > max_out {
                    return Err(HfsError::CorruptBTree);
                }
                if l_len > 0 {
                    out.extend_from_slice(&src[ip..ip + l_len]);
                    ip += l_len;
                }
                prev_d = dist;
                copy_lz_match_vec(&mut out, dist, m_len, max_out)?;
            }
        }
    }
    Ok(out)
}

/// Decodes a `com.apple.decmpfs` `zlib` chunk (or `0xFF`-escaped raw chunk) directly into `dst`.
pub fn decode_decmpfs_chunk_zlib_into(chunk: &[u8], dst: &mut [u8]) -> HfsResult<usize> {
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
pub fn decode_decmpfs_chunk_lzvn_into(chunk: &[u8], dst: &mut [u8]) -> HfsResult<usize> {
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

/// Compatibility `Vec<u8>` wrapper around `decode_decmpfs_chunk_zlib_into`.
pub fn decode_decmpfs_chunk_zlib(chunk: &[u8], expected_max: usize) -> HfsResult<Vec<u8>> {
    if chunk.is_empty() {
        return Ok(Vec::new());
    }
    if expected_max <= DECMPFS_CHUNK_SIZE {
        let mut out = vec![0u8; expected_max];
        let written = decode_decmpfs_chunk_zlib_into(chunk, &mut out)?;
        out.truncate(written);
        return Ok(out);
    }
    if chunk[0] == 0xFF {
        let take = (chunk.len() - 1).min(expected_max);
        return Ok(chunk[1..1 + take].to_vec());
    }
    decompress_zlib_or_raw_deflate(chunk, expected_max)
}

/// Compatibility `Vec<u8>` wrapper around `decode_decmpfs_chunk_lzvn_into`.
pub fn decode_decmpfs_chunk_lzvn(chunk: &[u8], expected_max: usize) -> HfsResult<Vec<u8>> {
    if chunk.is_empty() {
        return Ok(Vec::new());
    }
    if expected_max <= DECMPFS_CHUNK_SIZE {
        let mut out = vec![0u8; expected_max];
        let written = decode_decmpfs_chunk_lzvn_into(chunk, &mut out)?;
        out.truncate(written);
        return Ok(out);
    }
    if chunk[0] == 0xFF || (chunk[0] == 0x06 && chunk.len() > 1 && chunk.len() - 1 == expected_max)
    {
        let take = (chunk.len() - 1).min(expected_max);
        return Ok(chunk[1..1 + take].to_vec());
    }
    decompress_lzvn(chunk, expected_max)
}
