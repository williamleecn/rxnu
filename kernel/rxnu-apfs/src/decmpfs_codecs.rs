#![forbid(unsafe_code)]
//! RFC 1950/1951 `zlib`/DEFLATE & Apple `LZVN` Stateless Decompression Codecs for `com.apple.decmpfs`.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

#[path = "decmpfs_codecs_p63.rs"]
mod decmpfs_codecs_p63;
pub use self::decmpfs_codecs_p63::*;

use crate::ApfsError;

// ---------------------------------------------------------------------------
// RFC 1950/1951 `zlib`/DEFLATE Zero-Alloc Bitstream & Huffman Decoder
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
