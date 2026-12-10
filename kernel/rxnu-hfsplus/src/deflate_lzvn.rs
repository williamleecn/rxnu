//! Stage M38 (`v6.3.0`) — 100% `#![forbid(unsafe_code)]` Pure-Rust `zlib`/DEFLATE (RFC 1950 & 1951)
//! and Apple `LZVN` Decompressors backing HFS+/APFS `com.apple.decmpfs` Transparent Decompression
//! (Types `3` & `4` `zlib`, Types `7` & `8` `LZVN`).

use crate::{HfsError, HfsResult};
use alloc::vec;
use alloc::vec::Vec;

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

    fn refill(&mut self, min_bits: u8) {
        while self.bit_cnt < min_bits && self.byte_pos < self.src.len() {
            self.bit_buf |= (self.src[self.byte_pos] as u64) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
    }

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
}

struct HuffmanDecoder {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanDecoder {
    fn build(lengths: &[u8]) -> HfsResult<Self> {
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
        let mut symbols = vec![0u16; total as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let pos = offsets[l as usize] as usize;
                offsets[l as usize] += 1;
                symbols[pos] = sym as u16;
            }
        }
        Ok(Self { counts, symbols })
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

    fn decode(&self, br: &mut BitReader<'_>) -> HfsResult<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for bits in 1..=15usize {
            let bit = br.read_bits(1)? as i32;
            code = (code << 1) | bit;
            let count = self.counts[bits] as i32;
            if code - count < first {
                let pos = index + ((code - first) as usize);
                return self.symbols.get(pos).copied().ok_or(HfsError::CorruptBTree);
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
    let mut lens = vec![0u8; total];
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
                for _ in 0..rep {
                    lens[idx] = prev;
                    idx += 1;
                }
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
    let dist_dec = HuffmanDecoder::build(&lens[hlit..])?;
    Ok((lit_dec, dist_dec))
}

fn copy_lz_match(out: &mut Vec<u8>, distance: usize, length: usize, max_out: usize) -> HfsResult<()> {
    if distance == 0 || distance > out.len() || out.len().saturating_add(length) > max_out {
        return Err(HfsError::CorruptBTree);
    }
    for _ in 0..length {
        let b = out[out.len() - distance];
        out.push(b);
    }
    Ok(())
}

/// Decompresses an RFC 1950 `zlib` stream (or raw RFC 1951 `DEFLATE` stream) up to `max_out` bytes.
pub fn decompress_zlib_or_raw_deflate(src: &[u8], max_out: usize) -> HfsResult<Vec<u8>> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    // Check RFC 1950 2-byte zlib header (`CMF & 0x0F == 8`, `(CMF*256 + FLG) % 31 == 0`)
    let payload = if src.len() >= 2
        && (src[0] & 0x0F) == 8
        && ((src[0] >> 4) <= 7)
        && (((src[0] as u16) << 8 | (src[1] as u16)) % 31 == 0)
    {
        let fdict = (src[1] & 0x20) != 0;
        let hdr_len = if fdict { 6 } else { 2 };
        if src.len() < hdr_len {
            return Err(HfsError::CorruptBTree);
        }
        &src[hdr_len..]
    } else {
        src
    };

    let mut br = BitReader::new(payload);
    let mut out = Vec::with_capacity(max_out.min(65536));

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
                for _ in 0..len {
                    out.push(br.read_bits(8)? as u8);
                }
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
                        copy_lz_match(&mut out, dist, length, max_out)?;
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

/// Decompresses an Apple `LZVN` compressed byte stream (`libFastCompression` `lzvn_decode_base.c`)!
pub fn decompress_lzvn(src: &[u8], max_out: usize) -> HfsResult<Vec<u8>> {
    let mut out = Vec::with_capacity(max_out.min(65536));
    let mut ip = 0usize;
    let mut prev_d = 0usize;

    while ip < src.len() {
        let opc = src[ip];
        match opc {
            // EOS (`0x06`)
            0x06 => break,
            // NOPs (`0x0E`, `0x16`, `0x1E`, `0x26`)
            0x0E | 0x16 | 0x1E | 0x26 => {
                ip += 1;
            }
            // Large literal (`0xE0`: `ip[1] + 16` literal bytes follow)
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
            // Small literal (`0xE1..=0xEF`: `opc & 0x0F` literal bytes)
            0xE1..=0xEF => {
                let l_len = (opc & 0x0F) as usize;
                ip += 1;
                if ip + l_len > src.len() || out.len() + l_len > max_out {
                    return Err(HfsError::CorruptBTree);
                }
                out.extend_from_slice(&src[ip..ip + l_len]);
                ip += l_len;
            }
            // Large match with previous distance (`0xF0`: `m = src[ip + 1] + 16`)
            0xF0 => {
                if ip + 2 > src.len() {
                    return Err(HfsError::CorruptBTree);
                }
                let m_len = (src[ip + 1] as usize) + 16;
                ip += 2;
                copy_lz_match(&mut out, prev_d, m_len, max_out)?;
            }
            // Small match with previous distance (`0xF1..=0xFF`: `m = opc & 0x0F`)
            0xF1..=0xFF => {
                let m_len = (opc & 0x0F) as usize;
                ip += 1;
                copy_lz_match(&mut out, prev_d, m_len, max_out)?;
            }
            // Undefined reserved opcodes (`0x70..=0x7F`, `0xD0..=0xDF`, and low-nibble `7` / `F` in `0x00..=0x9F`)
            0x70..=0x7F | 0xD0..=0xDF => return Err(HfsError::CorruptBTree),
            _ => {
                let (l_len, m_len, dist, hdr_sz);
                if (opc & 0xE0) == 0xA0 {
                    // Medium distance (`101LLMMM` `DDDDDDMM` `DDDDDDDD`)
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
                    // Large distance (`LLMMM111` `DDDDDDDD` `DDDDDDDD`)
                    if ip + 3 > src.len() {
                        return Err(HfsError::CorruptBTree);
                    }
                    l_len = (opc >> 6) as usize;
                    m_len = (((opc >> 3) & 0x07) as usize) + 3;
                    dist = u16::from_le_bytes([src[ip + 1], src[ip + 2]]) as usize;
                    hdr_sz = 3;
                } else if (opc & 0x07) == 0x06 {
                    // Previous distance (`LLMMM110`)
                    l_len = (opc >> 6) as usize;
                    m_len = (((opc >> 3) & 0x07) as usize) + 3;
                    dist = prev_d;
                    hdr_sz = 1;
                } else {
                    // Small distance (`LLMMMDDD` `DDDDDDDD`)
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
                copy_lz_match(&mut out, dist, m_len, max_out)?;
            }
        }
    }
    Ok(out)
}
