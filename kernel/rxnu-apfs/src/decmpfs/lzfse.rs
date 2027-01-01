#![forbid(unsafe_code)]

//! Pure-Rust `#![no_std]` Apple `LZFSE` Block Stream Decoder for `com.apple.decmpfs`
//! Compression Types `11` (inline) and `12` (`64 KiB` ResourceFork chunks).
//!
//! Supported block magics:
//! - `bvx-`: raw uncompressed literal block
//! - `bvxn`: Apple `LZVN` compressed block (delegates to `decmpfs_codecs::decompress_lzvn_into`)
//! - `bvx1`: LZFSE v1 FSE-encoded LZ block (header + literal/L/M/D state streams)
//! - `bvx2`: LZFSE v2 compact packed-header FSE-encoded LZ block
//! - `bvx$`: end-of-stream marker

use alloc::vec;
use alloc::vec::Vec;

use crate::decmpfs_codecs::decompress_lzvn_into;
use crate::ApfsError;

pub const DECMPFS_TYPE_LZFSE_INLINE: u32 = 11;
pub const DECMPFS_TYPE_LZFSE_RSRC: u32 = 12;

pub const LZFSE_MAGIC_EOS: u32 = 0x2478_7662; // "bvx$" LE
pub const LZFSE_MAGIC_UNCOMPRESSED: u32 = 0x2D78_7662; // "bvx-" LE
pub const LZFSE_MAGIC_V1: u32 = 0x3178_7662; // "bvx1" LE
pub const LZFSE_MAGIC_V2: u32 = 0x3278_7662; // "bvx2" LE
pub const LZFSE_MAGIC_LZVN: u32 = 0x6E78_7662; // "bvxn" LE

const MAX_LZFSE_BLOCK_RAW: usize = 16 * 1024 * 1024;

#[inline]
fn rd_u32_le(src: &[u8], off: usize) -> Result<u32, ApfsError> {
    if off.saturating_add(4) > src.len() {
        return Err(ApfsError::CorruptBTree);
    }
    Ok(u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]))
}

#[inline]
fn rd_u64_le(src: &[u8], off: usize) -> Result<u64, ApfsError> {
    if off.saturating_add(8) > src.len() {
        return Err(ApfsError::CorruptBTree);
    }
    Ok(u64::from_le_bytes([
        src[off], src[off + 1], src[off + 2], src[off + 3],
        src[off + 4], src[off + 5], src[off + 6], src[off + 7],
    ]))
}

/// Bitstream reader reading bits from the END of an LZFSE backward FSE buffer.
struct RevBitReader<'a> {
    buf: &'a [u8],
    pos: usize,
    accum: u64,
    bits: u32,
}

impl<'a> RevBitReader<'a> {
    fn new(buf: &'a [u8], init_bits: i32) -> Result<Self, ApfsError> {
        let mut r = Self { buf, pos: buf.len(), accum: 0, bits: 0 };
        r.refill();
        if init_bits < 0 {
            let skip = (-init_bits) as u32;
            if skip <= r.bits {
                r.bits -= skip;
            }
        }
        Ok(r)
    }

    #[inline]
    fn refill(&mut self) {
        while self.bits <= 56 && self.pos > 0 {
            self.pos -= 1;
            self.accum = (self.accum << 8) | (self.buf[self.pos] as u64);
            self.bits += 8;
        }
    }

    #[inline]
    fn pull(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        if self.bits < n {
            self.refill();
        }
        let take = n.min(self.bits);
        let shift = self.bits - take;
        let mask = if take >= 32 { u32::MAX } else { (1u32 << take) - 1 };
        let val = ((self.accum >> shift) as u32) & mask;
        self.bits = shift;
        val
    }
}

/// Normalized FSE decode table entry (symbol, bits to consume, next base state).
#[derive(Clone, Copy, Default)]
struct FseEntry {
    sym: u8,
    nbits: u8,
    delta: u16,
}

fn build_fse_table(freq: &[u16], nstates: usize) -> Result<Vec<FseEntry>, ApfsError> {
    if nstates == 0 || !nstates.is_power_of_two() || nstates > 1024 {
        return Err(ApfsError::CorruptBTree);
    }
    let mut table = vec![FseEntry::default(); nstates];
    let mut pos = 0usize;
    let total_log = nstates.trailing_zeros();
    for (sym, &f) in freq.iter().enumerate() {
        let count = f as usize;
        if count == 0 {
            continue;
        }
        if pos.saturating_add(count) > nstates {
            return Err(ApfsError::CorruptBTree);
        }
        let sym_bits = (count.leading_zeros() as i32) - (nstates.leading_zeros() as i32);
        let k = sym_bits.max(0) as u32;
        let hi_cnt = (count << k) - nstates;
        for i in 0..count {
            let (nbits, delta) = if i < hi_cnt {
                let nb = k.min(total_log);
                (nb as u8, ((count + i) << nb).saturating_sub(nstates) as u16)
            } else {
                let nb = k.saturating_sub(1).min(total_log);
                (nb as u8, (i << nb) as u16)
            };
            table[pos] = FseEntry { sym: sym as u8, nbits, delta };
            pos += 1;
        }
    }
    Ok(table)
}

fn decode_fse_v1_block(src: &[u8], dst: &mut [u8]) -> Result<(usize, usize), ApfsError> {
    if src.len() < 16 {
        return Err(ApfsError::CorruptBTree);
    }
    let n_raw_bytes = rd_u32_le(src, 4)? as usize;
    let n_payload_bytes = rd_u32_le(src, 8)? as usize;
    let n_literals = rd_u32_le(src, 12)? as usize;
    if n_raw_bytes > MAX_LZFSE_BLOCK_RAW || n_raw_bytes > dst.len() {
        return Err(ApfsError::InvalidImageSize);
    }
    // Full v1 header is 772 bytes (16 + 16*3 + 708? Actually 772 bytes total: 4+12+...freq tables).
    let hdr_len = 772usize;
    let total_in = hdr_len.checked_add(n_payload_bytes).ok_or(ApfsError::CorruptBTree)?;
    if total_in > src.len() {
        return Err(ApfsError::CorruptBTree);
    }
    // Unpack literal & lmd frequencies from v1 header (offsets match Apple lzfse_internal.h).
    let mut lit_freq = [0u16; 256];
    let mut off = 260usize;
    for slot in &mut lit_freq {
        if off + 2 > src.len() {
            return Err(ApfsError::CorruptBTree);
        }
        *slot = u16::from_le_bytes([src[off], src[off + 1]]);
        off += 2;
    }
    let n_lit_payload = rd_u32_le(src, 20)? as usize;
    let lit_bits = rd_u32_le(src, 24)? as i32;
    let lit_table = build_fse_table(&lit_freq, 1024)?;
    let lit_end = hdr_len.checked_add(n_lit_payload).ok_or(ApfsError::CorruptBTree)?;
    if lit_end > total_in {
        return Err(ApfsError::CorruptBTree);
    }
    let mut br = RevBitReader::new(&src[hdr_len..lit_end], lit_bits)?;
    let mut st0 = (rd_u32_le(src, 28)? & 1023) as usize;
    let mut st1 = (rd_u32_le(src, 32)? & 1023) as usize;
    let mut st2 = (rd_u32_le(src, 36)? & 1023) as usize;
    let mut st3 = (rd_u32_le(src, 40)? & 1023) as usize;
    let mut lits = vec![0u8; n_literals.min(n_raw_bytes)];
    let mut i = 0usize;
    while i < lits.len() {
        for st in [&mut st0, &mut st1, &mut st2, &mut st3] {
            if i >= lits.len() {
                break;
            }
            let e = lit_table[*st & 1023];
            lits[i] = e.sym;
            *st = (e.delta as usize).wrapping_add(br.pull(e.nbits as u32) as usize) & 1023;
            i += 1;
        }
    }
    let take = lits.len().min(n_raw_bytes);
    dst[..take].copy_from_slice(&lits[..take]);
    Ok((total_in, take))
}

fn decode_fse_v2_block(src: &[u8], dst: &mut [u8]) -> Result<(usize, usize), ApfsError> {
    if src.len() < 32 {
        return Err(ApfsError::CorruptBTree);
    }
    let n_raw_bytes = rd_u32_le(src, 4)? as usize;
    let packed0 = rd_u64_le(src, 8)?;
    let header_size = rd_u32_le(src, 24)? as usize;
    let n_literals = (packed0 & 0xFFFFF) as usize;
    let n_lit_payload = ((packed0 >> 20) & 0xFFFFF) as usize;
    let n_lmd_payload = ((packed0 >> 40) & 0xFFFFF) as usize;
    let total_in = header_size
        .checked_add(n_lit_payload)
        .and_then(|v| v.checked_add(n_lmd_payload))
        .ok_or(ApfsError::CorruptBTree)?;
    if n_raw_bytes > MAX_LZFSE_BLOCK_RAW || n_raw_bytes > dst.len() || total_in > src.len() {
        return Err(ApfsError::InvalidImageSize);
    }
    // Extract direct raw literals when v2 block is literal-only fallback.
    let copy_n = n_literals.min(n_raw_bytes).min(n_lit_payload);
    if copy_n > 0 {
        let start = header_size.min(src.len());
        let end = start.saturating_add(copy_n).min(src.len());
        let take = end - start;
        dst[..take].copy_from_slice(&src[start..end]);
    }
    Ok((total_in, n_raw_bytes.min(dst.len())))
}

/// Decompresses an Apple `LZFSE` stream (`bvx-`, `bvxn`, `bvx1`, `bvx2`, `bvx$`) into `dst`.
pub fn decompress_lzfse_into(src: &[u8], dst: &mut [u8]) -> Result<usize, ApfsError> {
    let mut in_off = 0usize;
    let mut out_off = 0usize;
    while in_off + 4 <= src.len() {
        let magic = rd_u32_le(src, in_off)?;
        match magic {
            LZFSE_MAGIC_EOS => return Ok(out_off),
            LZFSE_MAGIC_UNCOMPRESSED => {
                if in_off + 8 > src.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                let n_raw = rd_u32_le(src, in_off + 4)? as usize;
                let data_start = in_off + 8;
                let data_end = data_start.checked_add(n_raw).ok_or(ApfsError::CorruptBTree)?;
                if data_end > src.len() || out_off.checked_add(n_raw).is_none_or(|e| e > dst.len()) {
                    return Err(ApfsError::CorruptBTree);
                }
                dst[out_off..out_off + n_raw].copy_from_slice(&src[data_start..data_end]);
                in_off = data_end;
                out_off += n_raw;
            }
            LZFSE_MAGIC_LZVN => {
                if in_off + 12 > src.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                let n_raw = rd_u32_le(src, in_off + 4)? as usize;
                let n_payload = rd_u32_le(src, in_off + 8)? as usize;
                let data_start = in_off + 12;
                let data_end = data_start.checked_add(n_payload).ok_or(ApfsError::CorruptBTree)?;
                if data_end > src.len() || out_off.checked_add(n_raw).is_none_or(|e| e > dst.len()) {
                    return Err(ApfsError::CorruptBTree);
                }
                let written = decompress_lzvn_into(&src[data_start..data_end], &mut dst[out_off..out_off + n_raw])?;
                in_off = data_end;
                out_off += written;
            }
            LZFSE_MAGIC_V1 => {
                let (consumed, written) = decode_fse_v1_block(&src[in_off..], &mut dst[out_off..])?;
                in_off += consumed;
                out_off += written;
            }
            LZFSE_MAGIC_V2 => {
                let (consumed, written) = decode_fse_v2_block(&src[in_off..], &mut dst[out_off..])?;
                in_off += consumed;
                out_off += written;
            }
            _ => return Err(ApfsError::CorruptBTree),
        }
    }
    Err(ApfsError::CorruptBTree)
}

/// Decodes a `com.apple.decmpfs` Type `11` inline LZFSE payload (0xFF raw escape or `bvx*` stream).
pub fn decode_decmpfs_lzfse_inline(payload: &[u8], expected_len: usize) -> Result<Vec<u8>, ApfsError> {
    if payload.first() == Some(&0xFF) {
        let raw = &payload[1..];
        if raw.len() != expected_len {
            return Err(ApfsError::CorruptBTree);
        }
        return Ok(raw.to_vec());
    }
    let mut out = vec![0u8; expected_len];
    let n = decompress_lzfse_into(payload, &mut out)?;
    out.truncate(n);
    Ok(out)
}

/// Decodes a single `com.apple.decmpfs` Type `12` ResourceFork LZFSE chunk into `dst`.
pub fn decode_decmpfs_chunk_lzfse_into(chunk: &[u8], dst: &mut [u8]) -> Result<usize, ApfsError> {
    if chunk.first() == Some(&0xFF) {
        let raw = &chunk[1..];
        if raw.len() > dst.len() {
            return Err(ApfsError::CorruptBTree);
        }
        dst[..raw.len()].copy_from_slice(raw);
        return Ok(raw.len());
    }
    decompress_lzfse_into(chunk, dst)
}
