#![forbid(unsafe_code)]

//! Apple `LZFSE` FSE Tables, Backward Bitstream Reader, `bvx1` Header Parser,
//! and `bvx2` Variable-Bit Frequency Header Unpacker (`lzfse_internal.h` / `lzfse_fse.c`).

use alloc::vec;
use alloc::vec::Vec;

use crate::ApfsError;

pub const LZFSE_L_SYMBOLS: usize = 20;
pub const LZFSE_M_SYMBOLS: usize = 20;
pub const LZFSE_D_SYMBOLS: usize = 64;
pub const LZFSE_LITERAL_SYMBOLS: usize = 256;

pub const LZFSE_L_STATES: usize = 64;
pub const LZFSE_M_STATES: usize = 64;
pub const LZFSE_D_STATES: usize = 256;
pub const LZFSE_LITERAL_STATES: usize = 1024;

/// C struct `sizeof(lzfse_compressed_block_header_v1)` (770B payload + 2B trailing pad).
pub const LZFSE_V1_HEADER_SIZE: usize = 772;
pub const LZFSE_V2_FIXED_HEADER_SIZE: usize = 32;
pub const LZFSE_TOTAL_FREQ_SYMBOLS: usize =
    LZFSE_L_SYMBOLS + LZFSE_M_SYMBOLS + LZFSE_D_SYMBOLS + LZFSE_LITERAL_SYMBOLS;

pub const L_EXTRA_BITS: [u8; LZFSE_L_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8,
];
pub const L_BASE_VALUE: [i32; LZFSE_L_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];
pub const M_EXTRA_BITS: [u8; LZFSE_M_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11,
];
pub const M_BASE_VALUE: [i32; LZFSE_M_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];
pub const D_EXTRA_BITS: [u8; LZFSE_D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
    4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11,
    12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15,
];
pub const D_BASE_VALUE: [i32; LZFSE_D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16,
    20, 24, 28, 36, 44, 52, 60, 76, 92, 108,
    124, 156, 188, 220, 252, 316, 380, 444, 508, 636,
    764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580,
    4092, 5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476,
    24572, 28668, 32764, 40956, 49148, 57340, 65532, 81916, 98300, 114684,
    131068, 163836, 196604, 229372,
];

/// Apple `lzfse_decode_v1_freq_value` 5-bit LSB-first lookup tables for `bvx2` packed frequencies:
/// - `00` (2b) -> 0, `10` (2b) -> 1
/// - `001` (3b) -> 2, `101` (3b) -> 3
/// - `00011` (5b) -> 4, `01011` (5b) -> 5, `10011` (5b) -> 6, `11011` (5b) -> 7
/// - `xxxx0111` (8b) -> `8 + xxxx`, `xxxxxxxxxx1111` (14b) -> `24 + xxxxxxxxxx`
const FREQ_NBITS: [u8; 32] = [
    2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14,
    2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14,
];
const FREQ_VALUE: [i8; 32] = [
    0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1,
    0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1, -1,
];

#[inline]
pub(super) fn rd_u16_le(src: &[u8], off: usize) -> Result<u16, ApfsError> {
    if off.saturating_add(2) > src.len() {
        return Err(ApfsError::CorruptBTree);
    }
    Ok(u16::from_le_bytes([src[off], src[off + 1]]))
}

#[inline]
pub(super) fn rd_u32_le(src: &[u8], off: usize) -> Result<u32, ApfsError> {
    if off.saturating_add(4) > src.len() {
        return Err(ApfsError::CorruptBTree);
    }
    Ok(u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]))
}

#[inline]
pub(super) fn rd_u64_le(src: &[u8], off: usize) -> Result<u64, ApfsError> {
    if off.saturating_add(8) > src.len() {
        return Err(ApfsError::CorruptBTree);
    }
    Ok(u64::from_le_bytes([
        src[off], src[off + 1], src[off + 2], src[off + 3],
        src[off + 4], src[off + 5], src[off + 6], src[off + 7],
    ]))
}

/// Backward FSE bitstream reader matching Apple `fse_in_init` / `fse_in_pull`.
pub(super) struct RevBitReader<'a> {
    buf: &'a [u8],
    pos: usize,
    accum: u64,
    bits: u32,
}

impl<'a> RevBitReader<'a> {
    pub(super) fn new(buf: &'a [u8], init_bits: i32) -> Self {
        let mut r = Self { buf, pos: buf.len(), accum: 0, bits: 0 };
        if r.pos > 0 && init_bits < 0 {
            let valid = (8 + init_bits).clamp(0, 8) as u32;
            r.pos -= 1;
            let mask = if valid == 8 { 0xFF } else { (1u64 << valid) - 1 };
            r.accum = (r.buf[r.pos] as u64) & mask;
            r.bits = valid;
        }
        r.refill();
        r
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
    pub(super) fn pull(&mut self, n: u32) -> u32 {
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

#[derive(Clone, Copy, Default)]
pub(super) struct FseEntry {
    pub(super) sym: u8,
    pub(super) nbits: u8,
    pub(super) delta: u16,
}

#[derive(Clone, Copy, Default)]
pub(super) struct FseValueEntry {
    pub(super) total_bits: u8,
    pub(super) value_bits: u8,
    pub(super) delta: u16,
    pub(super) vbase: i32,
}

/// Exact Apple `lzfse_fse.c::fse_init_decoder_table`.
pub(super) fn build_fse_decoder_table(
    freq: &[u16],
    nstates: usize,
) -> Result<Vec<FseEntry>, ApfsError> {
    if nstates == 0 || !nstates.is_power_of_two() || nstates > 1024 {
        return Err(ApfsError::CorruptBTree);
    }
    let mut table = vec![FseEntry::default(); nstates];
    let n_clz = nstates.leading_zeros();
    let mut pos = 0usize;
    for (sym, &f_raw) in freq.iter().enumerate() {
        let f = f_raw as usize;
        if f == 0 {
            continue;
        }
        if pos.saturating_add(f) > nstates {
            return Err(ApfsError::CorruptBTree);
        }
        let k = f.leading_zeros() - n_clz;
        let j0 = if k == 0 { f } else { ((2 * nstates) >> k) - f };
        for j in 0..f {
            let (nbits, delta) = if k == 0 {
                (0u8, j as u16)
            } else if j < j0 {
                (k as u8, (((f + j) << k) - nstates) as u16)
            } else {
                ((k - 1) as u8, ((j - j0) << (k - 1)) as u16)
            };
            table[pos] = FseEntry { sym: sym as u8, nbits, delta };
            pos += 1;
        }
    }
    Ok(table)
}

/// Exact Apple `lzfse_fse.c::fse_init_value_decoder_table`.
pub(super) fn build_fse_value_decoder_table(
    freq: &[u16],
    nstates: usize,
    vbits: &[u8],
    vbase: &[i32],
) -> Result<Vec<FseValueEntry>, ApfsError> {
    if nstates == 0 || !nstates.is_power_of_two() || nstates > 256 || freq.len() != vbits.len() || freq.len() != vbase.len() {
        return Err(ApfsError::CorruptBTree);
    }
    let mut table = vec![FseValueEntry::default(); nstates];
    let n_clz = nstates.leading_zeros();
    let mut pos = 0usize;
    for (sym, &f_raw) in freq.iter().enumerate() {
        let f = f_raw as usize;
        if f == 0 {
            continue;
        }
        if pos.saturating_add(f) > nstates {
            return Err(ApfsError::CorruptBTree);
        }
        let k = f.leading_zeros() - n_clz;
        let j0 = if k == 0 { f } else { ((2 * nstates) >> k) - f };
        let vb = vbits[sym];
        let base = vbase[sym];
        for j in 0..f {
            let (nbits, delta) = if k == 0 {
                (0u8, j as u16)
            } else if j < j0 {
                (k as u8, (((f + j) << k) - nstates) as u16)
            } else {
                ((k - 1) as u8, ((j - j0) << (k - 1)) as u16)
            };
            table[pos] = FseValueEntry {
                total_bits: nbits.saturating_add(vb),
                value_bits: vb,
                delta,
                vbase: base,
            };
            pos += 1;
        }
    }
    Ok(table)
}

pub(super) struct LzfseV1Header {
    pub(super) header_size: usize,
    pub(super) n_raw_bytes: usize,
    pub(super) n_literals: usize,
    pub(super) n_matches: usize,
    pub(super) n_lit_payload: usize,
    pub(super) n_lmd_payload: usize,
    pub(super) literal_bits: i32,
    pub(super) literal_state: [u16; 4],
    pub(super) lmd_bits: i32,
    pub(super) l_state: u16,
    pub(super) m_state: u16,
    pub(super) d_state: u16,
    pub(super) l_freq: [u16; LZFSE_L_SYMBOLS],
    pub(super) m_freq: [u16; LZFSE_M_SYMBOLS],
    pub(super) d_freq: [u16; LZFSE_D_SYMBOLS],
    pub(super) lit_freq: [u16; LZFSE_LITERAL_SYMBOLS],
}

/// Parses an uncompressed `bvx1` header (`lzfse_compressed_block_header_v1`, 772 bytes).
pub(super) fn parse_v1_header(src: &[u8]) -> Result<LzfseV1Header, ApfsError> {
    if src.len() < LZFSE_V1_HEADER_SIZE {
        return Err(ApfsError::CorruptBTree);
    }
    let mut l_freq = [0u16; LZFSE_L_SYMBOLS];
    let mut m_freq = [0u16; LZFSE_M_SYMBOLS];
    let mut d_freq = [0u16; LZFSE_D_SYMBOLS];
    let mut lit_freq = [0u16; LZFSE_LITERAL_SYMBOLS];
    let mut off = 50usize;
    for slot in &mut l_freq {
        *slot = rd_u16_le(src, off)?;
        off += 2;
    }
    for slot in &mut m_freq {
        *slot = rd_u16_le(src, off)?;
        off += 2;
    }
    for slot in &mut d_freq {
        *slot = rd_u16_le(src, off)?;
        off += 2;
    }
    for slot in &mut lit_freq {
        *slot = rd_u16_le(src, off)?;
        off += 2;
    }
    Ok(LzfseV1Header {
        header_size: LZFSE_V1_HEADER_SIZE,
        n_raw_bytes: rd_u32_le(src, 4)? as usize,
        n_literals: rd_u32_le(src, 12)? as usize,
        n_matches: rd_u32_le(src, 16)? as usize,
        n_lit_payload: rd_u32_le(src, 20)? as usize,
        n_lmd_payload: rd_u32_le(src, 24)? as usize,
        literal_bits: rd_u32_le(src, 28)? as i32,
        literal_state: [
            rd_u16_le(src, 32)?,
            rd_u16_le(src, 34)?,
            rd_u16_le(src, 36)?,
            rd_u16_le(src, 38)?,
        ],
        lmd_bits: rd_u32_le(src, 40)? as i32,
        l_state: rd_u16_le(src, 44)?,
        m_state: rd_u16_le(src, 46)?,
        d_state: rd_u16_le(src, 48)?,
        l_freq,
        m_freq,
        d_freq,
        lit_freq,
    })
}

fn decode_v2_freq_value(bits: u32) -> (u16, u32) {
    let idx = (bits & 0x1F) as usize;
    let n = FREQ_NBITS[idx] as u32;
    if n == 8 {
        (8 + ((bits >> 4) & 0x0F) as u16, 8)
    } else if n == 14 {
        (24 + ((bits >> 4) & 0x3FF) as u16, 14)
    } else {
        (FREQ_VALUE[idx].max(0) as u16, n)
    }
}

/// Unpacks a compact `bvx2` packed header into an [`LzfseV1Header`].
pub(super) fn unpack_v2_header(src: &[u8]) -> Result<LzfseV1Header, ApfsError> {
    if src.len() < LZFSE_V2_FIXED_HEADER_SIZE {
        return Err(ApfsError::CorruptBTree);
    }
    let n_raw_bytes = rd_u32_le(src, 4)? as usize;
    let p0 = rd_u64_le(src, 8)?;
    let p1 = rd_u64_le(src, 16)?;
    let p2 = rd_u64_le(src, 24)?;
    let header_size = (p2 & 0xFFFF_FFFF) as usize;
    if header_size < LZFSE_V2_FIXED_HEADER_SIZE || header_size > src.len() {
        return Err(ApfsError::CorruptBTree);
    }
    let mut accum = 0u32;
    let mut nbits = 0u32;
    let mut byte_pos = LZFSE_V2_FIXED_HEADER_SIZE;
    let mut freqs = [0u16; LZFSE_TOTAL_FREQ_SYMBOLS];
    for slot in &mut freqs {
        while nbits < 14 && byte_pos < header_size {
            accum |= (src[byte_pos] as u32) << nbits;
            nbits += 8;
            byte_pos += 1;
        }
        let (val, used) = decode_v2_freq_value(accum);
        if used > nbits {
            break;
        }
        *slot = val;
        accum >>= used;
        nbits -= used;
    }
    let mut l_freq = [0u16; LZFSE_L_SYMBOLS];
    let mut m_freq = [0u16; LZFSE_M_SYMBOLS];
    let mut d_freq = [0u16; LZFSE_D_SYMBOLS];
    let mut lit_freq = [0u16; LZFSE_LITERAL_SYMBOLS];
    l_freq.copy_from_slice(&freqs[0..20]);
    m_freq.copy_from_slice(&freqs[20..40]);
    d_freq.copy_from_slice(&freqs[40..104]);
    lit_freq.copy_from_slice(&freqs[104..360]);
    Ok(LzfseV1Header {
        header_size,
        n_raw_bytes,
        n_literals: (p0 & 0xF_FFFF) as usize,
        n_lit_payload: ((p0 >> 20) & 0xF_FFFF) as usize,
        n_matches: ((p0 >> 40) & 0xF_FFFF) as usize,
        literal_bits: ((p0 >> 60) & 0x7) as i32 - 7,
        literal_state: [
            (p1 & 0x3FF) as u16,
            ((p1 >> 10) & 0x3FF) as u16,
            ((p1 >> 20) & 0x3FF) as u16,
            ((p1 >> 30) & 0x3FF) as u16,
        ],
        n_lmd_payload: ((p1 >> 40) & 0xF_FFFF) as usize,
        lmd_bits: ((p1 >> 60) & 0x7) as i32 - 7,
        l_state: ((p2 >> 32) & 0x3FF) as u16,
        m_state: ((p2 >> 42) & 0x3FF) as u16,
        d_state: ((p2 >> 52) & 0x3FF) as u16,
        l_freq,
        m_freq,
        d_freq,
        lit_freq,
    })
}
