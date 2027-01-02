#![forbid(unsafe_code)]

//! Pure safe `#![no_std]` + `alloc` `.xz` (`\xFD7zXZ\x00`..`YZ`) Container Parser &
//! `LZMA2` (`Filter ID = 0x21`) 11-bit Adaptive Binary Range-Coder / 12-State Decompressor.
//!
//! Reuses `crate::crc32_ieee` and `crate::pbzx_cpio_odc_payload_spec::{XZ_HEADER_MAGIC, XZ_FOOTER_MAGIC}`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use crate::crc32_ieee;
use crate::pbzx_cpio_odc_payload_spec::{XZ_FOOTER_MAGIC, XZ_HEADER_MAGIC};

pub const XZ_STREAM_HEADER_LEN: usize = 12;
pub const XZ_STREAM_FOOTER_LEN: usize = 12;
pub const XZ_FILTER_LZMA2: u64 = 0x21;

pub const LZMA_PROB_INIT: u16 = 1024;
pub const LZMA_PROB_MAX: u16 = 2048;
const TOP_VALUE: u32 = 1 << 24;
const NUM_STATES: usize = 12;
const NUM_POS_STATES_MAX: usize = 16;
const NUM_LEN_TO_POS_STATES: usize = 4;
const NUM_POS_SLOT_BITS: usize = 6;
const END_POS_MODEL_INDEX: usize = 14;
const NUM_ALIGN_BITS: usize = 4;
const MATCH_MIN_LEN: usize = 2;
const MAX_DICT_CAP: usize = 64 * 1024 * 1024; // Safety cap for embedded/kernel decoding

/// ECMA-182 CRC-64 check polynomial (reflected: `0xC96C_5795_D787_0F42`) used by `.xz` streams.
pub fn crc64_xz(bytes: &[u8]) -> u64 {
    let mut crc: u64 = 0xFFFF_FFFF_FFFF_FFFF;
    for &b in bytes {
        crc ^= b as u64;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xC96C_5795_D787_0F42;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XzCheckType {
    None,
    Crc32,
    Crc64,
    Sha256,
}

impl XzCheckType {
    pub const fn check_size(self) -> usize {
        match self {
            Self::None => 0,
            Self::Crc32 => 4,
            Self::Crc64 => 8,
            Self::Sha256 => 32,
        }
    }

    pub fn from_flags(flags: [u8; 2]) -> Result<Self, XzError> {
        if flags[0] != 0x00 || (flags[1] & 0xF0) != 0x00 {
            return Err(XzError::InvalidStreamFlags);
        }
        match flags[1] & 0x0F {
            0x00 => Ok(Self::None),
            0x01 => Ok(Self::Crc32),
            0x04 => Ok(Self::Crc64),
            0x0A => Ok(Self::Sha256),
            _ => Err(XzError::UnsupportedCheck),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XzError {
    Truncated,
    InvalidMagic,
    InvalidStreamFlags,
    HeaderCrcMismatch,
    UnsupportedCheck,
    InvalidBlockHeader,
    UnsupportedFilter,
    InvalidDictSize,
    InvalidPadding,
    CheckMismatch,
    InvalidIndex,
    InvalidFooter,
    InvalidVli,
    InvalidLzma2Control,
    InvalidLzmaProps,
    RangeInitNonZero,
    CorruptStream,
    SizeMismatch,
    OutputLimitExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XzStreamHeader {
    pub flags: [u8; 2],
    pub check: XzCheckType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XzBlockHeader {
    pub header_len: usize,
    pub compressed_size: Option<u64>,
    pub uncompressed_size: Option<u64>,
    pub dict_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XzIndexRecord {
    pub unpadded_size: u64,
    pub uncompressed_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XzDecodedStream {
    pub header: XzStreamHeader,
    pub blocks: Vec<XzBlockHeader>,
    pub index_records: Vec<XzIndexRecord>,
    pub data: Vec<u8>,
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, XzError> {
    let s = buf.get(off..off + 4).ok_or(XzError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, XzError> {
    let s = buf.get(off..off + 8).ok_or(XzError::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Decodes an `.xz` Variable-Length Integer (little-endian 7-bit groups, up to 9 bytes).
pub fn decode_xz_vli(buf: &[u8], pos: &mut usize) -> Result<u64, XzError> {
    let mut val = 0u64;
    for i in 0..9 {
        let b = *buf.get(*pos).ok_or(XzError::Truncated)?;
        *pos += 1;
        val |= ((b & 0x7F) as u64) << (i * 7);
        if (b & 0x80) == 0 {
            if i > 0 && b == 0 {
                return Err(XzError::InvalidVli);
            }
            return Ok(val);
        }
    }
    Err(XzError::InvalidVli)
}

/// Decodes the 1-byte `LZMA2` filter property into a dictionary size in bytes.
pub fn decode_lzma2_dict_size(prop: u8) -> Result<u32, XzError> {
    if (prop & 0xC0) != 0 {
        return Err(XzError::InvalidDictSize);
    }
    let bits = prop & 0x3F;
    if bits > 40 {
        return Err(XzError::InvalidDictSize);
    }
    if bits == 40 {
        Ok(u32::MAX)
    } else {
        let base = 2u32 | ((bits & 1) as u32);
        Ok(base << ((bits / 2) + 11))
    }
}

/// Parses and CRC32-verifies the 12-byte `.xz` Stream Header.
pub fn parse_xz_stream_header(buf: &[u8]) -> Result<XzStreamHeader, XzError> {
    if buf.len() < XZ_STREAM_HEADER_LEN {
        return Err(XzError::Truncated);
    }
    if &buf[0..6] != XZ_HEADER_MAGIC {
        return Err(XzError::InvalidMagic);
    }
    let flags = [buf[6], buf[7]];
    let check = XzCheckType::from_flags(flags)?;
    let stored_crc = read_u32_le(buf, 8)?;
    let calc_crc = crc32_ieee(&buf[6..8]);
    if stored_crc != calc_crc {
        return Err(XzError::HeaderCrcMismatch);
    }
    Ok(XzStreamHeader { flags, check })
}

/// Parses and CRC32-verifies an `.xz` Block Header starting at `buf[0]`.
pub fn parse_xz_block_header(buf: &[u8]) -> Result<XzBlockHeader, XzError> {
    let size_byte = *buf.first().ok_or(XzError::Truncated)?;
    if size_byte == 0x00 {
        return Err(XzError::InvalidBlockHeader);
    }
    let header_len = (size_byte as usize + 1) * 4;
    if buf.len() < header_len {
        return Err(XzError::Truncated);
    }
    let hdr = &buf[..header_len];
    let body_end = header_len - 4;
    let stored_crc = read_u32_le(hdr, body_end)?;
    if stored_crc != crc32_ieee(&hdr[..body_end]) {
        return Err(XzError::HeaderCrcMismatch);
    }

    let flags = hdr[1];
    if (flags & 0x3C) != 0 {
        return Err(XzError::InvalidBlockHeader);
    }
    let num_filters = ((flags & 0x03) as usize) + 1;
    let has_comp = (flags & 0x40) != 0;
    let has_uncomp = (flags & 0x80) != 0;

    let mut pos = 2usize;
    let compressed_size = if has_comp {
        Some(decode_xz_vli(hdr, &mut pos)?)
    } else {
        None
    };
    let uncompressed_size = if has_uncomp {
        Some(decode_xz_vli(hdr, &mut pos)?)
    } else {
        None
    };

    if num_filters != 1 {
        return Err(XzError::UnsupportedFilter);
    }
    let filter_id = decode_xz_vli(hdr, &mut pos)?;
    let props_len = decode_xz_vli(hdr, &mut pos)?;
    if filter_id != XZ_FILTER_LZMA2 || props_len != 1 {
        return Err(XzError::UnsupportedFilter);
    }
    let dict_prop = *hdr.get(pos).ok_or(XzError::InvalidBlockHeader)?;
    pos += 1;
    let dict_size = decode_lzma2_dict_size(dict_prop)?;

    if pos > body_end {
        return Err(XzError::InvalidBlockHeader);
    }
    if hdr[pos..body_end].iter().any(|&b| b != 0) {
        return Err(XzError::InvalidPadding);
    }

    Ok(XzBlockHeader {
        header_len,
        compressed_size,
        uncompressed_size,
        dict_size,
    })
}

/// Parses and CRC32-verifies the 12-byte `.xz` Stream Footer.
pub fn parse_xz_stream_footer(buf: &[u8]) -> Result<(usize, [u8; 2]), XzError> {
    if buf.len() < XZ_STREAM_FOOTER_LEN {
        return Err(XzError::Truncated);
    }
    if &buf[10..12] != XZ_FOOTER_MAGIC {
        return Err(XzError::InvalidFooter);
    }
    let stored_crc = read_u32_le(buf, 0)?;
    if stored_crc != crc32_ieee(&buf[4..10]) {
        return Err(XzError::HeaderCrcMismatch);
    }
    let backward_raw = read_u32_le(buf, 4)? as usize;
    let backward_size = backward_raw
        .checked_add(1)
        .and_then(|v| v.checked_mul(4))
        .ok_or(XzError::InvalidFooter)?;
    Ok((backward_size, [buf[8], buf[9]]))
}

/// 11-bit adaptive binary Range Decoder.
struct RangeDecoder<'a> {
    src: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(src: &'a [u8]) -> Result<Self, XzError> {
        if src.len() < 5 {
            return Err(XzError::Truncated);
        }
        if src[0] != 0x00 {
            return Err(XzError::RangeInitNonZero);
        }
        let code = u32::from_be_bytes([src[1], src[2], src[3], src[4]]);
        Ok(Self {
            src,
            pos: 5,
            range: 0xFFFF_FFFF,
            code,
        })
    }

    #[inline]
    fn normalize(&mut self) -> Result<(), XzError> {
        while self.range < TOP_VALUE {
            let b = if self.pos < self.src.len() {
                let v = self.src[self.pos];
                self.pos += 1;
                v
            } else {
                return Err(XzError::Truncated);
            };
            self.range <<= 8;
            self.code = (self.code << 8) | (b as u32);
        }
        Ok(())
    }

    #[inline]
    fn decode_bit(&mut self, prob: &mut u16) -> Result<u8, XzError> {
        let bound = (self.range >> 11) * (*prob as u32);
        let bit = if self.code < bound {
            self.range = bound;
            *prob += (LZMA_PROB_MAX - *prob) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob -= *prob >> 5;
            1
        };
        self.normalize()?;
        Ok(bit)
    }

    fn decode_direct_bits(&mut self, num_bits: usize) -> Result<u32, XzError> {
        let mut res = 0u32;
        for _ in 0..num_bits {
            self.range >>= 1;
            if self.code >= self.range {
                self.code -= self.range;
                res = (res << 1) | 1;
            } else {
                res <<= 1;
            }
            self.normalize()?;
        }
        Ok(res)
    }

    fn decode_bit_tree(&mut self, probs: &mut [u16], num_bits: usize) -> Result<usize, XzError> {
        let mut m = 1usize;
        for _ in 0..num_bits {
            m = (m << 1) | (self.decode_bit(&mut probs[m])? as usize);
        }
        Ok(m - (1 << num_bits))
    }

    fn decode_reverse_bit_tree(&mut self, probs: &mut [u16], num_bits: usize) -> Result<usize, XzError> {
        let mut m = 1usize;
        let mut sym = 0usize;
        for i in 0..num_bits {
            let bit = self.decode_bit(&mut probs[m])? as usize;
            m = (m << 1) | bit;
            sym |= bit << i;
        }
        Ok(sym)
    }
}

struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; NUM_POS_STATES_MAX],
    mid: [[u16; 8]; NUM_POS_STATES_MAX],
    high: [u16; 256],
}

impl LenDecoder {
    fn new() -> Self {
        Self {
            choice: LZMA_PROB_INIT,
            choice2: LZMA_PROB_INIT,
            low: [[LZMA_PROB_INIT; 8]; NUM_POS_STATES_MAX],
            mid: [[LZMA_PROB_INIT; 8]; NUM_POS_STATES_MAX],
            high: [LZMA_PROB_INIT; 256],
        }
    }

    fn reset(&mut self) {
        self.choice = LZMA_PROB_INIT;
        self.choice2 = LZMA_PROB_INIT;
        self.low = [[LZMA_PROB_INIT; 8]; NUM_POS_STATES_MAX];
        self.mid = [[LZMA_PROB_INIT; 8]; NUM_POS_STATES_MAX];
        self.high = [LZMA_PROB_INIT; 256];
    }

    fn decode(&mut self, rc: &mut RangeDecoder<'_>, pos_state: usize) -> Result<usize, XzError> {
        if rc.decode_bit(&mut self.choice)? == 0 {
            return rc.decode_bit_tree(&mut self.low[pos_state], 3);
        }
        if rc.decode_bit(&mut self.choice2)? == 0 {
            return Ok(8 + rc.decode_bit_tree(&mut self.mid[pos_state], 3)?);
        }
        Ok(16 + rc.decode_bit_tree(&mut self.high, 8)?)
    }
}

struct LzmaDecoderState {
    lc: usize,
    lp: usize,
    pb: usize,
    state: usize,
    rep: [usize; 4],
    is_match: [u16; NUM_STATES * NUM_POS_STATES_MAX],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep0_long: [u16; NUM_STATES * NUM_POS_STATES_MAX],
    pos_slot: [[u16; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
    pos_decoders: [u16; 115],
    align_decoder: [u16; 1 << NUM_ALIGN_BITS],
    match_len: LenDecoder,
    rep_len: LenDecoder,
    lit_probs: Vec<[u16; 0x300]>,
}

impl LzmaDecoderState {
    fn new() -> Self {
        Self {
            lc: 3,
            lp: 0,
            pb: 2,
            state: 0,
            rep: [0; 4],
            is_match: [LZMA_PROB_INIT; NUM_STATES * NUM_POS_STATES_MAX],
            is_rep: [LZMA_PROB_INIT; NUM_STATES],
            is_rep_g0: [LZMA_PROB_INIT; NUM_STATES],
            is_rep_g1: [LZMA_PROB_INIT; NUM_STATES],
            is_rep_g2: [LZMA_PROB_INIT; NUM_STATES],
            is_rep0_long: [LZMA_PROB_INIT; NUM_STATES * NUM_POS_STATES_MAX],
            pos_slot: [[LZMA_PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
            pos_decoders: [LZMA_PROB_INIT; 115],
            align_decoder: [LZMA_PROB_INIT; 1 << NUM_ALIGN_BITS],
            match_len: LenDecoder::new(),
            rep_len: LenDecoder::new(),
            lit_probs: vec![[LZMA_PROB_INIT; 0x300]; 1 << 3],
        }
    }

    fn set_props(&mut self, prop_byte: u8) -> Result<(), XzError> {
        if prop_byte >= 225 {
            return Err(XzError::InvalidLzmaProps);
        }
        let lc = (prop_byte % 9) as usize;
        let rem = prop_byte / 9;
        let lp = (rem % 5) as usize;
        let pb = (rem / 5) as usize;
        if pb > 4 || lc + lp > 4 {
            return Err(XzError::InvalidLzmaProps);
        }
        self.lc = lc;
        self.lp = lp;
        self.pb = pb;
        self.lit_probs = vec![[LZMA_PROB_INIT; 0x300]; 1 << (lc + lp)];
        Ok(())
    }

    fn reset_state(&mut self) {
        self.state = 0;
        self.rep = [0; 4];
        self.is_match = [LZMA_PROB_INIT; NUM_STATES * NUM_POS_STATES_MAX];
        self.is_rep = [LZMA_PROB_INIT; NUM_STATES];
        self.is_rep_g0 = [LZMA_PROB_INIT; NUM_STATES];
        self.is_rep_g1 = [LZMA_PROB_INIT; NUM_STATES];
        self.is_rep_g2 = [LZMA_PROB_INIT; NUM_STATES];
        self.is_rep0_long = [LZMA_PROB_INIT; NUM_STATES * NUM_POS_STATES_MAX];
        self.pos_slot = [[LZMA_PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES];
        self.pos_decoders = [LZMA_PROB_INIT; 115];
        self.align_decoder = [LZMA_PROB_INIT; 1 << NUM_ALIGN_BITS];
        self.match_len.reset();
        self.rep_len.reset();
        for tbl in &mut self.lit_probs {
            *tbl = [LZMA_PROB_INIT; 0x300];
        }
    }

    fn decode_literal(&mut self, rc: &mut RangeDecoder<'_>, out: &[u8]) -> Result<u8, XzError> {
        let lp_mask = (1usize << self.lp) - 1;
        let prev = out.last().copied().unwrap_or(0) as usize;
        let lit_idx = ((out.len() & lp_mask) << self.lc) + (prev >> (8 - self.lc));
        let probs = &mut self.lit_probs[lit_idx];
        let mut sym = 1usize;

        if self.state >= 7 {
            let match_off = self.rep[0].checked_add(1).ok_or(XzError::CorruptStream)?;
            let mut match_byte = *out
                .len()
                .checked_sub(match_off)
                .and_then(|idx| out.get(idx))
                .unwrap_or(&0) as usize;
            while sym < 0x100 {
                let match_bit = (match_byte >> 7) & 1;
                match_byte <<= 1;
                let bit = rc.decode_bit(&mut probs[((1 + match_bit) << 8) + sym])? as usize;
                sym = (sym << 1) | bit;
                if match_bit != bit {
                    break;
                }
            }
        }
        while sym < 0x100 {
            sym = (sym << 1) | (rc.decode_bit(&mut probs[sym])? as usize);
        }
        Ok(sym as u8)
    }

    fn decode_distance(&mut self, rc: &mut RangeDecoder<'_>, len: usize) -> Result<usize, XzError> {
        let len_state = (len - MATCH_MIN_LEN).min(NUM_LEN_TO_POS_STATES - 1);
        let pos_slot = rc.decode_bit_tree(&mut self.pos_slot[len_state], NUM_POS_SLOT_BITS)?;
        if pos_slot < 4 {
            return Ok(pos_slot);
        }
        let num_direct = (pos_slot >> 1) - 1;
        let mut dist = (2 | (pos_slot & 1)) << num_direct;
        if pos_slot < END_POS_MODEL_INDEX {
            let base = dist - pos_slot;
            dist += rc.decode_reverse_bit_tree(&mut self.pos_decoders[base..], num_direct)?;
        } else {
            dist += (rc.decode_direct_bits(num_direct - NUM_ALIGN_BITS)? as usize) << NUM_ALIGN_BITS;
            dist += rc.decode_reverse_bit_tree(&mut self.align_decoder, NUM_ALIGN_BITS)?;
        }
        Ok(dist)
    }

    fn decode_chunk(
        &mut self,
        comp: &[u8],
        uncomp_size: usize,
        out: &mut Vec<u8>,
        dict_limit: usize,
    ) -> Result<(), XzError> {
        let mut rc = RangeDecoder::new(comp)?;
        let pb_mask = (1usize << self.pb) - 1;
        let start_len = out.len();
        let target_len = start_len.checked_add(uncomp_size).ok_or(XzError::OutputLimitExceeded)?;

        while out.len() < target_len {
            let pos_state = out.len() & pb_mask;
            let state_pos_idx = (self.state << 4) + pos_state;

            if rc.decode_bit(&mut self.is_match[state_pos_idx])? == 0 {
                let b = self.decode_literal(&mut rc, out)?;
                out.push(b);
                self.state = if self.state < 4 {
                    0
                } else if self.state < 10 {
                    self.state - 3
                } else {
                    self.state - 6
                };
            } else {
                let len = if rc.decode_bit(&mut self.is_rep[self.state])? != 0 {
                    if rc.decode_bit(&mut self.is_rep_g0[self.state])? == 0 {
                        if rc.decode_bit(&mut self.is_rep0_long[state_pos_idx])? == 0 {
                            self.state = if self.state < 7 { 9 } else { 11 };
                            let dist = self.rep[0];
                            if dist >= out.len() || dist >= dict_limit {
                                return Err(XzError::CorruptStream);
                            }
                            let b = out[out.len() - 1 - dist];
                            out.push(b);
                            continue;
                        }
                    } else {
                        let dist = if rc.decode_bit(&mut self.is_rep_g1[self.state])? == 0 {
                            self.rep[1]
                        } else if rc.decode_bit(&mut self.is_rep_g2[self.state])? == 0 {
                            let d = self.rep[2];
                            self.rep[2] = self.rep[1];
                            d
                        } else {
                            let d = self.rep[3];
                            self.rep[3] = self.rep[2];
                            self.rep[2] = self.rep[1];
                            d
                        };
                        self.rep[1] = self.rep[0];
                        self.rep[0] = dist;
                    }
                    self.state = if self.state < 7 { 8 } else { 11 };
                    MATCH_MIN_LEN + self.rep_len.decode(&mut rc, pos_state)?
                } else {
                    self.rep[3] = self.rep[2];
                    self.rep[2] = self.rep[1];
                    self.rep[1] = self.rep[0];
                    let match_len = MATCH_MIN_LEN + self.match_len.decode(&mut rc, pos_state)?;
                    self.state = if self.state < 7 { 7 } else { 10 };
                    self.rep[0] = self.decode_distance(&mut rc, match_len)?;
                    match_len
                };

                let dist = self.rep[0];
                if dist >= out.len() || dist >= dict_limit {
                    return Err(XzError::CorruptStream);
                }
                if out.len() + len > target_len {
                    return Err(XzError::SizeMismatch);
                }
                for _ in 0..len {
                    let b = out[out.len() - 1 - dist];
                    out.push(b);
                }
            }
        }
        Ok(())
    }
}

/// Decodes a raw `LZMA2` chunk stream starting at `buf[0]`, returning `(output, bytes_consumed)`.
pub fn decode_lzma2_stream(buf: &[u8], dict_size: u32) -> Result<(Vec<u8>, usize), XzError> {
    let dict_limit = (dict_size as usize).min(MAX_DICT_CAP).max(4096);
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut decoder = LzmaDecoderState::new();
    let mut has_props = false;

    loop {
        let ctrl = *buf.get(pos).ok_or(XzError::Truncated)?;
        pos += 1;
        if ctrl == 0x00 {
            return Ok((out, pos));
        }
        if ctrl == 0x01 || ctrl == 0x02 {
            let s = buf.get(pos..pos + 2).ok_or(XzError::Truncated)?;
            pos += 2;
            let len = (u16::from_be_bytes([s[0], s[1]]) as usize) + 1;
            let raw = buf.get(pos..pos + len).ok_or(XzError::Truncated)?;
            pos += len;
            out.extend_from_slice(raw);
            if ctrl == 0x01 {
                decoder.reset_state();
            }
            continue;
        }
        if ctrl < 0x80 {
            return Err(XzError::InvalidLzma2Control);
        }

        let reset_mode = (ctrl >> 5) & 0x03;
        let hdr = buf.get(pos..pos + 4).ok_or(XzError::Truncated)?;
        pos += 4;
        let uncomp_size = (((ctrl & 0x1F) as usize) << 16)
            + (u16::from_be_bytes([hdr[0], hdr[1]]) as usize)
            + 1;
        let comp_size = (u16::from_be_bytes([hdr[2], hdr[3]]) as usize) + 1;

        if reset_mode >= 2 {
            let prop = *buf.get(pos).ok_or(XzError::Truncated)?;
            pos += 1;
            decoder.set_props(prop)?;
            has_props = true;
        } else if !has_props {
            return Err(XzError::InvalidLzmaProps);
        }
        if reset_mode >= 1 {
            decoder.reset_state();
        }
        let comp = buf.get(pos..pos + comp_size).ok_or(XzError::Truncated)?;
        pos += comp_size;
        decoder.decode_chunk(comp, uncomp_size, &mut out, dict_limit)?;
    }
}

/// Decodes a complete `.xz` stream (Header, Blocks, Check verification, Index, Footer).
pub fn decode_xz_stream(buf: &[u8]) -> Result<XzDecodedStream, XzError> {
    if buf.len() < XZ_STREAM_HEADER_LEN + XZ_STREAM_FOOTER_LEN {
        return Err(XzError::Truncated);
    }
    let header = parse_xz_stream_header(buf)?;
    let check_size = header.check.check_size();

    let mut pos = XZ_STREAM_HEADER_LEN;
    let mut blocks = Vec::new();
    let mut expected_records = Vec::new();
    let mut full_out = Vec::new();

    while *buf.get(pos).ok_or(XzError::Truncated)? != 0x00 {
        let bh = parse_xz_block_header(&buf[pos..])?;
        pos += bh.header_len;

        let (block_data, comp_consumed) = decode_lzma2_stream(&buf[pos..], bh.dict_size)?;
        pos += comp_consumed;

        if let Some(exp_c) = bh.compressed_size {
            if comp_consumed as u64 != exp_c {
                return Err(XzError::SizeMismatch);
            }
        }
        if let Some(exp_u) = bh.uncompressed_size {
            if block_data.len() as u64 != exp_u {
                return Err(XzError::SizeMismatch);
            }
        }

        let pad = (4 - (comp_consumed % 4)) % 4;
        for _ in 0..pad {
            if *buf.get(pos).ok_or(XzError::Truncated)? != 0x00 {
                return Err(XzError::InvalidPadding);
            }
            pos += 1;
        }

        let check_bytes = buf.get(pos..pos + check_size).ok_or(XzError::Truncated)?;
        pos += check_size;
        match header.check {
            XzCheckType::None => {}
            XzCheckType::Crc32 => {
                let stored = read_u32_le(check_bytes, 0)?;
                if stored != crc32_ieee(&block_data) {
                    return Err(XzError::CheckMismatch);
                }
            }
            XzCheckType::Crc64 => {
                let stored = read_u64_le(check_bytes, 0)?;
                if stored != crc64_xz(&block_data) {
                    return Err(XzError::CheckMismatch);
                }
            }
            XzCheckType::Sha256 => return Err(XzError::UnsupportedCheck),
        }

        let unpadded = (bh.header_len + comp_consumed + check_size) as u64;
        expected_records.push(XzIndexRecord {
            unpadded_size: unpadded,
            uncompressed_size: block_data.len() as u64,
        });
        blocks.push(bh);
        full_out.extend_from_slice(&block_data);
    }

    let index_start = pos;
    pos += 1; // skip 0x00 index indicator
    let num_records = decode_xz_vli(buf, &mut pos)? as usize;
    if num_records != expected_records.len() {
        return Err(XzError::InvalidIndex);
    }
    let mut index_records = Vec::with_capacity(num_records);
    for exp in &expected_records {
        let unpadded = decode_xz_vli(buf, &mut pos)?;
        let uncomp = decode_xz_vli(buf, &mut pos)?;
        if unpadded != exp.unpadded_size || uncomp != exp.uncompressed_size {
            return Err(XzError::InvalidIndex);
        }
        index_records.push(XzIndexRecord {
            unpadded_size: unpadded,
            uncompressed_size: uncomp,
        });
    }
    while ((pos - index_start) % 4) != 0 {
        if *buf.get(pos).ok_or(XzError::Truncated)? != 0x00 {
            return Err(XzError::InvalidPadding);
        }
        pos += 1;
    }
    let index_crc_stored = read_u32_le(buf, pos)?;
    if index_crc_stored != crc32_ieee(&buf[index_start..pos]) {
        return Err(XzError::InvalidIndex);
    }
    pos += 4;
    let index_size = pos - index_start;

    let (backward_size, footer_flags) = parse_xz_stream_footer(&buf[pos..])?;
    if backward_size != index_size || footer_flags != header.flags {
        return Err(XzError::InvalidFooter);
    }

    Ok(XzDecodedStream {
        header,
        blocks,
        index_records,
        data: full_out,
    })
}
