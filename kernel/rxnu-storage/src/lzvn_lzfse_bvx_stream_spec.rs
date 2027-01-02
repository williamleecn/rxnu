#![forbid(unsafe_code)]

//! Pure Safe Apple `LZVN` (`bvxn`) lossless codec and `bvx` multi-block stream
//! inspector/encoder/decoder (`bvx-`, `bvxn`, `bvx1`, `bvx2`, `bvx$`).

extern crate alloc;

use alloc::vec::Vec;

pub const BVX_MAGIC_RAW: u32 = 0x2D78_7662; // "bvx-" LE
pub const BVX_MAGIC_LZVN: u32 = 0x6E78_7662; // "bvxn" LE
pub const BVX_MAGIC_LZFSE_V1: u32 = 0x3178_7662; // "bvx1" LE
pub const BVX_MAGIC_LZFSE_V2: u32 = 0x3278_7662; // "bvx2" LE
pub const BVX_MAGIC_EOS: u32 = 0x2478_7662; // "bvx$" LE

pub const LZVN_OP_EOS: u8 = 0x06;
pub const LZVN_OP_NOP_0E: u8 = 0x0E;
pub const LZVN_OP_NOP_16: u8 = 0x16;
pub const LZVN_OP_NOP_1E: u8 = 0x1E;
pub const LZVN_OP_NOP_26: u8 = 0x26;
pub const LZVN_OP_LIT_LRG: u8 = 0xE0;
pub const LZVN_OP_MAT_LRG_PREV: u8 = 0xF0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BvxError {
    TruncatedInput,
    InvalidMagic(u32),
    MissingEndOfStream,
    InvalidOpcode(u8),
    InvalidDistance,
    OutputLimitExceeded,
    SizeMismatch { expected: usize, actual: usize },
    ExternalLzfseDecoderRequired(u32),
    Overflow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BvxBlockInfo<'a> {
    Raw {
        n_raw_bytes: u32,
        payload: &'a [u8],
    },
    Lzvn {
        n_raw_bytes: u32,
        n_payload_bytes: u32,
        payload: &'a [u8],
    },
    LzfseV1 {
        n_raw_bytes: u32,
        n_payload_bytes: u32,
        payload: &'a [u8],
    },
    LzfseV2 {
        n_raw_bytes: u32,
        n_payload_bytes: u32,
        payload: &'a [u8],
    },
}

fn read_le_u32(b: &[u8], off: usize) -> Result<u32, BvxError> {
    if b.len().saturating_sub(off) < 4 {
        return Err(BvxError::TruncatedInput);
    }
    Ok(u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]))
}

fn copy_match_bytes(out: &mut Vec<u8>, distance: usize, match_len: usize, max_output: usize) -> Result<(), BvxError> {
    if distance == 0 || distance > out.len() {
        return Err(BvxError::InvalidDistance);
    }
    if out.len().saturating_add(match_len) > max_output {
        return Err(BvxError::OutputLimitExceeded);
    }
    for _ in 0..match_len {
        let b = out[out.len() - distance];
        out.push(b);
    }
    Ok(())
}

/// Pure Safe Apple `LZVN` byte-opcode decoder.
/// Supports `EOS (0x06)`, `NOP (0x0E/0x16/0x1E/0x26)`, small/large literals,
/// `prev_d` small/large matches, and `sml_d`/`med_d`/`lrg_d` matches with overlapping RLE.
pub fn decode_lzvn(input: &[u8], max_output: usize) -> Result<Vec<u8>, BvxError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut prev_d = 0usize;

    while pos < input.len() {
        let op = input[pos];
        pos += 1;

        match op {
            LZVN_OP_EOS => return Ok(out),
            LZVN_OP_NOP_0E | LZVN_OP_NOP_16 | LZVN_OP_NOP_1E | LZVN_OP_NOP_26 => continue,
            LZVN_OP_LIT_LRG => {
                if pos >= input.len() {
                    return Err(BvxError::TruncatedInput);
                }
                let lit = (input[pos] as usize) + 16;
                pos += 1;
                if input.len() - pos < lit {
                    return Err(BvxError::TruncatedInput);
                }
                if out.len().saturating_add(lit) > max_output {
                    return Err(BvxError::OutputLimitExceeded);
                }
                out.extend_from_slice(&input[pos..pos + lit]);
                pos += lit;
            }
            0xE1..=0xEF => {
                let lit = (op & 0x0F) as usize;
                if input.len() - pos < lit {
                    return Err(BvxError::TruncatedInput);
                }
                if out.len().saturating_add(lit) > max_output {
                    return Err(BvxError::OutputLimitExceeded);
                }
                out.extend_from_slice(&input[pos..pos + lit]);
                pos += lit;
            }
            LZVN_OP_MAT_LRG_PREV => {
                if pos >= input.len() {
                    return Err(BvxError::TruncatedInput);
                }
                let mat = (input[pos] as usize) + 16;
                pos += 1;
                copy_match_bytes(&mut out, prev_d, mat, max_output)?;
            }
            0xF1..=0xFF => {
                let mat = (op & 0x0F) as usize;
                copy_match_bytes(&mut out, prev_d, mat, max_output)?;
            }
            0xA0..=0xBF => {
                // med_d: 3-byte opcode (op, b1, b2)
                if input.len() - pos < 2 {
                    return Err(BvxError::TruncatedInput);
                }
                let b1 = input[pos];
                let b2 = input[pos + 1];
                pos += 2;
                let lit = ((op >> 3) & 0x03) as usize;
                let mat = ((((op & 0x07) << 2) | (b1 & 0x03)) as usize) + 3;
                let dist = ((b2 as usize) << 6) | ((b1 as usize) >> 2);
                if input.len() - pos < lit {
                    return Err(BvxError::TruncatedInput);
                }
                if out.len().saturating_add(lit) > max_output {
                    return Err(BvxError::OutputLimitExceeded);
                }
                out.extend_from_slice(&input[pos..pos + lit]);
                pos += lit;
                if dist != 0 {
                    prev_d = dist;
                }
                copy_match_bytes(&mut out, prev_d, mat, max_output)?;
            }
            0x00..=0x9F | 0xC0..=0xDF => {
                let lit = ((op >> 6) & 0x03) as usize;
                let mat = (((op >> 3) & 0x07) as usize) + 3;
                let dist = if (op & 0x07) == 0x07 {
                    // lrg_d: 16-bit LE distance
                    if input.len() - pos < 2 {
                        return Err(BvxError::TruncatedInput);
                    }
                    let d = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
                    pos += 2;
                    d
                } else {
                    // sml_d: 11-bit distance
                    if pos >= input.len() {
                        return Err(BvxError::TruncatedInput);
                    }
                    let b1 = input[pos];
                    pos += 1;
                    (((op & 0x07) as usize) << 8) | (b1 as usize)
                };
                if input.len() - pos < lit {
                    return Err(BvxError::TruncatedInput);
                }
                if out.len().saturating_add(lit) > max_output {
                    return Err(BvxError::OutputLimitExceeded);
                }
                out.extend_from_slice(&input[pos..pos + lit]);
                pos += lit;
                if dist != 0 {
                    prev_d = dist;
                }
                copy_match_bytes(&mut out, prev_d, mat, max_output)?;
            }
        }
    }
    Err(BvxError::MissingEndOfStream)
}

fn emit_lzvn_literals(out: &mut Vec<u8>, lits: &[u8]) {
    let mut i = 0usize;
    while i < lits.len() {
        let rem = lits.len() - i;
        if rem >= 16 {
            let chunk = rem.min(271);
            out.push(LZVN_OP_LIT_LRG);
            out.push((chunk - 16) as u8);
            out.extend_from_slice(&lits[i..i + chunk]);
            i += chunk;
        } else {
            out.push(0xE0 | (rem as u8));
            out.extend_from_slice(&lits[i..i + rem]);
            i += rem;
        }
    }
}

fn find_lzvn_match(data: &[u8], pos: usize, prev_d: usize) -> Option<(usize, usize)> {
    let max_len = (data.len() - pos).min(271);
    if max_len < 3 {
        return None;
    }
    let mut best_d = 0usize;
    let mut best_m = 0usize;

    // Prioritize reusing prev_d for compact 1-byte/2-byte repeat opcodes.
    if prev_d > 0 && prev_d <= pos {
        let src = pos - prev_d;
        let mut l = 0usize;
        while l < max_len && data[src + l] == data[pos + l] {
            l += 1;
        }
        if l >= 3 {
            best_d = prev_d;
            best_m = l;
        }
    }

    let win_start = pos.saturating_sub(65_535);
    let mut cand = pos;
    let mut scanned = 0usize;
    while cand > win_start && scanned < 2048 && best_m < 271 {
        cand -= 1;
        scanned += 1;
        if data[cand] != data[pos] {
            continue;
        }
        let d = pos - cand;
        if d > 1791 && max_len < 3 {
            continue;
        }
        let mut l = 1usize;
        while l < max_len && data[cand + l] == data[pos + l] {
            l += 1;
        }
        if l >= 3 && l > best_m {
            best_d = d;
            best_m = l;
        }
    }

    if best_m >= 3 {
        Some((best_d, best_m))
    } else {
        None
    }
}

/// Pure Safe Apple `LZVN` greedy encoder terminated by `0x06` (`EOS`).
pub fn encode_lzvn(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut lits = Vec::new();
    let mut pos = 0usize;
    let mut prev_d = 0usize;

    while pos < data.len() {
        if let Some((d, m)) = find_lzvn_match(data, pos, prev_d) {
            if !lits.is_empty() {
                emit_lzvn_literals(&mut out, &lits);
                lits.clear();
            }
            if d == prev_d && m <= 271 {
                if m <= 15 {
                    out.push(0xF0 | (m as u8));
                } else {
                    out.push(LZVN_OP_MAT_LRG_PREV);
                    out.push((m - 16) as u8);
                }
                pos += m;
                continue;
            }
            if d <= 1791 && m <= 10 {
                // sml_d (d top 3 bits in 0..=6 so op&7 != 7)
                let op = (((m - 3) as u8) << 3) | ((d >> 8) as u8 & 0x07);
                let b1 = (d & 0xFF) as u8;
                out.push(op);
                out.push(b1);
                prev_d = d;
                pos += m;
            } else if d <= 16_383 && m <= 34 {
                // med_d (0xA0..=0xBF with L=0)
                let m_enc = (m - 3) as u8;
                let op = 0xA0 | ((m_enc >> 2) & 0x07);
                let b1 = (((d & 0x3F) as u8) << 2) | (m_enc & 0x03);
                let b2 = ((d >> 6) & 0xFF) as u8;
                out.push(op);
                out.push(b1);
                out.push(b2);
                prev_d = d;
                pos += m;
            } else {
                // lrg_d (L=0, M=3..=10, 16-bit LE distance)
                let use_m = m.min(10);
                let op = (((use_m - 3) as u8) << 3) | 0x07;
                let db = (d as u16).to_le_bytes();
                out.push(op);
                out.push(db[0]);
                out.push(db[1]);
                prev_d = d;
                pos += use_m;
            }
        } else {
            lits.push(data[pos]);
            pos += 1;
        }
    }
    if !lits.is_empty() {
        emit_lzvn_literals(&mut out, &lits);
    }
    out.push(LZVN_OP_EOS);
    out
}

/// Inspects all blocks inside a `bvx` multi-block stream ending in `"bvx$"`.
pub fn parse_bvx_blocks(stream: &[u8]) -> Result<Vec<BvxBlockInfo<'_>>, BvxError> {
    let mut blocks = Vec::new();
    let mut pos = 0usize;

    loop {
        let magic = read_le_u32(stream, pos)?;
        pos += 4;
        match magic {
            BVX_MAGIC_EOS => return Ok(blocks),
            BVX_MAGIC_RAW => {
                let n_raw = read_le_u32(stream, pos)?;
                pos += 4;
                let end = pos.checked_add(n_raw as usize).ok_or(BvxError::Overflow)?;
                if end > stream.len() {
                    return Err(BvxError::TruncatedInput);
                }
                blocks.push(BvxBlockInfo::Raw {
                    n_raw_bytes: n_raw,
                    payload: &stream[pos..end],
                });
                pos = end;
            }
            BVX_MAGIC_LZVN | BVX_MAGIC_LZFSE_V1 | BVX_MAGIC_LZFSE_V2 => {
                let n_raw = read_le_u32(stream, pos)?;
                let n_pay = read_le_u32(stream, pos + 4)?;
                pos += 8;
                let end = pos.checked_add(n_pay as usize).ok_or(BvxError::Overflow)?;
                if end > stream.len() {
                    return Err(BvxError::TruncatedInput);
                }
                let payload = &stream[pos..end];
                pos = end;
                blocks.push(match magic {
                    BVX_MAGIC_LZVN => BvxBlockInfo::Lzvn {
                        n_raw_bytes: n_raw,
                        n_payload_bytes: n_pay,
                        payload,
                    },
                    BVX_MAGIC_LZFSE_V1 => BvxBlockInfo::LzfseV1 {
                        n_raw_bytes: n_raw,
                        n_payload_bytes: n_pay,
                        payload,
                    },
                    _ => BvxBlockInfo::LzfseV2 {
                        n_raw_bytes: n_raw,
                        n_payload_bytes: n_pay,
                        payload,
                    },
                });
            }
            other => return Err(BvxError::InvalidMagic(other)),
        }
    }
}

/// Encodes `raw_data` into a multi-block `bvxn`/`bvx-` -> `bvx$` stream (using
/// `bvxn` whenever LZVN saves bytes, else falling back to `bvx-`).
pub fn encode_bvx_stream(raw_data: &[u8], block_size: usize) -> Vec<u8> {
    let blk = block_size.max(1);
    let mut out = Vec::new();
    for chunk in raw_data.chunks(blk) {
        let comp = encode_lzvn(chunk);
        if comp.len() + 4 < chunk.len() {
            out.extend_from_slice(&BVX_MAGIC_LZVN.to_le_bytes());
            out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&comp);
        } else {
            out.extend_from_slice(&BVX_MAGIC_RAW.to_le_bytes());
            out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&BVX_MAGIC_EOS.to_le_bytes());
    out
}

/// Decompresses all `bvx-` and `bvxn` blocks in a `bvx` stream.
/// Returns `ExternalLzfseDecoderRequired` if a `bvx1` or `bvx2` block is encountered.
pub fn decode_bvx_stream(stream: &[u8], max_total_bytes: usize) -> Result<Vec<u8>, BvxError> {
    let blocks = parse_bvx_blocks(stream)?;
    let mut out = Vec::new();
    for block in blocks {
        match block {
            BvxBlockInfo::Raw { n_raw_bytes, payload } => {
                if payload.len() != n_raw_bytes as usize {
                    return Err(BvxError::SizeMismatch {
                        expected: n_raw_bytes as usize,
                        actual: payload.len(),
                    });
                }
                if out.len().saturating_add(payload.len()) > max_total_bytes {
                    return Err(BvxError::OutputLimitExceeded);
                }
                out.extend_from_slice(payload);
            }
            BvxBlockInfo::Lzvn { n_raw_bytes, payload, .. } => {
                let decoded = decode_lzvn(payload, n_raw_bytes as usize)?;
                if decoded.len() != n_raw_bytes as usize {
                    return Err(BvxError::SizeMismatch {
                        expected: n_raw_bytes as usize,
                        actual: decoded.len(),
                    });
                }
                if out.len().saturating_add(decoded.len()) > max_total_bytes {
                    return Err(BvxError::OutputLimitExceeded);
                }
                out.extend_from_slice(&decoded);
            }
            BvxBlockInfo::LzfseV1 { .. } => {
                return Err(BvxError::ExternalLzfseDecoderRequired(BVX_MAGIC_LZFSE_V1));
            }
            BvxBlockInfo::LzfseV2 { .. } => {
                return Err(BvxError::ExternalLzfseDecoderRequired(BVX_MAGIC_LZFSE_V2));
            }
        }
    }
    Ok(out)
}
