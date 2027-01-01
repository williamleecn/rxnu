#![forbid(unsafe_code)]

//! Pure-Rust `#![no_std]` Apple `LZFSE` Block Stream Decoder for `com.apple.decmpfs`
//! Compression Types `11` (inline) and `12` (`64 KiB` ResourceFork chunks).
//!
//! Supported block magics:
//! - `bvx-`: raw uncompressed literal block
//! - `bvxn`: Apple `LZVN` compressed block (delegates to `decmpfs_codecs::decompress_lzvn_into`)
//! - `bvx1`: LZFSE v1 FSE-encoded LZ77 block (4-way literal FSE + L/M/D FSE)
//! - `bvx2`: LZFSE v2 compact packed-header FSE-encoded LZ77 block
//! - `bvx$`: end-of-stream marker

#[path = "lzfse_fse.rs"]
mod lzfse_fse;

use alloc::vec;
use alloc::vec::Vec;

use crate::decmpfs_codecs::decompress_lzvn_into;
use crate::ApfsError;

use lzfse_fse::{
    build_fse_decoder_table, build_fse_value_decoder_table, parse_v1_header, rd_u32_le,
    unpack_v2_header, LzfseV1Header, RevBitReader, D_BASE_VALUE, D_EXTRA_BITS,
    LZFSE_D_STATES, LZFSE_LITERAL_STATES, LZFSE_L_STATES, LZFSE_M_STATES, L_BASE_VALUE,
    L_EXTRA_BITS, M_BASE_VALUE, M_EXTRA_BITS,
};

pub const DECMPFS_TYPE_LZFSE_INLINE: u32 = 11;
pub const DECMPFS_TYPE_LZFSE_RSRC: u32 = 12;

pub const LZFSE_MAGIC_EOS: u32 = 0x2478_7662; // "bvx$" LE
pub const LZFSE_MAGIC_UNCOMPRESSED: u32 = 0x2D78_7662; // "bvx-" LE
pub const LZFSE_MAGIC_V1: u32 = 0x3178_7662; // "bvx1" LE
pub const LZFSE_MAGIC_V2: u32 = 0x3278_7662; // "bvx2" LE
pub const LZFSE_MAGIC_LZVN: u32 = 0x6E78_7662; // "bvxn" LE

const MAX_LZFSE_BLOCK_RAW: usize = 16 * 1024 * 1024;
const MAX_LZFSE_LITERALS: usize = 40_000;
const MAX_LZFSE_MATCHES: usize = 10_000;

fn decode_fse_block_with_header(
    hdr: &LzfseV1Header,
    src: &[u8],
    dst: &mut [u8],
) -> Result<(usize, usize), ApfsError> {
    if hdr.n_raw_bytes > MAX_LZFSE_BLOCK_RAW || hdr.n_raw_bytes > dst.len() {
        return Err(ApfsError::InvalidImageSize);
    }
    if hdr.n_literals > MAX_LZFSE_LITERALS || hdr.n_matches > MAX_LZFSE_MATCHES {
        return Err(ApfsError::CorruptBTree);
    }
    let lit_start = hdr.header_size;
    let lit_end = lit_start.checked_add(hdr.n_lit_payload).ok_or(ApfsError::CorruptBTree)?;
    let lmd_end = lit_end.checked_add(hdr.n_lmd_payload).ok_or(ApfsError::CorruptBTree)?;
    if lmd_end > src.len() {
        return Err(ApfsError::CorruptBTree);
    }

    // 1. Decode 4-way interleaved literal FSE stream.
    let lit_table = build_fse_decoder_table(&hdr.lit_freq, LZFSE_LITERAL_STATES)?;
    let mut lit_br = RevBitReader::new(&src[lit_start..lit_end], hdr.literal_bits);
    let mut lst = [
        (hdr.literal_state[0] as usize) & (LZFSE_LITERAL_STATES - 1),
        (hdr.literal_state[1] as usize) & (LZFSE_LITERAL_STATES - 1),
        (hdr.literal_state[2] as usize) & (LZFSE_LITERAL_STATES - 1),
        (hdr.literal_state[3] as usize) & (LZFSE_LITERAL_STATES - 1),
    ];
    let mut lits = vec![0u8; hdr.n_literals];
    let mut li = 0usize;
    while li < lits.len() {
        for st in &mut lst {
            if li >= lits.len() {
                break;
            }
            let e = lit_table[*st];
            lits[li] = e.sym;
            *st = (e.delta as usize).wrapping_add(lit_br.pull(e.nbits as u32) as usize)
                & (LZFSE_LITERAL_STATES - 1);
            li += 1;
        }
    }

    // 2. Decode L/M/D FSE stream and execute literal copies + LZ77 match back-references.
    let l_table = build_fse_value_decoder_table(&hdr.l_freq, LZFSE_L_STATES, &L_EXTRA_BITS, &L_BASE_VALUE)?;
    let m_table = build_fse_value_decoder_table(&hdr.m_freq, LZFSE_M_STATES, &M_EXTRA_BITS, &M_BASE_VALUE)?;
    let d_table = build_fse_value_decoder_table(&hdr.d_freq, LZFSE_D_STATES, &D_EXTRA_BITS, &D_BASE_VALUE)?;
    let mut lmd_br = RevBitReader::new(&src[lit_end..lmd_end], hdr.lmd_bits);
    let mut l_st = (hdr.l_state as usize) & (LZFSE_L_STATES - 1);
    let mut m_st = (hdr.m_state as usize) & (LZFSE_M_STATES - 1);
    let mut d_st = (hdr.d_state as usize) & (LZFSE_D_STATES - 1);
    let mut d_prev = 0usize;
    let mut lit_pos = 0usize;
    let mut out_pos = 0usize;

    for _ in 0..hdr.n_matches {
        let le = l_table[l_st];
        let l_raw = lmd_br.pull(le.total_bits as u32);
        let l_mask = if le.value_bits == 0 { 0 } else { (1u32 << le.value_bits) - 1 };
        let l_val = (le.vbase as usize).saturating_add((l_raw & l_mask) as usize);
        l_st = (le.delta as usize).wrapping_add((l_raw >> le.value_bits) as usize) & (LZFSE_L_STATES - 1);

        let me = m_table[m_st];
        let m_raw = lmd_br.pull(me.total_bits as u32);
        let m_mask = if me.value_bits == 0 { 0 } else { (1u32 << me.value_bits) - 1 };
        let m_val = (me.vbase as usize).saturating_add((m_raw & m_mask) as usize);
        m_st = (me.delta as usize).wrapping_add((m_raw >> me.value_bits) as usize) & (LZFSE_M_STATES - 1);

        let de = d_table[d_st];
        let d_raw = lmd_br.pull(de.total_bits as u32);
        let d_mask = if de.value_bits == 0 { 0 } else { (1u32 << de.value_bits) - 1 };
        let d_val_raw = (de.vbase as usize).saturating_add((d_raw & d_mask) as usize);
        d_st = (de.delta as usize).wrapping_add((d_raw >> de.value_bits) as usize) & (LZFSE_D_STATES - 1);

        let d_val = if d_val_raw == 0 { d_prev } else { d_prev = d_val_raw; d_val_raw };

        if l_val > 0 {
            if lit_pos.checked_add(l_val).is_none_or(|e| e > lits.len())
                || out_pos.checked_add(l_val).is_none_or(|e| e > hdr.n_raw_bytes)
            {
                return Err(ApfsError::CorruptBTree);
            }
            dst[out_pos..out_pos + l_val].copy_from_slice(&lits[lit_pos..lit_pos + l_val]);
            lit_pos += l_val;
            out_pos += l_val;
        }
        if m_val > 0 {
            if d_val == 0 || d_val > out_pos || out_pos.checked_add(m_val).is_none_or(|e| e > hdr.n_raw_bytes) {
                return Err(ApfsError::CorruptBTree);
            }
            for _ in 0..m_val {
                dst[out_pos] = dst[out_pos - d_val];
                out_pos += 1;
            }
        }
    }

    if out_pos < hdr.n_raw_bytes && lit_pos < lits.len() {
        let rem = (hdr.n_raw_bytes - out_pos).min(lits.len() - lit_pos);
        dst[out_pos..out_pos + rem].copy_from_slice(&lits[lit_pos..lit_pos + rem]);
        out_pos += rem;
    }

    Ok((lmd_end, out_pos))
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
                let hdr = parse_v1_header(&src[in_off..])?;
                let (consumed, written) = decode_fse_block_with_header(&hdr, &src[in_off..], &mut dst[out_off..])?;
                in_off += consumed;
                out_off += written;
            }
            LZFSE_MAGIC_V2 => {
                let hdr = unpack_v2_header(&src[in_off..])?;
                let (consumed, written) = decode_fse_block_with_header(&hdr, &src[in_off..], &mut dst[out_off..])?;
                in_off += consumed;
                out_off += written;
            }
            _ => return Err(ApfsError::CorruptBTree),
        }
    }
    Err(ApfsError::CorruptBTree)
}

/// Decodes a `com.apple.decmpfs` Type `11` inline LZFSE payload (`0xFF` raw escape or `bvx*` stream).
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
