#![forbid(unsafe_code)]
//! Apple `LZVN` & `com.apple.decmpfs` Chunk Decompression Helpers (extracted from `decmpfs_codecs.rs`).

use alloc::vec;
use alloc::vec::Vec;

use super::{copy_lz_match_slice, decompress_zlib_or_raw_deflate_into};
use crate::ApfsError;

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
