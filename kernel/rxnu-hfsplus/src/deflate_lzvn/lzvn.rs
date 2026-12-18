#![forbid(unsafe_code)]

//! Apple `LZVN` (`libFastCompression` `lzvn_decode_base.c`) Decompressor & `com.apple.decmpfs`
//! Types `7` & `8` Chunk Decoders with Zero-Alloc Pre-Sized Buffer Decode.

use super::{copy_lz_match_slice, copy_lz_match_vec};
use crate::consts::DECMPFS_CHUNK_SIZE;
use crate::{HfsError, HfsResult};
use alloc::vec;
use alloc::vec::Vec;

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
