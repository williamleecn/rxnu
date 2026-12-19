#![forbid(unsafe_code)]

//! RFC 1950 `zlib` / RFC 1951 `DEFLATE` Stream & `com.apple.decmpfs` Types `3`/`4` Chunk Decoders.

use super::{
    copy_lz_match_slice, copy_lz_match_vec, decode_dynamic_trees, BitReader, HuffmanDecoder,
};
use crate::consts::DECMPFS_CHUNK_SIZE;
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
