#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) `osfmk/vm/{WKdm_new,lz4_constants}.h` pure-safe
//! `#![no_std]` + `alloc` 4 KiB `WKdm` page compressor/decompressor, raw `LZ4`
//! block compressor/decompressor, and hybrid `VmCompressedPageCodec` selector.

use alloc::vec;
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// Darwin 25 osfmk/vm/{WKdm_new,lz4_constants}.h constants
// ---------------------------------------------------------------------------
pub const VM_PAGE_BYTES: usize = 4096;
pub const WKDM_WORDS_PER_PAGE: usize = 1024;
pub const WKDM_DICT_ENTRIES: usize = 16;
pub const WKDM_HEADER_WORDS: usize = 4;
pub const WKDM_TAGS_WORDS: usize = 64;
pub const WKDM_ALGORITHM_TAG: u32 = 0x574B_646D; // "WKdm"

pub const WKDM_TAG_ZERO: u8 = 0;
pub const WKDM_TAG_EXACT: u8 = 1;
pub const WKDM_TAG_PARTIAL: u8 = 2;
pub const WKDM_TAG_MISS: u8 = 3;

const WKDM_LOW_BITS_MASK: u32 = 0x0000_03FF;
const WKDM_HIGH_BITS_MASK: u32 = !WKDM_LOW_BITS_MASK;

// Exact constants from osfmk/vm/lz4_constants.h
pub const LZ4_COMPRESS_HASH_BITS: usize = 10;
pub const LZ4_COMPRESS_HASH_ENTRIES: usize = 1 << LZ4_COMPRESS_HASH_BITS; // 1024
pub const LZ4_COMPRESS_HASH_MULTIPLY: u32 = 2_654_435_761;
pub const LZ4_COMPRESS_HASH_SHIFT: u32 = 32 - (LZ4_COMPRESS_HASH_BITS as u32); // 22
pub const LZ4_GOFAST_SAFETY_MARGIN: usize = 128;
pub const LZ4_DISTANCE_BOUND: usize = 65_536;
const LZ4_MIN_MATCH: usize = 4;
const LZ4_LAST_LITERALS: usize = 5;
const LZ4_MF_LIMIT: usize = 12;

/// Errors returned by bounds-checked WKdm / LZ4 / codec decoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmDecompressError {
    TruncatedInput,
    OutputOverflow,
    BadHeader,
    BadOffset,
    BadDictIndex,
    SizeMismatch,
}

/// Hybrid Darwin 25 VM compressor codec tag for a 4 KiB page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmCompressedPageCodec {
    ZeroPage,
    SingleWordFill(u32),
    Wkdm,
    Lz4,
    Uncompressed,
}

#[inline]
const fn wkdm_hash_index(word: u32) -> usize {
    let high = word >> 10;
    (high.wrapping_mul(LZ4_COMPRESS_HASH_MULTIPLY) >> 28) as usize
}

#[inline]
fn read_le_u32(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
fn write_le_u32(dst: &mut [u8], off: usize, val: u32) {
    dst[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

// ---------------------------------------------------------------------------
// WKdm 4 KiB Page Compressor / Decompressor (WKdm_new.h wire format)
// ---------------------------------------------------------------------------
/// Compresses a 4 KiB page into `out` using the Darwin 25 `WKdm_new.h` layout:
/// 4-word header, 64-word packed 2-bit tags, full-word misses, 4-bit dict
/// queue positions (8/word), and 10-bit low patterns (3/word).
/// Returns `None` if the compressed output would exceed `out.len()` or `4096`.
pub fn wkdm_compress_4k(page: &[u8; VM_PAGE_BYTES], out: &mut [u8]) -> Option<usize> {
    let mut dict = [0u32; WKDM_DICT_ENTRIES];
    let mut tags = [0u32; WKDM_TAGS_WORDS];
    let mut full_words = Vec::with_capacity(256);
    let mut qpos = Vec::with_capacity(WKDM_WORDS_PER_PAGE);
    let mut lows = Vec::with_capacity(256);

    for i in 0..WKDM_WORDS_PER_PAGE {
        let w = read_le_u32(page, i * 4);
        let tag = if w == 0 {
            WKDM_TAG_ZERO
        } else {
            let idx = wkdm_hash_index(w);
            let entry = dict[idx];
            if entry == w {
                qpos.push(idx as u8);
                WKDM_TAG_EXACT
            } else if (entry & WKDM_HIGH_BITS_MASK) == (w & WKDM_HIGH_BITS_MASK) {
                dict[idx] = w;
                qpos.push(idx as u8);
                lows.push((w & WKDM_LOW_BITS_MASK) as u16);
                WKDM_TAG_PARTIAL
            } else {
                dict[idx] = w;
                full_words.push(w);
                WKDM_TAG_MISS
            }
        };
        tags[i >> 4] |= (tag as u32) << ((i & 15) * 2);
    }

    let qpos_words = (qpos.len() + 7) / 8;
    let low_words = (lows.len() + 2) / 3;
    let qpos_word_off = WKDM_HEADER_WORDS + WKDM_TAGS_WORDS + full_words.len();
    let low_word_off = qpos_word_off + qpos_words;
    let end_word_off = low_word_off + low_words;
    let total_bytes = end_word_off.checked_mul(4)?;

    if total_bytes >= VM_PAGE_BYTES || total_bytes > out.len() {
        return None;
    }

    out[..total_bytes].fill(0);
    write_le_u32(out, 0, WKDM_ALGORITHM_TAG);
    write_le_u32(out, 4, qpos_word_off as u32);
    write_le_u32(out, 8, low_word_off as u32);
    write_le_u32(out, 12, end_word_off as u32);

    let mut off = WKDM_HEADER_WORDS * 4;
    for &t in &tags {
        write_le_u32(out, off, t);
        off += 4;
    }
    for &fw in &full_words {
        write_le_u32(out, off, fw);
        off += 4;
    }
    for (i, chunk) in qpos.chunks(8).enumerate() {
        let mut packed = 0u32;
        for (j, &idx) in chunk.iter().enumerate() {
            packed |= ((idx & 0x0F) as u32) << (j * 4);
        }
        write_le_u32(out, (qpos_word_off + i) * 4, packed);
    }
    for (i, chunk) in lows.chunks(3).enumerate() {
        let mut packed = 0u32;
        for (j, &lo) in chunk.iter().enumerate() {
            packed |= ((lo & 0x03FF) as u32) << (j * 10);
        }
        write_le_u32(out, (low_word_off + i) * 4, packed);
    }

    Some(total_bytes)
}

/// Decompresses a `WKdm_new.h` compressed stream into `out_page` with strict bounds checks.
pub fn wkdm_decompress_4k(
    compressed: &[u8],
    out_page: &mut [u8; VM_PAGE_BYTES],
) -> Result<(), VmDecompressError> {
    let min_bytes = (WKDM_HEADER_WORDS + WKDM_TAGS_WORDS) * 4;
    if compressed.len() < min_bytes || compressed.len() % 4 != 0 {
        return Err(VmDecompressError::BadHeader);
    }
    let algo = read_le_u32(compressed, 0);
    let qpos_off = read_le_u32(compressed, 4) as usize;
    let low_off = read_le_u32(compressed, 8) as usize;
    let end_off = read_le_u32(compressed, 12) as usize;
    let total_words = compressed.len() / 4;
    let full_start = WKDM_HEADER_WORDS + WKDM_TAGS_WORDS;

    if algo != WKDM_ALGORITHM_TAG
        || qpos_off < full_start
        || low_off < qpos_off
        || end_off < low_off
        || end_off > total_words
    {
        return Err(VmDecompressError::BadHeader);
    }

    let mut dict = [0u32; WKDM_DICT_ENTRIES];
    let mut full_idx = full_start;
    let mut q_cur = 0usize;
    let mut l_cur = 0usize;
    let q_cap = (low_off - qpos_off) * 8;
    let l_cap = (end_off - low_off) * 3;

    for i in 0..WKDM_WORDS_PER_PAGE {
        let tag_word = read_le_u32(compressed, (WKDM_HEADER_WORDS + (i >> 4)) * 4);
        let tag = ((tag_word >> ((i & 15) * 2)) & 0x03) as u8;
        let word = match tag {
            WKDM_TAG_ZERO => 0u32,
            WKDM_TAG_EXACT => {
                if q_cur >= q_cap {
                    return Err(VmDecompressError::TruncatedInput);
                }
                let qw = read_le_u32(compressed, (qpos_off + (q_cur / 8)) * 4);
                let idx = ((qw >> ((q_cur % 8) * 4)) & 0x0F) as usize;
                q_cur += 1;
                if idx >= WKDM_DICT_ENTRIES {
                    return Err(VmDecompressError::BadDictIndex);
                }
                dict[idx]
            }
            WKDM_TAG_PARTIAL => {
                if q_cur >= q_cap || l_cur >= l_cap {
                    return Err(VmDecompressError::TruncatedInput);
                }
                let qw = read_le_u32(compressed, (qpos_off + (q_cur / 8)) * 4);
                let idx = ((qw >> ((q_cur % 8) * 4)) & 0x0F) as usize;
                q_cur += 1;
                let lw = read_le_u32(compressed, (low_off + (l_cur / 3)) * 4);
                let lo = (lw >> ((l_cur % 3) * 10)) & WKDM_LOW_BITS_MASK;
                l_cur += 1;
                let reconstructed = (dict[idx] & WKDM_HIGH_BITS_MASK) | lo;
                dict[idx] = reconstructed;
                reconstructed
            }
            _ => {
                if full_idx >= qpos_off {
                    return Err(VmDecompressError::TruncatedInput);
                }
                let w = read_le_u32(compressed, full_idx * 4);
                full_idx += 1;
                dict[wkdm_hash_index(w)] = w;
                w
            }
        };
        write_le_u32(out_page, i * 4, word);
    }

    if full_idx != qpos_off {
        return Err(VmDecompressError::BadHeader);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Raw LZ4 Block Compressor / Decompressor
// ---------------------------------------------------------------------------
#[inline]
fn lz4_hash4(src: &[u8], pos: usize) -> usize {
    let v = read_le_u32(src, pos);
    (v.wrapping_mul(LZ4_COMPRESS_HASH_MULTIPLY) >> LZ4_COMPRESS_HASH_SHIFT) as usize
}

fn lz4_write_len_ext(dst: &mut [u8], pos: &mut usize, mut extra: usize) -> Option<()> {
    while extra >= 255 {
        if *pos >= dst.len() {
            return None;
        }
        dst[*pos] = 255;
        *pos += 1;
        extra -= 255;
    }
    if *pos >= dst.len() {
        return None;
    }
    dst[*pos] = extra as u8;
    *pos += 1;
    Some(())
}

fn lz4_emit_literals(dst: &mut [u8], dp: &mut usize, lits: &[u8], match_nibble: u8) -> Option<()> {
    if *dp >= dst.len() {
        return None;
    }
    let lit_len = lits.len();
    let token_pos = *dp;
    *dp += 1;
    let lit_nib = if lit_len >= 15 { 15 } else { lit_len as u8 };
    dst[token_pos] = (lit_nib << 4) | (match_nibble & 0x0F);
    if lit_len >= 15 {
        lz4_write_len_ext(dst, dp, lit_len - 15)?;
    }
    if *dp + lit_len > dst.len() {
        return None;
    }
    dst[*dp..*dp + lit_len].copy_from_slice(lits);
    *dp += lit_len;
    Some(())
}

/// Compresses `src` into an official raw LZ4 block inside `dst`.
/// Returns `None` if `dst` is too small to hold the compressed stream.
pub fn lz4_compress_block(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    if src.is_empty() {
        return Some(0);
    }
    let mut table = [usize::MAX; LZ4_COMPRESS_HASH_ENTRIES];
    let mut sp = 0usize;
    let mut anchor = 0usize;
    let mut dp = 0usize;
    let match_limit = src.len().saturating_sub(LZ4_LAST_LITERALS);
    let mflimit = src.len().saturating_sub(LZ4_MF_LIMIT);

    while sp <= mflimit {
        let h = lz4_hash4(src, sp);
        let cand = table[h];
        table[h] = sp;
        if cand != usize::MAX
            && sp > cand
            && sp - cand < LZ4_DISTANCE_BOUND
            && src[cand..cand + 4] == src[sp..sp + 4]
        {
            let mut mlen = LZ4_MIN_MATCH;
            while sp + mlen < match_limit && src[cand + mlen] == src[sp + mlen] {
                mlen += 1;
            }
            let extra_mlen = mlen - LZ4_MIN_MATCH;
            let match_nib = if extra_mlen >= 15 { 15 } else { extra_mlen as u8 };
            lz4_emit_literals(dst, &mut dp, &src[anchor..sp], match_nib)?;
            if dp + 2 > dst.len() {
                return None;
            }
            let offset = (sp - cand) as u16;
            dst[dp..dp + 2].copy_from_slice(&offset.to_le_bytes());
            dp += 2;
            if extra_mlen >= 15 {
                lz4_write_len_ext(dst, &mut dp, extra_mlen - 15)?;
            }
            sp += mlen;
            anchor = sp;
        } else {
            sp += 1;
        }
    }

    lz4_emit_literals(dst, &mut dp, &src[anchor..], 0)?;
    Some(dp)
}

/// Decompresses a raw LZ4 block from `src` into `dst` (supports overlapping RLE matches).
pub fn lz4_decompress_block(src: &[u8], dst: &mut [u8]) -> Result<usize, VmDecompressError> {
    let mut sp = 0usize;
    let mut dp = 0usize;

    while sp < src.len() {
        let token = src[sp];
        sp += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if sp >= src.len() {
                    return Err(VmDecompressError::TruncatedInput);
                }
                let b = src[sp] as usize;
                sp += 1;
                lit_len = lit_len.checked_add(b).ok_or(VmDecompressError::OutputOverflow)?;
                if b != 255 {
                    break;
                }
            }
        }

        if sp + lit_len > src.len() {
            return Err(VmDecompressError::TruncatedInput);
        }
        if dp + lit_len > dst.len() {
            return Err(VmDecompressError::OutputOverflow);
        }
        dst[dp..dp + lit_len].copy_from_slice(&src[sp..sp + lit_len]);
        sp += lit_len;
        dp += lit_len;

        if sp == src.len() {
            break;
        }
        if sp + 2 > src.len() {
            return Err(VmDecompressError::TruncatedInput);
        }
        let offset = u16::from_le_bytes([src[sp], src[sp + 1]]) as usize;
        sp += 2;
        if offset == 0 || offset > dp {
            return Err(VmDecompressError::BadOffset);
        }

        let mut match_len = ((token & 0x0F) as usize) + LZ4_MIN_MATCH;
        if (token & 0x0F) == 15 {
            loop {
                if sp >= src.len() {
                    return Err(VmDecompressError::TruncatedInput);
                }
                let b = src[sp] as usize;
                sp += 1;
                match_len = match_len.checked_add(b).ok_or(VmDecompressError::OutputOverflow)?;
                if b != 255 {
                    break;
                }
            }
        }

        if dp + match_len > dst.len() {
            return Err(VmDecompressError::OutputOverflow);
        }
        // Byte-by-byte copy handles overlapping RLE matches (offset < match_len).
        for _ in 0..match_len {
            dst[dp] = dst[dp - offset];
            dp += 1;
        }
    }

    Ok(dp)
}

// ---------------------------------------------------------------------------
// Hybrid Darwin 25 VM Page Codec Selector
// ---------------------------------------------------------------------------
/// Selects the smallest lossless representation for a 4 KiB page:
/// `ZeroPage`, `SingleWordFill(u32)`, `Wkdm`, `Lz4`, or `Uncompressed`.
pub fn compress_vm_page_4k(page: &[u8; VM_PAGE_BYTES]) -> (VmCompressedPageCodec, Vec<u8>) {
    let first = read_le_u32(page, 0);
    let mut uniform = true;
    for i in 1..WKDM_WORDS_PER_PAGE {
        if read_le_u32(page, i * 4) != first {
            uniform = false;
            break;
        }
    }
    if uniform {
        return if first == 0 {
            (VmCompressedPageCodec::ZeroPage, Vec::new())
        } else {
            (VmCompressedPageCodec::SingleWordFill(first), Vec::new())
        };
    }

    let mut wkdm_buf = vec![0u8; VM_PAGE_BYTES];
    let wkdm_len = wkdm_compress_4k(page, &mut wkdm_buf);

    let mut lz4_buf = vec![0u8; VM_PAGE_BYTES + LZ4_GOFAST_SAFETY_MARGIN];
    let lz4_len = lz4_compress_block(page, &mut lz4_buf).filter(|&n| n < VM_PAGE_BYTES);

    match (wkdm_len, lz4_len) {
        (Some(wl), Some(ll)) if wl <= ll => {
            wkdm_buf.truncate(wl);
            (VmCompressedPageCodec::Wkdm, wkdm_buf)
        }
        (_, Some(ll)) => {
            lz4_buf.truncate(ll);
            (VmCompressedPageCodec::Lz4, lz4_buf)
        }
        (Some(wl), None) => {
            wkdm_buf.truncate(wl);
            (VmCompressedPageCodec::Wkdm, wkdm_buf)
        }
        (None, None) => (VmCompressedPageCodec::Uncompressed, page.to_vec()),
    }
}

/// Restores a 4 KiB page encoded by [`compress_vm_page_4k`].
pub fn decompress_vm_page_4k(
    codec: VmCompressedPageCodec,
    data: &[u8],
    out_page: &mut [u8; VM_PAGE_BYTES],
) -> Result<(), VmDecompressError> {
    match codec {
        VmCompressedPageCodec::ZeroPage => {
            out_page.fill(0);
            Ok(())
        }
        VmCompressedPageCodec::SingleWordFill(w) => {
            let pat = w.to_le_bytes();
            for chunk in out_page.chunks_exact_mut(4) {
                chunk.copy_from_slice(&pat);
            }
            Ok(())
        }
        VmCompressedPageCodec::Wkdm => wkdm_decompress_4k(data, out_page),
        VmCompressedPageCodec::Lz4 => {
            let n = lz4_decompress_block(data, out_page)?;
            if n != VM_PAGE_BYTES {
                return Err(VmDecompressError::SizeMismatch);
            }
            Ok(())
        }
        VmCompressedPageCodec::Uncompressed => {
            if data.len() != VM_PAGE_BYTES {
                return Err(VmDecompressError::SizeMismatch);
            }
            out_page.copy_from_slice(data);
            Ok(())
        }
    }
}
