#![forbid(unsafe_code)]

//! Lossless `WKdm` 16-Word LRU/Hash Dictionary 4 KiB (`1024`-Word) Page Encoder, Decoder, and Zero-Page Detector.

use alloc::vec::Vec;

use crate::vm_compressor_wkdm_consts::*;

#[inline]
const fn wkdm_hash_high22(word: u32) -> usize {
    (((word >> WKDM_LOW_BITS).wrapping_mul(0x9E37_79B1)) >> 28) as usize
}

#[inline]
fn wkdm_touch_lru(lru_order: &mut [u8; WKDM_DICT_WORDS], idx: u8) {
    let mut pos: usize = 0;
    while pos < WKDM_DICT_WORDS {
        if lru_order[pos] == idx {
            break;
        }
        pos += 1;
    }
    if pos == 0 || pos >= WKDM_DICT_WORDS {
        return;
    }
    while pos > 0 {
        lru_order[pos] = lru_order[pos - 1];
        pos -= 1;
    }
    lru_order[0] = idx;
}

/// Returns `true` iff all `4096` bytes of `page_4k` are `0`.
#[inline]
pub fn is_zero_page_4k(page_4k: &[u8; WKDM_PAGE_BYTES]) -> bool {
    page_4k.iter().all(|&b| b == 0)
}

/// Encodes a non-zero 4 KiB (`1024`-word) page with the 16-word LRU/hash `WKdm` codec:
/// - `tag 0`: zero word (`0` payload bytes)
/// - `tag 1`: exact 32-bit dictionary hit (`[1B dict_idx]`)
/// - `tag 2`: high-22-bit prefix match (`[1B dict_idx, 2B low10]`)
/// - `tag 3`: literal 32-bit word (`[4B word]`)
///
/// Returns `Some(encoded_stream)` when `encoded_stream.len() < WKDM_PAGE_BYTES`, or `None` if
/// the page is incompressible and should be stored as `C_SLOT_TAG_RAW_FALLBACK`.
pub fn wkdm_encode_page_4k(page_4k: &[u8; WKDM_PAGE_BYTES]) -> Option<Vec<u8>> {
    let mut dict = [1u32; WKDM_DICT_WORDS];
    let mut lru_order: [u8; WKDM_DICT_WORDS] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    ];
    let mut out = Vec::with_capacity(WKDM_PAGE_BYTES);
    out.resize(WKDM_TAG_HEADER_BYTES, 0u8);

    let max_payload = WKDM_PAGE_BYTES - 1;
    let mut w: usize = 0;
    while w < WKDM_PAGE_WORDS {
        let off = w * 4;
        let word = u32::from_le_bytes([
            page_4k[off],
            page_4k[off + 1],
            page_4k[off + 2],
            page_4k[off + 3],
        ]);

        let tag: u8;
        if word == 0 {
            tag = WKDM_WORD_TAG_ZERO;
        } else {
            let hint = wkdm_hash_high22(word);
            let mut exact_hit: Option<usize> = None;
            if dict[hint] == word {
                exact_hit = Some(hint);
            } else {
                let mut k: usize = 0;
                while k < WKDM_DICT_WORDS {
                    let idx = lru_order[k] as usize;
                    if dict[idx] == word {
                        exact_hit = Some(idx);
                        break;
                    }
                    k += 1;
                }
            }

            if let Some(idx) = exact_hit {
                tag = WKDM_WORD_TAG_EXACT;
                out.push(idx as u8);
                wkdm_touch_lru(&mut lru_order, idx as u8);
            } else {
                let target_high = word & WKDM_HIGH_MASK;
                let mut partial_hit: Option<usize> = None;
                if (dict[hint] & WKDM_HIGH_MASK) == target_high {
                    partial_hit = Some(hint);
                } else {
                    let mut k: usize = 0;
                    while k < WKDM_DICT_WORDS {
                        let idx = lru_order[k] as usize;
                        if (dict[idx] & WKDM_HIGH_MASK) == target_high {
                            partial_hit = Some(idx);
                            break;
                        }
                        k += 1;
                    }
                }

                if let Some(idx) = partial_hit {
                    tag = WKDM_WORD_TAG_PARTIAL;
                    let low10 = ((word & WKDM_LOW_MASK) as u16).to_le_bytes();
                    out.push(idx as u8);
                    out.extend_from_slice(&low10);
                    dict[idx] = word;
                    wkdm_touch_lru(&mut lru_order, idx as u8);
                } else {
                    tag = WKDM_WORD_TAG_LITERAL;
                    out.extend_from_slice(&word.to_le_bytes());
                    let victim = lru_order[WKDM_DICT_WORDS - 1] as usize;
                    dict[victim] = word;
                    wkdm_touch_lru(&mut lru_order, victim as u8);
                }
            }
        }

        out[w >> 2] |= (tag & 0x03) << ((w & 3) * 2);
        if out.len() > max_payload {
            return None;
        }
        w += 1;
    }

    if out.len() < WKDM_PAGE_BYTES {
        Some(out)
    } else {
        None
    }
}

/// Reconstructs all `1024` 32-bit words (`4096` bytes) bit-for-bit from a `C_SLOT_TAG_WKDM_DICT` stream.
pub fn wkdm_decode_page_4k(stream: &[u8]) -> Option<[u8; WKDM_PAGE_BYTES]> {
    if stream.len() < WKDM_TAG_HEADER_BYTES || stream.len() >= WKDM_PAGE_BYTES {
        return None;
    }

    let mut dict = [1u32; WKDM_DICT_WORDS];
    let mut lru_order: [u8; WKDM_DICT_WORDS] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    ];
    let mut page = [0u8; WKDM_PAGE_BYTES];
    let mut pos: usize = WKDM_TAG_HEADER_BYTES;

    let mut w: usize = 0;
    while w < WKDM_PAGE_WORDS {
        let tag = (stream[w >> 2] >> ((w & 3) * 2)) & 0x03;
        let word: u32 = match tag {
            WKDM_WORD_TAG_ZERO => 0,
            WKDM_WORD_TAG_EXACT => {
                if pos >= stream.len() {
                    return None;
                }
                let idx = stream[pos] as usize;
                pos += 1;
                if idx >= WKDM_DICT_WORDS {
                    return None;
                }
                let val = dict[idx];
                wkdm_touch_lru(&mut lru_order, idx as u8);
                val
            }
            WKDM_WORD_TAG_PARTIAL => {
                if pos + 3 > stream.len() {
                    return None;
                }
                let idx = stream[pos] as usize;
                let low10 = u16::from_le_bytes([stream[pos + 1], stream[pos + 2]]) as u32;
                pos += 3;
                if idx >= WKDM_DICT_WORDS || (low10 & !WKDM_LOW_MASK) != 0 {
                    return None;
                }
                let val = (dict[idx] & WKDM_HIGH_MASK) | (low10 & WKDM_LOW_MASK);
                dict[idx] = val;
                wkdm_touch_lru(&mut lru_order, idx as u8);
                val
            }
            _ => {
                if pos + 4 > stream.len() {
                    return None;
                }
                let val = u32::from_le_bytes([
                    stream[pos],
                    stream[pos + 1],
                    stream[pos + 2],
                    stream[pos + 3],
                ]);
                pos += 4;
                let victim = lru_order[WKDM_DICT_WORDS - 1] as usize;
                dict[victim] = val;
                wkdm_touch_lru(&mut lru_order, victim as u8);
                val
            }
        };

        let le = word.to_le_bytes();
        let off = w * 4;
        page[off] = le[0];
        page[off + 1] = le[1];
        page[off + 2] = le[2];
        page[off + 3] = le[3];
        w += 1;
    }

    if pos != stream.len() {
        return None;
    }
    Some(page)
}
