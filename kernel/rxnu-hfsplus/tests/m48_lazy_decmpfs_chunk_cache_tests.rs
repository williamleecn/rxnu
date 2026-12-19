//! Wave 12 Step 12.2, Group E & Wave 15 (Part 1) — Unit & Integration Tests for Zero-Alloc
//! `decode_decmpfs_chunk_*_into` (including `0xFF` & Apple LZVN `0x06` raw chunk escapes)
//! and `128 MiB` True-LRU `DecmpfsChunkLruCache`.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rxnu_hfsplus::consts::{
    DECMPFS_CHUNK_CACHE_MAX_BYTES, DECMPFS_CHUNK_SIZE, DECMPFS_LAZY_THRESHOLD_BYTES,
    DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES,
};
use rxnu_hfsplus::deflate_lzvn::{
    decode_decmpfs_chunk_lzvn, decode_decmpfs_chunk_lzvn_into, decode_decmpfs_chunk_zlib,
    decode_decmpfs_chunk_zlib_into,
};
use rxnu_hfsplus::xattr_decmpfs::DecmpfsChunkLruCache;
use rxnu_hfsplus::HfsError;

fn encode_zlib_multi_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 32);
    out.push(0x78);
    out.push(0x01);
    if raw.is_empty() {
        out.push(0x01);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(!0u16).to_le_bytes());
        return out;
    }
    let slice_cap = 32_768usize;
    let total_parts = (raw.len() + slice_cap - 1) / slice_cap;
    for (idx, part) in raw.chunks(slice_cap).enumerate() {
        let is_last = idx + 1 == total_parts;
        out.push(if is_last { 0x01 } else { 0x00 });
        let len = part.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn make_compressible_pattern_and_lzvn(seed: u8, len: usize) -> (Vec<u8>, Vec<u8>) {
    let mut plain = Vec::with_capacity(len);
    let mut lzvn = Vec::new();
    let mut motif_idx = 0u32;
    while plain.len() < len {
        let rem = len - plain.len();
        if rem >= 256 {
            let mut motif = [0u8; 16];
            for (i, slot) in motif.iter_mut().enumerate() {
                *slot = seed
                    .wrapping_add((motif_idx as u8).wrapping_mul(13))
                    .wrapping_add(i as u8);
            }
            motif_idx = motif_idx.wrapping_add(1);
            lzvn.push(0xE0);
            lzvn.push(0x00);
            lzvn.extend_from_slice(&motif);
            plain.extend_from_slice(&motif);
            lzvn.push(5 << 3);
            lzvn.push(16);
            lzvn.push(0xF0);
            lzvn.push(216);
            for _ in 0..15 {
                plain.extend_from_slice(&motif);
            }
        } else if rem >= 16 {
            let take = rem.min(271);
            let mut lit = Vec::with_capacity(take);
            for i in 0..take {
                lit.push(seed.wrapping_add(i as u8) ^ 0x5A);
            }
            lzvn.push(0xE0);
            lzvn.push((take - 16) as u8);
            lzvn.extend_from_slice(&lit);
            plain.extend_from_slice(&lit);
        } else {
            let mut lit = Vec::with_capacity(rem);
            for i in 0..rem {
                lit.push(seed.wrapping_add(i as u8) ^ 0xA5);
            }
            lzvn.push(0xE0 | (rem as u8));
            lzvn.extend_from_slice(&lit);
            plain.extend_from_slice(&lit);
        }
    }
    lzvn.push(0x06);
    assert_eq!(plain.len(), len);
    (plain, lzvn)
}

#[test]
fn test_w12_zero_alloc_decode_decmpfs_chunk_zlib_and_lzvn_into_buffers() {
    assert_eq!(DECMPFS_LAZY_THRESHOLD_BYTES, 16 * 1024 * 1024);
    assert_eq!(DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES, 256 * 1024);
    assert_eq!(DECMPFS_CHUNK_CACHE_MAX_BYTES, 128 * 1024 * 1024);

    let (plain64, lzvn64) = make_compressible_pattern_and_lzvn(0x37, DECMPFS_CHUNK_SIZE);
    let mut dst = vec![0u8; DECMPFS_CHUNK_SIZE];
    let n = decode_decmpfs_chunk_lzvn_into(&lzvn64, &mut dst).unwrap();
    assert_eq!(n, DECMPFS_CHUNK_SIZE);
    assert_eq!(dst, plain64);
    assert_eq!(decode_decmpfs_chunk_lzvn(&lzvn64, DECMPFS_CHUNK_SIZE).unwrap(), plain64);

    let mut too_small = vec![0u8; DECMPFS_CHUNK_SIZE - 1];
    assert_eq!(
        decode_decmpfs_chunk_lzvn_into(&lzvn64, &mut too_small).unwrap_err(),
        HfsError::CorruptBTree
    );

    let rle_lzvn = [0xE1u8, b'Z', (5 << 3), 1, 0xF0, 184, 0x06];
    let mut rle_out = [0u8; 256];
    let rn = decode_decmpfs_chunk_lzvn_into(&rle_lzvn, &mut rle_out).unwrap();
    assert_eq!(rn, 209);
    assert!(rle_out[..209].iter().all(|&b| b == b'Z'));

    let z64 = encode_zlib_multi_stored(&plain64);
    dst.fill(0);
    let zn = decode_decmpfs_chunk_zlib_into(&z64, &mut dst).unwrap();
    assert_eq!(zn, DECMPFS_CHUNK_SIZE);
    assert_eq!(dst, plain64);
    assert_eq!(decode_decmpfs_chunk_zlib(&z64, DECMPFS_CHUNK_SIZE).unwrap(), plain64);

    // `0xFF` raw escape chunk
    let mut raw_escaped = Vec::with_capacity(1 + DECMPFS_CHUNK_SIZE);
    raw_escaped.push(0xFF);
    raw_escaped.extend_from_slice(&plain64);
    dst.fill(0);
    assert_eq!(
        decode_decmpfs_chunk_zlib_into(&raw_escaped, &mut dst).unwrap(),
        DECMPFS_CHUNK_SIZE
    );
    assert_eq!(dst, plain64);
    dst.fill(0);
    assert_eq!(
        decode_decmpfs_chunk_lzvn_into(&raw_escaped, &mut dst).unwrap(),
        DECMPFS_CHUNK_SIZE
    );
    assert_eq!(dst, plain64);

    // Apple `LZVN` Type 7/8 `0x06` raw escape chunk (`0x06` + `dst.len()` uncompressed bytes)
    let mut raw_lzvn_06 = Vec::with_capacity(1 + DECMPFS_CHUNK_SIZE);
    raw_lzvn_06.push(0x06);
    raw_lzvn_06.extend_from_slice(&plain64);
    dst.fill(0);
    assert_eq!(
        decode_decmpfs_chunk_lzvn_into(&raw_lzvn_06, &mut dst).unwrap(),
        DECMPFS_CHUNK_SIZE
    );
    assert_eq!(dst, plain64);
}

#[test]
fn test_w12_decmpfs_chunk_lru_cache_true_lru_promotion_and_byte_budget_eviction() {
    let mut cache = DecmpfsChunkLruCache::with_max_bytes(3 * DECMPFS_CHUNK_SIZE);
    let c0: Arc<[u8]> = Arc::from(vec![0x10u8; DECMPFS_CHUNK_SIZE]);
    let c1: Arc<[u8]> = Arc::from(vec![0x20u8; DECMPFS_CHUNK_SIZE]);
    let c2: Arc<[u8]> = Arc::from(vec![0x30u8; DECMPFS_CHUNK_SIZE]);
    let c3: Arc<[u8]> = Arc::from(vec![0x40u8; DECMPFS_CHUNK_SIZE]);

    cache.insert((500, 0), Arc::clone(&c0));
    cache.insert((500, 1), Arc::clone(&c1));
    cache.insert((500, 2), Arc::clone(&c2));
    assert_eq!(cache.stats(), (3, 3 * DECMPFS_CHUNK_SIZE, 0, 3));

    assert_eq!(cache.get((500, 0)).unwrap()[0], 0x10);
    assert_eq!(cache.stats(), (3, 3 * DECMPFS_CHUNK_SIZE, 1, 3));

    cache.insert((500, 3), Arc::clone(&c3));
    assert_eq!(cache.stats(), (3, 3 * DECMPFS_CHUNK_SIZE, 1, 4));
    assert!(cache.get((500, 1)).is_none(), "oldest unpromoted chunk (500, 1) must be evicted");
    assert_eq!(cache.get((500, 0)).unwrap()[0], 0x10);
    assert_eq!(cache.get((500, 2)).unwrap()[0], 0x30);
    assert_eq!(cache.get((500, 3)).unwrap()[0], 0x40);
}
