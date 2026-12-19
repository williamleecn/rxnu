//! Wave 15 (`Phase LI`, `M254`, Part 2) — `read_file_at` Single-Chunk Header Probes
//! & RAII `DecmpfsScratchPool` Recovery Integration Suite.

#![forbid(unsafe_code)]
extern crate alloc;

mod wave15_x86_64_lazy_decmpfs_part2_tests_p65;

use wave15_x86_64_lazy_decmpfs_part2_tests_p65::{build_type4_rsrc_fork, build_type8_rsrc_fork, encode_zlib_fixed_huffman, make_lzvn_chunk, mount_synthetic_decmpfs_volume};

use rxnu_hfsplus::consts::*;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hfsplus::HfsError;

#[test]
fn test_w15_read_file_at_partial_header_probe_decodes_only_chunk0_and_returns_scratch_on_err() {
    let (nchunks, file_sz) = (8usize, 8 * DECMPFS_CHUNK_SIZE);
    let (mut expected4, mut chunks4) = (Vec::with_capacity(file_sz), Vec::with_capacity(nchunks));
    for c in 0..nchunks {
        let raw: Vec<u8> = (0..DECMPFS_CHUNK_SIZE).map(|j| ((c as u8).wrapping_mul(37)).wrapping_add((j & 15) as u8).wrapping_add((j >> 9) as u8)).collect();
        let mut z = encode_zlib_fixed_huffman(&raw);
        z.resize(z.len().max(8192), 0);
        chunks4.push(z);
        expected4.extend_from_slice(&raw);
    }
    let (rfork4, _) = build_type4_rsrc_fork(&chunks4);

    let (mut expected8, mut chunks8) = (Vec::with_capacity(file_sz), Vec::with_capacity(nchunks));
    for c in 0..nchunks {
        let (plain, mut lzvn) = make_lzvn_chunk(0x21 + (c as u8) * 19, DECMPFS_CHUNK_SIZE);
        lzvn.resize(lzvn.len().max(8192), 0);
        chunks8.push(lzvn);
        expected8.extend_from_slice(&plain);
    }
    let rfork8 = build_type8_rsrc_fork(&chunks8);

    let mut corrupt_chunks = chunks4.clone();
    corrupt_chunks[1] = vec![0x78, 0x9C, 0xFF, 0xFF, 0xFF, 0xFF];
    let (rfork_bad, _) = build_type4_rsrc_fork(&corrupt_chunks);

    let (dev, vol, spans) = mount_synthetic_decmpfs_volume(&[
        ("FatBinaryType4", 60, 4, file_sz as u64, rfork4),
        ("FatDylibType8.dylib", 61, 8, file_sz as u64, rfork8),
        ("CorruptChunk1Type4", 62, 4, file_sz as u64, rfork_bad),
    ]);
    let (rfork4_tail_blk, rfork8_tail_blk) = (spans[0].0 + spans[0].1 - 1, spans[1].0 + spans[1].1 - 1);

    let mut probe = [0u8; 4096];
    assert_eq!(vol.read_file_at("/FatBinaryType4", 0, &mut probe).unwrap(), 4096);
    assert_eq!(&probe[..], &expected4[..4096]);
    assert_eq!(vol.decmpfs_cache_stats(), (0, 0, 0, 0));
    assert_eq!(vol.decmpfs_chunk_cache_stats(), (1, DECMPFS_CHUNK_SIZE, 0, 1));
    assert!(!dev.has_touched_any_in_range(rfork4_tail_blk, rfork4_tail_blk));

    assert_eq!(vol.read_file_at("/FatDylibType8.dylib", 0, &mut probe).unwrap(), 4096);
    assert_eq!(&probe[..], &expected8[..4096]);
    assert_eq!(vol.decmpfs_cache_stats(), (0, 0, 0, 0));
    assert_eq!(vol.decmpfs_chunk_cache_stats(), (2, 2 * DECMPFS_CHUNK_SIZE, 0, 2));
    assert!(!dev.has_touched_any_in_range(rfork8_tail_blk, rfork8_tail_blk));

    assert_eq!(vol.read_file_at("/FatBinaryType4", 4096, &mut probe).unwrap(), 4096);
    assert_eq!(&probe[..], &expected4[4096..8192]);
    assert_eq!(vol.decmpfs_chunk_cache_stats(), (2, 2 * DECMPFS_CHUNK_SIZE, 1, 2));

    assert_eq!(vol.read_file_at("/CorruptChunk1Type4", DECMPFS_CHUNK_SIZE as u64, &mut probe).unwrap_err(), HfsError::CorruptBTree);
    assert_eq!(vol.read_file_at("/FatBinaryType4", DECMPFS_CHUNK_SIZE as u64, &mut probe).unwrap(), 4096);
    assert_eq!(&probe[..], &expected4[DECMPFS_CHUNK_SIZE..DECMPFS_CHUNK_SIZE + 4096]);
}
