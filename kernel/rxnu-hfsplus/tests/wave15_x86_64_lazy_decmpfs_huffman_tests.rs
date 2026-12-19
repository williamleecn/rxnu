//! Wave 15 (`Phase LI`, `M254`, Part 1) — Unit & Integration Tests for `O(1)` `mru_fast`
//! Sequential `4 KiB` Sub-Chunk Hit Accounting (`DecmpfsChunkLruCache` / `DecmpfsScratchPool`).

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rxnu_hfsplus::consts::{DECMPFS_CHUNK_SIZE, DECMPFS_SCRATCH_POOL_CAPACITY};
use rxnu_hfsplus::xattr_decmpfs::{DecmpfsChunkLruCache, DecmpfsScratchPool};

/// (b) `O(1)` `mru_fast` sequential `4 KiB` sub-chunk reads report exact chunk hit counts and
/// stay coherent across `get`, `insert`, eviction (`1`-chunk & `2`-chunk budgets), `clear`, and `DecmpfsScratchPool`!
#[test]
fn test_w15_o1_mru_fast_slot_sequential_4k_exact_hits_and_eviction_coherence() {
    assert_eq!(DECMPFS_SCRATCH_POOL_CAPACITY, 4);

    let mut pool = DecmpfsScratchPool::new();
    assert!(pool.is_empty());
    let mut taken = Vec::new();
    for _ in 0..6 {
        let (c, d) = pool.take();
        assert!(c.capacity() >= DECMPFS_CHUNK_SIZE + 64 && d.capacity() >= DECMPFS_CHUNK_SIZE);
        taken.push((c, d));
    }
    for (mut c, mut d) in taken {
        c.extend_from_slice(b"dirty_comp");
        d.extend_from_slice(b"dirty_decomp");
        pool.put(c, d);
    }
    assert_eq!(pool.len(), DECMPFS_SCRATCH_POOL_CAPACITY);
    let (reused_c, reused_d) = pool.take();
    assert!(reused_c.is_empty() && reused_c.capacity() >= DECMPFS_CHUNK_SIZE + 64);
    assert!(reused_d.is_empty() && reused_d.capacity() >= DECMPFS_CHUNK_SIZE);

    let mut cache = DecmpfsChunkLruCache::with_max_bytes(2 * DECMPFS_CHUNK_SIZE);
    for chunk_idx in 0..4u32 {
        let fill = (0x10 + chunk_idx as u8).wrapping_mul(3);
        for sub_page in 0..16usize {
            let arc = match cache.get((777, chunk_idx)) {
                Some(hit) => hit,
                None => {
                    assert_eq!(sub_page, 0);
                    let fresh: Arc<[u8]> = Arc::from(vec![fill; DECMPFS_CHUNK_SIZE]);
                    cache.insert((777, chunk_idx), Arc::clone(&fresh));
                    fresh
                }
            };
            assert_eq!(arc[sub_page * 4096], fill);
        }
    }
    assert_eq!(cache.stats(), (2, 2 * DECMPFS_CHUNK_SIZE, 60, 4));
    assert!(cache.get((777, 0)).is_none() && cache.get((777, 1)).is_none());

    for _ in 0..6 {
        assert!(cache.get((777, 2)).is_some());
    }
    assert_eq!(cache.stats(), (2, 2 * DECMPFS_CHUNK_SIZE, 66, 4));
    cache.insert((777, 4), Arc::from(vec![0xEE; DECMPFS_CHUNK_SIZE]));
    assert!(cache.get((777, 3)).is_none(), "older chunk (777, 3) must be evicted");
    assert!(cache.get((777, 2)).is_some(), "MRU-promoted chunk (777, 2) must survive");

    let mut one = DecmpfsChunkLruCache::with_max_bytes(DECMPFS_CHUNK_SIZE);
    one.insert((1, 0), Arc::from(vec![0xAA; DECMPFS_CHUNK_SIZE]));
    assert_eq!(one.get((1, 0)).unwrap()[0], 0xAA);
    one.insert((1, 1), Arc::from(vec![0xBB; DECMPFS_CHUNK_SIZE]));
    assert!(one.get((1, 0)).is_none());
    assert_eq!(one.get((1, 1)).unwrap()[0], 0xBB);
    one.clear();
    assert!(one.get((1, 1)).is_none() && one.stats().0 == 0);
}
