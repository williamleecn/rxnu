#![forbid(unsafe_code)]

use rxnu_hal::mm::{alloc_frame, with_host_frame_arena};
use rxnu_mach::vm::{
    immutable_ro_frame_pool_count, immutable_ro_hw_pool_count, immutable_ro_hw_pool_drain_all,
    immutable_ro_hw_pool_push, immutable_ro_hw_pool_push_hashed,
    immutable_ro_hw_pool_shard_addrs, immutable_ro_hw_pool_shard_align,
    immutable_ro_hw_pool_shard_count, immutable_ro_hw_pool_shard_index_for_phys,
    immutable_ro_hw_pool_shard_lens, immutable_ro_hw_pool_shard_size,
    IMMUTABLE_RO_HW_POOL_SHARDS,
};
use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};

#[test]
fn test_immutable_ro_hw_pool_16_shard_64b_alignment() {
    assert_eq!(IMMUTABLE_RO_HW_POOL_SHARDS, 16);
    assert_eq!(immutable_ro_hw_pool_shard_count(), 16);
    assert_eq!(immutable_ro_hw_pool_shard_align(), 64);

    let shard_size = immutable_ro_hw_pool_shard_size();
    assert!(shard_size >= 64);
    assert_eq!(shard_size % 64, 0);

    let addrs = immutable_ro_hw_pool_shard_addrs();
    for (idx, &addr) in addrs.iter().enumerate() {
        assert_eq!(
            addr % 64,
            0,
            "shard {idx} address {addr:#x} is not 64-byte aligned"
        );
        if idx > 0 {
            let stride = addr - addrs[idx - 1];
            assert_eq!(stride, shard_size, "unexpected shard stride at index {idx}");
            assert!(stride >= 64 && stride % 64 == 0);
        }
    }

    // Verify SplitMix64 PA sharding spreads sequential frames across multiple shards
    let mut hit_shards = BTreeSet::new();
    for page_idx in 0u64..128 {
        let idx = immutable_ro_hw_pool_shard_index_for_phys(0x0010_0000 + (page_idx << 12));
        assert!(idx < IMMUTABLE_RO_HW_POOL_SHARDS);
        hit_shards.insert(idx);
    }
    assert!(
        hit_shards.len() >= 12,
        "SplitMix64 PA sharding hit too few shards: {}",
        hit_shards.len()
    );
}

#[test]
fn test_immutable_ro_hw_pool_concurrent_8_thread_retain_account_drain() {
    const THREADS: usize = 8;
    const FRAMES_PER_THREAD: usize = 32;
    const TOTAL_FRAMES: usize = THREADS * FRAMES_PER_THREAD;

    with_host_frame_arena(TOTAL_FRAMES + 1024, || {
        // Ensure clean baseline inside the host arena scope
        let _ = immutable_ro_hw_pool_drain_all();
        let base_total = immutable_ro_frame_pool_count();
        assert_eq!(immutable_ro_hw_pool_count(), 0);
        assert_eq!(immutable_ro_hw_pool_shard_lens(), [0; IMMUTABLE_RO_HW_POOL_SHARDS]);

        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::with_capacity(THREADS);
        for tid in 0..THREADS {
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let mut pushed_pas = Vec::with_capacity(FRAMES_PER_THREAD);
                for i in 0..FRAMES_PER_THREAD {
                    let frame = alloc_frame().expect("arena should have free frame");
                    let pa = if ((tid + i) & 1) == 0 {
                        immutable_ro_hw_pool_push(frame)
                    } else {
                        immutable_ro_hw_pool_push_hashed(frame)
                    };
                    pushed_pas.push(pa);
                }
                pushed_pas
            }));
        }

        let mut expected_pas = BTreeSet::new();
        for h in handles {
            for pa in h.join().expect("worker thread panicked") {
                assert!(expected_pas.insert(pa), "duplicate physical address {pa:#x}");
            }
        }
        assert_eq!(expected_pas.len(), TOTAL_FRAMES);
        assert_eq!(immutable_ro_hw_pool_count(), TOTAL_FRAMES);
        assert_eq!(immutable_ro_frame_pool_count(), base_total + TOTAL_FRAMES);

        let lens = immutable_ro_hw_pool_shard_lens();
        let sum_lens: usize = lens.iter().sum();
        assert_eq!(sum_lens, TOTAL_FRAMES);
        let active_shards = lens.iter().filter(|&&c| c > 0).count();
        assert!(
            active_shards >= 12,
            "expected broad distribution across 16 shards, got {active_shards}: {lens:?}"
        );

        let drained = immutable_ro_hw_pool_drain_all();
        assert_eq!(drained.len(), TOTAL_FRAMES);
        let drained_pas: BTreeSet<u64> = drained.iter().map(|f| f.phys_addr()).collect();
        assert_eq!(drained_pas, expected_pas);

        assert_eq!(immutable_ro_hw_pool_count(), 0);
        assert_eq!(immutable_ro_frame_pool_count(), base_total);
        assert_eq!(immutable_ro_hw_pool_shard_lens(), [0; IMMUTABLE_RO_HW_POOL_SHARDS]);

        // Drop drained frames before the host arena is torn down
        drop(drained);
    });
}
