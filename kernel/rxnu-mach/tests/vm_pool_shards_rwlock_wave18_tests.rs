#![forbid(unsafe_code)]

//! Wave 18 Track 4 Integration Tests:
//! `ImmutableRoHwPoolShard` & `ZeroPagePoolShard` 64B-aligned `IrqRwLock` upgrades,
//! `0`-lock empty/length atomic fast-paths, shared `.read()` peeks, and 8-thread stress.

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_hal::mm::{alloc_frame, with_host_frame_arena};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::{
    immutable_ro_frame_pool_count, immutable_ro_hw_pool_count, immutable_ro_hw_pool_drain_all,
    immutable_ro_hw_pool_push, immutable_ro_hw_pool_push_hashed,
    immutable_ro_hw_pool_shard_addrs, immutable_ro_hw_pool_shard_align,
    immutable_ro_hw_pool_shard_count, immutable_ro_hw_pool_shard_index_for_phys,
    immutable_ro_hw_pool_shard_lens, immutable_ro_hw_pool_shard_peek_phys,
    immutable_ro_hw_pool_shard_size, ZeroPagePool, IMMUTABLE_RO_HW_POOL_SHARDS,
    ZERO_PAGE_POOL_SHARDS,
};

static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn lock_deltas(before: &LockStatSnapshot, after: &LockStatSnapshot) -> (u64, u64, u64) {
    let spin = after.spin_fast.saturating_sub(before.spin_fast)
        + after.spin_contended.saturating_sub(before.spin_contended);
    let rw_read = after.rw_read_fast.saturating_sub(before.rw_read_fast)
        + after.rw_read_contended.saturating_sub(before.rw_read_contended);
    let rw_write = after.rw_write_fast.saturating_sub(before.rw_write_fast)
        + after.rw_write_contended.saturating_sub(before.rw_write_contended);
    (spin, rw_read, rw_write)
}

#[test]
fn pool_shards_are_64b_aligned_and_disjoint_cache_lines() {
    assert_eq!(IMMUTABLE_RO_HW_POOL_SHARDS, 16);
    assert_eq!(immutable_ro_hw_pool_shard_count(), 16);
    assert_eq!(immutable_ro_hw_pool_shard_align(), 64);
    let ro_stride = immutable_ro_hw_pool_shard_size();
    assert!(ro_stride >= 64 && ro_stride % 64 == 0);
    let ro_addrs = immutable_ro_hw_pool_shard_addrs();
    for (i, &addr) in ro_addrs.iter().enumerate() {
        assert_eq!(addr % 64, 0, "RO shard {i} misaligned: {addr:#x}");
        if i > 0 {
            assert_eq!(addr - ro_addrs[i - 1], ro_stride);
        }
    }

    assert_eq!(ZERO_PAGE_POOL_SHARDS, 16);
    assert_eq!(ZeroPagePool::shard_align(), 64);
    let zp_stride = ZeroPagePool::shard_size();
    assert!(zp_stride >= 64 && zp_stride % 64 == 0);
    let zp = ZeroPagePool::with_total_capacity(256);
    let zp_addrs = zp.shard_addrs();
    for (i, &addr) in zp_addrs.iter().enumerate() {
        assert_eq!(addr % 64, 0, "ZeroPage shard {i} misaligned: {addr:#x}");
        if i > 0 {
            assert_eq!(addr - zp_addrs[i - 1], zp_stride);
        }
    }
}

#[test]
fn empty_zero_page_pool_queries_take_zero_locks() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pool = ZeroPagePool::with_total_capacity(128);

    let before = snapshot_lock_stats();
    assert!(pool.is_empty());
    assert_eq!(pool.len(), 0);
    assert!(pool.pop().is_none());
    assert_eq!(pool.shard_lens(), [0; ZERO_PAGE_POOL_SHARDS]);
    for idx in 0..ZERO_PAGE_POOL_SHARDS {
        assert_eq!(pool.peek_shard_phys(idx), None);
    }
    let after = snapshot_lock_stats();

    assert_eq!(
        lock_deltas(&before, &after),
        (0, 0, 0),
        "empty ZeroPagePool queries must take 0 locks"
    );
}

#[test]
fn empty_immutable_ro_hw_pool_queries_and_drain_take_zero_locks() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    with_host_frame_arena(64, || {
        let _ = immutable_ro_hw_pool_drain_all();

        let before = snapshot_lock_stats();
        assert_eq!(immutable_ro_hw_pool_count(), 0);
        assert_eq!(
            immutable_ro_hw_pool_shard_lens(),
            [0; IMMUTABLE_RO_HW_POOL_SHARDS]
        );
        for idx in 0..IMMUTABLE_RO_HW_POOL_SHARDS {
            assert_eq!(immutable_ro_hw_pool_shard_peek_phys(idx), None);
        }
        assert!(immutable_ro_hw_pool_drain_all().is_empty());
        let after = snapshot_lock_stats();

        assert_eq!(
            lock_deltas(&before, &after),
            (0, 0, 0),
            "empty IMMUTABLE_RO_HW_POOL queries/drain must take 0 locks"
        );
    });
}

#[test]
fn populated_pool_peek_uses_shared_rw_read_only() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    with_host_frame_arena(128, || {
        let _ = immutable_ro_hw_pool_drain_all();
        let ro_frame = alloc_frame().expect("free frame for RO pool");
        let ro_pa = immutable_ro_hw_pool_push_hashed(ro_frame);
        let ro_shard = immutable_ro_hw_pool_shard_index_for_phys(ro_pa);

        let zp = ZeroPagePool::with_total_capacity(64);
        let zp_frame = alloc_frame().expect("free frame for ZeroPagePool");
        let zp_pa = zp_frame.phys_addr();
        assert!(zp.push(zp_frame));
        let zp_shard = zp
            .shard_lens()
            .iter()
            .position(|&c| c > 0)
            .expect("non-empty ZeroPagePool shard");

        let before = snapshot_lock_stats();
        assert_eq!(immutable_ro_hw_pool_shard_peek_phys(ro_shard), Some(ro_pa));
        assert_eq!(zp.peek_shard_phys(zp_shard), Some(zp_pa));
        assert_eq!(immutable_ro_hw_pool_shard_lens().iter().sum::<usize>(), 1);
        assert_eq!(zp.shard_lens().iter().sum::<usize>(), 1);
        let after = snapshot_lock_stats();

        let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
        assert_eq!(spin, 0, "populated pool peek/lens must take 0 spin locks");
        assert_eq!(rw_write, 0, "populated pool peek/lens must take 0 rw write locks");
        assert!(rw_read >= 2, "expected >=2 rw_read locks for peeks, got {rw_read}");

        let drained = immutable_ro_hw_pool_drain_all();
        assert_eq!(drained.len(), 1);
        drop(drained);
        while let Some(f) = zp.pop() {
            drop(f);
        }
    });
}

#[test]
fn zero_page_pool_8_thread_rwlock_stress_zero_spin_delta() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const THREADS: usize = 8;
    const OPS: usize = 64;
    let pool = Arc::new(ZeroPagePool::with_total_capacity(256));

    with_host_frame_arena(512, || {
        assert_eq!(pool.refill(128, || alloc_frame().ok()), 128);
        let barrier = Arc::new(Barrier::new(THREADS));
        let before = snapshot_lock_stats();

        let mut handles = Vec::with_capacity(THREADS);
        for tid in 0..THREADS {
            let b = Arc::clone(&barrier);
            let p = Arc::clone(&pool);
            handles.push(thread::spawn(move || {
                b.wait();
                for i in 0..OPS {
                    let _ = p.peek_shard_phys((tid + i) & (ZERO_PAGE_POOL_SHARDS - 1));
                    let _ = p.len();
                    if let Some(frame) = p.pop() {
                        assert!(p.push(frame));
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("worker panicked");
        }
        let after = snapshot_lock_stats();
        let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
        assert_eq!(spin, 0, "ZeroPagePool 8-thread stress must take 0 spin locks");
        assert!(rw_read > 0, "expected shared rw_read activity");
        assert!(rw_write > 0, "expected rw_write activity for pop/push");

        assert_eq!(pool.len(), 128);
        assert_eq!(pool.shard_lens().iter().sum::<usize>(), 128);
        while let Some(f) = pool.pop() {
            drop(f);
        }
        assert!(pool.is_empty());
    });
}

#[test]
fn immutable_ro_hw_pool_8_thread_rwlock_push_peek_drain_zero_spin_delta() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const THREADS: usize = 8;
    const FRAMES_PER_THREAD: usize = 24;
    const TOTAL_FRAMES: usize = THREADS * FRAMES_PER_THREAD;

    with_host_frame_arena(TOTAL_FRAMES + 256, || {
        let _ = immutable_ro_hw_pool_drain_all();
        let base_total = immutable_ro_frame_pool_count();

        // Pre-allocate frames so lock_deltas measures only IMMUTABLE_RO_HW_POOL operations.
        let mut per_thread_frames = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            let mut batch = Vec::with_capacity(FRAMES_PER_THREAD);
            for _ in 0..FRAMES_PER_THREAD {
                batch.push(alloc_frame().expect("pre-alloc frame"));
            }
            per_thread_frames.push(batch);
        }

        let barrier = Arc::new(Barrier::new(THREADS));
        let before = snapshot_lock_stats();
        let mut handles = Vec::with_capacity(THREADS);
        for (tid, frames) in per_thread_frames.into_iter().enumerate() {
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                let mut pas = Vec::with_capacity(FRAMES_PER_THREAD);
                for (i, frame) in frames.into_iter().enumerate() {
                    let pa = if ((tid + i) & 1) == 0 {
                        immutable_ro_hw_pool_push(frame)
                    } else {
                        immutable_ro_hw_pool_push_hashed(frame)
                    };
                    let _ = immutable_ro_hw_pool_shard_peek_phys(
                        immutable_ro_hw_pool_shard_index_for_phys(pa),
                    );
                    let _ = immutable_ro_hw_pool_shard_lens();
                    pas.push(pa);
                }
                pas
            }));
        }

        let mut expected_pas = BTreeSet::new();
        for h in handles {
            for pa in h.join().expect("worker panicked") {
                assert!(expected_pas.insert(pa));
            }
        }
        let after = snapshot_lock_stats();
        let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
        assert_eq!(spin, 0, "IMMUTABLE_RO_HW_POOL 8-thread stress must take 0 spin locks");
        assert!(rw_read > 0, "expected shared rw_read activity");
        assert!(rw_write >= TOTAL_FRAMES as u64);

        assert_eq!(immutable_ro_hw_pool_count(), TOTAL_FRAMES);
        assert_eq!(immutable_ro_frame_pool_count(), base_total + TOTAL_FRAMES);
        let drained = immutable_ro_hw_pool_drain_all();
        assert_eq!(drained.len(), TOTAL_FRAMES);
        let drained_pas: BTreeSet<u64> = drained.iter().map(|f| f.phys_addr()).collect();
        assert_eq!(drained_pas, expected_pas);
        assert_eq!(immutable_ro_hw_pool_count(), 0);
        assert_eq!(immutable_ro_frame_pool_count(), base_total);
        drop(drained);
    });
}
