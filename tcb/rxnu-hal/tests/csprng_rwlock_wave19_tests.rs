#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_hal::csprng::{
    csprng_shard_align, csprng_shard_count, csprng_shard_is_seeded, csprng_shard_reseed_epoch,
    csprng_u64, external_hw_entropy_stats, fill_csprng_bytes, mix_external_hw_entropy,
};
use rxnu_hal::sync::snapshot_lock_stats;

#[test]
fn wave19_csprng_shard_alignment_and_count() {
    let align = csprng_shard_align();
    assert_eq!(align, 64, "CsprngShard must be 64-byte cache-line aligned");
    assert!(align.is_power_of_two());
    assert_eq!(csprng_shard_count(), 64, "expected 64 CSPRNG shards");
}

#[test]
fn wave19_csprng_concurrent_shared_read_epoch_and_seeded() {
    // Ensure at least one shard is seeded so we observe mixed/seeded state too.
    let mut warmup = [0u8; 16];
    fill_csprng_bytes(&mut warmup);

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8usize {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut sum = 0u64;
            let mut seeded_seen = 0usize;
            for iter in 0..64usize {
                let idx = (tid * 8 + iter) & (csprng_shard_count() - 1);
                let epoch = csprng_shard_reseed_epoch(idx);
                let seeded = csprng_shard_is_seeded(idx);
                sum = sum.wrapping_add(epoch);
                if seeded {
                    seeded_seen += 1;
                }
            }
            (sum, seeded_seen)
        }));
    }

    for h in handles {
        let _ = h.join().expect("reader thread panicked");
    }
    let after = snapshot_lock_stats();

    assert_eq!(
        after.spin_fast - before.spin_fast,
        0,
        "CSPRNG shared reads must not acquire IrqSpinLock"
    );
    assert_eq!(
        after.spin_contended - before.spin_contended,
        0,
        "CSPRNG shared reads must not contend on IrqSpinLock"
    );
    assert_eq!(
        after.spin_try_fails - before.spin_try_fails,
        0,
        "CSPRNG shared reads must not touch IrqSpinLock::try_lock"
    );
    assert!(
        after.rw_read_fast - before.rw_read_fast > 0,
        "expected IrqRwLock rw_read_fast delta > 0 for shared epoch/seeded queries"
    );
}

#[test]
fn wave19_csprng_concurrent_fill_unique_and_zero_spinlock() {
    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut blocks = Vec::with_capacity(32);
            for _ in 0..32 {
                let mut buf = [0u8; 64];
                fill_csprng_bytes(&mut buf);
                assert!(buf.iter().any(|&x| x != 0), "CSPRNG block must be non-zero");
                blocks.push(buf);
            }
            blocks
        }));
    }

    let mut seen = HashSet::new();
    let mut total = 0usize;
    for h in handles {
        for blk in h.join().expect("worker thread panicked") {
            assert!(seen.insert(blk), "duplicate 64-byte CSPRNG block observed");
            total += 1;
        }
    }
    let after = snapshot_lock_stats();

    assert_eq!(total, 256);
    assert_eq!(
        after.spin_fast - before.spin_fast,
        0,
        "CSPRNG fill_csprng_bytes must not acquire IrqSpinLock"
    );
    assert_eq!(
        after.spin_contended - before.spin_contended,
        0,
        "CSPRNG fill_csprng_bytes must not contend on IrqSpinLock"
    );
    assert_eq!(
        after.spin_try_fails - before.spin_try_fails,
        0,
        "CSPRNG fill_csprng_bytes must not touch IrqSpinLock::try_lock"
    );
    assert!(
        (after.rw_write_fast - before.rw_write_fast)
            + (after.rw_write_contended - before.rw_write_contended)
            > 0,
        "expected IrqRwLock write activity during concurrent fill_csprng_bytes"
    );
}

#[test]
fn wave19_csprng_external_seed_advances_all_shard_epochs() {
    let shards = csprng_shard_count();
    let epochs_before: Vec<u64> = (0..shards).map(csprng_shard_reseed_epoch).collect();
    let (reseeds_before, bytes_before) = external_hw_entropy_stats();

    let mut pre = [0u8; 32];
    fill_csprng_bytes(&mut pre);

    let seed = [
        0xD1u8, 0xB5, 0x4A, 0x32, 0xD1, 0x92, 0xED, 0x03, 0x9E, 0x37, 0x79, 0xB9, 0x7F, 0x4A,
        0x7C, 0x15,
    ];
    mix_external_hw_entropy(&seed);

    let (reseeds_after, bytes_after) = external_hw_entropy_stats();
    assert!(reseeds_after >= reseeds_before + 1);
    assert!(bytes_after >= bytes_before + seed.len() as u64);

    for i in 0..shards {
        assert!(
            csprng_shard_is_seeded(i),
            "shard {i} must be seeded after external entropy mix"
        );
        assert!(
            csprng_shard_reseed_epoch(i) > epochs_before[i],
            "shard {i} reseed_epoch must advance after external entropy mix"
        );
    }

    let mut post = [0u8; 32];
    fill_csprng_bytes(&mut post);
    assert_ne!(pre, post, "CSPRNG stream must diverge after external reseed");
}

#[test]
fn wave19_csprng_empty_ops_are_noops_and_u64_advances() {
    let (reseeds_before, bytes_before) = external_hw_entropy_stats();
    let mut empty = [];
    fill_csprng_bytes(&mut empty);
    mix_external_hw_entropy(&[]);
    let (reseeds_after, bytes_after) = external_hw_entropy_stats();

    assert_eq!(reseeds_after, reseeds_before);
    assert_eq!(bytes_after, bytes_before);
    assert_ne!(csprng_u64(), csprng_u64());
}
