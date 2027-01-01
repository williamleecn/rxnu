#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::thread;

use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::vm::{
    immutable_ro_sim_pool_active_count, immutable_ro_sim_pool_clear, immutable_ro_sim_pool_get,
    immutable_ro_sim_pool_insert, immutable_ro_sim_pool_shard_addrs,
    immutable_ro_sim_pool_shard_align, immutable_ro_sim_pool_shard_count,
    immutable_ro_sim_pool_shard_index_for_key, immutable_ro_sim_pool_shard_size,
    RO_SIM_POOL_SHARDS,
};

static POOL_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn ro_sim_pool_is_16_shard_64b_aligned() {
    assert_eq!(RO_SIM_POOL_SHARDS, 16);
    assert_eq!(immutable_ro_sim_pool_shard_count(), 16);
    assert_eq!(immutable_ro_sim_pool_shard_align(), 64);
    assert_eq!(immutable_ro_sim_pool_shard_size() % 64, 0);

    let addrs = immutable_ro_sim_pool_shard_addrs();
    assert_eq!(addrs.len(), 16);
    let mut unique = BTreeSet::new();
    for addr in addrs {
        assert_eq!(addr % 64, 0, "shard addr {addr:#x} must be 64B aligned");
        assert!(unique.insert(addr), "shard addr {addr:#x} must be unique");
    }
}

#[test]
fn ro_sim_pool_splitmix64_distributes_across_all_shards() {
    let mut seen = BTreeSet::new();
    for i in 0u64..512 {
        let key = 0x0000_7000_0000_0000u64 + i * (PAGE_SIZE as u64);
        let idx = immutable_ro_sim_pool_shard_index_for_key(key);
        assert!(idx < RO_SIM_POOL_SHARDS);
        seen.insert(idx);
    }
    assert_eq!(seen.len(), RO_SIM_POOL_SHARDS);
}

#[test]
fn ro_sim_pool_insert_get_idempotent_and_clear() {
    let _guard = POOL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    immutable_ro_sim_pool_clear();
    assert_eq!(immutable_ro_sim_pool_active_count(), 0);
    // Clearing when empty must be a 0-lock no-op.
    immutable_ro_sim_pool_clear();
    assert_eq!(immutable_ro_sim_pool_active_count(), 0);

    let k1 = 0x0000_6100_0000_0000u64;
    let k2 = 0x0000_6100_0000_1000u64;
    let p1 = Arc::new([0xAAu8; PAGE_SIZE]);
    let p1_dup = Arc::new([0xBBu8; PAGE_SIZE]);
    let p2 = Arc::new([0xCCu8; PAGE_SIZE]);

    let r1 = immutable_ro_sim_pool_insert(k1, Arc::clone(&p1));
    assert!(Arc::ptr_eq(&r1, &p1));
    assert_eq!(immutable_ro_sim_pool_active_count(), 1);

    // Repeat insert hits .read() fast-path and keeps original Arc.
    let r1_dup = immutable_ro_sim_pool_insert(k1, p1_dup);
    assert!(Arc::ptr_eq(&r1_dup, &p1));
    assert_eq!(immutable_ro_sim_pool_active_count(), 1);

    let r2 = immutable_ro_sim_pool_insert(k2, Arc::clone(&p2));
    assert!(Arc::ptr_eq(&r2, &p2));
    assert_eq!(immutable_ro_sim_pool_active_count(), 2);

    assert_eq!(immutable_ro_sim_pool_get(k1).unwrap()[0], 0xAA);
    assert_eq!(immutable_ro_sim_pool_get(k2).unwrap()[0], 0xCC);
    assert!(immutable_ro_sim_pool_get(0x0000_6100_0000_2000u64).is_none());

    immutable_ro_sim_pool_clear();
    assert_eq!(immutable_ro_sim_pool_active_count(), 0);
    assert!(immutable_ro_sim_pool_get(k1).is_none());
}

#[test]
fn ro_sim_pool_concurrent_readers_and_writers() {
    let _guard = POOL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    immutable_ro_sim_pool_clear();
    let base = 0x0000_6200_0000_0000u64;
    let pages = 64u64;
    for i in 0..pages {
        let b = (i as u8).wrapping_mul(3).wrapping_add(1);
        immutable_ro_sim_pool_insert(base + i * (PAGE_SIZE as u64), Arc::new([b; PAGE_SIZE]));
    }

    let handles: Vec<_> = (0..4)
        .map(|t| {
            thread::spawn(move || {
                for round in 0..64u64 {
                    let i = (round + t) % pages;
                    let key = base + i * (PAGE_SIZE as u64);
                    let expected = (i as u8).wrapping_mul(3).wrapping_add(1);
                    let got = immutable_ro_sim_pool_get(key).expect("page must be present");
                    assert_eq!(got[0], expected);
                    assert_eq!(got[PAGE_SIZE - 1], expected);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    immutable_ro_sim_pool_clear();
}
