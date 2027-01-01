#![forbid(unsafe_code)]

use rxnu_hal::mm::{alloc_frame, with_host_frame_arena};
use rxnu_mach::vm::{ZeroPagePool, ZERO_PAGE_POOL_SHARDS};
use rxnu_mach::voucher::IpcVoucherObject;
use rxnu_mach::voucher_consts::MACH_VOUCHER_ATTR_KEY_USER_DATA;
use rxnu_mach::{IpcPort, KObjectOps, KernelObject};
use std::collections::BTreeMap;
use std::sync::{Arc, Barrier};

#[test]
fn test_zero_page_pool_16_shard_64b_alignment_and_capacity() {
    assert_eq!(ZERO_PAGE_POOL_SHARDS, 16);
    assert_eq!(ZeroPagePool::shard_align(), 64);
    let stride = ZeroPagePool::shard_size();
    assert!(stride >= 64 && stride % 64 == 0);

    let pool = ZeroPagePool::with_total_capacity(128);
    assert_eq!(pool.capacity(), 128);
    assert_eq!(pool.per_shard_capacity(), 8);
    assert!(pool.is_empty());

    let addrs = pool.shard_addrs();
    for (idx, &addr) in addrs.iter().enumerate() {
        assert_eq!(addr % 64, 0, "shard {idx} not 64B-aligned: {addr:#x}");
        if idx > 0 {
            assert_eq!(addr - addrs[idx - 1], stride);
        }
    }
}

#[test]
fn test_zero_page_pool_8_thread_concurrent_push_pop() {
    const THREADS: usize = 8;
    const OPS: usize = 64;
    let pool = Arc::new(ZeroPagePool::with_total_capacity(256));

    with_host_frame_arena(512, || {
        let added = pool.refill(128, || alloc_frame().ok());
        assert_eq!(added, 128);
        assert_eq!(pool.len(), 128);

        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            let b = Arc::clone(&barrier);
            let p = Arc::clone(&pool);
            handles.push(std::thread::spawn(move || {
                b.wait();
                for _ in 0..OPS {
                    if let Some(frame) = p.pop() {
                        assert!(p.push(frame));
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("worker panicked");
        }
        assert_eq!(pool.len(), 128);
        assert_eq!(pool.shard_lens().iter().sum::<usize>(), 128);
        while let Some(frame) = pool.pop() {
            drop(frame);
        }
        assert!(pool.is_empty());
    });
}

#[test]
fn test_mach_voucher_cached_port_rwlock_8_thread_stress() {
    let mut attrs = BTreeMap::new();
    attrs.insert(MACH_VOUCHER_ATTR_KEY_USER_DATA, 0xCAFE_BABEu64.to_le_bytes().to_vec());
    let voucher = Arc::new(IpcVoucherObject::new(9001, 0x1234, attrs, None));
    assert!(voucher.lookup_cached_port().is_none());

    let pinned = voucher.get_or_init_cached_port(|| {
        let kobj: Arc<dyn KObjectOps> = Arc::<IpcVoucherObject>::clone(&voucher);
        IpcPort::new_kobject(KernelObject::IoService(kobj))
    });
    let expected_ptr = Arc::as_ptr(&pinned) as usize;

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let b = Arc::clone(&barrier);
        let v = Arc::clone(&voucher);
        handles.push(std::thread::spawn(move || {
            b.wait();
            for _ in 0..200 {
                let port = v.get_or_init_cached_port(|| {
                    let kobj: Arc<dyn KObjectOps> = Arc::<IpcVoucherObject>::clone(&v);
                    IpcPort::new_kobject(KernelObject::IoService(kobj))
                });
                assert_eq!(Arc::as_ptr(&port) as usize, expected_ptr);
            }
        }));
    }
    for h in handles {
        h.join().expect("worker panicked");
    }
    drop(pinned);
    assert!(voucher.lookup_cached_port().is_none());
    let replacement = voucher.get_or_init_cached_port(|| {
        let kobj: Arc<dyn KObjectOps> = Arc::<IpcVoucherObject>::clone(&voucher);
        IpcPort::new_kobject(KernelObject::IoService(kobj))
    });
    assert!(voucher.lookup_cached_port().is_some());
    drop(replacement);
}
