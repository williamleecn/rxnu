#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use drv_virtio_blk::{
    decode_virtio_blk_outhdr, encode_virtio_blk_outhdr, plan_sector_chunks, VirtioBlkDriver,
    VIRTIO_BLK_MAX_BATCH_SECTORS, VIRTIO_BLK_T_IN,
};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::IrqRwLock;
use std::thread;

#[test]
fn virtio_blk_driver_unbound_controller_fast_path_is_lock_free() {
    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = VirtioBlkDriver::new(Arc::new(vtd));
        assert_eq!(drv.bound_count(), 0);
        assert!(drv.controller().is_none());

        let mut handles = Vec::new();
        for _ in 0..4 {
            let d = Arc::clone(&drv);
            handles.push(thread::spawn(move || {
                for _ in 0..5_000 {
                    assert_eq!(d.bound_count(), 0);
                    assert!(d.controller().is_none());
                }
            }));
        }
        for h in handles {
            h.join().expect("reader thread must succeed");
        }
    }
}

#[test]
fn virtio_blk_rwlock_concurrent_readers_and_chunk_planning() {
    let shared = Arc::new(IrqRwLock::new((0usize, 4096u64)));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let s = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            for _ in 0..2_000 {
                let g = s.read();
                let chunks = plan_sector_chunks(0, g.1, 128 * 512, VIRTIO_BLK_MAX_BATCH_SECTORS)
                    .expect("valid plan");
                assert_eq!(chunks.len(), 2);
                let hdr = encode_virtio_blk_outhdr(VIRTIO_BLK_T_IN, 0, chunks[0].0);
                assert_eq!(decode_virtio_blk_outhdr(&hdr).0, VIRTIO_BLK_T_IN);
            }
        }));
    }
    let w = Arc::clone(&shared);
    handles.push(thread::spawn(move || {
        for i in 1..=200usize {
            let mut g = w.write();
            g.0 = i;
        }
    }));
    for h in handles {
        h.join().expect("thread must succeed");
    }
    assert_eq!(shared.read().0, 200);
}
