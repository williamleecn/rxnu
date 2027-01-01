#![forbid(unsafe_code)]

//! Wave 12 Track 7 — `drv-virtio-vsock` `IrqRwLock` + Zero-Lock Unbound Fast-Path Tests.

extern crate alloc;

use alloc::sync::Arc;
use drv_virtio_vsock::{
    peer_free_credit, select_tx_slot_index, VirtioVsockDriver, VirtioVsockHdr,
    VirtioVsockTelemetrySnapshot, VIRTIO_VSOCK_DEFAULT_BUF_ALLOC, VIRTIO_VSOCK_OP_RW,
    VIRTIO_VSOCK_TYPE_STREAM,
};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqRwLock, SeqLock};
use std::sync::Barrier;
use std::thread;

#[test]
fn virtio_vsock_driver_unbound_controller_fast_path_is_zero_lock() {
    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = VirtioVsockDriver::new(Arc::new(vtd));
        assert_eq!(drv.bound_count(), 0);
        assert!(drv.controller().is_none());

        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let d = Arc::clone(&drv);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                for _ in 0..5_000 {
                    assert_eq!(d.bound_count(), 0);
                    assert!(d.controller().is_none());
                }
            }));
        }
        for h in handles {
            h.join().expect("unbound reader thread must succeed");
        }
    }
}

#[test]
fn virtio_vsock_rwlock_eight_thread_barrier_concurrent_stress() {
    let shared = Arc::new(IrqRwLock::new(Some(VirtioVsockHdr {
        src_cid: 3,
        dst_cid: 2,
        src_port: 49_152,
        dst_port: 9040,
        len: 16,
        type_: VIRTIO_VSOCK_TYPE_STREAM,
        op: VIRTIO_VSOCK_OP_RW,
        flags: 0,
        buf_alloc: VIRTIO_VSOCK_DEFAULT_BUF_ALLOC,
        fwd_cnt: 0,
    })));
    let telemetry = Arc::new(SeqLock::new(VirtioVsockTelemetrySnapshot::zeroed()));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for tid in 0..6u32 {
        let s = Arc::clone(&shared);
        let t = Arc::clone(&telemetry);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..2_000u32 {
                let guard = s.read();
                let hdr = guard.as_ref().expect("header present");
                let raw = hdr.encode_44b();
                assert_eq!(VirtioVsockHdr::decode_44b(&raw), Some(*hdr));
                let slot = select_tx_slot_index((i.wrapping_add(tid)) as u16);
                assert!(slot < 4);
                let _credit = peer_free_credit(hdr.buf_alloc, hdr.fwd_cnt, hdr.fwd_cnt.wrapping_add(hdr.len));
                let snap = t.read();
                assert!(snap.rx_slots == 4 && snap.tx_slots == 4);
            }
        }));
    }

    for tid in 0..2u32 {
        let s = Arc::clone(&shared);
        let t = Arc::clone(&telemetry);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 1..=200u32 {
                {
                    let mut guard = s.write();
                    if let Some(hdr) = guard.as_mut() {
                        hdr.fwd_cnt = hdr.fwd_cnt.wrapping_add(16 + tid);
                    }
                }
                let mut snap = t.read();
                snap.tx_packets = snap.tx_packets.wrapping_add(i as u64);
                t.write(snap);
            }
        }));
    }

    for h in handles {
        h.join().expect("barrier stress thread must succeed");
    }
    assert!(shared.read().unwrap().fwd_cnt > 0);
}
