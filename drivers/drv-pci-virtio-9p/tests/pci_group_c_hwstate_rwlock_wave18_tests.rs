//! Wave 18 Track 7 — PCI Drivers Group C `IrqRwLock` Zero-`IrqSpinLock` Verification Suite.
//!
//! Verifies 8-thread concurrent shared `.read()` scaling (`rw_read_fast > 0`, pure reader
//! `spin_fast == 0`), read/write state integrity, and DMA mirror consistency on
//! `PciVirtio9pController`'s upgraded `IrqRwLock<Virtio9pHwState>`.

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use drv_pci_virtio_9p::{
    PciVirtio9pController, P9_DEFAULT_MSIZE, VIRTIO_9P_DMA_PAGES,
    VIRTIO_9P_PROBE_OP_ATTACH_CLUNK, VIRTIO_9P_PROBE_OP_TVERSION,
};
use rxnu_hal::sync::snapshot_lock_stats;
use std::sync::{Barrier, Mutex};
use std::thread;

static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn make_sim_controller() -> Arc<PciVirtio9pController> {
    PciVirtio9pController::from_simulated_for_test(8)
        .expect("simulated virtio-9p controller init must succeed")
}

#[test]
fn hwstate_rwlock_pure_readers_zero_spin_fast() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = make_sim_controller();
    let expected_addrs = ctrl.page_bus_addrs();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    let before = snapshot_lock_stats();
    for _ in 0..8 {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..500 {
                assert!(!c.is_compact_4k_mmio());
                assert_eq!(c.last_vtd_fsts(), 0);
                assert_eq!(c.page_bus_addrs(), expected_addrs);
                let _ = c.read_config_dma_mirror().expect("config mirror");
                let _ = c.read_last_req_header_dma().expect("req header mirror");
                let _ = c.read_last_resp_header_dma().expect("resp header mirror");
            }
        }));
    }

    for h in handles {
        h.join().expect("reader thread must succeed");
    }
    let after = snapshot_lock_stats();
    assert!(
        after.rw_read_fast > before.rw_read_fast,
        "expected rw_read_fast to increase: before={} after={}",
        before.rw_read_fast,
        after.rw_read_fast
    );
    assert_eq!(
        after.spin_fast, before.spin_fast,
        "pure reader path must not touch IrqSpinLock: before={} after={}",
        before.spin_fast, after.spin_fast
    );
}

#[test]
fn hwstate_rwlock_eight_thread_mixed_read_write_integrity() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = make_sim_controller();
    let initial_rpcs = ctrl.completed_rpcs();
    let expected_addrs = ctrl.page_bus_addrs();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    let before = snapshot_lock_stats();
    for tid in 0..8usize {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            if tid == 0 {
                for i in 0..16u32 {
                    let op = if i % 2 == 0 {
                        VIRTIO_9P_PROBE_OP_TVERSION
                    } else {
                        VIRTIO_9P_PROBE_OP_ATTACH_CLUNK
                    };
                    let (msize, rpcs, _digest) = c
                        .submit_rpc_probe(op, P9_DEFAULT_MSIZE, u64::from(i) + 1)
                        .expect("rpc probe must succeed");
                    assert!(rpcs >= initial_rpcs);
                    assert!(msize > 0);
                }
            } else {
                for _ in 0..400 {
                    assert_eq!(c.last_vtd_fsts(), 0);
                    assert_eq!(c.page_bus_addrs(), expected_addrs);
                    let req = c.read_last_req_header_dma().expect("req mirror");
                    let resp = c.read_last_resp_header_dma().expect("resp mirror");
                    assert!(req.size > 0);
                    assert!(resp.size > 0);
                    assert_eq!(c.telemetry_sequence() % 2, 0);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("mixed thread must succeed");
    }
    let after = snapshot_lock_stats();
    assert!(
        after.rw_read_fast + after.rw_read_contended
            > before.rw_read_fast + before.rw_read_contended
    );
    assert!(
        after.rw_write_fast + after.rw_write_contended
            > before.rw_write_fast + before.rw_write_contended
    );
    // 8 * 1 (Tversion) + 8 * 3 (Tversion + Tattach + Tclunk) = 32 RPCs added.
    assert!(ctrl.completed_rpcs() >= initial_rpcs + 16);
    assert_eq!(ctrl.last_vtd_fsts(), 0);
}

#[test]
fn hwstate_rwlock_page_bus_addrs_and_config_dma_mirror_invariant() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = make_sim_controller();
    let baseline_addrs: [u64; VIRTIO_9P_DMA_PAGES] = ctrl.page_bus_addrs();
    let baseline_cfg = ctrl.read_config_dma_mirror().expect("baseline config mirror");
    assert!(baseline_addrs.iter().all(|&a| a != 0));

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..250 {
                assert_eq!(c.page_bus_addrs(), baseline_addrs);
                let cfg = c.read_config_dma_mirror().expect("config mirror");
                assert_eq!(cfg.tag_len, baseline_cfg.tag_len);
                assert_eq!(cfg.mount_tag, baseline_cfg.mount_tag);
            }
        }));
    }
    for h in handles {
        h.join().expect("invariant reader must succeed");
    }
}

#[test]
fn hwstate_rwlock_read_path_does_not_take_write_lock() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = make_sim_controller();
    let before = snapshot_lock_stats();
    for _ in 0..2_000 {
        let _ = ctrl.is_compact_4k_mmio();
        let _ = ctrl.last_vtd_fsts();
        let _ = ctrl.page_bus_addrs();
        let _ = ctrl.read_config_dma_mirror().expect("cfg mirror");
    }
    let after = snapshot_lock_stats();
    assert!(after.rw_read_fast >= before.rw_read_fast + 8_000);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
    assert_eq!(after.spin_fast, before.spin_fast);
}

#[test]
fn hwstate_rwlock_simulated_rpc_probe_seq_and_dma_mirror_consistency() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = make_sim_controller();
    let r0 = ctrl.completed_rpcs();
    let seq0 = ctrl.telemetry_sequence();
    assert_eq!(seq0 % 2, 0);

    let (msize1, r1, _) = ctrl
        .submit_rpc_probe(VIRTIO_9P_PROBE_OP_TVERSION, P9_DEFAULT_MSIZE, 0x11)
        .expect("op1 tversion");
    assert!(r1 > r0);
    assert!(msize1 > 0);
    let seq1 = ctrl.telemetry_sequence();
    assert_eq!(seq1 % 2, 0);
    assert!(seq1 > seq0);

    let (msize2, r2, _) = ctrl
        .submit_rpc_probe(VIRTIO_9P_PROBE_OP_ATTACH_CLUNK, P9_DEFAULT_MSIZE, 0x22)
        .expect("op2 attach/clunk");
    assert!(r2 > r1);
    assert_eq!(msize2, msize1);
    assert_eq!(ctrl.telemetry_sequence() % 2, 0);
    assert_eq!(ctrl.last_vtd_fsts(), 0);

    let req = ctrl.read_last_req_header_dma().expect("req header");
    let resp = ctrl.read_last_resp_header_dma().expect("resp header");
    assert!(req.size > 0);
    assert!(resp.size > 0);
}
