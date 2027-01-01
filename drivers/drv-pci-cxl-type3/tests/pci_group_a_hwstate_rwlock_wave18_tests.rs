#![forbid(unsafe_code)]

//! Wave 18 Track 5 Integration Tests:
//! `PciCxlType3Controller` `IrqRwLock<CxlType3HwState>` shared `.read()` scalability,
//! zero-`IrqSpinLock` pure reader paths, 8-thread concurrent read/write integrity,
//! and lock-free `SeqLock<CxlType3Telemetry>` inspection.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use drv_pci_cxl_type3::{
    CXL_MBOX_OP_IDENTIFY_MEMDEV, CXL_MB_REG_BASE_OFFSET, CXL_MEMDEV_STS_OFFSET,
    CXL_TYPE3_DMA_PAGES, CXL_TYPE3_SECONDARY_BUS_DEFAULT, PciCxlType3Controller,
};
use rio_kit::ServiceInstance;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_osserialize::PropMap;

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

fn new_sim_ctrl() -> Arc<PciCxlType3Controller> {
    PciCxlType3Controller::from_simulated_for_test(CXL_TYPE3_SECONDARY_BUS_DEFAULT)
        .expect("simulated CXL Type-3 controller should initialize")
}

#[test]
fn cxl_pure_readers_take_shared_rw_read_and_zero_spin() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();
    let mut mbox_out = [0u8; 64];

    let before = snapshot_lock_stats();
    let _ = ctrl.lsa_size_bytes();
    let bar2_len = ctrl.bar2_len_bytes();
    let fsts = ctrl.last_vtd_fsts();
    let id = ctrl.last_identify();
    let _cdat = ctrl.last_cdat_summary();
    let addrs = ctrl.page_bus_addrs();
    let sts = ctrl.read_reg_u32(CXL_MEMDEV_STS_OFFSET).expect("read memdev sts");
    let _cap = ctrl.read_reg_u64(0).expect("read cap array");
    let id_dma = ctrl.read_identify_dma_mirror().expect("read identify dma");
    let _cdat_dma = ctrl.read_cdat_dma_mirror().expect("read cdat dma");
    let got_out = ctrl.read_mbox_out_dma_mirror(&mut mbox_out).expect("read mbox out");
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0, "pure readers must not touch IrqSpinLock");
    assert_eq!(rw_write, 0, "pure readers must not take IrqRwLock::write");
    assert!(rw_read >= 11, "expected >=11 shared rw_read acquisitions, got {rw_read}");
    assert!(bar2_len > 0);
    assert_eq!(fsts, 0);
    assert_eq!(addrs.len(), CXL_TYPE3_DMA_PAGES);
    assert_eq!(id.total_capacity, id_dma.total_capacity);
    assert_eq!(got_out, mbox_out.len());
    let _ = sts;
}

#[test]
fn cxl_seqlock_telemetry_readers_take_zero_locks() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();

    let before = snapshot_lock_stats();
    let bus = ctrl.pci_bus_number();
    let mem_mb = ctrl.total_mem_mb();
    let mem_bytes = ctrl.total_mem_bytes();
    let lsa_kb = ctrl.lsa_size_kb();
    let sn = ctrl.serial_number();
    let iova = ctrl.dma_iova_base();
    let dom = ctrl.vtd_domain_id();
    let snap = ctrl.telemetry_snapshot();
    let info = ctrl.controller_info();
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0);
    assert_eq!(rw_read, 0);
    assert_eq!(rw_write, 0);
    assert_eq!(bus, info.0);
    assert_eq!(mem_mb, info.1);
    assert_eq!(lsa_kb, info.2);
    assert_eq!(sn, info.3);
    assert_eq!(iova, info.4);
    assert_eq!(mem_bytes, snap.total_mem_bytes);
    assert_eq!(dom, snap.vtd_domain_id);
}

#[test]
fn cxl_eight_thread_concurrent_shared_reads_succeed() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();
    let expected_len = ctrl.bar2_len_bytes();
    let expected_addrs = ctrl.page_bus_addrs();
    let expected_lsa = ctrl.lsa_size_bytes();

    let threads = 8;
    let iters = 200;
    let barrier = Arc::new(Barrier::new(threads));

    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..iters {
                assert_eq!(c.bar2_len_bytes(), expected_len);
                assert_eq!(c.page_bus_addrs(), expected_addrs);
                assert_eq!(c.lsa_size_bytes(), expected_lsa);
                assert_eq!(c.last_vtd_fsts(), 0);
                let _ = c.read_reg_u32(CXL_MB_REG_BASE_OFFSET).expect("read mb reg");
                let _ = c.read_identify_dma_mirror().expect("read identify dma");
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread should succeed");
    }
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0, "8-thread pure readers must have spin == 0");
    assert_eq!(rw_write, 0, "8-thread pure readers must have rw_write == 0");
    assert!(after.rw_read_fast > before.rw_read_fast, "rw_read_fast must increase");
    assert!(rw_read >= (threads * iters * 6) as u64);
}

#[test]
fn cxl_mailbox_write_updates_telemetry_and_preserves_reader_state() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();
    let seq_before = ctrl.telemetry_sequence();
    let cmds_before = ctrl.telemetry_snapshot().mbox_commands;

    let before = snapshot_lock_stats();
    let mut out_buf = [0u8; 64];
    let (ret, out_len, cap_bytes) = ctrl
        .submit_mailbox_payload(CXL_MBOX_OP_IDENTIFY_MEMDEV, &[], &mut out_buf)
        .expect("identify mailbox command should succeed");
    let after = snapshot_lock_stats();

    let (spin, _rw_read, rw_write) = lock_deltas(&before, &after);
    assert!(rw_write >= 1, "mailbox write must acquire IrqRwLock::write");
    assert!(spin <= 1, "expected at most 1 internal SeqLock::write spin lock, got {spin}");
    assert_eq!(ret, 0);
    assert!(out_len > 0);
    assert!(cap_bytes > 0);
    assert!(ctrl.telemetry_sequence() > seq_before);
    assert_eq!(ctrl.telemetry_snapshot().mbox_commands, cmds_before + 1);
    assert_eq!(ctrl.last_vtd_fsts(), 0);
}

#[test]
fn cxl_eight_thread_mixed_read_and_write_integrity() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();
    let base_cmds = ctrl.telemetry_snapshot().mbox_commands;
    let total_threads = 8;
    let barrier = Arc::new(Barrier::new(total_threads));

    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(total_threads);
    for tid in 0..total_threads {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            if tid == 0 {
                for _ in 0..25 {
                    let (ret, out_len, _) = c
                        .probe_mailbox_command(CXL_MBOX_OP_IDENTIFY_MEMDEV, 0)
                        .expect("writer mailbox command");
                    assert_eq!(ret, 0);
                    assert!(out_len > 0);
                }
            } else {
                for _ in 0..100 {
                    let id = c.last_identify();
                    let id_dma = c.read_identify_dma_mirror().expect("identify dma");
                    assert_eq!(id.total_capacity, id_dma.total_capacity);
                    assert_eq!(c.last_vtd_fsts(), 0);
                    let _ = c.read_reg_u32(CXL_MEMDEV_STS_OFFSET).expect("memdev sts");
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("mixed thread should succeed");
    }
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert!(rw_read > 0, "reader threads must acquire shared read locks");
    assert!(rw_write >= 25, "writer thread must acquire write locks");
    assert!(spin <= 25, "expected at most 1 internal SeqLock::write spin lock per write, got {spin}");
    assert_eq!(ctrl.telemetry_snapshot().mbox_commands, base_cmds + 25);
}

#[test]
fn cxl_export_properties_and_summary_take_zero_locks() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();
    let mut props = PropMap::new();

    let before = snapshot_lock_stats();
    ctrl.export_properties(&mut props);
    let summary = ctrl.format_summary();
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0);
    assert_eq!(rw_read, 0);
    assert_eq!(rw_write, 0);
    assert!(summary.contains("online=1"));
    assert!(props.get("IOClass").is_some());
}
