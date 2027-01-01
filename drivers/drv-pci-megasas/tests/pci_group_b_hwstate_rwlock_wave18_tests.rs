#![forbid(unsafe_code)]

//! Wave 18 Track 6 — PCI Drivers Group B Inner `HwState` `IrqRwLock` Zero-`IrqSpinLock` Tests.
//!
//! Verifies 8-thread concurrent shared `.read()` queries on `PciMegasasController`
//! (`rw_read_fast > 0`, pure reader `spin_fast == 0`), read/write concurrency integrity,
//! DMA frame/SGE readback consistency, and write-side validation.

extern crate alloc;

use alloc::sync::Arc;
use drv_pci_megasas::{
    encode_mfi_osp0, PciMegasasController, MEGASAS_DCMD_DATA_IOVA, MEGASAS_DCMD_RING_SLOTS,
    MFI_REG_OSP0,
};
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_mach::KernReturn;
use std::sync::{Barrier, Mutex};
use std::thread;

static TEST_SERIAL: Mutex<()> = Mutex::new(());

const TEST_FW_STATE: u32 = 0xB000_0000;
const TEST_MAX_CMDS: u16 = 1008;
const TEST_MAX_SGE: u8 = 80;
const TEST_DCMD_OPCODE: u32 = 0x0201_0000;

fn new_sim_ctrl() -> Arc<PciMegasasController> {
    PciMegasasController::from_simulated_for_test(TEST_FW_STATE, TEST_MAX_CMDS, TEST_MAX_SGE)
        .expect("simulated megasas controller must initialize")
}

#[test]
fn megasas_hwstate_read_accessors_use_rw_read_zero_spin() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();
    let expected_osp0 = encode_mfi_osp0(TEST_FW_STATE, TEST_MAX_CMDS, TEST_MAX_SGE);

    let before = snapshot_lock_stats();
    for _ in 0..500 {
        assert_eq!(ctrl.last_vtd_fsts(), 0);
        assert!(ctrl.active_cmd_slot() < MEGASAS_DCMD_RING_SLOTS);
        assert_eq!(ctrl.read_reg_u32(MFI_REG_OSP0).expect("read OSP0"), expected_osp0);
        let _frame = ctrl.read_staged_dcmd_frame(0).expect("read frame 0");
        let _sge = ctrl.read_staged_sge(0).expect("read sge 0");
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.spin_contended - before.spin_contended, 0);
    assert!(
        after.rw_read_fast - before.rw_read_fast > 0,
        "expected rw_read_fast > 0 on pure reader path"
    );
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
    assert_eq!(after.rw_write_contended - before.rw_write_contended, 0);
}

#[test]
fn megasas_eight_thread_concurrent_shared_readers_zero_spin() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();
    let expected_osp0 = encode_mfi_osp0(TEST_FW_STATE, TEST_MAX_CMDS, TEST_MAX_SGE);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    let before = snapshot_lock_stats();
    for _ in 0..8 {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..1_000 {
                assert_eq!(c.last_vtd_fsts(), 0);
                let slot = c.active_cmd_slot();
                assert!(slot < MEGASAS_DCMD_RING_SLOTS);
                let osp0 = c.read_reg_u32(MFI_REG_OSP0).expect("read OSP0");
                assert_eq!(osp0, expected_osp0);
                let sge = c.read_staged_sge(0).expect("read sge 0");
                assert_eq!(sge.phys_addr, MEGASAS_DCMD_DATA_IOVA);
                let _frame = c.read_staged_dcmd_frame(0).expect("read frame 0");
            }
        }));
    }

    for h in handles {
        h.join().expect("reader thread must succeed");
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.spin_contended - before.spin_contended, 0);
    assert!(
        after.rw_read_fast - before.rw_read_fast > 0,
        "expected rw_read_fast > 0 across 8 concurrent readers"
    );
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
}

#[test]
fn megasas_eight_thread_mixed_reader_writer_state_integrity() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();
    let initial_subs = ctrl.telemetry_snapshot().dcmd_submissions;
    let writes_per_run = 64u64;
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    let before = snapshot_lock_stats();
    for tid in 0..8usize {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            if tid == 0 {
                for i in 1..=writes_per_run {
                    let opcode = TEST_DCMD_OPCODE.wrapping_add(i as u32);
                    let fw = c.submit_dcmd_probe(opcode).expect("submit dcmd probe");
                    assert_eq!(fw, TEST_FW_STATE);
                }
            } else {
                let mut prev_subs = initial_subs;
                for _ in 0..800 {
                    let snap = c.telemetry_snapshot();
                    assert!(snap.dcmd_submissions >= prev_subs);
                    assert!(snap.dcmd_submissions <= initial_subs + writes_per_run);
                    prev_subs = snap.dcmd_submissions;

                    let slot = c.active_cmd_slot();
                    assert!(slot < MEGASAS_DCMD_RING_SLOTS);
                    assert_eq!(c.last_vtd_fsts(), 0);
                    let frame = c.read_staged_dcmd_frame(slot).expect("read staged frame");
                    let _ = frame.opcode;
                    let _sge = c.read_staged_sge(slot).expect("read staged sge");
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("mixed rw thread must succeed");
    }
    let after = snapshot_lock_stats();

    // `self.state` uses IrqRwLock (0 spin); SeqLock::write accounts for exactly 1 spin_fast per call.
    assert_eq!(after.spin_fast - before.spin_fast, writes_per_run);
    assert!(
        after.rw_read_fast + after.rw_read_contended
            > before.rw_read_fast + before.rw_read_contended
    );
    assert!(
        after.rw_write_fast + after.rw_write_contended
            > before.rw_write_fast + before.rw_write_contended
    );
    assert_eq!(
        ctrl.telemetry_snapshot().dcmd_submissions,
        initial_subs + writes_per_run
    );
    assert_eq!(ctrl.telemetry_sequence() % 2, 0);
}

#[test]
fn megasas_submit_dcmd_probe_updates_rwlock_write_and_slot_sequence() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();
    let seq_before = ctrl.telemetry_sequence();
    let slot_before = ctrl.active_cmd_slot();

    let before = snapshot_lock_stats();
    let fw = ctrl.submit_dcmd_probe(TEST_DCMD_OPCODE).expect("submit dcmd");
    let after = snapshot_lock_stats();

    assert_eq!(fw, TEST_FW_STATE);
    // `self.state` uses IrqRwLock (0 spin); SeqLock::write accounts for exactly 1 spin_fast.
    assert_eq!(after.spin_fast - before.spin_fast, 1);
    assert!(after.rw_write_fast - before.rw_write_fast >= 1);
    assert_eq!(
        ctrl.active_cmd_slot(),
        (slot_before + 1) % MEGASAS_DCMD_RING_SLOTS
    );
    assert!(ctrl.telemetry_sequence() > seq_before);
    assert_eq!(ctrl.telemetry_sequence() % 2, 0);
}

#[test]
fn megasas_rejects_zero_opcode_without_locking_or_mutating() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();
    let seq_before = ctrl.telemetry_sequence();
    let subs_before = ctrl.telemetry_snapshot().dcmd_submissions;

    let before = snapshot_lock_stats();
    let err = ctrl.submit_dcmd_probe(0).unwrap_err();
    let after = snapshot_lock_stats();

    assert_eq!(err, KernReturn::InvalidArgument);
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
    assert_eq!(after.rw_read_fast - before.rw_read_fast, 0);
    assert_eq!(ctrl.telemetry_sequence(), seq_before);
    assert_eq!(ctrl.telemetry_snapshot().dcmd_submissions, subs_before);
}

#[test]
fn megasas_multi_slot_wraparound_dma_readback_integrity() {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ctrl = new_sim_ctrl();
    let start_slot = ctrl.active_cmd_slot();

    for step in 0..(MEGASAS_DCMD_RING_SLOTS + 3) {
        let opcode = TEST_DCMD_OPCODE + (step as u32) * 0x10;
        let expected_slot = (start_slot + step) % MEGASAS_DCMD_RING_SLOTS;
        assert_eq!(ctrl.active_cmd_slot(), expected_slot);
        let fw = ctrl.submit_dcmd_probe(opcode).expect("submit probe");
        assert_eq!(fw, TEST_FW_STATE);

        let frame = ctrl.read_staged_dcmd_frame(expected_slot).expect("read frame");
        assert_eq!(frame.opcode, opcode);
        let sge = ctrl.read_staged_sge(expected_slot).expect("read sge");
        assert_eq!(sge.phys_addr, MEGASAS_DCMD_DATA_IOVA);
    }

    assert_eq!(
        ctrl.read_staged_dcmd_frame(MEGASAS_DCMD_RING_SLOTS).unwrap_err(),
        KernReturn::InvalidArgument
    );
    assert_eq!(
        ctrl.read_staged_sge(MEGASAS_DCMD_RING_SLOTS).unwrap_err(),
        KernReturn::InvalidArgument
    );
}
