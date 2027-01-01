#![forbid(unsafe_code)]

//! Wave 13 Track 2 Integration Tests:
//! All 18 BSD `pci_*.rs` subsystems + `GLOBAL_VT_CONSOLE_HOOK` + `ApfsRwMount` & `ApfsStreamingMount`
//! `IrqRwLock` upgrades & zero-lock unhooked fast-paths.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::pci_cxl_type3::{has_hw_pci_cxl_type3, PciCxlType3Subsystem};
use rxnu_bsd::pci_e1000_82545em::{has_hw_pci_e1000_82545em, PciE100082545emSubsystem};
use rxnu_bsd::pci_edu::{has_hw_pci_edu, PciEduSubsystem};
use rxnu_bsd::pci_ehci::{has_hw_pci_ehci, PciEhciSubsystem};
use rxnu_bsd::pci_ehci2::{has_hw_pci_ehci2, PciEhci2Subsystem};
use rxnu_bsd::pci_i82559c::{has_hw_pci_i82559c, PciI82559cSubsystem};
use rxnu_bsd::pci_lsi53c895a::{has_hw_pci_lsi53c895a, PciLsi53c895aSubsystem};
use rxnu_bsd::pci_megasas::{has_hw_pci_megasas, PciMegasasSubsystem};
use rxnu_bsd::pci_mptsas::{has_hw_pci_mptsas, PciMptsasSubsystem};
use rxnu_bsd::pci_ohci::{has_hw_pci_ohci, PciOhciSubsystem};
use rxnu_bsd::pci_pvscsi::{has_hw_pci_pvscsi, PciPvscsiSubsystem};
use rxnu_bsd::pci_rocker::{has_hw_pci_rocker, PciRockerSubsystem};
use rxnu_bsd::pci_rtl8139::{has_hw_pci_rtl8139, PciRtl8139Subsystem};
use rxnu_bsd::pci_tulip::{has_hw_pci_tulip, PciTulipSubsystem};
use rxnu_bsd::pci_virtio_9p::{has_hw_pci_virtio_9p, PciVirtio9pSubsystem};
use rxnu_bsd::pci_virtio_mem::{has_hw_pci_virtio_mem, PciVirtioMemSubsystem};
use rxnu_bsd::pci_virtio_pmem::{has_hw_pci_virtio_pmem, PciVirtioPmemSubsystem};
use rxnu_bsd::pci_vmxnet3::{has_hw_pci_vmxnet3, PciVmxnet3Subsystem};
use rxnu_bsd::vfs::tty_sshd::{has_vt_console_hook, register_vt_console_output_hook};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn total_spin_rw_delta(before: &LockStatSnapshot, after: &LockStatSnapshot) -> (u64, u64, u64) {
    let spin = after.spin_fast.saturating_sub(before.spin_fast)
        + after.spin_contended.saturating_sub(before.spin_contended);
    let rw_read = after.rw_read_fast.saturating_sub(before.rw_read_fast)
        + after.rw_read_contended.saturating_sub(before.rw_read_contended);
    let rw_write = after.rw_write_fast.saturating_sub(before.rw_write_fast)
        + after.rw_write_contended.saturating_sub(before.rw_write_contended);
    (spin, rw_read, rw_write)
}

#[test]
fn all_18_pci_unhooked_checks_and_vt_hook_take_zero_locks() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    register_vt_console_output_hook(None);

    let before = snapshot_lock_stats();
    assert!(!has_hw_pci_cxl_type3());
    assert!(!has_hw_pci_e1000_82545em());
    assert!(!has_hw_pci_edu());
    assert!(!has_hw_pci_ehci());
    assert!(!has_hw_pci_ehci2());
    assert!(!has_hw_pci_i82559c());
    assert!(!has_hw_pci_lsi53c895a());
    assert!(!has_hw_pci_megasas());
    assert!(!has_hw_pci_mptsas());
    assert!(!has_hw_pci_ohci());
    assert!(!has_hw_pci_pvscsi());
    assert!(!has_hw_pci_rocker());
    assert!(!has_hw_pci_rtl8139());
    assert!(!has_hw_pci_tulip());
    assert!(!has_hw_pci_virtio_9p());
    assert!(!has_hw_pci_virtio_mem());
    assert!(!has_hw_pci_virtio_pmem());
    assert!(!has_hw_pci_vmxnet3());
    assert!(!has_vt_console_hook());
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "unhooked has_hw_pci_* / has_vt_console_hook must take 0 spin locks");
    assert_eq!(rw_read, 0, "unhooked has_hw_pci_* / has_vt_console_hook must take 0 rw read locks");
    assert_eq!(rw_write, 0, "unhooked has_hw_pci_* / has_vt_console_hook must take 0 rw write locks");
}

#[test]
fn pci_read_queries_use_shared_rw_read_locks_only() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let cxl = PciCxlType3Subsystem::new();
    let e1000 = PciE100082545emSubsystem::new();
    let edu = PciEduSubsystem::new();
    let ehci = PciEhciSubsystem::new();
    let ehci2 = PciEhci2Subsystem::new();
    let fxp = PciI82559cSubsystem::new();
    let lsi = PciLsi53c895aSubsystem::new();
    let mega = PciMegasasSubsystem::new();
    let mpt = PciMptsasSubsystem::new();
    let ohci = PciOhciSubsystem::new();
    let pv = PciPvscsiSubsystem::new();
    let rock = PciRockerSubsystem::new();
    let rtl = PciRtl8139Subsystem::new();
    let tulip = PciTulipSubsystem::new();
    let v9p = PciVirtio9pSubsystem::new();
    let vmem = PciVirtioMemSubsystem::new();
    let vpmem = PciVirtioPmemSubsystem::new();
    let vmx = PciVmxnet3Subsystem::new();

    let before = snapshot_lock_stats();
    assert!(!cxl.hw_attached());
    let _ = cxl.last_probe_record();
    let _ = cxl.last_probe_flags();
    assert!(!e1000.hw_attached());
    let _ = e1000.dma_ops_completed();
    let _ = e1000.last_probe_record();
    assert!(!edu.hw_attached());
    assert!(!ehci.hw_attached());
    assert!(!ehci2.hw_attached());
    assert!(!fxp.hw_attached());
    let _ = fxp.cu_cmds_completed();
    assert!(!lsi.hw_attached());
    let _ = lsi.last_scripts_record();
    assert!(!mega.hw_attached());
    let _ = mega.last_dcmd_record();
    assert!(!mpt.hw_attached());
    let _ = mpt.mpi_cmds_completed();
    assert!(!ohci.hw_attached());
    assert!(!pv.hw_attached());
    let _ = pv.last_probe_record();
    assert!(!rock.hw_attached());
    let _ = rock.last_ofdpa_record();
    assert!(!rtl.hw_attached());
    assert!(!tulip.hw_attached());
    assert!(!v9p.hw_attached());
    let _ = v9p.completed_rpcs();
    assert!(!vmem.hw_attached());
    let _ = vmem.plugged_bitmap();
    assert!(!vpmem.hw_attached());
    let _ = vpmem.flushes_completed();
    let _ = vpmem.cached_slot_count();
    let _ = vpmem.lookup_cached_pattern(0);
    assert!(!vmx.hw_attached());
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "PCI read-only queries must take 0 spin locks");
    assert_eq!(rw_write, 0, "PCI read-only queries must take 0 rw write locks");
    assert!(rw_read >= 30, "expected >= 30 shared rw_read locks, got {rw_read}");
}

#[test]
fn vt0_console_write_unhooked_skips_global_vt_hook_lock() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    register_vt_console_output_hook(None);
    assert!(!has_vt_console_hook());

    let fs = RamFs::new(false);
    let before = snapshot_lock_stats();
    let n = fs.write_vt0_console(b"wave13-ok\n").unwrap();
    let after = snapshot_lock_stats();
    assert_eq!(n, 10);

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(rw_read, 0, "unhooked write_vt0_console must take 0 rw read locks on VT hook");
    // vt0_pty (write_slave + drain_echo_bytes) migrated from IrqSpinLock to IrqRwLock in Wave 17;
    // vt_capture remains 1 IrqSpinLock.
    assert_eq!(spin, 1, "unhooked write_vt0_console takes only vt_capture spin lock");
    assert_eq!(rw_write, 2, "unhooked write_vt0_console takes only vt0_pty IrqRwLock write locks");
}

#[test]
fn eight_thread_barrier_concurrent_pci_rwlock_stress() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let cxl = Arc::new(PciCxlType3Subsystem::new());
    let vpmem = Arc::new(PciVirtioPmemSubsystem::new());
    let barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::with_capacity(8);
    for tid in 0..8usize {
        let cxl = Arc::clone(&cxl);
        let vpmem = Arc::clone(&vpmem);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for iter in 0..200u32 {
                if tid == 0 && iter % 25 == 0 {
                    let _ = cxl.query_device_info_raw();
                    let _ = vpmem.query_device_info_raw();
                } else {
                    let _ = cxl.hw_attached();
                    let _ = cxl.last_probe_record();
                    let _ = cxl.last_probe_flags();
                    let _ = vpmem.hw_attached();
                    let _ = vpmem.flushes_completed();
                    let _ = vpmem.cached_slot_count();
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let info = cxl.query_device_info_raw();
    assert_eq!(info.vendor_id, 0x8086);
}
