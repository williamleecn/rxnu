#![forbid(unsafe_code)]

//! Wave 24 Track 5 Integration Tests (Phase 144):
//! - `SyncedSharedRegionVm` (`IrqRwLock<TaskVmSpace>` + `Drop`-synced `AtomicBool`)
//! - Zero-lock `uses_hardware_pmap()` FD read/write fast-path
//! - Zero `IrqSpinLock` remaining in `kernel/rxnu-bsd/src/vfs/mod.rs`

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::vfs::{FdTable, RamFs, O_RDONLY, SEEK_SET};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn total_spin_rw_delta(before: &LockStatSnapshot, after: &LockStatSnapshot) -> (u64, u64, u64) {
    let spin = (after.spin_fast.saturating_sub(before.spin_fast))
        + (after.spin_contended.saturating_sub(before.spin_contended));
    let rw_read = (after.rw_read_fast.saturating_sub(before.rw_read_fast))
        + (after.rw_read_contended.saturating_sub(before.rw_read_contended));
    let rw_write = (after.rw_write_fast.saturating_sub(before.rw_write_fast))
        + (after.rw_write_contended.saturating_sub(before.rw_write_contended));
    (spin, rw_read, rw_write)
}

fn make_pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect()
}

#[test]
fn shared_region_vm_uses_hardware_pmap_is_zero_lock() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);

    let before = snapshot_lock_stats();
    let initial = vfs.shared_region_vm.uses_hardware_pmap();
    let after_initial = snapshot_lock_stats();
    assert!(!initial, "new RamFs shared_region_vm should start with hw_pmap = false");
    assert_eq!(
        total_spin_rw_delta(&before, &after_initial),
        (0, 0, 0),
        "uses_hardware_pmap() must take 0 spin/rw_read/rw_write locks"
    );

    vfs.shared_region_vm.set_use_hardware_pmap(true);
    let before2 = snapshot_lock_stats();
    assert!(vfs.shared_region_vm.uses_hardware_pmap());
    let after2 = snapshot_lock_stats();
    assert_eq!(
        total_spin_rw_delta(&before2, &after2),
        (0, 0, 0),
        "uses_hardware_pmap() after enabling must take 0 locks"
    );
}

#[test]
fn set_use_hardware_pmap_idempotent_and_drop_synced_guard() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);

    // Transition false -> true: takes exactly 1 rw_write, 0 spin, 0 rw_read
    let b1 = snapshot_lock_stats();
    vfs.shared_region_vm.set_use_hardware_pmap(true);
    let a1 = snapshot_lock_stats();
    assert_eq!(total_spin_rw_delta(&b1, &a1), (0, 0, 1));
    assert!(vfs.shared_region_vm.uses_hardware_pmap());
    assert!(vfs.shared_region_vm.read().uses_hardware_pmap());

    // Idempotent true -> true: takes 0 locks
    let b2 = snapshot_lock_stats();
    vfs.shared_region_vm.set_use_hardware_pmap(true);
    let a2 = snapshot_lock_stats();
    assert_eq!(
        total_spin_rw_delta(&b2, &a2),
        (0, 0, 0),
        "idempotent set_use_hardware_pmap(true) must take 0 locks"
    );

    // Legacy .lock() shim mutating inner TaskVmSpace: Drop must sync AtomicBool mirror
    {
        let mut g = vfs.shared_region_vm.lock();
        g.set_use_hardware_pmap(false);
    }
    let b3 = snapshot_lock_stats();
    assert!(
        !vfs.shared_region_vm.uses_hardware_pmap(),
        "Drop on write guard from .lock() must sync AtomicBool mirror to false"
    );
    let a3 = snapshot_lock_stats();
    assert_eq!(total_spin_rw_delta(&b3, &a3), (0, 0, 0));
    assert!(!vfs.shared_region_vm.read().uses_hardware_pmap());

    // Explicit .write() mutating inner TaskVmSpace: Drop must sync AtomicBool mirror back to true
    {
        let mut g = vfs.shared_region_vm.write();
        g.set_use_hardware_pmap(true);
    }
    assert!(vfs.shared_region_vm.uses_hardware_pmap());
    assert!(vfs.shared_region_vm.read().uses_hardware_pmap());
}

#[test]
fn eight_thread_concurrent_pread_zero_spin_zero_rw_write() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let data = make_pattern(8192);
    vfs.insert_file("/tmp/w24_pread.bin", data.clone()).expect("insert_file");

    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
    let fd = fds.open("/tmp/w24_pread.bin", O_RDONLY).expect("open");
    let fds = Arc::new(fds);

    // Warm UBC so steady-state reads hit the cache.
    let mut warm = [0u8; 8192];
    assert_eq!(fds.pread(fd, &mut warm, 0).expect("warm pread"), 8192);

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8usize {
        let fds_c = Arc::clone(&fds);
        let data_c = data.clone();
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut out = [0u8; 512];
            bar.wait();
            for iter in 0..64usize {
                let off = ((tid * 512) + (iter * 256)) % (data_c.len() - 512);
                let n = fds_c.pread(fd, &mut out, off).expect("pread");
                assert_eq!(n, 512);
                assert_eq!(&out[..], &data_c[off..off + 512]);
            }
        }));
    }
    for h in handles {
        h.join().expect("join");
    }
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "8-thread pread must acquire 0 IrqSpinLocks");
    assert_eq!(rw_write, 0, "8-thread pread must acquire 0 IrqRwLock write locks");
    assert!(rw_read >= 8 * 64, "expected shared rw_read acquisitions, got {rw_read}");
}

#[test]
fn eight_thread_concurrent_fd_read_zero_spin_zero_rw_write() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let data = make_pattern(4096);
    vfs.insert_file("/tmp/w24_read.bin", data.clone()).expect("insert_file");

    let mut tables = Vec::with_capacity(8);
    let mut fds = Vec::with_capacity(8);
    for _ in 0..8 {
        let mut t = FdTable::new_with_stdio(Arc::clone(&vfs));
        let fd = t.open("/tmp/w24_read.bin", O_RDONLY).expect("open");
        tables.push(t);
        fds.push(fd);
    }

    // Warm UBC once.
    let mut warm = [0u8; 4096];
    assert_eq!(tables[0].pread(fds[0], &mut warm, 0).expect("warm"), 4096);

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for (mut t, fd) in tables.into_iter().zip(fds.into_iter()) {
        let data_c = data.clone();
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut out = [0u8; 128];
            bar.wait();
            for iter in 0..64usize {
                let off = (iter % 32) * 128;
                if off == 0 {
                    let _ = t.lseek(fd, 0, SEEK_SET).expect("lseek");
                }
                let n = t.read(fd, &mut out).expect("read");
                assert_eq!(n, 128);
                assert_eq!(&out[..], &data_c[off..off + 128]);
            }
        }));
    }
    for h in handles {
        h.join().expect("join");
    }
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "8-thread FdTable::read must acquire 0 IrqSpinLocks");
    assert_eq!(rw_write, 0, "8-thread FdTable::read must acquire 0 IrqRwLock write locks");
    assert!(rw_read >= 8 * 64, "expected shared rw_read acquisitions, got {rw_read}");
}

#[test]
fn eight_thread_concurrent_export_physical_mappings_shared_read() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    vfs.shared_region_vm.set_use_hardware_pmap(false);

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let vfs_c = Arc::clone(&vfs);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for _ in 0..64usize {
                let mappings = vfs_c.shared_region_vm.read().export_physical_mappings();
                assert!(mappings.is_empty());
            }
        }));
    }
    for h in handles {
        h.join().expect("join");
    }
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "export_physical_mappings must acquire 0 IrqSpinLocks");
    assert_eq!(rw_write, 0, "export_physical_mappings must acquire 0 IrqRwLock write locks");
    assert!(
        rw_read >= 8 * 64,
        "expected >= {} shared rw_read acquisitions, got {rw_read}",
        8 * 64
    );
}

#[test]
fn vfs_mod_rs_contains_zero_irq_spin_lock() {
    let src = include_str!("../src/vfs/mod.rs");
    let non_import_hits: Vec<&str> = src
        .lines()
        .filter(|l| l.contains("IrqSpinLock") && !l.trim_start().starts_with("use rxnu_hal::sync::"))
        .collect();
    assert!(
        non_import_hits.is_empty(),
        "vfs/mod.rs must contain 0 IrqSpinLock fields/uses after Wave 24 Track 5, found: {non_import_hits:?}"
    );
    assert!(
        src.contains("pub struct SyncedSharedRegionVm"),
        "vfs/mod.rs must expose SyncedSharedRegionVm"
    );
}
