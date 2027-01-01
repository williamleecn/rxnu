#![forbid(unsafe_code)]

//! Wave 16 Track 5 Integration Tests:
//! `IrqRwLock<[u8; PAGE_SIZE]>` upgrades for simulated shared/driver 4 KiB page cells,
//! proving shared `.read()` parallel reads with `0` `IrqSpinLock` touches, coherence across
//! remapped `TaskVmSpace` instances, `MAP_MEM_VM_COPY` snapshot isolation, and `SIM_DRIVER_PHYS_PAGES`.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use std::sync::{Barrier, Mutex};
use std::thread;

use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::{TaskVmSpace, VmProt};
use rxnu_mach::NamedEntryBacking;

static TEST_SERIAL: Mutex<()> = Mutex::new(());
const MAP_MEM_VM_COPY: i32 = 0x0020_0000;

fn lock_deltas(before: &LockStatSnapshot, after: &LockStatSnapshot) -> (u64, u64, u64) {
    let spin = after.spin_fast.saturating_sub(before.spin_fast)
        + after.spin_contended.saturating_sub(before.spin_contended);
    let rw_read = after.rw_read_fast.saturating_sub(before.rw_read_fast)
        + after.rw_read_contended.saturating_sub(before.rw_read_contended);
    let rw_write = after.rw_write_fast.saturating_sub(before.rw_write_fast)
        + after.rw_write_contended.saturating_sub(before.rw_write_contended);
    (spin, rw_read, rw_write)
}

fn fill_pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(13)))
        .collect()
}

fn extract_shared_backing(
    entry: &rxnu_mach::MachNamedMemoryEntry,
) -> (
    Arc<Vec<u64>>,
    Option<Arc<Vec<Arc<rxnu_mach::vm::SharedCowFrame>>>>,
    Option<Arc<Vec<Arc<rxnu_hal::sync::IrqRwLock<[u8; PAGE_SIZE]>>>>>,
) {
    match &entry.backing {
        NamedEntryBacking::SharedPages {
            phys_addrs,
            keep_alive_frames,
            sim_rw_pages,
        } => (
            Arc::clone(phys_addrs),
            keep_alive_frames.clone(),
            sim_rw_pages.clone(),
        ),
        _ => panic!("expected zero-copy SharedPages backing"),
    }
}

#[test]
fn shared_entry_read_user_bytes_uses_rw_read_zero_spinlocks() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut vm_a = TaskVmSpace::new(false);
    let base_a = vm_a
        .map_mmap_anonymous_lazy(0, false, 2 * PAGE_SIZE, VmProt::RW)
        .unwrap();
    let payload = fill_pattern(0x37, 2 * PAGE_SIZE);
    vm_a.write_user_bytes(base_a, &payload).unwrap();

    let (entry, out_len) = vm_a
        .create_mach_named_memory_entry(2 * PAGE_SIZE, base_a, 0x03)
        .unwrap();
    assert_eq!(out_len, (2 * PAGE_SIZE) as u64);

    let before = snapshot_lock_stats();
    let read_back = vm_a.read_user_bytes(base_a, 2 * PAGE_SIZE).unwrap();
    let q0 = vm_a.read_user_u64(base_a).unwrap();
    let after = snapshot_lock_stats();

    assert_eq!(read_back, payload);
    assert_eq!(q0, u64::from_le_bytes(payload[..8].try_into().unwrap()));

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0, "shared page reads must take 0 IrqSpinLocks");
    assert_eq!(rw_write, 0, "shared page reads must take 0 rw write locks");
    assert!(
        rw_read >= 3,
        "expected >= 3 IrqRwLock::read acquisitions across 2-page read + u64 read, got {rw_read}"
    );

    // Also verify MachNamedMemoryEntry::read_copy_slice uses IrqRwLock::read() only.
    let before_slice = snapshot_lock_stats();
    let slice = entry.read_copy_slice(0, 2 * PAGE_SIZE);
    let after_slice = snapshot_lock_stats();
    assert_eq!(slice, payload);
    let (spin_s, rw_read_s, rw_write_s) = lock_deltas(&before_slice, &after_slice);
    assert_eq!(spin_s, 0);
    assert_eq!(rw_write_s, 0);
    assert!(rw_read_s >= 2);
}

#[test]
fn concurrent_8_thread_shared_entry_read_user_bytes_parallel() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut vm_a = TaskVmSpace::new(false);
    let span = 4 * PAGE_SIZE;
    let base_a = vm_a
        .map_mmap_anonymous_lazy(0, false, span, VmProt::RW)
        .unwrap();
    let payload = Arc::new(fill_pattern(0xA5, span));
    vm_a.write_user_bytes(base_a, &payload).unwrap();

    let (entry, _) = vm_a
        .create_mach_named_memory_entry(span, base_a, 0x03)
        .unwrap();
    let (phys, keep_alive, sim_rw) = extract_shared_backing(&entry);

    let mut peers = Vec::with_capacity(8);
    for _ in 0..8 {
        let mut peer = TaskVmSpace::new(false);
        let va = peer
            .map_mmap_shared_shm(
                0,
                false,
                span,
                VmProt::RO,
                0,
                Arc::clone(&phys),
                keep_alive.clone(),
                sim_rw.clone(),
            )
            .unwrap();
        peers.push((peer, va));
    }

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for (mut peer, va) in peers {
        let b = Arc::clone(&barrier);
        let expected = Arc::clone(&payload);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..64 {
                let got = peer.read_user_bytes(va, expected.len()).unwrap();
                assert_eq!(got.as_slice(), expected.as_slice());
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0, "8-thread shared reads must take 0 IrqSpinLocks");
    assert_eq!(rw_write, 0, "8-thread shared reads must take 0 rw write locks");
    assert!(
        rw_read >= 8 * 64 * 4,
        "expected >= {} rw_read acquisitions, got {rw_read}",
        8 * 64 * 4
    );
}

#[test]
fn write_user_bytes_coherence_across_remapped_tasks() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut vm_a = TaskVmSpace::new(false);
    let span = 2 * PAGE_SIZE;
    let base_a = vm_a
        .map_mmap_anonymous_lazy(0, false, span, VmProt::RW)
        .unwrap();
    let (entry, _) = vm_a
        .create_mach_named_memory_entry(span, base_a, 0x03)
        .unwrap();
    let (phys, keep_alive, sim_rw) = extract_shared_backing(&entry);

    let mut vm_b = TaskVmSpace::new(false);
    let va_b = vm_b
        .map_mmap_shared_shm(
            0,
            false,
            span,
            VmProt::RW,
            0,
            Arc::clone(&phys),
            keep_alive.clone(),
            sim_rw.clone(),
        )
        .unwrap();
    let mut vm_c = TaskVmSpace::new(false);
    let va_c = vm_c
        .map_shared_pages_aligned(
            0,
            true,
            0x0FFF,
            span,
            VmProt::RO,
            0,
            phys,
            keep_alive,
            sim_rw,
        )
        .unwrap();

    vm_a.write_user_bytes(base_a + 128, b"FROM_TASK_A").unwrap();
    assert_eq!(vm_b.read_user_bytes(va_b + 128, 11).unwrap(), b"FROM_TASK_A");
    assert_eq!(vm_c.read_user_bytes(va_c + 128, 11).unwrap(), b"FROM_TASK_A");

    let before_w = snapshot_lock_stats();
    vm_b.write_user_bytes(va_b + (PAGE_SIZE as u64) + 64, b"FROM_TASK_B")
        .unwrap();
    let after_w = snapshot_lock_stats();
    let (spin_w, _, rw_write_w) = lock_deltas(&before_w, &after_w);
    assert_eq!(spin_w, 0);
    assert!(rw_write_w >= 1);

    assert_eq!(
        vm_a.read_user_bytes(base_a + (PAGE_SIZE as u64) + 64, 11)
            .unwrap(),
        b"FROM_TASK_B"
    );
    assert_eq!(
        vm_c.read_user_bytes(va_c + (PAGE_SIZE as u64) + 64, 11)
            .unwrap(),
        b"FROM_TASK_B"
    );
    assert_eq!(
        entry.read_copy_slice(PAGE_SIZE + 64, 11),
        b"FROM_TASK_B"
    );
}

#[test]
fn cow_copy_from_shared_snapshot_isolation() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut vm_a = TaskVmSpace::new(false);
    let base_a = vm_a
        .map_mmap_anonymous_lazy(0, false, PAGE_SIZE, VmProt::RW)
        .unwrap();
    let initial = fill_pattern(0x55, PAGE_SIZE);
    vm_a.write_user_bytes(base_a, &initial).unwrap();

    // Promote page to SimulatedSharedRw.
    let (_shared_entry, _) = vm_a
        .create_mach_named_memory_entry(PAGE_SIZE, base_a, 0x03)
        .unwrap();

    // Take MAP_MEM_VM_COPY snapshot via shared .read().
    let before = snapshot_lock_stats();
    let (copy_entry, _) = vm_a
        .create_mach_named_memory_entry(PAGE_SIZE, base_a, 0x03 | MAP_MEM_VM_COPY)
        .unwrap();
    let after = snapshot_lock_stats();
    assert!(copy_entry.is_copy());

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0);
    assert_eq!(rw_write, 0);
    assert!(rw_read >= 1);

    // Mutate live shared page and verify snapshot remains isolated.
    let mutated = fill_pattern(0xEE, PAGE_SIZE);
    vm_a.write_user_bytes(base_a, &mutated).unwrap();
    assert_eq!(copy_entry.read_copy_slice(0, PAGE_SIZE), initial);
    assert_eq!(vm_a.read_user_bytes(base_a, PAGE_SIZE).unwrap(), mutated);
}

#[test]
fn driver_shared_phys_pages_parallel_reads_use_rw_read() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fake_pas = vec![0x0000_0000_8010_0000u64, 0x0000_0000_8010_1000u64];
    let mut writer = TaskVmSpace::new(false);
    let (w_va, w_len) = writer
        .map_driver_shared_pages(fake_pas.clone(), true)
        .unwrap();
    let payload = Arc::new(fill_pattern(0x91, w_len));
    writer.write_user_bytes(w_va, &payload).unwrap();

    let mut readers = Vec::with_capacity(8);
    for _ in 0..8 {
        let mut r = TaskVmSpace::new(false);
        let (r_va, _) = r.map_driver_shared_pages(fake_pas.clone(), false).unwrap();
        readers.push((r, r_va));
    }

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for (mut r, r_va) in readers {
        let b = Arc::clone(&barrier);
        let expected = Arc::clone(&payload);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..64 {
                let got = r.read_user_bytes(r_va, expected.len()).unwrap();
                assert_eq!(got.as_slice(), expected.as_slice());
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0, "driver shared phys reads must take 0 IrqSpinLocks");
    assert_eq!(rw_write, 0, "driver shared phys reads must take 0 rw write locks");
    assert!(rw_read >= 8 * 64 * 2);
}

#[test]
fn zero_resident_shared_page_uses_rw_write_and_is_coherent() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut vm_a = TaskVmSpace::new(false);
    let base_a = vm_a
        .map_mmap_anonymous_lazy(0, false, PAGE_SIZE, VmProt::RW)
        .unwrap();
    vm_a.write_user_bytes(base_a, &vec![0xAB; PAGE_SIZE]).unwrap();

    let (entry, _) = vm_a
        .create_mach_named_memory_entry(PAGE_SIZE, base_a, 0x03)
        .unwrap();
    let (phys, keep_alive, sim_rw) = extract_shared_backing(&entry);

    let mut vm_b = TaskVmSpace::new(false);
    let va_b = vm_b
        .map_mmap_shared_shm(0, false, PAGE_SIZE, VmProt::RO, 0, phys, keep_alive, sim_rw)
        .unwrap();

    let before = snapshot_lock_stats();
    assert!(vm_a.zero_resident_page_if_present(base_a));
    let after = snapshot_lock_stats();

    let (spin, _, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0);
    assert!(rw_write >= 1);

    let zeros = vec![0u8; PAGE_SIZE];
    assert_eq!(vm_a.read_user_bytes(base_a, PAGE_SIZE).unwrap(), zeros);
    assert_eq!(vm_b.read_user_bytes(va_b, PAGE_SIZE).unwrap(), zeros);
}
