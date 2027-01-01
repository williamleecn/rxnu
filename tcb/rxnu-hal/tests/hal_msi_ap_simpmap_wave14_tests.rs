use rxnu_hal::apic::{
    dispatch_msi_for_test, dispatch_work_steal_ipi_for_test, register_ap_work_callback,
    register_msi_handler, IRQ_VECTOR_PCIE_MSI_BASE,
};
use rxnu_hal::mm::{PagePerms, SimPmap, PAGE_SIZE};
use rxnu_hal::smp_tlb::{
    arm_cpu_ring3_work_for_test, poll_ring3_worker_for_test, register_ap_ring3_worker,
};
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_hal::HalError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

static MSI_HITS: AtomicU64 = AtomicU64::new(0);
static AP_WORK_HITS: AtomicU64 = AtomicU64::new(0);
static AP_RING3_HITS: AtomicU64 = AtomicU64::new(0);

fn test_msi_handler(_vec: u8) {
    MSI_HITS.fetch_add(1, Ordering::Relaxed);
}

fn test_ap_work_cb(_apic_id: u8) {
    AP_WORK_HITS.fetch_add(1, Ordering::Relaxed);
}

fn test_ap_ring3_cb(_slot: usize, _apic_id: u8) {
    AP_RING3_HITS.fetch_add(1, Ordering::Relaxed);
}

#[derive(Clone, Copy, Debug)]
struct LockDelta {
    spin: u64,
    rw_read: u64,
    rw_write: u64,
}

fn measure_locks(f: impl FnOnce()) -> LockDelta {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    LockDelta {
        spin: (after.spin_fast + after.spin_contended)
            .saturating_sub(before.spin_fast + before.spin_contended),
        rw_read: (after.rw_read_fast + after.rw_read_contended)
            .saturating_sub(before.rw_read_fast + before.rw_read_contended),
        rw_write: (after.rw_write_fast + after.rw_write_contended)
            .saturating_sub(before.rw_write_fast + before.rw_write_contended),
    }
}

#[test]
fn test_sim_pmap_shard_align_and_wave14_fast_paths_and_stress() {
    // 1. 64-byte cache-line alignment on SimPmap shards.
    assert!(SimPmap::sim_pmap_shard_align() >= 64);

    let ro_perms = PagePerms {
        writable: false,
        executable: false,
        user: true,
        uncacheable: false,
        write_combining: false,
    };

    // 2. Empty SimPmap 0-lock fast-paths.
    let empty = SimPmap::new();
    assert_eq!(empty.mapped_pages(), 0);
    let d_empty = measure_locks(|| {
        assert_eq!(empty.translate(0x10_0000), None);
        assert_eq!(empty.translate_borrowed_ro_4k(0x10_0000), None);
        assert_eq!(empty.unmap_4k(0x10_0000), Err(HalError::NotMapped));
        assert_eq!(empty.set_perms_4k(0x10_0000, ro_perms), Err(HalError::NotMapped));
        assert_eq!(
            empty.set_perms_4k_user_jit_no_shootdown(0x10_0000, ro_perms),
            Ok(false)
        );
        assert_eq!(empty.unmapped_prefix_len(0x10_0000, 128), 128);
        assert_eq!(empty.unmap_range_4k_no_shootdown(0x10_0000, 32), (0, None));
        assert_eq!(
            empty.update_borrowed_ro_range_no_shootdown(0x10_0000, 32, true, ro_perms),
            Ok((0, None))
        );
    });
    assert_eq!(d_empty.spin, 0);
    assert_eq!(d_empty.rw_read, 0);
    assert_eq!(d_empty.rw_write, 0);

    // 3. Unregistered MSI dispatch & unset AP callbacks take 0 locks.
    let d_unreg_msi = measure_locks(|| {
        dispatch_msi_for_test(IRQ_VECTOR_PCIE_MSI_BASE + 15);
    });
    assert_eq!(d_unreg_msi.spin, 0);
    assert_eq!(d_unreg_msi.rw_read, 0);
    assert_eq!(d_unreg_msi.rw_write, 0);

    let d_unset_work = measure_locks(|| {
        dispatch_work_steal_ipi_for_test();
    });
    assert_eq!(d_unset_work.spin, 0);
    assert_eq!(d_unset_work.rw_read, 0);
    assert_eq!(d_unset_work.rw_write, 0);

    register_ap_ring3_worker(None);
    let d_unset_ring3 = measure_locks(|| {
        arm_cpu_ring3_work_for_test(7);
        assert!(!poll_ring3_worker_for_test(7, 7));
    });
    assert_eq!(d_unset_ring3.spin, 0);
    assert_eq!(d_unset_ring3.rw_read, 0);
    assert_eq!(d_unset_ring3.rw_write, 0);

    // 4. Registered MSI dispatch & AP callbacks use shared .read() (0 spin/write locks).
    let vec = IRQ_VECTOR_PCIE_MSI_BASE + 3;
    register_msi_handler(vec, test_msi_handler).expect("register MSI handler");
    let d_reg_msi = measure_locks(|| {
        dispatch_msi_for_test(vec);
    });
    assert_eq!(MSI_HITS.load(Ordering::Relaxed), 1);
    assert_eq!(d_reg_msi.rw_write, 0);
    assert!(d_reg_msi.rw_read >= 1);

    register_ap_work_callback(test_ap_work_cb);
    let d_reg_work = measure_locks(|| {
        dispatch_work_steal_ipi_for_test();
    });
    assert_eq!(AP_WORK_HITS.load(Ordering::Relaxed), 1);
    assert_eq!(d_reg_work.spin, 0);
    assert_eq!(d_reg_work.rw_write, 0);
    assert!(d_reg_work.rw_read >= 1);

    register_ap_ring3_worker(Some(test_ap_ring3_cb));
    let d_reg_ring3 = measure_locks(|| {
        arm_cpu_ring3_work_for_test(6);
        assert!(poll_ring3_worker_for_test(6, 6));
    });
    assert_eq!(AP_RING3_HITS.load(Ordering::Relaxed), 1);
    assert_eq!(d_reg_ring3.spin, 0);
    assert_eq!(d_reg_ring3.rw_write, 0);
    assert!(d_reg_ring3.rw_read >= 1);

    // Clean up AP ring3 worker to verify 0-lock skip after clearing.
    register_ap_ring3_worker(None);
    let d_cleared_ring3 = measure_locks(|| {
        arm_cpu_ring3_work_for_test(6);
        assert!(!poll_ring3_worker_for_test(6, 6));
    });
    assert_eq!(d_cleared_ring3.spin, 0);
    assert_eq!(d_cleared_ring3.rw_read, 0);
    assert_eq!(d_cleared_ring3.rw_write, 0);

    // 5. Populated SimPmap translations use single-shard .read() (0 spin/write locks).
    let pmap = Arc::new(SimPmap::new());
    let base_va = 0x20_0000u64;
    let pa0 = 0x400_0000u64;
    pmap.map_4k(base_va, pa0, ro_perms).expect("map_4k");
    assert_eq!(pmap.mapped_pages(), 1);
    // Overwriting an existing mapping must not double-count mapped_pages.
    pmap.map_4k(base_va, pa0 + PAGE_SIZE as u64, ro_perms)
        .expect("remap_4k");
    assert_eq!(pmap.mapped_pages(), 1);

    let borrowed_va = 0x30_0000u64;
    let borrowed_pas = [0x500_0000u64, 0x500_1000u64, 0x500_2000u64, 0x500_3000u64];
    let newly = pmap
        .map_4k_borrowed_ro_slice(borrowed_va, &borrowed_pas, ro_perms)
        .expect("map borrowed slice");
    assert_eq!(newly, 4);
    assert_eq!(pmap.mapped_pages(), 5);

    let d_xlate = measure_locks(|| {
        assert_eq!(pmap.translate(base_va + 0x123), Some(pa0 + PAGE_SIZE as u64 + 0x123));
        assert_eq!(
            pmap.translate_borrowed_ro_4k(borrowed_va + 2 * PAGE_SIZE as u64),
            Some(borrowed_pas[2])
        );
    });
    assert_eq!(d_xlate.spin, 0);
    assert_eq!(d_xlate.rw_write, 0);
    assert_eq!(d_xlate.rw_read, 2);

    // Range unmap and borrowed unmap maintain exact mapped_pages count.
    let (cleared, bounds) = pmap
        .update_borrowed_ro_range_no_shootdown(borrowed_va, 2, true, ro_perms)
        .expect("unmap borrowed subrange");
    assert_eq!(cleared, 2);
    assert!(bounds.is_some());
    assert_eq!(pmap.mapped_pages(), 3);

    let (cleared2, _) = pmap.unmap_range_4k_no_shootdown(borrowed_va, 4);
    assert_eq!(cleared2, 2);
    assert_eq!(pmap.mapped_pages(), 1);
    assert_eq!(pmap.unmap_4k(base_va), Ok(pa0 + PAGE_SIZE as u64));
    assert_eq!(pmap.mapped_pages(), 0);

    // 6. 8-thread Barrier concurrent stress across SimPmap, MSI dispatch, and AP callbacks.
    let threads = 8usize;
    let iters = 64usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let pmap_c = Arc::clone(&pmap);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            let thread_base = 0x1000_0000u64 + (tid as u64) * 0x10_0000u64;
            for i in 0..iters {
                let va = thread_base + (i as u64) * PAGE_SIZE as u64;
                let pa = 0x2000_0000u64 + ((tid * iters + i) as u64) * PAGE_SIZE as u64;
                pmap_c.map_4k(va, pa, ro_perms).expect("concurrent map");
                assert_eq!(pmap_c.translate(va + 0x40), Some(pa + 0x40));
                if (i & 1) == 0 {
                    dispatch_msi_for_test(vec);
                    dispatch_msi_for_test(IRQ_VECTOR_PCIE_MSI_BASE + 14);
                } else {
                    dispatch_work_steal_ipi_for_test();
                }
            }
            for i in 0..iters {
                let va = thread_base + (i as u64) * PAGE_SIZE as u64;
                let pa = 0x2000_0000u64 + ((tid * iters + i) as u64) * PAGE_SIZE as u64;
                assert_eq!(pmap_c.unmap_4k(va), Ok(pa));
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }
    assert_eq!(pmap.mapped_pages(), 0);
}
