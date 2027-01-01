#![forbid(unsafe_code)]

//! Wave 17 Track 6 integration tests:
//! - `sched/proc_rusage.rs` 64B-aligned `IrqRwLock` overflow shards + atomic per-PID counters
//!   + zero-lock empty overflow fast-path
//! - `sched/mod.rs` `CACHED_PREEMPT_ROOT_VFS` `IrqRwLock` + `AtomicBool` set mirror
//! - `tcb/rxnu-hal/src/user_pmap.rs` `UserPmap` `IrqRwLock` shared-read translation/query upgrade
//!   + `mapped_count()` mirror

use rxnu_bsd::sched::proc_rusage::{
    clear_proc_cpu_accounting, get_proc_cpu_accounting, overflow_rusage_count,
    overflow_rusage_shard_addr, overflow_rusage_shard_align, overflow_rusage_shard_size,
    record_proc_ctx_switch, record_proc_sys_slice, record_proc_user_slice,
};
use rxnu_bsd::sched::{
    cached_preempt_root_vfs_cloned, cached_preempt_root_vfs_is_set, set_cached_preempt_root_vfs,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_hal::mm::{PagePerms, UserPmap, PAGE_SIZE};
use std::sync::{Arc, Barrier};
use std::thread;

#[test]
fn overflow_rusage_shards_are_64b_aligned() {
    let align = overflow_rusage_shard_align();
    let size = overflow_rusage_shard_size();
    assert!(align >= 64, "expected >= 64B align, got {align}");
    assert_eq!(size % 64, 0, "expected size multiple of 64, got {size}");
    for idx in 0..16 {
        let addr = overflow_rusage_shard_addr(idx);
        assert_eq!(
            addr % 64,
            0,
            "overflow shard {idx} at 0x{addr:x} is not 64B aligned"
        );
    }
}

#[test]
fn overflow_rusage_empty_lookup_zero_lock() {
    assert_eq!(overflow_rusage_count(), 0);
    let before = snapshot_lock_stats();
    for pid in [256u32, 297, 512, 1024, 4096] {
        assert_eq!(get_proc_cpu_accounting(pid), None);
        clear_proc_cpu_accounting(pid);
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.spin_contended - before.spin_contended, 0);
    assert_eq!(after.rw_read_fast - before.rw_read_fast, 0);
    assert_eq!(after.rw_read_contended - before.rw_read_contended, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
    assert_eq!(after.rw_write_contended - before.rw_write_contended, 0);
}

#[test]
fn overflow_rusage_concurrent_8_threads_read_scaled() {
    #[inline]
    fn slot_index(pid: u32) -> usize {
        (pid.wrapping_mul(2_654_435_761) >> 24) as usize & 255
    }
    let primary_pid = 297u32;
    let target_slot = slot_index(primary_pid);
    let overflow_pid = (512u32..4096u32)
        .find(|&p| slot_index(p) == target_slot)
        .expect("collision PID must exist");

    record_proc_user_slice(primary_pid, 1);
    record_proc_user_slice(overflow_pid, 10);
    assert!(overflow_rusage_count() >= 1);

    let before = snapshot_lock_stats();
    let threads = 8usize;
    let iters = 250u64;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|tid| {
            let b = Arc::clone(&barrier);
            thread::spawn(move || {
                b.wait();
                for i in 0..iters {
                    record_proc_user_slice(overflow_pid, 100);
                    record_proc_sys_slice(overflow_pid, 50);
                    record_proc_ctx_switch(overflow_pid, (i + tid as u64) % 2 == 0);
                    let snap = get_proc_cpu_accounting(overflow_pid).expect("overflow entry");
                    assert!(snap.0 >= 10);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("thread join");
    }
    let after = snapshot_lock_stats();
    let (user_ns, sys_ns, nvcsw, nivcsw) =
        get_proc_cpu_accounting(overflow_pid).expect("final overflow accounting");
    assert_eq!(user_ns, 10 + (threads as u64) * iters * 100);
    assert_eq!(sys_ns, (threads as u64) * iters * 50);
    assert_eq!(nvcsw + nivcsw, (threads as u64) * iters);

    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.spin_contended - before.spin_contended, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
    assert_eq!(after.rw_write_contended - before.rw_write_contended, 0);
    assert!(
        (after.rw_read_fast - before.rw_read_fast)
            + (after.rw_read_contended - before.rw_read_contended)
            > 0
    );

    clear_proc_cpu_accounting(overflow_pid);
    clear_proc_cpu_accounting(primary_pid);
    assert_eq!(overflow_rusage_count(), 0);
    assert_eq!(get_proc_cpu_accounting(overflow_pid), None);
}

#[test]
fn cached_preempt_root_vfs_zero_lock_and_shared_reads() {
    set_cached_preempt_root_vfs(None);
    assert!(!cached_preempt_root_vfs_is_set());

    let before_empty = snapshot_lock_stats();
    assert!(cached_preempt_root_vfs_cloned().is_none());
    let after_empty = snapshot_lock_stats();
    assert_eq!(after_empty.spin_fast - before_empty.spin_fast, 0);
    assert_eq!(after_empty.rw_read_fast - before_empty.rw_read_fast, 0);
    assert_eq!(after_empty.rw_write_fast - before_empty.rw_write_fast, 0);

    let vfs = Arc::new(RamFs::new(false));
    set_cached_preempt_root_vfs(Some(Arc::clone(&vfs)));
    assert!(cached_preempt_root_vfs_is_set());

    let before = snapshot_lock_stats();
    let threads = 8usize;
    let iters = 200usize;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let b = Arc::clone(&barrier);
            let expected = Arc::clone(&vfs);
            thread::spawn(move || {
                b.wait();
                for _ in 0..iters {
                    let got = cached_preempt_root_vfs_cloned().expect("cached vfs must be set");
                    assert!(Arc::ptr_eq(&got, &expected));
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("thread join");
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.spin_contended - before.spin_contended, 0);
    assert!(
        (after.rw_read_fast - before.rw_read_fast)
            + (after.rw_read_contended - before.rw_read_contended)
            > 0
    );

    set_cached_preempt_root_vfs(None);
    assert!(!cached_preempt_root_vfs_is_set());
}

#[test]
fn user_pmap_concurrent_8_thread_read_translations() {
    let pmap = Arc::new(UserPmap::new_host_simulated());
    let base_va = 0x1000_0000u64;
    let base_pa = 0x2000_0000u64;
    let pages = 16usize;
    let pas: Vec<u64> = (0..pages)
        .map(|i| base_pa + (i as u64) * PAGE_SIZE as u64)
        .collect();
    pmap.map_4k_slice(base_va, &pas, PagePerms::USER_RW)
        .expect("map_4k_slice");
    assert_eq!(pmap.mapped_count(), pages);

    let before = snapshot_lock_stats();
    let threads = 8usize;
    let iters = 200usize;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let p = Arc::clone(&pmap);
            let b = Arc::clone(&barrier);
            thread::spawn(move || {
                b.wait();
                for iter in 0..iters {
                    let idx = iter % pages;
                    let va = base_va + (idx as u64) * PAGE_SIZE as u64;
                    let pa = base_pa + (idx as u64) * PAGE_SIZE as u64;
                    assert_eq!(p.translate(va), Some(pa));
                    assert_eq!(p.unmapped_prefix_len(va, 4), 0);
                    assert_eq!(p.translate_borrowed_ro_4k(va), None);
                    assert_eq!(p.pt_frame_count(), 0);
                    assert_eq!(p.mapped_count(), pages);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("thread join");
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.spin_contended - before.spin_contended, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
    assert_eq!(after.rw_write_contended - before.rw_write_contended, 0);
    assert!(
        (after.rw_read_fast - before.rw_read_fast)
            + (after.rw_read_contended - before.rw_read_contended)
            > 0
    );
}

#[test]
fn user_pmap_mapped_count_tracks_slice_and_unmap() {
    let pmap = UserPmap::new_host_simulated();
    assert_eq!(pmap.mapped_count(), 0);

    pmap.map_4k(0x4000_0000, 0x5000_0000, PagePerms::USER_RW)
        .expect("map_4k");
    assert_eq!(pmap.mapped_count(), 1);
    pmap.map_4k(0x4000_0000, 0x5000_1000, PagePerms::USER_RW)
        .expect("replace map_4k");
    assert_eq!(pmap.mapped_count(), 1);

    let pas = [0x6000_0000u64, 0x6000_1000, 0x6000_2000];
    let borrowed = pmap
        .map_4k_borrowed_ro_slice(0x4100_0000, &pas, PagePerms::USER_RO)
        .expect("borrowed ro slice");
    assert_eq!(borrowed, 3);
    assert_eq!(pmap.mapped_count(), 4);

    let (unmapped_b, _) = pmap
        .update_borrowed_ro_range_no_shootdown(0x4100_0000, 2, true, PagePerms::USER_RO)
        .expect("unmap borrowed range");
    assert_eq!(unmapped_b, 2);
    assert_eq!(pmap.mapped_count(), 2);

    let _ = pmap.unmap_4k(0x4000_0000).expect("unmap_4k");
    assert_eq!(pmap.mapped_count(), 1);

    let (unmapped_r, _) = pmap.unmap_range_4k_no_shootdown(0x4100_2000, 1);
    assert_eq!(unmapped_r, 1);
    assert_eq!(pmap.mapped_count(), 0);
}
