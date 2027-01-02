#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::{align_of, size_of};
use core::sync::atomic::Ordering;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::smp_preempt::drain_deferred_reaped_tasks;
use rxnu_bsd::sched::{
    smp_ring3_pending_count, smp_ring3_slot_alignment, smp_ring3_slot_size,
    smp_work_slot_alignment, smp_work_slot_size, AlignedRing3QueueSlot, AlignedWorkQueueSlot,
    SmpComputeJob, SmpRing3RunQueue, SmpThreadLaunch, SmpWorkStealingEngine,
};
use rxnu_bsd::syscall::{
    proc_stack_slot_alignment, proc_stack_slot_size, AlignedProcStackSlot, XnuSyscallRouter,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::SavedRing3Context;
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::smp_tlb::MAX_SMP_CPUS;
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_mig_iokit::IokitMigServer;

fn make_router() -> Arc<XnuSyscallRouter> {
    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let mig = IokitMigServer::new(reg, exec);
    XnuSyscallRouter::new(mig)
}

#[test]
fn test_wave20_cache_line_alignment_64b() {
    assert_eq!(align_of::<AlignedProcStackSlot>(), 64);
    assert_eq!(proc_stack_slot_alignment(), 64);
    assert_eq!(size_of::<AlignedProcStackSlot>() % 64, 0);
    assert_eq!(proc_stack_slot_size(), size_of::<AlignedProcStackSlot>());
    assert!(size_of::<AlignedProcStackSlot>() >= 64);

    assert_eq!(align_of::<AlignedRing3QueueSlot>(), 64);
    assert_eq!(smp_ring3_slot_alignment(), 64);
    assert_eq!(size_of::<AlignedRing3QueueSlot>() % 64, 0);
    assert_eq!(smp_ring3_slot_size(), size_of::<AlignedRing3QueueSlot>());
    assert!(size_of::<AlignedRing3QueueSlot>() >= 64);

    assert_eq!(align_of::<AlignedWorkQueueSlot>(), 64);
    assert_eq!(smp_work_slot_alignment(), 64);
    assert_eq!(size_of::<AlignedWorkQueueSlot>() % 64, 0);
    assert_eq!(smp_work_slot_size(), size_of::<AlignedWorkQueueSlot>());
    assert!(size_of::<AlignedWorkQueueSlot>() >= 64);

    let router = make_router();
    let rq = SmpRing3RunQueue::new(4);
    let eng = SmpWorkStealingEngine::new(4);

    for cpu in 0..MAX_SMP_CPUS {
        assert_eq!(router.proc_stack_slot_addr(cpu) % 64, 0);
        if cpu > 0 {
            let delta = router.proc_stack_slot_addr(cpu) - router.proc_stack_slot_addr(cpu - 1);
            assert!(delta >= 64 && delta % 64 == 0);
        }
    }
    for cpu in 0..4 {
        assert_eq!(rq.queue_slot_addr(cpu) % 64, 0);
        assert_eq!(eng.queue_slot_addr(cpu) % 64, 0);
    }
}

#[test]
fn test_wave20_take_last_spawned_child_zero_lock_and_roundtrip() {
    let router = make_router();
    let vfs = RamFs::new(false);
    let child = BsdProcess::spawn_new(7001, 501, vfs, false);

    // Empty fast path: strictly 0 lock acquisitions of any kind.
    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert!(router.take_last_spawned_child().is_none());
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert_eq!(after.rw_read_fast, before.rw_read_fast);
    assert_eq!(after.rw_read_contended, before.rw_read_contended);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
    assert_eq!(after.rw_write_contended, before.rw_write_contended);

    // Record + take roundtrip: uses IrqRwLock::write(), never IrqSpinLock.
    let before_rt = snapshot_lock_stats();
    router.record_last_spawned_child(Arc::clone(&child));
    let got = router.take_last_spawned_child().expect("child must be present");
    assert_eq!(got.pid, 7001);
    let after_rt = snapshot_lock_stats();
    assert_eq!(after_rt.spin_fast, before_rt.spin_fast);
    assert_eq!(after_rt.spin_contended, before_rt.spin_contended);
    assert!(after_rt.rw_write_fast >= before_rt.rw_write_fast + 2);

    // Subsequent empty calls return to strictly 0 lock acquisitions.
    let before_empty = snapshot_lock_stats();
    assert!(router.take_last_spawned_child().is_none());
    let after_empty = snapshot_lock_stats();
    assert_eq!(after_empty.spin_fast, before_empty.spin_fast);
    assert_eq!(after_empty.rw_read_fast, before_empty.rw_read_fast);
    assert_eq!(after_empty.rw_write_fast, before_empty.rw_write_fast);
}

#[test]
fn test_wave20_drain_deferred_reaped_tasks_zero_lock_when_empty() {
    // Ensure queue is drained first.
    let _ = drain_deferred_reaped_tasks();

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert!(drain_deferred_reaped_tasks().is_empty());
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert_eq!(after.rw_read_fast, before.rw_read_fast);
    assert_eq!(after.rw_read_contended, before.rw_read_contended);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
    assert_eq!(after.rw_write_contended, before.rw_write_contended);
}

#[test]
fn test_wave20_smp_ring3_pending_count_zero_lock_when_idle() {
    let before = snapshot_lock_stats();
    for cpu in 0..MAX_SMP_CPUS {
        assert_eq!(smp_ring3_pending_count(cpu), 0);
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert_eq!(after.rw_read_fast, before.rw_read_fast);
    assert_eq!(after.rw_read_contended, before.rw_read_contended);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
    assert_eq!(after.rw_write_contended, before.rw_write_contended);
}

#[test]
fn test_wave20_smp_ring3_queue_rwlock_zero_spin() {
    let rq = SmpRing3RunQueue::new(4);
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(8001, 501, vfs, false);

    // Empty poll takes 0 locks.
    let before_empty = snapshot_lock_stats();
    for cpu in 0..4 {
        assert!(rq.pop_local_or_steal(cpu).is_none());
    }
    let after_empty = snapshot_lock_stats();
    assert_eq!(after_empty.spin_fast, before_empty.spin_fast);
    assert_eq!(after_empty.rw_write_fast, before_empty.rw_write_fast);

    // Direct AlignedRing3QueueSlot push/pop/clear: strictly 0 IrqSpinLock acquisitions.
    let slot = AlignedRing3QueueSlot::new();
    let before_slot = snapshot_lock_stats();
    for i in 0..4u64 {
        slot.push_back(SmpThreadLaunch {
            proc: Arc::clone(&proc),
            tid: 0x1000 + i,
            preferred_cpu: 0,
            ctx: SavedRing3Context::new_entry(0x1000, 0x2000, 0, 0),
        });
    }
    assert_eq!(slot.pending_count(), 4);
    assert_eq!(slot.pop_front().unwrap().tid, 0x1000);
    assert_eq!(slot.pop_back().unwrap().tid, 0x1003);
    assert_eq!(slot.clear(), 2);
    assert_eq!(slot.pending_count(), 0);
    let after_slot = snapshot_lock_stats();
    assert_eq!(after_slot.spin_fast, before_slot.spin_fast);
    assert_eq!(after_slot.spin_contended, before_slot.spin_contended);
    assert!(after_slot.rw_write_fast > before_slot.rw_write_fast);

    // Enqueue 4 items on CPU 0 (calls BsdProcess::register_thread outside the queue delta window).
    for i in 0..4u64 {
        rq.enqueue(SmpThreadLaunch {
            proc: Arc::clone(&proc),
            tid: 0x2000 + i,
            preferred_cpu: 0,
            ctx: SavedRing3Context::new_entry(0x1000, 0x2000, 0, 0),
        });
    }
    assert_eq!(rq.pending_count(0), 4);
    assert_eq!(rq.total_pending(), 4);

    let before = snapshot_lock_stats();
    let (local, stole_local) = rq.pop_local_or_steal(0).expect("local item");
    assert!(!stole_local);
    assert_eq!(local.tid, 0x2000);

    let (stolen, stole_remote) = rq.pop_local_or_steal(1).expect("stolen item");
    assert!(stole_remote);
    assert_eq!(stolen.tid, 0x2003);

    assert_eq!(rq.clear_cpu(0), 2);
    assert_eq!(rq.total_pending(), 0);
    assert_eq!(rq.work_steals(), 1);

    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert!(after.rw_write_fast > before.rw_write_fast);
}

#[test]
fn test_wave20_8thread_router_stack_and_smp_work_zero_spin() {
    let router = make_router();
    let vfs = RamFs::new(false);
    let eng = Arc::new(SmpWorkStealingEngine::new(4));

    let procs: Vec<Arc<BsdProcess>> = (0..8u32)
        .map(|i| BsdProcess::spawn_new(9000 + i, 501, Arc::clone(&vfs), false))
        .collect();

    for j in 0..64u32 {
        eng.enqueue_on_cpu(
            (j % 4) as usize,
            SmpComputeJob {
                job_id: j,
                seed: 0xCAFE_BABE_0000_0000 ^ (j as u64),
                rounds: 16,
            },
        );
    }

    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for t in 0..8usize {
        let r = Arc::clone(&router);
        let p = Arc::clone(&procs[t]);
        let e = Arc::clone(&eng);
        handles.push(std::thread::spawn(move || {
            let cpu = t % 4;
            for iter in 0..64u64 {
                let tid = ((t as u64) << 16) | iter;
                r.push_active_thread_on_cpu(cpu, Arc::clone(&p), tid);
                let _ = r.active_pid_on_cpu(cpu);
                let _ = r.active_tid_on_cpu(cpu);
                let _ = r.current_active_process();
                let _ = r.take_last_spawned_child();
                let _ = r.pop_active_thread_on_cpu(cpu);
            }
            e.drain_worker_loop(cpu, cpu as u8)
        }));
    }

    let mut total_ran = 0u64;
    for h in handles {
        total_ran += h.join().expect("worker thread must succeed");
    }
    let after = snapshot_lock_stats();

    assert_eq!(total_ran, 64);
    assert_eq!(eng.total_pending(), 0);
    assert_ne!(eng.combined_digest.load(Ordering::Acquire), 0);
    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert!(after.rw_read_fast > before.rw_read_fast);
    assert!(after.rw_write_fast > before.rw_write_fast);
}
