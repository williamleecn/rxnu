#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use core::mem::{align_of, size_of};
use core::sync::atomic::Ordering;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::{
    smp_ring3_pending_count, smp_ring3_slot_alignment, smp_ring3_slot_size, smp_work_pending_count,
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
use rxnu_mig_iokit::IokitMigServer;

fn make_router() -> Arc<XnuSyscallRouter> {
    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let mig = IokitMigServer::new(reg, exec);
    XnuSyscallRouter::new(mig)
}

#[test]
fn test_wave15_cache_line_alignment_and_stride() {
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
        if cpu > 0 {
            let rq_delta = rq.queue_slot_addr(cpu) - rq.queue_slot_addr(cpu - 1);
            let eng_delta = eng.queue_slot_addr(cpu) - eng.queue_slot_addr(cpu - 1);
            assert!(rq_delta >= 64 && rq_delta % 64 == 0);
            assert!(eng_delta >= 64 && eng_delta % 64 == 0);
        }
    }
}

#[test]
fn test_wave15_proc_stack_zero_lock_mirrors_and_clear() {
    let router = make_router();
    let vfs = RamFs::new(false);
    let p1 = BsdProcess::spawn_new(101, 501, Arc::clone(&vfs), false);
    let p2 = BsdProcess::spawn_new(202, 501, Arc::clone(&vfs), false);
    let p3 = BsdProcess::spawn_new(303, 501, vfs, false);

    assert_eq!(router.active_pid_on_cpu(0), 0);
    assert_eq!(router.active_tid_on_cpu(0), None);
    assert_eq!(router.active_depth_on_cpu(0), 0);
    assert_eq!(router.current_active_pid(), 0);
    assert!(!router.resolve_page_fault(0x1000, 0, 0));

    router.push_active_thread_on_cpu(0, Arc::clone(&p1), 0x1111);
    assert_eq!(router.active_pid_on_cpu(0), 101);
    assert_eq!(router.active_tid_on_cpu(0), Some(0x1111));
    assert_eq!(router.active_depth_on_cpu(0), 1);

    // Push onto CPU 2 without disturbing CPU 0
    router.push_active_thread_on_cpu(2, Arc::clone(&p3), 0x3333);
    assert_eq!(router.active_pid_on_cpu(0), 101);
    assert_eq!(router.active_pid_on_cpu(2), 303);
    assert_eq!(router.active_depth_on_cpu(2), 1);

    // Nested push/pop on CPU 0
    router.push_active_thread_on_cpu(0, Arc::clone(&p2), 0x2222);
    assert_eq!(router.active_pid_on_cpu(0), 202);
    assert_eq!(router.active_tid_on_cpu(0), Some(0x2222));
    assert_eq!(router.active_depth_on_cpu(0), 2);

    let (popped, tid) = router.pop_active_thread_on_cpu(0).unwrap();
    assert_eq!(popped.pid, 202);
    assert_eq!(tid, 0x2222);
    assert_eq!(router.active_pid_on_cpu(0), 101);
    assert_eq!(router.active_tid_on_cpu(0), Some(0x1111));
    assert_eq!(router.active_depth_on_cpu(0), 1);

    router.clear_active_threads_on_cpu(0);
    assert_eq!(router.active_pid_on_cpu(0), 0);
    assert_eq!(router.active_tid_on_cpu(0), None);
    assert_eq!(router.active_depth_on_cpu(0), 0);
    assert_eq!(router.active_pid_on_cpu(2), 303);
    router.clear_active_threads_on_cpu(2);
    assert_eq!(router.active_depth_on_cpu(2), 0);
}

#[test]
fn test_wave15_smp_ring3_pending_count_and_empty_fastpath() {
    assert_eq!(smp_ring3_pending_count(0), 0);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(901, 501, vfs, false);
    let rq = SmpRing3RunQueue::new(4);

    assert_eq!(rq.total_pending(), 0);
    for cpu in 0..4 {
        assert_eq!(rq.pending_count(cpu), 0);
        assert!(rq.pop_local_or_steal(cpu).is_none());
    }

    for i in 0..5u64 {
        let tid = ((proc.pid as u64) << 16) | (i + 2);
        rq.enqueue(SmpThreadLaunch {
            proc: Arc::clone(&proc),
            tid,
            preferred_cpu: 1,
            ctx: SavedRing3Context::new_entry(0x2000_0000 + i * 16, 0x7FFF_0000, tid, 0),
        });
    }
    assert_eq!(rq.pending_count(0), 0);
    assert_eq!(rq.pending_count(1), 5);
    assert_eq!(rq.total_pending(), 5);

    let (t_local, stole_local) = rq.pop_local_or_steal(1).unwrap();
    assert!(!stole_local);
    assert_eq!(t_local.tid & 0xFFFF, 2);
    assert_eq!(rq.pending_count(1), 4);
    assert_eq!(rq.total_pending(), 4);

    let (t_stolen, stole_remote) = rq.pop_local_or_steal(3).unwrap();
    assert!(stole_remote);
    assert_eq!(t_stolen.tid & 0xFFFF, 6);
    assert_eq!(rq.pending_count(1), 3);
    assert_eq!(rq.total_pending(), 3);
    assert_eq!(rq.work_steals(), 1);

    let dropped = rq.clear_cpu(1);
    assert_eq!(dropped, 3);
    assert_eq!(rq.pending_count(1), 0);
    assert_eq!(rq.total_pending(), 0);
    assert!(rq.pop_local_or_steal(0).is_none());
}

#[test]
fn test_wave15_smp_work_pending_count_and_busiest_peer_steal() {
    assert_eq!(smp_work_pending_count(0), 0);

    let eng = SmpWorkStealingEngine::new(4);
    assert_eq!(eng.total_pending(), 0);
    for cpu in 0..4 {
        assert_eq!(eng.pending_count(cpu), 0);
        assert!(eng.pop_local_or_steal(cpu).is_none());
    }

    // CPU 1 has 1 job, CPU 3 has 4 jobs; CPU 0 should steal from CPU 3 (busiest peer).
    eng.enqueue_on_cpu(1, SmpComputeJob { job_id: 10, seed: 1, rounds: 4 });
    for id in 20..24u32 {
        eng.enqueue_on_cpu(3, SmpComputeJob { job_id: id, seed: id as u64, rounds: 4 });
    }
    assert_eq!(eng.pending_count(0), 0);
    assert_eq!(eng.pending_count(1), 1);
    assert_eq!(eng.pending_count(2), 0);
    assert_eq!(eng.pending_count(3), 4);
    assert_eq!(eng.total_pending(), 5);

    let (stolen, did_steal) = eng.pop_local_or_steal(0).unwrap();
    assert!(did_steal);
    assert_eq!(stolen.job_id, 23);
    assert_eq!(eng.pending_count(3), 3);
    assert_eq!(eng.pending_count(1), 1);
    assert_eq!(eng.total_pending(), 4);
    assert_eq!(eng.steals_performed.load(Ordering::Acquire), 1);

    let dropped = eng.clear_cpu(3);
    assert_eq!(dropped, 3);
    assert_eq!(eng.pending_count(3), 0);
    assert_eq!(eng.total_pending(), 1);
    assert_eq!(eng.clear_cpu(1), 1);
    assert_eq!(eng.total_pending(), 0);
    assert!(eng.pop_local_or_steal(2).is_none());
}

#[test]
fn test_wave15_concurrent_proc_stack_no_cross_slot_interference() {
    let router = make_router();
    let vfs = RamFs::new(false);
    let mut handles = Vec::new();

    for cpu in 0..4usize {
        let r = Arc::clone(&router);
        let p_base = BsdProcess::spawn_new((cpu as u32 + 1) * 1000, 501, Arc::clone(&vfs), false);
        let p_nest = BsdProcess::spawn_new((cpu as u32 + 1) * 1000 + 50, 501, Arc::clone(&vfs), false);
        handles.push(std::thread::spawn(move || {
            for iter in 0..200u64 {
                let tid_a = ((cpu as u64 + 1) << 32) | (iter * 2);
                let tid_b = tid_a + 1;
                r.push_active_thread_on_cpu(cpu, Arc::clone(&p_base), tid_a);
                assert_eq!(r.active_pid_on_cpu(cpu), p_base.pid);
                assert_eq!(r.active_tid_on_cpu(cpu), Some(tid_a));
                assert_eq!(r.active_depth_on_cpu(cpu), 1);

                r.push_active_thread_on_cpu(cpu, Arc::clone(&p_nest), tid_b);
                assert_eq!(r.active_pid_on_cpu(cpu), p_nest.pid);
                assert_eq!(r.active_tid_on_cpu(cpu), Some(tid_b));
                assert_eq!(r.active_depth_on_cpu(cpu), 2);

                let (pop_b, got_b) = r.pop_active_thread_on_cpu(cpu).unwrap();
                assert_eq!(pop_b.pid, p_nest.pid);
                assert_eq!(got_b, tid_b);
                assert_eq!(r.active_pid_on_cpu(cpu), p_base.pid);
                assert_eq!(r.active_tid_on_cpu(cpu), Some(tid_a));

                let (pop_a, got_a) = r.pop_active_thread_on_cpu(cpu).unwrap();
                assert_eq!(pop_a.pid, p_base.pid);
                assert_eq!(got_a, tid_a);
                assert_eq!(r.active_pid_on_cpu(cpu), 0);
                assert_eq!(r.active_depth_on_cpu(cpu), 0);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    for cpu in 0..4usize {
        assert_eq!(router.active_depth_on_cpu(cpu), 0);
        assert_eq!(router.active_pid_on_cpu(cpu), 0);
    }
}

#[test]
fn test_wave15_concurrent_smp_work_and_ring3_drain_exact_once() {
    let eng = Arc::new(SmpWorkStealingEngine::new(4));
    let mut expected_xor = 0u64;
    for id in 0..256u32 {
        let job = SmpComputeJob {
            job_id: id,
            seed: 0xABCD_0000u64 ^ (id as u64),
            rounds: 8,
        };
        expected_xor ^= job.execute(0);
        eng.enqueue_on_cpu((id as usize) % 2, job);
    }
    assert_eq!(eng.total_pending(), 256);

    let mut handles = Vec::new();
    for cpu in 0..4usize {
        let e = Arc::clone(&eng);
        handles.push(std::thread::spawn(move || e.drain_worker_loop(cpu, cpu as u8)));
    }
    let total_ran: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(total_ran, 256);
    assert_eq!(eng.total_pending(), 0);
    assert_eq!(eng.combined_digest.load(Ordering::Acquire), expected_xor);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(950, 501, vfs, false);
    let rq = SmpRing3RunQueue::new(4);
    for id in 0..128u64 {
        let tid = ((proc.pid as u64) << 16) | (id + 2);
        rq.enqueue(SmpThreadLaunch {
            proc: Arc::clone(&proc),
            tid,
            preferred_cpu: 0,
            ctx: SavedRing3Context::new_entry(0x3000_0000 + id * 16, 0x7FFF_0000, tid, 0),
        });
    }
    assert_eq!(rq.total_pending(), 128);

    let mut rq_handles = Vec::new();
    for cpu in 0..4usize {
        let q = Arc::clone(&rq);
        rq_handles.push(std::thread::spawn(move || {
            let mut ran = 0usize;
            while let Some((_item, _stole)) = q.pop_local_or_steal(cpu) {
                ran += 1;
            }
            ran
        }));
    }
    let rq_total: usize = rq_handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(rq_total, 128);
    assert_eq!(rq.total_pending(), 0);
    for cpu in 0..4 {
        assert_eq!(rq.pending_count(cpu), 0);
    }
}
