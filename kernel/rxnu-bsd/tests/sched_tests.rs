#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::*;

use core::sync::atomic::Ordering;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{PreemptDecision, SavedRing3Context};
use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;

#[test]
fn test_round_robin_preempt_state_machine() {
    let vfs = RamFs::new(false);
    let p1 = BsdProcess::spawn_new(201, 501, Arc::clone(&vfs), false);
    let p2 = BsdProcess::spawn_new(202, 501, Arc::clone(&vfs), false);

    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let mig = IokitMigServer::new(reg, exec);
    let router = XnuSyscallRouter::new(mig);

    let mut sched = SchedulerInner {
        router,
        tasks: alloc::vec![
            ScheduledProcess {
                proc: p1,
                tid: 1,
                is_main_thread: true,
                ctx: SavedRing3Context::new_entry(0x1000, 0x9000, 1, 0xA000),
                state: SchedProcState::Running,
                preemptions_taken: 0,
                syscalls_made: 0,
                io_wait_deadline_ns: None,
                sleep_is_post_syscall: false,
            },
            ScheduledProcess {
                proc: p2,
                tid: 2,
                is_main_thread: true,
                ctx: SavedRing3Context::new_entry(0x2000, 0x9000, 2, 0xB000),
                state: SchedProcState::Ready,
                preemptions_taken: 0,
                syscalls_made: 0,
                io_wait_deadline_ns: None,
                sleep_is_post_syscall: false,
            },
        ],
        current_idx: 0,
            tid_to_idx: std::collections::BTreeMap::new(),
        context_switches: 0,
        workq_pool: std::collections::BTreeMap::new(),
        workq_pending_plain: std::collections::BTreeMap::new(),
        timer_ticks: 0,
        stats: SyscallStats::default(),
        prune_exited: false,
        smp_balancer: smp_preempt::SmpPreemptBalancer::with_online_cpus(2),
    };

    let c0 = SavedRing3Context::new_entry(0x1055, 0x8FF0, 1, 0xA000);
    match sched.on_timer_tick(&c0) {
        PreemptDecision::SwitchTo(next) => {
            assert_eq!(next.cr3_phys, 0xB000);
            sched.current_idx = 1;
        }
        _ => panic!("expected SwitchTo task 1"),
    }
    assert_eq!(sched.tasks[0].ctx.rip, 0x1055);
    assert_eq!(sched.context_switches, 1);
}

#[test]
fn test_smp_work_stealing_load_balance() {
    let eng = SmpWorkStealingEngine::new(2);
    let mut expected_xor = 0u64;
    for id in 0..6u32 {
        let job = SmpComputeJob {
            job_id: id,
            seed: 0xABCD_0000 + (id as u64),
            rounds: 64,
        };
        expected_xor ^= job.execute(0);
        eng.enqueue_on_cpu(0, job);
    }

    let (j_c1, stole1) = eng.pop_local_or_steal(1).unwrap();
    assert!(stole1 && j_c1.job_id == 5);
    eng.combined_digest
        .fetch_xor(j_c1.execute(1), Ordering::SeqCst);
    eng.per_cpu_completed[1].fetch_add(1, Ordering::SeqCst);

    eng.drain_worker_loop(0, 0);
    assert_eq!(eng.steals_performed.load(Ordering::SeqCst), 1);
    assert_eq!(
        eng.per_cpu_completed[0].load(Ordering::SeqCst)
            + eng.per_cpu_completed[1].load(Ordering::SeqCst),
        6
    );
    assert_eq!(eng.combined_digest.load(Ordering::SeqCst), expected_xor);
}
