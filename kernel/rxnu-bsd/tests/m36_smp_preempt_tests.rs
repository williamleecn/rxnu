//! Stage M36 (`v6.1.0`) Integration Tests:
//! - Unified 4-Core Per-CPU Preemptive RunQueue (`SmpPreemptBalancer`) affinity & work-stealing rebalance
//! - `SchedulerInner` integration verifying cross-core work stealing & per-CPU dispatch telemetry

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::smp_preempt::SmpPreemptBalancer;
use rxnu_bsd::sched::{SchedProcState, ScheduledProcess, SchedulerInner};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{PreemptDecision, SavedRing3Context};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;

#[test]
fn test_m36_unified_4core_smp_preempt_balancer_work_stealing_and_per_cpu_dispatches() {
    let vfs = RamFs::new(false);
    // All 4 processes share `(pid % 4) == 0` (`PID 100, 104, 108, 112`) so they initially land on CPU 0's deque,
    // forcing logical CPUs 1, 2, and 3 to work-steal from CPU 0's tail!
    let procs: alloc::vec::Vec<_> = [100u32, 104, 108, 112]
        .into_iter()
        .map(|pid| BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false))
        .collect();

    let mut tasks = alloc::vec::Vec::new();
    for (i, p) in procs.into_iter().enumerate() {
        tasks.push(ScheduledProcess {
            proc: p,
            tid: ((100 + (i as u64) * 4) << 16) | 1,
            is_main_thread: true,
            ctx: SavedRing3Context::new_entry(
                0x1000_0000 + (i as u64) * 0x1000,
                0x7FFF_0000,
                i as u64,
                0xA000 + (i as u64) * 0x1000,
            ),
            state: SchedProcState::Ready,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
                sleep_is_post_syscall: false,
        });
    }

    let mut balancer = SmpPreemptBalancer::with_online_cpus(4);
    assert_eq!(balancer.online_cpus(), 4);

    // 1st dispatch on CPU 0 pops locally from front (`idx 0`, `stole == false`)
    let (idx0, cpu0, stole0) = balancer.select_next_ready_task(&tasks, 0).unwrap();
    assert_eq!((cpu0, stole0), (0, false));
    tasks[idx0].state = SchedProcState::Running;

    // 2nd, 3rd, 4th dispatches rotate across CPUs 1, 2, 3 and work-steal from CPU 0's tail!
    let (idx1, cpu1, stole1) = balancer.select_next_ready_task(&tasks, idx0).unwrap();
    assert_eq!((cpu1, stole1), (1, true));
    tasks[idx1].state = SchedProcState::Running;

    let (idx2, cpu2, stole2) = balancer.select_next_ready_task(&tasks, idx1).unwrap();
    assert_eq!((cpu2, stole2), (2, true));
    tasks[idx2].state = SchedProcState::Running;

    let (idx3, cpu3, stole3) = balancer.select_next_ready_task(&tasks, idx2).unwrap();
    assert_eq!((cpu3, stole3), (3, true));
    tasks[idx3].state = SchedProcState::Running;

    assert_eq!(balancer.work_steals(), 3);
    let disp = balancer.per_cpu_dispatches();
    assert_eq!(&disp[0..4], &[1, 1, 1, 1]);

    // Verify full `SchedulerInner` timer preemption uses `smp_balancer` across cores!
    for t in &mut tasks {
        t.state = SchedProcState::Ready;
    }
    tasks[0].state = SchedProcState::Running;
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut sched = SchedulerInner {
        router,
        tasks,
        current_idx: 0,
            tid_to_idx: std::collections::BTreeMap::new(),
        context_switches: 0,
        timer_ticks: 0,
        stats: SyscallStats::default(),
        prune_exited: false,
        workq_pool: std::collections::BTreeMap::new(),
        workq_pending_plain: std::collections::BTreeMap::new(),
        smp_balancer: SmpPreemptBalancer::with_online_cpus(4),
    };

    for step in 0..4 {
        let cur_ctx = sched.tasks[sched.current_idx].ctx;
        match sched.on_timer_tick(&cur_ctx) {
            PreemptDecision::SwitchTo(_) | PreemptDecision::ContinueCurrent => {}
            other => panic!("unexpected decision at step {}: {:?}", step, other),
        }
    }
    assert!(sched.smp_balancer.work_steals() >= 2);
}
