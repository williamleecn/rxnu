//! Phase LV (`M271`, `v54.0.0` GA) — External Integration Tests for Zero-Spin `#410 sigsuspend_nocancel` /
//! `mach_msg_trap` Daemon Parking, Ring-0 `2 s` Sleep Re-Arm, Masked-Signal `sigsuspend` Wakeup, and
//! Live Monotonic Wall-Clock `CPU_STATE_IDLE` (`encode_live_per_cpu_load_words`) Telemetry.

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use std::time::Duration;

use rio_kit::IoRegistry;
use rxnu_bsd::macos_cli_top_ps::encode_live_per_cpu_load_words;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::{
    dispatch_preempt_syscall, sigsuspend_temp_mask_for_thread, smp_preempt,
    with_global_preempt_sched, SchedProcState, ScheduledProcess, SchedulerInner,
};
use rxnu_bsd::signal::{sig_bit, SigActionEntry, SIGUSR1};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_KEVENT_QOS, SYS_KILL, SYS_WRITE};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, SavedRing3Context, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_SIGSUSPEND_NOCANCEL_NUM: u32 = 410;

fn bsd_frame_at_rip(num: u32, a0: u64, a1: u64, a2: u64, user_rip: u64, user_rsp: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip,
        user_rsp,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn mk_task(proc: &Arc<BsdProcess>, tid: u64, is_main_thread: bool, state: SchedProcState) -> ScheduledProcess {
    ScheduledProcess {
        proc: Arc::clone(proc),
        tid,
        is_main_thread,
        ctx: SavedRing3Context::new_entry(0x1000_0100, 0x7FFF_5FBF_F000, 0, proc.cr3_phys()),
        state,
        preemptions_taken: 0,
        syscalls_made: 0,
        io_wait_deadline_ns: None,
        sleep_is_post_syscall: false,
    }
}

#[test]
fn test_m271_a_sigsuspend_and_mach_msg_ignore_unrelated_write_kevent_qos_and_rearm_in_ring0() {
    let vfs = RamFs::new(false);
    let daemon = BsdProcess::spawn_new(45, 0, Arc::clone(&vfs), false);
    let writer = BsdProcess::spawn_new(99, 0, Arc::clone(&vfs), false);
    let lang_chooser = BsdProcess::spawn_new(86, 0, Arc::clone(&vfs), false);

    daemon.signals.lock().set_blocked_mask(sig_bit(SIGUSR1));

    let buf_va = writer
        .task
        .vm
        .lock()
        .map_anonymous_or_file(0x2000_0000, 4096, b"ping", VmProt::RW)
        .unwrap();

    let empty_port = lang_chooser.task.ipc.lock().allocate_receive_port();
    let router = XnuSyscallRouter::new(IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new())));

    let (daemon_main_tid, daemon_wq_tid) = (0x002D_0005u64, 0x002D_0009u64);
    let (writer_tid, lc_rcv_tid, lc_wq_tid) = (0x0063_0001u64, 0x0056_0006u64, 0x0056_0003u64);

    let mut lc_rcv_task = mk_task(&lang_chooser, lc_rcv_tid, false, SchedProcState::SleepingUntilNs(5_000_000_000));
    lc_rcv_task.ctx.rax = 0x0100_001F;
    lc_rcv_task.ctx.rip = 0x7FF8_0093_9A8C;
    lc_rcv_task.ctx.r8 = empty_port.raw() as u64;
    lc_rcv_task.io_wait_deadline_ns = Some(3_600_000_000_000);

    with_global_preempt_sched(|slot| {
        *slot = Some(SchedulerInner {
            router,
            tasks: alloc::vec![
                mk_task(&daemon, daemon_main_tid, true, SchedProcState::Running),
                mk_task(&writer, writer_tid, true, SchedProcState::Ready),
                mk_task(&daemon, daemon_wq_tid, false, SchedProcState::Ready),
                lc_rcv_task,
                mk_task(&lang_chooser, lc_wq_tid, false, SchedProcState::Ready),
            ],
            current_idx: 0,
            tid_to_idx: std::collections::BTreeMap::new(),
            context_switches: 0,
            timer_ticks: 0,
            stats: SyscallStats::default(),
            prune_exited: false,
            workq_pool: BTreeMap::new(),
            workq_pending_plain: BTreeMap::new(),
            smp_balancer: smp_preempt::SmpPreemptBalancer::with_online_cpus(2),
        });
    });

    let park_act = dispatch_preempt_syscall(&bsd_frame_at_rip(
        SYS_SIGSUSPEND_NOCANCEL_NUM, 0, 0, 0, 0x7FF8_0093_F8C6, 0x7FFF_5FBF_F000,
    ));
    assert!(matches!(park_act, SyscallAction::SwitchToRing3Context(_)));
    assert_eq!(sigsuspend_temp_mask_for_thread(45, daemon_main_tid), Some(0));

    let initial_dl = with_global_preempt_sched(|slot| {
        let s = slot.as_mut().unwrap();
        assert_eq!(s.tasks[0].ctx.rip, 0x7FF8_0093_F8C4);
        assert_eq!(s.tasks[0].ctx.rax & 0xFFFF_FFFF, 0x0200_019A);
        let dl = match s.tasks[0].state {
            SchedProcState::SleepingUntilNs(dl) => dl,
            other => panic!("expected SleepingUntilNs, got {:?}", other),
        };
        let prev_cur = s.current_idx;
        if prev_cur != 1 && s.tasks[prev_cur].state == SchedProcState::Running {
            s.tasks[prev_cur].state = SchedProcState::Ready;
        }
        s.tasks[1].state = SchedProcState::Running;
        s.current_idx = 1;
        dl
    });

    let wr_act = dispatch_preempt_syscall(&bsd_frame_at_rip(SYS_WRITE, 1, buf_va, 4, 0x1000_0200, 0x7FFF_5FBF_F000));
    assert!(matches!(wr_act, SyscallAction::ReturnToUser(4)));
    with_global_preempt_sched(|slot| {
        let s = slot.as_mut().unwrap();
        assert!(matches!(s.tasks[0].state, SchedProcState::SleepingUntilNs(_)));
        assert!(matches!(s.tasks[3].state, SchedProcState::SleepingUntilNs(_)));
        s.tasks[1].state = SchedProcState::Ready;
        s.tasks[2].state = SchedProcState::Running;
        s.current_idx = 2;
    });

    let _ = dispatch_preempt_syscall(&bsd_frame_at_rip(SYS_KEVENT_QOS, 0, 0, 0, 0x1000_0300, 0x7FFF_5FBF_F000));
    with_global_preempt_sched(|slot| {
        let s = slot.as_mut().unwrap();
        assert!(matches!(s.tasks[0].state, SchedProcState::SleepingUntilNs(_)));
        s.tasks[2].state = SchedProcState::Ready;
        s.tasks[4].state = SchedProcState::Running;
        s.current_idx = 4;
    });

    let _ = dispatch_preempt_syscall(&bsd_frame_at_rip(SYS_KEVENT_QOS, 0, 0, 0, 0x1000_0320, 0x7FFF_5FBF_F000));

    let probe_now = initial_dl.saturating_add(25_000_000);
    with_global_preempt_sched(|slot| {
        let s = slot.as_mut().unwrap();
        assert!(matches!(s.tasks[3].state, SchedProcState::SleepingUntilNs(_)));
        s.wake_expired_sleepers(probe_now);
        assert_eq!(
            s.tasks[0].state,
            SchedProcState::SleepingUntilNs(probe_now + 2_000_000_000),
            "Ring-0 must re-arm idle sigsuspend_nocancel by +2 s without Ring-3 wake"
        );
        *slot = None;
    });
}

#[test]
fn test_m271_b_sigsuspend_wakes_immediately_for_signal_blocked_in_prev_mask_and_restores_mask() {
    let vfs = RamFs::new(false);
    let daemon = BsdProcess::spawn_new(145, 0, Arc::clone(&vfs), false);
    let sender = BsdProcess::spawn_new(146, 0, Arc::clone(&vfs), false);

    let stack_base = daemon
        .task
        .vm
        .lock()
        .map_anonymous_or_file(0x7FFF_5FBF_D000, 0x4000, &[], VmProt::RW)
        .unwrap();

    let handler_va = 0x1000_4400u64;
    {
        let mut sigs = daemon.signals.lock();
        sigs.set_action(SIGUSR1, SigActionEntry { handler_rip: handler_va, tramp_rip: 0, sa_mask: 0, sa_flags: 0 }).unwrap();
        sigs.set_blocked_mask(sig_bit(SIGUSR1));
    }

    let router = XnuSyscallRouter::new(IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new())));
    let (daemon_tid, sender_tid) = (0x0091_0001u64, 0x0092_0001u64);

    with_global_preempt_sched(|slot| {
        *slot = Some(SchedulerInner {
            router,
            tasks: alloc::vec![
                mk_task(&daemon, daemon_tid, true, SchedProcState::Running),
                mk_task(&sender, sender_tid, true, SchedProcState::Ready),
            ],
            current_idx: 0,
            tid_to_idx: std::collections::BTreeMap::new(),
            context_switches: 0,
            timer_ticks: 0,
            stats: SyscallStats::default(),
            prune_exited: false,
            workq_pool: BTreeMap::new(),
            workq_pending_plain: BTreeMap::new(),
            smp_balancer: smp_preempt::SmpPreemptBalancer::with_online_cpus(2),
        });
    });

    let sigsuspend_frame = bsd_frame_at_rip(
        SYS_SIGSUSPEND_NOCANCEL_NUM, 0, 0, 0, 0x7FF8_0093_F8C6, stack_base + 0x3000,
    );
    let act1 = dispatch_preempt_syscall(&sigsuspend_frame);
    assert!(matches!(act1, SyscallAction::SwitchToRing3Context(_)));
    assert_eq!(daemon.signals.lock().blocked_mask, sig_bit(SIGUSR1));
    assert_eq!(sigsuspend_temp_mask_for_thread(145, daemon_tid), Some(0));

    let kill_act = dispatch_preempt_syscall(&bsd_frame_at_rip(SYS_KILL, 145, SIGUSR1 as u64, 0, 0x1000_0500, 0x7FFF_5FBF_F000));
    assert!(matches!(kill_act, SyscallAction::ReturnToUser(0)));

    with_global_preempt_sched(|slot| {
        let s = slot.as_mut().unwrap();
        assert_eq!(s.tasks[0].state, SchedProcState::Ready);
        s.tasks[1].state = SchedProcState::Ready;
        s.tasks[0].state = SchedProcState::Running;
        s.current_idx = 0;
    });

    let act2 = dispatch_preempt_syscall(&sigsuspend_frame);
    match act2 {
        SyscallAction::SwitchToRing3Context(sig_ctx) => assert_eq!(sig_ctx.rip, handler_va),
        other => panic!("expected SwitchToRing3Context(handler_va), got {:?}", other),
    }
    assert_eq!(sigsuspend_temp_mask_for_thread(145, daemon_tid), None);
    with_global_preempt_sched(|slot| *slot = None);
}

#[test]
fn test_m271_c_encode_live_per_cpu_load_words_monotonic_idle_ticks() {
    let (ncpus0, per0, tot0) = encode_live_per_cpu_load_words();
    assert!(ncpus0 >= 1);
    assert_eq!(per0.len(), (ncpus0 as usize) * 4);
    assert!(per0[2] >= 12_000, "initial CPU_STATE_IDLE must be >= 12_000");
    let total_sum0 = (tot0[0] as u64) + (tot0[1] as u64) + (tot0[2] as u64) + (tot0[3] as u64);
    assert!((tot0[2] as u64) * 100 / total_sum0 >= 80, "idle share must exceed 80%");

    std::thread::sleep(Duration::from_millis(35));
    let (_ncpus1, per1, tot1) = encode_live_per_cpu_load_words();
    assert!(
        per1[2] > per0[2] && tot1[2] > tot0[2],
        "CPU_STATE_IDLE ticks must strictly increase across time ({} -> {})",
        tot0[2],
        tot1[2]
    );
}
