//! Phase LVIII (`M287b`) — Go 1.23 `GOMAXPROCS=2` `SIGURG` Async Preemption Integration Tests:
//! - Child thread mask inheritance on `#360 bsdthread_create` (`newosproc` `sigset_all`) & cleanup on `#361 bsdthread_terminate`
//! - Concurrent `M0` + `M1` + `sysmon` independent per-thread `SIGURG` (`sa_mask = 0xFFFF_FFFF`) delivery & `#184 sigreturn` without cross-thread `blocked_mask` clobbering
//! - `#331 __disable_threadsignal` per-thread isolation
//! - `SIGURG` interrupting `#515 ulock_wait` (`ULF_NO_ERRNO` -> `-EINTR` / `CF=0` & standard -> `EINTR` / `CF=1`), `#305 psynch_cvwait` (`EINTR` after `npmtx` drop), and `#369 kevent64` (`rip - 2` -> `EINTR` even with `SA_RESTART`) + `netpollBreak` wakeup.

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::{Kevent64Wire, EVFILT_READ, EVFILT_USER, EV_ADD, EV_CLEAR};
use rxnu_bsd::macos_cli_go_py_consts::{
    DarwinMContext64, DarwinStackT, DarwinUContext64, DARWIN_MINSIGSTKSZ,
    KEVENT_FLAG_IMMEDIATE_DARWIN, NOTE_TRIGGER, SA_64REGSET, SA_ONSTACK, SA_RESTART, SA_SIGINFO,
    SA_USERTRAMP, UC_FLAVOR_64,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::ulock_consts::{ULF_NO_ERRNO, UL_COMPARE_AND_WAIT};
use rxnu_bsd::sched::ulock_turnstile::ulock_turnstile_telemetry_summary;
use rxnu_bsd::sched::{
    ap_preempt, dispatch_preempt_syscall, prepare_interrupted_restart_ctx_for_signal, smp_preempt,
    with_global_preempt_sched, SchedProcState, ScheduledProcess, SchedulerInner,
    SYS_BSDTHREAD_CREATE, SYS_BSDTHREAD_TERMINATE, SYS_ULOCK_WAIT,
};
use rxnu_bsd::signal::{SigActionEntry, SIGURG, UNBLOCKABLE_SIG_MASK};
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, F_SETFL, SYS_DISABLE_THREADSIGNAL, SYS_FCNTL, SYS_KEVENT64,
    SYS_KQUEUE, SYS_PIPE, SYS_PSYNCH_CVWAIT, SYS_PSYNCH_MUTEXWAIT, SYS_PTHREAD_KILL,
    SYS_PTHREAD_SIGMASK, SYS_READ, SYS_SIGALTSTACK, SYS_SIGRETURN, SYS_WRITE,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, set_active_syscall_user_gs_base, PreemptDecision, SavedRing3Context,
    SyscallAction, SyscallFrame, MACH_TRAP_MACH_MSG, SYSCALL_CLASS_MACH, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::{IpcPort, KernelObject};
use rxnu_mig_iokit::IokitMigServer;

const SIG_SETMASK_DARWIN: u64 = 3;
const O_NONBLOCK_DARWIN: u64 = 0x0004;
const GO_SIGTRAMP_RIP: u64 = 0x0000_0001_0008_1000;
const GO_SIGHANDLER_RIP: u64 = 0x0000_0001_0008_2000;

static SCHED_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[allow(clippy::too_many_arguments)]
fn bsd_frame6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    user_rip: u64,
    user_rsp: u64,
) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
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

#[allow(clippy::too_many_arguments)]
fn call_bsd(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    rip: u64,
    rsp: u64,
) -> SyscallAction {
    dispatch_preempt_syscall(&bsd_frame6(num, a0, a1, a2, a3, a4, a5, rip, rsp))
}

fn make_router() -> Arc<XnuSyscallRouter> {
    XnuSyscallRouter::new(IokitMigServer::new(
        IoRegistry::new(),
        Arc::new(KernelExecutor::new()),
    ))
}

fn make_go_thread_task(
    proc: &Arc<BsdProcess>,
    tid: u64,
    is_main_thread: bool,
    rip: u64,
    rsp: u64,
    gs_base: u64,
    state: SchedProcState,
) -> (ScheduledProcess, u32) {
    proc.register_thread(tid, gs_base);
    let port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Thread { tid, pid: proc.pid }))
        .unwrap()
        .raw();
    let mut ctx = SavedRing3Context::new_entry(rip, rsp, 0, proc.cr3_phys());
    ctx.user_gs_base = gs_base;
    let task = ScheduledProcess {
        proc: Arc::clone(proc),
        tid,
        is_main_thread,
        ctx,
        state,
        preemptions_taken: 0,
        syscalls_made: 0,
        io_wait_deadline_ns: None,
        sleep_is_post_syscall: false,
    };
    (task, port)
}

struct Go3ThreadHarness {
    proc: Arc<BsdProcess>,
    scratch_va: u64,
    stacks_va: u64,
    m0_tid: u64,
    m1_tid: u64,
    sysmon_tid: u64,
    m0_port: u32,
    m1_port: u32,
}

fn setup_go_3thread_harness(pid: u32, scratch_hint: u64, stacks_hint: u64) -> Go3ThreadHarness {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(pid, 501, Arc::clone(&vfs), false);
    let scratch_va = proc
        .task
        .vm
        .lock()
        .map_anonymous_or_file(scratch_hint, 0x4000, &[], VmProt::RW)
        .unwrap();
    let stacks_va = proc
        .task
        .vm
        .lock()
        .map_anonymous_or_file(stacks_hint, 0x4_0000, &[], VmProt::RW)
        .unwrap();
    let m0_tid = proc.main_tid();
    let m1_tid = proc.alloc_tid();
    let sysmon_tid = proc.alloc_tid();
    let (m0_task, m0_port) = make_go_thread_task(
        &proc, m0_tid, true, 0x1001_1110, stacks_va + 0x0FC0, 0x6100_1000, SchedProcState::Running,
    );
    let (m1_task, m1_port) = make_go_thread_task(
        &proc, m1_tid, false, 0x1001_2220, stacks_va + 0x1FC0, 0x6100_2000, SchedProcState::Ready,
    );
    let (sysmon_task, _) = make_go_thread_task(
        &proc, sysmon_tid, false, 0x1001_3330, stacks_va + 0x2FC0, 0x6100_3000, SchedProcState::Ready,
    );
    with_global_preempt_sched(|slot| {
        *slot = Some(SchedulerInner {
            router: make_router(),
            tasks: alloc::vec![m0_task, m1_task, sysmon_task],
            current_idx: 0,
            context_switches: 0,
            timer_ticks: 0,
            stats: SyscallStats::default(),
            prune_exited: false,
            workq_pool: BTreeMap::new(),
            workq_pending_plain: BTreeMap::new(),
            smp_balancer: smp_preempt::SmpPreemptBalancer::with_online_cpus(2),
        });
    });
    Go3ThreadHarness { proc, scratch_va, stacks_va, m0_tid, m1_tid, sysmon_tid, m0_port, m1_port }
}

fn select_running_idx(idx: usize) {
    ap_preempt::set_cpu_active_task_idx(0, idx);
    ap_preempt::set_cpu_active_task_idx(1, usize::MAX);
    with_global_preempt_sched(|slot| {
        let s = slot.as_mut().unwrap();
        for (i, t) in s.tasks.iter_mut().enumerate() {
            if i != idx && t.state == SchedProcState::Running {
                t.state = SchedProcState::Ready;
            }
        }
        s.tasks[idx].state = SchedProcState::Running;
        s.current_idx = idx;
        let _ = set_active_syscall_user_gs_base(s.tasks[idx].ctx.user_gs_base);
    });
}

fn cleanup_sched() {
    ap_preempt::set_cpu_active_task_idx(0, usize::MAX);
    ap_preempt::set_cpu_active_task_idx(1, usize::MAX);
    with_global_preempt_sched(|s| *s = None);
    let _ = set_active_syscall_user_gs_base(0);
}

fn install_go_sigurg_handler_and_altstacks(
    proc: &Arc<BsdProcess>,
    scratch_va: u64,
    thread_slots: &[(usize, u64)],
) {
    proc.signals
        .lock()
        .set_action(
            SIGURG,
            SigActionEntry {
                handler_rip: GO_SIGHANDLER_RIP,
                tramp_rip: GO_SIGTRAMP_RIP,
                sa_mask: 0xFFFF_FFFF,
                sa_flags: SA_ONSTACK | SA_RESTART | SA_SIGINFO | SA_USERTRAMP | SA_64REGSET,
            },
        )
        .unwrap();

    for &(task_idx, alt_sp) in thread_slots {
        let _ = proc
            .task
            .vm
            .lock()
            .map_anonymous_or_file(alt_sp, DARWIN_MINSIGSTKSZ as usize, &[], VmProt::RW)
            .unwrap();
        let st = DarwinStackT::new(alt_sp, DARWIN_MINSIGSTKSZ, 0);
        proc.task.vm.lock().write_user_bytes(scratch_va, &st.encode()).unwrap();
        select_running_idx(task_idx);
        let rsp = with_global_preempt_sched(|s| s.as_ref().unwrap().tasks[task_idx].ctx.rsp);
        assert!(matches!(
            call_bsd(SYS_SIGALTSTACK, scratch_va, 0, 0, 0, 0, 0, 0x1000_0100, rsp),
            SyscallAction::ReturnToUser(0)
        ));
    }
}

fn decode_delivered_darwin_frame(proc: &BsdProcess, uctx_va: u64) -> (DarwinUContext64, DarwinMContext64) {
    let mut vm = proc.task.vm.lock();
    let u56 = vm.read_user_bytes(uctx_va, DarwinUContext64::SIZE).unwrap();
    let uctx = DarwinUContext64::decode(&u56).unwrap();
    let mraw = vm.read_user_bytes(uctx.uc_mcontext, DarwinMContext64::SIZE).unwrap();
    let mctx = DarwinMContext64::decode(&mraw).unwrap();
    (uctx, mctx)
}

#[test]
fn test_m287b_1_bsdthread_create_inherits_newosproc_sigset_all_and_bsdthread_terminate_cleans_mask() {
    let _guard = SCHED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    cleanup_sched();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(5801, 501, Arc::clone(&vfs), false);
    let scratch_va = proc.task.vm.lock().map_anonymous_or_file(0x2100_0000, 0x4000, &[], VmProt::RW).unwrap();
    let stacks_va = proc.task.vm.lock().map_anonymous_or_file(0x7000_0000, 0x3_0000, &[], VmProt::RW).unwrap();
    let m0_tid = proc.main_tid();
    let sysmon_tid = proc.alloc_tid();
    let (m0_task, _) = make_go_thread_task(&proc, m0_tid, true, 0x1000_1000, stacks_va + 0x0FF0, 0x6000_1000, SchedProcState::Running);
    let (sysmon_task, _) = make_go_thread_task(&proc, sysmon_tid, false, 0x1000_2000, stacks_va + 0x1FF0, 0x6000_2000, SchedProcState::Ready);

    with_global_preempt_sched(|slot| {
        *slot = Some(SchedulerInner {
            router: make_router(),
            tasks: alloc::vec![m0_task, sysmon_task],
            current_idx: 0,
            context_switches: 0,
            timer_ticks: 0,
            stats: SyscallStats::default(),
            prune_exited: false,
            workq_pool: BTreeMap::new(),
            workq_pending_plain: BTreeMap::new(),
            smp_balancer: smp_preempt::SmpPreemptBalancer::with_online_cpus(2),
        });
    });
    install_go_sigurg_handler_and_altstacks(&proc, scratch_va, &[(0, 0x3100_0000)]);

    // Simulate Go `newosproc`: M0 sets `sigset_all`, spawns M1 via `#360 bsdthread_create`, and restores M0's mask.
    proc.task.vm.lock().write_user_bytes(scratch_va, &0xFFFF_FFFFu32.to_le_bytes()).unwrap();
    proc.task.vm.lock().write_user_bytes(scratch_va + 16, &0u32.to_le_bytes()).unwrap();
    select_running_idx(0);
    assert!(matches!(
        call_bsd(SYS_PTHREAD_SIGMASK, SIG_SETMASK_DARWIN, scratch_va, scratch_va + 8, 0, 0, 0, 0x1000_1010, stacks_va + 0x0FF0),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(proc.signals.lock().blocked_mask_for_thread(m0_tid), !UNBLOCKABLE_SIG_MASK);

    let m1_tid = match call_bsd(
        SYS_BSDTHREAD_CREATE, 0x1000_3000, 0xCAFE_BABE, stacks_va + 0x2FF0, 0x6000_3000, 0, 0, 0x1000_1020, stacks_va + 0x0FF0,
    ) {
        SyscallAction::ReturnToUser(tid) if tid > 0 => tid as u64,
        other => panic!("expected child tid from bsdthread_create, got {:?}", other),
    };
    let m1_port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Thread { tid: m1_tid, pid: proc.pid }))
        .unwrap()
        .raw();

    assert!(matches!(
        call_bsd(SYS_PTHREAD_SIGMASK, SIG_SETMASK_DARWIN, scratch_va + 16, 0, 0, 0, 0, 0x1000_1030, stacks_va + 0x0FF0),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(proc.signals.lock().blocked_mask_for_thread(m0_tid), 0);
    assert_eq!(proc.signals.lock().blocked_mask_for_thread(m1_tid), !UNBLOCKABLE_SIG_MASK);

    // Early `SIGURG` from `sysmon` to M1 before `#53 sigaltstack` must stay masked!
    select_running_idx(1);
    assert!(matches!(
        call_bsd(SYS_PTHREAD_KILL, m1_port as u64, SIGURG as u64, 0, 0, 0, 0, 0x1000_2010, stacks_va + 0x1FF0),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(!proc.signals.lock().has_deliverable_for_thread(proc.pid, m1_tid));

    // M1 registers `gsignal` altstack and unmasks via `minitSignalMask` -> queued `SIGURG` becomes deliverable!
    install_go_sigurg_handler_and_altstacks(&proc, scratch_va + 64, &[(2, 0x3102_0000)]);
    select_running_idx(2);
    let m1_uctx_va = match call_bsd(SYS_PTHREAD_SIGMASK, SIG_SETMASK_DARWIN, scratch_va + 16, 0, 0, 0, 0, 0x1000_3010, stacks_va + 0x2FF0) {
        SyscallAction::SwitchToRing3Context(sig_ctx) => {
            assert_eq!(sig_ctx.rip, GO_SIGTRAMP_RIP);
            assert!((0x3102_0000..0x3102_8000).contains(&sig_ctx.rsp));
            sig_ctx.r8
        }
        other => panic!("expected immediate SIGURG delivery on M1 pthread_sigmask unmask, got {:?}", other),
    };
    assert!(matches!(
        call_bsd(SYS_SIGRETURN, m1_uctx_va, UC_FLAVOR_64 as u64, 0, 0, 0, 0, GO_SIGTRAMP_RIP + 16, 0x3102_7000),
        SyscallAction::SwitchToRing3Context(_)
    ));
    assert_eq!(proc.signals.lock().blocked_mask_for_thread(m1_tid), 0);

    // `#361 bsdthread_terminate` cleans M1's thread mask without perturbing M0.
    assert!(matches!(
        call_bsd(SYS_BSDTHREAD_TERMINATE, 0, 0, 0, 0, 0, 0, 0x1000_3020, stacks_va + 0x2FF0),
        SyscallAction::SwitchToRing3Context(_)
    ));
    assert_eq!(proc.signals.lock().blocked_mask_for_thread(m0_tid), 0);
    cleanup_sched();
}

#[test]
fn test_m287b_2_concurrent_m0_m1_independent_sigurg_sa_mask_all_sigreturn_and_disable_threadsignal() {
    let _guard = SCHED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    cleanup_sched();
    let h = setup_go_3thread_harness(5802, 0x2200_0000, 0x7100_0000);
    h.proc.signals.lock().set_blocked_mask_for_thread(h.m0_tid, true, 0);
    h.proc.signals.lock().set_blocked_mask_for_thread(h.m1_tid, false, 0);
    h.proc.signals.lock().set_blocked_mask_for_thread(h.sysmon_tid, false, 0);
    install_go_sigurg_handler_and_altstacks(&h.proc, h.scratch_va, &[(0, 0x3200_0000), (1, 0x3202_0000)]);

    // 1. `sysmon` sends `SIGURG` (`sa_mask = 0xFFFF_FFFF`) to M0: M0 masks all signals, M1 stays unmasked (`0`)!
    select_running_idx(2);
    assert!(matches!(
        call_bsd(SYS_PTHREAD_KILL, h.m0_port as u64, SIGURG as u64, 0, 0, 0, 0, 0x1001_3340, h.stacks_va + 0x2FC0),
        SyscallAction::ReturnToUser(0)
    ));
    let m0_uctx_va = with_global_preempt_sched(|slot| {
        let s = slot.as_mut().unwrap();
        s.tasks[2].state = SchedProcState::Ready;
        match s.activate_ready_task_with_signals(0, 2) {
            PreemptDecision::SwitchTo(sig_ctx) => {
                assert_eq!(sig_ctx.rip, GO_SIGTRAMP_RIP);
                assert_eq!(sig_ctx.rdi, GO_SIGHANDLER_RIP);
                sig_ctx.r8
            }
            other => panic!("expected SwitchTo M0 SIGURG handler, got {:?}", other),
        }
    });
    assert_eq!(h.proc.signals.lock().blocked_mask_for_thread(h.m0_tid), !UNBLOCKABLE_SIG_MASK);
    assert_eq!(h.proc.signals.lock().blocked_mask_for_thread(h.m1_tid), 0);

    // 2. While M0 is inside its handler, `sysmon` sends `SIGURG` to M1 -> AP#1 claims M1 with `uc_sigmask == 0`!
    select_running_idx(2);
    assert!(matches!(
        call_bsd(SYS_PTHREAD_KILL, h.m1_port as u64, SIGURG as u64, 0, 0, 0, 0, 0x1001_3350, h.stacks_va + 0x2FC0),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(h.proc.signals.lock().has_deliverable_for_thread(h.proc.pid, h.m1_tid));

    let m1_uctx_va = with_global_preempt_sched(|slot| {
        let s = slot.as_mut().unwrap();
        s.tasks[0].state = SchedProcState::Running;
        s.tasks[2].state = SchedProcState::SleepingUntilNs(u64::MAX);
        s.tasks[1].state = SchedProcState::Ready;
        let (sig_ctx, _) = s.claim_ready_task_for_cpu(1).expect("AP#1 must claim M1");
        assert_eq!(sig_ctx.rip, GO_SIGTRAMP_RIP);
        sig_ctx.r8
    });
    let (m1_uctx, m1_mctx) = decode_delivered_darwin_frame(&h.proc, m1_uctx_va);
    assert_eq!(m1_uctx.uc_sigmask, 0);
    assert_eq!(m1_mctx.ss.rip, 0x1001_2220);

    // 3. M0 calls `#184 sigreturn`: M0 unmasks to `0` and syncs `tasks[0].ctx`, while M1 remains masked!
    select_running_idx(0);
    match call_bsd(SYS_SIGRETURN, m0_uctx_va, UC_FLAVOR_64 as u64, 0, 0, 0, 0, GO_SIGTRAMP_RIP + 16, 0x3200_7000) {
        SyscallAction::SwitchToRing3Context(ctx) => assert_eq!(ctx.rip, 0x1001_1110),
        other => panic!("expected SwitchToRing3Context on M0 sigreturn, got {:?}", other),
    }
    with_global_preempt_sched(|s| assert_eq!(s.as_ref().unwrap().tasks[0].ctx.rip, 0x1001_1110));
    assert_eq!(h.proc.signals.lock().blocked_mask_for_thread(h.m0_tid), 0);
    assert_eq!(h.proc.signals.lock().blocked_mask_for_thread(h.m1_tid), !UNBLOCKABLE_SIG_MASK);

    // 4. M1 calls `#184 sigreturn`: M1 unmasks to `0`.
    select_running_idx(1);
    match call_bsd(SYS_SIGRETURN, m1_uctx_va, UC_FLAVOR_64 as u64, 0, 0, 0, 0, GO_SIGTRAMP_RIP + 16, 0x3202_7000) {
        SyscallAction::SwitchToRing3Context(ctx) => assert_eq!(ctx.rip, 0x1001_2220),
        other => panic!("expected SwitchToRing3Context on M1 sigreturn, got {:?}", other),
    }
    assert_eq!(h.proc.signals.lock().blocked_mask_for_thread(h.m1_tid), 0);

    // 5. `#331 __disable_threadsignal(1)` on `sysmon` isolates signal suppression strictly to `sysmon`.
    select_running_idx(2);
    assert!(matches!(
        call_bsd(SYS_DISABLE_THREADSIGNAL, 1, 0, 0, 0, 0, 0, 0x1001_3360, h.stacks_va + 0x2FC0),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(h.proc.vfs.phase24.pthread_cwd_cancel.is_threadsignal_disabled(h.proc.pid, h.sysmon_tid));
    assert!(!h.proc.vfs.phase24.pthread_cwd_cancel.is_threadsignal_disabled(h.proc.pid, h.m0_tid));
    assert_eq!(h.proc.signals.lock().blocked_mask_for_thread(h.sysmon_tid), !UNBLOCKABLE_SIG_MASK);
    assert_eq!(h.proc.signals.lock().blocked_mask_for_thread(h.m0_tid), 0);
    assert_eq!(h.proc.signals.lock().blocked_mask_for_thread(h.m1_tid), 0);
    cleanup_sched();
}

#[test]
fn test_m287b_3_sigurg_interrupts_ulock_wait_ulf_no_errno_neg_eintr_and_standard_eintr() {
    let _guard = SCHED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    cleanup_sched();
    let h = setup_go_3thread_harness(5803, 0x2300_0000, 0x7200_0000);
    let (ulock_word0, ulock_word1) = (h.scratch_va + 0x400, h.scratch_va + 0x410);
    h.proc.task.vm.lock().write_user_bytes(ulock_word0, &1u32.to_le_bytes()).unwrap();
    h.proc.task.vm.lock().write_user_bytes(ulock_word1, &1u32.to_le_bytes()).unwrap();
    install_go_sigurg_handler_and_altstacks(&h.proc, h.scratch_va, &[(0, 0x3300_0000), (1, 0x3302_0000)]);

    // Park M0 in untimed `ULF_NO_ERRNO` `ulock_wait` and M1 in untimed standard `ulock_wait`.
    select_running_idx(0);
    assert!(matches!(
        call_bsd(SYS_ULOCK_WAIT, (UL_COMPARE_AND_WAIT as u64) | ULF_NO_ERRNO, ulock_word0, 1, 0, 0, 0, 0x1002_1050, h.stacks_va + 0x0FC0),
        SyscallAction::SwitchToRing3Context(_)
    ));
    select_running_idx(1);
    assert!(matches!(
        call_bsd(SYS_ULOCK_WAIT, UL_COMPARE_AND_WAIT as u64, ulock_word1, 1, 0, 0, 0, 0x1002_2050, h.stacks_va + 0x1FC0),
        SyscallAction::SwitchToRing3Context(_)
    ));

    select_running_idx(2);
    for port in [h.m0_port, h.m1_port] {
        assert!(matches!(
            call_bsd(SYS_PTHREAD_KILL, port as u64, SIGURG as u64, 0, 0, 0, 0, 0x1002_3050, h.stacks_va + 0x2FC0),
            SyscallAction::ReturnToUser(0)
        ));
    }
    assert!(ulock_turnstile_telemetry_summary().contains("active_turnstiles=0"));

    let neg_eintr = (-(Errno::Eintr.code() as i64)) as u64;
    let pos_eintr = Errno::Eintr.code() as u64;
    let (m0_uctx_va, m1_uctx_va) = with_global_preempt_sched(|slot| {
        let s = slot.as_mut().unwrap();
        assert_eq!((s.tasks[0].state, s.tasks[0].ctx.rax, s.tasks[0].ctx.rflags & 1), (SchedProcState::Ready, neg_eintr, 0));
        assert_eq!((s.tasks[1].state, s.tasks[1].ctx.rax, s.tasks[1].ctx.rflags & 1), (SchedProcState::Ready, pos_eintr, 1));
        s.tasks[2].state = SchedProcState::SleepingUntilNs(u64::MAX);
        let u0 = match s.activate_ready_task_with_signals(0, 2) {
            PreemptDecision::SwitchTo(c) => c.r8,
            other => panic!("expected SwitchTo M0 SIGURG, got {:?}", other),
        };
        let (c1, _) = s.claim_ready_task_for_cpu(1).unwrap();
        (u0, c1.r8)
    });

    let (_, m0_mctx) = decode_delivered_darwin_frame(&h.proc, m0_uctx_va);
    assert_eq!((m0_mctx.ss.rip, m0_mctx.ss.rax, m0_mctx.ss.rflags & 1), (0x1002_1050, neg_eintr, 0));
    let (_, m1_mctx) = decode_delivered_darwin_frame(&h.proc, m1_uctx_va);
    assert_eq!((m1_mctx.ss.rip, m1_mctx.ss.rax, m1_mctx.ss.rflags & 1), (0x1002_2050, pos_eintr, 1));

    // Also test pre-block `ulock_wait` when `SIGURG` is already deliverable on M0.
    select_running_idx(0);
    let _ = call_bsd(SYS_SIGRETURN, m0_uctx_va, UC_FLAVOR_64 as u64, 0, 0, 0, 0, GO_SIGTRAMP_RIP + 16, 0x3300_7000);
    select_running_idx(2);
    let _ = call_bsd(SYS_PTHREAD_KILL, h.m0_port as u64, SIGURG as u64, 0, 0, 0, 0, 0x1002_3060, h.stacks_va + 0x2FC0);
    select_running_idx(0);
    match call_bsd(SYS_ULOCK_WAIT, (UL_COMPARE_AND_WAIT as u64) | ULF_NO_ERRNO, ulock_word0, 1, 0, 0, 0, 0x1002_1080, h.stacks_va + 0x0FC0) {
        SyscallAction::SwitchToRing3Context(sig_ctx) => {
            let (_, mc) = decode_delivered_darwin_frame(&h.proc, sig_ctx.r8);
            assert_eq!((mc.ss.rip, mc.ss.rax, mc.ss.rflags & 1), (0x1002_1080, neg_eintr, 0));
        }
        other => panic!("expected pre-block ulock_wait SIGURG SwitchToRing3Context, got {:?}", other),
    }
    cleanup_sched();
}

#[test]
fn test_m287b_4_sigurg_interrupts_untimed_and_preblock_psynch_cvwait_eintr_after_npmtx_drop() {
    let _guard = SCHED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    cleanup_sched();
    let h = setup_go_3thread_harness(5804, 0x2400_0000, 0x7300_0000);
    let (cv_uaddr, mtx_uaddr) = (h.scratch_va + 0x500, h.scratch_va + 0x540);
    install_go_sigurg_handler_and_altstacks(&h.proc, h.scratch_va, &[(0, 0x3400_0000)]);

    // 1. Untimed `BlockedPsynch { is_cv: true, deadline_ns: None }` wakes with `EINTR` on `SIGURG`.
    select_running_idx(0);
    assert!(matches!(
        call_bsd(SYS_PSYNCH_CVWAIT, cv_uaddr, 0x100, 0, 0, 0, 0, 0x1003_1060, h.stacks_va + 0x0FC0),
        SyscallAction::SwitchToRing3Context(_)
    ));
    select_running_idx(2);
    assert!(matches!(
        call_bsd(SYS_PTHREAD_KILL, h.m0_port as u64, SIGURG as u64, 0, 0, 0, 0, 0x1003_3050, h.stacks_va + 0x2FC0),
        SyscallAction::ReturnToUser(0)
    ));

    let m0_uctx_va = with_global_preempt_sched(|slot| {
        let s = slot.as_mut().unwrap();
        assert_eq!((s.tasks[0].state, s.tasks[0].ctx.rax, s.tasks[0].ctx.rflags & 1), (SchedProcState::Ready, Errno::Eintr.code() as u64, 1));
        s.tasks[2].state = SchedProcState::Ready;
        match s.activate_ready_task_with_signals(0, 2) {
            PreemptDecision::SwitchTo(c) => c.r8,
            other => panic!("expected SwitchTo M0 SIGURG on cvwait, got {:?}", other),
        }
    });
    let (_, m0_mctx) = decode_delivered_darwin_frame(&h.proc, m0_uctx_va);
    assert_eq!((m0_mctx.ss.rip, m0_mctx.ss.rax, m0_mctx.ss.rflags & 1), (0x1003_1060, Errno::Eintr.code() as u64, 1));
    select_running_idx(0);
    let _ = call_bsd(SYS_SIGRETURN, m0_uctx_va, UC_FLAVOR_64 as u64, 0, 0, 0, 0, GO_SIGTRAMP_RIP + 16, 0x3400_7000);

    // 2. Pre-block `psynch_cvwait` with pending `SIGURG` MUST drop `npmtx` (waking M1) before returning `EINTR`!
    select_running_idx(1);
    assert!(matches!(
        call_bsd(SYS_PSYNCH_MUTEXWAIT, mtx_uaddr, 0x200, 0, h.m0_tid, 0, 0, 0x1003_2040, h.stacks_va + 0x1FC0),
        SyscallAction::SwitchToRing3Context(_)
    ));
    select_running_idx(2);
    let _ = call_bsd(SYS_PTHREAD_KILL, h.m0_port as u64, SIGURG as u64, 0, 0, 0, 0, 0x1003_3080, h.stacks_va + 0x2FC0);

    select_running_idx(0);
    match call_bsd(SYS_PSYNCH_CVWAIT, cv_uaddr, 0x100, 0, mtx_uaddr, 0x0000_0100_0000_0200, 0, 0x1003_10C0, h.stacks_va + 0x0FC0) {
        SyscallAction::SwitchToRing3Context(sig_ctx) => {
            let (_, mc) = decode_delivered_darwin_frame(&h.proc, sig_ctx.r8);
            assert_eq!((mc.ss.rax, mc.ss.rflags & 1), (Errno::Eintr.code() as u64, 1));
        }
        other => panic!("expected SwitchToRing3Context(SIGURG/EINTR), got {:?}", other),
    }
    with_global_preempt_sched(|s| assert_eq!(s.as_ref().unwrap().tasks[1].state, SchedProcState::Ready));
    cleanup_sched();
}

#[test]
fn test_m287b_5_sigurg_and_netpoll_break_wake_preemptive_kevent64_and_convert_rip_minus_2_to_eintr() {
    let _guard = SCHED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    cleanup_sched();
    let h = setup_go_3thread_harness(5805, 0x2500_0000, 0x7400_0000);
    install_go_sigurg_handler_and_altstacks(&h.proc, h.scratch_va, &[(1, 0x3502_0000)]);

    select_running_idx(0);
    let kq_fd = match call_bsd(SYS_KQUEUE, 0, 0, 0, 0, 0, 0, 0x1004_1010, h.stacks_va + 0x0FC0) {
        SyscallAction::ReturnToUser(fd) => fd as u64,
        other => panic!("expected kqueue fd, got {:?}", other),
    };
    let (pipe_rfd, pipe_wfd) = match call_bsd(SYS_PIPE, 0, 0, 0, 0, 0, 0, 0x1004_1020, h.stacks_va + 0x0FC0) {
        SyscallAction::ReturnDualToUser(r, w) => (r as u64, w),
        other => panic!("expected pipe pair, got {:?}", other),
    };
    let _ = call_bsd(SYS_FCNTL, pipe_rfd, F_SETFL as u64, O_NONBLOCK_DARWIN, 0, 0, 0, 0x1004_1030, h.stacks_va + 0x0FC0);

    let (ch_va, ev_va, ts_va, trig_va, ping_va) = (
        h.scratch_va + 0x800,
        h.scratch_va + 0xA00,
        h.scratch_va + 0xE00,
        h.scratch_va + 0xE40,
        h.scratch_va + 0xF00,
    );
    let m1_rsp = h.stacks_va + 0x1FC0;
    {
        let mut raw_ch = Vec::new();
        Kevent64Wire { ident: pipe_rfd, filter: EVFILT_READ, flags: EV_ADD | EV_CLEAR, fflags: 0, data: 0, udata: 0xAA, ext: [0; 2] }.encode(&mut raw_ch);
        Kevent64Wire { ident: 7, filter: EVFILT_USER, flags: EV_ADD | EV_CLEAR, fflags: 0, data: 0, udata: 0xBB, ext: [0; 2] }.encode(&mut raw_ch);
        let mut raw_trig = Vec::new();
        Kevent64Wire { ident: 7, filter: EVFILT_USER, flags: 0, fflags: NOTE_TRIGGER, data: 0, udata: 0xBB, ext: [0; 2] }.encode(&mut raw_trig);
        let mut ts = [0u8; 16];
        ts[0..8].copy_from_slice(&5i64.to_le_bytes());

        let mut vm = h.proc.task.vm.lock();
        vm.write_user_bytes(ch_va, &raw_ch).unwrap();
        vm.write_user_bytes(trig_va, &raw_trig).unwrap();
        vm.write_user_bytes(ts_va, &ts).unwrap();
        vm.write_user_bytes(ping_va, b"!").unwrap();
        vm.write_user_bytes(m1_rsp + 8, &ts_va.to_le_bytes()).unwrap();
    }

    // 1. M1 parks in `#369 kevent64` at `call_rip - 2` while preserving Ring-3 `rsi`/`rdx` (`io_wait_deadline_ns` skips duplicate changelist apply).
    let call_rip = 0x1004_2080u64;
    select_running_idx(1);
    assert!(matches!(call_bsd(SYS_KEVENT64, kq_fd, ch_va, 2, ev_va, 8, 0, call_rip, m1_rsp), SyscallAction::SwitchToRing3Context(_)));
    with_global_preempt_sched(|slot| {
        let t1 = &slot.as_ref().unwrap().tasks[1];
        assert!(matches!(t1.state, SchedProcState::SleepingUntilNs(_)) && !t1.sleep_is_post_syscall && t1.io_wait_deadline_ns.is_some());
        assert_eq!((t1.ctx.rip, t1.ctx.rsi, t1.ctx.rdx), (call_rip - 2, ch_va, 2));
    });

    // 2. `sysmon` sends `SIGURG` (`SA_RESTART` set!) -> converts `rip - 2` to `call_rip`, `EINTR`, `CF = 1`!
    select_running_idx(2);
    assert!(matches!(call_bsd(SYS_PTHREAD_KILL, h.m1_port as u64, SIGURG as u64, 0, 0, 0, 0, 0x1004_3040, h.stacks_va + 0x2FC0), SyscallAction::ReturnToUser(0)));
    let m1_uctx_va = with_global_preempt_sched(|slot| {
        let s = slot.as_mut().unwrap();
        assert_eq!(s.tasks[1].state, SchedProcState::Ready);
        s.tasks[0].state = SchedProcState::Running;
        s.tasks[2].state = SchedProcState::SleepingUntilNs(u64::MAX);
        let (sig_ctx, _) = s.claim_ready_task_for_cpu(1).unwrap();
        assert!(s.tasks[1].io_wait_deadline_ns.is_none());
        sig_ctx.r8
    });
    let (_, m1_mctx) = decode_delivered_darwin_frame(&h.proc, m1_uctx_va);
    assert_eq!((m1_mctx.ss.rip, m1_mctx.ss.rax, m1_mctx.ss.rflags & 1), (call_rip, Errno::Eintr.code() as u64, 1));

    select_running_idx(1);
    match call_bsd(SYS_SIGRETURN, m1_uctx_va, UC_FLAVOR_64 as u64, 0, 0, 0, 0, GO_SIGTRAMP_RIP + 16, 0x3502_7000) {
        SyscallAction::SwitchToRing3Context(ctx) => {
            assert_eq!((ctx.rip, ctx.rax, ctx.rflags & 1), (call_rip, Errno::Eintr.code() as u64, 1));
        }
        other => panic!("expected SwitchToRing3Context after kevent64 sigreturn, got {:?}", other),
    }

    // 3. Re-park M1 in `kevent64` and wake via `netpollBreak` pipe `SYS_WRITE` and `EVFILT_USER` `NOTE_TRIGGER`!
    assert!(matches!(call_bsd(SYS_KEVENT64, kq_fd, 0, 0, ev_va, 8, 0, call_rip, m1_rsp), SyscallAction::SwitchToRing3Context(_)));
    select_running_idx(0);
    assert!(matches!(call_bsd(SYS_WRITE, pipe_wfd, ping_va, 1, 0, 0, 0, 0x1004_1090, h.stacks_va + 0x0FC0), SyscallAction::ReturnToUser(1)));
    with_global_preempt_sched(|s| assert_eq!(s.as_ref().unwrap().tasks[1].state, SchedProcState::Ready));
    select_running_idx(1);
    assert!(matches!(call_bsd(SYS_KEVENT64, kq_fd, 0, 0, ev_va, 8, 0, call_rip, m1_rsp), SyscallAction::ReturnToUser(1)));
    let _ = call_bsd(SYS_READ, pipe_rfd, h.scratch_va + 0xF10, 1, 0, 0, 0, 0x1004_20A0, m1_rsp);

    assert!(matches!(call_bsd(SYS_KEVENT64, kq_fd, 0, 0, ev_va, 8, 0, call_rip, m1_rsp), SyscallAction::SwitchToRing3Context(_)));
    select_running_idx(0);
    assert!(matches!(
        call_bsd(SYS_KEVENT64, kq_fd, trig_va, 1, 0, 0, KEVENT_FLAG_IMMEDIATE_DARWIN as u64, 0x1004_10B0, h.stacks_va + 0x0FC0),
        SyscallAction::ReturnToUser(0)
    ));
    with_global_preempt_sched(|s| assert_eq!(s.as_ref().unwrap().tasks[1].state, SchedProcState::Ready));
    select_running_idx(1);
    assert!(matches!(call_bsd(SYS_KEVENT64, kq_fd, 0, 0, ev_va, 8, 0, call_rip, m1_rsp), SyscallAction::ReturnToUser(1)));

    // 4. Verify `prepare_interrupted_restart_ctx_for_signal` on `SYS_READ` (`SA_RESTART` vs `0`) & `MACH_TRAP_MACH_MSG`.
    with_global_preempt_sched(|slot| {
        let t = &mut slot.as_mut().unwrap().tasks[0];
        t.ctx.rip = 0x1005_0000;
        t.ctx.rax = encode_xnu_syscall(SYSCALL_CLASS_UNIX, SYS_READ);
        t.io_wait_deadline_ns = Some(9_000_000_000);
        t.sleep_is_post_syscall = false;

        prepare_interrupted_restart_ctx_for_signal(t, SA_RESTART);
        assert_eq!(t.ctx.rip, 0x1005_0000);
        prepare_interrupted_restart_ctx_for_signal(t, 0);
        assert_eq!((t.ctx.rip, t.ctx.rax, t.ctx.rflags & 1), (0x1005_0002, Errno::Eintr.code() as u64, 1));
        assert!(t.io_wait_deadline_ns.is_none());

        t.ctx.rip = 0x1005_1000;
        t.ctx.rax = encode_xnu_syscall(SYSCALL_CLASS_MACH, MACH_TRAP_MACH_MSG);
        t.ctx.rsi = 0x0002;
        t.io_wait_deadline_ns = Some(9_000_000_000);
        prepare_interrupted_restart_ctx_for_signal(t, 0);
        assert_eq!(t.ctx.rip, 0x1005_1000);
        t.ctx.rsi = 0x0402;
        prepare_interrupted_restart_ctx_for_signal(t, SA_RESTART);
        assert_eq!((t.ctx.rip, t.ctx.rax, t.ctx.rflags & 1), (0x1005_1002, 0x1000_4005, 0));
        assert!(t.io_wait_deadline_ns.is_none());
    });
    cleanup_sched();
}

