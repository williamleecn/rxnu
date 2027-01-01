//! Phase LVIII (`M287b`) — Go 1.23 `GOMAXPROCS=2` `SIGURG` Async Preemption Integration Tests (Part 2):
//! - `SIGURG` interrupting untimed & pre-block `#305 psynch_cvwait` (`EINTR` after `npmtx` drop)
//! - `SIGURG` & `netpollBreak` waking preemptive `#369 kevent64` (`rip - 2` -> `EINTR` even with `SA_RESTART`) + `prepare_interrupted_restart_ctx_for_signal`.

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::macos_cli_go_py_consts::{
    DARWIN_MINSIGSTKSZ, DarwinMContext64, DarwinStackT, DarwinUContext64, SA_64REGSET,
    SA_ONSTACK, SA_RESTART, SA_SIGINFO, SA_USERTRAMP, UC_FLAVOR_64,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::{
    SchedProcState, ScheduledProcess, SchedulerInner, ap_preempt, dispatch_preempt_syscall,
    smp_preempt, with_global_preempt_sched,
};
use rxnu_bsd::signal::{SIGURG, SigActionEntry};
use rxnu_bsd::syscall::{
    SYS_PSYNCH_CVWAIT, SYS_PSYNCH_MUTEXWAIT, SYS_PTHREAD_KILL, SYS_SIGALTSTACK, SYS_SIGRETURN,
    SyscallStats, XnuSyscallRouter,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    PreemptDecision, SYSCALL_CLASS_UNIX, SavedRing3Context, SyscallAction, SyscallFrame,
    encode_xnu_syscall, set_active_syscall_user_gs_base,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::{IpcPort, KernelObject};
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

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

#[allow(dead_code)]
struct Go3ThreadHarness {
    proc: Arc<BsdProcess>,
    scratch_va: u64,
    stacks_va: u64,
    m0_tid: u64,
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
    Go3ThreadHarness { proc, scratch_va, stacks_va, m0_tid, m0_port, m1_port }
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
