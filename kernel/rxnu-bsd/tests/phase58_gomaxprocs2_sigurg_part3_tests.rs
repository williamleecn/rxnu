#![forbid(unsafe_code)]

//! Phase LVIII (`M287b`) — Go 1.23 `GOMAXPROCS=2` `SIGURG` Interrupting `#515 ulock_wait`
//! (`ULF_NO_ERRNO` -> `-EINTR` / `CF=0` & Standard -> `EINTR` / `CF=1`) Integration Tests (Part 3).

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::macos_cli_go_py_consts::{
    DarwinMContext64, DarwinStackT, DarwinUContext64, DARWIN_MINSIGSTKSZ, SA_64REGSET, SA_ONSTACK,
    SA_RESTART, SA_SIGINFO, SA_USERTRAMP, UC_FLAVOR_64,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::ulock_consts::{ULF_NO_ERRNO, UL_COMPARE_AND_WAIT};
use rxnu_bsd::sched::ulock_turnstile::ulock_turnstile_telemetry_summary;
use rxnu_bsd::sched::{
    ap_preempt, dispatch_preempt_syscall, smp_preempt, with_global_preempt_sched, SchedProcState,
    ScheduledProcess, SchedulerInner, SYS_ULOCK_WAIT,
};
use rxnu_bsd::signal::{SigActionEntry, SIGURG};
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_PTHREAD_KILL, SYS_SIGALTSTACK, SYS_SIGRETURN,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, set_active_syscall_user_gs_base, PreemptDecision, SavedRing3Context,
    SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::{IpcPort, KernelObject};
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

struct Go3ThreadHarness {
    proc: Arc<BsdProcess>,
    scratch_va: u64,
    stacks_va: u64,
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
    Go3ThreadHarness { proc, scratch_va, stacks_va, m0_port, m1_port }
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
        let (c1, _, _, _, _) = s.claim_ready_task_for_cpu(1).unwrap();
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
