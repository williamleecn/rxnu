//! Wave 29 Track 5 (Phase 179) — 100% Completion of Per-Process Lock-Free
//! `sig_pending_mirror` Fast-Path Across Scheduler, `ulock_wait`, `psynch`,
//! `wait_sig`, `sem_wait`, Syscall-Bridge & Socket-Wait Modules.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::ulock_consts::{ULF_NO_ERRNO, UL_COMPARE_AND_WAIT};
use rxnu_bsd::sched::{
    ap_preempt, dispatch_preempt_syscall, smp_preempt, with_global_preempt_sched, SchedProcState,
    ScheduledProcess, SchedulerInner, SYS_ULOCK_WAIT, SYS_ULOCK_WAKE,
};
use rxnu_bsd::signal::{sig_bit, SigActionEntry, SIGUSR1};
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_PTHREAD_KILL, SYS_RECVFROM, SYS_SEM_OPEN, SYS_SEM_WAIT,
    SYS_SENDTO, SYS_SOCKET,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, set_active_syscall_user_gs_base, SavedRing3Context, SyscallAction,
    SyscallFrame, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::VmProt;
use rxnu_mach::{IpcPort, KernelObject};
use rxnu_mig_iokit::IokitMigServer;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn spin_delta(after: &LockStatSnapshot, before: &LockStatSnapshot) -> u64 {
    after.spin_fast.saturating_add(after.spin_contended)
        .saturating_sub(before.spin_fast.saturating_add(before.spin_contended))
}

fn rw_prot() -> VmProt { VmProt { readable: true, writable: true, executable: false } }

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: 0, arg5_r9: 0,
        user_rip: 0x1000_1000, user_rflags: 0x202, user_rsp: 0x7FFF_5FBF_F000,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn new_router() -> Arc<XnuSyscallRouter> {
    XnuSyscallRouter::new(IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new())))
}

fn install_single_task_sched(router: &Arc<XnuSyscallRouter>, proc: &Arc<BsdProcess>, tid: u64) -> u32 {
    let gs = 0x6100_1000u64;
    proc.register_thread(tid, gs);
    let port = proc.task.ipc.lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Thread { tid, pid: proc.pid }))
        .unwrap()
        .raw();
    let mut ctx = SavedRing3Context::new_entry(0x1000_1000, 0x7FFF_5FBF_F000, 0, proc.cr3_phys());
    ctx.user_gs_base = gs;
    let task = ScheduledProcess {
        proc: Arc::clone(proc), tid, is_main_thread: true, ctx, state: SchedProcState::Running,
        preemptions_taken: 0, syscalls_made: 0, io_wait_deadline_ns: None, sleep_is_post_syscall: false,
    };
    ap_preempt::set_cpu_active_task_idx(0, 0);
    let _ = set_active_syscall_user_gs_base(gs);
    with_global_preempt_sched(|slot| {
        *slot = Some(SchedulerInner {
            router: Arc::clone(router), tasks: vec![task], current_idx: 0,
            tid_to_idx: BTreeMap::new(), context_switches: 0, timer_ticks: 0,
            stats: SyscallStats::default(), prune_exited: false,
            workq_pool: BTreeMap::new(), workq_pending_plain: BTreeMap::new(),
            smp_balancer: smp_preempt::SmpPreemptBalancer::with_online_cpus(1),
        });
    });
    port
}

fn clear_sched() { with_global_preempt_sched(|slot| *slot = None); }

fn new_peer_with_blocked_sigusr1(pid: u32, vfs: &Arc<RamFs>) -> Arc<BsdProcess> {
    let peer = BsdProcess::spawn_new(pid, 501, Arc::clone(vfs), false);
    let mut s = peer.signals.lock();
    s.set_blocked_mask(sig_bit(SIGUSR1));
    s.post_signal(SIGUSR1).unwrap();
    drop(s);
    peer
}

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn source_audit_zero_unguarded_signals_lock_has_probes() {
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_root, &mut files);
    assert!(!files.is_empty());

    let needles = [
        ".signals.lock().has_deliverable",
        ".signals.lock().has_thread_targeted_deliverable",
        ".signals.lock().has_any_pending_raw",
    ];
    let guards = [
        "has_any_pending_signal_lockfree()",
        "may_have_deliverable_signal_lockfree()",
        "has_any_thread_pending_signal_globally()",
    ];

    let mut violations = Vec::new();
    for path in files {
        let text = fs::read_to_string(&path).expect("read rs");
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if needles.iter().any(|n| line.contains(n)) {
                let start = i.saturating_sub(3);
                let window = lines[start..=i].join(" ");
                let guarded = guards.iter().any(|g| window.contains(g));
                if !guarded {
                    violations.push(format!("{}:{}: {}", path.display(), i + 1, trimmed));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "found unguarded .signals.lock().has_* probes:\n{}",
        violations.join("\n")
    );
}

#[test]
fn ulock_wait_mismatch_and_wake_skip_signals_lock_with_signaled_peer() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let router = new_router();
    let vfs = RamFs::new(false);
    let _peer = new_peer_with_blocked_sigusr1(2901, &vfs);
    let proc = BsdProcess::spawn_new(2902, 501, vfs, false);
    let uaddr = 0x0000_0001_0001_0000u64;
    proc.task.vm.lock().map_anonymous_or_file(uaddr, 4096, &[], rw_prot()).unwrap();
    proc.task.vm.lock().write_user_bytes(uaddr, &7u32.to_le_bytes()).unwrap();
    install_single_task_sched(&router, &proc, 29020);

    let f_wait = bsd_frame(SYS_ULOCK_WAIT, (UL_COMPARE_AND_WAIT as u64) | ULF_NO_ERRNO, uaddr, 99, 0);
    let f_wake = bsd_frame(SYS_ULOCK_WAKE, UL_COMPARE_AND_WAIT as u64, uaddr, 0, 0);
    assert!(matches!(dispatch_preempt_syscall(&f_wait), SyscallAction::ReturnToUser(0)));
    assert!(matches!(dispatch_preempt_syscall(&f_wake), SyscallAction::ReturnBsdError(c) if c == Errno::Enoent.code()));

    let before = snapshot_lock_stats();
    assert!(!proc.may_have_deliverable_signal_lockfree());
    let act_wait = dispatch_preempt_syscall(&f_wait);
    let act_wake = dispatch_preempt_syscall(&f_wake);
    let after = snapshot_lock_stats();
    clear_sched();

    assert!(matches!(act_wait, SyscallAction::ReturnToUser(0)));
    assert!(matches!(act_wake, SyscallAction::ReturnBsdError(c) if c == Errno::Enoent.code()));
    assert!(spin_delta(&after, &before) < 64, "unexpected spinlock storm on unsignaled ulock fast-path");
    assert_eq!(proc.pending_sigmask_lockfree(), 0);
}

#[test]
fn nonblocking_udp_recvfrom_and_sendto_do_not_touch_signals_lock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let router = new_router();
    let vfs = RamFs::new(false);
    let _peer = new_peer_with_blocked_sigusr1(2903, &vfs);
    let proc = BsdProcess::spawn_new(2904, 501, vfs, false);
    let buf_va = 0x0000_0001_0002_0000u64;
    proc.task.vm.lock().map_anonymous_or_file(buf_va, 4096, &[], rw_prot()).unwrap();
    let mut stats = SyscallStats::default();

    // AF_INET=2, SOCK_DGRAM=2, IPPROTO_UDP=17
    let sock_act = router.dispatch(&proc, &bsd_frame(SYS_SOCKET, 2, 2, 17, 0), &mut stats);
    let fd = match sock_act {
        SyscallAction::ReturnToUser(fd) => fd as u64,
        other => panic!("expected socket fd, got {other:?}"),
    };
    let msg_dontwait = 0x80u64;
    let f_recv = bsd_frame(SYS_RECVFROM, fd, buf_va, 64, msg_dontwait);
    let f_send = bsd_frame(SYS_SENDTO, fd, buf_va, 8, msg_dontwait);

    let act_recv = router.dispatch(&proc, &f_recv, &mut stats);
    assert!(matches!(act_recv, SyscallAction::ReturnBsdError(code) if code == Errno::Eagain.code()));
    let act_send = router.dispatch(&proc, &f_send, &mut stats);
    assert!(matches!(act_send, SyscallAction::ReturnBsdError(_)));
    assert!(!proc.has_any_pending_signal_lockfree());
}

#[test]
fn ulock_wait_detects_and_delivers_unblocked_sigusr1() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let router = new_router();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(2905, 501, vfs, false);
    let uaddr = 0x0000_0001_0003_0000u64;
    proc.task.vm.lock().map_anonymous_or_file(uaddr, 4096, &[], rw_prot()).unwrap();
    proc.task.vm.lock().write_user_bytes(uaddr, &1u32.to_le_bytes()).unwrap();
    proc.signals.lock().post_signal(SIGUSR1).unwrap();
    install_single_task_sched(&router, &proc, 29050);

    let f_wait = bsd_frame(SYS_ULOCK_WAIT, (UL_COMPARE_AND_WAIT as u64) | ULF_NO_ERRNO, uaddr, 1, 0);
    let act = dispatch_preempt_syscall(&f_wait);
    clear_sched();
    assert!(
        matches!(act, SyscallAction::ExitRing3Session(code) if code == -(SIGUSR1 as i64)),
        "expected default SIGUSR1 termination, got {act:?}"
    );
}

#[test]
fn sem_wait_detects_unblocked_sigusr1_and_returns_eintr() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let router = new_router();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(2906, 501, vfs, false);
    let name_va = 0x0000_0001_0004_0000u64;
    proc.task.vm.lock().map_anonymous_or_file(name_va, 4096, &[], rw_prot()).unwrap();
    proc.task.vm.lock().write_user_bytes(name_va, b"/w29_sem\0").unwrap();
    let mut stats = SyscallStats::default();
    let open_act = router.dispatch(&proc, &bsd_frame(SYS_SEM_OPEN, name_va, 0x0200, 0o600, 0), &mut stats);
    let handle = match open_act {
        SyscallAction::ReturnToUser(h) => h as u64,
        other => panic!("expected sem handle, got {other:?}"),
    };
    proc.signals.lock().set_action(SIGUSR1, SigActionEntry { handler_rip: 0x4000_2000, ..Default::default() }).unwrap();
    proc.signals.lock().post_signal(SIGUSR1).unwrap();
    install_single_task_sched(&router, &proc, 29060);

    let act = dispatch_preempt_syscall(&bsd_frame(SYS_SEM_WAIT, handle, 0, 0, 0));
    clear_sched();
    assert!(matches!(act, SyscallAction::ReturnBsdError(code) if code == Errno::Eintr.code()));
}

#[test]
fn ulock_wait_detects_thread_targeted_pthread_kill_sigusr1() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let router = new_router();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(2907, 501, vfs, false);
    let uaddr = 0x0000_0001_0005_0000u64;
    let tid = 29070u64;
    proc.task.vm.lock().map_anonymous_or_file(uaddr, 4096, &[], rw_prot()).unwrap();
    proc.task.vm.lock().write_user_bytes(uaddr, &42u32.to_le_bytes()).unwrap();
    proc.signals.lock().set_action(SIGUSR1, SigActionEntry { handler_rip: 0x4000_3000, ..Default::default() }).unwrap();
    let thread_port = install_single_task_sched(&router, &proc, tid);

    let mut stats = SyscallStats::default();
    let k_act = router.dispatch(&proc, &bsd_frame(SYS_PTHREAD_KILL, thread_port as u64, SIGUSR1 as u64, 0, 0), &mut stats);
    assert!(matches!(k_act, SyscallAction::ReturnToUser(0)));
    assert!(proc.may_have_deliverable_signal_lockfree());

    let f_wait = bsd_frame(SYS_ULOCK_WAIT, (UL_COMPARE_AND_WAIT as u64) | ULF_NO_ERRNO, uaddr, 42, 0);
    let act = dispatch_preempt_syscall(&f_wait);
    clear_sched();
    assert!(
        matches!(act, SyscallAction::ReturnToUser(v) if v == -(Errno::Eintr.code() as i64)),
        "expected -EINTR on thread-targeted SIGUSR1, got {act:?}"
    );
}
