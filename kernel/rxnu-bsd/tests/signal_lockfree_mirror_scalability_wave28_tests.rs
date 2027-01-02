//! Wave 28 Track 5 (Phase 172) — Per-Process Lock-Free `Arc<AtomicU32>` `sig_pending_mirror`
//! Verification Suite: Zero `proc.signals.lock()` Acquisitions on Unsignaled Processes
//! Even When Other Processes Have Pending Signals.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::signal::{
    sig_bit, SigActionEntry, SignalDisposition, SIGUSR1, SIGUSR2, SIG_IGN,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_PREAD, SYS_READ, SYS_SIGPENDING};
use rxnu_bsd::vfs::{RamFs, O_RDONLY};
use rxnu_hal::arch::{SyscallAction, SyscallFrame};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn spin_delta(after: &LockStatSnapshot, before: &LockStatSnapshot) -> u64 {
    after
        .spin_fast
        .saturating_add(after.spin_contended)
        .saturating_sub(before.spin_fast.saturating_add(before.spin_contended))
}

fn rw_prot() -> VmProt {
    VmProt {
        readable: true,
        writable: true,
        executable: false,
    }
}

fn make_frame(num: u32, arg0: u64, arg1: u64, arg2: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: 0x0200_0000 | (num as u64),
        arg0_rdi: arg0,
        arg1_rsi: arg1,
        arg2_rdx: arg2,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0,
        user_rflags: 0,
        user_rsp: 0,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn new_router() -> Arc<XnuSyscallRouter> {
    let registry = IoRegistry::new();
    let mig = IokitMigServer::new(registry, Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
}

fn new_proc_with_file_and_page(pid: u32, payload: &[u8]) -> (Arc<BsdProcess>, i32, u64) {
    let vfs = RamFs::new(false);
    vfs.insert_file("/tmp/w28_t5.txt", payload.to_vec())
        .expect("insert test file");
    let proc = BsdProcess::spawn_new(pid, 501, vfs, false);
    let fd = proc
        .fds
        .write()
        .open("/tmp/w28_t5.txt", O_RDONLY)
        .expect("open test file");
    let user_va = 0x0000_0001_0000_0000u64;
    proc.task
        .vm
        .lock()
        .map_anonymous_or_file(user_va, 4096, &[], rw_prot())
        .expect("map user page");
    (proc, fd, user_va)
}

#[test]
fn mirror_tracks_post_ignore_deliver_and_exec_reset() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(1101, 501, vfs, false);

    assert_eq!(proc.pending_sigmask_lockfree(), 0);
    assert!(!proc.has_any_pending_signal_lockfree());

    {
        let mut sigs = proc.signals.lock();
        sigs.post_signal(SIGUSR1).unwrap();
        assert_eq!(sigs.pending_mask, sig_bit(SIGUSR1));
    }
    assert_eq!(proc.pending_sigmask_lockfree(), sig_bit(SIGUSR1));
    assert!(proc.has_any_pending_signal_lockfree());
    assert!(proc.may_have_deliverable_signal_lockfree());

    {
        let mut sigs = proc.signals.lock();
        sigs.set_action(
            SIGUSR1,
            SigActionEntry {
                handler_rip: SIG_IGN,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(sigs.pending_mask, 0);
    }
    assert_eq!(proc.pending_sigmask_lockfree(), 0);

    {
        let mut sigs = proc.signals.lock();
        sigs.post_signal(SIGUSR2).unwrap();
        assert_eq!(
            sigs.take_next_disposition(),
            Some(SignalDisposition::TerminateDefault { sig: SIGUSR2 })
        );
        assert_eq!(sigs.pending_mask, 0);
    }
    assert_eq!(proc.pending_sigmask_lockfree(), 0);

    {
        let mut sigs = proc.signals.lock();
        sigs.set_action(
            SIGUSR1,
            SigActionEntry {
                handler_rip: 0x4000_1000,
                ..Default::default()
            },
        )
        .unwrap();
        sigs.post_signal(SIGUSR1).unwrap();
        sigs.reset_for_exec();
        assert_eq!(proc.pending_sigmask_lockfree(), sigs.pending_mask);
    }
}

#[test]
fn fork_child_mirror_is_strictly_isolated_from_parent() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let parent = BsdProcess::spawn_new(1102, 501, vfs, false);
    parent.signals.lock().post_signal(SIGUSR1).unwrap();
    assert_eq!(parent.pending_sigmask_lockfree(), sig_bit(SIGUSR1));

    let mut cloned_sig_tbl = parent.signals.lock().clone();
    let child_mirror = cloned_sig_tbl.pending_mirror();
    assert_eq!(cloned_sig_tbl.pending_mask_lockfree(), sig_bit(SIGUSR1));
    assert!(!Arc::ptr_eq(&parent.sig_pending_mirror, &child_mirror));

    cloned_sig_tbl.post_signal(SIGUSR2).unwrap();
    assert_eq!(
        child_mirror.load(std::sync::atomic::Ordering::Acquire),
        sig_bit(SIGUSR1) | sig_bit(SIGUSR2)
    );
    assert_eq!(parent.pending_sigmask_lockfree(), sig_bit(SIGUSR1));

    let _ = parent.signals.lock().take_next_disposition();
    assert_eq!(parent.pending_sigmask_lockfree(), 0);
    assert_eq!(
        child_mirror.load(std::sync::atomic::Ordering::Acquire),
        sig_bit(SIGUSR1) | sig_bit(SIGUSR2)
    );
}

#[test]
fn concurrent_lockfree_queries_zero_spinlocks_with_signaled_peer() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let other_proc = BsdProcess::spawn_new(1104, 501, Arc::clone(&vfs), false);
    {
        let mut s = other_proc.signals.lock();
        s.set_blocked_mask(sig_bit(SIGUSR1));
        s.post_signal(SIGUSR1).unwrap();
    }
    let unsignaled = BsdProcess::spawn_new(1105, 501, vfs, false);

    let sig_addr = Arc::as_ptr(&unsignaled.signals) as usize;
    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let p = Arc::clone(&unsignaled);
            let b = Arc::clone(&barrier);
            thread::spawn(move || {
                b.wait();
                for _ in 0..2000 {
                    assert_eq!(p.pending_sigmask_lockfree(), 0);
                    assert!(!p.has_any_pending_signal_lockfree());
                    assert!(!p.may_have_deliverable_signal_lockfree());
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    assert_eq!(
        spin_delta(&after, &before),
        0,
        "unsignaled mirror queries (signals@{sig_addr:#x}) must acquire 0 spinlocks"
    );
}

#[test]
fn sigpending_syscall_is_lockfree_and_accurate() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let router = new_router();
    let (proc, _fd, user_va) = new_proc_with_file_and_page(1106, b"sig");
    let frame = make_frame(SYS_SIGPENDING, user_va, 0, 0);
    let mut stats = SyscallStats::default();

    let act = router.dispatch(&proc, &frame, &mut stats);
    assert!(matches!(act, SyscallAction::ReturnToUser(0)));
    let bytes = proc.task.vm.lock().read_user_bytes(user_va, 4).unwrap();
    assert_eq!(u32::from_le_bytes(bytes.try_into().unwrap()), 0);

    {
        let mut s = proc.signals.lock();
        s.set_blocked_mask(sig_bit(SIGUSR1));
        s.post_signal(SIGUSR1).unwrap();
    }
    let act2 = router.dispatch(&proc, &frame, &mut stats);
    assert!(matches!(act2, SyscallAction::ReturnToUser(0)));
    let bytes2 = proc.task.vm.lock().read_user_bytes(user_va, 4).unwrap();
    assert_eq!(
        u32::from_le_bytes(bytes2.try_into().unwrap()),
        sig_bit(SIGUSR1)
    );
}

#[test]
fn dispatch_read_pread_sigpending_skip_signals_lock_with_signaled_peer() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let router = new_router();
    let (proc, fd, user_va) = new_proc_with_file_and_page(1107, b"hello lockfree mirror");
    let other_proc = BsdProcess::spawn_new(1108, 501, Arc::clone(&proc.vfs), false);
    {
        let mut s = other_proc.signals.lock();
        s.set_blocked_mask(sig_bit(SIGUSR1));
        s.post_signal(SIGUSR1).unwrap();
    }
    let mut stats = SyscallStats::default();

    let read_frame = make_frame(SYS_READ, fd as u64, user_va, 5);
    assert!(matches!(
        router.dispatch(&proc, &read_frame, &mut stats),
        SyscallAction::ReturnToUser(5)
    ));
    let pread_frame = make_frame(SYS_PREAD, fd as u64, user_va, 5);
    assert!(matches!(
        router.dispatch(&proc, &pread_frame, &mut stats),
        SyscallAction::ReturnToUser(5)
    ));
    let sigp_frame = make_frame(SYS_SIGPENDING, user_va, 0, 0);
    assert!(matches!(
        router.dispatch(&proc, &sigp_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(other_proc.pending_sigmask_lockfree(), sig_bit(SIGUSR1));
    assert_eq!(proc.pending_sigmask_lockfree(), 0);
}

#[test]
fn dispatch_delivers_pending_signal_when_mirror_is_nonzero() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let router = new_router();
    let (proc, _fd, user_va) = new_proc_with_file_and_page(1109, b"x");
    proc.signals.lock().post_signal(SIGUSR1).unwrap();
    assert_eq!(proc.pending_sigmask_lockfree(), sig_bit(SIGUSR1));

    let mut stats = SyscallStats::default();
    let sigp_frame = make_frame(SYS_SIGPENDING, user_va, 0, 0);
    let act = router.dispatch(&proc, &sigp_frame, &mut stats);
    assert!(
        matches!(act, SyscallAction::ExitRing3Session(code) if code == -(SIGUSR1 as i64)),
        "dispatch must still dequeue and deliver pending default-terminate signal"
    );
    assert_eq!(proc.pending_sigmask_lockfree(), 0);
}
