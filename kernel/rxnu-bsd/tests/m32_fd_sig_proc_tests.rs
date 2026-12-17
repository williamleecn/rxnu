//! Stage M32 (`v5.2.0`) Integration Tests — Two-Level `FdTable -> Arc<OpenFile>`, `FD_CLOEXEC`,
//! Guarded FDs, Multi-Instance `/dev/ptmx` PTY, Pipe Refcount (`EPIPE`/EOF), `ppid`-Scoped
//! Process Tree + Orphan Reparenting to `PID 1`, Darwin `1 << (sig - 1)` Signals, and `EVFILT_PROC`.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::{
    KeventWire, EVFILT_PROC, EVFILT_SIGNAL, EVFILT_TIMER, EV_ADD, EV_ENABLE, EV_ONESHOT, NOTE_EXIT,
    NOTE_NSECONDS,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::signal::{
    cpu_exception_to_darwin_signal, encode_exit_or_signal_wstatus, sig_bit, SigActionEntry,
    SignalDisposition, SignalTable, SIGCHLD, SIGFPE, SIGILL, SIGKILL, SIGPIPE, SIGSEGV, SIGSTOP,
    SIGTERM, SIGUSR1, SIGWINCH, SIG_DFL, SIG_IGN,
};
use rxnu_bsd::vfs::{
    FdTable, RamFs, FD_CLOEXEC, GUARD_CLOSE, GUARD_DUP, O_CLOEXEC, O_CREAT, O_RDWR, O_TRUNC,
    SEEK_CUR,
};
use rxnu_mach::IpcSpace;

#[test]
fn test_two_level_open_file_shares_offset_across_dup_dup2_and_fork() {
    let vfs = RamFs::new(false);
    let mut fds = FdTable::new_with_stdio(vfs);

    let fd_a = fds
        .open("/tmp/shared_off.txt", O_RDWR | O_CREAT | O_TRUNC)
        .expect("open /tmp/shared_off.txt");
    assert_eq!(fds.write(fd_a, b"ABCDEFGHIJ").unwrap(), 10);
    assert_eq!(fds.lseek(fd_a, 0, 0).unwrap(), 0);

    // `dup` shares the underlying `Arc<OpenFile>` (`fileglob`) and its `AtomicUsize` offset!
    let fd_b = fds.dup(fd_a).expect("dup");
    let mut buf3 = [0u8; 3];
    assert_eq!(fds.read(fd_a, &mut buf3).unwrap(), 3);
    assert_eq!(&buf3, b"ABC");

    // Reading via `fd_b` continues from offset 3 ("DEF")!
    assert_eq!(fds.read(fd_b, &mut buf3).unwrap(), 3);
    assert_eq!(&buf3, b"DEF");
    assert_eq!(fds.lseek(fd_a, 0, SEEK_CUR).unwrap(), 6);

    // `clone_for_fork` also shares the same `Arc<OpenFile>` across parent & child!
    let mut child_fds = fds.clone_for_fork();
    assert_eq!(child_fds.read(fd_a, &mut buf3).unwrap(), 3);
    assert_eq!(&buf3, b"GHI");
    assert_eq!(fds.lseek(fd_b, 0, SEEK_CUR).unwrap(), 9);
}

#[test]
fn test_cloexec_and_guarded_descriptors_for_launchd() {
    let vfs = RamFs::new(false);
    let mut fds = FdTable::new_with_stdio(vfs);

    let fd_keep = fds
        .open("/tmp/keep.txt", O_RDWR | O_CREAT)
        .expect("open keep");
    let fd_clo = fds
        .open("/tmp/clo.txt", O_RDWR | O_CREAT | O_CLOEXEC)
        .expect("open O_CLOEXEC");
    assert_eq!(fds.get_cloexec_flags(fd_keep).unwrap(), 0);
    assert_eq!(fds.get_cloexec_flags(fd_clo).unwrap(), FD_CLOEXEC);

    // `dup` clears `FD_CLOEXEC` on the new descriptor, while `dup_from_ex(..., true)` (`F_DUPFD_CLOEXEC`) sets it!
    let fd_dup_plain = fds.dup(fd_clo).unwrap();
    let fd_dup_clo = fds.dup_from_ex(fd_keep, 10, true).unwrap();
    assert!(fd_dup_clo >= 10);
    assert_eq!(fds.get_cloexec_flags(fd_dup_plain).unwrap(), 0);
    assert_eq!(fds.get_cloexec_flags(fd_dup_clo).unwrap(), FD_CLOEXEC);

    // Simulate `execve` auto-close!
    fds.close_cloexec_on_exec();
    assert!(fds.get_fd_flags(fd_keep).is_ok());
    assert!(fds.get_fd_flags(fd_dup_plain).is_ok());
    assert_eq!(fds.get_fd_flags(fd_clo), Err(Errno::Ebadf));
    assert_eq!(fds.get_fd_flags(fd_dup_clo), Err(Errno::Ebadf));

    // Guarded FD (`guarded_open_np` / `guarded_close_np` used by `/sbin/launchd`):
    let guard_cookie = 0xCAFE_BABE_1234_5678u64;
    let gfd = fds
        .open_guarded(
            "/tmp/guarded.txt",
            O_RDWR | O_CREAT | O_CLOEXEC,
            guard_cookie,
            GUARD_CLOSE | GUARD_DUP,
        )
        .expect("open_guarded");
    assert_eq!(fds.close(gfd), Err(Errno::Eperm));
    assert_eq!(fds.dup(gfd), Err(Errno::Eperm));
    assert_eq!(fds.guarded_close(gfd, 0xDEAD), Err(Errno::Eperm));
    assert_eq!(fds.guarded_close(gfd, guard_cookie), Ok(()));
}

#[test]
fn test_multi_instance_ptmx_allocates_distinct_ttys() {
    let vfs = RamFs::new(false);
    let mut fds = FdTable::new_with_stdio(vfs);

    let m0 = fds.open("/dev/ptmx", O_RDWR).expect("ptmx #0");
    let m1 = fds.open("/dev/ptmx", O_RDWR).expect("ptmx #1");

    let raw_name0 = fds.ioctl_pty_slave_name_128(m0).unwrap();
    let raw_name1 = fds.ioctl_pty_slave_name_128(m1).unwrap();
    let name0 = core::str::from_utf8(&raw_name0[..12]).unwrap();
    let name1 = core::str::from_utf8(&raw_name1[..12]).unwrap();
    assert_eq!(name0, "/dev/ttys000");
    assert_eq!(name1, "/dev/ttys001");

    let s0 = fds.open(name0, O_RDWR).expect("open slave 0");
    let s1 = fds.open(name1, O_RDWR).expect("open slave 1");

    // Verify zero cross-talk between PTY 0 and PTY 1!
    fds.write(m0, b"echo0\n").unwrap();
    fds.write(m1, b"echo1\n").unwrap();

    let mut out0 = [0u8; 16];
    let mut out1 = [0u8; 16];
    let n0 = fds.read(s0, &mut out0).unwrap();
    let n1 = fds.read(s1, &mut out1).unwrap();
    assert_eq!(&out0[..n0], b"echo0\n");
    assert_eq!(&out1[..n1], b"echo1\n");
}

#[test]
fn test_pipe_dual_refcount_epipe_and_eof() {
    let vfs = RamFs::new(false);
    let mut fds = FdTable::new_with_stdio(vfs);

    // 1. Writer closed -> reader drains buffered payload then gets clean EOF (`Ok(0)`).
    let (r1, w1) = fds.alloc_pipe_pair().unwrap();
    let w1_dup = fds.dup(w1).unwrap();
    fds.write(w1, b"hello").unwrap();
    fds.close(w1).unwrap();
    // `w1_dup` is still open, so after reading "hello" the pipe would block (`EAGAIN`), NOT EOF!
    let mut tmp = [0u8; 8];
    assert_eq!(fds.read(r1, &mut tmp).unwrap(), 5);
    assert_eq!(&tmp[..5], b"hello");
    assert_eq!(fds.read(r1, &mut tmp), Err(Errno::Eagain));
    // Closing the final writer triggers true EOF (`Ok(0)`).
    fds.close(w1_dup).unwrap();
    assert_eq!(fds.read(r1, &mut tmp), Ok(0));
    fds.close(r1).unwrap();

    // 2. All readers closed -> writer immediately receives `Errno::Epipe`!
    let (r2, w2) = fds.alloc_pipe_pair().unwrap();
    let r2_dup = fds.dup(r2).unwrap();
    fds.close(r2).unwrap();
    assert_eq!(fds.write(w2, b"ok"), Ok(2));
    fds.close(r2_dup).unwrap();
    assert_eq!(fds.write(w2, b"broken"), Err(Errno::Epipe));
}

#[test]
fn test_process_tree_ppid_scoping_orphan_reparenting_and_evfilt_proc() {
    let vfs = RamFs::new(false);
    let launchd = BsdProcess::spawn_new_with_ppid(1, 0, 0, Arc::clone(&vfs), false);
    let parent_a = BsdProcess::spawn_new_with_ppid(10, 1, 0, Arc::clone(&vfs), false);
    let parent_b = BsdProcess::spawn_new_with_ppid(20, 1, 0, Arc::clone(&vfs), false);
    let child_a1 = BsdProcess::spawn_new_with_ppid(11, 10, 0, Arc::clone(&vfs), false);
    parent_a
        .signals
        .lock()
        .set_action(
            SIGCHLD,
            SigActionEntry {
                handler_rip: 0x1000_8000,
                tramp_rip: 0x1000_9000,
                sa_mask: 0,
                sa_flags: 0,
            },
        )
        .unwrap();
    let _grandchild = BsdProcess::spawn_new_with_ppid(12, 11, 0, Arc::clone(&vfs), false);

    // Register `EVFILT_PROC` (`NOTE_EXIT`) on `child_a1` (`pid 11`) and `EVFILT_SIGNAL` (`SIGCHLD`) on `launchd` kqueue!
    let kq_fd = launchd.fds.lock().alloc_kqueue().unwrap();
    let kq = launchd.fds.lock().get_kqueue(kq_fd).unwrap();
    let ipc = IpcSpace::new(1);
    let reg = [
        KeventWire {
            ident: 11,
            filter: EVFILT_PROC,
            flags: EV_ADD | EV_ENABLE | EV_ONESHOT,
            fflags: NOTE_EXIT,
            data: 0,
            udata: 0x11,
        },
        KeventWire {
            ident: SIGCHLD as u64,
            filter: EVFILT_SIGNAL,
            flags: EV_ADD | EV_ENABLE,
            fflags: 0,
            data: 0,
            udata: 0x20,
        },
    ];
    let _ = kq.process_kevent_with_fd_poll(&ipc, None, &reg, 0);

    // `child_a1` (`pid 11`) exits while its child `_grandchild` (`pid 12`) is still alive!
    drop(child_a1);
    vfs.record_child_exit_for_proc(11, 10, 10, 0, encode_exit_or_signal_wstatus(7));

    // Unrelated `parent_b` (`pid 20`) MUST NOT be able to reap `pid 11`!
    assert!(vfs
        .reap_child_for_parent(parent_b.pid, 20, -1, false)
        .is_none());
    assert!(vfs
        .reap_child_for_parent(parent_b.pid, 20, 11, false)
        .is_none());

    // `parent_a` (`pid 10`) receives `SIGCHLD` and reaps `pid 11` cleanly!
    assert_ne!(parent_a.signals.lock().pending_mask & sig_bit(SIGCHLD), 0);
    let reaped = vfs
        .reap_child_for_parent(parent_a.pid, 10, 11, false)
        .expect("parent_a reaps pid 11");
    assert_eq!(reaped.pid, 11);
    assert_eq!(reaped.wstatus, 7 << 8);

    // `_grandchild` (`pid 12`) was orphaned when `pid 11` exited -> reparented to `PID 1` (`launchd`)!
    assert!(vfs.has_live_children_for_parent(1, 1, 12));
    vfs.record_child_exit_for_proc(12, 11, 10, 0, encode_exit_or_signal_wstatus(0));
    let orphan_reaped = vfs
        .reap_child_for_parent(launchd.pid, 1, 12, false)
        .expect("PID 1 launchd reaps orphaned pid 12");
    assert_eq!(orphan_reaped.ppid, 1);

    // Verify `EVFILT_PROC` (`NOTE_EXIT`) & `EVFILT_SIGNAL` (`SIGCHLD`) fired on `launchd`'s kqueue!
    let events = kq.process_kevent_with_fd_poll(&ipc, None, &[], 8);
    assert!(events
        .iter()
        .any(|e| e.filter == EVFILT_PROC && e.ident == 11 && (e.fflags & NOTE_EXIT) != 0));
    assert!(events
        .iter()
        .any(|e| e.filter == EVFILT_SIGNAL && e.ident == (SIGCHLD as u64)));
}

#[test]
fn test_darwin_signal_bitmask_default_dispositions_exec_reset_and_timer() {
    assert_eq!(sig_bit(1), 1);
    assert_eq!(sig_bit(SIGKILL), 1 << 8);
    assert_eq!(sig_bit(32), 1 << 31);
    assert_eq!(cpu_exception_to_darwin_signal(0), SIGFPE);
    assert_eq!(cpu_exception_to_darwin_signal(6), SIGILL);
    assert_eq!(cpu_exception_to_darwin_signal(14), SIGSEGV);

    let mut sigs = SignalTable::new();
    // Attempting to block `SIGKILL` or `SIGSTOP` is silently stripped per POSIX / XNU!
    sigs.set_blocked_mask(sig_bit(SIGKILL) | sig_bit(SIGSTOP) | sig_bit(SIGUSR1));
    assert_eq!(sigs.blocked_mask, sig_bit(SIGUSR1));

    // Default-ignored signals (`SIGCHLD`, `SIGWINCH`) with `SIG_DFL` do not terminate the process!
    sigs.post_signal(SIGWINCH).unwrap();
    assert!(sigs.take_next_disposition().is_none());

    // Fatal default signal (`SIGTERM`, `SIGPIPE`) produces `SignalDisposition::TerminateDefault`!
    sigs.post_signal(SIGTERM).unwrap();
    assert!(matches!(
        sigs.take_next_disposition(),
        Some(SignalDisposition::TerminateDefault { sig: SIGTERM })
    ));
    assert_eq!(
        encode_exit_or_signal_wstatus(-(SIGTERM as i64)),
        SIGTERM as i32
    );

    // Caught handler vs `SIG_IGN` across `execve` (`reset_for_exec`):
    sigs.set_action(
        SIGUSR1,
        SigActionEntry {
            handler_rip: 0x1000_4000,
            tramp_rip: 0x1000_5000,
            sa_mask: 0,
            sa_flags: 0,
        },
    )
    .unwrap();
    sigs.set_action(
        SIGPIPE,
        SigActionEntry {
            handler_rip: SIG_IGN,
            tramp_rip: 0,
            sa_mask: 0,
            sa_flags: 0,
        },
    )
    .unwrap();
    sigs.reset_for_exec();
    assert_eq!(sigs.get_action(SIGUSR1).unwrap().handler_rip, SIG_DFL);
    assert_eq!(sigs.get_action(SIGPIPE).unwrap().handler_rip, SIG_IGN);

    // `EVFILT_TIMER` with `data = 0` (`NOTE_NSECONDS`) fires immediately on poll!
    let kq = rxnu_bsd::kqueue::KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let timer_ev = [KeventWire {
        ident: 99,
        filter: EVFILT_TIMER,
        flags: EV_ADD | EV_ENABLE | EV_ONESHOT,
        fflags: NOTE_NSECONDS,
        data: 0,
        udata: 0x99,
    }];
    let fired = kq.process_kevent_with_fd_poll(&ipc, None, &timer_ev, 4);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].filter, EVFILT_TIMER);
    assert_eq!(fired[0].ident, 99);
}

#[test]
fn test_wave8aj_evfilt_timer_xnu_note_absolute_oneshot_and_task_name_for_pid_uref() {
    use rxnu_bsd::kqueue_consts::{EV_CLEAR, EV_DISPATCH, NOTE_ABSOLUTE, NOTE_MACHTIME};
    let kq = rxnu_bsd::kqueue::KqueueInstance::new();
    let ipc = IpcSpace::new(2);

    // 1. Per XNU filt_timerattach, NOTE_ABSOLUTE forces EV_ONESHOT & !EV_CLEAR even when caller
    //    (e.g. /sbin/launchd) omits EV_ONESHOT, auto-deleting on expiration so bare EV_ENABLE cannot spin!
    let arm1 = [KeventWire {
        ident: 2,
        filter: EVFILT_TIMER,
        flags: EV_ADD | EV_ENABLE | EV_CLEAR,
        fflags: NOTE_ABSOLUTE | NOTE_MACHTIME,
        data: 0,
        udata: 0xABCD,
    }];
    let fired1 = kq.process_kevent_with_fd_poll(&ipc, None, &arm1, 4);
    assert_eq!(fired1.len(), 1);
    assert!(kq.process_kevent_with_fd_poll(&ipc, None, &[], 4).is_empty());

    // 2. Relative EV_DISPATCH one-shot/0ns timer disarmed after firing does NOT spin on bare EV_ENABLE(0,0)!
    let arm_rel = [KeventWire {
        ident: 3,
        filter: EVFILT_TIMER,
        flags: EV_ADD | EV_ENABLE | EV_DISPATCH,
        fflags: NOTE_NSECONDS,
        data: 0,
        udata: 0x7777,
    }];
    assert_eq!(kq.process_kevent_with_fd_poll(&ipc, None, &arm_rel, 4).len(), 1);
    let resume_only = [KeventWire {
        ident: 3,
        filter: EVFILT_TIMER,
        flags: EV_ENABLE | EV_DISPATCH,
        fflags: 0,
        data: 0,
        udata: 0x7777,
    }];
    assert!(kq.process_kevent_with_fd_poll(&ipc, None, &resume_only, 4).is_empty());
}

#[test]
fn test_wave8ak_workloop_sync_wake_is_single_use_and_never_leaks_across_syncs() {
    use rxnu_bsd::kqueue::{
        KeventWire, KqueueInstance, EVFILT_WORKLOOP, EV_ADD, EV_DISABLE, NOTE_WL_SYNC_WAIT,
        NOTE_WL_SYNC_WAKE,
    };

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(2);
    let waiter_tid_port = 0x1b07u64;

    let wake1 = [KeventWire {
        ident: waiter_tid_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        fflags: NOTE_WL_SYNC_WAKE,
        data: 0,
        udata: 0,
    }];
    let wait1 = [KeventWire {
        ident: waiter_tid_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        fflags: NOTE_WL_SYNC_WAIT,
        data: 0,
        udata: 0,
    }];
    let _ = kq.process_kevent_with_fd_poll(&ipc, None, &wake1, 0);
    let _ = kq.process_kevent_with_fd_poll(&ipc, None, &wait1, 0);
    assert!(
        kq.try_consume_workloop_sync_wake(waiter_tid_port),
        "Pre-posted NOTE_WL_SYNC_WAKE must satisfy first NOTE_WL_SYNC_WAIT"
    );

    let _ = kq.process_kevent_with_fd_poll(&ipc, None, &wait1, 0);
    assert!(
        !kq.try_consume_workloop_sync_wake(waiter_tid_port),
        "Second NOTE_WL_SYNC_WAIT must NOT return early from stale NOTE_WL_SYNC_WAKE!"
    );
    assert!(kq.is_workloop_sync_wait_pending(waiter_tid_port));

    let _ = kq.process_kevent_with_fd_poll(&ipc, None, &wake1, 0);
    assert!(kq.try_consume_workloop_sync_wake(waiter_tid_port));
    assert!(!kq.is_workloop_sync_wait_pending(waiter_tid_port));
}
