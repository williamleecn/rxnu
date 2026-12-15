//! Stage M32 (`v5.2.0`) Integration Tests — Two-Level `FdTable -> Arc<OpenFile>`, `FD_CLOEXEC`,
//! Guarded FDs, Multi-Instance `/dev/ptmx` PTY, Pipe Refcount (`EPIPE`/EOF), `ppid`-Scoped
//! Process Tree + Orphan Reparenting to `PID 1`, Darwin `1 << (sig - 1)` Signals, and `EVFILT_PROC`.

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

#[test]
fn test_workloop_sync_wait_never_inherits_stale_wake_when_dq_state_unchanged_or_estale() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, ESTALE_ERRNO, EVFILT_WORKLOOP, EV_ADD, EV_DISABLE,
        EV_ERROR, NOTE_WL_IGNORE_ESTALE, NOTE_WL_SYNC_WAIT, NOTE_WL_SYNC_WAKE,
    };

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(9);
    let waiter_port = 0x200bu64;
    let dq_addr = 0x7fff_1000_2028u64;
    let owner_a_state = 0x001f_fe20_0000_1004u64;
    let owner_b_state = 0x001f_fe20_0000_2008u64;
    let owner_mask = 0x0000_0000_ffff_fffcu64;

    // 1. Pre-posted NOTE_WL_SYNC_WAKE followed by ESTALE on NOTE_WL_SYNC_WAIT (no DISCOVER_OWNER)
    //    must clear the stale wake so the next genuine NOTE_WL_SYNC_WAIT cannot wake early.
    let stale_wake = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0,
        fflags: NOTE_WL_SYNC_WAKE | NOTE_WL_IGNORE_ESTALE,
        xflags: 0,
        data: 0,
        ext: [0, dq_addr, owner_mask, owner_a_state],
    };
    let _ = kq.process_qos_full(&ipc, None, Some(&|_| Some(owner_b_state)), &[stale_wake], 4, true);

    let estale_wait = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0,
        fflags: NOTE_WL_SYNC_WAIT,
        xflags: 0,
        data: 0,
        ext: [0, dq_addr, owner_mask, owner_a_state],
    };
    let out = kq.process_qos_full(&ipc, None, Some(&|_| Some(owner_b_state)), &[estale_wait], 4, true);
    assert_eq!(out.len(), 1);
    assert_ne!(out[0].flags & EV_ERROR, 0);
    assert_eq!(out[0].data, ESTALE_ERRNO);

    // 2. Even if an orphaned NOTE_WL_SYNC_WAKE somehow existed, a NOTE_WL_SYNC_WAIT whose
    //    *WL_ADDR check proves owner_a still holds the queue MUST block until a fresh wake arrives.
    let orphan_wake = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0x1111,
        fflags: NOTE_WL_SYNC_WAKE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[orphan_wake], 4, true);

    let real_wait = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0x1111,
        fflags: NOTE_WL_SYNC_WAIT,
        xflags: 0,
        data: 0,
        ext: [0, dq_addr, owner_mask, owner_a_state],
    };
    let wait_out = kq.process_qos_full(&ipc, None, Some(&|_| Some(owner_a_state)), &[real_wait], 4, true);
    assert!(wait_out.is_empty());
    assert!(
        !kq.try_consume_workloop_sync_wake(waiter_port),
        "Verified active-owner NOTE_WL_SYNC_WAIT must NOT wake early from stale NOTE_WL_SYNC_WAKE!"
    );

    // 3. Fresh NOTE_WL_SYNC_WAKE (even with different udata) wakes the waiter and leaves zero residue.
    let fresh_wake = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0x2222,
        fflags: NOTE_WL_SYNC_WAKE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[fresh_wake], 4, true);
    assert!(kq.try_consume_workloop_sync_wake(waiter_port));
    assert!(!kq.has_active_workloop_sync_owner(0xdead_beef, None));
}

#[test]
fn test_waiter_discover_owner_batch_never_poisons_owner_or_skips_blocking() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, EVFILT_WORKLOOP, EV_ADD, EV_DELETE, EV_DISABLE, EV_ENABLE,
        NOTE_WL_DISCOVER_OWNER, NOTE_WL_END_OWNERSHIP, NOTE_WL_IGNORE_ESTALE, NOTE_WL_SYNC_WAIT,
        NOTE_WL_SYNC_WAKE,
    };

    // Reproduces the exact macOS 15.2 libdispatch launchservicesd sequence:
    //   1. Thread A (0x2407) transfers ownership to Thread B (0x200b) and deletes 0x2407.
    //   2. Thread B (0x200b) arrives late with [ch0: discover(0x2407, 0x188, ESTALE!), ch1: wait(0x200b, 0x4)].
    //      -> ch0 must NOT poison 0x2407 with NOTE_WL_SYNC_WAKE, and ch1 MUST consume 0x200b's wake.
    //   3. Later Thread B (0x200b) owns the queue and Thread A (0x2407) calls
    //      [ch0: discover(0x200b, 0x188, !ESTALE), ch1: wait(0x2407, 0x4, wl_addr=0)].
    //      -> Thread A MUST block (NOT wake early from any stale NOTE_WL_SYNC_WAKE on 0x2407)!
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(9);
    let port_a = 0x2407u64;
    let port_b = 0x200bu64;
    let dq_addr = 0x6000_0154_c1a8u64;
    let mask = 0x0000_0000_ffff_fffcu64;
    let dq_a = 0x0060_00a8_0000_2406u64;
    let dq_b = 0x0060_0020_0000_2008u64;

    let handoff_a_to_b = [
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_b],
        },
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_DELETE | EV_ENABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_END_OWNERSHIP | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let _ = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_b)), &handoff_a_to_b, 4, true);

    // Late waiter B arrives: ch0 discovers A (ESTALE because actual=dq_b), ch1 waits for B (wl_addr=0)
    let late_wait_b = [
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_IGNORE_ESTALE | NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_a],
        },
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_SYNC_WAIT,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let out_b = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_b)), &late_wait_b, 4, true);
    assert!(out_b.is_empty());
    assert!(
        kq.try_consume_workloop_sync_wake(port_b),
        "Late waiter B must immediately consume A->B handoff wake when actual owner is already B"
    );

    // Now B owns dq_b and A waits on B: ch0 discovers B (!ESTALE), ch1 waits for A (wl_addr=0).
    let wait_a_on_b = [
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_IGNORE_ESTALE | NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_b],
        },
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_SYNC_WAIT,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let out_a = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_b)), &wait_a_on_b, 4, true);
    assert!(out_a.is_empty());
    assert!(
        !kq.try_consume_workloop_sync_wake(port_a),
        "Waiter A MUST block while B still owns dq_state (must not inherit poisoned wake on port_a!)"
    );

    // Now B hands off to A -> A wakes cleanly.
    let handoff_b_to_a = [
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_a],
        },
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_DELETE | EV_ENABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_END_OWNERSHIP | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let _ = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_a)), &handoff_b_to_a, 4, true);
    assert!(kq.try_consume_workloop_sync_wake(port_a));
}

fn wave10_ctx(pid: u32) -> (Arc<rxnu_bsd::syscall::XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = rxnu_mig_iokit::IokitMigServer::new(
        rio_kit::IoRegistry::new(),
        Arc::new(rxnu_hal::executor::KernelExecutor::new()),
    );
    let router = rxnu_bsd::syscall::XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, vfs, false);
    let scratch = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0xFFF, rxnu_mach::vm::VmProt::RW)
        .expect("alloc user scratch VM");
    (router, proc, scratch)
}

fn wave10_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> rxnu_hal::arch::SyscallFrame {
    use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x0000_0001_0000_2000,
        user_rsp: 0x0000_7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn wave10_ok(
    router: &rxnu_bsd::syscall::XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    num: u32,
    args: [u64; 6],
) -> i64 {
    let mut stats = rxnu_bsd::syscall::SyscallStats::default();
    let f = wave10_frame(num, args[0], args[1], args[2], args[3], args[4], args[5]);
    match router.dispatch(proc, &f, &mut stats) {
        rxnu_hal::arch::SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser for syscall #{}, got {:?}", num, other),
    }
}

#[test]
fn test_wave10_select_1024_fdset_and_negative_nfds_einval() {
    use rxnu_bsd::syscall::{SyscallStats, SYS_SELECT};
    use rxnu_hal::arch::SyscallAction;

    let (router, proc, scratch) = wave10_ctx(1001);
    let (rfds_va, wfds_va, tv_va) = (scratch, scratch + 128, scratch + 256);

    let (r_low, w_low) = proc.fds.lock().alloc_pipe_pair().unwrap();
    let (r_empty, _w_empty) = proc.fds.lock().alloc_pipe_pair().unwrap();
    let r_hi = proc.fds.lock().dup2(r_low, 300).unwrap() as usize;
    let w_hi = proc.fds.lock().dup2(w_low, 900).unwrap() as usize;
    let empty_hi = proc.fds.lock().dup2(r_empty, 700).unwrap() as usize;
    assert_eq!(proc.fds.lock().write(w_low, b"ok").unwrap(), 2);

    let mut rfds = [0u8; 128];
    let mut wfds = [0u8; 128];
    for fd in [r_low as usize, r_hi, empty_hi] {
        rfds[fd / 8] |= 1u8 << (fd % 8);
    }
    for fd in [w_low as usize, w_hi, empty_hi] {
        wfds[fd / 8] |= 1u8 << (fd % 8);
    }
    proc.task.vm.lock().write_user_bytes(rfds_va, &rfds).unwrap();
    proc.task.vm.lock().write_user_bytes(wfds_va, &wfds).unwrap();
    proc.task.vm.lock().write_user_bytes(tv_va, &[0u8; 16]).unwrap();

    assert_eq!(wave10_ok(&router, &proc, SYS_SELECT, [1024, rfds_va, wfds_va, 0, tv_va, 0]), 4);
    let out_r = proc.task.vm.lock().read_user_bytes(rfds_va, 128).unwrap();
    let out_w = proc.task.vm.lock().read_user_bytes(wfds_va, 128).unwrap();
    let mut exp_r = [0u8; 128];
    let mut exp_w = [0u8; 128];
    for fd in [r_low as usize, r_hi] {
        exp_r[fd / 8] |= 1u8 << (fd % 8);
    }
    for fd in [w_low as usize, w_hi] {
        exp_w[fd / 8] |= 1u8 << (fd % 8);
    }
    assert_eq!(out_r.as_slice(), &exp_r);
    assert_eq!(out_w.as_slice(), &exp_w);

    let mut idle_set = [0u8; 128];
    idle_set[empty_hi / 8] |= 1u8 << (empty_hi % 8);
    proc.task.vm.lock().write_user_bytes(rfds_va, &idle_set).unwrap();
    proc.task.vm.lock().write_user_bytes(wfds_va, &idle_set).unwrap();
    assert_eq!(wave10_ok(&router, &proc, SYS_SELECT, [1024, rfds_va, wfds_va, 0, tv_va, 0]), 0);
    assert_eq!(proc.task.vm.lock().read_user_bytes(rfds_va, 128).unwrap(), [0u8; 128]);
    assert_eq!(proc.task.vm.lock().read_user_bytes(wfds_va, 128).unwrap(), [0u8; 128]);

    let mut stats = SyscallStats::default();
    let bad = wave10_frame(SYS_SELECT, (-1i32) as u64, rfds_va, wfds_va, 0, tv_va, 0);
    assert!(matches!(
        router.dispatch(&proc, &bad, &mut stats),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
    ));
}

#[test]
fn test_wave10_pty_fionread_eof_evfilt_read_ev_eof_pollhup_and_slot_recycle() {
    use rxnu_bsd::kqueue_consts::{EVFILT_READ, EV_EOF};
    use rxnu_bsd::syscall::{
        FIONREAD, POLLHUP, POLLIN, SYS_CLOSE, SYS_IOCTL, SYS_KEVENT, SYS_KQUEUE, SYS_OPEN,
        SYS_POLL, SYS_READ, SYS_WRITE,
    };
    use rxnu_bsd::tty_consts::{TIOCPTYGNAME, TIOCPTYGRANT, TIOCPTYUNLK};

    assert_eq!(FIONREAD, 0x4004_667F);
    assert_eq!(EV_EOF, 0x8000);
    assert_eq!(POLLHUP, 0x0010);

    let (router, proc, scratch) = wave10_ctx(1002);
    let (ptmx_va, gname_va, io_va) = (scratch, scratch + 64, scratch + 256);
    let (ch_va, ev_va, ts_va) = (scratch + 512, scratch + 576, scratch + 640);

    proc.task.vm.lock().write_user_bytes(ptmx_va, b"/dev/ptmx\0").unwrap();
    let mfd = wave10_ok(&router, &proc, SYS_OPEN, [ptmx_va, O_RDWR as u64, 0, 0, 0, 0]);
    assert!(mfd >= 3);
    assert_eq!(wave10_ok(&router, &proc, SYS_IOCTL, [mfd as u64, TIOCPTYGRANT, 0, 0, 0, 0]), 0);
    assert_eq!(wave10_ok(&router, &proc, SYS_IOCTL, [mfd as u64, TIOCPTYUNLK, 0, 0, 0, 0]), 0);
    assert_eq!(wave10_ok(&router, &proc, SYS_IOCTL, [mfd as u64, TIOCPTYGNAME, gname_va, 0, 0, 0]), 0);
    let sfd = wave10_ok(&router, &proc, SYS_OPEN, [gname_va, O_RDWR as u64, 0, 0, 0, 0]);
    assert!(sfd >= 3);

    proc.task.vm.lock().write_user_bytes(io_va, b"hello").unwrap();
    assert_eq!(wave10_ok(&router, &proc, SYS_WRITE, [sfd as u64, io_va, 5, 0, 0, 0]), 5);
    assert_eq!(wave10_ok(&router, &proc, SYS_IOCTL, [mfd as u64, FIONREAD, io_va + 32, 0, 0, 0]), 0);
    let nread_5 = i32::from_le_bytes(proc.task.vm.lock().read_user_bytes(io_va + 32, 4).unwrap().try_into().unwrap());
    assert_eq!(nread_5, 5);

    assert_eq!(wave10_ok(&router, &proc, SYS_CLOSE, [sfd as u64, 0, 0, 0, 0, 0]), 0);
    assert_eq!(wave10_ok(&router, &proc, SYS_READ, [mfd as u64, io_va + 64, 16, 0, 0, 0]), 5);
    assert_eq!(wave10_ok(&router, &proc, SYS_IOCTL, [mfd as u64, FIONREAD, io_va + 32, 0, 0, 0]), 0);
    let nread_0 = i32::from_le_bytes(proc.task.vm.lock().read_user_bytes(io_va + 32, 4).unwrap().try_into().unwrap());
    assert_eq!(nread_0, 0);

    let kq_fd = wave10_ok(&router, &proc, SYS_KQUEUE, [0; 6]);
    let mut ch_bytes = alloc::vec::Vec::with_capacity(KeventWire::SIZE);
    KeventWire {
        ident: mfd as u64,
        filter: EVFILT_READ,
        flags: EV_ADD | EV_ENABLE,
        fflags: 0,
        data: 0,
        udata: 0x55AA,
    }
    .encode(&mut ch_bytes);
    proc.task.vm.lock().write_user_bytes(ch_va, &ch_bytes).unwrap();
    proc.task.vm.lock().write_user_bytes(ts_va, &[0u8; 16]).unwrap();
    assert_eq!(wave10_ok(&router, &proc, SYS_KEVENT, [kq_fd as u64, ch_va, 1, ev_va, 1, ts_va]), 1);
    let ev = KeventWire::decode(&proc.task.vm.lock().read_user_bytes(ev_va, KeventWire::SIZE).unwrap()).unwrap();
    assert_eq!(ev.ident, mfd as u64);
    assert_eq!(ev.filter, EVFILT_READ);
    assert_ne!(ev.flags & EV_EOF, 0);
    assert_eq!(ev.data, 0);

    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&(mfd as i32).to_le_bytes());
    pfd[4..6].copy_from_slice(&POLLIN.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(io_va + 96, &pfd).unwrap();
    assert!(wave10_ok(&router, &proc, SYS_POLL, [io_va + 96, 1, 0, 0, 0, 0]) >= 1);
    let pfd_out = proc.task.vm.lock().read_user_bytes(io_va + 96, 8).unwrap();
    assert_ne!(i16::from_le_bytes([pfd_out[6], pfd_out[7]]) & POLLHUP, 0);

    assert_eq!(wave10_ok(&router, &proc, SYS_CLOSE, [mfd as u64, 0, 0, 0, 0, 0]), 0);
    assert_eq!(wave10_ok(&router, &proc, SYS_CLOSE, [kq_fd as u64, 0, 0, 0, 0, 0]), 0);
    for _ in 0..70 {
        let fd = wave10_ok(&router, &proc, SYS_OPEN, [ptmx_va, O_RDWR as u64, 0, 0, 0, 0]);
        assert!(fd >= 3);
        assert_eq!(wave10_ok(&router, &proc, SYS_CLOSE, [fd as u64, 0, 0, 0, 0, 0]), 0);
    }
}

#[test]
fn test_wave10_sys_initgroups_decodes_gidset_without_negative_gmuid_clobber() {
    use rxnu_bsd::syscall::{SYS_GETGROUPS, SYS_INITGROUPS};

    assert_eq!(SYS_INITGROUPS, 243);
    let (router, proc, scratch) = wave10_ctx(1003);
    let (in_va, out_va) = (scratch, scratch + 64);

    let want = [20u32, 80u32, 250u32];
    let mut raw_in = [0u8; 12];
    for (i, g) in want.iter().enumerate() {
        raw_in[i * 4..(i + 1) * 4].copy_from_slice(&g.to_le_bytes());
    }
    proc.task.vm.lock().write_user_bytes(in_va, &raw_in).unwrap();

    assert_eq!(wave10_ok(&router, &proc, SYS_INITGROUPS, [3, in_va, (-1i32) as u64, 0, 0, 0]), 0);
    assert_eq!(wave10_ok(&router, &proc, SYS_GETGROUPS, [16, out_va, 0, 0, 0, 0]), 3);
    let raw_out = proc.task.vm.lock().read_user_bytes(out_va, 12).unwrap();
    let got = [
        u32::from_le_bytes(raw_out[0..4].try_into().unwrap()),
        u32::from_le_bytes(raw_out[4..8].try_into().unwrap()),
        u32::from_le_bytes(raw_out[8..12].try_into().unwrap()),
    ];
    assert_eq!(got, want);
}
