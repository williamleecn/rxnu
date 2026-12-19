//! Stage M32 (`v5.2.0`) Integration Tests (Part 2) — Darwin Signal Bitmask, Default
//! Dispositions, `execve` Reset, `EVFILT_TIMER`, `NOTE_ABSOLUTE`, and `EVFILT_WORKLOOP`
//! Single-Use Sync Wake.

#![forbid(unsafe_code)]

use rxnu_bsd::kqueue::{KeventWire, EVFILT_TIMER, EV_ADD, EV_ENABLE, EV_ONESHOT, NOTE_NSECONDS};
use rxnu_bsd::signal::{
    cpu_exception_to_darwin_signal, encode_exit_or_signal_wstatus, sig_bit, SigActionEntry,
    SignalDisposition, SignalTable, SIGFPE, SIGILL, SIGKILL, SIGPIPE, SIGSEGV, SIGSTOP, SIGTERM,
    SIGUSR1, SIGWINCH, SIG_DFL, SIG_IGN,
};
use rxnu_mach::IpcSpace;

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
