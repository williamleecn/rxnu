#![forbid(unsafe_code)]

//! Phase LIX (`v58.0.0` GA — `M292`) Integration Tests:
//! Darwin 25 `EVFILT_PROC` (`-5`) `NOTE_TRACK` Hierarchy Lifecycle &
//! `POSIX_SPAWN_CLOEXEC_DEFAULT` (`0x4000`) / `POSIX_SPAWN_SETSID` (`0x0400`) Engine.

use rxnu_bsd::errno::Errno;
use rxnu_bsd::evfilt_proc_lifecycle::{
    EVFILT_PROC, EvfiltProcTracker, NOTE_CHILD, NOTE_EXEC, NOTE_EXIT, NOTE_EXITSTATUS,
    NOTE_EXIT_CSERROR, NOTE_EXIT_DETAIL, NOTE_EXIT_MEMORY, NOTE_FORK, NOTE_REAP, NOTE_SIGNAL,
    NOTE_TRACK, NOTE_TRACKERR, encode_wait4_exit_data,
};
use rxnu_bsd::kqueue_consts::{EV_EOF, EV_ONESHOT};

#[test]
fn test_m292_evfilt_proc_darwin25_bitmask_and_wait4_encoding_parity() {
    assert_eq!(EVFILT_PROC, -5);
    assert_eq!(NOTE_EXIT, 0x8000_0000);
    assert_eq!(NOTE_FORK, 0x4000_0000);
    assert_eq!(NOTE_EXEC, 0x2000_0000);
    assert_eq!(NOTE_REAP, 0x1000_0000);
    assert_eq!(NOTE_SIGNAL, 0x0800_0000);
    assert_eq!(NOTE_EXITSTATUS, 0x0400_0000);
    assert_eq!(NOTE_EXIT_DETAIL, 0x0200_0000);
    assert_eq!(NOTE_TRACK, 0x0000_0001);
    assert_eq!(NOTE_TRACKERR, 0x0000_0002);
    assert_eq!(NOTE_CHILD, 0x0000_0004);

    assert_eq!(encode_wait4_exit_data(0, None), 0);
    assert_eq!(encode_wait4_exit_data(42, None), (42 << 8) as i64);
    assert_eq!(encode_wait4_exit_data(255, None), (255 << 8) as i64);
    assert_eq!(encode_wait4_exit_data(0x1ab, None), (0xab << 8) as i64);
    assert_eq!(encode_wait4_exit_data(0, Some(9)), 9);
    assert_eq!(encode_wait4_exit_data(42, Some(15)), 15);
}

#[test]
fn test_m292_evfilt_proc_full_lifecycle_fork_exec_signal_exit_reap() {
    let mut tracker = EvfiltProcTracker::new();
    let mask = NOTE_FORK | NOTE_EXEC | NOTE_SIGNAL | NOTE_EXIT | NOTE_EXITSTATUS | NOTE_REAP;
    tracker.register(1, 500, mask, 0xfeed_cafe, false).unwrap();
    assert_eq!(tracker.active_knote_count(), 1);

    assert_eq!(tracker.on_fork(500, 501), 1);
    assert_eq!(tracker.on_exec(500), 1);
    assert_eq!(tracker.on_signal(500, 15), 1);
    assert_eq!(tracker.on_exit(500, 19, None), 1);
    // Signals/exec after exit into zombie state must not emit spurious events.
    assert_eq!(tracker.on_exec(500), 0);
    assert_eq!(tracker.on_signal(500, 15), 0);
    assert_eq!(tracker.on_reap(500), 1);
    assert_eq!(tracker.knote_count_for_pid(500), 0);

    let evs = tracker.drain_events(1);
    assert_eq!(evs.len(), 5);
    assert_eq!((evs[0].fflags, evs[0].data), (NOTE_FORK, 0));
    assert_eq!((evs[1].fflags, evs[1].data), (NOTE_EXEC, 0));
    assert_eq!((evs[2].fflags, evs[2].data), (NOTE_SIGNAL, 15));
    assert_eq!((evs[3].fflags, evs[3].data), (NOTE_EXIT | NOTE_EXITSTATUS, (19 << 8) as i64));
    assert_ne!(evs[3].flags & EV_EOF, 0);
    assert_eq!((evs[4].fflags, evs[4].data), (NOTE_REAP, 0));

    // Reaped PID cannot be newly attached until recycled.
    assert_eq!(tracker.register(1, 500, NOTE_EXIT, 1, false), Err(Errno::Esrch));
}

#[test]
fn test_m292_evfilt_proc_signal_termination_and_exit_detail_wire() {
    let mut tracker = EvfiltProcTracker::new();
    let mask = NOTE_EXIT | NOTE_EXITSTATUS | NOTE_EXIT_DETAIL;
    tracker.register(7, 900, mask, 0x1234, false).unwrap();

    assert_eq!(tracker.on_exit_with_detail(900, 0, Some(9), NOTE_EXIT_MEMORY | NOTE_EXIT_CSERROR), 1);
    let wires = tracker.drain_kevent64(7);
    assert_eq!(wires.len(), 1);
    assert_eq!(wires[0].ident, 900);
    assert_eq!(wires[0].filter, EVFILT_PROC);
    assert_ne!(wires[0].flags & EV_EOF, 0);
    assert_eq!(
        wires[0].fflags,
        NOTE_EXIT | NOTE_EXITSTATUS | NOTE_EXIT_DETAIL | NOTE_EXIT_MEMORY | NOTE_EXIT_CSERROR
    );
    assert_eq!(wires[0].data, 9);
    assert_eq!(wires[0].udata, 0x1234);
}

#[test]
fn test_m292_evfilt_proc_late_registration_against_zombie_pid() {
    let mut tracker = EvfiltProcTracker::new();
    tracker.note_proc_alive(777, 1).unwrap();
    // Process exits before kqueue attaches EVFILT_PROC.
    assert_eq!(tracker.on_exit(777, 64, None), 0);

    tracker
        .register(3, 777, NOTE_EXIT | NOTE_EXITSTATUS | NOTE_REAP, 0xbeef, false)
        .unwrap();
    assert_eq!(tracker.pending_count(3), 1);

    let evs = tracker.drain_events(3);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].ident_pid, 777);
    assert_eq!(evs[0].fflags, NOTE_EXIT | NOTE_EXITSTATUS);
    assert_eq!(evs[0].data, (64 << 8) as i64);

    // Subsequent wait4 reap delivers NOTE_REAP and cleans up the knote.
    assert_eq!(tracker.on_reap(777), 1);
    let reap_evs = tracker.drain_events(3);
    assert_eq!(reap_evs.len(), 1);
    assert_eq!(reap_evs[0].fflags, NOTE_REAP);
    assert_eq!(tracker.active_knote_count(), 0);
}

#[test]
fn test_m292_evfilt_proc_note_track_multigeneration_hierarchy() {
    let mut tracker = EvfiltProcTracker::new();
    let mask = NOTE_FORK | NOTE_EXEC | NOTE_EXIT | NOTE_EXITSTATUS | NOTE_REAP | NOTE_TRACK;
    tracker.register(42, 100, mask, 0xaa55, false).unwrap();

    // Gen 1: 100 -> 200
    assert_eq!(tracker.on_fork(100, 200), 2);
    // Gen 2: 200 -> 300
    assert_eq!(tracker.on_fork(200, 300), 2);
    // Sibling in Gen 1: 100 -> 201
    assert_eq!(tracker.on_fork(100, 201), 2);
    assert_eq!(tracker.active_knote_count(), 4);

    assert_eq!(tracker.on_exec(300), 1);
    assert_eq!(tracker.on_exit(300, 7, None), 1);
    assert_eq!(tracker.on_reap(300), 1);
    assert_eq!(tracker.active_knote_count(), 3);

    let evs = tracker.drain_events(42);
    assert_eq!(evs.len(), 9);
    assert_eq!((evs[0].ident_pid, evs[0].fflags, evs[0].data), (100, NOTE_FORK, 0));
    assert_eq!((evs[1].ident_pid, evs[1].fflags, evs[1].data), (200, NOTE_CHILD, 100));
    assert_eq!((evs[2].ident_pid, evs[2].fflags, evs[2].data), (200, NOTE_FORK, 0));
    assert_eq!((evs[3].ident_pid, evs[3].fflags, evs[3].data), (300, NOTE_CHILD, 200));
    assert_eq!((evs[4].ident_pid, evs[4].fflags, evs[4].data), (100, NOTE_FORK, 0));
    assert_eq!((evs[5].ident_pid, evs[5].fflags, evs[5].data), (201, NOTE_CHILD, 100));
    assert_eq!((evs[6].ident_pid, evs[6].fflags, evs[6].data), (300, NOTE_EXEC, 0));
    assert_eq!(
        (evs[7].ident_pid, evs[7].fflags, evs[7].data),
        (300, NOTE_EXIT | NOTE_EXITSTATUS, (7 << 8) as i64)
    );
    assert_eq!((evs[8].ident_pid, evs[8].fflags, evs[8].data), (300, NOTE_REAP, 0));
}

#[test]
fn test_m292_evfilt_proc_note_trackerr_when_capacity_exceeded() {
    let mut tracker = EvfiltProcTracker::with_max_knotes(2);
    tracker.register(9, 100, NOTE_FORK | NOTE_TRACK | NOTE_EXIT, 0x77, false).unwrap();

    // First fork succeeds (active knotes becomes 2 == max_knotes).
    assert_eq!(tracker.on_fork(100, 101), 2);
    assert_eq!(tracker.active_knote_count(), 2);
    let _ = tracker.drain_events(9);

    // Second fork hits max_knotes=2 and emits NOTE_FORK | NOTE_TRACKERR on parent 100.
    assert_eq!(tracker.on_fork(100, 102), 1);
    assert_eq!(tracker.active_knote_count(), 2);
    assert_eq!(tracker.knote_count_for_pid(102), 0);

    let evs = tracker.drain_events(9);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].ident_pid, 100);
    assert_eq!(evs[0].fflags, NOTE_FORK | NOTE_TRACKERR);
}

#[test]
fn test_m292_evfilt_proc_oneshot_and_unregister_semantics() {
    let mut tracker = EvfiltProcTracker::new();
    tracker.register(5, 310, NOTE_EXEC | NOTE_EXIT, 0x11, true).unwrap();
    assert_eq!(tracker.on_exec(310), 1);
    assert_eq!(tracker.active_knote_count(), 0);
    // Subsequent exit does not fire because oneshot consumed the knote.
    assert_eq!(tracker.on_exit(310, 0, None), 0);
    let evs = tracker.drain_events(5);
    assert_eq!(evs.len(), 1);
    assert_ne!(evs[0].flags & EV_ONESHOT, 0);

    // Register two distinct udata tags on PID 320 and selectively unregister one.
    tracker.register(5, 320, NOTE_EXIT, 0xa1, false).unwrap();
    tracker.register(5, 320, NOTE_EXIT, 0xa2, false).unwrap();
    assert_eq!(tracker.unregister(5, 320, Some(0xa1)), Ok(1));
    assert_eq!(tracker.unregister(5, 320, Some(0xa1)), Err(Errno::Enoent));
    assert_eq!(tracker.knote_count_for_pid(320), 1);
    assert_eq!(tracker.unregister(5, 320, None), Ok(1));
    assert_eq!(tracker.active_knote_count(), 0);
}

#[test]
fn test_m292_evfilt_proc_multi_kqueue_isolation_and_invalid_registration() {
    let mut tracker = EvfiltProcTracker::new();
    assert_eq!(tracker.register(1, 0, NOTE_EXIT, 0, false), Err(Errno::Einval));
    assert_eq!(tracker.register(1, 50, NOTE_CHILD, 0, false), Err(Errno::Einval));

    // kq 10 requests NOTE_EXITSTATUS, kq 20 requests plain NOTE_EXIT (fflags == 0 -> NOTE_EXIT).
    tracker.register(10, 600, NOTE_EXIT | NOTE_EXITSTATUS, 10, false).unwrap();
    tracker.register(20, 600, 0, 20, false).unwrap();

    assert_eq!(tracker.on_exit(600, 33, None), 2);
    let ev10 = tracker.drain_events(10);
    let ev20 = tracker.drain_events(20);
    assert_eq!((ev10[0].fflags, ev10[0].data), (NOTE_EXIT | NOTE_EXITSTATUS, (33 << 8) as i64));
    assert_eq!((ev20[0].fflags, ev20[0].data), (NOTE_EXIT, 0));
}
