#![forbid(unsafe_code)]

//! Phase LIX (`v58.0.0` GA — `M292`) Integration Tests:
//! Darwin 25 `EVFILT_PROC` (`-5`) `NOTE_TRACK` Hierarchy Lifecycle &
//! `POSIX_SPAWN_CLOEXEC_DEFAULT` (`0x4000`) / `POSIX_SPAWN_SETSID` (`0x0400`) Engine.

use rxnu_bsd::errno::Errno;
use rxnu_bsd::evfilt_proc_lifecycle::{
    encode_wait4_exit_data, plan_child_fd_table, plan_child_fd_table_with_actions,
    EvfiltProcTracker, ParentOpenFd, PosixSpawnFlagsPlan, PosixSpawnParentContext, EVFILT_PROC,
    NOTE_CHILD, NOTE_EXEC, NOTE_EXIT, NOTE_EXITSTATUS, NOTE_EXIT_CSERROR, NOTE_EXIT_DETAIL,
    NOTE_EXIT_MEMORY, NOTE_FORK, NOTE_REAP, NOTE_SIGNAL, NOTE_TRACK, NOTE_TRACKERR,
    POSIX_SPAWN_CLOEXEC_DEFAULT, POSIX_SPAWN_RESETIDS, POSIX_SPAWN_SETEXEC, POSIX_SPAWN_SETPGROUP,
    POSIX_SPAWN_SETSID, POSIX_SPAWN_SETSIGDEF, POSIX_SPAWN_SETSIGMASK, POSIX_SPAWN_START_SUSPENDED,
};
use rxnu_bsd::kqueue_consts::{EV_EOF, EV_ONESHOT};
use rxnu_bsd::posix_spawn_abi::PosixSpawnFileAction;

fn sample_parent_ctx() -> PosixSpawnParentContext {
    PosixSpawnParentContext {
        parent_pid: 410,
        parent_pgid: 400,
        parent_sid: 300,
        allocated_child_pid: 820,
        ruid: 501,
        euid: 0,
        rgid: 20,
        egid: 0,
    }
}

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

#[test]
fn test_m292_posix_spawn_darwin25_flag_constants_and_setsid_detachment() {
    assert_eq!(POSIX_SPAWN_RESETIDS, 0x0001);
    assert_eq!(POSIX_SPAWN_SETPGROUP, 0x0002);
    assert_eq!(POSIX_SPAWN_SETSIGDEF, 0x0004);
    assert_eq!(POSIX_SPAWN_SETSIGMASK, 0x0008);
    assert_eq!(POSIX_SPAWN_SETEXEC, 0x0040);
    assert_eq!(POSIX_SPAWN_START_SUSPENDED, 0x0080);
    assert_eq!(POSIX_SPAWN_SETSID, 0x0400);
    assert_eq!(POSIX_SPAWN_CLOEXEC_DEFAULT, 0x4000);

    let ctx = sample_parent_ctx();
    let plan = PosixSpawnFlagsPlan::evaluate(POSIX_SPAWN_SETSID, 0, 0, 0, &ctx).unwrap();
    assert_eq!(plan.effective_pid, 820);
    assert_eq!(plan.child_sid, 820);
    assert_eq!(plan.child_pgid, 820);
    assert!(plan.detached_controlling_tty);
    assert!(!plan.in_place_setexec);
}

#[test]
fn test_m292_posix_spawn_setsid_and_setpgroup_conflict_returns_einval() {
    let ctx = sample_parent_ctx();
    let err = PosixSpawnFlagsPlan::evaluate(
        POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP,
        0,
        0,
        0,
        &ctx,
    )
    .unwrap_err();
    assert_eq!(err, Errno::Einval);
    assert_eq!(err.code(), 22);

    // Negative pgroup with SETPGROUP is rejected with EINVAL (22).
    assert_eq!(
        PosixSpawnFlagsPlan::evaluate(POSIX_SPAWN_SETPGROUP, -1, 0, 0, &ctx),
        Err(Errno::Einval)
    );
    // Unknown flag bit rejected with EINVAL (22).
    assert_eq!(PosixSpawnFlagsPlan::evaluate(0x8000, 0, 0, 0, &ctx), Err(Errno::Einval));

    // SETEXEC | SETSID when caller is already a process group leader returns EPERM.
    let mut leader_ctx = ctx;
    leader_ctx.parent_pgid = leader_ctx.parent_pid;
    assert_eq!(
        PosixSpawnFlagsPlan::evaluate(POSIX_SPAWN_SETSID | POSIX_SPAWN_SETEXEC, 0, 0, 0, &leader_ctx),
        Err(Errno::Eperm)
    );
}

#[test]
fn test_m292_posix_spawn_setpgroup_resetids_signals_and_setexec() {
    let ctx = sample_parent_ctx();
    let flags = POSIX_SPAWN_SETPGROUP
        | POSIX_SPAWN_RESETIDS
        | POSIX_SPAWN_SETSIGDEF
        | POSIX_SPAWN_SETSIGMASK
        | POSIX_SPAWN_START_SUSPENDED;
    let plan = PosixSpawnFlagsPlan::evaluate(flags, 0, 0x00ff, 0xf000, &ctx).unwrap();
    assert_eq!(plan.child_sid, ctx.parent_sid);
    assert_eq!(plan.child_pgid, 820);
    assert!(!plan.detached_controlling_tty);
    assert_eq!((plan.child_euid, plan.child_egid), (501, 20));
    assert_eq!(plan.reset_sigdefault_mask, Some(0x00ff));
    assert_eq!(plan.applied_sigmask, Some(0xf000));
    assert!(plan.start_suspended);

    // Explicit target pgroup > 0 and SETEXEC in-place on non-leader process.
    let plan_pg = PosixSpawnFlagsPlan::evaluate(POSIX_SPAWN_SETPGROUP, 777, 0, 0, &ctx).unwrap();
    assert_eq!(plan_pg.child_pgid, 777);

    let setexec_setsid =
        PosixSpawnFlagsPlan::evaluate(POSIX_SPAWN_SETEXEC | POSIX_SPAWN_SETSID, 0, 0, 0, &ctx).unwrap();
    assert!(setexec_setsid.in_place_setexec);
    assert_eq!(setexec_setsid.effective_pid, ctx.parent_pid);
    assert_eq!(setexec_setsid.child_sid, ctx.parent_pid);
    assert_eq!(setexec_setsid.child_pgid, ctx.parent_pid);
}

#[test]
fn test_m292_posix_spawn_cloexec_default_fd_inheritance_plan() {
    let open_fds = [
        ParentOpenFd::new(0, false),
        ParentOpenFd::new(1, false),
        ParentOpenFd::new(2, false),
        ParentOpenFd::new(3, false),
        ParentOpenFd::new(4, true),
        ParentOpenFd::new(5, false),
        ParentOpenFd::new(6, true),
    ];

    // Without CLOEXEC_DEFAULT: only FD_CLOEXEC descriptors (4, 6) close unless explicitly kept.
    let std_plan = plan_child_fd_table(&open_fds, &[0, 1, 2, 6], 0).unwrap();
    assert!(!std_plan.cloexec_default_applied);
    assert_eq!(std_plan.surviving_fds, vec![0, 1, 2, 3, 5, 6]);
    assert_eq!(std_plan.closed_on_spawn_fds, vec![4]);

    // With POSIX_SPAWN_CLOEXEC_DEFAULT (0x4000): every inherited FD not explicitly listed closes,
    // while explicit targets (including newly opened/dup2'd FD 9 and inherited FD 6) survive.
    let clo_plan = plan_child_fd_table(&open_fds, &[0, 1, 2, 6, 9], POSIX_SPAWN_CLOEXEC_DEFAULT).unwrap();
    assert!(clo_plan.cloexec_default_applied);
    assert_eq!(clo_plan.surviving_fds, vec![0, 1, 2, 6, 9]);
    assert_eq!(clo_plan.closed_on_spawn_fds, vec![3, 4, 5]);
}

#[test]
fn test_m292_posix_spawn_file_actions_with_cloexec_default() {
    let open_fds = [
        ParentOpenFd::new(0, false),
        ParentOpenFd::new(1, false),
        ParentOpenFd::new(2, false),
        ParentOpenFd::new(3, false),
        ParentOpenFd::new(4, true),
        ParentOpenFd::new(7, false),
    ];
    let actions = vec![
        PosixSpawnFileAction::Inherit { fd: 0 },
        PosixSpawnFileAction::Dup2 { src_fd: 3, new_fd: 1 },
        PosixSpawnFileAction::Inherit { fd: 4 },
        PosixSpawnFileAction::Open {
            target_fd: 8,
            path: "/dev/null".to_string(),
            oflag: 2,
            mode: 0o600,
        },
        PosixSpawnFileAction::FileportDup2 { fileport: rxnu_mach::PortName(0x23), new_fd: 2 },
        PosixSpawnFileAction::Close { fd: 7 },
    ];

    let plan = plan_child_fd_table_with_actions(&open_fds, &actions, POSIX_SPAWN_CLOEXEC_DEFAULT).unwrap();
    assert!(plan.cloexec_default_applied);
    assert_eq!(plan.surviving_fds, vec![0, 1, 2, 4, 8]);
    // FD 3 was dup2 source (not PSFA_INHERIT'd itself) so CLOEXEC_DEFAULT closes 3; FD 7 was PSFA_CLOSE'd.
    assert_eq!(plan.closed_on_spawn_fds, vec![3, 7]);

    // Closing or inheriting a non-open FD returns EBADF.
    let bad = vec![PosixSpawnFileAction::Inherit { fd: 99 }];
    assert_eq!(plan_child_fd_table_with_actions(&open_fds, &bad, 0), Err(Errno::Ebadf));
}

#[test]
fn test_m292_combined_spawn_plan_and_evfilt_proc_tracked_child_lifecycle() {
    let ctx = sample_parent_ctx();
    let spawn_plan = PosixSpawnFlagsPlan::evaluate(
        POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT,
        0,
        0,
        0,
        &ctx,
    )
    .unwrap();
    let fd_plan = spawn_plan
        .plan_fd_table(&[ParentOpenFd::new(0, false), ParentOpenFd::new(3, false)], &[0])
        .unwrap();
    assert_eq!(fd_plan.surviving_fds, vec![0]);
    assert_eq!(fd_plan.closed_on_spawn_fds, vec![3]);

    let mut tracker = EvfiltProcTracker::new();
    let watch = NOTE_FORK | NOTE_EXEC | NOTE_EXIT | NOTE_EXITSTATUS | NOTE_REAP | NOTE_TRACK;
    tracker.register(88, ctx.parent_pid, watch, 0x5800, false).unwrap();

    tracker.on_fork(ctx.parent_pid, spawn_plan.effective_pid);
    tracker.on_exec(spawn_plan.effective_pid);
    tracker.on_exit(spawn_plan.effective_pid, 0, None);
    tracker.on_reap(spawn_plan.effective_pid);

    let evs = tracker.drain_events(88);
    assert_eq!(evs.len(), 5);
    assert_eq!((evs[1].ident_pid, evs[1].fflags, evs[1].data), (820, NOTE_CHILD, 410));
    assert_eq!((evs[2].ident_pid, evs[2].fflags), (820, NOTE_EXEC));
    assert_eq!((evs[3].ident_pid, evs[3].fflags, evs[3].data), (820, NOTE_EXIT | NOTE_EXITSTATUS, 0));
    assert_eq!((evs[4].ident_pid, evs[4].fflags), (820, NOTE_REAP));
}

#[test]
fn live_kqueue_instance_note_track_clones_child_knote_on_fork() {
    use rxnu_bsd::kqueue::KqueueInstance;
    use rxnu_bsd::kqueue_consts::{
        EV_ADD, EV_ENABLE, EVFILT_PROC, KeventQosWire, NOTE_CHILD, NOTE_EXIT, NOTE_EXITSTATUS,
        NOTE_FORK, NOTE_TRACK,
    };
    use rxnu_mach::IpcSpace;

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(500);
    let reg = KeventQosWire {
        ident: 500,
        filter: EVFILT_PROC,
        flags: EV_ADD | EV_ENABLE,
        qos: 0,
        udata: 0x5959,
        fflags: NOTE_FORK | NOTE_TRACK | NOTE_EXIT | NOTE_EXITSTATUS,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[reg], 0, false);
    kq.notify_proc_event(500, NOTE_FORK, 501);
    let out = kq.process_qos_full(&ipc, None, None, &[], 8, false);
    assert!(out.iter().any(|e| e.ident == 500 && (e.fflags & NOTE_FORK) != 0 && e.data == 501));
    assert!(out.iter().any(|e| e.ident == 501 && (e.fflags & NOTE_CHILD) != 0 && e.data == 500));

    kq.notify_proc_exit(501, 42 << 8);
    let out2 = kq.process_qos_full(&ipc, None, None, &[], 8, false);
    assert!(out2.iter().any(|e| {
        e.ident == 501
            && (e.fflags & (NOTE_EXIT | NOTE_EXITSTATUS)) == (NOTE_EXIT | NOTE_EXITSTATUS)
            && e.data == (42 << 8)
    }));
}
