#![forbid(unsafe_code)]

//! Phase LIX (`v58.0.0` GA — `M292`) Integration Tests:
//! Darwin 25 `EVFILT_PROC` (`-5`) `NOTE_TRACK` Hierarchy Lifecycle &
//! `POSIX_SPAWN_CLOEXEC_DEFAULT` (`0x4000`) / `POSIX_SPAWN_SETSID` (`0x0400`) Engine.

use rxnu_bsd::errno::Errno;
use rxnu_bsd::evfilt_proc_lifecycle::{
    EvfiltProcTracker, NOTE_CHILD, NOTE_EXEC, NOTE_EXIT, NOTE_EXITSTATUS, NOTE_FORK,
    NOTE_REAP, NOTE_TRACK, POSIX_SPAWN_CLOEXEC_DEFAULT, POSIX_SPAWN_RESETIDS,
    POSIX_SPAWN_SETEXEC, POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETSID, POSIX_SPAWN_SETSIGDEF,
    POSIX_SPAWN_SETSIGMASK, POSIX_SPAWN_START_SUSPENDED, ParentOpenFd, PosixSpawnFlagsPlan,
    PosixSpawnParentContext, plan_child_fd_table, plan_child_fd_table_with_actions,
};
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
