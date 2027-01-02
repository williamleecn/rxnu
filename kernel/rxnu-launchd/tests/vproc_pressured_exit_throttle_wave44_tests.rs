#![forbid(unsafe_code)]

use rxnu_launchd::vproc_pressured_exit_throttle_spec::*;

#[test]
fn pressured_exit_clean_dirty_transaction_lifecycle() {
    let mut cfg = VprocJobConfig::new("com.apple.test.pressured");
    cfg.enable_pressured_exit = true;
    let mut sm = VprocJobStateMachine::new(cfg);
    sm.mark_spawned(401, 100);
    assert_eq!(sm.state(), VprocMemoryState::CleanIdle);

    assert_eq!(sm.vproc_transaction_begin(), 1);
    assert_eq!(sm.state(), VprocMemoryState::ActiveDirty);
    assert_eq!(sm.handle_memory_pressure(), VprocAction::None);

    assert_eq!(sm.vproc_transaction_begin(), 2);
    assert_eq!(sm.vproc_transaction_end(), Ok(1));
    assert_eq!(sm.state(), VprocMemoryState::ActiveDirty);

    assert_eq!(sm.vproc_transaction_end(), Ok(0));
    assert_eq!(sm.state(), VprocMemoryState::CleanIdle);
    assert_eq!(sm.vproc_transaction_end(), Err(VprocError::TransactionUnderflow));

    assert_eq!(sm.handle_memory_pressure(), VprocAction::ReapCleanJetsam);
    assert_eq!(sm.state(), VprocMemoryState::JetsamReaped);
}

#[test]
fn exit_timeout_sigterm_to_sigkill_escalation() {
    let mut cfg = VprocJobConfig::new("com.apple.test.graceful");
    cfg.exit_timeout_secs = 20;
    let mut sm = VprocJobStateMachine::new(cfg);
    sm.mark_spawned(502, 50);

    assert_eq!(sm.begin_shutdown(100), VprocAction::SendSigTerm { deadline_sec: 120 });
    assert_eq!(sm.tick(119), VprocAction::None);
    assert_eq!(sm.state(), VprocMemoryState::ExitingGrace { deadline_sec: 120 });
    assert_eq!(sm.tick(120), VprocAction::SendSigKill);
    assert_eq!(sm.state(), VprocMemoryState::KilledByTimeout);
}

#[test]
fn keep_alive_successful_exit_policy_matrix() {
    let mut cfg = VprocJobConfig::new("com.apple.test.unsucc");
    cfg.keep_alive = KeepAlivePolicy::OnUnsuccessfulExit;
    let mut sm = VprocJobStateMachine::new(cfg);

    sm.mark_spawned(601, 0);
    assert_eq!(sm.record_exit(ExitOutcome::CleanExit(0), 25), VprocAction::None);

    sm.mark_spawned(602, 30);
    assert_eq!(
        sm.record_exit(ExitOutcome::CleanExit(1), 50),
        VprocAction::RespawnAt { ready_at_sec: 50 }
    );

    let mut crash_cfg = VprocJobConfig::new("com.apple.test.crash");
    crash_cfg.keep_alive = KeepAlivePolicy::OnCrash;
    let mut csm = VprocJobStateMachine::new(crash_cfg);
    csm.mark_spawned(603, 0);
    assert_eq!(csm.record_exit(ExitOutcome::CleanExit(2), 30), VprocAction::None);
    csm.mark_spawned(604, 40);
    assert_eq!(
        csm.record_exit(ExitOutcome::Signaled(11), 60),
        VprocAction::RespawnAt { ready_at_sec: 60 }
    );
}

#[test]
fn throttle_interval_and_crash_loop_detector() {
    let mut cfg = VprocJobConfig::new("com.apple.test.flapper");
    cfg.keep_alive = KeepAlivePolicy::Always;
    cfg.throttle_interval_secs = 10;
    cfg.max_crash_loop_count = 3;
    let mut sm = VprocJobStateMachine::new(cfg);

    sm.mark_spawned(701, 100);
    assert_eq!(
        sm.record_exit(ExitOutcome::CleanExit(1), 102),
        VprocAction::RespawnAt { ready_at_sec: 112 }
    );
    assert_eq!(sm.consecutive_rapid_exits(), 1);
    assert!(!sm.crash_loop_active());

    sm.mark_spawned(702, 112);
    assert_eq!(
        sm.record_exit(ExitOutcome::CleanExit(1), 115),
        VprocAction::RespawnAt { ready_at_sec: 125 }
    );
    assert_eq!(sm.consecutive_rapid_exits(), 2);

    sm.mark_spawned(703, 125);
    assert_eq!(
        sm.record_exit(ExitOutcome::CleanExit(1), 126),
        VprocAction::EnterCrashLoopHold { resume_at_sec: 136 }
    );
    assert!(sm.crash_loop_active());

    // Long healthy run clears crash-loop counter.
    sm.mark_spawned(704, 136);
    assert_eq!(
        sm.record_exit(ExitOutcome::CleanExit(0), 200),
        VprocAction::RespawnAt { ready_at_sec: 200 }
    );
    assert_eq!(sm.consecutive_rapid_exits(), 0);
    assert!(!sm.crash_loop_active());
}

#[test]
fn start_interval_scheduling_when_keep_alive_never() {
    let mut cfg = VprocJobConfig::new("com.apple.test.periodic");
    cfg.keep_alive = KeepAlivePolicy::Never;
    cfg.start_interval_secs = Some(60);
    let mut sm = VprocJobStateMachine::new(cfg);

    sm.mark_spawned(801, 100);
    assert_eq!(
        sm.record_exit(ExitOutcome::CleanExit(0), 105),
        VprocAction::RespawnAt { ready_at_sec: 165 }
    );
    assert_eq!(sm.tick(164), VprocAction::None);
    assert_eq!(sm.tick(165), VprocAction::RespawnAt { ready_at_sec: 165 });
}
