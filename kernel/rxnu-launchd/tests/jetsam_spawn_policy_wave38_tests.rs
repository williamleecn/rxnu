#![forbid(unsafe_code)]

//! Wave 38 Track 6 (Phase 264): Darwin 25 `JetsamProperties` / `ProcessType` /
//! `EnableTransactions` / `EnablePressuredExit` & coalition policy tests.

use rxnu_launchd::jetsam_spawn_policy_spec::*;

fn base_input(process_type: LaunchdProcessType) -> JetsamSpawnInput {
    JetsamSpawnInput {
        process_type,
        jetsam_memory_limit_mb: None,
        soft_memory_limit_mb: None,
        hard_memory_limit_mb: None,
        enable_transactions: true,
        enable_pressured_exit: true,
        is_xpc_service: false,
        is_app_extension: false,
        is_system_critical: false,
        coalition_leader_resource_id: 100,
        coalition_leader_jetsam_id: 200,
    }
}

#[test]
fn process_type_maps_to_expected_qos_bg_and_jetsam_bands() {
    let bg = resolve_jetsam_spawn_policy(&base_input(LaunchdProcessType::Background));
    assert_eq!(bg.qos_tier, DarwinQosTier::Background);
    assert!(bg.darwin_bg_enabled);
    assert_eq!(bg.idle_priority, JETSAM_PRIORITY_IDLE);
    assert_eq!(bg.active_priority, JETSAM_PRIORITY_BACKGROUND);

    let fg = resolve_jetsam_spawn_policy(&base_input(LaunchdProcessType::Interactive));
    assert_eq!(fg.qos_tier, DarwinQosTier::UserInitiated);
    assert!(!fg.darwin_bg_enabled);
    assert_eq!(fg.active_priority, JETSAM_PRIORITY_FOREGROUND);
}

#[test]
fn system_critical_overrides_priority_and_disables_idle_exit() {
    let mut inp = base_input(LaunchdProcessType::Standard);
    inp.is_system_critical = true;
    let p = resolve_jetsam_spawn_policy(&inp);
    assert_eq!(p.active_priority, JETSAM_PRIORITY_CRITICAL);
    assert_eq!(p.idle_priority, JETSAM_PRIORITY_EXECUTIVE);
    assert!(!p.idle_exit_eligible);
}

#[test]
fn memory_limits_clamp_hard_to_soft_and_compute_bytes() {
    let mut inp = base_input(LaunchdProcessType::Adaptive);
    inp.soft_memory_limit_mb = Some(300);
    inp.hard_memory_limit_mb = Some(200);
    let p = resolve_jetsam_spawn_policy(&inp);
    assert_eq!(p.limits.soft_limit_bytes, 300 * 1024 * 1024);
    assert_eq!(p.limits.hard_limit_bytes, 300 * 1024 * 1024);
    assert!(p.limits.fatal_on_hard);
    assert!(!p.limits.fatal_on_soft);

    let mut j = base_input(LaunchdProcessType::Background);
    j.jetsam_memory_limit_mb = Some(48);
    let pj = resolve_jetsam_spawn_policy(&j);
    assert_eq!(pj.limits.soft_limit_bytes, 48 * 1024 * 1024);
    assert_eq!(pj.limits.hard_limit_bytes, 48 * 1024 * 1024);
    assert!(pj.limits.fatal_on_soft);
}

#[test]
fn dual_coalition_role_resolution() {
    let mut xpc = base_input(LaunchdProcessType::Standard);
    xpc.is_xpc_service = true;
    let px = resolve_jetsam_spawn_policy(&xpc);
    assert_eq!(px.coalition.resource_role, CoalitionRole::Xpc);
    assert_eq!(px.coalition.jetsam_role, CoalitionRole::Xpc);
    assert_eq!(px.coalition.resource_role.as_raw(), COALITION_ROLE_XPC);

    let mut ext = base_input(LaunchdProcessType::Adaptive);
    ext.is_app_extension = true;
    ext.is_xpc_service = true;
    let pe = resolve_jetsam_spawn_policy(&ext);
    assert_eq!(pe.coalition.resource_role, CoalitionRole::Ext);
    assert_eq!(pe.coalition.jetsam_role.as_raw(), COALITION_ROLE_EXT);
}

#[test]
fn dirty_clean_fsm_handles_transactions_and_instant_kill() {
    let policy = resolve_jetsam_spawn_policy(&base_input(LaunchdProcessType::Background));
    let mut fsm = DirtyExitFsm::new(&policy, true, true);
    assert_eq!(fsm.begin_transaction(), JETSAM_PRIORITY_BACKGROUND);
    assert_eq!(
        fsm.on_memory_pressure(),
        PressureExitAction::TransitionToIdleBand {
            priority: JETSAM_PRIORITY_BACKGROUND
        }
    );
    assert_eq!(fsm.end_transaction(), JETSAM_PRIORITY_IDLE);
    assert_eq!(fsm.state, TransactionDirtyState::Clean);
    assert_eq!(
        fsm.on_memory_pressure(),
        PressureExitAction::InstantKillSigkill
    );
    assert_eq!(fsm.state, TransactionDirtyState::InstantKilled);
}
