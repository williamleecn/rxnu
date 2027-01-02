#![forbid(unsafe_code)]

//! Wave 36 Track 6 (Phase 244): Darwin 25 `xpc_pipe_routine` MachServices state machine tests.

use rxnu_launchd::xpc_pipe_mach_service_router::*;

#[test]
fn routine_and_error_constants_match_darwin25() {
    assert_eq!(XPC_DOMAIN_ROUTINE_BOOTSTRAP_CREATE_SERVER, 204);
    assert_eq!(XPC_DOMAIN_ROUTINE_BOOTSTRAP_REGISTER, 206);
    assert_eq!(XPC_DOMAIN_ROUTINE_BOOTSTRAP_LOOK_UP, 207);
    assert_eq!(XPC_DOMAIN_ROUTINE_PROC_KICKSTART, 708);
    assert_eq!(XPC_DOMAIN_ROUTINE_DOMAIN_ENABLE, 800);
    assert_eq!(XPC_DOMAIN_ROUTINE_DOMAIN_DISABLE, 801);
    assert_eq!(XPC_DOMAIN_ROUTINE_DOMAIN_LOAD, 802);
    assert_eq!(XPC_DOMAIN_ROUTINE_DOMAIN_UNLOAD, 803);
    assert_eq!(XPC_DOMAIN_ROUTINE_DOMAIN_LIST_SERVICES, 815);

    assert_eq!(BOOTSTRAP_SUCCESS, 0);
    assert_eq!(BOOTSTRAP_NOT_PRIVILEGED, 1100);
    assert_eq!(BOOTSTRAP_NAME_IN_USE, 1101);
    assert_eq!(BOOTSTRAP_UNKNOWN_SERVICE, 1102);
    assert_eq!(BOOTSTRAP_SERVICE_ACTIVE, 1103);
    assert_eq!(BOOTSTRAP_BAD_COUNT, 1104);
    assert_eq!(BOOTSTRAP_NO_MEMORY, 1105);
    assert_eq!(BOOTSTRAP_NO_CHILDREN, 1106);
}

#[test]
fn on_demand_lookup_checkin_and_reset_at_close_lifecycle() {
    let mut table = MachServiceEndpointTable::new();
    table.register_on_demand("com.apple.rxnu.svc", "com.apple.rxnu.daemon").unwrap();
    assert_eq!(table.state_of("com.apple.rxnu.svc"), Some(MachServiceState::OnDemand));

    // First look_up triggers SpawnPending
    assert_eq!(
        table.look_up("com.apple.rxnu.svc"),
        Ok(MachServiceLookupResult::SpawnRequested {
            job_label: "com.apple.rxnu.daemon".into()
        })
    );
    assert_eq!(table.state_of("com.apple.rxnu.svc"), Some(MachServiceState::SpawnPending));

    // Second look_up while spawning returns AlreadyPending
    assert_eq!(
        table.look_up("com.apple.rxnu.svc"),
        Ok(MachServiceLookupResult::AlreadyPending {
            job_label: "com.apple.rxnu.daemon".into()
        })
    );

    // Daemon checks in
    table.check_in("com.apple.rxnu.svc", 42, 1001).unwrap();
    assert_eq!(
        table.look_up("com.apple.rxnu.svc"),
        Ok(MachServiceLookupResult::ActivePort { port_id: 42, pid: 1001 })
    );
    assert_eq!(
        table.check_in("com.apple.rxnu.svc", 43, 1002),
        Err(BOOTSTRAP_SERVICE_ACTIVE)
    );

    // Daemon exits -> ResetAtClose
    table.reset_at_close("com.apple.rxnu.svc").unwrap();
    assert_eq!(table.state_of("com.apple.rxnu.svc"), Some(MachServiceState::ResetAtClose));
}

#[test]
fn duplicate_register_and_unknown_lookup_return_bootstrap_errors() {
    let mut table = MachServiceEndpointTable::new();
    table.register_active("com.apple.dup", 10, 500).unwrap();
    assert_eq!(table.register_active("com.apple.dup", 11, 501), Err(BOOTSTRAP_NAME_IN_USE));
    assert_eq!(table.register_on_demand("com.apple.dup", "lbl"), Err(BOOTSTRAP_NAME_IN_USE));
    assert_eq!(table.look_up("com.apple.missing"), Err(BOOTSTRAP_UNKNOWN_SERVICE));
}

#[test]
fn kickstart_enable_disable_and_unload_transitions() {
    let mut table = MachServiceEndpointTable::new();
    table.register_on_demand("com.apple.job.xpc", "com.apple.job").unwrap();

    assert_eq!(table.kickstart("com.apple.job.xpc"), Ok(true));
    assert_eq!(table.kickstart("com.apple.job.xpc"), Ok(false));

    table.disable("com.apple.job.xpc").unwrap();
    assert_eq!(table.state_of("com.apple.job.xpc"), Some(MachServiceState::Disabled));
    assert_eq!(table.look_up("com.apple.job.xpc"), Err(BOOTSTRAP_UNKNOWN_SERVICE));
    assert_eq!(table.kickstart("com.apple.job.xpc"), Err(BOOTSTRAP_NOT_PRIVILEGED));

    table.enable("com.apple.job.xpc").unwrap();
    assert_eq!(table.state_of("com.apple.job.xpc"), Some(MachServiceState::OnDemand));

    table.unload("com.apple.job.xpc").unwrap();
    assert!(table.is_empty());
}

#[test]
fn list_services_returns_sorted_registered_names() {
    let mut table = MachServiceEndpointTable::new();
    table.register_on_demand("com.apple.z", "z").unwrap();
    table.register_on_demand("com.apple.a", "a").unwrap();
    table.register_active("com.apple.m", 7, 77).unwrap();
    assert_eq!(
        table.list_services(),
        vec!["com.apple.a", "com.apple.m", "com.apple.z"]
    );
}
