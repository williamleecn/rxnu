#![forbid(unsafe_code)]

//! Wave 40 Track 6 (Phase 284): `Sockets` & `MachServices` on-demand activation FSM tests.

use rxnu_launchd::socket_machservice_activation_spec::*;

fn sample_mach_spec(hide: bool, reset: bool, drain: bool) -> MachServiceSpec {
    MachServiceSpec {
        name: "com.apple.rxnu.worker".into(),
        reset_at_close: reset,
        hide_until_check_in: hide,
        drain_messages_on_crash: drain,
        host_special_port: None,
        task_special_port: None,
    }
}

#[test]
fn mach_service_on_demand_spawn_and_checkin_fsm() {
    let mut ep = MachServiceEndpoint::new(sample_mach_spec(false, true, false));
    assert!(ep.is_visible_to_lookup());
    assert!(ep.enqueue_on_demand_message());
    assert_eq!(ep.state, MachServiceState::QueuedMessageTriggersSpawn { queued_msgs: 1 });
    assert!(!ep.enqueue_on_demand_message());
    assert_eq!(ep.state, MachServiceState::QueuedMessageTriggersSpawn { queued_msgs: 2 });
    ep.check_in(4242);
    assert_eq!(ep.state, MachServiceState::CheckedInActive { owner_pid: 4242 });
    assert_eq!(ep.on_owner_exit_or_crash(false), MachServiceState::ResetOrDrain);
}

#[test]
fn mach_service_hide_until_checkin_and_crash_drain() {
    let mut ep = MachServiceEndpoint::new(sample_mach_spec(true, false, true));
    assert!(!ep.is_visible_to_lookup());
    ep.check_in(900);
    assert!(ep.is_visible_to_lookup());
    assert_eq!(
        ep.on_owner_exit_or_crash(true),
        MachServiceState::CrashedOrClosed { drained: true }
    );
}

#[test]
fn resolve_service_port_numeric_and_well_known() {
    assert_eq!(resolve_service_port("8080"), Some(8080));
    assert_eq!(resolve_service_port("ssh"), Some(22));
    assert_eq!(resolve_service_port("https"), Some(443));
    assert_eq!(resolve_service_port("mdns"), Some(5353));
    assert_eq!(resolve_service_port("nonexistent_svc"), None);
}

#[test]
fn launch_activate_socket_tracks_ownership_and_errors() {
    let mut tbl = SocketActivationTable::new();
    tbl.register_socket(
        LaunchSocketSpec {
            name: "Listeners".into(),
            sock_type: SockType::Stream,
            sock_passive: true,
            sock_node_name: None,
            sock_service_name: Some("http".into()),
            sock_family: SockFamily::IPv6,
            sock_path_name: None,
            sock_path_mode: None,
            bonjour: vec!["_http._tcp".into()],
        },
        vec![3, 4],
    );
    assert_eq!(tbl.launch_activate_socket(0, "Listeners"), Err(ERRNO_ESRCH));
    assert_eq!(tbl.launch_activate_socket(101, "Missing"), Err(ERRNO_ENOENT));
    assert_eq!(tbl.launch_activate_socket(101, "Listeners"), Ok(vec![3, 4]));
    assert_eq!(tbl.launch_activate_socket(102, "Listeners"), Err(ERRNO_EALREADY));
    tbl.reset_for_pid(101);
    assert_eq!(tbl.launch_activate_socket(102, "Listeners"), Ok(vec![3, 4]));
}

#[test]
fn unix_socket_spec_preserves_path_mode_and_bonjour() {
    let mut tbl = SocketActivationTable::new();
    tbl.register_socket(
        LaunchSocketSpec {
            name: "UnixSock".into(),
            sock_type: SockType::SeqPacket,
            sock_passive: true,
            sock_node_name: None,
            sock_service_name: None,
            sock_family: SockFamily::Unix,
            sock_path_name: Some("/var/run/rxnu.sock".into()),
            sock_path_mode: Some(0o660),
            bonjour: vec![],
        },
        vec![7],
    );
    let spec = tbl.spec_of("UnixSock").unwrap();
    assert_eq!(spec.sock_path_name.as_deref(), Some("/var/run/rxnu.sock"));
    assert_eq!(spec.sock_path_mode, Some(0o660));
}
