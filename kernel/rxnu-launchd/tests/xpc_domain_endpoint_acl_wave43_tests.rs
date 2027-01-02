#![forbid(unsafe_code)]

use rxnu_launchd::xpc_domain_endpoint_acl_spec::{
    verify_pidversion, verify_service_lookup, verify_service_registration, AclDenyReason,
    AuditToken, ClientIdentity, LaunchdDomainType, MachServiceAclPolicy, SessionType,
    XpcEndpointAclTable, XPC_ACL_DOMAIN_GUI, XPC_ACL_DOMAIN_LOGIN_WINDOW, XPC_ACL_DOMAIN_PID,
    XPC_ACL_DOMAIN_SYSTEM, XPC_ACL_DOMAIN_USER,
};

fn root_token() -> AuditToken {
    AuditToken::from_words([0, 0, 0, 0, 0, 100, 100_000, 1])
}

fn user_token(uid: u32, pid: u32, asid: u32, pidversion: u32) -> AuditToken {
    AuditToken::from_words([uid, uid, 20, uid, 20, pid, asid, pidversion])
}

#[test]
fn xpc_domain_hierarchy_ids_and_audit_token_roundtrip() {
    assert_eq!(LaunchdDomainType::System.raw_type(), XPC_ACL_DOMAIN_SYSTEM);
    assert_eq!(LaunchdDomainType::User(501).raw_type(), XPC_ACL_DOMAIN_USER);
    assert_eq!(
        LaunchdDomainType::LoginWindow(100_001).raw_type(),
        XPC_ACL_DOMAIN_LOGIN_WINDOW
    );
    assert_eq!(LaunchdDomainType::Gui(501).raw_type(), XPC_ACL_DOMAIN_GUI);
    assert_eq!(LaunchdDomainType::Pid(4242).raw_type(), XPC_ACL_DOMAIN_PID);

    assert_eq!(
        LaunchdDomainType::from_raw(5, 501),
        Some(LaunchdDomainType::Gui(501))
    );
    assert_eq!(LaunchdDomainType::from_raw(99, 0), None);

    let tok = user_token(501, 4242, 100_005, 9);
    let raw = tok.to_le_bytes();
    assert_eq!(AuditToken::from_le_bytes(&raw), Some(tok));
    assert!(!tok.is_root());
    assert!(root_token().is_root());
}

#[test]
fn session_type_and_domain_isolation() {
    let policy = MachServiceAclPolicy {
        service_name: "com.apple.windowserver.active".into(),
        domain: LaunchdDomainType::Gui(501),
        allowed_sessions: vec![SessionType::Aqua],
        required_entitlements: vec![],
        host_special_port: false,
        root_only_registration: false,
        root_only_lookup: false,
        expected_pidversion: None,
    };

    let owner = ClientIdentity::new(user_token(501, 300, 10, 1), vec![]);
    let other_user = ClientIdentity::new(user_token(502, 301, 11, 1), vec![]);
    assert_eq!(verify_service_lookup(&policy, &owner, SessionType::Aqua), Ok(()));
    assert_eq!(
        verify_service_lookup(&policy, &owner, SessionType::Background),
        Err(AclDenyReason::SessionNotAllowed)
    );
    assert_eq!(
        verify_service_lookup(&policy, &other_user, SessionType::Aqua),
        Err(AclDenyReason::DomainMismatch)
    );
}

#[test]
fn entitlement_checks_enforced_on_lookup() {
    let ent = "com.apple.private.tcc.allow".into();
    let policy = MachServiceAclPolicy {
        service_name: "com.apple.tccd.system".into(),
        domain: LaunchdDomainType::System,
        allowed_sessions: vec![SessionType::System, SessionType::Aqua],
        required_entitlements: vec!["com.apple.private.tcc.allow".into()],
        host_special_port: false,
        root_only_registration: true,
        root_only_lookup: false,
        expected_pidversion: None,
    };

    let denied = ClientIdentity::new(user_token(501, 500, 10, 1), vec![]);
    assert_eq!(
        verify_service_lookup(&policy, &denied, SessionType::Aqua),
        Err(AclDenyReason::MissingEntitlement(ent))
    );

    let allowed = ClientIdentity::new(
        user_token(501, 500, 10, 1),
        vec!["com.apple.private.tcc.allow".into()],
    );
    assert_eq!(
        verify_service_lookup(&policy, &allowed, SessionType::Aqua),
        Ok(())
    );
}

#[test]
fn host_special_port_and_root_only_registration() {
    let policy = MachServiceAclPolicy {
        service_name: "com.apple.corecaptured".into(),
        domain: LaunchdDomainType::System,
        allowed_sessions: vec![SessionType::System],
        required_entitlements: vec![],
        host_special_port: true,
        root_only_registration: true,
        root_only_lookup: true,
        expected_pidversion: None,
    };

    let non_root = ClientIdentity::new(user_token(501, 600, 10, 2), vec![]);
    assert_eq!(
        verify_service_registration(&policy, &non_root, SessionType::System),
        Err(AclDenyReason::HostSpecialPortRequiresRoot)
    );
    assert_eq!(
        verify_service_lookup(&policy, &non_root, SessionType::System),
        Err(AclDenyReason::RootRequiredForLookup)
    );

    let root = ClientIdentity::new(root_token(), vec![]);
    assert_eq!(
        verify_service_registration(&policy, &root, SessionType::System),
        Ok(())
    );
    assert_eq!(
        verify_service_lookup(&policy, &root, SessionType::System),
        Ok(())
    );
}

#[test]
fn pidversion_anti_spoofing_and_table_lookup() {
    let live = user_token(501, 777, 10, 42);
    let spoofed = user_token(501, 777, 10, 41);
    let zero_pid = user_token(501, 0, 10, 42);

    assert_eq!(verify_pidversion(42, &live), Ok(()));
    assert_eq!(
        verify_pidversion(42, &spoofed),
        Err(AclDenyReason::PidVersionMismatch {
            expected: 42,
            actual: 41,
        })
    );
    assert_eq!(verify_pidversion(42, &zero_pid), Err(AclDenyReason::InvalidPid));

    let mut table = XpcEndpointAclTable::new();
    table.insert(MachServiceAclPolicy {
        service_name: "com.rxnu.agent".into(),
        domain: LaunchdDomainType::Pid(777),
        allowed_sessions: vec![SessionType::Aqua, SessionType::LoginWindow],
        required_entitlements: vec![],
        host_special_port: false,
        root_only_registration: false,
        root_only_lookup: false,
        expected_pidversion: Some(42),
    });
    assert_eq!(table.len(), 1);
    assert_eq!(
        table.check_lookup("com.rxnu.agent", &ClientIdentity::new(live, vec![]), SessionType::Aqua),
        Ok(())
    );
    assert_eq!(
        table.check_lookup("com.rxnu.agent", &ClientIdentity::new(spoofed, vec![]), SessionType::Aqua),
        Err(AclDenyReason::PidVersionMismatch {
            expected: 42,
            actual: 41,
        })
    );
    assert_eq!(
        table.check_lookup("com.rxnu.missing", &ClientIdentity::new(live, vec![]), SessionType::Aqua),
        Err(AclDenyReason::UnknownService)
    );
}
