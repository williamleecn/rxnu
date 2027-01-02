#![forbid(unsafe_code)]

//! Wave 30 Track 5 (Phase 186): Darwin 25 `launchd` bootstrap / domain / endpoint /
//! Jetsam-properties specification parity tests.

use rxnu_launchd::domain_bootstrap_spec::*;

#[test]
fn bootstrap_limits_and_error_codes_match_darwin25() {
    assert_eq!(BOOTSTRAP_MAX_NAME_LEN, 128);
    assert_eq!(BOOTSTRAP_MAX_CMD_LEN, 512);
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
fn bootstrap_strerror_covers_all_standard_codes_and_fallback() {
    assert_eq!(bootstrap_strerror(BOOTSTRAP_SUCCESS), "Success");
    assert_eq!(
        bootstrap_strerror(BOOTSTRAP_NOT_PRIVILEGED),
        "Permission denied"
    );
    assert_eq!(
        bootstrap_strerror(BOOTSTRAP_NAME_IN_USE),
        "Service name already exists"
    );
    assert_eq!(
        bootstrap_strerror(BOOTSTRAP_UNKNOWN_SERVICE),
        "Unknown service name"
    );
    assert_eq!(
        bootstrap_strerror(BOOTSTRAP_SERVICE_ACTIVE),
        "Service is active"
    );
    assert_eq!(bootstrap_strerror(BOOTSTRAP_BAD_COUNT), "Invalid count");
    assert_eq!(bootstrap_strerror(BOOTSTRAP_NO_MEMORY), "Out of memory");
    assert_eq!(bootstrap_strerror(BOOTSTRAP_NO_CHILDREN), "No children");
    assert_eq!(bootstrap_strerror(9999), "Unknown bootstrap error");
}

#[test]
fn xpc_domain_types_and_names_match_launch_private_h() {
    assert_eq!(XPC_DOMAIN_SYSTEM, 1);
    assert_eq!(XPC_DOMAIN_USER, 2);
    assert_eq!(XPC_DOMAIN_USER_LOGIN, 3);
    assert_eq!(XPC_DOMAIN_SESSION, 4);
    assert_eq!(XPC_DOMAIN_PID, 5);
    assert_eq!(XPC_DOMAIN_MANAGER, 6);
    assert_eq!(XPC_DOMAIN_PORT, 7);

    assert_eq!(xpc_domain_name(XPC_DOMAIN_SYSTEM), "system");
    assert_eq!(xpc_domain_name(XPC_DOMAIN_USER), "user");
    assert_eq!(xpc_domain_name(XPC_DOMAIN_USER_LOGIN), "login");
    assert_eq!(xpc_domain_name(XPC_DOMAIN_SESSION), "session");
    assert_eq!(xpc_domain_name(XPC_DOMAIN_PID), "pid");
    assert_eq!(xpc_domain_name(XPC_DOMAIN_MANAGER), "manager");
    assert_eq!(xpc_domain_name(XPC_DOMAIN_PORT), "port");
    assert_eq!(xpc_domain_name(42), "unknown");
}

#[test]
fn launch_jobstates_are_distinct_and_named() {
    let states = [
        (LAUNCH_JOBSTATE_LOADED, "loaded"),
        (LAUNCH_JOBSTATE_WAITING, "waiting"),
        (LAUNCH_JOBSTATE_RUNNING, "running"),
        (LAUNCH_JOBSTATE_EXITED, "exited"),
    ];
    for (i, &(code, name)) in states.iter().enumerate() {
        assert_eq!(launch_jobstate_name(code), name);
        for &(other, _) in &states[i + 1..] {
            assert_ne!(code, other);
        }
    }
    assert_eq!(launch_jobstate_name(99), "unknown");
}

#[test]
fn process_type_qos_classification_matches_darwin_ordering() {
    assert_eq!(
        CANONICAL_LAUNCHD_PROCESS_TYPES,
        &["Background", "Standard", "Adaptive", "Interactive", "App"]
    );
    let bg = classify_launchd_process_type_qos("Background");
    let ad = classify_launchd_process_type_qos("Adaptive");
    let st = classify_launchd_process_type_qos("Standard");
    let app = classify_launchd_process_type_qos("App");
    let inter = classify_launchd_process_type_qos("Interactive");

    assert!(bg > 0);
    assert!(bg < ad);
    assert!(ad < st);
    assert!(st < app);
    assert!(app < inter);
    assert_eq!(classify_launchd_process_type_qos("UnknownType"), 0);
}

#[test]
fn canonical_launchd_plist_keys_include_jetsam_and_endpoints() {
    let required = [
        "Label",
        "Program",
        "ProgramArguments",
        "MachServices",
        "KeepAlive",
        "RunAtLoad",
        "ProcessType",
        "JetsamProperties",
        "JetsamPriority",
        "JetsamMemoryLimit",
        "POSIXSpawnType",
        "EnableTransactions",
        "EnablePressuredExit",
        "ThrottleInterval",
        "ExitTimeOut",
        "EnvironmentVariables",
        "UserName",
        "GroupName",
        "RootDirectory",
        "WorkingDirectory",
        "StandardOutPath",
        "StandardErrorPath",
        "Sockets",
        "LaunchEvents",
    ];
    assert_eq!(CANONICAL_LAUNCHD_PLIST_KEYS.len(), required.len());
    for key in required {
        assert!(is_canonical_launchd_plist_key(key), "missing key: {key}");
    }
    assert!(!is_canonical_launchd_plist_key("NonExistentLaunchdKey"));
}

#[test]
fn validate_bootstrap_service_name_enforces_darwin_rules() {
    assert!(validate_bootstrap_service_name("com.apple.windowserver"));
    assert!(validate_bootstrap_service_name("org.rxnu.launchd.v1"));
    assert!(validate_bootstrap_service_name(&"a".repeat(BOOTSTRAP_MAX_NAME_LEN - 1)));

    assert!(!validate_bootstrap_service_name(""));
    assert!(!validate_bootstrap_service_name(&"a".repeat(BOOTSTRAP_MAX_NAME_LEN)));
    assert!(!validate_bootstrap_service_name("com.apple/badservice"));
    assert!(!validate_bootstrap_service_name("com.apple.nul\0byte"));
    assert!(!validate_bootstrap_service_name("com.apple.ctrl\x07bell"));
    assert!(!validate_bootstrap_service_name("com.apple.utf8.\u{2603}"));
}
