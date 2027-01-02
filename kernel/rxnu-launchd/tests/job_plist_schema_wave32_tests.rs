#![forbid(unsafe_code)]

//! Wave 32 Track 6 (Phase 204): Darwin 25 `launchd.plist(5)` job manifest schema
//! extractor, normalizer & validator tests.

use rxnu_launchd::job_plist_schema::*;

#[test]
fn parses_defaults_and_program_only_effective_argv() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Label</key><string>org.rxnu.minimal</string>
    <key>Program</key><string>/usr/libexec/minimald</string>
</dict>
</plist>"#;
    let schema = JobPlistSchema::parse_xml(xml).unwrap();
    assert_eq!(schema.label, "org.rxnu.minimal");
    assert_eq!(schema.process_type, LaunchdProcessType::Standard);
    assert_eq!(schema.throttle_interval, DEFAULT_THROTTLE_INTERVAL_SECS);
    assert_eq!(schema.exit_time_out, DEFAULT_EXIT_TIMEOUT_SECS);
    assert_eq!(schema.umask, None);
    assert!(schema.matches_session_type(LaunchdSessionType::Aqua));
    assert!(schema.matches_session_type(LaunchdSessionType::System));
    assert_eq!(
        schema.effective_exec_and_argv().unwrap(),
        ("/usr/libexec/minimald", vec!["/usr/libexec/minimald"])
    );
}

#[test]
fn effective_exec_prefers_program_with_custom_argv0() {
    let xml = r#"<plist version="1.0"><dict>
    <key>Label</key><string>org.rxnu.custom_argv0</string>
    <key>Program</key><string>/sbin/real_bin</string>
    <key>ProgramArguments</key>
    <array>
        <string>-alias</string>
        <string>--daemon</string>
    </array>
</dict></plist>"#;
    let schema = JobPlistSchema::parse_xml(xml).unwrap();
    assert_eq!(
        schema.effective_exec_and_argv().unwrap(),
        ("/sbin/real_bin", vec!["-alias", "--daemon"])
    );
}

#[test]
fn parses_full_schema_fields_and_session_type_filtering() {
    let xml = r#"<plist version="1.0"><dict>
    <key>Label</key><string>com.apple.rxnu.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/libexec/agent</string>
        <string>--mode=fast</string>
    </array>
    <key>MachServices</key>
    <dict>
        <key>com.apple.rxnu.agent.xpc</key><true/>
        <key>com.apple.rxnu.agent.ctl</key><true/>
    </dict>
    <key>KeepAlive</key><true/>
    <key>RunAtLoad</key><true/>
    <key>ProcessType</key><string>Interactive</string>
    <key>LimitLoadToSessionType</key>
    <array>
        <string>Aqua</string>
        <string>LoginWindow</string>
    </array>
    <key>ThrottleInterval</key><integer>30</integer>
    <key>ExitTimeOut</key><integer>45</integer>
    <key>Umask</key><integer>18</integer>
    <key>UserName</key><string>_agent</string>
    <key>GroupName</key><string>_agent</string>
    <key>WorkingDirectory</key><string>/var/run/agent</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key><string>/usr/bin:/bin</string>
        <key>LANG</key><string>C</string>
    </dict>
    <key>StandardInPath</key><string>/dev/null</string>
    <key>StandardOutPath</key><string>/var/log/agent.out</string>
    <key>StandardErrorPath</key><string>/var/log/agent.err</string>
</dict></plist>"#;
    let schema = JobPlistSchema::parse_xml(xml).unwrap();
    assert_eq!(schema.process_type, LaunchdProcessType::Interactive);
    assert_eq!(schema.qos_class(), 0x21);
    assert_eq!(schema.throttle_interval, 30);
    assert_eq!(schema.exit_time_out, 45);
    assert_eq!(schema.umask, Some(18));
    assert_eq!(schema.user_name.as_deref(), Some("_agent"));
    assert_eq!(schema.group_name.as_deref(), Some("_agent"));
    assert_eq!(schema.working_directory.as_deref(), Some("/var/run/agent"));
    assert_eq!(schema.standard_in_path.as_deref(), Some("/dev/null"));
    assert_eq!(schema.standard_out_path.as_deref(), Some("/var/log/agent.out"));
    assert_eq!(schema.standard_error_path.as_deref(), Some("/var/log/agent.err"));
    assert_eq!(
        schema.mach_services,
        vec!["com.apple.rxnu.agent.xpc", "com.apple.rxnu.agent.ctl"]
    );
    assert_eq!(
        schema.environment_variables.get("PATH").map(String::as_str),
        Some("/usr/bin:/bin")
    );
    assert!(schema.matches_session_type(LaunchdSessionType::Aqua));
    assert!(schema.matches_session_type(LaunchdSessionType::LoginWindow));
    assert!(!schema.matches_session_type(LaunchdSessionType::Background));
    assert!(!schema.matches_session_type(LaunchdSessionType::System));
    assert!(!schema.matches_session_type(LaunchdSessionType::StandardIO));

    let daemon_spec = schema.to_launch_daemon_spec();
    assert_eq!(daemon_spec.label, schema.label);
    assert_eq!(daemon_spec.program_arguments, schema.program_arguments);
    assert!(daemon_spec.keep_alive);
    assert!(daemon_spec.run_at_load);
}

#[test]
fn parses_single_string_limit_load_to_session_type_and_process_types() {
    for (pt, expected_qos) in [
        ("Background", 0x09),
        ("Adaptive", 0x11),
        ("Standard", 0x15),
        ("Interactive", 0x21),
    ] {
        let xml = format!(
            "<dict><key>Label</key><string>org.rxnu.pt</string>\
             <key>Program</key><string>/bin/true</string>\
             <key>ProcessType</key><string>{pt}</string>\
             <key>LimitLoadToSessionType</key><string>System</string></dict>"
        );
        let schema = JobPlistSchema::parse_xml(&xml).unwrap();
        assert_eq!(schema.qos_class(), expected_qos);
        assert!(schema.matches_session_type(LaunchdSessionType::System));
        assert!(!schema.matches_session_type(LaunchdSessionType::Aqua));
    }
}

#[test]
fn rejects_invalid_label_process_type_session_type_umask_and_service_name() {
    let bad_label = "<dict><key>Label</key><string>bad/label</string><key>Program</key><string>/bin/true</string></dict>";
    assert_eq!(
        JobPlistSchema::parse_xml(bad_label),
        Err(JobPlistSchemaError::InvalidLabel)
    );

    let bad_pt = "<dict><key>Label</key><string>org.rxnu.a</string><key>Program</key><string>/bin/true</string><key>ProcessType</key><string>Turbo</string></dict>";
    assert_eq!(
        JobPlistSchema::parse_xml(bad_pt),
        Err(JobPlistSchemaError::InvalidProcessType)
    );

    let bad_st = "<dict><key>Label</key><string>org.rxnu.a</string><key>Program</key><string>/bin/true</string><key>LimitLoadToSessionType</key><string>Kiosk</string></dict>";
    assert_eq!(
        JobPlistSchema::parse_xml(bad_st),
        Err(JobPlistSchemaError::InvalidSessionType)
    );

    let bad_umask = "<dict><key>Label</key><string>org.rxnu.a</string><key>Program</key><string>/bin/true</string><key>Umask</key><integer>512</integer></dict>";
    assert_eq!(
        JobPlistSchema::parse_xml(bad_umask),
        Err(JobPlistSchemaError::InvalidUmask)
    );

    let bad_svc = "<dict><key>Label</key><string>org.rxnu.a</string><key>Program</key><string>/bin/true</string><key>MachServices</key><dict><key>bad/svc</key><true/></dict></dict>";
    assert_eq!(
        JobPlistSchema::parse_xml(bad_svc),
        Err(JobPlistSchemaError::InvalidServiceName)
    );
}
