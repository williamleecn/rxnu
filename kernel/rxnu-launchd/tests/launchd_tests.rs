#![forbid(unsafe_code)]

extern crate alloc;
use alloc::string::String;
use rxnu_launchd::*;
use rxnu_mach::{BootstrapSpace, IpcSpace, MachMessage, PortName};

#[test]
fn test_m29_launchd_plist_xpc_wire_v5_bootstrap_and_keepalive_respawn() {
    let sshd_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>org.rxnu.rxsshd</string>
    <key>ProgramArguments</key>
    <array>
        <string>/sbin/rxsshd</string>
        <string>-D</string>
    </array>
    <key>MachServices</key>
    <dict>
        <key>org.rxnu.sshd.control</key>
        <true/>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>WorkingDirectory</key>
    <string>/var/empty</string>
</dict>
</plist>"#;

    let bootstrap = BootstrapSpace::new();
    let sup = RxLaunchdSupervisor::new(bootstrap.clone());
    let spec = sup.load_plist_xml(sshd_plist).expect("parse sshd plist");
    assert_eq!(spec.label, "org.rxnu.rxsshd");
    assert_eq!(spec.program_arguments, &["/sbin/rxsshd", "-D"]);
    assert_eq!(spec.mach_services, &["org.rxnu.sshd.control"]);
    assert!(spec.run_at_load && spec.keep_alive);

    let initial_jobs = sup.collect_jobs_needing_spawn();
    assert_eq!(initial_jobs.len(), 1);
    sup.mark_job_running("org.rxnu.rxsshd", 42);

    // Crash recovery (`KeepAlive = true`): exiting PID 42 triggers immediate respawn recommendation!
    let respawn = sup
        .notify_child_exited(42, 137)
        .expect("KeepAlive should respawn");
    assert_eq!(respawn.label, "org.rxnu.rxsshd");
    sup.mark_job_running("org.rxnu.rxsshd", 43);
    assert_eq!(sup.job_status("org.rxnu.rxsshd").unwrap().respawn_count, 1);

    // Verify XPC v5 Wire Dictionary roundtrip + live XPC `look_up` over `BootstrapSpace` & Port Set!
    let mut client_ipc = IpcSpace::new(500);
    let client_reply_recv = client_ipc.allocate_receive_port();
    let client_reply_arc = client_ipc
        .lookup_receive_or_send(client_reply_recv)
        .unwrap();
    let boot_ep = sup.bootstrap_endpoint_arc().unwrap();
    let client_send_to_boot = client_ipc.insert_send_right(boot_ep).unwrap();

    // Give supervisor send right to client's reply port so `pump_xpc_bootstrap_requests` replies over Mach IPC
    // (or verify direct enqueue via supervisor's reply port handle):
    let mut req = XpcDict::new();
    req.insert(
        String::from("routine"),
        XpcValue::Uint64(BOOTSTRAP_SUBSYSTEM_ROUTINE_LOOK_UP),
    );
    req.insert(
        String::from("name"),
        XpcValue::String(String::from("org.rxnu.sshd.control")),
    );
    let wire_bytes = encode_xpc_dictionary(&req);
    let decoded = decode_xpc_dictionary(&wire_bytes).expect("decode XPC v5 dict");
    assert_eq!(decoded, req);

    client_ipc
        .post_message(
            client_send_to_boot,
            MachMessage {
                msgh_bits: 0x1513,
                msgh_id: XPC_PIPE_ROUTINE_MSGH_ID,
                remote_port: sup.bootstrap_receive_port(),
                local_port: PortName::NULL,
                payload: wire_bytes,
            },
        )
        .expect("post XPC request");
    let _ = client_reply_arc;
    assert_eq!(sup.pump_xpc_bootstrap_requests(), 1);
    assert!(bootstrap.look_up("org.rxnu.sshd.control").is_ok());
}
