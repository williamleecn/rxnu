#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::iorpc_workloop_eventsource_darwin25::*;

#[test]
fn iorpc_version_flags_and_message_roundtrip() {
    assert_eq!(K_IO_RPC_VERSION_190615, 0x4DA2_B68C);
    assert_eq!(K_IO_RPC_VERSION_190615_REPLY, 0x4DA2_B68D);
    assert_eq!(K_IO_RPC_VERSION_CURRENT, K_IO_RPC_VERSION_190615);
    assert_eq!(K_IO_RPC_MESSAGE_REMOTE, 0x01);
    assert_eq!(K_IO_RPC_MESSAGE_KERNEL, 0x04);
    assert_eq!(K_IO_RPC_MESSAGE_ONEWAY, 0x08);
    assert_eq!(K_IO_RPC_MESSAGE_OBJECT_REFS, 0x10);
    assert_eq!(K_IO_RPC_MESSAGE_ERROR, 0x40);

    let msg = IoRpcMessage {
        msgid: K_IO_RPC_MESSAGE_ID_KERNEL | 0x42,
        flags: K_IO_RPC_MESSAGE_KERNEL | K_IO_RPC_MESSAGE_OBJECT_REFS,
        objects: vec![1, 2, 0xDEAD_BEEF],
        payload: b"hello".to_vec(),
    };
    assert!(msg.is_kernel());
    assert!(!msg.is_oneway());
    let wire = msg.encode().unwrap();
    assert_eq!(IoRpcMessage::decode(&wire), Ok(msg));
}

#[test]
fn iorpc_rejects_excessive_object_refs_and_short_buffers() {
    let mut bad = vec![0u8; K_IO_RPC_MESSAGE_HEADER_SIZE];
    bad[16..24].copy_from_slice(&((K_IO_RPC_MAX_OBJECT_REFS as u64) + 1).to_le_bytes());
    assert!(matches!(
        IoRpcMessage::decode(&bad),
        Err(IoRpcError::TooManyObjectRefs(_))
    ));
    assert_eq!(IoRpcMessage::decode(&[0u8; 8]), Err(IoRpcError::BufferTooShort));
}

#[test]
fn iorpc_mach_envelope_roundtrip_and_version_check() {
    let env = IoRpcMessageMach {
        msgh_bits: 0x8000_1513,
        msgh_remote_port: 10,
        msgh_local_port: 11,
        msgh_voucher_port: 0,
        msgh_id: K_IO_RPC_VERSION_190615,
        descriptor_count: 1,
        message: IoRpcMessage {
            msgid: OS_OBJECT_INSTANTIATE_ID,
            flags: K_IO_RPC_MESSAGE_REMOTE,
            objects: vec![7],
            payload: vec![1, 2, 3, 4],
        },
    };
    let wire = env.encode().unwrap();
    assert_eq!(IoRpcMessageMach::decode(&wire), Ok(env));

    let mut bad_ver = wire;
    bad_ver[20..24].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    assert_eq!(
        IoRpcMessageMach::decode(&bad_ver),
        Err(IoRpcError::InvalidVersion(0x1234_5678))
    );
}

#[test]
fn user_server_checkin_instantiate_and_dispatch() {
    let srv = IoUserServer::new("com.example.dext", 42);
    assert!(!srv.is_checked_in());
    assert_eq!(srv.instantiate_object("IOUserService"), Err(UserServerError::NotCheckedIn));

    srv.checkin();
    let id = srv.instantiate_object("IOUserService").unwrap();
    srv.start_object(id).unwrap();
    let rpc = IoRpcMessage {
        msgid: OS_OBJECT_INSTANTIATE_ID,
        flags: K_IO_RPC_MESSAGE_REMOTE,
        objects: vec![id],
        payload: Vec::new(),
    };
    let entry = srv.dispatch_rpc(&rpc).unwrap();
    assert_eq!(entry.class_name, "IOUserService");
    assert!(entry.started);
    assert_eq!(entry.server_tag, 42);
}

#[test]
fn command_gate_disabled_vs_enabled_execution() {
    let gate = IoCommandGate::new();
    assert_eq!(gate.run_action(|| 123), Ok(123));
    assert_eq!(gate.action_count(), 1);

    gate.set_enabled(false);
    assert_eq!(gate.run_action(|| 456), Err(WorkLoopError::Disabled));
    assert_eq!(gate.action_count(), 1);

    gate.set_enabled(true);
    assert_eq!(gate.run_action(|| 789), Ok(789));
    assert_eq!(gate.action_count(), 2);
}

#[test]
fn timer_event_source_arm_cancel_and_fire() {
    let timer = IoTimerEventSource::new();
    timer.arm_at(1000);
    assert!(!timer.check_for_work(999));
    assert_eq!(timer.fire_count(), 0);
    assert!(timer.check_for_work(1000));
    assert_eq!(timer.fire_count(), 1);
    assert_eq!(timer.pending_deadline(), None);

    timer.arm_at(2000);
    timer.cancel();
    assert!(!timer.check_for_work(5000));
    assert_eq!(timer.fire_count(), 1);
}

#[test]
fn interrupt_event_source_coalesces_and_workloop_runs_sources() {
    let intr = Arc::new(IoInterruptEventSource::new());
    let timer = Arc::new(IoTimerEventSource::new());
    let wl = IoWorkLoop::new();
    wl.add_event_source(intr.clone());
    wl.add_event_source(timer.clone());
    assert_eq!(wl.source_count(), 2);

    // Starts disabled per XNU spec.
    intr.signal_interrupt(true);
    intr.signal_interrupt(false);
    intr.signal_interrupt(true);
    assert_eq!(intr.pending_count(), 3);
    assert_eq!(intr.filter_count(), 2);
    assert_eq!(wl.run_event_sources(500), 0);
    assert_eq!(intr.delivered_count(), 0);

    intr.enable();
    timer.arm_at(500);
    assert_eq!(wl.run_event_sources(500), 2);
    assert_eq!(intr.pending_count(), 0);
    assert_eq!(intr.delivered_count(), 3);
    assert_eq!(timer.fire_count(), 1);
}
