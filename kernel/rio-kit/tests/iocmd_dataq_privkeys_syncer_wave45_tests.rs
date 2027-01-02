#![forbid(unsafe_code)]
//! Wave 45 Track 3 tests for `iocmd_dataq_privkeys_syncer_darwin25`.

use std::collections::BTreeSet;

use rio_kit::iocmd_dataq_privkeys_syncer_darwin25::*;

#[test]
fn iocommand_state_machine_and_double_return_guard() {
    let chain = IoCommandChain::new();
    chain.insert_free(IoCommand::new(1)).unwrap();
    chain.insert_free(IoCommand::new(2)).unwrap();
    assert_eq!(chain.insert_free(IoCommand::new(1)), Err(IoCommandError::DuplicateCommandId(1)));
    assert_eq!(chain.return_command(1), Err(IoCommandError::DoubleReturn));

    let id = chain.checkout().unwrap();
    assert_eq!(id, 1);
    assert_eq!(chain.state_of(id), Some(IoCommandState::CheckedOut));
    chain.set_payload(id, b"NVME-READ").unwrap();

    chain.submit(id, 42).unwrap();
    assert_eq!(chain.state_of(id), Some(IoCommandState::InFlight));
    assert_eq!(chain.set_payload(id, b"CORRUPT"), Err(IoCommandError::PrematureModification { state: IoCommandState::InFlight }));
    assert_eq!(chain.return_command(id), Err(IoCommandError::InvalidTransition { from: IoCommandState::InFlight, to: IoCommandState::Free }));

    chain.complete(id, 0).unwrap();
    assert_eq!(chain.state_of(id), Some(IoCommandState::Completed));
    assert_eq!(chain.counts(), (1, 0, 1));

    chain.return_command(id).unwrap();
    assert_eq!(chain.state_of(id), Some(IoCommandState::Free));
    assert_eq!(chain.counts(), (2, 0, 0));
    assert_eq!(chain.return_command(id), Err(IoCommandError::DoubleReturn));
}

#[test]
fn iodataqueue_circular_ring_and_mach_notification() {
    let q = IoDataQueue::with_entries(2, 8).unwrap();
    assert_eq!(q.capacity(), 24);
    q.set_notification_port(0x1003);

    let msg1 = q.enqueue(b"abcd").unwrap().expect("expected notify msg");
    assert_eq!(msg1.msgh_remote_port, 0x1003);
    assert_eq!(msg1.msgh_size, MachNotifyMsgHeader::HEADER_SIZE);
    assert_eq!(msg1.msgh_id, MACH_NOTIFY_DATA_AVAILABLE_ID);

    assert!(q.enqueue(b"efgh").unwrap().is_none());
    assert_eq!(q.pending_count(), 2);
    assert_eq!(q.total_notifications_sent(), 1);
    assert_eq!(q.enqueue(b"12345678"), Err(IoDataQueueError::QueueFull));

    assert_eq!(q.dequeue().as_deref(), Some(&b"abcd"[..]));
    assert!(q.enqueue(b"ijkl").unwrap().is_none());
    assert_eq!(q.dequeue().as_deref(), Some(&b"efgh"[..]));
    assert_eq!(q.dequeue().as_deref(), Some(&b"ijkl"[..]));
    assert_eq!(q.dequeue(), None);

    assert!(q.enqueue(b"z").unwrap().is_some());
    assert_eq!(q.drain_notifications().len(), 2);
}

#[test]
fn iointerrupts_types_and_source_resolver() {
    assert_eq!(K_IO_INTERRUPT_TYPE_EDGE, 0);
    assert_eq!(K_IO_INTERRUPT_TYPE_LEVEL, 1);
    assert_eq!(K_IO_INTERRUPT_TYPE_FAST, 2);
    assert_eq!(IoInterruptType::from_raw(0), Some(IoInterruptType::Edge));
    assert_eq!(IoInterruptType::from_raw(1), Some(IoInterruptType::Level));
    assert_eq!(IoInterruptType::from_raw(2), Some(IoInterruptType::Fast));
    assert_eq!(IoInterruptType::from_raw(99), None);

    let resolver = IoInterruptSourceResolver::new();
    let src = IoInterruptSource {
        controller: "AppleAIC".to_string(),
        vector_data: vec![0x10, 0x00, 0x00, 0x00],
        source_index: 3,
        interrupt_type: IoInterruptType::Fast,
    };
    resolver.register("IOPCIDevice@0", 3, src.clone());
    assert_eq!(resolver.resolve("IOPCIDevice@0", 3), Some(src));
    assert_eq!(resolver.resolve("IOPCIDevice@0", 4), None);
    assert_eq!(resolver.count_for_provider("IOPCIDevice@0"), 1);
}

#[test]
fn iokitkeys_private_constants_and_nvram_allowlist() {
    assert_eq!(K_IO_PLATFORM_SLEEP_ACTION_KEY, "IOPlatformSleepAction");
    assert_eq!(K_IO_PLATFORM_WAKE_ACTION_KEY, "IOPlatformWakeAction");
    assert_eq!(K_IO_PLATFORM_QUIESCE_ACTION_KEY, "IOPlatformQuiesceAction");
    assert_eq!(K_IO_PLATFORM_ACTIVE_ACTION_KEY, "IOPlatformActiveAction");
    assert_eq!(K_IO_PLATFORM_HALT_RESTART_ACTION_KEY, "IOPlatformHaltRestartAction");
    assert_eq!(K_IO_PLATFORM_PANIC_ACTION_KEY, "IOPlatformPanicAction");
    assert_eq!(K_IO_USER_CLIENT_ENTITLEMENTS_KEY, "IOUserClientEntitlements");
    assert_eq!(K_IO_MATCH_ALL_DRIVERKIT_KEY, "IOMatchAllDriverKit");
    assert_eq!(K_IO_DIRECTION_PREPARE_NO_ZERO_FILL, 0x10);
    assert_eq!(K_IO_SERVICE_TERMINATE_NEED_WILL_TERMINATE, 0x100);
    assert!(IO_NVRAM_SYSTEM_VARIABLE_LIST.contains(&"boot-args"));
    assert!(IO_NVRAM_SYSTEM_VARIABLE_LIST.contains(&"SystemAudioVolumeSaved"));
}

#[test]
fn driverkit_entitlement_and_publish_policy() {
    let mut client = BTreeSet::new();
    assert_eq!(
        evaluate_driverkit_user_client_policy(&client, &["com.example.uc"], false, true),
        EntitlementDecision::Deny(K_IO_USER_CLIENT_ENTITLEMENTS_KEY)
    );
    client.insert(K_IO_DRIVERKIT_ALLOW_ANY_USERCLIENT_KEY.to_string());
    assert_eq!(
        evaluate_driverkit_user_client_policy(&client, &["com.example.uc"], false, true),
        EntitlementDecision::Allow(K_IO_DRIVERKIT_ALLOW_ANY_USERCLIENT_KEY)
    );
    assert_eq!(
        evaluate_driverkit_user_client_policy(&client, &[], true, true),
        EntitlementDecision::Deny(K_IO_MAP_SHARED_MEMORY_WRITABLE_ENTITLEMENT)
    );
    client.insert(K_IO_MAP_SHARED_MEMORY_WRITABLE_ENTITLEMENT.to_string());
    assert_eq!(
        evaluate_driverkit_user_client_policy(&client, &[], true, true),
        EntitlementDecision::Allow(K_IO_DRIVERKIT_ALLOW_ANY_USERCLIENT_KEY)
    );

    let mut publisher = BTreeSet::new();
    let mut subscriber = BTreeSet::new();
    subscriber.insert("com.example.sub".to_string());
    assert_eq!(
        evaluate_driverkit_publish_policy(&publisher, &subscriber, &["com.example.sub"]),
        EntitlementDecision::Deny(K_IO_DRIVERKIT_ALLOWS_PUBLISH_ENTITLEMENTS_KEY)
    );
    publisher.insert(K_IO_DRIVERKIT_ALLOWS_PUBLISH_ENTITLEMENTS_KEY.to_string());
    assert_eq!(
        evaluate_driverkit_publish_policy(&publisher, &subscriber, &["com.example.sub"]),
        EntitlementDecision::Allow(K_IO_DRIVERKIT_PUBLISH_ENTITLEMENTS_KEY)
    );
}

#[test]
fn iosharedlock_and_iosyncer_one_shot_latch() {
    let lock = IoSharedLock::new();
    assert!(!lock.is_locked());
    assert!(lock.ev_try_lock());
    assert!(lock.is_locked());
    assert!(!lock.ev_try_lock());
    lock.ev_unlock();
    assert!(!lock.is_locked());
    assert!(lock.ev_try_lock());

    let syncer = IoSyncer::create(true);
    assert_eq!(syncer.retain_count(), 2);
    assert_eq!(syncer.wait(false), None);
    assert!(syncer.signal(0x1234, true));
    assert!(!syncer.signal(0x9999, false));
    assert_eq!(syncer.retain_count(), 1);
    assert_eq!(syncer.wait(true), Some(0x1234));
    assert_eq!(syncer.retain_count(), 0);
    syncer.reinit();
    assert_eq!(syncer.wait(false), None);
    assert!(syncer.signal(0, false));
    assert_eq!(syncer.wait(false), Some(0));
}

#[test]
fn iotimestamp_kdebug_trace_code_encoder() {
    let storage = iodbg_storage(0x12);
    assert_eq!(kdbg_extract_class(storage), DBG_IOKIT);
    assert_eq!(kdbg_extract_subclass(storage), DBG_IOSTORAGE);
    assert_eq!(kdbg_extract_code(storage), 0x12);
    assert_eq!(kdbg_extract_func(io_timestamp_start(storage)), DBG_FUNC_START);
    assert_eq!(kdbg_extract_func(io_timestamp_end(storage)), DBG_FUNC_END);
    assert_eq!(kdbg_extract_func(io_timestamp_none(storage)), DBG_FUNC_NONE);

    assert_eq!(kdbg_extract_subclass(iodbg_network(1)), DBG_IONETWORK);
    assert_eq!(kdbg_extract_subclass(iodbg_graphics(1)), DBG_IOGRAPHICS);
    assert_eq!(kdbg_extract_subclass(iodbg_hid(1)), DBG_IOHID);
    assert_eq!(kdbg_extract_subclass(iodbg_audio(1)), DBG_IOAUDIO);
    assert_eq!(kdbg_extract_subclass(iodbg_power(1)), DBG_IOPOWER);

    assert_eq!(iodbg_intc(1), 0x0500_0004);
    assert_eq!(iodbg_workloop(2), 0x0501_0008);
    assert_eq!(iodbg_cmdq(6), 0x0504_0018);
    assert_eq!(iodbg_mdesc(7), 0x0506_001c);
    assert_eq!(iodbg_ioservice(1), 0x0508_0004);
    assert_eq!(iodbg_ioregistry(2), 0x0509_0008);
    assert_eq!(iodbg_iomdpa(1), 0x0541_0004);
}
