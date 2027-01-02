#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rio_kit::iocatalogue_notifier_platactions_darwin25::*;

fn make_personality(module: &str, provider: &str, class: &str, score: i32) -> DriverPersonality {
    DriverPersonality {
        id: 0,
        module_id: module.to_string(),
        provider_class: provider.to_string(),
        class_name: class.to_string(),
        probe_score: score,
        properties: BTreeMap::new(),
    }
}

#[test]
fn test_iocatalogue_probe_score_ranking_and_generation() {
    let cat = IoCatalogue::new();
    assert_eq!(cat.generation_count(), 0);

    let added = cat.add_drivers(
        vec![
            make_personality("com.apple.driver.A", "IOPCIDevice", "DriverLow", 1000),
            make_personality("com.apple.driver.B", "IOPCIDevice", "DriverHigh", 5000),
            make_personality("com.apple.driver.C", "IOUSBHostDevice", "DriverUsb", 3000),
        ],
        true,
    );
    assert_eq!(added, 3);
    assert_eq!(cat.generation_count(), 1);

    let mut q = BTreeMap::new();
    q.insert("IOProviderClass".to_string(), "IOPCIDevice".to_string());
    let (hits, gen) = cat.find_drivers(&q);
    assert_eq!(gen, 1);
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].class_name, "DriverHigh");
    assert_eq!(hits[1].class_name, "DriverLow");
}

#[test]
fn test_iocatalogue_start_matching_and_terminate_module() {
    let cat = IoCatalogue::new();
    cat.add_drivers(
        vec![
            make_personality("com.apple.nvme", "IOPCIDevice", "IONVMeController", 4000),
            make_personality("com.apple.nvme", "IOPCIDevice", "IONVMeBlockStorage", 2000),
            make_personality("com.apple.ahci", "IOPCIDevice", "AppleAHCI", 1500),
        ],
        false,
    );
    assert_eq!(cat.generation_count(), 0);
    assert_eq!(cat.start_matching("com.apple.nvme"), 1);

    let removed = cat.terminate_drivers_for_module("com.apple.nvme", true);
    assert_eq!(removed, 2);
    assert!(cat.is_module_unloaded("com.apple.nvme"));
    assert!(!cat.is_module_unloaded("com.apple.ahci"));
    assert_eq!(cat.personality_count(), 1);
    assert_eq!(cat.generation_count(), 2);
}

#[test]
fn test_ionotifier_publish_first_publish_and_terminate_lifecycle() {
    let table = IoNotifierTable::new();
    let n_pub = table.add_matching_notification(NotificationKind::Publish, "IOPCIDevice", 10);
    let n_first = table.add_matching_notification(NotificationKind::FirstPublish, "IOPCIDevice", 50);
    let n_term = table.add_matching_notification(NotificationKind::Terminated, "IOPCIDevice", 5);

    assert_eq!(
        table.dispatch(NotificationKind::Publish, 42, "IOPCIDevice"),
        vec![n_pub]
    );
    assert_eq!(
        table.dispatch(NotificationKind::FirstPublish, 42, "IOPCIDevice"),
        vec![n_first]
    );
    // Once-per-service semantics suppress repeat delivery for service 42.
    assert!(table
        .dispatch(NotificationKind::FirstPublish, 42, "IOPCIDevice")
        .is_empty());

    assert_eq!(table.disable(n_pub), Some(true));
    assert!(table
        .dispatch(NotificationKind::Publish, 43, "IOPCIDevice")
        .is_empty());
    assert!(table.enable(n_pub, true));
    assert_eq!(
        table.dispatch(NotificationKind::Publish, 43, "IOPCIDevice"),
        vec![n_pub]
    );

    assert_eq!(
        table.dispatch(NotificationKind::Terminated, 42, "IOPCIDevice"),
        vec![n_term]
    );
    assert!(table.remove(n_term));
    assert!(table
        .dispatch(NotificationKind::Terminated, 42, "IOPCIDevice")
        .is_empty());
}

#[test]
fn test_service_state_notification_event_source_coalesces() {
    let src = IoServiceStateNotificationEventSource::new(0b1111, true);
    assert!(!src.signal_state_change(0b1_0000));
    assert!(src.check_for_work().is_none());

    assert!(src.signal_state_change(0b0010));
    assert!(src.signal_state_change(0b1001));
    assert_eq!(src.coalesced_events(), 1);
    assert_eq!(src.check_for_work(), Some(0b1011));
    assert!(src.check_for_work().is_none());

    src.disable();
    assert!(!src.signal_state_change(0b0100));
    assert!(src.check_for_work().is_none());
    src.enable();
    assert_eq!(src.check_for_work(), Some(0b0100));
}

#[test]
fn test_os_async_reference64_and_notification_header_roundtrip() {
    let ref64 = OsAsyncReference64 {
        refs: [1, 2, 3, 4, 0xDEAD_BEEF_CAFE_BABE, 6, 7, 0x0102_0304_0506_0708],
    };
    let interest = IoServiceInterestContent64 {
        message_type: 0xE000_0280,
        message_arguments: vec![0x1111, 0x2222_3333_4444_5555],
    };
    let payload = interest.encode_le();
    let hdr = OsNotificationHeader64 {
        size: payload.len() as u32,
        notify_type: K_IO_SERVICE_MESSAGE_NOTIFICATION_TYPE,
        reference: ref64,
        content: payload,
    };
    let wire = hdr.encode_le().expect("encode header");
    assert_eq!(wire.len(), K_OS_NOTIFICATION_HEADER64_SIZE + 4 + 16);

    let decoded = OsNotificationHeader64::decode_le(&wire).expect("decode header");
    assert_eq!(decoded, hdr);
    let decoded_interest =
        IoServiceInterestContent64::decode_le(&decoded.content).expect("decode interest");
    assert_eq!(decoded_interest, interest);
}

#[test]
fn test_os_notification_codec_rejects_short_or_mismatched() {
    assert_eq!(
        OsAsyncReference64::decode_le(&[0u8; 63]).unwrap_err(),
        NotificationCodecError::BufferTooShort
    );
    assert_eq!(
        OsNotificationHeader64::decode_le(&[0u8; 20]).unwrap_err(),
        NotificationCodecError::BufferTooShort
    );
    let bad = OsNotificationHeader64 {
        size: 10,
        notify_type: K_IO_SERVICE_PUBLISH_NOTIFICATION_TYPE,
        reference: OsAsyncReference64::default(),
        content: vec![1, 2, 3],
    };
    assert_eq!(bad.encode_le().unwrap_err(), NotificationCodecError::LengthMismatch);
}

#[test]
fn test_platform_actions_sleep_quiesce_and_wake_reverse_priority() {
    let q = IoPlatformActionQueue::new();
    q.register(PlatformActionKind::Sleep, "pci", 200, 1);
    q.register(PlatformActionKind::Sleep, "timer", 50, 2);
    q.register(PlatformActionKind::Sleep, "gic", 100, 3);

    q.register(PlatformActionKind::Wake, "pci", 200, 1);
    q.register(PlatformActionKind::Wake, "timer", 50, 2);
    q.register(PlatformActionKind::Wake, "gic", 100, 3);

    q.register(PlatformActionKind::Quiesce, "cpu", 10, 1);
    q.register(PlatformActionKind::Quiesce, "clk", 30, 2);

    q.register(PlatformActionKind::Active, "cpu", 10, 1);
    q.register(PlatformActionKind::Active, "clk", 30, 2);

    let sleep_names: Vec<String> = q
        .order_for(PlatformActionKind::Sleep)
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(sleep_names, vec!["timer", "gic", "pci"]);

    let wake_names: Vec<String> = q
        .order_for(PlatformActionKind::Wake)
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(wake_names, vec!["pci", "gic", "timer"]);

    let quiesce_names: Vec<String> = q
        .order_for(PlatformActionKind::Quiesce)
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(quiesce_names, vec!["cpu", "clk"]);

    let active_names: Vec<String> = q
        .order_for(PlatformActionKind::Active)
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(active_names, vec!["clk", "cpu"]);
}
