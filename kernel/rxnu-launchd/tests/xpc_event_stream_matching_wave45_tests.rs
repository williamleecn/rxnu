#![forbid(unsafe_code)]

use rxnu_launchd::xpc_event_stream_matching_spec::{
    distnoted_matching_rule, iokit_matching_rule, notifyd_matching_rule, LaunchEventStream,
    XpcEventStreamDispatcher, KEY_ID_PRODUCT, KEY_NOTIFICATION, KEY_OBJECT,
};

#[test]
fn test_iokit_matching_and_token_monotonicity() {
    let mut d = XpcEventStreamDispatcher::new();
    d.register_rule(
        "com.example.usbd",
        iokit_matching_rule(
            "usb-attach",
            "com.apple.iokit.matching",
            Some("IOUSBHostDevice"),
            None,
            Some("0x05ac"),
            Some("0x12a8"),
        ),
    );

    let miss = d.dispatch_iokit_event(
        "com.apple.iokit.matching",
        Some("IOUSBHostDevice"),
        Some("0x05ac"),
        Some("0x9999"),
    );
    assert_eq!(miss.token, 0);
    assert!(miss.matched_jobs.is_empty());

    let hit1 = d.dispatch_iokit_event(
        "com.apple.iokit.matching",
        Some("IOUSBHostDevice"),
        Some("0x05ac"),
        Some("0x12a8"),
    );
    let hit2 = d.dispatch_iokit_event(
        "com.apple.iokit.matching",
        Some("IOUSBHostDevice"),
        Some("0x05ac"),
        Some("0x12a8"),
    );
    assert!(hit1.token >= 1);
    assert!(hit2.token > hit1.token);
    assert_eq!(hit1.matched_jobs[0].2, false);
    assert_eq!(hit2.matched_jobs[0].2, true);
    assert_eq!(d.pending_count(), 1);
    assert_eq!(d.coalesced_total(), 1);
}

#[test]
fn test_notifyd_coalescing_while_unspawned() {
    let mut d = XpcEventStreamDispatcher::new();
    d.register_rule(
        "com.example.netwatch",
        notifyd_matching_rule("net-change", "com.apple.system.config.network_change"),
    );

    let r1 = d.dispatch_notifyd_event("com.apple.system.config.network_change");
    let r2 = d.dispatch_notifyd_event("com.apple.system.config.network_change");
    let r3 = d.dispatch_notifyd_event("com.apple.system.config.network_change");
    assert_eq!(r1.matched_jobs.len(), 1);
    assert_eq!(r2.matched_jobs[0].2, true);
    assert_eq!(r3.matched_jobs[0].2, true);
    assert_eq!(d.pending_jobs_to_spawn(), vec!["com.example.netwatch".to_string()]);

    d.mark_job_spawned("com.example.netwatch");
    assert!(d.pending_jobs_to_spawn().is_empty());

    let ev = d
        .xpc_copy_event("com.example.netwatch", LaunchEventStream::NotifydMatching, r1.token)
        .unwrap();
    assert_eq!(ev.token, r1.token);
    assert_eq!(ev.last_token, r3.token);
    assert_eq!(ev.coalesced_count, 2);
    assert_eq!(
        ev.payload.get(KEY_NOTIFICATION).map(String::as_str),
        Some("com.apple.system.config.network_change")
    );
    assert_eq!(d.consumed_count(), 1);
    assert_eq!(d.pending_count(), 0);
}

#[test]
fn test_distnoted_matching_with_object_filter() {
    let mut d = XpcEventStreamDispatcher::new();
    d.register_rule(
        "com.example.prefs",
        distnoted_matching_rule("theme-changed", "AppleInterfaceThemeChangedNotification", Some("global")),
    );

    let wrong_obj = d.dispatch_distnoted_event("AppleInterfaceThemeChangedNotification", Some("local"));
    assert!(wrong_obj.matched_jobs.is_empty());

    let hit = d.dispatch_distnoted_event("AppleInterfaceThemeChangedNotification", Some("global"));
    assert_eq!(hit.matched_jobs.len(), 1);
    let ev = d
        .xpc_copy_event("com.example.prefs", LaunchEventStream::DistnotedMatching, hit.token)
        .unwrap();
    assert_eq!(ev.payload.get(KEY_OBJECT).map(String::as_str), Some("global"));
}

#[test]
fn test_stream_handler_and_copy_event_ack_by_last_token() {
    let mut d = XpcEventStreamDispatcher::new();
    d.register_rule(
        "com.example.hid",
        iokit_matching_rule(
            "hid-ready",
            "com.apple.iokit.matching",
            Some("IOHIDDevice"),
            None,
            None,
            Some("0x0042"),
        ),
    );
    d.xpc_set_event_stream_handler("com.example.hid", LaunchEventStream::IokitMatching);
    assert!(d.has_stream_handler("com.example.hid", LaunchEventStream::IokitMatching));
    assert!(!d.has_stream_handler("com.example.hid", LaunchEventStream::NotifydMatching));

    let _t1 = d.dispatch_iokit_event("com.apple.iokit.matching", Some("IOHIDDevice"), None, Some("0x0042"));
    let t2 = d.dispatch_iokit_event("com.apple.iokit.matching", Some("IOHIDDevice"), None, Some("0x0042"));

    let ev = d
        .xpc_copy_event("com.example.hid", LaunchEventStream::IokitMatching, t2.token)
        .unwrap();
    assert_eq!(ev.payload.get(KEY_ID_PRODUCT).map(String::as_str), Some("0x0042"));
    assert!(d
        .xpc_copy_event("com.example.hid", LaunchEventStream::IokitMatching, t2.token)
        .is_none());
}

#[test]
fn test_remove_job_clears_subscriptions_and_pending() {
    let mut d = XpcEventStreamDispatcher::new();
    d.register_rule("com.example.tmp", notifyd_matching_rule("tick", "com.example.tick"));
    d.xpc_set_event_stream_handler("com.example.tmp", LaunchEventStream::NotifydMatching);
    let _ = d.dispatch_notifyd_event("com.example.tick");
    assert_eq!(d.pending_count(), 1);

    let removed = d.remove_job("com.example.tmp");
    assert_eq!(removed, 1);
    assert_eq!(d.rule_count(), 0);
    assert_eq!(d.pending_count(), 0);
    assert!(!d.has_stream_handler("com.example.tmp", LaunchEventStream::NotifydMatching));
}
