#![forbid(unsafe_code)]

//! Wave 34 Track 6 (Phase 224): Darwin 25 `LaunchEvents` stream rule matcher tests.

use std::collections::BTreeMap;

use rxnu_launchd::launch_events_stream_spec::*;

#[test]
fn stream_names_parse_and_roundtrip() {
    for (s, expected) in [
        ("com.apple.iokit.matching", LaunchEventStream::IokitMatching),
        ("com.apple.notifyd.matching", LaunchEventStream::NotifydMatching),
        ("com.apple.distnoted.matching", LaunchEventStream::DistnotedMatching),
        ("com.apple.fsevents.matching", LaunchEventStream::FsEventsMatching),
        ("com.apple.time", LaunchEventStream::Time),
    ] {
        assert_eq!(LaunchEventStream::parse(s), Some(expected));
        assert_eq!(expected.as_str(), s);
    }
    assert_eq!(LaunchEventStream::parse("com.apple.unknown"), None);
}

#[test]
fn iokit_matching_rule_dispatches_usb_device_arrival() {
    let mut table = LaunchEventSubscriptionTable::new();
    table.register_rule(
        "com.apple.usbd",
        iokit_matching_rule(
            "my-usb-device",
            "com.apple.iokit.matching",
            Some("IOUSBDevice"),
            Some("USB-Serial"),
            Some("1452"),
            Some("33025"),
        ),
    );

    let mut incoming = BTreeMap::new();
    incoming.insert(KEY_IO_MATCH_LAUNCH_STREAM.into(), "com.apple.iokit.matching".into());
    incoming.insert(KEY_IO_PROVIDER_CLASS.into(), "IOUSBDevice".into());
    incoming.insert(KEY_IO_NAME_MATCH.into(), "USB-Serial".into());
    incoming.insert(KEY_ID_VENDOR.into(), "1452".into());
    incoming.insert(KEY_ID_PRODUCT.into(), "33025".into());

    assert_eq!(
        table.match_event(LaunchEventStream::IokitMatching, &incoming),
        vec![("com.apple.usbd".into(), "my-usb-device".into())]
    );

    // Mismatched product ID should not match
    incoming.insert(KEY_ID_PRODUCT.into(), "9999".into());
    assert!(table.match_event(LaunchEventStream::IokitMatching, &incoming).is_empty());
}

#[test]
fn notifyd_and_distnoted_rules_match_independently() {
    let mut table = LaunchEventSubscriptionTable::new();
    table.register_rule(
        "com.apple.powerd",
        notifyd_matching_rule("wake-event", "com.apple.system.powermanagement.wake"),
    );
    table.register_rule(
        "com.apple.uiagent",
        distnoted_matching_rule("theme-change", "AppleInterfaceThemeChangedNotification", Some("global")),
    );

    let mut n_props = BTreeMap::new();
    n_props.insert(KEY_NOTIFICATION.into(), "com.apple.system.powermanagement.wake".into());
    assert_eq!(
        table.match_event(LaunchEventStream::NotifydMatching, &n_props),
        vec![("com.apple.powerd".into(), "wake-event".into())]
    );
    assert!(table.match_event(LaunchEventStream::DistnotedMatching, &n_props).is_empty());

    let mut d_props = BTreeMap::new();
    d_props.insert(KEY_NAME.into(), "AppleInterfaceThemeChangedNotification".into());
    d_props.insert(KEY_OBJECT.into(), "global".into());
    assert_eq!(
        table.match_event(LaunchEventStream::DistnotedMatching, &d_props),
        vec![("com.apple.uiagent".into(), "theme-change".into())]
    );
}

#[test]
fn fsevents_matching_respects_directory_boundary_prefix() {
    let mut table = LaunchEventSubscriptionTable::new();
    table.register_rule("com.apple.fswatchd", fsevents_matching_rule("etc-watch", "/etc/rxnu"));

    let mut exact = BTreeMap::new();
    exact.insert(KEY_PATH.into(), "/etc/rxnu".into());
    assert_eq!(table.match_event(LaunchEventStream::FsEventsMatching, &exact).len(), 1);

    let mut child = BTreeMap::new();
    child.insert(KEY_PATH.into(), "/etc/rxnu/config.plist".into());
    assert_eq!(table.match_event(LaunchEventStream::FsEventsMatching, &child).len(), 1);

    let mut sibling = BTreeMap::new();
    sibling.insert(KEY_PATH.into(), "/etc/rxnu2/other".into());
    assert!(table.match_event(LaunchEventStream::FsEventsMatching, &sibling).is_empty());
}

#[test]
fn time_stream_and_remove_job_work_cleanly() {
    let mut table = LaunchEventSubscriptionTable::new();
    table.register_job_events(
        "com.apple.periodic",
        vec![
            time_event_rule("hourly", Some("3600"), None),
            time_event_rule("daily", Some("86400"), None),
        ],
    );
    assert_eq!(table.rule_count(), 2);

    let mut props = BTreeMap::new();
    props.insert(KEY_INTERVAL.into(), "3600".into());
    assert_eq!(
        table.match_event(LaunchEventStream::Time, &props),
        vec![("com.apple.periodic".into(), "hourly".into())]
    );

    assert_eq!(table.remove_job("com.apple.periodic"), 2);
    assert_eq!(table.rule_count(), 0);
    assert!(table.match_event(LaunchEventStream::Time, &props).is_empty());
}
