//! Stage M123 (`v23.3.0`, Phase XXV) — External Host Integration Tests for Darwin `PF_SYSTEM`
//! (`AF_SYSTEM = 32`, `SYSPROTO_EVENT = 1`, `SYSPROTO_CONTROL = 2`) Stateful `kern_control`
//! Registry (`CTLIOCGINFO = 0xC064_4E03`, `CtlInfoWire` 100B, `SockaddrCtlWire` 32B),
//! `com.apple.net.utun_control` (`utun0..utun7`) Dual-Stack L3 Virtual Tunnel Sessions,
//! `UTUN_OPT_FLAGS` / `UTUN_OPT_IFNAME`, `KEV_DL_IF_ATTACHED` / `KEV_DL_IF_DETACHED` Ring,
//! Process-Exit Session Cleanup, and `sysctl [1, 204]` Telemetry Summary.

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kctl_utun::{
    CtlInfoWire, KctlUtunSubsystem, SockaddrCtlWire, AF_SYSTEM_DARWIN, AF_SYS_CONTROL_DARWIN,
    CTLIOCGCOUNT_CMD, CTLIOCGINFO_CMD, CTL_FLAG_PRIVILEGED, CTL_INFO_WIRE_LEN,
    KCTL_CUSTOM_ID_BASE, KCTL_ID_NECP_CONTROL, KCTL_ID_NETAGENT, KCTL_ID_NET_STATISTICS,
    KCTL_ID_UTUN_CONTROL, KCTL_NAME_NECP_CONTROL, KCTL_NAME_NETAGENT, KCTL_NAME_NET_STATISTICS,
    KCTL_NAME_UTUN_CONTROL, KERN_KCTL_UTUN_SUMMARY_OID, KEV_DL_IF_ATTACHED, KEV_DL_IF_DETACHED,
    KEV_DL_SUBCLASS, KEV_NETWORK_CLASS, KEV_VENDOR_APPLE_DARWIN, MAX_KCTL_NAME, MAX_UTUN_UNITS,
    SOCKADDR_CTL_WIRE_LEN, SYSPROTO_CONTROL_DARWIN, SYSPROTO_EVENT_DARWIN, UTUN_AF_INET6_HDR,
    UTUN_AF_INET_HDR, UTUN_FLAGS_NO_INPUT, UTUN_FLAGS_NO_OUTPUT, UTUN_OPT_EXT_IFDATA_STATS,
    UTUN_OPT_FLAGS, UTUN_OPT_IFNAME,
};

const NON_ROOT_EUID: u32 = 501;

fn build_utun_l3_frame(af_be: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&af_be.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn test_m123_01_kctl_utun_constants() {
    assert_eq!(AF_SYSTEM_DARWIN, 32);
    assert_eq!(AF_SYS_CONTROL_DARWIN, 2);
    assert_eq!(SYSPROTO_EVENT_DARWIN, 1);
    assert_eq!(SYSPROTO_CONTROL_DARWIN, 2);
    assert_eq!(KERN_KCTL_UTUN_SUMMARY_OID, 204);
    assert_eq!(CTLIOCGCOUNT_CMD, 0x4004_4E02);
    assert_eq!(CTLIOCGINFO_CMD, 0xC064_4E03);
    assert_eq!(CTL_INFO_WIRE_LEN, 100);
    assert_eq!(SOCKADDR_CTL_WIRE_LEN, 32);
    assert_eq!(CTL_FLAG_PRIVILEGED, 0x01);
    assert_eq!(
        (
            KCTL_ID_NET_STATISTICS,
            KCTL_ID_NECP_CONTROL,
            KCTL_ID_UTUN_CONTROL,
            KCTL_ID_NETAGENT,
            KCTL_CUSTOM_ID_BASE,
        ),
        (1, 2, 3, 4, 5)
    );
    assert_eq!(UTUN_OPT_FLAGS, 1);
    assert_eq!(UTUN_OPT_IFNAME, 2);
    assert_eq!(UTUN_OPT_EXT_IFDATA_STATS, 16);
    assert_eq!((UTUN_FLAGS_NO_OUTPUT, UTUN_FLAGS_NO_INPUT), (0x01, 0x02));
    assert_eq!((UTUN_AF_INET_HDR, UTUN_AF_INET6_HDR, MAX_UTUN_UNITS), (2, 30, 8));
    assert_eq!(
        (
            KEV_VENDOR_APPLE_DARWIN,
            KEV_NETWORK_CLASS,
            KEV_DL_SUBCLASS,
            KEV_DL_IF_ATTACHED,
            KEV_DL_IF_DETACHED,
        ),
        (1, 1, 2, 9, 11)
    );
}

#[test]
fn test_m123_02_ctl_info_100b_and_sockaddr_ctl_32b_wire_roundtrips() {
    assert_eq!((CtlInfoWire::SIZE, core::mem::size_of::<CtlInfoWire>()), (100, 100));
    assert_eq!((SockaddrCtlWire::SIZE, core::mem::size_of::<SockaddrCtlWire>()), (32, 32));

    let mut ctl = CtlInfoWire::from_name(KCTL_NAME_UTUN_CONTROL);
    ctl.ctl_id = KCTL_ID_UTUN_CONTROL;
    assert_eq!(ctl.name_str(), Some("com.apple.net.utun_control"));
    let ctl_bytes = ctl.encode();
    assert_eq!(ctl_bytes.len(), CTL_INFO_WIRE_LEN);
    assert_eq!(CtlInfoWire::decode(&ctl_bytes), Some(ctl));
    assert_eq!(CtlInfoWire::decode(&CtlInfoWire::zeroed().encode()), Some(CtlInfoWire::default()));
    assert_eq!(CtlInfoWire::decode(&ctl_bytes[..99]), None);
    assert_eq!(CtlInfoWire::decode(&[]), None);

    // Full 96-byte control buffer without a NUL terminator rejects `name_str()` cleanly.
    let unterminated = CtlInfoWire::from_name(&"k".repeat(MAX_KCTL_NAME));
    assert_eq!(unterminated.name_str(), None);

    let saddr = SockaddrCtlWire::new(KCTL_ID_UTUN_CONTROL, 2);
    assert_eq!(
        (saddr.sc_len, saddr.sc_family, saddr.ss_sysaddr, saddr.sc_id, saddr.sc_unit),
        (32, 32, 2, 3, 2)
    );
    assert_eq!(saddr.sc_reserved, [0u32; 5]);
    let saddr_bytes = saddr.encode();
    assert_eq!(saddr_bytes.len(), SOCKADDR_CTL_WIRE_LEN);
    assert_eq!(SockaddrCtlWire::decode(&saddr_bytes), Some(saddr));
    assert_eq!(SockaddrCtlWire::decode(&saddr_bytes[..31]), None);
    assert_eq!(SockaddrCtlWire::decode(&[]), None);
}

#[test]
fn test_m123_03_resolve_builtin_controls_and_register_custom_control_gates() {
    let sub = KctlUtunSubsystem::new();
    assert_eq!(sub.registered_controls_count(), 4);

    for (expected_id, name, expected_priv) in [
        (KCTL_ID_NET_STATISTICS, KCTL_NAME_NET_STATISTICS, false),
        (KCTL_ID_NECP_CONTROL, KCTL_NAME_NECP_CONTROL, false),
        (KCTL_ID_UTUN_CONTROL, KCTL_NAME_UTUN_CONTROL, true),
        (KCTL_ID_NETAGENT, KCTL_NAME_NETAGENT, true),
    ] {
        let resolved = sub.resolve_ctl_info_raw(CtlInfoWire::from_name(name)).unwrap();
        assert_eq!(resolved.ctl_id, expected_id);
        assert_eq!(resolved.name_str(), Some(name));
        assert_eq!(sub.lookup_control_by_id(expected_id), Some((String::from(name), expected_priv)));
    }
    assert_eq!(sub.ctliocginfo_calls_count(), 4);
    assert_eq!(sub.lookup_control_by_id(99), None);

    assert_eq!(
        sub.resolve_ctl_info_raw(CtlInfoWire::from_name("com.apple.net.missing")),
        Err(Errno::Enoent)
    );
    assert_eq!(sub.resolve_ctl_info_raw(CtlInfoWire::zeroed()), Err(Errno::Einval));
    assert_eq!(
        sub.resolve_ctl_info_raw(CtlInfoWire::from_name(&"x".repeat(MAX_KCTL_NAME))),
        Err(Errno::Einval)
    );

    assert_eq!(
        sub.register_custom_control_raw(NON_ROOT_EUID, "com.rxnu.custom.vpn", true),
        Err(Errno::Eperm)
    );
    for bad_name in ["", "com.rxnu.bad\nctl", &"z".repeat(MAX_KCTL_NAME)] {
        assert_eq!(sub.register_custom_control_raw(0, bad_name, false), Err(Errno::Einval));
    }
    assert_eq!(
        sub.register_custom_control_raw(0, KCTL_NAME_UTUN_CONTROL, true),
        Err(Errno::Eexist)
    );

    let custom_id = sub.register_custom_control_raw(0, "com.rxnu.custom.vpn", true).unwrap();
    assert_eq!(custom_id, KCTL_CUSTOM_ID_BASE);
    assert_eq!(sub.registered_controls_count(), 5);
    assert_eq!(
        sub.register_custom_control_raw(0, "com.rxnu.custom.vpn", false),
        Err(Errno::Eexist)
    );
    let custom_info = sub
        .resolve_ctl_info_raw(CtlInfoWire::from_name("com.rxnu.custom.vpn"))
        .unwrap();
    assert_eq!(custom_info.ctl_id, 5);
}

#[test]
fn test_m123_04_connect_utun_session_root_gate_auto_explicit_units_and_ebusy() {
    let sub = KctlUtunSubsystem::new();
    let pid = 12304u32;

    assert_eq!(sub.connect_utun_session_raw(NON_ROOT_EUID, pid, 1, 0), Err(Errno::Eperm));
    assert_eq!(
        sub.connect_utun_session_raw(0, pid, 1, (MAX_UTUN_UNITS as u32) + 1),
        Err(Errno::Einval)
    );

    // Auto-unit `0` allocates `sc_unit = 1` -> `"utun0"`.
    assert_eq!(
        sub.connect_utun_session_raw(0, pid, 100, 0),
        Ok((1, String::from("utun0")))
    );
    assert!(sub.has_utun_session(pid, 100));
    assert_eq!(sub.connect_utun_session_raw(0, pid, 100, 0), Err(Errno::Eisconn));

    // Explicit `sc_unit = 2` binds `"utun1"`; duplicate unit `2` yields `Errno::Ebusy`.
    assert_eq!(
        sub.connect_utun_session_raw(0, pid, 101, 2),
        Ok((2, String::from("utun1")))
    );
    assert_eq!(sub.connect_utun_session_raw(0, pid + 1, 202, 2), Err(Errno::Ebusy));

    // Next auto-unit `0` skips active `{1, 2}` and allocates `(3, "utun2")`.
    assert_eq!(
        sub.connect_utun_session_raw(0, pid, 102, 0),
        Ok((3, String::from("utun2")))
    );
    assert_eq!(sub.active_utuns_count(), 3);
    assert_eq!(sub.utun_connects_count(), 3);
}

#[test]
fn test_m123_05_utun_options_ifname_flags_and_ext_ifdata_stats() {
    let sub = KctlUtunSubsystem::new();
    let (pid, sock_a, sock_b, unbound) = (12305u32, 10u64, 20u64, 999u64);

    sub.connect_utun_session_raw(0, pid, sock_a, 0).unwrap();
    sub.connect_utun_session_raw(0, pid, sock_b, 4).unwrap();

    assert_eq!(sub.get_utun_ifname_raw(pid, sock_a), Ok(String::from("utun0")));
    assert_eq!(sub.get_utun_ifname_raw(pid, sock_b), Ok(String::from("utun3")));
    assert_eq!(sub.get_utun_ifname_raw(pid, unbound), Err(Errno::Einval));

    assert_eq!(sub.get_utun_flags_raw(pid, sock_a), Ok(0));
    assert_eq!(sub.set_utun_flags_raw(pid, sock_a, UTUN_FLAGS_NO_OUTPUT), Ok(()));
    assert_eq!(sub.get_utun_flags_raw(pid, sock_a), Ok(UTUN_FLAGS_NO_OUTPUT));
    assert_eq!(
        sub.set_utun_flags_raw(pid, sock_a, UTUN_FLAGS_NO_OUTPUT | UTUN_FLAGS_NO_INPUT),
        Ok(())
    );
    assert_eq!(
        sub.get_utun_flags_raw(pid, sock_a),
        Ok(UTUN_FLAGS_NO_OUTPUT | UTUN_FLAGS_NO_INPUT)
    );
    assert_eq!(sub.set_utun_flags_raw(pid, sock_a, 0x04), Err(Errno::Einval));
    assert_eq!(sub.set_utun_flags_raw(pid, unbound, 0), Err(Errno::Einval));

    assert_eq!(sub.set_utun_ext_ifdata_stats_raw(pid, sock_a, true), Ok(()));
    assert_eq!(sub.get_utun_ext_ifdata_stats_raw(pid, sock_a), Ok((true, 0, 0, 0, 0)));
    assert_eq!(sub.set_utun_ext_ifdata_stats_raw(pid, unbound, true), Err(Errno::Einval));
}

#[test]
fn test_m123_06_dual_stack_ipv4_ipv6_packet_roundtrip_and_af_validation() {
    let sub = KctlUtunSubsystem::new();
    let (pid, sock) = (12306u32, 60u64);
    sub.connect_utun_session_raw(0, pid, sock, 0).unwrap();

    let v4_payload = [0x45u8, 0x00, 0x00, 0x14, 0x12, 0x34, 0x40, 0x00, 64, 17, 0, 0, 10, 8, 0, 1, 10, 8, 0, 2];
    let v6_payload = [0x60u8; 40];
    let v4_frame = build_utun_l3_frame(UTUN_AF_INET_HDR, &v4_payload);
    let v6_frame = build_utun_l3_frame(UTUN_AF_INET6_HDR, &v6_payload);

    assert_eq!(sub.inject_utun_packet_raw(pid, sock, &v4_frame), Ok(24));
    assert_eq!(sub.inject_utun_packet_raw(pid, sock, &v6_frame), Ok(44));
    assert_eq!((sub.utun_tx_pkts_count(), sub.utun_bytes_count()), (2, 68));

    let mut rx_buf = [0u8; 128];
    let n4 = sub.dequeue_utun_packet_raw(pid, sock, &mut rx_buf).unwrap();
    assert_eq!(&rx_buf[..n4], v4_frame.as_slice());

    let n6 = sub.dequeue_utun_packet_raw(pid, sock, &mut rx_buf).unwrap();
    assert_eq!(&rx_buf[..n6], v6_frame.as_slice());
    assert_eq!(sub.utun_rx_pkts_count(), 2);
    assert_eq!(sub.dequeue_utun_packet_raw(pid, sock, &mut rx_buf), Err(Errno::Eagain));

    // Too-short frames (< 4B), invalid AF values, and unconnected keys fail cleanly.
    assert_eq!(sub.inject_utun_packet_raw(pid, sock, &[0, 0, 2]), Err(Errno::Einval));
    for bad_af in [0u32, 1, 17, 0x0200_0000] {
        let bad_frame = build_utun_l3_frame(bad_af, &[0xAA; 8]);
        assert_eq!(sub.inject_utun_packet_raw(pid, sock, &bad_frame), Err(Errno::Eafnosupport));
    }
    assert_eq!(sub.inject_utun_packet_raw(pid, 999, &v4_frame), Err(Errno::Enotconn));
    assert_eq!(sub.dequeue_utun_packet_raw(pid, 999, &mut rx_buf), Err(Errno::Enotconn));
}

#[test]
fn test_m123_07_utun_flags_no_input_drop_behavior() {
    let sub = KctlUtunSubsystem::new();
    let (pid, sock) = (12307u32, 70u64);
    sub.connect_utun_session_raw(0, pid, sock, 0).unwrap();
    sub.set_utun_flags_raw(pid, sock, UTUN_FLAGS_NO_INPUT).unwrap();

    let pkt = build_utun_l3_frame(UTUN_AF_INET_HDR, b"RXNU_UTUN_NO_INPUT");
    assert_eq!(sub.inject_utun_packet_raw(pid, sock, &pkt), Ok(pkt.len()));
    assert_eq!(sub.utun_tx_pkts_count(), 1);
    assert_eq!(sub.utun_bytes_count(), pkt.len() as u64);

    let mut rx = [0u8; 64];
    assert_eq!(sub.dequeue_utun_packet_raw(pid, sock, &mut rx), Err(Errno::Eagain));
    assert_eq!(sub.utun_rx_pkts_count(), 0);

    // Clearing `UTUN_FLAGS_NO_INPUT` re-enables ingress loopback queueing.
    sub.set_utun_flags_raw(pid, sock, 0).unwrap();
    assert_eq!(sub.inject_utun_packet_raw(pid, sock, &pkt), Ok(pkt.len()));
    assert_eq!(sub.dequeue_utun_packet_raw(pid, sock, &mut rx), Ok(pkt.len()));
    assert_eq!(&rx[..pkt.len()], pkt.as_slice());
}

#[test]
fn test_m123_08_disconnect_session_by_key_and_kev_dl_if_lifecycle_events() {
    let sub = KctlUtunSubsystem::new();
    let pid = 12308u32;

    assert_eq!(sub.connect_utun_session_raw(0, pid, 1, 1), Ok((1, String::from("utun0"))));
    assert_eq!(sub.connect_utun_session_raw(0, pid, 2, 5), Ok((5, String::from("utun4"))));
    assert_eq!(sub.latest_kev_events_count(), 2);

    assert!(sub.disconnect_session_by_key(pid, 1));
    assert!(!sub.disconnect_session_by_key(pid, 1));
    assert!(!sub.has_utun_session(pid, 1));
    assert_eq!(sub.active_utuns_count(), 1);
    assert_eq!(sub.utun_disconnects_count(), 1);
    assert_eq!(sub.latest_kev_events_count(), 3);

    let evs = sub.recent_kev_events();
    assert_eq!(evs.len(), 3);
    assert_eq!((evs[0].event_code, evs[0].sc_unit, evs[0].if_unit), (KEV_DL_IF_ATTACHED, 1, 0));
    assert_eq!((evs[1].event_code, evs[1].sc_unit, evs[1].if_unit), (KEV_DL_IF_ATTACHED, 5, 4));
    assert_eq!((evs[2].event_code, evs[2].sc_unit, evs[2].if_unit), (KEV_DL_IF_DETACHED, 1, 0));
    assert_eq!(
        (evs[2].vendor_code, evs[2].kev_class, evs[2].kev_subclass),
        (KEV_VENDOR_APPLE_DARWIN, KEV_NETWORK_CLASS, KEV_DL_SUBCLASS)
    );

    // Detached `sc_unit = 1` (`utun0`) can immediately be re-acquired.
    assert_eq!(sub.connect_utun_session_raw(0, pid, 3, 1), Ok((1, String::from("utun0"))));
}

#[test]
fn test_m123_09_on_process_exit_teardown_and_format_summary() {
    let sub = KctlUtunSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "controls=4 active_utuns=0 ctliocginfo_calls=0 utun_connects=0 tx_pkts=0 rx_pkts=0 bytes=0 kev_events=0"
    );

    let (pid_exit, pid_keep) = (12390u32, 12391u32);
    sub.register_custom_control_raw(0, "com.rxnu.m123.probe", true).unwrap();
    let info = sub
        .resolve_ctl_info_raw(CtlInfoWire::from_name(KCTL_NAME_UTUN_CONTROL))
        .unwrap();
    assert_eq!(info.ctl_id, KCTL_ID_UTUN_CONTROL);

    sub.connect_utun_session_raw(0, pid_exit, 11, 0).unwrap();
    sub.connect_utun_session_raw(0, pid_exit, 12, 0).unwrap();
    sub.connect_utun_session_raw(0, pid_keep, 21, 0).unwrap();

    let pkt = build_utun_l3_frame(UTUN_AF_INET6_HDR, &[0x60; 16]);
    assert_eq!(sub.inject_utun_packet_raw(pid_keep, 21, &pkt), Ok(20));
    let mut rx = [0u8; 32];
    assert_eq!(sub.dequeue_utun_packet_raw(pid_keep, 21, &mut rx), Ok(20));

    sub.on_process_exit(pid_exit);

    assert!(!sub.has_utun_session(pid_exit, 11));
    assert!(!sub.has_utun_session(pid_exit, 12));
    assert!(sub.has_utun_session(pid_keep, 21));
    assert_eq!(sub.active_utuns_count(), 1);
    assert_eq!(sub.utun_disconnects_count(), 2);
    assert_eq!(sub.latest_kev_events_count(), 5);

    let expected =
        "controls=5 active_utuns=1 ctliocginfo_calls=1 utun_connects=3 tx_pkts=1 rx_pkts=1 bytes=20 kev_events=5";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
