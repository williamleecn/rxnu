#![forbid(unsafe_code)]

//! Wave 3 Track 9 — Darwin 25 (`xnu-12377.121.6`) `IPPROTO_IP`, `IPPROTO_TCP`, and `IPPROTO_IPV6`
//! Socket Options Roundtrip, Default, Validation, and `ENOPROTOOPT` Contract Tests.

use rxnu_net::consts::*;
use rxnu_net::consts_route::*;
use rxnu_net::{is_supported_sockopt, NetStack};

fn get_i32(stack: &NetStack, sid: u32, level: i32, opt: i32) -> i32 {
    let raw = stack
        .get_socket_option_bytes_checked(sid, level, opt)
        .expect("get_socket_option_bytes_checked ok")
        .expect("expected supported option");
    assert!(raw.len() >= 4, "expected >= 4 bytes for ({level}, {opt}), got {}", raw.len());
    i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
}

fn set_i32(stack: &NetStack, sid: u32, level: i32, opt: i32, val: i32) {
    let ok = stack
        .set_socket_option_bytes(sid, level, opt, &val.to_le_bytes())
        .expect("set_socket_option_bytes ok");
    assert!(ok, "expected supported option ({level}, {opt})");
}

#[test]
fn wave3_ip_ipv4_options_defaults_roundtrip_and_bounds() {
    let stack = NetStack::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], [10, 0, 2, 15]);
    let sid = stack.socket(AF_INET, SOCK_DGRAM).unwrap();

    assert_eq!(get_i32(&stack, sid, IPPROTO_IP, IP_TTL), 64);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IP, IP_MULTICAST_TTL), 1);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IP, IP_MULTICAST_LOOP), 1);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IP, IP_TOS), 0);

    let cases = [
        (IP_TOS, 0xB8),
        (IP_TTL, 128),
        (IP_RECVOPTS, 1),
        (IP_RECVDSTADDR, 1),
        (IP_MULTICAST_IF, 0x0100_007F),
        (IP_MULTICAST_TTL, 16),
        (IP_MULTICAST_LOOP, 0),
        (IP_BOUND_IF, 3),
        (IP_PKTINFO, 1),
        (IP_RECVTOS, 1),
        (IP_DONTFRAG, 1),
    ];
    for (opt, val) in cases {
        assert!(is_supported_sockopt(IPPROTO_IP, opt));
        set_i32(&stack, sid, IPPROTO_IP, opt, val);
        assert_eq!(get_i32(&stack, sid, IPPROTO_IP, opt), val, "IP option {opt}");
    }

    // Bounds clamping on TTL / multicast TTL.
    set_i32(&stack, sid, IPPROTO_IP, IP_TTL, 0);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IP, IP_TTL), 1);
    set_i32(&stack, sid, IPPROTO_IP, IP_TTL, 999);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IP, IP_TTL), 255);
    set_i32(&stack, sid, IPPROTO_IP, IP_MULTICAST_TTL, 300);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IP, IP_MULTICAST_TTL), 255);
    set_i32(&stack, sid, IPPROTO_IP, IP_TOS, 0x1FF);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IP, IP_TOS), 0xFF);
}

#[test]
fn wave3_tcp_options_defaults_and_roundtrip() {
    let stack = NetStack::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02], [10, 0, 2, 16]);
    let sid = stack.socket(AF_INET, SOCK_STREAM).unwrap();

    assert_eq!(get_i32(&stack, sid, 6, TCP_MAXSEG), TCP_DEFAULT_MSS as i32);
    assert_eq!(get_i32(&stack, sid, 6, TCP_KEEPINTVL), 75);
    assert_eq!(get_i32(&stack, sid, 6, TCP_KEEPCNT), 8);
    assert_eq!(get_i32(&stack, sid, 6, TCP_CONNECTIONTIMEOUT), 75);

    let cases = [
        (TCP_NODELAY, 1),
        (TCP_NOPUSH, 1),
        (TCP_NOOPT, 1),
        (TCP_KEEPALIVE, 120),
        (TCP_CONNECTIONTIMEOUT, 30),
        (TCP_KEEPINTVL, 15),
        (TCP_KEEPCNT, 5),
        (TCP_SENDMOREACKS, 1),
        (TCP_ENABLE_ECN, 1),
        (TCP_FASTOPEN, 1),
        (TCP_NOTSENT_LOWAT, 16_384),
        (TCP_ADAPTIVE_READ_TIMEOUT, 4),
        (TCP_ADAPTIVE_WRITE_TIMEOUT, 6),
    ];
    for (opt, val) in cases {
        assert!(is_supported_sockopt(6, opt));
        set_i32(&stack, sid, 6, opt, val);
        assert_eq!(get_i32(&stack, sid, 6, opt), val, "TCP option {opt}");
    }
}

#[test]
fn wave3_ipv6_options_defaults_and_roundtrip() {
    let stack = NetStack::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x03], [10, 0, 2, 17]);
    let sid = stack.socket(AF_INET, SOCK_DGRAM).unwrap();

    assert_eq!(get_i32(&stack, sid, IPPROTO_IPV6, IPV6_UNICAST_HOPS), 64);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IPV6, IPV6_MULTICAST_HOPS), 1);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IPV6, IPV6_MULTICAST_LOOP), 1);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IPV6, IPV6_CHECKSUM), -1);

    let cases = [
        (IPV6_UNICAST_HOPS, 128),
        (IPV6_MULTICAST_IF, 2),
        (IPV6_MULTICAST_HOPS, 8),
        (IPV6_MULTICAST_LOOP, 0),
        (IPV6_V6ONLY, 1),
        (IPV6_BOUND_IF, 4),
        (IPV6_CHECKSUM, 16),
        (IPV6_TCLASS, 0xB8),
        (IPV6_RECVTCLASS, 1),
        (IPV6_RECVPKTINFO, 1),
        (IPV6_PKTINFO, 1),
        (IPV6_RECVHOPLIMIT, 1),
        (IPV6_HOPLIMIT, 1),
        (IPV6_DONTFRAG, 1),
        (IPV6_PREFER_TEMPADDR, 1),
    ];
    for (opt, val) in cases {
        assert!(is_supported_sockopt(IPPROTO_IPV6, opt));
        set_i32(&stack, sid, IPPROTO_IPV6, opt, val);
        assert_eq!(get_i32(&stack, sid, IPPROTO_IPV6, opt), val, "IPv6 option {opt}");
    }

    // Bounds clamping on IPv6 hop limits & traffic class.
    set_i32(&stack, sid, IPPROTO_IPV6, IPV6_UNICAST_HOPS, -1);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IPV6, IPV6_UNICAST_HOPS), -1);
    set_i32(&stack, sid, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 512);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IPV6, IPV6_UNICAST_HOPS), 255);
    set_i32(&stack, sid, IPPROTO_IPV6, IPV6_TCLASS, 0x1FF);
    assert_eq!(get_i32(&stack, sid, IPPROTO_IPV6, IPV6_TCLASS), 0xFF);
}

#[test]
fn wave3_unknown_options_return_enoprotoopt_contract() {
    let stack = NetStack::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x04], [10, 0, 2, 18]);
    let sid = stack.socket(AF_INET, SOCK_STREAM).unwrap();

    for (level, opt) in [
        (SOL_SOCKET_DARWIN, 0x7FFE),
        (IPPROTO_IP, 0x7FFE),
        (6, 0x7FFE),
        (IPPROTO_IPV6, 0x7FFE),
        (999, 1),
    ] {
        assert!(!is_supported_sockopt(level, opt));
        assert_eq!(
            stack.set_socket_option_bytes(sid, level, opt, &1u32.to_le_bytes()),
            Ok(false)
        );
        assert_eq!(stack.get_socket_option_bytes_checked(sid, level, opt), Ok(None));
    }
}
