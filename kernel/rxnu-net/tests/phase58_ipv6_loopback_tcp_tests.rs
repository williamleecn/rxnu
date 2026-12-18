#![forbid(unsafe_code)]

//! Phase LVIII (`M286b`) Integration Tests — Dual-Stack IPv6 `[::1]` Loopback (`AF_INET6 = 30`)
//! TCP/HTTP `200 OK` Engine:
//! - Full `AF_INET6` (`30`) `[::1]:18086` `socket -> bind_v6 -> listen -> connect_v6 -> accept_with_wire_addr`
//!   + SMP early server response + `close()` before client `GET /` write (`CloseWait` sink write)
//!   + `recvfrom_v6` HTTP `200 OK` + `0`-byte EOF.
//! - Simultaneous `AF_INET` `127.0.0.1:18086` + `AF_INET6` `[::1]:18086` bind & listener family isolation,
//!   plus duplicate `AF_INET6` `AddrInUse` without mutating `local_v6`.
//! - BSD RFC 3493 `::` -> `::1` connect normalization, pre-bound `[::]` `local_v6` resolution to `[::1]:eph`,
//!   link-local `fe80::` scope preservation, and `IPV6_V6ONLY` dual-stack wildcard behavior.
//! - Non-local IPv6 `NetError::AddrNotAvail` (`bind_v6`) and `NetError::Unreachable` (`connect_v6` / `sendto_v6`).

extern crate alloc;
use rxnu_net::*;

const TEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x58, 0x28, 0x6B];

fn make_stack() -> NetStack {
    NetStack::new(TEST_MAC, [10, 0, 2, 15])
}

#[test]
fn test_phase58_ipv6_loopback_18086_early_server_close_http_200_ok_and_eof() {
    let stack = make_stack();
    let listen_sa6 = SockAddrIn6::loopback(18086);

    let srv = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    stack.bind_v6(srv, listen_sa6).unwrap();
    assert_eq!(stack.getsockname_v6(srv).unwrap(), listen_sa6);
    stack.listen(srv).unwrap();

    let cli = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    stack.connect_v6(cli, listen_sa6).unwrap();

    let cli_local = stack.getsockname_v6(cli).unwrap();
    assert_eq!(cli_local.addr, SockAddrIn6::LOOPBACK_ADDR);
    assert!(cli_local.port >= EPHEMERAL_PORT_MIN);
    assert_ne!(cli_local.port, 18086);
    assert_eq!(stack.getpeername_v6(cli).unwrap(), listen_sa6);

    let (srv_acc, peer_wire) = stack.accept_with_wire_addr(srv).unwrap();
    assert_eq!(peer_wire.len(), SockAddrIn6::SIZE);
    let decoded_peer = SockAddrIn6::decode_darwin(&peer_wire).unwrap();
    assert_eq!(decoded_peer, cli_local);
    assert_eq!(stack.getsockname_v6(srv_acc).unwrap(), listen_sa6);
    assert_eq!(stack.getpeername_v6(srv_acc).unwrap(), cli_local);

    // One-shot responder (`nc -6 -l ::1 18086 < resp.http`) writes HTTP 200 OK and closes
    // BEFORE `curl` writes `GET /`!
    let http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\nRXNU Tahoe [::1]\n";
    assert_eq!(
        stack.sendto_v6(srv_acc, http_resp, None).unwrap(),
        http_resp.len()
    );
    stack.shutdown_or_close(srv_acc, true).unwrap();

    assert_eq!(
        stack.inspect_socket(cli).unwrap().tcp_state,
        TcpState::CloseWait
    );
    assert_eq!(stack.readable_bytes(cli), http_resp.len());
    // First client write while unread response data waits in `rx_stream` MUST NOT be flagged broken pipe!
    assert!(!stack.is_loopback_stream_peer_closed(cli));

    let http_req = b"GET / HTTP/1.1\r\nHost: [::1]:18086\r\nUser-Agent: curl/8.7.1\r\n\r\n";
    assert_eq!(
        stack.sendto_v6(cli, http_req, None).unwrap(),
        http_req.len()
    );

    // Subsequent writes after `closewait_sink_written` MUST report broken pipe (`EPIPE`)!
    assert!(stack.is_loopback_stream_peer_closed(cli));
    assert_eq!(
        stack.sendto_v6(cli, b"SECOND_WRITE", None),
        Err(NetError::BrokenPipe)
    );

    // Client still reads the full buffered `200 OK` response followed by a clean `0`-byte EOF!
    let mut rx_buf = [0u8; 256];
    let (n, from6) = stack.recvfrom_v6(cli, &mut rx_buf).unwrap();
    assert_eq!(&rx_buf[..n], http_resp);
    assert_eq!(from6.unwrap().0, listen_sa6);

    let (eof_n, _) = stack.recvfrom_v6(cli, &mut rx_buf).unwrap();
    assert_eq!(eof_n, 0);

    // Writing after `rx_stream` is drained also reports broken pipe (`EPIPE`).
    assert!(stack.is_loopback_stream_peer_closed(cli));
    assert_eq!(
        stack.sendto_v6(cli, b"AFTER_EOF", None),
        Err(NetError::BrokenPipe)
    );
    stack.shutdown_or_close(cli, true).unwrap();
    stack.shutdown_or_close(srv, true).unwrap();
}

#[test]
fn test_phase58_simultaneous_af_inet_and_af_inet6_listener_isolation_on_same_port() {
    let stack = make_stack();
    let sa4 = SockAddrIn {
        ip: [127, 0, 0, 1],
        port: 18086,
    };
    let sa6 = SockAddrIn6::loopback(18086);

    let srv4 = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.bind(srv4, sa4).unwrap();
    stack.listen(srv4).unwrap();

    let srv6 = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    stack.bind_v6(srv6, sa6).unwrap();
    stack.listen(srv6).unwrap();

    // Second AF_INET6 bind to `[::1]:18086` without SO_REUSEADDR/SO_REUSEPORT fails with AddrInUse
    // WITHOUT mutating `dup6.local_v6`!
    let dup6 = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    assert_eq!(stack.bind_v6(dup6, sa6), Err(NetError::AddrInUse));
    let dup6_name = stack.getsockname_v6(dup6).unwrap();
    assert_eq!(dup6_name.addr, SockAddrIn6::UNSPEC_ADDR);
    assert_eq!(dup6_name.port, 0);
    stack.shutdown_or_close(dup6, true).unwrap();

    // AF_INET6 client connects ONLY to AF_INET6 listener (`srv4` accept queue stays empty).
    let cli6 = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    stack.connect_v6(cli6, sa6).unwrap();
    assert_eq!(stack.accept(srv4), Err(NetError::WouldBlock));
    let (acc6, _) = stack.accept_with_wire_addr(srv6).unwrap();

    // AF_INET client connects ONLY to AF_INET listener (`srv6` accept queue stays empty).
    let cli4 = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.connect(cli4, sa4).unwrap();
    assert_eq!(stack.accept(srv6), Err(NetError::WouldBlock));
    let (acc4, _) = stack.accept(srv4).unwrap();

    // Concurrent data transfer over port 18086 in both families has zero cross-talk.
    stack.sendto_v6(acc6, b"V6_200_OK", None).unwrap();
    stack.sendto(acc4, b"V4_200_OK", None).unwrap();

    let mut b6 = [0u8; 32];
    let (n6, _) = stack.recvfrom_v6(cli6, &mut b6).unwrap();
    assert_eq!(&b6[..n6], b"V6_200_OK");

    let mut b4 = [0u8; 32];
    let (n4, _) = stack.recvfrom(cli4, &mut b4).unwrap();
    assert_eq!(&b4[..n4], b"V4_200_OK");

    // Cross-family refusal when only one family is listening on a port:
    let only_v4 = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack
        .bind(
            only_v4,
            SockAddrIn {
                ip: [127, 0, 0, 1],
                port: 18087,
            },
        )
        .unwrap();
    stack.listen(only_v4).unwrap();
    let probe_v6 = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    assert_eq!(
        stack.connect_v6(probe_v6, SockAddrIn6::loopback(18087)),
        Err(NetError::ConnRefused)
    );
    assert_eq!(stack.getpeername_v6(probe_v6), Err(NetError::NotConnected));

    let only_v6 = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    stack.bind_v6(only_v6, SockAddrIn6::loopback(18088)).unwrap();
    stack.listen(only_v6).unwrap();
    let probe_v4 = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    assert_eq!(
        stack.connect(
            probe_v4,
            SockAddrIn {
                ip: [127, 0, 0, 1],
                port: 18088,
            }
        ),
        Err(NetError::ConnRefused)
    );
}

#[test]
fn test_phase58_rfc3493_unspec_connect_link_local_scope_and_v6only_wildcard() {
    let stack = make_stack();

    // 1. Pre-bound `[::]:0` client connecting to `[::]:18089` normalizes both to `[::1]`.
    let srv = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    let wildcard_listen = SockAddrIn6 {
        port: 18089,
        flowinfo: 0,
        addr: SockAddrIn6::UNSPEC_ADDR,
        scope_id: 0,
    };
    stack.bind_v6(srv, wildcard_listen).unwrap();
    stack.listen(srv).unwrap();

    let cli = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    stack
        .bind_v6(
            cli,
            SockAddrIn6 {
                port: 0,
                flowinfo: 0,
                addr: SockAddrIn6::UNSPEC_ADDR,
                scope_id: 0,
            },
        )
        .unwrap();
    let pre_port = stack.getsockname_v6(cli).unwrap().port;
    assert!(pre_port >= EPHEMERAL_PORT_MIN);

    stack.connect_v6(cli, wildcard_listen).unwrap();
    let post_local = stack.getsockname_v6(cli).unwrap();
    assert_eq!(post_local.addr, SockAddrIn6::LOOPBACK_ADDR);
    assert_eq!(post_local.port, pre_port);
    assert_eq!(stack.getpeername_v6(cli).unwrap(), SockAddrIn6::loopback(18089));

    // Dual-stack `[::]:18089` (`!ipv6_v6only`) also accepts IPv4 client when no AF_INET listener exists.
    let cli4_ds = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack
        .connect(
            cli4_ds,
            SockAddrIn {
                ip: [127, 0, 0, 1],
                port: 18089,
            },
        )
        .unwrap();

    // Setting `IPV6_V6ONLY = 1` (`level = 41, optname = 27`) rejects IPv4 clients.
    let srv_v6only = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    stack.set_socket_option(srv_v6only, 41, 27, 1).unwrap();
    stack
        .bind_v6(
            srv_v6only,
            SockAddrIn6 {
                port: 18090,
                flowinfo: 0,
                addr: SockAddrIn6::UNSPEC_ADDR,
                scope_id: 0,
            },
        )
        .unwrap();
    stack.listen(srv_v6only).unwrap();
    let cli4_rej = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    assert_eq!(
        stack.connect(
            cli4_rej,
            SockAddrIn {
                ip: [127, 0, 0, 1],
                port: 18090,
            }
        ),
        Err(NetError::ConnRefused)
    );

    // 2. Link-local `fe80::1%lo0` listener preserves `ls.local_v6` address and `scope_id = 1` on accepted socket.
    let ll_sa6 = SockAddrIn6 {
        port: 18091,
        flowinfo: 0,
        addr: SockAddrIn6::link_local_lo0(false),
        scope_id: 1,
    };
    let srv_ll = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    stack.bind_v6(srv_ll, ll_sa6).unwrap();
    stack.listen(srv_ll).unwrap();

    let cli_ll = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    stack.connect_v6(cli_ll, ll_sa6).unwrap();
    let (acc_ll, _) = stack.accept_with_wire_addr(srv_ll).unwrap();
    assert_eq!(stack.getsockname_v6(acc_ll).unwrap(), ll_sa6);
}

#[test]
fn test_phase58_non_local_ipv6_addr_not_avail_and_unreachable() {
    let stack = make_stack();
    let doc_v6 = SockAddrIn6 {
        port: 18086,
        flowinfo: 0,
        addr: [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        scope_id: 0,
    };
    let bad_lo_v6 = SockAddrIn6 {
        port: 18086,
        flowinfo: 0,
        addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        scope_id: 0,
    };
    let unscoped_foreign_ll = SockAddrIn6 {
        port: 18086,
        flowinfo: 0,
        addr: [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xDE, 0xAD, 0xBE, 0xEF],
        scope_id: 0,
    };

    let s = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    for non_local in [doc_v6, bad_lo_v6, unscoped_foreign_ll] {
        assert_eq!(stack.bind_v6(s, non_local), Err(NetError::AddrNotAvail));
        assert_eq!(
            stack.getsockname_v6(s).unwrap().addr,
            SockAddrIn6::UNSPEC_ADDR
        );
        assert_eq!(stack.connect_v6(s, non_local), Err(NetError::Unreachable));
        assert_eq!(stack.getpeername_v6(s), Err(NetError::NotConnected));
    }

    // Valid local `en0` EUI-64 link-local bind succeeds.
    let en0_sa6 = SockAddrIn6 {
        port: 18092,
        flowinfo: 0,
        addr: SockAddrIn6::link_local_eui64(TEST_MAC, 2, false),
        scope_id: 2,
    };
    stack.bind_v6(s, en0_sa6).unwrap();
    assert_eq!(stack.getsockname_v6(s).unwrap(), en0_sa6);

    // Non-local UDPv6 `sendto_v6` destination also returns `NetError::Unreachable`.
    let u = stack.socket(AF_INET6, SOCK_DGRAM).unwrap();
    assert_eq!(
        stack.sendto_v6(u, b"ping", Some(doc_v6)),
        Err(NetError::Unreachable)
    );
}
