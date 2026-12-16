#![forbid(unsafe_code)]

//! Wave 15 (`Phase LI`, `M253`, `v50.0.0` Golden Jubilee GA) Integration Tests:
//! - Server `shutdown_how(SHUT_WR)` -> Client drains HTTP payload & closes from `CloseWait` ->
//!   sends `TCP_FIN` back -> Server transitions `FinWait1/FinWait2 -> TimeWait/Closed` with
//!   `eof == true` (`recv_from -> 0`, `poll_readiness.0 >= 1`, `readable_bytes == 0`, `SO_NREAD == 0`).
//! - Client `shutdown_how(SHUT_WR)` first -> Server writes HTTP 200 & closes from `CloseWait` ->
//!   Client receives full HTTP 200 + `eof == true`.
//! - `shutdown_how(SHUT_RD)` keeps write direction open (`send_to` succeeds!) and `shutdown_how(99)`
//!   returns `Err(NetError::InvalidArgument)`.
//! - `SO_REUSEPORT` / `SO_REUSEADDR` rapid re-bind on `127.0.0.1:18080` + ephemeral port collision avoidance.
//! - External Ethernet `CloseWait -> LastAck -> Closed` `TCP_FIN` + `TCP_ACK` wire handshake & UDP/Listen `readable_bytes`.

extern crate alloc;
use rxnu_net::*;

fn make_stack() -> NetStack {
    NetStack::new([0x52, 0x54, 0x00, 0x50, 0x00, 0x15], [10, 0, 2, 15])
}

#[test]
fn test_server_shut_wr_then_client_close_wait_sends_fin_and_exact_so_nread() {
    let stack = make_stack();
    let srv_addr = SockAddrIn {
        ip: [127, 0, 0, 1],
        port: 18080,
    };
    let srv = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.bind(srv, srv_addr).unwrap();
    stack.listen(srv).unwrap();

    let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.connect(cli, srv_addr).unwrap();
    assert_eq!(stack.readable_bytes(srv), 1);
    let (srv_acc, _) = stack.accept(srv).unwrap();
    assert_eq!(stack.readable_bytes(srv), 0);

    // Client sends HTTP GET; server reads it, writes HTTP response, and calls `shutdown(SHUT_WR)` (`nc -l < resp.http`)
    let req = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1:18080\r\n\r\n";
    assert_eq!(stack.send_to(cli, req, None).unwrap(), req.len());

    let mut req_buf = [0u8; 128];
    let (rn, _) = stack.recv_from(srv_acc, &mut req_buf).unwrap();
    assert_eq!(&req_buf[..rn], req);

    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\nGolden Jubilee\n";
    assert_eq!(stack.send_to(srv_acc, resp, None).unwrap(), resp.len());

    // Server half-closes write direction (`SHUT_WR = 1`), sending `TCP_FIN` -> client enters `CloseWait`
    stack.shutdown_how(srv_acc, SHUT_WR).unwrap();
    assert_eq!(
        stack.send_to(srv_acc, b"extra", None),
        Err(NetError::BrokenPipe)
    );
    assert_eq!(
        stack.inspect_socket(srv_acc).unwrap().tcp_state,
        TcpState::FinWait1
    );
    assert_eq!(
        stack.inspect_socket(cli).unwrap().tcp_state,
        TcpState::CloseWait
    );
    assert_eq!(stack.socket_eof_and_error(srv_acc), (false, 0));

    // Before client drains payload, `readable_bytes` and `SO_NREAD` report exact unread byte count!
    assert_eq!(stack.readable_bytes(cli), resp.len());
    let nread_before = stack
        .get_socket_option_bytes(cli, SOL_SOCKET_DARWIN, SO_NREAD)
        .unwrap();
    assert_eq!(
        i32::from_le_bytes(nread_before.try_into().unwrap()),
        resp.len() as i32
    );

    // Client drains HTTP payload, observes `0` EOF (`readable_bytes == 0`, `SO_NREAD == 0`, `poll_readiness.0 >= 1`)
    let mut rx = [0u8; 128];
    let (cn, _) = stack.recv_from(cli, &mut rx).unwrap();
    assert_eq!(&rx[..cn], resp);
    assert_eq!(stack.readable_bytes(cli), 0);
    let nread_cli_eof = stack
        .get_socket_option_bytes(cli, SOL_SOCKET_DARWIN, SO_NREAD)
        .unwrap();
    assert_eq!(i32::from_le_bytes(nread_cli_eof.try_into().unwrap()), 0);
    assert!(stack.poll_readiness(cli).0 >= 1);
    assert_eq!(stack.recv_from(cli, &mut rx).unwrap().0, 0);

    // Client closes from `CloseWait` -> sends `TCP_FIN` back -> server transitions `FinWait1/FinWait2 -> TimeWait/Closed`!
    stack.shutdown_or_close(cli, true).unwrap();

    assert_eq!(
        stack.inspect_socket(srv_acc).unwrap().tcp_state,
        TcpState::Closed
    );
    assert_eq!(stack.socket_eof_and_error(srv_acc), (true, 0));
    assert_eq!(stack.recv_from(srv_acc, &mut rx).unwrap().0, 0);
    assert!(stack.poll_readiness(srv_acc).0 >= 1);
    assert_eq!(stack.readable_bytes(srv_acc), 0);
    let nread_srv_eof = stack
        .get_socket_option_bytes(srv_acc, SOL_SOCKET_DARWIN, SO_NREAD)
        .unwrap();
    assert_eq!(i32::from_le_bytes(nread_srv_eof.try_into().unwrap()), 0);
}

#[test]
fn test_client_shut_wr_first_then_server_writes_http200_from_close_wait() {
    let stack = make_stack();
    let srv_addr = SockAddrIn {
        ip: [127, 0, 0, 1],
        port: 18081,
    };
    let srv = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.bind(srv, srv_addr).unwrap();
    stack.listen(srv).unwrap();

    let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.connect(cli, srv_addr).unwrap();
    let (srv_acc, _) = stack.accept(srv).unwrap();

    // Client sends request and immediately half-closes write side (`SHUT_WR`)
    let req = b"GET /v50 HTTP/1.0\r\n\r\n";
    stack.send_to(cli, req, None).unwrap();
    stack.shutdown_how(cli, SHUT_WR).unwrap();
    assert_eq!(
        stack.inspect_socket(srv_acc).unwrap().tcp_state,
        TcpState::CloseWait
    );

    // Server reads request + EOF, then writes full HTTP 200 response from `CloseWait` and closes!
    let mut buf = [0u8; 128];
    let (rn, _) = stack.recv_from(srv_acc, &mut buf).unwrap();
    assert_eq!(&buf[..rn], req);
    assert_eq!(stack.recv_from(srv_acc, &mut buf).unwrap().0, 0);

    let http_200 = b"HTTP/1.0 200 OK\r\nContent-Length: 7\r\n\r\nv50.0.0";
    assert_eq!(
        stack.send_to(srv_acc, http_200, None).unwrap(),
        http_200.len()
    );
    stack.shutdown_how(srv_acc, SHUT_WR).unwrap();
    assert_eq!(
        stack.inspect_socket(srv_acc).unwrap().tcp_state,
        TcpState::Closed
    );
    stack.shutdown_or_close(srv_acc, true).unwrap();

    // Client receives full HTTP 200 payload followed by clean EOF (`eof == true`, `SO_NREAD == 0`)!
    assert_eq!(stack.readable_bytes(cli), http_200.len());
    assert_eq!(stack.socket_eof_and_error(cli), (true, 0));
    let (cn, _) = stack.recv_from(cli, &mut buf).unwrap();
    assert_eq!(&buf[..cn], http_200);
    assert_eq!(stack.readable_bytes(cli), 0);
    assert_eq!(stack.recv_from(cli, &mut buf).unwrap().0, 0);
    assert_eq!(
        stack.inspect_socket(cli).unwrap().tcp_state,
        TcpState::Closed
    );
}

#[test]
fn test_shut_rd_preserves_write_direction_and_invalid_how_returns_einval() {
    let stack = make_stack();
    let (a, b) = stack.socketpair(SOCK_STREAM).unwrap();

    assert_eq!(stack.shutdown_how(a, 99), Err(NetError::InvalidArgument));
    assert_eq!(stack.shutdown_how(a, -1), Err(NetError::InvalidArgument));

    stack.shutdown_how(a, SHUT_RD).unwrap();
    let (r_a, w_a) = stack.poll_readiness(a);
    assert!(r_a >= 1 && w_a);
    assert_eq!(stack.readable_bytes(a), 0);
    let mut buf = [0u8; 64];
    assert_eq!(stack.recv_from(a, &mut buf).unwrap().0, 0);
    assert_eq!(stack.socket_eof_and_error(b), (false, 0));

    let msg = b"still-writable-after-SHUT_RD";
    assert_eq!(stack.send_to(a, msg, None).unwrap(), msg.len());
    assert_eq!(stack.readable_bytes(b), msg.len());
    let (nb, _) = stack.recv_from(b, &mut buf).unwrap();
    assert_eq!(&buf[..nb], msg);
}

#[test]
fn test_so_reuseaddr_so_reuseport_rapid_rebind_and_ephemeral_collision_avoidance() {
    let stack = make_stack();
    let bind_addr = SockAddrIn {
        ip: [127, 0, 0, 1],
        port: 18080,
    };

    let srv1 = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.bind(srv1, bind_addr).unwrap();
    stack.listen(srv1).unwrap();

    let dup_no_reuse = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    assert_eq!(stack.bind(dup_no_reuse, bind_addr), Err(NetError::AddrInUse));
    stack.shutdown_or_close(dup_no_reuse, true).unwrap();

    let cli1 = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.connect(cli1, bind_addr).unwrap();
    let (acc1, cli1_sa) = stack.accept(srv1).unwrap();
    assert_ne!(cli1_sa.port, 18080);

    stack.shutdown_or_close(srv1, true).unwrap();
    stack.shutdown_how(acc1, SHUT_WR).unwrap();

    let srv2_plain = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    assert_eq!(stack.bind(srv2_plain, bind_addr), Err(NetError::AddrInUse));
    stack.shutdown_or_close(srv2_plain, true).unwrap();

    let srv2 = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack
        .set_socket_option(srv2, SOL_SOCKET_DARWIN, SO_REUSEADDR, 1)
        .unwrap();
    stack
        .set_socket_option(srv2, SOL_SOCKET_DARWIN, SO_REUSEPORT, 1)
        .unwrap();
    stack.bind(srv2, bind_addr).unwrap();
    stack.listen(srv2).unwrap();

    let srv3 = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack
        .set_socket_option(srv3, SOL_SOCKET_DARWIN, SO_REUSEPORT, 1)
        .unwrap();
    stack.bind(srv3, bind_addr).unwrap();
    stack.listen(srv3).unwrap();

    let probe = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack
        .bind(
            probe,
            SockAddrIn {
                ip: [127, 0, 0, 1],
                port: 0,
            },
        )
        .unwrap();
    let probe_port = stack.getsockname(probe).unwrap().port;
    stack.shutdown_or_close(probe, true).unwrap();

    let next_expected_eph = if probe_port == EPHEMERAL_PORT_MAX {
        EPHEMERAL_PORT_MIN
    } else {
        probe_port + 1
    };
    let blocker = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack
        .bind(
            blocker,
            SockAddrIn {
                ip: [127, 0, 0, 1],
                port: next_expected_eph,
            },
        )
        .unwrap();
    stack.listen(blocker).unwrap();

    let cli2 = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.connect(cli2, bind_addr).unwrap();
    let cli2_port = stack.getsockname(cli2).unwrap().port;
    assert_ne!(cli2_port, next_expected_eph);
    assert_ne!(cli2_port, 18080);
    assert!(cli2_port >= EPHEMERAL_PORT_MIN);
}

#[test]
fn test_external_wire_close_wait_to_last_ack_to_closed_and_udp_readable_bytes() {
    let mac = [0x52, 0x54, 0x00, 0x50, 0x00, 0x15];
    let gw_mac = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    let stack = NetStack::new(mac, [10, 0, 2, 15]);
    stack.insert_arp_entry([10, 0, 2, 2], gw_mac);

    let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    let remote = SockAddrIn {
        ip: [10, 0, 2, 2],
        port: 443,
    };
    stack.connect(cli, remote).unwrap();
    let syn_frames = stack.drain_nic_tx_frames();
    assert_eq!(syn_frames.len(), 1);
    let local_port = stack.getsockname(cli).unwrap().port;
    let cli_iss = u32::from_be_bytes([
        syn_frames[0][38],
        syn_frames[0][39],
        syn_frames[0][40],
        syn_frames[0][41],
    ]);

    // Peer completes 3WHS (`SYN | ACK`)
    let syn_ack = build_tcp_segment(
        [10, 0, 2, 2],
        [10, 0, 2, 15],
        443,
        local_port,
        0x7000_0000,
        cli_iss.wrapping_add(1),
        TCP_SYN | TCP_ACK,
        65535,
        &[],
    );
    stack
        .inject_tcp_segment([10, 0, 2, 2], [10, 0, 2, 15], &syn_ack)
        .unwrap();
    let _ = stack.drain_nic_tx_frames();

    // Peer sends `TCP_FIN | TCP_ACK` -> local enters `CloseWait`
    let peer_fin = build_tcp_segment(
        [10, 0, 2, 2],
        [10, 0, 2, 15],
        443,
        local_port,
        0x7000_0001,
        cli_iss.wrapping_add(1),
        TCP_FIN | TCP_ACK,
        65535,
        &[],
    );
    stack
        .inject_tcp_segment([10, 0, 2, 2], [10, 0, 2, 15], &peer_fin)
        .unwrap();
    let _ = stack.drain_nic_tx_frames();
    assert_eq!(
        stack.inspect_socket(cli).unwrap().tcp_state,
        TcpState::CloseWait
    );

    // Local calls `shutdown_how(SHUT_WR)` from `CloseWait` -> emits wire `TCP_FIN | TCP_ACK` (`LastAck`)
    stack.shutdown_how(cli, SHUT_WR).unwrap();
    let fin_tx = stack.drain_nic_tx_frames();
    assert_eq!(fin_tx.len(), 1);
    assert_eq!(fin_tx[0][47] & (TCP_FIN | TCP_ACK), TCP_FIN | TCP_ACK);

    // Peer ACKs our `FIN` -> local `LastAck` transitions cleanly to `TcpState::Closed`!
    let final_ack = build_tcp_segment(
        [10, 0, 2, 2],
        [10, 0, 2, 15],
        443,
        local_port,
        0x7000_0002,
        cli_iss.wrapping_add(2),
        TCP_ACK,
        65535,
        &[],
    );
    stack
        .inject_tcp_segment([10, 0, 2, 2], [10, 0, 2, 15], &final_ack)
        .unwrap();
    assert_eq!(
        stack.inspect_socket(cli).unwrap().tcp_state,
        TcpState::Closed
    );

    // UDP `readable_bytes` reports exact front datagram length (`0` when empty)
    let udp_rx = stack.socket(AF_INET, SOCK_DGRAM).unwrap();
    let udp_addr = SockAddrIn {
        ip: [127, 0, 0, 1],
        port: 19999,
    };
    stack.bind(udp_rx, udp_addr).unwrap();
    assert_eq!(stack.readable_bytes(udp_rx), 0);
    let udp_tx = stack.socket(AF_INET, SOCK_DGRAM).unwrap();
    stack.send_to(udp_tx, b"exact-12-byt", Some(udp_addr)).unwrap();
    assert_eq!(stack.readable_bytes(udp_rx), 12);
}
