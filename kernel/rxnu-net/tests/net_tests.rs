#![forbid(unsafe_code)]

extern crate alloc;
use rxnu_net::*;

#[test]
fn test_arp_icmp_udp_checksums_and_wire_codec() {
    let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let arp_req = build_ethernet_arp_request(mac, [10, 0, 2, 15], [10, 0, 2, 2]);
    assert_eq!(arp_req.len(), 42);
    assert_eq!(
        parse_ethernet_frame(&arp_req).unwrap(),
        ParsedEthEvent::ArpRequest {
            sender_mac: mac,
            sender_ip: [10, 0, 2, 15],
            target_ip: [10, 0, 2, 2],
        }
    );

    let stack = NetStack::new(mac, [10, 0, 2, 15]);
    let s_rx = stack.socket(AF_INET, SOCK_DGRAM).unwrap();
    stack
        .bind(
            s_rx,
            SockAddrIn {
                ip: [127, 0, 0, 1],
                port: 5353,
            },
        )
        .unwrap();
    let s_tx = stack.socket(AF_INET, SOCK_DGRAM).unwrap();
    stack
        .sendto(
            s_tx,
            b"MDNS_PING",
            Some(SockAddrIn {
                ip: [127, 0, 0, 1],
                port: 5353,
            }),
        )
        .unwrap();

    assert_eq!(stack.poll_readiness(s_rx), (9, true));
    let mut buf = [0u8; 32];
    let (n, from) = stack.recvfrom(s_rx, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"MDNS_PING");
    assert!(from.is_some());
}

#[test]
fn test_tcp_three_way_handshake_and_bidirectional_stream() {
    let stack = NetStack::new([0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC], [10, 0, 2, 15]);
    let srv = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    let srv_addr = SockAddrIn {
        ip: [127, 0, 0, 1],
        port: 8080,
    };
    stack.bind(srv, srv_addr).unwrap();
    stack.listen(srv).unwrap();

    let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.connect(cli, srv_addr).unwrap();

    assert_eq!(stack.poll_readiness(srv), (1, false));
    let (accepted, peer) = stack.accept(srv).unwrap();
    assert_eq!(peer.ip, [127, 0, 0, 1]);

    stack.sendto(cli, b"GET / HTTP/1.0\r\n\r\n", None).unwrap();
    assert_eq!(stack.poll_readiness(accepted), (18, true));
    let mut req = [0u8; 64];
    let (rn, _) = stack.recvfrom(accepted, &mut req).unwrap();
    assert_eq!(&req[..rn], b"GET / HTTP/1.0\r\n\r\n");

    stack.sendto(accepted, b"HTTP/1.0 200 OK", None).unwrap();
    stack.shutdown_or_close(accepted, true).unwrap();

    let mut resp = [0u8; 64];
    let (cn, _) = stack.recvfrom(cli, &mut resp).unwrap();
    assert_eq!(&resp[..cn], b"HTTP/1.0 200 OK");
    let (eof_n, _) = stack.recvfrom(cli, &mut resp).unwrap();
    assert_eq!(eof_n, 0);

    let (routed, handshakes) = stack.stats();
    assert!(routed >= 7 && handshakes == 1);
}

#[test]
fn test_tcp_sliding_window_ooo_reassembly_and_rto_retransmit() {
    let stack = NetStack::new([0x52, 0x54, 0x00, 0x14, 0x20, 0x00], [10, 0, 2, 15]);
    let srv = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    let srv_addr = SockAddrIn {
        ip: [127, 0, 0, 1],
        port: 2222,
    };
    stack.bind(srv, srv_addr).unwrap();
    stack.listen(srv).unwrap();

    let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.connect(cli, srv_addr).unwrap();
    let (acc, cli_peer) = stack.accept(srv).unwrap();

    // 1. Test Adaptive RTO Retransmission on packet loss!
    stack.set_drop_next_tx_once();
    stack.sendto(cli, b"PART0_", None).unwrap();
    let (_, _, _, _, unacked_before) = stack.socket_tcp_info(cli).unwrap();
    assert_eq!(unacked_before, 1);
    assert_eq!(stack.poll_readiness(acc).0, 0);

    let retrans_cnt = stack.poll_retransmit_timers(500_000);
    assert_eq!(retrans_cnt, 1);
    let (_, _, srtt, _, unacked_after) = stack.socket_tcp_info(cli).unwrap();
    assert_eq!(unacked_after, 0);
    assert!(srtt > 0);

    // 2. Test Out-of-Order TCP Segment Reassembly (`seq+12`, then `seq+6`, then `seq+0`)!
    let rcv_base = stack.socket_rcv_nxt(acc).unwrap();
    let seg_c = build_tcp_segment(
        cli_peer.ip,
        srv_addr.ip,
        cli_peer.port,
        srv_addr.port,
        rcv_base + 12,
        0,
        TCP_PSH | TCP_ACK,
        65535,
        b"PART3!",
    );
    let seg_b = build_tcp_segment(
        cli_peer.ip,
        srv_addr.ip,
        cli_peer.port,
        srv_addr.port,
        rcv_base + 6,
        0,
        TCP_PSH | TCP_ACK,
        65535,
        b"PART2_",
    );
    let seg_a = build_tcp_segment(
        cli_peer.ip,
        srv_addr.ip,
        cli_peer.port,
        srv_addr.port,
        rcv_base,
        0,
        TCP_PSH | TCP_ACK,
        65535,
        b"PART1_",
    );
    stack.inject_tcp_segment(cli_peer.ip, srv_addr.ip, &seg_c).unwrap();
    stack.inject_tcp_segment(cli_peer.ip, srv_addr.ip, &seg_b).unwrap();
    // Before `seg_a` arrives, only `"PART0_"` (6 bytes) is readable!
    assert_eq!(stack.poll_readiness(acc).0, 6);

    stack.inject_tcp_segment(cli_peer.ip, srv_addr.ip, &seg_a).unwrap();
    // Now all 4 segments (`24` bytes) are contiguously reassembled!
    assert_eq!(stack.poll_readiness(acc).0, 24);
    let mut out = [0u8; 32];
    let (n, _) = stack.recvfrom(acc, &mut out).unwrap();
    assert_eq!(&out[..n], b"PART0_PART1_PART2_PART3!");

    let m = stack.tcp_transport_metrics();
    assert_eq!(m.ooo_buffered, 2);
    assert_eq!(m.ooo_reassembled, 2);
    assert_eq!(m.retransmissions, 1);
}

#[test]
fn test_rfc1035_dns_wire_query_and_compressed_response() {
    let q = build_dns_a_query(0x4D14, "rxnu-q35.local").unwrap();
    let (qid, qname) = parse_dns_a_query(&q).unwrap();
    assert_eq!(qid, 0x4D14);
    assert_eq!(qname, "rxnu-q35.local");

    let resp = build_dns_a_response(qid, &qname, [10, 0, 2, 15], 300).unwrap();
    let (rid, ip) = parse_dns_a_response(&resp).unwrap();
    assert_eq!(rid, 0x4D14);
    assert_eq!(ip, [10, 0, 2, 15]);
}

#[test]
fn test_dhcpv4_codec_icmp_ping_and_tcp_cwnd_aimd() {
    let mac = [0x52, 0x54, 0x00, 0xE1, 0x00, 0x0E];
    let disc = build_dhcp_discover_frame(mac, 0x1723_0001);
    assert!(disc.len() >= 282);
    let req = build_dhcp_request_frame(mac, 0x1723_0001, [10, 0, 3, 15], [10, 0, 3, 2]);
    assert!(req.len() >= 290);

    let echo = build_ethernet_icmp_echo_request(
        mac,
        [0x52, 0x55, 0x0A, 0x00, 0x03, 0x02],
        [10, 0, 3, 15],
        [10, 0, 3, 2],
        0xABCD,
        1,
        b"PING_PAYLOAD",
    );
    assert!(matches!(parse_ethernet_frame(&echo).unwrap(), ParsedEthEvent::Ipv4Packet { proto: IPPROTO_ICMP, .. }));

    // Verify TCP Slow-Start -> AIMD -> RTO Multiplicative Decrease!
    let stack = NetStack::new(mac, [10, 0, 3, 15]);
    let srv = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    let addr = SockAddrIn { ip: [127, 0, 0, 1], port: 9170 };
    stack.bind(srv, addr).unwrap();
    stack.listen(srv).unwrap();
    let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.connect(cli, addr).unwrap();
    let _ = stack.accept(srv).unwrap();

    let (cwnd0, _) = stack.socket_congestion_info(cli).unwrap();
    assert_eq!(cwnd0, 2 * TCP_DEFAULT_MSS + 1);
    stack.set_socket_ssthresh(cli, 3000).unwrap();
    stack.sendto(cli, &[0x41; 1000], None).unwrap();
    let (cwnd1, _) = stack.socket_congestion_info(cli).unwrap();
    assert!(cwnd1 >= 3921); // Crossed ssthresh=3000 in Slow-Start
    stack.sendto(cli, &[0x42; 1000], None).unwrap();
    let (cwnd2, _) = stack.socket_congestion_info(cli).unwrap();
    // In Congestion Avoidance (AIMD), increment < MSS!
    assert!(cwnd2 > cwnd1 && (cwnd2 - cwnd1) < TCP_DEFAULT_MSS);

    // Trigger RTO loss -> Multiplicative Decrease (`cwnd = MSS = 1460`)!
    stack.set_drop_next_tx_once();
    stack.sendto(cli, b"LOSS", None).unwrap();
    let _ = stack.poll_retransmit_timers(900_000);
    // Note: loopback retransmit immediately ACKs `"LOSS"`, so cwnd grows from 1460 -> 1464!
    let (cwnd_post_rto, ssthresh_post_rto) = stack.socket_congestion_info(cli).unwrap();
    assert_eq!(ssthresh_post_rto, 2 * TCP_DEFAULT_MSS);
    assert_eq!(cwnd_post_rto, TCP_DEFAULT_MSS + 4);
}

#[test]
fn test_m26_multi_mss_segmentation_arp_reply_and_gateway_routing() {
    let mac = [0x52, 0x54, 0x00, 0xE1, 0x00, 0x0E];
    let gw_mac = [0x52, 0x55, 0x0A, 0x00, 0x03, 0x02];
    let stack = NetStack::new(mac, [10, 0, 3, 15]);
    stack.configure_dhcp_lease(&DhcpLease {
        yiaddr: [10, 0, 3, 15],
        server_ip: [10, 0, 3, 2],
        subnet_mask: [255, 255, 255, 0],
        router_ip: [10, 0, 3, 2],
        dns_ip: [10, 0, 3, 3],
        lease_secs: 3600,
    });
    stack.insert_arp_entry([10, 0, 3, 2], gw_mac);

    // Verify incoming ARP request for 10.0.3.15 generates an outgoing 42-byte ARP reply!
    let who_has = build_ethernet_arp_request(gw_mac, [10, 0, 3, 2], [10, 0, 3, 15]);
    stack.ingest_ethernet_frame(&who_has).unwrap();
    let arp_tx = stack.drain_nic_tx_frames();
    assert_eq!(arp_tx.len(), 1);
    assert_eq!(
        parse_ethernet_frame(&arp_tx[0]).unwrap(),
        ParsedEthEvent::ArpReply {
            sender_mac: mac,
            sender_ip: [10, 0, 3, 15],
        }
    );

    // Connect external TCP socket -> SYN frame -> simulate SYN-ACK -> send 3200B TLS flight -> 3 <=1454B Ethernet frames!
    let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    let peer = SockAddrIn {
        ip: [10, 0, 3, 2],
        port: 18443,
    };
    stack.connect(cli, peer).unwrap();
    assert_eq!(stack.connect(cli, peer), Err(NetError::AlreadyConnecting));
    let syn_frames = stack.drain_nic_tx_frames();
    assert_eq!(syn_frames.len(), 1);
    let local_port = stack.getsockname(cli).unwrap().port;

    let syn_ack = build_ethernet_ipv4_frame(
        gw_mac,
        mac,
        [10, 0, 3, 2],
        [10, 0, 3, 15],
        IPPROTO_TCP,
        1,
        &build_tcp_segment(
            [10, 0, 3, 2],
            [10, 0, 3, 15],
            18443,
            local_port,
            0x5000_0000,
            0x1001_0001,
            TCP_SYN | TCP_ACK,
            65535,
            &[],
        ),
    );
    stack.ingest_ethernet_frame(&syn_ack).unwrap();
    let _ = stack.drain_nic_tx_frames();
    assert_eq!(stack.connect(cli, peer), Err(NetError::AlreadyConnected));
    assert_eq!(stack.getpeername(cli).unwrap(), peer);

    // Raise cwnd so all 3200 bytes fit in one sendto call and segment into 1400 + 1400 + 400!
    stack.set_socket_cwnd(cli, 16384);
    let sent = stack.sendto(cli, &[0xAB; 3200], None).unwrap();
    assert_eq!(sent, 3200);
    let seg_frames = stack.drain_nic_tx_frames();
    assert_eq!(seg_frames.len(), 3);
    assert!(seg_frames.iter().all(|f| f.len() <= 1454));
}

#[test]
fn test_m26_full_duplex_socketpair_stream_and_dgram() {
    let stack = NetStack::new([0x52, 0x54, 0, 0, 0, 1], [10, 0, 3, 15]);
    let (a, b) = stack.socketpair(SOCK_STREAM).unwrap();
    assert_eq!(stack.socket_type(a).unwrap(), SOCK_STREAM);
    assert_eq!(stack.sendto(a, b"PING_AB", None).unwrap(), 7);
    assert_eq!(stack.sendto(b, b"PONG_BA", None).unwrap(), 7);
    let mut buf = [0u8; 16];
    let (nb, _) = stack.recvfrom(b, &mut buf).unwrap();
    assert_eq!(&buf[..nb], b"PING_AB");
    let (na, _) = stack.recvfrom(a, &mut buf).unwrap();
    assert_eq!(&buf[..na], b"PONG_BA");
}

#[test]
fn test_wildcard_bind_external_inbound_tcp_handshake() {
    let mac = [0x52, 0x54, 0x00, 0xE1, 0x00, 0x0E];
    let gw_mac = [0x52, 0x55, 0x0A, 0x00, 0x03, 0x02];
    let stack = NetStack::new(mac, [10, 0, 3, 15]);
    stack.configure_dhcp_lease(&DhcpLease {
        yiaddr: [10, 0, 3, 15],
        server_ip: [10, 0, 3, 2],
        subnet_mask: [255, 255, 255, 0],
        router_ip: [10, 0, 3, 2],
        dns_ip: [10, 0, 3, 3],
        lease_secs: 3600,
    });
    stack.insert_arp_entry([10, 0, 3, 2], gw_mac);

    let srv = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack
        .bind(
            srv,
            SockAddrIn {
                ip: [0, 0, 0, 0],
                port: 22,
            },
        )
        .unwrap();
    stack.listen(srv).unwrap();

    // External host (10.0.3.2:54321) sends SYN to guest NIC (10.0.3.15:22)
    let syn_frame = build_ethernet_ipv4_frame(
        gw_mac,
        mac,
        [10, 0, 3, 2],
        [10, 0, 3, 15],
        IPPROTO_TCP,
        1,
        &build_tcp_segment(
            [10, 0, 3, 2],
            [10, 0, 3, 15],
            54321,
            22,
            0x3000_0000,
            0,
            TCP_SYN,
            65535,
            &[],
        ),
    );
    stack.ingest_ethernet_frame(&syn_frame).unwrap();
    let tx = stack.drain_nic_tx_frames();
    assert_eq!(tx.len(), 1, "wildcard listener must emit SYN|ACK to external peer");

    // Extract server ISS from emitted SYN|ACK (14B eth + 20B ip + TCP seq at +4..+8)
    let srv_iss = u32::from_be_bytes([tx[0][38], tx[0][39], tx[0][40], tx[0][41]]);
    let ack_with_banner = build_ethernet_ipv4_frame(
        gw_mac,
        mac,
        [10, 0, 3, 2],
        [10, 0, 3, 15],
        IPPROTO_TCP,
        2,
        &build_tcp_segment(
            [10, 0, 3, 2],
            [10, 0, 3, 15],
            54321,
            22,
            0x3000_0001,
            srv_iss.wrapping_add(1),
            TCP_ACK,
            65535,
            b"SSH-2.0-Test\r\n",
        ),
    );
    stack.ingest_ethernet_frame(&ack_with_banner).unwrap();

    let (accepted, peer) = stack.accept(srv).unwrap();
    assert_eq!(peer.ip, [10, 0, 3, 2]);
    assert_eq!(peer.port, 54321);
    let mut rx = [0u8; 32];
    let (n, _) = stack.recvfrom(accepted, &mut rx).unwrap();
    assert_eq!(&rx[..n], b"SSH-2.0-Test\r\n");
}

#[test]
fn test_tcp_tls_16k_reads_window_update_and_batch_ack_coalescing() {
    let mac = [0x52, 0x54, 0x00, 0xE1, 0x00, 0x0E];
    let gw_mac = [0x52, 0x55, 0x0A, 0x00, 0x03, 0x02];
    let stack = NetStack::new(mac, [10, 0, 3, 15]);
    stack.configure_dhcp_lease(&DhcpLease {
        yiaddr: [10, 0, 3, 15],
        server_ip: [10, 0, 3, 2],
        subnet_mask: [255, 255, 255, 0],
        router_ip: [10, 0, 3, 2],
        dns_ip: [10, 0, 3, 3],
        lease_secs: 3600,
    });
    stack.insert_arp_entry([10, 0, 3, 2], gw_mac);

    let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    let peer = SockAddrIn {
        ip: [104, 16, 132, 229],
        port: 443,
    };
    stack.connect(cli, peer).unwrap();
    let syn_frames = stack.drain_nic_tx_frames();
    assert_eq!(syn_frames.len(), 1);
    // Verify SYN carries 24-byte TCP header (doff=6) with MSS=1460 option `[2, 4, 0x05, 0xB4]`.
    let syn_tcp = &syn_frames[0][34..];
    assert_eq!(syn_tcp.len(), 24);
    assert_eq!(syn_tcp[12] >> 4, 6);
    assert_eq!(&syn_tcp[20..24], &[2, 4, 0x05, 0xB4]);

    let local_port = stack.getsockname(cli).unwrap().port;
    let peer_iss = 0x7000_0000u32;
    let syn_ack = build_ethernet_ipv4_frame(
        gw_mac,
        mac,
        peer.ip,
        [10, 0, 3, 15],
        IPPROTO_TCP,
        1,
        &build_tcp_segment(
            peer.ip,
            [10, 0, 3, 15],
            443,
            local_port,
            peer_iss,
            0x1001_0001,
            TCP_SYN | TCP_ACK,
            65535,
            &[],
        ),
    );
    stack.ingest_ethernet_frame(&syn_ack).unwrap();
    let _ = stack.drain_nic_tx_frames();

    // 1. Batch-ingest 10 consecutive 1400B in-order segments -> MUST coalesce into 1 cumulative ACK!
    let mut peer_seq = peer_iss.wrapping_add(1);
    let mut batch1 = Vec::new();
    for i in 0..10u16 {
        let seg = build_tcp_segment(
            peer.ip,
            [10, 0, 3, 15],
            443,
            local_port,
            peer_seq,
            0x1001_0001,
            TCP_ACK,
            65535,
            &[0x5A; 1400],
        );
        batch1.push(build_ethernet_ipv4_frame(
            gw_mac,
            mac,
            peer.ip,
            [10, 0, 3, 15],
            IPPROTO_TCP,
            10 + i,
            &seg,
        ));
        peer_seq = peer_seq.wrapping_add(1400);
    }
    assert_eq!(stack.ingest_ethernet_frames_batch(&batch1), 10);
    let coalesced_acks = stack.drain_nic_tx_frames();
    assert_eq!(
        coalesced_acks.len(),
        1,
        "10 in-order segments in one batch should coalesce into 1 cumulative ACK"
    );

    // 2. Fill rx_stream until residual rcv_wnd = 500 (< MSS), simulating SLIRP persist stall state!
    let target_fill = DEFAULT_TCP_WINDOW - 500;
    let remaining = target_fill - 14_000;
    let mut rem = remaining;
    let mut ip_id = 100u16;
    while rem > 0 {
        let take = rem.min(1460);
        let seg = build_tcp_segment(
            peer.ip,
            [10, 0, 3, 15],
            443,
            local_port,
            peer_seq,
            0x1001_0001,
            TCP_ACK,
            65535,
            &vec![0x77; take],
        );
        let frame = build_ethernet_ipv4_frame(
            gw_mac,
            mac,
            peer.ip,
            [10, 0, 3, 15],
            IPPROTO_TCP,
            ip_id,
            &seg,
        );
        stack.ingest_ethernet_frame(&frame).unwrap();
        peer_seq = peer_seq.wrapping_add(take as u32);
        rem -= take;
        ip_id += 1;
    }
    let _ = stack.drain_nic_tx_frames();
    let (_, wnd_before, _, _, _) = stack.socket_tcp_info(cli).unwrap();
    assert_eq!(wnd_before, 500);

    // 3. Perform a 16 KiB TLS-sized read: previously this left wnd=16884 in the 16384..32768 dead
    //    zone and emitted ZERO window-update ACKs (causing 5-second SLIRP persist stalls)!
    let mut tls_buf = vec![0u8; 16_384];
    let (n1, _) = stack.recvfrom(cli, &mut tls_buf).unwrap();
    assert_eq!(n1, 16_384);
    let win_acks_1 = stack.drain_nic_tx_frames();
    assert_eq!(
        win_acks_1.len(),
        1,
        "first 16 KiB TLS read from rcv_wnd=500 must immediately emit a Window Update ACK"
    );
    let adv_wnd_1 = u16::from_be_bytes([win_acks_1[0][48], win_acks_1[0][49]]);
    assert_eq!(adv_wnd_1, 16_884);

    // Second 16 KiB TLS read advances right edge by another 16,384 -> also emits Window Update ACK!
    let (n2, _) = stack.recvfrom(cli, &mut tls_buf).unwrap();
    assert_eq!(n2, 16_384);
    let win_acks_2 = stack.drain_nic_tx_frames();
    assert_eq!(
        win_acks_2.len(),
        1,
        "second 16 KiB TLS read advancing rcv_adv by 16 KiB must emit a Window Update ACK"
    );
    let adv_wnd_2 = u16::from_be_bytes([win_acks_2[0][48], win_acks_2[0][49]]);
    assert_eq!(adv_wnd_2, 33_268);
}
