#![forbid(unsafe_code)]

use rxnu_net::if_fake_pktap_dummynet_darwin25::{
    inc_atomic_int64_lim, pktap_eval_filters, DummynetPipe, DummynetPipeConfig, FakeEthBridge,
    NetApiStats, PktapFilter, PktapHeader, PktapV2Header, RestrictedPortBitmap, Wave41Error,
    DN_IS_PIPE, DN_PLR_MAX, DN_QSIZE_IS_BYTES, FAKE_OFFLOAD_CSUM_IP, FAKE_OFFLOAD_TSO_V4,
    FAKE_OFFLOAD_VLAN_TAGGING, PKTAP_FILTER_OP_PASS, PKTAP_FILTER_OP_SKIP,
    PKTAP_FILTER_PARAM_IF_NAME, PKTAP_IFXNAMESIZE, PKTAP_MAX_COMM_SIZE, PKTAP_V1_WIRE_LEN,
    PORT_FLAGS_BSD, PORT_FLAGS_LISTENER, PORT_FLAGS_PF, PTH_FLAG_DIR_IN, PTH_FLAG_PROC_DELEGATED,
    PTH_FLAG_V2_HDR, PTH_FLAG_WAKE_PKT, PTH_TYPE_PACKET, RD_CREATE_PARAMS_TYPE,
    RD_CREATE_PARAMS_TYPE_NOATTACH,
};

#[test]
fn test_feth_peer_pairing_loopback_rejection_and_redirect() {
    let mut br = FakeEthBridge::new();
    br.create_iface(
        "feth0",
        FAKE_OFFLOAD_CSUM_IP | FAKE_OFFLOAD_TSO_V4 | FAKE_OFFLOAD_VLAN_TAGGING,
    );
    br.create_iface("feth1", FAKE_OFFLOAD_CSUM_IP);
    br.create_iface("feth2", 0);

    // Loopback / self-pair rejected.
    assert_eq!(
        br.set_peer("feth0", "feth0"),
        Err(Wave41Error::LoopbackPeerRejected)
    );
    assert_eq!(br.set_peer("feth0", "feth1"), Ok(()));
    assert_eq!(br.get_peer("feth0"), Ok(Some("feth1")));
    assert_eq!(br.get_peer("feth1"), Ok(Some("feth0")));
    // Already paired rejected.
    assert_eq!(
        br.set_peer("feth0", "feth2"),
        Err(Wave41Error::PeerAlreadyPaired)
    );

    // Frame forwarding & dequeue stall.
    br.transmit("feth0", vec![0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
    assert_eq!(br.recv("feth1").unwrap(), Some(vec![0xDE, 0xAD, 0xBE, 0xEF]));
    br.set_dequeue_stall("feth0", true).unwrap();
    assert_eq!(br.transmit("feth0", vec![1, 2]), Err(Wave41Error::DequeueStalled));

    // Redirect interface creation flags.
    br.create_redirect("rd0", RD_CREATE_PARAMS_TYPE);
    br.set_redirect_delegate("rd0", "feth1").unwrap();
    assert!(br.get_redirect("rd0").unwrap().auto_attach_fsw);
    assert_eq!(
        br.get_redirect("rd0").unwrap().delegate_name.as_deref(),
        Some("feth1")
    );
    br.create_redirect("rd1", RD_CREATE_PARAMS_TYPE_NOATTACH);
    assert!(!br.get_redirect("rd1").unwrap().auto_attach_fsw);
}

#[test]
fn test_pktap_v1_and_v2_wire_roundtrip() {
    let mut ifname = [0u8; PKTAP_IFXNAMESIZE];
    ifname[..5].copy_from_slice(b"feth0");
    let mut comm = [0u8; PKTAP_MAX_COMM_SIZE];
    comm[..4].copy_from_slice(b"curl");

    let hdr = PktapHeader {
        pth_length: PKTAP_V1_WIRE_LEN as u32,
        pth_type_next: PTH_TYPE_PACKET,
        pth_dlt: 1,
        pth_ifname: ifname,
        pth_flags: PTH_FLAG_DIR_IN | PTH_FLAG_PROC_DELEGATED | PTH_FLAG_WAKE_PKT,
        pth_protocol_family: 30, // AF_INET6
        pth_frame_pre_length: 14,
        pth_frame_post_length: 4,
        pth_pid: 4242,
        pth_comm: comm,
        pth_ipproto: 6,
        pth_trace_tag: 0x1234,
        pth_svc: 500,
        pth_iftype: 0x06,
        pth_ifunit: 0,
        pth_epid: 4243,
        pth_ecomm: comm,
        pth_flowid: 0xCAFE_BABE,
        pth_comp_gencnt: 9,
        pth_tstamp_sec: 1_700_000_000,
        pth_tstamp_usec: 123_456,
        pth_uuid: [0x11; 16],
        pth_euuid: [0x22; 16],
    };

    let wire = hdr.encode();
    assert_eq!(wire.len(), PKTAP_V1_WIRE_LEN);
    let dec = PktapHeader::decode(&wire).unwrap();
    assert_eq!(dec, hdr);

    // Truncated buffer rejected.
    assert_eq!(
        PktapHeader::decode(&wire[..32]),
        Err(Wave41Error::BufferTooShort)
    );

    // v2 header roundtrip.
    let v2 = PktapV2Header::from_v1(&hdr);
    assert_ne!(v2.pth_flags & PTH_FLAG_V2_HDR, 0);
    let v2_wire = v2.encode();
    let v2_dec = PktapV2Header::decode(&v2_wire).unwrap();
    assert_eq!(v2_dec, v2);
}

#[test]
fn test_pktap_filter_evaluation() {
    let mut skip_name = [0u8; PKTAP_IFXNAMESIZE];
    skip_name[..3].copy_from_slice(b"lo0");
    let mut pass_name = [0u8; PKTAP_IFXNAMESIZE];
    pass_name[..5].copy_from_slice(b"utun3");
    let filters = [
        PktapFilter {
            filter_op: PKTAP_FILTER_OP_SKIP,
            filter_param: PKTAP_FILTER_PARAM_IF_NAME,
            if_type: 0,
            if_name: skip_name,
        },
        PktapFilter {
            filter_op: PKTAP_FILTER_OP_PASS,
            filter_param: PKTAP_FILTER_PARAM_IF_NAME,
            if_type: 0,
            if_name: pass_name,
        },
    ];
    assert!(!pktap_eval_filters(&filters, 0x18, "lo0"));
    assert!(pktap_eval_filters(&filters, 0x01, "utun3"));
    assert!(pktap_eval_filters(&filters, 0x06, "en0"));
    assert!(!pktap_eval_filters(&filters, 0x18, "gif0"));
}

#[test]
fn test_restricted_in_port_bitmap_and_entitlement() {
    let mut bm = RestrictedPortBitmap::new();
    bm.set_restricted(5353);
    bm.set_restricted(65535);

    let p5353_be = 5353u16.to_be();
    let p8080_be = 8080u16.to_be();
    assert!(bm.is_restricted_in_port_be(p5353_be));
    assert!(!bm.is_restricted_in_port_be(p8080_be));

    assert_eq!(
        bm.can_use_restricted_in_port(p5353_be, 17, PORT_FLAGS_BSD, false),
        Err(Wave41Error::RestrictedPortDenied)
    );
    assert_eq!(
        bm.can_use_restricted_in_port(p5353_be, 17, PORT_FLAGS_LISTENER, true),
        Ok(())
    );
    assert_eq!(
        bm.can_use_restricted_in_port(p8080_be, 6, PORT_FLAGS_PF, false),
        Ok(())
    );
    // Out-of-range flag denied.
    assert_eq!(
        bm.can_use_restricted_in_port(p8080_be, 6, 99, true),
        Err(Wave41Error::RestrictedPortDenied)
    );
    bm.clear_restricted(5353);
    assert!(!bm.is_restricted_in_port_be(p5353_be));
}

#[test]
fn test_net_api_stats_saturating_rollup() {
    let mut a = NetApiStats {
        nas_socket_alloc_total: i64::MAX - 2,
        nas_socket_inet_dgram_dns: 10,
        ..NetApiStats::default()
    };
    inc_atomic_int64_lim(&mut a.nas_socket_alloc_total);
    inc_atomic_int64_lim(&mut a.nas_socket_alloc_total);
    inc_atomic_int64_lim(&mut a.nas_socket_alloc_total);
    assert_eq!(a.nas_socket_alloc_total, i64::MAX);

    let b = NetApiStats {
        nas_socket_alloc_total: 100,
        nas_socket_inet_dgram_dns: -5, // negative ignored
        nas_pf_addrule_total: 7,
        ..NetApiStats::default()
    };
    a.saturating_merge(&b);
    assert_eq!(a.nas_socket_alloc_total, i64::MAX);
    assert_eq!(a.nas_socket_inet_dgram_dns, 10);
    assert_eq!(a.nas_pf_addrule_total, 7);
}

#[test]
fn test_dummynet_delay_bandwidth_and_drop_tail_bytes() {
    let mut pipe = DummynetPipe::new(
        DummynetPipeConfig {
            pipe_nr: 1,
            bandwidth_bytes_per_tick: 100,
            delay_ticks: 5,
            qsize: 200,
            flags_fs: DN_IS_PIPE | DN_QSIZE_IS_BYTES,
            plr: 0,
        },
        1,
    );
    pipe.enqueue(vec![1u8; 80], 10).unwrap();
    pipe.enqueue(vec![2u8; 80], 10).unwrap();
    // 80 + 80 + 80 = 240 > 200 bytes -> drop tail.
    assert_eq!(pipe.enqueue(vec![3u8; 80], 10), Err(Wave41Error::QueueFull));
    assert_eq!(pipe.drops_qfull, 1);

    // Not ready before t=15.
    assert_eq!(pipe.dequeue_ready(14), None);
    // At t=15 first 80B packet passes using initial 100B credit, leaving 20B.
    assert_eq!(pipe.dequeue_ready(15), Some(vec![1u8; 80]));
    // Second 80B packet waits for token replenish.
    assert_eq!(pipe.dequeue_ready(15), None);
    pipe.replenish_tokens(1);
    assert_eq!(pipe.dequeue_ready(16), Some(vec![2u8; 80]));
    assert_eq!(pipe.forwarded_pkts, 2);
}

#[test]
fn test_dummynet_plr_and_slot_limit() {
    let mut lossy = DummynetPipe::new(
        DummynetPipeConfig {
            pipe_nr: 2,
            bandwidth_bytes_per_tick: 1000,
            delay_ticks: 0,
            qsize: 2,
            flags_fs: DN_IS_PIPE,
            plr: DN_PLR_MAX,
        },
        42,
    );
    assert_eq!(lossy.enqueue(vec![0u8; 10], 0), Err(Wave41Error::PacketDroppedByPlr));
    assert_eq!(lossy.drops_plr, 1);

    let mut slot_pipe = DummynetPipe::new(
        DummynetPipeConfig {
            pipe_nr: 3,
            bandwidth_bytes_per_tick: 1000,
            delay_ticks: 0,
            qsize: 2,
            flags_fs: DN_IS_PIPE,
            plr: 0,
        },
        7,
    );
    slot_pipe.enqueue(vec![1u8; 1], 0).unwrap();
    slot_pipe.enqueue(vec![2u8; 1], 0).unwrap();
    assert_eq!(slot_pipe.enqueue(vec![3u8; 1], 0), Err(Wave41Error::QueueFull));
    assert_eq!(slot_pipe.queue_len(), 2);
    assert_eq!(slot_pipe.queued_bytes(), 2);
}
