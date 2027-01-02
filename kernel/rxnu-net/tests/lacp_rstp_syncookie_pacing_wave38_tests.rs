#![forbid(unsafe_code)]

use rxnu_net::lacp_rstp_syncookie_pacing_darwin25::*;

#[test]
fn test_rstp_36b_and_stp_35b_bpdu_roundtrip() {
    let root = BridgeIdWire { priority: 0x1000, mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55] };
    let bridge = BridgeIdWire { priority: 0x8000, mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff] };
    let bpdu = BpduWire {
        proto_id: BSTP_PROTO_ID,
        version: BSTP_PROTO_RSTP,
        bpdu_type: BSTP_MSGTYPE_RSTP,
        flags: BSTP_PDU_F_P | (BSTP_PDU_F_DESG << BSTP_PDU_PRSHIFT) | BSTP_PDU_F_L | BSTP_PDU_F_F,
        root_id: root,
        root_path_cost: 20_000,
        bridge_id: bridge,
        port_id: 0x8001,
        message_age: 256,
        max_age: 20 * 256,
        hello_time: 2 * 256,
        forward_delay: 15 * 256,
        version1_len: 0,
    };

    let rstp_wire = bpdu.encode_rstp_36();
    assert_eq!(rstp_wire.len(), 36);
    assert_eq!(rstp_wire[2], BSTP_PROTO_RSTP);
    let dec = BpduWire::decode(&rstp_wire).expect("decode RSTP BPDU");
    assert_eq!(dec, bpdu);
    assert_eq!(dec.port_role_bits(), BSTP_PDU_F_DESG);

    let stp_wire = bpdu.encode_stp_35();
    assert_eq!(stp_wire.len(), 35);
    let dec_stp = BpduWire::decode(&stp_wire).expect("decode STP BPDU");
    assert_eq!(dec_stp.version, BSTP_PROTO_STP);
    assert_eq!(dec_stp.bpdu_type, BSTP_MSGTYPE_CFG);
    assert_eq!(dec_stp.flags, 0); // masked by BSTP_PDU_STPMASK (0x81)
}

#[test]
fn test_rstp_root_bridge_priority_vector_election() {
    let a = BridgePriorityVector {
        root_id: BridgeIdWire { priority: 0x1000, mac: [0, 0, 0, 0, 0, 1] },
        root_path_cost: 100,
        bridge_id: BridgeIdWire { priority: 0x8000, mac: [0, 0, 0, 0, 0, 2] },
        port_id: 0x8001,
    };
    let b = BridgePriorityVector {
        root_id: BridgeIdWire { priority: 0x2000, mac: [0, 0, 0, 0, 0, 1] },
        ..a
    };
    let c = BridgePriorityVector { root_path_cost: 200, ..a };
    let d = BridgePriorityVector { port_id: 0x8002, ..a };

    assert!(a.is_superior_to(&b));
    assert!(!b.is_superior_to(&a));
    assert!(a.is_superior_to(&c));
    assert!(a.is_superior_to(&d));
    assert!(!a.is_superior_to(&a));
}

#[test]
fn test_lacp_124b_frame_roundtrip_and_mux_state() {
    let actor = LacpInfoTlv {
        system_priority: 0x8000,
        system_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        key: 0x0010,
        port_priority: 0x8000,
        port: 1,
        state: LACP_STATE_ACTIVITY
            | LACP_STATE_TIMEOUT
            | LACP_STATE_AGGREGATION
            | LACP_STATE_SYNCHRONIZATION
            | LACP_STATE_COLLECTING
            | LACP_STATE_DISTRIBUTING,
    };
    let partner = LacpInfoTlv {
        system_priority: 0x4000,
        system_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        key: 0x0020,
        port_priority: 0x8000,
        port: 2,
        state: LACP_STATE_ACTIVITY | LACP_STATE_AGGREGATION | LACP_STATE_SYNCHRONIZATION,
    };
    let pdu = LacpPduWire {
        actor,
        partner,
        collector_max_delay: 100,
    };

    let frame = pdu.encode_frame_124(actor.system_mac);
    assert_eq!(frame.len(), 124);
    assert_eq!(&frame[0..6], &IEEE8023AD_SLOW_PROTO_MULTICAST);
    assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), IEEE8023AD_SLOW_PROTO_ETHERTYPE);
    let dec = LacpPduWire::decode_frame_124(&frame).expect("decode LACP frame");
    assert_eq!(dec, pdu);
    assert!(lacp_mux_can_collect_distribute(&dec.actor, &dec.partner));

    let mut expired_partner = partner;
    expired_partner.state |= LACP_STATE_EXPIRED;
    assert!(!lacp_mux_can_collect_distribute(&actor, &expired_partner));

    let mut indiv_actor = actor;
    indiv_actor.state &= !LACP_STATE_AGGREGATION;
    assert!(!lacp_mux_can_collect_distribute(&indiv_actor, &partner));
}

#[test]
fn test_lacp_marker_pdu_roundtrip() {
    let marker = LaMarkerPduWire {
        tlv_type: LA_MARKER_TLV_MARKER,
        requestor_port: 3,
        requestor_system: [0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33],
        transaction_id: 0xCAFE_BABE,
    };
    let wire = marker.encode_payload_110();
    assert_eq!(wire.len(), 110);
    assert_eq!(wire[0], SLOWPROTOCOLS_SUBTYPE_MARKER);
    let dec = LaMarkerPduWire::decode_payload(&wire).expect("decode marker PDU");
    assert_eq!(dec, marker);
}

#[test]
fn test_tcp_syncookie_generate_verify_expiry_tamper() {
    let secret = SyncookieSecret {
        keys: [[0x11; SYNCOOKIE_SECRET_SIZE], [0x22; SYNCOOKIE_SECRET_SIZE]],
        last_updated_sec: 100,
    };
    let params = SyncookieParams {
        odd_even: false,
        sack_ok: true,
        ecn_ok: true,
        wscale_idx: 5,
        mss_idx: 2,
    };
    let (src_ip, dst_ip) = ([192, 0, 2, 1], [198, 51, 100, 2]);
    let cookie = secret.generate(src_ip, dst_ip, 50000, 443, 0x1234_5678, params, 105);

    // Valid within lifetime window.
    let ok = secret
        .verify(src_ip, dst_ip, 50000, 443, 0x1234_5678, cookie, 110)
        .expect("verify valid syncookie");
    assert!(ok.sack_ok);
    assert!(ok.ecn_ok);
    assert_eq!(ok.wscale_idx, 5);
    assert_eq!(ok.mss_idx, 2);

    // Tampered cookie rejected.
    assert!(secret
        .verify(src_ip, dst_ip, 50000, 443, 0x1234_5678, cookie ^ 0x01, 110)
        .is_none());

    // Wrong port rejected.
    assert!(secret
        .verify(src_ip, dst_ip, 50001, 443, 0x1234_5678, cookie, 110)
        .is_none());

    // Expired (> 2 * SYNCOOKIE_LIFETIME) rejected.
    assert!(secret
        .verify(src_ip, dst_ip, 50000, 443, 0x1234_5678, cookie, 100 + SYNCOOKIE_LIFETIME * 3)
        .is_none());
}

#[test]
fn test_tcp_pacer_inter_packet_gap_ns() {
    let mut pacer = TcpPacer {
        pacing_rate_bps: 1_000_000, // 1 MB/s -> 1500 B = 1_500_000 ns
        next_tx_time_ns: 0,
    };
    assert_eq!(pacer.get_packet_tx_time_ns(1500, 10_000), 10_000);
    assert_eq!(pacer.next_tx_time_ns, 1_510_000);
    assert_eq!(pacer.get_packet_tx_time_ns(1500, 100_000), 1_510_000);
    assert_eq!(pacer.next_tx_time_ns, 3_010_000);
    // Idle gap resets to now_ns.
    assert_eq!(pacer.get_packet_tx_time_ns(1000, 10_000_000), 10_000_000);
    assert_eq!(pacer.next_tx_time_ns, 11_000_000);
}

#[test]
fn test_tcp_heuristics_tfo_and_ecn_fallback() {
    let mut cache = TcpHeuristicsCache::default();
    assert!(!cache.do_tfo(100)); // no cookie yet
    cache.set_tfo_cookie(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(cache.do_tfo(100));

    cache.record_tfo_loss(100);
    assert!(!cache.do_tfo(150));
    assert!(cache.do_tfo(220)); // backoff = 60 << 1 = 120s

    assert!(cache.do_ecn(100));
    cache.record_ecn_synrst(100);
    assert!(cache.do_ecn(100)); // threshold is 2
    cache.record_ecn_synrst(105);
    assert!(!cache.do_ecn(200));
    assert!(cache.do_ecn(3706));
}
