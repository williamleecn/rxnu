#![forbid(unsafe_code)]

use rxnu_net::mptcp_isakmp_ecn_pflog_darwin25::*;

#[test]
fn test_mptcp_mp_capable_and_v1_sha256_token_idsn() {
    let syn = MpCapableOpt {
        version: MPTCP_VERSION_1,
        flags: MPCAP_PROPOSAL_SBIT | MPCAP_CHECKSUM_CBIT,
        sender_key: None,
        receiver_key: None,
    };
    let wire4 = syn.encode().expect("mpcap 4");
    assert_eq!(wire4.len(), 4);
    assert_eq!(MpCapableOpt::decode(&wire4), Some(syn));

    let ack = MpCapableOpt {
        version: MPTCP_VERSION_1,
        flags: MPCAP_PROPOSAL_SBIT | MPCAP_CHECKSUM_CBIT,
        sender_key: Some(0x0102_0304_0506_0708),
        receiver_key: Some(0x1122_3344_5566_7788),
    };
    let wire20 = ack.encode().expect("mpcap 20");
    assert_eq!(wire20.len(), 20);
    assert_eq!(MpCapableOpt::decode(&wire20), Some(ack));

    // Deterministic RFC 8684 SHA-256 key -> (token, idsn)
    let (tok1, idsn1) = mptcp_v1_token_and_idsn(0x0102_0304_0506_0708);
    let (tok2, idsn2) = mptcp_v1_token_and_idsn(0x0102_0304_0506_0708);
    let (tok3, _) = mptcp_v1_token_and_idsn(0x0102_0304_0506_0709);
    assert_eq!((tok1, idsn1), (tok2, idsn2));
    assert_ne!(tok1, tok3);
}

#[test]
fn test_mptcp_dss_codec_32_and_64() {
    let dss = MpDssOpt {
        flags: MDSS_A | MDSS_M | MDSS_M64,
        data_ack: Some(0x1234_5678),
        dsn: Some(0x0011_2233_4455_6677),
        subflow_seq: Some(1),
        data_len: Some(1400),
        checksum: Some(0xabcd),
    };
    let wire = dss.encode().expect("encode dss");
    assert_eq!(wire[0], TCPOPT_MULTIPATH);
    assert_eq!(wire[1] as usize, wire.len());
    assert_eq!(MpDssOpt::decode(&wire), Some(dss));
    assert_eq!(MpDssOpt::decode(&wire[..wire.len() - 1]), None);
}

#[test]
fn test_isakmp_header_and_payload_chain_iter() {
    let mut pkt = Vec::new();
    let hdr = IsakmpHeaderWire {
        initiator_cookie: [1, 2, 3, 4, 5, 6, 7, 8],
        responder_cookie: [9, 10, 11, 12, 13, 14, 15, 16],
        next_payload: 33, // SA
        version: 0x20,    // IKEv2
        exchange_type: 34,
        flags: 0x08,
        message_id: 0,
        length: (IsakmpHeaderWire::WIRE_LEN + 8 + 6) as u32,
    };
    pkt.extend_from_slice(&hdr.encode());
    // Payload 1: type 33 -> next 40, len 8 (4B body)
    pkt.extend_from_slice(&[40, 0, 0, 8, 0xaa, 0xbb, 0xcc, 0xdd]);
    // Payload 2: type 40 -> next 0, len 6 (2B body)
    pkt.extend_from_slice(&[0, 0x80, 0, 6, 0x11, 0x22]);

    assert_eq!(IsakmpHeaderWire::decode(&pkt), Some(hdr));
    let payloads: Vec<_> = IsakmpPayloadIter::from_packet(&pkt).expect("iter").collect();
    assert_eq!(payloads.len(), 2);
    assert_eq!(payloads[0].0, 33);
    assert_eq!(payloads[0].2, &[0xaa, 0xbb, 0xcc, 0xdd]);
    assert_eq!(payloads[1].0, 40);
    assert_eq!(payloads[1].1.critical, 0x80);
    assert_eq!(payloads[1].2, &[0x11, 0x22]);
    assert!(IsakmpPayloadIter::from_packet(&pkt[..20]).is_none());
}

#[test]
fn test_rfc6040_ecn_tunnel_matrix() {
    assert_eq!(ip_ecn_ingress(ECN_NORMAL, 0xb8, IPTOS_ECN_ECT0), 0xba);
    assert_eq!(ip_ecn_ingress(ECN_COMPATIBILITY, 0xbb, IPTOS_ECN_ECT0), 0xb8);
    assert_eq!(ip_ecn_egress(ECN_NORMAL, IPTOS_ECN_CE, IPTOS_ECN_NOTECT), None);
    assert_eq!(ip_ecn_egress(ECN_NORMAL, IPTOS_ECN_CE, IPTOS_ECN_ECT0), Some(IPTOS_ECN_CE));
    assert_eq!(ip_ecn_egress(ECN_NORMAL, IPTOS_ECN_ECT1, IPTOS_ECN_ECT0), Some(IPTOS_ECN_ECT1));
    assert_eq!(ip_ecn_egress(ECN_NORMAL, IPTOS_ECN_NOTECT, IPTOS_ECN_ECT0), Some(IPTOS_ECN_ECT0));
    assert_eq!(ip_ecn_egress(ECN_COMPATIBILITY, IPTOS_ECN_CE, IPTOS_ECN_NOTECT), Some(IPTOS_ECN_NOTECT));
}

#[test]
fn test_tclass_dscp_mapping_and_tcp_cc_constants() {
    assert_eq!(TCP_CC_ALGO_NONE, 0);
    assert_eq!(TCP_CC_ALGO_NEWRENO_INDEX, 1);
    assert_eq!(TCP_CC_ALGO_BACKGROUND_INDEX, 2);
    assert_eq!(TCP_CC_ALGO_CUBIC_INDEX, 3);
    assert_eq!(TCP_CC_ALGO_PRAGUE_INDEX, 4);
    assert_eq!(TCP_CC_ALGO_COUNT, 5);

    for tc in [SO_TC_BK_SYS, SO_TC_BK, SO_TC_BE, SO_TC_RD, SO_TC_OAM, SO_TC_AV, SO_TC_RV, SO_TC_VI, SO_TC_VO, SO_TC_CTL] {
        assert_eq!(dscp_to_tclass(tclass_to_dscp(tc)), tc);
    }
}

#[test]
fn test_pfloghdr_64_byte_roundtrip() {
    let mut ifname = [0u8; 16];
    ifname[..3].copy_from_slice(b"en0");
    let mut ruleset = [0u8; PFLOG_RULESET_NAME_SIZE];
    ruleset[..4].copy_from_slice(b"main");
    let hdr = PflogHeaderWire {
        length: PFLOG_REAL_HDRLEN as u8,
        af: 2,
        action: 1,
        reason: 0,
        ifname,
        ruleset,
        rulenr: 42,
        subrulenr: 0,
        uid: 501,
        pid: 1234,
        rule_uid: 0,
        rule_pid: 0,
        dir: 1,
    };
    let wire = hdr.encode();
    assert_eq!(wire.len(), PFLOG_HDRLEN);
    assert_eq!(PflogHeaderWire::decode(&wire), Some(hdr));
    assert_eq!(PflogHeaderWire::decode(&wire[..32]), None);
}
