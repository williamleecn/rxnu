#![forbid(unsafe_code)]

use rxnu_net::dhcpv4_flow_divert_darwin25::*;

#[test]
fn test_bootp_header_and_dhcp_builder_iter_roundtrip() {
    let hdr = BootpFixedHeaderWire::new_request(0x3903_f326, [0x02, 0x11, 0x22, 0x33, 0x44, 0x55], true);
    let mut builder = DhcpPacketBuilder::new(&hdr);
    builder.push_msg_type(DHCPDISCOVER);
    assert!(builder.push_option(DHCPOPT_HOST_NAME, b"rxnu-host"));
    assert!(builder.push_option(DHCPOPT_PARAM_REQ_LIST, &[DHCPOPT_SUBNET_MASK, DHCPOPT_ROUTER, DHCPOPT_DNS_SERVERS]));
    assert!(!builder.push_option(DHCPOPT_END, &[]));
    let pkt = builder.finish();

    let dec_hdr = BootpFixedHeaderWire::decode(&pkt).expect("decode bootp hdr");
    assert_eq!(dec_hdr, hdr);
    assert_eq!(dec_hdr.op, BOOTREQUEST);
    assert_eq!(dec_hdr.htype, HTYPE_ETHER);
    assert_eq!(dec_hdr.flags, DHCP_FLAGS_BROADCAST);
    assert_eq!(DHCP_SERVER_PORT, 67);
    assert_eq!(DHCP_CLIENT_PORT, 68);

    let opts: Vec<(u8, &[u8])> =
        DhcpOptionIter::from_options_with_cookie(&pkt[BootpFixedHeaderWire::WIRE_LEN..])
            .expect("valid magic cookie")
            .collect();
    assert_eq!(opts.len(), 3);
    assert_eq!(opts[0], (DHCPOPT_MSG_TYPE, &[DHCPDISCOVER][..]));
    assert_eq!(opts[1], (DHCPOPT_HOST_NAME, b"rxnu-host".as_slice()));
    assert_eq!(
        opts[2],
        (DHCPOPT_PARAM_REQ_LIST, &[DHCPOPT_SUBNET_MASK, DHCPOPT_ROUTER, DHCPOPT_DNS_SERVERS][..])
    );
}

#[test]
fn test_dhcp_rfc3442_classless_static_routes() {
    let routes = [
        ClasslessStaticRoute {
            prefix_len: 0,
            network: [0, 0, 0, 0],
            gateway: [192, 168, 1, 1],
        },
        ClasslessStaticRoute {
            prefix_len: 24,
            network: [10, 20, 30, 0],
            gateway: [192, 168, 1, 254],
        },
        ClasslessStaticRoute {
            prefix_len: 32,
            network: [172, 16, 0, 9],
            gateway: [192, 168, 1, 2],
        },
    ];
    let enc = encode_classless_static_routes(&routes).expect("encode rfc3442");
    assert_eq!(enc.len(), (1 + 0 + 4) + (1 + 3 + 4) + (1 + 4 + 4));
    let dec = decode_classless_static_routes(&enc).expect("decode rfc3442");
    assert_eq!(dec, routes);
    assert_eq!(decode_classless_static_routes(&[33, 1, 2, 3, 4]), None);
    assert_eq!(decode_classless_static_routes(&[24, 10, 20]), None);
}

#[test]
fn test_dhcp_option_iter_handles_pad_and_truncation() {
    let mut raw = DHCP_MAGIC_COOKIE.to_vec();
    raw.extend_from_slice(&[DHCPOPT_PAD, DHCPOPT_PAD, DHCPOPT_MSG_TYPE, 1, DHCPACK, DHCPOPT_END, 1, 4, 0, 0, 0, 0]);
    let opts: Vec<(u8, &[u8])> = DhcpOptionIter::from_options_with_cookie(&raw).unwrap().collect();
    assert_eq!(opts, vec![(DHCPOPT_MSG_TYPE, &[DHCPACK][..])]);
    assert!(DhcpOptionIter::from_options_with_cookie(&[1, 2, 3, 4]).is_none());

    let mut trunc = DHCP_MAGIC_COOKIE.to_vec();
    trunc.extend_from_slice(&[DHCPOPT_SUBNET_MASK, 4, 255, 255]);
    assert_eq!(DhcpOptionIter::from_options_with_cookie(&trunc).unwrap().next(), None);
}

#[test]
fn test_flow_divert_packet_header_and_tlv_roundtrip() {
    assert_eq!(FLOW_DIVERT_CONTROL_NAME, "com.apple.flow-divert");
    assert_eq!(FLOW_DIVERT_TLV_LENGTH_UINT32, 1);
    assert_eq!(FLOW_DIVERT_PKT_CONNECT, 1);
    assert_eq!(FLOW_DIVERT_PKT_APP_MAP_CREATE, 9);
    assert_eq!(FLOW_DIVERT_PKT_CFIL_VERDICT, 12);
    assert_eq!(FLOW_DIVERT_TLV_CFIL_VERDICT, 41);

    let hdr = FlowDivertPacketHeader {
        packet_type: FLOW_DIVERT_PKT_CONNECT,
        conn_id: 0x0102_0304,
    };
    let mut frame = hdr.encode().to_vec();
    assert!(flow_divert_append_tlv(&mut frame, FLOW_DIVERT_TLV_TARGET_HOSTNAME, b"example.com"));
    assert!(flow_divert_append_tlv(&mut frame, FLOW_DIVERT_TLV_TARGET_PORT, &443u16.to_be_bytes()));

    let dec_hdr = FlowDivertPacketHeader::decode(&frame).expect("decode flow divert hdr");
    assert_eq!(dec_hdr, hdr);

    let rest = &frame[FlowDivertPacketHeader::WIRE_LEN..];
    let (t1, v1, off1) = flow_divert_decode_tlv(rest).expect("tlv1");
    assert_eq!(t1, FLOW_DIVERT_TLV_TARGET_HOSTNAME);
    assert_eq!(v1, b"example.com");
    let (t2, v2, off2) = flow_divert_decode_tlv(&rest[off1..]).expect("tlv2");
    assert_eq!(t2, FLOW_DIVERT_TLV_TARGET_PORT);
    assert_eq!(v2, &443u16.to_be_bytes());
    assert_eq!(off1 + off2, rest.len());
    assert_eq!(flow_divert_decode_tlv(&rest[..3]), None);
}

#[test]
fn test_flowadv_codes_match_darwin25() {
    assert_eq!(FADV_SUCCESS, 0);
    assert_eq!(FADV_FLOW_CONTROLLED, 1);
    assert_eq!(FADV_SUSPENDED, 2);
    assert_eq!(FADV_CONGESTED, 3);
}

#[test]
fn test_net_flowhash_v4_and_v6_symmetry_and_nonzero() {
    let fwd = net_flowhash_v4(6, [10, 0, 0, 1], [10, 0, 0, 2], 12345, 443, true);
    let rev = net_flowhash_v4(6, [10, 0, 0, 2], [10, 0, 0, 1], 443, 12345, true);
    assert_eq!(fwd, rev);
    assert_ne!(fwd, 0);

    let d_fwd = net_flowhash_v4(6, [10, 0, 0, 1], [10, 0, 0, 2], 12345, 443, false);
    let d_rev = net_flowhash_v4(6, [10, 0, 0, 2], [10, 0, 0, 1], 443, 12345, false);
    assert_ne!(d_fwd, d_rev);
    assert_ne!(d_fwd, 0);

    let a6 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let b6 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let h6_fwd = net_flowhash_v6(17, a6, b6, 5353, 5353, true);
    let h6_rev = net_flowhash_v6(17, b6, a6, 5353, 5353, true);
    assert_eq!(h6_fwd, h6_rev);
    assert_ne!(h6_fwd, 0);
}
