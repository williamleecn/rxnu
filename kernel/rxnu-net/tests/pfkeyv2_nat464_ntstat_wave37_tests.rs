#![forbid(unsafe_code)]

use rxnu_net::pfkeyv2_nat464_ntstat_darwin25::*;

fn build_ipv4_packet(src: [u8; 4], dst: [u8; 4], proto: u8, ttl: u8, l4: &[u8]) -> Vec<u8> {
    let total = (20 + l4.len()) as u16;
    let mut hdr = [0u8; 20];
    hdr[0] = 0x45;
    hdr[2..4].copy_from_slice(&total.to_be_bytes());
    hdr[6] = 0x40;
    hdr[8] = ttl;
    hdr[9] = proto;
    hdr[12..16].copy_from_slice(&src);
    hdr[16..20].copy_from_slice(&dst);
    let cksum = internet_checksum_rfc1071(&hdr);
    hdr[10..12].copy_from_slice(&cksum.to_be_bytes());
    let mut pkt = Vec::with_capacity(total as usize);
    pkt.extend_from_slice(&hdr);
    pkt.extend_from_slice(l4);
    pkt
}

#[test]
fn test_pfkeyv2_sadb_add_multi_ext_roundtrip() {
    let pkt = SadbPacketWire {
        msg: SadbMsgWire {
            version: PF_KEY_V2,
            msg_type: SADB_ADD,
            errno: 0,
            satype: SADB_SATYPE_ESP,
            reserved: 0,
            seq: 42,
            pid: 1337,
        },
        exts: vec![
            SadbExtWire::Sa {
                spi: 0xDEAD_BEEF,
                replay: 32,
                state: SADB_SASTATE_MATURE,
                auth: SADB_X_AALG_SHA2_256,
                encrypt: SADB_X_EALG_AESCBC,
                flags: SADB_SAFLAGS_PFS,
            },
            SadbExtWire::Lifetime {
                ext_type: SADB_EXT_LIFETIME_HARD,
                allocations: 0,
                bytes: 1_048_576,
                addtime: 3600,
                usetime: 1800,
            },
            SadbExtWire::Address {
                ext_type: SADB_EXT_ADDRESS_SRC,
                proto: 0,
                prefixlen: 32,
                sockaddr: vec![16, 2, 0, 0, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            },
            SadbExtWire::Key {
                ext_type: SADB_EXT_KEY_ENCRYPT,
                bits: 128,
                material: (0u8..16).collect(),
            },
            SadbExtWire::XPolicy {
                policy_type: 2,
                dir: 2,
                id: 99,
                requests: vec![16, 0, 50, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            },
            SadbExtWire::XSa2 {
                mode: 2,
                alwaysexpire: 1,
                flags: 0,
                sequence: 7,
                reqid: 1001,
            },
        ],
    };

    let wire = pkt.encode();
    assert_eq!(wire.len() % 8, 0);
    assert_eq!(wire[0], PF_KEY_V2);
    assert_eq!(wire[1], SADB_ADD);
    let decoded = SadbPacketWire::decode(&wire).expect("decode SADB_ADD");
    assert_eq!(decoded, pkt);
}

#[test]
fn test_pfkeyv2_getspi_and_error_checks() {
    let pkt = SadbPacketWire {
        msg: SadbMsgWire {
            version: PF_KEY_V2,
            msg_type: SADB_GETSPI,
            satype: SADB_SATYPE_AH,
            seq: 5,
            pid: 222,
            ..Default::default()
        },
        exts: vec![
            SadbExtWire::SpiRange {
                min: 0x1000,
                max: 0x2000,
            },
            SadbExtWire::Raw {
                ext_type: SADB_EXT_SESSION_ID,
                payload: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            },
        ],
    };
    let wire = pkt.encode();
    assert_eq!(wire.len() % 8, 0);
    let dec = SadbPacketWire::decode(&wire).expect("decode SADB_GETSPI");
    assert_eq!(dec.msg, pkt.msg);
    assert_eq!(dec.exts[0], pkt.exts[0]);

    let mut bad_ver = wire.clone();
    bad_ver[0] = 1;
    assert_eq!(SadbPacketWire::decode(&bad_ver), Err(Wave37WireError::InvalidVersion));
    assert_eq!(SadbPacketWire::decode(&wire[..8]), Err(Wave37WireError::Truncated));
}

#[test]
fn test_clat_predicates_and_rfc6052_all_prefix_lengths() {
    assert!(!clat46_needed([127, 0, 0, 1]));
    assert!(!clat46_needed([169, 254, 1, 2]));
    assert!(!clat46_needed([224, 0, 0, 251]));
    assert!(!clat46_needed([255, 255, 255, 255]));
    assert!(clat46_needed([192, 0, 2, 33]));

    let mut lo6 = [0u8; 16];
    lo6[15] = 1;
    assert!(!clat64_needed(lo6));
    assert!(!clat64_needed([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    assert!(!clat64_needed([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    assert!(clat64_needed([0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 33]));

    let v4 = [192, 0, 2, 33];
    let pfx = [0x20, 0x01, 0x0d, 0xb8, 0x01, 0x22, 0x03, 0x44, 0x00, 0x00, 0x00, 0x00];
    for plen in [
        Nat64PrefixLen::L32,
        Nat64PrefixLen::L40,
        Nat64PrefixLen::L48,
        Nat64PrefixLen::L56,
        Nat64PrefixLen::L64,
        Nat64PrefixLen::L96,
    ] {
        let v6 = rfc6052_synthesize_ipv6(pfx, plen, v4);
        if plen != Nat64PrefixLen::L32 && plen != Nat64PrefixLen::L96 {
            assert_eq!(v6[8], 0, "RFC 6052 u-octet must be 0 for {plen:?}");
        }
        assert_eq!(rfc6052_extract_ipv4(v6, plen), v4);
    }

    let wkp_v6 = rfc6052_synthesize_ipv6(NAT64_WKP, Nat64PrefixLen::L96, v4);
    assert_eq!(&wkp_v6[0..4], &[0x00, 0x64, 0xff, 0x9b]);
    assert_eq!(&wkp_v6[12..16], &v4);
}

#[test]
fn test_rfc6145_icmpv4_echo_roundtrip_translation() {
    let mut icmp4 = vec![8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, b'p', b'i', b'n', b'g'];
    let c4 = internet_checksum_rfc1071(&icmp4);
    icmp4[2..4].copy_from_slice(&c4.to_be_bytes());
    let src4 = [192, 0, 2, 10];
    let dst4 = [198, 51, 100, 20];
    let ip4 = build_ipv4_packet(src4, dst4, 1, 64, &icmp4);

    let src6 = rfc6052_synthesize_ipv6(NAT64_WKP, Nat64PrefixLen::L96, src4);
    let dst6 = rfc6052_synthesize_ipv6(NAT64_WKP, Nat64PrefixLen::L96, dst4);
    let ip6 = translate_ipv4_to_ipv6(&ip4, src6, dst6).expect("nat46 icmp");
    assert_eq!(ip6[0] >> 4, 6);
    assert_eq!(ip6[6], 58); // ICMPv6
    assert_eq!(ip6[40], 128); // Echo Request

    // Verify ICMPv6 checksum over pseudo-header + payload is 0.
    let mut pseudo6 = Vec::new();
    pseudo6.extend_from_slice(&src6);
    pseudo6.extend_from_slice(&dst6);
    pseudo6.extend_from_slice(&(ip6[40..].len() as u32).to_be_bytes());
    pseudo6.extend_from_slice(&[0, 0, 0, 58]);
    pseudo6.extend_from_slice(&ip6[40..]);
    assert_eq!(internet_checksum_rfc1071(&pseudo6), 0);

    // Translate back to IPv4 ICMPv4.
    let ip4_back = translate_ipv6_to_ipv4(&ip6, src4, dst4).expect("nat64 icmp");
    assert_eq!(ip4_back[0], 0x45);
    assert_eq!(ip4_back[9], 1);
    assert_eq!(ip4_back[20], 8);
    assert_eq!(internet_checksum_rfc1071(&ip4_back[0..20]), 0);
    assert_eq!(internet_checksum_rfc1071(&ip4_back[20..]), 0);
}

#[test]
fn test_rfc6145_udp_nat46_nat64_valid_checksums() {
    let mut udp = vec![0x30, 0x39, 0x00, 0x35, 0x00, 0x0C, 0x00, 0x00, b'd', b'n', b's', b'!'];
    let src4 = [10, 0, 0, 2];
    let dst4 = [8, 8, 8, 8];
    udp[6..8].copy_from_slice(&[0, 0]);
    let ip4 = build_ipv4_packet(src4, dst4, 17, 63, &udp);
    let src6 = rfc6052_synthesize_ipv6(NAT64_WKP, Nat64PrefixLen::L96, src4);
    let dst6 = rfc6052_synthesize_ipv6(NAT64_WKP, Nat64PrefixLen::L96, dst4);

    let ip6 = translate_ipv4_to_ipv6(&ip4, src6, dst6).expect("nat46 udp");
    assert_eq!(ip6[6], 17);
    let mut p6 = Vec::new();
    p6.extend_from_slice(&src6);
    p6.extend_from_slice(&dst6);
    p6.extend_from_slice(&(ip6[40..].len() as u32).to_be_bytes());
    p6.extend_from_slice(&[0, 0, 0, 17]);
    p6.extend_from_slice(&ip6[40..]);
    assert_eq!(internet_checksum_rfc1071(&p6), 0);

    let ip4_back = translate_ipv6_to_ipv4(&ip6, src4, dst4).expect("nat64 udp");
    assert_eq!(ip4_back[9], 17);
    assert_eq!(internet_checksum_rfc1071(&ip4_back[0..20]), 0);
    let mut p4 = Vec::new();
    p4.extend_from_slice(&src4);
    p4.extend_from_slice(&dst4);
    p4.extend_from_slice(&[0, 17]);
    p4.extend_from_slice(&(ip4_back[20..].len() as u16).to_be_bytes());
    p4.extend_from_slice(&ip4_back[20..]);
    assert_eq!(internet_checksum_rfc1071(&p4), 0);
}

#[test]
fn test_rfc6145_tcp_nat46_nat64_valid_checksums() {
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&44321u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[12] = 0x50; // data offset = 5
    tcp[13] = 0x02; // SYN
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    let src4 = [192, 0, 2, 5];
    let dst4 = [203, 0, 113, 9];
    let ip4 = build_ipv4_packet(src4, dst4, 6, 64, &tcp);
    let src6 = rfc6052_synthesize_ipv6(NAT64_WKP, Nat64PrefixLen::L96, src4);
    let dst6 = rfc6052_synthesize_ipv6(NAT64_WKP, Nat64PrefixLen::L96, dst4);

    let ip6 = translate_ipv4_to_ipv6(&ip4, src6, dst6).expect("nat46 tcp");
    assert_eq!(ip6[6], 6);
    let ip4_back = translate_ipv6_to_ipv4(&ip6, src4, dst4).expect("nat64 tcp");
    assert_eq!(ip4_back[9], 6);
    assert_eq!(internet_checksum_rfc1071(&ip4_back[0..20]), 0);
    let mut p4 = Vec::new();
    p4.extend_from_slice(&src4);
    p4.extend_from_slice(&dst4);
    p4.extend_from_slice(&[0, 6]);
    p4.extend_from_slice(&(ip4_back[20..].len() as u16).to_be_bytes());
    p4.extend_from_slice(&ip4_back[20..]);
    assert_eq!(internet_checksum_rfc1071(&p4), 0);
}

#[test]
fn test_ntstat_rev9_header_and_112b_counts_roundtrip() {
    assert_eq!(NET_STAT_CONTROL_NAME, "com.apple.network.statistics");
    assert_eq!(NSTAT_REVISION, 9);
    assert_eq!(NSTAT_PROVIDER_ROUTE, 1);
    assert_eq!(NSTAT_PROVIDER_TCP_KERNEL, 2);
    assert_eq!(NSTAT_PROVIDER_SYSINFO, 7);
    assert_eq!(NSTAT_PROVIDER_QUIC_USERLAND, 8);
    assert_eq!(NSTAT_PROVIDER_CONN_USERLAND, 9);
    assert_eq!(NSTAT_PROVIDER_UDP_SUBFLOW, 10);
    assert_eq!(NSTAT_MSG_TYPE_ADD_SRC, 1001);
    assert_eq!(NSTAT_MSG_TYPE_SRC_COUNTS, 10004);
    assert_eq!(NSTAT_MSG_TYPE_SRC_EXTENDED_DETAILS, 10009);
    assert_eq!(NSTAT_EVENT_SRC_PREV_EVENT_DISCARDED, 0x8000_0000);
    assert_eq!(NSTAT_MSG_HDR_SIZE, 16);
    assert_eq!(NSTAT_COUNTS_SIZE, 112);

    let hdr = NstatMsgHdrWire {
        context: 0x0102_0304_0506_0708,
        msg_type: NSTAT_MSG_TYPE_SRC_COUNTS,
        length: (NSTAT_MSG_HDR_SIZE + NSTAT_COUNTS_SIZE) as u16,
        flags: 0,
    };
    assert_eq!(NstatMsgHdrWire::decode(&hdr.encode()).unwrap(), hdr);

    let counts = NstatCountsWire {
        rxpackets: 100,
        rxbytes: 65_536,
        txpackets: 80,
        txbytes: 32_768,
        cell_rxbytes: 1000,
        cell_txbytes: 500,
        wifi_rxbytes: 60_000,
        wifi_txbytes: 30_000,
        wired_rxbytes: 4_536,
        wired_txbytes: 2_268,
        rxduplicatebytes: 128,
        rxoutoforderbytes: 256,
        txretransmit: 512,
        connectattempts: 3,
        connectsuccesses: 3,
        min_rtt: 12,
        avg_rtt: 24,
        var_rtt: 6,
    };
    let enc = counts.encode();
    assert_eq!(enc.len(), 112);
    assert_eq!(NstatCountsWire::decode(&enc).unwrap(), counts);
}
