#![forbid(unsafe_code)]

use rxnu_net::ipsec6_ipcomp_gif6_scope6_darwin25::*;

#[test]
fn test_scope6_embed_recover_and_clear_roundtrip() {
    assert_eq!(SCOPE6_ID_MAX, 16);
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55];
    assert_eq!(in6_addr_scope(ll), IPV6_ADDR_SCOPE_LINKLOCAL);
    assert!(in6_uses_embedded_scope(ll));

    let embedded = in6_embedscope(ll, 0x0007);
    assert_eq!(&embedded[2..4], &[0x00, 0x07]);
    let (recovered, zone) = in6_recoverscope(embedded);
    assert_eq!(recovered, ll);
    assert_eq!(zone, 7);
    assert_eq!(in6_clearscope(embedded), ll);

    let mc_ll = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
    assert_eq!(in6_addr_scope(mc_ll), IPV6_ADDR_SCOPE_LINKLOCAL);
    let mc_emb = in6_embedscope(mc_ll, 12);
    assert_eq!(in6_recoverscope(mc_emb), (mc_ll, 12));

    let mc_if = [0xff, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
    assert_eq!(in6_addr_scope(mc_if), IPV6_ADDR_SCOPE_NODELOCAL);
    assert_eq!(in6_recoverscope(in6_embedscope(mc_if, 1)), (mc_if, 1));

    // Global address must not embed zone_id.
    let global = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(in6_addr_scope(global), IPV6_ADDR_SCOPE_GLOBAL);
    assert!(!in6_uses_embedded_scope(global));
    assert_eq!(in6_embedscope(global, 9), global);
    assert_eq!(in6_recoverscope(global), (global, 0));

    let mut tbl = Scope6IdTable::new();
    tbl.set_default(IPV6_ADDR_SCOPE_LINKLOCAL, 5);
    assert_eq!(tbl.get_default(IPV6_ADDR_SCOPE_LINKLOCAL), 5);
}

#[test]
fn test_ipcomp_header_codec_and_non_expansion_guard() {
    assert_eq!(IPPROTO_IPCOMP, 108);
    assert_eq!(IPCOMP_OUI, 1);
    assert_eq!(IPCOMP_DEFLATE, 2);
    assert_eq!(IPCOMP_LZS, 3);
    assert_eq!(IPCOMP_CPI_NEGOTIATE_MIN, 256);

    let hdr = IpcompHeaderWire {
        next_header: 6, // TCP
        flags: 0,
        cpi: IPCOMP_DEFLATE,
    };
    let enc = hdr.encode();
    assert_eq!(enc, [6, 0, 0, 2]);
    assert_eq!(IpcompHeaderWire::decode(&enc), Some(hdr));

    // Non-zero flags rejected.
    assert_eq!(IpcompHeaderWire::decode(&[6, 1, 0, 2]), None);

    // Below minimum payload threshold bypassed.
    assert_eq!(ipcomp_wrap_if_smaller(6, IPCOMP_DEFLATE, 32, &[1, 2, 3]), None);

    // Incompressible payload (4 + 100 >= 100) bypassed.
    assert_eq!(ipcomp_wrap_if_smaller(6, IPCOMP_DEFLATE, 100, &[0u8; 100]), None);
    assert_eq!(ipcomp_wrap_if_smaller(6, IPCOMP_DEFLATE, 100, &[0u8; 96]), None);

    // Compressible payload wrapped cleanly.
    let wrapped = ipcomp_wrap_if_smaller(17, 0x0123, 128, &[0xAA; 40]).expect("wrap ipcomp");
    assert_eq!(wrapped.len(), 44);
    assert_eq!(
        IpcompHeaderWire::decode(&wrapped),
        Some(IpcompHeaderWire { next_header: 17, flags: 0, cpi: 0x0123 })
    );
}

#[test]
fn test_in6_gif_ipv4_in_ipv6_encap_decap_and_ecn() {
    let outer_src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let outer_dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    let mut inner4 = [0u8; 20];
    inner4[0] = 0x45;
    inner4[1] = 0x02; // ECT(0)
    inner4[2..4].copy_from_slice(&20u16.to_be_bytes());
    inner4[8] = 64;
    inner4[9] = 17;

    let mut enc = in6_gif_encap(outer_src, outer_dst, &inner4, 0).expect("encap v4-in-v6");
    assert_eq!(enc[6], IPPROTO_IPV4);
    assert_eq!(enc[7], GIF_HLIM);
    assert_eq!(enc[0] >> 4, 6);

    // Simulate outer congestion CE (0b11) in IPv6 Traffic Class.
    enc[1] |= 0x30;
    let dec = in6_gif_decap(&enc, outer_src, outer_dst).expect("decap v4-in-v6");
    assert_eq!(dec.inner_proto, IPPROTO_IPV4);
    assert_eq!(dec.inner_ecn, 0x03);
    assert_eq!(dec.payload[1] & 0x03, 0x03);
}

#[test]
fn test_in6_gif_ipv6_in_ipv6_encap_decap() {
    let outer_src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    let outer_dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20];

    let mut inner6 = [0u8; 40];
    inner6[0] = 0x60;
    inner6[1] = 0x10; // ECT(1)
    inner6[6] = 6;
    inner6[7] = 64;

    let mut enc = in6_gif_encap(outer_src, outer_dst, &inner6, 48).expect("encap v6-in-v6");
    assert_eq!(enc[6], IPPROTO_IPV6);
    assert_eq!(enc[7], 48);

    enc[1] |= 0x30; // outer CE
    let dec = in6_gif_decap(&enc, outer_src, outer_dst).expect("decap v6-in-v6");
    assert_eq!(dec.inner_proto, IPPROTO_IPV6);
    assert_eq!(dec.inner_ecn, 0x03);
}

#[test]
fn test_in6_gif_anti_spoof_and_hop_limit_errors() {
    let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let spoof = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 99];

    let mut inner4 = [0u8; 20];
    inner4[0] = 0x45;
    let enc = in6_gif_encap(src, dst, &inner4, 10).unwrap();

    assert_eq!(in6_gif_decap(&enc, spoof, dst), Err(Gif6Error::SourceSpoofed));
    assert_eq!(in6_gif_decap(&enc, src, spoof), Err(Gif6Error::SourceSpoofed));

    let mut zero_hl = enc.clone();
    zero_hl[7] = 0;
    assert_eq!(in6_gif_decap(&zero_hl, src, dst), Err(Gif6Error::HopLimitExceeded));
}

#[test]
fn test_ipsec_spd_5tuple_priority_matching() {
    assert_eq!(IPSEC_POLICY_DISCARD, 0);
    assert_eq!(IPSEC_POLICY_IPSEC, 2);
    assert_eq!(IPSEC_POLICY_BYPASS, 4);
    assert_eq!(IPSEC_MODE_TUNNEL, 2);
    assert_eq!(IPSEC_DIR_INBOUND, 1);
    assert_eq!(IPSEC_DIR_OUTBOUND, 2);
    assert_eq!(IPSEC_LEVEL_REQUIRE, 2);

    let rules = [
        SpdRule {
            priority: 10,
            dir: IPSEC_DIR_OUTBOUND,
            proto: 0,
            src_prefix: [10, 0, 0, 0],
            src_prefix_len: 8,
            dst_prefix: [0, 0, 0, 0],
            dst_prefix_len: 0,
            src_port: 0,
            dst_port: 0,
            policy: IPSEC_POLICY_DISCARD,
            mode: IPSEC_MODE_ANY,
            level: IPSEC_LEVEL_DEFAULT,
        },
        SpdRule {
            priority: 50,
            dir: IPSEC_DIR_OUTBOUND,
            proto: 6, // TCP
            src_prefix: [10, 1, 0, 0],
            src_prefix_len: 16,
            dst_prefix: [192, 168, 10, 0],
            dst_prefix_len: 24,
            src_port: 0,
            dst_port: 443,
            policy: IPSEC_POLICY_IPSEC,
            mode: IPSEC_MODE_TUNNEL,
            level: IPSEC_LEVEL_REQUIRE,
        },
        SpdRule {
            priority: 100,
            dir: IPSEC_DIR_ANY,
            proto: 17, // UDP IKE
            src_prefix: [0, 0, 0, 0],
            src_prefix_len: 0,
            dst_prefix: [0, 0, 0, 0],
            dst_prefix_len: 0,
            src_port: 0,
            dst_port: 500,
            policy: IPSEC_POLICY_BYPASS,
            mode: IPSEC_MODE_ANY,
            level: IPSEC_LEVEL_DEFAULT,
        },
    ];

    let https_out = SpdPacketKey {
        dir: IPSEC_DIR_OUTBOUND,
        proto: 6,
        src_ip: [10, 1, 2, 3],
        dst_ip: [192, 168, 10, 50],
        src_port: 51234,
        dst_port: 443,
    };
    let m = spd_evaluate(&rules, &https_out).expect("match https rule");
    assert_eq!(m.policy, IPSEC_POLICY_IPSEC);
    assert_eq!(m.mode, IPSEC_MODE_TUNNEL);

    let ike_in = SpdPacketKey {
        dir: IPSEC_DIR_INBOUND,
        proto: 17,
        src_ip: [203, 0, 113, 1],
        dst_ip: [10, 1, 2, 3],
        src_port: 500,
        dst_port: 500,
    };
    assert_eq!(spd_evaluate(&rules, &ike_in).unwrap().policy, IPSEC_POLICY_BYPASS);

    let other_out = SpdPacketKey {
        dir: IPSEC_DIR_OUTBOUND,
        proto: 6,
        src_ip: [10, 99, 0, 1],
        dst_ip: [8, 8, 8, 8],
        src_port: 40000,
        dst_port: 80,
    };
    assert_eq!(spd_evaluate(&rules, &other_out).unwrap().policy, IPSEC_POLICY_DISCARD);
}

#[test]
fn test_esp_rijndael_sizing_constants() {
    assert_eq!(ESP_AES_BLOCK_SIZE, 16);
    assert_eq!(ESP_AES_CBC_IV_SIZE, 16);
    assert_eq!(ESP_AES_GCM_IV_SIZE, 8);
    assert_eq!(ESP_AES_GCM_ICV_SIZE, 16);
    assert_eq!(ESP_AES_KEY_128_BITS, 128);
    assert_eq!(ESP_AES_KEY_192_BITS, 192);
    assert_eq!(ESP_AES_KEY_256_BITS, 256);
}
