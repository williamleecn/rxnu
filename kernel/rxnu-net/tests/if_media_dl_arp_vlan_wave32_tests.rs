#![forbid(unsafe_code)]

use rxnu_net::if_media_dl_arp_vlan_darwin25::*;

#[test]
fn test_if_media_masks_and_word_codec() {
    assert_eq!(IFM_NMASK, 0x0000_00e0);
    assert_eq!(IFM_TMASK, 0x000f_001f);
    assert_eq!(IFM_IMASK, 0xf000_0000);
    assert_eq!(IFM_ISHIFT, 28);
    assert_eq!(IFM_OMASK, 0x0000_ff00);
    assert_eq!(IFM_GMASK, 0x0ff0_0000);
    assert_eq!(IFM_ETHER, 0x0000_0020);
    assert_eq!(IFM_IEEE80211, 0x0000_0080);
    assert_eq!(IFM_AVALID, 0x0000_0001);
    assert_eq!(IFM_ACTIVE, 0x0000_0002);

    let word = encode_ifm_word(IFM_ETHER, IFM_100G_CR4, IFM_FDX | IFM_FLOW, 3);
    assert_eq!(ifm_type(word), IFM_ETHER);
    assert_eq!(ifm_subtype(word), IFM_100G_CR4);
    assert_eq!(ifm_options(word), IFM_FDX | IFM_FLOW);
    assert_eq!(ifm_inst(word), 3);
    assert_eq!(ifm_ether_link_speed_mbps(word), Some(100_000));
}

#[test]
fn test_if_media_ethernet_speed_table() {
    let cases = [
        (IFM_10_T, 10),
        (IFM_100_TX, 100),
        (IFM_1000_T, 1_000),
        (IFM_2500_T, 2_500),
        (IFM_5000_T, 5_000),
        (IFM_10G_T, 10_000),
        (IFM_10G_SR, 10_000),
        (IFM_25G_SR, 25_000),
        (IFM_40G_CR4, 40_000),
        (IFM_100G_CR4, 100_000),
    ];
    for (sub, mbps) in cases {
        let w = encode_ifm_word(IFM_ETHER, sub, IFM_FDX, 0);
        assert_eq!(ifm_ether_link_speed_mbps(w), Some(mbps));
    }
    assert_eq!(
        ifm_ether_link_speed_mbps(encode_ifm_word(IFM_IEEE80211, IFM_AUTO, 0, 0)),
        None
    );
    assert_eq!(
        ifm_ether_link_speed_mbps(encode_ifm_word(IFM_ETHER, IFM_NONE, IFM_LOOP, 0)),
        None
    );
}

#[test]
fn test_sockaddr_dl_roundtrip() {
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let sdl = SockAddrDl::new(5, 6, b"en0", &mac).expect("valid sockaddr_dl");
    let wire = sdl.encode().expect("encode");
    assert_eq!(wire.len(), SOCKADDR_DL_MIN_LEN);
    assert_eq!(wire[0] as usize, wire.len());
    assert_eq!(wire[1], AF_LINK);
    assert_eq!(wire[5], 3);
    assert_eq!(wire[6], 6);

    let decoded = SockAddrDl::decode(&wire).expect("decode");
    assert_eq!(decoded.sdl_index, 5);
    assert_eq!(decoded.sdl_type, 6);
    assert_eq!(decoded.name, b"en0");
    assert_eq!(decoded.mac_addr(), Some(mac));

    // Reject wrong address family
    let mut bad = wire.clone();
    bad[1] = 2;
    assert_eq!(SockAddrDl::decode(&bad), None);
}

#[test]
fn test_ethernet_mac_classifiers_and_multicast_mapping() {
    assert!(mac_is_broadcast(&ETHER_BROADCAST_ADDR));
    assert!(mac_is_multicast(&ETHER_BROADCAST_ADDR));
    assert!(mac_is_locally_administered(&[0x02, 0, 0, 0, 0, 1]));
    assert!(!mac_is_multicast(&[0x02, 0, 0, 0, 0, 1]));

    let m4 = ipv4_multicast_mac([224, 0, 0, 251]);
    assert_eq!(m4, [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
    assert!(mac_is_multicast(&m4));

    let mut ip6 = [0u8; 16];
    ip6[0] = 0xff;
    ip6[1] = 0x02;
    ip6[12] = 0x01;
    ip6[15] = 0x02;
    let m6 = ipv6_multicast_mac(ip6);
    assert_eq!(m6, [0x33, 0x33, 0x01, 0x00, 0x00, 0x02]);
    assert!(mac_is_multicast(&m6));

    assert!(ether_is_valid_len(ETHER_MIN_LEN));
    assert!(ether_is_valid_len(ETHER_MAX_LEN));
    assert!(!ether_is_valid_len(ETHER_MIN_LEN - 1));
    assert!(!ether_is_valid_len(ETHER_MAX_LEN + 1));
}

#[test]
fn test_ethernet_and_8021q_vlan_codec() {
    let plain = EthernetHeaderWire {
        dst: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        src: [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
        vlan: None,
        ethertype: ETHERTYPE_IPV6,
    };
    let wire = plain.encode();
    assert_eq!(wire.len(), ETHER_HDR_LEN);
    let (dec, off) = EthernetHeaderWire::decode(&wire).expect("decode plain");
    assert_eq!(off, ETHER_HDR_LEN);
    assert_eq!(dec, plain);

    let tagged = EthernetHeaderWire {
        vlan: Some(VlanTci::new(5, true, 1234)),
        ethertype: ETHERTYPE_IP,
        ..plain
    };
    let vwire = tagged.encode();
    assert_eq!(vwire.len(), ETHER_VLAN_HDR_LEN);
    let (vdec, voff) = EthernetHeaderWire::decode(&vwire).expect("decode vlan");
    assert_eq!(voff, ETHER_VLAN_HDR_LEN);
    assert_eq!(vdec, tagged);
    assert_eq!(VlanTci::from_raw(VlanTci::new(5, true, 1234).to_raw()), VlanTci::new(5, true, 1234));
    assert_eq!(EthernetHeaderWire::decode(&vwire[..16]), None);
}

#[test]
fn test_arp_eth_ipv4_roundtrip_probe_gratuitous_and_reply() {
    assert_eq!(ATF_INUSE, 0x01);
    assert_eq!(ATF_COM, 0x02);
    assert_eq!(ATF_PERM, 0x04);
    assert_eq!(ATF_PUBL, 0x08);
    assert_eq!(ATF_USETRAILERS, 0x10);

    let req = ArpEthIpv4Packet {
        op: ARPOP_REQUEST,
        sha: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        spa: [10, 0, 0, 1],
        tha: [0; 6],
        tpa: [10, 0, 0, 2],
    };
    let raw = req.encode();
    assert_eq!(raw.len(), ArpEthIpv4Packet::WIRE_LEN);
    let dec = ArpEthIpv4Packet::decode(&raw).expect("decode arp req");
    assert_eq!(dec, req);
    assert!(!dec.is_probe());
    assert!(!dec.is_gratuitous());

    let our_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    assert_eq!(build_arp_reply_for_request(&dec, our_mac, [10, 0, 0, 9]), None);
    let reply = build_arp_reply_for_request(&dec, our_mac, [10, 0, 0, 2]).expect("reply");
    assert_eq!(reply.op, ARPOP_REPLY);
    assert_eq!(reply.sha, our_mac);
    assert_eq!(reply.spa, [10, 0, 0, 2]);
    assert_eq!(reply.tha, req.sha);
    assert_eq!(reply.tpa, req.spa);

    let probe = ArpEthIpv4Packet {
        spa: [0, 0, 0, 0],
        ..req
    };
    assert!(probe.is_probe());
    assert!(!probe.is_gratuitous());

    let garp = ArpEthIpv4Packet {
        tpa: [10, 0, 0, 1],
        ..req
    };
    assert!(garp.is_gratuitous());
    assert!(!garp.is_probe());
}
