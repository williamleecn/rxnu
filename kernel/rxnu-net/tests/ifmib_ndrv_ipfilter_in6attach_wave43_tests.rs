#![forbid(unsafe_code)]

use rxnu_net::ifmib_ndrv_ipfilter_in6attach_darwin25::*;

#[test]
fn ifnet_offload_negotiation_and_lifecycle() {
    let hw = IFNET_CSUM_IP | IFNET_CSUM_TCP | IFNET_CSUM_UDP | IFNET_TSO_IPV4 | IFNET_TSO_IPV6 | IFNET_LRO;
    let mut iface = IfnetDescriptor::new("en0", IFNET_FAMILY_ETHERNET, IFNET_SUBFAMILY_DEFAULT, hw, 1500, 68, 9000);
    let eff = iface.negotiate_offload(IFNET_CSUM_IP | IFNET_CSUM_TCP | IFNET_TSO_IPV4 | IFNET_TSO_IPV6 | IFNET_LRO);
    assert_eq!(eff, IFNET_CSUM_IP | IFNET_CSUM_TCP | IFNET_TSO_IPV4 | IFNET_LRO);
    assert!(iface.set_mtu(9000).is_ok());
    assert_eq!(iface.set_mtu(9001), Err(IfnetKpiError::InvalidMtu));
    assert_eq!(iface.add_promisc(), 1);
    assert_eq!(iface.add_promisc(), 2);
    assert_ne!(iface.flags & IFF_PROMISC, 0);
    assert_eq!(iface.remove_promisc(), Ok(1));
    assert_eq!(iface.remove_promisc(), Ok(0));
    assert_eq!(iface.flags & IFF_PROMISC, 0);
    assert_eq!(iface.remove_promisc(), Err(IfnetKpiError::NotPromiscuous));
}

#[test]
fn ifmib_encode_decode_and_sysctl_query() {
    let mut name = [0u8; IFNAMSIZ];
    name[..3].copy_from_slice(b"en0");
    let mib_entry = IfMibData {
        ifmd_name: name,
        ifmd_pcount: 1,
        ifmd_flags: IFF_UP | IFF_PROMISC,
        ifmd_snd_len: 4,
        ifmd_snd_maxlen: 128,
        ifmd_snd_drops: 2,
        ifmd_filler: [0; 4],
        ifmd_data: IfData64 {
            ifi_mtu: 1500,
            ifi_baudrate: 10_000_000_000,
            ifi_ipackets: 123_456_789,
            ifi_opackets: 98_765_432,
            ifi_ibytes: 9_999_888_777,
            ifi_obytes: 5_555_444_333,
            ..IfData64::default()
        },
    };
    let enc = mib_entry.encode();
    assert_eq!(enc.len(), IFMIB_ENCODED_LEN);
    let dec = IfMibData::decode(&enc).expect("decode ifmibdata");
    assert_eq!(dec, mib_entry);
    let count_raw = query_ifmib_sysctl(&[NETLINK_GENERIC, IFMIB_SYSTEM, IFMIB_IFCOUNT], &[mib_entry]).unwrap();
    assert_eq!(u32::from_le_bytes(count_raw.try_into().unwrap()), 1);
    let general_raw = query_ifmib_sysctl(&[NETLINK_GENERIC, IFMIB_IFDATA, 1, IFDATA_GENERAL], &[mib_entry]).unwrap();
    assert_eq!(general_raw, enc);
    let link_raw = query_ifmib_sysctl(&[NETLINK_GENERIC, IFMIB_IFDATA, 1, IFDATA_LINKSPECIFIC], &[mib_entry]).unwrap();
    assert_eq!(u64::from_le_bytes(link_raw.try_into().unwrap()), 10_000_000_000);
}

#[test]
fn ndrv_demux_ethertype_sap_snap_and_multicast() {
    let mut table = NdrvDemuxTable::new();
    let descs = [
        NdrvDemuxDesc::EtherType(0x888E),
        NdrvDemuxDesc::Sap([0xAA, 0xAA, 0x03]),
        NdrvDemuxDesc::Snap([0x08, 0x00, 0x07, 0x80, 0x9B]),
    ];
    table.set_spec(7, NDRV_PROTOCOL_DESC_VERS, &descs).unwrap();
    assert_eq!(table.match_ethertype(0x888E), Some(7));
    assert_eq!(table.match_sap([0xAA, 0xAA, 0x03]), Some(7));
    assert_eq!(table.match_snap([0x08, 0x00, 0x07, 0x80, 0x9B]), Some(7));
    assert_eq!(table.match_ethertype(0x0800), None);
    let mcast = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x03];
    assert_eq!(table.add_multicast(7, mcast), 1);
    assert_eq!(table.add_multicast(9, mcast), 2);
    assert_eq!(table.del_multicast(7, mcast), Ok(1));
    assert_eq!(table.del_multicast(9, mcast), Ok(0));
    table.del_spec(7);
    assert_eq!(table.match_ethertype(0x888E), None);
}

#[test]
fn ipfilter_tcp_rewrite_incremental_checksum() {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    let src = [10, 0, 0, 1];
    let dst = [10, 0, 0, 2];
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    let ip_csum = ones_complement_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&1234u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
    let tcp_csum = l4_checksum_ipv4(src, dst, 6, &pkt[20..40]);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());

    let mut chain = IpFilterChain::new();
    let fid = chain.add_v4(
        IpFilterVerdict::Pass,
        Some(IpFilterRewriteV4 {
            new_src_ip: Some([192, 168, 1, 10]),
            new_dst_ip: Some([93, 184, 216, 34]),
            new_src_port: Some(54321),
            new_dst_port: Some(443),
        }),
    );
    assert_eq!(chain.apply_v4(&mut pkt), Ok(IpFilterVerdict::Pass));
    assert_eq!(ones_complement_checksum(&pkt[0..20]), 0);
    assert_eq!(l4_checksum_ipv4([192, 168, 1, 10], [93, 184, 216, 34], 6, &pkt[20..40]), 0);
    assert!(chain.remove(fid));
    assert_eq!(chain.detach_count, 1);
}

#[test]
fn ipfilter_udp_zero_checksum_preserved() {
    let mut pkt = vec![0u8; 28];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&[10, 1, 1, 1]);
    pkt[16..20].copy_from_slice(&[10, 1, 1, 2]);
    let ip_csum = ones_complement_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    let mut chain = IpFilterChain::new();
    chain.add_v4(
        IpFilterVerdict::Pass,
        Some(IpFilterRewriteV4 {
            new_src_ip: Some([10, 9, 9, 9]),
            new_dst_ip: None,
            new_src_port: Some(9999),
            new_dst_port: None,
        }),
    );
    assert_eq!(chain.apply_v4(&mut pkt), Ok(IpFilterVerdict::Pass));
    assert_eq!(ones_complement_checksum(&pkt[0..20]), 0);
    assert_eq!(u16::from_be_bytes([pkt[26], pkt[27]]), 0);
}

#[test]
fn ipfilter_v6_drop_and_justreturn() {
    let mut chain = IpFilterChain::new();
    let f1 = chain.add_v6(IpFilterVerdict::JustReturn);
    let pkt = vec![0x60u8; 40];
    assert_eq!(chain.apply_v6(&pkt), Ok(IpFilterVerdict::JustReturn));
    assert!(chain.remove(f1));
    chain.add_v6(IpFilterVerdict::Drop);
    assert_eq!(chain.apply_v6(&pkt), Ok(IpFilterVerdict::Drop));
    assert_eq!(chain.apply_v6(&[0x60; 20]), Err(IfnetKpiError::PacketTooShort));
}

#[test]
fn in6_ifattach_modified_eui64_and_dad_collision() {
    let mac = [0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E];
    let ll = link_local_from_mac(mac);
    assert_eq!(
        ll,
        [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x1A, 0x2B, 0xFF, 0xFE, 0x3C, 0x4D, 0x5E]
    );
    let mut st = In6IfAttachState::from_mac(mac);
    assert_eq!(st.dad_state, In6DadState::Tentative);
    assert!(!st.is_usable());
    st.record_dad_collision();
    assert_eq!(st.dad_collisions, 1);
    assert_eq!(st.dad_state, In6DadState::Duplicated);
    assert!(!st.is_usable());
    let mut clean = In6IfAttachState::from_mac([0x02, 0x00, 0x5E, 0x10, 0x00, 0x01]);
    assert_eq!(clean.link_local[8], 0x00);
    clean.complete_dad();
    assert!(clean.is_usable());
}
