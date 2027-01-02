//! Wave 20 Track 2 (Phase 113) integration tests verifying Darwin 25
//! (`xnu-12377.121.6`) parity for `AF_*`, `MSG_*`, `SCM_*`, `IP_*`, `IPV6_*`,
//! `TCP_*`, `TCPCI_FLAG_*`, `IFF_*`, `IFEF_*`, `IFXF_*`, `IFCAP_*`, and
//! `RTM_*`/`RTF_*`/`RTA_*` constants in `rxnu-net`.

use rxnu_net::*;

#[test]
fn darwin25_af_families_match_xnu_socket_h() {
    assert_eq!(AF_UNSPEC, 0);
    assert_eq!(AF_UNIX, 1);
    assert_eq!(AF_LOCAL, AF_UNIX);
    assert_eq!(AF_INET, 2);
    assert_eq!(AF_IMPLINK, 3);
    assert_eq!(AF_PUP, 4);
    assert_eq!(AF_CHAOS, 5);
    assert_eq!(AF_NS, 6);
    assert_eq!(AF_ISO, 7);
    assert_eq!(AF_OSI, AF_ISO);
    assert_eq!(AF_ECMA, 8);
    assert_eq!(AF_DATAKIT, 9);
    assert_eq!(AF_CCITT, 10);
    assert_eq!(AF_SNA, 11);
    assert_eq!(AF_DECNET, 12);
    assert_eq!(AF_DLI, 13);
    assert_eq!(AF_LAT, 14);
    assert_eq!(AF_HYLINK, 15);
    assert_eq!(AF_APPLETALK, 16);
    assert_eq!(AF_ROUTE, 17);
    assert_eq!(AF_LINK, 18);
    assert_eq!(AF_COIP, 20);
    assert_eq!(AF_CNT, 21);
    assert_eq!(AF_IPX, 23);
    assert_eq!(AF_SIP, 24);
    assert_eq!(AF_NDRV, 27);
    assert_eq!(AF_ISDN, 28);
    assert_eq!(AF_E164, AF_ISDN);
    assert_eq!(AF_INET6, 30);
    assert_eq!(AF_NATM, 31);
    assert_eq!(AF_SYSTEM, 32);
    assert_eq!(AF_NETBIOS, 33);
    assert_eq!(AF_PPP, 34);
    assert_eq!(AF_RESERVED_36, 36);
    assert_eq!(AF_IEEE80211, 37);
    assert_eq!(AF_UTUN, 38);
    assert_eq!(AF_VSOCK, 40);
    assert_eq!(AF_MAX, 41);
}

#[test]
fn darwin25_msg_and_scm_flags_match_xnu_socket_h() {
    assert_eq!(MSG_OOB, 0x0001);
    assert_eq!(MSG_PEEK, 0x0002);
    assert_eq!(MSG_DONTROUTE, 0x0004);
    assert_eq!(MSG_EOR, 0x0008);
    assert_eq!(MSG_TRUNC, 0x0010);
    assert_eq!(MSG_CTRUNC, 0x0020);
    assert_eq!(MSG_WAITALL, 0x0040);
    assert_eq!(MSG_DONTWAIT, 0x0080);
    assert_eq!(MSG_EOF, 0x0100);
    assert_eq!(MSG_WAITSTREAM, 0x0200);
    assert_eq!(MSG_FLUSH, 0x0400);
    assert_eq!(MSG_HOLD, 0x0800);
    assert_eq!(MSG_SEND, 0x1000);
    assert_eq!(MSG_HAVEMORE, 0x2000);
    assert_eq!(MSG_RCVMORE, 0x4000);
    assert_eq!(MSG_NEEDSA, 0x0001_0000);
    assert_eq!(MSG_NOSIGNAL, 0x0008_0000);
    assert_eq!(MSG_USEUPCALL as u32, 0x8000_0000);

    assert_eq!(SCM_RIGHTS, 0x0001);
    assert_eq!(SCM_TIMESTAMP, 0x0002);
    assert_eq!(SCM_CREDS, 0x0003);
    assert_eq!(SCM_TIMESTAMP_MONOTONIC, 0x0004);
    assert_eq!(SCM_TIMESTAMP_CONTINUOUS, 0x0007);
}

#[test]
fn darwin25_ip_ipv6_and_tcp_opts_match_xnu_headers() {
    assert_eq!(IPV6_UNICAST_HOPS, 4);
    assert_eq!(IPV6_MULTICAST_IF, 9);
    assert_eq!(IPV6_MULTICAST_HOPS, 10);
    assert_eq!(IPV6_V6ONLY, 27);
    assert_eq!(IPV6_RECVTCLASS, 35);
    assert_eq!(IPV6_TCLASS, 36);
    assert_eq!(IPV6_RECVHOPLIMIT, 37);
    assert_eq!(IPV6_PKTINFO, 46);
    assert_eq!(IPV6_HOPLIMIT, 47);
    assert_eq!(IPV6_RECVPKTINFO, 61);
    assert_eq!(IPV6_DONTFRAG, 62);
    assert_eq!(IPV6_BOUND_IF, 125);

    assert_eq!(TCP_INFO, 0x200);
    assert_eq!(TCP_NOTSENT_LOWAT, 0x201);
    assert_eq!(TCP_MEASURE_SND_BW, 0x202);
    assert_eq!(TCP_MEASURE_BW_BURST, 0x203);
    assert_eq!(TCP_PEER_PID, 0x204);
    assert_eq!(TCP_ADAPTIVE_READ_TIMEOUT, 0x205);
    assert_eq!(TCP_ADAPTIVE_WRITE_TIMEOUT, 0x207);
    assert_eq!(TCP_NOTIMEWAIT, 0x208);
    assert_eq!(TCP_DISABLE_BLACKHOLE_DETECTION, 0x209);
    assert_eq!(TCP_ECN_MODE, 0x210);
    assert_eq!(TCP_KEEPALIVE_OFFLOAD, 0x211);
    assert_eq!(TCP_NOTIFY_ACKNOWLEDGEMENT, 0x212);
    assert_eq!(TCP_RXT_MINIMUM_TIMEOUT, 0x215);
    assert_eq!(TCP_RXT_MINIMUM_TIMEOUT_LIMIT, 300);
    assert_eq!(TCP_FASTOPEN_FORCE_ENABLE, 0x218);
    assert_eq!(TCP_ENABLE_L4S, 0x21B);

    assert_eq!(ECN_MODE_DEFAULT, 0);
    assert_eq!(ECN_MODE_ENABLE, 1);
    assert_eq!(ECN_MODE_DISABLE, 2);

    assert_eq!(TCPCI_FLAG_LOSSRECOVERY, 0x0000_0001);
    assert_eq!(TCPCI_FLAG_REORDERING_DETECTED, 0x0000_0002);
    assert_eq!(TCPI_FLAG_LOSSRECOVERY, 0x01);
}

#[test]
fn darwin25_all_16_iff_flags_are_contiguous_powers_of_two() {
    let flags = [
        IFF_UP,
        IFF_BROADCAST,
        IFF_DEBUG,
        IFF_LOOPBACK,
        IFF_POINTOPOINT,
        IFF_NOTRAILERS,
        IFF_RUNNING,
        IFF_NOARP,
        IFF_PROMISC,
        IFF_ALLMULTI,
        IFF_OACTIVE,
        IFF_SIMPLEX,
        IFF_LINK0,
        IFF_LINK1,
        IFF_LINK2,
        IFF_MULTICAST,
    ];
    for (bit, &flag) in flags.iter().enumerate() {
        assert_eq!(flag, 1 << bit);
    }
    assert_eq!(IFF_ALTPHYS, IFF_LINK2);
    assert_eq!(LO0_IFF_FLAGS, 0x8049);
    assert_eq!(EN0_IFF_FLAGS, 0x8843);
}

#[test]
fn darwin25_ifef_ifxf_and_ifcap_flags_match_xnu_if_headers() {
    assert_eq!(IFEF_AUTOCONFIGURING, 0x0000_0001);
    assert_eq!(IFEF_ENQUEUE_MULTI, 0x0000_0002);
    assert_eq!(IFEF_DELAY_START, 0x0000_0004);
    assert_eq!(IFEF_PROBE_CONNECTIVITY, 0x0000_0008);
    assert_eq!(IFEF_ADV_REPORT, 0x0000_0010);
    assert_eq!(IFEF_IPV6_DISABLED, 0x0000_0020);
    assert_eq!(IFEF_ACCEPT_RTADV, 0x0000_0040);
    assert_eq!(IFEF_TXSTART, 0x0000_0080);
    assert_eq!(IFEF_RXPOLL, 0x0000_0100);
    assert_eq!(IFEF_VLAN, 0x0000_0200);
    assert_eq!(IFEF_BOND, 0x0000_0400);
    assert_eq!(IFEF_ARPLL, 0x0000_0800);
    assert_eq!(IFEF_CLAT46, 0x0000_1000);
    assert_eq!(IFEF_NOAUTOIPV6LL, 0x0000_2000);
    assert_eq!(IFEF_EXPENSIVE, 0x0000_4000);
    assert_eq!(IFEF_IPV4_ROUTER, 0x0000_8000);
    assert_eq!(IFEF_CLONE, 0x0001_0000);
    assert_eq!(IFEF_LOCALNET_PRIVATE, 0x0002_0000);
    assert_eq!(IFEF_SERVICE_TRIGGERED, IFEF_LOCALNET_PRIVATE);
    assert_eq!(IFEF_IPV6_ND6ALT, 0x0004_0000);
    assert_eq!(IFEF_RESTRICTED_RECV, 0x0008_0000);
    assert_eq!(IFEF_AWDL, 0x0010_0000);
    assert_eq!(IFEF_NOACKPRI, 0x0020_0000);
    assert_eq!(IFEF_AWDL_RESTRICTED, 0x0040_0000);
    assert_eq!(IFEF_2KCL, 0x0080_0000);
    assert_eq!(IFEF_SKYWALK_NATIVE, 0x0400_0000);
    assert_eq!(IFEF_3CA, 0x0800_0000);
    assert_eq!(IFEF_SENDLIST, 0x1000_0000);
    assert_eq!(IFEF_DIRECTLINK, 0x2000_0000);
    assert_eq!(IFEF_QOSMARKING_ENABLED, 0x4000_0000);
    assert_eq!(IFEF_UPDOWNCHANGE, 0x8000_0000);

    assert!(is_valid_ifef_mask(IFEF_AUTOCONFIGURING | IFEF_AWDL | IFEF_SKYWALK_NATIVE));
    assert!(!is_valid_ifef_mask(IFEF_UNUSED1));
    assert!(!is_valid_ifef_mask(IFEF_UNUSED2 | IFEF_EXPENSIVE));

    assert_eq!(IFXF_LOW_INTERNET_UL, 0x0000_0010);
    assert_eq!(IFXF_LOW_INTERNET_DL, 0x0000_0020);
    assert_eq!(IFXF_CONSTRAINED, 0x0000_0200);
    assert_eq!(IFXF_ULTRA_CONSTRAINED, 0x0000_8000);

    assert_eq!(IFCAP_HWCSUM, IFCAP_RXCSUM | IFCAP_TXCSUM);
    assert_eq!(IFCAP_TSO, IFCAP_TSO4 | IFCAP_TSO6);
    assert_eq!(IFCAP_VALID, 0x0000_FFFF);
}

#[test]
fn darwin25_rtm_rtf_rta_and_name_helper_match_xnu_route_h() {
    assert_eq!(RTM_VERSION, 5);
    assert_eq!(rtm_type_name(RTM_ADD), "RTM_ADD");
    assert_eq!(rtm_type_name(RTM_DELETE), "RTM_DELETE");
    assert_eq!(rtm_type_name(RTM_CHANGE), "RTM_CHANGE");
    assert_eq!(rtm_type_name(RTM_GET), "RTM_GET");
    assert_eq!(rtm_type_name(RTM_LOSING), "RTM_LOSING");
    assert_eq!(rtm_type_name(RTM_REDIRECT), "RTM_REDIRECT");
    assert_eq!(rtm_type_name(RTM_MISS), "RTM_MISS");
    assert_eq!(rtm_type_name(RTM_LOCK), "RTM_LOCK");
    assert_eq!(rtm_type_name(RTM_NEWADDR), "RTM_NEWADDR");
    assert_eq!(rtm_type_name(RTM_DELADDR), "RTM_DELADDR");
    assert_eq!(rtm_type_name(RTM_IFINFO), "RTM_IFINFO");
    assert_eq!(rtm_type_name(RTM_NEWMADDR), "RTM_NEWMADDR");
    assert_eq!(rtm_type_name(RTM_DELMADDR), "RTM_DELMADDR");
    assert_eq!(rtm_type_name(RTM_IFINFO2), "RTM_IFINFO2");
    assert_eq!(rtm_type_name(RTM_NEWMADDR2), "RTM_NEWMADDR2");
    assert_eq!(rtm_type_name(RTM_GET2), "RTM_GET2");
    assert_eq!(rtm_type_name(0x11), "UNKNOWN");
    assert_eq!(rtm_type_name(0xFF), "UNKNOWN");

    assert_eq!(RTF_REJECT, 0x0008);
    assert_eq!(RTF_DYNAMIC, 0x0010);
    assert_eq!(RTF_MODIFIED, 0x0020);
    assert_eq!(RTF_BLACKHOLE, 0x1000);
    assert_eq!(RTF_LLINFO, 0x0400);
    assert_eq!(RTF_LOCAL, 0x0020_0000);
    assert_eq!(RTF_BROADCAST, 0x0040_0000);
    assert_eq!(RTF_MULTICAST, 0x0080_0000);
    assert_eq!(RTF_IFSCOPE, 0x0100_0000);
    assert_eq!(RTF_ROUTER, 0x1000_0000);
    assert_eq!(RTF_GLOBAL, 0x4000_0000);

    assert_eq!(RTA_DST, 0x01);
    assert_eq!(RTA_GATEWAY, 0x02);
    assert_eq!(RTA_NETMASK, 0x04);
    assert_eq!(RTA_GENMASK, 0x08);
    assert_eq!(RTA_IFP, 0x10);
    assert_eq!(RTA_IFA, 0x20);
    assert_eq!(RTA_AUTHOR, 0x40);
    assert_eq!(RTA_BRD, 0x80);
}
