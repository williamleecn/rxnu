#![forbid(unsafe_code)]

//! Wave 23 Track 2 (Phase 134) Integration Tests — Darwin 25 (`xnu-12377.121.6`)
//! `IPPROTO_*`, `IPV6_*`, `ICMP6_*`/`MLD_*`/`ND_*`, `RTM_*`/`RTF_*`/`RTA_*`/`RTAX_*`,
//! `BPF_*`/`DLT_*`, and LP64 `BIOC*` ioctl parity + live `NetStack` IPv6 loopback &
//! socket option roundtrip.

use rxnu_net::*;

const fn darwin_ioc(dir: u64, group: u8, num: u64, size: u64) -> u64 {
    dir | ((size & 0x1FFF) << 16) | ((group as u64) << 8) | num
}

const IOC_VOID: u64 = 0x2000_0000;
const IOC_OUT: u64 = 0x4000_0000;
const IOC_IN: u64 = 0x8000_0000;
const IOC_INOUT: u64 = IOC_IN | IOC_OUT;

#[test]
fn wave23_ipproto_darwin25_constants_parity() {
    assert_eq!(IPPROTO_IP, 0);
    assert_eq!(IPPROTO_HOPOPTS, 0);
    assert_eq!(IPPROTO_ICMP, 1);
    assert_eq!(IPPROTO_IGMP, 2);
    assert_eq!(IPPROTO_IPV4, 4);
    assert_eq!(IPPROTO_TCP, 6);
    assert_eq!(IPPROTO_UDP, 17);
    assert_eq!(IPPROTO_IPV6, 41);
    assert_eq!(IPPROTO_ROUTING, 43);
    assert_eq!(IPPROTO_FRAGMENT, 44);
    assert_eq!(IPPROTO_ESP, 50);
    assert_eq!(IPPROTO_AH, 51);
    assert_eq!(IPPROTO_ICMPV6, 58);
    assert_eq!(IPPROTO_NONE, 59);
    assert_eq!(IPPROTO_DSTOPTS, 60);
    assert_eq!(IPPROTO_SCTP, 132);
    assert_eq!(IPPROTO_RAW, 255);
}

#[test]
fn wave23_ipv6_sockopt_darwin25_constants_parity() {
    assert_eq!(IPV6_SOCKOPT_RESERVED1, 3);
    assert_eq!(IPV6_UNICAST_HOPS, 4);
    assert_eq!(IPV6_RECVDSTADDR, 7);
    assert_eq!(IPV6_MULTICAST_IF, 9);
    assert_eq!(IPV6_MULTICAST_HOPS, 10);
    assert_eq!(IPV6_MULTICAST_LOOP, 11);
    assert_eq!(IPV6_JOIN_GROUP, 12);
    assert_eq!(IPV6_LEAVE_GROUP, 13);
    assert_eq!(IPV6_PORTRANGE, 14);
    assert_eq!(ICMP6_FILTER, 18);
    assert_eq!(IPV6_2292PKTINFO, 19);
    assert_eq!(IPV6_2292HOPLIMIT, 20);
    assert_eq!(IPV6_2292NEXTHOP, 21);
    assert_eq!(IPV6_2292HOPOPTS, 22);
    assert_eq!(IPV6_2292DSTOPTS, 23);
    assert_eq!(IPV6_2292RTHDR, 24);
    assert_eq!(IPV6_2292PKTOPTIONS, 25);
    assert_eq!(IPV6_CHECKSUM, 26);
    assert_eq!(IPV6_V6ONLY, 27);
    assert_eq!(IPV6_IPSEC_POLICY, 28);
    assert_eq!(IPV6_FAITH, 29);
    assert_eq!(IPV6_RECVTCLASS, 35);
    assert_eq!(IPV6_TCLASS, 36);
    assert_eq!(IPV6_RECVHOPLIMIT, 37);
    assert_eq!(IPV6_RECVRTHDR, 38);
    assert_eq!(IPV6_RECVHOPOPTS, 39);
    assert_eq!(IPV6_RECVDSTOPTS, 40);
    assert_eq!(IPV6_USE_MIN_MTU, 42);
    assert_eq!(IPV6_RECVPATHMTU, 43);
    assert_eq!(IPV6_PATHMTU, 44);
    assert_eq!(IPV6_REACHCONF, 45);
    assert_eq!(IPV6_PKTINFO, 46);
    assert_eq!(IPV6_HOPLIMIT, 47);
    assert_eq!(IPV6_NEXTHOP, 48);
    assert_eq!(IPV6_HOPOPTS, 49);
    assert_eq!(IPV6_DSTOPTS, 50);
    assert_eq!(IPV6_RTHDR, 51);
    assert_eq!(IPV6_3542PKTINFO, IPV6_PKTINFO);
    assert_eq!(IPV6_3542HOPLIMIT, IPV6_HOPLIMIT);
    assert_eq!(IPV6_3542NEXTHOP, IPV6_NEXTHOP);
    assert_eq!(IPV6_3542HOPOPTS, IPV6_HOPOPTS);
    assert_eq!(IPV6_3542DSTOPTS, IPV6_DSTOPTS);
    assert_eq!(IPV6_3542RTHDR, IPV6_RTHDR);
    assert_eq!(IPV6_RECVPKTINFO, 61);
    assert_eq!(IPV6_DONTFRAG, 62);
    assert_eq!(IPV6_PREFER_TEMPADDR, 63);
    assert_eq!(IPV6_BOUND_IF, 125);
    assert_eq!(IPV6_RTHDR_LOOSE, 0);
    assert_eq!(IPV6_RTHDR_STRICT, 1);
    assert_eq!(IPV6_RTHDR_TYPE_0, 0);
}

#[test]
fn wave23_icmp6_mld_nd_darwin25_constants_parity() {
    assert_eq!(ICMP6_DST_UNREACH, 1);
    assert_eq!(ICMP6_PACKET_TOO_BIG, 2);
    assert_eq!(ICMP6_TIME_EXCEEDED, 3);
    assert_eq!(ICMP6_PARAM_PROB, 4);
    assert_eq!(ICMP6_ECHO_REQUEST, 128);
    assert_eq!(ICMP6_ECHO_REPLY, 129);
    assert_eq!(MLD_LISTENER_QUERY, 130);
    assert_eq!(MLD_LISTENER_REPORT, 131);
    assert_eq!(MLD_LISTENER_DONE, 132);
    assert_eq!(MLD_LISTENER_REDUCTION, MLD_LISTENER_DONE);
    assert_eq!(ND_ROUTER_SOLICIT, 133);
    assert_eq!(ND_ROUTER_ADVERT, 134);
    assert_eq!(ND_NEIGHBOR_SOLICIT, 135);
    assert_eq!(ND_NEIGHBOR_ADVERT, 136);
    assert_eq!(ND_REDIRECT, 137);
    assert_eq!(ICMP6_DST_UNREACH_NOROUTE, 0);
    assert_eq!(ICMP6_DST_UNREACH_ADMIN, 1);
    assert_eq!(ICMP6_DST_UNREACH_BEYONDSCOPE, 2);
    assert_eq!(ICMP6_DST_UNREACH_ADDR, 3);
    assert_eq!(ICMP6_DST_UNREACH_NOPORT, 4);
    assert_eq!(ICMP6_TIME_EXCEED_TRANSIT, 0);
    assert_eq!(ICMP6_TIME_EXCEED_REASSEMBLY, 1);
    assert_eq!(ICMP6_PARAMPROB_HEADER, 0);
    assert_eq!(ICMP6_PARAMPROB_NEXTHEADER, 1);
    assert_eq!(ICMP6_PARAMPROB_OPTION, 2);
    assert_eq!(ICMP6_PARAMPROB_FIRSTFRAG_INCOMP_HDR, 3);
}

#[test]
fn wave23_route_rtm_rtf_rta_rtax_darwin25_parity() {
    assert_eq!(RTM_VERSION, 5);
    assert_eq!(RTM_RTTUNIT, 1_000_000);
    assert_eq!(RTM_ADD, 0x01);
    assert_eq!(RTM_IFINFO2, 0x12);
    assert_eq!(RTM_NEWMADDR2, 0x13);
    assert_eq!(RTM_GET2, 0x14);
    assert_eq!(rtm_type_name(RTM_IFINFO2), "RTM_IFINFO2");
    assert_eq!(rtm_type_name(RTM_GET2), "RTM_GET2");

    assert_eq!(RTF_UP, 0x0001);
    assert_eq!(RTF_IFSCOPE, 0x0100_0000);
    assert_eq!(RTF_CONDEMNED, 0x0200_0000);
    assert_eq!(RTF_IFREF, 0x0400_0000);
    assert_eq!(RTF_PROXY, 0x0800_0000);
    assert_eq!(RTF_ROUTER, 0x1000_0000);
    assert_eq!(RTF_DEAD, 0x2000_0000);
    assert_eq!(RTF_GLOBAL, 0x4000_0000);

    let rta_bits = [
        (RTAX_DST, RTA_DST),
        (RTAX_GATEWAY, RTA_GATEWAY),
        (RTAX_NETMASK, RTA_NETMASK),
        (RTAX_GENMASK, RTA_GENMASK),
        (RTAX_IFP, RTA_IFP),
        (RTAX_IFA, RTA_IFA),
        (RTAX_AUTHOR, RTA_AUTHOR),
        (RTAX_BRD, RTA_BRD),
    ];
    for (idx, bit) in rta_bits {
        assert_eq!(1_i32 << idx, bit, "RTA bit mismatch for RTAX index {idx}");
    }
    assert_eq!(RTAX_MAX, 8);
}

#[test]
fn wave23_bpf_dlt_and_lp64_bioc_ioctl_parity() {
    assert_eq!(BPF_MAXINSNS, 512);
    assert_eq!(BPF_MAXBUFSIZE, 0x8_0000);
    assert_eq!(BPF_MINBUFSIZE, 32);
    assert_eq!(BPF_MAJOR_VERSION, 1);
    assert_eq!(BPF_MINOR_VERSION, 1);

    assert_eq!(DLT_NULL, 0);
    assert_eq!(DLT_EN10MB, 1);
    assert_eq!(DLT_RAW, 12);
    assert_eq!(DLT_PFSYNC, 18);
    assert_eq!(DLT_IEEE802_11, 105);
    assert_eq!(DLT_LOOP, 108);
    assert_eq!(DLT_PFLOG, 117);
    assert_eq!(DLT_IEEE802_11_RADIO, 127);
    assert_eq!(DLT_USER2, 149);
    assert_eq!(DLT_PKTAP, 258);

    assert_eq!(BIOCGBLEN, darwin_ioc(IOC_OUT, b'B', 102, 4));
    assert_eq!(BIOCSBLEN, darwin_ioc(IOC_INOUT, b'B', 102, 4));
    assert_eq!(BIOCSETF, darwin_ioc(IOC_IN, b'B', 103, 16));
    assert_eq!(BIOCFLUSH, darwin_ioc(IOC_VOID, b'B', 104, 0));
    assert_eq!(BIOCPROMISC, darwin_ioc(IOC_VOID, b'B', 105, 0));
    assert_eq!(BIOCGDLT, darwin_ioc(IOC_OUT, b'B', 106, 4));
    assert_eq!(BIOCGETIF, darwin_ioc(IOC_OUT, b'B', 107, 32));
    assert_eq!(BIOCSETIF, darwin_ioc(IOC_IN, b'B', 108, 32));
    assert_eq!(BIOCSRTIMEOUT, darwin_ioc(IOC_IN, b'B', 109, 16));
    assert_eq!(BIOCGRTIMEOUT, darwin_ioc(IOC_OUT, b'B', 110, 16));
    assert_eq!(BIOCGSTATS, darwin_ioc(IOC_OUT, b'B', 111, 8));
    assert_eq!(BIOCIMMEDIATE, darwin_ioc(IOC_IN, b'B', 112, 4));
    assert_eq!(BIOCVERSION, darwin_ioc(IOC_OUT, b'B', 113, 4));
    assert_eq!(BIOCGRSIG, darwin_ioc(IOC_OUT, b'B', 114, 4));
    assert_eq!(BIOCSRSIG, darwin_ioc(IOC_IN, b'B', 115, 4));
    assert_eq!(BIOCGHDRCMPLT, darwin_ioc(IOC_OUT, b'B', 116, 4));
    assert_eq!(BIOCSHDRCMPLT, darwin_ioc(IOC_IN, b'B', 117, 4));
    assert_eq!(BIOCGSEESENT, darwin_ioc(IOC_OUT, b'B', 118, 4));
    assert_eq!(BIOCSSEESENT, darwin_ioc(IOC_IN, b'B', 119, 4));
    assert_eq!(BIOCSDLT, darwin_ioc(IOC_IN, b'B', 120, 4));
    // `struct bpf_dltlist` is under `#pragma pack(4)` => 12 bytes
    assert_eq!(BIOCGDLTLIST, darwin_ioc(IOC_INOUT, b'B', 121, 12));
    assert_eq!(BIOCSETFNR, darwin_ioc(IOC_IN, b'B', 126, 16));
}

#[test]
fn wave23_live_netstack_ipv6_loopback_and_sockopt_roundtrip() {
    let stack = NetStack::new([0x52, 0x54, 0x00, 0x23, 0x02, 0x01], [10, 0, 2, 23]);
    let srv_addr = SockAddrIn6::loopback(23086);

    let srv = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    for (opt, val) in [
        (IPV6_V6ONLY, 1_i32),
        (IPV6_UNICAST_HOPS, 32_i32),
        (IPV6_TCLASS, 0xB8_i32),
        (IPV6_RECVPKTINFO, 1_i32),
        (IPV6_RECVHOPLIMIT, 1_i32),
        (IPV6_RECVTCLASS, 1_i32),
        (IPV6_BOUND_IF, 1_i32),
    ] {
        assert!(is_supported_sockopt(IPPROTO_IPV6, opt));
        assert!(stack
            .set_socket_option_bytes(srv, IPPROTO_IPV6, opt, &val.to_le_bytes())
            .unwrap());
        let raw = stack
            .get_socket_option_bytes_checked(srv, IPPROTO_IPV6, opt)
            .unwrap()
            .unwrap();
        assert_eq!(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]), val);
    }

    stack.bind_v6(srv, srv_addr).unwrap();
    stack.listen(srv).unwrap();

    let cli = stack.socket(AF_INET6, SOCK_STREAM).unwrap();
    stack.connect_v6(cli, srv_addr).unwrap();
    let (acc, peer_wire) = stack.accept_with_wire_addr(srv).unwrap();
    assert_eq!(SockAddrIn6::decode_darwin(&peer_wire).unwrap(), stack.getsockname_v6(cli).unwrap());

    let payload = b"RXNU Wave23 [::1] OK";
    assert_eq!(stack.sendto_v6(cli, payload, None).unwrap(), payload.len());
    let mut rx = [0u8; 64];
    let (n, _) = stack.recvfrom_v6(acc, &mut rx).unwrap();
    assert_eq!(&rx[..n], payload);

    stack.shutdown_or_close(acc, true).unwrap();
    stack.shutdown_or_close(cli, true).unwrap();
    stack.shutdown_or_close(srv, true).unwrap();
}
