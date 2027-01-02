#![forbid(unsafe_code)]

use rxnu_bsd::bond_ipsec_esp_consts::*;
use rxnu_bsd::dlil_bridge_vlan_consts::*;
use rxnu_bsd::net_tcp_ao_paws_consts::*;

#[test]
fn bridge_opcodes_match_xnu_darwin25() {
    assert_eq!(BRDGADD, 0);
    assert_eq!(BRDGDEL, 1);
    assert_eq!(BRDGGIFFLGS, 2);
    assert_eq!(BRDGSIFFLGS, 3);
    assert_eq!(BRDGFLUSH, 12);
    assert_eq!(BRDGPARAM, 28);
    assert_eq!(BRDGGIFSSTP, 30);
    assert_eq!(BRDGGHOSTFILTER, 34);
    assert_eq!(BRDGSHOSTFILTER, 35);
    assert_eq!(BRDGGMACNATLIST, 36);
    assert_eq!(BRDGGIFSTATS, 37);
    assert_eq!(BRDGGDHCPXIDLIST, 38);
}

#[test]
fn bridge_ifbif_ifbaf_and_bstp_flags_match_xnu() {
    assert_eq!(IFBIF_LEARNING, 0x0001);
    assert_eq!(IFBIF_DISCOVER, 0x0002);
    assert_eq!(IFBIF_STP, 0x0004);
    assert_eq!(IFBIF_SPAN, 0x0008);
    assert_eq!(IFBIF_STICKY, 0x0010);
    assert_eq!(IFBIF_BSTP_EDGE, 0x0020);
    assert_eq!(IFBIF_BSTP_AUTOEDGE, 0x0040);
    assert_eq!(IFBIF_BSTP_PTP, 0x0080);
    assert_eq!(IFBIF_BSTP_AUTOPTP, 0x0100);
    assert_eq!(IFBIF_BSTP_ADMEDGE, 0x0200);
    assert_eq!(IFBIF_BSTP_ADMCOST, 0x0400);
    assert_eq!(IFBIF_PRIVATE, 0x0800);
    assert_eq!(IFBIF_MAC_NAT, 0x8000);
    assert_eq!(IFBIF_CHECKSUM_OFFLOAD, 0x10000);
    assert_eq!(IFBIF_USES_VIRTIO, 0x20000);
    assert_eq!(IFBIFMASK & IFBIF_BSTP_EDGE, 0);
    assert_eq!(IFBIFMASK & IFBIF_LEARNING, IFBIF_LEARNING);
    assert_eq!(IFBAF_TYPEMASK, 0x03);
    assert_eq!(IFBAF_DYNAMIC, 0x00);
    assert_eq!(IFBAF_STATIC, 0x01);
    assert_eq!(IFBAF_STICKY, 0x02);
    assert_eq!(BSTP_IFSTATE_DISABLED, 0);
    assert_eq!(BSTP_IFSTATE_FORWARDING, 3);
    assert_eq!(BSTP_IFSTATE_DISCARDING, 5);
    assert_eq!(BSTP_ROLE_DISABLED, 0);
    assert_eq!(BSTP_ROLE_ROOT, 1);
    assert_eq!(BSTP_ROLE_DESIGNATED, 2);
    assert_eq!(BSTP_ROLE_ALTERNATE, 3);
    assert_eq!(BSTP_ROLE_BACKUP, 4);
}

#[test]
fn vlan_8021q_tci_encode_decode_roundtrip() {
    assert_eq!(ETHER_VLAN_ENCAP_LEN, 4);
    assert_eq!(EVL_VLID_MASK, 0x0FFF);
    assert_eq!(VLANCTL_PROTO, 1);
    assert_eq!(VLANCTL_MAX, 2);
    let tci = encode_8021q_tci(5, true, 1234);
    assert_eq!(tci, (5 << 13) | 0x1000 | 1234);
    assert_eq!(decode_8021q_tci(tci), (5, true, 1234));
    assert_eq!(evl_vlanoftag(tci), 1234);
    assert_eq!(evl_prioftag(tci), 5);
    assert!(evl_cfioftag(tci));
    let masked = encode_8021q_tci(0xFF, false, 0xFFFF);
    assert_eq!(decode_8021q_tci(masked), (7, false, 0x0FFF));
}

#[test]
fn bond_and_lacp_constants_match_xnu() {
    assert_eq!(IF_BOND_OP_ADD_INTERFACE, 1);
    assert_eq!(IF_BOND_OP_REMOVE_INTERFACE, 2);
    assert_eq!(IF_BOND_OP_GET_STATUS, 3);
    assert_eq!(IF_BOND_OP_SET_VERBOSE, 4);
    assert_eq!(IF_BOND_OP_SET_MODE, 5);
    assert_eq!(IF_BOND_MODE_LACP, 0);
    assert_eq!(IF_BOND_MODE_STATIC, 1);
    assert_eq!(IF_BOND_STATUS_SELECTED_STATE_UNSELECTED, 0);
    assert_eq!(IF_BOND_STATUS_SELECTED_STATE_SELECTED, 1);
    assert_eq!(IF_BOND_STATUS_SELECTED_STATE_STANDBY, 2);
    assert_eq!(IF_BOND_STATUS_REQ_VERSION, 1);
    assert_eq!(LACPDU_VERSION_1, 1);
    assert_eq!(LACPDU_ACTOR_TLV_LENGTH, 20);
    assert_eq!(LACPDU_PARTNER_TLV_LENGTH, 20);
    assert_eq!(LACPDU_COLLECTOR_TLV_LENGTH, 16);
    assert_eq!(LACP_ACTOR_PARTNER_STATE_LACP_ACTIVITY, 0x01);
    assert_eq!(LACP_ACTOR_PARTNER_STATE_EXPIRED, 0x80);
    let fwd = LACP_ACTOR_PARTNER_STATE_SYNCHRONIZATION
        | LACP_ACTOR_PARTNER_STATE_COLLECTING
        | LACP_ACTOR_PARTNER_STATE_DISTRIBUTING;
    assert!(lacp_state_is_forwarding(fwd));
    assert!(!lacp_state_is_forwarding(
        LACP_ACTOR_PARTNER_STATE_SYNCHRONIZATION | LACP_ACTOR_PARTNER_STATE_COLLECTING
    ));
}

#[test]
fn tcpci_and_tcpcb_flags_match_xnu() {
    assert_eq!(TCPCI_FLAG_LOSSRECOVERY, 0x0000_0001);
    assert_eq!(TCPCI_FLAG_REORDERING_DETECTED, 0x0000_0002);
    assert_eq!(TF_ACKNOW, 0x0000_0001);
    assert_eq!(TF_DELACK, 0x0000_0002);
    assert_eq!(TF_NODELAY, 0x0000_0004);
    assert_eq!(TF_SACK_PERMIT, 0x0000_0200);
    assert_eq!(TF_NOPUSH, 0x0000_1000);
    assert_eq!(TF_MORETOCOME, 0x0001_0000);
    assert_eq!(TF_FASTRECOVERY, 0x0020_0000);
    assert_eq!(TF_TSO, 0x1000_0000);
    assert_eq!(TF_FASTOPEN, 0x0040_0000);
    assert_eq!(TF_L4S_ENABLED, 0x0800_0000);
    assert_eq!(TF_RACK_ENABLED, 0x2000_0000);
    assert_eq!(TE_ECN_ON, TE_SETUPSENT | TE_SETUPRECEIVED);
    assert_eq!(TE_ACC_ECN_ON, TE_ACE_SETUPSENT | TE_ACE_SETUPRECEIVED);
}

#[test]
fn inpcb_and_in6pcb_flags_match_xnu() {
    assert_eq!(INP_IPV4, 0x01);
    assert_eq!(INP_IPV6, 0x02);
    assert_eq!(INP_V4MAPPEDV6, 0x04);
    assert_eq!(INP_RECVOPTS, 0x0000_0001);
    assert_eq!(INP_RECVDSTADDR, 0x0000_0004);
    assert_eq!(INP_HDRINCL, 0x0000_0008);
    assert_eq!(INP_ANONPORT, 0x0000_0040);
    assert_eq!(INP_RECVIF, 0x0000_0080);
    assert_eq!(INP_RECVTTL, 0x0000_1000);
    assert_eq!(IN6P_IPV6_V6ONLY, 0x0000_8000);
    assert_eq!(IN6P_PKTINFO, 0x0001_0000);
    assert_eq!(IN6P_HOPLIMIT, 0x0002_0000);
    assert_eq!(IN6P_HOPOPTS, 0x0004_0000);
    assert_eq!(IN6P_DSTOPTS, 0x0008_0000);
    assert_eq!(IN6P_RTHDR, 0x0010_0000);
    assert_eq!(IN6P_TCLASS, 0x0040_0000);
    assert_eq!(INP_RECVTOS, IN6P_TCLASS);
    assert_eq!(IN6P_AUTOFLOWLABEL, 0x0080_0000);
    assert_eq!(INP_PKTINFO, 0x0800_0000);
    assert_eq!(INP_FC_FEEDBACK, 0x8000_0000);
}

#[test]
fn inpcb_flags_are_pairwise_disjoint_bits() {
    let bits: &[u32] = &[
        INP_RECVOPTS,
        INP_RECVRETOPTS,
        INP_RECVDSTADDR,
        INP_HDRINCL,
        INP_HIGHPORT,
        INP_LOWPORT,
        INP_ANONPORT,
        INP_RECVIF,
        INP_MTUDISC,
        INP_STRIPHDR,
        INP_RECV_ANYIF,
        INP_INADDR_ANY,
        INP_RECVTTL,
        INP_UDP_NOCKSUM,
        INP_BOUND_IF,
        IN6P_IPV6_V6ONLY,
        IN6P_PKTINFO,
        IN6P_HOPLIMIT,
        IN6P_HOPOPTS,
        IN6P_DSTOPTS,
        IN6P_RTHDR,
        IN6P_RTHDRDSTOPTS,
        IN6P_TCLASS,
        IN6P_AUTOFLOWLABEL,
        IN6P_BINDV6ONLY,
        IN6P_RFC2292,
        IN6P_MTU,
        INP_PKTINFO,
        INP_FLOW_SUSPENDED,
        INP_NO_IFT_CELLULAR,
        INP_FLOW_CONTROLLED,
        INP_FC_FEEDBACK,
    ];
    let mut union = 0u32;
    for &b in bits {
        assert_eq!(b.count_ones(), 1);
        assert_eq!(union & b, 0);
        union |= b;
    }
    assert_eq!(union, u32::MAX);
}
