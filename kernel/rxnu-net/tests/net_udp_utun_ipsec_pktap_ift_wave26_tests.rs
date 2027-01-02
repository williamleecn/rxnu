//! Wave 26 Track 3 (Phase 156): Darwin 25 `udp.h`, `if_utun.h`, `if_ipsec.h`,
//! `pktap.h`, `if_types.h`, and `dlil.h` parity verification tests.

use rxnu_net::*;

#[test]
fn udp_constants_and_wire_header_valid() {
    assert_eq!(UDP_NOCKSUM, 0x01);
    assert_eq!(UDP_KEEPALIVE_OFFLOAD, 0x02);
    assert_eq!(UDP_KEEPALIVE_OFFLOAD_DATA_SIZE, 32);
    assert_eq!(UDP_KEEPALIVE_INTERVAL_MAX_SECONDS, 65_536);
    assert_eq!(UDP_KEEPALIVE_OFFLOAD_TYPE_AIRPLAY, 0x1);
    assert_eq!(UDP_HEADER_LEN, 8);

    // src=5353 (0x14E9), dst=49152 (0xC000), ulen=16 (0x0010), sum=0xABCD
    let wire = [0x14, 0xE9, 0xC0, 0x00, 0x00, 0x10, 0xAB, 0xCD, 0xDE, 0xAD];
    let hdr = parse_udp_wire_header(&wire).expect("valid udp header");
    assert_eq!(hdr.src_port, 5353);
    assert_eq!(hdr.dst_port, 49_152);
    assert_eq!(hdr.ulen, 16);
    assert_eq!(hdr.checksum, 0xABCD);
}

#[test]
fn udp_wire_header_rejects_short_or_underflow_ulen() {
    assert_eq!(parse_udp_wire_header(&[]), None);
    assert_eq!(parse_udp_wire_header(&[0u8; 7]), None);
    // ulen = 7 (< 8)
    assert_eq!(parse_udp_wire_header(&[0, 1, 0, 2, 0, 7, 0, 0]), None);
    // ulen = 8 (minimum valid header-only datagram)
    let hdr = parse_udp_wire_header(&[0, 53, 0xC0, 0x01, 0, 8, 0, 0]).expect("min valid");
    assert_eq!(hdr.src_port, 53);
    assert_eq!(hdr.dst_port, 49_153);
    assert_eq!(hdr.ulen, 8);
    assert_eq!(hdr.checksum, 0);
}

#[test]
fn utun_options_and_pre_connect_classification() {
    assert_eq!(UTUN_CONTROL_NAME, "com.apple.net.utun_control");
    assert_eq!(UTUN_OPT_FLAGS, 1);
    assert_eq!(UTUN_OPT_IFNAME, 2);
    assert_eq!(UTUN_OPT_EXT_IFDATA_STATS, 3);
    assert_eq!(UTUN_OPT_INC_IFDATA_STATS_IN, 4);
    assert_eq!(UTUN_OPT_INC_IFDATA_STATS_OUT, 5);
    assert_eq!(UTUN_OPT_SET_DELEGATE_INTERFACE, 15);
    assert_eq!(UTUN_OPT_MAX_PENDING_PACKETS, 16);
    assert_eq!(UTUN_OPT_ENABLE_CHANNEL, 17);
    assert_eq!(UTUN_OPT_GET_CHANNEL_UUID, 18);
    assert_eq!(UTUN_OPT_ENABLE_FLOWSWITCH, 19);
    assert_eq!(UTUN_OPT_ENABLE_NETIF, 20);
    assert_eq!(UTUN_OPT_SLOT_SIZE, 21);
    assert_eq!(UTUN_OPT_NETIF_RING_SIZE, 22);
    assert_eq!(UTUN_OPT_TX_FSW_RING_SIZE, 23);
    assert_eq!(UTUN_OPT_RX_FSW_RING_SIZE, 24);
    assert_eq!(UTUN_OPT_KPIPE_TX_RING_SIZE, 25);
    assert_eq!(UTUN_OPT_KPIPE_RX_RING_SIZE, 26);
    assert_eq!(UTUN_OPT_ATTACH_FLOWSWITCH, 27);
    assert_eq!(UTUN_OPT_CHANNEL_BIND_UUID, 28);
    assert_eq!(UTUN_OPT_CHANNEL_BIND_PID, 29);
    assert_eq!(UTUN_OPT_USER_PACKET_POOL, 30);

    assert_eq!(UTUN_FLAGS_NO_OUTPUT, 0x0001);
    assert_eq!(UTUN_FLAGS_NO_INPUT, 0x0002);
    assert_eq!(UTUN_FLAGS_ENABLE_PROC_UUID, 0x0004);

    for opt in 1..=5 {
        assert!(!utun_opt_requires_pre_connect(opt));
    }
    for opt in 15..=19 {
        assert!(!utun_opt_requires_pre_connect(opt));
    }
    for opt in 20..=30 {
        assert!(utun_opt_requires_pre_connect(opt));
    }
    assert!(!utun_opt_requires_pre_connect(31));
}

#[test]
fn ipsec_options_dscp_and_pre_connect_classification() {
    assert_eq!(IPSEC_CONTROL_NAME, "com.apple.net.ipsec_control");
    assert_eq!(IPSEC_OPT_FLAGS, 1);
    assert_eq!(IPSEC_OPT_IFNAME, 2);
    assert_eq!(IPSEC_OPT_OUTPUT_TRAFFIC_CLASS, 7);
    assert_eq!(IPSEC_OPT_ENABLE_CHANNEL, 8);
    assert_eq!(IPSEC_OPT_GET_CHANNEL_UUID, 9);
    assert_eq!(IPSEC_OPT_ENABLE_FLOWSWITCH, 10);
    assert_eq!(IPSEC_OPT_INPUT_FRAG_SIZE, 11);
    assert_eq!(IPSEC_OPT_ENABLE_NETIF, 12);
    assert_eq!(IPSEC_OPT_CHANNEL_BIND_UUID, 20);
    assert_eq!(IPSEC_OPT_OUTPUT_DSCP_MAPPING, 21);

    assert_eq!(IPSEC_DSCP_MAPPING_COPY, 0);
    assert_eq!(IPSEC_DSCP_MAPPING_LEGACY, 1);

    for opt in 1..=7 {
        assert!(!ipsec_opt_requires_pre_connect(opt));
    }
    assert!(ipsec_opt_requires_pre_connect(IPSEC_OPT_ENABLE_CHANNEL));
    assert!(!ipsec_opt_requires_pre_connect(IPSEC_OPT_GET_CHANNEL_UUID));
    assert!(!ipsec_opt_requires_pre_connect(IPSEC_OPT_ENABLE_FLOWSWITCH));
    assert!(!ipsec_opt_requires_pre_connect(IPSEC_OPT_INPUT_FRAG_SIZE));
    for opt in 12..=21 {
        assert!(ipsec_opt_requires_pre_connect(opt));
    }
    assert!(!ipsec_opt_requires_pre_connect(22));
}

#[test]
fn pktap_commands_filters_types_and_flags() {
    assert_eq!(PKTAP_IFNAME, "pktap");
    assert_eq!(PKTP_CMD_FILTER_GET, 1);
    assert_eq!(PKTP_CMD_FILTER_SET, 3);
    assert_eq!(PKTP_CMD_TAP_COUNT, 4);
    assert_eq!(PKTAP_FILTER_OP_NONE, 0);
    assert_eq!(PKTAP_FILTER_OP_PASS, 1);
    assert_eq!(PKTAP_FILTER_OP_SKIP, 2);
    assert_eq!(PKTAP_FILTER_PARAM_NONE, 0);
    assert_eq!(PKTAP_FILTER_PARAM_IF_TYPE, 1);
    assert_eq!(PKTAP_FILTER_PARAM_IF_NAME, 2);
    assert_eq!(PKTAP_MAX_FILTERS, 8);
    assert_eq!(PTH_TYPE_NONE, 0);
    assert_eq!(PTH_TYPE_PACKET, 1);
    assert_eq!(PTH_TYPE_DROP, 2);

    let flags = [
        PTH_FLAG_DIR_IN,
        PTH_FLAG_DIR_OUT,
        PTH_FLAG_PROC_DELEGATED,
        PTH_FLAG_IF_DELEGATED,
        PTH_FLAG_DELAY_PKTAP,
        PTH_FLAG_TSTAMP,
        PTH_FLAG_NEW_FLOW,
        PTH_FLAG_REXMIT,
        PTH_FLAG_KEEP_ALIVE,
        PTH_FLAG_SOCKET,
        PTH_FLAG_NEXUS_CHAN,
        PTH_FLAG_V2_HDR,
        PTH_FLAG_WAKE_PKT,
        PTH_FLAG_ULPN,
        PTH_FLAG_LPW,
    ];
    let mut combined = 0u32;
    for flag in flags {
        assert_eq!(flag.count_ones(), 1);
        assert_eq!(combined & flag, 0);
        combined |= flag;
    }
    assert_eq!(combined, 0x007F_F00F);
}

#[test]
fn if_types_exact_values_and_names() {
    assert_eq!(IFT_OTHER, 0x01);
    assert_eq!(IFT_ETHER, 0x06);
    assert_eq!(IFT_FDDI, 0x0F);
    assert_eq!(IFT_PPP, 0x17);
    assert_eq!(IFT_LOOP, 0x18);
    assert_eq!(IFT_SLIP, 0x1C);
    assert_eq!(IFT_ATM, 0x25);
    assert_eq!(IFT_GIF, 0x37);
    assert_eq!(IFT_FAITH, 0x38);
    assert_eq!(IFT_STF, 0x39);
    assert_eq!(IFT_6LOWPAN, 0x40);
    assert_eq!(IFT_L2VLAN, 0x87);
    assert_eq!(IFT_IEEE8023ADLAG, 0x88);
    assert_eq!(IFT_IEEE1394, 0x90);
    assert_eq!(IFT_BRIDGE, 0xD1);
    assert_eq!(IFT_ENC, 0xF4);
    assert_eq!(IFT_PFLOG, 0xF5);
    assert_eq!(IFT_PFSYNC, 0xF6);
    assert_eq!(IFT_CARP, 0xF8);
    assert_eq!(IFT_PKTAP, 0xFE);
    assert_eq!(IFT_CELLULAR, 0xFF);
    assert_eq!(IFT_PDP, IFT_CELLULAR);

    assert_eq!(darwin_ift_name(IFT_ETHER), Some("IFT_ETHER"));
    assert_eq!(darwin_ift_name(IFT_LOOP), Some("IFT_LOOP"));
    assert_eq!(darwin_ift_name(IFT_PKTAP), Some("IFT_PKTAP"));
    assert_eq!(darwin_ift_name(IFT_CELLULAR), Some("IFT_CELLULAR"));
    assert_eq!(darwin_ift_name(IFT_STF), Some("IFT_STF"));
    assert_eq!(darwin_ift_name(0x00), None);
    assert_eq!(darwin_ift_name(0xFD), None);
}

#[test]
fn dlil_constants_match_darwin25() {
    assert_eq!(BPF_TAP_DISABLE, 0);
    assert_eq!(BPF_TAP_INPUT, 1);
    assert_eq!(BPF_TAP_OUTPUT, 2);
    assert_eq!(BPF_TAP_INPUT_OUTPUT, 3);

    assert_eq!(DLIL_DESC_ETYPE2, 4);
    assert_eq!(DLIL_DESC_SAP, 5);
    assert_eq!(DLIL_DESC_SNAP, 6);
    assert_eq!(DLIL_THREADNAME_LEN, 32);

    assert_eq!(DLIL_INPUT_RUNNING, 0x8000_0000);
    assert_eq!(DLIL_INPUT_WAITING, 0x4000_0000);
    assert_eq!(DLIL_PROTO_REGISTER, 0x2000_0000);
    assert_eq!(DLIL_PROTO_WAITING, 0x1000_0000);
    assert_eq!(DLIL_INPUT_TERMINATE, 0x0800_0000);
    assert_eq!(DLIL_INPUT_TERMINATE_COMPLETE, 0x0400_0000);
    assert_eq!(DLIL_INPUT_EMBRYONIC, 0x0000_0001);

    assert_eq!(DLIL_IFF_TSO, 0x01);
    assert_eq!(DLIL_IFF_INTERNAL, 0x02);
    assert_eq!(DLIL_IFF_BRIDGE, 0x04);

    assert_eq!(NET_THREAD_HELD_PF, 0x1);
    assert_eq!(NET_THREAD_HELD_DOMAIN, 0x2);
    assert_eq!(NET_THREAD_CKREQ_LLADDR, 0x4);
    assert_eq!(NET_THREAD_CHANNEL_SYNC, 0x0001_0000);
    assert_eq!(NET_THREAD_SYNC_RX, 0x0040_0000);

    assert_eq!(DLIL_OUTPUT_FLAGS_NONE, 0x0);
    assert_eq!(DLIL_OUTPUT_FLAGS_RAW, 0x1);
    assert_eq!(DLIL_OUTPUT_FLAGS_SKIP_IF_FILTERS, 0x2);
    assert_eq!(PROTO_HASH_SLOTS, 4);
}
