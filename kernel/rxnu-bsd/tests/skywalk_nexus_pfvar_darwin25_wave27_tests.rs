#![forbid(unsafe_code)]

use rxnu_bsd::skywalk_consts::*;

#[test]
fn darwin25_skywalk_nexus_types_and_ports() {
    assert_eq!(DARWIN25_NEXUS_TYPE_USER_PIPE, 0);
    assert_eq!(DARWIN25_NEXUS_TYPE_KERNEL_PIPE, 1);
    assert_eq!(DARWIN25_NEXUS_TYPE_NET_IF, 2);
    assert_eq!(DARWIN25_NEXUS_TYPE_FLOW_SWITCH, 3);
    assert_eq!(NEXUS_TYPE_MAX, 4);
    assert_eq!(NEXUS_TYPE_UNDEFINED, -1);

    assert!(is_valid_skywalk_nexus_type(DARWIN25_NEXUS_TYPE_USER_PIPE));
    assert!(is_valid_skywalk_nexus_type(DARWIN25_NEXUS_TYPE_KERNEL_PIPE));
    assert!(is_valid_skywalk_nexus_type(DARWIN25_NEXUS_TYPE_NET_IF));
    assert!(is_valid_skywalk_nexus_type(DARWIN25_NEXUS_TYPE_FLOW_SWITCH));
    assert!(!is_valid_skywalk_nexus_type(NEXUS_TYPE_MAX));
    assert!(!is_valid_skywalk_nexus_type(99));

    assert_eq!(NEXUS_PORT_USER_PIPE_CLIENT, 0);
    assert_eq!(NEXUS_PORT_USER_PIPE_SERVER, 1);
    assert_eq!(NEXUS_PORT_KERNEL_PIPE_CLIENT, 0);
    assert_eq!(NEXUS_PORT_NET_IF_DEV, 0);
    assert_eq!(NEXUS_PORT_NET_IF_HOST, 1);
    assert_eq!(NEXUS_PORT_NET_IF_CLIENT, 2);
    assert_eq!(NEXUS_PORT_FLOW_SWITCH_CLIENT, 2);
    assert_eq!(NEXUS_PORT_ANY, 0xffff);
    assert_eq!(NEXUS_BIND_PID | NEXUS_BIND_EXEC_UUID | NEXUS_BIND_KEY, 0x7);
    assert_eq!(NEXUS_MAX_KEY_LEN, 1024);
}

#[test]
fn darwin25_skywalk_nexus_and_channel_attrs() {
    assert_eq!(NEXUS_ATTR_TX_RINGS, 0);
    assert_eq!(NEXUS_ATTR_ANONYMOUS, 6);
    assert_eq!(NEXUS_ATTR_CHECKSUM_OFFLOAD, 14);
    assert_eq!(NEXUS_ATTR_LARGE_BUF_SIZE, 20);

    assert_eq!(CHANNEL_DIR_TX_RX, 0);
    assert_eq!(CHANNEL_DIR_TX, 1);
    assert_eq!(CHANNEL_DIR_RX, 2);
    assert_eq!(CHANNEL_RING_ID_ANY, -1);

    assert_eq!(CHANNEL_ATTR_TX_RINGS, 0);
    assert_eq!(CHANNEL_ATTR_NEXUS_TYPE, 13);
    assert_eq!(CHANNEL_ATTR_NEXUS_CHECKSUM_OFFLOAD, 23);
    assert_eq!(CHANNEL_ATTR_EVENT_RING, 28);
    assert_eq!(CHANNEL_ATTR_LOW_LATENCY, 31);
    assert_eq!(CHANNEL_ATTR_LARGE_BUF_SIZE, 32);
    assert_eq!(CHANNEL_NEXUS_CHECKSUM_PARTIAL, 0x1);
    assert_eq!(CHANNEL_STATS_ID_IP, 0);
    assert_eq!(CHANNEL_STATS_ID_QUIC, 4);
}

#[test]
fn darwin25_skywalk_channel_events() {
    assert_eq!(OS_CHANNEL_EVENT_HAS_PACKET_EXPIRY_STATUS, 1);
    assert_eq!(OS_CHANNEL_EVENT_MAX_SUBEVENT_COUNT, 3);
    assert_eq!(CHANNEL_EVENT_FLAG_MORE_EVENT, 0x1);

    assert_eq!(CHANNEL_EVENT_PACKET_TRANSMIT_STATUS, 1);
    assert_eq!(CHANNEL_EVENT_PACKET_TRANSMIT_EXPIRED, 2);
    assert_eq!(CHANNEL_EVENT_MIN, CHANNEL_EVENT_PACKET_TRANSMIT_STATUS);
    assert_eq!(CHANNEL_EVENT_MAX, CHANNEL_EVENT_PACKET_TRANSMIT_EXPIRED);

    assert_eq!(CHANNEL_EVENT_SUCCESS, 0);
    assert_eq!(CHANNEL_EVENT_PKT_TRANSMIT_STATUS_ERR_FLUSH, 1);
    assert_eq!(CHANNEL_EVENT_PKT_TRANSMIT_STATUS_ERR_RETRY_FAILED, 2);
    assert_eq!(CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ERR_NOT_EXPIRED, 0);
    assert_eq!(CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ERR_EXPIRED_DROPPED, 1);
    assert_eq!(CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ERR_EXPIRED_NOT_DROPPED, 2);
    assert_eq!(CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ORIGIN_NONE, 0);
    assert_eq!(CHANNEL_EVENT_PKT_TRANSMIT_EXPIRED_ORIGIN_PROTO_2, 8);
}

#[test]
fn darwin25_skywalk_packet_service_classes_and_csum() {
    assert_eq!(KPKT_SC_UNSPEC, -1);
    assert_eq!(KPKT_SC_MAX_CLASSES, 10);
    assert_eq!(PKT_SC_BE, 0x0000_0000);
    assert_eq!(PKT_SC_BK_SYS, 0x0008_0090);
    assert_eq!(PKT_SC_BK, 0x0010_0080);
    assert_eq!(PKT_SC_RD, 0x0018_0010);
    assert_eq!(PKT_SC_OAM, 0x0020_0020);
    assert_eq!(PKT_SC_AV, 0x0028_0120);
    assert_eq!(PKT_SC_RV, 0x0030_0110);
    assert_eq!(PKT_SC_VI, 0x0038_0100);
    assert_eq!(PKT_SC_SIG, 0x0038_0130);
    assert_eq!(PKT_SC_VO, 0x0040_0180);
    assert_eq!(PKT_SC_CTL, 0x0048_0190);
    assert!(is_valid_pkt_sc(KPKT_SC_CTL));
    assert!(is_valid_pkt_sc(KPKT_SC_BE));
    assert!(!is_valid_pkt_sc(0xdead_beef));

    assert_eq!(PACKET_CSUM_RX_FULL_FLAGS, 0x0000_0f00);
    assert_eq!(PACKET_CSUM_RX_FLAGS, 0x0000_0f01);
    assert_eq!(PACKET_CSUM_TSO_FLAGS, 0x0030_0000);
    assert_eq!(PACKET_TX_CSUM_OFFLOAD_FLAGS, 0x0000_007e);
    assert_eq!(PACKET_CSUM_FLAGS, 0x0030_0f7f);
}

#[test]
fn darwin25_pf_actions_dirs_addrs_and_rule_flags() {
    assert_eq!(PF_INOUT, 0);
    assert_eq!(PF_IN, 1);
    assert_eq!(PF_OUT, 2);

    assert_eq!(PF_PASS, 0);
    assert_eq!(PF_DROP, 1);
    assert_eq!(PF_SCRUB, 2);
    assert_eq!(PF_NOSCRUB, 3);
    assert_eq!(PF_NAT, 4);
    assert_eq!(PF_NONAT, 5);
    assert_eq!(PF_BINAT, 6);
    assert_eq!(PF_NOBINAT, 7);
    assert_eq!(PF_RDR, 8);
    assert_eq!(PF_NORDR, 9);
    assert_eq!(PF_SYNPROXY_DROP, 10);
    assert_eq!(PF_DUMMYNET, 11);
    assert_eq!(PF_NODUMMYNET, 12);
    assert_eq!(PF_NAT64, 13);
    assert_eq!(PF_NONAT64, 14);
    assert!(is_valid_pf_action(PF_PASS));
    assert!(is_valid_pf_action(PF_NONAT64));
    assert!(!is_valid_pf_action(PF_NONAT64 + 1));

    assert_eq!(PF_ADDR_ADDRMASK, 0);
    assert_eq!(PF_ADDR_RANGE, 6);
    assert_eq!(PF_DEBUG_NONE, 0);
    assert_eq!(PF_DEBUG_NOISY, 3);

    assert_eq!(PFRULE_DROP, 0x0000);
    assert_eq!(PFRULE_RETURNRST, 0x0001);
    assert_eq!(PFRULE_FRAGMENT, 0x0002);
    assert_eq!(PFRULE_RETURNICMP, 0x0004);
    assert_eq!(PFRULE_RETURN, 0x0008);
    assert_eq!(PFRULE_NOSYNC, 0x0010);
    assert_eq!(PFRULE_SRCTRACK, 0x0020);
    assert_eq!(PFRULE_RULESRCTRACK, 0x0040);
    assert_eq!(PFRULE_IFBOUND, 0x0001_0000);
    assert_eq!(PFRULE_PFM, 0x0002_0000);
}

#[test]
fn darwin25_pf_reasons_limits_and_timeouts() {
    assert_eq!(PFRES_MATCH, 0);
    assert_eq!(PFRES_INVPORT, 16);
    assert_eq!(PFRES_MAX, 17);
    assert_eq!(pfres_reason_name(PFRES_MATCH), Some("match"));
    assert_eq!(pfres_reason_name(PFRES_BADOFF), Some("bad-offset"));
    assert_eq!(pfres_reason_name(PFRES_BADSTATE), Some("state-mismatch"));
    assert_eq!(pfres_reason_name(PFRES_INVPORT), Some("invalid-port"));
    assert_eq!(pfres_reason_name(PFRES_MAX), None);

    assert_eq!(PF_LIMIT_STATES, 0);
    assert_eq!(PF_LIMIT_APP_STATES, 1);
    assert_eq!(PF_LIMIT_SRC_NODES, 2);
    assert_eq!(PF_LIMIT_FRAGS, 3);
    assert_eq!(PF_LIMIT_TABLES, 4);
    assert_eq!(PF_LIMIT_TABLE_ENTRIES, 5);
    assert_eq!(PF_LIMIT_MAX, 6);

    assert_eq!(PFTM_TCP_FIRST_PACKET, 0);
    assert_eq!(PFTM_TCP_ESTABLISHED, 2);
    assert_eq!(PFTM_UDP_FIRST_PACKET, 6);
    assert_eq!(PFTM_ICMP_FIRST_PACKET, 9);
    assert_eq!(PFTM_TS_DIFF, 25);
    assert_eq!(PFTM_MAX, 26);
    assert_eq!(PFTM_PURGE, 27);
    assert_eq!(PFTM_UNLINKED, 28);
}

#[test]
fn darwin25_pf_dev_ioctls_group_d() {
    assert_eq!(PF_IOC_GROUP, 0x44);
    assert_eq!(DIOCSTART, 0x2000_4401);
    assert_eq!(DIOCSTOP, 0x2000_4402);
    assert_eq!(DIOCCLRSTATUS, 0x2000_4416);
    assert_eq!(DIOCCLRRULECTRS, 0x2000_4426);

    assert_eq!(DIOCGETSTATUS_NR, 21);
    assert_eq!(DIOCNATLOOK_NR, 23);
    assert_eq!(DIOCSETDEBUG_NR, 24);
    assert_eq!(DIOCGETSTATES_NR, 25);
    assert_eq!(DIOCCHANGERULE_NR, 26);
    assert_eq!(DIOCSETTIMEOUT_NR, 29);
    assert_eq!(DIOCGETTIMEOUT_NR, 30);
    assert_eq!(DIOCGETLIMIT_NR, 39);
    assert_eq!(DIOCSETLIMIT_NR, 40);
    assert_eq!(DIOCKILLSTATES_NR, 41);
    assert_eq!(DIOCCLRSTATES_NR, 18);
}
