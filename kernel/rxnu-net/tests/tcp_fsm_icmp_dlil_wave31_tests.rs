#![forbid(unsafe_code)]

use rxnu_net::tcp_fsm_icmp_dlil_darwin25::*;

#[test]
fn test_tcp_11_states_and_predicates() {
    let states = [
        (TCPS_CLOSED, "CLOSED"),
        (TCPS_LISTEN, "LISTEN"),
        (TCPS_SYN_SENT, "SYN_SENT"),
        (TCPS_SYN_RECEIVED, "SYN_RCVD"),
        (TCPS_ESTABLISHED, "ESTABLISHED"),
        (TCPS_CLOSE_WAIT, "CLOSE_WAIT"),
        (TCPS_FIN_WAIT_1, "FIN_WAIT_1"),
        (TCPS_CLOSING, "CLOSING"),
        (TCPS_LAST_ACK, "LAST_ACK"),
        (TCPS_FIN_WAIT_2, "FIN_WAIT_2"),
        (TCPS_TIME_WAIT, "TIME_WAIT"),
    ];
    assert_eq!(states.len(), TCP_NSTATES);
    assert_eq!(TCP6_NSTATES, 11);
    for (idx, (state, name)) in states.iter().enumerate() {
        assert_eq!(*state, idx as i32);
        assert_eq!(tcp_state_name(*state), Some(*name));
    }
    assert_eq!(tcp_state_name(-1), None);
    assert_eq!(tcp_state_name(TCP_NSTATES as i32), None);

    assert!(!tcps_havercvdsyn(TCPS_SYN_SENT));
    assert!(tcps_havercvdsyn(TCPS_SYN_RECEIVED));
    assert!(!tcps_haveestablished(TCPS_SYN_RECEIVED));
    assert!(tcps_haveestablished(TCPS_ESTABLISHED));
    assert!(!tcps_havercvdfin(TCPS_FIN_WAIT_2));
    assert!(tcps_havercvdfin(TCPS_TIME_WAIT));
    assert!(tcps_havercvdfin2(TCPS_CLOSE_WAIT));
    assert!(tcps_havercvdfin2(TCPS_CLOSING));
    assert!(tcps_havercvdfin2(TCPS_LAST_ACK));
    assert!(tcps_havercvdfin2(TCPS_TIME_WAIT));
    assert!(!tcps_havercvdfin2(TCPS_ESTABLISHED));
    assert!(!tcps_havercvdfin2(TCPS_FIN_WAIT_1));
}

#[test]
fn test_tcp_outflags_exact_xnu_table() {
    let expected = [
        TH_RST | TH_ACK, // CLOSED
        0,               // LISTEN
        TH_SYN,          // SYN_SENT
        TH_SYN | TH_ACK, // SYN_RECEIVED
        TH_ACK,          // ESTABLISHED
        TH_ACK,          // CLOSE_WAIT
        TH_FIN | TH_ACK, // FIN_WAIT_1
        TH_FIN | TH_ACK, // CLOSING
        TH_FIN | TH_ACK, // LAST_ACK
        TH_ACK,          // FIN_WAIT_2
        TH_ACK,          // TIME_WAIT
    ];
    for (state, flags) in expected.iter().enumerate() {
        assert_eq!(tcp_outflags_for_state(state as i32), Some(*flags));
    }
    assert_eq!(tcp_outflags_for_state(-1), None);
    assert_eq!(tcp_outflags_for_state(11), None);
}

#[test]
fn test_tcp_seq_modular_wraparound() {
    let a = 0xFFFF_FFF0u32;
    let b = 0x0000_0010u32;
    assert!(tcp_seq_lt(a, b));
    assert!(tcp_seq_leq(a, b));
    assert!(!tcp_seq_gt(a, b));
    assert!(!tcp_seq_geq(a, b));
    assert_eq!(tcp_seq_sub(b, a), 0x20);
    assert_eq!(tcp_seq_sub(a, b), -0x20);
    assert_eq!(tcp_seq_min(a, b), a);
    assert_eq!(tcp_seq_max(a, b), b);

    // Exact 0xFFFF_FFFF -> 0x0000_0000 boundary
    assert!(tcp_seq_lt(0xFFFF_FFFF, 0x0000_0000));
    assert!(tcp_seq_gt(0x0000_0000, 0xFFFF_FFFF));
    assert!(tcp_seq_leq(42, 42));
    assert!(tcp_seq_geq(42, 42));

    // RFC 7323 timestamp comparisons and CC_INC skipping 0
    assert!(tstmp_lt(0xFFFF_FFFE, 0x0000_0002));
    assert!(tstmp_geq(0x0000_0002, 0xFFFF_FFFE));
    assert_eq!(cc_inc(0xFFFF_FFFF), 1);
    assert_eq!(cc_inc(41), 42);
}

#[test]
fn test_tcp_timer_indices_and_backoff_clamping() {
    assert_eq!(TCPT_REXMT, 0);
    assert_eq!(TCPT_PERSIST, 1);
    assert_eq!(TCPT_KEEP, 2);
    assert_eq!(TCPT_2MSL, 3);
    assert_eq!(TCPT_DELACK, 4);
    assert_eq!(TCPT_NTIMERS, 5);
    assert_eq!(TCP_MAXRXTSHIFT, 12);

    let expected_backoff = [1u32, 2, 4, 8, 16, 32, 64, 64, 64, 64, 64, 64, 64];
    assert_eq!(TCP_BACKOFF, expected_backoff);
    assert_eq!(TCP_BACKOFF.iter().sum::<u32>(), TCP_TOTBACKOFF);
    for (shift, mult) in expected_backoff.iter().enumerate() {
        assert_eq!(tcp_rexmt_backoff_multiplier(shift), *mult);
    }
    assert_eq!(tcp_rexmt_backoff_multiplier(13), 64);
    assert_eq!(tcp_rexmt_backoff_multiplier(999), 64);

    assert_eq!(tcp_syn_backoff_multiplier(0), 1);
    assert_eq!(tcp_syn_backoff_multiplier(4), 1);
    assert_eq!(tcp_syn_backoff_multiplier(5), 2);
    assert_eq!(tcp_syn_backoff_multiplier(12), 64);
    assert_eq!(tcp_syn_backoff_multiplier(100), 64);
}

#[test]
fn test_icmp_echo_request_reply_checksum_roundtrip() {
    let payload = b"RXNU-W31-PING";
    let mut req = IcmpHdrWire::new_echo(ICMP_ECHO, 0x1234, 0x0007);
    let hdr = req.encode_with_checksum(payload);
    let mut pkt = hdr.to_vec();
    pkt.extend_from_slice(payload);

    assert!(icmpv4_checksum_valid(&pkt));
    let decoded = IcmpHdrWire::decode_and_verify(&pkt).expect("valid echo request");
    assert_eq!(decoded.icmp_type, ICMP_ECHO);
    assert_eq!(decoded.icmp_code, 0);
    assert_eq!(decoded.echo_id(), 0x1234);
    assert_eq!(decoded.echo_seq(), 0x0007);
    assert!(icmp_is_infotype(decoded.icmp_type));
    assert!(!icmp_is_errortype(decoded.icmp_type));

    // Corrupt a payload byte and verify checksum rejects it
    let mut bad = pkt.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(!icmpv4_checksum_valid(&bad));
    assert_eq!(IcmpHdrWire::decode_and_verify(&bad), None);

    // Echo reply roundtrip
    let mut rep = IcmpHdrWire::new_echo(ICMP_ECHOREPLY, 0x1234, 0x0007);
    let rep_hdr = rep.encode_with_checksum(payload);
    let mut rep_pkt = rep_hdr.to_vec();
    rep_pkt.extend_from_slice(payload);
    let rep_dec = IcmpHdrWire::decode_and_verify(&rep_pkt).expect("valid echo reply");
    assert_eq!(rep_dec.icmp_type, ICMP_ECHOREPLY);
    assert_eq!(rep_dec.echo_id(), 0x1234);
    assert_eq!(rep_dec.echo_seq(), 0x0007);
}

#[test]
fn test_icmp_unreach_needfrag_roundtrip() {
    let mut unreach = IcmpHdrWire::new_unreach_needfrag(1420);
    let dummy_ip = [0x45u8; 28]; // 20B IP header + 8B original payload
    let hdr = unreach.encode_with_checksum(&dummy_ip);
    let mut pkt = hdr.to_vec();
    pkt.extend_from_slice(&dummy_ip);

    assert_eq!(pkt.len(), ICMP_ADVLENMIN);
    let decoded = IcmpHdrWire::decode_and_verify(&pkt).expect("valid needfrag");
    assert_eq!(decoded.icmp_type, ICMP_UNREACH);
    assert_eq!(decoded.icmp_code, ICMP_UNREACH_NEEDFRAG);
    assert_eq!(decoded.next_mtu(), 1420);
    assert!(icmp_is_errortype(decoded.icmp_type));
    assert!(!icmp_is_infotype(decoded.icmp_type));
    assert_eq!(ICMP_UNREACH_PRECEDENCE_CUTOFF, 15);
    assert_eq!(IcmpHdrWire::decode(&[0u8; 7]), None);
}

#[test]
fn test_icmp_type_code_and_sysctl_constants() {
    assert_eq!(ICMP_MINLEN, 8);
    assert_eq!(ICMP_TSLEN, 20);
    assert_eq!(ICMP_MASKLEN, 12);
    assert_eq!(ICMP_SOURCEQUENCH, 4);
    assert_eq!(ICMP_REDIRECT, 5);
    assert_eq!(ICMP_ROUTERADVERT, 9);
    assert_eq!(ICMP_ROUTERSOLICIT, 10);
    assert_eq!(ICMP_TIMXCEED, 11);
    assert_eq!(ICMP_PARAMPROB, 12);
    assert_eq!(ICMP_TSTAMP, 13);
    assert_eq!(ICMP_TSTAMPREPLY, 14);
    assert_eq!(ICMPCTL_MASKREPL, 1);
    assert_eq!(ICMPCTL_MAXID, 6);
}

#[test]
fn test_llreach_gif_and_dlil_constants() {
    assert_eq!(IF_LLREACHINFO_ADDRLEN, 64);
    assert_eq!(IF_LLREACHINFO_RESERVED2, 16);
    assert_eq!(IF_LLREACH_MAXLEN, 6);
    assert!(ifnet_llreach_is_reachable(100, 30, 129));
    assert!(!ifnet_llreach_is_reachable(100, 30, 130));
    assert!(!ifnet_llreach_is_reachable(100, 0, 100));
    assert!(!ifnet_llreach_is_reachable(100, 30, 99));

    assert_eq!(GIF_MTU, 1280);
    assert_eq!(GIF_MTU_MIN, 1280);
    assert_eq!(GIF_MTU_MAX, 8192);
    assert_eq!(IFGIF_DETACHING, 0x1);

    assert_eq!(DLIL_DESC_ETYPE2, 4);
    assert_eq!(DLIL_DESC_SAP, 5);
    assert_eq!(DLIL_DESC_SNAP, 6);
    assert_eq!(DLIL_IFF_TSO, 0x01);
    assert_eq!(DLIL_IFF_INTERNAL, 0x02);
    assert_eq!(DLIL_IFF_BRIDGE, 0x04);
    assert_eq!(DLIL_OUTPUT_FLAGS_SKIP_IF_FILTERS, 0x2);
}
