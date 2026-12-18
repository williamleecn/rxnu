#![forbid(unsafe_code)]

//! Stage M187 (`v36.2.0`, Phase XXXVIII) — External Host Integration Tests (Part 1: `01..07`) for
//! Darwin 24.2 / IETF RFC 8985 TCP `RACK-TLP` Microsecond Time-Based Loss Detection, `PTO` Tail
//! Loss Probe & `DSACK` Reordering Window Engine (`/dev/tcprack`).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_tcp_rack_tlp::*;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

#[test]
fn test_m187_01_tcp_rack_tlp_constants_oid_268_and_ioctl_codes() {
    assert_eq!(DEV_TCPRACK_PATH, "/dev/tcprack");
    assert_eq!(KERN_NET_TCP_RACK_TLP_SUMMARY_OID, 268);
    assert_eq!(CTL_KERN_NET_TCP_RACK_TLP_SUMMARY, 268);
    assert_eq!(
        KERN_NET_TCP_RACK_TLP_SUMMARY_NAME,
        "kern.net_tcp_rack_tlp_summary"
    );
    assert_eq!(
        SYSCTL_KERN_NET_TCP_RACK_TLP_SUMMARY_NAME,
        "kern.net_tcp_rack_tlp_summary"
    );
    assert_eq!((TRACK_MAX_FLOWS, TRACK_MAX_SEGS_PER_FLOW), (32, 32));
    assert_eq!(TRACK_DEFAULT_MIN_PTO_US, 10_000);
    assert_eq!(TRACK_FLAG_IS_DSACK, 1);
    assert_eq!(
        (
            TRACK_OP_SEND_SEG,
            TRACK_OP_PROCESS_SACK_DSACK,
            TRACK_OP_SET_GLOBAL_MIN_PTO,
        ),
        (1, 2, 3)
    );
    assert_eq!((TCP_RACK_ACK_WIRE_LEN, TCP_TLP_EVAL_WIRE_LEN), (48, 40));
    assert_eq!(
        (TRACK_IOC_RECORD_ACK, TRACK_IOC_EVAL_TLP),
        (0xC030_5201, 0xC028_5202)
    );
    assert!(GLOBAL_NET_TCP_RACK_TLP
        .format_sysctl_summary()
        .contains("active_flows="));
}

#[test]
fn test_m187_02_rack_ack_48b_and_tlp_eval_40b_wire_codecs() {
    assert_eq!(
        (
            TcpRackSegmentAckWire::SIZE,
            core::mem::size_of::<TcpRackSegmentAckWire>(),
        ),
        (48, 48)
    );
    assert_eq!(
        (
            TcpTlpProbeEvalWire::SIZE,
            core::mem::size_of::<TcpTlpProbeEvalWire>(),
        ),
        (40, 40)
    );

    let mut ack = TcpRackSegmentAckWire::new_process_sack_dsack(
        77,
        5,
        TRACK_FLAG_IS_DSACK,
        1_250_000,
        16_000,
        18_500,
    );
    ack.out_reo_wnd_us = 16_000;
    ack.out_newly_lost_segs = 2;
    ack.out_loss_recoveries = 4;
    ack.out_dsack_adaptations = 3;

    let raw48 = ack.encode();
    assert_eq!(&raw48[0..4], &TRACK_OP_PROCESS_SACK_DSACK.to_le_bytes());
    assert_eq!(&raw48[4..8], &77u32.to_le_bytes());
    assert_eq!(&raw48[8..12], &5u32.to_le_bytes());
    assert_eq!(&raw48[12..16], &TRACK_FLAG_IS_DSACK.to_le_bytes());
    assert_eq!(&raw48[16..24], &1_250_000u64.to_le_bytes());
    assert_eq!(&raw48[24..28], &16_000u32.to_le_bytes());
    assert_eq!(&raw48[28..32], &18_500u32.to_le_bytes());
    assert_eq!(&raw48[32..36], &16_000u32.to_le_bytes());
    assert_eq!(&raw48[36..40], &2u32.to_le_bytes());
    assert_eq!(&raw48[40..44], &4u32.to_le_bytes());
    assert_eq!(&raw48[44..48], &3u32.to_le_bytes());
    assert_eq!(TcpRackSegmentAckWire::decode(&raw48), Some(ack));
    assert_eq!(TcpRackSegmentAckWire::decode(&raw48[..47]), None);

    let mut tlp = TcpTlpProbeEvalWire::new_eval(99, 1, 12_000, 25_000, 50_000);
    tlp.out_pto_us = 49_000;
    tlp.out_tlp_fired = 1;
    tlp.out_tlp_probes_total = 7;

    let raw40 = tlp.encode();
    assert_eq!(&raw40[0..4], &99u32.to_le_bytes());
    assert_eq!(&raw40[4..8], &1u32.to_le_bytes());
    assert_eq!(&raw40[8..12], &12_000u32.to_le_bytes());
    assert_eq!(&raw40[12..16], &25_000u32.to_le_bytes());
    assert_eq!(&raw40[16..24], &50_000u64.to_le_bytes());
    assert_eq!(&raw40[24..32], &49_000u64.to_le_bytes());
    assert_eq!(&raw40[32..36], &1u32.to_le_bytes());
    assert_eq!(&raw40[36..40], &7u32.to_le_bytes());
    assert_eq!(TcpTlpProbeEvalWire::decode(&raw40), Some(tlp));
    assert_eq!(TcpTlpProbeEvalWire::decode(&raw40[..39]), None);
}

#[test]
fn test_m187_03_send_seg_reo_wnd_initialization_and_deferred_zero_rtt_bootstrap() {
    let sub = NetTcpRackTlpSubsystem::new();

    // 1) New flow with min_rtt_us = 24_000 -> reo_wnd_us = 24_000 / 4 = 6_000 us.
    let mut s1 = TcpRackSegmentAckWire::new_send_seg(1, 0, 100_000, 24_000).encode();
    assert_eq!(
        sub.ioctl(1001, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut s1),
        Ok(TCP_RACK_ACK_WIRE_LEN)
    );
    let d1 = TcpRackSegmentAckWire::decode(&s1).unwrap();
    assert_eq!(d1.out_reo_wnd_us, 6_000);
    assert_eq!(
        sub.get_flow(1).unwrap().segs[0],
        RackSegmentState::InFlight { xmit_us: 100_000 }
    );

    // 2) New flow with sub-4ms min_rtt_us = 2_400 -> clamped to 1_000 us floor.
    let mut s2 = TcpRackSegmentAckWire::new_send_seg(2, 0, 100_000, 2_400).encode();
    sub.ioctl(1001, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut s2)
        .unwrap();
    assert_eq!(
        TcpRackSegmentAckWire::decode(&s2).unwrap().out_reo_wnd_us,
        1_000
    );

    // 3) New flow with min_rtt_us = 0 -> reo_wnd_us starts at 0, then bootstraps on first SACK.
    let mut s3 = TcpRackSegmentAckWire::new_send_seg(3, 0, 100_000, 0).encode();
    sub.ioctl(1001, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut s3)
        .unwrap();
    assert_eq!(TcpRackSegmentAckWire::decode(&s3).unwrap().out_reo_wnd_us, 0);

    let mut sack3 =
        TcpRackSegmentAckWire::new_process_sack_dsack(3, 0, 0, 120_000, 20_000, 20_000).encode();
    sub.ioctl(1001, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut sack3)
        .unwrap();
    let d_sack3 = TcpRackSegmentAckWire::decode(&sack3).unwrap();
    assert_eq!(d_sack3.out_reo_wnd_us, 5_000);
    assert_eq!(
        sub.get_flow(3).unwrap().segs[0],
        RackSegmentState::Sacked { xmit_us: 100_000 }
    );
}

#[test]
fn test_m187_04_rfc8985_rack_microsecond_time_based_loss_detection_and_xmit_order_guard() {
    let sub = NetTcpRackTlpSubsystem::new();

    // Flow 10: min_rtt = 20_000 us -> initial reo_wnd = 5_000 us.
    // Transmit segs 0..=3 at 100_000, 101_000, 102_000, 105_000 us.
    // Also retransmit seg 2 at t = 110_000 us (> seg 3's xmit 105_000 us!) to verify RFC 8985
    // `seg_xmit_us <= acked_xmit_us` ordering protection.
    for (seq, xmit) in [(0, 100_000u64), (1, 101_000), (2, 110_000), (3, 105_000)] {
        let mut w = TcpRackSegmentAckWire::new_send_seg(10, seq, xmit, 20_000).encode();
        sub.ioctl(2001, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut w)
            .unwrap();
    }

    // SACK seg 3 (acked_xmit_us = 105_000) with rack_rtt = 20_000, reo_wnd = 5_000 (window = 25_000):
    // 1) At now = 124_999 us: seg 0 needs 100_000 + 25_000 = 125_000 <= now -> 0 newly lost!
    let mut early =
        TcpRackSegmentAckWire::new_process_sack_dsack(10, 3, 0, 124_999, 20_000, 20_000).encode();
    sub.ioctl(2001, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut early)
        .unwrap();
    let d_early = TcpRackSegmentAckWire::decode(&early).unwrap();
    assert_eq!(
        (d_early.out_newly_lost_segs, d_early.out_loss_recoveries),
        (0, 0)
    );

    // 2) At now = 126_000 us:
    // - seg 0 (100_000 + 25_000 = 125_000 <= 126_000) -> LostMarked!
    // - seg 1 (101_000 + 25_000 = 126_000 <= 126_000) -> LostMarked!
    // - seg 2 (xmit 110_000 > acked_xmit 105_000) -> stays InFlight!
    let mut expire =
        TcpRackSegmentAckWire::new_process_sack_dsack(10, 3, 0, 126_000, 20_000, 20_000).encode();
    sub.ioctl(2001, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut expire)
        .unwrap();
    let d_exp = TcpRackSegmentAckWire::decode(&expire).unwrap();
    assert_eq!(
        (
            d_exp.out_reo_wnd_us,
            d_exp.out_newly_lost_segs,
            d_exp.out_loss_recoveries,
        ),
        (5_000, 2, 1)
    );

    let snap = sub.get_flow(10).unwrap();
    assert_eq!(
        snap.segs[0],
        RackSegmentState::LostMarked { xmit_us: 100_000 }
    );
    assert_eq!(
        snap.segs[1],
        RackSegmentState::LostMarked { xmit_us: 101_000 }
    );
    assert_eq!(
        snap.segs[2],
        RackSegmentState::InFlight { xmit_us: 110_000 }
    );
    assert_eq!(snap.segs[3], RackSegmentState::Sacked { xmit_us: 105_000 });
    assert_eq!((snap.inflight_count(), snap.lost_marked_count()), (1, 2));

    // 3) Duplicate SACK on seg 3 does NOT double-count already LostMarked segs 0 & 1.
    let mut dup =
        TcpRackSegmentAckWire::new_process_sack_dsack(10, 3, 0, 127_000, 20_000, 20_000).encode();
    sub.ioctl(2001, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut dup)
        .unwrap();
    let d_dup = TcpRackSegmentAckWire::decode(&dup).unwrap();
    assert_eq!(
        (d_dup.out_newly_lost_segs, d_dup.out_loss_recoveries),
        (0, 1)
    );
}

#[test]
fn test_m187_05_rfc8985_dsack_reordering_window_widening_prevents_spurious_loss() {
    let sub = NetTcpRackTlpSubsystem::new();

    // Flow 20: min_rtt = 20_000 us -> initial reo_wnd = 5_000 us.
    for (seq, xmit) in [(0, 200_000u64), (1, 202_000), (2, 204_000)] {
        sub.send_segment(3001, 20, seq, xmit, 20_000).unwrap();
    }
    assert_eq!(sub.get_flow(20).unwrap().reo_wnd_us, 5_000);

    // Arrival of DSACK on seg 2 at now = 230_000 us:
    // Without DSACK widening, 200_000 + 20_000 + 5_000 = 225_000 <= 230_000 would mark seg 0 & 1 lost!
    // With TRACK_FLAG_IS_DSACK, reo_wnd widens to min_rtt (20_000), so threshold becomes
    // 200_000 + 20_000 + 20_000 = 240_000 > 230_000 -> 0 spurious losses!
    let mut dsack = TcpRackSegmentAckWire::new_process_sack_dsack(
        20,
        2,
        TRACK_FLAG_IS_DSACK,
        230_000,
        20_000,
        20_000,
    )
    .encode();
    sub.ioctl(3001, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut dsack)
        .unwrap();
    let d = TcpRackSegmentAckWire::decode(&dsack).unwrap();
    assert_eq!(
        (
            d.out_reo_wnd_us,
            d.out_newly_lost_segs,
            d.out_loss_recoveries,
            d.out_dsack_adaptations,
        ),
        (20_000, 0, 0, 1)
    );
    assert_eq!(sub.dsack_reo_adaptations_count(), 1);
    assert_eq!(sub.get_flow(20).unwrap().inflight_count(), 2);

    // Subsequent SEND_SEG on existing flow 20 preserves widened DSACK reo_wnd_us = 20_000.
    let snap = sub.send_segment(3001, 20, 3, 231_000, 20_000).unwrap();
    assert_eq!(snap.reo_wnd_us, 20_000);
}

#[test]
fn test_m187_06_rfc8985_tlp_pto_single_flight_wc_delack_multi_flight_and_min_pto_floor() {
    let sub = NetTcpRackTlpSubsystem::new();
    assert_eq!(sub.min_pto_us(), TRACK_DEFAULT_MIN_PTO_US);

    // 1) flight_segs == 1: pto_us = max(2 * 8_000 + 25_000, 10_000) = 41_000 us.
    let mut below_1 = TcpTlpProbeEvalWire::new_eval(1, 1, 8_000, 25_000, 40_999).encode();
    sub.ioctl(4001, NON_ROOT_EUID, TRACK_IOC_EVAL_TLP, &mut below_1)
        .unwrap();
    let d_b1 = TcpTlpProbeEvalWire::decode(&below_1).unwrap();
    assert_eq!(
        (
            d_b1.out_pto_us,
            d_b1.out_tlp_fired,
            d_b1.out_tlp_probes_total
        ),
        (41_000, 0, 0)
    );

    let mut fire_1 = TcpTlpProbeEvalWire::new_eval(1, 1, 8_000, 25_000, 41_000).encode();
    sub.ioctl(4001, NON_ROOT_EUID, TRACK_IOC_EVAL_TLP, &mut fire_1)
        .unwrap();
    let d_f1 = TcpTlpProbeEvalWire::decode(&fire_1).unwrap();
    assert_eq!(
        (
            d_f1.out_pto_us,
            d_f1.out_tlp_fired,
            d_f1.out_tlp_probes_total
        ),
        (41_000, 1, 1)
    );

    // 2) flight_segs == 3 (> 1): wc_delack_us is omitted -> pto_us = max(2 * 8_000, 10_000) = 16_000 us.
    let mut fire_multi = TcpTlpProbeEvalWire::new_eval(1, 3, 8_000, 25_000, 16_000).encode();
    sub.ioctl(4001, NON_ROOT_EUID, TRACK_IOC_EVAL_TLP, &mut fire_multi)
        .unwrap();
    let d_fm = TcpTlpProbeEvalWire::decode(&fire_multi).unwrap();
    assert_eq!(
        (
            d_fm.out_pto_us,
            d_fm.out_tlp_fired,
            d_fm.out_tlp_probes_total
        ),
        (16_000, 1, 2)
    );

    // 3) Low SRTT (srtt_us = 1_500, flight_segs = 2): 2 * 1_500 = 3_000 -> clamped to default min_pto_us = 10_000.
    let mut clamped = TcpTlpProbeEvalWire::new_eval(1, 2, 1_500, 20_000, 9_999).encode();
    sub.ioctl(4001, NON_ROOT_EUID, TRACK_IOC_EVAL_TLP, &mut clamped)
        .unwrap();
    let d_cl = TcpTlpProbeEvalWire::decode(&clamped).unwrap();
    assert_eq!(
        (
            d_cl.out_pto_us,
            d_cl.out_tlp_fired,
            d_cl.out_tlp_probes_total
        ),
        (10_000, 0, 2)
    );

    // 4) Idle pipe (`flight_segs == 0`) computes PTO cleanly but never fires a TLP probe.
    let mut idle_pipe = TcpTlpProbeEvalWire::new_eval(1, 0, 8_000, 25_000, 500_000).encode();
    sub.ioctl(4001, NON_ROOT_EUID, TRACK_IOC_EVAL_TLP, &mut idle_pipe)
        .unwrap();
    let d_idle = TcpTlpProbeEvalWire::decode(&idle_pipe).unwrap();
    assert_eq!(
        (
            d_idle.out_pto_us,
            d_idle.out_tlp_fired,
            d_idle.out_tlp_probes_total
        ),
        (16_000, 0, 2)
    );
    assert_eq!(sub.tlp_probes_sent_count(), 2);
}

#[test]
fn test_m187_07_set_global_min_pto_root_guard_unpriv_denials_and_range_validation() {
    let sub = NetTcpRackTlpSubsystem::new();

    // Non-root caller denied with Eperm and increments unpriv_denials (even with out-of-range payload).
    for candidate in [2_500u32, 500] {
        let mut req = TcpRackSegmentAckWire::new_set_global_min_pto(candidate).encode();
        assert_eq!(
            sub.ioctl(5001, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut req),
            Err(Errno::Eperm)
        );
    }
    assert_eq!(sub.unpriv_denials_count(), 2);
    assert_eq!(sub.min_pto_us(), TRACK_DEFAULT_MIN_PTO_US);

    // Root out-of-range bounds [1_000..=1_000_000] rejected with Einval without incrementing unpriv_denials.
    for bad in [0u32, 999, 1_000_001, u32::MAX] {
        let mut req = TcpRackSegmentAckWire::new_set_global_min_pto(bad).encode();
        assert_eq!(
            sub.ioctl(1, ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut req),
            Err(Errno::Einval)
        );
    }
    assert_eq!(sub.unpriv_denials_count(), 2);

    // Root sets exact lower & upper boundaries, then 2_000 us datacenter PTO floor.
    for valid in [1_000u32, 1_000_000, 2_000] {
        let mut req = TcpRackSegmentAckWire::new_set_global_min_pto(valid).encode();
        assert_eq!(
            sub.ioctl(1, ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut req),
            Ok(TCP_RACK_ACK_WIRE_LEN)
        );
        assert_eq!(sub.min_pto_us(), valid);
    }

    // Verify new min_pto_us = 2_000 us governs TLP evaluation (2 * 1_500 = 3_000 >= 2_000 -> pto = 3_000).
    let mut eval = TcpTlpProbeEvalWire::new_eval(5, 2, 1_500, 0, 3_000).encode();
    sub.ioctl(5001, NON_ROOT_EUID, TRACK_IOC_EVAL_TLP, &mut eval)
        .unwrap();
    let d_eval = TcpTlpProbeEvalWire::decode(&eval).unwrap();
    assert_eq!((d_eval.out_pto_us, d_eval.out_tlp_fired), (3_000, 1));
}
