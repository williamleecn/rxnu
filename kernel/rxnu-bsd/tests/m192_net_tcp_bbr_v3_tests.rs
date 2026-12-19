#![forbid(unsafe_code)]

//! Stage M192 (`v37.2.0`, Phase XXXIX) — External Host Integration Tests (Part 1: `01..06`) for
//! Darwin 24.2 / IETF TCP `BBRv3` `Startup / Drain / ProbeBW / ProbeRTT` State Machine, `BtlBw`
//! Windowed Max-Filter, `ECN/L4S` Headroom Cuts, and Global Max-Rate Ceiling (`/dev/bbrpace`).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_tcp_bbr_v3::*;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

#[test]
fn test_m192_01_bbr_v3_constants_oid_273_phases_flags_and_ioctl_codes() {
    assert_eq!(DEV_BBRPACE_PATH, "/dev/bbrpace");
    assert_eq!(KERN_NET_TCP_BBR_V3_SUMMARY_OID, 273);
    assert_eq!(CTL_KERN_NET_TCP_BBR_V3_SUMMARY, 273);
    assert_eq!(KERN_NET_TCP_BBR_V3_SUMMARY_NAME, "kern.net_tcp_bbr_v3_summary");
    assert_eq!(SYSCTL_KERN_NET_TCP_BBR_V3_SUMMARY_NAME, "kern.net_tcp_bbr_v3_summary");
    assert_eq!(
        (BBR_PHASE_STARTUP, BBR_PHASE_DRAIN, BBR_PHASE_PROBE_BW, BBR_PHASE_PROBE_RTT),
        (1, 2, 3, 4)
    );
    assert_eq!(
        (
            BBR_SAMPLE_FLAG_APP_LIMITED,
            BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU,
            BBR_SAMPLE_FLAG_PROBE_RTT_DUE,
        ),
        (1, 2, 4)
    );
    assert_eq!(BBR_MAX_FLOWS, 32);
    assert_eq!((BBR_LOSS_THRESH_BP, BBR_ECN_CE_THRESH_BP), (200, 2_000));
    assert_eq!((BBR_OP_INGEST_SAMPLE, BBR_OP_SET_GLOBAL_MAX_RATE), (1, 2));
    assert_eq!((TCP_BBR_SAMPLE_WIRE_LEN, TCP_BBR_QUERY_WIRE_LEN), (48, 40));
    assert_eq!((BBR_IOC_INGEST_SAMPLE, BBR_IOC_QUERY_PACING), (0xC030_4201, 0x4028_4202));
    assert!(GLOBAL_NET_TCP_BBR_V3.format_sysctl_summary().contains("active_flows="));
}

#[test]
fn test_m192_02_rate_sample_48b_and_pacing_query_40b_wire_codecs() {
    assert_eq!((TcpBbrRateSampleWire::SIZE, core::mem::size_of::<TcpBbrRateSampleWire>()), (48, 48));
    assert_eq!((TcpBbrPacingQueryWire::SIZE, core::mem::size_of::<TcpBbrPacingQueryWire>()), (40, 40));

    let mut sample = TcpBbrRateSampleWire::new_ingest_sample(
        42,
        15_000,
        250,
        2_100,
        BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU,
        400_000_000,
    );
    sample.out_phase = BBR_PHASE_DRAIN;
    sample.out_headroom_cuts = 3;
    sample.out_btl_bw_bps = 400_000_000;

    let raw48 = sample.encode();
    assert_eq!(&raw48[0..4], &BBR_OP_INGEST_SAMPLE.to_le_bytes());
    assert_eq!(&raw48[4..8], &42u32.to_le_bytes());
    assert_eq!(&raw48[8..12], &15_000u32.to_le_bytes());
    assert_eq!(&raw48[12..16], &250u32.to_le_bytes());
    assert_eq!(&raw48[16..20], &2_100u32.to_le_bytes());
    assert_eq!(&raw48[20..24], &BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU.to_le_bytes());
    assert_eq!(&raw48[24..32], &400_000_000u64.to_le_bytes());
    assert_eq!(&raw48[32..36], &BBR_PHASE_DRAIN.to_le_bytes());
    assert_eq!(&raw48[36..40], &3u32.to_le_bytes());
    assert_eq!(&raw48[40..48], &400_000_000u64.to_le_bytes());
    assert_eq!(TcpBbrRateSampleWire::decode(&raw48), Some(sample));
    assert_eq!(TcpBbrRateSampleWire::decode(&raw48[..47]), None);

    let mut query = TcpBbrPacingQueryWire::new_query(42);
    query.out_phase = BBR_PHASE_PROBE_BW;
    query.out_btl_bw_bps = 400_000_000;
    query.out_pacing_rate_bps = 340_000_000;
    query.out_cwnd_target_bytes = 637_500;
    query.out_min_rtt_us = 15_000;
    query.out_headroom_cuts = 3;

    let raw40 = query.encode();
    assert_eq!(&raw40[0..4], &42u32.to_le_bytes());
    assert_eq!(&raw40[4..8], &BBR_PHASE_PROBE_BW.to_le_bytes());
    assert_eq!(&raw40[8..16], &400_000_000u64.to_le_bytes());
    assert_eq!(&raw40[16..24], &340_000_000u64.to_le_bytes());
    assert_eq!(&raw40[24..32], &637_500u64.to_le_bytes());
    assert_eq!(&raw40[32..36], &15_000u32.to_le_bytes());
    assert_eq!(&raw40[36..40], &3u32.to_le_bytes());
    assert_eq!(TcpBbrPacingQueryWire::decode(&raw40), Some(query));
    assert_eq!(TcpBbrPacingQueryWire::decode(&raw40[..39]), None);
}

#[test]
fn test_m192_03_bbr_v3_state_machine_startup_drain_probebw_probertt_and_pacing_gains() {
    let sub = NetTcpBbrV3Subsystem::new();

    let mut s1 = TcpBbrRateSampleWire::new_ingest_sample(7, 20_000, 0, 0, 0, 100_000_000).encode();
    assert_eq!(
        sub.ioctl(1001, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut s1),
        Ok(TCP_BBR_SAMPLE_WIRE_LEN)
    );
    let d1 = TcpBbrRateSampleWire::decode(&s1).unwrap();
    assert_eq!((d1.out_phase, d1.out_headroom_cuts, d1.out_btl_bw_bps), (BBR_PHASE_STARTUP, 0, 100_000_000));

    let mut q1 = TcpBbrPacingQueryWire::new_query(7).encode();
    assert_eq!(
        sub.ioctl(1001, NON_ROOT_EUID, BBR_IOC_QUERY_PACING, &mut q1),
        Ok(TCP_BBR_QUERY_WIRE_LEN)
    );
    let dq1 = TcpBbrPacingQueryWire::decode(&q1).unwrap();
    assert_eq!(
        (dq1.out_phase, dq1.out_btl_bw_bps, dq1.out_pacing_rate_bps, dq1.out_cwnd_target_bytes, dq1.out_min_rtt_us),
        (BBR_PHASE_STARTUP, 100_000_000, 277_000_000, 250_000, 20_000)
    );

    let mut s2 = TcpBbrRateSampleWire::new_ingest_sample(
        7,
        24_000,
        0,
        0,
        BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU,
        100_000_000,
    )
    .encode();
    sub.ioctl(1001, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut s2).unwrap();
    assert_eq!(TcpBbrRateSampleWire::decode(&s2).unwrap().out_phase, BBR_PHASE_DRAIN);
    assert_eq!(sub.probe_bw_transitions_count(), 0);

    let mut q2 = TcpBbrPacingQueryWire::new_query(7);
    sub.query_pacing_wire(&mut q2).unwrap();
    assert_eq!(
        (q2.out_phase, q2.out_pacing_rate_bps, q2.out_cwnd_target_bytes),
        (BBR_PHASE_DRAIN, 36_000_000, 250_000)
    );

    let mut s3 = TcpBbrRateSampleWire::new_ingest_sample(7, 20_000, 0, 0, 0, 100_000_000).encode();
    sub.ioctl(1001, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut s3).unwrap();
    assert_eq!(TcpBbrRateSampleWire::decode(&s3).unwrap().out_phase, BBR_PHASE_PROBE_BW);
    assert_eq!(sub.probe_bw_transitions_count(), 1);

    let mut q3 = TcpBbrPacingQueryWire::new_query(7);
    sub.query_pacing_wire(&mut q3).unwrap();
    assert_eq!(
        (q3.out_phase, q3.out_pacing_rate_bps, q3.out_cwnd_target_bytes),
        (BBR_PHASE_PROBE_BW, 100_000_000, 250_000)
    );

    let mut s4 = TcpBbrRateSampleWire::new_ingest_sample(
        7,
        16_000,
        0,
        0,
        BBR_SAMPLE_FLAG_PROBE_RTT_DUE,
        90_000_000,
    )
    .encode();
    sub.ioctl(1001, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut s4).unwrap();
    assert_eq!(TcpBbrRateSampleWire::decode(&s4).unwrap().out_phase, BBR_PHASE_PROBE_RTT);

    let mut q4 = TcpBbrPacingQueryWire::new_query(7);
    sub.query_pacing_wire(&mut q4).unwrap();
    assert_eq!(
        (q4.out_phase, q4.out_pacing_rate_bps, q4.out_cwnd_target_bytes, q4.out_min_rtt_us),
        (BBR_PHASE_PROBE_RTT, 50_000_000, 5_840, 16_000)
    );

    let mut s5 = TcpBbrRateSampleWire::new_ingest_sample(7, 16_000, 0, 0, 0, 100_000_000).encode();
    sub.ioctl(1001, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut s5).unwrap();
    assert_eq!(TcpBbrRateSampleWire::decode(&s5).unwrap().out_phase, BBR_PHASE_PROBE_BW);
    assert_eq!((sub.probe_bw_transitions_count(), sub.rate_samples_count()), (1, 5));
}

#[test]
fn test_m192_04_btlbw_windowed_max_filter_app_limited_protection_and_min_rtt_floor() {
    let sub = NetTcpBbrV3Subsystem::new();

    let snap1 = sub.ingest_sample(2001, 15, 4_000, 0, 0, 0, 1_000_000).unwrap();
    assert_eq!((snap1.btl_bw_bps, snap1.min_rtt_us, snap1.cwnd_target_bytes()), (1_000_000, 4_000, 14_600));

    let snap2 = sub.ingest_sample(2001, 15, 2_500, 0, 0, 0, 80_000_000).unwrap();
    assert_eq!((snap2.btl_bw_bps, snap2.min_rtt_us), (80_000_000, 2_500));

    let snap3 = sub
        .ingest_sample(2001, 15, 12_000, 0, 0, BBR_SAMPLE_FLAG_APP_LIMITED, 5_000_000)
        .unwrap();
    assert_eq!((snap3.btl_bw_bps, snap3.min_rtt_us), (80_000_000, 2_500));

    let snap4 = sub
        .ingest_sample(2001, 15, 3_000, 0, 0, BBR_SAMPLE_FLAG_APP_LIMITED, 120_000_000)
        .unwrap();
    assert_eq!((snap4.btl_bw_bps, snap4.min_rtt_us), (120_000_000, 2_500));
}

#[test]
fn test_m192_05_ecn_l4s_ce_20pct_and_loss_2pct_headroom_085x_cuts_and_recovery() {
    let sub = NetTcpBbrV3Subsystem::new();

    sub.ingest_sample(3001, 22, 20_000, 199, 1_999, BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU, 200_000_000)
        .unwrap();
    let clean_pbw = sub.ingest_sample(3001, 22, 20_000, 199, 1_999, 0, 200_000_000).unwrap();
    assert_eq!(
        (
            clean_pbw.phase,
            clean_pbw.headroom_active,
            clean_pbw.headroom_cuts,
            clean_pbw.pacing_rate_bps(),
            clean_pbw.cwnd_target_bytes(),
        ),
        (BBR_PHASE_PROBE_BW, false, 0, 200_000_000, 500_000)
    );
    assert_eq!(sub.ecn_loss_headroom_cuts_count(), 0);

    let loss_cut = sub
        .ingest_sample(3001, 22, 20_000, BBR_LOSS_THRESH_BP, 0, 0, 200_000_000)
        .unwrap();
    assert!(loss_cut.headroom_active);
    assert_eq!(loss_cut.headroom_cuts, 1);

    let mut q_loss = TcpBbrPacingQueryWire::new_query(22);
    sub.query_pacing_wire(&mut q_loss).unwrap();
    assert_eq!(
        (q_loss.out_pacing_rate_bps, q_loss.out_cwnd_target_bytes, q_loss.out_headroom_cuts),
        (170_000_000, 425_000, 1)
    );

    let recovered = sub.ingest_sample(3001, 22, 20_000, 0, 500, 0, 200_000_000).unwrap();
    assert!(!recovered.headroom_active);
    assert_eq!(
        (recovered.pacing_rate_bps(), recovered.cwnd_target_bytes(), recovered.headroom_cuts),
        (200_000_000, 500_000, 1)
    );

    let ecn_cut = sub
        .ingest_sample(3001, 22, 20_000, 0, BBR_ECN_CE_THRESH_BP, 0, 200_000_000)
        .unwrap();
    assert!(ecn_cut.headroom_active);
    assert_eq!((ecn_cut.headroom_cuts, sub.ecn_loss_headroom_cuts_count()), (2, 2));
    assert_eq!((ecn_cut.pacing_rate_bps(), ecn_cut.cwnd_target_bytes()), (170_000_000, 425_000));

    let prtt_ecn = sub
        .ingest_sample(3001, 22, 20_000, 0, 2_500, BBR_SAMPLE_FLAG_PROBE_RTT_DUE, 200_000_000)
        .unwrap();
    assert_eq!(
        (prtt_ecn.phase, prtt_ecn.pacing_rate_bps(), prtt_ecn.cwnd_target_bytes(), prtt_ecn.headroom_cuts),
        (BBR_PHASE_PROBE_RTT, 85_000_000, 5_840, 3)
    );
}

#[test]
fn test_m192_06_set_global_max_rate_root_guard_unpriv_denials_and_btlbw_capping() {
    let sub = NetTcpBbrV3Subsystem::new();
    assert_eq!(sub.global_max_rate_bps(), BBR_DEFAULT_GLOBAL_MAX_RATE_BPS);

    for candidate in [50_000_000u64, 500_000] {
        let mut req = TcpBbrRateSampleWire::new_set_global_max_rate(candidate).encode();
        assert_eq!(
            sub.ioctl(4001, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut req),
            Err(Errno::Eperm)
        );
    }
    assert_eq!(
        (sub.unpriv_denials_count(), sub.global_max_rate_bps()),
        (2, BBR_DEFAULT_GLOBAL_MAX_RATE_BPS)
    );

    for bad in [0u64, 999_999] {
        let mut req = TcpBbrRateSampleWire::new_set_global_max_rate(bad).encode();
        assert_eq!(sub.ioctl(1, ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut req), Err(Errno::Einval));
    }
    assert_eq!(sub.unpriv_denials_count(), 2);

    for valid in [1_000_000u64, 50_000_000] {
        let mut req = TcpBbrRateSampleWire::new_set_global_max_rate(valid).encode();
        assert_eq!(
            sub.ioctl(1, ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut req),
            Ok(TCP_BBR_SAMPLE_WIRE_LEN)
        );
        assert_eq!(sub.global_max_rate_bps(), valid);
    }

    let mut sample = TcpBbrRateSampleWire::new_ingest_sample(31, 10_000, 0, 0, 0, 250_000_000).encode();
    sub.ioctl(4001, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut sample).unwrap();
    assert_eq!(TcpBbrRateSampleWire::decode(&sample).unwrap().out_btl_bw_bps, 50_000_000);
    assert_eq!(sub.get_flow(31).unwrap().btl_bw_bps, 50_000_000);
}
