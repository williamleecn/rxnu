//! Stage M192 (`v37.2.0`, Phase XXXIX) — External Host Integration Tests for Darwin 24.2 /
//! IETF TCP `BBRv3` `Startup / Drain / ProbeBW / ProbeRTT` State Machine, `BtlBw` Windowed
//! Max-Filter & `ECN/L4S` Headroom Pacing Engine (`/dev/bbrpace` and `sysctl [1, 273]`
//! `kern.net_tcp_bbr_v3_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_tcp_bbr_v3::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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

    // 1) Initial sample enters STARTUP (1): BtlBw = 100 Mbps, min_rtt = 20_000 us.
    // Pacing = 100_000_000 * 277 / 100 = 277_000_000 bps; BDP = (100_000_000 / 8) * 20_000 / 1e6 = 250_000 B.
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

    // 2) PIPE_FULL_PLATEAU transitions STARTUP (1) -> DRAIN (2): pacing = 100_000_000 * 36 / 100 = 36_000_000 bps.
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

    // 3) Next sample in DRAIN transitions DRAIN (2) -> PROBE_BW (3) and increments probe_bw_transitions -> 1.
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

    // 4) PROBE_RTT_DUE enters PROBE_RTT (4): pacing = btl / 2 = 50_000_000 bps, cwnd = 4 * 1460 = 5_840 B.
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

    // 5) Subsequent sample without PROBE_RTT_DUE returns PROBE_RTT (4) -> PROBE_BW (3)
    // without incrementing DRAIN -> PROBE_BW transition counter.
    let mut s5 = TcpBbrRateSampleWire::new_ingest_sample(7, 16_000, 0, 0, 0, 100_000_000).encode();
    sub.ioctl(1001, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut s5).unwrap();
    assert_eq!(TcpBbrRateSampleWire::decode(&s5).unwrap().out_phase, BBR_PHASE_PROBE_BW);
    assert_eq!((sub.probe_bw_transitions_count(), sub.rate_samples_count()), (1, 5));
}

#[test]
fn test_m192_04_btlbw_windowed_max_filter_app_limited_protection_and_min_rtt_floor() {
    let sub = NetTcpBbrV3Subsystem::new();

    // Bootstrap flow 15 with low-BDP parameters (1 Mbps, 4 ms RTT -> raw BDP = 500 B -> clamped to 14_600 B).
    let snap1 = sub.ingest_sample(2001, 15, 4_000, 0, 0, 0, 1_000_000).unwrap();
    assert_eq!((snap1.btl_bw_bps, snap1.min_rtt_us, snap1.cwnd_target_bytes()), (1_000_000, 4_000, 14_600));

    // Higher non-app-limited sample raises BtlBw to 80 Mbps and lowers min_rtt_us to 2_500 us.
    let snap2 = sub.ingest_sample(2001, 15, 2_500, 0, 0, 0, 80_000_000).unwrap();
    assert_eq!((snap2.btl_bw_bps, snap2.min_rtt_us), (80_000_000, 2_500));

    // App-limited sample with much lower rate (5 Mbps) and higher RTT (12_000 us) NEVER lowers BtlBw or raises min_rtt!
    let snap3 = sub
        .ingest_sample(2001, 15, 12_000, 0, 0, BBR_SAMPLE_FLAG_APP_LIMITED, 5_000_000)
        .unwrap();
    assert_eq!((snap3.btl_bw_bps, snap3.min_rtt_us), (80_000_000, 2_500));

    // App-limited sample that actually exceeds prior BtlBw (120 Mbps) DOES raise BtlBw!
    let snap4 = sub
        .ingest_sample(2001, 15, 3_000, 0, 0, BBR_SAMPLE_FLAG_APP_LIMITED, 120_000_000)
        .unwrap();
    assert_eq!((snap4.btl_bw_bps, snap4.min_rtt_us), (120_000_000, 2_500));
}

#[test]
fn test_m192_05_ecn_l4s_ce_20pct_and_loss_2pct_headroom_085x_cuts_and_recovery() {
    let sub = NetTcpBbrV3Subsystem::new();

    // Advance flow 22 into PROBE_BW at 200 Mbps, min_rtt = 20_000 us (BDP = 500_000 B).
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

    // 1) Exact loss threshold (200 bp = 2.00%) triggers 0.85x headroom:
    // pacing = 200_000_000 * 85 / 100 = 170_000_000 bps; cwnd = 500_000 * 85 / 100 = 425_000 B.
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

    // 2) Clean round clears headroom_active back to 1.00x while preserving cumulative headroom_cuts == 1.
    let recovered = sub.ingest_sample(3001, 22, 20_000, 0, 500, 0, 200_000_000).unwrap();
    assert!(!recovered.headroom_active);
    assert_eq!(
        (recovered.pacing_rate_bps(), recovered.cwnd_target_bytes(), recovered.headroom_cuts),
        (200_000_000, 500_000, 1)
    );

    // 3) Exact ECN/L4S CE threshold (2_000 bp = 20.00%) triggers 0.85x headroom and increments cuts -> 2.
    let ecn_cut = sub
        .ingest_sample(3001, 22, 20_000, 0, BBR_ECN_CE_THRESH_BP, 0, 200_000_000)
        .unwrap();
    assert!(ecn_cut.headroom_active);
    assert_eq!((ecn_cut.headroom_cuts, sub.ecn_loss_headroom_cuts_count()), (2, 2));
    assert_eq!((ecn_cut.pacing_rate_bps(), ecn_cut.cwnd_target_bytes()), (170_000_000, 425_000));

    // 4) In PROBE_RTT with active ECN headroom: pacing = (200_000_000 / 2) * 85 / 100 = 85_000_000,
    // while cwnd remains pinned at 4 * 1460 = 5_840 bytes.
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

    // Non-root caller denied with Eperm and increments unpriv_denials (even with < 1 Mbps payload).
    for candidate in [50_000_000u64, 500_000] {
        let mut req = TcpBbrRateSampleWire::new_set_global_max_rate(candidate).encode();
        assert_eq!(
            sub.ioctl(4001, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut req),
            Err(Errno::Eperm)
        );
    }
    assert_eq!((sub.unpriv_denials_count(), sub.global_max_rate_bps()), (2, BBR_DEFAULT_GLOBAL_MAX_RATE_BPS));

    // Root below 1_000_000 bps rejected with Einval without incrementing unpriv_denials.
    for bad in [0u64, 999_999] {
        let mut req = TcpBbrRateSampleWire::new_set_global_max_rate(bad).encode();
        assert_eq!(sub.ioctl(1, ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut req), Err(Errno::Einval));
    }
    assert_eq!(sub.unpriv_denials_count(), 2);

    // Root configures exact 1 Mbps lower bound, then 50 Mbps ceiling.
    for valid in [1_000_000u64, 50_000_000] {
        let mut req = TcpBbrRateSampleWire::new_set_global_max_rate(valid).encode();
        assert_eq!(
            sub.ioctl(1, ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut req),
            Ok(TCP_BBR_SAMPLE_WIRE_LEN)
        );
        assert_eq!(sub.global_max_rate_bps(), valid);
    }

    // Ingesting a 250 Mbps sample caps BtlBw to global_max_rate_bps = 50 Mbps.
    let mut sample = TcpBbrRateSampleWire::new_ingest_sample(31, 10_000, 0, 0, 0, 250_000_000).encode();
    sub.ioctl(4001, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut sample).unwrap();
    assert_eq!(TcpBbrRateSampleWire::decode(&sample).unwrap().out_btl_bw_bps, 50_000_000);
    assert_eq!(sub.get_flow(31).unwrap().btl_bw_bps, 50_000_000);
}

#[test]
fn test_m192_07_max_flows_32_enomem_and_input_boundary_validation() {
    let sub = NetTcpBbrV3Subsystem::new();

    for fid in 1..=(BBR_MAX_FLOWS as u32) {
        sub.ingest_sample(5000, fid, 10_000, 0, 0, 0, 20_000_000).unwrap();
    }
    assert_eq!((sub.active_flows_count(), sub.snapshot_flows().len()), (BBR_MAX_FLOWS, BBR_MAX_FLOWS));

    // Updating an existing flow at full capacity succeeds; 33rd distinct flow fails with Enomem.
    sub.ingest_sample(5000, 32, 8_000, 0, 0, 0, 40_000_000).unwrap();
    assert_eq!(sub.ingest_sample(5000, 33, 10_000, 0, 0, 0, 20_000_000), Err(Errno::Enomem));

    // Input parameter boundary validation on INGEST_SAMPLE.
    for (fid, rtt, loss, ecn, bw) in [
        (0u32, 10_000u32, 0u32, 0u32, 20_000_000u64),
        (1, 0, 0, 0, 20_000_000),
        (1, 10_000, 0, 0, 0),
        (1, 10_000, 10_001, 0, 20_000_000),
        (1, 10_000, 0, 10_001, 20_000_000),
    ] {
        assert_eq!(sub.ingest_sample(5000, fid, rtt, loss, ecn, 0, bw), Err(Errno::Einval));
    }

    // Exact 10_000 bp (100.00%) upper bounds are accepted.
    sub.ingest_sample(5000, 1, 10_000, 10_000, 10_000, 0, 20_000_000).unwrap();

    let mut bad_op = TcpBbrRateSampleWire { op: 99, ..TcpBbrRateSampleWire::zeroed() }.encode();
    assert_eq!(
        sub.ioctl(5000, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut bad_op),
        Err(Errno::Einval)
    );

    for missing_fid in [0u32, 999] {
        let mut q = TcpBbrPacingQueryWire::new_query(missing_fid).encode();
        assert_eq!(sub.ioctl(5000, NON_ROOT_EUID, BBR_IOC_QUERY_PACING, &mut q), Err(Errno::Enoent));
    }

    let mut short = [0u8; 24];
    assert_eq!(sub.ioctl(5000, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut short), Err(Errno::Einval));
    assert_eq!(sub.ioctl(5000, NON_ROOT_EUID, BBR_IOC_QUERY_PACING, &mut short), Err(Errno::Einval));

    let mut full = [0u8; 48];
    assert_eq!(sub.ioctl(5000, NON_ROOT_EUID, 0xDEAD_BEEF, &mut full), Err(Errno::Enotty));
}

#[test]
fn test_m192_08_on_process_exit_selective_flow_reaping_and_slot_reuse() {
    let sub = NetTcpBbrV3Subsystem::new();
    for fid in 1..=20u32 {
        sub.ingest_sample(801, fid, 12_000, 0, 0, 0, 50_000_000).unwrap();
    }
    for fid in 21..=32u32 {
        sub.ingest_sample(802, fid, 12_000, 0, 0, 0, 50_000_000).unwrap();
    }
    assert_eq!(sub.active_flows_count(), 32);

    sub.on_process_exit(0);
    assert_eq!(sub.active_flows_count(), 32);

    sub.on_process_exit(801);
    assert_eq!(sub.active_flows_count(), 12);
    assert_eq!(sub.get_flow(1), Err(Errno::Enoent));
    assert_eq!(sub.get_flow(21).unwrap().owner_pid, 802);

    let reused = sub.ingest_sample(803, 777, 15_000, 0, 0, 0, 64_000_000).unwrap();
    assert_eq!((reused.flow_id, reused.owner_pid, reused.btl_bw_bps), (777, 803, 64_000_000));
    assert_eq!(sub.active_flows_count(), 13);
}

#[test]
fn test_m192_09_ioctl_dev_bbrpace_user_vm_read_at_poll_and_sysctl_273_summary() {
    let sub = NetTcpBbrV3Subsystem::default();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(19209, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4B00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_bbrpace(BBR_IOC_INGEST_SAMPLE, 0, &user_proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_bbrpace(0xDEAD_BEEF, user_va, &user_proc), Err(Errno::Enotty));

    // 1) Ingest sample 1 (PIPE_FULL_PLATEAU -> STARTUP -> DRAIN) and sample 2 (DRAIN -> PROBE_BW + ECN CE cut)
    // on flow 91 via user VM.
    let s1 = TcpBbrRateSampleWire::new_ingest_sample(
        91,
        20_000,
        0,
        0,
        BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU,
        80_000_000,
    );
    user_proc.task.vm.lock().write_user_bytes(user_va, &s1.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_bbrpace(BBR_IOC_INGEST_SAMPLE, user_va, &user_proc), Ok(0));

    let s2 = TcpBbrRateSampleWire::new_ingest_sample(91, 16_000, 0, 2_500, 0, 100_000_000);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x80, &s2.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_bbrpace(BBR_IOC_INGEST_SAMPLE, user_va + 0x80, &user_proc), Ok(0));
    let s2_out = TcpBbrRateSampleWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va + 0x80, TCP_BBR_SAMPLE_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (s2_out.out_phase, s2_out.out_headroom_cuts, s2_out.out_btl_bw_bps),
        (BBR_PHASE_PROBE_BW, 1, 100_000_000)
    );

    // 2) Unprivileged SET_GLOBAL_MAX_RATE via user VM increments unpriv_denials.
    let unpriv = TcpBbrRateSampleWire::new_set_global_max_rate(50_000_000);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x100, &unpriv.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_bbrpace(BBR_IOC_INGEST_SAMPLE, user_va + 0x100, &user_proc),
        Err(Errno::Eperm)
    );

    // 3) Query pacing via user VM: BtlBw = 100 Mbps, min_rtt = 16_000 us, headroom_active = true:
    // pacing = 85_000_000 bps, BDP = (100_000_000 / 8) * 16_000 / 1e6 = 200_000 * 85 / 100 = 170_000 B.
    let q = TcpBbrPacingQueryWire::new_query(91);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x180, &q.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_bbrpace(BBR_IOC_QUERY_PACING, user_va + 0x180, &user_proc), Ok(0));
    let q_out = TcpBbrPacingQueryWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va + 0x180, TCP_BBR_QUERY_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (
            q_out.out_phase,
            q_out.out_btl_bw_bps,
            q_out.out_pacing_rate_bps,
            q_out.out_cwnd_target_bytes,
            q_out.out_min_rtt_us,
            q_out.out_headroom_cuts,
        ),
        (BBR_PHASE_PROBE_BW, 100_000_000, 85_000_000, 170_000, 16_000, 1)
    );

    let expected_summary =
        "active_flows=1 rate_samples=2 probe_bw_transitions=1 ecn_loss_headroom_cuts=1 unpriv_denials=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);

    let expected_status = format!("net_tcp_bbr_v3 {expected_summary}\n");
    assert_eq!(sub.format_status(), expected_status);
    assert_eq!(sub.poll_readiness(), (expected_status.len(), true));

    let mut empty_buf = [];
    assert_eq!(sub.read_at(0, &mut empty_buf), Ok(0));

    let mut rbuf = [0u8; 256];
    let n1 = sub.read_at(0, &mut rbuf[..18]).unwrap();
    assert_eq!(n1, 18);
    let n2 = sub.read_at(18, &mut rbuf[18..]).unwrap();
    assert_eq!(&rbuf[..18 + n2], expected_status.as_bytes());
    assert_eq!(sub.read_at(expected_status.len(), &mut rbuf), Ok(0));

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "active_flows=0 rate_samples=0 probe_bw_transitions=0 ecn_loss_headroom_cuts=0 unpriv_denials=0"
    );
}

#[test]
fn test_m192_10_multithreaded_concurrent_bbr_v3_flows_and_pacing_queries() {
    let sub = Arc::new(NetTcpBbrV3Subsystem::new());
    let mut handles = Vec::new();

    for tid in 0..8u32 {
        let sub_c = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            let pid = 9500 + tid;
            let fid = 200 + tid;
            sub_c
                .ingest_sample(pid, fid, 20_000, 0, 0, BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU, 100_000_000)
                .unwrap();
            sub_c.ingest_sample(pid, fid, 16_000, 250, 0, 0, 120_000_000).unwrap();

            let mut q = TcpBbrPacingQueryWire::new_query(fid);
            sub_c.query_pacing_wire(&mut q).unwrap();
            assert_eq!(
                (q.out_phase, q.out_pacing_rate_bps, q.out_headroom_cuts),
                (BBR_PHASE_PROBE_BW, 102_000_000, 1)
            );
            assert!(sub_c.format_sysctl_summary().contains("active_flows="));
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(
        sub.format_sysctl_summary(),
        "active_flows=8 rate_samples=16 probe_bw_transitions=8 ecn_loss_headroom_cuts=8 unpriv_denials=0"
    );
}
