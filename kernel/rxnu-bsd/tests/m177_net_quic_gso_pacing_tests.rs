//! Stage M177 (`v34.2.0`, Phase XXXVI) — External Host Integration Tests for Darwin 24.2
//! `Network.framework` QUIC / UDP Generic Segmentation & Receive Offload (`UDP_GSO` / `UDP_GRO`
//! 64-Segment Batching) & `EDT` Earliest-Departure-Time Pacing Engine (`/dev/quicpace`
//! `QuicUdpGsoBatchWire` `40B` & `EdtPacingScheduleWire` `48B` Codecs, L4S `ECT(1)` Preservation,
//! Horizon Backpressure `Eagain` Writeback, `on_process_exit` Flow Reaping, and `sysctl [1, 258]`
//! `kern.net_quic_gso_pacing_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_quic_gso_pacing::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

#[test]
fn test_m177_01_quic_gso_gro_and_edt_pacing_constants_and_ioctl_codes() {
    assert_eq!(DEV_QUICPACE_PATH, "/dev/quicpace");
    assert_eq!(KERN_NET_QUIC_GSO_PACING_SUMMARY_OID, 258);
    assert_eq!(CTL_KERN_NET_QUIC_GSO_PACING_SUMMARY, 258);
    assert_eq!(
        KERN_NET_QUIC_GSO_PACING_SUMMARY_NAME,
        "kern.net_quic_gso_pacing_summary"
    );
    assert_eq!(
        (
            QUIC_GSO_MAX_SUPER_BYTES,
            QUIC_GSO_MAX_SEGMENTS,
            QUIC_GSO_MIN_MSS,
            QUIC_GSO_MAX_MSS,
        ),
        (65535, 64, 512, 1472)
    );
    assert_eq!((QUIC_OP_GSO_SEGMENT, QUIC_OP_GRO_COALESCE), (1, 2));
    assert_eq!((EDT_OP_CONFIGURE_FLOW, EDT_OP_SCHEDULE_PKT), (1, 2));
    assert_eq!(
        (
            EDT_MIN_RATE_BPS,
            EDT_UNPRIV_MAX_RATE_BPS,
            EDT_DEFAULT_HORIZON_NS,
            QUIC_MAX_FLOWS,
        ),
        (1_000_000, 10_000_000_000, 50_000_000, 64)
    );
    assert_eq!(
        (QUIC_UDP_GSO_BATCH_WIRE_LEN, EDT_PACING_WIRE_LEN),
        (40, 48)
    );
    assert_eq!(
        (QPACE_IOC_GSO_GRO, QPACE_IOC_EDT_PACE),
        (0xC028_5101, 0xC030_5102)
    );
    assert!(
        GLOBAL_NET_QUIC_GSO_PACING
            .format_sysctl_summary()
            .contains("active_flows=")
    );
}

#[test]
fn test_m177_02_quic_udp_gso_40b_and_edt_pacing_48b_wire_codecs() {
    assert_eq!(
        (
            QuicUdpGsoBatchWire::SIZE,
            core::mem::size_of::<QuicUdpGsoBatchWire>(),
        ),
        (40, 40)
    );
    assert_eq!(
        (
            EdtPacingScheduleWire::SIZE,
            core::mem::size_of::<EdtPacingScheduleWire>(),
        ),
        (48, 48)
    );

    let mut gso = QuicUdpGsoBatchWire::new_gso_segment(42, 14_500, 1200, 0x89);
    gso.out_segment_count = 13;
    gso.out_tail_segment_bytes = 100;
    gso.out_wire_packets = 13;
    gso.out_tos_tclass = 0x89;
    gso.out_l4s_ect1 = 1;

    let gso_raw = gso.encode();
    assert_eq!(&gso_raw[0..4], &QUIC_OP_GSO_SEGMENT.to_le_bytes());
    assert_eq!(&gso_raw[4..8], &42u32.to_le_bytes());
    assert_eq!(&gso_raw[8..12], &14_500u32.to_le_bytes());
    assert_eq!(&gso_raw[12..16], &1200u32.to_le_bytes());
    assert_eq!(gso_raw[16], 0x89);
    assert_eq!(&gso_raw[17..20], &[0, 0, 0]);
    assert_eq!(&gso_raw[20..24], &13u32.to_le_bytes());
    assert_eq!(&gso_raw[24..28], &100u32.to_le_bytes());
    assert_eq!(&gso_raw[28..32], &13u32.to_le_bytes());
    assert_eq!((gso_raw[32], gso_raw[33]), (0x89, 1));
    assert_eq!(&gso_raw[34..40], &[0u8; 6]);
    assert_eq!(QuicUdpGsoBatchWire::decode(&gso_raw), Some(gso));
    assert_eq!(QuicUdpGsoBatchWire::decode(&gso_raw[..39]), None);

    let mut edt = EdtPacingScheduleWire::new_configure_flow(77, 250_000_000, 9_000_000, 40_000_000);
    edt.pkt_bytes = 1280;
    edt.out_paced_pkts = 19;
    edt.out_departure_ns = 9_040_960;

    let edt_raw = edt.encode();
    assert_eq!(&edt_raw[0..4], &EDT_OP_CONFIGURE_FLOW.to_le_bytes());
    assert_eq!(&edt_raw[4..8], &77u32.to_le_bytes());
    assert_eq!(&edt_raw[8..16], &250_000_000u64.to_le_bytes());
    assert_eq!(&edt_raw[16..24], &9_000_000u64.to_le_bytes());
    assert_eq!(&edt_raw[24..32], &40_000_000u64.to_le_bytes());
    assert_eq!(&edt_raw[32..36], &1280u32.to_le_bytes());
    assert_eq!(&edt_raw[36..40], &19u32.to_le_bytes());
    assert_eq!(&edt_raw[40..48], &9_040_960u64.to_le_bytes());
    assert_eq!(EdtPacingScheduleWire::decode(&edt_raw), Some(edt));
    assert_eq!(EdtPacingScheduleWire::decode(&edt_raw[..47]), None);
}

#[test]
fn test_m177_03_udp_gso_segmentation_64_segment_batching_tail_bytes_and_l4s_ect1() {
    let sub = NetQuicGsoPacingSubsystem::new();

    // 1) Max 65535B super-datagram at standard QUIC 1200B MSS -> 55 segments, 735B tail, ECT(1) (0x01).
    let mut b1 = QuicUdpGsoBatchWire::new_gso_segment(10, 65_535, 1200, 0x28 | 0x01).encode();
    assert_eq!(
        sub.ioctl(17703, NON_ROOT_EUID, QPACE_IOC_GSO_GRO, &mut b1),
        Ok(QUIC_UDP_GSO_BATCH_WIRE_LEN)
    );
    let d1 = QuicUdpGsoBatchWire::decode(&b1).unwrap();
    assert_eq!(
        (
            d1.out_segment_count,
            d1.out_tail_segment_bytes,
            d1.out_wire_packets,
            d1.out_tos_tclass,
            d1.out_l4s_ect1,
        ),
        (55, 735, 55, 0x29, 1)
    );

    // 2) Exact 64-segment cap at min MSS (512B * 64 = 32768B) with CE (0x03) -> 64 segments, 512B tail.
    let mut b2 = QuicUdpGsoBatchWire::new_gso_segment(11, 32_768, 512, 0xB8 | 0x03).encode();
    assert_eq!(
        sub.ioctl(17703, NON_ROOT_EUID, QPACE_IOC_GSO_GRO, &mut b2),
        Ok(40)
    );
    let d2 = QuicUdpGsoBatchWire::decode(&b2).unwrap();
    assert_eq!(
        (
            d2.out_segment_count,
            d2.out_tail_segment_bytes,
            d2.out_wire_packets,
            d2.out_tos_tclass,
            d2.out_l4s_ect1,
        ),
        (64, 512, 64, 0xBB, 1)
    );

    // 3) Sub-MSS single datagram (300B < 1472B max MSS) with Classic ECT(0) (0x02) -> out_l4s_ect1 = 0.
    let mut b3 = QuicUdpGsoBatchWire::new_gso_segment(12, 300, 1472, 0x20 | 0x02).encode();
    sub.ioctl(17703, NON_ROOT_EUID, QPACE_IOC_GSO_GRO, &mut b3)
        .unwrap();
    let d3 = QuicUdpGsoBatchWire::decode(&b3).unwrap();
    assert_eq!(
        (
            d3.out_segment_count,
            d3.out_tail_segment_bytes,
            d3.out_wire_packets,
            d3.out_tos_tclass,
            d3.out_l4s_ect1,
        ),
        (1, 300, 1, 0x22, 0)
    );

    // 4) Not-ECT (0x00) -> out_l4s_ect1 = 0.
    let mut b4 = QuicUdpGsoBatchWire::new_gso_segment(13, 2400, 1200, 0x40).encode();
    sub.ioctl(17703, NON_ROOT_EUID, QPACE_IOC_GSO_GRO, &mut b4)
        .unwrap();
    let d4 = QuicUdpGsoBatchWire::decode(&b4).unwrap();
    assert_eq!(
        (
            d4.out_segment_count,
            d4.out_tail_segment_bytes,
            d4.out_l4s_ect1
        ),
        (2, 1200, 0)
    );

    assert_eq!((sub.gso_batches_count(), sub.gro_batches_count()), (4, 0));
}

#[test]
fn test_m177_04_udp_gro_receive_coalescing_and_gso_gro_validation_errors() {
    let sub = NetQuicGsoPacingSubsystem::new();

    // Inbound GRO coalesces 10 wire segments (9 * 1200 + 850 = 11_650B) into 1 userspace super-datagram.
    let mut gro = QuicUdpGsoBatchWire::new_gro_coalesce(99, 11_650, 1200, 0x01).encode();
    assert_eq!(
        sub.ioctl(17704, NON_ROOT_EUID, QPACE_IOC_GSO_GRO, &mut gro),
        Ok(40)
    );
    let out = QuicUdpGsoBatchWire::decode(&gro).unwrap();
    assert_eq!(
        (
            out.out_segment_count,
            out.out_tail_segment_bytes,
            out.out_wire_packets,
            out.out_l4s_ect1,
        ),
        (10, 850, 1, 1)
    );
    assert_eq!((sub.gso_batches_count(), sub.gro_batches_count()), (0, 1));

    // Exhaustive `Einval` boundary checks: invalid op, flow_id=0, payload out of 1..=65535,
    // MSS out of 512..=1472, and segment count > 64 (32769B @ 512B = 65 segments).
    for (op, flow_id, total_bytes, mss) in [
        (0u32, 1u32, 1200u32, 1200u32),
        (3, 1, 1200, 1200),
        (QUIC_OP_GSO_SEGMENT, 0, 1200, 1200),
        (QUIC_OP_GSO_SEGMENT, 1, 0, 1200),
        (QUIC_OP_GSO_SEGMENT, 1, 65_536, 1472),
        (QUIC_OP_GSO_SEGMENT, 1, 1200, 511),
        (QUIC_OP_GSO_SEGMENT, 1, 1200, 1473),
        (QUIC_OP_GSO_SEGMENT, 1, 32_769, 512),
        (QUIC_OP_GRO_COALESCE, 1, 65_535, 512),
    ] {
        let mut bad = QuicUdpGsoBatchWire {
            op,
            flow_id,
            total_payload_bytes: total_bytes,
            gso_segment_size: mss,
            in_tos_tclass: 0x01,
            ..QuicUdpGsoBatchWire::zeroed()
        }
        .encode();
        assert_eq!(
            sub.ioctl(17704, NON_ROOT_EUID, QPACE_IOC_GSO_GRO, &mut bad),
            Err(Errno::Einval)
        );
    }
    assert_eq!((sub.gso_batches_count(), sub.gro_batches_count()), (0, 1));
}

#[test]
fn test_m177_05_edt_configure_flow_rate_privilege_bounds_and_default_horizon() {
    let sub = NetQuicGsoPacingSubsystem::new();

    // `caller_pid == 0`, `flow_id == 0`, or `rate_bps < 1_000_000` -> `Einval`.
    let mut valid_cfg =
        EdtPacingScheduleWire::new_configure_flow(1, EDT_MIN_RATE_BPS, 5_000, 0).encode();
    assert_eq!(
        sub.ioctl(0, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut valid_cfg),
        Err(Errno::Einval)
    );
    let mut zero_flow =
        EdtPacingScheduleWire::new_configure_flow(0, EDT_MIN_RATE_BPS, 5_000, 0).encode();
    assert_eq!(
        sub.ioctl(17705, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut zero_flow),
        Err(Errno::Einval)
    );
    let mut low_rate = EdtPacingScheduleWire::new_configure_flow(1, 999_999, 5_000, 0).encode();
    assert_eq!(
        sub.ioctl(17705, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut low_rate),
        Err(Errno::Einval)
    );

    // Non-root allowed up to exact `EDT_UNPRIV_MAX_RATE_BPS` (`10 Gbps`), `horizon_ns = 0` -> `50 ms`.
    let mut max_unpriv =
        EdtPacingScheduleWire::new_configure_flow(1, EDT_UNPRIV_MAX_RATE_BPS, 123_456, 0).encode();
    assert_eq!(
        sub.ioctl(17705, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut max_unpriv),
        Ok(EDT_PACING_WIRE_LEN)
    );
    let d_unpriv = EdtPacingScheduleWire::decode(&max_unpriv).unwrap();
    assert_eq!(
        (d_unpriv.out_paced_pkts, d_unpriv.out_departure_ns),
        (0, 123_456)
    );
    let snap1 = sub.get_flow(1).unwrap();
    assert_eq!(
        (
            snap1.owner_pid,
            snap1.rate_bps,
            snap1.horizon_ns,
            snap1.last_edt_ns,
            snap1.paced_pkts,
        ),
        (
            17705,
            EDT_UNPRIV_MAX_RATE_BPS,
            EDT_DEFAULT_HORIZON_NS,
            123_456,
            0
        )
    );

    // Non-root `rate_bps > 10 Gbps` -> `Eperm`, whereas root (`euid == 0`) succeeds!
    let mut above_10g =
        EdtPacingScheduleWire::new_configure_flow(2, EDT_UNPRIV_MAX_RATE_BPS + 1, 200_000, 25_000_000)
            .encode();
    assert_eq!(
        sub.ioctl(17705, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut above_10g),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.ioctl(1, ROOT_EUID, QPACE_IOC_EDT_PACE, &mut above_10g),
        Ok(48)
    );
    let snap2 = sub.get_flow(2).unwrap();
    assert_eq!(
        (snap2.rate_bps, snap2.horizon_ns),
        (EDT_UNPRIV_MAX_RATE_BPS + 1, 25_000_000)
    );
}

#[test]
fn test_m177_06_edt_schedule_pkt_monotonic_departure_timestamps_and_idle_catchup() {
    let sub = NetQuicGsoPacingSubsystem::new();

    // Configure flow 10 at 8 Mbps (1 byte = 1,000 ns; 1,000 bytes = 1,000,000 ns = 1 ms).
    let mut cfg = EdtPacingScheduleWire::new_configure_flow(10, 8_000_000, 10_000_000, 0).encode();
    sub.ioctl(3001, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut cfg)
        .unwrap();

    // Packet 1 (1,000 B at t = 10ms) -> departs immediately at 10ms, advances last_edt_ns to 11ms.
    let mut p1 = EdtPacingScheduleWire::new_schedule_pkt(10, 10_000_000, 1_000).encode();
    sub.ioctl(3001, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut p1)
        .unwrap();
    let d1 = EdtPacingScheduleWire::decode(&p1).unwrap();
    assert_eq!((d1.out_paced_pkts, d1.out_departure_ns), (1, 10_000_000));

    // Packet 2 (1,500 B at t = 10ms) -> departs at 11ms, advances last_edt_ns by 1.5ms to 12.5ms.
    let mut p2 = EdtPacingScheduleWire::new_schedule_pkt(10, 10_000_000, 1_500).encode();
    sub.ioctl(3001, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut p2)
        .unwrap();
    let d2 = EdtPacingScheduleWire::decode(&p2).unwrap();
    assert_eq!((d2.out_paced_pkts, d2.out_departure_ns), (2, 11_000_000));

    // Packet 3 (1,200 B after idle period at t = 25ms) -> departs at 25ms (no burst credit), last_edt_ns = 26.2ms.
    let mut p3 = EdtPacingScheduleWire::new_schedule_pkt(10, 25_000_000, 1_200).encode();
    sub.ioctl(3001, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut p3)
        .unwrap();
    let d3 = EdtPacingScheduleWire::decode(&p3).unwrap();
    assert_eq!((d3.out_paced_pkts, d3.out_departure_ns), (3, 25_000_000));

    let snap = sub.get_flow(10).unwrap();
    assert_eq!((snap.last_edt_ns, snap.paced_pkts), (26_200_000, 3));
    assert_eq!(sub.edt_scheduled_pkts_count(), 3);
}

#[test]
fn test_m177_07_edt_horizon_backpressure_eagain_writes_departure_and_recovers() {
    let sub = NetQuicGsoPacingSubsystem::new();

    // Flow 20 at 8 Mbps (1,000 B = 1 ms) with tight 2 ms horizon (`horizon_ns = 2_000_000`) at t = 1 ms.
    let mut cfg =
        EdtPacingScheduleWire::new_configure_flow(20, 8_000_000, 1_000_000, 2_000_000).encode();
    sub.ioctl(4001, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut cfg)
        .unwrap();

    // Schedule 3 packets of 1,000 B at t = 1 ms -> departures at 1 ms, 2 ms, and 3 ms (`3ms - 1ms == 2ms` horizon).
    for expected_idx in 1..=3u32 {
        let mut pkt = EdtPacingScheduleWire::new_schedule_pkt(20, 1_000_000, 1_000).encode();
        assert_eq!(
            sub.ioctl(4001, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut pkt),
            Ok(48)
        );
        let dec = EdtPacingScheduleWire::decode(&pkt).unwrap();
        assert_eq!(dec.out_paced_pkts, expected_idx);
        assert_eq!(dec.out_departure_ns, u64::from(expected_idx) * 1_000_000);
    }

    // 4th packet at t = 1 ms has `dep_ns = 4_000_000` (`4ms - 1ms = 3ms > 2ms` horizon) -> `Err(Errno::Eagain)`
    // AND writes `out_paced_pkts = 3` and `out_departure_ns = 4_000_000` into `arg_buf[36..48]`!
    let mut blocked = EdtPacingScheduleWire::new_schedule_pkt(20, 1_000_000, 1_000).encode();
    assert_eq!(
        sub.ioctl(4001, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut blocked),
        Err(Errno::Eagain)
    );
    let blocked_dec = EdtPacingScheduleWire::decode(&blocked).unwrap();
    assert_eq!(
        (blocked_dec.out_paced_pkts, blocked_dec.out_departure_ns),
        (3, 4_000_000)
    );
    assert_eq!(
        (
            sub.edt_scheduled_pkts_count(),
            sub.horizon_backpressures_count()
        ),
        (3, 1)
    );

    // Once monotonic clock advances to t = 2 ms (`4ms - 2ms == 2ms <= horizon`), retry succeeds!
    let mut retry = EdtPacingScheduleWire::new_schedule_pkt(20, 2_000_000, 1_000).encode();
    assert_eq!(
        sub.ioctl(4001, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut retry),
        Ok(48)
    );
    let retry_dec = EdtPacingScheduleWire::decode(&retry).unwrap();
    assert_eq!(
        (retry_dec.out_paced_pkts, retry_dec.out_departure_ns),
        (4, 4_000_000)
    );
    assert_eq!(
        (
            sub.edt_scheduled_pkts_count(),
            sub.horizon_backpressures_count()
        ),
        (4, 1)
    );
}

#[test]
fn test_m177_08_edt_flow_ownership_anti_spoof_root_override_and_enoent_einval() {
    let sub = NetQuicGsoPacingSubsystem::new();

    // Missing `flow_id` (or `flow_id = 0`) on `EDT_OP_SCHEDULE_PKT` returns `Enoent`.
    for missing_id in [0u32, 404] {
        let mut req = EdtPacingScheduleWire::new_schedule_pkt(missing_id, 1_000, 1200).encode();
        assert_eq!(
            sub.ioctl(2001, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut req),
            Err(Errno::Enoent)
        );
    }

    // PID 2001 owns flow 55.
    sub.configure_flow(2001, NON_ROOT_EUID, 55, 100_000_000, 1_000, 0)
        .unwrap();

    // Unprivileged PID 9999 cannot schedule or reconfigure flow 55 (`Eperm`).
    let mut spoof_sched = EdtPacingScheduleWire::new_schedule_pkt(55, 1_000, 1200).encode();
    assert_eq!(
        sub.ioctl(9999, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut spoof_sched),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.configure_flow(9999, NON_ROOT_EUID, 55, 50_000_000, 2_000, 0),
        Err(Errno::Eperm)
    );

    // Root (`euid == 0`) CAN schedule on PID 2001's flow.
    assert_eq!(
        sub.ioctl(1, ROOT_EUID, QPACE_IOC_EDT_PACE, &mut spoof_sched),
        Ok(48)
    );

    // Invalid `pkt_bytes` (`0` or `65536`) or unknown `op` (`99`) -> `Einval`.
    for bad_bytes in [0u32, 65_536] {
        let mut bad_pkt = EdtPacingScheduleWire::new_schedule_pkt(55, 5_000, bad_bytes).encode();
        assert_eq!(
            sub.ioctl(2001, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut bad_pkt),
            Err(Errno::Einval)
        );
    }
    let mut bad_op = EdtPacingScheduleWire {
        op: 99,
        flow_id: 55,
        ..EdtPacingScheduleWire::zeroed()
    }
    .encode();
    assert_eq!(
        sub.ioctl(2001, NON_ROOT_EUID, QPACE_IOC_EDT_PACE, &mut bad_op),
        Err(Errno::Einval)
    );
}

#[test]
fn test_m177_09_max_flows_64_table_capacity_enomem_and_reconfigure_in_place() {
    let sub = NetQuicGsoPacingSubsystem::new();

    for flow_id in 1..=(QUIC_MAX_FLOWS as u32) {
        sub.configure_flow(6000, NON_ROOT_EUID, flow_id, 10_000_000, 1_000, 0)
            .unwrap();
    }
    assert_eq!(sub.active_flows_count(), QUIC_MAX_FLOWS);
    assert_eq!(sub.snapshot_flows().len(), QUIC_MAX_FLOWS);

    // 65th distinct flow fails with `Enomem`.
    assert_eq!(
        sub.configure_flow(6000, NON_ROOT_EUID, 65, 10_000_000, 1_000, 0),
        Err(Errno::Enomem)
    );

    // Reconfiguring existing owned `flow_id = 1` at full table capacity succeeds in-place.
    let updated = sub
        .configure_flow(6000, NON_ROOT_EUID, 1, 25_000_000, 9_000, 30_000_000)
        .unwrap();
    assert_eq!((updated.rate_bps, updated.horizon_ns), (25_000_000, 30_000_000));
    assert_eq!(sub.active_flows_count(), QUIC_MAX_FLOWS);
}

#[test]
fn test_m177_10_on_process_exit_selective_flow_reaping() {
    let sub = NetQuicGsoPacingSubsystem::new();

    sub.configure_flow(500, NON_ROOT_EUID, 101, 20_000_000, 1_000, 0)
        .unwrap();
    sub.configure_flow(500, NON_ROOT_EUID, 102, 40_000_000, 1_000, 0)
        .unwrap();
    sub.configure_flow(501, NON_ROOT_EUID, 201, 80_000_000, 1_000, 0)
        .unwrap();
    assert_eq!(sub.active_flows_count(), 3);

    // `on_process_exit(0)` is a safe no-op.
    sub.on_process_exit(0);
    assert_eq!(sub.active_flows_count(), 3);

    // `on_process_exit(500)` reaps flows 101 & 102 while preserving PID 501's flow 201.
    sub.on_process_exit(500);
    assert_eq!(sub.active_flows_count(), 1);
    assert_eq!(sub.get_flow(101), Err(Errno::Enoent));
    assert_eq!(sub.get_flow(102), Err(Errno::Enoent));
    assert_eq!(sub.get_flow(201).unwrap().owner_pid, 501);

    sub.on_process_exit(501);
    assert_eq!(sub.active_flows_count(), 0);
}

#[test]
fn test_m177_11_ioctl_dev_quicpace_user_vm_eagain_writeback_read_at_poll_and_sysctl_258() {
    let sub = NetQuicGsoPacingSubsystem::default();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(17711, NON_ROOT_EUID, Arc::clone(&vfs), false);

    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4800_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(
        sub.ioctl_dev_quicpace(QPACE_IOC_GSO_GRO, 0, &user_proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.ioctl_dev_quicpace(0xDEAD_BEEF, user_va, &user_proc),
        Err(Errno::Enotty)
    );

    // 1) Execute 1 GSO batch + 1 GRO batch via user VM.
    let gso = QuicUdpGsoBatchWire::new_gso_segment(7, 4800, 1200, 0x01);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va, &gso.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_quicpace(QPACE_IOC_GSO_GRO, user_va, &user_proc),
        Ok(0)
    );
    let gso_done = QuicUdpGsoBatchWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va, 40).unwrap(),
    )
    .unwrap();
    assert_eq!((gso_done.out_segment_count, gso_done.out_wire_packets, gso_done.out_l4s_ect1), (4, 4, 1));

    let gro = QuicUdpGsoBatchWire::new_gro_coalesce(7, 4800, 1200, 0x03);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x80, &gro.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_quicpace(QPACE_IOC_GSO_GRO, user_va + 0x80, &user_proc),
        Ok(0)
    );

    // 2) Configure EDT flow (8 Mbps, 1ms horizon) + schedule 2 pkts + trigger 1 Eagain writeback in user VM.
    let cfg = EdtPacingScheduleWire::new_configure_flow(7, 8_000_000, 1_000_000, 1_000_000);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x100, &cfg.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_quicpace(QPACE_IOC_EDT_PACE, user_va + 0x100, &user_proc),
        Ok(0)
    );

    for _ in 0..2 {
        let sched = EdtPacingScheduleWire::new_schedule_pkt(7, 1_000_000, 1_000);
        user_proc
            .task
            .vm
            .lock()
            .write_user_bytes(user_va + 0x180, &sched.encode())
            .unwrap();
        assert_eq!(
            sub.ioctl_dev_quicpace(QPACE_IOC_EDT_PACE, user_va + 0x180, &user_proc),
            Ok(0)
        );
    }

    let over_horizon = EdtPacingScheduleWire::new_schedule_pkt(7, 1_000_000, 1_000);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x200, &over_horizon.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_quicpace(QPACE_IOC_EDT_PACE, user_va + 0x200, &user_proc),
        Err(Errno::Eagain)
    );
    let over_out = EdtPacingScheduleWire::decode(
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(user_va + 0x200, 48)
            .unwrap(),
    )
    .unwrap();
    assert_eq!((over_out.out_paced_pkts, over_out.out_departure_ns), (2, 3_000_000));

    let expected_summary =
        "active_flows=1 gso_batches=1 gro_batches=1 edt_scheduled_pkts=2 horizon_backpressures=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);

    let expected_status = format!("net_quic_gso_pacing {expected_summary}\n");
    assert_eq!(sub.format_status(), expected_status);
    assert_eq!(sub.poll_readiness(), (expected_status.len(), true));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], expected_status.as_bytes());
    assert_eq!(sub.read_at(n, &mut rbuf), Ok(0));

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "active_flows=0 gso_batches=0 gro_batches=0 edt_scheduled_pkts=0 horizon_backpressures=0"
    );
}
