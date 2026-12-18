#![forbid(unsafe_code)]

//! Stage M177 (`v34.2.0`, Phase XXXVI) — External Host Integration Tests (Part 2: `07..11`) for
//! `EDT` Horizon Backpressure `Eagain` Writeback, Flow Ownership & 64-Flow Capacity,
//! `on_process_exit` Reaping, `/dev/quicpace` User VM `ioctl`, and `sysctl [1, 258]`.

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_quic_gso_pacing::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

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
    assert_eq!(
        (updated.rate_bps, updated.horizon_ns),
        (25_000_000, 30_000_000)
    );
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
    assert_eq!(
        (
            gso_done.out_segment_count,
            gso_done.out_wire_packets,
            gso_done.out_l4s_ect1
        ),
        (4, 4, 1)
    );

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
    assert_eq!(
        (over_out.out_paced_pkts, over_out.out_departure_ns),
        (2, 3_000_000)
    );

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
