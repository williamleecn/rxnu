#![forbid(unsafe_code)]

//! Stage M187 (`v36.2.0`, Phase XXXVIII) — External Host Integration Tests (Part 2: `08..11`) for
//! TCP `RACK-TLP` 32-Flow Capacity, `on_process_exit` Reaping, `/dev/tcprack` User VM `ioctl`,
//! `sysctl [1, 268]` (`kern.net_tcp_rack_tlp_summary`), and Multithreaded Concurrency.

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_tcp_rack_tlp::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

#[test]
fn test_m187_08_max_flows_32_enomem_and_boundary_error_validation() {
    let sub = NetTcpRackTlpSubsystem::new();

    // Fill all 32 flow slots.
    for fid in 1..=(TRACK_MAX_FLOWS as u32) {
        sub.send_segment(6000, fid, 0, u64::from(fid) * 1_000, 12_000)
            .unwrap();
    }
    assert_eq!(sub.active_flows_count(), TRACK_MAX_FLOWS);
    assert_eq!(sub.snapshot_flows().len(), TRACK_MAX_FLOWS);

    // Updating an existing flow at capacity succeeds, while 33rd distinct flow fails with Enomem.
    sub.send_segment(6000, 32, 31, 99_000, 12_000).unwrap();
    assert_eq!(
        sub.send_segment(6000, 33, 0, 100_000, 12_000),
        Err(Errno::Enomem)
    );

    // Validation checks on TRACK_IOC_RECORD_ACK.
    assert_eq!(
        sub.send_segment(6000, 0, 0, 1_000, 10_000),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.send_segment(6000, 1, 32, 1_000, 10_000),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.process_sack_dsack(0, 0, 0, 50_000, 10_000, 10_000),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.process_sack_dsack(1, 32, 0, 50_000, 10_000, 10_000),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.process_sack_dsack(999, 0, 0, 50_000, 10_000, 10_000),
        Err(Errno::Enoent)
    );
    assert_eq!(
        sub.process_sack_dsack(1, 0, 0, 50_000, 0, 10_000),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.process_sack_dsack(1, 0, 0, 50_000, 10_000, 0),
        Err(Errno::Einval)
    );

    let mut bad_op = TcpRackSegmentAckWire {
        op: 99,
        ..TcpRackSegmentAckWire::zeroed()
    }
    .encode();
    assert_eq!(
        sub.ioctl(6000, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut bad_op),
        Err(Errno::Einval)
    );

    // Validation checks on TRACK_IOC_EVAL_TLP, short slices, and unknown ioctl command.
    for (fid, srtt) in [(0u32, 10_000u32), (1, 0)] {
        let mut bad_tlp = TcpTlpProbeEvalWire::new_eval(fid, 1, srtt, 0, 20_000).encode();
        assert_eq!(
            sub.ioctl(6000, NON_ROOT_EUID, TRACK_IOC_EVAL_TLP, &mut bad_tlp),
            Err(Errno::Einval)
        );
    }
    let mut short = [0u8; 24];
    assert_eq!(
        sub.ioctl(6000, NON_ROOT_EUID, TRACK_IOC_RECORD_ACK, &mut short),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(6000, NON_ROOT_EUID, TRACK_IOC_EVAL_TLP, &mut short),
        Err(Errno::Einval)
    );
    let mut full = [0u8; 48];
    assert_eq!(
        sub.ioctl(6000, NON_ROOT_EUID, 0xDEAD_BEEF, &mut full),
        Err(Errno::Enotty)
    );
}

#[test]
fn test_m187_09_on_process_exit_selective_flow_reaping_and_slot_reuse() {
    let sub = NetTcpRackTlpSubsystem::new();
    for fid in 1..=20u32 {
        sub.send_segment(801, fid, 0, 10_000, 12_000).unwrap();
    }
    for fid in 21..=32u32 {
        sub.send_segment(802, fid, 0, 10_000, 12_000).unwrap();
    }
    assert_eq!(sub.active_flows_count(), 32);

    sub.on_process_exit(0);
    assert_eq!(sub.active_flows_count(), 32);

    sub.on_process_exit(801);
    assert_eq!(sub.active_flows_count(), 12);
    assert_eq!(sub.get_flow(1), Err(Errno::Enoent));
    assert_eq!(sub.get_flow(21).unwrap().owner_pid, 802);

    // Reaped slots are immediately reusable for new flows.
    let reused = sub.send_segment(803, 500, 0, 55_000, 16_000).unwrap();
    assert_eq!(
        (reused.flow_id, reused.owner_pid, reused.reo_wnd_us),
        (500, 803, 4_000)
    );
    assert_eq!(sub.active_flows_count(), 13);
}

#[test]
fn test_m187_10_ioctl_dev_tcprack_user_vm_read_at_poll_and_sysctl_268_summary() {
    let sub = NetTcpRackTlpSubsystem::default();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(18710, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4A00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(
        sub.ioctl_dev_tcprack(TRACK_IOC_RECORD_ACK, 0, &user_proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.ioctl_dev_tcprack(0xDEAD_BEEF, user_va, &user_proc),
        Err(Errno::Enotty)
    );

    // 1) Transmit seg 0 (t=10_000) and seg 1 (t=12_000) on flow 88 via user VM.
    for (seq, xmit) in [(0u32, 10_000u64), (1, 12_000)] {
        let send = TcpRackSegmentAckWire::new_send_seg(88, seq, xmit, 8_000);
        user_proc
            .task
            .vm
            .lock()
            .write_user_bytes(user_va, &send.encode())
            .unwrap();
        assert_eq!(
            sub.ioctl_dev_tcprack(TRACK_IOC_RECORD_ACK, user_va, &user_proc),
            Ok(0)
        );
    }

    // 2) Process DSACK + RACK loss on seg 1 at now = 30_000 (10_000 + 8_000 + 8_000 = 26_000 <= 30_000).
    let dsack = TcpRackSegmentAckWire::new_process_sack_dsack(
        88,
        1,
        TRACK_FLAG_IS_DSACK,
        30_000,
        8_000,
        8_000,
    );
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x80, &dsack.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_tcprack(TRACK_IOC_RECORD_ACK, user_va + 0x80, &user_proc),
        Ok(0)
    );
    let dsack_out = TcpRackSegmentAckWire::decode(
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(user_va + 0x80, TCP_RACK_ACK_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (
            dsack_out.out_reo_wnd_us,
            dsack_out.out_newly_lost_segs,
            dsack_out.out_loss_recoveries,
            dsack_out.out_dsack_adaptations,
        ),
        (8_000, 1, 1, 1)
    );

    // 3) Unprivileged SET_GLOBAL_MIN_PTO attempt increments unpriv_denials.
    let unpriv = TcpRackSegmentAckWire::new_set_global_min_pto(5_000);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x100, &unpriv.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_tcprack(TRACK_IOC_RECORD_ACK, user_va + 0x100, &user_proc),
        Err(Errno::Eperm)
    );

    // 4) Fire TLP probe via user VM.
    let tlp = TcpTlpProbeEvalWire::new_eval(88, 1, 8_000, 20_000, 36_000);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x180, &tlp.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_tcprack(TRACK_IOC_EVAL_TLP, user_va + 0x180, &user_proc),
        Ok(0)
    );
    let tlp_out = TcpTlpProbeEvalWire::decode(
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(user_va + 0x180, TCP_TLP_EVAL_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (
            tlp_out.out_pto_us,
            tlp_out.out_tlp_fired,
            tlp_out.out_tlp_probes_total
        ),
        (36_000, 1, 1)
    );

    let expected_summary =
        "active_flows=1 rack_loss_recoveries=1 tlp_probes_sent=1 dsack_reo_adaptations=1 unpriv_denials=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);

    let expected_status = format!("net_tcp_rack_tlp {expected_summary}\n");
    assert_eq!(sub.format_status(), expected_status);
    assert_eq!(sub.poll_readiness(), (expected_status.len(), true));

    let mut empty_buf = [];
    assert_eq!(sub.read_at(0, &mut empty_buf), Ok(0));

    let mut rbuf = [0u8; 256];
    let n1 = sub.read_at(0, &mut rbuf[..16]).unwrap();
    assert_eq!(n1, 16);
    let n2 = sub.read_at(16, &mut rbuf[16..]).unwrap();
    assert_eq!(&rbuf[..16 + n2], expected_status.as_bytes());
    assert_eq!(sub.read_at(expected_status.len(), &mut rbuf), Ok(0));

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "active_flows=0 rack_loss_recoveries=0 tlp_probes_sent=0 dsack_reo_adaptations=0 unpriv_denials=0"
    );
}

#[test]
fn test_m187_11_multithreaded_concurrent_rack_flows_and_tlp_probes() {
    let sub = Arc::new(NetTcpRackTlpSubsystem::new());
    let mut handles = Vec::new();

    for tid in 0..4u32 {
        let sub_c = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            let pid = 9000 + tid;
            let fid = 100 + tid;
            sub_c.send_segment(pid, fid, 0, 10_000, 12_000).unwrap();
            sub_c.send_segment(pid, fid, 1, 12_000, 12_000).unwrap();
            sub_c
                .process_sack_dsack(fid, 1, TRACK_FLAG_IS_DSACK, 40_000, 12_000, 12_000)
                .unwrap();

            let mut tlp = TcpTlpProbeEvalWire::new_eval(fid, 1, 8_000, 10_000, 30_000);
            sub_c.eval_tlp_wire(&mut tlp).unwrap();
            assert_eq!(tlp.out_tlp_fired, 1);
            assert!(sub_c.format_sysctl_summary().contains("active_flows="));
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(
        sub.format_sysctl_summary(),
        "active_flows=4 rack_loss_recoveries=4 tlp_probes_sent=4 dsack_reo_adaptations=4 unpriv_denials=0"
    );
}
