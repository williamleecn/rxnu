#![forbid(unsafe_code)]

//! Stage M192 (`v37.2.0`, Phase XXXIX) — External Host Integration Tests (Part 2: `07..10`) for
//! TCP `BBRv3` 32-Flow `Enomem` & Input Validation, `on_process_exit` Selective Flow Reaping,
//! `/dev/bbrpace` User-VM `ioctl` / `read_at`, `sysctl [1, 273]`, and 8-Thread Concurrency.

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_tcp_bbr_v3::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

#[test]
fn test_m192_07_max_flows_32_enomem_and_input_boundary_validation() {
    let sub = NetTcpBbrV3Subsystem::new();

    for fid in 1..=(BBR_MAX_FLOWS as u32) {
        sub.ingest_sample(5000, fid, 10_000, 0, 0, 0, 20_000_000).unwrap();
    }
    assert_eq!(
        (sub.active_flows_count(), sub.snapshot_flows().len()),
        (BBR_MAX_FLOWS, BBR_MAX_FLOWS)
    );

    sub.ingest_sample(5000, 32, 8_000, 0, 0, 0, 40_000_000).unwrap();
    assert_eq!(sub.ingest_sample(5000, 33, 10_000, 0, 0, 0, 20_000_000), Err(Errno::Enomem));

    for (fid, rtt, loss, ecn, bw) in [
        (0u32, 10_000u32, 0u32, 0u32, 20_000_000u64),
        (1, 0, 0, 0, 20_000_000),
        (1, 10_000, 0, 0, 0),
        (1, 10_000, 10_001, 0, 20_000_000),
        (1, 10_000, 0, 10_001, 20_000_000),
    ] {
        assert_eq!(sub.ingest_sample(5000, fid, rtt, loss, ecn, 0, bw), Err(Errno::Einval));
    }

    sub.ingest_sample(5000, 1, 10_000, 10_000, 10_000, 0, 20_000_000).unwrap();

    let mut bad_op = TcpBbrRateSampleWire {
        op: 99,
        ..TcpBbrRateSampleWire::zeroed()
    }
    .encode();
    assert_eq!(
        sub.ioctl(5000, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut bad_op),
        Err(Errno::Einval)
    );

    for missing_fid in [0u32, 999] {
        let mut q = TcpBbrPacingQueryWire::new_query(missing_fid).encode();
        assert_eq!(
            sub.ioctl(5000, NON_ROOT_EUID, BBR_IOC_QUERY_PACING, &mut q),
            Err(Errno::Enoent)
        );
    }

    let mut short = [0u8; 24];
    assert_eq!(
        sub.ioctl(5000, NON_ROOT_EUID, BBR_IOC_INGEST_SAMPLE, &mut short),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(5000, NON_ROOT_EUID, BBR_IOC_QUERY_PACING, &mut short),
        Err(Errno::Einval)
    );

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
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(user_va + 0x80, TCP_BBR_SAMPLE_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (s2_out.out_phase, s2_out.out_headroom_cuts, s2_out.out_btl_bw_bps),
        (BBR_PHASE_PROBE_BW, 1, 100_000_000)
    );

    let unpriv = TcpBbrRateSampleWire::new_set_global_max_rate(50_000_000);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x100, &unpriv.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_bbrpace(BBR_IOC_INGEST_SAMPLE, user_va + 0x100, &user_proc),
        Err(Errno::Eperm)
    );

    let q = TcpBbrPacingQueryWire::new_query(91);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x180, &q.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_bbrpace(BBR_IOC_QUERY_PACING, user_va + 0x180, &user_proc), Ok(0));
    let q_out = TcpBbrPacingQueryWire::decode(
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(user_va + 0x180, TCP_BBR_QUERY_WIRE_LEN)
            .unwrap(),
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
                .ingest_sample(
                    pid,
                    fid,
                    20_000,
                    0,
                    0,
                    BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU,
                    100_000_000,
                )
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
