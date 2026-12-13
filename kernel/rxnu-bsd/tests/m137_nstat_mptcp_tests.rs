//! Stage M137 (`v26.2.0`, Phase XXVIII) — External Host Integration Tests for Darwin `PF_SYSTEM`
//! `com.apple.network.statistics` (`NSTAT` Flow/Interface Telemetry, `/dev/nstat`),
//! `AF_MULTIPATH` (`PF_MULTIPATH = 39` RFC 8684 `MPTCP` Multi-Subflow Lowest-RTT Scheduler &
//! Lossy Subflow Failover), `gif0..gif3` IPv4-in-IPv4 Tunnels, `NstatSrcAddWire` (16B) /
//! `NstatCountsWire` (32B) / `MptcpSubflowWire` (24B) Codecs, and `sysctl [1, 218]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::nstat_mptcp::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn write_user_slice(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m137_01_nstat_mptcp_constants_and_ioctl_codes() {
    assert_eq!(DEV_NSTAT_PATH, "/dev/nstat");
    assert_eq!(KERN_NSTAT_MPTCP_SUMMARY_OID, 218);
    assert_eq!(NSTAT_CONTROL_NAME, "com.apple.network.statistics");
    assert_eq!((AF_MULTIPATH_DARWIN, PF_MULTIPATH_DARWIN), (39, 39));
    assert_eq!(
        (NSTAT_PROVIDER_TCP_KERNEL, NSTAT_PROVIDER_UDP_KERNEL, NSTAT_PROVIDER_IFNET),
        (2, 4, 6)
    );
    assert_eq!((NSTAT_BASELINE_SEED_PACKETS, NSTAT_BASELINE_SEED_BYTES), (1, 64));
    assert_eq!(
        (MAX_MPTCP_SUBFLOWS_PER_SESSION, MAX_GIF_TUNNELS, MPTCP_DEFAULT_SUBFLOW_RTT_STEP_US),
        (4, 4, 1_000)
    );
    assert_eq!(
        (NSTAT_SRC_ADD_WIRE_LEN, NSTAT_COUNTS_WIRE_LEN, MPTCP_SUBFLOW_WIRE_LEN),
        (16, 32, 24)
    );
    assert_eq!(NSTAT_IOC_ADD_SRC, 0xC010_4E01);
    assert_eq!(NSTAT_IOC_QUERY_COUNTS, 0xC020_4E02);
    assert_eq!(NSTAT_IOC_MPTCP_SUBFLOW, 0xC018_4E03);
    assert_eq!(
        (MPTCP_OP_CREATE_SESSION, MPTCP_OP_JOIN_SUBFLOW, MPTCP_OP_FAILOVER_SEND, MPTCP_OP_CLOSE),
        (1, 2, 3, 4)
    );
}

#[test]
fn test_m137_02_nstat_src_add_16b_counts_32b_and_mptcp_subflow_24b_wire_codecs() {
    assert_eq!((NstatSrcAddWire::SIZE, core::mem::size_of::<NstatSrcAddWire>()), (16, 16));
    assert_eq!((NstatCountsWire::SIZE, core::mem::size_of::<NstatCountsWire>()), (32, 32));
    assert_eq!((MptcpSubflowWire::SIZE, core::mem::size_of::<MptcpSubflowWire>()), (24, 24));

    let add = NstatSrcAddWire::new(NSTAT_PROVIDER_TCP_KERNEL, 3, 0x1122_3344_5566_7788);
    let add_raw = add.encode();
    assert_eq!(add_raw.len(), 16);
    assert_eq!(NstatSrcAddWire::decode(&add_raw), Some(add));
    assert_eq!(
        NstatSrcAddWire::decode(&NstatSrcAddWire::default().encode()),
        Some(NstatSrcAddWire::default())
    );
    assert_eq!(NstatSrcAddWire::decode(&add_raw[..15]), None);
    assert_eq!(NstatSrcAddWire::decode(&[]), None);

    let cnt = NstatCountsWire::new(7, 120, 98_304, 85);
    let cnt_raw = cnt.encode();
    assert_eq!(cnt_raw.len(), 32);
    assert_eq!(NstatCountsWire::decode(&cnt_raw), Some(cnt));
    assert_eq!(
        NstatCountsWire::decode(&NstatCountsWire::default().encode()),
        Some(NstatCountsWire::default())
    );
    assert_eq!(NstatCountsWire::decode(&cnt_raw[..31]), None);
    assert_eq!(NstatCountsWire::decode(&[]), None);

    let subflow = MptcpSubflowWire::new(4, MPTCP_OP_FAILOVER_SEND, 1, 1400, 2, 3);
    let subflow_raw = subflow.encode();
    assert_eq!(subflow_raw.len(), 24);
    assert_eq!(MptcpSubflowWire::decode(&subflow_raw), Some(subflow));
    assert_eq!(
        MptcpSubflowWire::decode(&MptcpSubflowWire::default().encode()),
        Some(MptcpSubflowWire::default())
    );
    assert_eq!(MptcpSubflowWire::decode(&subflow_raw[..23]), None);
    assert_eq!(MptcpSubflowWire::decode(&[]), None);
}

#[test]
fn test_m137_03_add_nstat_source_record_traffic_and_query_counts() {
    let sub = NstatMptcpSubsystem::new();
    let pid = 13710u32;

    for bad_provider in [0u32, 1, 3, 5, 99] {
        assert_eq!(sub.add_nstat_source_raw(pid, bad_provider, 0), Err(Errno::Einval));
    }
    assert_eq!(sub.record_nstat_traffic_raw(1, 10, 500, 5), Err(Errno::Enoent));
    assert_eq!(sub.query_nstat_counts_raw(1), Err(Errno::Enoent));

    let s_tcp = sub.add_nstat_source_raw(pid, NSTAT_PROVIDER_TCP_KERNEL, 1).unwrap();
    let s_udp = sub.add_nstat_source_raw(pid, NSTAT_PROVIDER_UDP_KERNEL, 2).unwrap();
    let s_ifn = sub.add_nstat_source_raw(pid, NSTAT_PROVIDER_IFNET, 0).unwrap();
    assert_eq!((s_tcp, s_udp, s_ifn), (1, 2, 3));
    assert_eq!((sub.active_nstat_sources_count(), sub.nstat_sources_added_count()), (3, 3));

    assert_eq!(sub.query_nstat_counts_raw(s_tcp), Ok(NstatCountsWire::new(s_tcp, 1, 64, 1)));

    sub.record_nstat_traffic_raw(s_tcp, 9, 4_032, 4).unwrap();
    sub.record_nstat_traffic_raw(s_tcp, 5, 1_000, 3).unwrap();
    assert_eq!(
        sub.query_nstat_counts_raw(s_tcp),
        Ok(NstatCountsWire::new(s_tcp, 15, 5_096, 8))
    );
    assert_eq!(sub.nstat_queries_count(), 2);
}

#[test]
fn test_m137_04_mptcp_session_create_join_subflow_bounds_and_close_ownership() {
    let sub = NstatMptcpSubsystem::new();
    let (pid_a, pid_b) = (13720u32, 13721u32);

    assert_eq!(sub.join_mptcp_subflow_raw(99, 1, 500), Err(Errno::Enoent));

    let sid = sub.create_mptcp_session_raw(pid_a).unwrap();
    assert_eq!(sid, 1);
    assert_eq!((sub.active_mptcp_sessions_count(), sub.mptcp_sessions_created_count()), (1, 1));

    assert_eq!(sub.join_mptcp_subflow_raw(sid, 0, 500), Err(Errno::Einval));
    assert_eq!(sub.join_mptcp_subflow_raw(sid, 1, 1_200), Ok(1));
    assert_eq!(sub.join_mptcp_subflow_raw(sid, 1, 800), Err(Errno::Eexist));
    assert_eq!(sub.join_mptcp_subflow_raw(sid, 2, 900), Ok(2));
    assert_eq!(sub.join_mptcp_subflow_raw(sid, 3, 2_500), Ok(3));
    assert_eq!(sub.join_mptcp_subflow_raw(sid, 4, 4_000), Ok(4));
    assert_eq!(sub.join_mptcp_subflow_raw(sid, 5, 5_000), Err(Errno::Enospc));
    assert_eq!(sub.subflows_joined_count(), 4);

    assert_eq!(sub.close_mptcp_session_raw(pid_b, sid), Err(Errno::Enoent));
    assert_eq!(sub.close_mptcp_session_raw(pid_a, sid), Ok(()));
    assert_eq!(sub.close_mptcp_session_raw(pid_a, sid), Err(Errno::Enoent));
    assert_eq!(sub.active_mptcp_sessions_count(), 0);
}

#[test]
fn test_m137_05_mptcp_lowest_rtt_healthy_selection_and_lossy_failover() {
    let sub = NstatMptcpSubsystem::new();
    let sid = sub.create_mptcp_session_raw(13730).unwrap();

    assert_eq!(sub.mptcp_schedule_send_raw(999, 512), Err(Errno::Enoent));
    assert_eq!(sub.mptcp_schedule_send_raw(sid, 0), Err(Errno::Einval));
    assert_eq!(sub.mptcp_schedule_send_raw(sid, 512), Err(Errno::Enetunreach));

    // Join 3 subflows with distinct RTTs: if2 (`450us`), if1 (`1200us`), if3 (`3500us`).
    sub.join_mptcp_subflow_raw(sid, 1, 1_200).unwrap();
    sub.join_mptcp_subflow_raw(sid, 2, 450).unwrap();
    sub.join_mptcp_subflow_raw(sid, 3, 3_500).unwrap();

    // Steady-state picks lowest-RTT `if2` (`450us`) without incrementing `mptcp_failovers`.
    assert_eq!(sub.mptcp_schedule_send_raw(sid, 1_024), Ok(2));
    assert_eq!((sub.mptcp_failovers_count(), sub.mptcp_tx_bytes_count()), (0, 1_024));

    // Mark `if2` lossy: scheduler fails over to `if1` (`1200us`) and increments `mptcp_failovers`.
    assert_eq!(sub.mark_mptcp_subflow_lossy_raw(999, 2), Err(Errno::Enoent));
    assert_eq!(sub.mark_mptcp_subflow_lossy_raw(sid, 99), Err(Errno::Enoent));
    assert_eq!(sub.mark_mptcp_subflow_lossy_raw(sid, 2), Ok(()));
    assert_eq!(sub.mptcp_schedule_send_raw(sid, 2_048), Ok(1));
    assert_eq!((sub.mptcp_failovers_count(), sub.mptcp_tx_bytes_count()), (1, 3_072));

    // Mark `if1` lossy too: scheduler fails over to remaining healthy `if3` (`3500us`).
    assert_eq!(sub.mark_mptcp_subflow_lossy_raw(sid, 1), Ok(()));
    assert_eq!(sub.mptcp_schedule_send_raw(sid, 512), Ok(3));
    assert_eq!((sub.mptcp_failovers_count(), sub.mptcp_tx_bytes_count()), (2, 3_584));

    // All subflows lossy -> `Enetunreach`.
    assert_eq!(sub.mark_mptcp_subflow_lossy_raw(sid, 3), Ok(()));
    assert_eq!(sub.mptcp_schedule_send_raw(sid, 512), Err(Errno::Enetunreach));
}

#[test]
fn test_m137_06_configure_gif_tunnel_root_gate_eperm_and_bounds() {
    let sub = NstatMptcpSubsystem::new();
    let (src, dst) = ([10, 0, 2, 15], [192, 168, 100, 1]);

    assert_eq!(sub.configure_gif_tunnel_raw(NON_ROOT_EUID, 0, src, dst), Err(Errno::Eperm));
    assert_eq!(sub.configure_gif_tunnel_raw(0, MAX_GIF_TUNNELS, src, dst), Err(Errno::Einval));
    assert_eq!(sub.configure_gif_tunnel_raw(0, 0, [0; 4], dst), Err(Errno::Einval));
    assert_eq!(sub.configure_gif_tunnel_raw(0, 0, src, [0; 4]), Err(Errno::Einval));
    assert_eq!((sub.inspect_gif_tunnel(0), sub.inspect_gif_tunnel(MAX_GIF_TUNNELS)), (None, None));

    assert_eq!(sub.configure_gif_tunnel_raw(0, 0, src, dst), Ok(()));
    assert_eq!(sub.configure_gif_tunnel_raw(0, 3, [172, 16, 0, 1], [172, 16, 0, 2]), Ok(()));
    assert_eq!(sub.inspect_gif_tunnel(0), Some((src, dst)));
    assert_eq!(sub.inspect_gif_tunnel(3), Some(([172, 16, 0, 1], [172, 16, 0, 2])));
    assert_eq!((sub.gif_tunnels_count(), sub.gif_tunnels_configured_count()), (2, 2));
}

#[test]
fn test_m137_07_ioctl_dev_nstat_add_query_and_mptcp_subflow_failover() {
    let sub = NstatMptcpSubsystem::default();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(13770, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let va = map_user_rw(&proc, 0x4E00_0000, 4096);

    for cmd in [NSTAT_IOC_ADD_SRC, NSTAT_IOC_QUERY_COUNTS, NSTAT_IOC_MPTCP_SUBFLOW] {
        assert_eq!(sub.ioctl_dev_nstat(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_nstat(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_nstat(NSTAT_IOC_ADD_SRC, 0xDEAD_0000, &proc), Err(Errno::Efault));

    let add_req = NstatSrcAddWire::new(NSTAT_PROVIDER_TCP_KERNEL, 2, 0);
    write_user_slice(&proc, va, &add_req.encode());
    assert_eq!(sub.ioctl_dev_nstat(NSTAT_IOC_ADD_SRC, va, &proc), Ok(0));
    let add_out = NstatSrcAddWire::decode(&read_user_vec(&proc, va, 16)).unwrap();
    assert_eq!(add_out.out_src_ref, 1);

    sub.record_nstat_traffic_raw(1, 19, 2_000, 9).unwrap();
    let cnt_va = va + 0x40;
    write_user_slice(&proc, cnt_va, &NstatCountsWire::new(1, 0, 0, 0).encode());
    assert_eq!(sub.ioctl_dev_nstat(NSTAT_IOC_QUERY_COUNTS, cnt_va, &proc), Ok(0));
    let cnt_out = NstatCountsWire::decode(&read_user_vec(&proc, cnt_va, 32)).unwrap();
    assert_eq!(cnt_out, NstatCountsWire::new(1, 20, 2_064, 10));

    let mp_va = va + 0x80;
    write_user_slice(
        &proc,
        mp_va,
        &MptcpSubflowWire::new(0, MPTCP_OP_CREATE_SESSION, 0, 0, 0, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_nstat(NSTAT_IOC_MPTCP_SUBFLOW, mp_va, &proc), Ok(0));
    let created = MptcpSubflowWire::decode(&read_user_vec(&proc, mp_va, 24)).unwrap();
    assert_eq!(created.session_id, 1);

    write_user_slice(
        &proc,
        mp_va,
        &MptcpSubflowWire::new(1, MPTCP_OP_JOIN_SUBFLOW, 1, 0, 0, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_nstat(NSTAT_IOC_MPTCP_SUBFLOW, mp_va, &proc), Ok(0));
    assert_eq!(
        MptcpSubflowWire::decode(&read_user_vec(&proc, mp_va, 24)).unwrap().out_active_subflows,
        1
    );

    write_user_slice(
        &proc,
        mp_va,
        &MptcpSubflowWire::new(1, MPTCP_OP_JOIN_SUBFLOW, 2, 2_500, 0, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_nstat(NSTAT_IOC_MPTCP_SUBFLOW, mp_va, &proc), Ok(0));
    assert_eq!(
        MptcpSubflowWire::decode(&read_user_vec(&proc, mp_va, 24)).unwrap().out_active_subflows,
        2
    );

    write_user_slice(
        &proc,
        mp_va,
        &MptcpSubflowWire::new(1, MPTCP_OP_FAILOVER_SEND, 1, 1_200, 0, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_nstat(NSTAT_IOC_MPTCP_SUBFLOW, mp_va, &proc), Ok(0));
    let send_out = MptcpSubflowWire::decode(&read_user_vec(&proc, mp_va, 24)).unwrap();
    assert_eq!((send_out.out_active_subflows, send_out.out_selected_if), (1, 2));
    assert_eq!((sub.mptcp_failovers_count(), sub.mptcp_tx_bytes_count()), (1, 1_200));

    write_user_slice(&proc, mp_va, &MptcpSubflowWire::new(1, 99, 0, 0, 0, 0).encode());
    assert_eq!(sub.ioctl_dev_nstat(NSTAT_IOC_MPTCP_SUBFLOW, mp_va, &proc), Err(Errno::Einval));

    write_user_slice(
        &proc,
        mp_va,
        &MptcpSubflowWire::new(1, MPTCP_OP_CLOSE, 0, 0, 0, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_nstat(NSTAT_IOC_MPTCP_SUBFLOW, mp_va, &proc), Ok(0));
    assert_eq!(sub.active_mptcp_sessions_count(), 0);
}

#[test]
fn test_m137_08_on_process_exit_reclaims_owned_sources_and_mptcp_sessions() {
    let sub = NstatMptcpSubsystem::new();
    let (pid_exit, pid_keep) = (13780u32, 13781u32);

    let src_exit = sub.add_nstat_source_raw(pid_exit, NSTAT_PROVIDER_TCP_KERNEL, 1).unwrap();
    let src_keep = sub.add_nstat_source_raw(pid_keep, NSTAT_PROVIDER_UDP_KERNEL, 2).unwrap();
    let sess_exit = sub.create_mptcp_session_raw(pid_exit).unwrap();
    let sess_keep = sub.create_mptcp_session_raw(pid_keep).unwrap();
    sub.configure_gif_tunnel_raw(0, 0, [10, 1, 1, 1], [10, 1, 1, 2]).unwrap();

    sub.on_process_exit(pid_exit);

    assert_eq!(sub.query_nstat_counts_raw(src_exit), Err(Errno::Enoent));
    assert!(sub.query_nstat_counts_raw(src_keep).is_ok());
    assert_eq!(sub.join_mptcp_subflow_raw(sess_exit, 1, 500), Err(Errno::Enoent));
    assert_eq!(sub.join_mptcp_subflow_raw(sess_keep, 1, 500), Ok(1));
    assert_eq!(
        (sub.active_nstat_sources_count(), sub.active_mptcp_sessions_count(), sub.gif_tunnels_count()),
        (1, 1, 1)
    );
}

#[test]
fn test_m137_09_format_summary_and_telemetry_summary_exact_output() {
    let sub = NstatMptcpSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_nstat_srcs=0 active_mptcp=0 nstat_queries=0 subflows_joined=0 mptcp_failovers=0 mptcp_tx_bytes=0 gif_tunnels=0"
    );

    let pid = 13790u32;
    let src = sub.add_nstat_source_raw(pid, NSTAT_PROVIDER_TCP_KERNEL, 1).unwrap();
    let _ = sub.query_nstat_counts_raw(src).unwrap();

    let sid = sub.create_mptcp_session_raw(pid).unwrap();
    sub.join_mptcp_subflow_raw(sid, 1, 800).unwrap();
    sub.join_mptcp_subflow_raw(sid, 2, 1_500).unwrap();
    sub.mark_mptcp_subflow_lossy_raw(sid, 1).unwrap();
    assert_eq!(sub.mptcp_schedule_send_raw(sid, 768), Ok(2));

    sub.configure_gif_tunnel_raw(0, 1, [192, 0, 2, 1], [192, 0, 2, 2]).unwrap();

    let expected =
        "active_nstat_srcs=1 active_mptcp=1 nstat_queries=1 subflows_joined=2 mptcp_failovers=1 mptcp_tx_bytes=768 gif_tunnels=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
