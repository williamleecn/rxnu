//! Stage M186 (`v36.1.0`, Phase XXXVIII) — External Host Integration Tests (Part 1b:
//! `Edeadlk` Multi-Hop Cycle Detection, Depth-8 Chain Bound, and `thread_handoff_try` Fastpath).

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_sync_ipc_link::*;

const NON_ROOT_EUID: u32 = 501;

fn bind_edge(
    sub: &MachSyncIpcLinkSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    client_tid: u32,
    server_tid: u32,
    client_qos: u32,
    server_base_qos: u32,
    flags: u32,
) -> Result<MachSyncHandoffChainWire, (Errno, MachSyncHandoffChainWire)> {
    let mut buf = MachSyncHandoffChainWire::new_bind(
        client_tid,
        server_tid,
        client_qos,
        server_base_qos,
        flags,
    )
    .encode();
    match sub.ioctl(caller_pid, caller_euid, MSYNC_IOC_CHAIN_CONTROL, &mut buf) {
        Ok(n) => {
            assert_eq!(n, MACH_SYNC_CHAIN_WIRE_LEN);
            Ok(MachSyncHandoffChainWire::decode(&buf).unwrap())
        }
        Err(e) => Err((e, MachSyncHandoffChainWire::decode(&buf).unwrap())),
    }
}

fn direct_handoff(
    sub: &MachSyncIpcLinkSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    client_tid: u32,
    server_tid: u32,
    donated_quantum_us: u32,
    server_waiting: u32,
    send_once_token: u64,
) -> Result<MachSyncDirectHandoffWire, Errno> {
    let mut buf = MachSyncDirectHandoffWire::new_handoff(
        client_tid,
        server_tid,
        donated_quantum_us,
        server_waiting,
        send_once_token,
    )
    .encode();
    let n = sub.ioctl(caller_pid, caller_euid, MSYNC_IOC_DIRECT_HANDOFF, &mut buf)?;
    assert_eq!(n, MACH_SYNC_DIRECT_WIRE_LEN);
    Ok(MachSyncDirectHandoffWire::decode(&buf).unwrap())
}

#[test]
fn test_m186_04_cycle_detection_self_loop_2hop_and_multihop_edeadlk_prevention() {
    let sub = MachSyncIpcLinkSubsystem::new();
    let pid = 18620u32;

    // 1-hop self-wait `300 -> 300` -> immediate `Edeadlk`.
    let (err_self, w_self) = bind_edge(&sub, pid, NON_ROOT_EUID, 300, 300, 31, 31, 0).unwrap_err();
    assert_eq!(err_self, Errno::Edeadlk);
    assert_eq!(w_self.out_deadlocks_prevented, 1);
    assert_eq!(sub.active_edges_count(), 0);

    // 2-hop mutual wait `301 -> 302` followed by `302 -> 301` -> `Edeadlk`.
    bind_edge(&sub, pid, NON_ROOT_EUID, 301, 302, 31, 20, 0).unwrap();
    let (err_2hop, w_2hop) = bind_edge(&sub, pid, NON_ROOT_EUID, 302, 301, 31, 20, 0).unwrap_err();
    assert_eq!(err_2hop, Errno::Edeadlk);
    assert_eq!(w_2hop.out_deadlocks_prevented, 2);

    // Multi-hop chain `301 -> 302 -> 303 -> 304 -> 305`, then back-edges `305 -> 301` and `305 -> 302`.
    bind_edge(&sub, pid, NON_ROOT_EUID, 302, 303, 31, 20, 0).unwrap();
    bind_edge(&sub, pid, NON_ROOT_EUID, 303, 304, 31, 20, 0).unwrap();
    let tail = bind_edge(&sub, pid, NON_ROOT_EUID, 304, 305, 31, 20, 0).unwrap();
    assert_eq!(tail.out_chain_depth, 4);

    let (err_head, w_head) = bind_edge(&sub, pid, NON_ROOT_EUID, 305, 301, 31, 20, 0).unwrap_err();
    assert_eq!((err_head, w_head.out_deadlocks_prevented), (Errno::Edeadlk, 3));

    let (err_mid, w_mid) = bind_edge(&sub, pid, NON_ROOT_EUID, 305, 302, 31, 20, 0).unwrap_err();
    assert_eq!((err_mid, w_mid.out_deadlocks_prevented), (Errno::Edeadlk, 4));
    assert_eq!(
        (sub.active_edges_count(), sub.cycle_deadlocks_prevented_count()),
        (4, 4)
    );
}

#[test]
fn test_m186_05_max_chain_depth_8_boundary_top_down_bottom_up_and_9th_hop_einval() {
    let sub = MachSyncIpcLinkSubsystem::new();
    let pid = 18630u32;

    // Top-down synchronous RPC nesting: `401 -> 402 -> ... -> 409` (8 edges, depth 1..=8).
    for hop in 0..(MSYNC_MAX_CHAIN_DEPTH as u32) {
        let res = bind_edge(&sub, pid, NON_ROOT_EUID, 401 + hop, 402 + hop, 35, 20, 0).unwrap();
        assert_eq!(res.out_chain_depth, hop + 1);
    }
    assert_eq!(sub.active_edges_count(), 8);

    // 9th hop `409 -> 410` exceeds `MSYNC_MAX_CHAIN_DEPTH (8)` -> `Einval` (not `Edeadlk`).
    let (err_td, _) = bind_edge(&sub, pid, NON_ROOT_EUID, 409, 410, 35, 20, 0).unwrap_err();
    assert_eq!(err_td, Errno::Einval);
    assert_eq!(sub.cycle_deadlocks_prevented_count(), 0);
    assert_eq!(sub.active_edges_count(), 8);

    // Bottom-up order: `508 -> 509`, `507 -> 508`, ..., `501 -> 502` (depth 1..=8), then `500 -> 501` -> `Einval`.
    sub.reset_for_test();
    for idx in (1..=(MSYNC_MAX_CHAIN_DEPTH as u32)).rev() {
        let expected_depth = (MSYNC_MAX_CHAIN_DEPTH as u32) - idx + 1;
        let res = bind_edge(&sub, pid, NON_ROOT_EUID, 500 + idx, 501 + idx, 40, 25, 0).unwrap();
        assert_eq!(res.out_chain_depth, expected_depth);
    }
    let (err_bu, _) = bind_edge(&sub, pid, NON_ROOT_EUID, 500, 501, 40, 25, 0).unwrap_err();
    assert_eq!(err_bu, Errno::Einval);
    assert_eq!(sub.active_edges_count(), 8);
}

#[test]
fn test_m186_06_direct_handoff_fastpath_waiting_vs_nonwaiting_and_token_verification() {
    let sub = MachSyncIpcLinkSubsystem::new();
    let pid = 18640u32;

    let edge = bind_edge(&sub, pid, NON_ROOT_EUID, 601, 602, 44, 24, 0).unwrap();

    // `server_waiting == 1` triggers zero-runqueue direct handoff (`direct_handoffs++`).
    let h1 = direct_handoff(&sub, pid, NON_ROOT_EUID, 601, 602, 1, 1, edge.send_once_token).unwrap();
    assert_eq!(
        (
            h1.out_direct_handoff_ok,
            h1.out_effective_qos,
            h1.out_granted_quantum_us,
            h1.out_direct_handoffs_total,
        ),
        (1, 44, 1, 1)
    );

    // Maximum valid quantum `50_000` us also succeeds.
    let h2 = direct_handoff(
        &sub,
        pid,
        NON_ROOT_EUID,
        601,
        602,
        50_000,
        1,
        edge.send_once_token,
    )
    .unwrap();
    assert_eq!(
        (h2.out_direct_handoff_ok, h2.out_granted_quantum_us, h2.out_direct_handoffs_total),
        (1, 50_000, 2)
    );

    // `server_waiting == 0` falls back cleanly without incrementing `direct_handoffs`.
    let h_miss = direct_handoff(
        &sub,
        pid,
        NON_ROOT_EUID,
        601,
        602,
        8_000,
        0,
        edge.send_once_token,
    )
    .unwrap();
    assert_eq!(
        (
            h_miss.out_direct_handoff_ok,
            h_miss.out_effective_qos,
            h_miss.out_granted_quantum_us,
            h_miss.out_direct_handoffs_total,
        ),
        (0, 44, 0, 2)
    );

    // Invalid quantum (`0`, `50_001`) and `server_waiting = 2` -> `Einval`.
    assert_eq!(
        direct_handoff(&sub, pid, NON_ROOT_EUID, 601, 602, 0, 1, edge.send_once_token),
        Err(Errno::Einval)
    );
    assert_eq!(
        direct_handoff(&sub, pid, NON_ROOT_EUID, 601, 602, 50_001, 1, edge.send_once_token),
        Err(Errno::Einval)
    );
    assert_eq!(
        direct_handoff(&sub, pid, NON_ROOT_EUID, 601, 602, 1000, 2, edge.send_once_token),
        Err(Errno::Einval)
    );

    // Non-matching `(client_tid, server_tid)` -> `Enoent`; forged `send_once_token` -> `Eperm` (`perm_denials++`).
    assert_eq!(
        direct_handoff(&sub, pid, NON_ROOT_EUID, 601, 999, 1000, 1, edge.send_once_token),
        Err(Errno::Enoent)
    );
    assert_eq!(
        direct_handoff(&sub, pid, NON_ROOT_EUID, 999, 602, 1000, 1, edge.send_once_token),
        Err(Errno::Enoent)
    );
    assert_eq!(
        direct_handoff(&sub, pid, NON_ROOT_EUID, 601, 602, 1000, 1, edge.send_once_token ^ 0xFF),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.perm_denials_count(), 1);
}
