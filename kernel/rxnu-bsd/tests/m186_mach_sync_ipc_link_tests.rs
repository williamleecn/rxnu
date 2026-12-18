//! Stage M186 (`v36.1.0`, Phase XXXVIII) — External Host Integration Tests (Part 1: Constants,
//! Official `SipHash-2-4` Vectors, `48B`/`40B` Wire Codecs, QoS Inheritance & RT Floor Guard,
//! `Edeadlk` Multi-Hop Cycle Detection, Depth-8 Chain Bound, and `thread_handoff_try` Fastpath).

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_sync_ipc_link::*;

const ROOT_EUID: u32 = 0;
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
fn test_m186_01_constants_ioctl_codes_flags_and_official_siphash24_vectors() {
    assert_eq!(DEV_MACHSYNCLINK_PATH, "/dev/machsynclink");
    assert_eq!(KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID, 267);
    assert_eq!(CTL_KERN_MACH_SYNC_IPC_LINK_SUMMARY, 267);
    assert_eq!(
        KERN_MACH_SYNC_IPC_LINK_SUMMARY_NAME,
        "kern.mach_sync_ipc_link_summary"
    );
    assert_eq!(
        (
            MSYNC_MAX_EDGES,
            MSYNC_MAX_CHAIN_DEPTH,
            MSYNC_TOMBSTONE_RING_CAP,
            MSYNC_QOS_MAX,
            MSYNC_RT_FLOOR_QOS,
        ),
        (32, 8, 64, 63, 47)
    );
    assert_eq!(MSYNC_FLAG_FORCE_RT_FLOOR, 1 << 0);
    assert_eq!(
        (
            MSYNC_OP_BIND_WAIT_EDGE,
            MSYNC_OP_COMPLETE_REPLY_ONCE,
            MSYNC_OP_UNLINK_EDGE,
        ),
        (1, 2, 3)
    );
    assert_eq!(
        (MACH_SYNC_CHAIN_WIRE_LEN, MachSyncHandoffChainWire::SIZE),
        (48, 48)
    );
    assert_eq!(
        (MACH_SYNC_DIRECT_WIRE_LEN, MachSyncDirectHandoffWire::SIZE),
        (40, 40)
    );
    assert_eq!(
        (MSYNC_IOC_CHAIN_CONTROL, MSYNC_IOC_DIRECT_HANDOFF),
        (0xC030_5301, 0xC028_5302)
    );

    // Official Aumasson & Bernstein SipHash-2-4 test vectors (`k = 00..0f`, msg = `00..`).
    let k0 = 0x0706_0504_0302_0100u64;
    let k1 = 0x0f0e_0d0c_0b0a_0908u64;
    let seq: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &seq[..0]), 0x726f_db47_dd0e_0e31);
    assert_eq!(siphash24(k0, k1, &seq[..1]), 0x74f8_39c5_93dc_67fd);
    assert_eq!(siphash24(k0, k1, &seq[..7]), 0xab02_00f5_8b01_d137);
    assert_eq!(siphash24(k0, k1, &seq[..8]), 0x93f5_f579_9a93_2462);
    assert_eq!(siphash24(k0, k1, &seq[..15]), 0xa129_ca61_49be_45e5);

    let tok = siphash24_send_once_token(
        MSYNC_DEFAULT_BOOT_K0,
        MSYNC_DEFAULT_BOOT_K1,
        1860,
        101,
        202,
        0,
        1,
    );
    assert_ne!(tok, 0);
    assert!(constant_time_token_eq(tok, tok));
    assert!(!constant_time_token_eq(tok, tok ^ 1));
    assert!(!constant_time_token_eq(0, 0));
}

#[test]
fn test_m186_02_chain_48b_and_direct_handoff_40b_wire_codecs_exact_byte_offsets() {
    assert_eq!(core::mem::size_of::<MachSyncHandoffChainWire>(), 48);
    assert_eq!(core::mem::size_of::<MachSyncDirectHandoffWire>(), 40);

    let mut cw = MachSyncHandoffChainWire::new_bind(1010, 2020, 37, 21, MSYNC_FLAG_FORCE_RT_FLOOR);
    cw.send_once_token = 0x0102_0304_0506_0708;
    cw.out_chain_depth = 3;
    cw.out_effective_server_qos = 47;
    cw.out_deadlocks_prevented = 5;
    cw.out_reply_replays_blocked = 2;

    let craw = cw.encode();
    assert_eq!(craw.len(), 48);
    assert_eq!(&craw[0..4], &MSYNC_OP_BIND_WAIT_EDGE.to_le_bytes());
    assert_eq!(&craw[4..8], &1010u32.to_le_bytes());
    assert_eq!(&craw[8..12], &2020u32.to_le_bytes());
    assert_eq!(&craw[12..16], &37u32.to_le_bytes());
    assert_eq!(&craw[16..20], &21u32.to_le_bytes());
    assert_eq!(&craw[20..24], &MSYNC_FLAG_FORCE_RT_FLOOR.to_le_bytes());
    assert_eq!(&craw[24..32], &0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(&craw[32..36], &3u32.to_le_bytes());
    assert_eq!(&craw[36..40], &47u32.to_le_bytes());
    assert_eq!(&craw[40..44], &5u32.to_le_bytes());
    assert_eq!(&craw[44..48], &2u32.to_le_bytes());
    assert_eq!(MachSyncHandoffChainWire::decode(&craw), Some(cw));
    assert_eq!(MachSyncHandoffChainWire::decode(&craw[..47]), None);
    assert_eq!(MachSyncHandoffChainWire::decode(&[]), None);

    let mut dw = MachSyncDirectHandoffWire::new_handoff(1010, 2020, 12_500, 1, 0xCAFE_BABE_DEAD_BEEF);
    dw.out_direct_handoff_ok = 1;
    dw.out_effective_qos = 47;
    dw.out_granted_quantum_us = 12_500;
    dw.out_direct_handoffs_total = 9;

    let draw = dw.encode();
    assert_eq!(draw.len(), 40);
    assert_eq!(&draw[0..4], &1010u32.to_le_bytes());
    assert_eq!(&draw[4..8], &2020u32.to_le_bytes());
    assert_eq!(&draw[8..12], &12_500u32.to_le_bytes());
    assert_eq!(&draw[12..16], &1u32.to_le_bytes());
    assert_eq!(&draw[16..24], &0xCAFE_BABE_DEAD_BEEFu64.to_le_bytes());
    assert_eq!(&draw[24..28], &1u32.to_le_bytes());
    assert_eq!(&draw[28..32], &47u32.to_le_bytes());
    assert_eq!(&draw[32..36], &12_500u32.to_le_bytes());
    assert_eq!(&draw[36..40], &9u32.to_le_bytes());
    assert_eq!(MachSyncDirectHandoffWire::decode(&draw), Some(dw));
    assert_eq!(MachSyncDirectHandoffWire::decode(&draw[..39]), None);
    assert_eq!(MachSyncDirectHandoffWire::decode(&[]), None);
}

#[test]
fn test_m186_03_bind_wait_edge_qos_inheritance_rt_floor_eperm_and_root_override() {
    let sub = MachSyncIpcLinkSubsystem::new();
    let (user_pid, root_pid) = (18610u32, 1u32);

    // Client QoS (46) > server base QoS (20) -> boosted to 46 with deterministic SipHash-2-4 token.
    let e1 = bind_edge(&sub, user_pid, NON_ROOT_EUID, 100, 200, 46, 20, 0).unwrap();
    let expected_tok1 = siphash24_send_once_token(
        MSYNC_DEFAULT_BOOT_K0,
        MSYNC_DEFAULT_BOOT_K1,
        user_pid,
        100,
        200,
        0,
        1,
    );
    assert_eq!(e1.send_once_token, expected_tok1);
    assert_eq!((e1.out_chain_depth, e1.out_effective_server_qos), (1, 46));

    // Server base QoS (50) > client QoS (15) -> preserves 50.
    let e2 = bind_edge(&sub, user_pid, NON_ROOT_EUID, 101, 201, 15, 50, 0).unwrap();
    assert_ne!(e2.send_once_token, e1.send_once_token);
    assert_eq!((e2.out_chain_depth, e2.out_effective_server_qos), (1, 50));

    // Unprivileged caller requesting `MSYNC_FLAG_FORCE_RT_FLOOR` fails with `Eperm` (`perm_denials++`).
    let (err, _) = bind_edge(
        &sub,
        user_pid,
        NON_ROOT_EUID,
        102,
        202,
        18,
        20,
        MSYNC_FLAG_FORCE_RT_FLOOR,
    )
    .unwrap_err();
    assert_eq!(err, Errno::Eperm);
    assert_eq!(sub.perm_denials_count(), 1);
    assert_eq!(sub.active_edges_count(), 2);

    // Root (`euid == 0`) with `MSYNC_FLAG_FORCE_RT_FLOOR` lifts `(18, 20)` to RT floor `47`,
    // and keeps `(58, 20)` at `58`.
    let e_rt_floor = bind_edge(
        &sub,
        root_pid,
        ROOT_EUID,
        102,
        202,
        18,
        20,
        MSYNC_FLAG_FORCE_RT_FLOOR,
    )
    .unwrap();
    assert_eq!(e_rt_floor.out_effective_server_qos, 47);

    let e_rt_high = bind_edge(
        &sub,
        root_pid,
        ROOT_EUID,
        103,
        203,
        58,
        20,
        MSYNC_FLAG_FORCE_RT_FLOOR,
    )
    .unwrap();
    assert_eq!(e_rt_high.out_effective_server_qos, 58);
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
