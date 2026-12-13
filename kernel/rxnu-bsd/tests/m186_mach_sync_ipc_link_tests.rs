//! Stage M186 (`v36.1.0`, Phase XXXVIII) — External Host Integration Tests for Darwin 24.2 Mach
//! `TH_OPT_IPC_HANDOFF` Cycle-Safe Synchronous IPC Chain & `thread_handoff_try` Direct Context
//! Handoff (`/dev/machsynclink`, `MachSyncHandoffChainWire` `48B` & `MachSyncDirectHandoffWire`
//! `40B` Codecs, Official `SipHash-2-4` Vectors, `Edeadlk` Multi-Hop Cycle Prevention, Depth-8
//! Chain Bound, `MSYNC_FLAG_FORCE_RT_FLOOR` `euid == 0` Privilege Guard, `thread_handoff_try`
//! Quantum Donation, 64-Entry `SEND_ONCE` Tombstone Replay Trap, 32-Edge `Enomem` Capacity,
//! `on_process_exit` Teardown, and `sysctl [1, 267]` `kern.mach_sync_ipc_link_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_sync_ipc_link::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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

fn complete_reply_once(
    sub: &MachSyncIpcLinkSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    send_once_token: u64,
) -> Result<MachSyncHandoffChainWire, (Errno, MachSyncHandoffChainWire)> {
    let mut buf = MachSyncHandoffChainWire::new_complete_reply_once(send_once_token).encode();
    match sub.ioctl(caller_pid, caller_euid, MSYNC_IOC_CHAIN_CONTROL, &mut buf) {
        Ok(n) => {
            assert_eq!(n, MACH_SYNC_CHAIN_WIRE_LEN);
            Ok(MachSyncHandoffChainWire::decode(&buf).unwrap())
        }
        Err(e) => Err((e, MachSyncHandoffChainWire::decode(&buf).unwrap())),
    }
}

fn unlink_edge(
    sub: &MachSyncIpcLinkSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    client_tid: u32,
) -> Result<MachSyncHandoffChainWire, Errno> {
    let mut buf = MachSyncHandoffChainWire::new_unlink(client_tid).encode();
    let n = sub.ioctl(caller_pid, caller_euid, MSYNC_IOC_CHAIN_CONTROL, &mut buf)?;
    assert_eq!(n, MACH_SYNC_CHAIN_WIRE_LEN);
    Ok(MachSyncHandoffChainWire::decode(&buf).unwrap())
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
    proc.task.vm.lock().read_user_bytes(va, len).unwrap()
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

#[test]
fn test_m186_07_complete_reply_once_redemption_and_64_entry_tombstone_replay_defense() {
    let sub = MachSyncIpcLinkSubsystem::new();
    let (client_pid, server_pid) = (18650u32, 18651u32);

    // Unknown token returns `Enoent`.
    assert_eq!(
        complete_reply_once(&sub, server_pid, NON_ROOT_EUID, 0xDEAD_BEEF_CAFE_0001)
            .unwrap_err()
            .0,
        Errno::Enoent
    );

    let bound = bind_edge(&sub, client_pid, NON_ROOT_EUID, 701, 702, 48, 22, 0).unwrap();
    let done = complete_reply_once(&sub, server_pid, NON_ROOT_EUID, bound.send_once_token).unwrap();
    assert_eq!(
        (done.out_chain_depth, done.out_effective_server_qos),
        (0, 22)
    );
    assert_eq!(
        (sub.active_edges_count(), sub.send_once_redeemed_count(), sub.tombstone_count()),
        (0, 1, 1)
    );

    // Replaying the consumed `SEND_ONCE` token traps in tombstone ring -> `Eperm`, `perm_denials++`, `out_reply_replays_blocked == 1`.
    let (rep_err, rep_wire) =
        complete_reply_once(&sub, server_pid, NON_ROOT_EUID, bound.send_once_token).unwrap_err();
    assert_eq!(rep_err, Errno::Eperm);
    assert_eq!(rep_wire.out_reply_replays_blocked, 1);
    assert_eq!(sub.perm_denials_count(), 1);

    // Fill 64 more consumed tokens (total 65 consumed): FIFO ring keeps newest 64 (`Eperm`) and evicts token #0 (`Enoent`).
    let mut more_tokens = Vec::new();
    for idx in 0..64u32 {
        let b = bind_edge(&sub, client_pid, NON_ROOT_EUID, 800 + idx, 900 + idx, 30, 20, 0).unwrap();
        complete_reply_once(&sub, server_pid, NON_ROOT_EUID, b.send_once_token).unwrap();
        more_tokens.push(b.send_once_token);
    }
    assert_eq!(sub.tombstone_count(), MSYNC_TOMBSTONE_RING_CAP);
    assert_eq!(
        complete_reply_once(&sub, server_pid, NON_ROOT_EUID, bound.send_once_token)
            .unwrap_err()
            .0,
        Errno::Enoent
    );
    let (latest_err, latest_wire) =
        complete_reply_once(&sub, server_pid, NON_ROOT_EUID, *more_tokens.last().unwrap())
            .unwrap_err();
    assert_eq!((latest_err, latest_wire.out_reply_replays_blocked), (Errno::Eperm, 2));
}

#[test]
fn test_m186_08_unlink_edge_ownership_guard_root_override_and_32_edge_enomem_ceiling() {
    let sub = MachSyncIpcLinkSubsystem::new();
    let (owner_pid, rogue_pid, root_pid) = (18660u32, 18661u32, 1u32);

    assert_eq!(
        unlink_edge(&sub, owner_pid, NON_ROOT_EUID, 1100),
        Err(Errno::Enoent)
    );

    bind_edge(&sub, owner_pid, NON_ROOT_EUID, 1100, 1200, 42, 20, 0).unwrap();
    assert_eq!(
        unlink_edge(&sub, rogue_pid, NON_ROOT_EUID, 1100),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.perm_denials_count(), 1);

    // Owner unlink succeeds; root (`euid == 0`) cross-PID unlink also succeeds.
    unlink_edge(&sub, owner_pid, NON_ROOT_EUID, 1100).unwrap();
    assert_eq!(sub.active_edges_count(), 0);

    bind_edge(&sub, owner_pid, NON_ROOT_EUID, 1101, 1201, 42, 20, 0).unwrap();
    unlink_edge(&sub, root_pid, ROOT_EUID, 1101).unwrap();
    assert_eq!(sub.active_edges_count(), 0);

    // Populate `MSYNC_MAX_EDGES (32)` disjoint edges -> 33rd new edge hits `Enomem`.
    let mut first_tok = 0u64;
    for i in 0..(MSYNC_MAX_EDGES as u32) {
        let w = bind_edge(&sub, owner_pid, NON_ROOT_EUID, 2000 + i, 3000 + i, 31, 20, 0).unwrap();
        if i == 0 {
            first_tok = w.send_once_token;
        }
    }
    assert_eq!(sub.active_edges_count(), MSYNC_MAX_EDGES);
    assert_eq!(
        bind_edge(&sub, owner_pid, NON_ROOT_EUID, 2999, 3999, 31, 20, 0)
            .unwrap_err()
            .0,
        Errno::Enomem
    );

    // Updating an existing `client_tid` (`2000`) at full table succeeds and rotates `send_once_token`.
    let updated = bind_edge(&sub, owner_pid, NON_ROOT_EUID, 2000, 3500, 52, 20, 0).unwrap();
    assert_ne!(updated.send_once_token, first_tok);
    assert_eq!(
        (sub.active_edges_count(), updated.out_effective_server_qos),
        (MSYNC_MAX_EDGES, 52)
    );

    // Unlinking one slot frees capacity for a fresh edge.
    unlink_edge(&sub, owner_pid, NON_ROOT_EUID, 2000).unwrap();
    assert_eq!(sub.active_edges_count(), MSYNC_MAX_EDGES - 1);
    bind_edge(&sub, owner_pid, NON_ROOT_EUID, 2999, 3999, 31, 20, 0).unwrap();
    assert_eq!(sub.active_edges_count(), MSYNC_MAX_EDGES);
}

#[test]
fn test_m186_09_input_validation_error_matrix_and_on_process_exit_teardown() {
    let sub = MachSyncIpcLinkSubsystem::new();
    let (pid_exit, pid_keep) = (18670u32, 18671u32);

    // `BIND_WAIT_EDGE` `Einval` validation matrix (`pid=0`, `tids=0`, `qos>63`, invalid flag bits).
    assert_eq!(bind_edge(&sub, 0, NON_ROOT_EUID, 10, 20, 31, 31, 0).unwrap_err().0, Errno::Einval);
    assert_eq!(bind_edge(&sub, pid_exit, NON_ROOT_EUID, 0, 20, 31, 31, 0).unwrap_err().0, Errno::Einval);
    assert_eq!(bind_edge(&sub, pid_exit, NON_ROOT_EUID, 10, 0, 31, 31, 0).unwrap_err().0, Errno::Einval);
    assert_eq!(bind_edge(&sub, pid_exit, NON_ROOT_EUID, 10, 20, 64, 31, 0).unwrap_err().0, Errno::Einval);
    assert_eq!(bind_edge(&sub, pid_exit, NON_ROOT_EUID, 10, 20, 31, 64, 0).unwrap_err().0, Errno::Einval);
    assert_eq!(bind_edge(&sub, pid_exit, NON_ROOT_EUID, 10, 20, 31, 31, 0x80).unwrap_err().0, Errno::Einval);

    // Invalid `op`, unknown `ioctl` (`Enotty`), and short wire slices (`47B`, `39B`).
    let mut bad_op = MachSyncHandoffChainWire::zeroed();
    bad_op.op = 99;
    let mut bad_buf = bad_op.encode();
    assert_eq!(sub.ioctl(pid_exit, NON_ROOT_EUID, MSYNC_IOC_CHAIN_CONTROL, &mut bad_buf), Err(Errno::Einval));
    assert_eq!(sub.ioctl(pid_exit, NON_ROOT_EUID, 0xDEAD_BEEF, &mut bad_buf), Err(Errno::Enotty));
    let mut short_chain = [0u8; 47];
    assert_eq!(sub.ioctl(pid_exit, NON_ROOT_EUID, MSYNC_IOC_CHAIN_CONTROL, &mut short_chain), Err(Errno::Einval));
    let mut short_direct = [0u8; 39];
    assert_eq!(sub.ioctl(pid_exit, NON_ROOT_EUID, MSYNC_IOC_DIRECT_HANDOFF, &mut short_direct), Err(Errno::Einval));

    // `pid_exit` binds two edges (`4001 -> 4002`, `4003 -> 4004`); `pid_keep` binds `4002 -> 4005`.
    bind_edge(&sub, pid_exit, NON_ROOT_EUID, 4001, 4002, 35, 20, 0).unwrap();
    bind_edge(&sub, pid_exit, NON_ROOT_EUID, 4003, 4004, 35, 20, 0).unwrap();
    let keep = bind_edge(&sub, pid_keep, NON_ROOT_EUID, 4002, 4005, 38, 20, 0).unwrap();
    assert_eq!(keep.out_chain_depth, 2);

    sub.on_process_exit(0);
    assert_eq!(sub.active_edges_count(), 3);

    sub.on_process_exit(pid_exit);
    assert_eq!(sub.active_edges_count(), 1);
    assert!(sub.edge_snapshot(4001).is_none() && sub.edge_snapshot(4003).is_none());
    assert_eq!(sub.edge_snapshot(4002).unwrap().owner_pid, pid_keep);
}

#[test]
fn test_m186_10_global_singleton_sysctl_267_summary_dev_machsynclink_read_poll_and_user_va_ioctl() {
    GLOBAL_MACH_SYNC_IPC_LINK.reset_for_test();
    assert_eq!(
        GLOBAL_MACH_SYNC_IPC_LINK.format_sysctl_summary(),
        "active_edges=0 direct_handoffs=0 cycle_deadlocks_prevented=0 send_once_redeemed=0 perm_denials=0"
    );

    let vfs = RamFs::new(false);
    let proc_client = BsdProcess::spawn_new(18680, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let proc_server = BsdProcess::spawn_new(18681, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let c_va = map_user_rw(&proc_client, 0x5300_0000, 4096);
    let s_va = map_user_rw(&proc_server, 0x5300_0000, 4096);

    assert_eq!(
        GLOBAL_MACH_SYNC_IPC_LINK.ioctl_dev_machsynclink(MSYNC_IOC_CHAIN_CONTROL, 0, &proc_client),
        Err(Errno::Efault)
    );
    assert_eq!(
        GLOBAL_MACH_SYNC_IPC_LINK.ioctl_dev_machsynclink(0xCAFE_BABE, c_va, &proc_client),
        Err(Errno::Enotty)
    );

    // 1) Client binds `5001 -> 5002` (`client_qos=45`, `server_base_qos=20`), plus a persistent edge `5010 -> 5020`.
    let b1 = MachSyncHandoffChainWire::new_bind(5001, 5002, 45, 20, 0);
    write_user_slice(&proc_client, c_va, &b1.encode());
    assert_eq!(
        GLOBAL_MACH_SYNC_IPC_LINK.ioctl_dev_machsynclink(MSYNC_IOC_CHAIN_CONTROL, c_va, &proc_client),
        Ok(0)
    );
    let b1_out = MachSyncHandoffChainWire::decode(&read_user_vec(&proc_client, c_va, 48)).unwrap();
    assert_ne!(b1_out.send_once_token, 0);
    assert_eq!((b1_out.out_chain_depth, b1_out.out_effective_server_qos), (1, 45));

    let b_stay = MachSyncHandoffChainWire::new_bind(5010, 5020, 33, 20, 0);
    write_user_slice(&proc_client, c_va, &b_stay.encode());
    assert_eq!(
        GLOBAL_MACH_SYNC_IPC_LINK.ioctl_dev_machsynclink(MSYNC_IOC_CHAIN_CONTROL, c_va, &proc_client),
        Ok(0)
    );

    // 2) Server attempts reverse cycle `5002 -> 5001` via user VA -> `Edeadlk` with `out_deadlocks_prevented = 1` written back.
    let cyc = MachSyncHandoffChainWire::new_bind(5002, 5001, 30, 20, 0);
    write_user_slice(&proc_server, s_va, &cyc.encode());
    assert_eq!(
        GLOBAL_MACH_SYNC_IPC_LINK.ioctl_dev_machsynclink(MSYNC_IOC_CHAIN_CONTROL, s_va, &proc_server),
        Err(Errno::Edeadlk)
    );
    let cyc_out = MachSyncHandoffChainWire::decode(&read_user_vec(&proc_server, s_va, 48)).unwrap();
    assert_eq!(cyc_out.out_deadlocks_prevented, 1);

    // 3) Client performs `thread_handoff_try` direct handoff (`6_400` us, `server_waiting = 1`).
    let dh = MachSyncDirectHandoffWire::new_handoff(5001, 5002, 6_400, 1, b1_out.send_once_token);
    write_user_slice(&proc_client, c_va, &dh.encode());
    assert_eq!(
        GLOBAL_MACH_SYNC_IPC_LINK.ioctl_dev_machsynclink(MSYNC_IOC_DIRECT_HANDOFF, c_va, &proc_client),
        Ok(0)
    );
    let dh_out = MachSyncDirectHandoffWire::decode(&read_user_vec(&proc_client, c_va, 40)).unwrap();
    assert_eq!(
        (dh_out.out_direct_handoff_ok, dh_out.out_effective_qos, dh_out.out_granted_quantum_us, dh_out.out_direct_handoffs_total),
        (1, 45, 6_400, 1)
    );

    // 4) Server redeems `SEND_ONCE` once (`Ok(0)`), then replays it (`Err(Errno::Eperm)` with `out_reply_replays_blocked = 1`).
    let rep = MachSyncHandoffChainWire::new_complete_reply_once(b1_out.send_once_token);
    write_user_slice(&proc_server, s_va, &rep.encode());
    assert_eq!(
        GLOBAL_MACH_SYNC_IPC_LINK.ioctl_dev_machsynclink(MSYNC_IOC_CHAIN_CONTROL, s_va, &proc_server),
        Ok(0)
    );
    write_user_slice(&proc_server, s_va, &rep.encode());
    assert_eq!(
        GLOBAL_MACH_SYNC_IPC_LINK.ioctl_dev_machsynclink(MSYNC_IOC_CHAIN_CONTROL, s_va, &proc_server),
        Err(Errno::Eperm)
    );
    let rep_out = MachSyncHandoffChainWire::decode(&read_user_vec(&proc_server, s_va, 48)).unwrap();
    assert_eq!(rep_out.out_reply_replays_blocked, 1);

    let expected =
        "active_edges=1 direct_handoffs=1 cycle_deadlocks_prevented=1 send_once_redeemed=1 perm_denials=1";
    assert_eq!(GLOBAL_MACH_SYNC_IPC_LINK.format_sysctl_summary(), expected);
    assert_eq!(GLOBAL_MACH_SYNC_IPC_LINK.format_summary(), expected);
    assert_eq!(GLOBAL_MACH_SYNC_IPC_LINK.telemetry_summary(), expected);

    let status = GLOBAL_MACH_SYNC_IPC_LINK.format_status();
    assert!(status.contains(DEV_MACHSYNCLINK_PATH) && status.contains(expected));
    assert_eq!(GLOBAL_MACH_SYNC_IPC_LINK.poll_readiness(), (status.len(), true));
    let mut rbuf = [0u8; 256];
    let rn = GLOBAL_MACH_SYNC_IPC_LINK.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..rn], status.as_bytes());
    assert_eq!(GLOBAL_MACH_SYNC_IPC_LINK.read_at(status.len(), &mut rbuf), Ok(0));

    GLOBAL_MACH_SYNC_IPC_LINK.reset_for_test();
}
