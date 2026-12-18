//! Stage M186 (`v36.1.0`, Phase XXXVIII) — External Host Integration Tests (Part 2: `SEND_ONCE`
//! Redemption & 64-Entry Tombstone Replay Trap, Unlink Ownership & 32-Edge `Enomem` Capacity,
//! Validation Matrix & `on_process_exit` Teardown, and `/dev/machsynclink` + `sysctl [1, 267]`).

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
