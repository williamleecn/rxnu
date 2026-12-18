#![forbid(unsafe_code)]

//! Stage M202 (`v39.2.0`, Phase XLI) — External Host Integration Tests (Part 2: `08..11`) for
//! Owner/Root Privilege Gates, 32-Listener Capacity & 64-Slot Replay Ring Wrap, `/dev/tcptfo`
//! User VM `ioctl`, `sysctl [1, 283]` (`kern.net_tcp_tfo_cookie_summary`), and Concurrency.

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_tcp_tfo_cookie::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

const CLIENT_HASH_A: u64 = 0xC0A8_0110_2001_0DB8;
const KEY_XOR_1: u64 = 0x1122_3344_5566_7788;
const KEY_XOR_2: u64 = 0xA1B2_C3D4_E5F6_0718;
const KEY_XOR_3: u64 = 0xCAFE_F00D_DEAD_3920;

#[test]
fn test_m202_08_owner_pid_privilege_gates_root_override_and_unpriv_denials() {
    let sub = NetTcpTfoCookieSubsystem::new();

    // Rotating a non-existent listener -> Enoent; listener_id == 0 -> Einval.
    assert_eq!(
        sub.rotate_epoch_key(5001, NON_ROOT_EUID, 0, 443, CLIENT_HASH_A, KEY_XOR_1),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.rotate_epoch_key(5001, NON_ROOT_EUID, 99, 443, CLIENT_HASH_A, KEY_XOR_1),
        Err(Errno::Enoent)
    );

    // PID 5001 binds listener 50.
    sub.issue_cookie(5001, NON_ROOT_EUID, 50, 443, CLIENT_HASH_A, KEY_XOR_1)
        .unwrap();

    // Foreign non-root PID 5002 denied on ROTATE_EPOCH_KEY and ISSUE_COOKIE -> Eperm + unpriv_denials = 2.
    assert_eq!(
        sub.rotate_epoch_key(5002, NON_ROOT_EUID, 50, 443, CLIENT_HASH_A, KEY_XOR_2),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.issue_cookie(5002, NON_ROOT_EUID, 50, 443, CLIENT_HASH_A, 0),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.unpriv_denials_count(), 2);

    // Non-root SET_GLOBAL_STRICT denied -> Eperm + unpriv_denials = 3.
    let mut strict_on = TcpTfoCookieIssueWire::new_set_global_strict(true).encode();
    assert_eq!(
        sub.ioctl(5001, NON_ROOT_EUID, TCPTFO_IOC_ISSUE_ROTATE, &mut strict_on),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.unpriv_denials_count(), 3);
    assert!(!sub.is_global_strict());

    // Root (caller_euid == 0) succeeds on both SET_GLOBAL_STRICT and cross-PID ROTATE_EPOCH_KEY.
    assert_eq!(
        sub.ioctl(1, ROOT_EUID, TCPTFO_IOC_ISSUE_ROTATE, &mut strict_on),
        Ok(TCPTFO_ISSUE_WIRE_LEN)
    );
    assert!(sub.is_global_strict());
    assert!(sub
        .rotate_epoch_key(1, ROOT_EUID, 50, 443, CLIENT_HASH_A, KEY_XOR_2)
        .is_ok());
    assert_eq!(sub.key_rotations_count(), 1);
}

#[test]
fn test_m202_09_listener_capacity_32_enomem_sliding_ring_wrap_and_on_process_exit() {
    let sub = NetTcpTfoCookieSubsystem::new();

    for lid in 1..=20u32 {
        sub.issue_cookie(6001, NON_ROOT_EUID, lid, 443, CLIENT_HASH_A, KEY_XOR_1)
            .unwrap();
    }
    for lid in 21..=32u32 {
        sub.issue_cookie(6002, NON_ROOT_EUID, lid, 443, CLIENT_HASH_A, KEY_XOR_2)
            .unwrap();
    }
    assert_eq!(
        (
            sub.active_listeners_count(),
            sub.snapshot_listeners().len()
        ),
        (32, 32)
    );
    assert_eq!(
        sub.issue_cookie(6003, NON_ROOT_EUID, 33, 443, CLIENT_HASH_A, KEY_XOR_3),
        Err(Errno::Enomem)
    );

    // Exercise 70 distinct 0-RTT accepts on listener 1 (exceeding 64-slot circular replay ring cleanly).
    let (_, c1) = sub
        .issue_cookie(6001, NON_ROOT_EUID, 1, 443, CLIENT_HASH_A, 0)
        .unwrap();
    for seq in 1..=70u32 {
        assert_eq!(
            sub.verify_zero_rtt(1, 10_000 + seq, 20_000 + seq, 443, 128, CLIENT_HASH_A, c1),
            Ok(TFO_VERDICT_0RTT_CURRENT_KEY)
        );
    }
    // Recent entry (seq = 70) is still in the 64-entry sliding window -> replay rejected!
    assert_eq!(
        sub.verify_zero_rtt(1, 10_070, 20_070, 443, 128, CLIENT_HASH_A, c1),
        Err(Errno::Eperm)
    );

    // Short ioctl buffers, unknown ioctl cmd, and unknown op validation.
    let mut short = [0u8; 16];
    assert_eq!(
        sub.ioctl(6001, NON_ROOT_EUID, TCPTFO_IOC_ISSUE_ROTATE, &mut short),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(6001, NON_ROOT_EUID, TCPTFO_IOC_VERIFY_0RTT, &mut short),
        Err(Errno::Einval)
    );
    let mut buf48 = [0u8; 48];
    assert_eq!(
        sub.ioctl(6001, NON_ROOT_EUID, 0xDEAD_BEEF, &mut buf48),
        Err(Errno::Enotty)
    );
    buf48[0..4].copy_from_slice(&99u32.to_le_bytes());
    assert_eq!(
        sub.ioctl(6001, NON_ROOT_EUID, TCPTFO_IOC_ISSUE_ROTATE, &mut buf48),
        Err(Errno::Einval)
    );

    // Reap PID 6001 -> frees 20 listeners while preserving PID 6002's 12 listeners.
    sub.on_process_exit(0);
    assert_eq!(sub.active_listeners_count(), 32);
    sub.on_process_exit(6001);
    assert_eq!(sub.active_listeners_count(), 12);
    assert_eq!(sub.get_listener(1), Err(Errno::Enoent));
    assert_eq!(sub.get_listener(21).unwrap().owner_pid, 6002);

    assert!(sub
        .issue_cookie(6003, NON_ROOT_EUID, 33, 443, CLIENT_HASH_A, KEY_XOR_3)
        .is_ok());
    assert_eq!(sub.active_listeners_count(), 13);
}

#[test]
fn test_m202_10_ioctl_dev_tcptfo_user_vm_read_at_poll_and_sysctl_283_summary() {
    let sub = NetTcpTfoCookieSubsystem::default();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(20210, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4D00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(
        sub.ioctl_dev_tcptfo(TCPTFO_IOC_ISSUE_ROTATE, 0, &user_proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.ioctl_dev_tcptfo(0xDEAD_BEEF, user_va, &user_proc),
        Err(Errno::Enotty)
    );

    // 1) ISSUE_COOKIE via user VM on listener 202.
    let iss = TcpTfoCookieIssueWire::new_issue_cookie(202, 443, CLIENT_HASH_A, KEY_XOR_1);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va, &iss.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_tcptfo(TCPTFO_IOC_ISSUE_ROTATE, user_va, &user_proc),
        Ok(0)
    );
    let iss_out = TcpTfoCookieIssueWire::decode(
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(user_va, TCPTFO_ISSUE_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();

    // 2) ROTATE_EPOCH_KEY via user VM on listener 202.
    let rot = TcpTfoCookieIssueWire::new_rotate_epoch_key(202, 443, CLIENT_HASH_A, KEY_XOR_2);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x80, &rot.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_tcptfo(TCPTFO_IOC_ISSUE_ROTATE, user_va + 0x80, &user_proc),
        Ok(0)
    );
    let rot_out = TcpTfoCookieIssueWire::decode(
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(user_va + 0x80, TCPTFO_ISSUE_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();

    // 3) Unprivileged SET_GLOBAL_STRICT via user VM -> Eperm (unpriv_denials = 1).
    let unpriv = TcpTfoCookieIssueWire::new_set_global_strict(true);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x100, &unpriv.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_tcptfo(TCPTFO_IOC_ISSUE_ROTATE, user_va + 0x100, &user_proc),
        Err(Errno::Eperm)
    );

    // 4) VERIFY_0RTT via user VM: 1 prev-key refresh accept, 1 current-key accept, 1 replay drop, 1 forged cookie drop.
    let v_prev = TcpTfoZeroRttVerifyWire::new_verify(
        202,
        1_000,
        5_000,
        443,
        800,
        CLIENT_HASH_A,
        iss_out.out_cookie64,
    );
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x180, &v_prev.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_tcptfo(TCPTFO_IOC_VERIFY_0RTT, user_va + 0x180, &user_proc),
        Ok(0)
    );
    let v_prev_out = TcpTfoZeroRttVerifyWire::decode(
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(user_va + 0x180, TCPTFO_VERIFY_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(v_prev_out.out_verdict, TFO_VERDICT_0RTT_PREV_KEY_REFRESH);

    let v_cur = TcpTfoZeroRttVerifyWire::new_verify(
        202,
        2_000,
        5_100,
        443,
        800,
        CLIENT_HASH_A,
        rot_out.out_cookie64,
    );
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x200, &v_cur.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_tcptfo(TCPTFO_IOC_VERIFY_0RTT, user_va + 0x200, &user_proc),
        Ok(0)
    );
    let v_cur_out = TcpTfoZeroRttVerifyWire::decode(
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(user_va + 0x200, TCPTFO_VERIFY_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(v_cur_out.out_verdict, TFO_VERDICT_0RTT_CURRENT_KEY);

    // Replay of v_cur -> Eperm + out_replay_drops = 1 written back to user VM.
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x200, &v_cur.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_tcptfo(TCPTFO_IOC_VERIFY_0RTT, user_va + 0x200, &user_proc),
        Err(Errno::Eperm)
    );
    let v_rep_out = TcpTfoZeroRttVerifyWire::decode(
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(user_va + 0x200, TCPTFO_VERIFY_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!((v_rep_out.out_verdict, v_rep_out.out_replay_drops), (0, 1));

    // Forged cookie -> Eperm + invalid_cookie_fallbacks = 1.
    let v_forged = TcpTfoZeroRttVerifyWire::new_verify(
        202,
        3_000,
        5_200,
        443,
        800,
        CLIENT_HASH_A,
        rot_out.out_cookie64 ^ 0xFF,
    );
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x280, &v_forged.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_tcptfo(TCPTFO_IOC_VERIFY_0RTT, user_va + 0x280, &user_proc),
        Err(Errno::Eperm)
    );

    let expected_summary = "active_listeners=1 zero_rtt_accepted=2 key_rotations=1 zero_rtt_replay_drops=1 invalid_cookie_fallbacks=1 unpriv_denials=1";
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);

    let expected_status = format!("net_tcp_tfo_cookie {expected_summary} amp_budget_drops=0\n");
    assert_eq!(sub.format_status(), expected_status);
    assert_eq!(sub.poll_readiness(), (expected_status.len(), true));

    let mut empty_buf = [];
    assert_eq!(sub.read_at(0, &mut empty_buf), Ok(0));
    let mut rbuf = [0u8; 256];
    let n1 = sub.read_at(0, &mut rbuf[..24]).unwrap();
    let n2 = sub.read_at(24, &mut rbuf[24..]).unwrap();
    assert_eq!(&rbuf[..n1 + n2], expected_status.as_bytes());
    assert_eq!(sub.read_at(expected_status.len(), &mut rbuf), Ok(0));

    sub.reset_for_test();
    assert_eq!(
        sub.format_summary(),
        "active_listeners=0 zero_rtt_accepted=0 key_rotations=0 zero_rtt_replay_drops=0 invalid_cookie_fallbacks=0 unpriv_denials=0"
    );
}

#[test]
fn test_m202_11_multithreaded_concurrent_tfo_issuance_rotation_and_0rtt_verification() {
    let sub = Arc::new(NetTcpTfoCookieSubsystem::new());
    let mut handles = Vec::new();

    for tid in 0..8u32 {
        let sub_c = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            let (pid, lid) = (9800 + tid, 400 + tid);
            let client = CLIENT_HASH_A ^ (tid as u64);
            let (_, c1) = sub_c
                .issue_cookie(pid, NON_ROOT_EUID, lid, 443, client, KEY_XOR_1 ^ (tid as u64))
                .unwrap();
            let (_, c2, _) = sub_c
                .rotate_epoch_key(pid, NON_ROOT_EUID, lid, 443, client, KEY_XOR_2 ^ (tid as u64))
                .unwrap();

            assert_eq!(
                sub_c.verify_zero_rtt(lid, 1_000, 5_000, 443, 512, client, c1),
                Ok(TFO_VERDICT_0RTT_PREV_KEY_REFRESH)
            );
            assert_eq!(
                sub_c.verify_zero_rtt(lid, 2_000, 5_100, 443, 512, client, c2),
                Ok(TFO_VERDICT_0RTT_CURRENT_KEY)
            );
            assert_eq!(
                sub_c.verify_zero_rtt(lid, 2_000, 5_100, 443, 512, client, c2),
                Err(Errno::Eperm)
            );
            assert_eq!(
                sub_c.verify_zero_rtt(lid, 3_000, 5_200, 443, 512, client, c2 ^ 1),
                Err(Errno::Eperm)
            );
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(
        sub.format_summary(),
        "active_listeners=8 zero_rtt_accepted=16 key_rotations=8 zero_rtt_replay_drops=8 invalid_cookie_fallbacks=8 unpriv_denials=0"
    );
}
