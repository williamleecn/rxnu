//! Stage M202 (`v39.2.0`, Phase XLI) — External Host Integration Tests for Darwin 24.2 /
//! IETF RFC 7413 `TCP Fast Open` (`SipHash-2-4` Dual-Epoch Rolling `SYN` Cookie Issuer,
//! `0-RTT` Idempotent Replay Filter & Amplification Guard `/dev/tcptfo`, `sysctl [1, 283]`
//! `kern.net_tcp_tfo_cookie_summary`).

#![forbid(unsafe_code)]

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
const CLIENT_HASH_B: u64 = 0x0A00_0042_FE80_9911;
const KEY_XOR_1: u64 = 0x1122_3344_5566_7788;
const KEY_XOR_2: u64 = 0xA1B2_C3D4_E5F6_0718;
const KEY_XOR_3: u64 = 0xCAFE_F00D_DEAD_3920;

#[test]
fn test_m202_01_tfo_constants_oid_283_kind_34_verdicts_and_ioctl_codes() {
    assert_eq!(DEV_TCPTFO_PATH, "/dev/tcptfo");
    assert_eq!(
        (KERN_NET_TCP_TFO_COOKIE_SUMMARY_OID, CTL_KERN_NET_TCP_TFO_COOKIE_SUMMARY),
        (283, 283)
    );
    assert_eq!(KERN_NET_TCP_TFO_COOKIE_SUMMARY_NAME, "kern.net_tcp_tfo_cookie_summary");
    assert_eq!(SYSCTL_KERN_NET_TCP_TFO_COOKIE_SUMMARY_NAME, "kern.net_tcp_tfo_cookie_summary");
    assert_eq!((TCPOPT_FASTOPEN_KIND, TFO_COOKIE_LEN, TFO_MAX_ZERO_RTT_PAYLOAD), (34, 8, 1_460));
    assert_eq!(
        (TCPTFO_OP_ISSUE_COOKIE, TCPTFO_OP_ROTATE_EPOCH_KEY, TCPTFO_OP_SET_GLOBAL_STRICT),
        (1, 2, 3)
    );
    assert_eq!(
        (TFO_VERDICT_0RTT_CURRENT_KEY, TFO_VERDICT_0RTT_PREV_KEY_REFRESH),
        (1, 2)
    );
    assert_eq!((TCPTFO_ISSUE_WIRE_LEN, TCPTFO_VERIFY_WIRE_LEN), (48, 40));
    assert_eq!(
        (TCPTFO_IOC_ISSUE_ROTATE, TCPTFO_IOC_VERIFY_0RTT),
        (0xC030_5401, 0xC028_5402)
    );
    assert!(GLOBAL_NET_TCP_TFO_COOKIE.format_summary().contains("active_listeners="));
}

#[test]
fn test_m202_02_siphash24_reference_vectors_and_tfo_cookie_domain_sensitivity() {
    let (k0, k1) = (0x0706_0504_0302_0100_u64, 0x0f0e_0d0c_0b0a_0908_u64);
    assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
    let msg_15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &msg_15), 0xa129_ca61_49be_45e5);

    let (ik0, ik1) = derive_initial_tfo_key(202, KEY_XOR_1);
    let base = compute_tfo_cookie64(ik0, ik1, CLIENT_HASH_A, 443, 1);
    assert_ne!(base, 0);
    assert_eq!(base, compute_tfo_cookie64(ik0, ik1, CLIENT_HASH_A, 443, 1));

    for variant in [
        compute_tfo_cookie64(ik0 ^ 1, ik1, CLIENT_HASH_A, 443, 1),
        compute_tfo_cookie64(ik0, ik1 ^ 1, CLIENT_HASH_A, 443, 1),
        compute_tfo_cookie64(ik0, ik1, CLIENT_HASH_B, 443, 1),
        compute_tfo_cookie64(ik0, ik1, CLIENT_HASH_A, 8443, 1),
        compute_tfo_cookie64(ik0, ik1, CLIENT_HASH_A, 443, 2),
    ] {
        assert_ne!(variant, 0);
        assert_ne!(variant, base);
    }

    let (rk0, rk1) = derive_rotated_tfo_key(ik0, ik1, 2, KEY_XOR_2);
    assert_ne!((rk0, rk1), (ik0, ik1));
    assert!(constant_time_u64_eq(base, base) && !constant_time_u64_eq(base, base ^ 1));
    assert!(constant_time_u32_eq(443, 443) && !constant_time_u32_eq(443, 444));
}

#[test]
fn test_m202_03_issue_rotate_48b_and_zero_rtt_verify_40b_wire_codecs() {
    assert_eq!(
        (TcpTfoCookieIssueWire::SIZE, core::mem::size_of::<TcpTfoCookieIssueWire>()),
        (48, 48)
    );
    assert_eq!(
        (TcpTfoZeroRttVerifyWire::SIZE, core::mem::size_of::<TcpTfoZeroRttVerifyWire>()),
        (40, 40)
    );

    let mut iss = TcpTfoCookieIssueWire::new_issue_cookie(77, 443, CLIENT_HASH_A, KEY_XOR_1);
    iss.flags = 0x00A5;
    iss.reserved0 = 0x1234_5678;
    iss.out_cookie64 = 0xDEAD_BEEF_3920_0202;
    iss.out_active_epoch = 3;
    iss.out_key_rotations = 2;

    let raw48 = iss.encode();
    assert_eq!(&raw48[0..4], &TCPTFO_OP_ISSUE_COOKIE.to_le_bytes());
    assert_eq!(&raw48[4..8], &77u32.to_le_bytes());
    assert_eq!(&raw48[8..10], &443u16.to_le_bytes());
    assert_eq!(&raw48[10..12], &0x00A5u16.to_le_bytes());
    assert_eq!(&raw48[12..16], &0x1234_5678u32.to_le_bytes());
    assert_eq!(&raw48[16..24], &CLIENT_HASH_A.to_le_bytes());
    assert_eq!(&raw48[24..32], &KEY_XOR_1.to_le_bytes());
    assert_eq!(&raw48[32..40], &0xDEAD_BEEF_3920_0202u64.to_le_bytes());
    assert_eq!(&raw48[40..44], &3u32.to_le_bytes());
    assert_eq!(&raw48[44..48], &2u32.to_le_bytes());
    assert_eq!(TcpTfoCookieIssueWire::decode(&raw48), Some(iss));
    assert_eq!(TcpTfoCookieIssueWire::decode(&raw48[..47]), None);

    let mut ver =
        TcpTfoZeroRttVerifyWire::new_verify(77, 10_000, 50_000, 443, 1_200, CLIENT_HASH_A, 0xCAFE_BABE_1111_2222);
    ver.out_verdict = TFO_VERDICT_0RTT_PREV_KEY_REFRESH;
    ver.out_replay_drops = 4;

    let raw40 = ver.encode();
    assert_eq!(&raw40[0..4], &77u32.to_le_bytes());
    assert_eq!(&raw40[4..8], &10_000u32.to_le_bytes());
    assert_eq!(&raw40[8..12], &50_000u32.to_le_bytes());
    assert_eq!(&raw40[12..14], &443u16.to_le_bytes());
    assert_eq!(&raw40[14..16], &1_200u16.to_le_bytes());
    assert_eq!(&raw40[16..24], &CLIENT_HASH_A.to_le_bytes());
    assert_eq!(&raw40[24..32], &0xCAFE_BABE_1111_2222u64.to_le_bytes());
    assert_eq!(&raw40[32..36], &TFO_VERDICT_0RTT_PREV_KEY_REFRESH.to_le_bytes());
    assert_eq!(&raw40[36..40], &4u32.to_le_bytes());
    assert_eq!(TcpTfoZeroRttVerifyWire::decode(&raw40), Some(ver));
    assert_eq!(TcpTfoZeroRttVerifyWire::decode(&raw40[..39]), None);
}

#[test]
fn test_m202_04_issue_cookie_deterministic_binding_and_current_key_0rtt_acceptance() {
    let sub = NetTcpTfoCookieSubsystem::new();

    // listener_id == 0 is rejected with Einval.
    let mut bad = TcpTfoCookieIssueWire::new_issue_cookie(0, 443, CLIENT_HASH_A, KEY_XOR_1).encode();
    assert_eq!(sub.ioctl(1001, NON_ROOT_EUID, TCPTFO_IOC_ISSUE_ROTATE, &mut bad), Err(Errno::Einval));

    // Issue cookie for (listener 10, port 443, CLIENT_HASH_A) -> deterministic non-zero cookie at epoch 1.
    let mut req_a1 = TcpTfoCookieIssueWire::new_issue_cookie(10, 443, CLIENT_HASH_A, KEY_XOR_1).encode();
    assert_eq!(
        sub.ioctl(1001, NON_ROOT_EUID, TCPTFO_IOC_ISSUE_ROTATE, &mut req_a1),
        Ok(TCPTFO_ISSUE_WIRE_LEN)
    );
    let out_a1 = TcpTfoCookieIssueWire::decode(&req_a1).unwrap();
    assert_ne!(out_a1.out_cookie64, 0);
    assert_eq!((out_a1.out_active_epoch, out_a1.out_key_rotations), (1, 0));

    // Re-issuing for the same client/port returns identical cookie; different client gets distinct cookie.
    let (_, cookie_a_again) = sub
        .issue_cookie(1001, NON_ROOT_EUID, 10, 443, CLIENT_HASH_A, 0)
        .unwrap();
    let (_, cookie_b) = sub
        .issue_cookie(1001, NON_ROOT_EUID, 10, 443, CLIENT_HASH_B, 0)
        .unwrap();
    assert_eq!(cookie_a_again, out_a1.out_cookie64);
    assert_ne!(cookie_b, out_a1.out_cookie64);

    // Valid 0-RTT SYN+Data (512B <= 1460B) accepts with TFO_VERDICT_0RTT_CURRENT_KEY (1).
    let mut ver = TcpTfoZeroRttVerifyWire::new_verify(
        10,
        90_001,
        12_345,
        443,
        512,
        CLIENT_HASH_A,
        out_a1.out_cookie64,
    )
    .encode();
    assert_eq!(
        sub.ioctl(1001, NON_ROOT_EUID, TCPTFO_IOC_VERIFY_0RTT, &mut ver),
        Ok(TCPTFO_VERIFY_WIRE_LEN)
    );
    let ver_out = TcpTfoZeroRttVerifyWire::decode(&ver).unwrap();
    assert_eq!(
        (ver_out.out_verdict, ver_out.out_replay_drops),
        (TFO_VERDICT_0RTT_CURRENT_KEY, 0)
    );
    assert_eq!(sub.zero_rtt_accepted_count(), 1);
}

#[test]
fn test_m202_05_dual_epoch_rolling_key_rotation_grace_verdict_and_2nd_rotation_expiry() {
    let sub = NetTcpTfoCookieSubsystem::new();

    // Epoch 1: issue cookie_e1.
    let (_, cookie_e1) = sub
        .issue_cookie(2001, NON_ROOT_EUID, 20, 443, CLIENT_HASH_A, KEY_XOR_1)
        .unwrap();

    // Rotate to Epoch 2: prev_key = epoch 1, active_key = epoch 2, issues cookie_e2.
    let mut rot2 =
        TcpTfoCookieIssueWire::new_rotate_epoch_key(20, 443, CLIENT_HASH_A, KEY_XOR_2).encode();
    assert_eq!(
        sub.ioctl(2001, NON_ROOT_EUID, TCPTFO_IOC_ISSUE_ROTATE, &mut rot2),
        Ok(TCPTFO_ISSUE_WIRE_LEN)
    );
    let rot2_out = TcpTfoCookieIssueWire::decode(&rot2).unwrap();
    let cookie_e2 = rot2_out.out_cookie64;
    assert_ne!(cookie_e2, cookie_e1);
    assert_eq!((rot2_out.out_active_epoch, rot2_out.out_key_rotations), (2, 1));

    // Grace-epoch verification: cookie_e1 matches prev_key -> TFO_VERDICT_0RTT_PREV_KEY_REFRESH (2)!
    let mut v_prev =
        TcpTfoZeroRttVerifyWire::new_verify(20, 1_001, 5_001, 443, 600, CLIENT_HASH_A, cookie_e1)
            .encode();
    assert_eq!(
        sub.ioctl(2001, NON_ROOT_EUID, TCPTFO_IOC_VERIFY_0RTT, &mut v_prev),
        Ok(TCPTFO_VERIFY_WIRE_LEN)
    );
    assert_eq!(
        TcpTfoZeroRttVerifyWire::decode(&v_prev).unwrap().out_verdict,
        TFO_VERDICT_0RTT_PREV_KEY_REFRESH
    );

    // Current-epoch verification: cookie_e2 matches active_key -> TFO_VERDICT_0RTT_CURRENT_KEY (1)!
    let mut v_cur =
        TcpTfoZeroRttVerifyWire::new_verify(20, 1_002, 5_002, 443, 600, CLIENT_HASH_A, cookie_e2)
            .encode();
    assert_eq!(
        sub.ioctl(2001, NON_ROOT_EUID, TCPTFO_IOC_VERIFY_0RTT, &mut v_cur),
        Ok(TCPTFO_VERIFY_WIRE_LEN)
    );
    assert_eq!(
        TcpTfoZeroRttVerifyWire::decode(&v_cur).unwrap().out_verdict,
        TFO_VERDICT_0RTT_CURRENT_KEY
    );

    // Rotate again to Epoch 3: epoch 2 becomes prev_key, epoch 1 expires!
    let (_, cookie_e3, total_rot) = sub
        .rotate_epoch_key(2001, NON_ROOT_EUID, 20, 443, CLIENT_HASH_A, KEY_XOR_3)
        .unwrap();
    assert_eq!(total_rot, 2);

    // Expired epoch-1 cookie is rejected with Err(Errno::Eperm) and increments invalid_cookie_fallbacks!
    assert_eq!(
        sub.verify_zero_rtt(20, 1_003, 5_003, 443, 600, CLIENT_HASH_A, cookie_e1),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.invalid_cookie_fallbacks_count(), 1);

    // Epoch-2 cookie now succeeds as PREV_KEY_REFRESH (2), and epoch-3 succeeds as CURRENT_KEY (1).
    assert_eq!(
        sub.verify_zero_rtt(20, 1_004, 5_004, 443, 600, CLIENT_HASH_A, cookie_e2),
        Ok(TFO_VERDICT_0RTT_PREV_KEY_REFRESH)
    );
    assert_eq!(
        sub.verify_zero_rtt(20, 1_005, 5_005, 443, 600, CLIENT_HASH_A, cookie_e3),
        Ok(TFO_VERDICT_0RTT_CURRENT_KEY)
    );
    assert_eq!(sub.zero_rtt_accepted_count(), 4);
}

#[test]
fn test_m202_06_zero_rtt_idempotent_sliding_replay_filter_and_cross_rotation_replay_trap() {
    let sub = NetTcpTfoCookieSubsystem::new();
    let (_, cookie1) = sub
        .issue_cookie(3001, NON_ROOT_EUID, 30, 443, CLIENT_HASH_A, KEY_XOR_1)
        .unwrap();

    // First 0-RTT SYN with (cookie1, syn_isn = 7777, ts_val = 8888) succeeds.
    assert_eq!(
        sub.verify_zero_rtt(30, 7_777, 8_888, 443, 256, CLIENT_HASH_A, cookie1),
        Ok(TFO_VERDICT_0RTT_CURRENT_KEY)
    );

    // Exact duplicate (cookie1, 7777, 8888) replay -> rejected with Err(Errno::Eperm), replay_drops = 1!
    let mut dup =
        TcpTfoZeroRttVerifyWire::new_verify(30, 7_777, 8_888, 443, 256, CLIENT_HASH_A, cookie1)
            .encode();
    assert_eq!(
        sub.ioctl(3001, NON_ROOT_EUID, TCPTFO_IOC_VERIFY_0RTT, &mut dup),
        Err(Errno::Eperm)
    );
    let dup_out = TcpTfoZeroRttVerifyWire::decode(&dup).unwrap();
    assert_eq!((dup_out.out_verdict, dup_out.out_replay_drops), (0, 1));

    // Legitimate subsequent connection from the same client with fresh syn_isn (7778) succeeds!
    assert_eq!(
        sub.verify_zero_rtt(30, 7_778, 8_889, 443, 256, CLIENT_HASH_A, cookie1),
        Ok(TFO_VERDICT_0RTT_CURRENT_KEY)
    );

    // Even after rotating to epoch 2 (so cookie1 is now in prev_key grace epoch), replaying
    // already-consumed (cookie1, 7777, 8888) is STILL caught by the anti-replay ring!
    sub.rotate_epoch_key(3001, NON_ROOT_EUID, 30, 443, CLIENT_HASH_A, KEY_XOR_2)
        .unwrap();
    assert_eq!(
        sub.verify_zero_rtt(30, 7_777, 8_888, 443, 256, CLIENT_HASH_A, cookie1),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.zero_rtt_replay_drops_count(), 2);
    assert_eq!(sub.invalid_cookie_fallbacks_count(), 0);
}

#[test]
fn test_m202_07_forged_cookie_client_ip_port_spoof_and_amplification_budget_guard() {
    let sub = NetTcpTfoCookieSubsystem::new();
    let (_, cookie) = sub
        .issue_cookie(4001, NON_ROOT_EUID, 40, 443, CLIENT_HASH_A, KEY_XOR_1)
        .unwrap();

    // Exact boundary payload_len == 1460 is allowed.
    assert_eq!(
        sub.verify_zero_rtt(40, 100, 200, 443, TFO_MAX_ZERO_RTT_PAYLOAD, CLIENT_HASH_A, cookie),
        Ok(TFO_VERDICT_0RTT_CURRENT_KEY)
    );

    // Exceeding max 0-RTT payload budget (1461 > 1460) -> Err(Errno::Einval) + amp_budget_drops = 1.
    let mut over_amp =
        TcpTfoZeroRttVerifyWire::new_verify(40, 101, 201, 443, 1_461, CLIENT_HASH_A, cookie)
            .encode();
    assert_eq!(
        sub.ioctl(4001, NON_ROOT_EUID, TCPTFO_IOC_VERIFY_0RTT, &mut over_amp),
        Err(Errno::Einval)
    );
    assert_eq!(sub.amp_budget_drops_count(), 1);

    // Forged cookie (bit flip), zero cookie, spoofed client_net_hash, or spoofed server_port
    // -> Err(Errno::Eperm) + invalid_cookie_fallbacks (and does NOT pollute anti-replay ring!).
    assert_eq!(
        sub.verify_zero_rtt(40, 500, 600, 443, 300, CLIENT_HASH_A, cookie ^ 0xFF),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.verify_zero_rtt(40, 500, 600, 443, 300, CLIENT_HASH_A, 0),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.verify_zero_rtt(40, 500, 600, 443, 300, CLIENT_HASH_B, cookie),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.verify_zero_rtt(40, 500, 600, 8443, 300, CLIENT_HASH_A, cookie),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.invalid_cookie_fallbacks_count(), 4);

    // Real (cookie, 500, 600) still succeeds because forged attempts never entered replay ring.
    assert_eq!(
        sub.verify_zero_rtt(40, 500, 600, 443, 300, CLIENT_HASH_A, cookie),
        Ok(TFO_VERDICT_0RTT_CURRENT_KEY)
    );
}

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
    assert_eq!((sub.active_listeners_count(), sub.snapshot_listeners().len()), (32, 32));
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
    assert_eq!(sub.ioctl(6001, NON_ROOT_EUID, TCPTFO_IOC_ISSUE_ROTATE, &mut short), Err(Errno::Einval));
    assert_eq!(sub.ioctl(6001, NON_ROOT_EUID, TCPTFO_IOC_VERIFY_0RTT, &mut short), Err(Errno::Einval));
    let mut buf48 = [0u8; 48];
    assert_eq!(sub.ioctl(6001, NON_ROOT_EUID, 0xDEAD_BEEF, &mut buf48), Err(Errno::Enotty));
    buf48[0..4].copy_from_slice(&99u32.to_le_bytes());
    assert_eq!(sub.ioctl(6001, NON_ROOT_EUID, TCPTFO_IOC_ISSUE_ROTATE, &mut buf48), Err(Errno::Einval));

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

    assert_eq!(sub.ioctl_dev_tcptfo(TCPTFO_IOC_ISSUE_ROTATE, 0, &user_proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_tcptfo(0xDEAD_BEEF, user_va, &user_proc), Err(Errno::Enotty));

    // 1) ISSUE_COOKIE via user VM on listener 202.
    let iss = TcpTfoCookieIssueWire::new_issue_cookie(202, 443, CLIENT_HASH_A, KEY_XOR_1);
    user_proc.task.vm.lock().write_user_bytes(user_va, &iss.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcptfo(TCPTFO_IOC_ISSUE_ROTATE, user_va, &user_proc), Ok(0));
    let iss_out = TcpTfoCookieIssueWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va, TCPTFO_ISSUE_WIRE_LEN).unwrap(),
    )
    .unwrap();

    // 2) ROTATE_EPOCH_KEY via user VM on listener 202.
    let rot = TcpTfoCookieIssueWire::new_rotate_epoch_key(202, 443, CLIENT_HASH_A, KEY_XOR_2);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x80, &rot.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcptfo(TCPTFO_IOC_ISSUE_ROTATE, user_va + 0x80, &user_proc), Ok(0));
    let rot_out = TcpTfoCookieIssueWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va + 0x80, TCPTFO_ISSUE_WIRE_LEN).unwrap(),
    )
    .unwrap();

    // 3) Unprivileged SET_GLOBAL_STRICT via user VM -> Eperm (unpriv_denials = 1).
    let unpriv = TcpTfoCookieIssueWire::new_set_global_strict(true);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x100, &unpriv.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcptfo(TCPTFO_IOC_ISSUE_ROTATE, user_va + 0x100, &user_proc), Err(Errno::Eperm));

    // 4) VERIFY_0RTT via user VM: 1 prev-key refresh accept, 1 current-key accept, 1 replay drop, 1 forged cookie drop.
    let v_prev =
        TcpTfoZeroRttVerifyWire::new_verify(202, 1_000, 5_000, 443, 800, CLIENT_HASH_A, iss_out.out_cookie64);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x180, &v_prev.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcptfo(TCPTFO_IOC_VERIFY_0RTT, user_va + 0x180, &user_proc), Ok(0));
    let v_prev_out = TcpTfoZeroRttVerifyWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va + 0x180, TCPTFO_VERIFY_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(v_prev_out.out_verdict, TFO_VERDICT_0RTT_PREV_KEY_REFRESH);

    let v_cur =
        TcpTfoZeroRttVerifyWire::new_verify(202, 2_000, 5_100, 443, 800, CLIENT_HASH_A, rot_out.out_cookie64);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x200, &v_cur.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcptfo(TCPTFO_IOC_VERIFY_0RTT, user_va + 0x200, &user_proc), Ok(0));
    let v_cur_out = TcpTfoZeroRttVerifyWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va + 0x200, TCPTFO_VERIFY_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(v_cur_out.out_verdict, TFO_VERDICT_0RTT_CURRENT_KEY);

    // Replay of v_cur -> Eperm + out_replay_drops = 1 written back to user VM.
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x200, &v_cur.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcptfo(TCPTFO_IOC_VERIFY_0RTT, user_va + 0x200, &user_proc), Err(Errno::Eperm));
    let v_rep_out = TcpTfoZeroRttVerifyWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va + 0x200, TCPTFO_VERIFY_WIRE_LEN).unwrap(),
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
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x280, &v_forged.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcptfo(TCPTFO_IOC_VERIFY_0RTT, user_va + 0x280, &user_proc), Err(Errno::Eperm));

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
