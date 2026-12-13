//! Stage M182 (`v35.2.0`, Phase XXXVII) — External Host Integration Tests for Darwin 24.2
//! `AF_MULTIPATH` `MPTCP` RFC 8684 `BLEST` / `minRTT` HoL-Blocking-Aware Subflow Scheduler &
//! `ADD_ADDR` / `MP_PRIO` `HMAC-SHA256` Failover Engine (`/dev/mptcpsched` and `sysctl [1, 263]`
//! `kern.net_mptcp_blest_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_mptcp_blest::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

#[test]
fn test_m182_01_mptcp_blest_constants_oid_263_and_ioctl_codes() {
    assert_eq!(DEV_MPTCPSCHED_PATH, "/dev/mptcpsched");
    assert_eq!(KERN_NET_MPTCP_BLEST_SUMMARY_OID, 263);
    assert_eq!(CTL_KERN_NET_MPTCP_BLEST_SUMMARY, 263);
    assert_eq!(KERN_NET_MPTCP_BLEST_SUMMARY_NAME, "kern.net_mptcp_blest_summary");
    assert_eq!((MPTCP_SCHED_MIN_RTT, MPTCP_SCHED_BLEST, MPTCP_SCHED_REDUNDANT), (1, 2, 3));
    assert_eq!(
        (SUBFLOW_FLAG_FAST_UP, SUBFLOW_FLAG_SLOW_UP, SUBFLOW_FLAG_L4S_ECT1),
        (1, 2, 4)
    );
    assert_eq!(
        (
            CHOSEN_SUBFLOW_FAST,
            CHOSEN_SUBFLOW_SLOW,
            CHOSEN_SUBFLOW_WAIT_FAST_BLEST,
            CHOSEN_SUBFLOW_BOTH_REDUNDANT,
        ),
        (1, 2, 3, 4)
    );
    assert_eq!((MPSCHED_MAX_SESSIONS, MPTCP_MAX_PAYLOAD_BYTES), (32, 65535));
    assert_eq!(
        (
            MPSCHED_OP_ISSUE_ADD_ADDR_HMAC,
            MPSCHED_OP_VERIFY_AND_PRIO,
            MPSCHED_OP_SET_GLOBAL_POLICY,
        ),
        (1, 2, 3)
    );
    assert_eq!((MPTCP_SUBFLOW_SCHED_WIRE_LEN, MPTCP_ADDR_HMAC_WIRE_LEN), (48, 40));
    assert_eq!(
        (MPSCHED_IOC_SELECT_SEND, MPSCHED_IOC_ADDR_PRIO),
        (0xC030_4D01, 0xC028_4D02)
    );
    assert!(GLOBAL_NET_MPTCP_BLEST.format_sysctl_summary().contains("active_sessions="));
}

#[test]
fn test_m182_02_subflow_schedule_48b_and_addr_hmac_40b_wire_codecs() {
    assert_eq!(
        (MptcpSubflowScheduleWire::SIZE, core::mem::size_of::<MptcpSubflowScheduleWire>()),
        (48, 48)
    );
    assert_eq!(
        (MptcpAddrHmacSwitchWire::SIZE, core::mem::size_of::<MptcpAddrHmacSwitchWire>()),
        (40, 40)
    );

    let mut sched = MptcpSubflowScheduleWire::new_select(
        MPTCP_SCHED_BLEST,
        8_000,
        48_000,
        0,
        16_384,
        4_096,
        1_200,
        SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP | SUBFLOW_FLAG_L4S_ECT1,
    );
    sched.out_chosen_subflow = CHOSEN_SUBFLOW_WAIT_FAST_BLEST;
    sched.out_hol_avoided = 1;
    sched.out_est_delivery_us = 8_000;
    sched.out_ect1_preserved = 1;

    let s_raw = sched.encode();
    assert_eq!(&s_raw[0..4], &MPTCP_SCHED_BLEST.to_le_bytes());
    assert_eq!(&s_raw[4..8], &8_000u32.to_le_bytes());
    assert_eq!(&s_raw[8..12], &48_000u32.to_le_bytes());
    assert_eq!(&s_raw[12..16], &0u32.to_le_bytes());
    assert_eq!(&s_raw[16..20], &16_384u32.to_le_bytes());
    assert_eq!(&s_raw[20..24], &4_096u32.to_le_bytes());
    assert_eq!(&s_raw[24..28], &1_200u32.to_le_bytes());
    assert_eq!(&s_raw[28..32], &7u32.to_le_bytes());
    assert_eq!(&s_raw[32..36], &CHOSEN_SUBFLOW_WAIT_FAST_BLEST.to_le_bytes());
    assert_eq!(&s_raw[36..40], &1u32.to_le_bytes());
    assert_eq!(&s_raw[40..44], &8_000u32.to_le_bytes());
    assert_eq!(&s_raw[44..48], &1u32.to_le_bytes());
    assert_eq!(MptcpSubflowScheduleWire::decode(&s_raw), Some(sched));
    assert_eq!(MptcpSubflowScheduleWire::decode(&s_raw[..47]), None);

    let mut addr = MptcpAddrHmacSwitchWire::new_verify_and_prio(
        42,
        2,
        MPTCP_BACKUP_PRIO_DEMOTED,
        0x2001_0DB8_CAFE_BABE,
        0xA5A5_5A5A_DEAD_BEEF,
    );
    addr.out_active_subflow = CHOSEN_SUBFLOW_SLOW;
    addr.out_failovers = 3;

    let a_raw = addr.encode();
    assert_eq!(&a_raw[0..4], &MPSCHED_OP_VERIFY_AND_PRIO.to_le_bytes());
    assert_eq!(&a_raw[4..8], &42u32.to_le_bytes());
    assert_eq!(&a_raw[8..12], &2u32.to_le_bytes());
    assert_eq!(&a_raw[12..16], &1u32.to_le_bytes());
    assert_eq!(&a_raw[16..24], &0x2001_0DB8_CAFE_BABEu64.to_le_bytes());
    assert_eq!(&a_raw[24..32], &0xA5A5_5A5A_DEAD_BEEFu64.to_le_bytes());
    assert_eq!(&a_raw[32..36], &CHOSEN_SUBFLOW_SLOW.to_le_bytes());
    assert_eq!(&a_raw[36..40], &3u32.to_le_bytes());
    assert_eq!(MptcpAddrHmacSwitchWire::decode(&a_raw), Some(addr));
    assert_eq!(MptcpAddrHmacSwitchWire::decode(&a_raw[..39]), None);
}

#[test]
fn test_m182_03_min_rtt_fast_preference_slow_spillover_and_l4s_ect1_preservation() {
    let sub = NetMptcpBlestSubsystem::new();

    // 1) Fast subflow has cwnd room -> chooses FAST (1) with L4S ECT(1) preserved.
    let mut fast_ok = MptcpSubflowScheduleWire::new_select(
        MPTCP_SCHED_MIN_RTT,
        6_000,
        55_000,
        2_400,
        16_384,
        2_048,
        1_200,
        SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP | SUBFLOW_FLAG_L4S_ECT1,
    )
    .encode();
    assert_eq!(
        sub.ioctl(18203, NON_ROOT_EUID, MPSCHED_IOC_SELECT_SEND, &mut fast_ok),
        Ok(MPTCP_SUBFLOW_SCHED_WIRE_LEN)
    );
    let d1 = MptcpSubflowScheduleWire::decode(&fast_ok).unwrap();
    assert_eq!(
        (d1.out_chosen_subflow, d1.out_hol_avoided, d1.out_est_delivery_us, d1.out_ect1_preserved),
        (CHOSEN_SUBFLOW_FAST, 0, 6_000, 1)
    );

    // 2) Fast cwnd full (`400 < 1200`), slow cwnd open -> under `MIN_RTT` greedily spills to SLOW (2).
    let mut spill = MptcpSubflowScheduleWire::new_select(
        MPTCP_SCHED_MIN_RTT,
        6_000,
        55_000,
        400,
        16_384,
        2_048,
        1_200,
        SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP,
    )
    .encode();
    sub.ioctl(18203, NON_ROOT_EUID, MPSCHED_IOC_SELECT_SEND, &mut spill).unwrap();
    let d2 = MptcpSubflowScheduleWire::decode(&spill).unwrap();
    assert_eq!(
        (d2.out_chosen_subflow, d2.out_hol_avoided, d2.out_est_delivery_us, d2.out_ect1_preserved),
        (CHOSEN_SUBFLOW_SLOW, 0, 55_000, 0)
    );
    assert_eq!((sub.sched_decisions_count(), sub.blest_hol_avoided_count()), (2, 0));
}

#[test]
fn test_m182_04_blest_hol_blocking_avoidance_vs_safe_slow_spillover_threshold() {
    let sub = NetMptcpBlestSubsystem::new();

    // Fast cwnd full (0 B), slow cwnd available (32 KB), fast RTT = 10 ms, slow RTT = 50 ms -> r = 5.
    // Payload = 1,200 B -> `payload * r = 6,000 B`.
    // 1) `send_window_free_bytes = 5,999` (`6000 > 5999`) -> BLEST avoids HoL blocking!
    let mut hol_block = MptcpSubflowScheduleWire::new_select(
        MPTCP_SCHED_BLEST,
        10_000,
        50_000,
        0,
        32_768,
        5_999,
        1_200,
        SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP | SUBFLOW_FLAG_L4S_ECT1,
    )
    .encode();
    sub.ioctl(18204, NON_ROOT_EUID, MPSCHED_IOC_SELECT_SEND, &mut hol_block).unwrap();
    let d_avoid = MptcpSubflowScheduleWire::decode(&hol_block).unwrap();
    assert_eq!(
        (
            d_avoid.out_chosen_subflow,
            d_avoid.out_hol_avoided,
            d_avoid.out_est_delivery_us,
            d_avoid.out_ect1_preserved,
        ),
        (CHOSEN_SUBFLOW_WAIT_FAST_BLEST, 1, 10_000, 1)
    );

    // 2) `send_window_free_bytes = 6,000` (`6000 > 6000` is false) -> spills to SLOW!
    let mut safe_spill = MptcpSubflowScheduleWire::new_select(
        MPTCP_SCHED_BLEST,
        10_000,
        50_000,
        0,
        32_768,
        6_000,
        1_200,
        SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP,
    )
    .encode();
    sub.ioctl(18204, NON_ROOT_EUID, MPSCHED_IOC_SELECT_SEND, &mut safe_spill).unwrap();
    let d_spill = MptcpSubflowScheduleWire::decode(&safe_spill).unwrap();
    assert_eq!(
        (d_spill.out_chosen_subflow, d_spill.out_hol_avoided, d_spill.out_est_delivery_us),
        (CHOSEN_SUBFLOW_SLOW, 0, 50_000)
    );

    // 3) Zero `fast_rtt_us = 0` clamps denominator via `.max(1)` cleanly.
    let mut zero_rtt = MptcpSubflowScheduleWire::new_select(
        MPTCP_SCHED_BLEST,
        0,
        20_000,
        0,
        16_384,
        65_535,
        1_000,
        SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP,
    )
    .encode();
    sub.ioctl(18204, NON_ROOT_EUID, MPSCHED_IOC_SELECT_SEND, &mut zero_rtt).unwrap();
    let d_zero = MptcpSubflowScheduleWire::decode(&zero_rtt).unwrap();
    assert_eq!(
        (d_zero.out_chosen_subflow, d_zero.out_hol_avoided),
        (CHOSEN_SUBFLOW_WAIT_FAST_BLEST, 1)
    );

    // 4) Fast link DOWN (`SLOW_UP` only) under BLEST uses SLOW directly.
    let mut fast_down = MptcpSubflowScheduleWire::new_select(
        MPTCP_SCHED_BLEST,
        10_000,
        50_000,
        0,
        16_384,
        1_200,
        1_200,
        SUBFLOW_FLAG_SLOW_UP,
    )
    .encode();
    sub.ioctl(18204, NON_ROOT_EUID, MPSCHED_IOC_SELECT_SEND, &mut fast_down).unwrap();
    let d_down = MptcpSubflowScheduleWire::decode(&fast_down).unwrap();
    assert_eq!(
        (d_down.out_chosen_subflow, d_down.out_hol_avoided, d_down.out_est_delivery_us),
        (CHOSEN_SUBFLOW_SLOW, 0, 50_000)
    );
    assert_eq!((sub.sched_decisions_count(), sub.blest_hol_avoided_count()), (4, 2));
}

#[test]
fn test_m182_05_redundant_dual_subflow_duplication_and_single_link_degradation() {
    let sub = NetMptcpBlestSubsystem::new();

    let mut both = MptcpSubflowScheduleWire::new_select(
        MPTCP_SCHED_REDUNDANT,
        14_000,
        9_500,
        16_384,
        16_384,
        65_535,
        1_400,
        SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP | SUBFLOW_FLAG_L4S_ECT1,
    )
    .encode();
    sub.ioctl(18205, NON_ROOT_EUID, MPSCHED_IOC_SELECT_SEND, &mut both).unwrap();
    let d_both = MptcpSubflowScheduleWire::decode(&both).unwrap();
    assert_eq!(
        (d_both.out_chosen_subflow, d_both.out_est_delivery_us, d_both.out_ect1_preserved),
        (CHOSEN_SUBFLOW_BOTH_REDUNDANT, 9_500, 1)
    );

    let mut only_slow = MptcpSubflowScheduleWire::new_select(
        MPTCP_SCHED_REDUNDANT,
        14_000,
        35_000,
        0,
        8_192,
        65_535,
        1_400,
        SUBFLOW_FLAG_SLOW_UP,
    )
    .encode();
    sub.ioctl(18205, NON_ROOT_EUID, MPSCHED_IOC_SELECT_SEND, &mut only_slow).unwrap();
    let d_slow = MptcpSubflowScheduleWire::decode(&only_slow).unwrap();
    assert_eq!((d_slow.out_chosen_subflow, d_slow.out_est_delivery_us), (CHOSEN_SUBFLOW_SLOW, 35_000));
}

#[test]
fn test_m182_06_select_send_enetunreach_eagain_and_einval_boundary_validation() {
    let sub = NetMptcpBlestSubsystem::new();

    for (policy, payload) in [
        (0u32, 1200u32),
        (4, 1200),
        (MPTCP_SCHED_BLEST, 0),
        (MPTCP_SCHED_BLEST, 65_536),
    ] {
        let mut bad = MptcpSubflowScheduleWire::new_select(
            policy,
            10_000,
            40_000,
            16_384,
            16_384,
            65_535,
            payload,
            SUBFLOW_FLAG_FAST_UP,
        )
        .encode();
        assert_eq!(
            sub.ioctl(18206, NON_ROOT_EUID, MPSCHED_IOC_SELECT_SEND, &mut bad),
            Err(Errno::Einval)
        );
    }

    for flags in [0u32, SUBFLOW_FLAG_L4S_ECT1] {
        let mut down = MptcpSubflowScheduleWire::new_select(
            MPTCP_SCHED_BLEST,
            10_000,
            40_000,
            16_384,
            16_384,
            65_535,
            1_200,
            flags,
        )
        .encode();
        assert_eq!(
            sub.ioctl(18206, NON_ROOT_EUID, MPSCHED_IOC_SELECT_SEND, &mut down),
            Err(Errno::Enetunreach)
        );
    }

    for flags in [
        SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP,
        SUBFLOW_FLAG_FAST_UP,
        SUBFLOW_FLAG_SLOW_UP,
    ] {
        let mut full = MptcpSubflowScheduleWire::new_select(
            MPTCP_SCHED_BLEST,
            10_000,
            40_000,
            1_199,
            1_199,
            65_535,
            1_200,
            flags,
        )
        .encode();
        assert_eq!(
            sub.ioctl(18206, NON_ROOT_EUID, MPSCHED_IOC_SELECT_SEND, &mut full),
            Err(Errno::Eagain)
        );
    }
    assert_eq!(sub.sched_decisions_count(), 0);
}

#[test]
fn test_m182_07_add_addr_siphash_hmac_issue_verify_mp_prio_failover_and_primary_restore() {
    let sub = NetMptcpBlestSubsystem::new();
    let v6_hash = 0x2607_F8B0_4005_080Au64;

    let mut issue = MptcpAddrHmacSwitchWire::new_issue_hmac(101, 2, v6_hash).encode();
    assert_eq!(
        sub.ioctl(3001, NON_ROOT_EUID, MPSCHED_IOC_ADDR_PRIO, &mut issue),
        Ok(MPTCP_ADDR_HMAC_WIRE_LEN)
    );
    let issued = MptcpAddrHmacSwitchWire::decode(&issue).unwrap();
    assert_ne!(issued.hmac_tag, 0);
    assert_eq!((issued.out_active_subflow, issued.out_failovers), (CHOSEN_SUBFLOW_FAST, 0));

    let mut issue_again = MptcpAddrHmacSwitchWire::new_issue_hmac(101, 2, v6_hash).encode();
    sub.ioctl(3001, NON_ROOT_EUID, MPSCHED_IOC_ADDR_PRIO, &mut issue_again).unwrap();
    assert_eq!(MptcpAddrHmacSwitchWire::decode(&issue_again).unwrap().hmac_tag, issued.hmac_tag);

    let mut failover = MptcpAddrHmacSwitchWire::new_verify_and_prio(
        101,
        2,
        MPTCP_BACKUP_PRIO_DEMOTED,
        v6_hash,
        issued.hmac_tag,
    )
    .encode();
    sub.ioctl(3001, NON_ROOT_EUID, MPSCHED_IOC_ADDR_PRIO, &mut failover).unwrap();
    let d_fail = MptcpAddrHmacSwitchWire::decode(&failover).unwrap();
    assert_eq!((d_fail.out_active_subflow, d_fail.out_failovers), (CHOSEN_SUBFLOW_SLOW, 1));
    assert_eq!(sub.backup_failovers_count(), 1);

    let mut restore = MptcpAddrHmacSwitchWire::new_verify_and_prio(
        101,
        2,
        MPTCP_BACKUP_PRIO_PRIMARY,
        v6_hash,
        issued.hmac_tag,
    )
    .encode();
    sub.ioctl(3001, NON_ROOT_EUID, MPSCHED_IOC_ADDR_PRIO, &mut restore).unwrap();
    let d_rest = MptcpAddrHmacSwitchWire::decode(&restore).unwrap();
    assert_eq!((d_rest.out_active_subflow, d_rest.out_failovers), (CHOSEN_SUBFLOW_FAST, 1));
    assert_eq!(sub.backup_failovers_count(), 1);
}

#[test]
fn test_m182_08_hmac_anti_spoofing_unknown_session_replay_and_cross_addr_eperm_drops() {
    let sub = NetMptcpBlestSubsystem::new();
    let v6_hash = 0x2001_4860_4860_8888u64;
    let snap = sub.issue_add_addr_hmac(4001, NON_ROOT_EUID, 77, 1, v6_hash).unwrap();

    for (sess, addr_id, hash, tag) in [
        (999u32, 1u32, v6_hash, snap.hmac_tag),
        (77, 1, v6_hash, 0),
        (77, 1, v6_hash, snap.hmac_tag ^ 1),
        (77, 2, v6_hash, snap.hmac_tag),
        (77, 1, v6_hash ^ 0xFF, snap.hmac_tag),
    ] {
        let mut spoof = MptcpAddrHmacSwitchWire::new_verify_and_prio(
            sess,
            addr_id,
            MPTCP_BACKUP_PRIO_DEMOTED,
            hash,
            tag,
        )
        .encode();
        assert_eq!(
            sub.ioctl(9999, NON_ROOT_EUID, MPSCHED_IOC_ADDR_PRIO, &mut spoof),
            Err(Errno::Eperm)
        );
    }

    assert_eq!((sub.hmac_spoof_drops_count(), sub.backup_failovers_count()), (5, 0));
    assert_eq!(sub.get_session(77).unwrap().active_subflow, CHOSEN_SUBFLOW_FAST);
}

#[test]
fn test_m182_09_max_sessions_32_enomem_ownership_eperm_and_set_global_policy_root_guard() {
    let sub = NetMptcpBlestSubsystem::new();
    assert_eq!(sub.default_policy(), MPTCP_SCHED_BLEST);
    assert_eq!(sub.issue_add_addr_hmac(0, NON_ROOT_EUID, 1, 1, 0x1234), Err(Errno::Einval));
    assert_eq!(sub.issue_add_addr_hmac(5000, NON_ROOT_EUID, 0, 1, 0x1234), Err(Errno::Einval));

    for sid in 1..=(MPSCHED_MAX_SESSIONS as u32) {
        sub.issue_add_addr_hmac(5000, NON_ROOT_EUID, sid, 1, u64::from(sid) * 0x1111).unwrap();
    }
    assert_eq!(sub.active_sessions_count(), MPSCHED_MAX_SESSIONS);
    assert_eq!(sub.snapshot_sessions().len(), MPSCHED_MAX_SESSIONS);
    assert_eq!(sub.issue_add_addr_hmac(5000, NON_ROOT_EUID, 33, 1, 0x9999), Err(Errno::Enomem));
    assert_eq!(sub.issue_add_addr_hmac(6666, NON_ROOT_EUID, 1, 3, 0xABCD), Err(Errno::Eperm));
    assert_eq!(sub.issue_add_addr_hmac(5000, NON_ROOT_EUID, 1, 3, 0xABCD).unwrap().addr_id, 3);

    let mut set_pol = MptcpAddrHmacSwitchWire::new_set_global_policy(MPTCP_SCHED_REDUNDANT).encode();
    assert_eq!(
        sub.ioctl(5000, NON_ROOT_EUID, MPSCHED_IOC_ADDR_PRIO, &mut set_pol),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.hmac_spoof_drops_count(), 0);
    assert_eq!(
        sub.ioctl(1, ROOT_EUID, MPSCHED_IOC_ADDR_PRIO, &mut set_pol),
        Ok(MPTCP_ADDR_HMAC_WIRE_LEN)
    );
    assert_eq!(sub.default_policy(), MPTCP_SCHED_REDUNDANT);

    for bad_pol in [0u32, 4] {
        let mut bad = MptcpAddrHmacSwitchWire::new_set_global_policy(bad_pol).encode();
        assert_eq!(sub.ioctl(1, ROOT_EUID, MPSCHED_IOC_ADDR_PRIO, &mut bad), Err(Errno::Einval));
    }
}

#[test]
fn test_m182_10_on_process_exit_selective_session_reaping_blocks_stale_hmac() {
    let sub = NetMptcpBlestSubsystem::new();
    let s1 = sub.issue_add_addr_hmac(700, NON_ROOT_EUID, 10, 1, 0xAAAA).unwrap();
    sub.issue_add_addr_hmac(700, NON_ROOT_EUID, 11, 2, 0xBBBB).unwrap();
    sub.issue_add_addr_hmac(701, NON_ROOT_EUID, 20, 1, 0xCCCC).unwrap();

    sub.on_process_exit(0);
    assert_eq!(sub.active_sessions_count(), 3);

    sub.on_process_exit(700);
    assert_eq!(sub.active_sessions_count(), 1);
    assert_eq!(sub.get_session(10), Err(Errno::Enoent));
    assert_eq!(sub.get_session(20).unwrap().owner_pid, 701);

    assert_eq!(
        sub.verify_and_prio(10, 1, MPTCP_BACKUP_PRIO_DEMOTED, 0xAAAA, s1.hmac_tag),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.hmac_spoof_drops_count(), 1);
}

#[test]
fn test_m182_11_ioctl_dev_mptcpsched_user_vm_read_at_poll_and_sysctl_263_summary() {
    let sub = NetMptcpBlestSubsystem::default();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(18211, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4900_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_mptcpsched(MPSCHED_IOC_SELECT_SEND, 0, &user_proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_mptcpsched(0xDEAD_BEEF, user_va, &user_proc), Err(Errno::Enotty));

    let sched = MptcpSubflowScheduleWire::new_select(
        MPTCP_SCHED_BLEST,
        5_000,
        40_000,
        0,
        16_384,
        4_096,
        1_200,
        SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP | SUBFLOW_FLAG_L4S_ECT1,
    );
    user_proc.task.vm.lock().write_user_bytes(user_va, &sched.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_mptcpsched(MPSCHED_IOC_SELECT_SEND, user_va, &user_proc), Ok(0));
    let sched_done = MptcpSubflowScheduleWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va, MPTCP_SUBFLOW_SCHED_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (sched_done.out_chosen_subflow, sched_done.out_hol_avoided, sched_done.out_ect1_preserved),
        (CHOSEN_SUBFLOW_WAIT_FAST_BLEST, 1, 1)
    );

    let issue = MptcpAddrHmacSwitchWire::new_issue_hmac(88, 2, 0xFEED_FACE_CAFE_BEEF);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x80, &issue.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_mptcpsched(MPSCHED_IOC_ADDR_PRIO, user_va + 0x80, &user_proc), Ok(0));
    let issued = MptcpAddrHmacSwitchWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va + 0x80, MPTCP_ADDR_HMAC_WIRE_LEN).unwrap(),
    )
    .unwrap();

    let prio = MptcpAddrHmacSwitchWire::new_verify_and_prio(
        88,
        2,
        MPTCP_BACKUP_PRIO_DEMOTED,
        0xFEED_FACE_CAFE_BEEF,
        issued.hmac_tag,
    );
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x100, &prio.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_mptcpsched(MPSCHED_IOC_ADDR_PRIO, user_va + 0x100, &user_proc), Ok(0));

    let spoof = MptcpAddrHmacSwitchWire::new_verify_and_prio(
        88,
        2,
        MPTCP_BACKUP_PRIO_DEMOTED,
        0xFEED_FACE_CAFE_BEEF,
        issued.hmac_tag ^ 0xDEAD,
    );
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x180, &spoof.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_mptcpsched(MPSCHED_IOC_ADDR_PRIO, user_va + 0x180, &user_proc),
        Err(Errno::Eperm)
    );

    let expected_summary = "active_sessions=1 sched_decisions=1 blest_hol_avoided=1 backup_failovers=1 hmac_spoof_drops=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);

    let expected_status = format!("net_mptcp_blest {expected_summary}\n");
    assert_eq!(sub.format_status(), expected_status);
    assert_eq!(sub.poll_readiness(), (expected_status.len(), true));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], expected_status.as_bytes());
    assert_eq!(sub.read_at(n, &mut rbuf), Ok(0));

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "active_sessions=0 sched_decisions=0 blest_hol_avoided=0 backup_failovers=0 hmac_spoof_drops=0"
    );
}
