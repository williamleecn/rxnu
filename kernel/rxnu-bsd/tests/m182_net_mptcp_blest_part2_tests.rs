#![forbid(unsafe_code)]

//! Stage M182 (`v35.2.0`, Phase XXXVII) — External Host Integration Tests for `NetMptcpBlestSubsystem`
//! `ADD_ADDR` `SipHash` `HMAC`, Anti-Spoofing, 32-Session Cap, Process Exit Reaping, and
//! `/dev/mptcpsched` User-VA `ioctl`s (Part 2: `07..11`).

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_mptcp_blest::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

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
