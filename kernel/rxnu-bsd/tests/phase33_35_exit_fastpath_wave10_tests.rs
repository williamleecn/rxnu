//! Wave 10 Track 7 integration tests: Phase 33-35 (12 subsystems)
//! Verifies lock-free zero-active `on_process_exit` (0 lock acquisitions via `snapshot_lock_stats()`),
//! shared `.read()`-only bypass for non-matching PIDs, exact `0 -> N -> 0` cleanup, and 8-thread
//! `Barrier` concurrent stress.

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::addrperm_cfi_v34::{
    AddrpermCfiV34Subsystem, CfiFrameAuthWire, KGUARD_IOC_CFI_AUTH,
};
use rxnu_bsd::iokit_reporter::{
    IoKitReporterSubsystem, IoServiceInterestWire, IOINT_TYPE_GENERAL, IOREP_IOC_INTEREST_NOTIFY,
};
use rxnu_bsd::l4s_kev_net::L4sKevNetSubsystem;
use rxnu_bsd::mach_port_notify::{
    MachNotifyRegWire, MachPortNotifySubsystem, MNOTIFY_IOC_REQUEST,
};
use rxnu_bsd::mach_port_set::{
    MachPortSetMemberWire, MachPortSetSubsystem, MPSET_IOC_MEMBER_OP,
};
use rxnu_bsd::mach_service_label::{MachServiceLabelSubsystem, SPL_FLAG_PLATFORM_DAEMON};
use rxnu_bsd::net_agent_eyeballs::{NetAgentEyeballsSubsystem, NETAGENT_FLAG_ACTIVE};
use rxnu_bsd::net_clat46_nat64::{
    Clat46PrefixConfigWire, NetClat46Nat64Subsystem, CLAT46_DEFAULT_IPV4,
    CLAT46_IOC_CONFIG_PREFIX, CLAT46_SYNTH_V6_HI64_DEFAULT, CLAT46_SYNTH_V6_LO64_DEFAULT,
    NAT64_WELL_KNOWN_PREFIX_HI64,
};
use rxnu_bsd::runningboard_v32::{
    RunningBoardV32Subsystem, RBS_GRANT_ALL_MASK, RBS_ROLE_USER_INTERACTIVE_FOCAL,
};
use rxnu_bsd::sbx_ext_v33::{
    SbxExtTokenWire, SbxExtV33Subsystem, SBXEXT_IOC_ISSUE_CONSUME, SBX_EXT_CLASS_MACH_BOOTSTRAP,
    SBX_TOKEN_FLAG_ONE_SHOT,
};
use rxnu_bsd::vm_deferred_reclaim::VmDeferredReclaimSubsystem;
use rxnu_bsd::vm_footprint_jetsam::{
    VmFootprintJetsamSubsystem, VmFootprintLedgerWire, VMLEDGER_IOC_UPDATE_QUERY,
    VMLEDGER_TAG_INTERNAL_DIRTY,
};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

const ROOT_EUID: u32 = 0;

#[inline]
fn total_lock_ops(s: &LockStatSnapshot) -> u64 {
    s.spin_fast
        + s.spin_contended
        + s.rw_read_fast
        + s.rw_read_contended
        + s.rw_write_fast
        + s.rw_write_contended
}

#[inline]
fn total_write_ops(s: &LockStatSnapshot) -> u64 {
    s.rw_write_fast + s.rw_write_contended
}

#[inline]
fn total_read_ops(s: &LockStatSnapshot) -> u64 {
    s.rw_read_fast + s.rw_read_contended
}

#[test]
fn test_wave10_t7_zero_active_exit_is_lock_free() {
    let s1 = MachServiceLabelSubsystem::new();
    let s2 = L4sKevNetSubsystem::new();
    let s3 = VmDeferredReclaimSubsystem::new();
    let s4 = RunningBoardV32Subsystem::new();
    let s5 = MachPortNotifySubsystem::new();
    let s6 = NetClat46Nat64Subsystem::new();
    let s7 = IoKitReporterSubsystem::new();
    let s8 = SbxExtV33Subsystem::new();
    let s9 = MachPortSetSubsystem::new();
    let s10 = NetAgentEyeballsSubsystem::new();
    let s11 = VmFootprintJetsamSubsystem::new();
    let s12 = AddrpermCfiV34Subsystem::new();

    let before = snapshot_lock_stats();
    for pid in [0u32, 100, 101, 4242, u32::MAX] {
        s1.on_process_exit(pid);
        s2.on_process_exit(pid);
        s3.on_process_exit(pid);
        s4.on_process_exit(pid);
        s5.on_process_exit(pid);
        s6.on_process_exit(pid);
        s7.on_process_exit(pid);
        s8.on_process_exit(pid);
        s9.on_process_exit(pid);
        s10.on_process_exit(pid);
        s11.on_process_exit(pid);
        s12.on_process_exit(pid);
    }
    let after = snapshot_lock_stats();

    assert_eq!(
        total_lock_ops(&after) - total_lock_ops(&before),
        0,
        "expected 0 lock acquisitions across all 12 empty on_process_exit fast-paths"
    );
}

#[test]
fn test_wave10_t7_populated_read_bypass_and_exact_cleanup() {
    let pid_owner = 500u32;
    let pid_other = 999u32;

    // 1. MachServiceLabelSubsystem
    let s1 = MachServiceLabelSubsystem::new();
    s1.create_labeled_service_port_raw(ROOT_EUID, pid_owner, 1, SPL_FLAG_PLATFORM_DAEMON, "com.test.svc").unwrap();
    assert_eq!(s1.active_service_labels_count(), 1);
    let b = snapshot_lock_stats();
    s1.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_write_ops(&a) - total_write_ops(&b), 0, "s1 non-matching PID took write lock");
    assert!(total_read_ops(&a) - total_read_ops(&b) >= 1, "s1 non-matching PID skipped read check");
    s1.on_process_exit(pid_owner);
    assert_eq!(s1.active_service_labels_count(), 0);
    let b = snapshot_lock_stats();
    s1.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "s1 did not return to 0-lock after cleanup");

    // 3. VmDeferredReclaimSubsystem
    let s3 = VmDeferredReclaimSubsystem::new();
    s3.init_reclaim_ring_raw(pid_owner, 0x1000_0000, 16).unwrap();
    assert_eq!(s3.active_rings_count(), 1);
    let b = snapshot_lock_stats();
    s3.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_write_ops(&a) - total_write_ops(&b), 0, "s3 non-matching PID took write lock");
    s3.on_process_exit(pid_owner);
    assert_eq!(s3.active_rings_count(), 0);
    let b = snapshot_lock_stats();
    s3.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "s3 did not return to 0-lock");

    // 4. RunningBoardV32Subsystem
    let s4 = RunningBoardV32Subsystem::new();
    s4.acquire_rbs_assertion_raw(pid_owner, pid_owner, RBS_ROLE_USER_INTERACTIVE_FOCAL, RBS_GRANT_ALL_MASK).unwrap();
    assert_eq!(s4.active_assertions_count(), 1);
    let b = snapshot_lock_stats();
    s4.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_write_ops(&a) - total_write_ops(&b), 0, "s4 non-matching PID took write lock");
    s4.on_process_exit(pid_owner);
    assert_eq!(s4.active_assertions_count(), 0);
    let b = snapshot_lock_stats();
    s4.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "s4 did not return to 0-lock");

    // 5. MachPortNotifySubsystem
    let s5 = MachPortNotifySubsystem::new();
    let mut b5 = MachNotifyRegWire::new_alloc_port(1).encode();
    s5.ioctl(pid_owner, ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut b5).unwrap();
    assert_eq!(s5.active_ports_count(), 1);
    let b = snapshot_lock_stats();
    s5.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_write_ops(&a) - total_write_ops(&b), 0, "s5 non-matching PID took write lock");
    s5.on_process_exit(pid_owner);
    assert_eq!(s5.active_ports_count(), 0);
    let b = snapshot_lock_stats();
    s5.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "s5 did not return to 0-lock");

    // 6. NetClat46Nat64Subsystem
    let s6 = NetClat46Nat64Subsystem::new();
    let mut b6 = Clat46PrefixConfigWire::new_set(
        1,
        96,
        CLAT46_DEFAULT_IPV4,
        NAT64_WELL_KNOWN_PREFIX_HI64,
        CLAT46_SYNTH_V6_HI64_DEFAULT,
        CLAT46_SYNTH_V6_LO64_DEFAULT,
    ).encode();
    s6.ioctl(pid_owner, ROOT_EUID, CLAT46_IOC_CONFIG_PREFIX, &mut b6).unwrap();
    assert_eq!(s6.active_ifaces_count(), 1);
    let b = snapshot_lock_stats();
    s6.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_write_ops(&a) - total_write_ops(&b), 0, "s6 non-matching PID took write lock");
    s6.on_process_exit(pid_owner);
    assert_eq!(s6.active_ifaces_count(), 0);
    let b = snapshot_lock_stats();
    s6.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "s6 did not return to 0-lock");

    // 7. IoKitReporterSubsystem
    let s7 = IoKitReporterSubsystem::new();
    let mut b7 = IoServiceInterestWire::new_subscribe(1, IOINT_TYPE_GENERAL).encode();
    s7.ioctl(pid_owner, ROOT_EUID, IOREP_IOC_INTEREST_NOTIFY, &mut b7).unwrap();
    assert_eq!(s7.active_interest_subs_count(), 1);
    let b = snapshot_lock_stats();
    s7.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_write_ops(&a) - total_write_ops(&b), 0, "s7 non-matching PID took write lock");
    s7.on_process_exit(pid_owner);
    assert_eq!(s7.active_interest_subs_count(), 0);
    let b = snapshot_lock_stats();
    s7.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "s7 did not return to 0-lock");

    // 8. SbxExtV33Subsystem
    let s8 = SbxExtV33Subsystem::new();
    let mut b8 = SbxExtTokenWire::new_issue(SBX_EXT_CLASS_MACH_BOOTSTRAP, pid_owner, SBX_TOKEN_FLAG_ONE_SHOT, 0x1234).encode();
    s8.ioctl(pid_owner, ROOT_EUID, SBXEXT_IOC_ISSUE_CONSUME, &mut b8).unwrap();
    assert_eq!(s8.active_leases_count(), 1);
    let b = snapshot_lock_stats();
    s8.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_write_ops(&a) - total_write_ops(&b), 0, "s8 non-matching PID took write lock");
    s8.on_process_exit(pid_owner);
    assert_eq!(s8.active_leases_count(), 0);
    let b = snapshot_lock_stats();
    s8.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "s8 did not return to 0-lock");

    // 9. MachPortSetSubsystem
    let s9 = MachPortSetSubsystem::new();
    let mut b9 = MachPortSetMemberWire::new_alloc_port().encode();
    s9.ioctl(pid_owner, ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut b9).unwrap();
    assert_eq!(s9.active_ports_count(), 1);
    let b = snapshot_lock_stats();
    s9.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_write_ops(&a) - total_write_ops(&b), 0, "s9 non-matching PID took write lock");
    s9.on_process_exit(pid_owner);
    assert_eq!(s9.active_ports_count(), 0);
    let b = snapshot_lock_stats();
    s9.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "s9 did not return to 0-lock");

    // 10. NetAgentEyeballsSubsystem
    let s10 = NetAgentEyeballsSubsystem::new();
    let snap = s10.register_agent(pid_owner, ROOT_EUID, NETAGENT_FLAG_ACTIVE, 1, [0x42; 16]).unwrap();
    s10.assert_agent(pid_owner, snap.agent_id).unwrap();
    assert_eq!(s10.active_assertions_count(), 1);
    let b = snapshot_lock_stats();
    s10.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_write_ops(&a) - total_write_ops(&b), 0, "s10 non-matching PID took write lock");
    s10.on_process_exit(pid_owner);
    assert_eq!(s10.active_assertions_count(), 0);
    let b = snapshot_lock_stats();
    s10.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "s10 did not return to 0-lock");

    // 11. VmFootprintJetsamSubsystem
    let s11 = VmFootprintJetsamSubsystem::new();
    let mut b11 = VmFootprintLedgerWire::new_account_delta(pid_owner, VMLEDGER_TAG_INTERNAL_DIRTY, 0, 4096).encode();
    s11.ioctl(pid_owner, ROOT_EUID, VMLEDGER_IOC_UPDATE_QUERY, &mut b11).unwrap();
    assert_eq!(s11.tracked_procs_count(), 1);
    let b = snapshot_lock_stats();
    s11.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_write_ops(&a) - total_write_ops(&b), 0, "s11 non-matching PID took write lock");
    s11.on_process_exit(pid_owner);
    assert_eq!(s11.tracked_procs_count(), 0);
    let b = snapshot_lock_stats();
    s11.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "s11 did not return to 0-lock");

    // 12. AddrpermCfiV34Subsystem
    let s12 = AddrpermCfiV34Subsystem::new();
    let mut b12 = CfiFrameAuthWire::new_sign(1, 0x0000_7FFF_0000_1000, 0x0000_0001_0000_2000).encode();
    s12.ioctl(pid_owner, ROOT_EUID, KGUARD_IOC_CFI_AUTH, &mut b12).unwrap();
    assert_eq!(s12.active_frames_count(), 1);
    let b = snapshot_lock_stats();
    s12.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_write_ops(&a) - total_write_ops(&b), 0, "s12 non-matching PID took write lock");
    s12.on_process_exit(pid_owner);
    assert_eq!(s12.active_frames_count(), 0);
    let b = snapshot_lock_stats();
    s12.on_process_exit(pid_other);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "s12 did not return to 0-lock");
}

#[test]
fn test_wave10_t7_8thread_barrier_concurrent_stress() {
    let s3 = Arc::new(VmDeferredReclaimSubsystem::new());
    let s4 = Arc::new(RunningBoardV32Subsystem::new());
    let s5 = Arc::new(MachPortNotifySubsystem::new());
    let s11 = Arc::new(VmFootprintJetsamSubsystem::new());
    let s12 = Arc::new(AddrpermCfiV34Subsystem::new());
    let barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::new();
    for tid in 0..8u32 {
        let s3 = Arc::clone(&s3);
        let s4 = Arc::clone(&s4);
        let s5 = Arc::clone(&s5);
        let s11 = Arc::clone(&s11);
        let s12 = Arc::clone(&s12);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let pid = 1000 + tid;
            barrier.wait();
            for iter in 0..25u64 {
                let _ = s3.init_reclaim_ring_raw(pid, 0x2000_0000 + (u64::from(tid) << 20), 16);
                let _ = s4.acquire_rbs_assertion_raw(pid, pid, RBS_ROLE_USER_INTERACTIVE_FOCAL, RBS_GRANT_ALL_MASK);
                let mut b5 = MachNotifyRegWire::new_alloc_port(1).encode();
                let _ = s5.ioctl(pid, ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut b5);
                let mut b11 = VmFootprintLedgerWire::new_account_delta(pid, VMLEDGER_TAG_INTERNAL_DIRTY, 0, 4096).encode();
                let _ = s11.ioctl(pid, ROOT_EUID, VMLEDGER_IOC_UPDATE_QUERY, &mut b11);
                let mut b12 = CfiFrameAuthWire::new_sign((iter + 1) as u32, 0x0000_7FFF_0000_1000 + iter * 16, 0x0000_0001_0000_2000).encode();
                let _ = s12.ioctl(pid, ROOT_EUID, KGUARD_IOC_CFI_AUTH, &mut b12);

                s3.on_process_exit(pid + 100);
                s4.on_process_exit(pid + 100);
                s5.on_process_exit(pid + 100);
                s11.on_process_exit(pid + 100);
                s12.on_process_exit(pid + 100);

                s3.on_process_exit(pid);
                s4.on_process_exit(pid);
                s5.on_process_exit(pid);
                s11.on_process_exit(pid);
                s12.on_process_exit(pid);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(s3.active_rings_count(), 0);
    assert_eq!(s4.active_assertions_count(), 0);
    assert_eq!(s5.active_ports_count(), 0);
    assert_eq!(s11.tracked_procs_count(), 0);
    assert_eq!(s12.active_frames_count(), 0);

    let b = snapshot_lock_stats();
    s3.on_process_exit(9999);
    s4.on_process_exit(9999);
    s5.on_process_exit(9999);
    s11.on_process_exit(9999);
    s12.on_process_exit(9999);
    let a = snapshot_lock_stats();
    assert_eq!(total_lock_ops(&a) - total_lock_ops(&b), 0, "post-stress empty fast-path took a lock");
}
