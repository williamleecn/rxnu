#![forbid(unsafe_code)]

//! Stage M165 (`v32.0.0` 165-Milestone & 33 Intel VT-d IOMMU Domains Major Architecture GA!)
//! — External Host Integration Tests for `RunningBoardV32Subsystem` (`/dev/runningboard`,
//! `RbsAssertionWire` `24B` & `EntitlementSealWire` `16B` Codecs, Originator-Owned `RBSAssertion`
//! Role Promotion & Baseline Fallback, Dynamic Entitlement Accumulation & Irreversible Domain
//! Seal Enforcement, `/dev/runningboard` `ioctl`s, `sysctl [1, 246]` `v32.0.0` GA Summary) and
//! End-to-End `Phase33Hub` (`M161..M165`) Integration & Atomic `on_process_exit` Teardown.

use rxnu_bsd::errno::Errno;
use rxnu_bsd::runningboard_v32::*;

#[test]
fn test_m165_01_v32_major_ga_constants_and_runningboard_identifiers() {
    assert_eq!(DEV_RUNNINGBOARD_PATH, "/dev/runningboard");
    assert_eq!(KERN_RUNNINGBOARD_V32_SUMMARY_OID, 246);
    assert_eq!(CTL_KERN_RUNNINGBOARD_V32_SUMMARY, 246);
    assert_eq!(RXNU_V32_RELEASE_TAG, "v32.0.0");
    assert_eq!(RXNU_V32_MILESTONE_COUNT, 165);
    assert_eq!(RXNU_V32_VTD_DOMAINS, 33);
    assert_eq!(RXNU_V32_BSD_SYSCALL_PARITY, 455);
    assert_eq!(
        (RBS_ROLE_NONE, RBS_ROLE_BACKGROUND, RBS_ROLE_UTILITY, RBS_ROLE_NON_FOCAL, RBS_ROLE_USER_INTERACTIVE_FOCAL),
        (0, 1, 2, 3, 4)
    );
    assert_eq!(
        (RBS_GRANT_CPU_UNTHROTTLED, RBS_GRANT_GPU_ACCESS, RBS_GRANT_JETSAM_FOREGROUND, RBS_GRANT_ALL_MASK),
        (1, 2, 4, 7)
    );
    assert_eq!(
        (RBS_DOMAIN_DEFAULT, RBS_DOMAIN_FOREGROUND_FOCAL, RBS_DOMAIN_BACKGROUND_TASK, RBS_DOMAIN_GPU_COMPUTE),
        (1, 2, 3, 4)
    );
    assert_eq!(OS_REASON_RUNNINGBOARD, 0x15);
    assert_eq!((RBS_OP_ACQUIRE, RBS_OP_INVALIDATE), (1, 2));
    assert_eq!((ENT_OP_GRANT_DYNAMIC, ENT_OP_SEAL_IRREVERSIBLE), (1, 2));
    assert_eq!((ENT_SEAL_UNSEALED, ENT_SEAL_IRREVERSIBLE), (0, 1));
    assert_eq!(
        (ENT_SEAL_DYNAMIC_ALLOW_JIT, ENT_SEAL_DYNAMIC_HYPERVISOR, ENT_SEAL_DYNAMIC_RBS_PRIMITIVE),
        (1, 2, 4)
    );
    assert_eq!((RBS_ASSERTION_WIRE_LEN, ENTITLEMENT_SEAL_WIRE_LEN), (24, 16));
    assert_eq!((RBS_IOC_ASSERTION, RBS_IOC_ENTITLEMENT_SEAL), (0xC018_5201, 0xC010_5202));
}

#[test]
fn test_m165_02_rbs_assertion_24b_and_entitlement_seal_16b_wire_codecs() {
    assert_eq!((RbsAssertionWire::SIZE, RBS_ASSERTION_WIRE_LEN), (24, 24));
    assert_eq!((EntitlementSealWire::SIZE, ENTITLEMENT_SEAL_WIRE_LEN), (16, 16));

    let mut acq_w = RbsAssertionWire::new_acquire(700, RBS_ROLE_USER_INTERACTIVE_FOCAL, RBS_GRANT_ALL_MASK);
    acq_w.assertion_id = 5;
    acq_w.out_effective_role = 4;
    let acq_b = acq_w.encode();
    assert_eq!((acq_b.len(), RbsAssertionWire::decode(&acq_b)), (24, Some(acq_w)));
    let inv_w = RbsAssertionWire::new_invalidate(700, 5);
    assert_eq!(RbsAssertionWire::decode(&inv_w.encode()), Some(inv_w));
    assert_eq!(
        RbsAssertionWire::decode(&RbsAssertionWire::zeroed().encode()),
        Some(RbsAssertionWire::default())
    );
    assert_eq!((RbsAssertionWire::decode(&acq_b[..23]), RbsAssertionWire::decode(&[])), (None, None));

    let grant_w = EntitlementSealWire::new_grant(700, ENT_SEAL_DYNAMIC_ALLOW_JIT | ENT_SEAL_DYNAMIC_HYPERVISOR);
    let grant_b = grant_w.encode();
    assert_eq!((grant_b.len(), EntitlementSealWire::decode(&grant_b)), (16, Some(grant_w)));
    let mut seal_w = EntitlementSealWire::new_seal(700);
    seal_w.out_sealed = ENT_SEAL_IRREVERSIBLE;
    assert_eq!(EntitlementSealWire::decode(&seal_w.encode()), Some(seal_w));
    assert_eq!(
        EntitlementSealWire::decode(&EntitlementSealWire::zeroed().encode()),
        Some(EntitlementSealWire::default())
    );
    assert_eq!(
        (EntitlementSealWire::decode(&grant_b[..15]), EntitlementSealWire::decode(&[])),
        (None, None)
    );
}

#[test]
fn test_m165_03_acquire_rbs_assertion_raw_validation_and_role_promotion() {
    let sub = RunningBoardV32Subsystem::new();
    let (orig_pid, target_pid) = (16501u32, 16502u32);

    for (orig, targ, role, grants) in [
        (0, target_pid, RBS_ROLE_UTILITY, RBS_GRANT_CPU_UNTHROTTLED),
        (orig_pid, 0, RBS_ROLE_UTILITY, RBS_GRANT_CPU_UNTHROTTLED),
        (orig_pid, target_pid, RBS_ROLE_NONE, RBS_GRANT_CPU_UNTHROTTLED),
        (orig_pid, target_pid, RBS_ROLE_UTILITY, 0),
    ] {
        assert_eq!(sub.acquire_rbs_assertion_raw(orig, targ, role, grants), Err(Errno::Einval));
    }

    assert_eq!((sub.effective_role_for_pid(target_pid), sub.effective_grants_for_pid(target_pid)), (RBS_ROLE_BACKGROUND, 0));

    let (a1, eff1) = sub
        .acquire_rbs_assertion_raw(orig_pid, target_pid, RBS_ROLE_UTILITY, RBS_GRANT_CPU_UNTHROTTLED)
        .unwrap();
    assert_eq!((a1, eff1), (1, RBS_ROLE_UTILITY));

    let (a2, eff2) = sub
        .acquire_rbs_assertion_raw(
            orig_pid,
            target_pid,
            RBS_ROLE_USER_INTERACTIVE_FOCAL,
            RBS_GRANT_GPU_ACCESS | RBS_GRANT_JETSAM_FOREGROUND,
        )
        .unwrap();
    assert_eq!((a2, eff2), (2, RBS_ROLE_USER_INTERACTIVE_FOCAL));

    let (a3, eff3) = sub
        .acquire_rbs_assertion_raw(orig_pid + 1, target_pid, RBS_ROLE_NON_FOCAL, RBS_GRANT_GPU_ACCESS)
        .unwrap();
    assert_eq!((a3, eff3), (3, RBS_ROLE_USER_INTERACTIVE_FOCAL));
    assert_eq!(sub.effective_grants_for_pid(target_pid), RBS_GRANT_ALL_MASK);
    assert_eq!(
        (sub.active_assertions_count(), sub.assertions_acquired_count(), sub.snapshot_assertions().len()),
        (3, 3, 3)
    );
}

#[test]
fn test_m165_04_invalidate_rbs_assertion_raw_non_originator_eperm_and_role_fallback() {
    let sub = RunningBoardV32Subsystem::new();
    let (orig_a, orig_b, target) = (16510u32, 16511u32, 16512u32);

    let (id_util, _) = sub
        .acquire_rbs_assertion_raw(orig_a, target, RBS_ROLE_UTILITY, RBS_GRANT_CPU_UNTHROTTLED)
        .unwrap();
    let (id_nonfocal, _) = sub
        .acquire_rbs_assertion_raw(orig_b, target, RBS_ROLE_NON_FOCAL, RBS_GRANT_GPU_ACCESS)
        .unwrap();
    let (id_focal, _) = sub
        .acquire_rbs_assertion_raw(orig_a, target, RBS_ROLE_USER_INTERACTIVE_FOCAL, RBS_GRANT_JETSAM_FOREGROUND)
        .unwrap();

    assert_eq!(sub.invalidate_rbs_assertion_raw(orig_a, 0), Err(Errno::Enoent));
    assert_eq!(sub.invalidate_rbs_assertion_raw(orig_a, 999), Err(Errno::Enoent));

    // Non-originator cannot invalidate `orig_a`'s focal assertion (`Eperm`).
    assert_eq!(sub.invalidate_rbs_assertion_raw(orig_b, id_focal), Err(Errno::Eperm));
    assert_eq!(sub.effective_role_for_pid(target), RBS_ROLE_USER_INTERACTIVE_FOCAL);

    // Stepwise invalidation falls back `4 -> 3 -> 2 -> 1` (`RBS_ROLE_BACKGROUND`).
    assert_eq!(sub.invalidate_rbs_assertion_raw(orig_a, id_focal), Ok(RBS_ROLE_NON_FOCAL));
    assert_eq!(sub.invalidate_rbs_assertion_raw(orig_b, id_nonfocal), Ok(RBS_ROLE_UTILITY));
    assert_eq!(sub.invalidate_rbs_assertion_raw(orig_a, id_util), Ok(RBS_ROLE_BACKGROUND));
    assert_eq!(
        (sub.active_assertions_count(), sub.assertions_invalidated_count(), sub.effective_grants_for_pid(target)),
        (0, 3, 0)
    );
}

#[test]
fn test_m165_05_grant_dynamic_entitlement_and_irreversible_seal_eperm_violations() {
    let sub = RunningBoardV32Subsystem::new();
    let pid = 16520u32;

    assert_eq!(sub.grant_dynamic_entitlement_raw(0, ENT_SEAL_DYNAMIC_ALLOW_JIT), Err(Errno::Einval));
    assert_eq!(sub.grant_dynamic_entitlement_raw(pid, 0), Err(Errno::Einval));
    assert_eq!(sub.seal_entitlement_domain_raw(0), Err(Errno::Einval));

    assert_eq!(sub.grant_dynamic_entitlement_raw(pid, ENT_SEAL_DYNAMIC_ALLOW_JIT), Ok(ENT_SEAL_DYNAMIC_ALLOW_JIT));
    assert_eq!(
        sub.grant_dynamic_entitlement_raw(pid, ENT_SEAL_DYNAMIC_HYPERVISOR),
        Ok(ENT_SEAL_DYNAMIC_ALLOW_JIT | ENT_SEAL_DYNAMIC_HYPERVISOR)
    );
    assert!(!sub.is_entitlement_domain_sealed(pid));
    assert_eq!(sub.dynamic_grants_count(), 2);

    // Irreversible seal is idempotent and blocks any subsequent dynamic grant with `Eperm`.
    assert_eq!(sub.seal_entitlement_domain_raw(pid), Ok(()));
    assert!(sub.is_entitlement_domain_sealed(pid));
    assert_eq!(sub.domains_sealed_count(), 1);
    assert_eq!(sub.seal_entitlement_domain_raw(pid), Ok(()));
    assert_eq!(sub.domains_sealed_count(), 1);

    assert_eq!(sub.grant_dynamic_entitlement_raw(pid, ENT_SEAL_DYNAMIC_RBS_PRIMITIVE), Err(Errno::Eperm));
    assert_eq!(sub.seal_violations_count(), 1);
    assert_eq!(
        sub.entitlement_mask_for_pid(pid),
        ENT_SEAL_DYNAMIC_ALLOW_JIT | ENT_SEAL_DYNAMIC_HYPERVISOR
    );

    let pid_zero_mask = 16521u32;
    sub.seal_entitlement_domain_raw(pid_zero_mask).unwrap();
    assert_eq!(sub.grant_dynamic_entitlement_raw(pid_zero_mask, ENT_SEAL_DYNAMIC_ALLOW_JIT), Err(Errno::Eperm));
    assert_eq!((sub.domains_sealed_count(), sub.seal_violations_count()), (2, 2));
}

#[test]
fn test_m165_06_on_process_exit_reaps_originated_targeted_assertions_and_entitlements() {
    let sub = RunningBoardV32Subsystem::new();
    let (pid_exit, pid_keep) = (16530u32, 16531u32);

    sub.acquire_rbs_assertion_raw(pid_exit, pid_keep, RBS_ROLE_USER_INTERACTIVE_FOCAL, RBS_GRANT_JETSAM_FOREGROUND)
        .unwrap();
    sub.acquire_rbs_assertion_raw(pid_keep, pid_exit, RBS_ROLE_NON_FOCAL, RBS_GRANT_GPU_ACCESS)
        .unwrap();
    sub.acquire_rbs_assertion_raw(pid_keep, pid_keep, RBS_ROLE_UTILITY, RBS_GRANT_CPU_UNTHROTTLED)
        .unwrap();

    sub.grant_dynamic_entitlement_raw(pid_exit, ENT_SEAL_DYNAMIC_ALLOW_JIT).unwrap();
    sub.seal_entitlement_domain_raw(pid_exit).unwrap();
    sub.grant_dynamic_entitlement_raw(pid_keep, ENT_SEAL_DYNAMIC_HYPERVISOR).unwrap();
    sub.seal_entitlement_domain_raw(pid_keep).unwrap();

    sub.on_process_exit(0);
    assert_eq!(sub.active_assertions_count(), 3);

    sub.on_process_exit(pid_exit);
    assert_eq!((sub.active_assertions_count(), sub.effective_role_for_pid(pid_keep)), (1, RBS_ROLE_UTILITY));
    assert!(!sub.is_entitlement_domain_sealed(pid_exit));
    assert_eq!(sub.entitlement_mask_for_pid(pid_exit), 0);
    assert!(sub.is_entitlement_domain_sealed(pid_keep));
    assert_eq!(sub.snapshot_entitlement_domains().len(), 1);
}
