//! Stage M160 (`v31.0.0` 160-Milestone & 32 Intel VT-d IOMMU Domains Major Architecture GA!)
//! — External Host Integration Tests for `LaunchConstraintsV31Subsystem` (`/dev/launchcons`,
//! `LaunchConstraintEvalWire` `24B` & `VmaGuardWire` `32B` Codecs, Root-Gated `LaunchConstraints`
//! Self / Parent / Responsible Process-Lineage Verdict Engine, Darwin 24.2
//! `GUARD_TYPE_VIRT_MEMORY` Canonical User-VA Page-Aligned VMA Guarding, `/dev/launchcons`
//! `ioctl`s, `sysctl [1, 241]` `v31.0.0` GA Summary) and End-to-End `Phase32Hub` (`M156..M160`).

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 1).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::launch_constraints_v31::*;

#[test]
fn test_m160_01_v31_major_ga_constants_and_launch_constraints_identifiers() {
    assert_eq!(DEV_LAUNCHCONS_PATH, "/dev/launchcons");
    assert_eq!(KERN_LAUNCH_CONSTRAINTS_V31_SUMMARY_OID, 241);
    assert_eq!(CTL_KERN_LAUNCH_CONSTRAINTS_V31_SUMMARY, 241);
    assert_eq!(RXNU_V31_RELEASE_TAG, "v31.0.0");
    assert_eq!(RXNU_V31_MILESTONE_COUNT, 160);
    assert_eq!(RXNU_V31_VTD_DOMAINS, 32);
    assert_eq!(RXNU_V31_BSD_SYSCALL_PARITY, 455);
    assert_eq!(
        (LC_REQ_SELF_PLATFORM, LC_REQ_PARENT_LAUNCHD, LC_REQ_RESP_SIGNED, LC_REQ_ALL_MASK),
        (1, 2, 4, 7)
    );
    assert_eq!((LC_CAT_SELF_PLATFORM, LC_CAT_PARENT_LAUNCHD, LC_CAT_RESP_SIGNED), (1, 2, 4));
    assert_eq!((LC_CAT_SYSTEM, LC_CAT_DAEMON, LC_CAT_APP), (1, 2, 3));
    assert_eq!(GUARD_TYPE_VIRT_MEMORY, 5);
    assert_eq!(
        (VMA_GUARD_OP_INSTALL, VMA_GUARD_OP_MUNMAP_ATTEMPT, VMA_GUARD_OP_UNINSTALL),
        (1, 2, 3)
    );
    assert_eq!((VMA_GUARD_PAGE_MASK, VMA_GUARD_USER_MAX_VA), (0xFFF, 0x0000_8000_0000_0000));
    assert_eq!((LC_VERDICT_DENY, LC_VERDICT_ALLOW), (0, 1));
    assert_eq!((LC_EVAL_WIRE_LEN, VMA_GUARD_WIRE_LEN), (24, 32));
    assert_eq!((LC_IOC_EVAL_LINEAGE, LC_IOC_VMA_GUARD), (0xC018_4701, 0xC020_4702));
}

#[test]
fn test_m160_02_launch_constraint_eval_24b_and_vma_guard_32b_wire_codecs() {
    assert_eq!((LaunchConstraintEvalWire::SIZE, LC_EVAL_WIRE_LEN), (24, 24));
    assert_eq!((VmaGuardWire::SIZE, VMA_GUARD_WIRE_LEN), (32, 32));

    let mut eval_w = LaunchConstraintEvalWire::new(
        600,
        1,
        1,
        LC_REQ_ALL_MASK,
        LC_REQ_SELF_PLATFORM | LC_REQ_RESP_SIGNED,
    );
    eval_w.out_verdict = LC_VERDICT_ALLOW;
    let eval_b = eval_w.encode();
    assert_eq!((eval_b.len(), LaunchConstraintEvalWire::decode(&eval_b)), (24, Some(eval_w)));
    assert_eq!(
        LaunchConstraintEvalWire::decode(&LaunchConstraintEvalWire::zeroed().encode()),
        Some(LaunchConstraintEvalWire::default())
    );
    assert_eq!(
        (LaunchConstraintEvalWire::decode(&eval_b[..23]), LaunchConstraintEvalWire::decode(&[])),
        (None, None)
    );

    let inst_w = VmaGuardWire::new_install(0x2000_0000, 0x4000, 0xCAFE_1600);
    let inst_b = inst_w.encode();
    assert_eq!((inst_b.len(), VmaGuardWire::decode(&inst_b)), (32, Some(inst_w)));
    let munmap_w = VmaGuardWire::new_munmap_attempt(0x2000_0000, 0x1000, 0xCAFE_1600);
    assert_eq!(VmaGuardWire::decode(&munmap_w.encode()), Some(munmap_w));
    let uninst_w = VmaGuardWire::new_uninstall(0x2000_0000, 0xCAFE_1600);
    assert_eq!(VmaGuardWire::decode(&uninst_w.encode()), Some(uninst_w));
    assert_eq!(
        VmaGuardWire::decode(&VmaGuardWire::zeroed().encode()),
        Some(VmaGuardWire::default())
    );
    assert_eq!((VmaGuardWire::decode(&inst_b[..31]), VmaGuardWire::decode(&[])), (None, None));
}

#[test]
fn test_m160_03_install_launch_rule_raw_root_gate_bounds_and_supersede() {
    let sub = LaunchConstraintsV31Subsystem::new();

    assert_eq!(sub.install_launch_rule_raw(501, 400, LC_REQ_SELF_PLATFORM), Err(Errno::Eperm));
    assert_eq!(sub.install_launch_rule_raw(0, 0, LC_REQ_SELF_PLATFORM), Err(Errno::Einval));
    assert_eq!(sub.install_launch_rule_raw(0, 400, 0), Err(Errno::Einval));
    assert_eq!((sub.installed_rule(0), sub.installed_rule(400)), (0, 0));
    assert_eq!(sub.active_launch_rules_count(), 0);

    sub.install_launch_rule_raw(0, 400, LC_REQ_SELF_PLATFORM).unwrap();
    assert_eq!((sub.installed_rule(400), sub.active_launch_rules_count()), (LC_REQ_SELF_PLATFORM, 1));

    sub.install_launch_rule_raw(0, 400, LC_REQ_ALL_MASK).unwrap();
    assert_eq!((sub.installed_rule(400), sub.active_launch_rules_count()), (LC_REQ_ALL_MASK, 1));
}

#[test]
fn test_m160_04_evaluate_launch_lineage_raw_allow_vs_eperm_denials() {
    let sub = LaunchConstraintsV31Subsystem::new();
    let self_pid = 500u32;

    assert_eq!(
        sub.evaluate_launch_lineage_raw(0, 1, 1, LC_REQ_SELF_PLATFORM, LC_REQ_SELF_PLATFORM),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.evaluate_launch_lineage_raw(self_pid, 1, 1, 0, LC_REQ_SELF_PLATFORM),
        Err(Errno::Einval)
    );

    sub.install_launch_rule_raw(0, self_pid, LC_REQ_ALL_MASK).unwrap();

    // `parent_pid == 1` (`launchd`) satisfies `LC_REQ_PARENT_LAUNCHD` automatically.
    assert_eq!(
        sub.evaluate_launch_lineage_raw(
            self_pid,
            1,
            1,
            LC_REQ_SELF_PLATFORM,
            LC_REQ_SELF_PLATFORM | LC_REQ_RESP_SIGNED,
        ),
        Ok(())
    );
    assert_eq!((sub.constraint_allows_count(), sub.constraint_denials_count()), (1, 0));

    // Non-launchd parent (`parent_pid != 1`), zero `responsible_pid`, or missing bits fail with `Eperm`.
    assert_eq!(
        sub.evaluate_launch_lineage_raw(
            self_pid,
            499,
            1,
            LC_REQ_SELF_PLATFORM,
            LC_REQ_SELF_PLATFORM | LC_REQ_RESP_SIGNED,
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.constraint_denials_count(), 1);
    assert_eq!(
        sub.evaluate_launch_lineage_raw(self_pid, 1, 0, LC_REQ_ALL_MASK, LC_REQ_ALL_MASK),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.evaluate_launch_lineage_raw(self_pid, 1, 1, LC_REQ_SELF_PLATFORM, LC_REQ_SELF_PLATFORM),
        Err(Errno::Eperm)
    );
    assert_eq!((sub.constraint_allows_count(), sub.constraint_denials_count()), (1, 3));
}

#[test]
fn test_m160_05_install_vma_guard_raw_alignment_canonical_va_and_overlap_checks() {
    let sub = LaunchConstraintsV31Subsystem::new();
    let pid = 600u32;
    let tok = 0xCAFE_BABE_1605_0001u64;

    for (p, base, len, t) in [
        (0, 0x2000_0000, 0x1000, tok),
        (pid, 0, 0x1000, tok),
        (pid, 0x2000_0001, 0x1000, tok),
        (pid, 0x2000_0000, 0, tok),
        (pid, 0x2000_0000, 0x800, tok),
        (pid, 0x2000_0000, 0x1000, 0),
        (pid, VMA_GUARD_USER_MAX_VA, 0x1000, tok),
        (pid, VMA_GUARD_USER_MAX_VA - 0x1000, 0x2000, tok),
        (pid, u64::MAX - 0xFFF, 0x2000, tok),
    ] {
        assert_eq!(sub.install_vma_guard_raw(p, base, len, t), Err(Errno::Einval));
    }

    sub.install_vma_guard_raw(pid, 0x2000_0000, 0x4000, tok).unwrap();
    assert_eq!((sub.active_vma_guards_count(), sub.vma_guards_installed_count()), (1, 1));
    assert_eq!(sub.install_vma_guard_raw(pid, 0x2000_2000, 0x4000, tok), Err(Errno::Eexist));

    sub.install_vma_guard_raw(pid, 0x2000_4000, 0x2000, tok + 1).unwrap();
    sub.install_vma_guard_raw(pid + 1, 0x2000_0000, 0x4000, tok + 2).unwrap();
    assert_eq!(sub.snapshot_vma_guards().len(), 3);
}

#[test]
fn test_m160_06_check_vma_mutation_and_uninstall_vma_guard_token_enforcement() {
    let sub = LaunchConstraintsV31Subsystem::new();
    let pid = 610u32;
    let tok = 0xA11C_E555_1606_7777u64;
    sub.install_vma_guard_raw(pid, 0x3000_0000, 0x8000, tok).unwrap();

    assert_eq!(sub.check_vma_mutation_raw(0, 0x3000_0000, 0x1000, tok), Err(Errno::Einval));
    assert_eq!(sub.check_vma_mutation_raw(pid, 0, 0x1000, tok), Err(Errno::Einval));
    assert_eq!(sub.check_vma_mutation_raw(pid, 0x3000_0000, 0, tok), Err(Errno::Einval));

    assert_eq!(sub.check_vma_mutation_raw(pid, 0x3000_8000, 0x1000, 0), Ok(()));
    assert_eq!(sub.check_vma_mutation_raw(pid, 0x3000_4000, 0x1000, tok), Ok(()));
    assert_eq!(sub.vma_guard_violations_count(), 0);

    // Wrong token on overlapping mutation or uninstall fails with `Eperm` (`vma_guard_violations++`).
    assert_eq!(sub.check_vma_mutation_raw(pid, 0x3000_4000, 0x1000, 0xDEAD_BEEF), Err(Errno::Eperm));
    assert_eq!(sub.vma_guard_violations_count(), 1);

    assert_eq!(sub.uninstall_vma_guard_raw(pid, 0x9999_0000, tok), Err(Errno::Enoent));
    assert_eq!(sub.uninstall_vma_guard_raw(pid, 0x3000_0000, 0xBAD0_0000), Err(Errno::Eperm));
    assert_eq!((sub.vma_guard_violations_count(), sub.active_vma_guards_count()), (2, 1));

    assert_eq!(sub.uninstall_vma_guard_raw(pid, 0x3000_0000, tok), Ok(()));
    assert_eq!(sub.active_vma_guards_count(), 0);
}
