//! Stage M160 (`v31.0.0` 160-Milestone & 32 Intel VT-d IOMMU Domains Major Architecture GA!)
//! — External Host Integration Tests for `LaunchConstraintsV31Subsystem` (`/dev/launchcons`,
//! `LaunchConstraintEvalWire` `24B` & `VmaGuardWire` `32B` Codecs, Root-Gated `LaunchConstraints`
//! Self / Parent / Responsible Process-Lineage Verdict Engine, Darwin 24.2
//! `GUARD_TYPE_VIRT_MEMORY` Canonical User-VA Page-Aligned VMA Guarding, `/dev/launchcons`
//! `ioctl`s, `sysctl [1, 241]` `v31.0.0` GA Summary) and End-to-End `Phase32Hub` (`M156..M160`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::launch_constraints_v31::*;
use rxnu_bsd::mach_reply_sync::{
    QOS_CLASS_DEFAULT_RAW, QOS_CLASS_USER_INTERACTIVE_RAW, SPECIAL_REPLY_PORT_BASE,
};
use rxnu_bsd::pci_lsi53c895a::{
    LSI53C_DEFAULT_SRAM_BYTES, LSI53C_VTD_DOMAIN_ID, LSI_SCRATCHA_MAGIC, SCSI_OP_INQUIRY,
};
use rxnu_bsd::phase32_hub::Phase32Hub;
use rxnu_bsd::pktap_mcast::{
    AF_INET_DARWIN, DLT_PKTAP, MCAST_INCLUDE, PKTAP_DIR_OUT, PKTAP_HDR_LEN_V2,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_compressor_wkdm::{
    synthesize_wkdm_dict_page, C_SLOT_TAG_WKDM_DICT, C_SLOT_TAG_ZERO_PAGE, WKDM_PAGE_BYTES,
};
use rxnu_mach::vm::VmProt;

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

#[test]
fn test_m160_07_ioctl_dev_launchcons_end_to_end_user_vm_dispatch() {
    let sub = LaunchConstraintsV31Subsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(16040, 501, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5E00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [LC_IOC_EVAL_LINEAGE, LC_IOC_VMA_GUARD] {
        assert_eq!(sub.ioctl_dev_launchcons(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_launchcons(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    let eval_ok = LaunchConstraintEvalWire::new(
        proc.pid,
        1,
        1,
        LC_REQ_ALL_MASK,
        LC_REQ_SELF_PLATFORM | LC_REQ_RESP_SIGNED,
    );
    proc.task.vm.lock().write_user_bytes(va, &eval_ok.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_launchcons(LC_IOC_EVAL_LINEAGE, va, &proc), Ok(0));
    let eval_out = LaunchConstraintEvalWire::decode(
        &proc.task.vm.lock().read_user_bytes(va, LC_EVAL_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(eval_out.out_verdict, LC_VERDICT_ALLOW);

    let eval_deny = LaunchConstraintEvalWire::new(proc.pid, 500, 1, LC_REQ_ALL_MASK, 0);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &eval_deny.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_launchcons(LC_IOC_EVAL_LINEAGE, va + 0x40, &proc), Err(Errno::Eperm));

    let bad_vma_op = VmaGuardWire::new(99, 0x4000_0000, 0x1000, 0x7777);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &bad_vma_op.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_launchcons(LC_IOC_VMA_GUARD, va + 0x80, &proc), Err(Errno::Einval));

    let tok = 0x55AA_1607_CC33u64;
    let inst = VmaGuardWire::new_install(0x4000_0000, 0x2000, tok);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &inst.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_launchcons(LC_IOC_VMA_GUARD, va + 0x80, &proc), Ok(0));

    let bad_munmap = VmaGuardWire::new_munmap_attempt(0x4000_1000, 0x1000, 0x1111);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &bad_munmap.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_launchcons(LC_IOC_VMA_GUARD, va + 0x80, &proc), Err(Errno::Eperm));

    let uninst = VmaGuardWire::new_uninstall(0x4000_0000, tok);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &uninst.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_launchcons(LC_IOC_VMA_GUARD, va + 0x80, &proc), Ok(0));
    assert_eq!(
        (sub.active_vma_guards_count(), sub.constraint_denials_count(), sub.vma_guard_violations_count()),
        (0, 1, 1)
    );
}

#[test]
fn test_m160_08_read_at_poll_readiness_and_format_summary_v31_ga() {
    let sub = LaunchConstraintsV31Subsystem::default();
    assert_eq!(
        sub.format_summary(),
        "release=v31.0.0 milestones=160 vtd_domains=32 xnu_bsd_syscalls=455/455 vma_guards=0 lc_allows=0 lc_denials=0 vma_violations=0"
    );

    sub.evaluate_launch_lineage_raw(16080, 1, 1, LC_REQ_PARENT_LAUNCHD, 0).unwrap();
    assert_eq!(
        sub.evaluate_launch_lineage_raw(16080, 500, 1, LC_REQ_PARENT_LAUNCHD, 0),
        Err(Errno::Eperm)
    );
    sub.install_vma_guard_raw(16080, 0x2200_0000, 0x1000, 0xABCD).unwrap();
    assert_eq!(sub.check_vma_mutation_raw(16080, 0x2200_0000, 0x1000, 0x9999), Err(Errno::Eperm));

    let expected =
        "release=v31.0.0 milestones=160 vtd_domains=32 xnu_bsd_syscalls=455/455 vma_guards=1 lc_allows=1 lc_denials=1 vma_violations=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let mut snap_buf = [0u8; 256];
    let n = sub.read_at(0, &mut snap_buf).unwrap();
    assert_eq!(&snap_buf[..n], format!("{expected}\n").as_bytes());
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n, &mut snap_buf), Ok(0));
    assert_eq!(sub.poll_readiness(), (expected.len() + 1, true));
}

#[test]
fn test_m160_09_phase32_hub_end_to_end_m156_through_m160_integration() {
    let hub = Phase32Hub::new();
    let pid = 16090u32;

    // M156: Mach `IKOT_SPECIAL_REPLY` strict reply-port guard & Turnstile QoS override.
    let (rport, boosted) = hub
        .mach_reply_sync
        .allocate_special_reply_port_raw(
            pid,
            1,
            0xCAFE_1560,
            QOS_CLASS_USER_INTERACTIVE_RAW,
            QOS_CLASS_DEFAULT_RAW,
        )
        .unwrap();
    assert!(rport >= SPECIAL_REPLY_PORT_BASE);
    assert_eq!(boosted, QOS_CLASS_USER_INTERACTIVE_RAW);
    assert_eq!(
        hub.mach_reply_sync.redeem_strict_reply_raw(rport, pid, 0xCAFE_1560),
        Ok(QOS_CLASS_DEFAULT_RAW)
    );

    // M157: Darwin `pktap` (`DLT_PKTAP = 258`) packet tap & `IGMPv3`/`MLDv2` SSM filter.
    assert_eq!(
        hub.pktap_mcast.capture_pktap_frame_raw(pid, pid, 1, 2, PKTAP_DIR_OUT, 0, 128),
        Ok((PKTAP_HDR_LEN_V2, DLT_PKTAP))
    );
    let (grp, src_ok) = ([232, 1, 1, 1, 0, 0, 0, 0], [10, 0, 2, 15, 0, 0, 0, 0]);
    assert_eq!(
        hub.pktap_mcast.update_ssm_group_filter_raw(pid, 1, AF_INET_DARWIN, MCAST_INCLUDE, grp, src_ok),
        Ok(1)
    );
    assert!(hub.pktap_mcast.evaluate_ssm_delivery_raw(1, grp, src_ok));

    // M158: Pure-RAM Mach `VM Compressor` (`WKdm` 16-word dictionary & zero-page short-circuit).
    let (z_id, z_tag, z_len, _) = hub
        .vm_compressor_wkdm
        .compress_page_wkdm_raw(pid, &[0u8; WKDM_PAGE_BYTES])
        .unwrap();
    assert_eq!((z_tag, z_len), (C_SLOT_TAG_ZERO_PAGE, 0));
    let dict_page = synthesize_wkdm_dict_page(0x1609_1580);
    let (d_id, d_tag, d_len, _) = hub.vm_compressor_wkdm.compress_page_wkdm_raw(pid, &dict_page).unwrap();
    assert_eq!(d_tag, C_SLOT_TAG_WKDM_DICT);
    assert!(d_len < WKDM_PAGE_BYTES);
    assert_eq!(hub.vm_compressor_wkdm.decompress_page_wkdm_raw(d_id, true).unwrap().0, dict_page);
    hub.vm_compressor_wkdm.decompress_page_wkdm_raw(z_id, true).unwrap();

    // M159: LSI / Symbios `53C895A` (`1000:0012`, VT-d Domain `32`, `/dev/lsi0`) SCRIPTS probe.
    hub.pci_lsi53c895a.attach_pci_presence(
        true,
        7,
        LSI_SCRATCHA_MAGIC,
        LSI53C_DEFAULT_SRAM_BYTES,
        LSI53C_VTD_DOMAIN_ID,
    );
    let hba = hub.pci_lsi53c895a.query_hba_info_raw();
    assert_eq!((hba.vendor_id, hba.device_id, hba.vtd_domain, hba.sram_bytes), (0x1000, 0x0012, 32, 8192));
    assert_eq!(hub.pci_lsi53c895a.submit_scripts_probe_raw(SCSI_OP_INQUIRY), Ok(LSI_SCRATCHA_MAGIC));

    // M160: macOS 15 Sequoia `LaunchConstraints` & `GUARD_TYPE_VIRT_MEMORY` (`v31.0.0` GA).
    hub.launch_constraints_v31.install_launch_rule_raw(0, pid, LC_REQ_ALL_MASK).unwrap();
    assert_eq!(
        hub.launch_constraints_v31.evaluate_launch_lineage_raw(
            pid,
            1,
            1,
            LC_REQ_ALL_MASK,
            LC_REQ_SELF_PLATFORM | LC_REQ_RESP_SIGNED,
        ),
        Ok(())
    );
    hub.launch_constraints_v31.install_vma_guard_raw(pid, 0x2400_0000, 0x2000, 0xBEEF).unwrap();
    assert!(
        hub.launch_constraints_v31
            .format_summary()
            .contains("release=v31.0.0 milestones=160 vtd_domains=32 xnu_bsd_syscalls=455/455")
    );
}

#[test]
fn test_m160_10_phase32_hub_atomic_on_process_exit_teardown() {
    let hub = Phase32Hub::default();
    let (pid_e, pid_k) = (16095u32, 16096u32);

    let (rp_e, _) = hub.mach_reply_sync.allocate_special_reply_port_raw(pid_e, 1, 0x1111, 33, 21).unwrap();
    let (rp_k, _) = hub.mach_reply_sync.allocate_special_reply_port_raw(pid_k, 1, 0x2222, 33, 21).unwrap();

    hub.pktap_mcast
        .update_ssm_group_filter_raw(pid_e, 1, AF_INET_DARWIN, MCAST_INCLUDE, [232, 0, 0, 1, 0, 0, 0, 0], [10, 0, 0, 1, 0, 0, 0, 0])
        .unwrap();
    hub.pktap_mcast
        .update_ssm_group_filter_raw(pid_k, 2, AF_INET_DARWIN, MCAST_INCLUDE, [232, 0, 0, 2, 0, 0, 0, 0], [10, 0, 0, 2, 0, 0, 0, 0])
        .unwrap();

    let dict_p = synthesize_wkdm_dict_page(0x1610);
    let (cs_e, _, _, _) = hub.vm_compressor_wkdm.compress_page_wkdm_raw(pid_e, &dict_p).unwrap();
    let (cs_k, _, _, _) = hub.vm_compressor_wkdm.compress_page_wkdm_raw(pid_k, &dict_p).unwrap();

    hub.launch_constraints_v31.install_launch_rule_raw(0, pid_e, LC_REQ_SELF_PLATFORM).unwrap();
    hub.launch_constraints_v31.install_launch_rule_raw(0, pid_k, LC_REQ_SELF_PLATFORM).unwrap();
    hub.launch_constraints_v31.install_vma_guard_raw(pid_e, 0x3100_0000, 0x1000, 0xAA).unwrap();
    hub.launch_constraints_v31.install_vma_guard_raw(pid_k, 0x3200_0000, 0x1000, 0xBB).unwrap();

    hub.on_process_exit(pid_e);

    assert_eq!(hub.mach_reply_sync.active_special_ports_count(), 1);
    assert_eq!(hub.mach_reply_sync.redeem_strict_reply_raw(rp_e, pid_e, 0x1111), Err(Errno::Enoent));
    assert_eq!(hub.mach_reply_sync.redeem_strict_reply_raw(rp_k, pid_k, 0x2222), Ok(21));

    assert_eq!(hub.pktap_mcast.active_ssm_groups_count(), 1);
    assert_eq!(hub.vm_compressor_wkdm.active_cslots_count(), 1);
    assert_eq!(hub.vm_compressor_wkdm.decompress_page_wkdm_raw(cs_e, false), Err(Errno::Enoent));
    assert_eq!(hub.vm_compressor_wkdm.decompress_page_wkdm_raw(cs_k, true).unwrap().0, dict_p);

    assert_eq!(
        (
            hub.launch_constraints_v31.active_launch_rules_count(),
            hub.launch_constraints_v31.active_vma_guards_count(),
            hub.launch_constraints_v31.installed_rule(pid_e),
            hub.launch_constraints_v31.installed_rule(pid_k),
        ),
        (1, 1, 0, LC_REQ_SELF_PLATFORM)
    );
}
