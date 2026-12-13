//! Stage M165 (`v32.0.0` 165-Milestone & 33 Intel VT-d IOMMU Domains Major Architecture GA!)
//! — External Host Integration Tests for `RunningBoardV32Subsystem` (`/dev/runningboard`,
//! `RbsAssertionWire` `24B` & `EntitlementSealWire` `16B` Codecs, Originator-Owned `RBSAssertion`
//! Role Promotion & Baseline Fallback, Dynamic Entitlement Accumulation & Irreversible Domain
//! Seal Enforcement, `/dev/runningboard` `ioctl`s, `sysctl [1, 246]` `v32.0.0` GA Summary) and
//! End-to-End `Phase33Hub` (`M161..M165`) Integration & Atomic `on_process_exit` Teardown.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::l4s_kev_net::{
    DUALQ_QUEUE_L4S, KEV_DL_LINK_ON, KEV_DL_SUBCLASS, KEV_NETWORK_CLASS, L4S_ECN_CE, L4S_ECN_ECT1,
    L4S_SHALLOW_THRESHOLD_NS,
};
use rxnu_bsd::mach_service_label::{
    SERVICE_CONN_PORT_BASE, SERVICE_LABEL_PORT_BASE, SPL_FLAG_XPC_STRICT_CONN,
};
use rxnu_bsd::pci_rocker::{
    ROCKER_BOGUS_MAGIC, ROCKER_CMD_OF_DPA_FLOW_ADD, ROCKER_DEFAULT_PHYS_PORTS,
    ROCKER_DEFAULT_SWITCH_ID, ROCKER_VTD_DOMAIN_ID,
};
use rxnu_bsd::phase33_hub::Phase33Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::runningboard_v32::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_deferred_reclaim::{VM_RECLAIM_BEHAVIOR_DEALLOCATE, VM_RECLAIM_PAGE_SIZE};
use rxnu_mach::vm::VmProt;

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

#[test]
fn test_m165_07_ioctl_dev_runningboard_assertions_and_entitlement_seal() {
    let sub = RunningBoardV32Subsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(16540, 501, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5E00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [RBS_IOC_ASSERTION, RBS_IOC_ENTITLEMENT_SEAL] {
        assert_eq!(sub.ioctl_dev_runningboard(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_runningboard(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    let mut bad_rbs = RbsAssertionWire::zeroed();
    bad_rbs.op = 99;
    proc.task.vm.lock().write_user_bytes(va, &bad_rbs.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_runningboard(RBS_IOC_ASSERTION, va, &proc), Err(Errno::Einval));

    let acq = RbsAssertionWire::new_acquire(0, RBS_ROLE_USER_INTERACTIVE_FOCAL, RBS_GRANT_ALL_MASK);
    proc.task.vm.lock().write_user_bytes(va, &acq.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_runningboard(RBS_IOC_ASSERTION, va, &proc), Ok(0));
    let acq_out = RbsAssertionWire::decode(
        &proc.task.vm.lock().read_user_bytes(va, RBS_ASSERTION_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (acq_out.target_pid, acq_out.assertion_id, acq_out.out_effective_role),
        (proc.pid, 1, u32::from(RBS_ROLE_USER_INTERACTIVE_FOCAL))
    );

    let inv = RbsAssertionWire::new_invalidate(proc.pid, acq_out.assertion_id);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &inv.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_runningboard(RBS_IOC_ASSERTION, va + 0x40, &proc), Ok(0));
    let inv_out = RbsAssertionWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x40, RBS_ASSERTION_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(inv_out.out_effective_role, u32::from(RBS_ROLE_BACKGROUND));

    let mut bad_ent = EntitlementSealWire::zeroed();
    bad_ent.op = 99;
    proc.task.vm.lock().write_user_bytes(va + 0x80, &bad_ent.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_runningboard(RBS_IOC_ENTITLEMENT_SEAL, va + 0x80, &proc), Err(Errno::Einval));

    let grant = EntitlementSealWire::new_grant(0, ENT_SEAL_DYNAMIC_ALLOW_JIT);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &grant.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_runningboard(RBS_IOC_ENTITLEMENT_SEAL, va + 0x80, &proc), Ok(0));
    let grant_out = EntitlementSealWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x80, ENTITLEMENT_SEAL_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (grant_out.target_pid, grant_out.entitlement_mask, grant_out.out_sealed),
        (proc.pid, ENT_SEAL_DYNAMIC_ALLOW_JIT, ENT_SEAL_UNSEALED)
    );

    let seal = EntitlementSealWire::new_seal(0);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &seal.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_runningboard(RBS_IOC_ENTITLEMENT_SEAL, va + 0x80, &proc), Ok(0));
    let seal_out = EntitlementSealWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x80, ENTITLEMENT_SEAL_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((seal_out.entitlement_mask, seal_out.out_sealed), (ENT_SEAL_DYNAMIC_ALLOW_JIT, ENT_SEAL_IRREVERSIBLE));

    let post_seal = EntitlementSealWire::new_grant(0, ENT_SEAL_DYNAMIC_HYPERVISOR);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &post_seal.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_runningboard(RBS_IOC_ENTITLEMENT_SEAL, va + 0x80, &proc), Err(Errno::Eperm));
    assert_eq!(sub.seal_violations_count(), 1);
}

#[test]
fn test_m165_08_read_at_poll_readiness_and_format_summary_v32_ga() {
    let sub = RunningBoardV32Subsystem::default();
    assert_eq!(
        sub.format_summary(),
        "release=v32.0.0 milestones=165 vtd_domains=33 xnu_bsd_syscalls=455/455 active_asserts=0 acquired=0 sealed=0 seal_violations=0"
    );

    sub.acquire_rbs_assertion_raw(16580, 16580, RBS_ROLE_USER_INTERACTIVE_FOCAL, RBS_GRANT_ALL_MASK)
        .unwrap();
    sub.seal_entitlement_domain_raw(16580).unwrap();
    assert_eq!(sub.grant_dynamic_entitlement_raw(16580, ENT_SEAL_DYNAMIC_ALLOW_JIT), Err(Errno::Eperm));

    let expected =
        "release=v32.0.0 milestones=165 vtd_domains=33 xnu_bsd_syscalls=455/455 active_asserts=1 acquired=1 sealed=1 seal_violations=1";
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
fn test_m165_09_phase33_hub_end_to_end_m161_through_m165_integration() {
    let hub = Phase33Hub::new();
    let pid = 16590u32;

    // M161: Darwin Mach Service Port Anti-Spoofing Label (`IKOT_LABELH`) & `MIG 3237` verify.
    let sport = hub
        .mach_service_label
        .create_labeled_service_port_raw(501, pid, 2, SPL_FLAG_XPC_STRICT_CONN, "com.rxnu.rbs")
        .unwrap();
    assert!(sport >= SERVICE_LABEL_PORT_BASE);
    let cport = hub.mach_service_label.derive_connection_port_raw(pid, sport, 0x33).unwrap();
    assert!(cport >= SERVICE_CONN_PORT_BASE);
    assert_eq!(hub.mach_service_label.verify_connection_for_service_raw(sport, cport), Ok(0x33));

    // M162: Darwin `L4S` DualQ Coupled AQM (`ECT(1)` 1 ms shallow threshold) & `KEV_NETWORK_CLASS`.
    assert_eq!(
        hub.l4s_kev_net.evaluate_dualq_packet_raw(0x1650_0162, 1200, L4S_ECN_ECT1, L4S_SHALLOW_THRESHOLD_NS + 500_000),
        Ok((DUALQ_QUEUE_L4S, L4S_ECN_CE, false, 1))
    );
    assert_eq!(
        hub.l4s_kev_net.post_kev_network_event_raw(0, KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, 0),
        Ok(1)
    );
    assert_eq!(
        hub.l4s_kev_net.dequeue_kev_network_event_raw(),
        Some((KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, 0))
    );

    // M163: Mach `#551 mach_vm_deferred_reclamation` shared ring batch VM reclamation.
    let ring_id = hub.vm_deferred_reclaim.init_reclaim_ring_raw(pid, 0x3000_0000, 16).unwrap();
    assert_eq!(
        hub.vm_deferred_reclaim.stage_reclaim_entry_raw(
            pid,
            ring_id,
            0x3100_0000,
            4 * VM_RECLAIM_PAGE_SIZE,
            VM_RECLAIM_BEHAVIOR_DEALLOCATE,
        ),
        Ok(1)
    );
    assert_eq!(hub.vm_deferred_reclaim.flush_reclaim_ring_raw(pid, ring_id, 0), Ok(4));

    // M164: QEMU `Rocker` Hardware OF-DPA 10GbE OpenFlow Switch (`1b36:0006`, VT-d Domain `33`).
    hub.pci_rocker.attach_pci_presence(
        true,
        ROCKER_BOGUS_MAGIC,
        ROCKER_DEFAULT_SWITCH_ID,
        ROCKER_DEFAULT_PHYS_PORTS,
        ROCKER_VTD_DOMAIN_ID,
    );
    let sw = hub.pci_rocker.query_switch_info_raw();
    assert_eq!((sw.vendor_id, sw.device_id, sw.vtd_domain, sw.phys_ports), (0x1b36, 0x0006, 33, 4));
    assert_eq!(hub.pci_rocker.submit_ofdpa_probe_raw(ROCKER_CMD_OF_DPA_FLOW_ADD), Ok(ROCKER_BOGUS_MAGIC));

    // M165: Darwin 24.2 `RunningBoard` & Entitlement Domain Irreversible Seal (`v32.0.0` GA).
    let (_, eff) = hub
        .runningboard_v32
        .acquire_rbs_assertion_raw(pid, pid, RBS_ROLE_USER_INTERACTIVE_FOCAL, RBS_GRANT_ALL_MASK)
        .unwrap();
    assert_eq!(eff, RBS_ROLE_USER_INTERACTIVE_FOCAL);
    hub.runningboard_v32.grant_dynamic_entitlement_raw(pid, ENT_SEAL_DYNAMIC_ALLOW_JIT).unwrap();
    hub.runningboard_v32.seal_entitlement_domain_raw(pid).unwrap();
    assert!(
        hub.runningboard_v32
            .format_summary()
            .contains("release=v32.0.0 milestones=165 vtd_domains=33 xnu_bsd_syscalls=455/455")
    );
}

#[test]
fn test_m165_10_phase33_hub_atomic_on_process_exit_teardown() {
    let hub = Phase33Hub::default();
    let (pid_e, pid_k) = (16595u32, 16596u32);

    let sp_e = hub.mach_service_label.create_labeled_service_port_raw(501, pid_e, 2, 0, "com.rxnu.exit").unwrap();
    let cp_e = hub.mach_service_label.derive_connection_port_raw(pid_e, sp_e, 11).unwrap();
    let sp_k = hub.mach_service_label.create_labeled_service_port_raw(501, pid_k, 2, 0, "com.rxnu.keep").unwrap();
    let cp_k = hub.mach_service_label.derive_connection_port_raw(pid_k, sp_k, 22).unwrap();

    let ring_e = hub.vm_deferred_reclaim.init_reclaim_ring_raw(pid_e, 0x3200_0000, 8).unwrap();
    let ring_k = hub.vm_deferred_reclaim.init_reclaim_ring_raw(pid_k, 0x3300_0000, 8).unwrap();
    hub.vm_deferred_reclaim
        .stage_reclaim_entry_raw(pid_e, ring_e, 0x3210_0000, 0x2000, VM_RECLAIM_BEHAVIOR_DEALLOCATE)
        .unwrap();
    hub.vm_deferred_reclaim
        .stage_reclaim_entry_raw(pid_k, ring_k, 0x3310_0000, 0x3000, VM_RECLAIM_BEHAVIOR_DEALLOCATE)
        .unwrap();

    hub.runningboard_v32.acquire_rbs_assertion_raw(pid_e, pid_e, RBS_ROLE_NON_FOCAL, RBS_GRANT_GPU_ACCESS).unwrap();
    hub.runningboard_v32.acquire_rbs_assertion_raw(pid_k, pid_k, RBS_ROLE_UTILITY, RBS_GRANT_CPU_UNTHROTTLED).unwrap();
    hub.runningboard_v32.seal_entitlement_domain_raw(pid_e).unwrap();
    hub.runningboard_v32.seal_entitlement_domain_raw(pid_k).unwrap();

    hub.on_process_exit(pid_e);

    assert_eq!(hub.mach_service_label.active_service_labels_count(), 1);
    assert_eq!(hub.mach_service_label.verify_connection_for_service_raw(sp_e, cp_e), Err(Errno::Eperm));
    assert_eq!(hub.mach_service_label.verify_connection_for_service_raw(sp_k, cp_k), Ok(22));

    assert_eq!(hub.vm_deferred_reclaim.active_rings_count(), 1);
    assert_eq!(hub.vm_deferred_reclaim.flush_reclaim_ring_raw(pid_e, ring_e, 0), Err(Errno::Enoent));
    assert_eq!(hub.vm_deferred_reclaim.flush_reclaim_ring_raw(pid_k, ring_k, 0), Ok(3));

    assert_eq!(
        (
            hub.runningboard_v32.active_assertions_count(),
            hub.runningboard_v32.is_entitlement_domain_sealed(pid_e),
            hub.runningboard_v32.is_entitlement_domain_sealed(pid_k),
        ),
        (1, false, true)
    );
}
