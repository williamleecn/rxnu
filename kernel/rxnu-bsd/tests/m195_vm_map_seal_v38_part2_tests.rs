#![forbid(unsafe_code)]

//! Stage M195 (`v38.0.0` Major Architecture GA) — External Host Integration Tests for
//! `VmMapSealV38Subsystem` Ownership/Tamper Traps, Validation, 64-Region Cap & Exit Reaping,
//! `/dev/vmmapseal` User-VA `ioctl`s, and `Phase39Hub` Aggregation (Part 2: `07..11`).

use std::sync::atomic::Ordering;
use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::phase39_hub::Phase39Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_map_seal_v38::*;
use rxnu_mach::vm::VmProt;

const VALID_VMA_BASE: u64 = 0x0000_0001_2000_0000;
const VALID_VMA_LEN: u64 = 0x0000_0000_0000_4000;

#[test]
fn test_m195_07_cross_pid_ownership_root_override_unknown_handle_and_seal_tag_tamper_traps() {
    let sub = VmMapSealV38Subsystem::new();
    let (owner_pid, attacker_pid) = (19508u32, 19999u32);

    let (handle, tag, _) = sub
        .seal_region_raw(
            owner_pid,
            VMSEAL_FLAG_PERMANENT_MAPPING | VMSEAL_FLAG_WX_STRICT_ENFORCE,
            VMSEAL_PROT_READ | VMSEAL_PROT_WRITE,
            VALID_VMA_BASE,
            VALID_VMA_LEN,
        )
        .unwrap();

    // 1. Unknown seal_handle, 2. cross-PID non-root caller, 3. forged userland seal_tag -> Eperm + 3 traps.
    assert_eq!(
        sub.audit_mutation_raw(
            owner_pid, 501, VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_READ, 0x564D_0038_0000_9999, tag, VALID_VMA_BASE,
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.audit_mutation_raw(
            attacker_pid, 502, VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_READ, handle, tag, VALID_VMA_BASE,
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.audit_mutation_raw(
            owner_pid, 501, VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_READ, handle, tag ^ 0x1, VALID_VMA_BASE,
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.vma_seal_guard_traps_count(), 3);

    // 4. Root (caller_euid == 0) cross-PID downgrade RW -> R with authentic seal_tag succeeds!
    assert_eq!(
        sub.audit_mutation_raw(1, 0, VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_READ, handle, tag, VALID_VMA_BASE),
        Ok(3)
    );
    assert_eq!(sub.valid_narrowings_count(), 1);

    // 5. In-kernel seal_tag corruption caught by constant-time SipHash-2-4 recomputation (trap 4).
    assert!(sub.corrupt_live_seal_tag_for_audit(handle, tag ^ 0x40));
    assert_eq!(
        sub.audit_mutation_raw(
            owner_pid, 501, VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_NONE, handle, tag, VALID_VMA_BASE,
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.vma_seal_guard_traps_count(), 4);
}

#[test]
fn test_m195_08_parameter_validation_einval_bounds_overflow_and_unknown_ioctl_enotty() {
    let sub = VmMapSealV38Subsystem::new();
    let pid = 19509u32;

    let invalid_seals = [
        (0u32, 0x01u32, 0x01u32, VALID_VMA_BASE, VALID_VMA_LEN),
        (pid, 0x00, 0x01, VALID_VMA_BASE, VALID_VMA_LEN),
        (pid, 0x10, 0x01, VALID_VMA_BASE, VALID_VMA_LEN),
        (pid, 0x01, 0x08, VALID_VMA_BASE, VALID_VMA_LEN),
        (pid, 0x01, 0x01, 0x0000, VALID_VMA_LEN),
        (pid, 0x01, 0x01, VALID_VMA_BASE | 0x100, VALID_VMA_LEN),
        (pid, 0x01, 0x01, VALID_VMA_BASE, 0x0000),
        (pid, 0x01, 0x01, VALID_VMA_BASE, 0x1800),
        (pid, 0x01, 0x01, USER_VMA_UPPER_LIMIT, 0x1000),
        (pid, 0x01, 0x01, USER_VMA_UPPER_LIMIT - 0x1000, 0x2000),
        (pid, 0x01, 0x01, 0xFFFF_FFFF_FFFF_F000, 0x2000),
    ];
    for (cpid, flags, prot, base, len) in invalid_seals {
        assert_eq!(sub.seal_region_raw(cpid, flags, prot, base, len), Err(Errno::Einval));
    }
    assert!(sub.seal_region_raw(pid, 0x01, 0x01, USER_VMA_UPPER_LIMIT - 0x1000, 0x1000).is_ok());

    for (bad_op, bad_prot) in [(0u32, 1u32), (4u32, 1u32), (1u32, 8u32), (1u32, 0xFFu32)] {
        assert_eq!(sub.audit_mutation_raw(pid, 501, bad_op, bad_prot, 1, 1, VALID_VMA_BASE), Err(Errno::Einval));
    }

    assert_eq!(sub.ioctl(pid, 501, VMSEAL_IOC_SEAL_REGION, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(pid, 501, VMSEAL_IOC_AUDIT_MUTATION, &mut [0u8; 39]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(pid, 501, 0xDEAD_BEEF, &mut [0u8; 48]), Err(Errno::Enotty));
    assert_eq!(sub.vma_seal_guard_traps_count(), 0);
}

#[test]
fn test_m195_09_max_64_sealed_regions_enomem_and_on_process_exit_reaping() {
    let sub = VmMapSealV38Subsystem::new();
    let (pid_a, pid_b) = (19510u32, 19511u32);

    for i in 0..32usize {
        let base = VALID_VMA_BASE + ((i as u64) * 0x4000);
        sub.seal_region_raw(pid_a, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, base, 0x2000).unwrap();
        sub.seal_region_raw(pid_b, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, base, 0x2000).unwrap();
    }
    assert_eq!(sub.sealed_regions_count(), VMSEAL_MAX_REGIONS);

    assert_eq!(
        sub.seal_region_raw(pid_a, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, VALID_VMA_BASE + 0x100_0000, 0x1000),
        Err(Errno::Enomem)
    );
    assert_eq!(sub.vma_seal_guard_traps_count(), 0);

    sub.on_process_exit(0);
    assert_eq!(sub.sealed_regions_count(), 64);
    sub.on_process_exit(pid_a);
    assert_eq!(sub.sealed_regions_count(), 32);
    assert!(sub.snapshot_sealed_regions().iter().all(|r| r.owner_pid == pid_b));

    let (h65, _, count) = sub
        .seal_region_raw(pid_a, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, VALID_VMA_BASE + 0x100_0000, 0x1000)
        .unwrap();
    assert_eq!((h65, count), (0x564D_0038_0000_0041, 33));
}

#[test]
fn test_m195_10_global_subsystem_dev_vmmapseal_user_vm_ioctl_read_at_and_v38_summary() {
    GLOBAL_VM_MAP_SEAL_V38.reset_for_test();
    assert_eq!(
        GLOBAL_VM_MAP_SEAL_V38.format_sysctl_summary(),
        "release=v38.0.0 milestones=195 vtd_domains=39 xnu_bsd_syscalls=455/455 sealed_regions=0 seals_applied=0 valid_narrowings=0 vma_seal_guard_traps=0"
    );

    let sub = VmMapSealV38Subsystem::default();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(19512, 501, Arc::clone(&vfs), false);
    assert_eq!(proc.euid.load(Ordering::Relaxed), 501);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6500_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_vmmapseal(VMSEAL_IOC_SEAL_REGION, 0, &proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_vmmapseal(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    let seal_req = VmMapRegionSealWire::new_seal(
        VMSEAL_FLAG_PERMANENT_MAPPING | VMSEAL_FLAG_WX_STRICT_ENFORCE,
        VMSEAL_PROT_READ | VMSEAL_PROT_WRITE,
        VALID_VMA_BASE,
        VALID_VMA_LEN,
    );
    proc.task.vm.lock().write_user_bytes(va, &seal_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmmapseal(VMSEAL_IOC_SEAL_REGION, va, &proc), Ok(0));
    let seal_resp = VmMapRegionSealWire::decode(
        &proc.task.vm.lock().read_user_bytes(va, VMMAP_REGION_SEAL_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((seal_resp.out_seal_handle, seal_resp.out_sealed_regions), (0x564D_0038_0000_0001, 1));
    assert_ne!(seal_resp.out_seal_tag, 0);

    let audit_ok = VmMapMutationAuditWire::new_audit(
        VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_READ, seal_resp.out_seal_handle, seal_resp.out_seal_tag, VALID_VMA_BASE,
    );
    proc.task.vm.lock().write_user_bytes(va + 0x80, &audit_ok.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmmapseal(VMSEAL_IOC_AUDIT_MUTATION, va + 0x80, &proc), Ok(0));
    let audit_ok_resp = VmMapMutationAuditWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x80, VMMAP_MUTATION_AUDIT_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((audit_ok_resp.out_allowed, audit_ok_resp.out_seal_traps), (1, 0));

    let audit_trap = VmMapMutationAuditWire::new_audit(
        VMSEAL_OP_UNMAP_DEALLOCATE, 0, seal_resp.out_seal_handle, seal_resp.out_seal_tag, VALID_VMA_BASE,
    );
    proc.task.vm.lock().write_user_bytes(va + 0x100, &audit_trap.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmmapseal(VMSEAL_IOC_AUDIT_MUTATION, va + 0x100, &proc), Err(Errno::Eperm));
    let audit_trap_resp = VmMapMutationAuditWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x100, VMMAP_MUTATION_AUDIT_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((audit_trap_resp.out_allowed, audit_trap_resp.out_seal_traps), (0, 1));

    let expected_summary = "release=v38.0.0 milestones=195 vtd_domains=39 xnu_bsd_syscalls=455/455 sealed_regions=1 seals_applied=1 valid_narrowings=1 vma_seal_guard_traps=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(expected_summary));

    let mut read_buf = [0u8; 256];
    let n = sub.read_at(0, &mut read_buf).unwrap();
    assert_eq!(&read_buf[..n], sub.format_status().as_bytes());
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n, &mut read_buf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "release=v38.0.0 milestones=195 vtd_domains=39 xnu_bsd_syscalls=455/455 sealed_regions=0 seals_applied=0 valid_narrowings=0 vma_seal_guard_traps=0"
    );
}

#[test]
fn test_m195_11_phase39_hub_aggregation_and_on_process_exit_forwarding() {
    let hub = Phase39Hub::default();
    let _ = (
        &hub.mach_kqueue_port_filt,
        &hub.net_tcp_bbr_v3,
        &hub.iokit_workloop_gate,
        &hub.pci_mptsas,
        &hub.vm_map_seal_v38,
    );

    let (pid_exit, pid_keep) = (19520u32, 19521u32);
    hub.vm_map_seal_v38
        .seal_region_raw(pid_exit, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, VALID_VMA_BASE, VALID_VMA_LEN)
        .unwrap();
    hub.vm_map_seal_v38
        .seal_region_raw(pid_keep, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, VALID_VMA_BASE, VALID_VMA_LEN)
        .unwrap();
    assert_eq!(hub.vm_map_seal_v38.sealed_regions_count(), 2);

    hub.on_process_exit(pid_exit);
    assert_eq!(hub.vm_map_seal_v38.sealed_regions_count(), 1);
    assert!(
        hub.vm_map_seal_v38
            .format_sysctl_summary()
            .contains("release=v38.0.0 milestones=195 vtd_domains=39 xnu_bsd_syscalls=455/455")
    );
}
