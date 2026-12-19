//! Stage M135 (`v26.0.0` Major Architecture GA — 135th Milestone & 27 Intel VT-d IOMMU Domains!)
//! — External Host Integration Tests for `HypervisorHvSubsystem` (`/dev/hv`, `HvVmMapWire` 32B /
//! `HvVcpuCreateWire` 8B / `HvVcpuRegWire` 24B Codecs, 48-Bit EPT GPA Alignment & Overlap Guards,
//! Framekernel W^X `HV_MEMORY_WRITE | HV_MEMORY_EXEC` `Eacces` Enforcement, `<= 8` Whitelisted
//! x86_64 vCPUs, `sysctl [1, 216]` `v26.0.0` GA Summary) and End-to-End `Phase27Hub` (`M131..M135`).

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 1).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::hypervisor_hv::*;

#[test]
fn test_m135_01_v26_ga_constants_and_hypervisor_identifiers() {
    assert_eq!(DEV_HV_PATH, "/dev/hv");
    assert_eq!(KERN_HYPERVISOR_HV_V26_SUMMARY_OID, 216);
    assert_eq!(CTL_KERN_HYPERVISOR_HV_V26_SUMMARY, 216);
    assert_eq!(RXNU_V26_RELEASE_TAG, "v26.0.0");
    assert_eq!(RXNU_V26_MILESTONE_COUNT, 135);
    assert_eq!(RXNU_V26_VTD_DOMAINS, 27);
    assert_eq!(RXNU_V26_BSD_SYSCALL_PARITY, 455);
    assert_eq!((HV_MEMORY_READ, HV_MEMORY_WRITE, HV_MEMORY_EXEC, HV_MEMORY_ALL_MASK), (1, 2, 4, 7));
    assert_eq!((HV_PAGE_SIZE, HV_MAX_GPA_LIMIT, HV_MAX_VCPUS_PER_VM), (4096, 1u64 << 48, 8));
    assert_eq!(
        (HV_IOC_VM_CREATE, HV_IOC_VM_MAP, HV_IOC_VCPU_CREATE, HV_IOC_VCPU_REG_RW, HV_IOC_VM_DESTROY),
        (0x8008_4801, 0x8020_4802, 0xC008_4803, 0xC018_4804, 0x2000_4805)
    );
    assert_eq!(HV_SUCCESS, 0);
    assert_eq!(hv_return_from_errno(Errno::Ebusy), HV_BUSY);
    assert_eq!(hv_return_from_errno(Errno::Einval), HV_BAD_ARGUMENT);
    assert_eq!(hv_return_from_errno(Errno::Enomem), HV_NO_RESOURCES);
    assert_eq!(hv_return_from_errno(Errno::Enoent), HV_NO_DEVICE);
    assert_eq!(hv_return_from_errno(Errno::Enotty), HV_UNSUPPORTED);
    assert_eq!(hv_return_from_errno(Errno::Eacces), HV_ERROR);

    let sub = HypervisorHvSubsystem::new();
    assert_eq!(sub.query_capability_raw(HV_CAPABILITY_VCPU_MAX), Ok(8));
    assert_eq!(sub.query_capability_raw(HV_CAPABILITY_ADDRSPACE_MAX), Ok(1));
    assert_eq!(sub.query_capability_raw(99), Err(Errno::Einval));
}

#[test]
fn test_m135_02_hv_vm_map_32b_vcpu_create_8b_and_vcpu_reg_24b_wire_codecs() {
    assert_eq!((HvVmMapWire::SIZE, HV_VM_MAP_WIRE_LEN), (32, 32));
    assert_eq!((HvVcpuCreateWire::SIZE, HV_VCPU_CREATE_WIRE_LEN), (8, 8));
    assert_eq!((HvVcpuRegWire::SIZE, HV_VCPU_REG_WIRE_LEN), (24, 24));

    let map_w = HvVmMapWire::new(0x7000_0000, 0x1000_0000, 0x4000, HV_MEMORY_READ | HV_MEMORY_WRITE);
    let map_b = map_w.encode();
    assert_eq!(map_b.len(), 32);
    assert_eq!(HvVmMapWire::decode(&map_b), Some(map_w));
    assert_eq!(HvVmMapWire::decode(&HvVmMapWire::zeroed().encode()), Some(HvVmMapWire::default()));
    assert_eq!(HvVmMapWire::decode(&map_b[..31]), None);
    assert_eq!(HvVmMapWire::decode(&[]), None);

    let vc_w = HvVcpuCreateWire::new(0, 3);
    let vc_b = vc_w.encode();
    assert_eq!(vc_b.len(), 8);
    assert_eq!(HvVcpuCreateWire::decode(&vc_b), Some(vc_w));
    assert_eq!(
        HvVcpuCreateWire::decode(&HvVcpuCreateWire::zeroed().encode()),
        Some(HvVcpuCreateWire::default())
    );
    assert_eq!(HvVcpuCreateWire::decode(&vc_b[..7]), None);
    assert_eq!(HvVcpuCreateWire::decode(&[]), None);

    let rw_w = HvVcpuRegWire::new_write(2, HV_X86_RIP, 0xFFFF_8000_0010_0000);
    let rw_b = rw_w.encode();
    assert_eq!(rw_b.len(), 24);
    assert_eq!(HvVcpuRegWire::decode(&rw_b), Some(rw_w));
    let rd_w = HvVcpuRegWire::new_read(2, HV_X86_CR0);
    assert_eq!((rd_w.is_write, rd_w.value), (0, 0));
    assert_eq!(HvVcpuRegWire::decode(&rd_w.encode()), Some(rd_w));
    assert_eq!(HvVcpuRegWire::decode(&HvVcpuRegWire::zeroed().encode()), Some(HvVcpuRegWire::default()));
    assert_eq!(HvVcpuRegWire::decode(&rw_b[..23]), None);
    assert_eq!(HvVcpuRegWire::decode(&[]), None);
}

#[test]
fn test_m135_03_vm_create_and_vm_destroy_per_pid_sandbox_lifecycle() {
    let sub = HypervisorHvSubsystem::new();
    let (pid_a, pid_b) = (13503u32, 13504u32);

    assert_eq!(sub.vm_create_raw(pid_a, HV_VM_MAX_FLAGS + 1), Err(Errno::Einval));
    assert_eq!(sub.vm_destroy_raw(pid_a), Err(Errno::Enoent));

    assert_eq!(sub.vm_create_raw(pid_a, HV_VM_DEFAULT), Ok(()));
    assert!(sub.has_vm(pid_a));
    assert_eq!(sub.vm_flags_for_pid(pid_a), Some(0));
    assert_eq!(sub.vm_create_raw(pid_a, HV_VM_DEFAULT), Err(Errno::Ebusy));

    assert_eq!(sub.vm_create_raw(pid_b, 1), Ok(()));
    assert_eq!(sub.vm_flags_for_pid(pid_b), Some(1));
    assert_eq!((sub.active_vms_count(), sub.vm_creates_count()), (2, 2));

    assert_eq!(sub.vm_destroy_raw(pid_a), Ok(()));
    assert!(!sub.has_vm(pid_a));
    assert_eq!(sub.vm_destroy_raw(pid_a), Err(Errno::Enoent));
    assert_eq!((sub.active_vms_count(), sub.vm_destroys_count()), (1, 1));
}

#[test]
fn test_m135_04_vm_map_gpa_alignment_48bit_ceiling_wx_rejection_and_overlap_guard() {
    let sub = HypervisorHvSubsystem::new();
    let pid = 13505u32;

    assert_eq!(sub.vm_map_gpa_raw(pid, 0x1000, 0x1000, 0x1000, HV_MEMORY_READ), Err(Errno::Einval));
    sub.vm_create_raw(pid, HV_VM_DEFAULT).unwrap();

    // Page alignment, zero size, 48-bit GPA ceiling, and invalid permission bits -> `Einval`.
    for (uva, gpa, size, flags) in [
        (0x1000u64, 0x1000u64, 0u64, HV_MEMORY_READ),
        (0x1001, 0x1000, 0x1000, HV_MEMORY_READ),
        (0x1000, 0x1008, 0x1000, HV_MEMORY_READ),
        (0x1000, 0x1000, 0x1800, HV_MEMORY_READ),
        (0x1000, HV_MAX_GPA_LIMIT, 0x1000, HV_MEMORY_READ),
        (0x1000, HV_MAX_GPA_LIMIT - 0x1000, 0x2000, HV_MEMORY_READ),
        (0x1000, 0x1000, 0x1000, 0),
        (0x1000, 0x1000, 0x1000, 0x8),
    ] {
        assert_eq!(sub.vm_map_gpa_raw(pid, uva, gpa, size, flags), Err(Errno::Einval));
    }

    // Strict Framekernel W^X enforcement: `WRITE | EXEC` returns `Eacces` and increments `wx_rejections`.
    assert_eq!(
        sub.vm_map_gpa_raw(pid, 0x4000_0000, 0x1000_0000, 0x2000, HV_MEMORY_WRITE | HV_MEMORY_EXEC),
        Err(Errno::Eacces)
    );
    assert_eq!(
        sub.vm_map_gpa_raw(pid, 0x4000_0000, 0x1000_0000, 0x2000, HV_MEMORY_ALL_MASK),
        Err(Errno::Eacces)
    );
    assert_eq!((sub.wx_rejections_count(), sub.mapped_ept_pages_count()), (2, 0));

    // Disjoint RW (`2` pages) and RX (`1` page) EPT mappings succeed; max valid 48-bit boundary works.
    sub.vm_map_gpa_raw(pid, 0x4000_0000, 0x1000_0000, 0x2000, HV_MEMORY_READ | HV_MEMORY_WRITE)
        .unwrap();
    sub.vm_map_gpa_raw(
        pid,
        0x4000_2000,
        HV_MAX_GPA_LIMIT - 0x1000,
        0x1000,
        HV_MEMORY_READ | HV_MEMORY_EXEC,
    )
    .unwrap();
    assert_eq!((sub.mapped_ept_pages_count(), sub.ept_map_ops_count()), (3, 2));

    // Overlapping GPA intervals fail with `Eexist`.
    for (ov_gpa, ov_sz) in [(0x1000_0000u64, 0x1000u64), (0x1000_1000, 0x2000), (0x0FFF_F000, 0x2000)] {
        assert_eq!(
            sub.vm_map_gpa_raw(pid, 0x5000_0000, ov_gpa, ov_sz, HV_MEMORY_READ),
            Err(Errno::Eexist)
        );
    }
    assert_eq!(sub.mapped_ept_pages_count(), 3);
}

#[test]
fn test_m135_05_vm_unmap_gpa_region_splitting_and_page_reclamation() {
    let sub = HypervisorHvSubsystem::new();
    let pid = 13510u32;

    assert_eq!(sub.vm_unmap_gpa_raw(pid, 0x2000_0000, 0x1000), Err(Errno::Einval));
    sub.vm_create_raw(pid, HV_VM_DEFAULT).unwrap();
    sub.vm_map_gpa_raw(pid, 0x6000_0000, 0x2000_0000, 0x4000, HV_MEMORY_READ | HV_MEMORY_WRITE)
        .unwrap();
    assert_eq!(sub.mapped_ept_pages_count(), 4);

    assert_eq!(sub.vm_unmap_gpa_raw(pid, 0x2000_0800, 0x1000), Err(Errno::Einval));
    assert_eq!(sub.vm_unmap_gpa_raw(pid, 0x9000_0000, 0x1000), Err(Errno::Enoent));

    // Unmapping middle page `[0x2000_1000, 0x2000_2000)` splits into left (`1` page) + right (`2` pages).
    assert_eq!(sub.vm_unmap_gpa_raw(pid, 0x2000_1000, 0x1000), Ok(()));
    assert_eq!(sub.mapped_ept_pages_count(), 3);
    assert_eq!(sub.inspect_vm_mappings(pid).unwrap().len(), 2);
    assert_eq!(sub.vm_unmap_gpa_raw(pid, 0x2000_1000, 0x1000), Err(Errno::Enoent));

    assert_eq!(sub.vm_unmap_gpa_raw(pid, 0x2000_0000, 0x1000), Ok(()));
    assert_eq!(sub.vm_unmap_gpa_raw(pid, 0x2000_2000, 0x2000), Ok(()));
    assert_eq!(sub.mapped_ept_pages_count(), 0);
    assert!(sub.inspect_vm_mappings(pid).unwrap().is_empty());
}

#[test]
fn test_m135_06_vcpu_create_cap_8_and_whitelisted_register_read_write() {
    let sub = HypervisorHvSubsystem::new();
    let pid = 13520u32;

    assert_eq!(sub.vcpu_create_raw(pid), Err(Errno::Einval));
    sub.vm_create_raw(pid, HV_VM_DEFAULT).unwrap();

    for expected_id in 0..(HV_MAX_VCPUS_PER_VM as u32) {
        assert_eq!(sub.vcpu_create_raw(pid), Ok(expected_id));
    }
    assert_eq!(sub.vcpu_create_raw(pid), Err(Errno::Enomem));
    assert_eq!(sub.vcpu_creates_count(), 8);

    // Architectural x86 power-on reset state.
    assert_eq!(sub.vcpu_read_reg_raw(pid, 0, HV_X86_RIP), Ok(HV_X86_RESET_RIP));
    assert_eq!(sub.vcpu_read_reg_raw(pid, 0, HV_X86_RFLAGS), Ok(HV_X86_RESET_RFLAGS));
    assert_eq!(sub.vcpu_read_reg_raw(pid, 0, HV_X86_CR0), Ok(HV_X86_RESET_CR0));

    sub.vcpu_write_reg_raw(pid, 0, HV_X86_RIP, 0x0010_0000).unwrap();
    sub.vcpu_write_reg_raw(pid, 7, HV_X86_RSP, 0x007F_FFF0).unwrap();
    sub.vcpu_write_reg_raw(pid, 7, HV_X86_MAX_REG_ID, 0xCAFE_0135).unwrap();
    assert_eq!(sub.vcpu_read_reg_raw(pid, 0, HV_X86_RIP), Ok(0x0010_0000));
    assert_eq!(sub.vcpu_read_reg_raw(pid, 7, HV_X86_RSP), Ok(0x007F_FFF0));
    assert_eq!(sub.vcpu_read_reg_raw(pid, 7, HV_X86_MAX_REG_ID), Ok(0xCAFE_0135));

    // Out-of-whitelist register ID (`> 31`) or invalid `vcpu_id` (`>= 8`) returns `Einval`.
    assert_eq!(sub.vcpu_write_reg_raw(pid, 0, HV_X86_MAX_REG_ID + 1, 1), Err(Errno::Einval));
    assert_eq!(sub.vcpu_read_reg_raw(pid, 0, HV_X86_MAX_REG_ID + 1), Err(Errno::Einval));
    assert_eq!(sub.vcpu_read_reg_raw(pid, 8, HV_X86_RIP), Err(Errno::Einval));
}
