//! Stage M135 (`v26.0.0` Major Architecture GA — 135th Milestone & 27 Intel VT-d IOMMU Domains!)
//! — External Host Integration Tests for `HypervisorHvSubsystem` (`/dev/hv`, `HvVmMapWire` 32B /
//! `HvVcpuCreateWire` 8B / `HvVcpuRegWire` 24B Codecs, 48-Bit EPT GPA Alignment & Overlap Guards,
//! Framekernel W^X `HV_MEMORY_WRITE | HV_MEMORY_EXEC` `Eacces` Enforcement, `<= 8` Whitelisted
//! x86_64 vCPUs, `sysctl [1, 216]` `v26.0.0` GA Summary) and End-to-End `Phase27Hub` (`M131..M135`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::hypervisor_hv::*;
use rxnu_bsd::mach_corpse_kcdata::{
    EXCEPTION_STATE_IDENTITY, EXC_CORPSE_NOTIFY, EXC_MASK_CORPSE_NOTIFY,
    KCDATA_BUFFER_BEGIN_CORPSE, MACH_EXCEPTION_CODES, X86_THREAD_STATE64_FLAVOR,
};
use rxnu_bsd::pci_vmxnet3::{VMXNET3_DEFAULT_MAC, VMXNET3_SPEED_10GBE_MBPS, VMXNET3_VTD_DOMAIN_ID};
use rxnu_bsd::phase27_hub::Phase27Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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

#[test]
fn test_m135_07_ioctl_dev_hv_end_to_end_user_vm_dispatch() {
    let sub = HypervisorHvSubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(13530, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5800_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [HV_IOC_VM_CREATE, HV_IOC_VM_MAP, HV_IOC_VCPU_CREATE, HV_IOC_VCPU_REG_RW] {
        assert_eq!(sub.ioctl_dev_hv(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_hv(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    proc.task.vm.lock().write_user_bytes(va, &HV_VM_DEFAULT.to_le_bytes()).unwrap();
    assert_eq!(sub.ioctl_dev_hv(HV_IOC_VM_CREATE, va, &proc), Ok(0));
    assert!(sub.has_vm(proc.pid));

    // W^X rejection via `HV_IOC_VM_MAP`, followed by valid 2-page RW mapping.
    let wx_map = HvVmMapWire::new(va, 0x1000_0000, 0x2000, HV_MEMORY_WRITE | HV_MEMORY_EXEC);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &wx_map.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_hv(HV_IOC_VM_MAP, va + 0x40, &proc), Err(Errno::Eacces));
    assert_eq!(sub.wx_rejections_count(), 1);

    let ok_map = HvVmMapWire::new(va, 0x1000_0000, 0x2000, HV_MEMORY_READ | HV_MEMORY_WRITE);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &ok_map.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_hv(HV_IOC_VM_MAP, va + 0x40, &proc), Ok(0));

    let vc_req = HvVcpuCreateWire::new(0, 99);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &vc_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_hv(HV_IOC_VCPU_CREATE, va + 0x80, &proc), Ok(0));
    let vc_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0x80, HV_VCPU_CREATE_WIRE_LEN).unwrap()
    };
    assert_eq!(HvVcpuCreateWire::decode(&vc_raw), Some(HvVcpuCreateWire::new(0, 0)));

    let reg_wr = HvVcpuRegWire::new_write(0, HV_X86_RIP, 0x2600_0135);
    proc.task.vm.lock().write_user_bytes(va + 0xC0, &reg_wr.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_hv(HV_IOC_VCPU_REG_RW, va + 0xC0, &proc), Ok(0));

    let reg_rd = HvVcpuRegWire::new_read(0, HV_X86_RIP);
    proc.task.vm.lock().write_user_bytes(va + 0xE0, &reg_rd.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_hv(HV_IOC_VCPU_REG_RW, va + 0xE0, &proc), Ok(0));
    let reg_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0xE0, HV_VCPU_REG_WIRE_LEN).unwrap()
    };
    assert_eq!(HvVcpuRegWire::decode(&reg_raw).unwrap().value, 0x2600_0135);

    assert_eq!(sub.ioctl_dev_hv(HV_IOC_VM_DESTROY, 0, &proc), Ok(0));
    assert!(!sub.has_vm(proc.pid));
    assert_eq!(sub.mapped_ept_pages_count(), 0);
}

#[test]
fn test_m135_08_hypervisor_hv_read_at_on_process_exit_and_format_summary() {
    let sub = HypervisorHvSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "release=v26.0.0 milestones=135 vtd_domains=27 xnu_bsd_syscalls=455/455 active_vms=0 ept_pages=0 vm_creates=0 ept_maps=0 wx_rejects=0 vcpu_creates=0 vcpu_reg_ops=0"
    );

    let (pid_exit, pid_keep) = (13580u32, 13581u32);
    sub.vm_create_raw(pid_exit, HV_VM_DEFAULT).unwrap();
    sub.vm_map_gpa_raw(pid_exit, 0x1000, 0x1000_0000, 0x3000, HV_MEMORY_READ).unwrap();
    assert_eq!(
        sub.vm_map_gpa_raw(pid_exit, 0x1000, 0x2000_0000, 0x1000, HV_MEMORY_WRITE | HV_MEMORY_EXEC),
        Err(Errno::Eacces)
    );

    sub.vm_create_raw(pid_keep, HV_VM_DEFAULT).unwrap();
    sub.vm_map_gpa_raw(pid_keep, 0x2000, 0x3000_0000, 0x2000, HV_MEMORY_READ | HV_MEMORY_EXEC)
        .unwrap();
    let vcpu = sub.vcpu_create_raw(pid_keep).unwrap();
    sub.vcpu_write_reg_raw(pid_keep, vcpu, HV_X86_RAX, 26).unwrap();
    assert_eq!(sub.vcpu_read_reg_raw(pid_keep, vcpu, HV_X86_RAX), Ok(26));

    sub.on_process_exit(pid_exit);
    assert!(!sub.has_vm(pid_exit));
    assert!(sub.has_vm(pid_keep));

    let expected =
        "release=v26.0.0 milestones=135 vtd_domains=27 xnu_bsd_syscalls=455/455 active_vms=1 ept_pages=2 vm_creates=2 ept_maps=2 wx_rejects=1 vcpu_creates=1 vcpu_reg_ops=2";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let mut snap_buf = [0u8; 256];
    let n = sub.read_at(0, &mut snap_buf).unwrap();
    assert_eq!(&snap_buf[..n], format!("{expected}\n").as_bytes());
    assert_eq!(sub.poll_readiness(), (expected.len() + 1, true));
}

#[test]
fn test_m135_09_phase27_hub_end_to_end_m131_through_m135_integration() {
    let hub = Phase27Hub::new();
    let (pid, daemon_pid) = (13590u32, 13591u32);

    // 1. Stage M131 `mach_corpse_kcdata`: 64-bit exception port + `0x59A2_5803` KCData corpse snapshot.
    hub.mach_corpse_kcdata
        .set_exception_ports_raw(
            pid,
            EXC_MASK_CORPSE_NOTIFY,
            0x7131,
            EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES,
            X86_THREAD_STATE64_FLAVOR,
        )
        .unwrap();
    assert_eq!(
        hub.mach_corpse_kcdata.lookup_exception_port_for_type(pid, EXC_CORPSE_NOTIFY),
        Some((0x7131, EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES, X86_THREAD_STATE64_FLAVOR))
    );
    let (cid, blob) = hub
        .mach_corpse_kcdata
        .generate_corpse_kcdata_raw(pid, "rxnu26ctl", 11, 0x1000_0131, 0x7FFF_F000)
        .unwrap();
    assert_eq!(u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]), KCDATA_BUFFER_BEGIN_CORPSE);
    assert_eq!(hub.mach_corpse_kcdata.read_corpse_kcdata_raw(cid).unwrap(), blob);
    hub.mach_corpse_kcdata.reap_corpse_raw(cid).unwrap();

    // 2. Stage M132 `dlil_bridge_vlan`: `bridge0` L2 MAC learning, IEEE `802.1Q` VLAN, & `feth0<->feth1`.
    hub.dlil_bridge_vlan.create_bridge_raw(0, 0).unwrap();
    assert_eq!(hub.dlil_bridge_vlan.bridge_add_member_raw(0, 1), Ok(1));
    assert_eq!(hub.dlil_bridge_vlan.bridge_add_member_raw(0, 2), Ok(2));
    let (mac_a, mac_b) = ([0x02, 0, 0, 0, 1, 1], [0x02, 0, 0, 0, 2, 2]);
    assert_eq!(hub.dlil_bridge_vlan.bridge_forward_frame_raw(0, 1, mac_a, mac_b, 64), Ok(1 << 2));
    assert_eq!(hub.dlil_bridge_vlan.bridge_forward_frame_raw(0, 2, mac_b, mac_a, 64), Ok(1 << 1));
    let tagged = hub.dlil_bridge_vlan.push_vlan_8021q_tag_raw(&[0xAA; 18], 100, 5).unwrap();
    assert_eq!(hub.dlil_bridge_vlan.pop_vlan_8021q_tag_raw(&tagged).unwrap().0, 100);
    hub.dlil_bridge_vlan.pair_feth_peers_raw(0, 1).unwrap();
    assert_eq!(hub.dlil_bridge_vlan.feth_peer_of(0), Some(1));

    // 3. Stage M133 `atm_bank_voucher`: `aid_t` trace, `Bank` originator billing, & daemon boost.
    let aid = hub.atm_bank_voucher.create_atm_activity_raw(pid, 4).unwrap();
    let vid = hub.atm_bank_voucher.create_bank_voucher_raw(pid, daemon_pid, 501, aid).unwrap();
    assert_eq!(
        hub.atm_bank_voucher.donate_importance_and_charge_raw(vid, daemon_pid, 500_000),
        Ok((1, 500_000))
    );
    assert_eq!(hub.atm_bank_voucher.billed_cpu_ns_for_originator(pid), 500_000);
    assert_eq!(hub.atm_bank_voucher.billed_cpu_ns_for_originator(daemon_pid), 0);
    assert_eq!(hub.atm_bank_voucher.drop_importance_boost_raw(daemon_pid), Ok(0));

    // 4. Stage M134 `pci_vmxnet3`: VT-d Domain `27` VMware `vmxnet3` (`15ad:07b0`) `10GbE` probe.
    hub.pci_vmxnet3
        .attach_pci_presence(true, 1, VMXNET3_DEFAULT_MAC, true, VMXNET3_SPEED_10GBE_MBPS, VMXNET3_VTD_DOMAIN_ID);
    let nic = hub.pci_vmxnet3.query_nic_info_raw();
    assert_eq!((nic.vendor_id, nic.device_id, nic.vtd_domain, nic.speed_mbps), (0x15AD, 0x07B0, 27, 10_000));
    assert_eq!(hub.pci_vmxnet3.transmit_eth_frame_raw(&[0x55; 64]), Ok(64));

    // 5. Stage M135 `hypervisor_hv`: `/dev/hv` W^X EPT sandbox, vCPU registers, & `v26.0.0` GA summary.
    hub.hypervisor_hv.vm_create_raw(pid, HV_VM_DEFAULT).unwrap();
    assert_eq!(
        hub.hypervisor_hv.vm_map_gpa_raw(pid, 0x1000, 0x1000_0000, 0x1000, HV_MEMORY_WRITE | HV_MEMORY_EXEC),
        Err(Errno::Eacces)
    );
    hub.hypervisor_hv
        .vm_map_gpa_raw(pid, 0x1000, 0x1000_0000, 0x2000, HV_MEMORY_READ | HV_MEMORY_WRITE)
        .unwrap();
    let vcpu = hub.hypervisor_hv.vcpu_create_raw(pid).unwrap();
    hub.hypervisor_hv.vcpu_write_reg_raw(pid, vcpu, HV_X86_RIP, 0x2600_0000).unwrap();
    assert_eq!(hub.hypervisor_hv.vcpu_read_reg_raw(pid, vcpu, HV_X86_RIP), Ok(0x2600_0000));
    assert!(hub
        .hypervisor_hv
        .format_summary()
        .contains("release=v26.0.0 milestones=135 vtd_domains=27 xnu_bsd_syscalls=455/455"));
}

#[test]
fn test_m135_10_phase27_hub_atomic_on_process_exit_teardown() {
    let hub = Phase27Hub::new();
    let (pid_e, pid_k, daemon_k) = (13595u32, 13596u32, 13597u32);

    hub.mach_corpse_kcdata
        .set_exception_ports_raw(pid_e, EXC_MASK_CORPSE_NOTIFY, 0x11, 1, 0)
        .unwrap();
    hub.mach_corpse_kcdata
        .set_exception_ports_raw(pid_k, EXC_MASK_CORPSE_NOTIFY, 0x22, 1, 0)
        .unwrap();

    let aid_e = hub.atm_bank_voucher.create_atm_activity_raw(pid_e, 2).unwrap();
    let aid_k = hub.atm_bank_voucher.create_atm_activity_raw(pid_k, 2).unwrap();
    let v_e = hub.atm_bank_voucher.create_bank_voucher_raw(pid_e, daemon_k, 1, aid_e).unwrap();
    let v_k = hub.atm_bank_voucher.create_bank_voucher_raw(pid_k, daemon_k, 1, aid_k).unwrap();
    hub.atm_bank_voucher.donate_importance_and_charge_raw(v_e, pid_e, 10_000).unwrap();
    hub.atm_bank_voucher.donate_importance_and_charge_raw(v_k, daemon_k, 20_000).unwrap();

    hub.hypervisor_hv.vm_create_raw(pid_e, HV_VM_DEFAULT).unwrap();
    hub.hypervisor_hv.vm_map_gpa_raw(pid_e, 0x1000, 0x1000_0000, 0x4000, HV_MEMORY_READ).unwrap();
    hub.hypervisor_hv.vcpu_create_raw(pid_e).unwrap();
    hub.hypervisor_hv.vm_create_raw(pid_k, HV_VM_DEFAULT).unwrap();
    hub.hypervisor_hv.vm_map_gpa_raw(pid_k, 0x2000, 0x2000_0000, 0x2000, HV_MEMORY_READ).unwrap();

    hub.on_process_exit(pid_e);

    assert!(hub.mach_corpse_kcdata.lookup_exception_port_for_type(pid_e, EXC_CORPSE_NOTIFY).is_none());
    assert_eq!(
        hub.mach_corpse_kcdata.lookup_exception_port_for_type(pid_k, EXC_CORPSE_NOTIFY),
        Some((0x22, 1, 0))
    );
    assert_eq!(hub.atm_bank_voucher.inspect_atm_activity(aid_e), None);
    assert_eq!(hub.atm_bank_voucher.inspect_atm_activity(aid_k), Some((pid_k, 2)));
    assert!(hub.atm_bank_voucher.inspect_bank_voucher(v_e).is_none());
    assert!(hub.atm_bank_voucher.inspect_bank_voucher(v_k).is_some());
    assert_eq!(hub.atm_bank_voucher.boost_count_for_pid(pid_e), 0);
    assert_eq!(hub.atm_bank_voucher.billed_cpu_ns_for_originator(pid_e), 0);
    assert_eq!(hub.atm_bank_voucher.billed_cpu_ns_for_originator(pid_k), 20_000);
    assert!(!hub.hypervisor_hv.has_vm(pid_e));
    assert!(hub.hypervisor_hv.has_vm(pid_k));
    assert_eq!((hub.hypervisor_hv.active_vms_count(), hub.hypervisor_hv.mapped_ept_pages_count()), (1, 2));
}
