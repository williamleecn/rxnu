//! Stage M195 (`v38.0.0` 195-Milestone & 39-VT-d-Domain 6-Root-Port 7-Bus Major
//! Architecture GA!) — External Host Integration Tests for
//! `VmMapSealV38Subsystem` (`/dev/vmmapseal`, `VmMapRegionSealWire` `48B` &
//! `VmMapMutationAuditWire` `40B` Codecs, Official `SipHash-2-4` Vectors, Page-Aligned
//! Lower-Half User VMA Range Validation, `W+X` Admission & Protect Guard Traps,
//! `PPL`-Style Irreversible Monotonic Permission Narrowing vs. `IMMUTABLE_PROT`,
//! `VM_FLAGS_PERMANENT` Anti-Unmap & `NO_OVERWRITE_REMAP` Anti-`MAP_FIXED` Traps,
//! Per-Process Non-Overlap `Eexist` & 64-Region `Enomem` Capacity, Cross-PID Ownership
//! & Root Override & `SipHash-2-4` Tag Tamper Traps, `on_process_exit` Reaping,
//! `sysctl [1, 276]` `v38.0.0` GA Summary, and `Phase39Hub` Aggregation).

#![forbid(unsafe_code)]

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
fn test_m195_01_v38_major_ga_constants_flags_prots_ops_and_vmmapseal_identifiers() {
    assert_eq!(DEV_VMMAPSEAL_PATH, "/dev/vmmapseal");
    assert_eq!(KERN_VM_MAP_SEAL_V38_SUMMARY_OID, 276);
    assert_eq!(CTL_KERN_VM_MAP_SEAL_V38_SUMMARY, 276);
    assert_eq!(SYSCTL_KERN_VM_MAP_SEAL_V38_SUMMARY_NAME, "kern.vm_map_seal_v38_summary");
    assert_eq!(RXNU_V38_RELEASE_TAG, "v38.0.0");
    assert_eq!(RXNU_V38_MILESTONE_COUNT, 195);
    assert_eq!(RXNU_V38_VTD_DOMAINS, 39);
    assert_eq!(RXNU_V38_BSD_SYSCALLS, 455);
    assert_eq!(RXNU_V38_XNU_BSD_SYSCALLS, 455);
    assert_eq!(RXNU_V38_BSD_SYSCALL_PARITY, 455);

    assert_eq!(VMSEAL_FLAG_PERMANENT_MAPPING, 1 << 0);
    assert_eq!(VMSEAL_FLAG_IMMUTABLE_PROT, 1 << 1);
    assert_eq!(VMSEAL_FLAG_WX_STRICT_ENFORCE, 1 << 2);
    assert_eq!(VMSEAL_FLAG_NO_OVERWRITE_REMAP, 1 << 3);
    assert_eq!(VMSEAL_FLAG_ALL_MASK, 0x0F);
    assert!(!is_valid_seal_flags(0) && is_valid_seal_flags(0x01) && is_valid_seal_flags(0x0F) && !is_valid_seal_flags(0x10));

    assert_eq!((VMSEAL_PROT_READ, VMSEAL_PROT_WRITE, VMSEAL_PROT_EXEC, VMSEAL_PROT_WX_MASK), (1, 2, 4, 0x06));
    assert!(is_valid_vmseal_prot(0) && is_valid_vmseal_prot(7) && !is_valid_vmseal_prot(8));
    assert!(is_wx_prot(0x06) && is_wx_prot(0x07) && !is_wx_prot(0x03) && !is_wx_prot(0x05));

    assert_eq!(
        (VMSEAL_OP_PROTECT_CHANGE, VMSEAL_OP_UNMAP_DEALLOCATE, VMSEAL_OP_MMAP_FIXED_OVERWRITE),
        (1, 2, 3)
    );
    assert!(!is_valid_mutation_op(0) && is_valid_mutation_op(1) && is_valid_mutation_op(3) && !is_valid_mutation_op(4));

    assert_eq!(VMSEAL_MAX_REGIONS, 64);
    assert_eq!(USER_VMA_UPPER_LIMIT, 0x0000_8000_0000_0000);
    assert_eq!((VMMAP_REGION_SEAL_WIRE_LEN, VMMAP_MUTATION_AUDIT_WIRE_LEN), (48, 40));
    assert_eq!((VMSEAL_IOC_SEAL_REGION, VMSEAL_IOC_AUDIT_MUTATION), (0xC030_5601, 0xC028_5602));
    assert_eq!(synthesize_vma_seal_handle(7), 0x564D_0038_0000_0007);
}

#[test]
fn test_m195_02_siphash24_reference_vectors_and_vma_seal_tag_sensitivity() {
    let (k0, k1) = (0x0706_0504_0302_0100_u64, 0x0f0e_0d0c_0b0a_0908_u64);
    assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
    let msg_15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &msg_15), 0xa129_ca61_49be_45e5);

    let (bk0, bk1) = (VMSEAL_DEFAULT_BOOT_K0, VMSEAL_DEFAULT_BOOT_K1);
    let h = synthesize_vma_seal_handle(1);
    let flags = VMSEAL_FLAG_PERMANENT_MAPPING | VMSEAL_FLAG_WX_STRICT_ENFORCE;
    let base = siphash24_vma_seal_tag(bk0, bk1, 19502, h, VALID_VMA_BASE, VALID_VMA_LEN, flags);
    assert_ne!(base, 0);

    for variant in [
        siphash24_vma_seal_tag(bk0 ^ 1, bk1, 19502, h, VALID_VMA_BASE, VALID_VMA_LEN, flags),
        siphash24_vma_seal_tag(bk0, bk1 ^ 1, 19502, h, VALID_VMA_BASE, VALID_VMA_LEN, flags),
        siphash24_vma_seal_tag(bk0, bk1, 19503, h, VALID_VMA_BASE, VALID_VMA_LEN, flags),
        siphash24_vma_seal_tag(bk0, bk1, 19502, h ^ 1, VALID_VMA_BASE, VALID_VMA_LEN, flags),
        siphash24_vma_seal_tag(bk0, bk1, 19502, h, VALID_VMA_BASE + 0x1000, VALID_VMA_LEN, flags),
        siphash24_vma_seal_tag(bk0, bk1, 19502, h, VALID_VMA_BASE, VALID_VMA_LEN + 0x1000, flags),
        siphash24_vma_seal_tag(bk0, bk1, 19502, h, VALID_VMA_BASE, VALID_VMA_LEN, flags ^ 0x02),
    ] {
        assert_ne!(variant, 0);
        assert_ne!(variant, base);
    }

    assert!(constant_time_u64_eq(base, base) && !constant_time_u64_eq(base, base ^ 1));
    assert!(constant_time_u32_eq(3, 3) && !constant_time_u32_eq(3, 4));
    assert!(constant_time_seal_tag_match(base, base, base));
    assert!(!constant_time_seal_tag_match(base, base ^ 1, base));
    assert!(!constant_time_seal_tag_match(base ^ 1, base, base));
}

#[test]
fn test_m195_03_region_seal_48b_and_mutation_audit_40b_wire_codecs() {
    assert_eq!((VmMapRegionSealWire::SIZE, core::mem::size_of::<VmMapRegionSealWire>()), (48, 48));
    assert_eq!((VmMapMutationAuditWire::SIZE, core::mem::size_of::<VmMapMutationAuditWire>()), (40, 40));

    let mut seal_w = VmMapRegionSealWire::new_seal(
        VMSEAL_FLAG_PERMANENT_MAPPING | VMSEAL_FLAG_IMMUTABLE_PROT,
        VMSEAL_PROT_READ | VMSEAL_PROT_EXEC,
        VALID_VMA_BASE,
        VALID_VMA_LEN,
    );
    seal_w.out_seal_handle = 0x564D_0038_0000_0001;
    seal_w.out_seal_tag = 0xDEAD_BEEF_CAFE_3800;
    seal_w.out_sealed_regions = 3;
    seal_w.reserved = 0;

    let raw_seal = seal_w.encode();
    assert_eq!(raw_seal.len(), 48);
    assert_eq!(u32::from_le_bytes(raw_seal[0..4].try_into().unwrap()), 0x03);
    assert_eq!(u32::from_le_bytes(raw_seal[4..8].try_into().unwrap()), 0x05);
    assert_eq!(u64::from_le_bytes(raw_seal[8..16].try_into().unwrap()), VALID_VMA_BASE);
    assert_eq!(u64::from_le_bytes(raw_seal[16..24].try_into().unwrap()), VALID_VMA_LEN);
    assert_eq!(u64::from_le_bytes(raw_seal[24..32].try_into().unwrap()), 0x564D_0038_0000_0001);
    assert_eq!(u64::from_le_bytes(raw_seal[32..40].try_into().unwrap()), 0xDEAD_BEEF_CAFE_3800);
    assert_eq!(u32::from_le_bytes(raw_seal[40..44].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(raw_seal[44..48].try_into().unwrap()), 0);
    assert_eq!(VmMapRegionSealWire::decode(&raw_seal), Some(seal_w));
    assert_eq!(VmMapRegionSealWire::decode(&raw_seal[..47]), None);
    assert!(!seal_w.encode_into(&mut [0u8; 47]));

    let mut audit_w = VmMapMutationAuditWire::new_audit(
        VMSEAL_OP_PROTECT_CHANGE,
        VMSEAL_PROT_READ,
        0x564D_0038_0000_0001,
        0xDEAD_BEEF_CAFE_3800,
        VALID_VMA_BASE + 0x1000,
    );
    audit_w.out_allowed = 1;
    audit_w.out_seal_traps = 4;

    let raw_audit = audit_w.encode();
    assert_eq!(raw_audit.len(), 40);
    assert_eq!(u32::from_le_bytes(raw_audit[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw_audit[4..8].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(raw_audit[8..16].try_into().unwrap()), 0x564D_0038_0000_0001);
    assert_eq!(u64::from_le_bytes(raw_audit[16..24].try_into().unwrap()), 0xDEAD_BEEF_CAFE_3800);
    assert_eq!(u64::from_le_bytes(raw_audit[24..32].try_into().unwrap()), VALID_VMA_BASE + 0x1000);
    assert_eq!(u32::from_le_bytes(raw_audit[32..36].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw_audit[36..40].try_into().unwrap()), 4);
    assert_eq!(VmMapMutationAuditWire::decode(&raw_audit), Some(audit_w));
    assert_eq!(VmMapMutationAuditWire::decode(&raw_audit[..39]), None);
    assert!(!audit_w.encode_into(&mut [0u8; 39]));
}

#[test]
fn test_m195_04_ppl_irreversible_monotonic_narrowing_vs_immutable_prot_and_wx_traps() {
    let sub = VmMapSealV38Subsystem::new();
    let pid = 19504u32;

    // 1. W+X admission on SEAL_REGION traps with Eperm + vma_seal_guard_traps = 2.
    for wx_prot in [
        VMSEAL_PROT_WRITE | VMSEAL_PROT_EXEC,
        VMSEAL_PROT_READ | VMSEAL_PROT_WRITE | VMSEAL_PROT_EXEC,
    ] {
        let mut wx_seal =
            VmMapRegionSealWire::new_seal(VMSEAL_FLAG_WX_STRICT_ENFORCE, wx_prot, VALID_VMA_BASE, VALID_VMA_LEN)
                .encode();
        assert_eq!(sub.ioctl(pid, 501, VMSEAL_IOC_SEAL_REGION, &mut wx_seal), Err(Errno::Eperm));
    }
    assert_eq!(sub.vma_seal_guard_traps_count(), 2);

    // 2. Seal RW region with PERMANENT_MAPPING | WX_STRICT_ENFORCE (downgrade-only lattice!).
    let mut seal_rw = VmMapRegionSealWire::new_seal(
        VMSEAL_FLAG_PERMANENT_MAPPING | VMSEAL_FLAG_WX_STRICT_ENFORCE,
        VMSEAL_PROT_READ | VMSEAL_PROT_WRITE,
        VALID_VMA_BASE,
        VALID_VMA_LEN,
    )
    .encode();
    assert_eq!(sub.ioctl(pid, 501, VMSEAL_IOC_SEAL_REGION, &mut seal_rw), Ok(VMMAP_REGION_SEAL_WIRE_LEN));
    let rw_out = VmMapRegionSealWire::decode(&seal_rw).unwrap();
    assert_eq!((rw_out.out_seal_handle, rw_out.out_sealed_regions), (0x564D_0038_0000_0001, 1));
    assert_ne!(rw_out.out_seal_tag, 0);

    // Attempt RW -> RWX (W+X!) traps with Eperm (trap 3).
    let mut to_rwx = VmMapMutationAuditWire::new_audit(
        VMSEAL_OP_PROTECT_CHANGE,
        VMSEAL_PROT_READ | VMSEAL_PROT_WRITE | VMSEAL_PROT_EXEC,
        rw_out.out_seal_handle,
        rw_out.out_seal_tag,
        VALID_VMA_BASE,
    )
    .encode();
    assert_eq!(sub.ioctl(pid, 501, VMSEAL_IOC_AUDIT_MUTATION, &mut to_rwx), Err(Errno::Eperm));
    assert_eq!(VmMapMutationAuditWire::decode(&to_rwx).unwrap().out_seal_traps, 3);

    // Attempt RW -> RX (adds EXEC bit outside cur_max_prot RW!) traps with Eperm (trap 4).
    assert_eq!(
        sub.audit_mutation_raw(
            pid, 501, VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_READ | VMSEAL_PROT_EXEC,
            rw_out.out_seal_handle, rw_out.out_seal_tag, VALID_VMA_BASE,
        ),
        Err(Errno::Eperm)
    );

    // Valid monotonic narrowing RW (0x3) -> R (0x1) succeeds (valid_narrowings = 1).
    let mut to_r = VmMapMutationAuditWire::new_audit(
        VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_READ, rw_out.out_seal_handle, rw_out.out_seal_tag, VALID_VMA_BASE,
    )
    .encode();
    assert_eq!(sub.ioctl(pid, 501, VMSEAL_IOC_AUDIT_MUTATION, &mut to_r), Ok(VMMAP_MUTATION_AUDIT_WIRE_LEN));
    let to_r_resp = VmMapMutationAuditWire::decode(&to_r).unwrap();
    assert_eq!((to_r_resp.out_allowed, to_r_resp.out_seal_traps), (1, 4));
    assert_eq!(sub.snapshot_sealed_regions()[0].cur_max_prot, VMSEAL_PROT_READ);

    // Re-escalation R (0x1) -> RW (0x3) traps with Eperm (trap 5)!
    assert_eq!(
        sub.audit_mutation_raw(
            pid, 501, VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_READ | VMSEAL_PROT_WRITE,
            rw_out.out_seal_handle, rw_out.out_seal_tag, VALID_VMA_BASE,
        ),
        Err(Errno::Eperm)
    );

    // Further monotonic narrowing R (0x1) -> NONE (0x0) succeeds (valid_narrowings = 2), then NONE -> R traps (trap 6).
    assert_eq!(
        sub.audit_mutation_raw(
            pid, 501, VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_NONE,
            rw_out.out_seal_handle, rw_out.out_seal_tag, VALID_VMA_BASE,
        ),
        Ok(5)
    );
    assert_eq!(
        sub.audit_mutation_raw(
            pid, 501, VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_READ,
            rw_out.out_seal_handle, rw_out.out_seal_tag, VALID_VMA_BASE,
        ),
        Err(Errno::Eperm)
    );

    // 3. Seal RX region with IMMUTABLE_PROT: even downgrade RX -> R traps (trap 7), while RX -> RX is allowed.
    let (imm_h, imm_tag, count) = sub
        .seal_region_raw(
            pid, VMSEAL_FLAG_IMMUTABLE_PROT, VMSEAL_PROT_READ | VMSEAL_PROT_EXEC, VALID_VMA_BASE + 0x10_000, 0x2000,
        )
        .unwrap();
    assert_eq!(count, 2);
    assert_eq!(
        sub.audit_mutation_raw(
            pid, 501, VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_READ, imm_h, imm_tag, VALID_VMA_BASE + 0x10_000,
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.audit_mutation_raw(
            pid, 501, VMSEAL_OP_PROTECT_CHANGE, VMSEAL_PROT_READ | VMSEAL_PROT_EXEC,
            imm_h, imm_tag, VALID_VMA_BASE + 0x10_000,
        ),
        Ok(7)
    );
    assert_eq!(
        (
            sub.sealed_regions_count(),
            sub.seals_applied_count(),
            sub.valid_narrowings_count(),
            sub.vma_seal_guard_traps_count()
        ),
        (2, 2, 3, 7)
    );
}

#[test]
fn test_m195_05_permanent_mapping_unmap_and_no_overwrite_remap_mmap_fixed_guards() {
    let sub = VmMapSealV38Subsystem::new();
    let pid = 19505u32;

    // Region A: PERMANENT_MAPPING blocks BOTH UNMAP_DEALLOCATE and MMAP_FIXED_OVERWRITE.
    let (perm_h, perm_tag, _) = sub
        .seal_region_raw(pid, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, VALID_VMA_BASE, 0x2000)
        .unwrap();
    assert_eq!(
        sub.audit_mutation_raw(pid, 501, VMSEAL_OP_UNMAP_DEALLOCATE, 0, perm_h, perm_tag, VALID_VMA_BASE),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.audit_mutation_raw(pid, 501, VMSEAL_OP_MMAP_FIXED_OVERWRITE, 0, perm_h, perm_tag, VALID_VMA_BASE),
        Err(Errno::Eperm)
    );

    // Region B: NO_OVERWRITE_REMAP blocks MMAP_FIXED_OVERWRITE while allowing UNMAP_DEALLOCATE.
    let (noremap_h, noremap_tag, _) = sub
        .seal_region_raw(pid, VMSEAL_FLAG_NO_OVERWRITE_REMAP, VMSEAL_PROT_READ, VALID_VMA_BASE + 0x4000, 0x2000)
        .unwrap();
    assert_eq!(
        sub.audit_mutation_raw(
            pid, 501, VMSEAL_OP_MMAP_FIXED_OVERWRITE, 0, noremap_h, noremap_tag, VALID_VMA_BASE + 0x4000,
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.audit_mutation_raw(
            pid, 501, VMSEAL_OP_UNMAP_DEALLOCATE, 0, noremap_h, noremap_tag, VALID_VMA_BASE + 0x4000,
        ),
        Ok(3)
    );
    assert_eq!(sub.sealed_regions_count(), 1);

    // Subsequent audit on removed noremap_h traps with Eperm (unknown handle -> trap 4).
    assert_eq!(
        sub.audit_mutation_raw(
            pid, 501, VMSEAL_OP_UNMAP_DEALLOCATE, 0, noremap_h, noremap_tag, VALID_VMA_BASE + 0x4000,
        ),
        Err(Errno::Eperm)
    );

    // Region C: WX_STRICT_ENFORCE alone permits MMAP_FIXED_OVERWRITE and UNMAP_DEALLOCATE.
    let (wx_h, wx_tag, _) = sub
        .seal_region_raw(pid, VMSEAL_FLAG_WX_STRICT_ENFORCE, VMSEAL_PROT_READ, VALID_VMA_BASE + 0x4000, 0x2000)
        .unwrap();
    assert_eq!(
        sub.audit_mutation_raw(pid, 501, VMSEAL_OP_MMAP_FIXED_OVERWRITE, 0, wx_h, wx_tag, VALID_VMA_BASE + 0x4000),
        Ok(4)
    );
    assert_eq!(
        sub.audit_mutation_raw(pid, 501, VMSEAL_OP_UNMAP_DEALLOCATE, 0, wx_h, wx_tag, VALID_VMA_BASE + 0x4000),
        Ok(4)
    );
    assert_eq!((sub.sealed_regions_count(), sub.vma_seal_guard_traps_count()), (1, 4));
}

#[test]
fn test_m195_06_per_pid_overlap_eexist_adjacent_allowance_and_cross_pid_disjoint_va_spaces() {
    let sub = VmMapSealV38Subsystem::new();
    let (pid_a, pid_b) = (19506u32, 19507u32);

    sub.seal_region_raw(pid_a, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, 0x2000_0000, 0x4000)
        .unwrap();

    for (base, len) in [
        (0x2000_0000, 0x4000),
        (0x2000_3000, 0x2000),
        (0x1FFF_F000, 0x2000),
        (0x1FFF_E000, 0x8000),
    ] {
        assert_eq!(
            sub.seal_region_raw(pid_a, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, base, len),
            Err(Errno::Eexist)
        );
    }
    assert_eq!(sub.vma_seal_guard_traps_count(), 0);

    // Adjacent regions and cross-PID identical virtual address range succeed!
    sub.seal_region_raw(pid_a, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, 0x1FFF_E000, 0x2000)
        .unwrap();
    sub.seal_region_raw(pid_a, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, 0x2000_4000, 0x2000)
        .unwrap();
    let (_, _, total_regions) = sub
        .seal_region_raw(pid_b, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, 0x2000_0000, 0x4000)
        .unwrap();
    assert_eq!(total_regions, 4);
}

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
