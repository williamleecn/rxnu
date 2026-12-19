#![forbid(unsafe_code)]

//! Stage M195 (`v38.0.0` Major Architecture GA) — External Host Integration Tests for
//! `VmMapSealV38Subsystem` Wire Codecs, `SipHash-2-4`, Monotonic `PPL` Narrowing, `W+X` Traps,
//! `PERMANENT_MAPPING` / `NO_OVERWRITE_REMAP`, and Overlap Detection (Part 1: `01..06`).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::vm_map_seal_v38::*;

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
