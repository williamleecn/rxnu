#![forbid(unsafe_code)]

use rxnu_hal::x86_mtrr_pcid_mca_vmx_darwin25::*;

#[test]
fn mtrr_overlap_and_precedence_rules() {
    assert_eq!(msr_ia32_mtrr_physbase(0), 0x200);
    assert_eq!(msr_ia32_mtrr_physmask(0), 0x201);
    assert_eq!(msr_ia32_mtrr_physbase(7), 0x20E);
    assert_eq!(msr_ia32_mtrr_physmask(7), 0x20F);

    let wb_all = VariableMtrrPair::new(0x0000_0000 | MTRR_TYPE_WRITEBACK as u64, 0x000F_F000_0000 | MTRR_PHYSMASK_VALID);
    let wt_sub = VariableMtrrPair::new(0x0001_0000 | MTRR_TYPE_WRITETHROUGH as u64, 0x000F_FFFF_0000 | MTRR_PHYSMASK_VALID);
    let uc_sub = VariableMtrrPair::new(0x0001_2000 | MTRR_TYPE_UNCACHEABLE as u64, 0x000F_FFFF_F000 | MTRR_PHYSMASK_VALID);
    let wc_only = VariableMtrrPair::new(0x0002_0000 | MTRR_TYPE_WRITECOMBINING as u64, 0x000F_FFFF_0000 | MTRR_PHYSMASK_VALID);

    // Globally disabled MTRRs always resolve to UC.
    assert_eq!(
        resolve_effective_mtrr_type(MTRR_TYPE_WRITEBACK as u64, &[wb_all], 0x1000, 36),
        MTRR_TYPE_UNCACHEABLE
    );

    let def_wb = MTRR_DEF_TYPE_E | MTRR_TYPE_WRITEBACK as u64;
    let def_uc = MTRR_DEF_TYPE_E | MTRR_TYPE_UNCACHEABLE as u64;

    // No match falls back to default type.
    assert_eq!(resolve_effective_mtrr_type(def_uc, &[wb_all], 0x1_0000_0000, 36), MTRR_TYPE_UNCACHEABLE);
    assert_eq!(resolve_effective_mtrr_type(def_wb, &[wc_only], 0x9000, 36), MTRR_TYPE_WRITEBACK);

    // WT + WB overlap resolves to WT.
    assert_eq!(
        resolve_effective_mtrr_type(def_wb, &[wb_all, wt_sub], 0x1_0000, 36),
        MTRR_TYPE_WRITETHROUGH
    );

    // UC overrides both WB and WT.
    assert_eq!(
        resolve_effective_mtrr_type(def_wb, &[wb_all, wt_sub, uc_sub], 0x1_2000, 36),
        MTRR_TYPE_UNCACHEABLE
    );

    // Incompatible WC + WB resolves conservatively to UC.
    assert_eq!(
        resolve_effective_mtrr_type(def_wb, &[wb_all, wc_only], 0x2_0000, 36),
        MTRR_TYPE_UNCACHEABLE
    );
}

#[test]
fn invpcid_descriptor_roundtrip_and_bounds() {
    assert_eq!(InvpcidType::from_u64(0), Some(InvpcidType::IndividualAddr));
    assert_eq!(InvpcidType::from_u64(1), Some(InvpcidType::SingleContext));
    assert_eq!(InvpcidType::from_u64(2), Some(InvpcidType::AllInclGlobal));
    assert_eq!(InvpcidType::from_u64(3), Some(InvpcidType::AllNonGlobal));
    assert_eq!(InvpcidType::from_u64(4), None);

    assert_eq!(InvpcidDescriptor::new(PCID_MAX, 0x1000), None);
    let desc = InvpcidDescriptor::new(0x0ABC, 0xFFFF_8000_0010_2000).unwrap();
    let bytes = desc.to_le_bytes();
    assert_eq!(InvpcidDescriptor::from_le_bytes(bytes), Some(desc));

    let mut bad = bytes;
    bad[2] = 0x01; // reserved bit in qword 0
    assert_eq!(InvpcidDescriptor::from_le_bytes(bad), None);
}

#[test]
fn pcid_allocator_generation_rollover() {
    let mut alloc = PcidAsidAllocator::new();
    let first = alloc.allocate();
    assert_eq!(first.pcid, PMAP_PCID_MIN_PCID);
    assert_eq!(first.generation, 1);
    assert!(!first.rolled_over);
    assert!(alloc.is_valid(first));

    let mut last = first;
    for _ in 1..(PCID_MAX - PMAP_PCID_MIN_PCID) {
        last = alloc.allocate();
        assert!(!last.rolled_over);
    }
    assert_eq!(last.pcid, PCID_MAX - 1);
    assert_eq!(last.generation, 1);

    let wrapped = alloc.allocate();
    assert_eq!(wrapped.pcid, PMAP_PCID_MIN_PCID);
    assert_eq!(wrapped.generation, 2);
    assert!(wrapped.rolled_over);
    assert!(!alloc.is_valid(first));
    assert!(alloc.is_valid(wrapped));
}

#[test]
fn mca_register_decoders() {
    assert_eq!(ia32_mc_ctl(3), 0x40C);
    assert_eq!(ia32_mc_status(3), 0x40D);
    assert_eq!(ia32_mc_addr(3), 0x40E);
    assert_eq!(ia32_mc_misc(3), 0x40F);

    let cap = Ia32McgCap::from_u64(0x0109_0F0A);
    assert_eq!(cap.count, 0x0A);
    assert!(cap.mcg_ctl_p);
    assert!(cap.mcg_ext_p);
    assert!(cap.mcg_tes_p);
    assert_eq!(cap.mcg_ext_cnt, 0x09);
    assert!(cap.mcg_ser_p);

    let st = Ia32McgStatus::from_u64(0b101);
    assert!(st.ripv);
    assert!(!st.eipv);
    assert!(st.mcip);

    let raw_mci: u64 = (1u64 << 63) // VAL
        | (1u64 << 62) // OVER
        | (1u64 << 61) // UC
        | (1u64 << 60) // EN
        | (1u64 << 59) // MISCV
        | (1u64 << 58) // ADDRV
        | (1u64 << 57) // PCC
        | (1u64 << 56) // S
        | (1u64 << 55) // AR
        | (2u64 << 53) // Yellow threshold
        | (0x4321u64 << 16) // model-specific
        | 0x0134u64; // mca error code
    let mci = Ia32MciStatus::from_u64(raw_mci);
    assert!(mci.val && mci.over && mci.uc && mci.en && mci.miscv && mci.addrv && mci.pcc && mci.s && mci.ar);
    assert_eq!(mci.threshold, MciThresholdStatus::Yellow);
    assert_eq!(mci.model_specific_error_code, 0x4321);
    assert_eq!(mci.mca_error_code, 0x0134);
    assert!(mci.is_fatal());
}

#[test]
fn vmx_and_tsc_calibration_constants() {
    assert_eq!(VMX_OK, 0);
    assert_eq!(VMX_UNSUPPORTED, 1);
    assert_eq!(VMX_INUSE, 2);
    assert_eq!(MSR_IA32_VMX_BASIC, 0x480);
    assert_eq!(MSR_IA32_VMX_TRUE_VMENTRY_CTLS, 0x490);
    assert_eq!(MSR_IA32_VMX_VMFUNC, 0x491);

    let cal15 = TscCalibrationInfo {
        denom: 2,
        numer: 200,
        crystal_hz: BASE_ART_CLOCK_SOURCE as u32,
        base_mhz: 2100,
    };
    assert_eq!(cal15.tsc_hz(), Some(2_400_000_000));
    assert_eq!(cal15.is_slow_tsc(), Some(false));

    let cal16 = TscCalibrationInfo {
        denom: 0,
        numer: 0,
        crystal_hz: 0,
        base_mhz: 900,
    };
    assert_eq!(cal16.tsc_hz(), Some(900_000_000));
    assert_eq!(cal16.is_slow_tsc(), Some(true));

    let cal_none = TscCalibrationInfo {
        denom: 0,
        numer: 0,
        crystal_hz: 0,
        base_mhz: 0,
    };
    assert_eq!(cal_none.tsc_hz(), None);
}

#[test]
fn hypercall_codes_and_output_regs_layout() {
    assert_eq!(hvg_hcall_code(HVG_HCALL_TRIGGER_DUMP), 0x4100_0001);
    assert_eq!(hvg_hcall_code(HVG_HCALL_VCPU_KICK), 0x4100_0006);
    assert_eq!(hvg_hcall_code(0xFF00_0003), 0x4100_0003);
    assert_eq!(HVG_HCALL_COUNT, 7);
    assert_eq!(core::mem::size_of::<HvgHcallOutputRegs>(), 56);
    assert_eq!(HVG_HCALL_SUCCESS, 0);
    assert_eq!(HVG_HCALL_UNSUPPORTED, 6);
    assert_eq!(HVG_HCALL_DUMP_OPTION_REGULAR, 1);
}
