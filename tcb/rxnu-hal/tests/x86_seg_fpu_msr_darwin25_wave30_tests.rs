#![forbid(unsafe_code)]
//! Wave 30 Track 2 integration tests: Darwin 25 `osfmk/i386/{seg,tss,fpu,proc_reg,pmCPU}.h`.

use rxnu_hal::x86_seg_fpu_msr_darwin25::*;

#[test]
fn darwin25_gdt_ldt_selectors_and_privilege_masks() {
    assert_eq!(GDTSZ, 19);
    assert_eq!(IDTSZ, 256);
    assert_eq!(LDTSZ_MAX, 8192);
    assert_eq!(LDTSZ_DFL, 128);

    assert_eq!(KERNEL64_CS, 0x08);
    assert_eq!(KERNEL64_SS, 0x10);
    assert_eq!(USER_CS, 0x1B);
    assert_eq!(USER_DS, 0x23);
    assert_eq!(USER64_CS, 0x2B);
    assert_eq!(USER64_DS, USER_DS);
    assert_eq!(KERNEL_LDT, 0x30);
    assert_eq!(KERNEL_TSS, 0x40);
    assert_eq!(KERNEL_DS, 0x68);
    assert_eq!(USER_CTHREAD, 0x0F);

    assert_eq!(KERNEL64_CS & SEL_PL, u16::from(KERN_PRIV));
    assert_eq!(USER_CS & SEL_PL, u16::from(USER_PRIV));
    assert_eq!(USER64_CS & SEL_PL, u16::from(USER_PRIV));
    assert_eq!(USER_DS & SEL_PL, u16::from(USER_PRIV));
    assert_eq!(USER_CTHREAD & SEL_LDTS, SEL_LDTS);
    assert_eq!(sel_to_index(KERNEL_TSS), 8);
    assert_eq!(ACC_P | ACC_TSS, 0x89);
    assert_eq!(ACC_P | ACC_INTR_GATE, 0x8E);
    assert_eq!(ACC_P | ACC_TRAP_GATE, 0x8F);
    assert_eq!(SZ_64, 0x2);
}

#[test]
fn tss64_wire_roundtrip_and_byte_offsets() {
    let tss = Tss64Wire {
        rsp0: 0xFFFF_FF80_0010_0000,
        rsp1: 0xFFFF_FF80_0020_0000,
        rsp2: 0xFFFF_FF80_0030_0000,
        ist1: 0xFFFF_FF80_0100_0000,
        ist2: 0xFFFF_FF80_0200_0000,
        ist3: 0xFFFF_FF80_0300_0000,
        ist4: 0xFFFF_FF80_0400_0000,
        ist5: 0xFFFF_FF80_0500_0000,
        ist6: 0xFFFF_FF80_0600_0000,
        ist7: 0xFFFF_FF80_0700_0000,
        io_bit_map_offset: TSS64_SIZE as u16,
    };
    let raw = tss.encode();
    assert_eq!(raw.len(), 104);
    assert_eq!(&raw[0..4], &[0; 4]);
    assert_eq!(&raw[28..36], &[0; 8]);
    assert_eq!(&raw[92..102], &[0; 10]);
    assert_eq!(u16::from_le_bytes([raw[102], raw[103]]), 104);
    assert_eq!(Tss64Wire::decode(&raw).unwrap(), tss);
    assert_eq!(
        Tss64Wire::decode(&raw[..103]),
        Err(SegFpuMsrError::InvalidLength {
            expected: 104,
            actual: 103
        })
    );
}

#[test]
fn idt64_gate_wire_roundtrip_and_validation() {
    let gate = Idt64GateWire {
        target_rip: 0xFFFF_FF80_1234_5678,
        selector: KERNEL64_CS,
        ist: 2,
        gate_type: ACC_INTR_GATE,
        dpl: USER_PRIV,
        present: true,
    };
    let raw = gate.encode().unwrap();
    assert_eq!(raw.len(), 16);
    assert_eq!(u16::from_le_bytes([raw[0], raw[1]]), 0x5678);
    assert_eq!(u16::from_le_bytes([raw[2], raw[3]]), KERNEL64_CS);
    assert_eq!(raw[4], 2);
    assert_eq!(raw[5], ACC_P | ACC_PL_U | ACC_INTR_GATE);
    assert_eq!(u16::from_le_bytes([raw[6], raw[7]]), 0x1234);
    assert_eq!(
        u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        0xFFFF_FF80
    );
    assert_eq!(&raw[12..16], &[0; 4]);
    assert_eq!(Idt64GateWire::decode(&raw).unwrap(), gate);

    let mut bad_ist = gate;
    bad_ist.ist = 8;
    assert_eq!(bad_ist.encode(), Err(SegFpuMsrError::InvalidIst(8)));

    let mut bad_dpl = gate;
    bad_dpl.dpl = 4;
    assert_eq!(bad_dpl.encode(), Err(SegFpuMsrError::InvalidDpl(4)));

    let mut bad_type = gate;
    bad_type.gate_type = 0x10;
    assert_eq!(bad_type.encode(), Err(SegFpuMsrError::InvalidGateType(0x10)));

    let mut bad_reserved = raw;
    bad_reserved[4] |= 0x08;
    assert_eq!(
        Idt64GateWire::decode(&bad_reserved),
        Err(SegFpuMsrError::NonZeroReserved)
    );
}

#[test]
fn mxcsr_fxsave64_and_xsave_header_layout() {
    assert_eq!(MXCSR_INIT, 0x1F80);
    assert_eq!(
        MXCSR_INIT,
        MXCSR_IM | MXCSR_DM | MXCSR_ZM | MXCSR_OM | MXCSR_UM | MXCSR_PM
    );
    assert_eq!(FE_INVALID, 1 << 0);
    assert_eq!(FE_INEXACT, 1 << 5);
    assert_eq!(MXCSR_DAZ, 1 << 6);
    assert_eq!(MXCSR_FZ, 1 << 15);

    assert_eq!(FXSAVE64_SIZE, 512);
    assert_eq!(FXSAVE64_OFF_MXCSR, 24);
    assert_eq!(FXSAVE64_OFF_MXCSR_MASK, 28);
    assert_eq!(FXSAVE64_OFF_XMM, 160);
    assert_eq!(XSAVE_HEADER_OFFSET, 512);
    assert_eq!(XSAVE_HEADER_SIZE, 64);

    let hdr = XsaveHeaderWire {
        xstate_bv: AVX512_XMASK,
        xcomp_bv: AVX512_XMASK | XSAVE_XCOMP_BV_COMPACTED,
    };
    let raw = hdr.encode();
    assert_eq!(XsaveHeaderWire::decode(&raw).unwrap(), hdr);
}

#[test]
fn validate_xcr0_feature_mask_dependencies() {
    // Valid configurations
    assert!(validate_xcr0_feature_mask(XFM_X87));
    assert!(validate_xcr0_feature_mask(FP_XMASK));
    assert!(validate_xcr0_feature_mask(AVX_XMASK));
    assert!(validate_xcr0_feature_mask(AVX512_XMASK));
    assert!(validate_xcr0_feature_mask(AVX512_XMASK | XFM_AMX_BITS));
    assert!(validate_xcr0_feature_mask(FP_XMASK | XFM_PKRU | XFM_PT));
    assert!(validate_xcr0_feature_mask(FP_XMASK | XFM_MPX_BITS));

    // Invalid configurations
    assert!(!validate_xcr0_feature_mask(0));
    assert!(!validate_xcr0_feature_mask(XFM_SSE));
    assert!(!validate_xcr0_feature_mask(XFM_X87 | XFM_YMM));
    assert!(!validate_xcr0_feature_mask(AVX_XMASK | XFM_OPMASK));
    assert!(!validate_xcr0_feature_mask(AVX_XMASK | XFM_ZMM_HI256));
    assert!(!validate_xcr0_feature_mask(
        XFM_X87 | XFM_SSE | XFM_AVX512_BITS
    ));
    assert!(!validate_xcr0_feature_mask(FP_XMASK | XFM_TILECFG));
    assert!(!validate_xcr0_feature_mask(FP_XMASK | XFM_TILEDATA));
    assert!(!validate_xcr0_feature_mask(FP_XMASK | XFM_BNDREGS));
}

#[test]
fn darwin25_msr_cr0_cr4_and_eflags_constants() {
    assert_eq!(MSR_IA32_TSC, 0x10);
    assert_eq!(MSR_IA32_APIC_BASE, 0x1B);
    assert_eq!(MSR_IA32_SPEC_CTRL, 0x48);
    assert_eq!(MSR_IA32_PRED_CMD, 0x49);
    assert_eq!(MSR_IA32_ARCH_CAPABILITIES, 0x10A);
    assert_eq!(MSR_IA32_FLUSH_CMD, 0x10B);
    assert_eq!(MSR_IA32_SYSENTER_CS, 0x174);
    assert_eq!(MSR_IA32_SYSENTER_ESP, 0x175);
    assert_eq!(MSR_IA32_SYSENTER_EIP, 0x176);
    assert_eq!(MSR_IA32_PAT, 0x277);
    assert_eq!(MSR_IA32_EFER, 0xC000_0080);
    assert_eq!(MSR_IA32_STAR, 0xC000_0081);
    assert_eq!(MSR_IA32_LSTAR, 0xC000_0082);
    assert_eq!(MSR_IA32_CSTAR, 0xC000_0083);
    assert_eq!(MSR_IA32_FMASK, 0xC000_0084);
    assert_eq!(MSR_IA32_FS_BASE, 0xC000_0100);
    assert_eq!(MSR_IA32_GS_BASE, 0xC000_0101);
    assert_eq!(MSR_IA32_KERNEL_GS_BASE, 0xC000_0102);
    assert_eq!(MSR_IA32_TSC_AUX, 0xC000_0103);

    assert_eq!(CR0_PG, 0x8000_0000);
    assert_eq!(CR0_WP, 0x0001_0000);
    assert_eq!(CR4_UMIP, 1 << 11);
    assert_eq!(CR4_FSGSBASE, 1 << 16);
    assert_eq!(CR4_PCIDE, 1 << 17);
    assert_eq!(CR4_OSXSAVE, 1 << 18);
    assert_eq!(CR4_SMEP, 1 << 20);
    assert_eq!(CR4_SMAP, 1 << 21);
    assert_eq!(EFL_IF, 1 << 9);
    assert_eq!(EFL_USER_CLEAR, EFL_IOPL | EFL_NT | EFL_RF);
}

#[test]
fn darwin25_pmcpu_dispatch_and_halt_constants() {
    assert_eq!(PM_DISPATCH_VERSION, 102);
    assert_eq!(PM_HALT_NORMAL, 0);
    assert_eq!(PM_HALT_PANIC, 2);
    assert_eq!(PM_HALT_SLEEP, 3);
    assert_eq!(PM_SAFE_FL_NORMAL, 0x01);
    assert_eq!(PM_SAFE_FL_SAFE, 0x02);
    assert_eq!(PM_SAFE_FL_PAUSE, 0x10);
    assert_eq!(PM_SAFE_FL_RESUME, 0x20);
    assert_eq!(URGENCY_NOTIFICATION_ASSERT_NS, 5_000_000);
}
