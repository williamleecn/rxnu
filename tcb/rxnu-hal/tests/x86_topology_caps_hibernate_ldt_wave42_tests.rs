#![forbid(unsafe_code)]

use rxnu_hal::x86_topology_caps_hibernate_ldt_darwin25::{
    decompose_x2apic_id, llc_sharing_mask, synthesize_cpu_capabilities64,
    validate_user_ldt_descriptor, ApicTopologyShifts, CpuFeatureInput, HibPageRange,
    HibernateHeader, LcpuState, LdtValidationError, MpDescStackLayout, StackRegion, BITMAP_AREA,
    COMM_PAGE64_BASE_ADDRESS, COMM_PAGE_OFF_CPU_CAPABILITIES64, COMM_PAGE_THIS_VERSION,
    COPY_PAGE_AREA, DEST_COPY_AREA, FSTK_SZ, HIB_MAP_SIZE, IMAGE2_AREA, IMAGE_AREA, K_64BIT,
    K_CACHE64, K_HAS_AES, K_HAS_AVX2_0, K_HAS_AVX512BW, K_HAS_AVX512F, K_HAS_AVX512VL,
    K_HAS_AVX512VNNI, K_HAS_FMA, K_HAS_SSE4_2, K_HAS_VAES, K_HAS_VPCLMULQDQ, K_NUM_CPUS_SHIFT,
    K_UP, LDT_AUTO_ALLOC, SCRATCH_AREA, SRC_COPY_AREA, WKDM_AREA, X86CORE_FL_HALTED,
    X86CORE_FL_PRESENT,
};

#[test]
fn x2apic_topology_decomposition_and_llc_mask() {
    // 2 packages, 2 dies/pkg, 4 cores/die, 2 SMT/core
    let shifts = ApicTopologyShifts { smt_bits: 1, core_bits: 2, die_bits: 1 };
    let cpus = [
        decompose_x2apic_id(0b0_0_00_0, shifts),
        decompose_x2apic_id(0b0_0_00_1, shifts),
        decompose_x2apic_id(0b0_0_01_0, shifts),
        decompose_x2apic_id(0b0_1_00_0, shifts),
        decompose_x2apic_id(0b1_0_00_0, shifts),
    ];
    assert_eq!((cpus[0].pkg_id, cpus[0].die_id, cpus[0].core_id, cpus[0].smt_id), (0, 0, 0, 0));
    assert_eq!((cpus[1].pkg_id, cpus[1].die_id, cpus[1].core_id, cpus[1].smt_id), (0, 0, 0, 1));
    assert_eq!((cpus[2].pkg_id, cpus[2].die_id, cpus[2].core_id, cpus[2].smt_id), (0, 0, 1, 0));
    assert_eq!((cpus[3].pkg_id, cpus[3].die_id, cpus[3].core_id, cpus[3].smt_id), (0, 1, 0, 0));
    assert_eq!((cpus[4].pkg_id, cpus[4].die_id, cpus[4].core_id, cpus[4].smt_id), (1, 0, 0, 0));

    assert_eq!(llc_sharing_mask(&cpus, 0), 0b00111);
    assert_eq!(llc_sharing_mask(&cpus, 3), 0b01000);
    assert_eq!(llc_sharing_mask(&cpus, 4), 0b10000);
    assert_eq!(LcpuState::Run as u32, 5);
    assert_ne!(X86CORE_FL_PRESENT & X86CORE_FL_HALTED, X86CORE_FL_PRESENT);
}

#[test]
fn cpu_capabilities64_synthesis_and_comm_page_offsets() {
    let caps = synthesize_cpu_capabilities64(CpuFeatureInput {
        num_cpus: 8,
        cache_line_bytes: 64,
        is_64bit: true,
        sse42: true,
        aes: true,
        avx2: true,
        fma: true,
        avx512f: true,
        avx512bw: true,
        avx512vl: true,
        vaes: true,
        vpclmulqdq: true,
        avx512vnni: true,
    });
    assert_eq!((caps >> K_NUM_CPUS_SHIFT) & 0xFF, 8);
    assert_eq!(caps & K_UP, 0);
    for bit in [
        K_CACHE64, K_64BIT, K_HAS_SSE4_2, K_HAS_AES, K_HAS_AVX2_0, K_HAS_FMA, K_HAS_AVX512F,
        K_HAS_AVX512BW, K_HAS_AVX512VL, K_HAS_VAES, K_HAS_VPCLMULQDQ, K_HAS_AVX512VNNI,
    ] {
        assert_ne!(caps & bit, 0);
    }

    let up_caps = synthesize_cpu_capabilities64(CpuFeatureInput { num_cpus: 1, ..Default::default() });
    assert_ne!(up_caps & K_UP, 0);
    assert_eq!(COMM_PAGE64_BASE_ADDRESS, 0x0000_7FFF_FFE0_0000);
    assert_eq!(COMM_PAGE_THIS_VERSION, 14);
    assert_eq!(COMM_PAGE_OFF_CPU_CAPABILITIES64, 0x010);
}

#[test]
fn hibernate_area_layout_and_checksum_validation() {
    assert_eq!(HIB_MAP_SIZE, 4 * 1024 * 1024);
    assert_eq!(DEST_COPY_AREA - SRC_COPY_AREA, HIB_MAP_SIZE);
    assert_eq!(SRC_COPY_AREA - COPY_PAGE_AREA, HIB_MAP_SIZE);
    assert_eq!(COPY_PAGE_AREA - BITMAP_AREA, HIB_MAP_SIZE);
    assert_eq!(BITMAP_AREA - IMAGE_AREA, HIB_MAP_SIZE);
    assert_eq!(IMAGE_AREA - IMAGE2_AREA, HIB_MAP_SIZE);
    assert_eq!(IMAGE2_AREA - SCRATCH_AREA, HIB_MAP_SIZE);
    assert_eq!(SCRATCH_AREA - WKDM_AREA, HIB_MAP_SIZE);

    let mut hdr = HibernateHeader::new(
        0x0020_0000,
        0x0021_0000,
        vec![
            HibPageRange { first_pfn: 0x100, page_count: 64, encrypted: false },
            HibPageRange { first_pfn: 0x200, page_count: 128, encrypted: true },
        ],
    );
    assert!(hdr.validate());
    hdr.ranges[1].encrypted = false;
    assert!(!hdr.validate());
}

fn make_desc(type_nibble: u8, s_bit: bool, dpl: u8, present: bool, l_bit: bool) -> u64 {
    ((type_nibble as u64 & 0xF) << 40)
        | ((s_bit as u64) << 44)
        | (((dpl as u64) & 0x3) << 45)
        | ((present as u64) << 47)
        | ((l_bit as u64) << 53)
}

#[test]
fn user_ldt_rejects_system_gate_and_ring0_dpl() {
    assert_eq!(LDT_AUTO_ALLOC, 0xFFFF_FFFF);
    let call_gate = make_desc(0xC, false, 3, true, false);
    assert_eq!(
        validate_user_ldt_descriptor(call_gate, true),
        Err(LdtValidationError::SystemOrGateDescriptor)
    );
    let ring0_code = make_desc(0xA, true, 0, true, false);
    assert_eq!(
        validate_user_ldt_descriptor(ring0_code, true),
        Err(LdtValidationError::PrivilegeEscalation)
    );
    let ring1_data = make_desc(0x2, true, 1, true, false);
    assert_eq!(
        validate_user_ldt_descriptor(ring1_data, true),
        Err(LdtValidationError::PrivilegeEscalation)
    );
}

#[test]
fn user_ldt_rejects_long_mode_code_escape_and_accepts_valid_user_data() {
    let not_present = make_desc(0x2, true, 3, false, false);
    assert_eq!(
        validate_user_ldt_descriptor(not_present, true),
        Err(LdtValidationError::NotPresent)
    );
    let long_mode_cs = make_desc(0xA, true, 3, true, true);
    assert_eq!(
        validate_user_ldt_descriptor(long_mode_cs, true),
        Err(LdtValidationError::LongModeCodeEscape)
    );
    assert_eq!(validate_user_ldt_descriptor(long_mode_cs, false), Ok(()));

    let valid_data = make_desc(0x2, true, 3, true, false);
    assert_eq!(validate_user_ldt_descriptor(valid_data, true), Ok(()));
}

#[test]
fn mp_desc_ist_stacks_alignment_and_non_overlap() {
    assert_eq!(FSTK_SZ, 2048);
    let valid = MpDescStackLayout {
        irq_stack: StackRegion { base: 0xFFFF_8000_0010_0000, size: 0x4000 },
        ist1_double_fault: StackRegion { base: 0xFFFF_8000_0010_5000, size: FSTK_SZ as u64 },
        ist2_mce: StackRegion { base: 0xFFFF_8000_0010_6000, size: FSTK_SZ as u64 },
        ist3_nmi: StackRegion { base: 0xFFFF_8000_0010_7000, size: FSTK_SZ as u64 },
    };
    assert!(valid.audit());

    let mut overlapping = valid;
    overlapping.ist2_mce.base = overlapping.ist1_double_fault.base + 0x100;
    assert!(!overlapping.audit());
}

#[test]
fn mp_desc_ist_stacks_reject_misaligned_and_zero_size() {
    let mut misaligned = MpDescStackLayout {
        irq_stack: StackRegion { base: 0xFFFF_8000_0010_0008, size: 0x4000 },
        ist1_double_fault: StackRegion { base: 0xFFFF_8000_0010_5000, size: FSTK_SZ as u64 },
        ist2_mce: StackRegion { base: 0xFFFF_8000_0010_6000, size: FSTK_SZ as u64 },
        ist3_nmi: StackRegion { base: 0xFFFF_8000_0010_7000, size: FSTK_SZ as u64 },
    };
    assert!(!misaligned.audit());

    misaligned.irq_stack.base = 0xFFFF_8000_0010_0000;
    misaligned.ist3_nmi.size = 0;
    assert!(!misaligned.audit());
}
