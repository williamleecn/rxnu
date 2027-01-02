#![forbid(unsafe_code)]
//! Integration tests verifying Darwin 25 `osfmk/i386/{trap.h, cpuid.h, lapic.h}`
//! constant parity in `rxnu-hal` (Wave 23 Track 4 / Phase 136).

use rxnu_hal::apic::{
    lapic_mmio_to_x2apic_msr, DEFAULT_LAPIC_PHYS, LAPIC_APR_REG, LAPIC_DEFAULT_PHYS_BASE,
    LAPIC_DFR_REG, LAPIC_EOI_REG, LAPIC_ESR_REG, LAPIC_ICR_DM_FIXED, LAPIC_ICR_DM_INIT,
    LAPIC_ICR_DM_LOWEST, LAPIC_ICR_DM_NMI, LAPIC_ICR_DM_SMI, LAPIC_ICR_DM_STARTUP,
    LAPIC_ICR_DSH_ALL_EXCL_SELF, LAPIC_ICR_DSH_ALL_INCL_SELF, LAPIC_ICR_DSH_NONE,
    LAPIC_ICR_DSH_SELF, LAPIC_ICR_HIGH_REG, LAPIC_ICR_LEVEL_ASSERT, LAPIC_ICR_LOW_REG,
    LAPIC_ICR_TRIGGER_LEVEL, LAPIC_ID_REG, LAPIC_LDR_REG, LAPIC_LVT_ERROR_REG,
    LAPIC_LVT_LINT0_REG, LAPIC_LVT_LINT1_REG, LAPIC_LVT_MASKED, LAPIC_LVT_PERFCNT_REG,
    LAPIC_LVT_THERMAL_REG, LAPIC_LVT_TIMER_ONE_SHOT, LAPIC_LVT_TIMER_PERIODIC,
    LAPIC_LVT_TIMER_REG, LAPIC_LVT_TIMER_TSC_DEADLINE, LAPIC_PPR_REG, LAPIC_SVR_ENABLE,
    LAPIC_SVR_REG, LAPIC_TIMER_CCR_REG, LAPIC_TIMER_DCR_REG, LAPIC_TIMER_ICR_REG, LAPIC_TPR_REG,
    LAPIC_VERSION_REG, MSR_IA32_X2APIC_BASE, MSR_IA32_X2APIC_EOI, MSR_IA32_X2APIC_ICR,
    MSR_IA32_X2APIC_ID, MSR_IA32_X2APIC_LVT_TIMER, MSR_IA32_X2APIC_SVR,
};
use rxnu_hal::arch::consts::*;

#[test]
fn test_trap_vectors_darwin25_parity() {
    assert_eq!(T_DIVIDE_ERROR, 0);
    assert_eq!(T_DEBUG, 1);
    assert_eq!(T_NMI, 2);
    assert_eq!(T_INT3, 3);
    assert_eq!(T_OVERFLOW, 4);
    assert_eq!(T_OUT_OF_BOUNDS, 5);
    assert_eq!(T_INVALID_OPCODE, 6);
    assert_eq!(T_NO_FPU, 7);
    assert_eq!(T_DOUBLE_FAULT, 8);
    assert_eq!(T_FPU_FAULT, 9);
    assert_eq!(T_INVALID_TSS, 10);
    assert_eq!(T_SEGMENT_NOT_PRESENT, 11);
    assert_eq!(T_STACK_FAULT, 12);
    assert_eq!(T_GENERAL_PROTECTION, 13);
    assert_eq!(T_PAGE_FAULT, 14);
    assert_eq!(T_FLOATING_POINT_ERROR, 16);
    assert_eq!(T_ALIGNMENT_CHECK, 17);
    assert_eq!(T_WATCHPOINT, 17);
    assert_eq!(T_MACHINE_CHECK, 18);
    assert_eq!(T_SSE_FLOAT_ERROR, 19);
    assert_eq!(T_VIRTUALIZATION, 20);
    assert_eq!(T_CONTROL_PROTECTION, 21);
    assert_eq!(T_PREEMPT, 255);
}

#[test]
fn test_page_fault_error_bits_distinct_and_canonical() {
    assert_eq!(T_PF_PROT, 0x1);
    assert_eq!(T_PF_WRITE, 0x2);
    assert_eq!(T_PF_USER, 0x4);
    assert_eq!(T_PF_RSVD, 0x8);
    assert_eq!(T_PF_EXECUTE, 0x10);
    assert_eq!(T_PF_PK, 0x20);

    let all = T_PF_PROT | T_PF_WRITE | T_PF_USER | T_PF_RSVD | T_PF_EXECUTE | T_PF_PK;
    assert_eq!(all, 0x3F);
    assert_eq!(all.count_ones(), 6);
}

#[test]
fn test_cpuid_leaf1_edx_ecx_feature_bits() {
    let edx_bits = [
        (CPUID_FEATURE_FPU, 0),
        (CPUID_FEATURE_VME, 1),
        (CPUID_FEATURE_DE, 2),
        (CPUID_FEATURE_PSE, 3),
        (CPUID_FEATURE_TSC, 4),
        (CPUID_FEATURE_MSR, 5),
        (CPUID_FEATURE_PAE, 6),
        (CPUID_FEATURE_MCE, 7),
        (CPUID_FEATURE_CX8, 8),
        (CPUID_FEATURE_APIC, 9),
        (CPUID_FEATURE_SEP, 11),
        (CPUID_FEATURE_MTRR, 12),
        (CPUID_FEATURE_PGE, 13),
        (CPUID_FEATURE_MCA, 14),
        (CPUID_FEATURE_CMOV, 15),
        (CPUID_FEATURE_PAT, 16),
        (CPUID_FEATURE_PSE36, 17),
        (CPUID_FEATURE_CLFSH, 19),
        (CPUID_FEATURE_MMX, 23),
        (CPUID_FEATURE_FXSR, 24),
        (CPUID_FEATURE_SSE, 25),
        (CPUID_FEATURE_SSE2, 26),
        (CPUID_FEATURE_HTT, 28),
    ];
    for (val, bit) in edx_bits {
        assert_eq!(val, 1u64 << bit);
    }

    let ecx_bits = [
        (CPUID_FEATURE_SSE3, 0),
        (CPUID_FEATURE_PCLMULQDQ, 1),
        (CPUID_FEATURE_MONITOR, 3),
        (CPUID_FEATURE_SSSE3, 9),
        (CPUID_FEATURE_FMA, 12),
        (CPUID_FEATURE_CX16, 13),
        (CPUID_FEATURE_PCID, 17),
        (CPUID_FEATURE_SSE4_1, 19),
        (CPUID_FEATURE_SSE4_2, 20),
        (CPUID_FEATURE_X2APIC, 21),
        (CPUID_FEATURE_MOVBE, 22),
        (CPUID_FEATURE_POPCNT, 23),
        (CPUID_FEATURE_TSCTMR, 24),
        (CPUID_FEATURE_AES, 25),
        (CPUID_FEATURE_XSAVE, 26),
        (CPUID_FEATURE_OSXSAVE, 27),
        (CPUID_FEATURE_AVX1_0, 28),
        (CPUID_FEATURE_F16C, 29),
        (CPUID_FEATURE_RDRAND, 30),
        (CPUID_FEATURE_VMM, 31),
    ];
    for (val, bit) in ecx_bits {
        assert_eq!(val, 1u64 << (bit + 32));
    }
}

#[test]
fn test_cpuid_leaf7_and_ext_feature_bits() {
    let leaf7_ebx = [
        (CPUID_LEAF7_FEATURE_RDWRFSGS, 0),
        (CPUID_LEAF7_FEATURE_TSC_THREAD_OFFSET, 1),
        (CPUID_LEAF7_FEATURE_BMI1, 3),
        (CPUID_LEAF7_FEATURE_AVX2, 5),
        (CPUID_LEAF7_FEATURE_SMEP, 7),
        (CPUID_LEAF7_FEATURE_BMI2, 8),
        (CPUID_LEAF7_FEATURE_ERMS, 9),
        (CPUID_LEAF7_FEATURE_INVPCID, 10),
        (CPUID_LEAF7_FEATURE_AVX512F, 16),
        (CPUID_LEAF7_FEATURE_RDSEED, 18),
        (CPUID_LEAF7_FEATURE_ADX, 19),
        (CPUID_LEAF7_FEATURE_SMAP, 20),
        (CPUID_LEAF7_FEATURE_CLFLUSHOPT, 23),
        (CPUID_LEAF7_FEATURE_CLWB, 24),
        (CPUID_LEAF7_FEATURE_SHA, 29),
    ];
    for (val, bit) in leaf7_ebx {
        assert_eq!(val, 1u64 << bit);
    }

    let leaf7_ecx = [
        (CPUID_LEAF7_FEATURE_UMIP, 2),
        (CPUID_LEAF7_FEATURE_PKU, 3),
        (CPUID_LEAF7_FEATURE_OSPKE, 4),
        (CPUID_LEAF7_FEATURE_VAES, 9),
        (CPUID_LEAF7_FEATURE_VPCLMULQDQ, 10),
    ];
    for (val, bit) in leaf7_ecx {
        assert_eq!(val, 1u64 << (bit + 32));
    }

    let leaf7_edx = [
        (CPUID_LEAF7_FEATURE_FSRM, 4),
        (CPUID_LEAF7_FEATURE_IBRS_IBPB, 26),
        (CPUID_LEAF7_FEATURE_STIBP, 27),
        (CPUID_LEAF7_FEATURE_L1DF, 28),
        (CPUID_LEAF7_FEATURE_ACAPMSR, 29),
        (CPUID_LEAF7_FEATURE_SSBD, 31),
    ];
    for (val, bit) in leaf7_edx {
        assert_eq!(val, 1u64 << bit);
    }

    assert_eq!(CPUID_EXTFEATURE_SYSCALL, 1u64 << 11);
    assert_eq!(CPUID_EXTFEATURE_XD, 1u64 << 20);
    assert_eq!(CPUID_EXTFEATURE_PDPE1GB, 1u64 << 26);
    assert_eq!(CPUID_EXTFEATURE_RDTSCP, 1u64 << 27);
    assert_eq!(CPUID_EXTFEATURE_EM64T, 1u64 << 29);
    assert_eq!(CPUID_EXTFEATURE_LAHF, 1u64 << 32);
    assert_eq!(CPUID_EXTFEATURE_LZCNT, 1u64 << (5 + 32));
    assert_eq!(CPUID_EXTFEATURE_PREFETCHW, 1u64 << (8 + 32));
}

#[test]
fn test_lapic_xapic_mmio_and_x2apic_msr_mapping() {
    assert_eq!(LAPIC_DEFAULT_PHYS_BASE, 0xFEE0_0000);
    assert_eq!(LAPIC_DEFAULT_PHYS_BASE, DEFAULT_LAPIC_PHYS);
    assert_eq!(MSR_IA32_X2APIC_BASE, 0x800);

    assert_eq!(lapic_mmio_to_x2apic_msr(LAPIC_ID_REG), MSR_IA32_X2APIC_ID);
    assert_eq!(lapic_mmio_to_x2apic_msr(LAPIC_EOI_REG), MSR_IA32_X2APIC_EOI);
    assert_eq!(lapic_mmio_to_x2apic_msr(LAPIC_SVR_REG), MSR_IA32_X2APIC_SVR);
    assert_eq!(lapic_mmio_to_x2apic_msr(LAPIC_ICR_LOW_REG), MSR_IA32_X2APIC_ICR);
    assert_eq!(
        lapic_mmio_to_x2apic_msr(LAPIC_LVT_TIMER_REG),
        MSR_IA32_X2APIC_LVT_TIMER
    );

    let regs = [
        (LAPIC_ID_REG, 0x020),
        (LAPIC_VERSION_REG, 0x030),
        (LAPIC_TPR_REG, 0x080),
        (LAPIC_APR_REG, 0x090),
        (LAPIC_PPR_REG, 0x0A0),
        (LAPIC_EOI_REG, 0x0B0),
        (LAPIC_LDR_REG, 0x0D0),
        (LAPIC_DFR_REG, 0x0E0),
        (LAPIC_SVR_REG, 0x0F0),
        (LAPIC_ESR_REG, 0x280),
        (LAPIC_ICR_LOW_REG, 0x300),
        (LAPIC_ICR_HIGH_REG, 0x310),
        (LAPIC_LVT_TIMER_REG, 0x320),
        (LAPIC_LVT_THERMAL_REG, 0x330),
        (LAPIC_LVT_PERFCNT_REG, 0x340),
        (LAPIC_LVT_LINT0_REG, 0x350),
        (LAPIC_LVT_LINT1_REG, 0x360),
        (LAPIC_LVT_ERROR_REG, 0x370),
        (LAPIC_TIMER_ICR_REG, 0x380),
        (LAPIC_TIMER_CCR_REG, 0x390),
        (LAPIC_TIMER_DCR_REG, 0x3E0),
    ];
    for (reg, expected) in regs {
        assert_eq!(reg, expected);
        assert_eq!(reg & 0xF, 0);
        assert_eq!(lapic_mmio_to_x2apic_msr(reg), 0x800 + (expected >> 4));
    }
}

#[test]
fn test_lapic_svr_lvt_and_icr_flags() {
    assert_eq!(LAPIC_SVR_ENABLE, 0x100);
    assert_eq!(LAPIC_LVT_MASKED, 1 << 16);
    assert_eq!(LAPIC_LVT_TIMER_ONE_SHOT, 0 << 17);
    assert_eq!(LAPIC_LVT_TIMER_PERIODIC, 1 << 17);
    assert_eq!(LAPIC_LVT_TIMER_TSC_DEADLINE, 2 << 17);

    assert_eq!(LAPIC_ICR_DM_FIXED, 0x000);
    assert_eq!(LAPIC_ICR_DM_LOWEST, 0x100);
    assert_eq!(LAPIC_ICR_DM_SMI, 0x200);
    assert_eq!(LAPIC_ICR_DM_NMI, 0x400);
    assert_eq!(LAPIC_ICR_DM_INIT, 0x500);
    assert_eq!(LAPIC_ICR_DM_STARTUP, 0x600);
    assert_eq!(LAPIC_ICR_LEVEL_ASSERT, 0x4000);
    assert_eq!(LAPIC_ICR_TRIGGER_LEVEL, 0x8000);
    assert_eq!(LAPIC_ICR_DSH_NONE, 0x00000);
    assert_eq!(LAPIC_ICR_DSH_SELF, 0x40000);
    assert_eq!(LAPIC_ICR_DSH_ALL_INCL_SELF, 0x80000);
    assert_eq!(LAPIC_ICR_DSH_ALL_EXCL_SELF, 0xC0000);

    // Classic INIT assert command encoding matches SDM/XNU
    let init_assert = LAPIC_ICR_DM_INIT | LAPIC_ICR_LEVEL_ASSERT;
    assert_eq!(init_assert, 0x4500);
    // Classic SIPI vector 0x08 encoding
    let sipi = LAPIC_ICR_DM_STARTUP | 0x08;
    assert_eq!(sipi, 0x0608);
}
