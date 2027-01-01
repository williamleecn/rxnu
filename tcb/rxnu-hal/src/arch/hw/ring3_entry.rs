//! `x86_64` FPU/SSE/AVX `XSAVE64`/`XRSTOR64` (+ `FXSAVE64`/`FXRSTOR64` fallback), `CPUID`, MSR/GS helpers, and re-entrant Ring 3 entry.

use super::*;

#[path = "ring3_reentrant_p64.rs"]
mod ring3_reentrant_p64;
pub(in crate::arch) use self::ring3_reentrant_p64::*;

#[inline]
pub unsafe fn hw_fxsave64(dst: &mut FxsaveArea) {
    let ptr = dst.0.as_mut_ptr();
    if (ptr as usize & 0xF) == 0 {
        asm!("fxsave64 [{}]", in(reg) ptr, options(nostack, preserves_flags));
    } else {
        let cpu = current_cpu_slot();
        let scratch = core::ptr::addr_of_mut!(PER_CPU_ALIGNED_FX_SCRATCH[cpu]) as *mut u8;
        asm!("fxsave64 [{}]", in(reg) scratch, options(nostack, preserves_flags));
        core::ptr::copy_nonoverlapping(scratch, ptr, FxsaveArea::SIZE);
    }
}

#[inline]
pub unsafe fn hw_fxrstor64(src: &FxsaveArea) {
    let ptr = src.0.as_ptr();
    if (ptr as usize & 0xF) == 0 {
        asm!("fxrstor64 [{}]", in(reg) ptr, options(nostack, preserves_flags));
    } else {
        let cpu = current_cpu_slot();
        let scratch = core::ptr::addr_of_mut!(PER_CPU_ALIGNED_FX_SCRATCH[cpu]) as *mut u8;
        core::ptr::copy_nonoverlapping(ptr, scratch, FxsaveArea::SIZE);
        asm!("fxrstor64 [{}]", in(reg) scratch, options(nostack, preserves_flags));
    }
}

/// Saves full `x87 + SSE (XMM0..15) + AVX (YMM0_H..15_H)` architectural state using 64-byte-aligned
/// `xsave64` (`RFBM = 0x7`) when `CR4.OSXSAVE` & `XCR0 = 0x7` are active, pre-initializing the
/// per-CPU scratch buffer so Intel XSAVE init-optimization (`XSTATE_BV[i] == 0`) never leaks stale bytes.
#[inline]
pub unsafe fn hw_xsave_simd(dst_fx: &mut FxsaveArea, dst_ymm: &mut AvxYmmHiArea) {
    if XSAVE_AVX_ACTIVE.load(Ordering::Acquire) {
        let prev_rf: u64;
        asm!("pushfq; pop {}; cli", out(reg) prev_rf, options(nomem));
        let cpu = current_cpu_slot();
        let sc = &mut PER_CPU_ALIGNED_XSAVE_SCRATCH[cpu];
        sc.fx = FxsaveArea::new_default().0;
        sc.xhdr = [0u8; 64];
        sc.ymm_hi = [0u8; 256];
        let sc_ptr = sc as *mut AlignedXsave64Scratch as *mut u8;
        asm!(
            "xsave64 [{}]",
            in(reg) sc_ptr,
            in("eax") 0x7u32,
            in("edx") 0u32,
            options(nostack, preserves_flags),
        );
        dst_fx.0 = sc.fx;
        if (sc.xhdr[0] & 0x4) != 0 {
            dst_ymm.0 = sc.ymm_hi;
        } else {
            dst_ymm.0 = [0u8; 256];
        }
        if (prev_rf & (1 << 9)) != 0 {
            asm!("sti", options(nomem, nostack));
        }
    } else {
        hw_fxsave64(dst_fx);
        *dst_ymm = AvxYmmHiArea::ZERO;
    }
}

/// Restores full `x87 + SSE (XMM0..15) + AVX (YMM0_H..15_H)` architectural state using 64-byte-aligned
/// `xrstor64` (`RFBM = 0x7`, `XSTATE_BV = 0x7`, `XCOMP_BV = 0`, masked `MXCSR`) when `XCR0 = 0x7` is active.
#[inline]
pub unsafe fn hw_xrstor_simd(src_fx: &FxsaveArea, src_ymm: &AvxYmmHiArea) {
    if XSAVE_AVX_ACTIVE.load(Ordering::Acquire) {
        let prev_rf: u64;
        asm!("pushfq; pop {}; cli", out(reg) prev_rf, options(nomem));
        let cpu = current_cpu_slot();
        let sc = &mut PER_CPU_ALIGNED_XSAVE_SCRATCH[cpu];
        sc.fx = src_fx.0;
        sc.fx[26] = 0;
        sc.fx[27] = 0;
        sc.xhdr = [0u8; 64];
        sc.xhdr[0] = 0x7;
        sc.ymm_hi = src_ymm.0;
        let sc_ptr = sc as *const AlignedXsave64Scratch as *const u8;
        asm!(
            "xrstor64 [{}]",
            in(reg) sc_ptr,
            in("eax") 0x7u32,
            in("edx") 0u32,
            options(nostack, preserves_flags),
        );
        if (prev_rf & (1 << 9)) != 0 {
            asm!("sti", options(nomem, nostack));
        }
    } else {
        hw_fxrstor64(src_fx);
    }
}

pub unsafe fn enable_cpu_simd_and_fpu() {
    let mut cr0: u64;
    asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
    cr0 &= !(1u64 << 2); // Clear CR0.EM
    cr0 &= !(1u64 << 3); // Clear CR0.TS
    cr0 |= (1u64 << 1) | (1u64 << 5); // Set CR0.MP | CR0.NE
    asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack));

    let (max_leaf, _, _, _) = raw_cpuid(0, 0);
    let (_eax, _ebx, ecx, edx) = raw_cpuid(1, 0);
    let has_pat = (edx & (1 << 16)) != 0;
    let has_pcid = (ecx & (1 << 17)) != 0;
    let has_xsave = (ecx & (1 << 26)) != 0;
    let has_avx = (ecx & (1 << 28)) != 0;
    let has_smep = max_leaf >= 7 && (raw_cpuid(7, 0).1 & (1 << 7)) != 0;

    let mut cr4: u64;
    asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
    cr4 |= (1u64 << 9) | (1u64 << 10); // Set CR4.OSFXSR | CR4.OSXMMEXCPT
    if has_xsave {
        cr4 |= 1u64 << 18; // Set CR4.OSXSAVE for AVX/AVX2 (`x86-64-v3` Darwin 25 frameworks & Go 1.23)
    }
    if has_smep {
        cr4 |= 1u64 << 20; // CPUID-gated CR4.SMEP (forbid kernel execution of PTE_USER pages)
    }
    asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));

    // Program `IA32_PAT` (0x277): keep PA0..PA3 unchanged (WB/WT/UC-/UC), set PA4=WC (0x01).
    if has_pat {
        const IA32_PAT_MSR: u32 = 0x277;
        const PAT_VALUE: u64 = 0x0007_0401_0007_0406;
        wrmsr(IA32_PAT_MSR, PAT_VALUE);
    }
    crate::arch::latch_cpu_security_caps(has_pat, has_smep, has_pcid);

    if has_xsave {
        let xcr0: u32 = if has_avx { 0x7 } else { 0x3 };
        asm!(
            "xsetbv",
            in("ecx") 0u32,
            in("eax") xcr0,
            in("edx") 0u32,
            options(nomem, nostack)
        );
    }
    XSAVE_AVX_ACTIVE.store(has_xsave && has_avx, Ordering::Release);

    asm!("fninit", options(nomem, nostack));
    let mxcsr: u32 = DEFAULT_SSE_MXCSR;
    asm!("ldmxcsr [{}]", in(reg) &mxcsr, options(nostack, preserves_flags));
    let clean_fx = FxsaveArea::new_default();
    let clean_ymm = AvxYmmHiArea::ZERO;
    hw_xrstor_simd(&clean_fx, &clean_ymm);
}

#[inline]
unsafe fn raw_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let (eax, ebx, ecx, edx): (u32, u32, u32, u32);
    asm!(
        "push rbx",
        "cpuid",
        "mov {ebx_out:e}, ebx",
        "pop rbx",
        inout("eax") leaf => eax,
        inout("ecx") subleaf => ecx,
        ebx_out = out(reg) ebx,
        lateout("edx") edx,
        options(nostack, preserves_flags),
    );
    (eax, ebx, ecx, edx)
}

pub unsafe fn probe_cpu_brand_string() -> ([u8; 48], usize) {
    let mut raw = [0u8; 48];
    let (max_ext, _, _, _) = raw_cpuid(0x8000_0000, 0);
    if max_ext < 0x8000_0004 {
        return (raw, 0);
    }
    for (i, leaf) in [0x8000_0002u32, 0x8000_0003, 0x8000_0004].iter().enumerate() {
        let (a, b, c, d) = raw_cpuid(*leaf, 0);
        let base = i * 16;
        raw[base..base + 4].copy_from_slice(&a.to_le_bytes());
        raw[base + 4..base + 8].copy_from_slice(&b.to_le_bytes());
        raw[base + 8..base + 12].copy_from_slice(&c.to_le_bytes());
        raw[base + 12..base + 16].copy_from_slice(&d.to_le_bytes());
    }
    let nul_end = raw.iter().position(|&b| b == 0).unwrap_or(48);
    let mut start = 0usize;
    while start < nul_end && raw[start] == b' ' {
        start += 1;
    }
    let mut end = nul_end;
    while end > start && raw[end - 1] == b' ' {
        end -= 1;
    }
    let len = end.saturating_sub(start);
    let mut trimmed = [0u8; 48];
    if len > 0 {
        trimmed[..len].copy_from_slice(&raw[start..end]);
    }
    (trimmed, len)
}

pub unsafe fn probe_cpu_simd_capabilities() -> CpuSimdCapabilities {
    let (max_leaf, _, _, _) = raw_cpuid(0, 0);
    let (_eax, _ebx, ecx, edx) = raw_cpuid(1, 0);
    let leaf7_ebx = if max_leaf >= 7 { raw_cpuid(7, 0).1 } else { 0 };
    let cr0: u64;
    let cr4: u64;
    asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
    asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));

    let mut idtr = DescriptorTablePtr { limit: 0, base: 0 };
    asm!("sidt [{}]", in(reg) &mut idtr, options(nostack, preserves_flags));

    CpuSimdCapabilities {
        has_mmx: (edx & (1 << 23)) != 0,
        has_sse: (edx & (1 << 25)) != 0,
        has_sse2: (edx & (1 << 26)) != 0,
        has_sse3: (ecx & (1 << 0)) != 0,
        has_ssse3: (ecx & (1 << 9)) != 0,
        has_sse4_1: (ecx & (1 << 19)) != 0,
        has_sse4_2: (ecx & (1 << 20)) != 0,
        has_aes: (ecx & (1 << 25)) != 0,
        has_pclmulqdq: (ecx & (1 << 1)) != 0,
        has_rdrand: (ecx & (1 << 30)) != 0,
        has_avx: (ecx & (1 << 28)) != 0,
        has_avx2: (leaf7_ebx & (1 << 5)) != 0,
        has_fma: (ecx & (1 << 12)) != 0,
        has_f16c: (ecx & (1 << 29)) != 0,
        has_erms: (leaf7_ebx & (1 << 9)) != 0,
        has_bmi1: (leaf7_ebx & (1 << 3)) != 0,
        has_bmi2: (leaf7_ebx & (1 << 8)) != 0,
        has_rdseed: (leaf7_ebx & (1 << 18)) != 0,
        cr0_mp_enabled: (cr0 & (1 << 1)) != 0,
        cr0_em_cleared: (cr0 & (1 << 2)) == 0,
        cr4_osfxsr_enabled: (cr4 & (1 << 9)) != 0,
        cr4_osxmmexcpt_enabled: (cr4 & (1 << 10)) != 0,
        sidt_cpu_number: idtr.limit & 0x0FFF,
    }
}

#[inline]
pub unsafe fn get_current_syscall_fxsave() -> FxsaveArea {
    let cpu = current_cpu_slot();
    let slot = PER_CPU_NEST_DEPTH[cpu]
        .saturating_sub(1)
        .min(MAX_RING3_NESTING - 1);
    PER_CPU_FXSAVE_SLOTS[cpu][slot]
}

#[inline]
pub unsafe fn get_current_syscall_ymm_hi() -> AvxYmmHiArea {
    let cpu = current_cpu_slot();
    let slot = PER_CPU_NEST_DEPTH[cpu]
        .saturating_sub(1)
        .min(MAX_RING3_NESTING - 1);
    PER_CPU_YMM_HI_SLOTS[cpu][slot]
}
