//! `x86_64` FPU/SSE/AVX `XSAVE64`/`XRSTOR64` (+ `FXSAVE64`/`FXRSTOR64` fallback), `CPUID`, MSR/GS helpers, and re-entrant Ring 3 entry.

use super::*;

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

    let (_eax, _ebx, ecx, _edx) = raw_cpuid(1, 0);
    let has_xsave = (ecx & (1 << 26)) != 0;
    let has_avx = (ecx & (1 << 28)) != 0;

    let mut cr4: u64;
    asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
    cr4 |= (1u64 << 9) | (1u64 << 10); // Set CR4.OSFXSR | CR4.OSXMMEXCPT
    if has_xsave {
        cr4 |= 1u64 << 18; // Set CR4.OSXSAVE for AVX/AVX2 (`x86-64-v3` Darwin 25 frameworks & Go 1.23)
    }
    asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));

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

pub unsafe fn probe_cpu_simd_capabilities() -> CpuSimdCapabilities {
    let (_eax, _ebx, ecx, edx) = raw_cpuid(1, 0);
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

#[unsafe(naked)]
unsafe extern "sysv64" fn enter_ring3_raw(
    user_rip: u64,
    user_rsp: u64,
    arg0_rdi: u64,
    arg1_rsi: u64,
    arg2_rdx: u64,
    user_rflags: u64,
) -> i64 {
    naked_asm!(
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov gs:[16], rsp",
        "mov r11, r9",
        "mov r9, rdi",
        "mov r10, rsi",
        "mov rdi, rdx",
        "mov rsi, rcx",
        "mov rdx, r8",
        "mov rcx, r9",
        "mov ax, {uds}",
        "mov ds, ax",
        "mov es, ax",
        "mov rsp, r10",
        "swapgs",
        "sysretq",
        uds = const USER_DS_RPL3,
    );
}

#[unsafe(naked)]
unsafe extern "sysv64" fn enter_forked_ring3_raw() -> i64 {
    naked_asm!(
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov gs:[16], rsp",
        "mov ax, {uds}",
        "mov ds, ax",
        "mov es, ax",
        "mov rsp, gs:[24]",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "swapgs",
        "iretq",
        uds = const USER_DS_RPL3,
    );
}

pub unsafe fn enter_forked_ring3_reentrant(
    raw_ctx: &SavedRing3Context,
) -> Result<i64, crate::HalError> {
    let prev_rflags: u64;
    asm!("pushfq; pop {}; cli", out(reg) prev_rflags, options(nomem));
    let ctx = raw_ctx.sanitized_for_ring3();
    let cpu = current_cpu_slot();
    let depth = PER_CPU_NEST_DEPTH[cpu];
    if depth >= MAX_RING3_NESTING {
        if (prev_rflags & (1 << 9)) != 0 {
            asm!("sti", options(nomem, nostack));
        }
        return Err(crate::HalError::OutOfMemory);
    }
    record_cpu_ring3_dispatch(cpu);

    let prev_krsp = PER_CPU_GS_SCRATCH[cpu].kernel_rsp;
    let prev_ursp = PER_CPU_GS_SCRATCH[cpu].user_rsp;
    let prev_saved_r0_rsp = PER_CPU_GS_SCRATCH[cpu].ring0_saved_rsp;
    let prev_gs_base = rdmsr(0xC000_0101);
    let prev_kernel_gs_base = rdmsr(0xC000_0102);
    let prev_cr3 = active_cr3();
    let prev_slot_fx = PER_CPU_FXSAVE_SLOTS[cpu][depth];
    let prev_slot_ymm = PER_CPU_YMM_HI_SLOTS[cpu][depth];
    let mut prev_live_fx = FxsaveArea::new_default();
    let mut prev_live_ymm = AvxYmmHiArea::ZERO;
    hw_xsave_simd(&mut prev_live_fx, &mut prev_live_ymm);

    PER_CPU_NEST_DEPTH[cpu] = depth + 1;
    let child_krsp = ring0_stack_top(cpu, depth);
    PER_CPU_GS_SCRATCH[cpu].kernel_rsp = child_krsp;
    PER_CPU_GS_SCRATCH[cpu].switch_buf_ptr =
        core::ptr::addr_of!(PER_CPU_GS_SCRATCH[cpu].switch_iret_buf) as u64;
    PER_CPU_TSS[cpu].rsp[0] = child_krsp;

    let scratch_va = core::ptr::addr_of!(PER_CPU_GS_SCRATCH[cpu]) as u64;
    wrmsr(0xC000_0101, scratch_va);
    wrmsr(0xC000_0102, ctx.user_gs_base);
    if ctx.cr3_phys != 0 {
        switch_cr3(ctx.cr3_phys);
    }
    hw_xrstor_simd(&ctx.fxsave, &ctx.ymm_hi);

    let buf = core::ptr::addr_of_mut!(PER_CPU_GS_SCRATCH[cpu].switch_iret_buf) as *mut u64;
    buf.add(0).write(ctx.r15);
    buf.add(1).write(ctx.r14);
    buf.add(2).write(ctx.r13);
    buf.add(3).write(ctx.r12);
    buf.add(4).write(ctx.rbp);
    buf.add(5).write(ctx.rbx);
    buf.add(6).write(ctx.r11);
    buf.add(7).write(ctx.r10);
    buf.add(8).write(ctx.r9);
    buf.add(9).write(ctx.r8);
    buf.add(10).write(ctx.rdi);
    buf.add(11).write(ctx.rsi);
    buf.add(12).write(ctx.rdx);
    buf.add(13).write(ctx.rcx);
    buf.add(14).write(ctx.rax);
    buf.add(15).write(ctx.rip);
    buf.add(16).write(ctx.cs);
    buf.add(17).write(ctx.rflags);
    buf.add(18).write(ctx.rsp);
    buf.add(19).write(ctx.ss);

    let exit_code = enter_forked_ring3_raw();

    stop_lapic_timer();
    switch_cr3(prev_cr3);
    PER_CPU_NEST_DEPTH[cpu] = depth;
    PER_CPU_FXSAVE_SLOTS[cpu][depth] = prev_slot_fx;
    PER_CPU_YMM_HI_SLOTS[cpu][depth] = prev_slot_ymm;
    hw_xrstor_simd(&prev_live_fx, &prev_live_ymm);
    PER_CPU_GS_SCRATCH[cpu].kernel_rsp = prev_krsp;
    PER_CPU_GS_SCRATCH[cpu].user_rsp = prev_ursp;
    PER_CPU_GS_SCRATCH[cpu].ring0_saved_rsp = prev_saved_r0_rsp;
    PER_CPU_TSS[cpu].rsp[0] = prev_krsp;
    wrmsr(0xC000_0101, prev_gs_base);
    wrmsr(0xC000_0102, prev_kernel_gs_base);
    if (prev_rflags & (1 << 9)) != 0 {
        asm!("sti", options(nomem, nostack));
    }

    Ok(exit_code)
}

pub unsafe fn enter_ring3_reentrant(
    user_rip: u64,
    user_rsp: u64,
    arg0_rdi: u64,
    arg1_rsi: u64,
    arg2_rdx: u64,
    cr3_phys: u64,
    enable_interrupts: bool,
) -> Result<i64, crate::HalError> {
    let prev_rflags: u64;
    asm!("pushfq; pop {}; cli", out(reg) prev_rflags, options(nomem));
    let cpu = current_cpu_slot();
    let depth = PER_CPU_NEST_DEPTH[cpu];
    if depth >= MAX_RING3_NESTING {
        if (prev_rflags & (1 << 9)) != 0 {
            asm!("sti", options(nomem, nostack));
        }
        return Err(crate::HalError::OutOfMemory);
    }
    record_cpu_ring3_dispatch(cpu);

    let prev_krsp = PER_CPU_GS_SCRATCH[cpu].kernel_rsp;
    let prev_ursp = PER_CPU_GS_SCRATCH[cpu].user_rsp;
    let prev_saved_r0_rsp = PER_CPU_GS_SCRATCH[cpu].ring0_saved_rsp;
    let prev_gs_base = rdmsr(0xC000_0101);
    let prev_kernel_gs_base = rdmsr(0xC000_0102);
    let prev_cr3 = active_cr3();
    let prev_slot_fx = PER_CPU_FXSAVE_SLOTS[cpu][depth];
    let prev_slot_ymm = PER_CPU_YMM_HI_SLOTS[cpu][depth];
    let mut prev_live_fx = FxsaveArea::new_default();
    let mut prev_live_ymm = AvxYmmHiArea::ZERO;
    hw_xsave_simd(&mut prev_live_fx, &mut prev_live_ymm);

    PER_CPU_NEST_DEPTH[cpu] = depth + 1;
    let child_krsp = ring0_stack_top(cpu, depth);
    PER_CPU_GS_SCRATCH[cpu].kernel_rsp = child_krsp;
    PER_CPU_GS_SCRATCH[cpu].switch_buf_ptr =
        core::ptr::addr_of!(PER_CPU_GS_SCRATCH[cpu].switch_iret_buf) as u64;
    PER_CPU_TSS[cpu].rsp[0] = child_krsp;

    let scratch_va = core::ptr::addr_of!(PER_CPU_GS_SCRATCH[cpu]) as u64;
    wrmsr(0xC000_0101, scratch_va);
    wrmsr(0xC000_0102, 0);
    if cr3_phys != 0 {
        switch_cr3(cr3_phys);
    }
    let clean_fx = FxsaveArea::new_default();
    let clean_ymm = AvxYmmHiArea::ZERO;
    hw_xrstor_simd(&clean_fx, &clean_ymm);

    let rflags = if enable_interrupts { 0x202 } else { 0x002 };
    let exit_code = enter_ring3_raw(user_rip, user_rsp, arg0_rdi, arg1_rsi, arg2_rdx, rflags);

    stop_lapic_timer();
    switch_cr3(prev_cr3);
    PER_CPU_NEST_DEPTH[cpu] = depth;
    PER_CPU_FXSAVE_SLOTS[cpu][depth] = prev_slot_fx;
    PER_CPU_YMM_HI_SLOTS[cpu][depth] = prev_slot_ymm;
    hw_xrstor_simd(&prev_live_fx, &prev_live_ymm);
    PER_CPU_GS_SCRATCH[cpu].kernel_rsp = prev_krsp;
    PER_CPU_GS_SCRATCH[cpu].user_rsp = prev_ursp;
    PER_CPU_GS_SCRATCH[cpu].ring0_saved_rsp = prev_saved_r0_rsp;
    PER_CPU_TSS[cpu].rsp[0] = prev_krsp;
    wrmsr(0xC000_0101, prev_gs_base);
    wrmsr(0xC000_0102, prev_kernel_gs_base);
    if (prev_rflags & (1 << 9)) != 0 {
        asm!("sti", options(nomem, nostack));
    }

    Ok(exit_code)
}

#[inline]
pub unsafe fn set_swapped_user_gs_base(user_tls_vaddr: u64) {
    wrmsr(0xC000_0102, user_tls_vaddr);
}

#[inline]
pub unsafe fn get_swapped_user_gs_base() -> u64 {
    rdmsr(0xC000_0102)
}

#[inline]
pub(super) unsafe fn rdmsr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack));
    ((high as u64) << 32) | (low as u64)
}

#[inline]
pub(super) unsafe fn wrmsr(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    asm!("wrmsr", in("ecx") msr, in("eax") low, in("edx") high, options(nomem, nostack));
}

#[inline]
pub(super) unsafe fn save_current_cpu_syscall_fx() {
    let cpu = current_cpu_slot();
    let slot = PER_CPU_NEST_DEPTH[cpu]
        .saturating_sub(1)
        .min(MAX_RING3_NESTING - 1);
    hw_xsave_simd(
        &mut PER_CPU_FXSAVE_SLOTS[cpu][slot],
        &mut PER_CPU_YMM_HI_SLOTS[cpu][slot],
    );
}

#[inline]
pub(super) unsafe fn restore_current_cpu_syscall_fx() {
    let cpu = current_cpu_slot();
    let slot = PER_CPU_NEST_DEPTH[cpu]
        .saturating_sub(1)
        .min(MAX_RING3_NESTING - 1);
    hw_xrstor_simd(
        &PER_CPU_FXSAVE_SLOTS[cpu][slot],
        &PER_CPU_YMM_HI_SLOTS[cpu][slot],
    );
}
