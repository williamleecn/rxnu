//! Re-Entrant CPL=3 Ring 3 Entry (`SYSRETQ` & Forked `IRETQ`), MSR/GS Helpers, & Per-CPU SIMD Save/Restore.

use super::*;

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

static mut PER_CPU_WARM_RING3: [bool; MAX_SMP_CPUS] = [false; MAX_SMP_CPUS];
static mut PER_CPU_USER_GS_CACHED: [u64; MAX_SMP_CPUS] = [0; MAX_SMP_CPUS];
static mut PER_CPU_USER_GS_VALID: [bool; MAX_SMP_CPUS] = [false; MAX_SMP_CPUS];

/// Exits warm Ring 3 supervisor mode on the current CPU, restoring `kernel_cr3` and resetting
/// `IA32_GS_BASE` to `0` before entering cold idle (`hlt`) or releasing `PER_CPU_ACTIVE_PROC`.
pub unsafe fn finish_warm_ring3_burst_hw() {
    let cpu = current_cpu_slot();
    restore_kernel_cr3();
    if cpu < MAX_SMP_CPUS && PER_CPU_WARM_RING3[cpu] {
        PER_CPU_WARM_RING3[cpu] = false;
        PER_CPU_USER_GS_VALID[cpu] = false;
        wrmsr(0xC000_0101, 0);
    }
}

pub unsafe fn enter_forked_ring3_reentrant(
    raw_ctx: &SavedRing3Context,
    keep_timer: bool,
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

    let warm_fast = keep_timer && depth == 0;
    let prev_krsp = PER_CPU_GS_SCRATCH[cpu].kernel_rsp;
    let prev_ursp = PER_CPU_GS_SCRATCH[cpu].user_rsp;
    let prev_saved_r0_rsp = PER_CPU_GS_SCRATCH[cpu].ring0_saved_rsp;
    let (prev_gs_base, prev_kernel_gs_base, prev_cr3, prev_slot_fx, prev_slot_ymm, prev_live_fx, prev_live_ymm) =
        if warm_fast {
            (0u64, 0u64, 0u64, FxsaveArea::new_default(), AvxYmmHiArea::ZERO, FxsaveArea::new_default(), AvxYmmHiArea::ZERO)
        } else {
            let g0 = rdmsr(0xC000_0101);
            let g1 = rdmsr(0xC000_0102);
            let c3 = active_cr3();
            let sfx = PER_CPU_FXSAVE_SLOTS[cpu][depth];
            let symm = PER_CPU_YMM_HI_SLOTS[cpu][depth];
            let mut lfx = FxsaveArea::new_default();
            let mut lymm = AvxYmmHiArea::ZERO;
            hw_xsave_simd(&mut lfx, &mut lymm);
            (g0, g1, c3, sfx, symm, lfx, lymm)
        };

    PER_CPU_NEST_DEPTH[cpu] = depth + 1;
    let child_krsp = ring0_stack_top(cpu, depth);
    PER_CPU_GS_SCRATCH[cpu].kernel_rsp = child_krsp;
    PER_CPU_GS_SCRATCH[cpu].switch_buf_ptr =
        core::ptr::addr_of!(PER_CPU_GS_SCRATCH[cpu].switch_iret_buf) as u64;
    PER_CPU_TSS[cpu].rsp[0] = child_krsp;

    let scratch_va = core::ptr::addr_of!(PER_CPU_GS_SCRATCH[cpu]) as u64;
    if warm_fast {
        if PER_CPU_WARM_RING3[cpu] {
            // Prior Ring 3 exit left `KERNEL_GS_BASE == scratch_va` and `GS_BASE == last_user_gs`.
            // One 2 ns `swapgs` (0 VMEXITs!) restores `GS_BASE == scratch_va`!
            asm!("swapgs", options(nomem, nostack));
        } else {
            wrmsr(0xC000_0101, scratch_va);
            PER_CPU_WARM_RING3[cpu] = true;
            PER_CPU_USER_GS_VALID[cpu] = false;
        }
        set_swapped_user_gs_base(ctx.user_gs_base);
    } else {
        PER_CPU_WARM_RING3[cpu] = false;
        PER_CPU_USER_GS_VALID[cpu] = false;
        wrmsr(0xC000_0101, scratch_va);
        set_swapped_user_gs_base(ctx.user_gs_base);
    }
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

    PER_CPU_NEST_DEPTH[cpu] = depth;
    PER_CPU_GS_SCRATCH[cpu].kernel_rsp = prev_krsp;
    PER_CPU_GS_SCRATCH[cpu].user_rsp = prev_ursp;
    PER_CPU_GS_SCRATCH[cpu].ring0_saved_rsp = prev_saved_r0_rsp;
    PER_CPU_TSS[cpu].rsp[0] = prev_krsp;
    if !warm_fast {
        if !keep_timer {
            stop_lapic_timer();
        }
        switch_cr3(prev_cr3);
        PER_CPU_FXSAVE_SLOTS[cpu][depth] = prev_slot_fx;
        PER_CPU_YMM_HI_SLOTS[cpu][depth] = prev_slot_ymm;
        hw_xrstor_simd(&prev_live_fx, &prev_live_ymm);
        PER_CPU_USER_GS_VALID[cpu] = false;
        wrmsr(0xC000_0101, prev_gs_base);
        wrmsr(0xC000_0102, prev_kernel_gs_base);
    }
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
    if !crate::arch::is_safe_sysret_rip_rsp(user_rip, user_rsp) {
        return Err(crate::HalError::InvalidArgument);
    }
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
    PER_CPU_WARM_RING3[cpu] = false;
    PER_CPU_USER_GS_VALID[cpu] = false;
    wrmsr(0xC000_0101, scratch_va);
    set_swapped_user_gs_base(0);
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
    PER_CPU_USER_GS_VALID[cpu] = false;
    wrmsr(0xC000_0101, prev_gs_base);
    wrmsr(0xC000_0102, prev_kernel_gs_base);
    if (prev_rflags & (1 << 9)) != 0 {
        asm!("sti", options(nomem, nostack));
    }

    Ok(exit_code)
}

#[inline]
pub unsafe fn set_swapped_user_gs_base(user_tls_vaddr: u64) {
    let cpu = current_cpu_slot();
    if cpu < MAX_SMP_CPUS && PER_CPU_USER_GS_VALID[cpu] && PER_CPU_USER_GS_CACHED[cpu] == user_tls_vaddr {
        return;
    }
    wrmsr(0xC000_0102, user_tls_vaddr);
    if cpu < MAX_SMP_CPUS {
        PER_CPU_USER_GS_CACHED[cpu] = user_tls_vaddr;
        PER_CPU_USER_GS_VALID[cpu] = true;
    }
}

#[inline]
pub unsafe fn get_swapped_user_gs_base() -> u64 {
    let cpu = current_cpu_slot();
    if cpu < MAX_SMP_CPUS && PER_CPU_USER_GS_VALID[cpu] {
        return PER_CPU_USER_GS_CACHED[cpu];
    }
    let val = rdmsr(0xC000_0102);
    if cpu < MAX_SMP_CPUS {
        PER_CPU_USER_GS_CACHED[cpu] = val;
        PER_CPU_USER_GS_VALID[cpu] = true;
    }
    val
}

#[inline]
pub(in crate::arch) unsafe fn rdmsr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack));
    ((high as u64) << 32) | (low as u64)
}

#[inline]
pub(in crate::arch) unsafe fn wrmsr(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    asm!("wrmsr", in("ecx") msr, in("eax") low, in("edx") high, options(nomem, nostack));
}

#[inline]
pub(in crate::arch) unsafe fn save_current_cpu_syscall_fx() {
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
pub(in crate::arch) unsafe fn restore_current_cpu_syscall_fx() {
    let cpu = current_cpu_slot();
    let slot = PER_CPU_NEST_DEPTH[cpu]
        .saturating_sub(1)
        .min(MAX_RING3_NESTING - 1);
    hw_xrstor_simd(
        &PER_CPU_FXSAVE_SLOTS[cpu][slot],
        &PER_CPU_YMM_HI_SLOTS[cpu][slot],
    );
}
