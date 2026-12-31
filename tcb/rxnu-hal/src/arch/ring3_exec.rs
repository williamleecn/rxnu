//! Public Ring 3 execution wrappers, SIMD capability queries, active syscall `FXSAVE64`/`YMM`
//! and `%gs` TLS inspection/mutation, and mapped/trampoline Ring 3 process entrypoints.

#[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
use super::hw;
use super::CpuSimdCapabilities;
#[cfg(not(feature = "rkext-guest"))]
use super::{
    AvxYmmHiArea, FxsaveArea, SavedRing3Context, USER_CANONICAL_LIMIT, USER_SYSRET_RIP_LIMIT,
};

/// Returns `true` when hardware `XSAVE`/`AVX` (`CR4.OSXSAVE` + `XCR0[2:0] == 0x7`) is active
/// on a Haswell+ (`x86_64h`) CPU, allowing `dyld` to select `dyld_shared_cache_x86_64h`.
pub fn is_xsave_avx_active() -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    {
        return hw::XSAVE_AVX_ACTIVE.load(core::sync::atomic::Ordering::Acquire);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    {
        false
    }
}

pub fn query_cpu_brand_string() -> ([u8; 48], usize) {
    const FALLBACK: &[u8] = b"Intel(R) Xeon(R) W-3223 CPU @ 3.50GHz";
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        let (buf, len) = hw::probe_cpu_brand_string();
        if len > 0 {
            return (buf, len);
        }
    }
    let mut out = [0u8; 48];
    out[..FALLBACK.len()].copy_from_slice(FALLBACK);
    (out, FALLBACK.len())
}

pub fn query_cpu_simd_capabilities() -> CpuSimdCapabilities {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        return hw::probe_cpu_simd_capabilities();
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    {
        CpuSimdCapabilities {
            has_mmx: true,
            has_sse: true,
            has_sse2: true,
            has_sse3: true,
            has_ssse3: true,
            has_sse4_1: true,
            has_sse4_2: true,
            has_aes: false,
            has_pclmulqdq: false,
            has_rdrand: false,
            has_avx: false,
            has_avx2: false,
            has_fma: false,
            has_f16c: false,
            has_erms: false,
            has_bmi1: false,
            has_bmi2: false,
            has_rdseed: false,
            cr0_mp_enabled: true,
            cr0_em_cleared: true,
            cr4_osfxsr_enabled: true,
            cr4_osxmmexcpt_enabled: true,
            sidt_cpu_number: 0,
        }
    }
}

#[cfg(not(feature = "rkext-guest"))]
pub fn current_syscall_fxsave() -> FxsaveArea {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        hw::get_current_syscall_fxsave()
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        FxsaveArea::new_default()
    }
}

#[cfg(not(feature = "rkext-guest"))]
pub fn current_syscall_ymm_hi() -> AvxYmmHiArea {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        hw::get_current_syscall_ymm_hi()
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        AvxYmmHiArea::ZERO
    }
}

pub fn trigger_breakpoint_selftest() {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        core::arch::asm!("int3", options(nomem, nostack));
    }
}

#[cfg(not(feature = "rkext-guest"))]
pub fn set_active_syscall_user_gs_base(user_tls_vaddr: u64) -> Result<(), crate::HalError> {
    if user_tls_vaddr >= USER_CANONICAL_LIMIT {
        return Err(crate::HalError::InvalidArgument);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        hw::set_swapped_user_gs_base(user_tls_vaddr);
    }
    Ok(())
}

#[cfg(not(feature = "rkext-guest"))]
pub fn current_syscall_user_gs_base() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        hw::get_swapped_user_gs_base()
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        0
    }
}

#[cfg(not(feature = "rkext-guest"))]
pub fn run_forked_ring3_context(ctx: &SavedRing3Context) -> Result<i64, crate::HalError> {
    run_forked_ring3_context_inner(ctx, false)
}

#[cfg(not(feature = "rkext-guest"))]
pub fn run_forked_ring3_context_keep_timer(
    ctx: &SavedRing3Context,
) -> Result<i64, crate::HalError> {
    run_forked_ring3_context_inner(ctx, true)
}

/// Restores `kernel_cr3` and clears cached warm-Ring3 `GS` state on the current CPU before
/// entering cold idle (`hlt`) or tearing down a supervisor loop.
#[cfg(not(feature = "rkext-guest"))]
pub fn finish_warm_ring3_burst() {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        hw::finish_warm_ring3_burst_hw();
    }
}

#[cfg(not(feature = "rkext-guest"))]
fn run_forked_ring3_context_inner(
    ctx: &SavedRing3Context,
    keep_timer: bool,
) -> Result<i64, crate::HalError> {
    if ctx.rip == 0
        || ctx.rip >= USER_CANONICAL_LIMIT
        || ctx.rsp < 16
        || ctx.rsp >= USER_CANONICAL_LIMIT
    {
        return Err(crate::HalError::InvalidArgument);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        unsafe { hw::enter_forked_ring3_reentrant(ctx, keep_timer) }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = keep_timer;
        Ok(0)
    }
}

#[cfg(not(feature = "rkext-guest"))]
pub fn run_mapped_ring3_process(
    entry_rip: u64,
    initial_user_rsp: u64,
    arg0_rdi: u64,
) -> Result<i64, crate::HalError> {
    run_mapped_ring3_process_with_cr3(entry_rip, initial_user_rsp, arg0_rdi, 0, false)
}

#[cfg(not(feature = "rkext-guest"))]
pub fn run_mapped_ring3_process_with_cr3(
    entry_rip: u64,
    initial_user_rsp: u64,
    arg0_rdi: u64,
    cr3_phys: u64,
    enable_interrupts: bool,
) -> Result<i64, crate::HalError> {
    use crate::mm::KERNEL_PMAP;
    use crate::HalError;

    if entry_rip == 0
        || entry_rip >= USER_SYSRET_RIP_LIMIT
        || initial_user_rsp < 16
        || initial_user_rsp >= USER_CANONICAL_LIMIT
    {
        return Err(HalError::InvalidArgument);
    }
    if cr3_phys == 0
        && (KERNEL_PMAP.translate(entry_rip).is_none()
            || KERNEL_PMAP.translate(initial_user_rsp - 8).is_none())
    {
        return Err(HalError::NotMapped);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        unsafe {
            hw::enter_ring3_reentrant(
                entry_rip,
                initial_user_rsp,
                arg0_rdi,
                0,
                0,
                cr3_phys,
                enable_interrupts,
            )
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = (arg0_rdi, enable_interrupts);
        Ok(0)
    }
}

#[cfg(not(feature = "rkext-guest"))]
pub fn execute_ring3_trampoline(
    code_bytes: &[u8],
    user_code_vaddr: u64,
    user_stack_vaddr: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
) -> Result<i64, crate::HalError> {
    use crate::mm::{alloc_frame, dealloc_frame, PagePerms, KERNEL_PMAP, PAGE_SIZE};
    use crate::HalError;

    if code_bytes.is_empty()
        || code_bytes.len() > PAGE_SIZE
        || (user_code_vaddr & 0xFFF) != 0
        || (user_stack_vaddr & 0xFFF) != 0
        || user_code_vaddr >= USER_SYSRET_RIP_LIMIT
        || user_stack_vaddr >= USER_CANONICAL_LIMIT
    {
        return Err(HalError::InvalidArgument);
    }

    let code_frame = alloc_frame()?;
    let stack_frame = alloc_frame()?;

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        core::ptr::copy_nonoverlapping(
            code_bytes.as_ptr(),
            code_frame.direct_map_vaddr() as *mut u8,
            code_bytes.len(),
        );
    }

    KERNEL_PMAP.map_4k(user_code_vaddr, code_frame.phys_addr(), PagePerms::USER_RX)?;
    KERNEL_PMAP.map_4k(user_stack_vaddr, stack_frame.phys_addr(), PagePerms::USER_RW)?;

    let user_rsp_top = user_stack_vaddr + (PAGE_SIZE as u64) - 16;

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    let exit_res = unsafe {
        hw::enter_ring3_reentrant(user_code_vaddr, user_rsp_top, arg0, arg1, arg2, 0, false)
    };
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let exit_res = {
        let _ = (user_rsp_top, arg0, arg1, arg2);
        Ok(0)
    };

    let _ = KERNEL_PMAP.unmap_4k(user_code_vaddr);
    let _ = KERNEL_PMAP.unmap_4k(user_stack_vaddr);
    dealloc_frame(code_frame);
    dealloc_frame(stack_frame);

    exit_res
}
