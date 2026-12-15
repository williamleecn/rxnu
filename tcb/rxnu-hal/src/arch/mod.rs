//! `x86_64` Per-CPU GDT, 64-bit TSS, IDT exception & hardware interrupt gates (`LAPIC Timer 0x20`,
//! `PCIe MSI 0x30`, `SMP IPI 0x41..0x44`), x87/SSE/SIMD `CR0`/`CR4` + 512-byte `FXSAVE64`/`FXRSTOR64`
//! symmetric multi-core Ring 3 context switch (`CR3` + GPRs + `%gs` TLS + `XMM0..XMM15`),
//! XNU `SIDT` `_os_cpu_number()` ABI, re-entrant `SYSCALL`/`SYSRETQ` sessions (with CVE-2012-0217
//! canonical `SYSRETQ` fallback & mandatory Ring 3 `CS`/`SS`/`RFLAGS` sanitization), recoverable
//! user-mode CPU exceptions (`#DE`/`#UD`/`#GP`/`#PF`/`#MF`/`#XM`), and BSD `RFLAGS.CF` error ABI.

#[cfg(not(feature = "rkext-guest"))]
use crate::sync::IrqSpinLock;

pub mod consts;
pub mod ring3_types;

pub use crate::smp_tlb::current_cpu_slot;
pub use consts::*;
pub use ring3_types::*;

pub type SyscallDispatchFn = fn(&SyscallFrame) -> SyscallAction;

#[cfg(not(feature = "rkext-guest"))]
static SYSCALL_HANDLER: IrqSpinLock<Option<SyscallDispatchFn>> = IrqSpinLock::new(None);
#[cfg(not(feature = "rkext-guest"))]
static PREEMPT_TIMER_HANDLER: IrqSpinLock<Option<PreemptTimerFn>> = IrqSpinLock::new(None);
#[cfg(not(feature = "rkext-guest"))]
static PAGE_FAULT_HANDLER: IrqSpinLock<Option<PageFaultHandlerFn>> = IrqSpinLock::new(None);
#[cfg(not(feature = "rkext-guest"))]
static USER_EXCEPTION_HANDLER: IrqSpinLock<Option<UserExceptionHandlerFn>> = IrqSpinLock::new(None);

#[cfg(not(feature = "rkext-guest"))]
pub fn register_syscall_handler(handler: SyscallDispatchFn) {
    *SYSCALL_HANDLER.lock() = Some(handler);
}

#[cfg(not(feature = "rkext-guest"))]
pub fn register_preempt_timer_handler(handler: Option<PreemptTimerFn>) {
    *PREEMPT_TIMER_HANDLER.lock() = handler;
}

#[cfg(not(feature = "rkext-guest"))]
pub fn register_page_fault_handler(handler: Option<PageFaultHandlerFn>) {
    *PAGE_FAULT_HANDLER.lock() = handler;
}

#[cfg(not(feature = "rkext-guest"))]
pub fn register_user_exception_handler(handler: Option<UserExceptionHandlerFn>) {
    *USER_EXCEPTION_HANDLER.lock() = handler;
}

/// Executes `sti; hlt; cli` (or `pause` on non-bare-metal) to yield the physical CPU until the next
/// hardware interrupt (`LAPIC Timer 0x20`, `PCIe MSI 0x30..0x3F`, or `SMP IPI`) arrives!
#[inline]
pub fn wait_for_interrupt_once() {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        let rflags: u64;
        core::arch::asm!("pushfq; pop {}", out(reg) rflags, options(nomem, preserves_flags));
        if (rflags & (1 << 9)) != 0 {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
        } else {
            core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    {
        core::hint::spin_loop();
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
mod hw {
    use super::{
        is_safe_sysret_rip_rsp, CpuSimdCapabilities, FxsaveArea, PreemptDecision,
        SavedRing3Context, SyscallAction, SyscallFrame, UserExceptionAction, DEFAULT_SSE_MXCSR,
        PAGE_FAULT_HANDLER, PREEMPT_TIMER_HANDLER, SYSCALL_HANDLER, USER_EXCEPTION_HANDLER,
    };
    use crate::apic::{
        handle_msi_interrupt, handle_smp_ipi_on_ap, handle_smp_work_steal_ipi, lapic_eoi,
        record_lapic_timer_tick, stop_lapic_timer, IRQ_VECTOR_LAPIC_SPURIOUS,
        IRQ_VECTOR_LAPIC_TIMER, IRQ_VECTOR_PCIE_MSI_BASE, IRQ_VECTOR_SMP_IPI,
        IRQ_VECTOR_SMP_WORK_STEAL,
    };
    use crate::console::{halt_or_qemu_exit, QemuExitCode};
    use crate::kprintln;
    use crate::mm::{active_cr3, restore_kernel_cr3, switch_cr3};
    use crate::smp_tlb::{
        current_cpu_slot, handle_smp_ring3_wake_ipi, handle_tlb_shootdown_ipi,
        record_cpu_ring3_dispatch, IRQ_VECTOR_SMP_RING3_WAKE, IRQ_VECTOR_TLB_SHOOTDOWN,
        MAX_SMP_CPUS,
    };
    use core::arch::{asm, naked_asm};

    const KERNEL_CS: u16 = 0x08;
    const KERNEL_DS: u16 = 0x10;
    const USER_CS32_COMPAT: u16 = 0x18;
    const USER_DS_RPL3: u16 = 0x20 | 3;
    const TSS_SEL: u16 = 0x30;
    const MAX_RING3_NESTING: usize = 4;

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct Tss64 {
        reserved0: u32,
        rsp: [u64; 3],
        reserved1: u64,
        ist: [u64; 7],
        reserved2: u64,
        reserved3: u16,
        iomap_base: u16,
    }

    impl Tss64 {
        const EMPTY: Self = Self {
            reserved0: 0,
            rsp: [0; 3],
            reserved1: 0,
            ist: [0; 7],
            reserved2: 0,
            reserved3: 0,
            iomap_base: core::mem::size_of::<Tss64>() as u16,
        };
    }

    #[repr(C, align(16))]
    #[derive(Clone, Copy)]
    struct AlignedStack32K([u8; 32768]);

    #[repr(C, align(16))]
    #[derive(Clone, Copy)]
    struct AlignedStack128K([u8; 131072]);

    const BASE_GDT_TEMPLATE: [u64; 8] = [
        0x0000_0000_0000_0000,
        0x00AF_9A00_0000_FFFF,
        0x00CF_9200_0000_FFFF,
        0x00CF_FA00_0000_FFFF,
        0x00CF_F200_0000_FFFF,
        0x00AF_FA00_0000_FFFF,
        0,
        0,
    ];

    static mut PER_CPU_DF_STACKS: [AlignedStack32K; MAX_SMP_CPUS] =
        [AlignedStack32K([0; 32768]); MAX_SMP_CPUS];
    static mut PER_CPU_RING0_STACKS: [[AlignedStack128K; MAX_RING3_NESTING]; MAX_SMP_CPUS] =
        [[AlignedStack128K([0; 131072]); MAX_RING3_NESTING]; MAX_SMP_CPUS];
    static mut PER_CPU_FXSAVE_SLOTS: [[FxsaveArea; MAX_RING3_NESTING]; MAX_SMP_CPUS] =
        [[FxsaveArea::new_default(); MAX_RING3_NESTING]; MAX_SMP_CPUS];
    static mut PER_CPU_ALIGNED_FX_SCRATCH: [FxsaveArea; MAX_SMP_CPUS] =
        [FxsaveArea::new_default(); MAX_SMP_CPUS];
    static mut PER_CPU_NEST_DEPTH: [usize; MAX_SMP_CPUS] = [0; MAX_SMP_CPUS];
    static mut PER_CPU_TSS: [Tss64; MAX_SMP_CPUS] = [Tss64::EMPTY; MAX_SMP_CPUS];
    static mut PER_CPU_GDT: [[u64; 8]; MAX_SMP_CPUS] = [BASE_GDT_TEMPLATE; MAX_SMP_CPUS];

    #[repr(C, packed)]
    struct DescriptorTablePtr {
        limit: u16,
        base: u64,
    }

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct IdtEntry {
        offset_low: u16,
        selector: u16,
        ist: u8,
        type_attr: u8,
        offset_mid: u16,
        offset_high: u32,
        zero: u32,
    }

    impl IdtEntry {
        const MISSING: Self = Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        };

        fn new_gate(handler_addr: u64, ist_index: u8) -> Self {
            Self::new_gate_with_attr(handler_addr, ist_index, 0x8E)
        }

        fn new_user_gate(handler_addr: u64, ist_index: u8) -> Self {
            Self::new_gate_with_attr(handler_addr, ist_index, 0xEE)
        }

        fn new_gate_with_attr(handler_addr: u64, ist_index: u8, type_attr: u8) -> Self {
            Self {
                offset_low: handler_addr as u16,
                selector: KERNEL_CS,
                ist: ist_index & 0x7,
                type_attr,
                offset_mid: (handler_addr >> 16) as u16,
                offset_high: (handler_addr >> 32) as u32,
                zero: 0,
            }
        }
    }

    static mut IDT: [IdtEntry; 257] = [IdtEntry::MISSING; 257];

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
            cr4 |= 1u64 << 18; // Set CR4.OSXSAVE for AVX/AVX2 (`x86-64-v3` macOS 15.2 frameworks)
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

        asm!("fninit", options(nomem, nostack));
        let mxcsr: u32 = DEFAULT_SSE_MXCSR;
        asm!("ldmxcsr [{}]", in(reg) &mxcsr, options(nostack, preserves_flags));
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

    #[repr(C)]
    pub(super) struct TrapFrame {
        pub(super) r15: u64,
        pub(super) r14: u64,
        pub(super) r13: u64,
        pub(super) r12: u64,
        pub(super) rbp: u64,
        pub(super) rbx: u64,
        pub(super) r11: u64,
        pub(super) r10: u64,
        pub(super) r9: u64,
        pub(super) r8: u64,
        pub(super) rdi: u64,
        pub(super) rsi: u64,
        pub(super) rdx: u64,
        pub(super) rcx: u64,
        pub(super) rax: u64,
        pub(super) vector: u64,
        pub(super) error_code: u64,
        pub(super) rip: u64,
        pub(super) cs: u64,
        pub(super) rflags: u64,
        pub(super) rsp: u64,
        pub(super) ss: u64,
    }

    #[repr(C)]
    pub(super) struct IrqDispatchOutcome {
        pub(super) rax_val: i64,
        pub(super) exit_loop: u64,
    }

    mod traps;
    use traps::*;

    #[inline]
    unsafe fn ring0_stack_top(cpu: usize, depth_slot: usize) -> u64 {
        let base = core::ptr::addr_of!(PER_CPU_RING0_STACKS[cpu][depth_slot]) as u64;
        base + (core::mem::size_of::<AlignedStack128K>() as u64)
    }

    unsafe fn init_per_cpu_gdt_tss_and_syscall_msrs(cpu_slot: u16) {
        let cpu = (cpu_slot as usize).min(MAX_SMP_CPUS - 1);
        let df_stack_top = (core::ptr::addr_of!(PER_CPU_DF_STACKS[cpu]) as u64)
            + (core::mem::size_of::<AlignedStack32K>() as u64);
        let sys_stack_top = ring0_stack_top(cpu, 0);

        PER_CPU_TSS[cpu].ist[0] = df_stack_top;
        PER_CPU_TSS[cpu].rsp[0] = sys_stack_top;
        PER_CPU_GS_SCRATCH[cpu].kernel_rsp = sys_stack_top;
        PER_CPU_GS_SCRATCH[cpu].switch_buf_ptr =
            core::ptr::addr_of!(PER_CPU_GS_SCRATCH[cpu].switch_iret_buf) as u64;

        let tss_base = core::ptr::addr_of!(PER_CPU_TSS[cpu]) as u64;
        let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;
        let tss_low = (tss_limit & 0xFFFF)
            | ((tss_base & 0x00FF_FFFF) << 16)
            | (0x89u64 << 40)
            | (((tss_limit >> 16) & 0xF) << 48)
            | (((tss_base >> 24) & 0xFF) << 56);
        let tss_high = tss_base >> 32;

        PER_CPU_GDT[cpu] = BASE_GDT_TEMPLATE;
        PER_CPU_GDT[cpu][6] = tss_low;
        PER_CPU_GDT[cpu][7] = tss_high;

        let gdt_ptr = DescriptorTablePtr {
            limit: (core::mem::size_of::<[u64; 8]>() - 1) as u16,
            base: core::ptr::addr_of!(PER_CPU_GDT[cpu]) as u64,
        };
        let idt_ptr = DescriptorTablePtr {
            limit: 0x1000u16 | (cpu_slot & 0x0FFF),
            base: core::ptr::addr_of!(IDT) as u64,
        };

        asm!(
            "lgdt [{gdt}]",
            "push {kcs}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ax, {kds}",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "xor ax, ax",
            "mov fs, ax",
            "mov gs, ax",
            "mov ax, {tss}",
            "ltr ax",
            "lidt [{idt}]",
            gdt = in(reg) &gdt_ptr,
            idt = in(reg) &idt_ptr,
            kcs = const KERNEL_CS as u64,
            kds = const KERNEL_DS,
            tss = const TSS_SEL,
            tmp = out(reg) _,
            out("rax") _,
        );

        let scratch_va = core::ptr::addr_of!(PER_CPU_GS_SCRATCH[cpu]) as u64;
        wrmsr(0xC000_0102, scratch_va);
        wrmsr(0xC000_0101, 0);

        let efer = rdmsr(0xC000_0080);
        wrmsr(0xC000_0080, efer | (1 << 0) | (1 << 11));

        let star_val: u64 = ((USER_CS32_COMPAT as u64 | 3) << 48) | ((KERNEL_CS as u64) << 32);
        wrmsr(0xC000_0081, star_val);
        wrmsr(0xC000_0082, syscall_entry_stub as *const () as usize as u64);
        wrmsr(0xC000_0084, (1 << 8) | (1 << 9) | (1 << 10));
    }

    pub unsafe fn load_gdt_and_idt_on_secondary_cpu(cpu_slot: u16) {
        enable_cpu_simd_and_fpu();
        init_per_cpu_gdt_tss_and_syscall_msrs(cpu_slot);
    }

    pub unsafe fn init_cpu_tables_and_syscalls() {
        enable_cpu_simd_and_fpu();

        IDT[0] = IdtEntry::new_gate(isr_divide_error as *const () as usize as u64, 0);
        IDT[3] = IdtEntry::new_user_gate(isr_breakpoint as *const () as usize as u64, 0);
        IDT[6] = IdtEntry::new_gate(isr_invalid_opcode as *const () as usize as u64, 0);
        IDT[7] = IdtEntry::new_gate(isr_device_not_available as *const () as usize as u64, 0);
        IDT[8] = IdtEntry::new_gate(isr_double_fault as *const () as usize as u64, 1);
        IDT[13] = IdtEntry::new_gate(isr_general_protection as *const () as usize as u64, 0);
        IDT[14] = IdtEntry::new_gate(isr_page_fault as *const () as usize as u64, 0);
        IDT[16] = IdtEntry::new_gate(isr_x87_fpu_error as *const () as usize as u64, 0);
        IDT[19] = IdtEntry::new_gate(isr_simd_fp_exception as *const () as usize as u64, 0);
        IDT[32] = IdtEntry::new_gate(isr_lapic_timer as *const () as usize as u64, 0);
        IDT[48] = IdtEntry::new_gate(isr_pcie_msi_30 as *const () as usize as u64, 0);
        IDT[49] = IdtEntry::new_gate(isr_pcie_msi_31 as *const () as usize as u64, 0);
        IDT[50] = IdtEntry::new_gate(isr_pcie_msi_32 as *const () as usize as u64, 0);
        IDT[51] = IdtEntry::new_gate(isr_pcie_msi_33 as *const () as usize as u64, 0);
        IDT[52] = IdtEntry::new_gate(isr_pcie_msi_34 as *const () as usize as u64, 0);
        IDT[53] = IdtEntry::new_gate(isr_pcie_msi_35 as *const () as usize as u64, 0);
        IDT[54] = IdtEntry::new_gate(isr_pcie_msi_36 as *const () as usize as u64, 0);
        IDT[65] = IdtEntry::new_gate(isr_smp_ipi_41 as *const () as usize as u64, 0);
        IDT[66] = IdtEntry::new_gate(isr_smp_work_42 as *const () as usize as u64, 0);
        IDT[67] = IdtEntry::new_gate(isr_tlb_shootdown_43 as *const () as usize as u64, 0);
        IDT[68] = IdtEntry::new_gate(isr_smp_ring3_wake_44 as *const () as usize as u64, 0);
        IDT[255] = IdtEntry::new_gate(isr_lapic_spurious as *const () as usize as u64, 0);

        init_per_cpu_gdt_tss_and_syscall_msrs(0);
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
        let mut prev_live_fx = FxsaveArea::new_default();
        hw_fxsave64(&mut prev_live_fx);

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
        hw_fxrstor64(&ctx.fxsave);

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
        hw_fxrstor64(&prev_live_fx);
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
        let mut prev_live_fx = FxsaveArea::new_default();
        hw_fxsave64(&mut prev_live_fx);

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
        hw_fxrstor64(&clean_fx);

        let rflags = if enable_interrupts { 0x202 } else { 0x002 };
        let exit_code = enter_ring3_raw(user_rip, user_rsp, arg0_rdi, arg1_rsi, arg2_rdx, rflags);

        stop_lapic_timer();
        switch_cr3(prev_cr3);
        PER_CPU_NEST_DEPTH[cpu] = depth;
        PER_CPU_FXSAVE_SLOTS[cpu][depth] = prev_slot_fx;
        hw_fxrstor64(&prev_live_fx);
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
        hw_fxsave64(&mut PER_CPU_FXSAVE_SLOTS[cpu][slot]);
    }
}

pub(crate) fn init_arch() {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        hw::init_cpu_tables_and_syscalls();
    }
}

#[allow(dead_code)]
pub(crate) fn load_kernel_gdt_and_idt_on_ap(cpu_slot: u16) {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        hw::load_gdt_and_idt_on_secondary_cpu(cpu_slot);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    let _ = cpu_slot;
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
    if ctx.rip == 0
        || ctx.rip >= USER_CANONICAL_LIMIT
        || ctx.rsp < 16
        || ctx.rsp >= USER_CANONICAL_LIMIT
    {
        return Err(crate::HalError::InvalidArgument);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        unsafe { hw::enter_forked_ring3_reentrant(ctx) }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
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
