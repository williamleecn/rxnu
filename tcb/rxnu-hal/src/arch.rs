//! `x86_64` GDT, 64-bit TSS, IDT exception & hardware interrupt gates (`LAPIC Timer 0x20`,
//! `PCIe MSI 0x30`, `SMP IPI 0x41`), x87/SSE/SIMD `CR0`/`CR4` + 512-byte `FXSAVE64`/`FXRSTOR64`
//! hardware-preemptive Ring 3 context switch (`CR3` + GPRs + `%gs` TLS + `XMM0..XMM15`),
//! XNU `SIDT` `_os_cpu_number()` ABI, re-entrant `SYSCALL`/`SYSRETQ` sessions, and BSD `RFLAGS.CF` error ABI.

#[cfg(not(feature = "rkext-guest"))]
use crate::sync::IrqSpinLock;

pub const SYSCALL_CLASS_SHIFT: u32 = 24;
pub const SYSCALL_CLASS_MASK: u64 = 0xFF << SYSCALL_CLASS_SHIFT;
pub const SYSCALL_NUMBER_MASK: u64 = 0x00FF_FFFF;

pub const SYSCALL_CLASS_MACH: u8 = 1;
pub const SYSCALL_CLASS_UNIX: u8 = 2;
pub const SYSCALL_CLASS_MDEP: u8 = 3;
pub const SYSCALL_CLASS_DIAG: u8 = 4;
pub const SYSCALL_CLASS_IPC: u8 = 5;

pub const MACH_TRAP_KERNELRPC_VM_ALLOCATE: u32 = 10;
pub const MACH_TRAP_KERNELRPC_VM_PURGABLE_CONTROL: u32 = 11;
pub const MACH_TRAP_KERNELRPC_VM_DEALLOCATE: u32 = 12;
pub const MACH_TRAP_TASK_DYLD_PROCESS_INFO_NOTIFY_GET: u32 = 13;
pub const MACH_TRAP_KERNELRPC_VM_PROTECT: u32 = 14;
pub const MACH_TRAP_KERNELRPC_VM_MAP: u32 = 15;
pub const MACH_TRAP_KERNELRPC_PORT_ALLOCATE: u32 = 16;
pub const MACH_TRAP_KERNELRPC_PORT_DEALLOCATE: u32 = 18;
pub const MACH_TRAP_KERNELRPC_PORT_MOD_REFS: u32 = 19;
pub const MACH_TRAP_KERNELRPC_PORT_MOVE_MEMBER: u32 = 20;
pub const MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT: u32 = 21;
pub const MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER: u32 = 22;
pub const MACH_TRAP_KERNELRPC_PORT_EXTRACT_MEMBER: u32 = 23;
pub const MACH_TRAP_KERNELRPC_PORT_CONSTRUCT: u32 = 24;
pub const MACH_TRAP_KERNELRPC_PORT_DESTRUCT: u32 = 25;
pub const MACH_TRAP_REPLY_PORT: u32 = 26;
pub const MACH_TRAP_THREAD_SELF: u32 = 27;
pub const MACH_TRAP_TASK_SELF: u32 = 28;
pub const MACH_TRAP_HOST_SELF: u32 = 29;
pub const MACH_TRAP_MACH_MSG: u32 = 31;
pub const MACH_TRAP_MACH_MSG_OVERWRITE: u32 = 32;
pub const MACH_TRAP_SEMAPHORE_SIGNAL: u32 = 33;
pub const MACH_TRAP_SEMAPHORE_SIGNAL_ALL: u32 = 34;
pub const MACH_TRAP_SEMAPHORE_SIGNAL_THREAD: u32 = 35;
pub const MACH_TRAP_SEMAPHORE_WAIT: u32 = 36;
pub const MACH_TRAP_SEMAPHORE_WAIT_SIGNAL: u32 = 37;
pub const MACH_TRAP_SEMAPHORE_TIMEDWAIT: u32 = 38;
pub const MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES_40: u32 = 40;
pub const MACH_TRAP_KERNELRPC_PORT_GUARD: u32 = 41;
pub const MACH_TRAP_KERNELRPC_PORT_UNGUARD: u32 = 42;
pub const MACH_TRAP_GENERATE_ACTIVITY_ID: u32 = 43;
pub const MACH_TRAP_TASK_NAME_FOR_PID: u32 = 44;
pub const MACH_TRAP_TASK_FOR_PID: u32 = 45;
pub const MACH_TRAP_PID_FOR_TASK: u32 = 46;
pub const MACH_TRAP_MACH_MSG2: u32 = 47;
pub const MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT: u32 = 50;
pub const MACH_TRAP_SWTCH_PRI: u32 = 59;
pub const MACH_TRAP_SWTCH: u32 = 60;
pub const MACH_TRAP_THREAD_SWITCH: u32 = 61;
pub const MACH_TRAP_CLOCK_SLEEP: u32 = 62;
pub const MACH_TRAP_HOST_CREATE_MACH_VOUCHER: u32 = 70;
pub const MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE: u32 = 72;
pub const MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES: u32 = 76;
pub const MACH_TRAP_KERNELRPC_PORT_TYPE: u32 = 77;
pub const MACH_TRAP_MACH_TIMEBASE_INFO: u32 = 89;
pub const MACH_TRAP_MACH_WAIT_UNTIL: u32 = 90;
pub const MACH_TRAP_MK_TIMER_CREATE: u32 = 91;
pub const MACH_TRAP_MK_TIMER_DESTROY: u32 = 92;
pub const MACH_TRAP_MK_TIMER_ARM: u32 = 93;
pub const MACH_TRAP_MK_TIMER_CANCEL: u32 = 94;
pub const MACH_TRAP_IOKIT_USER_CLIENT: u32 = 100;

pub const MDEP_THREAD_FAST_SET_CTHREAD_SELF64: u32 = 3;

pub const USER_CANONICAL_LIMIT: u64 = 0x0000_8000_0000_0000;
pub const USER_CS64_RPL3: u64 = 0x28 | 3;
pub const USER_DS64_RPL3: u64 = 0x20 | 3;
pub const USER_RFLAGS_IF_ENABLED: u64 = 0x202;

pub const DEFAULT_X87_FCW: u16 = 0x037F;
pub const DEFAULT_SSE_MXCSR: u32 = 0x1F80;
pub const SAFE_SSE_MXCSR_MASK: u32 = 0x0000_FFFF;

/// 16-byte-aligned 512-byte `FXSAVE64` / `FXRSTOR64` architectural x87 FPU + SSE (`XMM0..XMM15` + `MXCSR`) state.
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FxsaveArea(pub [u8; 512]);

impl FxsaveArea {
    pub const SIZE: usize = 512;

    /// Clean IEEE-754 initial FPU/SSE state (`FCW = 0x037F`, `MXCSR = 0x1F80`, `XMM0..XMM15 = 0`).
    pub const fn new_default() -> Self {
        let mut b = [0u8; 512];
        b[0] = (DEFAULT_X87_FCW & 0xFF) as u8;
        b[1] = (DEFAULT_X87_FCW >> 8) as u8;
        b[24] = (DEFAULT_SSE_MXCSR & 0xFF) as u8;
        b[25] = ((DEFAULT_SSE_MXCSR >> 8) & 0xFF) as u8;
        b[26] = 0;
        b[27] = 0;
        b[28] = 0xFF;
        b[29] = 0xFF;
        b[30] = 0;
        b[31] = 0;
        Self(b)
    }

    /// Decodes a 512-byte user `FXSAVE64` image (e.g. from `SYS_sigreturn`) while clearing reserved
    /// upper bits (`16..31`) of `MXCSR` so `FXRSTOR64` can never raise `#GP(0)` in Ring 0.
    pub fn from_untrusted_bytes(src: &[u8]) -> Self {
        let mut area = Self::new_default();
        let copy_len = src.len().min(Self::SIZE);
        area.0[..copy_len].copy_from_slice(&src[..copy_len]);
        let raw_mxcsr = u32::from_le_bytes([area.0[24], area.0[25], area.0[26], area.0[27]]);
        let safe_mxcsr = raw_mxcsr & SAFE_SSE_MXCSR_MASK;
        area.0[24..28].copy_from_slice(&safe_mxcsr.to_le_bytes());
        area.0[28..32].copy_from_slice(&SAFE_SSE_MXCSR_MASK.to_le_bytes());
        area
    }

    #[inline]
    pub fn mxcsr(&self) -> u32 {
        u32::from_le_bytes([self.0[24], self.0[25], self.0[26], self.0[27]])
    }

    #[inline]
    pub fn fcw(&self) -> u16 {
        u16::from_le_bytes([self.0[0], self.0[1]])
    }

    #[inline]
    pub fn xmm_u128(&self, reg_idx: usize) -> u128 {
        let base = 160 + (reg_idx & 15) * 16;
        let mut b = [0u8; 16];
        b.copy_from_slice(&self.0[base..base + 16]);
        u128::from_le_bytes(b)
    }

    #[inline]
    pub fn set_xmm_u128(&mut self, reg_idx: usize, val: u128) {
        let base = 160 + (reg_idx & 15) * 16;
        self.0[base..base + 16].copy_from_slice(&val.to_le_bytes());
    }
}

impl Default for FxsaveArea {
    fn default() -> Self {
        Self::new_default()
    }
}

/// Hardware CPUID + Control Register FPU/SIMD & XNU `SIDT` CPU-number snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuSimdCapabilities {
    pub has_mmx: bool,
    pub has_sse: bool,
    pub has_sse2: bool,
    pub has_sse3: bool,
    pub has_ssse3: bool,
    pub has_sse4_1: bool,
    pub has_sse4_2: bool,
    pub has_aes: bool,
    pub has_pclmulqdq: bool,
    pub has_rdrand: bool,
    pub cr0_mp_enabled: bool,
    pub cr0_em_cleared: bool,
    pub cr4_osfxsr_enabled: bool,
    pub cr4_osxmmexcpt_enabled: bool,
    pub sidt_cpu_number: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XnuSyscall {
    IokitUserClientTrap,
    MachTrap(u32),
    UnixBsd(u32),
    MachineDep(u32),
    Diagnostics(u32),
    MachIpc(u32),
    Invalid { raw_rax: u64 },
}

#[inline]
pub const fn decode_xnu_syscall(raw_rax: u64) -> XnuSyscall {
    let class = ((raw_rax & SYSCALL_CLASS_MASK) >> SYSCALL_CLASS_SHIFT) as u8;
    let index = (raw_rax & SYSCALL_NUMBER_MASK) as u32;
    match class {
        SYSCALL_CLASS_MACH => {
            if index == MACH_TRAP_IOKIT_USER_CLIENT {
                XnuSyscall::IokitUserClientTrap
            } else {
                XnuSyscall::MachTrap(index)
            }
        }
        SYSCALL_CLASS_UNIX => XnuSyscall::UnixBsd(index),
        SYSCALL_CLASS_MDEP => XnuSyscall::MachineDep(index),
        SYSCALL_CLASS_DIAG => XnuSyscall::Diagnostics(index),
        SYSCALL_CLASS_IPC => XnuSyscall::MachIpc(index),
        _ => XnuSyscall::Invalid { raw_rax },
    }
}

#[inline]
pub const fn encode_xnu_syscall(class: u8, index: u32) -> u64 {
    ((class as u64) << SYSCALL_CLASS_SHIFT) | ((index as u64) & SYSCALL_NUMBER_MASK)
}

/// Complete architectural Ring 3 thread state (`15 GPRs + RIP/CS/RFLAGS/RSP/SS + CR3 + %gs TLS + 512B FXSAVE64`).
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SavedRing3Context {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub cr3_phys: u64,
    pub user_gs_base: u64,
    pub fxsave: FxsaveArea,
}

impl SavedRing3Context {
    pub const fn new_entry(
        entry_rip: u64,
        initial_rsp: u64,
        arg0_rdi: u64,
        cr3_phys: u64,
    ) -> Self {
        Self {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: arg0_rdi,
            rbp: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: entry_rip,
            cs: USER_CS64_RPL3,
            rflags: USER_RFLAGS_IF_ENABLED,
            rsp: initial_rsp,
            ss: USER_DS64_RPL3,
            cr3_phys,
            user_gs_base: 0,
            fxsave: FxsaveArea::new_default(),
        }
    }
}

/// Decision returned by the preemptive `LAPIC` timer callback (`Vector 0x20`).
#[derive(Debug, Clone, Copy)]
pub enum PreemptDecision {
    ContinueCurrent,
    SwitchTo(SavedRing3Context),
    FinishSchedulerLoop(i64),
}

pub type PreemptTimerFn = fn(&SavedRing3Context) -> PreemptDecision;
pub type PageFaultHandlerFn = fn(u64, u64, u64) -> bool;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SyscallFrame {
    pub raw_rax: u64,
    pub arg0_rdi: u64,
    pub arg1_rsi: u64,
    pub arg2_rdx: u64,
    pub arg3_r10: u64,
    pub arg4_r8: u64,
    pub arg5_r9: u64,
    pub user_rip: u64,
    pub user_rflags: u64,
    pub user_rsp: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

impl SyscallFrame {
    pub fn to_saved_ring3_context(
        &self,
        rax_ret: u64,
        cr3_phys: u64,
        user_gs_base: u64,
    ) -> SavedRing3Context {
        #[cfg(not(feature = "rkext-guest"))]
        let fxsave = current_syscall_fxsave();
        #[cfg(feature = "rkext-guest")]
        let fxsave = FxsaveArea::new_default();

        SavedRing3Context {
            rax: rax_ret,
            rbx: self.rbx,
            rcx: self.user_rip,
            rdx: self.arg2_rdx,
            rsi: self.arg1_rsi,
            rdi: self.arg0_rdi,
            rbp: self.rbp,
            r8: self.arg4_r8,
            r9: self.arg5_r9,
            r10: self.arg3_r10,
            r11: self.user_rflags,
            r12: self.r12,
            r13: self.r13,
            r14: self.r14,
            r15: self.r15,
            rip: self.user_rip,
            cs: USER_CS64_RPL3,
            rflags: self.user_rflags & !1u64,
            rsp: self.user_rsp,
            ss: USER_DS64_RPL3,
            cr3_phys,
            user_gs_base,
            fxsave,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum SyscallAction {
    ReturnToUser(i64),
    ReturnDualToUser(i64, u64),
    ReturnBsdError(u32),
    SwitchToRing3Context(SavedRing3Context),
    ExitRing3Session(i64),
}

pub type SyscallDispatchFn = fn(&SyscallFrame) -> SyscallAction;

#[cfg(not(feature = "rkext-guest"))]
static SYSCALL_HANDLER: IrqSpinLock<Option<SyscallDispatchFn>> = IrqSpinLock::new(None);

#[cfg(not(feature = "rkext-guest"))]
static PREEMPT_TIMER_HANDLER: IrqSpinLock<Option<PreemptTimerFn>> = IrqSpinLock::new(None);
#[cfg(not(feature = "rkext-guest"))]
static PAGE_FAULT_HANDLER: IrqSpinLock<Option<PageFaultHandlerFn>> = IrqSpinLock::new(None);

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

#[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
mod hw {
    use super::{
        CpuSimdCapabilities, FxsaveArea, PreemptDecision, SavedRing3Context, SyscallAction,
        SyscallFrame, DEFAULT_SSE_MXCSR, PAGE_FAULT_HANDLER, PREEMPT_TIMER_HANDLER,
        SYSCALL_HANDLER,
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
    use core::arch::{asm, naked_asm};

    const KERNEL_CS: u16 = 0x08;
    const KERNEL_DS: u16 = 0x10;
    const USER_CS32_COMPAT: u16 = 0x18;
    const USER_DS_RPL3: u16 = 0x20 | 3;
    const TSS_SEL: u16 = 0x30;
    const MAX_RING3_NESTING: usize = 8;

    #[repr(C, packed)]
    struct Tss64 {
        reserved0: u32,
        rsp: [u64; 3],
        reserved1: u64,
        ist: [u64; 7],
        reserved2: u64,
        reserved3: u16,
        iomap_base: u16,
    }

    #[repr(C, align(16))]
    struct AlignedStack32K([u8; 32768]);

    #[repr(C, align(16))]
    #[derive(Clone, Copy)]
    struct AlignedStack128K([u8; 131072]);

    static mut DF_IST_STACK: AlignedStack32K = AlignedStack32K([0; 32768]);
    static mut SYSCALL_RING0_STACKS: [AlignedStack128K; MAX_RING3_NESTING] =
        [AlignedStack128K([0; 131072]); MAX_RING3_NESTING];
    static mut SYSCALL_FXSAVE_SLOTS: [FxsaveArea; MAX_RING3_NESTING] =
        [FxsaveArea::new_default(); MAX_RING3_NESTING];
    static mut ALIGNED_FX_SCRATCH: FxsaveArea = FxsaveArea::new_default();
    static mut CURRENT_NEST_DEPTH: usize = 0;

    #[no_mangle]
    static mut __rxnu_ring0_saved_rsp: u64 = 0;

    #[no_mangle]
    static mut __rxnu_switch_iret_buf: [u64; 20] = [0; 20];

    static mut BSP_TSS: Tss64 = Tss64 {
        reserved0: 0,
        rsp: [0; 3],
        reserved1: 0,
        ist: [0; 7],
        reserved2: u64::MIN,
        reserved3: 0,
        iomap_base: core::mem::size_of::<Tss64>() as u16,
    };

    static mut GDT: [u64; 8] = [
        0x0000_0000_0000_0000,
        0x00AF_9A00_0000_FFFF,
        0x00CF_9200_0000_FFFF,
        0x00CF_FA00_0000_FFFF,
        0x00CF_F200_0000_FFFF,
        0x00AF_FA00_0000_FFFF,
        0,
        0,
    ];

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
            Self {
                offset_low: handler_addr as u16,
                selector: KERNEL_CS,
                ist: ist_index & 0x7,
                type_attr: 0x8E,
                offset_mid: (handler_addr >> 16) as u16,
                offset_high: (handler_addr >> 32) as u32,
                zero: 0,
            }
        }
    }

    // 257 entries (`0x1010` bytes) so XNU `IDT.limit = 0x1000 | cpu_id` stays within valid zeroed memory
    // while Ring 3 `sidt` (`limit & 0x0FFF`) returns exact logical CPU ID `0..N-1` (`libsystem_malloc`!).
    static mut IDT: [IdtEntry; 257] = [IdtEntry::MISSING; 257];

    #[inline]
    pub unsafe fn hw_fxsave64(dst: &mut FxsaveArea) {
        let ptr = dst.0.as_mut_ptr();
        if (ptr as usize & 0xF) == 0 {
            asm!("fxsave64 [{}]", in(reg) ptr, options(nostack, preserves_flags));
        } else {
            let scratch = core::ptr::addr_of_mut!(ALIGNED_FX_SCRATCH) as *mut u8;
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
            let scratch = core::ptr::addr_of_mut!(ALIGNED_FX_SCRATCH) as *mut u8;
            core::ptr::copy_nonoverlapping(ptr, scratch, FxsaveArea::SIZE);
            asm!("fxrstor64 [{}]", in(reg) scratch, options(nostack, preserves_flags));
        }
    }

    #[inline]
    pub unsafe fn enable_cpu_simd_and_fpu() {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        // Clear CR0.EM (bit 2) & CR0.TS (bit 3); set CR0.MP (bit 1) & CR0.NE (bit 5)
        cr0 = (cr0 & !((1 << 2) | (1 << 3))) | (1 << 1) | (1 << 5);
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));

        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        // Set CR4.OSFXSR (bit 9) & CR4.OSXMMEXCPT (bit 10)
        cr4 |= (1 << 9) | (1 << 10);
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));

        let mxcsr: u32 = DEFAULT_SSE_MXCSR;
        asm!("fninit", options(nomem, nostack));
        asm!("ldmxcsr [{}]", in(reg) &mxcsr, options(nostack, preserves_flags));
    }

    #[inline]
    unsafe fn raw_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
        let (eax, ebx, ecx, edx): (u32, u32, u32, u32);
        asm!(
            "mov {tmp:r}, rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "mov rbx, {tmp:r}",
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            ebx_out = out(reg) ebx,
            out("edx") edx,
            tmp = out(reg) _,
            options(nomem, nostack, preserves_flags),
        );
        (eax, ebx, ecx, edx)
    }

    pub unsafe fn probe_cpu_simd_capabilities() -> CpuSimdCapabilities {
        let (_eax, _ebx, ecx, edx) = raw_cpuid(1, 0);
        let (mut cr0, mut cr4): (u64, u64);
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        let mut idtr = DescriptorTablePtr { limit: 0, base: 0 };
        asm!("sidt [{}]", in(reg) &mut idtr, options(nostack, preserves_flags));
        let sidt_lim = core::ptr::addr_of!(idtr.limit).read_unaligned();

        CpuSimdCapabilities {
            has_mmx: (edx & (1 << 23)) != 0,
            has_sse: (edx & (1 << 25)) != 0,
            has_sse2: (edx & (1 << 26)) != 0,
            has_sse3: (ecx & (1 << 0)) != 0,
            has_pclmulqdq: (ecx & (1 << 1)) != 0,
            has_ssse3: (ecx & (1 << 9)) != 0,
            has_sse4_1: (ecx & (1 << 19)) != 0,
            has_sse4_2: (ecx & (1 << 20)) != 0,
            has_aes: (ecx & (1 << 25)) != 0,
            has_rdrand: (ecx & (1 << 30)) != 0,
            cr0_mp_enabled: (cr0 & (1 << 1)) != 0,
            cr0_em_cleared: (cr0 & (1 << 2)) == 0,
            cr4_osfxsr_enabled: (cr4 & (1 << 9)) != 0,
            cr4_osxmmexcpt_enabled: (cr4 & (1 << 10)) != 0,
            sidt_cpu_number: sidt_lim & 0x0FFF,
        }
    }

    #[inline]
    pub unsafe fn get_current_syscall_fxsave() -> FxsaveArea {
        let slot = CURRENT_NEST_DEPTH.saturating_sub(1).min(MAX_RING3_NESTING - 1);
        SYSCALL_FXSAVE_SLOTS[slot]
    }

    /// Full 15-GPR + hardware IRET frame pushed by `isr_common_trampoline`!
    #[repr(C)]
    pub struct TrapFrame {
        pub r15: u64,
        pub r14: u64,
        pub r13: u64,
        pub r12: u64,
        pub rbp: u64,
        pub rbx: u64,
        pub r11: u64,
        pub r10: u64,
        pub r9: u64,
        pub r8: u64,
        pub rdi: u64,
        pub rsi: u64,
        pub rdx: u64,
        pub rcx: u64,
        pub rax: u64,
        pub vector: u64,
        pub error_code: u64,
        pub rip: u64,
        pub cs: u64,
        pub rflags: u64,
        pub rsp: u64,
        pub ss: u64,
    }

    /// Return code from `dispatch_exception_or_irq`:
    /// - `exit_loop == 0`: normal `iretq` (possibly with updated `TrapFrame` + `CR3`!)
    /// - `exit_loop == 1`: all scheduled tasks done; unwind to `__rxnu_ring0_saved_rsp` with `rax_val`!
    #[repr(C)]
    struct IrqDispatchOutcome {
        rax_val: i64,
        exit_loop: u64,
    }

    extern "sysv64" fn dispatch_exception_or_irq(frame: &mut TrapFrame) -> IrqDispatchOutcome {
        let vec_u8 = frame.vector as u8;
        match vec_u8 {
            3 => {
                kprintln!(
                    "[rxnu-hal] Live IDT check: caught #BP (int3) at RIP=0x{:x}, resuming cleanly.",
                    frame.rip
                );
                IrqDispatchOutcome {
                    rax_val: 0,
                    exit_loop: 0,
                }
            }
            IRQ_VECTOR_LAPIC_TIMER => {
                let _ticks = record_lapic_timer_tick();
                lapic_eoi();
                if (frame.cs & 3) == 3 {
                    let hook_opt = *PREEMPT_TIMER_HANDLER.lock();
                    if let Some(hook) = hook_opt {
                        let cur_gs = unsafe { rdmsr(0xC000_0102) };
                        let mut cur_fx = FxsaveArea::new_default();
                        unsafe {
                            hw_fxsave64(&mut cur_fx);
                        }
                        let cur_ctx = SavedRing3Context {
                            rax: frame.rax,
                            rbx: frame.rbx,
                            rcx: frame.rcx,
                            rdx: frame.rdx,
                            rsi: frame.rsi,
                            rdi: frame.rdi,
                            rbp: frame.rbp,
                            r8: frame.r8,
                            r9: frame.r9,
                            r10: frame.r10,
                            r11: frame.r11,
                            r12: frame.r12,
                            r13: frame.r13,
                            r14: frame.r14,
                            r15: frame.r15,
                            rip: frame.rip,
                            cs: frame.cs,
                            rflags: frame.rflags,
                            rsp: frame.rsp,
                            ss: frame.ss,
                            cr3_phys: active_cr3(),
                            user_gs_base: cur_gs,
                            fxsave: cur_fx,
                        };
                        match hook(&cur_ctx) {
                            PreemptDecision::ContinueCurrent => {}
                            PreemptDecision::SwitchTo(next) => {
                                switch_cr3(next.cr3_phys);
                                unsafe {
                                    wrmsr(0xC000_0102, next.user_gs_base);
                                    hw_fxrstor64(&next.fxsave);
                                }
                                frame.rax = next.rax;
                                frame.rbx = next.rbx;
                                frame.rcx = next.rcx;
                                frame.rdx = next.rdx;
                                frame.rsi = next.rsi;
                                frame.rdi = next.rdi;
                                frame.rbp = next.rbp;
                                frame.r8 = next.r8;
                                frame.r9 = next.r9;
                                frame.r10 = next.r10;
                                frame.r11 = next.r11;
                                frame.r12 = next.r12;
                                frame.r13 = next.r13;
                                frame.r14 = next.r14;
                                frame.r15 = next.r15;
                                frame.rip = next.rip;
                                frame.cs = next.cs;
                                frame.rflags = next.rflags;
                                frame.rsp = next.rsp;
                                frame.ss = next.ss;
                            }
                            PreemptDecision::FinishSchedulerLoop(rc) => {
                                stop_lapic_timer();
                                restore_kernel_cr3();
                                return IrqDispatchOutcome {
                                    rax_val: rc,
                                    exit_loop: 1,
                                };
                            }
                        }
                    }
                }
                IrqDispatchOutcome {
                    rax_val: 0,
                    exit_loop: 0,
                }
            }
            v if v >= IRQ_VECTOR_PCIE_MSI_BASE && v < IRQ_VECTOR_PCIE_MSI_BASE + 16 => {
                handle_msi_interrupt(v);
                IrqDispatchOutcome {
                    rax_val: 0,
                    exit_loop: 0,
                }
            }
            IRQ_VECTOR_SMP_IPI => {
                handle_smp_ipi_on_ap();
                IrqDispatchOutcome {
                    rax_val: 0,
                    exit_loop: 0,
                }
            }
            IRQ_VECTOR_SMP_WORK_STEAL => {
                handle_smp_work_steal_ipi();
                IrqDispatchOutcome {
                    rax_val: 0,
                    exit_loop: 0,
                }
            }
            IRQ_VECTOR_LAPIC_SPURIOUS => IrqDispatchOutcome {
                rax_val: 0,
                exit_loop: 0,
            },
            14 => {
                let cr2: u64;
                unsafe {
                    asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack));
                }
                let pf_hook = *PAGE_FAULT_HANDLER.lock();
                if let Some(handler) = pf_hook {
                    if handler(cr2, frame.error_code, active_cr3()) {
                        return IrqDispatchOutcome {
                            rax_val: 0,
                            exit_loop: 0,
                        };
                    }
                }
                kprintln!(
                    "[rxnu-hal] FATAL #PF Page Fault CR2=0x{:x}, err=0x{:x}, RIP=0x{:x}, CS=0x{:x}, CR3=0x{:x}",
                    cr2,
                    frame.error_code,
                    frame.rip,
                    frame.cs,
                    active_cr3()
                );
                halt_or_qemu_exit(QemuExitCode::Failed);
            }
            v => {
                kprintln!(
                    "[rxnu-hal] FATAL Exception Vector {} (err=0x{:x}) at RIP=0x{:x}, CS=0x{:x}, RSP=0x{:x}, RBP=0x{:x}",
                    v,
                    frame.error_code,
                    frame.rip,
                    frame.cs,
                    frame.rsp,
                    frame.rbp
                );
                kprintln!(
                    "  GPRs: RAX=0x{:x} RBX=0x{:x} RCX=0x{:x} RDX=0x{:x} RDI=0x{:x} RSI=0x{:x} R12=0x{:x} R13=0x{:x} R14=0x{:x} R15=0x{:x}",
                    frame.rax, frame.rbx, frame.rcx, frame.rdx, frame.rdi, frame.rsi, frame.r12, frame.r13, frame.r14, frame.r15
                );
                if (frame.cs & 3) == 3 {
                    let mut bp = frame.rbp;
                    for depth in 0..10 {
                        if !(0x1_0000_0000..0x7FFF_FFFF_F000).contains(&bp) || (bp & 7) != 0 {
                            break;
                        }
                        let next_bp = unsafe { *(bp as *const u64) };
                        let ret_rip = unsafe { *((bp + 8) as *const u64) };
                        kprintln!("  bt[{}]: rbp=0x{:x} -> ret_rip=0x{:x}", depth, bp, ret_rip);
                        if next_bp <= bp {
                            break;
                        }
                        bp = next_bp;
                    }
                }
                halt_or_qemu_exit(QemuExitCode::Failed);
            }
        }
    }

    macro_rules! define_isr_no_err {
        ($name:ident, $vec:expr) => {
            #[unsafe(naked)]
            unsafe extern "C" fn $name() {
                naked_asm!(
                    "push 0",
                    concat!("push ", stringify!($vec)),
                    "jmp {common}",
                    common = sym isr_common_trampoline,
                );
            }
        };
    }

    macro_rules! define_isr_with_err {
        ($name:ident, $vec:expr) => {
            #[unsafe(naked)]
            unsafe extern "C" fn $name() {
                naked_asm!(
                    concat!("push ", stringify!($vec)),
                    "jmp {common}",
                    common = sym isr_common_trampoline,
                );
            }
        };
    }

    /// Unified exception & IRQ trampoline handling BOTH Ring 0 (`CS & 3 == 0`) AND Ring 3 (`CS & 3 == 3`)
    /// interrupts cleanly with conditional `swapgs` and full 15-GPR context switching!
    #[unsafe(naked)]
    unsafe extern "C" fn isr_common_trampoline() {
        naked_asm!(
            // On entry, stack is `[vector, err_code, rip, cs, rflags, rsp, ss]`, so `cs` is at `[rsp + 24]`!
            "test byte ptr [rsp + 24], 3",
            "jz 1f",
            "swapgs",
            "1:",
            "push rax",
            "push rcx",
            "push rdx",
            "push rsi",
            "push rdi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "push rbx",
            "push rbp",
            "push r12",
            "push r13",
            "push r14",
            "push r15",
            "mov ax, 0x10",
            "mov ds, ax",
            "mov es, ax",
            "mov rdi, rsp",
            "mov rbp, rsp",
            "and rsp, -16",
            "call {dispatch}",
            "mov rsp, rbp",
            "test rdx, rdx",
            "jnz 3f",
            // Check target `cs` at `[rsp + 15*8 + 24]` = `[rsp + 144]`
            "test byte ptr [rsp + 144], 3",
            "jz 2f",
            "mov dx, 0x23",
            "mov ds, dx",
            "mov es, dx",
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
            "add rsp, 16",
            "iretq",
            "2:",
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
            "add rsp, 16",
            "iretq",
            // `3:`: Exit preemptive scheduler loop back to Ring 0 caller!
            "3:",
            "swapgs",
            "movabs r11, offset {r0_rsp}",
            "mov rsp, [r11]",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            "ret",
            dispatch = sym dispatch_exception_or_irq,
            r0_rsp = sym __rxnu_ring0_saved_rsp,
        );
    }

    define_isr_no_err!(isr_divide_error, 0);
    define_isr_no_err!(isr_breakpoint, 3);
    define_isr_no_err!(isr_invalid_opcode, 6);
    define_isr_no_err!(isr_device_not_available, 7);
    define_isr_with_err!(isr_double_fault, 8);
    define_isr_with_err!(isr_general_protection, 13);
    define_isr_with_err!(isr_page_fault, 14);
    define_isr_no_err!(isr_x87_fpu_error, 16);
    define_isr_no_err!(isr_simd_fp_exception, 19);
    define_isr_no_err!(isr_lapic_timer, 32);    // 0x20
    define_isr_no_err!(isr_pcie_msi_30, 48);    // 0x30
    define_isr_no_err!(isr_pcie_msi_31, 49);    // 0x31
    define_isr_no_err!(isr_pcie_msi_32, 50);    // 0x32
    define_isr_no_err!(isr_pcie_msi_33, 51);    // 0x33 (USB 3.0 xHCI)
    define_isr_no_err!(isr_pcie_msi_34, 52);    // 0x34 (Intel e1000e)
    define_isr_no_err!(isr_pcie_msi_35, 53);    // 0x35
    define_isr_no_err!(isr_pcie_msi_36, 54);    // 0x36
    define_isr_no_err!(isr_smp_ipi_41, 65);     // 0x41
    define_isr_no_err!(isr_smp_work_42, 66);    // 0x42
    define_isr_no_err!(isr_lapic_spurious, 255);// 0xFF

    #[repr(C)]
    struct RawSyscallOutcome {
        rax_val: i64,
        mode: u64, // 0 = normal sysretq, 1 = exit session, 2 = switch to `__rxnu_switch_iret_buf` via iretq
    }

    extern "sysv64" fn rust_syscall_dispatch_bridge(frame: &mut SyscallFrame) -> RawSyscallOutcome {
        unsafe {
            let slot = CURRENT_NEST_DEPTH.saturating_sub(1).min(MAX_RING3_NESTING - 1);
            hw_fxsave64(&mut SYSCALL_FXSAVE_SLOTS[slot]);
        }

        let handler_opt = *SYSCALL_HANDLER.lock();
        let Some(handler) = handler_opt else {
            frame.user_rflags |= 1;
            return RawSyscallOutcome {
                rax_val: 78,
                mode: 0,
            };
        };
        match handler(frame) {
            SyscallAction::ReturnToUser(val) => {
                frame.user_rflags &= !1u64;
                RawSyscallOutcome {
                    rax_val: val,
                    mode: 0,
                }
            }
            SyscallAction::ReturnDualToUser(val, rdx_val) => {
                frame.user_rflags &= !1u64;
                frame.arg2_rdx = rdx_val;
                RawSyscallOutcome {
                    rax_val: val,
                    mode: 0,
                }
            }
            SyscallAction::ReturnBsdError(errno) => {
                frame.user_rflags |= 1u64;
                RawSyscallOutcome {
                    rax_val: errno as i64,
                    mode: 0,
                }
            }
            SyscallAction::SwitchToRing3Context(next) => {
                switch_cr3(next.cr3_phys);
                unsafe {
                    wrmsr(0xC000_0102, next.user_gs_base);
                    hw_fxrstor64(&next.fxsave);
                    let buf = core::ptr::addr_of_mut!(__rxnu_switch_iret_buf) as *mut u64;
                    buf.add(0).write(next.r15);
                    buf.add(1).write(next.r14);
                    buf.add(2).write(next.r13);
                    buf.add(3).write(next.r12);
                    buf.add(4).write(next.rbp);
                    buf.add(5).write(next.rbx);
                    buf.add(6).write(next.r11);
                    buf.add(7).write(next.r10);
                    buf.add(8).write(next.r9);
                    buf.add(9).write(next.r8);
                    buf.add(10).write(next.rdi);
                    buf.add(11).write(next.rsi);
                    buf.add(12).write(next.rdx);
                    buf.add(13).write(next.rcx);
                    buf.add(14).write(next.rax);
                    buf.add(15).write(next.rip);
                    buf.add(16).write(next.cs);
                    buf.add(17).write(next.rflags);
                    buf.add(18).write(next.rsp);
                    buf.add(19).write(next.ss);
                }
                RawSyscallOutcome {
                    rax_val: 0,
                    mode: 2,
                }
            }
            SyscallAction::ExitRing3Session(code) => RawSyscallOutcome {
                rax_val: code,
                mode: 1,
            },
        }
    }

    #[unsafe(naked)]
    unsafe extern "C" fn syscall_entry_stub() {
        naked_asm!(
            "swapgs",
            "mov gs:[8], rsp",
            "mov rsp, gs:[0]",
            // Match `SyscallFrame` order (`[raw_rax .. r15]` from lowest to highest address!)
            "push r15",
            "push r14",
            "push r13",
            "push r12",
            "push rbp",
            "push rbx",
            "push qword ptr gs:[8]",
            "push r11",
            "push rcx",
            "push r9",
            "push r8",
            "push r10",
            "push rdx",
            "push rsi",
            "push rdi",
            "push rax",
            "mov ax, 0x10",
            "mov ds, ax",
            "mov es, ax",
            "mov rdi, rsp",
            "mov rbp, rsp",
            "and rsp, -16",
            "movabs r11, offset {bridge}",
            "call r11",
            "mov rsp, rbp",
            "cmp rdx, 1",
            "je 2f",
            "cmp rdx, 2",
            "je 3f",
            "add rsp, 8",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop r10",
            "pop r8",
            "pop r9",
            "pop rcx",
            "pop r11",
            "pop r15",
            "mov gs:[8], r15",
            "pop rbx",
            "pop rbp",
            "pop r12",
            "pop r13",
            "pop r14",
            "pop r15",
            "push rax",
            "mov ax, 0x23",
            "mov ds, ax",
            "mov es, ax",
            "pop rax",
            "mov rsp, gs:[8]",
            "swapgs",
            "sysretq",
            // `2:`: Exit Ring 3 session back to Ring 0 caller!
            "2:",
            "swapgs",
            "movabs r11, offset {r0_rsp}",
            "mov rsp, [r11]",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            "ret",
            // `3:`: Switch to next `SavedRing3Context` in `__rxnu_switch_iret_buf` via `iretq`!
            "3:",
            "mov ax, 0x23",
            "mov ds, ax",
            "mov es, ax",
            "movabs rsp, offset {sw_buf}",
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
            bridge = sym rust_syscall_dispatch_bridge,
            r0_rsp = sym __rxnu_ring0_saved_rsp,
            sw_buf = sym __rxnu_switch_iret_buf,
        );
    }

    #[repr(C, align(16))]
    struct PerCpuGsScratch {
        kernel_rsp: u64,
        user_rsp: u64,
    }

    static mut BSP_GS_SCRATCH: PerCpuGsScratch = PerCpuGsScratch {
        kernel_rsp: 0,
        user_rsp: 0,
    };

    #[inline]
    unsafe fn ring0_stack_top(slot: usize) -> u64 {
        let base = core::ptr::addr_of!(SYSCALL_RING0_STACKS[slot]) as u64;
        base + (core::mem::size_of::<AlignedStack128K>() as u64)
    }

    pub unsafe fn load_gdt_and_idt_on_secondary_cpu(cpu_slot: u16) {
        enable_cpu_simd_and_fpu();

        let gdt_ptr = DescriptorTablePtr {
            limit: (core::mem::size_of_val(&*core::ptr::addr_of!(GDT)) - 1) as u16,
            base: core::ptr::addr_of!(GDT) as u64,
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
            "lidt [{idt}]",
            gdt = in(reg) &gdt_ptr,
            idt = in(reg) &idt_ptr,
            kcs = const KERNEL_CS as u64,
            kds = const KERNEL_DS,
            tmp = out(reg) _,
            out("rax") _,
        );
    }

    pub unsafe fn init_cpu_tables_and_syscalls() {
        enable_cpu_simd_and_fpu();

        let df_stack_top = (core::ptr::addr_of!(DF_IST_STACK) as u64)
            + (core::mem::size_of::<AlignedStack32K>() as u64);
        let sys_stack_top = ring0_stack_top(0);

        BSP_TSS.ist[0] = df_stack_top;
        BSP_TSS.rsp[0] = sys_stack_top;
        BSP_GS_SCRATCH.kernel_rsp = sys_stack_top;

        let tss_base = core::ptr::addr_of!(BSP_TSS) as u64;
        let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;
        let tss_low = (tss_limit & 0xFFFF)
            | ((tss_base & 0x00FF_FFFF) << 16)
            | (0x89u64 << 40)
            | (((tss_limit >> 16) & 0xF) << 48)
            | (((tss_base >> 24) & 0xFF) << 56);
        let tss_high = tss_base >> 32;

        GDT[6] = tss_low;
        GDT[7] = tss_high;

        let gdt_ptr = DescriptorTablePtr {
            limit: (core::mem::size_of_val(&*core::ptr::addr_of!(GDT)) - 1) as u16,
            base: core::ptr::addr_of!(GDT) as u64,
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
            gdt = in(reg) &gdt_ptr,
            kcs = const KERNEL_CS as u64,
            kds = const KERNEL_DS,
            tss = const TSS_SEL,
            tmp = out(reg) _,
            out("rax") _,
        );

        IDT[0] = IdtEntry::new_gate(isr_divide_error as *const () as usize as u64, 0);
        IDT[3] = IdtEntry::new_gate(isr_breakpoint as *const () as usize as u64, 0);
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
        IDT[255] = IdtEntry::new_gate(isr_lapic_spurious as *const () as usize as u64, 0);

        // XNU `SIDT` convention: BSP = CPU 0 -> `IDT.limit = 0x1000 | 0`, so `limit & 0x0FFF == 0`!
        let idt_ptr = DescriptorTablePtr {
            limit: 0x1000,
            base: core::ptr::addr_of!(IDT) as u64,
        };
        asm!("lidt [{}]", in(reg) &idt_ptr, options(nostack));

        let scratch_va = core::ptr::addr_of!(BSP_GS_SCRATCH) as u64;
        wrmsr(0xC000_0102, scratch_va);
        wrmsr(0xC000_0101, 0);

        let efer = rdmsr(0xC000_0080);
        wrmsr(0xC000_0080, efer | (1 << 0) | (1 << 11));

        let star_val: u64 = ((USER_CS32_COMPAT as u64 | 3) << 48) | ((KERNEL_CS as u64) << 32);
        wrmsr(0xC000_0081, star_val);
        wrmsr(0xC000_0082, syscall_entry_stub as *const () as usize as u64);
        wrmsr(0xC000_0084, (1 << 8) | (1 << 9) | (1 << 10));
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
            "movabs r11, offset {r0_rsp}",
            "mov [r11], rsp",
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
            "sysretq",
            r0_rsp = sym __rxnu_ring0_saved_rsp,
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
            "movabs r11, offset {r0_rsp}",
            "mov [r11], rsp",
            "mov ax, {uds}",
            "mov ds, ax",
            "mov es, ax",
            "movabs rsp, offset {sw_buf}",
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
            r0_rsp = sym __rxnu_ring0_saved_rsp,
            sw_buf = sym __rxnu_switch_iret_buf,
            uds = const USER_DS_RPL3,
        );
    }

    pub unsafe fn enter_forked_ring3_reentrant(
        ctx: &SavedRing3Context,
    ) -> Result<i64, crate::HalError> {
        let depth = CURRENT_NEST_DEPTH;
        if depth >= MAX_RING3_NESTING {
            return Err(crate::HalError::OutOfMemory);
        }

        let prev_krsp = BSP_GS_SCRATCH.kernel_rsp;
        let prev_ursp = BSP_GS_SCRATCH.user_rsp;
        let prev_saved_r0_rsp = __rxnu_ring0_saved_rsp;
        let prev_gs_base = rdmsr(0xC000_0101);
        let prev_kernel_gs_base = rdmsr(0xC000_0102);
        let prev_cr3 = active_cr3();
        let prev_slot_fx = SYSCALL_FXSAVE_SLOTS[depth];
        let mut prev_live_fx = FxsaveArea::new_default();
        hw_fxsave64(&mut prev_live_fx);

        CURRENT_NEST_DEPTH = depth + 1;
        let child_krsp = ring0_stack_top(depth);
        BSP_GS_SCRATCH.kernel_rsp = child_krsp;
        BSP_TSS.rsp[0] = child_krsp;

        let scratch_va = core::ptr::addr_of!(BSP_GS_SCRATCH) as u64;
        wrmsr(0xC000_0101, scratch_va);
        wrmsr(0xC000_0102, ctx.user_gs_base);
        if ctx.cr3_phys != 0 {
            switch_cr3(ctx.cr3_phys);
        }
        hw_fxrstor64(&ctx.fxsave);

        let buf = core::ptr::addr_of_mut!(__rxnu_switch_iret_buf) as *mut u64;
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
        CURRENT_NEST_DEPTH = depth;
        SYSCALL_FXSAVE_SLOTS[depth] = prev_slot_fx;
        hw_fxrstor64(&prev_live_fx);
        BSP_GS_SCRATCH.kernel_rsp = prev_krsp;
        BSP_GS_SCRATCH.user_rsp = prev_ursp;
        BSP_TSS.rsp[0] = prev_krsp;
        __rxnu_ring0_saved_rsp = prev_saved_r0_rsp;
        wrmsr(0xC000_0101, prev_gs_base);
        wrmsr(0xC000_0102, prev_kernel_gs_base);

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
        let depth = CURRENT_NEST_DEPTH;
        if depth >= MAX_RING3_NESTING {
            return Err(crate::HalError::OutOfMemory);
        }

        let prev_krsp = BSP_GS_SCRATCH.kernel_rsp;
        let prev_ursp = BSP_GS_SCRATCH.user_rsp;
        let prev_saved_r0_rsp = __rxnu_ring0_saved_rsp;
        let prev_gs_base = rdmsr(0xC000_0101);
        let prev_kernel_gs_base = rdmsr(0xC000_0102);
        let prev_cr3 = active_cr3();
        let prev_slot_fx = SYSCALL_FXSAVE_SLOTS[depth];
        let mut prev_live_fx = FxsaveArea::new_default();
        hw_fxsave64(&mut prev_live_fx);

        CURRENT_NEST_DEPTH = depth + 1;
        let child_krsp = ring0_stack_top(depth);
        BSP_GS_SCRATCH.kernel_rsp = child_krsp;
        BSP_TSS.rsp[0] = child_krsp;

        let scratch_va = core::ptr::addr_of!(BSP_GS_SCRATCH) as u64;
        wrmsr(0xC000_0101, 0);
        wrmsr(0xC000_0102, scratch_va);
        if cr3_phys != 0 {
            switch_cr3(cr3_phys);
        }
        let clean_fx = FxsaveArea::new_default();
        hw_fxrstor64(&clean_fx);

        let rflags = if enable_interrupts { 0x202 } else { 0x002 };
        let exit_code = enter_ring3_raw(user_rip, user_rsp, arg0_rdi, arg1_rsi, arg2_rdx, rflags);

        stop_lapic_timer();
        switch_cr3(prev_cr3);
        CURRENT_NEST_DEPTH = depth;
        SYSCALL_FXSAVE_SLOTS[depth] = prev_slot_fx;
        hw_fxrstor64(&prev_live_fx);
        BSP_GS_SCRATCH.kernel_rsp = prev_krsp;
        BSP_GS_SCRATCH.user_rsp = prev_ursp;
        BSP_TSS.rsp[0] = prev_krsp;
        __rxnu_ring0_saved_rsp = prev_saved_r0_rsp;
        wrmsr(0xC000_0101, prev_gs_base);
        wrmsr(0xC000_0102, prev_kernel_gs_base);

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
    unsafe fn rdmsr(msr: u32) -> u64 {
        let (low, high): (u32, u32);
        asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack));
        ((high as u64) << 32) | (low as u64)
    }

    #[inline]
    unsafe fn wrmsr(msr: u32, value: u64) {
        let low = value as u32;
        let high = (value >> 32) as u32;
        asm!("wrmsr", in("ecx") msr, in("eax") low, in("edx") high, options(nomem, nostack));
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
        || entry_rip >= USER_CANONICAL_LIMIT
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xnu_syscall_decoder() {
        assert_eq!(
            decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_MACH, 47)),
            XnuSyscall::MachTrap(47)
        );
        assert_eq!(
            decode_xnu_syscall(0x0100_0064),
            XnuSyscall::IokitUserClientTrap
        );
        assert_eq!(
            decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_UNIX, 536)),
            XnuSyscall::UnixBsd(536)
        );
        assert_eq!(
            decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_MDEP, 3)),
            XnuSyscall::MachineDep(3)
        );
        assert!(matches!(
            decode_xnu_syscall(0x0000_0010),
            XnuSyscall::Invalid { .. }
        ));
    }

    #[test]
    fn test_fxsave_area_alignment_and_mxcsr_sanitization() {
        assert_eq!(core::mem::align_of::<FxsaveArea>(), 16);
        assert_eq!(core::mem::size_of::<FxsaveArea>(), 512);
        let mut fx = FxsaveArea::new_default();
        assert_eq!(fx.fcw(), DEFAULT_X87_FCW);
        assert_eq!(fx.mxcsr(), DEFAULT_SSE_MXCSR);
        fx.set_xmm_u128(15, 0xCAFE_BABE_1234_5678_90AB_CDEF_0123_4567);
        assert_eq!(
            fx.xmm_u128(15),
            0xCAFE_BABE_1234_5678_90AB_CDEF_0123_4567
        );

        let mut dirty = fx.0;
        // Inject illegal reserved MXCSR upper bits (`0xFFFF_1F80`) that would `#GP(0)` on raw `fxrstor64`
        dirty[24..28].copy_from_slice(&0xFFFF_1F80u32.to_le_bytes());
        let sanitized = FxsaveArea::from_untrusted_bytes(&dirty);
        assert_eq!(sanitized.mxcsr(), 0x0000_1F80);
        assert_eq!(
            sanitized.xmm_u128(15),
            0xCAFE_BABE_1234_5678_90AB_CDEF_0123_4567
        );
    }
}
