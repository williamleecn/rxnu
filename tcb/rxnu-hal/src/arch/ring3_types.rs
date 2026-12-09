//! Ring 3 SIMD Context (`FxsaveArea`), `SavedRing3Context`, `SyscallFrame` & XNU Syscall Decoder.

use super::consts::*;
#[cfg(not(feature = "rkext-guest"))]
use super::current_syscall_fxsave;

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
