//! Ring 3 SIMD Context (`FxsaveArea` + 256-bit AVX `AvxYmmHiArea`), `SavedRing3Context`
//! (with Mandatory Ring 3 Sanitization), `SyscallFrame`, Recoverable User-Exception Outcomes & XNU Syscall Decoder.

use super::consts::*;
#[cfg(not(feature = "rkext-guest"))]
use super::{current_syscall_fxsave, current_syscall_ymm_hi};

/// 16-byte-aligned 512-byte `FXSAVE64` / `FXRSTOR64` architectural x87 FPU + SSE (`XMM0..XMM15` + `MXCSR`) state.
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FxsaveArea(pub [u8; 512]);

impl FxsaveArea {
    pub const SIZE: usize = 512;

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

    pub fn from_untrusted_bytes(src: &[u8]) -> Self {
        let mut area = Self::new_default();
        let copy_len = src.len().min(Self::SIZE);
        area.0[..copy_len].copy_from_slice(&src[..copy_len]);
        area.sanitize_mxcsr_in_place();
        area
    }

    #[inline]
    pub fn sanitize_mxcsr_in_place(&mut self) {
        let raw_mxcsr = u32::from_le_bytes([self.0[24], self.0[25], self.0[26], self.0[27]]);
        let safe_mxcsr = raw_mxcsr & SAFE_SSE_MXCSR_MASK;
        self.0[24..28].copy_from_slice(&safe_mxcsr.to_le_bytes());
        self.0[28..32].copy_from_slice(&SAFE_SSE_MXCSR_MASK.to_le_bytes());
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

/// 16-byte-aligned 256-byte `XSAVE64` / `XRSTOR64` Component 2 (`YMM_Hi128`: `YMM0_H..YMM15_H`,
/// XSAVE offset `576..832`) upper 128-bit AVX register state (`XCR0[2] = 1`).
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvxYmmHiArea(pub [u8; 256]);

impl AvxYmmHiArea {
    pub const SIZE: usize = 256;
    pub const ZERO: Self = Self([0u8; 256]);

    #[inline]
    pub fn ymm_hi_u128(&self, reg_idx: usize) -> u128 {
        let base = (reg_idx & 15) * 16;
        let mut b = [0u8; 16];
        b.copy_from_slice(&self.0[base..base + 16]);
        u128::from_le_bytes(b)
    }

    #[inline]
    pub fn set_ymm_hi_u128(&mut self, reg_idx: usize, val: u128) {
        let base = (reg_idx & 15) * 16;
        self.0[base..base + 16].copy_from_slice(&val.to_le_bytes());
    }
}

impl Default for AvxYmmHiArea {
    fn default() -> Self {
        Self::ZERO
    }
}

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
    pub has_avx: bool,
    pub has_avx2: bool,
    pub has_fma: bool,
    pub has_f16c: bool,
    pub has_erms: bool,
    pub has_bmi1: bool,
    pub has_bmi2: bool,
    pub has_rdseed: bool,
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

#[inline]
pub const fn is_safe_sysret_rip_rsp(rip: u64, rsp: u64) -> bool {
    rip < USER_SYSRET_RIP_LIMIT && rsp < USER_CANONICAL_LIMIT
}

/// Complete architectural Ring 3 thread state (`15 GPRs + RIP/CS/RFLAGS/RSP/SS + CR3 + %gs TLS + 512B FXSAVE64 + 256B YMM_Hi128`).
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
    pub ymm_hi: AvxYmmHiArea,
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
            ymm_hi: AvxYmmHiArea::ZERO,
        }
    }

    /// Enforces Ring 3 security invariants before any `iretq` transition (`sigreturn`, preemption, fork):
    /// - Forces `CS = USER_CS64_RPL3 (0x2B)` and `SS = USER_DS64_RPL3 (0x23)` (blocks Ring 0 CS hijack!);
    /// - Strips `IOPL`, `NT`, `VM`, `VIF`, `VIP` and forces `IF = 1` (`0x202`) in `RFLAGS`;
    /// - Sanitizes `FXSAVE64` `MXCSR` reserved upper bits (`& 0xFFFF`);
    /// - Clamps non-canonical `user_gs_base` into user canonical space (`< 0x0000_8000_0000_0000`).
    #[inline]
    pub fn sanitized_for_ring3(&self) -> Self {
        let mut clean = *self;
        clean.cs = USER_CS64_RPL3;
        clean.ss = USER_DS64_RPL3;
        clean.rflags = (clean.rflags & USER_RFLAGS_SAFE_MASK) | USER_RFLAGS_IF_ENABLED;
        if clean.user_gs_base >= USER_CANONICAL_LIMIT {
            clean.user_gs_base = 0;
        }
        clean.fxsave.sanitize_mxcsr_in_place();
        clean
    }
}

#[derive(Debug, Clone, Copy)]
pub enum PreemptDecision {
    ContinueCurrent,
    SwitchTo(SavedRing3Context),
    FinishSchedulerLoop(i64),
}

/// Action returned by the BSD user-mode CPU exception handler (`CS & 3 == 3`).
#[derive(Debug, Clone, Copy)]
pub enum UserExceptionAction {
    /// Switch to `SavedRing3Context` (either a signal trampoline in the same process or the next runnable process).
    SwitchTo(SavedRing3Context),
    /// Terminate the current Ring 3 execution session cleanly with exit/signal status `i64`.
    ExitSession(i64),
    /// Unhandled fatal fault.
    Unhandled,
}

pub type PreemptTimerFn = fn(&SavedRing3Context) -> PreemptDecision;
pub type PageFaultHandlerFn = fn(u64, u64, u64) -> bool;
pub type UserExceptionHandlerFn = fn(u8, u64, u64, &SavedRing3Context) -> UserExceptionAction;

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

        #[cfg(not(feature = "rkext-guest"))]
        let ymm_hi = current_syscall_ymm_hi();
        #[cfg(feature = "rkext-guest")]
        let ymm_hi = AvxYmmHiArea::ZERO;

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
            rflags: (self.user_rflags & USER_RFLAGS_SAFE_MASK) | USER_RFLAGS_IF_ENABLED,
            rsp: self.user_rsp,
            ss: USER_DS64_RPL3,
            cr3_phys,
            user_gs_base,
            fxsave,
            ymm_hi,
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
