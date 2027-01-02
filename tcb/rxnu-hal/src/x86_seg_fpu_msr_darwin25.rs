#![forbid(unsafe_code)]
//! Authoritative Darwin 25 (`xnu-12377.121.6`) `osfmk/i386/{seg,tss,fpu,proc_reg,pmCPU}.h`
//! x86_64 GDT/LDT/TSS64/IDT64/FXSAVE64/XSAVE/AVX-512/AMX/MSR spec parity module.
//!
//! Pure `#![no_std]` specification constants, wire-format codecs, and validators.
//! Zero `unsafe` code.

// ---------------------------------------------------------------------------
// Error type for wire codecs and validators
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegFpuMsrError {
    InvalidLength { expected: usize, actual: usize },
    InvalidIst(u8),
    InvalidDpl(u8),
    InvalidGateType(u8),
    NonZeroReserved,
}

// ---------------------------------------------------------------------------
// osfmk/i386/seg.h — Table sizes, access flags, privilege & selectors
// ---------------------------------------------------------------------------
pub const LDTSZ_MAX: usize = 8192;
pub const LDTSZ_DFL: usize = 128;
pub const GDTSZ: usize = 19;
pub const IDTSZ: usize = 256;

pub const SZ_64: u8 = 0x2;
pub const SZ_32: u8 = 0x4;
pub const SZ_G: u8 = 0x8;

pub const ACC_A: u8 = 0x01;
pub const ACC_TYPE: u8 = 0x1E;
pub const ACC_TYPE_SYSTEM: u8 = 0x00;
pub const ACC_LDT: u8 = 0x02;
pub const ACC_CALL_GATE_16: u8 = 0x04;
pub const ACC_TASK_GATE: u8 = 0x05;
pub const ACC_TSS: u8 = 0x09;
pub const ACC_CALL_GATE: u8 = 0x0C;
pub const ACC_INTR_GATE: u8 = 0x0E;
pub const ACC_TRAP_GATE: u8 = 0x0F;
pub const ACC_TSS_BUSY: u8 = 0x02;
pub const ACC_TYPE_USER: u8 = 0x10;
pub const ACC_DATA: u8 = 0x10;
pub const ACC_DATA_W: u8 = 0x12;
pub const ACC_DATA_E: u8 = 0x14;
pub const ACC_DATA_EW: u8 = 0x16;
pub const ACC_CODE: u8 = 0x18;
pub const ACC_CODE_R: u8 = 0x1A;
pub const ACC_CODE_C: u8 = 0x1C;
pub const ACC_CODE_CR: u8 = 0x1E;
pub const ACC_PL: u8 = 0x60;
pub const ACC_PL_K: u8 = 0x00;
pub const ACC_PL_U: u8 = 0x60;
pub const ACC_P: u8 = 0x80;

pub const SEL_LDTS: u16 = 0x04;
pub const SEL_PL: u16 = 0x03;
pub const SEL_PL_K: u16 = 0x00;
pub const SEL_PL_U: u16 = 0x03;
pub const KERN_PRIV: u8 = 0;
pub const USER_PRIV: u8 = 3;

#[inline]
pub const fn sel_to_index(sel: u16) -> usize {
    (sel >> 3) as usize
}

pub const NULL_SEG: u16 = 0;
pub const KERNEL64_CS: u16 = 0x08;
pub const SYSENTER_CS: u16 = 0x0B;
pub const KERNEL64_SS: u16 = 0x10;
pub const USER_CS: u16 = 0x1B;
pub const USER_DS: u16 = 0x23;
pub const USER64_CS: u16 = 0x2B;
pub const USER64_DS: u16 = USER_DS;
pub const KERNEL_LDT: u16 = 0x30;
pub const KERNEL_TSS: u16 = 0x40;
pub const KERNEL32_CS: u16 = 0x50;
pub const USER_LDT: u16 = 0x58;
pub const KERNEL_DS: u16 = 0x68;
pub const SYSENTER_DS: u16 = KERNEL64_SS;
pub const SYSCALL_CS: u16 = 0x07;
pub const USER_CTHREAD: u16 = 0x0F;
pub const USER_SETTABLE: u16 = 0x1F;

// ---------------------------------------------------------------------------
// osfmk/i386/tss.h — 104-byte 64-bit Task State Segment (`struct x86_64_tss`)
// ---------------------------------------------------------------------------
pub const TSS64_SIZE: usize = 104;

/// Decoded Darwin 25 `struct x86_64_tss` (104 bytes, LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tss64Wire {
    pub rsp0: u64,
    pub rsp1: u64,
    pub rsp2: u64,
    pub ist1: u64,
    pub ist2: u64,
    pub ist3: u64,
    pub ist4: u64,
    pub ist5: u64,
    pub ist6: u64,
    pub ist7: u64,
    pub io_bit_map_offset: u16,
}

impl Tss64Wire {
    pub fn encode(&self) -> [u8; TSS64_SIZE] {
        let mut out = [0u8; TSS64_SIZE];
        for (off, val) in [
            (4, self.rsp0), (12, self.rsp1), (20, self.rsp2),
            (36, self.ist1), (44, self.ist2), (52, self.ist3), (60, self.ist4),
            (68, self.ist5), (76, self.ist6), (84, self.ist7),
        ] {
            out[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
        out[102..104].copy_from_slice(&self.io_bit_map_offset.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SegFpuMsrError> {
        if bytes.len() != TSS64_SIZE {
            return Err(SegFpuMsrError::InvalidLength { expected: TSS64_SIZE, actual: bytes.len() });
        }
        let r64 = |off: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[off..off + 8]);
            u64::from_le_bytes(b)
        };
        let mut io = [0u8; 2];
        io.copy_from_slice(&bytes[102..104]);
        Ok(Self {
            rsp0: r64(4), rsp1: r64(12), rsp2: r64(20),
            ist1: r64(36), ist2: r64(44), ist3: r64(52), ist4: r64(60),
            ist5: r64(68), ist6: r64(76), ist7: r64(84),
            io_bit_map_offset: u16::from_le_bytes(io),
        })
    }
}

// ---------------------------------------------------------------------------
// osfmk/i386/seg.h — 16-byte 64-bit IDT Gate Descriptor (`struct real_gate64`)
// ---------------------------------------------------------------------------
pub const IDT64_GATE_SIZE: usize = 16;

/// Decoded Darwin 25 `struct real_gate64` (16 bytes, LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Idt64GateWire {
    pub target_rip: u64,
    pub selector: u16,
    pub ist: u8,
    pub gate_type: u8,
    pub dpl: u8,
    pub present: bool,
}

impl Idt64GateWire {
    pub fn encode(&self) -> Result<[u8; IDT64_GATE_SIZE], SegFpuMsrError> {
        if self.ist > 7 { return Err(SegFpuMsrError::InvalidIst(self.ist)); }
        if self.dpl > 3 { return Err(SegFpuMsrError::InvalidDpl(self.dpl)); }
        if self.gate_type > 0x0F { return Err(SegFpuMsrError::InvalidGateType(self.gate_type)); }
        let mut out = [0u8; IDT64_GATE_SIZE];
        let access = (self.gate_type & 0x0F)
            | ((self.dpl & 0x03) << 5)
            | if self.present { ACC_P } else { 0 };
        out[0..2].copy_from_slice(&(self.target_rip as u16).to_le_bytes());
        out[2..4].copy_from_slice(&self.selector.to_le_bytes());
        out[4] = self.ist & 0x07;
        out[5] = access;
        out[6..8].copy_from_slice(&((self.target_rip >> 16) as u16).to_le_bytes());
        out[8..12].copy_from_slice(&((self.target_rip >> 32) as u32).to_le_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SegFpuMsrError> {
        if bytes.len() != IDT64_GATE_SIZE {
            return Err(SegFpuMsrError::InvalidLength { expected: IDT64_GATE_SIZE, actual: bytes.len() });
        }
        if (bytes[4] & 0xF8) != 0 || bytes[12..16] != [0, 0, 0, 0] {
            return Err(SegFpuMsrError::NonZeroReserved);
        }
        let r16 = |o: usize| u16::from_le_bytes([bytes[o], bytes[o + 1]]);
        let r32 = |o: usize| u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
        let access = bytes[5];
        Ok(Self {
            target_rip: (r16(0) as u64) | ((r16(6) as u64) << 16) | ((r32(8) as u64) << 32),
            selector: r16(2),
            ist: bytes[4] & 0x07,
            gate_type: access & 0x0F,
            dpl: (access & ACC_PL) >> 5,
            present: (access & ACC_P) != 0,
        })
    }
}

// ---------------------------------------------------------------------------
// osfmk/i386/fpu.h & proc_reg.h — MXCSR, FXSAVE64, XSAVE header & XCR0/XFM
// ---------------------------------------------------------------------------

pub const MXCSR_INIT: u32 = 0x1F80;
pub const MXCSR_MASK_DEFAULT: u32 = 0xFFFF;
pub const FE_INVALID: u32 = 1 << 0;
pub const FE_DENORMAL: u32 = 1 << 1;
pub const FE_DIVBYZERO: u32 = 1 << 2;
pub const FE_OVERFLOW: u32 = 1 << 3;
pub const FE_UNDERFLOW: u32 = 1 << 4;
pub const FE_INEXACT: u32 = 1 << 5;
pub const MXCSR_DAZ: u32 = 1 << 6;
pub const MXCSR_IM: u32 = 1 << 7;
pub const MXCSR_DM: u32 = 1 << 8;
pub const MXCSR_ZM: u32 = 1 << 9;
pub const MXCSR_OM: u32 = 1 << 10;
pub const MXCSR_UM: u32 = 1 << 11;
pub const MXCSR_PM: u32 = 1 << 12;
pub const MXCSR_RC_MASK: u32 = 0b11 << 13;
pub const MXCSR_FZ: u32 = 1 << 15;

// 512-byte FXSAVE64 layout offsets
pub const FXSAVE64_SIZE: usize = 512;
pub const FXSAVE64_OFF_FCW: usize = 0;
pub const FXSAVE64_OFF_FSW: usize = 2;
pub const FXSAVE64_OFF_FTW: usize = 4;
pub const FXSAVE64_OFF_FOP: usize = 6;
pub const FXSAVE64_OFF_FIP: usize = 8;
pub const FXSAVE64_OFF_FDP: usize = 16;
pub const FXSAVE64_OFF_MXCSR: usize = 24;
pub const FXSAVE64_OFF_MXCSR_MASK: usize = 28;
pub const FXSAVE64_OFF_ST_MM: usize = 32;
pub const FXSAVE64_OFF_XMM: usize = 160;
pub const FXSAVE64_OFF_RESERVED: usize = 416;

// 64-byte XSAVE header layout
pub const XSAVE_HEADER_OFFSET: usize = 512;
pub const XSAVE_HEADER_SIZE: usize = 64;
pub const XSAVE_HEADER_OFF_XSTATE_BV: usize = 0;
pub const XSAVE_HEADER_OFF_XCOMP_BV: usize = 8;
pub const XSAVE_XCOMP_BV_COMPACTED: u64 = 1 << 63;

/// Decoded 64-byte XSAVE header (`xstate_bv` @ +0, `xcomp_bv` @ +8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XsaveHeaderWire {
    pub xstate_bv: u64,
    pub xcomp_bv: u64,
}

impl XsaveHeaderWire {
    pub fn encode(&self) -> [u8; XSAVE_HEADER_SIZE] {
        let mut out = [0u8; XSAVE_HEADER_SIZE];
        out[0..8].copy_from_slice(&self.xstate_bv.to_le_bytes());
        out[8..16].copy_from_slice(&self.xcomp_bv.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SegFpuMsrError> {
        if bytes.len() != XSAVE_HEADER_SIZE {
            return Err(SegFpuMsrError::InvalidLength { expected: XSAVE_HEADER_SIZE, actual: bytes.len() });
        }
        let r64 = |o: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[o..o + 8]);
            u64::from_le_bytes(b)
        };
        Ok(Self { xstate_bv: r64(0), xcomp_bv: r64(8) })
    }
}

// XCR0 / XFEM / XFM feature bits (proc_reg.h + Intel SDM for PT/PKRU/AMX)
pub const XFM_X87: u64 = 1 << 0;
pub const XFM_SSE: u64 = 1 << 1;
pub const XFM_YMM: u64 = 1 << 2;
pub const XFM_BNDREGS: u64 = 1 << 3;
pub const XFM_BNDCSR: u64 = 1 << 4;
pub const XFM_OPMASK: u64 = 1 << 5;
pub const XFM_ZMM_HI256: u64 = 1 << 6;
pub const XFM_HI16_ZMM: u64 = 1 << 7;
pub const XFM_PT: u64 = 1 << 8;
pub const XFM_PKRU: u64 = 1 << 9;
pub const XFM_TILECFG: u64 = 1 << 17;
pub const XFM_TILEDATA: u64 = 1 << 18;

pub const XFM_AVX512_BITS: u64 = XFM_OPMASK | XFM_ZMM_HI256 | XFM_HI16_ZMM;
pub const XFM_MPX_BITS: u64 = XFM_BNDREGS | XFM_BNDCSR;
pub const XFM_AMX_BITS: u64 = XFM_TILECFG | XFM_TILEDATA;

// Composite masks from osfmk/i386/fpu.h
pub const FP_XMASK: u64 = XFM_X87 | XFM_SSE;
pub const AVX_XMASK: u64 = XFM_X87 | XFM_SSE | XFM_YMM;
pub const AVX512_XMASK: u64 = XFM_X87 | XFM_SSE | XFM_YMM | XFM_AVX512_BITS;

/// Validates architectural x86_64 `XCR0` component dependencies.
///
/// Rules enforced (Intel SDM Vol. 1 §13.3 + Darwin 25 `fpu.h`):
/// - `XFM_X87` (bit 0) must always be set.
/// - `XFM_YMM` requires `XFM_SSE`.
/// - MPX (`BNDREGS`, `BNDCSR`) must be enabled or disabled together.
/// - Any AVX-512 bit (`OPMASK | ZMM_HI256 | HI16_ZMM`) requires all three plus `YMM` (and `SSE`).
/// - AMX (`TILECFG`, `TILEDATA`) must be enabled or disabled together.
pub const fn validate_xcr0_feature_mask(xcr0: u64) -> bool {
    if (xcr0 & XFM_X87) == 0 {
        return false;
    }
    if (xcr0 & XFM_YMM) != 0 && (xcr0 & XFM_SSE) == 0 {
        return false;
    }
    let mpx = xcr0 & XFM_MPX_BITS;
    if mpx != 0 && mpx != XFM_MPX_BITS {
        return false;
    }
    let avx512 = xcr0 & XFM_AVX512_BITS;
    if avx512 != 0 && (avx512 != XFM_AVX512_BITS || (xcr0 & XFM_YMM) == 0 || (xcr0 & XFM_SSE) == 0)
    {
        return false;
    }
    let amx = xcr0 & XFM_AMX_BITS;
    if amx != 0 && amx != XFM_AMX_BITS {
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// osfmk/i386/proc_reg.h — MSRs, CR0, CR4 & eflags.h RFLAGS bits
// ---------------------------------------------------------------------------

// Architectural MSRs (Darwin 25 proc_reg.h; SPEC_CTRL/PRED_CMD/FLUSH_CMD from Intel SDM)
pub const MSR_IA32_TSC: u32 = 0x10;
pub const MSR_IA32_APIC_BASE: u32 = 0x1B;
pub const MSR_IA32_SPEC_CTRL: u32 = 0x48;
pub const MSR_IA32_PRED_CMD: u32 = 0x49;
pub const MSR_IA32_ARCH_CAPABILITIES: u32 = 0x10A;
pub const MSR_IA32_FLUSH_CMD: u32 = 0x10B;
pub const MSR_IA32_SYSENTER_CS: u32 = 0x174;
pub const MSR_IA32_SYSENTER_ESP: u32 = 0x175;
pub const MSR_IA32_SYSENTER_EIP: u32 = 0x176;
pub const MSR_IA32_PAT: u32 = 0x277;
pub const MSR_IA32_EFER: u32 = 0xC000_0080;
pub const MSR_IA32_STAR: u32 = 0xC000_0081;
pub const MSR_IA32_LSTAR: u32 = 0xC000_0082;
pub const MSR_IA32_CSTAR: u32 = 0xC000_0083;
pub const MSR_IA32_FMASK: u32 = 0xC000_0084;
pub const MSR_IA32_FS_BASE: u32 = 0xC000_0100;
pub const MSR_IA32_GS_BASE: u32 = 0xC000_0101;
pub const MSR_IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;
pub const MSR_IA32_TSC_AUX: u32 = 0xC000_0103;

// CR0 bits (proc_reg.h)
pub const CR0_PE: u64 = 0x0000_0001;
pub const CR0_MP: u64 = 0x0000_0002;
pub const CR0_EM: u64 = 0x0000_0004;
pub const CR0_TS: u64 = 0x0000_0008;
pub const CR0_ET: u64 = 0x0000_0010;
pub const CR0_NE: u64 = 0x0000_0020;
pub const CR0_WP: u64 = 0x0001_0000;
pub const CR0_AM: u64 = 0x0004_0000;
pub const CR0_NW: u64 = 0x2000_0000;
pub const CR0_CD: u64 = 0x4000_0000;
pub const CR0_PG: u64 = 0x8000_0000;

// CR4 bits (proc_reg.h; UMIP from Intel SDM)
pub const CR4_VME: u64 = 0x0000_0001;
pub const CR4_PVI: u64 = 0x0000_0002;
pub const CR4_TSD: u64 = 0x0000_0004;
pub const CR4_DE: u64 = 0x0000_0008;
pub const CR4_PSE: u64 = 0x0000_0010;
pub const CR4_PAE: u64 = 0x0000_0020;
pub const CR4_MCE: u64 = 0x0000_0040;
pub const CR4_PGE: u64 = 0x0000_0080;
pub const CR4_PCE: u64 = 0x0000_0100;
pub const CR4_OSFXS: u64 = 0x0000_0200;
pub const CR4_OSXMM: u64 = 0x0000_0400;
pub const CR4_UMIP: u64 = 0x0000_0800;
pub const CR4_VMXE: u64 = 0x0000_2000;
pub const CR4_SMXE: u64 = 0x0000_4000;
pub const CR4_RDWRFSGS: u64 = 0x0001_0000;
pub const CR4_FSGSBASE: u64 = CR4_RDWRFSGS;
pub const CR4_PCIDE: u64 = 0x0002_0000;
pub const CR4_OSXSAVE: u64 = 0x0004_0000;
pub const CR4_SMEP: u64 = 0x0010_0000;
pub const CR4_SMAP: u64 = 0x0020_0000;

// RFLAGS bits (osfmk/i386/eflags.h)
pub const EFL_CF: u64 = 0x0000_0001;
pub const EFL_SET: u64 = 0x0000_0002;
pub const EFL_PF: u64 = 0x0000_0004;
pub const EFL_AF: u64 = 0x0000_0010;
pub const EFL_ZF: u64 = 0x0000_0040;
pub const EFL_SF: u64 = 0x0000_0080;
pub const EFL_TF: u64 = 0x0000_0100;
pub const EFL_IF: u64 = 0x0000_0200;
pub const EFL_DF: u64 = 0x0000_0400;
pub const EFL_OF: u64 = 0x0000_0800;
pub const EFL_IOPL: u64 = 0x0000_3000;
pub const EFL_NT: u64 = 0x0000_4000;
pub const EFL_RF: u64 = 0x0001_0000;
pub const EFL_VM: u64 = 0x0002_0000;
pub const EFL_AC: u64 = 0x0004_0000;
pub const EFL_VIF: u64 = 0x0008_0000;
pub const EFL_VIP: u64 = 0x0010_0000;
pub const EFL_ID: u64 = 0x0020_0000;
pub const EFL_USER_SET: u64 = EFL_IF;
pub const EFL_USER_CLEAR: u64 = EFL_IOPL | EFL_NT | EFL_RF;

// osfmk/i386/pmCPU.h — power management dispatch & halt constants
pub const PM_DISPATCH_VERSION: u32 = 102;
pub const PM_HALT_NORMAL: u32 = 0;
pub const PM_HALT_DEBUG: u32 = 1;
pub const PM_HALT_PANIC: u32 = 2;
pub const PM_HALT_SLEEP: u32 = 3;
pub const PM_SAFE_FL_NORMAL: u32 = 0x0000_0001;
pub const PM_SAFE_FL_SAFE: u32 = 0x0000_0002;
pub const PM_SAFE_FL_PAUSE: u32 = 0x0000_0010;
pub const PM_SAFE_FL_RESUME: u32 = 0x0000_0020;
pub const URGENCY_NOTIFICATION_ASSERT_NS: u64 = 5_000_000;
