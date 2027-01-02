#![forbid(unsafe_code)]

//! Authoritative Darwin 25 (`xnu-12377.121.6`) `x86_64` spec parity for:
//! - `osfmk/i386/mtrr.h` + Intel SDM MTRR overlap precedence
//! - `osfmk/i386/pmap_pcid.h` + `INVPCID` descriptor wire codec & PCID allocator
//! - `osfmk/i386/machine_check.h` + `IA32_MCG_*` / `IA32_MCi_STATUS` decoders
//! - `osfmk/i386/vmx.h` + `proc_reg.h` VMX capability MSR constants
//! - `osfmk/i386/tsc.h` + CPUID.15H / CPUID.16H TSC calibration
//! - `osfmk/i386/x86_hypercall.h` + `osfmk/kern/hvg_hypercall.h`

// 1. MTRR (`osfmk/i386/mtrr.h`, `osfmk/i386/proc_reg.h`, Intel SDM Vol. 3A)

pub const MSR_IA32_MTRRCAP: u32 = 0xFE;
pub const MSR_IA32_MTRR_DEF_TYPE: u32 = 0x2FF;

/// Base MSR for variable-range MTRR `n` (`PHYSBASEn`).
pub const fn msr_ia32_mtrr_physbase(n: u32) -> u32 {
    0x200 + 2 * n
}

/// Mask MSR for variable-range MTRR `n` (`PHYSMASKn`).
pub const fn msr_ia32_mtrr_physmask(n: u32) -> u32 {
    0x200 + 2 * n + 1
}

pub const MTRR_DEF_TYPE_MASK: u64 = 0xFF;
pub const MTRR_DEF_TYPE_FE: u64 = 1 << 10;
pub const MTRR_DEF_TYPE_E: u64 = 1 << 11;
pub const MTRR_PHYSMASK_VALID: u64 = 1 << 11;

pub const MTRR_TYPE_UNCACHEABLE: u8 = 0;
pub const MTRR_TYPE_WRITECOMBINE: u8 = 1;
pub const MTRR_TYPE_WRITECOMBINING: u8 = 1;
pub const MTRR_TYPE_WRITETHROUGH: u8 = 4;
pub const MTRR_TYPE_WRITEPROTECT: u8 = 5;
pub const MTRR_TYPE_WRITEBACK: u8 = 6;

/// Pair of variable-range MTRR MSRs (`IA32_MTRR_PHYSBASEn`, `IA32_MTRR_PHYSMASKn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VariableMtrrPair {
    pub phys_base: u64,
    pub phys_mask: u64,
}

impl VariableMtrrPair {
    /// Construct a new variable MTRR pair from raw MSR values.
    pub const fn new(phys_base: u64, phys_mask: u64) -> Self {
        Self { phys_base, phys_mask }
    }

    /// Returns `true` when the variable range valid bit (bit 11) is set.
    pub const fn is_valid(&self) -> bool {
        (self.phys_mask & MTRR_PHYSMASK_VALID) != 0
    }

    /// Memory type encoded in bits 7:0 of `PHYSBASEn`.
    pub const fn memory_type(&self) -> u8 {
        (self.phys_base & 0xFF) as u8
    }

    /// Physical address mask restricted to `max_phys_addr_bits` (aligned to 4 KiB).
    pub const fn addr_mask(&self, max_phys_addr_bits: u8) -> u64 {
        let top_mask = if max_phys_addr_bits >= 64 {
            u64::MAX
        } else {
            (1u64 << max_phys_addr_bits) - 1
        };
        self.phys_mask & top_mask & !0xFFF
    }

    /// Returns `true` if `phys_addr` falls within this valid variable MTRR range.
    pub const fn matches_addr(&self, phys_addr: u64, max_phys_addr_bits: u8) -> bool {
        if !self.is_valid() {
            return false;
        }
        let mask = self.addr_mask(max_phys_addr_bits);
        let base = self.phys_base & mask;
        (phys_addr & mask) == base
    }
}

/// Resolve the effective MTRR memory type for `phys_addr` following Intel SDM overlap rules:
/// - If MTRRs are globally disabled (`E == 0`), returns `MTRR_TYPE_UNCACHEABLE`.
/// - If no valid variable MTRR matches, returns the default type (`def_type_msr & 0xFF`).
/// - If any matching entry is `UC`, returns `UC`.
/// - If matching entries are exclusively `WT` and `WB`, returns `WT`.
/// - If all matching entries agree, returns that type; otherwise falls back to `UC`.
pub fn resolve_effective_mtrr_type(
    def_type_msr: u64,
    pairs: &[VariableMtrrPair],
    phys_addr: u64,
    max_phys_addr_bits: u8,
) -> u8 {
    if (def_type_msr & MTRR_DEF_TYPE_E) == 0 {
        return MTRR_TYPE_UNCACHEABLE;
    }
    let default_type = (def_type_msr & MTRR_DEF_TYPE_MASK) as u8;
    let mut matched_any = false;
    let mut saw_uc = false;
    let mut saw_wt = false;
    let mut saw_wb = false;
    let mut first_type = 0u8;
    let mut all_same = true;

    for pair in pairs {
        if !pair.matches_addr(phys_addr, max_phys_addr_bits) {
            continue;
        }
        let mtype = pair.memory_type();
        if !matched_any {
            matched_any = true;
            first_type = mtype;
        } else if mtype != first_type {
            all_same = false;
        }
        match mtype {
            MTRR_TYPE_UNCACHEABLE => saw_uc = true,
            MTRR_TYPE_WRITETHROUGH => saw_wt = true,
            MTRR_TYPE_WRITEBACK => saw_wb = true,
            _ => {}
        }
    }

    if !matched_any {
        return default_type;
    }
    if saw_uc {
        return MTRR_TYPE_UNCACHEABLE;
    }
    if all_same {
        return first_type;
    }
    if saw_wt && saw_wb {
        // Intel SDM: overlap of WT and WB resolves to WT if no other incompatible type exists.
        let mut only_wt_wb = true;
        for pair in pairs {
            if !pair.matches_addr(phys_addr, max_phys_addr_bits) {
                continue;
            }
            let mtype = pair.memory_type();
            if mtype != MTRR_TYPE_WRITETHROUGH && mtype != MTRR_TYPE_WRITEBACK {
                only_wt_wb = false;
                break;
            }
        }
        if only_wt_wb {
            return MTRR_TYPE_WRITETHROUGH;
        }
    }
    MTRR_TYPE_UNCACHEABLE
}

// 2. PCID / INVPCID (`osfmk/i386/pmap_pcid.h`)

pub const PCID_MAX: u16 = 4096;
pub const PMAP_PCID_MIN_PCID: u16 = 1;
pub const PMAP_PCID_INVALID_PCID: u16 = 0xDEAD;
pub const PMAP_PCID_MAX_REFCOUNT: u8 = 0xF0;
pub const CR3_PCID_MASK: u64 = 0xFFF;
pub const CR3_NOFLUSH_BIT: u64 = 1u64 << 63;

/// `INVPCID` invalidation type register values (`0..=3`).
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvpcidType {
    IndividualAddr = 0,
    SingleContext = 1,
    AllInclGlobal = 2,
    AllNonGlobal = 3,
}

impl InvpcidType {
    /// Decode a raw `INVPCID` type integer (`0..=3`).
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::IndividualAddr),
            1 => Some(Self::SingleContext),
            2 => Some(Self::AllInclGlobal),
            3 => Some(Self::AllNonGlobal),
            _ => None,
        }
    }
}

/// 16-byte `INVPCID` memory operand descriptor (PCID in bits 11:0, linear address in bytes 8..16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvpcidDescriptor {
    pub pcid: u16,
    pub linear_addr: u64,
}

impl InvpcidDescriptor {
    /// Construct a new descriptor, returning `None` if `pcid >= PCID_MAX`.
    pub const fn new(pcid: u16, linear_addr: u64) -> Option<Self> {
        if pcid >= PCID_MAX {
            return None;
        }
        Some(Self { pcid, linear_addr })
    }

    /// Encode to 16 little-endian bytes (`[u64; 2]` layout).
    pub fn to_le_bytes(&self) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&(self.pcid as u64 & CR3_PCID_MASK).to_le_bytes());
        buf[8..16].copy_from_slice(&self.linear_addr.to_le_bytes());
        buf
    }

    /// Decode from 16 little-endian bytes, verifying reserved bits 63:12 of qword 0 are zero.
    pub fn from_le_bytes(buf: [u8; 16]) -> Option<Self> {
        let q0 = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        if (q0 & !CR3_PCID_MASK) != 0 {
            return None;
        }
        let linear_addr = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        Some(Self {
            pcid: q0 as u16,
            linear_addr,
        })
    }
}

/// Assignment result from [`PcidAsidAllocator::allocate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcidAssignment {
    pub pcid: u16,
    pub generation: u64,
    pub rolled_over: bool,
}

/// Per-CPU PCID allocator assigning non-zero PCIDs `1..=4095` with generation rollover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcidAsidAllocator {
    next_pcid: u16,
    generation: u64,
}

impl Default for PcidAsidAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl PcidAsidAllocator {
    /// Create a fresh allocator starting at `PMAP_PCID_MIN_PCID` (1), generation 1.
    pub const fn new() -> Self {
        Self {
            next_pcid: PMAP_PCID_MIN_PCID,
            generation: 1,
        }
    }

    /// Current TLB generation counter.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Allocate the next non-zero PCID. Wraps to 1 and increments generation on exhaustion.
    pub fn allocate(&mut self) -> PcidAssignment {
        let mut rolled_over = false;
        if self.next_pcid >= PCID_MAX {
            self.next_pcid = PMAP_PCID_MIN_PCID;
            self.generation = self.generation.wrapping_add(1);
            rolled_over = true;
        }
        let pcid = self.next_pcid;
        self.next_pcid += 1;
        PcidAssignment {
            pcid,
            generation: self.generation,
            rolled_over,
        }
    }

    /// Returns `true` if a cached `(pcid, gen)` entry is still valid without flush.
    pub const fn is_valid(&self, assigned: PcidAssignment) -> bool {
        assigned.pcid >= PMAP_PCID_MIN_PCID
            && assigned.pcid < PCID_MAX
            && assigned.generation == self.generation
    }
}

// 3. Machine Check Architecture (`osfmk/i386/machine_check.h`)

pub const IA32_MCG_CAP: u32 = 0x179;
pub const IA32_MCG_STATUS: u32 = 0x17A;
pub const IA32_MCG_CTL: u32 = 0x17B;
pub const IA32_MCG_CTL_ENABLE: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const IA32_MCG_CTL_DISABLE: u64 = 0;

/// Bank control MSR (`IA32_MCi_CTL`).
pub const fn ia32_mc_ctl(bank: u32) -> u32 {
    0x400 + 4 * bank
}
/// Bank status MSR (`IA32_MCi_STATUS`).
pub const fn ia32_mc_status(bank: u32) -> u32 {
    0x401 + 4 * bank
}
/// Bank address MSR (`IA32_MCi_ADDR`).
pub const fn ia32_mc_addr(bank: u32) -> u32 {
    0x402 + 4 * bank
}
/// Bank misc MSR (`IA32_MCi_MISC`).
pub const fn ia32_mc_misc(bank: u32) -> u32 {
    0x403 + 4 * bank
}

/// Decoded `IA32_MCG_CAP` register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ia32McgCap {
    pub count: u8,
    pub mcg_ctl_p: bool,
    pub mcg_ext_p: bool,
    pub mcg_ext_corr_err_p: bool,
    pub mcg_tes_p: bool,
    pub mcg_ecms: bool,
    pub mcg_ext_cnt: u8,
    pub mcg_ser_p: bool,
}

impl Ia32McgCap {
    /// Decode raw `IA32_MCG_CAP` value.
    pub const fn from_u64(raw: u64) -> Self {
        Self {
            count: (raw & 0xFF) as u8,
            mcg_ctl_p: (raw & (1 << 8)) != 0,
            mcg_ext_p: (raw & (1 << 9)) != 0,
            mcg_ext_corr_err_p: (raw & (1 << 10)) != 0,
            mcg_tes_p: (raw & (1 << 11)) != 0,
            mcg_ecms: (raw & (1 << 12)) != 0,
            mcg_ext_cnt: ((raw >> 16) & 0xFF) as u8,
            mcg_ser_p: (raw & (1 << 24)) != 0,
        }
    }
}

/// Decoded `IA32_MCG_STATUS` register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ia32McgStatus {
    pub ripv: bool,
    pub eipv: bool,
    pub mcip: bool,
}

impl Ia32McgStatus {
    /// Decode raw `IA32_MCG_STATUS` value.
    pub const fn from_u64(raw: u64) -> Self {
        Self {
            ripv: (raw & (1 << 0)) != 0,
            eipv: (raw & (1 << 1)) != 0,
            mcip: (raw & (1 << 2)) != 0,
        }
    }
}

/// Threshold-based error status encoded in `IA32_MCi_STATUS[54:53]`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MciThresholdStatus {
    NoTracking = 0,
    Green = 1,
    Yellow = 2,
    Reserved = 3,
}

impl MciThresholdStatus {
    /// Decode 2-bit threshold field.
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x3 {
            0 => Self::NoTracking,
            1 => Self::Green,
            2 => Self::Yellow,
            _ => Self::Reserved,
        }
    }
}

/// Decoded `IA32_MCi_STATUS` register bitfields (`osfmk/i386/machine_check.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ia32MciStatus {
    pub mca_error_code: u16,
    pub model_specific_error_code: u16,
    pub threshold: MciThresholdStatus,
    pub ar: bool,
    pub s: bool,
    pub pcc: bool,
    pub addrv: bool,
    pub miscv: bool,
    pub en: bool,
    pub uc: bool,
    pub over: bool,
    pub val: bool,
}

impl Ia32MciStatus {
    /// Decode raw 64-bit `IA32_MCi_STATUS` register value.
    pub const fn from_u64(raw: u64) -> Self {
        Self {
            mca_error_code: (raw & 0xFFFF) as u16,
            model_specific_error_code: ((raw >> 16) & 0xFFFF) as u16,
            threshold: MciThresholdStatus::from_bits(((raw >> 53) & 0x3) as u8),
            ar: (raw & (1 << 55)) != 0,
            s: (raw & (1 << 56)) != 0,
            pcc: (raw & (1 << 57)) != 0,
            addrv: (raw & (1 << 58)) != 0,
            miscv: (raw & (1 << 59)) != 0,
            en: (raw & (1 << 60)) != 0,
            uc: (raw & (1 << 61)) != 0,
            over: (raw & (1 << 62)) != 0,
            val: (raw & (1 << 63)) != 0,
        }
    }

    /// Returns `true` for a valid, unrecovered/fatal machine check (`VAL && (UC || PCC)`).
    pub const fn is_fatal(&self) -> bool {
        self.val && (self.uc || self.pcc)
    }
}

// 4. VMX (`osfmk/i386/vmx.h`, `osfmk/i386/proc_reg.h`)

pub const VMX_OK: u32 = 0;
pub const VMX_UNSUPPORTED: u32 = 1;
pub const VMX_INUSE: u32 = 2;

pub const MSR_IA32_FEATURE_CONTROL: u32 = 0x3A;
pub const MSR_IA32_VMX_BASE: u32 = 0x480;
pub const MSR_IA32_VMX_BASIC: u32 = 0x480;
pub const MSR_IA32_VMX_PINBASED_CTLS: u32 = 0x481;
pub const MSR_IA32_VMX_PROCBASED_CTLS: u32 = 0x482;
pub const MSR_IA32_VMX_EXIT_CTLS: u32 = 0x483;
pub const MSR_IA32_VMX_ENTRY_CTLS: u32 = 0x484;
pub const MSR_IA32_VMX_MISC: u32 = 0x485;
pub const MSR_IA32_VMX_CR0_FIXED0: u32 = 0x486;
pub const MSR_IA32_VMX_CR0_FIXED1: u32 = 0x487;
pub const MSR_IA32_VMX_CR4_FIXED0: u32 = 0x488;
pub const MSR_IA32_VMX_CR4_FIXED1: u32 = 0x489;
pub const MSR_IA32_VMX_VMCS_ENUM: u32 = 0x48A;
pub const MSR_IA32_VMX_PROCBASED_CTLS2: u32 = 0x48B;
pub const MSR_IA32_VMX_EPT_VPID_CAP: u32 = 0x48C;
pub const MSR_IA32_VMX_TRUE_PINBASED_CTLS: u32 = 0x48D;
pub const MSR_IA32_VMX_TRUE_PROCBASED_CTLS: u32 = 0x48E;
pub const MSR_IA32_VMX_TRUE_VMEXIT_CTLS: u32 = 0x48F;
pub const MSR_IA32_VMX_TRUE_VMENTRY_CTLS: u32 = 0x490;
pub const MSR_IA32_VMX_VMFUNC: u32 = 0x491;

// 5. TSC Calibration (`osfmk/i386/tsc.h`)

pub const BASE_NHM_CLOCK_SOURCE: u64 = 133_333_333;
pub const BASE_ART_CLOCK_SOURCE: u64 = 24_000_000;
pub const BASE_ART_CLOCK_SOURCE_SP: u64 = 25_000_000;
pub const IA32_PERF_STS: u32 = 0x198;
pub const SLOW_TSC_THRESHOLD: u64 = 1_000_067_800;

/// Inputs from `CPUID.15H` (crystal clock ratio) and fallback `CPUID.16H` (base MHz).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TscCalibrationInfo {
    pub denom: u32,
    pub numer: u32,
    pub crystal_hz: u32,
    pub base_mhz: u32,
}

impl TscCalibrationInfo {
    /// Compute TSC frequency in Hz from `CPUID.15H` (`crystal_hz * numer / denom`),
    /// falling back to `CPUID.16H` (`base_mhz * 1_000_000`) when crystal data is absent.
    pub const fn tsc_hz(&self) -> Option<u64> {
        if self.denom != 0 && self.numer != 0 && self.crystal_hz != 0 {
            let num = (self.crystal_hz as u128) * (self.numer as u128);
            let hz = num / (self.denom as u128);
            if hz > 0 && hz <= u64::MAX as u128 {
                return Some(hz as u64);
            }
            return None;
        }
        if self.base_mhz != 0 {
            return Some((self.base_mhz as u64) * 1_000_000);
        }
        None
    }

    /// Returns `true` if the computed TSC frequency falls below `SLOW_TSC_THRESHOLD`.
    pub const fn is_slow_tsc(&self) -> Option<bool> {
        match self.tsc_hz() {
            Some(hz) => Some(hz < SLOW_TSC_THRESHOLD),
            None => None,
        }
    }
}

// 6. Hypercall Spec (`osfmk/i386/x86_hypercall.h`, `osfmk/kern/hvg_hypercall.h`)

/// Encode an Apple hypercall code (`('A' << 24) | (code & 0x00FF_FFFF)`).
pub const fn hvg_hcall_code(code: u32) -> u32 {
    ((b'A' as u32) << 24) | (code & 0x00FF_FFFF)
}

/// Hypercall output register frame (`hvg_hcall_output_regs_t`, 7 x `u64`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct HvgHcallOutputRegs {
    pub rax: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub r8: u64,
    pub r9: u64,
}

// Return codes (`hvg_hcall_return_t`).
pub const HVG_HCALL_SUCCESS: u32 = 0;
pub const HVG_HCALL_ACCESS_DENIED: u32 = 1;
pub const HVG_HCALL_INVALID_CODE: u32 = 2;
pub const HVG_HCALL_INVALID_PARAMETER: u32 = 3;
pub const HVG_HCALL_IO_FAILED: u32 = 4;
pub const HVG_HCALL_FEAT_DISABLED: u32 = 5;
pub const HVG_HCALL_UNSUPPORTED: u32 = 6;

// Call codes (`hvg_hcall_code_t`).
pub const HVG_HCALL_TRIGGER_DUMP: u32 = 1;
pub const HVG_HCALL_SET_COREDUMP_DATA: u32 = 2;
pub const HVG_HCALL_GET_MABS_OFFSET: u32 = 3;
pub const HVG_HCALL_GET_BOOTSESSIONUUID: u32 = 4;
pub const HVG_HCALL_VCPU_WFK: u32 = 5;
pub const HVG_HCALL_VCPU_KICK: u32 = 6;
pub const HVG_HCALL_COUNT: u32 = 7;

pub const HVG_HCALL_DUMP_OPTION_REGULAR: u32 = 1;
