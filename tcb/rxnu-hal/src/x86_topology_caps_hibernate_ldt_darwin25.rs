#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity in `rxnu-hal`:
//! - `osfmk/i386/cpu_topology.h` & `cpu_threads.h` — x2APIC pkg/die/core/SMT decomposition
//! - `osfmk/i386/cpu_capabilities.h` — `_cpu_capabilities` 64-bit mask & `_COMM_PAGE_*` offsets
//! - `osfmk/i386/pal_hibernate.h` — x86_64 hibernate map layout & page-range checksum
//! - `osfmk/i386/user_ldt.h` — 8-byte user LDT descriptor validator
//! - `osfmk/i386/mp_desc.h` — per-CPU fault/IST stack layout alignment & non-overlap audit

extern crate alloc;
use alloc::vec::Vec;

// 1. osfmk/i386/cpu_topology.h & cpu_threads.h
pub const CPU_CACHE_TYPE_DATA: u8 = 1;
pub const CPU_CACHE_TYPE_INST: u8 = 2;
pub const CPU_CACHE_TYPE_UNIF: u8 = 3;
pub const CPU_CACHE_DEPTH_L1: u8 = 0;
pub const CPU_CACHE_DEPTH_L2: u8 = 1;
pub const CPU_CACHE_DEPTH_L3: u8 = 2;
pub const MAX_CACHE_DEPTH: usize = 3;

pub const X86CORE_FL_PRESENT: u32 = 0x8000_0000;
pub const X86CORE_FL_READY: u32 = 0x4000_0000;
pub const X86CORE_FL_HAS_HPET: u32 = 0x1000_0000;
pub const X86CORE_FL_HALTED: u32 = 0x0000_8000;
pub const X86CORE_FL_IDLE: u32 = 0x0000_4000;
pub const X86DIE_FL_PRESENT: u32 = 0x8000_0000;
pub const X86DIE_FL_READY: u32 = 0x4000_0000;
pub const X86PKG_FL_PRESENT: u32 = 0x8000_0000;
pub const X86PKG_FL_READY: u32 = 0x4000_0000;
pub const X86PKG_FL_HAS_HPET: u32 = 0x1000_0000;
pub const X86PKG_FL_HALTED: u32 = 0x0000_8000;
pub const X86PKG_FL_IDLE: u32 = 0x0000_4000;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LcpuState {
    Off = 0,
    Halt = 1,
    NonSched = 2,
    Pause = 3,
    Idle = 4,
    Run = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApicTopologyShifts {
    pub smt_bits: u32,
    pub core_bits: u32,
    pub die_bits: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApicTopologyIds {
    pub apic_id: u32,
    pub pkg_id: u32,
    pub die_id: u32,
    pub core_id: u32,
    pub smt_id: u32,
}

#[inline]
const fn low_mask(bits: u32) -> u32 {
    if bits >= 32 { u32::MAX } else { (1u32 << bits) - 1 }
}

pub const fn decompose_x2apic_id(apic_id: u32, s: ApicTopologyShifts) -> ApicTopologyIds {
    let smt_id = apic_id & low_mask(s.smt_bits);
    let after_smt = if s.smt_bits >= 32 { 0 } else { apic_id >> s.smt_bits };
    let core_id = after_smt & low_mask(s.core_bits);
    let after_core = if s.core_bits >= 32 { 0 } else { after_smt >> s.core_bits };
    let die_id = after_core & low_mask(s.die_bits);
    let pkg_id = if s.die_bits >= 32 { 0 } else { after_core >> s.die_bits };
    ApicTopologyIds { apic_id, pkg_id, die_id, core_id, smt_id }
}

/// Returns bitmask of logical CPU indices sharing the same package & die (LLC domain).
pub fn llc_sharing_mask(cpus: &[ApicTopologyIds], target_idx: usize) -> u64 {
    let Some(t) = cpus.get(target_idx) else { return 0; };
    let mut mask = 0u64;
    for (i, c) in cpus.iter().enumerate() {
        if i < 64 && c.pkg_id == t.pkg_id && c.die_id == t.die_id {
            mask |= 1u64 << i;
        }
    }
    mask
}

// 2. osfmk/i386/cpu_capabilities.h
pub const K_HAS_MMX: u64 = 0x0000_0001;
pub const K_HAS_SSE: u64 = 0x0000_0002;
pub const K_HAS_SSE2: u64 = 0x0000_0004;
pub const K_HAS_SSE3: u64 = 0x0000_0008;
pub const K_CACHE32: u64 = 0x0000_0010;
pub const K_CACHE64: u64 = 0x0000_0020;
pub const K_CACHE128: u64 = 0x0000_0040;
pub const K_FAST_TLS: u64 = 0x0000_0080;
pub const K_HAS_SSSE3: u64 = 0x0000_0100;
pub const K_64BIT: u64 = 0x0000_0200;
pub const K_HAS_SSE4_1: u64 = 0x0000_0400;
pub const K_HAS_SSE4_2: u64 = 0x0000_0800;
pub const K_HAS_AES: u64 = 0x0000_1000;
pub const K_UP: u64 = 0x0000_8000;
pub const K_NUM_CPUS_MASK: u64 = 0x00FF_0000;
pub const K_NUM_CPUS_SHIFT: u32 = 16;
pub const K_HAS_AVX1_0: u64 = 0x0100_0000;
pub const K_HAS_RDRAND: u64 = 0x0200_0000;
pub const K_HAS_F16C: u64 = 0x0400_0000;
pub const K_HAS_FMA: u64 = 0x1000_0000;
pub const K_HAS_AVX2_0: u64 = 0x2000_0000;
pub const K_HAS_BMI1: u64 = 0x4000_0000;
pub const K_HAS_BMI2: u64 = 0x8000_0000;
pub const K_HAS_RTM: u64 = 0x0000_0001_0000_0000;
pub const K_HAS_HLE: u64 = 0x0000_0002_0000_0000;
pub const K_HAS_ADX: u64 = 0x0000_0004_0000_0000;
pub const K_HAS_RDSEED: u64 = 0x0000_0008_0000_0000;
pub const K_HAS_AVX512F: u64 = 0x0000_0040_0000_0000;
pub const K_HAS_AVX512CD: u64 = 0x0000_0080_0000_0000;
pub const K_HAS_AVX512DQ: u64 = 0x0000_0100_0000_0000;
pub const K_HAS_AVX512BW: u64 = 0x0000_0200_0000_0000;
pub const K_HAS_AVX512VL: u64 = 0x0000_1000_0000_0000;
pub const K_HAS_VAES: u64 = 0x0000_2000_0000_0000;
pub const K_HAS_VPCLMULQDQ: u64 = 0x0000_4000_0000_0000;
pub const K_HAS_AVX512VNNI: u64 = 0x0000_8000_0000_0000;
pub const K_IS_TRANSLATED: u64 = 0x4000_0000_0000_0000;

pub const COMM_PAGE64_BASE_ADDRESS: u64 = 0x0000_7FFF_FFE0_0000;
pub const COMM_PAGE_THIS_VERSION: u16 = 14;
pub const COMM_PAGE_OFF_CPU_CAPABILITIES64: usize = 0x010;
pub const COMM_PAGE_OFF_VERSION: usize = 0x01E;
pub const COMM_PAGE_OFF_CPU_CAPABILITIES: usize = 0x020;
pub const COMM_PAGE_OFF_NCPUS: usize = 0x022;
pub const COMM_PAGE_OFF_CACHE_LINESIZE: usize = 0x026;
pub const COMM_PAGE_OFF_MEMORY_SIZE: usize = 0x038;
pub const COMM_PAGE_OFF_TIME_DATA_START: usize = 0x050;
pub const COMM_PAGE_OFF_APPROX_TIME: usize = 0x080;
pub const COMM_PAGE_OFF_CONT_TIMEBASE: usize = 0x0C0;
pub const COMM_PAGE_OFF_DYLD_FLAGS: usize = 0x100;

#[derive(Clone, Copy, Debug, Default)]
pub struct CpuFeatureInput {
    pub num_cpus: u8,
    pub cache_line_bytes: u16,
    pub is_64bit: bool,
    pub sse42: bool,
    pub aes: bool,
    pub avx2: bool,
    pub fma: bool,
    pub avx512f: bool,
    pub avx512bw: bool,
    pub avx512vl: bool,
    pub vaes: bool,
    pub vpclmulqdq: bool,
    pub avx512vnni: bool,
}

pub fn synthesize_cpu_capabilities64(f: CpuFeatureInput) -> u64 {
    let mut caps = ((f.num_cpus as u64) << K_NUM_CPUS_SHIFT) & K_NUM_CPUS_MASK;
    if f.num_cpus == 1 { caps |= K_UP; }
    match f.cache_line_bytes {
        32 => caps |= K_CACHE32,
        64 => caps |= K_CACHE64,
        128 => caps |= K_CACHE128,
        _ => {}
    }
    if f.is_64bit { caps |= K_64BIT | K_HAS_MMX | K_HAS_SSE | K_HAS_SSE2 | K_HAS_SSE3; }
    if f.sse42 { caps |= K_HAS_SSSE3 | K_HAS_SSE4_1 | K_HAS_SSE4_2; }
    if f.aes { caps |= K_HAS_AES; }
    if f.fma { caps |= K_HAS_FMA; }
    if f.avx2 { caps |= K_HAS_AVX1_0 | K_HAS_AVX2_0; }
    if f.avx512f { caps |= K_HAS_AVX512F; }
    if f.avx512bw { caps |= K_HAS_AVX512BW; }
    if f.avx512vl { caps |= K_HAS_AVX512VL; }
    if f.vaes { caps |= K_HAS_VAES; }
    if f.vpclmulqdq { caps |= K_HAS_VPCLMULQDQ; }
    if f.avx512vnni { caps |= K_HAS_AVX512VNNI; }
    caps
}

// 3. osfmk/i386/pal_hibernate.h
pub const HIB_LARGE_PAGE_BYTES: u64 = 2 * 1024 * 1024;
pub const HIB_MAP_SIZE: u64 = 2 * HIB_LARGE_PAGE_BYTES;
pub const HIB_4GB: u64 = 4 * 1024 * 1024 * 1024;
pub const DEST_COPY_AREA: u64 = HIB_4GB - HIB_MAP_SIZE;
pub const SRC_COPY_AREA: u64 = DEST_COPY_AREA - HIB_MAP_SIZE;
pub const COPY_PAGE_AREA: u64 = SRC_COPY_AREA - HIB_MAP_SIZE;
pub const BITMAP_AREA: u64 = COPY_PAGE_AREA - HIB_MAP_SIZE;
pub const IMAGE_AREA: u64 = BITMAP_AREA - HIB_MAP_SIZE;
pub const IMAGE2_AREA: u64 = IMAGE_AREA - HIB_MAP_SIZE;
pub const SCRATCH_AREA: u64 = IMAGE2_AREA - HIB_MAP_SIZE;
pub const WKDM_AREA: u64 = SCRATCH_AREA - HIB_MAP_SIZE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HibPageRange {
    pub first_pfn: u64,
    pub page_count: u64,
    pub encrypted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HibernateHeader {
    pub wake_stack_pa: u64,
    pub wake_cr3_pa: u64,
    pub ranges: Vec<HibPageRange>,
    pub checksum: u64,
}

pub fn hib_compute_checksum(ranges: &[HibPageRange]) -> u64 {
    let mut hash: u64 = 0xCBF2_9CE4_8422_2325;
    for r in ranges {
        for b in r.first_pfn.to_le_bytes() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0100_0000_01B3);
        }
        for b in r.page_count.to_le_bytes() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0100_0000_01B3);
        }
        hash ^= r.encrypted as u64;
        hash = hash.wrapping_mul(0x0100_0000_01B3);
    }
    hash
}

impl HibernateHeader {
    pub fn new(wake_stack_pa: u64, wake_cr3_pa: u64, ranges: Vec<HibPageRange>) -> Self {
        let checksum = hib_compute_checksum(&ranges);
        Self { wake_stack_pa, wake_cr3_pa, ranges, checksum }
    }

    pub fn validate(&self) -> bool {
        self.wake_stack_pa != 0
            && (self.wake_stack_pa & 0xF) == 0
            && self.wake_cr3_pa != 0
            && (self.wake_cr3_pa & 0xFFF) == 0
            && hib_compute_checksum(&self.ranges) == self.checksum
    }
}

// 4. osfmk/i386/user_ldt.h — 8-byte x86 segment descriptor validator
pub const LDT_AUTO_ALLOC: u32 = 0xFFFF_FFFF;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LdtValidationError {
    NotPresent,
    SystemOrGateDescriptor,
    PrivilegeEscalation,
    LongModeCodeEscape,
}

/// Validates an 8-byte x86 user LDT segment descriptor.
/// Rejects system/gate (`S == 0`), `DPL < 3`, non-present, and `L == 1` code escape when
/// `reject_long_mode_code` is true.
pub const fn validate_user_ldt_descriptor(
    desc: u64,
    reject_long_mode_code: bool,
) -> Result<(), LdtValidationError> {
    let type_nibble = ((desc >> 40) & 0xF) as u8;
    let s_bit = ((desc >> 44) & 1) != 0;
    let dpl = ((desc >> 45) & 0x3) as u8;
    let present = ((desc >> 47) & 1) != 0;
    let l_bit = ((desc >> 53) & 1) != 0;

    if !s_bit {
        return Err(LdtValidationError::SystemOrGateDescriptor);
    }
    if dpl < 3 {
        return Err(LdtValidationError::PrivilegeEscalation);
    }
    if !present {
        return Err(LdtValidationError::NotPresent);
    }
    let is_code = (type_nibble & 0x8) != 0;
    if reject_long_mode_code && is_code && l_bit {
        return Err(LdtValidationError::LongModeCodeEscape);
    }
    Ok(())
}

// 5. osfmk/i386/mp_desc.h — per-CPU fault/IST stack layout audit
pub const FSTK_SZ: usize = 4096 / 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackRegion {
    pub base: u64,
    pub size: u64,
}

impl StackRegion {
    #[inline]
    pub const fn end(self) -> Option<u64> {
        self.base.checked_add(self.size)
    }
    #[inline]
    pub const fn overlaps(self, other: StackRegion) -> bool {
        let (Some(a_end), Some(b_end)) = (self.end(), other.end()) else { return true; };
        self.base < b_end && other.base < a_end
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MpDescStackLayout {
    pub irq_stack: StackRegion,
    pub ist1_double_fault: StackRegion,
    pub ist2_mce: StackRegion,
    pub ist3_nmi: StackRegion,
}

impl MpDescStackLayout {
    /// Audits 16-byte alignment, non-zero sizes, overflow-free bounds, and pairwise non-overlap.
    pub fn audit(&self) -> bool {
        let regions = [
            self.irq_stack,
            self.ist1_double_fault,
            self.ist2_mce,
            self.ist3_nmi,
        ];
        for r in &regions {
            if r.size == 0 || (r.base & 0xF) != 0 || (r.size & 0xF) != 0 || r.end().is_none() {
                return false;
            }
        }
        for i in 0..regions.len() {
            for j in (i + 1)..regions.len() {
                if regions[i].overlaps(regions[j]) {
                    return false;
                }
            }
        }
        true
    }
}
