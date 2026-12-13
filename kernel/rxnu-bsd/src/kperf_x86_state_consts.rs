#![forbid(unsafe_code)]

//! Stage M148 (`v28.3.0`) of Phase XXX — Darwin `kperf` / `kpc` (`/dev/kperf`) Hardware PMU
//! Counter Sampling, Mach `MIG 3603/3604` (`thread_get_state` / `thread_set_state`)
//! `x86_FLOAT_STATE64` / `x86_AVX_STATE64` / `x86_DEBUG_STATE64` Ring 3 Canonical Address
//! Sanitization, `TASK_POWER_INFO_V2` Accounting, and Fixed-Size Little-Endian `/dev/kperf`
//! `ioctl` Wire Codecs.

/// VFS character device path for Darwin `kperf` / `kpc` hardware PMU & x86 state control (`/dev/kperf`).
pub const DEV_KPERF_PATH: &str = "/dev/kperf";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.kperf_x86_state_summary` (`[1, 229]`).
pub const KERN_KPERF_X86_STATE_SUMMARY_OID: i32 = 229;

/// Alias for `KERN_KPERF_X86_STATE_SUMMARY_OID` (`229`).
pub const CTL_KERN_KPERF_X86_STATE_SUMMARY: i32 = KERN_KPERF_X86_STATE_SUMMARY_OID;

/// Darwin `kpc` fixed-function architectural PMU counter class bitmask (`IA32_FIXED_CTR0..2`).
pub const KPC_CLASS_FIXED_MASK: u32 = 1 << 0;

/// Darwin `kpc` configurable general-purpose PMU counter class bitmask (`IA32_PMC0..3`).
pub const KPC_CLASS_CONFIGURABLE_MASK: u32 = 1 << 1;

/// Union of valid `kpc` hardware PMU counter classes (`0x3`).
pub const KPC_CLASS_VALID_MASK: u32 = KPC_CLASS_FIXED_MASK | KPC_CLASS_CONFIGURABLE_MASK;

/// Minimum allowed non-zero `kperf` PMU timer/PMI sampling period in nanoseconds (`1_000` ns = `1` us).
pub const KPC_MIN_PERIOD_NS: u32 = 1_000;

/// Deterministic PMU cycle delta sampled on active `KPERF_IOC_CONFIG_PMU` activation (`250_000`).
pub const KPERF_DEFAULT_SAMPLE_CYCLES: u64 = 250_000;

/// Deterministic PMU instruction delta sampled on active `KPERF_IOC_CONFIG_PMU` activation (`180_000`).
pub const KPERF_DEFAULT_SAMPLE_INSTRS: u64 = 180_000;

/// Darwin `x86_FLOAT_STATE64` Mach thread state flavor (`5`).
pub const X86_FLOAT_STATE64_FLAVOR: u32 = 5;

/// Darwin `x86_DEBUG_STATE64` Mach thread state flavor (`11`).
pub const X86_DEBUG_STATE64_FLAVOR: u32 = 11;

/// Darwin `x86_AVX_STATE64` Mach thread state flavor (`17`).
pub const X86_AVX_STATE64_FLAVOR: u32 = 17;

/// Mach `thread_act` MIG routine ID for `thread_get_state` (`3603`).
pub const MIG_THREAD_GET_STATE: u32 = 3603;

/// Mach `thread_act` MIG routine ID for `thread_set_state` (`3604`).
pub const MIG_THREAD_SET_STATE: u32 = 3604;

/// Higher-half x86_64 kernel canonical virtual address floor (`0xFFFF_8000_0000_0000`).
/// Any user `DR0..DR3` watchpoint address at or above this floor is rejected with `EINVAL`.
pub const KERNEL_CANONICAL_ADDR_FLOOR: u64 = 0xFFFF_8000_0000_0000;

/// Intel `DR7` General Detect (`GD`) bit (`1 << 13`), forbidden to Ring 3 threads (`#DB` trap hazard).
pub const DR7_GD_BIT: u64 = 1 << 13;

/// Intel `DR7` global breakpoint enable bits `G0..G3` (`(1 << 1) | (1 << 3) | (1 << 5) | (1 << 7) = 0xAA`).
pub const DR7_GLOBAL_ENABLE_BITS: u64 = 0xAA;

/// Lower 32-bit architectural mask for `DR7` (`bits 32..63` must be zeroed on x86_64).
pub const DR7_LOWER32_MASK: u64 = 0x0000_0000_FFFF_FFFF;

/// Valid non-reserved architectural status bits in `DR6` (`B0..B3` in `0..=3` and `BD|BS|BT` in `13..=15`).
pub const DR6_VALID_STATUS_MASK: u64 = 0x0000_0000_0000_E00F;

/// Fixed byte length for `KperfPmuCfgWire` (`16` bytes).
pub const KPERF_PMU_CFG_WIRE_LEN: usize = 16;

/// Fixed byte length for `X86DebugState64Wire` (`48` bytes).
pub const X86_DEBUG_STATE64_WIRE_LEN: usize = 48;

/// Darwin `ioctl` `_IOWR('K', 1, KperfPmuCfgWire)` (`16` bytes): configures `kpc` PMU classes & period.
pub const KPERF_IOC_CONFIG_PMU: u64 = 0xC010_4B01;

/// Darwin `ioctl` `_IOWR('K', 2, X86DebugState64Wire)` (`48` bytes): validates & sanitizes `DR0..DR7`.
pub const KPERF_IOC_SANITIZE_DEBUG64: u64 = 0xC030_4B02;

/// 16-byte wire payload for `KPERF_IOC_CONFIG_PMU` (`0xC010_4B01`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KperfPmuCfgWire {
    pub class_mask: u32,
    pub period_ns: u32,
    pub out_fixed_cycles: u64,
}

impl KperfPmuCfgWire {
    pub const SIZE: usize = KPERF_PMU_CFG_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            class_mask: 0,
            period_ns: 0,
            out_fixed_cycles: 0,
        }
    }

    #[inline]
    pub const fn new(class_mask: u32, period_ns: u32) -> Self {
        Self {
            class_mask,
            period_ns,
            out_fixed_cycles: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; KPERF_PMU_CFG_WIRE_LEN] {
        let mut out = [0u8; KPERF_PMU_CFG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.class_mask.to_le_bytes());
        out[4..8].copy_from_slice(&self.period_ns.to_le_bytes());
        out[8..16].copy_from_slice(&self.out_fixed_cycles.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < KPERF_PMU_CFG_WIRE_LEN {
            return None;
        }
        Some(Self {
            class_mask: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            period_ns: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_fixed_cycles: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}

/// 48-byte wire payload for `KPERF_IOC_SANITIZE_DEBUG64` (`0xC030_4B02`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct X86DebugState64Wire {
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr6: u64,
    pub dr7: u64,
}

impl X86DebugState64Wire {
    pub const SIZE: usize = X86_DEBUG_STATE64_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            dr0: 0,
            dr1: 0,
            dr2: 0,
            dr3: 0,
            dr6: 0,
            dr7: 0,
        }
    }

    #[inline]
    pub const fn new(dr0: u64, dr1: u64, dr2: u64, dr3: u64, dr6: u64, dr7: u64) -> Self {
        Self {
            dr0,
            dr1,
            dr2,
            dr3,
            dr6,
            dr7,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; X86_DEBUG_STATE64_WIRE_LEN] {
        let mut out = [0u8; X86_DEBUG_STATE64_WIRE_LEN];
        out[0..8].copy_from_slice(&self.dr0.to_le_bytes());
        out[8..16].copy_from_slice(&self.dr1.to_le_bytes());
        out[16..24].copy_from_slice(&self.dr2.to_le_bytes());
        out[24..32].copy_from_slice(&self.dr3.to_le_bytes());
        out[32..40].copy_from_slice(&self.dr6.to_le_bytes());
        out[40..48].copy_from_slice(&self.dr7.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < X86_DEBUG_STATE64_WIRE_LEN {
            return None;
        }
        Some(Self {
            dr0: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            dr1: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            dr2: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            dr3: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            dr6: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            dr7: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}
