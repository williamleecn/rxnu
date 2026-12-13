#![forbid(unsafe_code)]

//! Stage M91 (`v17.1.0`) — Darwin `#531 __mach_bridge_remote_time` (`xnu/osfmk/kern/remote_time.c`
//! T2/Bridge Precision Clock Translation), `#527 ntp_adjtime` (`xnu/bsd/sys/timex.h` RFC 5905
//! Kernel Clock Discipline & Frequency Slew), `#482 thread_selfusage` (Monotonic Thread CPU
//! Accounting), & `sysctl kern.mach_bridge_time_summary` (`[1, 172]`) Protocol/ABI Constants
//! & Wire Codecs.

/// Darwin BSD syscall `#482 thread_selfusage(void)`.
pub const SYS_THREAD_SELFUSAGE_NUM: u32 = 482;

/// Darwin BSD syscall `#527 ntp_adjtime(struct timex *tp)`.
pub const SYS_NTP_ADJTIME_NUM: u32 = 527;

/// Darwin BSD syscall `#531 __mach_bridge_remote_time(uint64_t local_timestamp)`.
pub const SYS_MACH_BRIDGE_REMOTE_TIME_NUM: u32 = 531;

/// `CTL_KERN` leaf OID for `sysctl kern.mach_bridge_time_summary` (`[1, 172]`).
pub const KERN_MACH_BRIDGE_TIME_SUMMARY_OID: i32 = 172;
pub const CTL_KERN_MACH_BRIDGE_TIME_SUMMARY: i32 = KERN_MACH_BRIDGE_TIME_SUMMARY_OID;

/// Nominal 1.000000x bridge clock translation rate in parts-per-million (`1_000_000` ppm).
pub const BRIDGE_DEFAULT_RATE_PPM: u64 = 1_000_000;

/// Default `+500 ms` (`500_000_000` ns) T2/Bridge remote epoch offset (`remote_time != local_time`).
pub const BRIDGE_DEFAULT_REMOTE_BASE_NS: u64 = 500_000_000;

/// Maximum permitted NTP frequency slew bound in parts-per-million (`+/- 500` ppm).
pub const BRIDGE_MAX_FREQ_ADJ_PPM: i64 = 500;

/// RFC 5905 fixed-point frequency scale (`1 << 16 = 65536` scaled units per `1` ppm).
pub const NTP_FREQ_SCALE: i64 = 1 << 16;

/// Clamped scaled-PPM bound (`+/- 500 * 65536 = +/- 32_768_000`).
pub const BRIDGE_MAX_FREQ_SCALED_PPM: i64 = BRIDGE_MAX_FREQ_ADJ_PPM * NTP_FREQ_SCALE;

/// Floor applied when sampling live `monotonic_ns()` for `local_ts == 0` (`1_000_000` ns).
pub const BRIDGE_MIN_SAMPLED_LOCAL_NS: u64 = 1_000_000;

/// Default initial `timex.maxerror` in microseconds (`16_000` us).
pub const NTP_DEFAULT_MAXERROR_US: i64 = 16_000;

/// Default initial `timex.esterror` in microseconds (`500` us).
pub const NTP_DEFAULT_ESTERROR_US: i64 = 500;

/// Default initial PLL time constant (`4`).
pub const NTP_DEFAULT_CONSTANT: i64 = 4;

/// Reported clock precision (`1` ns when `STA_NANO` is active).
pub const NTP_DEFAULT_PRECISION: i64 = 1;

/// Microseconds-to-nanoseconds conversion factor (`1_000`) when neither `MOD_NANO` nor `STA_NANO` is set.
pub const NTP_US_TO_NS: i64 = 1_000;

/// Minimum base nanosecond floor for `#482 thread_selfusage` (`1_000` ns).
pub const SELFUSAGE_MIN_BASE_NS: u64 = 1_000;

/// Deterministic per-call monotonic quantum (`250` ns) guaranteeing `u2 > u1 > 0`.
pub const SELFUSAGE_STEP_NS: u64 = 250;

/// Darwin `ntp_adjtime` mode flags (`xnu/bsd/sys/timex.h`).
pub const MOD_OFFSET: u32 = 0x0001;
pub const MOD_FREQUENCY: u32 = 0x0002;
pub const MOD_MAXERROR: u32 = 0x0004;
pub const MOD_ESTERROR: u32 = 0x0008;
pub const MOD_STATUS: u32 = 0x0010;
pub const MOD_TIMECONST: u32 = 0x0020;
pub const MOD_NANO: u32 = 0x2000;

/// Bitmask of all supported `ntp_adjtime` `modes` bits (`0x203F`).
pub const NTP_VALID_MODES_MASK: u32 = 0x203F;

/// Darwin `ntp_adjtime` status flags (`xnu/bsd/sys/timex.h`).
pub const STA_PLL: i32 = 0x0001;
pub const STA_UNSYNC: i32 = 0x0040;
pub const STA_NANO: i32 = 0x2000;

/// Darwin `ntp_adjtime` clock state return codes.
pub const TIME_OK: i32 = 0;
pub const TIME_ERROR: i32 = 5;

/// Canonical LP64 wire size in bytes of `NtpTimexWire` (`64` bytes).
pub const NTP_TIMEX_WIRE_LEN: usize = 64;

/// Lock-free `SeqLock`-protected kernel bridge & NTP clock discipline snapshot.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeClockDiscipline {
    pub offset_ns: i64,
    pub freq_scaled_ppm: i64,
    pub maxerror_us: i64,
    pub esterror_us: i64,
    pub status: i32,
    pub constant: i64,
}

impl Default for BridgeClockDiscipline {
    fn default() -> Self {
        Self::new_default()
    }
}

impl BridgeClockDiscipline {
    /// Default synchronized PLL + nanosecond discipline state.
    #[inline]
    pub const fn new_default() -> Self {
        Self {
            offset_ns: 0,
            freq_scaled_ppm: 0,
            maxerror_us: NTP_DEFAULT_MAXERROR_US,
            esterror_us: NTP_DEFAULT_ESTERROR_US,
            status: STA_PLL | STA_NANO,
            constant: NTP_DEFAULT_CONSTANT,
        }
    }
}

/// 64-byte LP64 `struct timex` wire layout passed to `#527 ntp_adjtime`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NtpTimexWire {
    pub modes: u32,
    pub pad0: u32,
    pub offset: i64,
    pub freq: i64,
    pub maxerror: i64,
    pub esterror: i64,
    pub status: i32,
    pub pad1: i32,
    pub constant: i64,
    pub precision: i64,
}

const _: () = assert!(core::mem::size_of::<NtpTimexWire>() == NTP_TIMEX_WIRE_LEN);

impl NtpTimexWire {
    pub const SIZE: usize = NTP_TIMEX_WIRE_LEN;

    /// Encodes `self` into a 64-byte little-endian LP64 `timex` buffer.
    #[inline]
    pub fn encode(&self) -> [u8; 64] {
        let mut out = [0u8; NTP_TIMEX_WIRE_LEN];
        out[0..4].copy_from_slice(&self.modes.to_le_bytes());
        out[4..8].copy_from_slice(&self.pad0.to_le_bytes());
        out[8..16].copy_from_slice(&self.offset.to_le_bytes());
        out[16..24].copy_from_slice(&self.freq.to_le_bytes());
        out[24..32].copy_from_slice(&self.maxerror.to_le_bytes());
        out[32..40].copy_from_slice(&self.esterror.to_le_bytes());
        out[40..44].copy_from_slice(&self.status.to_le_bytes());
        out[44..48].copy_from_slice(&self.pad1.to_le_bytes());
        out[48..56].copy_from_slice(&self.constant.to_le_bytes());
        out[56..64].copy_from_slice(&self.precision.to_le_bytes());
        out
    }

    /// Decodes a 64-byte little-endian LP64 `NtpTimexWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < NTP_TIMEX_WIRE_LEN {
            return None;
        }
        Some(Self {
            modes: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            pad0: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            offset: i64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            freq: i64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            maxerror: i64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            esterror: i64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            status: i32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            pad1: i32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
            constant: i64::from_le_bytes([
                raw[48], raw[49], raw[50], raw[51], raw[52], raw[53], raw[54], raw[55],
            ]),
            precision: i64::from_le_bytes([
                raw[56], raw[57], raw[58], raw[59], raw[60], raw[61], raw[62], raw[63],
            ]),
        })
    }
}
