#![forbid(unsafe_code)]

//! Stage M111 (`v21.1.0`) — Darwin / XNU BSD `#122 settimeofday`, `#140 adjtime` Monotonic Clock
//! Slew Engine, `#111 sigsuspend` / `#410 sigsuspend_nocancel` Atomic Signal Mask Suspension, and
//! `sysctl kern.adjtime_sigsuspend_summary` (`[1, 192]`) ABI Constants & Wire Codecs.

/// Darwin BSD syscall `#111 sigsuspend(sigset_t mask)`.
pub const SYS_SIGSUSPEND: u32 = 111;

/// Darwin BSD syscall `#122 settimeofday(struct timeval *tp, struct timezone *tzp)`.
pub const SYS_SETTIMEOFDAY: u32 = 122;

/// Darwin BSD syscall `#140 adjtime(const struct timeval *delta, struct timeval *olddelta)`.
pub const SYS_ADJTIME: u32 = 140;

/// Darwin BSD syscall `#410 sigsuspend_nocancel(sigset_t mask)`.
pub const SYS_SIGSUSPEND_NOCANCEL: u32 = 410;

/// `CTL_KERN` (`1`) OID for `kern.adjtime_sigsuspend_summary` (`[1, 192]`).
pub const KERN_ADJTIME_SIGSUSPEND_SUMMARY_OID: i32 = 192;

/// 64-bit LP64 Darwin `struct user64_timeval` wire size in bytes (`tv_sec: i64`, `tv_usec: i64`).
pub const USER64_TIMEVAL_WIRE_LEN: usize = 16;

/// Darwin `struct timezone` wire size in bytes (`tz_minuteswest: i32`, `tz_dsttime: i32`).
pub const USER64_TIMEZONE_WIRE_LEN: usize = 8;

/// Microseconds per second (`1_000_000`).
pub const USEC_PER_SEC: i64 = 1_000_000;

/// Nanoseconds per microsecond (`1_000`).
pub const NSEC_PER_USEC: u64 = 1_000;

/// Classic BSD `tickadj` monotonic clock slew rate: `500` us per second (`500 ppm`).
pub const ADJTIME_SLEW_RATE_US_PER_SEC: i64 = 500;

/// Maximum magnitude of `#140 adjtime` delta (`+-24 hours` in microseconds).
pub const MAX_ADJTIME_DELTA_US: i64 = 86_400_000_000;

/// Effective UID required for privileged `#122 settimeofday` and `#140 adjtime` modifications.
pub const SUPERUSER_EUID: u32 = 0;

/// Minimum allowed `tz_minuteswest` (`-24 hours = -1440 minutes`).
pub const MIN_TZ_MINUTESWEST: i32 = -1440;

/// Maximum allowed `tz_minuteswest` (`+24 hours = +1440 minutes`).
pub const MAX_TZ_MINUTESWEST: i32 = 1440;

/// Unmaskable POSIX / Darwin signal bits (`SIGKILL = 9`, `SIGSTOP = 17`) stripped by `sigsuspend`.
pub const UNMASKABLE_SIG_BITS: u32 = (1u32 << (9 - 1)) | (1u32 << (17 - 1));

/// 16-byte LP64 Darwin `struct timeval` wire representation (`tv_sec: i64 LE`, `tv_usec: i64 LE`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct User64TimevalWire {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

impl User64TimevalWire {
    /// Constructs a `User64TimevalWire` from `(tv_sec, tv_usec)`.
    #[inline]
    pub const fn new(tv_sec: i64, tv_usec: i64) -> Self {
        Self { tv_sec, tv_usec }
    }

    /// Encodes this `timeval` into a 16-byte little-endian buffer.
    #[inline]
    pub fn encode(&self) -> [u8; USER64_TIMEVAL_WIRE_LEN] {
        let mut out = [0u8; USER64_TIMEVAL_WIRE_LEN];
        out[0..8].copy_from_slice(&self.tv_sec.to_le_bytes());
        out[8..16].copy_from_slice(&self.tv_usec.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `struct timeval` buffer.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < USER64_TIMEVAL_WIRE_LEN {
            return None;
        }
        let tv_sec = i64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let tv_usec = i64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Some(Self { tv_sec, tv_usec })
    }

    /// Converts an absolute wall-clock `timeval` for `#122 settimeofday` into Unix epoch
    /// microseconds, requiring `tv_sec >= 0` and `0 <= tv_usec < 1_000_000`.
    #[inline]
    pub fn to_epoch_usec(&self) -> Option<i64> {
        if self.tv_sec < 0 || !(0..USEC_PER_SEC).contains(&self.tv_usec) {
            return None;
        }
        self.tv_sec
            .checked_mul(USEC_PER_SEC)?
            .checked_add(self.tv_usec)
    }

    /// Converts a signed `timeval` delta for `#140 adjtime` into signed microseconds,
    /// requiring `-999_999 <= tv_usec <= 999_999`.
    #[inline]
    pub fn to_signed_delta_usec(&self) -> Option<i64> {
        let bound = USEC_PER_SEC - 1;
        if !(-bound..=bound).contains(&self.tv_usec) {
            return None;
        }
        self.tv_sec
            .checked_mul(USEC_PER_SEC)?
            .checked_add(self.tv_usec)
    }

    /// Converts a canonical `timeval` (`-1_000_000 < tv_usec < 1_000_000`) into total microseconds.
    #[inline]
    pub fn to_total_usec(&self) -> Option<i64> {
        self.to_signed_delta_usec()
    }

    /// Constructs a canonical signed `timeval` delta from signed microseconds (`delta_us`).
    #[inline]
    pub const fn from_signed_delta_usec(delta_us: i64) -> Self {
        Self {
            tv_sec: delta_us / USEC_PER_SEC,
            tv_usec: delta_us % USEC_PER_SEC,
        }
    }

    /// Constructs an absolute Unix epoch `timeval` from non-negative epoch microseconds.
    #[inline]
    pub const fn from_epoch_usec(epoch_us: i64) -> Option<Self> {
        if epoch_us < 0 {
            None
        } else {
            Some(Self {
                tv_sec: epoch_us / USEC_PER_SEC,
                tv_usec: epoch_us % USEC_PER_SEC,
            })
        }
    }
}

/// 8-byte Darwin `struct timezone` wire representation (`tz_minuteswest: i32 LE`, `tz_dsttime: i32 LE`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct User64TimezoneWire {
    pub tz_minuteswest: i32,
    pub tz_dsttime: i32,
}

impl User64TimezoneWire {
    /// Constructs a `User64TimezoneWire` from `(tz_minuteswest, tz_dsttime)`.
    #[inline]
    pub const fn new(tz_minuteswest: i32, tz_dsttime: i32) -> Self {
        Self {
            tz_minuteswest,
            tz_dsttime,
        }
    }

    /// Encodes this `timezone` into an 8-byte little-endian buffer.
    #[inline]
    pub fn encode(&self) -> [u8; USER64_TIMEZONE_WIRE_LEN] {
        let mut out = [0u8; USER64_TIMEZONE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.tz_minuteswest.to_le_bytes());
        out[4..8].copy_from_slice(&self.tz_dsttime.to_le_bytes());
        out
    }

    /// Decodes an 8-byte little-endian `struct timezone` buffer.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < USER64_TIMEZONE_WIRE_LEN {
            return None;
        }
        let tz_minuteswest = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let tz_dsttime = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Some(Self {
            tz_minuteswest,
            tz_dsttime,
        })
    }

    /// Returns `true` if `tz_minuteswest` lies within `[-1440, 1440]`.
    #[inline]
    pub const fn is_valid_minuteswest(&self) -> bool {
        self.tz_minuteswest >= MIN_TZ_MINUTESWEST && self.tz_minuteswest <= MAX_TZ_MINUTESWEST
    }
}

/// Per-PID snapshot of the most recent `#111 sigsuspend` / `#410 sigsuspend_nocancel` mask swap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigsuspendInspectionRecord {
    pub pid: u32,
    pub saved_mask: u32,
    pub effective_temp_mask: u32,
}
