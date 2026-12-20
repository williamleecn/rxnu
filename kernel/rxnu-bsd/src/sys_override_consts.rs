#![forbid(unsafe_code)]

//! Stage M93 (`v17.3.0`) — Darwin `#454 system_override` (`xnu/bsd/sys/system_override.h`),
//! `#455 vfs_purge`, `#446 proc_rlimit_control` (`xnu/bsd/sys/resource.h`),
//! `#450 socket_delegate` Resource Throttling & Delegated Socket Attribution Engine,
//! & `sysctl kern.sys_override_summary` (`[1, 174]`) Protocol/ABI Constants & Wire Codecs.

/// Darwin BSD syscall `#446 proc_rlimit_control(pid_t pid, int flavor, void *arg)`.
pub const SYS_PROC_RLIMIT_CONTROL_NUM: u32 = 446;

/// Darwin BSD syscall `#450 socket_delegate(int domain, int type, int protocol, pid_t epid)`.
pub const SYS_SOCKET_DELEGATE_NUM: u32 = 450;

/// Darwin BSD syscall `#454 system_override(uint64_t timeout, uint64_t flags)`.
pub const SYS_SYSTEM_OVERRIDE_NUM: u32 = 454;

/// Darwin BSD syscall `#455 vfs_purge(void)`.
pub const SYS_VFS_PURGE_NUM: u32 = 455;

/// `CTL_KERN` leaf OID for `sysctl kern.sys_override_summary` (`[1, 174]`).
pub const KERN_SYS_OVERRIDE_SUMMARY_OID: i32 = 174;
pub const CTL_KERN_SYS_OVERRIDE_SUMMARY: i32 = KERN_SYS_OVERRIDE_SUMMARY_OID;

/// `system_override` flags (`xnu/bsd/sys/system_override.h`).
pub const SYS_OVERRIDE_DISABLE: u64 = 0x8000_0000_0000_0000;
pub const SYS_OVERRIDE_IO_THROTTLE: u64 = 0x1;
pub const SYS_OVERRIDE_CPU_THROTTLE: u64 = 0x2;
pub const SYS_OVERRIDE_FAST_JETSAM: u64 = 0x4;
pub const SYS_OVERRIDE_VALID_MASK: u64 = SYS_OVERRIDE_DISABLE | 0x7;

/// Maximum `timeout` cap accepted by `#454 system_override` (`60s` in nanoseconds per XNU).
pub const SYS_OVERRIDE_MAX_TIMEOUT_NS: u64 = 60_000_000_000;

/// `#446 proc_rlimit_control` flavors (`xnu/bsd/sys/resource.h`).
pub const RLIMIT_WAKEUPS_MONITOR: i32 = 0x1;
pub const RLIMIT_CPU_USAGE_MONITOR: i32 = 0x2;
pub const RLIMIT_THREAD_CPULIMITS: i32 = 0x3;
pub const RLIMIT_FOOTPRINT_INTERVAL: i32 = 0x4;

/// Wakeups & CPU usage monitor control flags (`xnu/bsd/sys/resource.h`).
pub const WAKEMON_ENABLE: u32 = 0x01;
pub const WAKEMON_DISABLE: u32 = 0x02;
pub const WAKEMON_GET_PARAMS: u32 = 0x04;
pub const WAKEMON_SET_DEFAULTS: u32 = 0x08;
pub const WAKEMON_MAKE_FATAL: u32 = 0x10;
pub const CPUMON_MAKE_FATAL: u32 = 0x1000;

/// Wire byte length of `struct proc_rlimit_control_wakeupmon` (`24` bytes).
pub const WAKEUPS_MONITOR_WIRE_LEN: usize = 24;

/// Wire byte length of `[percentage: u32, interval_sec: u32]` / packed monitor config (`8` bytes).
pub const CPU_USAGE_MONITOR_WIRE_LEN: usize = 8;
pub const RLIMIT_CONTROL_PACKED_LEN: usize = 8;

/// Returns `true` when `flavor` is a valid Darwin `#446 proc_rlimit_control` flavor (`1..=4`).
#[inline]
pub const fn is_valid_rlimit_control_flavor(flavor: i32) -> bool {
    matches!(
        flavor,
        RLIMIT_WAKEUPS_MONITOR
            | RLIMIT_CPU_USAGE_MONITOR
            | RLIMIT_THREAD_CPULIMITS
            | RLIMIT_FOOTPRINT_INTERVAL
    )
}

/// 24-byte `struct proc_rlimit_control_wakeupmon` wire descriptor (`RLIMIT_WAKEUPS_MONITOR = 0x1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WakeupsMonitorWire {
    pub flags: u32,
    pub rate_hz: i32,
    pub reserved: [u64; 2],
}

const _: () = assert!(core::mem::size_of::<WakeupsMonitorWire>() == WAKEUPS_MONITOR_WIRE_LEN);

impl WakeupsMonitorWire {
    pub const SIZE: usize = WAKEUPS_MONITOR_WIRE_LEN;

    #[inline]
    pub const fn new(flags: u32, rate_hz: i32) -> Self {
        Self {
            flags,
            rate_hz,
            reserved: [0; 2],
        }
    }

    /// Packs `(flags, rate_hz)` into a 64-bit little-endian monitor configuration word.
    #[inline]
    pub const fn pack_u64(&self) -> u64 {
        (self.flags as u64) | (((self.rate_hz as u32) as u64) << 32)
    }

    /// Unpacks `(flags, rate_hz)` from a 64-bit little-endian monitor configuration word.
    #[inline]
    pub const fn from_packed_u64(packed: u64) -> Self {
        Self {
            flags: packed as u32,
            rate_hz: (packed >> 32) as u32 as i32,
            reserved: [0; 2],
        }
    }

    /// Encodes `self` into a 24-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.rate_hz.to_le_bytes());
        out[8..16].copy_from_slice(&self.reserved[0].to_le_bytes());
        out[16..24].copy_from_slice(&self.reserved[1].to_le_bytes());
        out
    }

    /// Decodes a 24-byte little-endian `WakeupsMonitorWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            flags: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            rate_hz: i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            reserved: [
                u64::from_le_bytes([
                    raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
                ]),
                u64::from_le_bytes([
                    raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
                ]),
            ],
        })
    }
}

/// 8-byte CPU usage monitor wire descriptor (`RLIMIT_CPU_USAGE_MONITOR = 0x2`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuUsageMonitorWire {
    pub percentage: u32,
    pub interval_sec: u32,
}

const _: () = assert!(core::mem::size_of::<CpuUsageMonitorWire>() == CPU_USAGE_MONITOR_WIRE_LEN);

impl CpuUsageMonitorWire {
    pub const SIZE: usize = CPU_USAGE_MONITOR_WIRE_LEN;

    #[inline]
    pub const fn new(percentage: u32, interval_sec: u32) -> Self {
        Self {
            percentage,
            interval_sec,
        }
    }

    /// Packs `(percentage, interval_sec)` into a 64-bit little-endian configuration word.
    #[inline]
    pub const fn pack_u64(&self) -> u64 {
        (self.percentage as u64) | ((self.interval_sec as u64) << 32)
    }

    /// Unpacks `(percentage, interval_sec)` from a 64-bit little-endian configuration word.
    #[inline]
    pub const fn from_packed_u64(packed: u64) -> Self {
        Self {
            percentage: packed as u32,
            interval_sec: (packed >> 32) as u32,
        }
    }

    /// Encodes `self` into an 8-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.percentage.to_le_bytes());
        out[4..8].copy_from_slice(&self.interval_sec.to_le_bytes());
        out
    }

    /// Decodes an 8-byte little-endian `CpuUsageMonitorWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            percentage: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            interval_sec: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}
