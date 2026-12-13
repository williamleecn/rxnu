#![forbid(unsafe_code)]

//! Stage M99 (`v18.4.0`) — BSD `/dev/watchdog0` Intel 6300ESB PCIe Hardware Watchdog Constants,
//! Darwin `ioctl` Commands (`WDIOC_GETINFO = 0x4020_5701`, `WDIOC_SETTIMEOUT = 0xC004_5702`,
//! `WDIOC_GETTIMEOUT = 0x4004_5703`, `WDIOC_KEEPALIVE = 0x8004_5704`,
//! `WDIOC_SETOPTIONS = 0x8004_5705`), `WDIOS_*` Option Bitflags, `WDOG_MAGIC_CLOSE_BYTE` (`b'V'`),
//! `32`-Byte `WatchdogInfoWire` Codec, and Lock-Free `SeqLock` Telemetry Snapshot (`sysctl [1, 180]`).

use alloc::format;
use alloc::string::String;

/// VFS character device path for the Intel 6300ESB PCIe hardware watchdog `/dev/watchdog0`.
pub const DEV_WATCHDOG0_PATH: &str = "/dev/watchdog0";

/// `sysctl` MIB leaf OID for `kern.hw_watchdog_summary` (`[CTL_KERN = 1, 180]`).
pub const KERN_HW_WATCHDOG_SUMMARY_OID: i32 = 180;
pub const CTL_KERN_HW_WATCHDOG_SUMMARY: i32 = KERN_HW_WATCHDOG_SUMMARY_OID;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `i6300esb` (`8086:25ab`).
pub const WDOG_VTD_DOMAIN_ID: u32 = 20;

/// Watchdog timeout bounds and default reload interval in seconds (`1..=1024`, default `30`).
pub const WDOG_DEFAULT_TIMEOUT_SECS: u32 = 30;
pub const WDOG_MIN_TIMEOUT_SECS: u32 = 1;
pub const WDOG_MAX_TIMEOUT_SECS: u32 = 1024;

/// Standard BSD/Linux `/dev/watchdog0` magic close disarm byte (`'V'`).
pub const WDOG_MAGIC_CLOSE_BYTE: u8 = b'V';

/// Hardware bridge hook command selectors for `HwWatchdogHookFn`:
/// `1 = set_timeout(secs)`, `2 = ping_keepalive() -> Some(vtd_fsts)`, `3 = set_armed(0/1)`.
pub const WDOG_HW_CMD_SET_TIMEOUT: u32 = 1;
pub const WDOG_HW_CMD_PING_KEEPALIVE: u32 = 2;
pub const WDOG_HW_CMD_SET_ARMED: u32 = 3;

/// Darwin `ioctl` commands on `/dev/watchdog0` (`'W' = 0x57`).
pub const WDIOC_GETINFO: u64 = 0x4020_5701;
pub const WDIOC_SETTIMEOUT: u64 = 0xC004_5702;
pub const WDIOC_GETTIMEOUT: u64 = 0x4004_5703;
pub const WDIOC_KEEPALIVE: u64 = 0x8004_5704;
pub const WDIOC_SETOPTIONS: u64 = 0x8004_5705;

/// `WDIOC_SETOPTIONS` card control bitflags.
pub const WDIOS_DISABLECARD: u32 = 0x01;
pub const WDIOS_ENABLECARD: u32 = 0x02;
pub const WDIOS_MAGICCLOSE: u32 = 0x04;
pub const WDIOS_VALID_MASK: u32 = WDIOS_DISABLECARD | WDIOS_ENABLECARD | WDIOS_MAGICCLOSE;

/// Fixed wire payload sizes for `/dev/watchdog0` `ioctl` commands.
pub const WATCHDOG_INFO_WIRE_LEN: usize = 32;
pub const WATCHDOG_U32_WIRE_LEN: usize = 4;

/// Encodes a 4-byte little-endian `u32` payload for `/dev/watchdog0` `ioctl` arguments.
#[inline]
pub const fn encode_u32_wire(val: u32) -> [u8; WATCHDOG_U32_WIRE_LEN] {
    val.to_le_bytes()
}

/// Decodes a 4-byte little-endian `u32` payload for `/dev/watchdog0` `ioctl` arguments.
#[inline]
pub fn decode_u32_wire(raw: &[u8]) -> Option<u32> {
    if raw.len() < WATCHDOG_U32_WIRE_LEN {
        return None;
    }
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// 32-byte wire structure returned by `ioctl(fd, WDIOC_GETINFO, &mut info)` on `/dev/watchdog0`.
///
/// Exact byte layout:
/// - `[0..4]`   `hw_online: u32`
/// - `[4..8]`   `vtd_domain: u32`
/// - `[8..12]`  `armed: u32`
/// - `[12..16]` `timeout_secs: u32`
/// - `[16..24]` `keepalive_pings: u64`
/// - `[24..28]` `last_vtd_fsts: u32`
/// - `[28..32]` `magic_disarms: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchdogInfoWire {
    pub hw_online: u32,
    pub vtd_domain: u32,
    pub armed: u32,
    pub timeout_secs: u32,
    pub keepalive_pings: u64,
    pub last_vtd_fsts: u32,
    pub magic_disarms: u32,
}

impl Default for WatchdogInfoWire {
    fn default() -> Self {
        Self::new(
            0,
            WDOG_VTD_DOMAIN_ID,
            0,
            WDOG_DEFAULT_TIMEOUT_SECS,
            0,
            0,
            0,
        )
    }
}

impl WatchdogInfoWire {
    pub const SIZE: usize = WATCHDOG_INFO_WIRE_LEN;

    #[inline]
    pub const fn new(
        hw_online: u32,
        vtd_domain: u32,
        armed: u32,
        timeout_secs: u32,
        keepalive_pings: u64,
        last_vtd_fsts: u32,
        magic_disarms: u32,
    ) -> Self {
        Self {
            hw_online,
            vtd_domain,
            armed,
            timeout_secs,
            keepalive_pings,
            last_vtd_fsts,
            magic_disarms,
        }
    }

    /// Encodes `self` into the exact 32-byte little-endian `WDIOC_GETINFO` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.hw_online.to_le_bytes());
        out[4..8].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[8..12].copy_from_slice(&self.armed.to_le_bytes());
        out[12..16].copy_from_slice(&self.timeout_secs.to_le_bytes());
        out[16..24].copy_from_slice(&self.keepalive_pings.to_le_bytes());
        out[24..28].copy_from_slice(&self.last_vtd_fsts.to_le_bytes());
        out[28..32].copy_from_slice(&self.magic_disarms.to_le_bytes());
        out
    }

    /// Decodes a 32-byte little-endian `WDIOC_GETINFO` wire buffer from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            hw_online: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            vtd_domain: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            armed: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            timeout_secs: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            keepalive_pings: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            last_vtd_fsts: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            magic_disarms: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 180]` (`kern.hw_watchdog_summary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwWatchdogTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u32,
    pub armed: bool,
    pub timeout_secs: u32,
    pub keepalive_pings: u64,
    pub set_ops: u64,
    pub magic_disarms: u32,
    pub last_vtd_fsts: u32,
}

pub type WatchdogTelemetrySnapshot = HwWatchdogTelemetrySnapshot;

impl Default for HwWatchdogTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl HwWatchdogTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: WDOG_VTD_DOMAIN_ID,
            armed: false,
            timeout_secs: WDOG_DEFAULT_TIMEOUT_SECS,
            keepalive_pings: 0,
            set_ops: 0,
            magic_disarms: 0,
            last_vtd_fsts: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} armed={} timeout_s={} pings={} set_ops={} magic_disarms={} vtd_fsts=0x{:x} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            u8::from(self.armed),
            self.timeout_secs,
            self.keepalive_pings,
            self.set_ops,
            self.magic_disarms,
            self.last_vtd_fsts,
            seqlock_seq,
        )
    }
}
