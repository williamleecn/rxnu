#![forbid(unsafe_code)]

//! Stage M79 (`v14.4.0`) — BSD `/dev/hvc0` VirtIO Multi-Port Character/TTY Console Constants,
//! Darwin `ioctl` Commands (`VCON_IOC_GET_INFO = 0x4010_5601`, `VCON_IOC_SET_LOOPBACK = 0x8004_5602`),
//! 16-Byte `VconInfoWire` Codec, and `SeqLock` Telemetry Snapshot (`sysctl [1, 160]`).

use alloc::format;
use alloc::string::String;

/// VFS device node path for VirtIO Hypervisor Console Port 0.
pub const DEV_HVC0_PATH: &str = "/dev/hvc0";

/// Default `/dev/hvc0` terminal dimensions & multi-port count (`80x25`, `max_ports = 4`).
pub const DEFAULT_VCON_COLS: u16 = 80;
pub const DEFAULT_VCON_ROWS: u16 = 25;
pub const DEFAULT_VCON_MAX_PORTS: u32 = 4;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `virtio-console-pci` (`1af4:1043` / `1af4:1003`).
pub const VIRTIO_CONSOLE_VTD_DOMAIN: u32 = 16;

/// Bounded 16 KiB RX character ring buffer ceiling for `/dev/hvc0`.
pub const MAX_VCON_RING_BYTES: usize = 16_384;

/// `sysctl` MIB leaf OID for `kern.virtio_console_summary` (`[CTL_KERN = 1, 160]`).
pub const KERN_VIRTIO_CONSOLE_SUMMARY_OID: i32 = 160;
pub const CTL_KERN_VIRTIO_CONSOLE_SUMMARY: i32 = KERN_VIRTIO_CONSOLE_SUMMARY_OID;

/// Darwin `ioctl` commands on `/dev/hvc0` (`'V' = 0x56`).
pub const VCON_IOC_GET_INFO: u64 = 0x4010_5601;
pub const VCON_IOC_SET_LOOPBACK: u64 = 0x8004_5602;

/// Fixed wire payload sizes for `VCON_IOC_GET_INFO` (`16` bytes) & `TIOCGWINSZ`/`TIOCSWINSZ` (`8` bytes).
pub const VCON_INFO_WIRE_LEN: usize = 16;
pub const VCON_WINSIZE_WIRE_LEN: usize = 8;

/// 16-byte wire structure returned by `ioctl(fd, VCON_IOC_GET_INFO, &mut info)` on `/dev/hvc0`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VconInfoWire {
    pub cols: u16,
    pub rows: u16,
    pub max_ports: u32,
    pub hw_online: u32,
    pub vtd_domain: u32,
}

impl Default for VconInfoWire {
    fn default() -> Self {
        Self::new(
            DEFAULT_VCON_COLS,
            DEFAULT_VCON_ROWS,
            DEFAULT_VCON_MAX_PORTS,
            0,
            VIRTIO_CONSOLE_VTD_DOMAIN,
        )
    }
}

impl VconInfoWire {
    pub const SIZE: usize = VCON_INFO_WIRE_LEN;

    #[inline]
    pub const fn new(
        cols: u16,
        rows: u16,
        max_ports: u32,
        hw_online: u32,
        vtd_domain: u32,
    ) -> Self {
        Self {
            cols,
            rows,
            max_ports,
            hw_online,
            vtd_domain,
        }
    }

    /// Encodes `self` into the exact 16-byte little-endian `VCON_IOC_GET_INFO` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.cols.to_le_bytes());
        out[2..4].copy_from_slice(&self.rows.to_le_bytes());
        out[4..8].copy_from_slice(&self.max_ports.to_le_bytes());
        out[8..12].copy_from_slice(&self.hw_online.to_le_bytes());
        out[12..16].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `VCON_IOC_GET_INFO` wire buffer from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            cols: u16::from_le_bytes([raw[0], raw[1]]),
            rows: u16::from_le_bytes([raw[2], raw[3]]),
            max_ports: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            hw_online: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            vtd_domain: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 160]` (`kern.virtio_console_summary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VconTelemetrySnapshot {
    pub hw_pci: bool,
    pub cols: u16,
    pub rows: u16,
    pub max_ports: u32,
    pub loopback: bool,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub winsize_ops: u64,
}

impl Default for VconTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl VconTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            cols: DEFAULT_VCON_COLS,
            rows: DEFAULT_VCON_ROWS,
            max_ports: DEFAULT_VCON_MAX_PORTS,
            loopback: true,
            tx_frames: 0,
            rx_frames: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            winsize_ops: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, loopback: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain=16 cols={} rows={} max_ports={} loopback={} tx_frames={} rx_frames={} tx_bytes={} rx_bytes={} winsize_ops={} seqlock_seq={}",
            u8::from(hw_pci),
            self.cols,
            self.rows,
            self.max_ports,
            u8::from(loopback),
            self.tx_frames,
            self.rx_frames,
            self.tx_bytes,
            self.rx_bytes,
            self.winsize_ops,
            seqlock_seq,
        )
    }
}
