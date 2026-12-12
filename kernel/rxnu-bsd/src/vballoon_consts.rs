#![forbid(unsafe_code)]

//! Stage M84 (`v15.4.0`) — BSD `/dev/vballoon0` VirtIO Dynamic Memory Balloon Constants,
//! Darwin `ioctl` Commands (`VBALLOON_IOC_GET_INFO = 0x4018_4201`, `VBALLOON_IOC_INFLATE_PAGES = 0x8004_4202`,
//! `VBALLOON_IOC_DEFLATE_PAGES = 0x8004_4203`, `VBALLOON_IOC_JETSAM_RELIEF = 0xC004_4204`),
//! 24-Byte `VballoonInfoWire` Codec, and `SeqLock` Telemetry Snapshot (`sysctl [1, 165]`).

use alloc::format;
use alloc::string::String;

/// VFS device node path for VirtIO Dynamic Memory Balloon `/dev/vballoon0`.
pub const DEV_VBALLOON0_PATH: &str = "/dev/vballoon0";

/// Isolated Intel VT-d IOMMU Domain ID assigned to `virtio-balloon-pci` (`1af4:1045` / `1af4:1002`).
pub const VIRTIO_BALLOON_VTD_DOMAIN: u32 = 17;

/// 4 KiB VirtIO-Balloon page granularity (`1 << 12 = 4096` bytes).
pub const VBALLOON_PAGE_SIZE: usize = 4096;
pub const VBALLOON_PAGE_BYTES: u64 = 4096;
pub const VBALLOON_PFN_SHIFT: u32 = 12;

/// Maximum total inflated 4 KiB pages (`16_384` pages = `64 MiB` cap so the guest never starves).
pub const MAX_BALLOON_PAGES: u32 = 16_384;

/// Maximum per-`VBALLOON_IOC_INFLATE_PAGES` batch request (`1..=256` 4 KiB pages = `1 MiB`).
pub const MAX_BALLOON_INFLATE_BATCH: u32 = 256;

/// Base 4 KiB synthetic PFN assigned when `!hw_online` or host frame allocator is uninitialized.
pub const SYNTHETIC_BALLOON_PFN_BASE: u32 = 0x0003_A100;

/// `sysctl` MIB leaf OID for `kern.virtio_balloon_summary` (`[CTL_KERN = 1, 165]`).
pub const KERN_VIRTIO_BALLOON_SUMMARY_OID: i32 = 165;
pub const CTL_KERN_VIRTIO_BALLOON_SUMMARY: i32 = KERN_VIRTIO_BALLOON_SUMMARY_OID;

/// Darwin `ioctl` commands on `/dev/vballoon0` (`'B' = 0x42`).
pub const VBALLOON_IOC_GET_INFO: u64 = 0x4018_4201;
pub const VBALLOON_IOC_INFLATE_PAGES: u64 = 0x8004_4202;
pub const VBALLOON_IOC_DEFLATE_PAGES: u64 = 0x8004_4203;
pub const VBALLOON_IOC_JETSAM_RELIEF: u64 = 0xC004_4204;

/// Fixed wire payload sizes for `/dev/vballoon0` `ioctl` commands.
pub const VBALLOON_INFO_WIRE_LEN: usize = 24;
pub const VBALLOON_U32_WIRE_LEN: usize = 4;

/// 24-byte wire structure returned by `ioctl(fd, VBALLOON_IOC_GET_INFO, &mut info)` on `/dev/vballoon0`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VballoonInfoWire {
    pub hw_online: u32,
    pub vtd_domain: u32,
    pub current_pages: u32,
    pub peak_pages: u32,
    pub reclaimed_bytes: u64,
}

impl Default for VballoonInfoWire {
    fn default() -> Self {
        Self::new(0, VIRTIO_BALLOON_VTD_DOMAIN, 0, 0, 0)
    }
}

impl VballoonInfoWire {
    pub const SIZE: usize = VBALLOON_INFO_WIRE_LEN;

    #[inline]
    pub const fn new(
        hw_online: u32,
        vtd_domain: u32,
        current_pages: u32,
        peak_pages: u32,
        reclaimed_bytes: u64,
    ) -> Self {
        Self {
            hw_online,
            vtd_domain,
            current_pages,
            peak_pages,
            reclaimed_bytes,
        }
    }

    /// Encodes `self` into the exact 24-byte little-endian `VBALLOON_IOC_GET_INFO` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.hw_online.to_le_bytes());
        out[4..8].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[8..12].copy_from_slice(&self.current_pages.to_le_bytes());
        out[12..16].copy_from_slice(&self.peak_pages.to_le_bytes());
        out[16..24].copy_from_slice(&self.reclaimed_bytes.to_le_bytes());
        out
    }

    /// Decodes a 24-byte little-endian `VBALLOON_IOC_GET_INFO` wire buffer from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            hw_online: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            vtd_domain: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            current_pages: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            peak_pages: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            reclaimed_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 165]` (`kern.virtio_balloon_summary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VballoonTelemetrySnapshot {
    pub hw_pci: bool,
    pub cur_pages: u32,
    pub peak_pages: u32,
    pub inflate_ops: u64,
    pub deflate_ops: u64,
    pub jetsam_reliefs: u64,
    pub balloon_bytes: u64,
}

impl Default for VballoonTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl VballoonTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            cur_pages: 0,
            peak_pages: 0,
            inflate_ops: 0,
            deflate_ops: 0,
            jetsam_reliefs: 0,
            balloon_bytes: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain=17 cur_pages={} peak_pages={} inflate_ops={} deflate_ops={} jetsam_reliefs={} balloon_bytes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.cur_pages,
            self.peak_pages,
            self.inflate_ops,
            self.deflate_ops,
            self.jetsam_reliefs,
            self.balloon_bytes,
            seqlock_seq,
        )
    }
}
