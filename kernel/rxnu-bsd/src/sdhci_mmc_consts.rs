#![forbid(unsafe_code)]

//! Stage M114 (`v21.4.0`) — BSD `/dev/mmcblk0` SD/MMC Storage Device (`sdhci-pci`, Intel VT-d
//! Domain `23`, `IOVA = 0x4000_0000`) Block/Character Device `ioctl` Constants
//! (`0x4018_4D01`..`0x8208_4D03`), `SdhciCardInfoWire` (`24B`) & `SdhciSectorIoWire` (`520B`)
//! Codecs, `64 KiB` (`128` x `512B`) Fallback Sector Bounds, and `sysctl kern.sdhci_summary`
//! (`[1, 195]`) Lock-Free `SeqLock` Telemetry Snapshot.

use alloc::format;
use alloc::string::String;

/// VFS block/character device path for the PCIe SDHCI SD/MMC storage device `/dev/mmcblk0`.
pub const DEV_MMCBLK0_PATH: &str = "/dev/mmcblk0";

/// `sysctl` MIB leaf OID for `kern.sdhci_summary` (`[CTL_KERN = 1, 195]`).
pub const KERN_SDHCI_SUMMARY_OID: i32 = 195;
pub const CTL_KERN_SDHCI_SUMMARY: i32 = KERN_SDHCI_SUMMARY_OID;

/// Intel VT-d IOMMU Domain `23` and DMA IOVA base assigned to the PCIe SDHCI controller.
pub const SDHCI_VTD_DOMAIN_ID: u16 = 23;
pub const SDHCI_DMA_IOVA_BASE: u64 = 0x4000_0000;

/// Standard SD/MMC logical block size (`512` bytes) and `64 KiB` (`128` sectors) RAM mirror/fallback.
pub const SDHCI_SECTOR_BYTES: usize = 512;
pub const SDHCI_FALLBACK_SECTORS: usize = 128;
pub const SDHCI_FALLBACK_BYTES: usize = SDHCI_FALLBACK_SECTORS * SDHCI_SECTOR_BYTES;

/// Fixed wire payload lengths for `/dev/mmcblk0` Darwin `ioctl` commands.
pub const SDHCI_CARD_INFO_WIRE_LEN: usize = 24;
pub const SDHCI_SECTOR_IO_WIRE_LEN: usize = 520;

/// Darwin `ioctl` `_IOR('M', 1, SdhciCardInfoWire)` (`24` bytes): queries SDHCI card & VT-d info.
pub const SDHCI_IOC_GET_CARD_INFO: u64 = 0x4018_4D01;

/// Darwin `ioctl` `_IOWR('M', 2, SdhciSectorIoWire)` (`520` bytes): reads one `512`-byte sector at `lba`.
pub const SDHCI_IOC_READ_SECTOR: u64 = 0xC208_4D02;

/// Darwin `ioctl` `_IOW('M', 3, SdhciSectorIoWire)` (`520` bytes): writes one `512`-byte sector at `lba`.
pub const SDHCI_IOC_WRITE_SECTOR: u64 = 0x8208_4D03;

/// 24-byte wire payload returned by `ioctl(fd, SDHCI_IOC_GET_CARD_INFO, &mut info)` (`0x4018_4D01`):
/// - `[0..2]`   `spec_version: u16`  (little-endian SDHCI specification version)
/// - `[2..4]`   `vtd_domain: u16`    (little-endian Intel VT-d domain ID, `23`)
/// - `[4..6]`   `hw_online: u16`     (little-endian hardware presence `0` or `1`)
/// - `[6..8]`   `block_size: u16`    (little-endian sector byte length, `512`)
/// - `[8..16]`  `total_sectors: u64` (little-endian logical sector capacity)
/// - `[16..24]` `caps_reg: u64`      (little-endian 64-bit SDHCI `CAPABILITIES` register)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SdhciCardInfoWire {
    pub spec_version: u16,
    pub vtd_domain: u16,
    pub hw_online: u16,
    pub block_size: u16,
    pub total_sectors: u64,
    pub caps_reg: u64,
}

impl SdhciCardInfoWire {
    pub const SIZE: usize = SDHCI_CARD_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            spec_version: 0,
            vtd_domain: 0,
            hw_online: 0,
            block_size: 0,
            total_sectors: 0,
            caps_reg: 0,
        }
    }

    #[inline]
    pub const fn new(
        spec_version: u16,
        vtd_domain: u16,
        hw_online: u16,
        block_size: u16,
        total_sectors: u64,
        caps_reg: u64,
    ) -> Self {
        Self {
            spec_version,
            vtd_domain,
            hw_online,
            block_size,
            total_sectors,
            caps_reg,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; SDHCI_CARD_INFO_WIRE_LEN] {
        let mut out = [0u8; SDHCI_CARD_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.spec_version.to_le_bytes());
        out[2..4].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[4..6].copy_from_slice(&self.hw_online.to_le_bytes());
        out[6..8].copy_from_slice(&self.block_size.to_le_bytes());
        out[8..16].copy_from_slice(&self.total_sectors.to_le_bytes());
        out[16..24].copy_from_slice(&self.caps_reg.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SDHCI_CARD_INFO_WIRE_LEN {
            return None;
        }
        let spec_version = u16::from_le_bytes([raw[0], raw[1]]);
        let vtd_domain = u16::from_le_bytes([raw[2], raw[3]]);
        let hw_online = u16::from_le_bytes([raw[4], raw[5]]);
        let block_size = u16::from_le_bytes([raw[6], raw[7]]);
        let total_sectors = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        let caps_reg = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        Some(Self {
            spec_version,
            vtd_domain,
            hw_online,
            block_size,
            total_sectors,
            caps_reg,
        })
    }
}

/// 520-byte wire payload transferred by `SDHCI_IOC_READ_SECTOR` (`0xC208_4D02`) and
/// `SDHCI_IOC_WRITE_SECTOR` (`0x8208_4D03`):
/// - `[0..4]`   `lba: u32`          (little-endian 32-bit logical block address)
/// - `[4..8]`   `flags: u32`        (little-endian transfer flags, `0` for standard PIO/DMA)
/// - `[8..520]` `data: [u8; 512]`   (full `512`-byte sector buffer)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdhciSectorIoWire {
    pub lba: u32,
    pub flags: u32,
    pub data: [u8; SDHCI_SECTOR_BYTES],
}

impl Default for SdhciSectorIoWire {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl SdhciSectorIoWire {
    pub const SIZE: usize = SDHCI_SECTOR_IO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            lba: 0,
            flags: 0,
            data: [0u8; SDHCI_SECTOR_BYTES],
        }
    }

    #[inline]
    pub const fn new_read(lba: u32, flags: u32) -> Self {
        Self {
            lba,
            flags,
            data: [0u8; SDHCI_SECTOR_BYTES],
        }
    }

    #[inline]
    pub const fn new_write(lba: u32, flags: u32, data: [u8; SDHCI_SECTOR_BYTES]) -> Self {
        Self { lba, flags, data }
    }

    #[inline]
    pub fn encode(&self) -> [u8; SDHCI_SECTOR_IO_WIRE_LEN] {
        let mut out = [0u8; SDHCI_SECTOR_IO_WIRE_LEN];
        out[0..4].copy_from_slice(&self.lba.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..SDHCI_SECTOR_IO_WIRE_LEN].copy_from_slice(&self.data);
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SDHCI_SECTOR_IO_WIRE_LEN {
            return None;
        }
        let lba = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let flags = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let mut data = [0u8; SDHCI_SECTOR_BYTES];
        data.copy_from_slice(&raw[8..SDHCI_SECTOR_IO_WIRE_LEN]);
        Some(Self { lba, flags, data })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 195]` (`kern.sdhci_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SdhciBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub spec_ver: u16,
    pub caps: u64,
    pub total_sectors: u64,
    pub read_blks: u64,
    pub write_blks: u64,
    pub bytes_xfer: u64,
}

impl Default for SdhciBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl SdhciBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: SDHCI_VTD_DOMAIN_ID,
            spec_ver: 0,
            caps: 0,
            total_sectors: SDHCI_FALLBACK_SECTORS as u64,
            read_blks: 0,
            write_blks: 0,
            bytes_xfer: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} spec_ver={} caps=0x{:x} read_blks={} write_blks={} bytes_xfer={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.spec_ver,
            self.caps,
            self.read_blks,
            self.write_blks,
            self.bytes_xfer,
            seqlock_seq,
        )
    }
}
