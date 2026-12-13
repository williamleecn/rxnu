#![forbid(unsafe_code)]

//! Stage M119 (`v22.4.0`) — BSD `/dev/edu0` QEMU Educational PCIe DMA & Factorial Accelerator
//! (`1234:11e8`, Intel VT-d Domain `24`, `IOVA = 0x4100_0000`) Character Device `ioctl` Constants
//! (`0x4010_4501`..`0xC008_4503`), `EduInfoWire` (`16B`), `EduLivenessWire` (`8B`), &
//! `EduFactorialWire` (`8B`) Codecs, `4 KiB` (`4096B`) Internal DMA SRAM Bounds, and
//! `sysctl kern.pci_edu_dma_summary` (`[1, 200]`) Lock-Free `SeqLock` Telemetry Snapshot.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the QEMU PCIe DMA & factorial accelerator `/dev/edu0`.
pub const DEV_EDU0_PATH: &str = "/dev/edu0";

/// `sysctl` MIB leaf OID for `kern.pci_edu_dma_summary` (`[CTL_KERN = 1, 200]`).
pub const KERN_PCI_EDU_DMA_SUMMARY_OID: i32 = 200;
pub const CTL_KERN_PCI_EDU_DMA_SUMMARY: i32 = KERN_PCI_EDU_DMA_SUMMARY_OID;

/// QEMU `edu` PCI identifiers, default BAR0 hardware identification, and Intel VT-d Domain `24`.
pub const EDU_PCI_VENDOR_ID: u16 = 0x1234;
pub const EDU_PCI_DEVICE_ID: u16 = 0x11e8;
pub const EDU_DEFAULT_HW_IDENT: u32 = 0x0100_00ed;
pub const EDU_VTD_DOMAIN_ID: u16 = 24;
pub const EDU_DMA_IOVA_BASE: u64 = 0x4100_0000;

/// QEMU `edu` internal on-device DMA SRAM capacity (`4096` bytes at device offset `0x40000`)
/// and maximum non-overflowing 32-bit factorial input (`12! = 479_001_600`).
pub const EDU_SRAM_BYTES: usize = 4096;
pub const EDU_MAX_FACTORIAL_N: u32 = 12;

/// Fixed wire payload byte lengths for `/dev/edu0` Darwin `ioctl` commands.
pub const EDU_INFO_WIRE_LEN: usize = 16;
pub const EDU_LIVENESS_WIRE_LEN: usize = 8;
pub const EDU_FACTORIAL_WIRE_LEN: usize = 8;

/// Darwin `ioctl` `_IOR('E', 1, EduInfoWire)` (`16` bytes): queries `edu` BAR0 ident, VT-d domain, and SRAM size.
pub const EDU_IOC_GET_INFO: u64 = 0x4010_4501;

/// Darwin `ioctl` `_IOWR('E', 2, EduLivenessWire)` (`8` bytes): computes BAR0 `0x04` bitwise liveness inversion (`!input`).
pub const EDU_IOC_LIVENESS: u64 = 0xC008_4502;

/// Darwin `ioctl` `_IOWR('E', 3, EduFactorialWire)` (`8` bytes): computes BAR0 `0x08` hardware factorial `n!` (`0 <= n <= 12`).
pub const EDU_IOC_FACTORIAL: u64 = 0xC008_4503;

/// 16-byte wire payload returned by `ioctl(fd, EDU_IOC_GET_INFO, &mut info)` (`0x4010_4501`):
/// - `[0..4]`   `hw_ident: u32`   (little-endian BAR0 `0x00` identification word)
/// - `[4..6]`   `vtd_domain: u16` (little-endian Intel VT-d domain ID, `24`)
/// - `[6..8]`   `hw_online: u16`  (little-endian PCIe hardware presence `0` or `1`)
/// - `[8..12]`  `sram_bytes: u32` (little-endian DMA SRAM byte capacity, `4096`)
/// - `[12..16]` `flags: u32`      (little-endian capability/status flags)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EduInfoWire {
    pub hw_ident: u32,
    pub vtd_domain: u16,
    pub hw_online: u16,
    pub sram_bytes: u32,
    pub flags: u32,
}

impl EduInfoWire {
    pub const SIZE: usize = EDU_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            hw_ident: 0,
            vtd_domain: 0,
            hw_online: 0,
            sram_bytes: 0,
            flags: 0,
        }
    }

    #[inline]
    pub const fn new(
        hw_ident: u32,
        vtd_domain: u16,
        hw_online: u16,
        sram_bytes: u32,
        flags: u32,
    ) -> Self {
        Self {
            hw_ident,
            vtd_domain,
            hw_online,
            sram_bytes,
            flags,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; EDU_INFO_WIRE_LEN] {
        let mut out = [0u8; EDU_INFO_WIRE_LEN];
        out[0..4].copy_from_slice(&self.hw_ident.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6..8].copy_from_slice(&self.hw_online.to_le_bytes());
        out[8..12].copy_from_slice(&self.sram_bytes.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EDU_INFO_WIRE_LEN {
            return None;
        }
        let hw_ident = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let vtd_domain = u16::from_le_bytes([raw[4], raw[5]]);
        let hw_online = u16::from_le_bytes([raw[6], raw[7]]);
        let sram_bytes = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let flags = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        Some(Self {
            hw_ident,
            vtd_domain,
            hw_online,
            sram_bytes,
            flags,
        })
    }
}

/// 8-byte wire payload transferred by `ioctl(fd, EDU_IOC_LIVENESS, &mut req)` (`0xC008_4502`):
/// - `[0..4]` `input: u32`    (little-endian 32-bit challenge word)
/// - `[4..8]` `inverted: u32` (little-endian bitwise NOT `!input` response)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EduLivenessWire {
    pub input: u32,
    pub inverted: u32,
}

impl EduLivenessWire {
    pub const SIZE: usize = EDU_LIVENESS_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            input: 0,
            inverted: 0,
        }
    }

    #[inline]
    pub const fn new(input: u32, inverted: u32) -> Self {
        Self { input, inverted }
    }

    #[inline]
    pub const fn new_req(input: u32) -> Self {
        Self { input, inverted: 0 }
    }

    #[inline]
    pub fn encode(&self) -> [u8; EDU_LIVENESS_WIRE_LEN] {
        let mut out = [0u8; EDU_LIVENESS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.input.to_le_bytes());
        out[4..8].copy_from_slice(&self.inverted.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EDU_LIVENESS_WIRE_LEN {
            return None;
        }
        let input = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let inverted = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        Some(Self { input, inverted })
    }
}

/// 8-byte wire payload transferred by `ioctl(fd, EDU_IOC_FACTORIAL, &mut req)` (`0xC008_4503`):
/// - `[0..4]` `n: u32`      (little-endian input `0..=12`)
/// - `[4..8]` `result: u32` (little-endian `n!` factorial output)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EduFactorialWire {
    pub n: u32,
    pub result: u32,
}

impl EduFactorialWire {
    pub const SIZE: usize = EDU_FACTORIAL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self { n: 0, result: 0 }
    }

    #[inline]
    pub const fn new(n: u32, result: u32) -> Self {
        Self { n, result }
    }

    #[inline]
    pub const fn new_req(n: u32) -> Self {
        Self { n, result: 0 }
    }

    #[inline]
    pub fn encode(&self) -> [u8; EDU_FACTORIAL_WIRE_LEN] {
        let mut out = [0u8; EDU_FACTORIAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.n.to_le_bytes());
        out[4..8].copy_from_slice(&self.result.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EDU_FACTORIAL_WIRE_LEN {
            return None;
        }
        let n = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let result = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        Some(Self { n, result })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 200]` (`kern.pci_edu_dma_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciEduBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub hw_ident: u32,
    pub liveness_checks: u64,
    pub factorial_ops: u64,
    pub dma_reads: u64,
    pub dma_writes: u64,
    pub dma_bytes: u64,
}

impl Default for PciEduBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciEduBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: EDU_VTD_DOMAIN_ID,
            hw_ident: 0,
            liveness_checks: 0,
            factorial_ops: 0,
            dma_reads: 0,
            dma_writes: 0,
            dma_bytes: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} hw_ident=0x{:x} liveness_checks={} factorial_ops={} dma_reads={} dma_writes={} dma_bytes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.hw_ident,
            self.liveness_checks,
            self.factorial_ops,
            self.dma_reads,
            self.dma_writes,
            self.dma_bytes,
            seqlock_seq,
        )
    }
}
