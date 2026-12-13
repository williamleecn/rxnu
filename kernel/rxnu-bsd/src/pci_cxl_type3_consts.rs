#![forbid(unsafe_code)]

//! Stage M174 (`v33.4.0`, Phase XXXV) — BSD `/dev/cxl0` Compute Express Link Type-3 Memory
//! Expander (`cxl-type3`, `8086:0d93`, Secondary PCIe Bus `02:00.0` behind `00:1e.1`
//! `pcie-root-port` `rp2`, Intel VT-d Domain `35`, `IOVA = 0x4C00_0000`) Device Introspection &
//! Primary Mailbox Probe Character Device `ioctl` Constants (`0x4020_5801`, `0xC018_5802`),
//! `CxlType3InfoWire` (`32B`) & `CxlMailboxProbeWire` (`24B`) Codecs, and
//! `sysctl kern.pci_cxl_type3_summary` (`[1, 255]`) Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the CXL Type-3 volatile/persistent memory expander `/dev/cxl0`.
pub const DEV_CXL0_PATH: &str = "/dev/cxl0";

/// `sysctl` MIB leaf OID for `kern.pci_cxl_type3_summary` (`[CTL_KERN = 1, 255]`).
pub const KERN_PCI_CXL_TYPE3_SUMMARY_OID: i32 = 255;
pub const CTL_KERN_PCI_CXL_TYPE3_SUMMARY: i32 = KERN_PCI_CXL_TYPE3_SUMMARY_OID;

/// Intel CXL Type-3 Memory Device (`cxl-type3`) PCI Vendor & Device IDs (`8086:0d93`).
pub const CXL3_BSD_VENDOR_ID: u16 = 0x8086;
pub const CXL3_BSD_DEVICE_ID: u16 = 0x0D93;
pub const CXL3_VENDOR_ID: u16 = CXL3_BSD_VENDOR_ID;
pub const CXL3_DEVICE_ID: u16 = CXL3_BSD_DEVICE_ID;

/// Intel VT-d IOMMU Domain ID (`35`), Secondary PCIe Bus (`2`, `02:00.0` behind `00:1e.1` `rp2`),
/// and Bus-Master DMA IOVA base (`0x4C00_0000`) for `/dev/cxl0`.
pub const CXL3_VTD_DOMAIN_ID: u16 = 35;
pub const CXL3_SECONDARY_BUS_DEFAULT: u8 = 2;
pub const CXL3_DMA_IOVA_BASE_DEFAULT: u64 = 0x4C00_0000;
pub const CXL3_DMA_IOVA_BASE: u64 = CXL3_DMA_IOVA_BASE_DEFAULT;

/// Default CXL Type-3 volatile/persistent capacity (`256 MiB` = `268_435_456` bytes), Label
/// Storage Area (`256 KiB`), and deterministic PCIe Device Serial Number (`"RXNU\0\0\0\x35"`).
pub const CXL3_TOTAL_MEM_MB_DEFAULT: u32 = 256;
pub const CXL3_TOTAL_MEM_BYTES_DEFAULT: u64 = 268_435_456;
pub const CXL3_LSA_SIZE_KB_DEFAULT: u32 = 256;
pub const CXL3_SERIAL_DEFAULT: u64 = 0x5258_4E55_0000_0035;

/// CXL 2.0/3.0 Primary Mailbox opcodes and return status codes.
pub const CXL_MBOX_OP_IDENTIFY_MEMDEV: u16 = 0x4000;
pub const CXL_MBOX_OP_GET_HEALTH_INFO: u16 = 0x4200;
pub const CXL_MBOX_RET_SUCCESS: u32 = 0;
pub const CXL_IDENTIFY_PAYLOAD_LEN: u32 = 67;

/// Maximum mailbox input payload length (`2048` bytes) accepted by `CXL3_IOC_MBOX_PROBE`.
pub const CXL_MBOX_MAX_PAYLOAD_IN_LEN: u16 = 2048;

/// Fixed wire payload byte lengths for `/dev/cxl0` Darwin `ioctl` commands.
pub const CXL3_INFO_WIRE_LEN: usize = 32;
pub const CXL3_MBOX_PROBE_WIRE_LEN: usize = 24;

/// Darwin `ioctl` `_IOR('X', 1, CxlType3InfoWire)` (`32` bytes): queries CXL Type-3 (`8086:0d93`)
/// PCI IDs, Intel VT-d domain (`35`), secondary PCIe bus (`2`), hardware online state, total
/// memory (`256` MiB), LSA size (`256` KiB), device serial number (`0x5258_4E55_0000_0035`), and
/// VT-d DMA IOVA base (`0x4C00_0000`).
pub const CXL3_IOC_GET_INFO: u64 = 0x4020_5801;

/// Darwin `ioctl` `_IOWR('X', 2, CxlMailboxProbeWire)` (`24` bytes): superuser-gated (`euid == 0`)
/// CXL Type-3 primary mailbox command probe (e.g. `CXL_MBOX_OP_IDENTIFY_MEMDEV = 0x4000` or
/// `CXL_MBOX_OP_GET_HEALTH_INFO = 0x4200`).
pub const CXL3_IOC_MBOX_PROBE: u64 = 0xC018_5802;

/// 32-byte wire payload returned by `ioctl(fd, CXL3_IOC_GET_INFO, &mut info)` (`0x4020_5801`):
/// - `[0..2]`   `vendor_id: u16`      (little-endian PCI vendor ID, `0x8086` Intel)
/// - `[2..4]`   `device_id: u16`      (little-endian PCI device ID, `0x0D93` CXL Type-3)
/// - `[4..6]`   `vtd_domain: u16`     (little-endian Intel VT-d domain ID, `35`)
/// - `[6]`      `pci_bus: u8`         (secondary PCIe bus behind `00:1e.1` `rp2`, default `2`)
/// - `[7]`      `hw_online: u8`       (PCI hardware/hook presence `0` or `1`)
/// - `[8..12]`  `total_mem_mb: u32`   (little-endian total CXL memory in MiB, default `256`)
/// - `[12..16]` `lsa_size_kb: u32`    (little-endian Label Storage Area in KiB, default `256`)
/// - `[16..24]` `serial_number: u64`  (little-endian 64-bit CXL device serial, `0x5258_4E55_0000_0035`)
/// - `[24..32]` `dma_iova_base: u64`  (little-endian VT-d DMA IOVA base, default `0x4C00_0000`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CxlType3InfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub hw_online: u8,
    pub total_mem_mb: u32,
    pub lsa_size_kb: u32,
    pub serial_number: u64,
    pub dma_iova_base: u64,
}

impl CxlType3InfoWire {
    pub const SIZE: usize = CXL3_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            pci_bus: 0,
            hw_online: 0,
            total_mem_mb: 0,
            lsa_size_kb: 0,
            serial_number: 0,
            dma_iova_base: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        vendor_id: u16,
        device_id: u16,
        vtd_domain: u16,
        pci_bus: u8,
        hw_online: u8,
        total_mem_mb: u32,
        lsa_size_kb: u32,
        serial_number: u64,
        dma_iova_base: u64,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            pci_bus,
            hw_online,
            total_mem_mb,
            lsa_size_kb,
            serial_number,
            dma_iova_base,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CXL3_INFO_WIRE_LEN] {
        let mut out = [0u8; CXL3_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6] = self.pci_bus;
        out[7] = self.hw_online;
        out[8..12].copy_from_slice(&self.total_mem_mb.to_le_bytes());
        out[12..16].copy_from_slice(&self.lsa_size_kb.to_le_bytes());
        out[16..24].copy_from_slice(&self.serial_number.to_le_bytes());
        out[24..32].copy_from_slice(&self.dma_iova_base.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CXL3_INFO_WIRE_LEN {
            return None;
        }
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            pci_bus: raw[6],
            hw_online: raw[7],
            total_mem_mb: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            lsa_size_kb: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            serial_number: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            dma_iova_base: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// 24-byte wire payload transferred by `ioctl(fd, CXL3_IOC_MBOX_PROBE, &mut req)`
/// (`0xC018_5802`):
/// - `[0..2]`   `opcode: u16`                 (non-zero CXL mailbox opcode, e.g. `0x4000` / `0x4200`)
/// - `[2..4]`   `payload_in_len: u16`         (little-endian input payload length `<= 2048`)
/// - `[4..8]`   `flags: u32`                  (little-endian probe flags)
/// - `[8..12]`  `out_ret_code: u32`           (little-endian CXL mailbox return code, `0` = success)
/// - `[12..16]` `out_payload_len: u32`        (little-endian output payload length, default `67`)
/// - `[16..24]` `out_mem_capacity_bytes: u64` (little-endian reported memory bytes, `268_435_456`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CxlMailboxProbeWire {
    pub opcode: u16,
    pub payload_in_len: u16,
    pub flags: u32,
    pub out_ret_code: u32,
    pub out_payload_len: u32,
    pub out_mem_capacity_bytes: u64,
}

impl CxlMailboxProbeWire {
    pub const SIZE: usize = CXL3_MBOX_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            opcode: 0,
            payload_in_len: 0,
            flags: 0,
            out_ret_code: 0,
            out_payload_len: 0,
            out_mem_capacity_bytes: 0,
        }
    }

    #[inline]
    pub const fn new(
        opcode: u16,
        payload_in_len: u16,
        flags: u32,
        out_ret_code: u32,
        out_payload_len: u32,
        out_mem_capacity_bytes: u64,
    ) -> Self {
        Self {
            opcode,
            payload_in_len,
            flags,
            out_ret_code,
            out_payload_len,
            out_mem_capacity_bytes,
        }
    }

    #[inline]
    pub const fn new_req(opcode: u16, payload_in_len: u16, flags: u32) -> Self {
        Self {
            opcode,
            payload_in_len,
            flags,
            out_ret_code: 0,
            out_payload_len: 0,
            out_mem_capacity_bytes: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CXL3_MBOX_PROBE_WIRE_LEN] {
        let mut out = [0u8; CXL3_MBOX_PROBE_WIRE_LEN];
        out[0..2].copy_from_slice(&self.opcode.to_le_bytes());
        out[2..4].copy_from_slice(&self.payload_in_len.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_ret_code.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_payload_len.to_le_bytes());
        out[16..24].copy_from_slice(&self.out_mem_capacity_bytes.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CXL3_MBOX_PROBE_WIRE_LEN {
            return None;
        }
        Some(Self {
            opcode: u16::from_le_bytes([raw[0], raw[1]]),
            payload_in_len: u16::from_le_bytes([raw[2], raw[3]]),
            flags: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_ret_code: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_payload_len: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_mem_capacity_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 255]`
/// (`kern.pci_cxl_type3_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciCxlType3BsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub total_mem_mb: u32,
    pub lsa_size_kb: u32,
    pub serial_number: u64,
    pub dma_iova_base: u64,
    pub info_queries: u64,
    pub mbox_probes: u64,
}

impl Default for PciCxlType3BsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciCxlType3BsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: CXL3_VTD_DOMAIN_ID,
            pci_bus: CXL3_SECONDARY_BUS_DEFAULT,
            total_mem_mb: CXL3_TOTAL_MEM_MB_DEFAULT,
            lsa_size_kb: CXL3_LSA_SIZE_KB_DEFAULT,
            serial_number: CXL3_SERIAL_DEFAULT,
            dma_iova_base: CXL3_DMA_IOVA_BASE_DEFAULT,
            info_queries: 0,
            mbox_probes: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} pci_bus={} mem_mb={} lsa_kb={} info_queries={} mbox_probes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.pci_bus,
            self.total_mem_mb,
            self.lsa_size_kb,
            self.info_queries,
            self.mbox_probes,
            seqlock_seq,
        )
    }
}
