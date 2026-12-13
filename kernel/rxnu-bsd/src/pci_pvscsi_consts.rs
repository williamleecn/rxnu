#![forbid(unsafe_code)]

//! Stage M169 (`v32.4.0`, Phase XXXIV) — BSD `/dev/pvscsi0` VMware Paravirtual SCSI (`PVSCSI`,
//! `15ad:07c0`, Secondary PCIe Bus `01:00.0` behind `00:1e.0` `pcie-root-port`, Intel VT-d Domain
//! `34`, `IOVA = 0x4B00_0000`) Controller Introspection & Ring `INQUIRY` Probe Character Device
//! `ioctl` Constants (`0x4018_5601`, `0xC010_5602`), `PvscsiInfoWire` (`24B`) &
//! `PvscsiRingProbeWire` (`16B`) Codecs, and `sysctl kern.pci_pvscsi_summary` (`[1, 250]`)
//! Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the VMware Paravirtual SCSI HBA `/dev/pvscsi0`.
pub const DEV_PVSCSI0_PATH: &str = "/dev/pvscsi0";

/// `sysctl` MIB leaf OID for `kern.pci_pvscsi_summary` (`[CTL_KERN = 1, 250]`).
pub const KERN_PCI_PVSCSI_SUMMARY_OID: i32 = 250;
pub const CTL_KERN_PCI_PVSCSI_SUMMARY: i32 = KERN_PCI_PVSCSI_SUMMARY_OID;

/// VMware Paravirtual SCSI (`PVSCSI`) PCI Vendor & Device IDs (`15ad:07c0`).
pub const PVSCSI_BSD_VENDOR_ID: u16 = 0x15AD;
pub const PVSCSI_BSD_DEVICE_ID: u16 = 0x07C0;
pub const PVSCSI_VENDOR_ID: u16 = PVSCSI_BSD_VENDOR_ID;
pub const PVSCSI_DEVICE_ID: u16 = PVSCSI_BSD_DEVICE_ID;

/// Intel VT-d IOMMU Domain ID (`34`) and Bus-Master DMA IOVA base (`0x4B00_0000`) for `pvscsi`.
pub const PVSCSI_VTD_DOMAIN_ID: u16 = 34;
pub const PVSCSI_SECONDARY_BUS_DEFAULT: u8 = 1;
pub const PVSCSI_DMA_IOVA_BASE_DEFAULT: u64 = 0x4B00_0000;
pub const PVSCSI_DMA_IOVA_BASE: u64 = PVSCSI_DMA_IOVA_BASE_DEFAULT;

/// Default `PVSCSI` Request Ring (`32`) and Completion Ring (`128`) descriptor slot capacities.
pub const PVSCSI_REQ_RING_SLOTS_DEFAULT: u32 = 32;
pub const PVSCSI_CMP_RING_SLOTS_DEFAULT: u32 = 128;

/// VMware `PVSCSI` host bus adapter completion status (`BTSTAT_SUCCESS = 0`).
pub const PVSCSI_BTSTAT_SUCCESS: u32 = 0;

/// Canonical SPC-3 SCSI `INQUIRY` opcode (`0x12`) and standard 36-byte `INQUIRY` payload length.
pub const SCSI_OP_INQUIRY_PVSCSI: u8 = 0x12;
pub const PVSCSI_INQUIRY_STD_LEN: u32 = 36;

/// Validation bounds for `PVSCSI_IOC_INQUIRY_PROBE` requests.
pub const PVSCSI_MAX_TARGETS: u8 = 16;
pub const PVSCSI_PROBE_MIN_ALLOC_LEN: u32 = 1;
pub const PVSCSI_PROBE_MAX_ALLOC_LEN: u32 = 4096;

/// Fixed wire payload byte lengths for `/dev/pvscsi0` Darwin `ioctl` commands.
pub const PVSCSI_INFO_WIRE_LEN: usize = 24;
pub const PVSCSI_RING_PROBE_WIRE_LEN: usize = 16;

/// Darwin `ioctl` `_IOR('V', 1, PvscsiInfoWire)` (`24` bytes): queries VMware `PVSCSI`
/// (`15ad:07c0`) PCI IDs, Intel VT-d domain (`34`), secondary PCIe bus number, hardware online
/// state, request/completion descriptor ring slot counts, and DMA IOVA base (`0x4B00_0000`).
pub const PVSCSI_IOC_GET_INFO: u64 = 0x4018_5601;

/// Darwin `ioctl` `_IOWR('V', 2, PvscsiRingProbeWire)` (`16` bytes): superuser-gated (`euid == 0`)
/// `PVSCSI` request/completion ring SCSI CDB probe (e.g. `SCSI_OP_INQUIRY_PVSCSI = 0x12`).
pub const PVSCSI_IOC_INQUIRY_PROBE: u64 = 0xC010_5602;

/// 24-byte wire payload returned by `ioctl(fd, PVSCSI_IOC_GET_INFO, &mut info)` (`0x4018_5601`):
/// - `[0..2]`   `vendor_id: u16`      (little-endian PCI vendor ID, `0x15AD` VMware)
/// - `[2..4]`   `device_id: u16`      (little-endian PCI device ID, `0x07C0` `PVSCSI`)
/// - `[4..6]`   `vtd_domain: u16`     (little-endian Intel VT-d domain ID, `34`)
/// - `[6]`      `pci_bus: u8`         (secondary PCIe bus behind `00:1e.0`, default `1`)
/// - `[7]`      `hw_online: u8`       (PCI hardware presence `0` or `1`)
/// - `[8..12]`  `req_ring_slots: u32` (little-endian request ring descriptor capacity, default `32`)
/// - `[12..16]` `cmp_ring_slots: u32` (little-endian completion ring descriptor capacity, default `128`)
/// - `[16..24]` `dma_iova_base: u64`  (little-endian VT-d DMA IOVA base, default `0x4B00_0000`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PvscsiInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub hw_online: u8,
    pub req_ring_slots: u32,
    pub cmp_ring_slots: u32,
    pub dma_iova_base: u64,
}

impl PvscsiInfoWire {
    pub const SIZE: usize = PVSCSI_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            pci_bus: 0,
            hw_online: 0,
            req_ring_slots: 0,
            cmp_ring_slots: 0,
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
        req_ring_slots: u32,
        cmp_ring_slots: u32,
        dma_iova_base: u64,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            pci_bus,
            hw_online,
            req_ring_slots,
            cmp_ring_slots,
            dma_iova_base,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; PVSCSI_INFO_WIRE_LEN] {
        let mut out = [0u8; PVSCSI_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6] = self.pci_bus;
        out[7] = self.hw_online;
        out[8..12].copy_from_slice(&self.req_ring_slots.to_le_bytes());
        out[12..16].copy_from_slice(&self.cmp_ring_slots.to_le_bytes());
        out[16..24].copy_from_slice(&self.dma_iova_base.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < PVSCSI_INFO_WIRE_LEN {
            return None;
        }
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            pci_bus: raw[6],
            hw_online: raw[7],
            req_ring_slots: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            cmp_ring_slots: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            dma_iova_base: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}

/// 16-byte wire payload transferred by `ioctl(fd, PVSCSI_IOC_INQUIRY_PROBE, &mut req)`
/// (`0xC010_5602`):
/// - `[0]`      `cdb_opcode: u8`       (non-zero SCSI CDB opcode, e.g. `0x12` = `INQUIRY`)
/// - `[1]`      `target_id: u8`        (SCSI target ID `< 16`)
/// - `[2..4]`   `reserved: u16`        (little-endian reserved alignment padding)
/// - `[4..8]`   `alloc_len: u32`       (little-endian allocation byte length in `1..=4096`)
/// - `[8..12]`  `out_host_status: u32` (little-endian `PVSCSI` host status, `0` = `BTSTAT_SUCCESS`)
/// - `[12..16]` `out_xfer_bytes: u32`  (little-endian DMA-transferred byte count, e.g. `36`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PvscsiRingProbeWire {
    pub cdb_opcode: u8,
    pub target_id: u8,
    pub reserved: u16,
    pub alloc_len: u32,
    pub out_host_status: u32,
    pub out_xfer_bytes: u32,
}

impl PvscsiRingProbeWire {
    pub const SIZE: usize = PVSCSI_RING_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            cdb_opcode: 0,
            target_id: 0,
            reserved: 0,
            alloc_len: 0,
            out_host_status: 0,
            out_xfer_bytes: 0,
        }
    }

    #[inline]
    pub const fn new(
        cdb_opcode: u8,
        target_id: u8,
        reserved: u16,
        alloc_len: u32,
        out_host_status: u32,
        out_xfer_bytes: u32,
    ) -> Self {
        Self {
            cdb_opcode,
            target_id,
            reserved,
            alloc_len,
            out_host_status,
            out_xfer_bytes,
        }
    }

    #[inline]
    pub const fn new_req(cdb_opcode: u8, target_id: u8, alloc_len: u32) -> Self {
        Self {
            cdb_opcode,
            target_id,
            reserved: 0,
            alloc_len,
            out_host_status: 0,
            out_xfer_bytes: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; PVSCSI_RING_PROBE_WIRE_LEN] {
        let mut out = [0u8; PVSCSI_RING_PROBE_WIRE_LEN];
        out[0] = self.cdb_opcode;
        out[1] = self.target_id;
        out[2..4].copy_from_slice(&self.reserved.to_le_bytes());
        out[4..8].copy_from_slice(&self.alloc_len.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_host_status.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_xfer_bytes.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < PVSCSI_RING_PROBE_WIRE_LEN {
            return None;
        }
        Some(Self {
            cdb_opcode: raw[0],
            target_id: raw[1],
            reserved: u16::from_le_bytes([raw[2], raw[3]]),
            alloc_len: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_host_status: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_xfer_bytes: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 250]`
/// (`kern.pci_pvscsi_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciPvscsiBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub req_ring_slots: u32,
    pub cmp_ring_slots: u32,
    pub dma_iova_base: u64,
    pub info_queries: u64,
    pub inquiry_probes: u64,
}

impl Default for PciPvscsiBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciPvscsiBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: PVSCSI_VTD_DOMAIN_ID,
            pci_bus: PVSCSI_SECONDARY_BUS_DEFAULT,
            req_ring_slots: PVSCSI_REQ_RING_SLOTS_DEFAULT,
            cmp_ring_slots: PVSCSI_CMP_RING_SLOTS_DEFAULT,
            dma_iova_base: PVSCSI_DMA_IOVA_BASE_DEFAULT,
            info_queries: 0,
            inquiry_probes: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} pci_bus={} req_slots={} cmp_slots={} info_queries={} inquiry_probes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.pci_bus,
            self.req_ring_slots,
            self.cmp_ring_slots,
            self.info_queries,
            self.inquiry_probes,
            seqlock_seq,
        )
    }
}
