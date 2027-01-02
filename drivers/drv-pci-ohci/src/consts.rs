#![forbid(unsafe_code)]

//! Stage M124 (`v23.4.0`) — Apple Inc. KeyLargo / Intrepid USB 1.1 OHCI Host Controller
//! (`-device pci-ohci,id=ohci0`, PCI `106b:003f`, Class `0x0c03` `prog_if = 0x10`),
//! Intel VT-d IOMMU Domain `25` (`IOVA = 0x4200_0000`), BAR0 `256B` OHCI Rev 1.0a MMIO
//! Register Map, 256B `OhciHccaWire` & 16B `OhciEdWire` / `OhciTdWire` Bus-Master DMA Ring
//! Codecs, and Lock-Free `OhciTelemetry` Snapshot.

#[path = "consts_p64.rs"]
mod consts_p64;
pub use self::consts_p64::*;
#[path = "consts_spec_w29.rs"]
pub mod consts_spec_w29;
pub use self::consts_spec_w29::*;

/// Apple Inc. PCI Vendor ID (`106b:003f`).
pub const OHCI_PCI_VENDOR_ID: u16 = 0x106B;

/// Apple KeyLargo / Intrepid USB 1.1 OHCI Host Controller PCI Device ID (`106b:003f`).
pub const OHCI_PCI_DEVICE_ID: u16 = 0x003F;

/// PCI Base Class Code for Serial Bus Controllers (`0x0C`).
pub const OHCI_PCI_CLASS: u8 = 0x0C;

/// PCI Subclass Code for USB Host Controllers (`0x03`).
pub const OHCI_PCI_SUBCLASS: u8 = 0x03;

/// PCI Programming Interface for USB 1.1 Open Host Controller Interface (`OHCI = 0x10`).
pub const OHCI_PCI_PROG_IF: u8 = 0x10;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-pci-ohci` (`Domain 25`).
pub const VTD_OHCI_DOMAIN_ID: u16 = 25;

/// 32-bit addressable Intel VT-d IOVA (`0x4200_0000 < 4 GiB`) mapped in Domain `25` so
/// 32-bit OHCI `HcHCCA` / `HcControlHeadED` registers address it natively via VT-d.
pub const OHCI_DMA_IOVA_BASE: u64 = 0x0000_0000_4200_0000;

/// Byte size of the 4 KiB `DmaCoherent` page mapped at `OHCI_DMA_IOVA_BASE`.
pub const OHCI_DMA_PAGE_BYTES: usize = 4096;

/// PCI BAR index (`BAR0`) exposing the `256B` OHCI 1.0a MMIO register aperture.
pub const OHCI_BAR0_INDEX: usize = 0;

/// Minimum required BAR0 MMIO aperture size (`256` bytes) for OHCI Rev 1.0a.
pub const OHCI_BAR0_MIN_BYTES: usize = 256;

// ---------------------------------------------------------------------------
// OHCI Rev 1.0a BAR0 MMIO Register Offsets & Bitmasks
// ---------------------------------------------------------------------------

/// BAR0 `0x00` (`RO u32`): `HcRevision` (`0x10` = OHCI Specification Release 1.0).
pub const OHCI_REG_REVISION: usize = 0x00;

/// Canonical OHCI Rev 1.0a low-byte revision code (`0x10`).
pub const OHCI_REVISION_1_0: u8 = 0x10;

/// BAR0 `0x04` (`RW u32`): `HcControl` (`HCFS`, `PLE`, `IE`, `CLE`, `BLE`).
pub const OHCI_REG_CONTROL: usize = 0x04;
pub const OHCI_CTRL_PLE: u32 = 0x04;
pub const OHCI_CTRL_IE: u32 = 0x08;
pub const OHCI_CTRL_CLE: u32 = 0x10;
pub const OHCI_CTRL_BLE: u32 = 0x20;
pub const OHCI_CTRL_HCFS_MASK: u32 = 0xC0;
pub const OHCI_CTRL_HCFS_RESET: u32 = 0x00;
pub const OHCI_CTRL_HCFS_RESUME: u32 = 0x40;
pub const OHCI_CTRL_HCFS_OPERATIONAL: u32 = 0x80;
pub const OHCI_CTRL_HCFS_SUSPEND: u32 = 0xC0;

/// BAR0 `0x08` (`RW u32`): `HcCommandStatus` (`HCR`, `CLF`, `BLF`).
pub const OHCI_REG_CMD_STATUS: usize = 0x08;
pub const OHCI_CMD_HCR: u32 = 0x01;
pub const OHCI_CMD_CLF: u32 = 0x02;
pub const OHCI_CMD_BLF: u32 = 0x04;

/// BAR0 `0x0C` (`RW1C u32`): `HcInterruptStatus` (`WDH`, `SF`, `RHSC`).
pub const OHCI_REG_INTR_STATUS: usize = 0x0C;
pub const OHCI_INTR_WDH: u32 = 0x02;
pub const OHCI_INTR_SF: u32 = 0x04;
pub const OHCI_INTR_RHSC: u32 = 0x40;
pub const OHCI_INTR_MIE: u32 = 0x8000_0000;

/// BAR0 `0x10` (`RW u32`): `HcInterruptEnable`.
pub const OHCI_REG_INTR_ENABLE: usize = 0x10;

/// BAR0 `0x14` (`RW u32`): `HcInterruptDisable`.
pub const OHCI_REG_INTR_DISABLE: usize = 0x14;

/// BAR0 `0x18` (`RW u32`): `HcHCCA` (`256B`-aligned 32-bit DMA base IOVA).
pub const OHCI_REG_HCCA: usize = 0x18;

/// BAR0 `0x1C` (`RO u32`): `HcPeriodCurrentED`.
pub const OHCI_REG_PERIOD_CURRENT_ED: usize = 0x1C;

/// BAR0 `0x20` (`RW u32`): `HcControlHeadED` (`16B`-aligned 32-bit DMA IOVA).
pub const OHCI_REG_CONTROL_HEAD_ED: usize = 0x20;

/// BAR0 `0x24` (`RW u32`): `HcControlCurrentED`.
pub const OHCI_REG_CONTROL_CURRENT_ED: usize = 0x24;

/// BAR0 `0x28` (`RW u32`): `HcBulkHeadED`.
pub const OHCI_REG_BULK_HEAD_ED: usize = 0x28;

/// BAR0 `0x2C` (`RW u32`): `HcBulkCurrentED`.
pub const OHCI_REG_BULK_CURRENT_ED: usize = 0x2C;

/// BAR0 `0x30` (`RO u32`): `HcDoneHead`.
pub const OHCI_REG_DONE_HEAD: usize = 0x30;

/// BAR0 `0x34` (`RW u32`): `HcFmInterval` (`0x2778_2EDF` standard 12,000-bit 1ms frame).
pub const OHCI_REG_FM_INTERVAL: usize = 0x34;
pub const OHCI_FM_INTERVAL_DEFAULT: u32 = 0x2778_2EDF;

/// BAR0 `0x38` (`RO u32`): `HcFmRemaining`.
pub const OHCI_REG_FM_REMAINING: usize = 0x38;

/// BAR0 `0x3C` (`RO u32`): `HcFmNumber` (16-bit USB 1ms frame counter).
pub const OHCI_REG_FM_NUMBER: usize = 0x3C;

/// BAR0 `0x40` (`RW u32`): `HcPeriodicStart` (`0x0000_2A2F` = 90% of 12,000-bit frame).
pub const OHCI_REG_PERIODIC_START: usize = 0x40;
pub const OHCI_PERIODIC_START_DEFAULT: u32 = 0x0000_2A2F;

/// BAR0 `0x44` (`RW u32`): `HcLSThreshold`.
pub const OHCI_REG_LS_THRESHOLD: usize = 0x44;

/// BAR0 `0x48` (`RO/RW u32`): `HcRhDescriptorA` (`NDP = desc_a & 0xFF`, `3` ports in QEMU `pci-ohci`).
pub const OHCI_REG_RH_DESC_A: usize = 0x48;
pub const OHCI_RHA_NDP_MASK: u32 = 0x0000_00FF;
pub const OHCI_DEFAULT_NUM_PORTS: u8 = 3;
pub const OHCI_MAX_PORTS: u8 = 8;

/// BAR0 `0x4C` (`RW u32`): `HcRhDescriptorB`.
pub const OHCI_REG_RH_DESC_B: usize = 0x4C;

/// BAR0 `0x50` (`RW u32`): `HcRhStatus` (`OHCI_RHS_LPSC = 0x0001_0000` SetGlobalPower).
pub const OHCI_REG_RH_STATUS: usize = 0x50;
pub const OHCI_RHS_LPSC: u32 = 0x0001_0000;

/// BAR0 `0x54 + 4 * port` (`RW u32`): `HcRhPortStatus[port]`.
pub const OHCI_REG_RH_PORT_STATUS0: usize = 0x54;
pub const OHCI_RHPS_CCS: u32 = 0x0000_0001;
pub const OHCI_RHPS_PES: u32 = 0x0000_0002;
pub const OHCI_RHPS_PSS: u32 = 0x0000_0004;
pub const OHCI_RHPS_POCI: u32 = 0x0000_0008;
pub const OHCI_RHPS_PRS: u32 = 0x0000_0010;
pub const OHCI_RHPS_PPS: u32 = 0x0000_0100;
pub const OHCI_RHPS_LSDA: u32 = 0x0000_0200;
pub const OHCI_RHPS_CSC: u32 = 0x0001_0000;
pub const OHCI_RHPS_PRSC: u32 = 0x0010_0000;

// ---------------------------------------------------------------------------
// 4 KiB VT-d Domain 25 DMA Page Layout (`0x4200_0000..0x4200_0FFF`) & Bounds
// ---------------------------------------------------------------------------

pub const OHCI_DMA_HCCA_OFFSET: usize = 0x000;
pub const OHCI_HCCA_BYTES: usize = 256;
pub const OHCI_HCCA_FRAME_NUM_OFFSET: usize = 0x80;
pub const OHCI_HCCA_DONE_HEAD_OFFSET: usize = 0x84;

pub const OHCI_DMA_CTRL_ED_OFFSET: usize = 0x100;
pub const OHCI_DMA_TD_SETUP_OFFSET: usize = 0x140;
pub const OHCI_DMA_TD_DATA_OFFSET: usize = 0x160;
pub const OHCI_DMA_TD_STATUS_OFFSET: usize = 0x180;
pub const OHCI_DMA_TD_TAIL_OFFSET: usize = 0x1A0;

pub const OHCI_DMA_SETUP_PKT_OFFSET: usize = 0x200;
pub const OHCI_DMA_DATA_BUF_OFFSET: usize = 0x208;
pub const OHCI_DMA_DATA_BUF_BYTES: usize = 64;
pub const USB_DEVICE_DESC_BYTES: usize = 18;

/// Bounded polling spin ceiling (`1024` iterations) for `OHCI_CMD_HCR` soft reset clear.
pub const OHCI_HCR_POLL_LIMIT: usize = 1024;

/// Bounded polling spin ceiling (`256` iterations) for Root Hub `OHCI_RHPS_PRS` port reset.
pub const OHCI_PORT_RESET_POLL_LIMIT: usize = 256;

/// Bounded polling spin ceiling (`4096` iterations) for `WDH` / Control `TD` completion.
pub const OHCI_XFER_POLL_LIMIT: usize = 4096;

/// Standard 8-byte USB 1.1 `GET_DESCRIPTOR(DEVICE, idx=0, len=18)` Setup packet.
pub const USB_SETUP_GET_DEVICE_DESC_18: [u8; 8] =
    [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, USB_DEVICE_DESC_BYTES as u8, 0x00];

// ---------------------------------------------------------------------------
// IORegistry Metadata Constants (`AppleUSBOHCI`)
// ---------------------------------------------------------------------------

pub const IOREG_OHCI_CLASS: &str = "AppleUSBOHCI";
pub const IOREG_OHCI_DRIVER_NAME: &str = "drv-pci-ohci";
pub const IOREG_OHCI_BUNDLE_ID: &str = "com.rxnu.driver.AppleUSBOHCI";
pub const IOREG_OHCI_TRANSPORT: &str = "PCIe-MMIO-DMA-OHCI";

/// 256-byte OHCI Rev 1.0a Host Controller Communications Area (`HCCA`, Section 4.4.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OhciHccaWire {
    pub intr_table: [u32; 32],
    pub frame_number: u16,
    pub pad1: u16,
    pub done_head: u32,
    pub reserved: [u8; 120],
}

impl Default for OhciHccaWire {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl OhciHccaWire {
    pub const SIZE: usize = OHCI_HCCA_BYTES;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            intr_table: [0u32; 32],
            frame_number: 0,
            pad1: 0,
            done_head: 0,
            reserved: [0u8; 120],
        }
    }

    pub fn encode(&self) -> [u8; OHCI_HCCA_BYTES] {
        let mut out = [0u8; OHCI_HCCA_BYTES];
        for (idx, &ptr) in self.intr_table.iter().enumerate() {
            let off = idx * 4;
            out[off..off + 4].copy_from_slice(&ptr.to_le_bytes());
        }
        out[0x80..0x82].copy_from_slice(&self.frame_number.to_le_bytes());
        out[0x82..0x84].copy_from_slice(&self.pad1.to_le_bytes());
        out[0x84..0x88].copy_from_slice(&self.done_head.to_le_bytes());
        out[0x88..0x100].copy_from_slice(&self.reserved);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut intr_table = [0u32; 32];
        for (idx, slot) in intr_table.iter_mut().enumerate() {
            let off = idx * 4;
            *slot = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        }
        let mut reserved = [0u8; 120];
        reserved.copy_from_slice(&raw[0x88..0x100]);
        Some(Self {
            intr_table,
            frame_number: u16::from_le_bytes([raw[0x80], raw[0x81]]),
            pad1: u16::from_le_bytes([raw[0x82], raw[0x83]]),
            done_head: u32::from_le_bytes([raw[0x84], raw[0x85], raw[0x86], raw[0x87]]),
            reserved,
        })
    }
}
