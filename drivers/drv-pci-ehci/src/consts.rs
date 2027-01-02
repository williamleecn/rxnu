#![forbid(unsafe_code)]

//! Stage M129 (`v24.4.0`) — Intel Corporation 82801I (ICH9 Family) USB 2.0 EHCI High-Speed
//! (`480 Mb/s`) Host Controller (`-device ich9-usb-ehci1,id=ehci0`, PCI `8086:293a`,
//! Class `0x0c03` `prog_if = 0x20`), Intel VT-d IOMMU Domain `26` (`IOVA = 0x4300_0000`),
//! BAR0 `4 KiB` EHCI 1.0 Capability & Operational MMIO Register Map, `48B` `EhciQhWire` &
//! `32B` `EhciQtdWire` Asynchronous Schedule Bus-Master DMA Ring Codecs, and Lock-Free
//! `EhciTelemetry` Snapshot.

/// Intel Corporation PCI Vendor ID (`8086:293a`).
pub const EHCI_PCI_VENDOR_ID: u16 = 0x8086;

/// Intel 82801I (ICH9 Family) USB2 EHCI Controller #1 PCI Device ID (`8086:293a`).
pub const EHCI_PCI_DEVICE_ID: u16 = 0x293A;

/// PCI Base Class Code for Serial Bus Controllers (`0x0C`).
pub const EHCI_PCI_CLASS: u8 = 0x0C;

/// PCI Subclass Code for USB Host Controllers (`0x03`).
pub const EHCI_PCI_SUBCLASS: u8 = 0x03;

/// PCI Programming Interface for USB 2.0 Enhanced Host Controller Interface (`EHCI = 0x20`).
pub const EHCI_PCI_PROG_IF: u8 = 0x20;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-pci-ehci` (`Domain 26`).
pub const VTD_EHCI_DOMAIN_ID: u16 = 26;

/// 32-bit addressable Intel VT-d IOVA (`0x4300_0000 < 4 GiB`) mapped in Domain `26` so
/// 32-bit EHCI `ASYNCLISTADDR` / `PERIODICLISTBASE` registers address it natively via VT-d.
pub const EHCI_DMA_IOVA_BASE: u64 = 0x0000_0000_4300_0000;

/// Byte size of the 4 KiB `DmaCoherent` page mapped at `EHCI_DMA_IOVA_BASE`.
pub const EHCI_DMA_PAGE_BYTES: usize = 4096;

/// PCI BAR index (`BAR0`) exposing the EHCI 1.0 MMIO register aperture.
pub const EHCI_BAR0_INDEX: usize = 0;

/// Minimum required BAR0 MMIO aperture size (`0x400` = `1024` bytes; QEMU `ich9-usb-ehci1` is `4 KiB`).
pub const EHCI_BAR0_MIN_BYTES: usize = 0x400;

/// QEMU `ich9-usb-ehci1` BAR0 MMIO aperture size (`0x1000` = `4 KiB`).
pub const EHCI_BAR0_QEMU_BYTES: usize = 0x1000;

// ---------------------------------------------------------------------------
// EHCI 1.0 Capability Registers (`BAR0 + 0x00`)
// ---------------------------------------------------------------------------

/// Capability Register `0x00` (`RO u32`): `CAPLENGTH` (`bits 7:0`, typically `0x20`) and
/// `HCIVERSION` (`bits 31:16`, `0x0100` = EHCI 1.0).
pub const EHCI_CAP_CAPLENGTH_HCIVER: usize = 0x00;

/// Typical QEMU `ich9-usb-ehci1` Operational register base offset (`CAPLENGTH = 0x20`).
pub const EHCI_DEFAULT_CAPLENGTH: u8 = 0x20;

/// Canonical EHCI 1.0 Interface Version Number (`0x0100`).
pub const EHCI_HCI_VERSION_1_0: u16 = 0x0100;

/// Capability Register `0x04` (`RO u32`): `HCSPARAMS` Structural Parameters (`N_PORTS = val & 0x0F`).
pub const EHCI_CAP_HCSPARAMS: usize = 0x04;
pub const EHCI_HCS_N_PORTS_MASK: u32 = 0x0000_000F;
pub const EHCI_HCS_PPC: u32 = 0x0000_0010;
pub const EHCI_DEFAULT_NUM_PORTS: u8 = 6;
pub const EHCI_MAX_PORTS: u8 = 8;

/// Capability Register `0x08` (`RO u32`): `HCCPARAMS` Capability Parameters.
pub const EHCI_CAP_HCCPARAMS: usize = 0x08;

// ---------------------------------------------------------------------------
// EHCI 1.0 Operational Registers (`BAR0 + cap_len`)
// ---------------------------------------------------------------------------

/// Operational `+0x00` (`RW u32`): `USBCMD` USB Command Register.
pub const EHCI_OP_USBCMD: usize = 0x00;
pub const EHCI_CMD_RS: u32 = 0x0000_0001;
pub const EHCI_CMD_HCRESET: u32 = 0x0000_0002;
pub const EHCI_CMD_PSE: u32 = 0x0000_0010;
pub const EHCI_CMD_ASE: u32 = 0x0000_0020;
pub const EHCI_CMD_IAAD: u32 = 0x0000_0040;
pub const EHCI_CMD_ITC_1MF: u32 = 0x0001_0000;

/// Operational `+0x04` (`R/WC u32`): `USBSTS` USB Status Register.
pub const EHCI_OP_USBSTS: usize = 0x04;
pub const EHCI_STS_USBINT: u32 = 0x0000_0001;
pub const EHCI_STS_USBERRINT: u32 = 0x0000_0002;
pub const EHCI_STS_PCD: u32 = 0x0000_0004;
pub const EHCI_STS_FLR: u32 = 0x0000_0008;
pub const EHCI_STS_HSE: u32 = 0x0000_0010;
pub const EHCI_STS_IAA: u32 = 0x0000_0020;
pub const EHCI_STS_W1C_MASK: u32 = 0x0000_003F;
pub const EHCI_STS_HCHALTED: u32 = 0x0000_1000;
pub const EHCI_STS_ASS: u32 = 0x0000_8000;

/// Operational `+0x08` (`RW u32`): `USBINTR` USB Interrupt Enable Register.
pub const EHCI_OP_USBINTR: usize = 0x08;

/// Operational `+0x0C` (`RW u32`): `FRINDEX` USB Microframe Index (`125 us` microframes, `14-bit`).
pub const EHCI_OP_FRINDEX: usize = 0x0C;
pub const EHCI_FRINDEX_MASK: u32 = 0x0000_3FFF;

/// Operational `+0x10` (`RW u32`): `CTRLDSSEGMENT` 4G Segment Selector (`0` for `< 4 GiB` VT-d IOVA).
pub const EHCI_OP_CTRLDSSEGMENT: usize = 0x10;

/// Operational `+0x14` (`RW u32`): `PERIODICLISTBASE` Frame List Base Address.
pub const EHCI_OP_PERIODICLISTBASE: usize = 0x14;

/// Operational `+0x18` (`RW u32`): `ASYNCLISTADDR` Current Asynchronous List Address (`32B`-aligned).
pub const EHCI_OP_ASYNCLISTADDR: usize = 0x18;

/// Operational `+0x40` (`RW u32`): `CONFIGFLAG` Configure Flag Register (`1` routes ports to EHCI).
pub const EHCI_OP_CONFIGFLAG: usize = 0x40;
pub const EHCI_CF_ROUTE_EHCI: u32 = 0x0000_0001;

/// Operational `+0x44 + 4 * port` (`RW u32`): `PORTSC[port]` Port Status and Control Register.
pub const EHCI_OP_PORTSC0: usize = 0x44;
pub const EHCI_PORTSC_CCS: u32 = 0x0000_0001;
pub const EHCI_PORTSC_CSC: u32 = 0x0000_0002;
pub const EHCI_PORTSC_PE: u32 = 0x0000_0004;
pub const EHCI_PORTSC_PEC: u32 = 0x0000_0008;
pub const EHCI_PORTSC_OCC: u32 = 0x0000_0020;
pub const EHCI_PORTSC_PR: u32 = 0x0000_0100;
pub const EHCI_PORTSC_PP: u32 = 0x0000_1000;
pub const EHCI_PORTSC_OWNER: u32 = 0x0000_2000;
pub const EHCI_PORTSC_W1C_MASK: u32 = EHCI_PORTSC_CSC | EHCI_PORTSC_PEC | EHCI_PORTSC_OCC;

// ---------------------------------------------------------------------------
// 4 KiB VT-d Domain 26 DMA Page Layout (`0x4300_0000..0x4300_0FFF`) & Bounds
// ---------------------------------------------------------------------------

/// `0x000..0x030`: Circular Reclamation Head `EhciQhWire` (`48B`, `32B`-aligned at `0x4300_0000`).
pub const EHCI_DMA_HEAD_QH_OFFSET: usize = 0x000;

/// `0x040..0x070`: Control EP0 Transfer `EhciQhWire` (`48B`, `32B`-aligned at `0x4300_0040`).
pub const EHCI_DMA_CTRL_QH_OFFSET: usize = 0x040;

/// `0x100..0x160`: Three `32B`-aligned `EhciQtdWire` descriptors (`SETUP`, `DATA IN`, `STATUS OUT`).
pub const EHCI_DMA_QTD_SETUP_OFFSET: usize = 0x100;
pub const EHCI_DMA_QTD_DATA_OFFSET: usize = 0x120;
pub const EHCI_DMA_QTD_STATUS_OFFSET: usize = 0x140;

/// `0x200..0x280`: 8-byte USB Setup packet (`0x200`) and 64-byte DMA data payload buffer (`0x240`).
pub const EHCI_DMA_SETUP_PKT_OFFSET: usize = 0x200;
pub const EHCI_DMA_DATA_BUF_OFFSET: usize = 0x240;
pub const EHCI_DMA_DATA_BUF_BYTES: usize = 64;
pub const USB_DEVICE_DESC_BYTES: usize = 18;

/// Bounded polling spin ceiling (`1024` iterations) for `EHCI_CMD_HCRESET` self-clear.
pub const EHCI_HCRESET_POLL_LIMIT: usize = 1024;

/// Bounded polling spin ceiling (`256` iterations) for Root Hub `EHCI_PORTSC_PR` port reset clear.
pub const EHCI_PORT_RESET_POLL_LIMIT: usize = 256;

/// Bounded polling spin ceiling (`4096` iterations) for Asynchronous Schedule `qTD` completion.
pub const EHCI_XFER_POLL_LIMIT: usize = 4096;

/// Standard 8-byte USB 2.0 `GET_DESCRIPTOR(DEVICE, idx=0, len=18)` Setup packet.
pub const USB_SETUP_GET_DEVICE_DESC_18: [u8; 8] =
    [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, USB_DEVICE_DESC_BYTES as u8, 0x00];

// ---------------------------------------------------------------------------
// IORegistry Metadata Constants (`AppleUSBEHCI`)
// ---------------------------------------------------------------------------

pub const IOREG_EHCI_CLASS: &str = "AppleUSBEHCI";
pub const IOREG_EHCI_DRIVER_NAME: &str = "drv-pci-ehci";
pub const IOREG_EHCI_BUNDLE_ID: &str = "com.rxnu.driver.AppleUSBEHCI";
pub const IOREG_EHCI_TRANSPORT: &str = "PCIe-MMIO-DMA-EHCI";

// ---------------------------------------------------------------------------
// EHCI 1.0 Wire Codecs: `EhciQtdWire` (32B) and `EhciQhWire` (48B)
// ---------------------------------------------------------------------------

pub const EHCI_QTD_TERMINATE: u32 = 1;
pub const EHCI_QTD_ADDR_MASK: u32 = 0xFFFF_FFE0;

pub const EHCI_QTD_STATUS_ACTIVE: u32 = 0x80;
pub const EHCI_QTD_STATUS_HALTED: u32 = 0x40;
pub const EHCI_QTD_STATUS_ERR_MASK: u32 = 0x7C;

pub const EHCI_QTD_PID_OUT: u32 = 0;
pub const EHCI_QTD_PID_IN: u32 = 1;
pub const EHCI_QTD_PID_SETUP: u32 = 2;
pub const EHCI_QTD_PID_SHIFT: u32 = 8;

pub const EHCI_QTD_CERR_3: u32 = 3 << 10;
pub const EHCI_QTD_IOC: u32 = 1 << 15;
pub const EHCI_QTD_TOTAL_BYTES_SHIFT: u32 = 16;
pub const EHCI_QTD_TOGGLE_DATA1: u32 = 1 << 31;

#[path = "consts_p65.rs"]
mod consts_p65;
pub use self::consts_p65::*;
#[path = "consts_spec_w29.rs"]
pub mod consts_spec_w29;
pub use self::consts_spec_w29::*;
