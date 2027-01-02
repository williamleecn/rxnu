#![forbid(unsafe_code)]

//! Stage M149 (`v28.4.0`) — Intel ICH9 Secondary High-Speed USB 2.0 Host Controller
//! `ich9-usb-ehci2` (`-device ich9-usb-ehci2,id=ehci1`, PCI `8086:293c`, Class `0x0C03`,
//! ProgIF `0x20`), BAR0 `4 KiB` (`0x1000`) 32-bit MMIO Register Map, `4 KiB` `PERIODICLISTBASE`
//! 1024-Slot Periodic Frame List, `32B` `Ehci2QtdWire`, `48B` `Ehci2QhWire`, and `64B`
//! `Ehci2ItdWire` Bus-Master DMA Codecs under Intel VT-d Domain `30` (`IOVA = 0x4700_0000`),
//! and Lock-Free `Ehci2Telemetry` Snapshot.

/// Intel Corporation PCI Vendor ID (`8086:293c`).
pub const EHCI2_PCI_VENDOR_ID: u16 = 0x8086;

/// Intel 82801I (ICH9 Family) USB2 Enhanced Host Controller #2 PCI Device ID (`8086:293c`).
pub const EHCI2_PCI_DEVICE_ID: u16 = 0x293C;

/// Intel ICH9 Primary USB2 Enhanced Host Controller #1 PCI Device ID (`8086:293a`, non-match guard).
pub const EHCI1_PRIMARY_PCI_DEVICE_ID: u16 = 0x293A;

/// PCI Base Class Code for Serial Bus Controllers (`0x0C`).
pub const EHCI2_PCI_CLASS: u8 = 0x0C;

/// PCI Subclass Code for USB Host Controllers (`0x03`).
pub const EHCI2_PCI_SUBCLASS: u8 = 0x03;

/// PCI Programming Interface for USB 2.0 Enhanced Host Controller Interface (`0x20`).
pub const EHCI2_PCI_PROG_IF: u8 = 0x20;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-pci-ehci2` (`Domain 30`).
pub const VTD_EHCI2_DOMAIN_ID: u16 = 30;

/// 32-bit addressable Intel VT-d Base IOVA (`0x4700_0000 < 4 GiB`) mapped in Domain `30`.
pub const EHCI2_DMA_IOVA_BASE: u64 = 0x0000_0000_4700_0000;

/// Byte size of a single 4 KiB `DmaCoherent` page.
pub const EHCI2_DMA_PAGE_BYTES: usize = 4096;

/// Number of 4 KiB DMA pages allocated in VT-d Domain `30` (`16 KiB` total).
pub const EHCI2_DMA_PAGE_COUNT: usize = 4;

/// Total DMA region byte size (`16 KiB` = `4 * 4096`).
pub const EHCI2_DMA_TOTAL_BYTES: usize = EHCI2_DMA_PAGE_BYTES * EHCI2_DMA_PAGE_COUNT;

/// Number of 32-bit frame link pointers in the `4 KiB` `PERIODICLISTBASE` table (`1024` slots).
pub const EHCI2_PERIODIC_FRAME_COUNT: usize = 1024;

/// Periodic Frame List / Horizontal Link Terminate bit (`T = 1`).
pub const FL_T_BIT: u32 = 1;

/// Periodic Frame List Link Type: Isochronous Transfer Descriptor (`iTD = 0b00 << 1`).
pub const FL_TYPE_ITD: u32 = 0b00 << 1;

/// Periodic Frame List Link Type: Queue Head (`QH = 0b01 << 1`).
pub const FL_TYPE_QH: u32 = 0b01 << 1;

/// Periodic Frame List Link Type: Split Transaction Isochronous TD (`siTD = 0b10 << 1`).
pub const FL_TYPE_SITD: u32 = 0b10 << 1;

/// Periodic Frame List Link Type: Frame Span Traversal Node (`FSTN = 0b11 << 1`).
pub const FL_TYPE_FSTN: u32 = 0b11 << 1;

/// 32-byte alignment address mask for EHCI Frame List, `QH`, and `iTD` link pointers.
pub const FL_ADDR_MASK: u32 = 0xFFFF_FFE0;

/// PCI BAR index (`BAR0`) exposing the EHCI 1.0 MMIO register aperture.
pub const EHCI2_BAR0_INDEX: usize = 0;

/// Minimum required BAR0 MMIO aperture size (`0x100` = `256` bytes).
pub const EHCI2_BAR0_MIN_BYTES: usize = 0x100;

/// QEMU `ich9-usb-ehci2` BAR0 MMIO aperture size (`0x1000` = `4 KiB`).
pub const EHCI2_BAR0_QEMU_BYTES: usize = 0x1000;

// EHCI 1.0 Capability Registers (`BAR0 + 0x00`)

/// Capability Register `0x00` (`RO u32`): `CAPLENGTH` (`bits 7:0`) and `HCIVERSION` (`bits 31:16`).
pub const EHCI2_CAP_CAPLENGTH_HCIVER: usize = 0x00;
pub const EHCI2_DEFAULT_CAPLENGTH: u8 = 0x20;
pub const EHCI2_HCI_VERSION_1_0: u16 = 0x0100;

/// Capability Register `0x04` (`RO u32`): `HCSPARAMS` Structural Parameters (`N_PORTS = val & 0x0F`).
pub const EHCI2_CAP_HCSPARAMS: usize = 0x04;
pub const EHCI2_HCS_N_PORTS_MASK: u32 = 0x0000_000F;
pub const EHCI2_HCS_PPC: u32 = 0x0000_0010;
pub const EHCI2_DEFAULT_NUM_PORTS: u8 = 6;
pub const EHCI2_MAX_PORTS: u8 = 15;

/// Capability Register `0x08` (`RO u32`): `HCCPARAMS` Capability Parameters.
pub const EHCI2_CAP_HCCPARAMS: usize = 0x08;

// EHCI 1.0 Operational Registers (`BAR0 + cap_len`)

/// Operational `+0x00` (`RW u32`): `USBCMD` USB Command Register.
pub const EHCI2_OP_USBCMD: usize = 0x00;
pub const EHCI2_CMD_RS: u32 = 0x0000_0001;
pub const EHCI2_CMD_HCRESET: u32 = 0x0000_0002;
pub const EHCI2_CMD_FLS_1024: u32 = 0x0000_0000;
pub const EHCI2_CMD_PSE: u32 = 0x0000_0010;
pub const EHCI2_CMD_ASE: u32 = 0x0000_0020;
pub const EHCI2_CMD_IAAD: u32 = 0x0000_0040;
pub const EHCI2_CMD_ITC_1MF: u32 = 0x0001_0000;

/// Operational `+0x04` (`R/WC u32`): `USBSTS` USB Status Register.
pub const EHCI2_OP_USBSTS: usize = 0x04;
pub const EHCI2_STS_USBINT: u32 = 0x0000_0001;
pub const EHCI2_STS_USBERRINT: u32 = 0x0000_0002;
pub const EHCI2_STS_PCD: u32 = 0x0000_0004;
pub const EHCI2_STS_FLR: u32 = 0x0000_0008;
pub const EHCI2_STS_HSE: u32 = 0x0000_0010;
pub const EHCI2_STS_IAA: u32 = 0x0000_0020;
pub const EHCI2_STS_W1C_MASK: u32 = 0x0000_003F;
pub const EHCI2_STS_HCHALTED: u32 = 0x0000_1000;
pub const EHCI2_STS_PSS: u32 = 0x0000_4000;
pub const EHCI2_STS_ASS: u32 = 0x0000_8000;

/// Operational `+0x08` (`RW u32`): `USBINTR` USB Interrupt Enable Register.
pub const EHCI2_OP_USBINTR: usize = 0x08;

/// Operational `+0x0C` (`RW u32`): `FRINDEX` USB Microframe Index (`14-bit`).
pub const EHCI2_OP_FRINDEX: usize = 0x0C;
pub const EHCI2_FRINDEX_MASK: u32 = 0x0000_3FFF;

/// Operational `+0x10` (`RW u32`): `CTRLDSSEGMENT` 4G Segment Selector (`0` for `< 4 GiB` IOVA).
pub const EHCI2_OP_CTRLDSSEGMENT: usize = 0x10;

/// Operational `+0x14` (`RW u32`): `PERIODICLISTBASE` 4 KiB-aligned Periodic Frame List Base.
pub const EHCI2_OP_PERIODICLISTBASE: usize = 0x14;
pub const EHCI2_PERIODICLISTBASE_MASK: u32 = 0xFFFF_F000;

/// Operational `+0x18` (`RW u32`): `ASYNCLISTADDR` 32B-aligned Asynchronous List Address.
pub const EHCI2_OP_ASYNCLISTADDR: usize = 0x18;

/// Operational `+0x40` (`RW u32`): `CONFIGFLAG` Configure Flag (`1` routes companion ports to EHCI2).
pub const EHCI2_OP_CONFIGFLAG: usize = 0x40;
pub const EHCI2_CF_ROUTE_EHCI: u32 = 0x0000_0001;

/// Operational `+0x44 + 4 * port` (`RW u32`): `PORTSC[port]` Port Status and Control Register.
pub const EHCI2_OP_PORTSC0: usize = 0x44;
pub const EHCI2_PORTSC_CCS: u32 = 0x0000_0001;
pub const EHCI2_PORTSC_CSC: u32 = 0x0000_0002;
pub const EHCI2_PORTSC_PE: u32 = 0x0000_0004;
pub const EHCI2_PORTSC_PEC: u32 = 0x0000_0008;
pub const EHCI2_PORTSC_OCC: u32 = 0x0000_0020;
pub const EHCI2_PORTSC_PR: u32 = 0x0000_0100;
pub const EHCI2_PORTSC_PP: u32 = 0x0000_1000;
pub const EHCI2_PORTSC_OWNER: u32 = 0x0000_2000;
pub const EHCI2_PORTSC_W1C_MASK: u32 = EHCI2_PORTSC_CSC | EHCI2_PORTSC_PEC | EHCI2_PORTSC_OCC;

/// Bounded polling spin ceiling (`1024` iterations) for `EHCI2_CMD_HCRESET` self-clear.
pub const EHCI2_HCRESET_POLL_LIMIT: usize = 1024;

// 16 KiB (`4` Pages) VT-d Domain 30 DMA Layout (`0x4700_0000..0x4700_3FFF`)

pub const EHCI2_DMA_PAGE_PERIODIC_LIST: usize = 0;
pub const EHCI2_DMA_PAGE_DESCRIPTORS: usize = 1;
pub const EHCI2_DMA_PAGE_HID_BUFS: usize = 2;
pub const EHCI2_DMA_PAGE_ISOCH_BUF: usize = 3;

/// Page 1 (`+0x1000`) descriptor offsets (`32B`-aligned).
pub const EHCI2_DESC_ASYNC_HEAD_QH_OFF: usize = 0x000;
pub const EHCI2_DESC_INTR_MOUSE_QH_OFF: usize = 0x040;
pub const EHCI2_DESC_INTR_KBD_QH_OFF: usize = 0x080;
pub const EHCI2_DESC_INTR_MOUSE_QTD_OFF: usize = 0x100;
pub const EHCI2_DESC_INTR_KBD_QTD_OFF: usize = 0x120;
pub const EHCI2_DESC_ISOCH_ITD_OFF: usize = 0x140;

/// Page 2 (`+0x2000`) HID interrupt report payload offsets and Page 3 (`+0x3000`) isoch offset.
pub const EHCI2_HID_MOUSE_BUF_OFF: usize = 0x000;
pub const EHCI2_HID_KBD_BUF_OFF: usize = 0x040;
pub const EHCI2_HID_REPORT_MAX_BYTES: u16 = 8;
pub const EHCI2_ISOCH_BUF_OFF: usize = 0x000;
pub const EHCI2_ISOCH_DEFAULT_PKT_BYTES: u16 = 192;

// IORegistry Metadata Constants (`AppleUSBEHCIPCI2`)

pub const IOREG_EHCI2_CLASS: &str = "AppleUSBEHCIPCI2";
pub const IOREG_EHCI2_DRIVER_NAME: &str = "drv-pci-ehci2";
pub const IOREG_EHCI2_BUNDLE_ID: &str = "com.rxnu.driver.AppleUSBEHCIPCI2";
pub const IOREG_EHCI2_TRANSPORT: &str = "PCIe-MMIO-DMA-EHCI2";


#[path = "consts_wire_p64.rs"]
mod consts_wire_p64;
pub use consts_wire_p64::*;
#[path = "consts_spec_w29.rs"]
pub mod consts_spec_w29;
pub use self::consts_spec_w29::*;
