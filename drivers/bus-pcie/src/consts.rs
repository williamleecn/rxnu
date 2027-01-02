//! PCIe ECAM configuration space register offsets, capability IDs, and Apple `IOPCIFamily`
//! `assigned-addresses` Open Firmware cell encoding constants.

/// Standard PCI Capability IDs (PCI Local Bus 3.0 / PCIe Base 5.0).
pub const PCI_CAP_ID_PM: u8 = 0x01;
pub const PCI_CAP_ID_AGP: u8 = 0x02;
pub const PCI_CAP_ID_VPD: u8 = 0x03;
pub const PCI_CAP_ID_SLOTID: u8 = 0x04;
pub const PCI_CAP_ID_MSI: u8 = 0x05;
pub const PCI_CAP_ID_CHSWP: u8 = 0x06;
pub const PCI_CAP_ID_PCIX: u8 = 0x07;
pub const PCI_CAP_ID_HT: u8 = 0x08;
pub const PCI_CAP_ID_VENDOR_VIRTIO: u8 = 0x09;
pub const PCI_CAP_ID_VNDR: u8 = 0x09;
pub const PCI_CAP_ID_DBG: u8 = 0x0A;
pub const PCI_CAP_ID_CCRC: u8 = 0x0B;
pub const PCI_CAP_ID_SHPC: u8 = 0x0C;
pub const PCI_CAP_ID_SSVID: u8 = 0x0D;
pub const PCI_CAP_ID_AGP3: u8 = 0x0E;
pub const PCI_CAP_ID_SECDEV: u8 = 0x0F;
pub const PCI_CAP_ID_EXP: u8 = 0x10;
pub const PCI_CAP_ID_MSIX: u8 = 0x11;
pub const PCI_CAP_ID_SATA: u8 = 0x12;
pub const PCI_CAP_ID_AF: u8 = 0x13;
pub const PCI_CAP_ID_EA: u8 = 0x14;
pub const PCI_CAP_ID_FPB: u8 = 0x15;

/// PCIe Extended Capability IDs (PCIe Base 5.0 Section 7.6 / 7.9).
pub const PCIE_EXT_CAP_ID_ERR: u16 = 0x0001;
pub const PCIE_EXT_CAP_ID_AER: u16 = 0x0001;
pub const PCIE_EXT_CAP_ID_VC: u16 = 0x0002;
pub const PCIE_EXT_CAP_ID_DSN: u16 = 0x0003;
pub const PCIE_EXT_CAP_ID_PWR: u16 = 0x0004;
pub const PCIE_EXT_CAP_ID_RCLD: u16 = 0x0005;
pub const PCIE_EXT_CAP_ID_RCILC: u16 = 0x0006;
pub const PCIE_EXT_CAP_ID_RCEC: u16 = 0x0007;
pub const PCIE_EXT_CAP_ID_MFVC: u16 = 0x0008;
pub const PCIE_EXT_CAP_ID_VC9: u16 = 0x0009;
pub const PCIE_EXT_CAP_ID_RCRB: u16 = 0x000A;
pub const PCIE_EXT_CAP_ID_VNDR: u16 = 0x000B;
pub const PCIE_EXT_CAP_ID_ACS: u16 = 0x000D;
pub const PCIE_EXT_CAP_ID_ARI: u16 = 0x000E;
pub const PCIE_EXT_CAP_ID_ATS: u16 = 0x000F;
pub const PCIE_EXT_CAP_ID_SRIOV: u16 = 0x0010;
pub const PCIE_EXT_CAP_ID_MRIOV: u16 = 0x0011;
pub const PCIE_EXT_CAP_ID_MCAST: u16 = 0x0012;
pub const PCIE_EXT_CAP_ID_PRI: u16 = 0x0013;
pub const PCIE_EXT_CAP_ID_REBAR: u16 = 0x0015;
pub const PCIE_EXT_CAP_ID_DPA: u16 = 0x0016;
pub const PCIE_EXT_CAP_ID_TPH: u16 = 0x0017;
pub const PCIE_EXT_CAP_ID_LTR: u16 = 0x0018;
pub const PCIE_EXT_CAP_ID_SECPCI: u16 = 0x0019;
pub const PCIE_EXT_CAP_ID_PMUX: u16 = 0x001A;
pub const PCIE_EXT_CAP_ID_PASID: u16 = 0x001B;
pub const PCIE_EXT_CAP_ID_LNR: u16 = 0x001C;
pub const PCIE_EXT_CAP_ID_DPC: u16 = 0x001D;
pub const PCIE_EXT_CAP_ID_L1SS: u16 = 0x001E;
pub const PCIE_EXT_CAP_ID_PTM: u16 = 0x001F;
pub const PCIE_EXT_CAP_ID_DVSEC: u16 = 0x0023;
pub const PCIE_EXT_CAP_ID_DOE: u16 = 0x002E;

pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// Standard PCI Type 0 configuration header offsets.
pub const PCI_CFG_VENDOR_ID: usize = 0x00;
pub const PCI_CFG_DEVICE_ID: usize = 0x02;
pub const PCI_CFG_COMMAND: usize = 0x04;
pub const PCI_CFG_STATUS: usize = 0x06;
pub const PCI_CFG_CLASS_REV: usize = 0x08;
pub const PCI_CFG_REVISION_ID: usize = 0x08;
pub const PCI_CFG_PROG_IF: usize = 0x09;
pub const PCI_CFG_SUBCLASS: usize = 0x0A;
pub const PCI_CFG_CLASS_CODE: usize = 0x0B;
pub const PCI_CFG_CACHE_LINE_SIZE: usize = 0x0C;
pub const PCI_CFG_LATENCY_TIMER: usize = 0x0D;
pub const PCI_CFG_HEADER_TYPE: usize = 0x0E;
pub const PCI_CFG_BIST: usize = 0x0F;
pub const PCI_CFG_BAR0: usize = 0x10;
pub const PCI_CFG_BAR1: usize = 0x14;
pub const PCI_CFG_BAR2: usize = 0x18;
pub const PCI_CFG_BAR3: usize = 0x1C;
pub const PCI_CFG_BAR4: usize = 0x20;
pub const PCI_CFG_BAR5: usize = 0x24;
pub const PCI_CFG_CARDBUS_CIS: usize = 0x28;
pub const PCI_CFG_SUBSYS_VENDOR_ID: usize = 0x2C;
pub const PCI_CFG_SUBSYS_ID: usize = 0x2E;
pub const PCI_CFG_EXPANSION_ROM: usize = 0x30;
pub const PCI_CFG_CAP_PTR: usize = 0x34;
pub const PCI_CFG_INTERRUPT_LINE: usize = 0x3C;
pub const PCI_CFG_INTERRUPT_PIN: usize = 0x3D;
pub const PCI_CFG_MIN_GRANT: usize = 0x3E;
pub const PCI_CFG_MAX_LATENCY: usize = 0x3F;
pub const PCI_EXT_CFG_BASE: usize = 0x100;
pub const PCI_EXT_CFG_SIZE: usize = 0x1000;

/// PCI Header Type field values (`PCI_CFG_HEADER_TYPE`).
pub const PCI_HEADER_TYPE_MASK: u8 = 0x7F;
pub const PCI_HEADER_TYPE_NORMAL: u8 = 0x00;
pub const PCI_HEADER_TYPE_BRIDGE: u8 = 0x01;
pub const PCI_HEADER_TYPE_CARDBUS: u8 = 0x02;
pub const PCI_HEADER_MULTI_FUNC: u8 = 0x80;

/// PCI Command register control bits.
pub const PCI_CMD_IO_SPACE: u16 = 1 << 0;
pub const PCI_CMD_MEM_SPACE: u32 = 1 << 1;
pub const PCI_CMD_BUS_MASTER: u32 = 1 << 2;
pub const PCI_CMD_SPECIAL_CYCLES: u16 = 1 << 3;
pub const PCI_CMD_MWI_ENABLE: u16 = 1 << 4;
pub const PCI_CMD_VGA_PALETTE_SNOOP: u16 = 1 << 5;
pub const PCI_CMD_PARITY_ERR: u16 = 1 << 6;
pub const PCI_CMD_SERR: u16 = 1 << 8;
pub const PCI_CMD_FAST_B2B: u16 = 1 << 9;
pub const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;

/// PCI Status register bits.
pub const PCI_STATUS_INTERRUPT: u16 = 1 << 3;
pub const PCI_STATUS_CAP_LIST: u16 = 1 << 4;
pub const PCI_STATUS_66MHZ: u16 = 1 << 5;
pub const PCI_STATUS_FAST_B2B: u16 = 1 << 7;
pub const PCI_STATUS_MASTER_DATA_PARITY: u16 = 1 << 8;
pub const PCI_STATUS_DEVSEL_MASK: u16 = 0x3 << 9;
pub const PCI_STATUS_SIG_TARGET_ABORT: u16 = 1 << 11;
pub const PCI_STATUS_REC_TARGET_ABORT: u16 = 1 << 12;
pub const PCI_STATUS_REC_MASTER_ABORT: u16 = 1 << 13;
pub const PCI_STATUS_SIG_SYSTEM_ERR: u16 = 1 << 14;
pub const PCI_STATUS_DETECTED_PARITY: u16 = 1 << 15;

/// Apple `IOPCIFamily` / IEEE 1275 5-cell (`20-byte`) `assigned-addresses` `phys.hi` bitfields.
pub const APPLE_PCI_ASSIGNED_ENTRY_BYTES: usize = 20;
pub const APPLE_PCI_ADDR_NON_RELOCATABLE: u32 = 0x8000_0000;
pub const APPLE_PCI_ADDR_PREFETCHABLE: u32 = 0x4000_0000;
pub const APPLE_PCI_ADDR_SPACE_MEM32: u32 = 0x0200_0000;
pub const APPLE_PCI_ADDR_SPACE_MEM64: u32 = 0x0300_0000;

/// Fallback physical MMIO aperture base for firmware-unassigned PCI BARs.
pub(crate) const UNASSIGNED_PCI_MMIO_BASE: u64 = 0xFA00_0000;
/// x86 Local APIC MSI target message address prefix.
pub(crate) const X86_LAPIC_MSI_ADDR_BASE: u32 = 0xFEE0_0000;

/// Decodes a 32-bit PCIe Extended Capability Header into `(cap_id, version, next_offset)`.
/// Returns `None` for unpopulated/termination sentinels (`0x0000_0000` or `0xFFFF_FFFF`).
#[inline]
pub const fn decode_pcie_ext_cap_header(raw_u32: u32) -> Option<(u16, u8, u16)> {
    if raw_u32 == 0 || raw_u32 == 0xFFFF_FFFF {
        return None;
    }
    let cap_id = (raw_u32 & 0xFFFF) as u16;
    let version = ((raw_u32 >> 16) & 0x0F) as u8;
    let next_offset = ((raw_u32 >> 20) as u16) & 0x0FFC;
    Some((cap_id, version, next_offset))
}

/// Returns the PCI Local Bus 3.0 base class name for `base_class`.
pub const fn pci_class_base_name(base_class: u8) -> &'static str {
    match base_class {
        0x00 => "Unclassified",
        0x01 => "Mass Storage Controller",
        0x02 => "Network Controller",
        0x03 => "Display Controller",
        0x04 => "Multimedia Controller",
        0x05 => "Memory Controller",
        0x06 => "Bridge",
        0x07 => "Simple Communication Controller",
        0x08 => "Base System Peripheral",
        0x09 => "Input Device Controller",
        0x0A => "Docking Station",
        0x0B => "Processor",
        0x0C => "Serial Bus Controller",
        0x0D => "Wireless Controller",
        0x0E => "Intelligent Controller",
        0x0F => "Satellite Communication Controller",
        0x10 => "Encryption Controller",
        0x11 => "Signal Processing Controller",
        0x12 => "Processing Accelerator",
        0x13 => "Non-Essential Instrumentation",
        0x40 => "Co-Processor",
        0xFF => "Unassigned Class",
        _ => "Unknown",
    }
}
