//! PCIe ECAM configuration space register offsets, capability IDs, and Apple `IOPCIFamily`
//! `assigned-addresses` Open Firmware cell encoding constants.

pub const PCI_CAP_ID_MSI: u8 = 0x05;
pub const PCI_CAP_ID_VENDOR_VIRTIO: u8 = 0x09;
pub const PCI_CAP_ID_MSIX: u8 = 0x11;

pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// Standard PCI Type 0 configuration header offsets.
pub const PCI_CFG_COMMAND: usize = 0x04;
pub const PCI_CFG_STATUS: usize = 0x06;
pub const PCI_CFG_CLASS_REV: usize = 0x08;
pub const PCI_CFG_HEADER_TYPE: usize = 0x0E;
pub const PCI_CFG_BAR0: usize = 0x10;
pub const PCI_CFG_SUBSYS_VENDOR_ID: usize = 0x2C;
pub const PCI_CFG_SUBSYS_ID: usize = 0x2E;
pub const PCI_CFG_CAP_PTR: usize = 0x34;
pub const PCI_CFG_INTERRUPT_LINE: usize = 0x3C;
pub const PCI_CFG_INTERRUPT_PIN: usize = 0x3D;

/// PCI Command register control bits.
pub const PCI_CMD_MEM_SPACE: u32 = 1 << 1;
pub const PCI_CMD_BUS_MASTER: u32 = 1 << 2;
pub const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;

/// PCI Status register capabilities list present bit.
pub const PCI_STATUS_CAP_LIST: u16 = 1 << 4;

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
