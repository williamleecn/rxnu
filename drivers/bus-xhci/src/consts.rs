//! xHCI 1.2 Hardware Register, TRB, and VT-d IOVA Layout Constants (`DID=4`).

pub const XHCI_VTD_DOMAIN_ID: u16 = 4;
pub const XHCI_IOVA_BASE: u64 = 0x0000_0000_D030_0000;
pub const XHCI_MSIX_VECTOR: u8 = 0x33;

pub const IOVA_DCBAA: u64 = XHCI_IOVA_BASE;
pub const IOVA_CMD_RING: u64 = XHCI_IOVA_BASE + 0x1000;
pub const IOVA_EVT_RING: u64 = XHCI_IOVA_BASE + 0x2000;
pub const IOVA_ERST: u64 = XHCI_IOVA_BASE + 0x3000;
pub const IOVA_IN_CTX: u64 = XHCI_IOVA_BASE + 0x5000;
pub const IOVA_CTRL_BUF: u64 = XHCI_IOVA_BASE + 0x7000;
pub const IOVA_SCRATCH_ARR: u64 = XHCI_IOVA_BASE + 0x8000;
pub const IOVA_SCRATCH_PAGES_BASE: u64 = XHCI_IOVA_BASE + 0x9000;

/// Per-slot Output Context + EP0 Transfer Ring window (`4` slots * `8 KiB` = `0x30000..0x38000`).
pub const MAX_ENUM_USB_SLOTS: usize = 4;
pub const IOVA_SLOT_CTX_BASE: u64 = XHCI_IOVA_BASE + 0x3_0000;
pub const IOVA_BULK_OUT_RING: u64 = XHCI_IOVA_BASE + 0x3_8000;
pub const IOVA_BULK_IN_RING: u64 = XHCI_IOVA_BASE + 0x3_9000;
/// 8 KiB (`2 * 4 KiB` contiguous IOVA pages) Bulk DMA transfer buffer.
pub const IOVA_BULK_DATA_BUF: u64 = XHCI_IOVA_BASE + 0x3_A000;
pub const XHCI_BULK_BUF_BYTES: usize = 8192;

pub const RING_TRBS: usize = 64;

// xHCI TRB Types (xHCI 1.2 Section 6.4.6)
pub const TRB_TYPE_NORMAL: u32 = 1;
pub const TRB_TYPE_SETUP_STAGE: u32 = 2;
pub const TRB_TYPE_DATA_STAGE: u32 = 3;
pub const TRB_TYPE_STATUS_STAGE: u32 = 4;
pub const TRB_TYPE_LINK: u32 = 6;
pub const TRB_TYPE_ENABLE_SLOT: u32 = 9;
pub const TRB_TYPE_ADDRESS_DEVICE: u32 = 11;
pub const TRB_TYPE_CONFIGURE_ENDPOINT: u32 = 12;
pub const TRB_TYPE_RESET_ENDPOINT: u32 = 14;
pub const TRB_TYPE_SET_TR_DEQUEUE: u32 = 16;
pub const TRB_TYPE_TRANSFER_EVENT: u32 = 32;
pub const TRB_TYPE_CMD_COMPLETION: u32 = 33;

// xHCI Completion Codes
pub const COMP_SUCCESS: u8 = 1;
pub const COMP_STALL_ERROR: u8 = 6;
pub const COMP_SHORT_PACKET: u8 = 13;

// Root Hub PORTSC Bits
pub const PORTSC_CCS: u32 = 1 << 0;
pub const PORTSC_PED: u32 = 1 << 1;
pub const PORTSC_PR: u32 = 1 << 4;
pub const PORTSC_RW1C_MASK: u32 = 0x00FE_0002;

// Standard USB Descriptor & Class Constants
pub const USB_DESC_DEVICE: u8 = 1;
pub const USB_DESC_CONFIG: u8 = 2;
pub const USB_DESC_INTERFACE: u8 = 4;
pub const USB_DESC_ENDPOINT: u8 = 5;
pub const USB_DESC_SS_EP_COMPANION: u8 = 0x30;

pub const USB_CLASS_HID: u8 = 0x03;
pub const USB_CLASS_MASS_STORAGE: u8 = 0x08;
pub const USB_SUBCLASS_SCSI_TRANSPARENT: u8 = 0x06;
pub const USB_PROTO_BULK_ONLY: u8 = 0x50;
