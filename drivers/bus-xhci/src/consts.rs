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

// xHCI 1.2 Operational & Runtime Register Offsets (Sections 5.4 & 5.5)
pub const XHCI_OP_USBCMD: usize = 0x00;
pub const XHCI_OP_USBSTS: usize = 0x04;
pub const XHCI_OP_PAGESIZE: usize = 0x08;
pub const XHCI_OP_DNCTRL: usize = 0x14;
pub const XHCI_OP_CRCR: usize = 0x18;
pub const XHCI_OP_DCBAAP: usize = 0x30;
pub const XHCI_OP_CONFIG: usize = 0x38;
pub const XHCI_OP_PORTSC_BASE: usize = 0x400;
pub const XHCI_OP_PORT_STRIDE: usize = 0x10;

pub const XHCI_RT_MFINDEX: usize = 0x00;
pub const XHCI_RT_IR0: usize = 0x20;
pub const XHCI_IR_IMAN: usize = 0x00;
pub const XHCI_IR_IMOD: usize = 0x04;
pub const XHCI_IR_ERSTSZ: usize = 0x08;
pub const XHCI_IR_ERSTBA: usize = 0x10;
pub const XHCI_IR_ERDP: usize = 0x18;

// USBCMD Register Bits (xHCI 1.2 Section 5.4.1)
pub const USBCMD_RUN: u32 = 1 << 0;
pub const USBCMD_HCRST: u32 = 1 << 1;
pub const USBCMD_INTE: u32 = 1 << 2;
pub const USBCMD_HSEE: u32 = 1 << 3;
pub const USBCMD_LHCRST: u32 = 1 << 7;
pub const USBCMD_CSS: u32 = 1 << 8;
pub const USBCMD_CRS: u32 = 1 << 9;
pub const USBCMD_EWE: u32 = 1 << 10;
pub const USBCMD_EU3S: u32 = 1 << 11;

// USBSTS Register Bits (xHCI 1.2 Section 5.4.2)
pub const USBSTS_HCH: u32 = 1 << 0;
pub const USBSTS_HSE: u32 = 1 << 2;
pub const USBSTS_EINT: u32 = 1 << 3;
pub const USBSTS_PCD: u32 = 1 << 4;
pub const USBSTS_SSS: u32 = 1 << 8;
pub const USBSTS_RSS: u32 = 1 << 9;
pub const USBSTS_SRE: u32 = 1 << 10;
pub const USBSTS_CNR: u32 = 1 << 11;
pub const USBSTS_HCE: u32 = 1 << 12;

// CRCR / IMAN / ERDP Control Bits (xHCI 1.2 Sections 5.4.5, 5.5.2.1, 5.5.2.3.3)
pub const CRCR_RCS: u64 = 1 << 0;
pub const CRCR_CS: u64 = 1 << 1;
pub const CRCR_CA: u64 = 1 << 2;
pub const CRCR_CRR: u64 = 1 << 3;
pub const IMAN_IP: u32 = 1 << 0;
pub const IMAN_IE: u32 = 1 << 1;
pub const ERDP_EHB: u64 = 1 << 3;

// xHCI TRB Types (xHCI 1.2 Section 6.4.6, Table 6-91)
pub const TRB_TYPE_NORMAL: u32 = 1;
pub const TRB_TYPE_SETUP_STAGE: u32 = 2;
pub const TRB_TYPE_DATA_STAGE: u32 = 3;
pub const TRB_TYPE_STATUS_STAGE: u32 = 4;
pub const TRB_TYPE_ISOCH: u32 = 5;
pub const TRB_TYPE_LINK: u32 = 6;
pub const TRB_TYPE_EVENT_DATA: u32 = 7;
pub const TRB_TYPE_NOOP: u32 = 8;
pub const TRB_TYPE_ENABLE_SLOT: u32 = 9;
pub const TRB_TYPE_DISABLE_SLOT: u32 = 10;
pub const TRB_TYPE_ADDRESS_DEVICE: u32 = 11;
pub const TRB_TYPE_CONFIGURE_ENDPOINT: u32 = 12;
pub const TRB_TYPE_EVALUATE_CONTEXT: u32 = 13;
pub const TRB_TYPE_RESET_ENDPOINT: u32 = 14;
pub const TRB_TYPE_STOP_ENDPOINT: u32 = 15;
pub const TRB_TYPE_SET_TR_DEQUEUE: u32 = 16;
pub const TRB_TYPE_RESET_DEVICE: u32 = 17;
pub const TRB_TYPE_FORCE_EVENT: u32 = 18;
pub const TRB_TYPE_NEGOTIATE_BANDWIDTH: u32 = 19;
pub const TRB_TYPE_SET_LATENCY_TOLERANCE: u32 = 20;
pub const TRB_TYPE_GET_PORT_BANDWIDTH: u32 = 21;
pub const TRB_TYPE_FORCE_HEADER: u32 = 22;
pub const TRB_TYPE_NOOP_CMD: u32 = 23;
pub const TRB_TYPE_TRANSFER_EVENT: u32 = 32;
pub const TRB_TYPE_CMD_COMPLETION: u32 = 33;
pub const TRB_TYPE_PORT_STATUS_CHANGE_EVENT: u32 = 34;
pub const TRB_TYPE_BANDWIDTH_REQUEST_EVENT: u32 = 35;
pub const TRB_TYPE_DOORBELL_EVENT: u32 = 36;
pub const TRB_TYPE_HOST_CONTROLLER_EVENT: u32 = 37;
pub const TRB_TYPE_DEVICE_NOTIFICATION_EVENT: u32 = 38;
pub const TRB_TYPE_MFINDEX_WRAP_EVENT: u32 = 39;

// xHCI Completion Codes (xHCI 1.2 Section 6.4.5, Table 6-90)
pub const COMP_INVALID: u8 = 0;
pub const COMP_SUCCESS: u8 = 1;
pub const COMP_DATA_BUFFER_ERROR: u8 = 2;
pub const COMP_BABBLE_DETECTED: u8 = 3;
pub const COMP_USB_TRANSACTION_ERROR: u8 = 4;
pub const COMP_TRB_ERROR: u8 = 5;
pub const COMP_STALL_ERROR: u8 = 6;
pub const COMP_RESOURCE_ERROR: u8 = 7;
pub const COMP_NO_SLOTS_AVAILABLE: u8 = 9;
pub const COMP_INVALID_STREAM_TYPE: u8 = 10;
pub const COMP_SLOT_NOT_ENABLED: u8 = 11;
pub const COMP_ENDPOINT_NOT_ENABLED: u8 = 12;
pub const COMP_SHORT_PACKET: u8 = 13;
pub const COMP_RING_UNDERRUN: u8 = 14;
pub const COMP_RING_OVERRUN: u8 = 15;
pub const COMP_VF_EVENT_RING_FULL: u8 = 16;
pub const COMP_PARAMETER_ERROR: u8 = 17;
pub const COMP_BANDWIDTH_OVERRUN: u8 = 18;
pub const COMP_CONTEXT_STATE_ERROR: u8 = 19;
pub const COMP_NO_PING_RESPONSE: u8 = 20;
pub const COMP_EVENT_RING_FULL: u8 = 21;
pub const COMP_INCOMPATIBLE_DEVICE: u8 = 22;
pub const COMP_MISSED_SERVICE: u8 = 23;
pub const COMP_COMMAND_RING_STOPPED: u8 = 24;
pub const COMP_COMMAND_ABORTED: u8 = 25;
pub const COMP_STOPPED: u8 = 26;
pub const COMP_STOPPED_LENGTH_INVALID: u8 = 27;
pub const COMP_STOPPED_SHORT_PACKET: u8 = 28;
pub const COMP_MAX_EXIT_LATENCY_LARGE: u8 = 29;
pub const COMP_ISOCH_BUFFER_OVERRUN: u8 = 31;
pub const COMP_EVENT_LOST: u8 = 32;
pub const COMP_UNDEFINED_ERROR: u8 = 33;
pub const COMP_INVALID_STREAM_ID: u8 = 34;
pub const COMP_SECONDARY_BANDWIDTH: u8 = 35;
pub const COMP_SPLIT_TRANSACTION_ERROR: u8 = 36;

// xHCI Extended Capability IDs (xHCI 1.2 Section 7, Table 7-1)
pub const XHCI_EXT_CAP_USB_LEGACY_SUPPORT: u8 = 1;
pub const XHCI_EXT_CAP_SUPPORTED_PROTOCOL: u8 = 2;
pub const XHCI_EXT_CAP_EXTENDED_POWER_MGMT: u8 = 3;
pub const XHCI_EXT_CAP_IO_VIRTUALIZATION: u8 = 4;
pub const XHCI_EXT_CAP_MESSAGE_INTERRUPT: u8 = 5;
pub const XHCI_EXT_CAP_LOCAL_MEMORY: u8 = 6;
pub const XHCI_EXT_CAP_USB_DEBUG_CAP: u8 = 10;

// Root Hub PORTSC Bits (xHCI 1.2 Section 5.4.8)
pub const PORTSC_CCS: u32 = 1 << 0;
pub const PORTSC_PED: u32 = 1 << 1;
pub const PORTSC_OCA: u32 = 1 << 3;
pub const PORTSC_PR: u32 = 1 << 4;
pub const PORTSC_PLS_MASK: u32 = 0xF << 5;
pub const PORTSC_PLS_SHIFT: u32 = 5;
pub const PORTSC_PP: u32 = 1 << 9;
pub const PORTSC_SPEED_MASK: u32 = 0xF << 10;
pub const PORTSC_SPEED_SHIFT: u32 = 10;
pub const PORTSC_PIC_MASK: u32 = 0x3 << 14;
pub const PORTSC_LWS: u32 = 1 << 16;
pub const PORTSC_CSC: u32 = 1 << 17;
pub const PORTSC_PEC: u32 = 1 << 18;
pub const PORTSC_WRC: u32 = 1 << 19;
pub const PORTSC_OCC: u32 = 1 << 20;
pub const PORTSC_PRC: u32 = 1 << 21;
pub const PORTSC_PLC: u32 = 1 << 22;
pub const PORTSC_CEC: u32 = 1 << 23;
pub const PORTSC_CAS: u32 = 1 << 24;
pub const PORTSC_WCE: u32 = 1 << 25;
pub const PORTSC_WDE: u32 = 1 << 26;
pub const PORTSC_WOE: u32 = 1 << 27;
pub const PORTSC_DR: u32 = 1 << 30;
pub const PORTSC_WPR: u32 = 1 << 31;
/// Mask covering `PED` (bit 1) plus all RW1C status-change bits (`CSC..CEC`, bits 17..=23).
pub const PORTSC_RW1C_MASK: u32 = 0x00FE_0002;

// Standard USB Protocol Speed IDs (xHCI 1.2 Section 7.2.2, Table 7-13)
pub const XHCI_SPEED_FULL: u8 = 1;
pub const XHCI_SPEED_LOW: u8 = 2;
pub const XHCI_SPEED_HIGH: u8 = 3;
pub const XHCI_SPEED_SUPER: u8 = 4;
pub const XHCI_SPEED_SUPER_PLUS: u8 = 5;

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

/// Returns the nominal link rate in Mbps decoded from `PORTSC` bits 13:10, or `None` if unknown.
/// Low Speed (`1.5 Mbps`) is reported as `1` Mbps in integer Mbps.
#[inline]
pub const fn xhci_portsc_speed_mbps(portsc: u32) -> Option<u32> {
    match ((portsc & PORTSC_SPEED_MASK) >> PORTSC_SPEED_SHIFT) as u8 {
        XHCI_SPEED_FULL => Some(12),
        XHCI_SPEED_LOW => Some(1),
        XHCI_SPEED_HIGH => Some(480),
        XHCI_SPEED_SUPER => Some(5_000),
        XHCI_SPEED_SUPER_PLUS => Some(10_000),
        _ => None,
    }
}

/// Masks a `PORTSC` value for read-modify-write per xHCI 1.2 Section 5.4.8 so that
/// RW1C status-change bits (`CSC..CEC`), `PED`, and self-clearing/write-strobe bits
/// (`PR`, `WPR`, `LWS`) are cleared while RW configuration bits (`PP`, `PIC`, `WCE`, `WDE`, `WOE`)
/// are preserved.
#[inline]
pub const fn xhci_portsc_preserve_for_write(portsc: u32) -> u32 {
    portsc & !(PORTSC_RW1C_MASK | PORTSC_PED | PORTSC_PR | PORTSC_WPR | PORTSC_LWS)
}

/// Returns a human-readable name for an xHCI 1.2 TRB Completion Code (Table 6-90).
pub const fn xhci_completion_code_name(code: u8) -> &'static str {
    match code {
        COMP_INVALID => "Invalid",
        COMP_SUCCESS => "Success",
        COMP_DATA_BUFFER_ERROR => "Data Buffer Error",
        COMP_BABBLE_DETECTED => "Babble Detected Error",
        COMP_USB_TRANSACTION_ERROR => "USB Transaction Error",
        COMP_TRB_ERROR => "TRB Error",
        COMP_STALL_ERROR => "Stall Error",
        COMP_RESOURCE_ERROR => "Resource Error",
        COMP_NO_SLOTS_AVAILABLE => "No Slots Available Error",
        COMP_INVALID_STREAM_TYPE => "Invalid Stream Type Error",
        COMP_SLOT_NOT_ENABLED => "Slot Not Enabled Error",
        COMP_ENDPOINT_NOT_ENABLED => "Endpoint Not Enabled Error",
        COMP_SHORT_PACKET => "Short Packet",
        COMP_RING_UNDERRUN => "Ring Underrun",
        COMP_RING_OVERRUN => "Ring Overrun",
        COMP_VF_EVENT_RING_FULL => "VF Event Ring Full Error",
        COMP_PARAMETER_ERROR => "Parameter Error",
        COMP_BANDWIDTH_OVERRUN => "Bandwidth Overrun Error",
        COMP_CONTEXT_STATE_ERROR => "Context State Error",
        COMP_NO_PING_RESPONSE => "No Ping Response Error",
        COMP_EVENT_RING_FULL => "Event Ring Full Error",
        COMP_INCOMPATIBLE_DEVICE => "Incompatible Device Error",
        COMP_MISSED_SERVICE => "Missed Service Error",
        COMP_COMMAND_RING_STOPPED => "Command Ring Stopped",
        COMP_COMMAND_ABORTED => "Command Aborted",
        COMP_STOPPED => "Stopped",
        COMP_STOPPED_LENGTH_INVALID => "Stopped - Length Invalid",
        COMP_STOPPED_SHORT_PACKET => "Stopped - Short Packet",
        COMP_MAX_EXIT_LATENCY_LARGE => "Max Exit Latency Too Large Error",
        COMP_ISOCH_BUFFER_OVERRUN => "Isoch Buffer Overrun",
        COMP_EVENT_LOST => "Event Lost Error",
        COMP_UNDEFINED_ERROR => "Undefined Error",
        COMP_INVALID_STREAM_ID => "Invalid Stream ID Error",
        COMP_SECONDARY_BANDWIDTH => "Secondary Bandwidth Error",
        COMP_SPLIT_TRANSACTION_ERROR => "Split Transaction Error",
        _ => "Unknown",
    }
}
