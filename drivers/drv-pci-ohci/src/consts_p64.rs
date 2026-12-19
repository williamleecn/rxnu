#![forbid(unsafe_code)]

//! OHCI Rev 1.0a 16B `OhciEdWire` / `OhciTdWire` Bus-Master DMA Ring Codecs, Synthesized USB 1.1
//! Device Descriptor, and Lock-Free `OhciTelemetry` Snapshot (extracted from `consts.rs`).

use super::{
    OHCI_DMA_IOVA_BASE, OHCI_PCI_DEVICE_ID, OHCI_PCI_VENDOR_ID, USB_DEVICE_DESC_BYTES,
    VTD_OHCI_DOMAIN_ID,
};

pub const OHCI_ED_SPEED_LOW: u32 = 1 << 13;
pub const OHCI_ED_SKIP: u32 = 1 << 14;
pub const OHCI_ED_MPS_SHIFT: u32 = 16;
pub const OHCI_ED_HEAD_HALTED: u32 = 0x0000_0001;
pub const OHCI_ED_HEAD_CARRY: u32 = 0x0000_0002;
pub const OHCI_ED_PTR_MASK: u32 = 0xFFFF_FFF0;

/// 16-byte OHCI Rev 1.0a Endpoint Descriptor (`ED`, Section 4.2.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct OhciEdWire {
    pub control: u32,
    pub tail_p: u32,
    pub head_p: u32,
    pub next_ed: u32,
}

impl OhciEdWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn control_ep0(
        func_addr: u8,
        low_speed: bool,
        mps: u16,
        head_p: u32,
        tail_p: u32,
    ) -> Self {
        let speed_bit = if low_speed { OHCI_ED_SPEED_LOW } else { 0 };
        let ctrl = ((func_addr as u32) & 0x7F)
            | speed_bit
            | (((mps as u32) & 0x07FF) << OHCI_ED_MPS_SHIFT);
        Self {
            control: ctrl,
            tail_p: tail_p & OHCI_ED_PTR_MASK,
            head_p: head_p & OHCI_ED_PTR_MASK,
            next_ed: 0,
        }
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.control.to_le_bytes());
        out[4..8].copy_from_slice(&self.tail_p.to_le_bytes());
        out[8..12].copy_from_slice(&self.head_p.to_le_bytes());
        out[12..16].copy_from_slice(&self.next_ed.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            control: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            tail_p: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            head_p: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            next_ed: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

pub const OHCI_TD_ROUNDING: u32 = 1 << 18;
pub const OHCI_TD_DP_SHIFT: u32 = 19;
pub const OHCI_TD_DP_SETUP: u32 = 0;
pub const OHCI_TD_DP_OUT: u32 = 1;
pub const OHCI_TD_DP_IN: u32 = 2;
pub const OHCI_TD_DI_SHIFT: u32 = 21;
pub const OHCI_TD_DI_NONE: u32 = 7 << OHCI_TD_DI_SHIFT;
pub const OHCI_TD_TOGGLE_DATA0: u32 = 2 << 24;
pub const OHCI_TD_TOGGLE_DATA1: u32 = 3 << 24;
pub const OHCI_TD_CC_SHIFT: u32 = 28;
pub const OHCI_TD_CC_NO_ERROR: u32 = 0x0;
pub const OHCI_TD_CC_NOT_ACCESSED: u32 = 0xF;

/// 16-byte OHCI Rev 1.0a General Transfer Descriptor (`TD`, Section 4.3.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct OhciTdWire {
    pub control: u32,
    pub cbp: u32,
    pub next_td: u32,
    pub be: u32,
}

impl OhciTdWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_setup(buf_iova: u32, len: u32, next_td: u32) -> Self {
        Self {
            control: (OHCI_TD_CC_NOT_ACCESSED << OHCI_TD_CC_SHIFT)
                | OHCI_TD_TOGGLE_DATA0
                | OHCI_TD_DI_NONE
                | (OHCI_TD_DP_SETUP << OHCI_TD_DP_SHIFT),
            cbp: buf_iova,
            next_td: next_td & OHCI_ED_PTR_MASK,
            be: buf_iova.wrapping_add(len.saturating_sub(1)),
        }
    }

    #[inline]
    pub const fn new_in(buf_iova: u32, len: u32, next_td: u32) -> Self {
        Self {
            control: (OHCI_TD_CC_NOT_ACCESSED << OHCI_TD_CC_SHIFT)
                | OHCI_TD_TOGGLE_DATA1
                | OHCI_TD_DI_NONE
                | (OHCI_TD_DP_IN << OHCI_TD_DP_SHIFT)
                | OHCI_TD_ROUNDING,
            cbp: buf_iova,
            next_td: next_td & OHCI_ED_PTR_MASK,
            be: buf_iova.wrapping_add(len.saturating_sub(1)),
        }
    }

    #[inline]
    pub const fn new_status_out(next_td: u32) -> Self {
        Self {
            control: (OHCI_TD_CC_NOT_ACCESSED << OHCI_TD_CC_SHIFT)
                | OHCI_TD_TOGGLE_DATA1
                | (OHCI_TD_DP_OUT << OHCI_TD_DP_SHIFT),
            cbp: 0,
            next_td: next_td & OHCI_ED_PTR_MASK,
            be: 0,
        }
    }

    #[inline]
    pub const fn condition_code(&self) -> u8 {
        ((self.control >> OHCI_TD_CC_SHIFT) & 0x0F) as u8
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.control.to_le_bytes());
        out[4..8].copy_from_slice(&self.cbp.to_le_bytes());
        out[8..12].copy_from_slice(&self.next_td.to_le_bytes());
        out[12..16].copy_from_slice(&self.be.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            control: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            cbp: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            next_td: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            be: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// Deterministic 18-byte USB 1.1 (`bcdUSB = 0x0110`, Apple `106b:003f`) Device Descriptor.
#[inline]
pub const fn synthesized_usb11_device_desc(port_idx: u8) -> [u8; USB_DEVICE_DESC_BYTES] {
    [
        18,
        1,
        0x10,
        0x01,
        0x00,
        0x00,
        0x00,
        64,
        (OHCI_PCI_VENDOR_ID & 0xFF) as u8,
        (OHCI_PCI_VENDOR_ID >> 8) as u8,
        (OHCI_PCI_DEVICE_ID & 0xFF) as u8,
        (OHCI_PCI_DEVICE_ID >> 8) as u8,
        0x00,
        0x01,
        0x01,
        0x02,
        port_idx.saturating_add(1),
        0x01,
    ]
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleUSBOHCI`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OhciTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub revision: u8,
    pub num_ports: u8,
    pub connected_ports_mask: u8,
    pub hcca_frame_samples: u64,
    pub control_xfers: u64,
}

impl Default for OhciTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl OhciTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_OHCI_DOMAIN_ID,
            iova_base: OHCI_DMA_IOVA_BASE,
            revision: 0,
            num_ports: 0,
            connected_ports_mask: 0,
            hcca_frame_samples: 0,
            control_xfers: 0,
        }
    }
}
