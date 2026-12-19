#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `consts.rs`.

use super::*;

/// 32-byte EHCI 1.0 Queue Element Transfer Descriptor (`qTD`, Section 3.5).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct EhciQtdWire {
    pub next_qtd: u32,
    pub alt_next_qtd: u32,
    pub token: u32,
    pub buf_ptr: [u32; 5],
}

impl EhciQtdWire {
    pub const SIZE: usize = 32;

    #[inline]
    pub const fn terminated() -> Self {
        Self {
            next_qtd: EHCI_QTD_TERMINATE,
            alt_next_qtd: EHCI_QTD_TERMINATE,
            token: 0,
            buf_ptr: [0u32; 5],
        }
    }

    #[inline]
    pub const fn new_setup(buf_iova: u32, len: u16, next_qtd: u32) -> Self {
        Self {
            next_qtd: next_qtd & EHCI_QTD_ADDR_MASK,
            alt_next_qtd: EHCI_QTD_TERMINATE,
            token: (((len as u32) & 0x7FFF) << EHCI_QTD_TOTAL_BYTES_SHIFT)
                | EHCI_QTD_CERR_3
                | (EHCI_QTD_PID_SETUP << EHCI_QTD_PID_SHIFT)
                | EHCI_QTD_STATUS_ACTIVE,
            buf_ptr: [buf_iova, 0, 0, 0, 0],
        }
    }

    #[inline]
    pub const fn new_in(buf_iova: u32, len: u16, next_qtd: u32) -> Self {
        Self {
            next_qtd: next_qtd & EHCI_QTD_ADDR_MASK,
            alt_next_qtd: EHCI_QTD_TERMINATE,
            token: EHCI_QTD_TOGGLE_DATA1
                | (((len as u32) & 0x7FFF) << EHCI_QTD_TOTAL_BYTES_SHIFT)
                | EHCI_QTD_CERR_3
                | (EHCI_QTD_PID_IN << EHCI_QTD_PID_SHIFT)
                | EHCI_QTD_STATUS_ACTIVE,
            buf_ptr: [buf_iova, 0, 0, 0, 0],
        }
    }

    #[inline]
    pub const fn new_status_out(ioc: bool) -> Self {
        let ioc_bit = if ioc { EHCI_QTD_IOC } else { 0 };
        Self {
            next_qtd: EHCI_QTD_TERMINATE,
            alt_next_qtd: EHCI_QTD_TERMINATE,
            token: EHCI_QTD_TOGGLE_DATA1
                | ioc_bit
                | EHCI_QTD_CERR_3
                | (EHCI_QTD_PID_OUT << EHCI_QTD_PID_SHIFT)
                | EHCI_QTD_STATUS_ACTIVE,
            buf_ptr: [0u32; 5],
        }
    }

    #[inline]
    pub const fn is_active(&self) -> bool {
        (self.token & EHCI_QTD_STATUS_ACTIVE) != 0
    }

    #[inline]
    pub const fn has_error(&self) -> bool {
        (self.token & EHCI_QTD_STATUS_ERR_MASK) != 0
    }

    #[inline]
    pub const fn pid(&self) -> u32 {
        (self.token >> EHCI_QTD_PID_SHIFT) & 0x03
    }

    #[inline]
    pub const fn total_bytes(&self) -> u16 {
        ((self.token >> EHCI_QTD_TOTAL_BYTES_SHIFT) & 0x7FFF) as u16
    }

    pub fn encode(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&self.next_qtd.to_le_bytes());
        out[4..8].copy_from_slice(&self.alt_next_qtd.to_le_bytes());
        out[8..12].copy_from_slice(&self.token.to_le_bytes());
        for (idx, &ptr) in self.buf_ptr.iter().enumerate() {
            let off = 12 + idx * 4;
            out[off..off + 4].copy_from_slice(&ptr.to_le_bytes());
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut buf_ptr = [0u32; 5];
        for (idx, slot) in buf_ptr.iter_mut().enumerate() {
            let off = 12 + idx * 4;
            *slot = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        }
        Some(Self {
            next_qtd: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            alt_next_qtd: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            token: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            buf_ptr,
        })
    }
}

pub const EHCI_QH_TYPE_QH: u32 = 0x02;
pub const EHCI_QH_ADDR_MASK: u32 = 0xFFFF_FFE0;
pub const EHCI_QH_EPS_HIGH: u32 = 2 << 12;
pub const EHCI_QH_DTC: u32 = 1 << 14;
pub const EHCI_QH_H_HEAD: u32 = 1 << 15;
pub const EHCI_QH_MPS_SHIFT: u32 = 16;
pub const EHCI_QH_MULT_1: u32 = 1 << 30;

/// 48-byte EHCI 1.0 Asynchronous Schedule Queue Head (`QH`, Section 3.6).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct EhciQhWire {
    pub horiz_link: u32,
    pub ep_chars: u32,
    pub ep_caps: u32,
    pub cur_qtd: u32,
    pub overlay: EhciQtdWire,
}

impl EhciQhWire {
    pub const SIZE: usize = 48;

    /// Builds a circular self-linked Asynchronous Schedule Reclamation Head `QH`
    /// (`horiz_link = self_iova | EHCI_QH_TYPE_QH`, `H = 1`, `overlay.next_qtd = 1`).
    #[inline]
    pub const fn reclamation_head(self_iova: u32) -> Self {
        Self {
            horiz_link: (self_iova & EHCI_QH_ADDR_MASK) | EHCI_QH_TYPE_QH,
            ep_chars: EHCI_QH_H_HEAD | EHCI_QH_EPS_HIGH | (64 << EHCI_QH_MPS_SHIFT),
            ep_caps: EHCI_QH_MULT_1,
            cur_qtd: 0,
            overlay: EhciQtdWire::terminated(),
        }
    }

    /// Builds a USB 2.0 High-Speed Control `EP0` `QH` linked back to `next_qh_iova`.
    #[inline]
    pub const fn control_ep0(
        next_qh_iova: u32,
        func_addr: u8,
        mps: u16,
        first_qtd_iova: u32,
    ) -> Self {
        let mut overlay = EhciQtdWire::terminated();
        overlay.next_qtd = first_qtd_iova & EHCI_QTD_ADDR_MASK;
        Self {
            horiz_link: (next_qh_iova & EHCI_QH_ADDR_MASK) | EHCI_QH_TYPE_QH,
            ep_chars: ((func_addr as u32) & 0x7F)
                | EHCI_QH_EPS_HIGH
                | EHCI_QH_DTC
                | (((mps as u32) & 0x07FF) << EHCI_QH_MPS_SHIFT),
            ep_caps: EHCI_QH_MULT_1,
            cur_qtd: 0,
            overlay,
        }
    }

    pub fn encode(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        out[0..4].copy_from_slice(&self.horiz_link.to_le_bytes());
        out[4..8].copy_from_slice(&self.ep_chars.to_le_bytes());
        out[8..12].copy_from_slice(&self.ep_caps.to_le_bytes());
        out[12..16].copy_from_slice(&self.cur_qtd.to_le_bytes());
        out[16..48].copy_from_slice(&self.overlay.encode());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let overlay = EhciQtdWire::decode(&raw[16..48])?;
        Some(Self {
            horiz_link: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            ep_chars: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ep_caps: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            cur_qtd: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            overlay,
        })
    }
}

/// Deterministic 18-byte USB 2.0 High-Speed (`bcdUSB = 0x0200`, Intel ICH9 `8086:293a`)
/// Device Descriptor.
#[inline]
pub const fn synthesized_usb20_device_desc(port_idx: u8) -> [u8; USB_DEVICE_DESC_BYTES] {
    [
        18,                          // bLength = 18
        1,                           // bDescriptorType = USB_DT_DEVICE (1)
        0x00,                        // bcdUSB lo (USB 2.00 = 0x0200)
        0x02,                        // bcdUSB hi
        0x00,                        // bDeviceClass (interface-defined High-Speed HID / Tablet)
        0x00,                        // bDeviceSubClass
        0x00,                        // bDeviceProtocol
        64,                          // bMaxPacketSize0 = 64
        (EHCI_PCI_VENDOR_ID & 0xFF) as u8,
        (EHCI_PCI_VENDOR_ID >> 8) as u8,
        (EHCI_PCI_DEVICE_ID & 0xFF) as u8,
        (EHCI_PCI_DEVICE_ID >> 8) as u8,
        0x00,                        // bcdDevice lo (2.00)
        0x02,                        // bcdDevice hi
        0x01,                        // iManufacturer
        0x02,                        // iProduct
        port_idx.saturating_add(1),  // iSerialNumber
        0x01,                        // bNumConfigurations = 1
    ]
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleUSBEHCI`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EhciTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub hci_version: u16,
    pub num_ports: u8,
    pub connected_ports_mask: u8,
    pub uframe_samples: u64,
    pub async_control_xfers: u64,
}

impl Default for EhciTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl EhciTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_EHCI_DOMAIN_ID,
            iova_base: EHCI_DMA_IOVA_BASE,
            hci_version: 0,
            num_ports: 0,
            connected_ports_mask: 0,
            uframe_samples: 0,
            async_control_xfers: 0,
        }
    }
}
