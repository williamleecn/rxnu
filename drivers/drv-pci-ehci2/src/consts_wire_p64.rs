#![forbid(unsafe_code)]

//! Secondary EHCI (`8086:293c`) `Ehci2QtdWire`, `Ehci2QhWire`, `Ehci2ItdWire`, and `Ehci2Telemetry`.

use super::{FL_ADDR_MASK, FL_TYPE_QH, FL_T_BIT};

pub const EHCI2_QTD_TERMINATE: u32 = FL_T_BIT;
pub const EHCI2_QTD_ADDR_MASK: u32 = FL_ADDR_MASK;
pub const EHCI2_QTD_STATUS_ACTIVE: u32 = 0x80;
pub const EHCI2_QTD_STATUS_HALTED: u32 = 0x40;
pub const EHCI2_QTD_STATUS_ERR_MASK: u32 = 0x7C;
pub const EHCI2_QTD_PID_OUT: u32 = 0;
pub const EHCI2_QTD_PID_IN: u32 = 1;
pub const EHCI2_QTD_PID_SETUP: u32 = 2;
pub const EHCI2_QTD_PID_SHIFT: u32 = 8;
pub const EHCI2_QTD_CERR_3: u32 = 3 << 10;
pub const EHCI2_QTD_IOC: u32 = 1 << 15;
pub const EHCI2_QTD_TOTAL_BYTES_SHIFT: u32 = 16;
pub const EHCI2_QTD_TOGGLE_DATA1: u32 = 1 << 31;

/// 32-byte EHCI 1.0 Queue Element Transfer Descriptor (`qTD`, Section 3.5).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Ehci2QtdWire {
    pub next_qtd: u32,
    pub alt_next_qtd: u32,
    pub token: u32,
    pub buf_ptr: [u32; 5],
}

impl Ehci2QtdWire {
    pub const SIZE: usize = 32;

    #[inline]
    pub const fn terminated() -> Self {
        Self {
            next_qtd: EHCI2_QTD_TERMINATE,
            alt_next_qtd: EHCI2_QTD_TERMINATE,
            token: 0,
            buf_ptr: [0u32; 5],
        }
    }

    #[inline]
    pub const fn new_interrupt_in(buf_iova: u32, len: u16, active: bool, ioc: bool) -> Self {
        let act = if active { EHCI2_QTD_STATUS_ACTIVE } else { 0 };
        let ioc_bit = if ioc { EHCI2_QTD_IOC } else { 0 };
        Self {
            next_qtd: EHCI2_QTD_TERMINATE,
            alt_next_qtd: EHCI2_QTD_TERMINATE,
            token: (((len as u32) & 0x7FFF) << EHCI2_QTD_TOTAL_BYTES_SHIFT)
                | ioc_bit
                | EHCI2_QTD_CERR_3
                | (EHCI2_QTD_PID_IN << EHCI2_QTD_PID_SHIFT)
                | act,
            buf_ptr: [buf_iova, 0, 0, 0, 0],
        }
    }

    #[inline]
    pub const fn is_active(&self) -> bool {
        (self.token & EHCI2_QTD_STATUS_ACTIVE) != 0
    }

    #[inline]
    pub const fn has_error(&self) -> bool {
        (self.token & EHCI2_QTD_STATUS_ERR_MASK) != 0
    }

    #[inline]
    pub const fn pid(&self) -> u32 {
        (self.token >> EHCI2_QTD_PID_SHIFT) & 0x03
    }

    #[inline]
    pub const fn total_bytes(&self) -> u16 {
        ((self.token >> EHCI2_QTD_TOTAL_BYTES_SHIFT) & 0x7FFF) as u16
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

pub const EHCI2_QH_EPS_HIGH: u32 = 2 << 12;
pub const EHCI2_QH_DTC: u32 = 1 << 14;
pub const EHCI2_QH_H_HEAD: u32 = 1 << 15;
pub const EHCI2_QH_MPS_SHIFT: u32 = 16;
pub const EHCI2_QH_MULT_1: u32 = 1 << 30;

/// 48-byte EHCI 1.0 Asynchronous & Periodic Interrupt Queue Head (`QH`, Section 3.6).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Ehci2QhWire {
    pub horiz_link: u32,
    pub ep_chars: u32,
    pub ep_caps: u32,
    pub cur_qtd: u32,
    pub overlay: Ehci2QtdWire,
}

impl Ehci2QhWire {
    pub const SIZE: usize = 48;

    #[inline]
    pub const fn reclamation_head(self_iova: u32) -> Self {
        Self {
            horiz_link: (self_iova & FL_ADDR_MASK) | FL_TYPE_QH,
            ep_chars: EHCI2_QH_H_HEAD | EHCI2_QH_EPS_HIGH | (64 << EHCI2_QH_MPS_SHIFT),
            ep_caps: EHCI2_QH_MULT_1,
            cur_qtd: 0,
            overlay: Ehci2QtdWire::terminated(),
        }
    }

    #[inline]
    pub const fn interrupt_ep(
        horiz_link: u32,
        func_addr: u8,
        ep_num: u8,
        mps: u16,
        uframe_smask: u8,
        first_qtd_iova: u32,
    ) -> Self {
        let mut overlay = Ehci2QtdWire::terminated();
        overlay.next_qtd = if (first_qtd_iova & FL_T_BIT) != 0 {
            FL_T_BIT
        } else {
            first_qtd_iova & FL_ADDR_MASK
        };
        Self {
            horiz_link,
            ep_chars: ((func_addr as u32) & 0x7F)
                | (((ep_num as u32) & 0x0F) << 8)
                | EHCI2_QH_EPS_HIGH
                | EHCI2_QH_DTC
                | (((mps as u32) & 0x07FF) << EHCI2_QH_MPS_SHIFT),
            ep_caps: EHCI2_QH_MULT_1 | (uframe_smask as u32),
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
        let overlay = Ehci2QtdWire::decode(&raw[16..48])?;
        Some(Self {
            horiz_link: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            ep_chars: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ep_caps: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            cur_qtd: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            overlay,
        })
    }
}

pub const EHCI2_ITD_ACTIVE: u32 = 1 << 31;
pub const EHCI2_ITD_BUF_ERR: u32 = 1 << 30;
pub const EHCI2_ITD_BABBLE: u32 = 1 << 29;
pub const EHCI2_ITD_XACT_ERR: u32 = 1 << 28;
pub const EHCI2_ITD_ERR_MASK: u32 = EHCI2_ITD_BUF_ERR | EHCI2_ITD_BABBLE | EHCI2_ITD_XACT_ERR;
pub const EHCI2_ITD_LEN_SHIFT: u32 = 16;
pub const EHCI2_ITD_IOC: u32 = 1 << 15;
pub const EHCI2_ITD_PG_SHIFT: u32 = 12;
pub const EHCI2_ITD_DIR_IN: u32 = 1 << 11;

/// 64-byte EHCI 1.0 High-Speed Isochronous Transfer Descriptor (`iTD`, Section 3.3).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Ehci2ItdWire {
    pub next_link: u32,
    pub transactions: [u32; 8],
    pub buf_ptr: [u32; 7],
}

impl Ehci2ItdWire {
    pub const SIZE: usize = 64;

    #[inline]
    pub const fn new_high_speed_isoch(
        next_link: u32,
        dev_addr: u8,
        ep_num: u8,
        dir_in: bool,
        max_pkt: u16,
        mult: u8,
        page0_iova: u32,
        uframe_len: u16,
        active: bool,
    ) -> Self {
        let act = if active { EHCI2_ITD_ACTIVE } else { 0 };
        let len_bits = ((uframe_len as u32) & 0x0FFF) << EHCI2_ITD_LEN_SHIFT;
        let stride = (uframe_len as u32) & 0x01FF;
        let mut transactions = [0u32; 8];
        let mut uf = 0usize;
        while uf < 8 {
            let ioc = if uf == 7 { EHCI2_ITD_IOC } else { 0 };
            let off = ((uf as u32) * stride) & 0x0FFF;
            transactions[uf] = act | len_bits | ioc | off;
            uf += 1;
        }
        let dir_bit = if dir_in { EHCI2_ITD_DIR_IN } else { 0 };
        let page0 = page0_iova & 0xFFFF_F000;
        let mut buf_ptr = [0u32; 7];
        buf_ptr[0] = page0 | (((ep_num as u32) & 0x0F) << 8) | ((dev_addr as u32) & 0x7F);
        buf_ptr[1] = dir_bit | ((max_pkt as u32) & 0x07FF);
        buf_ptr[2] = (mult as u32) & 0x03;
        Self {
            next_link,
            transactions,
            buf_ptr,
        }
    }

    #[inline]
    pub const fn is_uframe_active(&self, uframe: usize) -> bool {
        uframe < 8 && (self.transactions[uframe] & EHCI2_ITD_ACTIVE) != 0
    }

    #[inline]
    pub const fn uframe_length(&self, uframe: usize) -> u16 {
        if uframe < 8 {
            ((self.transactions[uframe] >> EHCI2_ITD_LEN_SHIFT) & 0x0FFF) as u16
        } else {
            0
        }
    }

    pub fn encode(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..4].copy_from_slice(&self.next_link.to_le_bytes());
        for (idx, &tr) in self.transactions.iter().enumerate() {
            let off = 4 + idx * 4;
            out[off..off + 4].copy_from_slice(&tr.to_le_bytes());
        }
        for (idx, &bp) in self.buf_ptr.iter().enumerate() {
            let off = 36 + idx * 4;
            out[off..off + 4].copy_from_slice(&bp.to_le_bytes());
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut transactions = [0u32; 8];
        for (idx, slot) in transactions.iter_mut().enumerate() {
            let off = 4 + idx * 4;
            *slot = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        }
        let mut buf_ptr = [0u32; 7];
        for (idx, slot) in buf_ptr.iter_mut().enumerate() {
            let off = 36 + idx * 4;
            *slot = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        }
        Some(Self {
            next_link: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            transactions,
            buf_ptr,
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleUSBEHCIPCI2`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Ehci2Telemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub hci_version: u16,
    pub num_ports: u8,
    pub connected_mask: u32,
    pub periodic_polls: u64,
}
