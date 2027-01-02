#![forbid(unsafe_code)]

//! Wave 29 Track 3 (Phase 177): Intel EHCI 1.0 complete capability & operational offsets,
//! `PORTSC` bits, `QTD_TOKEN_*` bitfields, horizontal link pointer types, and 32-byte
//! `EhciQtd32Wire` pure LE wire codec.

// ---------------------------------------------------------------------------
// EHCI 1.0 Capability Register Offsets (BAR0 + 0x00)
// ---------------------------------------------------------------------------

pub const EHCI_SPEC_CAP_CAPLENGTH: usize = 0x00;
pub const EHCI_SPEC_CAP_HCIVERSION: usize = 0x02;
pub const EHCI_SPEC_CAP_HCSPARAMS: usize = 0x04;
pub const EHCI_SPEC_CAP_HCCPARAMS: usize = 0x08;
pub const EHCI_SPEC_CAP_HCSP_PORTROUTE: usize = 0x0C;

// ---------------------------------------------------------------------------
// EHCI 1.0 Operational Register Offsets (BAR0 + CAPLENGTH)
// ---------------------------------------------------------------------------

pub const EHCI_SPEC_OP_USBCMD: usize = 0x00;
pub const EHCI_SPEC_OP_USBSTS: usize = 0x04;
pub const EHCI_SPEC_OP_USBINTR: usize = 0x08;
pub const EHCI_SPEC_OP_FRINDEX: usize = 0x0C;
pub const EHCI_SPEC_OP_CTRLDSSEGMENT: usize = 0x10;
pub const EHCI_SPEC_OP_PERIODICLISTBASE: usize = 0x14;
pub const EHCI_SPEC_OP_ASYNCLISTADDR: usize = 0x18;
pub const EHCI_SPEC_OP_CONFIGFLAG: usize = 0x40;
pub const EHCI_SPEC_OP_PORTSC_BASE: usize = 0x44;

#[inline]
pub const fn ehci_spec_portsc_offset(port_index: usize) -> usize {
    EHCI_SPEC_OP_PORTSC_BASE + port_index * 4
}

// ---------------------------------------------------------------------------
// EHCI 1.0 PORTSC Register Bit Definitions (Section 2.3.9)
// ---------------------------------------------------------------------------

pub const EHCI_SPEC_PORTSC_CCS: u32 = 1 << 0;
pub const EHCI_SPEC_PORTSC_CSC: u32 = 1 << 1;
pub const EHCI_SPEC_PORTSC_PED: u32 = 1 << 2;
pub const EHCI_SPEC_PORTSC_PEC: u32 = 1 << 3;
pub const EHCI_SPEC_PORTSC_OCA: u32 = 1 << 4;
pub const EHCI_SPEC_PORTSC_OCC: u32 = 1 << 5;
pub const EHCI_SPEC_PORTSC_FPR: u32 = 1 << 6;
pub const EHCI_SPEC_PORTSC_SUSP: u32 = 1 << 7;
pub const EHCI_SPEC_PORTSC_PR: u32 = 1 << 8;
pub const EHCI_SPEC_PORTSC_LS_MASK: u32 = 0x0000_0C00;
pub const EHCI_SPEC_PORTSC_PP: u32 = 1 << 12;
pub const EHCI_SPEC_PORTSC_PO: u32 = 1 << 13;
pub const EHCI_SPEC_PORTSC_PIC_MASK: u32 = 0x0000_C000;
pub const EHCI_SPEC_PORTSC_PTC_MASK: u32 = 0x000F_0000;

// ---------------------------------------------------------------------------
// EHCI 1.0 Horizontal Link Pointer Types (Section 3.1 / Table 3-1)
// ---------------------------------------------------------------------------

pub const EHCI_LINK_TERM: u32 = 1;
pub const EHCI_LINK_TYP_ITD: u32 = 0;
pub const EHCI_LINK_TYP_QH: u32 = 1;
pub const EHCI_LINK_TYP_SITD: u32 = 2;
pub const EHCI_LINK_TYP_FSTN: u32 = 3;
pub const EHCI_LINK_TYP_SHIFT: u32 = 1;
pub const EHCI_LINK_TYP_MASK: u32 = 0x0000_0006;
pub const EHCI_LINK_ADDR_MASK: u32 = 0xFFFF_FFE0;

#[inline]
pub const fn ehci_make_link_ptr(addr: u32, typ: u32, term: bool) -> u32 {
    (addr & EHCI_LINK_ADDR_MASK)
        | ((typ & 0x03) << EHCI_LINK_TYP_SHIFT)
        | if term { EHCI_LINK_TERM } else { 0 }
}

// ---------------------------------------------------------------------------
// EHCI 1.0 qTD Token Bit Definitions (Section 3.5.3)
// ---------------------------------------------------------------------------

pub const QTD_TOKEN_STATUS_PING_STATE: u32 = 0x01;
pub const QTD_TOKEN_STATUS_SPLIT_XSTATE: u32 = 0x02;
pub const QTD_TOKEN_STATUS_MISSED_UFRAME: u32 = 0x04;
pub const QTD_TOKEN_STATUS_XACTERR: u32 = 0x08;
pub const QTD_TOKEN_STATUS_BABBLE: u32 = 0x10;
pub const QTD_TOKEN_STATUS_BUF_ERR: u32 = 0x20;
pub const QTD_TOKEN_STATUS_HALTED: u32 = 0x40;
pub const QTD_TOKEN_STATUS_ACTIVE: u32 = 0x80;

pub const QTD_TOKEN_PID_OUT: u32 = 0;
pub const QTD_TOKEN_PID_IN: u32 = 1;
pub const QTD_TOKEN_PID_SETUP: u32 = 2;
pub const QTD_TOKEN_PID_SHIFT: u32 = 8;
pub const QTD_TOKEN_PID_MASK: u32 = 0x03 << QTD_TOKEN_PID_SHIFT;

pub const QTD_TOKEN_CERR_SHIFT: u32 = 10;
pub const QTD_TOKEN_CERR_MASK: u32 = 0x03 << QTD_TOKEN_CERR_SHIFT;
pub const QTD_TOKEN_CPAGE_SHIFT: u32 = 12;
pub const QTD_TOKEN_CPAGE_MASK: u32 = 0x07 << QTD_TOKEN_CPAGE_SHIFT;
pub const QTD_TOKEN_IOC: u32 = 1 << 15;
pub const QTD_TOKEN_TOTAL_BYTES_SHIFT: u32 = 16;
pub const QTD_TOKEN_TOTAL_BYTES_MASK: u32 = 0x7FFF << QTD_TOKEN_TOTAL_BYTES_SHIFT;
pub const QTD_TOKEN_DT: u32 = 1 << 31;

/// 32-byte EHCI 1.0 Queue Element Transfer Descriptor (`qTD`) pure little-endian wire codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct EhciQtd32Wire {
    pub next_qtd: u32,
    pub alt_next_qtd: u32,
    pub token: u32,
    pub buf_ptr: [u32; 5],
}

impl EhciQtd32Wire {
    pub const SIZE: usize = 32;

    #[inline]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&self.next_qtd.to_le_bytes());
        out[4..8].copy_from_slice(&self.alt_next_qtd.to_le_bytes());
        out[8..12].copy_from_slice(&self.token.to_le_bytes());
        for (i, &p) in self.buf_ptr.iter().enumerate() {
            let off = 12 + i * 4;
            out[off..off + 4].copy_from_slice(&p.to_le_bytes());
        }
        out
    }

    #[inline]
    pub fn from_le_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut buf_ptr = [0u32; 5];
        for (i, slot) in buf_ptr.iter_mut().enumerate() {
            let off = 12 + i * 4;
            *slot = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        }
        Some(Self {
            next_qtd: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            alt_next_qtd: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            token: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            buf_ptr,
        })
    }

    #[inline]
    pub const fn status(&self) -> u8 {
        (self.token & 0xFF) as u8
    }

    #[inline]
    pub const fn is_active(&self) -> bool {
        (self.token & QTD_TOKEN_STATUS_ACTIVE) != 0
    }

    #[inline]
    pub const fn is_halted(&self) -> bool {
        (self.token & QTD_TOKEN_STATUS_HALTED) != 0
    }

    #[inline]
    pub const fn pid(&self) -> u32 {
        (self.token & QTD_TOKEN_PID_MASK) >> QTD_TOKEN_PID_SHIFT
    }

    #[inline]
    pub const fn total_bytes(&self) -> u16 {
        ((self.token & QTD_TOKEN_TOTAL_BYTES_MASK) >> QTD_TOKEN_TOTAL_BYTES_SHIFT) as u16
    }

    #[inline]
    pub const fn data_toggle(&self) -> bool {
        (self.token & QTD_TOKEN_DT) != 0
    }

    #[inline]
    pub const fn ioc(&self) -> bool {
        (self.token & QTD_TOKEN_IOC) != 0
    }
}
