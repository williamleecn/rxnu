#![forbid(unsafe_code)]

//! Wave 29 Track 3 (Phase 177): Intel EHCI 1.0 complete capability & operational offsets,
//! `PORTSC` bits, `QTD_TOKEN_*` bitfields, horizontal link pointer types, 32-byte
//! `Ehci2Qtd32Wire` pure LE codec, and ICH9/Controller-2 companion `USBLEGSUP`/`USBLEGCTLSTS`
//! EECP pre-OS BIOS-to-OS handoff constants.

// ---------------------------------------------------------------------------
// EHCI 1.0 Capability Register Offsets (BAR0 + 0x00)
// ---------------------------------------------------------------------------

pub const EHCI2_SPEC_CAP_CAPLENGTH: usize = 0x00;
pub const EHCI2_SPEC_CAP_HCIVERSION: usize = 0x02;
pub const EHCI2_SPEC_CAP_HCSPARAMS: usize = 0x04;
pub const EHCI2_SPEC_CAP_HCCPARAMS: usize = 0x08;
pub const EHCI2_SPEC_CAP_HCSP_PORTROUTE: usize = 0x0C;

// ---------------------------------------------------------------------------
// EHCI 1.0 Operational Register Offsets (BAR0 + CAPLENGTH)
// ---------------------------------------------------------------------------

pub const EHCI2_SPEC_OP_USBCMD: usize = 0x00;
pub const EHCI2_SPEC_OP_USBSTS: usize = 0x04;
pub const EHCI2_SPEC_OP_USBINTR: usize = 0x08;
pub const EHCI2_SPEC_OP_FRINDEX: usize = 0x0C;
pub const EHCI2_SPEC_OP_CTRLDSSEGMENT: usize = 0x10;
pub const EHCI2_SPEC_OP_PERIODICLISTBASE: usize = 0x14;
pub const EHCI2_SPEC_OP_ASYNCLISTADDR: usize = 0x18;
pub const EHCI2_SPEC_OP_CONFIGFLAG: usize = 0x40;
pub const EHCI2_SPEC_OP_PORTSC_BASE: usize = 0x44;

// ---------------------------------------------------------------------------
// EHCI 1.0 PORTSC Register Bit Definitions (Section 2.3.9)
// ---------------------------------------------------------------------------

pub const EHCI2_SPEC_PORTSC_CCS: u32 = 1 << 0;
pub const EHCI2_SPEC_PORTSC_CSC: u32 = 1 << 1;
pub const EHCI2_SPEC_PORTSC_PED: u32 = 1 << 2;
pub const EHCI2_SPEC_PORTSC_PEC: u32 = 1 << 3;
pub const EHCI2_SPEC_PORTSC_OCA: u32 = 1 << 4;
pub const EHCI2_SPEC_PORTSC_OCC: u32 = 1 << 5;
pub const EHCI2_SPEC_PORTSC_FPR: u32 = 1 << 6;
pub const EHCI2_SPEC_PORTSC_SUSP: u32 = 1 << 7;
pub const EHCI2_SPEC_PORTSC_PR: u32 = 1 << 8;
pub const EHCI2_SPEC_PORTSC_LS_MASK: u32 = 0x0000_0C00;
pub const EHCI2_SPEC_PORTSC_PP: u32 = 1 << 12;
pub const EHCI2_SPEC_PORTSC_PO: u32 = 1 << 13;
pub const EHCI2_SPEC_PORTSC_PIC_MASK: u32 = 0x0000_C000;
pub const EHCI2_SPEC_PORTSC_PTC_MASK: u32 = 0x000F_0000;

// ---------------------------------------------------------------------------
// EHCI 1.0 Horizontal Link Pointer Types (Section 3.1 / Table 3-1)
// ---------------------------------------------------------------------------

pub const EHCI2_LINK_TERM: u32 = 1;
pub const EHCI2_LINK_TYP_ITD: u32 = 0;
pub const EHCI2_LINK_TYP_QH: u32 = 1;
pub const EHCI2_LINK_TYP_SITD: u32 = 2;
pub const EHCI2_LINK_TYP_FSTN: u32 = 3;
pub const EHCI2_LINK_TYP_SHIFT: u32 = 1;
pub const EHCI2_LINK_TYP_MASK: u32 = 0x0000_0006;
pub const EHCI2_LINK_ADDR_MASK: u32 = 0xFFFF_FFE0;

// ---------------------------------------------------------------------------
// EHCI 1.0 qTD Token Bit Definitions (Section 3.5.3)
// ---------------------------------------------------------------------------

pub const EHCI2_QTD_TOKEN_STATUS_PING_STATE: u32 = 0x01;
pub const EHCI2_QTD_TOKEN_STATUS_SPLIT_XSTATE: u32 = 0x02;
pub const EHCI2_QTD_TOKEN_STATUS_MISSED_UFRAME: u32 = 0x04;
pub const EHCI2_QTD_TOKEN_STATUS_XACTERR: u32 = 0x08;
pub const EHCI2_QTD_TOKEN_STATUS_BABBLE: u32 = 0x10;
pub const EHCI2_QTD_TOKEN_STATUS_BUF_ERR: u32 = 0x20;
pub const EHCI2_QTD_TOKEN_STATUS_HALTED: u32 = 0x40;
pub const EHCI2_QTD_TOKEN_STATUS_ACTIVE: u32 = 0x80;
pub const EHCI2_QTD_TOKEN_PID_OUT: u32 = 0;
pub const EHCI2_QTD_TOKEN_PID_IN: u32 = 1;
pub const EHCI2_QTD_TOKEN_PID_SETUP: u32 = 2;
pub const EHCI2_QTD_TOKEN_PID_SHIFT: u32 = 8;
pub const EHCI2_QTD_TOKEN_IOC: u32 = 1 << 15;
pub const EHCI2_QTD_TOKEN_DT: u32 = 1 << 31;

// ---------------------------------------------------------------------------
// ICH9 / EHCI2 Companion EECP USBLEGSUP & USBLEGCTLSTS BIOS-to-OS Handoff
// ---------------------------------------------------------------------------

pub const EHCI2_HCCPARAMS_EECP_SHIFT: u32 = 8;
pub const EHCI2_HCCPARAMS_EECP_MASK: u32 = 0x0000_FF00;
pub const EHCI2_EECP_CAP_ID_LEGACY: u8 = 0x01;

pub const EHCI2_USBLEGSUP_OFF: usize = 0x00;
pub const EHCI2_USBLEGSUP_CAP_ID_MASK: u32 = 0x0000_00FF;
pub const EHCI2_USBLEGSUP_NEXT_EECP_MASK: u32 = 0x0000_FF00;
pub const EHCI2_USBLEGSUP_HC_BIOS_OWNED: u32 = 1 << 16;
pub const EHCI2_USBLEGSUP_HC_OS_OWNED: u32 = 1 << 24;

pub const EHCI2_USBLEGCTLSTS_OFF: usize = 0x04;
pub const EHCI2_USBLEGCTLSTS_SMI_USB_EN: u32 = 1 << 0;
pub const EHCI2_USBLEGCTLSTS_SMI_ERR_EN: u32 = 1 << 1;
pub const EHCI2_USBLEGCTLSTS_SMI_PCD_EN: u32 = 1 << 2;
pub const EHCI2_USBLEGCTLSTS_SMI_FLR_EN: u32 = 1 << 3;
pub const EHCI2_USBLEGCTLSTS_SMI_HSE_EN: u32 = 1 << 4;
pub const EHCI2_USBLEGCTLSTS_SMI_AA_EN: u32 = 1 << 5;
pub const EHCI2_USBLEGCTLSTS_SMI_OS_OWN_EN: u32 = 1 << 13;
pub const EHCI2_USBLEGCTLSTS_SMI_PCI_CMD_EN: u32 = 1 << 14;
pub const EHCI2_USBLEGCTLSTS_SMI_BAR_EN: u32 = 1 << 15;
pub const EHCI2_USBLEGCTLSTS_SMI_OS_OWN_STS: u32 = 1 << 29;
pub const EHCI2_USBLEGCTLSTS_SMI_PCI_CMD_STS: u32 = 1 << 30;
pub const EHCI2_USBLEGCTLSTS_SMI_BAR_STS: u32 = 1 << 31;

#[inline]
pub const fn ehci2_eecp_offset(hccparams: u32) -> u8 {
    ((hccparams & EHCI2_HCCPARAMS_EECP_MASK) >> EHCI2_HCCPARAMS_EECP_SHIFT) as u8
}

#[inline]
pub const fn ehci2_is_os_owned(usblegsup: u32) -> bool {
    (usblegsup & EHCI2_USBLEGSUP_HC_OS_OWNED) != 0
        && (usblegsup & EHCI2_USBLEGSUP_HC_BIOS_OWNED) == 0
}

/// 32-byte EHCI 1.0 Queue Element Transfer Descriptor (`qTD`) pure little-endian wire codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Ehci2Qtd32Wire {
    pub next_qtd: u32,
    pub alt_next_qtd: u32,
    pub token: u32,
    pub buf_ptr: [u32; 5],
}

impl Ehci2Qtd32Wire {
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
}
