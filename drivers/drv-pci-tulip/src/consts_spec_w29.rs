#![forbid(unsafe_code)]

//! Wave 29 Track 4 (Phase 178) — Complete DECchip 21140/21143 Tulip (`1011:0009`/`0019`)
//! CSR0..CSR15 Byte Offsets, CSR5/CSR6 Bitfields, and 16-Byte `TulipDesc32Wire` LE Codec.

/// Alternate DECchip 21140 PCI Device ID (`1011:0009`).
pub const TULIP_21140_PCI_DEVICE_ID: u16 = 0x0009;

/// Complete CSR0..CSR15 byte offsets (8-byte stride on PCI MMIO/IO BAR).
pub const CSR0_BUS_MODE: usize = 0x00;
pub const CSR1_TX_POLL: usize = 0x08;
pub const CSR2_RX_POLL: usize = 0x10;
pub const CSR3_RX_LIST: usize = 0x18;
pub const CSR4_TX_LIST: usize = 0x20;
pub const CSR5_STATUS: usize = 0x28;
pub const CSR6_OPMODE: usize = 0x30;
pub const CSR7_IEN: usize = 0x38;
pub const CSR8_MISSED: usize = 0x40;
pub const CSR9_SROM_MII: usize = 0x48;
pub const CSR10_BOOT_ROM: usize = 0x50;
pub const CSR11_GP_TIMER: usize = 0x58;
pub const CSR12_SIA_STATUS: usize = 0x60;
pub const CSR13_SIA_CONN: usize = 0x68;
pub const CSR14_SIA_TXRX: usize = 0x70;
pub const CSR15_SIA_GEN: usize = 0x78;

/// Complete `CSR5` (`0x28`) Interrupt Status & Process State bits.
pub const TULIP_CSR5_TI: u32 = 1 << 0;
pub const TULIP_CSR5_TPS: u32 = 1 << 1;
pub const TULIP_CSR5_TU: u32 = 1 << 2;
pub const TULIP_CSR5_TJT: u32 = 1 << 3;
pub const TULIP_CSR5_LNP_ANC: u32 = 1 << 4;
pub const TULIP_CSR5_UNF: u32 = 1 << 5;
pub const TULIP_CSR5_RI: u32 = 1 << 6;
pub const TULIP_CSR5_RU: u32 = 1 << 7;
pub const TULIP_CSR5_RPS: u32 = 1 << 8;
pub const TULIP_CSR5_RWT: u32 = 1 << 9;
pub const TULIP_CSR5_ETI: u32 = 1 << 10;
pub const TULIP_CSR5_GPT: u32 = 1 << 11;
pub const TULIP_CSR5_LNK_FAIL: u32 = 1 << 12;
pub const TULIP_CSR5_FBE: u32 = 1 << 13;
pub const TULIP_CSR5_ERI: u32 = 1 << 14;
pub const TULIP_CSR5_AIS: u32 = 1 << 15;
pub const TULIP_CSR5_NIS: u32 = 1 << 16;
pub const TULIP_CSR5_RS_MASK: u32 = 0x7 << 17;
pub const TULIP_CSR5_TS_MASK: u32 = 0x7 << 20;
pub const TULIP_CSR5_EB_MASK: u32 = 0x7 << 23;

/// Complete `CSR6` (`0x30`) Operation Mode bits.
pub const TULIP_CSR6_HP: u32 = 1 << 0;
pub const TULIP_CSR6_SR: u32 = 1 << 1;
pub const TULIP_CSR6_HO: u32 = 1 << 2;
pub const TULIP_CSR6_PB: u32 = 1 << 3;
pub const TULIP_CSR6_IF: u32 = 1 << 4;
pub const TULIP_CSR6_SB: u32 = 1 << 5;
pub const TULIP_CSR6_PR: u32 = 1 << 6;
pub const TULIP_CSR6_PM: u32 = 1 << 7;
pub const TULIP_CSR6_FD: u32 = 1 << 9;
pub const TULIP_CSR6_OM_MASK: u32 = 0x3 << 10;
pub const TULIP_CSR6_ST: u32 = 1 << 13;
pub const TULIP_CSR6_TR_MASK: u32 = 0x3 << 14;
pub const TULIP_CSR6_CA: u32 = 1 << 17;
pub const TULIP_CSR6_PS: u32 = 1 << 18;
pub const TULIP_CSR6_HBD: u32 = 1 << 19;
pub const TULIP_CSR6_SF: u32 = 1 << 21;
pub const TULIP_CSR6_TTM: u32 = 1 << 22;
pub const TULIP_CSR6_PCS: u32 = 1 << 23;
pub const TULIP_CSR6_SCR: u32 = 1 << 24;
pub const TULIP_CSR6_MBO: u32 = 1 << 25;
pub const TULIP_CSR6_RA: u32 = 1 << 30;
pub const TULIP_CSR6_SC: u32 = 1 << 31;

/// `TulipDesc32Wire` control/status bit masks.
pub const TULIP_DESC32_OWN: u32 = 1 << 31;
pub const TULIP_DESC32_IC: u32 = 1 << 31;
pub const TULIP_DESC32_LS: u32 = 1 << 30;
pub const TULIP_DESC32_FS: u32 = 1 << 29;
pub const TULIP_DESC32_SET: u32 = 1 << 27;
pub const TULIP_DESC32_TER: u32 = 1 << 25;
pub const TULIP_DESC32_TCH: u32 = 1 << 24;
pub const TULIP_DESC32_BUF1_SIZE_MASK: u32 = 0x0000_07FF;
pub const TULIP_DESC32_BUF2_SIZE_SHIFT: u32 = 11;
pub const TULIP_DESC32_BUF2_SIZE_MASK: u32 = 0x0000_07FF << 11;

/// Unified 16-byte DECchip 21140/21143 Tulip 32-bit Descriptor LE Codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TulipDesc32Wire {
    pub status: u32,
    pub ctrl: u32,
    pub buf1_addr: u32,
    pub buf2_next_addr: u32,
}

impl TulipDesc32Wire {
    pub const SIZE: usize = 16;
    pub const OWN: u32 = TULIP_DESC32_OWN;
    pub const IC: u32 = TULIP_DESC32_IC;
    pub const LS: u32 = TULIP_DESC32_LS;
    pub const FS: u32 = TULIP_DESC32_FS;
    pub const SET: u32 = TULIP_DESC32_SET;
    pub const TCH: u32 = TULIP_DESC32_TCH;
    pub const TER: u32 = TULIP_DESC32_TER;

    #[inline]
    pub const fn new(
        status: u32,
        ctrl: u32,
        buf1_addr: u32,
        buf2_next_addr: u32,
    ) -> Self {
        Self {
            status,
            ctrl,
            buf1_addr,
            buf2_next_addr,
        }
    }

    #[inline]
    pub const fn pack_ctrl(flags: u32, buf1_size: u16, buf2_size: u16) -> u32 {
        (flags & !(TULIP_DESC32_BUF1_SIZE_MASK | TULIP_DESC32_BUF2_SIZE_MASK))
            | ((buf1_size as u32) & TULIP_DESC32_BUF1_SIZE_MASK)
            | (((buf2_size as u32) & 0x07FF) << TULIP_DESC32_BUF2_SIZE_SHIFT)
    }

    #[inline]
    pub const fn own(&self) -> bool {
        (self.status & Self::OWN) != 0
    }

    #[inline]
    pub const fn ic(&self) -> bool {
        (self.ctrl & Self::IC) != 0
    }

    #[inline]
    pub const fn ls(&self) -> bool {
        (self.ctrl & Self::LS) != 0
    }

    #[inline]
    pub const fn fs(&self) -> bool {
        (self.ctrl & Self::FS) != 0
    }

    #[inline]
    pub const fn is_set(&self) -> bool {
        (self.ctrl & Self::SET) != 0
    }

    #[inline]
    pub const fn tch(&self) -> bool {
        (self.ctrl & Self::TCH) != 0
    }

    #[inline]
    pub const fn ter(&self) -> bool {
        (self.ctrl & Self::TER) != 0
    }

    #[inline]
    pub const fn buf1_size(&self) -> u16 {
        (self.ctrl & TULIP_DESC32_BUF1_SIZE_MASK) as u16
    }

    #[inline]
    pub const fn buf2_size(&self) -> u16 {
        ((self.ctrl & TULIP_DESC32_BUF2_SIZE_MASK) >> TULIP_DESC32_BUF2_SIZE_SHIFT) as u16
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.status.to_le_bytes());
        out[4..8].copy_from_slice(&self.ctrl.to_le_bytes());
        out[8..12].copy_from_slice(&self.buf1_addr.to_le_bytes());
        out[12..16].copy_from_slice(&self.buf2_next_addr.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            status: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            ctrl: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            buf1_addr: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            buf2_next_addr: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}
