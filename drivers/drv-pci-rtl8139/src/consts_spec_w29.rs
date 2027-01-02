#![forbid(unsafe_code)]

//! Wave 29 Track 4 (Phase 178) — Complete Realtek RTL8139 / RTL8139C+ (`10ec:8139`)
//! Register Map, C+ Command Bits, and 16-Byte C+ Ring Descriptor LE Codec.

/// Realtek RTL8139/RTL8139C+ BAR1 register offsets (complete map).
pub const RTL8139_REG_IDR0: usize = 0x00;
pub const RTL8139_REG_IDR1: usize = 0x01;
pub const RTL8139_REG_IDR2: usize = 0x02;
pub const RTL8139_REG_IDR3: usize = 0x03;
pub const RTL8139_REG_IDR4: usize = 0x04;
pub const RTL8139_REG_IDR5: usize = 0x05;
pub const RTL8139_REG_MAR0: usize = 0x08;
pub const RTL8139_REG_MAR4: usize = 0x0C;
pub const RTL8139_REG_TSD0: usize = 0x10;
pub const RTL8139_REG_TSD1: usize = 0x14;
pub const RTL8139_REG_TSD2: usize = 0x18;
pub const RTL8139_REG_TSD3: usize = 0x1C;
pub const RTL8139_REG_TSAD0: usize = 0x20;
pub const RTL8139_REG_TSAD1: usize = 0x24;
pub const RTL8139_REG_TSAD2: usize = 0x28;
pub const RTL8139_REG_TSAD3: usize = 0x2C;
pub const RTL8139_REG_TNPDS: usize = 0x20;
pub const RTL8139_REG_THPDS: usize = 0x28;
pub const RTL8139_REG_RBSTART: usize = 0x30;
pub const RTL8139_REG_ERBCR: usize = 0x34;
pub const RTL8139_REG_ERSR: usize = 0x36;
pub const RTL8139_REG_CR: usize = 0x37;
pub const RTL8139_REG_CAPR: usize = 0x38;
pub const RTL8139_REG_CBR: usize = 0x3A;
pub const RTL8139_REG_IMR: usize = 0x3C;
pub const RTL8139_REG_ISR: usize = 0x3E;
pub const RTL8139_REG_TCR: usize = 0x40;
pub const RTL8139_REG_RCR: usize = 0x44;
pub const RTL8139_REG_TCTR: usize = 0x48;
pub const RTL8139_REG_MPC: usize = 0x4C;
pub const RTL8139_REG_9346CR: usize = 0x50;
pub const RTL8139_REG_CONFIG0: usize = 0x51;
pub const RTL8139_REG_CONFIG1: usize = 0x52;
pub const RTL8139_REG_TIMERINT: usize = 0x54;
pub const RTL8139_REG_MSR: usize = 0x58;
pub const RTL8139_REG_CONFIG3: usize = 0x59;
pub const RTL8139_REG_CONFIG4: usize = 0x5A;
pub const RTL8139_REG_MULINT: usize = 0x5C;
pub const RTL8139_REG_RERID: usize = 0x5E;
pub const RTL8139_REG_TSAD: usize = 0x60;
pub const RTL8139_REG_BMCR: usize = 0x62;
pub const RTL8139_REG_BMSR: usize = 0x64;
pub const RTL8139_REG_ANAR: usize = 0x66;
pub const RTL8139_REG_ANLPAR: usize = 0x68;
pub const RTL8139_REG_ANER: usize = 0x6A;
pub const RTL8139_REG_CONFIG5: usize = 0xD8;
pub const RTL8139_REG_POLL: usize = 0xD9;
pub const RTL8139_REG_CPCR: usize = 0xE0;
pub const RTL8139_REG_RDSAR: usize = 0xE4;
pub const RTL8139_REG_ETTHR: usize = 0xEC;

/// RTL8139 `CR` (`0x37`) command bits.
pub const RTL8139_CR_BUFE: u8 = 1 << 0;
pub const RTL8139_CR_TE: u8 = 1 << 2;
pub const RTL8139_CR_RE: u8 = 1 << 3;
pub const RTL8139_CR_RST: u8 = 1 << 4;

/// RTL8139 `POLL` (`0xD9`) doorbell bits.
pub const RTL8139_POLL_HPQ: u8 = 1 << 7;
pub const RTL8139_POLL_NPQ: u8 = 1 << 6;
pub const RTL8139_POLL_FSWINT: u8 = 1 << 0;

/// RTL8139 `IMR`/`ISR` (`0x3C`/`0x3E`) interrupt status/mask bits.
pub const RTL8139_INT_ROK: u16 = 1 << 0;
pub const RTL8139_INT_RER: u16 = 1 << 1;
pub const RTL8139_INT_TOK: u16 = 1 << 2;
pub const RTL8139_INT_TER: u16 = 1 << 3;
pub const RTL8139_INT_RXOVW: u16 = 1 << 4;
pub const RTL8139_INT_PUN: u16 = 1 << 5;
pub const RTL8139_INT_FOVW: u16 = 1 << 6;
pub const RTL8139_INT_LENCHG: u16 = 1 << 13;
pub const RTL8139_INT_TIMEOUT: u16 = 1 << 14;
pub const RTL8139_INT_SERR: u16 = 1 << 15;

/// RTL8139C+ `CPCR` (`0xE0`) command bits.
pub const CP_TX_ENABLE: u16 = 1 << 0;
pub const CP_RX_ENABLE: u16 = 1 << 1;
pub const CP_MUL_RW: u16 = 1 << 3;
pub const CP_DAC: u16 = 1 << 4;
pub const CP_RX_CHKSUM: u16 = 1 << 5;
pub const CP_RX_VLAN: u16 = 1 << 6;
pub const CP_ENDIAN: u16 = 1 << 10;

/// RTL8139C+ 16-byte Descriptor `opts1` flag bits.
pub const RTL8139_CP_DESC_OWN: u32 = 1 << 31;
pub const RTL8139_CP_DESC_EOR: u32 = 1 << 30;
pub const RTL8139_CP_DESC_FS: u32 = 1 << 29;
pub const RTL8139_CP_DESC_LS: u32 = 1 << 28;
pub const RTL8139_CP_DESC_LGSEN: u32 = 1 << 27;
pub const RTL8139_CP_DESC_LEN_MASK: u32 = 0x0000_FFFF;

/// RTL8139C+ 16-byte Descriptor `opts2` VLAN tag field bits.
pub const RTL8139_CP_OPTS2_VLAN_TAG_MASK: u32 = 0x0000_FFFF;
pub const RTL8139_CP_OPTS2_RX_VLAN_TAGGED: u32 = 1 << 16;
pub const RTL8139_CP_OPTS2_TX_ADD_VLAN: u32 = 1 << 17;

/// Unified 16-byte Realtek RTL8139C+ Ring Descriptor (`opts1`, `opts2`, `addr: u64`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Rtl8139CpDescWire {
    pub opts1: u32,
    pub opts2: u32,
    pub addr: u64,
}

impl Rtl8139CpDescWire {
    pub const SIZE: usize = 16;
    pub const OWN: u32 = RTL8139_CP_DESC_OWN;
    pub const EOR: u32 = RTL8139_CP_DESC_EOR;
    pub const FS: u32 = RTL8139_CP_DESC_FS;
    pub const LS: u32 = RTL8139_CP_DESC_LS;
    pub const LGSEN: u32 = RTL8139_CP_DESC_LGSEN;
    pub const LEN_MASK: u32 = RTL8139_CP_DESC_LEN_MASK;

    #[inline]
    pub const fn new_tx(
        addr: u64,
        len: u16,
        own: bool,
        eor: bool,
        fs: bool,
        ls: bool,
        lgsen: bool,
        vlan_tag: Option<u16>,
    ) -> Self {
        let mut opts1 = len as u32;
        if own {
            opts1 |= Self::OWN;
        }
        if eor {
            opts1 |= Self::EOR;
        }
        if fs {
            opts1 |= Self::FS;
        }
        if ls {
            opts1 |= Self::LS;
        }
        if lgsen {
            opts1 |= Self::LGSEN;
        }
        let opts2 = match vlan_tag {
            Some(tag) => RTL8139_CP_OPTS2_TX_ADD_VLAN | (tag as u32),
            None => 0,
        };
        Self { opts1, opts2, addr }
    }

    #[inline]
    pub const fn new_rx(addr: u64, buf_len: u16, own: bool, eor: bool) -> Self {
        let mut opts1 = buf_len as u32;
        if own {
            opts1 |= Self::OWN;
        }
        if eor {
            opts1 |= Self::EOR;
        }
        Self {
            opts1,
            opts2: 0,
            addr,
        }
    }

    #[inline]
    pub const fn len(&self) -> u16 {
        (self.opts1 & Self::LEN_MASK) as u16
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub const fn own(&self) -> bool {
        (self.opts1 & Self::OWN) != 0
    }

    #[inline]
    pub const fn eor(&self) -> bool {
        (self.opts1 & Self::EOR) != 0
    }

    #[inline]
    pub const fn fs(&self) -> bool {
        (self.opts1 & Self::FS) != 0
    }

    #[inline]
    pub const fn ls(&self) -> bool {
        (self.opts1 & Self::LS) != 0
    }

    #[inline]
    pub const fn lgsen(&self) -> bool {
        (self.opts1 & Self::LGSEN) != 0
    }

    #[inline]
    pub const fn vlan_tag(&self) -> u16 {
        (self.opts2 & RTL8139_CP_OPTS2_VLAN_TAG_MASK) as u16
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.opts1.to_le_bytes());
        out[4..8].copy_from_slice(&self.opts2.to_le_bytes());
        out[8..16].copy_from_slice(&self.addr.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            opts1: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            opts2: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            addr: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}
