#![forbid(unsafe_code)]

//! Wave 29 Track 4 (Phase 178) — Complete Intel 82545EM Copper PCI-X GbE (`8086:100f`)
//! Register Map, TX/RX Descriptor Bits, and 16-Byte Legacy TX/RX Descriptor LE Codecs.

/// Canonical `E1000_*` BAR0 register offsets.
pub const E1000_REG_CTRL: usize = 0x0000;
pub const E1000_REG_STATUS: usize = 0x0008;
pub const E1000_REG_EECD: usize = 0x0010;
pub const E1000_REG_EERD: usize = 0x0014;
pub const E1000_REG_CTRL_EXT: usize = 0x0018;
pub const E1000_REG_MDIC: usize = 0x0020;
pub const E1000_REG_ICR: usize = 0x00C0;
pub const E1000_REG_IMS: usize = 0x00D0;
pub const E1000_REG_IMC: usize = 0x00D8;
pub const E1000_REG_RCTL: usize = 0x0100;
pub const E1000_REG_TCTL: usize = 0x0400;
pub const E1000_REG_TIPG: usize = 0x0410;
pub const E1000_REG_RDBAL: usize = 0x2800;
pub const E1000_REG_RDBAH: usize = 0x2804;
pub const E1000_REG_RDLEN: usize = 0x2808;
pub const E1000_REG_RDH: usize = 0x2810;
pub const E1000_REG_RDT: usize = 0x2818;
pub const E1000_REG_RDTR: usize = 0x2820;
pub const E1000_REG_TDBAL: usize = 0x3800;
pub const E1000_REG_TDBAH: usize = 0x3804;
pub const E1000_REG_TDLEN: usize = 0x3808;
pub const E1000_REG_TDH: usize = 0x3810;
pub const E1000_REG_TDT: usize = 0x3818;
pub const E1000_REG_TIDV: usize = 0x3820;
pub const E1000_REG_MTA: usize = 0x5200;
pub const E1000_REG_RAL0: usize = 0x5400;
pub const E1000_REG_RAH0: usize = 0x5404;

/// `EECD` (`0x0010`) and `CTRL_EXT` (`0x0018`) bitmasks.
pub const E1000_EECD_SK: u32 = 1 << 0;
pub const E1000_EECD_CS: u32 = 1 << 1;
pub const E1000_EECD_DI: u32 = 1 << 2;
pub const E1000_EECD_DO: u32 = 1 << 3;
pub const E1000_EECD_REQ: u32 = 1 << 6;
pub const E1000_EECD_GNT: u32 = 1 << 7;
pub const E1000_EECD_PRES: u32 = 1 << 8;
pub const E1000_CTRL_EXT_EE_RST: u32 = 1 << 13;
pub const E1000_CTRL_EXT_LINK_MODE_MASK: u32 = 0x3 << 22;
pub const E1000_CTRL_EXT_DRV_LOAD: u32 = 1 << 28;

/// Legacy Transmit Descriptor `cmd` bits (`E1000_TXD_CMD_*`).
pub const E1000_TXD_CMD_EOP: u8 = 1 << 0;
pub const E1000_TXD_CMD_IFCS: u8 = 1 << 1;
pub const E1000_TXD_CMD_IC: u8 = 1 << 2;
pub const E1000_TXD_CMD_RS: u8 = 1 << 3;
pub const E1000_TXD_CMD_RPS: u8 = 1 << 4;
pub const E1000_TXD_CMD_DEXT: u8 = 1 << 5;
pub const E1000_TXD_CMD_VLE: u8 = 1 << 6;
pub const E1000_TXD_CMD_IDE: u8 = 1 << 7;

/// Legacy Receive Descriptor `status` bits (`E1000_RXD_STAT_*`).
pub const E1000_RXD_STAT_DD: u8 = 1 << 0;
pub const E1000_RXD_STAT_EOP: u8 = 1 << 1;
pub const E1000_RXD_STAT_IXSM: u8 = 1 << 2;
pub const E1000_RXD_STAT_VP: u8 = 1 << 3;
pub const E1000_RXD_STAT_TCPCS: u8 = 1 << 5;
pub const E1000_RXD_STAT_IPCS: u8 = 1 << 6;
pub const E1000_RXD_STAT_PIF: u8 = 1 << 7;

/// Legacy Receive Descriptor `errors` bits (`E1000_RXD_ERR_*`).
pub const E1000_RXD_ERR_CE: u8 = 1 << 0;
pub const E1000_RXD_ERR_SE: u8 = 1 << 1;
pub const E1000_RXD_ERR_SEQ: u8 = 1 << 2;
pub const E1000_RXD_ERR_CXE: u8 = 1 << 4;
pub const E1000_RXD_ERR_TCPE: u8 = 1 << 5;
pub const E1000_RXD_ERR_IPE: u8 = 1 << 6;
pub const E1000_RXD_ERR_RXE: u8 = 1 << 7;

/// 16-byte Intel 82545EM Legacy Transmit Descriptor LE Codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Em82545LegacyTxDescWire {
    pub buffer_addr: u64,
    pub length: u16,
    pub cso: u8,
    pub cmd: u8,
    pub status: u8,
    pub css: u8,
    pub special: u16,
}

impl Em82545LegacyTxDescWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new(buffer_addr: u64, length: u16, cmd: u8, special: u16) -> Self {
        Self {
            buffer_addr,
            length,
            cso: 0,
            cmd,
            status: 0,
            css: 0,
            special,
        }
    }

    #[inline]
    pub const fn is_eop(&self) -> bool {
        (self.cmd & E1000_TXD_CMD_EOP) != 0
    }

    #[inline]
    pub const fn is_dd(&self) -> bool {
        (self.status & 1) != 0
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.buffer_addr.to_le_bytes());
        out[8..10].copy_from_slice(&self.length.to_le_bytes());
        out[10] = self.cso;
        out[11] = self.cmd;
        out[12] = self.status;
        out[13] = self.css;
        out[14..16].copy_from_slice(&self.special.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            buffer_addr: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            length: u16::from_le_bytes([raw[8], raw[9]]),
            cso: raw[10],
            cmd: raw[11],
            status: raw[12],
            css: raw[13],
            special: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}

/// 16-byte Intel 82545EM Legacy Receive Descriptor LE Codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Em82545LegacyRxDescWire {
    pub buffer_addr: u64,
    pub length: u16,
    pub checksum: u16,
    pub status: u8,
    pub errors: u8,
    pub special: u16,
}

impl Em82545LegacyRxDescWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_armed(buffer_addr: u64) -> Self {
        Self {
            buffer_addr,
            length: 0,
            checksum: 0,
            status: 0,
            errors: 0,
            special: 0,
        }
    }

    #[inline]
    pub const fn is_dd(&self) -> bool {
        (self.status & E1000_RXD_STAT_DD) != 0
    }

    #[inline]
    pub const fn is_eop(&self) -> bool {
        (self.status & E1000_RXD_STAT_EOP) != 0
    }

    #[inline]
    pub const fn has_error(&self) -> bool {
        self.errors != 0
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.buffer_addr.to_le_bytes());
        out[8..10].copy_from_slice(&self.length.to_le_bytes());
        out[10..12].copy_from_slice(&self.checksum.to_le_bytes());
        out[12] = self.status;
        out[13] = self.errors;
        out[14..16].copy_from_slice(&self.special.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            buffer_addr: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            length: u16::from_le_bytes([raw[8], raw[9]]),
            checksum: u16::from_le_bytes([raw[10], raw[11]]),
            status: raw[12],
            errors: raw[13],
            special: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}
