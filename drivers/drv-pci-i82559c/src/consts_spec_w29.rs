#![forbid(unsafe_code)]

//! Wave 29 Track 4 (Phase 178) — Complete Intel 82559C / 82557 (`fxp`, `8086:1229`/`1209`)
//! CSR Offsets, CU/RU Commands, CB Action Commands, and 16-Byte `FxpCbHeaderWire`/`FxpRfdHeaderWire`.

/// Alternate Intel 82557/82551 `fxp` PCI Device ID (`8086:1209`).
pub const I82557_PCI_DEVICE_ID: u16 = 0x1209;

/// Complete `fxp` SCB/CSR register offsets.
pub const FXP_CSR_SCB_STATUS: usize = 0x00;
pub const FXP_CSR_SCB_RUSCUS: usize = 0x00;
pub const FXP_CSR_SCB_ACK: usize = 0x01;
pub const FXP_CSR_SCB_CMD: usize = 0x02;
pub const FXP_CSR_SCB_IC: usize = 0x03;
pub const FXP_CSR_SCB_GENERAL_PTR: usize = 0x04;
pub const FXP_CSR_PORT: usize = 0x08;
pub const FXP_CSR_FLASH_CTRL: usize = 0x0C;
pub const FXP_CSR_EEPROM_CTRL: usize = 0x0E;
pub const FXP_CSR_MDI_CTRL: usize = 0x10;

/// Complete Command Unit (`CU`) commands for `SCB_CMD`.
pub const FXP_CU_NOP: u8 = 0x00;
pub const FXP_CU_START: u8 = 0x10;
pub const FXP_CU_RESUME: u8 = 0x20;
pub const FXP_CU_LOAD_DUMP_ADDR: u8 = 0x40;
pub const FXP_CU_DUMP_STATS: u8 = 0x50;
pub const FXP_CU_LOAD_BASE: u8 = 0x60;
pub const FXP_CU_DUMP_RESET_STATS: u8 = 0x70;
pub const FXP_CU_STATIC_RESUME: u8 = 0xA0;

/// Complete Receive Unit (`RU`) commands for `SCB_CMD`.
pub const FXP_RU_NOP: u8 = 0x00;
pub const FXP_RU_START: u8 = 0x01;
pub const FXP_RU_RESUME: u8 = 0x02;
pub const FXP_RU_ABORT: u8 = 0x04;
pub const FXP_RU_LOAD_HDS: u8 = 0x05;
pub const FXP_RU_LOAD_BASE: u8 = 0x06;

/// CB Action Commands and control flags (`command: u16`).
pub const FXP_CB_CMD_NOP: u16 = 0;
pub const FXP_CB_CMD_IA_SETUP: u16 = 1;
pub const FXP_CB_CMD_CONFIGURE: u16 = 2;
pub const FXP_CB_CMD_MC_SETUP: u16 = 3;
pub const FXP_CB_CMD_TRANSMIT: u16 = 4;
pub const FXP_CB_CMD_LOAD_MICROCODE: u16 = 5;
pub const FXP_CB_CMD_DUMP: u16 = 6;
pub const FXP_CB_CMD_DIAGNOSE: u16 = 7;
pub const FXP_CB_CMD_EL: u16 = 0x8000;
pub const FXP_CB_CMD_S: u16 = 0x4000;
pub const FXP_CB_CMD_I: u16 = 0x2000;
pub const FXP_CB_CMD_OPCODE_MASK: u16 = 0x0007;

/// 16-byte Intel 82559C/82557 Control Block (`CB`) Header LE Codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct FxpCbHeaderWire {
    pub status: u16,
    pub command: u16,
    pub link_addr: u32,
    pub param0: u32,
    pub param1: u32,
}

impl FxpCbHeaderWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new(status: u16, command: u16, link_addr: u32, param0: u32, param1: u32) -> Self {
        Self {
            status,
            command,
            link_addr,
            param0,
            param1,
        }
    }

    #[inline]
    pub const fn opcode(&self) -> u16 {
        self.command & FXP_CB_CMD_OPCODE_MASK
    }

    #[inline]
    pub const fn is_el(&self) -> bool {
        (self.command & FXP_CB_CMD_EL) != 0
    }

    #[inline]
    pub const fn is_suspend(&self) -> bool {
        (self.command & FXP_CB_CMD_S) != 0
    }

    #[inline]
    pub const fn is_interrupt(&self) -> bool {
        (self.command & FXP_CB_CMD_I) != 0
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link_addr.to_le_bytes());
        out[8..12].copy_from_slice(&self.param0.to_le_bytes());
        out[12..16].copy_from_slice(&self.param1.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link_addr: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            param0: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            param1: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 16-byte Intel 82559C/82557 Receive Frame Descriptor (`RFD`) Header LE Codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct FxpRfdHeaderWire {
    pub status: u16,
    pub command: u16,
    pub link_addr: u32,
    pub rbd_addr: u32,
    pub count: u16,
    pub size: u16,
}

impl FxpRfdHeaderWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new(
        status: u16,
        command: u16,
        link_addr: u32,
        rbd_addr: u32,
        count: u16,
        size: u16,
    ) -> Self {
        Self {
            status,
            command,
            link_addr,
            rbd_addr,
            count,
            size,
        }
    }

    #[inline]
    pub const fn actual_bytes(&self) -> u16 {
        self.count & 0x3FFF
    }

    #[inline]
    pub const fn is_eof(&self) -> bool {
        (self.count & 0x8000) != 0
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link_addr.to_le_bytes());
        out[8..12].copy_from_slice(&self.rbd_addr.to_le_bytes());
        out[12..14].copy_from_slice(&self.count.to_le_bytes());
        out[14..16].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link_addr: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            rbd_addr: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            count: u16::from_le_bytes([raw[12], raw[13]]),
            size: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}
