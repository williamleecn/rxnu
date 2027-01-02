#![forbid(unsafe_code)]

//! Wave 28 Track 4 (Phase 171) — Symbios/LSI 53C895A Ultra2 SCSI (`0x1000:0x0012`)
//! complete `ISTAT`/`DSTAT` bits, `CCNTL*` offsets, and SCRIPTS Block-Move 8-byte wire codec.

/// Chip Control registers (`CCNTL0 = 0x33`, `CCNTL1 = 0x34` on 53C895A spec sheet).
pub const LSI_REG_CCNTL0: usize = 0x33;
pub const LSI_REG_CCNTL1: usize = 0x34;

/// `LSI_REG_ISTAT` bit `4` (`0x10`): Semaphore (`SEM`).
pub const LSI_ISTAT_SEM: u8 = 0x10;

/// `LSI_REG_DSTAT` (`0x0C`) DMA Status register bit definitions.
pub const LSI_DSTAT_DFE: u8 = 0x80;
pub const LSI_DSTAT_MDPE: u8 = 0x40;
pub const LSI_DSTAT_BF: u8 = 0x20;
pub const LSI_DSTAT_ABRT: u8 = 0x10;
pub const LSI_DSTAT_SSI: u8 = 0x08;
pub const LSI_DSTAT_SIR: u8 = 0x04;
pub const LSI_DSTAT_IID: u8 = 0x01;

/// SCRIPTS Block-Move opcode/phase/length field masks.
pub const LSI_SCRIPTS_OP_MASK: u8 = 0xC0;
pub const LSI_SCRIPTS_PHASE_MASK: u8 = 0x07;
pub const LSI_SCRIPTS_PHASE_DATA_OUT: u8 = 0x00;
pub const LSI_SCRIPTS_PHASE_DATA_IN: u8 = 0x01;
pub const LSI_SCRIPTS_PHASE_CMD: u8 = 0x02;
pub const LSI_SCRIPTS_PHASE_STATUS: u8 = 0x03;
pub const LSI_SCRIPTS_PHASE_MSG_OUT: u8 = 0x06;
pub const LSI_SCRIPTS_PHASE_MSG_IN: u8 = 0x07;

/// 8-byte LSI 53C895A SCRIPTS Block-Move instruction (`[opcode_phase_len_le, addr_le]`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct LsiScriptsBlockMoveWire {
    pub opcode_phase_len: u32,
    pub addr: u32,
}

impl LsiScriptsBlockMoveWire {
    pub const SIZE: usize = 8;

    #[inline]
    pub const fn new(opcode_phase: u8, byte_len: u32, addr: u32) -> Self {
        Self {
            opcode_phase_len: ((opcode_phase as u32) << 24) | (byte_len & crate::LSI_SCRIPTS_DBC_MASK),
            addr,
        }
    }

    #[inline]
    pub const fn opcode_phase(&self) -> u8 {
        (self.opcode_phase_len >> 24) as u8
    }

    #[inline]
    pub const fn phase(&self) -> u8 {
        self.opcode_phase() & LSI_SCRIPTS_PHASE_MASK
    }

    #[inline]
    pub const fn byte_len(&self) -> u32 {
        self.opcode_phase_len & crate::LSI_SCRIPTS_DBC_MASK
    }

    #[inline]
    pub fn encode(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&self.opcode_phase_len.to_le_bytes());
        out[4..8].copy_from_slice(&self.addr.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            opcode_phase_len: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            addr: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

/// Returns `true` when `DSTAT` indicates a fatal DMA error (`MDPE`, `BF`, `ABRT`, or `IID`).
#[inline]
pub const fn lsi_has_fatal_dstat(dstat: u8) -> bool {
    (dstat & (LSI_DSTAT_MDPE | LSI_DSTAT_BF | LSI_DSTAT_ABRT | LSI_DSTAT_IID)) != 0
}

/// Returns `true` when `ISTAT` indicates a pending SCSI, DMA, or on-the-fly interrupt.
#[inline]
pub const fn lsi_has_pending_irq(istat: u8) -> bool {
    (istat & (crate::LSI_ISTAT_SIP | crate::LSI_ISTAT_DIP | crate::LSI_ISTAT_INTF)) != 0
}
