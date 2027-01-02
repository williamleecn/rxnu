#![forbid(unsafe_code)]

//! Wave 29 Track 2 (Phase 176) — Compute Express Link CXL 2.0/3.0 Type-3 Memory Expander
//! Complete DVSEC IDs, Register Block Identifiers, HDM Decoder Control Bits, Mailbox
//! Opcodes/Return Codes, and Pure LE `CxlMailboxCmdWire` / `CxlRegLocatorEntryWire` Codecs.

use super::*;

/// Packed 24-bit PCI class/subclass/prog-if code for CXL 2.0/3.0 Memory Expander (`0x050210`).
pub const PCI_CLASS_MEMORY_CXL: u32 = 0x05_02_10;

/// Complete CXL 2.0/3.0 DVSEC IDs under `CXL_DVSEC_VENDOR_ID` (`0x1E98`).
pub const CXL_DVSEC_ID_PCIE_CXL_DEVICE: u16 = 0x0000;
pub const CXL_DVSEC_ID_NON_CXL_FUNCTION_MAP: u16 = 0x0002;
pub const CXL_DVSEC_ID_EXTENSIONS_PORT: u16 = 0x0003;
pub const CXL_DVSEC_ID_GPF_PORT: u16 = 0x0004;
pub const CXL_DVSEC_ID_PCIE_FLEXBUS_PORT: u16 = 0x0007;
pub const CXL_DVSEC_ID_MLD: u16 = 0x0009;

/// CXL 2.0/3.0 Register Locator DVSEC Register Block Identifiers (`RBI`).
pub const CXL_REGLOC_RBI_EMPTY: u8 = 0;
pub const CXL_REGLOC_RBI_COMPONENT: u8 = 1;
pub const CXL_REGLOC_RBI_BAR_VIRTUALIZATION: u8 = 2;
pub const CXL_REGLOC_RBI_CXL_DEVICE: u8 = 3;
pub const CXL_REGLOC_RBI_CPM: u8 = 4;

/// CXL 2.0/3.0 §8.2.4.19.6 HDM Decoder Control register bit definitions.
pub const CXL_HDM_DEC_CTRL_INTERLEAVE_GRANULARITY_MASK: u32 = 0x0000_000F;
pub const CXL_HDM_DEC_CTRL_INTERLEAVE_WAYS_SHIFT: u32 = 4;
pub const CXL_HDM_DEC_CTRL_INTERLEAVE_WAYS_MASK: u32 = 0x0000_00F0;
pub const CXL_HDM_DEC_CTRL_LOCK_ON_COMMIT: u32 = 1 << 8;
pub const CXL_HDM_DEC_CTRL_COMMIT: u32 = 1 << 9;
pub const CXL_HDM_DEC_CTRL_COMMITTED: u32 = 1 << 10;
pub const CXL_HDM_DEC_CTRL_ERR_NOT_COMMITTED: u32 = 1 << 11;
pub const CXL_HDM_DEC_CTRL_TARGET_TYPE_SHIFT: u32 = 12;
pub const CXL_HDM_DEC_CTRL_TARGET_TYPE_MASK: u32 = 1 << 12;
pub const CXL_HDM_DEC_CTRL_TARGET_TYPE_MEM_EXPANDER: u32 = 1 << 12;
pub const CXL_HDM_DEC_CTRL_SKIP_EXTENDED_INTERLEAVE: u32 = 1 << 13;

/// Spec-named CXL 2.0/3.0 Primary Mailbox opcode aliases & missing opcodes.
pub const CXL_MBOX_OP_EVENTS_GET: u16 = CXL_MBOX_OP_EVENTS_GET_RECORDS;
pub const CXL_MBOX_OP_EVENTS_CLEAR: u16 = 0x0101;
pub const CXL_MBOX_OP_FIRMWARE_GET_INFO: u16 = CXL_MBOX_OP_FW_UPDATE_GET_INFO;
pub const CXL_MBOX_OP_IDENTIFY_MEM_DEV: u16 = CXL_MBOX_OP_IDENTIFY_MEMDEV;
pub const CXL_MBOX_OP_MEDIA_GET_HEALTH_INFO: u16 = CXL_MBOX_OP_GET_HEALTH_INFO;

/// Additional CXL 2.0/3.0 Primary Mailbox return codes (existing `0x0000..=0x0004` in `consts.rs`).
pub const CXL_MBOX_RET_RETRY_REQUIRED: u16 = 0x0005;
pub const CXL_MBOX_RET_BUSY: u16 = 0x0006;

/// `8`-byte CXL 2.0/3.0 Primary Mailbox Command Register pure LE codec
/// (`opcode: u16` at bits `0..16`, 21-bit `payload_len: u32` at bits `16..37`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CxlMailboxCmdWire {
    pub opcode: u16,
    pub payload_len: u32,
}

impl CxlMailboxCmdWire {
    pub const SIZE: usize = 8;

    #[inline]
    pub const fn new(opcode: u16, payload_len: u32) -> Self {
        Self {
            opcode,
            payload_len: payload_len & (CXL_MB_CMD_PAYLOAD_LEN_MASK as u32),
        }
    }

    #[inline]
    pub const fn encode_u64(&self) -> u64 {
        (self.opcode as u64)
            | (((self.payload_len as u64) & CXL_MB_CMD_PAYLOAD_LEN_MASK)
                << CXL_MB_CMD_PAYLOAD_LEN_SHIFT)
    }

    #[inline]
    pub const fn decode_u64(raw: u64) -> Self {
        Self {
            opcode: (raw & CXL_MB_CMD_OPCODE_MASK) as u16,
            payload_len: ((raw >> CXL_MB_CMD_PAYLOAD_LEN_SHIFT) & CXL_MB_CMD_PAYLOAD_LEN_MASK)
                as u32,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        self.encode_u64().to_le_bytes()
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let val = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        Some(Self::decode_u64(val))
    }
}

/// `8`-byte CXL 2.0/3.0 Register Locator DVSEC Entry pure LE codec
/// (`bar_id: 3 bits [0..3]`, `rbi: 8 bits [8..16]`, `offset: upper 48 bits [16..64]`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CxlRegLocatorEntryWire {
    pub bar_id: u8,
    pub rbi: u8,
    pub offset: u64,
}

impl CxlRegLocatorEntryWire {
    pub const SIZE: usize = 8;

    #[inline]
    pub const fn new(bar_id: u8, rbi: u8, offset: u64) -> Self {
        Self {
            bar_id: bar_id & 0x07,
            rbi,
            offset: offset & !0xFFFF,
        }
    }

    #[inline]
    pub const fn encode_u64(&self) -> u64 {
        ((self.bar_id & 0x07) as u64) | ((self.rbi as u64) << 8) | (self.offset & !0xFFFF)
    }

    #[inline]
    pub const fn decode_u64(raw: u64) -> Self {
        Self {
            bar_id: (raw & 0x07) as u8,
            rbi: ((raw >> 8) & 0xFF) as u8,
            offset: raw & !0xFFFF,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        self.encode_u64().to_le_bytes()
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let val = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        Some(Self::decode_u64(val))
    }
}
