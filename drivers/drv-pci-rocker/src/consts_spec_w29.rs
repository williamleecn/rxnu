#![forbid(unsafe_code)]

//! Wave 29 Track 4 (Phase 178) — Complete QEMU Rocker OF-DPA Hardware Switch (`1b36:0006`)
//! BAR0 MMIO Offsets, OF-DPA Flow Table IDs, Command Opcodes, and 8-Byte `RockerTlvHeaderWire`.

/// Complete BAR0 MMIO offsets (`hw/net/rocker/rocker_hw.h`).
pub const ROCKER_MMIO_BOGUS_REG0: usize = 0x0000;
pub const ROCKER_MMIO_BOGUS_REG1: usize = 0x0004;
pub const ROCKER_MMIO_BOGUS_REG2: usize = 0x0008;
pub const ROCKER_MMIO_BOGUS_REG3: usize = 0x000C;
pub const ROCKER_MMIO_TEST_REG: usize = 0x0010;
pub const ROCKER_MMIO_TEST_REG64: usize = 0x0018;
pub const ROCKER_MMIO_TEST_IRQ: usize = 0x0020;
pub const ROCKER_MMIO_TEST_DMA_ADDR: usize = 0x0028;
pub const ROCKER_MMIO_TEST_DMA_SIZE: usize = 0x0030;
pub const ROCKER_MMIO_TEST_DMA_CTRL: usize = 0x0034;
pub const ROCKER_MMIO_IRQ_STATUS: usize = 0x0050;
pub const ROCKER_MMIO_IRQ_MASK: usize = 0x0054;
pub const ROCKER_MMIO_PORT_PHYS_COUNT: usize = 0x0304;
pub const ROCKER_MMIO_PORT_PHYS_LINK_STATUS: usize = 0x0310;
pub const ROCKER_MMIO_PORT_PHYS_ENABLE: usize = 0x0318;
pub const ROCKER_MMIO_SWITCH_ID: usize = 0x0320;

/// OF-DPA Hardware Flow Table IDs.
pub const ROCKER_OF_DPA_TABLE_ID_INGRESS_PORT: u8 = 0;
pub const ROCKER_OF_DPA_TABLE_ID_VLAN: u8 = 10;
pub const ROCKER_OF_DPA_TABLE_ID_TERMINATION_MAC: u8 = 20;
pub const ROCKER_OF_DPA_TABLE_ID_UNICAST_ROUTING: u8 = 30;
pub const ROCKER_OF_DPA_TABLE_ID_MULTICAST_ROUTING: u8 = 40;
pub const ROCKER_OF_DPA_TABLE_ID_BRIDGING: u8 = 50;
pub const ROCKER_OF_DPA_TABLE_ID_ACL_POLICY: u8 = 60;

/// Complete Rocker OF-DPA Management Command Opcodes.
pub const ROCKER_CMD_GET_PORT_SETTINGS: u16 = 1;
pub const ROCKER_CMD_SET_PORT_SETTINGS: u16 = 2;
pub const ROCKER_CMD_OF_DPA_FLOW_ADD: u16 = 7;
pub const ROCKER_CMD_OF_DPA_FLOW_MOD: u16 = 8;
pub const ROCKER_CMD_OF_DPA_FLOW_DEL: u16 = 9;
pub const ROCKER_CMD_OF_DPA_FLOW_GET_STATS: u16 = 10;
pub const ROCKER_CMD_OF_DPA_GROUP_ADD: u16 = 11;
pub const ROCKER_CMD_OF_DPA_GROUP_MOD: u16 = 12;
pub const ROCKER_CMD_OF_DPA_GROUP_DEL: u16 = 13;
pub const ROCKER_CMD_OF_DPA_GROUP_GET_STATS: u16 = 14;

/// 8-byte aligned Rocker TLV header (`tlv_type: u32, tlv_len: u16, reserved: u16`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct RockerTlvHeaderWire {
    pub tlv_type: u32,
    pub tlv_len: u16,
    pub reserved: u16,
}

impl RockerTlvHeaderWire {
    pub const SIZE: usize = 8;

    #[inline]
    pub const fn new(tlv_type: u32, tlv_len: u16) -> Self {
        Self {
            tlv_type,
            tlv_len,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn aligned_total_len(&self) -> usize {
        let raw_total = Self::SIZE + (self.tlv_len as usize);
        (raw_total + 7) & !7
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.tlv_type.to_le_bytes());
        out[4..6].copy_from_slice(&self.tlv_len.to_le_bytes());
        out[6..8].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            tlv_type: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            tlv_len: u16::from_le_bytes([raw[4], raw[5]]),
            reserved: u16::from_le_bytes([raw[6], raw[7]]),
        })
    }
}
