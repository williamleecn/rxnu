#![forbid(unsafe_code)]

//! Authentic QEMU 7.2.22 `hw/cxl` Capability, Mailbox, `Identify Memory Device` (`67B`),
//! `CDAT` (`40B`) Wire Codecs, `BAR2` Seeding/Mailbox Evaluator, and `CxlType3Telemetry`.

use crate::consts::*;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CxlDevCapEntryWire {
    pub cap_id: u16,
    pub version: u8,
    pub offset: u32,
    pub length: u32,
}

impl CxlDevCapEntryWire {
    pub const SIZE: usize = CXL_DEV_CAP_DESC_BYTES;

    #[inline]
    pub const fn new(cap_id: u16, version: u8, offset: u32, length: u32) -> Self {
        Self { cap_id, version, offset, length }
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        let hdr = (self.cap_id as u32) | ((self.version as u32) << 16);
        out[0..4].copy_from_slice(&hdr.to_le_bytes());
        out[4..8].copy_from_slice(&self.offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.length.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let hdr = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        Some(Self {
            cap_id: (hdr & 0xFFFF) as u16,
            version: ((hdr >> 16) & 0xFF) as u8,
            offset: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            length: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        })
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CxlMboxCmdRegWire {
    pub opcode: u16,
    pub payload_len: u32,
}

impl CxlMboxCmdRegWire {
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
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CxlMboxStsRegWire {
    pub bg_op: bool,
    pub ret_code: u16,
    pub vendor_ext_status: u16,
}

impl CxlMboxStsRegWire {
    #[inline]
    pub const fn new(bg_op: bool, ret_code: u16, vendor_ext_status: u16) -> Self {
        Self { bg_op, ret_code, vendor_ext_status }
    }

    #[inline]
    pub const fn encode_u64(&self) -> u64 {
        (if self.bg_op { CXL_MB_STS_BG_OP } else { 0 })
            | ((self.ret_code as u64) << CXL_MB_STS_RET_CODE_SHIFT)
            | ((self.vendor_ext_status as u64) << CXL_MB_STS_VENDOR_EXT_SHIFT)
    }

    #[inline]
    pub const fn decode_u64(raw: u64) -> Self {
        Self {
            bg_op: (raw & CXL_MB_STS_BG_OP) != 0,
            ret_code: ((raw >> CXL_MB_STS_RET_CODE_SHIFT) & CXL_MB_STS_RET_CODE_MASK) as u16,
            vendor_ext_status: ((raw >> CXL_MB_STS_VENDOR_EXT_SHIFT) & 0xFFFF) as u16,
        }
    }
}

/// `67`-byte CXL 2.0 Table 175 / QEMU 7.2.22 `cmd_infostat_identify` (`Opcode 0x4000`) payload
/// (`total_capacity` at `[16..24]` in `256 MiB` multiples, `lsa_size` at `[56..64]` in bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CxlIdentifyMemDevWire {
    pub fw_revision: [u8; 16],
    pub total_capacity: u64,
    pub volatile_capacity: u64,
    pub persistent_capacity: u64,
    pub partition_align: u64,
    pub info_event_log_size: u16,
    pub warning_event_log_size: u16,
    pub failure_event_log_size: u16,
    pub fatal_event_log_size: u16,
    pub lsa_size: u64,
    pub poison_list_max_mer: [u8; 3],
}

impl Default for CxlIdentifyMemDevWire {
    fn default() -> Self {
        Self::qemu_default()
    }
}

impl CxlIdentifyMemDevWire {
    pub const SIZE: usize = CXL_IDENTIFY_MEMDEV_PAYLOAD_LEN;

    #[inline]
    pub const fn qemu_default() -> Self {
        Self::with_capacities(CXL_DEFAULT_MEM_MULTIPLES_256M, CXL_DEFAULT_LSA_SIZE_BYTES)
    }

    #[inline]
    pub const fn with_capacities(total_multiples_256m: u64, lsa_size_bytes: u64) -> Self {
        Self {
            fw_revision: CXL_QEMU_FW_REVISION_BYTES,
            total_capacity: total_multiples_256m,
            volatile_capacity: 0,
            persistent_capacity: total_multiples_256m,
            partition_align: 0,
            info_event_log_size: 0,
            warning_event_log_size: 0,
            failure_event_log_size: 0,
            fatal_event_log_size: 0,
            lsa_size: lsa_size_bytes,
            poison_list_max_mer: [0u8; 3],
        }
    }

    #[inline]
    pub const fn total_capacity_bytes(&self) -> u64 {
        self.total_capacity.saturating_mul(CXL_CAPACITY_MULTIPLIER_BYTES)
    }

    #[inline]
    pub const fn total_mem_mb(&self) -> u32 {
        let mb = self.total_capacity.saturating_mul(CXL_CAPACITY_MULTIPLIER_MB);
        if mb > (u32::MAX as u64) { u32::MAX } else { mb as u32 }
    }

    #[inline]
    pub const fn lsa_size_kb(&self) -> u32 {
        let kb = self.lsa_size / 1024;
        if kb > (u32::MAX as u64) { u32::MAX } else { kb as u32 }
    }

    pub fn encode(&self) -> [u8; CXL_IDENTIFY_MEMDEV_PAYLOAD_LEN] {
        let mut out = [0u8; CXL_IDENTIFY_MEMDEV_PAYLOAD_LEN];
        out[0..16].copy_from_slice(&self.fw_revision);
        out[16..24].copy_from_slice(&self.total_capacity.to_le_bytes());
        out[24..32].copy_from_slice(&self.volatile_capacity.to_le_bytes());
        out[32..40].copy_from_slice(&self.persistent_capacity.to_le_bytes());
        out[40..48].copy_from_slice(&self.partition_align.to_le_bytes());
        out[48..50].copy_from_slice(&self.info_event_log_size.to_le_bytes());
        out[50..52].copy_from_slice(&self.warning_event_log_size.to_le_bytes());
        out[52..54].copy_from_slice(&self.failure_event_log_size.to_le_bytes());
        out[54..56].copy_from_slice(&self.fatal_event_log_size.to_le_bytes());
        out[56..64].copy_from_slice(&self.lsa_size.to_le_bytes());
        out[64..67].copy_from_slice(&self.poison_list_max_mer);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut fw_revision = [0u8; 16];
        fw_revision.copy_from_slice(&raw[0..16]);
        let r64 = |s: &[u8]| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        Some(Self {
            fw_revision,
            total_capacity: r64(&raw[16..24]),
            volatile_capacity: r64(&raw[24..32]),
            persistent_capacity: r64(&raw[32..40]),
            partition_align: r64(&raw[40..48]),
            info_event_log_size: u16::from_le_bytes([raw[48], raw[49]]),
            warning_event_log_size: u16::from_le_bytes([raw[50], raw[51]]),
            failure_event_log_size: u16::from_le_bytes([raw[52], raw[53]]),
            fatal_event_log_size: u16::from_le_bytes([raw[54], raw[55]]),
            lsa_size: r64(&raw[56..64]),
            poison_list_max_mer: [raw[64], raw[65], raw[66]],
        })
    }
}

#[path = "wire_p65.rs"]
mod wire_p65;
pub use self::wire_p65::*;
