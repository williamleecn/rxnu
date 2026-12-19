#![forbid(unsafe_code)]

//! LSI Logic `SAS1068` Fusion-MPT (`1000:0054`) MPI Config/SCSI-IO Request & Reply Wire Codecs,
//! SPC-3/SBC-2 SCSI CDB Helpers, and `MptsasTelemetry`.

use super::*;

/// `40`-byte Fusion-MPT `MPIMsgConfig` request frame (`MPI_FUNCTION_CONFIG = 0x04`) with `SGESimple64`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MpiConfigReqWire {
    pub action: u8,
    pub chain_offset: u8,
    pub function: u8,
    pub ext_page_length: u16,
    pub ext_page_type: u8,
    pub msg_flags: u8,
    pub msg_context: u32,
    pub page_version: u8,
    pub page_length: u8,
    pub page_number: u8,
    pub page_type: u8,
    pub page_address: u32,
    pub page_buffer_sge: MpiSgeSimple64Wire,
}

impl MpiConfigReqWire {
    pub const SIZE: usize = 40;
    #[inline]
    pub const fn new_read_mfg_page5(msg_context: u32, data_iova: u64) -> Self {
        Self {
            action: MPI_CONFIG_ACTION_PAGE_READ_CURRENT,
            chain_offset: 0,
            function: MPI_FUNCTION_CONFIG,
            ext_page_length: 0,
            ext_page_type: 0,
            msg_flags: 0,
            msg_context: msg_context & MPI_CONTEXT_REPLY_MASK,
            page_version: MPI_MANUFACTURING5_PAGE_VERSION,
            page_length: MPI_MANUFACTURING5_PAGE_DWORDS,
            page_number: MPI_MANUFACTURING5_PAGE_NUMBER,
            page_type: MPI_CONFIG_PAGETYPE_MANUFACTURING,
            page_address: 0,
            page_buffer_sge: MpiSgeSimple64Wire::new_to_host(
                data_iova,
                MPI_MANUFACTURING5_PAGE_BYTES,
            ),
        }
    }
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0] = self.action;
        out[2] = self.chain_offset;
        out[3] = self.function;
        out[4..6].copy_from_slice(&self.ext_page_length.to_le_bytes());
        out[6] = self.ext_page_type;
        out[7] = self.msg_flags;
        out[8..12].copy_from_slice(&self.msg_context.to_le_bytes());
        out[20] = self.page_version;
        out[21] = self.page_length;
        out[22] = self.page_number;
        out[23] = self.page_type;
        out[24..28].copy_from_slice(&self.page_address.to_le_bytes());
        out[28..40].copy_from_slice(&self.page_buffer_sge.encode());
        out
    }
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            action: raw[0],
            chain_offset: raw[2],
            function: raw[3],
            ext_page_length: le_u16(raw, 4),
            ext_page_type: raw[6],
            msg_flags: raw[7],
            msg_context: le_u32(raw, 8),
            page_version: raw[20],
            page_length: raw[21],
            page_number: raw[22],
            page_type: raw[23],
            page_address: le_u32(raw, 24),
            page_buffer_sge: MpiSgeSimple64Wire::decode(&raw[28..40])?,
        })
    }
}

/// `6`-byte SPC-3 `INQUIRY` CDB layout (`opcode = 0x12`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScsiInquiry6CdbWire {
    pub evpd: bool,
    pub page_code: u8,
    pub alloc_len: u16,
    pub control: u8,
}

impl Default for ScsiInquiry6CdbWire {
    fn default() -> Self {
        Self::standard_36()
    }
}

impl ScsiInquiry6CdbWire {
    pub const SIZE: usize = 6;
    #[inline]
    pub const fn standard_36() -> Self {
        Self {
            evpd: false,
            page_code: 0,
            alloc_len: SCSI_INQUIRY_STD_LEN as u16,
            control: 0,
        }
    }
    #[inline]
    pub const fn encode_6(&self) -> [u8; 6] {
        [
            SCSI_OP_INQUIRY,
            if self.evpd { 0x01 } else { 0x00 },
            self.page_code,
            (self.alloc_len >> 8) as u8,
            (self.alloc_len & 0xFF) as u8,
            self.control,
        ]
    }
    #[inline]
    pub const fn to_cdb16(&self) -> [u8; 16] {
        let c = self.encode_6();
        [c[0], c[1], c[2], c[3], c[4], c[5], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }
}

/// `10`-byte SBC-2 `READ CAPACITY(10)` CDB layout (`opcode = 0x25`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct ScsiReadCapacity10CdbWire {
    pub lba: u32,
    pub pmi: bool,
    pub control: u8,
}

impl ScsiReadCapacity10CdbWire {
    pub const SIZE: usize = 10;
    #[inline]
    pub const fn new() -> Self {
        Self {
            lba: 0,
            pmi: false,
            control: 0,
        }
    }
    #[inline]
    pub const fn encode_10(&self) -> [u8; 10] {
        let b = self.lba.to_be_bytes();
        [
            SCSI_OP_READ_CAPACITY_10,
            0,
            b[0],
            b[1],
            b[2],
            b[3],
            0,
            0,
            if self.pmi { 1 } else { 0 },
            self.control,
        ]
    }
    #[inline]
    pub const fn to_cdb16(&self) -> [u8; 16] {
        let c = self.encode_10();
        [c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9], 0, 0, 0, 0, 0, 0]
    }
}

/// `8`-byte big-endian `READ CAPACITY(10)` DMA response `(last_lba, block_len)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct ScsiReadCapacity10DataWire {
    pub last_lba: u32,
    pub block_len: u32,
}

impl ScsiReadCapacity10DataWire {
    pub const SIZE: usize = 8;
    #[inline]
    pub const fn from_total_blocks(total_blocks: u64, block_len: u32) -> Self {
        let last = if total_blocks == 0 {
            0
        } else if total_blocks - 1 > (u32::MAX as u64) {
            u32::MAX
        } else {
            (total_blocks - 1) as u32
        };
        Self {
            last_lba: last,
            block_len,
        }
    }
    #[inline]
    pub const fn total_blocks(&self) -> u64 {
        if self.block_len == 0 {
            0
        } else {
            (self.last_lba as u64).saturating_add(1)
        }
    }
    #[inline]
    pub const fn encode(&self) -> [u8; Self::SIZE] {
        let (l, b) = (self.last_lba.to_be_bytes(), self.block_len.to_be_bytes());
        [l[0], l[1], l[2], l[3], b[0], b[1], b[2], b[3]]
    }
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            last_lba: u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]),
            block_len: u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

#[path = "consts_scsi_p64.rs"]
mod consts_scsi_p64;
pub use consts_scsi_p64::*;
