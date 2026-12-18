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

/// `60`-byte Fusion-MPT `MPIMsgSCSIIORequest` (`48B` header + `12B` `MpiSgeSimple64Wire`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MpiScsiIoReqWire {
    pub target_id: u8,
    pub bus: u8,
    pub chain_offset: u8,
    pub function: u8,
    pub cdb_length: u8,
    pub sense_buffer_length: u8,
    pub msg_flags: u8,
    pub msg_context: u32,
    pub lun: [u8; 8],
    pub control: u32,
    pub cdb: [u8; 16],
    pub data_length: u32,
    pub sense_buffer_low_addr: u32,
    pub sgl: MpiSgeSimple64Wire,
}

impl MpiScsiIoReqWire {
    pub const HEADER_SIZE: usize = 48;
    pub const SIZE: usize = 60;

    #[inline]
    pub const fn new_inquiry_36(
        target_id: u8,
        msg_context: u32,
        data_iova: u64,
        sense_low_addr: u32,
    ) -> Self {
        Self {
            target_id,
            bus: 0,
            chain_offset: 0,
            function: MPI_FUNCTION_SCSI_IO_REQUEST,
            cdb_length: 6,
            sense_buffer_length: MPTSAS_SENSE_REQ_LEN,
            msg_flags: 0,
            msg_context: msg_context & MPI_CONTEXT_REPLY_MASK,
            lun: [0u8; 8],
            control: MPI_SCSIIO_CONTROL_READ | MPI_SCSIIO_CONTROL_SIMPLEQ,
            cdb: ScsiInquiry6CdbWire::standard_36().to_cdb16(),
            data_length: SCSI_INQUIRY_STD_LEN,
            sense_buffer_low_addr: sense_low_addr,
            sgl: MpiSgeSimple64Wire::new_to_host(data_iova, SCSI_INQUIRY_STD_LEN),
        }
    }

    #[inline]
    pub const fn new_read_capacity_10(
        target_id: u8,
        msg_context: u32,
        data_iova: u64,
        sense_low_addr: u32,
    ) -> Self {
        Self {
            target_id,
            bus: 0,
            chain_offset: 0,
            function: MPI_FUNCTION_SCSI_IO_REQUEST,
            cdb_length: 10,
            sense_buffer_length: MPTSAS_SENSE_REQ_LEN,
            msg_flags: 0,
            msg_context: msg_context & MPI_CONTEXT_REPLY_MASK,
            lun: [0u8; 8],
            control: MPI_SCSIIO_CONTROL_READ | MPI_SCSIIO_CONTROL_SIMPLEQ,
            cdb: ScsiReadCapacity10CdbWire::new().to_cdb16(),
            data_length: SCSI_READ_CAPACITY10_LEN,
            sense_buffer_low_addr: sense_low_addr,
            sgl: MpiSgeSimple64Wire::new_to_host(data_iova, SCSI_READ_CAPACITY10_LEN),
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0] = self.target_id;
        out[1] = self.bus;
        out[2] = self.chain_offset;
        out[3] = self.function;
        out[4] = self.cdb_length;
        out[5] = self.sense_buffer_length;
        out[7] = self.msg_flags;
        out[8..12].copy_from_slice(&self.msg_context.to_le_bytes());
        out[12..20].copy_from_slice(&self.lun);
        out[20..24].copy_from_slice(&self.control.to_le_bytes());
        out[24..40].copy_from_slice(&self.cdb);
        out[40..44].copy_from_slice(&self.data_length.to_le_bytes());
        out[44..48].copy_from_slice(&self.sense_buffer_low_addr.to_le_bytes());
        out[48..60].copy_from_slice(&self.sgl.encode());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut lun = [0u8; 8];
        lun.copy_from_slice(&raw[12..20]);
        let mut cdb = [0u8; 16];
        cdb.copy_from_slice(&raw[24..40]);
        Some(Self {
            target_id: raw[0],
            bus: raw[1],
            chain_offset: raw[2],
            function: raw[3],
            cdb_length: raw[4],
            sense_buffer_length: raw[5],
            msg_flags: raw[7],
            msg_context: le_u32(raw, 8),
            lun,
            control: le_u32(raw, 20),
            cdb,
            data_length: le_u32(raw, 40),
            sense_buffer_low_addr: le_u32(raw, 44),
            sgl: MpiSgeSimple64Wire::decode(&raw[48..60])?,
        })
    }
}

/// `36`-byte (`9`-dword) Fusion-MPT `MPIMsgSCSIIOReply` / generic Address Reply frame (`Page 1`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MpiScsiIoReplyWire {
    pub target_id: u8,
    pub bus: u8,
    pub msg_length: u8,
    pub function: u8,
    pub cdb_length: u8,
    pub sense_buffer_length: u8,
    pub msg_flags: u8,
    pub msg_context: u32,
    pub scsi_status: u8,
    pub scsi_state: u8,
    pub ioc_status: u16,
    pub ioc_log_info: u32,
    pub transfer_count: u32,
    pub sense_count: u32,
    pub response_info: u32,
    pub task_tag: u16,
}

impl MpiScsiIoReplyWire {
    pub const MIN_HEADER_SIZE: usize = 20;
    pub const SIZE: usize = 36;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0] = self.target_id;
        out[1] = self.bus;
        out[2] = self.msg_length;
        out[3] = self.function;
        out[4] = self.cdb_length;
        out[5] = self.sense_buffer_length;
        out[7] = self.msg_flags;
        out[8..12].copy_from_slice(&self.msg_context.to_le_bytes());
        out[12] = self.scsi_status;
        out[13] = self.scsi_state;
        out[14..16].copy_from_slice(&self.ioc_status.to_le_bytes());
        out[16..20].copy_from_slice(&self.ioc_log_info.to_le_bytes());
        out[20..24].copy_from_slice(&self.transfer_count.to_le_bytes());
        out[24..28].copy_from_slice(&self.sense_count.to_le_bytes());
        out[28..32].copy_from_slice(&self.response_info.to_le_bytes());
        out[32..34].copy_from_slice(&self.task_tag.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::MIN_HEADER_SIZE {
            return None;
        }
        let opt_u32 = |o: usize| if o + 4 <= raw.len() { le_u32(raw, o) } else { 0 };
        let task_tag = if raw.len() >= 34 { le_u16(raw, 32) } else { 0 };
        Some(Self {
            target_id: raw[0],
            bus: raw[1],
            msg_length: raw[2],
            function: raw[3],
            cdb_length: raw[4],
            sense_buffer_length: raw[5],
            msg_flags: raw[7],
            msg_context: le_u32(raw, 8),
            scsi_status: raw[12],
            scsi_state: raw[13],
            ioc_status: le_u16(raw, 14),
            ioc_log_info: opt_u32(16),
            transfer_count: opt_u32(20),
            sense_count: opt_u32(24),
            response_info: opt_u32(28),
            task_tag,
        })
    }
}

/// Synthesizes a 36-byte SPC-3 `INQUIRY` payload (`"RXNU    "` / `"LSI-SAS1068     "` / `"2.5+"`).
#[inline]
pub fn build_mptsas_inquiry_36(vendor: &[u8; 8], product: &[u8; 16], rev: &[u8; 4]) -> [u8; 36] {
    let mut inq = [0u8; 36];
    inq[2] = 0x05;
    inq[3] = 0x12;
    inq[4] = 0x1F;
    inq[7] = 0x12;
    inq[8..16].copy_from_slice(vendor);
    inq[16..32].copy_from_slice(product);
    inq[32..36].copy_from_slice(rev);
    inq
}

/// Extracts the first 8 bytes of the SPC-3 `INQUIRY` Product ID (`inq[16..24]`) as little-endian `u64`.
#[inline]
pub fn extract_inquiry_product_u64_le(inq: &[u8]) -> Option<u64> {
    if inq.len() < 24 { None } else { Some(le_u64(inq, 16)) }
}

/// Lock-free `SeqLock`-published telemetry snapshot for Darwin `AppleLSIFusionMPTController`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MptsasTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub pci_bus: u8,
    pub port_count: u8,
    pub sas_address: u64,
    pub bar1_len_bytes: u64,
    pub bar2_diag_len_bytes: u64,
    pub target0_blocks: u64,
    pub target0_block_size: u32,
    pub target0_product_u64: u64,
    pub iova_base: u64,
    pub doorbell_state: u32,
    pub mpi_cmds_completed: u32,
    pub last_ioc_status: u32,
    pub last_probe_op: u32,
    pub last_probe_target: u32,
    pub last_probe_tag: u64,
}

impl MptsasTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_MPTSAS_DOMAIN_ID,
            pci_bus: MPTSAS_SECONDARY_BUS_DEFAULT,
            port_count: MPTSAS_PORT_COUNT_DEFAULT,
            sas_address: MPTSAS_SAS_ADDRESS_DEFAULT,
            bar1_len_bytes: 0,
            bar2_diag_len_bytes: 0,
            target0_blocks: 0,
            target0_block_size: MPTSAS_DEFAULT_BLOCK_SIZE,
            target0_product_u64: 0,
            iova_base: MPTSAS_DMA_IOVA_BASE,
            doorbell_state: MPI_IOC_STATE_RESET,
            mpi_cmds_completed: 0,
            last_ioc_status: 0,
            last_probe_op: 0,
            last_probe_target: 0,
            last_probe_tag: 0,
        }
    }
}
