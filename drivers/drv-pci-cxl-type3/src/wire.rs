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

/// `40`-byte CXL 2.0 `CDAT` (`16B` header + `24B` `DSMAS` entry) mirrored at `0x4C00_0100`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CxlCdatSummaryWire {
    pub length: u32,
    pub revision: u8,
    pub sequence: u32,
    pub dsmad_handle: u8,
    pub dsmas_flags: u8,
    pub dpa_base: u64,
    pub dpa_length: u64,
}

impl CxlCdatSummaryWire {
    pub const SIZE: usize = 40;
    pub const DSMAS_RECORD_LEN: u16 = 24;

    #[inline]
    pub const fn from_identify(identify: &CxlIdentifyMemDevWire, sequence: u32) -> Self {
        Self {
            length: Self::SIZE as u32,
            revision: CXL_CDAT_REVISION_1,
            sequence,
            dsmad_handle: 0,
            dsmas_flags: if identify.persistent_capacity > 0 {
                CXL_CDAT_DSMAS_FLAG_NON_VOLATILE
            } else {
                0
            },
            dpa_base: 0,
            dpa_length: identify.total_capacity_bytes(),
        }
    }

    pub fn encode(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[0..4].copy_from_slice(&(Self::SIZE as u32).to_le_bytes());
        out[4] = self.revision;
        out[12..16].copy_from_slice(&self.sequence.to_le_bytes());
        out[16] = CXL_CDAT_ENTRY_TYPE_DSMAS;
        out[18..20].copy_from_slice(&Self::DSMAS_RECORD_LEN.to_le_bytes());
        out[20] = self.dsmad_handle;
        out[21] = self.dsmas_flags;
        out[24..32].copy_from_slice(&self.dpa_base.to_le_bytes());
        out[32..40].copy_from_slice(&self.dpa_length.to_le_bytes());
        let sum = out.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        out[5] = 0u8.wrapping_sub(sum);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let sum = raw[..Self::SIZE].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        let length = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let rec_len = u16::from_le_bytes([raw[18], raw[19]]);
        if sum != 0
            || (length as usize) != Self::SIZE
            || raw[16] != CXL_CDAT_ENTRY_TYPE_DSMAS
            || rec_len != Self::DSMAS_RECORD_LEN
        {
            return None;
        }
        Some(Self {
            length,
            revision: raw[4],
            sequence: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            dsmad_handle: raw[20],
            dsmas_flags: raw[21],
            dpa_base: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            dpa_length: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
        })
    }
}

/// Seeds the authentic QEMU 7.2.22 `BAR2` (`4 KiB`) CXL 2.0 Device Capabilities & Status layout.
pub fn seed_qemu_bar2_layout(regs: &mut [u8; CXL_TYPE3_BAR2_MMIO_BYTES]) {
    regs.fill(0);
    regs[0x000..0x008].copy_from_slice(&CXL_DEV_CAP_HDR0_QEMU_RAW.to_le_bytes());
    let caps = [
        CxlDevCapEntryWire::new(
            CXL_DEV_CAP_ID_DEVICE_STATUS,
            1,
            CXL_DEV_STATUS_OFFSET as u32,
            CXL_DEV_STATUS_LEN as u32,
        ),
        CxlDevCapEntryWire::new(
            CXL_DEV_CAP_ID_PRIMARY_MAILBOX,
            1,
            CXL_MB_REG_BASE_OFFSET as u32,
            CXL_MB_REG_TOTAL_LEN as u32,
        ),
        CxlDevCapEntryWire::new(
            CXL_DEV_CAP_ID_MEMDEV_STATUS,
            1,
            CXL_MEMDEV_STS_OFFSET as u32,
            CXL_MEMDEV_STS_LEN as u32,
        ),
    ];
    for (i, c) in caps.iter().enumerate() {
        regs[0x010 + i * 16..0x020 + i * 16].copy_from_slice(&c.encode());
    }
    regs[CXL_MB_CAP_OFFSET..CXL_MB_CAP_OFFSET + 4]
        .copy_from_slice(&CXL_MB_PAYLOAD_LOG2_DEFAULT.to_le_bytes());
    regs[CXL_MEMDEV_STS_OFFSET..CXL_MEMDEV_STS_OFFSET + 4]
        .copy_from_slice(&CXL_MEMDEV_STS_QEMU_DEFAULT.to_le_bytes());
}

/// Evaluates an authentic QEMU 7.2.22 `hw/cxl/cxl-mailbox-utils.c` CXL 2.0 Primary Mailbox opcode.
pub fn eval_qemu_cxl_mailbox_cmd(
    opcode: u16,
    in_len: usize,
    sram: &mut [u8; CXL_MB_PAYLOAD_BYTES],
    identify: &CxlIdentifyMemDevWire,
    lsa: &mut [u8; CXL_TYPE3_DMA_PAGE_BYTES],
) -> (u16, usize) {
    match opcode {
        CXL_MBOX_OP_IDENTIFY_MEMDEV if in_len == 0 => {
            let enc = identify.encode();
            sram[..enc.len()].copy_from_slice(&enc);
            (CXL_MBOX_RET_SUCCESS, enc.len())
        }
        CXL_MBOX_OP_EVENTS_GET_RECORDS if in_len >= 1 => {
            sram[..32].fill(0);
            (CXL_MBOX_RET_SUCCESS, 32)
        }
        CXL_MBOX_OP_FW_UPDATE_GET_INFO if in_len == 0 => {
            sram[..80].fill(0);
            sram[0] = 2;
            sram[1] = 1;
            sram[16..32].copy_from_slice(&identify.fw_revision);
            (CXL_MBOX_RET_SUCCESS, 80)
        }
        CXL_MBOX_OP_TIMESTAMP_GET if in_len == 0 => {
            sram[..8].fill(0);
            (CXL_MBOX_RET_SUCCESS, 8)
        }
        CXL_MBOX_OP_LOGS_GET_SUPPORTED if in_len == 0 => {
            sram[..28].fill(0);
            sram[0..2].copy_from_slice(&1u16.to_le_bytes());
            sram[8..24].copy_from_slice(&CXL_CEL_UUID_BYTES);
            sram[24..28].copy_from_slice(&52u32.to_le_bytes());
            (CXL_MBOX_RET_SUCCESS, 28)
        }
        CXL_MBOX_OP_GET_PARTITION_INFO if in_len == 0 => {
            sram[..32].fill(0);
            sram[0..8].copy_from_slice(&identify.volatile_capacity.to_le_bytes());
            sram[8..16].copy_from_slice(&identify.persistent_capacity.to_le_bytes());
            (CXL_MBOX_RET_SUCCESS, 32)
        }
        CXL_MBOX_OP_GET_LSA if in_len == 8 => {
            let off = u32::from_le_bytes([sram[0], sram[1], sram[2], sram[3]]) as usize;
            let req = u32::from_le_bytes([sram[4], sram[5], sram[6], sram[7]]) as usize;
            if req > CXL_MB_PAYLOAD_BYTES
                || (off as u64).saturating_add(req as u64) > identify.lsa_size
            {
                return (CXL_MBOX_RET_INVALID_INPUT, 0);
            }
            sram[..req].fill(0);
            if off < lsa.len() {
                let n = (lsa.len() - off).min(req);
                sram[..n].copy_from_slice(&lsa[off..off + n]);
            }
            (CXL_MBOX_RET_SUCCESS, req)
        }
        CXL_MBOX_OP_SET_LSA if in_len >= 8 => {
            let off = u32::from_le_bytes([sram[0], sram[1], sram[2], sram[3]]) as usize;
            let dlen = in_len - 8;
            if (off as u64).saturating_add(dlen as u64) > identify.lsa_size {
                return (CXL_MBOX_RET_INVALID_INPUT, 0);
            }
            if off < lsa.len() && dlen > 0 {
                let n = (lsa.len() - off).min(dlen);
                lsa[off..off + n].copy_from_slice(&sram[8..8 + n]);
            }
            (CXL_MBOX_RET_SUCCESS, 0)
        }
        CXL_MBOX_OP_IDENTIFY_MEMDEV
        | CXL_MBOX_OP_EVENTS_GET_RECORDS
        | CXL_MBOX_OP_FW_UPDATE_GET_INFO
        | CXL_MBOX_OP_TIMESTAMP_GET
        | CXL_MBOX_OP_LOGS_GET_SUPPORTED
        | CXL_MBOX_OP_GET_PARTITION_INFO
        | CXL_MBOX_OP_GET_LSA
        | CXL_MBOX_OP_SET_LSA => (CXL_MBOX_RET_INVALID_INPUT, 0),
        _ => (CXL_MBOX_RET_UNSUPPORTED, 0),
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleIntelCxlType3Controller`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CxlType3Telemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub pci_bus: u8,
    pub cap_count: u16,
    pub doe_cap_offset: u16,
    pub total_mem_mb: u32,
    pub lsa_size_kb: u32,
    pub total_mem_bytes: u64,
    pub serial_number: u64,
    pub iova_base: u64,
    pub mbox_commands: u64,
    pub last_opcode: u16,
    pub last_ret_code: u32,
    pub last_payload_out_len: u32,
}

impl CxlType3Telemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_CXL_TYPE3_DOMAIN_ID,
            pci_bus: CXL_TYPE3_SECONDARY_BUS_DEFAULT,
            cap_count: 0,
            doe_cap_offset: CXL_QEMU_DOE_CAP_OFFSET_DEFAULT,
            total_mem_mb: 0,
            lsa_size_kb: 0,
            total_mem_bytes: 0,
            serial_number: CXL_TYPE3_DEFAULT_SERIAL_NUMBER,
            iova_base: CXL_TYPE3_DMA_IOVA_BASE,
            mbox_commands: 0,
            last_opcode: 0,
            last_ret_code: 0,
            last_payload_out_len: 0,
        }
    }
}
