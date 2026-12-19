#![forbid(unsafe_code)]

//! `16B` `MfiSge64Wire` & `64B` `MfiDcmdFrameWire` Bus-Master DMA wire codecs and `MegasasTelemetry`.

use super::*;

/// 16-byte MFI Gen2 64-bit Scatter-Gather Element (`struct mfi_sg_skinny` / IEEE 64-bit SGE).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MfiSge64Wire {
    pub phys_addr: u64,
    pub length: u32,
    pub flags: u32,
}

impl MfiSge64Wire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new(phys_addr: u64, length: u32, flags: u32) -> Self {
        Self {
            phys_addr,
            length,
            flags,
        }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.phys_addr.to_le_bytes());
        out[8..12].copy_from_slice(&self.length.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            phys_addr: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            length: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            flags: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 64-byte MFI Direct Management Command Frame (`struct mfi_dcmd_frame`, `MFI_FRAME_SIZE = 64`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MfiDcmdFrameWire {
    pub cmd: u8,
    pub sense_len: u8,
    pub cmd_status: u8,
    pub scsi_status: u8,
    pub target_id: u8,
    pub lun_id: u8,
    pub cdb_len: u8,
    pub sge_count: u8,
    pub context: u32,
    pub pad0: u32,
    pub flags: u16,
    pub timeout: u16,
    pub data_len: u32,
    pub opcode: u32,
    pub mbox: [u8; 12],
    pub sge: MfiSge64Wire,
    pub pad1: u64,
}

impl MfiDcmdFrameWire {
    pub const SIZE: usize = 64;

    /// Constructs a canonical 64-byte `MFI_CMD_DCMD` (`0x05`) management frame targeting a
    /// 64-bit VT-d `data_iova` transfer buffer (`MFI_FRAME_SGL64 | MFI_FRAME_DIR_READ`).
    #[inline]
    pub const fn new_dcmd(opcode: u32, context: u32, data_iova: u64, data_len: u32) -> Self {
        let sge_count = if data_len > 0 { 1 } else { 0 };
        Self {
            cmd: MFI_CMD_DCMD,
            sense_len: 0,
            cmd_status: MFI_STAT_NOT_DONE,
            scsi_status: 0,
            target_id: 0,
            lun_id: 0,
            cdb_len: 0,
            sge_count,
            context,
            pad0: 0,
            flags: MFI_FRAME_SGL64 | MFI_FRAME_DIR_READ,
            timeout: 0,
            data_len,
            opcode,
            mbox: [0u8; 12],
            sge: MfiSge64Wire::new(data_iova, data_len, 0),
            pad1: 0,
        }
    }

    pub fn encode(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0] = self.cmd;
        out[1] = self.sense_len;
        out[2] = self.cmd_status;
        out[3] = self.scsi_status;
        out[4] = self.target_id;
        out[5] = self.lun_id;
        out[6] = self.cdb_len;
        out[7] = self.sge_count;
        out[8..12].copy_from_slice(&self.context.to_le_bytes());
        out[12..16].copy_from_slice(&self.pad0.to_le_bytes());
        out[16..18].copy_from_slice(&self.flags.to_le_bytes());
        out[18..20].copy_from_slice(&self.timeout.to_le_bytes());
        out[20..24].copy_from_slice(&self.data_len.to_le_bytes());
        out[24..28].copy_from_slice(&self.opcode.to_le_bytes());
        out[28..40].copy_from_slice(&self.mbox);
        out[40..56].copy_from_slice(&self.sge.encode());
        out[56..64].copy_from_slice(&self.pad1.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut mbox = [0u8; 12];
        mbox.copy_from_slice(&raw[28..40]);
        let sge = MfiSge64Wire::decode(&raw[40..56])?;
        Some(Self {
            cmd: raw[0],
            sense_len: raw[1],
            cmd_status: raw[2],
            scsi_status: raw[3],
            target_id: raw[4],
            lun_id: raw[5],
            cdb_len: raw[6],
            sge_count: raw[7],
            context: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pad0: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            flags: u16::from_le_bytes([raw[16], raw[17]]),
            timeout: u16::from_le_bytes([raw[18], raw[19]]),
            data_len: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            opcode: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            mbox,
            sge,
            pad1: u64::from_le_bytes([
                raw[56], raw[57], raw[58], raw[59], raw[60], raw[61], raw[62], raw[63],
            ]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleLsiMegaSAS`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MegasasTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub fw_state: u32,
    pub max_cmds: u16,
    pub max_sge: u8,
    pub dcmd_submissions: u64,
}

impl MegasasTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_MEGASAS_DOMAIN_ID,
            iova_base: MEGASAS_DMA_IOVA_BASE,
            fw_state: 0,
            max_cmds: 0,
            max_sge: 0,
            dcmd_submissions: 0,
        }
    }
}
