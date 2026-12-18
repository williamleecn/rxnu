#![forbid(unsafe_code)]

//! Authentic QEMU `hw/scsi/vmw_pvscsi.h` Command & Multi-Ring Descriptor Wire Codecs
//! (`PVSCSICmdDescSetupRings`, `PVSCSIRingsState`, `PVSCSIRingReqDesc`, `PVSCSIRingCmpDesc`),
//! SPC-3 `INQUIRY` Payload Builder, and `PvscsiTelemetry`.

use super::*;

/// `528`-byte (`132` `u32` words) `PVSCSICmdDescSetupRings` command payload streamed to `COMMAND_DATA`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PvscsiCmdDescSetupRingsWire {
    pub req_ring_num_pages: u32,
    pub cmp_ring_num_pages: u32,
    pub rings_state_ppn: u64,
    pub req_ring_ppns: [u64; PVSCSI_SETUP_RINGS_MAX_NUM_PAGES],
    pub cmp_ring_ppns: [u64; PVSCSI_SETUP_RINGS_MAX_NUM_PAGES],
}

impl Default for PvscsiCmdDescSetupRingsWire {
    fn default() -> Self {
        Self::from_single_page_ppns(
            PVSCSI_RINGS_STATE_PPN_DEFAULT,
            PVSCSI_REQ_RING_PPN_DEFAULT,
            PVSCSI_CMP_RING_PPN_DEFAULT,
        )
    }
}

impl PvscsiCmdDescSetupRingsWire {
    pub const WORDS: usize = PVSCSI_SETUP_RINGS_CMD_WORDS;
    pub const SIZE: usize = PVSCSI_SETUP_RINGS_CMD_BYTES;

    #[inline]
    pub const fn from_single_page_ppns(
        rings_state_ppn: u64,
        req_ring_ppn: u64,
        cmp_ring_ppn: u64,
    ) -> Self {
        let mut req_ring_ppns = [0u64; PVSCSI_SETUP_RINGS_MAX_NUM_PAGES];
        let mut cmp_ring_ppns = [0u64; PVSCSI_SETUP_RINGS_MAX_NUM_PAGES];
        req_ring_ppns[0] = req_ring_ppn;
        cmp_ring_ppns[0] = cmp_ring_ppn;
        Self {
            req_ring_num_pages: PVSCSI_REQ_RING_NUM_PAGES,
            cmp_ring_num_pages: PVSCSI_CMP_RING_NUM_PAGES,
            rings_state_ppn,
            req_ring_ppns,
            cmp_ring_ppns,
        }
    }

    pub fn encode_words(&self) -> [u32; PVSCSI_SETUP_RINGS_CMD_WORDS] {
        let mut out = [0u32; PVSCSI_SETUP_RINGS_CMD_WORDS];
        out[0] = self.req_ring_num_pages;
        out[1] = self.cmp_ring_num_pages;
        out[2] = self.rings_state_ppn as u32;
        out[3] = (self.rings_state_ppn >> 32) as u32;
        for i in 0..PVSCSI_SETUP_RINGS_MAX_NUM_PAGES {
            out[4 + i * 2] = self.req_ring_ppns[i] as u32;
            out[4 + i * 2 + 1] = (self.req_ring_ppns[i] >> 32) as u32;
            out[68 + i * 2] = self.cmp_ring_ppns[i] as u32;
            out[68 + i * 2 + 1] = (self.cmp_ring_ppns[i] >> 32) as u32;
        }
        out
    }

    pub fn decode_words(words: &[u32]) -> Option<Self> {
        if words.len() < Self::WORDS {
            return None;
        }
        let rings_state_ppn = ((words[3] as u64) << 32) | (words[2] as u64);
        let mut req_ring_ppns = [0u64; PVSCSI_SETUP_RINGS_MAX_NUM_PAGES];
        let mut cmp_ring_ppns = [0u64; PVSCSI_SETUP_RINGS_MAX_NUM_PAGES];
        for i in 0..PVSCSI_SETUP_RINGS_MAX_NUM_PAGES {
            req_ring_ppns[i] = ((words[4 + i * 2 + 1] as u64) << 32) | (words[4 + i * 2] as u64);
            cmp_ring_ppns[i] = ((words[68 + i * 2 + 1] as u64) << 32) | (words[68 + i * 2] as u64);
        }
        Some(Self {
            req_ring_num_pages: words[0],
            cmp_ring_num_pages: words[1],
            rings_state_ppn,
            req_ring_ppns,
            cmp_ring_ppns,
        })
    }
}

/// `24`-byte active header of `PVSCSIRingsState` at DMA Page `0` (`0x4B00_0000`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct PvscsiRingsStateWire {
    pub req_prod_idx: u32,
    pub req_cons_idx: u32,
    pub req_num_entries_log2: u32,
    pub cmp_prod_idx: u32,
    pub cmp_cons_idx: u32,
    pub cmp_num_entries_log2: u32,
}

impl PvscsiRingsStateWire {
    pub const SIZE: usize = 24;

    #[inline]
    pub const fn initialized() -> Self {
        Self {
            req_prod_idx: 0,
            req_cons_idx: 0,
            req_num_entries_log2: PVSCSI_REQ_RING_ENTRIES_LOG2,
            cmp_prod_idx: 0,
            cmp_cons_idx: 0,
            cmp_num_entries_log2: PVSCSI_CMP_RING_ENTRIES_LOG2,
        }
    }

    pub fn encode(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..4].copy_from_slice(&self.req_prod_idx.to_le_bytes());
        out[4..8].copy_from_slice(&self.req_cons_idx.to_le_bytes());
        out[8..12].copy_from_slice(&self.req_num_entries_log2.to_le_bytes());
        out[12..16].copy_from_slice(&self.cmp_prod_idx.to_le_bytes());
        out[16..20].copy_from_slice(&self.cmp_cons_idx.to_le_bytes());
        out[20..24].copy_from_slice(&self.cmp_num_entries_log2.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            req_prod_idx: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            req_cons_idx: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            req_num_entries_log2: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            cmp_prod_idx: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            cmp_cons_idx: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            cmp_num_entries_log2: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// `128`-byte `PVSCSIRingReqDesc` request descriptor in DMA Page `1` (`0x4B00_1000`, `32` slots).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PvscsiRingReqDescWire {
    pub context: u64,
    pub data_addr: u64,
    pub data_len: u64,
    pub sense_addr: u64,
    pub sense_len: u32,
    pub flags: u32,
    pub cdb: [u8; 16],
    pub cdb_len: u8,
    pub lun: [u8; 8],
    pub tag: u8,
    pub bus: u8,
    pub target: u8,
    pub vcpu_hint: u8,
    pub unused: [u8; 59],
}

impl Default for PvscsiRingReqDescWire {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl PvscsiRingReqDescWire {
    pub const SIZE: usize = PVSCSI_REQ_DESC_BYTES;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            context: 0,
            data_addr: 0,
            data_len: 0,
            sense_addr: 0,
            sense_len: 0,
            flags: 0,
            cdb: [0u8; 16],
            cdb_len: 0,
            lun: [0u8; 8],
            tag: 0,
            bus: 0,
            target: 0,
            vcpu_hint: 0,
            unused: [0u8; 59],
        }
    }

    #[inline]
    pub const fn new_inquiry_6(
        context: u64,
        data_addr: u64,
        sense_addr: u64,
        sense_len: u32,
        cdb_opcode: u8,
        target_id: u8,
        alloc_len: u32,
    ) -> Self {
        let mut cdb = [0u8; 16];
        cdb[0] = cdb_opcode;
        cdb[4] = if alloc_len > 255 { 255 } else { alloc_len as u8 };
        Self {
            context,
            data_addr,
            data_len: alloc_len as u64,
            sense_addr,
            sense_len,
            flags: PVSCSI_FLAG_CMD_DIR_TOHOST,
            cdb,
            cdb_len: 6,
            lun: [0u8; 8],
            tag: MSG_SIMPLE_TAG,
            bus: 0,
            target: target_id,
            vcpu_hint: 0,
            unused: [0u8; 59],
        }
    }

    pub fn encode(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        out[0..8].copy_from_slice(&self.context.to_le_bytes());
        out[8..16].copy_from_slice(&self.data_addr.to_le_bytes());
        out[16..24].copy_from_slice(&self.data_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.sense_addr.to_le_bytes());
        out[32..36].copy_from_slice(&self.sense_len.to_le_bytes());
        out[36..40].copy_from_slice(&self.flags.to_le_bytes());
        out[40..56].copy_from_slice(&self.cdb);
        out[56] = self.cdb_len;
        out[57..65].copy_from_slice(&self.lun);
        out[65] = self.tag;
        out[66] = self.bus;
        out[67] = self.target;
        out[68] = self.vcpu_hint;
        out[69..128].copy_from_slice(&self.unused);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut cdb = [0u8; 16];
        cdb.copy_from_slice(&raw[40..56]);
        let mut lun = [0u8; 8];
        lun.copy_from_slice(&raw[57..65]);
        let mut unused = [0u8; 59];
        unused.copy_from_slice(&raw[69..128]);
        Some(Self {
            context: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            data_addr: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            data_len: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            sense_addr: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            sense_len: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            flags: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            cdb,
            cdb_len: raw[56],
            lun,
            tag: raw[65],
            bus: raw[66],
            target: raw[67],
            vcpu_hint: raw[68],
            unused,
        })
    }
}

/// `32`-byte `PVSCSIRingCmpDesc` completion descriptor in DMA Page `2` (`0x4B00_2000`, `128` slots).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct PvscsiRingCmpDescWire {
    pub context: u64,
    pub data_len: u64,
    pub sense_len: u32,
    pub host_status: u16,
    pub scsi_status: u16,
    pub pad: u64,
}

impl PvscsiRingCmpDescWire {
    pub const SIZE: usize = PVSCSI_CMP_DESC_BYTES;

    #[inline]
    pub const fn new(
        context: u64,
        data_len: u64,
        sense_len: u32,
        host_status: u16,
        scsi_status: u16,
    ) -> Self {
        Self {
            context,
            data_len,
            sense_len,
            host_status,
            scsi_status,
            pad: 0,
        }
    }

    pub fn encode(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.context.to_le_bytes());
        out[8..16].copy_from_slice(&self.data_len.to_le_bytes());
        out[16..20].copy_from_slice(&self.sense_len.to_le_bytes());
        out[20..22].copy_from_slice(&self.host_status.to_le_bytes());
        out[22..24].copy_from_slice(&self.scsi_status.to_le_bytes());
        out[24..32].copy_from_slice(&self.pad.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            context: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            data_len: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            sense_len: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            host_status: u16::from_le_bytes([raw[20], raw[21]]),
            scsi_status: u16::from_le_bytes([raw[22], raw[23]]),
            pad: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// Synthesizes the canonical 36-byte SPC-3 `INQUIRY` payload (`"RXNU    "` / `"VMWARE-PVSCSI   "` / `"2.5+"`).
#[inline]
pub fn build_spc3_inquiry_36() -> [u8; 36] {
    let mut inq = [0u8; 36];
    inq[0] = 0x00; // Direct-access block device
    inq[2] = 0x05; // SPC-3 ANSI version
    inq[3] = 0x12; // HiSup + Response Data Format = 2
    inq[4] = 0x1F; // Additional length = 31 (36 total bytes)
    inq[7] = 0x12; // CmdQue + Sync
    inq[8..16].copy_from_slice(b"RXNU    ");
    inq[16..32].copy_from_slice(b"VMWARE-PVSCSI   ");
    inq[32..36].copy_from_slice(b"2.5+");
    inq
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVMwarePVSCSI`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct PvscsiTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub pci_bus: u8,
    pub req_ring_slots: u32,
    pub cmp_ring_slots: u32,
    pub iova_base: u64,
    pub adapter_resets: u32,
    pub inquiry_probes: u64,
    pub last_host_status: u32,
    pub last_xfer_bytes: u32,
}

impl PvscsiTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_PVSCSI_DOMAIN_ID,
            pci_bus: PVSCSI_SECONDARY_BUS_DEFAULT,
            req_ring_slots: PVSCSI_REQ_RING_SLOTS as u32,
            cmp_ring_slots: PVSCSI_CMP_RING_SLOTS as u32,
            iova_base: PVSCSI_DMA_IOVA_BASE,
            adapter_resets: 0,
            inquiry_probes: 0,
            last_host_status: 0,
            last_xfer_bytes: 0,
        }
    }
}
