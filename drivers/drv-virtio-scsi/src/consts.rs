//! Stage M89 (`v16.4.0`) — PCIe VirtIO 1.0/1.2 Modern SCSI Host Bus Adapter
//! (`virtio-scsi-pci`, Spec 5.6, `1af4:1048` / `1af4:1004`) Register Offsets, Feature Bits,
//! Split Virtqueue Layout, SAM-5 8-Byte LUN Addressing, SCSI CDB Builders,
//! 51-Byte `VirtioScsiCmdReq` & 108-Byte `VirtioScsiCmdResp` Wire Codecs,
//! and Lock-Free `SeqLock<VirtioScsiTelemetry>` Snapshot.

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_SCSI_MODERN_DEV_ID: u16 = 0x1048;
pub const VIRTIO_SCSI_TRANSITIONAL_DEV_ID: u16 = 0x1004;

/// Isolated Intel VT-d IOMMU domain & non-identity DMA IOVA aperture for `virtio-scsi-pci`.
pub const VIRTIO_SCSI_VTD_DOMAIN_ID: u16 = 18;
pub const VIRTIO_SCSI_IOVA_BASE: u64 = 0x0000_0000_3B00_0000;
pub const VIRTIO_SCSI_PAGE_BYTES: usize = 4096;

/// VirtIO 1.0/1.2 device status register bits (`virtio_config.h`).
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

/// VirtIO 1.2 Sec 5.6.3 SCSI Host device feature bits (bank 0 `0..31`).
pub const VIRTIO_SCSI_F_INOUT: u32 = 1 << 0;
pub const VIRTIO_SCSI_F_HOTPLUG: u32 = 1 << 1;
pub const VIRTIO_SCSI_F_CHANGE: u32 = 1 << 2;

/// VirtIO 1.0/1.2 Transport feature bits (bank 1 `32..63`).
pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

/// VirtIO-PCI `virtio_pci_common_cfg` register offsets.
pub const COMMON_CFG_DFSELECT: usize = 0x00;
pub const COMMON_CFG_DF: usize = 0x04;
pub const COMMON_CFG_GFSELECT: usize = 0x08;
pub const COMMON_CFG_GF: usize = 0x0C;
pub const COMMON_CFG_STATUS: usize = 0x14;
pub const COMMON_CFG_Q_SELECT: usize = 0x16;
pub const COMMON_CFG_Q_SIZE: usize = 0x18;
pub const COMMON_CFG_Q_MSIX: usize = 0x1A;
pub const COMMON_CFG_Q_ENABLE: usize = 0x1C;
pub const COMMON_CFG_Q_NOFF: usize = 0x1E;
pub const COMMON_CFG_Q_DESCLO: usize = 0x20;
pub const COMMON_CFG_Q_AVAILLO: usize = 0x28;
pub const COMMON_CFG_Q_USEDLO: usize = 0x30;

/// VirtIO 1.2 Sec 5.6.4 `struct virtio_scsi_config` offsets (`VIRTIO_PCI_CAP_DEVICE_CFG`).
pub const CFG_NUM_QUEUES: usize = 0;
pub const CFG_SEG_MAX: usize = 4;
pub const CFG_MAX_SECTORS: usize = 8;
pub const CFG_CMD_PER_LUN: usize = 12;
pub const CFG_EVENT_INFO_SIZE: usize = 16;
pub const CFG_SENSE_SIZE: usize = 20;
pub const CFG_CDB_SIZE: usize = 24;
pub const CFG_MAX_CHANNEL: usize = 28;
pub const CFG_MAX_TARGET: usize = 30;
pub const CFG_MAX_LUN: usize = 32;
pub const CFG_SCSI_MIN_BYTES: usize = 36;

/// Default VirtIO 1.2 Sec 5.6.4 CDB and Sense payload capacities.
pub const VIRTIO_SCSI_SENSE_DEFAULT_SIZE: usize = 96;
pub const VIRTIO_SCSI_CDB_DEFAULT_SIZE: usize = 32;
pub const VIRTIO_SCSI_DEFAULT_MAX_TARGET: u16 = 255;
pub const VIRTIO_SCSI_DEFAULT_MAX_LUN: u32 = 16_383;

/// VirtIO 1.2 Sec 5.6.2 Virtqueue indices (`controlq`, `eventq`, `requestq`).
pub const VQ_CONTROL: u16 = 0;
pub const VQ_EVENT: u16 = 1;
pub const VQ_REQUEST0: u16 = 2;
pub const SCSI_QUEUE_SIZE: u16 = 8;
pub const SCSI_POLL_SPINS: usize = 262_144;

/// Split Virtqueue intra-page offsets (`desc` @ `0x000`, `avail` @ `0x400`, `used` @ `0x800`).
pub const VRING_AVAIL_OFF: u64 = 0x400;
pub const VRING_AVAIL_IDX_OFF: usize = 0x402;
pub const VRING_AVAIL_RING_OFF: usize = 0x404;
pub const VRING_USED_OFF: u64 = 0x800;
pub const VRING_USED_IDX_OFF: usize = 0x802;
pub const VRING_USED_RING_OFF: usize = 0x804;
pub const VRING_DESC_STRIDE: usize = 16;
pub const VRING_USED_ELEM_STRIDE: usize = 8;
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

/// Non-identity VT-d Domain `18` IOVA page offsets relative to `VIRTIO_SCSI_IOVA_BASE`.
pub const IOVA_OFF_CONTROL_RING: u64 = 0x0000;
pub const IOVA_OFF_CONTROL_BUF: u64 = 0x1000;
pub const IOVA_OFF_EVENT_RING: u64 = 0x2000;
pub const IOVA_OFF_EVENT_BUF: u64 = 0x3000;
pub const IOVA_OFF_REQ0_RING: u64 = 0x4000;
pub const IOVA_OFF_REQ0_OUT_BUF: u64 = 0x5000;
pub const IOVA_OFF_REQ0_IN_BUF: u64 = 0x6000;

/// VirtIO 1.2 Sec 5.6.6.1.1 Transport response codes & SAM-5 task attributes.
pub const VIRTIO_SCSI_S_OK: u8 = 0;
pub const VIRTIO_SCSI_S_OVERRUN: u8 = 1;
pub const VIRTIO_SCSI_S_ABORTED: u8 = 2;
pub const VIRTIO_SCSI_S_BAD_TARGET: u8 = 3;
pub const VIRTIO_SCSI_S_RESET: u8 = 4;
pub const VIRTIO_SCSI_S_BUSY: u8 = 5;
pub const VIRTIO_SCSI_S_TRANSPORT_FAILURE: u8 = 6;
pub const VIRTIO_SCSI_S_TARGET_FAILURE: u8 = 7;
pub const VIRTIO_SCSI_S_NEXUS_FAILURE: u8 = 8;
pub const VIRTIO_SCSI_S_FAILURE: u8 = 9;
pub const VIRTIO_SCSI_RESP_PENDING_SENTINEL: u8 = 0xFF;

pub const VIRTIO_SCSI_S_SIMPLE: u8 = 0;

/// SAM-5 SCSI architectural status codes.
pub const SCSI_STATUS_GOOD: u8 = 0x00;
pub const SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;
pub const SCSI_STATUS_BUSY: u8 = 0x08;

/// SPC-4 / SBC-3 Mandatory SCSI Command Descriptor Block (CDB) opcodes.
pub const SCSI_OP_TEST_UNIT_READY: u8 = 0x00;
pub const SCSI_OP_INQUIRY: u8 = 0x12;
pub const SCSI_OP_READ_CAPACITY_10: u8 = 0x25;
pub const SCSI_OP_READ_10: u8 = 0x28;
pub const SCSI_OP_WRITE_10: u8 = 0x2A;

/// Builds a 16-byte padded SPC-4 6-byte `INQUIRY` (`0x12`) CDB requesting `alloc_len` bytes.
#[inline]
pub fn build_cdb_inquiry(alloc_len: u8) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = SCSI_OP_INQUIRY;
    cdb[4] = alloc_len;
    cdb
}

/// Builds a 16-byte padded SBC-3 10-byte `READ CAPACITY (10)` (`0x25`) CDB.
#[inline]
pub fn build_cdb_read_capacity10() -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = SCSI_OP_READ_CAPACITY_10;
    cdb
}

/// Builds a 16-byte padded SBC-3 10-byte `READ (10)` (`0x28`) or `WRITE (10)` (`0x2A`) CDB
/// with big-endian 32-bit `lba` at `[2..6]` and big-endian 16-bit `blocks` at `[7..9]`.
#[inline]
pub fn build_cdb_rw10(is_write: bool, lba: u32, blocks: u16) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = if is_write {
        SCSI_OP_WRITE_10
    } else {
        SCSI_OP_READ_10
    };
    cdb[2..6].copy_from_slice(&lba.to_be_bytes());
    cdb[7..9].copy_from_slice(&blocks.to_be_bytes());
    cdb
}

/// Encodes `(target, lun)` into the VirtIO 1.2 Sec 5.6.6.1 8-byte single-level LUN address
/// (`[1, target, ((lun >> 8) as u8) | 0x40, (lun & 0xFF) as u8, 0, 0, 0, 0]`).
#[inline]
pub fn encode_scsi_lun_address(target: u8, lun: u16) -> [u8; 8] {
    [
        1,
        target,
        ((lun >> 8) as u8) | 0x40,
        (lun & 0xFF) as u8,
        0,
        0,
        0,
        0,
    ]
}

/// Exact 51-byte packed VirtIO 1.2 Sec 5.6.6.1 `struct virtio_scsi_cmd_req` wire header
/// (`lun[8]`, `tag: le64`, `task_attr: u8`, `prio: u8`, `crn: u8`, `cdb[32]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioScsiCmdReq {
    pub lun: [u8; 8],
    pub tag: u64,
    pub task_attr: u8,
    pub prio: u8,
    pub crn: u8,
    pub cdb: [u8; 32],
}

impl Default for VirtioScsiCmdReq {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl VirtioScsiCmdReq {
    pub const SIZE: usize = 51;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            lun: [0u8; 8],
            tag: 0,
            task_attr: VIRTIO_SCSI_S_SIMPLE,
            prio: 0,
            crn: 0,
            cdb: [0u8; VIRTIO_SCSI_CDB_DEFAULT_SIZE],
        }
    }

    /// Constructs a `VirtioScsiCmdReq` for `(target, lun, tag)` with up to 32 bytes of `cdb_bytes`.
    #[inline]
    pub fn new(target: u8, lun: u16, tag: u64, cdb_bytes: &[u8]) -> Self {
        let mut cdb = [0u8; VIRTIO_SCSI_CDB_DEFAULT_SIZE];
        let copy_len = cdb_bytes.len().min(VIRTIO_SCSI_CDB_DEFAULT_SIZE);
        cdb[..copy_len].copy_from_slice(&cdb_bytes[..copy_len]);
        Self {
            lun: encode_scsi_lun_address(target, lun),
            tag,
            task_attr: VIRTIO_SCSI_S_SIMPLE,
            prio: 0,
            crn: 0,
            cdb,
        }
    }

    /// Encodes `self` into the exact 51-byte little-endian `virtio_scsi_cmd_req` wire record.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.lun);
        out[8..16].copy_from_slice(&self.tag.to_le_bytes());
        out[16] = self.task_attr;
        out[17] = self.prio;
        out[18] = self.crn;
        out[19..51].copy_from_slice(&self.cdb);
        out
    }

    /// Decodes a 51-byte little-endian `virtio_scsi_cmd_req` wire record from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut lun = [0u8; 8];
        lun.copy_from_slice(&raw[0..8]);
        let tag = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        let mut cdb = [0u8; VIRTIO_SCSI_CDB_DEFAULT_SIZE];
        cdb.copy_from_slice(&raw[19..51]);
        Some(Self {
            lun,
            tag,
            task_attr: raw[16],
            prio: raw[17],
            crn: raw[18],
            cdb,
        })
    }
}

/// Exact 108-byte packed VirtIO 1.2 Sec 5.6.6.1 `struct virtio_scsi_cmd_resp` wire header
/// (`sense_len: le32`, `resid: le32`, `status_qualifier: le16`, `status: u8`, `response: u8`, `sense[96]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioScsiCmdResp {
    pub sense_len: u32,
    pub resid: u32,
    pub status_qualifier: u16,
    pub status: u8,
    pub response: u8,
    pub sense: [u8; 96],
}

impl Default for VirtioScsiCmdResp {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl VirtioScsiCmdResp {
    pub const SIZE: usize = 108;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            sense_len: 0,
            resid: 0,
            status_qualifier: 0,
            status: SCSI_STATUS_GOOD,
            response: VIRTIO_SCSI_S_OK,
            sense: [0u8; VIRTIO_SCSI_SENSE_DEFAULT_SIZE],
        }
    }

    #[inline]
    pub const fn is_ok(&self) -> bool {
        self.response == VIRTIO_SCSI_S_OK && self.status == SCSI_STATUS_GOOD
    }

    /// Encodes `self` into the exact 108-byte little-endian `virtio_scsi_cmd_resp` wire record.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.sense_len.to_le_bytes());
        out[4..8].copy_from_slice(&self.resid.to_le_bytes());
        out[8..10].copy_from_slice(&self.status_qualifier.to_le_bytes());
        out[10] = self.status;
        out[11] = self.response;
        out[12..108].copy_from_slice(&self.sense);
        out
    }

    /// Decodes a 108-byte little-endian `virtio_scsi_cmd_resp` wire record from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let sense_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let resid = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let status_qualifier = u16::from_le_bytes([raw[8], raw[9]]);
        let mut sense = [0u8; VIRTIO_SCSI_SENSE_DEFAULT_SIZE];
        sense.copy_from_slice(&raw[12..108]);
        Some(Self {
            sense_len,
            resid,
            status_qualifier,
            status: raw[10],
            response: raw[11],
            sense,
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVirtIOSCSI`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioScsiTelemetry {
    pub vtd_domain_id: u16,
    pub max_target: u16,
    pub max_lun: u32,
    pub cdb_requests: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub errors: u64,
}

impl Default for VirtioScsiTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl VirtioScsiTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vtd_domain_id: VIRTIO_SCSI_VTD_DOMAIN_ID,
            max_target: 0,
            max_lun: 0,
            cdb_requests: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            errors: 0,
        }
    }
}

// === Wave 27 Track 3 (Phase 163): VirtIO 1.2 Spec & Wire Codec Parity ===
/// VirtIO 1.2 §5.6.3 T10 PI feature bit & §5.6.6.1 SAM-5 task attributes.
pub const VIRTIO_SCSI_F_T10_PI: u32 = 1 << 3;
pub const VIRTIO_SCSI_S_ORDERED: u8 = 1;
pub const VIRTIO_SCSI_S_HEAD: u8 = 2;
pub const VIRTIO_SCSI_S_ACA: u8 = 3;
/// VirtIO 1.2 §5.6.6.2 ControlQ command types & TMF subtypes.
pub const VIRTIO_SCSI_T_TMF: u32 = 0;
pub const VIRTIO_SCSI_T_AN_QUERY: u32 = 1;
pub const VIRTIO_SCSI_T_AN_SUBSCRIBE: u32 = 2;
pub const VIRTIO_SCSI_T_TMF_ABORT_TASK: u32 = 0;
pub const VIRTIO_SCSI_T_TMF_ABORT_TASK_SET: u32 = 1;
pub const VIRTIO_SCSI_T_TMF_CLEAR_ACA: u32 = 2;
pub const VIRTIO_SCSI_T_TMF_CLEAR_TASK_SET: u32 = 3;
pub const VIRTIO_SCSI_T_TMF_I_T_NEXUS_RESET: u32 = 4;
pub const VIRTIO_SCSI_T_TMF_LOGICAL_UNIT_RESET: u32 = 5;
pub const VIRTIO_SCSI_T_TMF_QUERY_TASK: u32 = 6;
pub const VIRTIO_SCSI_T_TMF_QUERY_TASK_SET: u32 = 7;
/// VirtIO 1.2 §5.6.6.2 Service Response codes & §5.6.6.3 Event bits.
pub const VIRTIO_SCSI_S_FUNCTION_COMPLETE: u8 = 0;
pub const VIRTIO_SCSI_S_FUNCTION_SUCCEEDED: u8 = 10;
pub const VIRTIO_SCSI_S_FUNCTION_REJECTED: u8 = 11;
pub const VIRTIO_SCSI_S_INCORRECT_LUN: u8 = 12;
pub const VIRTIO_SCSI_T_EVENTS_MISSED: u32 = 0x8000_0000;
pub const VIRTIO_SCSI_T_NO_EVENT: u32 = 0;
pub const VIRTIO_SCSI_T_TRANSPORT_RESET: u32 = 1;
pub const VIRTIO_SCSI_T_ASYNC_NOTIFY: u32 = 2;
pub const VIRTIO_SCSI_T_PARAM_CHANGE: u32 = 3;
pub const VIRTIO_SCSI_EVT_RESET_HARD: u32 = 0;
pub const VIRTIO_SCSI_EVT_RESET_RESCAN: u32 = 1;
pub const VIRTIO_SCSI_EVT_RESET_REMOVED: u32 = 2;
/// Pure 24-byte LE VirtIO 1.2 §5.6.6.2 `struct virtio_scsi_ctrl_tmf_req`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioScsiCtrlTmfReqWire {
    pub req_type: u32,
    pub subtype: u32,
    pub lun: [u8; 8],
    pub tag: u64,
}
impl VirtioScsiCtrlTmfReqWire {
    pub const SIZE: usize = 24;
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.req_type.to_le_bytes());
        out[4..8].copy_from_slice(&self.subtype.to_le_bytes());
        out[8..16].copy_from_slice(&self.lun);
        out[16..24].copy_from_slice(&self.tag.to_le_bytes());
        out
    }
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE { return None; }
        let mut lun = [0u8; 8];
        lun.copy_from_slice(&raw[8..16]);
        Some(Self {
            req_type: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            subtype: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            lun,
            tag: u64::from_le_bytes(raw[16..24].try_into().ok()?),
        })
    }
}
/// Pure 16-byte LE VirtIO 1.2 §5.6.6.3 `struct virtio_scsi_event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioScsiEventWire { pub event: u32, pub lun: [u8; 8], pub reason: u32 }
impl VirtioScsiEventWire {
    pub const SIZE: usize = 16;
    #[inline] pub const fn events_missed(&self) -> bool { (self.event & VIRTIO_SCSI_T_EVENTS_MISSED) != 0 }
    #[inline] pub const fn event_kind(&self) -> u32 { self.event & !VIRTIO_SCSI_T_EVENTS_MISSED }
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE { return None; }
        let mut lun = [0u8; 8];
        lun.copy_from_slice(&raw[4..12]);
        Some(Self {
            event: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            lun,
            reason: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}
