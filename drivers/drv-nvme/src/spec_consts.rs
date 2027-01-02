#![forbid(unsafe_code)]

//! NVMe 1.4 / 2.0 BAR0 Controller Registers, Capability/Config/Status bitmasks,
//! Admin & NVM I/O Command Opcodes, Identify CNS values, Feature IDs, Log Page IDs,
//! Status Code Types / Status Codes, and pure `const fn` decoders.

// ---------------------------------------------------------------------------
// Remaining NVMe 1.4 / 2.0 BAR0 Controller Registers
// ---------------------------------------------------------------------------

/// Interrupt Mask Clear (`INTMC`).
pub const NVME_REG_INTMC: usize = 0x0010;
/// NVM Subsystem Reset (`NSSR`).
pub const NVME_REG_NSSR: usize = 0x0020;
/// Controller Memory Buffer Location (`CMBLOC`).
pub const NVME_REG_CMBLOC: usize = 0x0038;
/// Controller Memory Buffer Size (`CMBSZ`).
pub const NVME_REG_CMBSZ: usize = 0x003C;
/// Boot Partition Information (`BPINFO`).
pub const NVME_REG_BPINFO: usize = 0x0040;
/// Boot Partition Read Select (`BPRSEL`).
pub const NVME_REG_BPRSEL: usize = 0x0044;
/// Boot Partition Memory Buffer Location (`BPMBL`).
pub const NVME_REG_BPMBL: usize = 0x0048;
/// Controller Memory Buffer Memory Space Control (`CMBMSC`).
pub const NVME_REG_CMBMSC: usize = 0x0050;
/// Controller Memory Buffer Status (`CMBSTS`).
pub const NVME_REG_CMBSTS: usize = 0x0058;
/// Persistent Memory Region Capabilities (`PMRCAP`).
pub const NVME_REG_PMRCAP: usize = 0x0E00;

/// Magic value written to `NSSR` (`0x4E56_4D65`, ASCII `"NVMe"`) to trigger NVM Subsystem Reset.
pub const NVME_NSSR_RESET_MAGIC: u32 = 0x4E56_4D65;

// ---------------------------------------------------------------------------
// Controller Capabilities (`CAP`), Configuration (`CC`), and Status (`CSTS`)
// ---------------------------------------------------------------------------

/// Maximum Queue Entries Supported mask (`CAP[15:0]`, 0-based).
pub const NVME_CAP_MQES_MASK: u64 = 0xFFFF;
/// Contiguous Queues Required (`CAP[16]`).
pub const NVME_CAP_CQR: u64 = 1 << 16;
/// Timeout bit shift (`CAP[31:24]`, units of 500 ms).
pub const NVME_CAP_TO_SHIFT: u32 = 24;
/// Doorbell Stride bit shift (`CAP[35:32]`, stride = `4 << DSTRD` bytes).
pub const NVME_CAP_DSTRD_SHIFT: u32 = 32;
/// NVM Subsystem Reset Supported (`CAP[36]`).
pub const NVME_CAP_NSSRS: u64 = 1 << 36;
/// NVM Command Set Supported (`CAP[37]`).
pub const NVME_CAP_CSS_NVM: u64 = 1 << 37;
/// Memory Page Size Minimum bit shift (`CAP[51:48]`, `2^(12 + MPSMIN)` bytes).
pub const NVME_CAP_MPSMIN_SHIFT: u32 = 48;
/// Memory Page Size Maximum bit shift (`CAP[55:52]`, `2^(12 + MPSMAX)` bytes).
pub const NVME_CAP_MPSMAX_SHIFT: u32 = 52;

/// Controller Enable (`CC[0]`).
pub const NVME_CC_EN: u32 = 1 << 0;
/// I/O Command Set Selected: NVM Command Set (`CC[6:4] = 0b000`).
pub const NVME_CC_CSS_NVM: u32 = 0 << 4;
/// Arbitration Mechanism Selected: Round Robin (`CC[13:11] = 0b000`).
pub const NVME_CC_AMS_RR: u32 = 0 << 11;
/// Arbitration Mechanism Selected: Weighted Round Robin (`CC[13:11] = 0b001`).
pub const NVME_CC_AMS_WRR: u32 = 1 << 11;
/// Shutdown Notification: No notification (`CC[15:14] = 0b00`).
pub const NVME_CC_SHN_NONE: u32 = 0 << 14;
/// Shutdown Notification: Normal shutdown (`CC[15:14] = 0b01`).
pub const NVME_CC_SHN_NORMAL: u32 = 1 << 14;
/// Shutdown Notification: Abrupt shutdown (`CC[15:14] = 0b10`).
pub const NVME_CC_SHN_ABRUPT: u32 = 2 << 14;
/// I/O Submission Queue Entry Size = 64 bytes (`2^6`, `CC[19:16] = 6`).
pub const NVME_CC_IOSQES_64B: u32 = 6 << 16;
/// I/O Completion Queue Entry Size = 16 bytes (`2^4`, `CC[23:20] = 4`).
pub const NVME_CC_IOCQES_16B: u32 = 4 << 20;

/// Controller Ready (`CSTS[0]`).
pub const NVME_CSTS_RDY: u32 = 1 << 0;
/// Controller Fatal Status (`CSTS[1]`).
pub const NVME_CSTS_CFS: u32 = 1 << 1;
/// Shutdown Status mask (`CSTS[3:2]`).
pub const NVME_CSTS_SHST_MASK: u32 = 0b11 << 2;
/// Shutdown Status: Normal operation.
pub const NVME_CSTS_SHST_NORMAL: u32 = 0b00 << 2;
/// Shutdown Status: Shutdown processing occurring.
pub const NVME_CSTS_SHST_OCCURRING: u32 = 0b01 << 2;
/// Shutdown Status: Shutdown processing complete.
pub const NVME_CSTS_SHST_COMPLETE: u32 = 0b10 << 2;
/// NVM Subsystem Reset Occurred (`CSTS[4]`).
pub const NVME_CSTS_NSSRO: u32 = 1 << 4;
/// Processing Paused (`CSTS[5]`).
pub const NVME_CSTS_PP: u32 = 1 << 5;

// ---------------------------------------------------------------------------
// Remaining Admin Command Opcodes
// ---------------------------------------------------------------------------

pub const ADMIN_OPC_DELETE_IO_SQ: u8 = 0x00;
pub const ADMIN_OPC_GET_LOG_PAGE: u8 = 0x02;
pub const ADMIN_OPC_DELETE_IO_CQ: u8 = 0x04;
pub const ADMIN_OPC_ABORT: u8 = 0x08;
pub const ADMIN_OPC_GET_FEATURES: u8 = 0x0A;
pub const ADMIN_OPC_ASYNC_EVENT_REQ: u8 = 0x0C;
pub const ADMIN_OPC_NS_MGMT: u8 = 0x0D;
pub const ADMIN_OPC_FW_COMMIT: u8 = 0x10;
pub const ADMIN_OPC_FW_IMAGE_DL: u8 = 0x11;
pub const ADMIN_OPC_DEVICE_SELF_TEST: u8 = 0x14;
pub const ADMIN_OPC_NS_ATTACH: u8 = 0x15;
pub const ADMIN_OPC_KEEP_ALIVE: u8 = 0x18;
pub const ADMIN_OPC_DIRECTIVE_SEND: u8 = 0x19;
pub const ADMIN_OPC_DIRECTIVE_RECV: u8 = 0x1A;
pub const ADMIN_OPC_VIRTUALIZATION_MGMT: u8 = 0x1C;
pub const ADMIN_OPC_NVME_MI_SEND: u8 = 0x1D;
pub const ADMIN_OPC_NVME_MI_RECV: u8 = 0x1E;
pub const ADMIN_OPC_DOORBELL_BUF_CFG: u8 = 0x7C;
pub const ADMIN_OPC_FORMAT_NVM: u8 = 0x80;
pub const ADMIN_OPC_SECURITY_SEND: u8 = 0x81;
pub const ADMIN_OPC_SECURITY_RECV: u8 = 0x82;
pub const ADMIN_OPC_SANITIZE: u8 = 0x84;
pub const ADMIN_OPC_GET_LBA_STATUS: u8 = 0x86;

// ---------------------------------------------------------------------------
// Remaining NVM I/O Opcodes & Dataset Management Attributes
// ---------------------------------------------------------------------------

pub const NVM_OPC_WRITE_UNCORRECTABLE: u8 = 0x04;
pub const NVM_OPC_COMPARE: u8 = 0x05;
pub const NVM_OPC_WRITE_ZEROES: u8 = 0x08;
pub const NVM_OPC_DATASET_MGMT: u8 = 0x09;
pub const NVM_OPC_VERIFY: u8 = 0x0C;
pub const NVM_OPC_RESV_REGISTER: u8 = 0x0D;
pub const NVM_OPC_RESV_REPORT: u8 = 0x0E;
pub const NVM_OPC_RESV_ACQUIRE: u8 = 0x11;
pub const NVM_OPC_RESV_RELEASE: u8 = 0x15;
pub const NVM_OPC_COPY: u8 = 0x19;

pub const NVME_DSM_ATTR_INTEGRAL_READ: u32 = 0x01;
pub const NVME_DSM_ATTR_INTEGRAL_WRITE: u32 = 0x02;
pub const NVME_DSM_ATTR_DEALLOCATE: u32 = 0x04;

// ---------------------------------------------------------------------------
// Identify CNS Values
// ---------------------------------------------------------------------------

pub const NVME_CNS_NAMESPACE: u8 = 0x00;
pub const NVME_CNS_CONTROLLER: u8 = 0x01;
pub const NVME_CNS_ACTIVE_NS_LIST: u8 = 0x02;
pub const NVME_CNS_NS_DESC_LIST: u8 = 0x03;
pub const NVME_CNS_NVM_SET_LIST: u8 = 0x04;
pub const NVME_CNS_ALLOCATED_NS_LIST: u8 = 0x10;
pub const NVME_CNS_ALLOCATED_NS: u8 = 0x11;

// ---------------------------------------------------------------------------
// Feature Identifiers (`GET_FEATURES` / `SET_FEATURES`)
// ---------------------------------------------------------------------------

pub const NVME_FEAT_ARBITRATION: u8 = 0x01;
pub const NVME_FEAT_POWER_MGMT: u8 = 0x02;
pub const NVME_FEAT_LBA_RANGE_TYPE: u8 = 0x03;
pub const NVME_FEAT_TEMP_THRESHOLD: u8 = 0x04;
pub const NVME_FEAT_ERROR_RECOVERY: u8 = 0x05;
pub const NVME_FEAT_VOLATILE_WRITE_CACHE: u8 = 0x06;
pub const NVME_FEAT_NUM_QUEUES: u8 = 0x07;
pub const NVME_FEAT_IRQ_COALESCING: u8 = 0x08;
pub const NVME_FEAT_IRQ_CONFIG: u8 = 0x09;
pub const NVME_FEAT_WRITE_ATOMICITY: u8 = 0x0A;
pub const NVME_FEAT_ASYNC_EVENT_CONFIG: u8 = 0x0B;
pub const NVME_FEAT_AUTO_PS_TRANSITION: u8 = 0x0C;
pub const NVME_FEAT_HOST_MEM_BUF: u8 = 0x0D;
pub const NVME_FEAT_KEEP_ALIVE_TIMER: u8 = 0x0F;
pub const NVME_FEAT_SW_PROGRESS_MARKER: u8 = 0x80;

// ---------------------------------------------------------------------------
// Log Page Identifiers (`GET_LOG_PAGE`)
// ---------------------------------------------------------------------------

pub const NVME_LOG_ERROR_INFO: u8 = 0x01;
pub const NVME_LOG_SMART_HEALTH: u8 = 0x02;
pub const NVME_LOG_FW_SLOT: u8 = 0x03;
pub const NVME_LOG_CHANGED_NS_LIST: u8 = 0x04;
pub const NVME_LOG_CMD_EFFECTS: u8 = 0x05;
pub const NVME_LOG_DEVICE_SELF_TEST: u8 = 0x06;
pub const NVME_LOG_TELEMETRY_HOST: u8 = 0x07;
pub const NVME_LOG_TELEMETRY_CTRL: u8 = 0x08;
pub const NVME_LOG_SANITIZE_STATUS: u8 = 0x81;

// ---------------------------------------------------------------------------
// Completion Queue Entry Status Code Types & Status Codes
// ---------------------------------------------------------------------------

pub const NVME_SCT_GENERIC: u8 = 0x0;
pub const NVME_SCT_CMD_SPECIFIC: u8 = 0x1;
pub const NVME_SCT_MEDIA_INTEGRITY: u8 = 0x2;
pub const NVME_SCT_PATH_RELATED: u8 = 0x3;
pub const NVME_SCT_VENDOR: u8 = 0x7;

// Generic Command Status Codes (`SCT = 0x0`)
pub const NVME_SC_SUCCESS: u8 = 0x00;
pub const NVME_SC_INVALID_OPCODE: u8 = 0x01;
pub const NVME_SC_INVALID_FIELD: u8 = 0x02;
pub const NVME_SC_CMDID_CONFLICT: u8 = 0x03;
pub const NVME_SC_DATA_XFER_ERROR: u8 = 0x04;
pub const NVME_SC_ABORTED_POWER_LOSS: u8 = 0x05;
pub const NVME_SC_INTERNAL: u8 = 0x06;
pub const NVME_SC_ABORT_REQ: u8 = 0x07;
pub const NVME_SC_ABORT_SQ_DELETION: u8 = 0x08;
pub const NVME_SC_INVALID_NS_OR_FORMAT: u8 = 0x0B;
pub const NVME_SC_LBA_OUT_OF_RANGE: u8 = 0x80;
pub const NVME_SC_CAP_EXCEEDED: u8 = 0x81;
pub const NVME_SC_NS_NOT_READY: u8 = 0x82;

// Command Specific Status Codes (`SCT = 0x1`)
pub const NVME_SC_CQ_INVALID: u8 = 0x01;
pub const NVME_SC_QID_INVALID: u8 = 0x02;
pub const NVME_SC_QUEUE_SIZE: u8 = 0x03;

// Media and Data Integrity Error Status Codes (`SCT = 0x2`)
pub const NVME_SC_WRITE_FAULT: u8 = 0x80;
pub const NVME_SC_UNRECOVERED_READ_ERR: u8 = 0x81;
pub const NVME_SC_E2E_GUARD_ERROR: u8 = 0x82;

// ---------------------------------------------------------------------------
// Pure `const fn` Spec Decoders & Doorbell Helper
// ---------------------------------------------------------------------------

/// Decoded 16-bit NVMe Completion Queue Entry (`CQE`) Status Field (`DW3[31:16]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeDecodedStatus {
    /// Phase Tag (`bit 0`).
    pub phase: bool,
    /// Status Code (`bits 1..=8`).
    pub sc: u8,
    /// Status Code Type (`bits 9..=11`).
    pub sct: u8,
    /// Command Retry Delay (`bits 12..=13`).
    pub crd: u8,
    /// More (`bit 14`).
    pub more: bool,
    /// Do Not Retry (`bit 15`).
    pub dnr: bool,
}

impl NvmeDecodedStatus {
    /// Returns `true` when `SCT == NVME_SCT_GENERIC` and `SC == NVME_SC_SUCCESS`.
    #[inline]
    pub const fn is_success(&self) -> bool {
        self.sct == NVME_SCT_GENERIC && self.sc == NVME_SC_SUCCESS
    }
}

/// Decodes a 16-bit NVMe CQE status word (`DW3 >> 16`) into its structured fields.
#[inline]
pub const fn decode_nvme_cqe_status(status_word: u16) -> NvmeDecodedStatus {
    NvmeDecodedStatus {
        phase: (status_word & 0x0001) != 0,
        sc: ((status_word >> 1) & 0xFF) as u8,
        sct: ((status_word >> 9) & 0x07) as u8,
        crd: ((status_word >> 12) & 0x03) as u8,
        more: (status_word & (1 << 14)) != 0,
        dnr: (status_word & (1 << 15)) != 0,
    }
}

/// Decodes the NVMe `VS` register into `(major, minor, tertiary)`.
#[inline]
pub const fn decode_nvme_vs_version(vs: u32) -> (u16, u8, u8) {
    (
        (vs >> 16) as u16,
        ((vs >> 8) & 0xFF) as u8,
        (vs & 0xFF) as u8,
    )
}

/// Computes the BAR0 byte offset of the SQ tail or CQ head doorbell for `qid` and `CAP.DSTRD`.
#[inline]
pub const fn nvme_doorbell_offset(qid: u16, is_cq: bool, dstrd: u8) -> usize {
    let stride = 4usize << (dstrd & 0x0F);
    let slot = (2usize * (qid as usize)) + if is_cq { 1 } else { 0 };
    0x1000 + slot * stride
}
