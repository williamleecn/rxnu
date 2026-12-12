#![forbid(unsafe_code)]

//! Stage M89 (`v16.4.0`) — BSD `/dev/vscsi0` VirtIO-SCSI Constants, SPC-4 / SBC-3 CDB Opcodes,
//! Darwin `ioctl` Commands (`VSCSI_IOC_GET_INFO = 0x4018_5301`, `VSCSI_IOC_EXEC_CDB = 0xC228_5302`),
//! 24-Byte `VscsiInfoWire` & 552-Byte `VscsiExecCdbWire` Codecs, and `SeqLock` Telemetry Snapshot
//! (`sysctl [1, 170]`).

use alloc::format;
use alloc::string::String;

/// VFS character device path for VirtIO-SCSI HBA `/dev/vscsi0`.
pub const DEV_VSCSI0_PATH: &str = "/dev/vscsi0";

/// `sysctl` MIB leaf OID for `kern.virtio_scsi_summary` (`[CTL_KERN = 1, 170]`).
pub const KERN_VIRTIO_SCSI_SUMMARY_OID: i32 = 170;
pub const CTL_KERN_VIRTIO_SCSI_SUMMARY: i32 = KERN_VIRTIO_SCSI_SUMMARY_OID;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `virtio-scsi-pci` (`1af4:1048` / `1af4:1004`).
pub const VIRTIO_SCSI_VTD_DOMAIN: u32 = 18;

/// Logical sector size (`512` bytes) and `1 MiB` (`2048` blocks) sparse virtual LUN 0 backing store.
pub const VSCSI_SECTOR_BYTES: u32 = 512;
pub const VSCSI_SECTOR_SIZE: usize = 512;
pub const VSCSI_RAMDISK_BLOCKS: u32 = 2048;

/// Default HBA target/LUN geometry reported when no PCIe `virtio-scsi-pci` HBA is attached.
pub const DEFAULT_VSCSI_MAX_TARGET: u16 = 1;
pub const DEFAULT_VSCSI_MAX_LUN: u16 = 8;

/// SPC-4 / SBC-3 SCSI CDB opcodes supported by `/dev/vscsi0` and the built-in LUN 0 target emulator.
pub const SCSI_OP_TEST_UNIT_READY: u8 = 0x00;
pub const SCSI_OP_INQUIRY: u8 = 0x12;
pub const SCSI_OP_READ_CAPACITY_10: u8 = 0x25;
pub const SCSI_OP_READ_10: u8 = 0x28;
pub const SCSI_OP_WRITE_10: u8 = 0x2A;

/// SAM-5 SCSI status codes.
pub const SCSI_STATUS_GOOD: u8 = 0x00;
pub const SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;

/// VirtIO-SCSI transport response codes (`virtio_scsi_cmd_resp::response`).
pub const VIRTIO_SCSI_S_OK: u8 = 0x00;
pub const VIRTIO_SCSI_S_BAD_TARGET: u8 = 0x03;

/// Fixed-format SPC-4 sense data constants (`0x70`, `ILLEGAL REQUEST = 0x05`).
pub const SCSI_SENSE_CURRENT_FIXED: u8 = 0x70;
pub const SCSI_SENSE_KEY_ILLEGAL_REQUEST: u8 = 0x05;
pub const SCSI_ASC_INVALID_COMMAND_OPCODE: u8 = 0x20;
pub const SCSI_ASC_LBA_OUT_OF_RANGE: u8 = 0x21;
pub const SCSI_ASC_INVALID_FIELD_IN_CDB: u8 = 0x24;
pub const SCSI_ASC_LOGICAL_UNIT_NOT_SUPPORTED: u8 = 0x25;

/// CDB, sense prefix, and single-sector payload wire bounds.
pub const VSCSI_MIN_CDB_LEN: usize = 6;
pub const VSCSI_MAX_CDB_LEN: usize = 16;
pub const VSCSI_SENSE_PREFIX_LEN: usize = 16;
pub const VSCSI_MAX_DATA_LEN: usize = 512;
pub const SCSI_INQUIRY_STD_LEN: usize = 36;
pub const SCSI_READ_CAPACITY_10_LEN: usize = 8;

/// Standard 28-byte Vendor(8) + Product(16) + Revision(4) SPC-4 Inquiry string at `[8..36]`.
pub const SCSI_INQUIRY_VENDOR_PROD_REV: &[u8; 28] = b"RXNU    VirtIOSCSI-Disk 17.0";

/// Data transfer direction flags for `VscsiExecCdbWire::direction`.
pub const VSCSI_DIR_NONE: u8 = 0;
pub const VSCSI_DIR_IN: u8 = 1;
pub const VSCSI_DIR_OUT: u8 = 2;

/// Darwin `ioctl` commands on `/dev/vscsi0` (`'S' = 0x53`).
pub const VSCSI_IOC_GET_INFO: u64 = 0x4018_5301;
pub const VSCSI_IOC_EXEC_CDB: u64 = 0xC228_5302;

/// Fixed wire payload sizes for `/dev/vscsi0` `ioctl` commands.
pub const VSCSI_INFO_WIRE_LEN: usize = 24;
pub const VSCSI_EXEC_CDB_WIRE_LEN: usize = 552;

/// Builds a 16-byte fixed-format SPC-4 `ILLEGAL REQUEST` (`0x70, 0x00, 0x05`) sense prefix.
#[inline]
pub const fn build_illegal_request_sense(asc: u8) -> [u8; VSCSI_SENSE_PREFIX_LEN] {
    let mut sense = [0u8; VSCSI_SENSE_PREFIX_LEN];
    sense[0] = SCSI_SENSE_CURRENT_FIXED;
    sense[2] = SCSI_SENSE_KEY_ILLEGAL_REQUEST;
    sense[7] = 10;
    sense[12] = asc;
    sense
}

/// Builds the deterministic 36-byte SPC-4 standard `INQUIRY` payload (`"RXNU    VirtIOSCSI-Disk 17.0"`).
#[inline]
pub fn build_spc4_inquiry_response() -> [u8; SCSI_INQUIRY_STD_LEN] {
    let mut buf = [0u8; SCSI_INQUIRY_STD_LEN];
    buf[0] = 0x00; // Direct-access block device (SBC-3)
    buf[1] = 0x00; // Non-removable
    buf[2] = 0x06; // SPC-4 compliance version
    buf[3] = 0x02; // Standard response data format = 2
    buf[4] = (SCSI_INQUIRY_STD_LEN as u8) - 5; // Additional length = 31
    buf[7] = 0x02; // CmdQue = 1
    buf[8..SCSI_INQUIRY_STD_LEN].copy_from_slice(SCSI_INQUIRY_VENDOR_PROD_REV);
    buf
}

/// 24-byte wire structure returned by `ioctl(fd, VSCSI_IOC_GET_INFO, &mut info)` on `/dev/vscsi0`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VscsiInfoWire {
    pub hw_online: u32,
    pub vtd_domain: u32,
    pub max_target: u16,
    pub max_lun: u16,
    pub sector_size: u32,
    pub total_blocks: u64,
}

impl Default for VscsiInfoWire {
    fn default() -> Self {
        Self::new(
            0,
            VIRTIO_SCSI_VTD_DOMAIN,
            DEFAULT_VSCSI_MAX_TARGET,
            DEFAULT_VSCSI_MAX_LUN,
            VSCSI_SECTOR_BYTES,
            VSCSI_RAMDISK_BLOCKS as u64,
        )
    }
}

impl VscsiInfoWire {
    pub const SIZE: usize = VSCSI_INFO_WIRE_LEN;

    #[inline]
    pub const fn new(
        hw_online: u32,
        vtd_domain: u32,
        max_target: u16,
        max_lun: u16,
        sector_size: u32,
        total_blocks: u64,
    ) -> Self {
        Self {
            hw_online,
            vtd_domain,
            max_target,
            max_lun,
            sector_size,
            total_blocks,
        }
    }

    /// Encodes `self` into the exact 24-byte little-endian `VSCSI_IOC_GET_INFO` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.hw_online.to_le_bytes());
        out[4..8].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[8..10].copy_from_slice(&self.max_target.to_le_bytes());
        out[10..12].copy_from_slice(&self.max_lun.to_le_bytes());
        out[12..16].copy_from_slice(&self.sector_size.to_le_bytes());
        out[16..24].copy_from_slice(&self.total_blocks.to_le_bytes());
        out
    }

    /// Decodes a 24-byte little-endian `VSCSI_IOC_GET_INFO` wire buffer from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            hw_online: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            vtd_domain: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            max_target: u16::from_le_bytes([raw[8], raw[9]]),
            max_lun: u16::from_le_bytes([raw[10], raw[11]]),
            sector_size: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            total_blocks: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}

/// 552-byte wire structure exchanged via `ioctl(fd, VSCSI_IOC_EXEC_CDB, &mut req)` on `/dev/vscsi0`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VscsiExecCdbWire {
    pub lun: u16,
    pub cdb_len: u8,
    pub direction: u8,
    pub data_len: u16,
    pub scsi_status: u8,
    pub response_code: u8,
    pub cdb: [u8; VSCSI_MAX_CDB_LEN],
    pub sense_prefix: [u8; VSCSI_SENSE_PREFIX_LEN],
    pub data: [u8; VSCSI_MAX_DATA_LEN],
}

impl Default for VscsiExecCdbWire {
    fn default() -> Self {
        Self::empty()
    }
}

impl VscsiExecCdbWire {
    pub const SIZE: usize = VSCSI_EXEC_CDB_WIRE_LEN;

    #[inline]
    pub const fn empty() -> Self {
        Self {
            lun: 0,
            cdb_len: 0,
            direction: VSCSI_DIR_NONE,
            data_len: 0,
            scsi_status: 0,
            response_code: 0,
            cdb: [0u8; VSCSI_MAX_CDB_LEN],
            sense_prefix: [0u8; VSCSI_SENSE_PREFIX_LEN],
            data: [0u8; VSCSI_MAX_DATA_LEN],
        }
    }

    /// Encodes `self` into the exact 552-byte little-endian `VSCSI_IOC_EXEC_CDB` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.lun.to_le_bytes());
        out[2] = self.cdb_len;
        out[3] = self.direction;
        out[4..6].copy_from_slice(&self.data_len.to_le_bytes());
        out[6] = self.scsi_status;
        out[7] = self.response_code;
        out[8..24].copy_from_slice(&self.cdb);
        out[24..40].copy_from_slice(&self.sense_prefix);
        out[40..552].copy_from_slice(&self.data);
        out
    }

    /// Decodes a 552-byte little-endian `VSCSI_IOC_EXEC_CDB` wire buffer from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut cdb = [0u8; VSCSI_MAX_CDB_LEN];
        cdb.copy_from_slice(&raw[8..24]);
        let mut sense_prefix = [0u8; VSCSI_SENSE_PREFIX_LEN];
        sense_prefix.copy_from_slice(&raw[24..40]);
        let mut data = [0u8; VSCSI_MAX_DATA_LEN];
        data.copy_from_slice(&raw[40..552]);
        Some(Self {
            lun: u16::from_le_bytes([raw[0], raw[1]]),
            cdb_len: raw[2],
            direction: raw[3],
            data_len: u16::from_le_bytes([raw[4], raw[5]]),
            scsi_status: raw[6],
            response_code: raw[7],
            cdb,
            sense_prefix,
            data,
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 170]` (`kern.virtio_scsi_summary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VscsiTelemetrySnapshot {
    pub hw_pci: bool,
    pub cdb_ops: u64,
    pub inquiry_ops: u64,
    pub read_blocks: u64,
    pub write_blocks: u64,
    pub bytes_xfer: u64,
}

impl Default for VscsiTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl VscsiTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            cdb_ops: 0,
            inquiry_ops: 0,
            read_blocks: 0,
            write_blocks: 0,
            bytes_xfer: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain=18 cdb_ops={} inquiry_ops={} read_blocks={} write_blocks={} bytes_xfer={} seqlock_seq={}",
            u8::from(hw_pci),
            self.cdb_ops,
            self.inquiry_ops,
            self.read_blocks,
            self.write_blocks,
            self.bytes_xfer,
            seqlock_seq,
        )
    }
}
