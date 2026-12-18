#![forbid(unsafe_code)]

//! Stage M194 (`v37.4.0`, Phase XXXIX) — Secondary PCIe `Bus 6` (`06:00.0` behind `00:1e.5`
//! `pcie-root-port` `rp6` `1b36:000c`) LSI Logic `SAS1068` Fusion-MPT 8-Port SAS HBA / Darwin
//! `AppleLSIFusionMPT` (`mptsas1068` `1000:0054`, pure MMIO `BAR1` `16 KiB` MPI Doorbell /
//! `REQUEST_POST_FIFO` / `REPLY_POST_FIFO` + `BAR2` `64 KiB` Diag + `SGESimple64` Bus-Master DMA
//! under Intel VT-d Domain `39`, `IOVA = 0x5000_0000`) Constants, Wire Codecs, and Telemetry.

#[path = "consts_wire.rs"]
mod consts_wire;
pub use consts_wire::*;

/// LSI Logic / Symbios PCI Vendor ID & `SAS1068` PCIe Fusion-MPT 8-Port SAS HBA Device ID (`1000:0054`).
pub const PCI_VENDOR_ID: u16 = 0x1000;
pub const LSI_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID;
pub const MPTSAS_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID;
pub const MPTSAS_PCI_DEVICE_ID: u16 = 0x0054;
pub const MPTSAS_PCI_SUBSYSTEM_VENDOR_ID: u16 = 0x1000;
pub const MPTSAS_PCI_SUBSYSTEM_ID: u16 = 0x8000;
pub const MPTSAS_PCI_CLASS: u8 = 0x01;
pub const MPTSAS_PCI_SUBCLASS: u8 = 0x00;
pub const MPTSAS_PCI_PROG_IF: u8 = 0x00;
pub const MPTSAS_PCI_REVISION_ID: u8 = 0x00;

/// Red Hat / QEMU `pcie-root-port` (`1b36:000c`) hosting Secondary `Bus 6` at `00:1e.5` (`rp6`).
pub const PCIE_ROOT_PORT_VENDOR_ID: u16 = 0x1B36;
pub const PCIE_ROOT_PORT_DEVICE_ID: u16 = 0x000C;
pub const PCIE_ROOT_PORT_DEFAULT_DEV: u8 = 0x1E;
pub const PCIE_ROOT_PORT_RP6_FUNC: u8 = 0x05;
pub const MPTSAS_SECONDARY_BUS_DEFAULT: u8 = 6;

/// Canonical RXNU Stage M194 SAS HBA Worldwide Identifier (`WWN`), 8-port topology, and target limits.
pub const MPTSAS_SAS_ADDRESS_DEFAULT: u64 = 0x5258_4E55_0000_0039;
pub const MPTSAS_PORT_COUNT_DEFAULT: u8 = 8;
pub const MPTSAS_MAX_TARGETS: u32 = 8;
pub const MPTSAS_MAX_DEVICES_DEFAULT: u8 = 8;
pub const MPTSAS_MAX_BUSES_DEFAULT: u8 = 1;

/// Isolated Intel VT-d IOMMU Domain ID (`Domain 39`) and `16 KiB` (`4`-page) `DmaCoherent` layout.
pub const VTD_MPTSAS_DOMAIN_ID: u16 = 39;
pub const MPTSAS_VTD_DOMAIN_ID: u16 = VTD_MPTSAS_DOMAIN_ID;
pub const MPTSAS_DMA_IOVA_BASE: u64 = 0x0000_0000_5000_0000;
pub const MPTSAS_DMA_PAGE_BYTES: usize = 4096;
pub const MPTSAS_DMA_PAGES: usize = 4;
pub const MPTSAS_DMA_NUM_PAGES: usize = MPTSAS_DMA_PAGES;
pub const MPTSAS_DMA_REGION_BYTES: usize = MPTSAS_DMA_PAGE_BYTES * MPTSAS_DMA_PAGES;
pub const MPTSAS_DMA_REQ_PAGE_IDX: usize = 0;
pub const MPTSAS_DMA_REPLY_PAGE_IDX: usize = 1;
pub const MPTSAS_DMA_SENSE_PAGE_IDX: usize = 2;
pub const MPTSAS_DMA_DATA_PAGE_IDX: usize = 3;
pub const MPTSAS_REQ_POOL_IOVA: u64 = MPTSAS_DMA_IOVA_BASE;
pub const MPTSAS_REPLY_POOL_IOVA: u64 = MPTSAS_DMA_IOVA_BASE + 0x1000;
pub const MPTSAS_SENSE_BUF_IOVA: u64 = MPTSAS_DMA_IOVA_BASE + 0x2000;
pub const MPTSAS_DATA_BUF_IOVA: u64 = MPTSAS_DMA_IOVA_BASE + 0x3000;

/// Request (`Page 0`), Free Reply (`Page 1`), Sense (`Page 2`), and Data (`Page 3`) frame geometry.
pub const MPTSAS_REQ_FRAME_BYTES: usize = 128;
pub const MPTSAS_REQ_POOL_SLOTS: usize = 16;
pub const MPTSAS_PROBE_TAG_SCRATCH_OFFSET: usize = 0x0F00;
pub const MPTSAS_REPLY_FRAME_BYTES: usize = 128;
pub const MPTSAS_REPLY_POOL_SLOTS: usize = 16;
pub const MPTSAS_SENSE_BUF_BYTES: usize = 256;
pub const MPTSAS_SENSE_REQ_LEN: u8 = 252;
pub const MPTSAS_FIFO_DEPTH: usize = 128;

/// Live QEMU 7.2.22 `mptsas1068` PCI BAR layout: `BAR0` `256B` PIO, `BAR1` `16 KiB` MMIO, `BAR2` `64 KiB` Diag.
pub const MPTSAS_BAR0_PIO_INDEX: usize = 0;
pub const MPTSAS_BAR1_MMIO_INDEX: usize = 1;
pub const MPTSAS_BAR2_DIAG_INDEX: usize = 2;
pub const MPTSAS_BAR0_PIO_BYTES: usize = 0x0100;
pub const MPTSAS_BAR1_MMIO_BYTES: usize = 0x4000;
pub const MPTSAS_BAR2_DIAG_BYTES: usize = 0x1_0000;
pub const MPTSAS_MIN_MMIO_BYTES: usize = 0x1000;

/// LSI Fusion-MPT 1.05 System Interface MMIO Register Offsets (`BAR1 + 0x00..0x4C`).
pub const MPI_REG_DOORBELL: usize = 0x00;
pub const MPI_REG_WRITE_SEQUENCE: usize = 0x04;
pub const MPI_REG_HOST_DIAG: usize = 0x08;
pub const MPI_REG_TEST_BASE_ADDRESS: usize = 0x0C;
pub const MPI_REG_DIAG_RW_DATA: usize = 0x10;
pub const MPI_REG_DIAG_RW_ADDRESS: usize = 0x14;
pub const MPI_REG_HOST_INTERRUPT_STATUS: usize = 0x30;
pub const MPI_REG_HOST_INTERRUPT_MASK: usize = 0x34;
pub const MPI_REG_REQUEST_POST_FIFO: usize = 0x40;
pub const MPI_REG_REPLY_POST_FIFO: usize = 0x44;
pub const MPI_REG_HI_PRI_REQUEST_FIFO: usize = 0x48;

/// `DOORBELL` (`+0x00`) IOC State Masks, Handshake Bits, and Doorbell Function Opcodes.
pub const MPI_IOC_STATE_RESET: u32 = 0x0000_0000;
pub const MPI_IOC_STATE_READY: u32 = 0x1000_0000;
pub const MPI_IOC_STATE_OPERATIONAL: u32 = 0x2000_0000;
pub const MPI_IOC_STATE_FAULT: u32 = 0x4000_0000;
pub const MPI_IOC_STATE_MASK: u32 = 0xF000_0000;
pub const MPI_DOORBELL_USED: u32 = 0x0800_0000;
pub const MPI_DOORBELL_WHO_INIT_SHIFT: u32 = 24;
pub const MPI_DOORBELL_FUNCTION_SHIFT: u32 = 24;
pub const MPI_DOORBELL_ADD_DWORDS_SHIFT: u32 = 16;
pub const MPI_DOORBELL_DATA_MASK: u32 = 0x0000_FFFF;
pub const MPI_DOORBELL_FUNCTION_IOC_MESSAGE_UNIT_RESET: u32 = 0x4000_0000;
pub const MPI_DOORBELL_FUNCTION_IO_UNIT_RESET: u32 = 0x4100_0000;
pub const MPI_DOORBELL_FUNCTION_HANDSHAKE: u32 = 0x4200_0000;

/// `WRITE_SEQUENCE` (`+0x04`), `HOST_DIAG` (`+0x08`), `HIS` (`+0x30`), `HIM` (`+0x34`), and `REPLY_POST_FIFO` (`+0x44`).
pub const MPI_WRSEQ_KEY_SEQUENCE: [u8; 5] = [0x04, 0x0B, 0x02, 0x07, 0x0D];
pub const MPI_DIAG_RESET_ADAPTER: u32 = 0x0000_0004;
pub const MPI_DIAG_RW_ENABLE: u32 = 0x0000_0080;
pub const MPI_HIS_DOORBELL_INTERRUPT: u32 = 0x0000_0001;
pub const MPI_HIS_REPLY_MESSAGE_INTERRUPT: u32 = 0x0000_0008;
pub const MPI_HIS_IOP_DOORBELL_STATUS: u32 = 0x8000_0000;
pub const MPI_HIM_DIM: u32 = 0x0000_0001;
pub const MPI_HIM_RIM: u32 = 0x0000_0008;
pub const MPI_HIM_POLL_MASK: u32 = MPI_HIM_DIM | MPI_HIM_RIM;
pub const MPI_REPLY_FIFO_EMPTY: u32 = 0xFFFF_FFFF;
pub const MPI_ADDRESS_REPLY_A_BIT: u32 = 0x8000_0000;
pub const MPI_CONTEXT_REPLY_MASK: u32 = 0x7FFF_FFFF;

/// Fusion-MPT 1.05 Message `Function` Opcodes, `WhoInit` Codes, and Version Headers.
pub const MPI_FUNCTION_SCSI_IO_REQUEST: u8 = 0x00;
pub const MPI_FUNCTION_SCSI_TASK_MGMT: u8 = 0x01;
pub const MPI_FUNCTION_IOC_INIT: u8 = 0x02;
pub const MPI_FUNCTION_IOC_FACTS: u8 = 0x03;
pub const MPI_FUNCTION_CONFIG: u8 = 0x04;
pub const MPI_FUNCTION_PORT_FACTS: u8 = 0x05;
pub const MPI_FUNCTION_PORT_ENABLE: u8 = 0x06;
pub const MPI_FUNCTION_EVENT_NOTIFICATION: u8 = 0x07;
pub const MPI_FUNCTION_IOC_MESSAGE_UNIT_RESET: u8 = 0x40;
pub const MPI_FUNCTION_IO_UNIT_RESET: u8 = 0x41;
pub const MPI_FUNCTION_HANDSHAKE: u8 = 0x42;
pub const MPI_WHOINIT_NO_ONE: u8 = 0x00;
pub const MPI_WHOINIT_SYSTEM_BIOS: u8 = 0x01;
pub const MPI_WHOINIT_ROM_BIOS: u8 = 0x02;
pub const MPI_WHOINIT_PCI_PEER: u8 = 0x03;
pub const MPI_WHOINIT_HOST_DRIVER: u8 = 0x04;
pub const MPI_VERSION_01_05: u16 = 0x0105;
pub const MPI_HEADER_VERSION_01_00: u16 = 0x0100;

/// Fusion-MPT `IOCStatus` Codes (`hw/scsi/mpi.h`).
pub const MPI_IOCSTATUS_SUCCESS: u16 = 0x0000;
pub const MPI_IOCSTATUS_INVALID_FUNCTION: u16 = 0x0001;
pub const MPI_IOCSTATUS_BUSY: u16 = 0x0002;
pub const MPI_IOCSTATUS_INVALID_SGL: u16 = 0x0003;
pub const MPI_IOCSTATUS_INTERNAL_ERROR: u16 = 0x0004;
pub const MPI_IOCSTATUS_INVALID_STATE: u16 = 0x0008;
pub const MPI_IOCSTATUS_CONFIG_INVALID_ACTION: u16 = 0x0020;
pub const MPI_IOCSTATUS_CONFIG_INVALID_TYPE: u16 = 0x0021;
pub const MPI_IOCSTATUS_CONFIG_INVALID_PAGE: u16 = 0x0022;
pub const MPI_IOCSTATUS_SCSI_INVALID_BUS: u16 = 0x0041;
pub const MPI_IOCSTATUS_SCSI_INVALID_TARGETID: u16 = 0x0042;
pub const MPI_IOCSTATUS_SCSI_DEVICE_NOT_THERE: u16 = 0x0043;
pub const MPI_IOCSTATUS_SCSI_DATA_OVERRUN: u16 = 0x0044;
pub const MPI_IOCSTATUS_SCSI_DATA_UNDERRUN: u16 = 0x0045;
pub const MPI_IOCSTATUS_SCSI_TASK_TERMINATED: u16 = 0x0048;
pub const MPI_IOCSTATUS_MASK: u16 = 0x7FFF;

/// `MPIMsgSCSIIORequest::Control`, `MPIMsgSCSIIOReply::SCSIState`, and `SGESimple64` `Flags` (`0xD3`/`0xD7`).
pub const MPI_SCSIIO_CONTROL_NODATATRANSFER: u32 = 0x0000_0000;
pub const MPI_SCSIIO_CONTROL_WRITE: u32 = 0x0100_0000;
pub const MPI_SCSIIO_CONTROL_READ: u32 = 0x0200_0000;
pub const MPI_SCSIIO_CONTROL_SIMPLEQ: u32 = 0x0000_0000;
pub const MPI_SCSI_STATE_AUTOSENSE_VALID: u8 = 0x01;
pub const MPI_SCSI_STATE_AUTOSENSE_FAILED: u8 = 0x02;
pub const MPI_SCSI_STATE_NO_SCSI_STATUS: u8 = 0x04;
pub const MPI_SGE_FLAGS_LAST_ELEMENT: u8 = 0x80;
pub const MPI_SGE_FLAGS_END_OF_BUFFER: u8 = 0x40;
pub const MPI_SGE_FLAGS_ELEMENT_TYPE_MASK: u8 = 0x30;
pub const MPI_SGE_FLAGS_TRANSACTION_ELEMENT: u8 = 0x00;
pub const MPI_SGE_FLAGS_SIMPLE_ELEMENT: u8 = 0x10;
pub const MPI_SGE_FLAGS_CHAIN_ELEMENT: u8 = 0x30;
pub const MPI_SGE_FLAGS_HOST_TO_IOC: u8 = 0x04;
pub const MPI_SGE_FLAGS_IOC_TO_HOST: u8 = 0x00;
pub const MPI_SGE_FLAGS_64_BIT_ADDRESSING: u8 = 0x02;
pub const MPI_SGE_FLAGS_32_BIT_ADDRESSING: u8 = 0x00;
pub const MPI_SGE_FLAGS_END_OF_LIST: u8 = 0x01;
pub const MPI_SGE_FLAGS_SIMPLE_64_TO_HOST: u8 = MPI_SGE_FLAGS_LAST_ELEMENT
    | MPI_SGE_FLAGS_END_OF_BUFFER
    | MPI_SGE_FLAGS_SIMPLE_ELEMENT
    | MPI_SGE_FLAGS_IOC_TO_HOST
    | MPI_SGE_FLAGS_64_BIT_ADDRESSING
    | MPI_SGE_FLAGS_END_OF_LIST;
pub const MPI_SGE_FLAGS_SIMPLE_64_TO_IOC: u8 =
    MPI_SGE_FLAGS_SIMPLE_64_TO_HOST | MPI_SGE_FLAGS_HOST_TO_IOC;
pub const MPI_SGE_FLAGS_SIMPLE_32_TO_HOST: u8 =
    MPI_SGE_FLAGS_SIMPLE_64_TO_HOST & !MPI_SGE_FLAGS_64_BIT_ADDRESSING;
pub const MPI_SGE_LENGTH_MASK: u32 = 0x00FF_FFFF;

/// Fusion-MPT `MPI_FUNCTION_CONFIG` Manufacturing Page `5` (`s->sas_addr`) & SPC-3/SBC-2 SCSI CDB constants.
pub const MPI_CONFIG_ACTION_PAGE_HEADER: u8 = 0x00;
pub const MPI_CONFIG_ACTION_PAGE_READ_CURRENT: u8 = 0x01;
pub const MPI_CONFIG_PAGETYPE_MANUFACTURING: u8 = 0x09;
pub const MPI_CONFIG_PAGETYPE_EXTENDED: u8 = 0x0F;
pub const MPI_MANUFACTURING5_PAGE_NUMBER: u8 = 0x05;
pub const MPI_MANUFACTURING5_PAGE_VERSION: u8 = 0x02;
pub const MPI_MANUFACTURING5_PAGE_DWORDS: u8 = 0x06;
pub const MPI_MANUFACTURING5_PAGE_BYTES: u32 = 24;
pub const SCSI_OP_TEST_UNIT_READY: u8 = 0x00;
pub const SCSI_OP_REQUEST_SENSE: u8 = 0x03;
pub const SCSI_OP_INQUIRY: u8 = 0x12;
pub const SCSI_OP_READ_CAPACITY_10: u8 = 0x25;
pub const SCSI_OP_READ_10: u8 = 0x28;
pub const SCSI_OP_WRITE_10: u8 = 0x2A;
pub const SCSI_STATUS_GOOD: u8 = 0x00;
pub const SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;
pub const SCSI_INQUIRY_STD_LEN: u32 = 36;
pub const SCSI_READ_CAPACITY10_LEN: u32 = 8;

pub const MPTSAS_DEFAULT_BLOCK_SIZE: u32 = 512;
pub const MPTSAS_TARGET0_BLOCKS_DEFAULT: u64 = 2048;
pub const MPTSAS_DEFAULT_TARGET0_BLOCKS: u64 = MPTSAS_TARGET0_BLOCKS_DEFAULT;
pub const MPTSAS_DEFAULT_VENDOR_8B: [u8; 8] = *b"RXNU    ";
pub const MPTSAS_DEFAULT_PRODUCT_16B: [u8; 16] = *b"LSI-SAS1068     ";
pub const MPTSAS_DEFAULT_PRODUCT_8B_ASCII: [u8; 8] = *b"LSI-SAS1";
pub const MPTSAS_DEFAULT_PRODUCT_8B_LE: u64 = u64::from_le_bytes(*b"LSI-SAS1");
pub const MPTSAS_DEFAULT_REVISION_4B: [u8; 4] = *b"2.5+";
pub const MPTSAS_PROBE_OP_INQUIRY: u32 = 1;
pub const MPTSAS_PROBE_OP_READ_CAPACITY10: u32 = 2;
pub const MPTSAS_PROBE_OP_READ_CAPACITY: u32 = MPTSAS_PROBE_OP_READ_CAPACITY10;
pub const MPTSAS_MSG_CONTEXT_MAGIC: u32 = 0x3954_0000;
pub const MPTSAS_POLL_MAX_SPINS: usize = 65_536;

/// Darwin `IoRegistry` Metadata Constants (`AppleLSIFusionMPTController`).
pub const IOREG_MPTSAS_CLASS: &str = "AppleLSIFusionMPTController";
pub const IOREG_MPTSAS_DRIVER_NAME: &str = "drv-pci-mptsas";
pub const IOREG_MPTSAS_BUNDLE_ID: &str = "com.rxnu.driver.AppleLSIFusionMPTController";
pub const IOREG_MPTSAS_TRANSPORT: &str = "PCIe-Bus6-MMIO-FusionMPT-SAS1068";

#[inline]
pub(crate) fn le_u16(r: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([r[o], r[o + 1]])
}
#[inline]
pub(crate) fn le_u32(r: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]])
}
#[inline]
pub(crate) fn le_u64(r: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        r[o],
        r[o + 1],
        r[o + 2],
        r[o + 3],
        r[o + 4],
        r[o + 5],
        r[o + 6],
        r[o + 7],
    ])
}

/// `12`-byte Fusion-MPT `SGESimple64` scatter-gather element (`FlagsLength: u32` + `Address: u64`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MpiSgeSimple64Wire {
    pub flags_length: u32,
    pub address: u64,
}

impl MpiSgeSimple64Wire {
    pub const SIZE: usize = 12;
    #[inline]
    pub const fn new(flags: u8, length: u32, address: u64) -> Self {
        Self {
            flags_length: ((flags as u32) << 24) | (length & MPI_SGE_LENGTH_MASK),
            address,
        }
    }
    #[inline]
    pub const fn new_to_host(address: u64, length: u32) -> Self {
        Self::new(MPI_SGE_FLAGS_SIMPLE_64_TO_HOST, length, address)
    }
    #[inline]
    pub const fn new_to_ioc(address: u64, length: u32) -> Self {
        Self::new(MPI_SGE_FLAGS_SIMPLE_64_TO_IOC, length, address)
    }
    #[inline]
    pub const fn flags(&self) -> u8 {
        (self.flags_length >> 24) as u8
    }
    #[inline]
    pub const fn byte_length(&self) -> u32 {
        self.flags_length & MPI_SGE_LENGTH_MASK
    }
    #[inline]
    pub const fn is_64bit(&self) -> bool {
        (self.flags() & MPI_SGE_FLAGS_64_BIT_ADDRESSING) != 0
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.flags_length.to_le_bytes());
        out[4..12].copy_from_slice(&self.address.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            flags_length: le_u32(raw, 0),
            address: le_u64(raw, 4),
        })
    }
}

/// `44`-byte (`11`-dword) Fusion-MPT `MPIMsgIOCInit` request frame (`MPI_FUNCTION_IOC_INIT = 0x02`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MpiIocInitReqWire {
    pub who_init: u8,
    pub chain_offset: u8,
    pub function: u8,
    pub flags: u8,
    pub max_devices: u8,
    pub max_buses: u8,
    pub msg_flags: u8,
    pub msg_context: u32,
    pub reply_frame_size: u16,
    pub host_mfa_high_addr: u32,
    pub sense_buffer_high_addr: u32,
    pub reply_fifo_host_signaling_addr: u32,
    pub host_page_buffer_sge: [u8; 12],
    pub msg_version: u16,
    pub header_version: u16,
}

impl Default for MpiIocInitReqWire {
    fn default() -> Self {
        Self::new_default(MPTSAS_MSG_CONTEXT_MAGIC | 1)
    }
}

impl MpiIocInitReqWire {
    pub const SIZE: usize = 44;
    pub const DWORDS: usize = 11;

    #[inline]
    pub const fn new_default(msg_context: u32) -> Self {
        Self {
            who_init: MPI_WHOINIT_HOST_DRIVER,
            chain_offset: 0,
            function: MPI_FUNCTION_IOC_INIT,
            flags: 0,
            max_devices: MPTSAS_MAX_DEVICES_DEFAULT,
            max_buses: MPTSAS_MAX_BUSES_DEFAULT,
            msg_flags: 0,
            msg_context: msg_context & MPI_CONTEXT_REPLY_MASK,
            reply_frame_size: MPTSAS_REPLY_FRAME_BYTES as u16,
            host_mfa_high_addr: 0,
            sense_buffer_high_addr: 0,
            reply_fifo_host_signaling_addr: 0,
            host_page_buffer_sge: [0u8; 12],
            msg_version: MPI_VERSION_01_05,
            header_version: MPI_HEADER_VERSION_01_00,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0] = self.who_init;
        out[2] = self.chain_offset;
        out[3] = self.function;
        out[4] = self.flags;
        out[5] = self.max_devices;
        out[6] = self.max_buses;
        out[7] = self.msg_flags;
        out[8..12].copy_from_slice(&self.msg_context.to_le_bytes());
        out[12..14].copy_from_slice(&self.reply_frame_size.to_le_bytes());
        out[16..20].copy_from_slice(&self.host_mfa_high_addr.to_le_bytes());
        out[20..24].copy_from_slice(&self.sense_buffer_high_addr.to_le_bytes());
        out[24..28].copy_from_slice(&self.reply_fifo_host_signaling_addr.to_le_bytes());
        out[28..40].copy_from_slice(&self.host_page_buffer_sge);
        out[40..42].copy_from_slice(&self.msg_version.to_le_bytes());
        out[42..44].copy_from_slice(&self.header_version.to_le_bytes());
        out
    }

    pub fn encode_dwords(&self) -> [u32; Self::DWORDS] {
        let raw = self.encode();
        let mut words = [0u32; Self::DWORDS];
        for (i, w) in words.iter_mut().enumerate() {
            *w = le_u32(&raw, i * 4);
        }
        words
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut sge = [0u8; 12];
        sge.copy_from_slice(&raw[28..40]);
        Some(Self {
            who_init: raw[0],
            chain_offset: raw[2],
            function: raw[3],
            flags: raw[4],
            max_devices: raw[5],
            max_buses: raw[6],
            msg_flags: raw[7],
            msg_context: le_u32(raw, 8),
            reply_frame_size: le_u16(raw, 12),
            host_mfa_high_addr: le_u32(raw, 16),
            sense_buffer_high_addr: le_u32(raw, 20),
            reply_fifo_host_signaling_addr: le_u32(raw, 24),
            host_page_buffer_sge: sge,
            msg_version: le_u16(raw, 40),
            header_version: le_u16(raw, 42),
        })
    }
}

/// `12`-byte (`3`-dword) Fusion-MPT `MPIMsgPortEnable` request frame (`MPI_FUNCTION_PORT_ENABLE = 0x06`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MpiPortEnableReqWire {
    pub chain_offset: u8,
    pub function: u8,
    pub port_number: u8,
    pub msg_flags: u8,
    pub msg_context: u32,
}

impl Default for MpiPortEnableReqWire {
    fn default() -> Self {
        Self::new(0, MPTSAS_MSG_CONTEXT_MAGIC | 2)
    }
}

impl MpiPortEnableReqWire {
    pub const SIZE: usize = 12;
    #[inline]
    pub const fn new(port_number: u8, msg_context: u32) -> Self {
        Self {
            chain_offset: 0,
            function: MPI_FUNCTION_PORT_ENABLE,
            port_number,
            msg_flags: 0,
            msg_context: msg_context & MPI_CONTEXT_REPLY_MASK,
        }
    }
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[2] = self.chain_offset;
        out[3] = self.function;
        out[6] = self.port_number;
        out[7] = self.msg_flags;
        out[8..12].copy_from_slice(&self.msg_context.to_le_bytes());
        out
    }
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            chain_offset: raw[2],
            function: raw[3],
            port_number: raw[6],
            msg_flags: raw[7],
            msg_context: le_u32(raw, 8),
        })
    }
}
