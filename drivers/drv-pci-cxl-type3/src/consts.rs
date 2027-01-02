#![forbid(unsafe_code)]

//! Stage M174 (`v33.4.0`, Phase XXXV) — Secondary PCIe `Bus 2` (`02:00.0` behind `00:1e.1`
//! `pcie-root-port` `rp2` `1b36:000c`) Intel CXL 2.0 Type-3 Compute Express Link Memory Expander
//! & Primary Mailbox / HDM / DOE Controller (`cxl-type3` `8086:0d93`, Class `0x05/0x02/0x10`,
//! `BAR0` `64 KiB` Component/HDM + `BAR2` `4 KiB` Device Status & Primary Mailbox MMIO + `BAR4`
//! MSI-X under Intel VT-d Domain `35`, `IOVA = 0x4C00_0000`), Live QEMU 7.2.22 Verified Wire
//! Codecs (`Identify Memory Device` `0x4000` `67B` + `CDAT` `40B`), and `CxlType3Telemetry`.

#[path = "wire.rs"]
mod wire;
pub use wire::*;

/// Intel Corporation PCI Vendor ID (`8086:0d93`).
pub const CXL_TYPE3_PCI_VENDOR_ID: u16 = 0x8086;
/// QEMU / Intel CXL 2.0 Type-3 Memory Expander (`cxl-type3`) PCI Device ID (`8086:0d93`).
pub const CXL_TYPE3_PCI_DEVICE_ID: u16 = 0x0D93;
/// PCI Base Class / Subclass / Prog-IF (`0x05/0x02/0x10`: Memory Controller / CXL 2.0 Type-3).
pub const CXL_TYPE3_PCI_CLASS: u8 = 0x05;
pub const CXL_TYPE3_PCI_SUBCLASS: u8 = 0x02;
pub const CXL_TYPE3_PCI_PROG_IF: u8 = 0x10;

/// Red Hat / QEMU `pcie-root-port` (`1b36:000c`) hosting Secondary `Bus 2` at `00:1e.1` (`rp2`).
pub const PCIE_ROOT_PORT_VENDOR_ID: u16 = 0x1B36;
pub const PCIE_ROOT_PORT_DEVICE_ID: u16 = 0x000C;
pub const PCIE_ROOT_PORT_DEFAULT_DEV: u8 = 0x1E;
pub const PCIE_ROOT_PORT_RP2_FUNC: u8 = 0x01;
pub const CXL_TYPE3_SECONDARY_BUS_DEFAULT: u8 = 2;

/// Isolated Intel VT-d IOMMU Domain ID (`Domain 35`) and `16 KiB` (`4`-page) `DmaCoherent` layout.
pub const VTD_CXL_TYPE3_DOMAIN_ID: u16 = 35;
pub const CXL_TYPE3_VTD_DOMAIN_ID: u16 = VTD_CXL_TYPE3_DOMAIN_ID;
pub const CXL_TYPE3_DMA_IOVA_BASE: u64 = 0x0000_0000_4C00_0000;
pub const CXL_TYPE3_PAGE_SHIFT: u32 = 12;
pub const CXL_TYPE3_DMA_PAGE_BYTES: usize = 4096;
pub const CXL_TYPE3_DMA_PAGES: usize = 4;
pub const CXL_TYPE3_DMA_NUM_PAGES: usize = CXL_TYPE3_DMA_PAGES;
pub const CXL_TYPE3_DMA_REGION_BYTES: usize = CXL_TYPE3_DMA_PAGE_BYTES * CXL_TYPE3_DMA_PAGES;

pub const CXL_TYPE3_DMA_IDENTIFY_PAGE_IDX: usize = 0;
pub const CXL_TYPE3_DMA_MBOX_IN_PAGE_IDX: usize = 1;
pub const CXL_TYPE3_DMA_MBOX_OUT_PAGE_IDX: usize = 2;
pub const CXL_TYPE3_DMA_LSA_PAGE_IDX: usize = 3;

pub const CXL_TYPE3_IDENTIFY_DMA_IOVA: u64 = CXL_TYPE3_DMA_IOVA_BASE;
pub const CXL_TYPE3_MBOX_IN_DMA_IOVA: u64 = CXL_TYPE3_DMA_IOVA_BASE + 0x1000;
pub const CXL_TYPE3_MBOX_OUT_DMA_IOVA: u64 = CXL_TYPE3_DMA_IOVA_BASE + 0x2000;
pub const CXL_TYPE3_LSA_DMA_IOVA: u64 = CXL_TYPE3_DMA_IOVA_BASE + 0x3000;
pub const CXL_TYPE3_CDAT_SUMMARY_DMA_OFFSET: usize = 0x0100;
pub const CXL_TYPE3_CDAT_SUMMARY_DMA_IOVA: u64 =
    CXL_TYPE3_IDENTIFY_DMA_IOVA + (CXL_TYPE3_CDAT_SUMMARY_DMA_OFFSET as u64);

// PCIe Extended Configuration Space (`DSN` `0x0003`, `DVSEC` `0x0023`, `DOE` `0x002E`)

pub const PCI_EXT_CAP_OFFSET_START: usize = 0x0100;
pub const PCI_EXT_CAP_MAX_HOPS: usize = 32;
pub const PCI_EXT_CAP_ID_DSN: u16 = 0x0003;
pub const PCI_EXT_CAP_DSN_LO_OFFSET: usize = 0x0104;
pub const PCI_EXT_CAP_DSN_HI_OFFSET: usize = 0x0108;
pub const CXL_TYPE3_DEFAULT_SERIAL_NUMBER: u64 = 0x5258_4E55_0000_0035;

pub const PCI_EXT_CAP_ID_DVSEC: u16 = 0x0023;
pub const CXL_DVSEC_VENDOR_ID: u16 = 0x1E98;
pub const CXL_DVSEC_ID_PCIE_DEVICE: u16 = 0x0000;
pub const CXL_DVSEC_ID_GPF_DEVICE: u16 = 0x0005;
pub const CXL_DVSEC_ID_REGISTER_LOCATOR: u16 = 0x0008;

pub const PCI_EXT_CAP_ID_DOE: u16 = 0x002E;
pub const CXL_QEMU_DOE_CAP_OFFSET_DEFAULT: u16 = 0x0190;
pub const PCI_DOE_REG_CAP: usize = 0x04;
pub const PCI_DOE_REG_CTRL: usize = 0x08;
pub const PCI_DOE_REG_STS: usize = 0x0C;
pub const PCI_DOE_REG_WRITE_MBOX: usize = 0x10;
pub const PCI_DOE_REG_READ_MBOX: usize = 0x14;
pub const CXL_DOE_PROTOCOL_TABLE_ACCESS: u8 = 0x02;
pub const CXL_CDAT_REVISION_1: u8 = 0x01;
pub const CXL_CDAT_ENTRY_TYPE_DSMAS: u8 = 0x00;
pub const CXL_CDAT_DSMAS_FLAG_NON_VOLATILE: u8 = 1 << 2;

// Live QEMU 7.2.22 Verified `BAR0` (`64 KiB`), `BAR2` (`4 KiB` MMIO) & `BAR4` (`MSI-X`) Map

pub const CXL_TYPE3_BAR0_COMPONENT_INDEX: usize = 0;
pub const CXL_TYPE3_BAR0_COMPONENT_BYTES: usize = 0x1_0000;
pub const CXL_CACHEMEM_PRIMARY_OFFSET: usize = 0x1000;
pub const CXL_HDM_DECODER_CAP_OFFSET: usize = 0x1010;

pub const CXL_TYPE3_BAR2_MMIO_INDEX: usize = 2;
pub const CXL_TYPE3_BAR2_MMIO_BYTES: usize = 0x1000;
pub const CXL_TYPE3_MIN_MMIO_BYTES: usize = 0x1000;
pub const CXL_TYPE3_BAR4_MSIX_INDEX: usize = 4;

pub const CXL_DEV_CAP_ARRAY_OFFSET: usize = 0x000;
pub const CXL_DEV_CAP_DESC_START_OFFSET: usize = 0x010;
pub const CXL_DEV_CAP_DESC_BYTES: usize = 16;
pub const CXL_DEV_CAP_ARRAY_ID: u16 = 0x0000;
pub const CXL_DEV_CAP_VERSION_1: u8 = 0x01;
pub const CXL_QEMU_DEV_CAP_COUNT: u16 = 3;
pub const CXL_DEV_CAP_HDR0_QEMU_RAW: u64 =
    ((CXL_QEMU_DEV_CAP_COUNT as u64) << 32) | ((CXL_DEV_CAP_VERSION_1 as u64) << 16);

pub const CXL_DEV_CAP_ID_DEVICE_STATUS: u16 = 0x0001;
pub const CXL_DEV_CAP_ID_PRIMARY_MAILBOX: u16 = 0x0002;
pub const CXL_DEV_CAP_ID_MEMDEV_STATUS: u16 = 0x4000;

pub const CXL_DEV_STATUS_OFFSET: usize = 0x080;
pub const CXL_DEV_STATUS_LEN: usize = 0x008;
pub const CXL_MB_REG_BASE_OFFSET: usize = 0x088;
pub const CXL_MB_REG_TOTAL_LEN: usize = 0x820;
pub const CXL_MB_CAP_OFFSET: usize = 0x088;
pub const CXL_MB_CTRL_OFFSET: usize = 0x08C;
pub const CXL_MB_CMD_OFFSET: usize = 0x090;
pub const CXL_MB_STS_OFFSET: usize = 0x098;
pub const CXL_MB_BG_CMD_STS_OFFSET: usize = 0x0A0;
pub const CXL_MB_PAYLOAD_OFFSET: usize = 0x0A8;
pub const CXL_MB_PAYLOAD_LOG2_DEFAULT: u32 = 11;
pub const CXL_MB_PAYLOAD_BYTES: usize = 1 << CXL_MB_PAYLOAD_LOG2_DEFAULT;
pub const CXL_MB_PAYLOAD_END_OFFSET: usize = CXL_MB_PAYLOAD_OFFSET + CXL_MB_PAYLOAD_BYTES;
pub const CXL_MEMDEV_STS_OFFSET: usize = 0x8A8;
pub const CXL_MEMDEV_STS_LEN: usize = 0x008;

pub const CXL_MB_CAP_PAYLOAD_SIZE_MASK: u32 = 0x1F;
pub const CXL_MB_CAP_MB_INT_CAPABLE: u32 = 1 << 5;
pub const CXL_MB_CAP_BG_INT_CAPABLE: u32 = 1 << 6;
pub const CXL_MB_CTRL_DOORBELL: u32 = 1 << 0;
pub const CXL_MB_CTRL_DOORBELL_INT_EN: u32 = 1 << 1;
pub const CXL_MB_CTRL_BG_CMD_INT_EN: u32 = 1 << 2;
pub const CXL_MB_CMD_OPCODE_MASK: u64 = 0xFFFF;
pub const CXL_MB_CMD_PAYLOAD_LEN_SHIFT: u32 = 16;
pub const CXL_MB_CMD_PAYLOAD_LEN_MASK: u64 = 0x001F_FFFF;
pub const CXL_MB_STS_BG_OP: u64 = 1 << 0;
pub const CXL_MB_STS_RET_CODE_SHIFT: u32 = 32;
pub const CXL_MB_STS_RET_CODE_MASK: u64 = 0xFFFF;
pub const CXL_MB_STS_VENDOR_EXT_SHIFT: u32 = 48;

pub const CXL_MEMDEV_STS_DEVICE_FATAL: u32 = 1 << 0;
pub const CXL_MEMDEV_STS_FW_HALT: u32 = 1 << 1;
pub const CXL_MEMDEV_STS_MEDIA_SHIFT: u32 = 2;
pub const CXL_MEMDEV_STS_MEDIA_MASK: u32 = 0b11 << 2;
pub const CXL_MEDIA_STATUS_NOT_READY: u32 = 0;
pub const CXL_MEDIA_STATUS_READY: u32 = 1;
pub const CXL_MEDIA_STATUS_ERROR: u32 = 2;
pub const CXL_MEDIA_STATUS_DISABLED: u32 = 3;
pub const CXL_MEMDEV_STS_MEDIA_READY: u32 = CXL_MEDIA_STATUS_READY << CXL_MEMDEV_STS_MEDIA_SHIFT;
pub const CXL_MEMDEV_STS_MBOX_READY: u32 = 1 << 4;
pub const CXL_MEMDEV_STS_QEMU_DEFAULT: u32 =
    CXL_MEMDEV_STS_MEDIA_READY | CXL_MEMDEV_STS_MBOX_READY;

// CXL 2.0 Primary Mailbox Opcodes, Return Codes & Capacity Multipliers

pub const CXL_MBOX_OP_EVENTS_GET_RECORDS: u16 = 0x0100;
pub const CXL_MBOX_OP_FW_UPDATE_GET_INFO: u16 = 0x0200;
pub const CXL_MBOX_OP_TIMESTAMP_GET: u16 = 0x0300;
pub const CXL_MBOX_OP_LOGS_GET_SUPPORTED: u16 = 0x0400;
pub const CXL_MBOX_OP_LOGS_GET_LOG: u16 = 0x0401;
pub const CXL_MBOX_OP_IDENTIFY_MEMDEV: u16 = 0x4000;
pub const CXL_MBOX_OP_GET_PARTITION_INFO: u16 = 0x4100;
pub const CXL_MBOX_OP_GET_LSA: u16 = 0x4102;
pub const CXL_MBOX_OP_SET_LSA: u16 = 0x4103;
pub const CXL_MBOX_OP_GET_HEALTH_INFO: u16 = 0x4200;

pub const CXL_MBOX_RET_SUCCESS: u16 = 0x0000;
pub const CXL_MBOX_RET_BG_CMD_STARTED: u16 = 0x0001;
pub const CXL_MBOX_RET_INVALID_INPUT: u16 = 0x0002;
pub const CXL_MBOX_RET_UNSUPPORTED: u16 = 0x0003;
pub const CXL_MBOX_RET_INTERNAL_ERROR: u16 = 0x0004;

pub const CXL_CAPACITY_MULTIPLIER_BYTES: u64 = 256 * 1024 * 1024;
pub const CXL_CAPACITY_MULTIPLIER_MB: u64 = 256;
pub const CXL_DEFAULT_MEM_MULTIPLES_256M: u64 = 1;
pub const CXL_DEFAULT_MEM_CAPACITY_BYTES: u64 =
    CXL_DEFAULT_MEM_MULTIPLES_256M * CXL_CAPACITY_MULTIPLIER_BYTES;
pub const CXL_DEFAULT_LSA_SIZE_BYTES: u64 = 256 * 1024;

pub const CXL_IDENTIFY_MEMDEV_PAYLOAD_LEN: usize = 67;
pub const CXL_IDENTIFY_FW_REV_OFFSET: usize = 0;
pub const CXL_IDENTIFY_TOTAL_CAP_OFFSET: usize = 16;
pub const CXL_IDENTIFY_VOLATILE_CAP_OFFSET: usize = 24;
pub const CXL_IDENTIFY_PERSISTENT_CAP_OFFSET: usize = 32;
pub const CXL_IDENTIFY_PARTITION_ALIGN_OFFSET: usize = 40;
pub const CXL_IDENTIFY_EVENT_LOGS_OFFSET: usize = 48;
pub const CXL_IDENTIFY_LSA_SIZE_OFFSET: usize = 56;
pub const CXL_IDENTIFY_POISON_MAX_MER_OFFSET: usize = 64;

pub const CXL_QEMU_FW_REVISION_BYTES: [u8; 16] = *b"BWFW VERSION 00\0";
pub const CXL_CEL_UUID_BYTES: [u8; 16] = [
    0x0d, 0xa9, 0xc0, 0xb5, 0xbf, 0x41, 0x4b, 0x78, 0x8f, 0x79, 0x96, 0xb1, 0x62, 0x3b, 0x3f, 0x17,
];
pub const CXL_MBOX_POLL_MAX_SPINS: usize = 50_000;

pub const IOREG_CXL_TYPE3_CLASS: &str = "AppleIntelCxlType3Controller";
pub const IOREG_CXL_TYPE3_DRIVER_NAME: &str = "drv-pci-cxl-type3";
pub const IOREG_CXL_TYPE3_BUNDLE_ID: &str = "com.rxnu.driver.AppleIntelCxlType3Controller";
pub const IOREG_CXL_TYPE3_TRANSPORT: &str = "PCIe-Bus2-CXL2.0-Type3-BAR2-Mailbox-HDM-DOE";
#[path = "consts_spec_w29.rs"]
mod consts_spec_w29;
pub use self::consts_spec_w29::*;
