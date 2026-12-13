#![forbid(unsafe_code)]

//! Stage M174 (`v33.4.0`, Phase XXXV) — Secondary PCIe `Bus 2` (`02:00.0` behind `00:1e.1`
//! `pcie-root-port` `rp2` `1b36:000c`) Intel CXL 2.0 Type-3 Compute Express Link Memory Expander
//! & Primary Mailbox / HDM / DOE Controller (`cxl-type3` `8086:0d93`, Class `0x05/0x02/0x10`,
//! `BAR0` `64 KiB` Component/HDM + `BAR2` `4 KiB` Device Status & Primary Mailbox MMIO + `BAR4`
//! MSI-X under Intel VT-d Domain `35`, `IOVA = 0x4C00_0000`), Live QEMU 7.2.22 Verified Wire
//! Codecs (`Identify Memory Device` `0x4000` `67B` + `CDAT` `40B`), and `CxlType3Telemetry`.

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

// ---------------------------------------------------------------------------
// PCIe Extended Configuration Space (`DSN` `0x0003`, `DVSEC` `0x0023`, `DOE` `0x002E`)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Live QEMU 7.2.22 Verified `BAR0` (`64 KiB`), `BAR2` (`4 KiB` MMIO) & `BAR4` (`MSI-X`) Map
// ---------------------------------------------------------------------------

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
pub const CXL_MEMDEV_STS_QEMU_DEFAULT: u32 = CXL_MEMDEV_STS_MEDIA_READY | CXL_MEMDEV_STS_MBOX_READY;

// ---------------------------------------------------------------------------
// CXL 2.0 Primary Mailbox Opcodes, Return Codes & Capacity Multipliers
// ---------------------------------------------------------------------------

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
pub const CXL_DEFAULT_MEM_CAPACITY_BYTES: u64 = CXL_DEFAULT_MEM_MULTIPLES_256M * CXL_CAPACITY_MULTIPLIER_BYTES;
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

// ---------------------------------------------------------------------------
// Authentic QEMU 7.2.22 `hw/cxl` Capability, Mailbox, Identify & CDAT Wire Codecs
// ---------------------------------------------------------------------------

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
        if raw.len() < Self::SIZE { return None; }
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
        Self { opcode, payload_len: payload_len & (CXL_MB_CMD_PAYLOAD_LEN_MASK as u32) }
    }

    #[inline]
    pub const fn encode_u64(&self) -> u64 {
        (self.opcode as u64) | (((self.payload_len as u64) & CXL_MB_CMD_PAYLOAD_LEN_MASK) << CXL_MB_CMD_PAYLOAD_LEN_SHIFT)
    }

    #[inline]
    pub const fn decode_u64(raw: u64) -> Self {
        Self {
            opcode: (raw & CXL_MB_CMD_OPCODE_MASK) as u16,
            payload_len: ((raw >> CXL_MB_CMD_PAYLOAD_LEN_SHIFT) & CXL_MB_CMD_PAYLOAD_LEN_MASK) as u32,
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
    fn default() -> Self { Self::qemu_default() }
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
        if raw.len() < Self::SIZE { return None; }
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
            dsmas_flags: if identify.persistent_capacity > 0 { CXL_CDAT_DSMAS_FLAG_NON_VOLATILE } else { 0 },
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
        if raw.len() < Self::SIZE { return None; }
        let sum = raw[..Self::SIZE].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        let length = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let rec_len = u16::from_le_bytes([raw[18], raw[19]]);
        if sum != 0 || (length as usize) != Self::SIZE || raw[16] != CXL_CDAT_ENTRY_TYPE_DSMAS || rec_len != Self::DSMAS_RECORD_LEN {
            return None;
        }
        Some(Self {
            length,
            revision: raw[4],
            sequence: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            dsmad_handle: raw[20],
            dsmas_flags: raw[21],
            dpa_base: u64::from_le_bytes([raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31]]),
            dpa_length: u64::from_le_bytes([raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}

/// Seeds the authentic QEMU 7.2.22 `BAR2` (`4 KiB`) CXL 2.0 Device Capabilities & Status layout.
pub fn seed_qemu_bar2_layout(regs: &mut [u8; CXL_TYPE3_BAR2_MMIO_BYTES]) {
    regs.fill(0);
    regs[0x000..0x008].copy_from_slice(&CXL_DEV_CAP_HDR0_QEMU_RAW.to_le_bytes());
    let caps = [
        CxlDevCapEntryWire::new(CXL_DEV_CAP_ID_DEVICE_STATUS, 1, CXL_DEV_STATUS_OFFSET as u32, CXL_DEV_STATUS_LEN as u32),
        CxlDevCapEntryWire::new(CXL_DEV_CAP_ID_PRIMARY_MAILBOX, 1, CXL_MB_REG_BASE_OFFSET as u32, CXL_MB_REG_TOTAL_LEN as u32),
        CxlDevCapEntryWire::new(CXL_DEV_CAP_ID_MEMDEV_STATUS, 1, CXL_MEMDEV_STS_OFFSET as u32, CXL_MEMDEV_STS_LEN as u32),
    ];
    for (i, c) in caps.iter().enumerate() {
        regs[0x010 + i * 16..0x020 + i * 16].copy_from_slice(&c.encode());
    }
    regs[CXL_MB_CAP_OFFSET..CXL_MB_CAP_OFFSET + 4].copy_from_slice(&CXL_MB_PAYLOAD_LOG2_DEFAULT.to_le_bytes());
    regs[CXL_MEMDEV_STS_OFFSET..CXL_MEMDEV_STS_OFFSET + 4].copy_from_slice(&CXL_MEMDEV_STS_QEMU_DEFAULT.to_le_bytes());
}

/// Evaluates an authentic QEMU 7.2.22 `hw/cxl/cxl-mailbox-utils.c` CXL 2.0 Primary Mailbox opcode.
pub fn eval_qemu_cxl_mailbox_cmd(
    opcode: u16, in_len: usize, sram: &mut [u8; CXL_MB_PAYLOAD_BYTES],
    identify: &CxlIdentifyMemDevWire, lsa: &mut [u8; CXL_TYPE3_DMA_PAGE_BYTES],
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
            if req > CXL_MB_PAYLOAD_BYTES || (off as u64).saturating_add(req as u64) > identify.lsa_size {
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
