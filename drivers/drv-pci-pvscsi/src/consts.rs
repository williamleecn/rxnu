#![forbid(unsafe_code)]

//! Stage M169 (`v32.4.0`, Phase XXXIV) — Secondary PCIe `Bus 1` (`01:00.0` behind `00:1e.0`
//! `pcie-root-port` `1b36:000c`) VMware `PVSCSI` Paravirtual Multi-Ring SCSI Controller
//! (`15ad:07c0`, Class `0x0100`, `BAR0` `32 KiB` `0x8000` MMIO + 64-Bit PPN `PVSCSIRingsState` /
//! Request / Completion Rings Bus-Master DMA under Intel VT-d Domain `34`, `IOVA = 0x4B00_0000`),
//! QEMU `hw/scsi/vmw_pvscsi.h` Register & Ring Wire Codecs, and Lock-Free `PvscsiTelemetry`.

/// VMware, Inc. PCI Vendor ID (`15ad:07c0`).
pub const PVSCSI_PCI_VENDOR_ID: u16 = 0x15AD;

/// VMware `PVSCSI` Paravirtual Multi-Ring SCSI Controller PCI Device ID (`15ad:07c0`).
pub const PVSCSI_PCI_DEVICE_ID: u16 = 0x07C0;

/// PCI Base Class Code for Mass Storage Controllers (`0x01`).
pub const PVSCSI_PCI_CLASS: u8 = 0x01;

/// PCI Subclass Code for SCSI Bus Controllers (`0x00`).
pub const PVSCSI_PCI_SUBCLASS: u8 = 0x00;

/// PCI Programming Interface for VMware `PVSCSI` Controllers (`0x00`).
pub const PVSCSI_PCI_PROG_IF: u8 = 0x00;

/// Red Hat / QEMU `pcie-root-port` PCI Vendor ID (`1b36:000c`) hosting Secondary `Bus 1` at `00:1e.0`.
pub const PCIE_ROOT_PORT_VENDOR_ID: u16 = 0x1B36;

/// Red Hat / QEMU `pcie-root-port` PCI Device ID (`1b36:000c`).
pub const PCIE_ROOT_PORT_DEVICE_ID: u16 = 0x000C;

/// Canonical Q35 Root Complex device number (`0x1e`, `00:1e.0`) for `pcie-root-port` `rp0`.
pub const PCIE_ROOT_PORT_DEFAULT_DEV: u8 = 0x1E;

/// Default Secondary PCIe Bus number (`1` -> `01:00.0`) behind `00:1e.0` `pcie-root-port`.
pub const PVSCSI_SECONDARY_BUS_DEFAULT: u8 = 1;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-pci-pvscsi` (`Domain 34`).
pub const VTD_PVSCSI_DOMAIN_ID: u16 = 34;

/// Alias for `VTD_PVSCSI_DOMAIN_ID` matching BSD `pci_pvscsi` naming.
pub const PVSCSI_VTD_DOMAIN_ID: u16 = VTD_PVSCSI_DOMAIN_ID;

/// Base Intel VT-d IOVA (`0x4B00_0000 < 4 GiB`) mapped in Domain `34` for the `16 KiB` (`4`-page)
/// `DmaCoherent` region (`PVSCSIRingsState` + Request Ring + Completion Ring + 4 KiB Data/Sense).
pub const PVSCSI_DMA_IOVA_BASE: u64 = 0x0000_0000_4B00_0000;

/// 4 KiB page shift (`12` bits) converting 64-bit DMA IOVAs into VMware `PVSCSI` 64-bit PPNs.
pub const PVSCSI_PAGE_SHIFT: u32 = 12;

/// Byte size of each 4 KiB `DmaCoherent` page mapped under VT-d Domain `34`.
pub const PVSCSI_DMA_PAGE_BYTES: usize = 4096;

/// Number of 4 KiB `DmaCoherent` pages (`4` pages = `16 KiB`) mapped in VT-d Domain `34`.
pub const PVSCSI_DMA_PAGES: usize = 4;

/// Alias for `PVSCSI_DMA_PAGES` matching sibling PCIe DMA driver conventions.
pub const PVSCSI_DMA_NUM_PAGES: usize = PVSCSI_DMA_PAGES;

/// Total byte size (`16 KiB` = `16384` bytes) of the `drv-pci-pvscsi` VT-d Domain `34` DMA region.
pub const PVSCSI_DMA_REGION_BYTES: usize = PVSCSI_DMA_PAGE_BYTES * PVSCSI_DMA_PAGES;

/// Page index (`0`, `+0x0000`, PPN `0x4B000`) holding `PVSCSIRingsState` (`0x4B00_0000`).
pub const PVSCSI_DMA_RINGS_STATE_PAGE_IDX: usize = 0;

/// Page index (`1`, `+0x1000`, PPN `0x4B001`) holding the `32 x 128B` Request Ring (`0x4B00_1000`).
pub const PVSCSI_DMA_REQ_RING_PAGE_IDX: usize = 1;

/// Page index (`2`, `+0x2000`, PPN `0x4B002`) holding the `128 x 32B` Completion Ring (`0x4B00_2000`).
pub const PVSCSI_DMA_CMP_RING_PAGE_IDX: usize = 2;

/// Page index (`3`, `+0x3000`, PPN `0x4B003`) holding the 4 KiB SCSI Data + Sense DMA buffer (`0x4B00_3000`).
pub const PVSCSI_DMA_DATA_PAGE_IDX: usize = 3;

/// Base VT-d IOVA (`0x4B00_0000`, PPN `0x4B000`) of `PVSCSIRingsState`.
pub const PVSCSI_RINGS_STATE_IOVA: u64 = PVSCSI_DMA_IOVA_BASE;

/// Base VT-d IOVA (`0x4B00_1000`, PPN `0x4B001`) of the Request Ring (`PVSCSIRingReqDesc[32]`).
pub const PVSCSI_REQ_RING_IOVA: u64 = PVSCSI_DMA_IOVA_BASE + 0x1000;

/// Base VT-d IOVA (`0x4B00_2000`, PPN `0x4B002`) of the Completion Ring (`PVSCSIRingCmpDesc[128]`).
pub const PVSCSI_CMP_RING_IOVA: u64 = PVSCSI_DMA_IOVA_BASE + 0x2000;

/// Base VT-d IOVA (`0x4B00_3000`, PPN `0x4B003`) of the 4 KiB SCSI `INQUIRY` / Data DMA buffer.
pub const PVSCSI_DATA_BUF_IOVA: u64 = PVSCSI_DMA_IOVA_BASE + 0x3000;

/// Byte offset (`0x0800`) inside DMA Page `3` (`0x4B00_3800`) reserved for SPC-3 Request Sense data.
pub const PVSCSI_SENSE_BUF_OFFSET: usize = 0x0800;

/// VT-d IOVA (`0x4B00_3800`) of the 96-byte SPC-3 Request Sense buffer inside DMA Page `3`.
pub const PVSCSI_SENSE_BUF_IOVA: u64 = PVSCSI_DATA_BUF_IOVA + (PVSCSI_SENSE_BUF_OFFSET as u64);

/// Standard SPC-3 sense buffer byte length (`96` bytes) at `0x4B00_3800`.
pub const PVSCSI_SENSE_BUF_LEN: u32 = 96;

/// Canonical VT-d PPN (`0x4B000`) for `PVSCSIRingsState`.
pub const PVSCSI_RINGS_STATE_PPN_DEFAULT: u64 = PVSCSI_RINGS_STATE_IOVA >> PVSCSI_PAGE_SHIFT;

/// Canonical VT-d PPN (`0x4B001`) for Request Ring Page `0`.
pub const PVSCSI_REQ_RING_PPN_DEFAULT: u64 = PVSCSI_REQ_RING_IOVA >> PVSCSI_PAGE_SHIFT;

/// Canonical VT-d PPN (`0x4B002`) for Completion Ring Page `0`.
pub const PVSCSI_CMP_RING_PPN_DEFAULT: u64 = PVSCSI_CMP_RING_IOVA >> PVSCSI_PAGE_SHIFT;

/// Canonical VT-d PPN (`0x4B003`) for the 4 KiB Data + Sense DMA buffer page.
pub const PVSCSI_DATA_BUF_PPN_DEFAULT: u64 = PVSCSI_DATA_BUF_IOVA >> PVSCSI_PAGE_SHIFT;

// ---------------------------------------------------------------------------
// Authentic QEMU 7.2.22 `hw/scsi/vmw_pvscsi.h` `BAR0` (`32 KiB` `0x8000`) MMIO Map
// ---------------------------------------------------------------------------

/// Primary PCI BAR index (`BAR0`, `32 KiB` MMIO on live QEMU `pvscsi`).
pub const PVSCSI_BAR0_MMIO_INDEX: usize = 0;

/// Full byte size (`32 KiB` = `0x8000` = `32768` bytes) of live QEMU `pvscsi` `BAR0` MMIO space.
pub const PVSCSI_BAR0_MMIO_BYTES: usize = 0x8000;

/// Minimum MMIO aperture (`4 KiB` = `0x1000` = `4096` bytes) covering the Command Page (`0x0000..0x1000`)
/// while respecting the 4 KiB host test `IoMem::alloc_ram_backed_test_window(4096)` cap.
pub const PVSCSI_MIN_MMIO_BYTES: usize = 0x1000;

/// BAR0 `+0x0000`: Command opcode register (`PVSCSI_REG_OFFSET_COMMAND`).
pub const PVSCSI_REG_OFFSET_COMMAND: usize = 0x0000;
pub const PVSCSI_REG_COMMAND: usize = PVSCSI_REG_OFFSET_COMMAND;

/// BAR0 `+0x0004`: Command descriptor data FIFO register (`PVSCSI_REG_OFFSET_COMMAND_DATA`).
pub const PVSCSI_REG_OFFSET_COMMAND_DATA: usize = 0x0004;
pub const PVSCSI_REG_COMMAND_DATA: usize = PVSCSI_REG_OFFSET_COMMAND_DATA;

/// BAR0 `+0x0008`: Command completion status register (`PVSCSI_REG_OFFSET_COMMAND_STATUS`, `0` = OK).
pub const PVSCSI_REG_OFFSET_COMMAND_STATUS: usize = 0x0008;
pub const PVSCSI_REG_COMMAND_STATUS: usize = PVSCSI_REG_OFFSET_COMMAND_STATUS;

/// BAR0 `+0x0100..+0x010C`: Last status scratch registers `0..=3` (`PVSCSI_REG_OFFSET_LAST_STS_0..3`).
pub const PVSCSI_REG_OFFSET_LAST_STS_0: usize = 0x0100;
pub const PVSCSI_REG_OFFSET_LAST_STS_1: usize = 0x0104;
pub const PVSCSI_REG_OFFSET_LAST_STS_2: usize = 0x0108;
pub const PVSCSI_REG_OFFSET_LAST_STS_3: usize = 0x010C;

/// BAR0 `+0x100C`: Interrupt status register (`PVSCSI_REG_OFFSET_INTR_STATUS`, write-1-to-clear).
pub const PVSCSI_REG_OFFSET_INTR_STATUS: usize = 0x100C;
pub const PVSCSI_REG_INTR_STATUS: usize = PVSCSI_REG_OFFSET_INTR_STATUS;

/// BAR0 `+0x2010`: Interrupt mask register (`PVSCSI_REG_OFFSET_INTR_MASK`).
pub const PVSCSI_REG_OFFSET_INTR_MASK: usize = 0x2010;
pub const PVSCSI_REG_INTR_MASK: usize = PVSCSI_REG_OFFSET_INTR_MASK;

/// BAR0 `+0x3014`: Doorbell kick for non-read/write SCSI commands (`INQUIRY`, `TEST UNIT READY`, etc.).
pub const PVSCSI_REG_OFFSET_KICK_NON_RW_IO: usize = 0x3014;
pub const PVSCSI_REG_KICK_NON_RW_IO: usize = PVSCSI_REG_OFFSET_KICK_NON_RW_IO;

/// BAR0 `+0x3018`: Hypervisor debug register (`PVSCSI_REG_OFFSET_DEBUG`).
pub const PVSCSI_REG_OFFSET_DEBUG: usize = 0x3018;
pub const PVSCSI_REG_DEBUG: usize = PVSCSI_REG_OFFSET_DEBUG;

/// BAR0 `+0x4018`: Doorbell kick for SCSI `READ`/`WRITE` block I/O commands (`PVSCSI_REG_OFFSET_KICK_RW_IO`).
pub const PVSCSI_REG_OFFSET_KICK_RW_IO: usize = 0x4018;
pub const PVSCSI_REG_KICK_RW_IO: usize = PVSCSI_REG_OFFSET_KICK_RW_IO;

// ---------------------------------------------------------------------------
// VMware `PVSCSI` Commands, Interrupt Bits, Ring Capacities & SCSI Wire Constants
// ---------------------------------------------------------------------------

pub const PVSCSI_CMD_FIRST: u32 = 0;
pub const PVSCSI_CMD_ADAPTER_RESET: u32 = 1;
pub const PVSCSI_CMD_ISSUE_SCSI: u32 = 2;
pub const PVSCSI_CMD_SETUP_RINGS: u32 = 3;
pub const PVSCSI_CMD_RESET_BUS: u32 = 4;
pub const PVSCSI_CMD_RESET_DEVICE: u32 = 5;
pub const PVSCSI_CMD_ABORT_CMD: u32 = 6;
pub const PVSCSI_CMD_CONFIG: u32 = 7;
pub const PVSCSI_CMD_SETUP_MSG_RING: u32 = 8;
pub const PVSCSI_CMD_DEVICE_UNPLUG: u32 = 9;
pub const PVSCSI_CMD_LAST: u32 = 10;

/// `COMMAND_STATUS == 0`: `PVSCSI` command processing succeeded.
pub const PVSCSI_COMMAND_PROCESSING_SUCCEEDED: u32 = 0;

/// `COMMAND_STATUS == -1` (`0xFFFF_FFFF`): `PVSCSI` command processing failed.
pub const PVSCSI_COMMAND_PROCESSING_FAILED: u32 = u32::MAX;

/// `INTR_STATUS` / `INTR_MASK` bit definitions (`vmw_pvscsi.h`).
pub const PVSCSI_INTR_CMPL_0: u32 = 1 << 0;
pub const PVSCSI_INTR_CMPL_1: u32 = 1 << 1;
pub const PVSCSI_INTR_CMPL_MASK: u32 = PVSCSI_INTR_CMPL_0 | PVSCSI_INTR_CMPL_1;
pub const PVSCSI_INTR_MSG_0: u32 = 1 << 2;
pub const PVSCSI_INTR_MSG_1: u32 = 1 << 3;
pub const PVSCSI_INTR_MSG_MASK: u32 = PVSCSI_INTR_MSG_0 | PVSCSI_INTR_MSG_1;
pub const PVSCSI_INTR_ALL_SUPPORTED: u32 = PVSCSI_INTR_CMPL_MASK | PVSCSI_INTR_MSG_MASK;

/// Maximum ring PPN entries (`32`) in `PVSCSICmdDescSetupRings` (`132` `u32` words = `528` bytes).
pub const PVSCSI_SETUP_RINGS_MAX_NUM_PAGES: usize = 32;
pub const PVSCSI_SETUP_RINGS_CMD_WORDS: usize = 132;
pub const PVSCSI_SETUP_RINGS_CMD_BYTES: usize = PVSCSI_SETUP_RINGS_CMD_WORDS * 4;

/// Single-page Request Ring (`32` x `128B`, `log2 = 5`) and Completion Ring (`128` x `32B`, `log2 = 7`).
pub const PVSCSI_REQ_RING_NUM_PAGES: u32 = 1;
pub const PVSCSI_CMP_RING_NUM_PAGES: u32 = 1;
pub const PVSCSI_REQ_DESC_BYTES: usize = 128;
pub const PVSCSI_CMP_DESC_BYTES: usize = 32;
pub const PVSCSI_REQ_RING_SLOTS: usize = PVSCSI_DMA_PAGE_BYTES / PVSCSI_REQ_DESC_BYTES;
pub const PVSCSI_CMP_RING_SLOTS: usize = PVSCSI_DMA_PAGE_BYTES / PVSCSI_CMP_DESC_BYTES;
pub const PVSCSI_REQ_RING_ENTRIES_LOG2: u32 = 5;
pub const PVSCSI_CMP_RING_ENTRIES_LOG2: u32 = 7;

/// `PVSCSIRingsState` byte offsets in DMA Page `0` (`0x4B00_0000`).
pub const PVSCSI_RINGS_STATE_REQ_PROD_IDX_OFF: usize = 0x00;
pub const PVSCSI_RINGS_STATE_REQ_CONS_IDX_OFF: usize = 0x04;
pub const PVSCSI_RINGS_STATE_REQ_NUM_LOG2_OFF: usize = 0x08;
pub const PVSCSI_RINGS_STATE_CMP_PROD_IDX_OFF: usize = 0x0C;
pub const PVSCSI_RINGS_STATE_CMP_CONS_IDX_OFF: usize = 0x10;
pub const PVSCSI_RINGS_STATE_CMP_NUM_LOG2_OFF: usize = 0x14;

/// `PVSCSIRingReqDesc::flags` bit definitions.
pub const PVSCSI_FLAG_CMD_WITH_SG_LIST: u32 = 1 << 0;
pub const PVSCSI_FLAG_CMD_OUT_OF_BAND_CDB: u32 = 1 << 1;
pub const PVSCSI_FLAG_CMD_DIR_TOHOST: u32 = 1 << 2;
pub const PVSCSI_FLAG_CMD_DIR_TOHOST_ALT: u32 = 1 << 3;
pub const PVSCSI_FLAG_CMD_DIR_TODEVICE: u32 = 1 << 4;

/// SCSI Simple Queue Tag (`MSG_SIMPLE_TAG = 0x20`).
pub const MSG_SIMPLE_TAG: u8 = 0x20;
pub const PVSCSI_MSG_SIMPLE_TAG: u8 = MSG_SIMPLE_TAG;

/// VMware `PVSCSI` `HostBusAdapterStatus` (`BTSTAT_*`) completion codes.
pub const BTSTAT_SUCCESS: u16 = 0x00;
pub const PVSCSI_BTSTAT_SUCCESS: u16 = BTSTAT_SUCCESS;
pub const BTSTAT_DATA_UNDERRUN: u16 = 0x0C;
pub const BTSTAT_SELTIMEO: u16 = 0x11;
pub const PVSCSI_BTSTAT_SELTIMEO: u16 = BTSTAT_SELTIMEO;
pub const BTSTAT_DATARUN: u16 = 0x12;
pub const BTSTAT_BADMSG: u16 = 0x22;

/// SAM-3 SCSI status codes & SPC-3 CDB opcodes.
pub const SCSI_STATUS_GOOD: u16 = 0x00;
pub const SCSI_STATUS_CHECK_CONDITION: u16 = 0x02;
pub const SCSI_OP_TEST_UNIT_READY: u8 = 0x00;
pub const SCSI_OP_REQUEST_SENSE: u8 = 0x03;
pub const SCSI_OP_INQUIRY: u8 = 0x12;
pub const SCSI_OP_MODE_SENSE_6: u8 = 0x1A;
pub const SCSI_OP_READ_CAPACITY_10: u8 = 0x25;
pub const SCSI_OP_READ_10: u8 = 0x28;
pub const SCSI_OP_WRITE_10: u8 = 0x2A;
pub const SCSI_OP_REPORT_LUNS: u8 = 0xA0;

/// Standard 36-byte SPC-3 `INQUIRY` payload size, target limit (`16`), and bounded poll limit (`50_000`).
pub const PVSCSI_INQUIRY_STD_LEN: u32 = 36;
pub const PVSCSI_MAX_TARGETS: u8 = 16;
pub const PVSCSI_POLL_MAX_SPINS: usize = 50_000;
pub const PVSCSI_REQ_CONTEXT_MAGIC: u64 = 0x5056_5343_0000_0000;

// ---------------------------------------------------------------------------
// IORegistry Metadata Constants (`AppleVMwarePVSCSI`)
// ---------------------------------------------------------------------------

pub const IOREG_PVSCSI_CLASS: &str = "AppleVMwarePVSCSI";
pub const IOREG_PVSCSI_DRIVER_NAME: &str = "drv-pci-pvscsi";
pub const IOREG_PVSCSI_BUNDLE_ID: &str = "com.rxnu.driver.AppleVMwarePVSCSI";
pub const IOREG_PVSCSI_TRANSPORT: &str = "PCIe-Bus1-MMIO-PPN-MultiRing-PVSCSI";

// ---------------------------------------------------------------------------
// Authentic QEMU `hw/scsi/vmw_pvscsi.h` Command & Ring Descriptor Wire Codecs
// ---------------------------------------------------------------------------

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
