#![forbid(unsafe_code)]

//! Stage M169 (`v32.4.0`, Phase XXXIV) — Secondary PCIe `Bus 1` (`01:00.0` behind `00:1e.0`
//! `pcie-root-port` `1b36:000c`) VMware `PVSCSI` Paravirtual Multi-Ring SCSI Controller
//! (`15ad:07c0`, Class `0x0100`, `BAR0` `32 KiB` `0x8000` MMIO + 64-Bit PPN `PVSCSIRingsState` /
//! Request / Completion Rings Bus-Master DMA under Intel VT-d Domain `34`, `IOVA = 0x4B00_0000`),
//! QEMU `hw/scsi/vmw_pvscsi.h` Register & Ring Wire Codecs, and Lock-Free `PvscsiTelemetry`.

#[path = "consts_wire.rs"]
mod consts_wire;
pub use consts_wire::*;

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

#[path = "consts_spec_w28.rs"]
mod consts_spec_w28;
pub use self::consts_spec_w28::*;
