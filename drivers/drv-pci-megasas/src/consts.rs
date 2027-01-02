#![forbid(unsafe_code)]

//! Stage M154 (`v29.4.0`) — LSI Logic / Broadcom `MegaRAID SAS 2108` (`megasas-gen2`) PCIe RAID
//! Controller (`-device megasas-gen2,id=megasas0`, PCI `1000:0079`, Class `0x0104`), Intel VT-d
//! IOMMU Domain `31` (`IOVA = 0x4800_0000`), `BAR1` `16 KiB` (`0x4000`) 64-Bit MMIO MFI Gen2
//! Doorbell/Queue Port Register Map (`QEMU hw/scsi/megasas.c`), `64B` `MfiDcmdFrameWire` & `16B`
//! `MfiSge64Wire` Bus-Master DMA Wire Codecs, and Lock-Free `MegasasTelemetry` Snapshot.

/// LSI Logic / Broadcom (formerly Symbios Logic) PCI Vendor ID (`1000:0079`).
pub const MEGASAS_PCI_VENDOR_ID: u16 = 0x1000;

/// LSI `MegaRAID SAS 2108` (`megasas-gen2`) PCIe RAID Controller Device ID (`1000:0079`).
pub const MEGASAS_PCI_DEVICE_ID: u16 = 0x0079;

/// PCI Base Class Code for Mass Storage Controllers (`0x01`).
pub const MEGASAS_PCI_CLASS: u8 = 0x01;

/// PCI Subclass Code for RAID Bus Controllers (`0x04`).
pub const MEGASAS_PCI_SUBCLASS: u8 = 0x04;

/// PCI Programming Interface for RAID Bus Controllers (`0x00`).
pub const MEGASAS_PCI_PROG_IF: u8 = 0x00;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-pci-megasas` (`Domain 31`).
pub const VTD_MEGASAS_DOMAIN_ID: u16 = 31;

/// Base Intel VT-d IOVA (`0x4800_0000 < 4 GiB`) mapped in Domain `31` for the 16 KiB (`4`-page)
/// `DmaCoherent` region (MFI command frames + reply queue + 4 KiB DCMD data buffer + sense scratch).
pub const MEGASAS_DMA_IOVA_BASE: u64 = 0x0000_0000_4800_0000;

/// Byte size of each 4 KiB `DmaCoherent` page mapped under VT-d Domain `31`.
pub const MEGASAS_DMA_PAGE_BYTES: usize = 4096;

/// Number of 4 KiB `DmaCoherent` pages (`4` pages = `16 KiB`) mapped in VT-d Domain `31`.
pub const MEGASAS_DMA_NUM_PAGES: usize = 4;

/// Total byte size (`16 KiB` = `16_384` bytes) of the `drv-pci-megasas` VT-d Domain `31` DMA region.
pub const MEGASAS_DMA_REGION_BYTES: usize = MEGASAS_DMA_PAGE_BYTES * MEGASAS_DMA_NUM_PAGES;

/// Page index (`0`, `+0x0000`) holding the rotating `64B` `MfiDcmdFrameWire` ring + `16B` `MfiSge64Wire` table.
pub const MEGASAS_DMA_CMD_PAGE_IDX: usize = 0;

/// Page index (`1`, `+0x1000`) holding the 4 KiB MFI outbound reply descriptor queue (`0x4800_1000`).
pub const MEGASAS_DMA_REPLY_PAGE_IDX: usize = 1;

/// Page index (`2`, `+0x2000`) holding the 4 KiB MFI DCMD transfer payload buffer (`0x4800_2000`).
pub const MEGASAS_DMA_DCMD_BUF_PAGE_IDX: usize = 2;

/// Page index (`3`, `+0x3000`) holding the 4 KiB MFI sense / scratch DMA buffer (`0x4800_3000`).
pub const MEGASAS_DMA_SENSE_PAGE_IDX: usize = 3;

/// Number of rotating DCMD command frame slots (`8 x 64B = 512B`) staged in DMA Page `0`.
pub const MEGASAS_DCMD_RING_SLOTS: usize = 8;

/// Byte offset (`0x0000`) in DMA Page `0` of the `8 x 64B` `MfiDcmdFrameWire` command frame ring.
pub const MEGASAS_CMD_RING_OFFSET: usize = 0x0000;

/// Byte offset (`0x0200`) in DMA Page `0` of the `8 x 16B` `MfiSge64Wire` scatter-gather table.
pub const MEGASAS_SGL_RING_OFFSET: usize = 0x0200;

/// Base VT-d IOVA (`0x4800_0000`) of the MFI DCMD command frame ring.
pub const MEGASAS_CMD_RING_IOVA_BASE: u64 = MEGASAS_DMA_IOVA_BASE + (MEGASAS_CMD_RING_OFFSET as u64);

/// Base VT-d IOVA (`0x4800_0200`) of the MFI 64-bit scatter-gather descriptor table.
pub const MEGASAS_SGL_RING_IOVA_BASE: u64 = MEGASAS_DMA_IOVA_BASE + (MEGASAS_SGL_RING_OFFSET as u64);

/// Base VT-d IOVA (`0x4800_1000`) of the 4 KiB MFI outbound reply queue page.
pub const MEGASAS_REPLY_QUEUE_IOVA_BASE: u64 = MEGASAS_DMA_IOVA_BASE + 0x1000;

/// Byte offset (`0x2000`) from `MEGASAS_DMA_IOVA_BASE` to the 4 KiB DCMD payload buffer (`0x4800_2000`).
pub const MEGASAS_DCMD_DATA_OFFSET: usize = 0x2000;

/// Base VT-d IOVA (`0x4800_2000`) of the 4 KiB DCMD payload buffer targeted by `MfiSge64Wire`.
pub const MEGASAS_DCMD_DATA_IOVA: u64 = MEGASAS_DMA_IOVA_BASE + (MEGASAS_DCMD_DATA_OFFSET as u64);

/// Byte capacity (`4096` bytes) of the MFI DCMD payload buffer at `0x4800_2000`.
pub const MEGASAS_DCMD_DATA_BYTES: usize = 4096;

/// Base VT-d IOVA (`0x4800_3000`) of the 4 KiB MFI sense / scratch buffer page.
pub const MEGASAS_SENSE_BUF_IOVA_BASE: u64 = MEGASAS_DMA_IOVA_BASE + 0x3000;

// Authentic MFI Gen2 `BAR1` (`16 KiB` = `0x4000`) 64-Bit MMIO Register Map (`QEMU hw/scsi/megasas.c`)

/// Primary PCI BAR index (`BAR1`, occupying 64-bit `BAR1`+`BAR2`) exposing MFI Gen2 MMIO registers.
pub const MEGASAS_BAR1_MMIO_INDEX: usize = 1;

/// Full byte size (`16 KiB` = `0x4000`) of the QEMU `megasas-gen2` (`SAS 2108`) 64-bit `BAR1` window.
pub const MEGASAS_BAR1_MMIO_BYTES: usize = 0x4000;

/// Minimum MMIO BAR aperture (`0x100` = `256` bytes) covering all MFI Gen2 registers (`0x00..=0xC7`).
pub const MEGASAS_MIN_MMIO_BYTES: usize = 0x0100;

/// BAR1 `+0x10`: Inbound Message Register 0 (`IMSG0`).
pub const MFI_REG_IMSG0: usize = 0x10;

/// BAR1 `+0x14`: Inbound Message Register 1 (`IMSG1`).
pub const MFI_REG_IMSG1: usize = 0x14;

/// BAR1 `+0x18`: Outbound Message Register 0 (`OMSG0`).
pub const MFI_REG_OMSG0: usize = 0x18;

/// BAR1 `+0x1C`: Outbound Message Register 1 (`OMSG1`).
pub const MFI_REG_OMSG1: usize = 0x1C;

/// BAR1 `+0x20`: Inbound Doorbell (`IDB` — MFI state-machine transition commands).
pub const MFI_REG_IDB: usize = 0x20;

/// BAR1 `+0x24`: Inbound Interrupt Status (`ISTS`).
pub const MFI_REG_ISTS: usize = 0x24;

/// BAR1 `+0x28`: Inbound Interrupt Mask (`IMSK`).
pub const MFI_REG_IMSK: usize = 0x28;

/// BAR1 `+0x2C`: Outbound Doorbell (`ODB`).
pub const MFI_REG_ODB: usize = 0x2C;

/// BAR1 `+0x30`: Outbound Interrupt Status (`OSTS`).
pub const MFI_REG_OSTS: usize = 0x30;

/// BAR1 `+0x34`: Outbound Interrupt Mask (`OMSK` — `0xFFFF_FFFF` masks all outbound interrupts).
pub const MFI_REG_OMSK: usize = 0x34;

/// BAR1 `+0x40`: Legacy 32-bit Inbound Queue Port (`IQP`).
pub const MFI_REG_IQP: usize = 0x40;

/// BAR1 `+0x44`: Legacy 32-bit Outbound Queue Port (`OQP`).
pub const MFI_REG_OQP: usize = 0x44;

/// BAR1 `+0xA0`: Outbound Doorbell Clear (`ODC`, MFI Gen2 SAS 2108).
pub const MFI_REG_ODC: usize = 0xA0;

/// BAR1 `+0xB0`: Outbound Scratchpad 0 (`OSP0`: bits `31:28` FW state, bits `23:16` `max_sge`,
/// bits `15:0` `max_cmds`).
pub const MFI_REG_OSP0: usize = 0xB0;

/// BAR1 `+0xC0`: 64-bit Inbound Queue Port Low 32 bits (`IQPL`, MFI Gen2 SAS 2108).
pub const MFI_REG_IQPL: usize = 0xC0;

/// BAR1 `+0xC4`: 64-bit Inbound Queue Port High 32 bits (`IQPH`, MFI Gen2 SAS 2108).
pub const MFI_REG_IQPH: usize = 0xC4;

/// Value written to `MFI_REG_OMSK` (`0x34`) to mask all outbound MFI interrupts during polled operation.
pub const MFI_OMSK_MASK_ALL: u32 = 0xFFFF_FFFF;

// MFI Firmware State (`MFI_REG_OSP0` bits `31:28`), Doorbell Bits, Commands & DCMD Opcodes

/// Bit mask (`0xF000_0000`) selecting the 4-bit MFI firmware state from `MFI_REG_OSP0`.
pub const MFI_STATE_MASK: u32 = 0xF000_0000;

/// MFI Firmware State `0x0000_0000`: Undefined / Pre-Reset.
pub const MFI_STATE_UNDEFINED: u32 = 0x0000_0000;

/// MFI Firmware State `0x1000_0000`: Boot Block Initialization (`BB_INIT`).
pub const MFI_STATE_BB_INIT: u32 = 0x1000_0000;

/// MFI Firmware State `0x4000_0000`: Firmware Initialization (`FW_INIT`).
pub const MFI_STATE_FW_INIT: u32 = 0x4000_0000;

/// MFI Firmware State `0x6000_0000`: Waiting for Host Handshake (`WAIT_HANDSHAKE`).
pub const MFI_STATE_WAIT_HANDSHAKE: u32 = 0x6000_0000;

/// MFI Firmware State `0x7000_0000`: Firmware Initialization Phase 2 (`FW_INIT_2`).
pub const MFI_STATE_FW_INIT_2: u32 = 0x7000_0000;

/// MFI Firmware State `0x8000_0000`: SAS/SATA Topology Device Scan (`DEVICE_SCAN`).
pub const MFI_STATE_DEVICE_SCAN: u32 = 0x8000_0000;

/// MFI Firmware State `0x9000_0000`: Boot Message Pending (`BOOT_MSG_PENDING`).
pub const MFI_STATE_BOOT_MSG_PENDING: u32 = 0x9000_0000;

/// MFI Firmware State `0xA000_0000`: Flushing Dirty Cache (`FLUSH_CACHE`).
pub const MFI_STATE_FLUSH_CACHE: u32 = 0xA000_0000;

/// MFI Firmware State `0xB000_0000`: Ready for `MFI_CMD_INIT` Queue Handshake (`READY`).
pub const MFI_STATE_READY: u32 = 0xB000_0000;

/// MFI Firmware State `0xC000_0000`: Operational / Accepting I/O & DCMD Frames (`OPERATIONAL`).
pub const MFI_STATE_OPERATIONAL: u32 = 0xC000_0000;

/// MFI Firmware State `0xF000_0000`: Firmware Fault (`FAULT`).
pub const MFI_STATE_FAULT: u32 = 0xF000_0000;

/// Bit mask (`0x0000_FFFF`) selecting `max_cmds` (`bits 15:0`) from `MFI_REG_OSP0`.
pub const MFI_OSP0_MAX_CMDS_MASK: u32 = 0x0000_FFFF;

/// Bit shift (`16`) for `max_sge` (`bits 23:16`) in `MFI_REG_OSP0`.
pub const MFI_OSP0_MAX_SGE_SHIFT: u32 = 16;

/// Bit mask (`0x00FF_0000`) selecting `max_sge` (`bits 23:16`) from `MFI_REG_OSP0`.
pub const MFI_OSP0_MAX_SGE_MASK: u32 = 0x00FF_0000;

/// Floor clamp (`64`) applied to `max_cmds` when `MFI_REG_OSP0` reports `< 64`.
pub const MFI_MIN_MAX_CMDS: u16 = 64;

/// Floor clamp (`16`) applied to `max_sge` when `MFI_REG_OSP0` reports `< 16`.
pub const MFI_MIN_MAX_SGE: u8 = 16;

/// Canonical QEMU `megasas-gen2` (`SAS 2108`) firmware `max_cmds` (`1008`).
pub const MFI_GEN2_DEFAULT_MAX_CMDS: u16 = 1008;

/// Canonical QEMU `megasas-gen2` (`SAS 2108`) firmware `max_sge` (`80`).
pub const MFI_GEN2_DEFAULT_MAX_SGE: u8 = 80;

/// `MFI_REG_IDB` bit `0`: Abort all pending commands (`MFI_INIT_ABORT`).
pub const MFI_INIT_ABORT: u32 = 0x0000_0001;

/// `MFI_REG_IDB` bit `1`: Transition firmware toward `MFI_STATE_READY` (`MFI_INIT_READY`).
pub const MFI_INIT_READY: u32 = 0x0000_0002;

/// `MFI_REG_IDB` bit `2`: Enable native MFI frame mode (`MFI_INIT_MFIMODE`).
pub const MFI_INIT_MFIMODE: u32 = 0x0000_0004;

/// `MFI_REG_IDB` bit `3`: Clear firmware handshake wait (`MFI_INIT_CLEAR_HANDSHAKE`).
pub const MFI_INIT_CLEAR_HANDSHAKE: u32 = 0x0000_0008;

/// MFI Frame Opcode `0x00`: Initialize Producer/Consumer Reply Queue (`MFI_CMD_INIT`).
pub const MFI_CMD_INIT: u8 = 0x00;

/// MFI Frame Opcode `0x01`: Logical Drive Read (`MFI_CMD_LD_READ`).
pub const MFI_CMD_LD_READ: u8 = 0x01;

/// MFI Frame Opcode `0x02`: Logical Drive Write (`MFI_CMD_LD_WRITE`).
pub const MFI_CMD_LD_WRITE: u8 = 0x02;

/// MFI Frame Opcode `0x03`: Logical Drive SCSI CDB Pass-Through (`MFI_CMD_LD_SCSI_IO`).
pub const MFI_CMD_LD_SCSI_IO: u8 = 0x03;

/// MFI Frame Opcode `0x04`: Physical Disk SCSI CDB Pass-Through (`MFI_CMD_PD_SCSI_IO`).
pub const MFI_CMD_PD_SCSI_IO: u8 = 0x04;

/// MFI Frame Opcode `0x05`: Direct Management Command (`MFI_CMD_DCMD`).
pub const MFI_CMD_DCMD: u8 = 0x05;

/// MFI Frame Opcode `0x06`: Abort Command (`MFI_CMD_ABORT`).
pub const MFI_CMD_ABORT: u8 = 0x06;

/// MFI DCMD Opcode `0x0101_0000`: Query MegaRAID Controller Info (`MFI_DCMD_CTRL_GET_INFO`).
pub const MFI_DCMD_CTRL_GET_INFO: u32 = 0x0101_0000;

/// MFI DCMD Opcode `0x0201_0000`: Query Physical Disk List (`MFI_DCMD_PD_GET_LIST`).
pub const MFI_DCMD_PD_GET_LIST: u32 = 0x0201_0000;

/// MFI DCMD Opcode `0x0301_0000`: Query Logical Drive List (`MFI_DCMD_LD_GET_LIST`).
pub const MFI_DCMD_LD_GET_LIST: u32 = 0x0301_0000;

/// MFI DCMD Opcode `0x0302_0000`: Query Logical Drive Properties (`MFI_DCMD_LD_GET_INFO`).
pub const MFI_DCMD_LD_GET_INFO: u32 = 0x0302_0000;

/// MFI Frame Header Flag `0x0001`: Do not post completion into reply queue.
pub const MFI_FRAME_DONT_POST_IN_REPLY_QUEUE: u16 = 0x0001;

/// MFI Frame Header Flag `0x0002`: Frame carries 64-bit `MfiSge64Wire` SGL entries (`MFI_FRAME_SGL64`).
pub const MFI_FRAME_SGL64: u16 = 0x0002;

/// MFI Frame Header Flag `0x0008`: Host-to-controller DMA write transfer (`MFI_FRAME_DIR_WRITE`).
pub const MFI_FRAME_DIR_WRITE: u16 = 0x0008;

/// MFI Frame Header Flag `0x0010`: Controller-to-host DMA read transfer (`MFI_FRAME_DIR_READ`).
pub const MFI_FRAME_DIR_READ: u16 = 0x0010;

/// MFI Command Status `0x00`: Completed without error (`MFI_STAT_OK`).
pub const MFI_STAT_OK: u8 = 0x00;

/// MFI Command Status `0xFF`: Command staged / awaiting firmware completion (`MFI_STAT_NOT_DONE`).
pub const MFI_STAT_NOT_DONE: u8 = 0xFF;

// IORegistry Metadata Constants (`AppleLsiMegaSAS`)

pub const IOREG_MEGASAS_CLASS: &str = "AppleLsiMegaSAS";
pub const IOREG_MEGASAS_DRIVER_NAME: &str = "drv-pci-megasas";
pub const IOREG_MEGASAS_BUNDLE_ID: &str = "com.rxnu.driver.AppleLsiMegaSAS";
pub const IOREG_MEGASAS_TRANSPORT: &str = "PCIe-MMIO-DMA-MFI-SAS2108";

/// Encodes `(fw_state, max_cmds, max_sge)` into a 32-bit `MFI_REG_OSP0` word.
#[inline]
pub const fn encode_mfi_osp0(fw_state: u32, max_cmds: u16, max_sge: u8) -> u32 {
    (fw_state & MFI_STATE_MASK)
        | ((max_sge as u32) << MFI_OSP0_MAX_SGE_SHIFT)
        | (max_cmds as u32)
}

/// Decodes `MFI_REG_OSP0` (`0xB0`) into `(fw_state, max_cmds, max_sge)` with bounded minimums
/// (`max_cmds >= 64`, `max_sge >= 16`).
#[inline]
pub const fn decode_mfi_osp0(osp0: u32) -> (u32, u16, u8) {
    let fw_state = osp0 & MFI_STATE_MASK;
    let raw_cmds = (osp0 & MFI_OSP0_MAX_CMDS_MASK) as u16;
    let max_cmds = if raw_cmds < MFI_MIN_MAX_CMDS { MFI_MIN_MAX_CMDS } else { raw_cmds };
    let raw_sge = ((osp0 >> MFI_OSP0_MAX_SGE_SHIFT) & 0xFF) as u8;
    let max_sge = if raw_sge < MFI_MIN_MAX_SGE { MFI_MIN_MAX_SGE } else { raw_sge };
    (fw_state, max_cmds, max_sge)
}


#[path = "consts_wire_p64.rs"]
mod consts_wire_p64;
pub use consts_wire_p64::*;

#[path = "consts_spec_w28.rs"]
mod consts_spec_w28;
pub use self::consts_spec_w28::*;
