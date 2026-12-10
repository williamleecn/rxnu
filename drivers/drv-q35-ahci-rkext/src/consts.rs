//! PCIe SATA AHCI 1.3.1 Register Offsets, H2D FIS Commands & Multi-PRDT SG-DMA Constants (`Stage M36`).

pub const AHCI_REG_CAP: usize = 0x00;
pub const AHCI_REG_GHC: usize = 0x04;
pub const AHCI_REG_PI: usize = 0x0C;
pub const AHCI_REG_VS: usize = 0x10;
pub const AHCI_PORT0_SSTS: usize = 0x128;

// Per-port register offsets relative to `0x100 + port * 0x80`
pub const PX_CLB: usize = 0x00;
pub const PX_CLBU: usize = 0x04;
pub const PX_FB: usize = 0x08;
pub const PX_FBU: usize = 0x0C;
pub const PX_IS: usize = 0x10;
pub const PX_CMD: usize = 0x18;
pub const PX_TFD: usize = 0x20;
pub const PX_SSTS: usize = 0x28;
pub const PX_SERR: usize = 0x30;
pub const PX_CI: usize = 0x38;

pub const PX_CMD_ST: u32 = 1 << 0;
pub const PX_CMD_FRE: u32 = 1 << 4;
pub const PX_CMD_FR: u32 = 1 << 14;
pub const PX_CMD_CR: u32 = 1 << 15;
pub const PX_IS_TFES: u32 = 1 << 30;

pub const FIS_TYPE_REG_H2D: u8 = 0x27;
pub const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
pub const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
pub const ATA_CMD_FLUSH_CACHE_EXT: u8 = 0xEA;

/// Stage M36 (`v6.1.0`): 16-entry Scatter-Gather PRDT (`16 * 4 KiB = 64 KiB` per AHCI command).
/// Fits inside `cmd_fis_page[2048 + 0x80 .. 2048 + 0x180]` (`2432 <= 4096`).
pub const AHCI_SG_PAGE_BYTES: usize = 4096;
pub const AHCI_SG_MAX_PRDT_ENTRIES: usize = 16;
pub const AHCI_SG_MAX_BYTES: usize = AHCI_SG_MAX_PRDT_ENTRIES * AHCI_SG_PAGE_BYTES;

pub const AHCI_SHARED_MEM_MAGIC: u64 = 0x4148_4349_5348_4D33;

pub const K_AHCI_METHOD_GET_INFO: u32 = 0;
pub const K_AHCI_METHOD_READ_REG: u32 = 1;
pub const K_AHCI_METHOD_ASYNC_PORT_SCAN: u32 = 2;
pub const K_AHCI_METHOD_BULK_OOL_CHECKSUM: u32 = 3;
pub const K_AHCI_METHOD_READ_SECTORS_DMA: u32 = 4;
pub const K_AHCI_METHOD_WRITE_SECTORS_DMA: u32 = 5;
