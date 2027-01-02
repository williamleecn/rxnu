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

// --- Wave 27 Track 2 (Phase 162): Serial ATA AHCI 1.3.1 Specification Parity ---
// Generic Host Control Registers (AHCI 1.3.1 Section 3.1)
pub const AHCI_GHC_CAP: usize = AHCI_REG_CAP;
pub const AHCI_GHC_GHC: usize = AHCI_REG_GHC;
pub const AHCI_GHC_IS: usize = 0x08;
pub const AHCI_GHC_PI: usize = AHCI_REG_PI;
pub const AHCI_GHC_VS: usize = AHCI_REG_VS;
pub const AHCI_GHC_CCC_CTL: usize = 0x14;
pub const AHCI_GHC_CCC_PORTS: usize = 0x18;
pub const AHCI_GHC_EM_LOC: usize = 0x1C;
pub const AHCI_GHC_EM_CTL: usize = 0x20;
pub const AHCI_GHC_CAP2: usize = 0x24;
pub const AHCI_GHC_BOHC: usize = 0x28;

// Global Host Control (GHC) & Host Capabilities (CAP) Bitmasks
pub const AHCI_GHC_HR: u32 = 1 << 0;
pub const AHCI_GHC_IE: u32 = 1 << 1;
pub const AHCI_GHC_MRSM: u32 = 1 << 2;
pub const AHCI_GHC_AE: u32 = 1 << 31;

pub const AHCI_CAP_SAM: u32 = 1 << 18;
pub const AHCI_CAP_SALP: u32 = 1 << 26;
pub const AHCI_CAP_SSS: u32 = 1 << 27;
pub const AHCI_CAP_SMPS: u32 = 1 << 28;
pub const AHCI_CAP_SSNTF: u32 = 1 << 29;
pub const AHCI_CAP_SNCQ: u32 = 1 << 30;
pub const AHCI_CAP_S64A: u32 = 1 << 31;

// Per-Port Register Base, Stride & Offsets (AHCI 1.3.1 Section 3.3)
pub const AHCI_PORT_BASE: usize = 0x100;
pub const AHCI_PORT_STRIDE: usize = 0x80;
pub const AHCI_PX_CLB: usize = PX_CLB;
pub const AHCI_PX_CLBU: usize = PX_CLBU;
pub const AHCI_PX_FB: usize = PX_FB;
pub const AHCI_PX_FBU: usize = PX_FBU;
pub const AHCI_PX_IS: usize = PX_IS;
pub const AHCI_PX_IE: usize = 0x14;
pub const AHCI_PX_CMD: usize = PX_CMD;
pub const AHCI_PX_TFD: usize = PX_TFD;
pub const AHCI_PX_SIG: usize = 0x24;
pub const AHCI_PX_SSTS: usize = PX_SSTS;
pub const AHCI_PX_SCTL: usize = 0x2C;
pub const AHCI_PX_SERR: usize = PX_SERR;
pub const AHCI_PX_SACT: usize = 0x34;
pub const AHCI_PX_CI: usize = PX_CI;
pub const AHCI_PX_SNTF: usize = 0x3C;
pub const AHCI_PX_FBS: usize = 0x40;

// PxCMD, PxIS, PxTFD & PxSSTS Bitmasks
pub const AHCI_PX_CMD_ST: u32 = PX_CMD_ST;
pub const AHCI_PX_CMD_SUD: u32 = 1 << 1;
pub const AHCI_PX_CMD_POD: u32 = 1 << 2;
pub const AHCI_PX_CMD_CLO: u32 = 1 << 3;
pub const AHCI_PX_CMD_FRE: u32 = PX_CMD_FRE;
pub const AHCI_PX_CMD_FR: u32 = PX_CMD_FR;
pub const AHCI_PX_CMD_CR: u32 = PX_CMD_CR;
pub const AHCI_PX_CMD_ICC_ACTIVE: u32 = 1 << 28;

pub const AHCI_PX_IS_DHRS: u32 = 1 << 0;
pub const AHCI_PX_IS_PSS: u32 = 1 << 1;
pub const AHCI_PX_IS_DSS: u32 = 1 << 2;
pub const AHCI_PX_IS_SDBS: u32 = 1 << 3;
pub const AHCI_PX_IS_TFES: u32 = PX_IS_TFES;

pub const AHCI_PX_TFD_STS_ERR: u32 = 1 << 0;
pub const AHCI_PX_TFD_STS_DRQ: u32 = 1 << 3;
pub const AHCI_PX_TFD_STS_BSY: u32 = 1 << 7;

pub const AHCI_PX_SSTS_DET_MASK: u32 = 0x0F;
pub const AHCI_PX_SSTS_DET_PRESENT: u32 = 0x03;
pub const AHCI_PX_SSTS_IPM_MASK: u32 = 0x0F00;
pub const AHCI_PX_SSTS_IPM_ACTIVE: u32 = 0x0100;

// SATA Device Signatures (AHCI 1.3.1 / SATA 3.x)
pub const AHCI_SIG_ATA: u32 = 0x0000_0101;
pub const AHCI_SIG_ATAPI: u32 = 0xEB14_0101;
pub const AHCI_SIG_SEMB: u32 = 0xC33C_0101;
pub const AHCI_SIG_PM: u32 = 0x9669_0101;

/// Encodes a 20-byte SATA Register Host-to-Device (H2D) FIS (`0x27`) for LBA48 DMA commands.
#[inline]
pub const fn encode_ahci_h2d_reg_fis_20(
    command: u8,
    lba48: u64,
    sector_count: u16,
) -> [u8; 20] {
    [
        FIS_TYPE_REG_H2D,
        0x80, // C=1 (update command register)
        command,
        0,
        (lba48 & 0xFF) as u8,
        ((lba48 >> 8) & 0xFF) as u8,
        ((lba48 >> 16) & 0xFF) as u8,
        1 << 6, // LBA mode
        ((lba48 >> 24) & 0xFF) as u8,
        ((lba48 >> 32) & 0xFF) as u8,
        ((lba48 >> 40) & 0xFF) as u8,
        0,
        (sector_count & 0xFF) as u8,
        ((sector_count >> 8) & 0xFF) as u8,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
}
