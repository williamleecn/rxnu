#![forbid(unsafe_code)]

//! Stage M114 (`v21.4.0`) — QEMU PCIe SD Host Controller (`sdhci-pci`, PCI `1b36:0007`,
//! Class `0x0805`), Intel VT-d IOMMU Domain `23` (`IOVA = 0x4000_0000`), BAR0 `256B`
//! SDHCI v2.00 MMIO Register Offsets, SD Card Initialization & Block Command Codes
//! (`CMD0/2/3/7/8/16/17/24/55`, `ACMD41`), 8-Byte 32-Bit ADMA2 Descriptor Wire Codec
//! (`Adma2Desc32Wire`), and Lock-Free `SdhciTelemetry` Snapshot.

/// Red Hat / QEMU PCIe SD Host Controller (`sdhci-pci`) Vendor ID (`1b36:0007`).
pub const SDHCI_PCI_VENDOR_ID: u16 = 0x1B36;

/// QEMU `sdhci-pci` PCIe SD Host Controller Device ID (`1b36:0007`).
pub const SDHCI_PCI_DEVICE_ID: u16 = 0x0007;

/// PCI Base Class Code `0x08` (Generic System Peripheral).
pub const SDHCI_PCI_CLASS: u8 = 0x08;

/// PCI Subclass Code `0x05` (SD Host Controller).
pub const SDHCI_PCI_SUBCLASS: u8 = 0x05;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-sdhci-pci` (`Domain 23`).
pub const VTD_SDHCI_DOMAIN_ID: u16 = 23;

/// Non-identity Intel VT-d IOVA (`0x4000_0000`) mapped in Domain `23` for the 4 KiB DMA page.
pub const SDHCI_DMA_IOVA_BASE: u64 = 0x0000_0000_4000_0000;

/// Byte size of the 4 KiB `DmaCoherent` page holding the ADMA2 descriptor and 512B bounce buffer.
pub const SDHCI_DMA_PAGE_BYTES: usize = 4096;

/// Offset within the 4 KiB `DmaCoherent` page where the 8-byte `Adma2Desc32Wire` table resides.
pub const SDHCI_DMA_ADMA2_DESC_OFFSET: usize = 0;

/// Offset within the 4 KiB `DmaCoherent` page where the 512-byte sector bounce buffer resides.
pub const SDHCI_DMA_BOUNCE_OFFSET: usize = 512;

/// PCI BAR index (`BAR0`) exposing the 256-byte SDHCI v2.00 MMIO register block.
pub const SDHCI_BAR0_INDEX: usize = 0;

/// Minimum required BAR0 MMIO aperture length in bytes (`256` bytes covering `0x00..=0xFF`).
pub const SDHCI_BAR0_MIN_BYTES: usize = 256;

/// Standard SD / SDHC logical block sector size in bytes (`512` bytes).
pub const SDHCI_SECTOR_SIZE: usize = 512;

/// Number of 32-bit PIO data port transfers per 512-byte sector (`128 * 4 = 512`).
pub const SDHCI_PIO_WORDS_PER_SECTOR: usize = SDHCI_SECTOR_SIZE / 4;

/// Maximum bounded MMIO register polling iterations (`<= 2048`) guaranteeing non-hanging init/IO.
pub const SDHCI_POLL_LIMIT: usize = 2048;

/// Maximum bounded `CMD55` + `ACMD41` card power-up retry iterations.
pub const SDHCI_ACMD41_MAX_RETRIES: usize = 32;

/// Default Relative Card Address published by simulated SD cards during host verification.
pub const SDHCI_SIM_DEFAULT_RCA: u16 = 0x4567;

// ---------------------------------------------------------------------------
// SDHCI v2.00 BAR0 MMIO Register Offsets (`0x00..=0xFE`)
// ---------------------------------------------------------------------------

/// BAR0 `0x00` (`u32`): SDMA System Address / Argument 2.
pub const SDHCI_REG_SDMA_ADDR: usize = 0x00;

/// BAR0 `0x04` (`u16`): Transfer Block Size (`512` bytes = `0x0200`).
pub const SDHCI_REG_BLOCK_SIZE: usize = 0x04;

/// BAR0 `0x06` (`u16`): 16-bit Block Count register.
pub const SDHCI_REG_BLOCK_COUNT: usize = 0x06;

/// BAR0 `0x08` (`u32`): 32-bit SD Command Argument register.
pub const SDHCI_REG_ARGUMENT: usize = 0x08;

/// BAR0 `0x0C` (`u16`): Transfer Mode register (DMA, Block Count Enable, Direction, Multi-Block).
pub const SDHCI_REG_TRANSFER_MODE: usize = 0x0C;

/// BAR0 `0x0E` (`u16`): Command register (`(cmd_idx << 8) | flags`).
pub const SDHCI_REG_COMMAND: usize = 0x0E;

/// BAR0 `0x10` (`u32`): Command Response bits `[31:0]` (`RESPONSE0`).
pub const SDHCI_REG_RESPONSE0: usize = 0x10;

/// BAR0 `0x14` (`u32`): Command Response bits `[63:32]` (`RESPONSE1`).
pub const SDHCI_REG_RESPONSE1: usize = 0x14;

/// BAR0 `0x18` (`u32`): Command Response bits `[95:64]` (`RESPONSE2`).
pub const SDHCI_REG_RESPONSE2: usize = 0x18;

/// BAR0 `0x1C` (`u32`): Command Response bits `[127:96]` (`RESPONSE3`).
pub const SDHCI_REG_RESPONSE3: usize = 0x1C;

/// BAR0 `0x20` (`u32`): Buffer Data Port register (`128 x u32` PIO sector window).
pub const SDHCI_REG_BUFFER_DATA: usize = 0x20;

/// BAR0 `0x24` (`u32`): Present State register (inhibit flags, buffer read/write ready, card inserted).
pub const SDHCI_REG_PRESENT_STATE: usize = 0x24;

/// BAR0 `0x28` (`u8`): Host Control 1 register (LED, data width, high speed, DMA select).
pub const SDHCI_REG_HOST_CTL: usize = 0x28;

/// BAR0 `0x29` (`u8`): Power Control register (`0x0F` = 3.3V SD Bus Power On).
pub const SDHCI_REG_POWER_CTL: usize = 0x29;

/// BAR0 `0x2C` (`u16`): Clock Control register (internal clock enable/stable, SD clock enable, divisor).
pub const SDHCI_REG_CLOCK_CTL: usize = 0x2C;

/// BAR0 `0x2E` (`u8`): Timeout Control register (`0x0E` = `TMCLK * 2^27`).
pub const SDHCI_REG_TIMEOUT_CTL: usize = 0x2E;

/// BAR0 `0x2F` (`u8`): Software Reset register (`0x01` = All, `0x02` = CMD, `0x04` = DAT).
pub const SDHCI_REG_SW_RESET: usize = 0x2F;

/// BAR0 `0x30` (`u32`): Normal (`[15:0]`) + Error (`[31:16]`) Interrupt Status register (RW1C).
pub const SDHCI_REG_INT_STATUS: usize = 0x30;

/// BAR0 `0x34` (`u32`): Normal + Error Interrupt Status Enable register.
pub const SDHCI_REG_INT_ENABLE: usize = 0x34;

/// BAR0 `0x38` (`u32`): Normal + Error Interrupt Signal Enable register.
pub const SDHCI_REG_SIGNAL_ENABLE: usize = 0x38;

/// BAR0 `0x40` (`u64` read via two `u32`s at `0x40` and `0x44`): Capabilities register.
pub const SDHCI_REG_CAPABILITIES: usize = 0x40;

/// BAR0 `0x44` (`u32`): Upper 32 bits of the 64-bit SDHCI Capabilities register.
pub const SDHCI_REG_CAPABILITIES_HI: usize = 0x44;

/// BAR0 `0x58` (`u32`): ADMA System Address Low (`[31:0]`).
pub const SDHCI_REG_ADMA_ADDR_LO: usize = 0x58;

/// BAR0 `0x5C` (`u32`): ADMA System Address High (`[63:32]`).
pub const SDHCI_REG_ADMA_ADDR_HI: usize = 0x5C;

/// BAR0 `0xFE` (`u16`): Host Controller Version (`spec_version = (reg & 0xFF) + 1`).
pub const SDHCI_REG_HOST_VERSION: usize = 0xFE;

// ---------------------------------------------------------------------------
// SDHCI v2.00 Register Bitfields & Control Masks
// ---------------------------------------------------------------------------

/// `SDHCI_REG_SW_RESET` bits.
pub const SDHCI_RESET_ALL: u8 = 0x01;
pub const SDHCI_RESET_CMD: u8 = 0x02;
pub const SDHCI_RESET_DATA: u8 = 0x04;

/// `SDHCI_REG_POWER_CTL`: 3.3V SD Bus Voltage (`0x0E`) | Bus Power On (`0x01`).
pub const SDHCI_POWER_ON_33V: u8 = 0x0F;

/// `SDHCI_REG_TIMEOUT_CTL`: maximum data timeout counter (`2^27` cycles).
pub const SDHCI_TIMEOUT_MAX: u8 = 0x0E;

/// `SDHCI_REG_HOST_CTL`: 32-bit ADMA2 DMA selection bits (`[4:3] = 10b`).
pub const SDHCI_HOST_CTL_ADMA2_32: u8 = 0x10;

/// `SDHCI_REG_CLOCK_CTL` bits and default SDCLK divisor (`0x01 << 8`).
pub const SDHCI_CLOCK_INT_EN: u16 = 0x0001;
pub const SDHCI_CLOCK_INT_STABLE: u16 = 0x0002;
pub const SDHCI_CLOCK_CARD_EN: u16 = 0x0004;
pub const SDHCI_CLOCK_DEFAULT_DIV_SHIFTED: u16 = 0x0100;

/// `SDHCI_REG_PRESENT_STATE` bits.
pub const SDHCI_STATE_CMD_INHIBIT: u32 = 1 << 0;
pub const SDHCI_STATE_DATA_INHIBIT: u32 = 1 << 1;
pub const SDHCI_STATE_BUFFER_WRITE_EN: u32 = 1 << 10;
pub const SDHCI_STATE_BUFFER_READ_EN: u32 = 1 << 11;
pub const SDHCI_STATE_CARD_INSERTED: u32 = 1 << 16;

/// `SDHCI_REG_INT_STATUS` & `SDHCI_REG_INT_ENABLE` masks.
pub const SDHCI_INT_CMD_COMPLETE: u32 = 1 << 0;
pub const SDHCI_INT_TRANSFER_COMPLETE: u32 = 1 << 1;
pub const SDHCI_INT_DMA_END: u32 = 1 << 3;
pub const SDHCI_INT_BUFFER_WRITE_READY: u32 = 1 << 4;
pub const SDHCI_INT_BUFFER_READ_READY: u32 = 1 << 5;
pub const SDHCI_INT_ERROR_SUMMARY: u32 = 1 << 15;
pub const SDHCI_INT_CMD_TIMEOUT: u32 = 1 << 16;
pub const SDHCI_INT_ERROR_MASK: u32 = 0xFFFF_8000;
pub const SDHCI_INT_ALL_CLEAR: u32 = 0xFFFF_FFFF;
pub const SDHCI_INT_ENABLE_DEFAULT: u32 = 0x01FF_00FB;

/// `SDHCI_REG_TRANSFER_MODE` (`0x0C`, `u16`) bits.
pub const SDHCI_TRNS_DMA: u16 = 1 << 0;
pub const SDHCI_TRNS_BLK_CNT_EN: u16 = 1 << 1;
pub const SDHCI_TRNS_AUTO_CMD12: u16 = 1 << 2;
pub const SDHCI_TRNS_READ: u16 = 1 << 4;
pub const SDHCI_TRNS_MULTI: u16 = 1 << 5;

/// `SDHCI_REG_COMMAND` (`0x0E`, `u16`) response/check/data flags.
pub const SDHCI_CMD_RESP_NONE: u16 = 0x00;
pub const SDHCI_CMD_RESP_136: u16 = 0x01;
pub const SDHCI_CMD_RESP_48: u16 = 0x02;
pub const SDHCI_CMD_RESP_48_BUSY: u16 = 0x03;
pub const SDHCI_CMD_CRC_CHK_EN: u16 = 1 << 3;
pub const SDHCI_CMD_INDEX_CHK_EN: u16 = 1 << 4;
pub const SDHCI_CMD_DATA_PRESENT: u16 = 1 << 5;

/// Composite SDHCI response profiles (`R1`, `R1b`, `R2`, `R3`, `R6`, `R7`).
pub const SDHCI_CMD_FLAGS_NONE: u16 = SDHCI_CMD_RESP_NONE;
pub const SDHCI_CMD_FLAGS_R1: u16 =
    SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC_CHK_EN | SDHCI_CMD_INDEX_CHK_EN;
pub const SDHCI_CMD_FLAGS_R1B: u16 =
    SDHCI_CMD_RESP_48_BUSY | SDHCI_CMD_CRC_CHK_EN | SDHCI_CMD_INDEX_CHK_EN;
pub const SDHCI_CMD_FLAGS_R2: u16 = SDHCI_CMD_RESP_136 | SDHCI_CMD_CRC_CHK_EN;
pub const SDHCI_CMD_FLAGS_R3: u16 = SDHCI_CMD_RESP_48;
pub const SDHCI_CMD_FLAGS_R6: u16 = SDHCI_CMD_FLAGS_R1;
pub const SDHCI_CMD_FLAGS_R7: u16 = SDHCI_CMD_FLAGS_R1;

// ---------------------------------------------------------------------------
// SD Card Physical Layer Simplified Spec Command Codes & Arguments
// ---------------------------------------------------------------------------

pub const SD_CMD0_GO_IDLE_STATE: u8 = 0;
pub const SD_CMD2_ALL_SEND_CID: u8 = 2;
pub const SD_CMD3_SEND_RELATIVE_ADDR: u8 = 3;
pub const SD_CMD7_SELECT_CARD: u8 = 7;
pub const SD_CMD8_SEND_IF_COND: u8 = 8;
pub const SD_CMD16_SET_BLOCKLEN: u8 = 16;
pub const SD_CMD17_READ_SINGLE_BLOCK: u8 = 17;
pub const SD_CMD24_WRITE_BLOCK: u8 = 24;
pub const SD_CMD55_APP_CMD: u8 = 55;
pub const SD_ACMD41_SD_SEND_OP_COND: u8 = 41;

/// `CMD8` argument (`VHS = 2.7..3.6V (0x01 << 8)` | `0xAA` check pattern).
pub const SD_CMD8_ARG_VHS_27_36: u32 = 0x0000_01AA;

/// `ACMD41` argument (`HCS = 1 << 30` | `2.7..3.6V` OCR voltage window `0x00FF_8000`).
pub const SD_ACMD41_ARG_HCS_33V: u32 = 0x40FF_8000;

/// `ACMD41` OCR bit `31`: Card power-up complete (`1 = ready`).
pub const SD_OCR_BUSY_READY: u32 = 1 << 31;

/// `ACMD41` OCR bit `30`: Card Capacity Status (`0 = SDSC byte address`, `1 = SDHC/SDXC LBA`).
pub const SD_OCR_CCS_SDHC: u32 = 1 << 30;

// ---------------------------------------------------------------------------
// IORegistry Metadata Constants
// ---------------------------------------------------------------------------

pub const IOREG_SDHCI_CLASS: &str = "AppleQemuSdhci";
pub const IOREG_SDHCI_DRIVER_NAME: &str = "drv-sdhci-pci";
pub const IOREG_SDHCI_BUNDLE_ID: &str = "com.rxnu.driver.AppleQemuSdhci";
pub const IOREG_SDHCI_TRANSPORT: &str = "PCIe-MMIO-SDHCI";

/// Packs `(cmd_index, flags)` into the 16-bit `SDHCI_REG_COMMAND` (`0x0E`) register word.
#[inline]
pub const fn encode_sdhci_command(cmd_index: u8, flags: u16) -> u16 {
    (((cmd_index & 0x3F) as u16) << 8) | (flags & 0x00FF)
}

/// Extracts the 6-bit SD command index (`0..=63`) from a 16-bit `SDHCI_REG_COMMAND` word.
#[inline]
pub const fn decode_sdhci_command_index(cmd_reg: u16) -> u8 {
    ((cmd_reg >> 8) & 0x3F) as u8
}

/// Packs `transfer_mode` (`0x0C`, low 16 bits) and `command` (`0x0E`, high 16 bits) into a 32-bit word.
#[inline]
pub const fn pack_transfer_and_command(transfer_mode: u16, command: u16) -> u32 {
    (transfer_mode as u32) | ((command as u32) << 16)
}

// ---------------------------------------------------------------------------
// 32-Bit ADMA2 8-Byte Descriptor Wire Codec (`Adma2Desc32Wire`)
// ---------------------------------------------------------------------------

pub const ADMA2_ATTR_VALID: u16 = 0x01;
pub const ADMA2_ATTR_END: u16 = 0x02;
pub const ADMA2_ATTR_INT: u16 = 0x04;
pub const ADMA2_ATTR_ACT_TRAN: u16 = 0x20;

/// 8-byte 32-bit SDHCI v2.00 ADMA2 scatter-gather descriptor entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Adma2Desc32Wire {
    pub attr: u16,
    pub length: u16,
    pub iova_addr: u32,
}

impl Adma2Desc32Wire {
    pub const SIZE: usize = 8;

    #[inline]
    pub const fn single_sector(iova_addr: u32) -> Self {
        Self {
            attr: ADMA2_ATTR_VALID | ADMA2_ATTR_END | ADMA2_ATTR_ACT_TRAN,
            length: SDHCI_SECTOR_SIZE as u16,
            iova_addr,
        }
    }

    pub fn encode(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.attr.to_le_bytes());
        out[2..4].copy_from_slice(&self.length.to_le_bytes());
        out[4..8].copy_from_slice(&self.iova_addr.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            attr: u16::from_le_bytes([raw[0], raw[1]]),
            length: u16::from_le_bytes([raw[2], raw[3]]),
            iova_addr: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

// ---------------------------------------------------------------------------
// Lock-Free `SeqLock`-Published Telemetry Snapshot (`SdhciTelemetry`)
// ---------------------------------------------------------------------------

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleQemuSdhci`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SdhciTelemetry {
    pub online: bool,
    pub card_ready: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub spec_version: u16,
    pub capabilities: u64,
    pub rca: u16,
    pub read_blocks: u64,
    pub write_blocks: u64,
    pub bytes_transferred: u64,
}

impl Default for SdhciTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl SdhciTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            card_ready: false,
            vtd_domain_id: VTD_SDHCI_DOMAIN_ID,
            iova_base: SDHCI_DMA_IOVA_BASE,
            spec_version: 0,
            capabilities: 0,
            rca: 0,
            read_blocks: 0,
            write_blocks: 0,
            bytes_transferred: 0,
        }
    }
}

// === WAVE 28 TRACK 3 (PHASE 170) SPEC PARITY ===
// SD Host Controller Simplified Spec v4.20 standard register offsets (0x00..=0xFE)

/// BAR0 `0x3C` (`u16`): Auto CMD Error Status register.
pub const SDHCI_AUTO_CMD_STATUS: usize = 0x3C;

/// BAR0 `0x3E` (`u16`): Host Control 2 register (UHS-I/UHS-II/V4/64-bit ADMA).
pub const SDHCI_HOST_CONTROL2: usize = 0x3E;

/// BAR0 `0x48` (`u32`): Maximum Current Capabilities low register.
pub const SDHCI_MAX_CURRENT: usize = 0x48;

/// BAR0 `0x4C` (`u32`): Maximum Current Capabilities high register.
pub const SDHCI_MAX_CURRENT_HI: usize = 0x4C;

/// BAR0 `0x50` (`u16`): Force Event Register for Auto CMD Error Status.
pub const SDHCI_FORCE_EVENT_AUTO_CMD_ERR: usize = 0x50;

/// BAR0 `0x52` (`u16`): Force Event Register for Error Interrupt Status.
pub const SDHCI_FORCE_EVENT_ERR_INT: usize = 0x52;

/// BAR0 `0x54` (`u8`): ADMA Error Status register.
pub const SDHCI_ADMA_ERR: usize = 0x54;

/// BAR0 `0x58` (`u32`): ADMA System Address Low (`[31:0]`).
pub const SDHCI_ADMA_ADDRESS: usize = 0x58;

/// BAR0 `0x5C` (`u32`): ADMA System Address High (`[63:32]`).
pub const SDHCI_ADMA_ADDRESS_HI: usize = 0x5C;

/// BAR0 `0x60..=0x6E` (`u16` each): Preset Value registers for Init..DDR50.
pub const SDHCI_PRESET_FOR_INIT: usize = 0x60;
pub const SDHCI_PRESET_FOR_DS: usize = 0x62;
pub const SDHCI_PRESET_FOR_HS: usize = 0x64;
pub const SDHCI_PRESET_FOR_SDR12: usize = 0x66;
pub const SDHCI_PRESET_FOR_SDR25: usize = 0x68;
pub const SDHCI_PRESET_FOR_SDR50: usize = 0x6A;
pub const SDHCI_PRESET_FOR_SDR104: usize = 0x6C;
pub const SDHCI_PRESET_FOR_DDR50: usize = 0x6E;

/// BAR0 `0xFC` (`u16`): Slot Interrupt Status register.
pub const SDHCI_SLOT_INT_STATUS: usize = 0xFC;

/// BAR0 `0xFE` (`u16`): Host Controller Version register.
pub const SDHCI_HOST_VERSION: usize = 0xFE;

// HOST_CONTROL2 (0x3E) UHS-I / UHS-II / V4 / 64-bit ADMA bits
pub const SDHCI_CTRL_UHS_MASK: u16 = 0x0007;
pub const SDHCI_CTRL_UHS_SDR12: u16 = 0x0000;
pub const SDHCI_CTRL_UHS_SDR25: u16 = 0x0001;
pub const SDHCI_CTRL_UHS_SDR50: u16 = 0x0002;
pub const SDHCI_CTRL_UHS_SDR104: u16 = 0x0003;
pub const SDHCI_CTRL_UHS_DDR50: u16 = 0x0004;
pub const SDHCI_CTRL_UHS_HS400: u16 = 0x0005;
pub const SDHCI_CTRL_UHS_UHS2: u16 = 0x0007;
pub const SDHCI_CTRL_VDD_180: u16 = 0x0008;
pub const SDHCI_CTRL_DRV_TYPE_MASK: u16 = 0x0030;
pub const SDHCI_CTRL_EXEC_TUNING: u16 = 0x0040;
pub const SDHCI_CTRL_TUNED_CLK: u16 = 0x0080;
pub const SDHCI_CTRL_UHS2_IF_EN: u16 = 0x0100;
pub const SDHCI_CTRL_ADMA2_LEN_26BIT: u16 = 0x0400;
pub const SDHCI_CTRL_V4_MODE: u16 = 0x1000;
pub const SDHCI_CTRL_64BIT_ADDR: u16 = 0x2000;
pub const SDHCI_CTRL_ASYNC_INT_EN: u16 = 0x4000;
pub const SDHCI_CTRL_PRESET_VAL_ENABLE: u16 = 0x8000;

// ADMA2 descriptor attribute bits (SDHCI v4.20 Table 1-11)
pub const SDHCI_ADMA2_ATTR_VALID: u16 = 0x01;
pub const SDHCI_ADMA2_ATTR_END: u16 = 0x02;
pub const SDHCI_ADMA2_ATTR_INT: u16 = 0x04;
pub const SDHCI_ADMA2_ATTR_ACT_NOP: u16 = 0x00;
pub const SDHCI_ADMA2_ATTR_ACT_TRAN: u16 = 0x20;
pub const SDHCI_ADMA2_ATTR_ACT_LINK: u16 = 0x30;
pub const SDHCI_ADMA2_ATTR_ACT_MASK: u16 = 0x30;

/// 8-byte 32-bit SDHCI v4.20 ADMA2 descriptor wire codec (LE).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SdhciAdma2Desc32Wire {
    pub attr: u16,
    pub length: u16,
    pub addr32: u32,
}

impl SdhciAdma2Desc32Wire {
    pub const SIZE: usize = 8;

    #[inline]
    pub const fn new(attr: u16, length: u16, addr32: u32) -> Self {
        Self { attr, length, addr32 }
    }

    #[inline]
    pub const fn single_sector(addr32: u32) -> Self {
        Self {
            attr: SDHCI_ADMA2_ATTR_VALID | SDHCI_ADMA2_ATTR_END | SDHCI_ADMA2_ATTR_ACT_TRAN,
            length: SDHCI_SECTOR_SIZE as u16,
            addr32,
        }
    }

    #[inline]
    pub const fn link(next_table_addr: u32) -> Self {
        Self {
            attr: SDHCI_ADMA2_ATTR_VALID | SDHCI_ADMA2_ATTR_ACT_LINK,
            length: 0,
            addr32: next_table_addr,
        }
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        (self.attr & SDHCI_ADMA2_ATTR_VALID) != 0
    }

    #[inline]
    pub const fn is_end(&self) -> bool {
        (self.attr & SDHCI_ADMA2_ATTR_END) != 0
    }

    #[inline]
    pub const fn action(&self) -> u16 {
        self.attr & SDHCI_ADMA2_ATTR_ACT_MASK
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.attr.to_le_bytes());
        out[2..4].copy_from_slice(&self.length.to_le_bytes());
        out[4..8].copy_from_slice(&self.addr32.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            attr: u16::from_le_bytes([raw[0], raw[1]]),
            length: u16::from_le_bytes([raw[2], raw[3]]),
            addr32: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

/// 12-byte 64-bit SDHCI v3/v4.20 ADMA2 descriptor wire codec (LE).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SdhciAdma2Desc64Wire {
    pub attr: u16,
    pub length: u16,
    pub addr64: u64,
}

impl SdhciAdma2Desc64Wire {
    pub const SIZE: usize = 12;

    #[inline]
    pub const fn new(attr: u16, length: u16, addr64: u64) -> Self {
        Self { attr, length, addr64 }
    }

    #[inline]
    pub const fn single_sector(addr64: u64) -> Self {
        Self {
            attr: SDHCI_ADMA2_ATTR_VALID | SDHCI_ADMA2_ATTR_END | SDHCI_ADMA2_ATTR_ACT_TRAN,
            length: SDHCI_SECTOR_SIZE as u16,
            addr64,
        }
    }

    #[inline]
    pub const fn link(next_table_addr: u64) -> Self {
        Self {
            attr: SDHCI_ADMA2_ATTR_VALID | SDHCI_ADMA2_ATTR_ACT_LINK,
            length: 0,
            addr64: next_table_addr,
        }
    }

    #[inline]
    pub const fn nop() -> Self {
        Self {
            attr: SDHCI_ADMA2_ATTR_VALID | SDHCI_ADMA2_ATTR_ACT_NOP,
            length: 0,
            addr64: 0,
        }
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        (self.attr & SDHCI_ADMA2_ATTR_VALID) != 0
    }

    #[inline]
    pub const fn is_end(&self) -> bool {
        (self.attr & SDHCI_ADMA2_ATTR_END) != 0
    }

    #[inline]
    pub const fn action(&self) -> u16 {
        self.attr & SDHCI_ADMA2_ATTR_ACT_MASK
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.attr.to_le_bytes());
        out[2..4].copy_from_slice(&self.length.to_le_bytes());
        out[4..12].copy_from_slice(&self.addr64.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            attr: u16::from_le_bytes([raw[0], raw[1]]),
            length: u16::from_le_bytes([raw[2], raw[3]]),
            addr64: u64::from_le_bytes([
                raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
            ]),
        })
    }
}
